/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Pure checking of an ELF image a guest execs, shared by every provider
//! that loads one itself.
//!
//! [`plan_image`] reads an image's ELF header and program headers and
//! checks everything that depends only on those bytes. [`ImagePlan::relocate`]
//! then checks the loadable segments against the addresses a backend chose
//! for them. Neither step touches guest memory, a filesystem, or task state,
//! and neither copies segment contents: the caller still owns the pinned
//! image and installs the checked ranges from it.
//!
//! [`parse_script_line`] reads a script's `#!` line, and [`MAX_SCRIPT_LEVELS`]
//! is how many of them one exec follows.
//!
//! [`plan_main_image`] and [`finish_exec_layout`] then choose where
//! everything goes, at user addresses, before a backend writes a byte or
//! sets a window, and [`plan_initial_stack`] builds the stack those
//! addresses hold. How an arena backs them stays with the backend, as does
//! commitment. A backend that cannot yet make that last step pure therefore
//! keeps whatever guarantee it had — a shadow address space, for one —
//! rather than trading it for a cleaner story.

use goblin::container::Ctx;
use goblin::elf::Elf;
use goblin::elf::Header;
use goblin::elf::header::EI_CLASS;
use goblin::elf::header::EI_DATA;
use goblin::elf::header::ELFCLASS64;
use goblin::elf::header::ELFDATA2LSB;
use goblin::elf::header::EM_X86_64;
use goblin::elf::header::ET_DYN;
use goblin::elf::header::ET_EXEC;
use goblin::elf::program_header::PF_X;
use goblin::elf::program_header::PT_GNU_STACK;
use goblin::elf::program_header::PT_INTERP;
use goblin::elf::program_header::PT_LOAD;
use reverie_syscalls::Errno;

const PAGE_SIZE: u64 = 4096;
const MAX_INTERPRETER_PATH: usize = libc::PATH_MAX as usize;
const ELF64_PROGRAM_HEADER_SIZE: usize = 56;
const MAX_PROGRAM_HEADER_TABLE: usize = 65536;

/// Why an image isn't one a provider can load.
#[derive(Debug, thiserror::Error)]
pub enum ExecImageError {
    /// The ELF header or program-header table itself didn't parse.
    #[error(transparent)]
    Parse(#[from] goblin::error::Error),
    /// The image parsed, but no provider here loads its shape. The message
    /// names the exact check, as the loader's diagnostics always have.
    #[error("{0}")]
    Unsupported(String),
    /// The initial stack can't hold the arguments, environment and tables.
    #[error("the initial stack is too small")]
    StackTooSmall,
}

fn unsupported(message: impl Into<String>) -> ExecImageError {
    ExecImageError::Unsupported(message.into())
}

type Result<T> = std::result::Result<T, ExecImageError>;

/// One program header, copied out of the parse as the plain facts a loader
/// works with. The fields keep the ELF names and shapes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProgramHeader {
    /// The segment type, such as `PT_LOAD` or `PT_INTERP`.
    pub p_type: u32,
    /// The segment flags, including its read, write and execute permissions.
    pub p_flags: u32,
    /// Where the segment's contents start in the image.
    pub p_offset: u64,
    /// The linked address of the segment.
    pub p_vaddr: u64,
    /// How many bytes of the segment come from the image.
    pub p_filesz: u64,
    /// How many bytes the segment occupies in memory.
    pub p_memsz: u64,
    /// The alignment the segment asks for.
    pub p_align: u64,
}

/// What kind of image the caller is checking.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ImageKind {
    /// A main image, which may name a program interpreter.
    Main,
    /// A program interpreter, which may not name another one.
    Interpreter,
}

/// A checked ELF image that hasn't been placed anywhere yet.
#[derive(Clone, Debug)]
pub struct ImagePlan {
    image_type: u16,
    entry: u64,
    program_header_offset: u64,
    program_header_size: u16,
    program_headers: Vec<ProgramHeader>,
}

impl ImagePlan {
    /// Whether the image is position-independent (`ET_DYN`).
    pub fn is_position_independent(&self) -> bool {
        self.image_type == ET_DYN
    }

    /// The linked entry address.
    pub fn entry(&self) -> u64 {
        self.entry
    }

    /// Every program header, in the order the image lists them.
    pub fn program_headers(&self) -> &[ProgramHeader] {
        &self.program_headers
    }

    /// Where the program-header table starts in the image.
    pub fn program_header_offset(&self) -> u64 {
        self.program_header_offset
    }

    /// The size of one program-header entry.
    pub fn program_header_size(&self) -> u16 {
        self.program_header_size
    }

    /// How many program headers the image has.
    pub fn program_header_count(&self) -> usize {
        self.program_headers.len()
    }

    /// The loadable segments, in program-header order.
    pub fn loads(&self) -> impl Iterator<Item = &ProgramHeader> + Clone {
        self.program_headers
            .iter()
            .filter(|header| header.p_type == PT_LOAD)
    }

    /// The page-aligned span `[first, end)` of the loadable segments.
    pub fn load_span(&self) -> Result<(u64, u64)> {
        let first = self
            .loads()
            .map(|header| header.p_vaddr & !(PAGE_SIZE - 1))
            .min()
            .ok_or_else(|| unsupported("ELF has no PT_LOAD segment"))?;
        let mut end = 0;
        for header in self.loads() {
            end = end.max(align_up(
                header
                    .p_vaddr
                    .checked_add(header.p_memsz)
                    .ok_or_else(|| unsupported("PT_LOAD address overflow"))?,
                PAGE_SIZE,
            )?);
        }
        Ok((first, end))
    }

    /// The linked address of the program-header table, by Linux's one rule
    /// (`load_elf_binary`): the last `PT_LOAD` whose file range holds
    /// `e_phoff` gives it, and Linux gives zero when no load does, while LinuxEmu still gives its copy address then. A
    /// `PT_PHDR` header plays no part, so one that disagrees loses.
    pub fn program_headers_vaddr(&self) -> Option<u64> {
        self.loads()
            .filter(|header| {
                header.p_offset <= self.program_header_offset
                    && self.program_header_offset < header.p_offset.saturating_add(header.p_filesz)
            })
            .last()
            .and_then(|header| {
                header
                    .p_vaddr
                    .checked_add(self.program_header_offset - header.p_offset)
            })
    }

    /// Whether Linux maps the stack executable: the last `PT_GNU_STACK`
    /// header's `PF_X` decides.
    pub fn stack_executable(&self) -> bool {
        self.program_headers
            .iter()
            .rfind(|header| header.p_type == PT_GNU_STACK)
            .is_some_and(|header| header.p_flags & PF_X != 0)
    }

    /// The `PT_INTERP` path, read only within Linux's bounds
    /// (`load_elf_binary`, fs/binfmt_elf.c): 2 to `PATH_MAX` bytes, its NUL
    /// included, so the copy is at most 4095 bytes whatever the file holds.
    ///
    /// This stays a separate step from [`plan_image`] because callers check
    /// arguments between the two, and moving it earlier would change which
    /// diagnostic a multi-fault exec reports. `image` is the same pinned
    /// bytes [`plan_image`] checked.
    pub fn interpreter_path(&self, image: &[u8]) -> Result<Option<String>> {
        let Some(header) = self
            .program_headers
            .iter()
            .find(|header| header.p_type == PT_INTERP)
        else {
            return Ok(None);
        };
        let start = usize::try_from(header.p_offset)
            .map_err(|_| unsupported("PT_INTERP offset is too large"))?;
        let size = usize::try_from(header.p_filesz)
            .map_err(|_| unsupported("PT_INTERP size is too large"))?;
        if !(2..=MAX_INTERPRETER_PATH).contains(&size) {
            return Err(unsupported(format!(
                "PT_INTERP of {size} bytes: Linux reads only 2 to {MAX_INTERPRETER_PATH} bytes"
            )));
        }
        let end = start
            .checked_add(size)
            .ok_or_else(|| unsupported("PT_INTERP range overflow"))?;
        let bytes = image
            .get(start..end)
            .ok_or_else(|| unsupported("PT_INTERP extends past the image"))?;
        let Some(bytes) = bytes.strip_suffix(&[0]) else {
            return Err(unsupported("PT_INTERP path is not NUL-terminated"));
        };
        if bytes.contains(&0) {
            return Err(unsupported("PT_INTERP path contains an embedded NUL"));
        }
        let path =
            std::str::from_utf8(bytes).map_err(|_| unsupported("PT_INTERP path is not UTF-8"))?;
        Ok(Some(path.to_string()))
    }

    /// Checks every loadable segment at the addresses `relocate` chooses,
    /// without writing any of them.
    ///
    /// `reserved_end` is the backend's own fact: memory below it belongs to
    /// the runtime, so a segment landing there is refused by name rather
    /// than by a constant this module would have to guess. A segment that
    /// starts below it and ends at zero — an empty segment at address zero —
    /// keeps the loader's historical answer and isn't refused here.
    /// `image` is the same pinned bytes [`plan_image`] checked, and the
    /// file ranges in the answer are checked against it.
    ///
    /// The addresses in the answer live in whatever space `relocate`
    /// returns, and `reserved_end` has to be in that same space. The layout
    /// functions below use user addresses; a backend whose arena sits
    /// elsewhere translates when it installs.
    pub fn relocate(
        &self,
        image: &[u8],
        relocate: &dyn Fn(u64) -> Option<u64>,
        reserved_end: u64,
    ) -> Result<RelocatedImagePlan> {
        let entry = relocate(self.entry).ok_or_else(|| unsupported("ELF entry point overflow"))?;
        let mut segments = Vec::with_capacity(self.program_headers.len());
        let mut image_end = 0;
        let mut entry_is_executable = false;
        for header in self.loads() {
            if header.p_filesz > header.p_memsz {
                return Err(unsupported(format!(
                    "PT_LOAD filesz {:#x} exceeds memsz {:#x}",
                    header.p_filesz, header.p_memsz
                )));
            }
            let start =
                relocate(header.p_vaddr).ok_or_else(|| unsupported("PT_LOAD address overflow"))?;
            let end = start
                .checked_add(header.p_memsz)
                .ok_or_else(|| unsupported("PT_LOAD address overflow"))?;
            if start < reserved_end && end > 0 {
                return Err(unsupported(format!(
                    "PT_LOAD {start:#x}..{end:#x} overlaps bootstrap memory"
                )));
            }
            let file_start = usize::try_from(header.p_offset)
                .map_err(|_| unsupported("PT_LOAD offset is too large"))?;
            let file_size = usize::try_from(header.p_filesz)
                .map_err(|_| unsupported("PT_LOAD filesz is too large"))?;
            let file_end = file_start
                .checked_add(file_size)
                .ok_or_else(|| unsupported("PT_LOAD file range overflow"))?;
            if image.get(file_start..file_end).is_none() {
                return Err(unsupported("PT_LOAD extends past the ELF image"));
            }
            // The zero fill past the file contents has to be addressable as
            // a host length too, which the loader used to discover only
            // after it had already written the segment.
            let zero_len = usize::try_from(header.p_memsz - header.p_filesz)
                .map_err(|_| unsupported("PT_LOAD memsz is too large"))?;
            // The installer reserves and maps page-aligned ranges, so a
            // segment whose end can't align is malformed here, not later.
            align_up(end, PAGE_SIZE)?;
            align_up(start + header.p_filesz, PAGE_SIZE)?;
            entry_is_executable |= header.p_flags & PF_X != 0 && (start..end).contains(&entry);
            image_end = image_end.max(end);
            segments.push(PlannedSegment {
                header: *header,
                start,
                end,
                file_range: file_start..file_end,
                zero_len,
            });
        }
        if !entry_is_executable {
            return Err(unsupported(
                "entry point is not inside an executable PT_LOAD segment",
            ));
        }
        Ok(RelocatedImagePlan {
            entry,
            image_end,
            segments,
        })
    }
}

/// One loadable segment whose every check has passed. Only
/// [`ImagePlan::relocate`] makes one, so holding it is the proof.
#[derive(Clone, Debug)]
pub struct PlannedSegment {
    header: ProgramHeader,
    start: u64,
    end: u64,
    file_range: std::ops::Range<usize>,
    zero_len: usize,
}

impl PlannedSegment {
    /// The segment's program header.
    pub fn header(&self) -> &ProgramHeader {
        &self.header
    }

    /// Where the segment lands.
    pub fn start(&self) -> u64 {
        self.start
    }

    /// Where the segment's memory ends.
    pub fn end(&self) -> u64 {
        self.end
    }

    /// The checked file contents inside the caller's image.
    pub fn file_range(&self) -> std::ops::Range<usize> {
        self.file_range.clone()
    }

    /// Zero bytes past the file contents.
    pub fn zero_len(&self) -> usize {
        self.zero_len
    }
}

/// An image checked at the addresses its installer will write, in whatever
/// space the relocation closure produced. Only
/// [`ImagePlan::relocate`] makes one, so an installer can't be handed a
/// plan nobody checked.
#[derive(Clone, Debug)]
pub struct RelocatedImagePlan {
    entry: u64,
    image_end: u64,
    segments: Vec<PlannedSegment>,
}

impl RelocatedImagePlan {
    /// The entry point in the relocation closure's address space, inside an
    /// executable segment. That space needn't be the guest's, so this
    /// isn't automatically where the guest starts.
    pub fn entry(&self) -> u64 {
        self.entry
    }

    /// The highest end of any loadable segment.
    pub fn image_end(&self) -> u64 {
        self.image_end
    }

    /// The loadable segments, in program-header order.
    pub fn segments(&self) -> &[PlannedSegment] {
        &self.segments
    }
}

/// Where Linux loads an interpreted PIE with randomization off (x86-64
/// `ELF_ET_DYN_BASE`), before rounding to the image's alignment.
const PIE_BASE: u64 = 0x5555_5555_4000;
/// The host kernel's vDSO pages, which Linux maps top-down below the
/// interpreter at exec. A provider that doesn't map them still leaves the
/// range out of its mappings, so they land where Linux puts them.
const VDSO_GAP: u64 = 0x8000;

/// The user address of an interpreted PIE's first loaded page, as Linux's
/// `load_elf_binary` picks it with randomization off: `ELF_ET_DYN_BASE`
/// rounded down to the largest power-of-two `PT_LOAD` alignment (at least a
/// page), less the first `PT_LOAD`'s address, page-aligned down, plus that
/// segment's page. The bias may wrap, because an image linked above the
/// base moves down.
pub fn interpreted_pie_start(elf: &ImagePlan) -> Result<u64> {
    let alignment = elf
        .loads()
        .map(|header| header.p_align)
        .filter(|align| align.is_power_of_two())
        .max()
        .unwrap_or(0)
        .max(PAGE_SIZE);
    let base = PIE_BASE & !(alignment - 1);
    let first = elf
        .loads()
        .next()
        .ok_or_else(|| unsupported("ELF has no PT_LOAD segment"))?
        .p_vaddr;
    let bias = base.wrapping_sub(first) & !(PAGE_SIZE - 1);
    let (first_page, _) = elf.load_span()?;
    Ok(bias.wrapping_add(first_page))
}

/// Where a backend can put the main image. The choice itself is the
/// backend's — only it knows what its arena holds — while everything Linux
/// derives from the choice lives here.
#[derive(Clone, Debug)]
pub enum MainPlacement {
    /// An interpreted PIE in a window of its own, its first loaded page at
    /// `start` and its program break bounded by `window`.
    PieWindow {
        /// The user address of the image's first loaded page.
        start: u64,
        /// The user range holding the image and its program break.
        window: std::ops::Range<u64>,
    },
    /// Identity memory, every linked address moved by `bias`. A fixed
    /// program's bias is zero; a position-independent one a backend can't
    /// window gets whatever bias that backend has always used.
    Identity {
        /// The bias added to every linked address. It may not wrap.
        bias: u64,
    },
}

/// The main image checked at its user addresses, with the facts Linux
/// derives from that placement.
#[derive(Clone, Debug)]
pub struct PlannedMainImage {
    relocated: RelocatedImagePlan,
    placement: MainPlacement,
    bias: u64,
    end_data: u64,
    start_brk: u64,
    program_headers: Option<u64>,
}

impl PlannedMainImage {
    /// The checked segments, at user addresses.
    pub fn relocated(&self) -> &RelocatedImagePlan {
        &self.relocated
    }

    /// The bias from a linked address to its user address. For a PIE window
    /// it may have wrapped, so it's only ever added with wrapping.
    pub fn bias(&self) -> u64 {
        self.bias
    }

    /// The user address of a linked address, or `None` where an identity
    /// placement would overflow. A PIE window's bias wraps by design.
    pub fn user_address(&self, address: u64) -> Option<u64> {
        match self.placement {
            MainPlacement::PieWindow { .. } => Some(self.bias.wrapping_add(address)),
            MainPlacement::Identity { .. } => self.bias.checked_add(address),
        }
    }

    /// `AT_ENTRY`: the main image's entry point, at its user address.
    pub fn entry(&self) -> u64 {
        self.relocated.entry()
    }

    /// Linux's `end_data`, the highest end of a segment's file contents and
    /// the lowest break it accepts.
    pub fn end_data(&self) -> u64 {
        self.end_data
    }

    /// Where the program break starts: the image's end, page-aligned.
    pub fn start_brk(&self) -> u64 {
        self.start_brk
    }

    /// The user address of the program-header table, when a load holds it
    /// and the placement can reach it.
    pub fn program_headers(&self) -> Option<u64> {
        self.program_headers
    }
}

/// Checks the main image at the user addresses `placement` gives it.
///
/// `reserved_end` bounds the identity addresses a runtime owns, as in
/// [`ImagePlan::relocate`], and it also floors `end_data`. The entry point
/// check keeps its own diagnostic: a segment can fit while the entry
/// address a caller derives from the bias doesn't.
pub fn plan_main_image(
    image: &[u8],
    elf: &ImagePlan,
    placement: MainPlacement,
    reserved_end: u64,
) -> Result<PlannedMainImage> {
    let (first, _) = elf.load_span()?;
    let (bias, relocated) = match &placement {
        MainPlacement::PieWindow { start, .. } => {
            let start = *start;
            (
                start.wrapping_sub(first),
                elf.relocate(
                    image,
                    &|address| address.checked_sub(first)?.checked_add(start),
                    reserved_end,
                )?,
            )
        }
        MainPlacement::Identity { bias } => {
            let bias = *bias;
            (
                bias,
                elf.relocate(image, &|address| bias.checked_add(address), reserved_end)?,
            )
        }
    };
    let user_address = |address: u64| match placement {
        MainPlacement::PieWindow { .. } => Some(bias.wrapping_add(address)),
        MainPlacement::Identity { .. } => bias.checked_add(address),
    };
    let mut end_data = reserved_end;
    for header in elf.loads() {
        let end = user_address(header.p_vaddr)
            .and_then(|start| start.checked_add(header.p_filesz))
            .ok_or_else(|| unsupported("PT_LOAD address overflow"))?;
        end_data = end_data.max(end);
    }
    // The relocated entry already passed the executable-segment check. An
    // identity bias that reaches the segments reaches the entry too, so
    // this keeps the loader's diagnostic without inventing a second answer.
    if user_address(elf.entry()).is_none() {
        return Err(unsupported("main entry point overflow"));
    }
    if let MainPlacement::PieWindow { window, .. } = &placement
        && relocated
            .segments()
            .iter()
            .any(|segment| segment.start() < window.start || segment.end() > window.end)
    {
        return Err(unsupported("the main image does not fit its PIE window"));
    }
    Ok(PlannedMainImage {
        start_brk: align_up(relocated.image_end(), PAGE_SIZE)?,
        program_headers: elf.program_headers_vaddr().and_then(user_address),
        relocated,
        placement,
        bias,
        end_data,
    })
}

/// The user address space a backend's arena can back, beyond the main
/// image. Every address is a user address; how an arena reaches them is
/// the backend's own plan.
#[derive(Clone, Debug)]
pub enum ExecSpace {
    /// A mmap window, with identity addresses ending at `identity_end`.
    Window {
        /// Where mappings go, top-down from its end.
        mmap: std::ops::Range<u64>,
        /// The end of the identity user addresses.
        identity_end: u64,
    },
    /// No window fits, so mappings go bottom-up in identity memory.
    Identity {
        /// Where mappings go, from the break's headroom to the stack.
        mmap: std::ops::Range<u64>,
    },
}

/// Where everything in an exec goes, before anything is written. Every
/// address is a user address, which is what lets a provider with no arena
/// windows use the same plan as one that translates it on installation.
#[derive(Clone, Debug)]
pub struct ExecLayout {
    main: PlannedMainImage,
    interpreter: Option<RelocatedImagePlan>,
    entry: u64,
    at_base: u64,
    brk_limit: u64,
    mmap: std::ops::Range<u64>,
    reserved_gap: Option<std::ops::Range<u64>>,
    stack: std::ops::Range<u64>,
}

impl ExecLayout {
    /// The main image and the facts Linux derives from it.
    pub fn main(&self) -> &PlannedMainImage {
        &self.main
    }

    /// The interpreter's checked segments, when the program has one.
    pub fn interpreter(&self) -> Option<&RelocatedImagePlan> {
        self.interpreter.as_ref()
    }

    /// Where the guest starts: the interpreter's entry, or the main image's.
    pub fn entry(&self) -> u64 {
        self.entry
    }

    /// `AT_BASE`, the interpreter's bias rather than its start address, or
    /// zero without an interpreter.
    pub fn at_base(&self) -> u64 {
        self.at_base
    }

    /// The highest break Linux accepts, from the PIE window, the identity
    /// end, or the start of the mmap range, in that order.
    pub fn brk_limit(&self) -> u64 {
        self.brk_limit
    }

    /// Where mappings go.
    pub fn mmap(&self) -> std::ops::Range<u64> {
        self.mmap.clone()
    }

    /// The vDSO pages' range, below the interpreter or at the top of the
    /// mmap window. Identity memory without a window leaves no gap.
    pub fn reserved_gap(&self) -> Option<std::ops::Range<u64>> {
        self.reserved_gap.clone()
    }

    /// The initial stack's user range.
    pub fn stack(&self) -> std::ops::Range<u64> {
        self.stack.clone()
    }
}

/// Finishes an exec's layout: the interpreter at the top of the mmap
/// window, the vDSO gap below it, and the break's limit.
///
/// Linux maps the interpreter first, top-down below `mmap_base`, so it sits
/// at the window's top whatever the main image's size. One linked above
/// where the window can bias it is refused by name rather than loaded at a
/// wrapped address. A dynamic program always gets a window from any arena
/// that can run it, so an interpreter with [`ExecSpace::Identity`] is a
/// caller error and is refused the same way.
pub fn finish_exec_layout(
    main: PlannedMainImage,
    interpreter: Option<(&[u8], &ImagePlan)>,
    space: ExecSpace,
    stack: std::ops::Range<u64>,
    reserved_end: u64,
) -> Result<ExecLayout> {
    let (mmap, identity_end) = match &space {
        ExecSpace::Window { mmap, identity_end } => (mmap.clone(), Some(*identity_end)),
        ExecSpace::Identity { mmap } => (mmap.clone(), None),
    };
    let mut entry = main.entry();
    let mut at_base = 0;
    let mut reserved_gap = None;
    let mut placed = None;
    if identity_end.is_some() {
        let below = match interpreter {
            Some((image, elf)) => {
                let (first, end) = elf.load_span()?;
                let span = end - first;
                let bias_error = || unsupported("interpreter segments lie above the mmap window");
                let start = mmap.end.checked_sub(span).ok_or_else(bias_error)?;
                // The window is the caller's to size, so one too small for
                // the interpreter refuses here rather than placing ld.so
                // over the memory below it.
                if start < mmap.start {
                    return Err(bias_error());
                }
                let bias = start.checked_sub(first).ok_or_else(bias_error)?;
                let relocated =
                    elf.relocate(image, &|address| bias.checked_add(address), reserved_end)?;
                entry = bias
                    .checked_add(elf.entry())
                    .ok_or_else(|| unsupported("interpreter entry point overflow"))?;
                at_base = bias;
                placed = Some(relocated);
                start
            }
            None => mmap.end,
        };
        let gap_start = below
            .checked_sub(VDSO_GAP)
            .filter(|gap| *gap >= mmap.start)
            .ok_or_else(|| unsupported("no room for the vDSO gap"))?;
        reserved_gap = Some(gap_start..below);
    } else if interpreter.is_some() {
        return Err(unsupported(
            "interpreter segments lie above the mmap window",
        ));
    }
    let brk_limit = match (&main.placement, identity_end) {
        (MainPlacement::PieWindow { window, .. }, _) => window.end,
        (_, Some(identity_end)) => identity_end,
        (_, None) => mmap.start,
    };
    Ok(ExecLayout {
        main,
        interpreter: placed,
        entry,
        at_base,
        brk_limit,
        mmap,
        reserved_gap,
        stack,
    })
}

/// The launcher identity a stack needs, as plain values copied out of
/// whatever owns them. Core deliberately has no way to read an identity and
/// no opinion about who may hold one: the caller that owns the run supplies
/// these, and a run without a launcher identity passes `None`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecIdentity {
    /// The user ID, real and effective.
    pub user: u32,
    /// The group ID, real and effective.
    pub group: u32,
    /// The supplementary groups. The auxiliary vector doesn't carry them,
    /// and this type can't enforce that the caller installs credentials from
    /// the same value; it only keeps the IDs in one place.
    pub supplementary: Vec<u32>,
}

/// What a caller supplies for an initial stack, beyond the checked image and
/// layout. The random bytes are the caller's draw, because only the caller
/// knows its host and its determinism contract.
pub struct StackInputs<'a> {
    /// The filename given to execve, for `AT_EXECFN`.
    pub execfn: &'a [u8],
    /// The argument strings, already checked for embedded NULs.
    pub argv: &'a [&'a str],
    /// The environment strings, already checked for embedded NULs.
    pub envp: &'a [&'a str],
    /// The sixteen bytes `AT_RANDOM` names.
    pub random: [u8; 16],
    /// The launcher identity, when the run has one. `None` gives the guest
    /// root's IDs, which is what a provider without a launcher identity has
    /// always reported.
    pub identity: Option<&'a ExecIdentity>,
    /// Where the program headers will be, for `AT_PHDR`.
    pub program_headers: u64,
    /// Where the backend maps its vDSO, for `AT_SYSINFO_EHDR`, when it maps
    /// one. The canonical image is x86_64 only, so core can't name an address
    /// for every backend; `None` leaves the entry out, as Linux does without
    /// a vDSO.
    pub vdso: Option<u64>,
}

/// An initial stack that fits, as the bytes from the stack pointer to the
/// stack's top. One construction makes the bytes and the auxiliary vector,
/// so the tool can't be handed a different vector from the guest's.
#[derive(Clone, Debug)]
pub struct PlannedStack {
    pointer: u64,
    bytes: Vec<u8>,
    auxv: Vec<(u64, u64)>,
}

impl PlannedStack {
    /// The 16-byte-aligned stack pointer, with argc at it.
    pub fn pointer(&self) -> u64 {
        self.pointer
    }

    /// The bytes to install at [`PlannedStack::pointer`].
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The auxiliary vector in those bytes, without its `AT_NULL`.
    pub fn auxv(&self) -> &[(u64, u64)] {
        &self.auxv
    }
}

const AT_NULL: u64 = 0;
const AT_PHDR: u64 = 3;
const AT_PHENT: u64 = 4;
const AT_PHNUM: u64 = 5;
const AT_PAGESZ: u64 = 6;
const AT_BASE: u64 = 7;
const AT_ENTRY: u64 = 9;
const AT_UID: u64 = 11;
const AT_EUID: u64 = 12;
const AT_GID: u64 = 13;
const AT_EGID: u64 = 14;
const AT_CLKTCK: u64 = 17;
const AT_SECURE: u64 = 23;
const AT_RANDOM: u64 = 25;
const AT_EXECFN: u64 = 31;
// Linux x86-64 reports USER_HZ through AT_CLKTCK. This ABI value is
// independent of the kernel's internal CONFIG_HZ scheduler frequency.
const CLOCK_TICKS_PER_SECOND: u64 = 100;
// Points at the base of the in-guest vDSO ELF image. glibc's dynamic linker
// reads the vDSO's kernel-version ELF note through this entry during startup
// (`_dl_discover_osversion`); without it glibc falls back to a `uname(2)`
// syscall, which diverges the guest's startup syscall stream from the native
// path and breaks cross-backend syscall-count parity.
const AT_SYSINFO_EHDR: u64 = 33;
const AT_FLAGS: u64 = 8;
const AT_PLATFORM: u64 = 15;
const AT_HWCAP: u64 = 16;
const AT_HWCAP2: u64 = 26;
/// The string `AT_PLATFORM` names: `ELF_PLATFORM` of every x86_64 kernel.
const GUEST_PLATFORM: &[u8] = b"x86_64";

/// The checked range of the main image's program-header table, for a loader
/// that copies it to `limit` bytes of its own. Linux itself has no such
/// page limit, so the limit and its diagnostic name the backend's choice.
pub fn checked_program_headers(
    image: &[u8],
    elf: &ImagePlan,
    limit: usize,
) -> Result<std::ops::Range<usize>> {
    let start = usize::try_from(elf.program_header_offset())
        .map_err(|_| unsupported("program-header offset is too large"))?;
    let size = usize::from(elf.program_header_size())
        .checked_mul(elf.program_header_count())
        .ok_or_else(|| unsupported("program-header size overflow"))?;
    if size > limit {
        return Err(unsupported(format!(
            "the main image's program-header table of {size} bytes exceeds the one page \
             ({limit} bytes) this loader copies it to for AT_PHDR, a limit of this \
             backend's own"
        )));
    }
    let end = start
        .checked_add(size)
        .ok_or_else(|| unsupported("program-header range overflow"))?;
    if image.get(start..end).is_none() {
        return Err(unsupported("program-header table extends past the image"));
    }
    Ok(start..end)
}

/// Builds Linux's initial stack for a checked layout, or refuses once when
/// it can't fit. Sizes come first, so an oversized argument list is refused
/// before the plan allocates its bytes.
///
/// The layout follows fs/exec.c and `create_elf_tables` with address
/// randomization off: from the stack's top down, an 8-byte NULL, the exec
/// filename, the envp and argv strings, then below `argv[0]` rounded down to
/// 16 bytes the platform string, the random bytes, and the aligned pointer
/// arrays and auxiliary vector. Entries that describe the CPU or kernel
/// carry [`crate::canonical_auxv_value`], so they don't depend on the host.
/// Callers run `check_host_minsigstksz` first, since the canonical
/// `AT_MINSIGSTKSZ` here is only honest on a host that agrees with it.
pub fn plan_initial_stack(
    elf: &ImagePlan,
    layout: &ExecLayout,
    inputs: &StackInputs<'_>,
) -> Result<PlannedStack> {
    let stack = layout.stack();
    let top = stack.end;
    let string_len = |bytes: &[u8]| bytes.len() as u64 + 1;
    let mut cursor = top.checked_sub(8).ok_or(ExecImageError::StackTooSmall)?;
    let place = |cursor: &mut u64, bytes: &[u8]| -> Result<u64> {
        *cursor = cursor
            .checked_sub(string_len(bytes))
            .ok_or(ExecImageError::StackTooSmall)?;
        Ok(*cursor)
    };
    let execfn = place(&mut cursor, inputs.execfn)?;
    let mut env = vec![0; inputs.envp.len()];
    for (index, entry) in inputs.envp.iter().enumerate().rev() {
        env[index] = place(&mut cursor, entry.as_bytes())?;
    }
    let mut args = vec![0; inputs.argv.len()];
    for (index, arg) in inputs.argv.iter().enumerate().rev() {
        args[index] = place(&mut cursor, arg.as_bytes())?;
    }
    cursor &= !0xf;
    let platform = place(&mut cursor, GUEST_PLATFORM)?;
    cursor = cursor
        .checked_sub(16)
        .ok_or(ExecImageError::StackTooSmall)?;
    let random = cursor;
    let (user, group) = inputs
        .identity
        .map(|identity| (u64::from(identity.user), u64::from(identity.group)))
        .unwrap_or((0, 0));
    let canonical = |key| {
        crate::canonical_auxv_value(key)
            .unwrap_or_else(|| panic!("auxv entry {key} has no canonical value"))
    };
    let mut auxv = Vec::new();
    if let Some(vdso) = inputs.vdso {
        auxv.push((AT_SYSINFO_EHDR, vdso));
    }
    auxv.extend([
        (crate::AT_MINSIGSTKSZ, canonical(crate::AT_MINSIGSTKSZ)),
        (AT_HWCAP, canonical(AT_HWCAP)),
        (AT_PAGESZ, PAGE_SIZE),
        (AT_CLKTCK, CLOCK_TICKS_PER_SECOND),
        (AT_PHDR, inputs.program_headers),
        (AT_PHENT, u64::from(elf.program_header_size())),
        (AT_PHNUM, elf.program_header_count() as u64),
        (AT_BASE, layout.at_base()),
        (AT_FLAGS, 0),
        (AT_ENTRY, layout.main().entry()),
        (AT_UID, user),
        (AT_EUID, user),
        (AT_GID, group),
        (AT_EGID, group),
        (AT_SECURE, 0),
        (AT_RANDOM, random),
        (AT_HWCAP2, canonical(AT_HWCAP2)),
        (AT_EXECFN, execfn),
        (AT_PLATFORM, platform),
        (
            crate::AT_RSEQ_FEATURE_SIZE,
            canonical(crate::AT_RSEQ_FEATURE_SIZE),
        ),
        (crate::AT_RSEQ_ALIGN, canonical(crate::AT_RSEQ_ALIGN)),
    ]);
    let words = 1 + args.len() + 1 + env.len() + 1 + (auxv.len() + 1) * 2;
    cursor = cursor
        .checked_sub(words as u64 * 8)
        .ok_or(ExecImageError::StackTooSmall)?
        & !0xf;
    if cursor < stack.start {
        return Err(ExecImageError::StackTooSmall);
    }
    let pointer = cursor;
    let mut bytes = vec![0; (top - pointer) as usize];
    let mut write = |address: u64, data: &[u8]| {
        let start = (address - pointer) as usize;
        bytes[start..start + data.len()].copy_from_slice(data);
    };
    write(execfn, inputs.execfn);
    for (address, entry) in env.iter().zip(inputs.envp) {
        write(*address, entry.as_bytes());
    }
    for (address, arg) in args.iter().zip(inputs.argv) {
        write(*address, arg.as_bytes());
    }
    write(platform, GUEST_PLATFORM);
    write(random, &inputs.random);
    let mut words: Vec<u64> = Vec::new();
    words.push(args.len() as u64);
    words.extend_from_slice(&args);
    words.push(0);
    words.extend_from_slice(&env);
    words.push(0);
    for (key, value) in &auxv {
        words.extend_from_slice(&[*key, *value]);
    }
    words.extend_from_slice(&[AT_NULL, 0]);
    let mut image = Vec::with_capacity(words.len() * 8);
    for word in words {
        image.extend_from_slice(&word.to_le_bytes());
    }
    write(pointer, &image);
    Ok(PlannedStack {
        pointer,
        bytes,
        auxv,
    })
}

fn align_up(value: u64, alignment: u64) -> Result<u64> {
    value
        .checked_add(alignment - 1)
        .map(|value| value & !(alignment - 1))
        .ok_or_else(|| unsupported("address alignment overflow"))
}

/// An image's ELF header, whose program-header table hasn't been read yet.
///
/// A caller that holds the file rather than its bytes reads the first
/// [`Self::BYTES`], then [`Self::program_header_table`], and never the rest
/// of a file that can be very large. [`plan_image`] takes the same two steps
/// over an image already in memory, so both answer alike.
#[derive(Clone, Copy, Debug)]
pub struct ImageHeader {
    header: Header,
    context: Ctx,
}

impl ImageHeader {
    /// How many of a file's first bytes [`Self::parse`] reads.
    pub const BYTES: usize = 64;

    /// Checks the ELF header at the start of `head` and the shape of the
    /// program-header table it describes.
    ///
    /// The table is accepted, as Linux accepts it, only with 56-byte entries,
    /// and only when it is not empty and at most 64 KiB long.
    pub fn parse(head: &[u8]) -> Result<Self> {
        let header = Elf::parse_header(head)?;
        let count = usize::from(header.e_phnum);
        if usize::from(header.e_phentsize) != ELF64_PROGRAM_HEADER_SIZE
            || count == 0
            || count * ELF64_PROGRAM_HEADER_SIZE > MAX_PROGRAM_HEADER_TABLE
        {
            return Err(unsupported(format!(
                "program header table of {count} entries of {} bytes: Linux loads only \
                 {ELF64_PROGRAM_HEADER_SIZE}-byte entries, at least one and at most \
                 {MAX_PROGRAM_HEADER_TABLE} bytes of them",
                header.e_phentsize
            )));
        }
        let context = Ctx::new(header.container()?, header.endianness()?);
        Ok(Self { header, context })
    }

    /// Where the program-header table starts in the file, and its length.
    pub fn program_header_table(&self) -> (u64, usize) {
        (
            self.header.e_phoff,
            usize::from(self.header.e_phnum) * ELF64_PROGRAM_HEADER_SIZE,
        )
    }

    /// The program headers in `table`, the bytes that
    /// [`Self::program_header_table`] names, whatever machine the image is
    /// for. [`Self::plan`] also checks that a provider can load them.
    pub fn program_headers(&self, table: &[u8]) -> Result<Vec<ProgramHeader>> {
        let headers = goblin::elf::program_header::ProgramHeader::parse(
            table,
            0,
            usize::from(self.header.e_phnum),
            self.context,
        )?;
        let copied = headers.iter().map(|header| ProgramHeader {
            p_type: header.p_type,
            p_flags: header.p_flags,
            p_offset: header.p_offset,
            p_vaddr: header.p_vaddr,
            p_filesz: header.p_filesz,
            p_memsz: header.p_memsz,
            p_align: header.p_align,
        });
        Ok(copied.collect())
    }

    /// Checks the header and `table`, the bytes that
    /// [`Self::program_header_table`] names, as an image of this `kind`.
    pub fn plan(&self, table: &[u8], kind: ImageKind) -> Result<ImagePlan> {
        let header = &self.header;
        let program_headers = self.program_headers(table)?;
        if header.e_ident[EI_CLASS] != ELFCLASS64
            || header.e_ident[EI_DATA] != ELFDATA2LSB
            || header.e_machine != EM_X86_64
        {
            return Err(unsupported("expected a little-endian ELF64 x86-64 image"));
        }
        if header.e_type != ET_EXEC && header.e_type != ET_DYN {
            return Err(unsupported("only ET_EXEC and ET_DYN images are supported"));
        }
        if kind == ImageKind::Interpreter
            && program_headers
                .iter()
                .any(|header| header.p_type == PT_INTERP)
        {
            return Err(unsupported("nested PT_INTERP is not supported"));
        }
        if !program_headers
            .iter()
            .any(|header| header.p_type == PT_LOAD)
        {
            return Err(unsupported("image contains no PT_LOAD segments"));
        }
        Ok(ImagePlan {
            image_type: header.e_type,
            entry: header.e_entry,
            program_header_offset: header.e_phoff,
            program_header_size: header.e_phentsize,
            program_headers,
        })
    }
}

/// Checks `image`'s ELF header and program headers, and nothing else.
///
/// Linux's ELF loader reads exactly these, and never a section header or a
/// string table (`load_elf_binary` and `load_elf_phdrs`, fs/binfmt_elf.c). A
/// full parse would also build the section-header table and an index of every
/// string table, both sized by the file and allocated infallibly, so a host
/// short of memory would abort the process rather than refuse the exec. This
/// parse allocates only the program-header table, whose size
/// [`ImageHeader::parse`] bounds.
pub fn plan_image(image: &[u8], kind: ImageKind) -> Result<ImagePlan> {
    let header = ImageHeader::parse(image)?;
    let (offset, length) = header.program_header_table();
    let table = usize::try_from(offset)
        .ok()
        .and_then(|start| image.get(start..start.checked_add(length)?))
        .ok_or(goblin::error::Error::BufferTooShort(
            length / ELF64_PROGRAM_HEADER_SIZE,
            "program headers",
        ))?;
    header.plan(table, kind)
}

/// How much of a file Linux reads to recognize its format, and so the most of
/// a `#!` line it reads (`BINPRM_BUF_SIZE`, include/uapi/linux/binfmts.h).
pub const BINPRM_BUF_SIZE: usize = 256;

/// The most `#!` lines Linux follows for one exec (`exec_binprm`, fs/exec.c).
/// It answers ELOOP for one more, but only once it has read that line and
/// opened the interpreter the line names, so their own errnos come first.
pub const MAX_SCRIPT_LEVELS: usize = 5;

/// A `#!` line that names no interpreter, or one that Linux's 256-byte buffer
/// cuts off. Linux answers the exec with ENOEXEC.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("script shebang has no interpreter, or one Linux's 256-byte buffer cuts off")]
pub struct ScriptLineError;

/// A `#!` line as Linux's script loader reads it: the interpreter's path and
/// at most one optional argument.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScriptLine {
    /// The interpreter's path, byte for byte.
    pub interpreter: Vec<u8>,
    /// The rest of the line after the interpreter, if any: one argument,
    /// whatever spaces it holds.
    pub argument: Option<Vec<u8>>,
}

/// `image`'s `#!` line read exactly as Linux's `load_script` reads it
/// (fs/binfmt_script.c): from the first [`BINPRM_BUF_SIZE`] bytes only, the
/// interpreter's path up to the first space, tab or NUL after any leading
/// spaces and tabs, then at most one optional argument, the rest of the line
/// with leading and trailing spaces and tabs removed, never split. A line
/// that the buffer cuts off keeps its interpreter only if a space, tab or NUL
/// follows the interpreter within the buffer; the argument is then cut at the
/// buffer's last byte. `Ok(None)` for an image that does not start with
/// `#!`; an error, Linux's ENOEXEC, for a line with no interpreter or one the
/// buffer cuts off. Both fields are at most 253 bytes, so nothing here grows
/// with the file.
pub fn parse_script_line(image: &[u8]) -> std::result::Result<Option<ScriptLine>, ScriptLineError> {
    // bprm->buf: the file's first BINPRM_BUF_SIZE bytes, zero-padded.
    let mut buf = [0_u8; BINPRM_BUF_SIZE];
    let length = image.len().min(BINPRM_BUF_SIZE);
    buf[..length].copy_from_slice(&image[..length]);
    if buf[0] != b'#' || buf[1] != b'!' {
        return Ok(None);
    }
    let spacetab = |byte: u8| byte == b' ' || byte == b'\t';
    let next_non_spacetab =
        |buf: &[u8], first: usize, last: usize| (first..=last).find(|&at| !spacetab(buf[at]));
    let next_terminator = |buf: &[u8], first: usize, last: usize| {
        (first..=last).find(|&at| spacetab(buf[at]) || buf[at] == 0)
    };
    let buf_end = BINPRM_BUF_SIZE - 1;
    // strnchr(buf, BINPRM_BUF_SIZE, '\n'): it stops at a NUL.
    let newline = buf
        .iter()
        .take_while(|&&byte| byte != 0)
        .position(|&byte| byte == b'\n');
    let mut end = match newline {
        Some(newline) => newline,
        None => {
            // Entirely spaces and tabs, or an interpreter the buffer cuts off.
            let first = next_non_spacetab(&buf, 2, buf_end).ok_or(ScriptLineError)?;
            next_terminator(&buf, first, buf_end).ok_or(ScriptLineError)?;
            buf_end
        }
    };
    // buf[1] is '!', so this stops at 2 at the latest.
    while spacetab(buf[end - 1]) {
        end -= 1;
    }
    let name = next_non_spacetab(&buf, 2, end)
        .filter(|&name| name != end)
        .ok_or(ScriptLineError)?;
    let separator = next_terminator(&buf, name, end);
    let argument = separator
        .filter(|&separator| buf[separator] != 0)
        .and_then(|separator| next_non_spacetab(&buf, separator, end));
    buf[end] = 0;
    if let (Some(_), Some(separator)) = (argument, separator) {
        buf[separator] = 0;
    }
    let c_string = |at: usize| {
        let end = buf[at..]
            .iter()
            .position(|&byte| byte == 0)
            .map_or(buf.len(), |length| at + length);
        buf[at..end].to_vec()
    };
    Ok(Some(ScriptLine {
        interpreter: c_string(name),
        argument: argument.map(c_string),
    }))
}

/// Why [`follow_script_lines`] reached no program.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScriptFailure<E> {
    /// The scripts themselves break Linux's rules, which answer the exec with
    /// this errno: ENOEXEC for a line [`parse_script_line`] can't use, ELOOP
    /// for more than [`MAX_SCRIPT_LEVELS`] of them.
    Rule(Errno),
    /// The backend could not read a file or open an interpreter.
    Backend(E),
}

/// The program that an exec of `file` runs, as Linux finds it (`exec_binprm`
/// and `load_script`): `file` itself, or where it starts with a `#!` line, the
/// interpreter the line names, which may be a script in turn.
///
/// `read_head` reads a file's first bytes into the buffer and returns how many
/// there are. `open` opens the interpreter that a line names, as an exec
/// opens a program: a file that isn't regular, or that the caller may not
/// execute, is EACCES. It runs once per line, in order, so a backend that
/// passes the arguments itself changes them there ([`interpreter_arguments`]).
pub fn follow_script_lines<F, E>(
    mut file: F,
    mut read_head: impl FnMut(&F, &mut [u8; BINPRM_BUF_SIZE]) -> std::result::Result<usize, E>,
    mut open: impl FnMut(ScriptLine) -> std::result::Result<F, E>,
) -> std::result::Result<F, ScriptFailure<E>> {
    let mut levels = 0;
    loop {
        let mut head = [0; BINPRM_BUF_SIZE];
        let length = read_head(&file, &mut head).map_err(ScriptFailure::Backend)?;
        let line = parse_script_line(&head[..length.min(BINPRM_BUF_SIZE)])
            .map_err(|ScriptLineError| ScriptFailure::Rule(Errno::ENOEXEC))?;
        let Some(line) = line else {
            return Ok(file);
        };
        file = open(line).map_err(ScriptFailure::Backend)?;
        levels += 1;
        if levels > MAX_SCRIPT_LEVELS {
            return Err(ScriptFailure::Rule(Errno::ELOOP));
        }
    }
}

/// The arguments of a script's interpreter, made from the script's own `argv`.
/// Linux (`load_script`) puts these in the place of the first one: the
/// interpreter and its `argument`, as the script's line has them, and `script`,
/// the name that the script was run by. An exec without arguments gets them too.
pub fn interpreter_arguments<T>(
    argv: Vec<T>,
    interpreter: T,
    argument: Option<T>,
    script: T,
) -> std::result::Result<Vec<T>, std::collections::TryReserveError> {
    let mut arguments = Vec::new();
    arguments.try_reserve_exact(argv.len().max(1) + 2)?;
    arguments.push(interpreter);
    arguments.extend(argument);
    arguments.push(script);
    arguments.extend(argv.into_iter().skip(1));
    Ok(arguments)
}

/// The room that Linux leaves for the strings of an exec: the file name, the
/// arguments and the environment (`bprm_stack_limits` and `copy_strings` in
/// fs/exec.c). An exec that needs more fails with E2BIG.
///
/// One argument or environment string takes at most [`Self::LONGEST`] bytes.
/// All strings, and 8 bytes for each pointer to an argument or environment
/// string, take at most [`Self::total`]. Each string counts its NUL.
#[derive(Debug)]
pub struct StringRoom(usize);

impl StringRoom {
    /// The longest string (MAX_ARG_STRLEN).
    pub const LONGEST: usize = 128 * 1024;

    /// A quarter of the soft stack limit, between 128 KiB and 6 MiB.
    pub fn total(stack_limit: u64) -> usize {
        (stack_limit / 4).clamp(128 << 10, 6 << 20) as usize
    }

    /// What an exec of `filename` with `argc` arguments and `envc` environment
    /// strings leaves for those strings. One without arguments gets an empty
    /// one, which is taken here.
    pub fn new(
        stack_limit: u64,
        filename: &[u8],
        argc: usize,
        envc: usize,
    ) -> std::result::Result<Self, Errno> {
        let pointers = argc.max(1).saturating_add(envc).saturating_mul(8);
        Self::total(stack_limit)
            .checked_sub(pointers)
            .and_then(|room| room.checked_sub(filename.len() + 1 + usize::from(argc == 0)))
            .map(Self)
            .ok_or(Errno::E2BIG)
    }

    /// The most bytes that the next string can take, its NUL included.
    pub fn next(&self) -> usize {
        self.0.min(Self::LONGEST)
    }

    /// Takes the room for a string of `length` bytes without its NUL.
    pub fn take(&mut self, length: usize) -> std::result::Result<(), Errno> {
        if length >= self.next() {
            return Err(Errno::E2BIG);
        }
        self.0 -= length + 1;
        Ok(())
    }

    /// Exchanges the first argument, of `first` bytes, for what the exec of
    /// the script named `script` passes instead: that name, the argument on
    /// its `line` and the interpreter (`load_script`).
    pub fn take_script(
        &mut self,
        first: usize,
        script: &[u8],
        line: &ScriptLine,
    ) -> std::result::Result<(), Errno> {
        self.0 += first + 1;
        self.take(script.len())?;
        if let Some(argument) = &line.argument {
            self.take(argument.len())?;
        }
        self.take(line.interpreter.len())
    }
}

#[cfg(test)]
mod tests {
    use goblin::elf::program_header::PT_PHDR;

    use super::*;

    const LOAD: u64 = 0x20_0000;

    /// Follows `file` through `files`, each a name and its contents. Returns
    /// the program's contents and the names opened on the way; a name that
    /// isn't there fails as ENOENT.
    fn follow<'a>(
        files: &'a [(&str, &str)],
        file: &'a str,
    ) -> (
        std::result::Result<&'a str, ScriptFailure<Errno>>,
        Vec<String>,
    ) {
        let mut opened = Vec::new();
        let program = follow_script_lines(
            file,
            |file, head| {
                let length = file.len().min(head.len());
                head[..length].copy_from_slice(&file.as_bytes()[..length]);
                Ok(length)
            },
            |line| {
                let name = String::from_utf8(line.interpreter).unwrap();
                let found = files.iter().find(|(known, _)| *known == name);
                opened.push(name);
                found.map(|(_, contents)| *contents).ok_or(Errno::ENOENT)
            },
        );
        (program, opened)
    }

    #[test]
    fn script_lines_are_followed_to_the_program_or_linuxs_errno() {
        let chain = [
            ("/1", "#!/2"),
            ("/2", "#! /3 -x"),
            ("/3", "#!/4"),
            ("/4", "#!/5"),
            ("/5", "program"),
            ("/empty", ""),
            ("/bad", "#!  \n"),
        ];
        let names = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        let all = names(&["/1", "/2", "/3", "/4", "/5"]);
        // A program is its own, and an empty file is for the format check.
        assert_eq!(follow(&chain, "program"), (Ok("program"), names(&[])));
        assert_eq!(follow(&chain, "#!/empty"), (Ok(""), names(&["/empty"])));
        // Five lines are followed, as far as Linux goes.
        assert_eq!(follow(&chain, "#!/1"), (Ok("program"), all));
        // A sixth is ELOOP, once the interpreter it names has been opened.
        let (program, opened) = follow(&[("/1", "#!/1")], "#!/1");
        assert_eq!(program, Err(ScriptFailure::Rule(Errno::ELOOP)));
        assert_eq!(opened.len(), MAX_SCRIPT_LEVELS + 1);
        let six = [
            ("/1", "#!/2"),
            ("/2", "#!/3"),
            ("/3", "#!/4"),
            ("/4", "#!/5"),
            ("/5", "#!/missing"),
        ];
        let missing = Err(ScriptFailure::Backend(Errno::ENOENT));
        assert_eq!(follow(&six, "#!/1").0, missing);
        // A line that names no interpreter opens nothing more.
        let bad = Err(ScriptFailure::Rule(Errno::ENOEXEC));
        assert_eq!(follow(&chain, "#!/bad"), (bad, names(&["/bad"])));
    }

    /// Parses `image`'s `#!` line as UTF-8, for the assertions below.
    fn script_line(
        image: &[u8],
    ) -> std::result::Result<Option<(String, Option<String>)>, ScriptLineError> {
        parse_script_line(image).map(|line| {
            line.map(|line| {
                (
                    String::from_utf8(line.interpreter).unwrap(),
                    line.argument
                        .map(|argument| String::from_utf8(argument).unwrap()),
                )
            })
        })
    }

    /// A `#!` line is read as Linux's `load_script` reads it
    /// (fs/binfmt_script.c): the interpreter, then at most one optional
    /// argument, the rest of the line, never split; only the first 256 bytes
    /// count.
    #[test]
    fn a_script_line_is_read_as_linux_reads_it() {
        let some = |interpreter: &str, argument: Option<&str>| {
            Ok(Some((interpreter.to_owned(), argument.map(str::to_owned))))
        };
        assert_eq!(script_line(b"\x7fELF"), Ok(None));
        assert_eq!(script_line(b"#"), Ok(None));
        assert_eq!(script_line(b"#!/bin/sh\n"), some("/bin/sh", None));
        // One argument, trimmed of spaces and tabs at both ends, whatever it
        // holds in between.
        assert_eq!(
            script_line(b"#! \t/bin/sh -e  -x \t\nexit 1\n"),
            some("/bin/sh", Some("-e  -x"))
        );
        assert_eq!(
            script_line(b"#!/usr/bin/env -S python3 -u\n"),
            some("/usr/bin/env", Some("-S python3 -u"))
        );
        // A carriage return is part of the line.
        assert_eq!(script_line(b"#!/bin/sh\r\n"), some("/bin/sh\r", None));
        assert_eq!(
            script_line(b"#!/bin/sh -e\r\n"),
            some("/bin/sh", Some("-e\r"))
        );
        // A NUL ends the interpreter, and the line has no argument.
        assert_eq!(script_line(b"#!/bin/sh\0 -e\n"), some("/bin/sh", None));
        // A file shorter than the buffer ends at its zero padding.
        assert_eq!(script_line(b"#!/bin/sh"), some("/bin/sh", None));
        assert_eq!(script_line(b"#!/bin/sh -x"), some("/bin/sh", Some("-x")));
        // No interpreter.
        assert_eq!(script_line(b"#!\n"), Err(ScriptLineError));
        assert_eq!(script_line(b"#!  \t \n"), Err(ScriptLineError));
        assert_eq!(
            script_line(" ".repeat(300).replacen("  ", "#!", 1).as_bytes()),
            Err(ScriptLineError)
        );
        // A long line's argument is cut at the buffer's last byte...
        let long = format!("#!/bin/echo {}\n", "x ".repeat(200));
        assert_eq!(
            script_line(long.as_bytes()),
            some("/bin/echo", Some(long[12..BINPRM_BUF_SIZE - 1].trim_end()))
        );
        // ...and an interpreter that the buffer cuts off is refused.
        assert_eq!(
            script_line(format!("#!/{}\n", "a".repeat(300)).as_bytes()),
            Err(ScriptLineError)
        );
    }

    fn test_elf() -> Vec<u8> {
        let mut image = vec![0; 0x1001];
        image[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        image[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        image[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
        image[20..24].copy_from_slice(&1_u32.to_le_bytes());
        image[24..32].copy_from_slice(&LOAD.to_le_bytes());
        image[32..40].copy_from_slice(&64_u64.to_le_bytes());
        image[52..54].copy_from_slice(&64_u16.to_le_bytes());
        image[54..56].copy_from_slice(&56_u16.to_le_bytes());
        image[56..58].copy_from_slice(&1_u16.to_le_bytes());
        image[64..68].copy_from_slice(&PT_LOAD.to_le_bytes());
        image[68..72].copy_from_slice(&5_u32.to_le_bytes());
        image[72..80].copy_from_slice(&0x1000_u64.to_le_bytes());
        image[80..88].copy_from_slice(&LOAD.to_le_bytes());
        image[88..96].copy_from_slice(&LOAD.to_le_bytes());
        image[96..104].copy_from_slice(&1_u64.to_le_bytes());
        image[104..112].copy_from_slice(&0x2000_u64.to_le_bytes());
        image[112..120].copy_from_slice(&0x1000_u64.to_le_bytes());
        image[0x1000] = 0xf4;
        image
    }

    fn put16(image: &mut [u8], offset: usize, value: u16) {
        image[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put32(image: &mut [u8], offset: usize, value: u32) {
        image[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put64(image: &mut [u8], offset: usize, value: u64) {
        image[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    /// Adds program header `index` to `image` and counts it in the header.
    /// `test_elf` leaves room for several before its code at 0x1000.
    #[allow(clippy::too_many_arguments)]
    fn add_header(
        image: &mut [u8],
        index: usize,
        p_type: u32,
        flags: u32,
        offset: u64,
        vaddr: u64,
        filesz: u64,
        memsz: u64,
    ) {
        let base = 64 + index * 56;
        put32(image, base, p_type);
        put32(image, base + 4, flags);
        put64(image, base + 8, offset);
        put64(image, base + 16, vaddr);
        put64(image, base + 24, vaddr);
        put64(image, base + 32, filesz);
        put64(image, base + 40, memsz);
        put64(image, base + 48, 0x1000);
        put16(image, 56, (index + 1) as u16);
    }

    /// A script's arguments become its interpreter's. Only the first one goes.
    #[test]
    fn an_interpreter_gets_the_scripts_name_in_place_of_its_first_argument() {
        let arguments = |argv: &[&'static str], argument| {
            interpreter_arguments(argv.to_vec(), "/bin/sh", argument, "./script").unwrap()
        };
        let all = ["/bin/sh", "-e -u", "./script"];
        assert_eq!(arguments(&[], Some("-e -u")), all);
        assert_eq!(arguments(&["name"], Some("-e -u")), all);
        assert_eq!(arguments(&["name"], None), ["/bin/sh", "./script"]);
        assert_eq!(
            arguments(&["name", "one", "two"], Some("-e -u")),
            ["/bin/sh", "-e -u", "./script", "one", "two"]
        );
    }

    /// A position-independent image naming an interpreter, with a `PT_PHDR`
    /// and two `PT_GNU_STACK` headers whose last one asks for an executable
    /// stack. The interpreter path sits at 0x1100.
    fn pie_with_interpreter() -> Vec<u8> {
        let mut image = test_elf();
        image.resize(0x1200, 0);
        put16(&mut image, 16, ET_DYN);
        let path = b"/lib/ld.so\0";
        image[0x1100..0x1100 + path.len()].copy_from_slice(path);
        add_header(
            &mut image,
            1,
            PT_INTERP,
            4,
            0x1100,
            0,
            path.len() as u64,
            path.len() as u64,
        );
        add_header(&mut image, 2, PT_PHDR, 4, 64, LOAD + 64, 280, 280);
        add_header(&mut image, 3, PT_GNU_STACK, 6, 0, 0, 0, 0);
        add_header(&mut image, 4, PT_GNU_STACK, 7, 0, 0, 0, 0);
        image
    }

    fn refused<T: std::fmt::Debug>(result: Result<T>, expected: &str, name: &str) {
        let error = result.expect_err(name);
        assert!(
            matches!(&error, ExecImageError::Unsupported(message) if message == expected),
            "{name}: {error}"
        );
    }

    #[test]
    fn exec_strings_have_linux_room() {
        for (stack, total) in [
            (0, 128 << 10),
            (512 << 10, 128 << 10),
            (1 << 20, 256 << 10),
            (8 << 20, 2 << 20),
            (24 << 20, 6 << 20),
            (u64::MAX, 6 << 20),
        ] {
            assert_eq!(StringRoom::total(stack), total, "{stack}");
        }
        let stack = 1 << 20; // 262144 bytes in all.
        let new = |name: &[u8], argc, envc| StringRoom::new(stack, name, argc, envc);
        // The name's 4 bytes and 3 pointers, then two strings that take the rest.
        let mut room = new(b"abc", 2, 1).unwrap();
        assert_eq!(room.next(), 131_072);
        assert_eq!(room.take(131_072), Err(Errno::E2BIG));
        assert_eq!(room.take(131_071), Ok(()));
        assert_eq!(room.next(), 262_144 - 4 - 24 - 131_072);
        assert_eq!(room.take(131_044), Err(Errno::E2BIG));
        assert_eq!(room.take(131_043), Ok(()));
        assert_eq!(room.take(0), Err(Errno::E2BIG));
        // No arguments count as an empty one.
        let mut one = new(b"", 1, 1).unwrap();
        one.take(0).unwrap();
        assert_eq!(new(b"", 0, 1).unwrap().0, one.0);
        // A script's line: "/s", "-x" and "/i" for an argument of 4 bytes.
        let line = || parse_script_line(b"#!/i -x\n").unwrap().unwrap();
        for (left, fits) in [(4, true), (3, false)] {
            let mut room = StringRoom(left);
            assert_eq!(room.take_script(4, b"/s", &line()).is_ok(), fits);
        }
        let mut room = StringRoom(1);
        let bare = parse_script_line(b"#!/i\n").unwrap().unwrap();
        assert_eq!(room.take_script(4, b"/s", &bare), Ok(()));
        assert_eq!(room.0, 0);
        // Pointers alone can be too many.
        assert!(new(b"", 32_767, 0).is_ok());
        assert_eq!(new(b"", 32_768, 0).unwrap_err(), Errno::E2BIG);
        assert_eq!(new(b"", usize::MAX, 1).unwrap_err(), Errno::E2BIG);
    }

    #[test]
    fn a_static_image_plans_and_relocates() {
        let image = test_elf();
        let plan = plan_image(&image, ImageKind::Main).unwrap();
        assert!(!plan.is_position_independent());
        assert_eq!(plan.entry(), LOAD);
        assert_eq!(plan.program_header_count(), 1);
        assert_eq!(plan.program_header_offset(), 64);
        assert_eq!(plan.program_header_size(), 56);
        assert_eq!(plan.program_headers()[0].p_type, PT_LOAD);
        assert_eq!(plan.program_headers_vaddr(), None);
        assert!(!plan.stack_executable());
        assert_eq!(plan.load_span().unwrap(), (LOAD, LOAD + 0x2000));
        assert_eq!(plan.interpreter_path(&image).unwrap(), None);
        let placed = plan.relocate(&image, &|a| Some(a), 0x1_0000).unwrap();
        assert_eq!(placed.entry(), LOAD);
        assert_eq!(placed.image_end(), LOAD + 0x2000);
        assert_eq!(placed.segments().len(), 1);
        assert_eq!(placed.segments()[0].header().p_vaddr, LOAD);
        assert_eq!(placed.segments()[0].start(), LOAD);
        assert_eq!(placed.segments()[0].end(), LOAD + 0x2000);
        assert_eq!(placed.segments()[0].file_range(), 0x1000..0x1001);
        assert_eq!(placed.segments()[0].zero_len(), 0x1fff);
    }

    #[test]
    fn a_position_independent_image_names_its_interpreter() {
        let image = pie_with_interpreter();
        let plan = plan_image(&image, ImageKind::Main).unwrap();
        assert!(plan.is_position_independent());
        assert_eq!(
            plan.interpreter_path(&image).unwrap().as_deref(),
            Some("/lib/ld.so")
        );
        // Its PT_LOAD doesn't hold the table, so the PT_PHDR it names loses.
        assert_eq!(plan.program_headers_vaddr(), None);
        // Linux takes the last PT_GNU_STACK header's PF_X.
        assert!(plan.stack_executable());
        let placed = plan
            .relocate(&image, &|a| a.checked_add(0x100_0000), 0x1_0000)
            .unwrap();
        assert_eq!(placed.entry(), LOAD + 0x100_0000);
        assert_eq!(placed.segments()[0].start(), LOAD + 0x100_0000);
        // The same image isn't an interpreter: it names one of its own.
        refused(
            plan_image(&image, ImageKind::Interpreter),
            "nested PT_INTERP is not supported",
            "nested interpreter",
        );
    }

    #[test]
    fn at_phdr_comes_from_the_load_that_holds_the_table() {
        // No PT_PHDR: the load covering the table gives the address, and a
        // later load that also covers it wins.
        let mut image = test_elf();
        put64(&mut image, 72, 0);
        put64(&mut image, 96, 0x1001);
        let plan = plan_image(&image, ImageKind::Main).unwrap();
        assert_eq!(plan.program_headers_vaddr(), Some(LOAD + 64));
        add_header(&mut image, 1, PT_LOAD, 4, 0, LOAD + 0x1_0000, 0x1001, 0x2000);
        let plan = plan_image(&image, ImageKind::Main).unwrap();
        assert_eq!(plan.program_headers_vaddr(), Some(LOAD + 0x1_0000 + 64));
        // A PT_PHDR that disagrees can't move it.
        add_header(&mut image, 2, PT_PHDR, 4, 64, 0x7000, 280, 280);
        let plan = plan_image(&image, ImageKind::Main).unwrap();
        assert_eq!(plan.program_headers_vaddr(), Some(LOAD + 0x1_0000 + 64));
        // No load holds the table.
        let plan = plan_image(&test_elf(), ImageKind::Main).unwrap();
        assert_eq!(plan.program_headers_vaddr(), None);
        // Through the layout, the load bias applies.
        let mut image = test_elf();
        put64(&mut image, 72, 0);
        put64(&mut image, 96, 0x1001);
        let elf = plan_image(&image, ImageKind::Main).unwrap();
        let main = plan_main_image(
            &image,
            &elf,
            MainPlacement::Identity { bias: 0x10_0000 },
            0x1_0000,
        )
        .unwrap();
        assert_eq!(main.program_headers(), Some(LOAD + 0x10_0000 + 64));
    }

    #[test]
    fn an_interpreter_image_plans_without_an_interpreter() {
        let mut image = test_elf();
        put16(&mut image, 16, ET_DYN);
        let plan = plan_image(&image, ImageKind::Interpreter).unwrap();
        assert!(plan.is_position_independent());
        assert_eq!(plan.interpreter_path(&image).unwrap(), None);
        assert_eq!(plan.load_span().unwrap(), (LOAD, LOAD + 0x2000));
    }

    #[test]
    fn malformed_headers_are_refused_by_name() {
        // A 32-bit class byte changes how every later field reads, so the
        // table bounds refuse it before the class check can name it. That's
        // the answer the loader always gave; the plan keeps it.
        let mut image = test_elf();
        image[4] = 1;
        assert!(
            matches!(
                plan_image(&image, ImageKind::Main),
                Err(ExecImageError::Unsupported(_))
            ),
            "class"
        );
        let mut cases: Vec<(&str, Vec<u8>, &str)> = Vec::new();
        let mut image = test_elf();
        put16(&mut image, 18, 3);
        cases.push((
            "machine",
            image,
            "expected a little-endian ELF64 x86-64 image",
        ));
        let mut image = test_elf();
        put16(&mut image, 16, 1);
        cases.push((
            "type",
            image,
            "only ET_EXEC and ET_DYN images are supported",
        ));
        let mut image = test_elf();
        put32(&mut image, 64, 0);
        cases.push(("no load", image, "image contains no PT_LOAD segments"));
        let mut image = test_elf();
        put16(&mut image, 56, 1171);
        cases.push((
            "table",
            image,
            "program header table of 1171 entries of 56 bytes: Linux loads only \
             56-byte entries, at least one and at most 65536 bytes of them",
        ));
        let mut image = test_elf();
        put16(&mut image, 54, 64);
        cases.push((
            "entry size",
            image,
            "program header table of 1 entries of 64 bytes: Linux loads only \
             56-byte entries, at least one and at most 65536 bytes of them",
        ));
        for (name, image, expected) in cases {
            refused(plan_image(&image, ImageKind::Main), expected, name);
        }
        // Bytes that aren't an ELF header at all keep the parse error, which
        // callers map separately from an unsupported shape.
        assert!(matches!(
            plan_image(b"not an elf image", ImageKind::Main),
            Err(ExecImageError::Parse(_))
        ));
    }

    #[test]
    fn a_bad_interpreter_range_is_refused_by_name() {
        let mut image = pie_with_interpreter();
        put64(&mut image, 128, 0x9000);
        let plan = plan_image(&image, ImageKind::Main).unwrap();
        refused(
            plan.interpreter_path(&image),
            "PT_INTERP extends past the image",
            "interpreter past the image",
        );
        let mut image = pie_with_interpreter();
        image[0x110a] = b'x';
        let plan = plan_image(&image, ImageKind::Main).unwrap();
        refused(
            plan.interpreter_path(&image),
            "PT_INTERP path is not NUL-terminated",
            "interpreter without its NUL",
        );
        let mut image = pie_with_interpreter();
        image[0x1104] = 0;
        let plan = plan_image(&image, ImageKind::Main).unwrap();
        refused(
            plan.interpreter_path(&image),
            "PT_INTERP path contains an embedded NUL",
            "interpreter with an embedded NUL",
        );
    }

    #[test]
    fn segment_checks_run_before_anything_is_written() {
        // Each case would once have failed partway through installation;
        // the plan has to refuse it while nothing exists to undo.
        let mut cases: Vec<(&str, Vec<u8>, &str)> = Vec::new();
        let mut image = test_elf();
        put64(&mut image, 96, 0x3000);
        cases.push((
            "filesz past memsz",
            image,
            "PT_LOAD filesz 0x3000 exceeds memsz 0x2000",
        ));
        let mut image = test_elf();
        put64(&mut image, 72, 0x9000);
        cases.push(("past image", image, "PT_LOAD extends past the ELF image"));
        let mut image = test_elf();
        put64(&mut image, 24, LOAD + 0x9000);
        cases.push((
            "entry outside",
            image,
            "entry point is not inside an executable PT_LOAD segment",
        ));
        let mut image = test_elf();
        put32(&mut image, 68, 4);
        cases.push((
            "entry not executable",
            image,
            "entry point is not inside an executable PT_LOAD segment",
        ));
        let mut image = test_elf();
        // The segment's end is the last address there is, so it can't align
        // up to a page for the installer.
        put64(&mut image, 80, u64::MAX - 0x2000);
        put64(&mut image, 24, u64::MAX - 0x2000);
        cases.push(("alignment overflow", image, "address alignment overflow"));
        // Two faults, a segment apart: the second segment is malformed and
        // the entry point is outside every segment. The segment check runs
        // before the entry check, as it always has.
        let mut image = test_elf();
        add_header(&mut image, 1, PT_LOAD, 5, 0x1000, 0x30_0000, 0x3000, 0x2000);
        put64(&mut image, 24, 0x50_0000);
        cases.push((
            "two faults, segment before entry",
            image,
            "PT_LOAD filesz 0x3000 exceeds memsz 0x2000",
        ));
        for (name, image, expected) in cases {
            let plan = plan_image(&image, ImageKind::Main).unwrap();
            refused(
                plan.relocate(&image, &|a| Some(a), 0x1_0000),
                expected,
                name,
            );
        }

        let image = test_elf();
        let plan = plan_image(&image, ImageKind::Main).unwrap();
        refused(
            plan.relocate(&image, &|_| None, 0),
            "ELF entry point overflow",
            "entry relocation overflow",
        );
        refused(
            plan.relocate(&image, &|a| Some(a), LOAD + 1),
            "PT_LOAD 0x200000..0x202000 overlaps bootstrap memory",
            "reserved memory",
        );
        // The entry point relocates but the segment doesn't.
        let mut image = test_elf();
        put64(&mut image, 24, LOAD + 0x10);
        let plan = plan_image(&image, ImageKind::Main).unwrap();
        refused(
            plan.relocate(&image, &|a| (a != LOAD).then_some(a), 0),
            "PT_LOAD address overflow",
            "segment relocation overflow",
        );
        // A segment placed so its memory runs past the address space.
        let image = test_elf();
        let plan = plan_image(&image, ImageKind::Main).unwrap();
        refused(
            plan.relocate(&image, &|_| Some(u64::MAX - 0xfff), 0),
            "PT_LOAD address overflow",
            "segment end overflow",
        );
        // An empty segment at address zero keeps the loader's historical
        // answer, even with reserved memory above it.
        let mut image = test_elf();
        add_header(&mut image, 1, PT_LOAD, 4, 0, 0, 0, 0);
        let plan = plan_image(&image, ImageKind::Main).unwrap();
        let placed = plan.relocate(&image, &|a| Some(a), 0x1_0000).unwrap();
        assert_eq!(placed.segments().len(), 2);
        assert_eq!(placed.image_end(), LOAD + 0x2000);
    }

    fn dyn_image(vaddr: u64) -> Vec<u8> {
        let mut image = test_elf();
        put16(&mut image, 16, ET_DYN);
        put64(&mut image, 24, vaddr);
        put64(&mut image, 80, vaddr);
        put64(&mut image, 88, vaddr);
        image
    }

    #[test]
    fn a_layout_holds_only_user_addresses() {
        const MMAP: std::ops::Range<u64> = 0x7000_0000_0000..0x7000_1000_0000;
        const STACK: std::ops::Range<u64> = 0x7fff_ff80_0000..0x7fff_ffff_f000;
        let image = test_elf();
        let elf = plan_image(&image, ImageKind::Main).unwrap();
        let main = || {
            plan_main_image(&image, &elf, MainPlacement::Identity { bias: 0 }, 0x1_0000).unwrap()
        };
        assert_eq!(main().end_data(), LOAD + 1);
        assert_eq!(main().start_brk(), LOAD + 0x2000);

        // An interpreter linked above zero sits at the window's top, and
        // AT_BASE is its bias rather than where it starts.
        let interpreter = dyn_image(0x1_0000);
        let interpreter_elf = plan_image(&interpreter, ImageKind::Interpreter).unwrap();
        let layout = finish_exec_layout(
            main(),
            Some((&interpreter, &interpreter_elf)),
            ExecSpace::Window {
                mmap: MMAP,
                identity_end: 0x400_0000,
            },
            STACK,
            0x1_0000,
        )
        .unwrap();
        assert_eq!(layout.entry(), MMAP.end - 0x2000);
        assert_eq!(layout.at_base(), MMAP.end - 0x2000 - 0x1_0000);
        assert_eq!(
            layout.interpreter().unwrap().segments()[0].start(),
            MMAP.end - 0x2000
        );
        assert_eq!(
            layout.reserved_gap(),
            Some(MMAP.end - 0x2000 - VDSO_GAP..MMAP.end - 0x2000)
        );
        assert_eq!(layout.brk_limit(), 0x400_0000);
        assert_eq!(layout.stack(), STACK);

        // Without an interpreter the gap takes the window's top instead.
        let layout = finish_exec_layout(
            main(),
            None,
            ExecSpace::Window {
                mmap: MMAP,
                identity_end: 0x400_0000,
            },
            STACK,
            0x1_0000,
        )
        .unwrap();
        assert_eq!(layout.entry(), LOAD);
        assert_eq!(layout.at_base(), 0);
        assert_eq!(layout.reserved_gap(), Some(MMAP.end - VDSO_GAP..MMAP.end));

        // Identity memory without a window leaves no gap, and the break
        // stops where mappings start.
        let layout = finish_exec_layout(
            main(),
            None,
            ExecSpace::Identity {
                mmap: 0x30_2000..0x30_3000,
            },
            STACK,
            0x1_0000,
        )
        .unwrap();
        assert_eq!(layout.reserved_gap(), None);
        assert_eq!(layout.brk_limit(), 0x30_2000);

        // One linked above where the window can bias it is refused by name.
        let high = dyn_image(0x7000_1000_0000);
        let high_elf = plan_image(&high, ImageKind::Interpreter).unwrap();
        refused(
            finish_exec_layout(
                main(),
                Some((&high, &high_elf)),
                ExecSpace::Window {
                    mmap: MMAP,
                    identity_end: 0x400_0000,
                },
                STACK,
                0x1_0000,
            ),
            "interpreter segments lie above the mmap window",
            "interpreter above the window",
        );

        // A window too small for the interpreter, or for the gap below it,
        // refuses instead of placing either over the memory below it. The
        // caller sizes the window, so this function can't trust its size.
        for (window, expected, name) in [
            (
                0x7000_0000_0000..0x7000_0000_1000,
                "interpreter segments lie above the mmap window",
                "interpreter wider than the window",
            ),
            (
                0x7000_0000_0000..0x7000_0000_4000,
                "no room for the vDSO gap",
                "gap below the window",
            ),
        ] {
            refused(
                finish_exec_layout(
                    main(),
                    Some((&interpreter, &interpreter_elf)),
                    ExecSpace::Window {
                        mmap: window,
                        identity_end: 0x400_0000,
                    },
                    STACK,
                    0x1_0000,
                ),
                expected,
                name,
            );
        }
        // Without an interpreter, a window narrower than the gap refuses
        // the same way.
        refused(
            finish_exec_layout(
                main(),
                None,
                ExecSpace::Window {
                    mmap: 0x7000_0000_0000..0x7000_0000_4000,
                    identity_end: 0x400_0000,
                },
                STACK,
                0x1_0000,
            ),
            "no room for the vDSO gap",
            "gap wider than the window",
        );
    }

    #[test]
    fn a_pie_window_bounds_the_break_and_may_wrap_its_bias() {
        // Linux rounds the base down to the largest alignment, and an image
        // linked above it moves down to the base.
        let mut aligned = dyn_image(0x1000);
        put64(&mut aligned, 112, 0x20_0000);
        let elf = plan_image(&aligned, ImageKind::Main).unwrap();
        assert_eq!(interpreted_pie_start(&elf).unwrap(), 0x5555_5540_0000);
        let image = dyn_image(0x6000_0000_0000);
        let elf = plan_image(&image, ImageKind::Main).unwrap();
        assert_eq!(interpreted_pie_start(&elf).unwrap(), PIE_BASE);
        let window = (PIE_BASE & !0x1f_ffff)..(PIE_BASE & !0x1f_ffff) + 0x100_0000;
        let main = plan_main_image(
            &image,
            &elf,
            MainPlacement::PieWindow {
                start: PIE_BASE,
                window: window.clone(),
            },
            0x1_0000,
        )
        .unwrap();
        assert_eq!(main.entry(), PIE_BASE);
        assert_eq!(main.relocated().segments()[0].start(), PIE_BASE);
        let layout = finish_exec_layout(
            main,
            None,
            ExecSpace::Window {
                mmap: 0x7000_0000_0000..0x7000_1000_0000,
                identity_end: 0x400_0000,
            },
            0x7fff_ff80_0000..0x7fff_ffff_f000,
            0x1_0000,
        )
        .unwrap();
        // The window wins over the identity end, which is the first of the
        // break limit's three sources.
        assert_eq!(layout.brk_limit(), window.end);
    }

    #[test]
    fn a_planned_stack_matches_linuxs_bytes() {
        let image = test_elf();
        let elf = plan_image(&image, ImageKind::Main).unwrap();
        let main =
            plan_main_image(&image, &elf, MainPlacement::Identity { bias: 0 }, 0x1_0000).unwrap();
        let layout = finish_exec_layout(
            main,
            None,
            ExecSpace::Identity {
                mmap: 0x30_2000..0x30_3000,
            },
            0x7fff_ff80_0000..0x7fff_ffff_f000,
            0x1_0000,
        )
        .unwrap();
        let identity = ExecIdentity {
            user: 4321,
            group: 8765,
            supplementary: vec![1111, 2222],
        };
        let planned = |vdso| {
            plan_initial_stack(
                &elf,
                &layout,
                &StackInputs {
                    execfn: b"/prog",
                    argv: &["prog", "a"],
                    envp: &["K=V"],
                    random: [7; 16],
                    identity: Some(&identity),
                    program_headers: 0x200040,
                    vdso,
                },
            )
            .unwrap()
        };
        let stack = planned(Some(0x5a_5000));
        assert_eq!(stack.pointer() % 16, 0);
        assert_eq!(
            stack.pointer() + stack.bytes().len() as u64,
            layout.stack().end
        );
        let word = |index: usize| {
            u64::from_le_bytes(stack.bytes()[index * 8..index * 8 + 8].try_into().unwrap())
        };
        assert_eq!(word(0), 2);
        assert_ne!(word(1), word(2));
        assert_eq!(word(3), 0);
        assert_eq!(word(5), 0);
        let text = |address: u64| {
            let start = (address - stack.pointer()) as usize;
            let end = stack.bytes()[start..].iter().position(|b| *b == 0).unwrap();
            std::str::from_utf8(&stack.bytes()[start..start + end]).unwrap()
        };
        assert_eq!(text(word(1)), "prog");
        assert_eq!(text(word(2)), "a");
        assert_eq!(text(word(4)), "K=V");
        let value = |key| stack.auxv().iter().find(|(k, _)| *k == key).unwrap().1;
        assert_eq!(text(value(AT_EXECFN)), "/prog");
        assert_ne!(value(AT_EXECFN), word(1));
        assert_eq!(text(value(AT_PLATFORM)), "x86_64");
        assert_eq!(
            &stack.bytes()[(value(AT_RANDOM) - stack.pointer()) as usize
                ..(value(AT_RANDOM) - stack.pointer()) as usize + 16],
            &[7; 16]
        );
        assert_eq!((value(AT_UID), value(AT_EUID)), (4321, 4321));
        assert_eq!((value(AT_GID), value(AT_EGID)), (8765, 8765));
        assert_eq!(value(AT_SYSINFO_EHDR), 0x5a_5000);
        let keys: Vec<u64> = stack.auxv().iter().map(|(key, _)| *key).collect();
        assert_eq!(
            keys,
            [
                33, 51, 16, 6, 17, 3, 4, 5, 7, 8, 9, 11, 12, 13, 14, 23, 25, 26, 31, 15, 27, 28
            ]
        );
        // Without a vDSO the entry is absent, not zero, and nothing else
        // changes.
        let without = planned(None);
        assert_eq!(without.pointer() % 16, 0);
        assert!(
            without
                .auxv()
                .iter()
                .map(|(key, _)| *key)
                .eq(keys[1..].iter().copied())
        );
        // Arguments that can't fit are refused once, by name.
        let huge = "x".repeat(9 * 1024 * 1024);
        assert!(matches!(
            plan_initial_stack(
                &elf,
                &layout,
                &StackInputs {
                    execfn: b"/prog",
                    argv: &["prog", huge.as_str()],
                    envp: &[],
                    random: [0; 16],
                    identity: None,
                    program_headers: 0x200040,
                    vdso: None,
                },
            ),
            Err(ExecImageError::StackTooSmall)
        ));
        // Core checks its own fit precondition now: a gap below the mmap
        // range and an image past its PIE window are both refused.
        let main =
            plan_main_image(&image, &elf, MainPlacement::Identity { bias: 0 }, 0x1_0000).unwrap();
        refused(
            finish_exec_layout(
                main,
                None,
                ExecSpace::Window {
                    mmap: 0x7000_0000_0000..0x7000_0000_4000,
                    identity_end: 0x400_0000,
                },
                layout.stack(),
                0x1_0000,
            ),
            "no room for the vDSO gap",
            "gap below the window",
        );
        refused(
            plan_main_image(
                &image,
                &elf,
                MainPlacement::PieWindow {
                    start: LOAD,
                    window: LOAD..LOAD + 0x1000,
                },
                0x1_0000,
            ),
            "the main image does not fit its PIE window",
            "image past its window",
        );
    }

    /// A caller that reads only the header and the table a file holds gets
    /// the answer `plan_image` gives for the whole file: cut off at any
    /// length, and with any one byte of its header or table changed.
    #[test]
    fn a_header_and_its_table_plan_as_the_whole_image_does() {
        fn from_file(file: &[u8], kind: ImageKind) -> Result<ImagePlan> {
            let header = ImageHeader::parse(&file[..file.len().min(ImageHeader::BYTES)])?;
            let (offset, length) = header.program_header_table();
            // What a short read of a file returns: the bytes that are there.
            let start = usize::try_from(offset).unwrap().min(file.len());
            let end = start.saturating_add(length).min(file.len());
            header.plan(&file[start..end], kind)
        }
        let mut image = test_elf();
        add_header(&mut image, 1, PT_INTERP, 4, 0x200, 0, 8, 8);
        image[0x200..0x208].copy_from_slice(b"/ld.so.\0");
        put16(&mut image, 56, 2);
        let table_end = 64 + 2 * ELF64_PROGRAM_HEADER_SIZE;
        let mut planned = 0;
        let mut same = |file: &[u8], what: String| {
            for kind in [ImageKind::Main, ImageKind::Interpreter] {
                let whole = plan_image(file, kind);
                let parts = from_file(file, kind);
                match (&whole, &parts) {
                    (Ok(whole), Ok(parts)) => {
                        assert_eq!(format!("{whole:?}"), format!("{parts:?}"), "{what}");
                        planned += 1;
                    }
                    (Err(ExecImageError::Parse(_)), Err(ExecImageError::Parse(_))) => {}
                    (Err(whole), Err(parts)) => {
                        assert_eq!(whole.to_string(), parts.to_string(), "{what}");
                    }
                    _ => panic!("{what}: {whole:?} whole, {parts:?} from its parts"),
                }
            }
        };
        for length in 0..=table_end {
            same(&image[..length], format!("cut off at {length}"));
        }
        for at in 0..table_end {
            for value in [0, 1, 2, 0x7f, 0xff] {
                let mut changed = image.clone();
                changed[at] = value;
                same(&changed, format!("byte {at} is {value:#x}"));
            }
        }
        assert!(planned > 100, "only {planned} images were planned");
    }

    /// The header says where the table is, and it is read there, wherever
    /// that is in the file.
    #[test]
    fn a_program_header_table_is_read_where_the_header_says() {
        let near = test_elf();
        let mut far = near.clone();
        far.copy_within(64..64 + ELF64_PROGRAM_HEADER_SIZE, 0x400);
        far[64..64 + ELF64_PROGRAM_HEADER_SIZE].fill(0);
        put64(&mut far, 32, 0x400);
        let header = ImageHeader::parse(&far[..ImageHeader::BYTES]).unwrap();
        assert_eq!(
            header.program_header_table(),
            (0x400, ELF64_PROGRAM_HEADER_SIZE)
        );
        let (near, far) = (
            plan_image(&near, ImageKind::Main).unwrap(),
            plan_image(&far, ImageKind::Main).unwrap(),
        );
        assert_eq!(far.program_headers(), near.program_headers());
        assert_eq!(far.program_header_offset(), 0x400);
    }
}
