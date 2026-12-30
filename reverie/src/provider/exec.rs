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
//! The guarantee is per image, not per exec. A dynamic program's
//! interpreter is checked when the loader reaches it, which is after the
//! main image has been installed, and layout, the initial stack and
//! commitment still differ by backend. A backend that cannot yet make those
//! steps pure therefore keeps whatever guarantee it had — a shadow address
//! space, for one — rather than trading it for a cleaner story.

use goblin::elf::Elf;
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
use goblin::elf::program_header::PT_PHDR;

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

    /// The linked address of the `PT_PHDR` segment, when the image has one.
    pub fn program_headers_vaddr(&self) -> Option<u64> {
        self.program_headers
            .iter()
            .find(|header| header.p_type == PT_PHDR)
            .map(|header| header.p_vaddr)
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
    /// returns, and `reserved_end` has to be in that same space. A loader
    /// that installs into a guest arena passes physical addresses today, so
    /// the entry point in the answer isn't necessarily the address the
    /// guest starts at; whoever chooses the layout owns that translation.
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

fn align_up(value: u64, alignment: u64) -> Result<u64> {
    value
        .checked_add(alignment - 1)
        .map(|value| value & !(alignment - 1))
        .ok_or_else(|| unsupported("address alignment overflow"))
}

/// Checks `image`'s ELF header and program headers, and nothing else.
///
/// Linux's ELF loader reads exactly these, and never a section header or a
/// string table (`load_elf_binary` and `load_elf_phdrs`, fs/binfmt_elf.c). A
/// full parse would also build the section-header table and an index of every
/// string table, both sized by the file and allocated infallibly, so a host
/// short of memory would abort the process rather than refuse the exec. This
/// parse allocates only the program-header table, which, as Linux does, it
/// accepts only with 56-byte entries, and only when it is not empty and at
/// most 64 KiB long.
pub fn plan_image(image: &[u8], kind: ImageKind) -> Result<ImagePlan> {
    let header = Elf::parse_header(image)?;
    let mut elf = Elf::lazy_parse(header)?;
    let count = usize::from(header.e_phnum);
    let table = count * ELF64_PROGRAM_HEADER_SIZE;
    if usize::from(header.e_phentsize) != ELF64_PROGRAM_HEADER_SIZE
        || count == 0
        || table > MAX_PROGRAM_HEADER_TABLE
    {
        return Err(unsupported(format!(
            "program header table of {count} entries of {} bytes: Linux loads only \
             {ELF64_PROGRAM_HEADER_SIZE}-byte entries, at least one and at most \
             {MAX_PROGRAM_HEADER_TABLE} bytes of them",
            header.e_phentsize
        )));
    }
    let offset = usize::try_from(header.e_phoff)
        .map_err(|_| unsupported("program header offset overflow"))?;
    let ctx = goblin::container::Ctx::new(header.container()?, header.endianness()?);
    elf.program_headers =
        goblin::elf::program_header::ProgramHeader::parse(image, offset, count, ctx)?;

    if elf.header.e_ident[EI_CLASS] != ELFCLASS64
        || elf.header.e_ident[EI_DATA] != ELFDATA2LSB
        || elf.header.e_machine != EM_X86_64
    {
        return Err(unsupported("expected a little-endian ELF64 x86-64 image"));
    }
    if elf.header.e_type != ET_EXEC && elf.header.e_type != ET_DYN {
        return Err(unsupported("only ET_EXEC and ET_DYN images are supported"));
    }
    if kind == ImageKind::Interpreter
        && elf
            .program_headers
            .iter()
            .any(|header| header.p_type == PT_INTERP)
    {
        return Err(unsupported("nested PT_INTERP is not supported"));
    }
    if !elf
        .program_headers
        .iter()
        .any(|header| header.p_type == PT_LOAD)
    {
        return Err(unsupported("image contains no PT_LOAD segments"));
    }
    Ok(ImagePlan {
        image_type: elf.header.e_type,
        entry: elf.entry,
        program_header_offset: elf.header.e_phoff,
        program_header_size: elf.header.e_phentsize,
        program_headers: elf
            .program_headers
            .iter()
            .map(|header| ProgramHeader {
                p_type: header.p_type,
                p_flags: header.p_flags,
                p_offset: header.p_offset,
                p_vaddr: header.p_vaddr,
                p_filesz: header.p_filesz,
                p_memsz: header.p_memsz,
                p_align: header.p_align,
            })
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOAD: u64 = 0x20_0000;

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
        assert_eq!(plan.program_headers_vaddr(), Some(LOAD + 64));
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
}
