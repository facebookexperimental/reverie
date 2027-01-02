/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The guest syscalls that can touch this backend's private pages.
//!
//! A backend keeps pages of its own in a guest address space. The
//! ptrace backend keeps two: the trampoline, whose first instruction
//! its seccomp filter always lets through untraced because its own
//! injections run there ([`TRAMPOLINE_BASE`]), and, where pre-init set
//! one up, the SIGTRAP repair page a repair writes an action through
//! ([`SCRATCH_BASE`]). Other backends keep their own pages at the same
//! addresses, so the addresses, the call list, the check and the
//! refusal live here and every backend shares them.
//! Neither page is guest memory, yet both sit at fixed addresses a guest
//! can name. A guest that replaced the trampoline with `MAP_FIXED` and
//! wrote its own `syscall; ret` there made syscalls no Tool saw and
//! carried on, which is the escape this module closes: the `ud2` that
//! catches a jump to the backend's stub (`UntracedStubSyscall`) cannot
//! catch a stub the guest wrote itself.
//!
//! [`private_page_touch`] answers, for one guest call that has not run
//! yet, whether the kernel could let it change, unmap, reprotect,
//! register or write either page. The dispatcher asks before the Tool
//! sees the call and ends the run by name on a yes, on every kernel and
//! for every Tool. `mseal` is the second lock, not this one: a kernel
//! before Linux 6.10 hasn't got it, a guest's own seccomp filter may
//! forbid the backend from injecting it, and a seal stops neither a
//! write through `/proc/<pid>/mem` nor `MADV_DONTFORK`.
//!
//! # What counts as touching
//!
//! Only a call the kernel could actually let reach a page counts, so a
//! hint isn't a touch. A non-fixed `mmap` or `shmat`, a `mremap` with no
//! `MREMAP_FIXED` destination, and ordinary heap and stack growth all
//! leave an existing mapping where it is: the kernel picks free space or
//! fails, whatever address the guest hinted at. The stack is covered by
//! that last case alone, since the private pages are already mapped and
//! a growing stack VMA cannot cross a mapping.
//!
//! The calls that do count are the mapping calls (`mmap` with
//! `MAP_FIXED` or `MAP_FIXED_NOREPLACE`, `munmap`, `mremap` at either
//! end, `mprotect`, `pkey_mprotect`, `madvise`, `remap_file_pages`,
//! `shmat` with `SHM_REMAP`, `brk`, `mseal`), the calls that act on
//! another address space's pages (`process_madvise`,
//! `process_vm_writev`), the `userfaultfd` ioctls that take a range, and
//! writes through a `/proc/<pid>/mem` descriptor, which ignore page
//! protection and so reach the read-execute trampoline directly.
//! `MAP_FIXED_NOREPLACE` is in that list even though the kernel would
//! answer `EEXIST` today, because the check shouldn't rest on the page
//! still being mapped by the time the call runs.
//!
//! Calls the kernel refuses for these pages on its own aren't listed.
//! `shmdt` detaches only a shared-memory VMA, an `mmap` of
//! `/proc/<pid>/mem` fails with `ENODEV`, and `splice`, `sendfile` and
//! `copy_file_range` into that descriptor fail too, which a native probe
//! on Linux 7.1 confirmed beside a `pwrite` that succeeded. POSIX AIO
//! was probed the same way: an `io_submit` carrying a `PWRITE` that named
//! a `/proc/<pid>/mem` descriptor and an offset came back `EINVAL`, so
//! AIO can't carry a write into either page past the check, and it needs
//! documenting here rather than checking. `msync`,
//! `mlock` and `mbind` change no byte and no VMA the backend relies on.
//! A guest `ptrace` reaches no guest task, since this backend traces
//! them all already.
//!
//! # Reading what the call names
//!
//! Some ranges live in guest memory or in procfs, and the caller supplies
//! both through [`GuestView`]. An array or a struct the tracer can't read
//! isn't a refusal: the kernel imports the same memory before it touches
//! anything, so the call fails with `EFAULT` on its own, and a count past
//! `IOV_MAX` fails with `EINVAL` the same way. Two readings go the other
//! way, because the kernel knows the answer even where the tracer
//! doesn't. A `/proc/<pid>/mem` descriptor whose file position can't be
//! read, and a shared-memory segment whose size can't be read, are
//! refused rather than guessed at. A position the kernel won't show
//! the tracer at all (`EACCES`) is the one exception, and the gap list
//! below names what that costs.
//!
//! A descriptor's path never decides whether it reaches process
//! memory, because the guest chooses where procfs is mounted and what
//! it bind-mounts over what. The kernel's filesystem and inode
//! identity decides instead: a regular file on procfs is checked
//! whatever its link says, an inode the tracer can match to a
//! `/proc/<pid>/mem` it can name says whose memory it is, and a
//! procfs file it can't match — another pid namespace's procfs, a
//! bind mount with no pid left in the path — is checked against both
//! addresses. A descriptor whose identity can't be read at all gets
//! that same treatment rather than a pass. The filesystem comes from
//! `statfs` on the descriptor itself, never from a mount table: a
//! pipe, a socket, a memfd and a file opened before the guest entered
//! its mount namespace have no line in that table, and treating a
//! missing line as process memory refused an ordinary write whose
//! file offset happened to pass a private address.
//!
//! A call aimed at another process is checked against both addresses,
//! whatever that process turns out to be. Every guest address space has
//! the trampoline and many have the repair page, and the tracer can't
//! prove from a pid or a pidfd that a target isn't one of its guests. The
//! cost is that a guest writing an unrelated process at exactly these
//! addresses ends its run, which is a narrower loss than an escape
//! through a sibling.
//!
//! # What this can't see
//!
//! The check reads the call at its stop, so it isn't atomic with the
//! call. Under a Tool that lets guest threads run at once, a sibling can
//! rewrite an iovec array, a `userfaultfd` struct or a descriptor table
//! between the check and the kernel's own reading. The mapping calls
//! carry their range in registers and aren't exposed to that. A sealed
//! trampoline helps only part of the rest, because a seal stops mapping
//! changes and doesn't stop a write through `/proc/<pid>/mem`, so a
//! racing sibling that swaps that descriptor or its iovecs still isn't
//! covered. A serialized Tool closes the sibling-thread half of that
//! race and no more: another process the Tool also serializes can't
//! run during the check, but a process outside the run (or one the
//! Tool lets run) still reaches the same memory through its own
//! descriptors, so serialization isn't a substitute for the seal.
//!
//! A direct store isn't a syscall at all, so nothing here can see one.
//! The trampoline is read-execute and takes no store, but the repair
//! page is read-write, since a repair writes an action through it, and
//! a guest can overwrite its bytes with plain stores whenever it likes.
//! That's a limit of this boundary, named rather than hidden: the
//! repair page's own canary and mapping checks are what keep the
//! backend from trusting or writing a page a guest has overwritten, at
//! the cost of the lost repair, and the overwritten-repair-page test
//! depends on exactly that store route staying open to the guest.
//!
//! A guest the tracer may not read is a gap. After
//! `prctl(PR_SET_DUMPABLE, 0)` an ordinary-user tracer gets `EACCES`
//! for the descriptor links, `statfs`, `fdinfo` and `maps`, and `EIO`
//! for the guest's memory, so nothing here can tell an ordinary
//! `write(1, ...)` from a position-based write into process memory.
//! Those writes go through, as do the calls whose ranges or lengths
//! live in guest memory (the iovec calls and the `userfaultfd`
//! structs, which read as the `EFAULT` the kernel won't in fact
//! meet) and a `brk`, whose unreadable `maps` looks like no heap yet.
//! Refusing instead ended such a guest's first plain write while
//! buying no boundary, since its memory was already unreadable. What
//! still holds is everything the registers carry: the mapping calls,
//! and a `pwrite64` at an explicit offset that lands on a page
//! (the vectored spellings keep their lengths in guest memory). A tracer
//! that's root in the guest's user namespace reads everything and
//! doesn't meet this gap at all.
//!
//! An x32 call at the guest's own site isn't a gap, because it never
//! reaches this check. The ptrace filter answers the whole x32 range
//! with `ENOSYS`, as a kernel without `CONFIG_X86_X32_ABI` does, since
//! the backend traces x86-64 numbers and an x32 `mmap` or `pwrite64`
//! would otherwise run under a number no rule names. That makes x32
//! plainly unsupported there, beside i386, whose architecture the
//! filter already kills.
//!
//! `io_uring` is a further gap: a submission queue entry can name
//! a `/proc/<pid>/mem` descriptor or a `madvise` range, and nothing here
//! reads the ring. A Tool that needs the guarantee has to refuse
//! `io_uring_setup` itself until the backend reads submissions. Nor
//! does this check close the untouched stub: a guest that jumps to the
//! trampoline as the backend left it makes a call the filter allows by
//! instruction pointer, and the SIGILL after it catches only a call
//! that returns. This module is the boundary around the pages, not the
//! whole answer.

use reverie_syscalls::SyscallArgs;
use reverie_syscalls::Sysno;

/// Where a backend's private pages start in a guest. Every backend uses
/// this range, so a guest sees the same addresses whichever one runs it.
pub const RUNTIME_PRIVATE_BASE: u64 = 0x7100_0000;

/// The trampoline: the page a backend runs its own injected syscalls
/// from, and so the one a guest must never be able to rewrite.
pub const TRAMPOLINE_BASE: u64 = RUNTIME_PRIVATE_BASE;
/// The trampoline's logical size. A mapping covers the whole native
/// page around it, which is larger on some aarch64 kernels.
pub const TRAMPOLINE_SIZE: u64 = 0x1000;

/// The SIGTRAP repair page on x86-64, the page after the trampoline.
#[cfg(target_arch = "x86_64")]
pub const SCRATCH_BASE: u64 = TRAMPOLINE_BASE + TRAMPOLINE_SIZE;
/// The SIGTRAP repair page on aarch64: the first 64 KiB boundary past
/// the reserved input page, whatever the kernel's page size, so it
/// shares a native page with neither fixed page below it.
#[cfg(target_arch = "aarch64")]
pub const SCRATCH_BASE: u64 = crate::reserved_input::RESERVED_INPUT_BASE + 0x1_0000;
/// The repair page's logical size.
pub const SCRATCH_SIZE: u64 = 0x1000;

/// A guest made a syscall that could touch a page Reverie owns in its
/// address space, and the run ended rather than let the call through.
///
/// The pages sit at fixed addresses a guest can name, and the kernel
/// would happily replace, unmap or reprotect the trampoline for it. A
/// guest that did that could write its own untraced syscall stub where
/// the backend's was and carry on with no Tool seeing its calls, so the
/// call doesn't run at all. Every backend refuses with this same name
/// and message, so a guest can't tell from the refusal which one ran it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the guest made {syscall} at {address:#x} (thread {tid}), which could \
     touch Reverie's {page}; that page isn't guest memory, so the call \
     didn't run and the run is ended instead"
)]
pub struct PrivatePageSyscall {
    /// The thread that made the call.
    pub tid: i32,
    /// The syscall it made.
    pub syscall: Sysno,
    /// Which of Reverie's pages the call could touch.
    pub page: &'static str,
    /// The address the call named for the range that reaches the page,
    /// or zero where the backend couldn't read what the kernel would
    /// have used.
    pub address: u64,
}

/// One page this backend owns in a guest, as the whole native pages it
/// effectively occupies.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PrivatePage {
    /// What the page is, for the refusal's message.
    pub name: &'static str,
    /// Its first byte.
    pub start: u64,
    /// One past its last byte.
    pub end: u64,
}

/// The pages a call is checked against, as the backend that owns them
/// knows them right now.
///
/// A repair page the backend didn't set up in this address space isn't
/// protected locally, because the address is then ordinary guest
/// memory: a guest ELF segment can take the repair page's address, and
/// repairs are off for some Tools. A call aimed at another process is
/// still checked against it, since that process may well be a guest
/// that has one. The trampoline isn't optional in either view, so the
/// type doesn't offer a spelling where it's missing.
#[derive(Clone, Copy, Debug)]
pub struct ProtectedPages {
    trampoline: PrivatePage,
    scratch: Option<PrivatePage>,
    remote_scratch: PrivatePage,
    native_page_size: u64,
}

impl ProtectedPages {
    /// The trampoline and the repair page, where `scratch_is_ours` says
    /// whether this address space has a repair page the backend still
    /// uses. `native_page_size` is the kernel's page size, which is
    /// also `SHMLBA` for a native call on x86-64 and aarch64 alike, so
    /// it's the boundary `SHM_RND` rounds an attach address down to.
    pub fn new(
        trampoline: PrivatePage,
        scratch: PrivatePage,
        scratch_is_ours: bool,
        native_page_size: u64,
    ) -> Self {
        Self {
            trampoline,
            scratch: scratch_is_ours.then_some(scratch),
            remote_scratch: scratch,
            native_page_size,
        }
    }

    /// The backend's pages in the calling address space.
    fn local(&self) -> [Option<PrivatePage>; 2] {
        [Some(self.trampoline), self.scratch]
    }

    /// The addresses a call aimed at another process is checked
    /// against.
    fn remote(&self) -> [Option<PrivatePage>; 2] {
        [Some(self.trampoline), Some(self.remote_scratch)]
    }
}

/// A page a guest call could touch, and the address the call named.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PrivatePageTouch {
    /// What the page is.
    pub page: &'static str,
    /// The call's own address for the range that reaches it, as the
    /// guest spelled it. Zero where the tracer couldn't read what the
    /// kernel would have used, which is itself the reason to refuse.
    pub address: u64,
}

/// One file as the kernel identifies it, whatever path reaches it.
/// Device and inode together name a file across every mount and bind
/// mount of one filesystem, which is what makes them worth comparing
/// where a path isn't.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileIdentity {
    /// The filesystem instance (`st_dev`).
    pub device: u64,
    /// The file within it (`st_ino`).
    pub inode: u64,
    /// Whether it's a regular file. A `mem` file always is, so a
    /// descriptor that isn't one reaches no process memory.
    pub regular: bool,
}

/// A guest descriptor's file, and what the kernel says about the
/// filesystem that file lives on. The answers come from `statfs` on
/// the descriptor, which follows it to its file, so a procfs the
/// guest mounted at `/tmp/p` still counts and a pipe, a socket, a
/// memfd or a file inherited across a mount namespace is named for
/// what it is, where a mount table has no line for any of them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FdFile {
    /// Which file it is.
    pub identity: FileIdentity,
    /// Whether it's on procfs.
    pub procfs: bool,
    /// Its mount's huge-page size, where it's a file on hugetlbfs.
    /// A fixed mapping of one covers whole pages of that size even
    /// without `MAP_HUGETLB`, which only names the anonymous case.
    pub hugetlbfs_page_size: Option<u64>,
}

/// What the checker reads outside the registers: guest memory, and the
/// procfs facts a descriptor or a segment carries.
pub trait GuestView {
    /// Reads `buf` from guest memory at `address`. False where any byte
    /// can't be read, which is what the kernel meets too.
    fn read(&self, address: u64, buf: &mut [u8]) -> bool;
    /// The target of `/proc/<tid>/fd/<fd>`. A hint at most: the
    /// guest chose its mounts, so this names candidates worth
    /// verifying by inode and recognizes the anonymous inode a
    /// `userfaultfd` always carries, and it never settles on its own
    /// whether a descriptor reaches process memory. The error matters
    /// as much as the link: only `ENOENT` says the descriptor isn't
    /// there, while `EACCES` (a guest that isn't dumpable) leaves a
    /// perfectly usable descriptor behind an unreadable link, so the
    /// checker treats every other error as unsure.
    fn fd_link(&self, fd: i32) -> Result<String, i32>;
    /// The file behind a descriptor, and whether it's on procfs.
    /// `None` where either can't be read, which the checker treats as
    /// unsure rather than as ordinary.
    fn fd_file(&self, fd: i32) -> Option<FdFile>;
    /// `/proc/<pid>/mem`, or `/proc/<pid>/task/<tid>/mem` where a task
    /// is named, as the tracer's own procfs identifies it. Comparing
    /// this with a descriptor's identity is what proves whose memory
    /// the descriptor reaches; a pid from another pid namespace won't
    /// match, and neither will a lookalike path.
    fn proc_mem_file(&self, pid: i32, tid: Option<i32>) -> Option<FileIdentity>;
    /// A descriptor's file position, from its `fdinfo`. The error
    /// matters as it does for the link: `EACCES` says the tracer may
    /// not read this guest at all, which the checker treats as the
    /// named gap in the module documentation, while any other failure
    /// to read a position the kernel knows refuses the write.
    fn fd_pos(&self, fd: i32) -> Result<u64, i32>;
    /// The guest's heap, as the start of its first heap VMA and the end
    /// of its last, where it has one. The start matters as much as the
    /// end: a `brk` below it is a call the kernel answers with the old
    /// break, not a shrink across whatever lies between.
    fn heap(&self) -> Option<(u64, u64)>;
    /// A shared-memory segment's size, where the tracer can read it in
    /// the guest's own IPC namespace.
    fn shm_size(&self, shmid: i32) -> Option<u64>;
    /// The calling process, so that a call aimed at itself is checked
    /// as a local one.
    fn pid(&self) -> i32;
    /// The host's default huge-page size, for a `MAP_HUGETLB` mapping
    /// that encodes no size of its own.
    fn default_hugepage_size(&self) -> Option<u64> {
        None
    }
}

/// The syscall numbers the filter always traces, because
/// [`private_page_touch`] has to see them whether the Tool subscribed to
/// them or not. `ioctl` isn't here: the filter traces it by request
/// instead ([`USERFAULTFD_IOCTLS`]), so an ordinary `ioctl` a Tool
/// didn't subscribe to still runs without a stop.
pub const PRIVATE_PAGE_SYSCALLS: &[Sysno] = &[
    Sysno::mmap,
    Sysno::munmap,
    Sysno::mremap,
    Sysno::mprotect,
    Sysno::pkey_mprotect,
    Sysno::madvise,
    Sysno::shmat,
    Sysno::remap_file_pages,
    Sysno::brk,
    Sysno::mseal,
    Sysno::process_madvise,
    Sysno::process_vm_writev,
    Sysno::write,
    Sysno::writev,
    Sysno::pwrite64,
    Sysno::pwritev,
    Sysno::pwritev2,
];

/// The `userfaultfd` ioctls that take a range, as the 32-bit request the
/// kernel sees (`linux/userfaultfd.h`). `UFFDIO_API` and
/// `UFFDIO_SET_MODE` name no range and aren't checked;
/// `UFFDIO_RWPROTECT` (Linux 7.2) starts with a `uffdio_range` like
/// `UFFDIO_WRITEPROTECT`, so it takes the same check on a kernel that
/// has it and simply never succeeds on one that doesn't.
pub const USERFAULTFD_IOCTLS: &[u32] = &[
    UFFDIO_REGISTER,
    UFFDIO_UNREGISTER,
    UFFDIO_WAKE,
    UFFDIO_COPY,
    UFFDIO_ZEROPAGE,
    UFFDIO_MOVE,
    UFFDIO_WRITEPROTECT,
    UFFDIO_CONTINUE,
    UFFDIO_POISON,
    UFFDIO_RWPROTECT,
];

const UFFDIO_REGISTER: u32 = 0xc020_aa00;
const UFFDIO_UNREGISTER: u32 = 0x8010_aa01;
const UFFDIO_WAKE: u32 = 0x8010_aa02;
const UFFDIO_COPY: u32 = 0xc028_aa03;
const UFFDIO_ZEROPAGE: u32 = 0xc020_aa04;
const UFFDIO_MOVE: u32 = 0xc028_aa05;
const UFFDIO_WRITEPROTECT: u32 = 0xc018_aa06;
const UFFDIO_CONTINUE: u32 = 0xc020_aa07;
const UFFDIO_POISON: u32 = 0xc020_aa08;
const UFFDIO_RWPROTECT: u32 = 0xc018_aa09;

/// The most iovecs the kernel imports for one call (`IOV_MAX`). A larger
/// count fails with `EINVAL` before anything is touched.
const IOV_MAX: u64 = 1024;

/// `MREMAP_FIXED`, which `libc` doesn't name on every architecture.
const MREMAP_FIXED: u64 = 2;
/// `SHM_REMAP` and `SHM_RND` (`linux/shm.h`).
const SHM_REMAP: u64 = 0o40_000;
const SHM_RND: u64 = 0o20_000;
/// `MAP_HUGETLB`, and where its page-size encoding sits (`linux/mman.h`).
const MAP_HUGETLB: u64 = 0x4_0000;
const MAP_HUGE_SHIFT: u64 = 26;
const MAP_HUGE_MASK: u64 = 0x3f;
/// The largest huge page on the architectures here, for a size the
/// tracer can't read: rounding by less could pass a mapping the
/// kernel would place over a page.
const LARGEST_HUGE_PAGE: u64 = 1 << 30;

/// Whether `nr` is a call the checker reads, the filtered `ioctl`
/// included.
pub fn checks_private_pages(nr: Sysno) -> bool {
    nr == Sysno::ioctl || PRIVATE_PAGE_SYSCALLS.contains(&nr)
}

/// Every address the kernel may take `address` for, under the tagging
/// modes this architecture has. These are the spellings
/// `ReservedInputLayout::possibly_overlaps` uses, spelled out here
/// because a range that overflows has to saturate rather than come back
/// unknown.
fn spellings(address: u64) -> [u64; 3] {
    #[cfg(target_arch = "aarch64")]
    {
        let untagged = if address & (1 << 55) == 0 {
            address & 0x00ff_ffff_ffff_ffff
        } else {
            address
        };
        [address, untagged, untagged]
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        [
            address,
            address & 0x8000_ffff_ffff_ffff,
            address & 0x81ff_ffff_ffff_ffff,
        ]
    }
}

/// Whether `[address, address + length)` reaches `page` under any
/// spelling. An empty range reaches nothing, and a length that runs off
/// the address space saturates, so a huge call from below a page is a
/// touch and one from above it isn't.
fn reaches(page: PrivatePage, address: u64, length: u64) -> bool {
    length != 0
        && spellings(address)
            .into_iter()
            .any(|start| start < page.end && page.start < start.saturating_add(length))
}

/// The first of `pages` that any of `ranges` reaches.
fn touch(
    pages: [Option<PrivatePage>; 2],
    ranges: impl IntoIterator<Item = (u64, u64)>,
) -> Option<PrivatePageTouch> {
    let ranges: Vec<(u64, u64)> = ranges.into_iter().collect();
    pages.into_iter().flatten().find_map(|page| {
        ranges
            .iter()
            .find(|(address, length)| reaches(page, *address, *length))
            .map(|(address, _)| PrivatePageTouch {
                page: page.name,
                address: *address,
            })
    })
}

/// A range of at least one byte, for the calls where a zero length still
/// acts on the page the address names (`mremap` with a zero old size
/// clones the mapping there).
fn at_least_a_byte(address: u64, length: u64) -> (u64, u64) {
    (address, length.max(1))
}

/// `[address, address + length)` rounded out to whole units of
/// `unit`, a power of two, as a huge-page mapping covers it. The end
/// saturates at the top of the address space.
fn round_out(address: u64, length: u64, unit: u64) -> (u64, u64) {
    let first = address & !(unit - 1);
    let end = address.saturating_add(length);
    let last = end
        .checked_add(unit - 1)
        .map_or(u64::MAX, |end| end & !(unit - 1));
    (first, last - first)
}

/// `[address, address + length)` as the kernel could place it when the
/// tracer can't tell whether a huge page backs it, and at what size:
/// the plain range, plus `length` rounded up to each power-of-two
/// page size, from the native size to 1 GiB, that divides `address`
/// and every address in `also`. A size that doesn't divide them all
/// can't be the backing's, because the kernel takes a fixed
/// huge-page mapping only where its page size lines up, so an
/// ordinary call at a merely page-aligned address keeps its exact
/// answer.
fn possibly_huge_ranges(
    address: u64,
    length: u64,
    native_page_size: u64,
    also: &[u64],
) -> Vec<(u64, u64)> {
    let mut ranges = vec![(address, length)];
    let mut unit = native_page_size;
    while unit <= LARGEST_HUGE_PAGE {
        if address & (unit - 1) == 0 && also.iter().all(|other| other & (unit - 1) == 0) {
            ranges.push((
                address,
                length
                    .checked_add(unit - 1)
                    .map_or(u64::MAX, |end| end & !(unit - 1)),
            ));
        }
        unit *= 2;
    }
    ranges
}

/// The iovecs at `address`, or `None` where the kernel wouldn't get as
/// far as touching anything: a count past `IOV_MAX`, or memory it can't
/// import. The caller has already cut the count to the width the
/// kernel reads it at, which isn't the same for every call.
fn iovecs(view: &dyn GuestView, address: u64, count: u64) -> Option<Vec<(u64, u64)>> {
    if count > IOV_MAX {
        return None;
    }
    (0..count)
        .map(|index| {
            let mut raw = [0u8; 16];
            let at = address.checked_add(index.checked_mul(16)?)?;
            view.read(at, &mut raw).then_some((
                u64::from_ne_bytes(raw[..8].try_into().expect("eight bytes")),
                u64::from_ne_bytes(raw[8..].try_into().expect("eight bytes")),
            ))
        })
        .collect()
}

/// Two guest `u64`s at `address`, where both can be read.
fn pair(view: &dyn GuestView, address: u64) -> Option<(u64, u64)> {
    let mut raw = [0u8; 16];
    view.read(address, &mut raw).then_some((
        u64::from_ne_bytes(raw[..8].try_into().expect("eight bytes")),
        u64::from_ne_bytes(raw[8..].try_into().expect("eight bytes")),
    ))
}

/// The pid and task a descriptor link suggests, where its tail has
/// the shape procfs gives a `mem` file under some mount point:
/// `<mount>/<pid>/mem` or `<mount>/<pid>/task/<tid>/mem`. This only
/// names a candidate for the inode comparison in [`proc_mem_target`],
/// so a `/tmp/proc/42/mem` on an ordinary filesystem costs one failed
/// comparison, and a real procfs mounted at `/tmp/p` is found.
fn proc_mem_candidate(link: &str) -> Option<(i32, Option<i32>)> {
    let link = link.strip_suffix(" (deleted)").unwrap_or(link);
    let mut parts = link.strip_suffix("/mem")?.rsplit('/');
    let last = parts.next()?;
    let digits = |text: &str| {
        (!text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| text.parse::<i32>().ok())
            .flatten()
    };
    match parts.next() {
        // <mount>/<pid>/task/<tid>/mem
        Some("task") => Some((digits(parts.next()?)?, Some(digits(last)?))),
        // <mount>/<pid>/mem, where the mount may be the root itself.
        Some(_) | None => Some((digits(last)?, None)),
    }
}

/// What a write descriptor reaches, as far as process memory goes.
enum ProcMem {
    /// No process memory: the kernel's own account says the file
    /// isn't a regular file on procfs.
    No,
    /// A known process's memory, proven by inode.
    Known(i32),
    /// Possibly process memory, and the tracer can't say whose or
    /// whether. The write is checked against both addresses, and an
    /// unreadable position refuses it unless the tracer may not read
    /// the guest at all.
    Unsure,
}

/// Whether `fd` reaches process memory, from filesystem and inode
/// identity rather than from its path.
///
/// A regular file on procfs is the whole gate, because that's the
/// shape every `mem` file has whatever it's mounted as, and the price
/// is narrow: an ordinary procfs write is checked against two fixed
/// addresses it was never going to name. The link and the caller's own
/// pid only suggest whose `mem` to compare inodes with. A match
/// settles it, including a bind mount of the caller's own `mem` under
/// a name with no pid in it; no match leaves the descriptor unsure,
/// which is where another pid namespace's procfs lands, since the
/// tracer's procfs can't name its files at all.
fn proc_mem_target(fd: i32, link: Option<&str>, view: &dyn GuestView) -> ProcMem {
    let Some(file) = view.fd_file(fd) else {
        return ProcMem::Unsure;
    };
    if !file.procfs || !file.identity.regular {
        return ProcMem::No;
    }
    let candidates = link
        .and_then(proc_mem_candidate)
        .into_iter()
        .chain([(view.pid(), None)]);
    for (pid, tid) in candidates {
        if view.proc_mem_file(pid, tid) == Some(file.identity) {
            return ProcMem::Known(pid);
        }
    }
    ProcMem::Unsure
}

/// The page one guest call could touch, where the kernel could let it.
///
/// The module documentation says which calls count and why. The
/// arguments are the registers as the guest left them, so each call
/// reads the fields Linux reads, at the width Linux reads them.
pub fn private_page_touch(
    nr: Sysno,
    args: &SyscallArgs,
    pages: &ProtectedPages,
    view: &dyn GuestView,
) -> Option<PrivatePageTouch> {
    let arg = [
        args.arg0 as u64,
        args.arg1 as u64,
        args.arg2 as u64,
        args.arg3 as u64,
        args.arg4 as u64,
        args.arg5 as u64,
    ];
    // A flags or descriptor argument is an `int`, so the kernel sees
    // only its low half.
    let int = |value: u64| u64::from(value as u32);
    let local = pages.local();
    match nr {
        Sysno::mmap => {
            // mmap(addr, len, prot, flags, fd, off). Only a fixed
            // mapping can land on an existing one.
            let fixed = int(arg[3]) & (libc::MAP_FIXED as u64 | libc::MAP_FIXED_NOREPLACE as u64);
            if fixed == 0 || arg[1] == 0 {
                return None;
            }
            // A huge-page mapping covers whole huge pages, so a short
            // length below a private page can still land on it, and
            // the range is rounded out at both ends rather than
            // trusting the guest's alignment. Where the size comes
            // from depends on what backs the mapping, not on which
            // flags the guest set. A file maps at its own size
            // whatever the flags say: the kernel takes a hugetlbfs
            // file's page size from the file and ignores a
            // `MAP_HUGETLB` size beside it (`ksys_mmap_pgoff`), so
            // a 1 GiB file carrying a 2 MiB flag still covers a
            // gigabyte, and an ordinary file carrying the flag gets
            // `EINVAL` rather than a huge page. Only an anonymous
            // mapping reads the flag, whose size comes from the
            // flags where the guest spells one and from the host's
            // default where it doesn't. The descriptor is read only
            // for a fixed file mapping, and an identity the tracer
            // can't read on a descriptor that's there counts as the
            // largest page here rather than as an ordinary file, for
            // the same reason an unsure write counts as process
            // memory. `ENOENT` alone is the kernel's `EBADF`, so
            // that one stays ordinary.
            let huge = if int(arg[3]) & libc::MAP_ANONYMOUS as u64 == 0 {
                match view.fd_file(arg[4] as i32) {
                    Some(file) => file.hugetlbfs_page_size.map(|size| {
                        if size.is_power_of_two() {
                            size
                        } else {
                            LARGEST_HUGE_PAGE
                        }
                    }),
                    None if view.fd_link(arg[4] as i32) == Err(libc::ENOENT) => None,
                    None => Some(LARGEST_HUGE_PAGE),
                }
            } else if int(arg[3]) & MAP_HUGETLB != 0 {
                let shift = (int(arg[3]) >> MAP_HUGE_SHIFT) & MAP_HUGE_MASK;
                Some(if (12..=34).contains(&shift) {
                    1u64 << shift
                } else {
                    // Only an unreadable default counts as 1 GiB, the
                    // largest here; a known one rounds exactly.
                    view.default_hugepage_size()
                        .filter(|size| size.is_power_of_two())
                        .unwrap_or(LARGEST_HUGE_PAGE)
                })
            } else {
                None
            };
            let range = match huge {
                Some(size) => round_out(arg[0], arg[1], size),
                None => (arg[0], arg[1]),
            };
            touch(local, [range])
        }
        // munmap(addr, len), mprotect(addr, len, prot),
        // pkey_mprotect(addr, len, prot, key), madvise(addr, len,
        // advice), mseal(addr, len, flags), and
        // remap_file_pages(addr, size, prot, pgoff, flags) all name
        // their range first. `madvise` counts whatever the advice,
        // since `MADV_DONTFORK` alone would keep a page out of a fork's
        // copy and the rest change the VMA too.
        Sysno::munmap | Sysno::mprotect | Sysno::pkey_mprotect | Sysno::madvise | Sysno::mseal => {
            touch(local, [(arg[0], arg[1])])
        }
        Sysno::remap_file_pages => touch(local, [at_least_a_byte(arg[0], arg[1])]),
        Sysno::mremap => {
            // mremap(old, old_size, new_size, flags, new). The source
            // always moves or resizes; a destination exists only with
            // MREMAP_FIXED, since growth in place stops at the next
            // mapping and a move without it lands in free space.
            // The destination's length isn't always the one the guest
            // passed: for a huge-page mapping the kernel rounds it up
            // to whole huge pages first (`align_hugetlb`), so moving
            // one native page's worth of a 1 GiB mapping takes the
            // whole gigabyte at the destination, and the tracer
            // can't tell that mapping from an ordinary one here. The
            // two addresses narrow what's unsure, because the kernel
            // needs the source and the destination both aligned to
            // the huge page. Only the sizes dividing both round the
            // length, which leaves an ordinary move from a merely
            // page-aligned source exactly as it was.
            let mut ranges = vec![at_least_a_byte(arg[0], arg[1])];
            if int(arg[3]) & MREMAP_FIXED != 0 {
                ranges.extend(possibly_huge_ranges(
                    arg[4],
                    arg[2],
                    pages.native_page_size,
                    &[arg[0]],
                ));
            }
            touch(local, ranges)
        }
        Sysno::shmat => {
            // shmat(shmid, shmaddr, shmflg). A plain attach at a named
            // address needs free space there, so only SHM_REMAP takes
            // over what's mapped.
            let flags = int(arg[2]);
            if flags & SHM_REMAP == 0 || arg[1] == 0 {
                return None;
            }
            // SHM_RND rounds down to SHMLBA, the native page size
            // here (16 KiB is arm's compat value, and using it looked
            // 12 KiB low on a 4 KiB kernel: a remap just below the
            // trampoline passed, and an attach above the repair page
            // was refused).
            let address = if flags & SHM_RND != 0 {
                arg[1] / pages.native_page_size * pages.native_page_size
            } else {
                arg[1]
            };
            // An unreadable size is the kernel's to know, so the
            // segment counts as running to the end of the address
            // space rather than as short.
            let length = view.shm_size(arg[0] as i32).unwrap_or(u64::MAX);
            // That size isn't always the attach's length, though.
            // `/proc/sysvipc/shm` reports `shm_segsz`, the size the
            // guest asked `shmget` for, while the kernel sizes an
            // attach from the segment's backing file, and a
            // `SHM_HUGETLB` backing is rounded up to whole huge pages
            // when the segment is made. A one-byte segment on a 1 GiB
            // page therefore attaches a whole gigabyte, which from
            // the boundary below the trampoline covers it, and the
            // tracer can't tell a huge-page segment from an ordinary
            // one by anything procfs shows it. The address narrows
            // what's unsure: the kernel takes a fixed huge-page
            // mapping only at an address its page size divides (and
            // an ordinary one only at `SHMLBA`), so the length rounds
            // up to each power-of-two page size this address could
            // be carrying, and to nothing larger. An ordinary remap
            // just below a page keeps its exact answer, since its
            // address is only page-aligned.
            touch(
                local,
                possibly_huge_ranges(address, length, pages.native_page_size, &[]),
            )
        }
        Sysno::brk => {
            // brk(addr), where zero only asks. One rule covers the
            // call: growth touches nothing, and a shrink is checked
            // over what it could unmap.
            //
            // The kernel won't grow a heap across a mapping. A request
            // at or past the heap's end that reaches a private page
            // simply answers with the old break, and `malloc` carries
            // on with an `mmap`, so refusing it ended valid runs
            // whose heap happened to sit below the pages.
            //
            // A heap that already runs past a page -- the page was
            // punched into it at pre-init -- does unmap that page when
            // it shrinks back below it. For a request below the end,
            // the range to check is `max(request, heap start)` to the
            // end. The `max` carries the other kernel rule without a
            // second branch: a request below the start of the break
            // is a no-op for a heap far above the pages, and yet the
            // first `[heap]` line can start above the break's true
            // start (a page punched in splits the VMA), so an early
            // return on that line passed a real shrink. Checking
            // from the line's start refuses that shrink and passes
            // that no-op, because neither heap contains a private
            // page in the no-op case. No heap VMA yet means the kernel
            // is growing one, and growth touches nothing. An
            // unreadable `maps` lands here too, which is part of the
            // named gap for a guest the tracer may not read.
            if arg[0] == 0 {
                return None;
            }
            let (heap_start, heap_end) = view.heap()?;
            if arg[0] >= heap_end {
                return None;
            }
            let start = arg[0].max(heap_start);
            touch(local, [(start, heap_end - start)])
        }
        Sysno::process_madvise => {
            // process_madvise(pidfd, iovec, vlen, advice, flags). The
            // target is a pidfd the tracer doesn't resolve, so both
            // addresses count. The count arrives as a `size_t`, but
            // the kernel hands it to `import_iovec`, which takes an
            // `unsigned`, so only its low half reaches `IOV_MAX`:
            // 2^32+1 is one iovec, and a native probe watched
            // `MADV_DONTNEED` zero a page under that spelling.
            touch(pages.remote(), iovecs(view, arg[1], int(arg[2]))?)
        }
        Sysno::process_vm_writev => {
            // process_vm_writev(pid, local, liovcnt, remote, riovcnt,
            // flags). Only the remote ranges are written. The local
            // count goes through `import_iovec` and so is cut to an
            // `unsigned`, as `process_madvise`'s is above; the remote
            // count is the one the kernel keeps at 64 bits, where
            // 2^32+1 really is past `IOV_MAX` and the call only
            // fails. A native probe showed both halves of that.
            if int(arg[2]) > IOV_MAX {
                return None;
            }
            // Both addresses count, as for process_madvise. The pid is
            // in the guest's namespace and view.pid() isn't, so equal
            // numbers don't prove a self target. The price is small: a
            // caller without a repair page still can't write its own
            // mapping at that fixed address through this call.
            touch(pages.remote(), iovecs(view, arg[3], arg[4])?)
        }
        Sysno::write | Sysno::writev | Sysno::pwrite64 | Sysno::pwritev | Sysno::pwritev2 => {
            proc_mem_write(nr, &arg, pages, view)
        }
        Sysno::ioctl => userfaultfd_ioctl(&arg, pages, view),
        _ => None,
    }
}

/// A write through a `/proc/<pid>/mem` descriptor, where `fd` is one.
///
/// Every write reaches here, since a descriptor number says nothing
/// about what it names, and the link is read each time because a
/// `dup2` the Tool didn't subscribe to can have replaced it.
fn proc_mem_write(
    nr: Sysno,
    arg: &[u64; 6],
    pages: &ProtectedPages,
    view: &dyn GuestView,
) -> Option<PrivatePageTouch> {
    let fd = arg[0] as i32;
    // Only ENOENT says the descriptor isn't there, and only then is
    // there nothing to refuse. A guest that isn't dumpable answers
    // EACCES for a descriptor that still works, so every other error
    // goes on without a link and identity decides, with unsure
    // counting as process memory.
    let link = match view.fd_link(fd) {
        Ok(link) => Some(link),
        Err(libc::ENOENT) => return None,
        Err(_) => None,
    };
    let target = match proc_mem_target(fd, link.as_deref(), view) {
        ProcMem::No => return None,
        ProcMem::Known(pid) => Some(pid),
        ProcMem::Unsure => None,
    };
    let (length, offset) = match nr {
        // write(fd, buf, count), pwrite64(fd, buf, count, off).
        Sysno::write => (arg[2], None),
        Sysno::pwrite64 => (arg[2], Some(arg[3])),
        // writev(fd, iov, iovcnt), pwritev(fd, iov, iovcnt, off), and
        // pwritev2(..., off, flags), whose offset of -1 means the file
        // position.
        _ => {
            let length = iovecs(view, arg[1], u64::from(arg[2] as u32))?
                .into_iter()
                .fold(0u64, |total, (_, length)| total.saturating_add(length));
            let offset = match nr {
                Sysno::writev => None,
                Sysno::pwritev2 if arg[3] == u64::MAX => None,
                _ => Some(arg[3]),
            };
            (length, offset)
        }
    };
    if length == 0 {
        return None;
    }
    let targets = if target == Some(view.pid()) {
        pages.local()
    } else {
        pages.remote()
    };
    let explicit = offset.is_some();
    let offset = match offset {
        // An explicit offset is checked whatever the tracer may read,
        // since the registers carry it.
        Some(offset) => offset,
        None => match view.fd_pos(fd) {
            Ok(offset) => offset,
            // The tracer may not read this guest at all, so its memory
            // is unreadable too and the iovec calls already pass.
            // Refusing here ended an ordinary `write(1, ...)` after
            // `PR_SET_DUMPABLE, 0` and bought no boundary; the module
            // documentation names the gap. `pwritev2` at -1 is a
            // position-based write like the plain two, so it takes
            // this same answer rather than a stricter one of its own.
            Err(libc::EACCES) => return None,
            Err(_) => {
                // The kernel knows where this descriptor stands and
                // the tracer doesn't, so the write is refused rather
                // than let through at a guessed offset.
                return Some(PrivatePageTouch {
                    page: pages.trampoline.name,
                    address: 0,
                });
            }
        },
    };
    // Only an explicit offset takes the sign test, because the kernel
    // answers EINVAL for a negative one. A descriptor position can
    // carry bit 63 after lseek, and mem files treat it as unsigned,
    // so touch() and its spellings decide there. That strips an
    // aarch64 tag and finds nothing on x86, which is what each
    // architecture does.
    if explicit && (offset as i64) < 0 {
        None
    } else {
        touch(targets, [(offset, length)])
    }
}

/// A `userfaultfd` ioctl that takes a range, where the descriptor is
/// one. The filter traces `ioctl` by request, so the link is read only
/// for the requests below and for whatever a subscribed `ioctl` turns
/// out to be.
///
/// Both addresses count, as for any call that may be aimed at another
/// process. A userfaultfd acts on the address space of the process
/// that created it, not the caller's, and a sibling can hand one over
/// with `SCM_RIGHTS`; the anonymous inode in the link doesn't say
/// whose it is, so a caller with no repair page of its own still can't
/// register or write-protect that address in a sibling that has one.
fn userfaultfd_ioctl(
    arg: &[u64; 6],
    pages: &ProtectedPages,
    view: &dyn GuestView,
) -> Option<PrivatePageTouch> {
    let request = arg[1] as u32;
    if !USERFAULTFD_IOCTLS.contains(&request) {
        return None;
    }
    match view.fd_link(arg[0] as i32) {
        // The same split as a write's link: ENOENT is no descriptor,
        // a link that names something else is settled, and an
        // unreadable link on a usable descriptor is checked rather
        // than passed.
        Ok(link) if link != "anon_inode:[userfaultfd]" => return None,
        Err(libc::ENOENT) => return None,
        _ => {}
    }
    // ioctl(fd, request, struct). COPY and MOVE name a destination, a
    // source and a length; the rest start with a uffdio_range. A struct
    // the tracer can't read is the kernel's EFAULT.
    let ranges = match request {
        UFFDIO_COPY | UFFDIO_MOVE => {
            let (dst, src) = pair(view, arg[2])?;
            let (length, _) = pair(view, arg[2].checked_add(16)?)?;
            if request == UFFDIO_MOVE {
                vec![(dst, length), (src, length)]
            } else {
                vec![(dst, length)]
            }
        }
        _ => vec![pair(view, arg[2])?],
    };
    touch(pages.remote(), ranges)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TRAMP: u64 = TRAMPOLINE_BASE;
    const SCRATCH: u64 = TRAMP + 0x1000;
    const PAGE: u64 = 0x1000;
    /// Where the test view keeps guest memory.
    const MEM: u64 = 0x1_0000;

    fn pages() -> ProtectedPages {
        pages_with_scratch(true)
    }

    fn pages_with_scratch(scratch_is_ours: bool) -> ProtectedPages {
        ProtectedPages::new(
            PrivatePage {
                name: "trampoline",
                start: TRAMP,
                end: TRAMP + PAGE,
            },
            PrivatePage {
                name: "repair page",
                start: SCRATCH,
                end: SCRATCH + PAGE,
            },
            scratch_is_ours,
            PAGE,
        )
    }

    /// A guest with a heap below the pages, a `/proc/self/mem` on 3
    /// standing at the trampoline, a pipe on 4, a userfaultfd on 5,
    /// another process's mem on 6, its own mem again through a procfs
    /// it mounted at `/tmp/p` on 7, a procfs file no candidate matches
    /// on 8, a tmpfs lookalike named `/proc/42/mem` on 9, a
    /// descriptor whose identity can't be read on 10, and files on
    /// 1 GiB and 2 MiB hugetlbfs mounts on 13 and 14.
    #[derive(Clone)]
    struct View {
        memory: Vec<(u64, Vec<u8>)>,
        heap: Option<(u64, u64)>,
        shm: Option<u64>,
        fd_pos: Result<u64, i32>,
    }

    impl Default for View {
        fn default() -> Self {
            Self {
                memory: Vec::new(),
                heap: Some((TRAMP - 0x2_0000, TRAMP - 0x1_0000)),
                shm: Some(PAGE),
                fd_pos: Ok(TRAMP),
            }
        }
    }

    impl GuestView for View {
        fn read(&self, address: u64, buf: &mut [u8]) -> bool {
            for (at, bytes) in &self.memory {
                let Some(offset) = address.checked_sub(*at) else {
                    continue;
                };
                let offset = offset as usize;
                if offset + buf.len() <= bytes.len() {
                    buf.copy_from_slice(&bytes[offset..offset + buf.len()]);
                    return true;
                }
            }
            false
        }
        fn fd_link(&self, fd: i32) -> Result<String, i32> {
            match fd {
                3 => Ok("/proc/42/mem".into()),
                4 => Ok("pipe:[7]".into()),
                5 => Ok("anon_inode:[userfaultfd]".into()),
                6 => Ok("/proc/99/task/99/mem".into()),
                7 => Ok("/tmp/p/42/mem".into()),
                8 => Ok("/tmp/x/file".into()),
                9 => Ok("/proc/42/mem".into()),
                10 => Ok("/tmp/unknown".into()),
                // A usable descriptor behind an unreadable link, as a
                // guest that isn't dumpable presents one, on the same
                // inode as 8; and 11, whose identity is unreadable too.
                11 | 12 => Err(libc::EACCES),
                13 | 14 => Ok("/dev/hugepages/file".into()),
                _ => Err(libc::ENOENT),
            }
        }
        fn fd_file(&self, fd: i32) -> Option<FdFile> {
            let file = |procfs: bool, device, inode, regular| FdFile {
                identity: FileIdentity {
                    device,
                    inode,
                    regular,
                },
                procfs,
                hugetlbfs_page_size: None,
            };
            match fd {
                // 3 and 7 are one inode through two mounts of one
                // procfs; 8 sits on another procfs instance entirely.
                3 | 7 => Some(file(true, 22, 100, true)),
                // `statfs` names a pipe for what it is. The mount-table
                // lookup this replaced found no line for one at all, so
                // a fake view that spelled its type hid the bug.
                4 => Some(file(false, 23, 7, false)),
                5 => Some(file(false, 24, 8, false)),
                6 => Some(file(true, 22, 200, true)),
                8 | 12 => Some(file(true, 31, 100, true)),
                9 => Some(file(false, 25, 100, true)),
                13 => Some(FdFile {
                    hugetlbfs_page_size: Some(1 << 30),
                    ..file(false, 26, 100, true)
                }),
                14 => Some(FdFile {
                    hugetlbfs_page_size: Some(0x20_0000),
                    ..file(false, 27, 100, true)
                }),
                _ => None,
            }
        }
        fn proc_mem_file(&self, pid: i32, tid: Option<i32>) -> Option<FileIdentity> {
            let identity = |inode| FileIdentity {
                device: 22,
                inode,
                regular: true,
            };
            match (pid, tid) {
                (42, None) => Some(identity(100)),
                (99, Some(99)) => Some(identity(200)),
                _ => None,
            }
        }
        fn fd_pos(&self, _fd: i32) -> Result<u64, i32> {
            self.fd_pos
        }
        fn heap(&self) -> Option<(u64, u64)> {
            self.heap
        }
        fn shm_size(&self, _shmid: i32) -> Option<u64> {
            self.shm
        }
        fn pid(&self) -> i32 {
            42
        }
    }

    fn words(values: &[u64]) -> Vec<u8> {
        values
            .iter()
            .flat_map(|value| value.to_ne_bytes())
            .collect()
    }

    fn with_memory(values: &[u64]) -> View {
        View {
            memory: vec![(MEM, words(values))],
            ..View::default()
        }
    }

    fn args(values: [u64; 6]) -> SyscallArgs {
        SyscallArgs::new(
            values[0] as usize,
            values[1] as usize,
            values[2] as usize,
            values[3] as usize,
            values[4] as usize,
            values[5] as usize,
        )
    }

    /// One row: a call, and whether the checker refuses it.
    type Row = (&'static str, Sysno, [u64; 6], View, bool);

    /// Every call on the list, each with a refusal and a near miss the
    /// kernel still gets to run, plus the partial overlaps, huge
    /// lengths and unreadable arguments around them.
    #[test]
    fn every_call_that_can_touch_a_private_page_is_checked() {
        let v = View::default;
        let fixed = (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED) as u64;
        let noreplace =
            (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE) as u64;
        let plain = (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64;
        let mut rows: Vec<Row> = vec![
            (
                "mmap fixed over the trampoline",
                Sysno::mmap,
                [TRAMP, PAGE, 7, fixed, u64::MAX, 0],
                v(),
                true,
            ),
            (
                "mmap fixed one byte into it",
                Sysno::mmap,
                [TRAMP - PAGE, PAGE + 1, 7, fixed, u64::MAX, 0],
                v(),
                true,
            ),
            (
                "mmap noreplace on the repair page",
                Sysno::mmap,
                [SCRATCH, PAGE, 3, noreplace, u64::MAX, 0],
                v(),
                true,
            ),
            (
                "mmap fixed huge from below",
                Sysno::mmap,
                [0, u64::MAX, 3, fixed, u64::MAX, 0],
                v(),
                true,
            ),
            (
                "mmap hint inside the trampoline",
                Sysno::mmap,
                [TRAMP, PAGE, 7, plain, u64::MAX, 0],
                v(),
                false,
            ),
            (
                "mmap fixed just below",
                Sysno::mmap,
                [TRAMP - PAGE, PAGE, 7, fixed, u64::MAX, 0],
                v(),
                false,
            ),
            (
                "mmap fixed just above",
                Sysno::mmap,
                [SCRATCH + PAGE, PAGE, 7, fixed, u64::MAX, 0],
                v(),
                false,
            ),
            (
                // 1 byte at the 1 GiB boundary below the trampoline
                // still covers the whole huge page, trampoline included.
                "mmap fixed hugetlb rounded over the trampoline",
                Sysno::mmap,
                [
                    TRAMP & !(0x4000_0000 - 1),
                    1,
                    3,
                    fixed | MAP_HUGETLB | (30 << MAP_HUGE_SHIFT),
                    u64::MAX,
                    0,
                ],
                v(),
                true,
            ),
            (
                "mmap fixed hugetlb just below",
                Sysno::mmap,
                [
                    (TRAMP & !(0x20_0000 - 1)) - 0x20_0000,
                    1,
                    3,
                    fixed | MAP_HUGETLB | (21 << MAP_HUGE_SHIFT),
                    u64::MAX,
                    0,
                ],
                v(),
                false,
            ),
            (
                // No MAP_HUGETLB: a hugetlbfs file maps at its mount's
                // page size anyway, so one byte at the 1 GiB boundary
                // below the trampoline covers it.
                "mmap fixed hugetlbfs file rounded over the trampoline",
                Sysno::mmap,
                [
                    TRAMP & !(0x4000_0000 - 1),
                    1,
                    3,
                    (libc::MAP_PRIVATE | libc::MAP_FIXED) as u64,
                    13,
                    0,
                ],
                v(),
                true,
            ),
            (
                "mmap fixed hugetlbfs file just below",
                Sysno::mmap,
                [
                    (TRAMP & !(0x20_0000 - 1)) - 0x20_0000,
                    1,
                    3,
                    (libc::MAP_PRIVATE | libc::MAP_FIXED) as u64,
                    14,
                    0,
                ],
                v(),
                false,
            ),
            (
                // The flag doesn't move a file's size in either
                // direction. This 1 GiB file carries a flag saying
                // 2 MiB, and one byte at the boundary below the
                // trampoline still covers the whole gigabyte.
                "mmap fixed 1 GiB file with a 2 MiB flag",
                Sysno::mmap,
                [
                    TRAMP & !(0x4000_0000 - 1),
                    1,
                    3,
                    (libc::MAP_PRIVATE | libc::MAP_FIXED) as u64
                        | MAP_HUGETLB
                        | (21 << MAP_HUGE_SHIFT),
                    13,
                    0,
                ],
                v(),
                true,
            ),
            (
                // The same file and flag one size further down, where
                // the gigabyte ends before the trampoline starts.
                "mmap fixed 1 GiB file with a 2 MiB flag, one size below",
                Sysno::mmap,
                [
                    (TRAMP & !(0x4000_0000 - 1)) - 0x4000_0000,
                    1,
                    3,
                    (libc::MAP_PRIVATE | libc::MAP_FIXED) as u64
                        | MAP_HUGETLB
                        | (21 << MAP_HUGE_SHIFT),
                    13,
                    0,
                ],
                v(),
                false,
            ),
            (
                // An ordinary file carrying MAP_HUGETLB gets EINVAL,
                // not a huge page, so the flag rounds nothing here.
                "mmap fixed ordinary file with a hugetlb flag",
                Sysno::mmap,
                [
                    TRAMP & !(0x4000_0000 - 1),
                    1,
                    3,
                    (libc::MAP_PRIVATE | libc::MAP_FIXED) as u64
                        | MAP_HUGETLB
                        | (30 << MAP_HUGE_SHIFT),
                    9,
                    0,
                ],
                v(),
                false,
            ),
            (
                "mmap fixed ordinary file at the same boundary",
                Sysno::mmap,
                [
                    TRAMP & !(0x4000_0000 - 1),
                    1,
                    3,
                    (libc::MAP_PRIVATE | libc::MAP_FIXED) as u64,
                    9,
                    0,
                ],
                v(),
                false,
            ),
            (
                // The tracer can't say what filesystem this is, and
                // the descriptor is there, so it rounds by the
                // largest page rather than passing as ordinary.
                "mmap fixed file the tracer can't identify",
                Sysno::mmap,
                [
                    TRAMP & !(0x4000_0000 - 1),
                    1,
                    3,
                    (libc::MAP_PRIVATE | libc::MAP_FIXED) as u64,
                    10,
                    0,
                ],
                v(),
                true,
            ),
            (
                "mmap fixed missing descriptor",
                Sysno::mmap,
                [
                    TRAMP & !(0x4000_0000 - 1),
                    1,
                    3,
                    (libc::MAP_PRIVATE | libc::MAP_FIXED) as u64,
                    99,
                    0,
                ],
                v(),
                false,
            ),
            (
                "mmap fixed empty",
                Sysno::mmap,
                [TRAMP, 0, 7, fixed, u64::MAX, 0],
                v(),
                false,
            ),
            (
                "mremap source is the trampoline",
                Sysno::mremap,
                [TRAMP, PAGE, PAGE, 1, 0, 0],
                v(),
                true,
            ),
            (
                "mremap zero-size source there",
                Sysno::mremap,
                [TRAMP + 8, 0, PAGE, 1, 0, 0],
                v(),
                true,
            ),
            (
                "mremap fixed onto the repair page",
                Sysno::mremap,
                [MEM, PAGE, PAGE + 1, 3, SCRATCH - 1, 0],
                v(),
                true,
            ),
            (
                "mremap destination without fixed",
                Sysno::mremap,
                [MEM, PAGE, PAGE, 1, TRAMP, 0],
                v(),
                false,
            ),
            (
                "mremap fixed just below",
                Sysno::mremap,
                [MEM, PAGE, PAGE, 3, TRAMP - PAGE, 0],
                v(),
                false,
            ),
            (
                // One native page moved to the 1 GiB boundary below
                // the trampoline, from a source that boundary also
                // divides. A huge-page mapping takes the whole
                // gigabyte at the destination, trampoline included,
                // and nothing here says this source isn't one.
                "mremap fixed, a page a huge page could round over it",
                Sysno::mremap,
                [
                    0x8000_0000,
                    PAGE,
                    PAGE,
                    3,
                    TRAMP & !(LARGEST_HUGE_PAGE - 1),
                    0,
                ],
                v(),
                true,
            ),
            (
                // The same move from a source that's only
                // page-aligned. No huge page size divides both
                // addresses, so the destination keeps the length the
                // guest passed.
                "mremap fixed, a page from a merely page-aligned source",
                Sysno::mremap,
                [
                    0x8000_0000 + PAGE,
                    PAGE,
                    PAGE,
                    3,
                    TRAMP & !(LARGEST_HUGE_PAGE - 1),
                    0,
                ],
                v(),
                false,
            ),
            (
                "shmat remap over the trampoline",
                Sysno::shmat,
                [1, TRAMP, SHM_REMAP, 0, 0, 0],
                v(),
                true,
            ),
            (
                // SHMLBA is the page size, so an attach named inside the
                // trampoline rounds down onto its start. The old 16 KiB
                // boundary also caught this one; the two rows below are
                // the ones it got wrong in either direction.
                "shmat remap rounded down onto it",
                Sysno::shmat,
                [1, TRAMP + PAGE - 1, SHM_REMAP | SHM_RND, 0, 0, 0],
                v(),
                true,
            ),
            (
                // One byte below the trampoline rounds to the page
                // below it, and a segment a byte over a page then covers
                // the trampoline's first byte. A 16 KiB boundary looked
                // 12 KiB lower and passed a shape a native probe watched
                // replace the page.
                "shmat remap rounded just below, a byte over",
                Sysno::shmat,
                [1, TRAMP - 1, SHM_REMAP | SHM_RND, 0, 0, 0],
                View {
                    shm: Some(PAGE + 1),
                    ..v()
                },
                true,
            ),
            (
                // Just above the repair page, touching neither page. The
                // 16 KiB boundary rounded this onto the trampoline and
                // refused an attach the kernel places where it was asked.
                "shmat remap rounded, just above both pages",
                Sysno::shmat,
                [1, TRAMP + 0x2000, SHM_REMAP | SHM_RND, 0, 0, 0],
                v(),
                false,
            ),
            (
                "shmat remap, size unreadable",
                Sysno::shmat,
                [1, TRAMP - PAGE, SHM_REMAP, 0, 0, 0],
                View { shm: None, ..v() },
                true,
            ),
            (
                "shmat plain at the trampoline",
                Sysno::shmat,
                [1, TRAMP, 0, 0, 0, 0],
                v(),
                false,
            ),
            (
                "shmat remap just below",
                Sysno::shmat,
                [1, TRAMP - PAGE, SHM_REMAP, 0, 0, 0],
                v(),
                false,
            ),
            (
                // One byte asked for at the 1 GiB boundary below the
                // trampoline. Procfs reports that byte, but a
                // `SHM_HUGETLB` segment on a 1 GiB page attaches the
                // whole gigabyte, trampoline included, and nothing
                // the tracer can read says this segment isn't one.
                "shmat remap, a byte a huge page could round over it",
                Sysno::shmat,
                [1, TRAMP & !(LARGEST_HUGE_PAGE - 1), SHM_REMAP, 0, 0, 0],
                View {
                    shm: Some(1),
                    ..v()
                },
                true,
            ),
            (
                // The same byte one page up. No page size larger than
                // the native one divides this address, so no
                // huge-page attach can land here and the ordinary
                // answer stands.
                "shmat remap, a byte where no huge page can land",
                Sysno::shmat,
                [
                    1,
                    (TRAMP & !(LARGEST_HUGE_PAGE - 1)) + PAGE,
                    SHM_REMAP,
                    0,
                    0,
                    0,
                ],
                View {
                    shm: Some(1),
                    ..v()
                },
                false,
            ),
            (
                // A 2 MiB boundary below the trampoline, which the
                // trampoline itself sits on: rounding a byte up to
                // that page ends exactly where the trampoline starts.
                "shmat remap, a byte rounding up to the trampoline",
                Sysno::shmat,
                [1, TRAMP - 0x20_0000, SHM_REMAP, 0, 0, 0],
                View {
                    shm: Some(1),
                    ..v()
                },
                false,
            ),
            (
                // The kernel answers growth into a mapping with the
                // old break and malloc carries on, so this is a near
                // miss the run must survive.
                "brk growing into the trampoline",
                Sysno::brk,
                [TRAMP + 1, 0, 0, 0, 0, 0],
                v(),
                false,
            ),
            (
                // The first [heap] line starts at the trampoline here,
                // above the break's true start, and a request below
                // that line still shrinks across both pages.
                "brk below the first heap line, heap past the pages",
                Sysno::brk,
                [TRAMP - 0x2_0000, 0, 0, 0, 0, 0],
                View {
                    heap: Some((TRAMP, SCRATCH + PAGE)),
                    ..v()
                },
                true,
            ),
            (
                "brk shrinking across both pages",
                Sysno::brk,
                [TRAMP - PAGE, 0, 0, 0, 0, 0],
                View {
                    heap: Some((TRAMP - 0x2_0000, SCRATCH + PAGE)),
                    ..v()
                },
                true,
            ),
            (
                // The kernel returns the old break for a request below
                // the start of the break, so a heap far above the
                // pages asking to shrink below itself touches nothing.
                "brk below the heap start, heap far above",
                Sysno::brk,
                [TRAMP - PAGE, 0, 0, 0, 0, 0],
                View {
                    heap: Some((SCRATCH + 0x1_0000, SCRATCH + 0x2_0000)),
                    ..v()
                },
                false,
            ),
            (
                "brk to just below the heap start",
                Sysno::brk,
                [TRAMP - 0x2_0001, 0, 0, 0, 0, 0],
                v(),
                false,
            ),
            (
                // Shrinking exactly to the heap's start is a real
                // shrink, and one whose heap runs past both pages
                // unmaps them.
                "brk shrinking to the heap start across both pages",
                Sysno::brk,
                [TRAMP - 0x2_0000, 0, 0, 0, 0, 0],
                View {
                    heap: Some((TRAMP - 0x2_0000, SCRATCH + PAGE)),
                    ..v()
                },
                true,
            ),
            (
                "brk growing up to it",
                Sysno::brk,
                [TRAMP, 0, 0, 0, 0, 0],
                v(),
                false,
            ),
            ("brk asking", Sysno::brk, [0, 0, 0, 0, 0, 0], v(), false),
            (
                "brk with no heap yet",
                Sysno::brk,
                [TRAMP + PAGE, 0, 0, 0, 0, 0],
                View { heap: None, ..v() },
                false,
            ),
        ];
        // The calls that name their range first.
        for nr in [
            Sysno::munmap,
            Sysno::mprotect,
            Sysno::pkey_mprotect,
            Sysno::madvise,
            Sysno::mseal,
            Sysno::remap_file_pages,
        ] {
            rows.push((
                "range call on the trampoline",
                nr,
                [TRAMP, PAGE, 0, 0, 0, 0],
                v(),
                true,
            ));
            rows.push((
                "range call, last byte of the repair page",
                nr,
                [SCRATCH + PAGE - 1, 1, 0, 0, 0, 0],
                v(),
                true,
            ));
            rows.push((
                "range call huge from below",
                nr,
                [TRAMP - 1, u64::MAX, 0, 0, 0, 0],
                v(),
                true,
            ));
            rows.push((
                "range call just below",
                nr,
                [TRAMP - PAGE, PAGE, 0, 0, 0, 0],
                v(),
                false,
            ));
            rows.push((
                "range call huge from above",
                nr,
                [SCRATCH + PAGE, u64::MAX, 0, 0, 0, 0],
                v(),
                false,
            ));
            rows.push((
                "range call empty",
                nr,
                [TRAMP, 0, 0, 0, 0, 0],
                v(),
                nr == Sysno::remap_file_pages,
            ));
        }
        // Another address space's pages, through iovecs in guest memory.
        let at_tramp = with_memory(&[TRAMP, PAGE]);
        let below = with_memory(&[TRAMP - PAGE, PAGE]);
        let second = with_memory(&[MEM, 8, SCRATCH + PAGE - 1, 1]);
        rows.extend([
            (
                "process_madvise on the trampoline",
                Sysno::process_madvise,
                [3, MEM, 1, 4, 0, 0],
                at_tramp.clone(),
                true,
            ),
            (
                "process_madvise, second iovec",
                Sysno::process_madvise,
                [3, MEM, 2, 4, 0, 0],
                second.clone(),
                true,
            ),
            (
                "process_madvise just below",
                Sysno::process_madvise,
                [3, MEM, 1, 4, 0, 0],
                below.clone(),
                false,
            ),
            (
                "process_madvise, iovecs unreadable",
                Sysno::process_madvise,
                [3, MEM, 1, 4, 0, 0],
                v(),
                false,
            ),
            (
                "process_madvise, too many iovecs",
                Sysno::process_madvise,
                [3, MEM, IOV_MAX + 1, 4, 0, 0],
                at_tramp.clone(),
                false,
            ),
            (
                "process_vm_writev into a sibling",
                Sysno::process_vm_writev,
                [99, MEM, 1, MEM, 1, 0],
                at_tramp.clone(),
                true,
            ),
            (
                "process_vm_writev, second iovec",
                Sysno::process_vm_writev,
                [42, MEM, 1, MEM, 2, 0],
                second,
                true,
            ),
            (
                "process_vm_writev just below",
                Sysno::process_vm_writev,
                [99, MEM, 1, MEM, 1, 0],
                below.clone(),
                false,
            ),
            (
                "process_vm_writev, iovecs unreadable",
                Sysno::process_vm_writev,
                [99, MEM, 1, MEM, 1, 0],
                v(),
                false,
            ),
            // Only the remote count stays 64 bits in the kernel. The
            // other two reach `import_iovec` as an `unsigned`, so
            // 2^32+1 is one iovec there and the call really does touch
            // the trampoline, as a native probe showed for both.
            (
                "process_madvise, count truncated to an unsigned",
                Sysno::process_madvise,
                [3, MEM, (1 << 32) + 1, 4, 0, 0],
                at_tramp.clone(),
                true,
            ),
            (
                "process_vm_writev, remote count past IOV_MAX at 64 bits",
                Sysno::process_vm_writev,
                [99, MEM, 1, MEM, (1 << 32) + 1, 0],
                at_tramp.clone(),
                false,
            ),
            (
                "process_vm_writev, local count truncated to an unsigned",
                Sysno::process_vm_writev,
                [99, MEM, (1 << 32) + 1, MEM, 1, 0],
                at_tramp,
                true,
            ),
        ]);
        // Writes through /proc/<pid>/mem. The iovec lengths are what
        // matter, not where the buffers are.
        let long_iov = with_memory(&[MEM, PAGE, MEM, 1]);
        let short_iov = with_memory(&[MEM, PAGE]);
        rows.extend([
            (
                "write to self mem at its position",
                Sysno::write,
                [3, MEM, 3, 0, 0, 0],
                v(),
                true,
            ),
            (
                "write to a pipe",
                Sysno::write,
                [4, MEM, 3, 0, 0, 0],
                v(),
                false,
            ),
            (
                "write to self mem, nothing",
                Sysno::write,
                [3, MEM, 0, 0, 0, 0],
                v(),
                false,
            ),
            (
                "write to self mem, position unreadable",
                Sysno::write,
                [3, MEM, 3, 0, 0, 0],
                View {
                    fd_pos: Err(libc::EIO),
                    ..v()
                },
                true,
            ),
            (
                // A guest the tracer may not read: the link and the
                // position both answer EACCES, and a plain write is
                // usually stdout. It goes through, under the named gap.
                "write, position refused to the tracer",
                Sysno::write,
                [11, MEM, 3, 0, 0, 0],
                View {
                    fd_pos: Err(libc::EACCES),
                    ..v()
                },
                false,
            ),
            (
                "writev, position refused to the tracer",
                Sysno::writev,
                [11, MEM, 1, 0, 0, 0],
                View {
                    fd_pos: Err(libc::EACCES),
                    ..with_memory(&[MEM, PAGE])
                },
                false,
            ),
            (
                // The file position spelled as -1, so it's the same
                // position-based write as the plain two above.
                "pwritev2 at the position, position refused",
                Sysno::pwritev2,
                [11, MEM, 1, u64::MAX, 0, 0],
                View {
                    fd_pos: Err(libc::EACCES),
                    ..with_memory(&[MEM, PAGE])
                },
                false,
            ),
            (
                // The registers carry an explicit offset, so an
                // unreadable guest doesn't get that one through.
                "pwrite64 onto the trampoline, position refused",
                Sysno::pwrite64,
                [11, MEM, 3, TRAMP, 0, 0],
                View {
                    fd_pos: Err(libc::EACCES),
                    ..v()
                },
                true,
            ),
            (
                "pwrite64 one byte into the trampoline",
                Sysno::pwrite64,
                [3, MEM, 1, TRAMP + PAGE - 1, 0, 0],
                v(),
                true,
            ),
            (
                "pwrite64 into another process",
                Sysno::pwrite64,
                [6, MEM, 3, SCRATCH, 0, 0],
                v(),
                true,
            ),
            (
                "pwrite64 just below",
                Sysno::pwrite64,
                [3, MEM, PAGE, TRAMP - PAGE, 0, 0],
                v(),
                false,
            ),
            (
                "pwrite64 at a negative offset",
                Sysno::pwrite64,
                [3, MEM, 3, u64::MAX, 0, 0],
                v(),
                false,
            ),
            (
                "writev running over the trampoline",
                Sysno::writev,
                [3, MEM, 2, 0, 0, 0],
                View {
                    fd_pos: Ok(TRAMP - PAGE),
                    ..long_iov.clone()
                },
                true,
            ),
            (
                "writev stopping at it",
                Sysno::writev,
                [3, MEM, 1, 0, 0, 0],
                View {
                    fd_pos: Ok(TRAMP - PAGE),
                    ..short_iov.clone()
                },
                false,
            ),
            (
                "pwritev onto the repair page",
                Sysno::pwritev,
                [3, MEM, 1, SCRATCH, 0, 0],
                short_iov.clone(),
                true,
            ),
            (
                "pwritev just above",
                Sysno::pwritev,
                [3, MEM, 1, SCRATCH + PAGE, 0, 0],
                short_iov.clone(),
                false,
            ),
            (
                "pwritev2 at the file position",
                Sysno::pwritev2,
                [3, MEM, 1, u64::MAX, 0, 0],
                short_iov.clone(),
                true,
            ),
            (
                "pwritev2 just below",
                Sysno::pwritev2,
                [3, MEM, 1, TRAMP - PAGE, 0, 0],
                short_iov,
                false,
            ),
            (
                "writev, iovecs unreadable",
                Sysno::writev,
                [3, MEM, 1, 0, 0, 0],
                v(),
                false,
            ),
            (
                // An int count: 2^32+1 is one iovec for the kernel.
                "writev, count truncated to an int",
                Sysno::writev,
                [3, MEM, (1 << 32) + 1, 0, 0, 0],
                with_memory(&[MEM, PAGE]),
                true,
            ),
        ]);
        // The userfaultfd ioctls.
        for request in USERFAULTFD_IOCTLS {
            let (hit, miss) = match *request {
                UFFDIO_COPY | UFFDIO_MOVE => (
                    with_memory(&[TRAMP, MEM, PAGE, 0]),
                    with_memory(&[TRAMP - PAGE, MEM, PAGE, 0]),
                ),
                _ => (
                    with_memory(&[SCRATCH, PAGE]),
                    with_memory(&[SCRATCH + PAGE, PAGE]),
                ),
            };
            rows.push((
                "userfaultfd ioctl on a private page",
                Sysno::ioctl,
                [5, u64::from(*request), MEM, 0, 0, 0],
                hit,
                true,
            ));
            rows.push((
                "userfaultfd ioctl beside one",
                Sysno::ioctl,
                [5, u64::from(*request), MEM, 0, 0, 0],
                miss,
                false,
            ));
        }
        rows.extend([
            (
                "UFFDIO_MOVE out of the trampoline",
                Sysno::ioctl,
                [5, u64::from(UFFDIO_MOVE), MEM, 0, 0, 0],
                with_memory(&[MEM, TRAMP, PAGE, 0]),
                true,
            ),
            (
                "UFFDIO_COPY reading the trampoline",
                Sysno::ioctl,
                [5, u64::from(UFFDIO_COPY), MEM, 0, 0, 0],
                with_memory(&[MEM, TRAMP, PAGE, 0]),
                false,
            ),
            (
                "userfaultfd request on a pipe",
                Sysno::ioctl,
                [4, u64::from(UFFDIO_REGISTER), MEM, 0, 0, 0],
                with_memory(&[TRAMP, PAGE]),
                false,
            ),
            (
                // Linux 7.2, and the loop above covers it through the
                // list; named here with its mode word so a reader can
                // see the struct shape the checker reads.
                "UFFDIO_RWPROTECT on the trampoline",
                Sysno::ioctl,
                [5, u64::from(UFFDIO_RWPROTECT), MEM, 0, 0, 0],
                with_memory(&[TRAMP, PAGE, 1]),
                true,
            ),
            (
                "UFFDIO_API",
                Sysno::ioctl,
                [5, 0xc018_aa3f, MEM, 0, 0, 0],
                with_memory(&[TRAMP, PAGE]),
                false,
            ),
            (
                // The other Linux 7.2 request toggles descriptor mode
                // bits and names no range.
                "UFFDIO_SET_MODE",
                Sysno::ioctl,
                [5, 0x4010_aa0a, MEM, 0, 0, 0],
                with_memory(&[TRAMP, PAGE]),
                false,
            ),
            (
                "userfaultfd struct unreadable",
                Sysno::ioctl,
                [5, u64::from(UFFDIO_REGISTER), MEM, 0, 0, 0],
                v(),
                false,
            ),
            (
                "an ordinary ioctl",
                Sysno::ioctl,
                [5, 0x5401, TRAMP, 0, 0, 0],
                v(),
                false,
            ),
        ]);
        for (name, nr, values, view, refused) in &rows {
            let got = private_page_touch(*nr, &args(*values), &pages(), view);
            assert_eq!(
                got.is_some(),
                *refused,
                "{name}: {nr} {values:x?} gave {got:?}"
            );
            assert!(checks_private_pages(*nr), "{nr} isn't on the call list");
        }
        // The list is the single source: every call on it has rows
        // above, and no row names a call off it.
        for nr in PRIVATE_PAGE_SYSCALLS {
            assert!(rows.iter().any(|row| row.1 == *nr), "{nr} has no row");
            assert!(
                rows.iter().any(|row| row.1 == *nr && row.4),
                "{nr} has no refusal"
            );
            assert!(
                rows.iter().any(|row| row.1 == *nr && !row.4),
                "{nr} has no near miss"
            );
        }
    }

    /// A repair page the backend didn't set up is the guest's, and a
    /// call aimed at another process still can't name its address.
    #[test]
    fn a_repair_page_that_isnt_ours_stays_guest_memory() {
        let pages = pages_with_scratch(false);
        let fixed = (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED) as u64;
        let view = with_memory(&[SCRATCH, PAGE]);
        assert_eq!(
            private_page_touch(
                Sysno::mmap,
                &args([SCRATCH, PAGE, 3, fixed, u64::MAX, 0]),
                &pages,
                &view
            ),
            None
        );
        assert!(
            private_page_touch(
                Sysno::mmap,
                &args([TRAMP, PAGE, 3, fixed, u64::MAX, 0]),
                &pages,
                &view
            )
            .is_some()
        );
        assert!(
            private_page_touch(
                Sysno::process_vm_writev,
                &args([99, MEM, 1, MEM, 1, 0]),
                &pages,
                &view
            )
            .is_some(),
            "the target may have a repair page of Reverie's"
        );
        assert!(
            private_page_touch(
                Sysno::process_vm_writev,
                &args([42, MEM, 1, MEM, 1, 0]),
                &pages,
                &view
            )
            .is_some(),
            "equal pid numbers across namespaces don't prove self"
        );
        // A userfaultfd may be a sibling's, handed over with
        // SCM_RIGHTS, so it acts on that sibling's address space and
        // its repair page counts even where the caller has none.
        assert!(
            private_page_touch(
                Sysno::ioctl,
                &args([5, u64::from(UFFDIO_REGISTER), MEM, 0, 0, 0]),
                &pages,
                &view
            )
            .is_some(),
            "the userfaultfd may belong to a guest with a repair page"
        );
        // The caller's own mem, by contrast, is proven local by inode
        // even through the procfs it mounted at /tmp/p, so the address
        // stays its own memory there.
        assert_eq!(
            private_page_touch(
                Sysno::pwrite64,
                &args([7, MEM, 3, SCRATCH, 0, 0]),
                &pages,
                &view
            ),
            None
        );
    }

    /// A descriptor's path decides nothing. Identity does, and where
    /// identity can't settle whose memory a procfs file reaches, the
    /// write is checked against both addresses instead of passing.
    #[test]
    fn proc_mem_is_decided_by_identity_not_by_path() {
        let view = View::default();
        let at = |fd, offset| {
            private_page_touch(
                Sysno::pwrite64,
                &args([fd, MEM, 3, offset, 0, 0]),
                &pages(),
                &view,
            )
        };
        // The guest's own procfs at /tmp/p reaches the trampoline
        // exactly as /proc does, which a literal prefix missed.
        assert!(at(7, TRAMP).is_some());
        // A bind mount, or another pid namespace's procfs: no
        // candidate matches, and both addresses still count.
        assert!(at(8, TRAMP).is_some());
        assert!(at(8, SCRATCH).is_some());
        assert_eq!(at(8, TRAMP - PAGE), None, "a known range beside them");
        // A lookalike path on tmpfs reaches no process memory.
        assert_eq!(at(9, TRAMP), None);
        // An identity the tracer can't read isn't a pass.
        assert!(at(10, TRAMP).is_some());
        // Neither is an unreadable link: only ENOENT (fd 99) says the
        // descriptor isn't there, while EACCES leaves a usable one.
        assert!(at(11, TRAMP).is_some(), "EACCES, identity unreadable");
        assert!(at(12, TRAMP).is_some(), "EACCES on a procfs file");
        assert_eq!(at(12, TRAMP - PAGE), None, "a known range beside them");
        assert_eq!(at(99, TRAMP), None, "ENOENT is the kernel's EBADF");
        let no_pos = View {
            fd_pos: Err(libc::EIO),
            ..View::default()
        };
        for fd in [8, 10] {
            assert!(
                private_page_touch(
                    Sysno::write,
                    &args([fd, MEM, 3, 0, 0, 0]),
                    &pages(),
                    &no_pos,
                )
                .is_some(),
                "fd {fd} at an unreadable position"
            );
        }
    }

    /// A tagged spelling of the trampoline is the trampoline.
    #[test]
    fn a_tagged_address_doesnt_slip_past() {
        #[cfg(target_arch = "aarch64")]
        let tagged = TRAMP | (0x5a << 56);
        #[cfg(not(target_arch = "aarch64"))]
        let tagged = TRAMP | (1 << 48);
        assert!(
            private_page_touch(
                Sysno::munmap,
                &args([tagged, PAGE, 0, 0, 0, 0]),
                &pages(),
                &View::default()
            )
            .is_some()
        );
    }

    #[test]
    fn proc_mem_candidates_come_from_the_tail() {
        assert_eq!(proc_mem_candidate("/proc/42/mem"), Some((42, None)));
        assert_eq!(
            proc_mem_candidate("/proc/42/task/43/mem"),
            Some((42, Some(43)))
        );
        assert_eq!(
            proc_mem_candidate("/proc/42/mem (deleted)"),
            Some((42, None))
        );
        // The mount point is the guest's choice, so it doesn't matter
        // here; the inode comparison is what settles the candidate.
        assert_eq!(proc_mem_candidate("/tmp/p/42/mem"), Some((42, None)));
        assert_eq!(
            proc_mem_candidate("/tmp/p/42/task/43/mem"),
            Some((42, Some(43)))
        );
        for link in [
            "/proc/42/maps",
            "/proc/self/mem",
            "/tmp/x/mem",
            "/tmp/x/file",
            "/proc/42/task/x/mem",
            "/proc/42/task/mem",
            "/proc/42/mem/extra",
            "pipe:[7]",
        ] {
            assert_eq!(proc_mem_candidate(link), None, "{link}");
        }
    }
    #[test]
    fn descriptor_positions_and_namespaces_dont_slip_past() {
        let high = 0x8000_0000_0000_0000 | TRAMP;
        let view = View {
            fd_pos: Ok(high),
            ..with_memory(&[MEM, PAGE])
        };
        for (nr, a) in [
            (Sysno::write, [3, MEM, PAGE, 0, 0, 0]),
            (Sysno::pwritev2, [3, MEM, 1, u64::MAX, 0, 0]),
        ] {
            let got = private_page_touch(nr, &args(a), &pages(), &view);
            #[cfg(target_arch = "aarch64")]
            assert!(got.is_some(), "{nr:?} at a tagged descriptor position");
            #[cfg(not(target_arch = "aarch64"))]
            assert_eq!(got, None, "{nr:?} has no x86 tag to strip");
        }
        for nr in [Sysno::pwrite64, Sysno::pwritev] {
            let a = if nr == Sysno::pwrite64 {
                [3, MEM, PAGE, high, 0, 0]
            } else {
                [3, MEM, 1, high, 0, 0]
            };
            assert_eq!(
                private_page_touch(nr, &args(a), &pages(), &view),
                None,
                "explicit negative offset is EINVAL"
            );
        }
        let sibling = with_memory(&[SCRATCH, PAGE]);
        assert!(
            private_page_touch(
                Sysno::process_vm_writev,
                &args([42, MEM, 1, MEM, 1, 0]),
                &pages_with_scratch(false),
                &sibling
            )
            .is_some(),
            "equal pid numbers don't prove self"
        );
        assert!(
            private_page_touch(
                Sysno::remap_file_pages,
                &args([TRAMP, 0, 0, 0, 0, 0]),
                &pages(),
                &View::default()
            )
            .is_some(),
            "zero size means to the end of the mapping"
        );
    }
}
