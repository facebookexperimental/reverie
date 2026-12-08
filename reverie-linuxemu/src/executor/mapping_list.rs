/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! A process's mappings as Linux lists them in `/proc/<pid>/maps`
//! (`reverie::Guest::memory_map`): what each mapping maps
//! ([`MappedObject`]), given to the guest memory when the mapping is placed,
//! and the list built from the memory's pages ([`list_mappings`]).
//!
//! The guest memory keeps pages, not mappings
//! (`GuestMemory::user_mapping_runs`): each page's declared protection and
//! flags, its file offset, whether it is shared, and the identity of what
//! the mapping that placed it maps, which follows the page through a move,
//! a fork's copy and a protection change. This module decides, from those
//! pages, the lines Linux prints. Linux keeps one `vm_area_struct` per
//! mapping and merges two adjacent ones when their flags, file, file offsets
//! and name agree, and, for anonymous memory, their `anon_vma`
//! (`is_mergeable_vma` and `is_mergeable_anon_vma` in `mm/vma.c`). Adjacent
//! pages here make one line when their protection and provider flags agree,
//! both or neither are shared, and they map nothing, or the same open file
//! (one `struct file`: the same description, `kcmp(2)`'s `KCMP_FILE`) at
//! contiguous offsets, or the same shared anonymous object at contiguous
//! offsets.
//!
//! Two flags stick to a merged mapping rather than keep it apart
//! ([`STICKY_FLAGS`]): a line has one if any of its pages has it.
//!
//! Each line reports Linux's `vm_flags` where they are established
//! (`super::vm_flags::line_vm_flags`).
//!
//! Where that differs from Linux, the difference is Linux's history of
//! `anon_vma`s, which no page holds: two private anonymous mappings that
//! each took an `anon_vma` of its own, by a write fault, before a call made
//! them adjacent with equal protection stay two lines on Linux and are one
//! here. In the stack window the lineage the executor keeps for a fork's
//! inherited mappings (`ElfExecutor::keep_inherited_stack_mappings_apart`)
//! keeps those apart as Linux does.
//!
//! The list is complete, or it says it is not: a page whose mapping is not
//! known (no declared protection, or a file page with no identity) is left
//! out with every line that touches it, which may be part of the same
//! mapping, and the list is marked incomplete, so that each line it gives is
//! exact and no reader sees part of the address space as all of it. In the
//! stack window one such page still empties the whole list
//! (`ElfExecutor::memory_map`). The backend's own pages (bootstrap, program
//! headers, Tool scratch, and the inaccessible range kept where the host's
//! vDSO lies, [`MappedObject::Hidden`]) are not the guest's mappings and are
//! not listed. The kernel's own mappings are not listed either, because this
//! backend gives the guest none: no `[vdso]`, `[vvar]` or `[vsyscall]`, as
//! Linux lists none for a kernel booted with `vdso=0` and `vsyscall=none`.

use std::collections::BTreeMap;
use std::os::fd::AsRawFd;
use std::os::fd::FromRawFd;
use std::os::fd::RawFd;
use std::os::unix::ffi::OsStrExt;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::PoisonError;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;

use super::host_mount;
use super::host_mount::MountId;
use super::mm::FLAG_ACCOUNT_UNKNOWN;
use super::mm::FLAG_HUGEPAGE;
use super::mm::FLAG_HUGETLB;
use super::mm::FLAG_MAYBE_GUARD;
use super::mm::FLAG_NOHUGEPAGE;
use super::vm_flags::FileVmFacts;
use super::vm_flags::FlagBacking;
pub(crate) use super::vm_flags::MapShape;
use crate::GuestMemory;
use crate::memory::DeclaredMapping;
use crate::memory::MappingIdentity;
use crate::memory::USER_STACK_TOP;
use crate::memory::UserMappingRun;

/// The provider flags that stick to a merged mapping instead of keeping it
/// apart (`DeclaredMapping::flags`): two lines that differ only in these
/// merge, and the line has each if any of its pages has it. Linux's
/// `VM_MAYBE_GUARD` is sticky (`VMA_STICKY_FLAGS`); `FLAG_ACCOUNT_UNKNOWN`
/// is no flag of Linux's, only a doubt about `VM_ACCOUNT`, which the pages
/// keep, so the lines stay as they were without it.
pub(crate) const STICKY_FLAGS: u16 = FLAG_ACCOUNT_UNKNOWN | FLAG_MAYBE_GUARD;

/// What a mapping maps, as Linux names it in `maps`
/// ([`crate::memory::MappingIdentity`] holds one).
pub(crate) enum MappedObject {
    /// A file, mapped through one open file description: the host file the
    /// guest's descriptor stands for, kept open as Linux's mapping keeps its
    /// `struct file`. Its name is read when the list is, so that it is the
    /// file's name then (`d_path`, ` (deleted)` included).
    File {
        file: Arc<std::fs::File>,
        /// The superblock's device (`i_sb->s_dev`), as Linux prints it.
        raw_device: u64,
        raw_inode: u64,
        /// What decides the mapping's flags, as it was when the mapping was
        /// made (`None`: not known).
        vm_facts: Option<FileVmFacts>,
        /// Whether a line's `THPeligible` is asked of the host kernel when
        /// the list is taken (`vm_flags::thp_eligibility_is_probed`).
        probe_thp: bool,
    },
    /// `MAP_SHARED | MAP_ANONYMOUS` memory, which Linux backs with a shmem
    /// file of its own named `/dev/zero (deleted)` (`shmem_zero_setup`). The
    /// device and inode are those of a host shmem file made for the mapping
    /// and kept open while it is, so they name one object, as the kernel's
    /// do, for the mapping and every copy a fork makes.
    SharedAnonymous {
        _object: std::fs::File,
        raw_device: u64,
        raw_inode: u64,
        /// The user address the mapping was made at, from which each page's
        /// offset in the object is its distance.
        origin: u64,
        /// Set once part of the mapping moved (`mremap(2)`), after which a
        /// page's distance from `origin` is no longer its offset.
        moved: AtomicBool,
    },
    /// Pages this backend keeps for itself that Linux does not map.
    Hidden,
}

impl MappedObject {
    /// The identity of mappings of `file` made now with each of `shapes`,
    /// or `None` where the host cannot describe the file. It holds the facts
    /// that decide the mappings' flags, read now, as Linux fixes them when it
    /// maps the file ([`FileVmFacts::of`], which probes each shape of a file
    /// on overlayfs).
    pub(crate) fn file(file: &Arc<std::fs::File>, shapes: &[MapShape]) -> Option<MappingIdentity> {
        let (st_dev, raw_inode) = fstat_identity(file.as_raw_fd())?;
        let raw_device = superblock_device(file.as_raw_fd()).unwrap_or(st_dev);
        Some(MappingIdentity::new(MappedObject::File {
            file: file.clone(),
            raw_device,
            raw_inode,
            vm_facts: FileVmFacts::of(file, shapes),
            probe_thp: super::vm_flags::thp_eligibility_is_probed(file),
        }))
    }

    /// The identity of a mapping with `shape` of the host file `file` holds,
    /// through a descriptor of its own for the same open file description.
    pub(crate) fn file_from(file: &std::fs::File, shape: MapShape) -> Option<MappingIdentity> {
        Self::file(&Arc::new(file.try_clone().ok()?), &[shape])
    }

    /// The identity of a new `MAP_SHARED | MAP_ANONYMOUS` mapping made at
    /// user address `origin`, or `None` where the host cannot make its
    /// object.
    pub(crate) fn shared_anonymous(origin: u64) -> Option<MappingIdentity> {
        // SAFETY: the name is NUL-terminated; the result is checked.
        let fd = unsafe { libc::memfd_create(c"dev/zero".as_ptr(), libc::MFD_CLOEXEC) };
        if fd < 0 {
            return None;
        }
        // SAFETY: memfd_create returned a new descriptor this owns.
        let object = unsafe { std::fs::File::from_raw_fd(fd) };
        let (raw_device, raw_inode) = fstat_identity(object.as_raw_fd())?;
        Some(MappingIdentity::new(MappedObject::SharedAnonymous {
            _object: object,
            raw_device,
            raw_inode,
            origin,
            moved: AtomicBool::new(false),
        }))
    }

    /// The identity of pages this backend keeps for itself.
    pub(crate) fn hidden() -> MappingIdentity {
        MappingIdentity::new(MappedObject::Hidden)
    }

    /// Notes that part of a shared anonymous mapping moved, so that its
    /// pages' offsets are no longer known.
    pub(crate) fn note_moved(identity: &MappingIdentity) {
        if let Some(MappedObject::SharedAnonymous { moved, .. }) = identity.downcast_ref() {
            moved.store(true, Ordering::Relaxed);
        }
    }
}

/// The device and inode `fstat(2)` gives host descriptor `fd`.
fn fstat_identity(fd: libc::c_int) -> Option<(u64, u64)> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: fstat writes at most one stat, read only on success.
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: fstat succeeded.
    let stat = unsafe { stat.assume_init() };
    Some((stat.st_dev, stat.st_ino))
}

/// The superblock devices [`superblock_device`] has found, by the unique id
/// of the mount each was found for (`STATX_MNT_ID_UNIQUE`, an id Linux never
/// gives a second mount). A mount's superblock is fixed for the mount's
/// life, so each mount is asked about once rather than at every mapping of a
/// file on it: every file `mmap` asks.
static SUPERBLOCK_DEVICES: Mutex<BTreeMap<u64, u64>> = Mutex::new(BTreeMap::new());

/// The device number of the superblock of host descriptor `fd`'s file, which
/// Linux prints in `maps` (`i_sb->s_dev`) and which need not be the file's
/// `st_dev` (btrfs gives each subvolume one of its own), as
/// [`host_mount::superblock_device`] finds it, once per mount where the host
/// kernel names mounts uniquely ([`SUPERBLOCK_DEVICES`]). `None` where the
/// mount is in no namespace the supervisor sees (an internal one, such as a
/// memfd's), whose files' `st_dev` is the superblock's, or where the host
/// cannot tell.
fn superblock_device(fd: libc::c_int) -> Option<u64> {
    let mount = host_mount::mount_id(fd).ok()?;
    if let MountId::Unique(id) = mount
        && let Some(device) = SUPERBLOCK_DEVICES
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&id)
    {
        return Some(*device);
    }
    let device = host_mount::superblock_device(fd, mount).ok()??;
    if let MountId::Unique(id) = mount {
        SUPERBLOCK_DEVICES
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, device);
    }
    Some(device)
}

/// The name `maps` prints for the file host descriptor `fd` holds: the
/// supervisor's `readlink` of its own `/proc/self/fd/<fd>` (`d_path`'s text,
/// ` (deleted)` included), with each newline written as `\012`, as
/// `seq_path` writes it.
fn file_name(fd: libc::c_int) -> Option<Vec<u8>> {
    #[cfg(any(test, feature = "test-support"))]
    if FILE_NAME_FAILS_TEST_HOOK.with(std::cell::Cell::get) {
        return None;
    }
    let path = crate::host_proc::read_link(&format!("self/fd/{fd}")).ok()?;
    let mut name = Vec::new();
    for byte in path.as_os_str().as_bytes() {
        if *byte == b'\n' {
            name.extend_from_slice(b"\\012");
        } else {
            name.push(*byte);
        }
    }
    (!name.is_empty()).then_some(name)
}

#[cfg(test)]
thread_local! {
    /// Makes this thread's next `compare_descriptions` fail its `kcmp`, as a
    /// kernel without `CONFIG_KCMP` (ENOSYS) or a policy that denies it
    /// (EPERM) would.
    pub(crate) static KCMP_FAILS_TEST_HOOK: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    /// While set, makes this thread's `compare_descriptions` fail its
    /// `F_DUPFD_QUERY`, as a kernel before 6.10 would (EINVAL).
    pub(crate) static DUPFD_QUERY_FAILS_TEST_HOOK: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    /// While set, makes this thread's `descriptions_comparable` answer no, as
    /// on a host where neither way of comparing works.
    pub(crate) static DESCRIPTIONS_INCOMPARABLE_TEST_HOOK: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    /// While set, makes this thread's `file_name` fail, as a readlink of the
    /// descriptor's `/proc/self/fd` entry that does not answer would, so a
    /// file line cannot be stated.
    pub(crate) static FILE_NAME_FAILS_TEST_HOOK: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// In a test-support build, makes this thread's statement of a file line's
/// name fail while `fail` is set, as a readlink of the descriptor's
/// `/proc/self/fd` entry that does not answer would: a list of mappings that
/// holds a file line then fails as a whole, while an answer that states no
/// line (`lists_a_mapping_in`) still answers. For a test that tells which of
/// the two a backend's `Guest::memory_map_overlaps` reached.
#[cfg(any(test, feature = "test-support"))]
pub fn fail_file_names_for_test(fail: bool) {
    FILE_NAME_FAILS_TEST_HOOK.with(|hook| hook.set(fail));
}

/// Whether host descriptors `a` and `b` are one open file description, or
/// `None` if neither way of asking can tell: `kcmp`'s `KCMP_FILE`, which
/// needs `CONFIG_KCMP` and a policy that allows it (seccomp profiles that
/// deny `kcmp`, Docker's default among them, do not), then `fcntl`'s
/// `F_DUPFD_QUERY`, which needs Linux 6.10.
pub(crate) fn compare_descriptions(a: RawFd, b: RawFd) -> Option<bool> {
    #[cfg(test)]
    let kcmp_fails = KCMP_FAILS_TEST_HOOK.with(|fails| fails.replace(false));
    #[cfg(not(test))]
    let kcmp_fails = false;
    let kcmp = if kcmp_fails { None } else { kcmp_files(a, b) };
    kcmp.or_else(|| {
        #[cfg(test)]
        if DUPFD_QUERY_FAILS_TEST_HOOK.with(std::cell::Cell::get) {
            return None;
        }
        query_duplicate(a, b)
    })
}

/// Which ways of comparing open file descriptions this host answers
/// ([`compare_descriptions`]), as one probe of a pipe's two ends found them.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ComparisonProbe {
    pub(crate) kcmp: bool,
    pub(crate) dupfd_query: bool,
}

/// The ways of comparing open file descriptions that this host answers,
/// probed once, when the first guest is loaded, before it has a descriptor:
/// whether each tells a pipe's read end from itself and from its write end.
/// A probe that cannot make its pipe finds neither, and says so in the log.
pub(crate) fn comparison_probe() -> ComparisonProbe {
    static PROBE: std::sync::OnceLock<ComparisonProbe> = std::sync::OnceLock::new();
    *PROBE.get_or_init(|| {
        let mut ends = [-1; 2];
        // SAFETY: ends has room for the two descriptors pipe2 returns.
        if unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            tracing::error!(
                "KVM could not make the pipe that probes how this host compares open file \
                 descriptions ({}); no pidfd can join an epoll in this process",
                std::io::Error::last_os_error(),
            );
            return ComparisonProbe {
                kcmp: false,
                dupfd_query: false,
            };
        }
        // SAFETY: pipe2 returned two new descriptors that nothing else owns.
        let (read, write) = unsafe {
            (
                std::fs::File::from_raw_fd(ends[0]),
                std::fs::File::from_raw_fd(ends[1]),
            )
        };
        let answers = |compare: fn(RawFd, RawFd) -> Option<bool>| {
            compare(read.as_raw_fd(), read.as_raw_fd()) == Some(true)
                && compare(read.as_raw_fd(), write.as_raw_fd()) == Some(false)
        };
        ComparisonProbe {
            kcmp: answers(kcmp_files),
            dupfd_query: answers(query_duplicate),
        }
    })
}

/// Whether this host can compare open file descriptions at all
/// ([`comparison_probe`]).
pub(crate) fn descriptions_comparable() -> bool {
    #[cfg(test)]
    if DESCRIPTIONS_INCOMPARABLE_TEST_HOOK.with(std::cell::Cell::get) {
        return false;
    }
    let probe = comparison_probe();
    probe.kcmp || probe.dupfd_query
}

/// `fcntl(a, F_DUPFD_QUERY, b)`: whether `b` is `a`'s open file description,
/// or `None` if the kernel, before 6.10, does not know the command.
fn query_duplicate(a: RawFd, b: RawFd) -> Option<bool> {
    // F_LINUX_SPECIFIC_BASE + 3 (include/uapi/linux/fcntl.h).
    const F_DUPFD_QUERY: libc::c_int = 1024 + 3;
    // SAFETY: F_DUPFD_QUERY reads no memory of this process.
    let answer = unsafe { libc::fcntl(a, F_DUPFD_QUERY, b) };
    (answer >= 0).then_some(answer == 1)
}

/// `kcmp(KCMP_FILE)` of this process's host descriptors `a` and `b`, or
/// `None` if it fails.
fn kcmp_files(a: RawFd, b: RawFd) -> Option<bool> {
    const KCMP_FILE: libc::c_int = 0;
    // SAFETY: getpid has no preconditions.
    let pid = unsafe { libc::getpid() };
    // SAFETY: kcmp reads no memory of this process.
    let answer = unsafe {
        libc::syscall(
            libc::SYS_kcmp,
            pid,
            pid,
            KCMP_FILE,
            a as libc::c_ulong,
            b as libc::c_ulong,
        )
    };
    (answer >= 0).then_some(answer == 0)
}

/// Whether host descriptors `a` and `b` are one open file description. A
/// comparison that fails answers no.
fn same_description(a: &std::fs::File, b: &std::fs::File) -> bool {
    compare_descriptions(a.as_raw_fd(), b.as_raw_fd()) == Some(true)
}

/// What a process's image fixed that its list reads: where its first
/// thread's stack started (`mm->start_stack`), where its program break
/// started (`mm->start_brk`), and whether it runs with the
/// `READ_IMPLIES_EXEC` personality.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ImageMapFacts {
    pub(crate) start_stack: u64,
    pub(crate) start_brk: u64,
    pub(crate) read_implies_exec: bool,
    /// The host's facts the run captured (`LoadedStaticElf::host_vm_facts`).
    pub(crate) host: super::vm_flags::HostVmFacts,
}

impl ImageMapFacts {
    pub(crate) fn of(state: &crate::elf::LoadedStaticElf) -> Self {
        Self {
            start_stack: state.stack_pointer,
            start_brk: state.mm.heap_base,
            read_implies_exec: state.linux_personality & super::facts::READ_IMPLIES_EXEC != 0,
            host: state.host_vm_facts,
        }
    }
}

/// What one line maps.
enum LineBacking {
    Anonymous,
    File {
        file: Arc<std::fs::File>,
        raw_device: u64,
        raw_inode: u64,
        offset: u64,
        vm_facts: Option<FileVmFacts>,
        probe_thp: bool,
    },
    SharedAnonymous {
        identity: MappingIdentity,
        raw_device: u64,
        raw_inode: u64,
        offset: u64,
    },
}

/// One line being built from runs of pages.
struct Line {
    start: u64,
    end: u64,
    /// The first run's declared mapping; every run of the line has the same
    /// but for [`STICKY_FLAGS`].
    declared: DeclaredMapping,
    /// The [`STICKY_FLAGS`] any run of the line has.
    sticky: u16,
    /// The [`STICKY_FLAGS`] every run of the line has.
    sticky_everywhere: u16,
    shared: bool,
    backing: LineBacking,
}

impl Line {
    /// The line of `run`: `Ok(None)` for the backend's own pages, `Err(())`
    /// for pages whose mapping is not known.
    fn of(run: &UserMappingRun) -> Result<Option<Self>, ()> {
        let object = run
            .identity
            .as_ref()
            .and_then(MappingIdentity::downcast_ref::<MappedObject>);
        if matches!(object, Some(MappedObject::Hidden)) {
            return Ok(None);
        }
        let declared = run.declared.ok_or(())?;
        let backing = match (object, run.file_offset, run.shared_anonymous) {
            (
                Some(MappedObject::File {
                    file,
                    raw_device,
                    raw_inode,
                    vm_facts,
                    probe_thp,
                }),
                Some(offset),
                false,
            ) => LineBacking::File {
                file: file.clone(),
                raw_device: *raw_device,
                raw_inode: *raw_inode,
                offset,
                vm_facts: *vm_facts,
                probe_thp: *probe_thp,
            },
            (
                Some(MappedObject::SharedAnonymous {
                    raw_device,
                    raw_inode,
                    origin,
                    moved,
                    ..
                }),
                None,
                true,
            ) if !moved.load(Ordering::Relaxed) && run.start >= *origin => {
                LineBacking::SharedAnonymous {
                    identity: run.identity.clone().ok_or(())?,
                    raw_device: *raw_device,
                    raw_inode: *raw_inode,
                    offset: run.start - origin,
                }
            }
            (None, None, false) if !run.shared_file => LineBacking::Anonymous,
            _ => return Err(()),
        };
        let shared = run.shared_file || run.shared_anonymous;
        Ok(Some(Self {
            start: run.start,
            end: run.end,
            declared,
            sticky: declared.flags & STICKY_FLAGS,
            sticky_everywhere: declared.flags & STICKY_FLAGS,
            shared,
            backing,
        }))
    }

    /// Adds `next`, which [`Line::merges_with`] this line, to it. A file
    /// line's facts stay known only while every part's are: those of the
    /// parts with known facts agree on the flags (`merges_with`), and a part
    /// whose facts are not known makes the whole line's not known, so that
    /// no part's flags are reported from another's facts.
    fn absorb(&mut self, next: &Line) {
        self.end = next.end;
        self.sticky |= next.sticky;
        self.sticky_everywhere &= next.sticky_everywhere;
        if let (
            LineBacking::File { vm_facts, .. },
            LineBacking::File {
                vm_facts: next_facts,
                ..
            },
        ) = (&mut self.backing, &next.backing)
            && next_facts.is_none()
        {
            *vm_facts = None;
        }
    }

    /// Whether `next`, which starts where this line ends, is part of the same
    /// mapping on Linux (see the module documentation).
    fn merges_with(&self, next: &Line) -> bool {
        self.merges_but_for_file_facts(next)
            && match (&self.backing, &next.backing) {
                (
                    LineBacking::File { vm_facts, .. },
                    LineBacking::File {
                        vm_facts: next_facts,
                        ..
                    },
                ) => !super::vm_flags::file_flags_differ(
                    vm_facts.as_ref(),
                    next_facts.as_ref(),
                    self.declared.flags & !STICKY_FLAGS,
                    self.shared,
                ),
                _ => true,
            }
    }

    /// [`Line::merges_with`] but for the file facts it compares
    /// (`vm_flags::file_flags_differ`): every other condition, each of which
    /// reads only what every part of this line has alike, so that for a
    /// one-run line it answers as for any line that run ends. The file facts
    /// are the one condition that reads the line's history: a line keeps
    /// its first part's facts until a part whose facts are not known makes
    /// them not known ([`Line::absorb`]).
    fn merges_but_for_file_facts(&self, next: &Line) -> bool {
        let length = self.end - self.start;
        let unsticky = |declared: DeclaredMapping| DeclaredMapping {
            flags: declared.flags & !STICKY_FLAGS,
            ..declared
        };
        self.end == next.start
            && unsticky(self.declared) == unsticky(next.declared)
            && self.shared == next.shared
            && match (&self.backing, &next.backing) {
                (LineBacking::Anonymous, LineBacking::Anonymous) => true,
                (
                    LineBacking::File { file, offset, .. },
                    LineBacking::File {
                        file: next_file,
                        offset: next_offset,
                        ..
                    },
                ) => {
                    offset.checked_add(length) == Some(*next_offset)
                        && (Arc::ptr_eq(file, next_file) || same_description(file, next_file))
                }
                (
                    LineBacking::SharedAnonymous {
                        identity, offset, ..
                    },
                    LineBacking::SharedAnonymous {
                        identity: next_identity,
                        offset: next_offset,
                        ..
                    },
                ) => {
                    identity.same(next_identity) && offset.checked_add(length) == Some(*next_offset)
                }
                _ => false,
            }
    }

    /// The line as Linux prints it, for an address space whose program break
    /// is `brk` and whose image fixed `image`, with Linux's `vm_flags` where
    /// they are established.
    fn fact(
        self,
        image: &ImageMapFacts,
        brk: u64,
    ) -> Result<reverie::MappingFact, reverie::FactError> {
        let flag_backing = match &self.backing {
            LineBacking::Anonymous => FlagBacking::Anonymous,
            LineBacking::File { vm_facts, .. } => FlagBacking::File(vm_facts.as_ref()),
            LineBacking::SharedAnonymous { .. } => FlagBacking::SharedAnonymous,
        };
        let vm_flags = super::vm_flags::line_vm_flags(
            self.declared.prot,
            self.declared.flags | self.sticky,
            self.shared,
            flag_backing,
            image.read_implies_exec,
            image.host,
        );
        // A file line's `THPeligible`, asked of the host kernel where the
        // file's filesystem decides it by state no fact here gives, for a
        // line whose flags are known and that no huge-page advice or
        // `MAP_HUGETLB` reached (`host_probe::thp_eligible`).
        let thp_eligible = match &self.backing {
            LineBacking::File {
                file,
                offset,
                probe_thp: true,
                ..
            } if vm_flags.is_some()
                && self.declared.flags & (FLAG_HUGEPAGE | FLAG_NOHUGEPAGE | FLAG_HUGETLB) == 0 =>
            {
                super::host_probe::thp_eligible(
                    file,
                    self.declared.prot,
                    self.shared,
                    *offset,
                    self.start,
                    self.end,
                )
            }
            _ => None,
        };
        let (offset, backing) = match self.backing {
            LineBacking::Anonymous => {
                // `vma_is_initial_heap`, which Linux tests before the stack.
                let backing = if self.start < brk && self.end > image.start_brk {
                    reverie::MappingBacking::Heap
                } else if self.start <= image.start_stack && self.end >= image.start_stack {
                    reverie::MappingBacking::Stack
                } else {
                    reverie::MappingBacking::Anonymous
                };
                (0, backing)
            }
            LineBacking::File {
                file,
                raw_device,
                raw_inode,
                offset,
                ..
            } => (
                offset,
                reverie::MappingBacking::File {
                    raw_device,
                    raw_inode,
                    path: file_name(file.as_raw_fd()).ok_or(reverie::FactError::NotProvided)?,
                },
            ),
            LineBacking::SharedAnonymous {
                raw_device,
                raw_inode,
                offset,
                ..
            } => (
                offset,
                reverie::MappingBacking::File {
                    raw_device,
                    raw_inode,
                    path: b"/dev/zero (deleted)".to_vec(),
                },
            ),
        };
        let fact = reverie::MappingFact::new(
            self.start,
            self.end,
            u32::from(self.declared.prot),
            self.shared,
            offset,
            backing,
        )?;
        let fact = with_vm_flags(fact, vm_flags);
        Ok(match thp_eligible {
            Some(eligible) => fact.with_thp_eligible(eligible),
            None => fact,
        })
    }
}

/// `fact` with `vm_flags`, where they are given and are a set Linux can
/// print for it; otherwise `fact` as it is, with none. A set Linux cannot
/// print (such as `VM_EXEC` without `VM_MAYEXEC`, which a protection change
/// this backend allows and Linux refuses can leave) is not established.
pub(super) fn with_vm_flags(
    fact: reverie::MappingFact,
    vm_flags: Option<u64>,
) -> reverie::MappingFact {
    match vm_flags {
        Some(vm_flags) => fact.clone().with_vm_flags(vm_flags).unwrap_or(fact),
        None => fact,
    }
}

/// The mappings of the address space `memory`, whose image fixed `image`, as
/// Linux lists them: complete, or incomplete where some page's mapping is not
/// known (see the module documentation). An incomplete list leaves out the
/// pages whose mapping is not known and every line that touches them, which
/// may be part of the same mapping, so each line it lists is exact. The stack window's
/// mappings are the executor's (`ElfExecutor::memory_map`); every other run
/// of pages is read from the memory under one acquisition of its lock.
pub(crate) fn list_mappings(
    memory: &GuestMemory,
    image: &ImageMapFacts,
) -> Result<reverie::MemoryMap, reverie::FactError> {
    let unknown = || reverie::MemoryMap::new(Vec::new(), false);
    let Some(mut mappings) = super::facts::stack_window_mappings(memory, image)? else {
        return unknown();
    };
    let window = memory
        .user_layout()
        .0
        .into_iter()
        .find(|window| window.user_end == USER_STACK_TOP);
    let brk = memory
        .allocation_cursors()
        .map_or(image.start_brk, |cursors| cursors.program_break);
    let window = window.map(|window| (window.user_start, window.user_end));
    let mut lines = LineBuilder::new(image, window);
    for run in &memory.user_mapping_runs().runs {
        lines.push(run);
    }
    let listed = lines.listed();
    for line in listed.lines {
        mappings.push(line.fact(image, brk)?);
    }
    mappings.sort_by_key(|mapping| mapping.start);
    reverie::MemoryMap::new(mappings, listed.complete)
}

/// The lines of `runs` (in address order) outside the stack window
/// `window` (`[start, end)`), for an image that fixed `image`, and the
/// ranges of the runs whose mapping is not known, which no line crosses.
fn build_lines(
    runs: Vec<UserMappingRun>,
    image: &ImageMapFacts,
    window: Option<(u64, u64)>,
) -> (Vec<Line>, Vec<(u64, u64)>) {
    let mut lines = LineBuilder::new(image, window);
    for run in &runs {
        lines.push(run);
    }
    (lines.lines, lines.unknown_runs)
}

/// The lines [`LineBuilder::listed`] keeps, and whether every run added had a
/// known mapping (the list is then complete).
struct Listed {
    lines: Vec<Line>,
    complete: bool,
}

/// The lines [`build_lines`] builds, one run at a time, so that a walk that
/// reads runs one by one builds each line once.
struct LineBuilder<'a> {
    image: &'a ImageMapFacts,
    window: Option<(u64, u64)>,
    lines: Vec<Line>,
    /// The ranges of the runs whose mapping is not known.
    unknown_runs: Vec<(u64, u64)>,
}

impl<'a> LineBuilder<'a> {
    fn new(image: &'a ImageMapFacts, window: Option<(u64, u64)>) -> Self {
        Self {
            image,
            window,
            lines: Vec::new(),
            unknown_runs: Vec::new(),
        }
    }

    /// Adds `run`, the run after every run added so far.
    fn push(&mut self, run: &UserMappingRun) {
        self.push_part(run, RunPart::of(run, self.window));
    }

    /// Records the run `[start, end)` whose mapping is not known, read
    /// beside the runs added, without adding it as a run: it leaves out a
    /// line it touches ([`LineBuilder::listed`]) as one added would.
    fn note_unknown(&mut self, start: u64, end: u64) {
        self.unknown_runs.push((start, end));
    }

    /// The lines the list lists: every line built but those that touch a
    /// run whose mapping is not known, which may be part of the same
    /// mapping. The one place that rule is kept, for the list
    /// ([`list_mappings`]) and the answer ([`range_meets_listed_line`])
    /// alike.
    fn listed(self) -> Listed {
        let unknown_runs = self.unknown_runs;
        let lines = self
            .lines
            .into_iter()
            .filter(|line| {
                !unknown_runs
                    .iter()
                    .any(|&(start, end)| line.start <= end && start <= line.end)
            })
            .collect();
        Listed {
            lines,
            complete: unknown_runs.is_empty(),
        }
    }

    /// Adds `run`, whose part is `part` ([`RunPart::of`]).
    fn push_part(&mut self, run: &UserMappingRun, part: RunPart) {
        let line = match part {
            RunPart::Line(line) => line,
            RunPart::Unknown => {
                self.unknown_runs.push((run.start, run.end));
                return;
            }
            RunPart::Other => return,
        };
        // The program break's first mapping, which `brk(2)` makes at
        // `start_brk`, never joins the mapping before it (the image's bss,
        // which ends there when the break is not randomized): Linux's `brk`
        // offers `do_brk_flags` only a previous mapping at or above
        // `start_brk` to grow (`vma_prev_limit(&vmi, mm->start_brk)` in
        // `mm/mmap.c`), so `[heap]` starts a line of its own, as Linux 7.1.3
        // lists it.
        match self.lines.last_mut() {
            Some(last) if line.start != self.image.start_brk && last.merges_with(&line) => {
                last.absorb(&line);
            }
            _ => self.lines.push(line),
        }
    }
}

/// Whether [`list_mappings`] lists, for the address space `memory` whose
/// image fixed `image`, a mapping that overlaps the user addresses
/// `[start, end)`: `Guest::memory_map_overlaps`. It answers as the list
/// does, read from the lines around the range rather than from every page,
/// so the work grows with those lines, not with the address space.
///
/// Everything is read under one acquisition of the memory's lock
/// ([`GuestMemory::read_mapping_runs`]), from its index of runs, through
/// reads a test build counts; no page is read on its own.
///
/// - The stack window's lines are read as the list reads them
///   (`facts::stack_window_lines`, from the window's runs and the page map's
///   count of its mapped pages), with the same answer where the window's
///   record is not certain or one of its pages' mapping is not known (the
///   list is then empty).
/// - Every other mapping is a line of the runs around the range
///   ([`range_meets_listed_line`]), built as [`build_lines`] builds the
///   list's and listed as the list lists it: unless it touches a run whose
///   mapping is not known.
/// - It states no line ([`Line::fact`]), so it reads no file name and asks
///   the host nothing: where the list fails only because a line cannot be
///   stated (a file name that cannot be read, or an invalid fact), this
///   still answers, counting that line as listed.
pub(crate) fn lists_a_mapping_in(
    memory: &GuestMemory,
    image: &ImageMapFacts,
    start: u64,
    end: u64,
) -> Result<bool, reverie::FactError> {
    if end <= start {
        return Ok(false);
    }
    Ok(memory.read_mapping_runs(|runs| {
        let Some(window) = runs.stack_window() else {
            return false;
        };
        let Some(window_lines) = super::facts::stack_window_lines(&window, image) else {
            return false;
        };
        window_lines
            .iter()
            .any(|line| line.start < end && start < line.end)
            || range_meets_listed_line(runs, image, Some((window.start, window.end)), start, end)
    }))
}

/// Whether one of the lines [`build_lines`] builds from every run of the
/// address space `memory` (whose image fixed `image`, outside the stack
/// window `window`) overlaps the user addresses `[start, end)`,
/// `start < end`, without touching a run whose mapping is not known (which
/// leaves a line out of the list), read from the runs around the range
/// alone.
///
/// Read from the memory's index of mapping runs alone: the runs that meet
/// the range, then run by run outward only as far as the lines that overlap
/// the range reach, plus the one run beyond each end.
///
/// - Below: from the first line run that meets the range, back to a run where
///   [`build_lines`] starts a line whatever came before it. Such a run follows
///   a gap or a run that is no line (the window's, the backend's own, or one
///   whose mapping is not known), starts at the program break's start, or
///   does not merge with the run before it but for the file facts
///   ([`Line::merges_but_for_file_facts`]), which no history of the line
///   before it changes. Building from there gives the list's lines. The run
///   before it is read too, since it decides whether the first line touches a
///   run whose mapping is not known.
/// - Above: past the range while each next run joins the line before it, and
///   then the one run after, which decides the same for the last line.
///
/// Only a run beside a line can make the list leave the line out, so these
/// runs decide it exactly. Each run read is classified once
/// ([`RunPart::of`]) and each line built once ([`LineBuilder`]), so the
/// work is linear in the runs read.
fn range_meets_listed_line(
    runs: &crate::memory::MappingRuns<'_>,
    image: &ImageMapFacts,
    window: Option<(u64, u64)>,
    start: u64,
    end: u64,
) -> bool {
    let met = runs.meeting(start, end - start);
    // The first run of a line that overlaps the range: no line overlaps it
    // without one of its runs doing so.
    let mut met_parts = met.into_iter().map(|run| {
        let part = RunPart::of(&run, window);
        (run, part)
    });
    // The ranges of the runs read before the lines are built whose mapping is
    // not known: below the first line run, or before it in the range. Every
    // later one is added to the lines as a run.
    let mut unknown: Vec<(u64, u64)> = Vec::new();
    let first = loop {
        match met_parts.next() {
            None => return false,
            Some((run, RunPart::Line(line))) => break (run, line),
            Some((run, RunPart::Unknown)) => unknown.push((run.start, run.end)),
            Some((_, RunPart::Other)) => {}
        }
    };
    let mut last_end = first.0.end;
    // Below: the line runs from that one back to a line start, lowest last.
    let mut below: Vec<(UserMappingRun, Line)> = vec![first];
    while let Some((lowest, lowest_line)) = below.last() {
        let lowest_start = lowest.start;
        let Some(previous) = runs.before(lowest_start) else {
            break;
        };
        let part = RunPart::of(&previous, window);
        let joins = previous.end == lowest_start
            && lowest_line.start != image.start_brk
            && matches!(&part, RunPart::Line(previous_line)
                if previous_line.merges_but_for_file_facts(lowest_line));
        match part {
            RunPart::Line(previous_line) if joins => below.push((previous, previous_line)),
            RunPart::Unknown => {
                unknown.push((previous.start, previous.end));
                break;
            }
            RunPart::Line(_) | RunPart::Other => break,
        }
    }
    let mut lines = LineBuilder::new(image, window);
    for (unknown_start, unknown_end) in unknown {
        lines.note_unknown(unknown_start, unknown_end);
    }
    for (run, line) in below.into_iter().rev() {
        lines.push_part(&run, RunPart::Line(line));
    }
    for (run, part) in met_parts {
        last_end = run.end;
        lines.push_part(&run, part);
    }
    // Above: past the range while each next run joins the line before it,
    // and the one run after that, which decides the same for the last line.
    while let Some(next) = runs.after(last_end) {
        let part = RunPart::of(&next, window);
        let beyond = next.start >= end;
        last_end = next.end;
        lines.push_part(&next, part);
        if beyond {
            let joined = lines
                .lines
                .last()
                .is_some_and(|line| line.start < next.start && next.end <= line.end);
            if !joined {
                break;
            }
        }
    }
    // Listed as `list_mappings` lists them, by the same rule.
    lines
        .listed()
        .lines
        .iter()
        .any(|line| line.start < end && start < line.end)
}

/// What a run is to the list's lines ([`build_lines`]).
enum RunPart {
    /// A line of its own until merged: a run whose mapping is known.
    Line(Line),
    /// A run whose mapping is not known: no line, and a line that touches
    /// it is left out of the list.
    Unknown,
    /// A run of the stack window, or of the backend's own pages: no line,
    /// and nothing a line that touches it is left out for.
    Other,
}

/// The extents of the lines [`build_lines`] builds from `runs` (every run of
/// an address space whose image fixed `image`, outside the stack window
/// `window`), listed or not, for a test that works out which runs a query
/// may read.
#[cfg(test)]
pub(super) fn line_extents(
    runs: Vec<UserMappingRun>,
    image: &ImageMapFacts,
    window: Option<(u64, u64)>,
) -> Vec<(u64, u64)> {
    build_lines(runs, image, window)
        .0
        .iter()
        .map(|line| (line.start, line.end))
        .collect()
}

impl RunPart {
    /// What `run` is to the list's lines, outside the stack window `window`.
    fn of(run: &UserMappingRun, window: Option<(u64, u64)>) -> Self {
        if window.is_some_and(|(window_start, window_end)| {
            (window_start..window_end).contains(&run.start)
        }) {
            return RunPart::Other;
        }
        match Line::of(run) {
            Ok(Some(line)) => RunPart::Line(line),
            Ok(None) => RunPart::Other,
            Err(()) => RunPart::Unknown,
        }
    }
}

/// The extent of a line and its sticky flags ([`STICKY_FLAGS`]): those any
/// of its pages has, and those all of them have.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct LineExtent {
    pub(crate) start: u64,
    pub(crate) end: u64,
    pub(crate) sticky: u16,
    pub(crate) sticky_everywhere: u16,
}

/// The stack window's user range of `memory`, if it has one.
fn stack_window(memory: &GuestMemory) -> Option<(u64, u64)> {
    memory
        .user_layout()
        .0
        .into_iter()
        .find(|window| window.user_end == USER_STACK_TOP)
        .map(|window| (window.user_start, window.user_end))
}

/// The line of `memory` (whose image fixed `image`) that holds the page at
/// user address `address`, as the list of mappings would give it: `None`
/// for a page outside every line (unmapped, the backend's own, or a page
/// whose mapping is not known). In the stack window, the window's mapping
/// that holds it (`facts::stack_window_runs`), if the window's record is
/// certain. Outside it, the runs around the page are read, over a range
/// that grows until the line ends inside it on both sides, so the work is
/// proportional to the line, not to the address space.
pub(crate) fn line_holding(
    memory: &GuestMemory,
    image: &ImageMapFacts,
    address: u64,
) -> Option<LineExtent> {
    let page = reverie_kvm_core::layout::PAGE_SIZE;
    let address = address & !(page - 1);
    let window = stack_window(memory);
    if let Some((start, end)) = window
        && (start..end).contains(&address)
    {
        return super::facts::stack_window_line_holding(memory, address);
    }
    let mut radius = 16 * page;
    loop {
        let low = address.saturating_sub(radius);
        let high = address.saturating_add(radius).min(!(page - 1));
        let runs = memory.user_mapping_runs_in(low, high - low).runs;
        let (lines, _) = build_lines(runs, image, window);
        let line = lines
            .into_iter()
            .find(|line| line.start <= address && address < line.end)?;
        // A line that reaches an end of the range may go on past it.
        let open = line.start == low && low != 0 || line.end == high && high < USER_STACK_TOP;
        if !open || radius >= USER_STACK_TOP {
            return Some(LineExtent {
                start: line.start,
                end: line.end,
                sticky: line.sticky,
                sticky_everywhere: line.sticky_everywhere,
            });
        }
        radius = radius.saturating_mul(8);
    }
}

/// Sets the provider flags `set` on every declared page of the user range
/// `[start, end)`, outside the stack window and in it.
fn set_flags(memory: &GuestMemory, start: u64, end: u64, set: u16) {
    if end <= start {
        return;
    }
    memory.edit_user_declared(start, end - start, |declared, _| DeclaredMapping {
        flags: declared.flags | set,
        ..declared
    });
    memory.flag_user_range(start, end - start, set, 0);
}

/// Before a call that may split lines at the user addresses `boundaries`
/// (the ends of the ranges it changes): each line that holds a boundary's
/// page and has the guard flag (`FLAG_MAYBE_GUARD`) on some of its pages
/// but not all gets it on all, so that every part a split leaves keeps it,
/// as a split copies `VM_MAYBE_GUARD` on Linux. This changes no line's
/// flags: the line has the flag already ([`STICKY_FLAGS`]). Nothing is read
/// when no page of the address space has the flag.
pub(crate) fn spread_guard_marks(memory: &GuestMemory, image: &ImageMapFacts, boundaries: &[u64]) {
    if memory.flagged_pages(FLAG_MAYBE_GUARD) == 0 {
        return;
    }
    for &boundary in boundaries {
        if let Some(line) = line_holding(memory, image, boundary)
            && line.sticky & FLAG_MAYBE_GUARD != 0
            && line.sticky_everywhere & FLAG_MAYBE_GUARD == 0
        {
            set_flags(memory, line.start, line.end, FLAG_MAYBE_GUARD);
        }
    }
}

/// After `MADV_GUARD_INSTALL` over the user range `[start, start + length)`
/// applied (with or without holes): sets the guard flag
/// (`FLAG_MAYBE_GUARD`) on every page of each line the range touches, as
/// Linux sets `VM_MAYBE_GUARD` on each whole mapping the advice covers part
/// of (`madvise_guard_install`).
pub(crate) fn mark_guarded_lines(
    memory: &GuestMemory,
    image: &ImageMapFacts,
    start: u64,
    length: u64,
) {
    let page = reverie_kvm_core::layout::PAGE_SIZE;
    let Some(end) = start.checked_add(length) else {
        return;
    };
    if end <= start {
        return;
    }
    let low = line_holding(memory, image, start).map_or(start, |line| line.start);
    let high = line_holding(memory, image, end - page).map_or(end, |line| line.end);
    set_flags(memory, low, high, FLAG_MAYBE_GUARD);
}

#[cfg(test)]
mod superblock_device_tests {
    use super::*;

    /// An open file of this test's own in `directory`, already unlinked.
    fn scratch_file_in(directory: &std::path::Path, name: &str) -> std::io::Result<std::fs::File> {
        let path = directory.join(format!(
            "reverie-superblock-device-{name}-{}",
            std::process::id()
        ));
        std::fs::write(&path, b"x")?;
        let file = std::fs::File::open(&path);
        std::fs::remove_file(&path)?;
        file
    }

    /// An open file of this test's own in the temporary directory, already
    /// unlinked.
    fn scratch_file(name: &str) -> std::fs::File {
        scratch_file_in(&std::env::temp_dir(), name).unwrap()
    }

    /// The device of `fd`'s mount as its line in `mountinfo` gives it,
    /// with `statmount(2)` kept out of the answer.
    fn device_in_mountinfo(fd: libc::c_int) -> Option<u64> {
        host_mount::NO_STATMOUNT_TEST_HOOK.with(|hook| hook.set(true));
        let found = host_mount::superblock(fd);
        host_mount::NO_STATMOUNT_TEST_HOOK.with(|hook| hook.set(false));
        found.unwrap().map(|superblock| superblock.device)
    }

    /// The device the cache answers is the one `mountinfo` gives, for a
    /// file asked about once and for a second file on the same mount.
    #[test]
    fn a_cached_superblock_device_is_the_one_mountinfo_gives() {
        let first = scratch_file("first");
        let second = scratch_file("second");
        let expected = device_in_mountinfo(first.as_raw_fd());
        assert!(
            expected.is_some(),
            "the temporary directory's mount is listed"
        );
        assert_eq!(superblock_device(first.as_raw_fd()), expected);
        assert_eq!(superblock_device(second.as_raw_fd()), expected);
    }

    /// Where the host kernel names mounts uniquely (Linux 6.8 and later),
    /// a mapping reads no `mountinfo`: `statmount(2)` answers the first
    /// file on a mount, and the cache every later one, with no further
    /// `statmount`. A kernel before 6.8 names no mount uniquely, so there is
    /// nothing to check here; `without_unique_mount_ids_a_kept_table_answers`
    /// covers that path on any kernel.
    #[test]
    fn files_on_a_uniquely_named_mount_read_no_mountinfo() {
        let first = scratch_file("statmount");
        if !matches!(
            host_mount::mount_id(first.as_raw_fd()),
            Ok(MountId::Unique(_))
        ) {
            eprintln!("skipped: this kernel names no mount uniquely (before Linux 6.8)");
            return;
        }
        let reads = host_mount::MOUNTINFO_READS.with(std::cell::Cell::get);
        superblock_device(first.as_raw_fd()).unwrap();
        let second = scratch_file("cached");
        let statmounts = host_mount::STATMOUNT_CALLS.with(std::cell::Cell::get);
        superblock_device(second.as_raw_fd()).unwrap();
        assert_eq!(
            host_mount::STATMOUNT_CALLS.with(std::cell::Cell::get),
            statmounts,
            "the second file on the mount is answered from the cache"
        );
        assert_eq!(
            host_mount::MOUNTINFO_READS.with(std::cell::Cell::get),
            reads
        );
    }

    /// Files on different mounts keep their own devices, each the one its
    /// mount's `mountinfo` line gives, however their lookups interleave:
    /// the temporary directory's mount, procfs, and `/dev/shm` where a file
    /// can be made there. The temporary directory and procfs are two mounts
    /// with two superblocks, so a cache that answered one device for both
    /// would fail.
    #[test]
    fn files_on_different_mounts_keep_their_own_devices() {
        let mut files = vec![
            scratch_file("interleaved"),
            std::fs::File::open("/proc/self/status").unwrap(),
        ];
        if let Ok(shm) = scratch_file_in(std::path::Path::new("/dev/shm"), "interleaved") {
            files.push(shm);
        }
        let expected: Vec<Option<u64>> = files
            .iter()
            .map(|file| device_in_mountinfo(file.as_raw_fd()))
            .collect();
        assert!(
            expected[0].is_some() && expected[1].is_some(),
            "the temporary directory's mount and procfs are listed: {expected:?}"
        );
        assert_ne!(expected[0], expected[1]);
        for _ in 0..2 {
            for (file, expected) in files.iter().zip(&expected) {
                assert_eq!(superblock_device(file.as_raw_fd()), *expected);
            }
        }
    }

    /// Without unique mount ids nothing is cached, and each mapping asks
    /// again; the answer comes from the table kept from one read of
    /// `mountinfo`, which is read again only after a mount event.
    #[test]
    fn without_unique_mount_ids_a_kept_table_answers() {
        let file = scratch_file("uncached");
        let expected = device_in_mountinfo(file.as_raw_fd());
        host_mount::NO_UNIQUE_MOUNT_ID_TEST_HOOK.with(|hook| hook.set(true));
        let answers = [
            superblock_device(file.as_raw_fd()),
            superblock_device(file.as_raw_fd()),
        ];
        host_mount::NO_UNIQUE_MOUNT_ID_TEST_HOOK.with(|hook| hook.set(false));
        assert_eq!(answers, [expected, expected]);
    }
}
