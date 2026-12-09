/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Synthetic /proc files (gVisor: pkg/sentry/fsimpl/proc).

use super::*;

pub(super) fn host_file_key(fd: RawFd) -> Result<(libc::dev_t, libc::ino_t), i64> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: stat is writable and fd is live.
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } != 0 {
        return Err(io_error(std::io::Error::last_os_error()));
    }
    // SAFETY: fstat initialized stat on success.
    let stat = unsafe { stat.assume_init() };
    Ok((stat.st_dev, stat.st_ino))
}

/// Bounds the process proc rights in flight across the namespace. Linux bounds
/// a user's in-flight rights by RLIMIT_NOFILE and fails the send with
/// ETOOMANYREFS; here each tracked description also pins a host descriptor, and
/// a right the host discards unreceived is never released, so the bound is small.
pub(super) const PROC_TRANSFER_LIMIT: usize = 1024;

/// Records one in-flight right for the process proc description at `guest_fd`.
pub(super) fn register_proc_transfer(
    state: &LoadedStaticElf,
    guest_fd: libc::c_int,
    host_fd: RawFd,
) -> Result<(libc::dev_t, libc::ino_t), i64> {
    let description = &state.fdinfo_files[&guest_fd];
    let proc_inode = *state
        .proc_files
        .get(&guest_fd)
        .ok_or_else(|| negative_errno(libc::ENOSYS))?;
    let key = host_file_key(host_fd)?;
    let mut table = state
        .file_identity_table
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if proc_rights_in_flight_in(&table) >= PROC_TRANSFER_LIMIT {
        return Err(negative_errno(libc::ETOOMANYREFS));
    }
    match table.proc_transfers.entry(key) {
        std::collections::btree_map::Entry::Occupied(mut entry) => {
            // The pin makes a different description at this identity impossible.
            if !Arc::ptr_eq(&entry.get().description, description) {
                return Err(negative_errno(libc::ENOSYS));
            }
            entry.get_mut().in_flight += 1;
        }
        std::collections::btree_map::Entry::Vacant(entry) => {
            // SAFETY: host_fd is live; success returns a new owned descriptor.
            let pin = unsafe { libc::fcntl(host_fd, libc::F_DUPFD_CLOEXEC, 0) };
            if pin < 0 {
                return Err(io_error(std::io::Error::last_os_error()));
            }
            entry.insert(ProcTransfer {
                description: description.clone(),
                proc_inode,
                nofollow: state.synthetic_proc_nofollow_fds.contains(&guest_fd),
                // SAFETY: successful F_DUPFD_CLOEXEC transfers ownership.
                _pin: unsafe { std::fs::File::from_raw_fd(pin) },
                in_flight: 1,
            });
        }
    }
    Ok(key)
}

/// How many process proc rights are in flight across the namespace, by
/// `table`, the identity table, locked.
pub(super) fn proc_rights_in_flight_in(table: &crate::elf::GuestFileIdentityTable) -> usize {
    table
        .proc_transfers
        .values()
        .map(|transfer| transfer.in_flight)
        .sum()
}

/// Finds the process proc description sent with a received backing memfd. A
/// peek leaves the right queued, so only a consuming receive takes it.
pub(super) fn received_proc_transfer(
    state: &LoadedStaticElf,
    file: &std::fs::File,
    peek: bool,
) -> Result<Option<(Arc<FdinfoDescription>, u64, bool)>, i64> {
    let key = host_file_key(file.as_raw_fd())?;
    let mut table = state
        .file_identity_table
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if peek {
        return Ok(table.proc_transfers.get(&key).map(|transfer| {
            (
                transfer.description.clone(),
                transfer.proc_inode,
                transfer.nofollow,
            )
        }));
    }
    Ok(take_proc_transfer(&mut table, key))
}

/// Undoes registrations whose rights the host never queued.
pub(super) fn release_proc_transfers(state: &LoadedStaticElf, keys: &[(libc::dev_t, libc::ino_t)]) {
    let mut table = state
        .file_identity_table
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    for key in keys {
        take_proc_transfer(&mut table, *key);
    }
}

/// Undoes registrations whose rights the host dequeued but the guest will never
/// receive. A peek left them queued, so they stay in flight.
pub(super) fn release_dropped_proc_transfers<'a>(
    state: &LoadedStaticElf,
    files: impl IntoIterator<Item = &'a std::fs::File>,
    peek: bool,
) {
    if peek {
        return;
    }
    let keys: Vec<_> = files
        .into_iter()
        .filter_map(|file| host_file_key(file.as_raw_fd()).ok())
        .collect();
    release_proc_transfers(state, &keys);
}

/// Consumes one in-flight right, returning its description state.
fn take_proc_transfer(
    table: &mut crate::elf::GuestFileIdentityTable,
    key: (libc::dev_t, libc::ino_t),
) -> Option<(Arc<FdinfoDescription>, u64, bool)> {
    let std::collections::btree_map::Entry::Occupied(mut entry) = table.proc_transfers.entry(key)
    else {
        return None;
    };
    let transfer = entry.get_mut();
    let received = (
        transfer.description.clone(),
        transfer.proc_inode,
        transfer.nofollow,
    );
    transfer.in_flight -= 1;
    if transfer.in_flight == 0 {
        entry.remove();
    }
    Some(received)
}

#[derive(Debug)]
pub(super) enum SeqProcSource {
    Process {
        file: ProcessProcFile,
        view: ProcessProcView,
    },
}

/// The per-process `/proc/<pid>` files whose content Linux generates on read
/// and that the executor still renders: `status`, the user namespace's
/// `uid_map`, `gid_map` and `setgroups`, and the task's own `cgroup`. `stat`
/// followed Detcore (package K slice D4c-1), which renders every spelling of
/// a process's own `/proc/<pid>/stat` from its own process table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ProcessProcFile {
    Status,
    /// `cgroup`, the task's own (`/proc/self/cgroup` and its own-pid
    /// spelling): its cgroup named from its cgroup namespace's root, as
    /// Linux renders it for a reader that is the task itself
    /// (kernel/cgroup/cgroup.c `proc_cgroup_show`, `cgroup_path_ns` against
    /// the reader's namespace). A task's cgroup namespace is its host
    /// thread's (`mount_ns::HOST_THREAD_NAMESPACES`), so this is the host
    /// thread's own file, read at the guest's read ([`task_cgroup_file`]).
    Cgroup,
    /// `uid_map`, `gid_map` and `setgroups` describe the process's user
    /// namespace. This executor creates none (clone and unshare with
    /// CLONE_NEWUSER are refused), so every guest process is in the
    /// namespace the executor itself runs in, and these are that
    /// namespace's files as the kernel shows them to a process inside it
    /// ([`user_namespace_file`]).
    UidMap,
    GidMap,
    Setgroups,
}

impl ProcessProcFile {
    pub(super) fn from_normalized_path(path: &[u8]) -> Option<Self> {
        match path {
            b"/proc/self/status" => Some(Self::Status),
            b"/proc/self/cgroup" => Some(Self::Cgroup),
            b"/proc/self/uid_map" => Some(Self::UidMap),
            b"/proc/self/gid_map" => Some(Self::GidMap),
            b"/proc/self/setgroups" => Some(Self::Setgroups),
            _ => None,
        }
    }
}

/// A file of the user namespace every guest process is in, the executor's
/// own ([`ProcessProcFile::UidMap`]), read at the guest's read as the
/// executor's `/proc/self/<name>`: the kernel shows a reader inside a
/// namespace the same text for every process of it (kernel/user_namespace.c:
/// `uid_m_show` and `gid_m_show` print the lower ids relative to the parent
/// namespace when the reader is in the namespace itself, and
/// `proc_setgroups_show` prints "allow" or "deny"). An error is the
/// kernel's answer to that read.
// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW(nested-containers-kvm): Review the guest's user-namespace files on KVM.
fn user_namespace_file(name: &str) -> Result<Vec<u8>, i64> {
    crate::host_proc::read(&format!("self/{name}")).map_err(io_error)
}

/// The calling task's `/proc/self/cgroup` ([`ProcessProcFile::Cgroup`]): its
/// host thread's `/proc/thread-self/cgroup`, read through the supervisor's
/// `/proc` handle on the thread that reads, which is the task's own. Every
/// guest task's host thread is in the cgroup the supervisor runs in, as every
/// guest process is in the container's under ptrace, so the cgroup is the
/// opener's too when another task of the run reads a description it was
/// given. An error is the kernel's answer to that read.
///
/// Slice A (procfs as a mountable object) may subsume this: it is the one
/// procfs file served here so that a Tool's own read of the task's cgroup
/// before a cgroup unshare (which roots the new namespace) answers as Linux.
// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW(nested-containers-kvm-cgroup): Review the task's own /proc/self/cgroup on KVM.
fn task_cgroup_file() -> Result<Vec<u8>, i64> {
    crate::host_proc::read("thread-self/cgroup").map_err(io_error)
}

/// The process cells rendered into `/proc/<pid>/status`. The parent
/// cell and the leader's name are shared with the live process, so a
/// description opened before reparenting or `PR_SET_NAME` renders the value
/// current at read time, as Linux does. The umask is sampled at open because
/// it is not a shared process cell here.
#[derive(Clone, Debug)]
pub(super) struct ProcessProcView {
    pub(super) pid: i32,
    pub(super) ppid: i32,
    pub(super) orphan_reaper_pid: Arc<AtomicI32>,
    pub(super) leader_name: Arc<Mutex<[u8; TASK_COMM_LEN]>>,
    pub(super) umask: libc::mode_t,
}

impl ProcessProcView {
    fn of(state: &LoadedStaticElf) -> Self {
        Self {
            pid: state.pid,
            ppid: state.ppid,
            orphan_reaper_pid: state.orphan_reaper_pid.clone(),
            leader_name: state.thread_group_leader_name.clone(),
            umask: state.fs_context.umask,
        }
    }

    /// Same rule as [`LoadedStaticElf::guest_parent_pid`].
    fn parent_pid(&self) -> i32 {
        match self.orphan_reaper_pid.load(Ordering::SeqCst) {
            0 => self.ppid,
            reaper => reaper,
        }
    }

    /// The thread-group leader's `comm`, without its terminating NUL byte.
    fn comm(&self) -> Vec<u8> {
        let name = self
            .leader_name
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let length = name
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(TASK_COMM_LEN);
        name[..length].to_vec()
    }

    fn render(&self, file: ProcessProcFile) -> Result<Vec<u8>, i64> {
        match file {
            ProcessProcFile::Status => Ok(self.status()),
            ProcessProcFile::UidMap => user_namespace_file("uid_map"),
            ProcessProcFile::GidMap => user_namespace_file("gid_map"),
            ProcessProcFile::Setgroups => user_namespace_file("setgroups"),
            ProcessProcFile::Cgroup => task_cgroup_file(),
        }
    }

    fn status(&self) -> Vec<u8> {
        let mut content = b"Name:\t".to_vec();
        content.extend_from_slice(&reverie_proc_grammar::escape_status_name(&self.comm()));
        content.push(b'\n');
        content.extend_from_slice(
            format!(
                "Umask:\t{umask:04o}\n\
         State:\tR (running)\n\
         Tgid:\t{pid}\n\
         Ngid:\t0\n\
         Pid:\t{pid}\n\
         PPid:\t{ppid}\n\
         TracerPid:\t0\n\
         Uid:\t0\t0\t0\t0\n\
         Gid:\t0\t0\t0\t0\n\
         FDSize:\t64\n\
         Threads:\t1\n",
                umask = self.umask,
                pid = self.pid,
                ppid = self.parent_pid(),
            )
            .as_bytes(),
        );
        content
    }
}

impl FdinfoDescription {
    fn observe(&self) -> Result<Vec<u8>, i64> {
        match &self.source {
            SeqProcSource::Process { file, view } => view.render(*file),
        }
    }
}

impl FdinfoDescription {
    pub(super) fn read<M: GuestMemoryAccess<Error = crate::Error>>(
        &self,
        memory: &mut M,
        args: &[u64; 6],
        positioned: bool,
    ) -> i64 {
        let Ok(count) = usize::try_from(args[2]) else {
            return negative_errno(libc::EINVAL);
        };
        if positioned && (args[3] as i64) < 0 {
            return negative_errno(libc::EINVAL);
        }
        // vfs_read admits the original userspace interval before limiting the
        // transfer or entering seq_read. This is architecture admission only;
        // permission faults still occur during the counted copy, after show.
        if let Err(error) = validate_guest_iovec_address(args[1], count) {
            return error;
        }
        let mut sequence = self
            .sequence
            .lock()
            .expect("KVM fdinfo sequence lock poisoned");
        sequence.read(
            positioned.then_some(args[3]),
            count.min(MAX_HOST_IO),
            || self.observe(),
            |bytes| {
                memory
                    .copy_to_user_prefix(args[1], bytes)
                    .map_err(|_| negative_errno(libc::EFAULT))
            },
        )
    }

    pub(super) fn seek(&self, args: &[u64; 6]) -> i64 {
        self.sequence
            .lock()
            .expect("KVM fdinfo sequence lock poisoned")
            .seek(args[1] as i64, args[2] as libc::c_int, || self.observe())
    }
}

pub(super) fn fdinfo_private_carrier_error(
    state: &LoadedStaticElf,
    number: u64,
    args: &[u64; 6],
) -> Option<i64> {
    let is_fdinfo = |raw: u64| state.fdinfo_files.contains_key(&(raw as libc::c_int));
    // The backing memfd is never a readable payload for kernel transfer or
    // mmap operations. Scalar read/pread/lseek use seq; vectors retain the
    // existing proc-file ENOSYS boundary in vectored_io. A sendfile input is
    // refused by resolve_sendfile_input, after output errors are recorded.
    if (number == libc::SYS_sendfile as u64 && is_fdinfo(args[0]))
        || (number == libc::SYS_mmap as u64
            && args[3] & libc::MAP_ANONYMOUS as u64 == 0
            && is_fdinfo(args[4]))
    {
        return Some(negative_errno(libc::ENOSYS));
    }
    None
}

/// Open `/proc/<pid>/status` as a seq description over this
/// process's live cells. Access and flag checks precede this call.
pub(super) fn open_process_proc(
    state: &mut LoadedStaticElf,
    normalized_path: &[u8],
    file: ProcessProcFile,
    flags: u64,
    close_on_exec: bool,
) -> i64 {
    let description = Arc::new(FdinfoDescription {
        source: SeqProcSource::Process {
            file,
            view: ProcessProcView::of(state),
        },
        // open_synthetic_proc records guest O_NOFOLLOW for this descriptor.
        nofollow_status: false,
        sequence: Mutex::default(),
    });
    // The empty, read-only backing file supplies descriptor ownership and the
    // synthetic proc metadata only; reads and seeks use the description.
    let result = open_synthetic_proc(
        state,
        normalized_path,
        b"",
        close_on_exec,
        false,
        flags as libc::c_int,
    );
    if result >= 0 {
        state.fdinfo_files.insert(result as i32, description);
    }
    result
}

/// `/proc/self/fd/<fd>` as a C string on the stack: the bytes of
/// `format!("/proc/self/fd/{fd}")`, sign included, with a terminating NUL and
/// no allocation. A decimal descriptor never contains a NUL.
pub(super) struct ProcSelfFdPath {
    pub(super) bytes: [u8; PROC_SELF_FD_PATH_CAPACITY],
    /// The path's length, without the NUL at `bytes[len]`.
    pub(super) len: usize,
}

pub(super) const PROC_SELF_FD_PREFIX: &[u8] = b"/proc/self/fd/";

/// The prefix, the longest descriptor (`-2147483648`, eleven bytes) and the NUL.
pub(super) const PROC_SELF_FD_PATH_CAPACITY: usize = PROC_SELF_FD_PREFIX.len() + 11 + 1;

impl ProcSelfFdPath {
    pub(super) fn new(fd: RawFd) -> Self {
        let mut bytes = [0u8; PROC_SELF_FD_PATH_CAPACITY];
        bytes[..PROC_SELF_FD_PREFIX.len()].copy_from_slice(PROC_SELF_FD_PREFIX);
        let mut len = PROC_SELF_FD_PREFIX.len();
        if fd < 0 {
            bytes[len] = b'-';
            len += 1;
        }
        // Least significant digit first, then reversed into place.
        let mut digits = [0u8; 10];
        let mut count = 0;
        let mut magnitude = fd.unsigned_abs();
        loop {
            digits[count] = b'0' + (magnitude % 10) as u8;
            count += 1;
            magnitude /= 10;
            if magnitude == 0 {
                break;
            }
        }
        for &digit in digits[..count].iter().rev() {
            bytes[len] = digit;
            len += 1;
        }
        Self { bytes, len }
    }

    pub(super) fn as_c_str(&self) -> &CStr {
        CStr::from_bytes_with_nul(&self.bytes[..=self.len])
            .expect("a /proc/self/fd path has one NUL, at its end")
    }
}

// ===== Synthetic /proc surface =====
//
// TODO-HUMAN-REVIEW(reverie-kvm): Review synthetic /proc content and determinism.
//
// Real procfs is refused (see `ensure_not_procfs`) because its contents are
// host-specific and would break `--verify`. To still support programs that read
// a few well-known /proc files (diagnostics, self-inspection), a small
// allowlist uses backend-owned storage. Most contents are fixed;
// /proc/self/status renders the process's live cells through its own seq
// state. Fixed files retain ordinary memfd I/O. `fstat`,
// `newfstatat`, and `statx` on such a descriptor report synthesized, run-stable
// metadata, because the backing memfd's own inode varies per run and would
// otherwise perturb determinism. `/proc` itself is not served: it is refused
// as the rest of procfs is. The Tool serves `/proc` and its listing.
pub(super) const SYNTHETIC_DEV_MAJOR: u32 = 0;
pub(super) const SYNTHETIC_PROC_DEV_MINOR: u32 = 0xff01;
pub(super) const SYNTHETIC_GUEST_FD_DEV_MINOR: u32 = 0xff02;
// Provenance of removed renderings: /proc/version, /proc/filesystems,
// /proc/meminfo, /proc/vmstat and /proc/sys/kernel/osrelease are rendered by
// Detcore on every backend (https://github.com/rrnewton/hermit/issues/4213).
// The KVM copies removed here were marked AUTONOMOUS-BOT-IMPLEMENTED and
// carried TODO-HUMAN-REVIEW(PR-231) (meminfo parity with Hermit's memory
// persona) and TODO-HUMAN-REVIEW(PR-224) (the vmstat and osrelease surfaces
// and their regression test); those reviews now apply to Detcore's
// renderings. /proc/loadavg followed, once Detcore rendered it as a fixed
// file; its KVM copy carried no marker. /proc/uptime followed, once Detcore
// rendered it with its snapshot taken at the first read; its KVM copies (this
// table's entry and a dead open-path special case) carried no marker.
// /proc/stat followed, once Detcore rendered it from a fixed template plus
// virtual time; its KVM copy (this table's entry) carried no marker.
// /proc/cpuinfo followed, once Detcore rendered it from its virtual CPUID
// table wherever CPUID is virtualized and the backend can deliver the guest's
// CPUID instruction to the Tool, as KVM always can; its KVM copy (this table's
// entry, a fixed "reverie-kvm virtual CPU" block) carried no marker.
// /proc/mounts, /proc/self/mounts and /proc/self/mountinfo followed, once
// Detcore rendered every process's mount files from a container mount table
// that every run has (package K slice K3). Their KVM copy was the backend's
// own capture of its namespace's tables at image load (proc_mounts.rs), served
// with its length as st_size, plus a /proc/mounts O_NOFOLLOW special case; its
// regression test carried AUTONOMOUS-BOT-IMPLEMENTED and
// TODO-HUMAN-REVIEW(PR-225) (the mountinfo surface added for df), a review
// that now applies to Detcore's rendering.
// /proc/self/cmdline followed, once Detcore rendered every process's own
// command line from its memory by Linux's get_mm_cmdline rule, at the
// argument area it reads from each image's initial stack (package K slice
// D4b). Its KVM copy (this table's entry, argv[0] and a NUL from the loader's
// argv0, and the positioned-write EBADF that a read-only open of a plain
// procfs file gives) carried no marker.
// /proc/self/stat followed, once Detcore rendered every spelling of a
// process's own stat (self, thread-self, its pid, task/<tid>) from its process
// table and its own record of each thread's comm, in Linux's 52 fields
// (package K slice D4c-1). Its KVM copy (this table's entry, a 53-field line
// of pid, the leader's name, state R and the parent followed by zeros, its
// reopen refusal and its zero path size) carried no marker.
// /proc/locks and every /proc/<pid>/fdinfo/<fd> are a Tool's to render: the
// backend gives a Tool what both need (the guest's descriptors and the
// descriptor_status fact), and a Tool that renders them answers every
// spelling of either, `..` spellings included, before this executor sees it.
// Without such a Tool, both are refused as any procfs object outside this
// table is. The executor's own copies were this table's /proc/locks entry,
// with its /proc/self/../locks spelling and proc_locks_content, which rebuilt
// the rows from the supervisor's own fdinfo of each guest file and carried
// TODO-HUMAN-REVIEW(PR-211) (guest-owned /proc/locks filtering); and the
// fdinfo opener (open_fdinfo, its path classification and its stat
// answers), which read the supervisor's fdinfo of the guest's descriptor and
// rewrote its flags, and carried no marker.
// Only tests read this table since the descriptor link arm of readlink went
// (file.rs `readlink_at_impl`): the synthetic regular paths the core
// itself serves in the unregistered test composition. `/proc/self/maps`
// is an extension claim since S2-R4; its legs of the loops over this
// table live in reverie-kvm's procfs acceptance tests.
#[cfg(test)]
pub(super) const SYNTHETIC_REGULAR_PROC_PATHS: &[&[u8]] = &[b"/proc/self/status"];

pub(super) fn live_thread_in_process(state: &LoadedStaticElf, tid: i32) -> bool {
    state
        .task_lifecycle
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(tid)
        .is_some_and(|task| task.tgid == state.pid)
}

/// Extension content for a recognized /proc path, or `None` when no
/// installed extension claims it. Maps is an extension claim (Slice 2
/// S2-R4), served only when a standalone composition registered it
/// and refused by name (None here) otherwise; the readable status
/// seq description is core mechanics and never routes through here
/// (see [`synthetic_proc_served`]). Only tests call this unnormalized
/// spelling since the hoist routed production callers through
/// [`synthetic_proc_served`] and [`synthetic_proc_stat_size`].
#[cfg(test)]
pub(super) fn synthetic_proc_content(state: &LoadedStaticElf, path: &[u8]) -> Option<Vec<u8>> {
    let normalized = normalize_synthetic_proc_path(state, path)?;
    synthetic_proc_content_normalized(state, &normalized)
}

/// `path` normalized as a synthetic `/proc` spelling of this task's own
/// (`crate::proc_mechanics::normalize_self_path`), as the executor's root
/// spells it: under a root `chroot` changed, the name's spelling through the
/// mount of the run's procfs its lookup in that root enters
/// (`procfs_view::executor_spelling`); a name that enters none is looked up
/// in the root as any name is (`path_in_root`).
pub(super) fn normalize_synthetic_proc_path(
    state: &LoadedStaticElf,
    path: &[u8],
) -> Option<Vec<u8>> {
    let spelling = super::procfs_view::executor_spelling(state, path)?;
    crate::proc_mechanics::normalize_self_path(&spelling, state.pid)
}

/// Extension content for an already-normalized synthetic path.
/// Callers route core process files ([`ProcessProcFile`]) BEFORE this
/// (hoisted in S2-R4): the readable status seq description is core
/// mechanics, not an extension claim, and must not depend on a
/// composition registering anything.
pub(super) fn synthetic_proc_content_normalized(
    state: &LoadedStaticElf,
    normalized: &[u8],
) -> Option<Vec<u8>> {
    state.extension_proc_content(normalized)
}

/// Whether `path` names a served synthetic proc file: a core
/// process file (readable status seq, always served) or a path an
/// installed extension claims. Existence/metadata gates use this so
/// the core status surface never depends on a composition.
pub(super) fn synthetic_proc_served(state: &LoadedStaticElf, path: &[u8]) -> bool {
    let Some(normalized) = normalize_synthetic_proc_path(state, path) else {
        return false;
    };
    ProcessProcFile::from_normalized_path(&normalized).is_some()
        || synthetic_proc_content_normalized(state, &normalized).is_some()
}

/// `(normalized, reported size)` for a served synthetic path: core
/// process files report size 0 (read-time seq files); extension
/// content reports its rendered length unless the path is a process
/// file (see [`synthetic_proc_path_size`]).
pub(super) fn synthetic_proc_stat_size(
    state: &LoadedStaticElf,
    path: &[u8],
) -> Option<(Vec<u8>, usize)> {
    let normalized = normalize_synthetic_proc_path(state, path)?;
    if ProcessProcFile::from_normalized_path(&normalized).is_some() {
        return Some((normalized, 0));
    }
    let content = synthetic_proc_content_normalized(state, &normalized)?;
    let size = synthetic_proc_path_size(&normalized, &content);
    Some((normalized, size))
}

/// The thread-group leader's `comm`, without its terminating NUL byte.
#[cfg(test)]
pub(super) fn proc_comm(state: &LoadedStaticElf) -> Vec<u8> {
    ProcessProcView::of(state).comm()
}

// The deterministic guest stack map moved to the procfs extension
// (Slice 2 S2-R4): ProcFacts::of_state carries the same single
// [stack] entry and the extension renders it. The AUTONOMOUS-BOT
// audit tags that rode on the core copy move with it in spirit:
// the minimal synthetic map surface remains TODO-HUMAN-REVIEW
// (PR-223) in the extension crate.

/// The size a path stat reports. Read-time files report zero, as Linux does
/// and as their descriptors' empty backing does.
pub(super) fn synthetic_proc_path_size(normalized: &[u8], content: &[u8]) -> usize {
    if ProcessProcFile::from_normalized_path(normalized).is_some() {
        0
    } else {
        content.len()
    }
}

#[cfg(test)]
pub(super) fn proc_self_status_content(state: &LoadedStaticElf) -> Vec<u8> {
    // Test oracle for the seq status description below; the guest
    // synthetic content path renders through the extension claim.
    ProcessProcView::of(state).status()
}

pub(super) fn supported_synthetic_proc_seals(seals: libc::c_int) -> bool {
    seals == SYNTHETIC_PROC_REQUIRED_SEALS
        || seals == (SYNTHETIC_PROC_REQUIRED_SEALS | LINUX_F_SEAL_EXEC)
}

/// Back a synthesized /proc file with a memfd holding `content` and record it in
/// `proc_files` so `fstat`/`statx` report deterministic metadata.
pub(super) fn open_synthetic_proc(
    state: &mut LoadedStaticElf,
    normalized_path: &[u8],
    content: &[u8],
    close_on_exec: bool,
    path_only: bool,
    guest_status_flags: libc::c_int,
) -> i64 {
    // SAFETY: the name is a valid NUL-terminated C string.
    let raw = unsafe {
        libc::memfd_create(
            c"reverie-kvm-proc".as_ptr(),
            (libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) as libc::c_uint,
        )
    };
    if raw < 0 {
        return io_error(std::io::Error::last_os_error());
    }
    // SAFETY: memfd_create returned a new owned descriptor on success.
    let mut file = unsafe { std::fs::File::from_raw_fd(raw as RawFd) };
    if let Err(error) = file.write_all(content) {
        return io_error(error);
    }
    // Match the read-only mode exposed by the synthesized proc metadata. This
    // also makes a writable proc-fd reopen fail before the private carrier can
    // enter the guest table.
    // SAFETY: file owns a live descriptor and the mode contains permission bits only.
    if unsafe { libc::fchmod(file.as_raw_fd(), 0o444) } != 0 {
        return io_error(std::io::Error::last_os_error());
    }
    // Seal the populated snapshot before publishing any guest-visible handle.
    // In particular, F_SEAL_SEAL makes this exact immutable set permanent.
    // SAFETY: file owns a live sealable memfd and the seal mask is valid.
    if unsafe {
        libc::fcntl(
            file.as_raw_fd(),
            libc::F_ADD_SEALS,
            SYNTHETIC_PROC_REQUIRED_SEALS,
        )
    } != 0
    {
        return io_error(std::io::Error::last_os_error());
    }
    // A host may implicitly add F_SEAL_EXEC under vm.memfd_noexec policy. No
    // other missing or extra seal is an accepted carrier shape.
    // SAFETY: file owns a live descriptor and F_GET_SEALS has no third argument.
    let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
    if seals < 0 {
        return io_error(std::io::Error::last_os_error());
    }
    if !supported_synthetic_proc_seals(seals) {
        return negative_errno(libc::EOPNOTSUPP);
    }
    let proc_path = CString::new(format!("/proc/self/fd/{}", file.as_raw_fd()))
        .expect("host fd path has no NUL");
    let host_flags = if path_only {
        libc::O_PATH | libc::O_CLOEXEC
    } else {
        libc::O_RDONLY
            | libc::O_CLOEXEC
            | (guest_status_flags & SYNTHETIC_PROC_PRESERVED_STATUS_FLAGS)
    };
    // Follow the supervisor's private proc magic link to expose the immutable
    // memfd itself, never an O_PATH handle to that magic link's procfs inode.
    // SAFETY: proc_path is NUL-terminated and the source descriptor is live.
    let descriptor = unsafe { libc::open(proc_path.as_ptr(), host_flags) };
    if descriptor < 0 {
        return io_error(std::io::Error::last_os_error());
    }
    // SAFETY: open returned a new descriptor owned by this call.
    let exposed = unsafe { std::fs::File::from_raw_fd(descriptor) };
    // The writable construction handle never enters the guest table. Opening
    // the proc-fd link creates a fresh O_RDONLY or O_PATH description at offset
    // zero without sharing the construction description.
    drop(file);
    let inode = crate::proc_mechanics::path_inode(normalized_path);
    // The snapshot class lets a receiver of this descriptor, which has no
    // `proc_files` entry, keep timestamp 0.
    let guest_fd = insert_file_with_identity(
        state,
        exposed,
        close_on_exec,
        None,
        IdentityTimestamps::ProcSnapshot,
    );
    if guest_fd >= 0 {
        let guest_fd = guest_fd as libc::c_int;
        state.proc_files.insert(guest_fd, inode);
        if guest_status_flags & libc::O_NOFOLLOW != 0 {
            state.synthetic_proc_nofollow_fds.insert(guest_fd);
        } else {
            state.synthetic_proc_nofollow_fds.remove(&guest_fd);
        }
    }
    guest_fd
}

// TODO-HUMAN-REVIEW(PR-92): Review deterministic guest-fd alias metadata.
pub(super) fn synthetic_guest_fd_inode(guest_fd: libc::c_int, symlink: bool) -> u64 {
    0x2000_0000 + (guest_fd as u64 * 2) + u64::from(symlink)
}

// TODO-HUMAN-REVIEW(PR-136): Review deterministic open-file object grouping.
pub(super) fn guest_fd_object_identity(
    state: &LoadedStaticElf,
    guest_fd: libc::c_int,
) -> Arc<GuestFileIdentity> {
    state
        .fd_object_inodes
        .get(&guest_fd)
        .cloned()
        .unwrap_or_else(|| {
            Arc::new(GuestFileIdentity {
                inode: synthetic_guest_fd_inode(guest_fd, false),
                timestamps: IdentityTimestamps::Host,
            })
        })
}

#[cfg(test)]
pub(super) fn synthetic_guest_fd_object_inode(
    state: &LoadedStaticElf,
    guest_fd: libc::c_int,
) -> u64 {
    guest_fd_object_identity(state, guest_fd).inode
}

pub(super) fn sanitize_guest_fd_stat(
    state: &LoadedStaticElf,
    guest_fd: libc::c_int,
    stat: &mut libc::stat,
) {
    if let Some(&inode) = state.proc_files.get(&guest_fd) {
        crate::proc_mechanics::sanitize_synthetic_stat(
            stat,
            crate::proc_mechanics::synthetic_dev(SYNTHETIC_DEV_MAJOR, SYNTHETIC_PROC_DEV_MINOR),
            inode,
            PAGE_SIZE as u32,
        );
        return;
    }
    if let Some(pidfd) = guest_pidfd(state, guest_fd) {
        stat.st_ino = pidfd_inode(pidfd.target());
    }
    if let Some(seconds) = synthetic_descriptor_seconds(state, guest_fd) {
        set_stat_timestamps(stat, seconds);
    }
}

pub(super) fn sanitize_guest_fd_statx(
    state: &LoadedStaticElf,
    guest_fd: libc::c_int,
    stat: &mut libc::statx,
) {
    if let Some(&inode) = state.proc_files.get(&guest_fd) {
        *stat = crate::proc_mechanics::synthetic_statx(
            SYNTHETIC_DEV_MAJOR,
            SYNTHETIC_PROC_DEV_MINOR,
            inode,
            stat.stx_size,
            PAGE_SIZE as u32,
        );
        return;
    }
    if let Some(pidfd) = guest_pidfd(state, guest_fd) {
        stat.stx_ino = pidfd_inode(pidfd.target());
    }
    if let Some(seconds) = synthetic_descriptor_seconds(state, guest_fd) {
        set_statx_timestamps(stat, seconds);
    }
}

// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW(https://github.com/rrnewton/reverie/issues/933):
// Review the fixed-timestamp classes of backend-made carriers.
/// The fixed timestamp that `guest_fd` reports in a run that reports host
/// metadata timestamps, because its host times are those of a carrier the
/// backend made rather than of any guest-visible object. `None` means a real
/// host object, or a run with that setting off, and the descriptor reports
/// the kernel's timestamps.
///
/// Only a `/proc` snapshot is classified here, by its identity, which every
/// alias shares; its synthetic metadata is rendered with the snapshot
/// itself. Every other descriptor the backend makes for its own plumbing (a
/// virtual signalfd's private eventfd, the pidfd for the supervisor process)
/// is a real kernel object with real kernel timestamps, and reports them
/// like any other host object: what a guest finally sees is the Tool's
/// decision, as on a backend whose objects the kernel makes directly.
fn synthetic_descriptor_seconds(
    state: &LoadedStaticElf,
    guest_fd: libc::c_int,
) -> Option<libc::time_t> {
    if !state.host_metadata_timestamps {
        return None;
    }
    match state
        .fd_object_inodes
        .get(&guest_fd)
        .map(|identity| identity.timestamps)
    {
        Some(IdentityTimestamps::ProcSnapshot) => Some(0),
        Some(IdentityTimestamps::Host) | None => None,
    }
}
