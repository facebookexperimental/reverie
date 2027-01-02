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

/// Records one in-flight right for the process proc description at `guest_fd`.
pub(super) fn register_proc_transfer<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    guest_fd: libc::c_int,
    host_fd: RawFd,
) -> Result<(libc::dev_t, libc::ino_t), i64> {
    let description = &state
        .fdinfo(guest_fd)
        .expect("a proc transfer names its fdinfo description");
    let proc_inode = state
        .proc_inode(guest_fd)
        .ok_or_else(|| negative_errno(libc::ENOSYS))?;
    let key = host_file_key(host_fd)?;
    let mut table = state
        .file_identity_table
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if tracked_rights_in_flight_in(&table) >= tracked_rights_bound() {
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
                nofollow: state.synthetic_nofollow(guest_fd),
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
pub(super) fn received_proc_transfer<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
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
pub(super) fn release_proc_transfers<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    keys: &[(libc::dev_t, libc::ino_t)],
) {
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
pub(super) fn release_dropped_proc_transfers<'a, S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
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
/// and that the executor still renders: `status` only. `stat` followed
/// Detcore (package K slice D4c-1), which renders every spelling of a
/// process's own `/proc/<pid>/stat` from its own process table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ProcessProcFile {
    Status,
}

impl ProcessProcFile {
    pub(super) fn from_normalized_path(path: &[u8]) -> Option<Self> {
        match path {
            b"/proc/self/status" => Some(Self::Status),
            _ => None,
        }
    }
}

/// Read the target's parent, leader name and creation mask at each fresh
/// status render. A partial read continues the bytes already rendered.
#[derive(Clone, Debug)]
pub(super) struct ProcessProcView {
    pub(super) pid: i32,
    pub(super) ppid: i32,
    pub(super) orphan_reaper_pid: Arc<AtomicI32>,
    pub(super) leader_name: Arc<Mutex<[u8; TASK_COMM_LEN]>>,
    fs: Arc<crate::elf::SharedFsContext>,
    pub(super) table: Arc<crate::extension::ExtensionTable>,
    pub(super) lifecycle: Arc<Mutex<crate::elf::TaskLifecycleTable>>,
}

impl ProcessProcView {
    pub(super) fn of<S: reverie::provider::AddressSpaceOwner>(state: &LoadedStaticElf<S>) -> Self {
        Self {
            pid: state.pid,
            ppid: state.ppid,
            orphan_reaper_pid: state.orphan_reaper_pid.clone(),
            leader_name: state.thread_group_leader_name.clone(),
            fs: state.fs_context.shared(),
            table: state.extension_table.clone(),
            lifecycle: state.task_lifecycle.clone(),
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

    pub(super) fn render(&self, file: ProcessProcFile) -> Vec<u8> {
        match file {
            ProcessProcFile::Status => self.status(),
        }
    }

    /// `Groups:` where Linux puts it, and only for a standalone run.
    /// With no identity status stays byte for byte what it was.
    fn groups_line(&self) -> String {
        match self.table.identity() {
            None => String::new(),
            Some(identity) => {
                let groups: Vec<_> = identity.groups().iter().map(ToString::to_string).collect();
                format!("Groups:\t{} \n", groups.join(" "))
            }
        }
    }

    /// The leader's five sets, read when the file is rendered rather
    /// than when it was opened.
    fn capability_lines(&self) -> String {
        if self.table.identity().is_none() {
            return String::new();
        }
        let sets = self
            .lifecycle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .leader_capabilities(self.pid)
            .unwrap_or(crate::credentials::CapabilitySets {
                effective: 0,
                permitted: 0,
                inheritable: 0,
                bounding: 0,
                ambient: 0,
            });
        format!(
            "CapInh:\t{:016x}\nCapPrm:\t{:016x}\nCapEff:\t{:016x}\n\
             CapBnd:\t{:016x}\nCapAmb:\t{:016x}\n",
            sets.inheritable, sets.permitted, sets.effective, sets.bounding, sets.ambient
        )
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
         Uid:\t{uid}\t{uid}\t{uid}\t{uid}\n\
         Gid:\t{gid}\t{gid}\t{gid}\t{gid}\n\
         FDSize:\t64\n{groups}\
         Threads:\t1\n{caps}",
                umask = self.fs.umask(),
                pid = self.pid,
                ppid = self.parent_pid(),
                uid = self.table.identity().map_or(0, |i| i.uid()),
                gid = self.table.identity().map_or(0, |i| i.gid()),
                groups = self.groups_line(),
                caps = self.capability_lines(),
            )
            .as_bytes(),
        );
        content
    }
}

impl FdinfoDescription {
    fn observe(&self) -> Result<Vec<u8>, i64> {
        match &self.source {
            SeqProcSource::Process { file, view } => Ok(view.render(*file)),
        }
    }
}

impl FdinfoDescription {
    pub(super) fn read<M: GuestMemoryAccess<Error: crate::RunMemoryError>>(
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

pub(super) fn fdinfo_private_carrier_error<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    number: u64,
    args: &[u64; 6],
) -> Option<i64> {
    let is_fdinfo = |raw: u64| state.fdinfo(raw as libc::c_int).is_some();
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
pub(super) fn open_process_proc<S: reverie::provider::AddressSpaceOwner>(
    state: &mut LoadedStaticElf<S>,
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
        state
            .set_fdinfo(result as i32, Some(description))
            .expect("an fdinfo description is set on a descriptor the call just installed");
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

pub(super) fn live_thread_in_process<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    tid: i32,
) -> bool {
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
pub(super) fn synthetic_proc_content<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    path: &[u8],
) -> Option<Vec<u8>> {
    let normalized = crate::proc_mechanics::normalize_self_path(path, state.pid)?;
    synthetic_proc_content_normalized(state, &normalized)
}

/// Extension content for an already-normalized synthetic path.
/// Callers route core process files ([`ProcessProcFile`]) BEFORE this
/// (hoisted in S2-R4): the readable status seq description is core
/// mechanics, not an extension claim, and must not depend on a
/// composition registering anything.
pub(super) fn synthetic_proc_content_normalized<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    normalized: &[u8],
) -> Option<Vec<u8>> {
    machine_content(state, normalized).or_else(|| state.extension_proc_content(normalized))
}

// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW: Review the standalone CPU readers.
/// A CPU mask as Linux prints it: comma-separated 32-bit groups,
/// highest first, the first with as many digits as its bits need
/// and every other padded to eight.
fn cpu_mask(cpus: u32, set: impl Fn(u32) -> bool) -> String {
    let groups = cpus.div_ceil(32).max(1);
    (0..groups).rev().enumerate().map(|(at, group)| {
        let bits: u64 = (0..32).filter(|b| group * 32 + b < cpus && set(group * 32 + b)).map(|b| 1_u64 << b).sum();
        if at == 0 {
            let width = ((cpus.max(1) - 1) % 32 + 1).div_ceil(4) as usize;
            format!("{bits:0width$x}")
        } else { format!("{bits:08x}") }
    }).collect::<Vec<_>>().join(",")
}

/// Every CPU reader takes its count from the configured machine, so
/// a guest that counts cpuinfo, reads stat and asks sysfs or its
/// affinity mask can't get two answers. A tool-hosted run keeps the
/// tool's files.
fn machine_content<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    path: &[u8],
) -> Option<Vec<u8>> {
    if state.extension_table.mode() != crate::extension::CompositionMode::Standalone {
        return None;
    }
    let machine = state.extension_table.machine();
    let cpus = machine.cpus.max(1);
    let list = if cpus == 1 { "0".to_string() } else { format!("0-{}", cpus - 1) };
    let content = match path {
        b"/proc/cpuinfo" => (0..cpus).map(|cpu| format!(
            "processor\t: {cpu}\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 1\nmodel name\t: Virtual CPU\nstepping\t: 1\nmicrocode\t: 0x0\ncpu MHz\t\t: 1000.000\ncache size\t: 1024 KB\nphysical id\t: 0\nsiblings\t: {cpus}\ncore id\t\t: {cpu}\ncpu cores\t: {cpus}\napicid\t\t: {cpu}\ninitial apicid\t: {cpu}\nfpu\t\t: yes\nfpu_exception\t: yes\ncpuid level\t: 16\nwp\t\t: yes\nflags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ht syscall nx lm constant_tsc rep_good nopl xtopology nonstop_tsc cpuid pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt aes xsave avx f16c rdrand hypervisor lahf_lm abm 3dnowprefetch invpcid_single ssbd ibrs ibpb stibp fsgsbase bmi1 hle avx2 smep bmi2 erms invpcid rtm rdseed adx smap clflushopt clwb avx512f avx512dq avx512cd avx512bw avx512vl xsaveopt xsavec xgetbv1 xsaves avx512vbmi umip pku avx512_vbmi2 gfni vaes vpclmulqdq avx512_vnni avx512_bitalg avx512_vpopcntdq rdpid movdiri movdir64b\nbugs\t\t:\nbogomips\t: 2000.00\nclflush size\t: 64\ncache_alignment\t: 64\naddress sizes\t: 46 bits physical, 57 bits virtual\npower management:\n\n"
        )).collect::<String>(),
        b"/proc/stat" => {
            let mut out = format!("cpu  0 0 0 {} 0 0 0 0 0 0\n", cpus * 100);
            for cpu in 0..cpus { out += &format!("cpu{cpu} 0 0 0 100 0 0 0 0 0 0\n"); }
            out + "intr 0\nctxt 0\nbtime 1767225600\nprocesses 1\nprocs_running 1\nprocs_blocked 0\nsoftirq 0 0 0 0 0 0 0 0 0 0 0 0\n"
        }
        b"/proc/sys/fs/pipe-max-size" => format!("{}\n", machine.pipe_max_size),
        b"/sys/devices/system/cpu/online" | b"/sys/devices/system/cpu/possible"
        | b"/sys/devices/system/cpu/present" => format!("{list}\n"),
        b"/sys/devices/system/cpu/kernel_max" => format!("{}\n", cpus - 1),
        b"/sys/devices/system/cpu/offline" => "\n".to_string(),
        _ => {
            let rest = path.strip_prefix(b"/sys/devices/system/cpu/cpu")?;
            let (number, file) = rest.iter().position(|b| *b == b'/').map(|at| (&rest[..at], &rest[at..]))?;
            let cpu: u32 = std::str::from_utf8(number).ok()?.parse().ok()?;
            if cpu >= cpus || number != cpu.to_string().as_bytes() { return None; }
            match file {
                b"/online" => "1\n".to_string(),
                b"/topology/physical_package_id" => "0\n".to_string(),
                b"/topology/core_id" => format!("{cpu}\n"),
                b"/topology/thread_siblings_list" => format!("{cpu}\n"),
                b"/topology/core_siblings_list" => format!("{list}\n"),
                b"/topology/thread_siblings" => format!("{}\n", cpu_mask(cpus, |c| c == cpu)),
                b"/topology/core_siblings" => format!("{}\n", cpu_mask(cpus, |_| true)),
                _ => return None,
            }
        }
    };
    Some(content.into_bytes())
}

/// Whether `path` names a served synthetic proc file: a core
/// process file (readable status seq, always served) or a path an
/// installed extension claims. Existence/metadata gates use this so
/// the core status surface never depends on a composition.
pub(super) fn synthetic_proc_served<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    path: &[u8],
) -> bool {
    let Some(normalized) = crate::proc_mechanics::normalize_self_path(path, state.pid) else {
        return false;
    };
    ProcessProcFile::from_normalized_path(&normalized).is_some()
        || synthetic_proc_content_normalized(state, &normalized).is_some()
}

/// `(normalized, reported size)` for a served synthetic path: core
/// process files report size 0 (read-time seq files); extension
/// content reports its rendered length unless the path is a process
/// file (see [`synthetic_proc_path_size`]).
pub(super) fn synthetic_proc_stat_size<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    path: &[u8],
) -> Option<(Vec<u8>, usize)> {
    let normalized = crate::proc_mechanics::normalize_self_path(path, state.pid)?;
    if ProcessProcFile::from_normalized_path(&normalized).is_some() {
        return Some((normalized, 0));
    }
    let content = synthetic_proc_content_normalized(state, &normalized)?;
    let size = synthetic_proc_path_size(&normalized, &content);
    Some((normalized, size))
}

/// The thread-group leader's `comm`, without its terminating NUL byte.
#[cfg(test)]
pub(super) fn proc_comm<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
) -> Vec<u8> {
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
pub(super) fn proc_self_status_content<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
) -> Vec<u8> {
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
pub(super) fn open_synthetic_proc<S: reverie::provider::AddressSpaceOwner>(
    state: &mut LoadedStaticElf<S>,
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
        state
            .set_proc_inode(guest_fd, Some(inode))
            .expect("a proc inode is set on a descriptor the call just installed");
        if guest_status_flags & libc::O_NOFOLLOW != 0 {
            state
                .set_synthetic_nofollow(guest_fd, true)
                .expect("a synthetic mark is set on a descriptor the call just installed");
        } else {
            state
                .set_synthetic_nofollow(guest_fd, false)
                .expect("a synthetic mark is cleared on a descriptor the call just installed");
        }
    }
    guest_fd
}

// TODO-HUMAN-REVIEW(PR-92): Review deterministic guest-fd alias metadata.
pub(super) fn synthetic_guest_fd_inode(guest_fd: libc::c_int, symlink: bool) -> u64 {
    0x2000_0000 + (guest_fd as u64 * 2) + u64::from(symlink)
}

// TODO-HUMAN-REVIEW(PR-136): Review deterministic open-file object grouping.
pub(super) fn guest_fd_object_identity<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    guest_fd: libc::c_int,
) -> Arc<GuestFileIdentity> {
    state.object_inode(guest_fd).unwrap_or_else(|| {
        Arc::new(GuestFileIdentity {
            inode: synthetic_guest_fd_inode(guest_fd, false),
            timestamps: IdentityTimestamps::Host,
        })
    })
}

#[cfg(test)]
pub(super) fn synthetic_guest_fd_object_inode<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    guest_fd: libc::c_int,
) -> u64 {
    guest_fd_object_identity(state, guest_fd).inode
}

/// Who owns a synthetic `/proc` file or descriptor link. Linux drops
/// a process that isn't dumpable back to root there, which is a rule
/// about `/proc` rather than about the process, so captured output
/// never comes through here.
pub(super) fn proc_owner<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
) -> (u32, u32) {
    if process_dumpable(state) {
        state.identity_ids()
    } else {
        (0, 0)
    }
}

pub(super) fn sanitize_guest_fd_stat<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    guest_fd: libc::c_int,
    stat: &mut libc::stat,
) {
    if let Some(inode) = state.proc_inode(guest_fd) {
        crate::proc_mechanics::sanitize_synthetic_stat(
            stat,
            crate::proc_mechanics::synthetic_dev(SYNTHETIC_DEV_MAJOR, SYNTHETIC_PROC_DEV_MINOR),
            inode,
            PAGE_SIZE as u32,
            proc_owner(state),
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

pub(super) fn sanitize_guest_fd_statx<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    guest_fd: libc::c_int,
    stat: &mut libc::statx,
) {
    if let Some(inode) = state.proc_inode(guest_fd) {
        *stat = crate::proc_mechanics::synthetic_statx(
            SYNTHETIC_DEV_MAJOR,
            SYNTHETIC_PROC_DEV_MINOR,
            inode,
            stat.stx_size,
            PAGE_SIZE as u32,
            proc_owner(state),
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
fn synthetic_descriptor_seconds<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    guest_fd: libc::c_int,
) -> Option<libc::time_t> {
    if !state.host_metadata_timestamps {
        return None;
    }
    match state
        .object_inode(guest_fd)
        .map(|identity| identity.timestamps)
    {
        Some(IdentityTimestamps::ProcSnapshot) => Some(0),
        Some(IdentityTimestamps::Host) | None => None,
    }
}

#[cfg(test)]
mod cpu_mask_tests {
    use super::cpu_mask;
    #[test]
    fn masks_pad_like_linux() {
        assert_eq!(cpu_mask(65, |c| c == 64), "1,00000000,00000000");
        assert_eq!(cpu_mask(65, |_| true), "1,ffffffff,ffffffff");
        assert_eq!(cpu_mask(64, |c| c == 63), "80000000,00000000");
        assert_eq!(cpu_mask(64, |_| true), "ffffffff,ffffffff");
        assert_eq!(cpu_mask(4, |c| c == 0), "1");
        assert_eq!(cpu_mask(4, |_| true), "f");
        assert_eq!(cpu_mask(64, |c| c == 0), "00000000,00000001");
        assert_eq!(cpu_mask(316, |c| c == 0), "0000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000001");
    }
}
