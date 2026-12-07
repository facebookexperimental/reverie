#!/usr/bin/env rust-script
/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Measure this host's hardware capabilities for Reverie tests.
//!
//! Each label is measured by the same operation the product
//! performs, never assumed from a runner name:
//!
//!   * `perf-hw-events`: a raw `perf_event_open` of the hardware
//!     Instructions event, `exclude_kernel=1`, as in
//!     `reverie::perf::test_perf_pmu_support`. (fbsource's gated
//!     `pmu` gate means the exact retired-branch counter; this
//!     label is deliberately not called `pmu`.)
//!   * `cpuid-faulting`: in a forked child, `ARCH_GET_CPUID`,
//!     `ARCH_SET_CPUID(0)` and restore, then `PR_GET_TSC`,
//!     `PR_SET_TSC(PR_TSC_SIGSEGV)` and restore, as in the
//!     in-guest instruction-subscription admission.
//!   * `ospke`: CPUID leaf 7 `ECX` bit 4 and `XCR0` bit 9, as
//!     in the lifecycle guest's hardware probe.
//!   * `cgroup-cpu-delegation`: create one command cgroup under
//!     this process's own cgroup, open its accounting files and
//!     remove it, as in `CommandCgroup::create`.
//!   * `kvm`: open `/dev/kvm` read/write (writable:/dev/kvm).
//!
//! The AppArmor userns sysctl value is printed in the summary
//! only; it is not a label (the workflow namespace step owns
//! that probe).
//!
//! Output is one `HOST_CAPABILITY` line per label. A required
//! label that is absent is a named refusal (exit 1), never a
//! pass. A probe that cannot decide, or cannot clean up after
//! itself, is a probe bug (exit 2), never an absence; on a
//! probe bug no env or summary file is written. The file
//! writes are all-or-nothing, best effort: a rollback that
//! itself fails is reported by name in the error text.
//!
//! Compile with bare rustc at `--edition 2021`, like the other
//! workflow checks. This file uses only `std`.

use std::collections::BTreeMap;
use std::env;
use std::ffi::c_int;
use std::ffi::c_long;
use std::ffi::c_void;
use std::fs;
use std::io;
use std::io::Read;
use std::io::Write;
use std::os::unix::io::FromRawFd;
use std::path::Path;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Label {
    PerfHwEvents,
    CpuidFaulting,
    Ospke,
    CgroupCpuDelegation,
    Kvm,
}

impl Label {
    const ALL: [Self; 5] = [
        Self::PerfHwEvents,
        Self::CpuidFaulting,
        Self::Ospke,
        Self::CgroupCpuDelegation,
        Self::Kvm,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::PerfHwEvents => "perf-hw-events",
            Self::CpuidFaulting => "cpuid-faulting",
            Self::Ospke => "ospke",
            Self::CgroupCpuDelegation => "cgroup-cpu-delegation",
            Self::Kvm => "kvm",
        }
    }

    fn env_name(self) -> &'static str {
        match self {
            Self::PerfHwEvents => "REVERIE_HOST_PERF_HW_EVENTS",
            Self::CpuidFaulting => "REVERIE_HOST_CPUID_FAULTING",
            Self::Ospke => "REVERIE_HOST_OSPKE",
            Self::CgroupCpuDelegation => "REVERIE_HOST_CGROUP_CPU_DELEGATION",
            Self::Kvm => "REVERIE_HOST_KVM",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|label| label.name() == value)
    }
}

#[derive(Debug, Eq, PartialEq)]
enum Probe {
    Present(String),
    Absent(String),
    Bug(String),
}

/// The suffix below is the contract between this check, the
/// test-side skip helper and the workflow cross-checks; all
/// three sides assert it. The sentence before it may evolve.
fn refusal(label: Label, detail: &str) -> String {
    match label {
        Label::PerfHwEvents => format!(
            "host lacks PMU: perf_event_open(Instructions) failed {detail} \
             (host-capability perf-hw-events=absent)"
        ),
        Label::CpuidFaulting => format!(
            "host lacks CPUID/TSC faulting: {detail} \
             (host-capability cpuid-faulting=absent)"
        ),
        Label::Ospke => format!("host lacks PKU/OSPKE: {detail} (host-capability ospke=absent)"),
        Label::CgroupCpuDelegation => format!(
            "host lacks delegated cgroup v2 CPU accounting: {detail} \
             (host-capability cgroup-cpu-delegation=absent)"
        ),
        Label::Kvm => format!("host lacks KVM: {detail} (host-capability kvm=absent)"),
    }
}

const EPERM: i32 = 1;
const ENOENT: i32 = 2;
const EACCES: i32 = 13;
const ENODEV: i32 = 19;
const EINVAL: i32 = 22;
const EROFS: i32 = 30;
const ENOSYS: i32 = 38;
const EOPNOTSUPP: i32 = 95;
const ENXIO: i32 = 6;
const EEXIST: i32 = 17;

/// Per-label absent errno sets: the classification contract.
/// Probes and the self-test share these constants, so a change
/// to a set is tested by construction.
const PERF_ABSENT: &[i32] = &[EPERM, ENOENT, EACCES, ENODEV, ENOSYS, EOPNOTSUPP];
/// arch_prctl stages: ENODEV is set_cpuid_mode on a CPU
/// without CPUID faulting; EINVAL is an option a kernel
/// predating ARCH_GET_CPUID does not know.
const CPUID_ABSENT_ARCH: &[i32] = &[ENODEV, EINVAL];
/// TSC stages: only a security refusal reads absent (the
/// product refuses the subscription the same way). EINVAL
/// there means a bad value from this probe and EFAULT a
/// bad pointer, so both stay probe bugs.
const CPUID_ABSENT_TSC: &[i32] = &[EPERM, EACCES];
const CGROUP_ABSENT: &[i32] = &[EPERM, ENOENT, EACCES, EROFS];
const KVM_ABSENT: &[i32] = &[EPERM, ENOENT, EACCES, ENODEV, ENXIO];

fn errno_name(code: i32) -> &'static str {
    match code {
        EPERM => "EPERM",
        ENOENT => "ENOENT",
        EACCES => "EACCES",
        ENODEV => "ENODEV",
        EINVAL => "EINVAL",
        EROFS => "EROFS",
        ENOSYS => "ENOSYS",
        EOPNOTSUPP => "EOPNOTSUPP",
        _ => "errno",
    }
}

fn errno_text(code: i32) -> String {
    format!("{} ({code})", errno_name(code))
}

/// One errno from one probe stage, classified against that
/// label's absent set. Anything outside the set is a probe bug,
/// so a wrong syscall shape cannot read as a missing capability.
fn classify_errno(stage: &str, code: i32, absent: &[i32]) -> Probe {
    if absent.contains(&code) {
        Probe::Absent(format!("{stage} failed {}", errno_text(code)))
    } else {
        Probe::Bug(format!("{stage} failed unexpectedly {}", errno_text(code)))
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
mod sys {
    use super::c_int;
    use super::c_long;
    use super::c_void;

    unsafe extern "C" {
        pub(super) fn syscall(number: c_long, ...) -> c_long;
        pub(super) fn close(fd: c_int) -> c_int;
        pub(super) fn fork() -> c_int;
        pub(super) fn pipe(fds: *mut c_int) -> c_int;
        pub(super) fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
        pub(super) fn _exit(status: c_int) -> !;
        pub(super) fn sigprocmask(how: c_int, set: *const SigSet, oldset: *mut SigSet) -> c_int;
        fn __errno_location() -> *mut c_int;
    }

    #[repr(C)]
    pub(super) struct SigSet {
        pub(super) words: [u64; 16],
    }

    pub(super) const SIG_BLOCK: c_int = 0;
    pub(super) const SIG_SETMASK: c_int = 2;

    #[cfg(target_arch = "x86_64")]
    pub(super) const SYS_PERF_EVENT_OPEN: c_long = 298;
    #[cfg(target_arch = "aarch64")]
    pub(super) const SYS_PERF_EVENT_OPEN: c_long = 241;
    #[cfg(target_arch = "x86_64")]
    pub(super) const SYS_PRCTL: c_long = 157;
    #[cfg(target_arch = "x86_64")]
    pub(super) const SYS_ARCH_PRCTL: c_long = 158;

    pub(super) fn errno() -> i32 {
        // SAFETY: `__errno_location` returns this thread's errno slot.
        unsafe { *__errno_location() }
    }

    pub(super) fn checked(result: c_long) -> Result<c_long, i32> {
        if result == -1 {
            Err(errno())
        } else {
            Ok(result)
        }
    }

    pub(super) fn perf_instructions_open() -> Result<c_int, i32> {
        // Kernel `perf_event_attr` (uapi perf_event.h): type u32
        // at 0, size u32 at 4, config u64 at 8, sample_period
        // u64 at 16, sample_type at 24, read_format at 32, then
        // the flags word at 40 (disabled, inherit, pinned,
        // exclusive, exclude_user, exclude_kernel, ...), so
        // exclude_kernel is bit 5 of the byte at offset 40.
        let mut attr = [0u8; 128];
        attr[0..4].copy_from_slice(&0u32.to_ne_bytes()); // PERF_TYPE_HARDWARE
        attr[4..8].copy_from_slice(&128u32.to_ne_bytes()); // size
        attr[8..16].copy_from_slice(&1u64.to_ne_bytes()); // Instructions
        attr[16..24].copy_from_slice(&(1u64 << 60).to_ne_bytes()); // sample_period
        attr[40] |= 1 << 5; // exclude_kernel
        // SAFETY: `attr` outlives the call; pid 0, cpu -1, no group.
        let fd = unsafe {
            syscall(
                SYS_PERF_EVENT_OPEN,
                attr.as_mut_ptr() as *mut c_void,
                0 as c_int,
                -1 as c_int,
                -1 as c_int,
                (1u64 << 3) as c_long, // PERF_FLAG_FD_CLOEXEC
            )
        };
        checked(fd).map(|fd| fd as c_int)
    }

    pub(super) fn close_fd(fd: c_int) -> Result<(), i32> {
        // SAFETY: `fd` came from a successful probe open above.
        if unsafe { close(fd) } == -1 {
            Err(errno())
        } else {
            Ok(())
        }
    }
}

fn probe_perf() -> Probe {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        match sys::perf_instructions_open() {
            Ok(fd) => match sys::close_fd(fd) {
                Ok(()) => Probe::Present("perf_event_open(Instructions) ok".to_owned()),
                Err(code) => Probe::Bug(format!(
                    "close of perf probe fd failed {}",
                    errno_text(code)
                )),
            },
            Err(code) => classify_errno("perf_event_open(Instructions)", code, PERF_ABSENT),
        }
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        Probe::Bug("perf probe has no syscall number on this architecture".to_owned())
    }
}

fn classify_child_errno(stage: &str, code: i32) -> Probe {
    if stage.starts_with("arch_prctl") {
        classify_errno(stage, code, CPUID_ABSENT_ARCH)
    } else if stage.starts_with("prctl(") {
        classify_errno(stage, code, CPUID_ABSENT_TSC)
    } else {
        Probe::Bug(format!("cpuid probe child sent unknown stage {stage:?}"))
    }
}

/// The cpuid/TSC child protocol: one line over the pipe,
/// `present`, `absent <stage> <errno>` or `bug <text>`.
fn classify_child(exited: Option<i32>, signal: Option<i32>, pipe_text: &str) -> Probe {
    if let Some(signal) = signal {
        return Probe::Bug(format!("cpuid probe child died by signal {signal}"));
    }
    let Some(code) = exited else {
        return Probe::Bug("cpuid probe child status is undecodable".to_owned());
    };
    let line = pipe_text.trim();
    if code == 0 && line == "present" {
        return Probe::Present("ARCH_SET_CPUID and PR_SET_TSC sequences ok".to_owned());
    }
    if code == 10 {
        let mut parts = line.split_whitespace();
        match (
            parts.next(),
            parts.next(),
            parts.next().and_then(|v| v.parse::<i32>().ok()),
        ) {
            (Some("absent"), Some(stage), Some(errno)) => {
                return classify_child_errno(stage, errno);
            }
            _ => {
                return Probe::Bug(format!(
                    "cpuid probe child sent an unreadable verdict {line:?}"
                ));
            }
        }
    }
    if code == 11 && line.starts_with("bug ") {
        return Probe::Bug(line[4..].to_owned());
    }
    Probe::Bug(format!(
        "cpuid probe child exited {code} with verdict {line:?}"
    ))
}

#[cfg(target_arch = "x86_64")]
fn probe_cpuid_faulting() -> Probe {
    fn child_main(write_fd: c_int) -> ! {
        fn send(fd: c_int, text: &str, code: c_int) -> ! {
            // SAFETY: the fd is the pipe write end; after _exit
            // no Rust code in this child runs again.
            unsafe {
                let _ = sys::syscall(
                    1, // SYS_write on x86_64; this child is x86_64-only
                    fd,
                    text.as_ptr() as *mut c_void,
                    text.len() as c_long,
                );
                sys::_exit(code)
            }
        }
        const ARCH_GET_CPUID: c_long = 0x1011;
        const ARCH_SET_CPUID: c_long = 0x1012;
        // include/uapi/linux/prctl.h: PR_GET_TSC 25, PR_SET_TSC 26.
        const PR_GET_TSC: c_long = 25;
        const PR_SET_TSC: c_long = 26;
        const PR_TSC_SIGSEGV: c_long = 2;
        // Block every signal for the probe window, as the
        // product does, so no handler can run CPUID while it
        // is disabled. The child exits blocked; nothing to undo.
        let all = sys::SigSet {
            words: [u64::MAX; 16],
        };
        // SAFETY: plain sigset buffers; single-threaded child.
        if unsafe { sys::sigprocmask(sys::SIG_SETMASK, &all, std::ptr::null_mut()) } != 0 {
            send(write_fd, "bug sigprocmask failed", 11);
        }
        // SAFETY: scalar arch_prctl/prctl calls only.
        let previous = match sys::checked(unsafe {
            sys::syscall(sys::SYS_ARCH_PRCTL, ARCH_GET_CPUID as c_int, 0 as c_long)
        }) {
            Ok(value) => value,
            Err(code) => send(
                write_fd,
                &format!("absent arch_prctl(ARCH_GET_CPUID) {code}"),
                10,
            ),
        };
        // SAFETY: scalar arch_prctl/prctl calls only.
        if let Err(code) = sys::checked(unsafe {
            sys::syscall(sys::SYS_ARCH_PRCTL, ARCH_SET_CPUID as c_int, 0 as c_long)
        }) {
            send(
                write_fd,
                &format!("absent arch_prctl(ARCH_SET_CPUID) {code}"),
                10,
            );
        }
        // SAFETY: scalar arch_prctl/prctl calls only.
        if let Err(code) = sys::checked(unsafe {
            sys::syscall(sys::SYS_ARCH_PRCTL, ARCH_SET_CPUID as c_int, previous)
        }) {
            send(
                write_fd,
                &format!("bug restoring ARCH_SET_CPUID failed errno {code}"),
                11,
            );
        }
        let mut tsc: c_int = 0;
        // SAFETY: PR_GET_TSC writes one c_int through the pointer.
        if let Err(code) = sys::checked(unsafe {
            sys::syscall(
                sys::SYS_PRCTL,
                PR_GET_TSC as c_int,
                &mut tsc as *mut c_int,
                0 as c_long,
                0 as c_long,
                0 as c_long,
            )
        }) {
            send(write_fd, &format!("absent prctl(PR_GET_TSC) {code}"), 10);
        }
        // SAFETY: scalar arch_prctl/prctl calls only.
        if let Err(code) = sys::checked(unsafe {
            sys::syscall(
                sys::SYS_PRCTL,
                PR_SET_TSC as c_int,
                PR_TSC_SIGSEGV,
                0 as c_long,
                0 as c_long,
                0 as c_long,
            )
        }) {
            send(write_fd, &format!("absent prctl(PR_SET_TSC) {code}"), 10);
        }
        // SAFETY: scalar arch_prctl/prctl calls only.
        if let Err(code) = sys::checked(unsafe {
            sys::syscall(
                sys::SYS_PRCTL,
                PR_SET_TSC as c_int,
                i64::from(tsc),
                0 as c_long,
                0 as c_long,
                0 as c_long,
            )
        }) {
            send(
                write_fd,
                &format!("bug restoring PR_SET_TSC failed errno {code}"),
                11,
            );
        }
        send(write_fd, "present", 0)
    }
    let mut fds = [0 as c_int; 2];
    // SAFETY: `fds` is exactly the two-descriptor pipe buffer.
    if unsafe { sys::pipe(fds.as_mut_ptr()) } != 0 {
        return Probe::Bug(format!(
            "pipe for cpuid probe failed {}",
            errno_text(sys::errno())
        ));
    }
    // SAFETY: the parent is single-threaded at fork, so no
    // allocator lock can be held by another thread; the child
    // only formats its short verdict and leaves by _exit.
    let pid = unsafe { sys::fork() };
    if pid == 0 {
        // SAFETY: fds[0] is this child's unused pipe read end.
        unsafe { sys::close(fds[0]) };
        child_main(fds[1]);
    }
    if pid < 0 {
        let code = sys::errno();
        // SAFETY: both pipe ends are still this process's.
        unsafe {
            sys::close(fds[0]);
            sys::close(fds[1]);
        }
        return Probe::Bug(format!("fork for cpuid probe failed {}", errno_text(code)));
    }
    // SAFETY: fds[1] is the parent's unused pipe write end.
    unsafe { sys::close(fds[1]) };
    // SAFETY: fds[0] is an owned pipe read descriptor.
    let mut pipe_file = unsafe { fs::File::from_raw_fd(fds[0]) };
    let mut text = String::new();
    let read_result = pipe_file.read_to_string(&mut text);
    let mut status: c_int = 0;
    // SAFETY: `status` is a live c_int for waitpid to write.
    let waited = unsafe { sys::waitpid(pid, &mut status, 0) };
    if read_result.is_err() || waited != pid {
        return Probe::Bug("cpuid probe child could not be collected".to_owned());
    }
    let low = status & 0x7f;
    let (exited, signal) = if low == 0 {
        (Some((status >> 8) & 0xff), None)
    } else if low != 0x7f {
        (None, Some(low))
    } else {
        (None, None)
    };
    classify_child(exited, signal, &text)
}

#[cfg(not(target_arch = "x86_64"))]
fn probe_cpuid_faulting() -> Probe {
    Probe::Absent("x86-64 only".to_owned())
}

fn probe_ospke() -> Probe {
    #[cfg(target_arch = "x86_64")]
    {
        if core::arch::x86_64::__cpuid(0).eax < 7 {
            return Probe::Absent("CPUID max leaf below 7".to_owned());
        }
        let leaf7 = core::arch::x86_64::__cpuid_count(7, 0);
        if leaf7.ecx & 16 == 0 {
            return Probe::Absent("CPUID leaf 7 ECX.OSPKE=0".to_owned());
        }
        // SAFETY: OSPKE is set above, so the OS exposes XCR0.PKRU
        // state; reading XCR0 has no side effect.
        let xcr0 = unsafe { core::arch::x86_64::_xgetbv(0) };
        if xcr0 & 512 == 0 {
            return Probe::Bug("OSPKE=1 but XCR0.PKRU=0".to_owned());
        }
        Probe::Present("CPUID.7.0:ECX.OSPKE=1, XCR0.PKRU=1".to_owned())
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        Probe::Absent("x86-64 only".to_owned())
    }
}

fn read_small(path: &Path) -> Result<String, io::Error> {
    let mut text = String::new();
    fs::File::open(path)?.take(4096).read_to_string(&mut text)?;
    Ok(text)
}

fn own_cgroup_dir() -> Result<PathBuf, Probe> {
    let text = read_small(Path::new("/proc/self/cgroup"))
        .map_err(|e| Probe::Bug(format!("cannot read /proc/self/cgroup: {e}")))?;
    let entries: Vec<&str> = text
        .lines()
        .filter_map(|line| line.strip_prefix("0::"))
        .collect();
    if entries.is_empty() {
        return Err(Probe::Absent(
            "/proc/self/cgroup has no cgroup v2 line".to_owned(),
        ));
    }
    if entries.len() != 1 || !entries[0].starts_with('/') {
        return Err(Probe::Bug(
            "/proc/self/cgroup does not hold exactly one absolute cgroup v2 entry".to_owned(),
        ));
    }
    Ok(Path::new("/sys/fs/cgroup").join(&entries[0][1..]))
}

/// The cgroup probe's filesystem operations, seamed so the
/// self-test can fail each one without touching the host.
struct CgroupOps {
    is_v2: fn(&Path) -> Result<bool, String>,
    mkdir: fn(&Path) -> io::Result<()>,
    open_all: fn(&Path) -> io::Result<()>,
    rmdir: fn(&Path) -> io::Result<()>,
}

fn probe_cgroup_with(parent: &Path, ops: &CgroupOps, nonce: u64) -> Probe {
    match (ops.is_v2)(parent) {
        Ok(true) => {}
        Ok(false) => {
            return Probe::Absent(format!("{} is not a cgroup v2 directory", parent.display()));
        }
        Err(detail) => return Probe::Bug(detail),
    }
    let path = parent.join(format!(
        "reverie-capability-probe-{}-{nonce}",
        std::process::id()
    ));
    if let Err(error) = (ops.mkdir)(&path) {
        return classify_io("cannot create command cgroup", &error);
    }
    let opened = (ops.open_all)(&path);
    let removed = (ops.rmdir)(&path);
    match (opened, removed) {
        (Ok(()), Ok(())) => Probe::Present(format!("command cgroup under {}", parent.display())),
        (Err(error), Ok(())) => classify_io("cannot open command cgroup file", &error),
        (_, Err(error)) => Probe::Bug(format!(
            "cannot remove probe cgroup {}: {error}",
            path.display()
        )),
    }
}

fn classify_io(stage: &str, error: &io::Error) -> Probe {
    match error.raw_os_error() {
        Some(code) => classify_errno(stage, code, CGROUP_ABSENT),
        None => Probe::Bug(format!("{stage} failed without an errno: {error}")),
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn real_is_v2(parent: &Path) -> Result<bool, String> {
    use std::os::unix::io::AsRawFd;
    #[repr(C)]
    struct Statfs {
        f_type: c_long,
        rest: [u64; 15],
    }
    unsafe extern "C" {
        fn fstatfs(fd: c_int, buf: *mut Statfs) -> c_int;
    }
    let directory = match fs::File::open(parent) {
        Ok(directory) => directory,
        // A hybrid host names a v2 path that does not exist
        // under /sys/fs/cgroup: that is "not v2 here", as the
        // product's Unavailable, not a probe bug.
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(format!("cannot open cgroup {}: {error}", parent.display()));
        }
    };
    let mut stat = Statfs {
        f_type: 0,
        rest: [0; 15],
    };
    // SAFETY: `stat` is a writable statfs buffer for the call.
    if unsafe { fstatfs(directory.as_raw_fd(), &mut stat) } != 0 {
        return Err(format!(
            "cannot inspect {}: {}",
            parent.display(),
            io::Error::last_os_error()
        ));
    }
    Ok(stat.f_type == 0x6367_7270)
}

fn stale_probe_dirs(parent: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(parent) else {
        return Vec::new();
    };
    entries
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| name.starts_with("reverie-capability-probe-"))
        .collect()
}

fn probe_cgroup_delegation() -> Probe {
    let parent = match own_cgroup_dir() {
        Ok(parent) => parent,
        Err(probe) => return probe,
    };
    let stale = stale_probe_dirs(&parent);
    let ops = CgroupOps {
        is_v2: real_is_v2,
        mkdir: |path| fs::create_dir(path),
        open_all: |path| {
            ["cpu.stat", "cgroup.procs", "cgroup.kill", "cgroup.events"]
                .iter()
                .try_for_each(|name| {
                    let write = *name == "cgroup.procs" || *name == "cgroup.kill";
                    fs::OpenOptions::new()
                        .read(!write)
                        .write(write)
                        .open(path.join(name))
                        .map(|_| ())
                })
        },
        rmdir: |path| fs::remove_dir(path),
    };
    // Block termination signals across mkdir..rmdir so a cancel
    // cannot leak the probe directory; they deliver on restore.
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let mut wanted = sys::SigSet { words: [0; 16] };
        for signal in [1u64, 2, 3, 15] {
            wanted.words[((signal - 1) / 64) as usize] |= 1 << ((signal - 1) % 64);
        }
        let mut previous = sys::SigSet { words: [0; 16] };
        // SAFETY: plain sigset buffers in this single thread.
        if unsafe { sys::sigprocmask(sys::SIG_BLOCK, &wanted, &mut previous) } != 0 {
            return Probe::Bug("blocking signals for the cgroup probe failed".to_owned());
        }
        let probe = probe_cgroup_with(&parent, &ops, nonce);
        // SAFETY: restores the mask saved just above.
        let restored =
            unsafe { sys::sigprocmask(sys::SIG_SETMASK, &previous, std::ptr::null_mut()) };
        if restored != 0 {
            return Probe::Bug(
                "restoring the signal mask after the cgroup probe failed".to_owned(),
            );
        }
        with_stale(probe, &stale)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        with_stale(probe_cgroup_with(&parent, &ops, nonce), &stale)
    }
}

fn with_stale(probe: Probe, stale: &[String]) -> Probe {
    if stale.is_empty() {
        return probe;
    }
    let note = format!("; stale probe dirs present: {}", stale.join(","));
    match probe {
        Probe::Present(detail) => Probe::Present(format!("{detail}{note}")),
        Probe::Absent(detail) => Probe::Absent(format!("{detail}{note}")),
        Probe::Bug(detail) => Probe::Bug(format!("{detail}{note}")),
    }
}

fn probe_kvm() -> Probe {
    match fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
    {
        Ok(_) => Probe::Present("open /dev/kvm ok".to_owned()),
        Err(error) => match error.raw_os_error() {
            Some(code) => classify_errno("open /dev/kvm", code, KVM_ABSENT),
            None => Probe::Bug(format!("open /dev/kvm failed without an errno: {error}")),
        },
    }
}

fn real_probe(label: Label) -> Probe {
    match label {
        Label::PerfHwEvents => probe_perf(),
        Label::CpuidFaulting => probe_cpuid_faulting(),
        Label::Ospke => probe_ospke(),
        Label::CgroupCpuDelegation => probe_cgroup_delegation(),
        Label::Kvm => probe_kvm(),
    }
}

fn userns_note() -> String {
    match read_small(Path::new(
        "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
    )) {
        Ok(text) => format!(
            "kernel.apparmor_restrict_unprivileged_userns={}",
            text.trim()
        ),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            "apparmor userns sysctl absent".to_owned()
        }
        Err(error) => format!("cannot read userns sysctl: {error}"),
    }
}

struct Args {
    require: Vec<Label>,
    env_file: Option<PathBuf>,
    summary_file: Option<PathBuf>,
    self_test: bool,
}

fn parse_args(args: &[String]) -> Result<Args, String> {
    let mut parsed = Args {
        require: Vec::new(),
        env_file: None,
        summary_file: None,
        self_test: false,
    };
    let mut index = 1;
    while index < args.len() {
        let arg = &args[index];
        let next_value =
            |index: &mut usize, inline: Option<&str>, name: &str| -> Result<String, String> {
                if let Some(value) = inline {
                    return Ok(value.to_owned());
                }
                *index += 1;
                args.get(*index)
                    .cloned()
                    .ok_or_else(|| format!("{name} needs a value"))
            };
        if arg == "--self-test" {
            parsed.self_test = true;
        } else if arg == "--require" || arg.starts_with("--require=") {
            let list = next_value(&mut index, arg.strip_prefix("--require="), "--require")?;
            for name in list.split(',') {
                let label = Label::parse(name)
                    .ok_or_else(|| format!("unknown capability label {name:?}"))?;
                if !parsed.require.contains(&label) {
                    parsed.require.push(label);
                }
            }
        } else if arg == "--env-file" || arg.starts_with("--env-file=") {
            parsed.env_file = Some(PathBuf::from(next_value(
                &mut index,
                arg.strip_prefix("--env-file="),
                "--env-file",
            )?));
        } else if arg == "--summary-file" || arg.starts_with("--summary-file=") {
            parsed.summary_file = Some(PathBuf::from(next_value(
                &mut index,
                arg.strip_prefix("--summary-file="),
                "--summary-file",
            )?));
        } else if arg == "--help" || arg == "-h" {
            return Err("help".to_owned());
        } else {
            return Err(format!("unknown argument {arg:?}"));
        }
        index += 1;
    }
    Ok(parsed)
}

const USAGE: &str = "usage: check-host-capabilities \
    [--require perf-hw-events,cpuid-faulting,ospke,cgroup-cpu-delegation,kvm] \
    [--env-file PATH] [--summary-file PATH] [--self-test]";

struct AppendTarget {
    file: fs::File,
    path: PathBuf,
    existed: bool,
    prior_len: u64,
}

fn open_append(path: &Path) -> Result<AppendTarget, String> {
    let (existed, prior_len) = match fs::metadata(path) {
        Ok(metadata) => (true, metadata.len()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (false, 0),
        Err(error) => {
            return Err(format!("cannot inspect {}: {error}", path.display()));
        }
    };
    let file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    Ok(AppendTarget {
        file,
        path: path.to_path_buf(),
        existed,
        prior_len,
    })
}

fn rollback_append(target: AppendTarget) -> Result<(), String> {
    let AppendTarget {
        file,
        path,
        existed,
        prior_len,
    } = target;
    file.set_len(prior_len)
        .map_err(|e| format!("cannot rollback {}: {e}", path.display()))?;
    drop(file);
    if !existed {
        fs::remove_file(&path).map_err(|e| format!("cannot rollback {}: {e}", path.display()))?;
    }
    Ok(())
}

fn write_outputs(
    summary_path: Option<&PathBuf>,
    summary: &str,
    env_path: Option<&PathBuf>,
    env_lines: &str,
) -> Result<(), String> {
    // Open both files before writing either, so an open
    // failure leaves both at their prior state. Any later
    // failure rolls back every write already done.
    let mut summary_target = match summary_path {
        Some(path) => Some(open_append(path)?),
        None => None,
    };
    let mut env_target = match env_path {
        Some(path) => match open_append(path) {
            Ok(target) => Some(target),
            Err(error) => {
                if let Some(target) = summary_target.take() {
                    let summary_rollback = rollback_append(target);
                    if let Err(rollback) = summary_rollback {
                        return Err(format!("{error}; rollback also failed: {rollback}"));
                    }
                }
                return Err(error);
            }
        },
        None => None,
    };
    let summary_write: Result<(), String> = match &mut summary_target {
        Some(target) => target
            .file
            .write_all(summary.as_bytes())
            .map_err(|e| format!("cannot write {}: {e}", target.path.display())),
        None => Ok(()),
    };
    if let Err(error) = summary_write {
        let mut message = error;
        if let Some(target) = env_target.take() {
            if let Err(rollback) = rollback_append(target) {
                message.push_str(&format!("; rollback also failed: {rollback}"));
            }
        }
        if let Some(target) = summary_target.take() {
            if let Err(rollback) = rollback_append(target) {
                message.push_str(&format!("; rollback also failed: {rollback}"));
            }
        }
        return Err(message);
    }
    let env_write: Result<(), String> = match &mut env_target {
        Some(target) => target
            .file
            .write_all(env_lines.as_bytes())
            .map_err(|e| format!("cannot write {}: {e}", target.path.display())),
        None => Ok(()),
    };
    if let Err(error) = env_write {
        let mut message = error;
        if let Some(target) = env_target.take() {
            if let Err(rollback) = rollback_append(target) {
                message.push_str(&format!("; rollback also failed: {rollback}"));
            }
        }
        if let Some(target) = summary_target.take() {
            if let Err(rollback) = rollback_append(target) {
                message.push_str(&format!("; rollback also failed: {rollback}"));
            }
        }
        return Err(message);
    }
    Ok(())
}

fn run<F: Fn(Label) -> Probe>(
    args: &Args,
    probe: F,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> ExitCode {
    let results: BTreeMap<Label, Probe> = Label::ALL
        .into_iter()
        .map(|label| (label, probe(label)))
        .collect();
    let mut env_lines = String::new();
    let mut summary =
        String::from("## Host capabilities\n\n| Label | State | Detail |\n|---|---|---|\n");
    for label in Label::ALL {
        let (state, detail) = match &results[&label] {
            Probe::Present(detail) => ("present", detail.as_str()),
            Probe::Absent(detail) => ("absent", detail.as_str()),
            Probe::Bug(detail) => ("probe-bug", detail.as_str()),
        };
        let _ = writeln!(
            out,
            "HOST_CAPABILITY {}={} ({})",
            label.name(),
            state,
            detail
        );
        env_lines.push_str(&format!("{}={}\n", label.env_name(), state));
        summary.push_str(&format!("| {} | {} | {} |\n", label.name(), state, detail));
    }
    summary.push_str(&format!(
        "\nuserns (informational, not a label): {}\n",
        userns_note()
    ));
    if results.values().any(|probe| matches!(probe, Probe::Bug(_))) {
        for label in Label::ALL {
            if let Probe::Bug(detail) = &results[&label] {
                let _ = writeln!(err, "probe bug ({}): {detail}", label.name());
            }
        }
        return ExitCode::from(2);
    }
    if let Err(error) = write_outputs(
        args.summary_file.as_ref(),
        &summary,
        args.env_file.as_ref(),
        &env_lines,
    ) {
        let _ = writeln!(err, "probe bug: {error}");
        return ExitCode::from(2);
    }
    let mut missing = false;
    for label in &args.require {
        if let Probe::Absent(detail) = &results[label] {
            missing = true;
            let _ = writeln!(
                err,
                "::error title=Host lacks {} (not a product failure)::{}",
                label.name(),
                refusal(*label, detail)
            );
        }
    }
    if missing {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn self_test(out: &mut dyn Write) -> Result<(), String> {
    let mut checks = 0u32;
    // Each label absent: exact stdout line, exact refusal suffix.
    for missing in Label::ALL {
        let args = parse_args(&[
            "check-host-capabilities".to_owned(),
            "--require".to_owned(),
            missing.name().to_owned(),
        ])?;
        let (mut buf, mut errs) = (Vec::new(), Vec::new());
        let code = run(
            &args,
            |_| Probe::Absent("EACCES (13)".to_owned()),
            &mut buf,
            &mut errs,
        );
        checks += 1;
        if code != ExitCode::from(1) {
            return Err(format!(
                "self-test: absent {} did not exit 1",
                missing.name()
            ));
        }
        let stdout = String::from_utf8(buf).map_err(|e| e.to_string())?;
        let want = format!("HOST_CAPABILITY {}=absent (EACCES (13))", missing.name());
        checks += 1;
        if !stdout.lines().any(|line| line == want) {
            return Err(format!("self-test: stdout lacks exact line {want:?}"));
        }
        let stderr = String::from_utf8(errs).map_err(|e| e.to_string())?;
        let suffix = format!("(host-capability {}=absent)", missing.name());
        checks += 1;
        if !stderr.contains(&suffix) {
            return Err(format!(
                "self-test: refusal for {} lacks suffix {suffix}",
                missing.name()
            ));
        }
    }
    // All present passes; a probe bug is exit 2 and writes no env.
    let args = parse_args(&[
        "check-host-capabilities".to_owned(),
        "--require=perf-hw-events,cpuid-faulting,ospke,cgroup-cpu-delegation,kvm".to_owned(),
    ])?;
    let (mut buf, mut errs) = (Vec::new(), Vec::new());
    checks += 1;
    if run(
        &args,
        |_| Probe::Present("ok".to_owned()),
        &mut buf,
        &mut errs,
    ) != ExitCode::SUCCESS
    {
        return Err("self-test: all-present did not exit 0".to_owned());
    }
    let (mut buf, mut errs) = (Vec::new(), Vec::new());
    checks += 1;
    if run(
        &args,
        |_| Probe::Bug("seam failure".to_owned()),
        &mut buf,
        &mut errs,
    ) != ExitCode::from(2)
    {
        return Err("self-test: probe bug did not exit 2".to_owned());
    }
    // Errno classification: every label's real absent set, one
    // member (absent) and one non-member (probe bug) each, so a
    // mutation to a set fails this self-test.
    for (set, member, non_member) in [
        (PERF_ABSENT, EOPNOTSUPP, EINVAL),
        (CPUID_ABSENT_ARCH, ENODEV, EACCES),
        (CPUID_ABSENT_TSC, EPERM, EINVAL),
        (CGROUP_ABSENT, EROFS, EEXIST),
        (KVM_ABSENT, ENXIO, EINVAL),
    ] {
        checks += 1;
        if classify_errno("stage", member, set)
            != Probe::Absent(format!("stage failed {}", errno_text(member)))
        {
            return Err(format!("self-test: member errno {member} not absent"));
        }
        checks += 1;
        if !matches!(classify_errno("stage", non_member, set), Probe::Bug(_)) {
            return Err(format!(
                "self-test: non-member errno {non_member} not a probe bug"
            ));
        }
    }
    // Exact env lines, and no env file at all on a probe bug.
    let env_path = std::env::temp_dir().join(format!(
        "reverie-host-capabilities-selftest-{}",
        std::process::id()
    ));
    let _ = fs::remove_file(&env_path);
    let env_args = Args {
        require: Vec::new(),
        env_file: Some(env_path.clone()),
        summary_file: None,
        self_test: false,
    };
    let (mut buf, mut errs) = (Vec::new(), Vec::new());
    checks += 1;
    if run(
        &env_args,
        |_| Probe::Bug("seam failure".to_owned()),
        &mut buf,
        &mut errs,
    ) != ExitCode::from(2)
        || env_path.exists()
    {
        let _ = fs::remove_file(&env_path);
        return Err("self-test: probe bug wrote an env file".to_owned());
    }
    let (mut buf, mut errs) = (Vec::new(), Vec::new());
    checks += 1;
    if run(
        &env_args,
        |_| Probe::Present("ok".to_owned()),
        &mut buf,
        &mut errs,
    ) != ExitCode::SUCCESS
    {
        let _ = fs::remove_file(&env_path);
        return Err("self-test: env-file run did not exit 0".to_owned());
    }
    let env_text = fs::read_to_string(&env_path).map_err(|e| e.to_string())?;
    let _ = fs::remove_file(&env_path);
    checks += 1;
    let want_env = Label::ALL
        .iter()
        .map(|label| format!("{}=present", label.env_name()))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    if env_text != want_env {
        return Err(format!(
            "self-test: env file is {env_text:?}, want {want_env:?}"
        ));
    }
    // A summary write failure leaves no env lines behind: the
    // summary path is a directory, so its append open fails
    // before the env write even when running as root.
    let failed_root = std::env::temp_dir().join(format!(
        "reverie-host-capabilities-selftest-failed-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&failed_root);
    fs::create_dir(&failed_root).map_err(|e| e.to_string())?;
    let failed_summary = failed_root.join("summary");
    if let Err(error) = fs::create_dir(&failed_summary) {
        let _ = fs::remove_dir_all(&failed_root);
        return Err(error.to_string());
    }
    let failed_env = failed_root.join("env");
    let failed_args = Args {
        require: Vec::new(),
        env_file: Some(failed_env.clone()),
        summary_file: Some(failed_summary),
        self_test: false,
    };
    let (mut buf, mut errs) = (Vec::new(), Vec::new());
    checks += 1;
    let failed_code = run(
        &failed_args,
        |_| Probe::Present("ok".to_owned()),
        &mut buf,
        &mut errs,
    );
    let failed_env_exists = failed_env.exists();
    let _ = fs::remove_dir_all(&failed_root);
    if failed_code != ExitCode::from(2) || failed_env_exists {
        return Err("self-test: summary failure left env output behind".to_owned());
    }
    // An env write failure leaves no summary output behind:
    // the env path is a directory, so its append open
    // fails even when running as root. A pre-existing
    // summary keeps its known bytes, and a summary that
    // did not exist before must not exist afterwards.
    let envfail_root = std::env::temp_dir().join(format!(
        "reverie-host-capabilities-selftest-envfail-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&envfail_root);
    fs::create_dir(&envfail_root).map_err(|e| e.to_string())?;
    let envfail_env = envfail_root.join("env");
    if let Err(error) = fs::create_dir(&envfail_env) {
        let _ = fs::remove_dir_all(&envfail_root);
        return Err(error.to_string());
    }
    let known_summary = envfail_root.join("summary-known");
    if let Err(error) = fs::write(&known_summary, "known summary\n") {
        let _ = fs::remove_dir_all(&envfail_root);
        return Err(error.to_string());
    }
    let absent_summary = envfail_root.join("summary-absent");
    checks += 1;
    let mut envfail_ok = true;
    for summary_path in [&known_summary, &absent_summary] {
        let envfail_args = Args {
            require: Vec::new(),
            env_file: Some(envfail_env.clone()),
            summary_file: Some(summary_path.clone()),
            self_test: false,
        };
        let (mut buf, mut errs) = (Vec::new(), Vec::new());
        let code = run(
            &envfail_args,
            |_| Probe::Present("ok".to_owned()),
            &mut buf,
            &mut errs,
        );
        if code != ExitCode::from(2) {
            envfail_ok = false;
        }
    }
    let known_after = fs::read_to_string(&known_summary).unwrap_or_default();
    let absent_exists = absent_summary.exists();
    let _ = fs::remove_dir_all(&envfail_root);
    if !envfail_ok || known_after != "known summary\n" || absent_exists {
        return Err("self-test: env failure left summary output behind".to_owned());
    }
    // The full absent sets, so a set edit that drops or adds a
    // member (including the common EACCES) fails here.
    checks += 1;
    if PERF_ABSENT != [EPERM, ENOENT, EACCES, ENODEV, ENOSYS, EOPNOTSUPP]
        || CPUID_ABSENT_ARCH != [ENODEV, EINVAL]
        || CPUID_ABSENT_TSC != [EPERM, EACCES]
        || CGROUP_ABSENT != [EPERM, ENOENT, EACCES, EROFS]
        || KVM_ABSENT != [EPERM, ENOENT, EACCES, ENODEV, ENXIO]
    {
        return Err("self-test: an absent errno set changed contents".to_owned());
    }
    fn variant(probe: &Probe) -> &'static str {
        match probe {
            Probe::Present(_) => "present",
            Probe::Absent(_) => "absent",
            Probe::Bug(_) => "bug",
        }
    }
    // Child protocol: signal, restore bug, absent and present,
    // each by its exact variant.
    for (exited, signal, text, want) in [
        (None, Some(11), "", "bug"),
        (Some(11), None, "bug restoring failed", "bug"),
        (
            Some(10),
            None,
            "absent arch_prctl(ARCH_SET_CPUID) 19",
            "absent",
        ),
        (
            Some(10),
            None,
            "absent arch_prctl(ARCH_GET_CPUID) 22",
            "absent",
        ),
        (Some(10), None, "absent prctl(PR_GET_TSC) 22", "bug"),
        (Some(0), None, "present", "present"),
    ] {
        checks += 1;
        let probe = classify_child(exited, signal, text);
        if variant(&probe) != want {
            return Err(format!(
                "self-test: child case {text:?} misclassified as {probe:?}"
            ));
        }
    }
    // Cgroup seam classes, host untouched: not-v2 absent, mkdir
    // EACCES absent, mkdir EEXIST bug, open EACCES absent,
    // removal failure bug.
    fn fake_ops(
        is_v2: fn(&Path) -> Result<bool, String>,
        mkdir: fn(&Path) -> io::Result<()>,
        open_all: fn(&Path) -> io::Result<()>,
        rmdir: fn(&Path) -> io::Result<()>,
    ) -> CgroupOps {
        CgroupOps {
            is_v2,
            mkdir,
            open_all,
            rmdir,
        }
    }
    fn err<const N: i32>(_: &Path) -> io::Result<()> {
        Err(io::Error::from_raw_os_error(N))
    }
    let fake_parent = Path::new("/nonexistent-capability-selftest");
    for (ops, want, name) in [
        (
            fake_ops(|_| Ok(false), |_| Ok(()), |_| Ok(()), |_| Ok(())),
            "absent",
            "not v2",
        ),
        (
            fake_ops(|_| Ok(true), err::<13>, |_| Ok(()), |_| Ok(())),
            "absent",
            "mkdir EACCES",
        ),
        (
            fake_ops(|_| Ok(true), err::<17>, |_| Ok(()), |_| Ok(())),
            "bug",
            "mkdir EEXIST",
        ),
        (
            fake_ops(|_| Ok(true), |_| Ok(()), err::<13>, |_| Ok(())),
            "absent",
            "open EACCES",
        ),
        (
            fake_ops(|_| Ok(true), |_| Ok(()), |_| Ok(()), err::<5>),
            "bug",
            "rmdir failure",
        ),
        (
            fake_ops(|_| Ok(true), |_| Ok(()), |_| Ok(()), |_| Ok(())),
            "present",
            "all ok",
        ),
    ] {
        checks += 1;
        let probe = probe_cgroup_with(fake_parent, &ops, 0);
        if variant(&probe) != want {
            return Err(format!(
                "self-test: cgroup case {name} misclassified as {probe:?}"
            ));
        }
    }
    // Closed argv and label sets.
    checks += 1;
    if parse_args(&["check-host-capabilities".to_owned(), "--nope".to_owned()]).is_ok() {
        return Err("self-test: unknown argument accepted".to_owned());
    }
    checks += 1;
    if Label::parse("pmu").is_some() || Label::parse("userns").is_some() {
        return Err("self-test: retired label parsed".to_owned());
    }
    let _ = writeln!(out, "SELFTEST OK ({checks} checks)");
    Ok(())
}

fn main() -> ExitCode {
    let argv: Vec<String> = env::args().collect();
    let args = match parse_args(&argv) {
        Ok(args) => args,
        Err(error) if error == "help" => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(error) => {
            eprintln!("{error}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    if args.self_test {
        let mut stdout = io::stdout();
        return match self_test(&mut stdout) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                ExitCode::from(2)
            }
        };
    }
    let (mut stdout, mut stderr) = (io::stdout(), io::stderr());
    run(&args, real_probe, &mut stdout, &mut stderr)
}
