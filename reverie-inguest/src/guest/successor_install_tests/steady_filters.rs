/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Seccomp filters the guest installs once the runtime runs, in a fresh
//! process: a plain `install_tool_with` child of this test binary, with no
//! version 4 bootstrap, whose parent is the coordinator (the parent module's
//! `run_child`). Filter counts are relative to the count read right after
//! the installation. Witness bytes on fd 0, beside the parent's (N, I, E):
//! one letter per check that passed (see each test). Exit codes: 64, 66-72 a
//! check, 74, 75 the emulated case, 76 no filter count, 77, 78 the completion
//! case, 90 an installation error, 96, 97 the fixture.

use reverie::Guest;
use reverie::syscalls::Syscall;
use reverie::syscalls::Sysno;

use super::filter_answers::SECCOMP_RET_ERRNO;
use super::filter_answers::install_filter;
use super::filter_answers::socket_away_from_the_gates;
use super::*;

const SCAN: &str = "steady_forwarded_install_reading_the_ip_is_refused";
const EMULATED: &str = "steady_newer_trap_at_a_guest_call_ends_by_sigsys_with_a_line";
const COMPLETION: &str = "steady_completion_trapped_by_a_newer_filter_resumes_the_guest";

/// The name libtest gives this module's test `name`.
fn libtest_name(name: &str) -> String {
    let module = module_path!();
    let module = module.split_once("::").map_or(module, |(_, inner)| inner);
    format!("{module}::{name}")
}

/// A probe that answers the guest's getppid itself, without injecting
/// anything: G per call, and the answer 4242.
#[derive(Default)]
struct EmulatingProbe;
#[reverie::tool]
impl Tool for EmulatingProbe {
    type GlobalState = Remote;
    type ThreadState = ();
    fn subscriptions(config: &u64) -> Subscription {
        if *config != CONFIG {
            exit(96);
        }
        Subscription::from_iter([Sysno::getppid])
    }
    fn new(_pid: Pid, config: &u64) -> Self {
        if *config != CONFIG {
            exit(96);
        }
        Self
    }
    fn init_thread_state(&self, _: Pid, _: Option<(Pid, &Self::ThreadState)>) {}
    async fn handle_syscall_event<G: Guest<Self>>(
        &self,
        _guest: &mut G,
        _call: Syscall,
    ) -> Result<i64, reverie::Error> {
        witness(b'G');
        Ok(4242)
    }
}

/// Whether the guest's socket() gets -1 with `expected` as its errno.
fn socket_refused_with(expected: i32) -> bool {
    // SAFETY: a plain call; a descriptor it returned is closed.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    // SAFETY: this thread's errno.
    let errno = unsafe { *libc::__errno_location() };
    if fd >= 0 {
        // SAFETY: the descriptor socket() just returned.
        unsafe { libc::close(fd) };
    }
    fd == -1 && errno == expected
}

/// The scan of forwarded installs, after installation (SuccessorProbe
/// subscribes nothing, so every guest call takes the unsubscribed forward),
/// each check a letter: F a filter that reads the instruction pointer gets
/// EOPNOTSUPP and installs nothing; G the same socket rule that does not read
/// it installs, and socket() then gets its EACCES; H a rule comparing the
/// syscall number with 8 and 12, which loads nothing at 8 or 12, installs, and
/// socket() then gets its own EPERM (of two ERRNO actions Linux keeps the
/// newer filter's data); L a 40-instruction program whose instruction-pointer
/// load is at index 35 gets EOPNOTSUPP; Z a program of length 0 gets Linux's
/// EINVAL; U a `struct sock_fprog` in an unreadable page gets Linux's EFAULT.
fn scan_checks() -> ! {
    let base = thread_filter_count().unwrap_or_else(|| exit(76));
    let counted = |added: u64| thread_filter_count() == Some(base + added);
    let (result, errno) = install_filter(&mut socket_away_from_the_gates());
    if result != -1 || errno != libc::EOPNOTSUPP || !counted(0) {
        exit(64);
    }
    witness(b'F');
    let socket = libc::SYS_socket as u32;
    let eacces = SECCOMP_RET_ERRNO | libc::EACCES as u32;
    let mut blind = [
        sock_filter(BPF_LD_W_ABS, 0, 0, 0),
        sock_filter(BPF_JMP_JEQ_K, 0, 1, socket),
        sock_filter(BPF_RET_K, 0, 0, eacces),
        sock_filter(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW),
    ];
    let (result, _) = install_filter(&mut blind);
    if result != 0 || !counted(1) {
        exit(66);
    }
    if !socket_refused_with(libc::EACCES) {
        exit(67);
    }
    witness(b'G');
    let eperm = SECCOMP_RET_ERRNO | libc::EPERM as u32;
    let mut constants = [
        sock_filter(BPF_LD_W_ABS, 0, 0, 0),
        sock_filter(BPF_JMP_JEQ_K, 3, 0, 8),
        sock_filter(BPF_JMP_JEQ_K, 2, 0, 12),
        sock_filter(BPF_JMP_JEQ_K, 0, 1, socket),
        sock_filter(BPF_RET_K, 0, 0, eperm),
        sock_filter(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW),
    ];
    let (result, _) = install_filter(&mut constants);
    if result != 0 || !counted(2) {
        exit(68);
    }
    if !socket_refused_with(libc::EPERM) {
        exit(69);
    }
    witness(b'H');
    let mut long = [sock_filter(BPF_LD_W_ABS, 0, 0, 0); 40];
    long[35] = sock_filter(BPF_LD_W_ABS, 0, 0, 8);
    long[39] = sock_filter(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW);
    let (result, errno) = install_filter(&mut long);
    if result != -1 || errno != libc::EOPNOTSUPP || !counted(2) {
        exit(70);
    }
    witness(b'L');
    let (result, errno) = install_filter(&mut []);
    if result != -1 || errno != libc::EINVAL || !counted(2) {
        exit(71);
    }
    witness(b'Z');
    // SAFETY: a new private page that nothing can read.
    let unreadable = unsafe {
        raw_syscall6(
            libc::SYS_mmap,
            [
                0,
                4096,
                libc::PROT_NONE as u64,
                (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64,
                u64::MAX,
                0,
            ],
        )
    };
    if unreadable <= 0 {
        exit(72);
    }
    let mode = u64::from(libc::SECCOMP_SET_MODE_FILTER);
    let unreadable = unreadable as u64;
    // SAFETY: Linux reads the unreadable page and refuses; unused arguments
    // are zero.
    let result = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            mode,
            0_u64,
            unreadable,
            0_u64,
            0_u64,
            0_u64,
        )
    };
    // SAFETY: this thread's errno.
    if result != -1 || unsafe { *libc::__errno_location() } != libc::EFAULT || !counted(2) {
        exit(72);
    }
    witness(b'U');
    exit(0)
}

/// After installation: the guest installs, through the ordinary forward, a
/// filter that traps getppid with data 0x1234 and does not read the
/// instruction pointer (F), then calls getppid outside the gates (R if it
/// returns 4242).
fn emulated_checks() -> ! {
    let getppid = libc::SYS_getppid as u32;
    let mut program = [
        sock_filter(BPF_LD_W_ABS, 0, 0, 0),
        sock_filter(BPF_JMP_JEQ_K, 0, 1, getppid),
        sock_filter(BPF_RET_K, 0, 0, SECCOMP_RET_TRAP | 0x1234),
        sock_filter(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW),
    ];
    let (result, _) = install_filter(&mut program);
    if result != 0 {
        exit(74);
    }
    witness(b'F');
    // SAFETY: getppid reads no argument; every argument is zero.
    let parent =
        unsafe { libc::syscall(libc::SYS_getppid, 0_u64, 0_u64, 0_u64, 0_u64, 0_u64, 0_u64) };
    if parent != 4242 {
        exit(75);
    }
    witness(b'R');
    exit(0)
}

/// After installation: the guest installs, through the ordinary forward, a
/// filter that traps getpid with data 0x1234 and does not read the
/// instruction pointer. TrapHost runs every trapped call through the fallback
/// continuation, which ends with the runtime's own getpid outside the gates
/// (its completion), so that filter, newer than the run's, traps the
/// completion of this very install with its own data. C if the install then
/// returns 0, T if the count grew by one (the filter is in force); then the
/// child exits through the gate, which the filter allows.
fn completion_checks() -> ! {
    let base = thread_filter_count().unwrap_or_else(|| exit(76));
    let getpid = libc::SYS_getpid as u32;
    let mut program = [
        sock_filter(BPF_LD_W_ABS, 0, 0, 0),
        sock_filter(BPF_JMP_JEQ_K, 0, 1, getpid),
        sock_filter(BPF_RET_K, 0, 0, SECCOMP_RET_TRAP | 0x1234),
        sock_filter(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW),
    ];
    let (result, _) = install_filter(&mut program);
    if result != 0 {
        exit(77);
    }
    witness(b'C');
    if thread_filter_count() != Some(base + 1) {
        exit(78);
    }
    witness(b'T');
    exit(0)
}

/// This module's child, in `case`: a fresh installation, then its checks.
fn steady_child(case: &str) -> ! {
    // The child may end by a signal: a core limit of 1 makes the kernel skip
    // the core dump, for a piped core_pattern too.
    let no_core = libc::rlimit {
        rlim_cur: 1,
        rlim_max: 1,
    };
    // SAFETY: a resource limit of this process only.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &no_core) } != 0 {
        exit(97);
    }
    let path = std::path::PathBuf::from(std::env::var_os(SOCKET).unwrap_or_else(|| exit(97)));
    let host = TrapHost::new(TrapOptions::default());
    // SAFETY: this child, on its test thread, before any thread of its own;
    // TrapHost never patches.
    let installed = match case {
        "scan" | "completion" => unsafe {
            install_tool_with::<SuccessorProbe, _>(&path, false, host)
        },
        "emulated" => unsafe { install_tool_with::<EmulatingProbe, _>(&path, false, host) },
        _ => exit(97),
    };
    if let Err(error) = installed {
        witness(b'E');
        error.to_string().bytes().for_each(witness);
        exit(90);
    }
    witness(b'I');
    match case {
        "scan" => scan_checks(),
        "completion" => completion_checks(),
        _ => emulated_checks(),
    }
}

/// A forwarding embedder's guest installs filters once the runtime runs: one
/// that reads the instruction pointer is refused with EOPNOTSUPP and nothing
/// is installed (the runtime forwards every call from its gate, so such a
/// rule would judge the gate); one that does not read it, or that only
/// compares the syscall number with 8 and 12, is installed and keeps its
/// errno; the scan covers a long program, and Linux answers a program of
/// length 0 and an unreadable one.
#[test]
fn steady_forwarded_install_reading_the_ip_is_refused() {
    if let Some(case) = std::env::var_os(CHILD) {
        steady_child(&case.to_string_lossy());
    }
    let outcome = run_child(&libtest_name(SCAN), "scan");
    let report = outcome.report();
    assert_eq!(outcome.status.code(), Some(0), "{report}");
    assert_eq!(outcome.witnessed, "NIFGHLZU", "{report}");
}

/// A filter the guest installed once the runtime runs, newer than the run's,
/// traps the guest's getppid with its own data at the guest's call: the
/// process ends by SIGSYS, as Linux ends it, after one line naming the call
/// on standard error, and the Tool, which would answer getppid itself, never
/// sees it.
#[test]
fn steady_newer_trap_at_a_guest_call_ends_by_sigsys_with_a_line() {
    if let Some(case) = std::env::var_os(CHILD) {
        steady_child(&case.to_string_lossy());
    }
    let outcome = run_child(&libtest_name(EMULATED), "emulated");
    let report = outcome.report();
    assert_eq!(outcome.status.signal(), Some(libc::SIGSYS), "{report}");
    assert_eq!(outcome.witnessed, "IF", "{report}");
    let lines: Vec<&str> = outcome.stderr.lines().collect();
    assert_eq!(lines.len(), 1, "{report}");
    assert!(lines[0].starts_with("reverie-inguest: "), "{report}");
    assert!(
        lines[0].contains("traps syscall 110 (filter data 4660)"),
        "{report}"
    );
    assert!(lines[0].contains("a call the guest made"), "{report}");
}

/// A filter the guest installed once the runtime runs, newer than the run's,
/// that traps getpid without reading the instruction pointer, also traps the
/// runtime's own completion of a continued call (a getpid outside the gates)
/// with its own data. That trap is the runtime's, never a call the guest
/// made: the completion resumes the guest, whose install returns 0 with the
/// filter in force, and the child exits 0 with no terminal line.
#[test]
fn steady_completion_trapped_by_a_newer_filter_resumes_the_guest() {
    if let Some(case) = std::env::var_os(CHILD) {
        steady_child(&case.to_string_lossy());
    }
    let outcome = run_child(&libtest_name(COMPLETION), "completion");
    let report = outcome.report();
    assert_eq!(outcome.status.code(), Some(0), "{report}");
    assert_eq!(outcome.witnessed, "NICT", "{report}");
    assert!(!outcome.stderr.contains("reverie-inguest: "), "{report}");
}
