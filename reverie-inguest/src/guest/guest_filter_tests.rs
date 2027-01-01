/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Seccomp filters the guest installs once the runtime runs. Each test starts
//! this test binary again as a child that installs the runtime with a plain
//! `install_tool_with`, and is that child's coordinator. The child writes a
//! byte to fd 0 for each step that went right: I the runtime is installed, E
//! an installation error (its text follows), and the letters each test names.
//! Filter counts are relative to the count right after the installation. Exit
//! codes: 64 to 79 a check, 90 an installation error, 96 and 97 the fixture.

use core::sync::atomic::AtomicU32;
use core::sync::atomic::Ordering;
use std::io::Read as _;
use std::io::Write as _;
use std::os::unix::net::UnixListener;
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt as _;
use std::process::Command;
use std::process::ExitStatus;
use std::process::Stdio;
use std::time::Duration;
use std::time::Instant;

use reverie::GlobalTool;
use reverie::Guest;
use reverie::Pid;
use reverie::Subscription;
use reverie::Tool;
use reverie::syscalls::Syscall;
use reverie::syscalls::Sysno;
use reverie_rpc_transport::codec::encode;

use crate::guest::tool_install::TrapHost;
use crate::guest::tool_install::TrapOptions;
use crate::guest::tool_install::install_tool_with;
use crate::trap::FIXED_GATE_BASE;
use crate::trap::raw_syscall6;

const CHILD: &str = "REVERIE_GUEST_FILTER_CHILD";
const SOCKET: &str = "REVERIE_GUEST_FILTER_SOCKET";
const CONFIG: u64 = 73;
/// The bound on each wait for the child: its connection, its bytes on fd 0
/// and its end.
const BOUND: Duration = Duration::from_secs(60);
// Classic BPF and seccomp words (linux/filter.h, linux/seccomp.h).
const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_RET_K: u16 = 0x06;
const SECCOMP_RET_TRAP: u32 = 0x0003_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

const SCAN: &str = "steady_forwarded_install_reading_the_ip_is_refused";
const REFUSED_COPY: &str = "steady_install_is_refused_where_a_filter_refuses_the_copy";
const FAKED_COPY: &str = "steady_install_is_refused_where_a_filter_fakes_the_copy";
const TOOLS_INSTALL: &str = "steady_install_a_tool_makes_is_refused_if_it_reads_the_ip";
const EMULATED: &str = "steady_newer_trap_at_a_guest_call_ends_by_sigsys_with_a_line";
const COMPLETION: &str = "steady_completion_trapped_by_a_newer_filter_resumes_the_guest";
const OWN_CALL: &str = "steady_newer_trap_at_a_tools_own_call_leaves_the_guest_running";

fn exit(status: i32) -> ! {
    // SAFETY: exit_group takes a status only.
    unsafe { raw_syscall6(libc::SYS_exit_group, [status as u64, 0, 0, 0, 0, 0]) };
    unreachable!("exit_group returned")
}

/// Tells the parent `bytes` in one write through the runtime's gate.
fn witness(bytes: &[u8]) {
    let (address, length) = (bytes.as_ptr() as u64, bytes.len() as u64);
    // SAFETY: fd 0 is the child's own socket; the live slice's own bytes.
    let written = unsafe { raw_syscall6(libc::SYS_write, [0, address, length, 0, 0, 0]) };
    if written != bytes.len() as i64 {
        exit(125);
    }
}

fn sock_filter(code: u16, jt: u8, jf: u8, k: u32) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

/// A filter that reads the instruction pointer: socket called away from the
/// native gate's return address (`FIXED_GATE_BASE + 0x82`) and the guest
/// gate's (`+ 0x202`) gets ERRNO|EACCES; everything else is allowed.
fn socket_away_from_the_gates() -> [libc::sock_filter; 9] {
    let socket = libc::SYS_socket as u32;
    let high = (FIXED_GATE_BASE >> 32) as u32;
    let native = (FIXED_GATE_BASE + 0x82) as u32;
    let guest = (FIXED_GATE_BASE + 0x202) as u32;
    [
        sock_filter(BPF_LD_W_ABS, 0, 0, 0),
        sock_filter(BPF_JMP_JEQ_K, 0, 6, socket),
        sock_filter(BPF_LD_W_ABS, 0, 0, 12),
        sock_filter(BPF_JMP_JEQ_K, 0, 3, high),
        sock_filter(BPF_LD_W_ABS, 0, 0, 8),
        sock_filter(BPF_JMP_JEQ_K, 2, 0, native),
        sock_filter(BPF_JMP_JEQ_K, 1, 0, guest),
        sock_filter(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO | libc::EACCES as u32),
        sock_filter(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW),
    ]
}

/// seccomp(SECCOMP_SET_MODE_FILTER, 0, `program`) through libc, as the guest's
/// own call outside the gates: its libc result, and errno right after it.
fn install_filter(program: &mut [libc::sock_filter]) -> (libc::c_long, i32) {
    let fprog = libc::sock_fprog {
        len: program.len() as u16,
        filter: program.as_mut_ptr(),
    };
    install_filter_at((&raw const fprog) as u64)
}

/// [`install_filter`] with the address of a `struct sock_fprog`.
fn install_filter_at(fprog: u64) -> (libc::c_long, i32) {
    let mode = u64::from(libc::SECCOMP_SET_MODE_FILTER);
    install_by(libc::SYS_seccomp, [mode, 0, fprog])
}

/// The same install by its older name, prctl(PR_SET_SECCOMP,
/// SECCOMP_MODE_FILTER, `program`).
fn install_filter_by_prctl(program: &mut [libc::sock_filter]) -> (libc::c_long, i32) {
    let fprog = libc::sock_fprog {
        len: program.len() as u16,
        filter: program.as_mut_ptr(),
    };
    let (option, mode) = (libc::PR_SET_SECCOMP as u64, libc::SECCOMP_MODE_FILTER);
    let address = (&raw const fprog) as u64;
    install_by(libc::SYS_prctl, [option, u64::from(mode), address])
}

fn install_by(number: i64, [a, b, c]: [u64; 3]) -> (libc::c_long, i32) {
    // SAFETY: Linux checks the address it reads; unused arguments are zero.
    let result = unsafe { libc::syscall(number, a, b, c, 0_u64, 0_u64, 0_u64) };
    // SAFETY: this thread's errno.
    (result, unsafe { *libc::__errno_location() })
}

/// This thread's `Seccomp_filters` count. A filter installed without TSYNC is
/// the installing thread's alone, and libtest runs each test on a thread it
/// spawns, not on the thread group leader that /proc/self/status describes.
fn thread_filter_count() -> Option<u64> {
    let status = c"/proc/thread-self/status";
    // SAFETY: raw reads of a status file of this process, through a gate.
    unsafe {
        crate::guest::support::scan_proc_lines(status, |line| {
            let digits = line.strip_prefix(b"Seccomp_filters:")?;
            core::str::from_utf8(digits).ok()?.trim().parse().ok()
        })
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

struct Remote;
impl Default for Remote {
    fn default() -> Self {
        panic!("the test's coordinator owns this state")
    }
}
#[reverie::global_tool]
impl GlobalTool for Remote {
    type Config = u64;
    type Request = ();
    type Response = ();
    async fn receive_rpc(&self, _: Pid, _: ()) {
        panic!("this probe sends no Tool RPC")
    }
}

/// A Tool that subscribes to nothing, so the runtime forwards every guest call.
#[derive(Default)]
struct ForwardingProbe;
#[reverie::tool]
impl Tool for ForwardingProbe {
    type GlobalState = Remote;
    type ThreadState = ();
    fn subscriptions(config: &u64) -> Subscription {
        if *config != CONFIG {
            exit(96);
        }
        Subscription::none()
    }
    fn new(_pid: Pid, _config: &u64) -> Self {
        Self
    }
    fn init_thread_state(&self, _: Pid, _: Option<(Pid, &Self::ThreadState)>) {}
}

/// A Tool that makes the guest's seccomp calls itself, unchanged: J per call.
#[derive(Default)]
struct InjectingProbe;
#[reverie::tool]
impl Tool for InjectingProbe {
    type GlobalState = Remote;
    type ThreadState = ();
    fn subscriptions(config: &u64) -> Subscription {
        if *config != CONFIG {
            exit(96);
        }
        Subscription::from_iter([Sysno::seccomp])
    }
    fn new(_pid: Pid, _config: &u64) -> Self {
        Self
    }
    fn init_thread_state(&self, _: Pid, _: Option<(Pid, &Self::ThreadState)>) {}
    async fn handle_syscall_event<G: Guest<Self>>(
        &self,
        guest: &mut G,
        call: Syscall,
    ) -> Result<i64, reverie::Error> {
        witness(b"J");
        Ok(guest.inject(call).await?)
    }
}

/// A Tool that answers the guest's getppid itself, without making the call: G
/// per call, and the answer 4242.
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
    fn new(_pid: Pid, _config: &u64) -> Self {
        Self
    }
    fn init_thread_state(&self, _: Pid, _: Option<(Pid, &Self::ThreadState)>) {}
    async fn handle_syscall_event<G: Guest<Self>>(
        &self,
        _guest: &mut G,
        _call: Syscall,
    ) -> Result<i64, reverie::Error> {
        witness(b"G");
        Ok(4242)
    }
}

/// A Tool that answers the guest's getppid with 4242 after a call of its own,
/// an execve. The runtime refuses a Tool callback every exec with ENOTSUP and
/// never gives it to Linux, which would fail this one with EFAULT. O if the
/// callback got ENOTSUP.
#[derive(Default)]
struct CallingProbe;
#[reverie::tool]
impl Tool for CallingProbe {
    type GlobalState = Remote;
    type ThreadState = ();
    fn subscriptions(config: &u64) -> Subscription {
        if *config != CONFIG {
            exit(96);
        }
        Subscription::from_iter([Sysno::getppid])
    }
    fn new(_pid: Pid, _config: &u64) -> Self {
        Self
    }
    fn init_thread_state(&self, _: Pid, _: Option<(Pid, &Self::ThreadState)>) {}
    async fn handle_syscall_event<G: Guest<Self>>(
        &self,
        _guest: &mut G,
        _call: Syscall,
    ) -> Result<i64, reverie::Error> {
        // SAFETY: every pointer is null, so this can start no program.
        let result = unsafe { libc::syscall(libc::SYS_execve, 0_u64, 0_u64, 0_u64) };
        // SAFETY: this thread's errno.
        if result != -1 || unsafe { *libc::__errno_location() } != libc::ENOTSUP {
            exit(79);
        }
        witness(b"O");
        Ok(4242)
    }
}

/// Filters the runtime forwards to Linux or refuses, each check a letter: F a
/// filter that reads the instruction pointer gets EOPNOTSUPP and installs
/// nothing; G the same socket rule that does not read it installs, and
/// socket() then gets its EACCES; H a rule comparing the syscall number with 8
/// and 12, which loads nothing at 8 or 12, installs, and socket() then gets
/// its own EPERM (of two ERRNO actions Linux keeps the newer filter's data); L
/// a 40-instruction program whose instruction-pointer load is at index 35 gets
/// EOPNOTSUPP, N so does one that loads only the pointer's high word, and P
/// the first program through prctl; Z a program of length 0 gets Linux's
/// EINVAL; U a `struct sock_fprog` in an unreadable page gets Linux's EFAULT, V
/// so does a program there, and X one that runs into that page; Y a program
/// that does not read the pointer installs through prctl.
fn scan_checks() -> ! {
    let base = thread_filter_count().unwrap_or_else(|| exit(76));
    let counted = |added: u64| thread_filter_count() == Some(base + added);
    let (result, errno) = install_filter(&mut socket_away_from_the_gates());
    if result != -1 || errno != libc::EOPNOTSUPP || !counted(0) {
        exit(64);
    }
    witness(b"F");
    let socket = libc::SYS_socket as u32;
    let mut blind = [
        sock_filter(BPF_LD_W_ABS, 0, 0, 0),
        sock_filter(BPF_JMP_JEQ_K, 0, 1, socket),
        sock_filter(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO | libc::EACCES as u32),
        sock_filter(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW),
    ];
    let (result, _) = install_filter(&mut blind);
    if result != 0 || !counted(1) {
        exit(66);
    }
    if !socket_refused_with(libc::EACCES) {
        exit(67);
    }
    witness(b"G");
    let mut constants = [
        sock_filter(BPF_LD_W_ABS, 0, 0, 0),
        sock_filter(BPF_JMP_JEQ_K, 3, 0, 8),
        sock_filter(BPF_JMP_JEQ_K, 2, 0, 12),
        sock_filter(BPF_JMP_JEQ_K, 0, 1, socket),
        sock_filter(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO | libc::EPERM as u32),
        sock_filter(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW),
    ];
    let (result, _) = install_filter(&mut constants);
    if result != 0 || !counted(2) {
        exit(68);
    }
    if !socket_refused_with(libc::EPERM) {
        exit(69);
    }
    witness(b"H");
    let mut long = [sock_filter(BPF_LD_W_ABS, 0, 0, 0); 40];
    long[35] = sock_filter(BPF_LD_W_ABS, 0, 0, 8);
    long[39] = sock_filter(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW);
    let (result, errno) = install_filter(&mut long);
    if result != -1 || errno != libc::EOPNOTSUPP || !counted(2) {
        exit(70);
    }
    witness(b"L");
    let mut high_word = [
        sock_filter(BPF_LD_W_ABS, 0, 0, 12),
        sock_filter(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW),
    ];
    let (result, errno) = install_filter(&mut high_word);
    if result != -1 || errno != libc::EOPNOTSUPP || !counted(2) {
        exit(74);
    }
    witness(b"N");
    let (result, errno) = install_filter_by_prctl(&mut socket_away_from_the_gates());
    if result != -1 || errno != libc::EOPNOTSUPP || !counted(2) {
        exit(75);
    }
    witness(b"P");
    let (result, errno) = install_filter(&mut []);
    if result != -1 || errno != libc::EINVAL || !counted(2) {
        exit(71);
    }
    witness(b"Z");
    // Two new private pages, of which nothing can read the second.
    let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
    let rights = libc::PROT_READ | libc::PROT_WRITE;
    // SAFETY: a new mapping, and the protection of its own second page.
    let unreadable = unsafe {
        let pages = libc::mmap(core::ptr::null_mut(), 8192, rights, flags, -1, 0);
        if pages == libc::MAP_FAILED || libc::mprotect(pages.add(4096), 4096, 0) != 0 {
            exit(72);
        }
        pages.cast::<libc::sock_filter>().add(512)
    };
    let faults = |fprog: u64| install_filter_at(fprog) == (-1, libc::EFAULT) && counted(2);
    if !faults(unreadable as u64) {
        exit(72);
    }
    witness(b"U");
    let mut fprog = libc::sock_fprog {
        len: 40,
        filter: unreadable,
    };
    if !faults((&raw const fprog) as u64) {
        exit(73);
    }
    witness(b"V");
    // The readable page ends with the program's first 8 instructions.
    // SAFETY: the last 64 bytes of the first page, which is this function's.
    unsafe {
        fprog.filter = unreadable.sub(8);
        core::slice::from_raw_parts_mut(fprog.filter, 8).copy_from_slice(&long[..8]);
    }
    if !faults((&raw const fprog) as u64) {
        exit(65);
    }
    witness(b"X");
    let mut allow = [sock_filter(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW)];
    if install_filter_by_prctl(&mut allow).0 != 0 || !counted(3) {
        exit(77);
    }
    witness(b"Y");
    exit(0)
}

/// The Tool makes the guest's installs: one that reads the instruction pointer
/// gets EOPNOTSUPP and installs nothing (R), one that doesn't installs (S).
fn injected_checks() -> ! {
    let base = thread_filter_count().unwrap_or_else(|| exit(76));
    let answer = install_filter(&mut socket_away_from_the_gates());
    if answer != (-1, libc::EOPNOTSUPP) || thread_filter_count() != Some(base) {
        exit(64);
    }
    witness(b"R");
    let mut allow = [sock_filter(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW)];
    if install_filter(&mut allow).0 != 0 || thread_filter_count() != Some(base + 1) {
        exit(65);
    }
    witness(b"S");
    exit(0)
}

/// A filter the guest installed first answers process_vm_writev, the call the
/// runtime reads a program with, with `action` (D). From then on the runtime
/// can't read a program that Linux could: one that reads the instruction
/// pointer gets EOPNOTSUPP and installs nothing (P), and so does one that
/// doesn't, since nobody can tell (Q).
fn unread_checks(action: u32) -> ! {
    let base = thread_filter_count().unwrap_or_else(|| exit(76));
    let refused = |answer: (libc::c_long, i32)| {
        answer == (-1, libc::EOPNOTSUPP) && thread_filter_count() == Some(base + 1)
    };
    let mut answers = [
        sock_filter(BPF_LD_W_ABS, 0, 0, 0),
        sock_filter(BPF_JMP_JEQ_K, 0, 1, libc::SYS_process_vm_writev as u32),
        sock_filter(BPF_RET_K, 0, 0, action),
        sock_filter(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW),
    ];
    if install_filter(&mut answers).0 != 0 || thread_filter_count() != Some(base + 1) {
        exit(66);
    }
    witness(b"D");
    if !refused(install_filter(&mut socket_away_from_the_gates())) {
        exit(67);
    }
    witness(b"P");
    let mut allow = [sock_filter(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW)];
    if !refused(install_filter(&mut allow)) {
        exit(68);
    }
    witness(b"Q");
    exit(0)
}

/// The guest installs a filter that traps `number` with data 0x1234 and does
/// not read the instruction pointer (F), then calls getppid outside the gates
/// (R if it returns 4242).
fn getppid_under_a_trap_of(number: i64) -> ! {
    let mut program = [
        sock_filter(BPF_LD_W_ABS, 0, 0, 0),
        sock_filter(BPF_JMP_JEQ_K, 0, 1, number as u32),
        sock_filter(BPF_RET_K, 0, 0, SECCOMP_RET_TRAP | 0x1234),
        sock_filter(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW),
    ];
    let (result, _) = install_filter(&mut program);
    if result != 0 {
        exit(74);
    }
    witness(b"F");
    // SAFETY: getppid reads no argument; every argument is zero.
    let parent =
        unsafe { libc::syscall(libc::SYS_getppid, 0_u64, 0_u64, 0_u64, 0_u64, 0_u64, 0_u64) };
    if parent != 4242 {
        exit(75);
    }
    witness(b"R");
    exit(0)
}

/// The guest installs a filter that traps getpid with data 0x1234 and does not
/// read the instruction pointer. TrapHost runs every trapped call through the
/// fallback continuation, which ends with the runtime's own getpid outside the
/// gates (its completion), so that filter, newer than the run's, traps the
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
    witness(b"C");
    if thread_filter_count() != Some(base + 1) {
        exit(78);
    }
    witness(b"T");
    exit(0)
}

/// The child: installs the runtime with `T`, then runs `checks`.
fn child<T: Tool<GlobalState = Remote, ThreadState = ()> + 'static>(checks: fn() -> !) -> ! {
    crate::r#unsafe::start_test_process();
    let path = std::path::PathBuf::from(std::env::var_os(SOCKET).unwrap_or_else(|| exit(97)));
    let host = TrapHost::new(TrapOptions::default());
    // SAFETY: this child, on its test thread, before any thread of its own;
    // TrapHost never patches.
    if let Err(error) = unsafe { install_tool_with::<T, _>(&path, false, host) } {
        witness(format!("E{error}").as_bytes());
        exit(90);
    }
    witness(b"I");
    checks()
}

/// One child run, as its coordinator saw it.
#[derive(Debug)]
struct Outcome {
    status: ExitStatus,
    witnessed: String,
    stderr: String,
}

/// Runs this module's test `test` as a child, as its coordinator, each wait
/// within `BOUND`.
fn run_child(test: &str) -> Outcome {
    let module = module_path!();
    let module = module.split_once("::").map_or(module, |(_, inner)| inner);
    // One name per test of this process, short enough for a socket address.
    static CHILDREN: AtomicU32 = AtomicU32::new(0);
    let number = CHILDREN.fetch_add(1, Ordering::Relaxed);
    let name = format!("gf{}-{number}.sock", std::process::id());
    let path = std::env::temp_dir().join(name);
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let (mut witness, child_witness) = UnixStream::pair().unwrap();
    witness.set_read_timeout(Some(BOUND)).unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &format!("{module}::{test}"), "--nocapture"])
        .arg("--test-threads=1")
        .env(CHILD, "1")
        .env(SOCKET, &path)
        .stdin(Stdio::from(std::os::fd::OwnedFd::from(child_witness)))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let give_up = Instant::now() + BOUND;
    let mut ended = None;
    let mut server = None;
    while server.is_none() && ended.is_none() {
        assert!(Instant::now() < give_up, "{test}: no connection");
        ended = child.try_wait().unwrap();
        match listener.accept() {
            Ok((stream, _)) => server = Some(stream),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("accept: {error}"),
        }
    }
    if let Some(server) = server.as_mut() {
        let bytes = encode(&CONFIG).unwrap();
        let length = (bytes.len() as u32).to_be_bytes();
        server.write_all(&length).unwrap();
        server.write_all(&bytes).unwrap();
    }
    let mut events = Vec::new();
    witness.read_to_end(&mut events).unwrap();
    let give_up = Instant::now() + BOUND;
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < give_up, "{test}: the child did not end");
        std::thread::sleep(Duration::from_millis(10));
    };
    let mut stderr = String::new();
    let mut pipe = child.stderr.take().unwrap();
    pipe.read_to_string(&mut stderr).unwrap();
    std::fs::remove_file(&path).unwrap();
    Outcome {
        status,
        witnessed: String::from_utf8_lossy(&events).into_owned(),
        stderr,
    }
}

/// The guest installs filters once the runtime runs: one that reads the
/// instruction pointer is refused with EOPNOTSUPP and nothing is installed
/// (the runtime forwards every call from its gate, so such a rule would judge
/// the gate); one that does not read it, or that only compares the syscall
/// number with 8 and 12, is installed and keeps its errno; the scan covers a
/// long program, either half of the pointer and both calls that install a
/// filter; and Linux answers a program of length 0 and an unreadable one.
#[test]
fn steady_forwarded_install_reading_the_ip_is_refused() {
    if std::env::var_os(CHILD).is_some() {
        child::<ForwardingProbe>(scan_checks);
    }
    let outcome = run_child(SCAN);
    assert_eq!(outcome.status.code(), Some(0), "{outcome:?}");
    assert_eq!(outcome.witnessed, "IFGHLNPZUVXY", "{outcome:?}");
}

/// Sandboxes commonly refuse process_vm_writev. The runtime then can't read the
/// next filter's program, so it refuses the install instead of letting an
/// unread one through.
#[test]
fn steady_install_is_refused_where_a_filter_refuses_the_copy() {
    if std::env::var_os(CHILD).is_some() {
        child::<ForwardingProbe>(|| unread_checks(SECCOMP_RET_ERRNO | libc::EPERM as u32));
    }
    let outcome = run_child(REFUSED_COPY);
    assert_eq!(outcome.status.code(), Some(0), "{outcome:?}");
    assert_eq!(outcome.witnessed, "IDPQ", "{outcome:?}");
}

/// The same where the filter fakes the copy's success: its answer 0, which
/// Linux never gives this copy.
#[test]
fn steady_install_is_refused_where_a_filter_fakes_the_copy() {
    if std::env::var_os(CHILD).is_some() {
        child::<ForwardingProbe>(|| unread_checks(SECCOMP_RET_ERRNO));
    }
    let outcome = run_child(FAKED_COPY);
    assert_eq!(outcome.status.code(), Some(0), "{outcome:?}");
    assert_eq!(outcome.witnessed, "IDPQ", "{outcome:?}");
}

/// A Tool that passes the guest's install on doesn't get around the refusal.
#[test]
fn steady_install_a_tool_makes_is_refused_if_it_reads_the_ip() {
    if std::env::var_os(CHILD).is_some() {
        child::<InjectingProbe>(injected_checks);
    }
    let outcome = run_child(TOOLS_INSTALL);
    assert_eq!(outcome.status.code(), Some(0), "{outcome:?}");
    assert_eq!(outcome.witnessed, "IJRJS", "{outcome:?}");
}

/// A filter the guest installed once the runtime runs, newer than the run's,
/// traps the guest's getppid with its own data at the guest's call: the
/// process ends by SIGSYS, as Linux ends it, after one line naming the call
/// on standard error, and the Tool, which would answer getppid itself, never
/// sees it.
#[test]
fn steady_newer_trap_at_a_guest_call_ends_by_sigsys_with_a_line() {
    if std::env::var_os(CHILD).is_some() {
        child::<EmulatingProbe>(|| getppid_under_a_trap_of(libc::SYS_getppid));
    }
    let outcome = run_child(EMULATED);
    assert_eq!(outcome.status.signal(), Some(libc::SIGSYS), "{outcome:?}");
    assert_eq!(outcome.witnessed, "IF", "{outcome:?}");
    let lines: Vec<&str> = outcome.stderr.lines().collect();
    assert_eq!(lines.len(), 1, "{outcome:?}");
    assert!(lines[0].starts_with("reverie-inguest: "), "{outcome:?}");
    assert!(
        lines[0].contains("traps syscall 110 (filter data 4660)"),
        "{outcome:?}"
    );
    assert!(lines[0].contains("a call the guest made"), "{outcome:?}");
}

/// A filter the guest installed once the runtime runs, newer than the run's,
/// that traps getpid without reading the instruction pointer, also traps the
/// runtime's own completion of a continued call (a getpid outside the gates)
/// with its own data. That trap is the runtime's, never a call the guest
/// made: the completion resumes the guest, whose install returns 0 with the
/// filter in force, and the child exits 0 with no terminal line.
#[test]
fn steady_completion_trapped_by_a_newer_filter_resumes_the_guest() {
    if std::env::var_os(CHILD).is_some() {
        child::<ForwardingProbe>(completion_checks);
    }
    let outcome = run_child(COMPLETION);
    assert_eq!(outcome.status.code(), Some(0), "{outcome:?}");
    assert_eq!(outcome.witnessed, "ICT", "{outcome:?}");
    assert!(!outcome.stderr.contains("reverie-inguest: "), "{outcome:?}");
}

/// A filter the guest installed once the runtime runs, newer than the run's,
/// traps execve with its own data, and the Tool's callback makes that call
/// itself. The call is the Tool's, not the guest's, and the runtime answers it
/// without Linux, so no filter decides it: the callback gets ENOTSUP, the guest
/// gets the Tool's answer, and nothing is written.
#[test]
fn steady_newer_trap_at_a_tools_own_call_leaves_the_guest_running() {
    if std::env::var_os(CHILD).is_some() {
        child::<CallingProbe>(|| getppid_under_a_trap_of(libc::SYS_execve));
    }
    let outcome = run_child(OWN_CALL);
    assert_eq!(outcome.status.code(), Some(0), "{outcome:?}");
    assert_eq!(outcome.witnessed, "IFOR", "{outcome:?}");
    assert_eq!(outcome.stderr, "", "{outcome:?}");
}
