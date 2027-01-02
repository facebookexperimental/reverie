/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! What the Tool sets for the next exec of this process, its handoff and its
//! filter-install answer (`Guest::set_exec_handoff`,
//! `Guest::set_exec_filter_install_answer`), across an exec that fails. Each
//! test re-executes this test binary as a child that reserves a Tool output
//! socket, holds what a launcher leaves in a successor image, and installs
//! [`ExecProbe`]. The image's successor record names the parent's stand-in
//! for the launcher's exec service, which reads the bootstrap each exec
//! request names, then refuses the request, so no image starts. The fixture
//! is `successor_install_tests`'s; its helpers are private to that module, so
//! this one carries copies of those it uses, each marked as a copy. The
//! answer page's offsets and expected bytes are literals here. One test also
//! crosses a fork: its child forks before its execs ([`fork_and_wait`]).
//! Another execs in the two ways that the Tool doesn't inject
//! ([`exec_uninjected`]).
//!
//! Witness bytes on fd 0: I installed, E an installation error (its text
//! follows), A the Tool kept the handoff and the answer it set, then one
//! letter per exec, for the named refusal it got: T the Tool output socket could
//! not be copied, C the Seccomp_filters count could not be read, F the
//! file-size limit is too small for the bootstrap, M the kernel refused its
//! memfd, S the program has no program interpreter, R the stand-in service's,
//! or K where the service let it execute and the kernel found no program; a
//! fork child writes on the same socket. Exit codes: 80 the Tool's
//! handoff or answer refused, 81 an exec that failed otherwise, 82 a third
//! exec in one process, 84 an exec that returned other than -1, 85 a fork
//! that failed or whose child did not exit 0, 86 a memfd made or refused
//! against the file-size limit, 87 an exec the Tool didn't inject that returned
//! other than EOPNOTSUPP, 90 an installation error, 96,
//! 97 the fixture, 125 a witness byte not written.

use std::io::Read as _;
use std::io::Write as _;
use std::os::fd::AsRawFd as _;
use std::os::fd::IntoRawFd as _;
use std::os::unix::fs::FileExt as _;
use std::os::unix::net::UnixListener;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::ExitStatus;
use std::process::Stdio;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU32;
use std::sync::atomic::Ordering;
use std::time::Duration;
use std::time::Instant;

use reverie::DeclaredFilterInstallAnswer;
use reverie::FilterInstallAnswer;
use reverie::GlobalTool;
use reverie::Guest;
use reverie::Pid;
use reverie::Subscription;
use reverie::Tool;
use reverie::syscalls::Errno;
use reverie::syscalls::Syscall;
use reverie::syscalls::Sysno;
use reverie_rpc_transport::codec::encode;

use crate::bootstrap::SuccessorRecord;
use crate::bootstrap::create_successor_bootstrap;
use crate::bootstrap::read_preload_bootstrap;
use crate::bootstrap::take_preload_bootstrap;
use crate::exec_attach_abi::ExecAttachMessage;
use crate::exec_attach_abi::REPLY_ATTACHED;
use crate::exec_attach_abi::REPLY_SEIZE_REFUSED;
use crate::exec_attach_abi::REQUEST_BYTES;
use crate::guest::protect::reserve_tool_output_fd;
use crate::guest::sigalrm::seccomp_filter_count;
use crate::guest::tool_install::TrapHost;
use crate::guest::tool_install::TrapOptions;
use crate::guest::tool_install::install_tool_with;
use crate::seccomp::SeccompFilter;
use crate::seccomp::TrustedGate;
use crate::trap::FIXED_GATE_BASE;
use crate::trap::FIXED_GATE_BYTES;
use crate::trap::FIXED_SIGNAL_RESTORER_RETURN_IP;
use crate::trap::raw_syscall6;
use crate::trap::window_pass_sigaction;

const CHILD: &str = "REVERIE_FAILED_EXEC_CHILD";
const SOCKET: &str = "REVERIE_FAILED_EXEC_SOCKET";
/// The lifecycle table the "lifecycle" case records in.
const TABLE: &str = "REVERIE_FAILED_EXEC_TABLE";
const CONFIG: u64 = 73;
/// The bound on each wait for the child: its connection, its witness bytes
/// and its end.
const BOUND: Duration = Duration::from_secs(60);
const FAILED_EXEC: &str = "failed_exec_drops_the_declared_answer_and_handoff";
const REACHED: &str = "exec_reaching_the_service_carries_the_declared_answer_and_handoff";
const MEMFD: &str = "exec_names_a_refused_memfd_and_does_without_an_unknown_flag";
const UNINJECTED: &str = "an_exec_the_tool_does_not_inject_reaches_the_service";
const RECORDED: &str = "each_exec_on_the_route_leaves_one_lifecycle_record";
const ANSWERED: &str = "exec_a_tool_answers_itself_leaves_nothing_for_the_next";
const FORK: &str = "fork_child_exec_carries_neither_the_declared_answer_nor_the_handoff";
/// The handoff the Tool sets.
const TOOL_HANDOFF: &str = "first";
/// The path every exec names. It names nothing, so no image could start even
/// if an exec ran.
const PROGRAM: &core::ffi::CStr = c"/nonexistent/reverie-successor";

unsafe extern "C" {
    static reverie_inguest_fixed_gate_template: u8;
    static reverie_inguest_fixed_gate_template_end: u8;
}

/// How many execs [`ExecProbe`] has seen in this process (a fork child counts
/// on from its copy).
static EXECS: AtomicU32 = AtomicU32::new(0);
/// Whether [`ExecProbe`] has set the handoff and the answer (a fork child
/// copies it).
static SET: AtomicBool = AtomicBool::new(false);
/// Whether [`ExecProbe`] tail-injects every call it sees, and does nothing else.
static TAIL: AtomicBool = AtomicBool::new(false);
/// Whether [`ExecProbe`] answers the exec it sets them for itself.
static ANSWER: AtomicBool = AtomicBool::new(false);

/// The gate page's template bytes, as `trap/fixed_gates.rs` emits them (a
/// copy of `successor_install_tests::template`).
fn template() -> &'static [u8] {
    let start = core::ptr::addr_of!(reverie_inguest_fixed_gate_template) as usize;
    let end = core::ptr::addr_of!(reverie_inguest_fixed_gate_template_end) as usize;
    assert_eq!(end - start, FIXED_GATE_BYTES as usize);
    // SAFETY: the assembler's immutable template, its whole extent.
    unsafe { std::slice::from_raw_parts(start as *const u8, end - start) }
}

/// The name libtest gives this module's test `name`.
fn libtest_name(name: &str) -> String {
    let module = module_path!();
    let module = module.split_once("::").map_or(module, |(_, inner)| inner);
    format!("{module}::{name}")
}

/// A copy of `successor_install_tests::witness`.
fn witness(event: u8) {
    // SAFETY: fd 0 is the child's witness socket; one live byte.
    let written =
        unsafe { raw_syscall6(libc::SYS_write, [0, (&raw const event) as u64, 1, 0, 0, 0]) };
    if written != 1 {
        exit(125);
    }
}

/// Tells the parent `text` in one write. Written a byte at a time, a long error
/// fills the socket before the parent reads, and the child waits a minute.
fn witness_text(text: &str) {
    let (bytes, length) = (text.as_ptr() as u64, text.len() as u64);
    // SAFETY: fd 0 is the child's witness socket; the live text's own bytes.
    let written = unsafe { raw_syscall6(libc::SYS_write, [0, bytes, length, 0, 0, 0]) };
    if written != text.len() as i64 {
        exit(125);
    }
}

/// A copy of `successor_install_tests::exit`.
fn exit(status: i32) -> ! {
    // SAFETY: exit_group takes a status only.
    unsafe { raw_syscall6(libc::SYS_exit_group, [status as u64, 0, 0, 0, 0, 0]) };
    unreachable!("exit_group returned")
}

/// A syscall instruction in this test's own code: outside both gates (a copy
/// of `successor_install_tests::inline_syscall`).
unsafe fn inline_syscall(number: i64, args: [u64; 6]) -> i64 {
    let result: i64;
    // SAFETY: the caller's arguments; the kernel clobbers rcx and r11.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") number => result,
            in("rdi") args[0],
            in("rsi") args[1],
            in("rdx") args[2],
            in("r10") args[3],
            in("r8") args[4],
            in("r9") args[5],
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    result
}

/// Maps page 1 of the bootstrap memfd `fd` right after the gate page, private
/// and read-execute, as a launcher maps pages 0 and 1 before the image's first
/// instruction. Exits 97 if it is not mapped there. A copy of
/// `successor_install_tests::map_answer_page`.
fn map_answer_page(fd: i32) {
    let address = (FIXED_GATE_BASE + FIXED_GATE_BYTES) as *mut libc::c_void;
    let bytes = FIXED_GATE_BYTES as usize;
    let rx = libc::PROT_READ | libc::PROT_EXEC;
    let flags = libc::MAP_PRIVATE | libc::MAP_FIXED_NOREPLACE;
    let offset = FIXED_GATE_BYTES as libc::off_t;
    // SAFETY: a new private mapping at an address nothing else uses.
    let mapped = unsafe { libc::mmap(address, bytes, rx, flags, fd, offset) };
    if mapped != address {
        exit(97);
    }
}

/// What a launcher leaves in a new image before its first instruction, in
/// this child: the gate page at its fixed address, the exec window's pass
/// action for SIGSYS with SIGSYS unblocked, and the production filter as an
/// inherited filter. Returns the coordinator's socket path; exits 97 if any
/// step fails. A copy of `successor_install_tests::inherited_window_image`.
fn inherited_window_image() -> PathBuf {
    crate::r#unsafe::start_test_process();
    // This test binary allocates through its System allocator, which
    // makes syscalls where a runtime's Tool heap makes none: grow this
    // thread's malloc arena now, so that installation's own small
    // allocations make none before its coordinator connection.
    drop(std::hint::black_box(vec![0_u8; 96 * 1024]));
    let path = PathBuf::from(std::env::var_os(SOCKET).unwrap());
    // The gate page at its fixed address, private RX with the template's
    // bytes, as a launcher maps it before the image's first instruction.
    let base = FIXED_GATE_BASE as *mut libc::c_void;
    let bytes = FIXED_GATE_BYTES as usize;
    let rw = libc::PROT_READ | libc::PROT_WRITE;
    let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE;
    // SAFETY: a new anonymous mapping at an address nothing else uses.
    let mapped = unsafe { libc::mmap(base, bytes, rw, flags, -1, 0) };
    if mapped != base {
        exit(97);
    }
    // SAFETY: the new mapping is writable and one page long.
    unsafe { std::ptr::copy_nonoverlapping(template().as_ptr(), mapped.cast(), bytes) };
    let rx = libc::PROT_READ | libc::PROT_EXEC;
    // SAFETY: the same mapping, now read-execute.
    if unsafe { libc::mprotect(mapped, bytes, rx) } != 0 {
        exit(97);
    }
    // The exec window's pass action for SIGSYS, with SIGSYS unblocked.
    // The answer page that holds the action is mapped only later, by each case,
    // so this installs the same action from the stack.
    let window = window_pass_sigaction();
    let pass = [libc::SIGSYS as u64, (&raw const window) as u64, 0, 8, 0, 0];
    // SAFETY: one live sigaction, which the kernel copies.
    let action = unsafe { inline_syscall(libc::SYS_rt_sigaction, pass) };
    let mask = 1_u64 << (libc::SIGSYS - 1);
    let mask_address = (&raw const mask) as u64;
    let unblock = [libc::SIG_UNBLOCK as u64, mask_address, 0, 8, 0, 0];
    // SAFETY: unblocks one signal on this thread.
    let unblocked = unsafe { inline_syscall(libc::SYS_rt_sigprocmask, unblock) };
    if action != 0 || unblocked != 0 {
        exit(97);
    }
    // The production filter as a published predecessor builds it: the
    // coordinates `trap::trusted_gate`, `trap::guest_syscall_gate` and
    // `signal::signal_restorer_return_ip` name once the page is
    // published. Installed as an inherited filter, on every thread.
    let runtime = TrustedGate {
        syscall_ip: FIXED_GATE_BASE + 0x80,
        return_ip: FIXED_GATE_BASE + 0x82,
    };
    let guest = TrustedGate {
        syscall_ip: FIXED_GATE_BASE + 0x200,
        return_ip: FIXED_GATE_BASE + 0x202,
    };
    let restorer = Some(FIXED_SIGNAL_RESTORER_RETURN_IP);
    let built = SeccompFilter::for_trusted_gates_with_signal_return(runtime, guest, restorer);
    let mut filter = built.unwrap_or_else(|_| exit(97));
    // SAFETY: this child's own process, with the pass action in place.
    if unsafe { filter.install_as_inherited_for_test() }.is_err() {
        exit(97);
    }
    path
}

/// A copy of `successor_install_tests::Remote`.
struct Remote;
impl Default for Remote {
    fn default() -> Self {
        panic!("the test coordinator owns this state")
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

/// A declared answer page (mode 1), written at the page's literal offsets:
/// admitted flags TSYNC (1) at 68; errnos 22 (EINVAL) for other flags at 72,
/// 14 (EFAULT) for a NULL program at 74, 95 (EOPNOTSUPP) for any other
/// seccomp install at 76 and 38 (ENOSYS) for prctl at 78; every other byte
/// zero. A copy of `successor_install_tests::filter_answers`'s.
fn declared_answer_page() -> [u8; 4096] {
    let mut page = [0_u8; 4096];
    page[64] = 1;
    page[68..72].copy_from_slice(&1_u32.to_le_bytes());
    page[72..74].copy_from_slice(&22_u16.to_le_bytes());
    page[74..76].copy_from_slice(&14_u16.to_le_bytes());
    page[76..78].copy_from_slice(&95_u16.to_le_bytes());
    page[78..80].copy_from_slice(&38_u16.to_le_bytes());
    crate::bootstrap::stamp_answer_pass_action(&mut page);
    page
}

/// Page 1 of a bootstrap whose Tool declared no answer.
fn undeclared_answer_page() -> [u8; 4096] {
    let mut page = [0_u8; 4096];
    crate::bootstrap::stamp_answer_pass_action(&mut page);
    page
}

/// A probe that injects each guest execve and fork. Before the first of
/// them, and only then ([`SET`]), it sets the next exec's handoff
/// ([`TOOL_HANDOFF`]) and declares the filter-install answer whose page
/// [`declared_answer_page`] writes (TSYNC admitted; EINVAL, EFAULT,
/// EOPNOTSUPP, ENOSYS): A if the Tool keeps both, else exit 80. After each
/// exec's injection it witnesses where the exec failed (T, C, F, M, R or K), or exits
/// 81; a third exec in one process exits 82. With [`ANSWER`] it answers the exec
/// it set them for with EACCES and injects nothing. A fork's injection returns here
/// only in the forking process: the runtime finishes the fork child itself.
#[derive(Default)]
struct ExecProbe;
#[reverie::tool]
impl Tool for ExecProbe {
    type GlobalState = Remote;
    type ThreadState = ();
    fn subscriptions(config: &u64) -> Subscription {
        if *config != CONFIG {
            exit(96);
        }
        Subscription::from_iter([Sysno::execve, Sysno::fork])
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
        guest: &mut G,
        call: Syscall,
    ) -> Result<i64, reverie::Error> {
        if TAIL.load(Ordering::Acquire) {
            guest.tail_inject(call).await
        }
        let fork = matches!(call, Syscall::Fork(_));
        if !fork && EXECS.fetch_add(1, Ordering::AcqRel) > 1 {
            exit(82);
        }
        if !SET.swap(true, Ordering::AcqRel) {
            let declared = DeclaredFilterInstallAnswer::new(
                1,
                Errno::EINVAL,
                Errno::EFAULT,
                Errno::EOPNOTSUPP,
                Errno::ENOSYS,
            );
            let answer = FilterInstallAnswer::Declared(declared.unwrap_or_else(|_| exit(80)));
            let handoff = TOOL_HANDOFF.as_bytes().to_vec();
            if guest.set_exec_filter_install_answer(answer).is_err()
                || guest.set_exec_handoff(handoff).is_err()
            {
                exit(80);
            }
            witness(b'A');
            if ANSWER.load(Ordering::Acquire) {
                return Err(Errno::EACCES.into());
            }
        }
        if fork {
            return Ok(guest.inject(call).await?);
        }
        let result = guest.inject(call).await;
        let refusal = guest.take_unsupported_refusal();
        let named = |text: &str| refusal.is_some_and(|found| found.diagnostic.contains(text));
        let letter = if result == Err(Errno::EOPNOTSUPP) && named("output descriptor could not") {
            b'T'
        } else if result == Err(Errno::EOPNOTSUPP) && named("count cannot be read") {
            b'C'
        } else if result == Err(Errno::EOPNOTSUPP) && named("RLIMIT_FSIZE") {
            b'F'
        } else if result == Err(Errno::EOPNOTSUPP) && named("vm.memfd_noexec=2") {
            b'M'
        } else if result == Err(Errno::EOPNOTSUPP) && named("no program interpreter (PT_INTERP)") {
            b'S'
        } else if result == Err(Errno::EOPNOTSUPP) && named("could not hold this thread") {
            b'R'
        } else if result == Err(Errno::ENOENT) && refusal.is_none() {
            b'K'
        } else {
            exit(81)
        };
        witness(letter);
        Ok(result?)
    }
}

/// This module's child, in `case`: a Tool output socket reserved, what a
/// launcher leaves in a successor image ([`inherited_window_image`]) with a
/// version 5 bootstrap whose record names the parent's stand-in exec service
/// (the coordinator socket's path with the extension "exec") and whose answer
/// page is undeclared, and installation with [`ExecProbe`]. For "uninjected",
/// the two execs of [`exec_uninjected`] and no other. For "fork", a fork
/// whose child execs once ([`fork_and_wait`]). For "memfd-refused" and
/// "old-kernel", another kernel's answers to memfd_create from here on
/// ([`answer_memfd_create`]). Then two execs of [`PROGRAM`]: the first in the
/// descriptor state `case` names ([`take_descriptors`]) or, for "small-files",
/// with files limited to a page ([`limit_file_size`]), the second once that is
/// undone. For "static", the first is of a program with no interpreter
/// instead. The other cases change nothing in between.
fn child(case: &str) -> ! {
    if case == "small-files" {
        memfd_at_the_file_size_limit();
    }
    // Reserved as an embedder reserves it: before installation, and before
    // the inherited filter, whose trap its raw calls would meet with every
    // signal blocked. Its peer stays open.
    let mut pair = [-1_i32; 2];
    let kind = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
    // SAFETY: fills the live two-descriptor array.
    if unsafe { libc::socketpair(libc::AF_UNIX, kind, 0, pair.as_mut_ptr()) } != 0 {
        exit(97);
    }
    // SAFETY: once in this child, before installation and before any thread
    // of its own.
    if unsafe { reserve_tool_output_fd(pair[0], b"retired\n") }.is_err() {
        exit(97);
    }
    if let Some(table) = std::env::var_os(TABLE) {
        let file = std::fs::File::options().read(true).write(true).open(table);
        let file = file.unwrap_or_else(|_| exit(97));
        let table = crate::r#unsafe::map_lifecycle_table(file.into_raw_fd());
        let table = table.unwrap_or_else(|_| exit(97));
        let (_ended, writing) = std::io::pipe().unwrap_or_else(|_| exit(97));
        let writing = std::os::fd::OwnedFd::from(writing).into_raw_fd();
        if crate::fork::lifecycle_table::install(table, writing).is_err() {
            exit(97);
        }
        crate::fork::lifecycle_table::adopt_root();
    }
    let path = inherited_window_image();
    // SAFETY: raw reads of this process's status.
    let count = unsafe { seccomp_filter_count() };
    let filters = count.and_then(|count| u32::try_from(count).ok());
    let filters = filters.unwrap_or_else(|| exit(97));
    // As `forward` builds a record, with this fixture's paths.
    let record = SuccessorRecord {
        exec_socket: path.with_extension("exec"),
        runtime: PathBuf::from("/nonexistent/runtime.so"),
        seccomp_filters: filters,
        guest_filter: false,
        tool_output_fd: None,
        selectors: Vec::new(),
        handoff: Vec::new(),
        answer_page: Box::new([0; 4096]),
    };
    let created = create_successor_bootstrap(&path, None, None, None, &[], &record, template());
    let inherited = created.unwrap_or_else(|_| exit(97)).into_raw_fd();
    map_answer_page(inherited);
    // SAFETY: as a preload constructor takes it, before installation.
    let taken = unsafe { take_preload_bootstrap() };
    if !matches!(&taken, Ok(Some(bootstrap)) if bootstrap.successor.is_some()) {
        exit(97);
    }
    let program = (case == "static").then(|| {
        let image = crate::exec_attach_abi::image::elf(62, &[libc::PT_LOAD], &[]);
        let file = crate::r#unsafe::sealed_memfd(&[(0, &image)]);
        let file = file.unwrap_or_else(|_| exit(97)).into_raw_fd();
        std::ffi::CString::new(format!("/proc/self/fd/{file}")).unwrap()
    });
    let host = TrapHost::new(TrapOptions::default());
    // SAFETY: this child, on its test thread, before any thread of its own;
    // TrapHost never patches.
    let installed = unsafe { install_tool_with::<ExecProbe, _>(&path, false, host) };
    if let Err(error) = installed {
        witness(b'E');
        witness_text(&error.to_string());
        exit(90);
    }
    witness(b'I');
    if case == "uninjected" {
        exec_uninjected();
        exit(0);
    }
    if case == "fork" {
        fork_and_wait();
    }
    ANSWER.store(case == "answered", Ordering::Release);
    if matches!(case, "memfd-refused" | "old-kernel") {
        answer_memfd_create(case == "memfd-refused");
    }
    let state = matches!(case, "tool-output" | "no-descriptor");
    let copies = state.then(|| take_descriptors(case == "tool-output"));
    if case == "small-files" {
        limit_file_size(4096);
    }
    grow_arena();
    exec(program.as_deref().unwrap_or(PROGRAM));
    if case == "small-files" {
        limit_file_size(libc::RLIM_INFINITY);
    }
    if let Some(copies) = copies {
        for fd in copies.into_iter().filter(|fd| *fd >= 0) {
            // SAFETY: closes a copy of stderr this child made.
            unsafe { libc::close(fd) };
        }
    }
    grow_arena();
    exec(PROGRAM);
    exit(0)
}

/// Sets the soft `RLIMIT_FSIZE` to `bytes`, or to the hard limit if that is
/// lower. A write past it raises SIGXFSZ, whose default action ends the process.
fn limit_file_size(bytes: libc::rlim_t) {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: reads this process's own limit into a live struct.
    let read = unsafe { libc::getrlimit(libc::RLIMIT_FSIZE, &mut limit) };
    limit.rlim_cur = bytes.min(limit.rlim_max);
    // SAFETY: sets this process's own soft limit.
    if read != 0 || unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &limit) } != 0 {
        exit(97);
    }
}

/// The bootstrap's memfd is made where the file-size limit is exactly its size,
/// and refused with EFBIG a byte below that, before any write: SIGXFSZ, blocked
/// here, isn't left pending. Exits 86 otherwise.
fn memfd_at_the_file_size_limit() {
    let mask = 1_u64 << (libc::SIGXFSZ - 1);
    let change = |how: libc::c_int| {
        let args = [how as u64, (&raw const mask) as u64, 0, 8, 0, 0];
        // SAFETY: one live 8-byte mask, which the kernel reads.
        unsafe { raw_syscall6(libc::SYS_rt_sigprocmask, args) }
    };
    let make = |limit: libc::rlim_t| {
        limit_file_size(limit);
        let made = crate::r#unsafe::sealed_memfd(&[(0, &[1; 4096]), (4096, &[2; 4096])]);
        limit_file_size(libc::RLIM_INFINITY);
        made.map_err(|error| error.raw_os_error())
    };
    let blocked = change(libc::SIG_BLOCK);
    let (fits, refused) = (make(8192), make(8191));
    let mut pending = 0_u64;
    let args = [(&raw mut pending) as u64, 8, 0, 0, 0, 0];
    // SAFETY: the kernel writes one live 8-byte set.
    let asked = unsafe { raw_syscall6(libc::SYS_rt_sigpending, args) };
    let unblocked = change(libc::SIG_UNBLOCK);
    let calls = blocked == 0 && asked == 0 && unblocked == 0;
    let refused = refused.is_err_and(|error| error == Some(libc::EFBIG));
    if !calls || fits.is_err() || !refused || pending & mask != 0 {
        exit(86);
    }
}

/// Puts a filter on this thread that answers memfd_create as another kernel
/// does: where `noexec`, one with `vm.memfd_noexec=2` (EACCES unless the call
/// asks for MFD_NOEXEC_SEAL), else one before 6.3 (EINVAL for that flag and for
/// MFD_EXEC, which it doesn't know). Exits 97 unless the route's own call at
/// the gate then gets that answer.
fn answer_memfd_create(noexec: bool) {
    // include/uapi/linux/memfd.h and include/uapi/linux/seccomp.h.
    const MFD_NOEXEC_SEAL: u32 = 0x0008;
    const MFD_EXEC: u32 = 0x0010;
    const RET_ERRNO: u32 = 0x0005_0000;
    const RET_ALLOW: u32 = 0x7fff_0000;
    // The flags to test, the jumps to the refusal (0) or past it (1) when one
    // of them is set and when none is, and the refusal's errno.
    let (flags, set, clear, errno) = if noexec {
        (MFD_NOEXEC_SEAL, 1, 0, libc::EACCES)
    } else {
        (MFD_NOEXEC_SEAL | MFD_EXEC, 0, 1, libc::EINVAL)
    };
    let step = |code: u32, jt: u8, jf: u8, k: u32| libc::sock_filter {
        code: code as u16,
        jt,
        jf,
        k,
    };
    let load = libc::BPF_LD | libc::BPF_W | libc::BPF_ABS;
    let equal = libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K;
    let any_set = libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K;
    let answer = libc::BPF_RET | libc::BPF_K;
    // seccomp_data: the call's number at 0, its second argument at 24.
    let mut program = [
        step(load, 0, 0, 0),
        step(equal, 0, 3, libc::SYS_memfd_create as u32),
        step(load, 0, 0, 24),
        step(any_set, set, clear, flags),
        step(answer, 0, 0, RET_ERRNO | errno as u32),
        step(answer, 0, 0, RET_ALLOW),
    ];
    let filter = libc::sock_fprog {
        len: program.len() as u16,
        filter: program.as_mut_ptr(),
    };
    let mode = u64::from(libc::SECCOMP_SET_MODE_FILTER);
    let install = [mode, 0, (&raw const filter) as u64, 0, 0, 0];
    // SAFETY: a live program, which the kernel copies.
    let installed = unsafe { raw_syscall6(libc::SYS_seccomp, install) };
    let executable = u64::from(libc::MFD_ALLOW_SEALING | MFD_EXEC);
    let create = [c"probe".as_ptr() as u64, executable, 0, 0, 0, 0];
    // SAFETY: a live name; the call makes nothing if it is refused.
    let refused = unsafe { raw_syscall6(libc::SYS_memfd_create, create) };
    if installed != 0 || refused != -i64::from(errno) {
        exit(97);
    }
}

/// The first exec's descriptor state: the soft `RLIMIT_NOFILE` lowered to 32
/// and every free number below it taken by a copy of fd 2, then, when
/// `stdout_freed`, fd 1 (standard output, /dev/null here) closed. With fd 1
/// free, the route's read of the filter count opens and closes fd 1, and its
/// copy of the Tool output socket (F_DUPFD from 3) fails with EMFILE; with no
/// number free, that read fails. Exits 97 unless the state holds, checked
/// with the route's own call at the gate. Returns the copies, -1 past the
/// last.
fn take_descriptors(stdout_freed: bool) -> [i32; 32] {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: reads this process's own limit into a live struct.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        exit(97);
    }
    let lowered = libc::rlimit {
        rlim_cur: 32,
        rlim_max: limit.rlim_max,
    };
    // SAFETY: lowers this process's own soft limit.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lowered) } != 0 {
        exit(97);
    }
    let mut copies = [-1_i32; 32];
    for copy in copies.iter_mut() {
        // SAFETY: a copy of stderr at the lowest free number; the caller
        // closes it.
        let fd = unsafe { libc::dup(2) };
        if fd < 0 {
            break;
        }
        *copy = fd;
    }
    if stdout_freed {
        // SAFETY: fd 1 is this child's standard output, /dev/null
        // (`run_child`), which nothing writes from here on.
        unsafe { libc::close(1) };
    }
    // The lowest free number from `minimum`, or -EMFILE: a copy of fd 2,
    // made with the route's own call at the gate and closed again.
    let lowest_free = |minimum: u64| {
        let args = [2, libc::F_DUPFD as u64, minimum, 0, 0, 0];
        // SAFETY: a copy of stderr, closed below.
        let made = unsafe { raw_syscall6(libc::SYS_fcntl, args) };
        if made >= 0 {
            // SAFETY: the copy just made.
            unsafe { raw_syscall6(libc::SYS_close, [made as u64, 0, 0, 0, 0, 0]) };
        }
        made
    };
    let emfile = -i64::from(libc::EMFILE);
    let low = if stdout_freed { 1 } else { emfile };
    if lowest_free(0) != low || lowest_free(3) != emfile {
        exit(97);
    }
    copies
}

/// The "fork" case's fork, before this process's two execs: fork(2) outside
/// the gates, which [`ExecProbe`] sees before any exec, so it sets the
/// handoff and the answer and then injects the fork; the runtime finishes
/// the fork child (`finish_fork_child`, which runs
/// `ToolHost::reinit_after_fork`). The fork child execs [`PROGRAM`] once, the
/// Tool setting nothing there, and exits 0; this process waits for it. Exits
/// 85 if the fork fails or its child does not exit 0.
fn fork_and_wait() {
    grow_arena();
    // SAFETY: fork takes no arguments; the fork child runs only the branch
    // below.
    let child = unsafe { inline_syscall(libc::SYS_fork, [0; 6]) };
    if child == 0 {
        grow_arena();
        exec(PROGRAM);
        exit(0);
    }
    if child < 0 {
        exit(85);
    }
    let mut status = -1_i32;
    let waited = loop {
        let args = [child as u64, (&raw mut status) as u64, 0, 0, 0, 0];
        // SAFETY: waits for this process's own child; writes one int.
        let result = unsafe { raw_syscall6(libc::SYS_wait4, args) };
        if result != -i64::from(libc::EINTR) {
            break result;
        }
    };
    // A wait status of 0 is an exit with status 0.
    if waited != child || status != 0 {
        exit(85);
    }
}

/// The guest's execve of `program` with an empty environment, outside the
/// gates, which [`ExecProbe`] injects. Exits 84 if it returns other than -1.
fn exec(program: &core::ffi::CStr) {
    let argv = [program.as_ptr(), core::ptr::null()];
    let envp = [core::ptr::null::<libc::c_char>()];
    // SAFETY: a NUL-terminated path and two NULL-terminated arrays, all live.
    if unsafe { libc::execve(program.as_ptr(), argv.as_ptr(), envp.as_ptr()) } != -1 {
        exit(84);
    }
}

/// Two execs of [`PROGRAM`] outside the gates that [`ExecProbe`] doesn't
/// inject: an execveat, which it doesn't subscribe to, so the runtime makes the
/// call itself, and an execve, which it tail-injects. The service refuses the
/// first and lets the second run. Exits 87 unless the first returns EOPNOTSUPP,
/// the answer to an exec that is refused by name, and the second the kernel's
/// ENOENT.
fn exec_uninjected() {
    TAIL.store(true, Ordering::Release);
    let path = PROGRAM.as_ptr() as u64;
    let argv = [PROGRAM.as_ptr(), core::ptr::null()];
    let envp = [core::ptr::null::<libc::c_char>()];
    let (argv, envp) = (argv.as_ptr() as u64, envp.as_ptr() as u64);
    let here = libc::AT_FDCWD as u64;
    for (number, args, errno) in [
        (
            libc::SYS_execveat,
            [here, path, argv, envp, 0, 0],
            libc::EOPNOTSUPP,
        ),
        (libc::SYS_execve, [path, argv, envp, 0, 0, 0], libc::ENOENT),
    ] {
        grow_arena();
        // SAFETY: a NUL-terminated path and two NULL-terminated arrays, all
        // live.
        if unsafe { inline_syscall(number, args) } != -i64::from(errno) {
            exit(87);
        }
    }
}

/// The route builds a successor's bootstrap inside the runtime's SIGSYS
/// handler, where a syscall of this test binary's System allocator would end
/// the child: grow this thread's malloc arena first, as
/// [`inherited_window_image`] does before installation.
fn grow_arena() {
    drop(std::hint::black_box(vec![0_u8; 96 * 1024]));
}

/// What one exec request carried, as the stand-in service read it.
#[derive(Debug, PartialEq, Eq)]
enum Carried {
    /// Page 1 is [`declared_answer_page`]'s; the handoff, as text.
    Declared(String),
    /// Page 1 declares nothing: only the window's SIGSYS action, which every
    /// bootstrap carries; the handoff, as text.
    Undeclared(String),
    /// Page 1 is neither: its mode byte (offset 64).
    OtherPage(u8),
    /// The request or its bootstrap could not be read, or the reply could
    /// not be sent: why.
    Unread(String),
}

impl Carried {
    /// What `page` (page 1 of a bootstrap) and `handoff` (its record's) carry.
    fn of(page: &[u8; 4096], handoff: &[u8]) -> Self {
        let handoff = String::from_utf8_lossy(handoff).into_owned();
        if *page == declared_answer_page() {
            Carried::Declared(handoff)
        } else if *page == undeclared_answer_page() {
            Carried::Undeclared(handoff)
        } else {
            Carried::OtherPage(page[64])
        }
    }
}

/// The exec request on `stream`, read as a launcher's exec service reads it,
/// and what the bootstrap it names carries: page 1 (its 4096 bytes at offset
/// 4096, which a launcher maps after the gate page for the new image's exec
/// window) and the handoff in its successor record, read through the
/// requesting thread's descriptor table while the runtime waits for the
/// reply. `None` for a notice of how the child's own start went, which wants
/// no reply.
fn read_request(stream: &mut UnixStream) -> Result<Option<Carried>, String> {
    let timeout = stream.set_read_timeout(Some(BOUND));
    timeout.map_err(|error| format!("the read timeout: {error}"))?;
    let mut bytes = [0_u8; REQUEST_BYTES];
    let read = stream.read_exact(&mut bytes);
    read.map_err(|error| format!("the request: {error}"))?;
    let request = match ExecAttachMessage::decode(&bytes) {
        Some(ExecAttachMessage::Attach(request)) => request,
        Some(ExecAttachMessage::Notice(_)) => return Ok(None),
        None => return Err("a request that does not decode".to_owned()),
    };
    let path = format!("/proc/{}/fd/{}", request.tid, request.bootstrap_fd);
    let opened = std::fs::File::open(&path);
    let bootstrap = opened.map_err(|error| format!("{path}: {error}"))?;
    let mut page = [0_u8; 4096];
    let read = bootstrap.read_exact_at(&mut page, 4096);
    read.map_err(|error| format!("{path}, page 1: {error}"))?;
    let parsed = read_preload_bootstrap(bootstrap.as_raw_fd());
    let parsed = parsed.map_err(|error| format!("{path}: {error}"))?;
    let record = parsed.and_then(|parsed| parsed.successor);
    let record = record.ok_or_else(|| format!("{path}: not a successor bootstrap"))?;
    Ok(Some(Carried::of(&page, &record.handoff)))
}

/// One exec request on `stream`, answered with `reply` once read. After
/// [`REPLY_SEIZE_REFUSED`] the runtime doesn't execute; after
/// [`REPLY_ATTACHED`] it does, held by nobody. `None` for a notice.
fn serve_one(mut stream: UnixStream, reply: u8) -> Option<Carried> {
    let carried = read_request(&mut stream).unwrap_or_else(|error| Some(Carried::Unread(error)))?;
    if let Err(error) = stream.write_all(&[reply]) {
        return Some(Carried::Unread(format!("the reply: {error}")));
    }
    Some(carried)
}

/// The parent's stand-in for the launcher's exec service on `listener`, until
/// `done` is set or three times `BOUND` pass: what each request carried, in
/// order. It refuses every request, or, where `attach_second`, all but the
/// second.
fn serve(listener: &UnixListener, done: &AtomicBool, attach_second: bool) -> Vec<Carried> {
    let mut carried = Vec::new();
    let give_up = Instant::now() + BOUND * 3;
    while !done.load(Ordering::Acquire) && Instant::now() < give_up {
        match listener.accept() {
            Ok((stream, _)) => {
                let attach = attach_second && carried.len() == 1;
                let reply = if attach {
                    REPLY_ATTACHED
                } else {
                    REPLY_SEIZE_REFUSED
                };
                carried.extend(serve_one(stream, reply));
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => {
                carried.push(Carried::Unread(format!("accept: {error}")));
                break;
            }
        }
    }
    carried
}

/// Sets its flag when dropped: the stand-in service ends with the child's run,
/// a run that panicked included.
struct StopOnDrop<'a>(&'a AtomicBool);

impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// One child run, as its coordinator saw it (a copy of
/// `successor_install_tests::Outcome`).
struct Outcome {
    status: ExitStatus,
    witnessed: String,
    connected: bool,
    stderr: String,
}

impl Outcome {
    /// Every field, for a failed assertion's message.
    fn report(&self) -> String {
        let Outcome {
            status,
            witnessed,
            connected,
            stderr,
        } = self;
        format!("{status}; witness {witnessed:?}; connected {connected}; stderr {stderr:?}")
    }
}

/// Run this module's test `test` as a child in `case`, as its coordinator on
/// `listener` (bound at `path`), each wait within `BOUND`: a copy of
/// `successor_install_tests::run_child` from the child's spawn on.
fn run_child(
    test: &str,
    case: &str,
    path: &Path,
    listener: &UnixListener,
    table: Option<&Path>,
) -> Outcome {
    let (mut witness, child_witness) = UnixStream::pair().unwrap();
    witness.set_read_timeout(Some(BOUND)).unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(CHILD, case)
        .env(SOCKET, path)
        .envs(table.map(|table| (TABLE, table)))
        .stdin(Stdio::from(std::os::fd::OwnedFd::from(child_witness)))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let accept_by = Instant::now() + BOUND;
    let mut server = None;
    while server.is_none() && Instant::now() < accept_by {
        match listener.accept() {
            Ok((stream, _)) => server = Some(stream),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if child.try_wait().unwrap().is_some() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("accept: {error}"),
        }
    }
    let connected = server.is_some();
    if let Some(server) = server.as_mut() {
        let bytes = encode(&CONFIG).unwrap();
        let length = (bytes.len() as u32).to_be_bytes();
        server.write_all(&length).unwrap();
        server.write_all(&bytes).unwrap();
    }
    let mut events = Vec::new();
    let _ = witness.read_to_end(&mut events);
    let end_by = Instant::now() + BOUND;
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < end_by,
            "the child ({case}) did not end within {BOUND:?}"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    let mut stderr = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        let _ = pipe.read_to_string(&mut stderr);
    }
    drop(server);
    Outcome {
        status,
        witnessed: String::from_utf8_lossy(&events).into_owned(),
        connected,
        stderr,
    }
}

/// The child run of `test` in `case`, with the parent as its coordinator and
/// as the stand-in exec service, which listens where the child's successor
/// record points (the coordinator socket's path with the extension "exec"):
/// the coordinator's view, and what each exec request carried.
fn run_case(test: &str, case: &str) -> (Outcome, Vec<Carried>) {
    run_recorded_case(test, case, None)
}

/// [`run_case`], with a lifecycle table at `table` where there is one. Then
/// the stand-in service lets the second exec run.
fn run_recorded_case(test: &str, case: &str, table: Option<&Path>) -> (Outcome, Vec<Carried>) {
    // A short name: sun_path holds 108 bytes with the terminating NUL. The
    // exec socket's name is as long.
    let name = format!("fe{}{}.sock", std::process::id(), &case[..1]);
    let path = std::env::temp_dir().join(name);
    assert!(
        path.as_os_str().len() < 108,
        "the socket path {} does not fit sun_path; run with a shorter TMPDIR",
        path.display()
    );
    let exec_socket = path.with_extension("exec");
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&exec_socket);
    let listener = UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let service = UnixListener::bind(&exec_socket).unwrap();
    service.set_nonblocking(true).unwrap();
    let done = AtomicBool::new(false);
    let ran = std::thread::scope(|scope| {
        let served = scope.spawn(|| serve(&service, &done, table.is_some()));
        let stop = StopOnDrop(&done);
        let outcome = run_child(test, case, &path, &listener, table);
        drop(stop);
        (outcome, served.join().unwrap())
    });
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&exec_socket);
    ran
}

/// A Tool sets the handoff and declares a filter-install answer for an exec
/// that fails inside the route before it reaches the launcher's exec service:
/// at the route's copy of the reserved Tool output socket ("tool-output":
/// no number free from 3 up to RLIMIT_NOFILE, though fd 1 is)
/// or at its read of the filter count ("no-descriptor": no number free), or
/// before it writes the bootstrap ("small-files": it would pass RLIMIT_FSIZE),
/// or because the program would run outside the runtime ("static"). Linux
/// would run such an exec, so the route refuses it by name and gives the guest
/// no errno of its own calls. The guest then execs again, and the Tool sets neither. As
/// `Guest::set_exec_handoff` and `Guest::set_exec_filter_install_answer`
/// require, the failed exec drops both: the later exec, the only request the
/// stand-in service sees, carries an all-zero (undeclared) answer page and no
/// handoff. All cases run before any check, so a failure reports each.
#[test]
fn failed_exec_drops_the_declared_answer_and_handoff() {
    if let Some(case) = std::env::var_os(CHILD) {
        child(&case.to_string_lossy());
    }
    let test = libtest_name(FAILED_EXEC);
    let runs = [
        ("tool-output", "IATR", run_case(&test, "tool-output")),
        ("no-descriptor", "IACR", run_case(&test, "no-descriptor")),
        ("small-files", "IAFR", run_case(&test, "small-files")),
        ("static", "IASR", run_case(&test, "static")),
    ];
    let mut every = Vec::new();
    for (case, _, (outcome, carried)) in &runs {
        every.push(format!("{case}: {}; {carried:?}", outcome.report()));
    }
    let every = every.join("; ");
    for (case, witnessed, (outcome, _)) in &runs {
        let here = format!("{case}; every case: {every}");
        assert_eq!(outcome.status.code(), Some(0), "{here}");
        assert_eq!(outcome.witnessed, *witnessed, "{here}");
        assert!(outcome.connected, "no coordinator connection: {here}");
    }
    let carried = runs.map(|(case, _, (_, carried))| (case, carried));
    let undeclared = || vec![Carried::Undeclared(String::new())];
    let expected = [
        ("tool-output", undeclared()),
        ("no-descriptor", undeclared()),
        ("small-files", undeclared()),
        ("static", undeclared()),
    ];
    assert_eq!(carried, expected, "the service read {carried:?}");
}

/// The positive control of `failed_exec_drops_the_declared_answer_and_handoff`:
/// an exec that reaches the stand-in service carries the Tool's handoff and
/// its declared answer page, byte for byte, so that test's service and its
/// reading of page 1 see a declared answer when one is carried. The service
/// refuses that exec, a failure after the route has taken both, and the later
/// exec carries neither.
#[test]
fn exec_reaching_the_service_carries_the_declared_answer_and_handoff() {
    if let Some(case) = std::env::var_os(CHILD) {
        child(&case.to_string_lossy());
    }
    let (outcome, carried) = run_case(&libtest_name(REACHED), "reached");
    let report = outcome.report();
    assert_eq!(outcome.status.code(), Some(0), "{report}");
    assert_eq!(outcome.witnessed, "IARR", "{report}");
    assert!(outcome.connected, "no coordinator connection: {report}");
    let expected = [
        Carried::Declared(TOOL_HANDOFF.to_owned()),
        Carried::Undeclared(String::new()),
    ];
    assert_eq!(carried, expected, "the service read {carried:?}");
}

/// A Tool that sets both for an exec and then answers the call itself, without
/// executing, has failed that exec: the next one carries neither.
#[test]
fn exec_a_tool_answers_itself_leaves_nothing_for_the_next() {
    if let Some(case) = std::env::var_os(CHILD) {
        child(&case.to_string_lossy());
    }
    let (outcome, carried) = run_case(&libtest_name(ANSWERED), "answered");
    let report = outcome.report();
    assert_eq!(outcome.status.code(), Some(0), "{report}");
    assert_eq!(outcome.witnessed, "IAR", "{report}");
    assert!(outcome.connected, "no coordinator connection: {report}");
    let expected = [Carried::Undeclared(String::new())];
    assert_eq!(carried, expected, "the service read {carried:?}");
}

/// The bootstrap's memfd on two other kernels ([`answer_memfd_create`]). One
/// with `vm.memfd_noexec=2` refuses an executable memfd, so both execs are
/// refused by that name and reach no service. One before 6.3 doesn't know
/// MFD_EXEC, so the route asks again without it and both execs reach the
/// service, the first with the Tool's handoff and answer.
#[test]
fn exec_names_a_refused_memfd_and_does_without_an_unknown_flag() {
    if let Some(case) = std::env::var_os(CHILD) {
        child(&case.to_string_lossy());
    }
    let test = libtest_name(MEMFD);
    let reached = vec![
        Carried::Declared(TOOL_HANDOFF.to_owned()),
        Carried::Undeclared(String::new()),
    ];
    let runs = [
        ("memfd-refused", "IAMM", Vec::new()),
        ("old-kernel", "IARR", reached),
    ]
    .map(|(case, witnessed, expected)| (run_case(&test, case), case, witnessed, expected));
    for ((outcome, carried), case, witnessed, expected) in runs {
        let report = format!("{case}: {}", outcome.report());
        assert_eq!(outcome.status.code(), Some(0), "{report}");
        assert_eq!(outcome.witnessed, witnessed, "{report}");
        assert!(outcome.connected, "no coordinator connection: {report}");
        assert_eq!(carried, expected, "{report}");
    }
}

/// A Tool sets the handoff and declares a filter-install answer for the next
/// exec of this process, which then forks ([`fork_and_wait`]): fork(2), which
/// the Tool injects, so the runtime finishes the fork child
/// (`ToolHost::reinit_after_fork`). The fork child execs once and the Tool
/// sets nothing there; then the process itself execs twice. As
/// `Guest::set_exec_handoff` and `Guest::set_exec_filter_install_answer`
/// require, both are for this task's next exec, not its child's: the child's
/// exec, the first request the stand-in service sees, carries an all-zero
/// (undeclared) answer page and no handoff; the process's first exec still
/// carries the declared answer and the handoff, so the child's drop left the
/// parent's; its second exec carries neither.
#[test]
fn fork_child_exec_carries_neither_the_declared_answer_nor_the_handoff() {
    if let Some(case) = std::env::var_os(CHILD) {
        child(&case.to_string_lossy());
    }
    let (outcome, carried) = run_case(&libtest_name(FORK), "fork");
    let report = outcome.report();
    assert_eq!(outcome.status.code(), Some(0), "{report}");
    assert_eq!(outcome.witnessed, "IARRR", "{report}");
    assert!(outcome.connected, "no coordinator connection: {report}");
    let expected = [
        Carried::Undeclared(String::new()),
        Carried::Declared(TOOL_HANDOFF.to_owned()),
        Carried::Undeclared(String::new()),
    ];
    assert_eq!(carried, expected, "the service read {carried:?}");
}

/// What a lifecycle table says of each call: its kind, whether the kernel was
/// asked, and how it closed.
type Records = Vec<(
    reverie::provider::lifecycle::CallKind,
    bool,
    Option<reverie::provider::lifecycle::CallClose>,
)>;

/// The child run of `test` in `case` with a lifecycle table, and what the table
/// holds afterwards.
fn records_of(test: &str, case: &str) -> (Outcome, Vec<Carried>, Records) {
    // No tempfile here: only the launcher's feature has that crate.
    let path = std::env::temp_dir().join(format!("fe{}{}.table", std::process::id(), &case[..1]));
    let _ = std::fs::remove_file(&path);
    let mut options = std::fs::File::options();
    let file = options.read(true).write(true).create_new(true).open(&path);
    let table = crate::r#unsafe::lifecycle_table_file(&file.unwrap()).unwrap();
    assert_eq!(table.reserve_task(None), Some(0));
    table.claim_task(0, 1);
    let (outcome, carried) = run_recorded_case(&libtest_name(test), case, Some(&path));
    std::fs::remove_file(&path).unwrap();
    let records = (0..table.used().1)
        .map(|slot| {
            (
                table.call(slot).unwrap().1,
                table.call_key(slot).unwrap().1,
                table.call_close(slot),
            )
        })
        .collect();
    (outcome, carried, records)
}

/// The records of two execs on the route, where the service refuses the first
/// and lets the second run, which finds no program: one refused record that the
/// kernel was never asked about, and one issued record that closed with the
/// kernel's errno.
fn one_refused_and_one_failed() -> Records {
    use reverie::provider::lifecycle::CallClose;
    use reverie::provider::lifecycle::CallKind;
    use reverie::provider::lifecycle::RefusalReason;
    let refused = CallClose::Refused(RefusalReason::NotSupported);
    let failed = CallClose::Failed(-i64::from(libc::ENOENT));
    vec![
        (CallKind::Exec, false, Some(refused)),
        (CallKind::Exec, true, Some(failed)),
    ]
}

/// Each exec that the Tool injects leaves one lifecycle record
/// ([`one_refused_and_one_failed`]).
#[test]
fn each_exec_on_the_route_leaves_one_lifecycle_record() {
    if let Some(case) = std::env::var_os(CHILD) {
        child(&case.to_string_lossy());
    }
    let (outcome, carried, records) = records_of(RECORDED, "lifecycle");
    let report = outcome.report();
    assert_eq!(outcome.status.code(), Some(0), "{report}; {carried:?}");
    assert_eq!(outcome.witnessed, "IARK", "{report}");
    assert_eq!(records, one_refused_and_one_failed(), "{report}");
}

/// An exec that the Tool doesn't inject goes by the route too, as one that it
/// injects does: the stand-in service sees a request for an exec that the Tool
/// doesn't subscribe to, and one for an exec that it tail-injects, in this
/// order ([`exec_uninjected`]), and each leaves one lifecycle record. A Tool
/// that subscribes to few calls, or none, can therefore run a program that
/// executes another one.
#[test]
fn an_exec_the_tool_does_not_inject_reaches_the_service() {
    if let Some(case) = std::env::var_os(CHILD) {
        child(&case.to_string_lossy());
    }
    let (outcome, carried, records) = records_of(UNINJECTED, "uninjected");
    let report = outcome.report();
    assert_eq!(outcome.status.code(), Some(0), "{report}; {carried:?}");
    assert_eq!(outcome.witnessed, "I", "{report}");
    assert!(outcome.connected, "no coordinator connection: {report}");
    let expected = [
        Carried::Undeclared(String::new()),
        Carried::Undeclared(String::new()),
    ];
    assert_eq!(carried, expected, "the service read {carried:?}");
    assert_eq!(records, one_refused_and_one_failed(), "{report}");
}
