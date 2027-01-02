/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The copying vfork's completion socket, driven through a real
//! `ToolHost` whose Tool injects every call and whose exec watch is
//! armed, so an exec forwards to the kernel. That route is the one a
//! test process can arm without a launcher, and it's also the route
//! that used to forward an exec the runtime had no business forwarding:
//! with no completion socket the child now keeps its named refusal
//! there too. The attach route crosses the same boundary by the same
//! close-on-exec descriptor, but nothing here proves its launcher half.
//!
//! Each scenario makes the child block somewhere a wrong boundary can't
//! pass. A parent that resumes only at exit never returns from the first
//! test at all, since the new program waits for a byte only the resumed
//! parent writes; the isolation backstop ends it and fails the test.

use std::ffi::CString;
use std::io::Write;
use std::os::unix::net::UnixStream;

use reverie::Subscription;

use super::*;

static LAST_REFUSAL: std::sync::Mutex<Option<&'static str>> = std::sync::Mutex::new(None);

struct Remote;
impl Default for Remote {
    fn default() -> Self {
        panic!("test requires a remote global owner")
    }
}
#[reverie::global_tool]
impl GlobalTool for Remote {
    type Config = u8;
    type Request = ();
    type Response = ();
    async fn receive_rpc(&self, _: Pid, _: ()) {
        panic!("test must not construct a local global owner")
    }
}

#[derive(Default)]
struct InjectingTool;

#[reverie::tool]
impl Tool for InjectingTool {
    type GlobalState = Remote;
    type ThreadState = ();

    fn subscriptions(_config: &u8) -> Subscription {
        Subscription::all_syscalls()
    }

    async fn handle_syscall_event<T: Guest<Self>>(
        &self,
        guest: &mut T,
        syscall: Syscall,
    ) -> Result<i64, Error> {
        match guest.inject(syscall).await {
            Ok(result) => Ok(result),
            Err(errno) => {
                *LAST_REFUSAL.lock().unwrap() =
                    guest.take_unsupported_refusal().map(|r| r.diagnostic);
                Err(errno.into())
            }
        }
    }
}

struct Runtime;
impl HostRuntime for Runtime {
    fn fork_child_rebind(&self) {}
    fn emit_stage(&self, _stage: &[u8]) {}
    fn fork_child_reset(&self, _: &SyscallEvent) {}
    fn cpuid_interception_enabled(&self) -> bool {
        false
    }
    fn exit_process_stats(&self, _: Pid) -> io::Result<()> {
        Ok(())
    }
    fn read_clock(&self) -> io::Result<u64> {
        Ok(0)
    }
    fn signal_action_supported(&self, number: i64, args: [u64; 6]) -> bool {
        super::super::signal::signal_action_supported(number, args)
    }
    fn reserved_signal_mask(&self) -> u64 {
        0
    }
    fn exec_watch_armed(&self) -> bool {
        true
    }
}

type Host = ToolHost<InjectingTool, Runtime>;

fn host() -> (Host, UnixStream) {
    let (client, mut peer) = UnixStream::pair().unwrap();
    let config = reverie_rpc_transport::codec::encode(&0_u8).unwrap();
    peer.write_all(&(config.len() as u32).to_be_bytes())
        .unwrap();
    peer.write_all(&config).unwrap();
    let client = reverie_rpc_transport::BlockingRpcClient::from_connected_stream(
        super::super::rpc::GuestRpcStream::from(client),
        raw_pid(libc::SYS_gettid),
    )
    .unwrap();
    let rpc = CoordinatorRpc::from_live_client("unused-vfork-test", client, |_, _| {
        panic!("test hooks must not request reconnection")
    })
    .unwrap();
    let pid = raw_pid(libc::SYS_getpid);
    let selected = ToolConfiguration::<InjectingTool>::select(rpc.shared_config());
    let subscriptions = selected.subscriptions().iter_syscalls().collect();
    let tool = selected.new_process(pid);
    (
        ToolHost::with_configuration(tool, rpc, pid, selected, subscriptions, Runtime),
        peer,
    )
}

fn dispatch(host: &Host, number: i64, args: [u64; 6]) -> i64 {
    let mut call = SyscallEvent {
        number,
        args,
        instruction_pointer: 0,
        result: -1,
        context: 0,
        stack_pointer: None,
        dispatch: SyscallDispatch::InstalledHook,
        guest_pkru: None,
        unsupported_refusal: None,
    };
    // SAFETY: these are this thread's live syscall operands, as the
    // neighbouring dispatch tests arrange, and the tool only injects
    // the call it's given.
    unsafe { host.dispatch(&mut call) };
    call.result
}

fn pipe() -> [libc::c_int; 2] {
    let mut ends = [-1; 2];
    // SAFETY: pipe2 writes two descriptors into the array. No
    // close-on-exec, since an execed program reads and writes these.
    assert_eq!(unsafe { libc::pipe2(ends.as_mut_ptr(), 0) }, 0);
    ends
}

fn write_all(fd: libc::c_int, bytes: &[u8]) {
    // SAFETY: a live buffer and this test's own pipe.
    let written = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
    assert_eq!(written, bytes.len() as isize);
}

fn read_exact(fd: libc::c_int, bytes: &mut [u8]) {
    let mut done = 0;
    while done < bytes.len() {
        // SAFETY: the rest of a live buffer and this test's own pipe.
        let read = unsafe { libc::read(fd, bytes[done..].as_mut_ptr().cast(), bytes.len() - done) };
        assert!(read > 0, "pipe read returned {read}");
        done += read as usize;
    }
}

/// Whether nothing arrives on `fd` while this thread burns `millis`
/// of its own CPU time, yielding as it goes. CPU time rather than a
/// `poll` timeout, because these hosts are hot by design: wall time
/// can pass with the parent never scheduled, and a parent that was
/// wrongly resumed would then look suspended. A child that got that
/// much CPU itself, and yielded throughout, gave a runnable parent
/// every chance to write its byte.
fn quiet_for(fd: libc::c_int, millis: u64) -> bool {
    fn cpu_ns() -> u64 {
        let mut time = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: this thread's CPU clock into a live local.
        unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut time) };
        time.tv_sec as u64 * 1_000_000_000 + time.tv_nsec as u64
    }
    let start = cpu_ns();
    while cpu_ns() - start < millis * 1_000_000 {
        let mut poll = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one pollfd for this test's pipe, and a yield.
        if unsafe { libc::poll(&mut poll, 1, 0) } != 0 {
            return false;
        }
        unsafe { libc::sched_yield() };
    }
    let mut poll = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: as above.
    unsafe { libc::poll(&mut poll, 1, 0) == 0 }
}

fn die(code: i64) -> ! {
    // SAFETY: the raw exit a scenario's child ends with.
    unsafe { raw_syscall6(libc::SYS_exit_group, [code as u64, 0, 0, 0, 0, 0]) };
    unreachable!()
}

fn wait_exit(child: i64, code: i32) {
    let mut status = 0;
    // SAFETY: waiting for the child the kernel named.
    assert_eq!(
        unsafe { libc::waitpid(child as i32, &mut status, 0) },
        child as i32
    );
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == code,
        "child status {status:#x}, wanted exit {code}"
    );
}

fn still_running(child: i64) -> bool {
    let mut status = 0;
    // SAFETY: a non-blocking wait for this test's direct child.
    unsafe { libc::waitpid(child as i32, &mut status, libc::WNOHANG) == 0 }
}

/// Execs a shell that announces itself on descriptor 8, blocks for a
/// line on 9, and exits 7. Returns only when the exec didn't happen,
/// with its result.
fn exec_blocking_shell(host: &Host, ready_write: libc::c_int, release_read: libc::c_int) -> i64 {
    // Copies above the targets first, so a pipe that already sits at 8
    // or 9 isn't clobbered by the other dup2.
    // SAFETY: this test's own pipe ends and free target numbers.
    let ready = unsafe { libc::fcntl(ready_write, libc::F_DUPFD, 40) };
    let release = unsafe { libc::fcntl(release_read, libc::F_DUPFD, 40) };
    assert!(ready >= 40 && release >= 40);
    assert_eq!(unsafe { libc::dup2(ready, 8) }, 8);
    assert_eq!(unsafe { libc::dup2(release, 9) }, 9);
    exec(
        host,
        "/bin/sh",
        &["sh", "-c", "printf R >&8; IFS= read -r x <&9; exit 7"],
    )
}

fn exec(host: &Host, path: &str, argv: &[&str]) -> i64 {
    let path = CString::new(path).unwrap();
    let argv: Vec<CString> = argv.iter().map(|a| CString::new(*a).unwrap()).collect();
    let mut pointers: Vec<*const libc::c_char> = argv.iter().map(|a| a.as_ptr()).collect();
    pointers.push(std::ptr::null());
    let pointers = Box::new(pointers);
    let envp = Box::new([std::ptr::null::<libc::c_char>()]);
    dispatch(
        host,
        libc::SYS_execve,
        [
            path.as_ptr() as u64,
            pointers.as_ptr() as u64,
            envp.as_ptr() as u64,
            0,
            0,
            0,
        ],
    )
}

#[test]
fn a_vfork_parent_resumes_while_the_execed_program_still_runs() {
    crate::run_isolated(
        crate::isolated_name!(a_vfork_parent_resumes_while_the_execed_program_still_runs),
        || {
            // The reported creation path, pidfd included, since that's
            // the one a Tool with a creation hook actually takes. Direct
            // set, as the heap quiesce test does: only the registration
            // API checks for an installed runtime filter.
            static CREATED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            fn counting(creation: PhysicalCreation) -> io::Result<()> {
                if matches!(creation, PhysicalCreation::Created { .. }) {
                    CREATED.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                }
                Ok(())
            }
            let _ = CREATION_HOOK.set(counting);
            let (host, _peer) = host();
            let (ready, release) = (pipe(), pipe());
            let child = dispatch(&host, libc::SYS_vfork, [0; 6]);
            if child == 0 {
                let result = exec_blocking_shell(&host, ready[1], release[0]);
                die(if result < 0 { 23 } else { 24 });
            }
            assert!(child > 0, "vfork failed with {child}");
            // The new program has started, and it hasn't exited: the
            // parent resumed at the exec, not at the exit. Its zombie is
            // still the guest's to wait for below.
            let mut byte = [0_u8; 1];
            read_exact(ready[0], &mut byte);
            assert_eq!(&byte, b"R");
            assert!(still_running(child), "the execed program already ended");
            write_all(release[1], b"go\n");
            wait_exit(child, 7);
            assert_eq!(CREATED.load(std::sync::atomic::Ordering::Acquire), 1);
        },
    );
}

#[test]
fn a_failed_exec_keeps_the_vfork_parent_suspended_until_the_child_exits() {
    crate::run_isolated(
        crate::isolated_name!(a_failed_exec_keeps_the_vfork_parent_suspended_until_the_child_exits),
        || {
            let (host, _peer) = host();
            let resumed = pipe();
            let child = dispatch(&host, libc::SYS_vfork, [0; 6]);
            if child == 0 {
                let result = exec(&host, "/nonexistent-vfork-program", &["missing"]);
                if result != -i64::from(libc::ENOENT) {
                    die(23);
                }
                // A notice sent before executing would have resumed the
                // parent by now, and its byte would be here.
                die(if quiet_for(resumed[0], 500) { 42 } else { 24 });
            }
            assert!(child > 0, "vfork failed with {child}");
            write_all(resumed[1], b"R");
            wait_exit(child, 42);
        },
    );
}

#[test]
fn a_grandchild_forked_before_the_exec_does_not_hold_the_parent() {
    crate::run_isolated(
        crate::isolated_name!(a_grandchild_forked_before_the_exec_does_not_hold_the_parent),
        || {
            let (host, _peer) = host();
            let (ready, release, grandchild_release, report) = (pipe(), pipe(), pipe(), pipe());
            let child = dispatch(&host, libc::SYS_vfork, [0; 6]);
            if child == 0 {
                let grandchild = dispatch(&host, libc::SYS_fork, [0; 6]);
                if grandchild == 0 {
                    let mut byte = [0_u8; 1];
                    read_exact(grandchild_release[0], &mut byte);
                    die(9);
                }
                if grandchild < 0 {
                    die(23);
                }
                write_all(report[1], &(grandchild as i32).to_ne_bytes());
                let result = exec_blocking_shell(&host, ready[1], release[0]);
                die(if result < 0 { 24 } else { 25 });
            }
            assert!(child > 0, "vfork failed with {child}");
            let mut pid = [0_u8; 4];
            read_exact(report[0], &mut pid);
            let grandchild = i32::from_ne_bytes(pid);
            // SAFETY: a liveness probe for the pid the child reported.
            assert_eq!(
                unsafe { libc::kill(grandchild, 0) },
                0,
                "grandchild is gone"
            );
            let mut byte = [0_u8; 1];
            read_exact(ready[0], &mut byte);
            assert!(still_running(child));
            write_all(grandchild_release[1], b"g");
            write_all(release[1], b"go\n");
            wait_exit(child, 7);
        },
    );
}

#[test]
fn a_nested_vfork_releases_each_parent_at_its_own_boundary() {
    crate::run_isolated(
        crate::isolated_name!(a_nested_vfork_releases_each_parent_at_its_own_boundary),
        || {
            let (host, _peer) = host();
            let (ready, release, report) = (pipe(), pipe(), pipe());
            let child = dispatch(&host, libc::SYS_vfork, [0; 6]);
            if child == 0 {
                // This child holds its inherited end beside the new pair.
                let inner = dispatch(&host, libc::SYS_vfork, [0; 6]);
                if inner == 0 {
                    let result = exec_blocking_shell(&host, ready[1], release[0]);
                    die(if result < 0 { 23 } else { 24 });
                }
                if inner < 0 || !still_running(inner) {
                    die(25);
                }
                write_all(report[1], &(inner as i32).to_ne_bytes());
                die(31);
            }
            assert!(child > 0, "vfork failed with {child}");
            let mut pid = [0_u8; 4];
            read_exact(report[0], &mut pid);
            let inner = i32::from_ne_bytes(pid);
            let mut byte = [0_u8; 1];
            read_exact(ready[0], &mut byte);
            // SAFETY: a liveness probe for the pid the middle child reported.
            assert_eq!(unsafe { libc::kill(inner, 0) }, 0, "inner program is gone");
            write_all(release[1], b"go\n");
            wait_exit(child, 31);
        },
    );
}

#[test]
fn a_full_descriptor_table_keeps_the_exit_wait_and_the_named_refusal() {
    crate::run_isolated(
        crate::isolated_name!(a_full_descriptor_table_keeps_the_exit_wait_and_the_named_refusal),
        || {
            let (host, _peer) = host();
            let resumed = pipe();
            // Linux vforks happily with no descriptor to spare. Fill the
            // table under a lowered soft limit, above every number this
            // process already holds.
            let highest = std::fs::read_dir("/proc/self/fd")
                .unwrap()
                .filter_map(|e| e.unwrap().file_name().to_str().unwrap().parse::<u64>().ok())
                .max()
                .unwrap_or(0);
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: a live rlimit for this process's own limit.
            assert_eq!(
                unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
                0
            );
            limit.rlim_cur = (highest + 32).max(256).min(limit.rlim_max);
            // SAFETY: lowering this process's soft limit only.
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
            // SAFETY: duplicating stdin until the kernel refuses.
            while unsafe { libc::dup(0) } >= 0 {}
            assert_eq!(
                io::Error::last_os_error().raw_os_error(),
                Some(libc::EMFILE)
            );

            let child = dispatch(&host, libc::SYS_vfork, [0; 6]);
            if child == 0 {
                let result = exec(&host, "/bin/sh", &["sh", "-c", "exit 7"]);
                let named = LAST_REFUSAL
                    .lock()
                    .unwrap()
                    .is_some_and(|d| d.contains("no completion socket"));
                if result != -i64::from(libc::EOPNOTSUPP) || !named {
                    die(23);
                }
                die(if quiet_for(resumed[0], 300) { 42 } else { 24 });
            }
            assert!(child > 0, "a full table mustn't fail the vfork: {child}");
            write_all(resumed[1], b"R");
            wait_exit(child, 42);
        },
    );
}

// ---------------------------------------------------------------------------
// `posix_spawn`'s clone shape, through the entry the fallback continuation
// actually uses. A test hasn't got the kernel frame the continuation
// commits its context to, so the child comes back to the test with that
// context in hand: the stack pointer in it is the one guest code would
// resume on, and the child then does the setup and exec a spawn child does.

#[cfg(feature = "rcb-clock")]
mod spawn {
    use std::sync::atomic::AtomicU64;
    use std::sync::atomic::Ordering;

    use super::*;

    static HOST: AtomicU64 = AtomicU64::new(0);
    pub(super) const RBP_SENTINEL: u64 = 0x5eed_0000_0000_1234;

    unsafe extern "C" fn process(event: *mut core::ffi::c_void) {
        // SAFETY: dispatch_saved_syscall lends its unique live event for
        // this call, and the scenario leaked the host it names.
        unsafe {
            let host = &*(HOST.load(Ordering::Acquire) as *const Host);
            host.dispatch(&mut *event.cast::<SyscallEvent>());
        }
    }

    fn no_mapping(_: &SyscallEvent) {}

    /// One creation through `dispatch_saved_syscall`, with the saved context
    /// a hook or the continuation would hand it. Returns the context as the
    /// entry left it, in whichever process comes back.
    pub(super) fn dispatch_saved(
        host: &Host,
        number: i64,
        args: [u64; 6],
        route: SyscallDispatch,
    ) -> crate::guest::context::RegisterContext {
        HOST.store(core::ptr::from_ref(host) as u64, Ordering::Release);
        let mut context = crate::guest::context::RegisterContext::default();
        context.instruction_pointer = 0x4000_0000;
        context.stack_pointer = 0x7fff_0000_1000;
        context.rdi = args[0];
        context.rsi = args[1];
        context.rdx = args[2];
        context.r10 = args[3];
        context.r8 = args[4];
        context.r9 = args[5];
        context.rbp = RBP_SENTINEL;
        context.rax = number as u64;
        context.rflags = 0x202;
        // SAFETY: this thread's own live context and operands, as the
        // neighbouring dispatch tests arrange.
        unsafe {
            crate::guest::installed_tool::dispatch_saved_syscall(
                &raw mut context,
                Some(number),
                route,
                None,
                process,
                no_mapping,
                None,
            );
        }
        context
    }

    /// The guard router this test registers for SIGTRAP. Nothing sends
    /// the signal; the child only reads its action back.
    extern "C" fn trap_router(_: i32) {}

    /// Installs one caught, one ignored and one default action, each with
    /// flags and a mask the kernel's clearing has to remove with them,
    /// beside a SIGTRAP the runtime routes for a guest that ignores it.
    pub(super) fn install_signal_actions() {
        extern "C" fn handler(_: i32) {}
        crate::guest::signal::register_routing_handler(
            libc::SIGTRAP,
            trap_router as *const () as u64,
            libc::SIG_IGN as u64,
        );
        for (signal, disposition) in [
            (libc::SIGUSR1, handler as *const () as usize),
            (libc::SIGUSR2, libc::SIG_IGN),
            (libc::SIGPIPE, libc::SIG_DFL),
            (libc::SIGTRAP, trap_router as *const () as usize),
        ] {
            // SAFETY: a zeroed sigaction this test then fills, in an
            // isolated process that installs these actions on purpose.
            unsafe {
                let mut action: libc::sigaction = core::mem::zeroed();
                action.sa_sigaction = disposition;
                action.sa_flags = libc::SA_RESTART;
                libc::sigemptyset(&mut action.sa_mask);
                libc::sigaddset(&mut action.sa_mask, libc::SIGINT);
                assert_eq!(libc::sigaction(signal, &action, std::ptr::null_mut()), 0);
            }
        }
    }

    /// Whether this child's actions are the ones `CLONE_CLEAR_SIGHAND`
    /// gives it, measured against the kernel on this host: the caught
    /// signal is default again, the ignored one stays ignored, and every
    /// cleared action's flags, restorer and mask are clear. SIGTRAP is
    /// the exception the runtime owns: its guard router is still the
    /// kernel's action, flags and mask included, and the guest action
    /// behind it is still the ignore the guest installed.
    pub(super) fn signal_actions_are_cleared() -> bool {
        [
            (libc::SIGUSR1, libc::SIG_DFL),
            (libc::SIGUSR2, libc::SIG_IGN),
            (libc::SIGPIPE, libc::SIG_DFL),
        ]
        .into_iter()
        .all(|(signal, wanted)| {
            // SAFETY: a query into this live local.
            unsafe {
                let mut action: libc::sigaction = core::mem::zeroed();
                libc::sigaction(signal, std::ptr::null(), &mut action) == 0
                    && action.sa_sigaction == wanted
                    && action.sa_flags == 0
                    && action.sa_restorer.is_none()
                    && libc::sigismember(&action.sa_mask, libc::SIGINT) == 0
            }
        }) && unsafe {
            let mut action: libc::sigaction = core::mem::zeroed();
            libc::sigaction(libc::SIGTRAP, std::ptr::null(), &mut action) == 0
                && action.sa_sigaction == trap_router as *const () as usize
                && action.sa_flags & libc::SA_RESTART != 0
                && libc::sigismember(&action.sa_mask, libc::SIGINT) == 1
                && crate::guest::signal::guest_action(libc::SIGTRAP, action.sa_sigaction as u64)
                    == libc::SIG_IGN as u64
        }
    }
}

#[cfg(feature = "rcb-clock")]
#[test]
fn a_spawn_clone3_child_execs_from_its_own_stack_and_releases_the_parent() {
    crate::run_isolated(
        crate::isolated_name!(
            a_spawn_clone3_child_execs_from_its_own_stack_and_releases_the_parent
        ),
        || {
            // The reported path, since a Tool with a creation hook takes it,
            // and a parent tid output beside the runtime's pidfd.
            static CREATED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            fn counting(creation: PhysicalCreation) -> io::Result<()> {
                if matches!(creation, PhysicalCreation::Created { .. }) {
                    CREATED.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                }
                Ok(())
            }
            let _ = CREATION_HOOK.set(counting);
            spawn::install_signal_actions();
            let host = Box::leak(Box::new(host().0));
            let (ready, release) = (pipe(), pipe());
            // Newer glibc's shape, measured by tracing 2.42 in the pinned
            // image and 2.34 on this host: CLONE_VM | CLONE_VFORK |
            // CLONE_CLEAR_SIGHAND, exit signal 17, a stack of the child's
            // own. glibc gives its child 0x9000; this one is larger,
            // because the child here runs the runtime's Rust dispatch for
            // its exec rather than glibc's setup. The stack ends three
            // bytes short of alignment, because Linux hands the child the
            // end of the range exactly as given.
            let stack = Box::leak(vec![0_u8; 1 << 20].into_boxed_slice());
            let mut parent_tid = -1_i32;
            let mut record = [0_u64; 11];
            record[0] = (libc::CLONE_VM | libc::CLONE_VFORK | libc::CLONE_PARENT_SETTID) as u64
                | CLONE_CLEAR_SIGHAND;
            record[3] = (&raw mut parent_tid) as u64;
            record[4] = 17;
            record[5] = stack.as_ptr() as u64;
            record[6] = (1 << 20) - 3;
            let context = spawn::dispatch_saved(
                host,
                libc::SYS_clone3,
                [record.as_mut_ptr() as u64, 88, 0, 0, 0, 0],
                SyscallDispatch::Fallback,
            );
            if context.rax == 0 {
                if context.stack_pointer != record[5] + record[6]
                    || context.rbp != spawn::RBP_SENTINEL
                {
                    die(21);
                }
                if !spawn::signal_actions_are_cleared() {
                    die(22);
                }
                let result = exec_blocking_shell(host, ready[1], release[0]);
                die(if result < 0 { 23 } else { 24 });
            }
            let child = context.rax as i64;
            assert!(
                child > 0,
                "the parent didn't come back with a child: {child}"
            );
            assert_eq!(parent_tid, child as i32, "the parent tid output");
            assert_eq!(
                context.stack_pointer, 0x7fff_0000_1000,
                "the parent keeps its own stack"
            );
            assert!(
                !spawn::signal_actions_are_cleared(),
                "the clearing is the child's, not its parent's"
            );
            let mut byte = [0_u8; 1];
            read_exact(ready[0], &mut byte);
            assert_eq!(&byte, b"R");
            assert!(still_running(child), "the parent waited for the exit");
            write_all(release[1], b"go\n");
            wait_exit(child, 7);
            assert_eq!(CREATED.load(std::sync::atomic::Ordering::Acquire), 1);
        },
    );
}

/// A missing program isn't a success. The child ends without execing, and
/// the errno glibc would read sits in the child's copy of memory the parent
/// believes they share, so the run ends by name at the parent's wait. This
/// is the fallback, not the goal: copying the child's pages back is what
/// would let the spawn return ENOENT, and the changelog says so.
#[cfg(feature = "rcb-clock")]
#[test]
fn a_spawn_child_whose_exec_fails_ends_the_run_by_name() {
    crate::run_isolated(
        crate::isolated_name!(a_spawn_child_whose_exec_fails_ends_the_run_by_name),
        || {
            let report = pipe();
            // SAFETY: an isolated test process forking a waiter it reaps.
            let waiter = unsafe { libc::fork() };
            assert!(waiter >= 0);
            if waiter == 0 {
                // SAFETY: this child's own pipe end onto its stderr.
                assert_eq!(unsafe { libc::dup2(report[1], 2) }, 2);
                let host = Box::leak(Box::new(host().0));
                let resumed = pipe();
                let stack = Box::leak(vec![0_u8; 1 << 20].into_boxed_slice());
                let top = stack.as_ptr() as u64 + (1 << 20);
                // glibc's shared errno word, as far as a copy can show it.
                static SHARED_ERRNO: std::sync::atomic::AtomicI32 =
                    std::sync::atomic::AtomicI32::new(0);
                let context = spawn::dispatch_saved(
                    host,
                    libc::SYS_clone,
                    [
                        (libc::CLONE_VM | libc::CLONE_VFORK) as u64 | 17,
                        top,
                        0,
                        0,
                        0,
                        0,
                    ],
                    SyscallDispatch::Fallback,
                );
                if context.rax == 0 {
                    // posix_spawnp's child: each name fails with the
                    // kernel's own ENOENT, the errno goes into memory it
                    // believes it shares (glibc makes no pipe), and it
                    // exits 127 through the dispatch. The quiet check
                    // comes first, so a parent released by the failed
                    // exec instead of the ending would have written.
                    for missing in ["/nonexistent-spawn-program", "/also-missing-spawn-program"] {
                        if exec(host, missing, &["missing"]) != -i64::from(libc::ENOENT) {
                            die(23);
                        }
                    }
                    SHARED_ERRNO.store(libc::ENOENT, std::sync::atomic::Ordering::Release);
                    if !quiet_for(resumed[0], 300) {
                        die(24);
                    }
                    dispatch(host, libc::SYS_exit_group, [127, 0, 0, 0, 0, 0]);
                    die(25);
                }
                // The parent came back, which is the wrong answer itself.
                die(42);
            }
            crate::r#unsafe::close_descriptor(report[1]);
            let mut line = Vec::new();
            loop {
                let mut bytes = [0_u8; 256];
                // SAFETY: this test's pipe and a live buffer.
                let read = unsafe { libc::read(report[0], bytes.as_mut_ptr().cast(), bytes.len()) };
                if read <= 0 {
                    break;
                }
                line.extend_from_slice(&bytes[..read as usize]);
            }
            let mut status = 0;
            // SAFETY: waiting for the waiter this test forked.
            assert_eq!(unsafe { libc::waitpid(waiter, &mut status, 0) }, waiter);
            let line = String::from_utf8_lossy(&line);
            assert!(
                libc::WIFEXITED(status)
                    && libc::WEXITSTATUS(status) == crate::trap::inherited_filter::TERMINAL_STATUS,
                "waiter status {status:#x}, line {line:?}"
            );
            assert!(
                line.contains("ended without execing") && line.contains("would report success"),
                "the terminal line names the ending: {line:?}"
            );
        },
    );
}

/// A child stack on an installed hook is refused before anything is
/// created, because the child would otherwise resume inside the patch or
/// on its parent's stack. In Tool mode the patcher never patches a site
/// for a fork-family trap, so this is a site another call patched, such as libc's
/// generic `syscall()`.
#[cfg(feature = "rcb-clock")]
#[test]
fn a_spawn_stack_on_an_installed_hook_is_refused_by_name() {
    crate::run_isolated(
        crate::isolated_name!(a_spawn_stack_on_an_installed_hook_is_refused_by_name),
        || {
            let host = Box::leak(Box::new(host().0));
            let stack = Box::leak(vec![0_u8; 0x9000].into_boxed_slice());
            let mut record = [0_u64; 11];
            record[0] = (libc::CLONE_VM | libc::CLONE_VFORK) as u64 | CLONE_CLEAR_SIGHAND;
            record[4] = 17;
            record[5] = stack.as_ptr() as u64;
            record[6] = 0x9000;
            *LAST_REFUSAL.lock().unwrap() = None;
            let context = spawn::dispatch_saved(
                host,
                libc::SYS_clone3,
                [record.as_mut_ptr() as u64, 88, 0, 0, 0, 0],
                SyscallDispatch::InstalledHook,
            );
            assert_eq!(context.rax as i64, -i64::from(libc::EOPNOTSUPP));
            let diagnostic = LAST_REFUSAL.lock().unwrap().expect("a named refusal");
            assert!(diagnostic.contains("child"), "{diagnostic:?}");
        },
    );
}

/// A record the runtime can't copy doesn't keep its completion pair. Eighty
/// records with a nonzero tail earn eighty E2BIGs, and a spawn after them
/// still gets a socket and execs, where a leak of both slots a call would
/// have used every slot up long before.
#[cfg(feature = "rcb-clock")]
#[test]
fn a_clone3_record_that_cant_be_copied_doesnt_keep_its_completion_pair() {
    crate::run_isolated(
        crate::isolated_name!(a_clone3_record_that_cant_be_copied_doesnt_keep_its_completion_pair),
        || {
            let host = Box::leak(Box::new(host().0));
            let stack = Box::leak(vec![0_u8; 1 << 20].into_boxed_slice());
            let mut record = [0_u64; 16];
            record[0] = (libc::CLONE_VM | libc::CLONE_VFORK) as u64 | CLONE_CLEAR_SIGHAND;
            record[4] = 17;
            // No stack for the failures, so this dispatch without a saved
            // context reaches the copy rather than the stack refusal.
            record[12] = 1; // a nonzero tail, past the 88 bytes Linux knows
            for call in 0..80 {
                assert_eq!(
                    dispatch(
                        host,
                        libc::SYS_clone3,
                        [record.as_mut_ptr() as u64, 128, 0, 0, 0, 0]
                    ),
                    -i64::from(libc::E2BIG),
                    "call {call}"
                );
            }
            record[12] = 0;
            record[5] = stack.as_ptr() as u64;
            record[6] = 1 << 20;
            let (ready, release) = (pipe(), pipe());
            let context = spawn::dispatch_saved(
                host,
                libc::SYS_clone3,
                [record.as_mut_ptr() as u64, 88, 0, 0, 0, 0],
                SyscallDispatch::Fallback,
            );
            if context.rax == 0 {
                let result = exec_blocking_shell(host, ready[1], release[0]);
                die(if result < 0 { 23 } else { 24 });
            }
            let child = context.rax as i64;
            assert!(child > 0, "a spawn after the failures: {child}");
            let mut byte = [0_u8; 1];
            read_exact(ready[0], &mut byte);
            assert!(still_running(child));
            write_all(release[1], b"go\n");
            wait_exit(child, 7);
        },
    );
}

#[cfg(feature = "rcb-clock")]
#[test]
fn the_fallback_commits_a_spawn_childs_stack_into_its_saved_context() {
    crate::run_isolated(
        crate::isolated_name!(the_fallback_commits_a_spawn_childs_stack_into_its_saved_context),
        || {
            let host = Box::leak(Box::new(host().0));
            let (ready, release) = (pipe(), pipe());
            let stack = Box::leak(vec![0_u8; 0x9000].into_boxed_slice());
            let mut record = [0_u64; 11];
            record[0] = (libc::CLONE_VM | libc::CLONE_VFORK) as u64;
            record[4] = 17;
            record[5] = stack.as_ptr() as u64;
            record[6] = 0x9000;
            let context = spawn::dispatch_saved(
                host,
                libc::SYS_clone3,
                [record.as_mut_ptr() as u64, 88, 0, 0, 0, 0],
                SyscallDispatch::Fallback,
            );
            if context.rax == 0 {
                if context.stack_pointer != record[5] + record[6] {
                    die(21);
                }
                let result = exec_blocking_shell(host, ready[1], release[0]);
                die(if result < 0 { 23 } else { 24 });
            }
            let child = context.rax as i64;
            assert!(child > 0, "clone3 failed with {child}");
            assert_eq!(context.stack_pointer, 0x7fff_0000_1000);
            let mut byte = [0_u8; 1];
            read_exact(ready[0], &mut byte);
            assert!(still_running(child));
            write_all(release[1], b"go\n");
            wait_exit(child, 7);
        },
    );
}

/// Every part of a creation the backend doesn't track is refused by its own
/// name, and every shape Linux itself rejects keeps Linux's errno. The
/// shapes are the ones this host's kernel was probed with, so a refusal here
/// isn't covering a call Linux would have refused anyway.
#[test]
fn spawn_neighbours_are_refused_by_name_and_linuxs_own_shapes_keep_its_errno() {
    crate::run_isolated(
        crate::isolated_name!(
            spawn_neighbours_are_refused_by_name_and_linuxs_own_shapes_keep_its_errno
        ),
        || {
            let (host, _peer) = host();
            let vfork = (libc::CLONE_VM | libc::CLONE_VFORK) as u64;
            let mut record = [0_u64; 11];
            let mut clone3 = |host: &Host, fields: [u64; 11]| {
                record = fields;
                *LAST_REFUSAL.lock().unwrap() = None;
                dispatch(
                    host,
                    libc::SYS_clone3,
                    [record.as_mut_ptr() as u64, 88, 0, 0, 0, 0],
                )
            };
            let spawn_record = |flags: u64| {
                let mut fields = [0_u64; 11];
                fields[0] = flags;
                fields[4] = 17;
                fields[5] = 0x10000;
                fields[6] = 0x9000;
                fields
            };
            let mut named = |fields: [u64; 11], name: &str| {
                assert_eq!(
                    clone3(&host, fields),
                    -i64::from(libc::EOPNOTSUPP),
                    "{name}"
                );
                let diagnostic = LAST_REFUSAL.lock().unwrap().expect(name);
                assert!(
                    diagnostic.contains(name),
                    "wanted {name:?}, got {diagnostic:?}"
                );
            };
            named(spawn_record(vfork | libc::CLONE_SETTLS as u64), "TLS");
            named(
                spawn_record(vfork | libc::CLONE_CHILD_SETTID as u64),
                "child tid output",
            );
            named(
                spawn_record(vfork | libc::CLONE_CHILD_CLEARTID as u64),
                "child tid output",
            );
            named(spawn_record(vfork | libc::CLONE_PIDFD as u64), "pidfd");
            named(spawn_record(vfork | libc::CLONE_NEWNS as u64), "namespace");
            named(
                spawn_record(vfork | libc::CLONE_FILES as u64),
                "share state",
            );
            named(spawn_record(vfork | CLONE_INTO_CGROUP), "cgroup");
            named(spawn_record(libc::CLONE_VM as u64), "only CLONE_VM");
            named(spawn_record(libc::CLONE_VFORK as u64), "only CLONE_VM");
            let mut fields = spawn_record(vfork);
            fields[8] = 0x4000;
            fields[9] = 1;
            named(fields, "set_tid");
            let mut fields = spawn_record(vfork);
            fields[10] = 3;
            named(fields, "cgroup");
            let mut fields = spawn_record(vfork);
            fields[4] = 0;
            named(fields, "exit signal is not SIGCHLD");
            let mut fields = spawn_record(vfork);
            fields[5] = NativeIsa::CLONE3_STACK_USER_LIMIT - 4096;
            fields[6] = 8192;
            named(fields, "this architecture's user limit");
            named(spawn_record(0), "neither a plain fork nor a copying vfork");

            // An unknown flag is refused by name before any other rule,
            // because this host's kernel creates a child for bit 34
            // without an exit signal and for bit 35. The shapes below
            // include ones Linux would refuse for another reason and
            // one carrying a set_tid, and the name is the flag's in
            // every case.
            let mut fields = spawn_record(1_u64 << 34);
            fields[4] = 0;
            fields[5] = 0;
            fields[6] = 0;
            named(fields, "flag this backend doesn't know");
            named(spawn_record(1_u64 << 35), "flag this backend doesn't know");
            named(spawn_record(0x40), "flag this backend doesn't know");
            named(
                spawn_record(vfork | libc::CLONE_THREAD as u64 | (1_u64 << 34)),
                "flag this backend doesn't know",
            );
            let mut fields = spawn_record(vfork | (1_u64 << 40));
            fields[8] = 0x4000;
            fields[9] = 1;
            named(fields, "flag this backend doesn't know");

            // Linux's own, from the checked copy. Thread admission is off in
            // this host, which used to turn every one of these into
            // EOPNOTSUPP.
            let mut linux = |fields: [u64; 11], what: &str| {
                assert_eq!(clone3(&host, fields), -i64::from(libc::EINVAL), "{what}");
                assert!(LAST_REFUSAL.lock().unwrap().is_none(), "{what}");
            };
            let mut fields = spawn_record(vfork);
            fields[6] = 0;
            linux(fields, "a stack with no size");
            let mut fields = spawn_record(vfork);
            fields[4] = 65;
            linux(fields, "an exit signal above 64");
            linux(
                spawn_record(vfork | libc::CLONE_DETACHED as u64),
                "CLONE_DETACHED in clone3",
            );
            linux(
                spawn_record(vfork | (libc::CLONE_THREAD | libc::CLONE_SIGHAND) as u64),
                "an exit signal on a thread",
            );
            let mut fields = spawn_record(vfork);
            fields[8] = 0x4000;
            linux(fields, "a set_tid address with no count");
            let mut fields = spawn_record(vfork);
            fields[5] = 1_u64 << 56;
            linux(fields, "a stack past either paging mode");
            linux(
                spawn_record(
                    (libc::CLONE_THREAD | libc::CLONE_SIGHAND | libc::CLONE_VM) as u64
                        | CLONE_CLEAR_SIGHAND,
                ),
                "shared handlers cleared at once",
            );

            // Legacy clone carries registers only, so the same rules reach
            // the kernel as the guest gave them.
            for (flags, what) in [
                (
                    (libc::CLONE_NEWNS | libc::CLONE_FS) as u64 | 17,
                    "a new mount namespace with shared fs",
                ),
                (
                    (libc::CLONE_SIGHAND | libc::CLONE_VFORK) as u64 | 17,
                    "shared signal handlers without shared memory",
                ),
                (
                    (libc::CLONE_PIDFD | libc::CLONE_PARENT_SETTID) as u64 | 17,
                    "a pidfd where the parent's tid goes",
                ),
            ] {
                *LAST_REFUSAL.lock().unwrap() = None;
                assert_eq!(
                    dispatch(&host, libc::SYS_clone, [flags, 0, 0x4000, 0, 0, 0]),
                    -i64::from(libc::EINVAL),
                    "{what}"
                );
                assert!(LAST_REFUSAL.lock().unwrap().is_none(), "{what}");
            }
        },
    );
}
