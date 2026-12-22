/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! A single-step trap reaches the guest only for a pending Tool
//! step: a Tool register write that set the trap flag (TF), as a
//! nested backend does to step its guest over a private-page
//! injection. Linux reports that trap as a SIGTRAP signal stop, and
//! suppressing it ran the guest past the stepped instruction (a
//! nested backend's private-page stub syscall ran to its ud2 and
//! SIGILLed). Every other single-step trap, of the guest's own TF
//! or of Reverie's internal steps, is resumed past and never
//! delivered, as `single_step_trap_flag.rs` requires; the guest
//! keeps its own TF.

#![cfg(target_arch = "x86_64")]

use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicI32;
use std::sync::atomic::AtomicI64;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;

use reverie::ExitStatus;
use reverie::Tool;

/// Stale-trap counters are process-wide, so step tests take turns.
static TURN: Mutex<()> = Mutex::new(());

fn turn() -> std::sync::MutexGuard<'static, ()> {
    TURN.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

static HANDLER_COUNT: AtomicUsize = AtomicUsize::new(0);
static HANDLER_CODE: AtomicI32 = AtomicI32::new(0);
static HANDLER_RIP: AtomicU64 = AtomicU64::new(0);

// Guest TF over a syscall, then one nop. Linux gives one
// `TRAP_TRACE` past the nop, with no syscall-exit report.
core::arch::global_asm!(
    ".pushsection .text.guest_tf_syscall,\"ax\",@progbits",
    ".globl guest_tf_syscall",
    ".type guest_tf_syscall, @function",
    "guest_tf_syscall:",
    ".cfi_startproc",
    "pushfq",
    "pop r10",
    "or r10, 0x100",
    "mov eax, {getpid}",
    "push r10",
    "popfq",
    "syscall",
    "nop",
    ".globl guest_tf_syscall_after",
    "guest_tf_syscall_after:",
    "ret",
    ".cfi_endproc",
    ".size guest_tf_syscall, . - guest_tf_syscall",
    ".popsection",
    getpid = const libc::SYS_getpid,
);

unsafe extern "C" {
    fn guest_tf_syscall();
    static guest_tf_syscall_after: u8;
}

fn tf_syscall_after() -> u64 {
    (&raw const guest_tf_syscall_after) as u64
}

fn reset_handler() {
    HANDLER_COUNT.store(0, Ordering::SeqCst);
    HANDLER_CODE.store(0, Ordering::SeqCst);
    HANDLER_RIP.store(0, Ordering::SeqCst);
}

extern "C" fn on_sigtrap(_sig: libc::c_int, info: *mut libc::siginfo_t, ctx: *mut libc::c_void) {
    HANDLER_COUNT.fetch_add(1, Ordering::SeqCst);
    // SAFETY: kernel siginfo and ucontext for this trap.
    unsafe {
        HANDLER_CODE.store((*info).si_code, Ordering::SeqCst);
        HANDLER_RIP.store(
            (*(ctx as *mut libc::ucontext_t)).uc_mcontext.gregs[libc::REG_RIP as usize] as u64,
            Ordering::SeqCst,
        );
    }
    // Clear TF in the interrupted context so the return does not
    // step again.
    let uctx = ctx as *mut libc::ucontext_t;
    // SAFETY: the kernel passes a valid ucontext to a
    // SA_SIGINFO handler; REG_EFL is the flags word within it.
    unsafe {
        (*uctx).uc_mcontext.gregs[libc::REG_EFL as usize] &= !0x100;
    }
}

/// The x86 trap flag in RFLAGS.
const TRAP_FLAG: u64 = 0x100;

/// Flags without TF for the guest to load: IF and the reserved bit 1.
const CLEAN_FLAGS: u64 = 0x202;

/// Low enough that the timer is delivered with an artificial signal,
/// so Reverie single-steps every instruction from the `clock_getres`
/// that requested it to the target (`LESS_RCBS` in
/// `single_step_trap_flag.rs`).
const LESS_RCBS: u64 = 15;

/// Instructions past the target branch: the timer's last steps run
/// the `popfq` that sets the guest's own TF and the `pushfq` after it.
const PAST_TARGET: u64 = 3;

/// SIGTRAPs that reached the guest's counting handler.
static TRAPS_DELIVERED: AtomicUsize = AtomicUsize::new(0);

extern "C" fn count_sigtrap(_sig: libc::c_int) {
    TRAPS_DELIVERED.fetch_add(1, Ordering::SeqCst);
}

/// Loads the guest's own TF, runs two nops with it set, pushes its
/// flags and loads flags without TF. Returns the flags it pushed.
#[inline(always)]
fn own_trap_flag_over_nops() -> u64 {
    let pushed: u64;
    // SAFETY: changes only the flags, and clears TF before it ends.
    unsafe {
        core::arch::asm!(
            "push {own}",
            "popfq",
            "nop",
            "nop",
            "pushfq",
            "pop {pushed}",
            "push {clean}",
            "popfq",
            own = in(reg) CLEAN_FLAGS | TRAP_FLAG,
            clean = in(reg) CLEAN_FLAGS,
            pushed = out(reg) pushed,
        );
    }
    pushed
}

/// Loads flags without TF, for a guest whose own TF no handler
/// cleared.
#[inline(always)]
fn clear_trap_flag() {
    // SAFETY: changes only the flags.
    unsafe {
        core::arch::asm!("push {clean}", "popfq", clean = in(reg) CLEAN_FLAGS);
    }
}

/// Makes the `clock_getres` at which the Tool requests the timer, runs
/// `iterations` rounds of a loop with one conditional branch each,
/// loads the guest's own TF, pushes its flags and loads flags without
/// TF. Returns the flags it pushed. No branch lies between the syscall
/// and the loop, so the target is exact.
#[inline(always)]
fn own_trap_flag_after_loop(iterations: u64) -> u64 {
    let pushed: u64;
    // SAFETY: a syscall the Tool answers, a counted loop and flag loads;
    // TF is clear again before it ends.
    unsafe {
        core::arch::asm!(
            "syscall",
            "2:",
            "dec {n}",
            "jnz 2b",
            "push {own}",
            "popfq",
            "pushfq",
            "pop {pushed}",
            "push {clean}",
            "popfq",
            inlateout("rax") libc::SYS_clock_getres as usize => _,
            in("rdi") 0usize,
            in("rsi") 0usize,
            // Not lateout: the syscall clobbers them before the inputs
            // below are read.
            out("rcx") _,
            out("r11") _,
            n = inout(reg) iterations => _,
            own = in(reg) CLEAN_FLAGS | TRAP_FLAG,
            clean = in(reg) CLEAN_FLAGS,
            pushed = out(reg) pushed,
        );
    }
    pushed
}

/// Counts the timer events the Tool reports.
#[derive(Debug, Default)]
struct TimerLog {
    events: AtomicU64,
}

#[reverie::global_tool]
impl reverie::GlobalTool for TimerLog {
    type Request = ();
    type Response = ();
    type Config = ();

    async fn receive_rpc(&self, _from: reverie::Pid, _request: ()) {
        self.events.fetch_add(1, Ordering::SeqCst);
    }
}

/// Requests a precise timer at the guest's `clock_getres`, which
/// Reverie reaches by single-stepping the guest: its internal steps.
/// The Tool never writes the registers, so no Tool step is pending.
#[derive(Debug, Default)]
struct InternalStepTool;

#[reverie::tool]
impl Tool for InternalStepTool {
    type GlobalState = TimerLog;
    type ThreadState = ();

    fn subscriptions(_config: &()) -> reverie::Subscription {
        let mut s = reverie::Subscription::none();
        s.syscalls([reverie::syscalls::Sysno::clock_getres]);
        s
    }

    async fn handle_syscall_event<G: reverie::Guest<Self>>(
        &self,
        guest: &mut G,
        _syscall: reverie::syscalls::Syscall,
    ) -> Result<i64, reverie::Error> {
        guest.set_timer_precise(reverie::TimerSchedule::RcbsAndInstructions(
            LESS_RCBS,
            PAST_TARGET,
        ))?;
        Ok(0)
    }

    async fn handle_timer_event<G: reverie::Guest<Self>>(&self, guest: &mut G) {
        guest.send_rpc(()).await;
    }
}

/// With no Tool step pending, the guest keeps its own TF and no
/// single-step trap reaches it. The guest's SIGTRAP handler only
/// counts, so a delivered trap is counted, not fatal. First the guest
/// loads TF itself over two nops: each instruction traps, and Reverie
/// resumes it past each trap without delivering it. Then, where perf
/// counters work, its `clock_getres` requests a precise timer, which
/// Reverie reaches by single-stepping it (its internal steps), the last
/// of them over the `popfq` that loads the guest's own TF and the
/// `pushfq` after it. Both times the pushed flags must hold TF and the
/// handler must not have run. Exit 60 plus a bit per failure: 1, its
/// own TF was lost; 2, a SIGTRAP reached it; 4 and 8, the same across
/// the timer's steps.
#[test]
fn guest_keeps_its_trap_flag_and_gets_no_unpending_step_trap() {
    let _turn = turn();
    let with_timer = reverie_ptrace::is_perf_supported();
    let (output, log) = reverie_ptrace::testing::test_fn::<InternalStepTool, _>(move || {
        // SAFETY: installs the counting handler above for SIGTRAP.
        let installed = unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = count_sigtrap as *const () as usize;
            libc::sigaction(libc::SIGTRAP, &action, std::ptr::null_mut()) == 0
        };
        if !installed {
            std::process::exit(59);
        }
        let mut failures = 0;
        if own_trap_flag_over_nops() & TRAP_FLAG == 0 {
            failures |= 1;
        }
        if TRAPS_DELIVERED.swap(0, Ordering::SeqCst) != 0 {
            failures |= 2;
        }
        if with_timer {
            if own_trap_flag_after_loop(LESS_RCBS) & TRAP_FLAG == 0 {
                failures |= 4;
            }
            if TRAPS_DELIVERED.swap(0, Ordering::SeqCst) != 0 {
                failures |= 8;
            }
        }
        if failures != 0 {
            std::process::exit(60 + failures);
        }
    })
    .unwrap();
    let events = log.events.load(Ordering::SeqCst);
    eprintln!("perf counters {with_timer}, timer events {events}");
    match output.status {
        ExitStatus::Exited(0) => {}
        other => panic!(
            "the guest must keep its own TF and get no step trap (exit 60 + 1 TF lost, 2 trap delivered, 4 and 8 the same across the timer's steps), got {other:?}"
        ),
    }
    if with_timer {
        assert_eq!(events, 1, "the timer must fire once, at its target");
    }
}

/// The private-page `syscall` instruction a nested backend steps its
/// injections over (`PRIVATE_PAGE_OFFSET` in reverie-ptrace).
const PRIVATE_SYSCALL: u64 = 0x7100_0000;

static STEP_HANDLER_RAN: AtomicBool = AtomicBool::new(false);
static STEP_CODE: AtomicI32 = AtomicI32::new(0);
static STEP_RIP: AtomicU64 = AtomicU64::new(0);
static STEP_EXPECT_PRIVATE: AtomicBool = AtomicBool::new(false);
static STUB_INJECTION: AtomicI64 = AtomicI64::new(999);

extern "C" fn after_stub_step() -> ! {
    if !STEP_HANDLER_RAN.load(Ordering::SeqCst) {
        std::process::exit(44);
    }
    if STEP_EXPECT_PRIVATE.load(Ordering::SeqCst) {
        if STEP_RIP.load(Ordering::SeqCst) != PRIVATE_SYSCALL + 2 {
            std::process::exit(50);
        }
        if STEP_CODE.load(Ordering::SeqCst) != libc::TRAP_BRKPT {
            std::process::exit(51);
        }
    }
    std::process::exit(0);
}

extern "C" fn on_step_sigtrap(
    _sig: libc::c_int,
    info: *mut libc::siginfo_t,
    ctx: *mut libc::c_void,
) {
    STEP_HANDLER_RAN.store(true, Ordering::SeqCst);
    // SAFETY: kernel siginfo and ucontext for this trap.
    unsafe {
        STEP_CODE.store((*info).si_code, Ordering::SeqCst);
        STEP_RIP.store(
            (*(ctx as *mut libc::ucontext_t)).uc_mcontext.gregs[libc::REG_RIP as usize] as u64,
            Ordering::SeqCst,
        );
    }
    let uctx = ctx as *mut libc::ucontext_t;
    // SAFETY: the kernel passes a valid ucontext; clear TF and
    // return to after_stub_step instead of the stub's ud2. The
    // interrupted RSP need not satisfy a function entry, so set
    // the System V entry alignment (rsp % 16 == 8) for the
    // noreturn target; keeping it faulted identically natively
    // and under Reverie.
    unsafe {
        (*uctx).uc_mcontext.gregs[libc::REG_EFL as usize] &= !0x100;
        (*uctx).uc_mcontext.gregs[libc::REG_RIP as usize] = after_stub_step as *const () as i64;
        let rsp = &mut (*uctx).uc_mcontext.gregs[libc::REG_RSP as usize];
        *rsp = (*rsp & !15) - 8;
    }
}

extern "C" fn on_usr1(_sig: libc::c_int) {}

#[derive(Default)]
struct StubStepTool;

#[reverie::tool]
impl Tool for StubStepTool {
    type GlobalState = ();
    type ThreadState = ();

    async fn handle_signal_event<G: reverie::Guest<Self>>(
        &self,
        guest: &mut G,
        signal: reverie::Signal,
    ) -> Result<Option<reverie::Signal>, reverie::Errno> {
        match signal {
            reverie::Signal::SIGUSR2 => {
                let regs = guest.regs().await;
                // A mask-swapping injection that ends at the held
                // SIGUSR1 with -EINTR. Counters showed this fixture
                // does not reach the stale-trap arm.
                let injected = guest
                    .inject(
                        reverie::syscalls::EpollPwait::new()
                            .with_epfd(9)
                            .with_events(None)
                            .with_maxevents(1)
                            .with_timeout(50)
                            .with_sigmask(reverie::syscalls::Addr::from_raw(regs.r12 as usize))
                            .with_sigsetsize(8),
                    )
                    .await;
                STUB_INJECTION.store(
                    injected.unwrap_or_else(|e| -(e.into_raw() as i64)),
                    Ordering::SeqCst,
                );
                // Step the guest over the private-page syscall.
                let mut regs = guest.regs().await;
                regs.rip = PRIVATE_SYSCALL;
                regs.rax = libc::SYS_getpid as u64;
                regs.eflags |= 0x100;
                guest
                    .set_regs(regs)
                    .await
                    .map_err(|_| reverie::Errno::EIO)?;
                Ok(None)
            }
            reverie::Signal::SIGUSR1 => Ok(None),
            other => Ok(Some(other)),
        }
    }
}

/// A pending Tool step over the private syscall reports
/// `TRAP_BRKPT` at `PRIVATE_SYSCALL + 2` after a held `-EINTR`
/// injection. It does not prove the stale-trap branches.
#[test]
fn tool_step_over_private_syscall_keeps_trap() {
    let _turn = turn();
    STUB_INJECTION.store(999, Ordering::SeqCst);
    let before = reverie_ptrace::testing::stale_step_traps();
    let (output, _) = reverie_ptrace::testing::test_fn::<StubStepTool, _>(|| {
        STEP_EXPECT_PRIVATE.store(true, Ordering::SeqCst);
        // SAFETY: installs the handlers above; masks and raises as
        // described; the SIGUSR2 tgkill reports to the Tool for its injection and
        // step setup.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = on_step_sigtrap as *const () as usize;
            action.sa_flags = libc::SA_SIGINFO;
            assert_eq!(
                libc::sigaction(libc::SIGTRAP, &action, std::ptr::null_mut()),
                0
            );
            let mut usr1: libc::sigaction = std::mem::zeroed();
            usr1.sa_sigaction = on_usr1 as *const () as usize;
            assert_eq!(
                libc::sigaction(libc::SIGUSR1, &usr1, std::ptr::null_mut()),
                0
            );
            assert_eq!(
                libc::sigaction(libc::SIGUSR2, &usr1, std::ptr::null_mut()),
                0
            );
            let epfd = libc::epoll_create1(0);
            assert!(epfd >= 0);
            assert_eq!(libc::dup2(epfd, 9), 9);
            let mut mask: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut mask);
            libc::sigaddset(&mut mask, libc::SIGUSR1);
            assert_eq!(
                libc::pthread_sigmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut()),
                0
            );
            assert_eq!(libc::raise(libc::SIGUSR1), 0);
            static WAIT_MASK: u64 = 0;
            let pid = libc::getpid() as i64;
            let tid = libc::syscall(libc::SYS_gettid);
            std::arch::asm!(
                "syscall",
                inlateout("rax") libc::SYS_tgkill => _,
                in("rdi") pid,
                in("rsi") tid,
                in("rdx") libc::SIGUSR2 as i64,
                in("r12") &WAIT_MASK as *const u64 as i64,
                lateout("rcx") _,
                lateout("r11") _,
                options(nostack),
            );
        }
        // Resumed past the stop without the step trap: the guest
        // never reached the stub step's handler return.
        std::process::exit(45);
    })
    .unwrap();
    match output.status {
        ExitStatus::Exited(0) => {}
        other => panic!("tool step over the private syscall must keep its trap, got {other:?}"),
    }
    assert_eq!(
        STUB_INJECTION.load(Ordering::SeqCst),
        -(libc::EINTR as i64),
        "held epoll_pwait injection must end EINTR"
    );
    // v16 counters were (0, 0, 0) before and after: this fixture
    // proves the pending private step, not the stale arm.
    eprintln!(
        "stub stale counters before {before:?}, after {:?}",
        reverie_ptrace::testing::stale_step_traps()
    );
}

/// Native control for the handler return above: the same
/// SIGTRAP handler, sigreturn, rewritten RIP/RSP and Rust exit
/// without Reverie must exit 0, so a test-side ABI bug fails
/// here first.
#[test]
fn native_step_handler_return_exits_zero() {
    // SAFETY: the forked child only installs the handler, raises
    // SIGTRAP and exits; the parent waits for exactly that child.
    unsafe {
        let pid = libc::fork();
        assert!(pid >= 0);
        if pid == 0 {
            STEP_HANDLER_RAN.store(false, Ordering::SeqCst);
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = on_step_sigtrap as *const () as usize;
            action.sa_flags = libc::SA_SIGINFO;
            if libc::sigaction(libc::SIGTRAP, &action, std::ptr::null_mut()) != 0 {
                libc::_exit(46);
            }
            libc::raise(libc::SIGTRAP);
            libc::_exit(45);
        }
        let mut status = 0;
        assert_eq!(libc::waitpid(pid, &mut status, 0), pid);
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "native handler return must exit 0, wait status {status:#x}"
        );
    }
}

/// Native control for guest TF over a syscall: one TRACE past the nop.
#[test]
fn native_guest_tf_syscall_shape() {
    let _turn = turn();
    // SAFETY: forked child installs the handler and exits by code.
    unsafe {
        let pid = libc::fork();
        assert!(pid >= 0);
        if pid == 0 {
            reset_handler();
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = on_sigtrap as *const () as usize;
            action.sa_flags = libc::SA_SIGINFO;
            if libc::sigaction(libc::SIGTRAP, &action, std::ptr::null_mut()) != 0 {
                libc::_exit(46);
            }
            guest_tf_syscall();
            if HANDLER_COUNT.load(Ordering::SeqCst) != 1 {
                libc::_exit(43);
            }
            if HANDLER_CODE.load(Ordering::SeqCst) != libc::TRAP_TRACE {
                libc::_exit(48);
            }
            if HANDLER_RIP.load(Ordering::SeqCst) != tf_syscall_after() {
                libc::_exit(49);
            }
            libc::_exit(0);
        }
        let mut status = 0;
        assert_eq!(libc::waitpid(pid, &mut status, 0), pid);
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "native guest TF shape must exit 0, wait status {status:#x}"
        );
    }
}

const CANCEL_MAGIC: usize = 0x4341_4e43;
static CANCEL_RIP: AtomicU64 = AtomicU64::new(0);
static CANCEL_INTERRUPTED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_cancel_sigtrap(_sig: libc::c_int) {
    // SAFETY: a manufactured trap is the failure this test names.
    unsafe { libc::_exit(47) };
}

#[derive(Default)]
struct CancelStepTool;

#[reverie::tool]
impl Tool for CancelStepTool {
    type GlobalState = ();
    type ThreadState = ();

    fn subscriptions(_config: &()) -> reverie::Subscription {
        [
            reverie::syscalls::Sysno::clock_getres,
            reverie::syscalls::Sysno::getpid,
        ]
        .into_iter()
        .collect()
    }

    async fn handle_syscall_event<G: reverie::Guest<Self>>(
        &self,
        guest: &mut G,
        syscall: reverie::syscalls::Syscall,
    ) -> Result<i64, reverie::Error> {
        use reverie::syscalls::SyscallInfo;
        let (nr, args) = syscall.into_parts();
        if nr != reverie::syscalls::Sysno::clock_getres || args.arg0 != CANCEL_MAGIC {
            guest.tail_inject(syscall).await
        }
        let mut regs = guest.regs().await;
        CANCEL_RIP.store(regs.rip, Ordering::SeqCst);
        regs.eflags |= 0x100;
        guest.set_regs(regs).await?;
        // Unblock pending SIGURG only; SIGUSR1 stays held for later.
        guest
            .set_blocked_signals(1u64 << (libc::SIGUSR1 - 1))
            .await
            .map_err(|_| reverie::Error::Errno(reverie::Errno::EIO))?;
        Ok(0)
    }

    async fn handle_signal_event<G: reverie::Guest<Self>>(
        &self,
        guest: &mut G,
        signal: reverie::Signal,
    ) -> Result<Option<reverie::Signal>, reverie::Errno> {
        match signal {
            reverie::Signal::SIGURG => {
                let mut regs = guest.regs().await;
                CANCEL_INTERRUPTED.store(
                    regs.rip == CANCEL_RIP.load(Ordering::SeqCst) && regs.eflags & 0x100 != 0,
                    Ordering::SeqCst,
                );
                regs.eflags &= !0x100;
                guest
                    .set_regs(regs)
                    .await
                    .map_err(|_| reverie::Errno::EIO)?;
                Ok(None)
            }
            reverie::Signal::SIGUSR1 => Ok(None),
            other => Ok(Some(other)),
        }
    }
}

/// A pending Tool step interrupted by SIGURG and cancelled by
/// clearing TF leaves no step pending: the traps of a later guest TF
/// syscall are the guest's own, and none is delivered.
#[test]
fn cancelled_tool_step_does_not_fabricate_sigtrap() {
    let _turn = turn();
    CANCEL_INTERRUPTED.store(false, Ordering::SeqCst);
    let before = reverie_ptrace::testing::stale_step_traps();
    let (output, _) = reverie_ptrace::testing::test_fn::<CancelStepTool, _>(|| {
        // SAFETY: handlers, masks and raises as described.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = on_cancel_sigtrap as *const () as usize;
            if libc::sigaction(libc::SIGTRAP, &action, std::ptr::null_mut()) != 0 {
                std::process::exit(70);
            }
            let mut usr: libc::sigaction = std::mem::zeroed();
            usr.sa_sigaction = on_usr1 as *const () as usize;
            for sig in [libc::SIGUSR1, libc::SIGUSR2, libc::SIGURG] {
                if libc::sigaction(sig, &usr, std::ptr::null_mut()) != 0 {
                    std::process::exit(71);
                }
            }
            let epfd = libc::epoll_create1(0);
            if epfd < 0 || libc::dup2(epfd, 9) != 9 {
                std::process::exit(72);
            }
            let mut mask: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut mask);
            libc::sigaddset(&mut mask, libc::SIGUSR1);
            libc::sigaddset(&mut mask, libc::SIGURG);
            if libc::pthread_sigmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut()) != 0 {
                std::process::exit(73);
            }
            if libc::raise(libc::SIGUSR1) != 0 {
                std::process::exit(74);
            }
            if libc::raise(libc::SIGURG) != 0 {
                std::process::exit(75);
            }
            if libc::syscall(libc::SYS_clock_getres, CANCEL_MAGIC, 0) != 0 {
                std::process::exit(76);
            }
            // The cancelled step left no Tool step pending, so the
            // traps of this guest TF syscall are the guest's own:
            // Reverie resumes past them and delivers none. A step left
            // pending would claim the first of them and deliver it.
            reset_handler();
            let mut recording: libc::sigaction = std::mem::zeroed();
            recording.sa_sigaction = on_sigtrap as *const () as usize;
            recording.sa_flags = libc::SA_SIGINFO;
            if libc::sigaction(libc::SIGTRAP, &recording, std::ptr::null_mut()) != 0 {
                std::process::exit(79);
            }
            guest_tf_syscall();
            // No handler ran to clear the guest's own TF.
            clear_trap_flag();
            if HANDLER_COUNT.load(Ordering::SeqCst) != 0 {
                std::process::exit(80);
            }
        }
    })
    .unwrap();
    assert!(
        CANCEL_INTERRUPTED.load(Ordering::SeqCst),
        "SIGURG must interrupt at the saved RIP with TF armed"
    );
    let after = reverie_ptrace::testing::stale_step_traps();
    eprintln!("cancel stale counters before {before:?}, after {after:?}");
    match output.status {
        ExitStatus::Exited(0) => {}
        other => panic!(
            "cancelled step must not fabricate SIGTRAP, got {other:?}; counters {before:?} to {after:?}"
        ),
    }
}
