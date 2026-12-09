/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Timers monitor a specified thread using the PMU and deliver a signal
//! after a specified number of events occur. The signal is then identified
//! and transformed into a reverie timer event. This is intended to allow
//! tools to break busywaits or other spins in a reliable manner. Timers
//! are ideally deterministic so that `detcore` can use them.
//!
//! Due to PMU skid, precise timer events normally must be driven to completion
//! via single stepping. This means the PMI is scheduled early, and events with
//! very short timeouts require immediate single stepping. Immediate stepping is
//! acheived by artificially generating a signal that will then be delivered
//! immediately upon resumption of the guest. If delivery is already past the
//! target, the overshoot is recorded and the event is delivered at the observed
//! counter because single stepping cannot move the guest backward. If another
//! Tool-observable stop arrives first with the delivery point already reached,
//! that stop cancels the event and the overshoot is recorded there. A stop
//! that `Timer::disregard_stop()` hands back to the event does not cancel it
//! and records nothing; whatever decides the event later finds the delivery
//! point reached too, and the disregarded stop's own finding is recorded
//! only if the thread exits before anything decides the event. A disregarded
//! stop that cannot hand the event back (one within
//! `PmuConfig::keep_margin()` of the target without overflow records, or one
//! that finds the steps' notification lost) cancels it and records the
//! overshoot as a Tool-observable stop does. `Timer::retire()` records one
//! only for an event that no stop has decided (still Scheduled) whose
//! delivery point the guest has reached; an event already delivered, or
//! cancelled by a stop, is not recorded by it. Each of these records only
//! an undecided event and leaves it decided, so a single event is recorded
//! at most once. An event still undecided when its thread exits
//! (`Timer::settle_at_exit()`) is recorded if the guest reached its delivery
//! point. An event that ends with a non-leader exec without a stop having
//! found its delivery point reached, or that is overtaken by a stop of the
//! timer signal's own type, including a forged one, is not recorded.
//!
//! Where nothing continues an event across a stop that the Tool does not
//! see, the stop keeps the event only while the guest is more than
//! `PmuConfig::keep_margin()` RCBs short of its target by default. Opted-in
//! compute regions retain the larger keep point of their original Tool
//! request across every notification stage. The default margin is the
//! largest skid margin of any processor in the PMU table, plus the single
//! steps of an artificial notification, so the same guest clock keeps or
//! cancels the event on every supported processor; only a skid margin
//! override above the table's largest moves it. A reported `rt_sigreturn`
//! (`Timer::disregard_sigreturn_stop()`) requests a precise event it would
//! cancel, and that nothing has delivered, again, where the mask its frame
//! installs leaves the timer's signal unblocked: at the same target if the
//! guest is short of it, and one conditional branch after the return if a
//! late notification let the guest pass it.
//!
//! Proper use of timers requires that the default marker signal and each
//! opted-in per-timer candidate with owned perf siginfo be passed through
//! `Timer::accept_signal` and
//! `Timer::deliver_accepted`, and that `Timer::observe_stop()` be called
//! whenever a Tool-observable reverie event occurs. A caller that observes a
//! stop before it knows whether the Tool observes it must pass a stop that
//! the Tool does not observe to `Timer::disregard_stop()`, and finish what of
//! the active event this returns with `Timer::continue_stepping()`.
//! Additionally,
//! `Timer::finalize_requests()` must be called
//!  - after the end of the tool callback in which the user could have
//!    requested a timer event, i.e. those with `&mut guest` access.
//!  - after any reverie-critical single-stepping occurs (e.g. in syscall
//!    injections),
//!  - before resumption of the guest,
//!    which _usually_ means immediately after the tool callback returns.

use std::cmp::Ordering::Equal;
use std::cmp::Ordering::Greater;
use std::cmp::Ordering::Less;
use std::sync::OnceLock;

use reverie::Errno;
use reverie::Pid;
#[cfg(target_arch = "x86_64")]
use reverie::RegDisplay;
#[cfg(target_arch = "x86_64")]
use reverie::RegDisplayOptions;
use reverie::Signal;
use reverie::SkidOvershootDetail;
use reverie::SkidOvershootKind;
use reverie::Tid;
pub use reverie::pmu_config::*;
use reverie::syscalls::Addr;
#[cfg(target_arch = "x86_64")]
use reverie::syscalls::AddrMut;
use reverie::syscalls::MemoryAccess;
use safeptrace::Error as TraceError;
use safeptrace::Event as TraceEvent;
use safeptrace::Regs;
use safeptrace::Running;
use safeptrace::Stopped;
use safeptrace::Wait;
use thiserror::Error;
use tracing::debug;
#[cfg(target_arch = "x86_64")]
use tracing::trace;
use tracing::warn;

use crate::perf::*;
use crate::tracer::PtracerWaitOwner;
use crate::tracer::WaitOnPtracer;

// This signal is unused, in that the kernel will never send it to a process.
const MARKER_SIGNAL: Signal = reverie::PERF_EVENT_SIGNAL;

/// Overflow records forgotten because their notification had left the
/// thread's pending queue, for tests.
pub(crate) static OVERFLOW_RECORDS_EXPIRED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Timers created while this is set map no overflow records, as on a kernel
/// that is or may be `PREEMPT_RT`, for tests.
pub(crate) static OVERFLOW_RECORDS_DISABLED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Precise events recorded as skid overshoots because a stop other than
/// their notification's decided them past their delivery point although the
/// notification was already queued for the thread, for tests. See
/// [`MissedTarget::notification_queued`].
pub(crate) static OVERTAKEN_WITH_NOTIFICATION_QUEUED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// The target and the overtaking clock of the first events counted in
/// [`OVERTAKEN_WITH_NOTIFICATION_QUEUED`], at most
/// [`OVERTAKEN_WITH_NOTIFICATION_QUEUED_KEPT`] of them since the list was
/// last taken, for tests.
pub(crate) static OVERTAKEN_WITH_NOTIFICATION_QUEUED_EVENTS: std::sync::Mutex<Vec<(u64, u64)>> =
    std::sync::Mutex::new(Vec::new());

/// How many events [`OVERTAKEN_WITH_NOTIFICATION_QUEUED_EVENTS`] keeps.
const OVERTAKEN_WITH_NOTIFICATION_QUEUED_KEPT: usize = 1024;

/// Staged precise events re-armed at their second stage (see
/// [`PmuConfig::stages`]), for tests.
pub(crate) static SECOND_STAGES_ARMED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Precise event notifications programmed halfway (see
/// [`PmuConfig::halves`]), for tests and measurement.
pub(crate) static HALVED_STAGES_ARMED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

#[cfg(test)]
thread_local! {
    /// Turns halving on or off on this thread whatever the configuration
    /// says, so that a test does not depend on the architecture's default.
    static HALVED_STAGES_FOR_TEST: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
    /// Makes [`TimerImpl::switch_out`] wait on this thread as where the
    /// counter's page needs it, whatever this host's page publishes.
    pub(crate) static SWITCH_OUT_FORCED_FOR_TEST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The waits [`TimerImpl::switch_out`] made on this thread.
    pub(crate) static SWITCH_OUTS_FOR_TEST: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// Completed switch-out waits at the optional clock read itself, so a test
    /// can distinguish waiting before the read from waiting after it.
    pub(crate) static CLOCK_READ_SWITCH_OUTS_FOR_TEST: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// Whether a notification due `notification` RCBs ahead, `margin` short of
/// its target, is programmed halfway ([`PmuConfig::halves`]).
fn halves(notification: u64, margin: u64) -> bool {
    let config = get_pmu_config();
    #[cfg(test)]
    if let Some(halve) = HALVED_STAGES_FOR_TEST.get() {
        return config
            .clone()
            .with_halved_stages(halve)
            .halves(notification, margin);
    }
    config.halves(notification, margin)
}

/// How far one step toward a precise event's target runs the guest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StepUnit {
    /// One instruction (`PTRACE_SINGLESTEP`).
    Instruction,
    /// Up to and including the next taken branch (`PTRACE_SINGLEBLOCK`).
    /// Only taken when the decoded bound shows the block cannot reach the
    /// target (see [`TimerImpl::step_unit`]).
    #[cfg(target_arch = "x86_64")]
    Block,
    /// Up to, not including, the first of `stops[..count]` that the guest
    /// reaches, each marked by a hardware breakpoint, retiring `branches[i]`
    /// branches on the way to `stops[i]`: none from before a stop point, the
    /// one branch it starts at otherwise (see [`crate::branch_step`] and
    /// [`TimerImpl::branch_run`]), the same at either end. A load-exclusive
    /// sequence run as one unit ([`crate::branch_step::exclusive_sequence`])
    /// may retire different counts at its two ends.
    #[cfg(target_arch = "aarch64")]
    ToBranch {
        stops: [u64; 2],
        count: usize,
        branches: [u64; 2],
    },
    /// One instruction (`PTRACE_SINGLESTEP`) that reaches the target, if it
    /// retires no branch. Unlike [`StepUnit::Instruction`], never run as a
    /// syscall: the sequence may end at the step's stop, and at an aarch64
    /// syscall-exit stop x7 holds the stop's direction rather than the
    /// guest's value, which a Tool reading registers there would see, and
    /// which an injection there would save and restore. Only this step can
    /// end a sequence at a syscall: a `syscall` or `svc` retires no counted
    /// branch (measured on Neoverse V2, where the counter is `BR_RETIRED`:
    /// no change across 501 `rt_sigreturn` syscall steps), so an earlier
    /// one never reaches an RCB target. The cost: should this last
    /// instruction be an aarch64 `rt_sigreturn` that unblocks a queued
    /// synchronous-class signal, its `SI_USER` report stays queued, as it
    /// did before syscall steps existed.
    LastInstruction,
    /// One `syscall` instruction that can queue the thread a SIGTRAP with a
    /// code the guest chooses ([`queues_the_thread_a_sigtrap`]), run with
    /// `PTRACE_SYSCALL` to its entry stop and then to its exit stop
    /// ([`StepUnit::SyscallExit`]) rather than single-stepped. Single-stepped,
    /// such a SIGTRAP would be delivered at the step's own stop, in place of
    /// the step's report, which Linux drops while a SIGTRAP is queued
    /// (`legacy_queue`), and could not be told from it. At the exit stop the
    /// thread's queue is read before anything is delivered
    /// ([`TimerImpl::attempt_single_step`]). Chosen by the timer on x86_64,
    /// which reads the registers for every step; on aarch64 the caller's step
    /// function runs such an `svc` this way from the registers its shield
    /// reads.
    #[cfg(target_arch = "x86_64")]
    Syscall,
    /// From the entry stop of a syscall that a step resumed with
    /// `PTRACE_SYSCALL` to its exit stop (see [`TimerImpl::attempt_single_step`]).
    /// The caller's step function chooses `PTRACE_SYSCALL` for a step over a
    /// guest `rt_sigreturn` that no seccomp stop reports, and for a
    /// [`StepUnit::Syscall`].
    SyscallExit,
    /// From the stop of a signal the kernel took ahead of the step's report,
    /// back to that report: the signal is resumed while blocked, so the
    /// kernel queues it again behind the report and runs no instruction
    /// ([`dequeued_ahead_of_step_report`]).
    Requeue(Signal),
}

/// What an observer of a timer step's stop asks the stepping to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StepObservation {
    /// Step on toward the target.
    Continue,
    /// Stop stepping after this step and hand its stop on, with the steps
    /// kept for `Timer::continue_stepping` as for any interrupted step
    /// (`Timer::disregard_stop`). Only a step's final stop is honoured.
    Pause,
}

/// What a stop handed to a step's observer is to the step that reached it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StepStop {
    /// The step's last stop.
    Final,
    /// A stop the step goes on from: the entry stop of a syscall it runs
    /// (`StepUnit::SyscallExit`), or the stop of a signal it requeues
    /// (`StepUnit::Requeue`). Whatever the step function changed for the
    /// step stays in place until its last stop.
    Passing,
}

/// The next step and, on x86, its registers at the same owned stop.
/// Consumed synchronously by the step callback before resuming the task.
pub(crate) struct StepRequest {
    pub(crate) unit: StepUnit,
    /// The registers at the stop the step starts from, for the step's shield;
    /// `None` for a step that goes on from a step's own stop
    /// (`StepUnit::SyscallExit`, `StepUnit::Requeue`), which has no shield.
    #[cfg(target_arch = "x86_64")]
    pub(crate) regs: Option<Regs>,
}

/// Whether a branch run's counter, `moved` branches on from where it
/// started, agrees with its decode ([`StepUnit::ToBranch`]'s `stops[..count]`
/// and `branches`), as [`TimerImpl::check_branch_run`] requires:
/// - at the run's own breakpoint (`at_breakpoint`, which reads the stop's pc),
///   exactly the count of the end it stopped at. Where the two ends differ in
///   count, the pc picks the end, and a pc that cannot be read or is at
///   neither end fails closed. Otherwise every end has the first end's count,
///   and the pc is not read;
/// - at any other stop, no more than the most at any end.
///
/// Kept apart from the check, which only aarch64 builds, so that its
/// arithmetic is tested on every architecture.
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
fn branch_run_consistent(
    stops: [u64; 2],
    count: usize,
    branches: [u64; 2],
    moved: u64,
    at_breakpoint: Option<impl FnOnce() -> Option<u64>>,
) -> bool {
    match at_breakpoint {
        Some(pc) => {
            let expected = if count == 2 && branches[0] != branches[1] {
                pc().and_then(|pc| stops[..count].iter().position(|&stop| stop == pc))
                    .map(|end| branches[end])
            } else {
                Some(branches[0])
            };
            expected == Some(moved)
        }
        None => moved <= branches[..count].iter().copied().max().unwrap_or(0),
    }
}

/// Whether a branch run's SIGTRAP stop ends the stepping as a stop that is
/// not its breakpoint's report, handed on after the counter check
/// ([`TimerImpl::check_branch_run`]), rather than going on to the rules every
/// step's SIGTRAP stop follows. `at_report` says whether the stop is the
/// run's report (`is_branch_run_report`, which reads the stop); it is not
/// called for a SIGTRAP that was queued before the run (`sigtrap_queued`).
///
/// Such a SIGTRAP is the guest's, whatever its siginfo says. The
/// breakpoint's trap is forced while it is pending, and Linux drops the trap,
/// so the stop shows the guest's siginfo at the breakpoint's pc. A thread may
/// queue itself one with any code, a breakpoint's or a single step's
/// included. Taken for an interruption, it would reach a guest that blocks
/// it, and the run's report would be lost. The queued-SIGTRAP rule refuses
/// one that no process sent by name (`HandleFailure::GuestSigtrap`), as at a
/// single step.
///
/// Kept apart from the match, which only aarch64 builds, so that the
/// decision is tested on every architecture.
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
fn branch_run_stop_ends_stepping(sigtrap_queued: bool, at_report: impl FnOnce() -> bool) -> bool {
    !sigtrap_queued && !at_report()
}

/// Steps of each unit taken toward precise event targets, and lookups in the
/// block bound cache, for tests and measurement.
pub(crate) static INSTRUCTION_STEPS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
pub(crate) static BLOCK_STEPS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub(crate) static BRANCH_RUNS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// Branch runs whose counter moved by more branches than their decode
/// allows, for tests (see [`TimerImpl::check_branch_run`]).
pub(crate) static BRANCH_RUN_MISMATCHES: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
/// Notifications of a timer's own that arrived during its single steps and
/// were consumed there (see [`TimerImpl::own_notification_during_steps`]),
/// for tests.
pub(crate) static OWN_NOTIFICATIONS_DURING_STEPS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
/// Branch runs that ran a load-exclusive sequence as one unit, for tests.
pub(crate) static EXCLUSIVE_RUNS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
pub(crate) static BLOCK_BOUND_HITS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
pub(crate) static BLOCK_BOUND_MISSES: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// When set to `0`, every step toward a precise event's target is a single
/// instruction step, as before block steps (x86_64) and branch runs
/// (aarch64) existed. Any other value, or none,
/// leaves block steps on. For measurement and as an escape hatch.
///
/// On aarch64, a thread's first branch run registers two of its hardware
/// breakpoint slots, disabled between runs, and they stay registered until
/// the thread execs or exits: ptrace has no request that unregisters one.
/// A guest thread that arms breakpoints of its own through
/// `perf_event_open` after that finds two fewer free slots than natively,
/// and can get `ENOSPC` where a native run would not. Breakpoints it armed
/// before are left alone: with fewer than two free slots the thread takes
/// no branch runs. Setting this to `0` avoids the reservation entirely.
pub const BLOCK_STEP_ENV: &str = "REVERIE_BLOCK_STEP";

/// When set (to anything), every hit in the block bound cache re-reads the
/// guest's code and decodes it again, and panics if the result differs from
/// the cached one. A debug mode: a wrong entry would be a determinism bug.
#[cfg(target_arch = "x86_64")]
pub const BLOCK_STEP_VERIFY_CACHE_ENV: &str = "REVERIE_BLOCK_STEP_VERIFY_CACHE";

/// Timers single step every step toward a precise target while this is set,
/// as with `REVERIE_BLOCK_STEP=0`, for tests that compare the two.
pub(crate) static BLOCK_STEPS_OFF_FOR_TESTS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Every hit in the block bound cache is checked against a fresh decode while
/// this is set, as with [`BLOCK_STEP_VERIFY_CACHE_ENV`], for tests.
pub(crate) static VERIFY_BLOCK_BOUNDS_FOR_TESTS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

fn block_steps_enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var(BLOCK_STEP_ENV).map_or(true, |v| v.trim() != "0"))
        && !BLOCK_STEPS_OFF_FOR_TESTS.load(std::sync::atomic::Ordering::Relaxed)
}

#[cfg(target_arch = "x86_64")]
fn verify_block_bound_cache() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os(BLOCK_STEP_VERIFY_CACHE_ENV).is_some())
        || VERIFY_BLOCK_BOUNDS_FOR_TESTS.load(std::sync::atomic::Ordering::Relaxed)
}

/// Timer signals whose signal-delivery stop found their event cancelled, and
/// which were discarded there, for tests.
pub(crate) static CANCELLED_TIMER_SIGNALS_DISCARDED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Whether timers check, at each disregarded stop that keeps a scheduled
/// event, that the stop left the event's PMU programming as its request made
/// it (see [`TimerImpl::check_kept_programming`]), and check again at the
/// thread's next stop that nothing programmed the counter while the stop was
/// handled (see [`TimerImpl::recheck_kept_programming`]), for tests. Unit
/// tests of this crate always check.
pub(crate) static KEPT_PROGRAMMING_CHECKS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Disregarded stops at which a check (see [`KEPT_PROGRAMMING_CHECKS`])
/// found that the kept event's programming was the one its request made, or
/// not, for tests.
pub(crate) static KEPT_PROGRAMMINGS_CHECKED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Disregarded stops of [`KEPT_PROGRAMMINGS_CHECKED`] whose check found the
/// kept programming unchanged and that handed nothing on, whose programming
/// was checked again at the thread's next stop, or when the event was next
/// requested, cancelled or retired, or the thread exited, whichever came
/// first (see [`TimerImpl::recheck_kept_programming`]), for tests.
pub(crate) static KEPT_PROGRAMMINGS_RECHECKED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Disregarded stops of [`KEPT_PROGRAMMINGS_CHECKED`] that handed the kept
/// event on, as single steps or a lost notification for
/// [`Timer::continue_stepping`] to finish, or that failed, and so were not
/// checked again at the thread's next stop, which the finishing reaches by
/// programming the counter, for tests.
pub(crate) static KEPT_PROGRAMMINGS_HANDED_ON: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Checks of [`KEPT_PROGRAMMINGS_CHECKED`] and rechecks of
/// [`KEPT_PROGRAMMINGS_RECHECKED`] that found the kept event's counter
/// programmed since its request (see [`KeptProgramming::reprogrammed`]), or,
/// at the stop itself, overflowing at a clock other than the one its request
/// programmed, or not at all, for tests.
pub(crate) static KEPT_PROGRAMMINGS_CHANGED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// The first checks counted in [`KEPT_PROGRAMMINGS_CHANGED`], at most
/// [`KEPT_PROGRAMMINGS_CHANGED_KEPT`] of them since the list was last taken,
/// for tests.
pub(crate) static KEPT_PROGRAMMINGS_CHANGED_EVENTS: std::sync::Mutex<Vec<KeptProgramming>> =
    std::sync::Mutex::new(Vec::new());

/// How many checks [`KEPT_PROGRAMMINGS_CHANGED_EVENTS`] keeps.
const KEPT_PROGRAMMINGS_CHANGED_KEPT: usize = 1024;

/// What a check of a kept event's programming found (see
/// `TimerImpl::check_kept_programming` and
/// `TimerImpl::recheck_kept_programming`). The programming is unchanged
/// only if `reprogrammed` is zero and, at the stop itself, `found` is
/// `armed`.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct KeptProgramming {
    /// The event's target clock (for an imprecise event, its least clock).
    pub target: u64,
    /// The clock at which the event's request programmed its counter to
    /// overflow: the target less the skid margin, for a precise event.
    pub armed: u64,
    /// The clock at which the counter overflows after the stop, as inferred
    /// from its count and its last programmed period, or `None` if its
    /// programming has ended or cannot be read. A recheck at the next stop
    /// does not read it, and leaves it `None`.
    pub found: Option<u64>,
    /// The calls that changed the counter's programming (enable, disable,
    /// refresh, reset, period or signal delivery) made since the event's
    /// request programmed it. A period change re-arms the counter without
    /// moving its count, so `found` alone cannot show one.
    pub reprogrammed: u64,
    /// Whether this is the recheck at the thread's next stop, or at the
    /// event's next request, cancellation or retirement, or the thread's
    /// exit, rather than the check at the stop that kept the event.
    pub at_next_stop: bool,
}

impl KeptProgramming {
    /// Whether the check found the programming changed.
    pub fn changed(&self) -> bool {
        self.reprogrammed != 0 || (!self.at_next_stop && self.found != Some(self.armed))
    }
}

/// The programming a request made for a timer event (see
/// [`KEPT_PROGRAMMING_CHECKS`]).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct ArmedProgramming {
    /// The clock at which `timer` overflows.
    overflow_point: u64,
    /// [`PerfCounter::programmings`] of `timer` once the request programmed
    /// it.
    programmings: u64,
}

/// The programming of a staged precise event's first stage (see
/// [`PmuConfig::stages`]).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct FirstStage {
    /// `CLOCK_MONOTONIC`, in nanoseconds, once the request programmed it,
    /// with the thread still stopped.
    programmed_ns: u64,
    /// The clock of the request.
    programmed_clock: u64,
}

/// A precise event's notification programmed halfway to where it is due
/// (see [`PmuConfig::halves`]), whose stop programs the rest.
#[derive(Debug, Clone, Copy)]
struct HalvedStage {
    /// How far short of the target the notification is due.
    margin: u64,
    /// For a staged event's first stage (see [`PmuConfig::stages`]), this
    /// programming, which measures the second stage's margin if its
    /// notification comes within the first stage margin of the target.
    first_stage: Option<FirstStage>,
}

/// `CLOCK_MONOTONIC` in nanoseconds, the clock of `timer`'s sample records,
/// or `u64::MAX`, which no sample follows, if it cannot be read.
fn monotonic_ns() -> u64 {
    nix::time::clock_gettime(nix::time::ClockId::CLOCK_MONOTONIC)
        .ok()
        .and_then(|ts| {
            let secs = u64::try_from(ts.tv_sec()).ok()?;
            let nanos = u64::try_from(ts.tv_nsec()).ok()?;
            secs.checked_mul(1_000_000_000)?.checked_add(nanos)
        })
        .unwrap_or(u64::MAX)
}

/// Counts a check of a kept programming, and records it if it found the
/// programming changed.
fn count_kept_programming_check(check: KeptProgramming) {
    let counter = if check.at_next_stop {
        &KEPT_PROGRAMMINGS_RECHECKED
    } else {
        &KEPT_PROGRAMMINGS_CHECKED
    };
    counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if check.changed() {
        warn!(
            "The programming of a timer event that a disregarded stop kept was changed: \
             {check:?}"
        );
        KEPT_PROGRAMMINGS_CHANGED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut changed = KEPT_PROGRAMMINGS_CHANGED_EVENTS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if changed.len() < KEPT_PROGRAMMINGS_CHANGED_KEPT {
            changed.push(check);
        }
    }
}

/// Whether timers check kept programmings (see [`KEPT_PROGRAMMING_CHECKS`]).
fn kept_programming_checks() -> bool {
    cfg!(test) || KEPT_PROGRAMMING_CHECKS.load(std::sync::atomic::Ordering::Relaxed)
}

/// Whether the running kernel may be built with `PREEMPT_RT`. A kernel whose
/// version cannot be read counts as one.
fn kernel_is_preempt_rt() -> bool {
    static PREEMPT_RT: OnceLock<bool> = OnceLock::new();
    *PREEMPT_RT.get_or_init(|| {
        let mut uts = core::mem::MaybeUninit::<libc::utsname>::zeroed();
        // SAFETY: `uts` is valid for writes, and on success the kernel
        // NUL-terminates `version`.
        let version = (unsafe { libc::uname(uts.as_mut_ptr()) } == 0).then(|| {
            unsafe { std::ffi::CStr::from_ptr(uts.assume_init_ref().version.as_ptr()) }
                .to_string_lossy()
                .into_owned()
        });
        version.is_none_or(|version| version_is_preempt_rt(&version))
            || crate::launch_window::read_to_string("/sys/kernel/realtime")
                .is_ok_and(|value| value.trim() == "1")
    })
}

/// Whether a `uname` version string names a kernel that is or may be
/// `PREEMPT_RT`. Mainline adds the word `PREEMPT_RT` for `CONFIG_PREEMPT_RT`
/// (`init/Makefile`, `UTS_VERSION`), and `/sys/kernel/realtime` exists only in
/// some distributions' kernels. The version is cut to 64 bytes, after the
/// build version and flags, so a version of that length may have lost the
/// word and counts as `PREEMPT_RT`.
fn version_is_preempt_rt(version: &str) -> bool {
    const UTS_VERSION_MAX: usize = 64;
    version.len() >= UTS_VERSION_MAX || version.split_whitespace().any(|word| word == "PREEMPT_RT")
}

/// Returns true if the current CPU supports precise_ip.
#[cfg(target_arch = "x86_64")]
pub(crate) fn has_precise_ip() -> bool {
    let cpu = raw_cpuid::CpuId::new();
    let feature_info = cpu.get_feature_info();
    let has_debug_store = feature_info.as_ref().is_some_and(|info| info.has_ds());

    // Identify the CPU by vendor and model only. Debug-printing the whole
    // `CpuId` (or a whole `FeatureInfo`) also dumps per-core topology --
    // `initial_local_apic_id`, `x2apic_id`, `core_id` -- which reflects
    // whichever core this thread happens to be scheduled on, not any property
    // of the machine. That made this line differ between otherwise identical
    // runs even though the decision below is a pure function of `has_ds()`.
    debug!(
        "Setting precise_ip to {} for cpu vendor {} family {:?} model {:?} stepping {:?}",
        has_debug_store,
        cpu.get_vendor_info()
            .map_or_else(|| "unknown".to_string(), |v| v.as_str().to_string()),
        feature_info.as_ref().map(|i| i.family_id()),
        feature_info.as_ref().map(|i| i.model_id()),
        feature_info.as_ref().map(|i| i.stepping_id()),
    );

    has_debug_store
}

#[cfg(target_arch = "aarch64")]
pub(crate) fn has_precise_ip() -> bool {
    // Assume, for now, that aarch64 can use precise_ip.
    true
}

/// A timer monitoring a single thread. The underlying implementation is eagerly
/// initialized, but left empty if perf is not supported. In that case, any
/// methods with semantics that require a functioning clock or timer will panic.
#[derive(Debug)]
pub struct Timer {
    inner: Option<TimerImpl>,
}

#[cfg(all(test, target_arch = "x86_64"))]
mod synchronous_tests;

/// Failures of the explicitly selected synchronous sampling transport. The
/// ptrace owner publishes these by name before releasing terminal custody.
#[derive(Error, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SyncPerfTimerError {
    #[error("sync-perf-timer-unavailable")]
    Unavailable,
    #[error("sync-perf-timer-selection-after-request")]
    ActiveRequest,
    #[error("sync-perf-timer-cookie-exhausted")]
    CookieExhausted,
    #[error("sync-perf-timer-wrong-task: expected {expected}, got {actual}")]
    WrongTask { expected: i32, actual: i32 },
    #[error("sync-perf-timer-blocked-sigtrap")]
    BlockedSigtrap,
    #[error("sync-perf-timer-asynchronous-or-unknown-flags: {0:#x}")]
    SignalFlags(u32),
    #[error("sync-perf-timer-retired-notification")]
    RetiredNotification,
    #[error("sync-perf-timer-overflow-records-unavailable")]
    MissingRecords,
    #[error("sync-perf-timer-unsupported-event-kind")]
    UnsupportedEvent,
    #[error("sync-perf-timer-perf: {0}")]
    Perf(#[from] Errno),
    #[error("sync-perf-timer-ptrace: {0}")]
    Ptrace(#[from] TraceError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SyncPerfIdentity {
    cookie: u64,
}

/// `rcb_event()` selects PERF_TYPE_RAW on every supported PMU. These are
/// Linux UAPI values; this siginfo union is not the fd/fasync SIGPOLL union.
const PERF_TRAP_CODE: i32 = 6;
const RAW_PERF_TYPE: u32 = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PerfSignalInfo {
    data: u64,
    event_type: u32,
    flags: u32,
}

fn perf_signal_info(signal: &libc::siginfo_t) -> PerfSignalInfo {
    // x86_64 and aarch64 Linux align the sigfault union at byte 16. Its
    // address occupies 8 bytes, followed by perf data/type/flags at 24/32/36.
    // libc does not expose these union accessors. No sample address is used:
    // PERF_SAMPLE_TIME does not promise that address equals the stopped IP.
    assert_eq!(core::mem::size_of::<libc::siginfo_t>(), 128);
    assert_eq!(core::mem::size_of::<usize>(), 8);
    let bytes = (signal as *const libc::siginfo_t).cast::<u8>();
    // SAFETY: every field lies within the initialized 128-byte siginfo and
    // read_unaligned avoids making stronger alignment claims than its ABI.
    unsafe {
        PerfSignalInfo {
            data: bytes.add(24).cast::<u64>().read_unaligned(),
            event_type: bytes.add(32).cast::<u32>().read_unaligned(),
            flags: bytes.add(36).cast::<u32>().read_unaligned(),
        }
    }
}

impl SyncPerfIdentity {
    fn allocate() -> Result<Self, SyncPerfTimerError> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        NEXT.try_update(
            std::sync::atomic::Ordering::Relaxed,
            std::sync::atomic::Ordering::Relaxed,
            |value| value.checked_add(1),
        )
        .map(|cookie| Self { cookie })
        .map_err(|_| SyncPerfTimerError::CookieExhausted)
    }

    fn matches(&self, signal: &libc::siginfo_t) -> Result<bool, SyncPerfTimerError> {
        if signal.si_signo != libc::SIGTRAP
            || signal.si_code != PERF_TRAP_CODE
            || signal.si_errno != 0
        {
            return Ok(false);
        }
        let perf = perf_signal_info(signal);
        if perf.data != self.cookie || perf.event_type != RAW_PERF_TYPE {
            return Ok(false);
        }
        if perf.flags != 0 {
            return Err(SyncPerfTimerError::SignalFlags(perf.flags));
        }
        Ok(true)
    }
}

/// Data requires to request a timer event
#[derive(Debug, Copy, Clone)]
pub enum TimerEventRequest {
    /// Event should fire after precisely this many RCBs.
    Precise(u64),

    /// Event should fire after at least this many RCBs.
    Imprecise(u64),

    /// A lower-bound poll inside a retained compute region. Its notification
    /// must permit user execution even when the minimum is very close.
    RetainedImprecise(u64),

    /// Event should fire after precisely this many RCBS and this many instructions
    PreciseInstruction(u64, u64),
}

/// The possible results of handling a timer signal.
#[derive(Error, Debug, Eq, PartialEq)]
pub enum HandleFailure {
    #[error(transparent)]
    TraceError(#[from] TraceError),

    #[error(transparent)]
    SyncPerfTimer(#[from] SyncPerfTimerError),

    /// Boxed: [`Wait`] is large (a new child's running state rides in its
    /// event), and this is the rare path, so the `Result`s of the stepping
    /// calls stay small.
    #[error("Unexpected event while single stepping")]
    Event(Box<Wait>),

    /// A single step ended at a seccomp stop: the stepped instruction entered
    /// a traced syscall. The caller dispatches it like
    /// [`HandleFailure::Event`].
    #[error("Single step ended at a seccomp stop")]
    SeccompStop(Stopped),

    /// The timer signal was for a timer event that was otherwise cancelled. The
    /// task is returned unchanged.
    #[error("Timer event was cancelled and should not fire")]
    Cancelled(Stopped),

    /// The signal causing the signal-delivery stop was not actually meant for
    /// this timer. The task is returned unchanged.
    #[error("Pending signal was not for this timer")]
    ImproperSignal(Stopped),

    /// A SIGTRAP of the guest's own was queued for the thread before a step,
    /// with a code that Reverie's own traps use, so the step's report could
    /// not be queued and the guest's SIGTRAP could not be told from it: the
    /// step stopped at it, or at a synchronous-class signal the kernel took
    /// ahead of it ([`dequeued_ahead_of_step_report`]), or the step that
    /// reaches the target would queue one ([`queues_the_thread_a_sigtrap`]).
    /// The caller ends the run with `QueuedSigtrapAtStep` and the site.
    #[error("A SIGTRAP of the guest's own is queued at a timer step ({1})")]
    GuestSigtrap(Stopped, &'static str),
}

#[cfg(test)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ExecTimerIdentity {
    pub clock_fd: i32,
    pub timer_fd: i32,
    pub clock_event_id: u64,
    pub timer_event_id: u64,
    pub artificial_pending: bool,
    pub artificial_signal_sent: bool,
    pub cancelled: bool,
    pub guest_pid: Pid,
    pub guest_tid: Tid,
    pub kernel_owner_tid: Tid,
}

impl Timer {
    /// Create a new timer monitoring the specified thread.
    pub fn new(guest_pid: Pid, guest_tid: Tid) -> Self {
        Self::with_initial_command(guest_pid, guest_tid, false)
    }

    /// Select the conservative notification transport before this task's first
    /// Tool request. Repeating the selection after exec is harmless: it does
    /// not touch the continuous counter, active event, or its retained guard.
    pub(crate) fn use_retained_compute_transport(&mut self) {
        if let Some(timer) = self.inner_mut_noinit() {
            timer.transport_policy = PreciseTransportPolicy::RetainedCompute;
        }
    }

    /// Select before the first Tool request, at this timer's actual stop.
    /// Only the sampling event changes; the continuous clock is untouched.
    pub(crate) fn use_synchronous_compute_transport(
        &mut self,
        task: &Stopped,
    ) -> Result<(), SyncPerfTimerError> {
        let timer = self
            .inner_mut_noinit()
            .ok_or(SyncPerfTimerError::Unavailable)?;
        timer.check_synchronous_task(task)?;
        if timer.synchronous_perf.is_some() {
            return Ok(());
        }
        if timer.timer_status != EventStatus::Cancelled {
            return Err(SyncPerfTimerError::ActiveRequest);
        }
        timer.replace_sampling(task, timer.guest_pid, timer.guest_tid, false)?;
        timer.transport_policy = PreciseTransportPolicy::RetainedCompute;
        Ok(())
    }

    /// Called once at every actual Exec stop, after nonleader state transfer
    /// when needed. Linux removed only the sampling event at exec. Never
    /// reopen or reset the surviving thread's continuous counting event.
    pub(crate) fn replace_sampling_after_exec(
        &mut self,
        task: &Stopped,
        pid: Pid,
        tid: Tid,
    ) -> Result<(), SyncPerfTimerError> {
        if let Some(timer) = self.inner_mut_noinit()
            && timer.synchronous_perf.is_some()
        {
            timer.replace_sampling(task, pid, tid, true)?;
        }
        Ok(())
    }

    /// Candidate only: SIGTRAP still requires owned siginfo classification.
    /// Artificial short-target kicks retain the existing marker signal.
    pub(crate) fn signal_candidate(&self, signal: Signal) -> bool {
        signal == MARKER_SIGNAL
            || (signal == Signal::SIGTRAP
                && self
                    .inner_noinit()
                    .is_some_and(|timer| timer.synchronous_perf.is_some()))
    }

    /// Correlation, not protection against a hostile siginfo forger. Wrong
    /// type/cookie is not ours. A known old generation or our non-synchronous
    /// report refuses, never silently falls back to ordinary delivery.
    pub(crate) fn owns_synchronous_perf_siginfo(
        &self,
        signal: &libc::siginfo_t,
    ) -> Result<bool, SyncPerfTimerError> {
        match self.inner_noinit() {
            Some(timer) => timer.owns_synchronous_perf_siginfo(signal),
            None => Ok(false),
        }
    }

    /// A blocked SIGTRAP converts perf's task-work notification to the async
    /// path. Check at the owned stop before any opted-in guest resumption.
    pub(crate) fn check_synchronous_resume(
        &self,
        task: &Stopped,
    ) -> Result<(), SyncPerfTimerError> {
        if let Some(timer) = self.inner_noinit()
            && timer.synchronous_perf.is_some()
        {
            timer.check_synchronous_task(task)?;
        }
        Ok(())
    }

    pub(crate) fn for_initial_command(guest_pid: Pid, guest_tid: Tid) -> Self {
        Self::with_initial_command(guest_pid, guest_tid, true)
    }

    fn with_initial_command(guest_pid: Pid, guest_tid: Tid, initial_command: bool) -> Self {
        // No errors are exposed here, as the construction should be
        // bullet-proof, and if it wasn't, consumers wouldn't be able to
        // meaningfully handle the error anyway. A CPU with no PMU profile has
        // no event to count, so its tasks get no timer, as on a host without
        // perf: building one would fail for every task, timer or not.
        Self {
            inner: if is_perf_supported() && try_get_pmu_config().is_some() {
                Some(
                    TimerImpl::new(guest_pid, guest_tid, initial_command).unwrap_or_else(|err| {
                        panic!(
                            "failed to initialize perf timer for tracee {guest_tid} \
                         in process {guest_pid}: {err}"
                        )
                    }),
                )
            } else {
                None
            },
        }
    }

    fn inner(&self) -> &TimerImpl {
        self.inner.as_ref().expect("Perf support required")
    }

    fn inner_noinit(&self) -> Option<&TimerImpl> {
        self.inner.as_ref()
    }

    fn inner_mut_noinit(&mut self) -> Option<&mut TimerImpl> {
        self.inner.as_mut()
    }

    /// Both ordinary and injected initial exec stops use this transition.
    /// The kernel has already started the clock, but notifications remain held
    /// through the backend's existing post-exec initialization.
    pub(crate) fn begin_initial_exec(&mut self) {
        if let Some(timer) = self.inner_mut_noinit() {
            timer.begin_initial_exec();
        }
    }

    /// Release the notification hold before the first Tool post-exec callback.
    /// No pre-exec request is replayed or physically armed here.
    pub(crate) fn finish_initial_exec(&mut self) {
        if let Some(timer) = self.inner_mut_noinit() {
            timer.finish_initial_exec();
        }
    }

    /// Whether a stop the Tool does not observe ([`Timer::disregard_stop`])
    /// always leaves this thread's timer events as they were: true when the
    /// thread's precise timer maps its overflow records, or when it has no
    /// timer at all. Without the records such a stop within the keep margin
    /// of a precise event's target cancels the event.
    pub(crate) fn keeps_events_across_disregarded_stops(&self) -> bool {
        self.inner_noinit()
            .is_none_or(|timer| timer.timer.has_sample_records())
    }

    /// Read the thread-local deterministic clock. Represents total elapsed RCBs
    /// on this thread since the timer was constructed, which should be at or
    /// near thread creation time.
    pub fn read_clock(&self) -> u64 {
        self.inner().read_clock()
    }

    /// Observe the stopped task's clock after the switch-out required by its
    /// counter page. Counter absence and read errnos are returned; existing
    /// perf descheduling and consistency-check panics are not caught. Callers
    /// must capture this before locking custody or retaining an interlock.
    pub(crate) fn try_read_clock_at(&self, task: &Stopped) -> Result<u64, Errno> {
        self.inner.as_ref().ok_or(Errno::ENODEV)?.switch_out(task);
        self.try_read_clock()
    }

    /// The caller has established the counter's switch-out requirement.
    fn try_read_clock(&self) -> Result<u64, Errno> {
        let timer = self.inner.as_ref().ok_or(Errno::ENODEV)?;
        #[cfg(test)]
        CLOCK_READ_SWITCH_OUTS_FOR_TEST.set(Some(SWITCH_OUTS_FOR_TEST.get()));
        timer.clock.ctr_value_fast()
    }

    /// Observe the existing counting clock without changing a timer request.
    /// The diagnostic refuses missing/descheduled counters rather than reporting zero.
    #[cfg(feature = "rcb-observation")]
    pub(crate) fn observe_rcb(&self) -> Result<(u64, u64), Errno> {
        let timer = self.inner.as_ref().ok_or(Errno::ENODEV)?;
        let event = try_get_pmu_config().ok_or(Errno::ENODEV)?.raw_rcb_event();
        Ok((event, timer.clock.ctr_value_fast()?))
    }

    /// Approximately convert a duration to the internal notion of timer ticks.
    pub fn as_ticks(dur: core::time::Duration) -> u64 {
        // assumptions: 10% conditional branches, 3 GHz, avg 2 IPC
        // this gives: 0.6B branch / sec = 0.6 branch / ns
        (dur.as_secs() * 600_000_000) + (u64::from(dur.subsec_nanos()) * 6 / 10)
    }

    /// Whether `signal` is an unconsumed overflow notification of this timer's
    /// counter, and if so, record that it has been consumed.
    ///
    /// Such a signal belongs to Reverie and is never guest-visible. An overflow
    /// interrupt can arrive after the guest has reached its next event, which
    /// cancels the timer event, so this can match at stops where the timer
    /// has nothing left to deliver. Artificial timer signals carry no overflow
    /// siginfo and do not match.
    ///
    /// Matching siginfo alone does not prove provenance: a guest file with
    /// `F_SETSIG` set to the timer signal reports its own descriptor number,
    /// which can equal the timer's. The kernel must also have recorded an
    /// overflow whose notification has not been consumed. A counter that
    /// passed its period is not enough, because the overflow interrupt can be
    /// lost. Without overflow records nothing matches. A match while the
    /// current programming has passed its period disables the counter, which
    /// only prevents notifications of a timer event that has already been
    /// cancelled.
    ///
    /// A notification of an event that no stop has decided yet, which
    /// [`Timer::take_overflow_signal`] takes, does not match.
    pub(crate) fn consume_overflow_signal(
        &mut self,
        signal: &libc::siginfo_t,
    ) -> Result<bool, Errno> {
        match self.inner_mut_noinit() {
            Some(timer) => timer.consume_overflow_signal(signal),
            None => Ok(false),
        }
    }

    /// Takes this thread's own overflow notification `signal` at a stop inside
    /// an injected syscall, which must never reach the guest.
    ///
    /// A notification of the active event is live if no stop has decided the
    /// event: it is still scheduled because the stop that led to the injection
    /// was disregarded (see [`Timer::disregard_stop`]), and the current
    /// programming has passed its period with an overflow the kernel recorded.
    /// Such a notification is recorded as taken, without ending the
    /// programming, and [`Timer::take_notification`] then hands the event on
    /// to be delivered. Any other notification this timer owns is late, and is
    /// consumed as by [`Timer::consume_overflow_signal`]. Returns `None` for a
    /// signal that is not this timer's notification, including every signal
    /// when no overflow records are mapped.
    pub(crate) fn take_overflow_signal(
        &mut self,
        signal: &libc::siginfo_t,
    ) -> Result<Option<OwnNotification>, Errno> {
        match self.inner_mut_noinit() {
            Some(timer) => timer.take_overflow_signal(signal),
            None => Ok(None),
        }
    }

    /// Hands on the active event whose live notification
    /// [`Timer::take_overflow_signal`] took, to be finished with
    /// [`Timer::continue_stepping`] before the guest is resumed.
    // Only the x86_64 injected-syscall trap hands a taken notification on.
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn take_notification(&mut self) -> Option<Unfinished> {
        self.inner_mut_noinit()
            .and_then(|timer| timer.take_notification())
    }

    /// Cancels the active event, and ends the programming, where what
    /// [`Timer::disregard_stop`] or [`Timer::take_notification`] handed on
    /// cannot be finished, or where a stop that the Tool does not see must
    /// end the event whatever was handed on (a hook trap whose injected
    /// syscall held a guest signal for the resume). A precise event that no stop has decided yet, and
    /// whose delivery point the guest has reached, is recorded as a skid
    /// overshoot, as a stop that cancels it is. An event already delivered,
    /// or already decided by a stop, is not recorded again, whatever the
    /// guest's clock.
    // Only the x86_64 injected-syscall trap retires an event this way.
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn retire(&mut self) -> Result<(), Errno> {
        match self.inner_mut_noinit() {
            Some(timer) => timer.retire(),
            None => Ok(()),
        }
    }

    /// Ends the handling of the latest observed stop. If it was not
    /// disregarded, it decided the active event, and the event is recorded as
    /// a skid overshoot if the stop cancelled it past its delivery point.
    pub(crate) fn settle_stop(&mut self) {
        if let Some(timer) = self.inner_mut_noinit() {
            timer.settle_stop();
        }
    }

    /// Ends the handling of a thread that has exited. Settles the latest
    /// observed stop (see [`Timer::settle_stop`]). If the latest stop was
    /// disregarded (see [`Timer::disregard_stop`]) and found the precise
    /// event's delivery point reached, and nothing has decided the event
    /// since, the event ends with the thread and is recorded as a skid
    /// overshoot. So is a precise event that no stop has decided at all, if
    /// the guest reached its delivery point before it exited.
    pub(crate) fn settle_at_exit(&mut self) {
        if let Some(timer) = self.inner_mut_noinit() {
            timer.settle_at_exit();
        }
    }

    /// Forget recorded overflows whose notification the kernel no longer
    /// holds for the stopped thread `task`. Called at each stop and before
    /// each injected syscall.
    ///
    /// A notification can leave the thread's pending queue without a stop
    /// that consumes it: the guest can dequeue it with `sigtimedwait` or a
    /// signalfd, flush it by ignoring the signal, or receive it where a guest
    /// signal was expected. Its records would then authorize discarding a
    /// later guest signal with the same siginfo. Nothing is read unless
    /// records are unconsumed.
    ///
    /// The whole queue is read: real-time signals queue one entry each, so the
    /// notification can sit behind any number of them. If the queue cannot be
    /// read, the records are kept. For a stopped thread that happens only when
    /// the thread has died, and then no discard follows.
    pub(crate) fn expire_overflow_records(&mut self, task: &Stopped) {
        if let Some(timer) = self.inner_mut_noinit()
            && timer.has_overflow_records()
        {
            // The notification is sent to the thread, not the process.
            match task.peeksiginfo_all(None) {
                Ok(pending) => timer.expire_overflow_records(&pending),
                Err(err) => debug!("Could not read pending signals of {}: {err}", task.pid()),
            }
        }
    }

    /// Return the signal type sent by the timer. This is intended to allow
    /// pre-filtering signals without the full overhead of gathering signal info
    /// to pass to ['Timer::generated_signal`].
    pub fn signal_type() -> Signal {
        MARKER_SIGNAL
    }

    /// Request a timer event to occur in the future at a time specified by
    /// `evt`.
    ///
    /// This is *not* idempotent and will replace the outstanding request. If it
    /// is called repeatedly no events will be delivered.
    pub fn request_event(&mut self, evt: TimerEventRequest) -> Result<(), Errno> {
        self.inner_mut_noinit()
            .ok_or(Errno::ENODEV)?
            .request_event(evt)
    }

    /// Request a physical lower-bound poll inside a retained compute region.
    pub(crate) fn request_retained_imprecise_poll(&mut self, ticks: u64) -> Result<(), Errno> {
        self.request_event(TimerEventRequest::RetainedImprecise(ticks))
    }

    /// Must be called whenever a Tool-observable reverie event occurs, with the
    /// ptrace event of that stop. This ensures proper cancellation semantics
    /// are observed. See the internal `timer::EventStatus` type for details.
    /// A precise event whose delivery point the guest already reached is
    /// recorded as a skid overshoot when this stop cancels it: when the stop
    /// is settled (see [`Timer::settle_stop`]), a request or finalization
    /// follows it, or the next stop is observed. A stop passed to
    /// [`Timer::disregard_stop`] that hands the event back records nothing
    /// unless the thread exits before anything decides the event (see
    /// [`Timer::settle_at_exit`]); one that cancels the event instead records
    /// it at once, as does [`Timer::retire`].
    ///
    /// The stop is `task`'s, by `event`, and the clock it may read must be
    /// current first: the counter's page is current only once the thread is
    /// switched out (see `PerfCounter::ctr_value_fast`), and a plain signal,
    /// seccomp or group stop is decoded with no ptrace request that would
    /// wait for that. A request is made only where the page needs it, and
    /// only when the event reads the clock: while a precise event is
    /// scheduled.
    pub(crate) fn observe_stop(
        &mut self,
        task: &Stopped,
        event: &TraceEvent,
    ) -> Result<(), SyncPerfTimerError> {
        if let Some(t) = self.inner_mut_noinit() {
            if t.synchronous_perf.is_some()
                && matches!(event, TraceEvent::Signal(Signal::SIGTRAP))
                && t.owns_synchronous_perf_siginfo(&task.getsiginfo()?)?
            {
                // An owned perf stop is the timer's notification, not a
                // guest trap that cancels its request. Still tick exactly
                // once so accept_signal sees the usual Armed status.
                t.observe_event(&TraceEvent::Signal(MARKER_SIGNAL));
                return Ok(());
            }
            // Off-mode is the original stop accounting, with no new ptrace
            // request. Every non-owned SIGTRAP also follows this path.
            if t.reads_clock_at(event) {
                t.switch_out(task);
            }
            t.observe_event(event);
        }
        Ok(())
    }

    /// Undoes what the latest [`Timer::observe_stop`] did to the active
    /// event, for a stop that turns out to be one the Tool does not observe,
    /// such as a trap that Reverie consumes without a Tool callback. Such a
    /// stop neither cancels the event nor ends its single steps.
    ///
    /// Returns what of the event no timer signal is left to drive: the single
    /// steps toward it that the stop interrupted, or the whole event if the
    /// stop found that the kernel lost its PMU notification. It must be
    /// finished with [`Timer::continue_stepping`] before the guest is resumed,
    /// or cancelled with [`Timer::retire`]. Returns `None` if there is nothing
    /// to finish, or if the event has been requested or cancelled since the
    /// stop was observed.
    ///
    /// Without overflow records a lost notification cannot be told from a
    /// pending one, so a stop within [`PmuConfig::keep_margin`] of a precise
    /// event's target, which includes every stop at which the programming has
    /// passed its period and every stop during the single steps, cancels the
    /// event as any stop does, and returns `None`.
    ///
    /// A stop that keeps a scheduled event leaves its PMU programming as the
    /// request made it, so that the notification still comes a skid margin
    /// before the target. Once a test has called
    /// [`crate::testing::check_kept_timer_programming`], and always in this
    /// crate's unit tests, each such stop checks and counts that (see
    /// [`TimerImpl::check_kept_programming`]), and, if it hands nothing on,
    /// the thread's next stop checks and counts that nothing programmed the
    /// counter in between (see [`TimerImpl::recheck_kept_programming`]).
    pub(crate) fn disregard_stop(&mut self) -> Result<Option<Unfinished>, Errno> {
        match self.inner_mut_noinit() {
            Some(timer) => {
                let unfinished = timer.disregard_stop();
                timer.check_kept_programming(matches!(unfinished, Ok(None)));
                unfinished
            }
            None => Ok(None),
        }
    }

    /// Disregards the latest observed stop, as [`Timer::disregard_stop`]
    /// does, where nothing that it hands on can be finished, and keeps the
    /// active precise event only if the guest's clock at the stop is more
    /// than [`PmuConfig::keep_margin`] short of its target. Otherwise the
    /// event is cancelled (see [`Timer::retire`]). An imprecise event is kept
    /// only if its programming has not passed its period, which is its
    /// target.
    ///
    /// Past the period the notification may already be pending, may have
    /// been taken as single steps began, or may have been lost, and which of
    /// these holds at the stop is decided by host timing. A whole
    /// programming's period is the target less this processor's skid margin,
    /// so it too depends on the host. The keep margin is the same on every
    /// supported processor and places the decision at or before every
    /// processor's whole period, so the guest's clock alone gives the stop
    /// its outcome. A halved programming (see [`PmuConfig::halves`]) passes
    /// its period far earlier, but its notification only re-arms the rest of
    /// the event, and a stop that finds it pending or lost re-arms the same
    /// rest, so host timing still decides nothing there. A kept event's
    /// programming is checked as [`Timer::disregard_stop`] describes.
    // Only the x86_64 injected-syscall trap's rt_sigreturn disregards a stop
    // this way.
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn disregard_stop_before_period(&mut self) -> Result<(), Errno> {
        match self.inner_mut_noinit() {
            Some(timer) => {
                let result = timer.disregard_stop_before_period();
                timer.check_kept_programming(result.is_ok());
                result
            }
            None => Ok(()),
        }
    }

    /// Disregards the stop at a guest `rt_sigreturn` reported to the Tool
    /// before it runs, as [`Timer::disregard_stop_before_period`] does, except
    /// that where that would cancel a precise event nothing has delivered
    /// yet, the event is cancelled (see [`Timer::retire`]) and then requested
    /// again: at the same target, if the guest's clock is still short of it,
    /// and one conditional branch after the return if it was Scheduled and
    /// the guest has passed its delivery point (below). Only where the mask
    /// the frame installs leaves the timer's signal unblocked (below).
    ///
    /// The stop makes no Tool callback, so the Tool cannot ask for the event
    /// again itself. Cancelled and not requested again, an event within the
    /// keep margin of a handler return would be lost until the thread's next
    /// Tool-observable stop, and a thread that returns from its handler and
    /// then runs without one would never receive it. Requested again, it is
    /// delivered at its original target, however near: closer than this
    /// processor's skid margin the request is driven by an artificial
    /// notification and single steps, which start once the guest's
    /// `rt_sigreturn`, which retires no conditional branch in user mode, has
    /// restored the interrupted context. Whether the notification was
    /// pending, taken or lost at the stop changes nothing: every one of
    /// those undelivered events is requested again at the same target, so
    /// the event's delivery point is decided by the guest's clock alone, as
    /// [`Timer::disregard_stop_before_period`] decides by cancelling.
    ///
    /// A Scheduled event whose delivery point the guest has passed had a
    /// late notification: the stop records the overshoot, as there, and
    /// requests the event one conditional branch after the return, where
    /// without the reports the late notification would have delivered it,
    /// at a clock host timing decided. Not requested again: an imprecise
    /// event, which is cancelled past its period as there (Detcore requests
    /// them only under `--imprecise-timers`); and an event at its clock
    /// target whose instruction offset is still ahead, which is cancelled
    /// without a recorded overshoot, as before (a request needs at least one
    /// conditional branch, and no in-tree Tool asks for instruction
    /// offsets).
    ///
    /// The new request's notification, artificial or from the PMU, reaches
    /// the guest only after its `rt_sigreturn` has installed the frame's
    /// mask. The caller passes `notified_after_return` true only if that
    /// mask is known and leaves the timer's signal unblocked. Otherwise
    /// nothing is requested again, and the stop decides exactly as
    /// [`Timer::disregard_stop_before_period`] does: a request whose
    /// notification stays blocked would also leave an event whose single
    /// steps the stop ended with nothing to drive it.
    pub(crate) fn disregard_sigreturn_stop(
        &mut self,
        notified_after_return: bool,
    ) -> Result<(), Errno> {
        match self.inner_mut_noinit() {
            Some(timer) => {
                let result = timer.disregard_sigreturn_stop(notified_after_return);
                timer.check_kept_programming(result.is_ok());
                result
            }
            None => Ok(()),
        }
    }

    /// Cancel pending timer notifications. This is idempotent.
    ///
    /// If there was a previous call to [`Timer::enable_interval'], this
    /// will prevent the delivery of that notification. This also has the effect
    /// of reseting the "elapsed ticks." That is, if the current notification
    /// duration is `N` ticks, then a full `N` ticks must elapse after the next
    /// call to [`enable_interval`](Timer::enable_interval) before a
    /// notification is delivered.
    ///
    /// While [`Timer::cancel`] actually disables the counting of RCBs, this
    /// method simply sets a flag to subsequent delivered signals until
    /// [`Timer::request_event`] is called again. Thus, this method is lighter
    /// if called multiple times, but still results in a signal delivery, while
    /// [`Timer::cancel`] must perform a syscall, but will actually cancel the
    /// signal.
    #[allow(dead_code)]
    pub fn schedule_cancellation(&mut self) {
        if let Some(t) = self.inner_mut_noinit() {
            t.schedule_cancellation();
        }
    }

    /// Cancel pending timer notifications. This is idempotent.
    ///
    /// If there was a previous call to [`Timer::enable_interval'], this
    /// will prevent the delivery of that notification. This also has the effect
    /// of reseting the "elapsed ticks." That is, if the current notification
    /// duration is `N` ticks, then a full `N` ticks must elapse after the next
    /// call to [`enable_interval`](Timer::enable_interval) before a
    /// notification is delivered.
    ///
    /// See [`Timer::schedule_cancellation`] for a comparison with this
    /// method.
    #[allow(dead_code)]
    pub fn cancel(&self) -> Result<(), Errno> {
        self.inner_noinit().map(|t| t.cancel()).unwrap_or(Ok(()))
    }

    /// Consume both counters after failed-run physical cleanup has settled.
    /// The caller publishes the failure and cancels notifications before that
    /// cleanup. This only releases resources; it never finalizes a request,
    /// re-arms a counter, or sends an artificial timer signal. Taking the inner
    /// owner also makes repeated terminal closure a no-op, including on error.
    pub(crate) fn close_after_failure(&mut self) -> Vec<(&'static str, Errno)> {
        let Some(timer) = self.inner.take() else {
            return Vec::new();
        };
        let mut errors = timer
            .clock
            .close_after_failure("ptrace clock munmap", "ptrace clock close");
        errors.extend(
            timer
                .timer
                .close_after_failure("ptrace timer munmap", "ptrace timer close"),
        );
        errors
    }

    #[cfg(test)]
    pub(crate) fn exec_test_identity(&self) -> Result<Option<ExecTimerIdentity>, Errno> {
        self.inner
            .as_ref()
            .map(|timer| {
                Ok(ExecTimerIdentity {
                    clock_fd: timer.clock.exec_test_fd(),
                    timer_fd: timer.timer.exec_test_fd(),
                    clock_event_id: timer.clock.id()?,
                    timer_event_id: timer.timer.id()?,
                    artificial_pending: timer.send_artificial_signal,
                    artificial_signal_sent: timer.artificial_signal_sent,
                    cancelled: timer.timer_status == EventStatus::Cancelled,
                    guest_pid: timer.guest_pid,
                    guest_tid: timer.guest_tid,
                    kernel_owner_tid: timer.timer.exec_test_signal_owner()?,
                })
            })
            .transpose()
    }

    /// Retarget the surviving thread's counters at an observed nonleader exec.
    /// The caller owns the actual replacement Exec stop and has transferred
    /// these counters with that former thread's state. This never reopens a
    /// counter against a numeric PID, resets its clock, or finalizes requests.
    pub(crate) fn retarget_after_exec(&mut self, pid: Pid, tid: Tid) -> Vec<(&'static str, Errno)> {
        let Some(timer) = self.inner.as_mut() else {
            return Vec::new();
        };
        if timer.synchronous_perf.is_some() {
            // The common actual-exec hook replaces the removed sampling
            // event after ownership transfer. No fasync owner exists here.
            timer.guest_pid = pid;
            timer.guest_tid = tid;
            return Vec::new();
        }
        let mut errors = Vec::new();
        // Disabling/retargeting cannot drain a previously queued perf signal.
        // Retire the old logical request as well. Existing signal handling
        // rejects cancelled or premature notifications before Tool delivery.
        timer.schedule_cancellation();
        timer.send_artificial_signal = false;
        if let Err(error) = timer.cancel() {
            errors.push(("ptrace exec timer cancellation", error));
        }
        // perf's task attachment survives exec, while F_OWNER_TID and the
        // artificial tgkill target still name the former numeric TID.
        if let Err(error) = timer.timer.set_signal_delivery(tid, MARKER_SIGNAL) {
            errors.push(("ptrace exec timer signal owner", error));
        }
        timer.guest_pid = pid;
        timer.guest_tid = tid;
        errors
    }

    /// Perform finalization actions on requests for timer events before guest
    /// resumption. See the module-level documentation for rules about when this can and
    /// should be called.
    ///
    /// Currently, this will, if necessary, `tgkill` a timer signal to the guest
    /// thread.
    pub fn finalize_requests(&mut self) {
        if let Some(t) = self.inner_mut_noinit() {
            t.finalize_requests();
        }
    }

    /// Checks that the signal
    /// stop `task` is this timer's notification and that its event is to be
    /// delivered, and returns the task to deliver it from
    /// ([`Timer::deliver_accepted`]). The stop's siginfo is read here, so
    /// the caller may move the thread off the signal stop between the two
    /// (with requests that retire no guest branch) before the event is
    /// delivered.
    pub(crate) fn accept_signal(&mut self, task: Stopped) -> Result<Stopped, HandleFailure> {
        match self.inner_mut_noinit() {
            Some(t) => t.accept_signal(task),
            None => {
                warn!("Stray SIGSTKFLT indicates a bug!");
                Err(HandleFailure::ImproperSignal(task))
            }
        }
    }

    /// Classify the retained request without reading a counter or changing
    /// timer state. A successful delivery must retain this classification
    /// before its Tool callback can request a different event.
    pub(crate) fn imprecise_minimum(&self) -> Option<u64> {
        self.inner_noinit().and_then(|timer| match timer.event {
            ActiveEvent::Imprecise { clock_min } | ActiveEvent::RetainedImprecise { clock_min } => {
                Some(clock_min)
            }
            ActiveEvent::Precise { .. } => None,
        })
    }

    /// Drives the event of a signal [`Timer::accept_signal`] accepted, with
    /// caller-owned stopped-state transitions: the caller keeps its
    /// exact-generation root-stop lease synchronized across the precise
    /// timer's internal single steps (`step`) and observes each step's wait
    /// (`observe`), for example to retain a decoded new child.
    ///
    /// Postconditions: the tracee is at the precise instruction the timer
    /// event should fire at, unless signal delivery was already past the
    /// target. In that case the overshoot is recorded and the event fires at
    /// the observed counter.
    pub(crate) async fn deliver_accepted(
        &mut self,
        task: Stopped,
        step: &mut (dyn FnMut(Stopped, StepRequest) -> Result<Running, TraceError> + Send),
        observe: &mut (dyn FnMut(&Wait, StepStop) -> Result<StepObservation, TraceError> + Send),
        waits: &std::sync::Arc<PtracerWaitOwner>,
    ) -> Result<Stopped, HandleFailure> {
        match self.inner_mut_noinit() {
            Some(t) => t.deliver(task, step, observe, waits).await,
            // Only an initialized timer accepts a signal.
            None => Err(HandleFailure::ImproperSignal(task)),
        }
    }

    /// Finishes what of the active event a disregarded stop left unfinished,
    /// as [`Timer::deliver_accepted`] would have finished it. The task is in
    /// the disregarded stop, and the result is as for
    /// [`Timer::deliver_accepted`].
    pub(crate) async fn continue_stepping(
        &mut self,
        task: Stopped,
        unfinished: Unfinished,
        step: &mut (dyn FnMut(Stopped, StepRequest) -> Result<Running, TraceError> + Send),
        observe: &mut (dyn FnMut(&Wait, StepStop) -> Result<StepObservation, TraceError> + Send),
        waits: &std::sync::Arc<PtracerWaitOwner>,
    ) -> Result<Stopped, HandleFailure> {
        match self.inner_mut_noinit() {
            Some(t) => {
                t.continue_stepping(task, unfinished, step, observe, waits)
                    .await
            }
            // Only an initialized timer leaves anything unfinished.
            None => Err(HandleFailure::ImproperSignal(task)),
        }
    }
}

// Raw observations from the actual delivered marker signal, for finite exec
// controls. This neither consumes a wait status nor changes classification.
#[cfg(test)]
type ExecSignalObservation = (i32, i32, i32, i32, u64, bool, bool);
#[cfg(test)]
type ExecSignalObservations = std::sync::Arc<std::sync::Mutex<Vec<ExecSignalObservation>>>;
#[cfg(test)]
type ControllerQueryHook = Box<dyn FnOnce(&Stopped)>;
#[cfg(test)]
type ControllerQueryLog = std::sync::Arc<std::sync::Mutex<Vec<String>>>;
#[cfg(test)]
thread_local! {
    pub(crate) static EXEC_SIGNAL_OBSERVATIONS: std::cell::RefCell<Option<ExecSignalObservations>> = const { std::cell::RefCell::new(None) };
    pub(crate) static CONTROLLER_NAMESPACE_PATH: std::cell::RefCell<Option<std::path::PathBuf>> = const { std::cell::RefCell::new(None) };
    pub(crate) static CONTROLLER_QUERY_EDGE: std::cell::RefCell<Option<ControllerQueryHook>> = const { std::cell::RefCell::new(None) };
    pub(crate) static CONTROLLER_QUERY_LOG: std::cell::RefCell<Option<ControllerQueryLog>> = const { std::cell::RefCell::new(None) };
    static HOST_TIMED_TIMER_EVENTS: std::cell::Cell<HostTimedTimerEvents> = const {
        std::cell::Cell::new(HostTimedTimerEvents {
            overshoot: 0,
            preempted_overflow: 0,
        })
    };
}

/// Precise-timer outcomes whose place in the guest depends on when the host
/// delivered the perf overflow signal, not on the guest, counted on the
/// thread that runs the tracer. A test that compares independent runs can
/// tell such a run from a divergence the guest or a backend caused.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct HostTimedTimerEvents {
    /// The signal was handled at or past the target, which also prints
    /// [`SKID_OVERSHOOT_MARKER`]: the event fires at the observed counter.
    pub overshoot: u64,
    /// A stop other than the timer's own signal stop ended the timer's one
    /// allowed stop after the counter had passed the programmed overflow, and
    /// that overflow's signal was not handled first. The stop cancels a timer
    /// that an earlier delivery would have fired, or that would have been
    /// stepped onto the stop.
    pub preempted_overflow: u64,
}

#[cfg(all(test, target_arch = "x86_64"))]
impl HostTimedTimerEvents {
    /// The number of host-timed outcomes of every kind.
    pub fn total(&self) -> u64 {
        self.overshoot + self.preempted_overflow
    }
}

/// Takes, and resets to zero, the host-timed timer outcomes counted on this
/// thread.
#[cfg(all(test, target_arch = "x86_64"))]
pub(crate) fn take_host_timed_timer_events() -> HostTimedTimerEvents {
    HOST_TIMED_TIMER_EVENTS.with(|events| events.take())
}

#[cfg(test)]
fn count_host_timed(update: impl FnOnce(&mut HostTimedTimerEvents)) {
    HOST_TIMED_TIMER_EVENTS.with(|cell| {
        let mut events = cell.get();
        update(&mut events);
        cell.set(events);
    });
}

/// Notification placement only: neither variant changes a requested target,
/// instruction offset, clock counter, or the late-notification refusal.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum PreciseTransportPolicy {
    #[default]
    Default,
    RetainedCompute,
}

/// Bound to a Tool request, not a host-timed notification stage. In particular
/// `keep_margin` must survive staging, halving and spurious rearming: a stage's
/// arrival must not decide whether a later Tool-invisible stop cancels a timer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RetainedComputeGuard {
    first_margin: u64,
    final_margin: u64,
    keep_margin: u64,
    staged: bool,
}

impl PreciseTransportPolicy {
    fn request_guard(
        self,
        config: &PmuConfig,
        ticks: u64,
        ordinary: bool,
    ) -> Option<RetainedComputeGuard> {
        if self == Self::Default || config.has_skid_margin_override() {
            return None;
        }
        // Explicit prototype transport policy, not a bound on host latency.
        // The final runway is twice the largest supported-table margin (or a
        // larger CPU margin); the first leaves 1/32 of a long request. A late
        // notification still cannot be repaired and keeps its named refusal.
        let final_margin = config.first_stage_margin().saturating_mul(2);
        let distance_allows_staging = ticks
            > final_margin
                .saturating_mul(2)
                .saturating_add(SINGLESTEP_TIMEOUT_RCBS);
        // The cancellation point uses the potential first runway even when
        // staging is disabled. Environment choices about physical transport
        // must not change which ignored stops keep the same Tool request.
        let potential_first_margin = if distance_allows_staging {
            final_margin
                .saturating_mul(8)
                .max(ticks.div_ceil(32))
                .min(ticks / 2)
        } else {
            final_margin
        };
        let staged = ordinary && config.skid_latency_budget_ns() != 0 && distance_allows_staging;
        let first_margin = if staged {
            potential_first_margin
        } else {
            final_margin
        };
        Some(RetainedComputeGuard {
            first_margin,
            final_margin,
            keep_margin: config
                .keep_margin()
                .max(potential_first_margin.saturating_add(SINGLESTEP_TIMEOUT_RCBS)),
            staged,
        })
    }
}

/// Opt-in counter instrumentation, not a timer policy. Grouping changes PMU
/// scheduling, so a run with this enabled is a diagnostic population of its
/// own. A disappearing failure does not establish why an ungrouped run failed.
fn counter_sample_layout() -> CounterSampleLayout {
    static LAYOUT: OnceLock<CounterSampleLayout> = OnceLock::new();
    *LAYOUT.get_or_init(|| match std::env::var("REVERIE_GROUPED_TIMER_SAMPLES") {
        Err(std::env::VarError::NotPresent) => CounterSampleLayout::Off,
        Ok(value) => CounterSampleLayout::from_selector(&value),
        Err(_) => panic!("grouped-timer-diagnostic-invalid-selection: non-Unicode value"),
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CounterSampleLayout {
    Off,
    /// The sampler is a member of the original continuous counter's group.
    Paired,
    /// The sampler remains a separate pinned leader and samples only itself.
    Independent,
}

impl CounterSampleLayout {
    fn from_selector(value: &str) -> Self {
        match value {
            "0" | "off" => Self::Off,
            "1" | "paired" => Self::Paired,
            "independent" => Self::Independent,
            _ => panic!(
                "grouped-timer-diagnostic-invalid-selection: expected 0/off, 1/paired or independent"
            ),
        }
    }

    fn members(self) -> usize {
        match self {
            Self::Off => 0,
            Self::Paired => 2,
            Self::Independent => 1,
        }
    }
}

#[derive(Debug)]
struct GroupedTimerProbe {
    layout: CounterSampleLayout,
    clock_id: u64,
    sampler_id: u64,
    programming: u64,
    start: Option<u64>,
    period: Option<u64>,
    sampler_origin: Option<u64>,
    observed_samples: u64,
}

/// The lazy-initialized part of a `Timer` that holds the functionality.
#[derive(Debug)]
struct TimerImpl {
    /// A non-resetting counter functioning as a thread-local clock.
    clock: PerfCounter,

    /// A separate counter used to generate signals for timer events
    timer: PerfCounter,

    /// Explicit diagnostic only. Paired samples read the original continuous
    /// counter in the kernel; independent samples read only the sampler.
    /// No sampled or inferred value replaces the Tool's clock or target.
    grouped_probe: Option<GroupedTimerProbe>,

    /// Explicit selection only. The separate continuous clock never uses
    /// remove_on_exec. Retired cookies catch late old-generation reports.
    synchronous_perf: Option<SyncPerfIdentity>,
    retired_perf_cookies: Vec<u64>,

    /// Information about the active timer event, including expected counter
    /// values.
    event: ActiveEvent,

    /// The cancellation status of the active timer event.
    timer_status: EventStatus,

    /// Whether or not the active timer event requires an artificial signal
    send_artificial_signal: bool,

    /// A successful controller tgkill has not yet been consumed at a signal
    /// stop. Standard signals coalesce, so this is ownership of a possible
    /// queued signal, not a count. Logical cancellation, disable and exec do
    /// not flush kernel queues and must not clear this record.
    artificial_signal_sent: bool,

    /// The sample period `timer` was last programmed with after a reset,
    /// while that programming may still be enabled. A count at or beyond it
    /// shows that the programming has passed its period, not that an
    /// overflow notification exists.
    overflow_period: Option<u64>,

    /// Whether the kernel has recorded an overflow whose notification has not
    /// been consumed. Records survive reprogramming.
    overflow_recorded: bool,

    /// Whether the kernel has recorded an overflow since `timer` was last
    /// programmed. Consuming notifications does not clear it.
    programming_overflowed: bool,

    /// Overflows of the current programming that the kernel has recorded and
    /// whose notification no stop has yet taken. The kernel writes an
    /// overflow's record before it queues the notification, so a notification
    /// of this counter's own is one of these; one beyond them is not the
    /// kernel's (see [`TimerImpl::own_notification_during_steps`]). Collecting
    /// records adds to it, each notification of the timer's own that a stop
    /// takes uses one up, and it starts again from zero at every programming
    /// and once an event's steps reach their target, so that what one
    /// programming recorded cannot account for a signal after it.
    unnotified_overflows: u64,

    /// The clock at which the programming of the active event's latest
    /// successful request (or second stage) overflows `timer`, or `None` if
    /// it programmed no overflow, as for an artificial notification or a
    /// held initial-command request. The request sets it once
    /// `prepare_notification` succeeds, from the clock it reads with the
    /// thread stopped; a request that fails leaves the active event, and
    /// this, as they were. Unlike `overflow_period`, it outlives the
    /// programming, so that a skid overshoot of its event, found once
    /// stepping has disabled `timer`, can say where the overflow was due
    /// (see [`reverie::SkidOvershootDetail`]).
    overflow_point: Option<u64>,

    /// How many RCBs short of the active precise event's target its latest
    /// programming put the notification, or, for a halved programming, its
    /// last one (see [`PmuConfig::halves`]): the first stage margin while a
    /// staged event's first stage is programmed, and at most that. Retained
    /// compute transport uses its request's conservative margins instead of
    /// the default [`PmuConfig::stages`] margins.
    event_margin: u64,

    /// Fixed for this task before its first Tool request; off-mode is Default.
    transport_policy: PreciseTransportPolicy,

    /// The current precise Tool request's immutable transport guard. Backend
    /// rearming preserves it; a successful new Tool request replaces it.
    retained_request_guard: Option<RetainedComputeGuard>,

    /// The programming of the active precise event's first stage, if it is
    /// staged, programmed whole, and that programming's notification has not
    /// been delivered. A halved first stage is in `halved`.
    first_stage: Option<FirstStage>,

    /// The active precise event's notification, if it is programmed halfway
    /// and has not been delivered.
    halved: Option<HalvedStage>,
    /// Decoded block bounds by code address (see [`BlockBounds`]).
    #[cfg(target_arch = "x86_64")]
    block_bounds: BlockBounds,
    /// Whether this thread's steps toward precise targets are single steps
    /// only: a branch run's counter check failed, or its hardware breakpoints
    /// could not be used (see [`TimerImpl::branch_run`]).
    #[cfg(target_arch = "aarch64")]
    branch_runs_off: bool,

    initial_command: InitialCommand,

    /// Requests made before the first post-exec callback have no physical
    /// notification. Taking this record retires each request once.
    held_initial_event: Option<ActiveEvent>,

    /// The single steps toward the active event that a stop other than a
    /// step's report has interrupted, until that stop is observed.
    interrupted: Option<Interruption>,

    /// What observing the latest stop did to the active event, until the stop
    /// is disregarded or settled, or the event is requested or cancelled.
    observed: Option<ObservedStop>,

    /// A live notification of the active event has been taken at an injected
    /// syscall, and the event has not yet been handed on to be delivered.
    notification_taken: bool,

    /// The delivery point of the active event that the latest disregarded
    /// stop found already reached. No stop has decided the event since, so
    /// the thread's exit records it (see [`TimerImpl::settle_at_exit`]).
    disregarded_missed: Option<MissedTarget>,

    /// The programming the active event's request made, if it programmed a
    /// notification while kept programmings are checked (see
    /// [`KEPT_PROGRAMMING_CHECKS`]).
    armed_programming: Option<ArmedProgramming>,

    /// The programming, as in `armed_programming`, of the event that the
    /// latest disregarded stop kept, until
    /// [`TimerImpl::check_kept_programming`] checks it.
    kept_programming: Option<ArmedProgramming>,

    /// The programming, as in `armed_programming`, of the event that a
    /// disregarded stop kept and found unchanged, until
    /// [`TimerImpl::recheck_kept_programming`] checks it again at the
    /// thread's next stop.
    resumed_programming: Option<ArmedProgramming>,

    /// Every check of a kept event's programming this timer made.
    #[cfg(test)]
    kept_programming_log: Vec<KeptProgramming>,

    #[cfg(test)]
    fail_next_notification: Option<Errno>,

    /// This request's one allowed stop was counted as a
    /// [`HostTimedTimerEvents::preempted_overflow`] before its signal
    /// stop could be told apart from another stop; handling the signal takes
    /// the count back.
    #[cfg(test)]
    preempted_overflow_counted: bool,

    /// Pid (tgid) of the monitored thread
    guest_pid: Pid,

    /// Tid of the monitored thread
    guest_tid: Tid,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum InitialCommand {
    WaitingForExec,
    InitializingExec,
    Ordinary,
}

/// Tracks cancellation status of a timer event in response to other reverie
/// events.
///
/// Whenever a reverie event occurs, this should tick "forward" once. If the
/// timer signal is first to occur, then the cancellation will be pending, and
/// the event will fire. If instead some other event occured, the tick will
/// result in `Cancelled` and the event will not fire.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum EventStatus {
    Scheduled,
    Armed,
    Cancelled,
}

/// How far the single steps toward a precise event had come when a stop other
/// than a step's report ended them.
#[derive(Debug, Copy, Clone)]
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
enum Interruption {
    At(InterruptedSteps),
    /// The step's cleanup failed, so what it ran is unknown.
    Lost,
}

/// A precise event that a reported `rt_sigreturn` found undelivered (see
/// [`Timer::disregard_sigreturn_stop`]).
#[derive(Debug, Copy, Clone)]
struct UndeliveredEvent {
    clock_target: u64,
    offset: u64,
    /// It was Scheduled before the stop, not Armed with steps under way.
    scheduled: bool,
}

/// The timer's state before it observed a stop.
#[derive(Debug, Clone)]
struct ObservedStop {
    before: EventStatus,
    interrupted: Option<Interruption>,
    /// The delivery point of the scheduled precise event that the stop found
    /// already reached, recorded as a skid overshoot unless the stop is
    /// disregarded.
    missed: Option<MissedTarget>,
    /// The stop counted a [`HostTimedTimerEvents::preempted_overflow`].
    #[cfg(test)]
    preempted_overflow_counted: bool,
}

/// A precise event whose delivery point a stop found already reached.
#[derive(Debug, Clone)]
struct MissedTarget {
    clock: u64,
    clock_target: u64,
    offset: u64,
    stop: String,
    /// Whether the event's own PMU notification was already queued for the
    /// thread when the stop decided the event: the kernel had recorded an
    /// overflow of the current programming whose notification nothing had
    /// consumed, and the thread's pending signals, where they were read,
    /// held it. The notification was then not lost but held back: by the
    /// guest's signal mask, or, with the signal unblocked, by an overflow
    /// interrupt late enough that the stop's own signal was queued too and
    /// dequeued first, as a lower-numbered signal is. `false` without
    /// overflow records, where a queued notification cannot be told from a
    /// lost one.
    notification_queued: bool,
    /// What the overflow records showed when the stop found the delivery
    /// point reached.
    evidence: OverflowEvidence,
}

/// What [`TimerImpl::overflow_evidence`] found of the latest programming at
/// a skid overshoot: the fields of [`reverie::SkidOvershootDetail`] that the
/// overflow records give.
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
struct OverflowEvidence {
    overflow_point: Option<u64>,
    overflow_recorded: Option<bool>,
    sample_age_ns: Option<u64>,
}

impl OverflowEvidence {
    fn detail(
        self,
        tid: Tid,
        kind: SkidOvershootKind,
        rcb_actual: u64,
        rcb_target: u64,
    ) -> SkidOvershootDetail {
        SkidOvershootDetail {
            tid,
            kind,
            rcb_target,
            rcb_actual,
            overflow_point: self.overflow_point,
            overflow_recorded: self.overflow_recorded,
            sample_age_ns: self.sample_age_ns,
        }
    }
}

/// An overflow notification of this thread's timer, taken at an injected
/// syscall. See [`Timer::take_overflow_signal`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum OwnNotification {
    /// The notification of the active event, which no stop has decided.
    Live,
    /// A notification that nothing is left to deliver.
    Late,
}

/// Single steps toward a precise timer event that a stop interrupted, which
/// continue from where they stopped. See [`Timer::disregard_stop`].
#[derive(Debug, Copy, Clone)]
pub(crate) struct InterruptedSteps {
    steps: ClockCounter,
    target_instr: u64,
}

/// What of the active timer event a disregarded stop leaves for
/// [`Timer::continue_stepping`] to finish. See [`Timer::disregard_stop`].
#[derive(Debug, Copy, Clone)]
pub(crate) enum Unfinished {
    /// The single steps toward the event that the stop interrupted.
    Steps(InterruptedSteps),
    /// The whole event, whose PMU notification the kernel lost before the
    /// stop.
    Notification,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum ActiveEvent {
    Precise {
        /// Expected clock value when event fires.
        clock_target: u64,
        /// Instruction offset from clock target
        offset: u64,
    },
    Imprecise {
        /// Expected minimum clock value when event fires.
        clock_min: u64,
    },
    RetainedImprecise {
        /// Same lower-bound semantics, with a real-overflow polling backstop.
        clock_min: u64,
    },
}

impl ActiveEvent {
    /// Given the current clock, determine if another event is required to get the
    /// clock to its expected state. A precise event needs one if more than
    /// `max_single_step_count` steps remain.
    fn reschedule_if_spurious_wakeup(
        &self,
        curr_clock: u64,
        max_single_step_count: u64,
    ) -> Option<TimerEventRequest> {
        match self {
            ActiveEvent::Precise {
                clock_target,
                offset,
            } => {
                if clock_target.saturating_sub(curr_clock) > max_single_step_count {
                    // The same event, its instruction offset included:
                    // without the offset it would be delivered at the target
                    // branch.
                    let rcbs = *clock_target - curr_clock;
                    Some(match *offset {
                        0 => TimerEventRequest::Precise(rcbs),
                        offset => TimerEventRequest::PreciseInstruction(rcbs, offset),
                    })
                } else {
                    None
                }
            }
            ActiveEvent::Imprecise { clock_min } => {
                if *clock_min > curr_clock {
                    Some(TimerEventRequest::Imprecise(*clock_min - curr_clock))
                } else {
                    None
                }
            }
            ActiveEvent::RetainedImprecise { clock_min } => (*clock_min > curr_clock)
                .then(|| TimerEventRequest::RetainedImprecise(*clock_min - curr_clock)),
        }
    }
}

impl EventStatus {
    pub fn next(self) -> Self {
        match self {
            EventStatus::Scheduled => EventStatus::Armed,
            EventStatus::Armed => EventStatus::Cancelled,
            EventStatus::Cancelled => EventStatus::Cancelled,
        }
    }

    pub fn tick(&mut self) {
        *self = self.next()
    }
}

/// This ClockCounter represents a pair in a form of (rcb, instr) that gets increased
/// while single-stepping to reach target (target_rcb, target_instr)
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
struct ClockCounter {
    rcbs: u64,
    instr: u64,
    target_rcb: u64,
}

impl std::fmt::Display for ClockCounter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "rcb: {}, instr: {}", self.rcbs, self.instr)
    }
}

impl ClockCounter {
    pub fn new(rcb: u64, instr: u64, target_rcb: u64) -> Self {
        Self {
            rcbs: rcb,
            instr,
            target_rcb,
        }
    }

    /// This method counts instructions & rcbs together in an attempt to reach target_rcb
    ///
    /// With each attempt we either increment rcb or instruction counter based on the read clock value.
    /// If we reach target_rcb we no longer increase rcb counter and allow to meet at the target instruction counter
    pub fn single_step_with_clock(&mut self, rcbs: u64) {
        match (self.rcbs.cmp(&self.target_rcb), self.rcbs.cmp(&rcbs)) {
            (Less, Less) => {
                self.instr = 0;
                self.rcbs = rcbs;
            }

            (Less | Equal, Equal) => {
                self.instr += 1;
            }

            (Equal, Less) => {
                self.instr += 1;
            }

            (_, Greater) => panic!(
                "current counter rcb value {} is greater than privided rcb value {}",
                self.rcbs, rcbs
            ),
            (Greater, _) => panic!(
                "current counter rcb value {} is greater than target rcb value {}",
                self.rcbs, self.target_rcb
            ),
        }
    }

    /// Brings the counter to `rcbs`, the clock now, after the guest ran one
    /// instruction outside the steps: gdb's step over a breakpoint that a
    /// step ran into. The interrupted step counted the breakpoint's `int3`
    /// as an instruction, which then stands for the instruction it
    /// replaced. So only a conditional branch the replaced instruction
    /// retired short of the target is counted, as a step counts it
    /// (`single_step_with_clock`); at the target the counter holds its
    /// count and counts instructions, the `int3` among them. A clock that
    /// has not moved changes nothing, as for every stop where the guest ran
    /// nothing outside the steps. Where the breakpoint was removed instead
    /// of stepped over (by gdb, or by Reverie in a process gdb does not
    /// follow), the replaced instruction has not run yet and is counted
    /// twice, so an instruction offset past the target, which no in-tree
    /// Tool requests, lands one instruction early.
    fn catch_up(&mut self, rcbs: u64) {
        if self.rcbs < self.target_rcb && rcbs > self.rcbs {
            self.single_step_with_clock(rcbs);
        }
    }

    /// If a counter behind a given (rcb, instr) pair.
    ///
    /// Note: this is not always comparable. [None] will be returned in this case
    fn is_behind(&self, rcbs: u64, instr: u64) -> Option<bool> {
        match self.target_rcb.cmp(&rcbs) {
            Less => None,
            Greater | Equal => match self.rcbs.cmp(&rcbs) {
                Less => Some(true),
                Equal => Some(self.instr < instr),
                Greater => Some(false),
            },
        }
    }

    fn rcbs(&self) -> u64 {
        self.rcbs
    }
}

/// Where the guest stands in the controller's PID namespaces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GuestPidNamespace {
    /// The guest shares the controller's PID namespace.
    Same,
    /// The guest is in a descendant of the controller's PID namespace.
    Descendant,
    /// The kernel has no PID namespaces, so both are in its only one.
    Single,
}

/// Whether a marker `SI_TKILL` whose sender reads as `sender` came from the
/// controller `controller`. Linux reports a sender from an ancestor PID
/// namespace as 0, so with the guest in a descendant namespace only 0 matches.
fn sent_by_controller(
    sender: libc::pid_t,
    controller: libc::pid_t,
    guest: GuestPidNamespace,
) -> bool {
    match guest {
        GuestPidNamespace::Descendant => sender == 0,
        GuestPidNamespace::Same | GuestPidNamespace::Single => sender == controller,
    }
}

/// The PID namespace that `ns_dir`, a `/proc/<task>/ns` directory, names, or
/// `None` on a kernel without PID namespaces: there the directory lists `mnt`,
/// as it always does, but no `pid` (`ns_entries`, fs/proc/namespaces.c). Any
/// other failure, such as a procfs in which this task has no PID, keeps the
/// error of the `pid` lookup.
fn pid_namespace_of(ns_dir: &std::path::Path) -> nix::Result<Option<nix::sys::stat::FileStat>> {
    match nix::sys::stat::stat(&ns_dir.join("pid")) {
        Ok(namespace) => Ok(Some(namespace)),
        Err(nix::errno::Errno::ENOENT) => nix::sys::stat::stat(&ns_dir.join("mnt"))
            .map(|_| None)
            .map_err(|_| nix::errno::Errno::ENOENT),
        Err(error) => Err(error),
    }
}

impl TimerImpl {
    fn check_synchronous_task(&self, task: &Stopped) -> Result<(), SyncPerfTimerError> {
        Self::check_stopped_synchronous_task(task, self.guest_tid)
    }

    fn check_stopped_synchronous_task(task: &Stopped, tid: Tid) -> Result<(), SyncPerfTimerError> {
        if task.pid().as_raw() != tid.as_raw() {
            return Err(SyncPerfTimerError::WrongTask {
                expected: tid.as_raw(),
                actual: task.pid().as_raw(),
            });
        }
        // GETSIGMASK can name a saved mask while pselect/ppoll/sigsuspend's
        // temporary mask still governs delivery. Both must leave SIGTRAP
        // unblocked before the selected synchronous transport can run.
        let restored = task.getsigmask()?;
        let effective = crate::task::blocked_signal_mask(task.pid())
            .map_err(|error| crate::task::dead_or(task, error))?;
        if (restored | effective) & signal_bit(Signal::SIGTRAP) != 0 {
            return Err(SyncPerfTimerError::BlockedSigtrap);
        }
        Ok(())
    }

    fn owns_synchronous_perf_siginfo(
        &self,
        signal: &libc::siginfo_t,
    ) -> Result<bool, SyncPerfTimerError> {
        let Some(identity) = self.synchronous_perf else {
            return Ok(false);
        };
        if signal.si_signo == libc::SIGTRAP
            && signal.si_code == PERF_TRAP_CODE
            && signal.si_errno == 0
        {
            let perf = perf_signal_info(signal);
            if perf.event_type == RAW_PERF_TYPE && self.retired_perf_cookies.contains(&perf.data) {
                return Err(SyncPerfTimerError::RetiredNotification);
            }
        }
        identity.matches(signal)
    }

    fn replace_sampling(
        &mut self,
        task: &Stopped,
        pid: Pid,
        tid: Tid,
        after_exec: bool,
    ) -> Result<(), SyncPerfTimerError> {
        Self::check_stopped_synchronous_task(task, tid)?;
        if OVERFLOW_RECORDS_DISABLED.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(SyncPerfTimerError::MissingRecords);
        }
        let identity = SyncPerfIdentity::allocate()?;
        // An actual exec already removed the old synchronous event. Do not
        // issue an ioctl against that detached event. Initial selection still
        // disables its old fasync sampling event before replacing it.
        if !after_exec {
            self.timer.disable()?;
        }
        self.schedule_cancellation();
        self.send_artificial_signal = false;
        self.held_initial_event = None;
        let evt = try_get_pmu_config()
            .ok_or(SyncPerfTimerError::Unavailable)?
            .rcb_event();
        if !matches!(evt, Event::Raw(_)) {
            return Err(SyncPerfTimerError::UnsupportedEvent);
        }
        let mut builder = Builder::new(tid.as_raw(), -1);
        builder
            .sample_period(PerfCounter::DISABLE_SAMPLE_PERIOD)
            .event(evt)
            .sample_time(true)
            .synchronous_sigtrap(identity.cookie);
        if has_precise_ip() {
            builder.precise_ip(1);
        }
        // Explicit selection has no attr, sample-time or ring fallback.
        // A failed construction leaves the old request cancelled and the
        // caller fails the run before any more guest execution.
        let mut replacement = if let Some(probe) = &self.grouped_probe {
            builder.monotonic_clock(true).sample_group_read();
            match probe.layout {
                CounterSampleLayout::Paired => builder.create_in_group(&self.clock)?,
                CounterSampleLayout::Independent => builder.create()?,
                CounterSampleLayout::Off => unreachable!("disabled diagnostic has no probe"),
            }
        } else {
            builder.create()?
        };
        replacement.map_sample_records()?;
        if !replacement.has_sample_records() {
            return Err(SyncPerfTimerError::MissingRecords);
        }
        replacement.reset()?;
        if let Some(old) = self.synchronous_perf {
            self.retired_perf_cookies.push(old.cookie);
        }
        self.timer = replacement;
        if let Some(probe) = &mut self.grouped_probe {
            probe.sampler_id = self.timer.id()?;
            probe.start = None;
            probe.period = None;
            probe.sampler_origin = None;
        }
        self.synchronous_perf = Some(identity);
        self.guest_pid = pid;
        self.guest_tid = tid;
        self.overflow_period = None;
        self.overflow_recorded = false;
        self.programming_overflowed = false;
        self.unnotified_overflows = 0;
        self.overflow_point = None;
        self.retained_request_guard = None;
        self.first_stage = None;
        self.halved = None;
        self.armed_programming = None;
        // self.clock and artificial_signal_sent deliberately survive. A
        // counter replacement does not reset guest history or flush signals.
        Ok(())
    }

    pub fn new(guest_pid: Pid, guest_tid: Tid, initial_command: bool) -> Result<Self, Errno> {
        Self::new_with_sample_layout(
            guest_pid,
            guest_tid,
            initial_command,
            counter_sample_layout(),
        )
    }

    fn new_with_sample_layout(
        guest_pid: Pid,
        guest_tid: Tid,
        initial_command: bool,
        layout: CounterSampleLayout,
    ) -> Result<Self, Errno> {
        // A CPU with no profile has no event to count; refuse it as the
        // in-guest clock does, rather than panic in the tracer.
        let evt = try_get_pmu_config().ok_or(Errno::ENODEV)?.rcb_event();

        // A diagnostic group must choose the clock's domain at original
        // construction. Never reopen or reset an already-counting clock to
        // attach the sampler. Ordinary construction keeps its original order.
        let grouped_clock = (layout == CounterSampleLayout::Paired)
            .then(|| Self::create_clock(guest_tid, evt, initial_command, true))
            .transpose()?;

        // measure the target tid irrespective of CPU
        let mut builder = Builder::new(guest_tid.as_raw(), -1);
        builder
            .sample_period(PerfCounter::DISABLE_SAMPLE_PERIOD)
            .event(evt);

        if has_precise_ip() {
            // set precise_ip to lowest value to enable PEBS (TODO: AMD?)
            builder.precise_ip(1);
        }

        // The time of the first stage's overflow measures the guest's branch
        // rate for a staged precise event (see `PmuConfig::stages`).
        crate::perf::check_for_pmu_bugs();
        builder.sample_time(true);
        let mut timer = if let Some(clock) = &grouped_clock {
            builder.monotonic_clock(true).sample_group_read();
            // The selected diagnostic has no format or grouping fallback.
            builder.create_in_group(clock)?
        } else if layout == CounterSampleLayout::Independent {
            // Preserve the original independent event ordering, group_fd=-1
            // and pinned sampler. The one-member READ format changes only
            // what the diagnostic records, with no format fallback.
            builder.sample_group_read().create()?
        } else {
            match builder.create() {
                Ok(timer) => timer,
                Err(errno) => {
                    // A failure of the counter itself fails again here.
                    let timer = builder.sample_time(false).create()?;
                    static WARNED: std::sync::Once = std::sync::Once::new();
                    WARNED.call_once(|| {
                    warn!(
                        %errno,
                        "Could not record timer overflow times; the second stage of a staged precise timer event takes the skid margin"
                    )
                });
                    timer
                }
            }
        };
        timer.set_signal_delivery(guest_tid, MARKER_SIGNAL)?;
        timer.reset()?;
        let clock = match grouped_clock {
            Some(clock) => clock,
            None => Self::create_clock(guest_tid, evt, initial_command, false)?,
        };
        // Mapped after the clock, so that it never takes this thread's clock
        // page.
        if layout != CounterSampleLayout::Off {
            if OVERFLOW_RECORDS_DISABLED.load(std::sync::atomic::Ordering::Relaxed)
                || kernel_is_preempt_rt()
            {
                return Err(Errno::EOPNOTSUPP);
            }
            timer.map_sample_records()?;
        } else if OVERFLOW_RECORDS_DISABLED.load(std::sync::atomic::Ordering::Relaxed) {
            debug!("Timer overflow records disabled for a test");
        } else if kernel_is_preempt_rt() {
            // PREEMPT_RT sends the notification from a kernel thread some time
            // after the record is written, so a record does not show that the
            // notification is pending.
            static WARNED: std::sync::Once = std::sync::Once::new();
            WARNED.call_once(|| {
                warn!(
                    "PREEMPT_RT kernel; timer signals at injected syscalls, late or not, will be delivered to the guest, and a stop without a Tool callback within the keep margin of a precise timer event's target cancels the event (https://github.com/rrnewton/reverie/issues/747)"
                )
            });
        } else if let Err(errno) = timer.map_sample_records() {
            static WARNED: std::sync::Once = std::sync::Once::new();
            WARNED.call_once(|| {
                warn!(
                    %errno,
                    "Could not map timer overflow records; timer signals at injected syscalls, late or not, will be delivered to the guest, and a stop without a Tool callback within the keep margin of a precise timer event's target cancels the event (https://github.com/rrnewton/reverie/issues/747)"
                )
            });
        }
        clock.reset()?;
        if !initial_command {
            clock.enable()?;
        }

        let grouped_probe = if layout != CounterSampleLayout::Off {
            Some(GroupedTimerProbe {
                layout,
                clock_id: clock.id()?,
                sampler_id: timer.id()?,
                programming: 0,
                start: None,
                period: None,
                sampler_origin: None,
                observed_samples: 0,
            })
        } else {
            None
        };
        Ok(Self {
            timer,
            clock,
            grouped_probe,
            synchronous_perf: None,
            retired_perf_cookies: Vec::new(),
            event: ActiveEvent::Precise {
                clock_target: 0,
                offset: 0,
            },
            timer_status: EventStatus::Cancelled,
            send_artificial_signal: false,
            artificial_signal_sent: false,
            overflow_period: None,
            overflow_recorded: false,
            programming_overflowed: false,
            unnotified_overflows: 0,
            overflow_point: None,
            event_margin: get_pmu_config().skid_margin(),
            transport_policy: PreciseTransportPolicy::Default,
            retained_request_guard: None,
            first_stage: None,
            halved: None,
            #[cfg(target_arch = "x86_64")]
            block_bounds: BlockBounds::default(),
            #[cfg(target_arch = "aarch64")]
            branch_runs_off: false,
            initial_command: if initial_command {
                InitialCommand::WaitingForExec
            } else {
                InitialCommand::Ordinary
            },
            held_initial_event: None,
            interrupted: None,
            observed: None,
            notification_taken: false,
            disregarded_missed: None,
            armed_programming: None,
            kept_programming: None,
            resumed_programming: None,
            #[cfg(test)]
            kept_programming_log: Vec::new(),
            #[cfg(test)]
            fail_next_notification: None,
            #[cfg(test)]
            preempted_overflow_counted: false,
            guest_pid,
            guest_tid,
        })
    }

    fn create_clock(
        guest_tid: Tid,
        evt: Event,
        initial_command: bool,
        monotonic_clock: bool,
    ) -> Result<PerfCounter, Errno> {
        let mut clock_builder = Builder::new(guest_tid.as_raw(), -1);
        clock_builder
            // counting event
            .sample_period(0)
            .event(evt)
            .fast_reads(true);
        if monotonic_clock {
            clock_builder.monotonic_clock(true);
        }
        if initial_command {
            clock_builder.enable_on_exec();
        }
        // Each thread locks up to three pages of perf buffer: the clock's
        // fast-read page and the timer's metadata and record pages. The kernel
        // charges them to a per-user budget of `perf_event_mlock_kb` per online
        // CPU, then to RLIMIT_MEMLOCK. The record pages make that budget run out
        // three times as soon, so a clock that cannot map its page falls back to
        // read(2), which returns the same count.
        match clock_builder.create() {
            Ok(clock) => Ok(clock),
            Err(errno) => {
                // A failure of the counter itself fails again here.
                let clock = clock_builder.fast_reads(false).create()?;
                static WARNED: std::sync::Once = std::sync::Once::new();
                WARNED.call_once(|| {
                    warn!(
                        %errno,
                        "Could not map a clock for fast reads; reading clocks with read(2)"
                    )
                });
                Ok(clock)
            }
        }
    }

    /// Logs the just-armed event's absolute target and programming at
    /// debug level, so an offline join can reconstruct the arm without
    /// inferring it from a later notification (which a short stop may
    /// cancel before it ever fires).
    fn debug_armed(&self, stage: &'static str, margin: u64) {
        let (target, offset) = match self.event {
            ActiveEvent::Precise {
                clock_target,
                offset,
            } => (clock_target, offset),
            ActiveEvent::Imprecise { clock_min } | ActiveEvent::RetainedImprecise { clock_min } => {
                (clock_min, 0)
            }
        };
        debug!(
            guest_tid = self.guest_tid.as_raw(),
            target,
            offset,
            margin,
            stage,
            halved = self.halved.is_some(),
            overflow_period = ?self.overflow_period,
            overflow_point = ?self.overflow_point,
            status = ?self.timer_status,
            "timer event armed"
        );
    }

    pub fn request_event(&mut self, evt: TimerEventRequest) -> Result<(), Errno> {
        let guard = match evt {
            TimerEventRequest::Precise(ticks) | TimerEventRequest::PreciseInstruction(ticks, _) => {
                self.transport_policy.request_guard(
                    get_pmu_config(),
                    ticks,
                    self.initial_command == InitialCommand::Ordinary,
                )
            }
            TimerEventRequest::Imprecise(_) | TimerEventRequest::RetainedImprecise(_) => None,
        };
        self.request_event_with_guard(evt, guard)
    }

    fn request_event_with_guard(
        &mut self,
        evt: TimerEventRequest,
        guard: Option<RetainedComputeGuard>,
    ) -> Result<(), Errno> {
        let config = get_pmu_config();
        let (delivery, margin, staged) = match evt {
            TimerEventRequest::Precise(ticks) | TimerEventRequest::PreciseInstruction(ticks, _) => {
                if let Some(guard) = guard {
                    // A backend rearm may be closer than the original first
                    // runway; it uses the final runway, with the same target
                    // and the original keep point.
                    let staged = guard.staged
                        && self.initial_command == InitialCommand::Ordinary
                        && ticks > guard.first_margin.saturating_add(SINGLESTEP_TIMEOUT_RCBS);
                    (
                        ticks,
                        if staged {
                            guard.first_margin
                        } else {
                            guard.final_margin
                        },
                        staged,
                    )
                } else {
                    let staged =
                        self.initial_command == InitialCommand::Ordinary && config.stages(ticks);
                    (
                        ticks,
                        if staged {
                            config.first_stage_margin()
                        } else {
                            config.skid_margin()
                        },
                        staged,
                    )
                }
            }
            TimerEventRequest::Imprecise(ticks) | TimerEventRequest::RetainedImprecise(ticks) => {
                (ticks, 0, false)
            }
        };
        let notification = delivery.saturating_sub(margin);
        if delivery == 0 {
            return Err(Errno::EINVAL); // bail before setting timer
        }
        #[cfg(test)]
        {
            self.preempted_overflow_counted = false;
        }
        self.recheck_kept_programming();
        self.armed_programming = None;
        self.first_stage = None;
        self.halved = None;
        let stage = match evt {
            TimerEventRequest::Imprecise(_) | TimerEventRequest::RetainedImprecise(_) => {
                "imprecise"
            }
            _ if staged => "first",
            _ => "whole",
        };
        if self.initial_command != InitialCommand::Ordinary {
            self.event_margin = margin;
            self.overflow_point = None;
            self.event = Self::event_at(evt, self.read_clock() + delivery);
            self.retained_request_guard = guard;
            self.held_initial_event = Some(self.event);
            self.set_status(EventStatus::Scheduled);
            debug_assert!(!self.send_artificial_signal);
            self.debug_armed(stage, margin);
            return Ok(());
        }
        match evt {
            TimerEventRequest::RetainedImprecise(_) => {
                // An artificial kick can arrive before any instruction runs
                // and rearm itself forever: an imprecise poll has no precision
                // stepper to make progress. Program a real overflow instead.
                // Only its placement changes; delivery below still retains
                // the exact requested minimum and the full continuous count.
                self.prepare_notification(notification.max(SINGLESTEP_TIMEOUT_RCBS + 1))?;
            }
            TimerEventRequest::Imprecise(_) => self.prepare_notification(notification)?,
            _ => self.program_notification(notification, margin, staged)?,
        }
        self.event_margin = margin;
        // The thread is stopped, so the clock is the programming's.
        let clock = self.read_clock();
        self.overflow_point = self.overflow_period.map(|period| clock + period);
        self.event = Self::event_at(evt, clock + delivery);
        self.retained_request_guard = guard;
        self.set_status(EventStatus::Scheduled);
        if kept_programming_checks() {
            self.armed_programming = self.overflow_point.map(|overflow_point| ArmedProgramming {
                overflow_point,
                programmings: self.timer.programmings(),
            });
        }
        self.debug_armed(stage, margin);
        Ok(())
    }

    /// Re-arms the active precise event, staged and found at `clock` by its
    /// first stage's notification, at its second stage, if `clock` is short
    /// of the target by more than the second stage margin plus an artificial
    /// notification's steps (see [`PmuConfig::stages`]). `sample_time` is the
    /// time of the latest overflow whose sample record was read. Returns
    /// whether it re-armed the event.
    ///
    /// Only the programming changes: the event, its target and offset, is
    /// the one requested.
    fn rearm_second_stage(
        &mut self,
        first_stage: FirstStage,
        clock: u64,
        sample_time: Option<u64>,
    ) -> Result<bool, Errno> {
        let ActiveEvent::Precise { clock_target, .. } = self.event else {
            return Ok(false);
        };
        let config = get_pmu_config();
        // A sample from before the programming is an earlier one's.
        let elapsed_ns = sample_time
            .filter(|&time| time > first_stage.programmed_ns)
            .map(|time| time - first_stage.programmed_ns);
        let rcbs = clock.saturating_sub(first_stage.programmed_clock);
        let margin = self.retained_request_guard.map_or_else(
            || config.second_stage_margin(rcbs, elapsed_ns),
            |guard| guard.final_margin,
        );
        let remaining = clock_target.saturating_sub(clock);
        debug!(
            rcbs,
            ?elapsed_ns,
            margin,
            remaining,
            "Second stage of a staged precise timer event"
        );
        if remaining <= margin.saturating_add(SINGLESTEP_TIMEOUT_RCBS) {
            return Ok(false);
        }
        self.rearm(clock, remaining, margin, false)?;
        SECOND_STAGES_ARMED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(true)
    }

    /// Programs the active precise event, stopped at `clock` with `remaining`
    /// RCBs to its target, again: its notification `margin` short of the
    /// target (see [`Self::program_notification`]). Only the programming
    /// changes: the event, its target and offset, is the one requested.
    fn rearm(
        &mut self,
        clock: u64,
        remaining: u64,
        margin: u64,
        first_stage: bool,
    ) -> Result<(), Errno> {
        #[cfg(test)]
        {
            self.preempted_overflow_counted = false;
        }
        self.recheck_kept_programming();
        self.armed_programming = None;
        self.program_notification(remaining - margin, margin, first_stage)?;
        self.overflow_point = self.overflow_period.map(|period| clock + period);
        self.event_margin = margin;
        self.set_status(EventStatus::Scheduled);
        if kept_programming_checks() {
            self.armed_programming = self.overflow_point.map(|overflow_point| ArmedProgramming {
                overflow_point,
                programmings: self.timer.programmings(),
            });
        }
        self.debug_armed(if first_stage { "first" } else { "rearm" }, margin);
        Ok(())
    }

    /// Programs the active precise event's notification `notification` RCBs
    /// ahead, `margin` short of its target, or halfway there (see
    /// [`PmuConfig::halves`]), whose stop programs the rest
    /// ([`Self::rearm_halved`]). A staged event's `first_stage` is recorded
    /// for the measurement of its second stage (see
    /// [`Self::rearm_second_stage`]).
    fn program_notification(
        &mut self,
        notification: u64,
        margin: u64,
        first_stage: bool,
    ) -> Result<(), Errno> {
        let halve = halves(notification, margin);
        self.prepare_notification(if halve {
            notification / 2
        } else {
            notification
        })?;
        // The guest has not run since the programming, so the time from here
        // to its overflow is at least the time it ran.
        let programmed = (first_stage && self.overflow_period.is_some()).then(|| FirstStage {
            programmed_ns: monotonic_ns(),
            programmed_clock: self.read_clock(),
        });
        if halve {
            self.halved = Some(HalvedStage {
                margin,
                first_stage: programmed,
            });
            self.first_stage = None;
            HALVED_STAGES_ARMED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        } else {
            self.halved = None;
            self.first_stage = programmed;
        }
        Ok(())
    }

    /// Re-arms the active precise event, found at `clock` by the notification
    /// of its `halved` programming, or by a stop that found that notification
    /// lost, at the rest of its distance: halved again while
    /// [`PmuConfig::halves`] says so, then whole. Returns whether it re-armed
    /// the event. Within the margin plus an artificial notification's steps
    /// of the target, as after an absorbed overflow (see
    /// [`PmuConfig::halves`]), the event is delivered from there as a whole
    /// programming's notification is, after a staged event's first stage
    /// arms its second stage.
    fn rearm_halved(&mut self, halved: HalvedStage, clock: u64) -> Result<bool, Errno> {
        let ActiveEvent::Precise { clock_target, .. } = self.event else {
            return Ok(false);
        };
        let remaining = clock_target.saturating_sub(clock);
        debug!(
            margin = halved.margin,
            remaining, "Halved notification of a precise timer event"
        );
        if remaining <= halved.margin.saturating_add(SINGLESTEP_TIMEOUT_RCBS) {
            return match halved.first_stage {
                Some(first_stage) => {
                    self.rearm_second_stage(first_stage, clock, self.timer.last_sample_time())
                }
                None => Ok(false),
            };
        }
        self.rearm(
            clock,
            remaining,
            halved.margin,
            halved.first_stage.is_some(),
        )?;
        Ok(true)
    }

    /// At a notification that finds the guest's clock `ctr` more than the
    /// programming's steps short of the active event's target (a spurious
    /// wakeup), requests the same event again, from `ctr`, and returns the
    /// request's result; otherwise returns `None`.
    fn reschedule_spurious_wakeup(&mut self, ctr: u64) -> Option<Result<(), Errno>> {
        let request = self
            .event
            .reschedule_if_spurious_wakeup(ctr, self.max_single_step_count())?;
        debug!("Spurious wakeup - rescheduling new timer event");
        Some(self.request_event_with_guard(request, self.retained_request_guard))
    }

    /// What a notification found at `ctr`, before any step toward the target,
    /// does first (see [`Self::deliver`]): a halved programming's re-arms the
    /// rest of the event, as a first stage does, with no Tool callback, since
    /// it comes before the target by design and is no spurious wakeup;
    /// otherwise one too far from the target reschedules the event; otherwise
    /// a staged event's first stage arms its second (`first_stage`). Returns
    /// whether the event was re-armed, so that the guest resumes toward the
    /// same target with no Tool callback.
    fn rearm_short_of_target(&mut self, ctr: u64, first_stage: Option<FirstStage>) -> bool {
        if let Some(halved) = self.halved.take() {
            match self.rearm_halved(halved, ctr) {
                Ok(true) => return true,
                Ok(false) => {}
                Err(errno) => warn!(
                    "Attempted to re-arm a halved precise timer notification, but failed with - {:?}. A panic will likely follow",
                    errno
                ),
            }
        } else if let Some(rescheduled) = self.reschedule_spurious_wakeup(ctr) {
            if let Err(errno) = rescheduled {
                warn!(
                    "Attempted to reschedule a timer signal after an early wakeup, but failed with - {:?}. A panic will likely follow",
                    errno
                );
            } else {
                return true;
            };
        } else if let Some(first_stage) = first_stage {
            // As after a spurious wakeup, the guest resumes with no Tool
            // callback, toward the same target.
            match self.rearm_second_stage(first_stage, ctr, self.timer.last_sample_time()) {
                Ok(true) => return true,
                Ok(false) => {}
                Err(errno) => warn!(
                    "Attempted to re-arm a staged precise timer event at its second stage, but failed with - {:?}; single stepping from the first stage",
                    errno
                ),
            }
        }
        false
    }

    /// The most single steps the active precise event's latest programming
    /// can need: its margin plus an artificial notification's steps.
    fn max_single_step_count(&self) -> u64 {
        self.event_margin
            .max(get_pmu_config().skid_margin())
            .saturating_add(SINGLESTEP_TIMEOUT_RCBS)
    }

    /// Sets the status of a new or cancelled event. Earlier stops and steps
    /// concern the event it replaces. A stop observed before the request or
    /// cancellation was not disregarded, so it decided the old event.
    fn set_status(&mut self, status: EventStatus) {
        self.settle_stop();
        self.timer_status = status;
        self.interrupted = None;
        self.notification_taken = false;
        self.disregarded_missed = None;
        self.kept_programming = None;
        self.resumed_programming = None;
    }

    fn prepare_notification(&mut self, notification: u64) -> Result<(), Errno> {
        #[cfg(test)]
        if let Some(error) = self.fail_next_notification.take() {
            return Err(error);
        }
        // Keep the record buffer from filling. The records it collects belong
        // to earlier programmings: the thread is stopped, so none of their
        // overflows is still to be handled.
        self.collect_overflow_records();
        self.programming_overflowed = false;
        self.unnotified_overflows = 0;
        if let Some(probe) = &mut self.grouped_probe {
            // Both paths force a kernel read of the original continuous
            // event. ctr_value() is read(2), not the fast-read mmap page.
            let start = match probe.layout {
                CounterSampleLayout::Paired => self
                    .timer
                    .read_group()
                    .and_then(|read| read.value(probe.clock_id))
                    .unwrap_or_else(|error| panic!("grouped-timer-diagnostic-arm-read: {error}")),
                CounterSampleLayout::Independent => {
                    self.clock.ctr_value().unwrap_or_else(|error| {
                        panic!("grouped-timer-diagnostic-arm-clock-read: {error}")
                    })
                }
                CounterSampleLayout::Off => unreachable!("disabled diagnostic has no probe"),
            };
            probe.programming = probe.programming.checked_add(1).ok_or(Errno::EOVERFLOW)?;
            probe.start = Some(start);
            probe.period = (notification > SINGLESTEP_TIMEOUT_RCBS).then_some(notification);
            probe.sampler_origin = None;
        }
        self.send_artificial_signal = if notification <= SINGLESTEP_TIMEOUT_RCBS {
            // If there's an existing event making use of the timer counter,
            // we need to "overwrite" it the same way setting an actual RCB
            // notification does.
            self.timer.disable()?;
            self.overflow_period = None;
            true
        } else {
            self.timer.reset()?;
            if let Some(probe) = &mut self.grouped_probe {
                // The target remains stopped. Observe the reset origin Q
                // explicitly; no count can be inferred from RESET alone.
                let origin = self.timer.grouped_ctr_value().unwrap_or_else(|error| {
                    panic!("grouped-timer-diagnostic-reset-origin-read: {error}")
                });
                assert_eq!(origin, 0, "grouped-timer-diagnostic-nonzero-reset-origin");
                probe.sampler_origin = Some(origin);
            }
            self.overflow_period = None;
            self.timer.set_period(notification)?;
            self.timer.enable()?;
            self.overflow_period = Some(notification);
            false
        };
        Ok(())
    }

    /// What the overflow records show of the latest programming, for a skid
    /// overshoot detected now: where it overflows, whether the kernel has
    /// handled an overflow of it, and how long ago it handled the newest, by
    /// that sample's time. A sample is this programming's only if the kernel
    /// recorded an overflow since the programming: `prepare_notification`
    /// releases earlier records when it programs. A programming without an
    /// overflow point has no overflow to record.
    fn overflow_evidence(&mut self) -> OverflowEvidence {
        let overflow_recorded = self
            .collect_overflow_records()
            .then_some(self.programming_overflowed)
            .filter(|_| self.overflow_point.is_some());
        let now = monotonic_ns();
        let sample_age_ns = self
            .programming_overflowed
            .then(|| self.timer.last_sample_time())
            .flatten()
            .filter(|_| now != u64::MAX)
            .and_then(|time| now.checked_sub(time));
        OverflowEvidence {
            overflow_point: self.overflow_point,
            overflow_recorded,
            sample_age_ns,
        }
    }

    /// Whether the current programming of `timer` has passed its period.
    fn current_overflow(&self) -> Result<bool, Errno> {
        match self.overflow_period {
            Some(period) => {
                let count = if self.grouped_probe.is_some() {
                    self.timer.grouped_ctr_value().unwrap_or_else(|error| {
                        panic!("grouped-timer-diagnostic-current-overflow: {error}")
                    })
                } else {
                    self.timer.ctr_value()?
                };
                Ok(count >= period)
            }
            None => Ok(false),
        }
    }

    /// Note the overflows the kernel has recorded since the last call.
    /// Returns `false` if no records are mapped.
    fn collect_overflow_records(&mut self) -> bool {
        let samples = if let Some(probe) = &mut self.grouped_probe {
            let records = self
                .timer
                .take_group_sample_records()
                .unwrap_or_else(|error| panic!("grouped-timer-diagnostic-sample-read: {error}"));
            if !records.samples.is_empty() {
                let stopped = self
                    .timer
                    .read_group()
                    .unwrap_or_else(|error| panic!("grouped-timer-diagnostic-stop-read: {error}"));
                assert_eq!(
                    self.clock
                        .id()
                        .expect("grouped-timer-diagnostic-clock-id-read"),
                    probe.clock_id,
                    "grouped-timer-diagnostic-changed-continuous-id"
                );
                let stopped_clock = match probe.layout {
                    CounterSampleLayout::Paired => {
                        stopped.value(probe.clock_id).unwrap_or_else(|error| {
                            panic!("grouped-timer-diagnostic-stop-clock: {error}")
                        })
                    }
                    CounterSampleLayout::Independent => {
                        self.clock.ctr_value().unwrap_or_else(|error| {
                            panic!("grouped-timer-diagnostic-stop-clock-read: {error}")
                        })
                    }
                    CounterSampleLayout::Off => unreachable!("disabled diagnostic has no probe"),
                };
                let stopped_sampler = stopped.value(probe.sampler_id).unwrap_or_else(|error| {
                    panic!("grouped-timer-diagnostic-stop-sampler: {error}")
                });
                assert_eq!(
                    stopped.values.len(),
                    probe.layout.members(),
                    "grouped-timer-diagnostic-unexpected-members"
                );
                for sample in &records.samples {
                    assert_eq!(
                        sample.event_id, probe.sampler_id,
                        "grouped-timer-diagnostic-wrong-sample-owner"
                    );
                    assert_eq!(
                        sample.read.values.len(),
                        probe.layout.members(),
                        "grouped-timer-diagnostic-unexpected-sample-members"
                    );
                    let sample_clock = match probe.layout {
                        CounterSampleLayout::Paired => {
                            Some(sample.read.value(probe.clock_id).unwrap_or_else(|error| {
                                panic!("grouped-timer-diagnostic-sample-clock: {error}")
                            }))
                        }
                        CounterSampleLayout::Independent => {
                            assert_ne!(
                                probe.clock_id, probe.sampler_id,
                                "grouped-timer-diagnostic-aliased-counter-id"
                            );
                            None
                        }
                        CounterSampleLayout::Off => {
                            unreachable!("disabled diagnostic has no probe")
                        }
                    };
                    let sample_sampler =
                        sample.read.value(probe.sampler_id).unwrap_or_else(|error| {
                            panic!("grouped-timer-diagnostic-sample-sampler: {error}")
                        });
                    let after_sample = sample_clock.map(|sample_clock| {
                        stopped_clock
                            .checked_sub(sample_clock)
                            .expect("grouped-timer-diagnostic-clock-regression")
                    });
                    // U and V are actual sampler counts; their differences
                    // are signed so stale evidence is retained explicitly.
                    let own_post_sample_progress =
                        i128::from(stopped_sampler) - i128::from(sample_sampler);
                    let own_sample_lateness = probe
                        .sampler_origin
                        .zip(probe.period)
                        .map(|(q, n)| i128::from(sample_sampler) - i128::from(q) - i128::from(n));
                    let counter_residual = probe.start.zip(probe.sampler_origin).map(|(p, q)| {
                        i128::from(stopped_clock)
                            - i128::from(p)
                            - (i128::from(stopped_sampler) - i128::from(q))
                    });
                    let expected_overflow = probe
                        .start
                        .zip(probe.period)
                        .and_then(|(p, n)| p.checked_add(n));
                    let period_matches = probe.period == Some(sample.period);
                    let inference_valid = probe.layout == CounterSampleLayout::Independent
                        && counter_residual == Some(0)
                        && period_matches
                        && expected_overflow.is_some()
                        && expected_overflow == self.overflow_point
                        && stopped_sampler >= sample_sampler;
                    let inferred_sample_clock = if inference_valid {
                        probe.start.zip(probe.sampler_origin).and_then(|(p, q)| {
                            sample_sampler.checked_sub(q).and_then(|u| p.checked_add(u))
                        })
                    } else {
                        None
                    };
                    // C is the collection stop, not necessarily the first
                    // notification stop. Endpoint agreement permits only a
                    // labeled inference for Independent: it does not prove
                    // intermediate equality of the independent counters.
                    // A rearm drains earlier records before changing these
                    // fields. Still retain the sampled period and both IDs:
                    // a delayed old sample is evidence, not something to
                    // silently assign to this programming.
                    debug!(
                        target: "reverie_ptrace::timer_counter_probe",
                        layout = ?probe.layout,
                        guest_tid = self.guest_tid.as_raw(),
                        clock_id = probe.clock_id,
                        sampler_id = probe.sampler_id,
                        programming = probe.programming,
                        arm_clock = ?probe.start,
                        arm_period = ?probe.period,
                        sampler_reset_origin = ?probe.sampler_origin,
                        expected_overflow = ?expected_overflow,
                        event = ?self.event,
                        declared_overflow = ?self.overflow_point,
                        sample_period = sample.period,
                        period_matches,
                        sample_clock = ?sample_clock,
                        sample_sampler,
                        stopped_clock,
                        stopped_sampler,
                        after_sample = ?after_sample,
                        own_sample_lateness = ?own_sample_lateness,
                        own_post_sample_progress,
                        counter_residual = ?counter_residual,
                        inference_valid = inferred_sample_clock.is_some(),
                        inferred_sample_clock = ?inferred_sample_clock,
                        sample_time = sample.time,
                        sample_position = sample.ring_position,
                        sample_enabled = sample.read.time_enabled,
                        sample_running = sample.read.time_running,
                        stopped_enabled = stopped.time_enabled,
                        stopped_running = stopped.time_running,
                        "timer grouped overflow counters"
                    );
                }
            }
            let count = records.samples.len() as u64;
            probe.observed_samples = probe
                .observed_samples
                .checked_add(count)
                .expect("grouped-timer-diagnostic-sample-count-exhausted");
            Some(count)
        } else {
            self.timer.take_sample_records()
        };
        match samples {
            Some(samples) => {
                if samples > 0 {
                    self.overflow_recorded = true;
                    self.programming_overflowed = true;
                    self.unnotified_overflows = self.unnotified_overflows.saturating_add(samples);
                }
                true
            }
            None => false,
        }
    }

    /// Whether the kernel lost the notification of the current programming of
    /// `timer`, so that none will come: the count has passed the period, but
    /// the kernel has recorded no overflow since the programming. It writes
    /// an overflow's record before it queues the notification, and handles no
    /// overflow of a counter that is not scheduled in, so for a thread in a
    /// stop that a ptrace request has waited on, neither can follow. `false`
    /// if no records are mapped, since an overflow cannot then be told from a
    /// lost one.
    ///
    /// Linux x86 loses an overflow when the thread is switched out with one
    /// event left in the period and switched in again after exactly one more:
    /// it programs the counter for at least two events, and wraps a period
    /// that ran out while the thread was switched out into the next, without
    /// an overflow. The stops of a guest that traps in every round of a loop
    /// with one conditional branch per round do this.
    fn notification_lost(&mut self) -> Result<bool, Errno> {
        let Some(period) = self.overflow_period else {
            return Ok(false);
        };
        if !self.collect_overflow_records() || self.programming_overflowed {
            return Ok(false);
        }
        Ok(self.timer.ctr_value()? >= period)
    }

    /// Record that the notification of every overflow recorded so far has
    /// been consumed. Standard signals coalesce, so one notification accounts
    /// for all of them.
    fn mark_overflows_consumed(&mut self) {
        self.collect_overflow_records();
        self.overflow_recorded = false;
    }

    /// Records that a stop took a notification of this counter's own, which
    /// accounts for one recorded overflow (`unnotified_overflows`).
    fn note_overflow_notification(&mut self) {
        self.collect_overflow_records();
        self.unnotified_overflows = self.unnotified_overflows.saturating_sub(1);
    }

    /// Whether the kernel has recorded an overflow whose notification has not
    /// been consumed.
    fn has_overflow_records(&mut self) -> bool {
        self.collect_overflow_records();
        self.overflow_recorded
    }

    /// Whether the notification of the current programming is queued for
    /// the thread, as far as the overflow records show: the kernel recorded
    /// an overflow of this programming, and nothing has consumed its
    /// notification (see [`MissedTarget::notification_queued`]).
    fn own_notification_queued(&mut self) -> bool {
        self.has_overflow_records() && self.programming_overflowed
    }

    /// Forget the recorded overflows unless `pending`, the stopped thread's
    /// private pending signals, holds a notification with this timer's
    /// siginfo. The thread is stopped, so no overflow can be recorded between
    /// reading `pending` and this call.
    fn expire_overflow_records(&mut self, pending: &[libc::siginfo_t]) {
        if self.overflow_recorded && !pending.iter().any(|s| self.owns_overflow_signal(s)) {
            self.mark_overflows_consumed();
            OVERFLOW_RECORDS_EXPIRED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        // The records now show whether the notification is in `pending`.
        let queued = self.overflow_recorded && self.programming_overflowed;
        if let Some(missed) = self
            .observed
            .as_mut()
            .and_then(|observed| observed.missed.as_mut())
        {
            missed.notification_queued = queued;
        }
    }

    fn event_at(evt: TimerEventRequest, clock: u64) -> ActiveEvent {
        match evt {
            TimerEventRequest::Precise(_) => ActiveEvent::Precise {
                clock_target: clock,
                offset: 0,
            },
            TimerEventRequest::PreciseInstruction(_, instr_offset) => ActiveEvent::Precise {
                clock_target: clock,
                offset: instr_offset,
            },
            TimerEventRequest::Imprecise(_) => ActiveEvent::Imprecise { clock_min: clock },
            TimerEventRequest::RetainedImprecise(_) => {
                ActiveEvent::RetainedImprecise { clock_min: clock }
            }
        }
    }

    fn retire_initial_event(&mut self) {
        let _ = self.held_initial_event.take();
        self.set_status(EventStatus::Cancelled);
        self.send_artificial_signal = false;
    }

    fn begin_initial_exec(&mut self) {
        if self.initial_command == InitialCommand::WaitingForExec {
            self.retire_initial_event();
            self.initial_command = InitialCommand::InitializingExec;
        }
    }

    fn finish_initial_exec(&mut self) {
        if self.initial_command == InitialCommand::InitializingExec {
            // Current setup makes no Tool callback in this interval. Retire
            // any new internal request as well, without revisiting a taken one.
            self.retire_initial_event();
            self.initial_command = InitialCommand::Ordinary;
        }
    }

    /// Makes sure the stopped `task` is switched out before the clock is read,
    /// where reading the clock needs that (see
    /// `PerfCounter::fast_read_needs_switch_out`): a ptrace request waits for
    /// it. Only its waiting matters; a thread that died surfaces at the next
    /// request.
    fn switch_out(&self, task: &Stopped) {
        #[cfg(test)]
        let forced = SWITCH_OUT_FORCED_FOR_TEST.get();
        #[cfg(not(test))]
        let forced = false;
        if forced || self.clock.fast_read_needs_switch_out() {
            let _ = task.getsiginfo();
            #[cfg(test)]
            SWITCH_OUTS_FOR_TEST.set(SWITCH_OUTS_FOR_TEST.get() + 1);
        }
    }

    /// The clock at the stop of `task`, read once the thread is switched out
    /// ([`TimerImpl::switch_out`]). A read that may come before any ptrace
    /// request at its stop goes through this.
    #[cfg(any(test, target_arch = "aarch64"))]
    fn read_clock_at(&self, task: &Stopped) -> u64 {
        self.switch_out(task);
        self.read_clock()
    }

    /// Whether [`TimerImpl::observe_event`] reads the clock at a stop by
    /// `event`: a scheduled precise event that the stop may find reached.
    fn reads_clock_at(&self, event: &TraceEvent) -> bool {
        matches!(self.event, ActiveEvent::Precise { .. })
            && self.timer_status == EventStatus::Scheduled
            && self.initial_command == InitialCommand::Ordinary
            && !matches!(event, TraceEvent::Signal(signal) if *signal == MARKER_SIGNAL)
    }

    pub fn observe_event(&mut self, event: &TraceEvent) {
        // The first stop after a request decides the event: a stop by this
        // timer's signal delivers it, and any other stop cancels it. When that
        // other stop comes after the guest already reached the delivery point,
        // the overflow interrupt was late and the event was due first. That is
        // recorded once the stop is known to cancel the event, since a stop
        // that `disregard_stop` hands back to the event does not. Stops with
        // the timer's signal number are left to `accept_signal`, which records
        // a late delivery itself. Held initial-command requests have no
        // physical notification to be late.
        let missed = match self.event {
            ActiveEvent::Precise {
                clock_target,
                offset,
            } if self.reads_clock_at(event) => {
                let clock = self.read_clock();
                target_reached(clock, clock_target).then(|| MissedTarget {
                    clock,
                    clock_target,
                    offset,
                    stop: format!("{:?} stop", event),
                    // Refined against the thread's pending signals by
                    // `expire_overflow_records`, which follows.
                    notification_queued: self.own_notification_queued(),
                    evidence: self.overflow_evidence(),
                })
            }
            _ => None,
        };
        if self.reads_clock_at(event)
            && let ActiveEvent::Precise {
                clock_target,
                offset,
            } = self.event
        {
            // This stop decides (cancels) the scheduled precise event
            // unless it is disregarded, which restores it. Logging the
            // deciding stop here is the only record when it cancels
            // the event before any notification fires.
            debug!(
                guest_tid = self.guest_tid.as_raw(),
                target = clock_target,
                offset,
                clock = missed.as_ref().map(|missed| missed.clock),
                margin = self.event_margin,
                status = ?self.timer_status,
                stop = ?event,
                "precise timer event cancelled by stop (unless disregarded)"
            );
        }
        // This stop is the request's one allowed stop, unless it is
        // disregarded, which takes this count back. If the counter has
        // already passed the programmed overflow, either this is the timer's
        // own signal stop, and `accept_signal` takes the count back, or
        // another stop came first although the overflow was due.
        #[cfg(test)]
        let preempted = self.timer_status == EventStatus::Scheduled
            && self.initial_command == InitialCommand::Ordinary
            && self.current_overflow().unwrap_or(false);
        #[cfg(test)]
        if preempted {
            count_host_timed(|events| events.preempted_overflow += 1);
            self.preempted_overflow_counted = true;
        }
        self.tick_observed();
        if let Some(observed) = self.observed.as_mut() {
            observed.missed = missed;
            #[cfg(test)]
            {
                observed.preempted_overflow_counted = preempted;
            }
        }
    }

    /// Records the event's status and any interrupted steps before a stop,
    /// then ticks the status, as every stop does. The previous stop, if not
    /// disregarded, decided the event.
    fn tick_observed(&mut self) {
        self.recheck_kept_programming();
        self.settle_stop();
        // A taken notification is handed on before the next stop, except on a
        // path that fails before it; the stop then decides the event.
        self.notification_taken = false;
        // This stop decides the event unless it is disregarded too, and finds
        // for itself whether the delivery point was reached.
        self.disregarded_missed = None;
        self.observed = Some(ObservedStop {
            before: self.timer_status,
            interrupted: self.interrupted.take(),
            missed: None,
            #[cfg(test)]
            preempted_overflow_counted: false,
        });
        self.timer_status.tick()
    }

    /// Ends the latest observed stop, which decided the event.
    fn settle_stop(&mut self) {
        if let Some(observed) = self.observed.take() {
            self.commit_missed(observed.missed);
        }
    }

    /// Records a precise event that a stop retired past its delivery point as
    /// a skid overshoot, with its detail.
    fn commit_missed(&self, missed: Option<MissedTarget>) {
        let Some(missed) = missed else {
            return;
        };
        if get_pmu_config().record_missed_if_target_reached(missed.clock, missed.clock_target) {
            let detail = missed.evidence.detail(
                self.guest_tid,
                SkidOvershootKind::Missed {
                    by: missed.stop,
                    notification_queued: missed.notification_queued,
                },
                missed.clock,
                missed.clock_target,
            );
            warn!(
                "Precise timer target {} + {} instructions reached before its interrupt \
                 was handled; the event ends undelivered: {detail}",
                missed.clock_target, missed.offset
            );
            reverie::record_skid_overshoot_detail(detail);
            if missed.notification_queued {
                OVERTAKEN_WITH_NOTIFICATION_QUEUED
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let mut events = OVERTAKEN_WITH_NOTIFICATION_QUEUED_EVENTS
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if events.len() < OVERTAKEN_WITH_NOTIFICATION_QUEUED_KEPT {
                    events.push((missed.clock_target, missed.clock));
                }
            }
        }
    }

    /// Ends the handling of a thread that has exited. The latest observed
    /// stop decided the event, and so did a disregarded stop that found the
    /// delivery point reached if nothing has decided the event since: the
    /// event ends with the thread, undelivered past its delivery point.
    ///
    /// An event that no stop has decided at all is still Scheduled. It too
    /// ends with the thread, and is recorded if the guest had reached its
    /// delivery point: its notification was held back, by the guest's signal
    /// mask or by interrupt latency, past the target, and the thread exited
    /// with no stop after the target that could decide the event.
    fn settle_at_exit(&mut self) {
        self.recheck_kept_programming();
        self.settle_stop();
        // A disregarded stop did not end the event: the exit does.
        let disregarded = self.disregarded_missed.take().map(|missed| MissedTarget {
            stop: format!("the thread's exit after a disregarded {}", missed.stop),
            ..missed
        });
        let missed = disregarded.or_else(|| {
            let ActiveEvent::Precise {
                clock_target,
                offset,
            } = self.event
            else {
                return None;
            };
            if self.timer_status != EventStatus::Scheduled
                || self.initial_command != InitialCommand::Ordinary
            {
                return None;
            }
            let clock = match self.clock.ctr_value_fast() {
                Ok(clock) => clock,
                Err(errno) => {
                    warn!(
                        %errno,
                        "Could not read the clock of an exited thread; its undecided precise \
                         timer event is not checked for a skid overshoot"
                    );
                    return None;
                }
            };
            target_reached(clock, clock_target).then(|| MissedTarget {
                clock,
                clock_target,
                offset,
                stop: "the thread's exit".to_owned(),
                // The exited thread's pending signals cannot be read, and no
                // stop overtook the event.
                notification_queued: false,
                evidence: self.overflow_evidence(),
            })
        });
        self.commit_missed(missed);
    }

    fn disregard_stop(&mut self) -> Result<Option<Unfinished>, Errno> {
        let Some(observed) = self.observed.take() else {
            return Ok(None);
        };
        match observed.interrupted {
            None => {
                if !self.timer.has_sample_records() && self.past_keep_point()? {
                    // Without overflow records the notification of a
                    // programming past its period may be pending or lost, as
                    // host scheduling decides, and a pending one may arrive
                    // only after the guest has run past the target. Either
                    // way the event would fire, if at all, at a clock that
                    // depends on the host, so the stop cancels it as a stop
                    // the Tool observes does. A pending notification then
                    // finds it cancelled. The period itself depends on the
                    // processor's skid margin, so the stop is decided at the
                    // keep point, which lies at or before the period on every
                    // supported processor.
                    self.cancel_at_disregarded_stop(observed.missed);
                    return Ok(None);
                }
                self.restore_before(&observed);
                self.disregarded_missed = observed.missed;
                if observed.before == EventStatus::Scheduled {
                    self.kept_programming = self.armed_programming;
                }
            }
            // Steps under way show that the notification came, and so that
            // the programming passed its period and the guest its keep point.
            // Without overflow records a stop past the keep point cancels the
            // event (above), whether or not the notification came before it,
            // which host timing decides.
            Some(Interruption::At(_)) if !self.timer.has_sample_records() => {
                self.cancel_at_disregarded_stop(observed.missed);
                return Ok(None);
            }
            // Steps run only for an Armed event, and a missed target is found
            // only at a Scheduled one's stop, so there is none to keep.
            Some(Interruption::At(steps)) => {
                self.restore_before(&observed);
                return Ok(Some(Unfinished::Steps(steps)));
            }
            // The event cannot be taken to its target, so it stays cancelled.
            Some(Interruption::Lost) => {
                self.cancel_at_disregarded_stop(observed.missed);
                return Ok(None);
            }
        }
        // Nothing else will take up an event whose notification was lost,
        // even to cancel it. A halved programming's lost notification only
        // re-arms the rest of the event, here as at its stop, so that host
        // timing, which decides whether it was lost, decides nothing.
        if !self.notification_lost()? {
            return Ok(None);
        }
        // Only a live event is re-armed: a cancelled one stays cancelled.
        if self.timer_status == EventStatus::Scheduled
            && let Some(halved) = self.halved.take()
        {
            let clock = self.read_clock();
            if self.rearm_halved(halved, clock)? {
                return Ok(None);
            }
        }
        Ok(Some(Unfinished::Notification))
    }

    /// Hands the event back from a disregarded stop, which did not decide
    /// it.
    fn restore_before(&mut self, observed: &ObservedStop) {
        self.timer_status = observed.before;
        #[cfg(test)]
        if observed.preempted_overflow_counted {
            self.preempted_overflow_counted = false;
            count_host_timed(|events| {
                events.preempted_overflow = events.preempted_overflow.saturating_sub(1)
            });
        }
    }

    /// Cancels the event at a disregarded stop that cannot hand it back, as
    /// a stop the Tool observes cancels it, and records its delivery point as
    /// a skid overshoot if the stop found it reached. The status is set to
    /// `Cancelled` outright rather than left at the stop's tick, which leaves
    /// an event that was Scheduled Armed, as a stop that decided it; a later
    /// [`TimerImpl::retire`], which records only a Scheduled event, does not
    /// record it again either way.
    fn cancel_at_disregarded_stop(&mut self, missed: Option<MissedTarget>) {
        if let ActiveEvent::Precise {
            clock_target,
            offset,
        } = self.event
        {
            debug!(
                guest_tid = self.guest_tid.as_raw(),
                target = clock_target,
                offset,
                clock = missed.as_ref().map(|missed| missed.clock),
                margin = self.event_margin,
                "precise timer event cancelled at disregarded stop"
            );
        }
        self.commit_missed(missed);
        self.timer_status = EventStatus::Cancelled;
    }

    #[cfg(target_arch = "x86_64")]
    fn disregard_stop_before_period(&mut self) -> Result<(), Errno> {
        // Read before the stop is disregarded, which leaves the programming
        // as it is, like every step of the decision.
        let past_keep_point = self.past_keep_point()?;
        match self.disregard_stop()? {
            None if !past_keep_point => Ok(()),
            // Single steps under way, or a lost notification, also show that
            // the programming passed its period, and so the guest its keep
            // point: steps end the programming.
            _ => self.retire(),
        }
    }

    fn disregard_sigreturn_stop(&mut self, notified_after_return: bool) -> Result<(), Errno> {
        // Both read before the stop is disregarded, which consumes what the
        // stop observed.
        let past_keep_point = self.past_keep_point()?;
        let undelivered = self
            .undelivered_precise_event()
            .filter(|_| notified_after_return);
        match self.disregard_stop()? {
            None if !past_keep_point => Ok(()),
            _ => {
                self.retire()?;
                match undelivered {
                    Some(undelivered) => self.request_again(undelivered),
                    None => Ok(()),
                }
            }
        }
    }

    /// The active precise event if nothing has delivered it: before the
    /// latest observed stop it was still Scheduled, or it was Armed with
    /// single steps toward it under way, or with their cleanup failed. An
    /// Armed event the stop did not interrupt was delivered. `None` too for
    /// an imprecise event, and for a held initial-command request.
    fn undelivered_precise_event(&self) -> Option<UndeliveredEvent> {
        if self.initial_command != InitialCommand::Ordinary {
            return None;
        }
        let ActiveEvent::Precise {
            clock_target,
            offset,
        } = self.event
        else {
            return None;
        };
        let (scheduled, interrupted) = match &self.observed {
            Some(observed) => (
                observed.before == EventStatus::Scheduled,
                observed.interrupted.is_some(),
            ),
            None => (
                self.timer_status == EventStatus::Scheduled,
                self.interrupted.is_some(),
            ),
        };
        (scheduled || interrupted).then_some(UndeliveredEvent {
            clock_target,
            offset,
            scheduled,
        })
    }

    /// Requests the undelivered event that the stop retired again (see
    /// [`Timer::disregard_sigreturn_stop`]). Short of its clock target, at
    /// the same absolute target. Past its delivery point, if it was
    /// Scheduled, one conditional branch after the return: the notification
    /// was late, the stop recorded the overshoot (an observed stop finds a
    /// Scheduled event's reached delivery point, and the retire or the
    /// disregarded stop commits it), and without the reports the late
    /// notification would have delivered it after the return too, at a
    /// clock that host timing decided. An Armed event's steps do not pass
    /// its target, and one whose cleanup failed may have, unrecorded, so
    /// neither is requested past it. A Scheduled event with an instruction
    /// offset counts as past its delivery point at its clock target already
    /// (see [`target_reached`]), so it is requested one branch later too.
    fn request_again(&mut self, undelivered: UndeliveredEvent) -> Result<(), Errno> {
        let UndeliveredEvent {
            clock_target,
            offset,
            scheduled,
        } = undelivered;
        let clock = self.read_clock();
        if clock < clock_target {
            let ticks = clock_target - clock;
            let request = if offset == 0 {
                TimerEventRequest::Precise(ticks)
            } else {
                TimerEventRequest::PreciseInstruction(ticks, offset)
            };
            return self.request_event_with_guard(request, self.retained_request_guard);
        }
        if scheduled && target_reached(clock, clock_target) {
            return self.request_event(TimerEventRequest::Precise(1));
        }
        Ok(())
    }

    /// Checks, if the stop just disregarded kept a scheduled event whose
    /// request programmed a notification while kept programmings are
    /// checked (see [`KEPT_PROGRAMMING_CHECKS`]), that the stop left that
    /// programming as the request made it, and counts the check. The check
    /// requires both that no call changed the programming of `timer` since
    /// the request (see [`PerfCounter::programmings`]), and that `timer`
    /// overflows at the clock at which the request programmed it to, its
    /// period short of the clock at the request. The first shows a
    /// re-programming that the second cannot, such as a period change,
    /// which re-arms the counter without moving its count, or a disable that
    /// leaves its period recorded. The second shows a change made other than
    /// through `timer`'s calls. Both counters count the same event for the
    /// same thread, which is stopped, so the clock less the count is the
    /// clock at which `timer` was last reset, exactly.
    ///
    /// If the check finds the programming unchanged and `resumed` holds,
    /// which is when the stop hands nothing on, the thread's next stop checks
    /// it again (see [`TimerImpl::recheck_kept_programming`]). If `resumed`
    /// does not hold, the stop is counted as handing the event on (see
    /// [`KEPT_PROGRAMMINGS_HANDED_ON`]).
    fn check_kept_programming(&mut self, resumed: bool) {
        let Some(armed) = self.kept_programming.take() else {
            return;
        };
        let found = self.overflow_period.and_then(|period| {
            let count = self.timer.ctr_value().ok()?;
            Some(self.read_clock().checked_sub(count)? + period)
        });
        let check = self.kept_programming_check(armed, found, false);
        if !resumed {
            KEPT_PROGRAMMINGS_HANDED_ON.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        } else if check.reprogrammed == 0 && found == Some(armed.overflow_point) {
            self.resumed_programming = Some(armed);
        }
        #[cfg(test)]
        self.kept_programming_log.push(check);
        count_kept_programming_check(check);
    }

    /// Checks again, at the first stop of the thread after a disregarded
    /// stop that kept an event and found its programming unchanged, or at
    /// the event's next request, cancellation or retirement, or the thread's
    /// exit if one of those comes first, that nothing has changed the
    /// programming of `timer` since the event's request (see
    /// [`PerfCounter::programmings`]), and counts the check. This covers
    /// what the rest of the disregarded stop's handling did, after
    /// [`TimerImpl::check_kept_programming`], until the guest ran. It does
    /// not read the overflow point.
    fn recheck_kept_programming(&mut self) {
        let Some(armed) = self.resumed_programming.take() else {
            return;
        };
        let check = self.kept_programming_check(armed, None, true);
        #[cfg(test)]
        self.kept_programming_log.push(check);
        count_kept_programming_check(check);
    }

    fn kept_programming_check(
        &self,
        armed: ArmedProgramming,
        found: Option<u64>,
        at_next_stop: bool,
    ) -> KeptProgramming {
        let target = match self.event {
            ActiveEvent::Precise { clock_target, .. } => clock_target,
            ActiveEvent::Imprecise { clock_min } | ActiveEvent::RetainedImprecise { clock_min } => {
                clock_min
            }
        };
        KeptProgramming {
            target,
            armed: armed.overflow_point,
            found,
            reprogrammed: self.timer.programmings() - armed.programmings,
            at_next_stop,
        }
    }

    /// Whether a stop that nothing continues must cancel the active event
    /// (see [`Timer::disregard_stop_before_period`]): for a precise event,
    /// whether the guest's clock is within the Tool request's immutable keep
    /// margin of its target. The default is [`PmuConfig::keep_margin`]; the
    /// retained-compute policy binds a larger point to the original request,
    /// independently of its host-timed physical stage. Otherwise, whether the
    /// programming has passed its period.
    fn past_keep_point(&self) -> Result<bool, Errno> {
        match self.event {
            ActiveEvent::Precise { clock_target, .. }
                if self.initial_command == InitialCommand::Ordinary =>
            {
                let margin = self
                    .retained_request_guard
                    .map_or_else(|| get_pmu_config().keep_margin(), |guard| guard.keep_margin);
                Ok(self.read_clock() >= clock_target.saturating_sub(margin))
            }
            _ => self.current_overflow(),
        }
    }

    /// Whether a notification of this timer's, received while no stop has
    /// decided the active event, is the event's own. See
    /// [`Timer::take_overflow_signal`]. The caller collects the overflow
    /// records first.
    fn live_notification(&self) -> Result<bool, Errno> {
        Ok(self.timer_status == EventStatus::Scheduled
            && self.overflow_recorded
            && self.programming_overflowed
            && self.current_overflow()?)
    }

    fn take_overflow_signal(
        &mut self,
        signal: &libc::siginfo_t,
    ) -> Result<Option<OwnNotification>, Errno> {
        self.recheck_kept_programming();
        if !self.owns_overflow_signal(signal) {
            return Ok(None);
        }
        self.collect_overflow_records();
        if self.live_notification()? {
            self.note_overflow_notification();
            self.mark_overflows_consumed();
            self.notification_taken = true;
            return Ok(Some(OwnNotification::Live));
        }
        Ok(self
            .consume_overflow_signal(signal)?
            .then_some(OwnNotification::Late))
    }

    #[cfg_attr(
        not(target_arch = "x86_64"),
        allow(
            dead_code,
            reason = "only the x86_64 injected-syscall trap hands a taken notification on; \
                      the unit tests read it on every architecture"
        )
    )]
    fn take_notification(&mut self) -> Option<Unfinished> {
        std::mem::take(&mut self.notification_taken).then_some(Unfinished::Notification)
    }

    fn retire(&mut self) -> Result<(), Errno> {
        self.recheck_kept_programming();
        // Only an event that no stop has decided is recorded here, as at the
        // thread's exit. An Armed one was decided: delivered (its stale
        // target stays in `event` until the next request), or cancelled by
        // a stop that recorded any overshoot itself, or being stepped to its
        // target, which the steps have not passed. A Cancelled one was
        // decided too. As in `observe_event` and `settle_at_exit`, a held
        // initial-command request has no physical notification to be late,
        // so it is never recorded. That clause is defensive: no test retires
        // an event before the first post-exec callback, and removing it
        // fails none.
        if self.timer_status == EventStatus::Scheduled
            && self.initial_command == InitialCommand::Ordinary
            && let ActiveEvent::Precise {
                clock_target,
                offset,
            } = self.event
        {
            let clock = self.read_clock();
            if target_reached(clock, clock_target) {
                let missed = MissedTarget {
                    clock,
                    clock_target,
                    offset,
                    stop: "a stop that cannot finish it".to_owned(),
                    // What the overflow records show at the retire, after
                    // anything injected for the stop, not when the stop was
                    // observed: the stop's pending signals were read then
                    // (`expire_overflow_records`), and before each injected
                    // syscall, and a notification taken or discarded at an
                    // injection since has consumed its records. No test
                    // checks this attribution: `false` here (mutant r1b in
                    // the review of https://github.com/rrnewton/reverie/pull/665)
                    // fails none. That errs in the safe direction: the
                    // event is witnessed either way, and only whether it
                    // is counted as overtaken differs. It belongs with the
                    // untested witness code in
                    // https://github.com/rrnewton/reverie/issues/748.
                    notification_queued: self.own_notification_queued(),
                    evidence: self.overflow_evidence(),
                };
                self.commit_missed(Some(missed));
            }
        }
        self.set_status(EventStatus::Cancelled);
        self.send_artificial_signal = false;
        self.cancel()?;
        self.overflow_period = None;
        Ok(())
    }

    async fn continue_stepping(
        &mut self,
        task: Stopped,
        unfinished: Unfinished,
        step: &mut (dyn FnMut(Stopped, StepRequest) -> Result<Running, TraceError> + Send),
        observe: &mut (dyn FnMut(&Wait, StepStop) -> Result<StepObservation, TraceError> + Send),
        waits: &std::sync::Arc<PtracerWaitOwner>,
    ) -> Result<Stopped, HandleFailure> {
        match unfinished {
            Unfinished::Steps(mut steps) => {
                // Steps are only interrupted, and so only continued, once the
                // event has been decided on.
                debug_assert_eq!(self.timer_status, EventStatus::Armed);
                // The guest can have run since the stop: gdb steps over its
                // breakpoint before it lets the guest go on.
                steps.steps.catch_up(self.read_clock());
                self.attempt_single_step(
                    task,
                    steps.steps,
                    steps.target_instr,
                    step,
                    observe,
                    waits,
                )
                .await
            }
            Unfinished::Notification => {
                // The stop stands in for the notification's, which the guest
                // would have taken on resuming, before running another
                // instruction, so the steps start from the same clock.
                self.tick_observed();
                match self.timer_status {
                    EventStatus::Armed => self.deliver(task, step, observe, waits).await,
                    _ => {
                        self.disable_timer_before_stepping();
                        Err(HandleFailure::Cancelled(task))
                    }
                }
            }
        }
    }

    pub fn schedule_cancellation(&mut self) {
        self.recheck_kept_programming();
        self.set_status(EventStatus::Cancelled);
    }

    pub fn cancel(&self) -> Result<(), Errno> {
        if self.initial_command == InitialCommand::Ordinary {
            self.timer.disable()
        } else {
            Ok(())
        }
    }

    fn is_timer_generated_signal(signal: &libc::siginfo_t) -> bool {
        // The signal that gets sent is SIGPOLL. We reconfigured the signal
        // number, but the struct info is the same. Per the perf manpage, signal
        // notifications will come indicating either POLL_IN or POLL_HUP.
        signal.si_signo == MARKER_SIGNAL as i32
            && (signal.si_code == i32::from(libc::POLLIN)
                || signal.si_code == i32::from(libc::POLLHUP))
    }

    fn controller_artificial_signal(&self, signal: &libc::siginfo_t) -> Result<bool, TraceError> {
        if !self.artificial_signal_sent
            || signal.si_signo != MARKER_SIGNAL as i32
            || signal.si_code != libc::SI_TKILL
        {
            return Ok(false);
        }
        let sender = unsafe { signal.si_pid() };
        let controller = unsafe { libc::getpid() };
        if sender != 0 && sender != controller {
            return Ok(false);
        }
        // This runs while accept_signal owns the tracee's actual stop, before
        // any resumption. A task visible to this ptracer is in the same PID
        // namespace or a descendant. Linux translates an ancestor's tgkill
        // sender to zero; a positive numerical match alone is insufficient
        // because a descendant's local PID can equal our PID.
        let guest_path = format!("/proc/{}/ns/pid", self.guest_tid);
        #[cfg(test)]
        let guest_path = CONTROLLER_NAMESPACE_PATH.with(|slot| {
            slot.borrow()
                .as_ref()
                .map(|path| path.to_string_lossy().into_owned())
                .unwrap_or(guest_path)
        });
        let Some(ours) = pid_namespace_of(std::path::Path::new("/proc/thread-self/ns"))? else {
            return Ok(sent_by_controller(
                sender,
                controller,
                GuestPidNamespace::Single,
            ));
        };
        let theirs = nix::sys::stat::stat(guest_path.as_str());
        #[cfg(test)]
        CONTROLLER_QUERY_LOG.with(|slot| {
            if let Some(log) = slot.borrow().as_ref() {
                log.lock().unwrap().push(format!(
                    "actual namespace stat: tid={}, result={:?}",
                    self.guest_tid,
                    theirs.as_ref().map(|stat| (stat.st_dev, stat.st_ino))
                ));
            }
        });
        let theirs = theirs?;
        let guest = if (ours.st_dev, ours.st_ino) == (theirs.st_dev, theirs.st_ino) {
            GuestPidNamespace::Same
        } else {
            GuestPidNamespace::Descendant
        };
        // Namespace lookup failure propagates through the held-stop error path;
        // it neither accepts an unknown sender nor makes construction newly
        // fallible. Only positive evidence of a kernel without PID namespaces
        // (`pid_namespace_of`) skips the comparison above. This discriminates
        // accidental guest markers under the existing reserved-signal
        // convention, not hostile forgery: another ancestor also maps to zero
        // and self rt_tgsigqueueinfo can supply SI_TKILL with a forged sender
        // in either namespace.
        Ok(sent_by_controller(sender, controller, guest))
    }

    fn generated_signal(&self, signal: &libc::siginfo_t, controller: bool) -> bool {
        if self.synchronous_perf.is_some() {
            return self.initial_command == InitialCommand::Ordinary
                && (controller || self.owns_overflow_signal(signal));
        }
        self.initial_command == InitialCommand::Ordinary
            && signal.si_signo == MARKER_SIGNAL as i32
            && (controller
                // Existing backend convention reserves this marker for perf.
                // Numeric fd equality alone is not a global signal identity:
                // an external sender can reuse a fd number. The controller
                // kick path above also checks the namespace-translated sender
                // and code, subject to the same reserved-signal convention.
                || (Self::is_timer_generated_signal(signal)
                    && get_si_fd(signal) == self.timer.raw_fd()))
    }

    fn owns_overflow_signal(&self, signal: &libc::siginfo_t) -> bool {
        if let Some(identity) = self.synchronous_perf {
            // A pure identity predicate used while inspecting pending queues.
            // Named bad-flags/stale-generation errors are raised at the owned
            // stop, before routing, acceptance or a precision continuation.
            return self.initial_command == InitialCommand::Ordinary
                && identity.matches(signal).is_ok_and(|ours| ours);
        }
        self.initial_command == InitialCommand::Ordinary
            && Self::is_timer_generated_signal(signal)
            // The guest can produce the same siginfo: an `F_SETSIG`
            // descriptor of its own with this number sends the timer's signal
            // and code. Delivery of timer signals assumes it does not.
            // `consume_overflow_signal`, which discards signals at injected
            // syscalls, also requires a recorded overflow.
            && get_si_fd(signal) == self.timer.raw_fd()
    }

    fn consume_overflow_signal(&mut self, signal: &libc::siginfo_t) -> Result<bool, Errno> {
        self.recheck_kept_programming();
        if !self.owns_overflow_signal(signal) {
            return Ok(false);
        }
        self.collect_overflow_records();
        if !self.overflow_recorded || self.live_notification()? {
            return Ok(false);
        }
        if self.current_overflow()? {
            // The notification can be this programming's, whose timer event
            // the stop has ended. A programming that has not passed its
            // period stays armed.
            self.timer.disable()?;
            self.overflow_period = None;
        }
        self.note_overflow_notification();
        self.mark_overflows_consumed();
        Ok(true)
    }

    pub fn read_clock(&self) -> u64 {
        self.clock.ctr_value_fast().expect("Failed to read clock")
    }

    pub fn finalize_requests(&mut self) {
        self.settle_stop();
        if self.initial_command != InitialCommand::Ordinary {
            debug_assert!(!self.send_artificial_signal);
            return;
        }
        if self.send_artificial_signal {
            debug!("Sending artificial timer signal");

            // Give the guest a kick via an "artificial signal".  This gives us something
            // to handle in `accept_signal` and thus drives single-stepping.
            Errno::result(unsafe {
                libc::syscall(
                    libc::SYS_tgkill,
                    self.guest_pid.as_raw(),
                    self.guest_tid.as_raw(),
                    MARKER_SIGNAL as i32,
                )
            })
            .expect("Timer tgkill error indicates a bug");
            self.artificial_signal_sent = true;
        }
    }

    /// See [`Timer::accept_signal`].
    fn accept_signal(&mut self, task: Stopped) -> Result<Stopped, HandleFailure> {
        self.recheck_kept_programming();
        // From libc 0.2.190 `siginfo_t` is not `Send`; this block owns it, so
        // that it is gone before the caller awaits the delivery's steps
        // (`deliver_accepted`).
        let controller = {
            let signal = task.getsiginfo()?;
            self.owns_synchronous_perf_siginfo(&signal)?;
            #[cfg(test)]
            EXEC_SIGNAL_OBSERVATIONS.with(|slot| {
                if let Some(observed) = slot.borrow().as_ref() {
                    observed.lock().unwrap().push((
                        self.guest_tid.as_raw(),
                        signal.si_signo,
                        signal.si_code,
                        unsafe { signal.si_pid() },
                        self.read_clock(),
                        self.timer_status == EventStatus::Cancelled,
                        self.send_artificial_signal,
                    ));
                }
            });
            #[cfg(test)]
            if let Some(hook) = CONTROLLER_QUERY_EDGE.with(|slot| slot.borrow_mut().take()) {
                hook(&task);
            }
            let controller = self.controller_artificial_signal(&signal)?;
            if !self.generated_signal(&signal, controller) {
                warn!(
                    ?signal,
                    "Passed a signal that wasn't for this timer, likely indicating a bug!",
                );
                return Err(HandleFailure::ImproperSignal(task));
            }
            if self.owns_overflow_signal(&signal) {
                self.note_overflow_notification();
                // Otherwise a later injected syscall could mistake a guest signal
                // for this notification.
                self.mark_overflows_consumed();
            }
            controller
        };

        if controller {
            self.artificial_signal_sent = false;
        }
        match self.timer_status {
            EventStatus::Scheduled => panic!(
                "Timer event status should tick at least once before the signal \
                is handled. This is a bug!"
            ),
            EventStatus::Armed => {
                // This signal stop was the request's one allowed stop.
                #[cfg(test)]
                if std::mem::take(&mut self.preempted_overflow_counted) {
                    count_host_timed(|events| {
                        events.preempted_overflow = events.preempted_overflow.saturating_sub(1)
                    });
                }
            }
            EventStatus::Cancelled => {
                debug!("Delivered timer signal cancelled due to status");
                CANCELLED_TIMER_SIGNALS_DISCARDED
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                self.disable_timer_before_stepping();
                return Err(HandleFailure::Cancelled(task));
            }
        };

        // At this point, we've decided that a timer event is to be delivered.
        Ok(task)
    }

    /// Delivers the active event, whose notification the guest has taken or
    /// the kernel has lost, by single stepping the guest to its target if it
    /// is precise.
    async fn deliver(
        &mut self,
        task: Stopped,
        step: &mut (dyn FnMut(Stopped, StepRequest) -> Result<Running, TraceError> + Send),
        observe: &mut (dyn FnMut(&Wait, StepStop) -> Result<StepObservation, TraceError> + Send),
        waits: &std::sync::Arc<PtracerWaitOwner>,
    ) -> Result<Stopped, HandleFailure> {
        // Ensure any new timer signals don't mess with us while single-stepping
        self.disable_timer_before_stepping();

        // Last check to see if this an unexpected wakeup (a signal before the minimum expected)
        let ctr = self.read_clock();
        // Every notification's counter, before anything decides what the
        // notification does, so that each one leaves a record that does not
        // depend on the decision.
        match self.event {
            ActiveEvent::Precise {
                clock_target,
                offset,
            } => debug!(
                "Timer notification tid={} ctr={} target={} offset={}",
                self.guest_tid, ctr, clock_target, offset
            ),
            ActiveEvent::Imprecise { clock_min } | ActiveEvent::RetainedImprecise { clock_min } => {
                debug!(
                    "Timer notification tid={} ctr={} min={}",
                    self.guest_tid, ctr, clock_min
                )
            }
        }
        let first_stage = self.first_stage.take();
        if self.rearm_short_of_target(ctr, first_stage) {
            return Err(HandleFailure::Cancelled(task));
        }

        // Before we drive the event to completion, clear `send_artificial_signal` flag so that:
        // - another signal isn't generated anytime Timer::finalize_requests() is called
        // - spurious SIGSTKFLTs aren't let errantly let through
        // Cancellations should prevent spurious timer events in any case.
        self.send_artificial_signal = false;

        match self.event {
            ActiveEvent::Precise {
                clock_target,
                offset,
            } => {
                // No single step places an event that the notification finds
                // at or past its target count, whatever its instruction
                // offset: the guest has run an unknown number of instructions
                // past the target branch, and steps only move forward. The
                // event is delivered at the observed counter, before any step.
                if self.record_notification_at_or_past_target(ctr, clock_target, offset) {
                    return Ok(task);
                }
                let current = ClockCounter::new(ctr, 0, clock_target);
                self.attempt_single_step(task, current, offset, step, observe, waits)
                    .await
            }
            ActiveEvent::Imprecise { clock_min } | ActiveEvent::RetainedImprecise { clock_min } => {
                debug!(
                    "Imprecise timer event delivered. Ctr val: {}, min val: {}",
                    ctr, clock_min
                );
                assert!(ctr >= clock_min, "ctr = {}, clock_min = {}", ctr, clock_min);
                Ok(task)
            }
        }
    }

    /// Single steps from `current` to the event's target. `current` is where
    /// the timer signal found the guest, or where a disregarded stop
    /// interrupted earlier steps.
    async fn attempt_single_step(
        &mut self,
        task: Stopped,
        mut current: ClockCounter,
        target_instr: u64,
        step: &mut (dyn FnMut(Stopped, StepRequest) -> Result<Running, TraceError> + Send),
        observe: &mut (dyn FnMut(&Wait, StepStop) -> Result<StepObservation, TraceError> + Send),
        waits: &std::sync::Arc<PtracerWaitOwner>,
    ) -> Result<Stopped, HandleFailure> {
        let target_rcb = current.target_rcb;
        // A notification that finds the thread at or past the target never
        // gets here from `deliver`: `deliver` records it as a skid overshoot
        // (https://github.com/rrnewton/hermit/issues/3810) and delivers the
        // event before any step. This guard is for a resumed, counted step
        // sequence (`Unfinished::Steps`), which `continue_stepping` hands here
        // directly after `catch_up`. Such a sequence reached its counter by
        // counted steps, so arriving exactly at the target is canonical and
        // continues. Only a counter strictly past the target is recorded:
        // single stepping cannot move the guest backward, so the event is
        // delivered at the observed counter. The Tool can then account for the
        // late event and either end the timeslice or re-arm the next timer
        // through its normal callback.
        if self.record_late_delivery(current.rcbs(), target_rcb) {
            return Ok(task);
        }
        let max_single_step_count = self.max_single_step_count();
        assert!(
            target_rcb - current.rcbs() <= max_single_step_count,
            "Single steps from {} to {} requested ({} steps), but that exceeds the skid margin + minimum perf timer steps ({}). \
                This probably indicates a bug",
            current.rcbs(),
            target_rcb,
            (target_rcb - current.rcbs()),
            max_single_step_count
        );
        debug!(
            "Timer will single-step from ctr {} to {}",
            current, target_rcb
        );
        // Whether a SIGTRAP is in the thread's own queue before the next
        // step. Linux keeps at most one standard signal of a number in a
        // queue (`legacy_queue`), so a step taken with one queued gets no
        // report of its own, and any SIGTRAP it stops at, or finds queued
        // behind a signal the kernel took first, is the guest's
        // (`dequeued_ahead_of_step_report`). It is read here, and again only
        // after a step that ran a syscall to its exit stop, never per step:
        // - the stop at a step's report dequeues the queue's one SIGTRAP;
        // - only a syscall can queue a SIGTRAP with a code the guest chooses,
        //   and a step over one that can (`queues_the_thread_a_sigtrap`) runs
        //   it to its exit stop (`StepUnit::Syscall`), before anything it
        //   queued is delivered, so the read there sees it; a step run as a
        //   syscall otherwise only runs a guest `rt_sigreturn`, which queues
        //   nothing but may unblock one already queued, which the read also
        //   sees;
        // - as for the shield's pending-state reads, no other guest thread
        //   queues one during a sequence.
        let mut sigtrap_queued = sigtrap_in_own_queue(&task)?;
        let mut task = task;
        // The registers before each step. A step's cleanup reads them back
        // afterwards, so they carry over to the next step.
        #[cfg(target_arch = "x86_64")]
        let mut regs = task.getregs()?;
        // Whether the guest itself has set TF. Either no step of this sequence
        // has run yet, or the cleanup of the step that a disregarded stop
        // interrupted has run, so a TF that Linux set for stepping is hidden.
        #[cfg(target_arch = "x86_64")]
        let mut guest_trap_flag = regs.eflags & TRAP_FLAG != 0;
        // Steps of each unit this approach takes, for the log.
        let (mut instruction_steps, mut block_steps) = (0u64, 0u64);
        // The hardware breakpoints branch runs use, once a run needs them,
        // given back on every return (`crate::branch_step::Borrowed`).
        #[cfg(target_arch = "aarch64")]
        let mut breakpoints =
            crate::branch_step::Borrowed::<BranchBreakpoints>::new(task.generation());
        loop {
            if !current
                .is_behind(target_rcb, target_instr)
                .expect("counter should increase monotonically and stay at target_rcb until equal. This is most likely a BUG with counter tracking")
            {
                break;
            }
            #[cfg(target_arch = "x86_64")]
            trace!(
                "[instruction]\n{}\n{}",
                // A log line must not fail the step: the code can be
                // unreadable to `process_vm_readv`, as in an execute-only
                // page.
                crate::decoder::decode_instruction(&task)
                    .unwrap_or_else(|err| format!("(unreadable: {err})")),
                regs.display_with_options(RegDisplayOptions { multiline: true })
            );
            #[cfg(target_arch = "x86_64")]
            let start = StepStart {
                instruction: stepped_instruction(&task, &regs),
                rip: regs.rip,
                rsp: regs.rsp,
                rax: regs.rax,
                clock: self.read_clock(),
            };
            #[cfg(target_arch = "x86_64")]
            let unit = self.step_unit(
                &task,
                &regs,
                &start,
                guest_trap_flag,
                current.rcbs(),
                target_rcb,
            );
            #[cfg(target_arch = "aarch64")]
            let unit = self.branch_run(&task, breakpoints.regs(), current.rcbs(), target_rcb)?;
            #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
            let unit = StepUnit::Instruction;
            // An instruction that retires no branch reaches the target here.
            let unit = if unit == StepUnit::Instruction
                && current.rcbs() == target_rcb
                && current.instr + 1 >= target_instr
            {
                StepUnit::LastInstruction
            } else {
                unit
            };
            // A `syscall` that can queue the thread a SIGTRAP of the guest's
            // choosing runs to its exit stop, where the queue is read. The
            // step that reaches the target cannot (`StepUnit::LastInstruction`)
            // and would leave such a SIGTRAP to be taken for its report, so
            // the run ends there instead.
            #[cfg(target_arch = "x86_64")]
            let unit = match unit {
                StepUnit::Instruction | StepUnit::LastInstruction
                    if matches!(start.instruction, FlagsInstruction::Syscall { .. })
                        && queues_the_thread_a_sigtrap(regs.rax, regs.rsi, regs.rdx) =>
                {
                    if unit == StepUnit::LastInstruction {
                        return Err(HandleFailure::GuestSigtrap(task, LAST_STEP_QUEUES_SIGTRAP));
                    }
                    StepUnit::Syscall
                }
                unit => unit,
            };
            match unit {
                // The loop chooses neither of the last two.
                StepUnit::Instruction
                | StepUnit::LastInstruction
                | StepUnit::SyscallExit
                | StepUnit::Requeue(_) => {
                    instruction_steps += 1;
                    &INSTRUCTION_STEPS
                }
                #[cfg(target_arch = "x86_64")]
                StepUnit::Syscall => {
                    instruction_steps += 1;
                    &INSTRUCTION_STEPS
                }
                #[cfg(target_arch = "x86_64")]
                StepUnit::Block => {
                    block_steps += 1;
                    &BLOCK_STEPS
                }
                #[cfg(target_arch = "aarch64")]
                StepUnit::ToBranch { .. } => {
                    block_steps += 1;
                    &BRANCH_RUNS
                }
            }
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            // Every resuming request, the step's and those of its syscall
            // exit and requeues below, leaves the borrowed breakpoints with
            // the thread's next stop, as `Borrowed` requires.
            #[cfg(target_arch = "aarch64")]
            fn note_stop(
                breakpoints: &mut crate::branch_step::Borrowed<BranchBreakpoints>,
                wait: &Wait,
            ) {
                match wait {
                    // A single-stepped execve: Linux flushed the old program's
                    // breakpoints, and writing the saved ones would register
                    // them in the new program.
                    Wait::Stopped(_, TraceEvent::Exec(_)) => breakpoints.forget(),
                    Wait::Stopped(new_task, _) => breakpoints.stopped(new_task.generation()),
                    // The thread is gone, and its breakpoints with it.
                    _ => breakpoints.forget(),
                }
            }
            // A failed step made no resuming request that took effect, so the
            // thread is still at its stop, where an early return gives the
            // breakpoints back.
            let running = step(
                task,
                StepRequest {
                    unit,
                    #[cfg(target_arch = "x86_64")]
                    regs: Some(regs),
                },
            )?;
            #[cfg(target_arch = "aarch64")]
            breakpoints.resumed();
            // A block or instruction step stops within its unit, so its wait
            // can block for the stop instead of yielding to the runtime
            // (`PtracerWaitOwner::wait_running_bounded`). Every other unit
            // keeps the plain wait.
            let bounded = match unit {
                StepUnit::Instruction => true,
                #[cfg(target_arch = "x86_64")]
                StepUnit::Block => true,
                _ => false,
            };
            let mut wait = if bounded {
                running.next_state_with_owner_bounded(waits).await?
            } else {
                running.next_state_with_owner(waits).await?
            };
            #[cfg(target_arch = "aarch64")]
            note_stop(&mut breakpoints, &wait);
            // A step run as a syscall (`StepUnit::Syscall`, or one the caller
            // chose, `StepUnit::SyscallExit`) stops at the syscall's entry
            // first; it ends at its exit stop. A branch run is resumed with
            // `PTRACE_CONT` and makes no syscall stop.
            let mut ran_syscall = false;
            if let Wait::Stopped(_, event) = &wait
                && is_syscall_stop(event)
            {
                let _ = observe(&wait, StepStop::Passing)?;
                let Wait::Stopped(entered, _) = wait else {
                    unreachable!("matched a stop");
                };
                let running = step(
                    entered,
                    StepRequest {
                        unit: StepUnit::SyscallExit,
                        #[cfg(target_arch = "x86_64")]
                        regs: None,
                    },
                )?;
                #[cfg(target_arch = "aarch64")]
                breakpoints.resumed();
                wait = running.next_state_with_owner(waits).await?;
                #[cfg(target_arch = "aarch64")]
                note_stop(&mut breakpoints, &wait);
                ran_syscall = true;
            }
            // Signals the kernel took ahead of the step's report go back
            // behind it, so that the step ends at its own report and leaves
            // nothing queued for a later step to find. Signals this blocked
            // to requeue them are unblocked again at the report; those the
            // guest blocked stay blocked. Nothing runs in between, so they
            // are then delivered in their original order once the guest
            // runs, each at a stop of its own.
            // The code the step's report carries besides `TRAP_TRACE`: x86
            // reports a stepped `syscall` with `TRAP_BRKPT`
            // (`is_step_report`). aarch64 reports a stepped `svc` with
            // `SI_USER`, which the kernel never takes first.
            #[cfg(target_arch = "x86_64")]
            let other_report_code = matches!(start.instruction, FlagsInstruction::Syscall { .. })
                .then_some(libc::TRAP_BRKPT);
            #[cfg(not(target_arch = "x86_64"))]
            let other_report_code = None;
            let (mut requeued, mut returned) = (0u64, 0u64);
            let mut own_perf_stop = false;
            while let Wait::Stopped(stopped, TraceEvent::Signal(sig)) = &wait
                && {
                    // A requeue below changes wait. Classify that new stop,
                    // not just the signal with which this loop began.
                    own_perf_stop = *sig == Signal::SIGTRAP
                        && self.synchronous_perf.is_some()
                        && self.owns_synchronous_perf_siginfo(&stopped.getsiginfo()?)?;
                    !own_perf_stop
                }
                && dequeued_ahead_of_step_report(stopped, *sig, other_report_code, returned)?
            {
                if sigtrap_queued {
                    // A SIGTRAP was queued before the step, so the step's
                    // report could not be queued too: the queued one is the
                    // guest's.
                    let Wait::Stopped(stopped, _) = wait else {
                        unreachable!("matched a stop");
                    };
                    return Err(HandleFailure::GuestSigtrap(stopped, "precise timer"));
                }
                let sig = *sig;
                let _ = observe(&wait, StepStop::Passing)?;
                let Wait::Stopped(stopped, _) = wait else {
                    unreachable!("matched a stop");
                };
                let bit = signal_bit(sig);
                let mask = stopped.getsigmask()?;
                if mask & bit == 0 {
                    stopped.setsigmask(mask | bit)?;
                    requeued |= bit;
                }
                returned |= bit;
                debug!(
                    "Requeueing {} that a timer step stopped at, behind the step's report",
                    sig
                );
                let running = step(
                    stopped,
                    StepRequest {
                        unit: StepUnit::Requeue(sig),
                        #[cfg(target_arch = "x86_64")]
                        regs: None,
                    },
                )?;
                #[cfg(target_arch = "aarch64")]
                breakpoints.resumed();
                wait = running.next_state_with_owner(waits).await?;
                #[cfg(target_arch = "aarch64")]
                note_stop(&mut breakpoints, &wait);
            }
            if requeued != 0
                && let Wait::Stopped(stopped, _) = &wait
            {
                let mask = stopped.getsigmask()?;
                stopped.setsigmask(mask & !requeued)?;
            }
            let pause_after_step = observe(&wait, StepStop::Final)? == StepObservation::Pause
                && matches!(wait, Wait::Stopped(_, TraceEvent::Signal(Signal::SIGTRAP)));
            // A notification of this timer's own that reaches the thread
            // during its steps is consumed, and the stepping goes on from
            // where the stop found it (`own_notification_during_steps`).
            // Handed on, it would reach the run loop as the event's
            // notification after the stop had already decided the event,
            // which then fires nowhere.
            if let Wait::Stopped(stopped, TraceEvent::Signal(signal)) = &wait
                && (*signal == MARKER_SIGNAL || own_perf_stop)
                && self.own_notification_during_steps(stopped)?
            {
                let Wait::Stopped(stopped, _) = wait else {
                    unreachable!("matched a stop");
                };
                #[cfg(target_arch = "x86_64")]
                let mut stopped = stopped;
                #[cfg(target_arch = "x86_64")]
                {
                    (guest_trap_flag, regs) =
                        remove_stepping_trap_flag(&mut stopped, &start, guest_trap_flag)?;
                }
                // A branch run, which lets the guest run, may have come part
                // of its way; its counter is checked as at any other stop.
                #[cfg(target_arch = "aarch64")]
                self.check_branch_run(&stopped, unit, current.rcbs(), target_rcb, None);
                #[cfg(target_arch = "aarch64")]
                let clock = self.read_clock_at(&stopped);
                #[cfg(not(target_arch = "aarch64"))]
                let clock = self.read_clock();
                current.catch_up(clock);
                task = stopped;
                if own_perf_stop {
                    // The standard SIGTRAP slot held the perf notification,
                    // not a step report. It has now been consumed, and no
                    // instruction or offset was counted for it. Recheck any
                    // genuinely pending guest trap before the next step.
                    sigtrap_queued = sigtrap_in_own_queue(&task)?;
                }
                continue;
            }
            // A stop during a branch run that is not its breakpoint's ends
            // the stepping like any other stop, with the breakpoints gone.
            // Any stop of a branch run checks its counter first, so a run
            // that escaped its breakpoints is reported, not passed on as if
            // stepping had kept short of the target. A SIGTRAP stop while one
            // was queued before the run is the guest's, which the match below
            // takes as at a single step's (`branch_run_stop_ends_stepping`).
            #[cfg(target_arch = "aarch64")]
            let wait = match (unit, wait) {
                (
                    StepUnit::ToBranch { stops, count, .. },
                    Wait::Stopped(new_task, TraceEvent::Signal(Signal::SIGTRAP)),
                ) if branch_run_stop_ends_stepping(sigtrap_queued, || {
                    is_branch_run_report(&new_task, &stops[..count])
                }) =>
                {
                    self.check_branch_run(&new_task, unit, current.rcbs(), target_rcb, None);
                    restore_breakpoints(breakpoints.regs(), &new_task);
                    return Err(HandleFailure::Event(Box::new(Wait::Stopped(
                        new_task,
                        TraceEvent::Signal(Signal::SIGTRAP),
                    ))));
                }
                (_, Wait::Stopped(new_task, event))
                    if !matches!(event, TraceEvent::Signal(Signal::SIGTRAP)) =>
                {
                    // The check reads the clock, at a stop that may not have
                    // made a ptrace request yet (`read_clock_at`).
                    self.check_branch_run(&new_task, unit, current.rcbs(), target_rcb, None);
                    // Nothing to restore after an exec (forgotten above).
                    restore_breakpoints(breakpoints.regs(), &new_task);
                    Wait::Stopped(new_task, event)
                }
                (_, wait) => wait,
            };
            task = match wait {
                // A SIGTRAP stop while one was queued before the step is that
                // SIGTRAP, the guest's: the step got no report. One a process
                // sent is passed on below, and the run loop delivers it
                // (`handle_sigtrap`); one with a trap's code would be taken
                // for a trap of Reverie's there, so the run ends instead.
                Wait::Stopped(new_task, TraceEvent::Signal(Signal::SIGTRAP))
                    if sigtrap_queued && !crate::task::is_sigtrap_sent_by_a_process(&new_task) =>
                {
                    return Err(HandleFailure::GuestSigtrap(new_task, "precise timer"));
                }
                // A syscall run to its exit stop completes its step; the
                // stop sends no signal.
                Wait::Stopped(new_task, event) if ran_syscall && is_syscall_stop(&event) => {
                    new_task
                }
                // a successful single step results in SIGTRAP stop
                #[cfg(target_arch = "x86_64")]
                Wait::Stopped(new_task, TraceEvent::Signal(Signal::SIGTRAP))
                    if !sigtrap_queued && matches!(is_step_report(&new_task, &start), Ok(true)) =>
                {
                    new_task
                }
                #[cfg(not(target_arch = "x86_64"))]
                Wait::Stopped(new_task, TraceEvent::Signal(Signal::SIGTRAP)) if !sigtrap_queued => {
                    // The clock is read below, and nothing at a single step's
                    // stop has made a ptrace request yet (x86 reads the
                    // registers here). A branch run's stop has.
                    if matches!(unit, StepUnit::Instruction | StepUnit::LastInstruction) {
                        self.switch_out(&new_task);
                    }
                    new_task
                }
                // Any other stop ends the stepping, and so does a SIGTRAP that
                // the step did not report, such as an `int3`'s, or one whose
                // siginfo cannot be read. The step's instruction may still
                // have run: a `syscall` stops at its seccomp stop after
                // loading r11, for example. The stop is passed on even if the
                // cleanup fails, because it can be an event, such as a new
                // child or a trap that Reverie handles, that must be handled.
                // A seccomp stop is passed on separately, as
                // `HandleFailure::SeccompStop`.
                //
                // How far the steps have come is kept for the stop's handler,
                // which continues them if the Tool does not observe the stop
                // (`Timer::disregard_stop`). The instruction ran if the stop
                // moved rip or the clock. A SIGTRAP from elsewhere that
                // arrives before the step leaves both, and one that arrives
                // during it replaces the step's report, so a step whose
                // instruction moves neither is then not counted. A `rep`
                // string instruction does that on every iteration but its
                // last, as does a jump to itself. Short of the target branch
                // the clock alone counts, so that costs nothing; past it, while
                // instructions are counted, such an instruction could make the
                // event land one instruction late, so the overshoot is recorded
                // instead (`uncounted_step_may_miscount`). Any other instruction
                // moves rip when it runs, so one that did not move it did not
                // run, and the next step runs it.
                #[cfg(target_arch = "x86_64")]
                Wait::Stopped(mut new_task, event) => {
                    self.interrupted = Some(
                        match remove_stepping_trap_flag(&mut new_task, &start, guest_trap_flag) {
                            Ok((_, regs)) => {
                                let clock = self.read_clock();
                                block_step_reached_target(unit, clock, target_rcb);
                                if regs.rip != start.rip || clock != start.clock {
                                    current.single_step_with_clock(clock);
                                } else if uncounted_step_may_miscount(&current, target_instr)
                                    && instruction_may_run_in_place(&new_task, start.rip)
                                {
                                    warn!(
                                        "A stop interrupted a single step {} instructions past \
                                         the precise timer target {} that moved neither rip nor \
                                         the counter; the step may have run",
                                        current.instr, target_rcb
                                    );
                                    get_pmu_config().emit_skid_overshoot_marker(clock, target_rcb);
                                    reverie::record_skid_overshoot();
                                }
                                Interruption::At(InterruptedSteps {
                                    steps: current,
                                    target_instr,
                                })
                            }
                            Err(err) => {
                                warn!(
                                    "Could not remove the single-step trap flag at {:?}: {:?}",
                                    event, err
                                );
                                Interruption::Lost
                            }
                        },
                    );
                    if matches!(event, TraceEvent::Seccomp) {
                        return Err(HandleFailure::SeccompStop(new_task));
                    }
                    return Err(HandleFailure::Event(Box::new(Wait::Stopped(
                        new_task, event,
                    ))));
                }
                #[cfg(not(target_arch = "x86_64"))]
                Wait::Stopped(new_task, TraceEvent::Seccomp) => {
                    return Err(HandleFailure::SeccompStop(new_task));
                }
                wait => return Err(HandleFailure::Event(Box::new(wait))),
            };
            // The step's report stop dequeued the thread's one SIGTRAP; a
            // syscall's exit stop dequeued nothing, and the syscall may have
            // queued one, delivered at the next resume.
            sigtrap_queued = ran_syscall && sigtrap_in_own_queue(&task)?;
            #[cfg(target_arch = "x86_64")]
            {
                (guest_trap_flag, regs) =
                    remove_stepping_trap_flag(&mut task, &start, guest_trap_flag)?;
            }
            #[cfg(target_arch = "aarch64")]
            self.check_branch_run(&task, unit, current.rcbs(), target_rcb, Some(&task));
            let clock = self.read_clock();
            if block_step_reached_target(unit, clock, target_rcb) {
                // Delivered at the observed counter, as a late notification
                // is; the marker makes the run fail closed.
                #[cfg(target_arch = "aarch64")]
                restore_breakpoints(breakpoints.regs(), &task);
                return Ok(task);
            }
            current.single_step_with_clock(clock);
            if pause_after_step {
                crate::task::WATCH_PAUSES_IN_TIMER_STEPS
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                // The observer asked for this step's stop to be handed on
                // (a gdb watch hit): keep how far the steps have come for
                // its handler, which continues them if the stop does not
                // decide the event (`Timer::disregard_stop`).
                self.interrupted = Some(Interruption::At(InterruptedSteps {
                    steps: current,
                    target_instr,
                }));
                return Err(HandleFailure::Event(Box::new(Wait::Stopped(
                    task,
                    TraceEvent::Signal(Signal::SIGTRAP),
                ))));
            }
        }
        #[cfg(target_arch = "aarch64")]
        restore_breakpoints(breakpoints.regs(), &task);
        debug!(
            "Timer reached its target {} with {} block steps or branch runs and {} single steps",
            current, block_steps, instruction_steps
        );
        // A notification still outstanding was merged into one already taken,
        // as standard signals coalesce; none can come for this event now.
        self.unnotified_overflows = 0;
        Ok(task)
    }

    /// Checks the counter after a branch run from counter `from` stopped, at
    /// `task`'s stop: at its breakpoint (`at_breakpoint`, the stopped thread)
    /// it must have moved by exactly the branches decoded for the end it
    /// stopped at, at any other stop by no more than the most at any end.
    /// Anything else ends branch runs for this thread; a counter at or past
    /// `target_rcb` is also reported as an overshoot
    /// ([`block_step_reached_target`]). The stop's pc is read only for a unit
    /// whose two ends differ in count. The clock is read only once the thread
    /// is switched out ([`TimerImpl::read_clock_at`]): a stop other than the
    /// run's own breakpoint has made no ptrace request before this.
    #[cfg(target_arch = "aarch64")]
    fn check_branch_run(
        &mut self,
        task: &Stopped,
        unit: StepUnit,
        from: u64,
        target_rcb: u64,
        at_breakpoint: Option<&Stopped>,
    ) {
        let StepUnit::ToBranch {
            stops,
            count,
            branches,
        } = unit
        else {
            return;
        };
        let clock = self.read_clock_at(task);
        let moved = clock.wrapping_sub(from);
        let at = at_breakpoint.map(|task| move || task.getregs().ok().map(|regs| regs.pc));
        if branch_run_consistent(stops, count, branches, moved, at) {
            return;
        }
        warn!(
            "A branch run from counter {from} retired {moved} branches, decoded {:?}; single \
             stepping from now on",
            &branches[..count]
        );
        BRANCH_RUN_MISMATCHES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.branch_runs_off = true;
        if at_breakpoint.is_none() {
            // The breakpoint stop's own path reports this after restoring.
            block_step_reached_target(unit, clock, target_rcb);
        }
    }

    /// The unit of the next step on aarch64, `clock` RCBs into a precise
    /// event whose target is `target_rcb`, with the hardware breakpoints it
    /// needs armed and any others of this stepping disarmed.
    ///
    /// A branch run lets the guest run until a hardware breakpoint stops it,
    /// before the instruction there executes (see [`decode_branch_run`] and
    /// [`crate::branch_step`]):
    /// - through the first stop point when that is a branch whose
    ///   successors are known (its encoding's, or the register's for BR, BLR
    ///   and RET from the branch itself), retiring that one branch, and only
    ///   when the counter stays short of the target after it;
    /// - otherwise up to the first stop point, retiring no branch, whenever
    ///   the counter is short of the target.
    ///
    /// A load-exclusive at pc runs with the code up to its store-exclusive
    /// as one unit, when that sequence decodes and cannot reach the target
    /// ([`crate::branch_step::exclusive_sequence`]). Single stepped, its store
    /// would fail on every attempt, since every stop between the load and the
    /// store clears the exclusive monitor, and a retry loop would spin until
    /// the target, where the same code run without a stop takes one attempt.
    ///
    /// The last stretch to the target, and its instruction offset, are then
    /// single stepped exactly as before, to the same delivery point.
    /// Everything else is single stepped: a stop point that is not such a
    /// branch, reached at pc; code that does not decode; a thread with fewer
    /// than two free breakpoint registers (they belong to someone else, and
    /// are never written); and a thread whose branch runs are off. A
    /// load-exclusive sequence single stepped for want of breakpoint
    /// registers is reported, once per process
    /// ([`report_stepped_exclusive_sequence`]).
    #[cfg(target_arch = "aarch64")]
    fn branch_run(
        &mut self,
        task: &Stopped,
        breakpoints: &mut Option<BranchBreakpoints>,
        clock: u64,
        target_rcb: u64,
    ) -> Result<StepUnit, TraceError> {
        let run = if !block_steps_enabled() || self.branch_runs_off || clock >= target_rcb {
            if self.branch_runs_off && clock < target_rcb {
                report_stepped_exclusive_sequence(
                    task,
                    None,
                    "branch runs are off for this thread",
                );
            }
            None
        } else {
            decode_branch_run(task, &task.getregs()?, clock, target_rcb)
        };
        let Some(BranchRunPlan {
            stops,
            count,
            branches,
            exclusive,
        }) = run
        else {
            // A breakpoint elsewhere stays armed: a single step's trap is
            // taken before the next instruction's breakpoint could match.
            // Registers are read only then, so forced single steps take the
            // path they took before branch runs.
            if let Some(armed) = breakpoints.as_mut() {
                armed.disarm_at(task, task.getregs()?.pc)?;
            }
            return Ok(StepUnit::Instruction);
        };
        if breakpoints.is_none() {
            match BranchBreakpoints::new(task) {
                Ok(Some(reserved)) => *breakpoints = Some(reserved),
                Ok(None) => {
                    debug!("Fewer than two free hardware breakpoints: single stepping");
                    self.branch_runs_off = true;
                    if exclusive {
                        report_stepped_exclusive_sequence(
                            task,
                            Some(stops[0]),
                            "the thread has fewer than two free hardware breakpoint registers",
                        );
                    }
                    return Ok(StepUnit::Instruction);
                }
                Err(TraceError::Errno(error)) => {
                    warn!("Hardware breakpoints unusable ({error}): single stepping");
                    self.branch_runs_off = true;
                    if exclusive {
                        report_stepped_exclusive_sequence(
                            task,
                            Some(stops[0]),
                            "the thread's hardware breakpoints are unusable",
                        );
                    }
                    return Ok(StepUnit::Instruction);
                }
                Err(error) => return Err(error),
            }
        }
        let armed = breakpoints.as_mut().expect("reserved above");
        if let Err(error) = armed.arm(task, &stops[..count]) {
            warn!("Could not arm hardware breakpoints ({error:?}): single stepping");
            self.branch_runs_off = true;
            armed.recover(task)?;
            return Ok(StepUnit::Instruction);
        }
        if exclusive {
            EXCLUSIVE_RUNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(StepUnit::ToBranch {
            stops,
            count,
            branches,
        })
    }

    /// Whether the signal stop `task`, which a step toward the active event
    /// reached, is a notification of this timer's own; if so, it is consumed.
    /// The event is being delivered, and the steps disabled the counter
    /// before they began ([`TimerImpl::disable_timer_before_stepping`]), so
    /// such a notification was raised before that and announces the event
    /// the steps deliver. On an NVIDIA Grace host a staged event's last
    /// programming can overflow a second time before the steps disable it;
    /// that notification is delivered as a step resumes the thread, before
    /// the step's instruction runs, or part of the way through a branch run,
    /// which lets the guest run.
    ///
    /// A guest can produce the same siginfo: it may queue itself the timer's
    /// signal with `POLL_IN` and the counter's descriptor number, or have an
    /// `F_SETSIG` descriptor of its own with that number. So an overflow's
    /// notification is taken as the timer's only while the kernel has
    /// recorded an overflow of the current programming that no stop has yet
    /// taken a notification for (`unnotified_overflows`), counted after the
    /// records written so far are collected. Otherwise, or where no records
    /// are mapped, the stop is handed on as any other stop is. The
    /// controller's artificial kick is taken as the run loop takes it
    /// ([`TimerImpl::controller_artificial_signal`]). The siginfo cannot tell
    /// a forged signal from a genuine notification while one is outstanding,
    /// and such a signal then uses that notification's count.
    fn own_notification_during_steps(&mut self, task: &Stopped) -> Result<bool, HandleFailure> {
        let signal = task.getsiginfo()?;
        self.owns_synchronous_perf_siginfo(&signal)?;
        let controller = self.controller_artificial_signal(&signal)?;
        if !self.generated_signal(&signal, controller) {
            return Ok(false);
        }
        if !controller {
            self.collect_overflow_records();
            debug!(
                unnotified_overflows = self.unnotified_overflows,
                "A notification of this timer's counter arrived during its steps"
            );
            if self.unnotified_overflows == 0 {
                return Ok(false);
            }
            self.note_overflow_notification();
            self.mark_overflows_consumed();
        } else {
            self.artificial_signal_sent = false;
        }
        debug!(
            si_code = signal.si_code,
            "A notification of this timer arrived during its steps; consuming it"
        );
        OWN_NOTIFICATIONS_DURING_STEPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(true)
    }

    /// Records a precise event whose notification found the thread at
    /// `rcb_actual`, past its target `rcb_target`, as a skid overshoot, with
    /// its detail, and returns `true`. A notification at or short of the
    /// target records nothing and returns `false`.
    fn record_late_delivery(&mut self, rcb_actual: u64, rcb_target: u64) -> bool {
        if !get_pmu_config().record_overshoot_if_past_target(rcb_actual, rcb_target) {
            return false;
        }
        let detail = self.overflow_evidence().detail(
            self.guest_tid,
            SkidOvershootKind::DeliveredLate,
            rcb_actual,
            rcb_target,
        );
        warn!(
            "Precise timer interrupt arrived after target: {detail}; delivering timer event \
             at the observed counter"
        );
        reverie::record_skid_overshoot_detail(detail);
        #[cfg(test)]
        count_host_timed(|events| events.overshoot += 1);
        true
    }

    /// Records the notification of a precise event that found the thread at
    /// `ctr`, at or past its target `clock_target`, as a skid overshoot, with
    /// its detail, and returns `true`, whatever the instruction `offset`: the
    /// counter cannot show how many instructions ran past the target branch,
    /// so no step can place the event. A notification short of the target
    /// records nothing and returns `false`.
    fn record_notification_at_or_past_target(
        &mut self,
        ctr: u64,
        clock_target: u64,
        offset: u64,
    ) -> bool {
        if !get_pmu_config().record_offset_notification_at_or_past_target(ctr, clock_target, offset)
        {
            return false;
        }
        let detail = self.overflow_evidence().detail(
            self.guest_tid,
            SkidOvershootKind::DeliveredLate,
            ctr,
            clock_target,
        );
        warn!(
            "Precise timer notification at or past target: {detail} offset={offset}; delivering \
             the timer event at the observed counter"
        );
        reverie::record_skid_overshoot_detail(detail);
        #[cfg(test)]
        count_host_timed(|events| events.overshoot += 1);
        true
    }

    /// The unit of the next step from `start`, `clock` RCBs into a precise
    /// event whose target is `target_rcb`.
    ///
    /// A block step runs the guest up to and including the next taken
    /// branch, so it retires at most the conditional branches in the
    /// straight-line code from rip to the first unconditional near jump,
    /// call or return: a taken conditional branch ends the block early, and
    /// one that is not taken falls through. That is the decoded bound (see
    /// [`decode_block_bound`]). The step is a block step only if the bound
    /// is below the RCBs left to the target, so that the block cannot reach
    /// it: the counter then stays short of the target, and the last stretch
    /// is single stepped exactly as before, to the same delivery point.
    /// This holds whatever the processor's RCB event counts, taken
    /// conditional branches only or all of them, since the bound counts
    /// every conditional branch the block may retire.
    ///
    /// Everything else is single stepped: a guest that has set TF itself,
    /// a step that restarts a syscall or starts at an instruction whose
    /// stepped TF needs repair ([`FlagsInstruction`]), code that is not
    /// 64-bit, and a bound that does not decode (see
    /// [`decode_block_bound`] for what it refuses).
    #[cfg(target_arch = "x86_64")]
    fn step_unit(
        &mut self,
        task: &Stopped,
        regs: &Regs,
        start: &StepStart,
        guest_trap_flag: bool,
        clock: u64,
        target_rcb: u64,
    ) -> StepUnit {
        if !block_steps_enabled()
            || guest_trap_flag
            || start.instruction != FlagsInstruction::Other
            || regs.orig_rax as i32 != -1
            || regs.cs != USER64_CS
            || clock >= target_rcb
        {
            return StepUnit::Instruction;
        }
        match self.block_bounds.bound(task, regs.rip) {
            Some(branches) if u64::from(branches) < target_rcb - clock => StepUnit::Block,
            _ => StepUnit::Instruction,
        }
    }

    /// Imagine our skid margin is 50 RCBs, and we set the timer for 5 RCBs.
    /// Since we step for 50, the timer will trigger multiple times unless we
    /// disable it before stepping. This would count as a state machine
    /// transition and errantly cancel the delivery of the timer event.
    ///
    /// This ends the programming, so that no later stop takes the event,
    /// delivered or cancelled, for one whose notification was lost.
    fn disable_timer_before_stepping(&mut self) {
        self.timer
            .disable()
            .expect("Must be able to disable timer before stepping");
        self.overflow_period = None;
    }
}

/// Whether an interrupted single step that moved neither rip nor the clock,
/// and so is not counted, may make the event land one instruction late, if
/// its instruction can run in place ([`instruction_may_run_in_place`]): it
/// may once the steps are counting instructions past the target branch.
/// Short of the target branch only the clock counts.
#[cfg(target_arch = "x86_64")]
fn uncounted_step_may_miscount(current: &ClockCounter, target_instr: u64) -> bool {
    target_instr > 0 && current.rcbs() >= current.target_rcb
}

/// [`runs_in_place`] for the guest instruction at `ip`. Code that cannot be
/// read counts as able to.
#[cfg(target_arch = "x86_64")]
fn instruction_may_run_in_place(task: &Stopped, ip: u64) -> bool {
    /// The longest x86 instruction, in bytes.
    const LONGEST: usize = 15;
    let mut code = CodeReader {
        task,
        word_addr: None,
        word: [0; 8],
    };
    let mut bytes = [0u8; LONGEST];
    let mut len = 0;
    while len < LONGEST {
        match code.byte(ip.wrapping_add(len as u64)) {
            Some(byte) => bytes[len] = byte,
            None => break,
        }
        len += 1;
    }
    runs_in_place(ip, &bytes[..len])
}

/// Whether the 64-bit instruction at the start of `code`, whose first byte
/// is at `ip`, can run without moving rip: a `rep` or `repne` string
/// instruction, which repeats in place until its count runs out, a direct
/// branch to itself, or an indirect branch or a return, whose target is not
/// decoded (a return's comes from the stack, which can hold its own address).
/// Bytes that do not decode count as able to.
#[cfg(target_arch = "x86_64")]
fn runs_in_place(ip: u64, code: &[u8]) -> bool {
    use iced_x86::Decoder;
    use iced_x86::DecoderOptions;
    use iced_x86::FlowControl;
    use iced_x86::Instruction;

    let mut decoder = Decoder::with_ip(64, code, ip, DecoderOptions::NONE);
    let mut instruction = Instruction::default();
    if !decoder.can_decode() {
        return true;
    }
    decoder.decode_out(&mut instruction);
    if instruction.is_invalid() {
        return true;
    }
    match instruction.flow_control() {
        FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch | FlowControl::Call => {
            instruction.near_branch_target() == ip
        }
        FlowControl::IndirectBranch | FlowControl::IndirectCall | FlowControl::Return => true,
        _ => {
            instruction.is_string_instruction()
                && (instruction.has_rep_prefix() || instruction.has_repne_prefix())
        }
    }
}

/// Whether `unit` is a block step or a branch run, which may retire branches
/// as far as their decode allows. A single instruction, however the step
/// runs it (`Instruction`, `LastInstruction`, and on x86 `Syscall`), and the
/// halves of a step that go on from its own stops (`SyscallExit`, `Requeue`)
/// are not.
fn block_step(unit: StepUnit) -> bool {
    match unit {
        #[cfg(target_arch = "x86_64")]
        StepUnit::Block => true,
        #[cfg(target_arch = "aarch64")]
        StepUnit::ToBranch { .. } => true,
        _ => false,
    }
}

/// Whether a block step left the counter at `clock`, at or past the precise
/// target `target_rcb`, which the decoded bound rules out. If it did, the
/// delivery point may be passed, so this is recorded as a skid overshoot,
/// with its marker, and the run fails closed as for a late notification.
fn block_step_reached_target(unit: StepUnit, clock: u64, target_rcb: u64) -> bool {
    if !block_step(unit) || clock < target_rcb {
        return false;
    }
    warn!(
        "A block step or branch run reached the precise timer target {} (clock {}), which its \
         decode rules out; delivering the timer event at the observed counter",
        target_rcb, clock
    );
    get_pmu_config().emit_skid_overshoot_marker(clock, target_rcb);
    reverie::record_skid_overshoot();
    true
}

/// The code segment selector of 64-bit user code on x86-64 Linux
/// (`__USER_CS`). Other code, such as 32-bit compatibility code, is single
/// stepped.
#[cfg(target_arch = "x86_64")]
const USER64_CS: u64 = 0x33;

/// How many bytes of code from rip a block bound decodes at most. The bytes
/// sit in a buffer aligned to twice this, so they never include the byte just
/// below a multiple of 4 GiB of the buffer's own address, where iced-x86
/// 1.21.0 overflows (see `decode_each` in reverie-liteinst's census,
/// <https://github.com/rrnewton/reverie/issues/855>).
#[cfg(target_arch = "x86_64")]
const BLOCK_WINDOW: usize = 512;

#[cfg(target_arch = "x86_64")]
#[repr(C, align(1024))]
struct CodeWindow([u8; 2 * BLOCK_WINDOW]);

/// What one block step from an address can retire, decoded from its code.
#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BlockBound {
    /// The most conditional branches one block step can retire, or `None` if
    /// it must be single stepped.
    branches: Option<u32>,
    /// How many bytes from the address decided it, or `None` if the decoded
    /// window ran out first (the bound is then `None`).
    decided_by: Option<usize>,
}

/// Decodes the straight-line 64-bit code in `code`, whose first byte is at
/// `ip`, up to the first instruction that ends a block step for certain: a
/// near unconditional jump, call or return. A block step from `ip` runs at
/// most that far, so it retires at most the conditional branches before it
/// (`Jcc`, `JrCXZ` and `LOOPcc`, each counted whether or not it is taken).
///
/// The bound is `None`, and the step a single step, if the code has, before
/// that instruction, anything a block step must not run without the single
/// step's own handling: an instruction whose stepped TF Linux or
/// [`remove_stepping_trap_flag`] must repair (`pushf`, `popf`, `iret`,
/// `uiret`, `syscall`, `sysenter`, a load of SS), an interrupt or exception
/// instruction (`int`, `int3`, `ud2`, ...), a far transfer, a transactional
/// region instruction, or bytes that do not decode. It is `None` too if the
/// window ends first. Only a bound decided by whole decoded instructions has
/// `decided_by`, and only such a bound is cached.
#[cfg(target_arch = "x86_64")]
fn decode_block_bound(ip: u64, code: &[u8]) -> BlockBound {
    use iced_x86::Decoder;
    use iced_x86::DecoderOptions;
    use iced_x86::FlowControl;
    use iced_x86::Instruction;
    use iced_x86::Mnemonic;
    use iced_x86::Register;

    let refused = |decided_by: usize| BlockBound {
        branches: None,
        decided_by: Some(decided_by),
    };
    let mut decoder = Decoder::with_ip(64, code, ip, DecoderOptions::NONE);
    let mut instruction = Instruction::default();
    let mut branches = 0u32;
    while decoder.can_decode() {
        decoder.decode_out(&mut instruction);
        let decided_by = decoder.position();
        if instruction.is_invalid() {
            // Not cached: how many bytes the decoder examined to refuse
            // them, or to run out of them, is not its position.
            return BlockBound {
                branches: None,
                decided_by: None,
            };
        }
        let repaired = matches!(
            instruction.mnemonic(),
            Mnemonic::Pushf
                | Mnemonic::Pushfd
                | Mnemonic::Pushfq
                | Mnemonic::Popf
                | Mnemonic::Popfd
                | Mnemonic::Popfq
                | Mnemonic::Iret
                | Mnemonic::Iretd
                | Mnemonic::Iretq
                | Mnemonic::Uiret
                | Mnemonic::Syscall
                | Mnemonic::Sysenter
                | Mnemonic::Sysexit
                | Mnemonic::Sysexitq
                | Mnemonic::Sysret
                | Mnemonic::Sysretq
                | Mnemonic::Lss
                | Mnemonic::Retf
        ) || (matches!(instruction.mnemonic(), Mnemonic::Mov | Mnemonic::Pop)
            && instruction.op0_register() == Register::SS)
            || instruction.is_jmp_far()
            || instruction.is_jmp_far_indirect()
            || instruction.is_call_far()
            || instruction.is_call_far_indirect();
        if repaired {
            return refused(decided_by);
        }
        match instruction.flow_control() {
            FlowControl::Next => {}
            FlowControl::ConditionalBranch => branches += 1,
            FlowControl::UnconditionalBranch
            | FlowControl::IndirectBranch
            | FlowControl::Call
            | FlowControl::IndirectCall
            | FlowControl::Return => {
                return BlockBound {
                    branches: Some(branches),
                    decided_by: Some(decided_by),
                };
            }
            FlowControl::Interrupt | FlowControl::Exception | FlowControl::XbeginXabortXend => {
                return refused(decided_by);
            }
        }
    }
    BlockBound {
        branches: None,
        decided_by: None,
    }
}

/// `si_code` of a hardware breakpoint's SIGTRAP
/// (include/uapi/asm-generic/siginfo.h).
#[cfg(target_arch = "aarch64")]
const TRAP_HWBKPT: i32 = 4;

/// The branch run from the registers `regs`, `clock` RCBs into a precise
/// event whose target is `target_rcb` (see [`TimerImpl::branch_run`]): the
/// addresses whose breakpoints end it, how many of them, and the branches it
/// retires.
///
/// A load-exclusive at pc is planned first: the sequence up to its
/// store-exclusive runs as one unit ([`crate::branch_step::exclusive_sequence`])
/// if even its longest path leaves the counter short of the target, and is
/// single stepped otherwise. The unit's ends lie outside the sequence, so no
/// breakpoint stops it between its load and its store, and each end has the
/// one count of the one straight-line path that reaches it. A store that
/// fails in the unit, because the host interrupted the guest between its load
/// and its store, fails as it would without the timer: the unit stops at the
/// instruction after the store, and the retry branch is planned from there
/// like any other, so retries are counted, not run past a breakpoint.
///
/// The run from pc meets the first stop point at or after pc, `at`. If that
/// is a branch whose successors are known, and one more branch leaves the
/// counter short of the target, the run retires it and ends, for each
/// successor, at the last address of the straight-line path from it that is
/// outside `[pc, at]` (a breakpoint inside would stop the run before the
/// branch): the successor's own first stop point, or, for a path that runs
/// back into `[pc, at]` (a loop of one block), the instruction just before
/// pc. Otherwise the run ends at `at`, retiring nothing. A register branch's
/// successor is known only from `at == pc`, where the register is current.
///
/// A run's breakpoint stop is a forced SIGTRAP, which, like a single step's,
/// resets a blocked or ignored SIGTRAP. The step shield that prepares each
/// unit decodes only the instruction at pc, and that is enough for a run
/// too: every instruction that raises SIGTRAP itself (BRK, SVC and the other
/// exception-generating instructions) is a stop point, so a run neither
/// starts at nor executes one. A load-exclusive unit starts at its
/// load-exclusive, which raises no SIGTRAP, and executes only instructions
/// that are not stop points and conditional branches, so this holds for it
/// too ([`crate::branch_step::exclusive_sequence`] refuses anything else). The shield leaves SIGTRAP unblocked for the
/// whole run rather than one instruction; the guest makes no syscall and
/// takes no trap of its own before the run ends, so it cannot tell.
///
/// A guest `rt_sigreturn` is an `svc` (x8 = 139), so it is a stop point as
/// well, and a run never executes one. That is the only instruction that can
/// change the guest's signal mask without a stop where no seccomp stop
/// reports it. So a shield that decides from the instruction at pc whether a
/// unit can change the mask may treat a run as it treats a single step. A
/// change that lets a run execute an `svc` must turn such a shortcut off for
/// runs (`branch_step::tests::an_rt_sigreturn_ends_a_run_before_it`).
#[cfg(target_arch = "aarch64")]
fn decode_branch_run(
    task: &Stopped,
    regs: &Regs,
    clock: u64,
    target_rcb: u64,
) -> Option<BranchRunPlan> {
    use crate::branch_step::STOP_WINDOW;
    use crate::branch_step::Stop;
    use crate::branch_step::exclusive_sequence;
    use crate::branch_step::first_stop;

    let mut code = [0u8; 4 * STOP_WINDOW];
    let pc = regs.pc;
    let len = read_code(task, pc, &mut code);
    if let Some(sequence) = exclusive_sequence(pc, &code[..len]) {
        // One unit or nothing: a sequence that could reach the target is
        // single stepped as before, so that the event lands where single
        // steps land it. Its store may then fail, as it does there.
        return (clock + sequence.most() < target_rcb).then_some(BranchRunPlan {
            stops: sequence.stops,
            count: sequence.count,
            branches: sequence.branches,
            exclusive: true,
        });
    }
    let (at, stop) = first_stop(pc, &code[..len])?;
    let mut stop_after = |from: u64| {
        let len = read_code(task, from, &mut code);
        first_stop(from, &code[..len])
    };
    let through = (clock + 1 < target_rcb)
        .then(|| match stop {
            Stop::Register { .. } if at != pc => None,
            stop => stop.successors(at, &regs.regs),
        })
        .flatten()
        .and_then(|(successors, count)| {
            let mut ends = [0u64; 2];
            for (end, &successor) in ends.iter_mut().zip(&successors[..count]) {
                let (next, _) = stop_after(successor)?;
                *end = if !(pc..=at).contains(&next) {
                    next
                } else if successor < pc {
                    pc - 4
                } else {
                    return None;
                };
            }
            Some(if count == 1 || ends[0] == ends[1] {
                ([ends[0], ends[0]], 1, 1)
            } else {
                (ends, 2, 1)
            })
        });
    through
        .or_else(|| (at != pc).then_some(([at, at], 1, 0)))
        .map(|(stops, count, branches)| BranchRunPlan {
            stops,
            count,
            branches: [branches, branches],
            exclusive: false,
        })
}

/// A branch run as [`decode_branch_run`] plans it: its breakpoints'
/// addresses `stops[..count]`, the branches it retires on the way to each,
/// and whether it runs a load-exclusive sequence as one unit.
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BranchRunPlan {
    stops: [u64; 2],
    count: usize,
    branches: [u64; 2],
    exclusive: bool,
}

/// Reports, once per process, that a load-exclusive sequence at the stopped
/// thread's pc is single stepped although branch runs are on, for `reason`:
/// its store-exclusive then fails on every attempt, and its retry loop, if
/// it has one, retires branches until the timer's target, where a run
/// without stops takes one attempt. A `decoded` sequence was found by
/// [`decode_branch_run`]; otherwise the code at pc is read, and only a
/// sequence that would run as a unit is reported. That costs every stepped
/// instruction one register read and one 4-byte code read while branch runs
/// are off and nothing is reported yet; the window is read and decoded only
/// at a load-exclusive (`crate::branch_step::probe_exclusive_sequence`). `REVERIE_BLOCK_STEP=0`,
/// which turns branch runs off on purpose, is not reported.
#[cfg(target_arch = "aarch64")]
fn report_stepped_exclusive_sequence(task: &Stopped, decoded: Option<u64>, reason: &str) {
    static REPORTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if REPORTED.load(std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let Ok(regs) = task.getregs() else {
        return;
    };
    if decoded.is_none()
        && !crate::branch_step::probe_exclusive_sequence(regs.pc, |addr, buf| {
            read_code(task, addr, buf)
        })
    {
        return;
    }
    if REPORTED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    warn!(
        "Single stepping the load-exclusive sequence at {:#x} toward a precise timer target \
         because {reason}: a stop between its load and store clears the exclusive monitor, so \
         its store fails on every attempt and a retry loop runs until the target, unlike the \
         same code run without stops.",
        regs.pc
    );
}

/// Whether the SIGTRAP stop of a branch run is its breakpoint's: a hardware
/// breakpoint trap at one of the run's stop points.
#[cfg(target_arch = "aarch64")]
fn is_branch_run_report(task: &Stopped, stops: &[u64]) -> bool {
    matches!(task.getsiginfo(), Ok(info) if info.si_code == TRAP_HWBKPT)
        && matches!(task.getregs(), Ok(regs) if stops.contains(&regs.pc))
}

/// Two hardware breakpoint registers of a thread that branch runs use, for
/// one approach to a precise target.
///
/// They are two that were not enabled when the approach began. The others
/// belong to someone else (a debugger of the guest, or the guest's own
/// breakpoints) and are written back unchanged, as Linux writes registers
/// from the first. Every return from the approach leaves the two as they
/// were found: its ordinary returns through [`restore_breakpoints`], and
/// every other return, an error's `?` included, through
/// [`crate::branch_step::Borrowed`], at the last stop the approach saw.
#[cfg(target_arch = "aarch64")]
#[derive(Debug)]
struct BranchBreakpoints {
    /// The registers as the approach found them.
    saved: safeptrace::HwBreakpoints,
    /// The registers as last written.
    current: safeptrace::HwBreakpoints,
    /// The two registers used.
    slots: [usize; 2],
}

#[cfg(target_arch = "aarch64")]
impl BranchBreakpoints {
    /// The thread's first two free breakpoint registers, if it has two and
    /// Linux can reserve both.
    ///
    /// Linux registers a ptrace breakpoint for each register written, and
    /// stops at the first that fails, so the two are first written as they
    /// are (disabled): that reserves both hardware slots, or fails with
    /// ENOSPC when others (the guest's own `perf_event_open` breakpoints)
    /// hold them, before anything is enabled. A later write then only
    /// changes registered breakpoints.
    ///
    /// The two stay registered, disabled, until the thread execs or exits:
    /// ptrace has no request that unregisters one. From its first branch run
    /// on, the thread's own `perf_event_open` breakpoints therefore find two
    /// fewer free slots (of six on Neoverse V2), and may get ENOSPC where a
    /// run with `REVERIE_BLOCK_STEP=0` would not.
    fn new(task: &Stopped) -> Result<Option<Self>, TraceError> {
        let saved = task.hw_breakpoints()?;
        let enabled = saved.regs[..saved.slots()].iter().map(|reg| reg.enabled());
        let Some(slots) = crate::branch_step::free_slots(enabled) else {
            return Ok(None);
        };
        match task.set_hw_breakpoints(&saved, slots[1] + 1) {
            Ok(()) => Ok(Some(Self {
                saved,
                current: saved,
                slots,
            })),
            Err(TraceError::Errno(Errno::ENOSPC)) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Disarms a used register whose breakpoint is at `pc`, where a single
    /// step is about to start.
    fn disarm_at(&mut self, task: &Stopped, pc: u64) -> Result<(), TraceError> {
        let mut next = self.current;
        for &slot in &self.slots {
            if next.regs[slot].enabled() && next.regs[slot].addr == pc {
                next.regs[slot] = self.saved.regs[slot];
            }
        }
        self.write(task, next)
    }

    /// After a failed write, which Linux may have applied in part: reads
    /// the registers back, then disarms both used registers.
    fn recover(&mut self, task: &Stopped) -> Result<(), TraceError> {
        self.current = task.hw_breakpoints()?;
        self.arm(task, &[])
    }

    /// Writes `next` if it differs from the registers as last written.
    fn write(&mut self, task: &Stopped, next: safeptrace::HwBreakpoints) -> Result<(), TraceError> {
        if next != self.current {
            task.set_hw_breakpoints(&next, self.slots[1] + 1)?;
            self.current = next;
        }
        Ok(())
    }

    /// Arms breakpoints at `stops` (at most two) and disarms the other used
    /// register, writing only if that changes a register: a breakpoint
    /// stays armed while its address stays a stop point.
    fn arm(&mut self, task: &Stopped, stops: &[u64]) -> Result<(), TraceError> {
        let mut next = self.current;
        for (index, &slot) in self.slots.iter().enumerate() {
            next.regs[slot] = match stops.get(index) {
                Some(&at) => safeptrace::HwBreakpoint::at(at),
                None => self.saved.regs[slot],
            };
        }
        self.write(task, next)
    }
}

/// Leaves the breakpoint registers branch runs used as the approach found
/// them. A thread that cannot be written to has left its stop (it is dying),
/// and its registers go with it.
#[cfg(target_arch = "aarch64")]
fn restore_breakpoints(breakpoints: &mut Option<BranchBreakpoints>, task: &Stopped) {
    if let Some(mut armed) = breakpoints.take()
        && let Err(error) = armed.arm(task, &[]).or_else(|_| armed.recover(task))
    {
        warn!("Could not restore hardware breakpoints after branch runs: {error:?}");
    }
}

/// An early return from an approach gives its breakpoints back at the
/// generation's stop, which the guard knows the thread to be in.
#[cfg(target_arch = "aarch64")]
impl crate::branch_step::GiveBack for BranchBreakpoints {
    type Stop = safeptrace::TraceeGeneration;

    fn give_back(self, stop: &Self::Stop) {
        restore_breakpoints(&mut Some(self), &stop.assume_stopped());
    }
}

/// Reads up to `buf.len()` bytes of guest code at `addr`, and returns how
/// many it read: fewer where the code is unmapped or unreadable.
fn read_code(task: &Stopped, addr: u64, buf: &mut [u8]) -> usize {
    match Addr::<u8>::from_raw(addr as usize) {
        Some(addr) => task.read(addr, buf).unwrap_or(0),
        None => 0,
    }
}

/// Decoded block bounds by code address, for one guest thread.
///
/// An entry keeps the exact code bytes that decided it, and a lookup reads
/// those bytes from the guest again and uses the entry only if they are
/// unchanged. The bound depends on nothing but those bytes and the address,
/// so an entry can never be stale, whatever changed the code or the
/// mappings meanwhile (munmap, mprotect, mremap, mmap, exec, a write through
/// /proc, process_vm_writev or PTRACE_POKETEXT, or a patcher's), without
/// relying on observing any of them. A hit saves the decode, not the read.
/// [`BLOCK_STEP_VERIFY_CACHE_ENV`] checks each hit against a fresh decode.
#[cfg(target_arch = "x86_64")]
#[derive(Default)]
struct BlockBounds {
    entries: std::collections::HashMap<u64, (Box<[u8]>, Option<u32>)>,
}

#[cfg(target_arch = "x86_64")]
impl std::fmt::Debug for BlockBounds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlockBounds")
            .field("entries", &self.entries.len())
            .finish()
    }
}

#[cfg(target_arch = "x86_64")]
impl BlockBounds {
    /// Entries kept before the cache starts over.
    const CAPACITY: usize = 4096;

    /// The bound of a block step from `rip` (see [`decode_block_bound`]).
    fn bound(&mut self, task: &Stopped, rip: u64) -> Option<u32> {
        use std::sync::atomic::Ordering::Relaxed;
        let mut window = CodeWindow([0; 2 * BLOCK_WINDOW]);
        if let Some((code, branches)) = self.entries.get(&rip) {
            let current = &mut window.0[..code.len()];
            if read_code(task, rip, current) == code.len() && *current == **code {
                BLOCK_BOUND_HITS.fetch_add(1, Relaxed);
                if verify_block_bound_cache() {
                    let mut fresh = CodeWindow([0; 2 * BLOCK_WINDOW]);
                    let len = read_code(task, rip, &mut fresh.0[..BLOCK_WINDOW]);
                    let decoded = decode_block_bound(rip, &fresh.0[..len]).branches;
                    assert_eq!(
                        decoded, *branches,
                        "the block bound cached for {rip:#x} differs from a fresh decode"
                    );
                }
                return *branches;
            }
        }
        BLOCK_BOUND_MISSES.fetch_add(1, Relaxed);
        let len = read_code(task, rip, &mut window.0[..BLOCK_WINDOW]);
        let bound = decode_block_bound(rip, &window.0[..len]);
        if let Some(decided_by) = bound.decided_by {
            if self.entries.len() >= Self::CAPACITY {
                self.entries.clear();
            }
            self.entries
                .insert(rip, (window.0[..decided_by].into(), bound.branches));
        }
        bound.branches
    }
}

/// The x86 trap flag (TF) in RFLAGS.
#[cfg(target_arch = "x86_64")]
const TRAP_FLAG: u64 = 0x100;

/// TF in the second byte of a flags image in memory.
#[cfg(target_arch = "x86_64")]
const TRAP_FLAG_HIGH_BYTE: u8 = (TRAP_FLAG >> 8) as u8;

/// Where `rt_sigreturn` reads the RFLAGS it restores, relative to the stack
/// pointer at its `syscall`. The signal frame's `ucontext` starts there, just
/// past the return address that the handler's `ret` popped.
#[cfg(target_arch = "x86_64")]
const SIGRETURN_FLAGS_OFFSET: u64 = (core::mem::offset_of!(libc::ucontext_t, uc_mcontext)
    + core::mem::offset_of!(libc::mcontext_t, gregs)
    + libc::REG_EFL as usize * core::mem::size_of::<libc::greg_t>())
    as u64;

/// The instruction a single step runs, as far as the step can leave the TF
/// that stepping sets where the guest sees it. `at` is the address of the
/// instruction, with its prefixes, `end` the address just past it, where a
/// step that completes it stops, and `loads` the loads of SS that the step
/// runs before it.
#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FlagsInstruction {
    /// `pushf` stores RFLAGS, including the stepping TF, on the stack.
    Pushf {
        end: u64,
    },
    /// `popf` loads RFLAGS from the stack, and Linux then treats TF as the
    /// guest's.
    Popf {
        end: u64,
    },
    /// `popf` in the same step as the loads of SS before it. Linux looks only
    /// at the first instruction of a step, so it can hide the TF this loads.
    PopfAfterMovSs {
        end: u64,
    },
    /// `iret` loads RFLAGS like `popf`, and rip and rsp from the stack too.
    Iret {
        at: u64,
        loads: SsLoads,
    },
    /// `syscall` saves RFLAGS in r11, and the kernel returns it there.
    Syscall {
        at: u64,
        end: u64,
        loads: SsLoads,
    },
    Other,
}

/// The most consecutive loads of SS before an instruction that the decoder
/// follows.
///
/// A step that starts at a longer chain decodes as `Other`. Should the
/// processor run the whole chain and the `pushf`, `popf`, `iret` or `syscall`
/// after it in that one step, the stepping's TF is not removed from where
/// that instruction leaves it, the guest's stack, RFLAGS or r11, and the
/// guest sees TF set; a stepped `syscall`'s report is then also taken for a
/// trap of the guest's.
#[cfg(target_arch = "x86_64")]
const MAX_SS_LOADS: usize = 4;

/// The addresses of the loads of SS that a step runs before its instruction.
#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SsLoads {
    addrs: [u64; MAX_SS_LOADS],
    len: usize,
}

#[cfg(target_arch = "x86_64")]
impl SsLoads {
    const NONE: Self = Self {
        addrs: [0; MAX_SS_LOADS],
        len: 0,
    };

    fn contains(&self, addr: u64) -> bool {
        self.addrs[..self.len].contains(&addr)
    }
}

/// What a single step starts from.
#[cfg(target_arch = "x86_64")]
struct StepStart {
    instruction: FlagsInstruction,
    rip: u64,
    rsp: u64,
    rax: u64,
    clock: u64,
}

/// Reads guest code in aligned words with PTRACE_PEEKDATA, which also reads
/// execute-only pages and never reads past the word holding the last byte
/// examined.
#[cfg(target_arch = "x86_64")]
struct CodeReader<'a> {
    task: &'a Stopped,
    word_addr: Option<u64>,
    word: [u8; 8],
}

#[cfg(target_arch = "x86_64")]
impl CodeReader<'_> {
    fn byte(&mut self, addr: u64) -> Option<u8> {
        if self.word_addr != Some(addr & !7) {
            self.word = read_aligned_word(self.task, addr & !7).ok()?.to_ne_bytes();
            self.word_addr = Some(addr & !7);
        }
        Some(self.word[(addr & 7) as usize])
    }
}

/// The errors with which a syscall asks Linux to restart it when no handler
/// runs: ERESTARTSYS, ERESTARTNOINTR, ERESTARTNOHAND and
/// ERESTART_RESTARTBLOCK (include/linux/errno.h).
#[cfg(target_arch = "x86_64")]
const RESTART_ERRORS: [i64; 4] = [-512, -513, -514, -516];

/// The instruction that the next step of a guest with `regs` runs.
///
/// That is the instruction at rip, unless the guest is stopped at the end of
/// a syscall that asks to be restarted, which a signal or task work has
/// interrupted. Resuming it without a signal, as a step does, makes Linux move
/// rip back over the `syscall` and run it again (arch_do_signal_or_restart).
/// Linux reads the syscall number from the low 32 bits of orig_rax, and
/// orig_rax is -1 if the stop was not in a syscall.
#[cfg(target_arch = "x86_64")]
fn stepped_instruction(task: &Stopped, regs: &Regs) -> FlagsInstruction {
    if regs.orig_rax as i32 != -1 && RESTART_ERRORS.contains(&(regs.rax as i64)) {
        let restarted = flags_instruction(task, regs.rip.wrapping_sub(2));
        if matches!(restarted, FlagsInstruction::Syscall { end, .. } if end == regs.rip) {
            return restarted;
        }
    }
    flags_instruction(task, regs.rip)
}

/// Decodes enough of the instruction at `ip` to tell whether it is `pushf`,
/// `popf`, `iret` or `syscall`, with any prefixes.
///
/// A `mov` to SS holds back the debug trap until the next instruction has
/// run, so a step that starts there runs both, and the second decides what
/// the step leaks. Code that cannot be read is `Other`; the step itself then
/// reports the fault.
#[cfg(target_arch = "x86_64")]
fn flags_instruction(task: &Stopped, ip: u64) -> FlagsInstruction {
    let mut code = CodeReader {
        task,
        word_addr: None,
        word: [0; 8],
    };
    decode_flags_instruction(ip, &mut |addr| code.byte(addr))
}

/// [`flags_instruction`] for the code that `byte` reads.
#[cfg(target_arch = "x86_64")]
fn decode_flags_instruction(ip: u64, byte: &mut dyn FnMut(u64) -> Option<u8>) -> FlagsInstruction {
    /// The longest x86 instruction, in bytes.
    const MAX_INSTRUCTION_LEN: u64 = 15;
    let mut start = ip;
    let mut loads = SsLoads::NONE;
    let mut addr = ip;
    while addr < start.saturating_add(MAX_INSTRUCTION_LEN) {
        let Some(opcode) = byte(addr) else {
            return FlagsInstruction::Other;
        };
        match opcode {
            0x9c => return FlagsInstruction::Pushf { end: addr + 1 },
            0x9d if loads.len > 0 => return FlagsInstruction::PopfAfterMovSs { end: addr + 1 },
            0x9d => return FlagsInstruction::Popf { end: addr + 1 },
            0xcf => return FlagsInstruction::Iret { at: start, loads },
            0x0f if byte(addr + 1) == Some(0x05) => {
                return FlagsInstruction::Syscall {
                    at: start,
                    end: addr + 2,
                    loads,
                };
            }
            // `mov ss, r/m16`. Of consecutive loads of SS, Intel documents
            // only the first as sure to hold the trap back, but an AMD EPYC
            // runs two and the `syscall` after them in one step, which then
            // reports the syscall's return. The step's instruction is the
            // first after the chain.
            0x8e if loads.len < MAX_SS_LOADS => {
                let Some(modrm) = byte(addr + 1) else {
                    return FlagsInstruction::Other;
                };
                if (modrm >> 3) & 7 != 2 {
                    return FlagsInstruction::Other;
                }
                let Some(len) = modrm_len(byte, addr + 1, modrm) else {
                    return FlagsInstruction::Other;
                };
                loads.addrs[loads.len] = start;
                loads.len += 1;
                addr += 1 + len;
                start = addr;
                continue;
            }
            // Legacy prefixes, then REX.
            0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0x66 | 0x67 | 0xf0 | 0xf2 | 0xf3 => {}
            0x40..=0x4f => {}
            _ => return FlagsInstruction::Other,
        }
        addr += 1;
    }
    FlagsInstruction::Other
}

/// The length, in 64-bit mode, of the ModRM byte `modrm` at `addr` together
/// with the SIB byte and displacement that follow it.
#[cfg(target_arch = "x86_64")]
fn modrm_len(byte: &mut dyn FnMut(u64) -> Option<u8>, addr: u64, modrm: u8) -> Option<u64> {
    let (mode, rm) = (modrm >> 6, modrm & 7);
    if mode == 3 {
        return Some(1);
    }
    let mut len = 1;
    if rm == 4 {
        let sib = byte(addr + 1)?;
        len += 1;
        // No base register: a 32-bit displacement instead.
        if mode == 0 && sib & 7 == 5 {
            len += 4;
        }
    } else if mode == 0 && rm == 5 {
        // RIP-relative.
        len += 4;
    }
    len += match mode {
        1 => 1,
        2 => 4,
        _ => 0,
    };
    Some(len)
}

/// Removes the TF that a single step left where the guest can see it, unless
/// the guest set TF itself. Returns whether the guest's own TF is set after
/// the step, and the registers the guest now has.
///
/// Whether the step ran its instruction is read from where it stopped, and
/// for an instruction that loads rsp from where the stack is, not from the
/// stop: a SIGTRAP can come from elsewhere, and a stop other than the step's
/// SIGTRAP (a group stop, or a seccomp stop at a `syscall`) can follow an
/// instruction that ran.
///
/// PTRACE_SINGLESTEP runs one instruction with TF set. Linux normally hides
/// that TF from PTRACE_GETREGS and clears it when the tracee is next resumed,
/// but it leaks in three ways (arch/x86/kernel/step.c):
///
/// - A stepped `pushf` stores RFLAGS as it is, so the guest's stack receives
///   TF=1 although the guest never set it. When the guest restores that image
///   with `popf`, as LiteInst's trampolines do, TF stays set.
/// - Stepping `popf` or `iret` makes Linux treat TF as the guest's own
///   (`is_setting_trap_flag`). It still sets TF for every later step in the
///   sequence, but never takes it back as its own, so TF shows in the
///   registers and stays set when the tracee is resumed.
/// - A stepped `syscall` saves RFLAGS, TF included, in r11, where the guest
///   finds it when the syscall returns. It does so before any seccomp stop,
///   so a step that ends at one leaks it too, and again when a step restarts
///   an interrupted syscall.
///
/// In the first two ways the guest then runs with TF set and every
/// instruction traps.
///
/// An instruction that loads the guest's flags decides the guest's TF for
/// later steps. Linux notices a stepped `popf` or `iret`, and shows the TF it
/// loads. It does not notice a `popf` that runs in the same step as a
/// `mov ss`, or the RFLAGS that `rt_sigreturn` restores from a signal frame,
/// and hides a TF these load while it has set TF itself (TIF_FORCED_TF).
/// Those are read from memory, and set again through PTRACE_SETREGS, which
/// makes them the guest's.
#[cfg(target_arch = "x86_64")]
fn remove_stepping_trap_flag(
    task: &mut Stopped,
    start: &StepStart,
    guest_trap_flag: bool,
) -> Result<(bool, Regs), TraceError> {
    let mut regs = task.getregs()?;
    match start.instruction {
        // The flags just loaded are the guest's own.
        FlagsInstruction::Popf { end } if regs.rip == end => {
            return Ok((regs.eflags & TRAP_FLAG != 0, regs));
        }
        FlagsInstruction::Iret { at, loads } if returned(&regs, start, at, &loads) => {
            return Ok((regs.eflags & TRAP_FLAG != 0, regs));
        }
        FlagsInstruction::PopfAfterMovSs { end } if regs.rip == end => {
            let image = read_byte(task, start.rsp + 1).map_err(|err| memory_error(task, err))?;
            return adopt_trap_flag(task, regs, image & TRAP_FLAG_HIGH_BYTE != 0);
        }
        // A completed `rt_sigreturn` restores every register from the signal
        // frame, r11 and RFLAGS included, and sets orig_rax to -1. Linux takes
        // the syscall number from the low 32 bits of rax. The frame may send
        // rip back to the `syscall` with another syscall number in rax.
        FlagsInstruction::Syscall { at, loads, .. }
            if start.rax as u32 == libc::SYS_rt_sigreturn as u32
                && regs.orig_rax as i64 == -1
                && (returned(&regs, start, at, &loads) || regs.rax != start.rax) =>
        {
            let restored = regs.eflags & TRAP_FLAG != 0 || {
                let addr = start.rsp + SIGRETURN_FLAGS_OFFSET + 1;
                let image = read_byte(task, addr).map_err(|err| memory_error(task, err))?;
                image & TRAP_FLAG_HIGH_BYTE != 0
            };
            return adopt_trap_flag(task, regs, restored);
        }
        _ => {}
    }
    if guest_trap_flag {
        return Ok((true, regs));
    }
    let mut changed = false;
    match start.instruction {
        // pushfq stores 8 bytes and pushfw 2.
        FlagsInstruction::Pushf { end }
            if regs.rip == end && matches!(start.rsp.wrapping_sub(regs.rsp), 2 | 8) =>
        {
            // TF is bit 0 of the image's second byte, in either size.
            let addr = regs.rsp + 1;
            let byte = read_byte(task, addr).map_err(|err| memory_error(task, err))?;
            if byte & TRAP_FLAG_HIGH_BYTE != 0 {
                let addr = AddrMut::from_raw(addr as usize).ok_or(Errno::EFAULT)?;
                task.write_exact(addr, &[byte & !TRAP_FLAG_HIGH_BYTE])
                    .map_err(|err| memory_error(task, err))?;
            }
        }
        // The `syscall` ran if the step ended just past it, whether the
        // syscall completed or stopped at its entry.
        FlagsInstruction::Syscall { end, .. } if regs.rip == end && regs.r11 & TRAP_FLAG != 0 => {
            regs.r11 &= !TRAP_FLAG;
            changed = true;
        }
        _ => {}
    }
    // Linux sets TF for every step but has lost track of it, so it shows here
    // and would stay set when the guest resumes.
    if regs.eflags & TRAP_FLAG != 0 {
        regs.eflags &= !TRAP_FLAG;
        changed = true;
    }
    if changed {
        task.setregs(&regs)?;
    }
    Ok((false, regs))
}

/// Whether a SIGTRAP stop that ends a single step from `start` is the step's
/// own report, rather than a trap that the guest raised in the step and would
/// have raised without it, such as an `int3`'s.
///
/// Linux reports a step with TRAP_TRACE, except that a stepped `syscall` that
/// no seccomp stop interrupts reports it as the syscall returns, with
/// TRAP_BRKPT (user_single_step_report, in arch/x86/kernel/ptrace.c). `int3`
/// raises SI_KERNEL, and kill and tgkill SI_USER and SI_TKILL. `icebp` raises
/// TRAP_BRKPT as long as the processor sets no DR6 status bit for it. seccomp
/// kills the other ways into the kernel, `int 0x80` and `sysenter`, so
/// `syscall` is the only instruction that a step reports with TRAP_BRKPT. A
/// guest that has set TF itself raises TRAP_TRACE too, and that trap counts as
/// the step.
///
/// A step that starts at loads of SS runs the instruction after them too (an
/// AMD EPYC runs two loads and a `syscall` in one step), so
/// `start.instruction` is the first instruction after the loads.
#[cfg(target_arch = "x86_64")]
fn is_step_report(task: &Stopped, start: &StepStart) -> Result<bool, TraceError> {
    Ok(match task.getsiginfo()?.si_code {
        libc::TRAP_TRACE => true,
        libc::TRAP_BRKPT => matches!(start.instruction, FlagsInstruction::Syscall { .. }),
        _ => false,
    })
}

/// Whether a step from `start` ran the instruction at `at`, which loads rip
/// and rsp from memory. A step that stops before the instruction or faults in
/// it leaves rsp as it was and rip at `at`, or at one of the `loads` of SS
/// before it, where the step starts, a later load faults, or a processor that
/// holds the trap back only for the first load traps. The instruction may
/// return to any of these addresses too, but it then also moves rsp, unless it
/// has loaded the rip and rsp that run it again, on the same stack.
#[cfg(target_arch = "x86_64")]
fn returned(regs: &Regs, start: &StepStart, at: u64, loads: &SsLoads) -> bool {
    (regs.rip != start.rip && regs.rip != at && !loads.contains(regs.rip)) || regs.rsp != start.rsp
}

/// Makes `own` the guest's TF after a step loaded flags that Linux did not
/// notice. Linux hides the TF it sets for stepping, and clears it on resume;
/// a TF set through PTRACE_SETREGS is the guest's, and a clear one leaves
/// only Linux's own.
#[cfg(target_arch = "x86_64")]
fn adopt_trap_flag(
    task: &mut Stopped,
    mut regs: Regs,
    own: bool,
) -> Result<(bool, Regs), TraceError> {
    if (regs.eflags & TRAP_FLAG != 0) != own {
        regs.eflags ^= TRAP_FLAG;
        task.setregs(&regs)?;
    }
    Ok((own, regs))
}

/// Guest memory access reports a tracee that has died with a plain ESRCH.
/// PTRACE_GETREGS reports it as `Died`, which the caller reaps.
#[cfg(target_arch = "x86_64")]
fn memory_error(task: &Stopped, err: Errno) -> TraceError {
    if err == Errno::ESRCH
        && let Err(died @ TraceError::Died(_)) = task.getregs()
    {
        return died;
    }
    TraceError::Errno(err)
}

/// The synchronous-class signals other than SIGTRAP (`SYNCHRONOUS_MASK` in
/// kernel/signal.c).
const SYNCHRONOUS_SIGNALS: [Signal; 5] = [
    Signal::SIGSEGV,
    Signal::SIGBUS,
    Signal::SIGILL,
    Signal::SIGFPE,
    Signal::SIGSYS,
];

/// The bit for `sig` in a kernel signal mask.
fn signal_bit(sig: Signal) -> u64 {
    1u64 << (sig as i32 - 1)
}

/// Whether a step's stop at `sig` is a synchronous-class signal that the
/// kernel took ahead of the step's own report, which is still queued.
///
/// `dequeue_synchronous_signal` takes the first queued synchronous-class
/// signal with a positive `si_code` before any other, and it does so
/// without consulting the mask whenever any unblocked synchronous-class
/// signal is pending; the step's SIGTRAP is one. So a step taken while the
/// guest has such a signal pending and blocked, as a crash handler does
/// after queueing its signal to itself again, completes its instruction and
/// then stops at that signal, as does a step whose instruction makes one
/// deliverable. The report stays queued behind it. Handed on, the stop would
/// leave that report for a later step to meet as a pending SIGTRAP, blocked
/// once a handler's mask blocks it, which no step can keep.
///
/// The report is recognized in the thread's own queue by its siginfo, as
/// the step loop recognizes it at its stop (`is_step_report`): an
/// instruction step reports with `TRAP_TRACE` and `si_addr` at the next
/// instruction, where the thread now stands, on both x86 and aarch64, and
/// a stepped x86 `syscall` with `TRAP_BRKPT` there (`other_report_code`). A
/// SIGTRAP that the stepped instruction raised itself (`int3` with
/// `SI_KERNEL`, `icebp` or `brk` with `TRAP_BRKPT`) or that was sent is not
/// one, and such a stop is handed on as before: requeueing would put the
/// guest's trap ahead of its signal, and the step could take it for its
/// report. A SIGTRAP the guest queued itself with those very fields
/// (`rt_tgsigqueueinfo` allows any positive code for the caller) cannot be
/// told from the report by its siginfo; it is told by when it was queued.
/// The caller knows whether a SIGTRAP was in the thread's own queue before
/// the step: it reads the queue before the steps and at the exit stop of
/// every step that ran a syscall, and a `syscall` that can queue one
/// (`queues_the_thread_a_sigtrap`) is always run to its exit stop
/// (`StepUnit::Syscall`). With a SIGTRAP queued, the report cannot be
/// queued too (a queue holds one SIGTRAP, `legacy_queue`), nor does the
/// instruction run: the pending signals are taken on the way out of the stop
/// the step resumes, before it. The caller then ends the run
/// (`HandleFailure::GuestSigtrap`) instead of requeueing, which would hand
/// the guest's SIGTRAP to the step as its report and put the other signal
/// behind it. Each
/// signal is requeued once per step (`returned`): a second stop at it means
/// the kernel did not take the report next, and it is handed on.
/// The report must be deliverable, so that resuming takes it next and runs
/// no instruction.
fn dequeued_ahead_of_step_report(
    task: &Stopped,
    sig: Signal,
    other_report_code: Option<i32>,
    returned: u64,
) -> Result<bool, TraceError> {
    if !SYNCHRONOUS_SIGNALS.contains(&sig) || returned & signal_bit(sig) != 0 {
        return Ok(false);
    }
    // A group stop has no siginfo.
    let Ok(info) = task.getsiginfo() else {
        return Ok(false);
    };
    // While a temporary mask's restore is pending, after a mask-swapping
    // syscall that the step ran, `PTRACE_GETSIGMASK` reports the mask to be
    // restored, but the kernel decides with the temporary one, which only
    // procfs shows (`SigBlk`). Such a stop is handed on.
    let mask = task.getsigmask()?;
    if info.si_code <= 0
        || mask & signal_bit(Signal::SIGTRAP) != 0
        || crate::task::blocked_signal_mask(task.pid())
            .map_err(|error| crate::task::dead_or(task, error))?
            != mask
    {
        return Ok(false);
    }
    let next = crate::regs::RegAccess::ip(&task.getregs()?);
    task.peeksiginfo_any(None, |info| {
        // SAFETY: si_addr reads the fault-address member that a TRAP_TRACE
        // report fills in.
        info.si_signo == libc::SIGTRAP
            && (info.si_code == libc::TRAP_TRACE || Some(info.si_code) == other_report_code)
            && unsafe { info.si_addr() } as u64 == next
    })
}

/// Whether a SIGTRAP is queued for the stopped `task` in its own queue
/// (`PTRACE_PEEKSIGINFO`), the one a step's report goes to.
///
/// A SIGTRAP in the thread group's queue does not stop the report: Linux
/// queues the report in the thread's own queue and delivers that first.
fn sigtrap_in_own_queue(task: &Stopped) -> Result<bool, TraceError> {
    task.peeksiginfo_any(None, |info| info.si_signo == libc::SIGTRAP)
}

/// The site `HandleFailure::GuestSigtrap` names for a step that would reach
/// the target over a syscall that can queue the thread a SIGTRAP.
pub(crate) const LAST_STEP_QUEUES_SIGTRAP: &str =
    "precise timer's last step, over a call that can queue the thread a SIGTRAP";

/// Whether the syscall `nr`, with its second and third arguments `arg1` and
/// `arg2`, can queue the calling thread a SIGTRAP with a code the caller
/// chooses: `rt_tgsigqueueinfo` naming SIGTRAP (third argument), which Linux
/// lets a thread send itself with any code, and `pidfd_send_signal` naming
/// SIGTRAP (second argument), which can target the thread's own queue
/// (`PIDFD_SIGNAL_THREAD`). Other ways to queue the thread a SIGTRAP give it
/// a code a process cannot choose and that no step report has (`tgkill`,
/// `tkill`: `SI_TKILL`; POSIX timers: `SI_TIMER`), or queue it for the
/// thread group (`rt_sigqueueinfo`, `kill`), whose queue a step's report does
/// not share. A queueing call whose target is another thread, or whose code
/// turns out to be a sender's, is caught too; that costs it two stops.
///
/// Linux declares both calls' signal argument `int` (`pidfd_send_signal`,
/// kernel/signal.c:4065, and `rt_tgsigqueueinfo`, kernel/signal.c:4247, at
/// v6.16), so only the low 32 bits of its register name the signal: a
/// register holding `0x1_0000_0005` sends SIGTRAP.
pub(crate) fn queues_the_thread_a_sigtrap(nr: u64, arg1: u64, arg2: u64) -> bool {
    let names_sigtrap = |arg: u64| arg as u32 as i32 == libc::SIGTRAP;
    (nr == libc::SYS_rt_tgsigqueueinfo as u64 && names_sigtrap(arg2))
        || (nr == libc::SYS_pidfd_send_signal as u64 && names_sigtrap(arg1))
}

/// Whether `event` is a syscall stop (`PTRACE_SYSCALL`). Reverie's launch
/// sets `PTRACE_O_TRACESYSGOOD`, so such a stop is never read as a trap.
fn is_syscall_stop(event: &TraceEvent) -> bool {
    matches!(event, TraceEvent::Syscall)
}

/// Reads the guest byte at `addr`.
#[cfg(target_arch = "x86_64")]
fn read_byte(task: &Stopped, addr: u64) -> Result<u8, Errno> {
    Ok(read_aligned_word(task, addr & !7)?.to_ne_bytes()[(addr & 7) as usize])
}

/// Reads the aligned word at `addr` with PTRACE_PEEKDATA.
#[cfg(target_arch = "x86_64")]
fn read_aligned_word(task: &Stopped, addr: u64) -> Result<u64, Errno> {
    debug_assert_eq!(addr % 8, 0);
    let addr = Addr::<u64>::from_raw(addr as usize).ok_or(Errno::EFAULT)?;
    task.read_value(addr)
}

#[cfg(target_os = "linux")]
fn get_si_fd(signal: &libc::siginfo_t) -> libc::c_int {
    // This almost certainly broken for anything other than linux (glibc?).
    //
    // The `libc` crate doesn't expose these fields properly, because the
    // current version was released before union support, and `siginfo_t` is a
    // messy enum/union, making this super fragile.
    //
    // `libc` has an accessor system in place, but only for a few particular
    // signal types as of right now. We could submit a PR for SIGPOLL/SIGIO, but
    // until then, this is copies the currently used accessor idea.

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct sifields_sigpoll {
        si_band: libc::c_long,
        si_fd: libc::c_int,
    }
    #[repr(C)]
    union sifields {
        _align_pointer: *mut libc::c_void,
        sigpoll: sifields_sigpoll,
    }
    #[repr(C)]
    struct siginfo_f {
        _siginfo_base: [libc::c_int; 3],
        sifields: sifields,
        padding: [libc::c_int; 24],
    }

    // These compile to no-op or unconditional runtime panic, which is good,
    // because code not using timers continues to work.
    assert_eq!(
        core::mem::size_of::<siginfo_f>(),
        core::mem::size_of_val(signal),
    );
    assert_eq!(
        core::mem::align_of::<siginfo_f>(),
        core::mem::align_of_val(signal),
    );

    unsafe {
        (*(signal as *const _ as *const siginfo_f))
            .sifields
            .sigpoll
            .si_fd
    }
}

#[cfg(test)]
mod tests {
    use test_case::test_case;

    use super::ClockCounter;
    #[cfg(target_arch = "x86_64")]
    use super::PmuConfig;
    use super::branch_run_consistent;
    use super::branch_run_stop_ends_stepping;
    #[cfg(target_arch = "x86_64")]
    use super::runs_in_place;
    #[cfg(target_arch = "x86_64")]
    use super::uncounted_step_may_miscount;
    use crate::regs::RegAccess;

    #[test]
    fn perf_siginfo_identity_does_not_claim_other_traps_or_async_delivery() {
        use super::SyncPerfIdentity;
        use super::SyncPerfTimerError;

        // This is an ABI/identity-parser control, not evidence that a real
        // kernel produced TRAP_PERF. The separate ptrace probe supplies that.
        fn info(cookie: u64, event_type: u32, flags: u32) -> libc::siginfo_t {
            // SAFETY: all-zero is a valid byte representation of siginfo_t.
            let mut result: libc::siginfo_t = unsafe { core::mem::zeroed() };
            result.si_signo = libc::SIGTRAP;
            result.si_code = super::PERF_TRAP_CODE;
            let bytes = (&raw mut result).cast::<u8>();
            // SAFETY: the Linux perf members are inside this zeroed siginfo.
            unsafe {
                bytes.add(24).cast::<u64>().write_unaligned(cookie);
                bytes.add(32).cast::<u32>().write_unaligned(event_type);
                bytes.add(36).cast::<u32>().write_unaligned(flags);
            }
            result
        }

        let identity = SyncPerfIdentity {
            cookie: 0x1234_5678_9abc_def0,
        };
        assert_eq!(
            identity.matches(&info(identity.cookie, super::RAW_PERF_TYPE, 0)),
            Ok(true)
        );
        assert_eq!(
            identity.matches(&info(identity.cookie + 1, super::RAW_PERF_TYPE, 0)),
            Ok(false)
        );
        assert_eq!(
            identity.matches(&info(identity.cookie, super::RAW_PERF_TYPE + 1, 0)),
            Ok(false)
        );
        for flags in [1, 2, u32::MAX] {
            assert_eq!(
                identity.matches(&info(identity.cookie, super::RAW_PERF_TYPE, flags)),
                Err(SyncPerfTimerError::SignalFlags(flags))
            );
        }
        for code in [
            libc::TRAP_TRACE,
            libc::TRAP_BRKPT,
            libc::SI_TKILL,
            libc::SI_USER,
        ] {
            let mut signal = info(identity.cookie, super::RAW_PERF_TYPE, 0);
            signal.si_code = code;
            assert_eq!(identity.matches(&signal), Ok(false));
        }
        let mut signal = info(identity.cookie, super::RAW_PERF_TYPE, 0);
        signal.si_errno = 1;
        assert_eq!(identity.matches(&signal), Ok(false));
        signal.si_errno = 0;
        signal.si_signo = libc::SIGUSR1;
        assert_eq!(identity.matches(&signal), Ok(false));
    }

    /// A load-exclusive unit whose two ends differ in count, as
    /// [`crate::branch_step::exclusive_sequence`] decodes a compare-and-swap:
    /// 2 branches to the address after its store-exclusive, 1 to its exit.
    const UNIT_STOPS: [u64; 2] = [0x1010, 0x2000];
    const UNIT_BRANCHES: [u64; 2] = [2, 1];

    /// At the run's breakpoint, a unit whose ends differ in count is checked
    /// against the end the stop's pc is at: each end's own count agrees, and
    /// the other end's count is a mismatch, which ends branch runs
    /// (`check_branch_run`).
    #[test]
    fn a_branch_run_at_its_breakpoint_is_checked_against_that_ends_count() {
        for (end, &pc) in UNIT_STOPS.iter().enumerate() {
            let other = UNIT_BRANCHES[1 - end];
            assert!(
                branch_run_consistent(
                    UNIT_STOPS,
                    2,
                    UNIT_BRANCHES,
                    UNIT_BRANCHES[end],
                    Some(|| Some(pc))
                ),
                "end {end}: its own count"
            );
            assert!(
                !branch_run_consistent(UNIT_STOPS, 2, UNIT_BRANCHES, other, Some(|| Some(pc))),
                "end {end}: the other end's count {other} is a mismatch"
            );
        }
    }

    /// At the run's breakpoint, a unit whose ends differ in count fails
    /// closed where the end cannot be known: a pc that cannot be read, or one
    /// at neither end, agrees with no count, either end's included.
    #[test]
    fn a_branch_run_at_its_breakpoint_with_an_unknown_end_fails_closed() {
        for moved in [0, 1, 2, 3] {
            assert!(
                !branch_run_consistent(UNIT_STOPS, 2, UNIT_BRANCHES, moved, Some(|| None)),
                "unreadable pc, moved {moved}"
            );
            assert!(
                !branch_run_consistent(UNIT_STOPS, 2, UNIT_BRANCHES, moved, Some(|| Some(0x1004))),
                "pc at neither end, moved {moved}"
            );
        }
    }

    /// At a stop other than the run's breakpoint (an interrupting signal),
    /// the counter may have moved by any count up to the most at any end;
    /// more fails closed. A unit whose ends have one count is checked at its
    /// breakpoint against that count exactly, without reading the pc.
    #[test]
    fn a_branch_run_elsewhere_may_not_pass_its_most_branches() {
        let none = None::<fn() -> Option<u64>>;
        for moved in [0, 1, 2] {
            assert!(
                branch_run_consistent(UNIT_STOPS, 2, UNIT_BRANCHES, moved, none),
                "{moved}"
            );
        }
        assert!(!branch_run_consistent(
            UNIT_STOPS,
            2,
            UNIT_BRANCHES,
            3,
            none
        ));
        assert!(!branch_run_consistent([0x1010, 0], 1, [1, 0], 2, none));
        let unread = || -> Option<u64> { panic!("the pc is read only where the ends differ") };
        assert!(branch_run_consistent(
            [0x1010, 0x2000],
            2,
            [1, 1],
            1,
            Some(unread)
        ));
        assert!(!branch_run_consistent(
            [0x1010, 0],
            1,
            [1, 0],
            0,
            Some(unread)
        ));
        assert!(!branch_run_consistent(
            [0x1010, 0],
            1,
            [1, 0],
            2,
            Some(unread)
        ));
    }

    /// A SIGTRAP queued before a branch run goes on to the queued-SIGTRAP
    /// rule, whatever its siginfo, without the report check reading the stop.
    /// So a guest's self-queued `TRAP_BRKPT` or `TRAP_TRACE` SIGTRAP at the
    /// breakpoint's pc, which the report check would not take for the
    /// breakpoint's (its code is not `TRAP_HWBKPT`), is not handed on as an
    /// interruption. With none queued, a stop that is not the report ends the
    /// stepping, and the report does not.
    #[test]
    fn a_sigtrap_queued_before_a_branch_run_goes_to_the_queued_rule() {
        let unread = || -> bool { panic!("a queued SIGTRAP's stop is not checked for the report") };
        assert!(!branch_run_stop_ends_stepping(true, unread));
        assert!(branch_run_stop_ends_stepping(false, || false));
        assert!(!branch_run_stop_ends_stepping(false, || true));
    }

    /// How a guest SIGTRAP gets queued for the tests below, and what else
    /// is queued with it.
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum QueuedTrap {
        /// Queued by the guest before the steps; the steps start at that
        /// call's exit stop, with nothing delivered.
        Before,
        /// Queued by an untraced `rt_tgsigqueueinfo` that the first step
        /// runs (x86_64 only: the steps start at a stop just before the
        /// `syscall`).
        #[cfg(target_arch = "x86_64")]
        Stepped,
        /// As `Stepped`, with bits above 31 set in the signal register,
        /// which Linux ignores (`queues_the_thread_a_sigtrap`).
        #[cfg(target_arch = "x86_64")]
        SteppedPadded,
    }

    /// `FPE_INTDIV` (include/uapi/asm-generic/siginfo.h), a positive code.
    const FPE_INTDIV: i32 = 1;
    /// `SI_QUEUE` (include/uapi/asm-generic/siginfo.h), `sigqueue`'s code.
    #[cfg(target_arch = "x86_64")]
    const SI_QUEUE: i32 = -1;

    /// Runs a precise timer's steps on a traced child that queues itself a
    /// SIGTRAP with `code` and `si_addr` at the instruction after the queueing
    /// call, as `how` says, after queueing itself a blocked SIGFPE first when
    /// `fpe_first` is set. The steps aim `rcbs` branches past the clock at
    /// the first step, at instruction offset `instr`. Returns the steps'
    /// result, the si_addr the SIGTRAP carries, and the guard that kills the
    /// child; `None` where perf counters are missing.
    fn steps_with_a_guest_sigtrap(
        how: QueuedTrap,
        code: i32,
        fpe_first: bool,
        rcbs: u64,
        instr: u64,
    ) -> Option<(Result<super::Stopped, super::HandleFailure>, u64, impl Drop)> {
        use nix::unistd::ForkResult;
        use reverie::Pid;
        use reverie::Tid;
        use reverie::syscalls::AddrMut;
        use reverie::syscalls::MemoryAccess;

        use super::Running;
        use super::StepStop;
        use super::StepUnit;
        use super::Stopped;
        use super::TraceError;
        use super::TraceEvent;
        use super::Wait;
        use crate::regs::RegAccess;

        if !crate::perf::is_perf_supported() || super::try_get_pmu_config().is_none() {
            eprintln!("skipping: perf counters are not supported here");
            return None;
        }
        struct Reap(i32);
        impl Drop for Reap {
            fn drop(&mut self) {
                // SAFETY: kill and waitpid take plain values and a local status.
                unsafe {
                    libc::kill(self.0, libc::SIGKILL);
                    let mut status = 0;
                    while libc::waitpid(self.0, &mut status, libc::__WALL) < 0
                        && *libc::__errno_location() == libc::EINTR
                    {}
                }
            }
        }
        // The SIGTRAP's siginfo, at the same address in the forked child.
        // SAFETY: an all-zero siginfo is valid.
        let trap: &'static mut libc::siginfo_t = Box::leak(Box::new(unsafe { std::mem::zeroed() }));
        let trap = std::ptr::from_mut(trap) as usize;
        // SAFETY: the child makes only raw calls before it spins.
        let raw = match unsafe { nix::unistd::fork() }.expect("fork the tracee") {
            ForkResult::Child => unsafe {
                if libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) != 0 {
                    libc::_exit(1);
                }
                libc::raise(libc::SIGSTOP);
                let (pid, tid) = (libc::getpid(), libc::syscall(libc::SYS_gettid));
                if fpe_first {
                    let mut set: libc::sigset_t = std::mem::zeroed();
                    libc::sigemptyset(&mut set);
                    libc::sigaddset(&mut set, libc::SIGFPE);
                    libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
                    let mut fpe: libc::siginfo_t = std::mem::zeroed();
                    fpe.si_signo = libc::SIGFPE;
                    fpe.si_code = FPE_INTDIV;
                    libc::syscall(
                        libc::SYS_rt_tgsigqueueinfo,
                        pid,
                        tid,
                        libc::SIGFPE,
                        &raw const fpe,
                    );
                }
                let info = trap as *mut libc::siginfo_t;
                (*info).si_signo = libc::SIGTRAP;
                (*info).si_code = code;
                match how {
                    // The tracer fills in si_addr at the call's entry stop.
                    QueuedTrap::Before => {
                        libc::syscall(libc::SYS_rt_tgsigqueueinfo, pid, tid, libc::SIGTRAP, info);
                    }
                    // si_addr is the instruction after the `syscall`; the
                    // `int3` stops the child just before it.
                    #[cfg(target_arch = "x86_64")]
                    QueuedTrap::Stepped | QueuedTrap::SteppedPadded => core::arch::asm!(
                        "lea {next}, [rip + 2f]",
                        "mov qword ptr [{info} + 16], {next}",
                        "int3",
                        "syscall",
                        "2:",
                        next = out(reg) _,
                        info = in(reg) info,
                        inlateout("rax") libc::SYS_rt_tgsigqueueinfo => _,
                        in("rdi") pid,
                        in("rsi") tid,
                        in("rdx") if how == QueuedTrap::SteppedPadded {
                            1u64 << 32 | libc::SIGTRAP as u64
                        } else {
                            libc::SIGTRAP as u64
                        },
                        in("r10") info,
                        lateout("rcx") _,
                        lateout("r11") _,
                    ),
                }
                let mut count = 0u64;
                loop {
                    count = std::hint::black_box(count.wrapping_add(1));
                    if std::hint::black_box(count) == 0 {
                        libc::_exit(0);
                    }
                }
            },
            ForkResult::Parent { child } => child.as_raw(),
        };
        let reap = Reap(raw);
        let pid = Pid::from_raw(raw);
        let (mut task, event) = Running::new_on_ptracer_thread(pid)
            .expect("capture the tracee")
            .wait()
            .expect("wait")
            .assume_stopped();
        assert_eq!(event, TraceEvent::Signal(reverie::Signal::SIGSTOP));
        task.setoptions(nix::sys::ptrace::Options::PTRACE_O_TRACESYSGOOD)
            .expect("set options");
        let si_addr = AddrMut::<u64>::from_raw(trap + 16).expect("an address");
        let task = match how {
            QueuedTrap::Before => {
                // Syscall stops alternate between entry and exit, from an
                // entry.
                let mut entry = true;
                loop {
                    let (stopped, event) = task
                        .syscall(None)
                        .expect("resume")
                        .wait()
                        .expect("wait")
                        .assume_stopped();
                    task = stopped;
                    assert_eq!(event, TraceEvent::Syscall, "only syscall stops come first");
                    let regs = task.getregs().expect("read the registers");
                    let queues_trap = entry
                        && regs.orig_syscall() == libc::SYS_rt_tgsigqueueinfo as u64
                        && regs.args().2 == libc::SIGTRAP as u64;
                    entry = !entry;
                    if queues_trap {
                        // The report's pc: the instruction after the call's.
                        task.write_value(si_addr, &regs.ip())
                            .expect("fill in si_addr");
                        break;
                    }
                }
                // At the call's exit stop the SIGTRAP is queued, and the
                // kernel has taken nothing.
                let (task, event) = task
                    .syscall(None)
                    .expect("resume")
                    .wait()
                    .expect("wait")
                    .assume_stopped();
                assert_eq!(event, TraceEvent::Syscall);
                task
            }
            #[cfg(target_arch = "x86_64")]
            QueuedTrap::Stepped | QueuedTrap::SteppedPadded => {
                let (mut task, mut event) = task
                    .resume(None)
                    .expect("resume")
                    .wait()
                    .expect("wait")
                    .assume_stopped();
                if event == TraceEvent::Signal(reverie::Signal::SIGFPE) {
                    // The kernel takes the queued SIGFPE ahead of the int3's
                    // trap (`dequeue_synchronous_signal`); resumed while
                    // blocked, it is queued again.
                    (task, event) = task
                        .resume(Some(reverie::Signal::SIGFPE))
                        .expect("resume")
                        .wait()
                        .expect("wait")
                        .assume_stopped();
                }
                assert_eq!(
                    event,
                    TraceEvent::Signal(reverie::Signal::SIGTRAP),
                    "the int3"
                );
                task
            }
        };
        let queued = sigtrap_queued_for_test(&task);
        assert_eq!(queued, how == QueuedTrap::Before, "queued before the steps");
        let trap_addr: u64 = task.read_value(si_addr).expect("read si_addr");

        let mut timer = super::Timer::new(pid, Tid::from_raw(raw));
        let inner = timer.inner_mut_noinit().expect("a timer");
        let from = inner.read_clock();
        let mut step =
            |task: Stopped, request: super::StepRequest| -> Result<Running, TraceError> {
                match request.unit {
                    StepUnit::Requeue(sig) => task.step(Some(sig)),
                    StepUnit::SyscallExit => task.syscall(None),
                    #[cfg(target_arch = "x86_64")]
                    StepUnit::Syscall => task.syscall(None),
                    #[cfg(target_arch = "x86_64")]
                    StepUnit::Block => task.block_step(),
                    _ => task.step(None),
                }
            };
        let mut observe = |_: &Wait, _: StepStop| Ok(super::StepObservation::Continue);
        let waits = std::sync::Arc::new(super::PtracerWaitOwner::default());
        waits.bind_stopped(&task);
        let result = futures::executor::block_on(inner.attempt_single_step(
            task,
            super::ClockCounter::new(from, 0, from + rcbs),
            instr,
            &mut step,
            &mut observe,
            &waits,
        ));
        Some((result, trap_addr, reap))
    }

    /// Whether a SIGTRAP is in `task`'s own queue.
    fn sigtrap_queued_for_test(task: &super::Stopped) -> bool {
        task.peeksiginfo_any(None, |info| info.si_signo == libc::SIGTRAP)
            .expect("read the queue")
    }

    /// Checks that the steps ended with `HandleFailure::GuestSigtrap` at a
    /// stop for `signal`, and, where that is SIGFPE, that the guest's SIGTRAP
    /// is still queued; where it is SIGTRAP, that the stop is the guest's
    /// (its code and si_addr).
    fn ended_at_the_guests_sigtrap(
        result: Result<super::Stopped, super::HandleFailure>,
        signal: i32,
        trap_addr: u64,
    ) {
        let Err(super::HandleFailure::GuestSigtrap(stopped, site)) = result else {
            panic!("the guest's SIGTRAP was taken for a step's report: {result:?}");
        };
        assert_eq!(site, "precise timer");
        let info = stopped.getsiginfo().expect("read the siginfo");
        if info.si_signo != signal {
            // On failure name the signal's source as well as its number, and
            // the stopping PC for the fault signals these tests queue
            // The assertion below is unchanged.
            let pc = stopped
                .getregs()
                .map(|regs| format!(" pc={:#x}", regs.ip()))
                .unwrap_or_default();
            eprintln!(
                "ended_at_the_guests_sigtrap: stop signo={} si_code={} expected={}{}",
                info.si_signo, info.si_code, signal, pc
            );
        }
        assert_eq!(info.si_signo, signal, "the stop the sequence ended at");
        if signal == libc::SIGTRAP {
            assert_eq!(info.si_code, libc::TRAP_TRACE);
            // SAFETY: si_addr reads the member the guest filled in.
            assert_eq!(unsafe { info.si_addr() } as u64, trap_addr);
        } else {
            assert!(
                sigtrap_queued_for_test(&stopped),
                "the guest's SIGTRAP stays queued"
            );
        }
    }

    /// A SIGTRAP the guest queued for itself before a timer step, shaped like
    /// the step's report (`TRAP_TRACE` at the pc the thread stands at), is not
    /// taken for the report when the kernel takes a blocked synchronous-class
    /// signal queued before it first. The step's report cannot be queued
    /// behind a queued SIGTRAP (`legacy_queue`), so requeueing the signal
    /// would hand the guest's SIGTRAP to the step as its report and put the
    /// signal behind it. The sequence ends instead
    /// (`HandleFailure::GuestSigtrap`), with both signals still queued.
    #[test]
    fn a_sigtrap_queued_before_a_step_is_not_taken_for_its_report() {
        let Some((result, addr, _reap)) =
            steps_with_a_guest_sigtrap(QueuedTrap::Before, libc::TRAP_TRACE, true, 2, 0)
        else {
            return;
        };
        ended_at_the_guests_sigtrap(result, libc::SIGFPE, addr);
    }

    /// As `a_sigtrap_queued_before_a_step_is_not_taken_for_its_report`, with
    /// nothing queued ahead of the guest's SIGTRAP: the step stops at it, before
    /// its instruction runs, and it is not taken for the step's report.
    #[test]
    fn a_sigtrap_queued_before_a_step_is_not_taken_for_its_report_at_its_stop() {
        let Some((result, addr, _reap)) =
            steps_with_a_guest_sigtrap(QueuedTrap::Before, libc::TRAP_TRACE, false, 2, 0)
        else {
            return;
        };
        ended_at_the_guests_sigtrap(result, libc::SIGTRAP, addr);
    }

    /// A step over an untraced `rt_tgsigqueueinfo` that queues the thread a
    /// SIGTRAP shaped like the step's report runs to the syscall's exit stop
    /// (`StepUnit::Syscall`), where the queue is read, so the SIGTRAP, which
    /// the next resume delivers, is not taken for a report when the kernel
    /// takes a blocked SIGFPE queued before it first (the requeue form).
    /// Single-stepped, the call's SIGTRAP would take the place of the step's
    /// report, which Linux then drops, and be handed to the step behind the
    /// requeued SIGFPE.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn a_sigtrap_a_stepped_call_queues_is_not_taken_for_a_report_behind_a_signal() {
        let Some((result, addr, _reap)) =
            steps_with_a_guest_sigtrap(QueuedTrap::Stepped, libc::TRAP_TRACE, true, 2, 0)
        else {
            return;
        };
        ended_at_the_guests_sigtrap(result, libc::SIGFPE, addr);
    }

    /// As `a_sigtrap_a_stepped_call_queues_is_not_taken_for_a_report_behind_a_signal`,
    /// with bits above 31 set in the call's signal register. Linux reads the
    /// signal as an `int`, so the call queues SIGTRAP all the same, and the
    /// step over it must run to the syscall's exit stop as well.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn a_sigtrap_a_stepped_call_queues_with_a_padded_signal_is_not_taken_for_a_report() {
        let Some((result, addr, _reap)) =
            steps_with_a_guest_sigtrap(QueuedTrap::SteppedPadded, libc::TRAP_TRACE, true, 2, 0)
        else {
            return;
        };
        ended_at_the_guests_sigtrap(result, libc::SIGFPE, addr);
    }

    /// As `a_sigtrap_a_stepped_call_queues_is_not_taken_for_a_report_behind_a_signal`,
    /// with nothing queued ahead of the call's SIGTRAP: the next step stops at
    /// it, and it is not taken for that step's report.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn a_sigtrap_a_stepped_call_queues_is_not_taken_for_a_report_at_its_stop() {
        let Some((result, addr, _reap)) =
            steps_with_a_guest_sigtrap(QueuedTrap::Stepped, libc::TRAP_TRACE, false, 2, 0)
        else {
            return;
        };
        ended_at_the_guests_sigtrap(result, libc::SIGTRAP, addr);
    }

    /// A SIGTRAP a stepped call queues with a sender's code (`SI_QUEUE`) is
    /// the guest's too, but the run loop tells it from Reverie's traps
    /// (`handle_sigtrap`): the steps hand its stop on, unchanged, for the run
    /// loop to deliver.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn a_sent_sigtrap_a_stepped_call_queues_is_handed_on() {
        let Some((result, _, _reap)) =
            steps_with_a_guest_sigtrap(QueuedTrap::Stepped, SI_QUEUE, false, 2, 0)
        else {
            return;
        };
        let Err(super::HandleFailure::Event(wait)) = result else {
            panic!("the guest's SIGTRAP was not handed on: {result:?}");
        };
        let super::Wait::Stopped(stopped, event) = *wait else {
            panic!("the guest's SIGTRAP was not handed on: {wait:?}");
        };
        assert_eq!(event, super::TraceEvent::Signal(reverie::Signal::SIGTRAP));
        assert_eq!(
            stopped.getsiginfo().expect("read the siginfo").si_code,
            SI_QUEUE
        );
    }

    /// The step that reaches an instruction-precise target cannot run a
    /// syscall to its exit stop (`StepUnit::LastInstruction`), so where that
    /// step is over a call that can queue the thread a SIGTRAP, the run ends
    /// before the call runs, rather than let its SIGTRAP be taken for the
    /// step's report.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn a_last_step_over_a_call_that_can_queue_a_sigtrap_is_refused() {
        let Some((result, _, _reap)) =
            steps_with_a_guest_sigtrap(QueuedTrap::Stepped, libc::TRAP_TRACE, false, 0, 1)
        else {
            return;
        };
        let Err(super::HandleFailure::GuestSigtrap(stopped, site)) = result else {
            panic!("the last step ran the call: {result:?}");
        };
        assert_eq!(site, super::LAST_STEP_QUEUES_SIGTRAP);
        assert!(!sigtrap_queued_for_test(&stopped), "the call did not run");
    }

    /// A block step or branch run whose counter reaches its precise target,
    /// which its decode rules out, is recorded as a skid overshoot; one short
    /// of the target is not, and no single-instruction unit ever is
    /// (`block_step_reached_target`). The past-target case is a run from RCB
    /// 10 toward target 12, decoded to retire at most one branch, that stopped
    /// at 13.
    #[test]
    fn a_block_step_or_branch_run_at_or_past_its_target_is_an_overshoot() {
        use super::StepUnit;
        use super::block_step;
        use super::block_step_reached_target;
        use super::try_get_pmu_config;
        #[cfg(target_arch = "x86_64")]
        let unit = StepUnit::Block;
        #[cfg(target_arch = "aarch64")]
        let unit = StepUnit::ToBranch {
            stops: [0x1010, 0],
            count: 1,
            branches: [1, 0],
        };
        assert!(block_step(unit), "{unit:?}");
        for single in [
            StepUnit::Instruction,
            StepUnit::LastInstruction,
            StepUnit::SyscallExit,
            StepUnit::Requeue(reverie::Signal::SIGFPE),
        ] {
            assert!(!block_step(single), "{single:?}");
            assert!(
                !block_step_reached_target(single, 13, 12),
                "{single:?} past its target"
            );
        }
        assert!(
            !block_step_reached_target(unit, 11, 12),
            "short of the target"
        );
        // Recording an overshoot emits the marker, which reads the PMU
        // configuration.
        if try_get_pmu_config().is_none() {
            eprintln!("skipping the at- and past-target cases: no PMU configuration");
            return;
        }
        assert!(block_step_reached_target(unit, 12, 12), "at the target");
        assert!(block_step_reached_target(unit, 13, 12), "past the target");
    }

    /// The calls that can queue the calling thread a SIGTRAP with a code it
    /// chooses, from the registers at their `syscall` or `svc`.
    #[test]
    fn calls_that_can_queue_the_thread_a_sigtrap() {
        use super::queues_the_thread_a_sigtrap as queues;
        let (tgsigqueueinfo, pidfd) = (
            libc::SYS_rt_tgsigqueueinfo as u64,
            libc::SYS_pidfd_send_signal as u64,
        );
        let sigtrap = libc::SIGTRAP as u64;
        assert!(queues(tgsigqueueinfo, 7, sigtrap));
        assert!(!queues(tgsigqueueinfo, 7, libc::SIGFPE as u64));
        assert!(queues(pidfd, sigtrap, 0));
        assert!(!queues(pidfd, libc::SIGUSR1 as u64, sigtrap));
        // The kernel reads the signal as an `int`: bits above 31 are ignored.
        let padded = 1 << 32 | sigtrap;
        assert!(queues(tgsigqueueinfo, 7, padded));
        assert!(queues(pidfd, padded, 0));
        assert!(!queues(tgsigqueueinfo, 7, 1 << 32 | libc::SIGFPE as u64));
        assert!(!queues(pidfd, 1 << 32 | libc::SIGUSR1 as u64, 0));
        for nr in [
            libc::SYS_rt_sigqueueinfo,
            libc::SYS_tgkill,
            libc::SYS_tkill,
            libc::SYS_kill,
        ] {
            assert!(!queues(nr as u64, sigtrap, sigtrap), "{nr}");
        }
    }

    /// The controller's marker reads as its own PID in a shared PID
    /// namespace, as 0 from a descendant one, and as its own PID on a kernel
    /// without PID namespaces, which has only one.
    #[test]
    fn controller_sender_by_namespace() {
        use super::GuestPidNamespace::*;
        use super::sent_by_controller;
        assert!(sent_by_controller(77, 77, Same));
        assert!(!sent_by_controller(0, 77, Same));
        assert!(sent_by_controller(0, 77, Descendant));
        assert!(!sent_by_controller(77, 77, Descendant));
        assert!(sent_by_controller(77, 77, Single));
        assert!(!sent_by_controller(0, 77, Single));
    }

    /// Only an `ns` directory that lists `mnt` but not `pid` means a kernel
    /// without PID namespaces; a directory that lists neither keeps the
    /// `pid` lookup's ENOENT.
    #[test]
    fn pid_namespace_needs_positive_evidence_of_its_absence() {
        use super::pid_namespace_of;
        let dir = std::env::temp_dir().join(format!("reverie-ns-{}", std::process::id()));
        // A panicked run with the same PID may have left `mnt` behind.
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(
            pid_namespace_of(&dir).err(),
            Some(nix::errno::Errno::ENOENT)
        );
        std::fs::write(dir.join("mnt"), b"").unwrap();
        assert!(matches!(pid_namespace_of(&dir), Ok(None)));
        std::fs::remove_dir_all(&dir).unwrap();
        let listed = std::fs::symlink_metadata("/proc/thread-self/ns/pid").is_ok();
        let this_task = pid_namespace_of(std::path::Path::new("/proc/thread-self/ns")).unwrap();
        assert_eq!(this_task.is_some(), listed);
    }

    /// A stopped child of this test's thread with a timer on it, killed and
    /// reaped when the guard drops; `None` where perf counters are missing.
    fn timer_on_a_stopped_child() -> Option<(super::Timer, super::Stopped, impl Drop)> {
        use nix::unistd::ForkResult;
        use reverie::Pid;
        use reverie::Tid;

        if !crate::perf::is_perf_supported() || super::try_get_pmu_config().is_none() {
            eprintln!("skipping: perf counters are not supported here");
            return None;
        }
        struct Reap(i32);
        impl Drop for Reap {
            fn drop(&mut self) {
                // SAFETY: kill and waitpid take plain values and a local status.
                unsafe {
                    libc::kill(self.0, libc::SIGKILL);
                    let mut status = 0;
                    while libc::waitpid(self.0, &mut status, libc::__WALL) < 0
                        && *libc::__errno_location() == libc::EINTR
                    {}
                }
            }
        }
        // SAFETY: the child calls only `traceme_and_stop` and `_exit`.
        let raw = match unsafe { nix::unistd::fork() }.expect("fork the tracee") {
            ForkResult::Child => {
                safeptrace::traceme_and_stop().expect("TRACEME");
                // SAFETY: _exit takes a plain value.
                unsafe { libc::_exit(0) }
            }
            ForkResult::Parent { child } => child.as_raw(),
        };
        let reap = Reap(raw);
        let (task, event) = super::Running::new(Pid::from_raw(raw))
            .wait()
            .expect("wait")
            .assume_stopped();
        assert_eq!(event, super::TraceEvent::Signal(reverie::Signal::SIGSTOP));
        let timer = super::Timer::new(Pid::from_raw(raw), Tid::from_raw(raw));
        Some((timer, task, reap))
    }

    /// A clock read at a stop that may not have made a ptrace request yet
    /// (`TimerImpl::read_clock_at`, which the branch-run check uses) first
    /// waits for the stopped thread to be switched out, where the counter's
    /// page needs that (forced here, since this host's page may publish a
    /// live counter's index), and only there.
    #[test]
    fn a_clock_read_at_a_stop_waits_for_the_switch_out_first() {
        use super::SWITCH_OUT_FORCED_FOR_TEST;
        use super::SWITCH_OUTS_FOR_TEST;

        let Some((timer, task, _reap)) = timer_on_a_stopped_child() else {
            return;
        };
        let inner = timer.inner();
        let waits = || SWITCH_OUTS_FOR_TEST.get();

        SWITCH_OUT_FORCED_FOR_TEST.set(true);
        let before = waits();
        let at_stop = inner.read_clock_at(&task);
        SWITCH_OUT_FORCED_FOR_TEST.set(false);
        assert_eq!(waits(), before + 1, "the read waited for the switch-out");
        assert_eq!(
            at_stop,
            inner.read_clock(),
            "a stopped thread's clock holds"
        );

        let before = waits();
        inner.read_clock_at(&task);
        let needs = inner.clock.fast_read_needs_switch_out();
        assert_eq!(
            waits(),
            before + u64::from(needs),
            "waits only where needed"
        );
    }

    /// The branch-run check reads the clock only after the switch-out wait,
    /// at a stop other than the run's breakpoint as at the breakpoint. A run
    /// that retired the branches it decoded leaves branch runs on.
    #[cfg(target_arch = "aarch64")]
    #[test]
    fn a_branch_run_check_reads_the_clock_after_the_switch_out() {
        use super::SWITCH_OUT_FORCED_FOR_TEST;
        use super::SWITCH_OUTS_FOR_TEST;
        use super::StepUnit;

        let Some((mut timer, task, _reap)) = timer_on_a_stopped_child() else {
            return;
        };
        let inner = timer.inner_mut_noinit().expect("a timer");
        let from = inner.read_clock();
        let unit = StepUnit::ToBranch {
            stops: [0, 0],
            count: 1,
            branches: [0, 0],
        };
        SWITCH_OUT_FORCED_FOR_TEST.set(true);
        for at_breakpoint in [None, Some(&task)] {
            let before = SWITCH_OUTS_FOR_TEST.get();
            inner.check_branch_run(&task, unit, from, from + 1_000, at_breakpoint);
            assert_eq!(
                SWITCH_OUTS_FOR_TEST.get(),
                before + 1,
                "{}",
                at_breakpoint.is_some()
            );
        }
        SWITCH_OUT_FORCED_FOR_TEST.set(false);
        assert!(!inner.branch_runs_off);
    }

    /// A branch run whose counter disagrees with its decode at its own
    /// breakpoint (no branch retired where the unit decoded 5) ends branch
    /// runs for the thread and is counted (`check_branch_run`), as any
    /// inconsistency `branch_run_consistent` finds.
    #[cfg(target_arch = "aarch64")]
    #[test]
    fn a_branch_run_mismatch_ends_branch_runs() {
        use super::BRANCH_RUN_MISMATCHES;
        use super::StepUnit;

        let Some((mut timer, task, _reap)) = timer_on_a_stopped_child() else {
            return;
        };
        let inner = timer.inner_mut_noinit().expect("a timer");
        let from = inner.read_clock();
        let unit = StepUnit::ToBranch {
            stops: [0, 0],
            count: 1,
            branches: [5, 5],
        };
        let before = BRANCH_RUN_MISMATCHES.load(std::sync::atomic::Ordering::Relaxed);
        inner.check_branch_run(&task, unit, from, from + 1_000, Some(&task));
        assert!(inner.branch_runs_off);
        assert!(BRANCH_RUN_MISMATCHES.load(std::sync::atomic::Ordering::Relaxed) > before);
    }

    /// A step that fails after a branch run armed its breakpoints, before
    /// any resuming request took effect, gives them back
    /// (`crate::branch_step::Borrowed`): the thread's registers are enabled
    /// exactly as the approach found them, and those enabled then are
    /// unchanged.
    #[cfg(target_arch = "aarch64")]
    #[test]
    fn a_failed_step_after_arming_gives_the_breakpoints_back() {
        use super::ClockCounter;
        use super::HandleFailure;
        use super::StepUnit;
        use super::TraceError;

        let Some((mut timer, task, _reap)) = timer_on_a_stopped_child() else {
            return;
        };
        let generation = task.generation();
        let found = task.hw_breakpoints().expect("read the breakpoints");
        let inner = timer.inner_mut_noinit().expect("a timer");
        let from = inner.read_clock();
        let mut armed = None;
        let mut step = |task: super::Stopped,
                        request: super::StepRequest|
         -> Result<super::Running, TraceError> {
            if matches!(request.unit, StepUnit::ToBranch { .. }) {
                armed = Some(task.hw_breakpoints().expect("read the armed breakpoints"));
            }
            Err(TraceError::Errno(super::Errno::EIO))
        };
        let mut observe =
            |_: &super::Wait, _: super::StepStop| Ok(super::StepObservation::Continue);
        let waits = std::sync::Arc::new(super::PtracerWaitOwner::default());
        let result = futures::executor::block_on(inner.attempt_single_step(
            task,
            ClockCounter::new(from, 0, from + 50),
            0,
            &mut step,
            &mut observe,
            &waits,
        ));
        assert_eq!(
            result,
            Err(HandleFailure::TraceError(TraceError::Errno(
                super::Errno::EIO
            )))
        );
        // Which registers are enabled. A register that has held a ptrace
        // breakpoint keeps its other control bits once disabled: a write
        // that disables it only marks the registered breakpoint disabled
        // (`ptrace_hbp_fill_attr_ctrl`, arch/arm64/kernel/ptrace.c:326-334 at
        // v6.16), and a read encodes the control bits the breakpoint kept
        // (`ptrace_hbp_get_ctrl`, :384-396), so a given-back register reads
        // as disabled, not as zero.
        let enabled = |regs: &safeptrace::HwBreakpoints| -> Vec<bool> {
            regs.regs[..regs.slots()]
                .iter()
                .map(|reg| reg.enabled())
                .collect()
        };
        let armed = armed.expect("the first step was a branch run");
        assert_ne!(
            enabled(&armed),
            enabled(&found),
            "the branch run armed a breakpoint"
        );
        let now = generation
            .assume_stopped()
            .hw_breakpoints()
            .expect("read the breakpoints");
        assert_eq!(
            enabled(&now),
            enabled(&found),
            "the failed step left a breakpoint armed"
        );
        for slot in 0..found.slots() {
            if found.regs[slot].enabled() {
                assert_eq!(now.regs[slot], found.regs[slot], "slot {slot}");
            }
        }
    }

    /// What a traced child queues itself before the steps toward an event
    /// start (see `steps_over_a_queued_signal`).
    #[derive(Debug, Clone, Copy)]
    enum Queued {
        /// The timer's signal with `POLL_IN` and the counter's descriptor, as
        /// a counter overflow raises it.
        PerfShaped,
        /// The same with another descriptor number, as another counter's.
        OtherDescriptor,
        /// The timer's signal by `rt_tgsigqueueinfo` with `SI_QUEUE`, as
        /// `sigqueue` sends it.
        Sigqueued,
        /// The timer's signal by `tgkill`, as `raise` sends it.
        Raised,
    }

    /// How the steps over a queued signal ended.
    #[derive(Debug, PartialEq, Eq)]
    enum Steps {
        /// They reached the target.
        Reached,
        /// They handed on the stop of a signal, with this number and code.
        HandedOn(i32, i32),
    }

    /// A traced child queues itself the timer's signal as `queued` says, and
    /// the steps toward a target two branches out start at that call's exit
    /// stop, so the first step's resume delivers the signal, before any
    /// instruction runs. `prepare` sets up the timer first. If
    /// `end_an_event_first`, steps toward a target already reached run
    /// first, as an event's last steps end. Returns how the steps ended and
    /// the recorded overflows left outstanding (`unnotified_overflows`).
    /// Each test reads its own timer, not the process-wide count that
    /// concurrent tests share.
    fn steps_over_a_queued_signal(
        queued: Queued,
        end_an_event_first: bool,
        prepare: impl FnOnce(&mut super::TimerImpl),
    ) -> Option<(Steps, u64)> {
        use nix::unistd::ForkResult;
        use reverie::Pid;
        use reverie::Tid;
        use reverie::syscalls::AddrMut;
        use reverie::syscalls::MemoryAccess;

        use super::ClockCounter;
        use super::HandleFailure;
        use super::MARKER_SIGNAL;
        use super::Running;
        use super::StepUnit;
        use super::Stopped;
        use super::TraceError;
        use super::TraceEvent;
        use super::Wait;
        use crate::regs::RegAccess;

        if !crate::perf::is_perf_supported() || super::try_get_pmu_config().is_none() {
            eprintln!("skipping: perf counters are not supported here");
            return None;
        }
        struct Reap(i32);
        impl Drop for Reap {
            fn drop(&mut self) {
                // SAFETY: kill and waitpid take plain values and a local status.
                unsafe {
                    libc::kill(self.0, libc::SIGKILL);
                    let mut status = 0;
                    while libc::waitpid(self.0, &mut status, libc::__WALL) < 0
                        && *libc::__errno_location() == libc::EINTR
                    {}
                }
            }
        }
        let signo = MARKER_SIGNAL as i32;
        let call = match queued {
            Queued::Raised => libc::SYS_tgkill,
            _ => libc::SYS_rt_tgsigqueueinfo,
        };
        // The siginfo the child queues, at the same address in the forked
        // child; the tracer fills in a descriptor (si_fd, 24 bytes in) at the
        // call's entry stop.
        // SAFETY: an all-zero siginfo is valid.
        let info: &'static mut libc::siginfo_t = Box::leak(Box::new(unsafe { std::mem::zeroed() }));
        info.si_signo = signo;
        info.si_code = match queued {
            Queued::PerfShaped | Queued::OtherDescriptor => i32::from(libc::POLLIN),
            _ => libc::SI_QUEUE,
        };
        let info = std::ptr::from_mut(info) as usize;
        // SAFETY: the child makes only raw calls before it spins.
        let raw = match unsafe { nix::unistd::fork() }.expect("fork the tracee") {
            ForkResult::Child => unsafe {
                if libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) != 0 {
                    libc::_exit(1);
                }
                libc::raise(libc::SIGSTOP);
                if call == libc::SYS_tgkill {
                    libc::syscall(call, libc::getpid(), libc::syscall(libc::SYS_gettid), signo);
                } else {
                    libc::syscall(
                        call,
                        libc::getpid(),
                        libc::syscall(libc::SYS_gettid),
                        signo,
                        info as *const libc::siginfo_t,
                    );
                }
                let mut count = 0u64;
                loop {
                    count = std::hint::black_box(count.wrapping_add(1));
                    if std::hint::black_box(count) == 0 {
                        libc::_exit(0);
                    }
                }
            },
            ForkResult::Parent { child } => child.as_raw(),
        };
        let _reap = Reap(raw);
        let pid = Pid::from_raw(raw);
        let (mut task, event) = Running::new_on_ptracer_thread(pid)
            .expect("capture the tracee")
            .wait()
            .expect("wait")
            .assume_stopped();
        assert_eq!(event, TraceEvent::Signal(reverie::Signal::SIGSTOP));
        task.setoptions(nix::sys::ptrace::Options::PTRACE_O_TRACESYSGOOD)
            .expect("set options");
        let mut timer = super::Timer::new(pid, Tid::from_raw(raw));
        let fd = timer.inner().timer.raw_fd();
        // Syscall stops alternate between entry and exit, from an entry.
        let mut entry = true;
        loop {
            let (stopped, event) = task
                .syscall(None)
                .expect("resume")
                .wait()
                .expect("wait")
                .assume_stopped();
            task = stopped;
            assert_eq!(event, TraceEvent::Syscall, "only syscall stops come first");
            let regs = task.getregs().expect("read the registers");
            let queues =
                entry && regs.orig_syscall() == call as u64 && regs.args().2 == signo as u64;
            entry = !entry;
            if queues {
                let si_fd = AddrMut::<i32>::from_raw(info + 24).expect("an address");
                let number = match queued {
                    Queued::OtherDescriptor => fd + 100,
                    _ => fd,
                };
                task.write_value(si_fd, &number).expect("fill in si_fd");
                break;
            }
        }
        let (mut task, event) = task
            .syscall(None)
            .expect("resume")
            .wait()
            .expect("wait")
            .assume_stopped();
        assert_eq!(event, TraceEvent::Syscall, "the call's exit stop");

        let inner = timer.inner_mut_noinit().expect("a timer");
        prepare(inner);
        let mut step =
            |task: Stopped, request: super::StepRequest| -> Result<Running, TraceError> {
                match request.unit {
                    #[cfg(target_arch = "x86_64")]
                    StepUnit::Block => task.block_step(),
                    #[cfg(target_arch = "aarch64")]
                    StepUnit::ToBranch { .. } => task.resume(None),
                    _ => task.step(None),
                }
            };
        let mut observe = |_: &Wait, _: super::StepStop| Ok(super::StepObservation::Continue);
        let waits = std::sync::Arc::new(super::PtracerWaitOwner::default());
        waits.bind_stopped(&task);
        if end_an_event_first {
            let clock = inner.read_clock();
            task = futures::executor::block_on(inner.attempt_single_step(
                task,
                ClockCounter::new(clock, 0, clock),
                0,
                &mut step,
                &mut observe,
                &waits,
            ))
            .expect("steps toward a target already reached");
        }
        let from = inner.read_clock();
        let result = futures::executor::block_on(inner.attempt_single_step(
            task,
            ClockCounter::new(from, 0, from + 2),
            0,
            &mut step,
            &mut observe,
            &waits,
        ));
        let steps = match result {
            Ok(_) => {
                assert!(
                    inner.read_clock() >= from + 2,
                    "the steps reached the target"
                );
                Steps::Reached
            }
            Err(HandleFailure::Event(wait)) => match *wait {
                Wait::Stopped(stopped, TraceEvent::Signal(_)) => {
                    let info = stopped.getsiginfo().expect("the stop's siginfo");
                    Steps::HandedOn(info.si_signo, info.si_code)
                }
                wait => panic!("the steps failed: {wait:?}"),
            },
            Err(error) => panic!("the steps failed: {error:?}"),
        };
        Some((steps, inner.unnotified_overflows))
    }

    /// A signal that only looks like the timer's notification, which the
    /// steps toward an event meet, is handed on, as every stop the steps do
    /// not own is: the timer's signal with `POLL_IN` and the counter's
    /// descriptor that the guest queued itself, with no overflow recorded
    /// (the counter never ran past a period); the same with another
    /// descriptor number; and the timer's signal by `sigqueue` or `raise`.
    #[test]
    fn a_signal_shaped_like_the_timers_during_its_steps_is_handed_on() {
        let poll_in = i32::from(libc::POLLIN);
        let signo = super::MARKER_SIGNAL as i32;
        for (queued, code) in [
            (Queued::PerfShaped, poll_in),
            (Queued::OtherDescriptor, poll_in),
            (Queued::Sigqueued, libc::SI_QUEUE),
            (Queued::Raised, libc::SI_TKILL),
        ] {
            let Some(outcome) = steps_over_a_queued_signal(queued, false, |_| {}) else {
                return;
            };
            assert_eq!(outcome, (Steps::HandedOn(signo, code), 0), "{queued:?}");
        }
    }

    /// A notification of the counter's own that reaches the thread during
    /// the steps toward its event, while the kernel has recorded an overflow
    /// of the current programming that no stop took a notification for, is
    /// consumed, and the steps go on to the target. Handed on, it reached the
    /// run loop after the stop had decided the event, which then fired
    /// nowhere. The recorded overflow is set up as collecting its record
    /// leaves it (`unnotified_overflows`); the child queues the notification
    /// itself, which the siginfo cannot tell from the kernel's.
    #[test]
    fn a_notification_of_a_recorded_overflow_during_the_steps_is_consumed() {
        let Some(outcome) = steps_over_a_queued_signal(Queued::PerfShaped, false, |timer| {
            timer.unnotified_overflows = 1;
        }) else {
            return;
        };
        // Handed on, it would have ended the steps; consumed, it used up
        // the overflow.
        assert_eq!(outcome, (Steps::Reached, 0));
    }

    /// What an earlier programming recorded does not account for a
    /// notification during the steps: a programming made after the overflow
    /// was recorded starts the count again, and the notification is handed
    /// on.
    #[test]
    fn an_earlier_programmings_overflow_does_not_account_for_a_notification() {
        let Some(outcome) = steps_over_a_queued_signal(Queued::PerfShaped, false, |timer| {
            timer.unnotified_overflows = 1;
            timer
                .prepare_notification(1 << 40)
                .expect("program the counter");
            timer.timer.disable().expect("disable the counter");
            timer.overflow_period = None;
        }) else {
            return;
        };
        assert_eq!(
            outcome,
            (
                Steps::HandedOn(super::MARKER_SIGNAL as i32, i32::from(libc::POLLIN)),
                0
            )
        );
    }

    /// Two overflows recorded and one notification taken, as when standard
    /// signals coalesce, leave one counted; it ends with the event's steps,
    /// so a later signal shaped like the notification is handed on.
    #[test]
    fn a_coalesced_notifications_count_ends_with_its_event() {
        let Some(outcome) = steps_over_a_queued_signal(Queued::PerfShaped, true, |timer| {
            timer.unnotified_overflows = 2;
            timer.note_overflow_notification();
            assert_eq!(timer.unnotified_overflows, 1);
        }) else {
            return;
        };
        assert_eq!(
            outcome,
            (
                Steps::HandedOn(super::MARKER_SIGNAL as i32, i32::from(libc::POLLIN)),
                0
            )
        );
    }
    #[test]
    fn terminal_close_attempts_both_counters_after_cancellation_error() {
        use super::*;
        use crate::perf::terminal_close_tests;

        terminal_close_tests::reset_releases();
        // SAFETY: the gate consumes only this fixture's owned resources, with
        // state valid through terminal cleanup; the injected errors do not retry.
        let clock =
            unsafe { terminal_close_tests::counter(terminal_close_tests::release_with_errors) };
        // SAFETY: the gate consumes only this fixture's owned resources, with
        // state valid through terminal cleanup; the injected errors do not retry.
        let counter =
            unsafe { terminal_close_tests::counter(terminal_close_tests::release_with_errors) };
        let clock_fd = clock.raw_fd();
        let timer_fd = counter.raw_fd();
        let event = ActiveEvent::Precise {
            clock_target: 1,
            offset: 0,
        };
        let mut timer = Timer {
            inner: Some(TimerImpl {
                clock,
                timer: counter,
                grouped_probe: None,
                synchronous_perf: None,
                retired_perf_cookies: Vec::new(),
                event,
                timer_status: EventStatus::Scheduled,
                send_artificial_signal: true,
                artificial_signal_sent: false,
                overflow_period: None,
                overflow_recorded: false,
                programming_overflowed: false,
                unnotified_overflows: 0,
                overflow_point: None,
                event_margin: get_pmu_config().skid_margin(),
                transport_policy: PreciseTransportPolicy::Default,
                retained_request_guard: None,
                first_stage: None,
                halved: None,
                #[cfg(target_arch = "x86_64")]
                block_bounds: BlockBounds::default(),
                #[cfg(target_arch = "aarch64")]
                branch_runs_off: false,
                initial_command: InitialCommand::Ordinary,
                held_initial_event: Some(event),
                interrupted: None,
                observed: None,
                notification_taken: false,
                disregarded_missed: None,
                armed_programming: None,
                kept_programming: None,
                resumed_programming: None,
                kept_programming_log: Vec::new(),
                fail_next_notification: None,
                preempted_overflow_counted: false,
                // A terminal close must not try to finalize the pending kick.
                guest_pid: Pid::from_raw(0),
                guest_tid: Tid::from_raw(0),
            }),
        };
        // The fixture owns real eventfds, not PMU fds. Their failed disable
        // produces a real cancellation error without interfering with release.
        assert_eq!(timer.cancel(), Err(Errno::ENOTTY));
        assert_eq!(
            timer.close_after_failure(),
            vec![
                ("ptrace clock munmap", Errno::EIO),
                ("ptrace clock close", Errno::EINTR),
                ("ptrace timer munmap", Errno::EIO),
                ("ptrace timer close", Errno::EINTR),
            ]
        );
        assert!(timer.inner.is_none());
        let releases = terminal_close_tests::releases();
        assert_eq!(releases.len(), 4);
        assert_eq!(releases[0].0, libc::SYS_munmap);
        assert_eq!(releases[1], (libc::SYS_close, clock_fd as u64));
        assert_eq!(releases[2].0, libc::SYS_munmap);
        assert_ne!(releases[0].1, releases[2].1);
        assert_eq!(releases[3], (libc::SYS_close, timer_fd as u64));
        assert!(timer.close_after_failure().is_empty());
        drop(timer);
        assert_eq!(terminal_close_tests::releases(), releases);
    }

    #[test]
    fn terminal_close_without_perf_resources_is_idempotent() {
        let mut timer = super::Timer { inner: None };
        assert!(timer.close_after_failure().is_empty());
        assert!(timer.close_after_failure().is_empty());
    }

    #[test]
    fn fallible_clock_refuses_missing_counter_without_fabricating_time() {
        let timer = super::Timer { inner: None };
        assert_eq!(timer.try_read_clock(), Err(reverie::Errno::ENODEV));
    }

    #[test]
    fn initial_command_requests_retire_without_physical_notification() {
        use reverie::Errno;
        use reverie::Pid;

        use super::ActiveEvent;
        use super::EventStatus;
        use super::InitialCommand;
        use super::TimerEventRequest;
        use super::TimerImpl;

        let pid = Pid::from_raw(unsafe { libc::getpid() });
        let tid = Pid::from_raw(unsafe { libc::syscall(libc::SYS_gettid) } as i32);
        let mut timer = TimerImpl::new(pid, tid, true).expect("control requires a working PMU");
        timer.fail_next_notification = Some(Errno::EIO);
        for (request, expected) in [
            (
                TimerEventRequest::Precise(1),
                ActiveEvent::Precise {
                    clock_target: 1,
                    offset: 0,
                },
            ),
            (
                TimerEventRequest::PreciseInstruction(4, 7),
                ActiveEvent::Precise {
                    clock_target: 4,
                    offset: 7,
                },
            ),
            (
                TimerEventRequest::Imprecise(1_000_000),
                ActiveEvent::Imprecise {
                    clock_min: 1_000_000,
                },
            ),
        ] {
            timer.request_event(request).unwrap();
            assert_eq!(timer.held_initial_event, Some(expected));
            assert_eq!(timer.event, expected);
            assert_eq!(timer.timer_status, EventStatus::Scheduled);
            timer.finalize_requests();
            assert!(!timer.send_artificial_signal);
            assert_eq!(timer.fail_next_notification, Some(Errno::EIO));
        }
        let retained = timer.held_initial_event;
        assert_eq!(
            timer.request_event(TimerEventRequest::Precise(0)),
            Err(Errno::EINVAL)
        );
        assert_eq!(timer.held_initial_event, retained);
        assert_eq!(timer.timer_status, EventStatus::Scheduled);
        timer.observe_event(&safeptrace::Event::Seccomp);
        assert_eq!(timer.timer_status, EventStatus::Armed);
        timer.begin_initial_exec();
        assert_eq!(timer.initial_command, InitialCommand::InitializingExec);
        assert_eq!(timer.held_initial_event, None);
        assert_eq!(timer.timer_status, EventStatus::Cancelled);
        timer.begin_initial_exec();
        assert_eq!(timer.held_initial_event, None);
        // An internal request in backend initialization is a new held record,
        // not permission to reactivate the request just retired at exec.
        timer
            .request_event(TimerEventRequest::Imprecise(9))
            .unwrap();
        timer.finalize_requests();
        timer.finish_initial_exec();
        assert_eq!(timer.initial_command, InitialCommand::Ordinary);
        assert_eq!(timer.held_initial_event, None);
        assert_eq!(timer.timer_status, EventStatus::Cancelled);
        assert!(!timer.send_artificial_signal);
        assert_eq!(timer.fail_next_notification, Some(Errno::EIO));
        assert_eq!(
            timer.request_event(TimerEventRequest::Precise(1)),
            Err(Errno::EIO)
        );
        assert_eq!(timer.fail_next_notification, None);
        assert_eq!(timer.timer_status, EventStatus::Cancelled);
    }

    /// Takes the pending timer signal of the calling thread, which must have
    /// blocked it.
    fn take_timer_signal() -> Option<libc::siginfo_t> {
        let mut set: libc::sigset_t = unsafe { core::mem::zeroed() };
        let mut info: libc::siginfo_t = unsafe { core::mem::zeroed() };
        let timeout = libc::timespec {
            tv_sec: 5,
            tv_nsec: 0,
        };
        unsafe {
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, super::MARKER_SIGNAL as i32);
        }
        let signo = unsafe { libc::sigtimedwait(&set, &mut info, &timeout) };
        (signo == super::MARKER_SIGNAL as i32).then_some(info)
    }

    /// Turns halved notifications on or off on this thread until dropped
    /// (see `HALVED_STAGES_FOR_TEST`).
    struct HalvingForTest(Option<bool>);

    impl HalvingForTest {
        fn set(halve: bool) -> Self {
            Self(super::HALVED_STAGES_FOR_TEST.replace(Some(halve)))
        }
    }

    impl Drop for HalvingForTest {
        fn drop(&mut self) {
            super::HALVED_STAGES_FOR_TEST.set(self.0);
        }
    }

    /// Blocks the timer's signal on the calling thread, so that the test can
    /// take its notifications.
    fn block_timer_signal() {
        let mut blocked: libc::sigset_t = unsafe { core::mem::zeroed() };
        unsafe {
            libc::sigemptyset(&mut blocked);
            libc::sigaddset(&mut blocked, super::MARKER_SIGNAL as i32);
            assert_eq!(
                libc::pthread_sigmask(libc::SIG_BLOCK, &blocked, core::ptr::null_mut()),
                0
            );
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn retained_compute_guard_honors_stage_switches_and_fault_injection() {
        use super::PreciseTransportPolicy;

        let base = PmuConfig::from_family_model(0x1a, 0x11);
        for halved in [false, true] {
            for latency in [0, super::DEFAULT_SKID_LATENCY_BUDGET_NS] {
                let config = base
                    .clone()
                    .with_halved_stages(halved)
                    .with_skid_latency_budget_ns(latency);
                let guard = PreciseTransportPolicy::RetainedCompute
                    .request_guard(&config, 20_000_000, true)
                    .unwrap();
                assert_eq!(guard.final_margin, 20_000, "exact-alignment runway");
                assert_eq!(guard.staged, latency != 0, "stage switch respected");
                assert_eq!(
                    guard.first_margin,
                    if latency == 0 { 20_000 } else { 625_000 },
                    "first notification leaves the declared runway"
                );
                assert_eq!(
                    guard.keep_margin, 625_005,
                    "stage and halving settings must not change the keep point"
                );
                assert_eq!(
                    config.halves(20_000_000 - guard.first_margin, guard.first_margin),
                    halved,
                    "the transport policy does not override halving"
                );
                assert_eq!(
                    PreciseTransportPolicy::Default.request_guard(&config, 20_000_000, true),
                    None,
                    "default transport is not opted in"
                );
                for margin in [0, 7, 2_000, 50_000] {
                    assert_eq!(
                        PreciseTransportPolicy::RetainedCompute.request_guard(
                            &config.clone().with_skid_margin_override(margin),
                            20_000_000,
                            true,
                        ),
                        None,
                        "explicit fault injection must win unchanged"
                    );
                }
            }
        }
        for ticks in [1, 20_000, 40_005, 40_006, 320_000, u64::MAX] {
            let guard = PreciseTransportPolicy::RetainedCompute
                .request_guard(&base, ticks, true)
                .unwrap();
            if guard.staged {
                assert!(guard.first_margin <= ticks / 2);
                assert!(guard.first_margin >= guard.final_margin);
            } else {
                assert_eq!(guard.first_margin, guard.final_margin);
            }
        }
        let initial = PreciseTransportPolicy::RetainedCompute
            .request_guard(&base, 20_000_000, false)
            .unwrap();
        assert!(!initial.staged);
        assert_eq!(initial.first_margin, 20_000);
        assert_eq!(
            initial.keep_margin, 625_005,
            "initial hold changed the keep point"
        );
    }

    /// Real perf programming, with the counting clock held fixed like a
    /// stopped task. This checks request identity and keep-point retention;
    /// the compute-region control separately drives a live notification.
    #[test]
    fn retained_compute_rearming_preserves_the_tool_request_and_keep_point() {
        use super::*;

        let _halving = HalvingForTest::set(false);
        block_timer_signal();
        let pid = Pid::from_raw(unsafe { libc::getpid() });
        let tid = Pid::from_raw(unsafe { libc::syscall(libc::SYS_gettid) } as i32);
        let mut timer = TimerImpl::new(pid, tid, false).expect("control requires a working PMU");
        timer.clock.disable().unwrap();
        timer.transport_policy = PreciseTransportPolicy::RetainedCompute;
        let clock = timer.read_clock();
        timer
            .request_event(TimerEventRequest::PreciseInstruction(20_000_000, 3))
            .unwrap();
        timer.timer.disable().unwrap();
        let event = timer.event;
        let guard = timer.retained_request_guard.expect("opt-in guard selected");
        assert_eq!(
            event,
            ActiveEvent::Precise {
                clock_target: clock + 20_000_000,
                offset: 3
            }
        );
        assert_eq!(
            timer.overflow_point,
            Some(clock + 20_000_000 - guard.first_margin)
        );

        if let Some(stage) = timer.first_stage {
            assert!(timer.rearm_second_stage(stage, clock, None).unwrap());
            timer.timer.disable().unwrap();
            assert_eq!(timer.event_margin, guard.final_margin);
            assert_eq!(timer.retained_request_guard, Some(guard));
            assert_eq!(timer.event, event, "staging moved the delivery point");
        }
        // Advance the real counting clock while notification delivery is
        // disabled. The remaining request is now much shorter, so rebuilding
        // its guard would change its keep point. Stand between the original
        // first-stage point and the final stage's point to distinguish them.
        timer.clock.enable().unwrap();
        crate::perf::do_branches(19_500_000);
        timer.clock.disable().unwrap();
        let current = timer.read_clock();
        let remaining = (clock + 20_000_000).checked_sub(current).unwrap();
        assert!(remaining > guard.final_margin + SINGLESTEP_TIMEOUT_RCBS);
        if guard.staged {
            assert!(remaining < guard.first_margin);
            assert!(
                timer.past_keep_point().unwrap(),
                "final-stage margin changed the original keep point"
            );
        }
        assert!(timer.reschedule_spurious_wakeup(current).unwrap().is_ok());
        timer.timer.disable().unwrap();
        assert_eq!(
            timer.retained_request_guard,
            Some(guard),
            "spurious rearm moved the keep point"
        );
        assert_eq!(
            timer.event, event,
            "spurious rearm moved the delivery point"
        );

        timer
            .request_again(UndeliveredEvent {
                clock_target: clock + 20_000_000,
                offset: 3,
                scheduled: true,
            })
            .unwrap();
        timer.timer.disable().unwrap();
        assert_eq!(
            timer.retained_request_guard,
            Some(guard),
            "sigreturn rearm moved the keep point"
        );
        assert_eq!(
            timer.event, event,
            "sigreturn rearm moved the delivery point"
        );
        timer.request_event(TimerEventRequest::Precise(1)).unwrap();
        timer.timer.disable().unwrap();
        assert_eq!(
            timer.event,
            ActiveEvent::Precise {
                clock_target: current + 1,
                offset: 0
            }
        );
        assert_eq!(
            timer.retained_request_guard.unwrap().keep_margin,
            guard.final_margin + SINGLESTEP_TIMEOUT_RCBS,
            "new Tool request did not replace the keep point"
        );
    }

    // A notification that finds the clock more than the programming's steps
    // short of a precise target (a spurious wakeup) requests the same event
    // again: the same target and the same instruction offset. Requested
    // without its offset, the event was delivered at the target branch.
    #[test]
    fn a_spurious_wakeup_requests_the_same_event_with_its_instruction_offset() {
        use reverie::Pid;

        use super::ActiveEvent;
        use super::TimerEventRequest;
        use super::TimerImpl;

        const TICKS: u64 = 1_000_000;
        block_timer_signal();
        let pid = Pid::from_raw(unsafe { libc::getpid() });
        let tid = Pid::from_raw(unsafe { libc::syscall(libc::SYS_gettid) } as i32);
        let mut timer = TimerImpl::new(pid, tid, false).expect("control requires a working PMU");
        // The clock stands still, as a stopped guest's does, so that every
        // read in a call is the same.
        timer.clock.disable().unwrap();
        for offset in [11, 0] {
            timer
                .request_event(TimerEventRequest::PreciseInstruction(TICKS, offset))
                .unwrap();
            timer.timer.disable().unwrap();
            let requested = timer.event;
            let ActiveEvent::Precise { clock_target, .. } = requested else {
                panic!("a precise event: {requested:?}");
            };
            // The notification finds the clock where the request did, the
            // whole request short of the target.
            let clock = timer.read_clock();
            assert_eq!(clock_target - clock, TICKS);
            assert_eq!(timer.reschedule_spurious_wakeup(clock), Some(Ok(())));
            timer.timer.disable().unwrap();
            assert_eq!(timer.event, requested, "offset {offset}");
            // Within the programming's steps of the target it is no
            // spurious wakeup.
            assert_eq!(timer.reschedule_spurious_wakeup(clock_target - 1), None);
        }
        let event = ActiveEvent::Precise {
            clock_target: 30_233,
            offset: 11,
        };
        assert!(matches!(
            event.reschedule_if_spurious_wakeup(7_000, 200),
            Some(TimerEventRequest::PreciseInstruction(23_233, 11))
        ));
    }

    // A staged precise event's first stage is programmed the first stage
    // margin short of its target. At the first stage's notification, the
    // re-arm programs the second stage the measured branch rate times the
    // latency budget short of the same target, or the skid margin short
    // without a time from the programming, and leaves the event, its target
    // and offset, as requested. A notification too late for a second stage
    // to come closer leaves the first stage's margin to step.
    #[test]
    fn a_staged_event_is_rearmed_short_of_the_same_target() {
        use reverie::Pid;

        use super::ActiveEvent;
        use super::EventStatus;
        use super::LARGEST_TABLE_SKID_MARGIN;
        use super::SINGLESTEP_TIMEOUT_RCBS;
        use super::TimerEventRequest;
        use super::TimerImpl;
        use super::get_pmu_config;

        // It checks whole programmings.
        let _halving = HalvingForTest::set(false);
        const TICKS: u64 = 1_000_000;
        let config = get_pmu_config();
        if !config.stages(TICKS) {
            eprintln!("skipping: this processor's precise events are not staged");
            return;
        }
        block_timer_signal();
        let pid = Pid::from_raw(unsafe { libc::getpid() });
        let tid = Pid::from_raw(unsafe { libc::syscall(libc::SYS_gettid) } as i32);
        let mut timer = TimerImpl::new(pid, tid, false).expect("control requires a working PMU");
        // The clock stands still, as a stopped guest's does, so that every
        // read in a call is the same.
        timer.clock.disable().unwrap();
        let first = config.first_stage_margin();
        let skid = config.skid_margin();
        assert_eq!(first, LARGEST_TABLE_SKID_MARGIN);

        timer
            .request_event(TimerEventRequest::PreciseInstruction(TICKS, 3))
            .unwrap();
        timer.timer.disable().unwrap();
        let requested = timer.event;
        let ActiveEvent::Precise {
            clock_target,
            offset: 3,
        } = requested
        else {
            panic!("a precise event: {requested:?}");
        };
        assert_eq!(timer.overflow_period, Some(TICKS - first));
        assert_eq!(timer.overflow_point, Some(clock_target - first));
        assert_eq!(timer.event_margin, first);
        assert_eq!(
            timer.max_single_step_count(),
            first + SINGLESTEP_TIMEOUT_RCBS
        );
        let stage = timer.first_stage.expect("the request is staged");
        assert_eq!(stage.programmed_clock, clock_target - TICKS);

        // Too late: the first stage's margin is stepped.
        let clock = clock_target - skid - SINGLESTEP_TIMEOUT_RCBS;
        assert_eq!(timer.rearm_second_stage(stage, clock, None), Ok(false));
        assert_eq!(timer.event, requested);
        assert_eq!(timer.overflow_period, Some(TICKS - first));
        assert_eq!(timer.overflow_point, Some(clock_target - first));
        assert_eq!(timer.event_margin, first);

        // The notification finds the guest 200 RCBs past the overflow, which
        // it reached at 2 RCBs per ns.
        let clock = clock_target - first + 200;
        let rcbs = clock - stage.programmed_clock;
        assert_eq!(rcbs % 2, 0);
        let margin = (2 * config.skid_latency_budget_ns()).clamp(skid, first);
        let remaining = clock_target - clock;
        assert!(
            margin + SINGLESTEP_TIMEOUT_RCBS < remaining,
            "the default latency budget leaves a second stage: {margin}"
        );
        let sample_time = stage.programmed_ns + rcbs / 2;
        assert_eq!(
            timer.rearm_second_stage(stage, clock, Some(sample_time)),
            Ok(true)
        );
        assert_eq!(timer.event, requested);
        assert_eq!(timer.timer_status, EventStatus::Scheduled);
        assert_eq!(timer.overflow_period, Some(remaining - margin));
        assert_eq!(timer.overflow_point, Some(clock_target - margin));
        assert_eq!(timer.event_margin, margin);
        assert_eq!(
            timer.max_single_step_count(),
            margin + SINGLESTEP_TIMEOUT_RCBS
        );
        assert_eq!(
            timer.armed_programming.map(|armed| armed.overflow_point),
            Some(clock_target - margin)
        );

        // A sample from before the programming, or none, gives no rate.
        for sample_time in [Some(stage.programmed_ns), None] {
            assert_eq!(
                timer.rearm_second_stage(stage, clock, sample_time),
                Ok(true)
            );
            assert_eq!(timer.event, requested);
            assert_eq!(timer.overflow_period, Some(remaining - skid));
            assert_eq!(timer.overflow_point, Some(clock_target - skid));
            assert_eq!(timer.event_margin, skid);
        }
        timer.timer.disable().unwrap();
    }

    // A second stage re-programs the active event, and its overflow point
    // moves with it, so that a second stage's overshoot reports the
    // overflow it missed. Unlike
    // `a_staged_event_is_rearmed_short_of_the_same_target`, this runs where
    // events are not staged too: the re-arm itself does not ask.
    #[test]
    fn a_second_stage_moves_the_overflow_point() {
        use reverie::Pid;

        use super::ActiveEvent;
        use super::EventStatus;
        use super::FirstStage;
        use super::TimerEventRequest;
        use super::TimerImpl;
        use super::get_pmu_config;

        const TICKS: u64 = 1_000_000;
        block_timer_signal();
        // Whole programmings, as on x86 by default: a halved one's point is
        // pinned by a_halved_notification_rearms_before_any_step_keeping_the_offset.
        let _halving = HalvingForTest::set(false);
        let pid = Pid::from_raw(unsafe { libc::getpid() });
        let tid = Pid::from_raw(unsafe { libc::syscall(libc::SYS_gettid) } as i32);
        let mut timer = TimerImpl::new(pid, tid, false).expect("control requires a working PMU");
        // The clock stands still, as a stopped guest's does.
        timer.clock.disable().unwrap();
        timer
            .request_event(TimerEventRequest::Precise(TICKS))
            .unwrap();
        timer.timer.disable().unwrap();
        let ActiveEvent::Precise { clock_target, .. } = timer.event else {
            panic!("a precise event: {:?}", timer.event);
        };
        let period = timer
            .overflow_period
            .expect("the request programs an overflow");
        assert_eq!(timer.overflow_point, Some(clock_target - TICKS + period));

        // Without a time from the programming, the second stage is the skid
        // margin short of the target.
        let stage = FirstStage {
            programmed_ns: 0,
            programmed_clock: clock_target - TICKS,
        };
        let skid = get_pmu_config().skid_margin();
        let clock = clock_target - TICKS / 2;
        // Where events are not staged, both programmings are the skid margin
        // short of the target, so forget the first stage's point to see the
        // second stage set its own.
        timer.overflow_point = None;
        assert_eq!(timer.rearm_second_stage(stage, clock, None), Ok(true));
        // The second stage's programming is whole, or halved where halving
        // applies: either way its overflow is one period from `clock`.
        let notification = clock_target - clock - skid;
        let period = if super::halves(notification, skid) {
            notification / 2
        } else {
            notification
        };
        assert_eq!(timer.overflow_period, Some(period));
        assert_eq!(timer.overflow_point, Some(clock + period));
        timer.timer.disable().unwrap();
        timer.set_status(EventStatus::Cancelled);
    }

    // The first stage's overflow records its time, after the programming,
    // where the re-arm reads it.
    #[test]
    fn an_overflow_records_when_it_happened() {
        use reverie::Pid;

        use super::TimerImpl;
        use super::monotonic_ns;
        use crate::perf::do_branches;

        block_timer_signal();
        let pid = Pid::from_raw(unsafe { libc::getpid() });
        let tid = Pid::from_raw(unsafe { libc::syscall(libc::SYS_gettid) } as i32);
        let mut timer = TimerImpl::new(pid, tid, false).expect("control requires a working PMU");
        assert_eq!(timer.timer.take_sample_records(), Some(0));
        if !timer.timer.records_sample_time() {
            eprintln!("skipping: this PMU's overflow records have no time");
            return;
        }
        const PERIOD: u64 = 10_000;

        let before = monotonic_ns();
        timer.prepare_notification(PERIOD).unwrap();
        do_branches(PERIOD * 3);
        timer.timer.disable().unwrap();
        let after = monotonic_ns();
        take_timer_signal().expect("the counter overflowed");
        assert_eq!(timer.timer.last_sample_time(), None);
        timer.mark_overflows_consumed();
        let time = timer
            .timer
            .last_sample_time()
            .expect("the overflow's record has its time");
        assert!(before < time && time < after, "{before} < {time} < {after}");
    }

    #[test]
    fn overflow_signal_provenance_requires_a_recorded_overflow() {
        use reverie::Pid;

        use super::TimerImpl;
        use crate::perf::do_branches;

        // The timer signals this thread; keep its notifications pending so the
        // test can take their real siginfo.
        let mut blocked: libc::sigset_t = unsafe { core::mem::zeroed() };
        unsafe {
            libc::sigemptyset(&mut blocked);
            libc::sigaddset(&mut blocked, super::MARKER_SIGNAL as i32);
            assert_eq!(
                libc::pthread_sigmask(libc::SIG_BLOCK, &blocked, core::ptr::null_mut()),
                0
            );
        }
        let pid = Pid::from_raw(unsafe { libc::getpid() });
        let tid = Pid::from_raw(unsafe { libc::syscall(libc::SYS_gettid) } as i32);
        let mut timer = TimerImpl::new(pid, tid, false).expect("control requires a working PMU");
        assert_eq!(timer.timer.take_sample_records(), Some(0));
        const PERIOD: u64 = 10_000;

        timer.prepare_notification(PERIOD).unwrap();
        do_branches(PERIOD * 3);
        timer.timer.disable().unwrap();
        let notification = take_timer_signal().expect("the counter overflowed");
        assert!(timer.owns_overflow_signal(&notification));
        assert_eq!(timer.consume_overflow_signal(&notification), Ok(true));
        // A guest signal can have identical siginfo. With every overflow
        // consumed, it is not the timer's.
        assert!(timer.owns_overflow_signal(&notification));
        assert_eq!(timer.consume_overflow_signal(&notification), Ok(false));

        // A new programming that has not overflowed owns nothing.
        timer.prepare_notification(PERIOD).unwrap();
        do_branches(PERIOD / 2);
        timer.timer.disable().unwrap();
        assert_eq!(timer.consume_overflow_signal(&notification), Ok(false));
        assert!(take_timer_signal_now().is_none());

        // An overflow whose notification is still pending survives both kinds
        // of reprogramming, and consuming it leaves the new programming armed.
        timer.prepare_notification(PERIOD).unwrap();
        do_branches(PERIOD * 3);
        timer.timer.disable().unwrap();
        timer
            .prepare_notification(super::SINGLESTEP_TIMEOUT_RCBS)
            .unwrap();
        assert_eq!(timer.consume_overflow_signal(&notification), Ok(true));
        assert_eq!(timer.consume_overflow_signal(&notification), Ok(false));
        assert!(take_timer_signal().is_some());

        timer.prepare_notification(PERIOD).unwrap();
        do_branches(PERIOD * 3);
        timer.timer.disable().unwrap();
        timer.prepare_notification(PERIOD).unwrap();
        assert_eq!(timer.consume_overflow_signal(&notification), Ok(true));
        assert_eq!(timer.consume_overflow_signal(&notification), Ok(false));
        assert!(take_timer_signal().is_some());
        do_branches(PERIOD * 3);
        timer.timer.disable().unwrap();
        assert!(take_timer_signal().is_some());
        assert_eq!(timer.consume_overflow_signal(&notification), Ok(true));

        // Consumption ends a programming that has passed its period, so no
        // notification of its cancelled timer event follows. This includes
        // consuming late, after several overflows, and with a period the
        // kernel may restart.
        for period in [PERIOD, PERIOD / 10] {
            timer.prepare_notification(period).unwrap();
            do_branches(period * 7 / 2);
            // The counter keeps running, so unlike a stopped tracee's, its
            // overflow interrupt can still be in flight. The kernel writes the
            // record before it queues the notification.
            assert!(wait_for_timer_signal_pending());
            assert_eq!(timer.consume_overflow_signal(&notification), Ok(true));
            let stopped_at = timer.timer.ctr_value().unwrap();
            do_branches(PERIOD * 3);
            assert_eq!(timer.timer.ctr_value(), Ok(stopped_at));
            assert!(take_timer_signal().is_some());
            assert!(take_timer_signal_now().is_none());
            assert_eq!(timer.consume_overflow_signal(&notification), Ok(false));
        }

        // A counter can pass its period without the kernel handling the
        // overflow interrupt, for example when the interrupt arrives after the
        // thread is scheduled out. No notification exists. Raising the
        // hardware period produces the same counter state.
        timer.prepare_notification(PERIOD).unwrap();
        timer
            .timer
            .set_period(crate::perf::PerfCounter::DISABLE_SAMPLE_PERIOD)
            .unwrap();
        do_branches(PERIOD * 3);
        timer.timer.disable().unwrap();
        assert!(timer.timer.ctr_value().unwrap() >= PERIOD);
        assert!(take_timer_signal_now().is_none());
        assert_eq!(timer.consume_overflow_signal(&notification), Ok(false));

        // Records expire unless the thread's pending signals hold a
        // notification with the timer's siginfo: signal number, code and
        // descriptor.
        let mut other_signo = notification;
        other_signo.si_signo = libc::SIGUSR1;
        // `tgkill` sends the timer's signal number with this code.
        let mut other_code = notification;
        other_code.si_code = libc::SI_TKILL;
        let mut other_fd = notification;
        set_si_fd(&mut other_fd, super::get_si_fd(&notification) + 1);
        assert!(!timer.owns_overflow_signal(&other_signo));
        assert!(!timer.owns_overflow_signal(&other_code));
        assert!(!timer.owns_overflow_signal(&other_fd));
        let others = [other_signo, other_code, other_fd];
        for pending in [&[other_signo][..], &[other_code], &[other_fd], &others, &[]] {
            timer.prepare_notification(PERIOD).unwrap();
            do_branches(PERIOD * 3);
            timer.timer.disable().unwrap();
            assert!(timer.has_overflow_records());
            timer.expire_overflow_records(&[other_signo, other_code, other_fd, notification]);
            assert!(timer.has_overflow_records());
            timer.expire_overflow_records(pending);
            assert!(!timer.has_overflow_records());
            assert_eq!(timer.consume_overflow_signal(&notification), Ok(false));
            assert!(take_timer_signal().is_some());
        }

        // Without records, even a real notification is not consumed.
        timer.prepare_notification(PERIOD).unwrap();
        do_branches(PERIOD * 3);
        timer.timer.disable().unwrap();
        let unrecorded = take_timer_signal().expect("the counter overflowed");
        timer.timer.unmap_sample_records();
        assert_eq!(timer.timer.take_sample_records(), None);
        assert!(timer.owns_overflow_signal(&unrecorded));
        assert_eq!(timer.consume_overflow_signal(&unrecorded), Ok(false));

        unsafe {
            libc::pthread_sigmask(libc::SIG_UNBLOCK, &blocked, core::ptr::null_mut());
        }
    }

    #[test]
    fn a_notification_of_an_undecided_event_is_taken_not_discarded() {
        use reverie::Pid;

        use super::EventStatus;
        use super::OwnNotification;
        use super::TimerImpl;
        use super::Unfinished;
        use crate::perf::do_branches;

        let mut blocked: libc::sigset_t = unsafe { core::mem::zeroed() };
        unsafe {
            libc::sigemptyset(&mut blocked);
            libc::sigaddset(&mut blocked, super::MARKER_SIGNAL as i32);
            assert_eq!(
                libc::pthread_sigmask(libc::SIG_BLOCK, &blocked, core::ptr::null_mut()),
                0
            );
        }
        let pid = Pid::from_raw(unsafe { libc::getpid() });
        let tid = Pid::from_raw(unsafe { libc::syscall(libc::SYS_gettid) } as i32);
        let mut timer = TimerImpl::new(pid, tid, false).expect("control requires a working PMU");
        assert_eq!(timer.timer.take_sample_records(), Some(0));
        const PERIOD: u64 = 10_000;

        // No stop has decided the event, as after a disregarded stop: the
        // notification is the event's own. It is not discarded as late, and
        // it is handed on exactly once.
        timer.timer_status = EventStatus::Scheduled;
        timer.prepare_notification(PERIOD).unwrap();
        do_branches(PERIOD * 3);
        timer.timer.disable().unwrap();
        let notification = take_timer_signal().expect("the counter overflowed");
        assert_eq!(timer.consume_overflow_signal(&notification), Ok(false));
        assert_eq!(
            timer.take_overflow_signal(&notification),
            Ok(Some(OwnNotification::Live))
        );
        assert!(matches!(
            timer.take_notification(),
            Some(Unfinished::Notification)
        ));
        assert!(timer.take_notification().is_none());
        // Taking it did not end the programming, which delivery does.
        assert_eq!(timer.overflow_period, Some(PERIOD));
        // Its overflow is consumed, so a guest signal with identical siginfo
        // is not the timer's.
        assert_eq!(timer.take_overflow_signal(&notification), Ok(None));
        assert!(timer.take_notification().is_none());

        // A new request or cancellation drops a notification taken for the
        // event it replaces.
        timer.prepare_notification(PERIOD).unwrap();
        do_branches(PERIOD * 3);
        timer.timer.disable().unwrap();
        assert!(take_timer_signal().is_some());
        assert_eq!(
            timer.take_overflow_signal(&notification),
            Ok(Some(OwnNotification::Live))
        );
        timer.set_status(EventStatus::Scheduled);
        assert!(timer.take_notification().is_none());

        // Once a stop has decided the event, the notification is late: it is
        // consumed, which ends the programming, and nothing is handed on.
        for decided in [EventStatus::Armed, EventStatus::Cancelled] {
            timer.timer_status = decided;
            timer.prepare_notification(PERIOD).unwrap();
            do_branches(PERIOD * 3);
            timer.timer.disable().unwrap();
            assert!(take_timer_signal().is_some());
            assert_eq!(
                timer.take_overflow_signal(&notification),
                Ok(Some(OwnNotification::Late))
            );
            assert_eq!(timer.overflow_period, None);
            assert!(timer.take_notification().is_none());
        }

        // A programming that has not passed its period has no live
        // notification, and an overflow of an earlier programming is late.
        timer.timer_status = EventStatus::Scheduled;
        timer.prepare_notification(PERIOD).unwrap();
        do_branches(PERIOD * 3);
        timer.timer.disable().unwrap();
        timer.prepare_notification(PERIOD).unwrap();
        assert_eq!(
            timer.take_overflow_signal(&notification),
            Ok(Some(OwnNotification::Late))
        );
        assert!(take_timer_signal().is_some());
        assert!(timer.take_notification().is_none());

        // Nor does a programming that passed its period without an overflow
        // interrupt, even while an earlier programming's overflow is recorded
        // and unconsumed: the notification is the earlier programming's.
        timer.prepare_notification(PERIOD).unwrap();
        do_branches(PERIOD * 3);
        timer.timer.disable().unwrap();
        timer.prepare_notification(PERIOD).unwrap();
        timer
            .timer
            .set_period(crate::perf::PerfCounter::DISABLE_SAMPLE_PERIOD)
            .unwrap();
        do_branches(PERIOD * 3);
        timer.timer.disable().unwrap();
        assert_eq!(timer.current_overflow(), Ok(true));
        let earlier = take_timer_signal().expect("the earlier programming overflowed");
        assert_eq!(
            timer.take_overflow_signal(&earlier),
            Ok(Some(OwnNotification::Late))
        );
        assert!(take_timer_signal_now().is_none());
        assert!(timer.take_notification().is_none());

        // Without records nothing is the timer's, so nothing is taken.
        timer.prepare_notification(PERIOD).unwrap();
        do_branches(PERIOD * 3);
        timer.timer.disable().unwrap();
        assert!(take_timer_signal().is_some());
        timer.timer.unmap_sample_records();
        assert_eq!(timer.take_overflow_signal(&notification), Ok(None));
        assert!(timer.take_notification().is_none());

        unsafe {
            libc::pthread_sigmask(libc::SIG_UNBLOCK, &blocked, core::ptr::null_mut());
        }
    }

    // A disregarded stop that finds a halved programming's notification lost
    // re-arms the rest of the event in place, as the notification's own stop
    // would, rather than handing the event on to be delivered from far
    // short of its target; a whole programming's is handed on as before.
    // Uses x86_64-only timer scaffolding (`BranchThread`,
    // `disregard_stop_before_period`, `retire`). Known aarch64 gap.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn a_lost_halved_notification_rearms_the_rest_at_a_disregarded_stop() {
        use reverie::Pid;

        use super::ActiveEvent;
        use super::EventStatus;
        use super::TimerEventRequest;
        use super::TimerImpl;
        use super::Unfinished;
        use crate::perf::PerfCounter;

        block_timer_signal();
        let guest = BranchThread::spawn();
        let pid = Pid::from_raw(unsafe { libc::getpid() });
        let mut timer =
            TimerImpl::new(pid, guest.tid, false).expect("control requires a working PMU");
        let margin = super::get_pmu_config()
            .first_stage_margin()
            .max(super::get_pmu_config().skid_margin());
        let ticks = 100 * margin;
        for halve in [true, false] {
            let _halving = HalvingForTest::set(halve);
            if halve && !super::halves(ticks - margin, margin) {
                eprintln!("skipping: no notification is halved under a skid margin override");
                return;
            }
            timer
                .request_event(TimerEventRequest::Precise(ticks))
                .unwrap();
            let ActiveEvent::Precise { clock_target, .. } = timer.event else {
                panic!("a precise event")
            };
            assert_eq!(timer.halved.is_some(), halve);
            let period = timer.overflow_period.expect("a programmed notification");
            // Raising the hardware period makes the counter pass its period
            // without an overflow, as the kernel's absorption does.
            timer
                .timer
                .set_period(PerfCounter::DISABLE_SAMPLE_PERIOD)
                .unwrap();
            guest.run(period);
            // A halved programming passes its period far short of the target.
            assert!(!halve || timer.read_clock() + 10 * margin < clock_target);
            assert_eq!(timer.notification_lost(), Ok(true));
            timer.tick_observed();
            let unfinished = timer.disregard_stop().unwrap();
            if halve {
                assert!(unfinished.is_none(), "re-armed, not handed on");
                assert_eq!(timer.timer_status, EventStatus::Scheduled);
                let remaining = clock_target - timer.read_clock();
                let whole = remaining - timer.event_margin;
                let expected = if timer.halved.is_some() {
                    whole / 2
                } else {
                    whole
                };
                assert_eq!(timer.overflow_period, Some(expected));
                assert_eq!(timer.notification_lost(), Ok(false));
            } else {
                assert!(matches!(unfinished, Some(Unfinished::Notification)));
            }
            let ActiveEvent::Precise {
                clock_target: after,
                ..
            } = timer.event
            else {
                panic!("a precise event")
            };
            assert_eq!(after, clock_target, "the target is unchanged");
            timer.disable_timer_before_stepping();
        }

        // A cancelled event stays cancelled, halved programming or not.
        let _halving = HalvingForTest::set(true);
        timer
            .request_event(TimerEventRequest::Precise(ticks))
            .unwrap();
        let period = timer.overflow_period.expect("a programmed notification");
        assert!(timer.halved.is_some());
        timer.set_status(EventStatus::Cancelled);
        timer
            .timer
            .set_period(PerfCounter::DISABLE_SAMPLE_PERIOD)
            .unwrap();
        guest.run(period);
        timer.tick_observed();
        let _ = timer.disregard_stop().unwrap();
        assert_eq!(timer.timer_status, EventStatus::Cancelled);
        timer.disable_timer_before_stepping();
        assert!(take_timer_signal_now().is_none());
    }

    #[test]
    fn a_notification_is_lost_when_its_programming_passes_its_period_unrecorded() {
        use reverie::Pid;

        use super::EventStatus;
        use super::TimerImpl;
        use super::Unfinished;
        use crate::perf::PerfCounter;
        use crate::perf::do_branches;

        // Real overflows signal this thread; keep their notifications
        // pending rather than let them kill it.
        let mut blocked: libc::sigset_t = unsafe { core::mem::zeroed() };
        unsafe {
            libc::sigemptyset(&mut blocked);
            libc::sigaddset(&mut blocked, super::MARKER_SIGNAL as i32);
            assert_eq!(
                libc::pthread_sigmask(libc::SIG_BLOCK, &blocked, core::ptr::null_mut()),
                0
            );
        }
        let pid = Pid::from_raw(unsafe { libc::getpid() });
        let tid = Pid::from_raw(unsafe { libc::syscall(libc::SYS_gettid) } as i32);
        let mut timer = TimerImpl::new(pid, tid, false).expect("control requires a working PMU");
        const PERIOD: u64 = 10_000;

        // Nothing is programmed.
        assert_eq!(timer.notification_lost(), Ok(false));

        // Raising the hardware period makes the counter pass its period
        // without an overflow, as the kernel's loss does. The notification is
        // lost only once the count has passed the period.
        timer.prepare_notification(PERIOD).unwrap();
        timer
            .timer
            .set_period(PerfCounter::DISABLE_SAMPLE_PERIOD)
            .unwrap();
        do_branches(PERIOD / 2);
        timer.timer.disable().unwrap();
        assert!(timer.timer.ctr_value().unwrap() < PERIOD);
        assert_eq!(timer.notification_lost(), Ok(false));
        timer.tick_observed();
        assert!(matches!(timer.disregard_stop(), Ok(None)));
        timer.timer.enable().unwrap();
        do_branches(PERIOD * 3);
        timer.timer.disable().unwrap();
        assert!(timer.timer.ctr_value().unwrap() >= PERIOD);
        assert_eq!(timer.notification_lost(), Ok(true));
        assert_eq!(timer.notification_lost(), Ok(true));
        // A disregarded stop hands such an event on, as it was before the
        // stop, to be taken up.
        timer.set_status(EventStatus::Scheduled);
        timer.tick_observed();
        assert_eq!(timer.timer_status, EventStatus::Armed);
        assert!(matches!(
            timer.disregard_stop(),
            Ok(Some(Unfinished::Notification))
        ));
        assert_eq!(timer.timer_status, EventStatus::Scheduled);
        // Taking it up ends the programming.
        timer.disable_timer_before_stepping();
        assert_eq!(timer.notification_lost(), Ok(false));
        timer.tick_observed();
        assert!(matches!(timer.disregard_stop(), Ok(None)));
        assert!(take_timer_signal_now().is_none());

        // An overflow the kernel recorded is not lost, even once its
        // notification is consumed.
        timer.prepare_notification(PERIOD).unwrap();
        do_branches(PERIOD * 3);
        timer.timer.disable().unwrap();
        assert!(take_timer_signal().is_some());
        assert_eq!(timer.notification_lost(), Ok(false));
        timer.mark_overflows_consumed();
        assert_eq!(timer.notification_lost(), Ok(false));

        // An earlier programming's overflow, recorded but not yet collected,
        // does not stand for the next programming's.
        timer.prepare_notification(PERIOD).unwrap();
        do_branches(PERIOD * 3);
        timer.timer.disable().unwrap();
        assert!(take_timer_signal().is_some());
        timer.prepare_notification(PERIOD).unwrap();
        timer
            .timer
            .set_period(PerfCounter::DISABLE_SAMPLE_PERIOD)
            .unwrap();
        do_branches(PERIOD * 3);
        timer.timer.disable().unwrap();
        assert_eq!(timer.notification_lost(), Ok(true));

        // A programming too short to program a notification loses none.
        timer
            .prepare_notification(super::SINGLESTEP_TIMEOUT_RCBS)
            .unwrap();
        assert_eq!(timer.notification_lost(), Ok(false));

        // Without records, an overflow cannot be told from a lost one.
        timer.prepare_notification(PERIOD).unwrap();
        timer
            .timer
            .set_period(PerfCounter::DISABLE_SAMPLE_PERIOD)
            .unwrap();
        do_branches(PERIOD * 3);
        timer.timer.disable().unwrap();
        timer.timer.unmap_sample_records();
        assert_eq!(timer.timer.take_sample_records(), None);
        assert_eq!(timer.notification_lost(), Ok(false));
        assert!(take_timer_signal_now().is_none());

        unsafe {
            libc::pthread_sigmask(libc::SIG_UNBLOCK, &blocked, core::ptr::null_mut());
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn a_stop_that_nothing_continues_keeps_the_event_only_before_the_period() {
        use reverie::Pid;

        use super::ClockCounter;
        use super::EventStatus;
        use super::InterruptedSteps;
        use super::Interruption;
        use super::MissedTarget;
        use super::TimerImpl;
        use crate::perf::do_branches;

        // It checks whole programmings.
        let _halving = HalvingForTest::set(false);
        let mut blocked: libc::sigset_t = unsafe { core::mem::zeroed() };
        unsafe {
            libc::sigemptyset(&mut blocked);
            libc::sigaddset(&mut blocked, super::MARKER_SIGNAL as i32);
            assert_eq!(
                libc::pthread_sigmask(libc::SIG_BLOCK, &blocked, core::ptr::null_mut()),
                0
            );
        }
        let pid = Pid::from_raw(unsafe { libc::getpid() });
        let tid = Pid::from_raw(unsafe { libc::syscall(libc::SYS_gettid) } as i32);
        let mut timer = TimerImpl::new(pid, tid, false).expect("control requires a working PMU");
        assert_eq!(timer.timer.take_sample_records(), Some(0));
        // The clock counts this thread, which runs while it is read; an
        // imprecise event keeps cancellation from reading it for a witness.
        timer.event = super::ActiveEvent::Imprecise { clock_min: 0 };
        const PERIOD: u64 = 10_000;
        // Short of its target, so that committing it records no skid
        // overshoot in the process-wide count other tests read.
        let missed = || MissedTarget {
            clock: PERIOD - 1,
            clock_target: PERIOD,
            offset: 0,
            stop: "test".into(),
            notification_queued: false,
            evidence: super::OverflowEvidence::default(),
        };

        // Before the period the stop leaves the event and its programming as
        // they were, and it remembers the delivery point it found reached
        // until something decides the event.
        timer.set_status(EventStatus::Scheduled);
        timer.prepare_notification(PERIOD).unwrap();
        do_branches(PERIOD / 2);
        timer.timer.disable().unwrap();
        assert!(timer.timer.ctr_value().unwrap() < PERIOD);
        timer.tick_observed();
        timer.observed.as_mut().unwrap().missed = Some(missed());
        assert_eq!(timer.disregard_stop_before_period(), Ok(()));
        assert_eq!(timer.timer_status, EventStatus::Scheduled);
        assert_eq!(timer.overflow_period, Some(PERIOD));
        assert!(timer.disregarded_missed.is_some());
        // The next observed stop decides the event, and finds for itself
        // whether the delivery point was reached; so does a new request.
        timer.tick_observed();
        assert!(timer.disregarded_missed.is_none());
        timer.observed = None;
        timer.set_status(EventStatus::Scheduled);
        timer.tick_observed();
        timer.observed.as_mut().unwrap().missed = Some(missed());
        assert_eq!(timer.disregard_stop_before_period(), Ok(()));
        timer.set_status(EventStatus::Scheduled);
        assert!(timer.disregarded_missed.is_none());
        // The thread's exit decides it, if nothing has.
        timer.tick_observed();
        timer.observed.as_mut().unwrap().missed = Some(missed());
        assert_eq!(timer.disregard_stop_before_period(), Ok(()));
        timer.settle_at_exit();
        assert!(timer.disregarded_missed.is_none());

        // Past the period, whether or not the notification has arrived, the
        // event is cancelled and the programming ended.
        timer.set_status(EventStatus::Scheduled);
        timer.prepare_notification(PERIOD).unwrap();
        do_branches(PERIOD * 3);
        timer.timer.disable().unwrap();
        assert!(take_timer_signal().is_some());
        timer.tick_observed();
        assert_eq!(timer.disregard_stop_before_period(), Ok(()));
        assert_eq!(timer.timer_status, EventStatus::Cancelled);
        assert_eq!(timer.overflow_period, None);
        assert!(timer.disregarded_missed.is_none());

        // So is an event whose single steps the stop interrupted, although
        // the steps have ended the programming. Steps run toward an event a
        // stop has armed.
        let steps = InterruptedSteps {
            steps: ClockCounter::new(PERIOD - 10, 0, PERIOD),
            target_instr: 0,
        };
        timer.set_status(EventStatus::Armed);
        timer.interrupted = Some(Interruption::At(steps));
        timer.tick_observed();
        assert_eq!(timer.current_overflow(), Ok(false));
        assert_eq!(timer.disregard_stop_before_period(), Ok(()));
        assert_eq!(timer.timer_status, EventStatus::Cancelled);

        // With records, a stop during the steps hands them on; without
        // records it cancels the event, as a stop past the period does.
        timer.set_status(EventStatus::Armed);
        timer.interrupted = Some(Interruption::At(steps));
        timer.tick_observed();
        assert!(matches!(
            timer.disregard_stop(),
            Ok(Some(super::Unfinished::Steps(_)))
        ));
        assert_eq!(timer.timer_status, EventStatus::Armed);
        timer.timer.unmap_sample_records();
        timer.interrupted = Some(Interruption::At(steps));
        timer.tick_observed();
        assert!(matches!(timer.disregard_stop(), Ok(None)));
        assert_eq!(timer.timer_status, EventStatus::Cancelled);
        // Without records a stop past the period, with no steps under way,
        // cancels a Scheduled event outright rather than leave it Armed as
        // the stop's tick does, so that retiring the event afterwards does
        // not record its delivery point a second time.
        timer.set_status(EventStatus::Scheduled);
        timer.prepare_notification(PERIOD).unwrap();
        do_branches(PERIOD * 3);
        timer.timer.disable().unwrap();
        assert!(take_timer_signal().is_some());
        timer.tick_observed();
        assert_eq!(timer.timer_status, EventStatus::Armed);
        timer.observed.as_mut().unwrap().missed = Some(missed());
        assert!(matches!(timer.disregard_stop(), Ok(None)));
        assert_eq!(timer.timer_status, EventStatus::Cancelled);
        assert!(timer.disregarded_missed.is_none());

        // A precise event is decided by the guest's clock against its target
        // and the keep margin, which is the same on every processor, not by
        // the programming's period, which this processor's skid margin sets.
        // The programming here is far from its period at every stop. The
        // clock stops counting this thread, so that it can be read for the
        // precise event: a counter read while it counts can change between
        // the two reads a debug build compares.
        timer.clock.disable().unwrap();
        let keep_margin = super::get_pmu_config().keep_margin();
        let far = 1_000 * keep_margin;
        let precise = |timer: &TimerImpl, short: u64| super::ActiveEvent::Precise {
            clock_target: timer.read_clock() + short,
            offset: 0,
        };
        // Without records, a stop more than the keep margin short of the
        // target keeps the event; one within it cancels the event, although
        // the programming has not passed its period.
        timer.set_status(EventStatus::Scheduled);
        timer.prepare_notification(far).unwrap();
        timer.event = precise(&timer, keep_margin + 100_000);
        timer.tick_observed();
        assert!(matches!(timer.disregard_stop(), Ok(None)));
        assert_eq!(timer.timer_status, EventStatus::Scheduled);
        timer.event = precise(&timer, keep_margin - 1_000);
        timer.tick_observed();
        assert_eq!(timer.current_overflow(), Ok(false));
        assert!(matches!(timer.disregard_stop(), Ok(None)));
        assert_eq!(timer.timer_status, EventStatus::Cancelled);
        // So does a stop that nothing continues, with records too.
        assert_eq!(timer.timer.map_sample_records(), Ok(()));
        timer.set_status(EventStatus::Scheduled);
        timer.prepare_notification(far).unwrap();
        timer.event = precise(&timer, keep_margin + 100_000);
        timer.tick_observed();
        assert_eq!(timer.disregard_stop_before_period(), Ok(()));
        assert_eq!(timer.timer_status, EventStatus::Scheduled);
        assert_eq!(timer.overflow_period, Some(far));
        timer.event = precise(&timer, keep_margin - 1_000);
        timer.tick_observed();
        assert_eq!(timer.current_overflow(), Ok(false));
        assert_eq!(timer.disregard_stop_before_period(), Ok(()));
        assert_eq!(timer.timer_status, EventStatus::Cancelled);
        assert_eq!(timer.overflow_period, None);

        timer.event = super::ActiveEvent::Imprecise { clock_min: 0 };

        assert!(take_timer_signal_now().is_none());
        unsafe {
            libc::pthread_sigmask(libc::SIG_UNBLOCK, &blocked, core::ptr::null_mut());
        }
    }

    /// A reported handler return (`Timer::disregard_sigreturn_stop`) keeps a
    /// precise event more than the keep margin short of its target, as a stop
    /// that nothing continues does, and within the margin requests an event
    /// nothing has delivered again at the same target, with records and
    /// without, if the mask the return installs lets its notification
    /// through; otherwise it cancels the event.
    #[test]
    fn a_reported_return_requests_an_undelivered_precise_event_again() {
        use reverie::Pid;

        use super::ClockCounter;
        use super::EventStatus;
        use super::InterruptedSteps;
        use super::Interruption;
        use super::TimerImpl;

        // It checks whole programmings.
        let _halving = HalvingForTest::set(false);
        let mut blocked: libc::sigset_t = unsafe { core::mem::zeroed() };
        unsafe {
            libc::sigemptyset(&mut blocked);
            libc::sigaddset(&mut blocked, super::MARKER_SIGNAL as i32);
            assert_eq!(
                libc::pthread_sigmask(libc::SIG_BLOCK, &blocked, core::ptr::null_mut()),
                0
            );
        }
        let pid = Pid::from_raw(unsafe { libc::getpid() });
        let tid = Pid::from_raw(unsafe { libc::syscall(libc::SYS_gettid) } as i32);
        let mut timer = TimerImpl::new(pid, tid, false).expect("control requires a working PMU");
        assert_eq!(timer.timer.take_sample_records(), Some(0));
        // The clock stops counting this thread, so that it can be read for
        // the precise event: a counter read while it counts can change
        // between the two reads a debug build compares.
        timer.event = super::ActiveEvent::Imprecise { clock_min: 0 };
        timer.clock.disable().unwrap();
        const PERIOD: u64 = 10_000;
        let keep_margin = super::get_pmu_config().keep_margin();
        let far = 1_000 * keep_margin;
        let precise = |timer: &TimerImpl, short: u64| super::ActiveEvent::Precise {
            clock_target: timer.read_clock() + short,
            offset: 0,
        };
        let config = super::get_pmu_config();
        let requested_again = |timer: &TimerImpl, target| {
            assert_eq!(timer.timer_status, EventStatus::Scheduled);
            assert_eq!(
                timer.event,
                super::ActiveEvent::Precise {
                    clock_target: target,
                    offset: 0,
                }
            );
            let ticks = target - timer.read_clock();
            let margin = if config.stages(ticks) {
                config.first_stage_margin()
            } else {
                config.skid_margin()
            };
            let notification = ticks.saturating_sub(margin);
            if notification <= super::SINGLESTEP_TIMEOUT_RCBS {
                assert!(timer.send_artificial_signal);
                assert_eq!(timer.overflow_period, None);
            } else {
                assert!(!timer.send_artificial_signal);
                assert_eq!(timer.overflow_period, Some(notification));
            }
        };
        for records in [true, false] {
            if !records {
                timer.timer.unmap_sample_records();
            }
            // Beyond the keep margin the event and its programming stay.
            timer.set_status(EventStatus::Scheduled);
            timer.prepare_notification(far).unwrap();
            timer.event = precise(&timer, keep_margin + 100_000);
            timer.tick_observed();
            assert_eq!(timer.disregard_sigreturn_stop(true), Ok(()));
            assert_eq!(timer.timer_status, EventStatus::Scheduled);
            assert_eq!(timer.overflow_period, Some(far));
            // Within it a Scheduled event is requested again.
            timer.set_status(EventStatus::Scheduled);
            timer.prepare_notification(far).unwrap();
            let target = timer.read_clock() + keep_margin - 1_000;
            timer.event = precise(&timer, keep_margin - 1_000);
            timer.tick_observed();
            assert_eq!(timer.disregard_sigreturn_stop(true), Ok(()));
            requested_again(&timer, target);
            // Ends the programming before this thread's own branches reach
            // it; the clock is stopped, so the target is not reached.
            timer.retire().unwrap();
            // So is an Armed event whose single steps the stop interrupted.
            let steps = InterruptedSteps {
                steps: ClockCounter::new(PERIOD - 10, 0, PERIOD),
                target_instr: 0,
            };
            timer.set_status(EventStatus::Armed);
            timer.event = precise(&timer, 50);
            timer.interrupted = Some(Interruption::At(steps));
            timer.tick_observed();
            assert_eq!(timer.disregard_sigreturn_stop(true), Ok(()));
            requested_again(&timer, timer.read_clock() + 50);
            timer.retire().unwrap();
            // With the timer's signal blocked by the mask the frame installs,
            // or that mask unknown, neither is requested again.
            timer.set_status(EventStatus::Scheduled);
            timer.prepare_notification(far).unwrap();
            timer.event = precise(&timer, keep_margin - 1_000);
            timer.tick_observed();
            assert_eq!(timer.disregard_sigreturn_stop(false), Ok(()));
            assert_eq!(timer.timer_status, EventStatus::Cancelled);
            assert_eq!(timer.overflow_period, None);
            assert!(!timer.send_artificial_signal);
            timer.set_status(EventStatus::Armed);
            timer.event = precise(&timer, 50);
            timer.interrupted = Some(Interruption::At(steps));
            timer.tick_observed();
            assert_eq!(timer.disregard_sigreturn_stop(false), Ok(()));
            assert_eq!(timer.timer_status, EventStatus::Cancelled);
            assert!(!timer.send_artificial_signal);
            // An Armed event that the stop did not interrupt was delivered,
            // and is not requested again.
            timer.set_status(EventStatus::Armed);
            timer.event = precise(&timer, 50);
            timer.tick_observed();
            assert_eq!(timer.disregard_sigreturn_stop(true), Ok(()));
            assert_eq!(timer.timer_status, EventStatus::Cancelled);
            assert!(!timer.send_artificial_signal);
            // Nor is an Armed event whose interrupted steps have reached its
            // clock target and count its instruction offset: the return the
            // steps reached ends it there. (A Scheduled event at its target
            // with an offset ahead counts as reached and is requested again,
            // which records a skid overshoot in the process-wide count; see
            // `target_reached`.)
            let clock = timer.read_clock();
            timer.set_status(EventStatus::Armed);
            timer.event = super::ActiveEvent::Precise {
                clock_target: clock,
                offset: 1,
            };
            timer.interrupted = Some(Interruption::At(InterruptedSteps {
                steps: ClockCounter::new(clock, 0, clock),
                target_instr: 1,
            }));
            timer.tick_observed();
            assert_eq!(timer.disregard_sigreturn_stop(true), Ok(()));
            assert_eq!(timer.timer_status, EventStatus::Cancelled);
            assert!(!timer.send_artificial_signal);
        }
        timer.event = super::ActiveEvent::Imprecise { clock_min: 0 };

        assert!(take_timer_signal_now().is_none());
        unsafe {
            libc::pthread_sigmask(libc::SIG_UNBLOCK, &blocked, core::ptr::null_mut());
        }
    }

    /// A thread of this process that retires the conditional branches it is
    /// asked for, and otherwise waits blocked in a `read`, where its counters
    /// hold still, as a stopped guest thread's do.
    #[cfg(target_arch = "x86_64")]
    struct BranchThread {
        tid: reverie::Tid,
        requests: libc::c_int,
        done: libc::c_int,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    #[cfg(target_arch = "x86_64")]
    impl BranchThread {
        /// Starts the thread, which inherits the caller's signal mask.
        fn spawn() -> Self {
            let pipe = || {
                let mut fds = [0; 2];
                assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
                fds
            };
            let ([requests_read, requests], [done, done_write]) = (pipe(), pipe());
            let (sender, receiver) = std::sync::mpsc::channel();
            let thread = std::thread::spawn(move || {
                sender
                    .send(unsafe { libc::syscall(libc::SYS_gettid) } as i32)
                    .unwrap();
                loop {
                    let mut request = [0u8; 8];
                    let read = unsafe { libc::read(requests_read, request.as_mut_ptr().cast(), 8) };
                    assert_eq!(read, 8);
                    let branches = u64::from_ne_bytes(request);
                    if branches == 0 {
                        break;
                    }
                    crate::perf::do_branches(branches);
                    assert_eq!(
                        unsafe { libc::write(done_write, [1u8].as_ptr().cast(), 1) },
                        1
                    );
                }
                unsafe {
                    libc::close(requests_read);
                    libc::close(done_write);
                }
            });
            let this = Self {
                tid: reverie::Tid::from_raw(receiver.recv().unwrap()),
                requests,
                done,
                thread: Some(thread),
            };
            this.wait_until_blocked();
            this
        }

        /// Waits until the thread is blocked in its `read` (syscall 0 on
        /// x86-64), after which it retires no branch until it is asked to.
        fn wait_until_blocked(&self) {
            let path = format!("/proc/self/task/{}/syscall", self.tid);
            for _ in 0..10_000 {
                let syscall = std::fs::read_to_string(&path).unwrap();
                if syscall.starts_with(&format!("{} ", libc::SYS_read)) {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            panic!("the branch thread did not block in its read");
        }

        /// Makes the thread retire `branches` (at least 1) conditional
        /// branches, and a few of its loop's, and waits until it is blocked
        /// again.
        fn run(&self, branches: u64) {
            assert!(branches > 0);
            let request = branches.to_ne_bytes();
            assert_eq!(
                unsafe { libc::write(self.requests, request.as_ptr().cast(), 8) },
                8
            );
            let mut done = [0u8; 1];
            assert_eq!(
                unsafe { libc::read(self.done, done.as_mut_ptr().cast(), 1) },
                1
            );
            self.wait_until_blocked();
        }
    }

    #[cfg(target_arch = "x86_64")]
    impl Drop for BranchThread {
        fn drop(&mut self) {
            let stop = 0u64.to_ne_bytes();
            unsafe { libc::write(self.requests, stop.as_ptr().cast(), 8) };
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
            unsafe {
                libc::close(self.requests);
                libc::close(self.done);
            }
        }
    }

    // The notification of a halved programming re-arms the rest of the event
    // before any step (`TimerImpl::rearm_short_of_target`, which `deliver`
    // calls first): the same target and instruction offset, and the new
    // programming's overflow point recorded for a later overshoot record.
    // Uses x86_64-only timer scaffolding (`BranchThread`,
    // `disregard_stop_before_period`, `retire`). Known aarch64 gap.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn a_halved_notification_rearms_before_any_step_keeping_the_offset() {
        use reverie::Pid;

        use super::ActiveEvent;
        use super::HALVED_STAGES_ARMED;
        use super::Timer;
        use super::TimerEventRequest;
        use super::TimerImpl;

        block_timer_signal();
        let _halving = HalvingForTest::set(true);
        let guest = BranchThread::spawn();
        let pid = Pid::from_raw(unsafe { libc::getpid() });
        let mut timer = Timer {
            inner: Some(
                TimerImpl::new(pid, guest.tid, false).expect("control requires a working PMU"),
            ),
        };
        let config = super::get_pmu_config();
        let staged = config.stages(80 * config.first_stage_margin());
        let margin = if staged {
            config.first_stage_margin()
        } else {
            config.skid_margin()
        };
        let ticks = 80 * margin;
        if !super::halves(ticks - margin, margin) {
            eprintln!("skipping: no notification is halved under a skid margin override");
            return;
        }
        let timer = timer.inner.as_mut().unwrap();
        let halved_before = HALVED_STAGES_ARMED.load(std::sync::atomic::Ordering::Relaxed);
        let requested = timer.read_clock();
        timer
            .request_event(TimerEventRequest::PreciseInstruction(ticks, 3))
            .unwrap();
        let ActiveEvent::Precise {
            clock_target,
            offset,
        } = timer.event
        else {
            panic!("a precise event")
        };
        assert_eq!((clock_target, offset), (requested + ticks, 3));
        assert!(timer.halved.is_some(), "the first programming is halved");
        assert!(HALVED_STAGES_ARMED.load(std::sync::atomic::Ordering::Relaxed) > halved_before);

        // Its notification, on time, re-arms the rest, with no step.
        let clock = requested + (ticks - margin) / 2;
        let first_stage = timer.first_stage.take();
        assert!(timer.rearm_short_of_target(clock, first_stage));
        assert_eq!(
            timer.event,
            ActiveEvent::Precise {
                clock_target,
                offset: 3
            },
            "the same target and instruction offset"
        );
        let period = timer.overflow_period.expect("re-armed");
        assert_eq!(timer.overflow_point, Some(clock + period));
        assert_eq!(timer.event_margin, margin);
    }

    // A halved notification is no spurious wakeup even within the margin of
    // the target, as after an absorbed overflow: a staged event arms its
    // second stage there, with no step (`TimerImpl::rearm_short_of_target`,
    // which `deliver` calls first). The spurious-wakeup path would find
    // nothing to reschedule that close, and no whole first stage to measure,
    // and so single step the whole first stage margin. Farther out that path
    // requests the same event, its instruction offset included, so this is
    // where the two differ.
    // Uses x86_64-only timer scaffolding (`BranchThread`,
    // `disregard_stop_before_period`, `retire`). Known aarch64 gap.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn a_halved_notification_at_the_margin_arms_the_second_stage() {
        use reverie::Pid;

        use super::ActiveEvent;
        use super::FirstStage;
        use super::HalvedStage;
        use super::SINGLESTEP_TIMEOUT_RCBS;
        use super::Timer;
        use super::TimerEventRequest;
        use super::TimerImpl;

        block_timer_signal();
        let _halving = HalvingForTest::set(true);
        let guest = BranchThread::spawn();
        let pid = Pid::from_raw(unsafe { libc::getpid() });
        let mut timer = Timer {
            inner: Some(
                TimerImpl::new(pid, guest.tid, false).expect("control requires a working PMU"),
            ),
        };
        let config = super::get_pmu_config();
        let timer = timer.inner.as_mut().unwrap();
        // Again, as a staged event's halved first stage, whether or not this
        // processor stages events (the re-arm does not ask): its notification
        // comes where the whole first stage was due, `first` short of the
        // target, as after an absorbed overflow. With no sample since the
        // programming, the second stage is the skid margin short.
        let skid = config.skid_margin();
        let first = 4 * skid + SINGLESTEP_TIMEOUT_RCBS;
        let ticks = 80 * first;
        let requested = timer.read_clock();
        timer
            .request_event(TimerEventRequest::PreciseInstruction(ticks, 3))
            .unwrap();
        timer.halved = Some(HalvedStage {
            margin: first,
            first_stage: Some(FirstStage {
                programmed_ns: super::monotonic_ns(),
                programmed_clock: requested,
            }),
        });
        timer.first_stage = None;
        timer.event_margin = first;
        assert!(
            timer.rearm_short_of_target(requested + ticks - first, None),
            "the second stage is armed, with no step"
        );
        assert_eq!(timer.event_margin, skid, "the second stage margin");
        assert_eq!(
            timer.event,
            ActiveEvent::Precise {
                clock_target: requested + ticks,
                offset: 3
            }
        );
    }

    // A notification far from its target is programmed halfway, and its stop
    // programs the rest the same way until it is due at most half its margin
    // ahead (`HALVING_STOP_DIVISOR`). If the kernel absorbs a halved overflow,
    // the counter's next overflow, a period later, still comes no later than
    // the whole notification would have, so no overshoot follows. One that it
    // absorbs of the last, whole programming comes short of the target too.
    // Uses x86_64-only timer scaffolding (`BranchThread`,
    // `disregard_stop_before_period`, `retire`). Known aarch64 gap.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn a_halved_notification_rearms_the_rest_and_survives_one_absorbed_overflow() {
        use reverie::Pid;
        use reverie::pmu_config::HALVING_STOP_DIVISOR;

        use super::ActiveEvent;
        use super::SINGLESTEP_TIMEOUT_RCBS;
        use super::Timer;
        use super::TimerEventRequest;
        use super::TimerImpl;

        block_timer_signal();
        let _halving = HalvingForTest::set(true);
        let guest = BranchThread::spawn();
        let pid = Pid::from_raw(unsafe { libc::getpid() });
        let mut timer = Timer {
            inner: Some(
                TimerImpl::new(pid, guest.tid, false).expect("control requires a working PMU"),
            ),
        };
        let config = super::get_pmu_config();
        // Where this PMU stages events, the event is staged and its first
        // stage halved; elsewhere its only programming is.
        let staged = config.stages(80 * config.first_stage_margin());
        let margin = if staged {
            config.first_stage_margin()
        } else {
            config.skid_margin()
        };
        let ticks = 80 * margin;
        if !super::halves(ticks - margin, margin) {
            eprintln!("skipping: no notification is halved under a skid margin override");
            return;
        }
        let timer = timer.inner.as_mut().unwrap();
        let requested = timer.read_clock();
        timer
            .request_event(TimerEventRequest::Precise(ticks))
            .unwrap();
        let ActiveEvent::Precise { clock_target, .. } = timer.event else {
            panic!("a precise event")
        };
        assert_eq!(clock_target, requested + ticks);
        let mut period = (ticks - margin) / 2;
        assert_eq!(timer.overflow_period, Some(period));
        let mut clock = requested;
        let mut rearms = 0;
        // Each halved notification, delivered on time, re-arms the rest.
        while let Some(halved) = timer.halved.take() {
            assert_eq!(halved.margin, margin);
            assert_eq!(halved.first_stage.is_some(), staged);
            assert!(timer.first_stage.is_none());
            clock += period;
            assert!(timer.rearm_halved(halved, clock).unwrap());
            rearms += 1;
            let whole = clock_target - clock - margin;
            period = if timer.halved.is_some() {
                whole / 2
            } else {
                whole
            };
            assert_eq!(timer.overflow_period, Some(period));
            assert_eq!(timer.event_margin, margin);
        }
        assert!(rearms >= 2, "{rearms} re-arms");
        assert!(
            period * HALVING_STOP_DIVISOR <= margin,
            "the last programming is whole, at most half its margin ahead"
        );
        // An overflow of it that the kernel absorbs notifies a period later,
        // still at least half the margin short of the target.
        assert!(
            clock + 2 * period + margin / 2 <= clock_target,
            "an absorbed overflow of the last programming comes short of the target"
        );
        // A whole first stage is measured for its second stage.
        assert_eq!(timer.first_stage.is_some(), staged);

        // Again, but the kernel absorbs the first halved overflow: the
        // counter's next overflow comes a period later, which is where the
        // whole notification was due, `margin` short of the target, and so
        // no later than the target. It is not re-armed halfway again: an
        // unstaged event is delivered from there, by single steps, and is no
        // spurious wakeup; a staged one arms its second stage.
        let requested = timer.read_clock();
        timer
            .request_event(TimerEventRequest::Precise(ticks))
            .unwrap();
        let halved = timer.halved.take().expect("halved again");
        let late = requested + 2 * ((ticks - margin) / 2);
        assert!(requested + ticks - late <= margin + 1);
        let rearmed = timer.rearm_halved(halved, late).unwrap();
        assert!(timer.halved.is_none() || staged);
        if staged {
            assert!(!rearmed || timer.event_margin < margin);
        } else {
            assert!(!rearmed);
            assert!(
                timer
                    .event
                    .reschedule_if_spurious_wakeup(late, timer.max_single_step_count())
                    .is_none()
            );
            assert!(requested + ticks - late <= timer.max_single_step_count());
            assert!(timer.max_single_step_count() <= margin + SINGLESTEP_TIMEOUT_RCBS);
        }
        let ActiveEvent::Precise { clock_target, .. } = timer.event else {
            panic!("a precise event")
        };
        assert_eq!(clock_target, requested + ticks, "the target is unchanged");
    }

    // A disregarded stop that keeps a scheduled precise event leaves the
    // event's PMU programming as the request made it: no call has changed
    // the counter's programming since the request, and the counter overflows
    // at the clock at which the request programmed it to, the target less
    // the skid margin, so the notification still comes a skid margin before
    // the target. Both ways a Timer disregards a stop check this and count
    // the check (`TimerImpl::check_kept_programming`), and the thread's next
    // stop, or the event's next request or retirement, checks again that no
    // call changed the programming (`TimerImpl::recheck_kept_programming`).
    // The checks tell a stop that re-programmed the counter, reset it,
    // changed only its period, disabled it or ended its programming, or
    // whose later handling did any of these, from one that did not. The
    // guest is a thread of this process blocked in a read between steps, so
    // its counters hold still whenever they are read, and every clock here
    // is exact.
    // Uses x86_64-only timer scaffolding (`BranchThread`,
    // `disregard_stop_before_period`, `retire`). Known aarch64 gap.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn a_kept_event_keeps_the_overflow_point_its_request_programmed() {
        use reverie::Pid;

        use super::ArmedProgramming;
        use super::EventStatus;
        use super::KeptProgramming;
        use super::Timer;
        use super::TimerEventRequest;
        use super::TimerImpl;

        // A notification is not expected, but one must not kill the process.
        let mut blocked: libc::sigset_t = unsafe { core::mem::zeroed() };
        unsafe {
            libc::sigemptyset(&mut blocked);
            libc::sigaddset(&mut blocked, super::MARKER_SIGNAL as i32);
            assert_eq!(
                libc::pthread_sigmask(libc::SIG_BLOCK, &blocked, core::ptr::null_mut()),
                0
            );
        }
        let guest = BranchThread::spawn();
        let pid = Pid::from_raw(unsafe { libc::getpid() });
        let mut timer = Timer {
            inner: Some(
                TimerImpl::new(pid, guest.tid, false).expect("control requires a working PMU"),
            ),
        };
        guest.run(1_000);
        const TARGET: u64 = 1_000_000;
        let config = super::get_pmu_config();
        let margin = if config.stages(TARGET) {
            config.first_stage_margin()
        } else {
            config.skid_margin()
        };
        // A notification this far ahead is programmed halfway (see
        // `PmuConfig::halves`).
        let period = if super::halves(TARGET - margin, margin) {
            (TARGET - margin) / 2
        } else {
            TARGET - margin
        };
        fn inner(timer: &mut Timer) -> &mut TimerImpl {
            timer.inner.as_mut().unwrap()
        }
        fn take_log(timer: &mut Timer) -> Vec<KeptProgramming> {
            std::mem::take(&mut inner(timer).kept_programming_log)
        }
        // Requests the event, and returns what a check of its programming
        // finds after a stop that leaves it as it is.
        let request = |timer: &mut Timer| {
            let before = inner(timer).timer.programmings();
            timer
                .request_event(TimerEventRequest::Precise(TARGET))
                .unwrap();
            let timer = inner(timer);
            let clock = timer.read_clock();
            assert_eq!(timer.overflow_period, Some(period));
            // A reset, a period and an enable.
            assert_eq!(timer.timer.programmings(), before + 3);
            assert_eq!(
                timer.armed_programming,
                Some(ArmedProgramming {
                    overflow_point: clock + period,
                    programmings: before + 3,
                })
            );
            KeptProgramming {
                target: clock + TARGET,
                armed: clock + period,
                found: Some(clock + period),
                reprogrammed: 0,
                at_next_stop: false,
            }
        };
        // What a recheck finds when nothing changed the programming.
        let rechecked = |armed: KeptProgramming| KeptProgramming {
            found: None,
            at_next_stop: true,
            ..armed
        };

        // A stop that nothing continues keeps the event short of its keep
        // point, and so does a stop whose unfinished work is handed on. The
        // next stop checks each again, and so does the next request.
        let armed = request(&mut timer);
        guest.run(TARGET / 4);
        inner(&mut timer).tick_observed();
        assert_eq!(timer.disregard_stop_before_period(), Ok(()));
        assert_eq!(inner(&mut timer).timer_status, EventStatus::Scheduled);
        assert_eq!(take_log(&mut timer), [armed]);
        guest.run(TARGET / 4);
        inner(&mut timer).tick_observed();
        assert!(matches!(timer.disregard_stop(), Ok(None)));
        assert_eq!(inner(&mut timer).timer_status, EventStatus::Scheduled);
        assert_eq!(take_log(&mut timer), [rechecked(armed), armed]);
        assert!(!armed.changed() && !rechecked(armed).changed());
        request(&mut timer);
        assert_eq!(take_log(&mut timer), [rechecked(armed)]);

        // The check sees a keeping stop that re-programs the counter for its
        // period: the event would then fire that period after the stop.
        let armed = request(&mut timer);
        guest.run(1_000);
        let stop_clock = inner(&mut timer).read_clock();
        inner(&mut timer).tick_observed();
        assert!(matches!(inner(&mut timer).disregard_stop(), Ok(None)));
        inner(&mut timer).prepare_notification(period).unwrap();
        inner(&mut timer).check_kept_programming(true);
        let check = KeptProgramming {
            found: Some(stop_clock + period),
            reprogrammed: 3,
            ..armed
        };
        assert_eq!(take_log(&mut timer), [check]);
        assert!(check.changed());
        assert_ne!(stop_clock + period, armed.armed);
        // A changed programming is not checked again.
        assert_eq!(inner(&mut timer).resumed_programming, None);
        // And one that resets it.
        let armed = request(&mut timer);
        guest.run(1_000);
        let stop_clock = inner(&mut timer).read_clock();
        inner(&mut timer).tick_observed();
        assert!(matches!(inner(&mut timer).disregard_stop(), Ok(None)));
        inner(&mut timer).timer.reset().unwrap();
        inner(&mut timer).check_kept_programming(true);
        let check = KeptProgramming {
            found: Some(stop_clock + period),
            reprogrammed: 1,
            ..armed
        };
        assert_eq!(take_log(&mut timer), [check]);
        assert!(check.changed());
        // And one that only changes its period, which re-arms the counter
        // without moving its count, so the overflow point read from the count
        // is the one the request programmed: only the calls show it.
        let armed = request(&mut timer);
        guest.run(1_000);
        inner(&mut timer).tick_observed();
        assert!(matches!(inner(&mut timer).disregard_stop(), Ok(None)));
        inner(&mut timer).timer.set_period(period).unwrap();
        inner(&mut timer).check_kept_programming(true);
        let check = KeptProgramming {
            reprogrammed: 1,
            ..armed
        };
        assert_eq!(take_log(&mut timer), [check]);
        assert_eq!(check.found, Some(check.armed));
        assert!(check.changed());
        // And one that disables it but leaves its period recorded, which the
        // count cannot show either.
        let armed = request(&mut timer);
        inner(&mut timer).tick_observed();
        assert!(matches!(inner(&mut timer).disregard_stop(), Ok(None)));
        inner(&mut timer).timer.disable().unwrap();
        inner(&mut timer).check_kept_programming(true);
        let check = KeptProgramming {
            reprogrammed: 1,
            ..armed
        };
        assert_eq!(take_log(&mut timer), [check]);
        assert!(check.changed());
        // And one that ends it.
        let armed = request(&mut timer);
        inner(&mut timer).tick_observed();
        assert!(matches!(inner(&mut timer).disregard_stop(), Ok(None)));
        inner(&mut timer).timer.disable().unwrap();
        inner(&mut timer).overflow_period = None;
        inner(&mut timer).check_kept_programming(true);
        let check = KeptProgramming {
            found: None,
            reprogrammed: 1,
            ..armed
        };
        assert_eq!(take_log(&mut timer), [check]);
        assert!(check.changed());

        // The next stop sees what the stop's handling did to the counter
        // after the stop was disregarded and checked, here a disable.
        let armed = request(&mut timer);
        guest.run(1_000);
        inner(&mut timer).tick_observed();
        assert!(matches!(timer.disregard_stop(), Ok(None)));
        assert_eq!(take_log(&mut timer), [armed]);
        assert_eq!(timer.cancel(), Ok(()));
        guest.run(1_000);
        inner(&mut timer).tick_observed();
        let recheck = KeptProgramming {
            reprogrammed: 1,
            ..rechecked(armed)
        };
        assert_eq!(take_log(&mut timer), [recheck]);
        assert!(recheck.changed());

        // Retiring a kept event checks it again first, so the retirement's
        // own disable is not taken for a change.
        let armed = request(&mut timer);
        guest.run(1_000);
        inner(&mut timer).tick_observed();
        assert!(matches!(timer.disregard_stop(), Ok(None)));
        inner(&mut timer).retire().unwrap();
        assert_eq!(take_log(&mut timer), [armed, rechecked(armed)]);
        assert_eq!(inner(&mut timer).resumed_programming, None);

        // A stop at the keep point cancels the event, and checks nothing.
        request(&mut timer);
        guest.run(TARGET - config.keep_margin());
        inner(&mut timer).tick_observed();
        assert_eq!(timer.disregard_stop_before_period(), Ok(()));
        assert_eq!(inner(&mut timer).timer_status, EventStatus::Cancelled);
        assert_eq!(take_log(&mut timer), []);
        assert_eq!(inner(&mut timer).kept_programming, None);
        assert_eq!(inner(&mut timer).resumed_programming, None);

        assert_eq!(timer.cancel(), Ok(()));
        drop(timer);
        drop(guest);
        // A notification of an overflow at the keep point, if any, went to
        // the branch thread, which has exited.
        unsafe {
            libc::pthread_sigmask(libc::SIG_UNBLOCK, &blocked, core::ptr::null_mut());
        }
    }

    // A stop that finds a precise event's delivery point reached notes
    // whether the event's own notification was queued at the stop: only if
    // the kernel recorded an overflow of the current programming, and the
    // pending signals read at the stop hold its notification. A programming
    // that has not overflowed, a notification that has left the queue, and
    // an overflow without records are never noted as queued, so a lost
    // notification is never taken for one held back.
    #[test]
    fn a_stop_past_the_target_notes_whether_the_notification_is_queued() {
        use reverie::Pid;

        use super::EventStatus;
        use super::TimerImpl;
        use crate::perf::do_branches;

        let mut blocked: libc::sigset_t = unsafe { core::mem::zeroed() };
        unsafe {
            libc::sigemptyset(&mut blocked);
            libc::sigaddset(&mut blocked, super::MARKER_SIGNAL as i32);
            assert_eq!(
                libc::pthread_sigmask(libc::SIG_BLOCK, &blocked, core::ptr::null_mut()),
                0
            );
        }
        let pid = Pid::from_raw(unsafe { libc::getpid() });
        let tid = Pid::from_raw(unsafe { libc::syscall(libc::SYS_gettid) } as i32);
        let mut timer = TimerImpl::new(pid, tid, false).expect("control requires a working PMU");
        assert_eq!(timer.timer.take_sample_records(), Some(0));
        // The clock stops counting this thread, so that it can be read for
        // the precise event (see
        // `a_stop_that_nothing_continues_keeps_the_event_only_before_the_period`).
        timer.clock.disable().unwrap();
        const PERIOD: u64 = 10_000;
        let stop = super::TraceEvent::Signal(super::Signal::SIGUSR1);
        // Programs the timer for `PERIOD`, runs `branches`, and observes a
        // stop at the event's target. Returns what the stop noted.
        let observe = |timer: &mut TimerImpl, branches: u64| {
            timer.set_status(EventStatus::Scheduled);
            timer.prepare_notification(PERIOD).unwrap();
            do_branches(branches);
            timer.timer.disable().unwrap();
            timer.event = super::ActiveEvent::Precise {
                clock_target: timer.read_clock(),
                offset: 0,
            };
            timer.observe_event(&stop);
            queued(timer)
        };
        fn queued(timer: &TimerImpl) -> bool {
            timer
                .observed
                .as_ref()
                .and_then(|observed| observed.missed.as_ref())
                .expect("the stop must find the delivery point reached")
                .notification_queued
        }

        // The counter overflowed, and its notification is pending.
        assert!(observe(&mut timer, PERIOD * 3));
        let notification = take_timer_signal().expect("the counter overflowed");
        assert!(timer.owns_overflow_signal(&notification));
        // The stop's pending signals hold the notification: it stays queued.
        timer.expire_overflow_records(&[notification]);
        assert!(queued(&timer));
        // They do not, as when the guest dequeued it: it is not.
        timer.expire_overflow_records(&[]);
        assert!(!queued(&timer));
        // Nothing may commit the missed target, which would count a skid
        // overshoot in the process-wide count that other tests read.
        timer.observed = None;

        // The programming has not overflowed, so nothing is queued, whatever
        // the pending signals hold.
        assert!(!observe(&mut timer, PERIOD / 2));
        timer.expire_overflow_records(&[notification]);
        assert!(!queued(&timer));
        timer.observed = None;

        // An earlier programming overflowed, and its record survives the
        // reprogramming unconsumed, with its notification still pending.
        // The current programming has not overflowed, so its own
        // notification is not queued: neither at the stop, nor once the
        // pending signals, which hold the earlier one, are read.
        assert!(observe(&mut timer, PERIOD * 3));
        timer.observed = None;
        assert!(!observe(&mut timer, PERIOD / 2));
        assert!(timer.overflow_recorded, "the earlier record is unconsumed");
        assert!(!timer.programming_overflowed);
        let earlier = take_timer_signal().expect("the earlier programming overflowed");
        timer.expire_overflow_records(&[earlier]);
        assert!(
            timer.overflow_recorded,
            "the earlier notification is pending"
        );
        assert!(!queued(&timer));
        timer.expire_overflow_records(&[]);
        timer.observed = None;

        // Without records an overflow cannot be told from a lost one.
        timer.timer.unmap_sample_records();
        assert!(!observe(&mut timer, PERIOD * 3));
        assert!(take_timer_signal().is_some(), "the counter overflowed");
        timer.observed = None;
        timer.set_status(EventStatus::Cancelled);
        timer.event = super::ActiveEvent::Imprecise { clock_min: 0 };

        assert!(take_timer_signal_now().is_none());
        unsafe {
            libc::pthread_sigmask(libc::SIG_UNBLOCK, &blocked, core::ptr::null_mut());
        }
    }

    // Both sites that detect a skid overshoot record its detail: where the
    // event's programming overflowed and what the overflow records showed
    // when the overshoot was found. A late notification is found once its
    // signal is consumed and stepping has disabled the counter, which ends
    // the programming but must not lose where its overflow was due. A stop
    // past the delivery point retires the event, here with its
    // notification queued. A programming that never overflowed reports no
    // recorded overflow and no sample age. The witness count and details
    // are process global, and other tests in this binary read the count, so
    // the overshoots happen in a fresh exact-test process.
    #[test]
    fn both_detection_sites_record_a_skid_overshoot_detail() {
        const CHILD: &str = "REVERIE_PTRACE_SKID_DETAIL_CHILD";
        if std::env::var_os(CHILD).is_some() {
            record_skid_overshoot_details_at_both_sites();
            return;
        }
        let (_, module) = module_path!()
            .split_once("::")
            .expect("the module path names the crate");
        let output =
            std::process::Command::new(std::env::current_exe().expect("locate test binary"))
                .args([
                    "--exact",
                    &format!("{module}::both_detection_sites_record_a_skid_overshoot_detail"),
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(CHILD, "1")
                .output()
                .expect("run the skid-detail child test");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "skid-detail child test failed:\nstdout:\n{stdout}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// The overshoots of [`both_detection_sites_record_a_skid_overshoot_detail`],
    /// in the exact-test child process that owns the witness count.
    fn record_skid_overshoot_details_at_both_sites() {
        use reverie::Pid;
        use reverie::SkidOvershootKind;

        use super::ActiveEvent;
        use super::EventStatus;
        use super::TimerEventRequest;
        use super::TimerImpl;
        use crate::perf::do_branches;

        block_timer_signal();
        let pid = Pid::from_raw(unsafe { libc::getpid() });
        let tid = Pid::from_raw(unsafe { libc::syscall(libc::SYS_gettid) } as i32);
        let mut timer = TimerImpl::new(pid, tid, false).expect("control requires a working PMU");
        assert_eq!(timer.timer.take_sample_records(), Some(0));
        let _ = reverie::take_skid_overshoot_count();
        let _ = reverie::take_skid_overshoot_details();
        const PERIOD: u64 = 10_000;
        // Far enough ahead that the request programs an overflow, at least
        // `PERIOD` branches in, whatever margin it uses.
        let config = super::get_pmu_config();
        let ticks = config.first_stage_margin().max(config.skid_margin()) + PERIOD;
        // The clock counts this thread only while it runs the guest's
        // branches, so that it reads the same however often it is read (see
        // `a_stop_that_nothing_continues_keeps_the_event_only_before_the_period`).
        timer.clock.disable().unwrap();
        // Requests an event `ticks` branches ahead and runs well past it,
        // and so past the overflow the request programmed, which the kernel
        // records and notifies. Returns where the overflow was due and the
        // event's target.
        let overflow = |timer: &mut TimerImpl| {
            let requested = timer.read_clock();
            timer
                .request_event(TimerEventRequest::Precise(ticks))
                .unwrap();
            let period = timer
                .overflow_period
                .expect("the request programs an overflow");
            assert_eq!(timer.overflow_point, Some(requested + period));
            assert_eq!(
                timer.event,
                ActiveEvent::Precise {
                    clock_target: requested + ticks,
                    offset: 0,
                }
            );
            timer.clock.enable().unwrap();
            do_branches(ticks + 2 * PERIOD);
            timer.clock.disable().unwrap();
            timer.timer.disable().unwrap();
            (requested + period, requested + ticks)
        };
        let sample_times = timer.timer.records_sample_time();
        let check = |detail: &reverie::SkidOvershootDetail, point: u64, target: u64| {
            assert_eq!(detail.tid, tid);
            assert_eq!(detail.rcb_target, target);
            assert_eq!(detail.overflow_point, Some(point));
            assert!(detail.past_target() >= 2 * PERIOD, "{detail}");
            assert_eq!(detail.overflow_recorded, Some(true));
            assert_eq!(detail.sample_age_ns.is_some(), sample_times);
            // An age is from the sample to now, within this test's run.
            assert!(
                detail.sample_age_ns.unwrap_or(0) < 60_000_000_000,
                "{detail}"
            );
        };
        // A late notification: consumed as `accept_signal` does, then the
        // counter disabled for stepping as `deliver` does.
        let (point, target) = overflow(&mut timer);
        let notification = take_timer_signal().expect("the counter overflowed");
        assert!(timer.owns_overflow_signal(&notification));
        timer.mark_overflows_consumed();
        timer.disable_timer_before_stepping();
        assert_eq!(timer.overflow_period, None);
        let actual = timer.read_clock();
        assert!(!timer.record_late_delivery(target, target));
        assert!(timer.record_late_delivery(actual, target));
        assert_eq!(reverie::take_skid_overshoot_count(), 1);
        let details = reverie::take_skid_overshoot_details();
        assert_eq!(details.len(), 1, "{details:?}");
        assert_eq!(details[0].kind, SkidOvershootKind::DeliveredLate);
        assert_eq!(details[0].rcb_actual, actual);
        check(&details[0], point, target);

        // A stop past the delivery point, with the notification still
        // queued, retires the event once it is settled.
        let (point, target) = overflow(&mut timer);
        let actual = timer.read_clock();
        timer.observe_event(&super::TraceEvent::Signal(super::Signal::SIGUSR1));
        let notification = take_timer_signal().expect("the counter overflowed");
        timer.expire_overflow_records(&[notification]);
        timer.settle_stop();
        assert_eq!(reverie::take_skid_overshoot_count(), 1);
        let details = reverie::take_skid_overshoot_details();
        assert_eq!(details.len(), 1, "{details:?}");
        assert_eq!(
            details[0].kind,
            SkidOvershootKind::Missed {
                by: "Signal(SIGUSR1) stop".to_owned(),
                notification_queued: true,
            }
        );
        assert_eq!(details[0].rcb_actual, actual);
        check(&details[0], point, target);

        // A programming whose counter stopped before its period, so that
        // the kernel recorded no overflow of it: the detail says so, and
        // the previous programming's sample gives it no age.
        let requested = timer.read_clock();
        timer
            .request_event(TimerEventRequest::Precise(ticks))
            .unwrap();
        timer.timer.disable().unwrap();
        let point = timer
            .overflow_point
            .expect("the request programs an overflow");
        timer.clock.enable().unwrap();
        do_branches(ticks + 2 * PERIOD);
        timer.clock.disable().unwrap();
        let actual = timer.read_clock();
        assert!(timer.record_late_delivery(actual, requested + ticks));
        assert_eq!(reverie::take_skid_overshoot_count(), 1);
        let details = reverie::take_skid_overshoot_details();
        assert_eq!(details.len(), 1, "{details:?}");
        assert_eq!(details[0].overflow_point, Some(point));
        assert_eq!(details[0].overflow_recorded, Some(false));
        assert_eq!(details[0].sample_age_ns, None);

        timer.set_status(EventStatus::Cancelled);
        timer.event = ActiveEvent::Imprecise { clock_min: 0 };
        assert!(take_timer_signal_now().is_none());
    }

    /// Overwrite `si_fd`, at the offset `get_si_fd` reads.
    fn set_si_fd(signal: &mut libc::siginfo_t, fd: libc::c_int) {
        // Three `int`s, then the pointer-aligned union whose SIGPOLL member
        // is `{ long si_band; int si_fd; }`.
        let offset =
            core::mem::size_of::<*const libc::c_void>() * 2 + core::mem::size_of::<libc::c_long>();
        unsafe {
            (signal as *mut libc::siginfo_t)
                .cast::<u8>()
                .add(offset)
                .cast::<libc::c_int>()
                .write_unaligned(fd);
        }
        assert_eq!(super::get_si_fd(signal), fd);
    }

    #[test]
    fn preempt_rt_is_read_from_the_kernel_version() {
        use super::version_is_preempt_rt;
        assert!(version_is_preempt_rt(
            "#1 SMP PREEMPT_RT Mon Aug 24 01:30:09 PDT 2026"
        ));
        assert!(version_is_preempt_rt("#1 PREEMPT_RT"));
        assert!(!version_is_preempt_rt(
            "#1 SMP PREEMPT Mon Aug 24 01:30:09 PDT 2026"
        ));
        assert!(!version_is_preempt_rt(
            "#1 SMP PREEMPT_DYNAMIC Mon Aug 24 01:30:09 PDT 2026"
        ));
        assert!(!version_is_preempt_rt("#1 SMP PREEMPT_RTX"));
        assert!(!version_is_preempt_rt(""));
        // A build version of 49 digits cuts the word of a PREEMPT_RT kernel
        // at the 64-byte limit.
        let cut = format!("#{} SMP PREEMPT_R", "1".repeat(49));
        assert_eq!(cut.len(), 64);
        assert!(version_is_preempt_rt(&cut));
        // One digit less keeps the word.
        let whole = format!("#{} SMP PREEMPT_RT", "1".repeat(48));
        assert_eq!(whole.len(), 64);
        assert!(version_is_preempt_rt(&whole));
        let short = format!("#{} SMP PREEMPT_DYNAMIC", "1".repeat(42));
        assert_eq!(short.len(), 63);
        assert!(!version_is_preempt_rt(&short));
    }

    /// Wait up to five seconds for a timer notification to be pending,
    /// without taking it.
    fn wait_for_timer_signal_pending() -> bool {
        let start = std::time::Instant::now();
        while start.elapsed() < std::time::Duration::from_secs(5) {
            let mut pending: libc::sigset_t = unsafe { core::mem::zeroed() };
            unsafe { libc::sigpending(&mut pending) };
            if unsafe { libc::sigismember(&pending, super::MARKER_SIGNAL as i32) } == 1 {
                return true;
            }
            std::hint::spin_loop();
        }
        false
    }

    fn take_timer_signal_now() -> Option<libc::siginfo_t> {
        let mut pending: libc::sigset_t = unsafe { core::mem::zeroed() };
        unsafe { libc::sigpending(&mut pending) };
        if unsafe { libc::sigismember(&pending, super::MARKER_SIGNAL as i32) } == 1 {
            take_timer_signal()
        } else {
            None
        }
    }

    // The keep margin must be the same on every processor in the table, and
    // cover each one's own skid margin and artificial single steps, so that a
    // stop that nothing continues keeps or cancels an event at the same guest
    // clock on every host, and never keeps it past a host's period.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn the_keep_margin_is_the_same_on_every_processor_in_the_table() {
        use super::LARGEST_TABLE_SKID_MARGIN;
        use super::SINGLESTEP_TIMEOUT_RCBS;

        let mut margins = std::collections::BTreeSet::new();
        for family in 0..=u8::MAX {
            for model in 0..=u8::MAX {
                let Some(config) = PmuConfig::try_from_family_model(family, model) else {
                    continue;
                };
                margins.insert(config.skid_margin());
                assert_eq!(
                    config.keep_margin(),
                    LARGEST_TABLE_SKID_MARGIN + SINGLESTEP_TIMEOUT_RCBS,
                    "family {family:#x} model {model:#x}"
                );
                assert!(config.keep_margin() >= config.max_single_step_count());
                for skid in [0, 1, 100, 1_000, LARGEST_TABLE_SKID_MARGIN] {
                    assert_eq!(
                        config.clone().with_skid_margin_override(skid).keep_margin(),
                        LARGEST_TABLE_SKID_MARGIN + SINGLESTEP_TIMEOUT_RCBS,
                        "family {family:#x} model {model:#x} override {skid}"
                    );
                }
                // Only an override above the table's largest moves it, to
                // stay at or before the period.
                let over = config.with_skid_margin_override(2 * LARGEST_TABLE_SKID_MARGIN);
                assert_eq!(
                    over.keep_margin(),
                    2 * LARGEST_TABLE_SKID_MARGIN + SINGLESTEP_TIMEOUT_RCBS
                );
                assert_eq!(over.keep_margin(), over.max_single_step_count());
            }
        }
        assert_eq!(
            margins.last().copied(),
            Some(LARGEST_TABLE_SKID_MARGIN),
            "the largest margin in the table: {margins:?}"
        );
        assert!(margins.len() > 1, "{margins:?}");
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn amd_epyc_9d85_uses_reduced_skid_margin() {
        let config = PmuConfig::from_family_model(0x1A, 0x11);
        assert_eq!(config.raw_rcb_event(), 0x5100d1);
        assert_eq!(config.skid_margin(), 2_000);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn amd_family_19h_model_a0h_uses_reduced_skid_margin() {
        let config = PmuConfig::from_family_model(0x19, 0xA0);
        assert_eq!(config.raw_rcb_event(), 0x5100d1);
        assert_eq!(config.skid_margin(), 1_000);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn unknown_cpu_is_unavailable_to_fallible_in_guest_clock() {
        assert_eq!(PmuConfig::try_from_family_model(0x06, 0x01), None);
        assert_eq!(PmuConfig::try_from_family_model(0xFF, 0x01), None);
    }

    // A GitHub-hosted runner is family 6 model 0xCF (Emerald Rapids): every
    // timer there panicked with "Unsupported Intel processor model: 0xcf"
    // (https://github.com/rrnewton/hermit/actions/runs/37695112596).
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn emerald_rapids_uses_sapphire_rapids_profile() {
        let emerald = PmuConfig::from_family_model(0x06, 0xCF);
        let sapphire = PmuConfig::from_family_model(0x06, 0x8F);
        assert_eq!(emerald, sapphire);
        assert_eq!(emerald.raw_rcb_event(), 0x5111c4);
        assert_eq!(emerald.skid_margin(), 125);
    }

    // Ice Lake server and client parts, Azure's common Ice Lake-SP among
    // them, use rr's Ice Lake profile with the same event as Sapphire Rapids.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn ice_lake_models_have_a_profile() {
        for model in [0x6A, 0x6C, 0x7D, 0x7E] {
            let config = PmuConfig::from_family_model(0x06, model);
            assert_eq!(config.raw_rcb_event(), 0x5111c4, "model {model:#x}");
            assert_eq!(config.skid_margin(), 100, "model {model:#x}");
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn tiger_lake_counts_every_conditional_branch() {
        let config = PmuConfig::from_family_model(0x06, 0x8D);
        assert_eq!(config.raw_rcb_event(), 0x5111c4);
        assert_eq!(config.skid_margin(), 100);
    }

    // Umask 01 already counts every conditional branch on these cores
    // (perfmon skylake_core.json, skylakex_core.json, cascadelakex_core.json).
    // Model 0x86 keeps its entry; that is the scope of
    // https://github.com/rrnewton/reverie/issues/965, not a claim that
    // its counting is right. Intel client hybrid models have no profile
    // and are refused by the no-profile test below.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn models_outside_the_umask_11_correction_keep_their_event() {
        for (model, margin) in [
            (0x4E, 100),
            (0x55, 100),
            (0x5E, 100),
            (0x8E, 100),
            (0x9E, 100),
            (0xA5, 100),
            (0xA6, 100),
            (0x86, 100),
        ] {
            let config = PmuConfig::from_family_model(0x06, model);
            assert_eq!(config.raw_rcb_event(), 0x5101c4, "model {model:#x}");
            assert_eq!(config.skid_margin(), margin, "model {model:#x}");
        }
    }

    // A CPU with no profile is a typed refusal that names it, not a panic.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn a_cpu_with_no_profile_is_refused_with_its_family_and_model() {
        // Every Intel client hybrid model refuses the same way until a
        // core-type-aware profile exists.
        for model in [0x01, 0x97, 0x9A, 0xB7, 0xBA, 0xBF] {
            assert!(
                matches!(
                    PmuConfig::for_family_model(0x06, model),
                    Err(crate::validation::PmuValidationError::UnsupportedCpu {
                        family: 0x06,
                        model: refused
                    }) if refused == model
                ),
                "model {model:#x}"
            );
        }
        assert!(PmuConfig::for_family_model(0x1A, 0x11).is_ok());
    }

    // A margin is recorded once, and only while the configuration it would
    // change does not exist yet; otherwise it is handed back.
    #[test]
    fn a_skid_margin_is_recorded_once_and_only_before_the_configuration_is_built() {
        let slot = std::sync::OnceLock::new();
        assert_eq!(super::record_skid_margin(&slot, true, 7), Err(7));
        assert_eq!(slot.get(), None);
        assert_eq!(super::record_skid_margin(&slot, false, 4321), Ok(()));
        assert_eq!(slot.get(), Some(&4321));
        assert_eq!(super::record_skid_margin(&slot, false, 9), Err(9));
        assert_eq!(slot.get(), Some(&4321));
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn other_amd_cpus_keep_default_skid_margin() {
        for (family, model) in [
            (0x17, 0x71),
            (0x19, 0x61),
            (0x19, 0x9F),
            (0x19, 0xA1),
            (0x1A, 0x20),
        ] {
            let config = PmuConfig::from_family_model(family, model);
            assert_eq!(config.raw_rcb_event(), 0x5100d1);
            assert_eq!(config.skid_margin(), 10_000);
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn explicit_skid_margin_overrides_processor_default() {
        let config = PmuConfig::from_family_model(0x1A, 0x11).with_skid_margin_override(500);

        assert_eq!(config.raw_rcb_event(), 0x5100d1);
        assert_eq!(config.skid_margin(), 500);
        assert_eq!(config.max_single_step_count(), 505);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn zero_skid_margin_forces_interrupt_at_target() {
        // The force-skid witness sets REVERIE_SKID_MARGIN_OVERRIDE=0. That path
        // runs through `with_skid_margin_override(0)`; assert the invariant it
        // relies on: a zero margin schedules the overflow interrupt *at* the
        // target RCB (request_event uses `ticks - skid_margin()`), so any
        // natural positive skid overshoots and trips the marker. Kept
        // env-free because process env is not thread-safe under the parallel
        // test runner.
        let config = PmuConfig::from_family_model(0x1A, 0x11).with_skid_margin_override(0);
        assert_eq!(config.skid_margin(), 0);
        // max_single_step_count() == skid_margin() + SINGLESTEP_TIMEOUT_RCBS (5).
        assert_eq!(config.max_single_step_count(), 5);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn second_stage_margin_is_the_rate_times_the_latency_budget() {
        use super::DEFAULT_SKID_LATENCY_BUDGET_NS;
        use super::LARGEST_TABLE_SKID_MARGIN;

        // EPYC 9D85: skid margin 2000.
        let config = PmuConfig::from_family_model(0x1A, 0x11);
        assert_eq!(
            config.skid_latency_budget_ns(),
            DEFAULT_SKID_LATENCY_BUDGET_NS
        );
        assert_eq!(config.first_stage_margin(), LARGEST_TABLE_SKID_MARGIN);
        // 2 RCBs per ns for 2,000 ns.
        assert_eq!(
            config.second_stage_margin(2_000_000, Some(1_000_000)),
            4_000
        );
        // Rounded up.
        assert_eq!(
            config.second_stage_margin(2_000_001, Some(1_000_000)),
            4_001
        );
        // 8 RCBs per ns, the measured rate of a dense branch loop, would need
        // 16,000: no closer than the first stage.
        assert_eq!(
            config.second_stage_margin(8_000_000, Some(1_000_000)),
            LARGEST_TABLE_SKID_MARGIN
        );
        // A low rate takes the skid margin, a high one the first stage's.
        assert_eq!(config.second_stage_margin(100_000, Some(1_000_000)), 2_000);
        assert_eq!(
            config.second_stage_margin(100_000_000, Some(1_000_000)),
            LARGEST_TABLE_SKID_MARGIN
        );
        // Without a time, or with none elapsed, it is the skid margin.
        assert_eq!(config.second_stage_margin(8_000_000, None), 2_000);
        assert_eq!(config.second_stage_margin(8_000_000, Some(0)), 2_000);
        // No overflow in the product.
        assert_eq!(
            config.second_stage_margin(u64::MAX, Some(1)),
            LARGEST_TABLE_SKID_MARGIN
        );
        let config = config.with_skid_latency_budget_ns(400);
        assert_eq!(
            config.second_stage_margin(8_000_000, Some(1_000_000)),
            3_200
        );
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn only_a_programmed_first_stage_short_of_a_smaller_margin_is_staged() {
        use super::LARGEST_TABLE_SKID_MARGIN;
        use super::SINGLESTEP_TIMEOUT_RCBS;

        let config = PmuConfig::from_family_model(0x1A, 0x11);
        let shortest = LARGEST_TABLE_SKID_MARGIN + SINGLESTEP_TIMEOUT_RCBS + 1;
        assert!(config.stages(shortest));
        assert!(config.stages(u64::MAX));
        // Its first stage would be an artificial signal.
        assert!(!config.stages(shortest - 1));
        assert!(!config.stages(1));
        // Staging is off.
        assert!(
            !config
                .clone()
                .with_skid_latency_budget_ns(0)
                .stages(shortest)
        );
        // An overridden skid margin is kept, even below the table's.
        assert!(!config.clone().with_skid_margin_override(0).stages(shortest));
        // No second stage comes closer than a margin as large as the first
        // stage's.
        let amd = PmuConfig::from_family_model(0x17, 0x71);
        assert_eq!(amd.skid_margin(), LARGEST_TABLE_SKID_MARGIN);
        assert!(!amd.stages(u64::MAX));
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn skid_overshoot_marker_has_canonical_shape() {
        use super::SKID_OVERSHOOT_MARKER;
        // EPYC 9D85: skid margin 2000. Overshoot of 33_500 (the measured
        // baseline outlier) landing 500 RCB past a target of 33_000.
        let config = PmuConfig::from_family_model(0x1A, 0x11);
        let line = config.format_skid_overshoot_marker(33_500, 33_000);
        assert_eq!(
            line,
            format!(
                "{} rcb_actual=33500 rcb_target=33000 skid_margin=2000 overshoot=500",
                SKID_OVERSHOOT_MARKER
            )
        );
        // The token is what a retry harness greps for; keep it stable.
        assert!(line.starts_with(SKID_OVERSHOOT_MARKER));
        assert_eq!(SKID_OVERSHOOT_MARKER, "HERMIT_SKID_OVERSHOOT");
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn skid_overshoot_marker_overshoot_is_saturating() {
        // A non-overshoot call (actual <= target) must never underflow.
        let config = PmuConfig::from_family_model(0x1A, 0x11);
        let line = config.format_skid_overshoot_marker(100, 200);
        assert!(line.contains("overshoot=0"));
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn overshoot_decision_records_witness_counts_and_attributes_per_run() {
        // Drives real (rcb_actual, rcb_target) pairs through the *same*
        // decision-and-record method the supervisor calls in
        // `attempt_single_step`, and observes the process-global witness
        // counter — proving the behaviour (a genuine overshoot is recorded),
        // not merely the marker arithmetic. This test is the only direct
        // writer of the witness counter in this test binary, so draining
        // residue first makes it order-independent; env is untouched, so it is
        // parallel-safe. The real-guest precise timer tests here write it only
        // if an interrupt arrives beyond the skid margin, which none provokes.
        let _ = reverie::take_skid_overshoot_count();

        // The exact CPU is irrelevant to the decision, which keys only on
        // `actual > target`; use EPYC 9D85 (default margin 2000).
        let config = PmuConfig::from_family_model(0x1A, 0x11);

        // --- Negative bracket: a non-overshoot must record nothing. ---
        // Interrupt delivered *at* the target, and *before* it.
        assert!(!config.record_overshoot_if_past_target(33_000, 33_000));
        assert!(!config.record_overshoot_if_past_target(32_500, 33_000));
        assert_eq!(
            reverie::take_skid_overshoot_count(),
            0,
            "no overshoot occurred, so the witness must be empty"
        );

        // --- Positive bracket: a genuine overshoot records exactly once. ---
        // 500 RCB past target: a real skid past the margin.
        assert!(config.record_overshoot_if_past_target(33_500, 33_000));
        assert_eq!(
            reverie::take_skid_overshoot_count(),
            1,
            "one real overshoot must record exactly one witness event"
        );

        // --- Counting: N genuine overshoots in one run count to N, and only
        // genuine ones are counted. Models the heavy-tailed skid (p99 < 1000
        // RCB, rare outliers into the tens of thousands). ---
        let overshoots = [1u64, 500, 10_000, 47_311];
        for &past in &overshoots {
            assert!(config.record_overshoot_if_past_target(33_000 + past, 33_000));
        }
        // Interleave a non-overshoot to prove it is not counted.
        assert!(!config.record_overshoot_if_past_target(33_000, 33_000));
        assert_eq!(
            reverie::take_skid_overshoot_count(),
            overshoots.len() as u64,
            "every genuine overshoot in run A must be counted, and only those"
        );

        // --- Per-run attribution: `take` reset makes runs disjoint, so a
        // second verify run sees only its own overshoots and run A's count does
        // not leak in. ---
        assert!(config.record_overshoot_if_past_target(33_001, 33_000));
        assert!(config.record_overshoot_if_past_target(90_000, 33_000));
        assert_eq!(
            reverie::take_skid_overshoot_count(),
            2,
            "run B is attributed only its own two overshoots"
        );
        // A run with zero overshoots (the common case) is attributed zero.
        assert_eq!(reverie::take_skid_overshoot_count(), 0);

        // --- An event overtaken by another stop is lost, so reaching the
        // delivery point exactly already counts. It stays in this test so the
        // witness counter keeps a single direct writer. ---
        // With or without an instruction offset: the stop may have run any
        // number of the offset's instructions past the target branch.
        assert!(!config.record_missed_if_target_reached(32_999, 33_000));
        assert_eq!(reverie::take_skid_overshoot_count(), 0);
        assert!(config.record_missed_if_target_reached(33_000, 33_000));
        assert_eq!(reverie::take_skid_overshoot_count(), 1);
        assert!(config.record_missed_if_target_reached(33_001, 33_000));
        assert_eq!(reverie::take_skid_overshoot_count(), 1);
        assert!(config.record_missed_if_target_reached(u64::MAX, 0));
        assert_eq!(reverie::take_skid_overshoot_count(), 1);

        // The offset decider's at- and past-target cases run in their own exact-test child:
        // notification_decision_reports_every_offset_at_or_past_target.
    }

    // The notification of a precise event before any step: one at or past the
    // target cannot be placed, whatever the instruction offset, because the
    // counter cannot show how many instructions ran past the target branch,
    // so it is reported. The witness count is process global and other tests
    // in this binary drain it, so the decisions run in a fresh exact-test
    // process, and its stderr carries their markers.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn notification_decision_reports_every_offset_at_or_past_target() {
        const CHILD: &str = "REVERIE_PTRACE_NOTIFICATION_DECISION_CHILD";
        const TEST: &str = "notification_decision_reports_every_offset_at_or_past_target";
        if std::env::var_os(CHILD).is_some() {
            notification_decisions_at_and_around_the_target();
            return;
        }
        let (_, module) = module_path!()
            .split_once("::")
            .expect("the module path names the crate");
        let output =
            std::process::Command::new(std::env::current_exe().expect("locate test binary"))
                .args([
                    "--exact",
                    &format!("{module}::{TEST}"),
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(CHILD, "1")
                .env_remove(super::WITNESS_TOKEN_ENV)
                .env_remove(super::SKID_MARGIN_OVERRIDE_ENV)
                .output()
                .expect("run the notification-decision child test");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "notification-decision child test failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        let markers: Vec<&str> = stderr
            .lines()
            .filter(|line| line.contains(super::SKID_OVERSHOOT_MARKER))
            .collect();
        let at_target = format!(
            "{} rcb_actual=33000 rcb_target=33000 skid_margin=2000 overshoot=0",
            super::SKID_OVERSHOOT_MARKER
        );
        let past_target = format!(
            "{} rcb_actual=33001 rcb_target=33000 skid_margin=2000 overshoot=1",
            super::SKID_OVERSHOOT_MARKER
        );
        let expected = [
            at_target.as_str(),
            at_target.as_str(),
            past_target.as_str(),
            past_target.as_str(),
        ];
        assert_eq!(
            markers, expected,
            "rows 3 and 4 each mark the target, rows 5 and 6 each mark one past it, and no other \
             row marks anything\nstderr:\n{stderr}"
        );
    }

    /// The decisions of [`notification_decision_reports_every_offset_at_or_past_target`],
    /// in the exact-test child process that owns the witness count, in this
    /// order. Each row takes its own witness delta before the next row runs.
    #[cfg(target_arch = "x86_64")]
    fn notification_decisions_at_and_around_the_target() {
        let _ = reverie::take_skid_overshoot_count();
        let _ = reverie::take_skid_overshoot_details();
        // EPYC 9D85, skid margin 2000. The decision keys only on the counts.
        let config = PmuConfig::from_family_model(0x1A, 0x11);
        assert_eq!(config.skid_margin(), 2000);

        // Short of the target, with or without an offset: nothing is reported.
        assert!(
            !config.record_offset_notification_at_or_past_target(32_999, 33_000, 0),
            "row 1 ctr=32999 offset=0"
        );
        assert_eq!(reverie::take_skid_overshoot_count(), 0, "row 1 witness");
        assert!(
            !config.record_offset_notification_at_or_past_target(32_999, 33_000, 7),
            "row 2 ctr=32999 offset=7"
        );
        assert_eq!(reverie::take_skid_overshoot_count(), 0, "row 2 witness");
        // Equality, offset 0: the guest may be anywhere between the target
        // branch and the next one.
        assert!(
            config.record_offset_notification_at_or_past_target(33_000, 33_000, 0),
            "row 3 ctr=33000 offset=0"
        );
        assert_eq!(reverie::take_skid_overshoot_count(), 1, "row 3 witness");
        assert!(
            config.record_offset_notification_at_or_past_target(33_000, 33_000, 7),
            "row 4 ctr=33000 offset=7"
        );
        assert_eq!(reverie::take_skid_overshoot_count(), 1, "row 4 witness");
        // Past target, offset 0.
        assert!(
            config.record_offset_notification_at_or_past_target(33_001, 33_000, 0),
            "row 5 ctr=33001 offset=0"
        );
        assert_eq!(reverie::take_skid_overshoot_count(), 1, "row 5 witness");
        assert!(
            config.record_offset_notification_at_or_past_target(33_001, 33_000, 1),
            "row 6 ctr=33001 offset=1"
        );
        assert_eq!(reverie::take_skid_overshoot_count(), 1, "row 6 witness");
        assert!(
            reverie::take_skid_overshoot_details().is_empty(),
            "the decision records no detail"
        );
    }

    // The report of a notification at or past its target at the timer: one
    // marker, one witness increment and one late-delivery detail each, for
    // every instruction offset, and nothing short of the target. Constructing
    // a TimerImpl opens hardware performance counters, so this test needs a
    // working PMU and fails without one; it is not skipped. The witness count
    // and details are process global, so the reports happen in a fresh
    // exact-test process.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn notification_at_or_past_target_records_a_late_delivery_detail() {
        const CHILD: &str = "REVERIE_PTRACE_NOTIFICATION_DETAIL_CHILD";
        const TEST: &str = "notification_at_or_past_target_records_a_late_delivery_detail";
        if std::env::var_os(CHILD).is_some() {
            notification_reports_at_and_around_the_target();
            return;
        }
        let (_, module) = module_path!()
            .split_once("::")
            .expect("the module path names the crate");
        let output =
            std::process::Command::new(std::env::current_exe().expect("locate test binary"))
                .args([
                    "--exact",
                    &format!("{module}::{TEST}"),
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(CHILD, "1")
                .env_remove(super::WITNESS_TOKEN_ENV)
                .env_remove(super::SKID_MARGIN_OVERRIDE_ENV)
                .output()
                .expect("run the notification-detail child test");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "notification-detail child test failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        let margin = stdout
            .lines()
            .find_map(|line| line.strip_prefix("NOTIFICATION-MARGIN "))
            .expect("the child prints its skid margin");
        let token = super::SKID_OVERSHOOT_MARKER;
        let target = format!("rcb_target=33000 skid_margin={margin}");
        let marker = |actual: u64| {
            let overshoot = actual - 33_000;
            format!("{token} rcb_actual={actual} {target} overshoot={overshoot}")
        };
        let expected = [
            marker(33_000),
            marker(33_001),
            marker(33_000),
            marker(33_001),
        ];
        let markers: Vec<&str> = stderr
            .lines()
            .filter(|line| line.contains(super::SKID_OVERSHOOT_MARKER))
            .collect();
        assert_eq!(
            markers, expected,
            "each offset marks the target and one past it, and nothing short of the target\n\
             stderr:\n{stderr}"
        );
    }

    /// The reports of [`notification_at_or_past_target_records_a_late_delivery_detail`],
    /// in the exact-test child process that owns the witness count and
    /// details: for offsets 0 and 2, one short of the target, at it and one
    /// past it, in that order.
    #[cfg(target_arch = "x86_64")]
    fn notification_reports_at_and_around_the_target() {
        use reverie::Pid;
        use reverie::SkidOvershootKind;

        use super::ActiveEvent;
        use super::TimerImpl;

        // A synthetic target: the reports are checked by their counts, and no
        // real notification occurs.
        const TARGET: u64 = 33_000;
        block_timer_signal();
        let pid = Pid::from_raw(unsafe { libc::getpid() });
        let tid = Pid::from_raw(unsafe { libc::syscall(libc::SYS_gettid) } as i32);
        let mut timer = TimerImpl::new(pid, tid, false).expect("control requires a working PMU");
        let _ = reverie::take_skid_overshoot_count();
        let _ = reverie::take_skid_overshoot_details();
        let margin = super::get_pmu_config().skid_margin();
        // On a line of its own: libtest may have written `test <name> ... `
        // without a newline before this.
        println!("\nNOTIFICATION-MARGIN {margin}");
        for offset in [0, 2] {
            timer.event = ActiveEvent::Precise {
                clock_target: TARGET,
                offset,
            };
            let short = TARGET - 1;
            assert!(
                !timer.record_notification_at_or_past_target(short, TARGET, offset),
                "ctr={short} offset={offset}"
            );
            assert_eq!(
                reverie::take_skid_overshoot_count(),
                0,
                "ctr={short} offset={offset}: witness"
            );
            assert!(
                reverie::take_skid_overshoot_details().is_empty(),
                "ctr={short} offset={offset}: detail"
            );
            for ctr in [TARGET, TARGET + 1] {
                assert!(
                    timer.record_notification_at_or_past_target(ctr, TARGET, offset),
                    "ctr={ctr} offset={offset}"
                );
                assert_eq!(
                    reverie::take_skid_overshoot_count(),
                    1,
                    "ctr={ctr} offset={offset}: witness"
                );
                let details = reverie::take_skid_overshoot_details();
                assert_eq!(details.len(), 1, "ctr={ctr} offset={offset}: {details:?}");
                let detail = &details[0];
                assert_eq!(detail.tid, tid);
                assert_eq!(detail.kind, SkidOvershootKind::DeliveredLate);
                assert_eq!(detail.rcb_actual, ctr);
                assert_eq!(detail.rcb_target, TARGET);
                assert_eq!(detail.past_target(), ctr - TARGET);
            }
        }
    }

    /// An uncounted interrupted step matters only while the steps count
    /// instructions past the target branch.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn an_uncounted_step_may_miscount_only_past_the_target() {
        // Short of the target branch the clock counts, with or without an offset.
        assert!(!uncounted_step_may_miscount(
            &ClockCounter::new(9, 0, 10),
            3
        ));
        // At the target branch with instructions still to count.
        assert!(uncounted_step_may_miscount(
            &ClockCounter::new(10, 0, 10),
            3
        ));
        assert!(uncounted_step_may_miscount(
            &ClockCounter::new(10, 2, 10),
            3
        ));
        // Without an offset no instruction is counted.
        assert!(!uncounted_step_may_miscount(
            &ClockCounter::new(10, 0, 10),
            0
        ));
    }

    /// Only an instruction that can repeat without moving rip, or a branch or
    /// return whose target is not decoded, leaves an unmoved interrupted step
    /// ambiguous.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn only_repeats_and_branches_to_themselves_run_in_place() {
        const IP: u64 = 0x40_1000;
        let cases: [(&[u8], bool); 15] = [
            (&[0xf3, 0xa4], true),        // rep movsb
            (&[0xf2, 0xae], true),        // repne scasb
            (&[0xa4], false),             // movsb
            (&[0xf3, 0xc3], true),        // rep ret: a return, not a string instruction
            (&[0xc3], true),              // ret: target taken from the stack
            (&[0xc2, 0x08, 0x00], true),  // ret 8: likewise
            (&[0xeb, 0xfe], true),        // jmp to itself
            (&[0x75, 0xfe], true),        // jne to itself
            (&[0xe2, 0xfe], true),        // loop to itself
            (&[0xeb, 0x00], false),       // jmp to the next instruction
            (&[0xff, 0xe0], true),        // jmp rax: target not decoded
            (&[0x90], false),             // nop
            (&[0x48, 0x89, 0x07], false), // mov [rdi], rax
            (&[], true),                  // nothing readable
            (&[0x0f], true),              // a truncated instruction
        ];
        for (code, in_place) in cases {
            assert_eq!(runs_in_place(IP, code), in_place, "{code:02x?}");
        }
    }

    #[test_case(ClockCounter::new(0, 0, 10), 0, 1, Some(true))]
    #[test_case(ClockCounter::new(2, 100, 200), 3, 0, Some(true))]
    #[test_case(ClockCounter::new(1, 10, 200), 1, 11, Some(true))]
    #[test_case(ClockCounter::new(2, 100, 2), 3, 0, None)]
    #[test_case(ClockCounter::new(4, 4, 4), 4, 5, Some(true))]
    #[test_case(ClockCounter::new(4, 4, 4), 4, 3, Some(false))]
    #[test_case(ClockCounter::new(4, 4, 4), 4, 4, Some(false))]
    fn test_clock_counter_is_behind(
        counter: ClockCounter,
        target_rcb: u64,
        target_instr: u64,
        expected: Option<bool>,
    ) {
        assert_eq!(counter.is_behind(target_rcb, target_instr), expected);
    }

    #[test_case(ClockCounter::new(0, 0, 0), 0, (0, 1))]
    #[test_case(ClockCounter::new(0, 1, 0), 1, (0, 2))]
    #[test_case(ClockCounter::new(0, 1, 0), 2, (0, 2))]
    #[test_case(ClockCounter::new(0, 1, 1), 0, (0, 2))]
    #[test_case(ClockCounter::new(0, 1, 1), 1, (1, 0))]
    #[test_case(ClockCounter::new(0, 1, 1), 2, (2, 0))]
    #[test_case(ClockCounter::new(0, 1, 1), 3, (3, 0))]
    #[test_case(ClockCounter::new(10, 0, 11), 10, (10, 1))]
    #[test_case(ClockCounter::new(10, 1, 11), 10, (10, 2))]
    #[test_case(ClockCounter::new(10, 1, 11), 11, (11, 0))]
    #[test_case(ClockCounter::new(10, 1, 11), 12, (12, 0))]
    fn test_increment_counter_with_clock(
        mut counter: ClockCounter,
        new_clock: u64,
        expected: (u64, u64),
    ) {
        counter.single_step_with_clock(new_clock);
        assert_eq!((counter.rcbs, counter.instr), expected);
    }

    // Short of the target, a moved clock is counted as a step counts it,
    // and an unmoved one changes nothing. At the target the counter counts
    // instructions, so a clock past it changes nothing either: the `int3`
    // the interrupted step counted stands for the replaced instruction.
    #[test_case(ClockCounter::new(10, 1, 11), 10, (10, 1); "unmoved short of the target")]
    #[test_case(ClockCounter::new(10, 1, 11), 11, (11, 0); "a branch to the target")]
    #[test_case(ClockCounter::new(9, 1, 11), 10, (10, 0); "a branch short of the target")]
    #[test_case(ClockCounter::new(11, 2, 11), 11, (11, 2); "unmoved at the target")]
    #[test_case(ClockCounter::new(11, 2, 11), 13, (11, 2); "past the target")]
    fn test_catch_up_counter_with_clock(
        mut counter: ClockCounter,
        new_clock: u64,
        expected: (u64, u64),
    ) {
        counter.catch_up(new_clock);
        assert_eq!((counter.rcbs, counter.instr), expected);
    }

    /// Where the decoder tests place their code.
    #[cfg(target_arch = "x86_64")]
    const BASE: u64 = 0x1000;

    #[cfg(target_arch = "x86_64")]
    fn decode(code: &[u8]) -> super::FlagsInstruction {
        super::decode_flags_instruction(BASE, &mut |addr| {
            let offset = usize::try_from(addr.checked_sub(BASE)?).ok()?;
            code.get(offset).copied()
        })
    }

    /// The loads of SS at the given offsets from `BASE`.
    #[cfg(target_arch = "x86_64")]
    fn loads(offsets: &[u64]) -> super::SsLoads {
        let mut loads = super::SsLoads::NONE;
        for offset in offsets {
            loads.addrs[loads.len] = BASE + offset;
            loads.len += 1;
        }
        loads
    }

    /// `mov ss, bx`.
    #[cfg(target_arch = "x86_64")]
    const MOV_SS: [u8; 2] = [0x8e, 0xd3];

    #[cfg(target_arch = "x86_64")]
    fn after_loads(count: usize, instruction: &[u8]) -> Vec<u8> {
        let mut code = MOV_SS.repeat(count);
        code.extend_from_slice(instruction);
        code
    }

    // One step runs a chain of loads of SS and the instruction after it, which
    // decides what the step leaks and how it reports.
    #[cfg(target_arch = "x86_64")]
    #[test_case(0, &[0x0f, 0x05] => (0, 2); "syscall")]
    #[test_case(1, &[0x0f, 0x05] => (2, 4); "syscall after one load")]
    #[test_case(2, &[0x0f, 0x05] => (4, 6); "syscall after two loads")]
    #[test_case(4, &[0x0f, 0x05] => (8, 10); "syscall after four loads")]
    #[test_case(2, &[0x48, 0x0f, 0x05] => (4, 7); "syscall with REX after two loads")]
    fn decodes_syscall_after_loads_of_ss(count: usize, instruction: &[u8]) -> (u64, u64) {
        match decode(&after_loads(count, instruction)) {
            super::FlagsInstruction::Syscall { at, end, loads: l } => {
                let offsets: Vec<u64> = (0..count as u64).map(|i| 2 * i).collect();
                assert_eq!(l, loads(&offsets));
                (at - BASE, end - BASE)
            }
            other => panic!("decoded {other:?}"),
        }
    }

    // A guest's own trap after the loads is not a `syscall`, so its SIGTRAP is
    // not taken for the step's report. Neither is a chain the decoder does
    // not follow to its end.
    #[cfg(target_arch = "x86_64")]
    #[test_case(&after_loads(2, &[0xcc]); "int3 after two loads")]
    #[test_case(&after_loads(2, &[0xf1]); "icebp after two loads")]
    #[test_case(&after_loads(2, &[0xcd, 0x03]); "int 3 after two loads")]
    #[test_case(&after_loads(5, &[0x0f, 0x05]); "syscall after five loads")]
    #[test_case(&[0x8e, 0xdb, 0x0f, 0x05]; "syscall after a load of DS")]
    #[test_case(&[0x8e]; "a load of SS cut short")]
    #[test_case(&[0x8e, 0xd3, 0x0f]; "a syscall cut short")]
    fn decodes_other_after_loads_of_ss(code: &[u8]) {
        assert_eq!(decode(code), super::FlagsInstruction::Other);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn decodes_popf_and_iret_after_loads_of_ss() {
        assert_eq!(
            decode(&after_loads(2, &[0x9d])),
            super::FlagsInstruction::PopfAfterMovSs { end: BASE + 5 }
        );
        assert_eq!(
            decode(&after_loads(2, &[0x48, 0xcf])),
            super::FlagsInstruction::Iret {
                at: BASE + 4,
                loads: loads(&[0, 2]),
            }
        );
        // `mov ss, [rsp + 8]`: ModRM, SIB and an 8-bit displacement.
        assert_eq!(
            decode(&[0x8e, 0x54, 0x24, 0x08, 0x0f, 0x05]),
            super::FlagsInstruction::Syscall {
                at: BASE + 4,
                end: BASE + 6,
                loads: loads(&[0]),
            }
        );
    }

    // With no load of SS, or the one load at which the step starts, whether
    // the instruction returned is decided as it was before chains of loads
    // were followed. The first load is always at the step's start.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn returned_is_unchanged_without_a_chain_of_loads() {
        let start = super::StepStart {
            instruction: super::FlagsInstruction::Other,
            rip: BASE,
            rsp: 0x8000,
            rax: 0,
            clock: 0,
        };
        let at = BASE + 2;
        for chain in [loads(&[]), loads(&[0])] {
            for rip in [BASE, BASE + 2, BASE + 4, 0x2000] {
                for rsp in [0x8000, 0x8008] {
                    // SAFETY: user_regs_struct has only integer fields.
                    let mut regs: super::Regs = unsafe { core::mem::zeroed() };
                    regs.rip = rip;
                    regs.rsp = rsp;
                    let before = (regs.rip != start.rip && regs.rip != at) || regs.rsp != start.rsp;
                    assert_eq!(
                        super::returned(&regs, &start, at, &chain),
                        before,
                        "rip {rip:#x}, rsp {rsp:#x}, loads {chain:?}"
                    );
                }
            }
        }
    }

    // A step that stops at the second load, because it faulted there or the
    // processor held the trap back only for the first, has not returned.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn a_stop_at_a_later_load_of_ss_has_not_returned() {
        let start = super::StepStart {
            instruction: super::FlagsInstruction::Other,
            rip: BASE,
            rsp: 0x8000,
            rax: 0,
            clock: 0,
        };
        // SAFETY: user_regs_struct has only integer fields.
        let mut regs: super::Regs = unsafe { core::mem::zeroed() };
        regs.rsp = 0x8000;
        for (rip, returned) in [(BASE + 2, false), (BASE + 4, false), (BASE + 6, true)] {
            regs.rip = rip;
            assert_eq!(
                super::returned(&regs, &start, BASE + 4, &loads(&[0, 2])),
                returned,
                "rip {rip:#x}"
            );
        }
    }
}

#[cfg(all(test, target_arch = "x86_64"))]
mod block_bound_tests {
    use super::BLOCK_WINDOW;
    use super::BlockBound;
    use super::CodeWindow;
    use super::decode_block_bound;

    const IP: u64 = 0x40_1000;

    /// The bound of `code`, decoded from an aligned window as `BlockBounds`
    /// does.
    fn bound(code: &[u8]) -> BlockBound {
        let mut window = CodeWindow([0; 2 * BLOCK_WINDOW]);
        window.0[..code.len()].copy_from_slice(code);
        decode_block_bound(IP, &window.0[..code.len()])
    }

    fn bounded(branches: u32, len: usize) -> BlockBound {
        BlockBound {
            branches: Some(branches),
            decided_by: Some(len),
        }
    }

    fn refused(len: usize) -> BlockBound {
        BlockBound {
            branches: None,
            decided_by: Some(len),
        }
    }

    const UNDECIDED: BlockBound = BlockBound {
        branches: None,
        decided_by: None,
    };

    #[test]
    fn counts_every_conditional_branch_before_the_first_unconditional_transfer() {
        // jne +0; je +0; jmp rel8
        assert_eq!(bound(&[0x75, 0x00, 0x74, 0x00, 0xeb, 0xfe]), bounded(2, 6));
        // cmp eax, 1; jl rel32; ret
        assert_eq!(
            bound(&[0x83, 0xf8, 0x01, 0x0f, 0x8c, 0, 0, 0, 0, 0xc3]),
            bounded(1, 10)
        );
        // jrcxz, loop, loopne: conditional too.
        assert_eq!(
            bound(&[0xe3, 0x00, 0xe2, 0x00, 0xe0, 0x00, 0xc3]),
            bounded(3, 7)
        );
        // A near call, an indirect jump and an indirect call end the block.
        assert_eq!(bound(&[0x90, 0xe8, 0, 0, 0, 0]), bounded(0, 6));
        assert_eq!(bound(&[0x75, 0x00, 0xff, 0xe0]), bounded(1, 4));
        assert_eq!(bound(&[0xff, 0xd0]), bounded(0, 2));
        // Code past the end of the block is not read.
        assert_eq!(bound(&[0xc3, 0x0f, 0x05]), bounded(0, 1));
    }

    #[test]
    fn refuses_instructions_whose_single_step_handling_a_block_step_would_skip() {
        for (name, code) in [
            ("pushfq", &[0x9c][..]),
            ("popfq", &[0x9d]),
            ("iretq", &[0x48, 0xcf]),
            ("syscall", &[0x0f, 0x05]),
            ("sysenter", &[0x0f, 0x34]),
            ("mov ss, ax", &[0x8e, 0xd0]),
            ("int3", &[0xcc]),
            ("int 0x80", &[0xcd, 0x80]),
            ("ud2", &[0x0f, 0x0b]),
            ("retf", &[0xcb]),
            ("jmp far [rax]", &[0xff, 0x28]),
            ("call far [rax]", &[0xff, 0x18]),
            ("xbegin", &[0xc7, 0xf8, 0, 0, 0, 0]),
            ("uiret", &[0xf3, 0x0f, 0x01, 0xec]),
        ] {
            // After a not-taken branch, so it is reached in the block.
            let mut padded = vec![0x75, 0x00];
            padded.extend_from_slice(code);
            padded.push(0xc3);
            assert_eq!(bound(&padded), refused(2 + code.len()), "{name}");
        }
    }

    #[test]
    fn code_that_does_not_reach_a_transfer_is_undecided() {
        assert_eq!(bound(&[0x90; 16]), UNDECIDED);
        // An instruction cut off by the end of the code.
        assert_eq!(bound(&[0x90, 0x0f]), UNDECIDED);
        assert_eq!(bound(&[]), UNDECIDED);
    }

    #[test]
    fn bytes_that_do_not_decode_are_refused_uncached() {
        // 0x06 (push es) is invalid in 64-bit mode.
        assert_eq!(bound(&[0x90, 0x06, 0xc3]), UNDECIDED);
    }

    #[test]
    fn a_full_window_without_a_transfer_is_undecided() {
        assert_eq!(bound(&[0x90; BLOCK_WINDOW]), UNDECIDED);
    }
}
