/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Utilities that support constructing tests for Reverie Tools.

use futures::Future;
use reverie::Error;
use reverie::ExitStatus;
use reverie::GlobalTool;
use reverie::Pid;
use reverie::SkidOvershootDetail;
use reverie::SkidOvershootKind;
use reverie::Tool;
use reverie::process::Command;
use reverie::process::Output;
use reverie::process::Stdio;

use crate::TracerBuilder;
pub use crate::perf::do_branches;
use crate::spawn_fn_with_config;

/// The address of Reverie's SIGTRAP repair page, which pre-init maps in
/// every guest image that leaves the address free (`cp::SCRATCH_BASE`).
pub fn sigtrap_repair_page() -> usize {
    crate::cp::SCRATCH_BASE
}

/// The number of late timer overflow signals this process has discarded at
/// injected syscalls. Concurrent tests in one process share the count.
pub fn late_timer_signals_discarded() -> u64 {
    crate::task::LATE_TIMER_SIGNALS_DISCARDED.load(std::sync::atomic::Ordering::Relaxed)
}

/// The number of timer overflow signals this process has taken at injected
/// syscalls as the notification of a timer event that no stop had decided, to
/// deliver the event. Concurrent tests in one process share the count.
pub fn live_timer_signals_taken() -> u64 {
    crate::task::LIVE_TIMER_SIGNALS_TAKEN.load(std::sync::atomic::Ordering::Relaxed)
}

/// Makes the precise timers this process creates from now on map no overflow
/// records, as on a kernel that is or may be `PREEMPT_RT`. Timers already
/// created keep theirs. For tests of the behaviour without records; a test
/// binary that calls this should run nothing that expects records.
pub fn disable_timer_overflow_records() {
    crate::timer::OVERFLOW_RECORDS_DISABLED.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// The number of times this process forgot timer overflow records because
/// their notification had left the thread's pending queue. Concurrent tests
/// in one process share the count.
pub fn timer_overflow_records_expired() -> u64 {
    crate::timer::OVERFLOW_RECORDS_EXPIRED.load(std::sync::atomic::Ordering::Relaxed)
}

/// The number of precise timer events this process has recorded as skid
/// overshoots because a stop other than their notification decided them
/// past their delivery point while the notification was already queued for
/// the thread: held back by the guest's signal mask, or, with the signal
/// unblocked, by an overflow interrupt so late that the stop's own signal
/// was queued too and dequeued first. A stop past the target whose event's
/// notification was lost, or cannot be told from a lost one (without
/// overflow records), is recorded as a skid overshoot but not counted here.
/// Concurrent tests in one process share the count.
pub fn precise_events_overtaken_with_notification_queued() -> u64 {
    crate::timer::OVERTAKEN_WITH_NOTIFICATION_QUEUED.load(std::sync::atomic::Ordering::Relaxed)
}

/// Takes the events counted by
/// [`precise_events_overtaken_with_notification_queued`] since the last call,
/// as each one's clock target and the thread's clock at the stop that
/// overtook it, the first 1024 at most. Concurrent tests in one process
/// share the list.
pub fn take_precise_events_overtaken_with_notification_queued() -> Vec<(u64, u64)> {
    std::mem::take(
        &mut *crate::timer::OVERTAKEN_WITH_NOTIFICATION_QUEUED_EVENTS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()),
    )
}

/// The number of timer signals this process has discarded at their
/// signal-delivery stop because a stop before it had cancelled their event.
/// Concurrent tests in one process share the count.
pub fn cancelled_timer_signals_discarded() -> u64 {
    crate::timer::CANCELLED_TIMER_SIGNALS_DISCARDED.load(std::sync::atomic::Ordering::Relaxed)
}

/// The number of staged precise timer events this process has re-armed at
/// their second stage (see [`crate::PmuConfig::stages`]). Concurrent tests in
/// one process share the count.
pub fn precise_timer_second_stages_armed() -> u64 {
    crate::timer::SECOND_STAGES_ARMED.load(std::sync::atomic::Ordering::Relaxed)
}

/// The number of precise timer notifications this process has programmed
/// halfway (see [`crate::PmuConfig::halves`]). Concurrent tests in one
/// process share the count.
pub fn precise_timer_halved_stages_armed() -> u64 {
    crate::timer::HALVED_STAGES_ARMED.load(std::sync::atomic::Ordering::Relaxed)
}

/// The steps this process's timers have taken toward precise event targets,
/// and the lookups in their block bound caches, so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PreciseTimerSteps {
    /// Single instruction steps (`PTRACE_SINGLESTEP`).
    pub instruction: u64,
    /// Block steps (`PTRACE_SINGLEBLOCK`).
    pub block: u64,
    /// Branch runs to a hardware breakpoint, on aarch64.
    pub branch: u64,
    /// Branch runs whose counter moved by more branches than decoded.
    pub branch_mismatches: u64,
    /// Branch runs that ran a load-exclusive sequence as one unit, on
    /// aarch64.
    pub exclusive: u64,
    /// Block bounds found in the cache, with their code unchanged.
    pub bound_hits: u64,
    /// Block bounds decoded afresh.
    pub bound_misses: u64,
}

impl std::ops::Sub for PreciseTimerSteps {
    type Output = Self;
    fn sub(self, earlier: Self) -> Self {
        Self {
            instruction: self.instruction - earlier.instruction,
            block: self.block - earlier.block,
            branch: self.branch - earlier.branch,
            branch_mismatches: self.branch_mismatches - earlier.branch_mismatches,
            exclusive: self.exclusive - earlier.exclusive,
            bound_hits: self.bound_hits - earlier.bound_hits,
            bound_misses: self.bound_misses - earlier.bound_misses,
        }
    }
}

/// See [`PreciseTimerSteps`].
pub fn precise_timer_steps() -> PreciseTimerSteps {
    use std::sync::atomic::Ordering::Relaxed;
    PreciseTimerSteps {
        instruction: crate::timer::INSTRUCTION_STEPS.load(Relaxed),
        block: crate::timer::BLOCK_STEPS.load(Relaxed),
        branch: crate::timer::BRANCH_RUNS.load(Relaxed),
        branch_mismatches: crate::timer::BRANCH_RUN_MISMATCHES.load(Relaxed),
        exclusive: crate::timer::EXCLUSIVE_RUNS.load(Relaxed),
        bound_hits: crate::timer::BLOCK_BOUND_HITS.load(Relaxed),
        bound_misses: crate::timer::BLOCK_BOUND_MISSES.load(Relaxed),
    }
}

/// Makes this process's timers take block steps (x86_64) or branch runs
/// (aarch64) toward precise targets where the decode allows (`enabled`, the
/// default), or only single instruction steps, as `REVERIE_BLOCK_STEP=0`
/// does. For a test that compares
/// the two in one process; it affects every timer in the process.
pub fn set_block_steps(enabled: bool) {
    crate::timer::BLOCK_STEPS_OFF_FOR_TESTS.store(!enabled, std::sync::atomic::Ordering::Relaxed);
}

/// Makes every hit in this process's block bound caches re-read and decode
/// the guest's code again, and panic if that differs from the cached bound,
/// as `REVERIE_BLOCK_STEP_VERIFY_CACHE` does.
pub fn verify_block_bound_cache() {
    crate::timer::VERIFY_BLOCK_BOUNDS_FOR_TESTS.store(true, std::sync::atomic::Ordering::Relaxed);
}

pub use crate::timer::KeptProgramming;

/// Makes the timers of this process check, from now on, at every disregarded
/// stop (a stop without a Tool callback, such as an unsubscribed syscall's
/// injected-syscall trap) that keeps a scheduled timer event whose request
/// programmed a PMU notification, that the stop left that programming as the
/// request made it: that no call that changes the counter's programming
/// (enable, disable, refresh, reset, period or signal delivery) was made on it
/// since the request, and that the counter still overflows at the clock at
/// which the request programmed it to, the target less the margin the request
/// programmed for a precise event (see [`crate::PmuConfig::stages`]). A staged
/// event's second stage is checked as the programming its re-arm made. The check reads both counters once per such stop.
///
/// A stop whose check passes and that hands nothing on is checked again at
/// the thread's next stop, or at the event's next request, cancellation or
/// retirement, or the thread's exit, if that comes first: that no such call
/// was made since the request, which covers the rest of the stop's handling
/// until the guest resumed (see [`kept_timer_programmings_rechecked`]). A
/// stop that hands the kept event on, as single steps or a notification it
/// found lost, is not checked again, since the steps that finish the event
/// re-program the counter (see [`kept_timer_programmings_handed_on`]).
///
/// Neither check covers artificial-signal events, whose request programmed no
/// notification, or stops during single steps, which keep no programming.
/// The recheck does not cover a thread killed before its next stop is
/// handled, or a change made to the counter's descriptor other than through
/// Reverie's counter calls, of which Reverie makes none.
pub fn check_kept_timer_programming() {
    crate::timer::KEPT_PROGRAMMING_CHECKS.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// The number of kept timer events whose programming this process has
/// checked (see [`check_kept_timer_programming`]). Concurrent tests in one
/// process share the count.
pub fn kept_timer_programmings_checked() -> u64 {
    crate::timer::KEPT_PROGRAMMINGS_CHECKED.load(std::sync::atomic::Ordering::Relaxed)
}

/// The number of kept timer events whose programming this process has
/// checked again at the thread's next stop (see
/// [`check_kept_timer_programming`]). Concurrent tests in one process share
/// the count.
pub fn kept_timer_programmings_rechecked() -> u64 {
    crate::timer::KEPT_PROGRAMMINGS_RECHECKED.load(std::sync::atomic::Ordering::Relaxed)
}

/// The number of kept timer events whose programming this process has
/// checked at the stop that kept them, where that stop handed the event on
/// to be finished by single steps, or failed, so that the thread's next
/// stop did not check it again (see [`check_kept_timer_programming`]).
/// Concurrent tests in one process share the count.
pub fn kept_timer_programmings_handed_on() -> u64 {
    crate::timer::KEPT_PROGRAMMINGS_HANDED_ON.load(std::sync::atomic::Ordering::Relaxed)
}

/// The number of checks and rechecks of kept timer events (see
/// [`check_kept_timer_programming`]) that found their counter programmed
/// since their request, or, at the stop that kept the event, overflowing at
/// another clock than their request programmed, or not at all. Concurrent
/// tests in one process share the count.
pub fn kept_timer_programmings_changed() -> u64 {
    crate::timer::KEPT_PROGRAMMINGS_CHANGED.load(std::sync::atomic::Ordering::Relaxed)
}

/// Takes the checks counted by [`kept_timer_programmings_changed`] since the
/// last call, the first 1024 at most. Concurrent tests in one process share
/// the list.
pub fn take_kept_timer_programmings_changed() -> Vec<KeptProgramming> {
    std::mem::take(
        &mut *crate::timer::KEPT_PROGRAMMINGS_CHANGED_EVENTS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()),
    )
}

/// The kept timer events whose PMU programming this process checked from
/// [`KeptTimerProgrammingChecks::start`] on (see
/// [`check_kept_timer_programming`]). The counts are process global, so a
/// test that uses this must not run concurrently with another timer test in
/// the same process.
#[derive(Debug)]
pub struct KeptTimerProgrammingChecks {
    checked: u64,
    rechecked: u64,
    handed_on: u64,
    changed: u64,
}

impl KeptTimerProgrammingChecks {
    /// Starts checking kept programmings (see
    /// [`check_kept_timer_programming`]), and counting from here.
    pub fn start() -> Self {
        check_kept_timer_programming();
        let _ = take_kept_timer_programmings_changed();
        Self {
            checked: kept_timer_programmings_checked(),
            rechecked: kept_timer_programmings_rechecked(),
            handed_on: kept_timer_programmings_handed_on(),
            changed: kept_timer_programmings_changed(),
        }
    }

    /// Asserts, as [`KeptTimerProgrammingChecks::keeps_and_handed_on`] does,
    /// that no check or recheck found a kept event's programming changed and
    /// that every kept event checked at its stop was checked again after it
    /// or handed on, and also that none was handed on, so that every kept
    /// event was checked again. Returns the kept events checked.
    pub fn keeps(self) -> u64 {
        let (checked, handed_on) = self.keeps_and_handed_on();
        assert_eq!(
            handed_on, 0,
            "no stop that kept an event may have handed it on to single steps, or failed"
        );
        checked
    }

    /// Asserts that no check or recheck since [`KeptTimerProgrammingChecks::start`]
    /// found a kept event's programming changed, and that every kept event
    /// checked at its stop was either checked again after it or handed on by
    /// that stop, to single steps or a lost notification that the steps
    /// finish, prints the counts, and returns how many kept events were
    /// checked, the stops that kept a scheduled event whose request
    /// programmed a PMU notification, and how many of those were handed on.
    pub fn keeps_and_handed_on(self) -> (u64, u64) {
        let checked = kept_timer_programmings_checked() - self.checked;
        let rechecked = kept_timer_programmings_rechecked() - self.rechecked;
        let handed_on = kept_timer_programmings_handed_on() - self.handed_on;
        let changed = kept_timer_programmings_changed() - self.changed;
        let listed = take_kept_timer_programmings_changed();
        assert!(
            changed == 0 && listed.is_empty(),
            "{changed} of {checked} checks and {rechecked} rechecks of kept timer events found \
             their PMU programming changed by the stop that kept them, or by its handling \
             before the thread's next stop, which must leave the counter programmed as the \
             request programmed it: {listed:?}"
        );
        assert_eq!(
            rechecked + handed_on,
            checked,
            "every kept event whose programming was checked at its stop must be checked again \
             after the stop, unless the stop handed it on: {rechecked} checked again and \
             {handed_on} handed on"
        );
        eprintln!(
            "kept events whose programming was checked unchanged: {checked}, and again after \
             the stop: {rechecked}, handed on to single steps: {handed_on}"
        );
        (checked, handed_on)
    }
}

/// The skid overshoots Reverie witnessed over a run, from both of its records
/// of them, taken together by [`take_skid_witnesses`]: their count and the
/// details that the detection sites recorded with them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SkidWitnesses {
    /// How many overshoots were witnessed (`reverie::take_skid_overshoot_count`).
    pub count: u64,
    /// Their details, in detection order (`reverie::take_skid_overshoot_details`).
    /// A site may count an overshoot without recording a detail, and only the
    /// first `reverie::SKID_OVERSHOOT_DETAILS_KEPT` are kept, so there can be
    /// fewer details than `count`.
    pub details: Vec<SkidOvershootDetail>,
}

impl SkidWitnesses {
    /// How many of the details are late deliveries whose notification found
    /// the thread exactly at the event's target.
    pub fn delivered_at_target(&self) -> u64 {
        self.details
            .iter()
            .filter(|detail| {
                detail.kind == SkidOvershootKind::DeliveredLate
                    && detail.rcb_actual == detail.rcb_target
            })
            .count() as u64
    }
}

/// Takes the skid overshoots Reverie witnessed since the last take, and
/// starts both records anew. Call it before a run, to drop what came before
/// the run, and after it, to read the run's own.
pub fn take_skid_witnesses() -> SkidWitnesses {
    SkidWitnesses {
        count: reverie::take_skid_overshoot_count(),
        details: reverie::take_skid_overshoot_details(),
    }
}

/// Checks, on counts, that a run's precise timer events that a PMU
/// notification delivered fired at their target, `target` RCBs past the
/// request, or past it as often as Reverie witnessed a skid overshoot:
/// `witnesses` are the run's, from [`take_skid_witnesses`].
///
/// A precise event is delivered by single steps that start when its PMU
/// notification arrives, a skid margin before the target. The processor's
/// interrupt latency occasionally exceeds the margin, and then the guest has
/// reached or passed the target when the notification arrives. Reverie then
/// delivers the event at the observed counter, counts it as a skid overshoot,
/// records a late-delivery detail, and prints the `SKID_OVERSHOOT_MARKER`
/// line. A notification found exactly at the target is witnessed as well,
/// because the counter cannot show how many instructions ran past the target
/// branch (`PmuConfig::record_offset_notification_at_or_past_target`), even
/// though its event fires at the target.
///
/// With `late` events past the target and `at_target` late deliveries
/// recorded exactly at it, counted from the details and never from the
/// events, the check is `witnesses.count == late + at_target`, and
/// `at_target` may not exceed the events at the target. Every detail is
/// recorded after its own count, but a site may count an overshoot without a
/// detail, and only the first `reverie::SKID_OVERSHOOT_DETAILS_KEPT` are
/// kept, so the details can undercount the witnesses, which fails the check,
/// and never overcount them. These are aggregate counts, which attribute no
/// witness to an event. Any other witness, such as one of an event cancelled
/// at or past its target, fails the check, so the caller must also check how
/// many events fired. No event may fire before its target. Prints the
/// overshoots of the late events, if any.
///
/// A limit shared with any count bound, such as
/// `late <= witnesses.count <= late + at_target`: a block step that reaches
/// the target (`block_step_reached_target` in reverie-ptrace's `timer.rs`,
/// after a step in `TimerImpl::attempt_single_step`) counts a witness and
/// records no detail, so an event it delivers at the target fails the check
/// closed (reverie#164). It never passes silently.
///
/// The records are process global, so the tests of a process that use this
/// must run one at a time (`--test-threads=1`).
pub fn assert_at_target_unless_witnessed(events: &[u64], target: u64, witnesses: &SkidWitnesses) {
    assert!(
        events.iter().all(|&event| event >= target),
        "no event may fire before its target {target}: {events:?}"
    );
    let late = events.iter().filter(|&&event| event > target).count() as u64;
    let fired_at_target = events.iter().filter(|&&event| event == target).count() as u64;
    let at_target = witnesses.delivered_at_target();
    assert!(
        at_target <= fired_at_target,
        "{at_target} late deliveries were recorded at the target {target}, more than the \
         {fired_at_target} events that fired there: {events:?} {:?}",
        witnesses.details
    );
    assert_eq!(
        witnesses.count,
        late + at_target,
        "the witnesses must number the events past the target {target} plus the late \
         deliveries recorded at it: {late} events past it, {at_target} deliveries recorded at \
         it: {events:?} {:?}",
        witnesses.details
    );
    if late > 0 {
        let overshoots: Vec<u64> = events
            .iter()
            .filter(|&&event| event > target)
            .map(|&event| event - target)
            .collect();
        eprintln!(
            "{late} of {} events fired past the target {target}, by {overshoots:?}, with {} \
             witnessed skid overshoots",
            events.len(),
            witnesses.count
        );
    }
}

/// The environment variable that tells a test binary re-run by
/// [`rerun_at_skid_margin`] which skid margin it was re-run at.
pub const RERUN_SKID_MARGIN_ENV: &str = "REVERIE_TEST_RERUN_SKID_MARGIN";

/// The skid margin at which [`rerun_at_skid_margin`] re-ran this test binary,
/// or `None` if it is not such a re-run. Checks that the processor's PMU
/// configuration uses that margin, so that a re-run whose override did not
/// take effect fails rather than repeating the parent's run.
pub fn rerun_skid_margin() -> Option<u64> {
    let margin: u64 = std::env::var(RERUN_SKID_MARGIN_ENV)
        .ok()?
        .parse()
        .expect("a re-run's skid margin must be a u64");
    assert_eq!(
        crate::PmuConfig::new()
            .expect("this host has a PMU profile")
            .skid_margin(),
        margin,
        "the re-run's skid margin override must be in effect"
    );
    Some(margin)
}

/// Re-runs tests of the current test binary in a child process whose PMU uses
/// the skid margin `margin` (through `REVERIE_SKID_MARGIN_OVERRIDE`), one
/// test at a time, and returns the child's standard output and error. The
/// skid margin is fixed for a process when its first timer is created, so a
/// test of behaviour at another margin needs a process of its own.
///
/// `filter` is passed to the test harness as it is, to select the tests. The
/// child must pass exactly `expected_tests` tests, so that a filter that
/// selects nothing fails. A child still running after `timeout` is killed,
/// and the test fails.
pub fn rerun_at_skid_margin(
    filter: &[&str],
    margin: u64,
    expected_tests: usize,
    timeout: std::time::Duration,
) -> String {
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(filter)
        .args(["--test-threads=1", "--nocapture"])
        .env(crate::timer::SKID_MARGIN_OVERRIDE_ENV, margin.to_string())
        .env(RERUN_SKID_MARGIN_ENV, margin.to_string())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id() as libc::pid_t;
    let (sender, receiver) = std::sync::mpsc::channel();
    let waiter = std::thread::spawn(move || {
        let _ = sender.send(child.wait_with_output());
    });
    let output = match receiver.recv_timeout(timeout) {
        Ok(output) => output.unwrap(),
        Err(_) => {
            // The child is ours and not yet reaped, since the waiter has not
            // returned.
            unsafe { libc::kill(pid, libc::SIGKILL) };
            let _ = waiter.join();
            panic!("the re-run at skid margin {margin} did not finish within {timeout:?}");
        }
    };
    waiter.join().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success(),
        "the re-run at skid margin {margin} failed ({}):\n{text}",
        output.status
    );
    let passed: Vec<usize> = text
        .lines()
        .filter_map(|line| line.strip_prefix("test result: ok. "))
        .filter_map(|rest| rest.split(' ').next()?.parse().ok())
        .collect();
    assert_eq!(
        passed,
        [expected_tests],
        "the re-run at skid margin {margin} must pass exactly {expected_tests} tests:\n{text}"
    );
    text
}

/// The number of SIGTRAP stops this process has resumed without delivering
/// the signal because no breakpoint, injected-syscall trap or debugger step
/// claimed them. A single-step trap flag left set in the guest
/// produces one per instruction. Concurrent tests in one process share the
/// count.
pub fn unclaimed_sigtraps_suppressed() -> u64 {
    crate::task::UNCLAIMED_SIGTRAPS_SUPPRESSED.load(std::sync::atomic::Ordering::Relaxed)
}

/// The SIGTRAP stops this process took as hardware watchpoint hits and
/// nothing else, suppressing the signal. Concurrent tests in one process
/// share the count.
pub fn watch_traps_claimed() -> u64 {
    crate::task::WATCH_TRAPS_CLAIMED.load(std::sync::atomic::Ordering::Relaxed)
}

/// Stale private step traps by branch: (fell through, re-stepped,
/// discarded). Concurrent tests in one process share the counts.
pub fn stale_step_traps() -> (u64, u64, u64) {
    use std::sync::atomic::Ordering::Relaxed;
    (
        crate::task::STALE_STEP_TRAPS_FELL_THROUGH.load(Relaxed),
        crate::task::STALE_STEP_TRAPS_RESTEPPED.load(Relaxed),
        crate::task::STALE_STEP_TRAPS_DISCARDED.load(Relaxed),
    )
}

/// The precise timer's step stops, of a single step or a block step, at
/// which this process found that a hardware watchpoint fired too: a stepped
/// instruction made the access. Concurrent tests in one process share the
/// count.
pub fn watch_hits_in_timer_steps() -> u64 {
    crate::task::WATCH_HITS_IN_TIMER_STEPS.load(std::sync::atomic::Ordering::Relaxed)
}

/// The precise-timer drives this process paused at a gdb watch hit, so
/// the run loop served that hit's gdb stop at the access rather than
/// dropping the hit at drive completion (after which a later store
/// would hit in free run with the same stop reply). Concurrent tests
/// in one process share the count.
pub fn watch_pauses_in_timer_steps() -> u64 {
    crate::task::WATCH_PAUSES_IN_TIMER_STEPS.load(std::sync::atomic::Ordering::Relaxed)
}

/// The stops at which this process read thread `tid`'s debug status for
/// hardware watchpoint hits: its SIGTRAP stops while it has a watch armed.
/// A thread with none pays nothing, so the count is the cost of keeping
/// its watches.
pub fn watch_status_reads(tid: Pid) -> u64 {
    crate::task::WATCH_STATUS_READS
        .lock()
        .unwrap()
        .get(&tid)
        .copied()
        .unwrap_or(0)
}

/// The gdb watch hits on thread `tid` whose SIGTRAP outcome may have
/// changed the guest and was reported at the default log level.
pub fn gdb_watch_may_have_changed(tid: Pid) -> u64 {
    crate::task::GDB_WATCH_MAY_HAVE_CHANGED
        .lock()
        .unwrap()
        .get(&tid)
        .copied()
        .unwrap_or(0)
}

/// For some tests, its nice to show what was printed.
pub fn print_tracee_output(output: &Output) {
    println!(
        " >>> Tracee completed, {:?}, stdout len {}, stderr len {}",
        output.status,
        output.stdout.len(),
        output.stderr.len(),
    );
    if !output.stdout.is_empty() {
        println!(
            " >>> stdout:\n{}",
            std::str::from_utf8(&output.stdout)
                .expect("Reverie test helper operation should succeed")
        );
    }
    if !output.stderr.is_empty() {
        println!(
            " >>> stderr:\n{}",
            std::str::from_utf8(&output.stderr)
                .expect("Reverie test helper operation should succeed")
        );
    }
}

/// Log filter for [`run_tokio_test`] when `RUST_LOG` is unset.
const DEFAULT_TEST_LOG_FILTER: &str = "warn";

/// `RUST_LOG` when it is set, else [`DEFAULT_TEST_LOG_FILTER`]. A fixed
/// `reverie=trace` filter once wrote 4.84 GB of stdout from one test case and
/// broke the test runner's output transport.
fn test_log_filter(rust_log: Option<&str>) -> tracing_subscriber::EnvFilter {
    tracing_subscriber::EnvFilter::new(rust_log.unwrap_or(DEFAULT_TEST_LOG_FILTER))
}

/// Configure tokio and tracing in the way that we like, and run the future.
pub fn run_tokio_test<F: Future>(fut: F) -> F::Output {
    let rust_log = std::env::var("RUST_LOG").ok();
    let collector = tracing_subscriber::fmt()
        .with_env_filter(test_log_filter(rust_log.as_deref()))
        .finish();

    // For reentrancy during testing we need to set up logging early because mio
    // will actually do some log chatter.

    // Here we ignore errors, because tests may be running in parallel, and we don't care who "wins".
    tracing::subscriber::set_global_default(collector).unwrap_or(());
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_io()
        .enable_time()
        .worker_threads(2)
        .build()
        .expect("Reverie test helper operation should succeed");
    rt.block_on(async move {
        let local_set = tokio::task::LocalSet::new();
        local_set.run_until(fut).await
    })
}

/// Runs a command as a guest and returns its collected output and global state.
pub fn test_cmd_with_config<T>(
    program: &str,
    args: &[&str],
    config: <T::GlobalState as GlobalTool>::Config,
) -> Result<(Output, T::GlobalState), Error>
where
    T: Tool + 'static,
{
    let mut cmd = Command::new(program);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    run_tokio_test(async move {
        let tracer = TracerBuilder::<T>::new(cmd).config(config).spawn().await?;
        tracer.wait_with_output().await
    })
}

/// Runs a command as a guest and returns its collected output and global state.
pub fn test_cmd<T>(program: &str, args: &[&str]) -> Result<(Output, T::GlobalState), Error>
where
    T: Tool + 'static,
{
    test_cmd_with_config::<T>(program, args, Default::default())
}

/// Runs a function as a guest and returns its collected (stdout/err) output and global state.
///
/// See [`spawn_fn_with_config`] for libtest printing-macro capture: stable tests
/// must use `--nocapture` or write directly to stdout/stderr with `std::io::Write`.
pub fn test_fn_with_config<T, F>(
    f: F,
    config: <T::GlobalState as GlobalTool>::Config,
    capture_output: bool,
) -> Result<(Output, T::GlobalState), Error>
where
    T: Tool + 'static,
    F: FnOnce(),
{
    run_tokio_test(async move {
        let tracee = spawn_fn_with_config::<T, _>(f, config, capture_output).await?;
        tracee.wait_with_output().await
    })
}

/// Runs a function as a guest and returns its collected output and global state.
///
/// See [`test_fn_with_config`] for libtest output capture on stable Rust.
pub fn test_fn<T, F>(f: F) -> Result<(Output, T::GlobalState), Error>
where
    T: Tool + 'static,
    F: FnOnce(),
{
    test_fn_with_config::<T, F>(f, Default::default(), true)
}

/// Runs a function as a guest and returns its global state. Also checks that the
/// tracee exit code is 0.
pub fn check_fn_with_config<T, F>(
    f: F,
    config: <T::GlobalState as GlobalTool>::Config,
    capture_output: bool,
) -> T::GlobalState
where
    T: Tool + 'static,
    F: FnOnce(),
{
    let (output, state) = test_fn_with_config::<T, F>(f, config, capture_output)
        .expect("Reverie test helper operation should succeed");

    if output.status != ExitStatus::Exited(0) {
        print_tracee_output(&output);
        panic!("Got exit status {:?}", output.status);
    }

    state
}

/// Runs a function as a guest and returns its global state. Also checks that the
/// tracee exit code is 0.
pub fn check_fn<T, F>(f: F) -> T::GlobalState
where
    T: Tool + 'static,
    F: FnOnce(),
{
    check_fn_with_config::<T, F>(f, Default::default(), true)
}

#[cfg(test)]
mod tests {
    use tracing::level_filters::LevelFilter;

    use super::*;

    #[test]
    fn test_log_filter_is_quiet_without_rust_log() {
        let hint = test_log_filter(None).max_level_hint();
        assert_eq!(hint, Some(LevelFilter::WARN));
        assert!(hint < Some(LevelFilter::DEBUG), "{hint:?}");
    }

    #[test]
    fn test_log_filter_honours_rust_log() {
        for (rust_log, level) in [
            ("reverie=trace", LevelFilter::TRACE),
            ("reverie_ptrace::timer=debug", LevelFilter::DEBUG),
            ("error", LevelFilter::ERROR),
            ("off", LevelFilter::OFF),
        ] {
            assert_eq!(
                test_log_filter(Some(rust_log)).max_level_hint(),
                Some(level),
                "{rust_log}"
            );
        }
    }

    const TARGET: u64 = 30_000;
    /// Reverie's counter value at the target, which the details record.
    const RCB_TARGET: u64 = 30_108;

    fn detail(kind: SkidOvershootKind, past_target: u64) -> SkidOvershootDetail {
        SkidOvershootDetail {
            tid: Pid::from_raw(7),
            kind,
            rcb_actual: RCB_TARGET + past_target,
            rcb_target: RCB_TARGET,
            overflow_point: Some(RCB_TARGET - 100),
            overflow_recorded: None,
            sample_age_ns: None,
        }
    }

    fn delivered_late(past_target: u64) -> SkidOvershootDetail {
        detail(SkidOvershootKind::DeliveredLate, past_target)
    }

    fn missed(past_target: u64) -> SkidOvershootDetail {
        detail(
            SkidOvershootKind::Missed {
                by: "Signal(SIGTRAP) stop".to_owned(),
                notification_queued: false,
            },
            past_target,
        )
    }

    fn witnesses(count: u64, details: Vec<SkidOvershootDetail>) -> SkidWitnesses {
        SkidWitnesses { count, details }
    }

    #[test]
    fn counts_within_the_bound_pass() {
        for (events, witnessed) in [
            (vec![], witnesses(0, vec![])),
            (vec![TARGET], witnesses(0, vec![])),
            // A notification found the thread at the target: witnessed late,
            // though the event fired there.
            (vec![TARGET], witnesses(1, vec![delivered_late(0)])),
            (vec![TARGET + 59], witnesses(1, vec![delivered_late(59)])),
            // A site may count an overshoot without recording its detail.
            (vec![TARGET + 59], witnesses(1, vec![])),
            (
                vec![TARGET, TARGET, TARGET + 6],
                witnesses(2, vec![delivered_late(0), delivered_late(6)]),
            ),
        ] {
            assert_at_target_unless_witnessed(&events, TARGET, &witnessed);
        }
    }

    #[test]
    #[should_panic(
        expected = "the witnesses must number the events past the target 30000 plus the late"
    )]
    fn a_late_event_without_a_witness_fails() {
        assert_at_target_unless_witnessed(&[TARGET + 5], TARGET, &witnesses(0, vec![]));
    }

    #[test]
    #[should_panic(
        expected = "the witnesses must number the events past the target 30000 plus the late"
    )]
    fn witnesses_above_late_and_at_target_fail() {
        assert_at_target_unless_witnessed(
            &[TARGET],
            TARGET,
            &witnesses(2, vec![delivered_late(0)]),
        );
    }

    /// A past-target event with an at-target record and no at-target event:
    /// the record needs an event at the target.
    #[test]
    #[should_panic(
        expected = "1 late deliveries were recorded at the target 30000, more than the 0 events"
    )]
    fn a_past_target_event_with_an_at_target_record_and_no_at_target_event_fails() {
        assert_at_target_unless_witnessed(
            &[TARGET + 5],
            TARGET,
            &witnesses(1, vec![delivered_late(0)]),
        );
    }

    /// As above, with a witness for each: the counts match, but the record
    /// still needs an event at the target.
    #[test]
    #[should_panic(
        expected = "1 late deliveries were recorded at the target 30000, more than the 0 events"
    )]
    fn an_at_target_record_without_an_at_target_event_fails() {
        assert_at_target_unless_witnessed(
            &[TARGET + 5],
            TARGET,
            &witnesses(2, vec![delivered_late(0)]),
        );
    }

    /// Two events, at and past the target, and one witness, recorded at the
    /// target: one witness too few for the two.
    #[test]
    #[should_panic(
        expected = "the witnesses must number the events past the target 30000 plus the late"
    )]
    fn a_past_target_event_with_only_an_at_target_witness_fails() {
        assert_at_target_unless_witnessed(
            &[TARGET, TARGET + 5],
            TARGET,
            &witnesses(1, vec![delivered_late(0)]),
        );
    }

    /// The allowance at the target comes only from recorded late deliveries,
    /// never from the events' clocks.
    #[test]
    #[should_panic(
        expected = "the witnesses must number the events past the target 30000 plus the late"
    )]
    fn a_witness_without_an_at_target_delivery_fails() {
        assert_at_target_unless_witnessed(&[TARGET], TARGET, &witnesses(1, vec![]));
    }

    /// The limit shared with any count bound: a block step that reaches the
    /// target counts a witness without a detail, and its event at the target
    /// fails closed (reverie#164).
    #[test]
    #[should_panic(
        expected = "the witnesses must number the events past the target 30000 plus the late"
    )]
    fn shared_limit_a_block_step_delivery_at_the_target_without_a_record_fails_closed() {
        assert_at_target_unless_witnessed(&[TARGET], TARGET, &witnesses(1, vec![]));
    }

    #[test]
    #[should_panic(
        expected = "the witnesses must number the events past the target 30000 plus the late"
    )]
    fn a_witness_of_an_event_missed_at_its_target_fails() {
        assert_at_target_unless_witnessed(&[TARGET], TARGET, &witnesses(1, vec![missed(0)]));
    }

    #[test]
    #[should_panic(
        expected = "the witnesses must number the events past the target 30000 plus the late"
    )]
    fn a_delivery_recorded_past_the_target_does_not_count_at_it() {
        assert_at_target_unless_witnessed(
            &[TARGET],
            TARGET,
            &witnesses(1, vec![delivered_late(59)]),
        );
    }

    #[test]
    #[should_panic(expected = "no event may fire before its target 30000")]
    fn an_event_before_its_target_fails() {
        assert_at_target_unless_witnessed(&[TARGET - 1], TARGET, &witnesses(0, vec![]));
    }
}
