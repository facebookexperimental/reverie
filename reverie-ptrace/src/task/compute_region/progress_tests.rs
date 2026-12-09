/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 * Licensed under the BSD-style license in the root LICENSE file.
 */

//! Authentic PMU polls and a syscall endpoint. Host notifications hold each
//! callback without using a sleep or a timing threshold as the test oracle.

use std::cell::RefCell;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;

use reverie::ComputeRegionProgress;
use reverie::ComputeRegionResume;
use reverie::ComputeRegionSignal;
use reverie::ComputeRegionSignalAction;
use reverie::ComputeRegionTimerPolicy;
use reverie::Error;
use reverie::ExitStatus;
use reverie::GlobalRPC;
use reverie::GlobalTool;
use reverie::Guest;
use reverie::Pid;
use reverie::Signal;
use reverie::Subscription;
use reverie::TimerSchedule;
use reverie::Tool;
use reverie::UnknownSyscallPolicy;
use reverie::syscalls::Syscall;
use reverie::syscalls::SyscallInfo;
use reverie::syscalls::Sysno;
use serde::Deserialize;
use serde::Serialize;
use tokio::sync::Notify;

const POLL_TICKS: u64 = 10_000;
const POLLS: usize = 3;
const EFFECT_RESULT: i64 = 709;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct State {
    open: bool,
    ready: usize,
    arrived: usize,
    start_clock: Option<u64>,
    polls: Vec<u64>,
    endpoint_clock: Option<u64>,
    effects: usize,
    switches: u64,
    suppressed_signals: usize,
}

#[derive(Clone, Copy)]
struct Poll {
    tid: Pid,
    clock: u64,
    rip: u64,
    rcx: u64,
}

#[derive(Default)]
struct Evidence {
    polls: Mutex<Vec<Poll>>,
    completed: Mutex<Option<State>>,
    finished: AtomicBool,
    entered: Notify,
    release: Notify,
    send_transport_signal: bool,
}

thread_local! {
    // The test's LocalSet and each callback stay on its libtest thread.
    static EVIDENCE: RefCell<Arc<Evidence>> = RefCell::new(Arc::default());
}

#[derive(Default)]
struct PollGlobal;

#[reverie::global_tool]
impl GlobalTool for PollGlobal {
    type Config = ();
    type Request = ();
    type Response = ();

    async fn receive_rpc(&self, _: Pid, _: ()) {}
}

#[derive(Default)]
struct PollTool {
    evidence: Arc<Evidence>,
}

#[reverie::tool]
impl Tool for PollTool {
    type GlobalState = PollGlobal;
    type ThreadState = State;

    fn new(_: Pid, _: &()) -> Self {
        Self {
            evidence: EVIDENCE.with(|slot| slot.borrow().clone()),
        }
    }

    fn subscriptions(_: &()) -> Subscription {
        let mut events = Subscription::all_syscalls();
        events.set_unknown_syscall_policy(UnknownSyscallPolicy::TrapToTool);
        events
    }

    fn observes_compute_regions(_: &()) -> bool {
        true
    }

    fn observes_sigreturns(_: &()) -> bool {
        true
    }

    fn compute_region_timer_policy(_: &()) -> ComputeRegionTimerPolicy {
        ComputeRegionTimerPolicy::RetainedImprecisePolls
    }

    async fn handle_compute_region_ready<G: Guest<Self>>(
        &self,
        guest: &mut G,
    ) -> Result<(), Error> {
        let clock = guest.read_clock()?;
        let state = guest.thread_state_mut();
        assert!(!state.open, "Ready replaced the retained open region");
        state.open = true;
        state.ready += 1;
        if state.start_clock.is_none() {
            state.start_clock = Some(clock);
            guest.set_timer(TimerSchedule::Rcbs(POLL_TICKS))?;
        }
        Ok(())
    }

    async fn handle_compute_region_progress<G: Guest<Self>>(
        &self,
        guest: &mut G,
        progress: ComputeRegionProgress,
    ) -> Result<ComputeRegionResume, Error> {
        // Inspect the read checkpoint before another read can replace it.
        let switches = crate::timer::SWITCH_OUTS_FOR_TEST.get();
        assert_eq!(
            crate::timer::CLOCK_READ_SWITCH_OUTS_FOR_TEST.get(),
            Some(switches),
            "progress counter was not captured after switch-out"
        );
        assert_eq!(
            progress.clock(),
            guest.read_clock()?,
            "progress omitted part of the continuous counter"
        );
        let regs = guest.regs().await;
        let state = guest.thread_state_mut();
        assert!(state.open, "progress closed the compute region");
        assert_eq!(state.ready, 1, "poll introduced another Ready");
        assert_eq!(state.arrived, 0, "poll introduced Arrived");
        assert!(switches > state.switches, "progress skipped switch-out");
        state.switches = switches;
        let previous = state
            .polls
            .last()
            .copied()
            .unwrap_or(state.start_clock.unwrap());
        assert_eq!(progress.minimum(), previous + POLL_TICKS);
        assert!(progress.clock() >= progress.minimum());
        assert!(
            progress.clock() > previous,
            "continuous counter did not advance"
        );
        assert!(state.polls.len() < POLLS, "unexpected additional poll");
        state.polls.push(progress.clock());
        let last = state.polls.len() == POLLS;
        {
            self.evidence.polls.lock().unwrap().push(Poll {
                tid: guest.tid(),
                clock: progress.clock(),
                rip: regs.rip,
                rcx: regs.rcx,
            });
        }
        self.evidence.entered.notify_one();
        self.evidence.release.notified().await;
        assert_eq!(
            guest.read_clock()?,
            progress.clock(),
            "guest ran while callback awaited"
        );
        assert!(
            guest.thread_state().open,
            "await relinquished compute region"
        );
        Ok(ComputeRegionResume::AfterRcbs(
            NonZeroU64::new(if last { 10_000_000 } else { POLL_TICKS }).unwrap(),
        ))
    }

    async fn handle_compute_region_signal<G: Guest<Self>>(
        &self,
        guest: &mut G,
        signal: ComputeRegionSignal,
    ) -> Result<ComputeRegionSignalAction, Error> {
        if !self.evidence.send_transport_signal {
            return Ok(ComputeRegionSignalAction::Observable);
        }
        // This Tool's control suppresses one actual, default-ignored signal
        // sent by the test. It tests backend transport, not a consumer's
        // child-exit attribution or admission policy.
        assert_eq!(signal.signal(), libc::SIGCHLD);
        let field = |at: usize| i32::from_ne_bytes(signal.info()[at..at + 4].try_into().unwrap());
        assert_eq!(
            field(0),
            libc::SIGCHLD,
            "report lost original signal number"
        );
        assert_eq!(
            field(8),
            libc::SI_TKILL,
            "report lost original delivery provenance"
        );
        assert_eq!(
            field(16),
            unsafe { libc::getpid() },
            "report lost actual sender pid"
        );
        let clock = guest.read_clock()?;
        let state = guest.thread_state_mut();
        assert!(
            state.open,
            "signal closed the retained region before classification"
        );
        assert_eq!(state.ready, 1, "signal introduced another Ready");
        assert_eq!(state.arrived, 0, "signal introduced Arrived");
        assert_eq!(
            state.polls.len(),
            1,
            "signal was not taken at the held poll's resume"
        );
        assert_eq!(
            clock, state.polls[0],
            "guest ran before the pending signal stop"
        );
        assert_eq!(
            state.suppressed_signals, 0,
            "signal transport was reported twice"
        );
        state.suppressed_signals += 1;
        Ok(ComputeRegionSignalAction::SuppressTransport)
    }

    async fn handle_signal_event<G: Guest<Self>>(
        &self,
        _: &mut G,
        signal: Signal,
    ) -> Result<Option<Signal>, reverie::Errno> {
        assert!(
            !self.evidence.send_transport_signal,
            "suppressed transport reached the ordinary signal callback"
        );
        Ok(Some(signal))
    }

    async fn handle_compute_region_arrived<G: Guest<Self>>(
        &self,
        guest: &mut G,
        endpoint: Option<reverie::ComputeRegionEndpoint>,
    ) -> Result<(), Error> {
        // This authentic syscall stop enters Arrived before ordinary stop
        // handling. Check before another read or request can hide a missing
        // switch-out at that boundary, including on hosts whose counter page
        // would otherwise make the race invisible.
        let switches = crate::timer::SWITCH_OUTS_FOR_TEST.get();
        assert!(
            switches > guest.thread_state().switches,
            "arrival skipped switch-out before the endpoint counter read"
        );
        assert_eq!(
            crate::timer::CLOCK_READ_SWITCH_OUTS_FOR_TEST.get(),
            Some(switches),
            "arrival counter was not captured after switch-out"
        );
        let clock = endpoint
            .expect("retained Arrived must carry its endpoint")
            .clock();
        assert_eq!(
            clock,
            guest.read_clock()?,
            "Arrived lost the full stopped counter"
        );
        let state = guest.thread_state_mut();
        state.switches = switches;
        assert!(state.open, "Arrived without its open region");
        state.open = false;
        state.arrived += 1;
        state.endpoint_clock = Some(clock);
        Ok(())
    }

    async fn handle_timer_event<G: Guest<Self>>(&self, _: &mut G) {
        panic!("retained poll invoked the ordinary timer callback");
    }

    async fn handle_syscall_event<G: Guest<Self>>(
        &self,
        guest: &mut G,
        syscall: Syscall,
    ) -> Result<i64, Error> {
        assert!(!guest.thread_state().open, "syscall ran before Arrived");
        if syscall.number() == Sysno::getpid {
            let clock = guest.read_clock()?;
            let state = guest.thread_state_mut();
            assert_eq!(
                state.polls.len(),
                POLLS,
                "guest reached effect before all real polls"
            );
            assert_eq!(state.ready, 1);
            assert_eq!(state.arrived, 1);
            assert_eq!(state.endpoint_clock, Some(clock));
            assert!(clock > *state.polls.last().unwrap());
            state.effects += 1;
            return Ok(EFFECT_RESULT);
        }
        guest.inject(syscall).await.map_err(Into::into)
    }

    async fn on_exit_thread<G: GlobalRPC<Self::GlobalState>>(
        &self,
        _: Pid,
        _: &G,
        state: State,
        _: ExitStatus,
    ) -> Result<(), Error> {
        *self.evidence.completed.lock().unwrap() = Some(state);
        Ok(())
    }
}

struct ForceSwitchOut(bool, u64, Option<u64>);

impl ForceSwitchOut {
    fn new() -> Self {
        Self(
            crate::timer::SWITCH_OUT_FORCED_FOR_TEST.replace(true),
            crate::timer::SWITCH_OUTS_FOR_TEST.replace(0),
            crate::timer::CLOCK_READ_SWITCH_OUTS_FOR_TEST.replace(None),
        )
    }
}

impl Drop for ForceSwitchOut {
    fn drop(&mut self) {
        crate::timer::SWITCH_OUT_FORCED_FOR_TEST.set(self.0);
        crate::timer::SWITCH_OUTS_FOR_TEST.set(self.1);
        crate::timer::CLOCK_READ_SWITCH_OUTS_FOR_TEST.set(self.2);
    }
}

fn progress_control(send_transport_signal: bool) {
    let _forced = ForceSwitchOut::new();
    let evidence = Arc::new(Evidence {
        send_transport_signal,
        ..Evidence::default()
    });
    EVIDENCE.with(|slot| *slot.borrow_mut() = evidence.clone());
    crate::testing::run_tokio_test(async {
        let tracer = crate::spawn_fn_with_config::<PollTool, _>(
            || {
                crate::testing::do_branches(1_000_000);
                assert_eq!(unsafe { libc::syscall(libc::SYS_getpid) }, EFFECT_RESULT);
                crate::testing::do_branches(10);
            },
            (),
            false,
        )
        .await
        .expect("spawn retained progress control");
        let wait = async {
            let result = tracer.wait().await;
            evidence.finished.store(true, Ordering::SeqCst);
            evidence.entered.notify_one();
            result
        };
        let control = async {
            for index in 0..POLLS {
                let poll = loop {
                    let current = evidence.polls.lock().unwrap().get(index).copied();
                    if let Some(poll) = current {
                        break poll;
                    }
                    assert!(
                        !evidence.finished.load(Ordering::SeqCst),
                        "missing real poll {index}"
                    );
                    evidence.entered.notified().await;
                };
                // This facade resolves the actual registered Event. It makes
                // only reads; no state, signal or stop generation is forged.
                let stopped = safeptrace::Stopped::try_new_current_unchecked(poll.tid).unwrap();
                let before = stopped
                    .getregs()
                    .expect("poll callback owns a real stopped task");
                tokio::task::yield_now().await;
                let after = stopped
                    .getregs()
                    .expect("await retained physical stop custody");
                assert_eq!((before.rip, before.rcx), (poll.rip, poll.rcx));
                assert_eq!((after.rip, after.rcx), (poll.rip, poll.rcx));
                assert!(poll.clock >= POLL_TICKS);
                if send_transport_signal && index == 0 {
                    // Queue a real thread-private notification while the
                    // callback still owns the task's physical stop. Its next
                    // continuation must classify it without closing the region.
                    assert_eq!(
                        unsafe {
                            libc::syscall(
                                libc::SYS_tgkill,
                                poll.tid.as_raw(),
                                poll.tid.as_raw(),
                                libc::SIGCHLD,
                            )
                        },
                        0,
                        "queue signal at actual retained poll stop"
                    );
                }
                evidence.release.notify_one();
            }
        };
        let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(600), async {
            tokio::join!(wait, control)
        })
        .await
        .expect("retained progress control wall backstop");
        let (status, _) = result.expect("retained progress control failed");
        assert_eq!(status, ExitStatus::Exited(0));
    });
    let state = evidence
        .completed
        .lock()
        .unwrap()
        .clone()
        .expect("missing exited state");
    assert_eq!(state.polls.len(), POLLS);
    assert_eq!(state.effects, 1);
    assert_eq!(state.suppressed_signals, usize::from(send_transport_signal));
    assert!(!state.open);
}

#[test]
fn imprecise_polls_retain_region_counter_and_stopped_custody_until_effect() {
    progress_control(false);
}

#[test]
fn suppressed_signal_keeps_retained_region_counter_and_poll_request() {
    progress_control(true);
}
