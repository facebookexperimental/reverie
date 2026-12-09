/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Optional boundaries around ordinary user execution. Timer transport,
//! proved signal transport, and precision steps retain the enclosing region;
//! native transport does not create one. This is not the retained execution
//! observer's custody or snapshot protocol.

use super::*;

mod poll_split;
pub(super) use poll_split::PhysicalPollSplitter;
mod syscall_boundary;
pub(crate) use syscall_boundary::ComputeSyscallCustody;

/// A timer signal is not itself an observable event. In particular a staged,
/// halved or cancelled notification must not ask the Tool for another region.
pub(super) enum TimerDriveOutcome {
    NotTimer(Stopped),
    Transport(Stopped),
    Delivered(Stopped),
    RetainedPoll(Stopped),
}

impl TimerDriveOutcome {
    pub(super) fn into_stopped(self) -> Stopped {
        match self {
            Self::NotTimer(task)
            | Self::Transport(task)
            | Self::Delivered(task)
            | Self::RetainedPoll(task) => task,
        }
    }
}

impl<L: Tool + 'static> TracedTask<L> {
    pub(super) fn initialize_physical_poll_splitter(&mut self) -> Result<(), TraceError> {
        if self.retains_imprecise_compute_polls() && self.compute_poll_splitter.is_none() {
            self.compute_poll_splitter = PhysicalPollSplitter::from_environment()
                .map_err(|name| self.input_failure(name))?;
        }
        Ok(())
    }

    /// Select physical notification placement only. The Tool retains its own
    /// requested horizon; neither that horizon nor the continuous clock is
    /// stored in, advanced by, or reset by this diagnostic sequence.
    pub(super) fn physical_poll_distance(
        &mut self,
        requested: u64,
        origin: &'static str,
    ) -> Result<u64, TraceError> {
        let Some(splitter) = &mut self.compute_poll_splitter else {
            return Ok(requested);
        };
        let (selected, draw) = splitter
            .split(requested)
            .map_err(|name| self.input_failure(name))?;
        tracing::debug!(
            guest_tid = self.tid().as_raw(),
            requested,
            selected,
            draw,
            origin,
            "retained physical poll split"
        );
        Ok(selected)
    }

    pub(super) fn observes_compute_regions(&self) -> bool {
        L::observes_compute_regions(&self.global_state.cfg)
    }

    pub(super) fn retains_imprecise_compute_polls(&self) -> bool {
        L::compute_region_timer_policy(&self.global_state.cfg)
            == reverie::ComputeRegionTimerPolicy::RetainedImprecisePolls
    }

    /// Retained execution must keep its polling request across unobservable
    /// stops. Check this policy prerequisite whether a signal arrives or not.
    pub(super) fn require_retained_timer_records(&self) -> Result<(), TraceError> {
        if self.retains_imprecise_compute_polls()
            && !self.timer.keeps_events_across_disregarded_stops()
        {
            return Err(self.input_failure("compute-region-retained-timer-records-unavailable"));
        }
        Ok(())
    }

    /// Ask about a genuine signal-delivery stop before exposing an endpoint.
    /// The caller still owns the stopped task and the same compute grant.
    pub(super) async fn compute_region_signal(
        &mut self,
        taken: TakenSignal,
    ) -> Result<reverie::ComputeRegionSignalAction, TraceError> {
        if !self.compute_region_running
            || !self.retains_imprecise_compute_polls()
            || self.in_compute_region_callback
        {
            return Err(self.input_failure("compute-region-signal-out-of-phase"));
        }
        let signo = i32::from_ne_bytes(taken.bytes[0..4].try_into().unwrap());
        if signo != taken.signal.raw() {
            return Err(self.input_failure("compute-region-signal-info-mismatch"));
        }
        self.ordinary_trace_continuation()?;
        self.in_compute_region_callback = true;
        let result = self
            .process_state
            .clone()
            .handle_compute_region_signal(
                self,
                reverie::ComputeRegionSignal::from_backend(taken.signal.raw(), taken.bytes),
            )
            .await;
        self.in_compute_region_callback = false;
        let action = result.map_err(|error| {
            self.publish_ordinary_failure("ptrace compute region signal", error);
            TraceError::Errno(Errno::ECANCELED)
        })?;
        self.ordinary_trace_continuation()?;
        Ok(action)
    }

    /// Observe progress without relinquishing the open region. The stopped
    /// task remains owned by the caller across the callback's await.
    pub(super) async fn compute_region_progress(
        &mut self,
        task: &Stopped,
        minimum: u64,
    ) -> Result<(), TraceError> {
        if !self.compute_region_running || self.in_compute_region_callback {
            return Err(self.input_failure("compute-region-progress-out-of-phase"));
        }
        self.ordinary_trace_continuation()?;
        let clock = self.timer.try_read_clock_at(task).map_err(|error| {
            self.publish_ordinary_failure("ptrace compute progress clock", error.into());
            TraceError::Errno(Errno::ECANCELED)
        })?;
        self.require_retained_timer_records()?;
        if clock < minimum {
            return Err(self.input_failure("compute-region-progress-before-minimum"));
        }
        self.in_compute_region_callback = true;
        let result = self
            .process_state
            .clone()
            .handle_compute_region_progress(
                self,
                reverie::ComputeRegionProgress::from_backend(clock, minimum),
            )
            .await;
        self.in_compute_region_callback = false;
        let resume = result.map_err(|error| {
            self.publish_ordinary_failure("ptrace compute progress", error);
            TraceError::Errno(Errno::ECANCELED)
        })?;
        self.ordinary_trace_continuation()?;
        let ticks = match resume {
            reverie::ComputeRegionResume::AfterRcbs(ticks) => ticks.get(),
            _ => return Err(self.input_failure("compute-region-progress-resume-unsupported")),
        };
        if clock.checked_add(ticks).is_none() {
            return Err(self.input_failure("compute-region-progress-rearm-overflow"));
        }
        let ticks = self.physical_poll_distance(ticks, "progress-rearm")?;
        self.timer
            .request_retained_imprecise_poll(ticks)
            .map_err(|error| {
                self.publish_ordinary_failure("ptrace compute progress rearm", error.into());
                TraceError::Errno(Errno::ECANCELED)
            })?;
        self.require_retained_timer_records()?;
        Ok(())
    }

    pub(super) async fn compute_region_ready(&mut self) -> Result<(), TraceError> {
        if !self.observes_compute_regions() || self.command_bootstrap {
            return Ok(());
        }
        if self.compute_region_running || self.in_compute_region_callback {
            return Err(self.input_failure("compute-region-ready-out-of-phase"));
        }
        if let Some(custody) = self.ptracer_waits.compute_syscall.get() {
            custody.require_idle()?;
        }
        if self.attached_by_gdb || self.gdbserver_start_tx.is_some() {
            return Err(self.input_failure("compute-region-debugger-unsupported"));
        }
        self.ordinary_trace_continuation()?;
        self.in_compute_region_callback = true;
        let result = self
            .process_state
            .clone()
            .handle_compute_region_ready(self)
            .await;
        self.in_compute_region_callback = false;
        if let Err(error) = result {
            self.publish_ordinary_failure("ptrace compute region ready", error);
            return Err(Errno::ECANCELED.into());
        }
        self.ordinary_trace_continuation()?;
        self.timer.finalize_requests();
        // Ready may have initialized the clock or requested the first timer.
        // Checking only before that callback could see no timer yet.
        self.require_retained_timer_records()?;
        Ok(())
    }

    pub(super) fn compute_region_resumed(&mut self) {
        if self.observes_compute_regions() && !self.command_bootstrap {
            self.compute_region_running = true;
        }
    }

    pub(super) async fn compute_region_arrived(&mut self, wait: &Wait) -> Result<(), Error> {
        if !self.compute_region_running {
            return Ok(());
        }
        match wait {
            // Signals include the timer's transport notifications and the
            // controller's own traps. Their handlers classify them before
            // closing a region at an actual callback or effect.
            Wait::Stopped(_, Event::Signal(_) | Event::RawSignal(_)) => Ok(()),
            Wait::Stopped(task, Event::Seccomp) => self
                .compute_region_effect_at(task, true)
                .await
                .map_err(Into::into),
            Wait::Stopped(task, _) => self.compute_region_effect(task).await.map_err(Into::into),
            Wait::Exited(..) => Err(self
                .input_failure("compute-region-terminal-without-stop")
                .into()),
        }
    }

    /// Close an open logical region immediately before an observable callback
    /// or real effect. `compute_region_running` denotes that logical region,
    /// including its stopped transport and precision-step continuations.
    pub(super) async fn compute_region_effect(&mut self, task: &Stopped) -> Result<(), TraceError> {
        self.compute_region_effect_at(task, false).await
    }

    async fn compute_region_effect_at(
        &mut self,
        task: &Stopped,
        seccomp: bool,
    ) -> Result<(), TraceError> {
        if !self.compute_region_running {
            return Ok(());
        }
        let mut handoff = None;
        let endpoint = if self.retains_imprecise_compute_polls() {
            // Arrived precedes ordinary stop handling, so a seccomp stop may
            // not have made any ptrace request yet. The fast counter page can
            // still lag until the tracee switches out. Establish that boundary
            // before capturing the full endpoint clock, just as Progress does.
            let clock = self.timer.try_read_clock_at(task).map_err(|error| {
                self.publish_ordinary_failure("ptrace compute arrival clock", error.into());
                TraceError::Errno(Errno::ECANCELED)
            })?;
            if seccomp {
                let callback = self.capture_compute_seccomp(task)?;
                let endpoint = reverie::ComputeRegionEndpoint::from_backend_seccomp(
                    clock,
                    callback.description(),
                );
                handoff = Some(callback);
                Some(endpoint)
            } else {
                Some(reverie::ComputeRegionEndpoint::from_backend(clock))
            }
        } else {
            None
        };
        self.compute_region_running = false;
        self.in_compute_region_callback = true;
        let result = self
            .process_state
            .clone()
            .handle_compute_region_arrived(self, endpoint)
            .await;
        self.in_compute_region_callback = false;
        if let Err(error) = result {
            self.publish_ordinary_failure("ptrace compute region arrived", error);
            return Err(Errno::ECANCELED.into());
        }
        self.ordinary_trace_continuation()?;
        if let Some(callback) = handoff.as_mut() {
            callback.finish()?;
        }
        Ok(())
    }

    /// Resume an explicitly classified Tool-invisible stop. A nested timer
    /// drive may have delivered a real callback; that closes the old region
    /// and requires Ready. Otherwise the same region remains open, including
    /// while its internal timer steps run, with no extra Arrived or Ready.
    pub(super) async fn resume_after_backend_transport(
        &mut self,
        task: Stopped,
    ) -> Result<Running, TraceError> {
        if self.compute_region_running {
            self.timer
                .check_synchronous_resume(&task)
                .map_err(|error| self.synchronous_timer_failure(error))?;
            self.ordinary_trace_continuation()?;
            // A spurious notification may have requested the same event
            // again, including an artificial kick. Finalize that backend
            // request without asking the Tool for a fresh region.
            self.timer.finalize_requests();
            self.require_retained_timer_records()?;
            self.resume_stopped(task, None)
        } else {
            self.resume_compute_region(task).await
        }
    }

    pub(super) async fn resume_compute_region(
        &mut self,
        task: Stopped,
    ) -> Result<Running, TraceError> {
        self.timer
            .check_synchronous_resume(&task)
            .map_err(|error| self.synchronous_timer_failure(error))?;
        self.compute_region_ready().await?;
        let running = self.resume_stopped(task, None)?;
        self.compute_region_resumed();
        Ok(running)
    }
}

#[cfg(all(test, target_arch = "x86_64"))]
mod tests {
    use reverie::Error;
    use reverie::ExitStatus;
    use reverie::GlobalRPC;
    use reverie::GlobalTool;
    use reverie::Guest;
    use reverie::Pid;
    use reverie::Subscription;
    use reverie::TimerSchedule;
    use reverie::Tool;
    use reverie::UnknownSyscallPolicy;
    use reverie::syscalls::Syscall;
    use serde::Deserialize;
    use serde::Serialize;

    #[derive(Default, Serialize, Deserialize)]
    struct State {
        open: bool,
        target: Option<u64>,
        arrived: Option<u64>,
        timers: usize,
    }

    #[derive(Default)]
    struct AlignedRegionTool<const RETAIN_IMPRECISE: bool>;

    #[derive(Default)]
    struct AlignmentGlobal;

    #[reverie::global_tool]
    impl GlobalTool for AlignmentGlobal {
        type Config = u64;
        type Request = ();
        type Response = ();

        async fn receive_rpc(&self, _: Pid, _: ()) {}
    }

    #[reverie::tool]
    impl<const RETAIN_IMPRECISE: bool> Tool for AlignedRegionTool<RETAIN_IMPRECISE> {
        type GlobalState = AlignmentGlobal;
        type ThreadState = State;

        fn subscriptions(_: &u64) -> Subscription {
            let mut events = Subscription::all_syscalls();
            events.set_unknown_syscall_policy(UnknownSyscallPolicy::TrapToTool);
            events
        }

        fn observes_compute_regions(_: &u64) -> bool {
            true
        }

        fn compute_region_timer_policy(_: &u64) -> reverie::ComputeRegionTimerPolicy {
            if RETAIN_IMPRECISE {
                reverie::ComputeRegionTimerPolicy::RetainedImprecisePolls
            } else {
                reverie::ComputeRegionTimerPolicy::OrdinaryCallbacks
            }
        }

        fn observes_sigreturns(_: &u64) -> bool {
            true
        }

        async fn handle_compute_region_ready<G: Guest<Self>>(
            &self,
            guest: &mut G,
        ) -> Result<(), Error> {
            assert!(!guest.thread_state().open, "Ready replaced an open region");
            guest.thread_state_mut().open = true;
            if guest.thread_state().target.is_none() {
                let ticks = *guest.config();
                let target = guest.read_clock()?.checked_add(ticks).unwrap();
                guest.thread_state_mut().target = Some(target);
                // Arming inside Ready avoids an earlier syscall transport
                // consuming the notification before the region starts. One
                // branch uses an artificial kick; the larger control drives
                // actual PMU notifications and the conservative runway.
                guest.set_timer_precise(TimerSchedule::Rcbs(ticks))?;
            }
            Ok(())
        }

        async fn handle_compute_region_arrived<G: Guest<Self>>(
            &self,
            guest: &mut G,
            endpoint: Option<reverie::ComputeRegionEndpoint>,
        ) -> Result<(), Error> {
            assert!(guest.thread_state().open, "Arrived without an open region");
            let clock = guest.read_clock()?;
            if RETAIN_IMPRECISE {
                assert_eq!(endpoint.expect("retained endpoint").clock(), clock);
            } else {
                assert_eq!(endpoint, None, "ordinary policy gained an endpoint read");
            }
            let state = guest.thread_state_mut();
            state.open = false;
            state.arrived = Some(clock);
            Ok(())
        }

        async fn handle_timer_event<G: Guest<Self>>(&self, guest: &mut G) {
            let clock = guest.read_clock().unwrap();
            let state = guest.thread_state_mut();
            assert!(!state.open, "timer callback ran before Arrived");
            assert_eq!(Some(clock), state.target, "precise timer missed its target");
            assert_eq!(
                state.arrived,
                Some(clock),
                "Arrived published a transport stop before precise alignment"
            );
            state.timers += 1;
        }

        async fn handle_syscall_event<G: Guest<Self>>(
            &self,
            guest: &mut G,
            syscall: Syscall,
        ) -> Result<i64, Error> {
            assert!(
                !guest.thread_state().open,
                "syscall callback ran before Arrived"
            );
            guest.inject(syscall).await.map_err(Into::into)
        }

        async fn on_exit_thread<G: GlobalRPC<Self::GlobalState>>(
            &self,
            _: Pid,
            _: &G,
            state: State,
            _: ExitStatus,
        ) -> Result<(), Error> {
            assert_eq!(
                state.timers, 1,
                "precise timer callback was not observed exactly once"
            );
            Ok(())
        }
    }

    fn alignment_control<const RETAIN_IMPRECISE: bool>(ticks: u64, branches: u64) {
        // This control requires a working branch counter; inability to create
        // one remains a test failure for the runner to classify, not a pass.
        crate::testing::run_tokio_test(async {
            let tracer = crate::spawn_fn_with_config::<AlignedRegionTool<RETAIN_IMPRECISE>, _>(
                move || crate::testing::do_branches(branches),
                ticks,
                false,
            )
            .await
            .expect("spawn compute-region precise-alignment control");
            let (status, _) =
                tokio::time::timeout(std::time::Duration::from_secs(600), tracer.wait())
                    .await
                    .expect("compute-region alignment control wall backstop")
                    .expect("compute-region alignment control failed");
            assert_eq!(status, ExitStatus::Exited(0));
        });
    }

    #[test]
    fn precise_alignment_stays_inside_the_released_compute_region() {
        alignment_control::<false>(1, 1_000);
    }

    #[test]
    fn retained_compute_notifications_reach_the_original_precise_target() {
        alignment_control::<false>(60_000, 80_000);
    }

    #[test]
    fn retained_imprecise_policy_preserves_precise_timer_delivery() {
        alignment_control::<true>(60_000, 80_000);
    }
}

#[cfg(all(test, target_arch = "x86_64"))]
mod progress_tests;

#[cfg(all(test, target_arch = "x86_64"))]
mod partition_tests;

#[cfg(all(test, target_arch = "x86_64"))]
mod syscall_boundary_tests;
