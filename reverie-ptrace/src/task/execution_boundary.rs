/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Local stopped-generation custody. This deliberately does not admit parallel
//! execution or claim that untrapped instructions and syscalls are effect-free.

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::Weak;

use reverie::ExecutionBoundary;
use reverie::ExecutionBoundaryKind as Kind;
use reverie::ExecutionBoundaryRefusal as Refusal;
use safeptrace::ResumeInterlockDriver;
use safeptrace::ResumeInterlockRecoveryDriver;
use safeptrace::StoppedObservation;
use safeptrace::Transition;

use super::*;

mod snapshot;
pub(crate) use snapshot::SnapshotRegistry;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Installed,
    Observing(u64),
    Authorized,
    Running,
    Effect,
    Skipping { ip: Reg, sp: Reg },
    Aborted,
    Retired,
}

struct Grant {
    transition: Transition,
    observation: Arc<StoppedObservation>,
    primary: Option<ResumeInterlockDriver>,
    next: Phase,
}

struct State {
    phase: Phase,
    sequence: u64,
    recovery: Option<ResumeInterlockRecoveryDriver>,
    grant: Option<Grant>,
    observed: Option<Arc<BoundaryObservation>>,
    snapshot: Option<u64>,
}

struct BoundaryObservation {
    observation: Arc<StoppedObservation>,
    sequence: u64,
    kind: Kind,
    clock: u64,
}

/// Retained by PtracerWaitOwner, hence by the terminal owner even if the task's
/// callback future disappears. No lock below is held across an await or a Tool.
pub(crate) struct ExecutionCustody {
    state: Mutex<State>,
    session: Weak<FatalSession>,
    origin: BackendFailure,
}

fn stop_error(error: impl std::fmt::Display) -> Refusal {
    Refusal::StopUnproved(error.to_string())
}

pub(super) fn check_observation(observation: &StoppedObservation) -> Result<(), Refusal> {
    let sample = observation.sample(true);
    if let Some(error) = sample.refusal() {
        return Err(stop_error(error));
    }
    let info = sample
        .siginfo()
        .ok_or(Refusal::IdentityChanged)?
        .map_err(stop_error)?;
    if info.has_exit_signature() || sample.pidfd_live() != Some(Ok(true)) {
        return Err(Refusal::IdentityChanged);
    }
    Ok(())
}

// Refuse signal-queue entries the backend can currently observe. Each bounded
// peek returns up to 64 entries; a nonempty prefix is sufficient to refuse.
// Linux may set pending bits without a queued siginfo, so empty lists do not
// prove absence of pending signals. Later delivery stops remain unclassified.
fn check_no_queued_siginfo(task: &Stopped) -> Result<(), Refusal> {
    for flags in [None, Some(safeptrace::PeekSigInfoFlags::SHARED)] {
        if !task.peeksiginfo(flags).map_err(stop_error)?.is_empty() {
            return Err(Refusal::UnclassifiedContinuation("queued siginfo"));
        }
    }
    Ok(())
}

impl ExecutionCustody {
    fn new(session: &Arc<FatalSession>, pid: Pid, tid: Pid) -> Self {
        Self {
            state: Mutex::new(State {
                phase: Phase::Installed,
                sequence: 0,
                recovery: None,
                grant: None,
                observed: None,
                snapshot: None,
            }),
            session: Arc::downgrade(session),
            origin: BackendFailure {
                pid,
                tid,
                phase: "ptrace execution boundary",
            },
        }
    }

    pub(crate) fn refuse(&self, reason: Refusal) -> TraceError {
        self.state.lock().unwrap().phase = Phase::Aborted;
        if let Some(session) = self.session.upgrade() {
            session.fail_at(self.origin, reason.into());
        }
        // The run owns the named Tool failure; this internal errno is never a
        // syscall result. It only unwinds the existing ptrace adapter.
        Errno::ECANCELED.into()
    }

    pub(crate) fn transition(
        &self,
        task: &Stopped,
        transition: Transition,
    ) -> Result<(), TraceError> {
        let result = (|| {
            let mut state = self.state.lock().unwrap();
            if state.phase != Phase::Authorized {
                return Err(Refusal::UnclassifiedContinuation("ptrace request"));
            }
            let grant = state.grant.as_mut().ok_or(Refusal::WrongPhase)?;
            if grant.transition != transition
                || !grant.observation.same_generation(&task.terminal_cleanup())
            {
                return Err(Refusal::UnclassifiedContinuation(
                    "different ptrace request",
                ));
            }
            check_observation(&grant.observation)?;
            if grant.next == Phase::Running {
                check_no_queued_siginfo(task)?;
            }
            if let Some(primary) = grant.primary.as_mut() {
                primary.release().map_err(stop_error)?;
            }
            let next = grant.next;
            state.grant = None;
            state.recovery = None;
            state.phase = next;
            Ok(())
        })();
        result.map_err(|error| self.refuse(error))
    }

    /// Only after the cancellable callback has been dropped, revoke every
    /// outstanding grant before explicitly releasing the retained recovery.
    /// Failure retains that same recovery for the terminal owner's retry.
    pub(crate) fn recover_for_terminal(&self) -> Result<(), Refusal> {
        let mut state = self.state.lock().unwrap();
        if state.phase != Phase::Aborted {
            state.phase = Phase::Retired;
        }
        state.grant = None;
        state.observed = None;
        if let Some(recovery) = state.recovery.as_mut() {
            recovery.release().map_err(stop_error)?;
        }
        state.recovery = None;
        Ok(())
    }

    fn permit_skip(&self, task: &Stopped) -> Result<(), TraceError> {
        let result = (|| {
            let mut state = self.state.lock().unwrap();
            if !matches!(state.phase, Phase::Effect | Phase::Installed) || state.grant.is_some() {
                return Err(Refusal::WrongPhase);
            }
            let observation = Arc::new(task.observation());
            check_observation(&observation)?;
            let registers = task.getregs().map_err(stop_error)?;
            state.grant = Some(Grant {
                transition: Transition::Step(0),
                observation,
                primary: None,
                next: Phase::Skipping {
                    ip: registers.ip(),
                    sp: registers.stack_ptr(),
                },
            });
            state.phase = Phase::Authorized;
            Ok(())
        })();
        result.map_err(|error| self.refuse(error))
    }

    fn skipped(&self, task: &Stopped, event: &Event) -> Result<(), TraceError> {
        let result = (|| {
            let mut state = self.state.lock().unwrap();
            let Phase::Skipping { ip, sp } = state.phase else {
                return Err(Refusal::WrongPhase);
            };
            if *event != Event::Signal(Signal::SIGTRAP) {
                return Err(Refusal::UnclassifiedContinuation(
                    "interrupted syscall skip",
                ));
            }
            check_observation(&task.observation())?;
            let registers = task.getregs().map_err(stop_error)?;
            if registers.ip() != ip
                || registers.stack_ptr() != sp
                || registers.ret() as i64 != -(libc::ENOSYS as i64)
            {
                return Err(Refusal::UnclassifiedContinuation(
                    "syscall skip did not stop at kernel return",
                ));
            }
            #[cfg(target_arch = "x86_64")]
            // Linux v7.1.3: arch/x86/kernel/step.c:135-141 requests a
            // syscall-exit trap before any user instruction;
            // arch/x86/kernel/ptrace.c:user_single_step_report emits
            // TRAP_BRKPT for that trap. A coalesced external signal is not
            // evidence of this kernel transport completing.
            if registers.orig_syscall() as i64 != -1
                || task.getsiginfo().map_err(stop_error)?.si_code != libc::TRAP_BRKPT
            {
                return Err(Refusal::UnclassifiedContinuation(
                    "syscall skip changed syscall identity",
                ));
            }
            state.phase = Phase::Effect;
            Ok(())
        })();
        result.map_err(|error| self.refuse(error))
    }
}

struct Receipt {
    custody: Arc<ExecutionCustody>,
    observation: Arc<StoppedObservation>,
    sequence: u64,
    kind: Kind,
    clock: u64,
}

impl ExecutionBoundary for Receipt {
    fn tid(&self) -> Pid {
        self.custody.origin.tid
    }
    fn pid(&self) -> Pid {
        self.custody.origin.pid
    }
    fn sequence(&self) -> u64 {
        self.sequence
    }
    fn kind(&self) -> Kind {
        self.kind
    }
    fn clock_ticks(&self) -> u64 {
        self.clock
    }
    fn check_current(&self) -> Result<(), Refusal> {
        if self.custody.state.lock().unwrap().phase != Phase::Observing(self.sequence) {
            return Err(Refusal::IdentityChanged);
        }
        check_observation(&self.observation)
    }

    fn capture_retained_tasks(
        &self,
    ) -> Result<Box<dyn reverie::RetainedTaskSnapshot + '_>, Refusal> {
        snapshot::capture(self)
            .map(|snapshot| Box::new(snapshot) as Box<dyn reverie::RetainedTaskSnapshot>)
    }

    fn try_capture_retained_tasks(
        &self,
    ) -> Result<reverie::RetainedTaskCaptureAttempt<'_>, Refusal> {
        snapshot::try_capture(self).map(|attempt| match attempt {
            snapshot::Attempt::NotReady(reason) => {
                reverie::RetainedTaskCaptureAttempt::NotReady(reason)
            }
            snapshot::Attempt::Captured(snapshot) => {
                reverie::RetainedTaskCaptureAttempt::Captured(Box::new(snapshot))
            }
        })
    }
}

struct Callback {
    receipt: Receipt,
    primary: Option<ResumeInterlockDriver>,
    settled: bool,
}

impl Callback {
    fn finish(&mut self) -> Result<(), Refusal> {
        self.receipt.check_current()?;
        let mut state = self.receipt.custody.state.lock().unwrap();
        // Capture pins only Observing. This is its sole transition toward a
        // continuation; refusal and terminal recovery instead end permission.
        if state.snapshot.is_some() {
            return Err(Refusal::SnapshotStillHeld);
        }
        if self.receipt.kind == Kind::ArrivedAtSyscall {
            self.primary
                .as_mut()
                .unwrap()
                .release()
                .map_err(stop_error)?;
            state.recovery = None;
            state.phase = Phase::Effect;
        } else {
            state.grant = Some(Grant {
                transition: Transition::Cont(0),
                observation: self.receipt.observation.clone(),
                primary: self.primary.take(),
                next: Phase::Running,
            });
            state.phase = Phase::Authorized;
        }
        state.observed = None;
        self.settled = true;
        Ok(())
    }
}

impl Drop for Callback {
    fn drop(&mut self) {
        if !self.settled {
            self.receipt.custody.refuse(Refusal::CallbackAbandoned);
        }
    }
}

impl<L: Tool + 'static> TracedTask<L> {
    pub(super) fn install_boundary_observer(
        &mut self,
        observer: Arc<dyn reverie::ExecutionBoundaryObserver<L::GlobalState, L::ThreadState>>,
    ) -> Result<(), reverie::Error> {
        if self.execution_observer.is_some() {
            return Err(Refusal::AlreadyInstalled.into());
        }
        if self.retains_imprecise_compute_polls() {
            return Err(
                Refusal::UnclassifiedContinuation("retained compute syscall handoff").into(),
            );
        }
        if self.attached_by_gdb || self.gdbserver_start_tx.is_some() {
            return Err(Refusal::UnclassifiedContinuation("gdb").into());
        }
        let custody = Arc::new(ExecutionCustody::new(
            &self.fatal_session(),
            self.pid(),
            self.tid(),
        ));
        self.ptracer_waits
            .execution
            .set(custody)
            .map_err(|_| reverie::Error::from(Refusal::AlreadyInstalled))?;
        self.execution_observer = Some(observer);
        Ok(())
    }

    pub(super) fn refuse_unported_execution(&self, path: &'static str) -> Result<(), TraceError> {
        if let Some(custody) = self.ptracer_waits.execution.get() {
            return Err(custody.refuse(Refusal::UnclassifiedContinuation(path)));
        }
        Ok(())
    }

    pub(super) async fn execution_boundary(&self, task: &Stopped, kind: Kind) -> Result<(), Error> {
        let Some(observer) = self.execution_observer.as_ref() else {
            return Ok(());
        };
        let custody = self.ptracer_waits.execution.get().unwrap();
        let make_callback = || {
            if kind != Kind::ArrivedAtSyscall {
                check_no_queued_siginfo(task)?;
            }
            // The clock's counter page may need a ptrace request to switch the
            // stopped task out before reading it. Capture before the custody
            // mutex/interlock: read errnos refuse, and any existing perf
            // invariant panic must not poison terminal recovery.
            let clock = self
                .timer
                .try_read_clock_at(task)
                .map_err(|error| Refusal::StopUnproved(format!("clock read: {error}")))?;
            let mut state = custody.state.lock().unwrap();
            let allowed = match kind {
                Kind::ReadyAfterStart => state.phase == Phase::Installed,
                Kind::ReadyAfterSyscall => matches!(state.phase, Phase::Effect | Phase::Installed),
                Kind::ArrivedAtSyscall => state.phase == Phase::Running,
            };
            if !allowed || state.recovery.is_some() || state.grant.is_some() {
                return Err(Refusal::WrongPhase);
            }
            let sequence = state
                .sequence
                .checked_add(1)
                .ok_or(Refusal::IdentityExhausted)?;
            let guard = self.ptracer_waits.execution_guard().map_err(stop_error)?;
            // The returned Stopped has already consumed its wait reservation.
            // Neither the status FIFO nor any request gate is held here.
            let (primary, recovery) = task.inhibit_resume_with_guard(&guard).map_err(stop_error)?;
            state.recovery = Some(recovery);
            state.sequence = sequence;
            state.phase = Phase::Observing(sequence);
            let observation = Arc::new(task.observation());
            state.observed = Some(Arc::new(BoundaryObservation {
                observation: observation.clone(),
                sequence,
                kind,
                clock,
            }));
            Ok(Callback {
                receipt: Receipt {
                    custody: custody.clone(),
                    observation,
                    sequence,
                    kind,
                    clock,
                },
                primary: Some(primary),
                settled: false,
            })
        };
        let mut callback = make_callback().map_err(|error| {
            custody.refuse(error);
            Error::RunFailed
        })?;
        if let Err(error) = callback.receipt.check_current() {
            callback.settled = true;
            custody.refuse(error);
            return Err(Error::RunFailed);
        }
        if let Err(error) = observer
            .observe(
                &self.global_state.gs_ref,
                &self.thread_state,
                &callback.receipt,
            )
            .await
        {
            self.publish_ordinary_failure(
                "ptrace execution observer",
                anyhow::Error::new(error)
                    .context(Refusal::ObserverRefused)
                    .into(),
            );
            callback.settled = true;
            custody.refuse(Refusal::ObserverRefused);
            return Err(Error::RunFailed);
        }
        if let Err(error) = callback.finish() {
            callback.settled = true;
            custody.refuse(error);
            return Err(Error::RunFailed);
        }
        Ok(())
    }

    pub(super) async fn execution_arrived(
        &self,
        task: &Stopped,
        event: &Event,
    ) -> Result<(), Error> {
        if self.execution_observer.is_none() {
            return Ok(());
        }
        if *event != Event::Seccomp {
            self.refuse_unported_execution(match event {
                Event::Exec(_) => "exec stop",
                Event::NewChild(..) => "new-child stop",
                Event::Signal(_) | Event::RawSignal(_) => "signal or timer stop",
                _ => "other stop",
            })?;
        }
        self.execution_boundary(task, Kind::ArrivedAtSyscall).await
    }

    pub(super) fn execution_permit_skip(&self, task: &Stopped) -> Result<(), TraceError> {
        if let Some(custody) = self.ptracer_waits.execution.get() {
            custody.permit_skip(task)?;
        }
        Ok(())
    }

    pub(super) fn execution_skipped(&self, wait: &Wait) -> Result<(), TraceError> {
        if let Some(custody) = self.ptracer_waits.execution.get() {
            match wait {
                Wait::Stopped(task, event) => custody.skipped(task, event)?,
                Wait::Exited(..) => return Err(custody.refuse(Refusal::IdentityChanged)),
            }
        }
        Ok(())
    }

    pub(super) async fn execution_terminal(&self) {
        if let Some(custody) = self.ptracer_waits.compute_syscall.get() {
            while let Err(error) = custody.recover_for_terminal() {
                self.fatal_session()
                    .retry_after(anyhow::Error::new(error).into())
                    .await;
            }
        }
        if let Some(custody) = self.ptracer_waits.execution.get() {
            while let Err(error) = custody.recover_for_terminal() {
                self.fatal_session().retry_after(error.into()).await;
            }
        }
    }
}
