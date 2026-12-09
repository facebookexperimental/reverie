/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 * Licensed under the BSD-style license in the root LICENSE file.
 */

//! One-use original-entry handoff for the existing compute callback. This
//! installs no observer and makes no claim about pointed-to memory contents.

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::Weak;

use reverie::ComputeRegionSyscall;
use reverie::native_syscall::NativeSyscallAbi;
use reverie::native_syscall::NativeSyscallRequest;
use safeptrace::PtracerThreadGuard;
use safeptrace::ResumeInterlockDriver;
use safeptrace::ResumeInterlockRecoveryDriver;
use safeptrace::StoppedObservation;
use safeptrace::SyscallInfo as KernelSyscallInfo;
use safeptrace::SyscallInfoOp;

use super::super::*;

#[derive(Debug, thiserror::Error)]
pub(crate) enum Refusal {
    #[error("compute-region-seccomp-wrong-phase")]
    WrongPhase,
    #[error("compute-region-seccomp-identity-exhausted")]
    IdentityExhausted,
    #[error("compute-region-seccomp-stop-unproved: {0}")]
    StopUnproved(String),
    #[error("compute-region-seccomp-entry-unavailable")]
    EntryUnavailable,
    #[error("compute-region-seccomp-entry-changed")]
    EntryChanged,
    #[error("compute-region-seccomp-generation-changed")]
    GenerationChanged,
    #[error("compute-region-seccomp-decoder-changed")]
    DecoderChanged,
    #[error("compute-region-seccomp-handoff-missing")]
    Missing,
    #[error("compute-region-seccomp-callback-abandoned")]
    CallbackAbandoned,
    #[error("compute-region-seccomp-interlock: {0}")]
    Interlock(#[from] safeptrace::ResumeInterlockError),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Idle,
    Callback(u64),
    AwaitingEntry(u64),
    Aborted,
    Retired,
}

struct Pending {
    generation: TraceeGeneration,
    observation: Arc<StoppedObservation>,
    expected: KernelSyscallInfo,
    description: ComputeRegionSyscall,
    primary: Option<ResumeInterlockDriver>,
    recovery: ResumeInterlockRecoveryDriver,
}

struct State {
    sequence: u64,
    phase: Phase,
    pending: Option<Pending>,
}

/// The terminal owner retains both handles, outside cancellable Tool work.
/// No lock spans a Tool call, await, or failure publication.
pub(crate) struct ComputeSyscallCustody {
    state: Mutex<State>,
    session: Weak<FatalSession>,
    origin: BackendFailure,
}

fn unproved(error: impl std::fmt::Display) -> Refusal {
    Refusal::StopUnproved(error.to_string())
}

impl ComputeSyscallCustody {
    fn new(session: &Arc<FatalSession>, pid: Pid, tid: Pid) -> Self {
        Self {
            state: Mutex::new(State {
                sequence: 0,
                phase: Phase::Idle,
                pending: None,
            }),
            session: Arc::downgrade(session),
            origin: BackendFailure {
                pid,
                tid,
                phase: "ptrace compute syscall handoff",
            },
        }
    }

    fn refuse(&self, error: Refusal) -> TraceError {
        self.state.lock().unwrap().phase = Phase::Aborted;
        if let Some(session) = self.session.upgrade() {
            session.fail_at(self.origin, anyhow::Error::new(error).into());
        }
        Errno::ECANCELED.into()
    }

    pub(in crate::task) fn require_idle(&self) -> Result<(), TraceError> {
        let idle = {
            let state = self.state.lock().unwrap();
            state.phase == Phase::Idle && state.pending.is_none()
        };
        if idle {
            Ok(())
        } else {
            Err(self.refuse(Refusal::Missing))
        }
    }

    fn capture(
        self: &Arc<Self>,
        task: &Stopped,
        guard: &PtracerThreadGuard,
    ) -> Result<Callback, TraceError> {
        let result = (|| {
            let sequence = {
                let state = self.state.lock().unwrap();
                if state.phase != Phase::Idle || state.pending.is_some() {
                    return Err(Refusal::WrongPhase);
                }
                state
                    .sequence
                    .checked_add(1)
                    .ok_or(Refusal::IdentityExhausted)?
            };
            let expected = task.getsyscallinfo().map_err(unproved)?;
            let SyscallInfoOp::Seccomp {
                number, arguments, ..
            } = expected.operation
            else {
                return Err(Refusal::EntryUnavailable);
            };
            let description = ComputeRegionSyscall::from_backend(
                sequence,
                NativeSyscallRequest {
                    abi: NativeSyscallAbi::Linux {
                        audit_arch: expected.architecture,
                    },
                    number,
                    args: arguments,
                },
                expected.instruction_pointer,
                expected.stack_pointer,
            );
            let observation = Arc::new(task.observation());
            // The run loop consumed the wait reservation before this call.
            // Acquisition holds no custody mutex and cannot await Tool code.
            let (primary, recovery) = task.inhibit_resume_with_guard(guard)?;
            {
                let mut state = self.state.lock().unwrap();
                state.sequence = sequence;
                state.phase = Phase::Callback(sequence);
                state.pending = Some(Pending {
                    generation: task.generation(),
                    observation: observation.clone(),
                    expected,
                    description,
                    primary: Some(primary),
                    recovery,
                });
            }
            // A failure from here retains recovery for terminal cleanup.
            execution_boundary::check_observation(&observation).map_err(unproved)?;
            Ok(Callback {
                custody: self.clone(),
                description,
                settled: false,
            })
        })();
        result.map_err(|error| self.refuse(error))
    }

    /// Validate the same still-owned entry before any backend/Tool effect.
    /// The fresh kernel reply is required even if cached registers agree.
    fn consume(&self, task: &Stopped) -> Result<(), TraceError> {
        let result = (|| {
            let captured = {
                let state = self.state.lock().unwrap();
                match state.phase {
                    Phase::Idle if state.pending.is_none() => return Ok(()),
                    Phase::AwaitingEntry(sequence) => {
                        let pending = state.pending.as_ref().ok_or(Refusal::Missing)?;
                        if pending.description.boundary() != sequence {
                            return Err(Refusal::Missing);
                        }
                        (
                            sequence,
                            pending.generation.clone(),
                            pending.observation.clone(),
                            pending.expected,
                        )
                    }
                    _ => return Err(Refusal::WrongPhase),
                }
            };
            let (sequence, generation, observation, expected) = captured;
            if task.generation() != generation
                || !observation.same_generation(&task.terminal_cleanup())
            {
                return Err(Refusal::GenerationChanged);
            }
            execution_boundary::check_observation(&observation).map_err(unproved)?;
            let current = task.getsyscallinfo().map_err(unproved)?;
            if current.architecture != expected.architecture
                || current.instruction_pointer != expected.instruction_pointer
                || current.stack_pointer != expected.stack_pointer
                || current.operation != expected.operation
            {
                return Err(Refusal::EntryChanged);
            }
            let SyscallInfoOp::Seccomp {
                number, arguments, ..
            } = current.operation
            else {
                return Err(Refusal::EntryUnavailable);
            };
            // The legacy decoder reads a register cache. Raw Tool ptrace
            // writes need not invalidate it; reject disagreement rather than
            // dispatch a different cached call or restore stale registers.
            let regs = task.getregs().map_err(unproved)?;
            let args = regs.args();
            if regs.orig_syscall() != number
                || [args.0, args.1, args.2, args.3, args.4, args.5] != arguments
                || regs.ip() != current.instruction_pointer
                || regs.stack_ptr() != current.stack_pointer
                || Sysno::new(number as i32 as usize).is_some_and(|nr| nr as u64 != number)
            {
                return Err(Refusal::DecoderChanged);
            }
            let mut state = self.state.lock().unwrap();
            if state.phase != Phase::AwaitingEntry(sequence) {
                return Err(Refusal::WrongPhase);
            }
            let pending = state.pending.as_mut().ok_or(Refusal::Missing)?;
            let primary = pending.primary.as_mut().ok_or(Refusal::Missing)?;
            primary.release()?;
            state.pending = None;
            state.phase = Phase::Idle;
            Ok(())
        })();
        result.map_err(|error| self.refuse(error))
    }

    /// Called only after the cancellable callback/dispatcher was dropped.
    /// Invalidate its handoff before releasing; retain a failed recovery.
    pub(crate) fn recover_for_terminal(&self) -> Result<(), Refusal> {
        let mut state = self.state.lock().unwrap();
        state.phase = Phase::Retired;
        if let Some(pending) = state.pending.as_mut() {
            pending.primary = None;
            pending.recovery.release()?;
        }
        state.pending = None;
        Ok(())
    }
}

pub(in crate::task) struct Callback {
    custody: Arc<ComputeSyscallCustody>,
    description: ComputeRegionSyscall,
    settled: bool,
}

impl Callback {
    pub(in crate::task) fn description(&self) -> ComputeRegionSyscall {
        self.description
    }

    pub(in crate::task) fn finish(&mut self) -> Result<(), TraceError> {
        let result = (|| {
            let mut state = self.custody.state.lock().unwrap();
            if state.phase != Phase::Callback(self.description.boundary()) {
                return Err(Refusal::WrongPhase);
            }
            if state.pending.as_ref().map(|pending| pending.description) != Some(self.description) {
                return Err(Refusal::Missing);
            }
            state.phase = Phase::AwaitingEntry(self.description.boundary());
            self.settled = true;
            Ok(())
        })();
        result.map_err(|error| self.custody.refuse(error))
    }
}

impl Drop for Callback {
    fn drop(&mut self) {
        if !self.settled {
            self.custody.refuse(Refusal::CallbackAbandoned);
        }
    }
}

impl<L: Tool + 'static> TracedTask<L> {
    pub(in crate::task) fn capture_compute_seccomp(
        &self,
        task: &Stopped,
    ) -> Result<Callback, TraceError> {
        if self.execution_observer.is_some() {
            return Err(self.input_failure("compute-region-seccomp-observer-conflict"));
        }
        let custody = self.ptracer_waits.compute_syscall.get_or_init(|| {
            Arc::new(ComputeSyscallCustody::new(
                &self.fatal_session(),
                self.pid(),
                self.tid(),
            ))
        });
        let guard = self
            .ptracer_waits
            .execution_guard()
            .map_err(|error| custody.refuse(unproved(error)))?;
        custody.capture(task, &guard)
    }

    pub(in crate::task) fn consume_compute_seccomp(
        &self,
        task: &Stopped,
    ) -> Result<(), TraceError> {
        if let Some(custody) = self.ptracer_waits.compute_syscall.get() {
            custody.consume(task)?;
        }
        Ok(())
    }
}
