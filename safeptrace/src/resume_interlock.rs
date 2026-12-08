/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Execution inhibition for one authenticated, authoritative notifier Event.

use super::*;

const ACTIVE: u8 = 0;
const ABANDONED: u8 = 1;
const RELEASED: u8 = 2;

/// Diagnostic state of one explicit execution interlock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResumeInterlockState {
    /// The original handle is live and execution is inhibited.
    Active,
    /// The primary handle was dropped. Execution is still inhibited.
    Abandoned,
    /// An explicit release ended this exact record's inhibition.
    Released,
    /// The Event's reaping gate closed. This is neither a new stopped
    /// capability nor acknowledgment that the final wait or worker completed.
    Retired,
}

/// Refusal to acquire or explicitly release an execution interlock.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ResumeInterlockError {
    /// Acquisition requires an explicit original-ptracer token.
    #[error("resume-interlock-unsupported-token")]
    UnsupportedToken,
    /// The token has no matching authoritative registered Event.
    #[error("resume-interlock-unregistered")]
    Unregistered,
    /// This Event already has an active or abandoned interlock.
    #[error("resume-interlock-already-held")]
    AlreadyHeld,
    /// This Event's terminal gate already closed.
    #[error("resume-interlock-retired")]
    Retired,
    /// The caller is not the original authenticated ptracer.
    #[error("resume-interlock-wrong-owner")]
    WrongOwner,
    /// The retained Event or exact hold record no longer matches.
    #[error("resume-interlock-identity-changed")]
    IdentityChanged,
    /// GETSIGINFO did not establish a current stop; preserves its errno.
    #[error("resume-interlock-stop-unproved: {0}")]
    NotStopped(Errno),
    /// A prerequisite identity observation failed; no new hold was installed.
    #[error("resume-interlock-observation-failed: {0}")]
    Observation(Errno),
    /// This handle's exact record was explicitly released already.
    #[error("resume-interlock-already-released")]
    AlreadyReleased,
}

#[derive(Debug)]
pub(super) struct ResumeInterlockRecord {
    state: AtomicU8,
}

/// The existing numeric-request gate also orders interlock changes. Changing
/// `reaping` must preserve `interlock`, including a failed consuming wait's
/// rollback: neither retirement nor a wait retry releases execution custody.
#[derive(Debug, Default)]
pub(super) struct ExecutionGate {
    pub(super) reaping: bool,
    pub(super) interlock: Option<Arc<ResumeInterlockRecord>>,
}

#[derive(Debug)]
struct InterlockOwner {
    event: EventHandle,
    generation: Arc<Event>,
    record: Arc<ResumeInterlockRecord>,
    owner: Arc<LegacyWaitOwner>,
    // Release belongs to the original ptracer, even on native-pidfd hosts.
    local: PhantomData<Rc<()>>,
}

impl InterlockOwner {
    fn state(&self) -> ResumeInterlockState {
        let state = self.record.state.load(Ordering::Acquire);
        if state == RELEASED {
            ResumeInterlockState::Released
        } else if self.generation.terminal_reaping.read().reaping {
            ResumeInterlockState::Retired
        } else if state == ABANDONED {
            ResumeInterlockState::Abandoned
        } else {
            ResumeInterlockState::Active
        }
    }

    fn release(&mut self) -> Result<(), ResumeInterlockError> {
        if !self
            .owner
            .is_current()
            .map_err(ResumeInterlockError::Observation)?
        {
            return Err(ResumeInterlockError::WrongOwner);
        }
        let mut gate = self.generation.terminal_reaping.write();
        if !Arc::ptr_eq(self.event.event(), &self.generation) {
            return Err(ResumeInterlockError::IdentityChanged);
        }
        if self.record.state.load(Ordering::Acquire) == RELEASED {
            return Err(ResumeInterlockError::AlreadyReleased);
        }
        if !gate
            .interlock
            .as_ref()
            .is_some_and(|record| Arc::ptr_eq(record, &self.record))
        {
            return Err(ResumeInterlockError::IdentityChanged);
        }
        gate.interlock = None;
        self.record.state.store(RELEASED, Ordering::Release);
        Ok(())
    }
}

/// Inhibits execution-control requests through one retained authoritative Event.
///
/// Dropping this handle records abandonment and leaves inhibition active. Keep
/// the separately returned recovery capability outside cancellable work. A
/// successful explicit release ends only this inhibition; it never resumes,
/// detaches, or manufactures a stopped capability.
///
/// This does not freeze a physical stop, registers, memory, or kernel effects.
/// Fatal signals and cross-thread lifecycle changes can supersede a stop while
/// the interlock remains active. Only requests resolving to this Event are
/// covered: raw ptrace, bulk wait/reap and unbound constructor fallbacks are
/// outside the contract. A refused transition may flush dirty cached registers.
#[derive(Debug)]
#[must_use = "retain recovery before cancellable work; drop leaves execution inhibited"]
pub struct ResumeInterlock {
    owner: InterlockOwner,
}

impl ResumeInterlock {
    /// Observe control-custody state, without asserting physical stoppedness.
    pub fn state(&self) -> ResumeInterlockState {
        self.owner.state()
    }

    /// Explicitly release this exact record. A refusal retains this capability.
    pub fn release(&mut self) -> Result<(), ResumeInterlockError> {
        self.owner.release()
    }
}

impl Drop for ResumeInterlock {
    fn drop(&mut self) {
        let _ = self.owner.record.state.compare_exchange(
            ACTIVE,
            ABANDONED,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }
}

/// Original-ptracer recovery for an active or abandoned interlock. This handle
/// is not cloneable; dropping it never opens the gate. A controller must retain
/// it until it explicitly releases the interlock or observes actual retirement.
#[derive(Debug)]
#[must_use = "retain until explicit release or actual retirement"]
pub struct ResumeInterlockRecovery {
    owner: InterlockOwner,
}

impl ResumeInterlockRecovery {
    /// Observe control-custody state, without asserting physical stoppedness.
    pub fn state(&self) -> ResumeInterlockState {
        self.owner.state()
    }

    /// End inhibition after the controller has invalidated its prior proof.
    /// This does not assert that the original physical stop still exists.
    pub fn release(&mut self) -> Result<(), ResumeInterlockError> {
        self.owner.release()
    }
}

pub(super) fn acquire(
    pid: Pid,
    token: &TraceeToken,
) -> Result<(ResumeInterlock, ResumeInterlockRecovery), ResumeInterlockError> {
    if token.policy != WaitPolicy::PtracerThread {
        return Err(ResumeInterlockError::UnsupportedToken);
    }
    let owner = token
        .ptracer_owner
        .as_ref()
        .ok_or(ResumeInterlockError::WrongOwner)?;
    if !owner
        .is_current()
        .map_err(ResumeInterlockError::Observation)?
    {
        return Err(ResumeInterlockError::WrongOwner);
    }
    if let Some(error) = token.event().initial_capture_error() {
        return Err(ResumeInterlockError::Observation(error));
    }
    let event = token.event().resolved_handle();
    let generation = Arc::clone(event.event());
    // Match the registry's existing lock order: registry before request gate.
    // No worker is registered and no numeric identity is recaptured here.
    let registered = NOTIFIER.pids.lock();
    let occupied = registered
        .get(&pid)
        .ok_or(ResumeInterlockError::Unregistered)?;
    if !Arc::ptr_eq(occupied.handle.event(), &generation) {
        return Err(ResumeInterlockError::IdentityChanged);
    }
    let mut gate = generation.terminal_reaping.write();
    if !Arc::ptr_eq(token.event().event(), &generation) {
        return Err(ResumeInterlockError::IdentityChanged);
    }
    if gate.reaping {
        return Err(ResumeInterlockError::Retired);
    }
    if gate.interlock.is_some() {
        return Err(ResumeInterlockError::AlreadyHeld);
    }
    let identity = event.identity().ok_or(ResumeInterlockError::Unregistered)?;
    if identity.pid != pid {
        return Err(ResumeInterlockError::IdentityChanged);
    }
    event
        .check_numeric_target_lifetime(owner)
        .map_err(ResumeInterlockError::Observation)?;
    if identity
        .current_tracer_pid()
        .map_err(ResumeInterlockError::Observation)?
        != owner.tid
    {
        return Err(ResumeInterlockError::WrongOwner);
    }
    // Do not recurse into on_held_tid while its gate is held exclusively.
    nix::sys::ptrace::getsiginfo(pid.into())
        .map_err(|error| ResumeInterlockError::NotStopped(Errno::new(error as i32)))?;
    let record = Arc::new(ResumeInterlockRecord {
        state: AtomicU8::new(ACTIVE),
    });
    gate.interlock = Some(Arc::clone(&record));
    drop(gate);
    drop(registered);
    let make_owner = || InterlockOwner {
        event: event.clone(),
        generation: Arc::clone(&generation),
        record: Arc::clone(&record),
        owner: Arc::clone(owner),
        local: PhantomData,
    };
    Ok((
        ResumeInterlock {
            owner: make_owner(),
        },
        ResumeInterlockRecovery {
            owner: make_owner(),
        },
    ))
}
