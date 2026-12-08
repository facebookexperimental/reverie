/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Opt-in control at the boundary between application execution and handling
//! an intercepted event. This is local execution custody, not an assertion
//! that another task, the kernel, or an external process cannot change memory.
//! The read-only receipt limits the capabilities supplied by this API. It is
//! not a sandbox for Tool code: separate raw host capabilities can still write
//! registers or memory, and an execution interlock does not prevent those writes.

use async_trait::async_trait;

use crate::Error;
use crate::Pid;

/// The operation that returning from an execution-boundary callback permits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecutionBoundaryKind {
    /// The thread-start callback completed, before the first application
    /// continuation. Backend initialization is not application computation.
    ReadyAfterStart,
    /// An intercepted syscall's handling and return installation completed.
    /// No deferred native call or signal delivery is included in this grant.
    ReadyAfterSyscall,
    /// Application execution reached a syscall-entry stop. Its handler and
    /// backend repairs have not been dispatched. This does not cover an
    /// instruction or native operation the backend did not intercept.
    ArrivedAtSyscall,
}

/// A read-only view of the backend's retained stopped generation.
///
/// The view is borrowed only for the callback. It cannot resume, inject, wait,
/// write registers or memory, or mint execution authority. Its sequence is a
/// local boundary identity, not a scheduling priority or a guest-visible ID.
/// Returning from the callback does not preserve the view's stoppedness.
///
/// A backend must retain the real stop independently of the callback, check
/// the original execution owner, and revalidate the generation after the
/// callback. A consumer must not treat these local facts as whole-run custody
/// or as absence of kernel/background writers. A fatal transition can still
/// supersede a ptrace stop without an ordinary resume request.
pub trait ExecutionBoundary: Send + Sync {
    /// Physical thread identity of this retained generation.
    fn tid(&self) -> Pid;

    /// Physical process identity at this boundary.
    fn pid(&self) -> Pid;

    /// Monotonically increasing local boundary number for this registration.
    /// Repeated stops of the same kind receive different numbers.
    fn sequence(&self) -> u64;

    /// The one continuation which callback completion can authorize.
    fn kind(&self) -> ExecutionBoundaryKind;

    /// The backend's thread-local clock at the captured stop, in the same
    /// implementation-specific units as [`crate::Guest::read_clock`]. This is
    /// neither elapsed host time nor a claim of exact timer-target delivery.
    fn clock_ticks(&self) -> u64;

    /// Revalidate the retained owner and stopped generation without progress.
    /// A refusal does not open execution custody or fabricate a replacement.
    fn check_current(&self) -> Result<(), ExecutionBoundaryRefusal>;
}

/// A Tool-supplied asynchronous observer of a real execution boundary.
///
/// Install through [`crate::Guest::install_execution_observer`]. The callback
/// has the global state and immutable local state, but no mutable Guest or
/// native execution capability. It may coordinate with other callbacks while
/// the backend retains this stop. Returning `Ok(())` authorizes exactly the
/// continuation named by the boundary, not any other execution request.
/// Cancellation and errors must retain a named failed owner until cleanup;
/// dropping a callback is never permission to resume.
#[async_trait]
pub trait ExecutionBoundaryObserver<G: Sync, S: Sync>: Send + Sync {
    /// Inspect or wait at this boundary. The backend calls this outside every
    /// registry, request-gate and wait-status lock.
    async fn observe(
        &self,
        global: &G,
        state: &S,
        boundary: &dyn ExecutionBoundary,
    ) -> Result<(), Error>;
}

/// A named refusal of execution-boundary control, never a plausible guest errno.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ExecutionBoundaryRefusal {
    /// This backend has no implementation of this optional mechanism.
    #[error("execution-boundary-unsupported-backend")]
    UnsupportedBackend,
    /// A thread cannot replace an installed observer or its retained custody.
    #[error("execution-boundary-already-installed")]
    AlreadyInstalled,
    /// A requested backend continuation has no classification in this profile.
    #[error("execution-boundary-unclassified-continuation: {0}")]
    UnclassifiedContinuation(&'static str),
    /// A continuation was not authorized by this exact stopped boundary.
    #[error("execution-boundary-wrong-phase")]
    WrongPhase,
    /// The original owner, Event, exec epoch or boundary identity changed.
    #[error("execution-boundary-identity-changed")]
    IdentityChanged,
    /// A callback was cancelled without returning its continuation permission.
    #[error("execution-boundary-callback-abandoned")]
    CallbackAbandoned,
    /// A callback returned an error; the original error is retained by the run.
    #[error("execution-boundary-observer-refused")]
    ObserverRefused,
    /// A monotonically increasing boundary/issue identity cannot wrap.
    #[error("execution-boundary-identity-exhausted")]
    IdentityExhausted,
    /// A backend observation failed. The diagnostic is host-side only.
    #[error("execution-boundary-stop-unproved: {0}")]
    StopUnproved(String),
}

impl From<ExecutionBoundaryRefusal> for Error {
    fn from(error: ExecutionBoundaryRefusal) -> Self {
        anyhow::Error::new(error).into()
    }
}
