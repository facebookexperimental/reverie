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

    /// Retain every task owner currently held by this backend run and reread
    /// its memory map. The backend enumerates the owners; the caller cannot
    /// choose a subset. An owner outside an execution-boundary callback,
    /// including an initializing or retiring child, makes capture refuse.
    ///
    /// This covers retained backend owners only. Untraced children, imported
    /// asynchronous work, external writers and raw Tool capabilities remain
    /// unproved. It does not establish that every task executing on the Tool's
    /// behalf belongs to this inventory, or grant concurrent execution. Maps
    /// may still change through those routes or a fatal kernel transition.
    ///
    /// While the snapshot exists, another member cannot complete its callback
    /// or obtain a continuation: trying to finish a pinned callback fails the
    /// run. Explicit release removes only that additional restriction; each
    /// original callback still owns its local stop. Dropping a snapshot without
    /// release fails the run and retains terminal recovery.
    /// Failure after reserving a collection also fails the run, including a
    /// partial capture; it is not permission to retry or release captured peers.
    /// Unsupported capture, an already-held collection or checked collection
    /// identity exhaustion can refuse without failing the run or making a new
    /// reservation. This strict operation first revalidates its initiating
    /// receipt; that initial error returns without publishing a run failure.
    /// Detected invariant failures after that prefix fail the run even before
    /// reservation.
    ///
    /// This strict operation fails the run when an owner is not ready, even
    /// before any pin is installed. Do not use it to poll readiness; use
    /// [`Self::try_capture_retained_tasks`] to distinguish a not-ready inventory
    /// from a successful live capture without aborting for host arrival order.
    ///
    /// Capture failure, release failure and abandonment can synchronously call
    /// [`crate::GlobalTool::report_backend_failure`]. Do not hold a lock that
    /// this callback may acquire when capturing, releasing or dropping a capture.
    /// Call capture on the callback's execution thread; sharing the read-only
    /// receipt does not transfer the backend's execution-owner thread identity.
    fn capture_retained_tasks(
        &self,
    ) -> Result<Box<dyn RetainedTaskSnapshot + '_>, ExecutionBoundaryRefusal> {
        Err(ExecutionBoundaryRefusal::UnsupportedBackend)
    }

    /// Attempt the same checked capture without failing the run merely because
    /// retained owners have not all reached a capturable state.
    ///
    /// [`RetainedTaskCaptureAttempt::NotReady`] changes no custody, collection
    /// sequence or reservation, installs no pins and publishes no run failure.
    /// It grants no continuation or admission authority. The backend derives
    /// readiness from its own owners and native-work records, not caller facts.
    /// A successful result carries the same live capture and limitations as
    /// [`Self::capture_retained_tasks`], not a copied readiness assertion.
    /// After refusing an already-active collection, preflight inspects every
    /// available retained custody. Fatal corruption takes precedence over a
    /// held collection and ordinary unreadiness, independent of inspection
    /// order. Pending reasons use a fixed diagnostic priority; they are not
    /// task priorities or execution permission.
    ///
    /// Not-ready reasons are observations, not scheduling order or a promise
    /// that waiting will make progress. Coordinate actual owner transitions;
    /// do not busy-poll or turn the number of attempts into guest-visible state.
    /// Detected owner/stop invariant failures are not not-ready results: they
    /// fail the run even before pinning and retain terminal recovery. Unsupported
    /// capture, an already-held collection and checked collection identity
    /// exhaustion refuse without failing the run or reserving a new collection.
    /// Failure after pinning also fails the run. Failure publication can
    /// synchronously reenter [`crate::GlobalTool::report_backend_failure`]. Hold
    /// no lock that callback may acquire, including when dropping a capture.
    fn try_capture_retained_tasks(
        &self,
    ) -> Result<RetainedTaskCaptureAttempt<'_>, ExecutionBoundaryRefusal> {
        Err(ExecutionBoundaryRefusal::UnsupportedBackend)
    }
}

/// Why an attempt cannot yet capture the backend's complete retained inventory.
/// These reasons convey no execution permission or physical-membership proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RetainedTaskPendingReason {
    /// Registration, initialization or retirement has not produced matching
    /// complete retained-owner inventories.
    OwnerInTransition,
    /// An owner has no installed observer or is outside its held callback,
    /// including a normally retired owner still retained during its exit hook.
    OwnerNotHeld,
    /// A retained native operation is not affirmatively closed and complete.
    NativeWorkUnsettled,
    /// Retained vfork ownership still excludes capture. This can last until
    /// final child retirement, including after a successful exec.
    RetainedVforkChild,
}

/// Either an observation without custody changes, or an actual live capture.
#[non_exhaustive]
pub enum RetainedTaskCaptureAttempt<'a> {
    /// No pin, reservation, sequence or execution grant was changed.
    NotReady(RetainedTaskPendingReason),
    /// Every member is pinned and checked under the snapshot's existing
    /// contract. Dropping this value without release fails the run.
    Captured(Box<dyn RetainedTaskSnapshot + 'a>),
}

/// Read-only facts copied from one retained backend generation. Copying these
/// facts preserves no custody. Only their enclosing live snapshot does that.
#[derive(Clone, Debug)]
pub struct RetainedTaskFacts {
    /// Physical thread identity of this retained generation.
    pub tid: Pid,
    /// Physical process identity at its held boundary.
    pub pid: Pid,
    /// The member's local boundary identity, distinct from collection identity.
    pub boundary_sequence: u64,
    /// The continuation its original callback will authorize after release.
    pub kind: ExecutionBoundaryKind,
    /// Counter captured at that boundary, in the backend's clock units.
    pub clock_ticks: u64,
    /// Reread through the backend's retained task identity during this capture.
    /// Complete map syntax does not prove absence of untraced or external writers.
    pub memory_map: crate::MemoryMap,
}

/// A live capture of all retained task owners, with no resume capability.
///
/// Its sequence identifies this collection within its backend run, not a guest
/// identity or scheduling priority. Two collections get distinct identities
/// even if no task ran between them. Neither the sequence nor copied facts can
/// reconstruct or restamp the physical custody.
///
/// Dropping without release fails the run and may synchronously invoke
/// [`crate::GlobalTool::report_backend_failure`]. No lock needed by that callback
/// may be held when this value is dropped, including during error unwinding.
pub trait RetainedTaskSnapshot: Send + Sync {
    /// Checked, monotonically increasing collection identity within this run.
    fn sequence(&self) -> u64;
    /// Every retained task, in backend registration order, which can depend
    /// on host timing. Lock acquisition order does not change this order. Physical
    /// IDs and map identities also depend on the host. A Tool requiring
    /// reproducible decisions must translate those facts and canonicalize by
    /// its own stable identities before any guest-visible use; sorting by a
    /// physical TID does not make the order reproducible.
    fn members(&self) -> &[RetainedTaskFacts];
    /// Recheck membership, held callbacks and their original stopped generations.
    /// This does not rule out a later fatal transition or an external writer.
    fn check_current(&self) -> Result<(), ExecutionBoundaryRefusal>;
    /// Consume this capture, retaining every member's original local stop.
    /// No callback completes and no task resumes as a result of this operation.
    /// Failure fails the run and can synchronously invoke
    /// [`crate::GlobalTool::report_backend_failure`]; hold no lock it may acquire.
    fn release(self: Box<Self>) -> Result<(), ExecutionBoundaryRefusal>;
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
    /// The run already retains a capture which has not been released.
    #[error("execution-snapshot-already-held")]
    SnapshotAlreadyHeld,
    /// At least one retained owner lacks an authenticated held callback.
    #[error("execution-snapshot-member-not-held")]
    SnapshotMemberNotHeld,
    /// The backend's retained membership changed during this capture.
    #[error("execution-snapshot-membership-changed")]
    SnapshotMembershipChanged,
    /// A callback tried to release custody while a capture still retained it.
    #[error("execution-snapshot-still-held")]
    SnapshotStillHeld,
    /// Dropping the capture is not permission to release any member.
    #[error("execution-snapshot-abandoned")]
    SnapshotAbandoned,
    /// Known native work remains. An empty ledger alone proves no completeness.
    #[error("execution-snapshot-native-work-unsettled")]
    SnapshotNativeWorkUnsettled,
}

impl From<ExecutionBoundaryRefusal> for Error {
    fn from(error: ExecutionBoundaryRefusal) -> Self {
        anyhow::Error::new(error).into()
    }
}
