/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 * Licensed under the BSD-style license in the root LICENSE file.
 */

//! A capture of retained backend owners, not a complete physical-run census.
//! No caller supplies membership, generations, map facts or collection IDs.
//! Unknown untraced tasks and native/external history remain outside this proof.

use reverie::RetainedTaskFacts;
use reverie::RetainedTaskPendingReason as PendingReason;
use reverie::RetainedTaskSnapshot;

use super::*;

#[cfg(test)]
mod tests;

#[derive(Default)]
pub(crate) struct SnapshotRegistry {
    sequence: u64,
    active: Option<u64>,
}

impl SnapshotRegistry {
    fn next_sequence(&self) -> Result<u64, CaptureError> {
        if self.active.is_some() {
            return Err(CaptureError::Nonfatal(Refusal::SnapshotAlreadyHeld));
        }
        self.sequence
            .checked_add(1)
            .ok_or(CaptureError::Nonfatal(Refusal::IdentityExhausted))
    }
}

// Fatality belongs to this operation, not to the public refusal variant:
// boundary identity exhaustion elsewhere can be fatal, collection exhaustion
// here does not invalidate existing custody.
#[derive(Debug, Eq, PartialEq)]
enum CaptureError {
    Fatal(Refusal),
    Nonfatal(Refusal),
}

impl CaptureError {
    fn into_refusal(self, publish: impl FnOnce(&Refusal)) -> Refusal {
        match self {
            Self::Fatal(reason) => {
                publish(&reason);
                reason
            }
            Self::Nonfatal(reason) => reason,
        }
    }
}

// Declaration order is the fixed diagnostic priority, independent of owner
// registration and custody addresses. No value here grants execution.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Pending {
    NativeWorkUnsettled,
    OwnerNotHeld,
    RetainedVforkChild,
    OwnerInTransition,
}

impl From<Pending> for PendingReason {
    fn from(reason: Pending) -> Self {
        match reason {
            Pending::NativeWorkUnsettled => Self::NativeWorkUnsettled,
            Pending::OwnerNotHeld => Self::OwnerNotHeld,
            Pending::RetainedVforkChild => Self::RetainedVforkChild,
            Pending::OwnerInTransition => Self::OwnerInTransition,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Fault {
    MemberNotHeld,
    IdentityChanged,
}

#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
enum Outcome {
    #[default]
    Ready,
    Pending(Pending),
    AlreadyHeld,
    Fatal(Fault),
}

impl Outcome {
    fn include(&mut self, other: Self) {
        *self = (*self).max(other);
    }

    fn resolve(self) -> Result<Option<PendingReason>, CaptureError> {
        match self {
            Self::Ready => Ok(None),
            Self::Pending(reason) => Ok(Some(reason.into())),
            Self::AlreadyHeld => Err(CaptureError::Nonfatal(Refusal::SnapshotAlreadyHeld)),
            Self::Fatal(fault) => Err(CaptureError::Fatal(match fault {
                Fault::MemberNotHeld => Refusal::SnapshotMemberNotHeld,
                Fault::IdentityChanged => Refusal::IdentityChanged,
            })),
        }
    }
}

struct Member {
    owner: Arc<FatalTaskStop>,
    custody: Arc<ExecutionCustody>,
    boundary: Arc<BoundaryObservation>,
    directory: Arc<FatalGroup>,
}

struct Candidate {
    owner: Arc<FatalTaskStop>,
    custody: Arc<ExecutionCustody>,
    // An unavailable directory prevents capture but must not hide a corrupt
    // custody in this or another retained owner during preflight.
    directory: Option<Arc<FatalGroup>>,
}

pub(super) enum Attempt {
    NotReady(PendingReason),
    Captured(Snapshot),
}

fn pending_refusal(reason: PendingReason) -> Refusal {
    match reason {
        PendingReason::NativeWorkUnsettled => Refusal::SnapshotNativeWorkUnsettled,
        PendingReason::OwnerInTransition
        | PendingReason::OwnerNotHeld
        | PendingReason::RetainedVforkChild => Refusal::SnapshotMemberNotHeld,
        // Future readiness reasons still cannot authorize strict capture.
        _ => Refusal::SnapshotMemberNotHeld,
    }
}

pub(super) struct Snapshot {
    session: Arc<FatalSession>,
    initiator: Arc<ExecutionCustody>,
    sequence: u64,
    members: Vec<Member>,
    facts: Vec<RetainedTaskFacts>,
    settled: bool,
}

impl FatalSession {
    fn snapshot_registry(&self) -> &Mutex<SnapshotRegistry> {
        self.execution_snapshots
            .get_or_init(|| Mutex::new(SnapshotRegistry::default()))
    }

    fn inspect_snapshot_owners(&self) -> (Vec<Arc<FatalTaskStop>>, Outcome) {
        let tree = self.tree.lock().unwrap();
        let mut outcome = Outcome::Ready;
        if tree.killing || tree.cleanup_refusal.is_some() {
            outcome.include(Outcome::Fatal(Fault::MemberNotHeld));
        }
        if tree.tasks.is_empty()
            || !tree.newborns.is_empty()
            || !tree.unconfirmed_newborns.is_empty()
        {
            outcome.include(Outcome::Pending(Pending::OwnerInTransition));
        }
        if !tree.vfork_children.is_empty() {
            outcome.include(Outcome::Pending(Pending::RetainedVforkChild));
        }
        (tree.tasks.clone(), outcome)
    }

    fn snapshot_owners(&self) -> Result<Vec<Arc<FatalTaskStop>>, Refusal> {
        let (owners, outcome) = self.inspect_snapshot_owners();
        match outcome
            .resolve()
            .map_err(|error| error.into_refusal(|_| {}))?
        {
            None => Ok(owners),
            Some(reason) => Err(pending_refusal(reason)),
        }
    }
}

pub(super) fn capture(receipt: &Receipt) -> Result<Snapshot, Refusal> {
    // Preserve strict capture's original prefix: an invalid initiating receipt
    // returns its error without publishing a failure at this call site.
    receipt.check_current()?;
    match try_capture_checked(receipt).map_err(|error| publish_error(receipt, error)) {
        Ok(Attempt::Captured(snapshot)) => Ok(snapshot),
        Ok(Attempt::NotReady(reason)) => {
            let error = pending_refusal(reason);
            receipt.custody.refuse(error.clone());
            Err(error)
        }
        Err(error) => Err(error),
    }
}

pub(super) fn try_capture(receipt: &Receipt) -> Result<Attempt, Refusal> {
    receipt
        .check_current()
        .map_err(CaptureError::Fatal)
        .and_then(|()| try_capture_checked(receipt))
        .map_err(|error| publish_error(receipt, error))
}

fn publish_error(receipt: &Receipt, error: CaptureError) -> Refusal {
    // All preflight locals/guards have dropped. Failure after pinning was
    // already published by Snapshot::fail and must not be published twice.
    error.into_refusal(|reason| {
        if receipt
            .custody
            .session
            .upgrade()
            .is_some_and(|session| !session.is_failed())
        {
            receipt.custody.refuse(reason.clone());
        }
    })
}

fn try_capture_checked(receipt: &Receipt) -> Result<Attempt, CaptureError> {
    let session = receipt
        .custody
        .session
        .upgrade()
        .ok_or(CaptureError::Fatal(Refusal::IdentityChanged))?;
    debug_assert_eq!(session.ptracer_thread, Some(std::thread::current().id()));
    if session.is_failed() {
        return Err(CaptureError::Fatal(Refusal::IdentityChanged));
    }
    // Read an existing registry without creating one on a not-ready attempt.
    if session
        .execution_snapshots
        .get()
        .is_some_and(|registry| registry.lock().unwrap().active.is_some())
    {
        return Err(CaptureError::Nonfatal(Refusal::SnapshotAlreadyHeld));
    }
    let (candidates, mut outcome) = preflight_members(&session, &receipt.custody);
    // Inventory unreadiness must not hide a corrupt installed custody. All
    // inspectable owners contribute, even those without a retained directory.
    {
        let states = lock_candidates(&candidates);
        outcome.include(preflight_states(states.iter().map(|state| &**state)));
    }
    // No native-ledger lock nests under custody or inventory locks.
    if !session.snapshot_native_work_quiescent() {
        outcome.include(Outcome::Pending(Pending::NativeWorkUnsettled));
    }
    if let Some(reason) = outcome.resolve()? {
        return Ok(Attempt::NotReady(reason));
    }
    let mut members = Vec::with_capacity(candidates.len());
    let facts = Vec::with_capacity(candidates.len());
    let sequence = {
        let mut states = lock_candidates(&candidates);
        if let Some(reason) = preflight_states(states.iter().map(|state| &**state)).resolve()? {
            return Ok(Attempt::NotReady(reason));
        }
        let mut registry = session.snapshot_registry().lock().unwrap();
        let sequence = registry.next_sequence()?;
        // The guards are mapped back to registration order after acquiring
        // every distinct lock in address order. Never zip unlike orders.
        for (candidate, state) in candidates.iter().zip(states.iter_mut()) {
            let boundary = state.observed.as_ref().unwrap().clone();
            state.snapshot = Some(sequence);
            members.push(Member {
                owner: candidate.owner.clone(),
                custody: candidate.custody.clone(),
                boundary,
                directory: candidate.directory.as_ref().unwrap().clone(),
            });
        }
        registry.sequence = sequence;
        registry.active = Some(sequence);
        sequence
    };
    // No lock spans procfs, ptrace or synchronous Tool failure publication.
    // From the pin/reservation commit onward, failure still aborts the run.
    // Pins remain with the original terminal owners, never as permission.
    let mut snapshot = Snapshot {
        session,
        initiator: receipt.custody.clone(),
        sequence,
        members,
        facts,
        settled: false,
    };
    if let Err(error) = snapshot.collect() {
        snapshot.fail(&error);
        return Err(CaptureError::Fatal(error));
    }
    Ok(Attempt::Captured(snapshot))
}

fn preflight_members(
    session: &Arc<FatalSession>,
    initiator: &Arc<ExecutionCustody>,
) -> (Vec<Candidate>, Outcome) {
    let (owners, mut outcome) = session.inspect_snapshot_owners();
    let directories = {
        let groups = session.groups.lock().unwrap();
        // Registration/retirement gaps prevent capture, but do not prevent
        // inspection of already retained owners for independent corruption.
        if groups.len() != owners.len()
            || groups.iter().any(|group| {
                owners
                    .iter()
                    .filter(|owner| owner.terminal.same_generation(&group.terminal))
                    .count()
                    != 1
            })
        {
            outcome.include(Outcome::Pending(Pending::OwnerInTransition));
        }
        owners
            .iter()
            .map(|owner| {
                groups
                    .iter()
                    .find(|group| group.terminal.same_generation(&owner.terminal))
                    .cloned()
            })
            .collect::<Vec<_>>()
    };
    let mut candidates = Vec::with_capacity(owners.len());
    let mut custodies = std::collections::BTreeSet::new();
    let mut found_initiator = false;
    for (owner, directory) in owners.into_iter().zip(directories) {
        if directory.is_none() {
            outcome.include(Outcome::Pending(Pending::OwnerInTransition));
        }
        let Some(custody) = owner.waits.execution.get().cloned() else {
            outcome.include(Outcome::Pending(Pending::OwnerNotHeld));
            continue;
        };
        found_initiator |= Arc::ptr_eq(&custody, initiator);
        if custody.origin.tid != owner.tid
            || !custody
                .session
                .upgrade()
                .is_some_and(|owner_session| Arc::ptr_eq(&owner_session, session))
        {
            outcome.include(Outcome::Fatal(Fault::IdentityChanged));
            // Do not acquire an unrelated run's custody mutex.
            continue;
        }
        if !custodies.insert(Arc::as_ptr(&custody) as usize) {
            // Record the fatal alias and continue inspecting other owners,
            // without ever acquiring this same lock twice in a batch.
            outcome.include(Outcome::Fatal(Fault::IdentityChanged));
            continue;
        }
        candidates.push(Candidate {
            owner,
            custody,
            directory,
        });
    }
    if !found_initiator {
        outcome.include(Outcome::Fatal(Fault::IdentityChanged));
    }
    (candidates, outcome)
}

fn lock_candidates(candidates: &[Candidate]) -> Vec<std::sync::MutexGuard<'_, State>> {
    let mut order: Vec<_> = candidates.iter().enumerate().collect();
    order.sort_unstable_by_key(|(_, candidate)| Arc::as_ptr(&candidate.custody));
    let mut locked: Vec<_> = order
        .into_iter()
        .map(|(index, candidate)| (index, candidate.custody.state.lock().unwrap()))
        .collect();
    // Reordering held guards acquires no lock. It preserves the original
    // owner/state association and the API's registration order.
    locked.sort_unstable_by_key(|(index, _)| *index);
    locked.into_iter().map(|(_, state)| state).collect()
}

fn preflight_states<'a>(states: impl IntoIterator<Item = &'a State>) -> Outcome {
    let mut outcome = Outcome::Ready;
    for state in states {
        // A pin does not excuse a malformed/aborted state on the same owner.
        if state.snapshot.is_some() {
            outcome.include(Outcome::AlreadyHeld);
        }
        match state.phase {
            Phase::Aborted => outcome.include(Outcome::Fatal(Fault::MemberNotHeld)),
            Phase::Observing(sequence) => {
                if !state
                    .observed
                    .as_ref()
                    .is_some_and(|observed| observed.sequence == sequence)
                    || state.recovery.is_none()
                    || state.grant.is_some()
                {
                    outcome.include(Outcome::Fatal(Fault::MemberNotHeld));
                }
            }
            // Terminal recovery precedes the asynchronous Tool exit hook and
            // removal from the inventory. Normal retirement is unreadiness.
            Phase::Retired
            | Phase::Installed
            | Phase::Authorized
            | Phase::Running
            | Phase::Effect
            | Phase::Skipping { .. } => {
                outcome.include(Outcome::Pending(Pending::OwnerNotHeld));
            }
        }
    }
    outcome
}

impl Snapshot {
    fn fail(&mut self, reason: &Refusal) {
        self.initiator.refuse(reason.clone());
        self.settled = true;
    }

    fn collect(&mut self) -> Result<(), Refusal> {
        self.check_current()?;
        for member in &self.members {
            // No run, custody, request-gate or status-queue lock spans this
            // procfs read. Use the exact retained directory, never a TID lookup
            // which could select a newer incarnation.
            let memory_map = crate::memory_map::read(member.owner.tid, |_| {
                vec![TracedDirectory(member.directory.clone())]
            })
            .map_err(|error| Refusal::StopUnproved(format!("memory map: {error:?}")))?;
            self.facts.push(RetainedTaskFacts {
                tid: member.owner.tid,
                pid: member.custody.origin.pid,
                boundary_sequence: member.boundary.sequence,
                kind: member.boundary.kind,
                clock_ticks: member.boundary.clock,
                memory_map,
            });
        }
        self.check_current()
    }

    fn check_membership(&self) -> Result<(), Refusal> {
        let owners = self.session.snapshot_owners()?;
        if owners.len() != self.members.len()
            || owners.iter().any(|owner| {
                !self
                    .members
                    .iter()
                    .any(|member| Arc::ptr_eq(owner, &member.owner))
            })
        {
            return Err(Refusal::SnapshotMembershipChanged);
        }
        let groups = self.session.groups.lock().unwrap();
        if groups.len() != self.members.len()
            || groups.iter().any(|group| {
                !self
                    .members
                    .iter()
                    .any(|member| Arc::ptr_eq(group, &member.directory))
            })
        {
            return Err(Refusal::SnapshotMembershipChanged);
        }
        Ok(())
    }
}

impl RetainedTaskSnapshot for Snapshot {
    fn sequence(&self) -> u64 {
        self.sequence
    }

    fn members(&self) -> &[RetainedTaskFacts] {
        &self.facts
    }

    fn check_current(&self) -> Result<(), Refusal> {
        if self.session.is_failed()
            || self.session.snapshot_registry().lock().unwrap().active != Some(self.sequence)
        {
            return Err(Refusal::IdentityChanged);
        }
        self.check_membership()?;
        if !self.session.snapshot_native_work_quiescent() {
            return Err(Refusal::SnapshotNativeWorkUnsettled);
        }
        for member in &self.members {
            {
                let state = member.custody.state.lock().unwrap();
                if state.snapshot != Some(self.sequence)
                    || state.phase != Phase::Observing(member.boundary.sequence)
                    || state.recovery.is_none()
                    || !state
                        .observed
                        .as_ref()
                        .is_some_and(|observed| Arc::ptr_eq(observed, &member.boundary))
                {
                    return Err(Refusal::IdentityChanged);
                }
            }
            if !member
                .boundary
                .observation
                .same_generation(&member.owner.terminal)
            {
                return Err(Refusal::IdentityChanged);
            }
            check_observation(&member.boundary.observation)?;
        }
        self.check_membership()
    }

    fn release(mut self: Box<Self>) -> Result<(), Refusal> {
        if let Err(error) = self.check_current() {
            self.fail(&error);
            return Err(error);
        }
        for member in &self.members {
            let mut state = member.custody.state.lock().unwrap();
            if state.snapshot != Some(self.sequence)
                || state.phase != Phase::Observing(member.boundary.sequence)
            {
                drop(state);
                let error = Refusal::IdentityChanged;
                self.fail(&error);
                return Err(error);
            }
            state.snapshot = None;
        }
        self.session.snapshot_registry().lock().unwrap().active = None;
        self.settled = true;
        Ok(())
    }
}

impl Drop for Snapshot {
    fn drop(&mut self) {
        if !self.settled {
            self.fail(&Refusal::SnapshotAbandoned);
        }
    }
}
