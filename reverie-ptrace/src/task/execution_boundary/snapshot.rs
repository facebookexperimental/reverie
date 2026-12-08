/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 * Licensed under the BSD-style license in the root LICENSE file.
 */

//! A capture of retained backend owners, not a complete physical-run census.
//! No caller supplies membership, generations, map facts or collection IDs.
//! Unknown untraced tasks and native/external history remain outside this proof.

use reverie::RetainedTaskFacts;
use reverie::RetainedTaskSnapshot;

use super::*;

#[derive(Default)]
pub(crate) struct SnapshotRegistry {
    sequence: u64,
    active: Option<u64>,
}

struct Member {
    owner: Arc<FatalTaskStop>,
    custody: Arc<ExecutionCustody>,
    boundary: Arc<BoundaryObservation>,
    directory: Arc<FatalGroup>,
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

    fn snapshot_owners(&self) -> Result<Vec<Arc<FatalTaskStop>>, Refusal> {
        let tree = self.tree.lock().unwrap();
        if tree.killing
            || tree.cleanup_refusal.is_some()
            || tree.tasks.is_empty()
            || !tree.newborns.is_empty()
            || !tree.vfork_children.is_empty()
            || !tree.unconfirmed_newborns.is_empty()
        {
            return Err(Refusal::SnapshotMemberNotHeld);
        }
        Ok(tree.tasks.clone())
    }
}

pub(super) fn capture(receipt: &Receipt) -> Result<Snapshot, Refusal> {
    let session = receipt
        .custody
        .session
        .upgrade()
        .ok_or(Refusal::IdentityChanged)?;
    if session.is_failed() {
        return Err(Refusal::IdentityChanged);
    }
    let sequence = {
        let mut registry = session.snapshot_registry().lock().unwrap();
        if registry.active.is_some() {
            return Err(Refusal::SnapshotAlreadyHeld);
        }
        let sequence = registry
            .sequence
            .checked_add(1)
            .ok_or(Refusal::IdentityExhausted)?;
        registry.sequence = sequence;
        registry.active = Some(sequence);
        sequence
    };
    // From this reservation onward, failure aborts the run. Every installed
    // pin remains in a custody retained by its original terminal owner. A
    // failed partial capture never converts those pins into permission.
    let mut snapshot = Snapshot {
        session,
        initiator: receipt.custody.clone(),
        sequence,
        members: Vec::new(),
        facts: Vec::new(),
        settled: false,
    };
    if let Err(error) = snapshot.collect() {
        snapshot.fail(&error);
        return Err(error);
    }
    Ok(snapshot)
}

impl Snapshot {
    fn fail(&mut self, reason: &Refusal) {
        self.initiator.refuse(reason.clone());
        self.settled = true;
    }

    fn collect(&mut self) -> Result<(), Refusal> {
        let owners = self.session.snapshot_owners()?;
        let directories = {
            let groups = self.session.groups.lock().unwrap();
            // A retained root before registration, or an owner still retiring
            // after leaving the ordinary task list, cannot disappear from this
            // check. Require a one-to-one match, without using numeric TIDs.
            if groups.len() != owners.len()
                || groups.iter().any(|group| {
                    owners
                        .iter()
                        .filter(|owner| owner.terminal.same_generation(&group.terminal))
                        .count()
                        != 1
                })
            {
                return Err(Refusal::SnapshotMemberNotHeld);
            }
            owners
                .iter()
                .map(|owner| {
                    groups
                        .iter()
                        .find(|group| group.terminal.same_generation(&owner.terminal))
                        .cloned()
                        .ok_or(Refusal::SnapshotMemberNotHeld)
                })
                .collect::<Result<Vec<_>, _>>()?
        };
        for (owner, directory) in owners.into_iter().zip(directories) {
            let custody = owner
                .waits
                .execution
                .get()
                .ok_or(Refusal::SnapshotMemberNotHeld)?
                .clone();
            if custody.origin.tid != owner.tid
                || !custody
                    .session
                    .upgrade()
                    .is_some_and(|session| Arc::ptr_eq(&session, &self.session))
            {
                return Err(Refusal::IdentityChanged);
            }
            let boundary = {
                let mut state = custody.state.lock().unwrap();
                let boundary = state
                    .observed
                    .as_ref()
                    .filter(|observed| state.phase == Phase::Observing(observed.sequence))
                    .ok_or(Refusal::SnapshotMemberNotHeld)?
                    .clone();
                if state.recovery.is_none() || state.grant.is_some() || state.snapshot.is_some() {
                    return Err(Refusal::SnapshotMemberNotHeld);
                }
                state.snapshot = Some(self.sequence);
                boundary
            };
            self.members.push(Member {
                owner,
                custody,
                boundary,
                directory,
            });
        }
        if !self
            .members
            .iter()
            .any(|member| Arc::ptr_eq(&member.custody, &self.initiator))
        {
            return Err(Refusal::IdentityChanged);
        }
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
