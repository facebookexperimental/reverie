/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! One provider decision or qualified collateral instruction, under the
//! original owner's closed release interlock. No publication lease spans an
//! original instruction. Actual completion evidence survives failed rearming.
use super::super::kernel_journal::{KernelAttemptBinding, KernelAttemptHandle, KernelFailureKind};
use super::super::selected::{
    self as native_selected, OriginalCompletion, OriginalEvidence, OriginalOutcome,
};
use super::super::trusted::{self, StateTransform};
use super::census::{CompletedKernel, OwnerConsumption, Reservation};
use super::*;
use crate::gate::domain::PAGE;
use crate::gate::{SelectedCompletion, SelectedExecution};
use crate::lifecycle::TaskState;
use crate::selected::{CompletedInstruction, Operation, SyscallAbi};
use crate::trap_coverage::{TrapGuard, TrapGuardRole};

#[cfg(test)]
mod breakpoint_consume_tests;
#[cfg(test)]
mod breakpoint_evidence_tests;
#[cfg(test)]
mod journal_dispatch_tests;
#[cfg(test)]
mod journal_native_budget_tests;
#[cfg(test)]
mod journal_tests;

/// Append-only evidence of a single already-used execution identity. Retaining
/// this record does not authorize another invocation, source edit or release.
pub(super) struct CompletionRecord {
    pub(super) pending: Option<PendingToken>,
    pub(super) invocation: ExecutionId,
    pub(super) before: ObservedStop,
    pub(super) input: Option<SelectedInput>,
    pub(super) original: Vec<u8>,
    pub(super) evidence: CompletionEvidence,
    pub(super) window: Option<routes::OriginalWindow>,
    pub(super) rearmed_generation: Option<u64>,
    pub(super) copied_events: usize,
    pub(super) kernel_attempt: Option<KernelAttemptHandle>,
}

pub(super) enum CompletionEvidence {
    Scripted {
        completed: Box<CompletedInstruction>,
        after: Box<ObservedStop>,
    },
    Native(Box<OriginalCompletion>),
    Collateral(Box<OriginalCompletion>),
    Event(Box<native_selected::OriginalEvent>),
}

fn add_size(total: &mut usize, size: usize) -> Result<(), GateError> {
    *total = total.checked_add(size).ok_or(GateError::Refused(
        "dynamic completion evidence size overflows",
    ))?;
    Ok(())
}

impl CompletionRecord {
    fn retained_bytes(&self) -> Result<usize, GateError> {
        let mut bytes = std::mem::size_of::<Self>();
        let events = self
            .copied_events
            .checked_mul(std::mem::size_of::<DynamicEvent>())
            .ok_or(GateError::Refused(
                "dynamic completion event copy size overflows",
            ))?;
        add_size(&mut bytes, events)?;
        add_size(&mut bytes, self.before.xstate.len())?;
        // OriginalWindow owns another exact decode until revocation consumes it.
        add_size(&mut bytes, self.original.len())?;
        if self.window.is_some() {
            add_size(&mut bytes, self.original.len())?;
        }
        if let Some(input) = &self.input {
            add_size(&mut bytes, input.instruction().bytes().len())?;
        }
        match &self.evidence {
            CompletionEvidence::Scripted { completed, after } => {
                add_size(&mut bytes, std::mem::size_of::<CompletedInstruction>())?;
                add_size(&mut bytes, completed.instruction.bytes().len())?;
                add_size(&mut bytes, std::mem::size_of::<ObservedStop>())?;
                add_size(&mut bytes, after.xstate.len())?;
            }
            CompletionEvidence::Native(completed) | CompletionEvidence::Collateral(completed) => {
                add_size(&mut bytes, std::mem::size_of::<OriginalCompletion>())?;
                add_size(&mut bytes, completed.state.xstate.len())?;
                for _ in &completed.events {
                    add_size(&mut bytes, std::mem::size_of::<DynamicEvent>())?;
                }
                for _ in &completed.newborns {
                    add_size(&mut bytes, std::mem::size_of::<AdmissionStop>())?;
                }
                if let OriginalEvidence::Syscall(kernel) = &completed.evidence {
                    add_size(&mut bytes, std::mem::size_of_val(kernel.as_ref()))?;
                    add_size(&mut bytes, kernel.entry_state.xstate.len())?;
                    add_size(&mut bytes, kernel.exit_state.xstate.len())?;
                    for newborn in &kernel.newborns {
                        add_size(&mut bytes, std::mem::size_of_val(newborn))?;
                        add_size(&mut bytes, newborn.before_bridge.xstate.len())?;
                    }
                }
            }
            CompletionEvidence::Event(event) => {
                add_size(&mut bytes, std::mem::size_of_val(event.as_ref()))?;
                if let Some(state) = &event.state {
                    add_size(&mut bytes, state.xstate.len())?;
                }
                for _ in &event.events {
                    add_size(&mut bytes, std::mem::size_of::<DynamicEvent>())?;
                }
            }
        }
        Ok(bytes)
    }
}

impl AdmissionOwner {
    pub(super) fn complete(
        &mut self,
        owner: &mut Owner,
        token: PendingToken,
        decision: ProviderDecision,
        until: Instant,
    ) -> Result<AdmissionReply, GateError> {
        let result = self.complete_inner(owner, token, decision, until);
        if let Err(error) = &result {
            owner.kernel_journal.fail_gate(error);
            self.close_completion(owner);
        }
        result
    }

    pub(super) fn close_completion(&mut self, owner: &mut Owner) {
        self.closed = true;
        owner.closing = true;
        owner.cancel.store(true, Ordering::Release);
    }

    fn authenticate_pending(
        &mut self,
        owner: &mut Owner,
        token: &PendingToken,
        until: Instant,
    ) -> Result<(), GateError> {
        let pending = self.pending.as_ref().ok_or(GateError::Refused(
            "dynamic completion has no pending provider invocation",
        ))?;
        if pending.token != *token
            || pending.until != until
            || token.epoch != self.domain.generation
            || token.task.generation != self.domain.generation
            || token.stop != pending.stop.token
            || token.task != pending.stop.identity
            || token.invocation == 0
            || !self.running.is_empty()
        {
            return Err(GateError::Refused(
                "dynamic completion token, deadline or generation is stale",
            ));
        }
        owner.time_left(pending.until, "dynamic admission original transaction")?;
        self.native.require_admission_stop(&pending.stop)?;
        let actual = self.observe_current(owner, token.task.task)?;
        if actual != pending.before
            || actual.phase != StopPhase::UserCheckpoint
            || actual.registers != *pending.input.registers()
            || actual.logical_pc != pending.input.instruction().logical_pc()
            || actual.registers.eflags & (0x100 | 0x10000) != 0
        {
            return Err(GateError::Refused(
                "dynamic completion full before-state or phase differs",
            ));
        }
        let origin = self
            .origins
            .get(&token.task.task)
            .copied()
            .ok_or(GateError::Refused(
                "dynamic completion has no retained origin",
            ))?;
        self.census
            .check_current_origin(origin, &actual)
            .map_err(census_error)?;
        let guard = self
            .domain
            .guards
            .get(&actual.logical_pc)
            .ok_or(GateError::Refused(
                "dynamic completion lost its installed guard",
            ))?;
        let TrapGuardRole::Selected(site) = guard.role() else {
            return Err(GateError::Refused("dynamic completion guard is collateral"));
        };
        if guard.original_bytes() != pending.input.instruction().bytes()
            || site.class != pending.input.instruction().operation().class()
        {
            return Err(GateError::Refused(
                "dynamic completion original selected instruction differs",
            ));
        }
        self.authenticate_guard(
            owner,
            token.task.task,
            actual.logical_pc,
            Some(token.plan),
            until,
        )
    }

    fn authenticate_guard(
        &mut self,
        owner: &mut Owner,
        task: TaskId,
        pc: u64,
        expected_plan: Option<u64>,
        until: Instant,
    ) -> Result<(), GateError> {
        let guard = self.domain.guards.get(&pc).ok_or(GateError::Refused(
            "dynamic original guard metadata is missing",
        ))?;
        let image = self.domain.image(pc)?;
        if self.domain.original_decode(pc)? != guard.original_bytes()
            || !self.domain.plans.iter().any(|plan| {
                expected_plan.is_none_or(|id| plan.id == id)
                    && plan.pending.snapshot() == &image.snapshot
                    && plan.pending.entries() == &image.entries
                    && plan.pending.policy() == &self.domain.policy
                    && plan.pending.guards().get(&pc) == Some(guard)
            })
        {
            return Err(GateError::Refused(
                "dynamic original guard has no exact current plan",
            ));
        }
        // This acquires no execution permit and runs no island instruction.
        // Source, permissions, every current origin and the entire mm are
        // independently authenticated before a provider result can mutate state.
        let held = HeldMmStop::acquire(owner, &mut self.native, &mut self.island, task, until)?;
        let _proof = routes::check_release(&held, &self.domain, &self.census, &BTreeSet::new())?;
        Ok(())
    }

    fn complete_inner(
        &mut self,
        owner: &mut Owner,
        token: PendingToken,
        decision: ProviderDecision,
        until: Instant,
    ) -> Result<AdmissionReply, GateError> {
        self.authenticate_pending(owner, &token, until)?;
        if self.exec.is_some()
            && self
                .pending
                .as_ref()
                .is_some_and(|pending| exec::is_exec(&pending.input))
        {
            match decision {
                ProviderDecision::Native => return self.complete_exec(owner, until),
                ProviderDecision::Complete(_) => {
                    return Err(GateError::Refused(
                        "exec replacement requires its actual original native syscall",
                    ));
                }
                ProviderDecision::Fault(_) => {}
            }
        }
        if self.signals.is_some()
            && self.pending.as_ref().is_some_and(|pending| {
                matches!(
                    pending.input.instruction().operation(),
                    Operation::Syscall {
                        abi: SyscallAbi::LinuxX64
                    }
                ) && pending.input.registers().rax == libc::SYS_rt_sigreturn as u64
            })
        {
            return self.complete_signal_return(owner, decision, until);
        }
        if self.mapping.is_some()
            && self
                .pending
                .as_ref()
                .is_some_and(|pending| mapping::is_mapping(&pending.input))
        {
            match decision {
                ProviderDecision::Native => return self.complete_mapping(owner, until),
                ProviderDecision::Complete(_) => {
                    return Err(GateError::Refused(
                        "mapping effects require their actual original native syscall",
                    ));
                }
                ProviderDecision::Fault(_) => {}
            }
        }
        let pending = self.pending.as_ref().expect("authenticated pending");
        if self.signals.is_some()
            && signals::SignalTransaction::is_setup(&pending.input)
            && matches!(decision, ProviderDecision::Complete(_))
        {
            return Err(GateError::Refused(
                "signal setup requires its actual native kernel execution",
            ));
        }
        let scripted = match decision {
            ProviderDecision::Complete(result) => Some(Box::new(pending.input.complete(result)?)),
            ProviderDecision::Native => {
                self.check_native_policy(owner, &pending.input)?;
                None
            }
            ProviderDecision::Fault(fault) => {
                let event = DynamicAdmissionEvent::Fault {
                    task: token.task,
                    fault: Box::new(pending.input.fault(fault)),
                };
                self.metrics.selected.provider_faults =
                    self.metrics.selected.provider_faults.checked_add(1).ok_or(
                        GateError::Refused("dynamic provider fault counter exhausted"),
                    )?;
                // No original execution, semantic completion or census
                // consumption occurred. Keep the pending invocation as history.
                self.close_completion(owner);
                return Ok(AdmissionReply::Event(event));
            }
        };
        let clone = matches!(decision, ProviderDecision::Native)
            && matches!(
                pending.input.instruction().operation(),
                Operation::Syscall {
                    abi: SyscallAbi::LinuxX64
                }
            )
            && pending.input.registers().rax == libc::SYS_clone as u64;
        let successors = if clone { 2 } else { 1 };
        let prepared_kernel = if scripted.is_none()
            && matches!(
                pending.input.instruction().operation(),
                Operation::Syscall {
                    abi: SyscallAbi::LinuxX64
                }
            ) {
            Some(owner.kernel_journal.prepare(KernelAttemptBinding {
                pending: pending.token.clone(),
                original_stop: pending.stop.clone(),
                input: pending.input.clone(),
                before: trusted::TaskStateSnapshot {
                    registers: pending.before.registers,
                    xstate: pending.before.xstate.clone(),
                    mask: pending.before.signal_mask,
                },
                until,
            })?)
        } else {
            None
        };
        let journal_bytes = prepared_kernel
            .as_ref()
            .map_or(0, |prepared| prepared.retained_bytes());
        let reservation =
            self.reserve_transition_with_prefix(owner, successors, true, 1, journal_bytes)?;
        self.check_completion_budget(owner, reservation, successors, true, 1)?;
        self.reserve_completion_events()?;
        self.completion_history
            .try_reserve(1)
            .map_err(|_| GateError::Refused("dynamic completion history allocation failed"))?;
        // Every archive allocation and its entire nonrefundable lifetime debit
        // precedes source restoration and the first original execution release.
        let kernel_attempt = if let Some(prepared) = prepared_kernel {
            self.census
                .account_external(
                    reservation,
                    BudgetCharge {
                        source_fact_bytes: journal_bytes,
                        ..BudgetCharge::default()
                    },
                )
                .map_err(census_error)?;
            Some(owner.kernel_journal.attach(prepared)?)
        } else {
            None
        };
        let pending = self.pending.take().expect("authenticated pending");
        let invocation = ExecutionId::from_owner(owner.session, pending.token.invocation)
            .map_err(census_error)?;
        let task = pending.token.task.task;
        let original = pending.input.instruction().bytes().to_vec();
        let mut before = pending.before.clone();
        let mut window = None;
        let evidence = if let Some(completed) = scripted {
            // SAFETY: complete() above checked the exact typed semantics; the
            // original before-state, whole mm, source and origins are current.
            // The neutral trap is a real stop, not invented kernel execution.
            unsafe {
                trusted::apply_scripted_completion(
                    owner,
                    &mut self.native,
                    &self.island,
                    &pending.stop,
                    StateTransform {
                        before: &before.registers,
                        after: &completed.after,
                        before_xstate: &before.xstate,
                        before_mask: before.signal_mask,
                    },
                    until,
                )?;
            }
            let after = self.observe_current(owner, task)?;
            CompletionEvidence::Scripted {
                completed,
                after: Box::new(after),
            }
        } else {
            {
                let mut held =
                    HeldMmStop::acquire(owner, &mut self.native, &mut self.island, task, until)?;
                window = Some(routes::restore_original(
                    &mut held,
                    &self.domain,
                    pending.input.instruction().logical_pc(),
                    &original,
                    until,
                )?);
            }
            self.refresh_all_same_pc(owner, reservation, task, until)?;
            before = self.observe_current(owner, task)?;
            if before.registers != *pending.input.registers()
                || before.xstate != pending.before.xstate
                || before.signal_mask != pending.before.signal_mask
                || before.phase != StopPhase::UserCheckpoint
            {
                return Err(GateError::Refused(
                    "dynamic original restoration changed invocation input",
                ));
            }
            self.check_completion_budget(owner, reservation, successors, true, 1)?;
            let current = self.native.admission_current(task)?;
            let mut counted = None;
            // SAFETY: the exact finite syscall policy was checked before any
            // release. The whole decode is restored RX, all siblings are held,
            // and this owner retains the closed rearm interlock/window.
            let outcome = unsafe {
                native_selected::execute(
                    owner,
                    &mut self.native,
                    &self.island,
                    native_selected::OriginalInvocation {
                        stop: &current,
                        input: &pending.input,
                        before_xstate: &before.xstate,
                        before_mask: before.signal_mask,
                        journal: kernel_attempt,
                    },
                    until,
                    &mut counted,
                )
            };
            // A counted breakpoint-step refusal (a successor precondition, or an
            // interruption after retirement) closes the session by name. Its
            // typed signal is counted with the gate metrics.
            if let Some(refusal) = counted {
                refusal.count(&mut self.metrics.pages);
            }
            match outcome? {
                OriginalOutcome::Completed(completed) => CompletionEvidence::Native(completed),
                OriginalOutcome::Event(event) => CompletionEvidence::Event(event),
            }
        };
        self.verify_completion_extent(&evidence)?;
        let index = self.completion_history.len();
        // Capacity was reserved before mutation. Preserve already-completed
        // kernel/user evidence before any fallible census, accounting or rebind.
        self.completion_history.push(CompletionRecord {
            pending: Some(pending.token),
            invocation,
            before,
            input: Some(pending.input),
            original,
            evidence,
            window,
            rearmed_generation: None,
            copied_events: 0,
            kernel_attempt,
        });
        self.retain_completion_events(index)?;
        self.account_completion(reservation, index)?;
        if matches!(
            &self.completion_history[index].evidence,
            CompletionEvidence::Event(_)
        ) {
            if kernel_attempt.is_some() {
                owner
                    .kernel_journal
                    .fail_active(KernelFailureKind::AdmissionRejected);
            }
            return self.original_event_reply(owner, index);
        }
        self.finish_completed(owner, reservation, index, until)?;
        self.completed_reply(owner, reservation, index)
    }

    pub(super) fn completed_reply(
        &mut self,
        owner: &mut Owner,
        reservation: Reservation,
        index: usize,
    ) -> Result<AdmissionReply, GateError> {
        let record = &self.completion_history[index];
        let input = record
            .input
            .clone()
            .expect("selected completion retains input");
        let state = self.state(record.before.task.task)?;
        if record.rearmed_generation != Some(state.task.generation) {
            return Err(GateError::Refused(
                "dynamic completion has no matching rearmed generation",
            ));
        }
        let execution = if matches!(&record.evidence, CompletionEvidence::Scripted { .. }) {
            SelectedExecution::Scripted
        } else {
            SelectedExecution::Native
        };
        let event = DynamicAdmissionCompletion {
            before_task: record.pending.as_ref().expect("provider record").task,
            after_task: state.task,
            selected: SelectedCompletion {
                input,
                after: state.registers,
                before_xstate: record.before.xstate.clone(),
                xstate: state.xstate,
                execution,
            },
            before_signal_mask: record.before.signal_mask,
            signal_mask: state.signal_mask,
        };
        let counter = if execution == SelectedExecution::Scripted {
            &mut self.metrics.selected.scripted_completions
        } else {
            &mut self.metrics.selected.native_completions
        };
        *counter = counter
            .checked_add(1)
            .ok_or(GateError::Refused("dynamic completion counter exhausted"))?;
        self.census
            .finish_reservation(reservation)
            .map_err(census_error)?;
        if let Some(handle) = record.kernel_attempt {
            owner
                .kernel_journal
                .finish_admission(handle, event.after_task)?;
        }
        Ok(AdmissionReply::Event(DynamicAdmissionEvent::Completed(
            Box::new(event),
        )))
    }

    fn check_native_policy(&self, owner: &Owner, input: &SelectedInput) -> Result<(), GateError> {
        let Operation::Syscall { abi } = input.instruction().operation() else {
            return Ok(());
        };
        if abi != SyscallAbi::LinuxX64 || input.registers().rax > i32::MAX as u64 {
            return Err(GateError::Refused(
                "dynamic selected syscall ABI is outside the finite profile",
            ));
        }
        let registers = input.registers();
        match registers.rax as libc::c_long {
            libc::SYS_rt_sigaction | libc::SYS_sigaltstack if self.signals.is_some() => {
                self.signals.as_ref().unwrap().check_setup(owner.pid, input)
            }
            libc::SYS_getpid | libc::SYS_gettid | libc::SYS_exit | libc::SYS_exit_group => Ok(()),
            libc::SYS_clone => {
                if self.creation != DynamicCreationPolicy::ThreadClone
                    || registers.rdi != 0x10f00
                    || registers.rdx != 0
                    || registers.r10 != 0
                    || registers.r8 != 0
                    || owner.owned.len() != 1
                    || !owner.owned.contains(&owner.pid)
                    || self.native.admission_snapshot().tasks().count() != 1
                {
                    return Err(GateError::Refused(
                        "dynamic selected clone is outside the exact thread profile",
                    ));
                }
                let bottom = registers.rsi.checked_sub(128).ok_or(GateError::Refused(
                    "dynamic selected clone stack lacks writable storage",
                ))?;
                if !read_maps(owner.pid)?.iter().any(|map| {
                    map.start <= bottom
                        && registers.rsi <= map.end
                        && map.permissions.as_bytes().starts_with(b"rw")
                }) {
                    return Err(GateError::Refused(
                        "dynamic selected clone stack lacks writable storage",
                    ));
                }
                // Native lifecycle repeats these checks and proves CET, thread
                // pidfd support, ENTRY state and child inheritance before
                // releasing the actual kernel creation continuation.
                Ok(())
            }
            _ => Err(GateError::Refused(
                "dynamic selected syscall has unqualified effects",
            )),
        }
    }

    pub(super) fn reserve_completion_events(&mut self) -> Result<(), GateError> {
        // The finite native profile can create one task, producing at most one
        // Created and one Newborn event. Allocate both immutable/public history
        // copies before original execution; their lifetime bytes are charged in
        // the same preflight envelope as the external CompletionRecord.
        self.diagnostics
            .try_reserve(2)
            .map_err(|_| GateError::Refused("dynamic completion diagnostic allocation failed"))?;
        self.lifecycle_history.try_reserve(2).map_err(|_| {
            GateError::Refused("dynamic completion lifecycle history allocation failed")
        })
    }

    pub(super) fn retain_completion_events(&mut self, index: usize) -> Result<(), GateError> {
        let events = match &self.completion_history[index].evidence {
            CompletionEvidence::Native(completed) | CompletionEvidence::Collateral(completed) => {
                &completed.events[..]
            }
            CompletionEvidence::Event(observed) => &observed.events[..],
            CompletionEvidence::Scripted { .. } => &[],
        };
        if events.len() > 2
            || events.iter().any(|event| {
                !matches!(
                    &event.kind,
                    DynamicEventKind::Created { .. } | DynamicEventKind::Newborn { .. }
                )
            })
        {
            return Err(GateError::Refused(
                "dynamic completion lifecycle evidence exceeds its finite profile",
            ));
        }
        let mut copied = 0;
        for event in events {
            if !self.lifecycle_history.contains(event) {
                self.lifecycle_history.push(event.clone());
                self.diagnostics.push_back(event.clone());
                copied += 2;
            }
        }
        self.completion_history[index].copied_events = copied;
        Ok(())
    }

    pub(super) fn account_completion(
        &mut self,
        reservation: Reservation,
        index: usize,
    ) -> Result<(), GateError> {
        let bytes = self.completion_history[index].retained_bytes()?;
        self.census
            .account_external(
                reservation,
                BudgetCharge {
                    source_fact_bytes: bytes,
                    ..BudgetCharge::default()
                },
            )
            .map_err(census_error)
    }

    /// The signal profile's smaller logical envelope is valid only for its
    /// certified incarnation and full ABI extent. Syscall/signal raw failures
    /// retain their existing MAX-sized journals. CPU/collateral mismatch state
    /// remains local and is not newly archived: it cannot become a smaller
    /// successful history record or authorize another effect.
    fn verify_completion_extent(&self, evidence: &CompletionEvidence) -> Result<(), GateError> {
        if self.mapping.is_some() {
            self.verify_mapping_completion_extent(evidence)?;
        }
        let Some(signals) = &self.signals else {
            return Ok(());
        };
        match evidence {
            CompletionEvidence::Native(completed) | CompletionEvidence::Collateral(completed) => {
                signals.verify_extent(
                    &completed.stop.token,
                    completed.stop.identity,
                    &completed.state,
                )?;
                if let OriginalEvidence::Syscall(kernel) = &completed.evidence {
                    signals.verify_event_extent(&kernel.entry, &kernel.entry_state)?;
                    signals.verify_event_extent(&kernel.exit, &kernel.exit_state)?;
                    for newborn in &kernel.newborns {
                        signals.verify_event_extent(&newborn.event, &newborn.before_bridge)?;
                    }
                }
            }
            CompletionEvidence::Event(event) => {
                if let Some(state) = &event.state {
                    signals.verify_event_extent(&event.event, state)?;
                }
            }
            // This is built only from observe_current, which checks the same
            // certificate before constructing its ObservedStop.
            CompletionEvidence::Scripted { .. } => {}
        }
        Ok(())
    }

    /// Complete an actual selected/collateral result, consume precisely its
    /// old register continuation, then rebind and rearm its source page. A next
    /// page stays NX unless the complete source-decode closure requires it.
    pub(super) fn consume_completed(
        &mut self,
        owner: &mut Owner,
        reservation: Reservation,
        index: usize,
        until: Instant,
    ) -> Result<(u64, TaskStateSnapshot), GateError> {
        let record = &self.completion_history[index];
        if let CompletionEvidence::Native(completed) = &record.evidence {
            if let OriginalEvidence::Syscall(kernel) = &completed.evidence {
                if record.kernel_attempt.map(|handle| handle.id()) != Some(kernel.attempt) {
                    return Err(GateError::Refused(
                        "dynamic completion kernel journal identity differs",
                    ));
                }
            } else if record.kernel_attempt.is_some() {
                return Err(GateError::Refused(
                    "dynamic CPU completion has a syscall journal",
                ));
            }
        }
        let task = record.before.task.task;
        let invocation = record.invocation;
        let before = record.before.clone();
        let origin = self
            .origins
            .get(&task)
            .copied()
            .ok_or(GateError::Refused("dynamic completion origin is absent"))?;
        let after = self.observe_current(owner, task)?;
        let (consumption, successors) = match &record.evidence {
            CompletionEvidence::Scripted {
                completed,
                after: observed,
            } => {
                if observed.as_ref() != &after
                    || completed.after != after.registers
                    || after.xstate != before.xstate
                    || after.signal_mask != before.signal_mask
                {
                    return Err(GateError::Refused(
                        "dynamic scripted complete state differs",
                    ));
                }
                let mut selected = after.clone();
                selected.phase = StopPhase::SelectedComplete { invocation };
                (
                    OwnerConsumption::completed_selected(
                        invocation,
                        before.clone(),
                        record.input.clone().expect("script input"),
                        completed.as_ref().clone(),
                        selected,
                    )
                    .map_err(census_error)?,
                    vec![(OriginKind::CurrentHeldPc, after.clone())],
                )
            }
            CompletionEvidence::Native(completed) => {
                if completed.stop != self.native.admission_current(task)?
                    || !same_state(&after, &completed.state)
                {
                    return Err(GateError::Refused(
                        "dynamic native completion is no longer its actual held state",
                    ));
                }
                let input = record.input.as_ref().expect("native selected input");
                match &completed.evidence {
                    OriginalEvidence::CpuTrace { .. } | OriginalEvidence::CpuBreakpoint { .. } => {
                        validate_native_cpu_evidence(
                            input.instruction().operation(),
                            input.instruction().next_pc(),
                            &completed.evidence,
                            after.registers.rip,
                        )?;
                        let typed = input.validate_native_completion(&after.registers)?;
                        let mut selected = after.clone();
                        selected.phase = StopPhase::SelectedComplete { invocation };
                        (
                            OwnerConsumption::completed_selected(
                                invocation,
                                before.clone(),
                                input.clone(),
                                typed,
                                selected,
                            )
                            .map_err(census_error)?,
                            vec![(OriginKind::CurrentHeldPc, after.clone())],
                        )
                    }
                    OriginalEvidence::Syscall(kernel) => {
                        let number = input.registers().rax;
                        let entry = kernel_observation(
                            &kernel.entry,
                            &kernel.entry_state,
                            StopPhase::SyscallEntry { syscall: number },
                        )?;
                        let (result, is_error) = match &kernel.exit.kind {
                            DynamicEventKind::SyscallExit { result, is_error } => {
                                (*result, *is_error)
                            }
                            _ => {
                                return Err(GateError::Refused(
                                    "dynamic completion lost actual syscall EXIT evidence",
                                ));
                            }
                        };
                        let parent = kernel_observation(
                            &kernel.exit,
                            &kernel.exit_state,
                            StopPhase::ParentSyscallExit {
                                syscall: number,
                                result,
                                is_error,
                            },
                        )?;
                        if number == libc::SYS_clone as u64 && !is_error {
                            if kernel.newborns.len() != 1 || completed.newborns.len() != 1 {
                                return Err(GateError::Refused(
                                    "dynamic clone completion lacks one raw newborn observation",
                                ));
                            }
                            let child = &kernel.newborns[0];
                            let newborn = kernel_observation(
                                &child.event,
                                &child.before_bridge,
                                StopPhase::NewbornReturnReady {
                                    parent: task,
                                    syscall: number,
                                },
                            )?;
                            let created = completed.events.iter().filter(|event| {
                                event.task == Some(before.task) && event.tid == before.token.tid
                                    && matches!(&event.kind, DynamicEventKind::Created { child } if *child == newborn.task)
                            }).count();
                            if completed.events.len() != 2
                                || created != 1
                                || completed
                                    .events
                                    .iter()
                                    .filter(|event| **event == child.event)
                                    .count()
                                    != 1
                                || completed.newborns[0] != child.after_bridge
                                || self.native.admission_current(newborn.task.task)?
                                    != child.after_bridge
                                || !same_state(
                                    &self.observe_current(owner, newborn.task.task)?,
                                    &child.before_bridge,
                                )
                            {
                                return Err(GateError::Refused(
                                    "dynamic clone newborn bridge evidence differs",
                                ));
                            }
                            let kernel = CompletedKernel::clone_from_owner(
                                invocation,
                                before.clone(),
                                input.clone(),
                                entry,
                                parent.clone(),
                                newborn.clone(),
                            )
                            .map_err(census_error)?;
                            (
                                OwnerConsumption::completed_kernel(kernel),
                                vec![
                                    (OriginKind::ParentSyscallReturn { syscall: number }, parent),
                                    (
                                        OriginKind::NewbornStart {
                                            parent: task,
                                            syscall: number,
                                        },
                                        newborn,
                                    ),
                                ],
                            )
                        } else {
                            if !kernel.newborns.is_empty()
                                || !completed.newborns.is_empty()
                                || !completed.events.is_empty()
                            {
                                return Err(GateError::Refused(
                                    "dynamic noncreation completion retained unexpected newborns",
                                ));
                            }
                            let signal_setup = self.signals.is_some()
                                && signals::SignalTransaction::is_setup(input);
                            if signal_setup {
                                self.signals.as_mut().unwrap().accept_setup_result(
                                    before.token.tid,
                                    input,
                                    result,
                                    is_error,
                                )?;
                            }
                            if (number == libc::SYS_getpid as u64
                                && (is_error || result != i64::from(owner.pid)))
                                || (number == libc::SYS_gettid as u64
                                    && (is_error || result != i64::from(before.token.tid)))
                                || (!signal_setup
                                    && !self.validated_mapping_completion(index, kernel)?
                                    && !matches!(
                                        number as libc::c_long,
                                        libc::SYS_getpid | libc::SYS_gettid | libc::SYS_clone
                                    ))
                            {
                                return Err(GateError::Refused(
                                    "dynamic native syscall result differs from its finite identity profile",
                                ));
                            }
                            // ENTRY/EXIT and the real return bridge above retain
                            // actual orig_rax. This is native progress, not a
                            // fabricated pure scripted bookkeeping snapshot.
                            (
                                OwnerConsumption::original_progress(
                                    invocation,
                                    before.clone(),
                                    record.original.clone(),
                                    after.clone(),
                                )
                                .map_err(census_error)?,
                                vec![(OriginKind::ParentSyscallReturn { syscall: number }, parent)],
                            )
                        }
                    }
                }
            }
            CompletionEvidence::Collateral(completed) => {
                let OriginalEvidence::CpuTrace { raw } = &completed.evidence else {
                    return Err(GateError::Refused(
                        "dynamic collateral completion is not a native CPU trace",
                    ));
                };
                validate_cpu_trace(raw)?;
                if !completed.newborns.is_empty()
                    || !completed.events.is_empty()
                    || completed.stop != self.native.admission_current(task)?
                    || !same_state(&after, &completed.state)
                {
                    return Err(GateError::Refused(
                        "dynamic collateral completion lacks exact native trace evidence",
                    ));
                }
                (
                    OwnerConsumption::original_progress(
                        invocation,
                        before.clone(),
                        record.original.clone(),
                        after.clone(),
                    )
                    .map_err(census_error)?,
                    vec![(OriginKind::CurrentHeldPc, after.clone())],
                )
            }
            CompletionEvidence::Event(_) => {
                return Err(GateError::Refused(
                    "dynamic original event cannot be relabelled completed",
                ));
            }
        };
        let source_page = before.logical_pc & !(PAGE - 1);
        let expected_state = TaskStateSnapshot {
            registers: after.registers,
            xstate: after.xstate.clone(),
            mask: after.signal_mask,
        };
        self.census
            .consume(reservation, origin, consumption)
            .map_err(census_error)?;
        self.origins.remove(&task);
        for (kind, observed) in successors {
            let id = observed.task.task;
            if self.origins.contains_key(&id) {
                return Err(GateError::Refused(
                    "dynamic completed continuation already has another active origin",
                ));
            }
            let origin = self
                .census
                .insert(reservation, kind, observed.logical_pc, observed)
                .map_err(census_error)?;
            self.origins.insert(id, origin);
        }
        // Raw parent EXIT and newborn return-ready observations remain in their
        // immutable rows; refresh records bind them to the genuine neutral stops.
        self.refresh_all_same_pc(owner, reservation, task, until)?;
        Ok((source_page, expected_state))
    }

    fn finish_completed(
        &mut self,
        owner: &mut Owner,
        reservation: Reservation,
        index: usize,
        until: Instant,
    ) -> Result<(), GateError> {
        let (source_page, expected_state) =
            self.consume_completed(owner, reservation, index, until)?;
        let task = self.completion_history[index].before.task.task;
        let window = self.completion_history[index].window.take();
        #[cfg(test)]
        if self.completion_history[index].kernel_attempt.is_some() {
            owner.journal_fault_at(JournalFaultPoint::BeforeRebind)?;
        }
        self.rebind(owner, reservation, task, window, until)?;
        #[cfg(test)]
        if self.completion_history[index].kernel_attempt.is_some() {
            owner.journal_fault_at(JournalFaultPoint::AfterRebind)?;
        }
        // All application pages are NX here. While the completed private task
        // remains held, materialize any generic sibling interruption as its
        // genuine same-PC fetch, before source publication could grant it X.
        let tasks = self.native.check_admission_mm(owner, task)?.candidate.tasks;
        self.collect_interrupted_boundaries(owner, reservation, &tasks, until)?;
        self.settle_private_controls(owner, reservation, until)?;
        self.publish_page(owner, reservation, task, source_page, until)?;
        let final_state = self.observe_current(owner, task)?;
        if !same_state(&final_state, &expected_state) {
            return Err(GateError::Refused(
                "dynamic rearming changed the actual completed state",
            ));
        }
        self.completion_history[index].rearmed_generation = Some(self.domain.generation);
        self.ready.insert(task);
        if let CompletionEvidence::Native(completed) = &self.completion_history[index].evidence {
            for newborn in &completed.newborns {
                self.ready.insert(newborn.identity.task);
            }
        }
        Ok(())
    }

    pub(super) fn original_event_reply(
        &mut self,
        owner: &mut Owner,
        index: usize,
    ) -> Result<AdmissionReply, GateError> {
        let record = &self.completion_history[index];
        let CompletionEvidence::Event(observed) = &record.evidence else {
            return Err(GateError::Refused(
                "dynamic incomplete invocation has no actual event",
            ));
        };
        let task = observed.event.task.ok_or(GateError::Refused(
            "dynamic original event lost task identity",
        ))?;
        let event = match &observed.event.kind {
            DynamicEventKind::SignalDelivery(signal) => {
                let state = observed.state.as_ref().ok_or(GateError::Refused(
                    "dynamic original signal lacks held state",
                ))?;
                self.metrics.selected.native_signals =
                    self.metrics.selected.native_signals.checked_add(1).ok_or(
                        GateError::Refused("dynamic native signal counter exhausted"),
                    )?;
                DynamicAdmissionEvent::ApplicationSignal {
                    state: Box::new(DynamicAdmissionState {
                        task,
                        registers: state.registers,
                        xstate: state.xstate.clone(),
                        signal_mask: state.mask,
                    }),
                    signal: signal.clone(),
                    input: record.input.clone().map(Box::new),
                }
            }
            DynamicEventKind::TaskTerminal { status } => DynamicAdmissionEvent::TaskTerminal {
                task,
                status: *status,
                all_terminal: self
                    .native
                    .admission_snapshot()
                    .tasks()
                    .all(|task| matches!(task.state, TaskState::Terminal(_))),
            },
            _ => DynamicAdmissionEvent::Lifecycle(observed.event.clone()),
        };
        // This finite completion path cannot rearm arbitrary signal/control,
        // Exiting or terminal membership. Keep the original window/history and
        // all physical ownership, and close instead of claiming completion.
        self.close_completion(owner);
        Ok(AdmissionReply::Event(event))
    }

    pub(super) fn complete_collateral(
        &mut self,
        owner: &mut Owner,
        task: TaskId,
        pc: u64,
        until: Instant,
    ) -> Result<Option<AdmissionReply>, GateError> {
        let result = self.collateral_inner(owner, task, pc, until);
        if result.is_err() {
            self.close_completion(owner);
        }
        result
    }

    fn collateral_inner(
        &mut self,
        owner: &mut Owner,
        task: TaskId,
        pc: u64,
        until: Instant,
    ) -> Result<Option<AdmissionReply>, GateError> {
        if self.pending.is_some() || !self.running.is_empty() {
            return Err(GateError::Refused(
                "dynamic collateral invocation conflicts with existing execution",
            ));
        }
        owner.time_left(until, "dynamic collateral original transaction")?;
        let before = self.observe_current(owner, task)?;
        if before.logical_pc != pc || before.phase != StopPhase::UserCheckpoint {
            return Err(GateError::Refused(
                "dynamic collateral guard lacks normalized held state",
            ));
        }
        let origin = self
            .origins
            .get(&task)
            .copied()
            .ok_or(GateError::Refused("dynamic collateral origin is missing"))?;
        self.census
            .check_current_origin(origin, &before)
            .map_err(census_error)?;
        self.authenticate_guard(owner, task, pc, None, until)?;
        let guard: TrapGuard = self
            .domain
            .guards
            .get(&pc)
            .expect("authenticated guard")
            .clone();
        if guard.role() != TrapGuardRole::Collateral {
            return Err(GateError::Refused(
                "dynamic selected guard cannot bypass its provider",
            ));
        }
        crate::gate::domain::qualify_collateral(&guard)?;
        let reservation = self.reserve_transition(owner, 1, true, 1)?;
        self.check_completion_budget(owner, reservation, 1, true, 1)?;
        self.reserve_completion_events()?;
        self.completion_history
            .try_reserve(1)
            .map_err(|_| GateError::Refused("dynamic collateral history allocation failed"))?;
        let (_, invocation) = self.execution_id(owner.session)?;
        let window = {
            let mut held =
                HeldMmStop::acquire(owner, &mut self.native, &mut self.island, task, until)?;
            routes::restore_original(&mut held, &self.domain, pc, guard.original_bytes(), until)?
        };
        self.refresh_all_same_pc(owner, reservation, task, until)?;
        let actual = self.observe_current(owner, task)?;
        if actual.registers != before.registers
            || actual.xstate != before.xstate
            || actual.signal_mask != before.signal_mask
        {
            return Err(GateError::Refused(
                "dynamic collateral restoration changed its input",
            ));
        }
        self.check_completion_budget(owner, reservation, 1, true, 1)?;
        let current = self.native.admission_current(task)?;
        let state = TaskStateSnapshot {
            registers: actual.registers,
            xstate: actual.xstate.clone(),
            mask: actual.signal_mask,
        };
        // SAFETY: full source and exact MOV collateral qualification are held;
        // no provider is invoked and the closed interlock retains this window.
        let outcome = unsafe {
            native_selected::execute_collateral(
                owner,
                &mut self.native,
                &self.island,
                native_selected::CollateralInvocation {
                    stop: &current,
                    guard: &guard,
                    before: &state,
                },
                until,
            )?
        };
        let evidence = match outcome {
            OriginalOutcome::Completed(completed) => CompletionEvidence::Collateral(completed),
            OriginalOutcome::Event(event) => CompletionEvidence::Event(event),
        };
        self.verify_completion_extent(&evidence)?;
        let index = self.completion_history.len();
        self.completion_history.push(CompletionRecord {
            pending: None,
            invocation,
            before: actual,
            input: None,
            original: guard.original_bytes().to_vec(),
            evidence,
            window: Some(window),
            rearmed_generation: None,
            copied_events: 0,
            kernel_attempt: None,
        });
        self.retain_completion_events(index)?;
        self.account_completion(reservation, index)?;
        if matches!(
            &self.completion_history[index].evidence,
            CompletionEvidence::Event(_)
        ) {
            return self.original_event_reply(owner, index).map(Some);
        }
        self.finish_completed(owner, reservation, index, until)?;
        self.metrics.pages.collateral_completions = self
            .metrics
            .pages
            .collateral_completions
            .checked_add(1)
            .ok_or(GateError::Refused(
                "dynamic collateral completion counter exhausted",
            ))?;
        self.census
            .finish_reservation(reservation)
            .map_err(census_error)?;
        Ok(None)
    }
}

fn validate_cpu_trace(raw: &[u8; 128]) -> Result<(), GateError> {
    let signal = DynamicSignalInfo { raw: *raw };
    if signal.signal() != libc::SIGTRAP || signal.code() != libc::TRAP_TRACE {
        return Err(GateError::Refused(
            "dynamic completion lost actual CPU trace provenance",
        ));
    }
    Ok(())
}

/// The native selected CPU evidence and its class binding. The operation and
/// `next_pc` come from the record's own input and `after_rip` from its current
/// held state; the evidence supplies only its own trap facts. A class
/// instruction completes only by its breakpoint, so a CPU trace for one is
/// refused: a single-step site that was missed cannot pass silently.
fn validate_native_cpu_evidence(
    operation: Operation,
    next_pc: u64,
    evidence: &OriginalEvidence,
    after_rip: u64,
) -> Result<(), GateError> {
    let class = crate::gate::domain::operation_steps_by_breakpoint(operation);
    let (raw, planted_at, trap_rip, orig_rax) = match evidence {
        OriginalEvidence::CpuTrace { .. } if class => {
            return Err(GateError::Refused("class requires breakpoint evidence"));
        }
        OriginalEvidence::CpuTrace { raw } => return validate_cpu_trace(raw),
        OriginalEvidence::CpuBreakpoint {
            raw,
            planted_at,
            trap_rip,
            orig_rax,
        } => (raw, *planted_at, *trap_rip, *orig_rax),
        OriginalEvidence::Syscall(_) => {
            return Err(GateError::Refused(
                "dynamic CPU completion has syscall evidence",
            ));
        }
    };
    let signal = DynamicSignalInfo { raw: *raw };
    if !class {
        return Err(GateError::Refused(
            "dynamic breakpoint evidence for a non-class instruction",
        ));
    }
    if planted_at != next_pc {
        return Err(GateError::Refused(
            "dynamic breakpoint is not at the record's successor",
        ));
    }
    if planted_at.checked_add(1) != Some(trap_rip) {
        return Err(GateError::Refused(
            "dynamic breakpoint trap address differs",
        ));
    }
    if orig_rax != u64::MAX {
        return Err(GateError::Refused("dynamic breakpoint orig_rax is not -1"));
    }
    if signal.signal() != libc::SIGTRAP || signal.code() != libc::SI_KERNEL {
        return Err(GateError::Refused(
            "dynamic completion lost actual breakpoint provenance",
        ));
    }
    if after_rip != planted_at {
        return Err(GateError::Refused(
            "dynamic breakpoint completion is not rewound to its successor",
        ));
    }
    Ok(())
}

/// How a NativeCompleted stop was trapped, from the retained evidence of the
/// completion that produced it. It selects that stop's one accepted si_code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CompletionTrapKind {
    /// A ptrace single-step, TRAP_TRACE: a collateral MOV, and every
    /// NativeCompleted stop without a native breakpoint record, as before.
    SingleStep,
    /// The INT3 planted at a class instruction's successor, SI_KERNEL.
    Breakpoint,
}

/// Whether a NativeCompleted stop's raw si_code is exactly its completion's
/// trap. Each kind accepts one code, and neither accepts the other's.
pub(super) fn native_completion_code_matches(kind: CompletionTrapKind, code: i32) -> bool {
    match kind {
        CompletionTrapKind::SingleStep => code == libc::TRAP_TRACE,
        CompletionTrapKind::Breakpoint => code == libc::SI_KERNEL,
    }
}

impl AdmissionOwner {
    /// The trap kind of the held NativeCompleted stop `current`. It is a
    /// breakpoint only when a retained native (never collateral) completion
    /// record holds exactly this stop with breakpoint evidence. Every other
    /// NativeCompleted stop keeps the single-step trap.
    pub(super) fn native_completion_trap(&self, current: &AdmissionStop) -> CompletionTrapKind {
        for record in self.completion_history.iter().rev() {
            if let CompletionEvidence::Native(completed) = &record.evidence
                && completed.stop == *current
                && matches!(completed.evidence, OriginalEvidence::CpuBreakpoint { .. })
            {
                return CompletionTrapKind::Breakpoint;
            }
        }
        CompletionTrapKind::SingleStep
    }
}

pub(super) fn same_state(observed: &ObservedStop, state: &TaskStateSnapshot) -> bool {
    observed.registers == state.registers
        && observed.xstate == state.xstate
        && observed.signal_mask == state.mask
}

fn kernel_observation(
    event: &DynamicEvent,
    state: &TaskStateSnapshot,
    phase: StopPhase,
) -> Result<ObservedStop, GateError> {
    let token = event
        .stop_token()
        .ok_or(GateError::Refused(
            "dynamic kernel completion evidence lacks a true stop",
        ))?
        .clone();
    let task = event.task.ok_or(GateError::Refused(
        "dynamic kernel completion evidence lacks an incarnation",
    ))?;
    let valid = match (&event.kind, phase) {
        (DynamicEventKind::SyscallEntry { number, .. }, StopPhase::SyscallEntry { syscall }) => {
            *number == syscall
        }
        (
            DynamicEventKind::SyscallExit { result, is_error },
            StopPhase::ParentSyscallExit {
                result: expected,
                is_error: error,
                ..
            },
        ) => *result == expected && *is_error == error,
        (
            DynamicEventKind::Newborn { parent },
            StopPhase::NewbornReturnReady {
                parent: expected,
                syscall,
            },
        ) => parent.task == expected && syscall == libc::SYS_clone as u64,
        _ => false,
    };
    if !valid || token.task != Some(task.task) || token.tid != event.tid {
        return Err(GateError::Refused(
            "dynamic kernel completion event and phase differ",
        ));
    }
    Ok(ObservedStop {
        token,
        task,
        logical_pc: state.registers.rip,
        registers: state.registers,
        xstate: state.xstate.clone(),
        signal_mask: state.mask,
        phase,
        signal: None,
    })
}
