/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! One original selected invocation on the existing owner thread.
//!
//! This transport holds siblings but has no publication lease while original
//! instructions run. The caller owns source restoration/rearming and policy;
//! every native stop, creation pairing and physical cleanup remains Owner's.
use super::kernel_journal::{
    KernelAttemptHandle, KernelAttemptId, KernelReleasePhase, KernelStateSlot,
};
use super::lifecycle::admission::ResumeMode;
use super::trusted::{AdmissionPhase, AdmissionStop, TaskStateSnapshot, TrustedIsland};
use super::*;
use crate::gate::domain::{
    BreakpointStep, BreakpointStopFacts, CountedRefusal, classify_breakpoint_stop,
    operation_steps_by_breakpoint, successor_mapping,
};
use crate::lifecycle::TaskId;
use crate::selected::{Operation, SelectedInput, SyscallAbi, SyscallAliases};
use crate::trap_coverage::{TrapGuard, TrapGuardRole};
use iced_x86::Register;

#[cfg(test)]
mod breakpoint_tests;
mod exec;
pub(in crate::linux::remote::dynamic::owner) use exec::{
    ExecExitReady, ExecInvocation, ExecObservation, ExecRelease, ExecTransition, execute_exec,
};
pub(in crate::linux::remote::dynamic::owner) use planted::PlantedBreakpoint;

/// Fail-closed semantic xstate check for live-vs-live authentication:
/// `NotComparable` and `Different` both refuse, with the helper's named
/// reason or the caller's message.
fn require_xstate_semantic_eq(
    actual: &[u8],
    expected: &[u8],
    differs: &'static str,
) -> Result<(), LaunchError> {
    use liteinst::trampoline::{SavedExtendedStateLayout, XstateSemanticEq};
    match SavedExtendedStateLayout::xstate_semantic_eq(actual, expected) {
        XstateSemanticEq::Equal => Ok(()),
        XstateSemanticEq::Different => Err(LaunchError::Invalid(differs)),
        XstateSemanticEq::NotComparable(reason) => Err(LaunchError::Invalid(reason)),
    }
}

pub(in crate::linux::remote::dynamic) struct OriginalInvocation<'a> {
    pub(in crate::linux::remote::dynamic) stop: &'a AdmissionStop,
    pub(in crate::linux::remote::dynamic) input: &'a SelectedInput,
    pub(in crate::linux::remote::dynamic) before_xstate: &'a [u8],
    pub(in crate::linux::remote::dynamic) before_mask: u64,
    pub(in crate::linux::remote::dynamic) journal: Option<KernelAttemptHandle>,
}

pub(in crate::linux::remote::dynamic) enum OriginalOutcome {
    Completed(Box<OriginalCompletion>),
    /// The actual event remains held/terminal according to its exact native
    /// kind. Signal, control, anticipated exit and terminal are never completions.
    Event(Box<OriginalEvent>),
}

pub(in crate::linux::remote::dynamic) struct OriginalCompletion {
    pub(in crate::linux::remote::dynamic) stop: AdmissionStop,
    pub(in crate::linux::remote::dynamic) state: TaskStateSnapshot,
    pub(in crate::linux::remote::dynamic) evidence: OriginalEvidence,
    /// Actual creation and newborn notifications, retained as historical facts.
    /// Their old stop tokens cannot authorize release after private bridges.
    pub(in crate::linux::remote::dynamic) events: Vec<DynamicEvent>,
    /// Actual neutral user-return stops for each newly authenticated shared-mm task.
    pub(in crate::linux::remote::dynamic) newborns: Vec<AdmissionStop>,
}

pub(in crate::linux::remote::dynamic) enum OriginalEvidence {
    CpuTrace {
        raw: [u8; 128],
    },
    /// A class instruction run to the INT3 planted at its successor: the trap's
    /// raw siginfo, the planted address, and the trap RIP and orig_rax, all
    /// read before the rewind. Completion re-derives the successor from the
    /// record's own instruction.
    CpuBreakpoint {
        raw: [u8; 128],
        planted_at: u64,
        trap_rip: u64,
        orig_rax: u64,
    },
    Syscall(Box<OriginalSyscallEvidence>),
}

pub(in crate::linux::remote::dynamic) struct OriginalSyscallEvidence {
    pub(in crate::linux::remote::dynamic) attempt: KernelAttemptId,
    pub(in crate::linux::remote::dynamic) entry: DynamicEvent,
    pub(in crate::linux::remote::dynamic) entry_state: TaskStateSnapshot,
    pub(in crate::linux::remote::dynamic) exit: DynamicEvent,
    pub(in crate::linux::remote::dynamic) exit_state: TaskStateSnapshot,
    /// Actual automatic return-ready observations made before any return
    /// bridge, each bound to its resulting private user-return checkpoint.
    pub(in crate::linux::remote::dynamic) newborns: Vec<OriginalNewbornEvidence>,
}

pub(in crate::linux::remote::dynamic) struct OriginalNewbornEvidence {
    pub(in crate::linux::remote::dynamic) event: DynamicEvent,
    pub(in crate::linux::remote::dynamic) before_bridge: TaskStateSnapshot,
    pub(in crate::linux::remote::dynamic) after_bridge: AdmissionStop,
}

pub(in crate::linux::remote::dynamic) struct OriginalEvent {
    pub(in crate::linux::remote::dynamic) event: DynamicEvent,
    /// None only for a real terminal or internally resumed TaskExiting event.
    pub(in crate::linux::remote::dynamic) state: Option<TaskStateSnapshot>,
    pub(in crate::linux::remote::dynamic) events: Vec<DynamicEvent>,
}

/// # Safety
/// The frontend consumed one exact native provider invocation. It authenticated
/// every original instruction byte, made its complete fetch range executable,
/// kept all sibling application tasks held, and retains the closed rearm/release
/// interlock. No publication lease exists during this call. Its syscall policy
/// rejects all unqualified writers, mapping changes, signal restoration and
/// ownership changes before this permit; only the explicitly qualified same-mm
/// clone is supported here. TF/RF provenance at inserted guards is certified by
/// the frontend's unchanged entry contract. Every returned event/continuation
/// must be independently rearmed before any original release.
///
/// A breakpoint-step refusal that a gate metric counts is also reported, typed,
/// in `counted`; the returned error carries only its name.
pub(in crate::linux::remote::dynamic) unsafe fn execute(
    owner: &mut Owner,
    native: &mut lifecycle::NativeLifecycle,
    island: &TrustedIsland,
    invocation: OriginalInvocation<'_>,
    until: Instant,
    counted: &mut Option<CountedRefusal>,
) -> Result<OriginalOutcome, LaunchError> {
    let result = execute_inner(owner, native, island, invocation, None, counted, until);
    if let Err(error) = &result {
        owner
            .kernel_journal
            .fail_active(kernel_journal::failure_kind(error));
        owner.closing = true;
        owner.cancel.store(true, Ordering::Release);
    }
    result
}

/// A private observer owned by the mapping transaction. Raw mapping and kernel
/// captures are independently attempted before dispatch. The typed callbacks
/// then require fully validated native ENTRY/EXIT. No observation grants
/// execution permission or replaces the original syscall.
pub(in crate::linux::remote::dynamic::owner) trait MappingObservation {
    fn raw(&mut self, tid: i32, status: i32) -> Result<(), LaunchError>;
    fn entry(&mut self, event: &DynamicEvent, state: &TaskStateSnapshot)
    -> Result<(), LaunchError>;
    fn exit(&mut self, event: &DynamicEvent, state: &TaskStateSnapshot) -> Result<(), LaunchError>;
}

/// Execute the one original mapping syscall in a separate sealed window.
///
/// # Safety
/// In addition to the state, instruction and sibling obligations of `execute`,
/// the caller owns the non-cloneable whole-domain mapping window. It restored
/// original source and logical permissions, checked this exact syscall's owned
/// affected range against every retained continuation, and reserved its raw
/// observations before effects. There is exactly one task in the mm. No
/// original return is released: the caller must quarantine the result and
/// commit a freshly authenticated source set before any ordinary release.
pub(in crate::linux::remote::dynamic::owner) unsafe fn execute_mapping(
    owner: &mut Owner,
    native: &mut lifecycle::NativeLifecycle,
    island: &TrustedIsland,
    invocation: OriginalInvocation<'_>,
    observation: &mut dyn MappingObservation,
    until: Instant,
) -> Result<OriginalOutcome, LaunchError> {
    let result = (|| {
        if !matches!(
            invocation.input.instruction().operation(),
            Operation::Syscall {
                abi: SyscallAbi::LinuxX64
            }
        ) || invocation.input.instruction().bytes() != [0x0f, 0x05]
            || !matches!(
                invocation.input.registers().rax as libc::c_long,
                libc::SYS_mmap | libc::SYS_mprotect | libc::SYS_munmap
            )
            || native
                .check_admission_mm(owner, invocation.stop.identity.task)?
                .candidate
                .tasks
                .len()
                != 1
        {
            return Err(LaunchError::Invalid(
                "mapping window lacks one native64 original syscall",
            ));
        }
        // A mapping syscall plants no breakpoint, so nothing here is counted.
        let mut counted = None;
        execute_inner(
            owner,
            native,
            island,
            invocation,
            Some(observation),
            &mut counted,
            until,
        )
    })();
    if let Err(error) = &result {
        owner
            .kernel_journal
            .fail_active(kernel_journal::failure_kind(error));
        owner.closing = true;
        owner.cancel.store(true, Ordering::Release);
    }
    result
}

fn execute_inner(
    owner: &mut Owner,
    native: &mut lifecycle::NativeLifecycle,
    island: &TrustedIsland,
    invocation: OriginalInvocation<'_>,
    observation: Option<&mut dyn MappingObservation>,
    counted: &mut Option<CountedRefusal>,
    until: Instant,
) -> Result<OriginalOutcome, LaunchError> {
    owner.time_left(until, "native selected invocation")?;
    native.require_admission_stop(invocation.stop)?;
    if !native.admission_events_empty() {
        return Err(LaunchError::Invalid(
            "native selected invocation has undrained lifecycle events",
        ));
    }
    let id = invocation.stop.identity.task;
    let membership = native.check_admission_mm(owner, id)?;
    if membership.address_space != island.address_space
        || membership.generation != island.generation
    {
        return Err(LaunchError::Invalid(
            "native selected island identity differs",
        ));
    }
    let input = invocation.input;
    let instruction = input.instruction();
    let before = input.registers();
    if before.rip != instruction.logical_pc()
        || before.cs != 0x33
        || before.eflags & 0x100 != 0
        || invocation.before_xstate.len() > MAX_XSTATE
    {
        return Err(LaunchError::Invalid(
            "native selected input ABI, PC or flags differ",
        ));
    }
    match instruction.operation() {
        Operation::Syscall {
            abi: SyscallAbi::LinuxX64,
        } => {
            if before.rax > i32::MAX as u64 || before.rax & 0x4000_0000 != 0 {
                return Err(LaunchError::Invalid(
                    "native selected syscall personality is unqualified",
                ));
            }
            if matches!(
                before.rax as libc::c_long,
                libc::SYS_fork
                    | libc::SYS_vfork
                    | libc::SYS_clone3
                    | libc::SYS_execve
                    | libc::SYS_execveat
                    | libc::SYS_rt_sigreturn
            ) {
                return Err(LaunchError::Invalid(
                    "native selected syscall changes an unsupported ownership profile",
                ));
            }
        }
        Operation::Syscall { .. } => {
            return Err(LaunchError::Invalid(
                "native selected syscall alias is unqualified",
            ));
        }
        _ => {}
    }
    // Re-decode the exact complete encoding, independently of a stored plan.
    let decoded = crate::selected::decode(
        instruction.logical_pc(),
        instruction.bytes(),
        &SyscallAliases::new(),
    )
    .map_err(|_| LaunchError::Invalid("native selected original decode differs"))?;
    if decoded != *instruction || decoded.bytes().len() != instruction.bytes().len() {
        return Err(LaunchError::Invalid(
            "native selected instruction is not exact and complete",
        ));
    }
    let saved = TaskStateSnapshot {
        registers: *before,
        xstate: invocation.before_xstate.to_vec(),
        mask: invocation.before_mask,
    };
    if TaskStateSnapshot::read(invocation.stop.token.tid)? != saved {
        return Err(LaunchError::Invalid(
            "native selected full before-state differs",
        ));
    }
    let mut siblings = Vec::new();
    for &task in &membership.candidate.tasks {
        if task != id {
            let token = native.admission_held_token(task)?;
            siblings.push((task, token.clone(), TaskStateSnapshot::read(token.tid)?));
        }
    }
    island.verify(invocation.stop.token.tid)?;
    verify_original(
        invocation.stop.token.tid,
        instruction.logical_pc(),
        instruction.bytes(),
    )?;
    let result = (|| {
        let mut current = invocation.stop.clone();
        // The upper-bound interrupt credit is settled only by fresh real neutral
        // stops. The original instruction is never replayed to settle control.
        while native.admission_interrupt_credit(current.token.tid)? != 0 {
            let setup = trusted::temporary(&saved.registers, island.trap());
            current = trusted::execute(
                owner,
                native,
                &current,
                (island.trap(), &[0xcc]),
                setup,
                true,
                until,
            )?
            .1;
        }
        if TaskStateSnapshot::read(current.token.tid)? != saved {
            return Err(LaunchError::Invalid(
                "native selected interruption settlement changed state",
            ));
        }
        verify_siblings(owner, native, &siblings)?;
        verify_original(
            current.token.tid,
            instruction.logical_pc(),
            instruction.bytes(),
        )?;
        let syscall = matches!(instruction.operation(), Operation::Syscall { .. });
        if syscall != invocation.journal.is_some() {
            return Err(LaunchError::Invalid(
                "native syscall journal binding is missing or unexpected",
            ));
        }
        if let Some(handle) = invocation.journal {
            owner
                .kernel_journal
                .check_invocation(handle, &current, input, &saved, until)?;
        }
        if let Some(handle) = invocation.journal {
            owner.kernel_journal.release_attempt(
                handle,
                KernelReleasePhase::Original,
                &current.token,
            )?;
        }
        owner.time_left(until, "native selected invocation")?;
        // Every non-syscall operation is a register-only class instruction. It
        // runs to an INT3 planted at its successor, never by single-step: on
        // AMD under Hyper-V a single-step trap can be lost.
        let planted = if syscall {
            None
        } else {
            if !operation_steps_by_breakpoint(instruction.operation()) {
                return Err(LaunchError::Invalid(
                    "native selected operation has no breakpoint step",
                ));
            }
            // The successor precondition is the one check shared with the
            // gates. Its typed refusal goes to the caller's gate counter.
            let maps = read_maps(current.token.tid)?;
            if let Err(refusal) = successor_mapping(&maps, instruction.next_pc()) {
                *counted = Some(refusal);
                return Err(LaunchError::Invalid(refusal.reason()));
            }
            let token = planted::plant(&current, instruction.logical_pc(), instruction.next_pc())?;
            // Defence in depth, inert by construction: `plant` set planted_at
            // from this same next_pc, so this check cannot fail today. It keeps
            // a future plant site from binding a token to another address.
            token.check_successor(instruction.next_pc())?;
            Some(token)
        };
        // The scope restores the successor on every path, an early return too.
        // It may skip that only when the task dies as the sole task of its mm.
        let sole_task = siblings.is_empty();
        let scope = planted.as_ref().map(|token| token.scope(sole_task));
        let mode = match planted {
            Some(token) => ResumeMode::Breakpoint(token),
            None => ResumeMode::Syscall,
        };
        // SAFETY: the outer caller supplied the exact original permit; all
        // native membership/source/state checks above hold at this release. A
        // breakpoint token is bound to this stop and to this successor.
        unsafe {
            native.begin_admission_original_mode(owner, &current, mode)?;
        }
        if let Some(handle) = invocation.journal {
            owner.kernel_journal.release_succeeded(
                handle,
                KernelReleasePhase::Original,
                &current.token,
            )?;
        }
        let validate = |after: &RegisterSnapshot| {
            input
                .validate_native_completion(after)
                .map(|_| ())
                .map_err(|_| {
                    LaunchError::Invalid("native selected full register completion differs")
                })
        };
        let outcome = if let Some(scope) = scope {
            run_cpu_breakpoint(
                owner,
                native,
                (&current, &saved),
                scope,
                counted,
                until,
                validate,
            )?
        } else {
            run_syscall(
                owner,
                native,
                island,
                (&current, &saved, invocation),
                observation,
                until,
            )?
        };
        verify_siblings(owner, native, &siblings)?;
        // The caller has not yet rearmed these bytes. Unexpected changes do not
        // turn a native observation into a completed publication.
        if matches!(&outcome, OriginalOutcome::Completed(_))
            || matches!(&outcome, OriginalOutcome::Event(event) if event.state.is_some())
        {
            verify_original(
                current.token.tid,
                instruction.logical_pc(),
                instruction.bytes(),
            )?;
        }
        // A real terminal or internally resumed Exiting task has no readable
        // selected stop. Its outcome grants no publication/release authority.
        Ok(outcome)
    })();
    if result.is_err() {
        owner.closing = true;
        owner.cancel.store(true, Ordering::Release);
    }
    result
}

pub(in crate::linux::remote::dynamic) struct CollateralInvocation<'a> {
    pub(in crate::linux::remote::dynamic) stop: &'a AdmissionStop,
    pub(in crate::linux::remote::dynamic) guard: &'a TrapGuard,
    pub(in crate::linux::remote::dynamic) before: &'a TaskStateSnapshot,
}

/// Execute only the existing explicitly qualified collateral immediate MOV
/// profile. There is no selected provider invocation or generic interpreter.
///
/// # Safety
/// The same whole-mm hold, exact original bytes/RX, saved-continuation and
/// closed rearm/release interlock required by `execute` apply. The current
/// private stop follows an authenticated owned collateral guard, with its RIP
/// normalized by a genuine neutral checkpoint and no invented kernel stop.
pub(in crate::linux::remote::dynamic) unsafe fn execute_collateral(
    owner: &mut Owner,
    native: &mut lifecycle::NativeLifecycle,
    island: &TrustedIsland,
    invocation: CollateralInvocation<'_>,
    until: Instant,
) -> Result<OriginalOutcome, LaunchError> {
    let result = (|| {
        owner.time_left(until, "native collateral invocation")?;
        native.require_admission_stop(invocation.stop)?;
        let guard = invocation.guard;
        if guard.role() != TrapGuardRole::Collateral || !native.admission_events_empty() {
            return Err(LaunchError::Invalid(
                "collateral invocation role or event queue differs",
            ));
        }
        crate::gate::domain::qualify_collateral(guard).map_err(|_| {
            LaunchError::Invalid("collateral instruction lacks native-step qualification")
        })?;
        let before = invocation.before;
        if before.registers.rip != guard.address()
            || before.registers.cs != 0x33
            || before.registers.orig_rax != u64::MAX
            || before.registers.eflags & (0x100 | 0x10000) != 0
            || before.xstate.len() > MAX_XSTATE
            || TaskStateSnapshot::read(invocation.stop.token.tid)? != *before
        {
            return Err(LaunchError::Invalid(
                "collateral full before-state or guard metadata differs",
            ));
        }
        let membership = native.check_admission_mm(owner, invocation.stop.identity.task)?;
        if membership.address_space != island.address_space
            || membership.generation != island.generation
        {
            return Err(LaunchError::Invalid("collateral island identity differs"));
        }
        let mut siblings = Vec::new();
        for &task in &membership.candidate.tasks {
            if task != invocation.stop.identity.task {
                let token = native.admission_held_token(task)?;
                siblings.push((task, token.clone(), TaskStateSnapshot::read(token.tid)?));
            }
        }
        let expected = collateral_after(guard, &before.registers)?;
        island.verify(invocation.stop.token.tid)?;
        verify_original(
            invocation.stop.token.tid,
            guard.address(),
            guard.original_bytes(),
        )?;
        let mut current = invocation.stop.clone();
        while native.admission_interrupt_credit(current.token.tid)? != 0 {
            let setup = trusted::temporary(&before.registers, island.trap());
            current = trusted::execute(
                owner,
                native,
                &current,
                (island.trap(), &[0xcc]),
                setup,
                true,
                until,
            )?
            .1;
        }
        if TaskStateSnapshot::read(current.token.tid)? != *before {
            return Err(LaunchError::Invalid(
                "collateral interruption settlement changed state",
            ));
        }
        verify_siblings(owner, native, &siblings)?;
        verify_original(current.token.tid, guard.address(), guard.original_bytes())?;
        owner.time_left(until, "native collateral invocation")?;
        // SAFETY: caller supplies the exact collateral-only permit; source,
        // complete native hold and before-state were independently checked.
        // A qualified immediate MOV is never intercepted; it keeps SINGLESTEP.
        unsafe {
            native.begin_admission_original_mode(owner, &current, ResumeMode::Step)?;
        }
        let outcome = run_cpu(owner, native, &current, before, until, |after| {
            if *after != expected {
                return Err(LaunchError::Invalid(
                    "collateral full register completion differs",
                ));
            }
            Ok(())
        })?;
        verify_siblings(owner, native, &siblings)?;
        if matches!(&outcome, OriginalOutcome::Completed(_))
            || matches!(&outcome, OriginalOutcome::Event(event) if event.state.is_some())
        {
            verify_original(current.token.tid, guard.address(), guard.original_bytes())?;
        }
        Ok(outcome)
    })();
    if result.is_err() {
        owner.closing = true;
        owner.cancel.store(true, Ordering::Release);
    }
    result
}

fn collateral_after(
    guard: &TrapGuard,
    before: &RegisterSnapshot,
) -> Result<RegisterSnapshot, LaunchError> {
    let instruction = Decoder::with_ip(
        64,
        guard.original_bytes(),
        guard.address(),
        DecoderOptions::NONE,
    )
    .decode();
    if instruction.is_invalid() || instruction.len() != guard.original_bytes().len() {
        return Err(LaunchError::Invalid(
            "collateral decode is not exact and complete",
        ));
    }
    let (width, value) = match instruction.code() {
        Code::Mov_r16_imm16 => (16, u64::from(instruction.immediate16())),
        Code::Mov_r32_imm32 => (32, u64::from(instruction.immediate32())),
        Code::Mov_r64_imm64 => (64, instruction.immediate64()),
        _ => {
            return Err(LaunchError::Invalid(
                "collateral instruction is not a qualified immediate MOV",
            ));
        }
    };
    let mut after = *before;
    let destination = match instruction.op0_register() {
        Register::AX | Register::EAX | Register::RAX => &mut after.rax,
        Register::CX | Register::ECX | Register::RCX => &mut after.rcx,
        Register::DX | Register::EDX | Register::RDX => &mut after.rdx,
        Register::BX | Register::EBX | Register::RBX => &mut after.rbx,
        Register::SP | Register::ESP | Register::RSP => &mut after.rsp,
        Register::BP | Register::EBP | Register::RBP => &mut after.rbp,
        Register::SI | Register::ESI | Register::RSI => &mut after.rsi,
        Register::DI | Register::EDI | Register::RDI => &mut after.rdi,
        Register::R8W | Register::R8D | Register::R8 => &mut after.r8,
        Register::R9W | Register::R9D | Register::R9 => &mut after.r9,
        Register::R10W | Register::R10D | Register::R10 => &mut after.r10,
        Register::R11W | Register::R11D | Register::R11 => &mut after.r11,
        Register::R12W | Register::R12D | Register::R12 => &mut after.r12,
        Register::R13W | Register::R13D | Register::R13 => &mut after.r13,
        Register::R14W | Register::R14D | Register::R14 => &mut after.r14,
        Register::R15W | Register::R15D | Register::R15 => &mut after.r15,
        _ => {
            return Err(LaunchError::Invalid(
                "collateral MOV destination is not a full GPR",
            ));
        }
    };
    *destination = if width == 16 {
        (*destination & !0xffff) | value
    } else {
        value
    };
    after.rip = guard
        .address()
        .checked_add(guard.original_bytes().len() as u64)
        .ok_or(LaunchError::Invalid("collateral continuation overflow"))?;
    // Guard input has orig_rax=MAX and clear RF; the real debug trap must retain
    // all untouched flags, kernel metadata, segments and every other register.
    Ok(after)
}

fn verify_original(tid: i32, pc: u64, bytes: &[u8]) -> Result<(), LaunchError> {
    if bytes.is_empty() || bytes.len() > 15 || read_memory(tid, pc, bytes.len())? != bytes {
        return Err(LaunchError::Invalid(
            "native selected original bytes differ",
        ));
    }
    let end = pc
        .checked_add(bytes.len() as u64)
        .ok_or(LaunchError::Invalid("native selected range overflow"))?;
    let mut cursor = pc;
    for mapping in read_maps(tid)? {
        if mapping.end <= cursor || mapping.start >= end {
            continue;
        }
        if mapping.start > cursor || mapping.permissions != "r-xp" {
            return Err(LaunchError::Invalid(
                "native selected fetch range is not immutable private RX",
            ));
        }
        cursor = mapping.end.min(end);
    }
    if cursor != end {
        return Err(LaunchError::Invalid(
            "native selected fetch range contains a hole",
        ));
    }
    Ok(())
}

fn verify_siblings(
    owner: &Owner,
    native: &lifecycle::NativeLifecycle,
    siblings: &[(TaskId, DynamicStop, TaskStateSnapshot)],
) -> Result<(), LaunchError> {
    for (task, token, state) in siblings {
        if native.admission_held_token(*task)? != *token
            || !owner.stopped.contains_key(&token.tid)
            || !owner.owned.contains(&token.tid)
            || owner.handles.get(&token.tid).is_none_or(broker::hup)
            || TaskStateSnapshot::read(token.tid)? != *state
        {
            return Err(LaunchError::Invalid(
                "original selected invocation changed a held sibling",
            ));
        }
    }
    Ok(())
}

fn run_cpu(
    owner: &mut Owner,
    native: &mut lifecycle::NativeLifecycle,
    current: &AdmissionStop,
    before: &TaskStateSnapshot,
    until: Instant,
    validate: impl FnOnce(&RegisterSnapshot) -> Result<(), LaunchError>,
) -> Result<OriginalOutcome, LaunchError> {
    let (tid, status) = owner.wait_raw(until, "native selected CPU completion")?;
    if tid != current.token.tid {
        return Err(LaunchError::Invalid(
            "sibling event during native selected CPU instruction",
        ));
    }
    if libc::WIFSTOPPED(status) && libc::WSTOPSIG(status) == libc::SIGTRAP && status >> 16 == 0 {
        let mut raw = [0_u8; 128];
        ptrace(libc::PTRACE_GETSIGINFO, tid, 0, raw.as_mut_ptr() as usize)?;
        let signal = DynamicSignalInfo { raw };
        if signal.signal() == libc::SIGTRAP && signal.code() == libc::TRAP_TRACE {
            let after = TaskStateSnapshot::read(tid)?;
            validate(&after.registers)?;
            if after.mask != before.mask {
                return Err(LaunchError::Invalid(
                    "native selected CPU changed XSTATE or signal mask",
                ));
            }
            require_xstate_semantic_eq(
                &after.xstate,
                &before.xstate,
                "native selected CPU changed XSTATE or signal mask",
            )?;
            let stop = native.finish_admission_execution(
                tid,
                after.registers.rip,
                AdmissionPhase::NativeCompleted,
            )?;
            return Ok(OriginalOutcome::Completed(Box::new(OriginalCompletion {
                stop,
                state: after,
                evidence: OriginalEvidence::CpuTrace { raw },
                events: Vec::new(),
                newborns: Vec::new(),
            })));
        }
    }
    let event = native
        .observe_admission_other(owner, tid, status)?
        .ok_or(LaunchError::Invalid(
            "selected CPU instruction has an unresolved lifecycle event",
        ))?;
    retained_event(owner, native, event, Vec::new())
}

/// One stop after the PTRACE_CONT into the INT3 planted at the successor of a
/// selected class instruction. The planted word is restored and read back
/// before any stop is acted on. The accepted stop is SIGTRAP with SI_KERNEL at
/// the successor plus one with orig_rax -1: the RIP-delta check on the trap
/// address minus one, judged before the rewind. Every other stop is classified
/// by its RIP. The rewind is a register write with readback; the complete
/// register, mask and xstate checks then run on the rewound state. A counted
/// refusal is also reported, typed, in `counted`.
fn run_cpu_breakpoint(
    owner: &mut Owner,
    native: &mut lifecycle::NativeLifecycle,
    original: (&AdmissionStop, &TaskStateSnapshot),
    mut scope: planted::BreakpointScope,
    counted: &mut Option<CountedRefusal>,
    until: Instant,
    validate: impl FnOnce(&RegisterSnapshot) -> Result<(), LaunchError>,
) -> Result<OriginalOutcome, LaunchError> {
    let (current, before) = original;
    let (tid, status) = owner.wait_raw(until, "native selected CPU completion")?;
    if tid != current.token.tid {
        return Err(LaunchError::Invalid(
            "sibling event during native selected CPU instruction",
        ));
    }
    if !libc::WIFSTOPPED(status) {
        // An exit or kill status, already reaped. The planted text went with
        // the task only if it was the sole task of its mm; otherwise the
        // restore must succeed, or the session closes.
        scope.after_terminal()?;
        let event =
            native
                .observe_admission_other(owner, tid, status)?
                .ok_or(LaunchError::Invalid(
                    "selected CPU instruction has an unresolved lifecycle event",
                ))?;
        return retained_event(owner, native, event, Vec::new());
    }
    scope.finish()?;
    let planted_at = scope.planted_at();
    let mut raw = [0_u8; 128];
    let signal = if status >> 16 == 0 {
        ptrace(libc::PTRACE_GETSIGINFO, tid, 0, raw.as_mut_ptr() as usize)?;
        let info = DynamicSignalInfo { raw };
        Some((info.signal(), info.code()))
    } else {
        None
    };
    let registers = read_registers(tid)?;
    let pre_state_intact = registers.rip == before.registers.rip && same_pre_state(tid, before)?;
    let verdict = classify_breakpoint_stop(
        &BreakpointStopFacts {
            pc: before.registers.rip,
            planted_at,
            signal,
            rip: registers.rip,
            orig_rax: registers.orig_rax,
            pre_state_intact,
        },
        "native selected full register completion differs",
    );
    match verdict {
        BreakpointStep::Completed => {}
        BreakpointStep::NotExecuted => {
            // The signal arrived before the instruction ran: the existing
            // signal-before-execution handling, with the text restored.
            let event =
                native
                    .observe_admission_other(owner, tid, status)?
                    .ok_or(LaunchError::Invalid(
                        "selected CPU instruction has an unresolved lifecycle event",
                    ))?;
            return retained_event(owner, native, event, Vec::new());
        }
        BreakpointStep::InterruptedAfterRetirement => {
            let refusal = CountedRefusal::InterruptedAfterRetirement;
            *counted = Some(refusal);
            return Err(LaunchError::Invalid(refusal.reason()));
        }
        BreakpointStep::Refused(reason) => return Err(LaunchError::Invalid(reason)),
    }
    let mut rewound = registers;
    rewound.rip = planted_at;
    set_registers(tid, &rewound)?;
    if read_registers(tid)? != rewound {
        return Err(LaunchError::Invalid("native step rewind did not verify"));
    }
    let after = TaskStateSnapshot::read(tid)?;
    validate(&after.registers)?;
    if after.mask != before.mask {
        return Err(LaunchError::Invalid(
            "native selected CPU changed XSTATE or signal mask",
        ));
    }
    require_xstate_semantic_eq(
        &after.xstate,
        &before.xstate,
        "native selected CPU changed XSTATE or signal mask",
    )?;
    let stop = native.finish_admission_execution(
        tid,
        after.registers.rip,
        AdmissionPhase::NativeCompleted,
    )?;
    Ok(OriginalOutcome::Completed(Box::new(OriginalCompletion {
        stop,
        state: after,
        evidence: OriginalEvidence::CpuBreakpoint {
            raw,
            planted_at,
            trap_rip: registers.rip,
            orig_rax: registers.orig_rax,
        },
        events: Vec::new(),
        newborns: Vec::new(),
    })))
}

/// Whether the stopped task still holds the complete recorded pre-state:
/// every register and the mask exactly, and the xstate by restoration
/// semantics, as the completion checks compare it.
fn same_pre_state(tid: i32, before: &TaskStateSnapshot) -> Result<bool, LaunchError> {
    use liteinst::trampoline::{SavedExtendedStateLayout, XstateSemanticEq};
    let now = TaskStateSnapshot::read(tid)?;
    if now.registers != before.registers || now.mask != before.mask {
        return Ok(false);
    }
    Ok(matches!(
        SavedExtendedStateLayout::xstate_semantic_eq(&now.xstate, &before.xstate),
        XstateSemanticEq::Equal
    ))
}

/// Step by breakpoint for the native selected CPU path. `PlantedBreakpoint`'s
/// fields, and so its constructor, are private to this module: only `plant`
/// makes one, after the caller's successor precondition, with an aligned word
/// write and readback. It is neither Clone nor Copy, and `ResumeMode::Breakpoint`
/// takes it by value, so one plant releases at most one PTRACE_CONT. The text
/// write is PTRACE_POKEDATA, which writes the private r-x page (FOLL_FORCE).
mod planted {
    use super::*;
    use crate::gate::domain::{
        BREAKPOINT_RESTORE_FAILED, STEP_SUCCESSOR_WORD_UNREADABLE, breakpoint_word,
    };

    /// The INT3 planted at a selected class instruction's successor, bound to
    /// the permit's task and stop sequence, the instruction and the saved byte.
    pub(in crate::linux::remote::dynamic::owner) struct PlantedBreakpoint {
        tid: i32,
        sequence: u64,
        pc: u64,
        planted_at: u64,
        word_addr: u64,
        saved_word: [u8; 8],
        saved_byte: u8,
    }

    impl PlantedBreakpoint {
        /// The restore scope, armed until `finish` or `after_terminal`.
        /// `sole_task` says the stepped task is the only task of its mm.
        pub(super) fn scope(&self, sole_task: bool) -> BreakpointScope {
            BreakpointScope {
                tid: self.tid,
                planted_at: self.planted_at,
                word_addr: self.word_addr,
                saved_word: self.saved_word,
                saved_byte: self.saved_byte,
                sole_task,
                armed: true,
            }
        }

        /// The binding to the permit's instruction: its successor, which the
        /// caller reads from the instruction, never from this token.
        pub(super) fn check_successor(&self, next_pc: u64) -> Result<(), LaunchError> {
            if self.planted_at != next_pc {
                return Err(LaunchError::Invalid(
                    "native step breakpoint token is bound to another address",
                ));
            }
            Ok(())
        }

        /// The binding to the permit's task and stop. A token planted at an
        /// earlier stop of the same task is stale once that stop has ended.
        pub(in crate::linux::remote::dynamic::owner) fn check_permit(
            &self,
            tid: i32,
            sequence: u64,
        ) -> Result<(), LaunchError> {
            if self.tid != tid {
                return Err(LaunchError::Invalid(
                    "native step breakpoint token is bound to another task",
                ));
            }
            if self.sequence != sequence {
                return Err(LaunchError::Invalid(
                    "native step breakpoint token is stale",
                ));
            }
            Ok(())
        }

        /// The live half of the binding: the task is at the token's
        /// instruction and the aligned word still holds exactly the INT3.
        pub(in crate::linux::remote::dynamic::owner) fn require_live(
            &self,
        ) -> Result<(), LaunchError> {
            let planted = breakpoint_word(self.saved_word, self.planted_at);
            if read_registers(self.tid)?.rip != self.pc
                || read_memory(self.tid, self.word_addr, 8)? != planted
            {
                return Err(LaunchError::Invalid(
                    "native step breakpoint is not planted at its instruction",
                ));
            }
            Ok(())
        }

        /// A token no plant made, for the binding unit tests only. Nothing is
        /// ever written or resumed with it.
        #[cfg(test)]
        pub(super) fn fake_for_test(tid: i32, sequence: u64, pc: u64, planted_at: u64) -> Self {
            Self {
                tid,
                sequence,
                pc,
                planted_at,
                word_addr: planted_at & !7,
                saved_word: [0x90; 8],
                saved_byte: 0x90,
            }
        }
    }

    /// Restores the saved successor word on every path: `finish` before a stop
    /// is acted on, `Drop` on an early return or an unwind. A failed `finish`
    /// is an error, which closes the session; `Drop` cannot report one, and
    /// runs only on paths that already fail.
    pub(super) struct BreakpointScope {
        tid: i32,
        planted_at: u64,
        word_addr: u64,
        saved_word: [u8; 8],
        saved_byte: u8,
        sole_task: bool,
        armed: bool,
    }

    impl BreakpointScope {
        pub(super) fn planted_at(&self) -> u64 {
            self.planted_at
        }

        /// Writes the saved word back and reads it back, once.
        pub(super) fn finish(&mut self) -> Result<(), LaunchError> {
            self.armed = false;
            self.restore()
        }

        /// The stepped task was reaped with an exit or kill status. As the
        /// sole task of its mm its text went with it, so nothing is restored;
        /// otherwise the mm lives on and the restore must succeed.
        pub(super) fn after_terminal(&mut self) -> Result<(), LaunchError> {
            if self.sole_task {
                self.armed = false;
                return Ok(());
            }
            self.finish()
        }

        fn restore(&self) -> Result<(), LaunchError> {
            let failed = || LaunchError::Invalid(BREAKPOINT_RESTORE_FAILED);
            let address = self.word_addr as usize;
            let word = u64::from_ne_bytes(self.saved_word) as usize;
            ptrace(libc::PTRACE_POKEDATA, self.tid, address, word).map_err(|_| failed())?;
            let offset = (self.planted_at - self.word_addr) as usize;
            let back = read_memory(self.tid, self.word_addr, 8).map_err(|_| failed())?;
            if back != self.saved_word || back[offset] != self.saved_byte {
                return Err(failed());
            }
            Ok(())
        }
    }

    impl Drop for BreakpointScope {
        fn drop(&mut self) {
            if self.armed {
                let _ = self.restore();
            }
        }
    }

    /// Peeks the aligned word holding `planted_at` (the caller has already
    /// passed the successor mapping, and alignment keeps the word inside it),
    /// patches that byte to INT3, pokes the word and reads it back. A failed
    /// write or readback puts the saved word back.
    pub(super) fn plant(
        current: &AdmissionStop,
        pc: u64,
        planted_at: u64,
    ) -> Result<PlantedBreakpoint, LaunchError> {
        let tid = current.token.tid;
        let word_addr = planted_at & !7;
        let saved_word: [u8; 8] = read_memory(tid, word_addr, 8)
            .ok()
            .and_then(|word| word.try_into().ok())
            .ok_or(LaunchError::Invalid(STEP_SUCCESSOR_WORD_UNREADABLE))?;
        let patched = breakpoint_word(saved_word, planted_at);
        let token = PlantedBreakpoint {
            tid,
            sequence: current.token.sequence,
            pc,
            planted_at,
            word_addr,
            saved_word,
            saved_byte: saved_word[(planted_at - word_addr) as usize],
        };
        let word = u64::from_ne_bytes(patched) as usize;
        let failed = if ptrace(libc::PTRACE_POKEDATA, tid, word_addr as usize, word).is_err() {
            Some("native step breakpoint write failed")
        } else if read_memory(tid, word_addr, 8).ok().as_deref() != Some(&patched[..]) {
            Some("native step breakpoint readback mismatch")
        } else {
            None
        };
        if let Some(reason) = failed {
            // The task is held, so the restore is required whatever the mm.
            token.scope(false).finish()?;
            return Err(LaunchError::Invalid(reason));
        }
        Ok(token)
    }
}

fn next_syscall_event(
    owner: &mut Owner,
    native: &mut lifecycle::NativeLifecycle,
    journal: KernelAttemptHandle,
    observation: &mut Option<&mut dyn MappingObservation>,
    until: Instant,
) -> Result<DynamicEvent, LaunchError> {
    loop {
        if let Some(event) = native.take_admission_event() {
            return Ok(event);
        }
        let (tid, status) = owner.wait_raw(until, "native selected syscall lifecycle")?;
        // Attempt both independent raw captures before propagating either
        // failure. A failed state read must not erase the actual map receipt;
        // a failed proc read must not suppress the journal's raw wait/state.
        let mapping_capture = observation
            .as_deref_mut()
            .map_or(Ok(()), |observer| observer.raw(tid, status));
        let kernel_capture = owner.capture_kernel_raw(journal, tid, status);
        kernel_capture?;
        mapping_capture?;
        if let Some(event) = native.observe_admission_other(owner, tid, status)? {
            return Ok(event);
        }
    }
}

fn run_syscall(
    owner: &mut Owner,
    native: &mut lifecycle::NativeLifecycle,
    island: &TrustedIsland,
    original: (&AdmissionStop, &TaskStateSnapshot, OriginalInvocation<'_>),
    mut observation: Option<&mut dyn MappingObservation>,
    until: Instant,
) -> Result<OriginalOutcome, LaunchError> {
    let (current, before, invocation) = original;
    let input = invocation.input;
    let journal = invocation
        .journal
        .ok_or(LaunchError::Invalid("native syscall journal is absent"))?;
    let entry = next_syscall_event(owner, native, journal, &mut observation, until)?;
    let tid = entry.tid;
    let next = input.instruction().next_pc();
    let number = before.registers.rax;
    if tid != current.token.tid {
        return Err(LaunchError::Invalid(
            "sibling event before native selected syscall ENTRY",
        ));
    }
    if !matches!(entry.kind, DynamicEventKind::SyscallEntry { .. }) {
        return retained_event(owner, native, entry, Vec::new());
    }
    if entry.task != Some(current.identity) || tid != current.token.tid {
        return Err(LaunchError::Invalid(
            "native syscall entry identity differs",
        ));
    }
    let entry_state = TaskStateSnapshot::read(tid)?;
    let mut expected = before.registers;
    expected.rip = next;
    expected.orig_rax = number;
    expected.rax = (-i64::from(libc::ENOSYS)) as u64;
    expected.rcx = next;
    expected.r11 = before.registers.eflags & !0x10000;
    expected.eflags &= !0x10000;
    if entry.kind
        != (DynamicEventKind::SyscallEntry {
            number,
            arguments: arguments(&before.registers),
        })
        || entry_state.registers != expected
        || entry_state.mask != before.mask
    {
        return Err(LaunchError::Invalid(
            "native selected syscall ENTRY full state differs",
        ));
    }
    require_xstate_semantic_eq(
        &entry_state.xstate,
        &before.xstate,
        "native selected syscall ENTRY full state differs",
    )?;
    owner
        .kernel_journal
        .validated_entry(journal, &entry, &entry_state)?;
    if let Some(observer) = observation.as_deref_mut() {
        observer.entry(&entry, &entry_state)?;
    }
    #[cfg(test)]
    owner.journal_fault_at(JournalFaultPoint::AfterValidatedEntry)?;
    let entry_token = entry
        .stop_token()
        .ok_or(LaunchError::Invalid("native syscall ENTRY lacks token"))?;
    // SAFETY: the outer original permit supplied policy and source/rearm bounds.
    // This uses the real lifecycle dispatcher, including its exact clone checks.
    owner.time_left(until, "native selected syscall ENTRY release")?;
    owner
        .kernel_journal
        .release_attempt(journal, KernelReleasePhase::Entry, entry_token)?;
    unsafe {
        native.resume_admission_event(owner, entry_token, DynamicResume::Continue)?;
    }
    owner
        .kernel_journal
        .release_succeeded(journal, KernelReleasePhase::Entry, entry_token)?;
    let mut events = Vec::new();
    let mut newborn_events = Vec::new();
    let exit = loop {
        let event = next_syscall_event(owner, native, journal, &mut observation, until)?;
        match &event.kind {
            DynamicEventKind::Created { .. } if event.tid == tid => {
                if number != libc::SYS_clone as u64 || !events.is_empty() {
                    return Err(LaunchError::Invalid(
                        "unexpected native selected creation event",
                    ));
                }
                let DynamicEventKind::Created { child } = &event.kind else {
                    unreachable!()
                };
                let newborn = native.admission_held_event(child.task)?;
                owner
                    .kernel_journal
                    .validated_creation(journal, &event, &newborn)?;
                let token = event
                    .stop_token()
                    .ok_or(LaunchError::Invalid("native creation lacks parent token"))?;
                owner.time_left(until, "native selected creation return")?;
                owner.kernel_journal.release_attempt(
                    journal,
                    KernelReleasePhase::Creation,
                    token,
                )?;
                unsafe {
                    native.resume_admission_event(owner, token, DynamicResume::Continue)?;
                }
                owner.kernel_journal.release_succeeded(
                    journal,
                    KernelReleasePhase::Creation,
                    token,
                )?;
                events.push(event);
            }
            DynamicEventKind::Newborn { .. }
                if number == libc::SYS_clone as u64 && event.tid != tid =>
            {
                if !newborn_events.is_empty() {
                    return Err(LaunchError::Invalid(
                        "native selected clone exceeded newborn bound",
                    ));
                }
                newborn_events.push(event.clone());
                events.push(event);
            }
            DynamicEventKind::SyscallExit { .. } if event.tid == tid => break event,
            _ if event.tid != tid => {
                return Err(LaunchError::Invalid(
                    "sibling event during native selected syscall",
                ));
            }
            _ => return retained_event(owner, native, event, events),
        }
    };
    let exit_state = TaskStateSnapshot::read(tid)?;
    let (result, is_error) = match &exit.kind {
        DynamicEventKind::SyscallExit { result, is_error } => (*result, *is_error),
        _ => {
            return Err(LaunchError::Invalid(
                "native selected return lacks an actual EXIT",
            ));
        }
    };
    expected.rax = result as u64;
    if exit_state.registers != expected
        || exit_state.xstate != before.xstate
        || exit_state.mask != before.mask
        || is_error != (-4095..=-1).contains(&result)
        || !native.admission_events_empty()
    {
        return Err(LaunchError::Invalid(
            "native selected syscall EXIT full state or queue differs",
        ));
    }
    if number == libc::SYS_clone as u64 {
        if is_error && !events.is_empty()
            || !is_error && (events.len() != 2 || newborn_events.len() != 1)
        {
            return Err(LaunchError::Invalid(
                "native selected clone evidence is incomplete",
            ));
        }
    } else if !events.is_empty() {
        return Err(LaunchError::Invalid(
            "non-creation syscall produced lifecycle events",
        ));
    }
    owner
        .kernel_journal
        .validated_exit(journal, &exit, &exit_state)?;
    if let Some(observer) = observation {
        observer.exit(&exit, &exit_state)?;
    }
    #[cfg(test)]
    owner.journal_fault_at(JournalFaultPoint::AfterValidatedExit)?;
    // Preserve the actual automatic newborn observation before either return
    // bridge. A later restored checkpoint cannot reconstruct this evidence.
    let mut newborn_observations = Vec::new();
    for event in newborn_events {
        let identity = event
            .task
            .ok_or(LaunchError::Invalid("native newborn lacks identity"))?;
        if native.admission_held_event(identity.task)? != event
            || !owner.stopped.contains_key(&event.tid)
        {
            return Err(LaunchError::Invalid(
                "native newborn observation is not its current held event",
            ));
        }
        let before_bridge = TaskStateSnapshot::read(event.tid)?;
        newborn_observations.push((event, before_bridge));
    }
    let exit_token = exit
        .stop_token()
        .ok_or(LaunchError::Invalid("native syscall EXIT lacks token"))?;
    owner
        .kernel_journal
        .bridge_begin(journal, current.identity, false)?;
    let stop = trusted::return_bridge(owner, native, island, exit_token, until)?;
    native.require_admission_stop(&stop)?;
    owner
        .kernel_journal
        .capture_bridge(journal, KernelStateSlot::ParentBridge, &stop)?;
    #[cfg(test)]
    owner.journal_fault_at(JournalFaultPoint::AfterParentBridge)?;
    let mut newborns = Vec::new();
    let mut newborn_evidence = Vec::new();
    for (event, before_bridge) in newborn_observations {
        let identity = event
            .task
            .ok_or(LaunchError::Invalid("native newborn lacks identity"))?;
        let token = event
            .stop_token()
            .ok_or(LaunchError::Invalid("native newborn lacks token"))?;
        if native.admission_held_event(identity.task)? != event
            || TaskStateSnapshot::read(event.tid)? != before_bridge
        {
            return Err(LaunchError::Invalid(
                "parent return bridge changed actual newborn state",
            ));
        }
        owner.kernel_journal.bridge_begin(journal, identity, true)?;
        let after_bridge = trusted::return_bridge(owner, native, island, token, until)?;
        native.require_admission_stop(&after_bridge)?;
        owner.kernel_journal.capture_bridge(
            journal,
            KernelStateSlot::NewbornBridge,
            &after_bridge,
        )?;
        #[cfg(test)]
        owner.journal_fault_at(JournalFaultPoint::AfterChildBridge)?;
        if after_bridge.identity != identity || TaskStateSnapshot::read(event.tid)? != before_bridge
        {
            return Err(LaunchError::Invalid(
                "newborn return bridge changed actual automatic-stop state",
            ));
        }
        newborns.push(after_bridge.clone());
        newborn_evidence.push(OriginalNewbornEvidence {
            event,
            before_bridge,
            after_bridge,
        });
    }
    if TaskStateSnapshot::read(tid)? != exit_state {
        return Err(LaunchError::Invalid(
            "native selected return bridges changed actual EXIT state",
        ));
    }
    owner
        .kernel_journal
        .transport_complete(journal, &stop, newborns.first())?;
    #[cfg(test)]
    owner.journal_fault_at(JournalFaultPoint::AfterTransport)?;
    Ok(OriginalOutcome::Completed(Box::new(OriginalCompletion {
        stop,
        state: exit_state.clone(),
        evidence: OriginalEvidence::Syscall(Box::new(OriginalSyscallEvidence {
            attempt: journal.id(),
            entry,
            entry_state,
            exit,
            exit_state,
            newborns: newborn_evidence,
        })),
        events,
        newborns,
    })))
}

fn retained_event(
    owner: &Owner,
    native: &lifecycle::NativeLifecycle,
    event: DynamicEvent,
    events: Vec<DynamicEvent>,
) -> Result<OriginalOutcome, LaunchError> {
    let state = if let Some(token) = event.stop_token() {
        let task = event.task.ok_or(LaunchError::Invalid(
            "native selected held event lacks task",
        ))?;
        if native.admission_held_token(task.task)? != *token
            || !owner.stopped.contains_key(&event.tid)
        {
            return Err(LaunchError::Invalid(
                "native selected event is not its current held stop",
            ));
        }
        Some(TaskStateSnapshot::read(event.tid)?)
    } else {
        if !matches!(
            event.kind,
            DynamicEventKind::TaskExiting { .. } | DynamicEventKind::TaskTerminal { .. }
        ) {
            return Err(LaunchError::Invalid(
                "native selected unheld event lacks terminal provenance",
            ));
        }
        None
    };
    Ok(OriginalOutcome::Event(Box::new(OriginalEvent {
        event,
        state,
        events,
    })))
}
