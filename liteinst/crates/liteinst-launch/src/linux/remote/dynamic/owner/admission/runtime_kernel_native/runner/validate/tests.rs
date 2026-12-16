/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Pure ABI/equality controls, without native binding or outcome authority.
use super::*;

use crate::lifecycle::{LifecycleRegistry, Limits};
use crate::linux::remote::dynamic::admission::RuntimePendingToken;
use crate::linux::remote::dynamic::owner::admission::census::{
    ExecutionId, Limits as CensusLimits, ObservedStop, OriginKind, ResumeCensus, StopPhase,
    initial_runtime_origin_charge,
};
use crate::linux::remote::dynamic::owner::admission::runtime_capture::SourceWindowId;
use liteinst::contracts::{CodeIdentity, SourceIdentity};

fn state() -> TaskStateSnapshot {
    let mut registers: RegisterSnapshot =
        unsafe { std::mem::zeroed::<libc::user_regs_struct>() }.into();
    registers.rip = 0x400000;
    registers.rsp = 0x800000;
    registers.cs = 0x33;
    registers.ss = 0x2b;
    registers.eflags = 0x202;
    registers.orig_rax = u64::MAX;
    registers.rax = libc::SYS_getpid as u64;
    TaskStateSnapshot {
        registers,
        xstate: vec![0x5a; 832],
        mask: 0x200,
    }
}
fn invalid<T>(result: Result<T, LaunchError>, expected: &'static str) {
    assert!(matches!(result, Err(LaunchError::Invalid(actual)) if actual == expected));
}

#[test]
fn runtime_kernel_projection_keeps_real_orig_rax_rcx_r11_and_flags() {
    let original = state();
    let projected = entry_registers(original.registers, 0x400002, libc::SYS_getpid as u64);
    assert_eq!(
        projected,
        RegisterSnapshot {
            rip: 0x400002,
            rcx: 0x400002,
            r11: 0x202,
            orig_rax: libc::SYS_getpid as u64,
            rax: (-i64::from(libc::ENOSYS)) as u64,
            ..original.registers
        }
    );
    assert_eq!(original.registers.orig_rax, u64::MAX);
    let mut prior = original.registers;
    prior.orig_rax = libc::SYS_gettid as u64;
    prior.eflags |= 0x10000;
    let next = entry_registers(prior, 0x400004, libc::SYS_exit as u64);
    assert_eq!(next.orig_rax, libc::SYS_exit as u64);
    assert_eq!(next.r11, 0x202);
    assert_eq!(next.eflags, 0x202);
    assert_eq!(prior.orig_rax, libc::SYS_gettid as u64);
    // This pure syscall projection does not authorize RF execution: the native
    // state precondition still refuses it before effects.
    let mut invalid_flags = original;
    invalid_flags.registers = prior;
    invalid(
        super::super::require_state(&invalid_flags),
        "runtime kernel state profile differs",
    );
}

#[test]
fn runtime_kernel_full_architecture_comparison_rejects_every_field_change() {
    let before = state();
    let registers = entry_registers(before.registers, 0x400002, libc::SYS_getpid as u64);
    let expected = TaskStateSnapshot {
        registers,
        xstate: before.xstate.clone(),
        mask: before.mask,
    };
    assert!(same_architecture(&expected, registers, &before));
    let mutations: [fn(&mut RegisterSnapshot); 27] = [
        |r| r.r15 ^= 1,
        |r| r.r14 ^= 1,
        |r| r.r13 ^= 1,
        |r| r.r12 ^= 1,
        |r| r.rbp ^= 1,
        |r| r.rbx ^= 1,
        |r| r.r11 ^= 1,
        |r| r.r10 ^= 1,
        |r| r.r9 ^= 1,
        |r| r.r8 ^= 1,
        |r| r.rax ^= 1,
        |r| r.rcx ^= 1,
        |r| r.rdx ^= 1,
        |r| r.rsi ^= 1,
        |r| r.rdi ^= 1,
        |r| r.orig_rax ^= 1,
        |r| r.rip ^= 1,
        |r| r.cs ^= 1,
        |r| r.eflags ^= 1,
        |r| r.rsp ^= 1,
        |r| r.ss ^= 1,
        |r| r.fs_base ^= 1,
        |r| r.gs_base ^= 1,
        |r| r.ds ^= 1,
        |r| r.es ^= 1,
        |r| r.fs ^= 1,
        |r| r.gs ^= 1,
    ];
    for mutate in mutations {
        let mut changed = expected.clone();
        mutate(&mut changed.registers);
        assert!(!same_architecture(&changed, registers, &before));
    }
    for index in [0, expected.xstate.len() - 1] {
        let mut changed = expected.clone();
        changed.xstate[index] ^= 1;
        assert!(!same_architecture(&changed, registers, &before));
    }
    let mut changed = expected.clone();
    changed.xstate.pop();
    assert!(!same_architecture(&changed, registers, &before));
    let mut changed = expected;
    changed.mask ^= 1;
    assert!(!same_architecture(&changed, registers, &before));
}

#[test]
fn runtime_kernel_native_syscall_wait_refuses_signal_event_and_terminal_lookalikes() {
    let status = ((libc::SIGTRAP | 0x80) << 8) | 0x7f;
    syscall_event(42, 42, status).unwrap();
    invalid(
        syscall_event(43, 42, status),
        "runtime kernel expected native syscall stop differs",
    );
    for other in [
        (libc::SIGTRAP << 8) | 0x7f,
        (libc::SIGSEGV << 8) | 0x7f,
        status | (libc::PTRACE_EVENT_EXIT << 16),
        0,
        7 << 8,
        libc::SIGKILL,
    ] {
        invalid(
            syscall_event(42, 42, other),
            "runtime kernel expected native syscall stop differs",
        );
    }
}

#[test]
fn runtime_kernel_state_profile_refuses_debug_flags_mode_and_partial_xstate() {
    let original = state();
    super::super::require_state(&original).unwrap();
    for flags in [0, 0x302, 0x10202] {
        let mut changed = original.clone();
        changed.registers.eflags = flags;
        invalid(
            super::super::require_state(&changed),
            "runtime kernel state profile differs",
        );
    }
    for length in [0, 511, MAX_XSTATE, MAX_XSTATE + 1] {
        let mut changed = original.clone();
        changed.xstate.resize(length, 0);
        invalid(
            super::super::require_state(&changed),
            "runtime kernel state profile differs",
        );
    }
    let mut changed = original;
    changed.registers.cs = 0x23;
    invalid(
        super::super::require_state(&changed),
        "runtime kernel state profile differs",
    );
}

#[test]
fn runtime_kernel_entry_xstate_uses_the_canonical_equality() {
    let (a, b) = crate::xstate_fixture::copy7_images();
    // The real record: XSTATE_BV bit 0 differs, x87 at init in both.
    entry_xstate(&a, &b).unwrap();
    entry_xstate(&b, &a).unwrap();
    // A real x87 difference with its BV bit set in both images.
    let changed = crate::xstate_fixture::with_fcw(&b, 0x027f);
    invalid(
        entry_xstate(&b, &changed),
        "runtime kernel original ENTRY xstate differs",
    );
    // Raw-identical but not modelled: refused with the named reason.
    let compacted = crate::xstate_fixture::with_xcomp(&b);
    invalid(entry_xstate(&compacted, &compacted), "nonzero XCOMP_BV");
}

const ENTRY_PC: u64 = 0x401000;
const ENTRY_SESSION: u64 = 191;
const ENTRY_TID: i32 = 101;

type EntrySite = (
    RuntimeKernelIdentity,
    TaskStateSnapshot,
    DynamicEvent,
    TaskStateSnapshot,
);

/// The ENTRY site end to end: a synthetic getpid identity over a real
/// census origin (the census tests' constructor), its syscall-ENTRY event,
/// and the before and actual states `entry_state` compares. Only the two
/// xstate images vary; everything else matches, so a refusal can only come
/// from the xstate compare.
fn entry_site(before_xstate: Vec<u8>, actual_xstate: Vec<u8>) -> EntrySite {
    let registry = LifecycleRegistry::new(Limits::default(), ENTRY_TID, ENTRY_PC).unwrap();
    let task = registry.task(registry.root_task()).unwrap();
    let stop = crate::linux::remote::dynamic::DynamicStop {
        session: ENTRY_SESSION,
        sequence: 10,
        tid: ENTRY_TID,
        task: Some(task.id),
    };
    let dynamic_task = crate::linux::remote::dynamic::DynamicTask {
        task: task.id,
        process: task.process,
        address_space: task.address_space,
        generation: 0,
    };
    let mut registers = state().registers;
    registers.rip = ENTRY_PC;
    let observed = ObservedStop {
        token: stop.clone(),
        task: dynamic_task,
        logical_pc: ENTRY_PC,
        registers,
        xstate: vec![0x5a; 832],
        signal_mask: 0x200,
        phase: StopPhase::UserCheckpoint,
        signal: None,
    };
    let limits = CensusLimits {
        epochs: 32,
        source_fact_bytes: 64 * 1024 * 1024,
        reports: 64,
        origins: 64,
        witnesses: 128,
        plan_history: 64,
    };
    let space = dynamic_task.address_space;
    let mut resume = ResumeCensus::new(ENTRY_SESSION, space, 0, limits).unwrap();
    let charge = initial_runtime_origin_charge(64 * 1024).unwrap();
    let slot = resume.reserve(charge).unwrap();
    let origin = resume
        .insert(slot, OriginKind::CurrentHeldPc, ENTRY_PC, observed)
        .unwrap();
    resume.finish_reservation(slot).unwrap();
    let arguments = [0x123, 2, 3, 8, 6, 7];
    let identity = RuntimeKernelIdentity::synthetic_for_census(
        RuntimePendingToken {
            stop: stop.clone(),
            task: dynamic_task,
            generation: liteinst_admission::Generation(0),
            mapping: liteinst_admission::MappingId(17),
            window: 2,
            pc: ENTRY_PC,
            invocation: 1,
        },
        SourceWindowId::synthetic_for_test(
            CodeIdentity {
                source: SourceIdentity([0x31; 32]),
                mapping: 17,
                generation: 0,
            },
            2,
        ),
        origin,
        ExecutionId::from_owner(ENTRY_SESSION, 1).unwrap(),
        RuntimeKernelOperation::Getpid,
        arguments,
        std::time::Instant::now() + std::time::Duration::from_secs(60),
    );
    let event = DynamicEvent {
        tid: ENTRY_TID,
        task: Some(dynamic_task),
        kind: DynamicEventKind::SyscallEntry {
            number: identity.number(),
            arguments,
        },
        stop: Some(crate::linux::remote::dynamic::DynamicStop {
            sequence: 11,
            ..stop
        }),
    };
    let before = TaskStateSnapshot {
        registers,
        xstate: before_xstate,
        mask: 0x200,
    };
    let actual = TaskStateSnapshot {
        registers: entry_registers(registers, identity.next_pc(), identity.number()),
        xstate: actual_xstate,
        mask: 0x200,
    };
    (identity, before, event, actual)
}

#[test]
fn runtime_kernel_entry_state_compares_xstate_at_the_site() {
    let (a, b) = crate::xstate_fixture::copy7_images();
    // The real record: XSTATE_BV bit 0 differs, x87 at init in both.
    let (identity, before, event, actual) = entry_site(a, b.clone());
    entry_state(&identity, &before, &event, &actual).unwrap();
    // A real x87 difference with its BV bit set in both images.
    let changed = crate::xstate_fixture::with_fcw(&b, 0x027f);
    let (identity, before, event, actual) = entry_site(b.clone(), changed);
    invalid(
        entry_state(&identity, &before, &event, &actual),
        "runtime kernel original ENTRY xstate differs",
    );
    // Raw-identical but not modelled: refused with the named reason.
    let compacted = crate::xstate_fixture::with_xcomp(&b);
    let (identity, before, event, actual) = entry_site(compacted.clone(), compacted);
    invalid(
        entry_state(&identity, &before, &event, &actual),
        "nonzero XCOMP_BV",
    );
}
