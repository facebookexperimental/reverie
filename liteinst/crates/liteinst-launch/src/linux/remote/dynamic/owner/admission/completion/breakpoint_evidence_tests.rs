/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The native selected CPU evidence check refuses each violating case by
//! name, each paired with the passing case. Every bound value comes from the
//! record; the evidence carries only its own trap facts.
use super::*;
use crate::selected::{Gpr, OperandWidth};

const PC: u64 = 0x40_1000;
const NEXT: u64 = PC + 2;

/// A fabricated native siginfo image: Linux x86-64 `siginfo_t` has
/// `si_signo` at offset 0, `si_errno` at 4 and `si_code` at 8.
fn siginfo(signo: i32, code: i32) -> [u8; 128] {
    let mut raw = [0_u8; 128];
    raw[..4].copy_from_slice(&signo.to_ne_bytes());
    raw[8..12].copy_from_slice(&code.to_ne_bytes());
    raw
}

fn breakpoint(planted_at: u64, trap_rip: u64, orig_rax: u64, code: i32) -> OriginalEvidence {
    OriginalEvidence::CpuBreakpoint {
        raw: siginfo(libc::SIGTRAP, code),
        planted_at,
        trap_rip,
        orig_rax,
    }
}

fn passing() -> OriginalEvidence {
    breakpoint(NEXT, NEXT + 1, u64::MAX, libc::SI_KERNEL)
}

/// The record is a CPUID at `PC` whose held state is `after_rip`.
fn check(evidence: &OriginalEvidence, after_rip: u64) -> Result<(), GateError> {
    validate_native_cpu_evidence(Operation::Cpuid, NEXT, evidence, after_rip)
}

/// The record is `operation` at `PC`, held at its successor.
fn check_op(operation: Operation, evidence: &OriginalEvidence) -> Result<(), GateError> {
    validate_native_cpu_evidence(operation, NEXT, evidence, NEXT)
}

fn refused(result: Result<(), GateError>) -> &'static str {
    match result {
        Err(GateError::Refused(reason)) => reason,
        other => panic!("expected a named refusal, got {other:?}"),
    }
}

#[test]
fn every_class_instruction_needs_breakpoint_evidence() {
    for operation in [
        Operation::Cpuid,
        Operation::Rdrand {
            destination: Gpr::Rax,
            width: OperandWidth::Bits64,
        },
        Operation::Rdseed {
            destination: Gpr::Rcx,
            width: OperandWidth::Bits32,
        },
        Operation::Rdpid {
            destination: Gpr::Rdx,
        },
        Operation::Rdtsc,
        Operation::Rdtscp,
    ] {
        check_op(operation, &passing()).unwrap();
        // (e) The same class instruction presenting a CPU trace is refused.
        let trace = OriginalEvidence::CpuTrace {
            raw: siginfo(libc::SIGTRAP, libc::TRAP_TRACE),
        };
        assert_eq!(
            refused(check_op(operation, &trace)),
            "class requires breakpoint evidence"
        );
    }
}

#[test]
fn breakpoint_evidence_is_bound_to_the_record_successor() {
    check(&passing(), NEXT).unwrap();
    // (a) A breakpoint planted elsewhere, self-consistent in every other way.
    for planted_at in [NEXT + 1, NEXT - 1, PC] {
        let elsewhere = breakpoint(planted_at, planted_at + 1, u64::MAX, libc::SI_KERNEL);
        assert_eq!(
            refused(check(&elsewhere, planted_at)),
            "dynamic breakpoint is not at the record's successor"
        );
    }
    // The held state must be the rewound successor, not the trap address.
    for after_rip in [NEXT + 1, PC] {
        assert_eq!(
            refused(check(&passing(), after_rip)),
            "dynamic breakpoint completion is not rewound to its successor"
        );
    }
}

#[test]
fn breakpoint_evidence_needs_the_trap_one_past_the_successor() {
    check(&passing(), NEXT).unwrap();
    // (b) The trap RIP must be the planted address plus one.
    for trap_rip in [NEXT, NEXT + 2, PC, 0] {
        let evidence = breakpoint(NEXT, trap_rip, u64::MAX, libc::SI_KERNEL);
        assert_eq!(
            refused(check(&evidence, NEXT)),
            "dynamic breakpoint trap address differs"
        );
    }
}

#[test]
fn breakpoint_evidence_needs_kernel_sigtrap() {
    check(&passing(), NEXT).unwrap();
    // (c) TRAP_BRKPT is a stepped SYSCALL's code; (c') TRAP_TRACE is a
    // single-step's. Neither is the planted INT3's SI_KERNEL.
    for code in [libc::TRAP_BRKPT, libc::TRAP_TRACE, libc::SI_USER] {
        let evidence = breakpoint(NEXT, NEXT + 1, u64::MAX, code);
        assert_eq!(
            refused(check(&evidence, NEXT)),
            "dynamic completion lost actual breakpoint provenance"
        );
    }
    let segv = OriginalEvidence::CpuBreakpoint {
        raw: siginfo(libc::SIGSEGV, libc::SI_KERNEL),
        planted_at: NEXT,
        trap_rip: NEXT + 1,
        orig_rax: u64::MAX,
    };
    assert_eq!(
        refused(check(&segv, NEXT)),
        "dynamic completion lost actual breakpoint provenance"
    );
}

#[test]
fn breakpoint_evidence_needs_orig_rax_minus_one() {
    check(&passing(), NEXT).unwrap();
    // (d) An instruction trap records orig_rax -1, never a syscall number.
    for orig_rax in [0, libc::SYS_getpid as u64, u64::MAX - 1] {
        let evidence = breakpoint(NEXT, NEXT + 1, orig_rax, libc::SI_KERNEL);
        assert_eq!(
            refused(check(&evidence, NEXT)),
            "dynamic breakpoint orig_rax is not -1"
        );
    }
}

/// The kind-by-code check that observe_current calls for every NativeCompleted
/// stop, over all four combinations. Dropping the kind check (any code
/// accepted) or widening it (TRAP_TRACE or SI_KERNEL for either kind) fails the
/// two crossed cases.
#[test]
fn native_completion_trap_accepts_exactly_its_own_kind_code() {
    use CompletionTrapKind::{Breakpoint, SingleStep};
    assert!(native_completion_code_matches(SingleStep, libc::TRAP_TRACE));
    assert!(native_completion_code_matches(Breakpoint, libc::SI_KERNEL));
    // A collateral single-step stop presenting SI_KERNEL, and a breakpoint
    // stop presenting TRAP_TRACE, are each refused.
    assert!(!native_completion_code_matches(SingleStep, libc::SI_KERNEL));
    assert!(!native_completion_code_matches(
        Breakpoint,
        libc::TRAP_TRACE
    ));
    for code in [libc::TRAP_BRKPT, libc::SI_USER, 0] {
        assert!(!native_completion_code_matches(SingleStep, code));
        assert!(!native_completion_code_matches(Breakpoint, code));
    }
}

#[test]
fn cpu_evidence_kinds_stay_bound_to_their_instruction_kinds() {
    let syscall = Operation::Syscall {
        abi: SyscallAbi::LinuxX64,
    };
    // Breakpoint evidence is for the class only.
    assert_eq!(
        refused(check_op(syscall, &passing())),
        "dynamic breakpoint evidence for a non-class instruction"
    );
    // A non-class CPU trace keeps the existing trace check, both ways.
    let trace = OriginalEvidence::CpuTrace {
        raw: siginfo(libc::SIGTRAP, libc::TRAP_TRACE),
    };
    check_op(syscall, &trace).unwrap();
    let brkpt = OriginalEvidence::CpuTrace {
        raw: siginfo(libc::SIGTRAP, libc::TRAP_BRKPT),
    };
    assert_eq!(
        refused(check_op(syscall, &brkpt)),
        "dynamic completion lost actual CPU trace provenance"
    );
}
