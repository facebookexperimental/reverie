/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The breakpoint-step stop classifier with fabricated stops, one class each,
//! and the successor memory rules. The native owner (owner/selected.rs) and
//! both single-task gates (gate.rs, gate/selected.rs) call exactly these.
use super::*;
use liteinst_admission::scan::SiteClass;

const PC: u64 = 0x40_1ffe;
const AT: u64 = PC + 2;
const RIP_DELTA: &str = "the site's own RIP-delta failure";
const TRAP: Option<(i32, i32)> = Some((libc::SIGTRAP, libc::SI_KERNEL));

fn stop(signal: Option<(i32, i32)>, rip: u64, orig_rax: u64, intact: bool) -> BreakpointStopFacts {
    BreakpointStopFacts {
        pc: PC,
        planted_at: AT,
        signal,
        rip,
        orig_rax,
        pre_state_intact: intact,
    }
}

fn classify(facts: BreakpointStopFacts) -> BreakpointStep {
    classify_breakpoint_stop(&facts, RIP_DELTA)
}

#[test]
fn breakpoint_stop_accepts_only_the_planted_trap() {
    assert_eq!(
        classify(stop(TRAP, AT + 1, u64::MAX, false)),
        BreakpointStep::Completed
    );
    // A completed instruction never equals its pre-state; the flag is not read.
    assert_eq!(
        classify(stop(TRAP, AT + 1, u64::MAX, true)),
        BreakpointStep::Completed
    );
}

#[test]
fn breakpoint_stop_not_executed_requires_the_instruction_and_its_pre_state() {
    // A signal before the instruction ran.
    for signal in [Some((libc::SIGALRM, libc::SI_KERNEL)), TRAP, None] {
        assert_eq!(
            classify(stop(signal, PC, u64::MAX, true)),
            BreakpointStep::NotExecuted
        );
        // The same RIP with any changed state is not "not executed".
        assert_eq!(
            classify(stop(signal, PC, u64::MAX, false)),
            BreakpointStep::Refused(RIP_DELTA)
        );
    }
}

#[test]
fn breakpoint_stop_at_the_successor_is_interrupted_after_retirement() {
    // Retired, then stopped before the INT3: every stop kind. The classifier
    // returns the typed variant; no refusal text is compared to count it.
    for signal in [Some((libc::SIGALRM, libc::SI_USER)), TRAP, None] {
        for intact in [false, true] {
            assert_eq!(
                classify(stop(signal, AT, u64::MAX, intact)),
                BreakpointStep::InterruptedAfterRetirement
            );
        }
    }
    assert_eq!(
        CountedRefusal::InterruptedAfterRetirement.reason(),
        "native step interrupted after retirement"
    );
    // The paired passing case: the INT3 itself one byte later.
    assert_eq!(
        classify(stop(TRAP, AT + 1, u64::MAX, false)),
        BreakpointStep::Completed
    );
}

#[test]
fn breakpoint_stop_at_the_trap_address_needs_kernel_sigtrap_and_orig_rax() {
    // The trap address with any other siginfo, including a coalesced
    // SIGTRAP, is never passed on as a guest signal.
    for signal in [
        Some((libc::SIGTRAP, libc::TRAP_BRKPT)),
        Some((libc::SIGTRAP, libc::TRAP_TRACE)),
        Some((libc::SIGTRAP, libc::SI_USER)),
        Some((libc::SIGSEGV, libc::SI_KERNEL)),
        None,
    ] {
        assert_eq!(
            classify(stop(signal, AT + 1, u64::MAX, false)),
            BreakpointStep::Refused("breakpoint stop with unexpected siginfo")
        );
    }
    assert_eq!(
        classify(stop(TRAP, AT + 1, libc::SYS_getpid as u64, false)),
        BreakpointStep::Refused("breakpoint stop: orig_rax not -1")
    );
    assert_eq!(
        classify(stop(TRAP, AT + 1, u64::MAX, false)),
        BreakpointStep::Completed
    );
}

#[test]
fn breakpoint_stop_anywhere_else_is_the_site_rip_delta_failure() {
    // The site's RIP-delta check on the trap address minus one.
    for rip in [0, PC + 1, AT + 2, AT + 3, PC - 1, u64::MAX] {
        for intact in [false, true] {
            assert_eq!(
                classify(stop(TRAP, rip, u64::MAX, intact)),
                BreakpointStep::Refused(RIP_DELTA)
            );
        }
    }
    // A successor at the top of the address space has no trap address.
    let mut top = stop(TRAP, 0, u64::MAX, false);
    top.planted_at = u64::MAX;
    assert_eq!(classify(top), BreakpointStep::Refused(RIP_DELTA));
}

fn mapping(start: u64, end: u64, permissions: &str) -> MemoryMapping {
    MemoryMapping {
        start,
        end,
        permissions: permissions.to_owned(),
        file_offset: 0,
        pathname: None,
    }
}

#[test]
fn successor_mapping_names_each_refusal() {
    let page = AT & !(PAGE - 1);
    let at = |permissions: &str| {
        successor_mapping(
            &[
                mapping(page - PAGE, page, "r-xp"),
                mapping(page, page + PAGE, permissions),
            ],
            AT,
        )
        .map_err(CountedRefusal::reason)
    };
    // A shared successor would publish the INT3 to other processes; an NX
    // successor page (for example one still gated) is a new refusal.
    for (permissions, expected) in [
        ("r-xp", Ok(())),
        ("r-xs", Err("native step successor in shared mapping")),
        ("rwxs", Err("native step successor in shared mapping")),
        ("r--p", Err("native step successor page not executable")),
        ("---p", Err("native step successor page not executable")),
        ("rw-p", Err("native step successor page not executable")),
        ("rwxp", Err("native step successor mapping not r-xp")),
        ("--xp", Err("native step successor mapping not r-xp")),
    ] {
        assert_eq!(at(permissions), expected, "{permissions}");
    }
    // Each refusal is the typed successor variant that the counter reads.
    assert_eq!(
        successor_mapping(&[mapping(page, page + PAGE, "r--p")], AT),
        Err(CountedRefusal::Successor(SuccessorRefusal::NotExecutable))
    );
    // The mapping end is exclusive; a hole has no mapping at all.
    for maps in [vec![mapping(page - PAGE, page, "r-xp")], Vec::new()] {
        assert_eq!(
            successor_mapping(&maps, page),
            Err(CountedRefusal::Successor(SuccessorRefusal::NotMapped))
        );
    }
    assert_eq!(
        SuccessorRefusal::NotMapped.reason(),
        "native step successor not mapped"
    );
}

#[test]
fn counted_refusals_each_increment_only_their_own_gate_metric() {
    let mut metrics = super::super::GateMetrics::default();
    for refusal in [
        SuccessorRefusal::NotMapped,
        SuccessorRefusal::Shared,
        SuccessorRefusal::NotExecutable,
        SuccessorRefusal::NotRx,
    ] {
        CountedRefusal::Successor(refusal).count(&mut metrics);
    }
    assert_eq!(metrics.native_step_successor_refusals, 4);
    assert_eq!(metrics.native_step_interrupted_after_retirement, 0);
    CountedRefusal::InterruptedAfterRetirement.count(&mut metrics);
    assert_eq!(metrics.native_step_successor_refusals, 4);
    assert_eq!(metrics.native_step_interrupted_after_retirement, 1);
    assert_eq!(metrics.single_thread_pending_steps, 0);
}

#[test]
fn breakpoint_word_is_aligned_inside_the_mapping_end() {
    // The peek and poke use the aligned word, so a successor in the last
    // seven bytes of a mapping never reaches past its end.
    let end = 0x40_3000_u64;
    for planted_at in end - 8..end {
        let word_addr = planted_at & !7;
        assert_eq!(word_addr, end - 8);
        assert!(word_addr + 8 <= end);
    }
    let saved = [0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17];
    for offset in 0..8_u64 {
        let word = breakpoint_word(saved, end - 8 + offset);
        for (index, byte) in word.iter().enumerate() {
            let expected = if index as u64 == offset {
                0xcc
            } else {
                saved[index]
            };
            assert_eq!(*byte, expected);
        }
    }
    // A saved byte that is already an armed guard is kept and restored as is.
    assert_eq!(breakpoint_word([0xcc; 8], end - 1), [0xcc; 8]);
}

#[test]
fn only_cpuid_has_reference_single_step_and_the_class_steps_by_breakpoint() {
    use crate::selected::{Gpr, OperandWidth, Operation, SyscallAbi};
    assert!(class_has_reference_single_step(SiteClass::Cpuid));
    for class in [
        SiteClass::Rdrand,
        SiteClass::Rdseed,
        SiteClass::Rdpid,
        SiteClass::Rdtsc,
        SiteClass::Rdtscp,
        SiteClass::Syscall,
        SiteClass::Sysenter,
        SiteClass::Int80,
    ] {
        assert!(!class_has_reference_single_step(class), "{class:?}");
    }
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
        assert!(operation_steps_by_breakpoint(operation), "{operation:?}");
    }
    for abi in [SyscallAbi::LinuxX64, SyscallAbi::LinuxI386Int80] {
        assert!(!operation_steps_by_breakpoint(Operation::Syscall { abi }));
    }
}
