/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! A breakpoint token is bound to the permit's task and stop sequence, and to
//! the successor the caller reads from the instruction. Each refusal is paired
//! with the passing case.
//!
//! A consumed token cannot be presented again: `ResumeMode::Breakpoint` takes
//! it by value and `PlantedBreakpoint` is neither Clone nor Copy, so a second
//! `begin_admission_original_mode` with it does not compile. The runtime case
//! below covers a reconstructed token whose stop has already ended.
use super::*;

const TID: i32 = 4242;
const SEQUENCE: u64 = 17;
const PC: u64 = 0x40_1000;
const NEXT: u64 = PC + 2;

fn token() -> PlantedBreakpoint {
    PlantedBreakpoint::fake_for_test(TID, SEQUENCE, PC, NEXT)
}

#[test]
fn breakpoint_token_is_bound_to_its_permit_task() {
    token().check_permit(TID, SEQUENCE).unwrap();
    // (f) Another task's permit, even at the same sequence number.
    for tid in [TID + 1, 1, 0] {
        assert!(matches!(
            token().check_permit(tid, SEQUENCE),
            Err(LaunchError::Invalid(
                "native step breakpoint token is bound to another task"
            ))
        ));
    }
}

#[test]
fn breakpoint_token_is_bound_to_the_instruction_successor() {
    token().check_successor(NEXT).unwrap();
    // (f) Another planted address than the permit instruction's successor.
    for next_pc in [NEXT + 1, NEXT - 1, PC] {
        assert!(matches!(
            token().check_successor(next_pc),
            Err(LaunchError::Invalid(
                "native step breakpoint token is bound to another address"
            ))
        ));
    }
}

#[test]
fn reconstructed_breakpoint_token_of_an_ended_stop_is_stale() {
    token().check_permit(TID, SEQUENCE).unwrap();
    // (g) The same task's later stop: the token's stop has ended.
    for sequence in [SEQUENCE + 1, SEQUENCE + 2, SEQUENCE - 1] {
        assert!(matches!(
            token().check_permit(TID, sequence),
            Err(LaunchError::Invalid(
                "native step breakpoint token is stale"
            ))
        ));
    }
}
