/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 * Licensed under the BSD-style license in the root LICENSE file.
 */

//! Synthetic policy/arithmetic inputs, not Linux stopped-owner fixtures.
//! Real capture custody and release are tested in execution_snapshot_tests.

use std::cell::Cell;

use super::*;

fn state(phase: Phase, snapshot: Option<u64>) -> State {
    State {
        phase,
        sequence: 0,
        recovery: None,
        grant: None,
        observed: None,
        snapshot,
    }
}

#[test]
fn every_unheld_phase_is_pending_without_execution_permission() {
    for phase in [
        Phase::Installed,
        Phase::Authorized,
        Phase::Running,
        Phase::Effect,
        Phase::Skipping { ip: 0, sp: 0 },
        Phase::Retired,
    ] {
        let owner = state(phase, None);
        assert_eq!(
            preflight_states([&owner]),
            Outcome::Pending(Pending::OwnerNotHeld)
        );
        assert_eq!(owner.snapshot, None);
        assert_eq!(owner.phase, phase);
    }
}

#[test]
fn fatal_member_wins_over_pending_or_pinned_members_in_either_order() {
    for pending_phase in [Phase::Effect, Phase::Retired] {
        for fatal_phase in [Phase::Aborted, Phase::Observing(1)] {
            for pin in [None, Some(7)] {
                let pending = state(pending_phase, pin);
                let fatal = state(fatal_phase, pin);
                for owners in [[&pending, &fatal], [&fatal, &pending]] {
                    let outcome = preflight_states(owners);
                    assert_eq!(outcome, Outcome::Fatal(Fault::MemberNotHeld));
                    let publications = Cell::new(0);
                    let error = outcome.resolve().unwrap_err().into_refusal(|_| {
                        publications.set(publications.get() + 1);
                    });
                    assert_eq!(error, Refusal::SnapshotMemberNotHeld);
                    assert_eq!(publications.get(), 1);
                }
            }
        }
    }
}

#[test]
fn inventory_and_member_diagnostics_have_fixed_precedence() {
    let ordered = [
        Outcome::Ready,
        Outcome::Pending(Pending::NativeWorkUnsettled),
        Outcome::Pending(Pending::OwnerNotHeld),
        Outcome::Pending(Pending::RetainedVforkChild),
        Outcome::Pending(Pending::OwnerInTransition),
        Outcome::AlreadyHeld,
        Outcome::Fatal(Fault::MemberNotHeld),
        Outcome::Fatal(Fault::IdentityChanged),
    ];
    for (index, lower) in ordered.iter().copied().enumerate() {
        for higher in ordered[index..].iter().copied() {
            let mut forward = lower;
            forward.include(higher);
            let mut reverse = higher;
            reverse.include(lower);
            assert_eq!(forward, higher);
            assert_eq!(reverse, higher);
        }
    }
    let corrupt = state(Phase::Observing(1), None);
    let mut inventory_gap = Outcome::Pending(Pending::OwnerInTransition);
    inventory_gap.include(preflight_states([&corrupt]));
    assert_eq!(inventory_gap, Outcome::Fatal(Fault::MemberNotHeld));
}

#[test]
fn a_pin_alone_is_nonfatal_but_cannot_hide_a_corrupt_same_owner() {
    let pinned = state(Phase::Effect, Some(7));
    let publications = Cell::new(0);
    let error = preflight_states([&pinned])
        .resolve()
        .unwrap_err()
        .into_refusal(|_| publications.set(publications.get() + 1));
    assert_eq!(error, Refusal::SnapshotAlreadyHeld);
    assert_eq!(publications.get(), 0);
    assert_eq!(pinned.snapshot, Some(7));
    let corrupt = state(Phase::Observing(1), Some(7));
    assert_eq!(
        preflight_states([&corrupt]),
        Outcome::Fatal(Fault::MemberNotHeld)
    );
}

#[test]
fn checked_collection_exhaustion_is_nonfatal_and_preserves_reservation_state() {
    // Driving 2^64 captures is not a kernel-event test. Seed the actual private
    // registry and use the same checked allocation/publication path as capture.
    let last = SnapshotRegistry {
        sequence: u64::MAX - 1,
        active: None,
    };
    assert_eq!(last.next_sequence().unwrap(), u64::MAX);
    assert_eq!(last.sequence, u64::MAX - 1);
    assert_eq!(last.active, None);
    for active in [None, Some(7)] {
        let registry = SnapshotRegistry {
            sequence: u64::MAX,
            active,
        };
        let publications = Cell::new(0);
        let error = registry.next_sequence().unwrap_err().into_refusal(|_| {
            publications.set(publications.get() + 1);
        });
        assert_eq!(
            error,
            if active.is_some() {
                Refusal::SnapshotAlreadyHeld
            } else {
                Refusal::IdentityExhausted
            }
        );
        assert_eq!(publications.get(), 0);
        assert_eq!(registry.sequence, u64::MAX);
        assert_eq!(registry.active, active);
    }
}
