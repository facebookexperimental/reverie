/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The in-process recorder, for backends whose notes live in the test's
//! own process. The in-guest test keeps its notes in shared memory
//! instead, so this half isn't part of the shared comparator.

use std::sync::Mutex;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

use super::lifecycle::Kind;
use super::lifecycle::Leg;
use super::lifecycle::Observation;

static RECORDER: Mutex<Option<Vec<Observation>>> = Mutex::new(None);
static SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Starts recording in this process.
///
/// A backend whose notes live in the test's own process arms the recorder
/// around one run, in a subprocess that runs nothing else. Synthetic task
/// numbers repeat across parallel runs, so process isolation is what makes
/// the records attributable, not a lock. Arming twice is a test bug and
/// panics rather than merging two runs.
pub fn arm() {
    let mut slot = RECORDER.lock().unwrap();
    assert!(slot.is_none(), "lifecycle recorder armed twice");
    *slot = Some(Vec::new());
    SEQUENCE.store(0, Ordering::SeqCst);
}

/// Records one backend note, or does nothing when no run is armed.
///
/// The unarmed path is what lets a `cfg(test)` note sit in production code
/// that every other unit test exercises. Notes never alter a return value,
/// and a poisoned lock panics instead of quietly dropping evidence.
pub fn note(kind: Kind, leg: Leg, task: i32, other: i32, detail: i64, initial: bool) {
    let mut slot = RECORDER.lock().unwrap();
    if let Some(observations) = slot.as_mut() {
        observations.push(Observation {
            seq: SEQUENCE.fetch_add(1, Ordering::SeqCst),
            kind,
            leg,
            task,
            other,
            detail,
            initial,
        });
    }
}

/// Notes a lifecycle syscall by number, ignoring every other call.
pub fn note_syscall(number: i64, leg: Leg, task: i32, detail: i64, initial: bool) {
    if let Some(kind) = Kind::from_syscall(number) {
        note(kind, leg, task, 0, detail, initial);
    }
}

/// Ends the armed run and returns its notes in sequence order.
pub fn take() -> Vec<Observation> {
    RECORDER
        .lock()
        .unwrap()
        .take()
        .expect("lifecycle recorder was not armed")
}

