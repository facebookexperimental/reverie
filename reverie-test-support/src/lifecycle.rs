/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The lifecycle contract test's shared half: one guest, one comparator and
//! the table shape every backend fills in.
//!
//! The contract is that the provider sees every fork, vfork, exec and exit
//! before it happens, and that each event closes exactly once. No backend
//! meets it everywhere today, so this test doesn't assert the contract
//! directly. It records what each backend actually does, row by row, with
//! every gap named as an expected failure beside the slice that closes it.
//! A backend test asserts its actual rows equal its table exactly, which
//! cuts both ways: a new bypass fails, and a gap that closes also fails
//! until somebody updates the row on purpose.
//!
//! Three records meet in the comparator, and their independence is the
//! point. The guest writes its own witness lines (see `lifecycle_guest.c`)
//! without knowing what any backend recorded. A test-only note at the start
//! of the backend's provider `execute` says when the provider was asked,
//! and a separate note at the point of effect, or the kernel's own event,
//! says when it really happened. The two backend notes share a sequencing
//! counter only so order can be checked per event; the guest record carries
//! no clock and nothing compares the records by time. When a fork bypasses
//! the provider but still happens, identical guest output arrives with the
//! asked leg missing, so the row can't pass on output alone.
//!
//! "Closed" today means the backend reported the event's completion: the
//! provider `execute` returned an outcome for a call that returns, or the
//! backend reported the death for an exit. A successful exec whose callback
//! never resumes therefore records no close on backends where nothing else
//! reports it, and that's a real gap in the table rather than a test
//! artifact. The slices that give each backend a keyed lifecycle record
//! move the closed note onto that record's close, and their rows turn green
//! when the table is updated with them.
//!
//! Not every leg is independent, and the backend tests name which ones
//! aren't. Exit effect and closed are paired notes in one completion hook
//! on all three backends, in-guest fork pairs them on the parent's return,
//! and an in-guest exec writes its tentative effect before the provider
//! runs. Order checks on those pairs are tautological; the guest's exit
//! code and execed-image witness corroborate the event instead.
//!
//! This module depends on nothing outside `std`, on purpose. The observers
//! are private to each crate's unit tests, and this crate already depends
//! on one of those crates, so backend tests include this file by path
//! instead of linking it. That keeps the guest and the comparator single
//! sources without a dependency cycle or a feature split.

use std::path::Path;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

/// The shared guest's source, compiled by each backend test.
pub const GUEST_SOURCE: &str = include_str!("lifecycle_guest.c");

/// One run of the guest. Separate runs keep a refused or replaced image
/// from destroying later rows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scenario {
    /// Fork a child that exits 11, and wait for it.
    Fork,
    /// Vfork a child that exits 12, and wait for it.
    Vfork,
    /// Fork a child that execs the guest again, exiting 13, or 23 when the
    /// exec is refused.
    ForkExec,
    /// Exec a path that doesn't exist, and report what came back.
    ExecFailed,
    /// Exec itself in a mode that exits 14, or exit 24 when refused.
    ExecRoot,
    /// Exit 14.
    Exit,
}

impl Scenario {
    /// Every scenario, in table order.
    pub const ALL: [Scenario; 6] = [
        Scenario::Fork,
        Scenario::Vfork,
        Scenario::ForkExec,
        Scenario::ExecFailed,
        Scenario::ExecRoot,
        Scenario::Exit,
    ];

    /// The `argv[2]` name the guest knows this scenario by.
    pub fn name(self) -> &'static str {
        match self {
            Scenario::Fork => "fork",
            Scenario::Vfork => "vfork",
            Scenario::ForkExec => "fork-exec",
            Scenario::ExecFailed => "exec-failed",
            Scenario::ExecRoot => "exec-root",
            Scenario::Exit => "exit",
        }
    }

    /// The event this scenario's row is about. A fork-exec run also forks
    /// and exits; those events have their own scenarios, so the row counts
    /// only the exec.
    pub fn kind(self) -> Kind {
        match self {
            Scenario::Fork => Kind::Fork,
            Scenario::Vfork => Kind::Vfork,
            Scenario::ForkExec | Scenario::ExecFailed | Scenario::ExecRoot => Kind::Exec,
            Scenario::Exit => Kind::Exit,
        }
    }
}

/// How the tool under test treats the guest's calls.
///
/// The tail mode matters because the default tool handler tail-injects, and
/// at least one backend asks its provider for an injected call while letting
/// a tail-injected one through. Two modes can't record that split.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    /// The tool subscribes to nothing, which is where most bypasses are.
    Nothing,
    /// The tool subscribes to every syscall and injects each call.
    Inject,
    /// The tool subscribes to every syscall and tail-injects each call, as
    /// the default handler does.
    Tail,
}

impl Mode {
    /// Every mode, in table order.
    pub const ALL: [Mode; 3] = [Mode::Nothing, Mode::Inject, Mode::Tail];

    /// A short name for messages and subprocess arguments.
    pub fn name(self) -> &'static str {
        match self {
            Mode::Nothing => "nothing",
            Mode::Inject => "inject",
            Mode::Tail => "tail",
        }
    }

    /// The mode a `name` came from, for tests that rerun themselves in a
    /// subprocess and pass the mode through the environment.
    pub fn from_name(name: &str) -> Option<Mode> {
        Mode::ALL.into_iter().find(|mode| mode.name() == name)
    }
}

/// A lifecycle event, as the guest issued it by raw syscall number.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// `fork`.
    Fork,
    /// `vfork`.
    Vfork,
    /// `execve`.
    Exec,
    /// `exit`.
    Exit,
}

impl Kind {
    /// The kind a raw x86-64 syscall number names, or `None` for a call
    /// this test doesn't observe. The guest issues lifecycle calls by
    /// number and nothing else in a scenario makes these calls, so a
    /// backend note can classify by number alone. `exit_group` maps to
    /// `Exit` because the in-guest test runs on a test thread and can't use
    /// a plain `exit`; without it that row couldn't see the asked leg at
    /// all. `clone` is deliberately absent, since no scenario makes one
    /// and a backend that turns a fork into one internally still has to
    /// answer for the fork it was asked about.
    pub fn from_syscall(number: i64) -> Option<Kind> {
        match number {
            57 => Some(Kind::Fork),
            58 => Some(Kind::Vfork),
            59 => Some(Kind::Exec),
            60 | 231 => Some(Kind::Exit),
            _ => None,
        }
    }
}

/// Which of the contract's three moments a backend note records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Leg {
    /// The provider was asked, before anything happened.
    Asked,
    /// The kernel or executor really acted.
    Effect,
    /// The backend reported the event's completion.
    Closed,
}

/// One backend note.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    /// Position in the run's shared sequence, for order checks only.
    pub seq: u64,
    /// What happened.
    pub kind: Kind,
    /// Which moment this note records.
    pub leg: Leg,
    /// The task that made the call, as that backend names tasks.
    pub task: i32,
    /// The other task the event names: the child of a fork, else 0.
    pub other: i32,
    /// A result or status where the site has one, else 0.
    pub detail: i64,
    /// The launch itself, such as the exec that starts the guest. The
    /// comparator drops these; a site that can't tell must not guess, and
    /// its backend test filters by sequence instead.
    pub initial: bool,
}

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

/// One line of the guest's own record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Witness {
    /// What the guest saw, such as `fork-child` or `exec-failed`.
    pub event: String,
    /// The pid the guest read with a raw `getpid`.
    pub pid: i32,
    /// A child pid, a negative errno, or 0.
    pub result: i64,
    /// A raw wait status where the guest waited, else 0.
    pub status: i64,
}

/// Parses the guest's witness lines out of its stdout.
///
/// Lines that don't start with `W ` belong to whoever else wrote to the
/// captured stream and are ignored. A witness line that doesn't parse
/// panics: half a witness is a broken guest or a backend corrupting its
/// output, and neither may read as a smaller table.
pub fn parse_witness(stdout: &[u8]) -> Vec<Witness> {
    String::from_utf8_lossy(stdout)
        .lines()
        .filter_map(|line| line.strip_prefix("W "))
        .map(|rest| {
            let mut fields = rest.split_whitespace();
            let event = fields.next().expect("witness line names an event");
            let mut value = |key: &str| -> i64 {
                fields
                    .next()
                    .unwrap_or_else(|| panic!("witness line {rest:?} has no {key}"))
                    .strip_prefix(key)
                    .unwrap_or_else(|| panic!("witness line {rest:?} misplaces {key}"))
                    .parse()
                    .unwrap_or_else(|_| panic!("witness line {rest:?} has a bad {key}"))
            };
            Witness {
                event: event.to_owned(),
                pid: value("pid=") as i32,
                result: value("result="),
                status: value("status="),
            }
        })
        .collect()
}

/// The raw wait status of a child that exited with `code`.
pub fn exited(code: i64) -> i64 {
    code << 8
}

/// What one run showed, with task numbers normalized away so a table can
/// state it.
///
/// A positive witness result is a child pid and becomes 1; errnos, statuses
/// and exit codes stay exact, because a refusal's errno and a child's exit
/// code are the substance of several rows.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Row {
    /// How many times the provider was asked about this scenario's event.
    pub asked: usize,
    /// How many times it really happened.
    pub effect: usize,
    /// How many times the backend reported its completion.
    pub closed: usize,
    /// Whether the legs that exist came in contract order: every asked
    /// before every effect, every effect before every close. Missing legs
    /// don't break order; they're already visible in the counts.
    pub ordered: bool,
    /// The guest's events, in the order it wrote them.
    pub witness: Vec<String>,
    /// Each witness line's normalized result and raw status.
    pub details: Vec<(i64, i64)>,
    /// How the first process ended, as the harness reported it.
    pub exit_code: i32,
}

/// One table entry: the row a backend produces today, and the gap it
/// records when that row isn't the contract.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Expected {
    /// `None` when the row meets the contract. Otherwise the gap's name
    /// and the slice that closes it, such as
    /// `Some(("unsubscribed fork runs without crossing the provider", "keyed KVM process actions"))`.
    /// Two in-guest rows stay named gaps when their slice lands, and their
    /// names say so.
    pub gap: Option<(&'static str, &'static str)>,
    /// The exact row expected today.
    pub row: Row,
}

/// Builds a table row without spelling out the owned strings.
pub fn row(
    asked: usize,
    effect: usize,
    closed: usize,
    ordered: bool,
    witness: &[&str],
    details: &[(i64, i64)],
    exit_code: i32,
) -> Row {
    Row {
        asked,
        effect,
        closed,
        ordered,
        witness: witness.iter().map(|event| (*event).to_owned()).collect(),
        details: details.to_vec(),
        exit_code,
    }
}

/// Reduces one run's three records to its row.
///
/// Launch observations drop out, as do events this scenario isn't about.
/// Everything else counts, including a second close or an effect nobody
/// asked for, because those are exactly the failures the table has to see.
pub fn evaluate(
    scenario: Scenario,
    observations: &[Observation],
    witness: &[Witness],
    exit_code: i32,
) -> Row {
    let relevant: Vec<&Observation> = observations
        .iter()
        .filter(|note| !note.initial && note.kind == scenario.kind())
        .collect();
    let seqs = |leg: Leg| -> Vec<u64> {
        relevant
            .iter()
            .filter(|note| note.leg == leg)
            .map(|note| note.seq)
            .collect()
    };
    let (asked, effect, closed) = (seqs(Leg::Asked), seqs(Leg::Effect), seqs(Leg::Closed));
    let before = |a: &[u64], b: &[u64]| match (a.iter().max(), b.iter().min()) {
        (Some(last), Some(first)) => last < first,
        _ => true,
    };
    Row {
        asked: asked.len(),
        effect: effect.len(),
        closed: closed.len(),
        ordered: before(&asked, &effect) && before(&effect, &closed) && before(&asked, &closed),
        witness: witness.iter().map(|line| line.event.clone()).collect(),
        details: witness
            .iter()
            .map(|line| (if line.result > 0 { 1 } else { line.result }, line.status))
            .collect(),
        exit_code,
    }
}

/// Asserts one run against its table entry, and returns the row for the
/// results table a backend test prints.
///
/// The witness count is checked first and separately. A row whose guest
/// never ran would otherwise match a table of zeros, and a backend that
/// swallowed the guest's output must fail by name rather than pass
/// vacuously. The exact comparison follows, so a gap that closes fails
/// here until its row is updated on purpose.
pub fn check(
    backend: &str,
    mode: Mode,
    scenario: Scenario,
    observations: &[Observation],
    witness: &[Witness],
    exit_code: i32,
    expected: &Expected,
) -> Row {
    let actual = evaluate(scenario, observations, witness, exit_code);
    if actual != expected.row {
        eprintln!(
            "lifecycle MISMATCH {backend} {} {} actual={actual:?} expected={:?}",
            mode.name(),
            scenario.name(),
            expected.row,
        );
    }
    assert!(
        !actual.witness.is_empty(),
        "{backend} {} {}: the guest witnessed nothing, so the row counted \
         zero events and proves nothing; observations={observations:?}",
        mode.name(),
        scenario.name(),
    );
    assert_eq!(
        actual,
        expected.row,
        "{backend} {} {}: row changed (gap={:?}); if a gap closed, update \
         its table row in the same change; observations={observations:?} \
         witness={witness:?}",
        mode.name(),
        scenario.name(),
        expected.gap,
    );
    actual
}

/// Compiles the shared guest into `directory` and returns its path.
///
/// Static and without libc, so the image a backend loads is the same one
/// every backend loads and no startup syscalls pollute a subscribed run.
/// A compiler failure panics with the compiler's own words.
pub fn compile_guest(directory: &Path) -> PathBuf {
    let source = directory.join("lifecycle_guest.c");
    let executable = directory.join("lifecycle_guest");
    std::fs::write(&source, GUEST_SOURCE).unwrap();
    let output = std::process::Command::new("cc")
        .args([
            "-std=c11",
            "-O2",
            "-nostdlib",
            "-static",
            "-no-pie",
            "-Wl,--build-id=none",
        ])
        .arg(&source)
        .arg("-o")
        .arg(&executable)
        .output()
        .expect("run cc for the lifecycle guest");
    assert!(
        output.status.success(),
        "compiling the lifecycle guest failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    executable
}

/// A fresh scratch directory for one backend test, removed on drop.
pub struct Scratch(pub PathBuf);

impl Scratch {
    /// Creates a directory named for the test and this process, so parallel
    /// test binaries can't collide.
    pub fn new(name: &str) -> Scratch {
        let path = std::env::temp_dir().join(format!(
            "reverie-lifecycle-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Scratch(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obs(seq: u64, kind: Kind, leg: Leg) -> Observation {
        Observation {
            seq,
            kind,
            leg,
            task: 1,
            other: 0,
            detail: 0,
            initial: false,
        }
    }

    fn fork_witness() -> Vec<Witness> {
        parse_witness(
            b"noise\nW root pid=1 result=0 status=0\n\
              W fork-child pid=2 result=0 status=0\n\
              W fork pid=1 result=2 status=2816\n",
        )
    }

    fn fork_expected() -> Expected {
        Expected {
            gap: None,
            row: row(
                1,
                1,
                1,
                true,
                &["root", "fork-child", "fork"],
                &[(0, 0), (0, 0), (1, exited(11))],
                10,
            ),
        }
    }

    #[test]
    fn a_contract_fork_matches_its_row() {
        let observations = [
            obs(0, Kind::Exec, Leg::Effect),
            obs(1, Kind::Fork, Leg::Asked),
            obs(2, Kind::Fork, Leg::Effect),
            obs(3, Kind::Fork, Leg::Closed),
            obs(4, Kind::Exit, Leg::Effect),
        ];
        let mut observations = observations;
        observations[0].initial = true;
        check(
            "probe",
            Mode::Inject,
            Scenario::Fork,
            &observations,
            &fork_witness(),
            10,
            &fork_expected(),
        );
    }

    /// The comparator half of the planted bypass: the guest's output is
    /// byte-identical and the fork really happened, so only the missing
    /// asked leg can fail the row. The hosted plant edits only the tests'
    /// tools, sending real unsubscribed and tail routes through the
    /// backends; no production routing changes, and this case keeps the
    /// comparator honest about seeing that shape.
    #[test]
    #[should_panic(expected = "row changed")]
    fn a_bypass_with_identical_guest_output_fails() {
        let observations = [obs(0, Kind::Fork, Leg::Effect)];
        check(
            "probe",
            Mode::Inject,
            Scenario::Fork,
            &observations,
            &fork_witness(),
            10,
            &fork_expected(),
        );
    }

    #[test]
    #[should_panic(expected = "row changed")]
    fn a_double_close_fails() {
        let observations = [
            obs(0, Kind::Fork, Leg::Asked),
            obs(1, Kind::Fork, Leg::Effect),
            obs(2, Kind::Fork, Leg::Closed),
            obs(3, Kind::Fork, Leg::Closed),
        ];
        check(
            "probe",
            Mode::Inject,
            Scenario::Fork,
            &observations,
            &fork_witness(),
            10,
            &fork_expected(),
        );
    }

    #[test]
    #[should_panic(expected = "witnessed nothing")]
    fn a_row_that_counted_zero_events_fails_by_name() {
        check(
            "probe",
            Mode::Nothing,
            Scenario::Fork,
            &[],
            &[],
            10,
            &fork_expected(),
        );
    }

    #[test]
    fn a_gap_that_closes_no_longer_matches_its_expected_failure() {
        let expected = Expected {
            gap: Some(("unsubscribed fork is not asked about", "L9")),
            row: row(
                0,
                1,
                0,
                true,
                &["root", "fork-child", "fork"],
                &[(0, 0), (0, 0), (1, exited(11))],
                10,
            ),
        };
        let closed_gap = evaluate(
            Scenario::Fork,
            &[
                obs(0, Kind::Fork, Leg::Asked),
                obs(1, Kind::Fork, Leg::Effect),
                obs(2, Kind::Fork, Leg::Closed),
            ],
            &fork_witness(),
            10,
        );
        assert_ne!(closed_gap, expected.row);
    }

    #[test]
    fn an_effect_before_the_ask_breaks_order() {
        let actual = evaluate(
            Scenario::Fork,
            &[obs(0, Kind::Fork, Leg::Effect), obs(1, Kind::Fork, Leg::Asked)],
            &fork_witness(),
            10,
        );
        assert!(!actual.ordered);
    }
}
