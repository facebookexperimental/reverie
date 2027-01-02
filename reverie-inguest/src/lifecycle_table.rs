/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The lifecycle table processes share, and the writer that fills it.
//!
//! Tests turn recording on by making a table. Production in-guest runs
//! record nothing until the common provider work owns the table.
//!
//! Taking a slot adds one to its kind's counter. Every later change
//! takes ownership with a compare-and-swap, fills the fields, and
//! publishes, so a loser can't overwrite the winner. Core's pure check
//! runs where a call issues or closes. None of it locks or allocates.
//!
//! No slot is reused in a run. If either kind runs out, the process that
//! finds out sets the failed mark with its reason, and every other
//! process sees that mark at its next lifecycle call.

use std::sync::atomic::AtomicI64;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

use reverie::ExitStatus;
#[cfg(any(
    test,
    all(
        feature = "exec-stop",
        feature = "loader-private-runtime",
        feature = "coordinator-rpc"
    )
))]
#[cfg(test)]
use reverie::Pid;
use reverie::provider::lifecycle::CallClose;
use reverie::provider::lifecycle::CallKey;
use reverie::provider::lifecycle::CallKind;
use reverie::provider::lifecycle::CallState;
use reverie::provider::lifecycle::CallStep;
use reverie::provider::lifecycle::ChildIdentity;
use reverie::provider::lifecycle::RefusalReason;
use reverie::provider::lifecycle::TaskClose;
use reverie::provider::lifecycle::TaskKey;
use reverie::provider::lifecycle::call_transition;

const RESERVED: u64 = 1;
const CLAIMED: u64 = 2;
const CLOSED: u64 = 3;
const NEVER_CLAIMED: u64 = 4;
const WRITING: u64 = 5;
const CLOSED_ISSUED: u64 = 6;
// A writing state carries what it was writing, so the census can repair
// a slot whose writer died: an issued call, a call being opened (plus its
// kind) and a process mark (plus the mark).
const WRITING_ISSUED: u64 = 7;
const OPENING: u64 = 10;
const MARKING: u64 = 10;
const ASKED: u64 = 1;
const ISSUED: u64 = 2;
const NONE: u64 = u64::MAX;

/// Why a table failed its run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TableFailure {
    /// No task slot was left.
    TaskSlotsExhausted,
    /// No call slot was left.
    CallSlotsExhausted,
    /// The pipe that says the run ended couldn't be kept.
    PipeLost,
    /// A writer asked for a transition core refuses.
    BrokenWriter,
}

struct TaskSlot {
    state: AtomicU64,
    pid: AtomicI64,
    maker_task: AtomicU64,
    maker_call: AtomicU64,
    // A process's marks live in its first task's slot.
    process_mark: AtomicU64,
    first_task: AtomicU64,
    origin: AtomicU64,
    mark_detail: AtomicI64,
    ending: AtomicU64,
    detail: AtomicI64,
}
impl Default for TaskSlot {
    fn default() -> Self {
        Self {
            state: AtomicU64::new(0),
            pid: AtomicI64::new(0),
            maker_task: AtomicU64::new(0),
            maker_call: AtomicU64::new(0),
            process_mark: AtomicU64::new(0),
            first_task: AtomicU64::new(0),
            origin: AtomicU64::new(0),
            // No status yet, which isn't the same as having exited 0.
            mark_detail: AtomicI64::new(i64::MIN),
            ending: AtomicU64::new(0),
            detail: AtomicI64::new(0),
        }
    }
}

#[derive(Default)]
struct CallSlot {
    state: AtomicU64,
    task: AtomicU64,
    call: AtomicU64,
    kind: AtomicU64,
    child: AtomicU64,
    ending: AtomicU64,
    detail: AtomicI64,
}

/// One run's table. Its layout is plain atomics, so the launcher can
/// place it in shared memory and every forked child inherits it.
pub struct LifecycleTable {
    tasks: [TaskSlot; 256],
    calls: [CallSlot; 1024],
    task_room: u64,
    call_room: u64,
    next_task: AtomicU64,
    next_call: AtomicU64,
    failed: AtomicU64,
}

fn kind_code(kind: CallKind) -> u64 {
    match kind {
        CallKind::Fork => 1,
        CallKind::Vfork => 2,
        CallKind::Thread => 3,
        CallKind::Exec => 4,
        CallKind::Exit => 5,
    }
}
fn code_kind(code: u64) -> CallKind {
    match code {
        1 => CallKind::Fork,
        2 => CallKind::Vfork,
        3 => CallKind::Thread,
        4 => CallKind::Exec,
        5 => CallKind::Exit,
        other => panic!("lifecycle table holds unknown call kind {other}"),
    }
}
#[cfg(test)]
fn detail_status(detail: i64) -> ExitStatus {
    let raw = detail as i32;
    if raw & 0x7f == 0 {
        ExitStatus::Exited((raw >> 8) & 0xff)
    } else {
        let signal = raw & 0x7f;
        match reverie::Signal::try_from(signal) {
            Ok(signal) => ExitStatus::Signaled(signal, raw & 0x80 != 0),
            Err(_) => ExitStatus::SignaledRaw(signal, raw & 0x80 != 0),
        }
    }
}

fn status_detail(status: ExitStatus) -> i64 {
    // The raw wait status, so realtime signals and the core flag survive.
    match status {
        ExitStatus::Exited(code) => i64::from((code & 0xff) << 8),
        ExitStatus::Signaled(signal, core) => {
            i64::from(signal as i32 | if core { 0x80 } else { 0 })
        }
        ExitStatus::SignaledRaw(signal, core) => i64::from(signal | if core { 0x80 } else { 0 }),
    }
}
impl LifecycleTable {
    /// Why this run failed, if it has.
    pub fn failure(&self) -> Option<TableFailure> {
        match self.failed.load(Ordering::Acquire) {
            1 => Some(TableFailure::TaskSlotsExhausted),
            2 => Some(TableFailure::CallSlotsExhausted),
            3 => Some(TableFailure::PipeLost),
            4 => Some(TableFailure::BrokenWriter),
            _ => None,
        }
    }
    /// Marks the run failed. The first reason wins.
    pub fn fail(&self, why: TableFailure) {
        let _ = self.failed.compare_exchange(
            0,
            match why {
                TableFailure::TaskSlotsExhausted => 1,
                TableFailure::CallSlotsExhausted => 2,
                TableFailure::PipeLost => 3,
                TableFailure::BrokenWriter => 4,
            },
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }

    /// Reserves a child's slot before the call that makes it, or fails
    /// the run and answers `None`.
    pub fn reserve_task(&self, maker: Option<CallKey>) -> Option<u64> {
        self.reserve(maker, None)
    }
    fn reserve(&self, maker: Option<CallKey>, first: Option<u64>) -> Option<u64> {
        self.reserve_origin(maker, first, None)
    }
    fn reserve_origin(
        &self,
        maker: Option<CallKey>,
        first: Option<u64>,
        origin: Option<u64>,
    ) -> Option<u64> {
        if self.failure().is_some() {
            return None;
        }
        let slot = self.next_task.fetch_add(1, Ordering::AcqRel);
        let Some(entry) = (slot < self.task_room).then(|| &self.tasks[slot as usize]) else {
            self.fail(TableFailure::TaskSlotsExhausted);
            return None;
        };
        let (task, call) = match maker {
            Some(CallKey {
                task: TaskKey::Slot(task),
                call,
            }) => (task, call),
            None => (NONE, NONE),
            Some(_) => panic!("lifecycle table keys are slots"),
        };
        entry.origin.store(
            origin.unwrap_or(if maker.is_some() { 2 } else { 1 }),
            Ordering::Relaxed,
        );
        entry.maker_task.store(task, Ordering::Relaxed);
        entry.maker_call.store(call, Ordering::Relaxed);
        entry
            .first_task
            .store(first.map_or(slot + 1, |f| f + 1), Ordering::Relaxed);
        entry.state.store(RESERVED, Ordering::Release);
        Some(slot)
    }

    /// Reserves a thread, whose process started with `first`.
    pub fn reserve_thread(&self, maker: CallKey, first: u64) -> Option<u64> {
        self.reserve(Some(maker), Some(first))
    }

    /// The child claims its slot as soon as the raw call returns zero.
    pub fn claim_task(&self, slot: u64, pid: i32) -> bool {
        let Some(entry) = self.tasks.get(slot as usize) else {
            return false;
        };
        // Ownership first: two children can race a claim by design, and
        // a loser mustn't overwrite the winner's identity.
        if entry
            .state
            .compare_exchange(RESERVED, WRITING, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        entry.pid.store(i64::from(pid), Ordering::Relaxed);
        entry.state.store(CLAIMED, Ordering::Release);
        true
    }

    /// Opens a call in its own slot, before anything happens.
    pub fn open_call(&self, key: CallKey, kind: CallKind, child: Option<u64>) -> Option<u64> {
        if self.failure().is_some() {
            return None;
        }
        let TaskKey::Slot(task) = key.task else {
            panic!("lifecycle table keys are slots")
        };
        assert!(
            child.is_none() || matches!(kind, CallKind::Fork | CallKind::Vfork | CallKind::Thread),
            "a {kind:?} call can't hold a child slot"
        );
        let slot = self.next_call.fetch_add(1, Ordering::AcqRel);
        let Some(entry) = (slot < self.call_room).then(|| &self.calls[slot as usize]) else {
            self.fail(TableFailure::CallSlotsExhausted);
            return None;
        };
        // The slot is private already, so its key goes in before the
        // mark: a writer that dies opening can't be reported as the
        // root's first call.
        entry.task.store(task, Ordering::Relaxed);
        entry.call.store(key.call, Ordering::Relaxed);
        entry
            .state
            .store(OPENING + kind_code(kind), Ordering::Release);
        entry.kind.store(kind_code(kind), Ordering::Relaxed);
        entry.child.store(child.unwrap_or(NONE), Ordering::Relaxed);
        entry.state.store(ASKED, Ordering::Release);
        Some(slot)
    }

    fn step(&self, slot: u64, step: CallStep) -> Option<(&CallSlot, u64)> {
        let entry = self.calls.get(slot as usize)?;
        let state = entry.state.load(Ordering::Acquire);
        let current = match state {
            ASKED => CallState::Asked,
            ISSUED => CallState::Issued,
            _ => return None,
        };
        let key = CallKey {
            task: TaskKey::Slot(entry.task.load(Ordering::Relaxed)),
            call: entry.call.load(Ordering::Relaxed),
        };
        // The shared check decides, so a slot can't hold what a record
        // in another backend would have refused.
        call_transition(
            key,
            code_kind(entry.kind.load(Ordering::Relaxed)),
            current,
            step,
        )
        .unwrap_or_else(|error| {
            self.fail(TableFailure::BrokenWriter);
            panic!("lifecycle slot {slot} can't move: {error:?}")
        });
        Some((entry, state))
    }

    /// Tells the kernel to act.
    pub fn issue_call(&self, slot: u64) -> bool {
        let Some((entry, state)) = self.step(slot, CallStep::Issue) else {
            return false;
        };
        entry
            .state
            .compare_exchange(state, ISSUED, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Closes a call exactly once. A second close answers false, because
    /// the launcher's census races processes that may have closed theirs.
    pub fn close_call(&self, slot: u64, close: CallClose) -> bool {
        let Some((entry, state)) = self.step(slot, CallStep::Close(close)) else {
            return false;
        };
        let (ending, detail) = match close {
            CallClose::Refused(reason) => (
                1,
                match reason {
                    RefusalReason::NotAllowedInCallback => 1,
                    RefusalReason::AnotherChildStarting => 2,
                    RefusalReason::AlreadyEnding => 3,
                    RefusalReason::NotSupported => 4,
                    RefusalReason::NoReasonGiven => 5,
                },
            ),
            CallClose::Abandoned => (2, 0),
            CallClose::Failed(errno) => (3, errno),
            CallClose::BackedOut => (4, 0),
            CallClose::TookEffect(ChildIdentity::Known(TaskKey::Slot(child))) => (5, child as i64),
            CallClose::TookEffect(ChildIdentity::Untracked(pid)) => (6, i64::from(pid.as_raw())),
            CallClose::TookEffect(_) => panic!("lifecycle table keys are slots"),
            CallClose::ImageReplaced => (7, 0),
            CallClose::Exited(status) => (8, status_detail(status)),
            CallClose::ResultNotSeen => (9, 0),
            CallClose::CallerGone => (10, 0),
            CallClose::BackendFailure => (11, 0),
        };
        if entry
            .state
            .compare_exchange(
                state,
                if state == ISSUED {
                    WRITING_ISSUED
                } else {
                    WRITING
                },
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return false;
        }
        if ending == 5 && detail >= 0 {
            entry.child.store(detail as u64, Ordering::Relaxed);
        }
        entry.ending.store(ending, Ordering::Relaxed);
        entry
            .detail
            .store(if ending == 5 { 0 } else { detail }, Ordering::Relaxed);
        entry.state.store(
            if state == ISSUED {
                CLOSED_ISSUED
            } else {
                CLOSED
            },
            Ordering::Release,
        );
        true
    }

    /// A process mark with the status its peers take.
    pub fn mark_with(&self, first_task: u64, mark: u64, status: Option<ExitStatus>) {
        assert!(matches!(mark, 1 | 2), "unknown process mark {mark}");
        if let Some(entry) = self.tasks.get(first_task as usize)
            && entry
                .process_mark
                .compare_exchange(0, MARKING + mark, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            entry
                .mark_detail
                .store(status.map_or(i64::MIN, status_detail), Ordering::Relaxed);
            entry.process_mark.store(mark, Ordering::Release);
        }
    }

    /// Closes a task that was claimed or still reserved.
    pub fn close_task(&self, slot: u64, close: TaskClose) -> bool {
        let Some(entry) = self.tasks.get(slot as usize) else {
            return false;
        };
        let (ending, detail) = match close {
            TaskClose::OwnExit(s) => (1, status_detail(s)),
            TaskClose::GroupExit(s) => (2, status_detail(s)),
            TaskClose::AnotherThreadsExec => (3, 0),
            TaskClose::Signal(signal) => (4, i64::from(signal)),
            TaskClose::Retired => (5, 0),
            TaskClose::BackendFailure => (6, 0),
            TaskClose::Dropped => (7, 0),
            TaskClose::NotSeen(s) => (8, s.map_or(i64::MIN, status_detail)),
        };
        loop {
            let state = entry.state.load(Ordering::Acquire);
            if !matches!(state, RESERVED | CLAIMED) {
                return false;
            }
            if entry
                .state
                .compare_exchange(state, WRITING, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                entry.ending.store(ending, Ordering::Relaxed);
                entry.detail.store(detail, Ordering::Relaxed);
                entry.state.store(
                    if state == RESERVED {
                        NEVER_CLAIMED
                    } else {
                        CLOSED
                    },
                    Ordering::Release,
                );
                return true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn key(task: u64, call: u64) -> CallKey {
        CallKey {
            task: TaskKey::Slot(task),
            call,
        }
    }

    #[test]
    fn a_fork_reserves_claims_and_closes_once() {
        let t = LifecycleTable::new(4, 4);
        assert_eq!(t.reserve_task(None), Some(0));
        assert!(t.claim_task(0, 100));
        let call = t.open_call(key(0, 0), CallKind::Fork, Some(1)).unwrap();
        assert_eq!(t.reserve_task(Some(key(0, 0))), Some(1));
        assert!(t.issue_call(call));
        assert!(t.claim_task(1, 101));
        assert!(!t.claim_task(1, 102), "two children can't claim one slot");
        assert_eq!(
            t.task(1).unwrap().1,
            101,
            "the loser mustn't overwrite the winner"
        );
        assert!(t.close_call(
            call,
            CallClose::TookEffect(ChildIdentity::Known(TaskKey::Slot(1)))
        ));
        assert!(!t.close_call(call, CallClose::CallerGone));
        assert_eq!(
            t.call_close(call),
            Some(CallClose::TookEffect(ChildIdentity::Known(TaskKey::Slot(
                1
            ))))
        );
    }
    #[test]
    fn a_failed_fork_closes_its_reserved_slot() {
        let t = LifecycleTable::new(4, 4);
        t.reserve_task(None);
        t.claim_task(0, 100);
        let call = t.open_call(key(0, 0), CallKind::Fork, Some(1)).unwrap();
        t.reserve_task(Some(key(0, 0)));
        t.issue_call(call);
        assert!(t.close_call(call, CallClose::Failed(-11)));
        assert!(t.close_task(1, TaskClose::Dropped));
        assert_eq!(
            t.task(1).unwrap().0,
            NEVER_CLAIMED,
            "a reservation isn't a task"
        );
    }
    #[test]
    fn a_full_table_fails_the_run_by_name() {
        let t = LifecycleTable::new(1, 1);
        assert!(t.reserve_task(None).is_some());
        assert_eq!(t.reserve_task(None), None);
        assert_eq!(t.failure(), Some(TableFailure::TaskSlotsExhausted));
        assert_eq!(t.open_call(key(0, 0), CallKind::Fork, None), None);
        let t = LifecycleTable::new(4, 1);
        assert!(t.open_call(key(0, 0), CallKind::Exec, None).is_some());
        assert_eq!(t.open_call(key(0, 1), CallKind::Exec, None), None);
        assert_eq!(t.failure(), Some(TableFailure::CallSlotsExhausted));
    }
    #[test]
    #[should_panic(expected = "can't move")]
    fn the_shared_check_refuses_an_exec_with_a_child() {
        let t = LifecycleTable::new(4, 4);
        let call = t.open_call(key(0, 0), CallKind::Exec, None).unwrap();
        t.issue_call(call);
        t.close_call(
            call,
            CallClose::TookEffect(ChildIdentity::Known(TaskKey::Slot(1))),
        );
    }
    #[test]
    fn a_forked_childs_claim_is_visible_to_its_parent() {
        // The table in a shared mapping, claimed by another process.
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(std::env::temp_dir().join(format!("lifecycle-{}", std::process::id())))
            .unwrap();
        file.set_len(std::mem::size_of::<LifecycleTable>() as u64)
            .unwrap();
        let table = crate::r#unsafe::lifecycle_table_file(&file);
        table.reserve_task(None);
        table.claim_task(0, 100);
        let child = table.reserve_task(Some(key(0, 0))).unwrap();
        let pid = crate::r#unsafe::fork_claiming(table, child);
        assert!(pid > 0);
        assert_eq!(
            table.task(child).unwrap().1,
            i64::from(pid),
            "the parent sees the child's own claim"
        );
    }
    #[test]
    #[should_panic(expected = "BadChild")]
    fn a_child_that_isnt_a_slot_is_refused() {
        let t = LifecycleTable::new(4, 4);
        let call = t.open_call(key(0, 0), CallKind::Fork, None).unwrap();
        t.issue_call(call);
        t.close_call(
            call,
            CallClose::TookEffect(ChildIdentity::Known(TaskKey::Minted {
                tid: reverie::Tid::from_raw(7),
                birth: 1,
            })),
        );
    }
}

#[cfg(test)]
/// A task's state, origin, maker, first task and decoded ending.
pub type FullTask = (u64, u64, Option<CallKey>, u64, Option<TaskClose>);

// The launcher and tests make and read tables; a guest only writes
// the one it was handed, so none of this belongs in its private build.
#[cfg(any(
    test,
    all(
        feature = "exec-stop",
        feature = "loader-private-runtime",
        feature = "coordinator-rpc"
    )
))]
impl LifecycleTable {
    /// A table with room for `tasks` lives and `calls` calls.
    #[cfg(test)]
    pub fn new(tasks: usize, calls: usize) -> Self {
        Self {
            tasks: std::array::from_fn(|_| TaskSlot::default()),
            calls: std::array::from_fn(|_| CallSlot::default()),
            task_room: tasks.min(256) as u64,
            call_room: calls.min(1024) as u64,
            next_task: AtomicU64::new(0),
            next_call: AtomicU64::new(0),
            failed: AtomicU64::new(0),
        }
    }
    /// Every call slot's state, kind and ending, for the census and tests.
    #[cfg(test)]
    pub fn call(&self, slot: u64) -> Option<(u64, CallKind, u64, i64, Option<u64>)> {
        let e = self.calls.get(slot as usize)?;
        let state = e.state.load(Ordering::Acquire);
        // A slot being written has no ending yet, whatever its fields say.
        matches!(state, ASKED | ISSUED | CLOSED | CLOSED_ISSUED).then(|| {
            let child = e.child.load(Ordering::Relaxed);
            (
                state,
                code_kind(e.kind.load(Ordering::Relaxed)),
                e.ending.load(Ordering::Relaxed),
                e.detail.load(Ordering::Relaxed),
                (child != NONE).then_some(child),
            )
        })
    }
    /// A task slot's state, pid and ending.
    #[cfg(test)]
    pub fn task(&self, slot: u64) -> Option<(u64, i64, u64, i64)> {
        let e = self.tasks.get(slot as usize)?;
        let state = e.state.load(Ordering::Acquire);
        matches!(state, RESERVED | CLAIMED | CLOSED | NEVER_CLAIMED).then(|| {
            (
                state,
                e.pid.load(Ordering::Relaxed),
                e.ending.load(Ordering::Relaxed),
                e.detail.load(Ordering::Relaxed),
            )
        })
    }
    /// How many slots each kind has handed out.
    #[cfg(test)]
    pub fn used(&self) -> (u64, u64) {
        (
            self.next_task.load(Ordering::Acquire),
            self.next_call.load(Ordering::Acquire),
        )
    }
    /// Decodes a closed call's ending.
    #[cfg(test)]
    pub fn call_close(&self, slot: u64) -> Option<CallClose> {
        let (_, _, ending, detail, child) = self.call(slot)?;
        Some(match ending {
            1 => CallClose::Refused(match detail {
                1 => RefusalReason::NotAllowedInCallback,
                2 => RefusalReason::AnotherChildStarting,
                3 => RefusalReason::AlreadyEnding,
                4 => RefusalReason::NotSupported,
                _ => RefusalReason::NoReasonGiven,
            }),
            2 => CallClose::Abandoned,
            3 => CallClose::Failed(detail),
            4 => CallClose::BackedOut,
            5 => CallClose::TookEffect(ChildIdentity::Known(TaskKey::Slot(child?))),
            6 => CallClose::TookEffect(ChildIdentity::Untracked(Pid::from_raw(detail as i32))),
            7 => CallClose::ImageReplaced,
            8 => CallClose::Exited(detail_status(detail)),
            9 => CallClose::ResultNotSeen,
            10 => CallClose::CallerGone,
            11 => CallClose::BackendFailure,
            _ => return None,
        })
    }
    /// A task with its origin: 1 start of run, 2 a call, 3 first seen.
    #[cfg(test)]
    pub fn task_full(&self, slot: u64) -> Option<FullTask> {
        let e = self.tasks.get(slot as usize)?;
        let state = e.state.load(Ordering::Acquire);
        if !matches!(state, RESERVED | CLAIMED | CLOSED | NEVER_CLAIMED) {
            return None;
        }
        let maker = (e.origin.load(Ordering::Relaxed) == 2).then(|| CallKey {
            task: TaskKey::Slot(e.maker_task.load(Ordering::Relaxed)),
            call: e.maker_call.load(Ordering::Relaxed),
        });
        let detail = e.detail.load(Ordering::Relaxed);
        let close = match e.ending.load(Ordering::Relaxed) {
            1 => Some(TaskClose::OwnExit(detail_status(detail))),
            2 => Some(TaskClose::GroupExit(detail_status(detail))),
            3 => Some(TaskClose::AnotherThreadsExec),
            4 => Some(TaskClose::Signal(detail as i32)),
            5 => Some(TaskClose::Retired),
            6 => Some(TaskClose::BackendFailure),
            7 => Some(TaskClose::Dropped),
            8 => Some(TaskClose::NotSeen(
                (detail != i64::MIN).then(|| detail_status(detail)),
            )),
            0 => None,
            other => panic!("lifecycle table holds unknown task ending {other}"),
        };
        Some((
            state,
            e.origin.load(Ordering::Relaxed),
            maker,
            e.first_task.load(Ordering::Relaxed).saturating_sub(1),
            close,
        ))
    }
}

// This thread's task slot, and its process's first slot.
std::thread_local! { pub static TASK_SLOT: std::cell::Cell<u64> = const { std::cell::Cell::new(u64::MAX) }; }
/// The first task of this process, where its marks live.
pub static FIRST_TASK: AtomicU64 = AtomicU64::new(u64::MAX);
// This task's lifecycle calls so far.
std::thread_local! { pub static CALLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) }; }

/// Installs a table a test made in shared memory. It must outlive the run.
#[cfg(test)]
pub fn install(table: &'static LifecycleTable, pipe: i32) {
    crate::guest::protect::adopt_lifecycle_pipe(pipe);
    crate::r#unsafe::install_table(table);
}
/// The table, where a test made one.
pub fn table() -> Option<&'static LifecycleTable> {
    crate::r#unsafe::installed_table()
}

/// Opens this task's next call, where a table exists.
pub fn begin(kind: CallKind, child: bool) -> Option<(u64, Option<u64>, CallKey)> {
    let table = table()?;
    let task = TASK_SLOT.get();
    if task == u64::MAX {
        return None;
    }
    let key = CallKey {
        task: TaskKey::Slot(task),
        call: {
            let c = CALLS.get();
            CALLS.set(c + 1);
            c
        },
    };
    let child = child
        .then(|| {
            if kind == CallKind::Thread {
                table.reserve_thread(key, FIRST_TASK.load(Ordering::Acquire))
            } else {
                table.reserve_task(Some(key))
            }
        })
        .flatten();
    match table.open_call(key, kind, child) {
        Some(slot) => Some((slot, child, key)),
        None => {
            // The call never opened, so the child's slot isn't a task.
            if let Some(child) = child {
                table.close_task(child, TaskClose::Dropped);
            }
            None
        }
    }
}
/// A child claims its slot and makes it this process's first.
pub fn claimed(slot: u64, pid: i32) {
    if let Some(table) = table() {
        table.claim_task(slot, pid);
        TASK_SLOT.set(slot);
        FIRST_TASK.store(slot, Ordering::Release);
        CALLS.set(0);
    }
}
/// Records an exit before the call, since nothing runs after it.
pub fn exiting(group: bool, code: i32) {
    let Some(table) = table() else { return };
    let status = ExitStatus::Exited(code & 0xff);
    if let Some((slot, _, _)) = begin(CallKind::Exit, false) {
        table.issue_call(slot);
        table.close_call(slot, CallClose::Exited(status));
    }
    let task = TASK_SLOT.get();
    if task != u64::MAX {
        if group {
            table.mark_with(FIRST_TASK.load(Ordering::Acquire), 1, Some(status));
        }
        table.close_task(
            task,
            if group {
                TaskClose::GroupExit(status)
            } else {
                TaskClose::OwnExit(status)
            },
        );
    }
}

/// A thread claims its slot; its process's first task doesn't move.
pub fn claimed_thread(slot: u64, pid: i32) {
    if let Some(table) = table() {
        table.claim_task(slot, pid);
        TASK_SLOT.set(slot);
        CALLS.set(0);
    }
}
/// Records a call the guard turned away, with its reason.
pub fn refused(kind: CallKind) {
    let Some(table) = table() else { return };
    if let Some((slot, _, _)) = begin(kind, false) {
        table.close_call(
            slot,
            CallClose::Refused(reverie::provider::lifecycle::RefusalReason::NotSupported),
        );
    }
}
