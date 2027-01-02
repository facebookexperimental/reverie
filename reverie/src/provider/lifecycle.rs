/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Records for lifecycle calls and task lives.
//!
//! A call record covers one attempt to fork, vfork, start a thread, exec or
//! exit. It opens before anything happens and closes exactly once. A task
//! record covers one task's life, from when the backend knows the task
//! exists until it ends. Closing a fork when its child exists, rather than
//! when the parent returns, keeps a parent killed in between distinct and
//! doesn't make a vfork depend on when its child execs.
//!
//! This module has types, one transition function per record and an observer
//! handle. It adds no trait method and changes no existing type. Backends
//! keep open records wherever they survive the caller, and records never
//! affect a result a guest or tool sees. Their order across tasks isn't
//! promised, because two processes can close theirs in either order.
//!
//! A second close is a broken invariant. It panics by name rather than being
//! ignored, because the backend that closes twice has lost track of a task
//! and shouldn't keep running on that state.

use std::sync::Arc;

use crate::ExitStatus;
use crate::Pid;
use crate::Tid;

/// A number a backend mints for one task and never reuses in a run.
///
/// It wraps rather than aliasing `u64` because a task ID isn't one: Linux
/// reuses IDs, so a birth copied from a tid would name two tasks alike.
/// A bare number no longer passes by accident, because every conversion
/// has to say [`TaskBirth::minted`]. It can't stop someone wrapping an ID
/// on purpose.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct TaskBirth(u64);

impl TaskBirth {
    /// A birth from a backend's own never-reused counter.
    pub fn minted(counter: u64) -> Self {
        Self(counter)
    }
}

/// A slot in a run's shared lifecycle table.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct TableSlot(u64);
impl TableSlot {
    /// Names a slot the table handed out.
    pub fn new(slot: u64) -> Self {
        Self(slot)
    }
    /// The table index.
    pub fn index(self) -> u64 {
        self.0
    }
}
/// One task's lifecycle-call number.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct CallNumber(u64);
impl CallNumber {
    /// Names a call a task counter handed out.
    pub fn new(call: u64) -> Self {
        Self(call)
    }
    /// The counter value.
    pub fn index(self) -> u64 {
        self.0
    }
}

/// How a backend names one task for its whole life.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum TaskKey {
    /// A task ID and a birth number the backend never reuses.
    Minted {
        /// The task ID, which Linux may reuse after the task dies.
        tid: Tid,
        /// The birth number or generation that tells reused IDs apart.
        birth: TaskBirth,
    },
    /// A slot in a run's shared table. Slots aren't reused, so a child knows
    /// its key when it starts, with no system call.
    Slot(TableSlot),
}

/// One lifecycle call: its task and that task's numbered lifecycle call.
///
/// Other syscalls don't count, because some backends can't number calls they
/// never see. No guest or tool sees the number.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct CallKey {
    /// The task that made the call.
    pub task: TaskKey,
    /// The task's lifecycle-call number, starting at zero.
    pub call: CallNumber,
}

/// The kind of lifecycle call a record covers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallKind {
    /// `fork` or a process `clone`.
    Fork,
    /// `vfork` or a clone that shares the address space until the child acts.
    Vfork,
    /// A thread start.
    Thread,
    /// `execve` or `execveat`.
    Exec,
    /// `exit` or `exit_group`.
    Exit,
}

/// A child a call made.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChildIdentity {
    /// The backend follows this task, so it has a task record.
    Known(TaskKey),
    /// The child exists, but the backend can't follow it.
    Untracked(Pid),
}

/// Why a call never ran.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RefusalReason {
    /// This callback doesn't allow the call, as a timer callback may not.
    NotAllowedInCallback,
    /// Another child is already starting.
    AnotherChildStarting,
    /// The task or its group is already ending.
    AlreadyEnding,
    /// This backend doesn't support the call.
    NotSupported,
    /// The site returned an error without naming a reason. Tests that see
    /// this fail, because the reason belongs at the site.
    NoReasonGiven,
}

/// How a call record closed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallClose {
    /// It never ran.
    Refused(RefusalReason),
    /// The tool dropped the request before it was issued.
    Abandoned,
    /// It returned a negative errno, as `ProviderOutcome::Return` holds
    /// one, and made nothing.
    Failed(i64),
    /// A signal stopped it with nothing done. A retry opens a new record.
    BackedOut,
    /// A child exists, closed as soon as the backend knows.
    TookEffect(ChildIdentity),
    /// A successful exec replaced the image.
    ImageReplaced,
    /// An exit took effect with this status.
    Exited(ExitStatus),
    /// It ran, but no stop showed its result. The status is missing
    /// because no stop showed it, which can depend on host timing.
    /// Against a real status for the same call, this is neither a
    /// difference in the guest nor a match. A comparison must count it
    /// as not compared and say how many. Two real statuses that differ
    /// are a difference, and so is a missing record.
    ResultNotSeen,
    /// The caller died first.
    CallerGone,
    /// The backend ended the run or process by name.
    BackendFailure,
}

/// How a task record closed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TaskClose {
    /// Its own exit.
    OwnExit(ExitStatus),
    /// Any thread's `exit_group`.
    GroupExit(ExitStatus),
    /// An exec in another thread removed it.
    AnotherThreadsExec,
    /// A fatal signal.
    Signal(i32),
    /// The tool or backend ended this thread, and nothing above applies.
    Retired,
    /// The backend ended it because it couldn't go on.
    BackendFailure,
    /// The backend let go of it with no exit.
    Dropped,
    /// It ended, and the backend can't say how. The status is missing
    /// because no stop showed it, which can depend on host timing.
    /// Against a real status for the same call, this is neither a
    /// difference in the guest nor a match. A comparison must count it
    /// as not compared and say how many. Two real statuses that differ
    /// are a difference, and so is a missing record.
    NotSeen(Option<ExitStatus>),
}

/// Where a task came from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TaskOrigin {
    /// The root task. The synthetic first exec gets no call record.
    StartOfRun,
    /// The call that made it.
    Call(CallKey),
    /// The backend first saw it already alive.
    FirstSeen,
}

/// One closed record, as an observer receives it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClosedRecord {
    /// A lifecycle call.
    Call {
        /// Which call.
        key: CallKey,
        /// What it attempted.
        kind: CallKind,
        /// Whether the kernel or executor was told to act.
        issued: bool,
        /// How it closed.
        close: CallClose,
    },
    /// A task's life.
    Task {
        /// Which task.
        key: TaskKey,
        /// Where it came from.
        origin: TaskOrigin,
        /// How it closed.
        close: TaskClose,
    },
}

/// Whoever a backend tells when a record opens and closes.
///
/// Only tests install one today. The closed record is dropped after the
/// observer sees it, so memory stays bounded by live tasks.
pub type LifecycleObserver = Arc<dyn Fn(LifecycleEvent) + Send + Sync>;

/// An opening or closing, in the order one owner produced them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LifecycleEvent {
    /// A call record opened, before anything happened.
    CallOpened {
        /// Which call.
        key: CallKey,
        /// What it attempts.
        kind: CallKind,
    },
    /// A task record opened.
    TaskOpened {
        /// Which task.
        key: TaskKey,
        /// Where it came from.
        origin: TaskOrigin,
    },
    /// A record closed, exactly once.
    Closed(ClosedRecord),
}

fn tell(observer: &Option<LifecycleObserver>, event: LifecycleEvent) {
    if let Some(observer) = observer {
        observer(event);
    }
}

/// Why a proposed call transition isn't legal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransitionError {
    /// The record already closed.
    AlreadyClosed,
    /// The call was issued twice.
    IssuedTwice,
    /// An effect ending arrived before the call was issued.
    EffectBeforeIssue,
    /// A refusal or abandonment arrived after the call was issued.
    RefusalAfterIssue,
    /// The ending belongs to another kind of call.
    WrongKind,
    /// A known child equals its caller or mixes key shapes.
    BadChild,
    /// A failed call didn't hold a negative errno.
    BadErrno,
}

/// Where a call record is in its life.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallState {
    /// Opened, and nobody has been told to act yet.
    Asked,
    /// The kernel or executor was told to act.
    Issued,
    /// Closed exactly once.
    Closed,
}

/// A step a backend proposes for a call record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallStep {
    /// Tell the kernel or executor to act.
    Issue,
    /// Close it this way.
    Close(CallClose),
}

/// The one pure transition function every backend calls, including a
/// shared-memory writer that can't hold a record. It knows the kind, the
/// current state and the proposed step, returns the next state, and
/// delivers nothing. Every ending is listed, so a new one can't slip
/// through by default.
pub fn call_transition(
    key: CallKey,
    kind: CallKind,
    state: CallState,
    step: CallStep,
) -> Result<CallState, TransitionError> {
    use CallClose::*;
    if state == CallState::Closed {
        return Err(TransitionError::AlreadyClosed);
    }
    let close = match step {
        CallStep::Issue => {
            return if state == CallState::Asked {
                Ok(CallState::Issued)
            } else {
                Err(TransitionError::IssuedTwice)
            };
        }
        CallStep::Close(close) => close,
    };
    let needs_issue = match close {
        Refused(_) | Abandoned => false,
        Failed(_) | BackedOut | TookEffect(_) | ImageReplaced | Exited(_) | ResultNotSeen => true,
        CallerGone | BackendFailure => false,
    };
    if needs_issue && state == CallState::Asked {
        return Err(TransitionError::EffectBeforeIssue);
    }
    if state == CallState::Issued && matches!(close, Refused(_) | Abandoned) {
        return Err(TransitionError::RefusalAfterIssue);
    }
    match close {
        Failed(errno) if errno >= 0 => return Err(TransitionError::BadErrno),
        TookEffect(child) => {
            if !matches!(kind, CallKind::Fork | CallKind::Vfork | CallKind::Thread) {
                return Err(TransitionError::WrongKind);
            }
            if let ChildIdentity::Known(child) = child {
                let same_shape = matches!(
                    (key.task, child),
                    (TaskKey::Minted { .. }, TaskKey::Minted { .. })
                        | (TaskKey::Slot(_), TaskKey::Slot(_))
                );
                if !same_shape || child == key.task {
                    return Err(TransitionError::BadChild);
                }
            }
        }
        ImageReplaced if kind != CallKind::Exec => return Err(TransitionError::WrongKind),
        Exited(_) if kind != CallKind::Exit => return Err(TransitionError::WrongKind),
        Refused(_) | Abandoned | Failed(_) | BackedOut | ImageReplaced | Exited(_)
        | ResultNotSeen | CallerGone | BackendFailure => {}
    }
    Ok(CallState::Closed)
}

/// An open call record. Whoever holds it owns closing it.
///
/// Dropping it while it's still open closes it as backend failure, so an
/// error path that forgets a record can't leave it open for good. Dropping
/// one that already closed does nothing.
pub struct CallRecord {
    key: CallKey,
    kind: CallKind,
    state: CallState,
    observer: Option<LifecycleObserver>,
}

impl CallRecord {
    /// Opens a record in the asked state, before anything happens.
    pub fn open(key: CallKey, kind: CallKind, observer: Option<LifecycleObserver>) -> Self {
        tell(&observer, LifecycleEvent::CallOpened { key, kind });
        Self {
            key,
            kind,
            state: CallState::Asked,
            observer,
        }
    }

    /// Which call this is.
    pub fn key(&self) -> CallKey {
        self.key
    }

    /// Marks the kernel or executor told to act. Issuing twice panics,
    /// because one request runs at most once.
    pub fn issue(&mut self) {
        match call_transition(self.key, self.kind, self.state, CallStep::Issue) {
            Ok(next) => self.state = next,
            Err(error) => {
                let was_closed = self.state == CallState::Closed;
                let issued = self.issued();
                self.state = CallState::Closed;
                if !was_closed {
                    tell(
                        &self.observer,
                        LifecycleEvent::Closed(ClosedRecord::Call {
                            key: self.key,
                            kind: self.kind,
                            issued,
                            close: CallClose::BackendFailure,
                        }),
                    );
                }
                panic!("lifecycle call {:?} can't issue: {error:?}", self.key);
            }
        }
    }

    /// What kind of call this record covers.
    pub fn kind(&self) -> CallKind {
        self.kind
    }

    /// Whether the call was issued.
    pub fn issued(&self) -> bool {
        self.state == CallState::Issued
    }

    /// Closes the record through the one transition check.
    pub fn close(mut self, close: CallClose) {
        self.finish(close);
    }

    fn finish(&mut self, close: CallClose) {
        // Mark it closed first, so Drop can't send a second event while
        // an invalid close unwinds.
        let was_closed = self.state == CallState::Closed;
        let before = self.state;
        self.state = CallState::Closed;
        if let Err(error) = call_transition(self.key, self.kind, before, CallStep::Close(close)) {
            // The design's holder rule: a record dropped while it's still
            // open closes itself as backend failure. This panic ends the
            // run by name, so the observer gets that honest ending first,
            // never the illegal one and never silence.
            if !was_closed {
                tell(
                    &self.observer,
                    LifecycleEvent::Closed(ClosedRecord::Call {
                        key: self.key,
                        kind: self.kind,
                        issued: before == CallState::Issued,
                        close: CallClose::BackendFailure,
                    }),
                );
            }
            panic!(
                "lifecycle call {:?} ({:?}, issued={}) can't close as {close:?}: {error:?}",
                self.key,
                self.kind,
                before == CallState::Issued
            );
        }
        tell(
            &self.observer,
            LifecycleEvent::Closed(ClosedRecord::Call {
                key: self.key,
                kind: self.kind,
                issued: before == CallState::Issued,
                close,
            }),
        );
    }
}

impl Drop for CallRecord {
    fn drop(&mut self) {
        if self.state != CallState::Closed {
            self.finish(CallClose::BackendFailure);
        }
    }
}

/// An open task record, held wherever the backend keeps the task.
///
/// Dropping it while it's still open closes it as backend failure, as the
/// shared holder rule says. Dropped is for a backend that knowingly lets go
/// of a task with no exit, and it closes the record that way itself.
pub struct TaskRecord {
    key: TaskKey,
    origin: TaskOrigin,
    closed: bool,
    observer: Option<LifecycleObserver>,
}

impl TaskRecord {
    /// Opens a record when the backend knows the task exists.
    pub fn open(key: TaskKey, origin: TaskOrigin, observer: Option<LifecycleObserver>) -> Self {
        assert!(
            !matches!(origin, TaskOrigin::Call(call) if call.task == key),
            "lifecycle task {key:?} can't be made by its own call"
        );
        tell(&observer, LifecycleEvent::TaskOpened { key, origin });
        Self {
            key,
            origin,
            closed: false,
            observer,
        }
    }

    /// Which task this is.
    pub fn key(&self) -> TaskKey {
        self.key
    }

    /// Closes the record exactly once.
    pub fn close(mut self, close: TaskClose) {
        self.finish(close);
    }

    fn finish(&mut self, close: TaskClose) {
        assert!(!self.closed, "lifecycle task {:?} closed twice", self.key);
        self.closed = true;
        tell(
            &self.observer,
            LifecycleEvent::Closed(ClosedRecord::Task {
                key: self.key,
                origin: self.origin,
                close,
            }),
        );
    }
}

impl Drop for TaskRecord {
    fn drop(&mut self) {
        if !self.closed {
            self.finish(TaskClose::BackendFailure);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    fn seen() -> (Arc<Mutex<Vec<LifecycleEvent>>>, Option<LifecycleObserver>) {
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = events.clone();
        (
            events,
            Some(Arc::new(move |event| sink.lock().unwrap().push(event))),
        )
    }
    fn key() -> CallKey {
        CallKey {
            task: TaskKey::Slot(TableSlot::new(1)),
            call: CallNumber::new(0),
        }
    }
    fn child() -> ChildIdentity {
        ChildIdentity::Known(TaskKey::Slot(TableSlot::new(2)))
    }

    /// All 100 combinations of kind, asked or issued, and ending, against
    /// a written expectation. Valid rows also close a real record and
    /// compare its whole event list.
    #[test]
    fn every_call_transition() {
        use CallClose::*;
        use CallKind::*;
        let endings = [
            Refused(RefusalReason::NotSupported),
            Abandoned,
            Failed(-13),
            BackedOut,
            TookEffect(child()),
            ImageReplaced,
            Exited(ExitStatus::Exited(14)),
            ResultNotSeen,
            CallerGone,
            BackendFailure,
        ];
        let mut counted = 0;
        for kind in [Fork, Vfork, Thread, Exec, Exit] {
            for state in [CallState::Asked, CallState::Issued] {
                for close in endings {
                    counted += 1;
                    let effect = matches!(
                        close,
                        Failed(_)
                            | BackedOut
                            | TookEffect(_)
                            | ImageReplaced
                            | Exited(_)
                            | ResultNotSeen
                    );
                    let expected = if effect && state == CallState::Asked {
                        Err(TransitionError::EffectBeforeIssue)
                    } else if state == CallState::Issued && matches!(close, Refused(_) | Abandoned)
                    {
                        Err(TransitionError::RefusalAfterIssue)
                    } else if (matches!(close, TookEffect(_))
                        && !matches!(kind, Fork | Vfork | Thread))
                        || (close == ImageReplaced && kind != Exec)
                        || (matches!(close, Exited(_)) && kind != Exit)
                    {
                        Err(TransitionError::WrongKind)
                    } else {
                        Ok(CallState::Closed)
                    };
                    assert_eq!(
                        call_transition(key(), kind, state, CallStep::Close(close)),
                        expected,
                        "{kind:?} {state:?} {close:?}"
                    );
                    if expected.is_ok() {
                        let (events, observer) = seen();
                        let mut r = CallRecord::open(key(), kind, observer);
                        if state == CallState::Issued {
                            r.issue();
                        }
                        r.close(close);
                        assert_eq!(events.lock().unwrap().len(), 2);
                        assert_eq!(
                            events.lock().unwrap()[1],
                            LifecycleEvent::Closed(ClosedRecord::Call {
                                key: key(),
                                kind,
                                issued: state == CallState::Issued,
                                close
                            })
                        );
                    }
                }
            }
        }
        assert_eq!(counted, 100);
        // Boundaries and steps the 100 don't name.
        assert_eq!(
            call_transition(key(), Fork, CallState::Issued, CallStep::Close(Failed(0))),
            Err(TransitionError::BadErrno)
        );
        assert_eq!(
            call_transition(
                key(),
                Fork,
                CallState::Issued,
                CallStep::Close(TookEffect(ChildIdentity::Known(TaskKey::Minted {
                    tid: Pid::from_raw(2),
                    birth: TaskBirth::minted(1)
                })))
            ),
            Err(TransitionError::BadChild)
        );
        assert_eq!(
            call_transition(
                key(),
                Fork,
                CallState::Issued,
                CallStep::Close(TookEffect(ChildIdentity::Known(TaskKey::Slot(
                    TableSlot::new(1)
                ))))
            ),
            Err(TransitionError::BadChild)
        );
        assert_eq!(
            call_transition(key(), Fork, CallState::Asked, CallStep::Issue),
            Ok(CallState::Issued)
        );
        assert_eq!(
            call_transition(key(), Fork, CallState::Issued, CallStep::Issue),
            Err(TransitionError::IssuedTwice)
        );
        assert_eq!(
            call_transition(key(), Fork, CallState::Closed, CallStep::Issue),
            Err(TransitionError::AlreadyClosed)
        );
        assert_eq!(
            call_transition(
                key(),
                Fork,
                CallState::Closed,
                CallStep::Close(BackendFailure)
            ),
            Err(TransitionError::AlreadyClosed)
        );
    }

    #[test]
    fn every_task_ending_and_drops() {
        let endings = [
            TaskClose::OwnExit(ExitStatus::Exited(3)),
            TaskClose::GroupExit(ExitStatus::Exited(3)),
            TaskClose::AnotherThreadsExec,
            TaskClose::Signal(9),
            TaskClose::Retired,
            TaskClose::BackendFailure,
            TaskClose::Dropped,
            TaskClose::NotSeen(None),
            TaskClose::NotSeen(Some(ExitStatus::Exited(3))),
        ];
        for close in endings {
            let (events, observer) = seen();
            TaskRecord::open(
                TaskKey::Slot(TableSlot::new(1)),
                TaskOrigin::StartOfRun,
                observer,
            )
            .close(close);
            assert_eq!(
                *events.lock().unwrap(),
                vec![
                    LifecycleEvent::TaskOpened {
                        key: TaskKey::Slot(TableSlot::new(1)),
                        origin: TaskOrigin::StartOfRun
                    },
                    LifecycleEvent::Closed(ClosedRecord::Task {
                        key: TaskKey::Slot(TableSlot::new(1)),
                        origin: TaskOrigin::StartOfRun,
                        close
                    }),
                ]
            );
        }
        let (events, observer) = seen();
        drop(CallRecord::open(key(), CallKind::Exec, observer.clone()));
        drop(TaskRecord::open(
            TaskKey::Slot(TableSlot::new(1)),
            TaskOrigin::StartOfRun,
            observer,
        ));
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                LifecycleEvent::CallOpened {
                    key: key(),
                    kind: CallKind::Exec
                },
                LifecycleEvent::Closed(ClosedRecord::Call {
                    key: key(),
                    kind: CallKind::Exec,
                    issued: false,
                    close: CallClose::BackendFailure
                }),
                LifecycleEvent::TaskOpened {
                    key: TaskKey::Slot(TableSlot::new(1)),
                    origin: TaskOrigin::StartOfRun
                },
                LifecycleEvent::Closed(ClosedRecord::Task {
                    key: TaskKey::Slot(TableSlot::new(1)),
                    origin: TaskOrigin::StartOfRun,
                    close: TaskClose::BackendFailure
                }),
            ]
        );
    }

    #[test]
    fn an_invalid_close_records_backend_failure() {
        let (events, observer) = seen();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            CallRecord::open(key(), CallKind::Fork, observer).close(CallClose::TookEffect(child()));
        }));
        assert!(result.is_err());
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                LifecycleEvent::CallOpened {
                    key: key(),
                    kind: CallKind::Fork
                },
                LifecycleEvent::Closed(ClosedRecord::Call {
                    key: key(),
                    kind: CallKind::Fork,
                    issued: false,
                    close: CallClose::BackendFailure
                }),
            ]
        );
    }

    #[test]
    #[should_panic(expected = "EffectBeforeIssue")]
    fn an_unissued_call_cannot_take_effect() {
        CallRecord::open(key(), CallKind::Fork, None).close(CallClose::TookEffect(child()));
    }
    #[test]
    fn a_call_issues_once() {
        let (events, observer) = seen();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut r = CallRecord::open(key(), CallKind::Fork, observer);
            r.issue();
            r.issue();
        }));
        assert!(result.is_err());
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                LifecycleEvent::CallOpened {
                    key: key(),
                    kind: CallKind::Fork
                },
                LifecycleEvent::Closed(ClosedRecord::Call {
                    key: key(),
                    kind: CallKind::Fork,
                    issued: true,
                    close: CallClose::BackendFailure
                }),
            ]
        );
    }
    #[test]
    #[should_panic(expected = "own call")]
    fn a_task_cannot_make_itself() {
        TaskRecord::open(
            TaskKey::Slot(TableSlot::new(1)),
            TaskOrigin::Call(key()),
            None,
        );
    }
    #[test]
    fn a_reused_tid_with_a_new_birth_is_a_new_task() {
        let tid = crate::Pid::from_raw(7);
        let first = TaskKey::Minted {
            tid,
            birth: TaskBirth::minted(1),
        };
        let reused = TaskKey::Minted {
            tid,
            birth: TaskBirth::minted(2),
        };
        assert_ne!(first, reused);
    }
}
