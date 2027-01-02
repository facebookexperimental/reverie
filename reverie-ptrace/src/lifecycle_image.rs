/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Who ended a thread, decided once per process image.
//!
//! A peer's exit status can't say who ended it, and open records can't
//! either, because the thread that caused it may have closed its own
//! already. So each process image gets one small shared object that
//! remembers. Threads share it the way they share the process's thread
//! list, and it's reached only by pointer, so a reused process ID can't
//! find it.
//!
//! Nothing is decided until every thread that could have caused it has
//! ended, including one lost partway through an exec. The join alone is
//! too early, because a lost thread's own owner never gets a status; the
//! first thread learns about it only from the handover. Order therefore
//! can't change the answer, and the tests here force each order because
//! a real run can't be relied on to.
//!
//! A named limit stays: if two causes give the same status, such as an
//! exec and the thread's own `exit(0)`, the thread's own call gets the
//! credit.

use std::sync::Mutex;

use reverie::ExitStatus;
use reverie::provider::lifecycle::TaskClose;
use reverie::provider::lifecycle::TaskRecord;

/// What a thread asked for, where the tracer saw it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Asked {
    /// `exit`, with the status it asked for.
    OwnExit(ExitStatus),
    /// `exit_group`, with the status it asked for.
    GroupExit(ExitStatus),
    /// An exec that was still open when the thread ended.
    Exec,
}

impl Asked {
    /// An exit with its code masked, because Linux keeps eight bits and
    /// the wait status is what this object compares against.
    pub(crate) fn own_exit(code: i32) -> Self {
        Self::OwnExit(ExitStatus::Exited(code & 0xff))
    }
    /// A group exit, masked the same way.
    pub(crate) fn group_exit(code: i32) -> Self {
        Self::GroupExit(ExitStatus::Exited(code & 0xff))
    }
}

/// What the image decided for the records that waited.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Decided {
    GroupExit,
    AnotherThreadsExec,
    NotSeen,
}

#[derive(Default)]
struct Inner {
    group_exit: bool,
    exec_died_partway: bool,
    decided: Option<Decided>,
    waiting: Vec<(TaskRecord, ExitStatus)>,
}

/// One process image's memory of how its threads ended.
pub(crate) struct ProcessImage {
    inner: Mutex<Inner>,
    sees_every_call: bool,
}

impl ProcessImage {
    /// One image, in a run that does or doesn't stop for every call. The
    /// switch is fixed when the run starts, so it belongs here.
    pub(crate) fn new(sees_every_call: bool) -> Self {
        Self {
            inner: Mutex::default(),
            sees_every_call,
        }
    }

    /// A thread ended. `status` is the one from its own exit stop, where
    /// there is one, and `sees_every_call` says whether this run stops for
    /// every exit and exec call. Without that, a thread could have made a
    /// call the tracer never saw, so nothing is guessed.
    pub(crate) fn thread_ended(
        &self,
        record: TaskRecord,
        status: ExitStatus,
        asked: Option<Asked>,
    ) {
        let mut inner = self.inner.lock().unwrap();
        let signal = match status {
            ExitStatus::Signaled(signal, _) => Some(signal as i32),
            ExitStatus::SignaledRaw(signal, _) => Some(signal),
            _ => None,
        };
        if let Some(signal) = signal {
            if asked == Some(Asked::Exec) {
                inner.exec_died_partway = true;
            }
            drop(inner);
            record.close(TaskClose::Signal(signal));
            return;
        }
        match asked {
            Some(Asked::OwnExit(wanted)) if wanted == status => {
                drop(inner);
                record.close(TaskClose::OwnExit(status));
            }
            Some(Asked::GroupExit(wanted)) if wanted == status => {
                inner.group_exit = true;
                drop(inner);
                record.close(TaskClose::GroupExit(status));
            }
            _ if !self.sees_every_call => {
                drop(inner);
                record.close(TaskClose::NotSeen(Some(status)));
            }
            _ => match inner.decided {
                Some(decided) => {
                    drop(inner);
                    record.close(Self::close_for(decided, status));
                }
                None => inner.waiting.push((record, status)),
            },
        }
    }

    /// The first thread was handed an execing thread that was lost.
    /// That thread's own record closes here, by its final status where
    /// there is one, because it mustn't close as another thread's exec
    /// and nobody else can say what ended it.
    pub(crate) fn exec_died_partway(&self, record: TaskRecord, status: Option<ExitStatus>) {
        self.inner.lock().unwrap().exec_died_partway = true;
        record.close(match status {
            Some(ExitStatus::Signaled(signal, _)) => TaskClose::Signal(signal as i32),
            Some(ExitStatus::SignaledRaw(signal, _)) => TaskClose::Signal(signal),
            other => TaskClose::NotSeen(other),
        });
    }

    /// The exec's event. Everything waiting closes as another thread's
    /// exec, and the old image remembers, so a thread that ends late
    /// still gets the same answer.
    pub(crate) fn exec_replaced_image(&self) {
        self.decide(Decided::AnotherThreadsExec);
    }

    /// The first thread's exit, after it has joined every other thread
    /// and been handed any execing thread that was lost.
    pub(crate) fn process_ended(&self) {
        let waiting = {
            let mut inner = self.inner.lock().unwrap();
            if inner.decided.is_some() {
                return;
            }
            let decided = if inner.group_exit {
                Decided::GroupExit
            } else if inner.exec_died_partway {
                Decided::AnotherThreadsExec
            } else {
                Decided::NotSeen
            };
            inner.decided = Some(decided);
            (decided, std::mem::take(&mut inner.waiting))
        };
        for (record, status) in waiting.1 {
            record.close(Self::close_for(waiting.0, status));
        }
    }

    fn close_for(decided: Decided, status: ExitStatus) -> TaskClose {
        match decided {
            Decided::GroupExit => TaskClose::GroupExit(status),
            Decided::AnotherThreadsExec => TaskClose::AnotherThreadsExec,
            Decided::NotSeen => TaskClose::NotSeen(Some(status)),
        }
    }

    fn decide(&self, decided: Decided) {
        let waiting = {
            let mut inner = self.inner.lock().unwrap();
            if inner.decided.is_some() {
                return;
            }
            inner.decided = Some(decided);
            std::mem::take(&mut inner.waiting)
        };
        // No lock spans an observer.
        for (record, status) in waiting {
            record.close(Self::close_for(decided, status));
        }
    }
}

impl Drop for ProcessImage {
    fn drop(&mut self) {
        // The run failed, or nobody decided. Waiting records close as
        // backend failure through their own drop rule.
        let waiting = std::mem::take(
            &mut self
                .inner
                .get_mut()
                .unwrap_or_else(|e| e.into_inner())
                .waiting,
        );
        drop(waiting);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use reverie::provider::lifecycle::ClosedRecord;
    use reverie::provider::lifecycle::LifecycleEvent;
    use reverie::provider::lifecycle::TaskKey;
    use reverie::provider::lifecycle::TaskOrigin;

    use super::*;

    type Events = Arc<Mutex<Vec<LifecycleEvent>>>;

    fn make_observer() -> (Events, reverie::provider::lifecycle::LifecycleObserver) {
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = events.clone();
        (
            events,
            Arc::new(move |event| sink.lock().unwrap().push(event)),
        )
    }

    fn record(tid: i32, observer: &reverie::provider::lifecycle::LifecycleObserver) -> TaskRecord {
        TaskRecord::open(
            TaskKey::Minted {
                tid: reverie::Pid::from_raw(tid),
                birth: reverie::provider::lifecycle::TaskBirth::minted(1),
            },
            TaskOrigin::FirstSeen,
            Some(observer.clone()),
        )
    }

    fn closes(events: &Events) -> Vec<(i32, TaskClose)> {
        let mut closes: Vec<_> = events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|event| match event {
                LifecycleEvent::Closed(ClosedRecord::Task { key, close, .. }) => {
                    let TaskKey::Minted { tid, .. } = key else {
                        unreachable!()
                    };
                    Some((tid.as_raw(), *close))
                }
                _ => None,
            })
            .collect();
        closes.sort_by_key(|(tid, _)| *tid);
        closes
    }

    /// Whichever thread ends first, a peer of an `exit_group` isn't its
    /// own exit.
    #[test]
    fn a_group_exit_decides_peers_in_either_order() {
        for caller_first in [true, false] {
            let (events, observer) = make_observer();
            let image = ProcessImage::new(true);
            let status = ExitStatus::Exited(7);
            let caller = record(1, &observer);
            let peer = record(2, &observer);
            if caller_first {
                image.thread_ended(caller, status, Some(Asked::GroupExit(status)));
                image.thread_ended(peer, status, None);
            } else {
                image.thread_ended(peer, status, None);
                image.thread_ended(caller, status, Some(Asked::GroupExit(status)));
            }
            image.process_ended();
            assert_eq!(
                closes(&events),
                vec![
                    (1, TaskClose::GroupExit(status)),
                    (2, TaskClose::GroupExit(status))
                ],
                "caller_first={caller_first}"
            );
        }
    }

    #[test]
    fn an_exec_decides_waiting_and_late_threads() {
        let (events, observer) = make_observer();
        let image = ProcessImage::new(true);
        image.thread_ended(record(2, &observer), ExitStatus::Exited(0), None);
        image.exec_replaced_image();
        // A thread that ends after the decision gets the same answer.
        image.thread_ended(record(3, &observer), ExitStatus::Exited(0), None);
        // One exec decides once.
        image.process_ended();
        assert_eq!(
            closes(&events),
            vec![
                (2, TaskClose::AnotherThreadsExec),
                (3, TaskClose::AnotherThreadsExec)
            ]
        );
    }

    /// A third thread waiting while the execing thread is lost closes as
    /// another thread's exec. A failed exec never reaches this object,
    /// so that claim belongs to the wiring.
    #[test]
    fn a_lost_exec_and_a_group_exit_keep_their_own_causes() {
        let (events, observer) = make_observer();
        let image = ProcessImage::new(true);
        image.thread_ended(record(3, &observer), ExitStatus::Exited(0), None);
        // The execing thread's own record closes at the handover, and
        // the old leader is still there to be decided.
        image.thread_ended(record(1, &observer), ExitStatus::Exited(0), None);
        image.exec_died_partway(record(2, &observer), None);
        image.process_ended();
        assert_eq!(
            closes(&events),
            vec![
                (1, TaskClose::AnotherThreadsExec),
                (2, TaskClose::NotSeen(None)),
                (3, TaskClose::AnotherThreadsExec),
            ]
        );

        let (events, observer) = make_observer();
        let image = ProcessImage::new(true);
        let status = ExitStatus::Exited(9);
        // A failed exec leaves no trace, so only the group exit is remembered.
        image.thread_ended(record(2, &observer), status, None);
        image.thread_ended(record(1, &observer), status, Some(Asked::GroupExit(status)));
        image.process_ended();
        assert_eq!(
            closes(&events),
            vec![
                (1, TaskClose::GroupExit(status)),
                (2, TaskClose::GroupExit(status))
            ]
        );
    }

    #[test]
    fn a_run_that_does_not_see_every_call_guesses_nothing() {
        let (events, observer) = make_observer();
        let image = ProcessImage::new(false);
        let status = ExitStatus::Exited(4);
        image.thread_ended(record(2, &observer), status, None);
        image.thread_ended(
            record(1, &observer),
            ExitStatus::Signaled(reverie::Signal::SIGKILL, false),
            Some(Asked::Exec),
        );
        assert_eq!(
            closes(&events),
            vec![
                (1, TaskClose::Signal(9)),
                (2, TaskClose::NotSeen(Some(status)))
            ]
        );
    }

    #[test]
    fn every_other_row_closes_by_its_cause() {
        // Own exit, masked the way Linux masks it.
        let (events, o) = make_observer();
        let image = ProcessImage::new(true);
        image.thread_ended(
            record(1, &o),
            ExitStatus::Exited(7),
            Some(Asked::own_exit(0x107)),
        );
        assert_eq!(
            closes(&events),
            vec![(1, TaskClose::OwnExit(ExitStatus::Exited(7)))]
        );

        // A mismatched asked status isn't that thread's own exit, and
        // neither cause means not seen.
        let (events, o) = make_observer();
        let image = ProcessImage::new(true);
        image.thread_ended(
            record(1, &o),
            ExitStatus::Exited(7),
            Some(Asked::own_exit(3)),
        );
        image.process_ended();
        assert_eq!(
            closes(&events),
            vec![(1, TaskClose::NotSeen(Some(ExitStatus::Exited(7))))]
        );

        // A group exit beats an exec that died partway.
        let (events, o) = make_observer();
        let image = ProcessImage::new(true);
        image.thread_ended(record(2, &o), ExitStatus::Exited(9), None);
        image.exec_died_partway(record(3, &o), None);
        image.thread_ended(
            record(1, &o),
            ExitStatus::Exited(9),
            Some(Asked::group_exit(9)),
        );
        image.process_ended();
        assert!(closes(&events).contains(&(2, TaskClose::GroupExit(ExitStatus::Exited(9)))));

        // A signaled exec decides its peers.
        let (events, o) = make_observer();
        let image = ProcessImage::new(true);
        image.thread_ended(record(2, &o), ExitStatus::Exited(0), None);
        image.thread_ended(
            record(1, &o),
            ExitStatus::Signaled(reverie::Signal::SIGSEGV, false),
            Some(Asked::Exec),
        );
        image.process_ended();
        assert!(closes(&events).contains(&(2, TaskClose::AnotherThreadsExec)));

        // Nobody decides: backend failure on drop.
        let (events, o) = make_observer();
        let image = ProcessImage::new(true);
        image.thread_ended(record(1, &o), ExitStatus::Exited(0), None);
        drop(image);
        assert_eq!(closes(&events), vec![(1, TaskClose::BackendFailure)]);
    }
}
