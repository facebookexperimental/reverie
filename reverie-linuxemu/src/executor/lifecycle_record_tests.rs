/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

// Included in executor::tests. The executor records every lifecycle call
// that runs, because on this backend the executor is the provider: a
// subscribed call, an unsubscribed one and a run with no tool all arrive
// through `execute_checked`. These tests install a real observer and
// compare the whole event list, so a missing close and a second close
// both fail. Carrying an action out, and the child record that comes
// with it, belong to the keyed-taking slice; nothing here claims them.

use reverie::provider::lifecycle::CallClose;
use reverie::provider::lifecycle::CallKey;
use reverie::provider::lifecycle::CallKind;
use reverie::provider::lifecycle::ClosedRecord;
use reverie::provider::lifecycle::LifecycleEvent;
use reverie::provider::lifecycle::TaskClose;
use reverie::provider::lifecycle::TaskKey;
use reverie::provider::lifecycle::TaskOrigin;

type LifecycleEvents = Arc<Mutex<Vec<LifecycleEvent>>>;

fn lifecycle_observer(executor: &mut ElfExecutor) -> LifecycleEvents {
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&events);
    executor.set_lifecycle_observer(Arc::new(move |event| {
        sink.lock().unwrap().push(event);
    }));
    events
}

fn lifecycle_task(executor: &ElfExecutor) -> TaskKey {
    TaskKey::Minted {
        tid: reverie::Pid::from_raw(executor.state.tid),
        birth: reverie::provider::lifecycle::TaskBirth::minted(executor.task_generation),
    }
}

fn lifecycle_opened(task: TaskKey) -> LifecycleEvent {
    LifecycleEvent::TaskOpened {
        key: task,
        origin: TaskOrigin::StartOfRun,
    }
}

fn lifecycle_call(task: TaskKey, call: u64, kind: CallKind) -> LifecycleEvent {
    LifecycleEvent::CallOpened {
        key: CallKey {
            task,
            call: reverie::provider::lifecycle::CallNumber::new(call),
        },
        kind,
    }
}

fn lifecycle_closed(task: TaskKey, call: u64, kind: CallKind, close: CallClose) -> LifecycleEvent {
    LifecycleEvent::Closed(ClosedRecord::Call {
        key: CallKey {
            task,
            call: reverie::provider::lifecycle::CallNumber::new(call),
        },
        kind,
        issued: true,
        close,
    })
}

fn lifecycle_task_closed(task: TaskKey, close: TaskClose) -> LifecycleEvent {
    LifecycleEvent::Closed(ClosedRecord::Task {
        key: task,
        origin: TaskOrigin::StartOfRun,
        close,
    })
}

fn lifecycle_events(events: &LifecycleEvents) -> Vec<LifecycleEvent> {
    events.lock().unwrap().clone()
}

#[test]
fn lifecycle_a_staged_fork_keeps_its_record_and_a_second_fork_fails_by_errno() {
    let root = TestDir::new();
    let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut executor = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
    let events = lifecycle_observer(&mut executor);
    let task = lifecycle_task(&executor);

    // An ordinary call opens nothing, and doesn't spend a call number.
    assert!(
        executor
            .execute_checked(
                &SyscallRequest::new(libc::SYS_getpid as u64, [0; 6]),
                &memory,
            )
            .is_ok()
    );
    assert!(
        executor
            .execute_checked(&SyscallRequest::new(libc::SYS_fork as u64, [0; 6]), &memory)
            .unwrap()
            > 0
    );
    // The second fork still gets EBUSY, and it never touches the first
    // one's record: call 0 stays open while call 1 closes as failed.
    assert_eq!(
        executor
            .execute_checked(&SyscallRequest::new(libc::SYS_fork as u64, [0; 6]), &memory)
            .unwrap(),
        negative_errno(libc::EBUSY)
    );
    assert_eq!(
        lifecycle_events(&events),
        vec![
            lifecycle_opened(task),
            lifecycle_call(task, 0, CallKind::Fork),
            lifecycle_call(task, 1, CallKind::Fork),
            lifecycle_closed(
                task,
                1,
                CallKind::Fork,
                CallClose::Failed(negative_errno(libc::EBUSY))
            ),
        ]
    );

    // Cleanup lets go of the action and its record in the same act.
    assert!(matches!(
        executor.drain_process_action(),
        Some(ProcessAction::Fork { .. })
    ));
    drop(executor);
    assert_eq!(
        lifecycle_events(&events)[4..],
        [
            lifecycle_closed(task, 0, CallKind::Fork, CallClose::BackendFailure),
            lifecycle_task_closed(task, TaskClose::Dropped),
        ]
    );
}

#[test]
fn lifecycle_a_vfork_and_a_failed_exec_record_their_own_kinds() {
    let root = TestDir::new();
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    memory.write(0x100, b"missing-lifecycle\0").unwrap();
    let mut executor = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
    let events = lifecycle_observer(&mut executor);
    let task = lifecycle_task(&executor);

    assert_eq!(
        executor
            .execute_checked(
                &SyscallRequest::new(libc::SYS_execve as u64, [0x100, 0, 0, 0, 0, 0]),
                &memory,
            )
            .unwrap(),
        negative_errno(libc::ENOENT)
    );
    assert!(
        executor
            .execute_checked(
                &SyscallRequest::new(libc::SYS_vfork as u64, [0; 6]),
                &memory
            )
            .unwrap()
            > 0
    );
    drop(executor);
    assert_eq!(
        lifecycle_events(&events),
        vec![
            lifecycle_opened(task),
            lifecycle_call(task, 0, CallKind::Exec),
            lifecycle_closed(
                task,
                0,
                CallKind::Exec,
                CallClose::Failed(negative_errno(libc::ENOENT))
            ),
            lifecycle_call(task, 1, CallKind::Vfork),
            // The executor went with the vfork still staged, so the call
            // is a backend failure and the life is dropped, in that order.
            lifecycle_closed(task, 1, CallKind::Vfork, CallClose::BackendFailure),
            lifecycle_task_closed(task, TaskClose::Dropped),
        ]
    );
}

#[test]
fn lifecycle_an_exit_closes_its_call_and_its_task_exactly_once() {
    let root = TestDir::new();
    let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut executor = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
    let events = lifecycle_observer(&mut executor);
    let task = lifecycle_task(&executor);

    assert_eq!(
        executor
            .execute_checked(
                &SyscallRequest::new(libc::SYS_exit_group as u64, [7, 0, 0, 0, 0, 0]),
                &memory,
            )
            .unwrap(),
        0
    );
    let exit = executor.take_exit().unwrap();
    assert_eq!(exit.status, ExitStatus::Exited(7));
    assert!(exit.group);
    // A second take, and then the drop, close nothing more.
    assert!(executor.take_exit().is_none());
    drop(executor);
    assert_eq!(
        lifecycle_events(&events),
        vec![
            lifecycle_opened(task),
            lifecycle_call(task, 0, CallKind::Exit),
            lifecycle_closed(
                task,
                0,
                CallKind::Exit,
                CallClose::Exited(ExitStatus::Exited(7))
            ),
            lifecycle_task_closed(task, TaskClose::GroupExit(ExitStatus::Exited(7))),
        ]
    );
}

#[test]
fn lifecycle_a_fatal_signal_replaces_a_pending_exit_and_a_retirement_keeps_it() {
    let root = TestDir::new();
    let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut executor = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
    let events = lifecycle_observer(&mut executor);
    let task = lifecycle_task(&executor);

    assert_eq!(
        executor
            .execute_checked(
                &SyscallRequest::new(libc::SYS_exit as u64, [3, 0, 0, 0, 0, 0]),
                &memory,
            )
            .unwrap(),
        0
    );
    // The signal killed the caller first, so the exit call doesn't claim
    // the signal's status and doesn't stay open either.
    executor.force_signal_exit(libc::SIGKILL);
    // A retirement that finds a death already pending keeps its cause.
    executor.retire_current_thread(ExitStatus::SUCCESS, false);
    drop(executor);
    assert_eq!(
        lifecycle_events(&events),
        vec![
            lifecycle_opened(task),
            lifecycle_call(task, 0, CallKind::Exit),
            lifecycle_closed(task, 0, CallKind::Exit, CallClose::CallerGone),
            lifecycle_task_closed(task, TaskClose::Signal(libc::SIGKILL)),
        ]
    );
}

#[test]
fn lifecycle_a_retirement_with_no_death_pending_records_itself() {
    let root = TestDir::new();
    let mut executor = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
    let events = lifecycle_observer(&mut executor);
    let task = lifecycle_task(&executor);

    executor.cancel_current_thread();
    drop(executor);
    assert_eq!(
        lifecycle_events(&events),
        vec![
            lifecycle_opened(task),
            lifecycle_task_closed(task, TaskClose::Retired),
        ]
    );
}

#[test]
fn lifecycle_a_self_sent_sigkill_records_a_signal_not_a_group_exit() {
    let root = TestDir::new();
    let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut executor = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
    let events = lifecycle_observer(&mut executor);
    let task = lifecycle_task(&executor);
    let pid = executor.state.pid;

    // An exit is already pending, so the signal has to close its call as
    // caller gone rather than letting it claim the signal's status.
    assert_eq!(
        executor
            .execute_checked(
                &SyscallRequest::new(libc::SYS_exit as u64, [3, 0, 0, 0, 0, 0]),
                &memory,
            )
            .unwrap(),
        0
    );
    let _ = executor.execute_checked(
        &SyscallRequest::new(
            libc::SYS_kill as u64,
            [pid as u64, libc::SIGKILL as u64, 0, 0, 0, 0],
        ),
        &memory,
    );
    assert!(executor.take_exit().is_some());
    drop(executor);
    assert_eq!(
        lifecycle_events(&events),
        vec![
            lifecycle_opened(task),
            lifecycle_call(task, 0, CallKind::Exit),
            lifecycle_closed(task, 0, CallKind::Exit, CallClose::CallerGone),
            lifecycle_task_closed(task, TaskClose::Signal(libc::SIGKILL)),
        ]
    );
}

#[test]
fn lifecycle_a_run_error_closes_the_call_and_cleanup_drains_its_record() {
    let root = TestDir::new();
    let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let child_memory = memory.snapshot_sharing_address_space().unwrap();
    let mut executor = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
    let events = lifecycle_observer(&mut executor);
    let task = lifecycle_task(&executor);

    // A thread in a vfork child ends the run by name. The record was
    // issued, so it closes as backend failure rather than staying open.
    let thread = SyscallRequest::new(
        libc::SYS_clone as u64,
        [THREAD_CLONE_REQUIRED_FLAGS, 0x4000, 0, 0, 0, 0],
    );
    assert!(executor.execute_checked(&thread, &child_memory).is_err());
    // Cleanup through the real site drains a staged action's record,
    // including when somebody already took the action.
    assert!(
        executor
            .execute_checked(&SyscallRequest::new(libc::SYS_fork as u64, [0; 6]), &memory)
            .unwrap()
            > 0
    );
    assert!(executor.take_process_action().is_some());
    executor.release_files_on_exit();
    drop(executor);
    assert_eq!(
        lifecycle_events(&events),
        vec![
            lifecycle_opened(task),
            lifecycle_call(task, 0, CallKind::Thread),
            lifecycle_closed(task, 0, CallKind::Thread, CallClose::BackendFailure),
            lifecycle_call(task, 1, CallKind::Fork),
            lifecycle_closed(task, 1, CallKind::Fork, CallClose::BackendFailure),
            lifecycle_task_closed(task, TaskClose::Dropped),
        ]
    );
}

#[test]
fn lifecycle_clones_record_the_kind_the_guest_asked_for() {
    let root = TestDir::new();
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut executor = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
    let events = lifecycle_observer(&mut executor);
    let task = lifecycle_task(&executor);

    // A process clone, then a thread clone refused for its missing stack.
    assert!(
        executor
            .execute_checked(
                &SyscallRequest::new(
                    libc::SYS_clone as u64,
                    [libc::SIGCHLD as u64, 0, 0, 0, 0, 0]
                ),
                &memory,
            )
            .unwrap()
            > 0
    );
    executor.drain_process_action();
    assert_eq!(
        executor
            .execute_checked(
                &SyscallRequest::new(
                    libc::SYS_clone as u64,
                    [THREAD_CLONE_REQUIRED_FLAGS, 0, 0, 0, 0, 0],
                ),
                &memory,
            )
            .unwrap(),
        negative_errno(libc::EINVAL)
    );
    // A clone3 thread whose stack pair doesn't match: dispatch refuses
    // the whole request, and the record still says thread.
    let mut args = [0_u8; 88];
    args[0..8].copy_from_slice(&THREAD_CLONE_REQUIRED_FLAGS.to_le_bytes());
    args[40..48].copy_from_slice(&0x1000_u64.to_le_bytes());
    memory.write(0x200, &args).unwrap();
    assert_eq!(
        executor
            .execute_checked(
                &SyscallRequest::new(libc::SYS_clone3 as u64, [0x200, 88, 0, 0, 0, 0]),
                &memory,
            )
            .unwrap(),
        negative_errno(libc::EINVAL)
    );
    drop(executor);
    assert_eq!(
        lifecycle_events(&events),
        vec![
            lifecycle_opened(task),
            lifecycle_call(task, 0, CallKind::Fork),
            lifecycle_closed(task, 0, CallKind::Fork, CallClose::BackendFailure),
            lifecycle_call(task, 1, CallKind::Thread),
            lifecycle_closed(
                task,
                1,
                CallKind::Thread,
                CallClose::Failed(negative_errno(libc::EINVAL))
            ),
            lifecycle_call(task, 2, CallKind::Thread),
            lifecycle_closed(
                task,
                2,
                CallKind::Thread,
                CallClose::Failed(negative_errno(libc::EINVAL))
            ),
            lifecycle_task_closed(task, TaskClose::Dropped),
        ]
    );
}

#[test]
fn lifecycle_completion_needs_the_key_of_the_call_that_staged_the_action() {
    let root = TestDir::new();
    let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut executor = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
    let events = lifecycle_observer(&mut executor);
    let task = lifecycle_task(&executor);

    assert!(
        executor
            .execute_checked(&SyscallRequest::new(libc::SYS_fork as u64, [0; 6]), &memory)
            .unwrap()
            > 0
    );
    let staged = executor.staged_call_key();
    assert_eq!(
        staged,
        Some(CallKey {
            task,
            call: reverie::provider::lifecycle::CallNumber::new(0)
        })
    );
    // A missing key and a wrong one are both errors, and neither takes
    // the action or closes its record.
    assert!(executor.take_process_action_keyed(None).is_err());
    assert!(
        executor
            .take_process_action_keyed(Some(CallKey {
                task,
                call: reverie::provider::lifecycle::CallNumber::new(1)
            }))
            .is_err()
    );
    assert!(executor.has_process_action());
    assert_eq!(lifecycle_events(&events).len(), 2);
    assert!(matches!(
        executor.take_process_action_keyed(staged).unwrap(),
        Some(ProcessAction::Fork { .. })
    ));
    // The record stays with the executor for the runner, so taking the
    // action closes nothing by itself.
    assert_eq!(lifecycle_events(&events).len(), 2);
    drop(executor);
    assert_eq!(
        lifecycle_events(&events)[2..],
        [
            lifecycle_closed(task, 0, CallKind::Fork, CallClose::BackendFailure),
            lifecycle_task_closed(task, TaskClose::Dropped),
        ]
    );
}

#[test]
fn lifecycle_a_call_that_never_runs_closes_with_its_named_ending() {
    use reverie::provider::lifecycle::RefusalReason;
    let root = TestDir::new();
    let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut executor = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
    let events = lifecycle_observer(&mut executor);
    let task = lifecycle_task(&executor);
    let fork = SyscallRequest::new(libc::SYS_fork as u64, [0; 6]);

    // Dropped while it waited, with nobody naming an ending.
    drop(executor.begin_lifecycle_call(&fork, &memory));
    // A refusal keeps its own ending when parking names another.
    let guard = executor.begin_lifecycle_call(&fork, &memory).unwrap();
    executor.set_lifecycle_ending(CallClose::Refused(RefusalReason::NotAllowedInCallback));
    executor.set_lifecycle_ending(CallClose::BackendFailure);
    drop(guard);
    // An ordinary call opens no record, but it still holds a place, so
    // an ending named now can't reach a call underneath it.
    let ordinary = executor.begin_lifecycle_call(
        &SyscallRequest::new(libc::SYS_getpid as u64, [0; 6]),
        &memory,
    );
    assert!(ordinary.is_some());
    executor.set_lifecycle_ending(CallClose::BackendFailure);
    drop(ordinary);
    drop(executor);
    let closed = |call, close| {
        LifecycleEvent::Closed(ClosedRecord::Call {
            key: CallKey {
                task,
                call: reverie::provider::lifecycle::CallNumber::new(call),
            },
            kind: CallKind::Fork,
            issued: false,
            close,
        })
    };
    assert_eq!(
        lifecycle_events(&events),
        vec![
            lifecycle_opened(task),
            lifecycle_call(task, 0, CallKind::Fork),
            closed(0, CallClose::Abandoned),
            lifecycle_call(task, 1, CallKind::Fork),
            closed(1, CallClose::Refused(RefusalReason::NotAllowedInCallback)),
            lifecycle_task_closed(task, TaskClose::Dropped),
        ]
    );
}

#[test]
fn lifecycle_the_executor_issues_the_callbacks_record_rather_than_a_second() {
    let root = TestDir::new();
    let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut executor = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
    let events = lifecycle_observer(&mut executor);
    let task = lifecycle_task(&executor);
    let fork = SyscallRequest::new(libc::SYS_fork as u64, [0; 6]);

    let guard = executor.begin_lifecycle_call(&fork, &memory);
    assert!(executor.execute_checked(&fork, &memory).unwrap() > 0);
    // The guard holds nothing now, so dropping it closes nothing.
    drop(guard);
    assert_eq!(
        lifecycle_events(&events),
        vec![
            lifecycle_opened(task),
            lifecycle_call(task, 0, CallKind::Fork)
        ]
    );
    assert_eq!(
        executor.staged_call_key(),
        Some(CallKey {
            task,
            call: reverie::provider::lifecycle::CallNumber::new(0)
        })
    );
}

/// A hook that injects while an outer call waits can't orphan it. The
/// inner call pushes its own place, even when it's ordinary, and the
/// executor still issues the outer call's own record rather than a
/// second, false one.
#[test]
fn lifecycle_a_hook_injection_keeps_the_outer_record() {
    let root = TestDir::new();
    let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut executor = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
    let events = lifecycle_observer(&mut executor);
    let task = lifecycle_task(&executor);
    let fork = SyscallRequest::new(libc::SYS_fork as u64, [0; 6]);
    let getpid = SyscallRequest::new(libc::SYS_getpid as u64, [0; 6]);

    let outer = executor.begin_lifecycle_call(&fork, &memory);
    // The hook's ordinary call, refused or run, holds the stack's top.
    let inner = executor.begin_lifecycle_call(&getpid, &memory);
    executor.set_lifecycle_ending(CallClose::BackendFailure);
    drop(inner);
    // The outer call is innermost again, with no ending named on it.
    assert!(executor.execute_checked(&fork, &memory).unwrap() > 0);
    drop(outer);
    assert_eq!(
        lifecycle_events(&events),
        vec![
            lifecycle_opened(task),
            lifecycle_call(task, 0, CallKind::Fork)
        ]
    );
    assert_eq!(
        executor.staged_call_key(),
        Some(CallKey {
            task,
            call: reverie::provider::lifecycle::CallNumber::new(0)
        })
    );
}

/// An inner lifecycle call closes with its own ending, and the outer
/// one keeps the ending named after the hook returns.
#[test]
fn lifecycle_inner_and_outer_endings_stay_apart() {
    use reverie::provider::lifecycle::RefusalReason;
    let root = TestDir::new();
    let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut executor = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
    let events = lifecycle_observer(&mut executor);
    let fork = SyscallRequest::new(libc::SYS_fork as u64, [0; 6]);
    let outer = executor.begin_lifecycle_call(&fork, &memory);
    let inner = executor.begin_lifecycle_call(&fork, &memory);
    executor.set_lifecycle_ending(CallClose::Refused(RefusalReason::NotAllowedInCallback));
    drop(inner);
    executor.set_lifecycle_ending(CallClose::Refused(RefusalReason::AlreadyEnding));
    drop(outer);
    let closes: Vec<_> = lifecycle_events(&events)
        .iter()
        .filter_map(|event| match event {
            LifecycleEvent::Closed(ClosedRecord::Call { key, close, .. }) => {
                Some((key.call.index(), *close))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        closes,
        vec![
            (1, CallClose::Refused(RefusalReason::NotAllowedInCallback)),
            (0, CallClose::Refused(RefusalReason::AlreadyEnding)),
        ]
    );
}

#[test]
fn lifecycle_a_committed_group_exit_stays_visible_before_the_loop_takes_it() {
    let root = TestDir::new();
    let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut executor = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
    executor
        .execute_checked(
            &SyscallRequest::new(libc::SYS_exit_group as u64, [7, 0, 0, 0, 0, 0]),
            &memory,
        )
        .unwrap();
    assert_eq!(
        executor.commit_exit(),
        Some(ProcessExit {
            status: ExitStatus::Exited(7),
            group: true,
        })
    );
    assert_eq!(
        executor.pending_group_exit_status(),
        Some(ExitStatus::Exited(7))
    );
}

#[test]
fn lifecycle_retirement_returns_a_committed_group_exit_once() {
    let root = TestDir::new();
    let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut executor = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
    executor
        .execute_checked(
            &SyscallRequest::new(libc::SYS_exit_group as u64, [7, 0, 0, 0, 0, 0]),
            &memory,
        )
        .unwrap();
    executor.commit_exit();
    assert_eq!(
        executor.retire_current_thread(ExitStatus::SUCCESS, false),
        ProcessExit {
            status: ExitStatus::Exited(7),
            group: true,
        }
    );
    assert_eq!(executor.take_exit(), None);
}
