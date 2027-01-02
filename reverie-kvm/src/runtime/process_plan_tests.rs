/* Copyright (c) Meta Platforms, Inc. and affiliates.
 * Licensed under the BSD-style license in the LICENSE file.
 */
//! The lifecycle of a process action that a provider call staged
//! (`ProviderOutcome::Process`). The action stays in the executor until
//! `complete_injection` takes it. On every path where completion does not run
//! (an early return, an error, a dropped outcome) it keeps the executor's
//! lifecycle, as it did before the outcome existed.

use futures::FutureExt;

use super::*;

fn fork() -> SyscallRequest {
    SyscallRequest::new(libc::SYS_fork as u64, [0; 6])
}

fn native_executor() -> ElfExecutor {
    ElfExecutor::<GuestMemory>::new(
        crate::executor::native_loaded_state(std::path::Path::new(".")),
        false,
    )
}

/// A successful call that staged an action returns `Process`, and the action
/// is still in the executor, also after the outcome is dropped. A failed call
/// returns `Return` and leaves the staged action where it is.
#[test]
fn process_outcome_reports_an_action_the_executor_keeps() {
    let mut backend = KvmBackend::new(0x10000).expect("process plan tests require /dev/kvm");
    let mut executor = native_executor();
    let mut memory = GuestMemory::new(0, 4096).unwrap();
    let task = Pid::from_raw(executor.task_tid());
    let mut completed = false;
    let mut e = StaticElfSyscallExecutor {
        backend: &mut backend,
        executor: &mut executor,
        memory: memory.clone(),
        process_context: ProcessExecutionContext::SyscallBoundary(
            &CompletedSyscallBoundary::FOR_TEST,
        ),
        callback_site: None,
        original_syscall: None,
        signal_guard: Arc::new(Mutex::new(SignalGuard::Ordinary)),
        last_result: None,
        polled_read_attempt: None,
        process_completed: &mut completed,
    };
    {
        let staged =
            futures::executor::block_on(<StaticElfSyscallExecutor<'_> as LinuxProvider>::execute(
                &mut e,
                task,
                fork().as_provider(),
                &mut memory,
            ))
            .unwrap();
        assert!(
            matches!(staged, ProviderOutcome::Process { result, .. } if result > 0),
            "{staged:?}"
        );
        assert!(e.executor.has_process_action());
        // The outcome, with its token, goes out of scope here.
    }
    assert!(
        e.executor.has_process_action(),
        "dropping the outcome must not release the staged action"
    );
    // A second fork fails while the first is staged.
    let failed =
        futures::executor::block_on(<StaticElfSyscallExecutor<'_> as LinuxProvider>::execute(
            &mut e,
            task,
            fork().as_provider(),
            &mut memory,
        ))
        .unwrap();
    assert_eq!(failed, ProviderOutcome::Return(-i64::from(libc::EBUSY)));
    assert!(e.executor.has_process_action());
    assert!(matches!(
        e.executor.take_process_action(),
        Some(crate::executor::ProcessAction::Fork { .. })
    ));
}

/// Runs `handler` against a KvmGuest on the static-ELF adapter in `context`
/// and returns the handler's outcome.
fn run_handler<F>(
    backend: &mut KvmBackend,
    executor: &mut ElfExecutor,
    context: ProcessExecutionContext<'_>,
    handler: F,
) -> HandlerOutcome<std::result::Result<i64, Errno>>
where
    F: for<'g, 'k> FnOnce(
        &'g mut KvmGuest<'k, crate::StraceTool>,
    )
        -> Pin<Box<dyn Future<Output = std::result::Result<i64, Errno>> + 'g>>,
{
    let pid = Pid::from_raw(executor.task_tid());
    let memory = GuestMemory::new(0, STACK_CAPACITY).unwrap();
    let tool = Arc::new(crate::StraceTool);
    let global = Arc::new(crate::StraceLog::default());
    let mut state = ();
    let subscriptions = Subscription::none();
    let stack = Arc::new(AtomicBool::new(false));
    let signal = Arc::new(Mutex::new(None));
    let starts = Arc::new(Mutex::new(Vec::new()));
    let mut completed = false;
    let top = backend.tool_stack_top();
    let mut adapter = StaticElfSyscallExecutor {
        backend,
        executor,
        memory: memory.clone(),
        process_context: context,
        last_result: None,
        polled_read_attempt: None,
        process_completed: &mut completed,
        callback_site: None,
        original_syscall: None,
        signal_guard: Arc::new(Mutex::new(SignalGuard::Ordinary)),
    };
    // No instruction executes in this initialized VM control.
    let registers: libc::user_regs_struct = unsafe { std::mem::zeroed() };
    let mut guest = KvmGuest::new(
        pid,
        pid,
        tool.clone(),
        memory,
        &[],
        &registers,
        &mut state,
        &mut adapter,
        global.as_ref(),
        Some(global.clone()),
        &(),
        &subscriptions,
        signal.clone(),
        starts.clone(),
        top,
        stack,
    );
    futures::executor::block_on(drive_handler(
        handler(&mut guest),
        signal,
        starts,
        std::future::pending(),
    ))
}

/// A Tool's initial-exec callback forwards the synthetic exec without
/// awaiting it, drops that future, and injects a fork. Completion returns
/// early for the completed initial exec, so it does not take the fork's
/// action. The action must stay staged for the vCPU loop's reader, which
/// carries it out, as it did before the Process outcome existed.
#[test]
fn a_fork_after_the_initial_exec_stays_staged_for_the_vcpu_loop() {
    let mut backend = KvmBackend::new(0x10000).expect("process plan tests require /dev/kvm");
    let mut executor = native_executor();
    let initial = SyscallRequest::new(libc::SYS_execve as u64, [0x100, 0x200, 0x300, 0, 0, 0]);
    let outcome = run_handler(
        &mut backend,
        &mut executor,
        ProcessExecutionContext::InitialExec(initial),
        |guest| {
            Box::pin(async move {
                let _ = guest.inject(initial.into_syscall().unwrap()).now_or_never();
                guest.inject(fork().into_syscall().unwrap()).await
            })
        },
    );
    assert!(matches!(outcome, HandlerOutcome::TailInjected { .. }));
    assert!(
        matches!(
            executor.take_process_action(),
            Some(crate::executor::ProcessAction::Fork { .. })
        ),
        "the fork's action must stay staged for the vCPU loop"
    );
}

/// A fork succeeds, then the injection fails before completion (a sibling
/// already failed the signal-dequeue ledger). The staged action must stay in
/// the executor, so terminal cleanup releases whatever it owns in the
/// executor's order instead of the dropped callback releasing it early.
#[test]
fn an_action_staged_before_an_injection_failure_stays_in_the_executor() {
    let mut backend = KvmBackend::new(0x10000).expect("process plan tests require /dev/kvm");
    let state = crate::executor::native_loaded_state(std::path::Path::new("."));
    state.process_signals.lock().unwrap().dequeue_failed = true;
    let mut executor = ElfExecutor::<GuestMemory>::new(state, false);
    let outcome = run_handler(
        &mut backend,
        &mut executor,
        ProcessExecutionContext::Lifecycle,
        |guest| Box::pin(async move { guest.inject(fork().into_syscall().unwrap()).await }),
    );
    assert!(matches!(outcome, HandlerOutcome::RuntimeError(_)));
    assert!(
        matches!(
            executor.take_process_action(),
            Some(crate::executor::ProcessAction::Fork { .. })
        ),
        "the failed injection's staged action must stay in the executor"
    );
}

/// Only the call that staged an action reports `Process`. A fork stays
/// staged (its completion has not run), and a later successful call reports
/// `Return`. Completion would still take the earlier action, as before.
#[test]
fn a_later_call_does_not_report_an_action_an_earlier_call_staged() {
    let mut backend = KvmBackend::new(0x10000).expect("process plan tests require /dev/kvm");
    let mut executor = native_executor();
    let mut memory = GuestMemory::new(0, 4096).unwrap();
    let task = Pid::from_raw(executor.task_tid());
    let mut completed = false;
    let mut e = StaticElfSyscallExecutor {
        backend: &mut backend,
        executor: &mut executor,
        memory: memory.clone(),
        process_context: ProcessExecutionContext::SyscallBoundary(
            &CompletedSyscallBoundary::FOR_TEST,
        ),
        callback_site: None,
        original_syscall: None,
        signal_guard: Arc::new(Mutex::new(SignalGuard::Ordinary)),
        last_result: None,
        polled_read_attempt: None,
        process_completed: &mut completed,
    };
    let forked =
        futures::executor::block_on(<StaticElfSyscallExecutor<'_> as LinuxProvider>::execute(
            &mut e,
            task,
            fork().as_provider(),
            &mut memory,
        ))
        .unwrap();
    assert!(
        matches!(forked, ProviderOutcome::Process { result, .. } if result > 0),
        "{forked:?}"
    );
    let getpid = SyscallRequest::new(libc::SYS_getpid as u64, [0; 6]);
    let later =
        futures::executor::block_on(<StaticElfSyscallExecutor<'_> as LinuxProvider>::execute(
            &mut e,
            task,
            getpid.as_provider(),
            &mut memory,
        ))
        .unwrap();
    assert!(
        matches!(later, ProviderOutcome::Return(pid) if pid > 0),
        "{later:?}"
    );
    assert!(e.executor.has_process_action());
}

/// A provider that breaks the contract: it reports a process action with a
/// failed result.
struct FailedProcess;

#[reverie::provider]
impl LinuxProvider for FailedProcess {
    type Context = GuestMemory;
    type Plan = crate::executor::StagedProcessAction;
    type Error = crate::Error;

    async fn execute(
        &mut self,
        _task: reverie::Tid,
        _: &ProviderRequest,
        _: &mut GuestMemory,
    ) -> Result<ProviderOutcome> {
        Ok(ProviderOutcome::Process {
            result: -i64::from(libc::EINVAL),
            plan: crate::executor::StagedProcessAction::staged(None),
        })
    }
}

impl LinuxEmuSignalControl for FailedProcess {}

impl LinuxEmuMemoryMap for FailedProcess {}

impl GuestSyscallExecutor<crate::StraceTool> for FailedProcess {
    fn read_clock(&self) -> Result<u64> {
        panic!("the failed-process control requested a guest clock")
    }
}

/// `KvmGuest::inject` treats a `Process` outcome with a failed result as a
/// broken provider invariant: the handler ends with a run error instead of
/// completing a process action or returning the errno.
#[test]
fn a_process_outcome_with_a_failed_result_is_a_run_error() {
    let mut provider = FailedProcess;
    let tool = Arc::new(crate::StraceTool);
    let global = Arc::new(crate::StraceLog::default());
    let mut state = ();
    let subscriptions = Subscription::none();
    let signal = Arc::new(Mutex::new(None));
    let starts = Arc::new(Mutex::new(Vec::new()));
    let mut guest = KvmGuest::<crate::StraceTool>::new(
        Pid::from_raw(1),
        Pid::from_raw(1),
        tool,
        GuestMemory::new(0, STACK_CAPACITY).unwrap(),
        &[],
        // This mock has no vCPU and never accesses registers.
        &crate::runtime::ZEROED_USER_REGISTERS,
        &mut state,
        &mut provider,
        global.as_ref(),
        Some(global.clone()),
        &(),
        &subscriptions,
        signal.clone(),
        starts.clone(),
        crate::bootstrap::TOOL_STACK_TOP,
        Arc::new(AtomicBool::new(false)),
    );
    let getpid = SyscallRequest::new(libc::SYS_getpid as u64, [0; 6])
        .into_syscall()
        .unwrap();
    let outcome = futures::executor::block_on(drive_handler(
        guest.inject(getpid),
        signal,
        starts,
        std::future::pending(),
    ));
    match outcome {
        HandlerOutcome::RuntimeError(Error::UnexpectedVcpuExit(message)) => {
            assert!(message.contains("process action with result"), "{message}")
        }
        _ => panic!("a Process outcome with a failed result must end the run"),
    }
}

/// The lifecycle contract's dropped-callback probe, through `inject`.
/// A fork stages an action and its outcome goes away without completion
/// running. The next injection has to finish that fork first, under its
/// own key, rather than running its own call and carrying the fork out
/// as part of itself. In a lifecycle context the leftover fork ends the
/// run by name, because a fork needs a syscall boundary, and the close
/// the Tool asked for never runs. On the old code the close ran first
/// and completion then took the fork keylessly.
#[test]
fn a_later_call_finishes_a_dropped_callbacks_fork_first() {
    let mut backend = KvmBackend::new(0x10000).expect("process plan tests require /dev/kvm");
    let mut executor = native_executor();
    let outcome = run_handler(
        &mut backend,
        &mut executor,
        ProcessExecutionContext::Lifecycle,
        |guest| {
            Box::pin(async move {
                let pipe = SyscallRequest::new(libc::SYS_pipe2 as u64, [0x200, 0, 0, 0, 0, 0]);
                guest.inject(pipe.into_syscall().unwrap()).await?;
                let task = guest.tid;
                let mut memory = guest.memory.clone();
                let staged = guest
                    .executor
                    .execute(task, fork().as_provider(), &mut memory)
                    .await
                    .unwrap();
                assert!(
                    matches!(staged, ProviderOutcome::Process { result, .. } if result > 0),
                    "{staged:?}"
                );
                let close = SyscallRequest::new(libc::SYS_close as u64, [3, 0, 0, 0, 0, 0]);
                guest.inject(close.into_syscall().unwrap()).await
            })
        },
    );
    assert!(
        matches!(outcome, HandlerOutcome::RuntimeError(_)),
        "the leftover fork must end the run by name in this context"
    );
    assert!(
        executor.descriptor_status(3).is_ok(),
        "the close after a dropped fork must not run first"
    );
    assert!(!executor.has_process_action());
}

/// A Tool drops an exit's injection future and injects a `close`. The
/// exit finishes first and ends the callback, so the close never runs
/// and the descriptor it named stays open. Before leftovers were
/// finished, the close ran and only its completion noticed the exit.
#[test]
fn a_call_after_a_dropped_exit_never_runs() {
    let mut backend = KvmBackend::new(0x10000).expect("process plan tests require /dev/kvm");
    let mut executor = native_executor();
    let outcome = run_handler(
        &mut backend,
        &mut executor,
        ProcessExecutionContext::Lifecycle,
        |guest| {
            Box::pin(async move {
                let pipe = SyscallRequest::new(libc::SYS_pipe2 as u64, [0x200, 0, 0, 0, 0, 0]);
                guest.inject(pipe.into_syscall().unwrap()).await?;
                let exit = SyscallRequest::new(libc::SYS_exit_group as u64, [7, 0, 0, 0, 0, 0]);
                let _ = guest.inject(exit.into_syscall().unwrap()).now_or_never();
                // The pipe's read end is descriptor 3 in a fresh executor.
                let close = SyscallRequest::new(libc::SYS_close as u64, [3, 0, 0, 0, 0, 0]);
                guest.inject(close.into_syscall().unwrap()).await
            })
        },
    );
    assert!(
        matches!(
            outcome,
            HandlerOutcome::TailInjected {
                process_exited: true,
                ..
            }
        ),
        "the dropped exit must end the callback"
    );
    assert!(
        executor.descriptor_status(3).is_ok(),
        "the close after a dropped exit must not run"
    );
    assert_eq!(
        executor.take_exit().map(|exit| (exit.status, exit.group)),
        Some((ExitStatus::Exited(7), true))
    );
}

/// A call admission refuses doesn't finish a leftover on its way to
/// `ENOSYS`. Under the dequeue guard that mattered most: finishing
/// flushes signal effects, so the hook would have been called again
/// with the same effect still at the front, without end.
#[test]
fn a_refused_call_does_not_finish_a_leftover() {
    let mut backend = KvmBackend::new(0x10000).expect("process plan tests require /dev/kvm");
    let mut executor = native_executor();
    let outcome = run_handler(
        &mut backend,
        &mut executor,
        ProcessExecutionContext::Lifecycle,
        |guest| {
            Box::pin(async move {
                let task = guest.tid;
                let mut memory = guest.memory.clone();
                let _staged = guest
                    .executor
                    .execute(task, fork().as_provider(), &mut memory)
                    .await
                    .unwrap();
                guest
                    .executor
                    .set_signal_guard(SignalGuard::DequeueNotification);
                let getpid = SyscallRequest::new(libc::SYS_getpid as u64, [0; 6]);
                guest.inject(getpid.into_syscall().unwrap()).await
            })
        },
    );
    assert!(
        matches!(outcome, HandlerOutcome::Returned(Err(Errno::ENOSYS))),
        "the dequeue guard must still refuse first"
    );
    assert!(
        executor.has_process_action(),
        "a refused call must not run the staged fork"
    );
}

/// An action taken and never finished ends the run by name at the next
/// injection, rather than losing a fork or an exec quietly.
#[test]
fn a_taken_and_unfinished_call_ends_the_run_by_name() {
    let mut backend = KvmBackend::new(0x10000).expect("process plan tests require /dev/kvm");
    let mut executor = native_executor();
    let memory = GuestMemory::new(0, 4096).unwrap();
    assert!(executor.execute_checked(&fork(), &memory).unwrap() > 0);
    // Completion took it, and the Tool dropped the call where it waited.
    assert!(executor.take_process_action().is_some());
    assert!(executor.has_taken_lifecycle_call());
    let outcome = run_handler(
        &mut backend,
        &mut executor,
        ProcessExecutionContext::Lifecycle,
        |guest| {
            Box::pin(async move {
                let getpid = SyscallRequest::new(libc::SYS_getpid as u64, [0; 6]);
                guest.inject(getpid.into_syscall().unwrap()).await
            })
        },
    );
    assert!(
        matches!(outcome, HandlerOutcome::RuntimeError(_)),
        "a taken call must end the run by name"
    );
}

/// Returning from the callback doesn't lose a taken call either. The
/// loop asks this same check where it takes the pending action, so a
/// handler that injects nothing further still ends the run by name.
#[test]
fn a_taken_call_ends_a_returning_callback_too() {
    let mut executor = native_executor();
    let memory = GuestMemory::new(0, 4096).unwrap();
    assert!(executor.execute_checked(&fork(), &memory).unwrap() > 0);
    assert!(taken_call_refusal(&executor, true).is_none());
    assert!(executor.take_process_action().is_some());
    let error = taken_call_refusal(&executor, false).expect("taken call must refuse");
    assert!(
        error.to_string().contains("taken and never finished"),
        "{error}"
    );
}

/// A signal hook that dropped a taken fork ends the run by name too,
/// rather than draining the record and carrying on without the fork.
#[test]
fn a_taken_call_ends_a_signal_hook_too() {
    let mut executor = native_executor();
    let memory = GuestMemory::new(0, 4096).unwrap();
    assert!(executor.execute_checked(&fork(), &memory).unwrap() > 0);
    let error = signal_hook_ending(&mut executor).expect("a staged action is unsupported");
    assert!(error.to_string().contains("signal hook"), "{error}");
    assert!(executor.execute_checked(&fork(), &memory).unwrap() > 0);
    assert!(executor.take_process_action().is_some());
    let error = signal_hook_ending(&mut executor).expect("a taken call must refuse");
    assert!(
        error.to_string().contains("taken and never finished"),
        "{error}"
    );
}

/// A fork refused in a timer callback still gets a record, and it closes
/// as refused for that reason rather than as a backend failure when the
/// refusal parks the callback.
#[test]
fn a_fork_refused_in_a_timer_callback_is_recorded() {
    use reverie::provider::lifecycle::CallClose;
    use reverie::provider::lifecycle::CallKind;
    use reverie::provider::lifecycle::ClosedRecord;
    use reverie::provider::lifecycle::LifecycleEvent;
    use reverie::provider::lifecycle::RefusalReason;
    let mut backend = KvmBackend::new(0x10000).expect("process plan tests require /dev/kvm");
    let mut executor = native_executor();
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&events);
    executor.set_lifecycle_observer(Arc::new(move |event| sink.lock().unwrap().push(event)));
    let outcome = run_handler(
        &mut backend,
        &mut executor,
        ProcessExecutionContext::Timer,
        |guest| Box::pin(async move { guest.inject(fork().into_syscall().unwrap()).await }),
    );
    assert!(matches!(outcome, HandlerOutcome::RuntimeError(_)));
    let closed: Vec<_> = events
        .lock()
        .unwrap()
        .iter()
        .filter_map(|event| match event {
            LifecycleEvent::Closed(ClosedRecord::Call {
                kind,
                issued,
                close,
                ..
            }) => Some((*kind, *issued, *close)),
            _ => None,
        })
        .collect();
    assert_eq!(
        closed,
        vec![(
            CallKind::Fork,
            false,
            CallClose::Refused(RefusalReason::NotAllowedInCallback)
        )]
    );
    assert!(!executor.has_process_action());
}

/// A fork after a dropped exit gets a record of its own, closed as
/// already ending. The plain close case couldn't show this, because a
/// close opens no record.
#[test]
fn a_fork_after_a_dropped_exit_is_recorded_as_already_ending() {
    use reverie::provider::lifecycle::CallClose;
    use reverie::provider::lifecycle::CallKind;
    use reverie::provider::lifecycle::ClosedRecord;
    use reverie::provider::lifecycle::LifecycleEvent;
    use reverie::provider::lifecycle::RefusalReason;
    let mut backend = KvmBackend::new(0x10000).expect("process plan tests require /dev/kvm");
    let mut executor = native_executor();
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&events);
    executor.set_lifecycle_observer(Arc::new(move |event| sink.lock().unwrap().push(event)));
    let outcome = run_handler(
        &mut backend,
        &mut executor,
        ProcessExecutionContext::Lifecycle,
        |guest| {
            Box::pin(async move {
                let exit = SyscallRequest::new(libc::SYS_exit_group as u64, [7, 0, 0, 0, 0, 0]);
                let _ = guest.inject(exit.into_syscall().unwrap()).now_or_never();
                guest.inject(fork().into_syscall().unwrap()).await
            })
        },
    );
    assert!(
        matches!(
            outcome,
            HandlerOutcome::TailInjected {
                process_exited: true,
                ..
            }
        ),
        "the dropped exit must end the callback"
    );
    assert!(!executor.has_process_action(), "the fork must not run");
    let fork_closes: Vec<_> = events
        .lock()
        .unwrap()
        .iter()
        .filter_map(|event| match event {
            LifecycleEvent::Closed(ClosedRecord::Call {
                kind: CallKind::Fork,
                issued,
                close,
                ..
            }) => Some((*issued, *close)),
            _ => None,
        })
        .collect();
    assert_eq!(
        fork_closes,
        vec![(false, CallClose::Refused(RefusalReason::AlreadyEnding))]
    );
}

#[test]
fn guest_syscall_stages_a_process_action() {
    let mut backend = KvmBackend::new(0x10000).expect("process plan tests require /dev/kvm");
    let mut executor = native_executor();
    let memory = GuestMemory::new(0, 4096).unwrap();
    assert!(
        backend
            .execute_guest_syscall(&mut executor, &fork(), &memory)
            .unwrap()
            > 0
    );
    assert!(executor.has_process_action());
}

#[test]
fn exit_outcome_carries_the_committed_status() {
    let mut backend = KvmBackend::new(0x10000).expect("process plan tests require /dev/kvm");
    let mut executor = native_executor();
    let mut memory = GuestMemory::new(0, 4096).unwrap();
    let task = Pid::from_raw(executor.task_tid());
    let mut completed = false;
    let mut e = StaticElfSyscallExecutor {
        backend: &mut backend,
        executor: &mut executor,
        memory: memory.clone(),
        process_context: ProcessExecutionContext::GuestSyscall,
        callback_site: None,
        original_syscall: None,
        signal_guard: Arc::new(Mutex::new(SignalGuard::Ordinary)),
        last_result: None,
        polled_read_attempt: None,
        process_completed: &mut completed,
    };
    let outcome =
        futures::executor::block_on(<StaticElfSyscallExecutor<'_> as LinuxProvider>::execute(
            &mut e,
            task,
            SyscallRequest::new(libc::SYS_exit_group as u64, [7, 0, 0, 0, 0, 0]).as_provider(),
            &mut memory,
        ))
        .unwrap();
    assert!(
        matches!(outcome, ProviderOutcome::Exited { group: true, status } if status == ExitStatus::Exited(7)),
        "{outcome:?}"
    );
    assert_eq!(
        e.executor.take_exit().unwrap().status,
        ExitStatus::Exited(7)
    );
    assert!(e.executor.take_exit().is_none());
}

#[test]
fn synchronous_entry_runs_the_call_it_answers() {
    let mut backend = KvmBackend::new(0x10000).expect("process plan tests require /dev/kvm");
    let mut executor = native_executor();
    let mut memory = GuestMemory::new(0, 4096).unwrap();
    let task = Pid::from_raw(executor.task_tid());
    let mut completed = false;
    let mut e = StaticElfSyscallExecutor {
        backend: &mut backend,
        executor: &mut executor,
        memory: memory.clone(),
        process_context: ProcessExecutionContext::GuestSyscall,
        callback_site: None,
        original_syscall: None,
        signal_guard: Arc::new(Mutex::new(SignalGuard::Ordinary)),
        last_result: None,
        polled_read_attempt: None,
        process_completed: &mut completed,
    };
    let step = <StaticElfSyscallExecutor<'_> as LinuxProvider>::try_execute_sync(
        &mut e,
        task,
        SyscallRequest::new(libc::SYS_getpid as u64, [0; 6]).as_provider(),
        &mut memory,
    );
    assert!(
        matches!(step, reverie::provider::SyncStep::Ready(Ok(ProviderOutcome::Return(raw))) if raw > 0)
    );
    let _ = <StaticElfSyscallExecutor<'_> as LinuxProvider>::try_execute_sync(
        &mut e,
        task,
        SyscallRequest::new(
            libc::SYS_pipe2 as u64,
            [0x200, libc::O_NONBLOCK as u64, 0, 0, 0, 0],
        )
        .as_provider(),
        &mut memory,
    );
    let step = <StaticElfSyscallExecutor<'_> as LinuxProvider>::try_execute_sync(
        &mut e,
        task,
        SyscallRequest::new(libc::SYS_read as u64, [3, 0x300, 1, 0, 0, 0]).as_provider(),
        &mut memory,
    );
    assert!(matches!(
        step,
        reverie::provider::SyncStep::Ready(Ok(ProviderOutcome::Return(-11)))
    ));
}

#[test]
fn fatal_signal_and_eagain_cross_synchronously() {
    let mut backend = KvmBackend::new(0x10000).expect("process plan tests require /dev/kvm");
    let mut executor = native_executor();
    let mut memory = GuestMemory::new(0, 4096).unwrap();
    let task = Pid::from_raw(executor.task_tid());
    let mut completed = false;
    let mut e = StaticElfSyscallExecutor {
        backend: &mut backend,
        executor: &mut executor,
        memory: memory.clone(),
        process_context: ProcessExecutionContext::GuestSyscall,
        callback_site: None,
        original_syscall: None,
        signal_guard: Arc::new(Mutex::new(SignalGuard::Ordinary)),
        last_result: None,
        polled_read_attempt: None,
        process_completed: &mut completed,
    };
    let step = <StaticElfSyscallExecutor<'_> as LinuxProvider>::try_execute_sync(
        &mut e,
        task,
        SyscallRequest::new(
            libc::SYS_kill as u64,
            [task.as_raw() as u64, libc::SIGKILL as u64, 0, 0, 0, 0],
        )
        .as_provider(),
        &mut memory,
    );
    assert!(matches!(
        step,
        reverie::provider::SyncStep::Ready(Ok(ProviderOutcome::Exited { group: true, .. }))
    ));
}
