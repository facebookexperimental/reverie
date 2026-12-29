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
    ElfExecutor::new(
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
        signal_guard: SignalGuard::Ordinary,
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
        signal_guard: SignalGuard::Ordinary,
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
    let mut executor = ElfExecutor::new(state, false);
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
        signal_guard: SignalGuard::Ordinary,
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
            plan: crate::executor::StagedProcessAction::staged(),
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

/// The lifecycle contract's dropped-callback probe: a fork stages an
/// action, its outcome goes away without completion running, and a later,
/// unrelated call succeeds on its own. Completion takes whatever the
/// executor holds (`complete_injection` calls `take_process_action`
/// without a key), so the later call's completion carries out the earlier
/// fork as part of itself. This records today's gap as an expected
/// failure for L2, which binds a staged action to the call that staged it
/// and finishes an abandoned one under its own key; when L2 lands, the
/// later call must not be able to take this action and the probe fails
/// until it's updated with the slice.
#[test]
fn a_later_call_can_take_a_dropped_callbacks_action() {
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
        signal_guard: SignalGuard::Ordinary,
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
        // The callback drops its outcome here: completion never runs for
        // the call that staged the fork.
    }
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
        "the later call reports no action of its own: {later:?}"
    );
    // This take is what the later call's completion does, keylessly. The
    // action it gets is the dropped fork, not anything the later call
    // staged.
    assert!(
        matches!(
            e.executor.take_process_action(),
            Some(crate::executor::ProcessAction::Fork { .. })
        ),
        "a later call's completion takes the dropped callback's fork"
    );
}
