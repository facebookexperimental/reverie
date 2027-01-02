// Signals a guest sends to other processes, and process-directed signals to a
// process with several threads, which a Tool that selects recipients asks for
// (`ProcessSignalControl::enable_cross_process_signals`).

/// Installs the run's signal control in `mode`, after asking for signals to
/// other processes if `declare`.
fn xsig_install(
    executor: &ElfExecutor,
    declare: bool,
    mode: reverie::BackendSignalControlMode,
) -> Arc<crate::failure::RunFailure> {
    if declare {
        executor
            .backend_signal_control()
            .process
            .enable_cross_process_signals()
            .unwrap();
    }
    let global = Arc::new(());
    let run = crate::failure::RunFailure::new(&global);
    executor.install_signal_control(mode, &run);
    run
}

fn xsig_kill(executor: &mut ElfExecutor, pid: i32, signal: i32) -> i64 {
    let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    executor.execute(
        &SyscallRequest::new(
            libc::SYS_kill as u64,
            [pid as u64, signal as u64, 0, 0, 0, 0],
        ),
        &memory,
    )
}

fn xsig_refusal(reason: &'static str) -> Option<reverie::UnsupportedRefusal> {
    Some(reverie::UnsupportedRefusal::new(
        reverie::UnsupportedOperation::Signal,
        reverie::Errno::ENOSYS,
        reason,
    ))
}

/// Registers a delivery permit for `executor`'s task.
fn xsig_permit(executor: &ElfExecutor, sequence: u64) -> reverie::SignalDeliveryPermit {
    let permit = reverie::SignalDeliveryPermit {
        task: executor.admitted_signal_identity(),
        sequence,
        site: None,
    };
    executor
        .backend_signal_control()
        .process
        .reserve_delivery(permit)
        .unwrap();
    permit
}

/// The request takes effect only in `ToolControlled` mode, and can be made
/// only before the control is installed.
#[test]
fn signals_to_other_processes_are_asked_for_before_installation_under_tool_control() {
    use reverie::BackendSignalControlMode::ToolControlled;
    use reverie::BackendSignalControlMode::Unchanged;
    for (declare, mode, effective) in [
        (false, ToolControlled, false),
        (true, Unchanged, false),
        (true, ToolControlled, true),
    ] {
        let root = TestDir::new();
        let executor = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
        let _run = xsig_install(&executor, declare, mode);
        assert_eq!(
            executor.signal_registry.cross_process_signals(),
            effective,
            "asked: {declare}, mode: {mode:?}"
        );
        assert_eq!(
            executor
                .backend_signal_control()
                .process
                .enable_cross_process_signals(),
            Err(reverie::syscalls::Errno::EBUSY)
        );
    }
}

/// A process-directed signal to the sender's own process while it has
/// another thread is refused, unless the Tool selects the thread that takes
/// it. Then it waits in the process's shared queue, in neither thread's own
/// queue, until a thread the Tool permits takes it.
#[test]
fn a_threaded_processs_signal_to_itself_waits_for_the_thread_the_tool_permits() {
    for declare in [false, true] {
        let root = TestDir::new();
        let mut leader = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
        let _run = xsig_install(
            &leader,
            declare,
            reverie::BackendSignalControlMode::ToolControlled,
        );
        let mut sibling = leader.thread_child(2).unwrap();
        let pid = leader.state.pid;
        let result = xsig_kill(&mut leader, pid, libc::SIGUSR1);
        let shared = |executor: &ElfExecutor| {
            executor
                .state
                .process_signals
                .lock()
                .unwrap()
                .shared_pending
                .contains(libc::SIGUSR1)
        };
        if !declare {
            assert_eq!(result, negative_errno(libc::ENOSYS));
            assert_eq!(
                leader.take_unsupported_refusal(),
                xsig_refusal(SignalRefusal::THREADED_PROCESS)
            );
            assert!(!shared(&leader), "a refused send queued nothing");
            continue;
        }
        assert_eq!(result, 0);
        assert_eq!(leader.take_unsupported_refusal(), None);
        assert!(shared(&leader));
        assert!(leader.state.thread_signals.lock().pending.is_empty());
        assert!(sibling.state.thread_signals.lock().pending.is_empty());
        assert!(
            leader.take_pending_signal_for_delivery().unwrap().is_none(),
            "no permit"
        );
        assert!(
            sibling
                .take_pending_signal_for_delivery()
                .unwrap()
                .is_none(),
            "no permit"
        );
        let permit = xsig_permit(&sibling, 1);
        let pending = sibling
            .take_pending_signal_for_delivery()
            .unwrap()
            .expect("the shared event");
        assert_eq!(pending.domain, PendingSignalDomain::Process);
        assert_eq!(pending.event.signal(), libc::SIGUSR1);
        let info = pending.event.siginfo();
        assert_eq!(
            i32::from_ne_bytes(info[8..12].try_into().unwrap()),
            libc::SI_USER
        );
        assert_eq!(i32::from_ne_bytes(info[16..20].try_into().unwrap()), pid);
        assert!(!shared(&leader), "taken once");
        sibling
            .backend_signal_control()
            .process
            .release_delivery(permit)
            .unwrap();
    }
}

/// `kill` and `rt_sigqueueinfo` find a positive id as any live task's and
/// signal that task's process (`kill_pid_info_type`), so a thread's id that
/// is not its process's names its process: a liveness probe answers 0, and a
/// signal goes to the process, here to the refusals a process gets.
#[test]
fn a_threads_id_names_its_process_in_kill_and_rt_sigqueueinfo() {
    const INFO: u64 = 0x100;
    let root = TestDir::new();
    let mut leader = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
    let mut sibling = leader.thread_child(2).unwrap();
    let child = leader.fork_child(3, false, false).unwrap();
    let child_thread = child.thread_child(4).unwrap();
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut info = [0_u8; 128];
    info[8..12].copy_from_slice(&libc::SI_QUEUE.to_ne_bytes());
    memory.write(INFO, &info).unwrap();
    let sigqueueinfo = |executor: &mut ElfExecutor, pid: i32, signal: i32| {
        executor.execute(
            &SyscallRequest::new(
                libc::SYS_rt_sigqueueinfo as u64,
                [pid as u64, signal as u64, INFO, 0, 0, 0],
            ),
            &memory,
        )
    };
    // The sender's own id, from a thread that does not lead its process; a
    // sibling's; another process's thread's; and an id no task has.
    assert_eq!(xsig_kill(&mut sibling, 2, 0), 0);
    assert_eq!(xsig_kill(&mut leader, 2, 0), 0);
    assert_eq!(xsig_kill(&mut leader, 4, 0), 0);
    assert_eq!(sigqueueinfo(&mut leader, 4, 0), 0);
    assert_eq!(xsig_kill(&mut leader, 5, 0), negative_errno(libc::ESRCH));
    assert_eq!(leader.take_unsupported_refusal(), None);
    // A signal through a thread's id is its process's: the sender's own
    // process has another thread, and the child is another process.
    assert_eq!(
        xsig_kill(&mut sibling, 2, libc::SIGUSR1),
        negative_errno(libc::ENOSYS)
    );
    assert_eq!(
        sibling.take_unsupported_refusal(),
        xsig_refusal(SignalRefusal::THREADED_PROCESS)
    );
    for queued in [false, true] {
        let result = if queued {
            sigqueueinfo(&mut leader, 4, libc::SIGUSR1)
        } else {
            xsig_kill(&mut leader, 4, libc::SIGUSR1)
        };
        assert_eq!(result, negative_errno(libc::ENOSYS));
        assert_eq!(
            leader.take_unsupported_refusal(),
            xsig_refusal(SignalRefusal::OTHER_PROCESS)
        );
    }
    drop((child_thread, child));
}

fn xsig_tgkill(executor: &mut ElfExecutor, tgid: i32, tid: i32, signal: i32) -> i64 {
    let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    executor.execute(
        &SyscallRequest::new(
            libc::SYS_tgkill as u64,
            [tgid as u64, tid as u64, signal as u64, 0, 0, 0],
        ),
        &memory,
    )
}

/// Whether `signal` is queued in the shared queue of `executor`'s process,
/// and in `executor`'s own queue.
fn xsig_queued(executor: &ElfExecutor, signal: i32) -> (bool, bool) {
    (
        executor
            .state
            .process_signals
            .lock()
            .unwrap()
            .shared_pending
            .contains(signal),
        executor
            .state
            .thread_signals
            .lock()
            .pending
            .contains(signal),
    )
}

/// `prepare_signal`'s queue effects for a signal a thread sends within its
/// own process: a stop signal, here a caught SIGTSTP, removes SIGCONT from
/// the process's shared queue and from each thread's own queue, and SIGCONT,
/// whose default action ignores it, removes every stop signal from them. A
/// stop signal whose action is the default is refused before any of that,
/// so a queued SIGCONT stays.
#[test]
fn a_stop_signal_and_sigcont_flush_each_other_from_every_queue_of_a_process() {
    let root = TestDir::new();
    let mut leader = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
    let mut sibling = leader.thread_child(2).unwrap();
    let pid = leader.state.pid;
    // What is queued stays queued.
    for state in [&mut leader.state, &mut sibling.state] {
        for signal in [libc::SIGCONT, libc::SIGTSTP, libc::SIGTTIN] {
            test_block_signal(state, signal);
        }
    }
    queue_signal_event(
        &mut leader.state,
        event_for_process(libc::SIGCONT, pid).unwrap(),
        true,
    )
    .unwrap();
    queue_signal_event(
        &mut leader.state,
        event_for_thread(libc::SIGCONT, pid, pid).unwrap(),
        false,
    )
    .unwrap();
    queue_signal_event(
        &mut sibling.state,
        event_for_thread(libc::SIGCONT, pid, 2).unwrap(),
        false,
    )
    .unwrap();
    assert_eq!(
        xsig_tgkill(&mut leader, pid, 2, libc::SIGTSTP),
        negative_errno(libc::ENOSYS)
    );
    assert_eq!(
        leader.take_unsupported_refusal(),
        xsig_refusal(SignalRefusal::STOP)
    );
    assert_eq!(xsig_queued(&leader, libc::SIGCONT), (true, true));
    assert_eq!(xsig_queued(&sibling, libc::SIGCONT), (true, true));

    test_install_signal_action(&leader.state, libc::SIGTSTP, custom_action(0x1000));
    test_install_signal_action(&leader.state, libc::SIGTTIN, custom_action(0x1000));
    assert_eq!(xsig_tgkill(&mut leader, pid, 2, libc::SIGTSTP), 0);
    assert_eq!(xsig_queued(&leader, libc::SIGCONT), (false, false));
    assert_eq!(xsig_queued(&sibling, libc::SIGCONT), (false, false));
    assert_eq!(xsig_queued(&sibling, libc::SIGTSTP), (false, true));

    queue_signal_event(
        &mut leader.state,
        event_for_process(libc::SIGTTIN, pid).unwrap(),
        true,
    )
    .unwrap();
    assert_eq!(xsig_tgkill(&mut sibling, pid, pid, libc::SIGCONT), 0);
    assert_eq!(xsig_queued(&sibling, libc::SIGTSTP), (false, false));
    assert_eq!(xsig_queued(&leader, libc::SIGTTIN), (false, false));
    assert_eq!(
        xsig_queued(&leader, libc::SIGCONT),
        (false, true),
        "blocked, so queued"
    );
}

/// The same for `kill` of the sender's own process; and the keeper of a
/// signalfd for the flushed signal stops showing it.
#[test]
fn sigcont_to_its_own_process_flushes_a_stop_signal_and_its_signalfd_readiness() {
    const MASK: u64 = 0x100;
    let root = TestDir::new();
    let mut executor = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
    let pid = executor.state.pid;
    test_block_signal(&mut executor.state, libc::SIGTSTP);
    test_install_signal_action(&executor.state, libc::SIGTSTP, custom_action(0x1000));
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut mask = KernelSigset::default();
    mask.insert(libc::SIGTSTP);
    memory.write(MASK, &mask.to_bytes()).unwrap();
    let fd = executor.execute(
        &SyscallRequest::new(
            libc::SYS_signalfd4 as u64,
            [
                u64::MAX,
                MASK,
                KERNEL_SIGSET_SIZE as u64,
                (libc::SFD_CLOEXEC | libc::SFD_NONBLOCK) as u64,
                0,
                0,
            ],
        ),
        &memory,
    );
    assert!(fd >= 0, "signalfd4: {fd}");
    let keeper_ready = |executor: &ElfExecutor| {
        let carrier = executor
            .state
            .process_signals
            .lock()
            .unwrap()
            .signalfd_carriers
            .get(&(fd as i32))
            .expect("the signalfd's keeper")
            .clone();
        let mut poll = libc::pollfd {
            fd: carrier.file().as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one initialized descriptor, and no wait.
        assert!(unsafe { libc::poll(&mut poll, 1, 0) } >= 0);
        poll.revents & libc::POLLIN != 0
    };
    assert_eq!(xsig_kill(&mut executor, pid, libc::SIGTSTP), 0);
    assert_eq!(xsig_queued(&executor, libc::SIGTSTP), (true, false));
    assert!(keeper_ready(&executor));
    assert_eq!(xsig_kill(&mut executor, pid, libc::SIGCONT), 0);
    assert_eq!(xsig_queued(&executor, libc::SIGTSTP), (false, false));
    assert!(
        !keeper_ready(&executor),
        "the keeper still shows the flushed SIGTSTP"
    );
}

/// A parent and its forked child under a run whose Tool selects recipients
/// and asked for signals to other processes, if `declare`.
fn xsig_parent_and_child(
    root: &TestDir,
    declare: bool,
) -> (ElfExecutor, ElfExecutor, Arc<crate::failure::RunFailure>) {
    let parent = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
    let run = xsig_install(
        &parent,
        declare,
        reverie::BackendSignalControlMode::ToolControlled,
    );
    let child = parent
        .fork_child(parent.state.pid + 1, false, false)
        .unwrap();
    (parent, child, run)
}

fn xsig_rt_sigqueueinfo(executor: &mut ElfExecutor, pid: i32, signal: i32, value: u64) -> i64 {
    const INFO: u64 = 0x100;
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut info = [0_u8; 128];
    info[8..12].copy_from_slice(&libc::SI_QUEUE.to_ne_bytes());
    info[24..32].copy_from_slice(&value.to_ne_bytes());
    memory.write(INFO, &info).unwrap();
    executor.execute(
        &SyscallRequest::new(
            libc::SYS_rt_sigqueueinfo as u64,
            [pid as u64, signal as u64, INFO, 0, 0, 0],
        ),
        &memory,
    )
}

/// The `si_code`, `si_pid` and `si_uid` of a pending signal's siginfo.
fn xsig_sender(pending: &PendingSignal) -> (i32, i32, u32) {
    let info = pending.event.siginfo();
    (
        i32::from_ne_bytes(info[8..12].try_into().unwrap()),
        i32::from_ne_bytes(info[16..20].try_into().unwrap()),
        u32::from_ne_bytes(info[20..24].try_into().unwrap()),
    )
}

/// `kill` and `rt_sigqueueinfo` of another process queue on that process's
/// shared queue, with `kill`'s siginfo naming the sender's thread group
/// (`SI_USER`, uid 0) and `rt_sigqueueinfo`'s the caller's. A second copy of
/// a pending standard signal keeps the first siginfo. The child's thread
/// takes each only under the Tool's permit, and a keeper of the child's
/// signalfd for the signal shows it.
#[test]
fn a_signal_to_another_process_waits_in_its_shared_queue_with_the_senders_siginfo() {
    const MASK: u64 = 0x100;
    let root = TestDir::new();
    let (mut parent, mut child, _run) = xsig_parent_and_child(&root, true);
    let (pid, child_pid) = (parent.state.pid, child.state.pid);
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut mask = KernelSigset::default();
    mask.insert(libc::SIGUSR1);
    memory.write(MASK, &mask.to_bytes()).unwrap();
    let fd = child.execute(
        &SyscallRequest::new(
            libc::SYS_signalfd4 as u64,
            [
                u64::MAX,
                MASK,
                KERNEL_SIGSET_SIZE as u64,
                libc::SFD_NONBLOCK as u64,
                0,
                0,
            ],
        ),
        &memory,
    );
    assert!(fd >= 0, "signalfd4: {fd}");

    assert_eq!(xsig_kill(&mut parent, child_pid, libc::SIGUSR1), 0);
    assert_eq!(parent.take_unsupported_refusal(), None);
    assert_eq!(
        xsig_rt_sigqueueinfo(&mut parent, child_pid, libc::SIGUSR1, 7),
        0
    );
    assert_eq!(
        xsig_rt_sigqueueinfo(&mut parent, child_pid, libc::SIGUSR2, 9),
        0
    );
    assert_eq!(xsig_queued(&child, libc::SIGUSR1), (true, false));
    assert_eq!(xsig_queued(&child, libc::SIGUSR2), (true, false));
    assert_eq!(xsig_queued(&parent, libc::SIGUSR1), (false, false));
    let carrier = child
        .state
        .process_signals
        .lock()
        .unwrap()
        .signalfd_carriers
        .get(&(fd as i32))
        .expect("the signalfd's keeper")
        .clone();
    let mut poll = libc::pollfd {
        fd: carrier.file().as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one initialized descriptor, and no wait.
    assert_eq!(unsafe { libc::poll(&mut poll, 1, 0) }, 1);

    assert!(child.take_pending_signal_for_delivery().unwrap().is_none());
    let permit = xsig_permit(&child, 1);
    let first = child
        .take_pending_signal_for_delivery()
        .unwrap()
        .expect("SIGUSR1");
    assert_eq!(first.domain, PendingSignalDomain::Process);
    assert_eq!(first.event.signal(), libc::SIGUSR1);
    assert_eq!(
        xsig_sender(&first),
        (libc::SI_USER, pid, 0),
        "the first siginfo"
    );
    let second = child
        .take_pending_signal_for_delivery()
        .unwrap()
        .expect("SIGUSR2");
    assert_eq!(second.event.signal(), libc::SIGUSR2);
    assert_eq!(xsig_sender(&second).0, libc::SI_QUEUE);
    assert_eq!(
        u64::from_ne_bytes(second.event.siginfo()[24..32].try_into().unwrap()),
        9
    );
    assert!(child.take_pending_signal_for_delivery().unwrap().is_none());
    child
        .backend_signal_control()
        .process
        .release_delivery(permit)
        .unwrap();
}

/// `tgkill` and `tkill` of another process's thread queue on that thread's
/// own queue, with `SI_TKILL` and the sender's thread group id.
#[test]
fn a_signal_to_another_processs_thread_waits_in_its_own_queue() {
    let root = TestDir::new();
    let (mut parent, child, _run) = xsig_parent_and_child(&root, true);
    let (pid, child_pid) = (parent.state.pid, child.state.pid);
    let mut thread = child.thread_child(child_pid + 1).unwrap();
    let tid = thread.state.tid;
    let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    assert_eq!(xsig_tgkill(&mut parent, child_pid, tid, libc::SIGUSR1), 0);
    assert_eq!(
        parent.execute(
            &SyscallRequest::new(
                libc::SYS_tkill as u64,
                [tid as u64, libc::SIGUSR2 as u64, 0, 0, 0, 0]
            ),
            &memory,
        ),
        0
    );
    assert_eq!(
        xsig_tgkill(&mut parent, pid, tid, libc::SIGUSR1),
        negative_errno(libc::ESRCH),
        "another thread group's id"
    );
    for signal in [libc::SIGUSR1, libc::SIGUSR2] {
        assert_eq!(xsig_queued(&thread, signal), (false, true));
        assert_eq!(xsig_queued(&child, signal), (false, false));
    }
    let permit = xsig_permit(&thread, 1);
    for signal in [libc::SIGUSR1, libc::SIGUSR2] {
        let pending = thread
            .take_pending_signal_for_delivery()
            .unwrap()
            .expect("the thread's own signal");
        assert_eq!(pending.domain, PendingSignalDomain::Thread);
        assert_eq!(pending.event.signal(), signal);
        assert_eq!(xsig_sender(&pending), (libc::SI_TKILL, pid, 0));
    }
    thread
        .backend_signal_control()
        .process
        .release_delivery(permit)
        .unwrap();
}

/// What a send to another process still refuses, by name and before any
/// effect: everything without the request; SIGKILL, real-time signals and
/// SIGCHLD; and a stop signal whose action at the target is the default,
/// which leaves a queued SIGCONT in place. A caught stop signal flushes the
/// target's SIGCONT, and SIGCONT flushes its queued stop signals, from the
/// shared queue and its threads' own.
#[test]
fn a_signal_to_another_process_keeps_its_refusals_and_flushes() {
    let root = TestDir::new();
    let (mut parent, child, _run) = xsig_parent_and_child(&root, false);
    let child_pid = child.state.pid;
    for result in [
        xsig_kill(&mut parent, child_pid, libc::SIGUSR1),
        xsig_tgkill(&mut parent, child_pid, child_pid, libc::SIGUSR1),
    ] {
        assert_eq!(result, negative_errno(libc::ENOSYS));
    }
    assert_eq!(
        parent.take_unsupported_refusal(),
        xsig_refusal(SignalRefusal::OTHER_PROCESS)
    );
    assert_eq!(xsig_queued(&child, libc::SIGUSR1), (false, false));
    drop((parent, child));

    let root = TestDir::new();
    let (mut parent, mut child, _run) = xsig_parent_and_child(&root, true);
    let child_pid = child.state.pid;
    let thread = child.thread_child(child_pid + 1).unwrap();
    let tid = thread.state.tid;
    for (number, signal, reason) in [
        (
            libc::SYS_kill,
            libc::SIGKILL,
            SignalRefusal::SIGKILL_OTHER_PROCESS,
        ),
        (
            libc::SYS_tgkill,
            libc::SIGKILL,
            SignalRefusal::SIGKILL_OTHER_PROCESS,
        ),
        (libc::SYS_kill, 34, SignalRefusal::REALTIME_OR_SIGCHLD),
        (
            libc::SYS_tgkill,
            libc::SIGCHLD,
            SignalRefusal::REALTIME_OR_SIGCHLD,
        ),
        (libc::SYS_kill, libc::SIGTSTP, SignalRefusal::STOP),
        (libc::SYS_tgkill, libc::SIGTTIN, SignalRefusal::STOP),
    ] {
        let result = if number == libc::SYS_kill {
            xsig_kill(&mut parent, child_pid, signal)
        } else {
            xsig_tgkill(&mut parent, child_pid, tid, signal)
        };
        assert_eq!(result, negative_errno(libc::ENOSYS), "{number} {signal}");
        assert_eq!(
            parent.take_unsupported_refusal(),
            xsig_refusal(reason),
            "{number} {signal}"
        );
    }
    assert!(
        child
            .state
            .process_signals
            .lock()
            .unwrap()
            .shared_pending
            .is_empty()
    );
    assert!(thread.state.thread_signals.lock().pending.is_empty());

    // Caught and blocked in the child, so what is queued stays queued.
    for signal in [libc::SIGCONT, libc::SIGTSTP] {
        test_install_signal_action(&child.state, signal, custom_action(0x1000));
        test_block_signal(&mut child.state, signal);
    }
    assert_eq!(xsig_kill(&mut parent, child_pid, libc::SIGCONT), 0);
    assert_eq!(xsig_tgkill(&mut parent, child_pid, tid, libc::SIGCONT), 0);
    assert_eq!(xsig_queued(&child, libc::SIGCONT), (true, false));
    assert_eq!(xsig_queued(&thread, libc::SIGCONT), (true, true));
    // SIGTTIN keeps its default action: refused, and SIGCONT stays.
    assert_eq!(
        xsig_kill(&mut parent, child_pid, libc::SIGTTIN),
        negative_errno(libc::ENOSYS)
    );
    assert_eq!(xsig_queued(&thread, libc::SIGCONT), (true, true));
    assert_eq!(xsig_kill(&mut parent, child_pid, libc::SIGTSTP), 0);
    assert_eq!(xsig_queued(&thread, libc::SIGCONT), (false, false));
    assert_eq!(xsig_queued(&child, libc::SIGTSTP), (true, false));
    assert_eq!(xsig_tgkill(&mut parent, child_pid, tid, libc::SIGTSTP), 0);
    assert_eq!(xsig_queued(&thread, libc::SIGTSTP), (true, true));
    assert_eq!(xsig_kill(&mut parent, child_pid, libc::SIGCONT), 0);
    assert_eq!(xsig_queued(&thread, libc::SIGTSTP), (false, false));
    assert_eq!(xsig_queued(&child, libc::SIGCONT), (true, false));
}

/// The target is revalidated under its own transaction: a process lifetime
/// or task lifetime the sender's lookup did not find there is refused, and
/// nothing is queued.
#[test]
fn a_send_to_a_target_that_does_not_match_is_refused() {
    let root = TestDir::new();
    let (parent, child, _run) = xsig_parent_and_child(&root, true);
    let process = child.admitted_signal_identity().process;
    let event = |target| {
        reverie::SignalEvent::new(
            libc::SIGUSR1,
            crate::signal::signal_info_user(libc::SIGUSR1, parent.state.pid, 0, libc::SI_USER),
            target,
        )
        .unwrap()
    };
    let forged_process = reverie::SignalProcessId {
        generation: process.generation + 100,
        ..process
    };
    let mut forged_task = child.admitted_signal_identity();
    forged_task.task_generation += 100;
    for destination in [
        process_signal_publication::SignalDestination::Process(forged_process),
        process_signal_publication::SignalDestination::Thread(forged_task),
    ] {
        assert_eq!(
            parent.signal_registry.send_to_other_process(
                destination,
                event(reverie::SignalTarget::Process { pid: process.tgid })
            ),
            Err(process_signal_publication::UnsentSignal::TargetChanged),
            "{destination:?}"
        );
    }
    assert_eq!(xsig_queued(&child, libc::SIGUSR1), (false, false));
}

/// A send within the sender's process keeps the single-lock path: it never
/// takes another process's transaction, so the hook that runs before that
/// never runs.
#[test]
fn a_send_within_the_senders_process_keeps_its_single_lock_path() {
    let root = TestDir::new();
    let mut leader = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
    let _run = xsig_install(
        &leader,
        true,
        reverie::BackendSignalControlMode::ToolControlled,
    );
    let sibling = leader.thread_child(leader.state.pid + 1).unwrap();
    let pid = leader.state.pid;
    let reached = Arc::new(AtomicU64::new(0));
    process_signal_publication::IMAGE_CLONED_TEST_HOOK.with(|hook| {
        let reached = reached.clone();
        *hook.borrow_mut() = Some(Box::new(move || {
            reached.fetch_add(1, Ordering::SeqCst);
        }));
    });
    assert_eq!(xsig_kill(&mut leader, pid, libc::SIGUSR1), 0);
    assert_eq!(
        xsig_tgkill(&mut leader, pid, sibling.state.tid, libc::SIGUSR2),
        0
    );
    process_signal_publication::IMAGE_CLONED_TEST_HOOK.with(|hook| hook.borrow_mut().take());
    assert_eq!(reached.load(Ordering::SeqCst), 0);
    assert_eq!(xsig_queued(&leader, libc::SIGUSR1), (true, false));
    assert_eq!(xsig_queued(&sibling, libc::SIGUSR2), (false, true));
}

/// A child's exit interleaved with its parent's send, on each side of the
/// moment the send takes the child's transaction. The exit holds the
/// child's transaction while it takes the parent's (`record_process_exit`),
/// so the send must hold neither of them while it waits for the other.
/// - The exit runs to its end before the send takes the child's
///   transaction: no deadlock, and the send finds the child gone, refused by
///   name with nothing queued.
/// - The exit starts while the send holds the child's transaction: it waits,
///   the send queues the signal and answers 0, and then the exit completes.
#[test]
fn a_childs_exit_interleaved_with_its_parents_send_neither_deadlocks_nor_loses_the_answer() {
    use std::sync::mpsc::RecvTimeoutError;
    use std::time::Duration;
    for held in [false, true] {
        let root = TestDir::new();
        let (mut parent, child, _run) = xsig_parent_and_child(&root, true);
        let child_pid = child.state.pid;
        let child = Arc::new(Mutex::new(Some(child)));
        let exiting = Arc::new(Mutex::new(None));
        let (exited, exit_seen) = std::sync::mpsc::channel();
        let hook = {
            let (child, exiting) = (child.clone(), exiting.clone());
            move || {
                let mut child = child.lock().unwrap().take().expect("one exit");
                let exited = exited.clone();
                let thread = std::thread::spawn(move || {
                    let exit = commit_test_exit(&mut child, 0, true);
                    // Where the send held the child's transaction, nobody
                    // is listening by now: the join reports the exit.
                    let _ = exited.send(());
                    (child, exit)
                });
                if held {
                    // It needs the child's transaction, which the send holds.
                    assert_eq!(
                        exit_seen.recv_timeout(Duration::from_millis(200)),
                        Err(RecvTimeoutError::Timeout),
                        "the child exited while the send held its transaction"
                    );
                } else {
                    exit_seen
                        .recv_timeout(Duration::from_secs(60))
                        .expect("the child's exit deadlocked against its parent's send");
                }
                *exiting.lock().unwrap() = Some(thread);
            }
        };
        let slot = if held {
            &process_signal_publication::TRANSACTION_HELD_TEST_HOOK
        } else {
            &process_signal_publication::IMAGE_CLONED_TEST_HOOK
        };
        slot.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
        let result = xsig_kill(&mut parent, child_pid, libc::SIGUSR1);
        slot.with(|slot| slot.borrow_mut().take());
        let (child, exit) = exiting
            .lock()
            .unwrap()
            .take()
            .expect("the hook ran")
            .join()
            .unwrap();
        assert_eq!(exit.status, ExitStatus::Exited(0));
        let queued = xsig_queued(&child, libc::SIGUSR1);
        if held {
            assert_eq!(result, 0);
            assert_eq!(queued, (true, false), "queued before the exit");
        } else {
            assert_eq!(result, negative_errno(libc::ENOSYS));
            assert_eq!(
                parent.take_unsupported_refusal(),
                xsig_refusal(SignalRefusal::TARGET_CHANGED)
            );
            assert_eq!(queued, (false, false));
        }
    }
}

/// With the request, a signal through the id of another process's thread
/// that does not lead it waits in that process's shared queue, as
/// `kill_pid_info_type` signals the task's thread group, for `kill` and
/// `rt_sigqueueinfo` alike. The siginfo `kill` builds names the sender's
/// thread group, also when a thread that does not lead its process sends.
#[test]
fn a_signal_through_another_processs_thread_id_waits_in_its_shared_queue() {
    let root = TestDir::new();
    let (mut parent, child, _run) = xsig_parent_and_child(&root, true);
    let (pid, child_pid) = (parent.state.pid, child.state.pid);
    let thread = child.thread_child(child_pid + 1).unwrap();
    let tid = thread.state.tid;
    let mut sibling = parent.thread_child(child_pid + 2).unwrap();
    assert_eq!(xsig_kill(&mut sibling, tid, libc::SIGUSR1), 0);
    assert_eq!(sibling.take_unsupported_refusal(), None);
    assert_eq!(xsig_rt_sigqueueinfo(&mut parent, tid, libc::SIGUSR2, 5), 0);
    assert_eq!(parent.take_unsupported_refusal(), None);
    for signal in [libc::SIGUSR1, libc::SIGUSR2] {
        assert_eq!(xsig_queued(&thread, signal), (true, false), "{signal}");
    }
    assert_eq!(
        pss_take(&child, libc::SIGUSR1, true),
        Some((libc::SI_USER, pid, 0))
    );
    assert_eq!(
        pss_take(&child, libc::SIGUSR2, true),
        Some((libc::SI_QUEUE, 0, 0))
    );
}

/// A standalone sender names the run's ID, not root. The standalone
/// task registers first, because the registry learns the run's ID from
/// whichever task registers first and a tool-hosted fixture would pin
/// root over every fault in this batch.
#[test]
fn a_standalone_signal_to_another_process_names_the_stored_uid() {
    let root = TestDir::new();
    let table = Arc::new(
        crate::extension::ExtensionTableBuilder::standalone(
            crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111]),
        )
        .build(),
    );
    let mut parent = ElfExecutor::new(test_state_with_table(&root.0, table), false);
    let _run = xsig_install(
        &parent,
        true,
        reverie::BackendSignalControlMode::ToolControlled,
    );
    let mut child = parent
        .fork_child(parent.state.pid + 1, false, false)
        .unwrap();
    let (pid, child_pid) = (parent.state.pid, child.state.pid);
    assert_eq!(xsig_kill(&mut parent, child_pid, libc::SIGUSR1), 0);
    let _permit = xsig_permit(&child, 1);
    let pending = child
        .take_pending_signal_for_delivery()
        .unwrap()
        .expect("SIGUSR1");
    assert_eq!(xsig_sender(&pending), (libc::SI_USER, pid, 4321));
}

fn wake_mark(
    registry: &crate::executor::process_signal_publication::ProcessSignalRegistry,
    counter: u64,
    eligible: Arc<std::sync::atomic::AtomicBool>,
) -> Arc<crate::executor::process_signal_publication::HostWaitMark> {
    let mark = Arc::new(crate::executor::process_signal_publication::HostWaitMark {
        host_tid: crate::r#unsafe::arm_host_wait_wake(),
        pid: 7,
        counter,
        process_eligible: Arc::new(|| false),
        own_eligible: Arc::new(move || eligible.load(std::sync::atomic::Ordering::SeqCst)),
        interrupted: std::sync::atomic::AtomicBool::new(false),
        settled: std::sync::atomic::AtomicBool::new(false),
    });
    registry
        .host_waits
        .lock()
        .unwrap()
        .insert(7, mark.clone());
    mark
}

fn wake_arrives(mark: &crate::executor::process_signal_publication::HostWaitMark) -> bool {
    let start = std::time::Instant::now();
    while start.elapsed() < std::time::Duration::from_secs(5) {
        if mark.interrupted.load(std::sync::atomic::Ordering::SeqCst) {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    false
}

#[test]
fn an_own_queue_signal_between_the_last_look_and_removal_still_wakes() {
    let registry = Arc::new(crate::executor::process_signal_publication::ProcessSignalRegistry::default());
    let eligible = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mark = wake_mark(&registry, 1, eligible.clone());
    let (hook_registry, hook_mark) = (registry.clone(), mark.clone());
    *registry.own_wake_before_removal.lock().unwrap() = Some(Arc::new(move || {
        eligible.store(true, std::sync::atomic::Ordering::SeqCst);
        hook_registry.keep_waking(vec![(7, hook_mark.clone())]);
    }));
    registry.keep_waking(vec![(7, mark.clone())]);
    assert!(wake_arrives(&mark), "the second signal lost its wake");
}

#[test]
fn an_own_queue_signal_for_the_next_call_wakes_that_call() {
    let registry = Arc::new(crate::executor::process_signal_publication::ProcessSignalRegistry::default());
    let first = wake_mark(
        &registry,
        1,
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
    );
    let second = Arc::new(std::sync::Mutex::new(None));
    let (hook_registry, hook_second) = (registry.clone(), second.clone());
    *registry.own_wake_before_removal.lock().unwrap() = Some(Arc::new(move || {
        let mark = wake_mark(
            &hook_registry,
            2,
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
        );
        *hook_second.lock().unwrap() = Some(mark.clone());
        hook_registry.keep_waking(vec![(7, mark)]);
    }));
    registry.keep_waking(vec![(7, first)]);
    let start = std::time::Instant::now();
    let mark = loop {
        if let Some(mark) = second.lock().unwrap().clone() {
            break mark;
        }
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
        std::thread::sleep(std::time::Duration::from_millis(5));
    };
    assert!(wake_arrives(&mark), "the next call lost its wake");
}


#[test]
fn a_wake_loop_retries_when_its_thread_cannot_start() {
    let registry = Arc::new(crate::executor::process_signal_publication::ProcessSignalRegistry::default());
    let eligible = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let mark = wake_mark(&registry, 1, eligible);
    registry.wake_spawn_fails.store(true, std::sync::atomic::Ordering::SeqCst);
    registry.keep_waking(vec![(7, mark.clone())]);
    assert!(wake_arrives(&mark), "the retried thread woke the call");
}

#[test]
fn a_process_wake_does_not_wait_for_its_sender() {
    let registry = Arc::new(crate::executor::process_signal_publication::ProcessSignalRegistry::default());
    let eligible = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let sender = wake_mark(&registry, 1, eligible);
    registry.host_waits.lock().unwrap().remove(&7);
    registry.wake_spawn_fails.store(true, std::sync::atomic::Ordering::SeqCst);
    registry.wake_process(7, Some((7, sender)));
}

#[test]
fn a_standalone_kill_reaches_another_guest_process() {
    let root = TestDir::new();
    let table = Arc::new(
        crate::extension::ExtensionTableBuilder::standalone(
            crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111]),
        )
        .build(),
    );
    let mut parent = ElfExecutor::new(test_state_with_table(&root.0, table), false);
    let mut child = parent
        .fork_child(parent.state.pid + 1, false, false)
        .unwrap();
    let (pid, child_pid) = (parent.state.pid, child.state.pid);
    assert_eq!(xsig_kill(&mut parent, child_pid, libc::SIGTERM), 0);
    assert_eq!(parent.take_unsupported_refusal(), None);
    let pending = child
        .take_pending_signal_for_delivery()
        .unwrap()
        .expect("SIGTERM at the child's own boundary");
    assert_eq!(pending.event.signal(), libc::SIGTERM);
    assert_eq!(xsig_sender(&pending), (libc::SI_USER, pid, 4321));
    // A thread of the child is reachable too, on its own queue.
    let mut thread = child.thread_child(child_pid + 1).unwrap();
    assert_eq!(
        xsig_tgkill(&mut parent, child_pid, thread.state.tid, libc::SIGUSR1),
        0
    );
    assert_eq!(
        thread
            .take_pending_signal_for_delivery()
            .unwrap()
            .expect("SIGUSR1")
            .event
            .signal(),
        libc::SIGUSR1
    );
}

/// A waiting target notices, whatever host call it's in. The sender
/// ends the marked call and keeps at it until the mark changes, so
/// read, poll, wait4 and both futex waits return EINTR.
#[test]
fn a_standalone_kill_ends_a_sleep_and_a_futex_wait() {
    for wait in ["futex", "bitset", "read", "poll", "wait4", "tee"] {
        let root = TestDir::new();
        let table = Arc::new(
            crate::extension::ExtensionTableBuilder::standalone(
                crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111]),
            )
            .build(),
        );
        let mut parent = ElfExecutor::new(test_state_with_table(&root.0, table), false);
        let mut child = parent
            .fork_child(parent.state.pid + 1, false, false)
            .unwrap();
        let child_pid = child.state.pid;
        let worker = std::thread::spawn(move || {
            let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
            let started = std::time::Instant::now();
            memory.map_user_range(0, PAGE_SIZE, false).unwrap();
            memory.enable_user_access();
            let result = match wait {
                "read" | "poll" | "tee" => {
                    assert_eq!(
                        child.execute(
                            &SyscallRequest::new(libc::SYS_pipe2 as u64, [0x100, 0, 0, 0, 0, 0]),
                            &memory
                        ),
                        0
                    );
                    let mut fds = [0u8; 8];
                    memory.read_exact(0x100, &mut fds).unwrap();
                    let read_fd = i32::from_ne_bytes(fds[..4].try_into().unwrap());
                    if wait == "tee" {
                        assert_eq!(child.execute(&SyscallRequest::new(libc::SYS_pipe2 as u64, [0x300, 0, 0, 0, 0, 0]), &memory), 0);
                        let mut out = [0u8; 8]; memory.read_exact(0x300, &mut out).unwrap();
                        let write_fd = i32::from_ne_bytes(out[4..].try_into().unwrap());
                        child.execute(&SyscallRequest::new(libc::SYS_tee as u64, [read_fd as u64, write_fd as u64, 16, 0, 0, 0]), &memory)
                    } else if wait == "read" {
                        child.execute(
                            &SyscallRequest::new(
                                libc::SYS_read as u64,
                                [read_fd as u64, 0x200, 16, 0, 0, 0],
                            ),
                            &memory,
                        )
                    } else {
                        write_struct(
                            &ProviderMemory(&memory),
                            0x200,
                            &libc::pollfd {
                                fd: read_fd,
                                events: libc::POLLIN,
                                revents: 0,
                            },
                        );
                        child.execute(
                            &SyscallRequest::new(
                                libc::SYS_poll as u64,
                                [0x200, 1, u64::MAX, 0, 0, 0],
                            ),
                            &memory,
                        )
                    }
                }
                "wait4" => {
                    let _grandchild = child
                        .fork_child(child.state.pid + 10, false, false)
                        .unwrap();
                    child.execute(
                        &SyscallRequest::new(libc::SYS_wait4 as u64, [u64::MAX, 0x100, 0, 0, 0, 0]),
                        &memory,
                    )
                }
                _ => child.execute(
                    &SyscallRequest::new(
                        libc::SYS_futex as u64,
                        [
                            0x100,
                            if wait == "bitset" {
                                libc::FUTEX_WAIT_BITSET as u64
                            } else {
                                libc::FUTEX_WAIT as u64
                            },
                            0,
                            0,
                            0,
                            u32::MAX as u64,
                        ],
                    ),
                    &memory,
                ),
            };
            (result, started.elapsed(), child)
        });
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert_eq!(
            xsig_kill(&mut parent, child_pid, libc::SIGTERM),
            0,
            "{wait}"
        );
        let (result, elapsed, mut child) = worker.join().unwrap();
        assert_eq!(result, negative_errno(libc::EINTR), "{wait}");
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "{wait}: {elapsed:?}"
        );
        assert_eq!(
            child
                .take_pending_signal_for_delivery()
                .unwrap()
                .expect("SIGTERM")
                .event
                .signal(),
            libc::SIGTERM
        );
    }
    // A standalone sleep is logical here, so nobody waits in it: a
    // signal already pending interrupts it with the whole request
    // remaining, and otherwise it returns at once.
    let root = TestDir::new();
    let table = Arc::new(
        crate::extension::ExtensionTableBuilder::standalone(
            crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111]),
        )
        .build(),
    );
    let mut parent = ElfExecutor::new(test_state_with_table(&root.0, table), false);
    let mut child = parent
        .fork_child(parent.state.pid + 1, false, false)
        .unwrap();
    assert_eq!(xsig_kill(&mut parent, child.state.pid, libc::SIGTERM), 0);
    let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    write_struct(
        &ProviderMemory(&memory),
        0x100,
        &libc::timespec {
            tv_sec: 30,
            tv_nsec: 0,
        },
    );
    assert_eq!(
        child.execute(
            &SyscallRequest::new(libc::SYS_nanosleep as u64, [0x100, 0x200, 0, 0, 0, 0]),
            &memory
        ),
        negative_errno(libc::EINTR)
    );
}

/// The same gate lifts the refusal for a process-directed signal to
/// one's own process with several threads. It waits in the shared
/// queue until a thread's boundary takes it.
#[test]
fn a_standalone_threaded_process_can_signal_itself() {
    let root = TestDir::new();
    let table = Arc::new(
        crate::extension::ExtensionTableBuilder::standalone(
            crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111]),
        )
        .build(),
    );
    let mut leader = ElfExecutor::new(test_state_with_table(&root.0, table), false);
    let mut sibling = leader.thread_child(leader.state.pid + 1).unwrap();
    let pid = leader.state.pid;
    assert_eq!(xsig_kill(&mut leader, pid, libc::SIGUSR1), 0);
    assert_eq!(leader.take_unsupported_refusal(), None);
    assert_eq!(
        sibling
            .take_pending_signal_for_delivery()
            .unwrap()
            .expect("SIGUSR1")
            .event
            .signal(),
        libc::SIGUSR1
    );
}

/// A target that blocks the signal stays asleep, and a requeued
/// waiter still belongs to the second word: one host call means the
/// kernel queue never loses it.
#[test]
fn a_blocked_standalone_signal_wakes_nobody_and_requeue_survives() {
    let root = TestDir::new();
    let table = Arc::new(
        crate::extension::ExtensionTableBuilder::standalone(
            crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111]),
        )
        .build(),
    );
    let mut parent = ElfExecutor::new(test_state_with_table(&root.0, table), false);
    let mut child = parent
        .fork_child(parent.state.pid + 1, false, false)
        .unwrap();
    child.state.thread_signals.lock().blocked = test_sigset(&[libc::SIGTERM]);
    let child_pid = child.state.pid;
    let (done, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
        memory.map_user_range(0, PAGE_SIZE, false).unwrap();
        memory.enable_user_access();
        let r = child.execute(
            &SyscallRequest::new(
                libc::SYS_futex as u64,
                [0x100, libc::FUTEX_WAIT as u64, 0, 0, 0, 0],
            ),
            &memory,
        );
        let _ = done.send(r);
    });
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert_eq!(xsig_kill(&mut parent, child_pid, libc::SIGTERM), 0);
    assert!(
        rx.recv_timeout(std::time::Duration::from_millis(300))
            .is_err(),
        "blocked target woke"
    );
    assert_eq!(xsig_kill(&mut parent, child_pid, libc::SIGUSR1), 0);
    assert_eq!(
        rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(),
        negative_errno(libc::EINTR)
    );
}

#[test]
fn a_standalone_requeued_waiter_still_belongs_to_the_second_word() {
    let root = TestDir::new();
    let table = Arc::new(
        crate::extension::ExtensionTableBuilder::standalone(
            crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111]),
        )
        .build(),
    );
    let mut parent = ElfExecutor::new(test_state_with_table(&root.0, table), false);
    let mut child = parent
        .fork_child(parent.state.pid + 1, false, false)
        .unwrap();
    let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    memory.map_user_range(0, PAGE_SIZE, false).unwrap();
    memory.enable_user_access();
    let waiting = memory.clone();
    let (done, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = done.send(child.execute(
            &SyscallRequest::new(
                libc::SYS_futex as u64,
                [0x100, libc::FUTEX_WAIT as u64, 0, 0, 0, 0],
            ),
            &waiting,
        ));
    });
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert_eq!(
        parent.execute(
            &SyscallRequest::new(
                libc::SYS_futex as u64,
                [0x100, libc::FUTEX_REQUEUE as u64, 0, 1, 0x200, 0]
            ),
            &memory
        ),
        1
    );
    std::thread::sleep(std::time::Duration::from_millis(50));
    assert_eq!(
        parent.execute(
            &SyscallRequest::new(
                libc::SYS_futex as u64,
                [0x200, libc::FUTEX_WAKE as u64, 1, 0, 0, 0]
            ),
            &memory
        ),
        1
    );
    assert_eq!(
        rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(),
        0
    );
}

#[test]
fn a_standalone_signal_queued_before_the_wait_still_ends_it() {
    let root = TestDir::new();
    let table = Arc::new(
        crate::extension::ExtensionTableBuilder::standalone(
            crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111]),
        )
        .build(),
    );
    let mut parent = ElfExecutor::new(test_state_with_table(&root.0, table), false);
    let mut child = parent
        .fork_child(parent.state.pid + 1, false, false)
        .unwrap();
    assert_eq!(xsig_kill(&mut parent, child.state.pid, libc::SIGTERM), 0);
    let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    memory.map_user_range(0, PAGE_SIZE, false).unwrap();
    memory.enable_user_access();
    assert_eq!(
        child.execute(
            &SyscallRequest::new(
                libc::SYS_futex as u64,
                [0x100, libc::FUTEX_WAIT as u64, 0, 0, 0, 0]
            ),
            &memory
        ),
        negative_errno(libc::EINTR)
    );
}

#[test]
fn a_standalone_wake_survives_a_slow_start_and_keeps_its_calls_apart() {
    let root = TestDir::new();
    let table = Arc::new(
        crate::extension::ExtensionTableBuilder::standalone(
            crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111]),
        )
        .build(),
    );
    let mut parent = ElfExecutor::new(test_state_with_table(&root.0, table), false);
    let mut child = parent
        .fork_child(parent.state.pid + 1, false, false)
        .unwrap();
    let child_pid = child.state.pid;
    // The waiter spends more than a second between its mark and its
    // host call, and the signal queues near the start of that gap.
    // A wake loop that gave up after 500 tries of 2 ms would make
    // its last wake before the call began, so the guest would sleep
    // for good; restoring that limit makes this case time out.
    let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    memory.map_user_range(0, PAGE_SIZE, false).unwrap();
    memory.enable_user_access();
    child
        .signal_registry
        .host_wait_delay_ms
        .store(1500, std::sync::atomic::Ordering::SeqCst);
    let (done, rx) = std::sync::mpsc::channel();
    let waiting = memory.clone();
    std::thread::spawn(move || {
        let _ = done.send((
            child.execute(
                &SyscallRequest::new(
                    libc::SYS_futex as u64,
                    [0x100, libc::FUTEX_WAIT as u64, 0, 0, 0, 0],
                ),
                &waiting,
            ),
            child,
        ));
    });
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert_eq!(xsig_kill(&mut parent, child_pid, libc::SIGTERM), 0);
    let (result, mut child) = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("the wakes outlast the gap");
    assert_eq!(result, negative_errno(libc::EINTR));
    assert!(child.take_pending_signal_for_delivery().unwrap().is_some());
    // Repeated signals with a wait between each: every EINTR has the
    // signal that belongs to it.
    for _ in 0..20 {
        let (done, rx) = std::sync::mpsc::channel();
        let waiting = memory.clone();
        let mut waiter = child.fork_child(child_pid + 100, false, false).unwrap();
        let waiter_pid = waiter.state.pid;
        std::thread::spawn(move || {
            let _ = done.send((
                waiter.execute(
                    &SyscallRequest::new(
                        libc::SYS_futex as u64,
                        [0x200, libc::FUTEX_WAIT as u64, 0, 0, 0, 0],
                    ),
                    &waiting,
                ),
                waiter,
            ));
        });
        std::thread::sleep(std::time::Duration::from_millis(10));
        assert_eq!(xsig_kill(&mut parent, waiter_pid, libc::SIGUSR1), 0);
        let (result, mut waiter) = rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        assert_eq!(result, negative_errno(libc::EINTR));
        assert_eq!(
            waiter
                .take_pending_signal_for_delivery()
                .unwrap()
                .expect("its signal")
                .event
                .signal(),
            libc::SIGUSR1
        );
    }
}

/// Two threads of one process wait, and the lower one is already being woken
/// for a signal to the process when the other one gets a signal of its own.
/// Both have to return with a signal.
#[test]
fn a_standalone_signal_to_one_thread_wakes_it_beside_a_waiting_sibling() {
    let root = TestDir::new();
    let table = Arc::new(
        crate::extension::ExtensionTableBuilder::standalone(
            crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111]),
        )
        .build(),
    );
    let mut parent = ElfExecutor::new(test_state_with_table(&root.0, table), false);
    let child = parent
        .fork_child(parent.state.pid + 1, false, false)
        .unwrap();
    let child_pid = child.state.pid;
    let sibling = child.thread_child(child_pid + 1).unwrap();
    let registry = child.signal_registry.clone();
    let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    memory.map_user_range(0, PAGE_SIZE, false).unwrap();
    memory.enable_user_access();
    let wait = |mut executor: ElfExecutor, word: u64| {
        let memory = memory.clone();
        let (done, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let result = executor.execute(
                &SyscallRequest::new(
                    libc::SYS_futex as u64,
                    [word, libc::FUTEX_WAIT as u64, 0, 0, 0, 0],
                ),
                &memory,
            );
            let taken = executor.take_pending_signal_for_delivery().unwrap();
            let _ = done.send((result, taken.map(|pending| pending.event.signal())));
        });
        rx
    };
    // The leader's call spends 1 s between its mark and the host call, so its
    // signal stays queued while the sibling gets one.
    registry
        .host_wait_delay_ms
        .store(1000, std::sync::atomic::Ordering::SeqCst);
    let leader = wait(child, 0x100);
    std::thread::sleep(std::time::Duration::from_millis(100));
    let sibling = wait(sibling, 0x200);
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert_eq!(xsig_kill(&mut parent, child_pid, libc::SIGUSR1), 0);
    assert_eq!(
        xsig_tgkill(&mut parent, child_pid, child_pid + 1, libc::SIGUSR2),
        0
    );
    let eintr = negative_errno(libc::EINTR);
    let (result, signal) = leader
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("the leader returns");
    assert_eq!(result, eintr);
    assert_eq!(signal, Some(libc::SIGUSR1));
    let (result, signal) = sibling
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("the sibling returns");
    assert_eq!(result, eintr);
    assert_eq!(signal, Some(libc::SIGUSR2));
}

/// A leader and a sibling of one standalone process, and its parent.
fn xsig_two_threads() -> (TestDir, ElfExecutor, ElfExecutor, ElfExecutor, GuestMemory) {
    let root = TestDir::new();
    let table = Arc::new(
        crate::extension::ExtensionTableBuilder::standalone(
            crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111]),
        )
        .build(),
    );
    let parent = ElfExecutor::new(test_state_with_table(&root.0, table), false);
    let leader = parent
        .fork_child(parent.state.pid + 1, false, false)
        .unwrap();
    let sibling = leader.thread_child(leader.state.pid + 1).unwrap();
    let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    memory.map_user_range(0, PAGE_SIZE, false).unwrap();
    memory.enable_user_access();
    (root, parent, leader, sibling, memory)
}

/// Runs one call on a thread of its own; answers with its result and the
/// signal that the guest thread takes after it.
fn xsig_call_aside(
    mut executor: ElfExecutor,
    memory: &GuestMemory,
    number: i64,
    args: [u64; 6],
) -> std::sync::mpsc::Receiver<(i64, Option<i32>, ElfExecutor)> {
    let memory = memory.clone();
    let (done, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let result = executor.execute(&SyscallRequest::new(number as u64, args), &memory);
        // A thread that ended doesn't look at its signals any more.
        let taken = (number != libc::SYS_exit)
            .then(|| executor.take_pending_signal_for_delivery().unwrap())
            .flatten()
            .map(|pending| pending.event.signal());
        // The executor stays alive, as a runner's first thread does.
        let _ = done.send((result, taken, executor));
    });
    rx
}

const XSIG_WAIT: [u64; 6] = [0x200, libc::FUTEX_WAIT as u64, 0, 0, 0, 0];

/// The thread that is being woken for a signal to the process may not take it:
/// its call blocks the signal, or ends the thread. Linux then hands the signal
/// to another thread, and so must the wake.
#[test]
fn a_standalone_process_signal_moves_on_when_its_thread_cannot_take_it() {
    let calls = [
        (
            libc::SYS_rt_sigprocmask,
            [libc::SIG_BLOCK as u64, 0x300, 0, 8, 0, 0],
        ),
        (libc::SYS_exit, [0; 6]),
    ];
    for (number, args) in calls {
        let (_root, mut parent, leader, sibling, memory) = xsig_two_threads();
        write_struct(
            &ProviderMemory(&memory),
            0x300,
            &(1_u64 << (libc::SIGUSR1 - 1)),
        );
        let pid = leader.state.pid;
        // The leader's call is marked for 0.5 s before it runs.
        leader
            .signal_registry
            .host_wait_delay_ms
            .store(500, std::sync::atomic::Ordering::SeqCst);
        let first = xsig_call_aside(leader, &memory, number, args);
        std::thread::sleep(std::time::Duration::from_millis(100));
        let second = xsig_call_aside(sibling, &memory, libc::SYS_futex, XSIG_WAIT);
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert_eq!(xsig_kill(&mut parent, pid, libc::SIGUSR1), 0);
        let (_, taken, _leader) = first
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the leader's call ends");
        assert_eq!(taken, None, "the leader doesn't take it");
        let answer = second
            .recv_timeout(std::time::Duration::from_secs(30))
            .unwrap_or_else(|_| panic!("call {number}: nobody wakes the sibling"));
        assert_eq!(
            (answer.0, answer.1),
            (negative_errno(libc::EINTR), Some(libc::SIGUSR1))
        );
    }
}

/// A thread that starts to wait while another one is being woken for a signal
/// to the process keeps waiting: the signal is the other one's.
#[test]
fn a_standalone_process_signal_interrupts_one_thread() {
    let (_root, mut parent, leader, sibling, memory) = xsig_two_threads();
    let (pid, tid) = (leader.state.pid, sibling.state.tid);
    leader
        .signal_registry
        .host_wait_delay_ms
        .store(500, std::sync::atomic::Ordering::SeqCst);
    let first = xsig_call_aside(
        leader,
        &memory,
        libc::SYS_futex,
        [0x100, libc::FUTEX_WAIT as u64, 0, 0, 0, 0],
    );
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert_eq!(xsig_kill(&mut parent, pid, libc::SIGUSR1), 0);
    std::thread::sleep(std::time::Duration::from_millis(100));
    let second = xsig_call_aside(sibling, &memory, libc::SYS_futex, XSIG_WAIT);
    let answer = first
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("the leader returns");
    assert_eq!(
        (answer.0, answer.1),
        (negative_errno(libc::EINTR), Some(libc::SIGUSR1))
    );
    assert!(
        second
            .recv_timeout(std::time::Duration::from_millis(500))
            .is_err(),
        "the sibling was interrupted without a signal"
    );
    assert_eq!(xsig_tgkill(&mut parent, pid, tid, libc::SIGUSR2), 0);
    let answer = second
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("the sibling's own signal wakes it");
    assert_eq!(
        (answer.0, answer.1),
        (negative_errno(libc::EINTR), Some(libc::SIGUSR2))
    );
}

/// A thread that signals its own process takes the signal when its call
/// returns, so a sibling that waits isn't interrupted for it.
#[test]
fn a_standalone_thread_that_signals_its_process_leaves_the_sibling_waiting() {
    let (_root, mut parent, leader, mut sibling, memory) = xsig_two_threads();
    let pid = leader.state.pid;
    let waits = xsig_call_aside(leader, &memory, libc::SYS_futex, XSIG_WAIT);
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert_eq!(xsig_kill(&mut sibling, pid, libc::SIGUSR1), 0);
    // The thread is held up between its call and its look at the signals.
    std::thread::sleep(std::time::Duration::from_millis(300));
    let taken = sibling.take_pending_signal_for_delivery().unwrap();
    assert_eq!(
        taken.map(|pending| pending.event.signal()),
        Some(libc::SIGUSR1),
        "the sender takes it"
    );
    assert!(
        waits
            .recv_timeout(std::time::Duration::from_millis(500))
            .is_err(),
        "the sibling was interrupted for it"
    );
    assert_eq!(xsig_tgkill(&mut parent, pid, pid, libc::SIGUSR2), 0);
    let answer = waits
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("its own signal wakes it");
    assert_eq!(
        (answer.0, answer.1),
        (negative_errno(libc::EINTR), Some(libc::SIGUSR2))
    );
}

/// Publication wakes too, not only a guest's kill: an alarm the run
/// publishes ends a futex wait, which is what an event loop needs.
#[test]
fn a_published_alarm_ends_a_standalone_futex_wait() {
    let root = TestDir::new();
    let table = Arc::new(
        crate::extension::ExtensionTableBuilder::standalone(
            crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111]),
        )
        .build(),
    );
    let mut child = ElfExecutor::new(test_state_with_table(&root.0, table), false);
    let control = child.backend_signal_control().process;
    let process = child.signal_task_identity().unwrap().process;
    let (done, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
        memory.map_user_range(0, PAGE_SIZE, false).unwrap();
        memory.enable_user_access();
        let _ = done.send(child.execute(
            &SyscallRequest::new(
                libc::SYS_futex as u64,
                [0x100, libc::FUTEX_WAIT as u64, 0, 0, 0, 0],
            ),
            &memory,
        ));
    });
    std::thread::sleep(std::time::Duration::from_millis(100));
    let mut info = [0; reverie::SIGNAL_INFO_SIZE];
    info[..4].copy_from_slice(&libc::SIGALRM.to_ne_bytes());
    info[8..12].copy_from_slice(&libc::SI_KERNEL.to_ne_bytes());
    let event = reverie::SignalEvent::new(
        libc::SIGALRM,
        info,
        reverie::SignalTarget::Process { pid: process.tgid },
    )
    .unwrap();
    assert!(matches!(
        control.publish_alarm(process, event),
        reverie::ProcessSignalPublicationResult::Committed(_)
    ));
    assert_eq!(
        rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(),
        negative_errno(libc::EINTR)
    );
}
#[test]
fn a_standalone_sigsuspend_waits_for_the_signal() {
    let root = TestDir::new();
    let table = Arc::new(
        crate::extension::ExtensionTableBuilder::standalone(
            crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111]),
        )
        .build(),
    );
    let mut parent = ElfExecutor::new(test_state_with_table(&root.0, table), false);
    let mut child = parent
        .fork_child(parent.state.pid + 1, false, false)
        .unwrap();
    let child_pid = child.state.pid;
    let (done, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
        let _ = done.send(child.execute(
            &SyscallRequest::new(libc::SYS_rt_sigsuspend as u64, [0x100, 8, 0, 0, 0, 0]),
            &memory,
        ));
    });
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert!(rx.try_recv().is_err());
    assert_eq!(xsig_kill(&mut parent, child_pid, libc::SIGTERM), 0);
    assert_eq!(
        rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(),
        negative_errno(libc::EINTR)
    );
}

#[test]
fn sigsuspend_ends_when_another_thread_ends_the_process() {
    let root = TestDir::new();
    let table = Arc::new(
        crate::extension::ExtensionTableBuilder::standalone(
            crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111]),
        )
        .build(),
    );
    let leader = ElfExecutor::new(test_state_with_table(&root.0, table), false);
    let mut waiting = leader.thread_child(leader.state.tid + 1).unwrap();
    let mut exiting = leader.thread_child(leader.state.tid + 2).unwrap();
    let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    memory.map_user_range(0, PAGE_SIZE, false).unwrap();
    memory.enable_user_access();
    let (done, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = done.send(waiting.execute(
            &SyscallRequest::new(
                libc::SYS_rt_sigsuspend as u64,
                [0x200, KERNEL_SIGSET_SIZE as u64, 0, 0, 0, 0],
            ),
            &memory,
        ));
    });
    std::thread::sleep(std::time::Duration::from_millis(100));
    exiting.retire_current_thread(reverie::ExitStatus::Exited(0), true);
    rx.recv_timeout(std::time::Duration::from_secs(10))
        .expect("sigsuspend outlived its process");
}


/// Make -j2 blocks SIGCHLD, then waits in pselect6 under a mask that
/// lets it in, watching its jobserver pipe. The child's exit has to
/// end that wait, or make never reaps.
#[test]
fn a_standalone_pselect6_waits_for_sigchld_readiness_and_its_timeout() {
    let root = TestDir::new();
    let setup = |root: &TestDir| {
        let table = Arc::new(
            crate::extension::ExtensionTableBuilder::standalone(
                crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111]),
            )
            .build(),
        );
        let mut parent = ElfExecutor::new(test_state_with_table(&root.0, table), false);
        let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
        memory.map_user_range(0, PAGE_SIZE, false).unwrap();
        memory.enable_user_access();
        assert_eq!(
            parent.execute(
                &SyscallRequest::new(libc::SYS_pipe2 as u64, [0x100, 0, 0, 0, 0, 0]),
                &memory
            ),
            0
        );
        let mut fds = [0u8; 8];
        memory.read(0x100, &mut fds).unwrap();
        let read_fd = i32::from_ne_bytes(fds[..4].try_into().unwrap());
        let write_fd = i32::from_ne_bytes(fds[4..].try_into().unwrap());
        test_catch_signal(&parent.state, libc::SIGCHLD);
        parent
            .state
            .thread_signals
            .lock()
            .blocked
            .insert(libc::SIGCHLD);
        (parent, memory, read_fd, write_fd)
    };
    let arm = |memory: &mut GuestMemory, read_fd: i32, millis: i64| {
        memory
            .write(0x200, &(1_u64 << read_fd).to_ne_bytes())
            .unwrap();
        let mut timeout = [0u8; 16];
        timeout[..8].copy_from_slice(&(millis / 1000).to_ne_bytes());
        timeout[8..].copy_from_slice(&((millis % 1000) * 1_000_000).to_ne_bytes());
        memory.write(0x300, &timeout).unwrap();
        memory.write(0x400, &[0u8; KERNEL_SIGSET_SIZE]).unwrap();
        let mut outer = [0u8; 16];
        outer[..8].copy_from_slice(&0x400_u64.to_ne_bytes());
        outer[8..].copy_from_slice(&(KERNEL_SIGSET_SIZE as u64).to_ne_bytes());
        memory.write(0x500, &outer).unwrap();
        [read_fd as u64 + 1, 0x200, 0, 0, 0x300, 0x500]
    };
    // SIGCHLD under the temporary mask.
    let (mut parent, mut memory, read_fd, _) = setup(&root);
    let mut child = parent
        .fork_child(parent.state.pid + 1, false, false)
        .unwrap();
    let (parent_id, child_id) = (
        parent.signal_task_identity().unwrap().process,
        child.signal_task_identity().unwrap().process,
    );
    let control = parent.backend_signal_control().process;
    let mut args = arm(&mut memory, read_fd, 5000);
    args[4] = 0;
    let (done, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = done.send((
            parent.execute(
                &SyscallRequest::new(libc::SYS_pselect6 as u64, args),
                &memory,
            ),
            parent,
        ));
    });
    std::thread::sleep(std::time::Duration::from_millis(100));
    child.retire_current_thread(reverie::ExitStatus::Exited(0), false);
    assert!(matches!(
        control.publish_child_exit(reverie::ChildExitCompletion {
            parent: parent_id,
            child: child_id,
            status: reverie::ExitStatus::Exited(0),
            waitable: true,
            uid: 4321,
            user_ticks: 0,
            system_ticks: 0
        }),
        reverie::ChildExitPublicationResult::Committed(_)
    ));
    let (result, mut parent) = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("SIGCHLD ends the wait");
    assert_eq!(result, negative_errno(libc::EINTR));
    assert_eq!(
        parent
            .take_pending_signal_for_delivery()
            .unwrap()
            .expect("SIGCHLD")
            .event
            .signal(),
        libc::SIGCHLD
    );
    // Readiness that arrives during the wait.
    let (mut parent, mut memory, read_fd, write_fd) = setup(&root);
    let mut child = parent
        .fork_child(parent.state.pid + 1, false, false)
        .unwrap();
    let args = arm(&mut memory, read_fd, 5000);
    let (done, rx) = std::sync::mpsc::channel();
    let waiting = memory.clone();
    std::thread::spawn(move || {
        let _ = done.send(parent.execute(
            &SyscallRequest::new(libc::SYS_pselect6 as u64, args),
            &waiting,
        ));
    });
    std::thread::sleep(std::time::Duration::from_millis(100));
    memory.write(0x600, b"x").unwrap();
    assert_eq!(
        child.execute(
            &SyscallRequest::new(libc::SYS_write as u64, [write_fd as u64, 0x600, 1, 0, 0, 0]),
            &memory
        ),
        1
    );
    assert_eq!(
        rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap(),
        1
    );
    // A timeout that really expires, and moves the logical clock.
    let (mut parent, mut memory, read_fd, _) = setup(&root);
    let args = arm(&mut memory, read_fd, 50);
    assert_eq!(
        parent.execute(
            &SyscallRequest::new(libc::SYS_pselect6 as u64, args),
            &memory
        ),
        0
    );
    assert_eq!(
        parent.execute(
            &SyscallRequest::new(
                libc::SYS_clock_gettime as u64,
                [libc::CLOCK_MONOTONIC as u64, 0x700, 0, 0, 0, 0]
            ),
            &memory
        ),
        0
    );
    let mut now = [0u8; 16];
    memory.read(0x700, &mut now).unwrap();
    let nanos = i64::from_ne_bytes(now[..8].try_into().unwrap()) * 1_000_000_000
        + i64::from_ne_bytes(now[8..].try_into().unwrap());
    assert!(nanos >= 50_000_000, "logical clock {nanos}");
    // The thread's own mask is back after an ordinary return.
    assert!(
        parent
            .state
            .thread_signals
            .lock()
            .blocked
            .contains(libc::SIGCHLD)
    );
}

#[test]
fn pselect6_sees_a_signal_pending_before_its_mask() {
    let root = TestDir::new();
    let table = Arc::new(
        crate::extension::ExtensionTableBuilder::standalone(
            crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111]),
        )
        .build(),
    );
    let mut parent = ElfExecutor::new(test_state_with_table(&root.0, table), false);
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    memory.map_user_range(0, PAGE_SIZE, false).unwrap();
    memory.enable_user_access();
    assert_eq!(
        parent.execute(
            &SyscallRequest::new(libc::SYS_pipe2 as u64, [0x100, 0, 0, 0, 0, 0]),
            &memory
        ),
        0
    );
    let mut fds = [0u8; 8];
    memory.read(0x100, &mut fds).unwrap();
    let read_fd = i32::from_ne_bytes(fds[..4].try_into().unwrap());
    test_catch_signal(&parent.state, libc::SIGCHLD);
    parent.state.thread_signals.lock().blocked.insert(libc::SIGCHLD);
    let mut child = parent.fork_child(parent.state.pid + 1, false, false).unwrap();
    let (parent_id, child_id) = (
        parent.signal_task_identity().unwrap().process,
        child.signal_task_identity().unwrap().process,
    );
    let control = parent.backend_signal_control().process;
    // The child ends before pselect6 starts, while SIGCHLD is
    // blocked. Nobody will wake the wait for a signal that's
    // already pending, so the call has to look before it sleeps.
    child.retire_current_thread(reverie::ExitStatus::Exited(0), false);
    assert!(matches!(
        control.publish_child_exit(reverie::ChildExitCompletion {
            parent: parent_id,
            child: child_id,
            status: reverie::ExitStatus::Exited(0),
            waitable: true,
            uid: 4321,
            user_ticks: 0,
            system_ticks: 0
        }),
        reverie::ChildExitPublicationResult::Committed(_)
    ));
    memory.write(0x200, &(1_u64 << read_fd).to_ne_bytes()).unwrap();
    memory.write(0x400, &[0u8; KERNEL_SIGSET_SIZE]).unwrap();
    let mut outer = [0u8; 16];
    outer[..8].copy_from_slice(&0x400_u64.to_ne_bytes());
    outer[8..].copy_from_slice(&(KERNEL_SIGSET_SIZE as u64).to_ne_bytes());
    memory.write(0x500, &outer).unwrap();
    let (done, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = done.send(parent.execute(
            &SyscallRequest::new(
                libc::SYS_pselect6 as u64,
                [read_fd as u64 + 1, 0x200, 0, 0, 0, 0x500],
            ),
            &memory,
        ));
    });
    assert_eq!(
        rx.recv_timeout(std::time::Duration::from_secs(10))
            .expect("pselect6 slept through a pending signal"),
        negative_errno(libc::EINTR)
    );
}

#[test]
fn readiness_beats_a_pending_signal_and_sigtimedwait_takes_it() {
    let root = TestDir::new();
    let table = Arc::new(
        crate::extension::ExtensionTableBuilder::standalone(
            crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111]),
        )
        .build(),
    );
    let mut parent = ElfExecutor::new(test_state_with_table(&root.0, table), false);
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    memory.map_user_range(0, PAGE_SIZE, false).unwrap();
    memory.enable_user_access();
    assert_eq!(
        parent.execute(
            &SyscallRequest::new(libc::SYS_pipe2 as u64, [0x100, 0, 0, 0, 0, 0]),
            &memory
        ),
        0
    );
    let mut fds = [0u8; 8];
    memory.read(0x100, &mut fds).unwrap();
    let read_fd = i32::from_ne_bytes(fds[..4].try_into().unwrap());
    let write_fd = i32::from_ne_bytes(fds[4..].try_into().unwrap());
    memory.write(0x600, b"x").unwrap();
    assert_eq!(
        parent.execute(
            &SyscallRequest::new(libc::SYS_write as u64, [write_fd as u64, 0x600, 1, 0, 0, 0]),
            &memory
        ),
        1
    );
    test_catch_signal(&parent.state, libc::SIGCHLD);
    parent.state.thread_signals.lock().blocked.insert(libc::SIGCHLD);
    let mut child = parent.fork_child(parent.state.pid + 1, false, false).unwrap();
    let (parent_id, child_id) = (
        parent.signal_task_identity().unwrap().process,
        child.signal_task_identity().unwrap().process,
    );
    let control = parent.backend_signal_control().process;
    child.retire_current_thread(reverie::ExitStatus::Exited(0), false);
    assert!(matches!(
        control.publish_child_exit(reverie::ChildExitCompletion {
            parent: parent_id,
            child: child_id,
            status: reverie::ExitStatus::Exited(0),
            waitable: true,
            uid: 4321,
            user_ticks: 0,
            system_ticks: 0
        }),
        reverie::ChildExitPublicationResult::Committed(_)
    ));
    memory.write(0x200, &(1_u64 << read_fd).to_ne_bytes()).unwrap();
    memory.write(0x400, &[0u8; KERNEL_SIGSET_SIZE]).unwrap();
    let mut outer = [0u8; 16];
    outer[..8].copy_from_slice(&0x400_u64.to_ne_bytes());
    outer[8..].copy_from_slice(&(KERNEL_SIGSET_SIZE as u64).to_ne_bytes());
    memory.write(0x500, &outer).unwrap();
    // Readiness wins over the pending signal, and the own mask
    // comes back with SIGCHLD still blocked.
    assert_eq!(
        parent.execute(
            &SyscallRequest::new(
                libc::SYS_pselect6 as u64,
                [read_fd as u64 + 1, 0x200, 0, 0, 0, 0x500]
            ),
            &memory
        ),
        1
    );
    assert!(parent.state.thread_signals.lock().blocked.contains(libc::SIGCHLD));
    // Sigtimedwait still probes, and it takes that same pending
    // SIGCHLD. A real wait needs uthese in the mark, so it isn't here.
    let mut set = [0u8; KERNEL_SIGSET_SIZE];
    set[(libc::SIGCHLD as usize - 1) / 8] = 1 << ((libc::SIGCHLD as usize - 1) % 8);
    memory.write(0x700, &set).unwrap();
    assert_eq!(
        parent.execute(
            &SyscallRequest::new(
                libc::SYS_rt_sigtimedwait as u64,
                [0x700, 0, 0, KERNEL_SIGSET_SIZE as u64, 0, 0]
            ),
            &memory
        ),
        i64::from(libc::SIGCHLD)
    );
}

#[test]
fn a_standalone_alarm_publishes_sigalrm_and_ends_a_wait() {
    let root = TestDir::new();
    let table = Arc::new(crate::extension::ExtensionTableBuilder::standalone(crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111])).build());
    let mut executor = ElfExecutor::new(test_state_with_table(&root.0, table), false);
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    memory.map_user_range(0, PAGE_SIZE, false).unwrap();
    memory.enable_user_access();
    // alarm(1), then a futex wait the alarm should end.
    assert_eq!(executor.execute(&SyscallRequest::new(libc::SYS_alarm as u64, [1, 0, 0, 0, 0, 0]), &memory), 0);
    let started = std::time::Instant::now();
    assert_eq!(executor.execute(&SyscallRequest::new(libc::SYS_futex as u64, [0x100, libc::FUTEX_WAIT as u64, 0, 0, 0, 0]), &memory), negative_errno(libc::EINTR));
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    assert_eq!(executor.take_pending_signal_for_delivery().unwrap().expect("SIGALRM").event.signal(), libc::SIGALRM);
    // setitimer with a short real timer, and getitimer reads it back.
    let mut timer = [0u8; 32]; timer[24..32].copy_from_slice(&50_000i64.to_ne_bytes()); memory.write(0x200, &timer).unwrap();
    assert_eq!(executor.execute(&SyscallRequest::new(libc::SYS_setitimer as u64, [0, 0x200, 0, 0, 0, 0]), &memory), 0);
    assert_eq!(executor.execute(&SyscallRequest::new(libc::SYS_futex as u64, [0x100, libc::FUTEX_WAIT as u64, 0, 0, 0, 0]), &memory), negative_errno(libc::EINTR));
}

#[test]
fn an_armed_interval_timer_says_so() {
    let root = TestDir::new();
    let table = Arc::new(crate::extension::ExtensionTableBuilder::standalone(crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111])).build());
    let mut executor = ElfExecutor::new(test_state_with_table(&root.0, table), false);
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    memory.map_user_range(0, PAGE_SIZE, false).unwrap(); memory.enable_user_access();
    let mut set = [0u8; 32]; set[16..24].copy_from_slice(&5i64.to_ne_bytes()); memory.write(0x200, &set).unwrap();
    assert_eq!(executor.execute(&SyscallRequest::new(libc::SYS_setitimer as u64, [0, 0x200, 0, 0, 0, 0]), &memory), 0);
    assert_eq!(executor.execute(&SyscallRequest::new(libc::SYS_getitimer as u64, [0, 0x300, 0, 0, 0, 0]), &memory), 0);
    let mut now = [0u8; 32]; memory.read(0x300, &mut now).unwrap();
    assert!(i64::from_ne_bytes(now[16..24].try_into().unwrap()) > 0);
    assert_eq!(executor.execute(&SyscallRequest::new(libc::SYS_setitimer as u64, [0, 0x200, 0x300, 0, 0, 0]), &memory), 0);
    memory.read(0x300, &mut now).unwrap();
    assert!(i64::from_ne_bytes(now[16..24].try_into().unwrap()) > 0, "the old one was armed");
    assert_eq!(executor.execute(&SyscallRequest::new(libc::SYS_alarm as u64, [7, 0, 0, 0, 0, 0]), &memory), 5);
    assert_eq!(executor.execute(&SyscallRequest::new(libc::SYS_alarm as u64, [0; 6]), &memory), 7);
}

#[test]
fn standalone_timers_share_one_thread_and_cancellation_wins() {
    let root = TestDir::new();
    let table = Arc::new(
        crate::extension::ExtensionTableBuilder::standalone(
            crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111]),
        )
        .build(),
    );
    let mut executor = ElfExecutor::new(test_state_with_table(&root.0, table), false);
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    memory.map_user_range(0, PAGE_SIZE, false).unwrap();
    memory.enable_user_access();
    macro_rules! call {
        ($executor:expr, $number:expr, $args:expr) => {
            $executor.execute(&SyscallRequest::new($number as u64, $args), &memory)
        };
    }
    // A shell rearms its alarm in a loop. Ten thousand calls start
    // one thread, not ten thousand sleeping ones.
    for _ in 0..10_000 {
        assert!(call!(&mut executor, libc::SYS_alarm, [3600, 0, 0, 0, 0, 0]) >= 0);
    }
    let timers = executor.state.task_lifecycle.lock().unwrap().timers.clone();
    assert_eq!(timers.threads_started(), 1);
    assert_eq!(call!(&mut executor, libc::SYS_alarm, [0; 6]), 3600);
    // Cancellation right at expiry, ten thousand times. Whatever
    // the timer thread did, no SIGALRM arrives after alarm(0)
    // returned and the pending queue was drained.
    let mut timer = [0u8; 32];
    timer[24..32].copy_from_slice(&1_000i64.to_ne_bytes());
    memory.write(0x200, &timer).unwrap();
    for _ in 0..10_000 {
        assert_eq!(
            call!(&mut executor, libc::SYS_setitimer, [0, 0x200, 0, 0, 0, 0]),
            0
        );
        assert!(call!(&mut executor, libc::SYS_alarm, [0; 6]) >= 0);
        while executor.take_pending_signal_for_delivery().unwrap().is_some() {}
    }
    std::thread::sleep(std::time::Duration::from_millis(50));
    assert!(
        executor.take_pending_signal_for_delivery().unwrap().is_none(),
        "a cancelled timer published"
    );
    // A periodic timer moves on from its own deadline. After three
    // periods the rest is still inside one period, never negative
    // and never a fresh full delay from a late wake.
    let mut timer = [0u8; 32];
    timer[8..16].copy_from_slice(&50_000i64.to_ne_bytes());
    timer[24..32].copy_from_slice(&50_000i64.to_ne_bytes());
    memory.write(0x200, &timer).unwrap();
    assert_eq!(
        call!(&mut executor, libc::SYS_setitimer, [0, 0x200, 0, 0, 0, 0]),
        0
    );
    for _ in 0..3 {
        assert_eq!(
            call!(
                &mut executor,
                libc::SYS_futex,
                [0x100, libc::FUTEX_WAIT as u64, 0, 0, 0, 0]
            ),
            negative_errno(libc::EINTR)
        );
        assert_eq!(
            executor
                .take_pending_signal_for_delivery()
                .unwrap()
                .expect("SIGALRM")
                .event
                .signal(),
            libc::SIGALRM
        );
    }
    assert_eq!(
        call!(&mut executor, libc::SYS_getitimer, [0, 0x300, 0, 0, 0, 0]),
        0
    );
    let mut now = [0u8; 32];
    memory.read(0x300, &mut now).unwrap();
    let rest = i64::from_ne_bytes(now[24..32].try_into().unwrap());
    assert!((0..=50_000).contains(&rest), "rest {rest}");
    assert_eq!(timers.threads_started(), 1);
    // Limits: alarm takes an unsigned int, an enormous setitimer
    // clamps, and the rest rounds to the nearest second.
    assert!(call!(&mut executor, libc::SYS_alarm, [u64::MAX, 0, 0, 0, 0, 0]) >= 0);
    assert!(call!(&mut executor, libc::SYS_alarm, [0; 6]) > 0);
    let mut timer = [0u8; 32];
    timer[16..24].copy_from_slice(&i64::MAX.to_ne_bytes());
    memory.write(0x200, &timer).unwrap();
    assert_eq!(
        call!(&mut executor, libc::SYS_setitimer, [0, 0x200, 0, 0, 0, 0]),
        0
    );
    let mut timer = [0u8; 32];
    timer[16..24].copy_from_slice(&1i64.to_ne_bytes());
    timer[24..32].copy_from_slice(&400_000i64.to_ne_bytes());
    memory.write(0x200, &timer).unwrap();
    assert_eq!(
        call!(&mut executor, libc::SYS_setitimer, [0, 0x200, 0, 0, 0, 0]),
        0
    );
    assert_eq!(call!(&mut executor, libc::SYS_alarm, [0; 6]), 1, "1.4s rounds down");
}

#[test]
fn a_tiny_period_still_lets_the_guest_cancel_and_exit() {
    let root = TestDir::new();
    let table = Arc::new(
        crate::extension::ExtensionTableBuilder::standalone(
            crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111]),
        )
        .build(),
    );
    let mut executor = ElfExecutor::new(test_state_with_table(&root.0, table), false);
    let mut child = executor.fork_child(executor.state.pid + 1, false, false).unwrap();
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    memory.map_user_range(0, PAGE_SIZE, false).unwrap();
    memory.enable_user_access();
    let mut timer = [0u8; 32];
    timer[8..16].copy_from_slice(&1i64.to_ne_bytes());
    timer[24..32].copy_from_slice(&1i64.to_ne_bytes());
    memory.write(0x200, &timer).unwrap();
    // A one-microsecond period, then a cancellation that has to
    // get the lock, and an exit while another such timer fires.
    for who in [&mut executor, &mut child] {
        assert_eq!(
            who.execute(
                &SyscallRequest::new(libc::SYS_setitimer as u64, [0, 0x200, 0, 0, 0, 0]),
                &memory
            ),
            0
        );
    }
    std::thread::sleep(std::time::Duration::from_millis(50));
    let (done, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let cancelled = executor.execute(
            &SyscallRequest::new(libc::SYS_alarm as u64, [0; 6]),
            &memory,
        );
        child.retire_current_thread(reverie::ExitStatus::Exited(0), true);
        let _ = done.send(cancelled);
    });
    rx.recv_timeout(std::time::Duration::from_secs(10))
        .expect("cancellation and exit deadlocked or starved");
}

#[test]
fn an_exit_during_timer_publication_does_not_deadlock() {
    let root = TestDir::new();
    let table = Arc::new(
        crate::extension::ExtensionTableBuilder::standalone(
            crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111]),
        )
        .build(),
    );
    let parent = ElfExecutor::new(test_state_with_table(&root.0, table), false);
    let mut child = parent.fork_child(parent.state.pid + 1, false, false).unwrap();
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    memory.map_user_range(0, PAGE_SIZE, false).unwrap();
    memory.enable_user_access();
    // Stop the timer thread with the timer lock held, before it
    // takes the child's transaction.
    let (paused, stopped) = std::sync::mpsc::channel();
    let (resume, resumed) = std::sync::mpsc::channel::<()>();
    let resumed = std::sync::Mutex::new(resumed);
    child.state.task_lifecycle.lock().unwrap().timers.set_publish_hook(Arc::new(move || {
            let _ = paused.send(());
            let _ = resumed.lock().unwrap().recv();
        }));
    let mut timer = [0u8; 32];
    timer[24..32].copy_from_slice(&20_000i64.to_ne_bytes());
    memory.write(0x200, &timer).unwrap();
    assert_eq!(
        child.execute(
            &SyscallRequest::new(libc::SYS_setitimer as u64, [0, 0x200, 0, 0, 0, 0]),
            &memory
        ),
        0
    );
    stopped
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("timer thread never reached publication");
    let (done, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        child.retire_current_thread(reverie::ExitStatus::Exited(0), true);
        let _ = done.send(());
    });
    // Give the exit time to take and drop the transaction; it then
    // waits for the timer lock, which is the order that works.
    std::thread::sleep(std::time::Duration::from_millis(100));
    resume.send(()).unwrap();
    rx.recv_timeout(std::time::Duration::from_secs(10))
        .expect("exit deadlocked against timer publication");
}

#[test]
fn an_exec_during_timer_publication_does_not_deadlock() {
    let root = TestDir::new();
    let table = Arc::new(
        crate::extension::ExtensionTableBuilder::standalone(
            crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111]),
        )
        .build(),
    );
    let parent = ElfExecutor::new(test_state_with_table(&root.0, table), false);
    let mut child = parent.fork_child(parent.state.pid + 1, false, false).unwrap();
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    memory.map_user_range(0, PAGE_SIZE, false).unwrap();
    memory.enable_user_access();
    // Stop the timer thread with the timer lock held, before it
    // takes the child's transaction. The exec deletes POSIX timers
    // before that transaction, so it waits for the timer lock
    // instead of holding the transaction against publication.
    let (paused, stopped) = std::sync::mpsc::channel();
    let (resume, resumed) = std::sync::mpsc::channel::<()>();
    let resumed = std::sync::Mutex::new(resumed);
    child.state.task_lifecycle.lock().unwrap().timers.set_publish_hook(Arc::new(move || {
            let _ = paused.send(());
            let _ = resumed.lock().unwrap().recv();
        }));
    let mut timer = [0u8; 32];
    timer[24..32].copy_from_slice(&20_000i64.to_ne_bytes());
    memory.write(0x200, &timer).unwrap();
    assert_eq!(
        child.execute(
            &SyscallRequest::new(libc::SYS_setitimer as u64, [0, 0x200, 0, 0, 0, 0]),
            &memory
        ),
        0
    );
    stopped
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("timer thread never reached publication");
    let (done, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let result = child.replace_after_exec(native_loaded_state(std::path::Path::new("/tmp")));
        // Linux keeps the alarm over the exec, so its signal is
        // there for the new image rather than deleted with it.
        let start = std::time::Instant::now();
        let pending = loop {
            if let Some(pending) = child.take_pending_signal_for_delivery().unwrap() {
                break Some(pending.event.signal());
            }
            if start.elapsed() > std::time::Duration::from_secs(10) {
                break None;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        let _ = done.send((result.is_ok(), pending));
    });
    std::thread::sleep(std::time::Duration::from_millis(100));
    resume.send(()).unwrap();
    let (execed, pending) = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("exec deadlocked against timer publication");
    assert!(execed);
    assert_eq!(pending, Some(libc::SIGALRM), "the alarm survived the exec");
}

#[test]
fn a_null_setitimer_disarms() {
    let root = TestDir::new();
    let table = Arc::new(
        crate::extension::ExtensionTableBuilder::standalone(
            crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111]),
        )
        .build(),
    );
    let mut executor = ElfExecutor::new(test_state_with_table(&root.0, table), false);
    let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    memory.map_user_range(0, PAGE_SIZE, false).unwrap();
    memory.enable_user_access();
    assert_eq!(
        executor.execute(
            &SyscallRequest::new(libc::SYS_alarm as u64, [30, 0, 0, 0, 0, 0]),
            &memory
        ),
        0
    );
    assert_eq!(
        executor.execute(
            &SyscallRequest::new(libc::SYS_setitimer as u64, [0, 0, 0x300, 0, 0, 0]),
            &memory
        ),
        0
    );
    let mut old = [0u8; 32];
    memory.read(0x300, &mut old).unwrap();
    assert!(i64::from_ne_bytes(old[16..24].try_into().unwrap()) > 0);
    assert_eq!(
        executor.execute(&SyscallRequest::new(libc::SYS_alarm as u64, [0; 6]), &memory),
        0
    );
}

#[test]
fn a_standalone_posix_timer_publishes_its_signal_and_an_exec_deletes_it() {
    let root = TestDir::new();
    let table = Arc::new(
        crate::extension::ExtensionTableBuilder::standalone(
            crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111]),
        )
        .build(),
    );
    let mut executor = ElfExecutor::new(test_state_with_table(&root.0, table), false);
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    memory.map_user_range(0, PAGE_SIZE, false).unwrap();
    memory.enable_user_access();
    let mut event = [0u8; 64];
    event[..8].copy_from_slice(&77u64.to_ne_bytes());
    event[8..12].copy_from_slice(&libc::SIGUSR1.to_ne_bytes());
    memory.write(0x200, &event).unwrap();
    assert_eq!(
        executor.execute(
            &SyscallRequest::new(libc::SYS_timer_create as u64, [1, 0x200, 0x300, 0, 0, 0]),
            &memory
        ),
        0
    );
    let mut id = [0u8; 4];
    memory.read(0x300, &mut id).unwrap();
    let id = i32::from_ne_bytes(id);
    let mut timer = [0u8; 32];
    timer[24..32].copy_from_slice(&50_000_000i64.to_ne_bytes());
    memory.write(0x400, &timer).unwrap();
    assert_eq!(
        executor.execute(
            &SyscallRequest::new(
                libc::SYS_timer_settime as u64,
                [id as u64, 0, 0x400, 0, 0, 0]
            ),
            &memory
        ),
        0
    );
    assert_eq!(
        executor.execute(
            &SyscallRequest::new(
                libc::SYS_timer_gettime as u64,
                [id as u64, 0x500, 0, 0, 0, 0]
            ),
            &memory
        ),
        0
    );
    assert_eq!(
        executor.execute(
            &SyscallRequest::new(
                libc::SYS_futex as u64,
                [0x100, libc::FUTEX_WAIT as u64, 0, 0, 0, 0]
            ),
            &memory
        ),
        negative_errno(libc::EINTR)
    );
    let pending = executor
        .take_pending_signal_for_delivery()
        .unwrap()
        .expect("timer");
    assert_eq!(pending.event.signal(), libc::SIGUSR1);
    assert_eq!(
        i32::from_ne_bytes(pending.event.siginfo()[8..12].try_into().unwrap()),
        libc::SI_TIMER
    );
    // An exec deletes POSIX timers and keeps the interval timer.
    assert_eq!(
        executor.execute(
            &SyscallRequest::new(libc::SYS_alarm as u64, [30, 0, 0, 0, 0, 0]),
            &memory
        ),
        0
    );
    executor
        .state
        .task_lifecycle
        .lock()
        .unwrap()
        .reset_after_exec_with_signals(
            executor.state.tid,
            executor.state.pid,
            executor.state.pgid,
            &crate::credentials::CapabilitySets {
                effective: 0,
                permitted: 0,
                inheritable: 0,
                bounding: 0,
                ambient: 0,
            },
            &executor.state.thread_signals.clone(),
        );
    // The exec commit does this after letting the lifecycle go.
    let (timers, generation) = {
        let table = executor.state.task_lifecycle.lock().unwrap();
        (
            table.timers.clone(),
            table.get(executor.state.tid).unwrap().process_generation,
        )
    };
    timers.after_exec((executor.state.pid, generation));
    assert_eq!(
        executor.execute(
            &SyscallRequest::new(
                libc::SYS_timer_gettime as u64,
                [id as u64, 0x500, 0, 0, 0, 0]
            ),
            &memory
        ),
        negative_errno(libc::EINVAL)
    );
    assert_eq!(
        executor.execute(
            &SyscallRequest::new(libc::SYS_getitimer as u64, [0, 0x500, 0, 0, 0, 0]),
            &memory
        ),
        0
    );
    let mut left = [0u8; 32];
    memory.read(0x500, &mut left).unwrap();
    assert!(
        i64::from_ne_bytes(left[16..24].try_into().unwrap()) > 0,
        "the alarm survives"
    );
    assert_eq!(
        executor.execute(
            &SyscallRequest::new(libc::SYS_timer_delete as u64, [id as u64, 0, 0, 0, 0, 0]),
            &memory
        ),
        negative_errno(libc::EINVAL)
    );
}

#[test]
fn standalone_posix_timers_give_linux_answers_on_one_thread() {
    let root = TestDir::new();
    let table = Arc::new(
        crate::extension::ExtensionTableBuilder::standalone(
            crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111]),
        )
        .build(),
    );
    let mut executor = ElfExecutor::new(test_state_with_table(&root.0, table), false);
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    memory.map_user_range(0, PAGE_SIZE, false).unwrap();
    memory.enable_user_access();
    macro_rules! call {
        ($number:expr, $args:expr) => {
            executor.execute(&SyscallRequest::new($number as u64, $args), &memory)
        };
    }
    // BOOTTIME works; raw and coarse clocks can't back a timer.
    assert_eq!(call!(libc::SYS_timer_create, [7, 0, 0x300, 0, 0, 0]), 0);
    for clock in [4_u64, 5, 6] {
        assert_eq!(
            call!(libc::SYS_timer_create, [clock, 0, 0x300, 0, 0, 0]),
            negative_errno(libc::EOPNOTSUPP)
        );
    }
    // An id that can't be written names no timer: the next create
    // gets the same number back.
    assert_eq!(
        call!(libc::SYS_timer_create, [1, 0, 0x9_0000, 0, 0, 0]),
        negative_errno(libc::EFAULT)
    );
    assert_eq!(call!(libc::SYS_timer_create, [1, 0, 0x300, 0, 0, 0]), 0);
    let mut id = [0u8; 4];
    memory.read(0x300, &mut id).unwrap();
    assert_eq!(i32::from_ne_bytes(id), 1);
    // A periodic timer whose signal stays pending overruns, and a
    // failed old-value store doesn't take the new timer back.
    let mut timer = [0u8; 32];
    timer[8..16].copy_from_slice(&20_000_000i64.to_ne_bytes());
    timer[24..32].copy_from_slice(&20_000_000i64.to_ne_bytes());
    memory.write(0x400, &timer).unwrap();
    assert_eq!(
        call!(libc::SYS_timer_settime, [1, 0, 0x400, 0x9_0000, 0, 0]),
        negative_errno(libc::EFAULT)
    );
    std::thread::sleep(std::time::Duration::from_millis(150));
    // Native Linux, measured: the count is 0 while the signal is
    // pending, the missed periods after it's taken, and the same
    // again on a second call.
    assert_eq!(call!(libc::SYS_timer_getoverrun, [1, 0, 0, 0, 0, 0]), 0);
    while executor.take_pending_signal_for_delivery().unwrap().is_some() {}
    let overruns = call!(libc::SYS_timer_getoverrun, [1, 0, 0, 0, 0, 0]);
    assert!(overruns >= 1, "{overruns}");
    assert_eq!(call!(libc::SYS_timer_getoverrun, [1, 0, 0, 0, 0, 0]), overruns);
    // Exit takes a periodic timer with it: the child arms one and
    // ends, and no signal reaches the parent from its timer.
    let mut child = executor.fork_child(executor.state.pid + 1, false, false).unwrap();
    let mut event = [0u8; 64];
    event[8..12].copy_from_slice(&libc::SIGUSR2.to_ne_bytes());
    memory.write(0x500, &event).unwrap();
    assert_eq!(
        child.execute(
            &SyscallRequest::new(libc::SYS_timer_create as u64, [1, 0x500, 0x300, 0, 0, 0]),
            &memory
        ),
        0
    );
    assert_eq!(
        child.execute(
            &SyscallRequest::new(libc::SYS_timer_settime as u64, [0, 0, 0x400, 0, 0, 0]),
            &memory
        ),
        0
    );
    child.retire_current_thread(reverie::ExitStatus::Exited(0), true);
    let timers = executor.state.task_lifecycle.lock().unwrap().timers.clone();
    assert_eq!(timers.threads_started(), 1);
    std::thread::sleep(std::time::Duration::from_millis(80));
    while executor.take_pending_signal_for_delivery().unwrap().is_some() {}
    std::thread::sleep(std::time::Duration::from_millis(80));
    // Only the parent's own periodic timer may speak again.
    if let Some(pending) = executor.take_pending_signal_for_delivery().unwrap() {
        assert_eq!(pending.event.signal(), libc::SIGALRM);
    }
}

#[test]
fn timer_create_separates_invalid_signals_from_refused_ones() {
    let root = TestDir::new();
    let table = Arc::new(
        crate::extension::ExtensionTableBuilder::standalone(
            crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111]),
        )
        .build(),
    );
    let mut executor = ElfExecutor::new(test_state_with_table(&root.0, table), false);
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    memory.map_user_range(0, PAGE_SIZE, false).unwrap();
    memory.enable_user_access();
    for (signal, want) in [
        (0, negative_errno(libc::EINVAL)),
        (65, negative_errno(libc::EINVAL)),
        (34, negative_errno(libc::ENOSYS)),
        (libc::SIGKILL, negative_errno(libc::ENOSYS)),
        (libc::SIGSTOP, negative_errno(libc::ENOSYS)),
    ] {
        let mut event = [0u8; 64];
        event[8..12].copy_from_slice(&signal.to_ne_bytes());
        memory.write(0x200, &event).unwrap();
        assert_eq!(
            executor.execute(
                &SyscallRequest::new(libc::SYS_timer_create as u64, [1, 0x200, 0x300, 0, 0, 0]),
                &memory
            ),
            want,
            "signal {signal}"
        );
    }
}

#[test]
fn timer_overruns_snapshot_at_delivery_and_delete_drops_the_signal() {
    let root = TestDir::new();
    let table = Arc::new(crate::extension::ExtensionTableBuilder::standalone(crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111])).build());
    let mut e = ElfExecutor::new(test_state_with_table(&root.0, table), false);
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    memory.map_user_range(0, PAGE_SIZE, false).unwrap(); memory.enable_user_access();
    macro_rules! call { ($n:expr,$a:expr) => { e.execute(&SyscallRequest::new($n as u64,$a),&memory) }; }
    for clock in [2_u64,3,8,9,u64::MAX] {
        assert_eq!(call!(libc::SYS_timer_create,[clock,0,0x300,0,0,0]), negative_errno(libc::ENOSYS), "clock {clock}");
        let _ = e.take_unsupported_refusal();
    }
    assert_eq!(call!(libc::SYS_timer_create,[100,0,0x300,0,0,0]), negative_errno(libc::EINVAL));
    assert_eq!(call!(libc::SYS_timer_create,[1,0,0x300,0,0,0]),0);
    let mut timer=[0u8;32]; timer[8..16].copy_from_slice(&20_000_000i64.to_ne_bytes()); timer[24..32].copy_from_slice(&20_000_000i64.to_ne_bytes()); memory.write(0x400,&timer).unwrap();
    assert_eq!(call!(libc::SYS_timer_settime,[0,0,0x400,0,0,0]),0);
    std::thread::sleep(std::time::Duration::from_millis(150));
    while e.take_pending_signal_for_delivery().unwrap().is_some() {}
    let first=call!(libc::SYS_timer_getoverrun,[0,0,0,0,0,0]); assert!(first>=1,"{first}");
    std::thread::sleep(std::time::Duration::from_millis(80));
    assert_eq!(call!(libc::SYS_timer_getoverrun,[0,0,0,0,0,0]), first, "a later firing does not move the delivered count");
    // Delete with its signal queued, then a new timer meets nothing.
    assert_eq!(call!(libc::SYS_timer_delete,[0,0,0,0,0,0]),0);
    assert!(e.take_pending_signal_for_delivery().unwrap().is_none());
    // Setting again drops the queued signal too.
    assert_eq!(call!(libc::SYS_timer_create,[1,0,0x300,0,0,0]),0);
    assert_eq!(call!(libc::SYS_timer_settime,[0,0,0x400,0,0,0]),0);
    std::thread::sleep(std::time::Duration::from_millis(80));
    memory.write(0x400,&[0u8;32]).unwrap();
    assert_eq!(call!(libc::SYS_timer_settime,[0,0,0x400,0,0,0]),0);
    assert!(e.take_pending_signal_for_delivery().unwrap().is_none());
    let mut timer=[0u8;32]; timer[8..16].copy_from_slice(&20_000_000i64.to_ne_bytes()); timer[24..32].copy_from_slice(&20_000_000i64.to_ne_bytes()); memory.write(0x400,&timer).unwrap();
    assert_eq!(call!(libc::SYS_timer_settime,[0,0,0x400,0,0,0]),0);
    assert!(e.take_pending_signal_for_delivery().unwrap().is_none());
    assert_eq!(call!(libc::SYS_timer_getoverrun,[0,0,0,0,0,0]),0);
    assert_eq!(call!(libc::SYS_timer_delete,[0,0,0,0,0,0]),0);
    // An exec drops the row and its queued signal together.
    assert_eq!(call!(libc::SYS_timer_create,[1,0,0x300,0,0,0]),0);
    assert_eq!(call!(libc::SYS_timer_settime,[0,0,0x400,0,0,0]),0);
    std::thread::sleep(std::time::Duration::from_millis(100));
    e.replace_after_exec(test_state(&root.0)).unwrap();
    assert!(e.take_pending_signal_for_delivery().unwrap().is_none());
    assert_eq!(call!(libc::SYS_timer_create,[1,0,0x300,0,0,0]),0);
    assert_eq!(call!(libc::SYS_timer_getoverrun,[0,0,0,0,0,0]),0);
}

#[test]
fn a_standalone_machine_agrees_on_its_cpus_and_pipe_size() {
    let root = TestDir::new();
    let machine = crate::machine::FixedMachine { cpus: 4, ..crate::machine::FixedMachine::standalone() };
    let table = Arc::new(crate::extension::ExtensionTableBuilder::standalone(crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111])).with_machine(machine).unwrap().build());
    let mut executor = ElfExecutor::new(test_state_with_table(&root.0, table), false);
    let mut memory = GuestMemory::new(0, 16 * PAGE_SIZE as usize).unwrap();
    memory.map_user_range(0, 16 * PAGE_SIZE, false).unwrap(); memory.enable_user_access();
    let read = |executor: &mut ElfExecutor, memory: &mut GuestMemory, path: &str| {
        memory.write(0x100, format!("{path}\0").as_bytes()).unwrap();
        let fd = executor.execute(&SyscallRequest::new(libc::SYS_open as u64, [0x100, 0, 0, 0, 0, 0]), memory);
        assert!(fd >= 0, "{path}: {fd}");
        let count = executor.execute(&SyscallRequest::new(libc::SYS_read as u64, [fd as u64, 0x800, 0x8000, 0, 0, 0]), memory);
        let mut bytes = vec![0; count as usize]; memory.read(0x800, &mut bytes).unwrap();
        String::from_utf8(bytes).unwrap()
    };
    let cpuinfo = read(&mut executor, &mut memory, "/proc/cpuinfo");
    assert_eq!(cpuinfo.matches("processor\t").count(), 4, "{cpuinfo}");
    assert!(cpuinfo.contains("siblings\t: 4"));
    let stat = read(&mut executor, &mut memory, "/proc/stat");
    assert!(stat.lines().filter(|l| l.starts_with("cpu") && l[3..].starts_with(char::is_numeric)).count() == 4, "{stat}");
    for (path, want) in [("/sys/devices/system/cpu/online", "0-3\n"), ("/sys/devices/system/cpu/possible", "0-3\n"), ("/sys/devices/system/cpu/kernel_max", "3\n"), ("/sys/devices/system/cpu/cpu3/online", "1\n"), ("/sys/devices/system/cpu/cpu3/topology/core_id", "3\n"), ("/proc/sys/fs/pipe-max-size", "8192\n")] {
        assert_eq!(read(&mut executor, &mut memory, path), want, "{path}");
    }
    assert_eq!(executor.execute(&SyscallRequest::new(libc::SYS_pipe2 as u64, [0x100, 0, 0, 0, 0, 0]), &memory), 0);
    let mut fds = [0u8; 8]; memory.read(0x100, &mut fds).unwrap();
    let read_fd = i32::from_ne_bytes(fds[..4].try_into().unwrap());
    assert_eq!(executor.execute(&SyscallRequest::new(libc::SYS_fcntl as u64, [read_fd as u64, libc::F_GETPIPE_SZ as u64, 0, 0, 0, 0]), &memory), 8192);
    assert_eq!(executor.execute(&SyscallRequest::new(libc::SYS_fcntl as u64, [read_fd as u64, libc::F_SETPIPE_SZ as u64, 65536, 0, 0, 0]), &memory), negative_errno(libc::EPERM));
    assert_eq!(executor.execute(&SyscallRequest::new(libc::SYS_fcntl as u64, [read_fd as u64, libc::F_SETPIPE_SZ as u64, 4096, 0, 0, 0]), &memory), 4096);
}

#[test]
fn a_large_machine_renders_siblings_and_a_file_is_not_a_pipe() {
    let root = TestDir::new();
    std::fs::write(root.0.join("plain"), b"x").unwrap();
    let machine = crate::machine::FixedMachine {
        cpus: 65,
        ..crate::machine::FixedMachine::standalone()
    };
    let table = Arc::new(
        crate::extension::ExtensionTableBuilder::standalone(
            crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111]),
        )
        .with_machine(machine)
        .unwrap()
        .build(),
    );
    let mut executor = ElfExecutor::new(test_state_with_table(&root.0, table), false);
    let mut memory = GuestMemory::new(0, 16 * PAGE_SIZE as usize).unwrap();
    memory.map_user_range(0, 16 * PAGE_SIZE, false).unwrap();
    memory.enable_user_access();
    let path = "/sys/devices/system/cpu/cpu64/topology/thread_siblings";
    memory.write(0x100, format!("{path}\0").as_bytes()).unwrap();
    let fd = executor.execute(
        &SyscallRequest::new(libc::SYS_open as u64, [0x100, 0, 0, 0, 0, 0]),
        &memory,
    );
    assert!(fd >= 0, "{fd}");
    let count = executor.execute(
        &SyscallRequest::new(libc::SYS_read as u64, [fd as u64, 0x800, 0x800, 0, 0, 0]),
        &memory,
    );
    let mut bytes = vec![0; count as usize];
    memory.read(0x800, &mut bytes).unwrap();
    assert_eq!(String::from_utf8(bytes).unwrap(), "1,00000000,00000000\n");
    // A regular file isn't a pipe, whatever size the guest asks for.
    memory.write(0x100, b"plain\0").unwrap();
    let fd = executor.execute(
        &SyscallRequest::new(libc::SYS_open as u64, [0x100, 0, 0, 0, 0, 0]),
        &memory,
    );
    assert!(fd >= 0, "{fd}");
    assert_eq!(
        executor.execute(
            &SyscallRequest::new(
                libc::SYS_fcntl as u64,
                [fd as u64, libc::F_SETPIPE_SZ as u64, 65536, 0, 0, 0]
            ),
            &memory
        ),
        negative_errno(libc::EBADF)
    );
}

#[test]
fn a_standalone_parent_puts_its_child_in_its_own_group() {
    let root = TestDir::new();
    let table = Arc::new(crate::extension::ExtensionTableBuilder::standalone(crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111])).build());
    let mut parent = ElfExecutor::new(test_state_with_table(&root.0, table), false);
    let mut child = parent.fork_child(parent.state.pid + 1, false, false).unwrap();
    let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let child_pid = child.state.pid;
    assert_eq!(parent.execute(&SyscallRequest::new(libc::SYS_setpgid as u64, [child_pid as u64, child_pid as u64, 0, 0, 0, 0]), &memory), 0);
    assert_eq!(child.execute(&SyscallRequest::new(libc::SYS_getpgrp as u64, [0; 6]), &memory), child_pid as i64);
    assert_eq!(parent.execute(&SyscallRequest::new(libc::SYS_setpgid as u64, [9999, 9999, 0, 0, 0, 0]), &memory), negative_errno(libc::ESRCH));
    assert_eq!(parent.execute(&SyscallRequest::new(libc::SYS_setpgid as u64, [0, u64::MAX, 0, 0, 0, 0]), &memory), negative_errno(libc::EINVAL));
    assert_eq!(parent.execute(&SyscallRequest::new(libc::SYS_getpgid as u64, [child_pid as u64, 0, 0, 0, 0, 0]), &memory), child_pid as i64);
    assert_eq!(parent.execute(&SyscallRequest::new(libc::SYS_getpgid as u64, [9999, 0, 0, 0, 0, 0]), &memory), negative_errno(libc::ESRCH));
    // A group leader can't start a session. A fresh child can, and
    // its group and session both take its name.
    assert_eq!(child.execute(&SyscallRequest::new(libc::SYS_setsid as u64, [0; 6]), &memory), negative_errno(libc::EPERM));
    let mut other = parent.fork_child(child_pid + 1, false, false).unwrap();
    let other_pid = other.state.pid;
    assert_eq!(other.execute(&SyscallRequest::new(libc::SYS_setsid as u64, [0; 6]), &memory), other_pid as i64);
    assert_eq!(other.execute(&SyscallRequest::new(libc::SYS_getsid as u64, [0; 6]), &memory), other_pid as i64);
    assert_eq!(other.execute(&SyscallRequest::new(libc::SYS_getpgrp as u64, [0; 6]), &memory), other_pid as i64);
}

#[test]
fn setpgid_refuses_what_linux_refuses() {
    let root = TestDir::new();
    let table = Arc::new(
        crate::extension::ExtensionTableBuilder::standalone(
            crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111]),
        )
        .build(),
    );
    let mut parent = ElfExecutor::new(test_state_with_table(&root.0, table), false);
    let mut child = parent
        .fork_child(parent.state.pid + 1, false, false)
        .unwrap();
    let sibling = parent
        .fork_child(parent.state.pid + 2, false, false)
        .unwrap();
    let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    macro_rules! call {
        ($e:expr, $pid:expr, $pgid:expr) => {
            $e.execute(
                &SyscallRequest::new(libc::SYS_setpgid as u64, [$pid, $pgid, 0, 0, 0, 0]),
                &memory,
            )
        };
    }
    let child_pid = child.state.pid as u64;
    // A sibling isn't the caller's child, and neither is its parent.
    assert_eq!(
        call!(&mut child, sibling.state.pid as u64, sibling.state.pid as u64),
        negative_errno(libc::ESRCH)
    );
    assert_eq!(
        call!(&mut child, parent.state.pid as u64, parent.state.pid as u64),
        negative_errno(libc::ESRCH)
    );
    // A group that doesn't exist can't be joined.
    assert_eq!(
        call!(&mut parent, child_pid, 9999),
        negative_errno(libc::EPERM)
    );
    // A child that execed is its own to regroup.
    parent
        .state
        .task_lifecycle
        .lock()
        .unwrap()
        .reset_after_exec_with_signals(
            child.state.tid,
            child.state.pid,
            child.state.pgid,
            &crate::credentials::CapabilitySets {
                effective: 0,
                permitted: 0,
                inheritable: 0,
                bounding: 0,
                ambient: 0,
            },
            &child.state.thread_signals.clone(),
        );
    assert_eq!(
        call!(&mut parent, child_pid, child_pid),
        negative_errno(libc::EACCES)
    );
    assert_eq!(call!(&mut child, 0, 0), 0);
}

#[test]
fn setsid_refuses_a_group_name_a_child_still_uses() {
    let root = TestDir::new();
    let table = Arc::new(
        crate::extension::ExtensionTableBuilder::standalone(
            crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111]),
        )
        .build(),
    );
    let mut parent = ElfExecutor::new(test_state_with_table(&root.0, table), false);
    let mut child = parent.fork_child(parent.state.pid + 1, false, false).unwrap();
    let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let child_pid = child.state.pid;
    assert_eq!(
        parent.execute(
            &SyscallRequest::new(
                libc::SYS_setpgid as u64,
                [child_pid as u64, child_pid as u64, 0, 0, 0, 0]
            ),
            &memory
        ),
        0
    );
    // The child's next call syncs its group, as its clone would.
    assert_eq!(
        child.execute(&SyscallRequest::new(libc::SYS_getpgrp as u64, [0; 6]), &memory),
        child_pid as i64
    );
    // The grandchild stays in the child's group when the child
    // regroups itself with its parent.
    let _grandchild = child.fork_child(child_pid + 1, false, false).unwrap();
    assert_eq!(
        child.execute(
            &SyscallRequest::new(
                libc::SYS_setpgid as u64,
                [0, parent.state.pgid as u64, 0, 0, 0, 0]
            ),
            &memory
        ),
        0
    );
    assert_eq!(
        child.execute(&SyscallRequest::new(libc::SYS_setsid as u64, [0; 6]), &memory),
        negative_errno(libc::EPERM)
    );
}

#[test]
fn a_standalone_sigtimedwait_waits_for_its_blocked_set() {
    let root = TestDir::new();
    let setup = |root: &TestDir| {
        let table = Arc::new(
            crate::extension::ExtensionTableBuilder::standalone(
                crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111]),
            )
            .build(),
        );
        let parent = ElfExecutor::new(test_state_with_table(&root.0, table), false);
        let child = parent.fork_child(parent.state.pid + 1, false, false).unwrap();
        let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
        memory.map_user_range(0, PAGE_SIZE, false).unwrap();
        memory.enable_user_access();
        // Linux callers block the awaited signal first.
        child.state.thread_signals.lock().blocked.insert(libc::SIGUSR1);
        let mut set = [0u8; KERNEL_SIGSET_SIZE];
        set[(libc::SIGUSR1 as usize - 1) / 8] = 1 << ((libc::SIGUSR1 as usize - 1) % 8);
        memory.write(0x100, &set).unwrap();
        (parent, child, memory)
    };
    let wait = |mut child: ElfExecutor, memory: GuestMemory, timeout: u64| {
        let (done, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = done.send(child.execute(
                &SyscallRequest::new(
                    libc::SYS_rt_sigtimedwait as u64,
                    [0x100, 0, timeout, KERNEL_SIGSET_SIZE as u64, 0, 0],
                ),
                &memory,
            ));
        });
        rx
    };
    // The signal arrives after the call sleeps.
    let (mut parent, child, memory) = setup(&root);
    let child_pid = child.state.pid;
    let rx = wait(child, memory, 0);
    std::thread::sleep(std::time::Duration::from_millis(150));
    assert!(rx.try_recv().is_err(), "the wait returned before its signal");
    assert_eq!(xsig_kill(&mut parent, child_pid, libc::SIGUSR1), 0);
    assert_eq!(
        rx.recv_timeout(std::time::Duration::from_secs(10))
            .expect("sigtimedwait slept through its blocked set"),
        i64::from(libc::SIGUSR1)
    );
    // A caught signal outside the set ends it with EINTR.
    let (mut parent, child, memory) = setup(&root);
    test_catch_signal(&child.state, libc::SIGUSR2);
    let child_pid = child.state.pid;
    let rx = wait(child, memory, 0);
    std::thread::sleep(std::time::Duration::from_millis(150));
    assert_eq!(xsig_kill(&mut parent, child_pid, libc::SIGUSR2), 0);
    assert_eq!(
        rx.recv_timeout(std::time::Duration::from_secs(10))
            .expect("sigtimedwait slept through a caught signal"),
        negative_errno(libc::EINTR)
    );
    // A timeout expires with EAGAIN, and a bad one is EINVAL after
    // the size and set checks.
    let (_parent, mut child, mut memory) = setup(&root);
    let mut timeout = [0u8; 16];
    timeout[8..].copy_from_slice(&50_000_000_i64.to_ne_bytes());
    memory.write(0x200, &timeout).unwrap();
    assert_eq!(
        child.execute(
            &SyscallRequest::new(
                libc::SYS_rt_sigtimedwait as u64,
                [0x100, 0, 0x200, KERNEL_SIGSET_SIZE as u64, 0, 0]
            ),
            &memory
        ),
        negative_errno(libc::EAGAIN)
    );
    assert!(
        child.state.logical_clock.load(std::sync::atomic::Ordering::SeqCst) >= 50_000_000,
        "a timeout moves the run's clock to its deadline"
    );
    // A zero timeout gives EAGAIN even with a caught signal waiting.
    test_catch_signal(&child.state, libc::SIGUSR2);
    let own = child.state.pid; assert_eq!(xsig_kill(&mut child, own, libc::SIGUSR2), 0);
    memory.write(0x200, &[0u8; 16]).unwrap();
    assert_eq!(
        child.execute(&SyscallRequest::new(libc::SYS_rt_sigtimedwait as u64, [0x100, 0, 0x200, KERNEL_SIGSET_SIZE as u64, 0, 0]), &memory),
        negative_errno(libc::EAGAIN)
    );
    timeout[..8].copy_from_slice(&(-1_i64).to_ne_bytes());
    memory.write(0x200, &timeout).unwrap();
    assert_eq!(
        child.execute(
            &SyscallRequest::new(
                libc::SYS_rt_sigtimedwait as u64,
                [0x100, 0, 0x200, 7, 0, 0]
            ),
            &memory
        ),
        negative_errno(libc::EINVAL)
    );
    assert_eq!(
        child.execute(
            &SyscallRequest::new(
                libc::SYS_rt_sigtimedwait as u64,
                [0x100, 0, 0x200, KERNEL_SIGSET_SIZE as u64, 0, 0]
            ),
            &memory
        ),
        negative_errno(libc::EINVAL)
    );
}

#[test]
fn sigtimedwait_ends_on_process_exit_and_a_huge_timeout_waits() {
    let root = TestDir::new();
    let table = Arc::new(
        crate::extension::ExtensionTableBuilder::standalone(
            crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111]),
        )
        .build(),
    );
    let leader = ElfExecutor::new(test_state_with_table(&root.0, table), false);
    let mut waiting = leader.thread_child(leader.state.tid + 1).unwrap();
    let mut exiting = leader.thread_child(leader.state.tid + 2).unwrap();
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    memory.map_user_range(0, PAGE_SIZE, false).unwrap();
    memory.enable_user_access();
    let mut set = [0u8; KERNEL_SIGSET_SIZE];
    set[(libc::SIGUSR1 as usize - 1) / 8] = 1 << ((libc::SIGUSR1 as usize - 1) % 8);
    memory.write(0x100, &set).unwrap();
    let mut huge = [0u8; 16];
    huge[..8].copy_from_slice(&i64::MAX.to_ne_bytes());
    memory.write(0x200, &huge).unwrap();
    let (done, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = done.send(waiting.execute(
            &SyscallRequest::new(
                libc::SYS_rt_sigtimedwait as u64,
                [0x100, 0, 0x200, KERNEL_SIGSET_SIZE as u64, 0, 0],
            ),
            &memory,
        ));
    });
    std::thread::sleep(std::time::Duration::from_millis(150));
    assert!(rx.try_recv().is_err(), "a huge timeout returned at once");
    exiting.retire_current_thread(reverie::ExitStatus::Exited(0), true);
    rx.recv_timeout(std::time::Duration::from_secs(10))
        .expect("sigtimedwait outlived its process");
}
