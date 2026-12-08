/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * Licensed under the BSD-style license in the root LICENSE file.
 */

//! Real blocking calls exercise completion custody across signals and Drop.

use std::os::fd::AsRawFd;
use std::os::fd::FromRawFd;
use std::os::fd::OwnedFd;

use super::*;

/// Models a backend that implemented the preexisting ownership API only.
/// No execution method is reachable when wrapper admission refuses it.
struct LegacyNativeGuest {
    supported: bool,
    thread: (),
}

#[async_trait::async_trait]
impl reverie::GlobalRPC<()> for LegacyNativeGuest {
    async fn send_rpc(&self, _: ()) {
        unreachable!("admission must not enter a backend")
    }
    fn config(&self) -> &() {
        &()
    }
}

#[async_trait::async_trait]
impl Guest<()> for LegacyNativeGuest {
    type Memory = crate::tool_memory::ToolMemory;
    type Stack = crate::stack::GuestStack;

    fn supports_native_operations(&self) -> bool {
        self.supported
    }
    // Deliberately inherit supports_native_completion's restrictive default.
    fn tid(&self) -> Pid {
        unreachable!()
    }
    fn pid(&self) -> Pid {
        unreachable!()
    }
    fn ppid(&self) -> Option<Pid> {
        unreachable!()
    }
    fn memory(&self) -> Self::Memory {
        unreachable!()
    }
    fn thread_state(&self) -> &() {
        &self.thread
    }
    fn thread_state_mut(&mut self) -> &mut () {
        &mut self.thread
    }
    async fn regs(&mut self) -> libc::user_regs_struct {
        unreachable!()
    }
    async fn stack(&mut self) -> Self::Stack {
        unreachable!()
    }
    async fn daemonize(&mut self) {
        unreachable!()
    }
    async fn inject<S: SyscallInfo>(&mut self, _: S) -> Result<i64, Errno> {
        unreachable!("admission must not inject")
    }
    async fn tail_inject<S: SyscallInfo>(&mut self, _: S) -> reverie::Never {
        unreachable!("admission must not tail inject")
    }
    fn set_timer(&mut self, _: reverie::TimerSchedule) -> Result<(), Error> {
        unreachable!()
    }
    fn set_timer_precise(&mut self, _: reverie::TimerSchedule) -> Result<(), Error> {
        unreachable!()
    }
    fn read_clock(&mut self) -> Result<u64, Error> {
        unreachable!()
    }
}

#[test]
fn unsupported_completion_is_refused_before_backend_entry() {
    for supported in [false, true] {
        let mut guest = LegacyNativeGuest {
            supported,
            thread: (),
        };
        let required = NativeOperation::new_with_completion(
            Arc::new(Operation(Arc::default())),
            NativeCompletionRequirement::BeforeGuestResume,
        );
        let error = match NativeOperationGuest::<_, ()>::new(&mut guest, required.clone()) {
            Ok(_) => panic!("legacy ownership support cannot promise a result stop"),
            Err(error) => error,
        };
        assert!(error.to_string().contains(if supported {
            "native-completion-requirement-unsupported"
        } else {
            "native-operation-unsupported"
        }));
        required.close();
        assert!(
            required.effects_complete(),
            "refusal registered no native attempt"
        );
        let ordinary = NativeOperation::new(Arc::new(Operation(Arc::default())));
        assert_eq!(
            NativeOperationGuest::<_, ()>::new(&mut guest, ordinary).is_ok(),
            supported
        );
        assert!(NativeOperationGuest::<_, ()>::optional(&mut guest, None).is_ok());
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
enum Interruption {
    #[default]
    Interrupt,
    Restart,
    BeforeEntry,
    Cancel,
    Kill,
}

#[derive(Debug, Default)]
struct State {
    tid: Option<Pid>,
    read_fd: Option<i32>,
    operations: Vec<NativeOperationCompletion>,
    events: Vec<(usize, NativeSyscallEvent, bool)>,
    signal_marker: bool,
    final_marker: bool,
    before_entry: bool,
    cancel_ready: Arc<tokio::sync::Notify>,
    callback_survived: bool,
}

thread_local! {
    static STATE: RefCell<Arc<StdMutex<State>>> = RefCell::new(Arc::default());
}

fn state() -> Arc<StdMutex<State>> {
    STATE.with(|cell| cell.borrow().clone())
}

#[derive(Debug)]
struct ReadOwner {
    state: Arc<StdMutex<State>>,
    index: usize,
}

impl NativeOperationObserver for ReadOwner {
    fn observe(
        &self,
        _: &dyn NativeSyscallFacts,
        call: &NativeSyscallCall,
    ) -> Result<Option<Arc<dyn NativeSyscallObserver>>, Error> {
        assert_eq!(call.number, Sysno::read as u64);
        let signal = {
            let mut state = self.state.lock().unwrap();
            state.read_fd = Some(call.args[0] as i32);
            (state.before_entry && self.index == 0).then_some(state.tid.unwrap())
        };
        if let Some(tid) = signal {
            // This synchronous final-native observer runs at the actual
            // stopped entry, before any ptrace request can issue the read.
            assert_eq!(unsafe { libc::kill(tid.as_raw(), libc::SIGUSR1) }, 0);
        }
        Ok(Some(Arc::new(Self {
            state: self.state.clone(),
            index: self.index,
        })))
    }
}

impl NativeSyscallObserver for ReadOwner {
    fn observe(
        &self,
        _: &NativeSyscallCall,
        event: NativeSyscallEvent,
        _: Option<&dyn NativeSyscallFacts>,
    ) -> Result<(), Error> {
        let mut state = self.state.lock().unwrap();
        let complete = state.operations[self.index].effects_complete();
        state.events.push((self.index, event, complete));
        Ok(())
    }
}

struct CloseRead(NativeOperation);
impl Drop for CloseRead {
    fn drop(&mut self) {
        self.0.close();
    }
}

#[derive(Default)]
struct ReadGlobal;

#[reverie::global_tool]
impl GlobalTool for ReadGlobal {
    type Config = Interruption;
    type Request = ();
    type Response = ();
    async fn receive_rpc(&self, _: Pid, _: ()) {}
}

#[derive(Default)]
struct ReadTool {
    cancel: bool,
}

#[reverie::tool]
impl Tool for ReadTool {
    type GlobalState = ReadGlobal;
    type ThreadState = ();

    fn new(pid: Pid, action: &Interruption) -> Self {
        let state = state();
        let mut state = state.lock().unwrap();
        state.tid = Some(pid);
        state.before_entry = matches!(action, Interruption::BeforeEntry);
        Self {
            cancel: matches!(action, Interruption::Cancel),
        }
    }

    fn subscriptions(_: &Interruption) -> Subscription {
        [Sysno::read, Sysno::getuid, Sysno::getppid]
            .into_iter()
            .collect()
    }

    async fn handle_syscall_event<G: Guest<Self>>(
        &self,
        guest: &mut G,
        call: Syscall,
    ) -> Result<i64, Error> {
        match call.into_parts().0 {
            Sysno::getuid => {
                // This syscall is the first operation in the guest signal
                // handler, not merely a Tool signal notification.
                let state = state();
                let mut state = state.lock().unwrap();
                assert!(!state.signal_marker);
                // At a seccomp entry stop, even a signal queued before the
                // resume is observed after Linux entered the read. This is a
                // real restart result, not evidence of the synthetic NotRun
                // branch used by a signal before a native instruction.
                let expected = NativeSyscallEvent::NativeResult(Err(Errno::ERESTARTSYS));
                assert!(
                    state.events.iter().any(|(_, event, _)| *event == expected),
                    "{:?}",
                    state.events
                );
                assert!(state.operations[0].effects_complete());
                state.signal_marker = true;
                Ok(0x123)
            }
            Sysno::getppid => {
                let state = state();
                let mut state = state.lock().unwrap();
                assert!(state.signal_marker);
                assert!(
                    state
                        .operations
                        .iter()
                        .all(NativeOperationCompletion::effects_complete)
                );
                state.final_marker = true;
                Ok(0x456)
            }
            Sysno::read => {
                let owner = state();
                let index = owner.lock().unwrap().operations.len();
                let operation = NativeOperation::new_with_completion(
                    Arc::new(ReadOwner {
                        state: owner.clone(),
                        index,
                    }),
                    NativeCompletionRequirement::BeforeGuestResume,
                );
                owner
                    .lock()
                    .unwrap()
                    .operations
                    .push(operation.completion());
                let _close = CloseRead(operation.clone());
                if self.cancel {
                    let mut call = Box::pin(guest.inject_with_native_operation(call, operation));
                    futures::future::poll_fn(|cx| {
                        if let Poll::Ready(result) = std::future::Future::poll(call.as_mut(), cx) {
                            panic!("empty pipe returned before cancellation: {result:?}");
                        }
                        if owner
                            .lock()
                            .unwrap()
                            .events
                            .iter()
                            .any(|(_, event, _)| *event == NativeSyscallEvent::ResumeIssued)
                        {
                            Poll::Ready(())
                        } else {
                            Poll::Pending
                        }
                    })
                    .await;
                    // Keep the issuing future alive but deliberately unpolled.
                    // The controller writes the pipe and witnesses the actual
                    // tracing stop before allowing the callback to drop it.
                    let ready = owner.lock().unwrap().cancel_ready.clone();
                    ready.notified().await;
                    drop(call);
                    owner.lock().unwrap().callback_survived = true;
                    return Ok(1);
                }
                // Direct entry deliberately bypasses NativeOperationGuest;
                // enforcement belongs to the backend transport too.
                guest
                    .tail_inject_with_native_operation(call, operation)
                    .await
            }
            _ => unreachable!(),
        }
    }
}

extern "C" fn signal_marker(_: i32) {
    // Only async-signal-safe syscalls and an assertion with a constant result
    // are needed in this fixture's handler.
    assert_eq!(unsafe { libc::syscall(libc::SYS_getuid) }, 0x123);
}

fn pipe() -> (OwnedFd, OwnedFd) {
    let mut fds = [-1; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    // SAFETY: pipe returned two independently owned descriptors.
    let (read, write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    // spawn_fn's preinit closes descriptors 3..256. Retain this fixture's
    // read end above that range; only the host keeps the ordinary write end.
    let retained = unsafe { libc::fcntl(read.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 256) };
    assert!(retained >= 256);
    // SAFETY: fcntl returned a new independently owned descriptor.
    (unsafe { OwnedFd::from_raw_fd(retained) }, write)
}

async fn wait_for_blocked_read(state: &Arc<StdMutex<State>>, attempt: usize) -> Pid {
    loop {
        let candidate = {
            let state = state.lock().unwrap();
            state
                .events
                .iter()
                .any(|(index, event, _)| {
                    *index == attempt && *event == NativeSyscallEvent::ResumeIssued
                })
                .then(|| (state.tid.unwrap(), state.read_fd.unwrap()))
        };
        if let Some((tid, fd)) = candidate {
            let status = std::fs::read_to_string(format!("/proc/{tid}/status")).unwrap();
            // The observer authenticated this exact read and the backend has
            // resumed only to its syscall-exit stop. Sleeping here, before a
            // result or another transition, witnesses its pending kernel work.
            // /proc/<tid>/syscall additionally requires dumpable credentials;
            // that file is unnecessary for this already authenticated call.
            if status.lines().any(|line| line.starts_with("State:\tS")) {
                assert!(fd >= 0);
                let state = state.lock().unwrap();
                assert_eq!(
                    state
                        .events
                        .iter()
                        .filter(|(index, _, _)| *index == attempt)
                        .count(),
                    1,
                    "the issued read has not reached its result stop"
                );
                assert!(!state.operations[attempt].effects_complete());
                return tid;
            }
        }
        // Host observation only: no guest delay or timing input. The enclosing
        // runner owns the CPU budget; this wait has a generous wall backstop.
        tokio::task::yield_now().await;
    }
}

fn run_interruption(action: Interruption) -> Arc<StdMutex<State>> {
    STATE.with(|cell| *cell.borrow_mut() = Arc::default());
    let observed = state();
    let controller = observed.clone();
    let (read, write) = pipe();
    let read_fd = read.as_raw_fd();
    let write_fd = write.as_raw_fd();
    let result = crate::testing::run_tokio_test(async move {
        let tracer = crate::tracer::spawn_fn_with_config::<ReadTool, _>(
            move || unsafe {
                let mut sigaction: libc::sigaction = std::mem::zeroed();
                sigaction.sa_sigaction = signal_marker as *const () as usize;
                sigaction.sa_flags =
                    if matches!(action, Interruption::Restart | Interruption::BeforeEntry) {
                        libc::SA_RESTART
                    } else {
                        0
                    };
                assert_eq!(libc::sigemptyset(&mut sigaction.sa_mask), 0);
                assert_eq!(
                    libc::sigaction(libc::SIGUSR1, &sigaction, std::ptr::null_mut()),
                    0
                );
                let mut byte = 0u8;
                let result = libc::syscall(libc::SYS_read, read_fd, &mut byte, 1);
                match action {
                    Interruption::Interrupt => {
                        assert_eq!(result, -1);
                        assert_eq!(*libc::__errno_location(), libc::EINTR);
                    }
                    Interruption::Restart | Interruption::BeforeEntry => {
                        assert_eq!(result, 1);
                        assert_eq!(byte, b'x');
                    }
                    Interruption::Kill | Interruption::Cancel => {
                        panic!("cancelled blocked call resumed guest code")
                    }
                }
                assert_eq!(libc::syscall(libc::SYS_getppid), 0x456);
            },
            action,
            true,
        )
        .await?;
        let control = async {
            if matches!(action, Interruption::Cancel) {
                let tid = wait_for_blocked_read(&controller, 0).await;
                assert_eq!(unsafe { libc::write(write_fd, b"x".as_ptr().cast(), 1) }, 1);
                loop {
                    let status = std::fs::read_to_string(format!("/proc/{tid}/status")).unwrap();
                    if status.lines().any(|line| line.starts_with("State:\tt")) {
                        let controller = controller.lock().unwrap();
                        assert_eq!(controller.events.len(), 1);
                        controller.cancel_ready.notify_one();
                        return;
                    }
                    tokio::task::yield_now().await;
                }
            }
            let tid = if matches!(action, Interruption::BeforeEntry) {
                // The final-native observer queues this signal before issue.
                wait_for_blocked_read(&controller, 1).await
            } else {
                let tid = wait_for_blocked_read(&controller, 0).await;
                let signal = if matches!(action, Interruption::Kill) {
                    libc::SIGKILL
                } else {
                    libc::SIGUSR1
                };
                assert_eq!(unsafe { libc::kill(tid.as_raw(), signal) }, 0);
                tid
            };
            if matches!(action, Interruption::Restart | Interruption::BeforeEntry) {
                assert_eq!(wait_for_blocked_read(&controller, 1).await, tid);
                assert!(controller.lock().unwrap().signal_marker);
                assert_eq!(unsafe { libc::write(write_fd, b"x".as_ptr().cast(), 1) }, 1);
            }
        };
        let (output, ()) = tokio::time::timeout(std::time::Duration::from_secs(600), async {
            tokio::join!(tracer.wait_with_output(), control)
        })
        .await
        .expect("completion-required test wall backstop");
        let (output, _) = output?;
        if matches!(action, Interruption::Kill) {
            assert_eq!(
                output.status,
                reverie::ExitStatus::Signaled(Signal::SIGKILL, false)
            );
        } else {
            assert!(output.status.success(), "{output:?}");
        }
        Ok::<_, Error>(())
    });
    if matches!(action, Interruption::Cancel) {
        let error = result.expect_err("unobserved required completion must refuse continuation");
        assert!(format!("{error:?}").contains("native-completion-required-before-continuation"));
    } else {
        result.unwrap();
    }
    drop((read, write));
    observed
}

#[test]
fn required_tail_keeps_linux_signal_interruption_and_restart_behavior() {
    for action in [Interruption::Interrupt, Interruption::Restart] {
        let state = run_interruption(action);
        let state = state.lock().unwrap();
        assert!(state.signal_marker && state.final_marker);
        assert!(
            !state
                .events
                .iter()
                .any(|(_, event, _)| *event == NativeSyscallEvent::ResultUnobserved)
        );
        assert_eq!(
            state.operations.len(),
            if matches!(action, Interruption::Restart) {
                2
            } else {
                1
            }
        );
        assert!(
            state
                .operations
                .iter()
                .all(NativeOperationCompletion::effects_complete)
        );
    }
}

#[test]
fn a_killed_required_tail_retains_issued_custody_until_actual_terminal_completion() {
    let state = run_interruption(Interruption::Kill);
    let state = state.lock().unwrap();
    assert_eq!(state.operations.len(), 1);
    assert_eq!(
        state.events,
        vec![
            (0, NativeSyscallEvent::ResumeIssued, false),
            (0, NativeSyscallEvent::ResultUnobserved, false),
            (0, NativeSyscallEvent::EffectsComplete, true),
        ]
    );
    assert!(!state.signal_marker && !state.final_marker);
    assert!(state.operations[0].effects_complete());
}

#[test]
fn a_signal_queued_before_required_issue_preserves_the_native_restart_result() {
    let state = run_interruption(Interruption::BeforeEntry);
    let state = state.lock().unwrap();
    assert!(state.signal_marker && state.final_marker);
    assert_eq!(state.operations.len(), 2);
    assert_eq!(
        state.events[1].1,
        NativeSyscallEvent::NativeResult(Err(Errno::ERESTARTSYS))
    );
    assert!(
        state
            .operations
            .iter()
            .all(NativeOperationCompletion::effects_complete)
    );
}

#[test]
fn dropping_a_required_injection_cannot_resume_the_surviving_callback() {
    let state = run_interruption(Interruption::Cancel);
    let state = state.lock().unwrap();
    assert!(state.callback_survived);
    assert!(!state.signal_marker && !state.final_marker);
    assert_eq!(
        state.events,
        vec![
            (0, NativeSyscallEvent::ResumeIssued, false),
            (0, NativeSyscallEvent::ResultUnobserved, false),
            (0, NativeSyscallEvent::EffectsComplete, true),
        ]
    );
    assert!(state.operations[0].effects_complete());
}
