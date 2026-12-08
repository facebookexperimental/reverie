/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 * Licensed under the BSD-style license in the root LICENSE file.
 */

//! Real-process controls for local execution boundaries. A shared word records
//! application progress; host notifications coordinate without timing guesses.
//! These tests establish neither whole-tree custody nor parallel execution.

use std::cell::RefCell;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;

use reverie::Error;
use reverie::ExecutionBoundary;
use reverie::ExecutionBoundaryKind;
use reverie::ExecutionBoundaryObserver;
use reverie::ExitStatus;
use reverie::GlobalTool;
use reverie::Guest;
use reverie::Pid;
use reverie::Subscription;
use reverie::Tool;
use reverie::syscalls::Getpid;
use reverie::syscalls::Syscall;
use reverie::syscalls::SyscallInfo;
use reverie::syscalls::Sysno;
use serde::Deserialize;
use serde::Serialize;
use tokio::sync::Notify;

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
enum Case {
    #[default]
    Progress,
    InstallFromSyscall,
    Alias,
    ObserverError,
    Cancel,
    InjectionAfterInstall,
    DeferredTail,
    SharedQueuedSigtrap,
    ThreadQueuedSigtrap,
    ArrivedClock,
    Fork,
    Exec,
    Signal,
    Timer,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct Config {
    case: Case,
    marker: usize,
}

/// The mapping survives until confirmed tracer completion. Its address is
/// inherited by fork, and only the guest writes it after launch.
struct Marker(usize);

impl Marker {
    fn new() -> Self {
        let pointer = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                std::mem::size_of::<AtomicUsize>(),
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(pointer, libc::MAP_FAILED);
        unsafe { pointer.cast::<AtomicUsize>().write(AtomicUsize::new(0)) };
        Self(pointer as usize)
    }

    fn read(&self) -> usize {
        marker(self.0).load(Ordering::SeqCst)
    }
}

impl Drop for Marker {
    fn drop(&mut self) {
        assert_eq!(
            unsafe { libc::munmap(self.0 as *mut _, std::mem::size_of::<AtomicUsize>()) },
            0
        );
    }
}

fn marker(address: usize) -> &'static AtomicUsize {
    // The test retains Marker until the child and every callback have joined.
    unsafe { &*(address as *const AtomicUsize) }
}

#[derive(Clone, Debug)]
struct Seen {
    kind: ExecutionBoundaryKind,
    sequence: u64,
    tid: Pid,
    pid: Pid,
    ticks: u64,
    marker: usize,
    handled: usize,
}

#[derive(Debug)]
struct ClockRead {
    kind: ExecutionBoundaryKind,
    forced: bool,
    completed_switches: u64,
    switches_at_read: Option<u64>,
}

struct ForceSwitchOut {
    previous_forced: bool,
    previous_switches: u64,
    previous_read: Option<u64>,
}

impl ForceSwitchOut {
    fn new() -> Self {
        Self {
            previous_forced: crate::timer::SWITCH_OUT_FORCED_FOR_TEST.replace(true),
            previous_switches: crate::timer::SWITCH_OUTS_FOR_TEST.get(),
            previous_read: crate::timer::CLOCK_READ_SWITCH_OUTS_FOR_TEST.replace(None),
        }
    }
}

impl Drop for ForceSwitchOut {
    fn drop(&mut self) {
        crate::timer::SWITCH_OUT_FORCED_FOR_TEST.set(self.previous_forced);
        crate::timer::SWITCH_OUTS_FOR_TEST.set(self.previous_switches);
        crate::timer::CLOCK_READ_SWITCH_OUTS_FOR_TEST.set(self.previous_read);
    }
}

#[derive(Default)]
struct Evidence {
    boundaries: Mutex<Vec<Seen>>,
    clock_reads: Mutex<Vec<ClockRead>>,
    handlers: AtomicUsize,
    alias_refusals: AtomicUsize,
    observer_dropped: AtomicUsize,
    post_exec: AtomicUsize,
    timer_callbacks: AtomicUsize,
    finished: AtomicBool,
    entered: Notify,
    release: Notify,
}

thread_local! {
    // Each libtest host thread owns its own current-thread LocalSet and case.
    static EVIDENCE: RefCell<Arc<Evidence>> = RefCell::new(Arc::default());
}

#[derive(Default)]
struct Global {
    evidence: Arc<Evidence>,
}

#[reverie::global_tool]
impl GlobalTool for Global {
    type Config = Config;
    type Request = ();
    type Response = ();

    async fn init_global_state(_: &Config) -> Self {
        Self {
            evidence: EVIDENCE.with(|slot| slot.borrow().clone()),
        }
    }

    async fn receive_rpc(&self, _: Pid, _: ()) {}
}

#[derive(Default)]
struct BoundaryTool {
    config: Config,
}

struct Observer(Config);

struct PendingObserver(Arc<Evidence>);

impl Drop for PendingObserver {
    fn drop(&mut self) {
        self.0.observer_dropped.fetch_add(1, Ordering::SeqCst);
    }
}

#[async_trait::async_trait]
impl ExecutionBoundaryObserver<Global, usize> for Observer {
    async fn observe(
        &self,
        global: &Global,
        state: &usize,
        boundary: &dyn ExecutionBoundary,
    ) -> Result<(), Error> {
        if self.0.case == Case::ArrivedClock {
            // Capture the reader's checkpoint before this test makes any
            // ptrace request. Checking only the count at callback time would
            // accept a clock read followed by a late switch-out request.
            global.evidence.clock_reads.lock().unwrap().push(ClockRead {
                kind: boundary.kind(),
                forced: crate::timer::SWITCH_OUT_FORCED_FOR_TEST.get(),
                completed_switches: crate::timer::SWITCH_OUTS_FOR_TEST.get(),
                switches_at_read: crate::timer::CLOCK_READ_SWITCH_OUTS_FOR_TEST.get(),
            });
        }
        boundary.check_current().unwrap();
        let evidence = &global.evidence;
        assert_eq!(*state, evidence.handlers.load(Ordering::SeqCst));
        let row = Seen {
            kind: boundary.kind(),
            sequence: boundary.sequence(),
            tid: boundary.tid(),
            pid: boundary.pid(),
            ticks: boundary.clock_ticks(),
            marker: marker(self.0.marker).load(Ordering::SeqCst),
            handled: *state,
        };
        {
            let mut rows = evidence.boundaries.lock().unwrap();
            assert!(rows.len() < 32, "execution-boundary event budget exhausted");
            if self.0.case == Case::Progress {
                use ExecutionBoundaryKind::*;
                let expected = [
                    ReadyAfterStart,
                    ArrivedAtSyscall,
                    ReadyAfterSyscall,
                    ArrivedAtSyscall,
                    ReadyAfterSyscall,
                ];
                assert_eq!(
                    expected.get(rows.len()),
                    Some(&row.kind),
                    "unexpected boundary while the controller is holding this fixture"
                );
            }
            if matches!(self.0.case, Case::Signal | Case::Cancel) {
                assert!(
                    rows.is_empty(),
                    "terminal/refusal fixture continued to a second boundary"
                );
            }
            if let Some(previous) = rows.last() {
                assert!(row.sequence > previous.sequence);
                assert_eq!(row.tid, previous.tid);
                assert_eq!(row.pid, previous.pid);
                assert!(row.ticks >= previous.ticks);
            }
            rows.push(row);
        }

        if self.0.case == Case::Alias {
            // The callback authenticates the actual current stop first. This
            // facade resolves that registered Event; no stop/epoch is forged.
            let alias = safeptrace::Stopped::try_new_current_unchecked(boundary.tid()).unwrap();
            alias.getsiginfo().unwrap();
            assert!(matches!(
                alias.resume(None),
                Err(safeptrace::Error::ResumeInhibited)
            ));
            boundary.check_current().unwrap();
            evidence.alias_refusals.fetch_add(1, Ordering::SeqCst);
        }

        evidence.entered.notify_one();
        if self.0.case == Case::ObserverError {
            return Err(anyhow::anyhow!("execution observer test refused").into());
        }
        if self.0.case == Case::ArrivedClock
            && boundary.kind() == ExecutionBoundaryKind::ArrivedAtSyscall
        {
            // Stop before dispatching the syscall. Assert the captured ordering
            // after ordinary cleanup, including for a deliberately broken reader.
            return Err(anyhow::anyhow!("arrival clock fixture complete").into());
        }
        if self.0.case == Case::Cancel {
            let _pending = PendingObserver(evidence.clone());
            std::future::pending::<()>().await;
            unreachable!("cancelled observer cannot return its permission");
        }
        if self.0.case == Case::Progress || self.0.case == Case::Signal {
            evidence.release.notified().await;
            boundary.check_current().unwrap();
        }
        Ok(())
    }
}

#[reverie::tool]
impl Tool for BoundaryTool {
    type GlobalState = Global;
    type ThreadState = usize;

    fn new(_: Pid, config: &Config) -> Self {
        Self {
            config: config.clone(),
        }
    }

    fn subscriptions(_: &Config) -> Subscription {
        [Sysno::getpid, Sysno::getppid].into_iter().collect()
    }

    async fn handle_thread_start<G: Guest<Self>>(&self, guest: &mut G) -> Result<(), Error> {
        if self.config.case == Case::InstallFromSyscall {
            return Ok(());
        }
        if self.config.case == Case::Timer {
            guest.set_timer_precise(reverie::TimerSchedule::Rcbs(10_000))?;
        }
        guest.install_execution_observer(Arc::new(Observer(self.config.clone())))?;
        if self.config.case == Case::InjectionAfterInstall {
            // Installation was the supported callback's final operation.
            // A subsequent injection must not borrow application permission.
            let _ = guest.inject(Getpid::new()).await?;
            panic!("injection after observer installation was issued");
        }
        Ok(())
    }

    async fn handle_syscall_event<G: Guest<Self>>(
        &self,
        guest: &mut G,
        call: Syscall,
    ) -> Result<i64, Error> {
        let number = call.number();
        let evidence = EVIDENCE.with(|slot| slot.borrow().clone());
        let before = evidence.handlers.fetch_add(1, Ordering::SeqCst);
        assert_eq!(*guest.thread_state(), before);
        *guest.thread_state_mut() += 1;
        if matches!(
            self.config.case,
            Case::SharedQueuedSigtrap | Case::ThreadQueuedSigtrap
        ) && before == 0
        {
            assert_eq!(number, Sysno::getpid);
            let shared = self.config.case == Case::SharedQueuedSigtrap;
            // kill queues in the process-shared set, separately from the
            // step's private trap. tgkill queues in the thread-private set,
            // where its standard SIGTRAP absorbs the step's own report.
            let sent = unsafe {
                if shared {
                    libc::kill(guest.pid().as_raw(), libc::SIGTRAP) as libc::c_long
                } else {
                    libc::syscall(
                        libc::SYS_tgkill,
                        guest.pid().as_raw(),
                        guest.tid().as_raw(),
                        libc::SIGTRAP,
                    )
                }
            };
            assert_eq!(sent, 0);
            let stopped = safeptrace::Stopped::try_new_current_unchecked(guest.tid()).unwrap();
            let flags = shared.then_some(safeptrace::PeekSigInfoFlags::SHARED);
            let pending = stopped.peeksiginfo(flags).unwrap();
            let traps = pending
                .iter()
                .filter(|info| info.si_signo == libc::SIGTRAP)
                .collect::<Vec<_>>();
            assert_eq!(traps.len(), 1);
            assert_eq!(
                traps[0].si_code,
                if shared {
                    libc::SI_USER
                } else {
                    libc::SI_TKILL
                }
            );
        }
        if self.config.case == Case::DeferredTail {
            guest.tail_inject(call).await;
        }
        if self.config.case == Case::InstallFromSyscall && before == 0 {
            guest.install_execution_observer(Arc::new(Observer(self.config.clone())))?;
        }
        assert!(matches!(number, Sysno::getpid | Sysno::getppid));
        Ok(if number == Sysno::getpid { 701 } else { 702 })
    }

    async fn handle_post_exec<G: Guest<Self>>(&self, _: &mut G) -> Result<(), reverie::Errno> {
        EVIDENCE.with(|slot| {
            slot.borrow().post_exec.fetch_add(1, Ordering::SeqCst);
        });
        Ok(())
    }

    async fn handle_timer_event<G: Guest<Self>>(&self, _: &mut G) {
        EVIDENCE.with(|slot| {
            slot.borrow().timer_callbacks.fetch_add(1, Ordering::SeqCst);
        });
    }
}

fn guest(config: Config) {
    marker(config.marker).store(1, Ordering::SeqCst);
    unsafe {
        match config.case {
            Case::Fork => {
                let child = libc::fork();
                marker(config.marker).store(2, Ordering::SeqCst);
                if child == 0 {
                    libc::_exit(0);
                }
                let mut status = 0;
                assert_eq!(libc::waitpid(child, &mut status, 0), child);
                return;
            }
            Case::Exec => {
                let argv = [
                    c"/bin/echo".as_ptr(),
                    c"execution-boundary-replacement-ran".as_ptr(),
                    std::ptr::null(),
                ];
                libc::execv(argv[0], argv.as_ptr());
                panic!("execution-boundary exec unexpectedly returned");
            }
            Case::Timer => {
                crate::testing::do_branches(1_000_000);
                marker(config.marker).store(2, Ordering::SeqCst);
                return;
            }
            _ => {}
        }
        assert_eq!(libc::syscall(libc::SYS_getpid), 701);
        marker(config.marker).store(2, Ordering::SeqCst);
        assert_eq!(libc::syscall(libc::SYS_getppid), 702);
        marker(config.marker).store(3, Ordering::SeqCst);
    }
}

async fn next_boundary(evidence: &Evidence, index: usize) -> Seen {
    loop {
        if let Some(row) = evidence.boundaries.lock().unwrap().get(index).cloned() {
            return row;
        }
        assert!(
            !evidence.finished.load(Ordering::SeqCst),
            "run completed before boundary {index}"
        );
        evidence.entered.notified().await;
    }
}

fn run(
    case: Case,
) -> (
    Marker,
    Arc<Evidence>,
    crate::ToolRunCompletion<Global, reverie::process::Output>,
) {
    let marker = Marker::new();
    let evidence = Arc::new(Evidence::default());
    EVIDENCE.with(|slot| *slot.borrow_mut() = evidence.clone());
    let config = Config {
        case,
        marker: marker.0,
    };
    let completed = crate::testing::run_tokio_test(async {
        let copied = config.clone();
        let tracer = crate::tracer::spawn_fn_with_config::<BoundaryTool, _>(
            move || guest(copied),
            config,
            true,
        )
        .await
        .unwrap();
        let tid = tracer.guest_pid();
        let wait = async {
            let result = tracer.wait_with_output_completion().await;
            evidence.finished.store(true, Ordering::SeqCst);
            evidence.entered.notify_one();
            result
        };
        let control = async {
            if case == Case::Progress {
                for (index, expected) in [
                    (0, (0, 0)),
                    (1, (1, 0)),
                    (2, (1, 1)),
                    (3, (2, 1)),
                    (4, (2, 2)),
                ] {
                    let row = next_boundary(&evidence, index).await;
                    assert_eq!((row.marker, row.handled), expected);
                    assert_eq!(row.tid, tid);
                    assert_eq!(row.pid, tid);
                    // Give the other futures a real chance to run. The held
                    // application and syscall callback still cannot progress.
                    tokio::task::yield_now().await;
                    assert_eq!(marker.read(), expected.0);
                    assert_eq!(evidence.handlers.load(Ordering::SeqCst), expected.1);
                    evidence.release.notify_one();
                }
            } else if matches!(case, Case::Cancel | Case::Signal) {
                let row = next_boundary(&evidence, 0).await;
                assert_eq!(row.kind, ExecutionBoundaryKind::ReadyAfterStart);
                assert_eq!(marker.read(), 0);
                assert_eq!(
                    unsafe {
                        libc::kill(
                            tid.as_raw(),
                            if case == Case::Cancel {
                                libc::SIGKILL
                            } else {
                                libc::SIGUSR1
                            },
                        )
                    },
                    0
                );
                if case == Case::Signal {
                    evidence.release.notify_one();
                }
            }
        };
        let (outcome, ()) = tokio::time::timeout(std::time::Duration::from_secs(600), async {
            tokio::join!(wait, control)
        })
        .await
        .expect("execution-boundary test wall backstop");
        let crate::ToolRunOutcome::Complete(completed) = outcome else {
            panic!("execution-boundary fixture did not confirm physical cleanup");
        };
        completed
    });
    (marker, evidence, completed)
}

fn assert_progress(case: Case, kinds: &[ExecutionBoundaryKind]) {
    let (marker, evidence, completed) = run(case);
    let output = completed.result.unwrap();
    assert_eq!(output.status, ExitStatus::Exited(0));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());
    assert_eq!(marker.read(), 3);
    assert_eq!(evidence.handlers.load(Ordering::SeqCst), 2);
    let rows = evidence.boundaries.lock().unwrap();
    assert_eq!(rows.iter().map(|row| row.kind).collect::<Vec<_>>(), kinds);
    if case == Case::Alias {
        assert_eq!(evidence.alias_refusals.load(Ordering::SeqCst), rows.len());
    }
}

#[test]
fn real_boundaries_hold_application_and_syscall_dispatch_in_order() {
    use ExecutionBoundaryKind::*;
    assert_progress(
        Case::Progress,
        &[
            ReadyAfterStart,
            ArrivedAtSyscall,
            ReadyAfterSyscall,
            ArrivedAtSyscall,
            ReadyAfterSyscall,
        ],
    );
}

#[test]
fn installing_at_a_syscall_reports_its_completed_return_first() {
    use ExecutionBoundaryKind::*;
    assert_progress(
        Case::InstallFromSyscall,
        &[ReadyAfterSyscall, ArrivedAtSyscall, ReadyAfterSyscall],
    );
}

#[test]
fn real_registered_alias_cannot_resume_a_pending_boundary() {
    use ExecutionBoundaryKind::*;
    assert_progress(
        Case::Alias,
        &[
            ReadyAfterStart,
            ArrivedAtSyscall,
            ReadyAfterSyscall,
            ArrivedAtSyscall,
            ReadyAfterSyscall,
        ],
    );
}

#[test]
fn observer_error_never_becomes_application_permission() {
    let (marker, evidence, completed) = run(Case::ObserverError);
    let error = completed.result.unwrap_err();
    let diagnostic = format!("{error:#?}");
    assert!(
        diagnostic.contains("execution-boundary-observer-refused"),
        "{diagnostic}"
    );
    assert!(
        diagnostic.contains("execution observer test refused"),
        "{diagnostic}"
    );
    assert_eq!(marker.read(), 0);
    assert_eq!(evidence.handlers.load(Ordering::SeqCst), 0);
    assert_eq!(evidence.boundaries.lock().unwrap().len(), 1);
}

#[test]
fn arrived_clock_reads_after_the_forced_switch_out() {
    // run() keeps its callbacks on this libtest thread's LocalSet. Restore all
    // three thread-local hooks on every return, including assertion failures.
    let _forced = ForceSwitchOut::new();
    let (marker, evidence, completed) = run(Case::ArrivedClock);
    let error = completed.result.unwrap_err();
    assert_eq!(
        error.primary().to_string(),
        "execution-boundary-observer-refused"
    );
    let diagnostic = format!("{error:#?}");
    assert!(
        diagnostic.contains("arrival clock fixture complete"),
        "{diagnostic}"
    );
    assert_eq!(marker.read(), 1);
    assert_eq!(evidence.handlers.load(Ordering::SeqCst), 0);
    let rows = evidence.boundaries.lock().unwrap();
    assert_eq!(
        rows.iter().map(|row| row.kind).collect::<Vec<_>>(),
        [
            ExecutionBoundaryKind::ReadyAfterStart,
            ExecutionBoundaryKind::ArrivedAtSyscall,
        ]
    );
    let reads = evidence.clock_reads.lock().unwrap();
    assert_eq!(reads.len(), 2);
    assert!(reads.iter().all(|read| read.forced), "{reads:?}");
    assert_eq!(reads[0].kind, ExecutionBoundaryKind::ReadyAfterStart);
    assert_eq!(reads[1].kind, ExecutionBoundaryKind::ArrivedAtSyscall);
    let expected = reads[0].completed_switches.checked_add(1).unwrap();
    assert_eq!(
        reads[1].completed_switches, expected,
        "Arrived must perform its own forced switch-out: {reads:?}"
    );
    assert_eq!(
        reads[1].switches_at_read,
        Some(expected),
        "Arrived must complete that switch-out before reading the clock: {reads:?}"
    );
}

#[test]
fn killing_a_parked_callback_aborts_before_confirmed_terminal_cleanup() {
    let (marker, evidence, completed) = run(Case::Cancel);
    let error = completed.result.unwrap_err();
    let diagnostic = error.primary().to_string();
    assert!(
        diagnostic.contains("execution-boundary-callback-abandoned"),
        "{diagnostic}"
    );
    assert_eq!(evidence.observer_dropped.load(Ordering::SeqCst), 1);
    assert_eq!(evidence.boundaries.lock().unwrap().len(), 1);
    assert_eq!(evidence.handlers.load(Ordering::SeqCst), 0);
    assert_eq!(marker.read(), 0);
}

fn assert_unclassified(case: Case, marker_limit: usize) {
    let (marker, evidence, completed) = run(case);
    let error = completed.result.unwrap_err();
    let diagnostic = error.primary().to_string();
    assert!(
        diagnostic.contains("execution-boundary-unclassified-continuation"),
        "{case:?}: {diagnostic}"
    );
    let exact_reason = match case {
        Case::SharedQueuedSigtrap => Some("queued siginfo"),
        Case::ThreadQueuedSigtrap => Some("syscall skip changed syscall identity"),
        _ => None,
    };
    if let Some(reason) = exact_reason {
        assert_eq!(
            diagnostic,
            format!("execution-boundary-unclassified-continuation: {reason}")
        );
    }
    if case == Case::Timer {
        // The unsupported timer may be refused before the first application
        // continuation or at its actual notification. Neither permits the
        // finite compute fixture's final marker; this is not precision evidence.
        assert!(
            marker.read() <= marker_limit,
            "timer route resumed application code"
        );
    } else {
        assert_eq!(
            marker.read(),
            marker_limit,
            "{case:?} failed at the wrong application boundary"
        );
    }
    assert_eq!(
        evidence.handlers.load(Ordering::SeqCst),
        usize::from(matches!(
            case,
            Case::DeferredTail | Case::SharedQueuedSigtrap | Case::ThreadQueuedSigtrap
        )),
        "{case:?} dispatched an unexpected syscall handler"
    );
    if case != Case::Timer {
        let expected_boundaries = match case {
            Case::InjectionAfterInstall => 0,
            Case::DeferredTail | Case::SharedQueuedSigtrap | Case::ThreadQueuedSigtrap => 2,
            Case::Fork | Case::Exec | Case::Signal => 1,
            _ => unreachable!("not an unclassified-continuation fixture"),
        };
        assert_eq!(
            evidence.boundaries.lock().unwrap().len(),
            expected_boundaries
        );
        if matches!(case, Case::SharedQueuedSigtrap | Case::ThreadQueuedSigtrap) {
            assert_eq!(
                evidence
                    .boundaries
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|row| row.kind)
                    .collect::<Vec<_>>(),
                [
                    ExecutionBoundaryKind::ReadyAfterStart,
                    ExecutionBoundaryKind::ArrivedAtSyscall
                ]
            );
        }
    }
    assert_eq!(evidence.post_exec.load(Ordering::SeqCst), 0);
    assert_eq!(evidence.timer_callbacks.load(Ordering::SeqCst), 0);
    if case == Case::Exec {
        assert!(error.captured_prefix().unwrap().stdout().is_empty());
    }
}

#[test]
fn injection_after_installation_has_no_execution_permission() {
    assert_unclassified(Case::InjectionAfterInstall, 0);
}

#[test]
fn deferred_tail_is_not_a_completed_syscall_boundary() {
    assert_unclassified(Case::DeferredTail, 1);
}

#[test]
fn shared_queued_sigtrap_refuses_ready_after_the_syscall_skip() {
    assert_unclassified(Case::SharedQueuedSigtrap, 1);
}

#[test]
#[cfg(target_arch = "x86_64")]
fn thread_queued_sigtrap_cannot_authenticate_the_syscall_skip() {
    assert_unclassified(Case::ThreadQueuedSigtrap, 1);
}

#[test]
fn unported_fork_does_not_continue_either_guest() {
    assert_unclassified(Case::Fork, 1);
}

#[test]
fn unported_exec_does_not_dispatch_or_run_the_replacement() {
    assert_unclassified(Case::Exec, 1);
}

#[test]
fn unported_signal_does_not_resume_the_application() {
    assert_unclassified(Case::Signal, 0);
}

#[test]
fn unported_timer_does_not_dispatch_its_callback() {
    assert_unclassified(Case::Timer, 1);
}

#[cfg(target_arch = "x86_64")]
mod skip_signature {
    use nix::sys::signal::Signal;
    use safeptrace::Event;
    use safeptrace::Stopped;
    use safeptrace::Wait;
    use tokio::sync::broadcast;
    use tokio::sync::mpsc;

    use super::*;
    use crate::regs::RegAccess;
    use crate::task::TracedTask;
    use crate::task::TracedTaskOptions;

    #[derive(Clone, Copy, Debug)]
    enum Check {
        Unchanged,
        InstructionPointer,
        StackPointer,
        ReturnValue,
        OriginalSyscall,
        RetiredClock,
        ExitedDuringSkip,
        ExitStopDuringSkip,
    }

    struct Child(libc::pid_t);

    impl Drop for Child {
        fn drop(&mut self) {
            if self.0 > 0 {
                // Panic cleanup only. The successful path consumes this child's
                // terminal status through its retained PtracerWaitOwner.
                unsafe {
                    libc::kill(self.0, libc::SIGKILL);
                    loop {
                        let mut status = 0;
                        let result = libc::waitpid(self.0, &mut status, libc::__WALL);
                        if result == self.0
                            && (libc::WIFEXITED(status) || libc::WIFSIGNALED(status))
                        {
                            break;
                        }
                        if result < 0 && *libc::__errno_location() != libc::EINTR {
                            break;
                        }
                    }
                }
            }
        }
    }

    struct CountObserver(Arc<AtomicUsize>);

    #[async_trait::async_trait]
    impl ExecutionBoundaryObserver<(), ()> for CountObserver {
        async fn observe(&self, _: &(), _: &(), _: &dyn ExecutionBoundary) -> Result<(), Error> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    fn assert_case(check: Check) {
        let progress = Marker::new();
        let callbacks = Arc::new(AtomicUsize::new(0));
        crate::testing::run_tokio_test(async {
            tokio::time::timeout(std::time::Duration::from_secs(600), async {
                // Only getpid traps, and the filter lives only in the child.
                // Every tested return is an actual kernel seccomp-skip stop.
                let instruction = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
                let filter = [
                    instruction(0x20, 0, 0, 0),
                    instruction(0x15, 0, 1, libc::SYS_getpid as u32),
                    instruction(0x06, 0, 0, libc::SECCOMP_RET_TRACE),
                    instruction(0x06, 0, 0, libc::SECCOMP_RET_ALLOW),
                ];
                let program = libc::sock_fprog {
                    len: filter.len() as u16,
                    filter: filter.as_ptr().cast_mut(),
                };
                let raw = unsafe { libc::fork() };
                assert!(raw >= 0);
                if raw == 0 {
                    // No allocator, Rust assertions, or locks after fork.
                    unsafe {
                        if libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) != 0
                            || libc::raise(libc::SIGSTOP) != 0
                            || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                            || libc::prctl(libc::PR_SET_SECCOMP, 2, &program) != 0
                        {
                            libc::_exit(70);
                        }
                        marker(progress.0).store(1, Ordering::SeqCst);
                        libc::syscall(libc::SYS_getpid);
                        marker(progress.0).store(2, Ordering::SeqCst);
                        libc::_exit(0);
                    }
                }
                let mut child = Child(raw);
                let mut status = 0;
                assert_eq!(unsafe { libc::waitpid(raw, &mut status, 0) }, raw);
                assert!(libc::WIFSTOPPED(status));
                assert_eq!(libc::WSTOPSIG(status), libc::SIGSTOP);
                assert_eq!(progress.read(), 0);
                let options = libc::PTRACE_O_TRACESECCOMP
                    | libc::PTRACE_O_EXITKILL
                    | if matches!(check, Check::ExitStopDuringSkip) {
                        libc::PTRACE_O_TRACEEXIT
                    } else {
                        0
                    };
                assert_eq!(
                    unsafe { libc::ptrace(libc::PTRACE_SETOPTIONS, raw, 0, options) },
                    0
                );
                let pid = Pid::from_raw(raw);
                let original = Stopped::new_unchecked_on_ptracer_thread(pid).unwrap();
                let generation = original.generation();
                let events = Subscription::none();
                let (orphanage, _orphans) = mpsc::channel(1);
                let (daemon_kill, _) = broadcast::channel(1);
                let mut traced = TracedTask::<()>::new(
                    pid,
                    (),
                    Arc::new(()),
                    TracedTaskOptions {
                        reserved_input: None,
                        command_bootstrap: false,
                        events: &events,
                        injected_syscall_trap: None,
                        backend_stats: None,
                        final_resume_signal_for_test: None,
                        pre_syscall_for_test: None,
                        preinit_point_for_test: None,
                    },
                    orphanage,
                    daemon_kill,
                    None,
                );
                traced.ptracer_waits.bind_stopped(&original);
                let running = original.resume(None).unwrap();
                let (stopped, event) = traced
                    .ptracer_waits
                    .wait_running(running)
                    .await
                    .unwrap()
                    .assume_stopped();
                assert_eq!(event, Event::Seccomp);
                assert_eq!(stopped.generation(), generation);
                assert_eq!(progress.read(), 1);
                traced.arm_liteinst_root_stop(&stopped, &event);
                // Installing during the first intercepted syscall is supported:
                // the first reported boundary is its completed return.
                traced
                    .install_boundary_observer(Arc::new(CountObserver(callbacks.clone())))
                    .unwrap();
                let mut registers = stopped.getregs().unwrap();
                assert_eq!(registers.orig_syscall(), libc::SYS_getpid as u64);
                let expected_ip = registers.ip();
                let expected_sp = registers.stack_ptr();
                *registers.orig_syscall_mut() = -1i64 as u64;
                stopped.setregs(&registers).unwrap();
                traced.execution_permit_skip(&stopped).unwrap();
                let running = traced.step_stopped(stopped, None).unwrap();
                let wait = traced.ptracer_waits.wait_running(running).await.unwrap();
                traced.arm_liteinst_wait(&wait);
                let Wait::Stopped(stopped, event) = &wait else {
                    panic!("{check:?}: skip did not return a real stopped child");
                };
                assert_eq!(*event, Event::Signal(Signal::SIGTRAP));
                assert_eq!(stopped.generation(), generation);
                let mut registers = stopped.getregs().unwrap();
                // Establish all five authentic fields before changing exactly
                // one. These mutations model tracer corruption, not guest
                // execution or a forged Event/custody state.
                assert_eq!(registers.ip(), expected_ip);
                assert_eq!(registers.stack_ptr(), expected_sp);
                assert_eq!(registers.ret() as i64, -(libc::ENOSYS as i64));
                assert_eq!(registers.orig_syscall() as i64, -1);
                assert_eq!(stopped.getsiginfo().unwrap().si_code, libc::TRAP_BRKPT);
                assert_eq!(progress.read(), 1);
                if matches!(check, Check::ExitedDuringSkip | Check::ExitStopDuringSkip) {
                    // The real step has issued, but its return has not yet been
                    // authenticated by execution_skipped. Supersede that held
                    // stop with SIGKILL and consume the same owner's actual
                    // terminal observation, without racing the pre-step guard.
                    assert_eq!(unsafe { libc::kill(raw, libc::SIGKILL) }, 0);
                    let (stopped, _) = wait.assume_stopped();
                    let terminal = if matches!(check, Check::ExitStopDuringSkip) {
                        // The first PTRACE_EVENT_EXIT is published separately
                        // from the ordinary FIFO. Obtain its actual marked
                        // capability from this generation's retained exit owner.
                        let exit_stop = traced.ptracer_waits.exit_stopped(&stopped).await.unwrap();
                        let info = exit_stop.getsiginfo().unwrap();
                        assert_eq!(info.si_signo, libc::SIGTRAP);
                        assert_eq!(
                            info.si_code,
                            (libc::PTRACE_EVENT_EXIT << 8) | libc::SIGTRAP
                        );
                        assert_eq!(
                            ExitStatus::from_raw(exit_stop.getevent().unwrap() as i32),
                            ExitStatus::Signaled(Signal::SIGKILL, false)
                        );
                        Wait::Stopped(exit_stop, Event::Exit)
                    } else {
                        traced
                            .ptracer_waits
                            .wait_owned_stopped(stopped)
                            .await
                            .unwrap()
                    };
                    let expected = match (&terminal, check) {
                        (
                            Wait::Exited(tid, ExitStatus::Signaled(Signal::SIGKILL, false)),
                            Check::ExitedDuringSkip,
                        ) if *tid == pid => {
                            child.0 = 0;
                            "execution-boundary-identity-changed"
                        }
                        (Wait::Stopped(stopped, Event::Exit), Check::ExitStopDuringSkip) => {
                            assert_eq!(stopped.generation(), generation);
                            assert_eq!(
                                ExitStatus::from_raw(stopped.getevent().unwrap() as i32),
                                ExitStatus::Signaled(Signal::SIGKILL, false)
                            );
                            "execution-boundary-unclassified-continuation: interrupted syscall skip"
                        }
                        _ => panic!("{check:?}: unexpected terminal observation {terminal:?}"),
                    };
                    let refused = traced.execution_skipped(&terminal).is_err();
                    let reason = traced
                        .fatal_session()
                        .failure_snapshot()
                        .map(|failure| failure.primary().to_string());
                    let custody = traced.ptracer_waits.execution.get().unwrap();
                    custody.recover_for_terminal().unwrap();
                    custody.recover_for_terminal().unwrap();
                    let reaped = match terminal {
                        Wait::Stopped(stopped, Event::Exit) => {
                            // This is the existing terminal-only continuation,
                            // with the retained wait owner and held root slot.
                            TracedTask::<()>::wait_after_exit_event(
                                stopped,
                                &traced.ptracer_waits,
                                Some(traced.ordinary_held_stop.clone()),
                            )
                            .await
                            .unwrap()
                        }
                        exited => exited,
                    };
                    if matches!(&reaped, Wait::Exited(tid, _) if *tid == pid) {
                        child.0 = 0;
                    }
                    assert!(matches!(
                        reaped,
                        Wait::Exited(tid, ExitStatus::Signaled(Signal::SIGKILL, false)) if tid == pid
                    ));
                    assert!(traced.timer.close_after_failure().is_empty());
                    assert_eq!(callbacks.load(Ordering::SeqCst), 0);
                    assert_eq!(progress.read(), 1);
                    // Check classification after reaping, so a planted missing
                    // refusal cannot strand the child at its terminal stop.
                    assert!(refused, "{check:?}: terminal skip observation was accepted");
                    assert_eq!(reason.as_deref(), Some(expected));
                    return;
                }
                match check {
                    Check::InstructionPointer => *registers.ip_mut() += 1,
                    Check::StackPointer => *registers.stack_ptr_mut() += 8,
                    Check::ReturnValue => *registers.ret_mut() = 0,
                    Check::OriginalSyscall => {
                        *registers.orig_syscall_mut() = libc::SYS_getpid as u64;
                    }
                    Check::Unchanged | Check::RetiredClock => {}
                    Check::ExitedDuringSkip | Check::ExitStopDuringSkip => {
                        unreachable!("terminal observations return after acknowledged cleanup")
                    }
                }
                stopped.setregs(&registers).unwrap();
                let observed = stopped.getregs().unwrap();
                assert_eq!(observed.ip(), registers.ip());
                assert_eq!(observed.stack_ptr(), registers.stack_ptr());
                assert_eq!(observed.ret(), registers.ret());
                assert_eq!(observed.orig_syscall(), registers.orig_syscall());
                assert_eq!(stopped.getsiginfo().unwrap().si_code, libc::TRAP_BRKPT);
                let result = traced.execution_skipped(&wait);
                match check {
                    Check::Unchanged | Check::RetiredClock => {
                        result.unwrap();
                        assert!(traced.fatal_session().failure_snapshot().is_none());
                    }
                    _ => {
                        assert!(result.is_err(), "{check:?}: corrupted stop was accepted");
                        let reason = if matches!(check, Check::OriginalSyscall) {
                            "syscall skip changed syscall identity"
                        } else {
                            "syscall skip did not stop at kernel return"
                        };
                        assert_eq!(
                            traced
                                .fatal_session()
                                .failure_snapshot()
                                .unwrap()
                                .primary()
                                .to_string(),
                            format!("execution-boundary-unclassified-continuation: {reason}")
                        );
                    }
                }
                if matches!(check, Check::RetiredClock) {
                    // Retire actual owned counters at an authenticated completed
                    // skip, then request the supported post-syscall boundary.
                    // This is a resource-failure fixture, not a no-PMU claim.
                    traced.timer.read_clock();
                    assert!(traced.timer.close_after_failure().is_empty());
                    assert!(
                        traced
                            .execution_boundary(stopped, ExecutionBoundaryKind::ReadyAfterSyscall)
                            .await
                            .is_err()
                    );
                    assert_eq!(
                        traced
                            .fatal_session()
                            .failure_snapshot()
                            .unwrap()
                            .primary()
                            .to_string(),
                        format!(
                            "execution-boundary-stop-unproved: clock read: {}",
                            reverie::Errno::ENODEV
                        )
                    );
                    // The clock refusal must precede interlock acquisition.
                    let guard = traced.ptracer_waits.execution_guard().unwrap();
                    let (mut primary, recovery) =
                        stopped.inhibit_resume_with_guard(&guard).unwrap();
                    primary.release().unwrap();
                    assert_eq!(recovery.state(), safeptrace::ResumeInterlockState::Released);
                }
                assert_eq!(callbacks.load(Ordering::SeqCst), 0);
                assert_eq!(progress.read(), 1);
                // A poisoned custody lock would panic here. Repeated explicit
                // recovery must remain usable after the named refusal.
                let custody = traced.ptracer_waits.execution.get().unwrap();
                custody.recover_for_terminal().unwrap();
                custody.recover_for_terminal().unwrap();
                assert_eq!(unsafe { libc::kill(raw, libc::SIGKILL) }, 0);
                let (stopped, _) = wait.assume_stopped();
                let terminal = traced
                    .ptracer_waits
                    .wait_owned_stopped(stopped)
                    .await
                    .unwrap();
                assert!(matches!(
                    terminal,
                    Wait::Exited(tid, ExitStatus::Signaled(Signal::SIGKILL, false)) if tid == pid
                ));
                child.0 = 0;
                assert_eq!(progress.read(), 1);
                assert!(traced.timer.close_after_failure().is_empty());
            })
            .await
            .expect("real syscall-skip fixture wall backstop");
        });
    }

    #[test]
    fn unchanged_kernel_return_signature_is_accepted() {
        assert_case(Check::Unchanged);
    }

    #[test]
    fn changed_instruction_pointer_refuses_kernel_return() {
        assert_case(Check::InstructionPointer);
    }

    #[test]
    fn changed_stack_pointer_refuses_kernel_return() {
        assert_case(Check::StackPointer);
    }

    #[test]
    fn changed_return_value_refuses_kernel_return() {
        assert_case(Check::ReturnValue);
    }

    #[test]
    fn changed_original_syscall_refuses_kernel_return() {
        assert_case(Check::OriginalSyscall);
    }

    #[test]
    fn retired_clock_refuses_ready_without_poisoning_custody() {
        assert_case(Check::RetiredClock);
    }

    #[test]
    fn exited_during_skip_refuses_changed_identity() {
        assert_case(Check::ExitedDuringSkip);
    }

    #[test]
    fn exit_stop_during_skip_refuses_interrupted_transport() {
        assert_case(Check::ExitStopDuringSkip);
    }
}
