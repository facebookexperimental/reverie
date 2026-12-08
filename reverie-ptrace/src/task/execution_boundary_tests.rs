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
    InterruptedSkip,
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

#[derive(Default)]
struct Evidence {
    boundaries: Mutex<Vec<Seen>>,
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
        if self.config.case == Case::InterruptedSkip && before == 0 {
            assert_eq!(number, Sysno::getpid);
            // A real SIGTRAP queued at the intercepted syscall can absorb
            // SINGLESTEP's own report. It is not proof the skip completed.
            assert_eq!(
                unsafe { libc::kill(guest.tid().as_raw(), libc::SIGTRAP) },
                0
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
        usize::from(matches!(case, Case::DeferredTail | Case::InterruptedSkip)),
        "{case:?} dispatched an unexpected syscall handler"
    );
    if case != Case::Timer {
        let expected_boundaries = match case {
            Case::InjectionAfterInstall => 0,
            Case::DeferredTail | Case::InterruptedSkip => 2,
            Case::Fork | Case::Exec | Case::Signal => 1,
            _ => unreachable!("not an unclassified-continuation fixture"),
        };
        assert_eq!(
            evidence.boundaries.lock().unwrap().len(),
            expected_boundaries
        );
        if case == Case::InterruptedSkip {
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
fn external_sigtrap_cannot_complete_the_intercepted_syscall_skip() {
    assert_unclassified(Case::InterruptedSkip, 1);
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
