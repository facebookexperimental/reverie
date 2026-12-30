/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The lifecycle contract on ptrace: which forks, vforks, execs and exits
//! happen without the provider being asked first.
//!
//! The kernel is this backend's effect witness for fork and exec. Its
//! new-child and exec stops say an event really happened whatever the tool
//! subscribed to. Exit is weaker: effect and closed are paired notes in
//! the tool's exit hook, moved there because the run loop's exited arm
//! didn't fire for the root, so their order proves nothing.
//! while a note at the start of the provider's `execute` says whether the
//! provider was asked. The guest's own pipe lines adjudicate both, so a
//! bypass that leaves guest output identical still changes a row.
//!
//! What the runs show: an injected call crosses
//! the provider, a tail-injected or unsubscribed one doesn't, and a
//! successful exec never closes because the callback that injected it never
//! resumes and nothing else reports the event's completion. Every such row
//! is a named expected failure for the follow-up, whose opt-in early stops open a
//! record at entry and close it from these same kernel stops.
//!
//! The test reruns itself in a subprocess that runs nothing else. Host task
//! numbers are unique enough to filter by, but process isolation is simpler
//! and it's what the other backends need anyway.

#[path = "../../reverie-test-support/src/lifecycle.rs"]
pub(crate) mod lifecycle;
#[path = "../../reverie-test-support/src/lifecycle_recorder.rs"]
mod lifecycle_recorder;
use lifecycle::*;
use lifecycle_recorder::*;
use reverie::Error;
use reverie::ExitStatus;
use reverie::GlobalRPC;
use reverie::GlobalTool;
use reverie::Guest;
use reverie::Pid;
use reverie::Subscription;
use reverie::Tool;
use reverie::syscalls::Syscall;

/// Notes a lifecycle syscall by number, ignoring every other call.
fn note_syscall(number: i64, leg: Leg, task: i32, detail: i64, initial: bool) {
    if let Ok(kind) = Kind::try_from(number) {
        note(kind, leg, task, 0, detail, initial);
    }
}

/// Notes the provider being asked about a lifecycle call.
pub(crate) fn provider_asked(number: i64, task: i32, initial: bool) {
    note_syscall(number, Leg::Asked, task, 0, initial);
}

/// Notes the provider returning an outcome for a lifecycle call. A call
/// whose callback never resumes, such as a successful exec, gets no such
/// note, and that absence is the row's gap.
pub(crate) fn provider_closed(number: i64, task: i32, detail: i64, initial: bool) {
    note_syscall(number, Leg::Closed, task, detail, initial);
}

/// Notes the kernel's new-child stop. A clone isn't a row here: the guest
/// issues fork and vfork by number, and thread starts belong to the wider
/// provider plan.
pub(crate) fn effect_new_child(op: safeptrace::ChildOp, task: i32, child: i32) {
    let kind = match op {
        safeptrace::ChildOp::Fork => Kind::Fork,
        safeptrace::ChildOp::Vfork => Kind::Vfork,
        safeptrace::ChildOp::Clone => return,
    };
    note(kind, Leg::Effect, task, child, 0, false);
}

/// Notes the kernel's exec stop, which proves the image was replaced.
pub(crate) fn effect_exec(task: i32, initial: bool) {
    note(Kind::Exec, Leg::Effect, task, 0, 0, initial);
}

/// Notes a task's death as the run loop takes it. The death is both the
/// effect and the backend's one completion report for the exit, so a
/// planted second report changes the closed count and fails the row.
pub(crate) fn effect_exit(task: i32) {
    note(Kind::Exit, Leg::Effect, task, 0, 0, false);
    note(Kind::Exit, Leg::Closed, task, 0, 0, false);
}

/// The tool's mode, as configuration the subscriptions and handler share.
fn mode_of(config: u8) -> Mode {
    Mode::ALL[usize::from(config)]
}

#[derive(Debug, Default)]
struct LifecycleGlobal;

#[reverie::global_tool]
impl GlobalTool for LifecycleGlobal {
    type Request = ();
    type Response = ();
    type Config = u8;

    async fn receive_rpc(&self, _from: Pid, _message: ()) {}
}

#[derive(Debug, Default)]
struct LifecycleTool;

#[reverie::tool]
impl Tool for LifecycleTool {
    type GlobalState = LifecycleGlobal;
    type ThreadState = ();

    fn subscriptions(config: &u8) -> Subscription {
        match mode_of(*config) {
            Mode::Nothing => Subscription::none(),
            Mode::Inject | Mode::Tail => Subscription::all_syscalls(),
        }
    }

    async fn handle_syscall_event<T: Guest<Self>>(
        &self,
        guest: &mut T,
        syscall: Syscall,
    ) -> Result<i64, Error> {
        match mode_of(*guest.config()) {
            Mode::Inject => Ok(guest.inject(syscall).await?),
            // Nothing subscribes, so only the tail mode reaches this arm.
            Mode::Nothing | Mode::Tail => guest.tail_inject(syscall).await,
        }
    }

    async fn on_exit_process<G: GlobalRPC<LifecycleGlobal>>(
        self,
        pid: Pid,
        _global_state: &G,
        _exit_status: ExitStatus,
    ) -> Result<(), Error> {
        // The run loop's exited arm didn't fire for the root in the first
        // local run, whatever path took the death. This hook is the
        // backend's own completion report and every path reaches it.
        effect_exit(pid.as_raw());
        Ok(())
    }
}

/// Today's ptrace table. Counts are asked, effect, closed, in that order,
/// and the witness and exit code are the guest's in every mode: the guest
/// behaves the same whether or not anyone asked the provider.
fn expected(mode: Mode, scenario: Scenario) -> Expected {
    let asked = usize::from(mode == Mode::Inject);
    let unasked = match mode {
        Mode::Nothing => Some((
            "the kernel filter lets an unsubscribed lifecycle call through unasked",
            "opt-in ptrace early stops",
        )),
        Mode::Tail => Some((
            "a tail-injected lifecycle call bypasses the provider",
            "opt-in ptrace early stops",
        )),
        Mode::Inject => None,
    };
    match scenario {
        Scenario::Fork => Expected {
            gap: unasked,
            row: row(
                asked,
                1,
                asked,
                true,
                &["root", "fork-child", "fork"],
                &[(0, 0), (0, 0), (1, exited(11))],
                10,
            ),
        },
        Scenario::Vfork => Expected {
            gap: unasked,
            row: row(
                asked,
                1,
                asked,
                true,
                &["root", "vfork-child", "vfork"],
                &[(0, 0), (0, 0), (1, exited(12))],
                10,
            ),
        },
        Scenario::ForkExec => Expected {
            gap: Some(match mode {
                Mode::Inject => (
                    "a successful exec in a forked child never closes: its callback never resumes",
                    "opt-in ptrace early stops",
                ),
                _ => unasked.unwrap(),
            }),
            row: row(
                asked,
                1,
                0,
                true,
                &["root", "exec-child", "fork-exec"],
                &[(0, 0), (0, 0), (1, exited(13))],
                10,
            ),
        },
        Scenario::ExecFailed => Expected {
            gap: unasked,
            row: row(
                asked,
                0,
                asked,
                true,
                &["root", "exec-failed"],
                &[(0, 0), (-2, 0)],
                10,
            ),
        },
        Scenario::ExecRoot => Expected {
            gap: Some(match mode {
                Mode::Inject => (
                    "a successful exec never closes: its callback never resumes",
                    "opt-in ptrace early stops",
                ),
                _ => unasked.unwrap(),
            }),
            row: row(
                asked,
                1,
                0,
                true,
                &["root", "exec-root"],
                &[(0, 0), (0, 0)],
                14,
            ),
        },
        Scenario::Exit => Expected {
            gap: unasked,
            row: row(asked, 1, 1, true, &["root"], &[(0, 0)], 14),
        },
    }
}

const CHILD_ENV: &str = "REVERIE_PTRACE_LIFECYCLE_CONTRACT_CHILD";

#[test]
fn lifecycle_contract_ptrace() {
    if std::env::var_os(CHILD_ENV).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("lifecycle_contract_tests::lifecycle_contract_ptrace")
            .arg("--exact")
            .arg("--nocapture")
            .env(CHILD_ENV, "1")
            .stderr(std::process::Stdio::inherit())
            .output()
            .expect("run the isolated lifecycle contract check");
        let stdout = String::from_utf8_lossy(&output.stdout);
        eprintln!(
            "lifecycle subprocess stdout:\n{stdout}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "isolated lifecycle contract check failed with {}\nstdout:\n{stdout}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr),
        );
        print!("{stdout}");
        return;
    }

    let scratch = Scratch::new("ptrace");
    let guest = compile_guest(&scratch.0);
    let guest = guest.to_str().unwrap().to_owned();
    let mut failures = Vec::new();
    for (index, mode) in Mode::ALL.into_iter().enumerate() {
        for scenario in Scenario::ALL {
            arm();
            let (output, _global) = crate::testing::test_cmd_with_config::<LifecycleTool>(
                &guest,
                &[&guest, scenario.name()],
                index as u8,
            )
            .unwrap_or_else(|error| panic!("ptrace {} {}: {error}", mode.name(), scenario.name()));
            let observations = take();
            let witness = parse_witness(&output.stdout);
            let ExitStatus::Exited(code) = output.status else {
                panic!(
                    "ptrace {} {}: guest ended as {:?}, witness={witness:?}",
                    mode.name(),
                    scenario.name(),
                    output.status,
                );
            };
            let expected = expected(mode, scenario);
            let actual = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                check(
                    "ptrace",
                    mode,
                    scenario,
                    &observations,
                    &witness,
                    code,
                    &expected,
                )
            })) {
                Ok(actual) => actual,
                Err(_) => {
                    failures.push(format!("{}-{}", mode.name(), scenario.name()));
                    continue;
                }
            };
            println!(
                "ptrace {:8} {:12} asked={} effect={} closed={} ordered={} witness={} exit={}",
                mode.name(),
                scenario.name(),
                actual.asked,
                actual.effect,
                actual.closed,
                actual.ordered,
                actual.witness.len(),
                actual.exit_code,
            );
        }
    }
    assert!(failures.is_empty(), "ptrace rows failed: {failures:?}");
}

static FORK_TOOK_EFFECT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[derive(Debug, Default)]
struct DropFirstFork;

#[reverie::tool]
impl Tool for DropFirstFork {
    type GlobalState = LifecycleGlobal;
    type ThreadState = ();

    fn subscriptions(_config: &u8) -> Subscription {
        Subscription::all_syscalls()
    }

    async fn handle_syscall_event<T: Guest<Self>>(
        &self,
        guest: &mut T,
        syscall: Syscall,
    ) -> Result<i64, Error> {
        use futures::Future;
        use futures::FutureExt;
        if matches!(syscall, Syscall::Fork(_)) {
            // The question this slice has to answer first: can the tracer
            // carry on after a Tool drops a lifecycle call, or does the
            // run fail? The record's ending depends on it.
            let mode = std::env::var("REVERIE_DROPPED_FORK_RETURN").unwrap_or_default();
            let dropped = if mode == "2" {
                // Poll, let the child appear, then poll again so the
                // tracer handles it and closes the fork's record while
                // the parent is still mid-call. Dropping here is the
                // window a record-based guard can't see.
                let mut call = Box::pin(guest.inject(syscall));
                let waker = futures::task::noop_waker();
                let mut cx = std::task::Context::from_waker(&waker);
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
                loop {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "the child never appeared"
                    );
                    if call.as_mut().poll(&mut cx).is_ready() {
                        // The fork finished first; the outer test retries.
                        std::process::exit(42);
                    }
                    if FORK_TOOK_EFFECT.load(std::sync::atomic::Ordering::SeqCst) {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                None
            } else {
                guest.inject(syscall).now_or_never()
            };
            println!(
                "dropped fork completed synchronously: {}",
                dropped.is_some()
            );
            if mode == "3" {
                guest
                    .tail_inject(reverie::syscalls::Getpid::default())
                    .await;
            }
            if mode == "1" {
                // Let the fork's stop arrive, so returning can't win by timing.
                std::thread::sleep(std::time::Duration::from_millis(200));
                return Ok(0);
            }
            return Ok(guest.inject(reverie::syscalls::Getpid::default()).await?);
        }
        Ok(guest.inject(syscall).await?)
    }
}

#[test]
fn a_dropped_fork_ends_a_returning_callback_too() {
    dropped_fork_ends_the_run(1);
}

#[test]
fn a_fork_dropped_after_its_child_appeared_ends_the_run_by_name() {
    dropped_fork_ends_the_run(2);
}

#[test]
fn a_tail_injection_after_a_dropped_fork_ends_the_run_by_name() {
    dropped_fork_ends_the_run(3);
}

#[test]
fn a_dropped_fork_ends_the_run_by_name() {
    dropped_fork_ends_the_run(0);
}

fn dropped_fork_ends_the_run(returning: u8) {
    if std::env::var_os(CHILD_ENV).is_none() {
        let mut tries = 0;
        let output = loop {
            tries += 1;
            let output = std::process::Command::new(std::env::current_exe().unwrap())
            .arg(match returning {
                1 => "lifecycle_contract_tests::a_dropped_fork_ends_a_returning_callback_too",
                2 => {
                    "lifecycle_contract_tests::a_fork_dropped_after_its_child_appeared_ends_the_run_by_name"
                }
                3 => {
                    "lifecycle_contract_tests::a_tail_injection_after_a_dropped_fork_ends_the_run_by_name"
                }
                _ => "lifecycle_contract_tests::a_dropped_fork_ends_the_run_by_name",
            })
            .arg("--exact")
            .arg("--nocapture")
            .env(CHILD_ENV, "1")
            .env(
                "REVERIE_DROPPED_FORK_RETURN",
                match returning { 1 => "1", 2 => "2", 3 => "3", _ => "" },
            )
            .output()
            .unwrap();
            if returning != 2 || output.status.code() != Some(42) {
                break output;
            }
            assert!(tries < 20, "the window was never reached");
        };
        eprintln!("{}", String::from_utf8_lossy(&output.stdout));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            text.contains("the Tool dropped an issued lifecycle call"),
            "{text}"
        );
        return;
    }
    let scratch = Scratch::new("ptrace-drop");
    let guest = compile_guest(&scratch.0);
    let guest = guest.to_str().unwrap().to_owned();
    let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = events.clone();
    let mut cmd = reverie::process::Command::new(&guest);
    cmd.args([guest.as_str(), Scenario::Fork.name()])
        .stdout(reverie::process::Stdio::piped())
        .stderr(reverie::process::Stdio::piped());
    let result = crate::testing::run_tokio_test(async move {
        let tracer = crate::TracerBuilder::<DropFirstFork>::new(cmd)
            .config(0)
            .lifecycle_observer(std::sync::Arc::new(move |event| {
                if matches!(
                    event,
                    reverie::provider::lifecycle::LifecycleEvent::Closed(
                        reverie::provider::lifecycle::ClosedRecord::Call {
                            kind: reverie::provider::lifecycle::CallKind::Fork,
                            close: reverie::provider::lifecycle::CallClose::TookEffect(_),
                            ..
                        }
                    )
                ) {
                    FORK_TOOK_EFFECT.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                sink.lock().unwrap().push(event)
            }))
            .spawn()
            .await?;
        tracer.wait_with_output().await
    });
    println!("dropped fork run: {result:?}");
    let error = result.expect_err("the run must end");
    assert!(
        format!("{error:?}").contains("the Tool dropped an issued lifecycle call"),
        "{error:?}"
    );
    // The fork's own record, not just the run's failure: a context the
    // Tool dropped closes as backend failure where the callback failed.
    let events = events.lock().unwrap();
    println!("dropped fork events: {events:?}");
    assert!(
        events.iter().any(|event| matches!(
            event,
            reverie::provider::lifecycle::LifecycleEvent::Closed(
                reverie::provider::lifecycle::ClosedRecord::Call {
                    kind: reverie::provider::lifecycle::CallKind::Fork,
                    close: reverie::provider::lifecycle::CallClose::BackendFailure
                        | reverie::provider::lifecycle::CallClose::TookEffect(_),
                    ..
                }
            )
        )),
        "{events:?}"
    );
    if returning == 2 {
        assert!(
            events.iter().any(|event| matches!(
                event,
                reverie::provider::lifecycle::LifecycleEvent::Closed(
                    reverie::provider::lifecycle::ClosedRecord::Call {
                        kind: reverie::provider::lifecycle::CallKind::Fork,
                        close: reverie::provider::lifecycle::CallClose::TookEffect(_),
                        ..
                    }
                )
            )),
            "the child never appeared, so this never reached the window: {events:?}"
        );
    }
}

/// A worker's exec cancels the leader's injected vfork-style clone.
/// Linux killed that call, not the Tool, so the new image must run.
#[test]
fn a_workers_exec_doesnt_refuse_the_new_image() {
    if std::env::var_os(CHILD_ENV).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "lifecycle_contract_tests::a_workers_exec_doesnt_refuse_the_new_image",
                "--exact",
                "--nocapture",
            ])
            .env(CHILD_ENV, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let scratch = Scratch::new("ptrace-worker-exec");
    let source = scratch.0.join("guest.c");
    let guest = scratch.0.join("guest");
    std::fs::write(
        &source,
        r#"
#define _GNU_SOURCE
#include <sched.h>
#include <signal.h>
#include <pthread.h>
#include <stdlib.h>
#include <unistd.h>
static volatile int started; static pid_t parent_pid;
static int child(void *p) { started = 1; while (getppid() == parent_pid) usleep(1000); _exit(0); }
static void *worker(void *p) {
    while (!started) usleep(1000);
    execl("/bin/true", "true", (char*)0);
    _exit(3);
}
static char stack[65536];
int main(void) {
    parent_pid = getpid();
    pthread_t t; pthread_create(&t, 0, worker, 0);
    clone(child, stack + sizeof stack, CLONE_VM|CLONE_VFORK|SIGCHLD, 0);
    return 4;
}
"#,
    )
    .unwrap();
    let cc = std::process::Command::new("cc")
        .args(["-O2", "-pthread"])
        .arg(&source)
        .arg("-o")
        .arg(&guest)
        .output()
        .unwrap();
    assert!(
        cc.status.success(),
        "{}",
        String::from_utf8_lossy(&cc.stderr)
    );
    let mut cmd = reverie::process::Command::new(&guest);
    cmd.stdout(reverie::process::Stdio::piped())
        .stderr(reverie::process::Stdio::piped());
    let result = crate::testing::run_tokio_test(async move {
        let tracer = crate::TracerBuilder::<DropFirstFork>::new(cmd)
            .config(0)
            .lifecycle_observer(std::sync::Arc::new(|_| {}))
            .spawn()
            .await?;
        tracer.wait_with_output().await
    });
    let (output, _global) = result.expect("the new image must run");
    assert!(matches!(output.status, ExitStatus::Exited(0)), "{output:?}");
}

/// Records for calls the tracer already stops for, with nothing opted in.
/// The guest's own witness lines say the events really happened, so a
/// missing record can't hide behind a quiet guest.
#[test]
fn stopped_for_calls_close_their_records() {
    use reverie::provider::lifecycle::*;
    if std::env::var_os(CHILD_ENV).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("lifecycle_contract_tests::stopped_for_calls_close_their_records")
            .arg("--exact")
            .arg("--nocapture")
            .env(CHILD_ENV, "1")
            .output()
            .unwrap();
        eprintln!("{}", String::from_utf8_lossy(&output.stdout));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let scratch = Scratch::new("ptrace-records");
    let guest = compile_guest(&scratch.0);
    let guest = guest.to_str().unwrap().to_owned();
    // Mode::Inject subscribes to everything, so the tracer stops for the
    // call without the early-stop switch this slice doesn't add yet.
    let inject = Mode::ALL
        .iter()
        .position(|mode| *mode == Mode::Inject)
        .unwrap() as u8;
    for scenario in [Scenario::Fork, Scenario::ExecFailed, Scenario::ForkExec] {
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = events.clone();
        let mut cmd = reverie::process::Command::new(&guest);
        cmd.args([guest.as_str(), scenario.name()])
            .stdout(reverie::process::Stdio::piped())
            .stderr(reverie::process::Stdio::piped());
        let (output, _) = crate::testing::run_tokio_test(async move {
            let tracer = crate::TracerBuilder::<LifecycleTool>::new(cmd)
                .config(inject)
                .lifecycle_observer(std::sync::Arc::new(move |event| {
                    sink.lock().unwrap().push(event)
                }))
                .spawn()
                .await?;
            tracer.wait_with_output().await
        })
        .unwrap_or_else(|error| panic!("{}: {error}", scenario.name()));
        let witness = parse_witness(&output.stdout);
        assert!(!witness.is_empty(), "{}: no witness", scenario.name());
        let events = events.lock().unwrap();
        println!(
            "ptrace records {} witness={} events={events:?}",
            scenario.name(),
            witness.len()
        );
        let closed: Vec<_> = events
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
        // Every opened call closes exactly once.
        let opened = events
            .iter()
            .filter(|event| matches!(event, LifecycleEvent::CallOpened { .. }))
            .count();
        assert_eq!(opened, closed.len(), "{}: {events:?}", scenario.name());
        assert!(
            !closed
                .iter()
                .any(|(_, _, close)| *close == CallClose::BackendFailure),
            "{}: {closed:?}",
            scenario.name()
        );
        match scenario {
            Scenario::Fork => assert!(
                closed
                    .iter()
                    .any(|(kind, issued, close)| *kind == CallKind::Fork
                        && *issued
                        && matches!(close, CallClose::TookEffect(_))),
                "{closed:?}"
            ),
            Scenario::ExecFailed => {
                assert!(
                    closed.iter().any(|(kind, _, close)| *kind == CallKind::Exec
                        && *close == CallClose::Failed(-2)),
                    "{closed:?}"
                )
            }
            _ => assert!(
                closed.iter().any(|(kind, _, close)| *kind == CallKind::Exec
                    && *close == CallClose::ImageReplaced),
                "{closed:?}"
            ),
        }
    }
}

/// A worker thread execs, so the leader's task takes over a life that
/// isn't its own. The exec must close as image replaced, and nothing in
/// a healthy run may close as backend failure.
#[test]
fn a_worker_threads_exec_closes_as_image_replaced() {
    use reverie::provider::lifecycle::*;
    if std::env::var_os(CHILD_ENV).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("lifecycle_contract_tests::a_worker_threads_exec_closes_as_image_replaced")
            .arg("--exact")
            .arg("--nocapture")
            .env(CHILD_ENV, "1")
            .output()
            .unwrap();
        eprintln!("{}", String::from_utf8_lossy(&output.stdout));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let scratch = Scratch::new("ptrace-worker-exec");
    let source = scratch.0.join("worker.c");
    std::fs::write(
        &source,
        r#"
#include <pthread.h>
#include <unistd.h>
#include <stdio.h>
static void *worker(void *path) {
    char *args[] = {path, path, "execed", 0};
    char *env[] = {0};
    execve(path, args, env);
    _exit(23);
}
int main(int argc, char **argv) {
    if (argc > 2) { puts("W worker-execed"); return 14; }
    pthread_t thread;
    if (pthread_create(&thread, 0, worker, argv[0])) return 24;
    for (;;) pause();
}
"#,
    )
    .unwrap();
    let guest = scratch.0.join("worker");
    let output = std::process::Command::new("cc")
        .args(["-O2", "-pthread"])
        .arg(&source)
        .arg("-o")
        .arg(&guest)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let guest = guest.to_str().unwrap().to_owned();
    let inject = Mode::ALL
        .iter()
        .position(|mode| *mode == Mode::Inject)
        .unwrap() as u8;
    let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = events.clone();
    let mut cmd = reverie::process::Command::new(&guest);
    cmd.args([guest.as_str()])
        .stdout(reverie::process::Stdio::piped())
        .stderr(reverie::process::Stdio::piped());
    let (output, _) = crate::testing::run_tokio_test(async move {
        let tracer = crate::TracerBuilder::<LifecycleTool>::new(cmd)
            .config(inject)
            .lifecycle_observer(std::sync::Arc::new(move |event| {
                sink.lock().unwrap().push(event)
            }))
            .spawn()
            .await?;
        tracer.wait_with_output().await
    })
    .unwrap();
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("worker-execed"),
        "{output:?}"
    );
    let events = events.lock().unwrap();
    println!("worker exec events: {events:?}");
    assert!(
        events.iter().any(|event| matches!(
            event,
            LifecycleEvent::Closed(ClosedRecord::Call {
                kind: CallKind::Exec,
                issued: true,
                close: CallClose::ImageReplaced,
                ..
            })
        )),
        "{events:?}"
    );
    assert!(
        !events.iter().any(|event| matches!(
            event,
            LifecycleEvent::Closed(ClosedRecord::Call {
                close: CallClose::BackendFailure,
                ..
            }) | LifecycleEvent::Closed(ClosedRecord::Task {
                close: TaskClose::BackendFailure,
                ..
            })
        )),
        "a healthy run: {events:?}"
    );
}

/// The first thread exits 3 and a worker then ends the group with 7.
/// Linux replaces the first thread's final wait status with the
/// process's, so its record has to come from its own exit stop.
#[test]
fn a_threads_own_exit_keeps_its_status() {
    use reverie::provider::lifecycle::*;
    if std::env::var_os(CHILD_ENV).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("lifecycle_contract_tests::a_threads_own_exit_keeps_its_status")
            .arg("--exact")
            .arg("--nocapture")
            .env(CHILD_ENV, "1")
            .output()
            .unwrap();
        eprintln!("{}", String::from_utf8_lossy(&output.stdout));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let scratch = Scratch::new("ptrace-own-exit");
    let source = scratch.0.join("own.c");
    std::fs::write(
        &source,
        r#"
#include <pthread.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <stdio.h>
static void *worker(void *leader) {
    pthread_join((pthread_t)leader, 0);
    syscall(SYS_exit_group, 7);
    return 0;
}
int main(void) {
    pthread_t thread;
    if (pthread_create(&thread, 0, worker, (void *)pthread_self())) return 24;
    syscall(SYS_exit, 3);
    return 25;
}
"#,
    )
    .unwrap();
    let guest = scratch.0.join("own");
    let output = std::process::Command::new("cc")
        .args(["-O2", "-pthread"])
        .arg(&source)
        .arg("-o")
        .arg(&guest)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let guest = guest.to_str().unwrap().to_owned();
    let inject = Mode::ALL
        .iter()
        .position(|mode| *mode == Mode::Inject)
        .unwrap() as u8;
    let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = events.clone();
    let mut cmd = reverie::process::Command::new(&guest);
    cmd.args([guest.as_str()])
        .stdout(reverie::process::Stdio::piped())
        .stderr(reverie::process::Stdio::piped());
    let (output, _) = crate::testing::run_tokio_test(async move {
        let tracer = crate::TracerBuilder::<LifecycleTool>::new(cmd)
            .config(inject)
            .lifecycle_observer(std::sync::Arc::new(move |event| {
                sink.lock().unwrap().push(event)
            }))
            .spawn()
            .await?;
        tracer.wait_with_output().await
    })
    .unwrap();
    assert_eq!(output.status, reverie::ExitStatus::Exited(7));
    let events = events.lock().unwrap();
    println!("own exit events: {events:?}");
    assert!(
        events.iter().any(|event| matches!(
            event,
            LifecycleEvent::Closed(ClosedRecord::Call {
                kind: CallKind::Exit,
                close: CallClose::Exited(reverie::ExitStatus::Exited(3)),
                ..
            })
        )),
        "the first thread's own exit: {events:?}"
    );
    assert!(
        events.iter().any(|event| matches!(
            event,
            LifecycleEvent::Closed(ClosedRecord::Task {
                close: TaskClose::OwnExit(reverie::ExitStatus::Exited(3)),
                ..
            })
        )),
        "{events:?}"
    );
}

/// With the switch on, a Tool that subscribes to nothing still gets
/// records, and it still sees no syscall callback for them. The guest's
/// witness lines are the independent check.
#[test]
fn the_switch_records_calls_nobody_subscribed_to() {
    use reverie::provider::lifecycle::*;
    if std::env::var_os(CHILD_ENV).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("lifecycle_contract_tests::the_switch_records_calls_nobody_subscribed_to")
            .arg("--exact")
            .arg("--nocapture")
            .env(CHILD_ENV, "1")
            .output()
            .unwrap();
        eprintln!("{}", String::from_utf8_lossy(&output.stdout));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let scratch = Scratch::new("ptrace-switch");
    let guest = compile_guest(&scratch.0);
    let guest = guest.to_str().unwrap().to_owned();
    let nothing = Mode::ALL.iter().position(|m| *m == Mode::Nothing).unwrap() as u8;
    for scenario in Scenario::ALL {
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = events.clone();
        let mut cmd = reverie::process::Command::new(&guest);
        cmd.args([guest.as_str(), scenario.name()])
            .stdout(reverie::process::Stdio::piped())
            .stderr(reverie::process::Stdio::piped());
        let (output, _) = crate::testing::run_tokio_test(async move {
            crate::TracerBuilder::<LifecycleTool>::new(cmd)
                .config(nothing)
                .trace_lifecycle_calls(true)
                .lifecycle_observer(std::sync::Arc::new(move |e| sink.lock().unwrap().push(e)))
                .spawn()
                .await?
                .wait_with_output()
                .await
        })
        .unwrap_or_else(|e| panic!("{}: {e}", scenario.name()));
        let witness = parse_witness(&output.stdout);
        assert!(!witness.is_empty(), "{}: no witness", scenario.name());
        let events = events.lock().unwrap();
        println!(
            "switch {} witness={} events={events:?}",
            scenario.name(),
            witness.len()
        );
        let opened = events
            .iter()
            .filter(|e| matches!(e, LifecycleEvent::CallOpened { .. }))
            .count();
        let closed: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                LifecycleEvent::Closed(ClosedRecord::Call {
                    kind,
                    issued,
                    close,
                    ..
                }) => Some((*kind, *issued, *close)),
                _ => None,
            })
            .collect();
        assert!(opened > 0, "{}: no records", scenario.name());
        assert_eq!(opened, closed.len(), "{}: {events:?}", scenario.name());
        assert!(
            !closed
                .iter()
                .any(|(_, _, c)| *c == CallClose::BackendFailure),
            "{}: {closed:?}",
            scenario.name()
        );
        // The scenario's own call, by ending. Counts alone can't see a
        // fork that closed as dropped.
        let want = match scenario {
            Scenario::Fork => (CallKind::Fork, "took effect"),
            Scenario::Vfork => (CallKind::Vfork, "took effect"),
            Scenario::ForkExec | Scenario::ExecRoot => (CallKind::Exec, "image replaced"),
            Scenario::ExecFailed => (CallKind::Exec, "failed -2"),
            Scenario::Exit => (CallKind::Exit, "exited"),
        };
        assert!(
            closed.iter().any(|(kind, issued, close)| *kind == want.0
                && *issued
                && match want.1 {
                    "took effect" => matches!(close, CallClose::TookEffect(_)),
                    "image replaced" => *close == CallClose::ImageReplaced,
                    "failed -2" => *close == CallClose::Failed(-2),
                    _ => matches!(close, CallClose::Exited(_)),
                }),
            "{}: wanted {want:?} in {closed:?}",
            scenario.name()
        );
        if scenario == Scenario::ForkExec {
            assert!(
                closed
                    .iter()
                    .any(|(kind, issued, close)| *kind == CallKind::Fork
                        && *issued
                        && matches!(close, CallClose::TookEffect(_))),
                "fork-exec's fork took effect too: {closed:?}"
            );
        }
    }
}
