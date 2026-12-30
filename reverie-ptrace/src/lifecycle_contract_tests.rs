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
