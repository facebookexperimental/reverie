/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The lifecycle contract on KVM: which forks, vforks, execs and exits
//! happen without the provider being asked first.
//!
//! A test-only note at the start of the provider's `execute` says whether
//! the provider was asked. Notes where the backend prepares a forked
//! process and where it replaces an image say when the event really
//! happened, reusing the sites `entry_action_tests` already marks but not
//! its storage: that recorder keeps thread-local counts, and a forked
//! child's events run on spawned host threads, so they'd vanish and read
//! as gaps that aren't real. The action wrappers note the close, and the
//! tool's exit hook reports a death, which is the one completion report an
//! exit gets today. The guest's own lines adjudicate all of it.
//!
//! What the runs show: an unsubscribed call runs
//! on the executor directly and never crosses the provider trait, while
//! both subscribed modes cross it, because tail injection goes through
//! injection here. Counts alone can't show the central KVM gap, though. A
//! staged action has no key, so a later call can take an earlier call's
//! action, and a well-behaved guest never leaves one staged. The
//! dropped-callback probe in `runtime/process_plan_tests.rs` records that
//! by name; these rows carry it as their gap until the backend binds actions to the
//! call that staged them.
//!
//! The test reruns itself in a subprocess that runs nothing else, because
//! synthetic task numbers repeat across parallel KVM runs and process
//! isolation is what makes the records attributable.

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

use crate::KvmBackend;
use crate::executor::ProcessAction;

/// Notes the provider being asked about a lifecycle call.
pub(crate) fn provider_asked(number: i64, task: i32, initial: bool) {
    note_syscall(number, Leg::Asked, task, 0, initial);
}

/// Notes the provider returning an outcome directly, as a failed exec
/// does. A staged process action still closes in its wrapper.
pub(crate) fn provider_closed(number: i64, task: i32, detail: i64, initial: bool) {
    // An exit also returns here, but its completion report is the exit
    // hook; counting both would invent a double close.
    if Kind::from_syscall(number) != Some(Kind::Exit) {
        note_syscall(number, Leg::Closed, task, detail, initial);
    }
}

/// Notes the backend preparing a forked or vforked process.
pub(crate) fn effect_fork(share_address_space: bool, task: i32, child: i32) {
    let kind = if share_address_space {
        Kind::Vfork
    } else {
        Kind::Fork
    };
    note(kind, Leg::Effect, task, child, 0, false);
}

/// Notes the backend replacing a process image, past the point of no
/// return.
pub(crate) fn effect_exec(task: i32) {
    note(Kind::Exec, Leg::Effect, task, 0, 0, false);
}

/// The lifecycle kind a staged action carries, or `None` for a thread,
/// which this test doesn't observe.
pub(crate) fn action_kind(action: &ProcessAction) -> Option<Kind> {
    match action {
        ProcessAction::Fork {
            share_address_space,
            ..
        } => Some(if *share_address_space {
            Kind::Vfork
        } else {
            Kind::Fork
        }),
        ProcessAction::Exec { .. } => Some(Kind::Exec),
        ProcessAction::Thread { .. } => None,
    }
}

/// Notes an action wrapper reporting the action's completion.
pub(crate) fn action_closed(kind: Option<Kind>, task: i32) {
    if let Some(kind) = kind {
        note(kind, Leg::Closed, task, 0, 0, false);
    }
}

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
            Mode::Nothing | Mode::Tail => guest.tail_inject(syscall).await,
        }
    }

    async fn on_exit_process<G: GlobalRPC<LifecycleGlobal>>(
        self,
        pid: Pid,
        _global_state: &G,
        _exit_status: ExitStatus,
    ) -> Result<(), Error> {
        note(Kind::Exit, Leg::Effect, pid.as_raw(), 0, 0, false);
        note(Kind::Exit, Leg::Closed, pid.as_raw(), 0, 0, false);
        Ok(())
    }
}

/// Today's KVM table. The guest behaves the same in every mode; only the
/// asked leg moves, plus the gaps counts can't show.
fn expected(mode: Mode, scenario: Scenario) -> Expected {
    let asked = usize::from(mode != Mode::Nothing);
    let unasked = (
        "an unsubscribed lifecycle call runs on the executor without crossing the provider",
        "keyed KVM process actions",
    );
    let unbound = (
        "the staged action has no key, so a later call can take it; see the dropped-callback probe",
        "keyed KVM process actions",
    );
    let gap = |subscribed: (&'static str, &'static str)| {
        Some(if mode == Mode::Nothing {
            unasked
        } else {
            subscribed
        })
    };
    match scenario {
        Scenario::Fork => Expected {
            gap: gap(unbound),
            row: row(
                asked,
                1,
                1,
                true,
                &["root", "fork-child", "fork"],
                &[(0, 0), (0, 0), (1, exited(11))],
                10,
            ),
        },
        Scenario::Vfork => Expected {
            gap: gap(unbound),
            row: row(
                asked,
                1,
                1,
                true,
                &["root", "vfork-child", "vfork"],
                &[(0, 0), (0, 0), (1, exited(12))],
                10,
            ),
        },
        Scenario::ForkExec => Expected {
            gap: gap(unbound),
            row: row(
                asked,
                1,
                1,
                true,
                &["root", "exec-child", "fork-exec"],
                &[(0, 0), (0, 0), (1, exited(13))],
                10,
            ),
        },
        Scenario::ExecFailed => Expected {
            gap: (mode == Mode::Nothing).then_some(unasked),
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
            gap: gap(unbound),
            row: row(
                asked,
                1,
                1,
                true,
                &["root", "exec-root"],
                &[(0, 0), (0, 0)],
                14,
            ),
        },
        Scenario::Exit => Expected {
            gap: gap((
                "exit is taken separately from the provider outcome at many call sites",
                "keyed KVM process actions",
            )),
            row: row(asked, 1, 1, true, &["root"], &[(0, 0)], 14),
        },
    }
}

const CHILD_ENV: &str = "REVERIE_KVM_LIFECYCLE_CONTRACT_CHILD";

#[test]
fn lifecycle_contract_kvm() {
    if std::env::var_os(CHILD_ENV).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("lifecycle_contract_tests::lifecycle_contract_kvm")
            .arg("--exact")
            .arg("--nocapture")
            .env(CHILD_ENV, "1")
            .output()
            .expect("run the isolated lifecycle contract check");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "isolated lifecycle contract check failed with {}\nstdout:\n{stdout}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr),
        );
        print!("{stdout}");
        return;
    }

    // A host without KVM reports that capability by name, never as a pass
    // the table earned. REVERIE_REQUIRE_KVM turns it into a failure.
    if let Err(error) = KvmBackend::new(16 * 1024 * 1024) {
        if std::env::var_os("REVERIE_REQUIRE_KVM").is_some() {
            panic!("KVM is required: {error}");
        }
        println!("skipping lifecycle_contract_kvm: /dev/kvm unavailable: {error}");
        return;
    }

    let scratch = Scratch::new("kvm");
    let guest = compile_guest(&scratch.0);
    let guest_path = guest.to_str().unwrap().to_owned();
    for (index, mode) in Mode::ALL.into_iter().enumerate() {
        for scenario in Scenario::ALL {
            let mut backend = KvmBackend::new(256 * 1024 * 1024).unwrap();
            backend
                .install_static_elf_file_with_context(
                    std::fs::File::open(&guest).unwrap(),
                    &[&guest_path, &guest_path, scenario.name()],
                    &[],
                    &scratch.0,
                )
                .unwrap();
            arm();
            let (_, code, stdout, stderr) = futures::executor::block_on(
                backend.run_static_elf_with_tool::<LifecycleTool>(index as u8, true),
            )
            .unwrap_or_else(|error| panic!("KVM {} {}: {error}", mode.name(), scenario.name()));
            let observations = take();
            let witness = parse_witness(&stdout);
            assert!(
                !witness.is_empty(),
                "KVM {} {}: no witness; stderr={}",
                mode.name(),
                scenario.name(),
                String::from_utf8_lossy(&stderr),
            );
            let actual = check(
                "KVM",
                mode,
                scenario,
                &observations,
                &witness,
                code,
                &expected(mode, scenario),
            );
            println!(
                "KVM {:8} {:12} asked={} effect={} closed={} ordered={} witness={} exit={}",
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
}
