/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The lifecycle contract on KVM, read from the records themselves.
//!
//! Asked and closed come from a record opening and closing. Effect notes
//! stay where the backend prepares a forked process and where it replaces
//! an image, and they never read a record, because that's what keeps the
//! witness independent. The guest's own lines adjudicate both, and each
//! row asserts every closed record in the run by kind, ending and linkage.
//!
//! Two limits stay named in the table rather than in this comment alone.
//! An unsubscribed call runs on the executor and never crosses
//! `LinuxProvider`, so nothing here witnesses that boundary. An exit's
//! effect is noted at the reporting hook, after `take_exit` has closed
//! the record, which is why that row isn't ordered. A real dequeue or
//! exec-commit hook injecting during leftover finishing isn't driven
//! either; these scenarios are well-behaved guests.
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

static PROVIDER_ENTRIES: std::sync::Mutex<Vec<Kind>> = std::sync::Mutex::new(Vec::new());

/// Counts a lifecycle call crossing `LinuxProvider::execute`, apart
/// from its record. A bypass that still opens a record can't satisfy
/// this witness by doing so.
pub(crate) fn provider_entry(number: u64) {
    if let Ok(kind) = Kind::try_from(number as i64) {
        PROVIDER_ENTRIES.lock().unwrap().push(kind);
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

/// The records supply asked and closed. Effect notes stay where the
/// backend acts and never read a record.
fn record_observer(
    closed: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) -> reverie::provider::lifecycle::LifecycleObserver {
    use reverie::provider::lifecycle::*;
    let kind = |kind: CallKind| match kind {
        CallKind::Fork => Some(Kind::Fork),
        CallKind::Vfork => Some(Kind::Vfork),
        CallKind::Exec => Some(Kind::Exec),
        CallKind::Exit => Some(Kind::Exit),
        CallKind::Thread => None,
    };
    let task = |key: TaskKey| match key {
        TaskKey::Minted { tid, .. } => tid.as_raw(),
        TaskKey::Slot(slot) => slot.index() as i32,
    };
    // Synthetic task numbers repeat, so tasks keep the order this run
    // first saw them in. That keeps linkage without flaky numbers.
    let seen = std::sync::Mutex::new(Vec::<TaskKey>::new());
    let name = move |key: TaskKey, seen: &std::sync::Mutex<Vec<TaskKey>>| {
        let mut seen = seen.lock().unwrap();
        match seen.iter().position(|t| *t == key) {
            Some(index) => index,
            None => {
                seen.push(key);
                seen.len() - 1
            }
        }
    };
    std::sync::Arc::new(move |event| match event {
        LifecycleEvent::CallOpened { key, kind: k } => {
            if let Some(k) = kind(k) {
                note(k, Leg::Asked, task(key.task), 0, 0, false);
            }
        }
        LifecycleEvent::TaskOpened { key, .. } => {
            name(key, &seen);
        }
        LifecycleEvent::Closed(record) => {
            if let ClosedRecord::Call { key, kind: k, .. } = record
                && let Some(k) = kind(k)
            {
                note(k, Leg::Closed, task(key.task), 0, 0, false);
            }
            let rendered = render_closed(record, &|k| name(k, &seen));
            closed.lock().unwrap().push(rendered);
        }
    })
}

fn render_closed(
    record: reverie::provider::lifecycle::ClosedRecord,
    name: &dyn Fn(reverie::provider::lifecycle::TaskKey) -> usize,
) -> String {
    use reverie::provider::lifecycle::*;
    match record {
        ClosedRecord::Call {
            key,
            kind,
            issued,
            close,
        } => {
            let close = match close {
                CallClose::TookEffect(ChildIdentity::Known(child)) => {
                    format!("took effect, child task {}", name(child))
                }
                CallClose::TookEffect(ChildIdentity::Untracked(_)) => {
                    "took effect, untracked".into()
                }
                CallClose::ImageReplaced => "image replaced".into(),
                CallClose::Exited(status) => format!("exited {status:?}"),
                CallClose::Failed(errno) => format!("failed {errno}"),
                other => format!("{other:?}"),
            };
            format!(
                "task {} call {} {kind:?} issued={issued}: {close}",
                name(key.task),
                key.call.index()
            )
        }
        ClosedRecord::Task { key, origin, close } => {
            let origin = match origin {
                TaskOrigin::StartOfRun => "start of run".into(),
                TaskOrigin::Call(call) => {
                    format!("task {} call {}", name(call.task), call.call.index())
                }
                TaskOrigin::FirstSeen => "first seen".into(),
            };
            format!("task {} from {origin}: {close:?}", name(key))
        }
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
        // The effect only. The record supplies the close, so this hook
        // mustn't read one or the witness stops being independent.
        note(Kind::Exit, Leg::Effect, pid.as_raw(), 0, 0, false);
        Ok(())
    }
}

/// Today's KVM table. The guest behaves the same in every mode; only the
/// asked leg moves, plus the gaps counts can't show.
fn expected(mode: Mode, scenario: Scenario) -> Expected {
    // Every mode records the call now, because the executor is the
    // provider here. That isn't the trait boundary, so an unsubscribed
    // row keeps its gap: the record opening is the asked leg now, and
    // nothing witnesses LinuxProvider being crossed.
    let unsubscribed = (mode == Mode::Nothing).then_some((
        "an unsubscribed call runs on the executor and never crosses LinuxProvider",
        "L5 common provider types",
    ));
    match scenario {
        Scenario::Fork => Expected {
            gap: unsubscribed,
            row: row(
                1,
                1,
                1,
                true,
                &["root", "fork-child", "fork"],
                &[(0, 0), (0, 0), (1, exited(11))],
                10,
            ),
        },
        Scenario::Vfork => Expected {
            gap: unsubscribed,
            row: row(
                1,
                1,
                1,
                true,
                &["root", "vfork-child", "vfork"],
                &[(0, 0), (0, 0), (1, exited(12))],
                10,
            ),
        },
        Scenario::ForkExec => Expected {
            gap: unsubscribed,
            row: row(
                1,
                1,
                1,
                true,
                &["root", "exec-child", "fork-exec"],
                &[(0, 0), (0, 0), (1, exited(13))],
                10,
            ),
        },
        Scenario::ExecFailed => Expected {
            gap: unsubscribed,
            row: row(
                1,
                0,
                1,
                true,
                &["root", "exec-failed"],
                &[(0, 0), (-2, 0)],
                10,
            ),
        },
        Scenario::ExecRoot => Expected {
            gap: unsubscribed,
            row: row(1, 1, 1, true, &["root", "exec-root"], &[(0, 0), (0, 0)], 14),
        },
        Scenario::Exit => Expected {
            gap: Some((
                "the exit effect is noted at the reporting hook, after take_exit closes the record, and an exit is still taken separately from the provider outcome",
                "L5 common provider types",
            )),
            // The record closes at take_exit, before the hook notes the effect.
            row: row(1, 1, 1, false, &["root"], &[(0, 0)], 14),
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
            let closed = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            backend.set_lifecycle_observer(record_observer(closed.clone()));
            PROVIDER_ENTRIES.lock().unwrap().clear();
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
            // Exec rows cross twice: the initial image, then the scenario's exec.
            let provider_entries = PROVIDER_ENTRIES
                .lock()
                .unwrap()
                .iter()
                .filter(|kind| **kind == scenario.kind())
                .count();
            assert_eq!(
                provider_entries,
                if mode == Mode::Nothing {
                    0
                } else if scenario.kind() == Kind::Exec {
                    2
                } else {
                    1
                },
                "KVM {} {} provider entries={provider_entries} for {:?}",
                mode.name(),
                scenario.name(),
                scenario.kind()
            );
            let mut records = closed.lock().unwrap().clone();
            records.sort();
            assert_eq!(
                records,
                expected_records(scenario),
                "KVM {} {} closed records",
                mode.name(),
                scenario.name()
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

/// Every closed record in a healthy run, sorted because order across
/// tasks isn't promised. Task numbers are the order this run first saw
/// each task in, so a fork's child and that child's origin still have
/// to name each other.
fn expected_records(scenario: Scenario) -> Vec<String> {
    let mut records: Vec<String> = match scenario {
        Scenario::Fork => vec![
            "task 0 call 0 Fork issued=true: took effect, child task 1",
            "task 0 call 1 Exit issued=true: exited Exited(10)",
            "task 0 from start of run: OwnExit(Exited(10))",
            "task 1 call 0 Exit issued=true: exited Exited(11)",
            "task 1 from task 0 call 0: OwnExit(Exited(11))",
        ],
        Scenario::Vfork => vec![
            "task 0 call 0 Vfork issued=true: took effect, child task 1",
            "task 0 call 1 Exit issued=true: exited Exited(10)",
            "task 0 from start of run: OwnExit(Exited(10))",
            "task 1 call 0 Exit issued=true: exited Exited(12)",
            "task 1 from task 0 call 0: OwnExit(Exited(12))",
        ],
        Scenario::ForkExec => vec![
            "task 0 call 0 Fork issued=true: took effect, child task 1",
            "task 0 call 1 Exit issued=true: exited Exited(10)",
            "task 0 from start of run: OwnExit(Exited(10))",
            "task 1 call 0 Exec issued=true: image replaced",
            "task 1 call 1 Exit issued=true: exited Exited(13)",
            "task 1 from task 0 call 0: OwnExit(Exited(13))",
        ],
        Scenario::ExecFailed => vec![
            "task 0 call 0 Exec issued=true: failed -2",
            "task 0 call 1 Exit issued=true: exited Exited(10)",
            "task 0 from start of run: OwnExit(Exited(10))",
        ],
        Scenario::ExecRoot => vec![
            "task 0 call 0 Exec issued=true: image replaced",
            "task 0 call 1 Exit issued=true: exited Exited(14)",
            "task 0 from start of run: OwnExit(Exited(14))",
        ],
        Scenario::Exit => vec![
            "task 0 call 0 Exit issued=true: exited Exited(14)",
            "task 0 from start of run: OwnExit(Exited(14))",
        ],
    }
    .into_iter()
    .map(str::to_owned)
    .collect();
    records.sort();
    records
}
