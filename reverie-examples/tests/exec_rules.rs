/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The exec rules (`exec_rules.rs` among the KVM backend's fixtures) on the
//! in-guest backends, where the runtime makes the exec from inside the guest
//! and starts again in the new image.

#![cfg(target_arch = "x86_64")]

#[path = "../../reverie-kvm/tests/fixtures/exec_rules.rs"]
mod exec_rules;

use std::path::Path;
use std::path::PathBuf;

use exec_rules::ExecTool;
use exec_rules::FULL_MEMORY;
use exec_rules::Gap;
use exec_rules::Mode;
use exec_rules::Programs;
use exec_rules::Start;
use reverie::process::Command;
use reverie_liteinst::LiteinstBackend;
use reverie_liteinst::RearmPlan;
use reverie_liteinst::SITE_PATCHING_ENV;

/// The in-guest backends, and whether each patches call sites.
const BACKENDS: [(&str, &str); 2] = [("in-guest trap", "0"), ("LiteInst", "1")];

const NO_THREADS: &str = "the runtime refuses a second thread, by name";
/// What it prints then.
const NO_THREADS_NOTICE: &str = "reverie-liteinst: clone injection requires ptrace fallback";
const NO_HANDLERS: &str = "the runtime refuses a signal handler other than an admitted SIGALRM one";
const RUNTIME_NAME: &str = "the runtime's own LD_PRELOAD entry takes some of the room";

const GAPS: &[Gap] = &[
    Gap {
        rule: "set-up-handled",
        answer: "-1",
        why: NO_HANDLERS,
    },
    Gap {
        rule: "before-handled",
        answer: "0",
        why: NO_HANDLERS,
    },
    Gap {
        rule: "set-up-sibling",
        answer: "-95",
        why: NO_THREADS,
    },
    Gap {
        rule: "before-sibling",
        answer: "-22",
        why: NO_THREADS,
    },
    Gap {
        rule: "after-sibling",
        answer: "-22",
        why: NO_THREADS,
    },
    Gap {
        rule: "worker-exec",
        answer: "-95",
        why: NO_THREADS,
    },
    Gap {
        rule: "failed-many-preloads",
        answer: "errno=-95 changed=none",
        why: RUNTIME_NAME,
    },
    Gap {
        rule: "failed-fullest-arguments",
        answer: "errno=-7 changed=none",
        why: RUNTIME_NAME,
    },
    Gap {
        rule: "failed-fullest-environment",
        answer: "errno=-7 changed=none",
        why: RUNTIME_NAME,
    },
    Gap {
        rule: "failed-fullest-script",
        answer: "errno=-7 changed=none",
        why: RUNTIME_NAME,
    },
];

/// The library with the runtime and the test's tool
/// (`fixtures/exec_rules_preload.rs`), which Buck names and Cargo builds as an
/// example.
fn preload() -> PathBuf {
    let cargo = option_env!("CARGO_BIN_EXE_parallel_tasks")
        .map(|binary| Path::new(binary).with_file_name("examples/libexec_rules_preload.so"));
    let preload = std::env::var_os("REVERIE_EXEC_RULES_PRELOAD")
        .map(PathBuf::from)
        .or(cargo)
        .expect("REVERIE_EXEC_RULES_PRELOAD names the library");
    preload.canonicalize().unwrap_or_else(|error| {
        panic!(
            "{}: {error}; build it with `cargo build -p reverie-examples --example \
             exec_rules_preload --features reverie-liteinst/fixed-syscall-gates`",
            preload.display()
        )
    })
}

/// Runs the guest; returns the run's name, its exit code and its output.
async fn run(
    programs: &Programs,
    (backend, patching): (&str, &str),
    mode: Mode,
    memory: u8,
) -> (String, Option<i32>, Vec<u8>) {
    let name = format!("{backend} {mode:?} {memory:#x}");
    let arguments = programs.arguments();
    let mut command = Command::new(&arguments[0]);
    command.args(&arguments[1..]);
    command.env(SITE_PATCHING_ENV, patching);
    let run = LiteinstBackend::run_with_output_and_preload_data::<ExecTool>(
        command,
        mode as u8 | memory,
        preload(),
        Vec::new(),
    );
    let run = LiteinstBackend::with_exec_attach(RearmPlan::Preload, run).await;
    let (output, _) = run.unwrap_or_else(|error| panic!("{name}: {error}"));
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(
        errors.lines().all(|line| line == NO_THREADS_NOTICE),
        "{name}: {errors}"
    );
    (name, output.status.code(), output.stdout)
}

#[tokio::test(flavor = "current_thread")]
async fn an_in_guest_program_keeps_and_loses_over_an_exec_what_linux_says() {
    let programs = Programs::new("in-guest", Start::Loader);
    for backend in BACKENDS {
        for mode in Mode::ALL {
            let (name, code, stdout) = run(&programs, backend, mode, 0).await;
            programs.check(&name, code, &stdout, GAPS);
        }
    }
}

/// Where the tool has left the runtime little memory, an exec that needs more
/// is refused, and the program and its other execs go on. Linux starts looking
/// at that exec's file, whose loader is missing.
#[tokio::test(flavor = "current_thread")]
async fn a_full_memory_refuses_only_the_execs_that_need_more() {
    let programs = Programs::new("in-guest-full", Start::Loader);
    let mut gaps = GAPS.to_vec();
    gaps.push(Gap {
        rule: "failed-many-environment-strings",
        answer: "errno=-95 changed=none",
        why: "the copy of 70,000 pointers doesn't fit the memory that is left",
    });
    for backend in BACKENDS {
        let (name, code, stdout) = run(&programs, backend, Mode::Tail, FULL_MEMORY).await;
        programs.check(&name, code, &stdout, &gaps);
    }
}
