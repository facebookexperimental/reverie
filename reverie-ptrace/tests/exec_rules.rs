/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The exec rules (`exec_rules.rs` among the KVM backend's fixtures) on
//! ptrace, where Linux does the exec and the tracer must not disturb it.

#![cfg(target_arch = "x86_64")]

#[path = "../../reverie-kvm/tests/fixtures/exec_rules.rs"]
mod exec_rules;

use exec_rules::ExecTool;
use exec_rules::Mode;
use exec_rules::Programs;
use exec_rules::Start;
use reverie::ExitStatus;

#[test]
fn a_traced_guest_keeps_and_loses_over_an_exec_what_linux_says() {
    let programs = Programs::new("ptrace", Start::Kernel);
    let arguments = programs.arguments();
    let arguments = arguments.each_ref().map(String::as_str);
    for (index, mode) in Mode::ALL.into_iter().enumerate() {
        let (output, _) = reverie_ptrace::testing::test_cmd_with_config::<ExecTool>(
            arguments[0],
            &arguments[1..],
            index as u8,
        )
        .unwrap();
        let code = match output.status {
            ExitStatus::Exited(code) => Some(code),
            _ => None,
        };
        programs.check(&format!("ptrace {mode:?}"), code, &output.stdout, &[]);
    }
}
