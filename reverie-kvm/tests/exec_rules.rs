/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The exec rules (`fixtures/exec_rules.rs`) on KVM, where the executor does
//! the whole exec itself.

#![cfg(target_arch = "x86_64")]

#[path = "fixtures/exec_rules.rs"]
mod exec_rules;
#[path = "fixtures/exec_rules_linuxemu_gaps.rs"]
mod exec_rules_linuxemu_gaps;

use exec_rules::ExecTool;
use exec_rules::Mode;
use exec_rules::Programs;
use exec_rules::Start;
use exec_rules_linuxemu_gaps::GAPS;
use reverie_kvm::KvmBackend;

#[test]
fn a_kvm_guest_keeps_and_loses_over_an_exec_what_linux_says() {
    kvm_ioctls::Kvm::new().expect("the exec rules test requires usable /dev/kvm");
    let programs = Programs::new("kvm", Start::Kernel);
    let arguments = programs.arguments();
    let arguments = arguments.each_ref().map(String::as_str);
    for (index, mode) in Mode::ALL.into_iter().enumerate() {
        let mut backend = KvmBackend::new(256 * 1024 * 1024).unwrap();
        let guest = std::fs::File::open(programs.guest()).unwrap();
        backend
            .install_static_elf_file_with_context(guest, &arguments, &[], &std::env::temp_dir())
            .unwrap();
        let run = backend.run_static_elf_with_tool::<ExecTool>(index as u8, true);
        let (_, code, stdout, stderr) = futures::executor::block_on(run).unwrap();
        let errors = String::from_utf8_lossy(&stderr);
        assert!(errors.is_empty(), "{mode:?}: {errors}");
        programs.check(&format!("KVM {mode:?}"), Some(code), &stdout, GAPS);
    }
}
