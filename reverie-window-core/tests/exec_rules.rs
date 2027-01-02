/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The exec rules (`exec_rules.rs` among the KVM backend's fixtures) for guests
//! that run on this crate's processor, in the calling process.

#![cfg(all(target_arch = "x86_64", target_os = "linux"))]

#[path = "../../reverie-kvm/tests/fixtures/exec_rules.rs"]
mod exec_rules;
#[path = "../../reverie-kvm/tests/fixtures/exec_rules_linuxemu_gaps.rs"]
mod exec_rules_linuxemu_gaps;

use std::sync::Arc;

use exec_rules::ExecTool;
use exec_rules::Mode;
use exec_rules::Programs;
use exec_rules::Start;
use exec_rules_linuxemu_gaps::GAPS;
use reverie_kvm::KvmBackend;
use reverie_kvm_core::supervisor_thread::KVM_SUPERVISOR_THREAD_STACK_BYTES;
use reverie_window_core::processor::Processors;
use reverie_window_core::window::PLACEMENT;

/// What `reverie-window` gives its guests too. Low addresses end where the
/// mappings begin, and the rules map a page at 128 MiB. With 256 MiB of memory
/// that address is already past the end.
const MEMORY_BYTES: usize = 1 << 30;

#[test]
#[cfg_attr(
    reverie_asan,
    ignore = "AddressSanitizer's shadow memory is where the guests run"
)]
fn a_guest_in_the_window_keeps_and_loses_over_an_exec_what_linux_says() {
    // This runs the guest natively. A process started after the window is
    // made inherits its filter of system calls and can't make any.
    let programs = Programs::new("window", Start::Kernel);
    let processors = Arc::new(Processors::new().expect("reserve the window"));
    let arguments = programs.arguments();
    let arguments = arguments.each_ref().map(String::as_str);
    for (index, mode) in Mode::ALL.into_iter().enumerate() {
        let mut backend = KvmBackend::new_hosted(MEMORY_BYTES, PLACEMENT, None, processors.clone())
            .expect("make a backend without a virtual machine");
        let guest = std::fs::File::open(programs.guest()).unwrap();
        backend
            .install_static_elf_file_with_context(guest, &arguments, &[], &std::env::temp_dir())
            .expect("load the guest");
        let (_, code, stdout, stderr) = std::thread::scope(|scope| {
            std::thread::Builder::new()
                .stack_size(KVM_SUPERVISOR_THREAD_STACK_BYTES)
                .spawn_scoped(scope, || {
                    let run = backend.run_static_elf_with_tool::<ExecTool>(index as u8, true);
                    futures::executor::block_on(run).expect("run the guest")
                })
                .expect("start the guest's thread")
                .join()
                .expect("the guest's thread")
        });
        let errors = String::from_utf8_lossy(&stderr);
        assert!(errors.is_empty(), "{mode:?}: {errors}");
        programs.check(&format!("window {mode:?}"), Some(code), &stdout, GAPS);
    }
}
