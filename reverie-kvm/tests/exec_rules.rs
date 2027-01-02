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

use exec_rules::ExecTool;
use exec_rules::Gap;
use exec_rules::Mode;
use exec_rules::Programs;
use reverie_kvm::KvmBackend;

const TIMERS: &str = "the executor has no interval or POSIX timers";
const DEATH_SIGNAL: &str = "the executor refuses PR_SET_PDEATHSIG for this process, by name";
const SHARED_PENDING: &str =
    "a process with two threads gets no process-wide signal: nothing picks the thread yet";
const WORKER: &str = "an exec by a thread that isn't the first is refused, by name";
const LONG_ARGUMENT: &str =
    "the executor's reader of the arguments answers ENAMETOOLONG, not E2BIG";

const GAPS: &[Gap] = &[
    Gap {
        rule: "set-up-pending-process",
        answer: "-38",
        why: SHARED_PENDING,
    },
    Gap {
        rule: "before-pending",
        answer: "16384",
        why: SHARED_PENDING,
    },
    Gap {
        rule: "after-pending",
        answer: "16384",
        why: SHARED_PENDING,
    },
    Gap {
        rule: "set-up-death-signal",
        answer: "-38",
        why: DEATH_SIGNAL,
    },
    Gap {
        rule: "before-death-signal",
        answer: "0",
        why: DEATH_SIGNAL,
    },
    Gap {
        rule: "after-death-signal",
        answer: "0",
        why: DEATH_SIGNAL,
    },
    Gap {
        rule: "set-up-itimer",
        answer: "-38",
        why: TIMERS,
    },
    Gap {
        rule: "before-itimer",
        answer: "-38",
        why: TIMERS,
    },
    Gap {
        rule: "after-itimer",
        answer: "-38",
        why: TIMERS,
    },
    Gap {
        rule: "set-up-posix-timer",
        answer: "-38",
        why: TIMERS,
    },
    Gap {
        rule: "before-posix-timer",
        answer: "-38",
        why: TIMERS,
    },
    Gap {
        rule: "after-posix-timer",
        answer: "-38",
        why: TIMERS,
    },
    Gap {
        rule: "failed-long-argument",
        answer: "errno=-36 changed=none",
        why: LONG_ARGUMENT,
    },
    Gap {
        rule: "worker-exec",
        answer: "-38",
        why: WORKER,
    },
    Gap {
        rule: "worker-tid",
        answer: "0",
        why: WORKER,
    },
];

#[test]
fn a_kvm_guest_keeps_and_loses_over_an_exec_what_linux_says() {
    kvm_ioctls::Kvm::new().expect("the exec rules test requires usable /dev/kvm");
    let programs = Programs::new("kvm");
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
