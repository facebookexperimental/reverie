/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! This machine's own programs, run as guests and natively.

#![cfg(all(target_arch = "x86_64", target_os = "linux"))]

use std::process::Command;
use std::process::Output;
use std::process::Stdio;
use std::time::SystemTime;

const RUNNER: &str = env!("CARGO_BIN_EXE_reverie-window");

fn finish(command: &mut Command) -> Output {
    command
        .stdin(Stdio::null())
        .output()
        .expect("start the program")
}

/// Runs `script` in a shell, as a guest.
fn guest(script: &str) -> Output {
    finish(Command::new(RUNNER).args(["--", "/bin/sh", "-c", script]))
}

/// Runs `script` in a shell, as a guest and natively, and compares all they
/// say and how they end. The runner names a system call that LinuxEmu refused
/// in its error output, so equal runs are also runs without one.
#[track_caller]
fn runs_as_natively(script: &str) {
    let native = finish(Command::new("/bin/sh").args(["-c", script]));
    assert_eq!(guest(script), native, "{script}");
}

#[test]
fn a_pipeline_of_programs() {
    runs_as_natively("ls / | sort -r | cat");
}

#[test]
fn a_shell_collects_what_its_children_say() {
    runs_as_natively("(exit 3); echo $?; x=$(echo a | tr a b); echo $x; no-such-program; echo $?");
}

/// The pipe's first end has a child that goes on when it has ended itself.
#[test]
fn a_pipeline_waits_for_an_orphan() {
    runs_as_natively("{ (sleep 0.1; echo from the orphan) & echo first; } | cat; echo $?");
}

/// The two ends of the pipe wait for each other again and again, and each
/// wait shows the other's memory at the same addresses.
#[test]
fn guests_take_turns() {
    runs_as_natively(
        "i=0; while [ $i -lt 300 ]; do echo $i; i=$((i + 1)); done |
         while read number; do echo got $number; done",
    );
}

/// A build compares its clock with the dates of files, and those are the
/// host's.
#[test]
fn a_guest_reads_the_hosts_clock() {
    let now = || {
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        now.expect("the clock is past 1970").as_secs()
    };
    let before = now();
    let output = guest("date +%s");
    let said = String::from_utf8_lossy(&output.stdout);
    let time: u64 = said.trim().parse().expect("date prints a number");
    assert!((before..=now()).contains(&time), "{output:?}");
}

/// A shell calls itself once for each link of a chain like this one, and bash
/// then needs more than the 8 MiB of stack a program starts with. A process
/// can raise its own limit, and a program it runs then keeps the limit.
#[test]
fn a_raised_stack_limit_gives_a_larger_stack() {
    let chain = ":&&".repeat(40_000) + "echo bottom";
    runs_as_natively(&format!("ulimit -s 65536; ulimit -s; {chain}"));
    runs_as_natively(&format!("ulimit -s 65536; exec /bin/sh -c '{chain}'"));
}

#[test]
fn a_stack_limit_there_is_no_room_for_is_refused() {
    let output = guest("ulimit -s 65537");
    assert_eq!(output.status.code(), Some(125), "{output:?}");
}

#[test]
fn a_fatal_signal_gives_the_shells_exit_code() {
    let output = guest("kill -SEGV $$");
    assert_eq!(
        output.status.code(),
        Some(128 + libc::SIGSEGV),
        "{output:?}"
    );
}
