/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

use std::io::Write;
use std::process::Command;

mod parallel_tasks_child;

/// Writes a named skip straight to stderr. `eprintln!` in a passing test is
/// captured by libtest, so the counted runner would record a pass.
fn report_skip(test: &str, reason: &str) {
    if std::env::var_os("REVERIE_FORBID_SKIPS").is_some_and(|value| value == "1") {
        panic!("{test} cannot complete and REVERIE_FORBID_SKIPS forbids skips: {reason}");
    }
    let line = format!("\nREVERIE_SKIP: {test}: {reason}\n");
    std::io::stderr().write_all(line.as_bytes()).unwrap();
}

#[test]
fn parallel_tasks_reports_switch_points() {
    let output =
        parallel_tasks_child::output(&mut Command::new(env!("CARGO_BIN_EXE_parallel_tasks")))
            .expect("failed to run parallel_tasks");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    // The host refused to wire this run's timer to its signal (ENOSPC). The
    // guest had already started, so this case didn't complete rather than
    // not running.
    if output.status.code() == Some(1) && only_timer_refusal(&stderr) {
        report_skip(
            "parallel_tasks_reports_switch_points",
            "case did not complete: the host refused the timer's signal wiring (ENOSPC)",
        );
        return;
    }
    assert!(
        output.status.success(),
        "parallel_tasks failed with {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        stdout,
        stderr
    );

    let switch_points = stdout
        .lines()
        .find_map(|line| line.strip_prefix("Switch points: "))
        .and_then(|value| value.parse::<usize>().ok())
        .expect("parallel_tasks did not report its switch-point count");
    assert!(
        switch_points > 1,
        "parallel_tasks reported only {switch_points} switch points"
    );
}

fn only_timer_refusal(stderr: &str) -> bool {
    let errors: Vec<&str> = stderr
        .lines()
        .filter(|line| line.contains("Error:"))
        .collect();
    matches!(errors.as_slice(), [line] if line.contains("perf timer refused") && line.contains(" ENOSPC "))
}

#[test]
fn timer_refusal_classifier_is_exact() {
    assert!(only_timer_refusal(
        "Error: Tool(perf timer refused: -28 ENOSPC (No space))"
    ));
    assert!(!only_timer_refusal(
        "Error: perf timer refused: EMFILE\nENOSPC elsewhere"
    ));
    assert!(!only_timer_refusal(
        "Error: perf timer refused: -28 ENOSPC x\nError: assertion"
    ));
    assert!(!only_timer_refusal("Switch points: 3"));
}
