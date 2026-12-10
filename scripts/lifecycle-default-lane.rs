#!/usr/bin/env -S rust-script --force
//! Copyright (c) Meta Platforms, Inc. and affiliates.
//! All rights reserved.
//!
//! This source code is licensed under the BSD-style license found in the
//! LICENSE file in the root directory of this source tree.
//!
//! The default-feature lifecycle lane, and its structural guard.
//!
//! reverie-liteinst's `fixed-syscall-gates` compiles out the paused guest
//! clock: reverie-inguest's `PAUSED_CLOCK_COMPILED` is false with it, and
//! reverie-inguest's `trap.rs` asserts that at compile time. Every other
//! lifecycle build in this repository enables the feature: the validation
//! DAG's and validate.sh's workspace test builds and the GitHub test jobs use
//! the stable feature set (scripts/stable-features.sh), and Buck's lifecycle
//! target lists it. So the lifecycle tests that need the paused clock's timer
//! compile only without the feature, and the paused-clock tests that stay
//! compiled cannot pass in those builds. This lane tests the default build,
//! which is what an ordinary Reverie user builds: it runs the whole
//! reverie-liteinst `lifecycle` test binary with reverie-liteinst's default
//! features and requires that every test the binary has ran and passed. It
//! selects no test and reads no source, so the compiled binary alone decides
//! what the lane covers, whatever form a test's cfg takes.
//!
//! Every command runs from the repository root.
//!
//! - `run OUTPUT`: `cargo test --locked -p reverie-liteinst --test lifecycle`,
//!   counted by `scripts/libtest-counts.rs run OUTPUT`, in a target directory
//!   of its own: `lifecycle-default` under the Cargo target directory
//!   (`CARGO_TARGET_DIR`, else `target`). The guest binaries that the
//!   lifecycle tests run are uplifted Cargo outputs whose names carry no hash,
//!   so a default-feature build in the shared target directory would replace
//!   the stable build's guests while other test nodes run them. The run does
//!   not inherit the `REVERIE_LITEINST_*` fixture selections that validation
//!   makes for the stable build's tests, since they name that build's
//!   artifacts. Then the requirement, every problem named: OUTPUT's counts
//!   show at least one executed test, as many passed as executed, and none
//!   filtered out; and the binary's own listing (`-- --list --ignored`) shows
//!   no ignored test. libtest-counts publishes counts only when the executed
//!   and ignored tests are exactly the selected ones and the filtered count is
//!   the rest, so together these mean that every test of the binary ran and
//!   passed.
//! - `check`: the structural guard; it builds nothing. `ci/dag/validate.json`
//!   has exactly one `test.liteinst_lifecycle_default` node, with the pinned
//!   command, the gate's name as its desc, the label `full` and no
//!   environment value that names the feature. validate.sh has the lane's
//!   serial gate exactly once, as a logical line of its own (backslash
//!   continuations joined): one standard `run_test_check` line that runs the
//!   lane's cargo command in the lane's target directory, so a missing,
//!   commented-out, changed or continued gate line is refused. Whether bash
//!   reaches that line is not modelled. The lane's cargo command selects no
//!   feature, and cargo's own resolver, asked about exactly the lane's package
//!   and its dev-dependencies (`cargo tree -p reverie-liteinst`), enables the
//!   feature on neither reverie-liteinst nor reverie-inguest.
//! - `--self-test`: the checks accept synthetic good inputs and refuse every
//!   mutant in the table by name; the table's size is pinned.
//!
//! The serial gate is validate.sh's standard counted gate: it refuses a
//! failing or uncounted run, and its pinned text selects no test. It has no
//! ignored-test requirement, because libtest-counts' counts do not record
//! ignored tests; the DAG node's `run` adds that requirement.
//!
//! Exit status: 0 accepted; 1 refused, every problem named; 2 the inputs
//! could not be established.
//!
//! ```cargo
//! [dependencies]
//! serde_json = "1"
//! ```

use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::ExitCode;
use std::process::Stdio;

const DAG: &str = "ci/dag/validate.json";
const VALIDATE: &str = "validate.sh";
const COUNTS_TOOL: &str = "scripts/libtest-counts.rs";
const FEATURE: &str = "fixed-syscall-gates";
const NODE_GROUP: &str = "test";
const NODE_JOB: &str = "liteinst_lifecycle_default";
const NODE_CMD: &str =
    "./scripts/lifecycle-default-lane.rs run target/validate/counts-lifecycle-default.json";
/// The gate's name in the validation ledger: the DAG node's desc, and the
/// name that validate.sh's serial gate records.
const GATE: &str = "Tests: LiteInst lifecycle, default features";
const LANE_PACKAGE: &str = "reverie-liteinst";
const RUNTIME_PACKAGE: &str = "reverie-inguest";
const TARGET_SUBDIR: &str = "lifecycle-default";
/// The lane's cargo command, before its `--target-dir`: the whole lifecycle
/// test binary with default features, selecting no test.
const CARGO_TEST: &[&str] = &[
    "cargo",
    "test",
    "--locked",
    "-p",
    LANE_PACKAGE,
    "--test",
    "lifecycle",
];
/// Cargo options that select features; the lane's command has none.
const FEATURE_OPTIONS: &[&str] = &[
    "--features",
    "-F",
    "--all-features",
    "--no-default-features",
];
/// The fixture selections that validation passes to the stable build's
/// tests. They name artifacts of that build, so the lane's tests never
/// inherit them.
const STABLE_FIXTURE_VARIABLES: &[&str] = &[
    "REVERIE_LITEINST_PRELOAD",
    "REVERIE_LITEINST_TEST_RUNTIME_MANIFEST",
    "REVERIE_LITEINST_ALLOCATOR_GUEST",
    "REVERIE_LITEINST_ALLOCATOR_GUEST_MANIFEST",
];
const SELF_TEST_CASES: usize = 22;

const HELP: &str = "Usage: lifecycle-default-lane.rs COMMAND (from the repository root)

Commands:
  run OUTPUT   Run the whole lifecycle test binary with default features, counted into
               OUTPUT; every test must run and pass, none filtered out or ignored
  check        The lane is wired into validation and builds without fixed-syscall-gates
  --self-test  Every mutant refused by name; the case count is pinned

Exit status: 0 accepted, 1 refused, 2 the inputs could not be established.";

/// A failed command: its exit status and every problem, by name.
type Failure = (u8, Vec<String>);

/// Refused problems exit 1; problems that only could not be established
/// exit 2.
fn failure(refused: Vec<String>, unknown: Vec<String>) -> Failure {
    let code = if refused.is_empty() { 2 } else { 1 };
    (code, refused.into_iter().chain(unknown).collect())
}

/// validate.sh's serial gate, exactly: one standard `run_test_check` line
/// that runs the lane's cargo command in the lane's target directory.
fn serial_gate() -> String {
    format!(
        "run_test_check \"{GATE}\" {} --target-dir \"${{CARGO_TARGET_DIR:-target}}/{TARGET_SUBDIR}\"",
        CARGO_TEST.join(" ")
    )
}

fn read(root: &Path, relative: &str) -> Result<String, Failure> {
    fs::read_to_string(root.join(relative))
        .map_err(|error| (2, vec![format!("cannot read {relative}: {error}")]))
}

/// The lane's target directory, and how to show it.
fn target_dir(root: &Path) -> (PathBuf, String) {
    match env::var_os("CARGO_TARGET_DIR").filter(|dir| !dir.is_empty()) {
        Some(dir) => (
            PathBuf::from(dir).join(TARGET_SUBDIR),
            format!("$CARGO_TARGET_DIR/{TARGET_SUBDIR}"),
        ),
        None => (
            root.join("target").join(TARGET_SUBDIR),
            format!("target/{TARGET_SUBDIR}"),
        ),
    }
}

/// The lane's cargo command line: `CARGO_TEST --target-dir TARGET`.
fn lane_arguments(target: &Path) -> Vec<OsString> {
    let mut arguments: Vec<OsString> = CARGO_TEST.iter().map(OsString::from).collect();
    arguments.push("--target-dir".into());
    arguments.push(target.into());
    arguments
}

/// A command run from the repository root, without the stable build's
/// fixture selections.
fn lane_process(root: &Path, program: &Path) -> Command {
    let mut command = Command::new(program);
    command.current_dir(root);
    for variable in STABLE_FIXTURE_VARIABLES {
        command.env_remove(variable);
    }
    command
}

/// OUTPUT's counts as libtest-counts reads them: executed, passed, filtered.
fn read_counts(root: &Path, output: &str) -> Result<[u64; 3], String> {
    let read = Command::new(root.join(COUNTS_TOOL))
        .current_dir(root)
        .args(["read", output])
        .output()
        .map_err(|error| format!("cannot start {COUNTS_TOOL}: {error}"))?;
    if !read.status.success() {
        return Err(format!(
            "{COUNTS_TOOL} read {output} failed: {}",
            String::from_utf8_lossy(&read.stderr).trim()
        ));
    }
    let text = String::from_utf8_lossy(&read.stdout);
    let unreadable = || format!("unreadable counts from {output}: `{}`", text.trim());
    let counts: Vec<u64> = text
        .split_whitespace()
        .map(str::parse)
        .collect::<Result<_, _>>()
        .map_err(|_| unreadable())?;
    <[u64; 3]>::try_from(counts).map_err(|_| unreadable())
}

/// A footer of libtest's default listing: `N tests, M benchmarks`.
fn parse_footer(line: &str) -> Option<(u64, u64)> {
    let (tests, benchmarks) = line.split_once(", ")?;
    let tests = tests
        .strip_suffix(" tests")
        .or_else(|| tests.strip_suffix(" test"))?;
    let benchmarks = benchmarks
        .strip_suffix(" benchmarks")
        .or_else(|| benchmarks.strip_suffix(" benchmark"))?;
    Some((tests.parse().ok()?, benchmarks.parse().ok()?))
}

/// The entries of libtest's default listing of one test binary: its
/// `NAME: test` and `NAME: bench` lines, closed by its `N tests, M
/// benchmarks` footer. Any other line, a line after the footer, a footer that
/// does not count what is listed, and no footer are refused.
fn listed(text: &str) -> Result<Vec<String>, String> {
    let mut entries = Vec::new();
    let (mut tests, mut benchmarks) = (0u64, 0u64);
    let mut footer = None;
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        if footer.is_some() {
            return Err(format!(
                "libtest's listing goes on after its footer: `{line}`"
            ));
        }
        if let Some(counts) = parse_footer(line) {
            footer = Some(counts);
        } else if let Some(name) = line.strip_suffix(": test").filter(|name| !name.is_empty()) {
            tests += 1;
            entries.push(name.to_string());
        } else if let Some(name) = line.strip_suffix(": bench").filter(|name| !name.is_empty()) {
            benchmarks += 1;
            entries.push(format!("{name} (a benchmark)"));
        } else {
            return Err(format!("unrecognised line in libtest's listing: `{line}`"));
        }
    }
    match footer {
        Some(counts) if counts == (tests, benchmarks) => Ok(entries),
        Some((footer_tests, footer_benchmarks)) => Err(format!(
            "libtest's listing footer counts {footer_tests} tests and {footer_benchmarks} \
             benchmarks, but it lists {tests} tests and {benchmarks} benchmarks"
        )),
        None => Err("libtest's listing has no `N tests, M benchmarks` footer".to_string()),
    }
}

/// The ignored tests of the lane's build, by name, from the binary's own
/// listing (`-- --list --ignored`); the counted run has already built it.
fn ignored_tests(root: &Path, target: &Path) -> Result<Vec<String>, String> {
    let arguments = lane_arguments(target);
    let output = lane_process(root, Path::new(&arguments[0]))
        .args(&arguments[1..])
        .args(["--", "--list", "--ignored"])
        .stderr(Stdio::inherit())
        .output()
        .map_err(|error| {
            format!("cannot start the lane's cargo test -- --list --ignored: {error}")
        })?;
    if !output.status.success() {
        return Err(format!(
            "the lane's cargo test -- --list --ignored failed ({})",
            output.status
        ));
    }
    let text = String::from_utf8(output.stdout)
        .map_err(|error| format!("libtest's listing is not UTF-8: {error}"))?;
    listed(&text)
}

/// The requirement on a finished run, every problem named: a test executed,
/// every executed test passed, none was filtered out, and the binary has no
/// ignored test.
fn requirement([executed, passed, filtered]: [u64; 3], ignored: &[String]) -> Vec<String> {
    let mut problems = Vec::new();
    if executed == 0 {
        problems.push("no lifecycle test executed: the lane would test nothing".to_string());
    }
    if passed != executed {
        problems.push(format!(
            "{passed} of the {executed} executed lifecycle tests passed; every test must pass"
        ));
    }
    if filtered != 0 {
        problems.push(format!(
            "lifecycle tests filtered out of the run: {filtered}; the lane selects no test, so \
             every test that the default build compiles must run"
        ));
    }
    for name in ignored {
        problems.push(format!(
            "lifecycle test {name} is ignored; every test that the default build compiles must \
             run"
        ));
    }
    problems
}

fn run(root: &Path, output: &str) -> Result<(), Failure> {
    let (target, shown) = target_dir(root);
    println!(
        "lifecycle-default-lane: the whole lifecycle test binary, default features, target \
         directory {shown}"
    );
    let status = lane_process(root, &root.join(COUNTS_TOOL))
        .args(["run", output, "--"])
        .args(lane_arguments(&target))
        .status()
        .map_err(|error| (2, vec![format!("cannot start {COUNTS_TOOL}: {error}")]))?;
    let mut refused = Vec::new();
    if !status.success() {
        refused.push(format!(
            "the counted run failed ({status}); every test must run and pass (the messages above \
             name what failed)"
        ));
    }
    let counts = match read_counts(root, output) {
        Ok(counts) => counts,
        Err(problem) => return Err(failure(refused, vec![problem])),
    };
    let ignored = match ignored_tests(root, &target) {
        Ok(ignored) => ignored,
        Err(problem) => {
            refused.extend(requirement(counts, &[]));
            return Err(failure(refused, vec![problem]));
        }
    };
    refused.extend(requirement(counts, &ignored));
    if !refused.is_empty() {
        return Err((1, refused));
    }
    let [executed, passed, filtered] = counts;
    println!(
        "lifecycle-default-lane: PASS: every test of the default build's lifecycle binary ran \
         and passed (executed {executed}, passed {passed}, filtered {filtered}, ignored 0)"
    );
    Ok(())
}

/// The DAG node's problems: absent, repeated, another command, another
/// gate name, not in the full label, or an environment value naming the
/// feature.
fn node_problems(dag: &serde_json::Value) -> Vec<String> {
    let Some(steps) = dag.get("steps").and_then(serde_json::Value::as_array) else {
        return vec![format!("{DAG} has no steps array")];
    };
    let nodes: Vec<&serde_json::Value> = steps
        .iter()
        .filter(|step| {
            step.get("group").and_then(serde_json::Value::as_str) == Some(NODE_GROUP)
                && step.get("job").and_then(serde_json::Value::as_str) == Some(NODE_JOB)
        })
        .collect();
    let node = match nodes.as_slice() {
        [] => {
            return vec![format!(
                "{DAG} has no {NODE_GROUP}.{NODE_JOB} node: the default build's lifecycle tests run \
                 in no validation lane"
            )];
        }
        [node] => *node,
        _ => {
            return vec![format!(
                "{DAG} has more than one {NODE_GROUP}.{NODE_JOB} node ({})",
                nodes.len()
            )];
        }
    };
    let mut problems = Vec::new();
    let command = node.get("cmd").and_then(serde_json::Value::as_str);
    if command != Some(NODE_CMD) {
        problems.push(format!(
            "{DAG} {NODE_GROUP}.{NODE_JOB}: its cmd is {command:?}, not the lane's pinned command \
             `{NODE_CMD}`"
        ));
    }
    let desc = node.get("desc").and_then(serde_json::Value::as_str);
    if desc != Some(GATE) {
        problems.push(format!(
            "{DAG} {NODE_GROUP}.{NODE_JOB}: its desc is {desc:?}, not the gate's name `{GATE}`, \
             which validate.sh's serial gate records"
        ));
    }
    let full = node
        .get("labels")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|labels| labels.iter().any(|label| label.as_str() == Some("full")));
    if !full {
        problems.push(format!(
            "{DAG} {NODE_GROUP}.{NODE_JOB}: it is not labelled full, so a full validation would \
             not run it"
        ));
    }
    if let Some(environment) = node.get("env").and_then(serde_json::Value::as_object) {
        for (key, value) in environment {
            if value.as_str().is_some_and(|value| value.contains(FEATURE)) || key.contains(FEATURE)
            {
                problems.push(format!(
                    "{DAG} {NODE_GROUP}.{NODE_JOB}: its env names {FEATURE} ({key})"
                ));
            }
        }
    }
    problems
}

/// A shell script's logical lines, each trimmed, with the number of its first
/// physical line: physical lines are joined while one ends in a backslash,
/// whose newline bash removes.
fn logical_lines(text: &str) -> Vec<(usize, String)> {
    let mut lines = Vec::new();
    let mut open: Option<(usize, String)> = None;
    for (index, physical) in text.lines().enumerate() {
        let (start, mut joined) = open.take().unwrap_or_else(|| (index + 1, String::new()));
        joined.push_str(physical);
        match joined.strip_suffix('\\') {
            Some(continued) => open = Some((start, continued.to_string())),
            None => lines.push((start, joined.trim().to_string())),
        }
    }
    if let Some((start, joined)) = open {
        lines.push((start, joined.trim().to_string()));
    }
    lines
}

/// validate.sh's serial gate: exactly one logical line that is exactly the
/// gate, so a commented-out, changed or continued gate line is not it.
fn serial_problems(validate: &str) -> Vec<String> {
    let gate = serial_gate();
    let found: Vec<usize> = logical_lines(validate)
        .into_iter()
        .filter(|(_, line)| *line == gate)
        .map(|(number, _)| number)
        .collect();
    match found.as_slice() {
        [_] => Vec::new(),
        [] => vec![format!(
            "{VALIDATE} has no serial gate for the lane: no logical line of its own is exactly \
             `{gate}`"
        )],
        _ => vec![format!(
            "{VALIDATE} has the lane's serial gate {} times (lines {found:?}); it must run once",
            found.len()
        )],
    }
}

/// The lane's cargo command must select no feature.
fn command_problems(command: &[&str]) -> Vec<String> {
    command
        .iter()
        .copied()
        .filter(|argument| {
            FEATURE_OPTIONS.contains(argument)
                || argument.starts_with("--features=")
                || (argument.starts_with("-F") && argument.len() > 2)
        })
        .map(|argument| {
            format!(
                "the lane's cargo command selects features (`{argument}`); it must build \
                 {LANE_PACKAGE} with its default features"
            )
        })
        .collect()
}

/// cargo tree's `{p}|{f}` lines for the lane's package: each of the two
/// packages must be listed, and none of their lines may enable the feature.
fn tree_problems(tree: &str) -> Vec<String> {
    let mut problems = Vec::new();
    for package in [LANE_PACKAGE, RUNTIME_PACKAGE] {
        let mut listed = false;
        for line in tree.lines() {
            if line.split_whitespace().next() != Some(package) {
                continue;
            }
            listed = true;
            let features = line
                .rsplit_once('|')
                .map(|(_, features)| features.split_whitespace().next().unwrap_or(""))
                .unwrap_or("");
            if features.split(',').any(|feature| feature == FEATURE) {
                problems.push(format!(
                    "cargo's resolver enables {FEATURE} on {package} in the lane's build: `{line}`"
                ));
            }
        }
        if !listed {
            problems.push(format!(
                "cargo tree -p {LANE_PACKAGE} does not list {package}, so the lane's resolve is \
                 unknown"
            ));
        }
    }
    problems
}

fn cargo_tree(root: &Path) -> Result<String, Failure> {
    let output = Command::new("cargo")
        .current_dir(root)
        .args([
            "tree",
            "--locked",
            "-p",
            LANE_PACKAGE,
            "-e",
            "normal,build,dev",
            "--prefix",
            "none",
            "--format",
            "{p}|{f}",
        ])
        .output()
        .map_err(|error| (2, vec![format!("cannot start cargo tree: {error}")]))?;
    if !output.status.success() {
        return Err((
            2,
            vec![format!(
                "cargo tree -p {LANE_PACKAGE} failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            )],
        ));
    }
    String::from_utf8(output.stdout).map_err(|error| {
        (
            2,
            vec![format!("cargo tree printed non-UTF-8 output: {error}")],
        )
    })
}

fn check(root: &Path) -> Result<(), Failure> {
    let dag: serde_json::Value = serde_json::from_str(&read(root, DAG)?)
        .map_err(|error| (2, vec![format!("cannot parse {DAG}: {error}")]))?;
    let mut problems = node_problems(&dag);
    problems.extend(serial_problems(&read(root, VALIDATE)?));
    problems.extend(command_problems(CARGO_TEST));
    problems.extend(tree_problems(&cargo_tree(root)?));
    if !problems.is_empty() {
        return Err((1, problems));
    }
    println!(
        "lifecycle-default-lane check: PASS: {DAG} {NODE_GROUP}.{NODE_JOB} runs the lane and \
         {VALIDATE} has its serial gate once; its build enables {FEATURE} on neither \
         {LANE_PACKAGE} nor {RUNTIME_PACKAGE}"
    );
    Ok(())
}

const SYNTH_DAG: &str = r#"{
  "steps": [
    {
      "group": "test",
      "job": "liteinst_lifecycle_default",
      "desc": "Tests: LiteInst lifecycle, default features",
      "labels": [
        "full"
      ],
      "cmd": "./scripts/lifecycle-default-lane.rs run target/validate/counts-lifecycle-default.json",
      "env": {}
    }
  ]
}
"#;

/// The serial path line before the gate in `synth_validate`.
const SYNTH_BEFORE: &str = "run_test_check \"Documentation tests\" cargo test --workspace --doc";
/// The serial path line after the gate in `synth_validate`.
const SYNTH_AFTER: &str = "run_check \"Clippy\" run_clippy";

/// A serial path with the gate between two other gates.
fn synth_validate() -> String {
    format!(
        "run_validation_serial() {{\n{SYNTH_BEFORE}\n{}\n{SYNTH_AFTER}\n}}\n",
        serial_gate()
    )
}

const SYNTH_TREE: &str = "reverie-liteinst v0.5.8 (/repo/reverie-liteinst)|default,liteinst
reverie-inguest v0.5.8 (/repo/reverie-inguest)|coordinator-rpc,launcher,native-exec-state,rcb-clock
tokio v1.54.1|default,macros,rt
reverie-inguest v0.5.8 (/repo/reverie-inguest)|coordinator-rpc,launcher,native-exec-state,rcb-clock (*)
";

/// SYNTH_TREE's two reverie-inguest lines.
const SYNTH_TREE_RUNTIME: &str = "reverie-inguest v0.5.8 (/repo/reverie-inguest)|coordinator-rpc,launcher,native-exec-state,rcb-clock\n";
const SYNTH_TREE_RUNTIME_REPEAT: &str = "reverie-inguest v0.5.8 (/repo/reverie-inguest)|coordinator-rpc,launcher,native-exec-state,rcb-clock (*)\n";

/// libtest's default listing of a binary with two tests, and of one with
/// none, as `-- --list --ignored` prints it when nothing is ignored.
const SYNTH_LISTING: &str = "a_test: test\nmodule::b_test: test\n\n2 tests, 0 benchmarks\n";
const SYNTH_LISTING_NONE: &str = "0 tests, 0 benchmarks\n";

/// `base` with the one occurrence of `from` replaced, or None if `from`
/// does not occur exactly once.
fn replaced(base: &str, from: &str, to: &str) -> Option<String> {
    (base.matches(from).count() == 1).then(|| base.replacen(from, to, 1))
}

fn dag_problems(text: &str) -> Vec<String> {
    match serde_json::from_str(text) {
        Ok(dag) => node_problems(&dag),
        Err(error) => vec![format!("synthetic DAG does not parse: {error}")],
    }
}

fn dag_mutant(from: &str, to: &str) -> Option<Vec<String>> {
    replaced(SYNTH_DAG, from, to).map(|changed| dag_problems(&changed))
}

fn serial_mutant(from: &str, to: &str) -> Option<Vec<String>> {
    replaced(&synth_validate(), from, to).map(|changed| serial_problems(&changed))
}

fn tree_mutant(from: &str, to: &str) -> Option<Vec<String>> {
    replaced(SYNTH_TREE, from, to).map(|changed| tree_problems(&changed))
}

fn listing_mutant(from: &str, to: &str) -> Option<Vec<String>> {
    replaced(SYNTH_LISTING, from, to).map(|changed| listed(&changed).err().into_iter().collect())
}

/// A mutant: its name, the problems its checker finds (None if the mutation
/// does not apply), and the phrase one of them must contain.
type Mutant = (&'static str, fn() -> Option<Vec<String>>, &'static str);

fn case(name: &'static str, mutant: fn() -> Option<Vec<String>>, phrase: &'static str) -> Mutant {
    (name, mutant, phrase)
}

fn mutants() -> Vec<Mutant> {
    vec![
        case(
            "dag-node-missing",
            || {
                dag_mutant(
                    r#""job": "liteinst_lifecycle_default""#,
                    r#""job": "liteinst_lifecycle""#,
                )
            },
            "has no test.liteinst_lifecycle_default node",
        ),
        case(
            "dag-node-twice",
            || {
                dag_mutant(
                    r#""steps": ["#,
                    r#""steps": [{"group": "test", "job": "liteinst_lifecycle_default", "desc": "Tests: LiteInst lifecycle, default features", "labels": ["full"], "cmd": "./scripts/lifecycle-default-lane.rs run target/validate/counts-lifecycle-default.json"},"#,
                )
            },
            "more than one test.liteinst_lifecycle_default node",
        ),
        case(
            "dag-cmd-changed",
            || {
                dag_mutant(
                    "./scripts/lifecycle-default-lane.rs run target",
                    "cargo test -p reverie-liteinst --features fixed-syscall-gates --test lifecycle # target",
                )
            },
            "not the lane's pinned command",
        ),
        case(
            "dag-desc-changed",
            || dag_mutant(r#""desc": "Tests: "#, r#""desc": "Lane: "#),
            "not the gate's name",
        ),
        case(
            "dag-label-missing",
            || dag_mutant(r#""full""#, r#""nightly""#),
            "not labelled full",
        ),
        case(
            "dag-env-feature",
            || {
                dag_mutant(
                    r#""env": {}"#,
                    r#""env": {"RUSTFLAGS": "--cfg feature=\"fixed-syscall-gates\""}"#,
                )
            },
            "its env names fixed-syscall-gates",
        ),
        case(
            "serial-missing",
            || serial_mutant(&serial_gate(), "true"),
            "has no serial gate for the lane",
        ),
        case(
            "serial-commented",
            || serial_mutant(&serial_gate(), &format!("# {}", serial_gate())),
            "has no serial gate for the lane",
        ),
        case(
            "serial-filtered",
            || {
                serial_mutant(
                    &serial_gate(),
                    &format!("{} -- --skip paused", serial_gate()),
                )
            },
            "has no serial gate for the lane",
        ),
        case(
            "serial-continued",
            || serial_mutant(SYNTH_BEFORE, &format!("{SYNTH_BEFORE} \\")),
            "has no serial gate for the lane",
        ),
        case(
            "serial-twice",
            || serial_mutant(SYNTH_AFTER, &format!("{}\n{SYNTH_AFTER}", serial_gate())),
            "serial gate 2 times",
        ),
        case(
            "command-features",
            || {
                Some(command_problems(&[
                    "cargo",
                    "test",
                    "--features",
                    "fixed-syscall-gates",
                ]))
            },
            "selects features",
        ),
        case(
            "tree-runtime-feature",
            || {
                tree_mutant(
                    "|coordinator-rpc,launcher,native-exec-state,rcb-clock\ntokio",
                    "|coordinator-rpc,fixed-syscall-gates,launcher,native-exec-state,rcb-clock\ntokio",
                )
            },
            "enables fixed-syscall-gates on reverie-inguest",
        ),
        case(
            "tree-lane-feature",
            || tree_mutant("|default,liteinst", "|default,fixed-syscall-gates,liteinst"),
            "enables fixed-syscall-gates on reverie-liteinst",
        ),
        case(
            "tree-runtime-absent",
            || {
                replaced(SYNTH_TREE, SYNTH_TREE_RUNTIME, "")
                    .and_then(|changed| replaced(&changed, SYNTH_TREE_RUNTIME_REPEAT, ""))
                    .map(|changed| tree_problems(&changed))
            },
            "does not list reverie-inguest",
        ),
        case(
            "listing-footer-mismatch",
            || listing_mutant("2 tests,", "3 tests,"),
            "footer counts 3 tests",
        ),
        case(
            "listing-no-footer",
            || listing_mutant("\n2 tests, 0 benchmarks\n", "\n"),
            "has no `N tests, M benchmarks` footer",
        ),
        case(
            "listing-unknown-line",
            || {
                listing_mutant(
                    "a_test: test\n",
                    "a_test: test\nwarning: not a listing line\n",
                )
            },
            "unrecognised line",
        ),
        case(
            "run-none-executed",
            || Some(requirement([0, 0, 0], &[])),
            "no lifecycle test executed",
        ),
        case(
            "run-one-failed",
            || Some(requirement([69, 68, 0], &[])),
            "68 of the 69 executed lifecycle tests passed",
        ),
        case(
            "run-one-filtered",
            || Some(requirement([68, 68, 1], &[])),
            "filtered out of the run: 1",
        ),
        case(
            "run-one-ignored",
            || Some(requirement([68, 68, 0], &["a_timer_test".to_string()])),
            "lifecycle test a_timer_test is ignored",
        ),
    ]
}

fn self_test() -> Result<(), Failure> {
    let mut failures = Vec::new();
    // The accepted inputs.
    for (label, problems) in [
        ("DAG", dag_problems(SYNTH_DAG)),
        ("validate.sh", serial_problems(&synth_validate())),
        ("cargo tree output", tree_problems(SYNTH_TREE)),
        ("lane command", command_problems(CARGO_TEST)),
        ("finished run", requirement([69, 69, 0], &[])),
    ] {
        if !problems.is_empty() {
            failures.push(format!("the synthetic {label} is refused: {problems:?}"));
        }
    }
    for (text, expected) in [
        (SYNTH_LISTING, &["a_test", "module::b_test"][..]),
        (SYNTH_LISTING_NONE, &[][..]),
    ] {
        match listed(text) {
            Ok(entries) if entries == expected => {}
            other => failures.push(format!(
                "the synthetic listing {text:?} reads as {other:?}, not {expected:?}"
            )),
        }
    }
    let table = mutants();
    if table.len() != SELF_TEST_CASES {
        failures.push(format!(
            "the mutant table has {} cases; the pinned count is {SELF_TEST_CASES}",
            table.len()
        ));
    }
    for (name, mutant, phrase) in &table {
        match mutant() {
            None => failures.push(format!("mutant `{name}` does not apply")),
            Some(problems) if problems.iter().any(|problem| problem.contains(phrase)) => {}
            Some(problems) => failures.push(format!(
                "mutant `{name}` is not refused by name (wanted `{phrase}`; got {problems:?})"
            )),
        }
    }
    if failures.is_empty() {
        println!("lifecycle-default-lane self-test: {} cases", table.len());
        Ok(())
    } else {
        Err((1, failures))
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let root = Path::new(".");
    let result = match args.as_slice() {
        ["run", output] => run(root, output),
        ["check"] => check(root),
        ["--self-test"] => self_test(),
        ["-h" | "--help"] => {
            println!("{HELP}");
            Ok(())
        }
        _ => Err((2, vec![format!("expected one command\n{HELP}")])),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, problems)) => {
            let kind = if code == 2 { "CANNOT CHECK" } else { "REFUSED" };
            for problem in &problems {
                eprintln!("lifecycle-default-lane: {kind}: {problem}");
            }
            ExitCode::from(code)
        }
    }
}
