#!/usr/bin/env -S rust-script --force
//! Copyright (c) Meta Platforms, Inc. and affiliates.
//! All rights reserved.
//!
//! This source code is licensed under the BSD-style license found in the
//! LICENSE file in the root directory of this source tree.
//!
//! The default-feature lifecycle lane, and its structural guard.
//!
//! A reverie-liteinst lifecycle test marked
//! `#[cfg(not(feature = "fixed-syscall-gates"))]` compiles only without
//! `fixed-syscall-gates`, because it asserts a behaviour that a fixed-gate
//! runtime does not have, such as a delivered paused-clock timer. Every other
//! lifecycle build in this repository enables that feature: the validation
//! DAG's and validate.sh's workspace test builds and the GitHub test jobs use
//! the stable feature set (scripts/stable-features.sh), and Buck's lifecycle
//! target lists it. This lane runs those default-only tests in a build with
//! reverie-liteinst's default features, so that they run somewhere.
//!
//! Every command runs from the repository root.
//!
//! - `names`: print the default-only tests, read from
//!   `reverie-liteinst/tests/lifecycle.rs`, one per line.
//! - `run OUTPUT`: run exactly those tests, by name (libtest `--exact`),
//!   counted by `scripts/libtest-counts.rs run OUTPUT`, with
//!   reverie-liteinst's default features, in a target directory of their own:
//!   `lifecycle-default` under the Cargo target directory (`CARGO_TARGET_DIR`,
//!   else `target`). The guest binaries that the lifecycle tests run are
//!   uplifted Cargo outputs whose names carry no hash, so a default-feature
//!   build in the shared target directory would replace the stable build's
//!   guests while other test nodes run them. The run does not inherit the
//!   `REVERIE_LITEINST_*` fixture selections that validation makes for the
//!   stable build's tests, since they name that build's artifacts. Then the
//!   `verify` requirement.
//! - `verify OUTPUT`: every named test ran and passed. The executed and the
//!   passed counts in OUTPUT must both equal the number of names, so a run in
//!   which no test ran (compiled out, renamed or ignored) fails.
//! - `check`: the structural guard; it builds nothing. The lane is wired into
//!   validation: `ci/dag/validate.json` has exactly one
//!   `test.liteinst_lifecycle_default` node, with the pinned command, the
//!   label `full` and no environment value that names the feature, and
//!   validate.sh's serial path runs the lane. The lane builds without
//!   fixed-syscall-gates: its cargo command selects no feature, and cargo's
//!   own resolver, asked about exactly the lane's package and its
//!   dev-dependencies (`cargo tree -p reverie-liteinst`), enables the feature
//!   on neither reverie-liteinst nor reverie-inguest. At least one
//!   default-only test exists.
//! - `--self-test`: the checks accept synthetic good inputs and refuse every
//!   mutant in the table by name; the table's size is pinned.
//!
//! The source reading is narrow and fails closed. A test's attributes are the
//! attribute lines above its `fn` line (doc comments and blank lines may sit
//! between them). On a test only two forms may name the feature,
//! `#[cfg(not(feature = "fixed-syscall-gates"))]` (default-only) and
//! `#[cfg(feature = "fixed-syscall-gates")]` (fixed-only). Any other
//! attribute naming it, a `mod` item gated on it, an attribute that shares
//! its line with code, and a default-only test in a lifecycle submodule file
//! (whose libtest name would carry a module path) are refused by name. So a
//! test cannot drop out of both lanes silently.
//!
//! Exit status: 0 accepted; 1 refused, every problem named; 2 the inputs
//! could not be established.
//!
//! ```cargo
//! [dependencies]
//! serde_json = "1"
//! ```

use std::env;
use std::fs;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::ExitCode;

const LIFECYCLE: &str = "reverie-liteinst/tests/lifecycle.rs";
const LIFECYCLE_MODULES: &str = "reverie-liteinst/tests/lifecycle";
const DAG: &str = "ci/dag/validate.json";
const VALIDATE: &str = "validate.sh";
const COUNTS_TOOL: &str = "scripts/libtest-counts.rs";
const FEATURE: &str = "fixed-syscall-gates";
const DEFAULT_ONLY: &str = r#"#[cfg(not(feature = "fixed-syscall-gates"))]"#;
const FIXED_ONLY: &str = r#"#[cfg(feature = "fixed-syscall-gates")]"#;
const NODE_GROUP: &str = "test";
const NODE_JOB: &str = "liteinst_lifecycle_default";
const NODE_CMD: &str =
    "./scripts/lifecycle-default-lane.rs run target/validate/counts-lifecycle-default.json";
const SERIAL_CALL: &str = r#"/scripts/lifecycle-default-lane.rs" run "#;
const LANE_PACKAGE: &str = "reverie-liteinst";
const RUNTIME_PACKAGE: &str = "reverie-inguest";
const TARGET_SUBDIR: &str = "lifecycle-default";
/// The lane's cargo command, before its `--target-dir`.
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
const SELF_TEST_CASES: usize = 25;

const HELP: &str = "Usage: lifecycle-default-lane.rs COMMAND (from the repository root)\n\
\n\
Commands:\n\
  names          Print the default-only lifecycle tests, one per line\n\
  run OUTPUT     Run them, counted into OUTPUT, with default features; then verify\n\
  verify OUTPUT  Every named test ran and passed, by OUTPUT's counts\n\
  check          The lane is wired into validation and builds without fixed-syscall-gates\n\
  --self-test    Every mutant refused by name; the case count is pinned\n\
\n\
Exit status: 0 accepted, 1 refused, 2 the inputs could not be established.";

/// A failed command: its exit status and every problem, by name.
type Failure = (u8, Vec<String>);

/// What the attribute reading found in one lifecycle source file.
struct Scan {
    /// The default-only tests, with their line numbers, in source order.
    default_only: Vec<(usize, String)>,
    problems: Vec<String>,
}

/// The byte length of the attribute at the start of `text` (which starts
/// with `#[`) through its closing bracket, or None if it does not close.
fn attribute_end(text: &str) -> Option<usize> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for (index, character) in text.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == '"' {
                in_string = false;
            }
            continue;
        }
        match character {
            '"' => in_string = true,
            '[' => depth += 1,
            ']' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(index + 1);
                }
            }
            _ => {}
        }
    }
    None
}

/// An attribute's last path segment: `test` for `#[tokio::test(...)]`.
fn attribute_name(attribute: &str) -> &str {
    let inner = attribute.strip_prefix("#[").unwrap_or(attribute);
    let end = inner
        .find(|character: char| {
            !(character.is_alphanumeric() || character == '_' || character == ':')
        })
        .unwrap_or(inner.len());
    inner[..end].rsplit("::").next().unwrap_or("")
}

fn is_test_attribute(attribute: &str) -> bool {
    attribute_name(attribute) == "test"
}

/// The item line with its visibility and qualifiers removed, if it has only
/// those before its keyword.
fn item_keyword_line(line: &str) -> Option<&str> {
    let mut rest = line.trim_start();
    loop {
        let word_end = rest.find(char::is_whitespace)?;
        let word = &rest[..word_end];
        if word == "pub" || word.starts_with("pub(") || matches!(word, "const" | "async" | "unsafe")
        {
            rest = rest[word_end..].trim_start();
        } else {
            return Some(rest);
        }
    }
}

/// The name of the function an item line declares, if it declares one.
fn fn_name(line: &str) -> Option<String> {
    let after = item_keyword_line(line)?.strip_prefix("fn ")?;
    let name: String = after
        .trim_start()
        .chars()
        .take_while(|character| character.is_alphanumeric() || *character == '_')
        .collect();
    (!name.is_empty()).then_some(name)
}

fn is_mod_item(line: &str) -> bool {
    item_keyword_line(line).is_some_and(|rest| rest.starts_with("mod "))
}

/// Judge one item line against the attributes above it.
fn judge_item(
    label: &str,
    number: usize,
    line: &str,
    attributes: &[(usize, String)],
    scan: &mut Scan,
) {
    let gating: Vec<&(usize, String)> = attributes
        .iter()
        .filter(|(_, attribute)| attribute.contains(FEATURE))
        .collect();
    if !attributes
        .iter()
        .any(|(_, attribute)| is_test_attribute(attribute))
    {
        if !gating.is_empty() && is_mod_item(line) {
            scan.problems.push(format!(
                "{label}:{number}: a module is gated on {FEATURE} (`{line}`); this reading does not \
                 follow a module's tests"
            ));
        }
        return;
    }
    let Some(name) = fn_name(line) else {
        scan.problems.push(format!(
            "{label}:{number}: a test attribute is not followed by a fn item: `{line}`"
        ));
        return;
    };
    let mut default_only = None;
    for (at, attribute) in gating {
        let this = if attribute == DEFAULT_ONLY {
            true
        } else if attribute == FIXED_ONLY {
            false
        } else {
            scan.problems.push(format!(
                "{label}:{at}: test {name} names {FEATURE} in an unrecognised form `{attribute}`; \
                 only `{DEFAULT_ONLY}` and `{FIXED_ONLY}` are read"
            ));
            continue;
        };
        if default_only.replace(this).is_some() {
            scan.problems.push(format!(
                "{label}:{at}: test {name} has more than one {FEATURE} attribute"
            ));
        }
    }
    if default_only == Some(true) {
        if scan.default_only.iter().any(|(_, known)| *known == name) {
            scan.problems.push(format!(
                "{label}:{number}: default-only test {name} is named twice"
            ));
        } else {
            scan.default_only.push((number, name));
        }
    }
}

/// Read the tests' feature gates from one source file.
fn scan(label: &str, source: &str) -> Scan {
    let mut scan = Scan {
        default_only: Vec::new(),
        problems: Vec::new(),
    };
    let mut block: Vec<(usize, String)> = Vec::new();
    let mut open: Option<(usize, String)> = None;
    for (index, line) in source.lines().enumerate() {
        let number = index + 1;
        let trimmed = line.trim();
        let attribute = match open.take() {
            Some((start, mut text)) => {
                text.push(' ');
                text.push_str(trimmed);
                Some((start, text))
            }
            None if trimmed.starts_with("#[") => Some((number, trimmed.to_string())),
            None => None,
        };
        if let Some((start, text)) = attribute {
            match attribute_end(&text) {
                None => open = Some((start, text)),
                Some(end) => {
                    let tail = text[end..].trim();
                    if !(tail.is_empty() || tail.starts_with("//")) {
                        scan.problems.push(format!(
                            "{label}:{start}: an attribute shares its line with code (`{text}`); \
                             this reading needs every attribute on lines of its own"
                        ));
                    }
                    block.push((start, text[..end].to_string()));
                }
            }
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with("//") {
            continue;
        }
        let attributes = std::mem::take(&mut block);
        judge_item(label, number, trimmed, &attributes, &mut scan);
    }
    if let Some((start, _)) = open {
        scan.problems
            .push(format!("{label}:{start}: an attribute never closes"));
    }
    if block
        .iter()
        .any(|(_, attribute)| attribute.contains(FEATURE) || is_test_attribute(attribute))
    {
        scan.problems.push(format!(
            "{label}: the file ends after a test or {FEATURE} attribute"
        ));
    }
    scan
}

/// The problems a lifecycle submodule file has: any its reading finds, and
/// every default-only test in it.
fn submodule_problems(label: &str, source: &str) -> Vec<String> {
    let found = scan(label, source);
    let mut problems = found.problems;
    for (number, name) in found.default_only {
        problems.push(format!(
            "{label}:{number}: default-only test {name} is in a lifecycle submodule file; the lane \
             selects only {LIFECYCLE}'s own tests (move it there, or extend this lane)"
        ));
    }
    problems
}

/// The lane's tests from a reading of lifecycle.rs and the problems of its
/// submodule files.
fn names_from(found: Scan, submodules: Vec<String>) -> Result<Vec<String>, Vec<String>> {
    let mut problems = found.problems;
    problems.extend(submodules);
    if found.default_only.is_empty() {
        problems.push(format!(
            "{LIFECYCLE} has no default-only test (`{DEFAULT_ONLY}` on a test): the lane would \
             run nothing"
        ));
    }
    if problems.is_empty() {
        Ok(found
            .default_only
            .into_iter()
            .map(|(_, name)| name)
            .collect())
    } else {
        Err(problems)
    }
}

fn read(root: &Path, relative: &str) -> Result<String, Failure> {
    fs::read_to_string(root.join(relative))
        .map_err(|error| (2, vec![format!("cannot read {relative}: {error}")]))
}

/// Every `.rs` file under the lifecycle submodule directory, in path order.
fn submodule_files(directory: &Path, files: &mut Vec<PathBuf>) -> Result<(), Failure> {
    let entries = fs::read_dir(directory).map_err(|error| {
        (
            2,
            vec![format!("cannot list {}: {error}", directory.display())],
        )
    })?;
    for entry in entries {
        let path = entry
            .map_err(|error| {
                (
                    2,
                    vec![format!("cannot list {}: {error}", directory.display())],
                )
            })?
            .path();
        if path.is_dir() {
            submodule_files(&path, files)?;
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        }
    }
    files.sort();
    Ok(())
}

/// The default-only tests of lifecycle.rs, refused if any source problem.
fn lane_names(root: &Path) -> Result<Vec<String>, Failure> {
    let found = scan(LIFECYCLE, &read(root, LIFECYCLE)?);
    let mut problems = Vec::new();
    let directory = root.join(LIFECYCLE_MODULES);
    if directory.is_dir() {
        let mut files = Vec::new();
        submodule_files(&directory, &mut files)?;
        for path in files {
            let label = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .display()
                .to_string();
            let source = fs::read_to_string(&path)
                .map_err(|error| (2, vec![format!("cannot read {label}: {error}")]))?;
            problems.extend(submodule_problems(&label, &source));
        }
    }
    names_from(found, problems).map_err(|problems| (1, problems))
}

/// The requirement on a finished run: every one of `expected` named tests
/// ran, and every one passed.
fn judge(executed: u64, passed: u64, expected: usize) -> Result<(), String> {
    let expected = expected as u64;
    if expected == 0 {
        return Err("no default-only test is named: the lane would run nothing".to_string());
    }
    if executed != expected {
        return Err(format!(
            "{executed} of the {expected} named default-only tests ran; every named test must run \
             (a test compiled out, renamed or ignored does not)"
        ));
    }
    if passed != executed {
        return Err(format!(
            "{passed} of {executed} named default-only tests passed"
        ));
    }
    Ok(())
}

fn verify(root: &Path, output: &str, expected: usize) -> Result<(), Failure> {
    let read = Command::new(root.join(COUNTS_TOOL))
        .current_dir(root)
        .args(["read", output])
        .output()
        .map_err(|error| (2, vec![format!("cannot start {COUNTS_TOOL}: {error}")]))?;
    if !read.status.success() {
        return Err((
            2,
            vec![format!(
                "{COUNTS_TOOL} read {output} failed: {}",
                String::from_utf8_lossy(&read.stderr).trim()
            )],
        ));
    }
    let text = String::from_utf8_lossy(&read.stdout);
    let counts: Vec<u64> = text
        .split_whitespace()
        .map(str::parse)
        .collect::<Result<_, _>>()
        .map_err(|_| {
            (
                2,
                vec![format!(
                    "unreadable counts from {output}: `{}`",
                    text.trim()
                )],
            )
        })?;
    let [executed, passed, filtered] = counts[..] else {
        return Err((
            2,
            vec![format!(
                "unreadable counts from {output}: `{}`",
                text.trim()
            )],
        ));
    };
    judge(executed, passed, expected).map_err(|problem| (1, vec![problem]))?;
    println!(
        "lifecycle-default-lane: PASS: all {expected} named default-only tests ran and passed \
         (executed {executed}, passed {passed}; {filtered} other lifecycle tests filtered out)"
    );
    Ok(())
}

fn run(root: &Path, output: &str) -> Result<(), Failure> {
    let names = lane_names(root)?;
    let (target, shown) = match env::var_os("CARGO_TARGET_DIR").filter(|dir| !dir.is_empty()) {
        Some(dir) => (
            PathBuf::from(dir).join(TARGET_SUBDIR),
            format!("$CARGO_TARGET_DIR/{TARGET_SUBDIR}"),
        ),
        None => (
            root.join("target").join(TARGET_SUBDIR),
            format!("target/{TARGET_SUBDIR}"),
        ),
    };
    println!(
        "lifecycle-default-lane: {} default-only lifecycle tests, default features, target \
         directory {shown}:",
        names.len()
    );
    for name in &names {
        println!("  {name}");
    }
    let mut command = Command::new(root.join(COUNTS_TOOL));
    for variable in STABLE_FIXTURE_VARIABLES {
        command.env_remove(variable);
    }
    let status = command
        .current_dir(root)
        .args(["run", output, "--"])
        .args(CARGO_TEST)
        .arg("--target-dir")
        .arg(&target)
        .args(["--", "--exact"])
        .args(&names)
        .status()
        .map_err(|error| (2, vec![format!("cannot start {COUNTS_TOOL}: {error}")]))?;
    if !status.success() {
        let code = status
            .code()
            .and_then(|code| u8::try_from(code).ok())
            .filter(|code| *code != 0)
            .unwrap_or(1);
        return Err((
            code,
            vec![format!(
                "the counted run failed ({status}); every named test must run and pass"
            )],
        ));
    }
    verify(root, output, names.len())
}

/// The DAG node's problems: absent, repeated, another command, not in the
/// full label, or an environment value naming the feature.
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
                "{DAG} has no {NODE_GROUP}.{NODE_JOB} node: the default-only lifecycle tests run in \
                 no validation lane"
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

/// validate.sh's serial path must run the lane on a line that is not a
/// comment.
fn serial_problems(validate: &str) -> Vec<String> {
    let runs = validate
        .lines()
        .any(|line| !line.trim_start().starts_with('#') && line.contains(SERIAL_CALL));
    if runs {
        Vec::new()
    } else {
        vec![format!(
            "{VALIDATE}'s serial path never runs the lane (no line calls `{SERIAL_CALL}`)"
        )]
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
    let mut problems = Vec::new();
    let names = match lane_names(root) {
        Ok(names) => names.len(),
        Err((1, found)) => {
            problems.extend(found);
            0
        }
        Err(failure) => return Err(failure),
    };
    let dag: serde_json::Value = serde_json::from_str(&read(root, DAG)?)
        .map_err(|error| (2, vec![format!("cannot parse {DAG}: {error}")]))?;
    problems.extend(node_problems(&dag));
    problems.extend(serial_problems(&read(root, VALIDATE)?));
    problems.extend(command_problems(CARGO_TEST));
    problems.extend(tree_problems(&cargo_tree(root)?));
    if !problems.is_empty() {
        return Err((1, problems));
    }
    println!(
        "lifecycle-default-lane check: PASS: {DAG} {NODE_GROUP}.{NODE_JOB} and {VALIDATE}'s serial \
         path run the lane; its build enables {FEATURE} on neither {LANE_PACKAGE} nor \
         {RUNTIME_PACKAGE}; {names} default-only tests"
    );
    Ok(())
}

const SYNTH_LIFECYCLE: &str = r#"use std::time::Duration;

/// A test in every build.
#[tokio::test(flavor = "current_thread")]
async fn runs_everywhere() {}

/// A delivered timer.
///
/// Compiled only without fixed-syscall-gates.
#[cfg(not(feature = "fixed-syscall-gates"))]
#[tokio::test(flavor = "current_thread")]
async fn delivered_timer() {
    #[allow(unused_variables)]
    let unused = 1;
}

#[cfg(feature = "fixed-syscall-gates")]
#[test]
fn refused_timer() {}

#[cfg(not(feature = "fixed-syscall-gates"))]
fn helper_for_default_builds() {}

#[cfg(feature = "rpc-io-fixture")]
#[path = "lifecycle/rpc_io.rs"]
mod rpc_io;
"#;

const SYNTH_SUBMODULE: &str = r#"use super::*;

#[cfg(feature = "fixed-syscall-gates")]
#[tokio::test(flavor = "current_thread")]
async fn in_a_submodule() {}
"#;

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

const SYNTH_VALIDATE: &str = r#"run_validation_serial() {
lifecycle_default_counts="$VALIDATION_TEST_COUNTS_DIR/${#ledger_gate_names[@]}.json"
run_check_impl "Tests: LiteInst lifecycle, default features" "$lifecycle_default_counts" \
    "$ROOT_DIR/scripts/lifecycle-default-lane.rs" run "$lifecycle_default_counts"
}
"#;

const SYNTH_TREE: &str = "reverie-liteinst v0.5.8 (/repo/reverie-liteinst)|default,liteinst
reverie-inguest v0.5.8 (/repo/reverie-inguest)|coordinator-rpc,launcher,native-exec-state,rcb-clock
tokio v1.54.1|default,macros,rt
reverie-inguest v0.5.8 (/repo/reverie-inguest)|coordinator-rpc,launcher,native-exec-state,rcb-clock (*)
";

/// SYNTH_TREE's two reverie-inguest lines.
const SYNTH_TREE_RUNTIME: &str = "reverie-inguest v0.5.8 (/repo/reverie-inguest)|coordinator-rpc,launcher,native-exec-state,rcb-clock\n";
const SYNTH_TREE_RUNTIME_REPEAT: &str = "reverie-inguest v0.5.8 (/repo/reverie-inguest)|coordinator-rpc,launcher,native-exec-state,rcb-clock (*)\n";

/// `base` with the one occurrence of `from` replaced, or None if `from`
/// does not occur exactly once.
fn replaced(base: &str, from: &str, to: &str) -> Option<String> {
    (base.matches(from).count() == 1).then(|| base.replacen(from, to, 1))
}

fn lifecycle_problems(source: &str) -> Vec<String> {
    names_from(scan("lifecycle.rs", source), Vec::new())
        .err()
        .unwrap_or_default()
}

fn dag_problems(text: &str) -> Vec<String> {
    match serde_json::from_str(text) {
        Ok(dag) => node_problems(&dag),
        Err(error) => vec![format!("synthetic DAG does not parse: {error}")],
    }
}

fn lifecycle_mutant(from: &str, to: &str) -> Option<Vec<String>> {
    replaced(SYNTH_LIFECYCLE, from, to).map(|changed| lifecycle_problems(&changed))
}

fn dag_mutant(from: &str, to: &str) -> Option<Vec<String>> {
    replaced(SYNTH_DAG, from, to).map(|changed| dag_problems(&changed))
}

fn tree_mutant(from: &str, to: &str) -> Option<Vec<String>> {
    replaced(SYNTH_TREE, from, to).map(|changed| tree_problems(&changed))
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
                    r#""steps": [{"group": "test", "job": "liteinst_lifecycle_default", "labels": ["full"], "cmd": "./scripts/lifecycle-default-lane.rs run target/validate/counts-lifecycle-default.json"},"#,
                )
            },
            "more than one test.liteinst_lifecycle_default node",
        ),
        case(
            "dag-cmd-fixed-gates",
            || {
                dag_mutant(
                    "./scripts/lifecycle-default-lane.rs run target",
                    "cargo test -p reverie-liteinst --features fixed-syscall-gates --test lifecycle # target",
                )
            },
            "not the lane's pinned command",
        ),
        case(
            "dag-cmd-other-output",
            || dag_mutant("counts-lifecycle-default.json", "counts-test-x.json"),
            "not the lane's pinned command",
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
            || {
                replaced(
                    SYNTH_VALIDATE,
                    r#""$ROOT_DIR/scripts/lifecycle-default-lane.rs" run "$lifecycle_default_counts""#,
                    "true",
                )
                .map(|changed| serial_problems(&changed))
            },
            "serial path never runs the lane",
        ),
        case(
            "serial-commented",
            || {
                replaced(
                    SYNTH_VALIDATE,
                    r#"    "$ROOT_DIR/scripts/lifecycle-default-lane.rs" run"#,
                    r#"#   "$ROOT_DIR/scripts/lifecycle-default-lane.rs" run"#,
                )
                .map(|changed| serial_problems(&changed))
            },
            "serial path never runs the lane",
        ),
        case(
            "lifecycle-none",
            || {
                lifecycle_mutant(
                    DEFAULT_ONLY_ON_TEST,
                    "#[tokio::test(flavor = \"current_thread\")]",
                )
            },
            "has no default-only test",
        ),
        case(
            "lifecycle-other-form",
            || {
                lifecycle_mutant(
                    DEFAULT_ONLY_ON_TEST,
                    "#[cfg(all(unix, not(feature = \"fixed-syscall-gates\")))]\n#[tokio::test(flavor = \"current_thread\")]",
                )
            },
            "unrecognised form",
        ),
        case(
            "lifecycle-cfg-attr-ignore",
            || {
                lifecycle_mutant(
                    "#[cfg(feature = \"fixed-syscall-gates\")]\n#[test]",
                    "#[cfg_attr(feature = \"fixed-syscall-gates\", ignore)]\n#[test]",
                )
            },
            "unrecognised form",
        ),
        case(
            "lifecycle-two-gates",
            || {
                lifecycle_mutant(
                    DEFAULT_ONLY_ON_TEST,
                    "#[cfg(not(feature = \"fixed-syscall-gates\"))]\n#[cfg(feature = \"fixed-syscall-gates\")]\n#[tokio::test(flavor = \"current_thread\")]",
                )
            },
            "more than one fixed-syscall-gates attribute",
        ),
        case(
            "lifecycle-not-fn",
            || lifecycle_mutant("async fn delivered_timer() {", "async {"),
            "not followed by a fn item",
        ),
        case(
            "lifecycle-named-twice",
            || {
                lifecycle_mutant(
                    "fn refused_timer() {}",
                    "fn refused_timer() {}\n\n#[cfg(not(feature = \"fixed-syscall-gates\"))]\n#[test]\nfn delivered_timer() {}",
                )
            },
            "named twice",
        ),
        case(
            "lifecycle-gated-module",
            || lifecycle_mutant("#[cfg(feature = \"rpc-io-fixture\")]", DEFAULT_ONLY),
            "a module is gated on fixed-syscall-gates",
        ),
        case(
            "lifecycle-shared-line",
            || {
                lifecycle_mutant(
                    "#[cfg(feature = \"fixed-syscall-gates\")]\n#[test]\nfn refused_timer() {}",
                    "#[cfg(feature = \"fixed-syscall-gates\")]\n#[test] fn refused_timer() {}",
                )
            },
            "shares its line with code",
        ),
        case(
            "submodule-default-only",
            || {
                replaced(
                    SYNTH_SUBMODULE,
                    "#[cfg(feature = \"fixed-syscall-gates\")]",
                    DEFAULT_ONLY,
                )
                .map(|changed| submodule_problems("lifecycle/x.rs", &changed))
            },
            "is in a lifecycle submodule file",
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
            "tree-runtime-feature-repeat",
            || tree_mutant("rcb-clock (*)", "rcb-clock,fixed-syscall-gates (*)"),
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
            "command-all-features",
            || Some(command_problems(&["cargo", "test", "--all-features"])),
            "selects features",
        ),
        case(
            "verify-none-ran",
            || Some(judge(0, 0, 10).err().into_iter().collect::<Vec<String>>()),
            "0 of the 10 named default-only tests ran",
        ),
        case(
            "verify-one-failed",
            || Some(judge(10, 9, 10).err().into_iter().collect::<Vec<String>>()),
            "9 of 10 named default-only tests passed",
        ),
    ]
}

/// The default-only test's attribute line and the test attribute under it,
/// in SYNTH_LIFECYCLE.
const DEFAULT_ONLY_ON_TEST: &str =
    "#[cfg(not(feature = \"fixed-syscall-gates\"))]\n#[tokio::test(flavor = \"current_thread\")]";

fn self_test() -> Result<(), Failure> {
    let mut failures = Vec::new();
    // The accepted inputs.
    match names_from(scan("lifecycle.rs", SYNTH_LIFECYCLE), Vec::new()) {
        Ok(names) if names == ["delivered_timer"] => {}
        other => failures.push(format!(
            "the synthetic lifecycle source reads as {other:?}, not [\"delivered_timer\"]"
        )),
    }
    for (label, problems) in [
        (
            "submodule",
            submodule_problems("lifecycle/x.rs", SYNTH_SUBMODULE),
        ),
        ("DAG", dag_problems(SYNTH_DAG)),
        ("validate.sh", serial_problems(SYNTH_VALIDATE)),
        ("cargo tree output", tree_problems(SYNTH_TREE)),
        ("lane command", command_problems(CARGO_TEST)),
        (
            "finished run",
            judge(10, 10, 10).err().into_iter().collect::<Vec<String>>(),
        ),
    ] {
        if !problems.is_empty() {
            failures.push(format!("the synthetic {label} is refused: {problems:?}"));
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
        ["names"] => lane_names(root).map(|names| {
            for name in names {
                println!("{name}");
            }
        }),
        ["run", output] => run(root, output),
        ["verify", output] => lane_names(root).and_then(|names| verify(root, output, names.len())),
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
