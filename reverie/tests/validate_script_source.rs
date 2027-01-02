/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

const VALIDATE_SCRIPT: &str = include_str!("../../validate.sh");
const E2E_SCRIPT: &str = include_str!("../../reverie-examples/e2e/run.sh");
const PERCRATE_SCRIPT: &str = include_str!("../../scripts/run-percrate-tests.sh");

#[test]
fn percrate_results_are_absolute_before_counted_tests() {
    // The counted runner hands libtest a FIFO path derived from the counts
    // file, and cargo runs each test binary from its own package directory.
    // A relative --results therefore makes libtest look for that FIFO
    // under the package directory and fail with ENOENT. The script must
    // make RESULTS absolute before it creates or hands out any path under
    // it.
    const ABSOLUTIZE: &str = r#"case $RESULTS in
    /*) ;;
    *) RESULTS="$STARTUP_PWD/$RESULTS" ;;
esac"#;
    let startup = PERCRATE_SCRIPT
        .find("STARTUP_PWD=$PWD\nROOT_DIR=")
        .expect("startup directory must be captured before the script changes directory");
    assert!(startup < PERCRATE_SCRIPT.find("cd \"$ROOT_DIR\"").unwrap());
    assert!(
        PERCRATE_SCRIPT.contains("--results needs a non-empty directory"),
        "an empty --results must be rejected, not resolved to the startup directory"
    );
    let absolutize = PERCRATE_SCRIPT.find(ABSOLUTIZE).unwrap_or_else(|| {
        panic!("run-percrate-tests.sh must resolve --results to an absolute path at startup")
    });
    let create = PERCRATE_SCRIPT
        .find("mkdir -p \"$RESULTS/logs\" \"$RESULTS/counts\"")
        .unwrap();
    let counts = PERCRATE_SCRIPT
        .find("counts=\"$RESULTS/counts/$pkg.json\"")
        .unwrap();
    assert!(absolutize < create && create < counts);
}

#[test]
fn validation_ledger_writer_follows_the_discovered_parent() {
    const LEDGER_SELECTION: &str = r#"if [[ -n $DEV_HERMIT_PARENT ]]; then
    VALIDATION_LEDGER_TOOL="$DEV_HERMIT_PARENT/ci-hub/ledger/validate_rows.py"
else
    VALIDATION_LEDGER_TOOL="${HOME:?HOME is required}/work/dev-hermit/ci-hub/ledger/validate_rows.py"
fi"#;

    assert!(
        VALIDATE_SCRIPT.contains(LEDGER_SELECTION),
        "a nested validation must publish through its discovered parent; the home-relative adapter is only the standalone fallback"
    );
}

#[test]
fn e2e_build_uses_an_isolated_cargo_target_dir() {
    // The DAG's shared target is also populated by build.test_binaries with
    // $STABLE_FEATURES. The e2e runner intentionally builds with defaults,
    // so sharing one profile root lets the two feature graphs replace the
    // same unhashed libreverie_examples.so. Its build must therefore use a
    // distinct Cargo target directory and look for its binaries there.
    assert!(
        E2E_SCRIPT.contains("CARGO_TARGET_DIR=\"$e2e_target_dir\" cargo build"),
        "e2e must build into its isolated Cargo target directory"
    );
    assert!(
        E2E_SCRIPT.contains("binaries=$e2e_target_dir/debug"),
        "e2e must execute the binaries from its isolated build"
    );
}

const VALIDATE_DAG: &str = include_str!("../../ci/dag/validate.json");

#[test]
fn validation_dag_builds_once_and_counts_every_test_node() {
    // One workspace test build feeds every counted nextest node.
    assert!(
        VALIDATE_DAG.contains("cargo nextest list --workspace --features \\\"$STABLE_FEATURES\\\"")
    );
    assert!(VALIDATE_DAG.contains("--binaries-metadata target/validate/binaries-metadata.json"));
    // The test build selects --lib as well as --tests, because Cargo 1.100
    // uplifts a cdylib to the profile root only when a selection asks for
    // it and nextest listing never does. That isn't the serial driver's
    // duplicate workspace gate returning: its 274 artifact identities are a
    // subset of the test build's 420 (measured 2026-11-05), with clippy
    // --all-targets covering the non-test lib profile.
    assert!(VALIDATE_DAG.contains(
        "cargo build --workspace --tests --lib --features \\\"$STABLE_FEATURES\\\" && cargo nextest list"
    ));
    assert!(!VALIDATE_DAG.contains("\"cmd\": \"cargo build --workspace"));
    assert!(
        VALIDATE_DAG
            .contains("cargo clippy --workspace --all-targets --features \\\"$STABLE_FEATURES\\\"")
    );
    // No DAG test node may fall back to serialized libtest execution.
    assert!(!VALIDATE_DAG.contains("--test-threads=1"));
    // Twelve counted nextest test nodes (the launch_descriptor_window
    // binary runs at low width in its own node; three cover the LiteInst
    // packages), each over one shared skip list derived in validate.sh from
    // REGULAR_TEST_SKIP_ARGS, plus the harness-free oracle node, whose
    // binaries nextest never lists and which has its own counted producer.
    assert_eq!(VALIDATE_DAG.matches("counts-test-").count(), 13);
    assert_eq!(VALIDATE_DAG.matches("run-nextest ").count(), 12);
    assert_eq!(VALIDATE_DAG.matches("run-harness-free ").count(), 1);
    assert_eq!(
        VALIDATE_DAG.matches("REVERIE_NEXTEST_SKIP_FILTER").count(),
        12
    );
    assert!(VALIDATE_SCRIPT.contains("derive_nextest_skip_filter"));
    assert!(VALIDATE_SCRIPT.contains("run_validation_dag"));
    // The fixture node must run the release-profile producer and feed
    // both LiteInst nodes; a SKIP echo is not evidence.
    assert!(VALIDATE_DAG.contains(
        r#"./scripts/build-liteinst-test-runtime.rs --for-ci \"$PWD/target/validate/liteinst-fixtures\""#
    ));
    assert!(VALIDATE_DAG.contains("source target/validate/liteinst-fixtures/bundle/fixture.env"));
    assert!(!VALIDATE_DAG.contains("SKIP (dh-hkdh0)"));
    assert!(!VALIDATE_SCRIPT.contains("--skip authenticated_"));
    // Every counted test node waits for the one build and the fixtures
    // node; fixtures therefore run concurrently with the test build.
    assert_eq!(VALIDATE_DAG.matches("\"build.test_binaries\",").count(), 12);
    // CPU-first limits: every step declares a CPU timeout.
    assert_eq!(
        VALIDATE_DAG.matches("\"cpu_timeout\"").count(),
        VALIDATE_DAG.matches("\"group\":").count()
    );
}

#[test]
fn validation_dag_checks_the_reverie_ptrace_library_for_aarch64() {
    let dag: serde_json::Value =
        serde_json::from_str(VALIDATE_DAG).expect("validate DAG must be valid JSON");
    let steps = dag["steps"]
        .as_array()
        .expect("validate DAG must declare its steps");
    let matches: Vec<_> = steps
        .iter()
        .filter(|step| step["group"] == "build" && step["job"] == "ptrace_aarch64")
        .collect();
    assert_eq!(matches.len(), 1, "expected one AArch64 ptrace check node");
    let step = matches[0];
    assert_eq!(
        step["cmd"],
        "cargo check --locked -p reverie-ptrace --lib --target aarch64-unknown-linux-gnu"
    );
    assert_eq!(step["deps"], serde_json::json!([]));
    assert_eq!(
        step["env"],
        serde_json::json!({"PKG_CONFIG_ALLOW_CROSS": "1"})
    );
    assert_eq!(step["labels"], serde_json::json!(["full"]));
    assert_eq!(step["hint"]["resources"]["cargo-build"], 1);
}

#[test]
fn changelog_check_stays_scheduled_where_entries_are_written() {
    // scripts/changelog.rs is named for what it does rather than with a
    // `check-` prefix, so nothing discovers it: the DAG node, the serial
    // path and the hosted lane each list it, and this test is what stops
    // one of those lines dropping out with nothing going red. The hosted
    // lane compiles it at edition 2021, which is what rust-script gives
    // the file, so a construct only a newer edition accepts fails there
    // rather than after export.
    let dag: serde_json::Value =
        serde_json::from_str(VALIDATE_DAG).expect("validate DAG must be valid JSON");
    let steps = dag["steps"]
        .as_array()
        .expect("validate DAG must declare its steps");
    for (job, cmd) in [
        ("changelog", "./scripts/changelog.rs check"),
        (
            "changelog_self_test",
            "rust-script --test ./scripts/changelog.rs",
        ),
    ] {
        let matches: Vec<_> = steps
            .iter()
            .filter(|step| step["group"] == "check" && step["job"] == job)
            .collect();
        assert_eq!(matches.len(), 1, "expected one check.{job} node");
        assert_eq!(matches[0]["cmd"], cmd);
        assert_eq!(matches[0]["labels"], serde_json::json!(["full"]));
    }
    // A reference inside a comment isn't an invocation, and no shell or
    // YAML parser is available to this test, so both halves below match
    // whole live lines inside the scope that runs them. Substring checks
    // passed with the serial line commented out and with the hosted step
    // disabled, which is how this test first shipped.
    let script: Vec<&str> = VALIDATE_SCRIPT.lines().collect();
    let start = script
        .iter()
        .position(|line| *line == "run_validation_serial() {")
        .expect("validate.sh must define run_validation_serial");
    // Brace depth finds the function's own closing brace past the nested
    // run_clippy; parameter expansions balance within their line.
    let mut depth = 1i32;
    let mut serial = Vec::new();
    for line in &script[start + 1..] {
        depth += line.matches('{').count() as i32 - line.matches('}').count() as i32;
        if depth == 0 {
            break;
        }
        serial.push(*line);
    }
    assert_eq!(depth, 0, "run_validation_serial must close");
    for line in [
        "run_check \"Changelog fragments\" \"$ROOT_DIR/scripts/changelog.rs\" check",
        "run_check \"Changelog check self-test\" rust-script --test \"$ROOT_DIR/scripts/changelog.rs\"",
    ] {
        assert_eq!(
            serial.iter().filter(|live| **live == line).count(),
            1,
            "the serial path must run, at column zero and uncommented: {line}"
        );
    }
    let workflow: Vec<&str> = CI_WORKFLOW.lines().collect();
    let start = workflow
        .iter()
        .position(|line| *line == "  regular:")
        .expect("ci.yml must define the regular job");
    let regular: Vec<&str> = workflow[start + 1..]
        .iter()
        .take_while(|line| {
            line.is_empty() || line.starts_with("   ") || line.trim_start().starts_with('#')
        })
        .copied()
        .collect();
    let start = regular
        .iter()
        .position(|line| *line == "    - name: Changelog fragments")
        .expect("the regular job must carry the changelog step");
    let step: Vec<&str> = regular[start..]
        .iter()
        .take(1)
        .chain(
            regular[start + 1..]
                .iter()
                .take_while(|line| !line.starts_with("    - ")),
        )
        .copied()
        .collect();
    // The whole step, exactly: a commented run line, an `if:` that
    // disables it, or a `continue-on-error:` that swallows its failure
    // all change these lines, so none of them can pass as scheduled.
    assert_eq!(
        step,
        [
            "    - name: Changelog fragments",
            "      run: |",
            "        rustc --edition 2021 scripts/changelog.rs -o \"$RUNNER_TEMP/changelog\"",
            "        \"$RUNNER_TEMP/changelog\" check",
        ],
        "the hosted lane must compile and run the changelog check"
    );
}

#[test]
fn allocator_fixture_self_test_stays_scheduled_in_both_paths() {
    // Nothing discovers the producer's --self-test, so the DAG and the
    // serial path each list it and this test stops either line dropping
    // out with nothing going red. The fixture node alone wouldn't catch
    // that: it fails only when a directory some control needs is missing,
    // while the self-test names the whole set.
    let dag: serde_json::Value =
        serde_json::from_str(VALIDATE_DAG).expect("validate DAG must be valid JSON");
    let steps = dag["steps"]
        .as_array()
        .expect("validate DAG must declare its steps");
    let matches: Vec<_> = steps
        .iter()
        .filter(|step| step["group"] == "check" && step["job"] == "allocator_fixture_self_test")
        .collect();
    assert_eq!(matches.len(), 1, "expected one allocator self-test node");
    assert_eq!(
        matches[0]["cmd"],
        "./scripts/build-liteinst-test-runtime.rs --self-test"
    );
    assert_eq!(matches[0]["labels"], serde_json::json!(["full"]));
    // A commented line isn't an invocation, so match the whole live line
    // inside run_validation_serial, as the changelog test above does.
    let script: Vec<&str> = VALIDATE_SCRIPT.lines().collect();
    let start = script
        .iter()
        .position(|line| *line == "run_validation_serial() {")
        .expect("validate.sh must define run_validation_serial");
    let mut depth = 1i32;
    let mut serial = Vec::new();
    for line in &script[start + 1..] {
        depth += line.matches('{').count() as i32 - line.matches('}').count() as i32;
        if depth == 0 {
            break;
        }
        serial.push(*line);
    }
    assert_eq!(depth, 0, "run_validation_serial must close");
    let line = "run_check \"Allocator fixture output directories\" \
                \"$ROOT_DIR/scripts/build-liteinst-test-runtime.rs\" --self-test";
    assert_eq!(
        serial.iter().filter(|live| **live == line).count(),
        1,
        "the serial path must run, at column zero and uncommented: {line}"
    );
}

const AARCH64_COUNTS_RUNNER: &str = include_str!("../../scripts/run-liteinst-aarch64-counts.py");
const AARCH64_COUNTS_MANIFEST: &str = include_str!("../../scripts/liteinst-aarch64-counts.json");

#[test]
fn liteinst_aarch64_counting_runner_pins_every_target() {
    let manifest: serde_json::Value = serde_json::from_str(AARCH64_COUNTS_MANIFEST)
        .expect("LiteInst aarch64 counts manifest must be valid JSON");
    assert_eq!(manifest["schema_version"], 1);
    assert_eq!(manifest["qemu"]["cpu"], "cortex-a72");
    assert_eq!(manifest["qemu"]["target"], "aarch64-unknown-linux-musl");
    assert_eq!(manifest["qemu"]["page_size"], 4096);
    assert_eq!(manifest["native"]["host"], "devbig015");
    assert_eq!(manifest["native"]["page_size"], 65536);
    assert_eq!(manifest["native"]["counts_status"], "pinned");
    assert_eq!(manifest["x86_64_reference"]["listed"], 2680);
    assert_eq!(manifest["x86_64_reference"]["ignored"], 2);
    assert_eq!(manifest["x86_64_reference"]["deduplicated_listed"], 993);
    assert_eq!(manifest["x86_64_reference"]["deduplicated_ignored"], 2);
    assert_eq!(
        manifest["rust_toolchain"]["targets"],
        serde_json::json!(["aarch64-unknown-linux-gnu", "aarch64-unknown-linux-musl"])
    );
    for required in [
        "QEMU_CPU",
        "refusing to skip",
        "validate_inventory",
        "parse_logfile",
        "--require-pass",
        "--mode",
        "--allow-unpinned-native",
        "--prebuilt-target-dir",
        "load_artifacts",
        "run_x86_reference",
        "deduplicated_listed",
        "source_identity",
        "workspace_root",
        "target_root",
        "file_sha256",
        "sha256 mismatch",
        "runner host checkout is dirty",
        "source identity changed during the build",
        "producing_mode",
        "validate_name_lists",
        "--keep-going",
        "guest_executables",
        "changed during the run",
        "the producing run did not build",
        "totals_validated",
        "compile-blocked",
        "compile-refused-package",
    ] {
        assert!(
            AARCH64_COUNTS_RUNNER.contains(required),
            "aarch64 counting runner must contain {required}"
        );
    }

    let packages = manifest["packages"]
        .as_array()
        .expect("manifest must declare packages");
    let package_names: Vec<_> = packages
        .iter()
        .map(|package| package["name"].clone())
        .collect();
    assert_eq!(
        package_names,
        serde_json::json!([
            "reverie-liteinst",
            "reverie-liteinst-artifact",
            "reverie-liteinst-preload"
        ])
        .as_array()
        .unwrap()
        .clone()
    );

    let count = |targets: &[serde_json::Value], arch: &str, key: &str| {
        targets
            .iter()
            .map(|target| target[arch][key].as_u64().unwrap())
            .sum::<u64>()
    };
    let mut targets = Vec::new();
    let mut dispositions = std::collections::BTreeMap::<String, u64>::new();
    for package in packages {
        for target in package["targets"].as_array().unwrap() {
            *dispositions
                .entry(target["disposition"].as_str().unwrap().to_string())
                .or_default() += 1;
            if target["disposition"] == "qemu" {
                let native = &target["native"];
                assert_eq!(
                    native["listed"].as_u64().unwrap(),
                    native["passed"].as_u64().unwrap()
                        + native["failed"].as_u64().unwrap()
                        + native["ignored"].as_u64().unwrap(),
                    "{}:{} native counts must sum to listed",
                    package["name"],
                    target["name"]
                );
                assert_eq!(
                    native["failed_tests"].as_array().unwrap().len() as u64,
                    native["failed"].as_u64().unwrap()
                );
                let aarch64 = &target["aarch64"];
                assert_eq!(
                    aarch64["listed"].as_u64().unwrap(),
                    aarch64["passed"].as_u64().unwrap()
                        + aarch64["failed"].as_u64().unwrap()
                        + aarch64["ignored"].as_u64().unwrap(),
                    "{}:{} aarch64 counts must sum to listed",
                    package["name"],
                    target["name"]
                );
                assert_eq!(
                    aarch64["tests"].as_array().unwrap().len() as u64,
                    aarch64["listed"].as_u64().unwrap()
                );
                assert_eq!(
                    aarch64["failed_tests"].as_array().unwrap().len() as u64,
                    aarch64["failed"].as_u64().unwrap()
                );
            } else {
                assert!(
                    target["compile_signatures"]
                        .as_array()
                        .is_some_and(|v| !v.is_empty()),
                    "{}:{} non-qemu disposition needs a pinned signature",
                    package["name"],
                    target["name"]
                );
            }
            targets.push(target.clone());
        }
    }
    assert_eq!(targets.len(), 31);
    assert_eq!(dispositions["qemu"], 18);
    assert_eq!(dispositions["compile-blocked"], 10);
    assert_eq!(dispositions["compile-refused-feature"], 1);
    assert_eq!(dispositions["compile-refused-package"], 2);
    assert_eq!(count(&targets, "x86_64", "listed"), 2680);
    assert_eq!(count(&targets, "x86_64", "ignored"), 2);
    assert_eq!(count(&targets, "aarch64", "listed"), 161);
    assert_eq!(count(&targets, "aarch64", "passed"), 58);
    assert_eq!(count(&targets, "aarch64", "failed"), 103);
    assert_eq!(count(&targets, "aarch64", "ignored"), 0);
    let qemu_targets: Vec<_> = targets
        .iter()
        .filter(|target| target["disposition"] == "qemu")
        .cloned()
        .collect();
    assert_eq!(count(&qemu_targets, "native", "listed"), 161);
    assert_eq!(count(&qemu_targets, "native", "passed"), 59);
    assert_eq!(count(&qemu_targets, "native", "failed"), 102);
    assert_eq!(count(&qemu_targets, "native", "ignored"), 0);
}

const CI_WORKFLOW: &str = include_str!("../../.github/workflows/ci.yml");
const EXTENDED_WORKFLOW: &str = include_str!("../../.github/workflows/extended.yml");
const CORE_MANIFEST: &str = include_str!("../../reverie-liteinst/Cargo.toml");
const ALLOCATOR_TESTS: &str = include_str!("../../reverie-liteinst/tests/allocator_contract.rs");

/// The local workspace gate (validate.sh) and the Extended full workspace
/// test (extended.yml) require the allocator, and the self-hosted
/// host-dependent job (ci.yml) builds the same preload before its tests.
/// GitHub CI is supplemental: neither workflow gates a merge, so of these
/// only the local workspace gate is a gate.
#[test]
fn allocator_contract_is_required_by_local_gate_and_extended_workspace_test() {
    const REGISTERED_TARGET: &str = r#"[[test]]
name = "allocator_contract"
path = "tests/allocator_contract.rs"
required-features = ["allocator-fixture"]"#;
    assert!(CORE_MANIFEST.contains(REGISTERED_TARGET));
    assert!(!ALLOCATOR_TESTS.contains("#[ignore"));
    for name in [
        "standalone_private_allocator_matrix",
        "host_caller_keeps_its_96_mib_allocator",
        "system_roots_are_refused_before_all_three_installation_entries",
        "private_pointer_guard_has_exact_failure_and_fallback_outcomes",
        "bounded_controls_have_closed_stdin_and_fixture_input_stays_exact",
    ] {
        assert!(
            ALLOCATOR_TESTS.contains(&format!("#[test]\nfn {name}(")),
            "missing required allocator test {name}"
        );
    }
    assert_eq!(ALLOCATOR_TESTS.matches("#[test]").count(), 5);
    let build = VALIDATE_SCRIPT
        .find(
            "run_check \"Build workspace\" cargo build --workspace --features \"$STABLE_FEATURES\"",
        )
        .unwrap();
    let producer = VALIDATE_SCRIPT
        .find("run_check \"LiteInst allocator fixtures\" build_liteinst_allocator_fixtures")
        .unwrap();
    // The counted runner accepts only a command that starts with `cargo
    // test`, so the fixture paths reach this step through the environment:
    // exported immediately before it and un-exported immediately after.
    let export = VALIDATE_SCRIPT
        .find("export REVERIE_LITEINST_PRELOAD ")
        .unwrap();
    let tests = VALIDATE_SCRIPT
        .find(
            "run_test_check \"Test regular workspace cases\" cargo test --workspace --features \"$STABLE_FEATURES\"",
        )
        .unwrap();
    let unexport = VALIDATE_SCRIPT
        .find("export -n REVERIE_LITEINST_PRELOAD ")
        .unwrap();
    let docs = VALIDATE_SCRIPT
        .find("run_test_check \"Documentation tests\"")
        .unwrap();
    assert!(build < producer && producer < export && export < tests);
    assert!(tests < unexport && unexport < docs);
    let exported = &VALIDATE_SCRIPT[export..tests];
    let test_command = &VALIDATE_SCRIPT[tests..unexport];
    let unexported = &VALIDATE_SCRIPT[unexport..docs];
    assert!(!test_command.contains(" env "));
    assert!(test_command.contains("\"${REGULAR_TEST_SKIP_ARGS[@]}\""));
    for input in [
        "REVERIE_LITEINST_PRELOAD",
        "REVERIE_LITEINST_TEST_RUNTIME_MANIFEST",
        "REVERIE_LITEINST_ALLOCATOR_GUEST",
        "REVERIE_LITEINST_ALLOCATOR_GUEST_MANIFEST",
    ] {
        assert!(
            exported.contains(input),
            "{input} is not exported for the step"
        );
        assert!(
            unexported.contains(input),
            "{input} stays exported after the step"
        );
    }
    assert!(
        VALIDATE_SCRIPT
            .contains("build-liteinst-test-runtime.rs\" --for-ci \"$generation\" || return")
    );
    assert!(EXTENDED_WORKFLOW.contains("cargo test --workspace --exclude reverie-kvm --exclude reverie-kvm-core --exclude reverie-linuxemu --exclude reverie-inguest --features \"${STABLE_FEATURES_REGULAR}\" --no-fail-fast --"));
    // The hardware job runs every package but LiteInst's, whose tests run in
    // the hosted `liteinst` job.
    assert!(CI_WORKFLOW.contains(
        "--exclude liteinst-launch --exclude liteinst-jit \\\n          --features \"${feats}\" -- --test-threads=1"
    ));
    assert!(CI_WORKFLOW.contains("\n  liteinst:\n"));
    for (file, workflow, job) in [
        ("extended.yml", EXTENDED_WORKFLOW, "regular"),
        ("ci.yml", CI_WORKFLOW, "hardware"),
    ] {
        let start = workflow
            .find(&format!("\n  {job}:\n"))
            .unwrap_or_else(|| panic!("{file} has no {job} job"));
        let section = &workflow[start..];
        let producer = section
            .find("scripts/build-liteinst-test-runtime.rs --for-ci \"$generation\"")
            .unwrap();
        let tests = section.find("cargo test --workspace").unwrap();
        assert!(
            producer < tests,
            "{file} job {job} must qualify the actual preload before all-feature tests"
        );
        assert!(
            section[..tests].contains("cat \"$generation/bundle/github.env\" >> \"$GITHUB_ENV\"")
        );
    }
}

/// The packages the self-hosted hardware job excludes (its `--exclude` words)
/// that no package group of the hosted `liteinst` job names with `-p`.
fn liteinst_packages_left_untested(workflow: &str) -> Vec<String> {
    // A job's lines: from its key to the next two-space-indented key.
    let section = |job: &str| {
        let start = workflow
            .find(&format!("\n  {job}:\n"))
            .unwrap_or_else(|| panic!("ci.yml has no {job} job"));
        workflow[start + 1..]
            .lines()
            .enumerate()
            .take_while(|(i, line)| {
                *i == 0
                    || !(line.starts_with("  ")
                        && !line.starts_with("   ")
                        && !line.starts_with("  #")
                        && line.ends_with(':'))
            })
            .map(|(_, line)| format!("{line}\n"))
            .collect::<String>()
    };
    let hardware = section("hardware");
    let excluded: Vec<&str> = hardware
        .split_whitespace()
        .collect::<Vec<_>>()
        .windows(2)
        .filter(|pair| pair[0] == "--exclude")
        .map(|pair| pair[1])
        .collect();
    let liteinst = section("liteinst");
    let named: Vec<&str> = liteinst
        .lines()
        .filter_map(|line| line.trim().strip_prefix("packages: "))
        .flat_map(|packages| {
            let words: Vec<&str> = packages.trim_matches('"').split_whitespace().collect();
            words
                .chunks(2)
                .filter(|pair| pair.len() == 2 && pair[0] == "-p")
                .map(|pair| pair[1])
                .collect::<Vec<_>>()
        })
        .collect();
    excluded
        .iter()
        .filter(|package| package.starts_with("liteinst") && !named.contains(package))
        .map(|package| package.to_string())
        .collect()
}

#[test]
fn hosted_liteinst_job_names_every_package_the_hardware_job_excludes() {
    let missing = liteinst_packages_left_untested(CI_WORKFLOW);
    assert!(
        missing.is_empty(),
        "the hardware job excludes {missing:?}, but no group of the hosted liteinst job names them"
    );
    for package in [
        "liteinst",
        "liteinst-x86",
        "liteinst-aarch64",
        "liteinst-aarch64-patch",
        "liteinst-artifact",
        "liteinst-admission",
        "liteinst-inprocess",
        "liteinst-launch",
        "liteinst-jit",
    ] {
        assert!(
            CI_WORKFLOW.contains(&format!("--exclude {package} ")),
            "the hardware job does not exclude {package}"
        );
    }
    // Negative case: a matrix that drops one package names it.
    let dropped = CI_WORKFLOW.replace(" -p liteinst-admission", "");
    assert_ne!(dropped, CI_WORKFLOW);
    assert_eq!(
        liteinst_packages_left_untested(&dropped),
        vec!["liteinst-admission".to_string()]
    );
}

/// Every `--skip` entry in the array `opening` starts, as its name and
/// the trailing comment that must carry its bead and date, plus every
/// line this reading can't accept. A name may hold only the characters a
/// Rust test path can contain, because Bash expands anything else after
/// the checker has read it: a brace form or a variable would become
/// extra skips that no list here names.
fn named_skips<'a>(script: &'a str, opening: &str) -> (Vec<(&'a str, &'a str)>, Vec<String>) {
    let mut lines = script.lines();
    for line in &mut lines {
        if line.trim() == opening {
            break;
        }
    }
    let mut skips = Vec::new();
    let mut problems = Vec::new();
    for line in lines {
        let line = line.trim();
        if line == ")" {
            return (skips, problems);
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(rest) = line.strip_prefix("--skip ") else {
            problems.push(format!("unreadable skip-list line: {line}"));
            continue;
        };
        let (name, comment) = rest.split_once(" # ").unwrap_or((rest, ""));
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ':' | '.' | '-'))
        {
            problems.push(format!("skip name isn't a Rust test path: {line}"));
            continue;
        }
        skips.push((name, comment));
    }
    problems.push(format!("{opening} never closes"));
    (skips, problems)
}

/// The skip-list problems in `script`: lines the reading can't accept,
/// entries whose comment isn't exactly a bead and a date in shape, and
/// names that appear more than once. The bead and date are shape-checked
/// only, since this test can't ask the tracker whether either is real.
fn skip_list_problems(script: &str, opening: &str) -> Vec<String> {
    let (skips, mut problems) = named_skips(script, opening);
    let mut seen = std::collections::BTreeSet::new();
    for (name, comment) in skips {
        let words: Vec<&str> = comment.split_whitespace().collect();
        let bead = words.first().is_some_and(|word| {
            word.strip_prefix("dh-").is_some_and(|id| {
                !id.is_empty()
                    && id
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            })
        });
        let date = words.get(1).is_some_and(|word| {
            word.len() == 10
                && word.bytes().enumerate().all(|(i, b)| {
                    if i == 4 || i == 7 {
                        b == b'-'
                    } else {
                        b.is_ascii_digit()
                    }
                })
        });
        if words.len() != 2 || !bead || !date {
            problems.push(format!(
                "{name} needs a bead and a date, as ` # dh-... YYYY-MM-DD`"
            ));
        }
        if !seen.insert(name) {
            problems.push(format!("{name} appears more than once"));
        }
    }
    problems
}

#[test]
fn named_skips_carry_a_bead_and_a_date_and_the_names_stay_pinned() {
    // A test skipped by name goes red nowhere. The LiteInst runtime cases
    // sat in this list for two months after their producer started working
    // again, and a real brk defect sat with them, because nothing made the
    // list's size or its reasons visible in review.
    // Exact names, not a count: one entry widened to `tests` would keep
    // any count while skipping most of the workspace. These are skip
    // patterns, since `--skip` matches substrings and the 17 namespace
    // patterns expand to 20 cases.
    const PINNED_SKIPS: [&str; 18] = [
        "container::tests::bind_to_low_port",
        "container::tests::pin_affinity_to_all_cores",
        "tests::domainname",
        "tests::hostname",
        "tests::local_networking_loopback_flags",
        "tests::local_networking_ping",
        "tests::local_networking_there_can_be_only_one",
        "tests::mount_and_move_tmpfs",
        "tests::mount_bind",
        "tests::mount_devpts_basic",
        "tests::mount_devpts_isolated",
        "tests::mount_proc",
        "tests::mount_tmpfs",
        "tests::pid_namespace",
        "tests::port_isolation",
        "tests::seccomp_notify",
        "tests::uid_namespace",
        "native_mapping_boundaries_preserve_guards_break_abi_and_fork_owner",
    ];
    for (script, opening) in [
        (VALIDATE_SCRIPT, "readonly -a REGULAR_TEST_SKIP_ARGS=("),
        (PERCRATE_SCRIPT, "SKIP_ARGS=("),
    ] {
        let problems = skip_list_problems(script, opening);
        assert!(problems.is_empty(), "skip list: {problems:?}");
        let names: Vec<&str> = named_skips(script, opening)
            .0
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        assert_eq!(
            names, PINNED_SKIPS,
            "the named skips changed: a diff that grows or widens them \
             must move this pin too, so the change is visible in review"
        );
    }
    // Both LiteInst nodes consume the producer's fixture, which is what
    // lets their runtime cases run instead of sitting in the skip list.
    let dag: serde_json::Value =
        serde_json::from_str(VALIDATE_DAG).expect("validate DAG must be valid JSON");
    for job in ["liteinst_a", "liteinst_b"] {
        let step = dag["steps"]
            .as_array()
            .unwrap()
            .iter()
            .find(|step| step["group"] == "test" && step["job"] == job)
            .unwrap_or_else(|| panic!("expected one test.{job} node"));
        assert!(
            step["cmd"]
                .as_str()
                .unwrap()
                .starts_with("source target/validate/liteinst-fixtures/bundle/fixture.env && "),
            "test.{job} must source the producer's fixture"
        );
        assert!(
            step["deps"]
                .as_array()
                .unwrap()
                .iter()
                .any(|dep| dep == "fixtures.liteinst"),
            "test.{job} must wait for the fixture producer"
        );
    }
    // Negative cases: each mutation names its problem.
    let bare = VALIDATE_SCRIPT.replace(
        "--skip tests::hostname # dh-5uk2nh 2026-07-25",
        "--skip tests::hostname",
    );
    assert_ne!(bare, VALIDATE_SCRIPT);
    assert_eq!(
        skip_list_problems(&bare, "readonly -a REGULAR_TEST_SKIP_ARGS=(").len(),
        1
    );
    let grown = VALIDATE_SCRIPT.replace(
        "--skip tests::hostname # dh-5uk2nh 2026-07-25",
        "--skip tests::hostname # dh-5uk2nh 2026-07-25\n    --skip tests::sneaky # dh-5uk2nh 2027-01-01",
    );
    assert_eq!(
        named_skips(&grown, "readonly -a REGULAR_TEST_SKIP_ARGS=(")
            .0
            .len(),
        PINNED_SKIPS.len() + 1
    );
    let swapped = VALIDATE_SCRIPT.replace(
        "--skip tests::hostname",
        "--skip compatibility_tool_emits_stable_events",
    );
    assert_ne!(
        named_skips(&swapped, "readonly -a REGULAR_TEST_SKIP_ARGS=(")
            .0
            .into_iter()
            .map(|(name, _)| name)
            .collect::<Vec<_>>(),
        PINNED_SKIPS
    );
    let widened = VALIDATE_SCRIPT.replace("--skip tests::hostname", "--skip tests::");
    assert_ne!(
        named_skips(&widened, "readonly -a REGULAR_TEST_SKIP_ARGS=(")
            .0
            .into_iter()
            .map(|(name, _)| name)
            .collect::<Vec<_>>(),
        PINNED_SKIPS
    );
    let hidden = VALIDATE_SCRIPT.replace(
        "--skip tests::hostname # dh-5uk2nh 2026-07-25",
        "\"--skip=tests::hostname\"",
    );
    assert_eq!(
        skip_list_problems(&hidden, "readonly -a REGULAR_TEST_SKIP_ARGS=(").len(),
        1
    );
    for expansion in [
        "--skip {tests::hostname,--skip,tests::sneaky} # dh-5uk2nh 2026-07-25",
        "--skip ${EXTRA_SKIPS} # dh-5uk2nh 2026-07-25",
        "--skip $(echo tests::hostname) # dh-5uk2nh 2026-07-25",
    ] {
        let planted =
            VALIDATE_SCRIPT.replace("--skip tests::hostname # dh-5uk2nh 2026-07-25", expansion);
        assert_ne!(planted, VALIDATE_SCRIPT);
        assert_eq!(
            skip_list_problems(&planted, "readonly -a REGULAR_TEST_SKIP_ARGS=(").len(),
            1,
            "shell expansion must be refused: {expansion}"
        );
    }
}
