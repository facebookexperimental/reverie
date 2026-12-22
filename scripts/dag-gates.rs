#!/usr/bin/env -S rust-script --force
//! Copyright (c) Meta Platforms, Inc. and affiliates.
//! All rights reserved.
//!
//! This source code is licensed under the BSD-style license found in the
//! LICENSE file in the root directory of this source tree.
//!
//! Join the validation DAG definition with dagrun's per-step profile
//! CSVs and print one ledger gate row per node, in DAG order:
//!
//!   <gate name>\t<exit status>\t<whole seconds>\t<counts file or ->
//!
//! validate.sh ingests these rows with the same refusal rules as its
//! serial counted checks (a passing node with missing or inconsistent
//! counts evidence is refused). The counts file and its kind come from
//! the node's own command, never from its group: a test node that runs
//! no counted producer, or whose producer writes a different file than
//! the convention names (target/validate/counts-test-<job>.json, and
//! counts-doc.json for test.doc), is refused here rather than lending
//! the summary evidence nobody produced.
//!
//! ```cargo
//! [dependencies]
//! serde_json = "1"
//! ```

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

const HELP: &str = "Usage: dag-gates.rs [--since ISO8601_UTC] VALIDATE_JSON PERF_DIR\n\
\n\
Print one tab-separated ledger gate row per DAG step (latest dagrun\n\
run in PERF_DIR): gate name, exit status, whole seconds, counts file.\n\
With --since, only profile rows timestamped at or after that instant\n\
are gate evidence, so an append-only perf store can never lend a\n\
previous run's rows to a run that wrote none. A step the run skipped\n\
(failed dependency) or never launched is reported with status 3 so\n\
the gate is recorded, never dropped.\n\
\n\
Options:\n\
  --since T   only consider profile rows at or after UTC instant T\n\
  --self-test check the counted-command grammar against planted escapes\n\
  -h, --help  Show this help";

struct StepRow {
    status: i64,
    seconds: u64,
}

fn csv_field<'a>(row: &[&'a str], header: &BTreeMap<&str, usize>, name: &str) -> Option<&'a str> {
    header.get(name).and_then(|index| row.get(*index)).copied()
}

fn read_profiles(
    perf_dir: &Path,
    since: Option<&str>,
) -> Result<BTreeMap<String, StepRow>, String> {
    let mut files = Vec::new();
    let entries = fs::read_dir(perf_dir).map_err(|error| {
        format!(
            "cannot read dagrun perf dir {}: {error}",
            perf_dir.display()
        )
    })?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.starts_with("step_profiles_") && name.ends_with(".csv") {
            files.push(entry.path());
        }
    }
    if files.is_empty() {
        return Err(format!(
            "no step_profiles_*.csv in {}; the dagrun run left no gate evidence",
            perf_dir.display()
        ));
    }
    files.sort();
    // Rows from the latest run only: the run_id of the final row wins.
    let mut latest_run = String::new();
    let mut by_run: BTreeMap<String, BTreeMap<String, StepRow>> = BTreeMap::new();
    for file in &files {
        let text = fs::read_to_string(file)
            .map_err(|error| format!("cannot read {}: {error}", file.display()))?;
        let mut lines = text.lines();
        let Some(header_line) = lines.next() else {
            continue;
        };
        let header: BTreeMap<&str, usize> = header_line
            .split(',')
            .enumerate()
            .map(|(index, name)| (name, index))
            .collect();
        for name in [
            "timestamp",
            "step",
            "elapsed_s",
            "returncode",
            "ok",
            "run_id",
        ] {
            if !header.contains_key(name) {
                return Err(format!(
                    "{} header has no {name} column; dagrun profile schema drifted",
                    file.display()
                ));
            }
        }
        for line in lines {
            if line.trim().is_empty() {
                continue;
            }
            let row: Vec<&str> = line.split(',').collect();
            // The perf store is append-only (dagrun learns widths and
            // memory caps from it), so a run that wrote no new profiles
            // must never ingest an older run's rows as its gate
            // evidence: callers pass the validation start instant and
            // only rows at or after it are considered. Timestamps are
            // UTC ISO-8601 in both places, so string order is time order.
            if let Some(since) = since {
                let Some(timestamp) = csv_field(&row, &header, "timestamp") else {
                    return Err(format!("{} has a row without a timestamp", file.display()));
                };
                if timestamp < since {
                    continue;
                }
            }
            let (Some(step), Some(elapsed), Some(returncode), Some(ok), Some(run_id)) = (
                csv_field(&row, &header, "step"),
                csv_field(&row, &header, "elapsed_s"),
                csv_field(&row, &header, "returncode"),
                csv_field(&row, &header, "ok"),
                csv_field(&row, &header, "run_id"),
            ) else {
                return Err(format!("{} has a malformed profile row", file.display()));
            };
            let seconds = elapsed
                .parse::<f64>()
                .map(|value| value.round() as u64)
                .map_err(|_| format!("{} has a non-numeric elapsed_s", file.display()))?;
            let returncode: i64 = returncode
                .parse()
                .map_err(|_| format!("{} has a non-numeric returncode", file.display()))?;
            let status = if ok == "true" && returncode == 0 {
                0
            } else if returncode != 0 {
                returncode
            } else {
                1
            };
            latest_run = run_id.to_string();
            by_run
                .entry(run_id.to_string())
                .or_default()
                .insert(step.to_string(), StepRow { status, seconds });
        }
    }
    by_run.remove(&latest_run).ok_or_else(|| match since {
        Some(since) => format!(
            "dagrun perf CSVs contain no step rows at or after {since}; \
                 the run left no gate evidence"
        ),
        None => "dagrun perf CSVs contain no step rows".to_string(),
    })
}

/// The counted-command contract, exact rather than scanned. A test
/// node's command is one of the preparation prefixes below followed by
/// one producer invocation whose tokens match its mode's shape word
/// for word. Anything else is refused: there is no shell left to
/// interpret, so a newline, a bare `&`, a redirection, a substitution
/// or a stray Cargo flag has nowhere to hide. A node that needs a new
/// preparation step extends this list deliberately.
const PREPARATION_PREFIXES: &[&str] = &[
    "",
    "source scripts/stable-features.sh && ",
    "source target/validate/liteinst-fixtures/bundle/fixture.env && ",
    ". scripts/stable-features.sh && feats=\"\"; for f in $STABLE_FEATURES; do case $f in reverie-inguest/*) feats=\"$feats $f\";; esac; done; cargo build -p reverie-inguest --features \"$feats\" && ",
];

#[derive(Debug, PartialEq)]
enum Token {
    Word(String),
    Quoted(String),
}

/// Lex one producer invocation: bare words from a plain alphabet and
/// double-quoted values, separated by single spaces. Every shell
/// metacharacter outside quotes, and every escape, backtick or
/// substitution inside them, is a refusal.
fn lex_tokens(text: &str) -> Result<Vec<Token>, String> {
    let mut tokens = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        if let Some(quoted) = rest.strip_prefix('"') {
            let end = quoted
                .find('"')
                .ok_or_else(|| "unterminated quoted value".to_string())?;
            let (value, after) = quoted.split_at(end);
            if value.contains(['\\', '`', '\n', '\t'])
                || value.contains("$(")
                || value.contains("${")
            {
                return Err(format!("quoted value {value:?} carries shell substitution"));
            }
            // The only expansions a counted command may use.
            let mut scrubbed = value.to_string();
            for allowed in ["$STABLE_FEATURES", "$REVERIE_NEXTEST_SKIP_FILTER"] {
                scrubbed = scrubbed.replacen(allowed, "", 1);
            }
            if scrubbed.contains('$') {
                return Err(format!("quoted value {value:?} expands an unnamed variable"));
            }
            tokens.push(Token::Quoted(value.to_string()));
            rest = &after[1..];
        } else {
            let end = rest.find(' ').unwrap_or(rest.len());
            let (word, after) = rest.split_at(end);
            if word.is_empty()
                || !word
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "_./=:+,-".contains(c))
            {
                return Err(format!("{word:?} is not a plain command word"));
            }
            tokens.push(Token::Word(word.to_string()));
            rest = after;
        }
        if rest.is_empty() {
            break;
        }
        rest = rest
            .strip_prefix(' ')
            .filter(|after| !after.is_empty() && !after.starts_with(' '))
            .ok_or_else(|| "tokens must be separated by single spaces".to_string())?;
    }
    Ok(tokens)
}

fn word(text: &str) -> Token {
    Token::Word(text.to_string())
}

/// Parse and check one test node's command. Returns the evidence kind
/// and, for harness-free nodes, the oracle names in command order.
fn counted_command(key: &str, job: &str, cmd: &str) -> Result<(&'static str, String), String> {
    let refuse = |why: String| Err(format!("test node {key} {why}: {cmd}"));
    let Some(tail) = PREPARATION_PREFIXES
        .iter()
        .filter_map(|prefix| cmd.strip_prefix(prefix))
        .find(|tail| tail.starts_with("./scripts/libtest-counts.rs "))
    else {
        return refuse("doesn't start with an allowed preparation and the counted producer".into());
    };
    let tokens = lex_tokens(tail).map_err(|why| format!("test node {key} {why}: {cmd}"))?;
    let expected_output = if job == "doc" {
        "target/validate/counts-doc.json".to_string()
    } else {
        format!("target/validate/counts-test-{job}.json")
    };
    let mode = match tokens.get(1) {
        Some(Token::Word(mode)) => mode.as_str(),
        _ => return refuse("names no counted mode".into()),
    };
    let head = vec![
        word("./scripts/libtest-counts.rs"),
        word(mode),
        word(&expected_output),
        word("--"),
    ];
    if tokens.len() < head.len() || tokens[..head.len()] != head[..] {
        return refuse(format!(
            "must invoke {mode} writing exactly {expected_output}"
        ));
    }
    let rest = &tokens[head.len()..];
    match mode {
        "run-nextest" => {
            let shape = [
                word("cargo"), word("nextest"), word("run"),
                word("--binaries-metadata"),
                word("target/validate/binaries-metadata.json"),
                word("-E"),
            ];
            let [prefix @ .., Token::Quoted(filter)] = rest else {
                return refuse("must be cargo nextest run over the shared binaries with one -E filter".into());
            };
            if prefix != shape
                || !filter.ends_with(" & $REVERIE_NEXTEST_SKIP_FILTER")
                || filter.len() <= " & $REVERIE_NEXTEST_SKIP_FILTER".len()
                || !filter.chars().all(|c| {
                    c.is_ascii_alphanumeric() || " ()|&=-/._$".contains(c)
                })
            {
                return refuse("has a nextest command or filter outside the exact shape".into());
            }
            Ok(("nextest", "-".to_string()))
        }
        "run-harness-free" => {
            let shape = vec![
                word("cargo"), word("test"), word("--workspace"),
                word("--features"), Token::Quoted("$STABLE_FEATURES".into()),
            ];
            if rest.len() <= shape.len() || rest[..shape.len()] != shape[..] {
                return refuse("must be cargo test --workspace with the stable features and named oracles".into());
            }
            let mut names = Vec::new();
            for pair in rest[shape.len()..].chunks(2) {
                match pair {
                    [Token::Word(flag), Token::Word(name)]
                        if flag == "--test"
                            && !name.is_empty()
                            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') =>
                    {
                        names.push(name.clone())
                    }
                    _ => return refuse("names its oracles outside --test NAME pairs".into()),
                }
            }
            Ok(("harness-free", names.join(",")))
        }
        "run" if job == "doc" => {
            let shape = vec![
                word("cargo"), word("test"), word("--workspace"), word("--doc"),
                word("--features"), Token::Quoted("$STABLE_FEATURES".into()),
            ];
            if rest != shape {
                return refuse("must be exactly the workspace doctest command".into());
            }
            Ok(("libtest", "-".to_string()))
        }
        other => refuse(format!("runs counted mode {other:?}, which produces no evidence validate.sh can ingest for it")),
    }
}

fn self_test() -> Result<(), String> {
    let nextest = "./scripts/libtest-counts.rs run-nextest target/validate/counts-test-kvm.json -- cargo nextest run --binaries-metadata target/validate/binaries-metadata.json -E \"(package(reverie-kvm)) & $REVERIE_NEXTEST_SKIP_FILTER\"";
    let harness = "source scripts/stable-features.sh && ./scripts/libtest-counts.rs run-harness-free target/validate/counts-test-liteinst_harness_free.json -- cargo test --workspace --features \"$STABLE_FEATURES\" --test precontext_native --test exec_backing_cleanup";
    counted_command("test.kvm", "kvm", nextest)?;
    let (_, names) = counted_command("test.liteinst_harness_free", "liteinst_harness_free", harness)?;
    if names != "precontext_native,exec_backing_cleanup" {
        return Err(format!("self-test oracle names {names:?}"));
    }
    // One planted escape per shell or Cargo door the old scan left open.
    let mut planted: Vec<String> = [
        "\ntrue", " &", " > /dev/null", " 2>/dev/null", " $(true)", " `true`",
        " || true", " ; true", " | cat", " --config build.rustc=evil", " -Z unstable-options",
        " --test third extra", " --no-fail-fast", "'--test' x",
    ]
    .iter()
    .map(|suffix| format!("{harness}{suffix}"))
    .collect();
    planted.extend([
        harness.replace("--workspace", "--workspace --config x=1"),
        harness.replace("\"$STABLE_FEATURES\"", "\"$STABLE_FEATURES $(true)\""),
        harness.replace("\"$STABLE_FEATURES\"", "\"${STABLE_FEATURES}\""),
        harness.replace("source scripts", "cargo() { true; }; source scripts"),
        harness.replace("--test precontext_native", "--test=precontext_native"),
        format!("{nextest} --no-fail-fast"),
        nextest.replace("$REVERIE_NEXTEST_SKIP_FILTER", "$OTHER"),
        nextest.replace("counts-test-kvm", "counts-test-core"),
        nextest.replace("-E", "--config x=1 -E"),
        "cargo test --workspace".to_string(),
    ]);
    for cmd in &planted {
        let job = if cmd.contains("kvm") { "kvm" } else { "liteinst_harness_free" };
        if counted_command("test.planted", job, cmd).is_ok() {
            return Err(format!("self-test accepted planted command {cmd:?}"));
        }
    }
    println!("PASS: counted commands match an exact grammar and refuse shell escapes");
    Ok(())
}

fn run(dag_path: &Path, perf_dir: &Path, since: Option<&str>) -> Result<(), String> {
    let text = fs::read_to_string(dag_path)
        .map_err(|error| format!("cannot read {}: {error}", dag_path.display()))?;
    let dag: serde_json::Value = serde_json::from_str(&text)
        .map_err(|error| format!("cannot parse {}: {error}", dag_path.display()))?;
    let steps = dag
        .get("steps")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| format!("{} has no steps array", dag_path.display()))?;
    let profiles = read_profiles(perf_dir, since)?;
    for step in steps {
        let group = step.get("group").and_then(serde_json::Value::as_str);
        let job = step.get("job").and_then(serde_json::Value::as_str);
        let desc = step.get("desc").and_then(serde_json::Value::as_str);
        let (Some(group), Some(job), Some(desc)) = (group, job, desc) else {
            return Err(format!(
                "{} has a step without group/job/desc",
                dag_path.display()
            ));
        };
        let key = format!("{group}.{job}");
        let (counts, kind, expected) = if group == "test" {
            let expected = if job == "doc" {
                "target/validate/counts-doc.json".to_string()
            } else {
                format!("target/validate/counts-test-{job}.json")
            };
            let cmd = step
                .get("cmd")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| format!("test node {key} has no cmd"))?;
            let (kind, names) = counted_command(&key, job, cmd)?;
            (expected, kind, names)
        } else {
            ("-".to_string(), "-", "-".to_string())
        };
        match profiles.get(&key) {
            Some(row) => println!("{desc}\t{}\t{}\t{counts}\t{kind}\t{expected}", row.status, row.seconds),
            None => println!("{desc}\t3\t0\t{counts}\t{kind}\t{expected}"),
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let result = match args.as_slice() {
        [flag] if flag == "--self-test" => self_test(),
        [flag] if flag == "-h" || flag == "--help" => {
            println!("{HELP}");
            return ExitCode::SUCCESS;
        }
        [dag, perf] => run(Path::new(dag), Path::new(perf), None),
        [flag, since, dag, perf] if flag == "--since" => {
            run(Path::new(dag), Path::new(perf), Some(since))
        }
        [dag, perf, flag, since] if flag == "--since" => {
            run(Path::new(dag), Path::new(perf), Some(since))
        }
        [since_arg, dag, perf] if since_arg.starts_with("--since=") => {
            let Some(since) = since_arg.strip_prefix("--since=") else {
                unreachable!("checked prefix above")
            };
            if since.is_empty() {
                Err("--since requires a UTC instant".to_string())
            } else {
                run(Path::new(dag), Path::new(perf), Some(since))
            }
        }
        _ => Err("expected [--since ISO8601_UTC] VALIDATE_JSON PERF_DIR".to_string()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("dag-gates: {error}\n{HELP}");
            ExitCode::from(2)
        }
    }
}
