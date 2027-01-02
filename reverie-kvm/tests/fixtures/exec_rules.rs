/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! What a program keeps and loses over an exec, as one contract for every
//! backend: a guest under a backend gets the answers that Linux gives.
//!
//! The guest (`exec_rules.c`) writes one answer per rule. It covers the errno
//! of 34 execs that fail, and the state that each of them changed, which must
//! be none. It covers the same state in the new image
//! after an exec that succeeds, and after one by a thread that isn't the
//! first. The expected answers are not written down here. They come from a
//! native run of the same guest on the same host.
//!
//! Each backend's test includes this file by path, runs the guest its own way
//! and lists its known gaps. A gap names the answer the backend gives today,
//! so the test fails when a rule breaks and also when a gap closes.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::OnceLock;

use reverie::Error;
use reverie::Guest;
use reverie::Subscription;
use reverie::Tool;
use reverie::syscalls::Syscall;

/// The guest's exit code when it came to its end.
const DONE: i32 = 14;

/// What the tool does with the guest's calls.
#[derive(Clone, Copy, Debug)]
pub enum Mode {
    /// It subscribes to none.
    Nothing,
    /// It injects each one.
    Inject,
    /// It tail-injects each one, as the default handler does.
    Tail,
}

impl Mode {
    pub const ALL: [Mode; 3] = [Mode::Nothing, Mode::Inject, Mode::Tail];
}

/// Set in the tool's configuration beside the mode: the tool takes all of its
/// memory for itself but [`MEMORY_LEFT`].
pub const FULL_MEMORY: u8 = 0x80;
/// Enough for the runtime, and for every exec of the guest whose environment
/// has fewer pointers than this has bytes / 8.
const MEMORY_LEFT: usize = 384 << 10;

/// The mode in a configuration.
fn mode(config: u8) -> Mode {
    Mode::ALL[usize::from(config & !FULL_MEMORY)]
}

#[derive(Debug, Default)]
pub struct Modes;

#[reverie::global_tool]
impl reverie::GlobalTool for Modes {
    type Request = ();
    type Response = ();
    /// The index of a mode in `Mode::ALL`, and [`FULL_MEMORY`].
    type Config = u8;

    async fn receive_rpc(&self, _from: reverie::Pid, _message: ()) {}
}

#[derive(Debug, Default)]
pub struct ExecTool {
    /// The memory that [`FULL_MEMORY`] takes, at the first event.
    taken: OnceLock<Vec<Vec<u8>>>,
}

/// All of the tool's memory but [`MEMORY_LEFT`].
fn take_memory() -> Vec<Vec<u8>> {
    const PIECE: usize = 32 << 10;
    let mut taken = Vec::new();
    loop {
        let mut piece = Vec::new();
        if piece.try_reserve_exact(PIECE).is_err() {
            break;
        }
        taken.push(piece);
        assert!(
            taken.len() < (1 << 30) / PIECE,
            "the tool's memory has no end"
        );
    }
    taken.truncate(taken.len() - MEMORY_LEFT / PIECE);
    taken
}

#[reverie::tool]
impl Tool for ExecTool {
    type GlobalState = Modes;
    type ThreadState = ();

    fn subscriptions(config: &u8) -> Subscription {
        match mode(*config) {
            Mode::Nothing => Subscription::none(),
            Mode::Inject | Mode::Tail => Subscription::all_syscalls(),
        }
    }

    async fn handle_syscall_event<G: Guest<Self>>(
        &self,
        guest: &mut G,
        syscall: Syscall,
    ) -> Result<i64, Error> {
        if guest.config() & FULL_MEMORY != 0 {
            self.taken.get_or_init(take_memory);
        }
        match mode(*guest.config()) {
            Mode::Inject => Ok(guest.inject(syscall).await?),
            Mode::Nothing | Mode::Tail => guest.tail_inject(syscall).await,
        }
    }
}

/// The guest's answers, by rule.
type Answers = BTreeMap<String, String>;

/// A rule on which a backend differs from Linux today.
#[derive(Clone, Copy, Debug)]
pub struct Gap {
    pub rule: &'static str,
    /// What the guest gets instead of Linux's answer.
    pub answer: &'static str,
    /// Why, for the reader of a failure.
    #[expect(dead_code, reason = "shown by Debug")]
    pub why: &'static str,
}

/// What starts the guest.
#[derive(Clone, Copy, Debug)]
#[allow(dead_code, reason = "each backend's test uses one")]
pub enum Start {
    /// Linux: the guest is static.
    Kernel,
    /// The system's loader, as an in-guest backend needs to load its runtime.
    Loader,
}

/// The guest and the files that its failing execs name, in a directory that
/// is removed on drop.
pub struct Programs {
    directory: PathBuf,
    linux: Answers,
}

impl Programs {
    /// Builds them and runs the guest natively. `backend` keeps the directories
    /// of two backends' tests apart.
    pub fn new(backend: &str, start: Start) -> Self {
        let name = format!("reverie-exec-rules-{backend}-{}", std::process::id());
        let directory = std::env::temp_dir().join(name);
        std::fs::create_dir(&directory).unwrap();
        // The guest compares its working directory with this name.
        let directory = directory.canonicalize().unwrap();
        let mut programs = Self {
            directory,
            linux: Answers::new(),
        };
        programs.build(start);
        let native = std::process::Command::new(programs.guest())
            .args(&programs.arguments()[1..])
            .env_clear()
            .output()
            .unwrap();
        programs.linux = answers("Linux", native.status.code(), &native.stdout);
        // The state exists, so that a rule can't pass on its absence.
        for (rule, answer) in &programs.linux {
            assert!(
                !rule.starts_with("set-up-") || answer == "0",
                "Linux: {rule} {answer}"
            );
        }
        programs
    }

    fn build(&self, start: Start) {
        let at = |name: &str| self.directory.join(name);
        let source = at("exec_rules.c");
        std::fs::write(&source, include_str!("exec_rules.c")).unwrap();
        let compile = |name: &str, kind: &[&str]| {
            let output = std::process::Command::new("cc")
                .args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"])
                // There is no libc to call for what the compiler makes of a loop.
                .args(["-ffreestanding", "-fno-tree-loop-distribute-patterns"])
                .args(["-fno-stack-protector", "-nostdlib", "-Wl,--build-id=none"])
                .args(kind)
                .arg(&source)
                .arg("-o")
                .arg(at(name))
                .output()
                .expect("run cc");
            let errors = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "cc for {name}: {errors}");
        };
        let kind = match start {
            Start::Kernel => ["-static", "-no-pie"],
            Start::Loader => ["-fPIE", "-pie"],
        };
        compile("exec_rules_guest", &kind);
        let loader = format!("-Wl,--dynamic-linker={}", at("missing").display());
        compile("lost-loader", &["-fPIE", "-pie", &loader]);
        let loader = format!("-Wl,--dynamic-linker={}", at("forbidden").display());
        compile("forbidden-loader", &["-fPIE", "-pie", &loader]);

        let write = |name: &str, mode: u32, bytes: &[u8]| {
            std::fs::write(at(name), bytes).unwrap();
            std::fs::set_permissions(at(name), std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let image = std::fs::read(self.guest()).unwrap();
        let mut no_machine = image.clone();
        no_machine[18] = 0;
        write("data", 0o644, b"data-data\n");
        write("forbidden", 0o644, &image);
        write("text", 0o755, b"echo\n");
        write("cut", 0o755, &image[..100]);
        write("no-machine", 0o755, &no_machine);
        for (script, interpreter) in [
            ("orphan-script", "missing"),
            ("script-loop", "script-loop"),
            ("forbidden-script", "forbidden"),
            ("directory-script", "."),
        ] {
            let line = format!("#!{}\n", at(interpreter).display());
            write(script, 0o755, line.as_bytes());
        }
        // Nobody writes to it, so that opening it to read would never return.
        let pipe = std::process::Command::new("mkfifo")
            .args(["-m", "755"])
            .arg(at("pipe"))
            .status();
        assert!(pipe.expect("run mkfifo").success());
    }

    /// The guest's path.
    pub fn guest(&self) -> PathBuf {
        self.directory.join("exec_rules_guest")
    }

    /// The guest's arguments, its name first.
    pub fn arguments(&self) -> [String; 3] {
        let guest = self.guest().to_str().unwrap().to_owned();
        let directory = self.directory.to_str().unwrap().to_owned();
        [guest.clone(), guest, directory]
    }

    /// Asserts that a run under a backend gave Linux's answers, apart from
    /// `gaps`. A failure names every rule that differs.
    pub fn check(&self, run: &str, code: Option<i32>, stdout: &[u8], gaps: &[Gap]) {
        let actual = answers(run, code, stdout);
        let mut expected = self.linux.clone();
        for gap in gaps {
            let linux = expected.insert(gap.rule.to_owned(), gap.answer.to_owned());
            let linux = linux.unwrap_or_else(|| panic!("{run}: no rule for {gap:?}"));
            assert_ne!(linux, gap.answer, "{run}: Linux answers the same: {gap:?}");
        }
        let rules = expected.keys().chain(actual.keys());
        let different: std::collections::BTreeSet<String> = rules
            .filter(|rule| expected.get(*rule) != actual.get(*rule))
            .map(|rule| {
                let (expected, actual) = (expected.get(rule), actual.get(rule));
                let linux = self.linux.get(rule);
                format!("{rule}: got {actual:?}, expected {expected:?}, Linux gives {linux:?}")
            })
            .collect();
        assert!(
            different.is_empty(),
            "{run}: {} of {} rules differ: {different:#?}",
            different.len(),
            expected.len(),
        );
        println!("{run}: {} rules, {} gaps", actual.len(), gaps.len());
    }
}

impl Drop for Programs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

/// The answers in a run's output. A run that didn't come to its end, or whose
/// output has anything else in it, panics.
fn answers(run: &str, code: Option<i32>, stdout: &[u8]) -> Answers {
    let text = String::from_utf8_lossy(stdout);
    assert_eq!(code, Some(DONE), "{run}: the guest's exit code:\n{text}");
    let mut answers = Answers::new();
    for line in text.lines() {
        let (rule, answer) = line
            .strip_prefix("W ")
            .and_then(|line| line.split_once(' '))
            .unwrap_or_else(|| panic!("{run}: line {line:?}"));
        let previous = answers.insert(rule.to_owned(), answer.to_owned());
        assert_eq!(previous, None, "{run}: {rule} answered twice");
    }
    answers
}
