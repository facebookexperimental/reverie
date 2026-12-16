/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

//! The single-task gate's own pending step counts every site it enters and
//! runs CPUID to an INT3 at `site.address + site.len`, never by single-step.
//! A real aliased SYSCALL site is completed by the selected backend and never
//! enters that step. The refusal of fabricated non-CPUID pending sites needs
//! the gate's private pending slot, so it is a unit test beside the gate
//! (src/gate/breakpoint_step_tests.rs). The pending step's exhaustive class
//! match is checked by the compiler.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use liteinst_admission::scan::{Policy, SiteClass};
use liteinst_launch::gate::{
    GateEvent, ImageFacts, Observation, SelectedEvent, SelectedExecution, SelectedPageGate,
    SingleThreadPageGate,
};
use liteinst_launch::selected::{NativeProvider, SyscallAliases};
use liteinst_launch::{ExecCheckpoint, LaunchCommand};

const PAGE: usize = 4096;
const BASE: u64 = 0x400000;
const TIMEOUT: Duration = Duration::from_secs(3);
const CPUID: &[u8] = &[0x0f, 0xa2];
const NOP: &[u8] = &[0x90];
const SYSCALL: &[u8] = &[0x0f, 0x05];
static NEXT_FIXTURE: AtomicUsize = AtomicUsize::new(0);
// A concurrent fork must not inherit another test's writable fixture FD.
// Hold this only across file writes/close and child launch, never execution.
static FIXTURE_FORK_LOCK: Mutex<()> = Mutex::new(());

struct FixtureDirectory(PathBuf);

impl FixtureDirectory {
    fn new() -> Self {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("test-tmp");
        fs::create_dir_all(&root).unwrap();
        for _ in 0..100 {
            let path = root.join(format!(
                "native-breakpoint-step-{}-{}",
                std::process::id(),
                NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => {
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
                    return Self(path);
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("fixture directory: {error}"),
            }
        }
        panic!("fixture directory allocation exhausted");
    }
}

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

/// A two-page static ELF: one private RX PT_LOAD with the headers and the
/// code page, entered at the first code byte. Every pushed instruction is a
/// declared head; padding is INT3 and never executed.
struct Program {
    bytes: Vec<u8>,
    heads: BTreeSet<u64>,
    cursor: usize,
}

impl Program {
    fn new() -> Self {
        let mut bytes = vec![0xcc; 2 * PAGE];
        bytes[..PAGE].fill(0);
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        put16(&mut bytes, 16, 2);
        put16(&mut bytes, 18, 62);
        put32(&mut bytes, 20, 1);
        put64(&mut bytes, 24, BASE + PAGE as u64);
        put64(&mut bytes, 32, 64);
        put16(&mut bytes, 52, 64);
        put16(&mut bytes, 54, 56);
        put16(&mut bytes, 56, 2);
        put32(&mut bytes, 64, 1);
        put32(&mut bytes, 68, 5);
        put64(&mut bytes, 80, BASE);
        put64(&mut bytes, 96, (2 * PAGE) as u64);
        put64(&mut bytes, 104, (2 * PAGE) as u64);
        put64(&mut bytes, 112, PAGE as u64);
        // Explicit non-executable stack; no test depends on ELF defaults.
        put32(&mut bytes, 120, 0x6474_e551);
        put32(&mut bytes, 124, 6);
        put64(&mut bytes, 168, 16);
        Self {
            bytes,
            heads: BTreeSet::new(),
            cursor: PAGE,
        }
    }

    /// Appends one instruction and returns its address.
    fn push(&mut self, instruction: &[u8]) -> u64 {
        let address = BASE + self.cursor as u64;
        assert!(self.heads.insert(address), "duplicate fixture head");
        self.bytes[self.cursor..self.cursor + instruction.len()].copy_from_slice(instruction);
        self.cursor += instruction.len();
        assert!(self.cursor < 2 * PAGE);
        address
    }

    /// `mov eax, imm32`.
    fn mov_eax(&mut self, value: u32) -> u64 {
        let mut instruction = vec![0xb8];
        instruction.extend_from_slice(&value.to_le_bytes());
        self.push(&instruction)
    }

    /// `mov edi, imm32; mov eax, SYS_exit; syscall`.
    fn exit(&mut self, code: u32) {
        let mut status = vec![0xbf];
        status.extend_from_slice(&code.to_le_bytes());
        self.push(&status);
        self.mov_eax(libc::SYS_exit as u32);
        self.push(SYSCALL);
    }

    fn write(self, directory: &FixtureDirectory, name: &str) -> Fixture {
        let path = directory.0.join(name);
        let _fork_guard = FIXTURE_FORK_LOCK.lock().unwrap();
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o500)
            .open(&path)
            .unwrap();
        file.write_all(&self.bytes).unwrap();
        drop(file);
        Fixture {
            path,
            bytes: self.bytes,
            heads: self.heads,
        }
    }
}

struct Fixture {
    path: PathBuf,
    bytes: Vec<u8>,
    heads: BTreeSet<u64>,
}

impl Fixture {
    fn checkpoint(&self) -> ExecCheckpoint {
        let _fork_guard = FIXTURE_FORK_LOCK.lock().unwrap();
        ExecCheckpoint::launch(&LaunchCommand::new(&self.path), TIMEOUT).unwrap()
    }

    fn facts(&self) -> Vec<ImageFacts> {
        vec![ImageFacts {
            start: BASE,
            bytes: self.bytes.clone(),
            heads: self.heads.clone(),
        }]
    }
}

fn put16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}
fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
fn put64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn observe(gate: &mut SingleThreadPageGate) -> Observation {
    match gate.next_event().unwrap() {
        GateEvent::Observe(observation) => observation,
        other => panic!("expected a selected-instruction observation, got {other:?}"),
    }
}

/// The counter's positive control, and the pending step's breakpoint step. In
/// the default no-alias configuration every CPUID site execution enters the
/// pending step once, so the counter equals the executions, which are above 0.
#[test]
fn pending_cpuid_steps_run_to_a_breakpoint_and_each_one_counts() {
    let directory = FixtureDirectory::new();
    let mut program = Program::new();
    let first = program.push(CPUID);
    let between = program.push(NOP);
    let second = program.push(CPUID);
    program.exit(0);
    let fixture = program.write(&directory, "two-cpuid");
    // SAFETY: this private, uniquely named fixture has no external writer or
    // writable alias. The closed-world program has exactly the declared heads,
    // one task, no signal handlers or executable stores, and no PKRU changes.
    // This test is its sole tracer and reaper.
    let mut gate = unsafe {
        SingleThreadPageGate::new(
            fixture.checkpoint(),
            fixture.facts(),
            Policy {
                version: 1,
                selected: [SiteClass::Cpuid].into_iter().collect(),
            },
            TIMEOUT,
        )
    }
    .unwrap();
    let one = observe(&mut gate);
    assert_eq!(one.site.address, first);
    assert_eq!(one.site.class, SiteClass::Cpuid);
    assert_eq!(gate.metrics().single_thread_pending_steps, 0);

    let two = observe(&mut gate);
    assert_eq!(two.site.address, second);
    assert_eq!(gate.metrics().single_thread_pending_steps, 1);
    // The INT3 planted at the first CPUID's successor is gone, and that
    // CPUID's own guard is rearmed.
    assert_eq!(gate.read_memory(between, 1).unwrap(), NOP);
    assert_eq!(gate.read_memory(first, 2).unwrap(), [0xcc, CPUID[1]]);
    // The rewound continuation changed only CPUID's four outputs and RIP:
    // orig_rax, flags and every other register are the pre-step values.
    let registers = two.registers;
    for value in [registers.rax, registers.rbx, registers.rcx, registers.rdx] {
        assert!(value <= u64::from(u32::MAX));
    }
    let mut expected = one.registers;
    expected.rax = registers.rax;
    expected.rbx = registers.rbx;
    expected.rcx = registers.rcx;
    expected.rdx = registers.rdx;
    expected.rip = second;
    assert_eq!(registers, expected);

    // The INT3 planted at the second CPUID's successor is restored before the
    // exit sequence runs there, so the exit status is the program's own.
    match gate.next_event().unwrap() {
        GateEvent::Exited(code) => assert_eq!(code, 0),
        other => panic!("expected exit 0, got {other:?}"),
    }
    let executions = gate.metrics().observations;
    assert_eq!(executions, 2);
    assert!(executions > 0);
    assert_eq!(gate.metrics().single_thread_pending_steps, executions);
    assert_eq!(gate.metrics().native_step_interrupted_after_retirement, 0);
    assert_eq!(gate.metrics().native_step_successor_refusals, 0);
}

/// A real aliased SYSCALL site at its exact address. The selected backend
/// takes the pending site itself and completes it natively, so the pending
/// step is never entered. Asserted in order: the completion is this site's;
/// native completions rose by exactly one; observations rose by exactly one;
/// and only then the pending-step counter is zero, so a run where nothing
/// happened fails before that.
#[test]
fn aliased_syscall_site_completes_through_the_selected_backend_without_a_pending_step() {
    let directory = FixtureDirectory::new();
    let mut program = Program::new();
    program.mov_eax(libc::SYS_getpid as u32);
    let site = program.push(SYSCALL);
    program.exit(0);
    let fixture = program.write(&directory, "aliased-syscall");
    // SAFETY: as above. The one straight-line stream has clear TF and RF at
    // its selected entries and runs only allowlisted getpid and exit.
    let mut gate = unsafe {
        SelectedPageGate::new(
            fixture.checkpoint(),
            fixture.facts(),
            Policy::default(),
            SyscallAliases::new(),
            NativeProvider,
            TIMEOUT,
        )
    }
    .unwrap();
    let completions = gate.metrics().native_completions;
    let observations = gate.gate_metrics().observations;
    let SelectedEvent::Completed(completion) = gate.next_event().unwrap() else {
        panic!("the aliased SYSCALL site must complete through the selected backend");
    };
    assert_eq!(completion.input.instruction().logical_pc(), site);
    assert_eq!(
        completion.input.instruction().operation().class(),
        SiteClass::Syscall
    );
    assert_eq!(completion.execution, SelectedExecution::Native);
    assert_eq!(gate.metrics().native_completions, completions + 1);
    assert_eq!(gate.gate_metrics().observations, observations + 1);
    assert_eq!(gate.gate_metrics().single_thread_pending_steps, 0);

    // The exit SYSCALL takes the same path; the pending step still never runs.
    let SelectedEvent::Terminated { input, code } = gate.next_event().unwrap() else {
        panic!("the exit SYSCALL must terminate through the selected backend");
    };
    assert_eq!(code, 0);
    assert_eq!(input.registers().rax, libc::SYS_exit as u64);
    assert_eq!(gate.gate_metrics().observations, observations + 2);
    assert_eq!(gate.gate_metrics().single_thread_pending_steps, 0);
}
