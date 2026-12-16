/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The real completion path, `consume_completed` through `observe_current`, on
//! a live held task, for both kinds of NativeCompleted stop:
//! - a collateral MOV (a single-step, TRAP_TRACE) and a selected CPUID run to
//!   its breakpoint (SI_KERNEL), each accepted with its own trap;
//! - a real SI_KERNEL breakpoint stop driven by hand, refused while no native
//!   breakpoint record holds it (or only a native one for another stop, or a
//!   collateral one), accepted with its own native record;
//! - the native step's successor refusal, counted in the owner.
use super::super::super::kernel_journal::tests::native::{
    APP_MASK, TIMEOUT, assert_echild, duplicate, physically_gone, spawn_masked,
};
use super::*;
use crate::trap_coverage::TrapCoverageBudget;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::mpsc::sync_channel;

const BASE: u64 = 0x400000;
const DATA: u64 = 0x600000;
const CPUID: &[u8] = &[0x0f, 0xa2];
const SPIN: &[u8] = &[0xeb, 0xfe];
// MOV RAX, imm64 whose immediate holds an embedded CPUID: a qualified
// collateral head under the coverage backend.
const COLLATERAL_MOV: &[u8] = &[0x48, 0xb8, 0x90, 0x0f, 0xa2, 0x90, 0x90, 0x90, 0x90, 0x90];
const MOV: u64 = BASE + PAGE;
const CPUID_AFTER_MOV: u64 = MOV + 10;
const CPUID_AT_PAGE_END: u64 = BASE + 2 * PAGE - 2;
const REFUSED_TRAP: &str = "dynamic private checkpoint trap identity differs";
static NEXT: AtomicU64 = AtomicU64::new(1);

/// A static ELF: `pages` pages of private RX code at `BASE` (the headers in
/// the first), two private RW data pages at `DATA`, and an NX stack. Each
/// listed instruction is a declared head; other code bytes are zero.
struct Image {
    directory: PathBuf,
    path: PathBuf,
    bytes: Vec<u8>,
    heads: BTreeSet<u64>,
}

impl Image {
    fn new(pages: usize, entry: u64, code: &[(u64, &[u8])]) -> Self {
        let code_bytes = pages * PAGE as usize;
        let mut bytes = vec![0_u8; code_bytes];
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        for (at, value) in [(16, 2_u16), (18, 62), (52, 64), (54, 56), (56, 3)] {
            bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
        }
        for (at, value) in [
            (20, 1_u32),
            (64, 1),
            (68, 5),
            (120, 1),
            (124, 6),
            (176, 0x6474_e551),
            (180, 6),
        ] {
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        for (at, value) in [
            (24, entry),
            (32, 64),
            (80, BASE),
            (96, code_bytes as u64),
            (104, code_bytes as u64),
            (112, PAGE),
            (128, code_bytes as u64),
            (136, DATA),
            (152, 2 * PAGE),
            (160, 2 * PAGE),
            (168, PAGE),
            (224, 16),
        ] {
            bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        let mut heads = BTreeSet::new();
        for &(address, instruction) in code {
            let offset = (address - BASE) as usize;
            bytes[offset..offset + instruction.len()].copy_from_slice(instruction);
            assert!(heads.insert(address));
        }
        let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("test-tmp")
            .join(format!(
                "breakpoint-consume-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        let file_guard = crate::TEST_FILE_FORK.lock().unwrap();
        std::fs::create_dir_all(directory.parent().unwrap()).unwrap();
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.join("image");
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o500)
            .open(&path)
            .unwrap();
        file.write_all(&bytes).unwrap();
        file.write_all(&vec![0x5a; 2 * PAGE as usize]).unwrap();
        drop(file);
        drop(file_guard);
        Self {
            directory,
            path,
            bytes,
            heads,
        }
    }

    fn facts(&self) -> ImageFacts {
        ImageFacts {
            start: BASE,
            bytes: self.bytes.clone(),
            heads: self.heads.clone(),
        }
    }
}

impl Drop for Image {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

/// What a hand-driven step takes out of the owner. It outlives the body and
/// the physical cleanup, so no restored original window is abandoned.
#[derive(Default)]
struct Retained {
    admission: Option<AdmissionOwner>,
    window: Option<routes::OriginalWindow>,
}

fn start(owner: &mut Owner, image: &Image, options: DynamicAdmissionOptions) {
    owner.lifecycle_options = Some(options.lifecycle);
    let file_guard = crate::TEST_FILE_FORK.lock().unwrap();
    let until = Instant::now() + TIMEOUT;
    let launched = launch::start(
        owner,
        &crate::LaunchCommand::new(&image.path),
        APP_MASK,
        until,
    );
    drop(file_guard);
    let initial = launched.unwrap().event;
    let ready = owner
        .execute_admission(
            AdmissionRequest::Start {
                initial: initial.stop_token().unwrap().clone(),
                facts: vec![image.facts()],
                options,
            },
            until,
        )
        .unwrap();
    assert!(matches!(ready, AdmissionReply::Ready(..)));
}

/// Launch on a masked owner thread, run `body`, then clean up physically on
/// that same thread before any panic is rethrown.
fn run(image: Image, options: DynamicAdmissionOptions, body: fn(&mut Owner, &mut Retained)) {
    let (send, receive) = sync_channel(1);
    let worker = spawn_masked(move || {
        let blocked = launch::BlockedSignals::new().unwrap();
        let mut owner = Owner::new(
            NEXT.fetch_add(1, Ordering::Relaxed),
            Arc::new(AtomicBool::new(false)),
        );
        let mut retained = Retained::default();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            start(&mut owner, &image, options);
            body(&mut owner, &mut retained);
        }));
        let pins = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            owner.handles.values().map(duplicate).collect::<Vec<_>>()
        }));
        let parent = owner.pid;
        let cleanup = owner.cleanup();
        drop(retained);
        drop(image);
        let restored = blocked.restore();
        let _ = send.send((result, pins, parent, cleanup, restored));
    });
    let (result, pins, parent, cleanup, restored) = receive
        .recv_timeout(3 * TIMEOUT)
        .expect("breakpoint consume caller deadline; the owner thread keeps cleanup");
    worker.join().unwrap();
    restored.unwrap();
    let pins = match pins {
        Ok(pins) => pins,
        Err(panic) => std::panic::resume_unwind(panic),
    };
    assert_eq!(cleanup.unwrap().reaped, [parent]);
    for pin in &pins {
        assert!(physically_gone(pin));
        assert_echild(pin);
    }
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

/// Retained records that are a collateral single-step, and a native
/// breakpoint completion.
fn completion_kinds(admission: &AdmissionOwner) -> (usize, usize) {
    let mut kinds = (0, 0);
    for record in &admission.completion_history {
        if let CompletionEvidence::Collateral(completed) = &record.evidence
            && matches!(completed.evidence, OriginalEvidence::CpuTrace { .. })
        {
            kinds.0 += 1;
        }
        if let CompletionEvidence::Native(completed) = &record.evidence
            && matches!(completed.evidence, OriginalEvidence::CpuBreakpoint { .. })
        {
            kinds.1 += 1;
        }
    }
    kinds
}

fn collateral_then_breakpoint(owner: &mut Owner, _: &mut Retained) {
    let until = Instant::now() + TIMEOUT;
    let AdmissionReply::Provider(provider) = owner
        .execute_admission(AdmissionRequest::Advance, until)
        .unwrap()
    else {
        panic!("the selected CPUID after the collateral MOV must reach its provider")
    };
    assert_eq!(provider.input.instruction().logical_pc(), CPUID_AFTER_MOV);
    // The collateral MOV has already been consumed: its NativeCompleted stop
    // passed observe_current with the single-step trap, TRAP_TRACE.
    let admission = owner.admission.as_ref().unwrap();
    assert_eq!(admission.metrics.pages.collateral_completions, 1);
    assert_eq!(completion_kinds(admission), (1, 0));
    owner
        .execute_admission(
            AdmissionRequest::Complete {
                token: provider.token,
                decision: ProviderDecision::Native,
            },
            until,
        )
        .unwrap();
    // The CPUID's NativeCompleted stop passed the same consume path with the
    // breakpoint trap, SI_KERNEL. Under the base check (TRAP_TRACE for every
    // NativeCompleted stop) this Complete is refused.
    let admission = owner.admission.as_ref().unwrap();
    assert_eq!(completion_kinds(admission), (1, 1));
    assert_eq!(admission.metrics.selected.native_completions, 1);
    assert_eq!(admission.metrics.pages.collateral_completions, 1);
    assert_eq!(admission.metrics.pages.native_step_successor_refusals, 0);
    assert_eq!(
        admission
            .metrics
            .pages
            .native_step_interrupted_after_retirement,
        0
    );
    assert!(!admission.closed);
}

#[test]
fn collateral_and_breakpoint_completions_each_pass_their_own_trap() {
    let image = Image::new(
        2,
        MOV,
        &[
            (MOV, COLLATERAL_MOV),
            (CPUID_AFTER_MOV, CPUID),
            (CPUID_AFTER_MOV + 2, SPIN),
        ],
    );
    let options = DynamicAdmissionOptions {
        backend: crate::DynamicAdmissionBackend::CoverageTrap(TrapCoverageBudget::default()),
        ..DynamicAdmissionOptions::default()
    };
    run(image, options, collateral_then_breakpoint);
}

/// Drive the native CPUID step by hand, as `complete` does, but stop before a
/// completion record exists. The held stop is a real NativeCompleted stop
/// whose kernel siginfo is the INT3's SIGTRAP/SI_KERNEL.
fn breakpoint_stop_takes_its_own_record(owner: &mut Owner, retained: &mut Retained) {
    let until = Instant::now() + TIMEOUT;
    let AdmissionReply::Provider(provider) = owner
        .execute_admission(AdmissionRequest::Advance, until)
        .unwrap()
    else {
        panic!("the selected CPUID must reach its provider")
    };
    retained.admission = owner.admission.take();
    let admission = retained.admission.as_mut().unwrap();
    admission
        .authenticate_pending(owner, &provider.token, until)
        .unwrap();
    admission
        .check_native_policy(owner, &provider.input)
        .unwrap();
    let reservation = admission
        .reserve_transition_with_prefix(owner, 1, true, 1, 0)
        .unwrap();
    admission
        .check_completion_budget(owner, reservation, 1, true, 1)
        .unwrap();
    let pending = admission.pending.take().unwrap();
    let task = pending.token.task.task;
    let pc = pending.input.instruction().logical_pc();
    {
        let mut held = HeldMmStop::acquire(
            owner,
            &mut admission.native,
            &mut admission.island,
            task,
            until,
        )
        .unwrap();
        retained.window = Some(
            routes::restore_original(
                &mut held,
                &admission.domain,
                pc,
                pending.input.instruction().bytes(),
                until,
            )
            .unwrap(),
        );
    }
    admission
        .refresh_all_same_pc(owner, reservation, task, until)
        .unwrap();
    let before = admission.observe_current(owner, task).unwrap();
    let current = admission.native.admission_current(task).unwrap();
    let mut counted = None;
    // SAFETY: as in `complete`: the policy, the whole held mm and the restored
    // RX decode were authenticated above, and the window is retained.
    let outcome = unsafe {
        native_selected::execute(
            owner,
            &mut admission.native,
            &admission.island,
            native_selected::OriginalInvocation {
                stop: &current,
                input: &pending.input,
                before_xstate: &before.xstate,
                before_mask: before.signal_mask,
                journal: None,
            },
            until,
            &mut counted,
        )
    }
    .unwrap();
    assert!(counted.is_none());
    let OriginalOutcome::Completed(completed) = outcome else {
        panic!("the CPUID must complete by its breakpoint");
    };
    assert!(matches!(
        completed.evidence,
        OriginalEvidence::CpuBreakpoint { .. }
    ));
    assert_eq!(completed.stop.phase, AdmissionPhase::NativeCompleted);
    assert_eq!(
        completed.stop,
        admission.native.admission_current(task).unwrap()
    );
    let mut raw = [0_u8; 128];
    ptrace(
        libc::PTRACE_GETSIGINFO,
        completed.stop.token.tid,
        0,
        raw.as_mut_ptr() as usize,
    )
    .unwrap();
    let held = DynamicSignalInfo { raw };
    assert_eq!(
        (held.signal(), held.code()),
        (libc::SIGTRAP, libc::SI_KERNEL)
    );

    // No record holds this stop: it keeps the single-step trap, so its real
    // SI_KERNEL is refused. Dropping the kind check, or widening it to accept
    // SI_KERNEL for a single-step stop, accepts it here and fails this test.
    assert!(matches!(
        admission.observe_current(owner, task),
        Err(GateError::Refused(REFUSED_TRAP))
    ));
    // A native breakpoint record for another stop lends no trap kind: the same
    // completion, its stop differing only in the token sequence, is refused.
    let records = admission.completion_history.len();
    let held_sequence = completed.stop.token.sequence;
    let mut foreign = completed;
    foreign.stop.token.sequence = held_sequence.wrapping_add(1);
    assert_ne!(
        foreign.stop,
        admission.native.admission_current(task).unwrap()
    );
    admission.completion_history.push(CompletionRecord {
        pending: Some(pending.token.clone()),
        invocation: ExecutionId::from_owner(owner.session, pending.token.invocation).unwrap(),
        before: before.clone(),
        input: Some(pending.input.clone()),
        original: pending.input.instruction().bytes().to_vec(),
        evidence: CompletionEvidence::Native(foreign),
        window: None,
        rearmed_generation: None,
        copied_events: 0,
        kernel_attempt: None,
    });
    assert!(
        matches!(
            admission.observe_current(owner, task),
            Err(GateError::Refused(REFUSED_TRAP))
        ),
        "a native breakpoint record of another stop lent its trap kind"
    );
    // Take that record back, so the history is as it was, and give the
    // completion back its own stop for the steps below.
    let foreign = admission.completion_history.pop().unwrap();
    let CompletionEvidence::Native(mut completed) = foreign.evidence else {
        unreachable!("the record pushed above is native");
    };
    completed.stop.token.sequence = held_sequence;
    assert_eq!(admission.completion_history.len(), records);
    // A collateral record for this exact stop is a single-step too: refused.
    admission.completion_history.push(CompletionRecord {
        pending: Some(pending.token.clone()),
        invocation: ExecutionId::from_owner(owner.session, pending.token.invocation).unwrap(),
        before,
        input: Some(pending.input.clone()),
        original: pending.input.instruction().bytes().to_vec(),
        evidence: CompletionEvidence::Collateral(completed),
        window: None,
        rearmed_generation: None,
        copied_events: 0,
        kernel_attempt: None,
    });
    assert!(matches!(
        admission.observe_current(owner, task),
        Err(GateError::Refused(REFUSED_TRAP))
    ));
    // The same completion as this stop's own native breakpoint record: its
    // SI_KERNEL is accepted, and the stop is the rewound successor.
    let record = admission.completion_history.pop().unwrap();
    let CompletionEvidence::Collateral(completed) = record.evidence else {
        unreachable!("the record pushed above is collateral");
    };
    admission.completion_history.push(CompletionRecord {
        evidence: CompletionEvidence::Native(completed),
        ..record
    });
    let accepted = admission.observe_current(owner, task).unwrap();
    assert_eq!(accepted.phase, StopPhase::UserCheckpoint);
    assert_eq!(accepted.registers.rip, pc + CPUID.len() as u64);
    // The restored original window stays retained until physical cleanup.
    assert!(retained.window.is_some());
}

#[test]
fn breakpoint_stop_is_accepted_only_with_its_own_native_record() {
    let entry = BASE + PAGE;
    let image = Image::new(2, entry, &[(entry, CPUID), (entry + 2, SPIN)]);
    run(
        image,
        DynamicAdmissionOptions::default(),
        breakpoint_stop_takes_its_own_record,
    );
}

fn successor_refusal_is_counted(owner: &mut Owner, _: &mut Retained) {
    let until = Instant::now() + TIMEOUT;
    let AdmissionReply::Provider(provider) = owner
        .execute_admission(AdmissionRequest::Advance, until)
        .unwrap()
    else {
        panic!("the page-end CPUID must reach its provider")
    };
    assert_eq!(provider.input.instruction().logical_pc(), CPUID_AT_PAGE_END);
    let refused = owner.execute_admission(
        AdmissionRequest::Complete {
            token: provider.token,
            decision: ProviderDecision::Native,
        },
        until,
    );
    assert!(matches!(
        refused,
        Err(GateError::Control(LaunchError::Invalid(
            "native step successor page not executable"
        )))
    ));
    // The typed successor refusal reached the owner's gate counter. Nothing
    // was planted or run, so no completion record exists.
    let admission = owner.admission.as_ref().unwrap();
    assert_eq!(admission.metrics.pages.native_step_successor_refusals, 1);
    assert_eq!(
        admission
            .metrics
            .pages
            .native_step_interrupted_after_retirement,
        0
    );
    assert!(admission.completion_history.is_empty());
    assert!(admission.closed);
}

#[test]
fn native_step_successor_refusal_is_counted_in_the_owner() {
    // CPUID in the last two bytes of the first code page; its successor opens
    // the next page, which admission leaves NX.
    let successor = CPUID_AT_PAGE_END + 2;
    let image = Image::new(
        3,
        CPUID_AT_PAGE_END,
        &[(CPUID_AT_PAGE_END, CPUID), (successor, SPIN)],
    );
    run(
        image,
        DynamicAdmissionOptions::default(),
        successor_refusal_is_counted,
    );
}
