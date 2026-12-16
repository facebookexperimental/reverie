/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Fabricated non-CPUID pending sites are each refused by name at the
//! single-task pending step, and each one counts. A live NX successor: the
//! selected backend refuses a CPUID whose successor page is still gated, by
//! name and counted, before anything is planted.
use super::*;
use crate::LaunchCommand;
use crate::selected::{NativeProvider, SyscallAliases};
use liteinst_admission::scan::CandidateKind;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

const BASE: u64 = 0x400000;
const TIMEOUT: Duration = Duration::from_secs(3);
static NEXT: AtomicUsize = AtomicUsize::new(0);

/// One private RX PT_LOAD of three pages at `BASE`, entered at `entry`. Each
/// listed instruction sits at its absolute address; other code bytes are INT3.
struct Fixture {
    directory: PathBuf,
    path: PathBuf,
    image: Vec<u8>,
    heads: BTreeSet<u64>,
}

impl Fixture {
    fn new(entry: u64, code: &[(u64, &[u8])]) -> Self {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("test-tmp");
        fs::create_dir_all(&root).unwrap();
        let directory = root.join(format!(
            "breakpoint-step-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&directory).unwrap();
        let path = directory.join("fixture");
        let page = PAGE as usize;
        let mut image = vec![0xcc; 3 * page];
        image[..page].fill(0);
        image[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        put16(&mut image, 16, 2);
        put16(&mut image, 18, 62);
        put32(&mut image, 20, 1);
        put64(&mut image, 24, entry);
        put64(&mut image, 32, 64);
        put16(&mut image, 52, 64);
        put16(&mut image, 54, 56);
        put16(&mut image, 56, 2);
        put32(&mut image, 64, 1);
        put32(&mut image, 68, 5);
        put64(&mut image, 80, BASE);
        put64(&mut image, 96, (3 * page) as u64);
        put64(&mut image, 104, (3 * page) as u64);
        put64(&mut image, 112, PAGE);
        // Explicit non-executable stack.
        put32(&mut image, 120, 0x6474_e551);
        put32(&mut image, 124, 6);
        put64(&mut image, 168, 16);
        let mut heads = BTreeSet::new();
        for &(address, bytes) in code {
            let offset = (address - BASE) as usize;
            image[offset..offset + bytes.len()].copy_from_slice(bytes);
            assert!(heads.insert(address));
        }
        let _guard = crate::TEST_FILE_FORK.lock().unwrap();
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o500)
            .open(&path)
            .unwrap();
        file.write_all(&image).unwrap();
        drop(file);
        Self {
            directory,
            path,
            image,
            heads,
        }
    }

    fn checkpoint(&self) -> ExecCheckpoint {
        let _guard = crate::TEST_FILE_FORK.lock().unwrap();
        ExecCheckpoint::launch(&LaunchCommand::new(&self.path), TIMEOUT).unwrap()
    }

    fn facts(&self) -> Vec<ImageFacts> {
        vec![ImageFacts {
            start: BASE,
            bytes: self.image.clone(),
            heads: self.heads.clone(),
        }]
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.directory).unwrap();
    }
}

fn put16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}
fn put32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}
fn put64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn cpuid_policy() -> Policy {
    Policy {
        version: 1,
        selected: BTreeSet::from([SiteClass::Cpuid]),
    }
}

#[test]
fn pending_step_refuses_every_non_cpuid_class_by_name_and_counts_it() {
    let site = BASE + PAGE;
    let fixture = Fixture::new(site, &[(site, &[0x0f, 0xa2]), (site + 2, &[0x0f, 0x0b])]);
    // SAFETY: this private, uniquely named fixture has no external writer or
    // alias, one task, exactly the listed heads and no signal handlers. This
    // test is its sole tracer and reaper; the child never runs here.
    let mut gate = unsafe {
        SingleThreadPageGate::new(
            fixture.checkpoint(),
            fixture.facts(),
            cpuid_policy(),
            TIMEOUT,
        )
    }
    .unwrap();
    let registers = gate.read_registers().unwrap();
    for (count, class) in [(1, SiteClass::Rdtsc), (2, SiteClass::Syscall)] {
        gate.pending = Some(Candidate {
            address: site,
            len: 2,
            class,
            kind: CandidateKind::KnownInstruction,
        });
        assert!(matches!(
            gate.advance(),
            Err(GateError::Refused(
                "pending selected step: class lacks reference single-step qualification"
            ))
        ));
        assert_eq!(gate.metrics().single_thread_pending_steps, count);
        assert!(gate.pending.is_none());
        // Refused before any process control: nothing ran or was planted.
        assert_eq!(gate.read_registers().unwrap(), registers);
        assert_eq!(gate.read_memory(site, 4).unwrap(), [0x0f, 0xa2, 0x0f, 0x0b]);
    }
    assert_eq!(gate.metrics().native_step_interrupted_after_retirement, 0);
    assert_eq!(gate.metrics().native_step_successor_refusals, 0);
}

#[test]
fn selected_step_with_an_nx_successor_page_refuses_by_name_and_counts_it() {
    // CPUID in the last two bytes of the first code page. Its successor is
    // the first byte of the next page, which admission leaves NX.
    let site = BASE + 2 * PAGE - 2;
    let successor = BASE + 2 * PAGE;
    let fixture = Fixture::new(site, &[(site, &[0x0f, 0xa2]), (successor, &[0x0f, 0x0b])]);
    // SAFETY: as above; the one straight-line stream starts at the declared
    // entry with clear TF and RF, and never reaches its UD2.
    let mut gate = unsafe {
        SelectedPageGate::new(
            fixture.checkpoint(),
            fixture.facts(),
            cpuid_policy(),
            SyscallAliases::new(),
            NativeProvider,
            TIMEOUT,
        )
    }
    .unwrap();
    assert!(matches!(
        gate.next_event(),
        Err(GateError::Refused(
            "native step successor page not executable"
        ))
    ));
    assert!(gate.is_admitted(site));
    assert!(!gate.is_admitted(successor));
    assert_eq!(gate.metrics().callbacks.get(&SiteClass::Cpuid), Some(&1));
    assert_eq!(gate.metrics().native_completions, 0);
    assert_eq!(gate.metrics().refusals, 1);
    // The dedicated successor counter names this refusal's class; the generic
    // refusal count above only says the loop closed.
    assert_eq!(gate.gate_metrics().native_step_successor_refusals, 1);
    assert_eq!(
        gate.gate_metrics().native_step_interrupted_after_retirement,
        0
    );
    // Refused before planting: the CPUID's own guard was put back for the
    // native attempt, the successor is unchanged, and nothing ran.
    assert_eq!(gate.read_memory(site, 2).unwrap(), [0x0f, 0xa2]);
    assert_eq!(gate.read_memory(successor, 2).unwrap(), [0x0f, 0x0b]);
    assert_eq!(gate.read_registers().unwrap().rip, site);
}
