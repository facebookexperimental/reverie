/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Standalone ELF64 runner driving a real static or dynamically-linked ELF
//! executable from `_start` to `exit`/`exit_group` through `liteinst-jit`,
//! printing and gating on the structured translation witness (including
//! fail-closed hardware RCB PMU verification).
//!
//! Execution model: every non-syscall guest instruction executes as translated
//! code in the placed RX arena(s) (or dispatcher emulation for `ret`, indirect
//! transfers, and `--dynamic` `cpuid`/`xgetbv`/`rdtsc`/`rseq`). Each
//! non-emulated allowlisted Linux `syscall` retires natively at its original `exit_src` PC
//! bounded to one 2-byte `syscall` instruction under `PTRACE_SYSCALL`.

use std::path::Path;
use std::process::ExitCode;

use liteinst_jit::program::{DynamicElfExecutable, DynamicSyscallPolicy};
use liteinst_jit::remote::{ElfExecutable, ProgramSyscallPolicy};

#[repr(C)]
#[derive(Default)]
struct PerfAttr {
    kind: u32,
    size: u32,
    config: u64,
    sample_period: u64,
    sample_type: u64,
    read_format: u64,
    flags: u64,
    wakeup_events: u32,
    bp_type: u32,
    config1: u64,
}

const PERF_TYPE_RAW: u32 = 4;
const PERF_FORMAT_TOTAL_TIME_ENABLED: u64 = 1 << 0;
const PERF_FORMAT_TOTAL_TIME_RUNNING: u64 = 1 << 1;
const PERF_FLAG_FD_CLOEXEC: u64 = 1 << 3;
const ATTR_PINNED: u64 = 1 << 2;
const ATTR_EXCLUDE_KERNEL: u64 = 1 << 5;
const ATTR_EXCLUDE_HV: u64 = 1 << 6;
const ATTR_EXCLUDE_GUEST: u64 = 1 << 20;

#[derive(Clone, Copy, Debug)]
struct PerfSample {
    value: u64,
    time_enabled: u64,
    time_running: u64,
}

fn rcb_event() -> Result<u64, String> {
    let leaf0 = core::arch::x86_64::__cpuid(0);
    let leaf1 = core::arch::x86_64::__cpuid(1).eax;
    let base_family = ((leaf1 >> 8) & 0x0f) as u8;
    let ext_family = ((leaf1 >> 20) & 0xff) as u8;
    let base_model = ((leaf1 >> 4) & 0x0f) as u8;
    let ext_model = ((leaf1 >> 16) & 0x0f) as u8;
    let family = if base_family == 0x0f {
        base_family.wrapping_add(ext_family)
    } else {
        base_family
    };
    let model = if base_family == 0x06 || base_family == 0x0f {
        (ext_model << 4) | base_model
    } else {
        base_model
    };
    // Exact x86 RCB selector table matching `reverie/src/pmu.rs` (`ConditionalBranchesRetiredUserV1`).
    match (leaf0.ebx, leaf0.edx, leaf0.ecx) {
        // AuthenticAMD Zen 1–6 (families 17h, 19h, 1Ah): PMCx0D1.
        (0x6874_7541, 0x6974_6e65, 0x444d_4163) if matches!(family, 0x17 | 0x19 | 0x1A) => {
            Ok(0x5100d1)
        }
        // GenuineIntel family 06h: pre-Ice Lake BR_INST_RETIRED.CONDITIONAL (C4/01),
        // Ice Lake / Tiger Lake / Sapphire Rapids / Emerald Rapids BR_INST_RETIRED.COND (C4/11).
        // Hybrid models and model 0x86 are refused by name.
        (0x756e_6547, 0x4965_6e69, 0x6c65_746e) if family == 0x06 => match model {
            0x1A | 0x1E | 0x2E | 0x25 | 0x2C | 0x2F | 0x2A | 0x2D | 0x3E | 0x3A | 0x3C | 0x3F
            | 0x45 | 0x46 | 0x3D | 0x47 | 0x4F | 0x56 | 0x4E | 0x55 | 0x5E | 0x8E | 0x9E | 0xA5
            | 0xA6 => Ok(0x5101c4),
            0x6A | 0x6C | 0x7D | 0x7E | 0x8D | 0x8F | 0xCF => Ok(0x5111c4),
            _ => Err(format!(
                "unsupported Intel CPU model {model:#x} (no validated RCB PMU profile)"
            )),
        },
        _ => Err(format!(
            "unsupported CPU vendor/family (family={family:#x} model={model:#x})"
        )),
    }
}

fn perf_open(pid: i32) -> Result<i32, String> {
    let event = rcb_event()?;
    let attr = PerfAttr {
        kind: PERF_TYPE_RAW,
        size: core::mem::size_of::<PerfAttr>() as u32,
        config: event,
        read_format: PERF_FORMAT_TOTAL_TIME_ENABLED | PERF_FORMAT_TOTAL_TIME_RUNNING,
        flags: ATTR_PINNED | ATTR_EXCLUDE_KERNEL | ATTR_EXCLUDE_HV | ATTR_EXCLUDE_GUEST,
        ..PerfAttr::default()
    };
    // SAFETY: `attr` is a live, fully initialized VER0 record.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_perf_event_open,
            core::ptr::addr_of!(attr),
            pid,
            -1i32,
            -1i32,
            PERF_FLAG_FD_CLOEXEC,
        )
    };
    if fd >= 0 {
        Ok(fd as i32)
    } else {
        Err(format!(
            "perf_event_open failed: {}",
            std::io::Error::last_os_error()
        ))
    }
}

fn perf_read(fd: i32) -> Result<PerfSample, String> {
    let mut words = [0u64; 3];
    let size = core::mem::size_of_val(&words);
    // SAFETY: reads 24 bytes (`value`, `time_enabled`, `time_running`) into a live `[u64; 3]`.
    let n = unsafe { libc::read(fd, words.as_mut_ptr().cast(), size) };
    if n == 0 {
        return Err("pinned PMU event descheduled by kernel (EOF)".to_string());
    }
    if n as usize != size {
        return Err(format!(
            "perf read failed (n={n}): {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(PerfSample {
        value: words[0],
        time_enabled: words[1],
        time_running: words[2],
    })
}

fn perf_delta(
    before: Result<PerfSample, String>,
    after: Result<PerfSample, String>,
) -> Result<u64, String> {
    let b = before?;
    let a = after?;
    let d_enabled = a
        .time_enabled
        .checked_sub(b.time_enabled)
        .ok_or_else(|| "PMU time_enabled regressed".to_string())?;
    let d_running = a
        .time_running
        .checked_sub(b.time_running)
        .ok_or_else(|| "PMU time_running regressed".to_string())?;
    if d_enabled == 0 || d_running < d_enabled {
        return Err(format!(
            "PMU multiplexed or descheduled (time_running={d_running} < time_enabled={d_enabled}, raw_delta={})",
            a.value.wrapping_sub(b.value)
        ));
    }
    Ok(a.value.wrapping_sub(b.value))
}

fn perf_close(fd: Result<i32, String>) {
    if let Ok(fd) = fd {
        // SAFETY: closing our perf fd.
        unsafe {
            libc::close(fd);
        }
    }
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let (dynamic, slice) = match raw_args.first().map(String::as_str) {
        Some("--dynamic") => (true, &raw_args[1..]),
        _ => (false, raw_args.as_slice()),
    };
    let Some((prog, rest)) = slice.split_first() else {
        eprintln!("usage: liteinst-jit-elf-run [--dynamic] <elf-binary> [args...]");
        return ExitCode::from(2);
    };
    let rest_refs: Vec<&str> = rest.iter().map(String::as_str).collect();
    let (outcome, pmu_delta) = if dynamic {
        let elf = match DynamicElfExecutable::spawn(Path::new(prog), &rest_refs) {
            Ok(e) => e,
            Err(r) => {
                eprintln!("REFUSED at spawn/prepare: {r}");
                return ExitCode::from(3);
            }
        };
        let pmu_fd = perf_open(elf.pid());
        let before = pmu_fd
            .as_ref()
            .map_err(Clone::clone)
            .and_then(|&fd| perf_read(fd));
        let res = elf.run(DynamicSyscallPolicy::GlibcSingleThreaded);
        let after = pmu_fd
            .as_ref()
            .map_err(Clone::clone)
            .and_then(|&fd| perf_read(fd));
        perf_close(pmu_fd);
        let delta = perf_delta(before, after);
        match res {
            Ok(o) => (o, delta),
            Err(e) => {
                eprintln!("RUN ERROR: {e}");
                return ExitCode::from(4);
            }
        }
    } else {
        let elf = match ElfExecutable::spawn(Path::new(prog), &rest_refs) {
            Ok(e) => e,
            Err(r) => {
                eprintln!("REFUSED at spawn/prepare: {r}");
                return ExitCode::from(3);
            }
        };
        let pmu_fd = perf_open(elf.pid());
        let before = pmu_fd
            .as_ref()
            .map_err(Clone::clone)
            .and_then(|&fd| perf_read(fd));
        let res = elf.run(ProgramSyscallPolicy::StaticMinimal);
        let after = pmu_fd
            .as_ref()
            .map_err(Clone::clone)
            .and_then(|&fd| perf_read(fd));
        perf_close(pmu_fd);
        let delta = perf_delta(before, after);
        match res {
            Ok(o) => (o, delta),
            Err(e) => {
                eprintln!("RUN ERROR: {e}");
                return ExitCode::from(4);
            }
        }
    };
    let ec = &outcome.exit_counts;
    println!(
        "program={prog} mode={}",
        if dynamic { "dynamic" } else { "static" }
    );
    println!(
        "entry_rip={:#x} region=[{:#x},{:#x}) arena_code_base={:#x} regions={} arenas={}",
        outcome.entry_rip,
        outcome.region_base,
        outcome.region_base + outcome.region_len as u64,
        outcome.arena_code_base,
        ec.regions_admitted,
        ec.arenas_placed
    );
    println!(
        "exit_status={} branches={} instructions={} exits={} initial_blocks={} blocks_translated={} blocks_live={} cache_flushes={} discovered_indirect_targets={} poll_entries={} cache_entries={} edges_patched={} retranslations={}",
        outcome.exit_status,
        outcome.branches,
        outcome.instructions,
        outcome.exits,
        ec.initial_blocks_translated,
        ec.blocks_translated,
        ec.blocks_live,
        ec.cache_flushes,
        ec.discovered_indirect_targets.len(),
        ec.poll_entries,
        ec.cache_entries,
        ec.edges_patched,
        ec.retranslations
    );
    println!(
        "exits_by_kind: return={} indirect={} syscall={} nondet={} poll={} untranslated_edge={}",
        ec.returns, ec.indirects, ec.syscalls, ec.nondets, ec.polls, ec.untranslated_edges
    );
    println!("nondet_kinds={:?}", ec.nondet_kinds);
    println!("syscall_nrs={:?}", ec.syscall_nrs);
    println!(
        "seam_resumes: single_steps={} original_step_attempts={:?} cont_requests={} cont_syscall_requests={}",
        ec.single_steps, ec.original_step_attempts, ec.cont_requests, ec.cont_syscall_requests
    );
    let expected = outcome.branches + ec.poll_entries;
    let rseq_emulated = if dynamic {
        ec.syscall_nrs
            .get(&(libc::SYS_rseq as u32))
            .copied()
            .unwrap_or(0)
    } else {
        0
    };
    let stepped_syscalls = ec.syscalls.saturating_sub(rseq_emulated);
    let expected_cont_syscalls = 2 * stepped_syscalls;
    let orig_ok = if dynamic {
        ec.original_step_attempts.is_none()
    } else {
        ec.original_step_attempts == Some(0)
    };
    let witness_ok = match &pmu_delta {
        Ok(delta) => {
            let pmu_ok = *delta == expected && ec.poll_entries > 0;
            println!(
                "pmu_rcb_delta={delta} expected_branches_plus_polls={expected} pmu_match={pmu_ok}"
            );
            pmu_ok
                && ec.single_steps == 0
                && orig_ok
                && ec.cont_requests == ec.cache_entries
                && ec.cache_entries == outcome.exits
                && ec.cont_syscall_requests == expected_cont_syscalls
        }
        Err(reason) => {
            println!("pmu_rcb_delta=NO_PMU ({reason}) pmu_match=false");
            false
        }
    };
    println!(
        "guest_stdout={:?}",
        String::from_utf8_lossy(&outcome.stdout)
    );
    if !outcome.stderr.is_empty() {
        println!(
            "guest_stderr={:?}",
            String::from_utf8_lossy(&outcome.stderr)
        );
    }
    if !witness_ok {
        eprintln!("WITNESS_FAIL: fail-closed translation/PMU witness check did not pass");
        return ExitCode::from(5);
    }
    ExitCode::from((outcome.exit_status & 0xff) as u8)
}
