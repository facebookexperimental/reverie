/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Demand-driven, multi-region remote ELF64 program runner.
//!
//! Runs dynamically-linked (as well as static) Linux x86-64 ELF programs from
//! `_start` through `exit`/`exit_group`. Every non-syscall guest instruction
//! executes as JIT-translated code in placed RX arenas (or dispatcher
//! emulation for `ret`, indirect transfers, `cpuid`, `xgetbv(0)`,
//! `rdtsc`/`rdtscp`, and `SYS_rseq`). Each non-emulated allowlisted Linux `syscall`
//! instruction retires natively at its original `exit_src` PC bounded strictly
//! to one 2-byte `syscall` under `PTRACE_SYSCALL` (`SyscallEntry` and
//! `SyscallExit` both verified at `exit_src + 2`, `orig_rax == nr`), after an
//! explicit `exit_kind::SYSCALL` exit. During guest execution (after spawn-time
//! arena-placement injection resets the `Checked<T>` resume counters), zero
//! `PTRACE_SINGLESTEP` calls are issued, and `program.rs` contains no
//! `planted::plant` path (`source_guard` `plant-pin`).
//!
//! Key mechanisms beyond Stage 1's single-region closure translator:
//! - Multi-region lazy admission of private, non-writable `r-xp` mappings from
//!   `/proc/<pid>/maps` (`ld.so`, main PIE, `libc.so.6`, shared objects), with
//!   generation invalidation when `mmap`/`mprotect`/`munmap`/`mremap` overlaps
//!   any admitted executable region.
//! - Multi-cluster arena placement at exec-stop (one 2 MiB RX + RW arena per
//!   address cluster, keeping every RIP-relative instruction within signed
//!   `i32` displacement reach with zero mid-run syscall injection).
//! - Demand-driven single-block translation into an append-only code cache,
//!   linking unvisited direct edges via `exit_kind::UNTRANSLATED_EDGE` and
//!   patching same-arena 4-byte `rel32` displacements in place on first hit.
//! - Remote-only [`DecodeEnvelope::RemoteSimd`] admission (the separate tracer
//!   process never touches guest XMM/YMM/ZMM/K registers; CET `rdsspd`/`rdsspq`
//!   are guarded by `check_cet_inactive()`, and unprivileged user
//!   `xsavec`/`xsave`/`fxsave`/`xrstor`/`fxrstor` cover `ld.so`'s lazy PLT
//!   resolver; MXCSR, x87, privileged `xsaves`/`xsetbv`, AMX, PKRU, FSGSBASE,
//!   `incsspq`, and system spaces stay refused by name).
//! - Tracer-side emulation of `cpuid`, `xgetbv(0)`, `rdtsc`/`rdtscp` (zero
//!   breakpoint steps, zero single steps) and explicit single-threaded syscall
//!   allowlist (`SYS_rseq` emulated as `-ENOSYS`; lifecycle and unlisted
//!   syscalls refused by name, `prctl` admitted for named options only, and
//!   a signal handler installed but never delivered, because every
//!   delivery stop refuses by name).

use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;

use liteinst_x86::Mnemonic;

use crate::decode::{DecodeEnvelope, InsnClass, NondetKind};
use crate::engine::{BlockLoc, JitEngine};
use crate::exec::{POLL_BUDGET, RunError};
use crate::indirect::{IndirectKind, ResolveError, push_crosses_page, resolve_program};
use crate::inject::{InjectError, PatchSite, inject_syscall, syscall_errno};
use crate::owned::OwnedChild;
use crate::procfs::{HostProc, ProcReader, parse_maps_line};
use crate::refuse::Refuse;
use crate::remote::checked::Checked;
use crate::remote::{
    Custody, ExitCounts, ProgramOutcome, RemoteExecutable, apply_state, choose_arena_addr,
    get_regs, get_siginfo, read_mem, regs_to_state, seam_err, set_regs, wait_stop, write_mem,
};
use crate::state::{GuestState, JitData, exit_kind};
use crate::tracee::{Errno, PtraceTracee, Tracee};
use crate::types::RegionFacts;

pub use crate::engine::{PROGRAM_ARENA_LEN, PROGRAM_CODE_CAP};
/// Maximum distance between a cluster's initial mappings that share one arena.
const CLUSTER_SPAN: u64 = 0x2000_0000;

/// Syscall admission policy for [`DynamicElfExecutable`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DynamicSyscallPolicy {
    /// Explicit single-threaded Linux/glibc allowlist; `SYS_rseq` is emulated
    /// as `-ENOSYS`; lifecycle syscalls and unlisted numbers refuse by name.
    GlibcSingleThreaded,
    /// Test-only negative control: identical to `GlibcSingleThreaded` except
    /// `SYS_write` and `SYS_writev` to fd 1 refuse `Refuse::NoHandler`.
    #[cfg(feature = "test-seams")]
    DenyWriteForControl,
}

const GLIBC_ALLOWED_SYSCALLS: &[u32] = &[
    libc::SYS_read as u32,
    libc::SYS_write as u32,
    libc::SYS_close as u32,
    libc::SYS_fstat as u32,
    libc::SYS_lseek as u32,
    libc::SYS_mmap as u32,
    libc::SYS_mprotect as u32,
    libc::SYS_munmap as u32,
    libc::SYS_brk as u32,
    libc::SYS_rt_sigaction as u32,
    libc::SYS_rt_sigprocmask as u32,
    libc::SYS_ioctl as u32,
    libc::SYS_pread64 as u32,
    libc::SYS_writev as u32,
    libc::SYS_access as u32,
    libc::SYS_mremap as u32,
    libc::SYS_getpid as u32,
    libc::SYS_exit as u32,
    libc::SYS_uname as u32,
    libc::SYS_fcntl as u32,
    libc::SYS_getcwd as u32,
    libc::SYS_readlink as u32,
    libc::SYS_getuid as u32,
    libc::SYS_getgid as u32,
    libc::SYS_geteuid as u32,
    libc::SYS_getegid as u32,
    libc::SYS_rt_sigpending as u32,
    libc::SYS_sigaltstack as u32,
    libc::SYS_arch_prctl as u32,
    libc::SYS_gettid as u32,
    libc::SYS_futex as u32,
    libc::SYS_set_tid_address as u32,
    libc::SYS_clock_gettime as u32,
    libc::SYS_exit_group as u32,
    libc::SYS_openat as u32,
    libc::SYS_newfstatat as u32,
    libc::SYS_readlinkat as u32,
    libc::SYS_faccessat as u32,
    libc::SYS_set_robust_list as u32,
    libc::SYS_prlimit64 as u32,
    libc::SYS_getrandom as u32,
    libc::SYS_statx as u32,
    libc::SYS_rseq as u32,
    libc::SYS_faccessat2 as u32,
    libc::SYS_getdents64 as u32,
    // Read-only queries ordinary programs make early: parent and
    // process-group identity, descriptor duplication, and filesystem
    // and extended-attribute questions. None of them maps memory or
    // reaches the tracer, and the kernel validates every guest pointer.
    libc::SYS_dup as u32,
    libc::SYS_getppid as u32,
    libc::SYS_getpgrp as u32,
    libc::SYS_statfs as u32,
    libc::SYS_getxattr as u32,
    libc::SYS_lgetxattr as u32,
    // Admitted for named options only; see `PRCTL_ALLOWED_OPTIONS`.
    libc::SYS_prctl as u32,
    // The name-lookup path, where a lookup daemon answers over a Unix
    // socket and passes its cache back as a descriptor. This runner
    // makes no sandbox claim, so a guest reaches whatever it could
    // reach natively. A blocking call can hang the run, which is why
    // callers own a deadline; a signal that interrupts one arrives as a
    // delivery stop and refuses by name.
    libc::SYS_socket as u32,
    libc::SYS_connect as u32,
    libc::SYS_sendto as u32,
    libc::SYS_poll as u32,
    libc::SYS_recvmsg as u32,
];

/// The `prctl` options the runner admits. A directory listing asks
/// whether a capability is in the bounding set, which is a read. The
/// rest of `prctl` is not one capability: `PR_SET_SECCOMP`,
/// `PR_SET_DUMPABLE` and `PR_SET_TSC` would each break tracing or make
/// an emulated instruction disagree with the guest, so admitting the
/// syscall wholesale would admit far more than any program here needs.
const PRCTL_ALLOWED_OPTIONS: &[u64] = &[23]; // PR_CAPBSET_READ, uapi/linux/prctl.h

/// The refusal for a signal the kernel stopped the guest to deliver, if
/// `status` is such a stop.
///
/// Installing a handler goes to the kernel like any other admitted
/// call, because ordinary programs install handlers they never receive
/// and the kernel has to report the same handler back. Delivery is
/// different: left to the kernel, the handler would be guest code
/// running untranslated. The tracer sees every delivery stop before
/// the guest does and never reinjects one, so the run ends here, with
/// the guest still stopped and nothing of the handler executed.
/// `rt_sigreturn` stays off the allowlist for the same reason. Trap and
/// syscall stops, and ptrace events, aren't delivery stops.
fn signal_delivery_refusal(status: i32) -> Option<Refuse> {
    if !libc::WIFSTOPPED(status) || (status >> 16) != 0 {
        return None;
    }
    let sig = libc::WSTOPSIG(status);
    if sig == libc::SIGTRAP || sig == (libc::SIGTRAP | 0x80) {
        return None;
    }
    Some(Refuse::SignalOwnership {
        signum: sig,
        taken: Vec::new(),
    })
}

fn lifecycle_refusal(nr: u32) -> Option<Refuse> {
    match nr {
        x if x == libc::SYS_execve as u32 || x == libc::SYS_execveat as u32 => {
            Some(Refuse::ExecSuccessor)
        }
        x if x == libc::SYS_clone as u32 => Some(Refuse::ThreadLifecycle { what: "clone" }),
        x if x == libc::SYS_fork as u32 => Some(Refuse::ThreadLifecycle { what: "fork" }),
        x if x == libc::SYS_vfork as u32 => Some(Refuse::ThreadLifecycle { what: "vfork" }),
        x if x == libc::SYS_clone3 as u32 => Some(Refuse::ThreadLifecycle { what: "clone3" }),
        _ => None,
    }
}

fn inject_err_to_refuse(e: InjectError) -> Refuse {
    if e.restored {
        e.refusal
    } else {
        Refuse::RemoteSubstrate {
            operation: "program inject: site bytes not restored",
            errno: 0,
        }
    }
}

/// Group initial `r-xp` mapping ranges into clusters within [`CLUSTER_SPAN`].
fn cluster_ranges(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.sort_unstable();
    let mut clusters: Vec<(u64, u64)> = Vec::new();
    for (s, e) in ranges {
        if let Some(last) = clusters.last_mut()
            && s.saturating_sub(last.0) <= CLUSTER_SPAN
            && e.saturating_sub(last.0) <= CLUSTER_SPAN
        {
            last.1 = last.1.max(e);
        } else {
            clusters.push((s, e));
        }
    }
    clusters
}

fn place_program_arena(
    tracee: &Checked<PtraceTracee>,
    site: &PatchSite,
    jit: &mut JitEngine,
    at: u64,
) -> Result<(), Refuse> {
    let len = PROGRAM_ARENA_LEN as u64;
    let rax = inject_syscall(
        tracee,
        site,
        libc::SYS_mmap as u64,
        [
            at,
            len,
            (libc::PROT_READ | libc::PROT_WRITE) as u64,
            (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE) as u64,
            u64::MAX,
            0,
        ],
    )
    .map_err(inject_err_to_refuse)?;
    if let Some(errno) = syscall_errno(rax) {
        return Err(Refuse::MappingPolicy {
            operation: "program arena mmap",
            errno,
        });
    }
    if rax != at {
        return Err(Refuse::MappingPolicy {
            operation: "program arena mmap address mismatch",
            errno: 0,
        });
    }
    let rax = inject_syscall(
        tracee,
        site,
        libc::SYS_mprotect as u64,
        [
            at,
            PROGRAM_CODE_CAP as u64,
            (libc::PROT_READ | libc::PROT_EXEC) as u64,
            0,
            0,
            0,
        ],
    )
    .map_err(inject_err_to_refuse)?;
    if rax != 0 {
        return Err(Refuse::MappingPolicy {
            operation: "program arena mprotect RX",
            errno: syscall_errno(rax).unwrap_or(0),
        });
    }
    // Verify both halves exist in `/proc/<pid>/maps` with exact permissions.
    let maps = HostProc
        .maps(tracee.pid())
        .map_err(|Errno(errno)| Refuse::RemoteSubstrate {
            operation: "program arena verify: read maps",
            errno,
        })?;
    let code_end = at + PROGRAM_CODE_CAP as u64;
    let data_end = at + PROGRAM_ARENA_LEN as u64;
    let (mut code_ok, mut data_ok) = (false, false);
    for line in maps.lines() {
        let m = parse_maps_line(line)?;
        if m.start <= at && m.end >= code_end && m.read && !m.write && m.exec && m.private {
            code_ok = true;
        }
        if m.start <= code_end && m.end >= data_end && m.read && m.write && !m.exec && m.private {
            data_ok = true;
        }
    }
    if !code_ok || !data_ok {
        return Err(Refuse::MappingPolicy {
            operation: "program arena verify: unexpected mapping permissions",
            errno: 0,
        });
    }
    jit.add_arena(at, |addr, bytes| {
        tracee
            .write_code(addr, bytes)
            .map_err(seam_err("program arena install common exit"))
    })
}

/// Demand-driven multi-region ELF64 executable (supports ordinary dynamically
/// linked glibc binaries as well as static ELF binaries).
pub struct DynamicElfExecutable {
    guard: Custody<PtraceTracee>,
    initial_state: GuestState,
    jit: JitEngine,
    stdout_pipe: Option<std::process::ChildStdout>,
    stderr_pipe: Option<std::process::ChildStderr>,
}

impl DynamicElfExecutable {
    /// Spawn `prog` with `args` under ptrace, stop it at its ELF entry point
    /// (`ld.so:_start` for dynamic ELFs or `_start` for static ELFs) before
    /// any guest instruction runs, place one 2 MiB RX/RW arena per initial
    /// executable address cluster, admit the entry region, and translate the
    /// entry block.
    pub fn spawn(prog: &Path, args: &[&str]) -> Result<Self, Refuse> {
        Self::spawn_with_envelope(prog, args, DecodeEnvelope::RemoteSimd)
    }

    /// As [`Self::spawn`], with an explicit [`DecodeEnvelope`].
    pub fn spawn_with_envelope(
        prog: &Path,
        args: &[&str],
        envelope: DecodeEnvelope,
    ) -> Result<Self, Refuse> {
        crate::exec::check_cet_inactive()?;
        let owned = OwnedChild::spawn_traced_elf(prog, args).map_err(|Errno(errno)| {
            Refuse::RemoteSubstrate {
                operation: "spawn dynamic elf",
                errno,
            }
        })?;
        let pid = owned.pid();
        let mut guard = Custody {
            tracee: Checked::new(PtraceTracee::new(pid)),
            owned: Some(owned),
        };
        RemoteExecutable::finish_initial_stop(&guard)?;
        let (stdout_pipe, stderr_pipe) = guard
            .owned
            .as_mut()
            .map(OwnedChild::take_output_pipes)
            .unwrap_or((None, None));
        let mut regs = get_regs(&guard.tracee)?;
        if regs.orig_rax != u64::MAX && regs.orig_rax != libc::SYS_execve as u64 {
            return Err(Refuse::RemoteSubstrate {
                operation: "dynamic elf initial stop: unexpected orig_rax",
                errno: 0,
            });
        }
        if regs.orig_rax == libc::SYS_execve as u64 {
            regs.orig_rax = u64::MAX;
            set_regs(&guard.tracee, &regs)?;
        }
        let entry_rip = regs.rip;
        let maps = HostProc
            .maps(pid)
            .map_err(|Errno(errno)| Refuse::RemoteSubstrate {
                operation: "dynamic elf spawn: read maps",
                errno,
            })?;
        let mut exec_ranges = Vec::new();
        for line in maps.lines() {
            let m = parse_maps_line(line)?;
            if m.read && !m.write && m.exec && m.private && m.path != "[vsyscall]" {
                exec_ranges.push((m.start, m.end));
            }
        }
        if exec_ranges.is_empty() {
            return Err(Refuse::UnmappedCode {
                src_pc: entry_rip,
                generation: 1,
            });
        }
        let clusters = cluster_ranges(exec_ranges);
        let site = PatchSite::capture(&guard.tracee)?;
        let mut jit = JitEngine::new(envelope);
        for (c_lo, c_hi) in clusters {
            let live_maps =
                HostProc
                    .maps(pid)
                    .map_err(|Errno(errno)| Refuse::RemoteSubstrate {
                        operation: "dynamic elf spawn: refresh maps",
                        errno,
                    })?;
            let at = choose_arena_addr(&live_maps, c_lo, c_hi, PROGRAM_ARENA_LEN as u64)?;
            place_program_arena(&guard.tracee, &site, &mut jit, at)?;
        }
        let mut exe = DynamicElfExecutable {
            guard,
            initial_state: regs_to_state(&site.regs),
            jit,
            stdout_pipe,
            stderr_pipe,
        };
        // Admit the entry region and translate the entry block up front so
        // entry-point refusals surface immediately at spawn.
        exe.ensure_block(entry_rip)?;
        Ok(exe)
    }

    pub fn pid(&self) -> i32 {
        self.guard.tracee.pid()
    }

    pub fn entry_rip(&self) -> u64 {
        self.initial_state.rip
    }

    pub fn arena_count(&self) -> usize {
        self.jit.arenas().len()
    }

    fn set_guest_regs(&self, state: &GuestState) -> Result<(), Refuse> {
        let mut regs = get_regs(&self.guard.tracee)?;
        apply_state(&mut regs, state);
        set_regs(&self.guard.tracee, &regs)
    }

    fn write_jit_data(&self, arena_idx: usize, data: &JitData) -> Result<(), Refuse> {
        write_mem(
            &self.guard.tracee,
            self.jit.arenas()[arena_idx].data_addr,
            crate::r#unsafe::jit_data_as_bytes(data),
        )
    }

    fn read_jit_data(&self, arena_idx: usize) -> Result<JitData, Refuse> {
        let mut buf = vec![0u8; core::mem::size_of::<JitData>()];
        read_mem(&self.guard.tracee, self.jit.arenas()[arena_idx].data_addr, &mut buf)?;
        Ok(crate::r#unsafe::jit_data_from_bytes(&buf))
    }

    /// Ensure the executable mapping containing `pc` is admitted, and return its
    /// region's base, reading `/proc/<pid>/maps` on first entry and refusing
    /// writable, shared, unmapped, or JIT-arena addresses by name.
    fn ensure_region(&mut self, pc: u64) -> Result<u64, Refuse> {
        if let Some(base) = self.jit.find_region_base(pc) {
            return Ok(base);
        }
        if self.jit.arenas().iter().any(|a| a.contains_addr(pc)) {
            return Err(Refuse::SelfModifyingOrWritableCode { src: pc });
        }
        let pid = self.guard.tracee.pid();
        let maps = HostProc
            .maps(pid)
            .map_err(|Errno(errno)| Refuse::RemoteSubstrate {
                operation: "dynamic elf admit: read maps",
                errno,
            })?;
        let mut found = None;
        for line in maps.lines() {
            let m = parse_maps_line(line)?;
            if m.start <= pc && pc < m.end {
                found = Some((m.start, m.end, m.read, m.write, m.exec, m.private));
                break;
            }
        }
        let Some((m_start, m_end, m_read, m_write, m_exec, m_private)) = found else {
            return Err(Refuse::UnmappedCode {
                src_pc: pc,
                generation: self.jit.generation().0,
            });
        };
        if !m_read || m_write || !m_exec || !m_private {
            return Err(Refuse::SelfModifyingOrWritableCode { src: m_start });
        }
        let len = usize::try_from(m_end - m_start).map_err(|_| Refuse::BudgetExceeded {
            what: "dynamic elf code region size",
        })?;
        let mut bytes = vec![0u8; len];
        read_mem(&self.guard.tracee, m_start, &mut bytes)?;
        let region = RegionFacts {
            base: m_start,
            bytes,
            generation: self.jit.generation(),
            immutable_private: true,
        };
        self.jit.admit_region(region);
        Ok(m_start)
    }

    /// Ensure the single basic block at `src_pc` is translated and installed.
    fn ensure_block(&mut self, src_pc: u64) -> Result<BlockLoc, Refuse> {
        if let Some(loc) = self.jit.block(src_pc) {
            return Ok(loc);
        }
        let region_base = self.ensure_region(src_pc)?;
        self.jit.translate_block(region_base, src_pc, |addr, bytes| {
            self.guard
                .tracee
                .write_code(addr, bytes)
                .map_err(|Errno(errno)| Refuse::CodeInstall {
                    src_pc,
                    reason: "program block write_code",
                    errno,
                })
        })
    }

    fn step_normal_syscall(
        &self,
        mut state: GuestState,
        exit_src: u64,
        nr: u32,
    ) -> Result<GuestState, RunError> {
        state.rip = exit_src;
        self.set_guest_regs(&state)?;
        for is_entry in [true, false] {
            self.guard
                .tracee
                .cont_syscall(0)
                .map_err(seam_err("program PTRACE_SYSCALL"))?;
            let status = wait_stop(&self.guard.tracee)?;
            if let Some(refusal) = signal_delivery_refusal(status) {
                return Err(refusal.into());
            }
            if !libc::WIFSTOPPED(status)
                || libc::WSTOPSIG(status) != (libc::SIGTRAP | 0x80)
                || (status >> 16) != 0
            {
                return Err(Refuse::RemoteSubstrate {
                    operation: if is_entry {
                        "program syscall: unexpected entry stop"
                    } else {
                        "program syscall: unexpected exit stop"
                    },
                    errno: 0,
                }
                .into());
            }
            let regs = get_regs(&self.guard.tracee)?;
            if regs.rip != exit_src.wrapping_add(2) {
                return Err(Refuse::RemoteSubstrate {
                    operation: "program syscall: stop rip is not exit_src + 2",
                    errno: 0,
                }
                .into());
            }
            if is_entry && regs.orig_rax as u32 != nr {
                return Err(Refuse::RemoteSubstrate {
                    operation: "program syscall: orig_rax mismatch at entry",
                    errno: 0,
                }
                .into());
            }
            if !is_entry {
                return Ok(regs_to_state(&regs));
            }
        }
        unreachable!()
    }

    fn step_exit_syscall(
        &self,
        mut state: GuestState,
        exit_src: u64,
        nr: u32,
    ) -> Result<i32, RunError> {
        state.rip = exit_src;
        self.set_guest_regs(&state)?;
        self.guard
            .tracee
            .cont_syscall(0)
            .map_err(seam_err("program PTRACE_SYSCALL (exit entry)"))?;
        let status = wait_stop(&self.guard.tracee)?;
        if let Some(refusal) = signal_delivery_refusal(status) {
            return Err(refusal.into());
        }
        if !libc::WIFSTOPPED(status)
            || libc::WSTOPSIG(status) != (libc::SIGTRAP | 0x80)
            || (status >> 16) != 0
        {
            return Err(Refuse::RemoteSubstrate {
                operation: "program exit syscall: unexpected entry stop",
                errno: 0,
            }
            .into());
        }
        let regs = get_regs(&self.guard.tracee)?;
        if regs.orig_rax as u32 != nr || regs.rip != exit_src.wrapping_add(2) {
            return Err(Refuse::RemoteSubstrate {
                operation: "program exit syscall: entry provenance mismatch",
                errno: 0,
            }
            .into());
        }
        self.guard
            .tracee
            .cont_syscall(0)
            .map_err(seam_err("program PTRACE_SYSCALL (exit finish)"))?;
        let status = wait_stop(&self.guard.tracee)?;
        if let Some(refusal) = signal_delivery_refusal(status) {
            return Err(refusal.into());
        }
        if !libc::WIFEXITED(status) {
            return Err(Refuse::RemoteSubstrate {
                operation: "program exit syscall: guest did not exit cleanly",
                errno: 0,
            }
            .into());
        }
        Ok(libc::WEXITSTATUS(status))
    }

    fn run_loop(
        &mut self,
        policy: DynamicSyscallPolicy,
    ) -> Result<(i32, u64, u64, u64, ExitCounts), RunError> {
        let mut state = self.initial_state;
        let mut exits: u64 = 0;
        let mut tot_branches: u64 = 0;
        let mut tot_instructions: u64 = 0;
        let mut poll_remaining = POLL_BUDGET;
        let mut counts = ExitCounts {
            initial_blocks_translated: self.jit.block_count(),
            ..Default::default()
        };
        let mut discovered: BTreeSet<u64> = BTreeSet::new();
        self.guard.tracee.reset_resume_counts();

        loop {
            let BlockLoc {
                arena: arena_idx,
                pc: gen_entry,
            } = self.ensure_block(state.rip)?;
            let code_lo = self.jit.arenas()[arena_idx].code_base;
            let code_hi = code_lo.wrapping_add(self.jit.arenas()[arena_idx].cursor as u64);
            if gen_entry < code_lo || gen_entry >= code_hi {
                return Err(Refuse::RemoteSubstrate {
                    operation: "program entry outside translated code cache",
                    errno: 0,
                }
                .into());
            }

            let seeded_poll = poll_remaining;
            let mut fresh = JitData::new(state);
            fresh.branch_count = tot_branches;
            fresh.instruction_count = tot_instructions;
            fresh.poll_remaining = seeded_poll;
            self.write_jit_data(arena_idx, &fresh)?;

            let mut entry_state = state;
            entry_state.rip = gen_entry;
            self.set_guest_regs(&entry_state)?;
            counts.cache_entries += 1;
            self.guard
                .tracee
                .cont(0)
                .map_err(seam_err("program PTRACE_CONT"))?;

            let status = wait_stop(&self.guard.tracee)?;
            if let Some(refusal) = signal_delivery_refusal(status) {
                return Err(refusal.into());
            }
            if !libc::WIFSTOPPED(status) {
                return Err(Refuse::RemoteSubstrate {
                    operation: "program guest ended unexpectedly inside cache",
                    errno: 0,
                }
                .into());
            }
            let sig = libc::WSTOPSIG(status);
            let regs = get_regs(&self.guard.tracee)?;
            let si = get_siginfo(&self.guard.tracee)?;
            const SI_KERNEL: i32 = 0x80;
            let expected_trap_rip = self.jit.arenas()[arena_idx]
                .common_exit_trap_pc
                .wrapping_add(1);
            if sig != libc::SIGTRAP
                || (status >> 16) != 0
                || si.si_code != SI_KERNEL
                || regs.rip != expected_trap_rip
            {
                return Err(Refuse::RemoteSubstrate {
                    operation: "program unexpected stop inside translated cache",
                    errno: sig,
                }
                .into());
            }

            let data = self.read_jit_data(arena_idx)?;
            state = data.state;
            exits += 1;
            counts.poll_entries += seeded_poll.wrapping_sub(data.poll_remaining);
            poll_remaining = data.poll_remaining;
            tot_branches = data.branch_count;
            tot_instructions = data.instruction_count;

            match data.exit_kind {
                exit_kind::UNTRANSLATED_EDGE => {
                    counts.untranslated_edges += 1;
                    let target_pc = data.exit_src;
                    let disp_addr = data.exit_next;
                    // The one cache address that outlives a translation.
                    // If this translation evicts, the displacement names
                    // dead code and the edge isn't patched.
                    let epoch = self.jit.cache_epoch();
                    self.ensure_block(target_pc)?;
                    let patched = self.jit.link_edge(
                        arena_idx,
                        epoch,
                        disp_addr,
                        target_pc,
                        |addr, d| {
                            self.guard.tracee.write_code(addr, d).map_err(|Errno(errno)| {
                                Refuse::CodeInstall {
                                    src_pc: target_pc,
                                    reason: "program direct-edge rel32 patch",
                                    errno,
                                }
                            })
                        },
                    )?;
                    counts.edges_patched += u64::from(patched);
                    state.rip = target_pc;
                }
                exit_kind::RETURN => {
                    counts.returns += 1;
                    let mut buf = [0u8; 8];
                    read_mem(&self.guard.tracee, state.rsp, &mut buf)?;
                    let target = u64::from_ne_bytes(buf);
                    state.rsp = state.rsp.wrapping_add(8).wrapping_add(data.exit_next);
                    state.rip = target;
                }
                exit_kind::INDIRECT => {
                    counts.indirects += 1;
                    let src = data.exit_src;
                    state.rip = src;
                    let insn = self
                        .jit
                        .terminator(src)
                        .cloned()
                        .ok_or(Refuse::IndirectUnresolved { src_pc: src })?;
                    let mut failed = None;
                    let mut reader = |a: u64| {
                        let mut buf = [0u8; 8];
                        match read_mem(&self.guard.tracee, a, &mut buf) {
                            Ok(()) => Some(u64::from_le_bytes(buf)),
                            Err(e) => {
                                failed = Some(e);
                                None
                            }
                        }
                    };
                    let r = match resolve_program(
                        &insn.instruction,
                        insn.pc,
                        insn.len,
                        &state,
                        &mut reader,
                    ) {
                        Ok(r) => r,
                        Err(ResolveError::Unsupported) => {
                            return Err(Refuse::IndirectUnresolved { src_pc: src }.into());
                        }
                        Err(ResolveError::ReadFault { .. }) => {
                            return Err(failed
                                .unwrap_or(Refuse::RemoteSubstrate {
                                    operation: "program indirect memory read fault",
                                    errno: libc::EFAULT,
                                })
                                .into());
                        }
                        Err(ResolveError::AddressSize32) => {
                            return Err(Refuse::IndirectAddressSize32 {
                                src_pc: src,
                                bytes: Vec::new(),
                            }
                            .into());
                        }
                    };
                    if r.kind == IndirectKind::Call && push_crosses_page(state.rsp) {
                        return Err(Refuse::IndirectPushCrossesPage {
                            src_pc: src,
                            slot: state.rsp.wrapping_sub(8),
                        }
                        .into());
                    }
                    // Admit and translate target BEFORE pushing call return address.
                    let is_new_target = self.jit.block(r.target).is_none();
                    self.ensure_block(r.target)?;
                    if is_new_target && discovered.insert(r.target) {
                        counts.discovered_indirect_targets.push(r.target);
                    }
                    if r.kind == IndirectKind::Call {
                        let slot = state.rsp.wrapping_sub(8);
                        write_mem(&self.guard.tracee, slot, &r.next_ip.to_le_bytes())?;
                        state.rsp = slot;
                    }
                    state.rip = r.target;
                }
                exit_kind::POLL => {
                    counts.polls += 1;
                    poll_remaining = POLL_BUDGET;
                    state.rip = data.exit_src;
                }
                exit_kind::NONDET => {
                    counts.nondets += 1;
                    let src = data.exit_src;
                    let next = data.exit_next;
                    let kind = self
                        .jit
                        .terminator(src)
                        .and_then(|t| match t.class {
                            InsnClass::Nondet(k) => Some(k),
                            _ => None,
                        })
                        .ok_or(Refuse::NoHandler { src_pc: src })?;
                    match kind {
                        NondetKind::Cpuid => {
                            *counts.nondet_kinds.entry("cpuid").or_insert(0) += 1;
                            let r = core::arch::x86_64::__cpuid_count(
                                state.rax as u32,
                                state.rcx as u32,
                            );
                            state.rax = u64::from(r.eax);
                            state.rbx = u64::from(r.ebx);
                            state.rcx = u64::from(r.ecx);
                            state.rdx = u64::from(r.edx);
                        }
                        NondetKind::Xgetbv => {
                            if (state.rcx as u32) != 0 {
                                return Err(Refuse::NoHandler { src_pc: src }.into());
                            }
                            let Some(xcr0) = crate::r#unsafe::read_xcr0() else {
                                return Err(Refuse::NoHandler { src_pc: src }.into());
                            };
                            *counts.nondet_kinds.entry("xgetbv").or_insert(0) += 1;
                            state.rax = xcr0 & 0xffff_ffff;
                            state.rdx = xcr0 >> 32;
                        }
                        NondetKind::Rdtsc => {
                            *counts.nondet_kinds.entry("rdtsc").or_insert(0) += 1;
                            let tsc = crate::r#unsafe::read_rdtsc();
                            state.rax = tsc & 0xffff_ffff;
                            state.rdx = tsc >> 32;
                        }
                        NondetKind::Rdtscp => {
                            *counts.nondet_kinds.entry("rdtscp").or_insert(0) += 1;
                            let (tsc, aux) = crate::r#unsafe::read_rdtscp();
                            state.rax = tsc & 0xffff_ffff;
                            state.rdx = tsc >> 32;
                            state.rcx = u64::from(aux);
                        }
                        _ => return Err(Refuse::NoHandler { src_pc: src }.into()),
                    }
                    state.rip = next;
                    tot_instructions += 1;
                }
                exit_kind::SYSCALL => {
                    let src = data.exit_src;
                    let next = data.exit_next;
                    state.rip = src;
                    let mnemonic = self
                        .jit
                        .terminator(src)
                        .map(|t| t.instruction.mnemonic());
                    match mnemonic {
                        Some(Mnemonic::Syscall) => {}
                        Some(Mnemonic::Sysenter) => {
                            return Err(Refuse::Arch {
                                what: "sysenter compat entry outside envelope",
                            }
                            .into());
                        }
                        Some(Mnemonic::Int) => {
                            return Err(Refuse::Arch {
                                what: "ia32 compat syscall entry outside envelope",
                            }
                            .into());
                        }
                        _ => {
                            return Err(Refuse::Unrelocatable {
                                src_pc: src,
                                reason: "syscall entry kind outside envelope",
                            }
                            .into());
                        }
                    }
                    let nr = state.rax as u32;
                    if let Some(refusal) = lifecycle_refusal(nr) {
                        return Err(refusal.into());
                    }
                    #[cfg(feature = "test-seams")]
                    if policy == DynamicSyscallPolicy::DenyWriteForControl
                        && (nr == libc::SYS_write as u32 || nr == libc::SYS_writev as u32)
                        && state.rdi == 1
                    {
                        return Err(Refuse::NoHandler { src_pc: src }.into());
                    }
                    #[cfg(not(feature = "test-seams"))]
                    let _ = policy;
                    if !GLIBC_ALLOWED_SYSCALLS.contains(&nr) {
                        return Err(Refuse::SyscallNotAllowed { src_pc: src, nr }.into());
                    }
                    // `rt_sigaction` reaches the kernel whether it queries,
                    // ignores or installs a handler. Delivery is where the
                    // runner stops; see `signal_delivery_refusal`.
                    if nr == libc::SYS_prctl as u32
                        && !PRCTL_ALLOWED_OPTIONS.contains(&state.rdi)
                    {
                        return Err(Refuse::SyscallArgumentNotAllowed {
                            src_pc: src,
                            nr,
                            argument: state.rdi,
                        }
                        .into());
                    }
                    // Refuse fixed-destination / dontunmap mremap by name:
                    // `r8` can target arbitrary virtual addresses (including
                    // placed JIT arenas or admitted code regions) without
                    // matching `[rdi, rdi + rsi)`.
                    const MREMAP_FIXED: u64 = 2; // uapi/linux/mman.h
                    const MREMAP_DONTUNMAP: u64 = 4; // uapi/linux/mman.h
                    if nr == libc::SYS_mremap as u32
                        && (state.r10 & (MREMAP_FIXED | MREMAP_DONTUNMAP)) != 0
                    {
                        return Err(Refuse::MappingPolicy {
                            operation: "mremap MREMAP_FIXED/MREMAP_DONTUNMAP unadmitted",
                            errno: 0,
                        }
                        .into());
                    }
                    // Guard our placed JIT arenas from guest unmap/remap/mprotect.
                    // For `mremap`, cover max(old_size, new_size) so an in-place
                    // expansion cannot grow into an adjacent JIT arena.
                    let is_map_mut = nr == libc::SYS_mmap as u32
                        || nr == libc::SYS_mprotect as u32
                        || nr == libc::SYS_munmap as u32
                        || nr == libc::SYS_mremap as u32;
                    let guard_len = if nr == libc::SYS_mremap as u32 {
                        state.rsi.max(state.rdx)
                    } else {
                        state.rsi
                    };
                    if is_map_mut && state.rdi != 0 && guard_len > 0 {
                        let end = state.rdi.saturating_add(guard_len);
                        if self.jit.arenas().iter().any(|a| a.overlaps(state.rdi, end)) {
                            return Err(Refuse::MappingPolicy {
                                operation: "guest mapping syscall overlaps JIT arena",
                                errno: 0,
                            }
                            .into());
                        }
                    }
                    if nr == libc::SYS_exit as u32 || nr == libc::SYS_exit_group as u32 {
                        let code = self.step_exit_syscall(state, src, nr)?;
                        tot_instructions += 1;
                        counts.syscalls += 1;
                        *counts.syscall_nrs.entry(nr).or_insert(0) += 1;
                        counts.blocks_translated = self.jit.translations();
                        counts.blocks_live = self.jit.block_count();
                        counts.cache_flushes = self.jit.cache_flushes();
                        counts.regions_admitted = self.jit.region_count();
                        counts.arenas_placed = self.jit.arenas().len();
                        counts.single_steps = self.guard.tracee.single_step_calls();
                        counts.cont_requests = self.guard.tracee.cont_calls();
                        counts.cont_syscall_requests = self.guard.tracee.cont_syscall_calls();
                        counts.original_step_attempts = None;
                        return Ok((code, tot_branches, tot_instructions, exits, counts));
                    }
                    if nr == libc::SYS_rseq as u32 {
                        // Do not register native guest rseq_cs IP ranges that
                        // cannot match translated cache PCs; glibc falls back
                        // cleanly on -ENOSYS.
                        state.rax = (-libc::ENOSYS as i64) as u64;
                        state.rcx = next;
                        state.r11 = state.rflags;
                        state.rip = next;
                        tot_instructions += 1;
                        counts.syscalls += 1;
                        *counts.syscall_nrs.entry(nr).or_insert(0) += 1;
                        continue;
                    }
                    let req_addr = state.rdi;
                    let req_len = state.rsi;
                    let req_new_len = state.rdx;
                    state = self.step_normal_syscall(state, src, nr)?;
                    tot_instructions += 1;
                    counts.syscalls += 1;
                    *counts.syscall_nrs.entry(nr).or_insert(0) += 1;
                    if is_map_mut && syscall_errno(state.rax).is_none() {
                        if req_len > 0 {
                            let eff_addr = if nr == libc::SYS_mmap as u32 && req_addr == 0 {
                                state.rax
                            } else {
                                req_addr
                            };
                            self.jit.invalidate_overlapping_regions(
                                eff_addr,
                                eff_addr.saturating_add(req_len),
                            );
                        }
                        if nr == libc::SYS_mremap as u32 && req_new_len > 0 {
                            self.jit.invalidate_overlapping_regions(
                                state.rax,
                                state.rax.saturating_add(req_new_len),
                            );
                        }
                    }
                }
                other => {
                    return Err(Refuse::Unrelocatable {
                        src_pc: data.exit_src,
                        reason: if other == 0 {
                            "program cache returned without exit kind"
                        } else {
                            "program unknown exit kind"
                        },
                    }
                    .into());
                }
            }
        }
    }

    /// Run the program through `liteinst-jit`, draining stdout and stderr
    /// concurrently and returning both the result and any captured output.
    pub fn run_with_output(
        mut self,
        policy: DynamicSyscallPolicy,
    ) -> (Result<ProgramOutcome, RunError>, Vec<u8>, Vec<u8>) {
        let out_pipe = self.stdout_pipe.take();
        let err_pipe = self.stderr_pipe.take();
        let out_reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut p) = out_pipe {
                let _ = p.read_to_end(&mut buf);
            }
            buf
        });
        let err_reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut p) = err_pipe {
                let _ = p.read_to_end(&mut buf);
            }
            buf
        });
        let entry_rip = self.initial_state.rip;
        let arena_code_base = self.jit.arenas().first().map_or(0, |a| a.code_base);
        let region_base = self.jit.find_region_base(entry_rip).unwrap_or(0);
        let region_len = self.jit.region_len(region_base);
        let run_res = self.run_loop(policy);
        // Tear down child on error/refusal BEFORE joining pipe readers.
        drop(self.guard);
        let stdout = out_reader.join().unwrap_or_default();
        let stderr = err_reader.join().unwrap_or_default();
        let res = run_res.map(
            |(exit_status, branches, instructions, exits, exit_counts)| ProgramOutcome {
                exit_status,
                stdout: stdout.clone(),
                stderr: stderr.clone(),
                branches,
                instructions,
                exits,
                exit_counts,
                entry_rip,
                arena_code_base,
                region_base,
                region_len,
            },
        );
        (res, stdout, stderr)
    }

    pub fn run(self, policy: DynamicSyscallPolicy) -> Result<ProgramOutcome, RunError> {
        self.run_with_output(policy).0
    }

    /// Test seam: make the code cache fill sooner, so an ordinary
    /// guest evicts it. The cap only goes down, and arenas keep their
    /// physical size and placement.
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn lower_code_cap_for_test(&mut self, cap: usize) {
        self.jit.lower_code_cap(cap);
    }

    /// Negative control (test-seams only): bypass all JIT arenas and run the
    /// spawned dynamic ELF natively from `_start` to exit, returning zero JIT
    /// counts alongside real stdout/exit status so the witness verifier can be
    /// proven to reject bypassed execution.
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn run_native_bypass_control_for_test(mut self) -> Result<ProgramOutcome, RunError> {
        let out_pipe = self.stdout_pipe.take();
        let err_pipe = self.stderr_pipe.take();
        let out_reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut p) = out_pipe {
                let _ = p.read_to_end(&mut buf);
            }
            buf
        });
        let err_reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut p) = err_pipe {
                let _ = p.read_to_end(&mut buf);
            }
            buf
        });
        let entry_rip = self.initial_state.rip;
        let arena_code_base = self.jit.arenas().first().map_or(0, |a| a.code_base);
        let region_base = self.jit.find_region_base(entry_rip).unwrap_or(0);
        let region_len = self.jit.region_len(region_base);
        let exit_res = (|| -> Result<i32, RunError> {
            self.set_guest_regs(&self.initial_state)?;
            loop {
                self.guard
                    .tracee
                    .cont(0)
                    .map_err(seam_err("dynamic bypass PTRACE_CONT"))?;
                let status = wait_stop(&self.guard.tracee)?;
                if libc::WIFEXITED(status) {
                    return Ok(libc::WEXITSTATUS(status));
                }
                if !libc::WIFSTOPPED(status) {
                    return Err(Refuse::RemoteSubstrate {
                        operation: "dynamic bypass control: unexpected status",
                        errno: 0,
                    }
                    .into());
                }
            }
        })();
        drop(self.guard);
        let stdout = out_reader.join().unwrap_or_default();
        let stderr = err_reader.join().unwrap_or_default();
        let exit_status = exit_res?;
        Ok(ProgramOutcome {
            exit_status,
            stdout,
            stderr,
            branches: 0,
            instructions: 0,
            exits: 0,
            exit_counts: ExitCounts::default(),
            entry_rip,
            arena_code_base,
            region_base,
            region_len,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cluster_ranges_groups_nearby_libs_and_splits_distant_pie() {
        let clusters = cluster_ranges(vec![
            (0x5555_5555_4000, 0x5555_5555_6000),
            (0x7f00_0010_0000, 0x7f00_0012_9000),
            (0x7f00_0020_0000, 0x7f00_0037_6000),
        ]);
        assert_eq!(
            clusters,
            vec![
                (0x5555_5555_4000, 0x5555_5555_6000),
                (0x7f00_0010_0000, 0x7f00_0037_6000),
            ]
        );
    }

    #[test]
    fn only_delivery_stops_refuse_as_signals() {
        // `wait` stop status: low byte 0x7f, signal in the next byte,
        // ptrace event above that.
        let stopped = |sig: i32, event: i32| (event << 16) | (sig << 8) | 0x7f;
        assert_eq!(
            signal_delivery_refusal(stopped(libc::SIGSEGV, 0)),
            Some(Refuse::SignalOwnership {
                signum: libc::SIGSEGV,
                taken: Vec::new(),
            })
        );
        assert_eq!(
            signal_delivery_refusal(stopped(libc::SIGCHLD, 0)),
            Some(Refuse::SignalOwnership {
                signum: libc::SIGCHLD,
                taken: Vec::new(),
            })
        );
        // The cache trap, a syscall stop and a ptrace event keep their
        // own handling, and an exit isn't a stop at all.
        assert_eq!(signal_delivery_refusal(stopped(libc::SIGTRAP, 0)), None);
        assert_eq!(
            signal_delivery_refusal(stopped(libc::SIGTRAP | 0x80, 0)),
            None
        );
        assert_eq!(signal_delivery_refusal(stopped(libc::SIGTRAP, 3)), None);
        assert_eq!(signal_delivery_refusal(3 << 8), None);
    }
}
