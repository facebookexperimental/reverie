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
//!   syscalls refused by name).

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use iced_x86::Encoder;
use liteinst_x86::{ConditionCode, Mnemonic};

use crate::decode::{DecodeEnvelope, DecodedInsn, InsnClass, NondetKind, SupportedDecoder};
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
use crate::state::{
    GuestState, JitData, OFF_BRANCH_COUNT, OFF_EXIT_KIND, OFF_EXIT_NEXT, OFF_EXIT_SRC,
    OFF_HOST_R12, OFF_HOST_R13, OFF_HOST_R14, OFF_HOST_R15, OFF_HOST_RBP, OFF_HOST_RBX,
    OFF_HOST_RSP, OFF_INSTRUCTION_COUNT, OFF_POLL, OFF_SCRATCH, OFF_SPILL_FLAGS, OFF_SPILL_RAX,
    OFF_STATE, SCRATCH_LEN, ST_R8, ST_R9, ST_R10, ST_R11, ST_R12, ST_R13, ST_R14, ST_R15, ST_RAX,
    ST_RBP, ST_RBX, ST_RCX, ST_RDI, ST_RDX, ST_RFLAGS, ST_RSI, ST_RSP, exit_kind,
};
use crate::tracee::{Errno, PtraceTracee, Tracee};
use crate::translate::{Block, MAX_INSNS_PER_BLOCK, Terminator};
use crate::types::{Generation, RegionFacts};

const PAGE: usize = 4096;
/// Per-cluster executable code cache capacity (2 MiB).
pub const PROGRAM_CODE_CAP: usize = 2 << 20;
/// Total per-cluster arena length: 2 MiB RX code + 256 KiB RW `JitData`.
pub const PROGRAM_ARENA_LEN: usize = PROGRAM_CODE_CAP + 64 * PAGE;
/// Maximum distance between a cluster's initial mappings that share one arena.
const CLUSTER_SPAN: u64 = 0x2000_0000;
/// Maximum distance from a placed arena to a guest region for safe rel32 reach.
const ARENA_MAX_REACH: u64 = 0x7000_0000;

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
];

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

fn cc_value(cc: ConditionCode) -> Option<u8> {
    Some(match cc {
        ConditionCode::o => 0,
        ConditionCode::no => 1,
        ConditionCode::b => 2,
        ConditionCode::ae => 3,
        ConditionCode::e => 4,
        ConditionCode::ne => 5,
        ConditionCode::be => 6,
        ConditionCode::a => 7,
        ConditionCode::s => 8,
        ConditionCode::ns => 9,
        ConditionCode::p => 10,
        ConditionCode::np => 11,
        ConditionCode::l => 12,
        ConditionCode::ge => 13,
        ConditionCode::le => 14,
        ConditionCode::g => 15,
        _ => return None,
    })
}

/// One placed 2 MiB RX + 256 KiB RW arena covering an address cluster.
struct ProgramArena {
    code_base: u64,
    data_addr: u64,
    common_exit_pc: u64,
    /// Exact address of the final `0xcc` byte inside `common_exit`.
    common_exit_trap_pc: u64,
    /// Cursor right after `common_exit`, where reset clears back to.
    reset_cursor: usize,
    /// Append cursor inside `[0, PROGRAM_CODE_CAP)`.
    cursor: usize,
}

impl ProgramArena {
    fn contains_addr(&self, addr: u64) -> bool {
        addr >= self.code_base && addr < self.code_base + PROGRAM_ARENA_LEN as u64
    }

    fn overlaps(&self, start: u64, end: u64) -> bool {
        start < self.code_base + PROGRAM_ARENA_LEN as u64 && self.code_base < end
    }

    fn in_rel32_reach_of(&self, region_start: u64, region_end: u64) -> bool {
        let arena_end = self.code_base + PROGRAM_ARENA_LEN as u64;
        self.code_base.abs_diff(region_start) <= ARENA_MAX_REACH
            && self.code_base.abs_diff(region_end) <= ARENA_MAX_REACH
            && arena_end.abs_diff(region_start) <= ARENA_MAX_REACH
            && arena_end.abs_diff(region_end) <= ARENA_MAX_REACH
    }
}

/// Byte emitter targeting an append offset inside one [`ProgramArena`].
struct BlockEmitter {
    buf: Vec<u8>,
    gen_base: u64,
    data_addr: u64,
    common_exit_pc: u64,
}

impl BlockEmitter {
    fn new(gen_base: u64, data_addr: u64, common_exit_pc: u64) -> Self {
        Self {
            buf: Vec::with_capacity(512),
            gen_base,
            data_addr,
            common_exit_pc,
        }
    }

    fn pc(&self) -> u64 {
        self.gen_base.wrapping_add(self.buf.len() as u64)
    }

    fn field(&self, off: usize) -> u64 {
        self.data_addr.wrapping_add(off as u64)
    }

    fn disp_to(&self, target: u64, insn_len: u64) -> Result<i32, Refuse> {
        let next = self.pc().wrapping_add(insn_len);
        let d = target.wrapping_sub(next) as i64;
        i32::try_from(d).map_err(|_| Refuse::Unrelocatable {
            src_pc: 0,
            reason: "program cache target out of rel32 reach",
        })
    }

    fn disp(&self, field_off: usize, insn_len: u64) -> Result<i32, Refuse> {
        self.disp_to(self.field(field_off), insn_len)
    }

    fn mov_mem_rax(&mut self, off: usize) -> Result<(), Refuse> {
        let d = self.disp(off, 7)?;
        self.buf.extend_from_slice(&[0x48, 0x89, 0x05]);
        self.buf.extend_from_slice(&d.to_le_bytes());
        Ok(())
    }

    fn mov_rax_mem(&mut self, off: usize) -> Result<(), Refuse> {
        let d = self.disp(off, 7)?;
        self.buf.extend_from_slice(&[0x48, 0x8b, 0x05]);
        self.buf.extend_from_slice(&d.to_le_bytes());
        Ok(())
    }

    fn mov_mem_reg(&mut self, off: usize, reg: u8) -> Result<(), Refuse> {
        let d = self.disp(off, 7)?;
        let rex = 0x48 | if reg >= 8 { 0x04 } else { 0 };
        let modrm = 0x05 | ((reg & 7) << 3);
        self.buf.extend_from_slice(&[rex, 0x89, modrm]);
        self.buf.extend_from_slice(&d.to_le_bytes());
        Ok(())
    }

    fn mov_reg_mem(&mut self, off: usize, reg: u8) -> Result<(), Refuse> {
        let d = self.disp(off, 7)?;
        let rex = 0x48 | if reg >= 8 { 0x04 } else { 0 };
        let modrm = 0x05 | ((reg & 7) << 3);
        self.buf.extend_from_slice(&[rex, 0x8b, modrm]);
        self.buf.extend_from_slice(&d.to_le_bytes());
        Ok(())
    }

    fn jmp_abs(&mut self, target: u64) -> Result<(), Refuse> {
        let d = self.disp_to(target, 5)?;
        self.buf.push(0xe9);
        self.buf.extend_from_slice(&d.to_le_bytes());
        Ok(())
    }

    /// Emit a placeholder `jmp rel32` and return the buffer offset of its
    /// 4-byte displacement (for local or later in-place patching).
    fn jmp_placeholder(&mut self) -> usize {
        self.buf.push(0xe9);
        let off = self.buf.len();
        self.buf.extend_from_slice(&[0; 4]);
        off
    }

    fn patch_rel32(&mut self, disp_off: usize, target_pc: u64) -> Result<(), Refuse> {
        let next = self.gen_base.wrapping_add(disp_off as u64).wrapping_add(4);
        let d =
            i32::try_from(target_pc.wrapping_sub(next) as i64).map_err(|_| Refuse::Unrelocatable {
                src_pc: 0,
                reason: "program local fixup out of rel32 reach",
            })?;
        self.buf[disp_off..disp_off + 4].copy_from_slice(&d.to_le_bytes());
        Ok(())
    }

    fn emit_exit_stub(&mut self, kind: u64, src: u64, next: u64) -> Result<(), Refuse> {
        self.mov_mem_rax(OFF_SPILL_RAX)?;
        for (off, val) in [
            (OFF_EXIT_KIND, kind),
            (OFF_EXIT_SRC, src),
            (OFF_EXIT_NEXT, next),
        ] {
            self.buf.extend_from_slice(&[0x48, 0xb8]);
            self.buf.extend_from_slice(&val.to_le_bytes());
            self.mov_mem_rax(off)?;
        }
        self.mov_rax_mem(OFF_SPILL_RAX)?;
        self.jmp_abs(self.common_exit_pc)
    }

    fn emit_credit_stub(&mut self, counter_off: usize, amount: u64) -> Result<(), Refuse> {
        self.mov_mem_rax(OFF_SPILL_RAX)?;
        self.buf.extend_from_slice(&[0x0f, 0x90, 0xc0]); // seto al
        self.buf.push(0x9f); // lahf
        self.mov_mem_rax(OFF_SPILL_FLAGS)?;
        if amount == 1 {
            let d = self.disp(counter_off, 7)?;
            self.buf.extend_from_slice(&[0x48, 0xff, 0x05]);
            self.buf.extend_from_slice(&d.to_le_bytes());
        } else if let Ok(v) = i8::try_from(i64::try_from(amount).unwrap_or(i64::MAX)) {
            let d = self.disp(counter_off, 8)?;
            self.buf.extend_from_slice(&[0x48, 0x83, 0x05]);
            self.buf.extend_from_slice(&d.to_le_bytes());
            self.buf.push(v as u8);
        } else {
            let v = i32::try_from(amount).map_err(|_| Refuse::BudgetExceeded {
                what: "block instruction count",
            })?;
            let d = self.disp(counter_off, 11)?;
            self.buf.extend_from_slice(&[0x48, 0x81, 0x05]);
            self.buf.extend_from_slice(&d.to_le_bytes());
            self.buf.extend_from_slice(&v.to_le_bytes());
        }
        self.mov_rax_mem(OFF_SPILL_FLAGS)?;
        self.buf.extend_from_slice(&[0x04, 0x7f]); // add al, 0x7f (OF)
        self.buf.push(0x9e); // sahf
        self.mov_rax_mem(OFF_SPILL_RAX)
    }

    /// Emit the block-head poll stub (`dec [OFF_POLL]; jnz +22; ...`),
    /// returning the buffer offset of the `jmp poll_exit` displacement.
    fn emit_poll_stub(&mut self) -> Result<usize, Refuse> {
        self.mov_mem_rax(OFF_SPILL_RAX)?;
        self.buf.extend_from_slice(&[0x0f, 0x90, 0xc0]);
        self.buf.push(0x9f);
        self.mov_mem_rax(OFF_SPILL_FLAGS)?;
        let d = self.disp(OFF_POLL, 7)?;
        self.buf.extend_from_slice(&[0x48, 0xff, 0x0d]); // dec qword [rip+d]
        self.buf.extend_from_slice(&d.to_le_bytes());
        self.buf.extend_from_slice(&[0x75, 22]); // jnz over poll-exit path
        self.mov_rax_mem(OFF_SPILL_FLAGS)?;
        self.buf.extend_from_slice(&[0x04, 0x7f]);
        self.buf.push(0x9e);
        self.mov_rax_mem(OFF_SPILL_RAX)?;
        let poll_jmp_off = self.jmp_placeholder();
        // Continue path: restore flags and RAX.
        self.mov_rax_mem(OFF_SPILL_FLAGS)?;
        self.buf.extend_from_slice(&[0x04, 0x7f]);
        self.buf.push(0x9e);
        self.mov_rax_mem(OFF_SPILL_RAX)?;
        Ok(poll_jmp_off)
    }

    fn emit_common_exit_trap(&mut self) -> Result<u64, Refuse> {
        self.mov_mem_reg(OFF_STATE + ST_RSP, 4)?;
        let target = self.field(OFF_SCRATCH).wrapping_add(SCRATCH_LEN as u64);
        let d = self.disp_to(target, 7)?;
        self.buf.extend_from_slice(&[0x48, 0x8d, 0x25]); // lea rsp, [rip+d]
        self.buf.extend_from_slice(&d.to_le_bytes());
        self.buf.push(0x9c); // pushfq
        let d = self.disp(OFF_STATE + ST_RFLAGS, 6)?;
        self.buf.extend_from_slice(&[0x8f, 0x05]); // pop qword [rip+d]
        self.buf.extend_from_slice(&d.to_le_bytes());
        self.buf.push(0xfc); // cld
        for (off, reg) in [
            (ST_RAX, 0u8),
            (ST_RCX, 1),
            (ST_RDX, 2),
            (ST_RBX, 3),
            (ST_RBP, 5),
            (ST_RSI, 6),
            (ST_RDI, 7),
            (ST_R8, 8),
            (ST_R9, 9),
            (ST_R10, 10),
            (ST_R11, 11),
            (ST_R12, 12),
            (ST_R13, 13),
            (ST_R14, 14),
            (ST_R15, 15),
        ] {
            self.mov_mem_reg(OFF_STATE + off, reg)?;
        }
        self.mov_reg_mem(OFF_HOST_RSP, 4)?;
        self.mov_reg_mem(OFF_HOST_RBX, 3)?;
        self.mov_reg_mem(OFF_HOST_RBP, 5)?;
        self.mov_reg_mem(OFF_HOST_R12, 12)?;
        self.mov_reg_mem(OFF_HOST_R13, 13)?;
        self.mov_reg_mem(OFF_HOST_R14, 14)?;
        self.mov_reg_mem(OFF_HOST_R15, 15)?;
        let trap_pc = self.pc();
        self.buf.push(0xcc); // int3 to tracer
        Ok(trap_pc)
    }
}

/// Decode exactly one basic block starting at `start` within `region` under
/// `envelope`, without following direct edges into cold unexecuted paths.
fn decode_single_block(
    region: &RegionFacts,
    start: u64,
    envelope: DecodeEnvelope,
) -> Result<Block, Refuse> {
    if !region.immutable_private {
        return Err(Refuse::SelfModifyingOrWritableCode { src: region.base });
    }
    if !region.contains(start) {
        return Err(Refuse::UnmappedCode {
            src_pc: start,
            generation: region.generation.0,
        });
    }
    let mut decoder = SupportedDecoder::new_with_envelope(&region.bytes, region.base, envelope);
    decoder.reset(start)?;
    let mut insns = Vec::new();
    let mut pc = start;
    let (term, terminator) = loop {
        if insns.len() >= MAX_INSNS_PER_BLOCK {
            return Err(Refuse::BudgetExceeded {
                what: "insns per block",
            });
        }
        if !region.contains(pc) {
            break (None, Terminator::Fallthrough { next: pc });
        }
        let d = decoder.next_supported()?;
        let next = pc.wrapping_add(d.len as u64);
        match d.class {
            InsnClass::Ordinary => {
                insns.push(d);
                pc = next;
                if !region.contains(pc) {
                    break (None, Terminator::Fallthrough { next: pc });
                }
            }
            InsnClass::CondBranch { target, loop_like } => {
                break (
                    Some(d),
                    Terminator::Cond {
                        target,
                        fallthrough: next,
                        loop_like,
                    },
                );
            }
            InsnClass::DirectJump { target } => {
                break (Some(d), Terminator::Jump { target });
            }
            InsnClass::DirectCall { target } => {
                break (
                    Some(d),
                    Terminator::Call {
                        target,
                        return_pc: next,
                    },
                );
            }
            InsnClass::Return => {
                let pop_extra = if d.instruction.op_count() == 1 {
                    d.instruction.immediate16()
                } else {
                    0
                };
                break (Some(d), Terminator::Return { pop_extra });
            }
            InsnClass::Indirect => break (Some(d), Terminator::Indirect),
            InsnClass::Syscall => break (Some(d), Terminator::SyscallExit { next }),
            InsnClass::Nondet(_) => break (Some(d), Terminator::NondetExit { next }),
        }
    };
    Ok(Block {
        start,
        insns,
        term,
        terminator,
    })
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
    at: u64,
) -> Result<ProgramArena, Refuse> {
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
    let mut e = BlockEmitter::new(at, code_end, at);
    let trap_pc = e.emit_common_exit_trap()?;
    tracee
        .write_code(at, &e.buf)
        .map_err(seam_err("program arena install common exit"))?;
    let reset_cursor = e.buf.len();
    Ok(ProgramArena {
        code_base: at,
        data_addr: code_end,
        common_exit_pc: at,
        common_exit_trap_pc: trap_pc,
        reset_cursor,
        cursor: reset_cursor,
    })
}

/// Demand-driven multi-region ELF64 executable (supports ordinary dynamically
/// linked glibc binaries as well as static ELF binaries).
pub struct DynamicElfExecutable {
    guard: Custody<PtraceTracee>,
    initial_state: GuestState,
    arenas: Vec<ProgramArena>,
    /// Admitted `r-xp` guest code regions keyed by region base address.
    regions: BTreeMap<u64, RegionFacts>,
    generation: Generation,
    /// Translated blocks: `src_pc -> (arena_idx, gen_entry)`.
    block_loc: BTreeMap<u64, (usize, u64)>,
    /// Terminators that exit to the dispatcher (`Indirect`, `Syscall`, `Nondet`),
    /// keyed by terminator `src_pc`.
    block_terms: BTreeMap<u64, DecodedInsn>,
    envelope: DecodeEnvelope,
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
        let mut arenas = Vec::with_capacity(clusters.len());
        for (c_lo, c_hi) in clusters {
            let live_maps =
                HostProc
                    .maps(pid)
                    .map_err(|Errno(errno)| Refuse::RemoteSubstrate {
                        operation: "dynamic elf spawn: refresh maps",
                        errno,
                    })?;
            let at = choose_arena_addr(&live_maps, c_lo, c_hi, PROGRAM_ARENA_LEN as u64)?;
            arenas.push(place_program_arena(&guard.tracee, &site, at)?);
        }
        let mut exe = DynamicElfExecutable {
            guard,
            initial_state: regs_to_state(&site.regs),
            arenas,
            regions: BTreeMap::new(),
            generation: Generation(1),
            block_loc: BTreeMap::new(),
            block_terms: BTreeMap::new(),
            envelope,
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
        self.arenas.len()
    }

    fn set_guest_regs(&self, state: &GuestState) -> Result<(), Refuse> {
        let mut regs = get_regs(&self.guard.tracee)?;
        apply_state(&mut regs, state);
        set_regs(&self.guard.tracee, &regs)
    }

    fn write_jit_data(&self, arena_idx: usize, data: &JitData) -> Result<(), Refuse> {
        write_mem(
            &self.guard.tracee,
            self.arenas[arena_idx].data_addr,
            crate::r#unsafe::jit_data_as_bytes(data),
        )
    }

    fn read_jit_data(&self, arena_idx: usize) -> Result<JitData, Refuse> {
        let mut buf = vec![0u8; core::mem::size_of::<JitData>()];
        read_mem(&self.guard.tracee, self.arenas[arena_idx].data_addr, &mut buf)?;
        Ok(crate::r#unsafe::jit_data_from_bytes(&buf))
    }

    fn find_region_base(&self, pc: u64) -> Option<u64> {
        self.regions
            .range(..=pc)
            .next_back()
            .and_then(|(&base, r)| r.contains(pc).then_some(base))
    }

    /// Ensure the executable mapping containing `pc` is admitted in
    /// `self.regions`, reading `/proc/<pid>/maps` on first entry and refusing
    /// writable, shared, unmapped, or JIT-arena addresses by name.
    fn ensure_region(&mut self, pc: u64) -> Result<u64, Refuse> {
        if let Some(base) = self.find_region_base(pc) {
            return Ok(base);
        }
        if self.arenas.iter().any(|a| a.contains_addr(pc)) {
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
                generation: self.generation.0,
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
            generation: self.generation,
            immutable_private: true,
        };
        self.regions.insert(m_start, region);
        Ok(m_start)
    }

    /// Ensure the single basic block at `src_pc` is translated and installed,
    /// returning `(arena_idx, gen_entry)`.
    fn ensure_block(&mut self, src_pc: u64) -> Result<(usize, u64), Refuse> {
        if let Some(&loc) = self.block_loc.get(&src_pc) {
            return Ok(loc);
        }
        let region_base = self.ensure_region(src_pc)?;
        let (region_start, region_end) = {
            let r = &self.regions[&region_base];
            (r.base, r.end())
        };
        let arena_idx = self
            .arenas
            .iter()
            .position(|a| a.in_rel32_reach_of(region_start, region_end))
            .ok_or(Refuse::MappingPolicy {
                operation: "dynamic elf: no placed arena within rel32 reach of region",
                errno: 0,
            })?;
        let block = decode_single_block(&self.regions[&region_base], src_pc, self.envelope)?;
        let gen_base = self.arenas[arena_idx]
            .code_base
            .wrapping_add(self.arenas[arena_idx].cursor as u64);
        let data_addr = self.arenas[arena_idx].data_addr;
        let common_exit_pc = self.arenas[arena_idx].common_exit_pc;

        let mut e = BlockEmitter::new(gen_base, data_addr, common_exit_pc);
        let poll_jmp_off = e.emit_poll_stub()?;
        let insn_total = block.instruction_total();
        if insn_total > 0 {
            e.emit_credit_stub(OFF_INSTRUCTION_COUNT, insn_total)?;
        }
        let region = &self.regions[&region_base];
        for insn in &block.insns {
            let start = e.pc();
            if insn.instruction.is_ip_rel_memory_operand() {
                let mut enc = Encoder::new(64);
                enc.encode(&insn.instruction, start)
                    .map_err(|_| Refuse::Unrelocatable {
                        src_pc: insn.pc,
                        reason: "rip-relative re-encode failed",
                    })?;
                let bytes = enc.take_buffer();
                if bytes.len() != insn.len {
                    return Err(Refuse::Unrelocatable {
                        src_pc: insn.pc,
                        reason: "rip-relative re-encode changed length",
                    });
                }
                e.buf.extend_from_slice(&bytes);
            } else {
                let src = region
                    .slice_from(insn.pc)
                    .ok_or(Refuse::Decode { src_pc: insn.pc })?;
                e.buf.extend_from_slice(&src[..insn.len]);
            }
        }

        // Helper: resolve a same-arena cached target or record a lazy edge stub.
        let mut lazy_edges: Vec<(usize, u64)> = Vec::new();
        let link_or_lazy = |e: &mut BlockEmitter,
                            lazy: &mut Vec<(usize, u64)>,
                            block_loc: &BTreeMap<u64, (usize, u64)>,
                            target: u64|
         -> Result<(), Refuse> {
            if let Some(&(t_arena, t_gen)) = block_loc.get(&target)
                && t_arena == arena_idx
            {
                e.jmp_abs(t_gen)
            } else {
                let disp_off = e.jmp_placeholder();
                lazy.push((disp_off, target));
                Ok(())
            }
        };

        let term_pc = block.term_pc().unwrap_or(block.start);
        match block.terminator {
            Terminator::Cond {
                target,
                fallthrough,
                loop_like,
            } => {
                let (tk_disp_off, ft_disp_off) = if loop_like {
                    let term = block
                        .term
                        .as_ref()
                        .ok_or(Refuse::Decode { src_pc: term_pc })?;
                    let start = e.pc();
                    let mut ins = term.instruction;
                    ins.set_near_branch64(start.wrapping_add(2 + 5));
                    let mut enc = Encoder::new(64);
                    let n = enc.encode(&ins, start).map_err(|_| Refuse::Unrelocatable {
                        src_pc: term_pc,
                        reason: "loop-like re-encode failed",
                    })?;
                    if n != 2 {
                        return Err(Refuse::Unrelocatable {
                            src_pc: term_pc,
                            reason: "loop-like re-encode not rel8",
                        });
                    }
                    e.buf.extend_from_slice(&enc.take_buffer());
                    let ft_off = e.jmp_placeholder();
                    let tk_off = e.jmp_placeholder();
                    (tk_off, ft_off)
                } else {
                    let term = block
                        .term
                        .as_ref()
                        .ok_or(Refuse::Decode { src_pc: term_pc })?;
                    let cc = cc_value(term.instruction.condition_code()).ok_or(
                        Refuse::Unrelocatable {
                            src_pc: term_pc,
                            reason: "unknown condition code",
                        },
                    )?;
                    e.buf.extend_from_slice(&[0x0f, 0x80 + cc]);
                    let tk_off = e.buf.len();
                    e.buf.extend_from_slice(&[0; 4]);
                    let ft_off = e.jmp_placeholder();
                    (tk_off, ft_off)
                };
                // Taken branch count stub
                let tk_stub_pc = e.pc();
                e.patch_rel32(tk_disp_off, tk_stub_pc)?;
                e.emit_credit_stub(OFF_BRANCH_COUNT, 1)?;
                link_or_lazy(&mut e, &mut lazy_edges, &self.block_loc, target)?;
                // Fallthrough branch count stub (Mutant M2 target site)
                let ft_stub_pc = e.pc();
                e.patch_rel32(ft_disp_off, ft_stub_pc)?;
                e.emit_credit_stub(OFF_BRANCH_COUNT, 1)?;
                link_or_lazy(&mut e, &mut lazy_edges, &self.block_loc, fallthrough)?;
            }
            Terminator::Jump { target } => {
                link_or_lazy(&mut e, &mut lazy_edges, &self.block_loc, target)?;
            }
            Terminator::Call { target, return_pc } => {
                e.mov_mem_rax(OFF_SPILL_RAX)?;
                e.buf.extend_from_slice(&[0x48, 0xb8]);
                e.buf.extend_from_slice(&return_pc.to_le_bytes());
                e.buf.extend_from_slice(&[0x48, 0x8d, 0x64, 0x24, 0xf8]); // lea rsp, [rsp-8]
                e.buf.extend_from_slice(&[0x48, 0x89, 0x04, 0x24]); // mov [rsp], rax
                e.mov_rax_mem(OFF_SPILL_RAX)?;
                link_or_lazy(&mut e, &mut lazy_edges, &self.block_loc, target)?;
            }
            Terminator::Fallthrough { next } => {
                link_or_lazy(&mut e, &mut lazy_edges, &self.block_loc, next)?;
            }
            Terminator::Return { pop_extra } => {
                e.emit_exit_stub(exit_kind::RETURN, term_pc, u64::from(pop_extra))?;
            }
            Terminator::Indirect => {
                if let Some(t) = &block.term {
                    self.block_terms.insert(t.pc, t.clone());
                }
                e.emit_exit_stub(exit_kind::INDIRECT, term_pc, 0)?;
            }
            Terminator::SyscallExit { next } => {
                if let Some(t) = &block.term {
                    self.block_terms.insert(t.pc, t.clone());
                }
                e.emit_exit_stub(exit_kind::SYSCALL, term_pc, next)?;
            }
            Terminator::NondetExit { next } => {
                if let Some(t) = &block.term {
                    self.block_terms.insert(t.pc, t.clone());
                }
                e.emit_exit_stub(exit_kind::NONDET, term_pc, next)?;
            }
        }

        // Local poll-exit stub
        let poll_exit_pc = e.pc();
        e.patch_rel32(poll_jmp_off, poll_exit_pc)?;
        e.emit_exit_stub(exit_kind::POLL, block.start, block.start)?;

        // Local lazy-edge exit stubs
        for (disp_off, target_pc) in lazy_edges {
            let stub_pc = e.pc();
            e.patch_rel32(disp_off, stub_pc)?;
            let disp_addr = gen_base.wrapping_add(disp_off as u64);
            e.emit_exit_stub(exit_kind::UNTRANSLATED_EDGE, target_pc, disp_addr)?;
        }

        let new_cursor = self.arenas[arena_idx]
            .cursor
            .checked_add(e.buf.len())
            .filter(|&c| c <= PROGRAM_CODE_CAP)
            .ok_or(Refuse::BudgetExceeded {
                what: "program code cache",
            })?;
        self.guard
            .tracee
            .write_code(gen_base, &e.buf)
            .map_err(|Errno(errno)| Refuse::CodeInstall {
                src_pc,
                reason: "program block write_code",
                errno,
            })?;
        self.arenas[arena_idx].cursor = new_cursor;
        self.block_loc.insert(src_pc, (arena_idx, gen_base));
        Ok((arena_idx, gen_base))
    }

    fn invalidate_overlapping_regions(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        let had_overlap = self
            .regions
            .values()
            .any(|r| r.base < end && start < r.end());
        if !had_overlap {
            return;
        }
        self.regions.retain(|_, r| !(r.base < end && start < r.end()));
        self.generation = self.generation.next();
        self.block_loc.clear();
        self.block_terms.clear();
        for arena in &mut self.arenas {
            arena.cursor = arena.reset_cursor;
        }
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
            initial_blocks_translated: self.block_loc.len(),
            ..Default::default()
        };
        self.guard.tracee.reset_resume_counts();

        loop {
            let (arena_idx, gen_entry) = self.ensure_block(state.rip)?;
            let code_lo = self.arenas[arena_idx].code_base;
            let code_hi = code_lo.wrapping_add(self.arenas[arena_idx].cursor as u64);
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
            let expected_trap_rip = self.arenas[arena_idx]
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
                    let (target_arena, target_gen) = self.ensure_block(target_pc)?;
                    // Same-arena direct edges patch their 4-byte rel32 in place
                    // (a 2 MiB arena guarantees every intra-arena offset fits in
                    // i32, so failure here is a hard code-install error).
                    // Cross-arena direct edges intentionally stay unpatched and
                    // dispatch through `UNTRANSLATED_EDGE` on traversal.
                    if target_arena == arena_idx && disp_addr != 0 {
                        let next_rip = disp_addr.wrapping_add(4);
                        let d = i32::try_from(target_gen.wrapping_sub(next_rip) as i64).map_err(
                            |_| Refuse::CodeInstall {
                                src_pc: target_pc,
                                reason: "same-arena direct-edge rel32 out of i32 range",
                                errno: 0,
                            },
                        )?;
                        self.guard
                            .tracee
                            .write_code(disp_addr, &d.to_le_bytes())
                            .map_err(|Errno(errno)| Refuse::CodeInstall {
                                src_pc: target_pc,
                                reason: "program direct-edge rel32 patch",
                                errno,
                            })?;
                        counts.edges_patched += 1;
                    }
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
                        .block_terms
                        .get(&src)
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
                    let is_new_target = !self.block_loc.contains_key(&r.target);
                    self.ensure_block(r.target)?;
                    if is_new_target {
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
                        .block_terms
                        .get(&src)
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
                        .block_terms
                        .get(&src)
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
                        return Err(Refuse::NoHandler { src_pc: src }.into());
                    }
                    // Refuse custom async handler installation in Stage 2:
                    // only queries (act == NULL) and SIG_DFL/SIG_IGN are served.
                    if nr == libc::SYS_rt_sigaction as u32 && state.rsi != 0 {
                        let mut handler_word = [0u8; 8];
                        read_mem(&self.guard.tracee, state.rsi, &mut handler_word)?;
                        if u64::from_le_bytes(handler_word) > 1 {
                            return Err(Refuse::SignalOwnership {
                                signum: state.rdi as i32,
                                taken: Vec::new(),
                            }
                            .into());
                        }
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
                        if self.arenas.iter().any(|a| a.overlaps(state.rdi, end)) {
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
                        counts.blocks_translated = self.block_loc.len();
                        counts.regions_admitted = self.regions.len();
                        counts.arenas_placed = self.arenas.len();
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
                            self.invalidate_overlapping_regions(
                                eff_addr,
                                eff_addr.saturating_add(req_len),
                            );
                        }
                        if nr == libc::SYS_mremap as u32 && req_new_len > 0 {
                            self.invalidate_overlapping_regions(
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
        let arena_code_base = self.arenas.first().map_or(0, |a| a.code_base);
        let region_base = self.find_region_base(entry_rip).unwrap_or(0);
        let region_len = self
            .regions
            .get(&region_base)
            .map_or(0, |r| r.bytes.len());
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
        let arena_code_base = self.arenas.first().map_or(0, |a| a.code_base);
        let region_base = self.find_region_base(entry_rip).unwrap_or(0);
        let region_len = self
            .regions
            .get(&region_base)
            .map_or(0, |r| r.bytes.len());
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
}
