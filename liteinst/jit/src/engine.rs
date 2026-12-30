/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Demand-driven block translation, with no guest in it.
//!
//! [`JitEngine`] decides which bytes go where in the code cache: it decodes one
//! block at a time, emits it, links direct edges, and forgets everything when a
//! mapping under it changes. It never reads or writes guest memory and never
//! resumes a thread. Its driver does that:
//!
//! - the driver reads the source mapping and hands over a [`RegionFacts`]
//!   snapshot ([`JitEngine::admit_region`]);
//! - the engine hands each finished piece of code to a `write` callback, and
//!   records it only once that write has succeeded, so the cache index never
//!   names bytes that aren't there;
//! - the driver runs the code and brings back each exit.
//!
//! `program.rs` is the one driver today, over ptrace. `source_guard` lists the
//! only modules this file and its dependencies may name (`TRANSLATOR`); none of
//! them can reach a process.

use std::collections::BTreeMap;

use iced_x86::Encoder;
use liteinst_x86::ConditionCode;

use crate::decode::{DecodeEnvelope, DecodedInsn, InsnClass, SupportedDecoder};
use crate::refuse::Refuse;
use crate::state::{
    OFF_BRANCH_COUNT, OFF_EXIT_KIND, OFF_EXIT_NEXT, OFF_EXIT_SRC, OFF_HOST_R12, OFF_HOST_R13,
    OFF_HOST_R14, OFF_HOST_R15, OFF_HOST_RBP, OFF_HOST_RBX, OFF_HOST_RSP, OFF_INSTRUCTION_COUNT,
    OFF_POLL, OFF_SCRATCH, OFF_SPILL_FLAGS, OFF_SPILL_RAX, OFF_STATE, SCRATCH_LEN, ST_R8, ST_R9,
    ST_R10, ST_R11, ST_R12, ST_R13, ST_R14, ST_R15, ST_RAX, ST_RBP, ST_RBX, ST_RCX, ST_RDI, ST_RDX,
    ST_RFLAGS, ST_RSI, ST_RSP, exit_kind,
};
use crate::translate::{Block, MAX_INSNS_PER_BLOCK, Terminator};
use crate::types::{Generation, RegionFacts};

const PAGE: usize = 4096;
/// Per-cluster executable code cache capacity (2 MiB).
pub const PROGRAM_CODE_CAP: usize = 2 << 20;
/// Total per-cluster arena length: 2 MiB RX code + 256 KiB RW `JitData`.
pub const PROGRAM_ARENA_LEN: usize = PROGRAM_CODE_CAP + 64 * PAGE;
/// Maximum distance from a placed arena to a guest region for safe rel32 reach.
const ARENA_MAX_REACH: u64 = 0x7000_0000;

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
pub(crate) struct ProgramArena {
    pub(crate) code_base: u64,
    pub(crate) data_addr: u64,
    common_exit_pc: u64,
    /// Exact address of the final `0xcc` byte inside `common_exit`.
    pub(crate) common_exit_trap_pc: u64,
    /// Cursor right after `common_exit`, where reset clears back to.
    reset_cursor: usize,
    /// Append cursor inside `[0, PROGRAM_CODE_CAP)`.
    pub(crate) cursor: usize,
}

impl ProgramArena {
    pub(crate) fn contains_addr(&self, addr: u64) -> bool {
        addr >= self.code_base && addr < self.code_base + PROGRAM_ARENA_LEN as u64
    }

    pub(crate) fn overlaps(&self, start: u64, end: u64) -> bool {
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
        let d = i32::try_from(target_pc.wrapping_sub(next) as i64).map_err(|_| {
            Refuse::Unrelocatable {
                src_pc: 0,
                reason: "program local fixup out of rel32 reach",
            }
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

/// Where a translated block starts: its arena's index and its address there.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BlockLoc {
    pub(crate) arena: usize,
    pub(crate) pc: u64,
}

/// The translator's whole state: arenas, admitted source, and the block index.
pub(crate) struct JitEngine {
    arenas: Vec<ProgramArena>,
    /// Admitted `r-xp` guest code regions keyed by region base address.
    regions: BTreeMap<u64, RegionFacts>,
    generation: Generation,
    /// Translated blocks by source PC.
    block_loc: BTreeMap<u64, BlockLoc>,
    /// Terminators that exit to the dispatcher (`Indirect`, `Syscall`, `Nondet`),
    /// keyed by terminator `src_pc`.
    block_terms: BTreeMap<u64, DecodedInsn>,
    envelope: DecodeEnvelope,
    /// Advances whenever every block is dropped, by eviction or by a
    /// mapping invalidation. A cache address only means anything inside
    /// the epoch that produced it.
    cache_epoch: u64,
    /// Blocks installed over the whole run, evicted ones included.
    translations: usize,
    cache_flushes: u64,
    /// [`PROGRAM_CODE_CAP`], unless a test lowered it. Arenas keep their
    /// physical size either way.
    code_cap: usize,
}

impl JitEngine {
    pub(crate) fn new(envelope: DecodeEnvelope) -> Self {
        Self {
            arenas: Vec::new(),
            regions: BTreeMap::new(),
            generation: Generation(1),
            block_loc: BTreeMap::new(),
            block_terms: BTreeMap::new(),
            envelope,
            cache_epoch: 0,
            translations: 0,
            cache_flushes: 0,
            code_cap: PROGRAM_CODE_CAP,
        }
    }

    /// Take over the [`PROGRAM_ARENA_LEN`] bytes the driver mapped at `at` (code
    /// first, then `JitData`), and write the arena's common exit. An arena that
    /// overlaps another one is refused.
    pub(crate) fn add_arena(
        &mut self,
        at: u64,
        write: impl FnOnce(u64, &[u8]) -> Result<(), Refuse>,
    ) -> Result<(), Refuse> {
        if self
            .arenas
            .iter()
            .any(|a| a.overlaps(at, at + PROGRAM_ARENA_LEN as u64))
        {
            return Err(Refuse::MappingPolicy {
                operation: "program arena overlaps another arena",
                errno: 0,
            });
        }
        let data_addr = at + PROGRAM_CODE_CAP as u64;
        let mut e = BlockEmitter::new(at, data_addr, at);
        let trap_pc = e.emit_common_exit_trap()?;
        write(at, &e.buf)?;
        let reset_cursor = e.buf.len();
        self.arenas.push(ProgramArena {
            code_base: at,
            data_addr,
            common_exit_pc: at,
            common_exit_trap_pc: trap_pc,
            reset_cursor,
            cursor: reset_cursor,
        });
        Ok(())
    }

    pub(crate) fn arenas(&self) -> &[ProgramArena] {
        &self.arenas
    }

    pub(crate) fn generation(&self) -> Generation {
        self.generation
    }

    pub(crate) fn region_count(&self) -> usize {
        self.regions.len()
    }

    pub(crate) fn region_len(&self, base: u64) -> usize {
        self.regions.get(&base).map_or(0, |r| r.bytes.len())
    }

    /// Blocks in the cache right now.
    pub(crate) fn block_count(&self) -> usize {
        self.block_loc.len()
    }

    pub(crate) fn translations(&self) -> usize {
        self.translations
    }

    pub(crate) fn cache_flushes(&self) -> u64 {
        self.cache_flushes
    }

    pub(crate) fn cache_epoch(&self) -> u64 {
        self.cache_epoch
    }

    /// Test seam: make the cache fill sooner. The cap only ever goes
    /// down, so no test can admit a block production would refuse.
    #[cfg(any(test, feature = "test-seams"))]
    pub(crate) fn lower_code_cap(&mut self, cap: usize) {
        self.code_cap = self.code_cap.min(cap);
    }

    /// Forget every block and reset every arena to just past its common
    /// exit. Regions and the mapping generation don't move.
    fn clear_blocks(&mut self) {
        self.block_loc.clear();
        self.block_terms.clear();
        for arena in &mut self.arenas {
            arena.cursor = arena.reset_cursor;
        }
        self.cache_epoch += 1;
    }

    /// The block translated from `src_pc`, if it is still valid.
    pub(crate) fn block(&self, src_pc: u64) -> Option<BlockLoc> {
        self.block_loc.get(&src_pc).copied()
    }

    /// The terminator at `src_pc` that exits to the dispatcher.
    pub(crate) fn terminator(&self, src_pc: u64) -> Option<&DecodedInsn> {
        self.block_terms.get(&src_pc)
    }

    /// Admit a source snapshot. The driver asserts what it says about the
    /// mapping, and stamps it with [`Self::generation`].
    pub(crate) fn admit_region(&mut self, region: RegionFacts) {
        self.regions.insert(region.base, region);
    }

    /// Base of an admitted region holding `pc`. `None` doesn't prove there is
    /// none: regions can nest, because the kernel merges mappings around one
    /// already admitted, and only the nearest base at or below `pc` is checked.
    /// The driver then reads the mapping again.
    pub(crate) fn find_region_base(&self, pc: u64) -> Option<u64> {
        self.regions
            .range(..=pc)
            .next_back()
            .and_then(|(&base, r)| r.contains(pc).then_some(base))
    }

    /// Translate the single basic block at `src_pc` from the admitted region at
    /// `region_base`, hand its bytes to `write`, and index it once they are
    /// written. A block already indexed is returned as is. A block that
    /// doesn't fit evicts the whole cache first; only a block too large
    /// for an empty arena refuses.
    pub(crate) fn translate_block(
        &mut self,
        region_base: u64,
        src_pc: u64,
        write: impl FnOnce(u64, &[u8]) -> Result<(), Refuse>,
    ) -> Result<BlockLoc, Refuse> {
        if let Some(loc) = self.block(src_pc) {
            return Ok(loc);
        }
        let (region_start, region_end) = self
            .regions
            .get(&region_base)
            .map(|r| (r.base, r.end()))
            .ok_or(Refuse::UnmappedCode {
                src_pc,
                generation: self.generation.0,
            })?;
        let arena_idx = self
            .arenas
            .iter()
            .position(|a| a.in_rel32_reach_of(region_start, region_end))
            .ok_or(Refuse::MappingPolicy {
                operation: "dynamic elf: no placed arena within rel32 reach of region",
                errno: 0,
            })?;
        let block = decode_single_block(&self.regions[&region_base], src_pc, self.envelope)?;
        let (mut gen_base, mut bytes) = self.emit_block(arena_idx, region_base, &block)?;
        if self.arenas[arena_idx]
            .cursor
            .checked_add(bytes.len())
            .is_none_or(|c| c > self.code_cap)
        {
            // The cache is a cache: drop everything and emit this block
            // again from the reset cursor. Re-emitting matters, because
            // the first buffer's RIP-relative operands, lazy-edge stubs
            // and direct jumps to cached targets all named addresses
            // the flush just deleted.
            self.clear_blocks();
            self.cache_flushes += 1;
            (gen_base, bytes) = self.emit_block(arena_idx, region_base, &block)?;
        }
        let new_cursor = self.arenas[arena_idx]
            .cursor
            .checked_add(bytes.len())
            .filter(|&c| c <= self.code_cap)
            .ok_or(Refuse::BudgetExceeded {
                what: "program code cache",
            })?;
        write(gen_base, &bytes)?;
        self.arenas[arena_idx].cursor = new_cursor;
        self.translations += 1;
        let loc = BlockLoc {
            arena: arena_idx,
            pc: gen_base,
        };
        self.block_loc.insert(src_pc, loc);
        if let (
            Some(t),
            Terminator::Indirect | Terminator::SyscallExit { .. } | Terminator::NondetExit { .. },
        ) = (block.term, block.terminator)
        {
            self.block_terms.insert(t.pc, t);
        }
        Ok(loc)
    }

    /// Emit `block` at its arena's current cursor, against the cache as
    /// it stands now. Direct edges to cached same-arena targets link
    /// directly; everything else exits through a lazy stub.
    fn emit_block(
        &self,
        arena_idx: usize,
        region_base: u64,
        block: &Block,
    ) -> Result<(u64, Vec<u8>), Refuse> {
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
                            block_loc: &BTreeMap<u64, BlockLoc>,
                            target: u64|
         -> Result<(), Refuse> {
            if let Some(&t) = block_loc.get(&target)
                && t.arena == arena_idx
            {
                e.jmp_abs(t.pc)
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
                e.emit_exit_stub(exit_kind::INDIRECT, term_pc, 0)?;
            }
            Terminator::SyscallExit { next } => {
                e.emit_exit_stub(exit_kind::SYSCALL, term_pc, next)?;
            }
            Terminator::NondetExit { next } => {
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

        Ok((gen_base, e.buf))
    }

    /// Point the direct edge whose displacement is at `disp_addr`, in arena
    /// `from_arena`, at the block translated from `target_pc`. `epoch` is
    /// the cache epoch the displacement came from.
    ///
    /// Returns whether it was patched. An edge from a dead epoch, into
    /// another arena, or to a source PC with no block now, isn't patched;
    /// a live one stays on its exit stub and is dispatched each time it
    /// is taken, while a dead one belongs to code that no longer exists.
    pub(crate) fn link_edge(
        &self,
        from_arena: usize,
        epoch: u64,
        disp_addr: u64,
        target_pc: u64,
        write: impl FnOnce(u64, &[u8]) -> Result<(), Refuse>,
    ) -> Result<bool, Refuse> {
        if epoch != self.cache_epoch {
            return Ok(false);
        }
        let Some(to) = self.block(target_pc) else {
            return Ok(false);
        };
        if to.arena != from_arena || disp_addr == 0 {
            return Ok(false);
        }
        // A 2 MiB arena guarantees every intra-arena offset fits in i32, so
        // failure here is a hard code-install error.
        let next_rip = disp_addr.wrapping_add(4);
        let d = i32::try_from(to.pc.wrapping_sub(next_rip) as i64).map_err(|_| {
            Refuse::CodeInstall {
                src_pc: target_pc,
                reason: "same-arena direct-edge rel32 out of i32 range",
                errno: 0,
            }
        })?;
        write(disp_addr, &d.to_le_bytes())?;
        Ok(true)
    }

    /// The guest changed `[start, end)`. If any admitted region overlaps it, drop
    /// that region, start a new generation, and forget every block, since blocks
    /// link to each other.
    pub(crate) fn invalidate_overlapping_regions(&mut self, start: u64, end: u64) {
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
        self.regions
            .retain(|_, r| !(r.base < end && start < r.end()));
        self.generation = self.generation.next();
        self.clear_blocks();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind};

    const SRC: u64 = 0x40_1000;
    const ARENA: u64 = 0x140_0000;
    /// Out of rel32 reach of `SRC`, so it serves only `FAR_SRC`.
    const FAR_ARENA: u64 = 0x7000_0000_0000;
    const FAR_SRC: u64 = 0x7000_1000_0000;

    /// A cache image kept in the test: every write the engine asked for.
    #[derive(Default)]
    struct Image {
        writes: Vec<(u64, Vec<u8>)>,
    }

    impl Image {
        fn put(&mut self, addr: u64, bytes: &[u8]) -> Result<(), Refuse> {
            self.writes.push((addr, bytes.to_vec()));
            Ok(())
        }

        /// The last byte written at `addr`.
        fn byte(&self, addr: u64) -> u8 {
            self.writes
                .iter()
                .rev()
                .find_map(|(at, b)| {
                    b.get(usize::try_from(addr.checked_sub(*at)?).ok()?)
                        .copied()
                })
                .expect("address was written")
        }

        /// Where the `jmp rel32` with its displacement at `disp` goes.
        fn jump_target(&self, disp: u64) -> u64 {
            assert_eq!(self.byte(disp - 1), 0xe9, "not a jmp rel32");
            let d = i32::from_le_bytes([0, 1, 2, 3].map(|i| self.byte(disp + i)));
            (disp + 4).wrapping_add_signed(i64::from(d))
        }
    }

    fn region(base: u64, bytes: &[u8], generation: Generation) -> RegionFacts {
        RegionFacts {
            base,
            bytes: bytes.to_vec(),
            generation,
            immutable_private: true,
        }
    }

    /// `nop; jmp +0` twice, then `syscall`: three blocks at offsets 0, 3 and 6.
    const CHAIN: &[u8] = &[0x90, 0xeb, 0x00, 0x90, 0xeb, 0x00, 0x0f, 0x05];

    fn engine(image: &mut Image) -> JitEngine {
        let mut jit = JitEngine::new(DecodeEnvelope::P1a);
        jit.add_arena(ARENA, |a, b| image.put(a, b)).unwrap();
        jit.admit_region(region(SRC, CHAIN, jit.generation()));
        jit
    }

    /// The displacement address a block's `UNTRANSLATED_EDGE` stub reports in
    /// `exit_next`: the third `mov rax, imm64` of its last exit stub.
    fn lazy_edge(image: &Image) -> u64 {
        let (at, bytes) = image.writes.last().unwrap();
        let mut imms = Vec::new();
        for ins in &mut Decoder::with_ip(64, bytes, *at, DecoderOptions::NONE) {
            if ins.mnemonic() == Mnemonic::Mov && ins.op1_kind() == OpKind::Immediate64 {
                imms.push(ins.immediate64());
            }
        }
        let [kind, _src, next] = imms[imms.len() - 3..] else {
            unreachable!()
        };
        assert_eq!(kind, exit_kind::UNTRANSLATED_EDGE);
        next
    }

    #[test]
    fn blocks_are_appended_and_translated_once() {
        let mut image = Image::default();
        let mut jit = engine(&mut image);
        let mut end = jit.arenas()[0].code_base + jit.arenas()[0].reset_cursor as u64;
        for src in [SRC, SRC + 3, SRC + 6] {
            let loc = jit
                .translate_block(SRC, src, |a, b| image.put(a, b))
                .unwrap();
            let (at, bytes) = image.writes.last().unwrap();
            assert_eq!((loc.arena, loc.pc, *at), (0, end, end));
            end += bytes.len() as u64;
            assert_eq!(
                jit.arenas()[0].code_base + jit.arenas()[0].cursor as u64,
                end
            );
            let again = jit.translate_block(SRC, src, |_, _| panic!("rewrote an indexed block"));
            assert_eq!(again, Ok(loc));
        }
        assert_eq!(jit.block_count(), 3);
        assert!(jit.terminator(SRC + 6).is_some(), "syscall terminator");
        assert!(jit.terminator(SRC + 1).is_none(), "a direct jump is linked");
    }

    #[test]
    fn a_direct_edge_is_linked_to_its_block() {
        let mut image = Image::default();
        let mut jit = engine(&mut image);
        jit.translate_block(SRC, SRC, |a, b| image.put(a, b))
            .unwrap();
        let disp = lazy_edge(&image);
        assert_eq!(
            jit.link_edge(0, jit.cache_epoch(), disp, SRC + 3, |_, _| panic!(
                "linked to no block"
            )),
            Ok(false)
        );
        let to = jit
            .translate_block(SRC, SRC + 3, |a, b| image.put(a, b))
            .unwrap();
        assert_eq!(
            jit.link_edge(0, jit.cache_epoch(), 0, SRC + 3, |_, _| panic!(
                "patched address 0"
            )),
            Ok(false)
        );
        assert_ne!(image.jump_target(disp), to.pc, "still on its exit stub");
        assert_eq!(
            jit.link_edge(0, jit.cache_epoch(), disp, SRC + 3, |a, b| image.put(a, b)),
            Ok(true)
        );
        assert_eq!(image.jump_target(disp), to.pc);
        assert_eq!(image.writes.last().unwrap().1.len(), 4, "only the rel32");
    }

    #[test]
    fn an_edge_into_another_arena_is_never_patched() {
        let mut image = Image::default();
        let mut jit = engine(&mut image);
        jit.add_arena(FAR_ARENA, |a, b| image.put(a, b)).unwrap();
        jit.admit_region(region(FAR_SRC, CHAIN, jit.generation()));
        jit.translate_block(SRC, SRC, |a, b| image.put(a, b))
            .unwrap();
        let disp = lazy_edge(&image);
        let far = jit
            .translate_block(FAR_SRC, FAR_SRC, |a, b| image.put(a, b))
            .unwrap();
        assert_eq!(far.arena, 1, "each region uses the arena in its reach");
        assert_eq!(
            jit.link_edge(0, jit.cache_epoch(), disp, FAR_SRC, |_, _| panic!(
                "patched across arenas"
            )),
            Ok(false)
        );
    }

    /// The index must never name code that isn't in the cache.
    #[test]
    fn a_failed_write_indexes_nothing() {
        let mut image = Image::default();
        let mut jit = engine(&mut image);
        let before = jit.arenas()[0].cursor;
        let refusal = Refuse::CodeInstall {
            src_pc: SRC + 6,
            reason: "test",
            errno: 5,
        };
        assert_eq!(
            jit.translate_block(SRC, SRC + 6, |_, _| Err(refusal.clone())),
            Err(refusal)
        );
        assert_eq!((jit.block(SRC + 6), jit.block_count()), (None, 0));
        assert!(jit.terminator(SRC + 6).is_none());
        assert_eq!(jit.arenas()[0].cursor, before);
        let loc = jit
            .translate_block(SRC, SRC, |a, b| image.put(a, b))
            .unwrap();
        assert_eq!(loc.pc, ARENA + before as u64, "the space is reused");
    }

    #[test]
    fn only_an_overlapping_mapping_change_drops_code() {
        let mut image = Image::default();
        let mut jit = engine(&mut image);
        let end = SRC + CHAIN.len() as u64;
        let loc = jit
            .translate_block(SRC, SRC + 6, |a, b| image.put(a, b))
            .unwrap();
        for (lo, hi) in [(SRC - 0x1000, SRC), (end, end + 0x1000), (SRC, SRC)] {
            jit.invalidate_overlapping_regions(lo, hi);
            assert_eq!(jit.block(SRC + 6), Some(loc), "[{lo:#x}, {hi:#x})");
            assert_eq!(jit.generation(), Generation(1));
        }
        jit.invalidate_overlapping_regions(end - 1, end);
        assert_eq!(jit.generation(), Generation(2));
        assert_eq!((jit.block_count(), jit.region_count()), (0, 0));
        assert!(jit.terminator(SRC + 6).is_none());
        assert_eq!(jit.arenas()[0].cursor, jit.arenas()[0].reset_cursor);
        assert_eq!(
            jit.translate_block(SRC, SRC, |_, _| panic!("translated a dropped region")),
            Err(Refuse::UnmappedCode {
                src_pc: SRC,
                generation: 2
            })
        );
    }

    #[test]
    fn a_region_no_arena_reaches_is_refused() {
        let mut image = Image::default();
        let mut jit = engine(&mut image);
        jit.admit_region(region(FAR_SRC, CHAIN, jit.generation()));
        assert!(matches!(
            jit.translate_block(FAR_SRC, FAR_SRC, |_, _| panic!("wrote unreachable code")),
            Err(Refuse::MappingPolicy { .. })
        ));
    }

    /// The kernel merges the pages around an admitted region into one mapping,
    /// which the driver then admits as a larger region with a lower base.
    #[test]
    fn a_region_that_grew_around_an_admitted_one_is_translated() {
        let mut image = Image::default();
        let mut jit = JitEngine::new(DecodeEnvelope::P1a);
        jit.add_arena(ARENA, |a, b| image.put(a, b)).unwrap();
        let (low, mid, high) = (SRC, SRC + 0x1000, SRC + 0x2000);
        let page: Vec<u8> = CHAIN.iter().copied().chain([0x90; 0xff8]).collect();
        jit.admit_region(region(mid, &page, jit.generation()));
        jit.translate_block(mid, mid, |a, b| image.put(a, b))
            .unwrap();
        jit.admit_region(region(low, &page.repeat(3), jit.generation()));
        assert_eq!(
            jit.find_region_base(high),
            None,
            "the nested region hides it"
        );
        assert!(
            jit.translate_block(low, high, |a, b| image.put(a, b))
                .is_ok()
        );
        assert_eq!(jit.block_count(), 2);
    }

    #[test]
    fn a_region_holds_only_its_own_bytes() {
        let mut image = Image::default();
        let jit = engine(&mut image);
        let end = SRC + CHAIN.len() as u64;
        for (pc, base) in [
            (SRC - 1, None),
            (SRC, Some(SRC)),
            (end - 1, Some(SRC)),
            (end, None),
        ] {
            assert_eq!(jit.find_region_base(pc), base, "{pc:#x}");
        }
    }

    /// The code cache is followed directly by `JitData`, and a full
    /// cache evicts rather than refusing. This test used to assert the
    /// refusal; the requirement changed, so the boundaries below are
    /// the ones that still apply.
    #[test]
    fn a_full_cache_evicts_and_writes_nothing_past_its_end() {
        let mut image = Image::default();
        let mut jit = JitEngine::new(DecodeEnvelope::P1a);
        jit.add_arena(ARENA, |a, b| image.put(a, b)).unwrap();
        jit.lower_code_cap(8192);
        // `jmp +0` over and over: one block each, far more than fit.
        let code = [0xeb, 0x00].repeat(2000);
        jit.admit_region(region(SRC, &code, jit.generation()));
        for i in 0..2000u64 {
            jit.translate_block(SRC, SRC + 2 * i, |a, b| image.put(a, b))
                .unwrap();
        }
        assert!(jit.cache_flushes() > 0, "the cache had to evict");
        assert_eq!(jit.translations(), 2000, "evicted blocks still count");
        assert!(jit.block_count() < jit.translations());
        assert_eq!((jit.region_count(), jit.generation()), (1, Generation(1)));
        assert!(
            image
                .writes
                .iter()
                .all(|(a, b)| a + b.len() as u64 <= ARENA + 8192),
            "nothing past the cache end, where JitData lives"
        );

        // An exact fit still fits without flushing.
        let mut image = Image::default();
        let mut jit = engine(&mut image);
        jit.translate_block(SRC, SRC, |a, b| image.put(a, b))
            .unwrap();
        let size = image.writes.last().unwrap().1.len();
        jit.arenas[0].cursor = PROGRAM_CODE_CAP - size;
        assert!(
            jit.translate_block(SRC, SRC + 3, |a, b| image.put(a, b))
                .is_ok()
        );
        assert_eq!(jit.arenas()[0].cursor, PROGRAM_CODE_CAP);
        assert_eq!(jit.cache_flushes(), 0);

        // One byte more evicts, and the block lands at the reset cursor.
        let mut image = Image::default();
        let mut jit = engine(&mut image);
        jit.translate_block(SRC, SRC, |a, b| image.put(a, b))
            .unwrap();
        let epoch = jit.cache_epoch();
        jit.arenas[0].cursor = PROGRAM_CODE_CAP - size + 1;
        let loc = jit
            .translate_block(SRC, SRC + 3, |a, b| image.put(a, b))
            .unwrap();
        assert_eq!(loc.pc, ARENA + jit.arenas()[0].reset_cursor as u64);
        assert_eq!((jit.cache_flushes(), jit.block_count()), (1, 1));
        assert_eq!(jit.translations(), 2);
        assert!(jit.cache_epoch() > epoch, "the epoch advanced");
        assert_eq!((jit.region_count(), jit.generation()), (1, Generation(1)));
        assert!(
            image
                .writes
                .iter()
                .all(|(a, b)| { a + b.len() as u64 <= ARENA + PROGRAM_CODE_CAP as u64 })
        );

        // A failed write after a flush indexes nothing.
        jit.arenas[0].cursor = PROGRAM_CODE_CAP;
        let refusal = Refuse::CodeInstall {
            src_pc: SRC + 6,
            reason: "test",
            errno: 5,
        };
        assert_eq!(
            jit.translate_block(SRC, SRC + 6, |_, _| Err(refusal.clone())),
            Err(refusal)
        );
        assert_eq!(
            jit.block_count(),
            0,
            "the flush happened, the install didn't"
        );
        assert_eq!(jit.arenas()[0].cursor, jit.arenas()[0].reset_cursor);
        assert_eq!(jit.translations(), 2, "only installs count");

        // One block larger than an empty cache still refuses, unwritten.
        jit.lower_code_cap(jit.arenas()[0].reset_cursor + 8);
        assert!(matches!(
            jit.translate_block(SRC, SRC, |_, _| panic!("wrote an oversized block")),
            Err(Refuse::BudgetExceeded { .. })
        ));
    }

    /// A displacement from before a flush names code that no longer
    /// exists, which may now be the new block itself.
    #[test]
    fn a_pending_edge_dies_with_its_epoch() {
        let mut image = Image::default();
        let mut jit = engine(&mut image);
        jit.translate_block(SRC, SRC, |a, b| image.put(a, b))
            .unwrap();
        let stale_disp = lazy_edge(&image);
        let stale_epoch = jit.cache_epoch();
        // Translating the target is what flushes, exactly as it would
        // on an UNTRANSLATED_EDGE exit.
        jit.arenas[0].cursor = PROGRAM_CODE_CAP;
        jit.translate_block(SRC, SRC + 3, |a, b| image.put(a, b))
            .unwrap();
        assert_eq!(
            jit.link_edge(0, stale_epoch, stale_disp, SRC + 3, |_, _| panic!(
                "patched a displacement from a dead epoch"
            )),
            Ok(false)
        );
        // The new epoch's own edge still patches, so the check isn't
        // just refusing everything.
        let disp = lazy_edge(&image);
        let to = jit
            .translate_block(SRC, SRC + 6, |a, b| image.put(a, b))
            .unwrap();
        assert_eq!(
            jit.link_edge(0, jit.cache_epoch(), disp, SRC + 6, |a, b| image.put(a, b)),
            Ok(true)
        );
        assert_eq!(image.jump_target(disp), to.pc);
    }

    /// The block that triggers a flush is re-emitted, not copied: its
    /// RIP-relative operand still names the original target, and an
    /// edge to a target the flush deleted comes back lazy.
    #[test]
    fn the_triggering_block_is_re_emitted_at_the_reset_cursor() {
        let mut image = Image::default();
        let mut jit = JitEngine::new(DecodeEnvelope::P1a);
        jit.add_arena(ARENA, |a, b| image.put(a, b)).unwrap();
        // `mov rax, [rip+0x1000]; syscall`
        let code = [0x48, 0x8b, 0x05, 0x00, 0x10, 0x00, 0x00, 0x0f, 0x05];
        jit.admit_region(region(SRC, &code, jit.generation()));
        jit.arenas[0].cursor = PROGRAM_CODE_CAP;
        let loc = jit
            .translate_block(SRC, SRC, |a, b| image.put(a, b))
            .unwrap();
        assert_eq!(jit.cache_flushes(), 1);
        assert_eq!(loc.pc, ARENA + jit.arenas()[0].reset_cursor as u64);
        let (at, bytes) = image.writes.last().unwrap();
        let mut targets = Vec::new();
        for ins in &mut Decoder::with_ip(64, bytes, *at, DecoderOptions::NONE) {
            if ins.is_ip_rel_memory_operand() {
                targets.push(ins.ip_rel_memory_address());
            }
        }
        assert!(
            targets.contains(&(SRC + 7 + 0x1000)),
            "RIP-relative target moved with the buffer: {targets:#x?}"
        );

        let mut image = Image::default();
        let mut jit = engine(&mut image);
        jit.translate_block(SRC, SRC + 3, |a, b| image.put(a, b))
            .unwrap();
        jit.arenas[0].cursor = PROGRAM_CODE_CAP;
        // SRC jumps to the cached SRC+3, but the flush deletes it first.
        jit.translate_block(SRC, SRC, |a, b| image.put(a, b))
            .unwrap();
        assert_eq!(jit.block(SRC + 3), None);
        let disp = lazy_edge(&image);
        assert!(
            (ARENA..ARENA + PROGRAM_CODE_CAP as u64).contains(&image.jump_target(disp)),
            "the edge exits through a lazy stub again"
        );
    }

    #[test]
    fn eviction_resets_every_arena_and_keeps_every_region() {
        let mut image = Image::default();
        let mut jit = engine(&mut image);
        jit.add_arena(FAR_ARENA, |a, b| image.put(a, b)).unwrap();
        jit.admit_region(region(FAR_SRC, CHAIN, jit.generation()));
        for src in [SRC, FAR_SRC] {
            jit.translate_block(src, src, |a, b| image.put(a, b))
                .unwrap();
        }
        jit.arenas[0].cursor = PROGRAM_CODE_CAP;
        jit.translate_block(SRC, SRC + 3, |a, b| image.put(a, b))
            .unwrap();
        assert_eq!(jit.arenas()[1].cursor, jit.arenas()[1].reset_cursor);
        assert_eq!((jit.block_count(), jit.region_count()), (1, 2));
        assert_eq!(jit.generation(), Generation(1), "mappings didn't change");
        let far = jit
            .translate_block(FAR_SRC, FAR_SRC, |a, b| image.put(a, b))
            .unwrap();
        assert_eq!(far.pc, FAR_ARENA + jit.arenas()[1].reset_cursor as u64);
    }

    /// Unlike `link_edge`, emission sees a target that is already translated.
    #[test]
    fn emission_never_jumps_into_another_arena() {
        const OTHER_SRC: u64 = SRC + 0x7800_0000;
        const OTHER_ARENA: u64 = OTHER_SRC + 0x100_0000;
        let mut image = Image::default();
        let mut jit = JitEngine::new(DecodeEnvelope::P1a);
        jit.add_arena(ARENA, |a, b| image.put(a, b)).unwrap();
        jit.add_arena(OTHER_ARENA, |a, b| image.put(a, b)).unwrap();
        // `jmp OTHER_SRC`, in rel32 reach, though no one arena reaches both.
        let mut jump = vec![0xe9];
        jump.extend_from_slice(&0x77ff_fffb_i32.to_le_bytes());
        jit.admit_region(region(SRC, &jump, jit.generation()));
        jit.admit_region(region(OTHER_SRC, CHAIN, jit.generation()));
        let other = jit
            .translate_block(OTHER_SRC, OTHER_SRC, |a, b| image.put(a, b))
            .unwrap();
        let from = jit
            .translate_block(SRC, SRC, |a, b| image.put(a, b))
            .unwrap();
        assert_eq!((from.arena, other.arena), (0, 1));
        let to = image.jump_target(lazy_edge(&image));
        assert_ne!(to, other.pc);
        assert!((from.pc..ARENA + PROGRAM_CODE_CAP as u64).contains(&to));
    }

    #[test]
    fn an_arena_must_reach_the_whole_region_and_overlap_no_other() {
        let mut image = Image::default();
        let mut jit = engine(&mut image);
        let edge = ARENA + ARENA_MAX_REACH - 4;
        jit.admit_region(region(edge, CHAIN, jit.generation()));
        assert!(matches!(
            jit.translate_block(edge, edge, |_, _| panic!("wrote unreachable code")),
            Err(Refuse::MappingPolicy { .. })
        ));
        let len = PROGRAM_ARENA_LEN as u64;
        for at in [ARENA, ARENA + len - 4096, ARENA - len + 4096] {
            assert!(matches!(
                jit.add_arena(at, |_, _| panic!("wrote into an arena in use")),
                Err(Refuse::MappingPolicy { .. })
            ));
        }
        assert_eq!(jit.arenas().len(), 1);
        for at in [ARENA + len, ARENA - len] {
            assert_eq!(jit.add_arena(at, |a, b| image.put(a, b)), Ok(()));
        }
    }

    #[test]
    fn invalidation_keeps_other_regions_and_resets_every_arena() {
        let mut image = Image::default();
        let mut jit = engine(&mut image);
        jit.add_arena(FAR_ARENA, |a, b| image.put(a, b)).unwrap();
        jit.admit_region(region(FAR_SRC, CHAIN, jit.generation()));
        for src in [SRC, FAR_SRC] {
            jit.translate_block(src, src, |a, b| image.put(a, b))
                .unwrap();
        }
        jit.invalidate_overlapping_regions(SRC, SRC + 1);
        assert_eq!((jit.block_count(), jit.region_count()), (0, 1));
        assert_eq!(jit.find_region_base(FAR_SRC), Some(FAR_SRC));
        assert!(jit.arenas().iter().all(|a| a.cursor == a.reset_cursor));
    }
}
