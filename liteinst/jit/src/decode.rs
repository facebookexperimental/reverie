/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Instruction classification for block formation.
//!
//! Classification is descriptive only; the translator decides what it
//! can copy and refuses everything else by name.

use liteinst_x86::Code;
use liteinst_x86::Decoder;
use liteinst_x86::FlowControl;
use liteinst_x86::Instruction;
use liteinst_x86::InstructionInfoFactory;
use liteinst_x86::Mnemonic;
use liteinst_x86::OpAccess;
use liteinst_x86::OpKind;
use liteinst_x86::Register;
use liteinst_x86::decoder64;

use crate::refuse::Refuse;

/// Nondeterministic/system instructions that end a block and exit
/// to the handler. Identity travels with the exit so a handler can
/// only serve instructions it actually implements.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NondetKind {
    Cpuid,
    Rdtsc,
    Rdtscp,
    Rdrand,
    Rdseed,
    Rdpid,
    Xgetbv,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InsnClass {
    Ordinary,
    /// Direct conditional branch (including `LOOPcc`/`JRCXZ`, flagged
    /// loop-like because they have no near encoding).
    CondBranch {
        target: u64,
        loop_like: bool,
    },
    DirectJump {
        target: u64,
    },
    DirectCall {
        target: u64,
    },
    Return,
    Indirect,
    Syscall,
    Nondet(NondetKind),
}

#[derive(Clone, Debug)]
pub struct DecodedInsn {
    pub pc: u64,
    pub len: usize,
    pub class: InsnClass,
    pub instruction: Instruction,
}

fn nondet_kind(code: Code) -> Option<NondetKind> {
    Some(match code {
        Code::Cpuid => NondetKind::Cpuid,
        Code::Rdtsc => NondetKind::Rdtsc,
        Code::Rdtscp => NondetKind::Rdtscp,
        Code::Rdrand_r16 | Code::Rdrand_r32 | Code::Rdrand_r64 => NondetKind::Rdrand,
        Code::Rdseed_r16 | Code::Rdseed_r32 | Code::Rdseed_r64 => NondetKind::Rdseed,
        Code::Rdpid_r64 => NondetKind::Rdpid,
        Code::Xgetbv => NondetKind::Xgetbv,
        _ => return None,
    })
}

fn is_syscall_class(code: Code, mnemonic: Mnemonic) -> bool {
    matches!(
        code,
        Code::Syscall | Code::Sysenter | Code::Sysretd | Code::Sysretq
    ) || mnemonic == Mnemonic::Int
        || mnemonic == Mnemonic::Into
        || mnemonic == Mnemonic::Iret
}

fn is_loop_like(code: Code, mnemonic: Mnemonic) -> bool {
    matches!(
        mnemonic,
        Mnemonic::Loop | Mnemonic::Loope | Mnemonic::Loopne
    ) || matches!(code, Code::Jecxz_rel8_64 | Code::Jrcxz_rel8_64)
}

fn classify(ins: &Instruction) -> InsnClass {
    let code = ins.code();
    if is_syscall_class(code, ins.mnemonic()) {
        InsnClass::Syscall
    } else if let Some(kind) = nondet_kind(code) {
        InsnClass::Nondet(kind)
    } else if ins.mnemonic() == Mnemonic::Ret {
        InsnClass::Return
    } else if is_loop_like(code, ins.mnemonic()) || code.is_jcc_short() || code.is_jcc_near() {
        if ins.op_count() == 1 && ins.op0_kind() == OpKind::NearBranch64 {
            InsnClass::CondBranch {
                target: ins.near_branch64(),
                loop_like: is_loop_like(code, ins.mnemonic()),
            }
        } else {
            InsnClass::Indirect
        }
    } else if code.is_jmp_short() || code.is_jmp_near() {
        if ins.op_count() == 1 && ins.op0_kind() == OpKind::NearBranch64 {
            InsnClass::DirectJump {
                target: ins.near_branch64(),
            }
        } else {
            InsnClass::Indirect
        }
    } else if code.is_call_near() {
        if ins.op_count() == 1 && ins.op0_kind() == OpKind::NearBranch64 {
            InsnClass::DirectCall {
                target: ins.near_branch64(),
            }
        } else {
            InsnClass::Indirect
        }
    } else if ins.mnemonic() == Mnemonic::Jmp || ins.mnemonic() == Mnemonic::Call {
        InsnClass::Indirect
    } else {
        InsnClass::Ordinary
    }
}

fn decoded_from(ins: Instruction, pc: u64, remaining_len: usize) -> Option<DecodedInsn> {
    if ins.is_invalid() || ins.len() == 0 || ins.len() > remaining_len {
        return None;
    }
    Some(DecodedInsn {
        pc,
        len: ins.len(),
        class: classify(&ins),
        instruction: ins,
    })
}

/// Decode one instruction at `pc` from `bytes` (the bytes at `pc`).
/// Returns `None` for invalid or truncated encodings.
pub fn decode_one(bytes: &[u8], pc: u64) -> Option<DecodedInsn> {
    let mut decoder = decoder64(bytes, pc);
    if !decoder.can_decode() {
        return None;
    }
    decoded_from(decoder.decode(), pc, bytes.len())
}

/// Instructions whose effects are outside the P1a envelope even
/// though they decode: system/state-save/trap forms that copied
/// native execution in the executor process would not serve with
/// guest semantics.
fn refused_mnemonic(m: Mnemonic) -> Option<&'static str> {
    Some(match m {
        Mnemonic::Hlt => "HLT outside P1a envelope",
        Mnemonic::Rdpmc => "RDPMC outside P1a envelope",
        Mnemonic::Rdmsr | Mnemonic::Wrmsr => "MSR access outside P1a envelope",
        Mnemonic::Rdfsbase
        | Mnemonic::Rdgsbase
        | Mnemonic::Wrfsbase
        | Mnemonic::Wrgsbase
        | Mnemonic::Swapgs => "FS/GS base access outside P1a envelope",
        Mnemonic::Getsec | Mnemonic::Invd | Mnemonic::Wbinvd | Mnemonic::Invlpg => {
            "system instruction outside P1a envelope"
        }
        Mnemonic::Monitor
        | Mnemonic::Mwait
        | Mnemonic::Monitorx
        | Mnemonic::Mwaitx
        | Mnemonic::Umonitor
        | Mnemonic::Umwait
        | Mnemonic::Tpause
        | Mnemonic::Rdpru => "counter/wait instruction outside P1a envelope",
        Mnemonic::Rdpkru | Mnemonic::Wrpkru => "PKRU access outside P1a envelope",
        Mnemonic::Emms | Mnemonic::Femms | Mnemonic::Wait => {
            "x87/MMX state instruction outside P1a envelope"
        }
        Mnemonic::Ldmxcsr | Mnemonic::Stmxcsr | Mnemonic::Vldmxcsr | Mnemonic::Vstmxcsr => {
            "MXCSR access outside P1a envelope"
        }
        Mnemonic::Ldtilecfg
        | Mnemonic::Sttilecfg
        | Mnemonic::Tileloadd
        | Mnemonic::Tileloaddt1
        | Mnemonic::Tilestored
        | Mnemonic::Tilezero
        | Mnemonic::Tilerelease => "AMX tile state outside P1a envelope",
        Mnemonic::In | Mnemonic::Out => "port I/O outside P1a envelope",
        Mnemonic::Encls | Mnemonic::Serialize => "system instruction outside P1a envelope",
        Mnemonic::Clflush | Mnemonic::Clflushopt | Mnemonic::Clwb | Mnemonic::Cldemote => {
            "cache maintenance outside P1a envelope"
        }
        Mnemonic::Fxsave
        | Mnemonic::Fxsave64
        | Mnemonic::Fxrstor
        | Mnemonic::Fxrstor64
        | Mnemonic::Xsavec
        | Mnemonic::Xsavec64
        | Mnemonic::Xrstor64
        | Mnemonic::Xrstors64
        | Mnemonic::Xsaves64
        | Mnemonic::Xsave
        | Mnemonic::Xsave64
        | Mnemonic::Xsaveopt
        | Mnemonic::Xsaves
        | Mnemonic::Xrstor
        | Mnemonic::Xrstors
        | Mnemonic::Xsetbv => "extended-state save/restore outside P1a envelope",
        Mnemonic::Pushf | Mnemonic::Pushfq | Mnemonic::Popf | Mnemonic::Popfq => {
            "direct flags stack access outside P1a envelope"
        }
        _ => return None,
    })
}

/// First opcode byte(s) after legacy/REX prefixes, for the
/// opcode-space partition below.
fn refused_opcode_space(bytes: &[u8]) -> Option<&'static str> {
    // Skip every legacy prefix and REX byte in any order or
    // repetition: the validated decoder accepts redundant forms
    // (e.g. `40 40`, `40 66`), so a single-REX walk disagrees
    // with it and is unsound. Only the instruction's own decoded
    // byte extent is scanned by callers.
    let mut i = 0;
    while i < bytes.len()
        && (matches!(
            bytes[i],
            0xf0 | 0xf2 | 0xf3 | 0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0x66 | 0x67
        ) || (0x40..=0x4f).contains(&bytes[i]))
    {
        i += 1;
    }
    match bytes.get(i) {
        Some(0x0f) => match bytes.get(i + 1) {
            Some(0x01) => Some("0F 01 system opcode space outside P1a envelope"),
            Some(0xae) => Some("0F AE system/save opcode space outside P1a envelope"),
            _ => None,
        },
        Some(0xd8..=0xdf) => Some("x87 opcode space outside P1a envelope"),
        // Two-byte VEX: implied 0F map, opcode follows.
        Some(0xc5) => match bytes.get(i + 2) {
            Some(0x01) => Some("VEX 0F 01 system opcode space outside P1a envelope"),
            Some(0xae) => Some("VEX 0F AE system/save opcode space outside P1a envelope"),
            _ => None,
        },
        // Three-byte VEX / XOP: low five bits of byte 1 select the map.
        Some(0xc4) | Some(0x8f) => {
            let map = bytes.get(i + 1).map_or(0, |b| b & 0x1f);
            if map == 1 {
                match bytes.get(i + 3) {
                    Some(0x01) => Some("VEX 0F 01 system opcode space outside P1a envelope"),
                    Some(0xae) => Some("VEX 0F AE system/save opcode space outside P1a envelope"),
                    _ => None,
                }
            } else {
                None
            }
        }
        // EVEX: mm bits (byte 2, bits 1:0) select the map.
        Some(0x62) => {
            let map = bytes.get(i + 1).map_or(0, |b| b & 0x03);
            if map == 1 {
                match bytes.get(i + 4) {
                    Some(0x01) => Some("EVEX 0F 01 system opcode space outside P1a envelope"),
                    Some(0xae) => Some("EVEX 0F AE system/save opcode space outside P1a envelope"),
                    _ => None,
                }
            } else {
                None
            }
        }
        _ => None,
    }
}

/// A segment register as an explicit operand: `mov` to or from a
/// segment register and `push`/`pop` of one. These read or write a
/// selector, not an address.
const SEGMENT_REGISTER_OPERAND: &str = "segment register operand outside P1a envelope";
/// An FS/GS override on a string instruction. String operands are
/// implicit (`[rsi]`, `[rdi]`); P1a admits FS/GS only on an explicit
/// memory operand.
const FS_GS_ON_STRING: &str = "FS/GS override on string instruction outside P1a envelope";
/// An FS/GS override on a RIP-relative operand. Relocation re-encodes
/// RIP-relative operands; this form has no known compiler source and
/// is refused instead of relocated.
const FS_GS_RIP_RELATIVE: &str = "FS/GS override on RIP-relative operand outside P1a envelope";
/// An FS/GS override that forms no address through the segment: no
/// memory operand, or one iced does not report as formed through it
/// (`lea`, `nop r/m`; a prefetch hint does, and is admitted).
const FS_GS_WITHOUT_MEMORY_ACCESS: &str =
    "FS/GS override without a memory access outside P1a envelope";
/// A segment override register outside ES, CS, SS, DS, FS and GS.
const SEGMENT_OVERRIDE_UNKNOWN: &str = "segment override outside P1a envelope";

/// Refuse any explicit segment-register operand, read or write.
/// Together with the allowlist (which already refuses `lfs`, `lgs`,
/// `lss`, `rdfsbase`, `rdgsbase`, `wrfsbase`, `wrgsbase` and
/// `swapgs`), this keeps every write to a segment register or a
/// segment base outside the envelope.
fn refused_segment_register_operand(ins: &Instruction) -> Option<&'static str> {
    (0..ins.op_count())
        .any(|i| ins.op_kind(i) == OpKind::Register && ins.op_register(i).is_segment_register())
        .then_some(SEGMENT_REGISTER_OPERAND)
}

/// Segment-override admission (P1a). Returns the admitted FS or
/// GS override, `None` for no override or an ES, CS, SS or DS one,
/// or the refusal reason.
///
/// - ES, CS, SS and DS overrides are admitted: 64-bit mode ignores
///   them for address formation (base 0, no limit check), and the
///   copied instruction keeps the prefix byte, so it behaves exactly
///   as it does natively. A RIP-relative operand is re-encoded with
///   the prefix kept; a re-encode that changes length refuses.
/// - FS and GS select the executing thread's TLS base. The copy runs
///   on the thread state a native run would see: in remote mode the
///   tracee thread's own FS/GS bases, which the dispatcher never
///   writes (it sets only the general registers, RIP and RFLAGS); in
///   process the host thread's, which is the thread the code runs
///   on. An FS/GS override is admitted only where it forms the
///   address of an explicit memory operand (load, store, RMW,
///   push/pop r/m, moffs, prefetch hint): this returns it, and the
///   caller requires iced to report that segment as read (iced does
///   for an address-forming operand, not for `lea` or `nop r/m`) and
///   allows it as the one non-GPR register.
/// - Refused, each by name: FS/GS on a string instruction or on a
///   RIP-relative operand (here), and FS/GS without a memory access
///   (in the caller: no memory operand, or `lea`/`nop r/m`).
/// - `rdfsbase`/`rdgsbase` stay refused (by the allowlist). They
///   expose the TLS base as a data value rather than forming an
///   address with it, and user-mode FSGSBASE access depends on the
///   kernel enabling it (#UD otherwise), a host property this
///   envelope does not model.
fn admitted_segment_override(ins: &Instruction) -> Result<Option<Register>, &'static str> {
    let seg = ins.segment_prefix();
    match seg {
        Register::None | Register::ES | Register::CS | Register::SS | Register::DS => Ok(None),
        Register::FS | Register::GS => {
            if (0..ins.op_count()).any(|i| {
                matches!(
                    ins.op_kind(i),
                    OpKind::MemorySegSI
                        | OpKind::MemorySegESI
                        | OpKind::MemorySegRSI
                        | OpKind::MemoryESDI
                        | OpKind::MemoryESEDI
                        | OpKind::MemorySegDI
                        | OpKind::MemorySegEDI
                        | OpKind::MemorySegRDI
                        | OpKind::MemoryESRDI
                )
            }) {
                return Err(FS_GS_ON_STRING);
            }
            if ins.is_ip_rel_memory_operand() {
                return Err(FS_GS_RIP_RELATIVE);
            }
            Ok(Some(seg))
        }
        _ => Err(SEGMENT_OVERRIDE_UNKNOWN),
    }
}

/// A 66h operand-size prefix on a near control transfer. In 64-bit
/// mode Intel ignores it, and AMD honours it: a 16-bit target or
/// pop, and a 2-byte displacement for rel32 forms, so even the
/// instruction length differs. This crate decodes Intel's form
/// (`DecoderOptions::NONE`), so on an AMD host a translated
/// branch, exit or resolved target would silently differ from
/// native execution. Each class refuses by name, fail-closed: every
/// 66h in the prefix run counts, including the REX.W forms that
/// both vendors decode alike.
const OSZ_DIRECT_BRANCH: &str = "66h-prefixed near direct branch outside P1a envelope";
const OSZ_RETURN: &str = "66h-prefixed near return outside P1a envelope";
const OSZ_INDIRECT_BRANCH: &str = "66h-prefixed near indirect branch outside P1a envelope";

/// Whether the legacy-prefix and REX run of the `len`-byte
/// instruction at the start of `bytes` holds a 66h byte. The run
/// is scanned in any order and repetition, as the decoder accepts
/// it (a REX byte followed by a legacy prefix is ignored, but the
/// prefix still applies).
fn has_operand_size_prefix(bytes: &[u8], len: usize) -> bool {
    bytes
        .iter()
        .take(len)
        .take_while(|&&b| {
            matches!(
                b,
                0xf0 | 0xf2 | 0xf3 | 0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0x66 | 0x67
            ) || (0x40..=0x4f).contains(&b)
        })
        .any(|&b| b == 0x66)
}

/// Positive admission list for Ordinary instructions: every
/// mnemonic here has effects only on GPRs, RFLAGS, the guest
/// stack, and ordinary memory operands, which copied native
/// execution reproduces exactly. Anything not listed refuses by
/// name — a denylist of hidden-state families cannot prove
/// totality (round-3/5 reviews), so admission is allowlist-first
/// and the family guards below are a second layer.
fn allowed_ordinary(m: Mnemonic) -> bool {
    matches!(
        m,
        Mnemonic::Mov
            | Mnemonic::Movzx
            | Mnemonic::Movsx
            | Mnemonic::Movsxd
            | Mnemonic::Movbe
            | Mnemonic::Lea
            | Mnemonic::Xchg
            | Mnemonic::Xadd
            | Mnemonic::Cmpxchg
            | Mnemonic::Push
            | Mnemonic::Pop
            | Mnemonic::Leave
            | Mnemonic::Nop
            | Mnemonic::Pause
            | Mnemonic::Endbr64
            | Mnemonic::Endbr32
            | Mnemonic::Add
            | Mnemonic::Adc
            | Mnemonic::Sub
            | Mnemonic::Sbb
            | Mnemonic::And
            | Mnemonic::Or
            | Mnemonic::Xor
            | Mnemonic::Cmp
            | Mnemonic::Test
            | Mnemonic::Inc
            | Mnemonic::Dec
            | Mnemonic::Neg
            | Mnemonic::Not
            | Mnemonic::Imul
            | Mnemonic::Mul
            | Mnemonic::Div
            | Mnemonic::Idiv
            | Mnemonic::Shl
            | Mnemonic::Shr
            | Mnemonic::Sar
            | Mnemonic::Rol
            | Mnemonic::Ror
            | Mnemonic::Rcl
            | Mnemonic::Rcr
            | Mnemonic::Bt
            | Mnemonic::Bts
            | Mnemonic::Btr
            | Mnemonic::Btc
            | Mnemonic::Bsf
            | Mnemonic::Bsr
            | Mnemonic::Tzcnt
            | Mnemonic::Lzcnt
            | Mnemonic::Popcnt
            | Mnemonic::Bswap
            | Mnemonic::Cbw
            | Mnemonic::Cwde
            | Mnemonic::Cdqe
            | Mnemonic::Cwd
            | Mnemonic::Cdq
            | Mnemonic::Cqo
            | Mnemonic::Lahf
            | Mnemonic::Sahf
            | Mnemonic::Cld
            | Mnemonic::Std
            | Mnemonic::Cmova
            | Mnemonic::Cmovae
            | Mnemonic::Cmovb
            | Mnemonic::Cmovbe
            | Mnemonic::Cmove
            | Mnemonic::Cmovg
            | Mnemonic::Cmovge
            | Mnemonic::Cmovl
            | Mnemonic::Cmovle
            | Mnemonic::Cmovne
            | Mnemonic::Cmovno
            | Mnemonic::Cmovnp
            | Mnemonic::Cmovns
            | Mnemonic::Cmovo
            | Mnemonic::Cmovp
            | Mnemonic::Cmovs
            | Mnemonic::Seta
            | Mnemonic::Setae
            | Mnemonic::Setb
            | Mnemonic::Setbe
            | Mnemonic::Sete
            | Mnemonic::Setg
            | Mnemonic::Setge
            | Mnemonic::Setl
            | Mnemonic::Setle
            | Mnemonic::Setne
            | Mnemonic::Setno
            | Mnemonic::Setnp
            | Mnemonic::Setns
            | Mnemonic::Seto
            | Mnemonic::Setp
            | Mnemonic::Sets
            | Mnemonic::Movsb
            | Mnemonic::Movsw
            | Mnemonic::Movsd
            | Mnemonic::Movsq
            | Mnemonic::Stosb
            | Mnemonic::Stosw
            | Mnemonic::Stosd
            | Mnemonic::Stosq
            | Mnemonic::Lodsb
            | Mnemonic::Lodsw
            | Mnemonic::Lodsd
            | Mnemonic::Lodsq
            | Mnemonic::Cmpsb
            | Mnemonic::Cmpsw
            | Mnemonic::Cmpsd
            | Mnemonic::Cmpsq
            | Mnemonic::Scasb
            | Mnemonic::Scasw
            | Mnemonic::Scasd
            | Mnemonic::Scasq
            | Mnemonic::Prefetchnta
            | Mnemonic::Prefetcht0
            | Mnemonic::Prefetcht1
            | Mnemonic::Prefetcht2
            | Mnemonic::Prefetchw
    )
}

/// Instruction admission envelope.
///
/// - [`DecodeEnvelope::P1a`]: the default GPR/RFLAGS/memory + explicit
///   `FS`/`GS` address envelope (safe both in-process and remote).
/// - [`DecodeEnvelope::RemoteSimd`]: for remote out-of-process ptrace drivers
///   only, where the tracer runs in a separate process and never touches guest
///   XMM/YMM/ZMM/K registers. Adds an explicit allowlist of ordinary integer
///   and data-movement SSE/AVX/AVX2/AVX-512/BMI/GPR instructions, CET
///   `rdsspd`/`rdsspq` hint-NOPs (guarded by `check_cet_inactive()`),
///   unprivileged `xtest` (`0F 01 D6`, used in glibc `*_rtm` IFUNC epilogues
///   before `vzeroupper` on TSX-capable Intel CPUs; `xbegin`/`xend`/`xabort`
///   remain strictly refused so guests can never enter a transaction), and
///   unprivileged user `fxsave`/`fxrstor`/`xsave`/`xsavec`/`xsaveopt`/`xrstor`
///   (used by `ld.so` lazy PLT resolvers; copied natively without masking
///   `EDX:EAX` against host XCR0 components), while keeping direct MXCSR, x87,
///   privileged `xsaves`/`xrstors`/`xsetbv`, AMX, PKRU (`wrpkru`), FSGSBASE,
///   `incsspq`, TSX `xbegin`/`xend`/`xabort`, and other system opcode spaces
///   (`0F 01`, `0F AE`, `D8..DF`) refused by name.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DecodeEnvelope {
    #[default]
    P1a,
    RemoteSimd,
}

/// Unprivileged user-mode extended-state save/restore forms executed by
/// dynamic-linker lazy PLT resolvers (`_dl_runtime_resolve_{xsavec,xsave,fxsave}`).
/// Admitted ONLY in [`DecodeEnvelope::RemoteSimd`] (separate tracer process
/// where guest XMM/YMM/ZMM/K/x87 state is never touched by the dispatcher);
/// privileged `xsaves`/`xrstors`/`xsetbv` and `P1a` stay strictly refused.
fn is_remote_user_xstate(m: Mnemonic) -> bool {
    matches!(
        m,
        Mnemonic::Fxsave
            | Mnemonic::Fxsave64
            | Mnemonic::Fxrstor
            | Mnemonic::Fxrstor64
            | Mnemonic::Xsave
            | Mnemonic::Xsave64
            | Mnemonic::Xsavec
            | Mnemonic::Xsavec64
            | Mnemonic::Xsaveopt
            | Mnemonic::Xsaveopt64
            | Mnemonic::Xrstor
            | Mnemonic::Xrstor64
    )
}

/// Positive admission extension for [`DecodeEnvelope::RemoteSimd`]: ordinary
/// extra GPR/BMI and integer/data-movement SSE/AVX/AVX2/AVX-512/mask
/// instructions that touch only GPRs, RFLAGS, memory, and XMM/YMM/ZMM/K
/// registers with no MXCSR, x87, AMX, or hidden system state effects.
fn allowed_remote_simd(m: Mnemonic) -> bool {
    matches!(
        m,
        // Extra GPR / BMI1 / BMI2 / CET hint-NOP (rdssp is a NOP when shadow stack is inactive)
        Mnemonic::Rdsspd
            | Mnemonic::Rdsspq
            | Mnemonic::Shld
            | Mnemonic::Shrd
            | Mnemonic::Cmpxchg8b
            | Mnemonic::Cmpxchg16b
            | Mnemonic::Clc
            | Mnemonic::Stc
            | Mnemonic::Cmc
            | Mnemonic::Andn
            | Mnemonic::Bextr
            | Mnemonic::Blsi
            | Mnemonic::Blsmsk
            | Mnemonic::Blsr
            | Mnemonic::Bzhi
            | Mnemonic::Mulx
            | Mnemonic::Pdep
            | Mnemonic::Pext
            | Mnemonic::Rorx
            | Mnemonic::Sarx
            | Mnemonic::Shlx
            | Mnemonic::Shrx
            // SSE / SSE2 / SSSE3 / SSE4 data-movement, compare, shuffle, bitwise, integer ALU
            | Mnemonic::Movaps
            | Mnemonic::Movups
            | Mnemonic::Movapd
            | Mnemonic::Movupd
            | Mnemonic::Movdqa
            | Mnemonic::Movdqu
            | Mnemonic::Movd
            | Mnemonic::Movq
            | Mnemonic::Movss
            | Mnemonic::Movsd
            | Mnemonic::Movlps
            | Mnemonic::Movhps
            | Mnemonic::Movlpd
            | Mnemonic::Movhpd
            | Mnemonic::Movlhps
            | Mnemonic::Movhlps
            | Mnemonic::Movmskps
            | Mnemonic::Movmskpd
            | Mnemonic::Movddup
            | Mnemonic::Movshdup
            | Mnemonic::Movsldup
            | Mnemonic::Movntdq
            | Mnemonic::Movntps
            | Mnemonic::Movntpd
            | Mnemonic::Movntdqa
            | Mnemonic::Lddqu
            | Mnemonic::Pxor
            | Mnemonic::Por
            | Mnemonic::Pand
            | Mnemonic::Pandn
            | Mnemonic::Xorps
            | Mnemonic::Xorpd
            | Mnemonic::Orps
            | Mnemonic::Orpd
            | Mnemonic::Andps
            | Mnemonic::Andpd
            | Mnemonic::Andnps
            | Mnemonic::Andnpd
            | Mnemonic::Pcmpeqb
            | Mnemonic::Pcmpeqw
            | Mnemonic::Pcmpeqd
            | Mnemonic::Pcmpeqq
            | Mnemonic::Pcmpgtb
            | Mnemonic::Pcmpgtw
            | Mnemonic::Pcmpgtd
            | Mnemonic::Pcmpgtq
            | Mnemonic::Pmovmskb
            | Mnemonic::Pmovzxbw
            | Mnemonic::Pmovzxbd
            | Mnemonic::Pmovzxbq
            | Mnemonic::Pmovzxwd
            | Mnemonic::Pmovzxwq
            | Mnemonic::Pmovzxdq
            | Mnemonic::Pmovsxbw
            | Mnemonic::Pmovsxbd
            | Mnemonic::Pmovsxbq
            | Mnemonic::Pmovsxwd
            | Mnemonic::Pmovsxwq
            | Mnemonic::Pmovsxdq
            | Mnemonic::Paddb
            | Mnemonic::Paddw
            | Mnemonic::Paddd
            | Mnemonic::Paddq
            | Mnemonic::Psubb
            | Mnemonic::Psubw
            | Mnemonic::Psubd
            | Mnemonic::Psubq
            | Mnemonic::Pminub
            | Mnemonic::Pmaxub
            | Mnemonic::Pminsb
            | Mnemonic::Pmaxsb
            | Mnemonic::Pminuw
            | Mnemonic::Pmaxuw
            | Mnemonic::Pminsw
            | Mnemonic::Pmaxsw
            | Mnemonic::Pminud
            | Mnemonic::Pmaxud
            | Mnemonic::Pminsd
            | Mnemonic::Pmaxsd
            | Mnemonic::Pshufb
            | Mnemonic::Pshufd
            | Mnemonic::Pshufhw
            | Mnemonic::Pshuflw
            | Mnemonic::Shufps
            | Mnemonic::Shufpd
            | Mnemonic::Punpcklbw
            | Mnemonic::Punpcklwd
            | Mnemonic::Punpckldq
            | Mnemonic::Punpcklqdq
            | Mnemonic::Punpckhbw
            | Mnemonic::Punpckhwd
            | Mnemonic::Punpckhdq
            | Mnemonic::Punpckhqdq
            | Mnemonic::Unpcklps
            | Mnemonic::Unpckhps
            | Mnemonic::Unpcklpd
            | Mnemonic::Unpckhpd
            | Mnemonic::Palignr
            | Mnemonic::Pinsrb
            | Mnemonic::Pinsrw
            | Mnemonic::Pinsrd
            | Mnemonic::Pinsrq
            | Mnemonic::Pextrb
            | Mnemonic::Pextrw
            | Mnemonic::Pextrd
            | Mnemonic::Pextrq
            | Mnemonic::Psllw
            | Mnemonic::Pslld
            | Mnemonic::Psllq
            | Mnemonic::Pslldq
            | Mnemonic::Psrlw
            | Mnemonic::Psrld
            | Mnemonic::Psrlq
            | Mnemonic::Psrldq
            | Mnemonic::Psraw
            | Mnemonic::Psrad
            | Mnemonic::Ptest
            | Mnemonic::Packuswb
            | Mnemonic::Packsswb
            | Mnemonic::Packusdw
            | Mnemonic::Packssdw
            | Mnemonic::Pblendvb
            | Mnemonic::Pblendw
            | Mnemonic::Blendps
            | Mnemonic::Blendpd
            | Mnemonic::Blendvps
            | Mnemonic::Blendvpd
            | Mnemonic::Pcmpestri
            | Mnemonic::Pcmpestrm
            | Mnemonic::Pcmpistri
            | Mnemonic::Pcmpistrm
            // AVX / AVX2 / AVX-512 (EVEX) integer & data movement & masks
            | Mnemonic::Vzeroupper
            | Mnemonic::Vzeroall
            | Mnemonic::Vmovaps
            | Mnemonic::Vmovups
            | Mnemonic::Vmovapd
            | Mnemonic::Vmovupd
            | Mnemonic::Vmovdqa
            | Mnemonic::Vmovdqa32
            | Mnemonic::Vmovdqa64
            | Mnemonic::Vmovdqu
            | Mnemonic::Vmovdqu8
            | Mnemonic::Vmovdqu16
            | Mnemonic::Vmovdqu32
            | Mnemonic::Vmovdqu64
            | Mnemonic::Vmovd
            | Mnemonic::Vmovq
            | Mnemonic::Vmovss
            | Mnemonic::Vmovsd
            | Mnemonic::Vmovlps
            | Mnemonic::Vmovhps
            | Mnemonic::Vmovlpd
            | Mnemonic::Vmovhpd
            | Mnemonic::Vmovlhps
            | Mnemonic::Vmovhlps
            | Mnemonic::Vmovmskps
            | Mnemonic::Vmovmskpd
            | Mnemonic::Vmovddup
            | Mnemonic::Vmovshdup
            | Mnemonic::Vmovsldup
            | Mnemonic::Vmovntdq
            | Mnemonic::Vmovntps
            | Mnemonic::Vmovntpd
            | Mnemonic::Vmovntdqa
            | Mnemonic::Vlddqu
            // Masked integer moves. The hardware suppresses faults for
            // masked-off elements, zeroes them on a load and leaves them
            // alone on a store, and none of that touches MXCSR, RFLAGS or
            // hidden state. Floating-point masked forms, legacy maskmov
            // and gathers stay refused below by omission.
            | Mnemonic::Vpmaskmovd
            | Mnemonic::Vpmaskmovq
            | Mnemonic::Vpxor
            | Mnemonic::Vpxord
            | Mnemonic::Vpxorq
            | Mnemonic::Vpor
            | Mnemonic::Vpord
            | Mnemonic::Vporq
            | Mnemonic::Vpand
            | Mnemonic::Vpandd
            | Mnemonic::Vpandq
            | Mnemonic::Vpandn
            | Mnemonic::Vpandnd
            | Mnemonic::Vpandnq
            | Mnemonic::Vxorps
            | Mnemonic::Vxorpd
            | Mnemonic::Vorps
            | Mnemonic::Vorpd
            | Mnemonic::Vandps
            | Mnemonic::Vandpd
            | Mnemonic::Vandnps
            | Mnemonic::Vandnpd
            | Mnemonic::Vpcmpeqb
            | Mnemonic::Vpcmpeqw
            | Mnemonic::Vpcmpeqd
            | Mnemonic::Vpcmpeqq
            | Mnemonic::Vpcmpgtb
            | Mnemonic::Vpcmpgtw
            | Mnemonic::Vpcmpgtd
            | Mnemonic::Vpcmpgtq
            | Mnemonic::Vpcmpb
            | Mnemonic::Vpcmpub
            | Mnemonic::Vpcmpw
            | Mnemonic::Vpcmpuw
            | Mnemonic::Vpcmpd
            | Mnemonic::Vpcmpud
            | Mnemonic::Vpcmpq
            | Mnemonic::Vpcmpuq
            | Mnemonic::Vpmovmskb
            | Mnemonic::Vpmovb2m
            | Mnemonic::Vpmovw2m
            | Mnemonic::Vpmovd2m
            | Mnemonic::Vpmovq2m
            | Mnemonic::Vpmovm2b
            | Mnemonic::Vpmovm2w
            | Mnemonic::Vpmovm2d
            | Mnemonic::Vpmovm2q
            | Mnemonic::Vpmovzxbw
            | Mnemonic::Vpmovzxbd
            | Mnemonic::Vpmovzxbq
            | Mnemonic::Vpmovzxwd
            | Mnemonic::Vpmovzxwq
            | Mnemonic::Vpmovzxdq
            | Mnemonic::Vpmovsxbw
            | Mnemonic::Vpmovsxbd
            | Mnemonic::Vpmovsxbq
            | Mnemonic::Vpmovsxwd
            | Mnemonic::Vpmovsxwq
            | Mnemonic::Vpmovsxdq
            | Mnemonic::Vpaddb
            | Mnemonic::Vpaddw
            | Mnemonic::Vpaddd
            | Mnemonic::Vpaddq
            | Mnemonic::Vpsubb
            | Mnemonic::Vpsubw
            | Mnemonic::Vpsubd
            | Mnemonic::Vpsubq
            | Mnemonic::Vpminub
            | Mnemonic::Vpmaxub
            | Mnemonic::Vpminsb
            | Mnemonic::Vpmaxsb
            | Mnemonic::Vpminuw
            | Mnemonic::Vpmaxuw
            | Mnemonic::Vpminsw
            | Mnemonic::Vpmaxsw
            | Mnemonic::Vpminud
            | Mnemonic::Vpmaxud
            | Mnemonic::Vpminsd
            | Mnemonic::Vpmaxsd
            | Mnemonic::Vpminuq
            | Mnemonic::Vpmaxuq
            | Mnemonic::Vpminsq
            | Mnemonic::Vpmaxsq
            | Mnemonic::Vpshufb
            | Mnemonic::Vpshufd
            | Mnemonic::Vpshufhw
            | Mnemonic::Vpshuflw
            | Mnemonic::Vshufps
            | Mnemonic::Vshufpd
            | Mnemonic::Vpunpcklbw
            | Mnemonic::Vpunpcklwd
            | Mnemonic::Vpunpckldq
            | Mnemonic::Vpunpcklqdq
            | Mnemonic::Vpunpckhbw
            | Mnemonic::Vpunpckhwd
            | Mnemonic::Vpunpckhdq
            | Mnemonic::Vpunpckhqdq
            | Mnemonic::Vunpcklps
            | Mnemonic::Vunpckhps
            | Mnemonic::Vunpcklpd
            | Mnemonic::Vunpckhpd
            | Mnemonic::Vpalignr
            | Mnemonic::Valignd
            | Mnemonic::Valignq
            | Mnemonic::Vpbroadcastb
            | Mnemonic::Vpbroadcastw
            | Mnemonic::Vpbroadcastd
            | Mnemonic::Vpbroadcastq
            | Mnemonic::Vbroadcastss
            | Mnemonic::Vbroadcastsd
            | Mnemonic::Vbroadcasti128
            | Mnemonic::Vbroadcasti32x2
            | Mnemonic::Vbroadcasti32x4
            | Mnemonic::Vbroadcasti64x2
            | Mnemonic::Vbroadcasti32x8
            | Mnemonic::Vbroadcasti64x4
            // Lane extraction and insertion, float spellings included.
            // These move bits between registers and memory without
            // reading MXCSR or rounding anything, which is why they sit
            // with data movement rather than arithmetic. Compilers
            // extract integer lanes this way constantly.
            | Mnemonic::Vextractps
            | Mnemonic::Vextractf128
            | Mnemonic::Vinsertf128
            | Mnemonic::Vextracti128
            | Mnemonic::Vextracti32x4
            | Mnemonic::Vextracti64x2
            | Mnemonic::Vextracti32x8
            | Mnemonic::Vextracti64x4
            | Mnemonic::Vinserti128
            | Mnemonic::Vinserti32x4
            | Mnemonic::Vinserti64x2
            | Mnemonic::Vinserti32x8
            | Mnemonic::Vinserti64x4
            | Mnemonic::Vpermq
            | Mnemonic::Vpermd
            | Mnemonic::Vperm2i128
            | Mnemonic::Vperm2f128
            | Mnemonic::Vpermb
            | Mnemonic::Vpermw
            | Mnemonic::Vpermi2b
            | Mnemonic::Vpermi2w
            | Mnemonic::Vpermi2d
            | Mnemonic::Vpermi2q
            | Mnemonic::Vpermt2b
            | Mnemonic::Vpermt2w
            | Mnemonic::Vpermt2d
            | Mnemonic::Vpermt2q
            | Mnemonic::Vpinsrb
            | Mnemonic::Vpinsrw
            | Mnemonic::Vpinsrd
            | Mnemonic::Vpinsrq
            | Mnemonic::Vpextrb
            | Mnemonic::Vpextrw
            | Mnemonic::Vpextrd
            | Mnemonic::Vpextrq
            | Mnemonic::Vpsllw
            | Mnemonic::Vpslld
            | Mnemonic::Vpsllq
            | Mnemonic::Vpslldq
            | Mnemonic::Vpsrlw
            | Mnemonic::Vpsrld
            | Mnemonic::Vpsrlq
            | Mnemonic::Vpsrldq
            | Mnemonic::Vpsraw
            | Mnemonic::Vpsrad
            | Mnemonic::Vpsraq
            | Mnemonic::Vpsllvw
            | Mnemonic::Vpsllvd
            | Mnemonic::Vpsllvq
            | Mnemonic::Vpsrlvw
            | Mnemonic::Vpsrlvd
            | Mnemonic::Vpsrlvq
            | Mnemonic::Vpsravw
            | Mnemonic::Vpsravd
            | Mnemonic::Vpsravq
            | Mnemonic::Vptest
            | Mnemonic::Vptestmb
            | Mnemonic::Vptestmw
            | Mnemonic::Vptestmd
            | Mnemonic::Vptestmq
            | Mnemonic::Vptestnmb
            | Mnemonic::Vptestnmw
            | Mnemonic::Vptestnmd
            | Mnemonic::Vptestnmq
            | Mnemonic::Vpackuswb
            | Mnemonic::Vpacksswb
            | Mnemonic::Vpackusdw
            | Mnemonic::Vpackssdw
            | Mnemonic::Vpblendvb
            | Mnemonic::Vpblendw
            | Mnemonic::Vpblendd
            | Mnemonic::Vblendps
            | Mnemonic::Vblendpd
            | Mnemonic::Vblendvps
            | Mnemonic::Vblendvpd
            | Mnemonic::Vpternlogd
            | Mnemonic::Vpternlogq
            | Mnemonic::Vpcmpestri
            | Mnemonic::Vpcmpestrm
            | Mnemonic::Vpcmpistri
            | Mnemonic::Vpcmpistrm
            | Mnemonic::Kmovb
            | Mnemonic::Kmovw
            | Mnemonic::Kmovd
            | Mnemonic::Kmovq
            | Mnemonic::Kandb
            | Mnemonic::Kandw
            | Mnemonic::Kandd
            | Mnemonic::Kandq
            | Mnemonic::Kandnb
            | Mnemonic::Kandnw
            | Mnemonic::Kandnd
            | Mnemonic::Kandnq
            | Mnemonic::Korb
            | Mnemonic::Korw
            | Mnemonic::Kord
            | Mnemonic::Korq
            | Mnemonic::Kxorb
            | Mnemonic::Kxorw
            | Mnemonic::Kxord
            | Mnemonic::Kxorq
            | Mnemonic::Kxnorb
            | Mnemonic::Kxnorw
            | Mnemonic::Kxnord
            | Mnemonic::Kxnorq
            | Mnemonic::Knotb
            | Mnemonic::Knotw
            | Mnemonic::Knotd
            | Mnemonic::Knotq
            | Mnemonic::Kortestb
            | Mnemonic::Kortestw
            | Mnemonic::Kortestd
            | Mnemonic::Kortestq
            | Mnemonic::Ktestb
            | Mnemonic::Ktestw
            | Mnemonic::Ktestd
            | Mnemonic::Ktestq
            | Mnemonic::Kshiftlb
            | Mnemonic::Kshiftlw
            | Mnemonic::Kshiftld
            | Mnemonic::Kshiftlq
            | Mnemonic::Kshiftrb
            | Mnemonic::Kshiftrw
            | Mnemonic::Kshiftrd
            | Mnemonic::Kshiftrq
            | Mnemonic::Kunpckbw
            | Mnemonic::Kunpckwd
            | Mnemonic::Kunpckdq
            | Mnemonic::Kaddb
            | Mnemonic::Kaddw
            | Mnemonic::Kaddd
            | Mnemonic::Kaddq
    )
}

/// Decode one instruction and admit it only if its effects are
/// inside the explicit P1a envelope. Ordinary instructions must be
/// plain next-instruction flow over GPRs/memory: no privilege, no
/// segment/CR/DR/TR/vector/x87/mask registers (explicit or
/// implicit), no segment override except those
/// `admitted_segment_override` admits (ES/CS/SS/DS, and FS/GS
/// forming a memory operand's address), no transactional prefixes,
/// and no refused mnemonic. Control/syscall/nondet classes keep their
/// existing exit semantics; anything else refuses by name. A
/// permissive decoder fallback is not a relocation proof.
pub fn decode_supported(bytes: &[u8], pc: u64) -> Result<DecodedInsn, Refuse> {
    decode_supported_with_envelope(bytes, pc, DecodeEnvelope::P1a)
}

/// As [`decode_supported`], selecting an explicit [`DecodeEnvelope`].
pub fn decode_supported_with_envelope(
    bytes: &[u8],
    pc: u64,
    envelope: DecodeEnvelope,
) -> Result<DecodedInsn, Refuse> {
    let d = decode_one(bytes, pc).ok_or(Refuse::Decode { src_pc: pc })?;
    let mut factory = InstructionInfoFactory::new();
    admit_supported(d, bytes, &mut factory, envelope)
}

fn admit_supported(
    d: DecodedInsn,
    bytes: &[u8],
    factory: &mut InstructionInfoFactory,
    envelope: DecodeEnvelope,
) -> Result<DecodedInsn, Refuse> {
    let pc = d.pc;
    let ins = &d.instruction;
    match d.class {
        InsnClass::Ordinary => {
            let remote_xstate =
                envelope == DecodeEnvelope::RemoteSimd && is_remote_user_xstate(ins.mnemonic());
            let remote_xtest =
                envelope == DecodeEnvelope::RemoteSimd && ins.mnemonic() == Mnemonic::Xtest;
            // Named system state first, so the new mnemonic refusal
            // doesn't flatten a specific reason into a generic one.
            if !remote_xstate && let Some(reason) = refused_mnemonic(ins.mnemonic()) {
                return Err(Refuse::Unrelocatable { src_pc: pc, reason });
            }
            let mnemonic_ok = allowed_ordinary(ins.mnemonic())
                || (envelope == DecodeEnvelope::RemoteSimd && allowed_remote_simd(ins.mnemonic()))
                || remote_xstate
                || remote_xtest;
            if !mnemonic_ok {
                return Err(Refuse::MnemonicNotAllowed {
                    src_pc: pc,
                    mnemonic: format!("{:?}", ins.mnemonic()),
                    bytes: bytes[..d.len].to_vec(),
                });
            }
            for i in 0..ins.op_count() {
                match ins.op_kind(i) {
                    OpKind::Register
                    | OpKind::Memory
                    | OpKind::MemorySegSI
                    | OpKind::MemorySegESI
                    | OpKind::MemorySegRSI
                    | OpKind::MemoryESDI
                    | OpKind::MemoryESEDI
                    | OpKind::MemorySegDI
                    | OpKind::MemorySegEDI
                    | OpKind::MemorySegRDI
                    | OpKind::MemoryESRDI
                    | OpKind::Immediate8
                    | OpKind::Immediate16
                    | OpKind::Immediate32
                    | OpKind::Immediate64
                    | OpKind::Immediate8to16
                    | OpKind::Immediate8to32
                    | OpKind::Immediate8to64
                    | OpKind::Immediate32to64 => {}
                    _ => {
                        return Err(Refuse::Unrelocatable {
                            src_pc: pc,
                            reason: "operand kind outside modeled P1a envelope",
                        });
                    }
                }
            }
            if ins.flow_control() != FlowControl::Next {
                return Err(Refuse::Unrelocatable {
                    src_pc: pc,
                    reason: "unsupported control flow outside P1a envelope",
                });
            }
            if ins.is_privileged() {
                return Err(Refuse::Unrelocatable {
                    src_pc: pc,
                    reason: "privileged instruction outside P1a envelope",
                });
            }
            if let Some(reason) = refused_segment_register_operand(ins) {
                return Err(Refuse::Unrelocatable { src_pc: pc, reason });
            }
            let tls_segment = match admitted_segment_override(ins) {
                Ok(seg) => seg,
                Err(reason) => return Err(Refuse::Unrelocatable { src_pc: pc, reason }),
            };
            if !remote_xstate && ins.is_save_restore_instruction() {
                return Err(Refuse::Unrelocatable {
                    src_pc: pc,
                    reason: "save/restore instruction outside P1a envelope",
                });
            }
            // Family/encoding coverage for hidden architectural
            // state that register-use metadata does not enumerate:
            // the 0F 01 (system: PKRU, counters, SGX, serialize,
            // shadow-stack) and 0F AE (save/restore, MXCSR, fences,
            // WAITPKG) maps and the x87 ESC map are refused as
            // spaces, not example-by-example.
            if !(remote_xstate || remote_xtest)
                && let Some(reason) = refused_opcode_space(bytes)
            {
                return Err(Refuse::Unrelocatable { src_pc: pc, reason });
            }
            if ins.has_xacquire_prefix() || ins.has_xrelease_prefix() {
                return Err(Refuse::Unrelocatable {
                    src_pc: pc,
                    reason: "transactional prefix outside P1a envelope",
                });
            }
            let info = factory.info(ins);
            // An FS/GS read stands for an address-forming operand only
            // because explicit segment-register operands (`push fs`,
            // `mov eax, fs`, which also report an FS read) are refused
            // above, by `refused_segment_register_operand`.
            if let Some(seg) = tls_segment
                && !info
                    .used_registers()
                    .any(|u| u.register() == seg && u.access() == OpAccess::Read)
            {
                return Err(Refuse::Unrelocatable {
                    src_pc: pc,
                    reason: FS_GS_WITHOUT_MEMORY_ACCESS,
                });
            }
            for used in info.used_registers() {
                let r: Register = used.register();
                // The admitted FS/GS override: the segment is read to
                // form the memory operand's address, and nothing else.
                if Some(r) == tls_segment && used.access() == OpAccess::Read {
                    continue;
                }
                let vector_ok = envelope == DecodeEnvelope::RemoteSimd
                    && (r.is_xmm()
                        || r.is_ymm()
                        || r.is_zmm()
                        || matches!(
                            r,
                            Register::K0
                                | Register::K1
                                | Register::K2
                                | Register::K3
                                | Register::K4
                                | Register::K5
                                | Register::K6
                                | Register::K7
                        ));
                if r != Register::None && !r.is_gpr() && !r.is_ip() && !vector_ok {
                    return Err(Refuse::Unrelocatable {
                        src_pc: pc,
                        reason: "non-GPR register effect outside P1a envelope",
                    });
                }
            }
        }
        InsnClass::CondBranch { .. }
        | InsnClass::DirectJump { .. }
        | InsnClass::DirectCall { .. }
            if has_operand_size_prefix(bytes, d.len) =>
        {
            return Err(Refuse::Unrelocatable {
                src_pc: pc,
                reason: OSZ_DIRECT_BRANCH,
            });
        }
        InsnClass::Return if has_operand_size_prefix(bytes, d.len) => {
            return Err(Refuse::Unrelocatable {
                src_pc: pc,
                reason: OSZ_RETURN,
            });
        }
        InsnClass::Indirect if has_operand_size_prefix(bytes, d.len) => {
            return Err(Refuse::Unrelocatable {
                src_pc: pc,
                reason: OSZ_INDIRECT_BRANCH,
            });
        }
        InsnClass::Return if !matches!(ins.code(), Code::Retnq | Code::Retnq_imm16) => {
            return Err(Refuse::Unrelocatable {
                src_pc: pc,
                reason: "far/other return outside P1a envelope",
            });
        }
        InsnClass::Return => {}
        _ => {}
    }
    Ok(d)
}

/// Reusable streaming form of [`decode_supported`] over one source
/// region. It retains a single iced decoder and instruction-info
/// factory across block discovery; `reset` repositions both the
/// byte cursor and IP for a new block start. Admission semantics
/// are shared with `decode_supported` through `admit_supported`.
pub struct SupportedDecoder<'a> {
    decoder: Decoder<'a>,
    factory: InstructionInfoFactory,
    bytes: &'a [u8],
    base: u64,
    envelope: DecodeEnvelope,
}

impl<'a> SupportedDecoder<'a> {
    pub fn new(bytes: &'a [u8], base: u64) -> Self {
        Self::new_with_envelope(bytes, base, DecodeEnvelope::P1a)
    }

    pub fn new_with_envelope(bytes: &'a [u8], base: u64, envelope: DecodeEnvelope) -> Self {
        Self {
            decoder: decoder64(bytes, base),
            factory: InstructionInfoFactory::new(),
            bytes,
            base,
            envelope,
        }
    }

    /// Position the stream at source PC `pc` inside the region.
    pub fn reset(&mut self, pc: u64) -> Result<(), Refuse> {
        let offset = pc
            .checked_sub(self.base)
            .and_then(|o| usize::try_from(o).ok())
            .ok_or(Refuse::Decode { src_pc: pc })?;
        self.decoder
            .set_position(offset)
            .map_err(|_| Refuse::Decode { src_pc: pc })?;
        self.decoder.set_ip(pc);
        Ok(())
    }

    /// Decode and admit the next instruction in the stream.
    pub fn next_supported(&mut self) -> Result<DecodedInsn, Refuse> {
        let pc = self.decoder.ip();
        let offset = self.decoder.position();
        let all: &'a [u8] = self.bytes;
        let Some(bytes) = all.get(offset..) else {
            return Err(Refuse::Decode { src_pc: pc });
        };
        if !self.decoder.can_decode() {
            return Err(Refuse::Decode { src_pc: pc });
        }
        let d = decoded_from(self.decoder.decode(), pc, bytes.len())
            .ok_or(Refuse::Decode { src_pc: pc })?;
        if self.decoder.position() != offset + d.len
            || self.decoder.ip() != pc.wrapping_add(d.len as u64)
        {
            return Err(Refuse::Decode { src_pc: pc });
        }
        admit_supported(d, bytes, &mut self.factory, self.envelope)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broad_decode_corpus_admits_only_allowlisted_mnemonics() {
        // Walk legacy, 0F, prefix-repeated, VEX2/VEX3 and EVEX
        // template spaces. Any Ordinary instruction the envelope
        // admits from this corpus must be on the positive list;
        // anything else must have refused in decode_supported.
        let mut admitted = 0u32;
        let mut check = |bytes: &[u8]| {
            if let Ok(d) = decode_supported(bytes, 0x1000)
                && matches!(d.class, InsnClass::Ordinary)
            {
                admitted += 1;
                assert!(
                    allowed_ordinary(d.instruction.mnemonic()),
                    "admitted non-allowlisted {:?} from {bytes:02x?}",
                    d.instruction.mnemonic()
                );
            }
        };
        for b0 in 0u16..=0xff {
            let b = b0 as u8;
            check(&[b, 0, 0, 0, 0, 0, 0, 0, 0xc3]);
            check(&[0x48, b, 0, 0, 0, 0, 0, 0, 0xc3]);
            check(&[0xf3, b, 0, 0, 0, 0, 0, 0, 0xc3]);
            check(&[0x0f, b, 0, 0, 0, 0, 0, 0, 0xc3]);
            check(&[0x0f, 0x38, b, 0, 0, 0, 0, 0, 0xc3]);
            check(&[0x0f, 0x3a, b, 0, 0, 0, 0, 0, 0xc3]);
            check(&[0x40, 0x40, b, 0, 0, 0, 0, 0, 0xc3]);
            check(&[0xc5, 0xf8, b, 0, 0, 0, 0xc3]);
            check(&[0xc4, 0xe1, 0x78, b, 0, 0xc3]);
            check(&[0xc4, 0xe2, 0x79, b, 0, 0xc3]);
            check(&[0x62, 0xf1, 0x7c, 0x48, b, 0, 0xc3]);
        }
        for b0 in 0u16..=0xff {
            check(&[0xd8 + (b0 % 8) as u8, b0 as u8, 0, 0, 0xc3]);
        }
        assert!(admitted > 100, "corpus walk is vacuous: {admitted}");
    }

    /// The `Unrelocatable` reason `bytes` refuses with, or `None`
    /// when admitted. Any other refusal fails the caller.
    fn seg_refusal(bytes: &[u8]) -> Option<&'static str> {
        match decode_supported(bytes, 0x1000) {
            Ok(d) => {
                assert_eq!(d.len, bytes.len(), "{bytes:02x?}: one whole instruction");
                None
            }
            Err(Refuse::Unrelocatable { reason, .. }) => Some(reason),
            Err(Refuse::MnemonicNotAllowed { .. }) => Some("mnemonic outside modeled P1a envelope"),
            Err(e) => panic!("{bytes:02x?}: unexpected refusal {e:?}"),
        }
    }

    /// Segment overrides: FS/GS forming an explicit memory operand's address is
    /// admitted (every shape a TLS read, a TLS write or the
    /// stack-protector canary takes), and so are ES, CS, SS and DS,
    /// which 64-bit mode ignores. One case per prefix form and operand
    /// shape; each must also decode as Ordinary with that prefix.
    #[test]
    fn segment_override_admits() {
        let cases: &[(&str, &[u8], Register)] = &[
            (
                "mov rax, fs:[0x28]",
                &[0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0],
                Register::FS,
            ),
            (
                "mov rax, fs:[0]",
                &[0x64, 0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0],
                Register::FS,
            ),
            (
                "mov rax, fs:moffs64",
                &[0x64, 0x48, 0xa1, 0x28, 0, 0, 0, 0, 0, 0, 0],
                Register::FS,
            ),
            (
                "mov fs:[0x28], rcx",
                &[0x64, 0x48, 0x89, 0x0c, 0x25, 0x28, 0, 0, 0],
                Register::FS,
            ),
            (
                "xor rdx, fs:[0x28]",
                &[0x64, 0x48, 0x33, 0x14, 0x25, 0x28, 0, 0, 0],
                Register::FS,
            ),
            (
                "sub rax, fs:[0x28]",
                &[0x64, 0x48, 0x2b, 0x04, 0x25, 0x28, 0, 0, 0],
                Register::FS,
            ),
            (
                "cmp rcx, fs:[0x28]",
                &[0x64, 0x48, 0x3b, 0x0c, 0x25, 0x28, 0, 0, 0],
                Register::FS,
            ),
            ("mov rdx, fs:[rcx]", &[0x64, 0x48, 0x8b, 0x11], Register::FS),
            ("mov eax, fs:[eax]", &[0x64, 0x67, 0x8b, 0x00], Register::FS),
            (
                "xchg fs:[0x28], rax",
                &[0x64, 0x48, 0x87, 0x04, 0x25, 0x28, 0, 0, 0],
                Register::FS,
            ),
            (
                "lock cmpxchg fs:[0x10], rcx",
                &[0xf0, 0x64, 0x48, 0x0f, 0xb1, 0x0c, 0x25, 0x10, 0, 0, 0],
                Register::FS,
            ),
            (
                "push qword fs:[0x10]",
                &[0x64, 0xff, 0x34, 0x25, 0x10, 0, 0, 0],
                Register::FS,
            ),
            (
                "pop qword fs:[0x10]",
                &[0x64, 0x8f, 0x04, 0x25, 0x10, 0, 0, 0],
                Register::FS,
            ),
            (
                "mov rax, gs:[0x40]",
                &[0x65, 0x48, 0x8b, 0x04, 0x25, 0x40, 0, 0, 0],
                Register::GS,
            ),
            ("mov rax, gs:[rax]", &[0x65, 0x48, 0x8b, 0x00], Register::GS),
            // Redundant prefixes: the copy is byte-exact, and 64-bit
            // mode lets FS win over an ignored DS in either order.
            ("fs ds mov", &[0x64, 0x3e, 0x48, 0x8b, 0x03], Register::FS),
            ("ds fs mov", &[0x3e, 0x64, 0x48, 0x8b, 0x03], Register::FS),
            ("fs fs mov", &[0x64, 0x64, 0x48, 0x8b, 0x03], Register::FS),
            // FS and GS together: iced takes the last one.
            ("fs gs mov", &[0x64, 0x65, 0x48, 0x8b, 0x03], Register::GS),
            ("gs fs mov", &[0x65, 0x64, 0x48, 0x8b, 0x03], Register::FS),
            (
                "cmove rax, fs:[0x28]",
                &[0x64, 0x48, 0x0f, 0x44, 0x04, 0x25, 0x28, 0, 0, 0],
                Register::FS,
            ),
            (
                "sete byte fs:[0x10]",
                &[0x64, 0x0f, 0x94, 0x04, 0x25, 0x10, 0, 0, 0],
                Register::FS,
            ),
            (
                "movzx eax, byte fs:[0x10]",
                &[0x64, 0x0f, 0xb6, 0x04, 0x25, 0x10, 0, 0, 0],
                Register::FS,
            ),
            (
                "movsxd rax, dword fs:[0x10]",
                &[0x64, 0x48, 0x63, 0x04, 0x25, 0x10, 0, 0, 0],
                Register::FS,
            ),
            (
                "bt dword fs:[0x10], 3",
                &[0x64, 0x0f, 0xba, 0x24, 0x25, 0x10, 0, 0, 0, 0x03],
                Register::FS,
            ),
            (
                "mov ax, fs:[0x28] (66h)",
                &[0x64, 0x66, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0],
                Register::FS,
            ),
            // A prefetch forms its address through FS (iced reports the
            // read); it is a hint that cannot fault, copied natively.
            (
                "prefetcht0 fs:[rax]",
                &[0x64, 0x0f, 0x18, 0x08],
                Register::FS,
            ),
            ("mov rax, ds:[rbx]", &[0x3e, 0x48, 0x8b, 0x03], Register::DS),
            ("mov rax, cs:[rbx]", &[0x2e, 0x48, 0x8b, 0x03], Register::CS),
            ("mov rax, es:[rbx]", &[0x26, 0x48, 0x8b, 0x03], Register::ES),
            ("mov rax, ss:[rbx]", &[0x36, 0x48, 0x8b, 0x03], Register::SS),
            (
                "mov rax, ds:[rip+0x10]",
                &[0x3e, 0x48, 0x8b, 0x05, 0x10, 0, 0, 0],
                Register::DS,
            ),
            (
                "nopw cs:[rax+rax] (compiler padding)",
                &[0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0, 0, 0, 0],
                Register::CS,
            ),
            ("cs nop", &[0x2e, 0x90], Register::CS),
            ("ds movsb", &[0x3e, 0xa4], Register::DS),
            ("es lea", &[0x26, 0x48, 0x8d, 0x03], Register::ES),
        ];
        for (name, bytes, seg) in cases {
            assert_eq!(seg_refusal(bytes), None, "{name}: must be admitted");
            let d = decode_one(bytes, 0x1000).unwrap();
            assert_eq!(d.class, InsnClass::Ordinary, "{name}: class");
            assert_eq!(d.instruction.segment_prefix(), *seg, "{name}: prefix");
        }
    }

    /// Segment overrides: every segment form outside the envelope refuses with its
    /// own reason: segment-register operands (selector reads and
    /// writes), FS/GS on string instructions, on RIP-relative
    /// operands and without a memory access. Writes to a segment base
    /// and segment loads stay refused by the allowlist, by name.
    #[test]
    fn segment_override_refuses_by_name() {
        const MNEMONIC: &str = "mnemonic outside modeled P1a envelope";
        let cases: &[(&str, &[u8], &str)] = &[
            ("mov fs, eax", &[0x8e, 0xe0], SEGMENT_REGISTER_OPERAND),
            ("mov gs, eax", &[0x8e, 0xe8], SEGMENT_REGISTER_OPERAND),
            ("mov ss, eax", &[0x8e, 0xd0], SEGMENT_REGISTER_OPERAND),
            ("mov fs, [rbx]", &[0x8e, 0x23], SEGMENT_REGISTER_OPERAND),
            ("mov eax, fs", &[0x8c, 0xe0], SEGMENT_REGISTER_OPERAND),
            ("mov [rbx], gs", &[0x8c, 0x2b], SEGMENT_REGISTER_OPERAND),
            // The FS read here is a selector store through an FS
            // address: the operand check runs first.
            (
                "mov fs:[rbx], fs",
                &[0x64, 0x8c, 0x23],
                SEGMENT_REGISTER_OPERAND,
            ),
            ("pop fs", &[0x0f, 0xa1], SEGMENT_REGISTER_OPERAND),
            ("pop gs", &[0x0f, 0xa9], SEGMENT_REGISTER_OPERAND),
            ("push fs", &[0x0f, 0xa0], SEGMENT_REGISTER_OPERAND),
            ("push gs", &[0x0f, 0xa8], SEGMENT_REGISTER_OPERAND),
            ("lfs eax, [rbx]", &[0x0f, 0xb4, 0x03], MNEMONIC),
            ("lgs eax, [rbx]", &[0x0f, 0xb5, 0x03], MNEMONIC),
            ("lss eax, [rbx]", &[0x0f, 0xb2, 0x03], MNEMONIC),
            (
                "rdfsbase rax",
                &[0xf3, 0x48, 0x0f, 0xae, 0xc0],
                "FS/GS base access outside P1a envelope",
            ),
            (
                "rdgsbase rax",
                &[0xf3, 0x48, 0x0f, 0xae, 0xc8],
                "FS/GS base access outside P1a envelope",
            ),
            (
                "wrfsbase rax",
                &[0xf3, 0x48, 0x0f, 0xae, 0xd0],
                "FS/GS base access outside P1a envelope",
            ),
            (
                "wrgsbase rax",
                &[0xf3, 0x48, 0x0f, 0xae, 0xd8],
                "FS/GS base access outside P1a envelope",
            ),
            (
                "swapgs",
                &[0x0f, 0x01, 0xf8],
                "FS/GS base access outside P1a envelope",
            ),
            ("fs movsb", &[0x64, 0xa4], FS_GS_ON_STRING),
            ("gs lodsq", &[0x65, 0x48, 0xad], FS_GS_ON_STRING),
            ("fs cmpsb", &[0x64, 0xa6], FS_GS_ON_STRING),
            ("rep fs stosb", &[0xf3, 0x64, 0xaa], FS_GS_ON_STRING),
            (
                "mov rax, fs:[rip+0x10]",
                &[0x64, 0x48, 0x8b, 0x05, 0x10, 0, 0, 0],
                FS_GS_RIP_RELATIVE,
            ),
            (
                "mov gs:[rip+0x10], rax",
                &[0x65, 0x48, 0x89, 0x05, 0x10, 0, 0, 0],
                FS_GS_RIP_RELATIVE,
            ),
            ("fs nop", &[0x64, 0x90], FS_GS_WITHOUT_MEMORY_ACCESS),
            (
                "gs add rax, rcx",
                &[0x65, 0x48, 0x01, 0xc8],
                FS_GS_WITHOUT_MEMORY_ACCESS,
            ),
            (
                "lea rax, fs:[0x28]",
                &[0x64, 0x48, 0x8d, 0x04, 0x25, 0x28, 0, 0, 0],
                FS_GS_WITHOUT_MEMORY_ACCESS,
            ),
            (
                "nopw fs:[rax+rax]",
                &[0x66, 0x64, 0x0f, 0x1f, 0x84, 0x00, 0, 0, 0, 0],
                FS_GS_WITHOUT_MEMORY_ACCESS,
            ),
        ];
        for (name, bytes, reason) in cases {
            assert_eq!(seg_refusal(bytes), Some(*reason), "{name}: refusal reason");
        }
    }

    /// The `Unrelocatable` reason a whole-instruction decode of
    /// `bytes` refuses with, or `None` when admitted.
    fn control_refusal(bytes: &[u8], len: usize) -> Option<&'static str> {
        match decode_supported(bytes, 0x1000) {
            Ok(d) => {
                assert_eq!(d.len, len, "{bytes:02x?}: decoded length");
                None
            }
            Err(Refuse::Unrelocatable { reason, .. }) => Some(reason),
            Err(e) => panic!("{bytes:02x?}: unexpected refusal {e:?}"),
        }
    }

    /// Intel's decode (this crate's) and AMD's of `bytes` differ in
    /// code or length.
    fn vendors_differ(bytes: &[u8]) -> bool {
        let intel = decode_one(bytes, 0x1000).unwrap().instruction;
        let amd = Decoder::with_ip(64, bytes, 0x1000, liteinst_x86::DecoderOptions::AMD).decode();
        intel.code() != amd.code() || intel.len() != amd.len()
    }

    /// 66h-prefixed near control transfers refuse by name, one row
    /// per form. Each row without REX.W is one where AMD's decode
    /// differs from the Intel decode this crate uses (checked here);
    /// the REX.W rows decode alike on both and refuse anyway,
    /// fail-closed. Trailing bytes are padding, never decoded.
    #[test]
    fn operand_size_prefixed_control_refuses_by_name() {
        let cases: &[(&str, &[u8], usize, &str, bool)] = &[
            (
                "66 jmp rel32",
                &[0x66, 0xe9, 0x10, 0, 0, 0, 0x90, 0x90],
                6,
                OSZ_DIRECT_BRANCH,
                true,
            ),
            (
                "66 jmp rel8",
                &[0x66, 0xeb, 0x10, 0x90],
                3,
                OSZ_DIRECT_BRANCH,
                true,
            ),
            (
                "66 call rel32",
                &[0x66, 0xe8, 0x10, 0, 0, 0, 0x90, 0x90],
                6,
                OSZ_DIRECT_BRANCH,
                true,
            ),
            (
                "66 jz rel32",
                &[0x66, 0x0f, 0x84, 0x10, 0, 0, 0, 0x90],
                7,
                OSZ_DIRECT_BRANCH,
                true,
            ),
            (
                "66 jz rel8",
                &[0x66, 0x74, 0x10, 0x90],
                3,
                OSZ_DIRECT_BRANCH,
                true,
            ),
            (
                "66 loop",
                &[0x66, 0xe2, 0x10, 0x90],
                3,
                OSZ_DIRECT_BRANCH,
                true,
            ),
            (
                "66 jrcxz",
                &[0x66, 0xe3, 0x10, 0x90],
                3,
                OSZ_DIRECT_BRANCH,
                true,
            ),
            (
                "rex then 66 jmp rel32",
                &[0x48, 0x66, 0xe9, 0x10, 0, 0, 0, 0x90],
                7,
                OSZ_DIRECT_BRANCH,
                true,
            ),
            (
                "66 rex.w jmp rel32",
                &[0x66, 0x48, 0xe9, 0x10, 0, 0, 0, 0x90],
                7,
                OSZ_DIRECT_BRANCH,
                false,
            ),
            ("66 ret", &[0x66, 0xc3, 0x90], 2, OSZ_RETURN, true),
            (
                "66 ret imm16",
                &[0x66, 0xc2, 0x08, 0x00, 0x90],
                4,
                OSZ_RETURN,
                true,
            ),
            (
                "66 jmp rax",
                &[0x66, 0xff, 0xe0, 0x90],
                3,
                OSZ_INDIRECT_BRANCH,
                true,
            ),
            (
                "66 call rax",
                &[0x66, 0xff, 0xd0, 0x90],
                3,
                OSZ_INDIRECT_BRANCH,
                true,
            ),
            (
                "66 jmp [rax]",
                &[0x66, 0xff, 0x20, 0x90],
                3,
                OSZ_INDIRECT_BRANCH,
                true,
            ),
            (
                "66 call [rip+0x10]",
                &[0x66, 0xff, 0x15, 0x10, 0, 0, 0, 0x90],
                7,
                OSZ_INDIRECT_BRANCH,
                true,
            ),
            (
                "66 rex.w jmp rax",
                &[0x66, 0x48, 0xff, 0xe0, 0x90],
                4,
                OSZ_INDIRECT_BRANCH,
                false,
            ),
        ];
        for (name, bytes, len, reason, diverges) in cases {
            assert_eq!(
                vendors_differ(bytes),
                *diverges,
                "{name}: AMD vs Intel decode divergence"
            );
            assert_eq!(
                control_refusal(bytes, *len),
                Some(*reason),
                "{name}: refusal reason"
            );
        }
    }

    /// Control prefixes that both vendors decode alike stay admitted:
    /// the unprefixed forms, `bnd` (F2), `notrack` (3E), branch hints
    /// (2E/3E on Jcc) and 67h on relative branches.
    #[test]
    fn vendor_neutral_control_prefixes_admitted() {
        let cases: &[(&str, &[u8], usize)] = &[
            ("jmp rel32", &[0xe9, 0x10, 0, 0, 0, 0x90], 5),
            ("call rel32", &[0xe8, 0x10, 0, 0, 0, 0x90], 5),
            ("jz rel8", &[0x74, 0x10, 0x90], 2),
            ("ret", &[0xc3, 0x90], 1),
            ("ret imm16", &[0xc2, 0x08, 0x00, 0x90], 3),
            ("jmp rax", &[0xff, 0xe0, 0x90], 2),
            ("bnd jmp rel32", &[0xf2, 0xe9, 0x10, 0, 0, 0, 0x90], 6),
            ("bnd ret", &[0xf2, 0xc3, 0x90], 2),
            ("notrack jmp rax", &[0x3e, 0xff, 0xe0, 0x90], 3),
            ("hint-not-taken jz", &[0x2e, 0x74, 0x10, 0x90], 3),
            ("hint-taken jz", &[0x3e, 0x74, 0x10, 0x90], 3),
            ("67 jz rel8", &[0x67, 0x74, 0x10, 0x90], 3),
            ("67 jmp rel32", &[0x67, 0xe9, 0x10, 0, 0, 0, 0x90], 6),
        ];
        for (name, bytes, len) in cases {
            assert!(!vendors_differ(bytes), "{name}: vendors agree");
            assert_eq!(control_refusal(bytes, *len), None, "{name}: admitted");
        }
    }

    #[test]
    fn classifies_common_forms() {
        // nop; add rax,1
        assert_eq!(
            decode_one(&[0x90], 0x1000).unwrap().class,
            InsnClass::Ordinary
        );
        // je +2 (short)
        let d = decode_one(&[0x74, 0x02], 0x1000).unwrap();
        assert_eq!(
            d.class,
            InsnClass::CondBranch {
                target: 0x1004,
                loop_like: false
            }
        );
        // syscall
        assert_eq!(
            decode_one(&[0x0f, 0x05], 0x1000).unwrap().class,
            InsnClass::Syscall
        );
        // cpuid
        assert_eq!(
            decode_one(&[0x0f, 0xa2], 0x1000).unwrap().class,
            InsnClass::Nondet(NondetKind::Cpuid)
        );
        // jmp rax
        assert_eq!(
            decode_one(&[0xff, 0xe0], 0x1000).unwrap().class,
            InsnClass::Indirect
        );
        // ret
        assert_eq!(
            decode_one(&[0xc3], 0x1000).unwrap().class,
            InsnClass::Return
        );
        // loop -2
        let d = decode_one(&[0xe2, 0xfe], 0x1000).unwrap();
        assert_eq!(
            d.class,
            InsnClass::CondBranch {
                target: 0x1000,
                loop_like: true
            }
        );
        // invalid: truncated mov rax,imm64
        assert!(decode_one(&[0x48, 0xb8, 0x01], 0x1000).is_none());
    }

    #[test]
    fn streaming_decoder_matches_supported_reference() {
        fn assert_same(actual: &DecodedInsn, expected: &DecodedInsn) {
            assert_eq!(actual.pc, expected.pc);
            assert_eq!(actual.len, expected.len);
            assert_eq!(actual.class, expected.class);
            assert_eq!(actual.instruction.code(), expected.instruction.code());
            assert_eq!(
                actual.instruction.mnemonic(),
                expected.instruction.mnemonic()
            );
            assert_eq!(actual.instruction.ip(), expected.instruction.ip());
            assert_eq!(actual.instruction.next_ip(), expected.instruction.next_ip());
            assert_eq!(
                actual.instruction.op_count(),
                expected.instruction.op_count()
            );
        }

        // xor eax,eax; inc eax; cmp eax,3; jne -6; ret
        let bytes = [0x31, 0xc0, 0xff, 0xc0, 0x83, 0xf8, 0x03, 0x75, 0xf9, 0xc3];
        let mut stream = SupportedDecoder::new(&bytes, 0x1000);
        let mut offset = 0usize;
        for _ in 0..5 {
            let pc = 0x1000 + offset as u64;
            let expected = decode_supported(&bytes[offset..], pc).unwrap();
            let actual = stream.next_supported().unwrap();
            assert_same(&actual, &expected);
            offset += expected.len;
        }
        assert_eq!(offset, bytes.len());

        // Reset repositions both byte cursor and IP to a later
        // block start, matching a fresh supported decode there.
        stream.reset(0x1002).unwrap();
        let expected = decode_supported(&bytes[2..], 0x1002).unwrap();
        let actual = stream.next_supported().unwrap();
        assert_same(&actual, &expected);

        // Admission errors are also shared, not just successes:
        // EMMS is outside the Ordinary envelope.
        let emms = [0x0f, 0x77, 0xc3];
        let mut stream = SupportedDecoder::new(&emms, 0x1000);
        assert_eq!(
            stream.next_supported().unwrap_err(),
            decode_supported(&emms, 0x1000).unwrap_err()
        );
    }

    #[test]
    fn remote_simd_admits_vector_data_ops_and_keeps_system_state_refused() {
        let admitted: &[(&str, &[u8])] = &[
            ("movdqu", &[0xf3, 0x0f, 0x6f, 0x06]), // movdqu (%rsi), %xmm0
            ("movaps", &[0x0f, 0x28, 0xc1]),       // movaps %xmm1, %xmm0
            ("pxor", &[0x66, 0x0f, 0xef, 0xc0]),   // pxor %xmm0, %xmm0
            ("vpxor", &[0xc5, 0xf9, 0xef, 0xc0]),  // vpxor %xmm0, %xmm0, %xmm0
            ("vzeroupper", &[0xc5, 0xf8, 0x77]),   // vzeroupper
            ("kmovq", &[0xc4, 0xe1, 0xfb, 0x93, 0xc1]), // kmovq %k1, %rax
            ("rdsspq", &[0xf3, 0x48, 0x0f, 0x1e, 0xc8]), // rdsspq %rax (CET hint-NOP when SHSTK off)
            ("xtest", &[0x0f, 0x01, 0xd6]),              // xtest (glibc *_rtm IFUNC epilogue check)
            ("xsavec", &[0x0f, 0xc7, 0x64, 0x24, 0x40]), // xsavec 0x40(%rsp) (ld.so PLT resolver)
            ("xrstor", &[0x0f, 0xae, 0x6c, 0x24, 0x40]), // xrstor 0x40(%rsp) (ld.so PLT resolver)
            ("shld", &[0x48, 0x0f, 0xa4, 0xd8, 0x04]),   // shld $4, %rbx, %rax
        ];
        for (name, bytes) in admitted {
            assert!(
                decode_supported_with_envelope(bytes, 0x1000, DecodeEnvelope::RemoteSimd).is_ok(),
                "RemoteSimd must admit {name}"
            );
            assert!(
                decode_supported(bytes, 0x1000).is_err(),
                "P1a default must still refuse {name}"
            );
        }

        let refused: &[(&str, &[u8])] = &[
            ("ldmxcsr", &[0x0f, 0xae, 0x10]),
            ("vldmxcsr", &[0xc5, 0xf8, 0xae, 0x10]),
            ("xsaves", &[0x0f, 0xc7, 0x28]),
            ("xsetbv", &[0x0f, 0x01, 0xd1]),
            ("fninit", &[0xdb, 0xe3]),
            ("emms", &[0x0f, 0x77]),
            ("sttilecfg", &[0xc4, 0xe2, 0x79, 0x49, 0x00]),
            ("wrpkru", &[0x0f, 0x01, 0xef]),
            ("popfq", &[0x9d]),
            ("hlt", &[0xf4]),
            ("rdfsbase", &[0xf3, 0x48, 0x0f, 0xae, 0xc0]),
            ("incsspq", &[0xf3, 0x48, 0x0f, 0xae, 0xeb]),
            ("swapgs", &[0x0f, 0x01, 0xf8]),
            ("xbegin", &[0xc7, 0xf8, 0x00, 0x00, 0x00, 0x00]),
            ("xend", &[0x0f, 0x01, 0xd5]),
            ("xabort", &[0xc6, 0xf8, 0x00]),
        ];
        for (name, bytes) in refused {
            assert!(
                matches!(
                    decode_supported_with_envelope(bytes, 0x1000, DecodeEnvelope::RemoteSimd),
                    Err(Refuse::Unrelocatable { .. } | Refuse::MnemonicNotAllowed { .. })
                ),
                "RemoteSimd must still refuse {name}"
            );
        }
    }
    /// One opcode pair, with the W bit choosing element size: loads and
    /// stores at both widths, admitted remotely and refused by default.
    /// The neighbours stay refused, so the family can't quietly grow.
    #[test]
    fn masked_integer_moves_are_remote_only_and_their_neighbours_stay_refused() {
        // VEX.66.0F38, mask in ymm1/xmm1, [rsi] as the memory operand.
        let admitted: &[(&str, &[u8])] = &[
            ("vpmaskmovd load 128", &[0xc4, 0xe2, 0x71, 0x8c, 0x06]),
            ("vpmaskmovd load 256", &[0xc4, 0xe2, 0x75, 0x8c, 0x06]),
            ("vpmaskmovd store 128", &[0xc4, 0xe2, 0x71, 0x8e, 0x06]),
            ("vpmaskmovd store 256", &[0xc4, 0xe2, 0x75, 0x8e, 0x06]),
            ("vpmaskmovq load 128", &[0xc4, 0xe2, 0xf1, 0x8c, 0x06]),
            ("vpmaskmovq load 256", &[0xc4, 0xe2, 0xf5, 0x8c, 0x06]),
            ("vpmaskmovq store 128", &[0xc4, 0xe2, 0xf1, 0x8e, 0x06]),
            ("vpmaskmovq store 256", &[0xc4, 0xe2, 0xf5, 0x8e, 0x06]),
            ("vextractps reg", &[0xc4, 0xe3, 0x79, 0x17, 0xc0, 0x00]),
            ("vextractps mem", &[0xc4, 0xe3, 0x79, 0x17, 0x06, 0x02]),
            ("vextractf128", &[0xc4, 0xe3, 0x7d, 0x19, 0xc0, 0x01]),
            ("vinsertf128", &[0xc4, 0xe3, 0x7d, 0x18, 0xc0, 0x01]),
        ];
        for (name, bytes) in admitted {
            assert!(
                decode_supported_with_envelope(bytes, 0x1000, DecodeEnvelope::RemoteSimd).is_ok(),
                "RemoteSimd must admit {name}"
            );
            assert!(
                decode_supported(bytes, 0x1000).is_err(),
                "P1a must refuse {name}"
            );
        }
        let refused: &[(&str, &[u8])] = &[
            ("vmaskmovps", &[0xc4, 0xe2, 0x75, 0x2c, 0x06]),
            ("vmaskmovpd", &[0xc4, 0xe2, 0x75, 0x2d, 0x06]),
            ("maskmovdqu", &[0x66, 0x0f, 0xf7, 0xc1]),
            ("maskmovq", &[0x0f, 0xf7, 0xc1]),
            ("vpgatherdd", &[0xc4, 0xe2, 0x6d, 0x90, 0x04, 0x88]),
            ("vaddps", &[0xc5, 0xfc, 0x58, 0xc1]),
            ("vcvtsi2sd", &[0xc5, 0xeb, 0x2a, 0xc0]),
            ("addsd", &[0xf2, 0x0f, 0x58, 0xc1]),
            ("comisd", &[0x66, 0x0f, 0x2f, 0xc1]),
            ("ud2", &[0x0f, 0x0b]),
            ("int3", &[0xcc]),
        ];
        for (name, bytes) in refused {
            let refusal = decode_supported_with_envelope(bytes, 0x1000, DecodeEnvelope::RemoteSimd)
                .expect_err("RemoteSimd must still refuse a neighbour");
            assert!(
                matches!(
                    refusal,
                    Refuse::Unrelocatable { .. } | Refuse::MnemonicNotAllowed { .. }
                ),
                "RemoteSimd must still refuse {name}: {refusal:?}"
            );
        }
        // The refusal names the instruction, so a log doesn't need the
        // guest binary to say what stopped a program.
        let Err(Refuse::MnemonicNotAllowed {
            mnemonic, bytes, ..
        }) = decode_supported_with_envelope(
            &[0xc4, 0xe2, 0x75, 0x2c, 0x06],
            0x1000,
            DecodeEnvelope::RemoteSimd,
        )
        else {
            panic!("vmaskmovps should refuse by mnemonic");
        };
        assert_eq!(mnemonic, "Vmaskmovps");
        assert_eq!(bytes, [0xc4, 0xe2, 0x75, 0x2c, 0x06]);
    }
}
