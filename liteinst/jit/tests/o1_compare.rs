/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! JIT vs O1 ptrace oracle cross-checks with full normalized
//! architectural-state equality. The JIT fault path uses
//! process-global dispatcher state (P1a single-threaded envelope),
//! so cases must not run concurrently: every JIT test here holds
//! the one serial lock (`lock()`).

use iced_x86::Code;
use iced_x86::Decoder;
use iced_x86::DecoderOptions;
use liteinst_jit::GuestState;
use liteinst_jit::Refuse;
use liteinst_jit::exec::Executable;
use liteinst_jit::exec::Outcome;
use liteinst_jit::exec::ProcessMemory;
use liteinst_jit::exec::RunError;
use liteinst_jit::fixtures;
use liteinst_jit::handler::CaptureHandler;
use liteinst_jit::harness::GuardedDst;
use liteinst_jit::harness::MappedGuest;
use liteinst_jit::harness::RETURN_SENTINEL;
use liteinst_jit::o1::OracleOutcome;
use liteinst_jit::types::CountProfile;
use liteinst_jit::types::Generation;

#[path = "common/deadline.rs"]
mod deadline;

const CHILD: &str = env!("CARGO_BIN_EXE_liteinst-jit-o1-child");
const STATUS_MASK: u64 = 0xcd5; // OF|DF|SF|ZF|AF|PF|CF

static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// One JIT test's hold: the serial lock, then the test's bound (see
/// `common/deadline.rs`). The bound starts only after the lock is
/// held, and is dropped after it.
struct Serial {
    _lock: std::sync::MutexGuard<'static, ()>,
    _bound: deadline::TestBound,
}

fn lock() -> Serial {
    Serial {
        _lock: deadline::serial_lock(&SERIAL),
        _bound: deadline::TestBound::arm(),
    }
}

struct JitResult {
    outcome: Result<Outcome, RunError>,
    written: Vec<u8>,
    dst: Vec<u8>,
    data_bytes: Vec<u8>,
    stack_window: Vec<u8>,
    base: u64,
    stack_top: u64,
    dst_ptr: u64,
    ranges: [(u64, u64); 4],
    /// The executable's retranslations and generation after the run.
    retranslations: u64,
    generation: Generation,
}

fn ranges_of(base: u64, data: u64, dst: u64, src: u64, buf_len: u64) -> [(u64, u64); 4] {
    [(base, 4096), (data, 128), (dst, buf_len), (src, buf_len)]
}

fn norm(v: u64, ranges: &[(u64, u64); 4]) -> u64 {
    for (i, &(base, len)) in ranges.iter().enumerate() {
        // Inclusive: a one-past-end pointer is the same identity.
        if v >= base && v <= base + len {
            return (((i as u64) + 1) << 56) | (v - base);
        }
    }
    // Guarded dst writes end at a page boundary: the byte just
    // past the writable tail is a pointer identity too.
    v
}

fn run_jit(name: &str, tweak: impl FnOnce(&mut GuestState)) -> JitResult {
    let fixture = fixtures::by_name(name);
    run_jit_bytes(name, &fixture.bytes, true, tweak)
}

fn run_jit_bytes(
    name: &str,
    bytes: &[u8],
    use_args: bool,
    tweak: impl FnOnce(&mut GuestState),
) -> JitResult {
    run_jit_bytes_prep(name, bytes, use_args, tweak, |_, _| {})
}

/// As `run_jit_bytes`, with `prep` applied to the prepared executable
/// (given the guest base) before the run.
fn run_jit_bytes_prep(
    name: &str,
    bytes: &[u8],
    use_args: bool,
    tweak: impl FnOnce(&mut GuestState),
    prep: impl FnOnce(&mut Executable, u64),
) -> JitResult {
    let guest = MappedGuest::map(bytes).expect("map");
    guest.plant_below_rsp(liteinst_jit::harness::REDZONE_MARKER);
    let region = guest.region(bytes, Generation(1));
    let mut exec = Executable::prepare(&region, guest.base, CountProfile::BranchesAndInstructions)
        .expect("prepare");
    prep(&mut exec, guest.base);
    let data: Vec<u64> = (0..16).collect();
    let mut dst = vec![0u8; 8192];
    let src: Vec<u8> = (0..8192u32).map(|i| i as u8).collect();
    let guarded = (name == "rep_stosb_partial").then(|| GuardedDst::new().expect("guarded dst"));
    let mut state = guest.initial_state();
    if use_args {
        let (rdi, rsi, rdx, rax, rcx) = MappedGuest::fixture_args(
            name,
            guest.base,
            data.as_ptr() as u64,
            dst.as_mut_ptr() as u64,
            src.as_ptr() as u64,
        );
        state.rdi = rdi;
        state.rsi = rsi;
        state.rdx = rdx;
        state.rax = rax;
        state.rcx = rcx;
    }
    if let Some(g) = &guarded {
        state.rdi = g.ptr;
    }
    tweak(&mut state);
    let ranges = ranges_of(
        guest.base,
        data.as_ptr() as u64,
        guarded
            .as_ref()
            .map_or(dst.as_ptr() as u64, |g| g.ptr - 4080),
        src.as_ptr() as u64,
        8192,
    );
    let mut handler = CaptureHandler::default();
    let outcome = exec.run(state, &mut handler, &ProcessMemory, RETURN_SENTINEL);
    let dst_out = match &guarded {
        Some(g) => g.head16(),
        None => dst[..32].to_vec(),
    };
    let data_bytes = data.iter().flat_map(|v| v.to_le_bytes()).collect();
    let stack_window = guest.stack_window();
    JitResult {
        outcome,
        written: handler.written,
        dst: dst_out,
        data_bytes,
        stack_window,
        base: guest.base,
        stack_top: guest.stack_top(),
        dst_ptr: guarded.as_ref().map_or(dst.as_ptr() as u64, |g| g.ptr),
        ranges,
        retranslations: exec.retranslations(),
        generation: exec.generation(),
    }
}

/// Full normalized state equality: every GPR (pointer-normalized),
/// RSP delta, status flags, RIP offset, data, and stack window.
fn assert_full_state(name: &str, jit: &Outcome, jr: &JitResult, o1: &OracleOutcome) {
    assert_eq!(jit.branches, o1.branches, "{name}: branches");
    assert_eq!(jit.instructions, o1.instructions, "{name}: instructions");
    let o1_ranges = ranges_of(o1.info.base, o1.info.data, o1.info.dst, o1.info.src, 32);
    let regs: [(&str, u64, u64); 15] = [
        ("rax", jit.state.rax, o1.state.rax),
        ("rbx", jit.state.rbx, o1.state.rbx),
        ("rcx", jit.state.rcx, o1.state.rcx),
        ("rdx", jit.state.rdx, o1.state.rdx),
        ("rsi", jit.state.rsi, o1.state.rsi),
        ("rdi", jit.state.rdi, o1.state.rdi),
        ("rbp", jit.state.rbp, o1.state.rbp),
        ("r8", jit.state.r8, o1.state.r8),
        ("r9", jit.state.r9, o1.state.r9),
        ("r10", jit.state.r10, o1.state.r10),
        ("r11", jit.state.r11, o1.state.r11),
        ("r12", jit.state.r12, o1.state.r12),
        ("r13", jit.state.r13, o1.state.r13),
        ("r14", jit.state.r14, o1.state.r14),
        ("r15", jit.state.r15, o1.state.r15),
    ];
    // The guarded-dst pointer identity differs in kind (JIT ranges
    // anchor it 4080 early); skip pointer regs for that fixture and
    // compare its fault state separately.
    for (r, jv, ov) in regs {
        if name == "rep_stosb_partial" && (r == "rdi" || r == "rsi") {
            continue;
        }
        // Only a stepped syscall leaves the tracer's TF in the
        // kernel-saved R11 flags image; mask TF there and nowhere
        // else (ordinary R11 data compares exactly, bit 8 too).
        let (jv, ov) = if r == "r11" && name == "syscall_write" {
            (jv & !0x100, ov & !0x100)
        } else {
            (jv, ov)
        };
        assert_eq!(
            norm(jv, &jr.ranges),
            norm(ov, &o1_ranges),
            "{name}: register {r} (jit {jv:#x} vs o1 {ov:#x})"
        );
    }
    assert_eq!(
        jit.state.rsp as i64 - jr.stack_top as i64,
        o1.state.rsp as i64 - o1.stack_top as i64,
        "{name}: rsp delta"
    );
    assert_eq!(
        jit.state.rflags & STATUS_MASK,
        o1.state.rflags & STATUS_MASK,
        "{name}: status flags"
    );
    assert_eq!(jit.state.rip, o1.state.rip, "{name}: rip (sentinel)");
    assert_eq!(jr.data_bytes, o1.data_bytes, "{name}: data buffer");
    let norm_window = |w: &[u8], ranges: &[(u64, u64); 4]| -> Vec<u64> {
        w.as_chunks::<8>()
            .0
            .iter()
            .map(|c| norm(u64::from_le_bytes(*c), ranges))
            .collect()
    };
    assert_eq!(
        norm_window(&jr.stack_window, &jr.ranges),
        norm_window(&o1.stack_window, &o1_ranges),
        "{name}: stack window (incl. red zone)"
    );
}

fn off(pc: u64, base: u64) -> u64 {
    assert!(
        pc >= base && pc < base + 4096,
        "pc {pc:#x} outside source range from {base:#x}"
    );
    pc - base
}

fn compare(name: &str) -> (Outcome, OracleOutcome) {
    let jr = run_jit(name, |_| {});
    let out = jr
        .outcome
        .as_ref()
        .unwrap_or_else(|e| panic!("{name} jit: {e:?}"))
        .clone();
    let o1 = deadline::o1(CHILD, name, |_, _| {});
    assert_eq!(o1.fault, None, "{name}: oracle faulted");
    assert_full_state(name, &out, &jr, &o1);
    (out, o1)
}

#[test]
fn jit_matches_o1_oracle_on_corpus_v1() {
    let _g = lock();
    // Oracle self-check against hand-computed counts (an off-by-one
    // oracle must fail here, not silently agree with a wrong JIT).
    let o1 = deadline::o1(CHILD, "sum_loop", |_, _| {});
    assert_eq!(o1.branches, 17);
    assert_eq!(o1.instructions, 2 + 16 * 5 + 2 + 1);
    assert_eq!(o1.state.rax, 120);

    for name in [
        "sum_loop",
        "branchy_even_sum",
        "flags_adc",
        "call_helper",
        "rip_data",
        "rep_movsb",
        "rep_zero",
        "rep_movsw_prefix",
        "loop_insn",
        "jrcxz",
        "syscall_write",
        "cpuid_leaf",
        "compiled_c",
        "redzone_reentry",
        "ret_imm16",
        "loopne_insn",
        "loope_insn",
        "rep_stosb_ok",
        "repne_scasb",
        "rep_lodsq",
        "r11_data",
    ] {
        let (jit, _o1) = compare(name);
        match name {
            "sum_loop" | "call_helper" => {
                assert_eq!(jit.state.rax, if name == "sum_loop" { 120 } else { 121 })
            }
            "branchy_even_sum" => assert_eq!(jit.state.rax, 56),
            "compiled_c" => assert_eq!(jit.state.rax as i64, 64 - 8),
            "rip_data" => assert_eq!(jit.state.rax, 42),
            "loop_insn" => assert_eq!(jit.state.rax, 7),
            "jrcxz" => assert_eq!(jit.state.rax, 2),
            "r11_data" => assert_eq!(jit.state.rax, 0x100),
            "redzone_reentry" => assert_eq!(jit.state.rax, 0, "red-zone marker disturbed"),
            "ret_imm16" => {}
            _ => {}
        }
    }

    // T6 executed width assertion: MOV + completed REP LODSQ +
    // RET is exactly 3 retired instructions on both engines.
    {
        let (jit, o1) = compare("rep_lodsq");
        assert_eq!(jit.instructions, 3, "jit rep lodsq count");
        assert_eq!(o1.instructions, 3, "o1 rep lodsq count");
        assert_eq!(jit.state.rax, o1.state.rax);
    }

    // rep buffers and captured writes, byte-exact.
    for name in ["rep_movsb", "rep_zero", "rep_movsw_prefix"] {
        let jr = run_jit(name, |_| {});
        assert!(jr.outcome.is_ok(), "{name}");
        let o1 = deadline::o1(CHILD, name, |_, _| {});
        assert_eq!(jr.dst, o1.dst_bytes, "{name} dst");
    }
    {
        let jr = run_jit("syscall_write", |_| {});
        let o1 = deadline::o1(CHILD, "syscall_write", |_, _| {});
        assert_eq!(jr.written, o1.stdout_tail);
        assert_eq!(jr.written.len(), 5);
    }

    // flags_adc taken path, with instruction equality too.
    {
        let jr = run_jit("flags_adc", |s| {
            s.rdi = 5;
            s.rsi = 5;
        });
        let out = jr.outcome.as_ref().expect("flags_adc taken").clone();
        let o1 = deadline::o1(CHILD, "flags_adc", |r, _| {
            r.rdi = 5;
            r.rsi = 5;
        });
        assert_eq!(out.state.rax, 110);
        assert_full_state("flags_adc(taken)", &out, &jr, &o1);
    }
    // jrcxz not-taken path.
    {
        let jr = run_jit("jrcxz", |s| s.rcx = 9);
        let out = jr.outcome.as_ref().expect("jrcxz nonzero").clone();
        assert_eq!(out.state.rax, 1);
        let o1 = deadline::o1(CHILD, "jrcxz", |r, _| r.rcx = 9);
        assert_full_state("jrcxz(nonzero)", &out, &jr, &o1);
    }
    // rep_zero with a nonzero count as well as zero.
    {
        let jr = run_jit("rep_zero", |s| s.rdx = 5);
        let out = jr.outcome.as_ref().expect("rep_zero 5").clone();
        let o1 = deadline::o1(CHILD, "rep_zero", |r, _| r.rdx = 5);
        assert_full_state("rep_zero(5)", &out, &jr, &o1);
        assert_eq!(jr.dst[..5], o1.dst_bytes[..5]);
    }

    // Exhaustive Jcc: every condition code, short and near
    // encodings, six flag-setting operand pairs, exact counts.
    let pairs: [(u64, u64); 7] = [
        (1, 2),
        (2, 1),
        (1, 1),
        (u64::MAX, 1),
        (1, u64::MAX),
        (0x8000_0000, 1),
        (0x7fff_ffff, 0xffff_ffff),
    ];
    let mut jcc_seen: std::collections::HashMap<(u8, bool), std::collections::HashSet<u64>> =
        std::collections::HashMap::new();
    for cc in 0u8..16 {
        for near in [false, true] {
            let bytes: Vec<u8> = if near {
                let mut v = vec![0x39, 0xf7, 0x0f, 0x80 + cc, 6, 0, 0, 0];
                v.extend_from_slice(&[0xb8, 0, 0, 0, 0, 0xc3, 0xb8, 1, 0, 0, 0, 0xc3]);
                v
            } else {
                vec![
                    0x39,
                    0xf7,
                    0x70 + cc,
                    6,
                    0xb8,
                    0,
                    0,
                    0,
                    0,
                    0xc3,
                    0xb8,
                    1,
                    0,
                    0,
                    0,
                    0xc3,
                ]
            };
            for &(a, b) in &pairs {
                let jr = run_jit_bytes("jcc_gen", &bytes, false, |s| {
                    s.rdi = a;
                    s.rsi = b;
                });
                let out = jr
                    .outcome
                    .as_ref()
                    .unwrap_or_else(|e| panic!("jcc cc={cc} near={near} ({a},{b}): {e:?}"))
                    .clone();
                let o1 = deadline::o1_bytes(CHILD, &bytes, |r, _| {
                    r.rdi = a;
                    r.rsi = b;
                });
                assert_eq!(o1.fault, None, "jcc cc={cc}");
                assert_eq!(out.branches, 1, "jcc cc={cc} branches");
                assert_full_state("jcc_gen", &out, &jr, &o1);
                jcc_seen
                    .entry((cc, near))
                    .or_default()
                    .insert(out.state.rax);
            }
        }
    }

    for cc in 0u8..16 {
        for near in [false, true] {
            let seen = &jcc_seen[&(cc, near)];
            assert!(
                seen.contains(&0) && seen.contains(&1),
                "jcc cc={cc} near={near} outcomes {seen:?} (want both taken and not)"
            );
        }
    }

    // Faulting load: same faulting instruction, counts, and state.
    {
        let jr = run_jit("fault_load", |s| s.rdi = 0x0dea_d000);
        let f = match jr.outcome {
            Err(RunError::Fault(f)) => f,
            other => panic!("fault_load jit: {other:?}"),
        };
        let o1 = deadline::o1(CHILD, "fault_load", |r, _| {
            r.rdi = 0x0dea_d000;
        });
        let (o1_pc, o1_sig) = o1.fault.expect("oracle fault");
        assert_eq!(o1_sig, f.signum);
        assert_eq!(f.branches, o1.branches);
        assert_eq!(f.instructions, o1.instructions);
        assert_eq!(f.branches, 3);
        assert_eq!(
            off(f.src_pc, jr.base),
            off(o1_pc, o1.base),
            "fault pc offset"
        );
        assert_eq!(f.state.rcx, o1.state.rcx);
        assert_eq!(f.state.rdi, o1.state.rdi);
        assert_eq!(f.kind, liteinst_jit::exec::FaultKind::GuestFault);
    }
    // DIV by zero: SIGFPE on both engines, div not retired.
    {
        let jr = run_jit("div_zero", |_| {});
        let f = match jr.outcome {
            Err(RunError::Fault(f)) => f,
            other => panic!("div_zero jit: {other:?}"),
        };
        assert_eq!(f.signum, libc::SIGFPE);
        assert_eq!(f.instructions, 3);
        // R3: SIGFPE si_addr is an instruction address and must be
        // reported as the source PC, never the cache PC.
        assert_eq!(f.addr, f.src_pc, "div fault addr is source pc");
        assert_eq!(off(f.addr, jr.base), 9, "div offset");
        let o1 = deadline::o1(CHILD, "div_zero", |_, _| {});
        assert_eq!(o1.fault.map(|x| x.1), Some(libc::SIGFPE));
        assert_eq!(o1.instructions, 3);
        assert_eq!(off(o1.fault_addr, o1.base), 9, "o1 div addr offset");
    }
    // REP STOSB partial progress into a guard page: 16 bytes land,
    // RCX/RDI stop exactly at the boundary on both engines.
    {
        let jr = run_jit("rep_stosb_partial", |_| {});
        let f = match jr.outcome {
            Err(RunError::Fault(f)) => f,
            other => panic!("rep partial jit: {other:?}"),
        };
        assert_eq!(f.instructions, 2, "mov+mov retired, rep did not");
        assert_eq!(f.state.rcx, 48, "64-16 iterations remain");
        assert_eq!(f.state.rdi - jr.dst_ptr, 16, "destination advanced 16");
        assert_eq!(f.addr - jr.dst_ptr, 16, "fault at guard boundary");
        assert_eq!(jr.dst, vec![0x5au8; 16]);
        let o1 = deadline::o1(CHILD, "rep_stosb_partial", |_, _| {});
        assert_eq!(o1.fault.map(|x| x.1), Some(f.signum));
        assert_eq!(o1.instructions, 2);
        assert_eq!(o1.state.rcx, 48);
        assert_eq!(o1.state.rdi - o1.info.dst, 16);
        assert_eq!(o1.state.rsi, f.state.rsi);
        assert_eq!(o1.state.rflags & STATUS_MASK, f.state.rflags & STATUS_MASK);
        assert_eq!(o1.fault_addr - o1.info.dst, 16);
        assert_eq!(o1.dst_bytes, jr.dst);
    }
    // Faulting call store: exact pre-call state (external review F1 shape).
    {
        let jr = run_jit("call_store_fault", |s| {
            s.rax = 0x1122_3344_5566_7788;
            s.rdi = s.rip + 16;
        });
        let f = match jr.outcome {
            Err(RunError::Fault(f)) => f,
            other => panic!("call_store_fault jit: {other:?}"),
        };
        assert_eq!(f.state.rax, 0x1122_3344_5566_7788);
        assert_eq!(f.state.rsp - jr.base, 16);
        assert_eq!(off(f.src_pc, jr.base), 3);
        assert_eq!(f.instructions, 1);
        let o1 = deadline::o1(CHILD, "call_store_fault", |r, info| {
            r.rax = 0x1122_3344_5566_7788;
            r.rdi = info.base + 16;
        });
        let (o1_pc, _) = o1.fault.expect("o1 call fault");
        assert_eq!(o1.instructions, 1);
        assert_eq!(o1.state.rax, f.state.rax);
        assert_eq!(o1.state.rsp - o1.base, 16);
        assert_eq!(off(o1_pc, o1.base), 3);
    }
    // Faulting return stack read: only the mov retired (F3).
    {
        let jr = run_jit("fault_ret", |s| s.rdi = 0x0dea_d000);
        let f = match jr.outcome {
            Err(RunError::Fault(f)) => f,
            other => panic!("fault_ret jit: {other:?}"),
        };
        assert_eq!(f.instructions, 1);
        assert_eq!(f.state.rsp, 0x0dea_d000);
        let o1 = deadline::o1(CHILD, "fault_ret", |r, _| {
            r.rdi = 0x0dea_d000;
        });
        assert_eq!(o1.instructions, 1);
        assert_eq!(o1.fault.map(|x| x.1), Some(f.signum));
    }
    // R2: guest DF is preserved in saved state while host handler
    // code observes DF clear at its first instruction.
    {
        struct DfProbe {
            host_flags: u64,
            guest_flags: u64,
            inner: CaptureHandler,
        }
        impl liteinst_jit::exec::Handler for DfProbe {
            fn syscall(
                &mut self,
                state: &mut GuestState,
                insn_pc: u64,
                next_pc: u64,
            ) -> Result<liteinst_jit::exec::Resume, Refuse> {
                self.inner.syscall(state, insn_pc, next_pc)
            }
            fn nondet(
                &mut self,
                state: &mut GuestState,
                kind: liteinst_jit::decode::NondetKind,
                insn_pc: u64,
                next_pc: u64,
            ) -> Result<liteinst_jit::exec::Resume, Refuse> {
                let flags: u64;
                // SAFETY: pushfq/pop only reads flags into a register.
                unsafe {
                    core::arch::asm!("pushfq; pop {}", out(reg) flags);
                }
                self.host_flags = flags;
                self.guest_flags = state.rflags;
                self.inner.nondet(state, kind, insn_pc, next_pc)
            }
        }
        let fixture = fixtures::by_name("std_cld");
        let guest = MappedGuest::map(&fixture.bytes).expect("map");
        let region = guest.region(&fixture.bytes, Generation(1));
        let mut exec =
            Executable::prepare(&region, guest.base, CountProfile::Branches).expect("prepare");
        let state = guest.initial_state();
        let mut probe = DfProbe {
            host_flags: u64::MAX,
            guest_flags: 0,
            inner: CaptureHandler::default(),
        };
        let out = exec
            .run(state, &mut probe, &ProcessMemory, RETURN_SENTINEL)
            .expect("std_cld run");
        assert_eq!(probe.host_flags & 0x400, 0, "host DF clear in handler");
        assert_ne!(probe.guest_flags & 0x400, 0, "guest DF preserved in state");
        assert_eq!(out.state.rflags & 0x400, 0, "guest executed its cld");
        let _ = compare("std_cld");
    }

    // Oracle trap provenance: a native int3 is a guest trap, not a
    // completed step; the JIT refuses int3 at translation (F4).
    {
        let o1 = deadline::o1(CHILD, "int3_trap", |_, _| {});
        assert_eq!(o1.fault, Some((o1.base, libc::SIGTRAP)));
        assert_eq!(o1.instructions, 0);
        let fixture = fixtures::by_name("int3_trap");
        let guest = MappedGuest::map(&fixture.bytes).expect("map");
        let region = guest.region(&fixture.bytes, Generation(1));
        assert!(matches!(
            Executable::prepare(&region, guest.base, CountProfile::Branches),
            Err(Refuse::MnemonicNotAllowed { ref mnemonic, .. }) if mnemonic == "Int3"
        ));
    }
    // Reference handler serves CPUID only, by identity (F6).
    {
        let jr = run_jit("rdtsc_exit", |_| {});
        assert!(matches!(
            jr.outcome,
            Err(RunError::Refuse(Refuse::NoHandler { .. }))
        ));
    }
    // A fault before a block's conditional branch credits no
    // branch. The native arm runs first so a JIT-side failure
    // (e.g. mutant 05) can never suppress the oracle comparison.
    {
        let o1 = deadline::o1(CHILD, "fault_before_branch", |r, _| {
            r.rdi = 0x0dea_d000;
        });
        assert_eq!(o1.branches, 0, "native arm branches");
        assert_eq!(o1.instructions, 0, "native arm instructions");
        let jr = run_jit("fault_before_branch", |s| s.rdi = 0x0dea_d000);
        let f = match jr.outcome {
            Err(RunError::Fault(f)) => f,
            other => panic!("fault_before_branch jit: {other:?}"),
        };
        assert_eq!(f.branches, o1.branches, "fault_before_branch branches");
        assert_eq!(f.instructions, o1.instructions);
    }

    // T7 live: a store whose target numerically equals its own
    // generated PC keeps the raw data address (no fetch bit).
    {
        let bytes = [0x89u8, 0x07, 0xc3]; // mov [rdi],eax; ret
        let guest = MappedGuest::map(&bytes).expect("map");
        guest.plant_below_rsp(liteinst_jit::harness::REDZONE_MARKER);
        let region = guest.region(&bytes, Generation(1));
        let mut exec =
            Executable::prepare(&region, guest.base, CountProfile::Branches).expect("prepare");
        let gen_mov = exec
            .translation()
            .pcmap
            .entries()
            .iter()
            .find(|e| e.src_pc == guest.base && e.phase == liteinst_jit::Phase::Copied)
            .map(|e| e.gen_start)
            .expect("copied mov entry");
        let mut state = guest.initial_state();
        state.rdi = gen_mov;
        let mut handler = CaptureHandler::default();
        let out = exec.run(state, &mut handler, &ProcessMemory, RETURN_SENTINEL);
        let f = match out {
            Err(RunError::Fault(f)) => f,
            other => panic!("data_addr jit: {other:?}"),
        };
        assert_eq!(f.addr, gen_mov, "data address preserved raw");
        assert_eq!(f.src_pc, guest.base);
        assert_eq!(f.kind, liteinst_jit::exec::FaultKind::GuestFault);
    }

    // A jump-table edge to an address outside the region refuses by
    // name (P1b.1 resolves in-region targets only; indirect_call now
    // resolves and is pinned by `p1b1_indirect_matches_o1`).
    {
        let name = "jump_table";
        let jr = run_jit(name, |_| {});
        assert!(
            matches!(
                jr.outcome,
                Err(RunError::Refuse(Refuse::IndirectUnresolved { .. }))
            ),
            "{name}: {:?}",
            jr.outcome
        );
    }
    // RIP-relative store faults identically on the RX guest page.
    {
        let jr = run_jit("rip_store_fault", |s| s.rdi = 0x2a);
        let f = match jr.outcome {
            Err(RunError::Fault(f)) => f,
            other => panic!("rip_store_fault jit: {other:?}"),
        };
        assert_eq!(f.instructions, 0);
        assert_eq!(off(f.addr, jr.base), 15);
        let o1 = deadline::o1(CHILD, "rip_store_fault", |r, _| {
            r.rdi = 0x2a;
        });
        assert_eq!(o1.instructions, 0);
        assert_eq!(off(o1.fault_addr, o1.base), 15);
        assert_eq!(o1.fault.map(|x| x.1), Some(f.signum));
    }

    // An indirect jump outside the region refuses by name (rdi = 0).
    {
        let jr = run_jit("indirect_jmp", |_| {});
        assert!(matches!(
            jr.outcome,
            Err(RunError::Refuse(Refuse::IndirectUnresolved { .. }))
        ));
    }
    // Invalidation: a run ENTERING the invalidated range refuses by
    // name (`UnmappedCode`, never the stale translation).
    {
        let fixture = fixtures::by_name("sum_loop");
        let guest = MappedGuest::map(&fixture.bytes).expect("map");
        let region = guest.region(&fixture.bytes, Generation(1));
        let mut exec =
            Executable::prepare(&region, guest.base, CountProfile::Branches).expect("prepare");
        let dropped = exec
            .invalidate(guest.base, guest.base + 0x1000, Generation(2))
            .expect("invalidate");
        assert!(dropped >= 1);
        let state = guest.initial_state();
        let mut handler = CaptureHandler::default();
        let r = exec.run(state, &mut handler, &ProcessMemory, RETURN_SENTINEL);
        let entry = guest.base;
        assert!(
            matches!(
                r,
                Err(RunError::Refuse(Refuse::UnmappedCode { src_pc, generation: 2 })) if src_pc == entry
            ),
            "invalidate: a run entering the range must refuse UnmappedCode, got {r:?}"
        );
    }
    // Invalidation outside the code the run reaches: the run
    // retranslates once under the new generation and still matches
    // O1 exactly.
    {
        let bytes = fixtures::by_name("sum_loop").bytes;
        assert!(
            bytes.len() < 0x800,
            "sum_loop must not reach the invalidated range"
        );
        let jr = run_jit_bytes_prep(
            "sum_loop",
            &bytes,
            true,
            |_| {},
            |exec, base| {
                exec.invalidate(base + 0x800, base + 0x1000, Generation(2))
                    .expect("invalidate");
            },
        );
        assert_eq!(
            jr.retranslations, 1,
            "invalidate: want one retranslation before the run"
        );
        assert_eq!(jr.generation, Generation(2));
        let out = jr
            .outcome
            .as_ref()
            .unwrap_or_else(|e| panic!("sum_loop after invalidate: {e:?}"))
            .clone();
        let o1 = deadline::o1(CHILD, "sum_loop", |_, _| {});
        assert_eq!(o1.fault, None, "sum_loop: oracle faulted");
        assert_full_state("sum_loop after invalidate", &out, &jr, &o1);
    }
    // R5 progress bound: a pending async signal stops a long
    // in-cache loop at a poll exit instead of being deferred
    // until the (effectively unbounded) run returns.
    {
        let mut set: libc::sigset_t = unsafe { core::mem::zeroed() };
        let mut old: libc::sigset_t = unsafe { core::mem::zeroed() };
        unsafe {
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, libc::SIGUSR1);
            libc::pthread_sigmask(libc::SIG_BLOCK, &set, &mut old);
        }
        let me = unsafe { libc::pthread_self() };
        let killer = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(50));
            unsafe {
                libc::pthread_kill(me, libc::SIGUSR1);
            }
        });
        let jr = run_jit("loop_insn", |s| s.rsi = 400_000_000);
        killer.join().expect("killer thread");
        match jr.outcome {
            Err(RunError::Fault(f)) => {
                assert_eq!(f.kind, liteinst_jit::exec::FaultKind::AsyncSignal);
                assert_eq!(f.signum, libc::SIGUSR1);
                assert!(f.branches > 0 && f.branches < 400_000_000, "{f:?}");
            }
            other => panic!("poll async outcome: {other:?}"),
        }
        // Consume the pending signal while still blocked, then restore.
        let mut info: libc::siginfo_t = unsafe { core::mem::zeroed() };
        let ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        unsafe {
            libc::sigtimedwait(&set, &mut info, &ts);
            libc::pthread_sigmask(libc::SIG_SETMASK, &old, core::ptr::null_mut());
        }
    }

    // T1/T2/T3 signal-envelope regressions.
    {
        extern "C" fn noop_handler(_sig: i32) {}
        let rt = libc::SIGRTMIN();
        // Installed RT handler must refuse admission by name.
        let mut act: libc::sigaction = unsafe { core::mem::zeroed() };
        act.sa_sigaction = noop_handler as *const () as usize;
        let mut prev: libc::sigaction = unsafe { core::mem::zeroed() };
        assert_eq!(unsafe { libc::sigaction(rt, &act, &mut prev) }, 0);
        let jr = run_jit("sum_loop", |_| {});
        assert!(
            matches!(
                jr.outcome,
                Err(RunError::Refuse(Refuse::SignalOwnership { signum, .. })) if signum == rt
            ),
            "rt admission: {:?}",
            jr.outcome
        );
        assert_eq!(
            unsafe { libc::sigaction(rt, &prev, core::ptr::null_mut()) },
            0
        );

        // Pending RT signal is found by the poll (full range).
        let mut set: libc::sigset_t = unsafe { core::mem::zeroed() };
        let mut old: libc::sigset_t = unsafe { core::mem::zeroed() };
        unsafe {
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, rt);
            libc::sigaddset(&mut set, libc::SIGUSR1);
            libc::pthread_sigmask(libc::SIG_BLOCK, &set, &mut old);
            libc::raise(rt);
        }
        let jr = run_jit("loop_insn", |s| s.rsi = 400_000_000);
        match jr.outcome {
            Err(RunError::Fault(f)) => {
                assert_eq!(f.kind, liteinst_jit::exec::FaultKind::AsyncSignal);
                assert_eq!(f.signum, rt, "rt pending signum");
            }
            other => panic!("rt pending outcome: {other:?}"),
        }
        // T2: CPUID exits must not renew the poll budget.
        unsafe {
            libc::raise(libc::SIGUSR1);
        }
        let jr = run_jit("cpuid_loop", |_| {});
        match jr.outcome {
            Err(RunError::Fault(f)) => {
                assert_eq!(f.kind, liteinst_jit::exec::FaultKind::AsyncSignal);
                assert_eq!(f.signum, libc::SIGUSR1);
                assert!(f.branches < 20_000, "cpuid loop stopped early: {f:?}");
            }
            other => panic!("pending_cpuid outcome: {other:?}"),
        }
        let mut info: libc::siginfo_t = unsafe { core::mem::zeroed() };
        let ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        unsafe {
            libc::sigtimedwait(&set, &mut info, &ts);
            libc::pthread_sigmask(libc::SIG_SETMASK, &old, core::ptr::null_mut());
        }
    }
    // T3: an originally unblocked default-terminate signal must
    // return as AsyncSignal, not kill the caller on mask restore.
    {
        unsafe {
            libc::signal(libc::SIGUSR1, libc::SIG_DFL);
        }
        let me = unsafe { libc::pthread_self() };
        let killer = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            unsafe {
                libc::pthread_kill(me, libc::SIGUSR1);
            }
        });
        let jr = run_jit("loop_insn", |s| s.rsi = 400_000_000);
        killer.join().expect("killer");
        match jr.outcome {
            Err(RunError::Fault(f)) => {
                assert_eq!(f.kind, liteinst_jit::exec::FaultKind::AsyncSignal);
                assert_eq!(f.signum, libc::SIGUSR1);
            }
            other => panic!("default_stop outcome: {other:?}"),
        }
        // Reaching here at all proves custody: the pending fatal
        // signal was dequeued before the mask was restored.
    }

    // T3 two-signal custody: SIGUSR1+SIGUSR2 both pending and
    // default-disposition; both must be taken into custody and
    // reported, and the caller must survive mask restoration.
    {
        unsafe {
            libc::signal(libc::SIGUSR1, libc::SIG_DFL);
            libc::signal(libc::SIGUSR2, libc::SIG_DFL);
        }
        let me = unsafe { libc::pthread_self() };
        let killer = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            unsafe {
                libc::pthread_kill(me, libc::SIGUSR1);
                libc::pthread_kill(me, libc::SIGUSR2);
            }
        });
        let jr = run_jit("loop_insn", |s| s.rsi = 400_000_000);
        killer.join().expect("killer");
        match jr.outcome {
            Err(RunError::Fault(f)) => {
                assert_eq!(f.kind, liteinst_jit::exec::FaultKind::AsyncSignal);
                assert_eq!(f.signum, libc::SIGUSR1, "first custody signal reported");
                assert_eq!(
                    f.also_pending,
                    vec![libc::SIGUSR2],
                    "second pending signal in custody, not delivered"
                );
            }
            other => panic!("two-signal custody outcome: {other:?}"),
        }
        // Reaching here proves neither default signal killed us
        // when run() restored the original (unblocked) mask.
    }

    // Driver binary agrees with its per-fixture expectations (F6).
    {
        let status = deadline::command_status(&mut std::process::Command::new(env!(
            "CARGO_BIN_EXE_liteinst-jit-run"
        )))
        .expect("run driver");
        assert!(status.success(), "driver rc: {status}");
    }
}

/// P1b.1 T1 and T2: in-region indirect transfers resolve through the
/// dispatcher and match the O1 oracle EXACTLY: every compared
/// register, RIP, the retired count, the result, the buffers, and
/// the stack window, which holds each pushed return address (the
/// call's next IP). indirect_call is `call rax; ret` with rax naming
/// its own `ret`: the call, then that `ret` twice, 3 retired.
#[test]
fn p1b1_indirect_matches_o1() {
    let _g = lock();
    for name in [
        "ind_jmp_reg",
        "ind_jmp_table",
        "indirect_call",
        "ind_call_reg",
        "ind_call_mem",
    ] {
        let (jit, o1) = compare(name);
        match name {
            "ind_jmp_reg" => assert_eq!(jit.state.rax, 16, "{name}: rax"),
            "ind_jmp_table" => assert_eq!(jit.state.rax, 40, "{name}: rax"),
            "ind_call_reg" | "ind_call_mem" => assert_eq!(jit.state.rax, 8, "{name}: rax"),
            _ => {
                assert_eq!(jit.instructions, 3, "{name}: instructions");
                assert_eq!(o1.instructions, 3, "{name}: oracle instructions");
            }
        }
        println!("{name}: jit == o1");
    }
}

/// Segment overrides vs the O1 oracle, exact (no tolerance).
///
/// What this covers in process: translated code runs on this test
/// thread, so its FS reads and writes this thread's TLS, while the
/// oracle steps the same bytes natively in its own child, on that
/// child's TLS (another canary, another TCB address). The fixtures
/// cancel every TLS-derived value before `ret`, so the full-state
/// comparison (counts, every register, flags, data, stack window)
/// is exact, and checks the TLS invariants on each engine: three
/// canary reads (two encodings) agree, a same-value TLS store, the
/// TCB self pointer read through FS and through memory, and a
/// register-base FS operand. `seg_fs_self` pins the absolute read:
/// in process, `fs:[0]` is this thread's FS base. `seg_gs_fault`
/// faults on both engines at linear 0x40 (GS base 0), with the same
/// instruction, counts and registers.
#[test]
fn seg_override_matches_o1() {
    let _g = lock();
    for (name, rax, branches, instructions) in [
        ("seg_fs_canary", 0u64, 3u64, 14u64),
        ("seg_fs_tcb", 0, 3, 11),
        ("seg_flat_overrides", 31, 0, 11),
    ] {
        let (jit, o1) = compare(name);
        assert_eq!(jit.state.rax, rax, "{name}: rax");
        assert_eq!(jit.branches, branches, "{name}: jit branches");
        assert_eq!(o1.branches, branches, "{name}: oracle branches");
        assert_eq!(jit.instructions, instructions, "{name}: jit instructions");
        assert_eq!(o1.instructions, instructions, "{name}: oracle instructions");
        println!("{name}: jit == o1");
    }
    {
        let jr = run_jit("seg_gs_fault", |_| {});
        let f = match jr.outcome {
            Err(RunError::Fault(f)) => f,
            other => panic!("seg_gs_fault jit: {other:?}"),
        };
        let o1 = deadline::o1(CHILD, "seg_gs_fault", |_, _| {});
        let (o1_pc, o1_sig) = o1.fault.expect("seg_gs_fault: oracle fault");
        assert_eq!(f.kind, liteinst_jit::exec::FaultKind::GuestFault);
        assert_eq!(f.signum, libc::SIGSEGV, "seg_gs_fault: jit signum");
        assert_eq!(o1_sig, f.signum, "seg_gs_fault: signum");
        assert_eq!(f.branches, 3, "seg_gs_fault: jit branches");
        assert_eq!(o1.branches, 3, "seg_gs_fault: oracle branches");
        assert_eq!(f.instructions, 10, "seg_gs_fault: jit instructions");
        assert_eq!(o1.instructions, 10, "seg_gs_fault: oracle instructions");
        assert_eq!(off(f.src_pc, jr.base), 9, "seg_gs_fault: jit fault pc");
        assert_eq!(off(o1_pc, o1.base), 9, "seg_gs_fault: oracle fault pc");
        assert_eq!(f.state.rip, f.src_pc, "seg_gs_fault: recovered rip");
        assert_eq!(f.addr, 0x40, "seg_gs_fault: jit fault address (GS base 0)");
        assert_eq!(o1.fault_addr, 0x40, "seg_gs_fault: oracle fault address");
        assert_eq!(f.state.rcx, 3, "seg_gs_fault: jit rcx");
        assert_eq!(o1.state.rcx, 3, "seg_gs_fault: oracle rcx");
        assert_eq!(f.state.rax, o1.state.rax, "seg_gs_fault: rax");
        assert_eq!(
            f.state.rflags & STATUS_MASK,
            o1.state.rflags & STATUS_MASK,
            "seg_gs_fault: status flags"
        );
    }
    {
        let jr = run_jit("seg_fs_self", |_| {});
        let out = jr.outcome.as_ref().expect("seg_fs_self jit").clone();
        const ARCH_GET_FS: i32 = 0x1003;
        let mut fs_base: u64 = 0;
        // SAFETY: arch_prctl status query writing one u64 through
        // the provided pointer.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_arch_prctl,
                ARCH_GET_FS,
                core::ptr::addr_of_mut!(fs_base),
            )
        };
        assert_eq!(rc, 0, "ARCH_GET_FS");
        assert_ne!(fs_base, 0, "this thread has a TLS block");
        assert_eq!(
            out.state.rax, fs_base,
            "seg_fs_self: in process, fs:[0] is this thread's FS base"
        );
        assert_eq!(
            (out.branches, out.instructions),
            (0, 2),
            "seg_fs_self counts"
        );
    }
}

/// The call/return corpus (src/fixtures.rs) with values worked out
/// by hand from each fixture's code: `(name, rax, branches,
/// instructions, dispatcher exits)`. Today every retired `ret` exits
/// to the dispatcher and nothing else exits, so the exit count is
/// the number of `ret`s; a return fast path lowers it and must change
/// this table to do so. Nothing else exits because no fixture here
/// makes a syscall, a nondeterministic instruction or an indirect
/// transfer, and none reaches a poll exit: `POLL_BUDGET` is 16384
/// block entries (src/exec.rs), and the most any fixture makes is
/// about 3000 (`ret_deep_chain`, about 3 per frame).
/// remote_compare.rs keeps an identical copy.
const RET_CORPUS: [(&str, u64, u64, u64, u64); 8] = [
    ("ret_fib", 144, 465, 4183, 466),
    ("ret_deep_chain", 500_500, 1001, 8007, 1002),
    ("ret_mutual", 1, 21, 107, 22),
    ("ret_tail_jmp", 1075, 11, 78, 2),
    ("ret_push_jmp", 8, 9, 54, 9),
    ("ret_overwrite_slot", 2, 1, 9, 2),
    ("ret_longjmp", 107, 0, 10, 2),
    ("ret_imm16_loop", 65, 5, 49, 6),
];

/// Call/return chains match the O1 oracle EXACTLY: every register,
/// RIP, both counts, the buffers and the stack window. The window is
/// the 136 bytes at the stack top, so it holds the OUTERMOST frames'
/// slots; deeper frames (for `ret_deep_chain`, about 16 KB lower)
/// are not compared. The oracle is checked
/// against the hand-worked values first, so an oracle and a JIT that
/// agree on a wrong answer still fail; the dispatcher exit count is
/// pinned too.
#[test]
fn ret_corpus_matches_o1() {
    let _g = lock();
    for (name, rax, branches, instructions, exits) in RET_CORPUS {
        let (jit, o1) = compare(name);
        assert_eq!(
            (o1.state.rax, o1.branches, o1.instructions),
            (rax, branches, instructions),
            "{name}: oracle against the hand-worked values"
        );
        assert_eq!(jit.state.rax, rax, "{name}: rax");
        assert_eq!(jit.exits, exits, "{name}: dispatcher exits");
        println!("{name}: jit == o1, {exits} exits");
    }
}

/// Returns that stop by name today. The dispatcher enters a return
/// target only if it is already a block start: a push+ret to an
/// in-region address that no direct edge reaches is not translated
/// on demand, and refuses `IndirectUnresolved`, as does a return out
/// of the region. Both refusals carry the return target in `src_pc`,
/// not the `ret`'s own address. These asserts pin today's behaviour;
/// they do not endorse it. A legitimate change, such as translating
/// an in-region return target on demand or reporting the `ret`'s own
/// PC, must edit them.
#[test]
fn ret_named_stops() {
    let _g = lock();
    {
        let name = "ret_push_unknown";
        let jr = run_jit(name, |_| {});
        match jr.outcome {
            Err(RunError::Refuse(Refuse::IndirectUnresolved { src_pc })) => {
                assert_eq!(off(src_pc, jr.base), 9, "{name}: refusal names the target")
            }
            other => panic!("{name} jit: {other:?}"),
        }
        // Natively the same bytes simply run on at the target.
        let o1 = deadline::o1(CHILD, name, |_, _| {});
        assert_eq!(o1.fault, None, "{name}: oracle faulted");
        assert_eq!(
            (o1.state.rax, o1.branches, o1.instructions),
            (5, 0, 5),
            "{name}: native run"
        );
    }
    {
        // No oracle run: it reads each instruction before stepping
        // it, and the target page can never be mapped.
        let name = "ret_out_of_region";
        let jr = run_jit(name, |_| {});
        assert!(
            matches!(
                jr.outcome,
                Err(RunError::Refuse(Refuse::IndirectUnresolved {
                    src_pc: 0x1000
                }))
            ),
            "{name} jit: {:?}",
            jr.outcome
        );
    }
}

/// Serves exactly `ret_remap`'s three mapping calls on the guest's
/// own first page (the page below the one holding the `syscall`) and
/// refuses anything else by name. Between the guest's `munmap` and
/// its `mmap` the handler keeps the address reserved as a PROT_NONE
/// page, so no other thread of this test process can take it; the
/// guest sees what it would natively (the page gone, then a fresh
/// page at the same address).
#[derive(Default)]
struct RemapHandler {
    calls: Vec<u64>,
}

impl liteinst_jit::exec::Handler for RemapHandler {
    fn syscall(
        &mut self,
        state: &mut GuestState,
        insn_pc: u64,
        next_pc: u64,
    ) -> Result<liteinst_jit::exec::Resume, Refuse> {
        let refuse = Refuse::NoHandler { src_pc: insn_pc };
        let page = (insn_pc & !0xfff).wrapping_sub(0x1000);
        if state.rdi != page || state.rsi != 0x1000 {
            return Err(refuse);
        }
        let addr = page as *mut libc::c_void;
        let anon = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED;
        let regs = (state.rax, state.rdx, state.r10, state.r8, state.r9);
        // SAFETY: each call names only the guest's own first page,
        // owned by the test's `MappedGuest`, which unmaps it on drop
        // whatever it holds by then.
        let rc: u64 = unsafe {
            match regs {
                (11, ..) if self.calls.is_empty() => {
                    let p = libc::mmap(addr, 0x1000, libc::PROT_NONE, anon, -1, 0);
                    if p != addr {
                        return Err(refuse);
                    }
                    0
                }
                (9, 3, 0x10_0022, u64::MAX, 0) if self.calls == [11] => {
                    let rw = libc::PROT_READ | libc::PROT_WRITE;
                    if libc::mmap(addr, 0x1000, rw, anon, -1, 0) != addr {
                        return Err(refuse);
                    }
                    page
                }
                (10, 5, ..) if self.calls == [11, 9] => {
                    if libc::mprotect(addr, 0x1000, libc::PROT_READ | libc::PROT_EXEC) != 0 {
                        return Err(refuse);
                    }
                    0
                }
                _ => return Err(refuse),
            }
        };
        self.calls.push(state.rax);
        state.rax = rc;
        state.rcx = next_pc;
        state.r11 = state.rflags;
        Ok(liteinst_jit::exec::Resume::At(next_pc))
    }

    fn nondet(
        &mut self,
        _state: &mut GuestState,
        _kind: liteinst_jit::decode::NondetKind,
        insn_pc: u64,
        _next_pc: u64,
    ) -> Result<liteinst_jit::exec::Resume, Refuse> {
        Err(Refuse::NoHandler { src_pc: insn_pc })
    }
}

/// A return into a page that was unmapped and mapped again with
/// changed bytes. The return target is a saved PC: after the remap
/// it must be revalidated by mapping identity and generation, not by
/// address, so the run either matches the oracle on the NEW bytes
/// exactly (retranslated) or refuses by name after the remap. Today
/// the dispatcher enters the old translation by address.
#[test]
#[ignore = "needs entry validity by mapping identity and generation: https://github.com/rrnewton/liteinst2/issues/104"]
fn ret_remap_matches_o1_or_refuses() {
    let _g = lock();
    let name = "ret_remap";
    let fixture = fixtures::by_name(name);
    let guest = MappedGuest::map(&fixture.bytes).expect("map");
    guest.plant_below_rsp(liteinst_jit::harness::REDZONE_MARKER);
    let region = guest.region(&fixture.bytes, Generation(1));
    let mut exec = Executable::prepare(&region, guest.base, CountProfile::BranchesAndInstructions)
        .expect("prepare");
    let mut handler = RemapHandler::default();
    let outcome = exec.run(
        guest.initial_state(),
        &mut handler,
        &ProcessMemory,
        RETURN_SENTINEL,
    );
    assert_eq!(handler.calls, [11, 9, 10], "{name}: the remap ran");
    // The fixture reads no buffer; these only fill the comparator's
    // pointer ranges and its data-buffer check.
    let data: Vec<u64> = (0..16).collect();
    let (dst, src) = (vec![0u8; 8192], vec![0u8; 8192]);
    let jr = JitResult {
        outcome,
        written: Vec::new(),
        dst: Vec::new(),
        data_bytes: data.iter().flat_map(|v| v.to_le_bytes()).collect(),
        stack_window: guest.stack_window(),
        base: guest.base,
        stack_top: guest.stack_top(),
        dst_ptr: dst.as_ptr() as u64,
        ranges: ranges_of(
            guest.base,
            data.as_ptr() as u64,
            dst.as_ptr() as u64,
            src.as_ptr() as u64,
            8192,
        ),
        retranslations: exec.retranslations(),
        generation: exec.generation(),
    };
    let o1 = deadline::o1(CHILD, name, |_, _| {});
    assert_eq!(o1.fault, None, "{name}: oracle faulted");
    assert_eq!(
        (o1.state.rax, o1.branches, o1.instructions),
        (2, 0, 27),
        "{name}: the oracle ran the new bytes"
    );
    match &jr.outcome {
        Ok(out) => assert_full_state(name, out, &jr, &o1),
        Err(RunError::Refuse(Refuse::StaleGeneration { .. })) => {}
        Err(other) => panic!("{name}: neither the new bytes nor a named refusal: {other:?}"),
    }
}

/// The step-by-breakpoint class, decoded here
/// independently of the oracle: CPUID, RDTSC, RDTSCP, RDRAND, RDSEED
/// and RDPID.
fn is_class_code(code: Code) -> bool {
    matches!(
        code,
        Code::Cpuid
            | Code::Rdtsc
            | Code::Rdtscp
            | Code::Rdrand_r16
            | Code::Rdrand_r32
            | Code::Rdrand_r64
            | Code::Rdseed_r16
            | Code::Rdseed_r32
            | Code::Rdseed_r64
            | Code::Rdpid_r64
    )
}

/// The oracle runs every class instruction to a
/// planted int3, never by single-step, on any host. On cpuid_leaf the
/// CPUID's PC is absent from the recorded single-step PCs and exactly
/// one breakpoint step retired. Across corpus v1, no single-stepped PC
/// decodes (here, independently) to a class instruction, and the
/// fixtures with one are listed with their breakpoint steps: today
/// cpuid_leaf and redzone_reentry (one CPUID each, fixtures.rs), so a
/// new class instruction in the corpus changes this list, and is run
/// to a breakpoint by construction (the oracle decides by decode).
#[test]
fn o1_runs_class_instructions_to_a_breakpoint() {
    let _g = lock();
    let o1 = deadline::o1(CHILD, "cpuid_leaf", |_, _| {});
    assert_eq!(o1.fault, None, "cpuid_leaf: oracle faulted");
    let cpuid = o1.base + 5;
    assert!(
        !o1.single_step_pcs.contains(&cpuid),
        "cpuid_leaf: the CPUID at {cpuid:#x} was single-stepped: {:x?}",
        o1.single_step_pcs
    );
    assert_eq!(o1.breakpoint_steps, 1, "cpuid_leaf: one breakpoint step");
    assert_eq!(
        o1.single_step_pcs,
        vec![o1.base, o1.base + 7],
        "cpuid_leaf: only the mov and the ret were single-stepped"
    );
    assert_eq!((o1.steps, o1.instructions), (2, 3));

    const CORPUS_V1: [&str; 21] = [
        "sum_loop",
        "branchy_even_sum",
        "flags_adc",
        "call_helper",
        "rip_data",
        "rep_movsb",
        "rep_zero",
        "rep_movsw_prefix",
        "loop_insn",
        "jrcxz",
        "syscall_write",
        "cpuid_leaf",
        "compiled_c",
        "redzone_reentry",
        "ret_imm16",
        "loopne_insn",
        "loope_insn",
        "rep_stosb_ok",
        "repne_scasb",
        "rep_lodsq",
        "r11_data",
    ];
    let mut with_class: Vec<(&str, u64)> = Vec::new();
    for name in CORPUS_V1 {
        let o1 = deadline::o1(CHILD, name, |_, _| {});
        assert_eq!(o1.fault, None, "{name}: oracle faulted");
        let bytes = fixtures::by_name(name).bytes;
        for &pc in &o1.single_step_pcs {
            let off = pc.wrapping_sub(o1.base) as usize;
            assert!(
                off < bytes.len(),
                "{name}: stepped {pc:#x} outside the fixture"
            );
            let code = Decoder::with_ip(64, &bytes[off..], pc, DecoderOptions::NONE)
                .decode()
                .code();
            assert!(
                !is_class_code(code),
                "{name}: {code:?} at {pc:#x} was single-stepped"
            );
        }
        if o1.breakpoint_steps > 0 {
            with_class.push((name, o1.breakpoint_steps));
        }
    }
    assert_eq!(
        with_class,
        [("cpuid_leaf", 1), ("redzone_reentry", 1)],
        "the corpus v1 fixtures with a class instruction, and their breakpoint steps"
    );
}

/// A CPUID in the last two bytes of its one-page
/// mapping, with the next page unmapped by the fixture itself (`munmap`
/// of base + 4096, then a jump to base + 4094), stops the oracle by
/// name, "native step successor not mapped". With aligned peeks that is
/// the reason only because the successor itself lies past the mapping.
#[test]
fn o1_breakpoint_successor_not_mapped_refuses_by_name() {
    let _g = lock();
    let mut bytes: Vec<u8> = Vec::with_capacity(4096);
    // lea rdi, [rip + 0xff9]: the page after this one (base + 4096)
    bytes.extend_from_slice(&[0x48, 0x8d, 0x3d, 0xf9, 0x0f, 0x00, 0x00]);
    // mov esi, 4096
    bytes.extend_from_slice(&[0xbe, 0x00, 0x10, 0x00, 0x00]);
    // mov eax, 11 (SYS_munmap)
    bytes.extend_from_slice(&[0xb8, 0x0b, 0x00, 0x00, 0x00]);
    // syscall
    bytes.extend_from_slice(&[0x0f, 0x05]);
    // jmp base + 4094 (rel32 = 4094 - 24)
    bytes.extend_from_slice(&[0xe9, 0xe6, 0x0f, 0x00, 0x00]);
    bytes.resize(4094, 0xcc);
    // cpuid: the mapping's last two bytes
    bytes.extend_from_slice(&[0x0f, 0xa2]);
    assert_eq!(bytes.len(), 4096);
    let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        deadline::o1_bytes(CHILD, &bytes, |_, _| {})
    }));
    let payload = match run {
        Ok(o1) => panic!("the oracle ran past an unmapped successor: {:?}", o1.fault),
        Err(payload) => payload,
    };
    let message = payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
        .unwrap_or_default();
    assert!(
        message.contains("native step successor not mapped"),
        "the refusal names its reason: {message}"
    );
}

/// An instruction that runs into an unreadable page stops the oracle
/// by name, "oracle decode at". The fixture unmaps base + 4096 and
/// jumps to base + 4093, where `mov eax, imm32` (5 bytes) has only its
/// opcode and two immediate bytes in the mapping. The fetch reads up
/// to the page end, and the truncated bytes do not decode: no prefix
/// of them is taken as a shorter instruction.
#[test]
fn o1_fetch_crossing_into_unmapped_page_refuses_by_name() {
    let _g = lock();
    let mut bytes: Vec<u8> = Vec::with_capacity(4096);
    // lea rdi, [rip + 0xff9]: the page after this one (base + 4096)
    bytes.extend_from_slice(&[0x48, 0x8d, 0x3d, 0xf9, 0x0f, 0x00, 0x00]);
    // mov esi, 4096
    bytes.extend_from_slice(&[0xbe, 0x00, 0x10, 0x00, 0x00]);
    // mov eax, 11 (SYS_munmap)
    bytes.extend_from_slice(&[0xb8, 0x0b, 0x00, 0x00, 0x00]);
    // syscall
    bytes.extend_from_slice(&[0x0f, 0x05]);
    // jmp base + 4093 (rel32 = 4093 - 24)
    bytes.extend_from_slice(&[0xe9, 0xe5, 0x0f, 0x00, 0x00]);
    bytes.resize(4093, 0xcc);
    // mov eax, imm32: the opcode and two of its four immediate bytes
    bytes.extend_from_slice(&[0xb8, 0x01, 0x02]);
    assert_eq!(bytes.len(), 4096);
    let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        deadline::o1_bytes(CHILD, &bytes, |_, _| {})
    }));
    let payload = match run {
        Ok(o1) => panic!("the oracle ran a truncated instruction: {:?}", o1.fault),
        Err(payload) => payload,
    };
    let message = payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
        .unwrap_or_default();
    assert!(
        message.contains("oracle decode at"),
        "the refusal names its reason: {message}"
    );
    // The pc in the message is the truncated instruction's, base + 4093
    // (the base is page-aligned), not any other decode failure.
    let pc = message
        .rsplit("0x")
        .next()
        .and_then(|hex| u64::from_str_radix(hex, 16).ok());
    assert_eq!(
        pc.map(|pc| pc & 0xfff),
        Some(0xffd),
        "the refusal is at base + 4093: {message}"
    );
}

/// Spawn census (I1-H H2c): every child this binary starts carries
/// a run deadline (`common/deadline.rs`).
#[test]
fn spawn_census() {
    deadline::spawn_census(include_str!("o1_compare.rs"), "o1_compare.rs");
}

/// Bound census (I1-H H2d): every test here arms a `TestBound`
/// (`common/deadline.rs`).
#[test]
fn bound_census() {
    deadline::bound_census(
        include_str!("o1_compare.rs"),
        "o1_compare.rs",
        &["spawn_census", "bound_census"],
    );
}
