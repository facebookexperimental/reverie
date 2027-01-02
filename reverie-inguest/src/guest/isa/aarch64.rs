/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */
#![cfg(target_arch = "aarch64")]

//! The aarch64 [`Isa`] implementation: the only aarch64 cfg site for
//! the guest runtime's architecture facts.

use core::arch::global_asm;
use std::io;

use super::InstructionCapabilities;
use super::InstructionResult;
use super::Isa;
use crate::guest::event::InstructionEventKind;
use crate::guest::event::InstructionSubscriptions;
use crate::trap::frame::FrameError;
use crate::trap::frame::REG_PC;
use crate::trap::frame::SavedState;
use crate::trap::frame::SignalFrame;

// The completion cookie chunks below are checked against the shared
// constant at compile time.
const _: () = assert!(super::COMPLETION_COOKIE == 0x4c49_4641_4c4c_424b);

unsafe extern "C" {
    fn fallback_entry();
    static fallback_completion_syscall: u8;
    static fallback_completion_return: u8;
}

global_asm!(
    r#"
    .pushsection .text.reverie_inguest_fallback_entry,"ax",@progbits
    .p2align 2
    .global fallback_entry
    .hidden fallback_entry
    .type fallback_entry,@function
fallback_entry:
    // First genuine sigreturn supplied an owned, 16-aligned stack with the
    // owner pointer in x0. The saved guest image retains every FP/SVE
    // component independently; ordinary callback code runs with the
    // default FP control/status instead of the guest's.
    bti c
    msr fpcr, xzr
    msr fpsr, xzr
    mov x19, x0
    mov x29, xzr
    bl {dispatch}
    bl {generation}
    mov x1, x0
    mov x2, x19
    movz x0, #0x424b
    movk x0, #0x4c4c, lsl #16
    movk x0, #0x4641, lsl #32
    movk x0, #0x4c49, lsl #48
    mov x8, {getpid}
    .global fallback_completion_syscall
    .hidden fallback_completion_syscall
fallback_completion_syscall:
    svc #0
    .global fallback_completion_return
    .hidden fallback_completion_return
fallback_completion_return:
    // A correct completion resumes the saved guest, never this continuation.
    udf #0
    .size fallback_entry, .-fallback_entry
    .popsection
"#,
    dispatch = sym crate::guest::continuation::dispatch,
    generation = sym crate::guest::continuation::completion_generation,
    getpid = const libc::SYS_getpid,
);

/// The guest's general-purpose registers at a hooked or continued
/// instruction, saved by the continuation that entered the runtime.
/// This is aarch64's own layout — never an alias of the x86-64 block:
/// register-aware Tools see x0-x30 and PSTATE exactly.
#[repr(C)]
#[derive(Debug, Default)]
pub struct RegisterContext {
    /// Address of the displaced (continued) instruction.
    pub instruction_pointer: u64,
    /// Application SP at that instruction.
    pub stack_pointer: u64,
    /// Saved x0-x30, in sigcontext order.
    pub regs: [u64; 31],
    /// Saved PSTATE.
    pub pstate: u64,
    /// The saver's descriptor of the saved extended (FP/SVE) state;
    /// opaque here and never written. All zeros means no saved state,
    /// which is what [`Default`] gives.
    saved_extended_state: [u64; 4],
}

impl RegisterContext {
    /// Whether the context carries no saved extended state, as one
    /// built by the fallback continuation (or [`Default`]) does.
    pub fn extended_state_unavailable(&self) -> bool {
        self.saved_extended_state == [0; 4]
    }
}

const _: () = {
    assert!(core::mem::size_of::<RegisterContext>() == 304);
    assert!(core::mem::align_of::<RegisterContext>() == 8);
    assert!(core::mem::offset_of!(RegisterContext, regs) == 16);
    assert!(core::mem::offset_of!(RegisterContext, pstate) == 264);
};

/// The aarch64 instruction-set architecture marker.
#[derive(Clone, Copy, Debug, Default)]
pub struct Aarch64;

impl Isa for Aarch64 {
    type RegisterContext = RegisterContext;
    type SavedState = SavedState;
    /// The result register dispatch writes, plus the syscall-number
    /// register a register view may have replaced.
    type RestartSnapshot = (u64, u64);

    const SYSCALL_LEN: u64 = 4;
    const SYSCALL_INSN: &'static [u8] = &[0x01, 0x00, 0x00, 0xd4];
    const CLONE3_STACK_USER_LIMIT: u64 = 1 << 48;

    fn syscall_number(context: &RegisterContext) -> i64 {
        context.regs[8] as i64
    }

    fn syscall_args(context: &RegisterContext) -> [u64; 6] {
        context.regs[..6].try_into().unwrap()
    }

    fn finish_syscall(context: &mut RegisterContext, result: i64) {
        context.regs[0] = result as u64;
    }

    fn instruction_pointer(context: &RegisterContext) -> u64 {
        context.instruction_pointer
    }

    fn set_instruction_pointer(context: &mut RegisterContext, value: u64) {
        context.instruction_pointer = value;
    }

    fn stack_pointer(context: &RegisterContext) -> u64 {
        context.stack_pointer
    }

    fn set_stack_pointer(context: &mut RegisterContext, value: u64) {
        context.stack_pointer = value;
    }

    fn context_from_saved(saved: &SavedState, instruction: u64) -> RegisterContext {
        let context = RegisterContext {
            instruction_pointer: instruction,
            stack_pointer: saved.sp,
            regs: saved.registers,
            pstate: saved.pstate,
            saved_extended_state: [0; 4],
        };
        debug_assert!(context.extended_state_unavailable());
        context
    }

    fn commit_context(
        saved: &mut SavedState,
        context: &RegisterContext,
        length: u64,
    ) -> Result<(), FrameError> {
        saved.registers = context.regs;
        saved.sp = context.stack_pointer;
        saved.pstate = context.pstate;
        saved.pc = context
            .instruction_pointer
            .checked_add(length)
            .ok_or(FrameError)?;
        Ok(())
    }

    fn restart_snapshot(context: &RegisterContext) -> (u64, u64) {
        (context.regs[0], context.regs[8])
    }

    fn restore_restart_snapshot(context: &mut RegisterContext, snapshot: (u64, u64)) {
        (context.regs[0], context.regs[8]) = snapshot;
    }

    fn user_regs_from_context(context: &RegisterContext) -> libc::user_regs_struct {
        libc::user_regs_struct {
            regs: context.regs,
            sp: context.stack_pointer,
            pc: context.instruction_pointer,
            pstate: context.pstate,
        }
    }

    fn user_regs_from_event(
        number: i64,
        args: [u64; 6],
        instruction_pointer: u64,
    ) -> libc::user_regs_struct {
        let mut regs = libc::user_regs_struct {
            regs: [0; 31],
            sp: 0,
            pc: instruction_pointer,
            pstate: 0,
        };
        regs.regs[..6].copy_from_slice(&args);
        regs.regs[8] = number as u64;
        regs
    }

    fn event_from_user_regs(regs: &libc::user_regs_struct) -> (i64, [u64; 6]) {
        (regs.regs[8] as i64, regs.regs[..6].try_into().unwrap())
    }

    fn apply_user_regs(context: &mut RegisterContext, regs: &libc::user_regs_struct) {
        context.regs = regs.regs;
        context.stack_pointer = regs.sp;
        context.pstate = regs.pstate;
    }

    fn configure_saved_state() -> Result<(), &'static str> {
        Ok(())
    }

    fn saved_instruction_pointer(saved: &SavedState) -> u64 {
        saved.pc
    }

    fn frame_pc(frame: &SignalFrame<'_>) -> u64 {
        frame.register(REG_PC) as u64
    }

    fn prepare_frame_for_entry(
        frame: &mut SignalFrame<'_>,
        stack_top: usize,
        owner: usize,
        saved: &SavedState,
    ) -> Result<(), FrameError> {
        // Sigcontext order: x0-x30 (0..30), sp (31), pc, pstate.
        frame.set_register(31, (stack_top & !15) as i64);
        frame.set_register(0, owner as i64);
        frame.set_pkru(saved.pkru().map(|_| 0))
    }

    fn fallback_entry() -> u64 {
        fallback_entry as *const () as u64
    }

    fn completion_syscall_address() -> u64 {
        core::ptr::addr_of!(fallback_completion_syscall) as usize as u64
    }

    fn completion_return_address() -> u64 {
        core::ptr::addr_of!(fallback_completion_return) as usize as u64
    }

    fn validate_completion_frame(frame: &SignalFrame<'_>, generation: u64, owner: usize) -> bool {
        let instruction = Self::completion_syscall_address() as usize;
        instruction.checked_add(Self::SYSCALL_LEN as usize)
            == Some(Self::completion_return_address() as usize)
            && unsafe {
                core::slice::from_raw_parts(instruction as *const u8, Self::SYSCALL_INSN.len())
            } == Self::SYSCALL_INSN
            && frame.register(8) == libc::SYS_getpid
            && frame.register(0) as u64 == super::COMPLETION_COOKIE
            && frame.register(1) as u64 == generation
            && frame.register(2) as usize == owner
    }

    fn fault_stack_pointer(context: &libc::ucontext_t) -> u64 {
        context.uc_mcontext.sp
    }

    fn user_regs_instruction_pointer(regs: &libc::user_regs_struct) -> u64 {
        regs.pc
    }

    fn user_regs_frame_pointer(regs: &libc::user_regs_struct) -> u64 {
        regs.regs[29]
    }

    fn set_user_regs_instruction_pointer(regs: &mut libc::user_regs_struct, value: u64) {
        regs.pc = value;
    }

    #[cfg(feature = "coordinator-rpc")]
    fn patch_current_vdso(
        subscriptions: &reverie::Subscription,
        _site_patching: bool,
    ) -> Result<Vec<reverie::vdso::VdsoSyscallSite>, reverie::Error> {
        // The aarch64 vDSO serves exactly these syscalls natively
        // (plus rt_sigreturn, which the runtime refuses separately).
        // Without the process rewrite they would bypass every trap,
        // so a subscription naming one is refused by name; every
        // other subscription traps normally and needs no sites.
        use reverie::syscalls::Sysno;
        for covered in [
            Sysno::clock_gettime,
            Sysno::clock_getres,
            Sysno::gettimeofday,
        ] {
            if subscriptions
                .iter_syscalls()
                .any(|number| number == covered)
            {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!(
                        "vDSO syscall {covered:?} is not interceptable on aarch64                          until the vDSO process rewrite lands"
                    ),
                )
                .into());
            }
        }
        Ok(Vec::new())
    }

    fn instruction_capabilities() -> InstructionCapabilities {
        // Linux/seccomp on aarch64 has no user-mode switch that
        // faults MRS counter/ID reads the way x86 faults CPUID and
        // RDTSC; seccomp sees only svc. Instruction subscriptions
        // are therefore refused by name, never approximated.
        InstructionCapabilities {
            cpuid: false,
            rdtsc: false,
        }
    }

    fn admit_instruction_subscriptions(subscriptions: InstructionSubscriptions) -> io::Result<()> {
        if subscriptions.cpuid || subscriptions.rdtsc {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "instruction faulting is unavailable on aarch64",
            ));
        }
        Ok(())
    }

    fn decode_instruction(_bytes: &[u8]) -> Option<(InstructionEventKind, &'static [u8])> {
        None
    }

    fn enable_instruction_faulting(subscriptions: InstructionSubscriptions) -> io::Result<()> {
        Self::admit_instruction_subscriptions(subscriptions)
    }

    unsafe fn set_instruction_native(
        _kind: InstructionEventKind,
        _enabled: bool,
    ) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "instruction faulting is unavailable on aarch64",
        ))
    }

    unsafe fn execute_native_instruction(
        _kind: InstructionEventKind,
        _context: &mut RegisterContext,
    ) {
        // Unreachable by construction: admission refuses every
        // instruction subscription, so no instruction event exists.
        crate::arch::trap_unreachable()
    }

    unsafe fn execute_native_fault_instruction(
        _kind: InstructionEventKind,
        _context: &mut libc::ucontext_t,
        _instruction_len: usize,
    ) {
        crate::arch::trap_unreachable()
    }

    fn fault_instruction_pointer(context: &libc::ucontext_t) -> u64 {
        context.uc_mcontext.pc
    }

    fn set_fault_instruction_pointer(context: &mut libc::ucontext_t, value: u64) {
        context.uc_mcontext.pc = value;
    }

    fn set_frame_resume(frame: &mut SignalFrame<'_>, entry: u64) {
        frame.set_register(REG_PC, entry as i64);
    }

    fn cpuid_inputs(_context: &RegisterContext) -> (u32, u32) {
        crate::arch::trap_unreachable()
    }

    fn apply_instruction_result(
        _context: &mut RegisterContext,
        _kind: InstructionEventKind,
        _result: InstructionResult,
    ) {
        crate::arch::trap_unreachable()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn marked_context() -> RegisterContext {
        let mut context = RegisterContext {
            instruction_pointer: 0x4000,
            stack_pointer: 0x8000,
            ..RegisterContext::default()
        };
        for (index, value) in context.regs.iter_mut().enumerate() {
            *value = 0x1000 + index as u64;
        }
        context.pstate = 0xabcd;
        context
    }

    #[test]
    fn syscall_number_args_and_result_use_x8_x0_to_x5_and_x0() {
        let mut context = marked_context();
        // Independent kernel constants: number in x8, args x0-x5.
        assert_eq!(Aarch64::syscall_number(&context), 0x1008);
        assert_eq!(
            Aarch64::syscall_args(&context),
            [0x1000, 0x1001, 0x1002, 0x1003, 0x1004, 0x1005]
        );
        let before = context.regs;
        Aarch64::finish_syscall(&mut context, -9);
        assert_eq!(context.regs[0], -9_i64 as u64);
        assert_eq!(&context.regs[1..], &before[1..], "svc clobbers only x0");
        assert_eq!(context.instruction_pointer, 0x4000);
        assert_eq!(context.pstate, 0xabcd);
    }

    #[test]
    fn restart_snapshot_is_exactly_x0_and_x8() {
        let mut context = marked_context();
        let snapshot = Aarch64::restart_snapshot(&context);
        context.regs[0] = 1;
        context.regs[1] = 2;
        context.regs[8] = 3;
        Aarch64::restore_restart_snapshot(&mut context, snapshot);
        assert_eq!(context.regs[0], 0x1000);
        assert_eq!(context.regs[8], 0x1008);
        assert_eq!(context.regs[1], 2, "other registers are not restored");
    }

    #[test]
    fn saved_state_round_trip_pins_sp_pc_and_pstate() {
        let mut saved = SavedState::new().unwrap();
        for (index, value) in saved.registers.iter_mut().enumerate() {
            *value = 0x2000 + index as u64;
        }
        saved.sp = 0x9000;
        saved.pc = 0x4004;
        saved.pstate = 0x1234;
        let mut context = Aarch64::context_from_saved(&saved, 0x4000);
        assert_eq!(context.instruction_pointer, 0x4000);
        assert_eq!(context.stack_pointer, 0x9000);
        assert_eq!(context.pstate, 0x1234);
        assert_eq!(context.regs, saved.registers);
        assert!(context.extended_state_unavailable());

        context.regs[0] = 77;
        context.stack_pointer = 0x9100;
        context.pstate = 0x5678;
        Aarch64::commit_context(&mut saved, &context, 4).unwrap();
        assert_eq!(saved.pc, 0x4004, "commit resumes ip + svc len");
        assert_eq!(saved.sp, 0x9100);
        assert_eq!(saved.pstate, 0x5678);
        assert_eq!(saved.registers[0], 77);
        assert_eq!(saved.registers[8], 0x2008);
        Aarch64::commit_context(&mut saved, &context, 0).unwrap();
        assert_eq!(saved.pc, 0x4000, "zero-length commit restarts at svc");
        assert!(Aarch64::commit_context(&mut saved, &context, u64::MAX).is_err());
    }

    #[test]
    fn user_regs_mapping_uses_kernel_layout_not_isa_round_trip() {
        let context = marked_context();
        let regs = Aarch64::user_regs_from_context(&context);
        // Kernel user_pt_regs: regs[31], sp, pc, pstate.
        assert_eq!(regs.regs, context.regs);
        assert_eq!(regs.sp, 0x8000);
        assert_eq!(regs.pc, 0x4000);
        assert_eq!(regs.pstate, 0xabcd);

        let event = Aarch64::user_regs_from_event(172, [10, 11, 12, 13, 14, 15], 0x5000);
        assert_eq!(event.regs[8], 172, "syscall number slot is x8");
        assert_eq!(event.regs[..6], [10, 11, 12, 13, 14, 15]);
        assert_eq!(event.regs[6], 0);
        assert_eq!(event.regs[7], 0);
        assert_eq!(event.regs[9], 0);
        assert_eq!(event.pc, 0x5000);
        assert_eq!(event.sp, 0);
        assert_eq!(
            Aarch64::event_from_user_regs(&event),
            (172, [10, 11, 12, 13, 14, 15])
        );

        let mut applied = marked_context();
        let mut view = Aarch64::user_regs_from_event(99, [1, 2, 3, 4, 5, 6], 0x6000);
        view.sp = 0xa000;
        view.pstate = 0x77;
        Aarch64::apply_user_regs(&mut applied, &view);
        assert_eq!(applied.regs[8], 99);
        assert_eq!(applied.regs[..6], [1, 2, 3, 4, 5, 6]);
        assert_eq!(applied.stack_pointer, 0xa000);
        assert_eq!(applied.pstate, 0x77);
        assert_eq!(
            applied.instruction_pointer, 0x4000,
            "the view never supplies the instruction pointer"
        );
    }

    #[test]
    fn syscall_encoding_and_site_use_svc_four_bytes() {
        assert_eq!(Aarch64::SYSCALL_LEN, 4);
        assert_eq!(Aarch64::SYSCALL_INSN, [0x01, 0x00, 0x00, 0xd4]);
        assert_eq!(Aarch64::syscall_site(0x4004), 0x4000);
        assert_eq!(Aarch64::syscall_site(3), 0);
    }
}
