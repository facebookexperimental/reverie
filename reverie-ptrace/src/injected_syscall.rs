/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Register-frame support for syscall events injected by a binary rewriter.

use reverie::Errno;
use reverie::syscalls::Syscall;
use reverie::syscalls::SyscallArgs;
use reverie::syscalls::Sysno;
use zerocopy::FromBytes;
use zerocopy::Immutable;
use zerocopy::IntoBytes;

/// The register frame produced by e9tool's `state` call-trampoline argument.
///
/// The ptrace controller and e9patch's in-process AOT dispatcher share this
/// exact layout. Backends opt into the fallback trap ABI with
/// [`crate::TracerBuilder::injected_syscall_trap`].
// TODO-HUMAN-REVIEW(PR-102): Review the e9tool state-frame syscall ABI.
// TODO-HUMAN-REVIEW(PR-264): Review exposing the existing e9tool state frame
// to the in-process AOT dispatcher.
// AUTONOMOUS-BOT-IMPLEMENTED
#[derive(Clone, Copy, Debug, Eq, PartialEq, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct InjectedSyscallFrame {
    flags: u64,
    r15: u64,
    r14: u64,
    r13: u64,
    r12: u64,
    r11: u64,
    r10: u64,
    r9: u64,
    r8: u64,
    rdi: u64,
    rsi: u64,
    rbp: u64,
    rbx: u64,
    rdx: u64,
    rcx: u64,
    rax: u64,
    rsp: u64,
    rip: u64,
}

impl InjectedSyscallFrame {
    const FLAGS_OF: u64 = 0x0001;
    const FLAGS_CF: u64 = 0x0100;
    const FLAGS_PF: u64 = 0x0400;
    const FLAGS_AF: u64 = 0x1000;
    const FLAGS_ZF: u64 = 0x4000;
    const FLAGS_SF: u64 = 0x8000;

    const RFLAGS_CF: u64 = 0x0001;
    const RFLAGS_PF: u64 = 0x0004;
    const RFLAGS_AF: u64 = 0x0010;
    const RFLAGS_ZF: u64 = 0x0040;
    const RFLAGS_SF: u64 = 0x0080;
    const RFLAGS_OF: u64 = 0x0800;
    const STATUS_RFLAGS: u64 = Self::RFLAGS_CF
        | Self::RFLAGS_PF
        | Self::RFLAGS_AF
        | Self::RFLAGS_ZF
        | Self::RFLAGS_SF
        | Self::RFLAGS_OF;

    // TODO-HUMAN-REVIEW(PR-264): Review the compact public e9tool-frame
    // syscall-number accessor used by bounded instrumentation stacks.
    /// Returns the syscall number without materializing the full [`Syscall`]
    /// enum. Instrumentation bridges use this compact accessor on bounded
    /// trampoline stacks.
    ///
    /// The frame's `rax` is guest-controlled, so the decode is checked: a
    /// number the syscall table cannot name is `Err(ENOSYS)`, never a panic.
    pub fn syscall_number(&self) -> Result<Sysno, Errno> {
        Sysno::new(self.rax as i32 as usize).ok_or(Errno::ENOSYS)
    }

    /// The whole `rax` register, untruncated and unchecked.
    ///
    /// Linux dispatches on the low 32 bits as an `int`. This is the whole
    /// register, the same value ptrace reports in `orig_rax`. (A seccomp
    /// trap's signal frame is a different case: Linux may rewrite RAX
    /// before saving the ucontext.) Converting it to the kernel's number
    /// is the dispatcher's job. Bridges that dispatch the number to
    /// a Tool (which decides, including for numbers the table cannot name)
    /// must not lose that value: [`Self::syscall_number`] answers
    /// `Err(ENOSYS)` for unnamable numbers, which would put syscall policy
    /// in the bridge. Valid only at entry, before `set_result` or a
    /// register update overwrites `rax`.
    pub fn raw_syscall_number(&self) -> i64 {
        self.rax as i64
    }

    /// Decodes the syscall stored in this e9tool frame. See
    /// [`InjectedSyscallFrame::syscall_number`] for the unknown-number error.
    pub fn syscall(&self) -> Result<Syscall, Errno> {
        Ok(Syscall::from_raw(
            self.syscall_number()?,
            SyscallArgs::new(
                self.rdi as usize,
                self.rsi as usize,
                self.rdx as usize,
                self.r10 as usize,
                self.r8 as usize,
                self.r9 as usize,
            ),
        ))
    }

    /// Returns the six raw syscall arguments in Linux x86-64 ABI order.
    pub fn raw_args(&self) -> [u64; 6] {
        [self.rdi, self.rsi, self.rdx, self.r10, self.r8, self.r9]
    }

    /// Returns the address of the syscall instruction replaced by e9tool.
    pub fn instruction_pointer(&self) -> u64 {
        self.rip
    }

    /// Applies the architectural `RCX`/`R11` clobbers of a native syscall.
    pub fn emulate_syscall_entry(&mut self, trap_rflags: u64) {
        // A native x86-64 syscall places the continuation RIP in RCX and the
        // pre-syscall flags in R11 before seccomp delivers its ptrace stop.
        // The replacement trampoline bypasses that instruction, so reproduce
        // those architectural clobbers in the frame restored by e9tool.
        self.rcx = self.rip + 2;
        self.r11 = self.native_rflags(trap_rflags);
    }

    /// Stores a syscall result for e9tool to restore into guest `RAX`.
    pub fn set_result(&mut self, result: i64) {
        self.rax = result as u64;
    }

    #[cfg(target_arch = "x86_64")]
    pub(crate) fn copy_to_user_regs(&self, regs: &mut libc::user_regs_struct) {
        regs.r15 = self.r15;
        regs.r14 = self.r14;
        regs.r13 = self.r13;
        regs.r12 = self.r12;
        regs.r11 = self.r11;
        regs.r10 = self.r10;
        regs.r9 = self.r9;
        regs.r8 = self.r8;
        regs.rdi = self.rdi;
        regs.rsi = self.rsi;
        regs.rbp = self.rbp;
        regs.rbx = self.rbx;
        regs.rdx = self.rdx;
        regs.rcx = self.rcx;
        regs.rax = self.rax;
        regs.orig_rax = self.rax;
        regs.rsp = self.rsp;
        regs.rip = self.rip + 2;
        regs.eflags = self.native_rflags(regs.eflags);
    }

    // TODO-HUMAN-REVIEW(PR-269): Review exposing the
    // complete AOT register view to the in-process generic Tool host.
    /// Returns the register view a Tool observes at this rewritten syscall.
    ///
    /// `trap_rflags` is the native flags value captured by the AOT call bridge
    /// before its provenance checks modify flags.
    #[cfg(target_arch = "x86_64")]
    pub fn user_regs(&self, trap_rflags: u64) -> libc::user_regs_struct {
        let mut regs = unsafe { core::mem::zeroed::<libc::user_regs_struct>() };
        regs.eflags = trap_rflags;
        self.copy_to_user_regs(&mut regs);
        regs
    }
    // TODO-HUMAN-REVIEW(PR-103): Review representable rewritten-register updates.
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn validate_user_regs_update(
        current: &libc::user_regs_struct,
        requested: &libc::user_regs_struct,
    ) -> Result<(), Errno> {
        let unsupported = current.orig_rax != requested.orig_rax
            || current.rip != requested.rip
            || current.cs != requested.cs
            || current.ss != requested.ss
            || current.ds != requested.ds
            || current.es != requested.es
            || current.fs != requested.fs
            || current.gs != requested.gs
            || current.fs_base != requested.fs_base
            || current.gs_base != requested.gs_base
            || (current.eflags ^ requested.eflags) & !Self::STATUS_RFLAGS != 0;
        if unsupported {
            Err(Errno::ENOTSUPP)
        } else {
            Ok(())
        }
    }

    #[cfg(target_arch = "x86_64")]
    pub(crate) fn copy_from_user_regs(&mut self, regs: &libc::user_regs_struct) {
        self.r15 = regs.r15;
        self.r14 = regs.r14;
        self.r13 = regs.r13;
        self.r12 = regs.r12;
        self.r11 = regs.r11;
        self.r10 = regs.r10;
        self.r9 = regs.r9;
        self.r8 = regs.r8;
        self.rdi = regs.rdi;
        self.rsi = regs.rsi;
        self.rbp = regs.rbp;
        self.rbx = regs.rbx;
        self.rdx = regs.rdx;
        self.rcx = regs.rcx;
        self.rax = regs.rax;
        self.rsp = regs.rsp;
        self.flags = Self::e9_flags(regs.eflags);
        // e9tool documents RIP as read-only in this frame. Control flow still
        // returns to the instruction following the replaced syscall.
    }

    // TODO-HUMAN-REVIEW(PR-269): Review writable AOT
    // register updates from the in-process generic Guest implementation.
    /// Applies a Tool-requested register update when the e9tool frame can
    /// represent it, rejecting control-flow and segment changes.
    #[cfg(target_arch = "x86_64")]
    pub fn update_user_regs(
        &mut self,
        requested: &libc::user_regs_struct,
        trap_rflags: u64,
    ) -> Result<(), Errno> {
        let current = self.user_regs(trap_rflags);
        Self::validate_user_regs_update(&current, requested)?;
        self.copy_from_user_regs(requested);
        Ok(())
    }

    fn native_rflags(&self, base: u64) -> u64 {
        let mut flags = base & !Self::STATUS_RFLAGS;
        for (e9, native) in [
            (Self::FLAGS_CF, Self::RFLAGS_CF),
            (Self::FLAGS_PF, Self::RFLAGS_PF),
            (Self::FLAGS_AF, Self::RFLAGS_AF),
            (Self::FLAGS_ZF, Self::RFLAGS_ZF),
            (Self::FLAGS_SF, Self::RFLAGS_SF),
            (Self::FLAGS_OF, Self::RFLAGS_OF),
        ] {
            if self.flags & e9 != 0 {
                flags |= native;
            }
        }
        flags
    }

    #[cfg(target_arch = "x86_64")]
    fn e9_flags(flags: u64) -> u64 {
        let mut e9 = 0;
        for (native, encoded) in [
            (Self::RFLAGS_CF, Self::FLAGS_CF),
            (Self::RFLAGS_PF, Self::FLAGS_PF),
            (Self::RFLAGS_AF, Self::FLAGS_AF),
            (Self::RFLAGS_ZF, Self::FLAGS_ZF),
            (Self::RFLAGS_SF, Self::FLAGS_SF),
            (Self::RFLAGS_OF, Self::FLAGS_OF),
        ] {
            if flags & native != 0 {
                e9 |= encoded;
            }
        }
        e9
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame() -> InjectedSyscallFrame {
        InjectedSyscallFrame {
            flags: InjectedSyscallFrame::FLAGS_ZF | InjectedSyscallFrame::FLAGS_PF,
            r15: 1,
            r14: 2,
            r13: 3,
            r12: 4,
            r11: 5,
            r10: 6,
            r9: 7,
            r8: 8,
            rdi: 9,
            rsi: 10,
            rbp: 11,
            rbx: 12,
            rdx: 13,
            rcx: 14,
            rax: libc::SYS_write as u64,
            rsp: 16,
            rip: 0x401000,
        }
    }

    #[test]
    fn raw_syscall_number_keeps_every_bit_of_rax() {
        let mut unknown = frame();
        unknown.rax = Sysno::last().id() as u64 + 1;
        assert_eq!(unknown.raw_syscall_number(), Sysno::last().id() as i64 + 1);
        assert_eq!(unknown.syscall_number(), Err(Errno::ENOSYS));
        // Linux dispatches on (int)rax: the checked decode names write,
        // while the raw number keeps the upper bits.
        let mut wide = frame();
        wide.rax = 0x1_0000_0000 | libc::SYS_write as u64;
        assert_eq!(wide.syscall_number(), Ok(Sysno::write));
        assert_eq!(wide.raw_syscall_number(), 0x1_0000_0000 | libc::SYS_write);
        let mut ones = frame();
        ones.rax = u64::MAX;
        assert_eq!(ones.raw_syscall_number(), -1);
    }

    #[test]
    fn frame_matches_e9tool_state_layout() {
        assert_eq!(core::mem::size_of::<InjectedSyscallFrame>(), 18 * 8);
        assert_eq!(core::mem::offset_of!(InjectedSyscallFrame, rax), 15 * 8);
        assert_eq!(core::mem::offset_of!(InjectedSyscallFrame, rip), 17 * 8);
        assert_eq!(frame().syscall_number(), Ok(Sysno::write));
    }

    #[test]
    fn unknown_frame_number_is_an_error_not_a_panic() {
        // Guest-controlled rax with no Sysno, one past the table's last
        // entry.
        let mut unknown = frame();
        unknown.rax = Sysno::last().id() as u64 + 1;
        assert_eq!(unknown.syscall_number(), Err(Errno::ENOSYS));
        assert_eq!(unknown.syscall(), Err(Errno::ENOSYS));
    }

    #[test]
    fn syscall_entry_clobbers_match_x86_64() {
        let mut frame = frame();
        frame.emulate_syscall_entry(0x202);
        assert_eq!(frame.rcx, 0x401002);
        assert_eq!(frame.r11, 0x246);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn repeated_syscall_entry_emulation_is_idempotent() {
        // Emulating the entry clobbers a second time with the same trap flags,
        // even after the syscall number changes, leaves them as they were.
        let mut once = frame();
        once.emulate_syscall_entry(0x202);
        let mut twice = once;
        twice.emulate_syscall_entry(0x202);
        assert_eq!(twice, once);
        twice.rax = Sysno::restart_syscall as u64;
        twice.emulate_syscall_entry(0x202);
        assert_eq!(twice.rcx, once.rcx);
        assert_eq!(twice.r11, once.r11);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn user_register_round_trip_preserves_writable_fields() {
        let mut frame = frame();
        frame.emulate_syscall_entry(0x202);
        let mut regs = frame.user_regs(0x202);
        assert_eq!(regs.orig_rax, libc::SYS_write as u64);
        assert_eq!(regs.rip, 0x401002);
        assert_eq!(regs.eflags, 0x246);

        regs.rax = 99;
        regs.rdi = 42;
        regs.eflags = 0x203;
        frame.update_user_regs(&regs, 0x202).unwrap();
        assert_eq!(frame.rax, 99);
        assert_eq!(frame.rdi, 42);
        assert_eq!(frame.rip, 0x401000);
        assert_eq!(frame.flags, InjectedSyscallFrame::FLAGS_CF);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn rejects_register_updates_the_e9_frame_cannot_represent() {
        let frame = frame();
        let mut current = unsafe { core::mem::zeroed::<libc::user_regs_struct>() };
        current.eflags = 0x202;
        frame.copy_to_user_regs(&mut current);
        let mut requested = current;
        requested.rip += 4;
        assert_eq!(
            InjectedSyscallFrame::validate_user_regs_update(&current, &requested),
            Err(Errno::ENOTSUPP)
        );
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn shared_frame_accepts_stack_pointer_updates_for_e9patch() {
        let mut updated = frame();
        let mut current = unsafe { core::mem::zeroed::<libc::user_regs_struct>() };
        current.eflags = 0x202;
        updated.copy_to_user_regs(&mut current);
        let mut requested = current;
        requested.rsp += 8;

        updated.update_user_regs(&requested, 0x202).unwrap();
        assert_eq!(updated.rsp, frame().rsp + 8);
    }
}
