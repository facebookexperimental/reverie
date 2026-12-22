/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Keeping a guest's SIGTRAP action and mask as the guest set them across
//! Reverie's own single-steps (<https://github.com/rrnewton/hermit/issues/4409>).
//!
//! Linux reports every `PTRACE_SINGLESTEP`, and every `int3`, with
//! `force_sig`. If SIGTRAP is blocked or ignored when that trap is raised,
//! `force_sig_info_to_task` sets SIGTRAP's handler to `SIG_DFL` (keeping its
//! flags, mask and restorer) and unblocks it for the thread. A guest that
//! never blocks SIGTRAP is not safe either: a Tool's injected
//! `rt_sigprocmask` that blocks every signal is itself stepped, and its trap
//! sees SIGTRAP blocked.
//!
//! The task keeps both as the guest set them in two ways:
//! - the *shield*: SIGTRAP is unblocked for a step of Reverie's own in which
//!   the kernel reads no mask for the guest (a syscall skip, a clone event's
//!   return, an exec's, an instruction after an exec), and blocked again at
//!   the step's stop;
//! - the *repair*: after the step of a Tool's injected syscall, which runs
//!   under the guest's own mask so that the call sees it as natively, the
//!   mask bit is set again and the action, if the trap could have reset it,
//!   is written back with an `rt_sigaction` that is never stepped. So is an
//!   ignored SIGTRAP after a shielded step.
//!
//! This module holds the parts that need no tracee.

use reverie::syscalls::Sysno;
use zerocopy::FromBytes;
use zerocopy::Immutable;
use zerocopy::IntoBytes;

/// SIGTRAP's bit in a kernel signal mask (bit `n - 1` for signal `n`).
pub(crate) const SIGTRAP_BIT: u64 = 1 << (libc::SIGTRAP as u64 - 1);

/// Every signal that can be blocked: all but SIGKILL and SIGSTOP.
pub(crate) const BLOCKABLE_SIGNAL_BITS: u64 =
    !(1 << (libc::SIGKILL as u64 - 1) | 1 << (libc::SIGSTOP as u64 - 1));

/// The kernel's `struct sigaction`, as `rt_sigaction` reads and writes it.
#[repr(C)]
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, FromBytes, IntoBytes, Immutable
)]
pub(crate) struct KernelSigaction {
    pub(crate) handler: u64,
    pub(crate) flags: u64,
    pub(crate) restorer: u64,
    pub(crate) mask: u64,
}

impl KernelSigaction {
    /// Whether the action is `SIG_IGN`.
    pub(crate) fn ignored(&self) -> bool {
        self.handler == libc::SIG_IGN as u64
    }
}

/// What a task knows of SIGTRAP's action.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SigtrapAction {
    /// `SIG_DFL`. A trap's reset leaves it unchanged, so nothing is kept.
    Default,
    /// Ignored or caught: the whole action, to be written back after a trap
    /// that reset it.
    Set(KernelSigaction),
}

/// SIGTRAP's disposition as procfs reports it for a thread: whether it is in
/// `SigIgn` and whether it is in `SigCgt`.
pub(crate) fn parse_sigtrap_disposition(status: &str) -> Option<(bool, bool)> {
    parse_signal_disposition(status, libc::SIGTRAP)
}

/// `signal`'s disposition as procfs reports it for a thread: whether it is
/// in `SigIgn` and whether it is in `SigCgt`.
pub(crate) fn parse_signal_disposition(status: &str, signal: i32) -> Option<(bool, bool)> {
    if !(1..=64).contains(&signal) {
        return None;
    }
    let bit = 1u64 << (signal as u64 - 1);
    let field = |name: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .and_then(|value| u64::from_str_radix(value.trim(), 16).ok())
    };
    Some((field("SigIgn:")? & bit != 0, field("SigCgt:")? & bit != 0))
}

/// How a single-step over the injected syscall `nr` is kept from changing
/// SIGTRAP's state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StepKind {
    /// The syscall does not set the blocked mask: the trap sees the mask
    /// before it.
    KeepsMask,
    /// `rt_sigprocmask`: the trap sees the mask the call sets.
    SetsMask,
    /// A mask-swapping call: the trap sees the temporary mask if the call
    /// was interrupted, else the restored saved mask.
    SwapsMask,
    /// A clone: the child takes the mask in force when it is created, so the
    /// shield would hand it SIGTRAP unblocked.
    Clones,
    /// `rt_sigreturn`: the trap sees the frame's mask. Reverie injects it only
    /// for an injected-syscall trap (`injected_syscall_trap`).
    Sigreturn,
}

/// The [`StepKind`] of a single-step over the injected syscall `nr`.
pub(crate) fn step_kind(nr: Sysno, swaps_mask: bool) -> StepKind {
    if swaps_mask {
        return StepKind::SwapsMask;
    }
    match nr {
        Sysno::rt_sigprocmask => StepKind::SetsMask,
        Sysno::clone | Sysno::clone3 => StepKind::Clones,
        #[cfg(target_arch = "x86_64")]
        Sysno::fork | Sysno::vfork => StepKind::Clones,
        Sysno::rt_sigreturn => StepKind::Sigreturn,
        _ => StepKind::KeepsMask,
    }
}

/// The blocked mask `rt_sigprocmask(how, set)` leaves when the mask before
/// it is `before`; `set` is `None` for a NULL set. An unknown `how` fails the
/// call (EINVAL) and leaves `before`.
pub(crate) fn mask_after_sigprocmask(before: u64, how: i32, set: Option<u64>) -> u64 {
    let Some(set) = set else {
        return before;
    };
    // SIGKILL and SIGSTOP are never blocked.
    let set = set & BLOCKABLE_SIGNAL_BITS;
    match how {
        libc::SIG_BLOCK => before | set,
        libc::SIG_UNBLOCK => before & !set,
        libc::SIG_SETMASK => set,
        _ => before,
    }
}

/// The offset from the stack pointer at an `rt_sigreturn` instruction to the
/// frame's `uc_sigmask` on x86_64: the frame starts 8 bytes below (its
/// return-address slot, `pretcode`), and `uc_sigmask` follows `uc_flags`
/// (8), `uc_link` (8), `uc_stack` (24) and `uc_mcontext` (256) in the frame's
/// `ucontext`.
#[cfg(target_arch = "x86_64")]
pub(crate) const SIGRETURN_UC_SIGMASK_OFFSET: usize = 8 + 8 + 24 + 256;

/// The offset from the stack pointer at an `rt_sigreturn` instruction to the
/// frame's `uc_sigmask` on aarch64: the stack pointer is the frame
/// (`struct rt_sigframe`), whose `siginfo` (128) precedes its `ucontext`,
/// where `uc_sigmask` follows `uc_flags` (8), `uc_link` (8) and `uc_stack`
/// (24).
#[cfg(target_arch = "aarch64")]
pub(crate) const SIGRETURN_UC_SIGMASK_OFFSET: usize = 128 + 8 + 8 + 24;

/// Whether an x86-64 instruction that begins with `bytes` raises a SIGTRAP
/// of its own: `int3` (`cc`), `int 3` (`cd 03`) or `int1` (`f1`), after any
/// run of legacy and REX prefixes, within the 15-byte limit of an
/// instruction. A prefix does not change what these instructions do, so
/// `66 cc` is an `int3` too; and the CPU ignores a REX prefix that does not
/// directly precede the opcode, so `48 48 cc` and `48 66 cc` are as well.
#[cfg(all(test, target_arch = "x86_64"))]
pub(crate) fn instruction_raises_sigtrap(bytes: &[u8]) -> bool {
    instruction_raises_sigtrap_from(|offset| bytes.get(offset).copied())
}

/// The single instruction grammar for both a slice and forced word reads.
/// Request no byte after the deciding opcode/immediate or the 15-byte limit.
#[cfg(target_arch = "x86_64")]
fn instruction_raises_sigtrap_from(mut byte_at: impl FnMut(usize) -> Option<u8>) -> bool {
    for i in 0..15 {
        let Some(byte) = byte_at(i) else {
            return false;
        };
        if matches!(
            byte,
            0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0x66 | 0x67 | 0xf0 | 0xf2 | 0xf3 | 0x40
                ..=0x4f
        ) {
            continue;
        }
        return match byte {
            0xcc | 0xf1 => true,
            0xcd if i < 14 => byte_at(i + 1) == Some(0x03),
            _ => false,
        };
    }
    false
}

/// Read aligned native-endian words only as the shared grammar needs them.
/// The caller supplies the same stopped-generation forced read on every
/// request. The word cache lasts for this call only; no read authorizes resume.
#[cfg(target_arch = "x86_64")]
pub(crate) fn instruction_raises_sigtrap_with_words(
    rip: usize,
    mut read_word: impl FnMut(usize) -> Option<u64>,
) -> bool {
    let start = rip & !7;
    let mut bytes = [0u8; 24];
    let mut len = 0;
    let skip = rip - start;

    instruction_raises_sigtrap_from(|offset| {
        let needed = skip + offset;
        while needed >= len {
            if len == bytes.len() {
                return None;
            }
            // Check only words the grammar needs: a deciding opcode at the
            // last address does not require a representable 15-byte window.
            let address = start.checked_add(len)?;
            let word = read_word(address)?;
            bytes[len..len + 8].copy_from_slice(&word.to_ne_bytes());
            len += 8;
        }
        Some(bytes[needed])
    })
}

/// Whether the aarch64 instruction that begins with `bytes` raises a SIGTRAP
/// of its own: `brk #imm` (`0xd4200000 | imm16 << 5`), which Linux reports
/// with a forced SIGTRAP as it does a single-step. Instructions are 4 bytes,
/// little-endian.
#[cfg(target_arch = "aarch64")]
pub(crate) fn instruction_raises_sigtrap(bytes: &[u8]) -> bool {
    const BRK_MASK: u32 = 0xffe0_001f;
    const BRK: u32 = 0xd420_0000;
    matches!(bytes, [a, b, c, d, ..] if u32::from_le_bytes([*a, *b, *c, *d]) & BRK_MASK == BRK)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_sigaction_has_the_kernel_layout() {
        assert_eq!(std::mem::size_of::<KernelSigaction>(), 32);
        assert_eq!(std::mem::offset_of!(KernelSigaction, flags), 8);
        assert_eq!(std::mem::offset_of!(KernelSigaction, restorer), 16);
        assert_eq!(std::mem::offset_of!(KernelSigaction, mask), 24);
    }

    #[test]
    fn procfs_disposition_reads_sigtrap_bits() {
        let status = "SigPnd:\t0\nSigBlk:\t0\nSigIgn:\t0000000000000004\nSigCgt:\t0\n";
        assert_eq!(parse_sigtrap_disposition(status), Some((false, false)));
        let status = "SigIgn:\t0000000000000010\nSigCgt:\t0000000000000000\n";
        assert_eq!(parse_sigtrap_disposition(status), Some((true, false)));
        let status = "SigIgn:\t0\nSigCgt:\t0000000180000010\n";
        assert_eq!(parse_sigtrap_disposition(status), Some((false, true)));
        assert_eq!(parse_sigtrap_disposition("SigIgn:\t0\n"), None);
    }

    #[test]
    fn step_kinds_name_every_mask_setter_and_clone() {
        assert_eq!(step_kind(Sysno::getppid, false), StepKind::KeepsMask);
        assert_eq!(step_kind(Sysno::ppoll, true), StepKind::SwapsMask);
        assert_eq!(step_kind(Sysno::rt_sigprocmask, false), StepKind::SetsMask);
        for nr in [Sysno::clone, Sysno::clone3] {
            assert_eq!(step_kind(nr, false), StepKind::Clones, "{nr}");
        }
        #[cfg(target_arch = "x86_64")]
        for nr in [Sysno::fork, Sysno::vfork] {
            assert_eq!(step_kind(nr, false), StepKind::Clones, "{nr}");
        }
        assert_eq!(step_kind(Sysno::rt_sigreturn, false), StepKind::Sigreturn);
    }

    #[test]
    fn sigprocmask_result_follows_how() {
        let before = SIGTRAP_BIT | 1;
        assert_eq!(
            mask_after_sigprocmask(before, libc::SIG_BLOCK, Some(2)),
            before | 2
        );
        assert_eq!(
            mask_after_sigprocmask(before, libc::SIG_UNBLOCK, Some(SIGTRAP_BIT)),
            1
        );
        assert_eq!(
            mask_after_sigprocmask(before, libc::SIG_SETMASK, Some(!0)),
            BLOCKABLE_SIGNAL_BITS
        );
        assert_eq!(
            mask_after_sigprocmask(before, libc::SIG_SETMASK, None),
            before
        );
        assert_eq!(mask_after_sigprocmask(before, 7, Some(0)), before);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn trap_instructions_are_found_behind_prefixes() {
        for bytes in [
            &[0xcc][..],
            &[0xf1],
            &[0xcd, 0x03],
            &[0x66, 0xcc],
            &[0xf3, 0x2e, 0x66, 0xcc],
            &[0x48, 0xcc],
            &[0x66, 0x41, 0xcd, 0x03],
            &[0x66, 0xf1, 0x90],
            &[0x48, 0x48, 0xcc],
            &[0x48, 0x66, 0xcc],
            &[0x41, 0x66, 0x48, 0xcd, 0x03],
        ] {
            assert!(instruction_raises_sigtrap(bytes), "{bytes:02x?}");
        }
        for bytes in [
            &[][..],
            &[0x90],
            &[0x0f, 0x05],
            &[0xcd, 0x80],
            &[0xcd],
            &[0x66],
            &[0x48; 3],
            &[0x66; 15],
            &[0x0f, 0xcc],
        ] {
            assert!(!instruction_raises_sigtrap(bytes), "{bytes:02x?}");
        }
        // The 15-byte limit: fourteen prefixes and an int3 still decode; the
        // int3 as a sixteenth byte does not.
        let mut long = vec![0x66; 14];
        long.push(0xcc);
        assert!(instruction_raises_sigtrap(&long));
        let mut too_long = vec![0x66; 15];
        too_long.push(0xcc);
        assert!(!instruction_raises_sigtrap(&too_long));
        let mut rex_long = vec![0x48; 14];
        rex_long.push(0xcc);
        assert!(instruction_raises_sigtrap(&rex_long));
        rex_long.insert(0, 0x48);
        assert!(!instruction_raises_sigtrap(&rex_long));
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn brk_raises_sigtrap_and_other_instructions_do_not() {
        // brk #0, brk #1, brk #0xffff, then trailing bytes after a brk.
        for word in [0xd420_0000u32, 0xd420_0020, 0xd43f_ffe0] {
            assert!(instruction_raises_sigtrap(&word.to_le_bytes()), "{word:#x}");
        }
        assert!(instruction_raises_sigtrap(&[
            0x20, 0x00, 0x20, 0xd4, 0x1f, 0x20
        ]));
        // svc #0, hlt #0, udf #0, nop, a brk with nonzero low bits (not a
        // brk encoding), and a partial word.
        for word in [
            0xd400_0001u32,
            0xd440_0000,
            0x0000_0000,
            0xd503_201f,
            0xd420_0001,
        ] {
            assert!(
                !instruction_raises_sigtrap(&word.to_le_bytes()),
                "{word:#x}"
            );
        }
        assert!(!instruction_raises_sigtrap(&[0x00, 0x00, 0x20]));
        assert!(!instruction_raises_sigtrap(&[]));
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn the_sigreturn_mask_offset_matches_the_kernel_frame() {
        // siginfo_t is 128 bytes; ucontext's uc_sigmask follows two words
        // and a stack_t.
        assert_eq!(std::mem::size_of::<libc::siginfo_t>(), 128);
        assert_eq!(std::mem::size_of::<libc::stack_t>(), 24);
        assert_eq!(SIGRETURN_UC_SIGMASK_OFFSET, 168);
    }

    #[test]
    fn only_sig_ign_is_ignored() {
        let mut action = KernelSigaction {
            handler: libc::SIG_IGN as u64,
            ..Default::default()
        };
        assert!(action.ignored());
        action.handler = libc::SIG_DFL as u64;
        assert!(!action.ignored());
        action.handler = 0x401000;
        assert!(!action.ignored());
    }

    /// A byte-backed word transport, without a second instruction grammar.
    /// Address zero models the production Addr refusal before PEEKDATA.
    #[cfg(target_arch = "x86_64")]
    fn decode_words(rip: usize, instruction: &[u8], unreadable: &[usize]) -> (bool, Vec<usize>) {
        let start = rip & !7;
        let skip = rip - start;
        let mut memory = [0x90u8; 24];
        assert!(instruction.len() <= 16);
        memory[skip..skip + instruction.len()].copy_from_slice(instruction);
        let mut reads = Vec::new();
        let result = instruction_raises_sigtrap_with_words(rip, |address| {
            reads.push(address);
            if address == 0 || unreadable.contains(&address) {
                return None;
            }
            let offset = address.checked_sub(start)?;
            let mut word = [0u8; 8];
            word.copy_from_slice(memory.get(offset..offset.checked_add(8)?)?);
            Some(u64::from_ne_bytes(word))
        });
        (result, reads)
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn word_reader_stops_at_first_deciding_opcode_in_every_alignment() {
        for alignment in 0..8 {
            let rip = 0x2000 + alignment;
            for (bytes, expected) in [
                (&[0xcc][..], true),
                (&[0xf1][..], true),
                (&[0x90][..], false),
                (&[0x0f, 0xcc][..], false),
            ] {
                let (result, reads) = decode_words(rip, bytes, &[0x2008, 0x2010]);
                assert_eq!(result, expected, "alignment={alignment} bytes={bytes:02x?}");
                assert_eq!(result, instruction_raises_sigtrap(bytes));
                assert_eq!(reads, [0x2000]);
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn word_reader_fetches_the_int3_immediate_only_when_needed() {
        for alignment in 0..8 {
            let rip = 0x2000 + alignment;
            for (bytes, expected) in [(&[0xcd, 0x03][..], true), (&[0xcd, 0x80][..], false)] {
                let (result, reads) = decode_words(rip, bytes, &[]);
                assert_eq!(result, expected, "alignment={alignment}");
                assert_eq!(result, instruction_raises_sigtrap(bytes));
                assert_eq!(
                    reads,
                    if alignment == 7 {
                        vec![0x2000, 0x2008]
                    } else {
                        vec![0x2000]
                    }
                );
            }
        }
        let (result, reads) = decode_words(0x2007, &[0xcd, 0x03], &[0x2008]);
        assert!(!result, "an unreadable split immediate is not int 3");
        assert_eq!(reads, [0x2000, 0x2008]);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn word_reader_needs_each_prefix_word_and_never_a_fourth() {
        for alignment in 0..8 {
            let rip = 0x2000 + alignment;
            let words = (alignment + 15usize).div_ceil(8);
            let expected_reads: Vec<_> = (0..words).map(|i| 0x2000 + 8 * i).collect();
            let mut int3 = vec![0x66; 14];
            int3.push(0xcc);
            let mut int_3 = vec![0x48; 13];
            int_3.extend_from_slice(&[0xcd, 0x03]);
            for (bytes, expected) in [
                (&int3[..], true),
                (&int_3[..], true),
                (&[0x66; 15][..], false),
            ] {
                let (result, reads) = decode_words(rip, bytes, &[0x2018]);
                assert_eq!(result, expected, "alignment={alignment} bytes={bytes:02x?}");
                assert_eq!(result, instruction_raises_sigtrap(bytes));
                assert_eq!(reads, expected_reads);
                assert!(reads.len() <= 3);
                if words == 3 {
                    let (result, reads) = decode_words(rip, bytes, &[0x2010]);
                    assert!(!result);
                    assert_eq!(reads, [0x2000, 0x2008, 0x2010]);
                }
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn word_reader_preserves_every_prefix_and_fifteen_byte_limit() {
        for alignment in 0..8 {
            let rip = 0x2000 + alignment;
            for prefix in [
                0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x66, 0x67, 0xf0, 0xf2, 0xf3,
            ]
            .into_iter()
            .chain(0x40..=0x4f)
            {
                for opcode in [0xcc, 0xf1] {
                    let bytes = [prefix, opcode];
                    let (result, reads) = decode_words(rip, &bytes, &[]);
                    assert!(result, "alignment={alignment} bytes={bytes:02x?}");
                    assert_eq!(result, instruction_raises_sigtrap(&bytes));
                    assert_eq!(reads.len(), if alignment == 7 { 2 } else { 1 });
                }
            }
            let mut late_int3 = vec![0x66; 15];
            late_int3.push(0xcc);
            let mut late_immediate = vec![0x48; 14];
            late_immediate.extend_from_slice(&[0xcd, 0x03]);
            for bytes in [&late_int3[..], &late_immediate[..]] {
                let (result, reads) = decode_words(rip, bytes, &[0x2018]);
                assert!(!result);
                assert_eq!(result, instruction_raises_sigtrap(bytes));
                assert_eq!(reads.len(), (alignment + 15).div_ceil(8));
            }
        }
        let mut requested = Vec::new();
        let mut bytes = vec![0x66; 14];
        bytes.extend_from_slice(&[0xcd, 0x03]);
        assert!(!instruction_raises_sigtrap_from(|offset| {
            assert!(offset < 15, "the sixteenth byte must not be requested");
            requested.push(offset);
            bytes.get(offset).copied()
        }));
        assert_eq!(requested, (0..15).collect::<Vec<_>>());
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn word_reader_rejects_missing_needed_words_in_every_alignment() {
        for alignment in 0..8 {
            let rip = 0x2000 + alignment;
            let (result, reads) = decode_words(rip, &[0xcc], &[0x2000]);
            assert!(!result);
            assert_eq!(reads, [0x2000]);

            let mut bytes = vec![0x66; 8 - alignment];
            bytes.push(0xcc);
            let (result, reads) = decode_words(rip, &bytes, &[]);
            assert!(result);
            assert_eq!(reads, [0x2000, 0x2008]);
            let (result, reads) = decode_words(rip, &bytes, &[0x2008]);
            assert!(
                !result,
                "a prefix without its unreadable opcode cannot qualify"
            );
            assert_eq!(reads, [0x2000, 0x2008]);
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn word_reader_does_not_touch_unused_failing_words() {
        for alignment in 0..8 {
            for (opcode, expected) in [(0xcc, true), (0xf1, true), (0x90, false)] {
                let mut word = [0x90u8; 8];
                word[alignment] = opcode;
                let mut count = 0;
                let result = instruction_raises_sigtrap_with_words(0x2000 + alignment, |address| {
                    assert_eq!(address, 0x2000, "an unused word must not be requested");
                    count += 1;
                    Some(u64::from_ne_bytes(word))
                });
                assert_eq!(result, expected);
                assert_eq!(count, 1, "do not pass without invoking the reader");
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn word_reader_preserves_null_and_page_boundary_behavior() {
        for rip in 0..8 {
            let (result, reads) = decode_words(rip, &[0xcc], &[]);
            assert!(
                !result,
                "the original Addr guard refuses the aligned null word"
            );
            assert_eq!(reads, [0]);
        }
        let (result, reads) = decode_words(0x2fff, &[0xcc], &[0x3000]);
        assert!(result, "unreadable unused next page does not hide int3");
        assert_eq!(reads, [0x2ff8]);
        let (result, reads) = decode_words(0x2fff, &[0xcd, 0x03], &[0x3000]);
        assert!(
            !result,
            "an unreadable necessary next page cannot supply int 3"
        );
        assert_eq!(reads, [0x2ff8, 0x3000]);
        let (result, reads) = decode_words(0x2fff, &[0xcd, 0x03], &[]);
        assert!(result);
        assert_eq!(reads, [0x2ff8, 0x3000]);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn word_reader_decodes_deciding_opcodes_at_the_top_address() {
        for start in [usize::MAX - 23, usize::MAX - 15, usize::MAX - 7] {
            for alignment in 0..8 {
                for (opcode, expected) in [(0xcc, true), (0xf1, true), (0x90, false)] {
                    let rip = start + alignment;
                    let (result, reads) = decode_words(rip, &[opcode], &[]);
                    assert_eq!(result, expected, "rip={rip:#x} opcode={opcode:#x}");
                    assert_eq!(reads, [start], "do not request an unused next word");
                }
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn word_reader_rejects_a_needed_word_beyond_the_address_space() {
        for bytes in [&[0x66][..], &[0x48], &[0xcd, 0x03]] {
            let (result, reads) = decode_words(usize::MAX, bytes, &[]);
            assert!(!result, "truncated instruction bytes={bytes:02x?}");
            assert_eq!(reads, [usize::MAX - 7], "never wrap a read to address zero");
        }
        for alignment in 0..8 {
            let (result, reads) = decode_words(usize::MAX - 7 + alignment, &[0x66; 8], &[]);
            assert!(!result);
            assert_eq!(reads, [usize::MAX - 7]);
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn word_reader_handles_full_length_traps_at_the_address_space_boundary() {
        let mut int3 = vec![0x66; 14];
        int3.push(0xcc);
        let mut int_3 = vec![0x48; 13];
        int_3.extend_from_slice(&[0xcd, 0x03]);
        for bytes in [&int3[..], &int_3[..]] {
            let (result, reads) = decode_words(usize::MAX - 14, bytes, &[]);
            assert!(result, "the final byte is representable: {bytes:02x?}");
            assert_eq!(reads, [usize::MAX - 15, usize::MAX - 7]);

            let (result, reads) = decode_words(usize::MAX - 14, bytes, &[usize::MAX - 7]);
            assert!(!result, "a required unreadable final word cannot qualify");
            assert_eq!(reads, [usize::MAX - 15, usize::MAX - 7]);

            let (result, reads) = decode_words(usize::MAX - 13, bytes, &[]);
            assert!(!result, "the final byte would overflow: {bytes:02x?}");
            assert_eq!(reads, [usize::MAX - 15, usize::MAX - 7]);
        }
    }
}
