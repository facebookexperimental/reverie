/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Signals a guest receives: the frame a handler starts on, the way back from
//! it, and the faults that raise them.
//!
//! LinuxEmu selects each signal and knows what the guest wants done with it.
//! The frame is the kernel's own layout, and it holds the extended state
//! exactly as the kernel saved it when the guest stopped, so a handler that
//! looks finds what it would find natively.

use reverie_linuxemu::executor::PendingSignal;
use reverie_linuxemu::executor::PendingSignalDomain;
use reverie_linuxemu::executor::SignalDisposition;
use reverie_signal::frame::KernelSigaction;
use reverie_signal::frame::LEGACY_FPSTATE_SIZE;
use reverie_signal::frame::RT_SIGFRAME_SIZE;
use reverie_signal::frame::RT_SIGRETURN_SIZE;
use reverie_signal::frame::RtSigframe;
use reverie_signal::frame::SA_RESTORER;
use reverie_signal::frame::SIGNAL_UCONTEXT_FLAGS;
use reverie_signal::frame::Sigcontext;
use reverie_signal::frame::SignalFrameLayout;
use reverie_signal::frame::Ucontext;
use reverie_window_core::cpu::CODE_SELECTOR;
use reverie_window_core::cpu::STACK_SELECTOR;
use reverie_window_core::trap::Fault;

use crate::Error;
use crate::Result;
use crate::process::Process;

/// The vector of a page fault.
const PAGE_FAULT: u64 = 14;
/// `si_code` of a page fault where nothing is mapped.
const SEGV_MAPERR: i32 = 1;
/// `si_code` of a page fault that the mapping's access doesn't allow.
const SEGV_ACCERR: i32 = 2;
/// Where `siginfo` and `ucontext` lie in a signal frame.
const SIGINFO_OFFSET: u64 = 312;
const UCONTEXT_OFFSET: u64 = 8;
/// The trap, direction and resume flags, which a handler starts without.
const HANDLER_CLEARS: u64 = 1 << 8 | 1 << 10 | 1 << 16;

impl Process {
    /// Delivers every signal the guest can take now, each on top of the last,
    /// as Linux does on the way back to a program. A signal that ends the
    /// process leaves its exit pending.
    pub(crate) fn deliver_signals(&mut self) -> Result<()> {
        let mut delivered = false;
        while !self.executor.has_pending_exit() {
            let Some(pending) = self
                .executor
                .take_pending_signal_for_delivery()
                .map_err(|errno| reverie_linuxemu::Error::Reverie(errno.into()))?
            else {
                break;
            };
            delivered |= self.deliver(pending)?;
        }
        if !delivered {
            self.executor.restore_saved_signal_mask();
        }
        Ok(())
    }

    /// Raises the signal of a fault, and then delivers every other signal the
    /// guest can take. A fault that makes the stack grow raises none.
    pub(crate) fn raise(&mut self, fault: Fault) -> Result<()> {
        let Sigcontext {
            trapno, err, cr2, ..
        } = self.cpu.registers;
        let page_fault = trapno == PAGE_FAULT;
        if page_fault && self.executor.grow_stack(&self.memory, fault.address)? {
            return Ok(());
        }
        let code = if page_fault && fault.signal == libc::SIGSEGV {
            // Here every address the guest hasn't mapped is mapped with no
            // access, so the host can't tell the two causes apart. To Linux a
            // guard page isn't mapped.
            let memory = &self.memory;
            let guard = memory
                .user_range_to_guest(fault.address, 1)
                .is_some_and(|page| memory.is_guard_page(page));
            let mapped = !memory
                .user_mapping_runs_in(fault.address, 1)
                .runs
                .is_empty();
            if mapped && !guard {
                SEGV_ACCERR
            } else {
                SEGV_MAPERR
            }
        } else {
            fault.code
        };
        self.executor
            .record_user_trap(trapno, err, page_fault.then_some(cr2));
        self.executor.prepare_captured_trap(fault.signal);
        let event = self
            .executor
            .trap_signal_event(fault.signal, code, fault.address);
        self.deliver(PendingSignal {
            event,
            domain: PendingSignalDomain::Thread,
        })?;
        self.deliver_signals()
    }

    /// Does what the guest wants done with one signal. Returns whether the
    /// guest goes on in a handler.
    fn deliver(&mut self, pending: PendingSignal) -> Result<bool> {
        let signal = pending.event.signal();
        match self.executor.signal_disposition(signal) {
            SignalDisposition::Ignore => return Ok(false),
            SignalDisposition::Terminate => {
                self.executor.force_signal_exit(signal);
                return Ok(false);
            }
            SignalDisposition::Stop => {
                return Err(Error::Unsupported(format!(
                    "stopping a process with signal {signal}"
                )));
            }
            SignalDisposition::Handled => {}
        }
        let handled = match self.frame_of(signal) {
            Some((action, layout)) => {
                self.executor
                    .grow_stack(&self.memory, layout.frame_address)?;
                self.enter_handler(pending, action, layout).is_some()
            }
            None => false,
        };
        if !handled {
            // As on Linux, a handler that can't get its frame ends the
            // process.
            self.executor.force_frame_failure_exit();
        }
        Ok(handled)
    }

    /// What the guest wants done with a signal it handles, and where the frame
    /// for its handler goes. There is none for a handler that couldn't return,
    /// or where the handler's stack has no room.
    fn frame_of(&self, signal: i32) -> Option<(KernelSigaction, SignalFrameLayout)> {
        let action = self.executor.signal_action(signal);
        if action.flags & SA_RESTORER == 0 {
            return None;
        }
        let (stack_top, lower_bound, red_zone) = self
            .executor
            .signal_stack_top(action, self.cpu.registers.rsp)
            .ok()?;
        let length = self.cpu.extended.bytes().len();
        let layout = SignalFrameLayout::below_with_reservation(stack_top, red_zone, length).ok()?;
        lower_bound
            .is_none_or(|bound| layout.fits_above(bound))
            .then_some((action, layout))
    }

    /// Builds the signal's frame and points the guest at its handler, or
    /// changes no register if the frame can't be built.
    fn enter_handler(
        &mut self,
        pending: PendingSignal,
        action: KernelSigaction,
        layout: SignalFrameLayout,
    ) -> Option<()> {
        let signal = pending.event.signal();
        let interrupted = self.cpu.registers;
        let image = self.cpu.extended.bytes();
        let saved_mask = self.executor.frame_signal_mask();
        let trap = self.executor.signal_trap_fields();
        let frame = RtSigframe {
            pretcode: action.restorer,
            ucontext: Ucontext {
                flags: SIGNAL_UCONTEXT_FLAGS,
                link: 0,
                stack: self.executor.signal_altstack(),
                mcontext: Sigcontext {
                    cs: CODE_SELECTOR,
                    ss: STACK_SELECTOR,
                    err: trap.error_code,
                    trapno: trap.trapno,
                    oldmask: u64::from_le_bytes(saved_mask.to_bytes()),
                    cr2: trap.cr2,
                    fpstate: layout.xsave_address,
                    ..interrupted
                },
                sigmask: saved_mask,
            },
            siginfo: pending.event.siginfo(),
        };
        let user = self.memory.user();
        user.copy_to_user(layout.frame_address, &frame.encode())
            .ok()?;
        user.copy_to_user(layout.xsave_address, image).ok()?;
        let registers = &mut self.cpu.registers;
        registers.rax = 0;
        registers.rdi = signal as u64;
        registers.rsi = layout.frame_address + SIGINFO_OFFSET;
        registers.rdx = layout.frame_address + UCONTEXT_OFFSET;
        registers.rip = action.handler;
        registers.rsp = layout.frame_address;
        registers.rflags &= !HANDLER_CLEARS;
        self.cpu.extended.clear();
        self.executor.enter_signal_handler(pending, action);
        Some(())
    }

    /// `rt_sigreturn`: the guest goes on from the state its handler's frame
    /// holds. A frame that holds none ends the process.
    pub(crate) fn return_from_handler(&mut self) {
        if self.restore_frame().is_none() {
            self.executor.force_frame_failure_exit();
        }
    }

    fn restore_frame(&mut self) -> Option<()> {
        let stack_pointer = self.cpu.registers.rsp;
        let user = self.memory.user();
        let mut bytes = [0; RT_SIGFRAME_SIZE];
        user.read(
            stack_pointer.checked_sub(UCONTEXT_OFFSET)?,
            &mut bytes[..RT_SIGRETURN_SIZE],
        )
        .ok()?;
        let Ucontext {
            stack,
            mcontext,
            sigmask,
            ..
        } = RtSigframe::decode(bytes).ucontext;
        if mcontext.cs != CODE_SELECTOR || mcontext.ss != STACK_SELECTOR {
            return None;
        }
        if mcontext.fpstate == 0 {
            self.cpu.extended.clear();
        } else {
            let restored = self.cpu.extended.restore(|offset, destination| {
                debug_assert!(offset == 0 || offset == LEGACY_FPSTATE_SIZE as u64);
                mcontext
                    .fpstate
                    .checked_add(offset)
                    .is_some_and(|address| user.read(address, destination).is_ok())
            });
            if !restored {
                return None;
            }
        }
        self.executor
            .restore_signal_thread_state(sigmask, stack, stack_pointer);
        self.cpu.registers = mcontext;
        Some(())
    }
}
