/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! `Guest::get_regset`/`set_regset` for `NT_PRSTATUS` inside an injected
//! (rewritten-trap) syscall frame, against a real stopped child with a
//! real frame written into its stack.
//!
//! In frame mode the guest's registers live in the frame, and
//! `regs`/`set_regs` read and write them there. The raw PRSTATUS path
//! must observe and edit the same view: a read returns the frame's
//! registers (not the trap controller's), an allowed write lands in
//! the frame, and a write the frame validation refuses returns that
//! refusal. A refused write leaves an approved signal delivery
//! standing; a write that lands voids it, as `set_regs` does.
//!
//! The refusal is parity, not a new one: `set_regs` refuses a `rip`
//! change inside a frame with `ENOTSUPP` from
//! `InjectedSyscallFrame::validate_user_regs_update`
//! (`injected_syscall.rs`), and aborts the task on that error. The
//! raw path returns the same `ENOTSUPP` instead of aborting, which
//! is the raw API's errno-return contract.

#![cfg(target_arch = "x86_64")]

use std::sync::Arc;
use std::sync::atomic::Ordering;

use reverie::Error;
use reverie::Guest;
use reverie::Pid;
use reverie::Subscription;
use safeptrace::Stopped;
use tokio::sync::broadcast;
use tokio::sync::mpsc;

use super::TracedTask;
use super::TracedTaskOptions;
use crate::injected_syscall::InjectedSyscallFrame;

/// Reaps the traced child on every exit from the test.
struct Child(libc::pid_t);

impl Drop for Child {
    fn drop(&mut self) {
        if self.0 > 0 {
            // SAFETY: kill and waitpid take plain values and a local status.
            unsafe {
                libc::kill(self.0, libc::SIGKILL);
                loop {
                    let mut status = 0;
                    let actual = libc::waitpid(self.0, &mut status, libc::__WALL);
                    if actual == self.0 && (libc::WIFEXITED(status) || libc::WIFSIGNALED(status)) {
                        break;
                    }
                    if actual < 0 && *libc::__errno_location() != libc::EINTR {
                        break;
                    }
                }
            }
        }
    }
}

/// The byte image of a `user_regs_struct` as `NT_PRSTATUS` carries it.
fn prstatus_bytes(regs: &libc::user_regs_struct) -> [u8; 216] {
    let mut bytes = [0u8; 216];
    // SAFETY: `user_regs_struct` is a plain 216-byte register image on
    // x86_64; copying its bytes out is the regset wire form.
    unsafe {
        std::ptr::copy_nonoverlapping(
            regs as *const libc::user_regs_struct as *const u8,
            bytes.as_mut_ptr(),
            216,
        );
    }
    bytes
}

/// The register image a 216-byte `NT_PRSTATUS` reply carries.
fn prstatus_regs(bytes: &[u8]) -> libc::user_regs_struct {
    assert_eq!(bytes.len(), 216);
    // SAFETY: 216 bytes is exactly one x86_64 `user_regs_struct`.
    unsafe { std::ptr::read_unaligned(bytes.as_ptr() as *const libc::user_regs_struct) }
}

#[test]
fn regset_guest_frame_prstatus_uses_the_frame_view() {
    // SAFETY: the child only calls async-signal-safe functions before _exit.
    let raw = unsafe { libc::fork() };
    assert!(raw >= 0);
    if raw == 0 {
        // SAFETY: async-signal-safe calls in the forked child.
        unsafe {
            if libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) != 0 || libc::raise(libc::SIGSTOP) != 0 {
                libc::_exit(2);
            }
            libc::_exit(0);
        }
    }
    let _child = Child(raw);
    let mut status = 0;
    // SAFETY: waitpid on our own child with a local status.
    unsafe {
        assert_eq!(libc::waitpid(raw, &mut status, 0), raw);
        assert!(libc::WIFSTOPPED(status));
        assert_eq!(libc::WSTOPSIG(status), libc::SIGSTOP);
    }
    let pid = Pid::from_raw(raw);
    let stopped = Stopped::new_unchecked_on_ptracer_thread(pid).unwrap();
    let host_regs = stopped.getregs().unwrap();

    let events = Subscription::none();
    let (orphanage, _orphans) = mpsc::channel(1);
    let (daemon_kill, _) = broadcast::channel(1);
    let mut traced = TracedTask::<()>::new(
        pid,
        (),
        Arc::new(()),
        TracedTaskOptions {
            reserved_input: None,
            lifecycle_observer: None,

            trace_lifecycle_calls: false,
            command_bootstrap: false,
            events: &events,
            injected_syscall_trap: None,
            backend_stats: None,
            final_resume_signal_for_test: None,
            pre_syscall_for_test: None,
            preinit_point_for_test: None,
        },
        orphanage,
        daemon_kill,
        None,
    );
    traced.ptracer_waits.bind_stopped(&stopped);

    // A frame whose guest view differs from the trap controller's
    // registers in rbx, rsi and rip, written into the child's stack.
    let mut want = host_regs;
    want.rbx = 0xF00D;
    want.rsi = 0x1111;
    want.rax = libc::SYS_getpid as u64;
    want.orig_rax = libc::SYS_getpid as u64;
    // The frame's rip is read-only through copy_from_user_regs, so the
    // zeroed frame reports rip 0 + 2 (the replaced syscall's width).
    // SAFETY: an all-zero frame is a valid bit pattern; copy_from_user_regs
    // fills every field the guest view reads.
    let mut frame: InjectedSyscallFrame = unsafe { std::mem::zeroed() };
    frame.copy_from_user_regs(&want);
    let frame_addr = (host_regs.rsp - 1024) as usize;
    traced
        .write_injected_syscall_frame(&stopped, frame_addr, &frame)
        .unwrap();
    traced.injected_syscall_frame = Some(frame_addr);

    let run = |traced: &mut TracedTask<()>| {
        futures::executor::block_on(async {
            let guest_regs = traced.regs().await;
            assert_eq!(guest_regs.rbx, 0xF00D, "regs() reads the frame");
            assert_eq!(guest_regs.orig_rax, libc::SYS_getpid as u64);

            // A raw PRSTATUS read returns the same guest view.
            let mut img = [0u8; 216];
            let n = traced
                .get_regset(libc::NT_PRSTATUS as u32, &mut img)
                .await
                .unwrap();
            assert_eq!(n, 216);
            let seen = prstatus_regs(&img);
            assert_eq!(seen.rbx, 0xF00D, "raw PRSTATUS must read the frame");
            assert_eq!(seen.rip, guest_regs.rip);
            assert_eq!(seen.orig_rax, guest_regs.orig_rax);

            // An approved delivery stands across refused writes, which
            // left the thread as the approval's checks read it, and a
            // write that lands voids it (`SignalApproval::voided`).
            traced.signal_approval = Some(super::SignalApproval {
                signal: super::Signal::SIGUSR1.into(),
                voided: false,
            });
            let voided = |traced: &TracedTask<()>| traced.signal_approval.unwrap().voided;

            // A rip change is refused, as set_regs refuses it, and
            // the frame is unchanged.
            let mut bad = seen;
            bad.rip += 8;
            let refused = traced
                .set_regset(libc::NT_PRSTATUS as u32, &prstatus_bytes(&bad))
                .await;
            assert!(
                matches!(refused, Err(Error::Errno(reverie::Errno::ENOTSUPP))),
                "rip change in frame must return ENOTSUPP, got {refused:?}"
            );
            assert_eq!(traced.regs().await.rip, guest_regs.rip);
            assert!(
                !voided(&*traced),
                "a refused write must not void the approval"
            );

            // A write of a length the kernel refuses is refused too.
            let short_write = traced.set_regset(libc::NT_PRSTATUS as u32, &[0u8; 7]).await;
            assert!(
                matches!(short_write, Err(Error::Errno(reverie::Errno::EINVAL))),
                "non-multiple length write must return EINVAL, got {short_write:?}"
            );
            assert!(
                !voided(&*traced),
                "a refused write must not void the approval"
            );

            // An allowed write lands in the frame.
            let mut edit = seen;
            edit.rsi = 0x2222;
            let wrote = traced
                .set_regset(libc::NT_PRSTATUS as u32, &prstatus_bytes(&edit))
                .await
                .unwrap();
            assert_eq!(wrote, 216);
            assert_eq!(traced.regs().await.rsi, 0x2222);
            assert!(
                voided(&*traced),
                "a write that lands must void the approval"
            );
            let back = traced
                .read_injected_syscall_frame(&stopped, frame_addr)
                .unwrap();
            assert_eq!(back.raw_args()[1], 0x2222, "the frame holds the edit");

            // Kernel length rules still apply in frame mode.
            let mut short = [0u8; 7];
            let bad_len = traced
                .get_regset(libc::NT_PRSTATUS as u32, &mut short)
                .await;
            assert!(
                matches!(bad_len, Err(Error::Errno(reverie::Errno::EINVAL))),
                "non-multiple length must return EINVAL, got {bad_len:?}"
            );

            // Outside a frame the kernel writes the registers. Its
            // length refusal changes nothing and voids nothing. A write
            // it fails part way, at a selector it refuses after the
            // registers ahead of it were applied (`genregs_set`), took
            // effect, and voids the approval.
            traced.injected_syscall_frame = None;
            traced.signal_approval = Some(super::SignalApproval {
                signal: super::Signal::SIGUSR1.into(),
                voided: false,
            });
            let short_direct = traced.set_regset(libc::NT_PRSTATUS as u32, &[0u8; 7]).await;
            assert!(
                matches!(short_direct, Err(Error::Errno(reverie::Errno::EINVAL))),
                "non-multiple length direct write must return EINVAL, got {short_direct:?}"
            );
            assert!(
                !voided(&*traced),
                "a refused write must not void the approval"
            );
            let mut partial = traced.regs().await;
            partial.r15 ^= 0x5a5a;
            partial.cs = 0x1234;
            let failed = traced
                .set_regset(libc::NT_PRSTATUS as u32, &prstatus_bytes(&partial))
                .await;
            assert!(
                matches!(failed, Err(Error::Errno(reverie::Errno::EIO))),
                "an invalid cs selector must return EIO, got {failed:?}"
            );
            assert_eq!(
                traced.regs().await.r15,
                partial.r15,
                "the kernel applied r15 ahead of the refused cs"
            );
            assert!(
                voided(&*traced),
                "a write that took effect in part must void the approval"
            );

            // A write that arms TF and then fails at ss, which follows
            // eflags in `user_regs_struct`, left TF armed in the kernel.
            // It took effect, so it marks the Tool step as a write that
            // lands does (`note_tool_step_write`); unmarked, the step's
            // trap would be resumed past as the guest's own.
            let tool_step_pending =
                |traced: &TracedTask<()>| traced.tool_step_pending.load(Ordering::Relaxed);
            let mut armed = traced.regs().await;
            assert!(!super::regs_step_armed(&armed), "TF starts clear");
            assert!(!tool_step_pending(&*traced), "no Tool step starts pending");
            armed.eflags |= 0x100;
            armed.ss = 0x1234;
            let failed_at_ss = traced
                .set_regset(libc::NT_PRSTATUS as u32, &prstatus_bytes(&armed))
                .await;
            assert!(
                matches!(failed_at_ss, Err(Error::Errno(reverie::Errno::EIO))),
                "an invalid ss selector must return EIO, got {failed_at_ss:?}"
            );
            assert!(
                super::regs_step_armed(&traced.regs().await),
                "the kernel applied TF ahead of the refused ss"
            );
            assert!(
                tool_step_pending(&*traced),
                "a write that armed TF before it failed must mark the Tool step"
            );
        })
    };
    run(&mut traced);
}
