/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The owned child (internal and unstable): the crate's only kill and
//! reap of a traced child outside the test seams and the O1 oracle
//! (o1.rs).
//!
//! `OwnedChild` holds a child process this crate spawned and
//! traces. How it ends is one decision, `cleanup`, over the custody
//! state the checked seam keeps (`remote::checked`): kill and reap, a
//! kill by pidfd with no wait, or a release with neither. The remote
//! engine's custody (`remote::Custody`) holds one only for a child the
//! engine spawned itself. An attached tracee has none, so nothing can
//! kill it, and its caller owns the process.
//!
//! Kernel floor: the pidfd is opened with `pidfd_open` (Linux 5.3) and
//! signalled with `pidfd_send_signal` (Linux 5.1), both inside the
//! suite's existing Linux 5.4 floor.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;

use crate::remote::checked::SeamState;
use crate::tracee::{Errno, PtraceTracee, Tracee};

#[cfg(feature = "test-seams")]
std::thread_local! {
    /// Test seam (H3k): the wait status the last [`OwnedChild`]
    /// killed and reaped on this thread, with its pid, so a test spawn
    /// can name a setup failure from the status the child's owner
    /// collected (`remote::RemoteExecutable::spawn_bytes_with_args_for_test`).
    pub(crate) static LAST_REAP: core::cell::Cell<Option<(i32, i32)>> =
        const { core::cell::Cell::new(None) };
}

/// How an owned child ends (W1 K1').
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Cleanup {
    /// The child is our unreaped child, so its pid is ours: kill it
    /// with `PTRACE_KILL` and reap it, never `Child::wait` after.
    KillReap,
    /// The child is reaped (by the engine's own wait) or the kernel said
    /// this process has no such waitable child (ECHILD): its pid may be
    /// reused, so nothing is sent and nothing is waited for.
    ReleaseWithoutReap,
    /// A wait's outcome was lost: the child may be running. Kill it
    /// through the pidfd opened at spawn, which can never name another
    /// process, and wait for nothing.
    KillByPidfd,
}

/// The one decision over the custody state (W1 K1').
pub(crate) fn cleanup(state: SeamState) -> Cleanup {
    match state {
        // Our unreaped child: a kill or wait on its pid reaches it.
        SeamState::Live | SeamState::Gone | SeamState::Quarantined => Cleanup::KillReap,
        // Reaped, or no waitable child: the pid may already be reused.
        SeamState::Reaped | SeamState::Retired => Cleanup::ReleaseWithoutReap,
        // Running is possible, the wait outcome is unknown: the pidfd
        // reaches exactly our child or fails with ESRCH once it is gone.
        SeamState::WaitUnknown => Cleanup::KillByPidfd,
    }
}

/// A child this crate spawned and traces, ended on every path
/// (success, refusal, fault or substrate error), so no early return can
/// leak a process.
pub(crate) struct OwnedChild {
    child: std::process::Child,
    /// The child as `ptrace(2)` reaches it (the same pid).
    ptrace: PtraceTracee,
    /// A pidfd for the child, opened at spawn while it was certainly our
    /// unreaped child, so it can never refer to a recycled process.
    pidfd: OwnedFd,
}

impl OwnedChild {
    /// Custody of `child`, which the calling thread traces (or will,
    /// once the child stops for its tracer). Opens the child's pidfd
    /// first. If that fails, the just-spawned child (still our unreaped
    /// child, so its pid is ours) is killed and reaped here and the
    /// errno is returned: without the pidfd a later lost-wait cleanup
    /// would have no kill that is safe against pid reuse.
    pub(crate) fn new(child: std::process::Child) -> Result<OwnedChild, Errno> {
        let pid = child.id() as i32;
        // SAFETY: pidfd_open on this process's own unreaped child, with
        // no flags; the result is a new file descriptor or -1.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        if fd < 0 {
            let errno = Errno(std::io::Error::last_os_error().raw_os_error().unwrap_or(0));
            // SAFETY: SIGKILL to this process's own unreaped child.
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
            reap(pid);
            drop(child);
            return Err(errno);
        }
        // SAFETY: `fd` is a new descriptor owned by nothing else.
        let pidfd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        Ok(OwnedChild {
            ptrace: PtraceTracee::new(pid),
            child,
            pidfd,
        })
    }

    /// Spawn an executable ELF binary under `PTRACE_TRACEME` so the kernel
    /// stops it at its entry point before any guest instruction runs, with
    /// piped stdout/stderr and a pidfd opened immediately.
    pub(crate) fn spawn_traced_elf(
        prog: &std::path::Path,
        args: &[&str],
    ) -> Result<OwnedChild, Errno> {
        let mut cmd = std::process::Command::new(prog);
        cmd.args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        // SAFETY: the closure executes only async-signal-safe `ptrace(PTRACE_TRACEME)`.
        unsafe {
            cmd.pre_exec(|| {
                let r = libc::ptrace(
                    libc::PTRACE_TRACEME,
                    0,
                    core::ptr::null_mut::<u8>(),
                    core::ptr::null_mut::<u8>(),
                );
                if r != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = cmd
            .spawn()
            .map_err(|e| Errno(e.raw_os_error().unwrap_or(0)))?;
        OwnedChild::new(child)
    }

    /// The child's pid.
    pub(crate) fn pid(&self) -> i32 {
        self.ptrace.pid()
    }

    /// The child's stdout, if it was piped (the spawn handshake reads
    /// its setup report there).
    pub(crate) fn stdout(&mut self) -> Option<&mut std::process::ChildStdout> {
        self.child.stdout.as_mut()
    }

    /// Take the child's piped stdout and stderr handles for concurrent draining.
    pub(crate) fn take_output_pipes(
        &mut self,
    ) -> (
        Option<std::process::ChildStdout>,
        Option<std::process::ChildStderr>,
    ) {
        (self.child.stdout.take(), self.child.stderr.take())
    }

    /// Give up a child that already ended and that a wait the engine
    /// made has already reaped (`WIFEXITED` or `WIFSIGNALED`).
    pub(crate) fn release_reaped(self) {
        self.release_without_reap();
    }

    /// End the child as `how` decides (the custody's drop calls this
    /// with `cleanup(state)`).
    pub(crate) fn finish(self, how: Cleanup) {
        match how {
            Cleanup::KillReap => drop(self),
            Cleanup::ReleaseWithoutReap => self.release_without_reap(),
            Cleanup::KillByPidfd => {
                // SAFETY: SIGKILL through the pidfd opened at spawn for
                // this child; it reaches no other process.
                unsafe {
                    libc::syscall(
                        libc::SYS_pidfd_send_signal,
                        self.pidfd.as_raw_fd(),
                        libc::SIGKILL,
                        core::ptr::null::<libc::siginfo_t>(),
                        0,
                    );
                }
                self.release_without_reap();
            }
        }
    }

    /// The ONE way an owned child ends without kill and reap (the one
    /// unchecked exit): its `Child` handle and pidfd are dropped (pipes and
    /// descriptor close) with no signal and no wait, because the pid may
    /// already be reused. Callers: `release_reaped` (reaped by the
    /// engine) and `finish` (`ReleaseWithoutReap`, `KillByPidfd`).
    fn release_without_reap(self) {
        let this = core::mem::ManuallyDrop::new(self);
        // SAFETY: `this` is never dropped, so `child` and `pidfd` are
        // each moved out of it exactly once; `ptrace` is a `Copy` pid
        // that owns nothing.
        let (child, pidfd) =
            unsafe { (core::ptr::read(&this.child), core::ptr::read(&this.pidfd)) };
        drop(child);
        drop(pidfd);
    }

    /// `PTRACE_KILL`, then reap with `waitpid(pid, .., __WALL)`, retried
    /// on EINTR. `Child::wait` is NEVER called after: std's `Child` does
    /// not know the raw reap, and a second wait could reach a reused
    /// pid. Every other result is ignored, as a teardown cannot act on
    /// it. Only `drop` calls it, so it runs once.
    fn kill_reap(&mut self) {
        let pid = self.ptrace.pid();
        // SAFETY: PTRACE_KILL on this crate's own traced child; the
        // request takes no address or data operand.
        unsafe {
            libc::ptrace(
                libc::PTRACE_KILL,
                pid,
                core::ptr::null_mut::<u8>(),
                core::ptr::null_mut::<u8>(),
            );
        }
        let _status = reap(pid);
        #[cfg(feature = "test-seams")]
        LAST_REAP.with(|c| c.set(Some((pid, _status))));
    }
}

/// One reap of this process's own child `pid`, retried on EINTR;
/// returns the wait status (0 if the wait failed, for example ECHILD).
fn reap(pid: i32) -> i32 {
    loop {
        let mut status: i32 = 0;
        // SAFETY: reaping this process's own child.
        let r = unsafe { libc::waitpid(pid, &mut status, libc::__WALL) };
        if r >= 0 {
            return status;
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            return 0;
        }
    }
}

impl Drop for OwnedChild {
    /// Kill and reap: reached from `finish`'s `KillReap` arm, which drops
    /// the child. It is also the default for an `OwnedChild` dropped
    /// directly, though none is today: `spawn` moves each new child
    /// straight into its custody.
    fn drop(&mut self) {
        self.kill_reap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #12m: the cleanup decision covers every custody state (W1
    /// K1'): live-like states kill and reap; reaped and retired release
    /// with no signal and no wait; a lost wait outcome kills by pidfd.
    #[test]
    fn cleanup_decision_covers_every_state() {
        let table = [
            (SeamState::Live, Cleanup::KillReap),
            (SeamState::Gone, Cleanup::KillReap),
            (SeamState::Quarantined, Cleanup::KillReap),
            (SeamState::Reaped, Cleanup::ReleaseWithoutReap),
            (SeamState::Retired, Cleanup::ReleaseWithoutReap),
            (SeamState::WaitUnknown, Cleanup::KillByPidfd),
        ];
        for (state, want) in table {
            assert_eq!(
                cleanup(state),
                want,
                "ASSERT[#12m:decision] cleanup({state:?}) must be {want:?}"
            );
        }
    }
}
