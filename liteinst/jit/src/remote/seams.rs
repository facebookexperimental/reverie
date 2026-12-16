/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The remote engine's kill-capable test seams (test seams only): the
//! tracer's own signals to its traced child, moved here from
//! `remote.rs` by pure code motion so that the engine's module holds
//! no kill call (only the owned child and the O1 oracle, o1.rs, kill
//! and reap, outside these seams; the source guard, `crate::source_guard`,
//! checks it). Each function is the call that stood at its seam sites,
//! unchanged; it returns the errno of a failed call, read right after
//! it, and the caller names the refusal as before.

use crate::tracee::Errno;

/// The calling thread's errno now, as `remote_err` reads it.
fn last_errno() -> Errno {
    Errno(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
}

/// `kill(pid, sig)` to this tracer's own traced child: the arrival
/// seam (`filter_arrival_stops`) and the pre-step seams
/// (`step_redirected_syscall`, `step_original`,
/// `step_syscall_or_interrupt`).
pub(super) fn send_signal(pid: i32, sig: i32) -> Result<(), Errno> {
    // SAFETY: signalling this tracer's own traced child (each caller
    // passes that child's pid).
    if unsafe { libc::kill(pid, sig) } != 0 {
        return Err(last_errno());
    }
    Ok(())
}

/// `tkill(tid, sig)` to this tracer's own traced (single-threaded)
/// child: the enter-stop seam (`enter_stop_signal`).
pub(super) fn send_thread_signal(tid: i32, sig: i32) -> Result<(), Errno> {
    // SAFETY: tkill to this tracer's own traced (single-threaded) child.
    let rc = unsafe { libc::syscall(libc::SYS_tkill, tid, sig) };
    if rc != 0 {
        return Err(last_errno());
    }
    Ok(())
}
