/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The host signal that pushes one guest task out of whatever it's doing.
//!
//! `SIGURG` is the signal the KVM runner already uses for this, and nothing
//! else in a runner process has a use for it. Its handler is the one in
//! [`super::trap`]: in guest code the signal stops the guest like a fault
//! does, and in host code the handler does nothing, which is still enough to
//! end a blocked host call with `EINTR` because the action doesn't ask the
//! kernel to restart one.

fn mask(how: i32) {
    // SAFETY: the set is initialized before libc reads it.
    unsafe {
        let mut push: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut push);
        libc::sigaddset(&mut push, libc::SIGURG);
        libc::pthread_sigmask(how, &push, std::ptr::null_mut());
    }
}

/// Blocks the push signal on this thread, so a check for one can't be raced
/// by the signal arriving between the check and the entry into a guest. The
/// guest's own frame carries a mask without it, so a push sent meanwhile
/// stays pending and stops the guest as soon as it starts.
pub(crate) fn block() {
    mask(libc::SIG_BLOCK);
}

/// Lets the push signal arrive on this thread again, which is where a guest
/// task spends its life outside the entry check above.
pub(crate) fn unblock() {
    mask(libc::SIG_UNBLOCK);
}

/// The calling thread's kernel thread id.
pub fn host_tid() -> i32 {
    // SAFETY: gettid takes no arguments and only names the calling thread.
    unsafe { libc::syscall(libc::SYS_gettid) as i32 }
}

/// Sends the push signal to `host_tid`, a thread of this process.
///
/// The caller holds whatever registration keeps that thread from ending and
/// having its id reused while this runs, so the signal can't name a thread
/// that isn't the guest task it was aimed at.
pub fn push(host_tid: i32) {
    // SAFETY: tgkill names a thread of this process by numbers alone. A
    // thread that has just ended answers ESRCH, and there's nobody left to
    // push in that case.
    unsafe {
        libc::syscall(libc::SYS_tgkill, libc::getpid(), host_tid, libc::SIGURG);
    }
}
