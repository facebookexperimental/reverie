/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Unsafe operations behind functions that are safe to call.

use std::io;

/// A handler of a host signal that takes a thread back from its guest.
#[derive(Clone, Copy)]
pub struct Handler(extern "C" fn(libc::c_int));

impl Handler {
    /// # Safety
    ///
    /// The kernel may call `function` on any thread, between any two of its
    /// instructions. So `function` may only do what is async-signal-safe.
    pub const unsafe fn new(function: extern "C" fn(libc::c_int)) -> Self {
        Self(function)
    }

    /// What the signal calls.
    pub fn function(self) -> extern "C" fn(libc::c_int) {
        self.0
    }
}

/// Makes `handler` the action of `signal`, with these `sigaction` flags.
/// Returns the address the kernel was given.
pub(crate) fn set_handler(
    signal: libc::c_int,
    handler: Handler,
    flags: libc::c_int,
) -> io::Result<usize> {
    let address = handler.function() as *const () as usize;
    // SAFETY: the action is initialized before the call reads it. The kernel
    // calls a handler that was installed without SA_SIGINFO with the signal's
    // number, and a [`Handler`] may be called at any point.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = address;
        action.sa_flags = flags & !libc::SA_SIGINFO;
        if libc::sigaction(signal, &action, std::ptr::null_mut()) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(address)
}

/// What the kernel calls for `signal` now (`sa_sigaction`).
pub(crate) fn current_handler(signal: libc::c_int) -> io::Result<usize> {
    // SAFETY: a null new action only reads the current one.
    unsafe {
        let mut current: libc::sigaction = std::mem::zeroed();
        if libc::sigaction(signal, std::ptr::null(), &mut current) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(current.sa_sigaction)
    }
}
