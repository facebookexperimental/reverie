/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! New unsafe operations, each behind a safe API. Older sites still live
//! beside the code that uses them, and the unsafe census holds their
//! count where it is.

/// Guest test helpers for the alternate-stack delivery case. These run
/// in a test guest, where the "guest" is this crate's own fixture.
#[doc(hidden)]
pub mod guest_altstack {
    /// One `sigaltstack` call with owned buffers: its result, negative
    /// errno included, and the old-stack image it wrote.
    pub fn sigaltstack(requested: Option<[u8; 24]>) -> (i64, [u8; 24]) {
        let mut old = [0xff_u8; 24];
        // SAFETY: both pointers name live owned buffers of exactly the
        // kernel stack_t size, or are null where the call allows it.
        let result = unsafe {
            libc::syscall(
                libc::SYS_sigaltstack,
                requested
                    .as_ref()
                    .map_or(core::ptr::null(), |bytes| bytes.as_ptr()),
                old.as_mut_ptr(),
            )
        };
        let result = if result == 0 {
            0
        } else {
            -i64::from(std::io::Error::last_os_error().raw_os_error().unwrap())
        };
        (result, old)
    }

    /// A zeroed sigaction, and one marked getppid delivery call.
    pub fn default_action() -> libc::sigaction {
        // SAFETY: an all-zero sigaction is SIG_DFL with no flags or mask.
        unsafe { core::mem::zeroed() }
    }

    /// The delivery marker call the counter tool watches for.
    pub fn deliver(marker: usize) -> i64 {
        // SAFETY: getppid takes no memory operands; the marker rides in
        // a register the Tool reads.
        unsafe { libc::syscall(libc::SYS_getppid, marker) }
    }
}
