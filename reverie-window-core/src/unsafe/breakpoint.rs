/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! A stop before one instruction of a guest.
//!
//! The processor has registers for breakpoints, and the kernel lets a thread
//! set one for itself as a perf event. Such an event can send `SIGTRAP` to the
//! thread at once, with the state from before the instruction. So nothing in
//! the guest's code changes, and nobody else has to watch this thread.

use std::os::fd::FromRawFd;
use std::os::fd::OwnedFd;

use perf_event_open_sys::bindings::HW_BREAKPOINT_X;
use perf_event_open_sys::bindings::PERF_FLAG_FD_CLOEXEC;
use perf_event_open_sys::bindings::PERF_TYPE_BREAKPOINT;
use perf_event_open_sys::bindings::perf_event_attr;

use crate::Error;
use crate::Result;

/// The `si_code` of a [`Breakpoint`]'s `SIGTRAP`.
pub(super) const TRAP_PERF: i32 = 6;

/// Stops the calling thread before the instruction at an address, every time
/// it gets there, until this is dropped.
pub(super) struct Breakpoint(#[expect(dead_code, reason = "it is there as long as this")] OwnedFd);

impl Breakpoint {
    pub(super) fn at(address: u64) -> Result<Self> {
        let mut event = perf_event_attr {
            type_: PERF_TYPE_BREAKPOINT,
            size: size_of::<perf_event_attr>() as u32,
            bp_type: HW_BREAKPOINT_X,
            ..Default::default()
        };
        event.__bindgen_anon_1.sample_period = 1;
        event.__bindgen_anon_3.bp_addr = address;
        event.__bindgen_anon_4.bp_len = size_of::<libc::c_long>() as u64;
        event.set_exclude_kernel(1);
        event.set_exclude_hv(1);
        event.set_sigtrap(1);
        // The kernel wants this of every event with that signal.
        event.set_remove_on_exec(1);
        // SAFETY: the call only reads the event. What it returns belongs to
        // nobody else.
        unsafe {
            let event = libc::syscall(
                libc::SYS_perf_event_open,
                &event,
                0,
                -1,
                -1,
                PERF_FLAG_FD_CLOEXEC,
            );
            if event < 0 {
                return Err(Error::last("setting a breakpoint for a guest"));
            }
            Ok(Self(OwnedFd::from_raw_fd(event as i32)))
        }
    }
}
