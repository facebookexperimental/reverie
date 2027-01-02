/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Runs Linux guests in the calling process.
//!
//! There is no virtual machine, no tracer and no second process. A guest's
//! instructions run in this process, at the guest's own addresses, and its
//! system calls come back here before the host kernel sees them
//! ([`reverie_window_core`]). LinuxEmu then answers the call, and the guest
//! goes on.
//!
//! Each guest process has a memory of its own and a host thread of its own
//! ([`process`]). They share the one range of addresses, so one guest process
//! runs at a time, and a process that waits in a system call lets the others
//! run.
//!
//! This is a prototype. It doesn't confine its guests: they run with the
//! host process's own rights to memory, and a guest that jumps into host code
//! gets there. It runs programs that are trusted to be what they say, such as
//! a compiler.

#![cfg(all(target_arch = "x86_64", target_os = "linux"))]
#![forbid(unsafe_code)]

mod links;
pub mod process;
mod signal;

pub use reverie_window_core::Error;
pub use reverie_window_core::Result;
