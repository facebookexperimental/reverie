/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Shared Linux signal machinery for Reverie backends.
//!
//! The frame builder in `frame` (x86_64 only) was lifted from LinuxEmu so
//! that every backend constructs and restores the same Linux signal frames. The
//! architecture-independent restart mapping in [`restart`] is available on
//! every Linux target; frame construction is Linux x86-64 only.

#![deny(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod altstack;

#[cfg(all(feature = "frame", target_os = "linux", target_arch = "x86_64"))]
pub mod frame;

pub mod restart;

#[cfg(all(feature = "frame", target_os = "linux", target_arch = "x86_64"))]
#[expect(
    unsafe_code,
    reason = "the crate's unsafe operations live only in this module, each behind a safe API whose soundness the module argues"
)]
mod r#unsafe;

/// Size in bytes of Linux's `siginfo_t` userspace ABI representation.
pub const SIGNAL_INFO_SIZE: usize = 128;
