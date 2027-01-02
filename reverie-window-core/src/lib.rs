/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Runs a guest's instructions in the calling process.
//!
//! A guest's pages are mapped at the guest's own addresses in a range this
//! process keeps free for them ([`window`]), and its instructions run there
//! directly. A system call made from that range never reaches the host kernel:
//! a filter on the instruction pointer turns it into a signal, and the signal
//! handler returns to the host code that entered the guest ([`trap`]). The
//! caller answers the call, and the guest goes on from a processor state
//! ([`cpu`]) that the kernel restores whole.
//!
//! What the calls do, which guests there are and who starts them is the
//! caller's. `reverie-window` is such a caller. reverie-kvm's run loops are
//! another: they use this crate as the processor of their guests
//! ([`processor`]), in place of a virtual machine.
//!
//! This doesn't confine its guests: they run with the host process's own
//! rights to memory, and a guest that jumps into host code gets there. It runs
//! programs that are trusted to be what they say, such as a compiler.

#![cfg(all(target_arch = "x86_64", target_os = "linux"))]
#![deny(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod cpu;
pub mod processor;
#[expect(
    unsafe_code,
    reason = "the crate's unsafe operations live only in this module, each behind a safe function whose soundness the module argues"
)]
mod r#unsafe;
pub mod window;

use std::io;

pub(crate) use r#unsafe::clock;
pub use r#unsafe::push;
pub use r#unsafe::trap;

/// Why a run ended without an exit status of its guest's.
#[derive(Debug)]
pub enum Error {
    /// The host refused something this process needs to run guests.
    Host {
        /// What this process was doing.
        operation: &'static str,
        /// What the host answered.
        error: io::Error,
    },
    /// A guest did something this runner doesn't implement.
    Unsupported(String),
    /// A guest came while another one ran, though their caller lets only one
    /// run at a time ([`window::Overlap::Fails`]). Both are named by the host
    /// threads that run them.
    Overlap {
        /// The guest that was there.
        running: i32,
        /// The guest that came.
        entering: i32,
    },
    /// LinuxEmu ended the run.
    Emulation(reverie_kvm_core::Error),
}

/// The result of an operation that can end a run.
pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// The last host error, as what `operation` failed with.
    fn last(operation: &'static str) -> Self {
        Self::Host {
            operation,
            error: io::Error::last_os_error(),
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Host { operation, error } => write!(formatter, "{operation}: {error}"),
            Self::Unsupported(what) => write!(formatter, "not supported in this runner: {what}"),
            Self::Overlap { running, entering } => write!(
                formatter,
                "the guest on host thread {entering} was let in while the one on host thread \
                 {running} ran, though only one at a time may"
            ),
            Self::Emulation(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for Error {}

impl From<Error> for reverie_kvm_core::Error {
    fn from(error: Error) -> Self {
        match error {
            Error::Emulation(error) => error,
            Error::Host { .. } => Self::UnsupportedHost(error.to_string()),
            Error::Overlap { .. } => Self::UnexpectedVcpuExit(error.to_string()),
            Error::Unsupported(what) => {
                Self::UnexpectedVcpuExit(format!("not supported without a virtual machine: {what}"))
            }
        }
    }
}

impl From<reverie_kvm_core::Error> for Error {
    fn from(error: reverie_kvm_core::Error) -> Self {
        Self::Emulation(error)
    }
}
