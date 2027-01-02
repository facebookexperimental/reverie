/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Unsafe operations behind functions that are safe to call.

use std::io;

use kvm_bindings::kvm_xsave;
use kvm_ioctls::VcpuFd;

use crate::GuestMemory;
use crate::Result;
use crate::vcpu::Vcpu;

impl Vcpu {
    /// The processor behind KVM's descriptor `fd`.
    ///
    /// # Safety
    ///
    /// The guest's extended state must fit into a [`kvm_xsave`]. KVM sizes it
    /// by the CPUID that `fd` was given, and [`Self::set_xsave`] lets KVM read
    /// that much. [`Self::kvm`] and [`Self::kvm_mut`] hand `fd` out again, so
    /// this goes for a CPUID that it's given later as well.
    pub const unsafe fn from_kvm(fd: VcpuFd) -> Self {
        Self::Kvm(fd)
    }
}

/// `KVM_SET_XSAVE`, for the descriptor of a [`Vcpu`].
pub(crate) fn set_xsave(
    fd: &VcpuFd,
    state: &kvm_xsave,
) -> std::result::Result<(), kvm_ioctls::Error> {
    // SAFETY: KVM reads the size of the guest's extended state, which fits
    // ([`Vcpu::from_kvm`]).
    unsafe { fd.set_xsave(state) }
}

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

/// Reads the boot area ([`crate::layout`]) as the guest's ring 0 does, for a
/// processor that stands in for it inside an entry ([`crate::hosted`]). An
/// entry can't wait for the entry gate, which waits for the entry.
pub(crate) fn read_boot_area(
    memory: &GuestMemory,
    address: u64,
    destination: &mut [u8],
) -> Result<()> {
    let source = memory.boot_area(address, destination.len())?;
    // SAFETY: the whole range is in the boot area, which is mapped here as
    // long as `memory` lives and is never mapped anew. Each guest thread has
    // a part of its own there, and only its processor uses it while it runs.
    unsafe { std::ptr::copy_nonoverlapping(source, destination.as_mut_ptr(), destination.len()) };
    Ok(())
}

/// Writes the boot area, as [`read_boot_area`] reads it.
pub(crate) fn write_boot_area(memory: &GuestMemory, address: u64, source: &[u8]) -> Result<()> {
    let destination = memory.boot_area(address, source.len())?;
    // SAFETY: as in `read_boot_area`.
    unsafe { std::ptr::copy_nonoverlapping(source.as_ptr(), destination, source.len()) };
    Ok(())
}
