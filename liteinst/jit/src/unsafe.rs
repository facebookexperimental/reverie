/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Unsafe low-level wrappers behind safe crate-internal APIs (`mod r#unsafe;`).
//!
//! Keeps raw byte views of `#[repr(C)]` plain-data ABI structs (`JitData`,
//! `libc::siginfo_t`) and x86-64 architectural counter/XCR0 reads isolated
//! inside the crate's unsafe module.

use crate::state::JitData;

/// Byte view of a live `#[repr(C)]` plain-data [`JitData`] record.
pub(crate) fn jit_data_as_bytes(data: &JitData) -> &[u8] {
    // SAFETY: `JitData` is `#[repr(C)]` plain integer data with no invalid bit
    // patterns or interior mutability, and the returned slice shares `data`'s
    // lifetime.
    unsafe {
        core::slice::from_raw_parts(
            core::ptr::from_ref(data).cast::<u8>(),
            core::mem::size_of::<JitData>(),
        )
    }
}

/// Reconstruct a [`JitData`] from an exact-size byte image read from a tracee.
pub(crate) fn jit_data_from_bytes(buf: &[u8]) -> JitData {
    assert_eq!(
        buf.len(),
        core::mem::size_of::<JitData>(),
        "JitData byte image must match size_of::<JitData>()"
    );
    // SAFETY: `JitData` is `#[repr(C)]` plain integer data; `buf` holds at
    // least `size_of::<JitData>()` initialized bytes (asserted above) and
    // `read_unaligned` imposes no alignment requirement.
    unsafe { core::ptr::read_unaligned(buf.as_ptr().cast::<JitData>()) }
}

/// Mutable byte view of a `libc::siginfo_t` record for `si_addr` rewriting.
pub(crate) fn siginfo_as_bytes_mut(info: &mut libc::siginfo_t) -> &mut [u8] {
    // SAFETY: `libc::siginfo_t` is plain ABI bytes filled by `PTRACE_GETSIGINFO`,
    // and the returned mutable slice borrows `info` exclusively.
    unsafe {
        core::slice::from_raw_parts_mut(
            core::ptr::addr_of_mut!(*info).cast::<u8>(),
            core::mem::size_of::<libc::siginfo_t>(),
        )
    }
}

/// Read-only byte view of a `libc::siginfo_t` record for test-seam inspection.
#[cfg(feature = "test-seams")]
pub(crate) fn siginfo_as_bytes(info: &libc::siginfo_t) -> &[u8] {
    // SAFETY: `libc::siginfo_t` is plain ABI bytes filled by `PTRACE_GETSIGINFO`,
    // and the returned slice shares `info`'s lifetime.
    unsafe {
        core::slice::from_raw_parts(
            core::ptr::addr_of!(*info).cast::<u8>(),
            core::mem::size_of::<libc::siginfo_t>(),
        )
    }
}

/// Read `si_addr` from a `libc::siginfo_t` populated by `PTRACE_GETSIGINFO`.
pub(crate) fn siginfo_addr(info: &libc::siginfo_t) -> u64 {
    // SAFETY: `info` was populated by `PTRACE_GETSIGINFO` on a signal stop.
    unsafe { info.si_addr() as usize as u64 }
}

/// Read host XCR0 (`xgetbv(0)`) if the CPU advertises XSAVE; returns `None`
/// otherwise so callers refuse cleanly without executing `xgetbv`.
pub(crate) fn read_xcr0() -> Option<u64> {
    if !std::is_x86_feature_detected!("xsave") {
        return None;
    }
    #[target_feature(enable = "xsave")]
    unsafe fn raw_xgetbv0() -> u64 {
        // SAFETY: `xsave` feature is enabled on this function and ecx = 0
        // selects architectural XCR0.
        unsafe { core::arch::x86_64::_xgetbv(0) }
    }
    // SAFETY: `std::is_x86_feature_detected!("xsave")` succeeded above.
    Some(unsafe { raw_xgetbv0() })
}

/// Read the host timestamp counter (`rdtsc`, baseline x86-64).
pub(crate) fn read_rdtsc() -> u64 {
    // SAFETY: `rdtsc` is baseline x86-64 with no memory operands.
    unsafe { core::arch::x86_64::_rdtsc() }
}

/// Read the host timestamp counter and processor aux ID (`rdtscp`).
pub(crate) fn read_rdtscp() -> (u64, u32) {
    let mut aux: u32 = 0;
    // SAFETY: `rdtscp` writes the processor aux ID to the live `aux` local on
    // Linux x86-64 hosts.
    let tsc = unsafe { core::arch::x86_64::__rdtscp(&mut aux) };
    (tsc, aux)
}
