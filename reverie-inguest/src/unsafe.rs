/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The crate's new unsafe operations, each behind a safe API whose
//! soundness is argued here. Older sites still live beside the code that
//! uses them, and the unsafe census holds their count where it is.

#[cfg(feature = "coordinator-rpc")]
use reverie::syscalls::Errno;
#[cfg(feature = "coordinator-rpc")]
use reverie::syscalls::MADV_POPULATE_WRITE;

#[cfg(feature = "coordinator-rpc")]
use crate::guest::native_rpc::NativeInvocation;

/// `madvise(start, length, MADV_POPULATE_WRITE)` through this callback's
/// real invoker, with the kernel's count or errno unchanged.
///
/// This is the whole surface on purpose. Populating for write faults
/// pages in exactly as a store would and changes no byte, so the kernel
/// decides every address and length a caller can name, including the
/// empty range the caller probes with. The invoker rechecks the current
/// owner itself and answers `ESTALE` for a stale one, so this doesn't
/// depend on the caller having checked first.
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn madvise_populate_write(
    invocation: NativeInvocation<'_>,
    start: usize,
    length: usize,
) -> Result<usize, Errno> {
    // SAFETY: the number and advice are fixed here, and `madvise` takes
    // only numeric operands, so nothing pointed-to has to stay valid and
    // no caller value can make the native syscall touch Rust memory. The
    // invocation's own contract preserves the arguments, the purpose,
    // and the raw Linux result.
    let value = unsafe {
        invocation.invoke(
            libc::SYS_madvise,
            [
                start as u64,
                length as u64,
                MADV_POPULATE_WRITE as u64,
                0,
                0,
                0,
            ],
            reverie::InjectionPurpose::Application,
        )
    };
    Errno::from_ret(value as usize)
}

/// Force-release a registry lock in a fork child. The token carries the
/// proof: one thread, no guard held, and no other thread yet to hold or
/// later drop one.
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn force_unlock_after_fork<T>(
    _child: &crate::guest::host::ForkChild,
    lock: &crate::sync::SpinMutex<T>,
) {
    // SAFETY: above.
    unsafe { lock.force_unlock() }
}

/// This thread's tid, by raw syscall so a signal trampoline doesn't run
/// libc code to learn it.
pub(crate) fn current_tid() -> i32 {
    // SAFETY: gettid takes no operands and touches no memory.
    (unsafe { crate::trap::raw_syscall6(libc::SYS_gettid, [0; 6]) }) as i32
}

/// Whether a descriptor number is open, through a raw syscall because the
/// guest checks this before its runtime exists.
pub(crate) fn descriptor_is_open(fd: i32) -> bool {
    // SAFETY: fcntl F_GETFD takes only numbers and touches no Rust memory.
    unsafe {
        crate::trap::raw_syscall6(
            libc::SYS_fcntl,
            [fd as u64, libc::F_GETFD as u64, 0, 0, 0, 0],
        ) >= 0
    }
}
