/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Unsafe operations the executor needs, each behind a safe API whose
//! soundness is argued here. The rest of the crate still carries unsafe of
//! its own, and it's counted where it stands; new unsafe belongs here.

use std::os::fd::RawFd;

/// `fadvise64(2)` on a host descriptor, as the kernel's own result: 0, or
/// -1 with `errno` set. Sound for every caller and every argument, because
/// the call takes no pointers and the kernel validates the descriptor, the
/// range and the advice itself. A descriptor that isn't open is EBADF, and
/// nothing here reads or writes this process's memory.
pub(crate) fn host_fadvise64(
    host_fd: RawFd,
    offset: libc::off64_t,
    length: libc::off64_t,
    advice: libc::c_int,
) -> i64 {
    // SAFETY: fadvise64 has no pointer arguments, so no argument value can
    // make the kernel touch this process's memory.
    unsafe { libc::syscall(libc::SYS_fadvise64, host_fd, offset, length, advice) }
}
