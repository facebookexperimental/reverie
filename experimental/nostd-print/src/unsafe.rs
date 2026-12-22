/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The crate's one unsafe operation, the raw `write(2)` system call to a
//! standard stream, behind the safe [`sys_write`]. The rest of the crate is
//! under `#![deny(unsafe_code)]`.

use syscalls::Errno;
use syscalls::Sysno;
use syscalls::syscall3;

use crate::StdStream;

/// Writes up to `buf.len()` bytes of `buf` to `stream` (file descriptor 1 or
/// 2) with one `write(2)` system call, and returns how many bytes the kernel
/// wrote.
#[inline(always)]
pub(crate) fn sys_write(stream: StdStream, buf: &[u8]) -> Result<usize, Errno> {
    // SAFETY: memory: `write(2)` reads at most `count` bytes starting at
    // `buf`. Here `buf` and `count` are the pointer and length of a live
    // shared slice, so every byte the kernel may read is initialized and stays
    // borrowed, unmodified, for the whole call. The call writes no memory of
    // this process, unless the descriptor reaches it from outside, as
    // `/proc/self/mem` does: std's safety model leaves such external effects
    // out of scope.
    // I/O safety: the descriptor is 1 or 2, never a caller's integer.
    // std treats the standard streams as the process's own for its whole life
    // (its `Stdout` and `Stderr` write to 1 and 2 unconditionally), so writing
    // to them borrows no descriptor that something else owns. If one is
    // closed, the kernel returns an errno (EBADF), which `syscall3` turns into
    // `Err`.
    unsafe {
        syscall3(
            Sysno::write,
            stream.fd() as usize,
            buf.as_ptr() as usize,
            buf.len(),
        )
    }
}
