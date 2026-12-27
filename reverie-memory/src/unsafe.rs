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

use syscalls::Errno;

use crate::LocalMemory;
use crate::MADV_POPULATE_WRITE;

/// `AT_PAGESZ` from `/proc/self/auxv`, or nothing when the file can't be
/// read or holds no usable entry. Sound for every caller: it takes no
/// input, it allocates nothing, and the only memory the kernel writes is
/// a stack buffer this function owns. That shape is the point, since this
/// also runs inside in-guest runtimes, where a dynamic libc call can run
/// guest code and a heap allocation can land in the guest's heap. These
/// are direct syscall instructions rather than the memory's executor,
/// so a runtime whose seccomp filter leaves `SIGSYS` at its default
/// would trap here; the in-guest backends forward nested tool syscalls,
/// and that's the only handler-free claim this makes.
#[cfg(not(miri))]
pub(crate) fn auxv_page_size() -> Option<usize> {
    const AT_PAGESZ: usize = 6;
    const AT_FDCWD: usize = -100isize as usize;
    // O_RDONLY | O_CLOEXEC
    // SAFETY: the path is a static NUL-terminated string, and the kernel
    // only reads it. Nothing here forms a reference to guest memory.
    let fd = unsafe {
        syscalls::syscall6(
            syscalls::Sysno::openat,
            AT_FDCWD,
            c"/proc/self/auxv".as_ptr() as usize,
            0o2000000,
            0,
            0,
            0,
        )
    }
    .ok()?;
    let mut auxv = [0u8; 4096];
    let mut filled = 0;
    while filled < auxv.len() {
        // SAFETY: the destination is the unfilled tail of a live stack
        // buffer, passed with exactly its remaining length.
        match unsafe {
            syscalls::syscall6(
                syscalls::Sysno::read,
                fd,
                auxv[filled..].as_mut_ptr() as usize,
                auxv.len() - filled,
                0,
                0,
                0,
            )
        } {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(Errno::EINTR) => continue,
            Err(_) => break,
        }
    }
    // SAFETY: `fd` is the descriptor the open above returned, and this
    // function owns it on every path that gets here.
    let _ = unsafe { syscalls::syscall6(syscalls::Sysno::close, fd, 0, 0, 0, 0, 0) };
    auxv[..filled]
        .as_chunks::<16>()
        .0
        .iter()
        .map(|pair| {
            (
                usize::from_ne_bytes(pair[..8].try_into().unwrap()),
                usize::from_ne_bytes(pair[8..].try_into().unwrap()),
            )
        })
        .take_while(|(key, _)| *key != 0)
        .find(|(key, value)| *key == AT_PAGESZ && value.is_power_of_two())
        .map(|(_, value)| value)
}

/// `madvise(start, length, MADV_POPULATE_WRITE)` through the mechanism
/// `memory` was built with, so a runtime that reaches the kernel through
/// an admitted instruction keeps doing so.
///
/// This is the whole surface on purpose. Populating for write faults
/// pages in exactly as a store would and changes no byte, so the kernel
/// decides every address and length a caller can name, including the
/// empty range the caller probes with. Nothing here forms a reference,
/// and no other syscall is reachable through this function.
pub(crate) fn madvise_populate_write(
    memory: &LocalMemory,
    start: usize,
    length: usize,
) -> Result<usize, Errno> {
    // SAFETY: `with_syscall_executor`'s contract, or the raw syscall
    // instruction behind the default executor, makes this the supplied
    // Linux syscall with its arguments unchanged. The number and advice
    // are fixed here, and `madvise` takes only numeric operands, so no
    // caller value can make the kernel read or write Rust memory.
    unsafe {
        (memory.syscall)(
            syscalls::Sysno::madvise,
            [start, length, MADV_POPULATE_WRITE, 0, 0, 0],
        )
    }
}
