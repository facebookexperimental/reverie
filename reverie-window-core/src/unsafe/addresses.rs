/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The addresses guests use, and what this process maps there.

use std::ffi::c_int;
use std::ffi::c_void;
use std::ops::Range;
use std::os::fd::AsRawFd;
use std::os::fd::BorrowedFd;

use reverie::vdso::CANONICAL_VDSO_ADDRESS;
use reverie::vdso::canonical_vdso_image;

use super::trap;
use crate::Error;
use crate::Result;
use crate::window::Place;
use crate::window::WINDOW_END;
use crate::window::WINDOW_START;

const PAGE_SIZE: u64 = 4096;

/// The addresses from [`WINDOW_START`] to [`WINDOW_END`], which only guests
/// use. They were free when this was made, and have been mapped ever since, so
/// the kernel puts nothing else there. That makes every change of them safe:
/// none can touch anything of this program's.
pub(crate) struct Addresses(());

impl Addresses {
    /// Reserves the addresses in this process, and makes system calls from
    /// them come back here. This process can do that once, before it starts a
    /// thread that runs guests.
    pub(crate) fn reserve() -> Result<Self> {
        let addresses = Self(());
        addresses.keep_free(WINDOW_START..WINDOW_END, libc::MAP_FIXED_NOREPLACE)?;
        // Every guest has the same vDSO, in a page LinuxEmu never gives away.
        let page = CANONICAL_VDSO_ADDRESS..CANONICAL_VDSO_ADDRESS + PAGE_SIZE;
        let image = canonical_vdso_image();
        assert!(image.len() <= PAGE_SIZE as usize);
        addresses.mmap(
            &page,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
            None,
            "mapping the guests' vDSO",
        )?;
        // SAFETY: the page was just mapped for writing, the image fits in it,
        // and there is no guest yet.
        unsafe {
            std::ptr::copy_nonoverlapping(image.as_ptr(), pointer(&page).cast(), image.len());
        }
        addresses.protect(page, libc::PROT_READ | libc::PROT_EXEC)?;
        trap::install()?;
        Ok(addresses)
    }

    /// Addresses that nobody has reserved, for tests. A guest that runs with
    /// them has its code in the test's own program, and may make no system
    /// call.
    #[cfg(test)]
    pub(crate) fn unreserved() -> Self {
        Self(())
    }

    fn keep_free(&self, range: Range<u64>, fixed: c_int) -> Result<()> {
        self.mmap(
            &range,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | fixed,
            None,
            "keeping the guests' addresses free",
        )
    }

    /// `mmap` in `range`, at the bytes of a file from an offset on if it is
    /// given one. Memory isn't set aside, since a guest may map far more than
    /// it uses.
    fn mmap(
        &self,
        range: &Range<u64>,
        protection: c_int,
        flags: c_int,
        source: Option<(BorrowedFd<'_>, u64)>,
        operation: &'static str,
    ) -> Result<()> {
        let (file, offset) = source.map_or((-1, 0), |(file, offset)| (file.as_raw_fd(), offset));
        // SAFETY: nothing of this program's lies in the range.
        let mapped = unsafe {
            libc::mmap(
                pointer(range),
                length(range),
                protection,
                flags | libc::MAP_NORESERVE,
                file,
                offset as libc::off_t,
            )
        };
        if mapped == libc::MAP_FAILED {
            return Err(Error::last(operation));
        }
        Ok(())
    }
}

impl Place for Addresses {
    /// Nothing is mapped there afterwards that could be anyone's.
    fn clear(&self, range: Range<u64>) -> Result<()> {
        self.keep_free(range, libc::MAP_FIXED)
    }

    fn map(
        &self,
        range: Range<u64>,
        protection: c_int,
        file: BorrowedFd<'_>,
        offset: u64,
    ) -> Result<()> {
        self.mmap(
            &range,
            protection,
            libc::MAP_SHARED | libc::MAP_FIXED,
            Some((file, offset)),
            "mapping a guest's memory",
        )
    }

    fn protect(&self, range: Range<u64>, protection: c_int) -> Result<()> {
        // SAFETY: nothing of this program's lies in the range.
        if unsafe { libc::mprotect(pointer(&range), length(&range), protection) } != 0 {
            return Err(Error::last("changing a guest's access to its memory"));
        }
        Ok(())
    }
}

/// The start of `range`, which has to be one of the guests'.
fn pointer(range: &Range<u64>) -> *mut c_void {
    assert!(
        WINDOW_START <= range.start && range.start < range.end && range.end <= WINDOW_END,
        "{range:x?} isn't a range of guest addresses"
    );
    std::ptr::with_exposed_provenance_mut(range.start as usize)
}

fn length(range: &Range<u64>) -> usize {
    (range.end - range.start) as usize
}
