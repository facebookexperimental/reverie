/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The guest memory a Tool writes through.
//!
//! [`Stopped`]'s generic `write` sends an eight-byte buffer through
//! `PTRACE_POKEDATA`, which ignores page protection. That is the debugger
//! contract the GDB server and Reverie's own setup rely on. A Tool, though,
//! writes the results of the syscalls it emulates into guest-chosen output
//! pointers, and Linux fails such a write with `EFAULT` when the page is not
//! writable. So every Tool write goes through the permission-respecting path
//! instead, at every size. A Tool write that overlaps Reverie's private page
//! is refused before any access: that page is read-and-execute, so a native
//! write there fails too, and a forced one could replace the `ud2` that
//! guards the untraced stub (<https://github.com/rrnewton/reverie/issues/1523>).
//!
//! The guest's own `/proc/<task>/mem` writes are not served through this
//! layer at all: they take `Guest::write_proc_mem_prefix`, whose ptrace
//! implementation stops before this backend's runtime-private pages.
//!
//! A scalar the kernel would publish with `put_user` (at most eight bytes) is
//! one store: on a fault nothing is written. The shared
//! `MemoryAccess::write_value` owns that contract for the memories that opt in; this
//! memory contributes only what the stopped task's map can say for certain
//! (`check_scalar_destination`), because a writable mapping past the end
//! of its file looks writable there and still cannot take the store.

use std::io;

use reverie::Errno;
use reverie::Pid;
use reverie::syscalls::Addr;
use reverie::syscalls::AddrMut;
use reverie::syscalls::MemoryAccess;
use reverie::syscalls::RemoteIoVec;
use reverie::syscalls::ScalarDestination;
use safeptrace::Stopped;

use crate::cp;

/// A stopped task's memory as a Tool sees it. Reads are [`Stopped`]'s; every
/// write respects the target's page permissions and never touches Reverie's
/// private page.
pub struct ToolMemory(Stopped);

impl ToolMemory {
    pub(crate) fn new(stopped: Stopped) -> Self {
        Self(stopped)
    }

    pub(crate) fn pid(&self) -> Pid {
        self.0.pid()
    }

    #[cfg(all(test, target_arch = "x86_64"))]
    pub(crate) fn stopped(&self) -> &Stopped {
        &self.0
    }

    /// Whether every page of `[address, address + length)` is mapped writable.
    fn pages_writable(&self, address: usize, length: usize) -> Result<bool, Errno> {
        let end = address.checked_add(length).ok_or(Errno::EFAULT)?;
        let maps = procfs::process::Process::new(self.0.pid().as_raw())
            .and_then(|process| process.maps())
            .map_err(|_| Errno::EFAULT)?;
        let size = reverie::syscalls::page_size();
        let mut page = address & !(size - 1);
        while page < end {
            let page_start = page as u64;
            let writable = maps.iter().any(|map| {
                map.address.0 <= page_start
                    && page_start < map.address.1
                    && map.perms.contains(procfs::process::MMPermissions::WRITE)
            });
            if !writable {
                return Ok(false);
            }
            page += size;
        }
        Ok(true)
    }
}

/// Whether `[address, address + length)` overlaps Reverie's private page.
/// An empty range overlaps nothing; a range that wraps the address space is
/// treated as overlapping, so it is refused rather than reaching the kernel.
fn overlaps_private_page(address: usize, length: usize) -> bool {
    if length == 0 {
        return false;
    }
    let Some(end) = address.checked_add(length) else {
        return true;
    };
    let page_start = cp::PRIVATE_PAGE_OFFSET;
    let page_end = cp::PRIVATE_PAGE_OFFSET + cp::PRIVATE_PAGE_SIZE;
    address < page_end && page_start < end
}

fn refuse_private_page_write(address: usize, length: usize) -> Result<(), Errno> {
    if overlaps_private_page(address, length) {
        tracing::warn!(
            address,
            length,
            "refusing a Tool write into Reverie's private page"
        );
        return Err(Errno::EFAULT);
    }
    Ok(())
}

impl MemoryAccess for ToolMemory {
    fn read_remote_vectored(
        &self,
        read_from: &[RemoteIoVec],
        write_to: &mut [io::IoSliceMut],
    ) -> Result<usize, Errno> {
        self.0.read_remote_vectored(read_from, write_to)
    }

    fn write_remote_vectored(
        &mut self,
        read_from: &[io::IoSlice],
        write_to: &[RemoteIoVec],
    ) -> Result<usize, Errno> {
        for remote in write_to.iter() {
            refuse_private_page_write(remote.address(), remote.length())?;
        }
        // process_vm_writev: permission-respecting.
        self.0.write_remote_vectored(read_from, write_to)
    }

    fn write_native_user_vectored(
        &mut self,
        expected_tid: i32,
        local: &[io::IoSlice],
        remote: &[RemoteIoVec],
    ) -> Result<usize, Errno> {
        for span in remote {
            refuse_private_page_write(span.address(), span.length())?;
        }
        self.0
            .write_native_user_vectored(expected_tid, local, remote)
    }

    fn read<'a, A>(&self, addr: A, buf: &mut [u8]) -> Result<usize, Errno>
    where
        A: Into<Addr<'a, u8>>,
    {
        self.0.read(addr, buf)
    }

    fn read_exact_with_user_access<'a, A>(&self, addr: A, buf: &mut [u8]) -> Result<(), Errno>
    where
        A: Into<Addr<'a, u8>>,
    {
        self.0.read_exact_with_user_access(addr, buf)
    }

    /// Every size goes through the permission-respecting copy, never the
    /// eight-byte `PTRACE_POKEDATA` path of [`Stopped`]'s debugger `write`.
    fn write(&mut self, addr: AddrMut<u8>, buf: &[u8]) -> Result<usize, Errno> {
        refuse_private_page_write(addr.as_raw(), buf.len())?;
        self.0.write_with_user_access(addr, buf)
    }

    fn write_with_user_access(&mut self, addr: AddrMut<u8>, buf: &[u8]) -> Result<usize, Errno> {
        refuse_private_page_write(addr.as_raw(), buf.len())?;
        self.0.write_with_user_access(addr, buf)
    }

    /// The debugger-style write of [`MemoryAccess::write_forced`], through
    /// [`Stopped`]'s `PTRACE_POKEDATA` path, which ignores page protection.
    /// Reverie's private page is refused, as for every Tool write: a forced
    /// write there could replace the `ud2` that guards the untraced stub.
    fn write_forced(&mut self, addr: AddrMut<u8>, buf: &[u8]) -> Result<usize, Errno> {
        refuse_private_page_write(addr.as_raw(), buf.len())?;
        self.0.write_forced(addr, buf)
    }

    /// What the map excludes is certain, and so is Reverie's private
    /// page. What the map allows is not: both pages of a writable mapping
    /// that runs past the end of its file read as writable, while the
    /// page beyond the file cannot supply a store, so the shared scalar
    /// write still reads the original bytes and rolls back on a fault.
    fn check_scalar_destination(&mut self, addr: AddrMut<u8>, length: usize) -> ScalarDestination {
        if let Err(error) = refuse_private_page_write(addr.as_raw(), length) {
            return ScalarDestination::Refused(error);
        }
        match self.pages_writable(addr.as_raw(), length) {
            Ok(true) => {
                // The map can't tell a backed page from one past the end
                // of its file, so peek at the scalar here, where ptrace's
                // vocabulary belongs: PEEKDATA reports EIO for a word that
                // runs into an unbacked page, and the store it guards
                // faults. A peek that succeeds still isn't certainty, so
                // the shared rollback form does the rest.
                let mut probe = [0u8; 8];
                let at: Addr<u8> = addr.into();
                match self.0.read(at, &mut probe[..length.min(8)]) {
                    Ok(_) => ScalarDestination::Rollback,
                    Err(Errno::EIO) => ScalarDestination::Refused(Errno::EFAULT),
                    Err(error) => ScalarDestination::Refused(error),
                }
            }
            Ok(false) => ScalarDestination::Refused(Errno::EFAULT),
            Err(error) => ScalarDestination::Refused(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_page_overlap_is_exact() {
        let start = cp::PRIVATE_PAGE_OFFSET;
        let end = start + cp::PRIVATE_PAGE_SIZE;
        assert!(!overlaps_private_page(start - 8, 8));
        assert!(overlaps_private_page(start - 8, 9));
        assert!(overlaps_private_page(start + 2, 8));
        assert!(overlaps_private_page(end - 1, 1));
        assert!(!overlaps_private_page(end, 8));
        assert!(!overlaps_private_page(start, 0));
        assert!(overlaps_private_page(usize::MAX - 3, 8));
    }
}
