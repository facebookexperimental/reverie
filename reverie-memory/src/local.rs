/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

use std::fmt;
use std::io;

use super::Addr;
use super::AddrMut;
use super::Errno;
use super::MemoryAccess;
use super::RemoteIoVec;
use super::ScalarDestination;
use super::populate_write_destination;

/// A local address space.
///
/// Copies use the kernel's self `process_vm_readv`/`process_vm_writev` paths,
/// so inaccessible addresses produce faults or partial transfers instead of
/// being dereferenced by Rust. These are ordinary inspection operations: the
/// remote side respects VMA permissions, but does not enforce the guest's PKRU.
/// Tool buffers and syscall metadata must be accessible to the calling thread.
/// Unlike ptrace's small PEEK/POKE operations, these copies cannot force access
/// to PROT_NONE pages or read-only text.
/// Scalar methods return `EFAULT` when no byte can be copied; vectored methods
/// represent that fault as `Ok(0)`, matching safeptrace. Other errors and partial
/// byte counts are preserved in both interfaces.
pub struct LocalMemory {
    pub(crate) syscall: unsafe fn(syscalls::Sysno, [usize; 6]) -> Result<usize, Errno>,
}

impl Default for LocalMemory {
    fn default() -> Self {
        Self {
            syscall: native_syscall,
        }
    }
}

impl fmt::Debug for LocalMemory {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The execution mechanism must not expose an ASLR-dependent address.
        formatter.debug_struct("LocalMemory").finish()
    }
}

unsafe fn native_syscall(number: syscalls::Sysno, args: [usize; 6]) -> Result<usize, Errno> {
    unsafe { syscalls::syscall6(number, args[0], args[1], args[2], args[3], args[4], args[5]) }
}

impl LocalMemory {
    /// Creates a new representation of memory in the current address space.
    /// A copy can be partial and does not provide a snapshot of concurrent
    /// writes or changes to the address space.
    ///
    /// # Example
    /// ```
    /// # use reverie_memory::LocalMemory;
    /// let memory = LocalMemory::new();
    /// ```
    pub fn new() -> Self {
        Self::default()
    }

    /// Uses a runtime's syscall instruction for the same kernel memory copies.
    ///
    /// This selects only the mechanism for issuing the syscalls. Every transfer
    /// still obtains the current physical process ID, then makes one kernel
    /// copy attempt; no PID or syscall result is cached.
    ///
    /// # Safety
    ///
    /// On every invoking thread, for this instance's entire lifetime, `syscall`
    /// must synchronously issue exactly the supplied Linux syscall with all six
    /// arguments unchanged and return its unmodified success count or errno.
    /// It must be reentrant, retain no pointers after return, and add no
    /// allocation, lock, await, guest callback, retry, or synthetic result.
    /// The syscall itself may block according to its kernel semantics.
    pub unsafe fn with_syscall_executor(
        syscall: unsafe fn(syscalls::Sysno, [usize; 6]) -> Result<usize, Errno>,
    ) -> Self {
        Self { syscall }
    }
}

#[repr(C)]
struct Iovec {
    base: *mut core::ffi::c_void,
    len: usize,
}

// The vectored methods pass a `RemoteIoVec` array where the kernel expects
// this layout.
const _: () = {
    assert!(core::mem::size_of::<RemoteIoVec>() == core::mem::size_of::<Iovec>());
    assert!(core::mem::align_of::<RemoteIoVec>() == core::mem::align_of::<Iovec>());
};

fn copy(
    memory: &LocalMemory,
    syscall: syscalls::Sysno,
    local: *const Iovec,
    local_count: usize,
    remote: *const Iovec,
    remote_count: usize,
) -> Result<usize, Errno> {
    // The kernel validates iovec counts, lengths and address ranges, and
    // returns the actual transferred prefix. In particular, do not preflight
    // later remote addresses or retry a short copy: either would change its
    // side effects. No guest pointee becomes a Rust reference here.
    //
    // The process id comes from the raw syscall rather than
    // `std::process::id`, which calls the C library's `getpid`: inside an
    // in-guest runtime that is a dynamic symbol the guest program or a
    // preloaded library may define, and such a definition runs guest code
    // (and may allocate in the guest's heap) on every memory access.
    unsafe {
        let pid = (memory.syscall)(syscalls::Sysno::getpid, [0; 6])?;
        (memory.syscall)(
            syscall,
            [
                pid,
                local as usize,
                local_count,
                remote as usize,
                remote_count,
                0,
            ],
        )
    }
}

fn vectored_result(result: Result<usize, Errno>) -> Result<usize, Errno> {
    // Match safeptrace's vectored convention, while scalar methods retain
    // their raw EFAULT result. Exact operations still reject a short copy.
    match result {
        Err(Errno::EFAULT) => Ok(0),
        result => result,
    }
}

impl MemoryAccess for LocalMemory {
    fn write_with_user_access(&mut self, addr: AddrMut<u8>, buf: &[u8]) -> Result<usize, Errno> {
        // The scalar method already uses one checked numeric-iovec kernel copy,
        // with raw errno and VMA permissions (including at exactly eight bytes).
        match self.write(addr, buf)? {
            0 if !buf.is_empty() => Err(Errno::EFAULT),
            copied => Ok(copied),
        }
    }

    fn check_scalar_destination(&mut self, addr: AddrMut<u8>, length: usize) -> ScalarDestination {
        // The same syscall mechanism as the copies, so a runtime that
        // reaches the kernel through an admitted instruction keeps doing so.
        populate_write_destination(addr, length, |start, length| {
            super::r#unsafe::madvise_populate_write(self, start, length)
        })
    }

    fn read_remote_vectored(
        &self,
        read_from: &[RemoteIoVec],
        write_to: &mut [io::IoSliceMut],
    ) -> Result<usize, Errno> {
        // IoSliceMut is ABI-compatible with iovec on Unix, and RemoteIoVec has
        // iovec's layout. Pass only the descriptor arrays; the remote ranges
        // are kernel operands, never dereferenced here.
        vectored_result(copy(
            self,
            syscalls::Sysno::process_vm_readv,
            write_to.as_ptr().cast(),
            write_to.len(),
            read_from.as_ptr().cast(),
            read_from.len(),
        ))
    }

    fn write_remote_vectored(
        &mut self,
        read_from: &[io::IoSlice],
        write_to: &[RemoteIoVec],
    ) -> Result<usize, Errno> {
        vectored_result(copy(
            self,
            syscalls::Sysno::process_vm_writev,
            read_from.as_ptr().cast(),
            read_from.len(),
            write_to.as_ptr().cast(),
            write_to.len(),
        ))
    }

    fn read<'a, A>(&self, addr: A, buf: &mut [u8]) -> Result<usize, Errno>
    where
        A: Into<Addr<'a, u8>>,
    {
        let addr = addr.into();
        if buf.is_empty() {
            return Ok(0);
        }
        addr.as_raw().checked_add(buf.len()).ok_or(Errno::EFAULT)?;

        let remote = Iovec {
            base: addr.as_raw() as *mut core::ffi::c_void,
            len: buf.len(),
        };
        let local = Iovec {
            base: buf.as_mut_ptr().cast(),
            len: buf.len(),
        };
        copy(
            self,
            syscalls::Sysno::process_vm_readv,
            &local,
            1,
            &remote,
            1,
        )
    }

    fn write(&mut self, addr: AddrMut<u8>, buf: &[u8]) -> Result<usize, Errno> {
        if buf.is_empty() {
            return Ok(0);
        }
        addr.as_raw().checked_add(buf.len()).ok_or(Errno::EFAULT)?;
        let remote = Iovec {
            base: addr.as_raw() as *mut core::ffi::c_void,
            len: buf.len(),
        };
        let local = Iovec {
            base: buf.as_ptr() as *mut core::ffi::c_void,
            len: buf.len(),
        };
        copy(
            self,
            syscalls::Sysno::process_vm_writev,
            &local,
            1,
            &remote,
            1,
        )
    }
}

#[cfg(test)]
#[path = "local/tests.rs"]
mod transfer_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    // Issues real syscalls, which Miri cannot run, so the Miri build leaves it out.
    #[cfg(not(miri))]
    fn read_value() {
        let m = LocalMemory::new();
        let x = [1u32, 2, 3, 4];
        let addr = Addr::from_ptr(x.as_ptr()).unwrap();
        let v: u32 = m.read_value(addr).unwrap();
        assert_eq!(v, 1);
    }

    #[test]
    // Issues real syscalls, which Miri cannot run, so the Miri build leaves it out.
    #[cfg(not(miri))]
    fn read() {
        let m = LocalMemory::new();
        let x = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let addr = Addr::from_ptr(x.as_ptr()).unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(m.read(addr, &mut buf).unwrap(), 8);
        assert_eq!(buf, x);
    }

    #[test]
    // Issues real syscalls, which Miri cannot run, so the Miri build leaves it out.
    #[cfg(not(miri))]
    fn invalid_read_returns_efault() {
        let m = LocalMemory::new();
        let addr = Addr::from_raw(1).expect("non-null invalid test address");
        let mut buf = [0u8; 8];
        assert_eq!(m.read(addr, &mut buf), Err(Errno::EFAULT));
    }

    #[test]
    // Issues real syscalls, which Miri cannot run, so the Miri build leaves it out.
    #[cfg(not(miri))]
    fn read_exact_with_user_access_rejects_prot_none() {
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        assert!(page_size > 0);
        let page_size = page_size as usize;
        let mapping = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                page_size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(mapping, libc::MAP_FAILED);
        assert_eq!(
            unsafe { libc::mprotect(mapping, page_size, libc::PROT_NONE) },
            0
        );

        let m = LocalMemory::new();
        let addr = Addr::from_raw(mapping as usize).unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(
            m.read_exact_with_user_access(addr, &mut buf),
            Err(Errno::EFAULT)
        );

        assert_eq!(unsafe { libc::munmap(mapping, page_size) }, 0);
    }

    #[test]
    fn read_exact_with_user_access_rejects_address_overflow() {
        let m = LocalMemory::new();
        let addr = Addr::from_raw(usize::MAX - 3).unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(
            m.read_exact_with_user_access(addr, &mut buf),
            Err(Errno::EFAULT)
        );
    }

    #[test]
    // Issues real syscalls, which Miri cannot run, so the Miri build leaves it out.
    #[cfg(not(miri))]
    fn read_cstring() {
        use std::ffi::CStr;

        let m = LocalMemory::new();
        let x = "hello world\0";
        let addr = Addr::from_ptr(x.as_ptr()).unwrap();
        assert_eq!(m.read_cstring(addr).unwrap().as_c_str(), unsafe {
            CStr::from_ptr(x.as_ptr() as *const _)
        });
    }
}
