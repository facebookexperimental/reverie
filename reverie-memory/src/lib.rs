/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

mod addr;
mod local;
mod r#unsafe;

use core::mem;
use std::ffi::CString;
use std::io;

pub use addr::Addr;
pub use addr::AddrMut;
pub use addr::AddrSlice;
pub use addr::AddrSliceMut;
pub use local::LocalMemory;
use syscalls::Errno;
use zerocopy::FromBytes;
use zerocopy::Immutable;
use zerocopy::IntoBytes;
use zerocopy::TryFromBytes;

/// One numeric range of an address space accessed through a
/// [`MemoryAccess`]: a start address and a length in bytes.
///
/// Unlike [`io::IoSlice`] and [`io::IoSliceMut`], this forms no Rust
/// reference to the range, which is usually not mapped in this process at
/// all. The address is only an operand for the backend, for example for the
/// kernel's `process_vm_readv`, and the backend is responsible for whatever
/// authority the access needs. `RemoteIoVec` has the layout of Linux's
/// `struct iovec` (`iov_base`, then `iov_len`), so a slice of them can be
/// passed where the kernel takes an iovec array.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RemoteIoVec {
    address: usize,
    length: usize,
}

const _: () = {
    assert!(mem::size_of::<RemoteIoVec>() == 2 * mem::size_of::<usize>());
    assert!(mem::align_of::<RemoteIoVec>() == mem::align_of::<usize>());
    assert!(mem::offset_of!(RemoteIoVec, address) == 0);
    assert!(mem::offset_of!(RemoteIoVec, length) == mem::size_of::<usize>());
};

impl RemoteIoVec {
    /// A range to write. `EFAULT` if it wraps around the address space.
    pub fn new(address: AddrMut<u8>, length: usize) -> Result<Self, Errno> {
        Self::from_raw(address.as_raw(), length)
    }

    /// A range to read. `EFAULT` if it wraps around the address space.
    pub fn from_addr(address: Addr<u8>, length: usize) -> Result<Self, Errno> {
        Self::from_raw(address.as_raw(), length)
    }

    /// A range by its numeric start address. `EFAULT` if it wraps around the
    /// address space.
    pub fn from_raw(address: usize, length: usize) -> Result<Self, Errno> {
        address.checked_add(length).ok_or(Errno::EFAULT)?;
        Ok(Self { address, length })
    }

    pub fn address(self) -> usize {
        self.address
    }

    pub fn length(self) -> usize {
        self.length
    }
}

/// Forwards a legacy [`MemoryAccess::read_vectored`] call to the numeric
/// [`MemoryAccess::read_remote_vectored`], passing each slice's range by number:
/// no reference to the remote range is formed here. It is the legacy method's
/// default, and an implementation that still overrides the legacy method can
/// call it.
pub fn read_vectored_by_number<M: MemoryAccess + ?Sized>(
    memory: &M,
    read_from: &[io::IoSlice],
    write_to: &mut [io::IoSliceMut],
) -> Result<usize, Errno> {
    let read_from = read_from
        .iter()
        .map(|slice| RemoteIoVec::from_raw(slice.as_ptr().expose_provenance(), slice.len()))
        .collect::<Result<Vec<_>, _>>()?;
    memory.read_remote_vectored(&read_from, write_to)
}

/// As [`read_vectored_by_number`], for [`MemoryAccess::write_vectored`].
pub fn write_vectored_by_number<M: MemoryAccess + ?Sized>(
    memory: &mut M,
    read_from: &[io::IoSlice],
    write_to: &mut [io::IoSliceMut],
) -> Result<usize, Errno> {
    let write_to = write_to
        .iter()
        .map(|slice| RemoteIoVec::from_raw(slice.as_ptr().expose_provenance(), slice.len()))
        .collect::<Result<Vec<_>, _>>()?;
    memory.write_remote_vectored(read_from, &write_to)
}

/// What a memory can say about a scalar destination, for
/// [`MemoryAccess::check_scalar_destination`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScalarDestination {
    /// This memory doesn't offer the `put_user` contract. The scalar goes
    /// through one whole write, and the caller may assume nothing about
    /// what a fault leaves behind.
    Unchecked,
    /// Each page is writable and backed, so a copy of the whole range
    /// cannot fault partway.
    Writable,
    /// Some byte cannot be stored to, or the backend failed with its own
    /// errno. Nothing is written.
    Refused(Errno),
    /// The memory cannot decide. The shared store reads the original bytes
    /// first and puts them back if a later page faults.
    Rollback,
}

/// Trait for accessing potentially remote memory.
///
/// An implementation provides [`Self::read_remote_vectored`] and
/// [`Self::write_remote_vectored`], which take the remote side of a copy as
/// [`RemoteIoVec`], by number; [`Self::read`], [`Self::write`] and the other
/// provided copies go through them. The legacy [`Self::read_vectored`] /
/// [`Self::write_vectored`] take the remote side as Rust slices; they remain so
/// that implementations which still override them compile, and their defaults
/// pass each slice's range to the numeric pair by number. An implementation
/// without the numeric pair does not compile:
///
/// ```compile_fail,E0046
/// struct Neither;
/// impl reverie_memory::MemoryAccess for Neither {}
/// ```
pub trait MemoryAccess {
    /// Has no effect: every implementation provides the numeric pair, which
    /// [`Self::read`] and [`Self::write`] always use. It remains so that
    /// implementations which still declare it compile, and goes away with the
    /// legacy pair.
    const NUMERIC_VECTORED: bool = false;

    /// Reads bytes from the address space. Returns the number of bytes read.
    ///
    /// `read_from` names ranges of the address space by number. An
    /// implementation must not form a Rust reference to one unless it knows
    /// the range is mapped, readable memory of this process.
    ///
    /// Note that there is no guarantee that all of the requested buffers will be
    /// filled.
    fn read_remote_vectored(
        &self,
        read_from: &[RemoteIoVec],
        write_to: &mut [io::IoSliceMut],
    ) -> Result<usize, Errno>;

    /// Writes bytes to the address space. Returns the number of bytes written.
    ///
    /// `write_to` names ranges of the address space by number, as for
    /// [`Self::read_remote_vectored`].
    ///
    /// Note that there is no guarantee that all of the requested buffers will
    /// be written.
    fn write_remote_vectored(
        &mut self,
        read_from: &[io::IoSlice],
        write_to: &[RemoteIoVec],
    ) -> Result<usize, Errno>;

    /// Legacy form of [`Self::read_remote_vectored`]: `read_from` names the
    /// remote ranges as Rust slices, which forms references to memory that is
    /// usually not mapped in this process. Call [`Self::read_remote_vectored`]
    /// instead. The default passes each slice's range to it by number
    /// ([`read_vectored_by_number`]).
    fn read_vectored(
        &self,
        read_from: &[io::IoSlice],
        write_to: &mut [io::IoSliceMut],
    ) -> Result<usize, Errno> {
        read_vectored_by_number(self, read_from, write_to)
    }

    /// Legacy form of [`Self::write_remote_vectored`], as for
    /// [`Self::read_vectored`]; the default is [`write_vectored_by_number`].
    fn write_vectored(
        &mut self,
        read_from: &[io::IoSlice],
        write_to: &mut [io::IoSliceMut],
    ) -> Result<usize, Errno> {
        write_vectored_by_number(self, read_from, write_to)
    }

    /// Performs one synchronous native write to the exact expected task.
    ///
    /// An implementation must check its actual task against `expected_tid`
    /// before any effect, respect the target's VMA access permissions, and
    /// return the unmodified native byte count or errno. It must not retry a
    /// short transfer, collapse `EFAULT` to zero, or fall back to ptrace writes.
    /// All effects must finish before return: no detached work or retained
    /// buffer references are permitted. Remote protection keys are not proved
    /// by this interface; the caller separately owns task-generation, mapping,
    /// foreground and lifetime authority throughout the operation.
    ///
    /// Backends without this exact capability refuse without accessing memory.
    /// An implementation may also cap the number of `remote` segments and
    /// refuse a longer list with `E2BIG`, again without accessing memory; the
    /// ptrace backend accepts at most two.
    fn write_native_user_vectored(
        &mut self,
        _expected_tid: i32,
        _local: &[io::IoSlice],
        _remote: &[RemoteIoVec],
    ) -> Result<usize, Errno> {
        Err(Errno::EOPNOTSUPP)
    }

    /// Performs a read starting at the given address. The number of bytes read
    /// is returned. The buffer is not guaranteed to be completely filled.
    fn read<'a, A>(&self, addr: A, buf: &mut [u8]) -> Result<usize, Errno>
    where
        A: Into<Addr<'a, u8>>,
    {
        let from = [RemoteIoVec::from_addr(addr.into(), buf.len())?];
        let mut to = [io::IoSliceMut::new(buf)];
        self.read_remote_vectored(&from, &mut to)
    }

    /// Performs a write starting at the given address. The number of bytes
    /// written is returned. There is no guarantee that the given buffer will be
    /// fully written.
    fn write(&mut self, addr: AddrMut<u8>, buf: &[u8]) -> Result<usize, Errno> {
        let from = [io::IoSlice::new(buf)];
        let to = [RemoteIoVec::new(addr, buf.len())?];
        self.write_remote_vectored(&from, &to)
    }

    /// Writes one prefix while respecting the target's user mapping permissions.
    ///
    /// Unlike debugger writes, this must not force access to read-only memory.
    /// Supported implementations perform one increasing-address copy, without
    /// retrying a short transfer. A nonempty first-byte fault is `EFAULT`;
    /// otherwise the count describes exactly the bytes copied. A short count
    /// does not imply that the next byte is unwritable or identify a fault.
    /// Nonempty address-plus-length overflow is `EFAULT` before copying.
    ///
    /// A healthy supported empty copy returns zero without inspecting `addr`.
    /// Other errors retain their identity. A terminal backend failure may
    /// override a count or ordinary fault after effects, including on an empty
    /// operation. Callers must preserve those effects, stop, and not commit a
    /// consuming transaction or retry a terminal error as an ordinary fault.
    ///
    /// The default is unsupported, including for empty copies. `ENOSYS` means
    /// a missing backend capability: the consuming Tool must report a backend
    /// or Tool failure rather than forwarding it as a guest syscall errno.
    /// It must not fall back to generic debugger writes.
    ///
    /// This synchronous operation may block and adds no scheduling guarantee
    /// or snapshot of concurrent mapping changes. Permissions are those the
    /// backend supports; this does not add PKRU or tagged-address emulation.
    fn write_with_user_access(&mut self, _addr: AddrMut<u8>, _buf: &[u8]) -> Result<usize, Errno> {
        Err(Errno::ENOSYS)
    }

    /// Writes `buf` at `addr` as a debugger writes: ignoring the target's
    /// page protection, as Linux's `PTRACE_POKEDATA` does (`FOLL_FORCE`,
    /// which copies a private read-only page on write and fails on a shared
    /// mapping the target cannot write). A Tool emulating a guest's own
    /// debugger-style access to its memory uses this; every other Tool write
    /// respects the target's permissions.
    ///
    /// The bytes are written in order. The result is the number written
    /// before the first byte the target's memory does not reach, or `EIO` if
    /// it reaches none. Any other error is a backend failure (for example,
    /// the target is no longer stopped) and keeps its identity even after
    /// bytes were written: the caller reports it as a backend or Tool
    /// failure, never as a guest syscall errno. A Tool memory that refuses a
    /// range it protects returns `EFAULT` for any write that touches it, and
    /// a range that would wrap past the top of the address space is `EFAULT`
    /// before anything is written. A backend that writes in words reads a
    /// partially covered word first and writes it back with the new bytes,
    /// so nothing may store into that word between those two steps: not the
    /// target, and not another thread or process sharing the memory (through
    /// a writable shared mapping, for example), whose store the write-back
    /// would undo. The caller ensures it.
    ///
    /// Which backends implement it: the ptrace backend (reverie-ptrace's Tool
    /// memory, through safeptrace's `PTRACE_POKEDATA` word writes, refusing
    /// Reverie's private page as every Tool write does). Every other backend
    /// keeps the default.
    ///
    /// A supported empty write returns zero without inspecting `addr`, so a
    /// Tool can ask whether the backend has the capability without touching
    /// memory. The default is unsupported, including for empty writes:
    /// `ENOSYS` means a missing backend capability, which the consuming Tool
    /// must report as a backend or Tool failure, never as a guest syscall
    /// errno.
    fn write_forced(&mut self, _addr: AddrMut<u8>, _buf: &[u8]) -> Result<usize, Errno> {
        Err(Errno::ENOSYS)
    }

    /// Atomically replaces the aligned 32-bit word at `addr` with `desired`
    /// if it holds `expected`, and returns the value the word held: the store
    /// happened exactly when that value equals `expected`. This is the
    /// compare-and-exchange Linux performs on a futex word
    /// (`futex_cmpxchg_value_locked`), with the same visibility to other
    /// threads and processes that map the word.
    ///
    /// A misaligned address is `EINVAL`, and an address that cannot be read
    /// and written is `EFAULT`, both without storing.
    ///
    /// The default is unsupported. `ENOSYS` means a missing backend
    /// capability, as for [`Self::write_with_user_access`]: the consuming Tool
    /// must not emulate it with a separate read and write.
    fn compare_exchange_u32(
        &mut self,
        _addr: AddrMut<u32>,
        _expected: u32,
        _desired: u32,
    ) -> Result<u32, Errno> {
        Err(Errno::ENOSYS)
    }

    /// Whether every byte of `[addr, addr + length)` can take a scalar
    /// store, for a memory that offers the `put_user` contract described
    /// on [`Self::write_value`]. That contract is opt-in, and overriding
    /// this method is how a memory opts in. [`ScalarDestination`] keeps
    /// the answers apart, so a memory that never agreed to the contract
    /// can't look like one that proved a destination writable.
    ///
    /// The memories that override it are the Tool memories a guest's
    /// outputs go through: ptrace's `ToolMemory` and the stack that wraps
    /// it, and the in-guest local and native memories behind their Guest
    /// wrapper. A memory that doesn't override it keeps one whole write,
    /// exactly as it behaved before the contract existed, and a caller may
    /// assume nothing more than that. The debugger's stopped-task memory
    /// is the case that matters: it exists to ignore page protection, its
    /// eight-byte poke is one `PTRACE_POKEDATA`, and splitting that poke
    /// into permission-respecting chunks would break breakpoints near a
    /// page end. KVM's `UserMemory` keeps its plain prefix write and its
    /// stack delegates to it, so a terminal `EIO` is never read before a
    /// write or presented as a fault; the atomic scalar store KVM does
    /// have belongs to its emulated provider, not to this trait.
    ///
    /// A mapping's permissions alone are not certain: a writable mapping
    /// that runs past the end of its file looks writable in the map, but
    /// the page beyond the file cannot take a store. An implementation
    /// that knows only the map therefore refuses the ranges the map
    /// excludes and answers `ScalarDestination::Rollback` for the rest.
    fn check_scalar_destination(
        &mut self,
        _addr: AddrMut<u8>,
        _length: usize,
    ) -> ScalarDestination {
        ScalarDestination::Unchecked
    }

    /// Reads exactly the number of bytes wanted by `buf`.
    fn read_exact<'a, A>(&self, addr: A, mut buf: &mut [u8]) -> Result<(), Errno>
    where
        A: Into<Addr<'a, u8>>,
    {
        let mut addr = addr.into();

        while !buf.is_empty() {
            match self.read(addr, buf)? {
                0 => break,
                n => {
                    addr = unsafe { addr.add(n) };
                    buf = &mut buf[n..];
                }
            }
        }

        if !buf.is_empty() {
            // Failed to fill the whole buffer.
            Err(Errno::EFAULT)
        } else {
            Ok(())
        }
    }

    /// Reads exactly the number of bytes wanted by `buf`, while respecting the
    /// target process's userspace memory protections.
    ///
    /// This performs one read rather than retrying a partial transfer. A short
    /// read therefore reports `EFAULT`, matching the all-or-error behavior of
    /// Linux helpers such as `copy_from_user`.
    fn read_exact_with_user_access<'a, A>(&self, addr: A, buf: &mut [u8]) -> Result<(), Errno>
    where
        A: Into<Addr<'a, u8>>,
    {
        let addr = addr.into();
        addr.as_raw().checked_add(buf.len()).ok_or(Errno::EFAULT)?;

        if self.read(addr, buf)? == buf.len() {
            Ok(())
        } else {
            Err(Errno::EFAULT)
        }
    }

    /// Reads exactly the number of bytes wanted by `buf`.
    fn write_exact(&mut self, mut addr: AddrMut<u8>, mut buf: &[u8]) -> Result<(), Errno> {
        while !buf.is_empty() {
            match self.write(addr, buf)? {
                0 => break,
                n => {
                    addr = unsafe { addr.add(n) };
                    buf = &buf[n..];
                }
            }
        }

        if !buf.is_empty() {
            // Failed to fill the whole buffer.
            Err(Errno::EFAULT)
        } else {
            Ok(())
        }
    }

    /// Reads a value at the given address.
    ///
    /// The bytes come from memory this process does not control, so `T` must
    /// be valid for every bit pattern ([`FromBytes`]) and have no padding
    /// ([`IntoBytes`]). `zerocopy`'s derives check both at compile time, and
    /// neither trait can be implemented by hand. A type with invalid bit
    /// patterns (`bool`, an enum) goes through [`Self::try_read_value`],
    /// which validates. A read of such a type through this method does not
    /// compile:
    ///
    /// ```compile_fail,E0277
    /// # use reverie_memory::{Addr, LocalMemory, MemoryAccess};
    /// let byte = 2u8;
    /// let addr: Addr<bool> = Addr::from_ptr(&byte as *const u8 as *const bool).unwrap();
    /// // A byte holding 2 is not a valid `bool`; `bool` is not `FromBytes`.
    /// let _ = LocalMemory::default().read_value(addr);
    /// ```
    fn read_value<'a, A, T>(&self, addr: A) -> Result<T, Errno>
    where
        A: Into<Addr<'a, T>>,
        T: FromBytes + IntoBytes + 'a,
    {
        let mut value = T::new_zeroed();
        self.read_exact(addr.into().cast::<u8>(), value.as_mut_bytes())?;
        Ok(value)
    }

    /// Reads a value of a type with invalid bit patterns, such as `bool` or
    /// an enum with no variant for some value of its representation, and
    /// validates it. Returns `EINVAL`, without constructing a `T`, when the
    /// bytes read are not a valid `T`.
    fn try_read_value<'a, A, T>(&self, addr: A) -> Result<T, Errno>
    where
        A: Into<Addr<'a, T>>,
        T: TryFromBytes + 'a,
    {
        let mut bytes = vec![0u8; mem::size_of::<T>()];
        self.read_exact(addr.into().cast::<u8>(), &mut bytes)?;
        T::try_read_from_bytes(&bytes).map_err(|_| Errno::EINVAL)
    }

    /// Reads a value whose type is not yet proven valid for every bit
    /// pattern.
    ///
    /// Transitional: only call sites whose type does not yet
    /// derive `FromBytes` and `IntoBytes` use this, each with a `SAFETY`
    /// comment, until they migrate to [`Self::read_value`] or
    /// [`Self::try_read_value`].
    ///
    /// # Safety
    ///
    /// Every sequence of `size_of::<T>()` bytes that `addr` can hold must
    /// form a valid and safe `T`: `T` must be a type that could soundly
    /// implement zerocopy's `FromBytes`. Examples of what that excludes, at
    /// any depth: `bool`, `char`, enums with no variant for some value of
    /// their representation (an enum with a variant for every value can be
    /// `FromBytes`), `NonZero*`, `NonNull`, references, function pointers,
    /// `Duration`, `OwnedFd` and `BorrowedFd`, and any type whose methods or
    /// `Drop` rely on its field values, such as one that frees or closes what
    /// a field names.
    unsafe fn read_value_unchecked<'a, A, T>(&self, addr: A) -> Result<T, Errno>
    where
        A: Into<Addr<'a, T>>,
        T: Sized + 'a,
    {
        let mut value = mem::MaybeUninit::<T>::uninit();

        // Zeroed in place, not by `MaybeUninit::zeroed()`: returning that
        // value would be a typed copy, which need not preserve the zeroes in
        // `T`'s padding.
        // SAFETY: `value` is a live local, valid for writes of one `T`.
        unsafe { value.as_mut_ptr().write_bytes(0, 1) };

        // SAFETY: `value` is a live, exclusively borrowed local of exactly
        // `size_of::<T>()` bytes, all initialized by the zeroing above, with
        // no copy of `value` since; `u8` has alignment 1. The slice is dropped
        // before `value` is read.
        let value_buf = unsafe {
            ::core::slice::from_raw_parts_mut(value.as_mut_ptr().cast::<u8>(), mem::size_of::<T>())
        };

        self.read_exact(addr.into().cast::<u8>(), value_buf)?;

        // SAFETY: every byte of `value` is initialized (zeroed, then
        // overwritten in full by `read_exact`, which returned `Ok`); the
        // caller guarantees that any such bytes form a valid and safe `T`.
        Ok(unsafe { value.assume_init() })
    }

    /// Writes a value to the given address.
    ///
    /// On a memory that overrides [`Self::check_scalar_destination`], a
    /// value of at most eight bytes is published as `put_user` publishes
    /// it: entirely, or not at all with `EFAULT`, even when it crosses
    /// from a writable page into one that cannot take the store
    /// (`write_value_bytes`). On any other memory it's one whole write,
    /// whatever that memory's write does. Larger values keep
    /// `copy_to_user`'s prefix semantics either way.
    ///
    /// The value's bytes are handed to the implementation and copied out, so
    /// `T` must have no padding or other uninitialized bytes ([`IntoBytes`])
    /// and no interior mutability ([`Immutable`]); `zerocopy`'s derives check
    /// both. A type that has not proven this does not compile:
    ///
    /// ```compile_fail,E0277
    /// # use reverie_memory::{AddrMut, LocalMemory, MemoryAccess};
    /// // `Immutable` holds, so the only unmet bound is `IntoBytes`, which a
    /// // type with padding cannot implement.
    /// #[derive(Clone, Copy, zerocopy::FromBytes, zerocopy::Immutable)]
    /// #[repr(C)]
    /// struct Padded { a: u8, b: u32 } // three padding bytes after `a`
    /// let mut target = [0u8; 8];
    /// let addr = AddrMut::<Padded>::from_ptr(target.as_mut_ptr().cast()).unwrap();
    /// let _ = LocalMemory::default().write_value(addr, &Padded { a: 1, b: 2 });
    /// ```
    fn write_value<'a, A, T>(&mut self, addr: A, value: &T) -> Result<(), Errno>
    where
        A: Into<AddrMut<'a, T>>,
        T: IntoBytes + Immutable + 'a,
    {
        write_value_bytes(self, addr.into().cast::<u8>(), value.as_bytes())
    }

    /// Writes a value whose type is not yet proven free of padding.
    ///
    /// Transitional: only call sites whose type does not yet
    /// derive `IntoBytes` and `Immutable` use this, each with a `SAFETY`
    /// comment, until they migrate to [`Self::write_value`].
    ///
    /// # Safety
    ///
    /// Every byte of `*value` must be initialized: `T` must have no padding
    /// (including trailing padding) and no field that can hold uninitialized
    /// bytes, and no interior mutability.
    unsafe fn write_value_unchecked<'a, A, T>(&mut self, addr: A, value: &T) -> Result<(), Errno>
    where
        A: Into<AddrMut<'a, T>>,
        T: Sized + 'a,
    {
        // SAFETY: `value` is a live shared reference to `size_of::<T>()`
        // bytes, which the caller guarantees are all initialized; `u8` has
        // alignment 1.
        let value_buf = unsafe {
            ::core::slice::from_raw_parts((value as *const T).cast::<u8>(), mem::size_of::<T>())
        };

        write_value_bytes(self, addr.into().cast::<u8>(), value_buf)
    }

    /// Reads a slice of values. Returns an error if the buffer fails to get
    /// fully filled. `T` is bounded as for [`Self::read_value`].
    fn read_values<T>(&self, addr: Addr<T>, buf: &mut [T]) -> Result<(), Errno>
    where
        T: FromBytes + IntoBytes,
    {
        self.read_exact(addr.cast::<u8>(), buf.as_mut_bytes())
    }

    /// Reads a slice of values whose type is not yet proven valid for every
    /// bit pattern. The bytes are read into a zeroed byte buffer first, so
    /// padding inside `buf` is never exposed to the implementation.
    ///
    /// Transitional, like [`Self::read_value_unchecked`].
    ///
    /// # Safety
    ///
    /// As for [`Self::read_value_unchecked`]: every sequence of
    /// `size_of::<T>()` bytes that `addr` can hold must form a valid and safe
    /// `T`, one that could soundly implement zerocopy's `FromBytes`.
    unsafe fn read_values_unchecked<T>(&self, addr: Addr<T>, buf: &mut [T]) -> Result<(), Errno>
    where
        T: Sized,
    {
        let mut bytes = vec![0u8; mem::size_of_val(buf)];
        self.read_exact(addr.cast::<u8>(), &mut bytes)?;
        // SAFETY: `bytes` holds exactly `size_of_val(buf)` initialized bytes
        // and does not overlap `buf`; `buf` is valid for writes of that many
        // bytes. The caller guarantees that each `size_of::<T>()` chunk is a
        // valid and safe `T`, so every element of `buf` is one afterwards.
        unsafe {
            core::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                buf.as_mut_ptr().cast::<u8>(),
                bytes.len(),
            );
        }
        Ok(())
    }

    /// Writes a slice of values whose type is not yet proven free of padding.
    ///
    /// Transitional, like [`Self::write_value_unchecked`].
    ///
    /// # Safety
    ///
    /// As for [`Self::write_value_unchecked`]: every byte of every element of
    /// `buf` must be initialized.
    unsafe fn write_values_unchecked<T>(&mut self, addr: AddrMut<T>, buf: &[T]) -> Result<(), Errno>
    where
        T: Sized,
    {
        // SAFETY: `buf` is a live shared borrow of `size_of_val(buf)` bytes,
        // which the caller guarantees are all initialized; `u8` has
        // alignment 1.
        let bytes = unsafe {
            ::core::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), mem::size_of_val(buf))
        };
        self.write_exact(addr.cast::<u8>(), bytes)
    }

    /// Writes a slice of values. Returns an error if the buffer fails to get
    /// fully written. `T` is bounded as for [`Self::write_value`].
    fn write_values<T>(&mut self, addr: AddrMut<T>, buf: &[T]) -> Result<(), Errno>
    where
        T: IntoBytes + Immutable,
    {
        self.write_exact(addr.cast::<u8>(), buf.as_bytes())
    }

    /// Reads memory at the given starting address while the boolean returned by
    /// the predicate `pred` is true.
    fn read_while<F>(&self, mut addr: Addr<u8>, buf: &mut [u8], mut pred: F) -> Result<usize, Errno>
    where
        F: FnMut(&[u8]) -> Option<usize>,
    {
        let mut count = 0usize;

        loop {
            let read = self.read(addr, buf)?;
            if read == 0 {
                // We hit an "EOF" (an EFAULT) and the predicate never matched.
                // The predicate should *eventually* return true, so this is
                // always an error.
                return Err(Errno::EFAULT);
            }

            if let Some(used) = pred(&buf[..read]) {
                return count.checked_add(used).ok_or(Errno::EFAULT);
            }

            // Only advance when another chunk is needed. Addresses may name
            // remote memory, so neither in-bounds pointer arithmetic nor a
            // wrapping address is valid for this traversal.
            let next = addr.as_raw().checked_add(read).ok_or(Errno::EFAULT)?;
            addr = Addr::from_raw(next).ok_or(Errno::EFAULT)?;
            count = count.checked_add(read).ok_or(Errno::EFAULT)?;
        }
    }

    /// Reads a NUL terminated string using the provided buffer to read it in
    /// chunks. Change the size of the buffer to adjust how many bytes are read
    /// at one time. Increasing the buffer size can be more efficient when
    /// reading a remote C string because it reduces the number of syscalls that
    /// are made.
    fn read_cstring_with_buf(&self, addr: Addr<u8>, buf: &mut [u8]) -> Result<CString, Errno> {
        let mut accumulator = Vec::new();

        self.read_while(addr, buf, |slice| {
            if let Some(nul) = slice.iter().position(|&b| b == 0) {
                // Stop once we find a NUL terminator.
                accumulator.extend(&slice[..nul]);
                Some(nul)
            } else {
                accumulator.extend(slice);
                None
            }
        })?;

        // unsafe is okay here; the vector is guaranteed to not contain a nul
        // byte.
        Ok(unsafe { CString::from_vec_unchecked(accumulator) })
    }

    /// Reads a null-terminated string starting at the given address.
    fn read_cstring(&self, addr: Addr<u8>) -> Result<CString, Errno> {
        // Assume most strings are smallish. We need to balance the overhead of
        // copying data vs the average length of C-strings.
        let mut buf: [u8; 512] = [0; 512];

        self.read_cstring_with_buf(addr, &mut buf)
    }

    /// Returns a struct that implements `std::io::Read`. This is useful when
    /// reading memory sequentially.
    fn reader<'a, T>(&'a self, addr: Addr<'a, T>) -> MemoryReader<'a, Self, T>
    where
        Self: Sized,
    {
        MemoryReader::new(self, addr)
    }

    /// Returns a struct that implements `std::io::Write`. This is useful when
    /// writing memory sequentially.
    fn writer<'a, T>(&'a mut self, addr: AddrMut<'a, T>) -> MemoryWriter<'a, Self, T>
    where
        Self: Sized,
    {
        MemoryWriter::new(self, addr)
    }
}

/// Linux's `MADV_POPULATE_WRITE` advice (`include/uapi/asm-generic/mman-common.h`).
pub const MADV_POPULATE_WRITE: usize = 23;

/// `MADV_POPULATE_WRITE` as the certain check behind
/// [`MemoryAccess::check_scalar_destination`] for a memory in the calling
/// process. `madvise` issues that one syscall with the page-aligned range
/// this computes, through whatever mechanism the memory already uses for
/// its kernel copies.
///
/// Populating for write faults each page in exactly as the store itself
/// would, without changing a byte, which is what makes the answer
/// certain: a write-only page passes although no read of it could, and a
/// writable mapping past the end of its file fails although its map entry
/// says writable. `ENOMEM` and `EFAULT` mean the store would fault, and
/// a native invoker's mapping guard answering `EPERM` fails closed the
/// same way, so those become `EFAULT`. `EINVAL` needs one more question,
/// because it covers both a page that doesn't allow writing and a kernel
/// without this advice. A zero-length probe answers it: a kernel with
/// the advice accepts the empty range, so the full range's `EINVAL` is
/// the page itself and the store is refused with `EFAULT` before a byte
/// is written. Only when the probe also answers `EINVAL` is the advice
/// missing, and only then does this fall back to the rollback form.
/// The bound that remains is a write-only split on a kernel without populate,
/// which rollback can't read; supported hosts have had the advice since
/// 5.14. Ownership failures don't come through this helper, because the
/// memory checks its owner first.
pub fn populate_write_destination(
    addr: AddrMut<u8>,
    length: usize,
    mut madvise: impl FnMut(usize, usize) -> Result<usize, Errno>,
) -> ScalarDestination {
    let page = page_size();
    let start = addr.as_raw() & !(page - 1);
    let Some(end) = addr
        .as_raw()
        .checked_add(length)
        .and_then(|end| end.checked_add(page - 1))
        .map(|end| end & !(page - 1))
    else {
        return ScalarDestination::Refused(Errno::EFAULT);
    };
    match madvise(start, end - start) {
        Ok(_) => ScalarDestination::Writable,
        Err(Errno::EINVAL) if madvise(start, 0) == Err(Errno::EINVAL) => {
            ScalarDestination::Rollback
        }
        Err(_) => ScalarDestination::Refused(Errno::EFAULT),
    }
}

/// The host's page size from `AT_PAGESZ`, read with raw syscalls into a
/// stack buffer and cached only once a valid entry was read. This runs
/// inside in-guest runtimes, where a dynamic libc call can run guest code
/// and a heap allocation can land in the guest's heap, so it allocates
/// nothing and interposes nothing. A failed open isn't cached: a chroot
/// without /proc shouldn't pin the fallback for the process's life.
pub fn page_size() -> usize {
    // Miri models a 4K page and supports no inline assembly, so there's
    // no kernel to ask and the raw syscalls in unsafe.rs can't run there.
    #[cfg(miri)]
    return 4096;
    #[cfg(not(miri))]
    {
        static PAGE_SIZE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let cached = PAGE_SIZE.load(std::sync::atomic::Ordering::Relaxed);
        if cached != 0 {
            return cached;
        }
        let Some(size) = r#unsafe::auxv_page_size() else {
            return 4096;
        };
        PAGE_SIZE.store(size, std::sync::atomic::Ordering::Relaxed);
        size
    }
}

/// The largest value the kernel publishes with one `put_user` store.
const PUT_USER_MAX: usize = 8;

/// The store behind [`MemoryAccess::write_value`]. A scalar of at most
/// eight bytes lands whole or not at all, including when it crosses a
/// page: Linux's `put_user` is one store, so a fault on the second page
/// leaves the first page's bytes as they were, where a plain copy would
/// leave its transferred prefix behind. Larger values keep
/// `copy_to_user`'s prefix semantics, and a copy inside one page is
/// already whole, because the page either takes it or does not.
///
/// The crossing case first asks
/// [`MemoryAccess::check_scalar_destination`]. A memory that cannot
/// decide gets the rollback form: the original bytes of each page are
/// read before anything is written, so an unbacked page (a writable
/// mapping past the end of its file, for instance) faults on the read,
/// and a page that reads but will not take the store has the earlier
/// page put back before the fault is reported. Another writer that
/// stores into the same bytes between those steps can still lose its
/// store, as it can with the word writes of
/// [`MemoryAccess::write_forced`]; the caller keeps the target stopped.
fn write_value_bytes<M: MemoryAccess + ?Sized>(
    memory: &mut M,
    addr: AddrMut<u8>,
    bytes: &[u8],
) -> Result<(), Errno> {
    let start = addr.as_raw();
    if bytes.len() <= 1 || bytes.len() > PUT_USER_MAX {
        return memory.write_exact(addr, bytes);
    }
    let page = page_size();
    if (start & (page - 1)) + bytes.len() <= page {
        return memory.write_exact(addr, bytes);
    }
    start.checked_add(bytes.len()).ok_or(Errno::EFAULT)?;
    match memory.check_scalar_destination(addr, bytes.len()) {
        ScalarDestination::Unchecked | ScalarDestination::Writable => {
            return memory.write_exact(addr, bytes);
        }
        ScalarDestination::Refused(error) => return Err(error),
        ScalarDestination::Rollback => {}
    }
    // At most eight bytes cross at most one boundary.
    let split = page - (start & (page - 1));
    let chunks = [(start, &bytes[..split]), (start + split, &bytes[split..])];
    let mut originals = [[0u8; PUT_USER_MAX]; 2];
    for ((at, chunk), original) in chunks.iter().zip(&mut originals) {
        let at = Addr::<u8>::from_raw(*at).ok_or(Errno::EFAULT)?;
        // The backend's errno stands. A terminal failure isn't an
        // ordinary fault, and only the backend knows which of its errors
        // mean the destination can't take the store.
        memory.read_exact(at, &mut original[..chunk.len()])?;
    }
    for (index, (at, chunk)) in chunks.iter().enumerate() {
        let at = AddrMut::<u8>::from_raw(*at).ok_or(Errno::EFAULT)?;
        if let Err(error) = memory.write_exact(at, chunk) {
            for ((earlier, written), original) in chunks[..index].iter().zip(&originals) {
                if let Some(earlier) = AddrMut::<u8>::from_raw(*earlier) {
                    // The fault is the answer either way. A rollback that
                    // also fails means the page changed under a stopped
                    // target, and no errno names that better.
                    let _ = memory.write_exact(earlier, &original[..written.len()]);
                }
            }
            return Err(error);
        }
    }
    Ok(())
}

/// A wrapper around both an address space and a pointer for sequential reads.
pub struct MemoryReader<'a, M, T> {
    memory: &'a M,

    addr: Addr<'a, T>,
}

impl<'a, M, T> MemoryReader<'a, M, T> {
    /// Creates a new `MemoryReader`. All reads will start at `addr`. It is the
    /// callers job to avoid buffer overruns.
    pub fn new(memory: &'a M, addr: Addr<'a, T>) -> Self {
        MemoryReader { memory, addr }
    }
}

impl<'a, M, T> MemoryReader<'a, M, T>
where
    M: MemoryAccess,
    T: FromBytes + IntoBytes,
{
    /// Reads a single typed value from the buffer.
    pub fn read_value(&mut self) -> Result<T, Errno> {
        let value = self.memory.read_value(self.addr)?;
        self.addr = unsafe { self.addr.add(1) };
        Ok(value)
    }
}

impl<'a, M> io::Read for MemoryReader<'a, M, u8>
where
    M: MemoryAccess,
{
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = self.memory.read(self.addr, buf)?;

        self.addr = unsafe { self.addr.add(count) };

        Ok(count)
    }
}

/// A wrapper around both an address space and a pointer for sequential writes.
pub struct MemoryWriter<'a, M, T> {
    memory: &'a mut M,

    addr: AddrMut<'a, T>,
}

impl<'a, M, T> MemoryWriter<'a, M, T> {
    /// Creates a new `MemoryWriter`. All writes will start at `addr`. It is the
    /// callers job to avoid buffer overruns.
    pub fn new(memory: &'a mut M, addr: AddrMut<'a, T>) -> Self {
        MemoryWriter { memory, addr }
    }
}

impl<'a, M, T> MemoryWriter<'a, M, T>
where
    M: MemoryAccess,
    T: IntoBytes + Immutable,
{
    /// Reads a single typed value from the buffer.
    pub fn write_value(&mut self, value: &T) -> Result<(), Errno> {
        self.memory.write_value(self.addr, value)?;
        self.addr = unsafe { self.addr.add(1) };
        Ok(())
    }
}

impl<'a, M> io::Write for MemoryWriter<'a, M, u8>
where
    M: MemoryAccess,
{
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let count = self.memory.write(self.addr, buf)?;

        self.addr = unsafe { self.addr.add(count) };

        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        // Flush doesn't make any sense when writing to memory.
        Ok(())
    }
}

/// Compile-time guard, built by every Buck and Cargo build of this crate:
/// types with invalid bit patterns must never implement `FromBytes`, the
/// bound that admits a type to `read_value`'s unvalidated read; such types go
/// through `try_read_value`, which validates. If one of these types ever
/// implemented `FromBytes`, both `AmbiguousIfFromBytes` impls would apply to
/// it and the call below would stop resolving, failing the build. (The
/// `compile_fail,E0277` examples on `read_value` and `write_value` check the
/// API itself, but only Cargo runs doctests; Buck builds no doctest target.)
const _: fn() = || {
    trait AmbiguousIfFromBytes<Marker> {
        fn check() {}
    }
    impl<T: ?Sized> AmbiguousIfFromBytes<()> for T {}
    struct ImplementsFromBytes;
    impl<T: ?Sized + FromBytes> AmbiguousIfFromBytes<ImplementsFromBytes> for T {}

    <bool as AmbiguousIfFromBytes<_>>::check();
    <char as AmbiguousIfFromBytes<_>>::check();
    <core::num::NonZeroU32 as AmbiguousIfFromBytes<_>>::check();
    <&'static u8 as AmbiguousIfFromBytes<_>>::check();
};

/// Tests of the typed value copies: the bounded `read_value`, `read_values`,
/// `write_value` and `write_values`, `try_read_value`, and the four
/// `*_unchecked` methods. They issue no syscalls, so they also run under
/// Miri, which checks that no step reads an uninitialized byte: CI runs the
/// whole crate's tests as `reverie-memory-unittest-miri`, and Cargo runs them
/// with `cargo +nightly miri test -p reverie-memory --lib`. The tests that
/// issue real syscalls, which Miri cannot execute, are ignored under Miri.
#[cfg(test)]
mod value_probe_tests {
    use std::cell::Cell;

    use super::*;

    /// Copies through Rust references to memory in this process, like
    /// `LocalMemory`, but in safe code and without syscalls, so Miri can run
    /// it. A read copies at most `readable` bytes in total, then returns 0,
    /// as a remote read does at an unmapped page. Before each read it sums
    /// the destination bytes it was handed, and before each write the source
    /// bytes: safe code may read both, so the caller must hand over
    /// initialized bytes.
    struct InProcess {
        readable: Cell<usize>,
        destination_sum: Cell<u64>,
        source_sum: u64,
    }

    impl InProcess {
        fn new() -> Self {
            Self::with_readable(usize::MAX)
        }

        fn with_readable(readable: usize) -> Self {
            Self {
                readable: Cell::new(readable),
                destination_sum: Cell::new(0),
                source_sum: 0,
            }
        }
    }

    impl MemoryAccess for InProcess {
        fn read_remote_vectored(
            &self,
            read_from: &[RemoteIoVec],
            write_to: &mut [io::IoSliceMut],
        ) -> Result<usize, Errno> {
            let sum = write_to
                .iter()
                .flat_map(|to| to.iter())
                .map(|&byte| u64::from(byte))
                .sum::<u64>();
            self.destination_sum.set(self.destination_sum.get() + sum);
            let mut copied = 0;
            for (from, to) in read_from.iter().zip(write_to.iter_mut()) {
                let length = from
                    .length()
                    .min(to.len())
                    .min(self.readable.get() - copied);
                // SAFETY: the tests name only live buffers of this process,
                // whose addresses `Addr::as_raw` exposed, and no `&mut` to
                // them is live during the call.
                let source = unsafe {
                    core::slice::from_raw_parts(
                        core::ptr::with_exposed_provenance::<u8>(from.address()),
                        length,
                    )
                };
                to[..length].copy_from_slice(source);
                copied += length;
            }
            self.readable.set(self.readable.get() - copied);
            Ok(copied)
        }

        fn write_remote_vectored(
            &mut self,
            read_from: &[io::IoSlice],
            write_to: &[RemoteIoVec],
        ) -> Result<usize, Errno> {
            self.source_sum += read_from
                .iter()
                .flat_map(|from| from.iter())
                .map(|&byte| u64::from(byte))
                .sum::<u64>();
            let mut copied = 0;
            for (from, to) in read_from.iter().zip(write_to) {
                let length = from.len().min(to.length());
                // SAFETY: as in `read_remote_vectored`; the destination buffers are
                // not otherwise borrowed during the call.
                let target = unsafe {
                    core::slice::from_raw_parts_mut(
                        core::ptr::with_exposed_provenance_mut::<u8>(to.address()),
                        length,
                    )
                };
                target.copy_from_slice(&from[..length]);
                copied += length;
            }
            Ok(copied)
        }
    }

    /// A guest ABI struct declared the way the bounded methods require:
    /// `repr(C)`, with what would otherwise be padding spelled out as a
    /// field, so the derives can prove every byte is initialized.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable)]
    #[repr(C)]
    struct Explicit {
        a: u8,
        reserved: [u8; 3],
        b: u32,
    }

    #[test]
    fn read_value_builds_types_valid_for_every_bit_pattern() {
        let backing = [2u8, 0x34, 0x12, 0xff];
        let memory = InProcess::new();

        let byte: u8 = memory
            .read_value(Addr::from_ptr(backing.as_ptr()).unwrap())
            .unwrap();
        assert_eq!(byte, 2, "a u8 admits the byte 2");

        let word: u32 = memory
            .read_value(Addr::from_ptr(backing.as_ptr().cast::<u32>()).unwrap())
            .unwrap();
        assert_eq!(
            word,
            u32::from_ne_bytes(backing),
            "all four bytes are copied"
        );

        let mut values = [0u16; 2];
        memory
            .read_values(
                Addr::from_ptr(backing.as_ptr().cast::<u16>()).unwrap(),
                &mut values,
            )
            .unwrap();
        let expected = [
            u16::from_ne_bytes([backing[0], backing[1]]),
            u16::from_ne_bytes([backing[2], backing[3]]),
        ];
        assert_eq!(values, expected, "read_values fills the whole buffer");
    }

    #[test]
    fn write_value_hands_over_only_initialized_bytes() {
        let mut target = [0u8; 8];
        let mut memory = InProcess::new();
        let value = Explicit {
            a: 1,
            reserved: [0; 3],
            b: 2,
        };

        memory
            .write_value(
                AddrMut::from_ptr(target.as_mut_ptr().cast::<Explicit>()).unwrap(),
                &value,
            )
            .unwrap();
        assert_eq!(memory.source_sum, 3, "the implementation saw exactly 1 + 2");

        let read_back: Explicit = memory
            .read_value(Addr::from_ptr(target.as_ptr().cast::<Explicit>()).unwrap())
            .unwrap();
        assert_eq!(read_back, value, "the bytes round-trip");

        memory
            .write_values(
                AddrMut::from_ptr(target.as_mut_ptr().cast::<u32>()).unwrap(),
                &[7u32, 9],
            )
            .unwrap();
        assert_eq!(
            memory.source_sum,
            3 + 7 + 9,
            "write_values hands over every byte"
        );
    }

    /// `repr(C)` with 3 padding bytes after `tag` and 2 trailing: 12 bytes, 7
    /// of them fields.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct Padded {
        tag: u8,
        word: u32,
        half: u16,
    }

    const PADDED: Padded = Padded {
        tag: 0x11,
        word: 0x2233_4455,
        half: 0x6677,
    };

    /// The guest bytes of `PADDED`, with 0xee in every padding position.
    fn padded_bytes() -> [u8; 12] {
        let mut bytes = [0xee; 12];
        bytes[0] = PADDED.tag;
        bytes[4..8].copy_from_slice(&PADDED.word.to_ne_bytes());
        bytes[8..10].copy_from_slice(&PADDED.half.to_ne_bytes());
        bytes
    }

    /// `repr(C)` with no padding: 8 bytes, all fields.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct Unpadded {
        word: u32,
        low: u16,
        high: u16,
    }

    #[test]
    fn read_value_unchecked_reads_a_padded_struct_through_initialized_bytes() {
        let backing = padded_bytes();
        assert_eq!(mem::size_of::<Padded>(), backing.len());
        let memory = InProcess::new();
        let at = Addr::from_ptr(backing.as_ptr().cast::<Padded>()).unwrap();

        // SAFETY: `Padded` has only integer fields, so any 12 bytes are a
        // valid and safe `Padded`.
        let value = unsafe { memory.read_value_unchecked(at) };

        assert_eq!(value, Ok(PADDED), "every field is read from its offset");
        assert_eq!(
            memory.destination_sum.get(),
            0,
            "the bytes handed to the read are initialized, and zero"
        );
    }

    #[test]
    fn read_values_unchecked_reads_padded_structs_through_initialized_bytes() {
        let backing = [padded_bytes(), padded_bytes()].concat();
        let memory = InProcess::new();
        let at = Addr::from_ptr(backing.as_ptr().cast::<Padded>()).unwrap();
        let mut values = [Padded {
            tag: 0,
            word: 0,
            half: 0,
        }; 2];

        // SAFETY: as above, any bytes are a valid and safe `Padded`.
        let result = unsafe { memory.read_values_unchecked(at, &mut values) };

        assert_eq!(result, Ok(()));
        assert_eq!(values, [PADDED; 2]);
        assert_eq!(
            memory.destination_sum.get(),
            0,
            "staged through zeroed bytes"
        );
    }

    #[test]
    fn unchecked_reads_stop_with_efault_at_a_short_read() {
        // Seven of `Padded`'s twelve bytes are readable.
        let backing = padded_bytes();
        let memory = InProcess::with_readable(7);
        let at = Addr::from_ptr(backing.as_ptr().cast::<Padded>()).unwrap();
        // SAFETY: as above.
        let value = unsafe { memory.read_value_unchecked(at) };
        assert_eq!(value, Err(Errno::EFAULT), "a short read builds no value");

        // A sentinel unlike the guest's value, so a partial or complete copy
        // into the destination would show.
        let sentinel = Padded {
            tag: 0x5a,
            word: 0x0bad_f00d,
            half: 0x1357,
        };
        let memory = InProcess::with_readable(7);
        let mut values = [sentinel; 1];
        // SAFETY: as above.
        let result = unsafe { memory.read_values_unchecked(at, &mut values) };
        assert_eq!(result, Err(Errno::EFAULT));
        assert_eq!(
            values,
            [sentinel],
            "a short read leaves the destination unchanged"
        );
    }

    #[test]
    fn unchecked_writes_round_trip_through_unchecked_reads() {
        let value = Unpadded {
            word: 0x0102_0304,
            low: 0x0506,
            high: 0x0708,
        };
        let mut memory = InProcess::new();
        let mut guest = [0u8; 16];
        let first = AddrMut::from_ptr(guest.as_mut_ptr().cast::<Unpadded>()).unwrap();

        // SAFETY: `Unpadded` has no padding and only integer fields, so every
        // byte of `value` is initialized.
        let wrote = unsafe { memory.write_value_unchecked(first, &value) };
        assert_eq!(wrote, Ok(()));
        let second = AddrMut::from_ptr(guest[8..].as_mut_ptr().cast::<Unpadded>()).unwrap();
        // SAFETY: as for the write above, for each element.
        let wrote = unsafe { memory.write_values_unchecked(second, &[value]) };
        assert_eq!(wrote, Ok(()));

        let expected = [
            &value.word.to_ne_bytes()[..],
            &value.low.to_ne_bytes(),
            &value.high.to_ne_bytes(),
        ]
        .concat();
        assert_eq!(guest[..8], expected[..], "write_value_unchecked bytes");
        assert_eq!(guest[8..], expected[..], "write_values_unchecked bytes");

        let at = Addr::from_ptr(guest.as_ptr().cast::<Unpadded>()).unwrap();
        // SAFETY: `Unpadded` has only integer fields, so any bytes are a valid
        // and safe `Unpadded`.
        assert_eq!(unsafe { memory.read_value_unchecked(at) }, Ok(value));
        let mut both = [Unpadded {
            word: 0,
            low: 0,
            high: 0,
        }; 2];
        // SAFETY: as above.
        let read = unsafe { memory.read_values_unchecked(at, &mut both) };
        assert_eq!(read, Ok(()));
        assert_eq!(both, [value; 2]);
    }

    #[test]
    fn try_read_value_rejects_invalid_bit_patterns() {
        // A `bool` is 0 or 1; 2 is not a valid `bool`.
        let backing = [2u8, 1, 0];
        let memory = InProcess::new();
        let at = |index: usize| Addr::from_ptr(backing[index..].as_ptr().cast::<bool>()).unwrap();

        assert_eq!(
            memory.try_read_value(at(0)),
            Err(Errno::EINVAL),
            "the byte 2 is not a bool, so no bool is built"
        );
        assert_eq!(memory.try_read_value(at(1)), Ok(true), "the byte 1 is true");
        assert_eq!(
            memory.try_read_value(at(2)),
            Ok(false),
            "the byte 0 is false"
        );
    }
}

/// The default `read` and `write`, and `AddrSlice`, name remote memory by
/// number: they form no Rust reference to it, so an address with nothing
/// mapped in this process is fine to pass. These tests also run under Miri
/// (`reverie-memory-unittest-miri`), which reports any reference formed to
/// such an address.
#[cfg(test)]
mod remote_range_tests {
    use std::cell::RefCell;

    use super::*;

    /// Records the remote ranges it is handed, without touching them, and
    /// fails every copy.
    #[derive(Default)]
    struct Recorder {
        ranges: RefCell<Vec<(usize, usize)>>,
    }

    impl MemoryAccess for Recorder {
        fn read_remote_vectored(
            &self,
            read_from: &[RemoteIoVec],
            _: &mut [io::IoSliceMut],
        ) -> Result<usize, Errno> {
            let ranges = read_from
                .iter()
                .map(|range| (range.address(), range.length()));
            self.ranges.borrow_mut().extend(ranges);
            Err(Errno::EFAULT)
        }

        fn write_remote_vectored(
            &mut self,
            _: &[io::IoSlice],
            write_to: &[RemoteIoVec],
        ) -> Result<usize, Errno> {
            let ranges = write_to
                .iter()
                .map(|range| (range.address(), range.length()));
            self.ranges.borrow_mut().extend(ranges);
            Err(Errno::EFAULT)
        }
    }

    #[test]
    fn default_read_and_write_pass_unmapped_addresses_by_number() {
        let mut memory = Recorder::default();
        let mut buf = [0u8; 16];
        let unmapped = Addr::<u8>::from_raw(0x1000).unwrap();
        assert_eq!(memory.read(unmapped, &mut buf), Err(Errno::EFAULT));
        let unmapped = AddrMut::<u8>::from_raw(0x2000).unwrap();
        assert_eq!(memory.write(unmapped, &[1, 2, 3]), Err(Errno::EFAULT));
        assert_eq!(*memory.ranges.borrow(), [(0x1000, 16), (0x2000, 3)]);
    }

    #[test]
    fn a_wrapping_range_is_refused_before_the_backend() {
        let memory = Recorder::default();
        let mut buf = [0u8; 16];
        let near_the_top = Addr::<u8>::from_raw(usize::MAX - 3).unwrap();
        assert_eq!(memory.read(near_the_top, &mut buf), Err(Errno::EFAULT));
        assert!(memory.ranges.borrow().is_empty(), "the backend saw nothing");
    }

    #[test]
    fn address_slices_split_at_a_page_boundary_by_number() {
        let slice = AddrSlice::new(Addr::<u8>::from_raw(0x1ffc).unwrap(), 8);
        let (first, second) = slice.split_at_page_boundary().unwrap();
        assert_eq!(first.remote_iovec(), RemoteIoVec::from_raw(0x1ffc, 4));
        assert_eq!(second.remote_iovec(), RemoteIoVec::from_raw(0x2000, 4));
    }
}

#[cfg(test)]
mod user_access_default_tests {
    use super::*;
    struct LegacyWriter {
        calls: usize,
    }
    impl MemoryAccess for LegacyWriter {
        fn read_remote_vectored(
            &self,
            _: &[RemoteIoVec],
            _: &mut [io::IoSliceMut],
        ) -> Result<usize, Errno> {
            panic!("copyout must not probe memory")
        }
        fn write_remote_vectored(
            &mut self,
            _: &[io::IoSlice],
            _: &[RemoteIoVec],
        ) -> Result<usize, Errno> {
            panic!("new capability must not fall back to vectored debugger writes")
        }
        fn write(&mut self, _: AddrMut<u8>, bytes: &[u8]) -> Result<usize, Errno> {
            self.calls += 1;
            Ok(bytes.len())
        }
    }
    #[test]
    fn unsupported_user_copy_never_falls_back_to_debugger_write() {
        let mut memory = LegacyWriter { calls: 0 };
        let address = AddrMut::from_raw(usize::MAX).unwrap();
        for bytes in [&[][..], &[1, 2, 3, 4, 5, 6, 7][..], &[0; 8][..]] {
            assert_eq!(
                memory.write_with_user_access(address, bytes),
                Err(Errno::ENOSYS)
            );
            assert_eq!(memory.calls, 0);
        }
        assert_eq!(memory.write(address, &[0; 8]), Ok(8));
        assert_eq!(memory.calls, 1);
    }
}

#[cfg(test)]
mod native_user_write_tests {
    use super::*;

    #[test]
    fn native_user_write_default_refuses_without_using_ordinary_memory_access() {
        struct Unsupported;
        impl MemoryAccess for Unsupported {
            fn read_remote_vectored(
                &self,
                _: &[RemoteIoVec],
                _: &mut [io::IoSliceMut],
            ) -> Result<usize, Errno> {
                panic!("native write must not call ordinary read");
            }

            fn write_remote_vectored(
                &mut self,
                _: &[io::IoSlice],
                _: &[RemoteIoVec],
            ) -> Result<usize, Errno> {
                panic!("native write must not call ordinary write");
            }
        }

        let mut memory = Unsupported;
        let local = [io::IoSlice::new(b"newbytes")];
        let target = [0xa5; 8];
        let remote = [RemoteIoVec::new(AddrMut::from_ptr(target.as_ptr()).unwrap(), 8).unwrap()];
        let result = memory.write_native_user_vectored(1, &local, &remote);
        assert_eq!(result, Err(Errno::EOPNOTSUPP));
        assert_eq!(Errno::EOPNOTSUPP, Errno::new(libc::ENOTSUP));
        assert_eq!(target, [0xa5; 8]);
    }
}

#[cfg(test)]
mod compare_exchange_default_tests {
    use super::*;

    #[test]
    fn compare_exchange_default_refuses_without_using_ordinary_memory_access() {
        struct Unsupported;
        impl MemoryAccess for Unsupported {
            fn read_remote_vectored(
                &self,
                _: &[RemoteIoVec],
                _: &mut [io::IoSliceMut],
            ) -> Result<usize, Errno> {
                panic!("compare-exchange must not fall back to a read");
            }

            fn write_remote_vectored(
                &mut self,
                _: &[io::IoSlice],
                _: &[RemoteIoVec],
            ) -> Result<usize, Errno> {
                panic!("compare-exchange must not fall back to a write");
            }
        }

        let word = 7u32;
        let address = AddrMut::from_ptr(&word as *const u32).unwrap();
        assert_eq!(
            Unsupported.compare_exchange_u32(address, 7, 8),
            Err(Errno::ENOSYS)
        );
        assert_eq!(word, 7);
    }
}

/// The legacy pair's defaults pass each slice's range to the numeric pair by
/// number. (An implementation without the numeric pair does not compile: see
/// the trait's `compile_fail` example.)
#[cfg(test)]
mod legacy_default_tests {
    use std::cell::RefCell;

    use super::*;

    /// Records the numeric ranges it receives and copies nothing.
    #[derive(Default)]
    struct Recorder {
        seen: RefCell<Vec<(usize, usize)>>,
    }

    impl MemoryAccess for Recorder {
        fn read_remote_vectored(
            &self,
            read_from: &[RemoteIoVec],
            _write_to: &mut [io::IoSliceMut],
        ) -> Result<usize, Errno> {
            let mut seen = self.seen.borrow_mut();
            seen.extend(
                read_from
                    .iter()
                    .map(|range| (range.address(), range.length())),
            );
            Ok(0)
        }

        fn write_remote_vectored(
            &mut self,
            _read_from: &[io::IoSlice],
            write_to: &[RemoteIoVec],
        ) -> Result<usize, Errno> {
            let seen = self.seen.get_mut();
            seen.extend(
                write_to
                    .iter()
                    .map(|range| (range.address(), range.length())),
            );
            Ok(0)
        }
    }

    #[test]
    fn the_legacy_defaults_pass_each_slice_by_number() {
        let first = [1u8, 2, 3];
        let second = [4u8; 5];
        let mut buf = [0u8; 8];
        let recorder = Recorder::default();
        let from = [io::IoSlice::new(&first), io::IoSlice::new(&second)];
        assert_eq!(
            recorder.read_vectored(&from, &mut [io::IoSliceMut::new(&mut buf)]),
            Ok(0)
        );
        let expected = vec![
            (first.as_ptr().expose_provenance(), 3),
            (second.as_ptr().expose_provenance(), 5),
        ];
        assert_eq!(*recorder.seen.borrow(), expected);

        let mut recorder = Recorder::default();
        let mut target = [0u8; 2];
        let target_at = target.as_ptr().expose_provenance();
        let mut to = [io::IoSliceMut::new(&mut target)];
        assert_eq!(
            recorder.write_vectored(&[io::IoSlice::new(&first)], &mut to),
            Ok(0)
        );
        assert_eq!(*recorder.seen.borrow(), vec![(target_at, 2)]);
    }

    #[test]
    // Issues real syscalls, which Miri cannot run, so the Miri build leaves it out.
    #[cfg(not(miri))]
    fn the_legacy_defaults_reach_a_numeric_implementation() {
        let source = [5u8, 6];
        let mut buf = [0u8; 2];
        let from = [io::IoSlice::new(&source)];
        let mut to = [io::IoSliceMut::new(&mut buf)];
        assert_eq!(LocalMemory::new().read_vectored(&from, &mut to), Ok(2));
        assert_eq!(buf, [5, 6]);
    }
}

#[cfg(test)]
mod forced_write_default_tests {
    use super::*;

    #[test]
    fn forced_write_default_refuses_without_using_ordinary_memory_access() {
        struct Unsupported;
        impl MemoryAccess for Unsupported {
            fn read_remote_vectored(
                &self,
                _: &[RemoteIoVec],
                _: &mut [io::IoSliceMut],
            ) -> Result<usize, Errno> {
                panic!("a forced write must not fall back to a read");
            }

            fn write_remote_vectored(
                &mut self,
                _: &[io::IoSlice],
                _: &[RemoteIoVec],
            ) -> Result<usize, Errno> {
                panic!("a forced write must not fall back to a write");
            }
        }

        let target = [0xa5_u8; 8];
        let address = AddrMut::from_ptr(target.as_ptr()).unwrap();
        // Unsupported, including for the empty write a Tool asks the
        // capability question with.
        assert_eq!(Unsupported.write_forced(address, &[]), Err(Errno::ENOSYS));
        assert_eq!(
            Unsupported.write_forced(address, b"newbytes"),
            Err(Errno::ENOSYS)
        );
        assert_eq!(target, [0xa5; 8]);
    }
}

#[cfg(test)]
mod scalar_rollback_tests {
    use std::cell::RefCell;

    use super::*;

    /// Two pages by number, each with its own read and write answer, and
    /// no certain destination check: the rollback form is what runs. A
    /// page copy is whole, as a kernel copy inside one page is.
    struct Pages {
        bytes: RefCell<Vec<u8>>,
        base: usize,
        readable: [bool; 2],
        writable: [bool; 2],
        writes: RefCell<Vec<(usize, usize)>>,
        read_error: Option<Errno>,
    }

    impl Pages {
        fn new(readable: [bool; 2], writable: [bool; 2]) -> Self {
            Self {
                bytes: RefCell::new(vec![0xa5; page_size() * 2]),
                base: page_size() * 16,
                readable,
                writable,
                writes: RefCell::default(),
                read_error: None,
            }
        }

        fn page(&self, address: usize) -> usize {
            (address - self.base) / page_size()
        }
    }

    impl MemoryAccess for Pages {
        fn check_scalar_destination(
            &mut self,
            _addr: AddrMut<u8>,
            _length: usize,
        ) -> ScalarDestination {
            ScalarDestination::Rollback
        }

        fn read_remote_vectored(
            &self,
            read_from: &[RemoteIoVec],
            write_to: &mut [io::IoSliceMut],
        ) -> Result<usize, Errno> {
            if let Some(error) = self.read_error {
                return Err(error);
            }
            let mut copied = 0;
            for (from, to) in read_from.iter().zip(write_to.iter_mut()) {
                if !self.readable[self.page(from.address())] {
                    return if copied == 0 {
                        Err(Errno::EFAULT)
                    } else {
                        Ok(copied)
                    };
                }
                let length = from.length().min(to.len());
                let at = from.address() - self.base;
                to[..length].copy_from_slice(&self.bytes.borrow()[at..at + length]);
                copied += length;
            }
            Ok(copied)
        }

        fn write_remote_vectored(
            &mut self,
            read_from: &[io::IoSlice],
            write_to: &[RemoteIoVec],
        ) -> Result<usize, Errno> {
            let mut copied = 0;
            for (from, to) in read_from.iter().zip(write_to) {
                if !self.writable[self.page(to.address())] {
                    return if copied == 0 {
                        Err(Errno::EFAULT)
                    } else {
                        Ok(copied)
                    };
                }
                let length = from.len().min(to.length());
                let at = to.address() - self.base;
                self.bytes.borrow_mut()[at..at + length].copy_from_slice(&from[..length]);
                self.writes.borrow_mut().push((to.address(), length));
                copied += length;
            }
            Ok(copied)
        }
    }

    #[test]
    fn an_uncertain_split_scalar_rolls_its_first_page_back() {
        // Read-only second page: the first page is written, then put back.
        let mut memory = Pages::new([true, true], [true, false]);
        let start = memory.base + page_size() - 2;
        assert_eq!(
            memory.write_value(AddrMut::<u8>::from_raw(start).unwrap().cast::<u32>(), &0u32),
            Err(Errno::EFAULT)
        );
        assert!(memory.bytes.borrow().iter().all(|&byte| byte == 0xa5));
        assert_eq!(
            *memory.writes.borrow(),
            vec![(start, 2), (start, 2)],
            "the store and its rollback"
        );

        // Unbacked second page: the read faults before anything is written.
        let mut memory = Pages::new([true, false], [true, true]);
        let start = memory.base + page_size() - 1;
        assert_eq!(
            memory.write_value(AddrMut::<u8>::from_raw(start).unwrap().cast::<u32>(), &0u32),
            Err(Errno::EFAULT)
        );
        assert!(memory.bytes.borrow().iter().all(|&byte| byte == 0xa5));
        assert!(memory.writes.borrow().is_empty());

        // Both pages take it, and a value inside one page is not probed.
        let mut memory = Pages::new([true, true], [true, true]);
        let start = memory.base + page_size() - 3;
        assert_eq!(
            memory.write_value(AddrMut::<u8>::from_raw(start).unwrap().cast::<u64>(), &0u64),
            Ok(())
        );
        assert_eq!(
            &memory.bytes.borrow()[page_size() - 3..page_size() + 5],
            &[0; 8]
        );
        let mut unreadable = Pages::new([false, false], [true, true]);
        assert_eq!(
            unreadable.write_value(
                AddrMut::<u8>::from_raw(unreadable.base + 8)
                    .unwrap()
                    .cast::<u32>(),
                &0u32
            ),
            Ok(())
        );
    }

    /// A backend failure isn't a fault, and the exact boundaries are the
    /// ones ptrace's deleted helper test pinned.
    #[test]
    fn backend_errors_stand_and_boundaries_are_exact() {
        let mut memory = Pages::new([true, true], [true, true]);
        memory.read_error = Some(Errno::EIO);
        assert_eq!(
            memory.write_value(
                AddrMut::<u8>::from_raw(memory.base + page_size() - 2)
                    .unwrap()
                    .cast::<u32>(),
                &0u32
            ),
            Err(Errno::EIO)
        );
        assert!(memory.writes.borrow().is_empty());

        // Inside one page, the destination is never even read: the last
        // byte, and a word ending exactly at the boundary.
        let mut memory = Pages::new([false, false], [true, true]);
        assert_eq!(
            memory.write_value(
                AddrMut::<u8>::from_raw(memory.base + page_size() - 1)
                    .unwrap()
                    .cast::<u8>(),
                &0u8
            ),
            Ok(())
        );
        assert_eq!(
            memory.write_value(
                AddrMut::<u8>::from_raw(memory.base + page_size() - 8)
                    .unwrap()
                    .cast::<u64>(),
                &0u64
            ),
            Ok(())
        );
        // Two bytes at the last byte do cross, so the unreadable pages fault.
        assert_eq!(
            memory.write_value(
                AddrMut::<u8>::from_raw(memory.base + page_size() - 1)
                    .unwrap()
                    .cast::<u16>(),
                &0u16
            ),
            Err(Errno::EFAULT)
        );
    }

    /// Only EINVAL falls back, because only it can mean a store Linux
    /// would accept. A guard's EPERM and the kernel's backing failures
    /// stay faults.
    #[test]
    fn only_einval_falls_back_to_rollback() {
        let at = AddrMut::<u8>::from_raw(page_size() * 4 - 2).unwrap();
        for (error, expected) in [
            (Errno::EPERM, ScalarDestination::Refused(Errno::EFAULT)),
            (Errno::ENOMEM, ScalarDestination::Refused(Errno::EFAULT)),
            (Errno::EFAULT, ScalarDestination::Refused(Errno::EFAULT)),
            (Errno::EIO, ScalarDestination::Refused(Errno::EFAULT)),
        ] {
            assert_eq!(
                populate_write_destination(at, 4, |_, _| Err(error)),
                expected,
                "{error:?}"
            );
        }
        assert_eq!(
            populate_write_destination(at, 4, |_, _| Ok(0)),
            ScalarDestination::Writable
        );
        // A kernel without the advice refuses the zero-length probe too,
        // and that's the only EINVAL that falls back. The cases above
        // answer the probe with the same error, so a read-only page on a
        // modern kernel is the closure below: full length EINVAL, zero
        // length success, no writes.
        assert_eq!(
            populate_write_destination(at, 4, |_, length| {
                if length == 0 {
                    Ok(0)
                } else {
                    Err(Errno::EINVAL)
                }
            }),
            ScalarDestination::Refused(Errno::EFAULT)
        );
        assert_eq!(
            populate_write_destination(at, 4, |_, _| Err(Errno::EINVAL)),
            ScalarDestination::Rollback
        );
    }
}
