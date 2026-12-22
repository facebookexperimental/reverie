/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

use core::fmt;
use core::marker::PhantomData;
use core::ptr::NonNull;

/// An address to some immutable memory. We don't know where the memory lives;
/// it can be either in the current process or a another process.
#[repr(transparent)]
pub struct Addr<'a, T> {
    // This is our non-null pointer. Since this may not point to memory in the
    // same process, we need to be very careful to never dereference this.
    inner: NonNull<T>,
    _p: PhantomData<&'a T>,
}

impl<'a, T> From<usize> for Addr<'a, T> {
    fn from(raw: usize) -> Self {
        Self::from_raw(raw).unwrap()
    }
}

// These traits describe numeric address identity, not the remote pointee.
// Deriving them would unnecessarily require T: Copy/Clone/Eq/Ord.
impl<T> Copy for Addr<'_, T> {}
impl<T> Clone for Addr<'_, T> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<T> PartialEq for Addr<'_, T> {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}
impl<T> Eq for Addr<'_, T> {}
impl<T> PartialOrd for Addr<'_, T> {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl<T> Ord for Addr<'_, T> {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.inner.cmp(&other.inner)
    }
}

impl<'a, T> Addr<'a, T> {
    /// Construct an address pointing to mutable data from a raw u64. Useful for
    /// converting a syscall register to a pointer.
    pub fn from_raw(raw: usize) -> Option<Self> {
        if raw == 0 {
            None
        } else {
            Some(unsafe { Self::from_raw_unchecked(raw) })
        }
    }

    /// Creates an address pointing to mutable data from a raw pointer. If the
    /// pointer is null, then `None` will be returned.
    pub fn from_ptr(r: *const T) -> Option<Self> {
        NonNull::new(r as *mut T).map(|p| Self {
            inner: p,
            _p: PhantomData,
        })
    }

    /// Construct an address from a raw u64 without checking if it is null.
    ///
    /// # Safety
    ///
    /// `raw` must be non-zero.
    pub unsafe fn from_raw_unchecked(raw: usize) -> Self {
        unsafe {
            Self {
                inner: NonNull::new_unchecked(raw as *mut T),
                _p: PhantomData,
            }
        }
    }

    /// Casts this pointer to a mutable pointer.
    ///
    /// # Safety
    ///
    /// This method is unsafe for numerous reasons.
    pub unsafe fn into_mut(self) -> AddrMut<'a, T> {
        AddrMut {
            inner: self.inner,
            _p: PhantomData,
        }
    }

    /// Returns a raw pointer.
    ///
    /// # Safety
    ///
    /// This method is unsafe because the pointer returned by this function
    /// should never be dereferenced as it could point to memory outside of the
    /// current address space.
    #[allow(clippy::wrong_self_convention)]
    pub unsafe fn as_ptr(self) -> *const T {
        self.inner.as_ptr()
    }

    /// Returns the raw integer value of the address.
    #[allow(clippy::wrong_self_convention)]
    pub fn as_raw(self) -> usize {
        self.inner.as_ptr() as usize
    }

    /// Casts the address into an address of another type.
    pub fn cast<U>(self) -> Addr<'a, U> {
        Addr {
            inner: self.inner.cast(),
            _p: PhantomData,
        }
    }

    /// Returns a new address relative to the current address + `count *
    /// size_of::<T>()`, computed with wrapping arithmetic: the address need
    /// not lie in any allocation of this process.
    ///
    /// # Safety
    ///
    /// The new address must not be zero.
    pub unsafe fn offset(self, count: isize) -> Self {
        // SAFETY: the caller guarantees the wrapped address is nonzero.
        // `wrapping_offset` itself is safe for any address.
        unsafe {
            Self {
                inner: NonNull::new_unchecked(self.inner.as_ptr().wrapping_offset(count)),
                _p: PhantomData,
            }
        }
    }

    /// Returns a new address plus `count * size_of::<T>()`, as for
    /// [`Self::offset`].
    ///
    /// # Safety
    ///
    /// The new address must not be zero.
    #[allow(clippy::should_implement_trait)]
    pub unsafe fn add(self, count: usize) -> Self {
        unsafe { self.offset(count as isize) }
    }
}

impl<'a, T> From<&'a T> for Addr<'a, T> {
    fn from(inner: &'a T) -> Self {
        Self {
            inner: NonNull::from(inner),
            _p: PhantomData,
        }
    }
}

impl<'a, T> fmt::Debug for Addr<'a, T> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Pointer::fmt(&self.inner, f)
    }
}

impl<'a, T> fmt::Display for Addr<'a, T> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Pointer::fmt(&self.inner, f)
    }
}

impl<'a, T> fmt::Pointer for Addr<'a, T> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Pointer::fmt(&self.inner, f)
    }
}

/// An address to some mutable memory. We don't know where the memory lives; it
/// can be either in the current process or a another process.
#[repr(transparent)]
pub struct AddrMut<'a, T> {
    // This is our non-null pointer. Since this may not point to memory in the
    // same process, we need to be very careful to never dereference this.
    inner: NonNull<T>,
    _p: PhantomData<&'a mut T>,
}

// These traits describe numeric address identity, not the remote pointee.
// Deriving them would unnecessarily require T: Copy/Clone/Eq/Ord.
impl<T> Copy for AddrMut<'_, T> {}
impl<T> Clone for AddrMut<'_, T> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<T> PartialEq for AddrMut<'_, T> {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}
impl<T> Eq for AddrMut<'_, T> {}
impl<T> PartialOrd for AddrMut<'_, T> {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl<T> Ord for AddrMut<'_, T> {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.inner.cmp(&other.inner)
    }
}

impl<'a, T> AddrMut<'a, T> {
    /// Construct an address from a raw `usize`. Useful for converting a syscall
    /// register to a pointer. If the raw value is 0, then `None` is returned.
    pub fn from_raw(raw: usize) -> Option<Self> {
        if raw == 0 {
            None
        } else {
            Some(unsafe { Self::from_raw_unchecked(raw) })
        }
    }

    /// Creates an address from a raw pointer. If the pointer is null, then
    /// `None` will be returned.
    pub fn from_ptr(r: *const T) -> Option<Self> {
        NonNull::new(r as *mut T).map(|p| Self {
            inner: p,
            _p: PhantomData,
        })
    }

    /// Construct an address from a raw u64 without checking if it is null.
    ///
    /// # Safety
    ///
    /// `raw` must be non-zero.
    pub unsafe fn from_raw_unchecked(raw: usize) -> Self {
        unsafe {
            Self {
                inner: NonNull::new_unchecked(raw as *mut T),
                _p: PhantomData,
            }
        }
    }

    /// Returns a raw mutable pointer.
    ///
    /// # Safety
    ///
    /// This method is unsafe because the pointer returned by this function
    /// should never be dereferenced as it could point to memory outside of the
    /// current address space.
    #[allow(clippy::wrong_self_convention)]
    pub unsafe fn as_mut_ptr(self) -> *mut T {
        self.inner.as_ptr()
    }

    /// Returns the raw integer value of the address.
    #[allow(clippy::wrong_self_convention)]
    pub fn as_raw(self) -> usize {
        self.inner.as_ptr() as usize
    }

    /// Casts the address into an address of another type.
    pub fn cast<U>(self) -> AddrMut<'a, U> {
        AddrMut {
            inner: self.inner.cast(),
            _p: PhantomData,
        }
    }

    /// Returns a new address relative to the current address + `count *
    /// size_of::<T>()`, computed with wrapping arithmetic: the address need
    /// not lie in any allocation of this process.
    ///
    /// # Safety
    ///
    /// The new address must not be zero.
    pub unsafe fn offset(self, count: isize) -> Self {
        // SAFETY: the caller guarantees the wrapped address is nonzero.
        // `wrapping_offset` itself is safe for any address.
        unsafe {
            Self {
                inner: NonNull::new_unchecked(self.inner.as_ptr().wrapping_offset(count)),
                _p: PhantomData,
            }
        }
    }

    /// Returns a new address plus `count * size_of::<T>()`, as for
    /// [`Self::offset`].
    ///
    /// # Safety
    ///
    /// The new address must not be zero.
    #[allow(clippy::should_implement_trait)]
    pub unsafe fn add(self, count: usize) -> Self {
        unsafe { self.offset(count as isize) }
    }
}

impl<'a, T> From<AddrMut<'a, T>> for Addr<'a, T> {
    fn from(addr: AddrMut<'a, T>) -> Self {
        Self {
            inner: addr.inner,
            _p: PhantomData,
        }
    }
}

impl<'a, T> From<&'a T> for AddrMut<'a, T> {
    fn from(inner: &'a T) -> Self {
        Self {
            inner: NonNull::from(inner),
            _p: PhantomData,
        }
    }
}

impl<'a, T> fmt::Debug for AddrMut<'a, T> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Pointer::fmt(&self.inner, f)
    }
}

impl<'a, T> fmt::Display for AddrMut<'a, T> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Pointer::fmt(&self.inner, f)
    }
}

impl<'a, T> fmt::Pointer for AddrMut<'a, T> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Pointer::fmt(&self.inner, f)
    }
}

unsafe impl<'a, T> Send for Addr<'a, T> where T: Send {}
unsafe impl<'a, T> Send for AddrMut<'a, T> where T: Send {}

/// A slice of some read-only memory, by its start address and length. The
/// memory can be in this process or in another process; this forms no Rust
/// reference to it.
#[derive(Copy, Clone)]
pub struct AddrSlice<'a, T> {
    addr: Addr<'a, T>,
    len: usize,
}

impl<'a, T> AddrSlice<'a, T> {
    /// Creates the slice from its start address and its length in elements.
    /// Nothing is read: the slice is only a numeric range.
    pub fn new(addr: Addr<'a, T>, len: usize) -> Self {
        Self { addr, len }
    }

    /// The slice's start address.
    pub fn addr(&self) -> Addr<'a, T> {
        self.addr
    }

    /// Divides one slice into two at an index. Panics if `mid > len`, or if
    /// the second half would start at address zero.
    pub fn split_at(&self, mid: usize) -> (Self, Self) {
        assert!(mid <= self.len, "mid > len");
        let rest = Addr::from_raw(element_address::<T>(self.addr.as_raw(), mid))
            .expect("the second half of an address slice starts at a nonzero address");
        (
            Self {
                addr: self.addr,
                len: mid,
            },
            Self {
                addr: rest,
                len: self.len - mid,
            },
        )
    }

    /// Returns the number of elements in the slice.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns true if the slice is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl<'a> AddrSlice<'a, u8> {
    /// The slice as a numeric range for [`crate::MemoryAccess::read_remote_vectored`].
    /// `EFAULT` if it wraps around the address space.
    pub fn remote_iovec(&self) -> Result<crate::RemoteIoVec, syscalls::Errno> {
        crate::RemoteIoVec::from_addr(self.addr, self.len)
    }

    /// Splits the slice at the next page boundary if the slice spans two pages.
    /// Returns `None` if the slice does not span two pages, including when it
    /// starts in the last page of the address space, where no boundary
    /// follows. Thus, both slices are guaranteed to be non-empty. Never
    /// panics; a slice that wraps around the address space can still split,
    /// and the half that wraps is refused by [`Self::remote_iovec`].
    pub fn split_at_page_boundary(&self) -> Option<(Self, Self)> {
        let offset = bytes_to_next_page(self.addr.as_raw())?;
        (offset < self.len).then(|| self.split_at(offset))
    }
}

/// A slice of some writable memory, by its start address and length. The
/// memory can be in this process or in another process; this forms no Rust
/// reference to it.
pub struct AddrSliceMut<'a, T> {
    addr: AddrMut<'a, T>,
    len: usize,
}

impl<'a, T> AddrSliceMut<'a, T> {
    /// Creates the slice from its start address and its length in elements.
    /// Nothing is accessed: the slice is only a numeric range.
    pub fn new(addr: AddrMut<'a, T>, len: usize) -> Self {
        Self { addr, len }
    }

    /// The slice's start address.
    pub fn addr(&self) -> AddrMut<'a, T> {
        self.addr
    }

    /// Divides one slice into two at an index. Panics if `mid > len`, or if
    /// the second half would start at address zero.
    pub fn split_at(&'a mut self, mid: usize) -> (Self, Self) {
        assert!(mid <= self.len, "mid > len");
        let rest = AddrMut::from_raw(element_address::<T>(self.addr.as_raw(), mid))
            .expect("the second half of an address slice starts at a nonzero address");
        (
            Self {
                addr: self.addr,
                len: mid,
            },
            Self {
                addr: rest,
                len: self.len - mid,
            },
        )
    }

    /// Returns the number of elements in the slice.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns true if the slice is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl<'a> AddrSliceMut<'a, u8> {
    /// The slice as a numeric range for [`crate::MemoryAccess::write_remote_vectored`].
    /// `EFAULT` if it wraps around the address space.
    pub fn remote_iovec(&self) -> Result<crate::RemoteIoVec, syscalls::Errno> {
        crate::RemoteIoVec::new(self.addr, self.len)
    }

    /// Splits the slice at the next page boundary if the slice spans two pages,
    /// as for [`AddrSlice::split_at_page_boundary`].
    pub fn split_at_page_boundary(&'a mut self) -> Option<(Self, Self)> {
        let offset = bytes_to_next_page(self.addr.as_raw())?;
        (offset < self.len).then(|| self.split_at(offset))
    }
}

/// The address of element `index` of an array of `T` starting at `start`,
/// wrapping on overflow; no pointer is formed.
fn element_address<T>(start: usize, index: usize) -> usize {
    start.wrapping_add(index.wrapping_mul(core::mem::size_of::<T>()))
}

/// The number of bytes from `addr` to the next page boundary above it: from 1
/// to the page size, which is the result when `addr` is itself on a boundary.
/// `None` in the last page of the address space, where no boundary follows.
fn bytes_to_next_page(addr: usize) -> Option<usize> {
    const PAGE_SIZE: usize = 0x1000;
    let next_page = (addr | (PAGE_SIZE - 1)).checked_add(1)?;
    Some(next_page - addr)
}

#[cfg(test)]
mod test {
    use core::mem::align_of;
    use core::mem::size_of;

    use super::*;

    #[test]
    fn test_bytes_to_next_page() {
        // An address on a boundary is a whole page from the next one.
        assert_eq!(bytes_to_next_page(0x1000), Some(0x1000));
        assert_eq!(bytes_to_next_page(0x0), Some(0x1000));
        assert_eq!(bytes_to_next_page(0x1), Some(0xfff));
        assert_eq!(bytes_to_next_page(0x1234), Some(0xdcc));
        // The last byte below the last page is one byte from its boundary.
        assert_eq!(bytes_to_next_page(usize::MAX - 0x1000), Some(1));
        // No boundary follows any address in the last page.
        assert_eq!(bytes_to_next_page(usize::MAX - 0xfff), None);
        assert_eq!(bytes_to_next_page(usize::MAX - 3), None);
        assert_eq!(bytes_to_next_page(usize::MAX), None);
    }

    fn byte_range(slice: &AddrSlice<u8>) -> (usize, usize) {
        (slice.addr().as_raw(), slice.len())
    }

    fn byte_range_mut(slice: &AddrSliceMut<u8>) -> (usize, usize) {
        (slice.addr().as_raw(), slice.len())
    }

    #[test]
    fn page_splitting_near_the_top_of_the_address_space_never_panics() {
        let last_page = usize::MAX - 0xfff;
        // (start, length, the expected split as two (start, length) ranges).
        let cases = [
            // Wholly inside the last page: no boundary follows, no split.
            (usize::MAX - 31, 16, None),
            // Empty slices never split, even at the top.
            (usize::MAX, 0, None),
            (last_page, 0, None),
            // Wraps around inside the last page: no split; the wrap is
            // refused by `remote_iovec` below.
            (usize::MAX - 3, 16, None),
            // Crosses into the last page: splits at its first byte.
            (
                last_page - 8,
                16,
                Some(((last_page - 8, 8), (last_page, 8))),
            ),
            // Crosses into the last page and wraps around: splits, and only
            // the second half wraps.
            (
                last_page - 4,
                0x2000,
                Some(((last_page - 4, 4), (last_page, 0x1ffc))),
            ),
        ];
        for (start, len, expected) in cases {
            let slice = AddrSlice::new(Addr::<u8>::from_raw(start).unwrap(), len);
            let split = slice.split_at_page_boundary();
            assert_eq!(
                split.map(|(a, b)| (byte_range(&a), byte_range(&b))),
                expected,
                "AddrSlice at {start:#x}, length {len}"
            );

            let mut slice = AddrSliceMut::new(AddrMut::<u8>::from_raw(start).unwrap(), len);
            let split = slice.split_at_page_boundary();
            assert_eq!(
                split.map(|(a, b)| (byte_range_mut(&a), byte_range_mut(&b))),
                expected,
                "AddrSliceMut at {start:#x}, length {len}"
            );
        }
    }

    #[test]
    fn only_the_wrapping_part_of_a_range_is_refused() {
        let wraps = AddrSlice::new(Addr::<u8>::from_raw(usize::MAX - 3).unwrap(), 16);
        assert_eq!(wraps.remote_iovec(), Err(syscalls::Errno::EFAULT));
        let wraps = AddrSliceMut::new(AddrMut::<u8>::from_raw(usize::MAX - 3).unwrap(), 16);
        assert_eq!(wraps.remote_iovec(), Err(syscalls::Errno::EFAULT));

        let last_page = usize::MAX - 0xfff;
        let slice = AddrSlice::new(Addr::<u8>::from_raw(last_page - 4).unwrap(), 0x2000);
        let (first, second) = slice.split_at_page_boundary().unwrap();
        assert_eq!(
            first.remote_iovec(),
            crate::RemoteIoVec::from_raw(last_page - 4, 4)
        );
        assert_eq!(second.remote_iovec(), Err(syscalls::Errno::EFAULT));

        // A range in the last page that does not wrap is a valid number.
        let top = AddrSlice::new(Addr::<u8>::from_raw(usize::MAX - 31).unwrap(), 16);
        assert_eq!(
            top.remote_iovec(),
            crate::RemoteIoVec::from_raw(usize::MAX - 31, 16)
        );
    }

    #[test]
    fn test_addr() {
        // Ensure that we haven't perturbed the size or alignment of the
        // address. We rely on the fact that it is the same size as a regular
        // pointer.
        assert_eq!(size_of::<Addr<u8>>(), size_of::<*const u8>());
        assert_eq!(size_of::<Addr<u8>>(), size_of::<&u8>());
        assert_eq!(size_of::<Option<Addr<u8>>>(), size_of::<*const u8>());
        assert_eq!(size_of::<Option<Addr<u8>>>(), size_of::<&u8>());
        assert_eq!(align_of::<Option<Addr<u8>>>(), align_of::<*const u8>());
        assert_eq!(align_of::<Option<Addr<u8>>>(), align_of::<&u8>());

        assert_eq!(Addr::<u8>::from_raw(0), None);

        // Test comparison operators.
        assert_eq!(
            Addr::<u8>::from_raw(0xdeadbeef),
            Addr::<u8>::from_raw(0xdeadbeef)
        );
        assert_ne!(
            Addr::<u8>::from_raw(0xdeadbeef),
            Addr::<u8>::from_raw(0xbaadf00d)
        );
        assert!(Addr::<u8>::from_raw(0x1000).unwrap() < Addr::<u8>::from_raw(0x1001).unwrap());

        assert_eq!(
            format!("{:p}", Addr::<u8>::from_raw(0x1000).unwrap()),
            "0x1000"
        );
    }

    #[test]
    fn test_addr_slice_size() {
        // Ensure that we haven't purturbed the size. We rely on the fact that
        // it is the same size as a regular slice.
        assert_eq!(size_of::<AddrSlice<u8>>(), size_of::<&[u8]>());
        assert_eq!(size_of::<Option<AddrSlice<u8>>>(), size_of::<&[u8]>());
        assert_eq!(size_of::<AddrSliceMut<u8>>(), size_of::<&mut [u8]>());
        assert_eq!(
            size_of::<Option<AddrSliceMut<u8>>>(),
            size_of::<&mut [u8]>()
        );
    }
}

#[cfg(test)]
mod pointer_identity_traits {
    use super::*;

    // No Copy, Clone, Eq or Ord; there is no real pointee at these addresses.
    struct Opaque;

    fn clone_only<T: Clone>(value: &T) -> T {
        value.clone()
    }

    #[test]
    fn address_traits_never_require_or_access_pointee() {
        let a = Addr::<Opaque>::from_raw(0x1000).unwrap();
        let a_copy = a;
        assert_eq!(a, clone_only(&a_copy));
        let b = Addr::<Opaque>::from_raw(0x2000).unwrap();
        assert!(a < b);
        assert_eq!(a.partial_cmp(&b), Some(core::cmp::Ordering::Less));
        let a = AddrMut::<Opaque>::from_raw(0x1000).unwrap();
        let a_copy = a;
        assert_eq!(a, clone_only(&a_copy));
        let b = AddrMut::<Opaque>::from_raw(0x2000).unwrap();
        assert!(a < b);
        assert_eq!(a.partial_cmp(&b), Some(core::cmp::Ordering::Less));
        let immutable: Addr<Opaque> = a.into();
        assert_eq!(immutable.as_raw(), 0x1000);
        assert_eq!(a.cast::<u8>().as_raw(), 0x1000);
    }
}
