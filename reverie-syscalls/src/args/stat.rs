/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Serialization support for stat structs.

use serde::Deserialize;
use serde::Serialize;

/// A serializable version of `libc::stat`.
#[cfg(target_arch = "x86_64")]
#[derive(Serialize, Deserialize, Copy, Clone, Eq, PartialEq, Debug)]
#[serde(remote = "libc::stat")]
#[repr(C)]
#[allow(missing_docs)]
pub struct StatBuf {
    pub st_dev: libc::dev_t,
    pub st_ino: libc::ino64_t,
    pub st_nlink: libc::nlink_t,
    pub st_mode: libc::mode_t,
    pub st_uid: libc::uid_t,
    pub st_gid: libc::gid_t,
    #[serde(getter = "unused")]
    __pad0: libc::c_int,
    pub st_rdev: libc::dev_t,
    pub st_size: libc::off_t,
    pub st_blksize: libc::blksize_t,
    pub st_blocks: libc::blkcnt64_t,
    pub st_atime: i64,
    pub st_atime_nsec: i64,
    pub st_mtime: i64,
    pub st_mtime_nsec: i64,
    pub st_ctime: i64,
    pub st_ctime_nsec: i64,
    #[serde(getter = "unused")]
    __unused: [i64; 3],
}

/// A serializable version of `libc::stat`.
#[cfg(target_arch = "aarch64")]
#[derive(Serialize, Deserialize, Copy, Clone, Eq, PartialEq, Debug)]
#[serde(remote = "libc::stat")]
#[repr(C)]
#[allow(missing_docs)]
pub struct StatBuf {
    pub st_dev: libc::dev_t,
    pub st_ino: libc::ino_t,
    pub st_mode: libc::c_uint,
    pub st_nlink: libc::nlink_t,
    pub st_uid: libc::uid_t,
    pub st_gid: libc::gid_t,
    pub st_rdev: libc::dev_t,
    #[serde(getter = "unused")]
    __pad1: libc::c_ulong,
    pub st_size: libc::off64_t,
    pub st_blksize: libc::c_int,
    #[serde(getter = "unused")]
    __pad2: libc::c_int,
    pub st_blocks: libc::c_long,
    pub st_atime: libc::time_t,
    pub st_atime_nsec: libc::c_long,
    pub st_mtime: libc::time_t,
    pub st_mtime_nsec: libc::c_long,
    pub st_ctime: libc::time_t,
    pub st_ctime_nsec: libc::c_long,
    #[serde(getter = "unused")]
    __unused4: libc::c_uint,
    #[serde(getter = "unused")]
    __unused5: libc::c_uint,
}

fn unused<T: Default>(_stat: &libc::stat) -> T {
    T::default()
}

/// A serializable version of `libc::statx_timestamp`.
#[derive(Serialize, Deserialize, Copy, Clone, Eq, PartialEq, Debug)]
#[repr(C)]
#[allow(missing_docs)]
pub struct StatxTimestamp {
    pub tv_sec: i64,
    pub tv_nsec: u32,
    #[serde(skip)]
    __statx_timestamp_pad1: [i32; 1],
}

/// Copies every named field. The padding word is zero: libc keeps its own
/// private and `MaybeUninit`, so it is never read, and `serde(skip)` above
/// never records it.
#[cfg(not(target_env = "musl"))]
impl From<libc::statx_timestamp> for StatxTimestamp {
    fn from(buf: libc::statx_timestamp) -> StatxTimestamp {
        StatxTimestamp {
            tv_sec: buf.tv_sec,
            tv_nsec: buf.tv_nsec,
            __statx_timestamp_pad1: [0],
        }
    }
}

/// A serializable version of `libc::statx`.
#[derive(Serialize, Deserialize, Copy, Clone, Eq, PartialEq, Debug)]
#[repr(C)]
#[allow(missing_docs)]
pub struct StatxBuf {
    pub stx_mask: u32,
    pub stx_blksize: u32,
    pub stx_attributes: u64,
    pub stx_nlink: u32,
    pub stx_uid: u32,
    pub stx_gid: u32,
    pub stx_mode: u16,
    #[serde(skip)]
    __statx_pad1: [u16; 1],
    pub stx_ino: u64,
    pub stx_size: u64,
    pub stx_blocks: u64,
    pub stx_attributes_mask: u64,
    pub stx_atime: StatxTimestamp,
    pub stx_btime: StatxTimestamp,
    pub stx_ctime: StatxTimestamp,
    pub stx_mtime: StatxTimestamp,
    pub stx_rdev_major: u32,
    pub stx_rdev_minor: u32,
    pub stx_dev_major: u32,
    pub stx_dev_minor: u32,
    pub stx_mnt_id: u64,
    // Kernel fields added after this mirror was first written, in their
    // kernel positions. `serde(skip)` keeps the recorded form exactly as
    // it was, so no recording changes shape; a value held in memory keeps
    // them, and a deserialized one reads them as zero.
    #[serde(skip)]
    pub stx_dio_mem_align: u32,
    #[serde(skip)]
    pub stx_dio_offset_align: u32,
    #[serde(skip)]
    pub stx_subvol: u64,
    #[serde(skip)]
    pub stx_atomic_write_unit_min: u32,
    #[serde(skip)]
    pub stx_atomic_write_unit_max: u32,
    #[serde(skip)]
    pub stx_atomic_write_segments_max: u32,
    #[serde(skip)]
    pub stx_dio_read_offset_align: u32,
    #[serde(skip)]
    pub stx_atomic_write_unit_max_opt: u32,
    #[serde(skip)]
    __statx_pad2: [u32; 1],
    #[serde(skip)]
    __statx_pad3: [u64; 8],
}

/// Copies every field libc publishes, by name, including the direct-I/O
/// alignment, subvolume and atomic-write fields after `stx_mnt_id`. Those
/// answers travel with bits in `stx_mask` (`STATX_DIOALIGN` and onward), so
/// dropping them while keeping the mask would report values the mirror no
/// longer holds. Only true padding comes out zero: libc keeps its own
/// padding private and `MaybeUninit`, so it is never read here.
#[cfg(not(target_env = "musl"))]
impl From<libc::statx> for StatxBuf {
    fn from(buf: libc::statx) -> StatxBuf {
        StatxBuf {
            stx_mask: buf.stx_mask,
            stx_blksize: buf.stx_blksize,
            stx_attributes: buf.stx_attributes,
            stx_nlink: buf.stx_nlink,
            stx_uid: buf.stx_uid,
            stx_gid: buf.stx_gid,
            stx_mode: buf.stx_mode,
            __statx_pad1: [0],
            stx_ino: buf.stx_ino,
            stx_size: buf.stx_size,
            stx_blocks: buf.stx_blocks,
            stx_attributes_mask: buf.stx_attributes_mask,
            stx_atime: buf.stx_atime.into(),
            stx_btime: buf.stx_btime.into(),
            stx_ctime: buf.stx_ctime.into(),
            stx_mtime: buf.stx_mtime.into(),
            stx_rdev_major: buf.stx_rdev_major,
            stx_rdev_minor: buf.stx_rdev_minor,
            stx_dev_major: buf.stx_dev_major,
            stx_dev_minor: buf.stx_dev_minor,
            stx_mnt_id: buf.stx_mnt_id,
            stx_dio_mem_align: buf.stx_dio_mem_align,
            stx_dio_offset_align: buf.stx_dio_offset_align,
            stx_subvol: buf.stx_subvol,
            stx_atomic_write_unit_min: buf.stx_atomic_write_unit_min,
            stx_atomic_write_unit_max: buf.stx_atomic_write_unit_max,
            stx_atomic_write_segments_max: buf.stx_atomic_write_segments_max,
            stx_dio_read_offset_align: buf.stx_dio_read_offset_align,
            stx_atomic_write_unit_max_opt: buf.stx_atomic_write_unit_max_opt,
            __statx_pad2: [0],
            __statx_pad3: [0; 8],
        }
    }
}

#[cfg(test)]
mod tests {
    use core::mem::align_of;
    use core::mem::size_of;

    use super::*;

    #[test]
    fn sizes() {
        assert_eq!(size_of::<StatBuf>(), size_of::<libc::stat>());
        #[cfg(not(target_env = "musl"))]
        assert_eq!(size_of::<StatxBuf>(), size_of::<libc::statx>());
        #[cfg(not(target_env = "musl"))]
        assert_eq!(
            size_of::<StatxTimestamp>(),
            size_of::<libc::statx_timestamp>()
        );
    }

    /// Every public field survives the conversion to `libc::stat`, which
    /// deserializing a recorded `stat` result (`#[serde(with = "StatBuf")]`)
    /// performs. Each field gets a distinct value, so a swapped or dropped
    /// field fails.
    #[test]
    fn a_stat_buffer_converts_field_for_field() {
        #[cfg(target_arch = "x86_64")]
        let buf = StatBuf {
            st_dev: 1,
            st_ino: 2,
            st_nlink: 4,
            st_mode: 3,
            st_uid: 5,
            st_gid: 6,
            __pad0: 0,
            st_rdev: 7,
            st_size: 8,
            st_blksize: 9,
            st_blocks: 10,
            st_atime: 11,
            st_atime_nsec: 12,
            st_mtime: 13,
            st_mtime_nsec: 14,
            st_ctime: 15,
            st_ctime_nsec: 16,
            __unused: [0; 3],
        };
        #[cfg(target_arch = "aarch64")]
        let buf = StatBuf {
            st_dev: 1,
            st_ino: 2,
            st_mode: 3,
            st_nlink: 4,
            st_uid: 5,
            st_gid: 6,
            st_rdev: 7,
            __pad1: 0,
            st_size: 8,
            st_blksize: 9,
            __pad2: 0,
            st_blocks: 10,
            st_atime: 11,
            st_atime_nsec: 12,
            st_mtime: 13,
            st_mtime_nsec: 14,
            st_ctime: 15,
            st_ctime_nsec: 16,
            __unused4: 0,
            __unused5: 0,
        };
        let stat = libc::stat::from(buf);
        assert_eq!(
            (stat.st_dev, stat.st_ino, stat.st_mode, stat.st_nlink),
            (1, 2, 3, 4)
        );
        assert_eq!((stat.st_uid, stat.st_gid, stat.st_rdev), (5, 6, 7));
        assert_eq!((stat.st_size, stat.st_blksize, stat.st_blocks), (8, 9, 10));
        assert_eq!(
            (
                stat.st_atime,
                stat.st_atime_nsec,
                stat.st_mtime,
                stat.st_mtime_nsec
            ),
            (11, 12, 13, 14)
        );
        assert_eq!((stat.st_ctime, stat.st_ctime_nsec), (15, 16));
    }

    /// Every field libc publishes survives the conversion from libc's
    /// `statx` (and its four `statx_timestamp`s), and true padding comes
    /// out zero. Each field gets a distinct value, so a swapped or dropped
    /// one fails, and `stx_mask` carries the bits for the fields after
    /// `stx_mnt_id`, as the kernel sets them together. libc's value is made
    /// by the conversion the other way, from a mirror whose pad fields are
    /// NOT zero, so libc's padding holds non-zero bytes. A conversion that
    /// carried those bytes into the mirror's pads, as the earlier transmute
    /// did, fails the last assertion just as surely as one that drops a
    /// published field.
    #[cfg(not(target_env = "musl"))]
    #[test]
    fn a_libc_statx_converts_field_for_field() {
        let timestamp = |tv_sec, tv_nsec, pad| StatxTimestamp {
            tv_sec,
            tv_nsec,
            __statx_timestamp_pad1: [pad],
        };
        let statx = |pad1, pad2, pad3, timestamp_pad| StatxBuf {
            // STATX_DIOALIGN | STATX_SUBVOL | STATX_WRITE_ATOMIC |
            // STATX_DIO_READ_ALIGN, the bits for the fields below.
            stx_mask: 8192 | 32768 | 65536 | 131072,
            stx_blksize: 2,
            stx_attributes: 3,
            stx_nlink: 4,
            stx_uid: 5,
            stx_gid: 6,
            stx_mode: 7,
            __statx_pad1: [pad1],
            stx_ino: 8,
            stx_size: 9,
            stx_blocks: 10,
            stx_attributes_mask: 11,
            stx_atime: timestamp(12, 13, timestamp_pad),
            stx_btime: timestamp(14, 15, timestamp_pad),
            stx_ctime: timestamp(16, 17, timestamp_pad),
            stx_mtime: timestamp(18, 19, timestamp_pad),
            stx_rdev_major: 20,
            stx_rdev_minor: 21,
            stx_dev_major: 22,
            stx_dev_minor: 23,
            stx_mnt_id: 24,
            stx_dio_mem_align: 25,
            stx_dio_offset_align: 26,
            stx_subvol: 27,
            stx_atomic_write_unit_min: 28,
            stx_atomic_write_unit_max: 29,
            stx_atomic_write_segments_max: 30,
            stx_dio_read_offset_align: 31,
            stx_atomic_write_unit_max_opt: 32,
            __statx_pad2: pad2,
            __statx_pad3: pad3,
        };
        let padded = statx(0xa5a5, [0x5a5a_5a5a], [0x0123_4567_89ab_cdef; 8], -1);
        let expected = statx(0, [0], [0; 8], 0);
        let libc_statx = libc::statx::from(padded);
        assert_eq!(
            (
                libc_statx.stx_mode,
                libc_statx.stx_mnt_id,
                libc_statx.stx_mtime.tv_nsec
            ),
            (7, 24, 19),
            "libc's value should hold the mirror's fields"
        );
        assert_eq!(
            (
                libc_statx.stx_dio_mem_align,
                libc_statx.stx_dio_offset_align,
                libc_statx.stx_subvol,
                libc_statx.stx_atomic_write_unit_max_opt
            ),
            (25, 26, 27, 32),
            "libc's value should hold the fields after stx_mnt_id too"
        );
        let converted = StatxBuf::from(libc_statx);
        assert_eq!(converted, expected);
        // Back the other way, the alignment answers are still there under
        // the mask that promised them.
        let back = libc::statx::from(converted);
        assert_eq!(
            (
                back.stx_mask & 8192,
                back.stx_dio_mem_align,
                back.stx_dio_offset_align,
                back.stx_dio_read_offset_align
            ),
            (8192, 25, 26, 31)
        );
    }

    #[test]
    fn alignment() {
        assert_eq!(align_of::<StatBuf>(), align_of::<libc::stat>());
        #[cfg(not(target_env = "musl"))]
        assert_eq!(align_of::<StatxBuf>(), align_of::<libc::statx>());
        #[cfg(not(target_env = "musl"))]
        assert_eq!(
            align_of::<StatxTimestamp>(),
            align_of::<libc::statx_timestamp>()
        );
    }
}

// The KernelStatx adapter (the two `From` impls between `StatxBuf` and
// `linux_abi::KernelStatx`, now in the crate's `unsafe` module) deliberately
// preserves the entire 256-byte image, including newer kernel fields carried in
// its private reserved tail. Never rebuild this image field by field and
// silently discard those bytes.
const _: () = {
    assert!(
        core::mem::size_of::<StatxBuf>() == core::mem::size_of::<crate::linux_abi::KernelStatx>()
    );
    assert!(
        core::mem::align_of::<StatxBuf>() == core::mem::align_of::<crate::linux_abi::KernelStatx>()
    );
    assert!(
        core::mem::size_of::<StatxTimestamp>()
            == core::mem::size_of::<crate::linux_abi::KernelStatxTimestamp>()
    );
    assert!(
        core::mem::align_of::<StatxTimestamp>()
            == core::mem::align_of::<crate::linux_abi::KernelStatxTimestamp>()
    );
    assert!(
        core::mem::offset_of!(StatxTimestamp, tv_sec)
            == core::mem::offset_of!(crate::linux_abi::KernelStatxTimestamp, tv_sec)
    );
    assert!(
        core::mem::offset_of!(StatxTimestamp, tv_nsec)
            == core::mem::offset_of!(crate::linux_abi::KernelStatxTimestamp, tv_nsec)
    );
    assert!(
        core::mem::offset_of!(StatxTimestamp, __statx_timestamp_pad1)
            == core::mem::offset_of!(crate::linux_abi::KernelStatxTimestamp, __reserved)
    );
    assert!(
        core::mem::offset_of!(StatxBuf, stx_mask)
            == core::mem::offset_of!(crate::linux_abi::KernelStatx, stx_mask)
    );
    assert!(
        core::mem::offset_of!(StatxBuf, stx_blksize)
            == core::mem::offset_of!(crate::linux_abi::KernelStatx, stx_blksize)
    );
    assert!(
        core::mem::offset_of!(StatxBuf, stx_attributes)
            == core::mem::offset_of!(crate::linux_abi::KernelStatx, stx_attributes)
    );
    assert!(
        core::mem::offset_of!(StatxBuf, stx_nlink)
            == core::mem::offset_of!(crate::linux_abi::KernelStatx, stx_nlink)
    );
    assert!(
        core::mem::offset_of!(StatxBuf, stx_uid)
            == core::mem::offset_of!(crate::linux_abi::KernelStatx, stx_uid)
    );
    assert!(
        core::mem::offset_of!(StatxBuf, stx_gid)
            == core::mem::offset_of!(crate::linux_abi::KernelStatx, stx_gid)
    );
    assert!(
        core::mem::offset_of!(StatxBuf, stx_mode)
            == core::mem::offset_of!(crate::linux_abi::KernelStatx, stx_mode)
    );
    assert!(
        core::mem::offset_of!(StatxBuf, stx_ino)
            == core::mem::offset_of!(crate::linux_abi::KernelStatx, stx_ino)
    );
    assert!(
        core::mem::offset_of!(StatxBuf, stx_size)
            == core::mem::offset_of!(crate::linux_abi::KernelStatx, stx_size)
    );
    assert!(
        core::mem::offset_of!(StatxBuf, stx_blocks)
            == core::mem::offset_of!(crate::linux_abi::KernelStatx, stx_blocks)
    );
    assert!(
        core::mem::offset_of!(StatxBuf, stx_attributes_mask)
            == core::mem::offset_of!(crate::linux_abi::KernelStatx, stx_attributes_mask)
    );
    assert!(
        core::mem::offset_of!(StatxBuf, stx_atime)
            == core::mem::offset_of!(crate::linux_abi::KernelStatx, stx_atime)
    );
    assert!(
        core::mem::offset_of!(StatxBuf, stx_btime)
            == core::mem::offset_of!(crate::linux_abi::KernelStatx, stx_btime)
    );
    assert!(
        core::mem::offset_of!(StatxBuf, stx_ctime)
            == core::mem::offset_of!(crate::linux_abi::KernelStatx, stx_ctime)
    );
    assert!(
        core::mem::offset_of!(StatxBuf, stx_mtime)
            == core::mem::offset_of!(crate::linux_abi::KernelStatx, stx_mtime)
    );
    assert!(
        core::mem::offset_of!(StatxBuf, stx_rdev_major)
            == core::mem::offset_of!(crate::linux_abi::KernelStatx, stx_rdev_major)
    );
    assert!(
        core::mem::offset_of!(StatxBuf, stx_rdev_minor)
            == core::mem::offset_of!(crate::linux_abi::KernelStatx, stx_rdev_minor)
    );
    assert!(
        core::mem::offset_of!(StatxBuf, stx_dev_major)
            == core::mem::offset_of!(crate::linux_abi::KernelStatx, stx_dev_major)
    );
    assert!(
        core::mem::offset_of!(StatxBuf, stx_dev_minor)
            == core::mem::offset_of!(crate::linux_abi::KernelStatx, stx_dev_minor)
    );
    assert!(
        core::mem::offset_of!(StatxBuf, stx_mnt_id)
            == core::mem::offset_of!(crate::linux_abi::KernelStatx, stx_mnt_id)
    );
    assert!(
        core::mem::offset_of!(StatxBuf, __statx_pad1)
            == core::mem::offset_of!(crate::linux_abi::KernelStatx, __spare0)
    );
    assert!(
        core::mem::offset_of!(StatxBuf, stx_dio_mem_align)
            == core::mem::offset_of!(crate::linux_abi::KernelStatx, stx_dio_mem_align)
    );
    assert!(
        core::mem::offset_of!(StatxBuf, stx_dio_offset_align)
            == core::mem::offset_of!(crate::linux_abi::KernelStatx, stx_dio_offset_align)
    );
    assert!(
        core::mem::offset_of!(StatxBuf, stx_subvol)
            == core::mem::offset_of!(crate::linux_abi::KernelStatx, stx_subvol)
    );
    assert!(
        core::mem::offset_of!(StatxBuf, stx_atomic_write_unit_min)
            == core::mem::offset_of!(crate::linux_abi::KernelStatx, stx_atomic_write_unit_min)
    );
    assert!(
        core::mem::offset_of!(StatxBuf, stx_atomic_write_unit_max)
            == core::mem::offset_of!(crate::linux_abi::KernelStatx, stx_atomic_write_unit_max)
    );
    assert!(
        core::mem::offset_of!(StatxBuf, stx_atomic_write_segments_max)
            == core::mem::offset_of!(crate::linux_abi::KernelStatx, stx_atomic_write_segments_max)
    );
    assert!(
        core::mem::offset_of!(StatxBuf, stx_dio_read_offset_align)
            == core::mem::offset_of!(crate::linux_abi::KernelStatx, stx_dio_read_offset_align)
    );
    assert!(
        core::mem::offset_of!(StatxBuf, stx_atomic_write_unit_max_opt)
            == core::mem::offset_of!(crate::linux_abi::KernelStatx, stx_atomic_write_unit_max_opt)
    );
    assert!(
        core::mem::offset_of!(StatxBuf, __statx_pad2)
            == core::mem::offset_of!(crate::linux_abi::KernelStatx, __spare2)
    );
    assert!(
        core::mem::offset_of!(StatxBuf, __statx_pad3)
            == core::mem::offset_of!(crate::linux_abi::KernelStatx, __spare3)
    );
};

#[cfg(test)]
#[expect(
    unsafe_code,
    reason = "the test reinterprets 256-byte images as the kernel's statx with transmute, to check that the adapter keeps every byte"
)]
mod kernel_abi_tests {
    use super::*;

    #[test]
    fn statx_all_bytes_round_trip_including_new_kernel_tail() {
        for fill in [0u8, 0x55, 0xaa, 0xff] {
            let bytes: [u8; 256] = core::array::from_fn(|i| fill ^ i as u8);
            // SAFETY: the generated UAPI consists entirely of integer fields;
            // every bit pattern is valid, and its size is checked above.
            let kernel: crate::linux_abi::KernelStatx = unsafe { core::mem::transmute(bytes) };
            let adapted = StatxBuf::from(kernel);
            let kernel = crate::linux_abi::KernelStatx::from(adapted);
            // SAFETY: same integer-only representation, without implicit holes.
            let actual: [u8; 256] = unsafe { core::mem::transmute(kernel) };
            assert_eq!(actual, bytes);
        }
    }
}
