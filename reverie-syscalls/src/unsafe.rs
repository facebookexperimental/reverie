/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The crate's production unsafe operations, so that the rest of the crate
//! stays under `#![deny(unsafe_code)]`. Each item below was moved here
//! verbatim, with the justification it had (a `SAFETY` comment, or for three
//! transmutes an unlabelled one), from the file named in the comment above
//! it. Two are public `unsafe fn`s, re-exported at the paths they always had
//! (`linux_abi::statx` and `reserved_fds::close_range_sparing`); their
//! callers uphold the contracts their docs state.
//!
//! The first two items, the `ReadAddr` impls for `StatPtr` and `StatxPtr`,
//! are the exception: they came here from src/args.rs when `read_value` began
//! to require zerocopy's traits, with their reads made unchecked and their
//! `SAFETY` comments written then.

use crate::Errno;
use crate::MemoryAccess;
use crate::ReadAddr;
use crate::StatBuf;
use crate::StatPtr;
use crate::StatxBuf;
use crate::StatxPtr;
#[cfg(not(target_env = "musl"))]
use crate::StatxTimestamp;
use crate::SysInfo;
use crate::Timespec;
use crate::linux_abi::Statx;
// These two imports, and `close_range_sparing` below, carry the same gate as
// `pub mod reserved_fds` in lib.rs; keep all three in step with it.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use crate::reserved_fds::close_range_gaps;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use crate::reserved_fds::descriptor_arg;

// Moved from src/args.rs, where it read with `read_value`: `libc::stat`
// implements neither `FromBytes` nor `IntoBytes`, so the read is unchecked.
impl<'a> ReadAddr for StatPtr<'a> {
    type Target = libc::stat;
    type Error = Errno;

    fn read<M: MemoryAccess>(&self, memory: &M) -> Result<Self::Target, Self::Error> {
        // SAFETY: every field of `libc::stat` (Linux, all supported targets)
        // is an integer or an integer array, except its padding words, which
        // libc declares as `MaybeUninit` and which accept any bytes. So every
        // bit pattern is a valid value, and the type has no invariant or
        // `Drop`. TODO(zerocopy-mirror): read a derived `FromBytes` mirror instead
        // of the libc type.
        unsafe { memory.read_value_unchecked(self.0) }
    }
}

// Moved from src/args.rs, where it read with `read_value`: `Statx`
// implements neither `FromBytes` nor `IntoBytes`, so the read is unchecked.
impl<'a> ReadAddr for StatxPtr<'a> {
    type Target = crate::linux_abi::Statx;
    type Error = Errno;

    fn read<M: MemoryAccess>(&self, memory: &M) -> Result<Self::Target, Self::Error> {
        // SAFETY: `Statx` is `libc::statx` (on musl, Reverie's `StatxBuf`
        // with the same layout): integers, integer arrays, `statx_timestamp`s
        // of integers, and padding words that are integers in `StatxBuf` and
        // `MaybeUninit` in libc, which accept any bytes. So every bit pattern
        // is a valid value, and the type has no invariant or `Drop`.
        // TODO(zerocopy-mirror): read a derived `FromBytes` mirror.
        unsafe { memory.read_value_unchecked(self.0) }
    }
}

// Moved verbatim from src/args/stat.rs.
impl From<StatBuf> for libc::stat {
    #[cfg(not(target_arch = "aarch64"))]
    fn from(buf: StatBuf) -> libc::stat {
        // The layout and size is exactly the same, so this transmute is safe to
        // do.
        unsafe { core::mem::transmute(buf) }
    }

    // libc's aarch64 `stat` keeps its padding fields private, so it cannot be
    // built field by field; start from zeroes, which Linux leaves in the
    // padding too, and copy every public field.
    #[cfg(target_arch = "aarch64")]
    fn from(buf: StatBuf) -> libc::stat {
        // SAFETY: `libc::stat` holds only integers, so all zeroes is a valid value.
        let mut stat: libc::stat = unsafe { core::mem::zeroed() };
        stat.st_dev = buf.st_dev;
        stat.st_ino = buf.st_ino;
        stat.st_mode = buf.st_mode;
        stat.st_nlink = buf.st_nlink;
        stat.st_uid = buf.st_uid;
        stat.st_gid = buf.st_gid;
        stat.st_rdev = buf.st_rdev;
        stat.st_size = buf.st_size;
        stat.st_blksize = buf.st_blksize;
        stat.st_blocks = buf.st_blocks;
        stat.st_atime = buf.st_atime;
        stat.st_atime_nsec = buf.st_atime_nsec;
        stat.st_mtime = buf.st_mtime;
        stat.st_mtime_nsec = buf.st_mtime_nsec;
        stat.st_ctime = buf.st_ctime;
        stat.st_ctime_nsec = buf.st_ctime_nsec;
        stat
    }
}

// Moved verbatim from src/args/stat.rs.
#[cfg(not(target_env = "musl"))]
impl From<StatxTimestamp> for libc::statx_timestamp {
    fn from(buf: StatxTimestamp) -> libc::statx_timestamp {
        // The layout and size is exactly the same, so this transmute is safe to
        // do.
        unsafe { core::mem::transmute(buf) }
    }
}

// Moved verbatim from src/args/stat.rs.
#[cfg(not(target_env = "musl"))]
impl From<StatxBuf> for libc::statx {
    fn from(buf: StatxBuf) -> libc::statx {
        // The layout and size is exactly the same, so this transmute is safe to
        // do.
        unsafe { core::mem::transmute(buf) }
    }
}

// Moved verbatim from src/args/stat.rs, whose const block (above the old site)
// holds the layout checks this argument cites.
impl From<StatxBuf> for crate::linux_abi::KernelStatx {
    fn from(value: StatxBuf) -> Self {
        // SAFETY: integer-only representations; size, alignment and all named
        // field offsets are checked above. The reserved tail is copied intact.
        unsafe { core::mem::transmute(value) }
    }
}

// Moved verbatim from src/args/stat.rs, whose const block (above the old site)
// holds the layout checks this argument cites.
impl From<crate::linux_abi::KernelStatx> for StatxBuf {
    fn from(value: crate::linux_abi::KernelStatx) -> Self {
        // SAFETY: the same integer-only layout checks apply in reverse.
        unsafe { core::mem::transmute(value) }
    }
}

// Moved verbatim from src/args/sysinfo.rs.
impl From<SysInfo> for libc::sysinfo {
    /// Convert named fields into a host-libc value, not a guest byte image.
    /// Rust typed moves need not preserve implicit padding initialization.
    /// Use SysInfo::to_kernel_bytes for syscall output serialization.
    fn from(sys_info: SysInfo) -> libc::sysinfo {
        // SAFETY: `libc::sysinfo` is a plain-old-data C struct of integers; the
        // all-zero bit pattern is a valid value for every field.
        let mut out: libc::sysinfo = unsafe { std::mem::zeroed() };
        out.uptime = sys_info.uptime as _;
        out.loads = [sys_info.loads_1, sys_info.loads_5, sys_info.loads_15];
        out.totalram = sys_info.total_ram;
        out.freeram = sys_info.free_ram;
        out.sharedram = sys_info.shared_ram;
        out.bufferram = sys_info.buffer_ram;
        out.totalswap = sys_info.total_swap;
        out.freeswap = sys_info.free_swap;
        out.procs = sys_info.procs;
        out.totalhigh = sys_info.total_high;
        out.freehigh = sys_info.free_high;
        out.mem_unit = sys_info.mem_unit;
        out
    }
}

// Moved verbatim from src/args/sysinfo.rs, where this comment introduced it:
// On musl, typed syscall buffers use generated Linux UAPI, not libc.
// Value adapters preserve fields, not implicit padding bytes.
#[cfg(target_env = "musl")]
impl From<SysInfo> for crate::linux_abi::KernelSysinfo {
    fn from(sys_info: SysInfo) -> crate::linux_abi::KernelSysinfo {
        // SAFETY: generated Linux sysinfo consists entirely of integer fields.
        let mut out: crate::linux_abi::KernelSysinfo = unsafe { std::mem::zeroed() };
        out.uptime = sys_info.uptime as _;
        out.loads = [sys_info.loads_1, sys_info.loads_5, sys_info.loads_15];
        out.totalram = sys_info.total_ram;
        out.freeram = sys_info.free_ram;
        out.sharedram = sys_info.shared_ram;
        out.bufferram = sys_info.buffer_ram;
        out.totalswap = sys_info.total_swap;
        out.freeswap = sys_info.free_swap;
        out.procs = sys_info.procs;
        out.totalhigh = sys_info.total_high;
        out.freehigh = sys_info.free_high;
        out.mem_unit = sys_info.mem_unit;
        out
    }
}

// Moved verbatim from src/args/time.rs.
impl From<Timespec> for crate::linux_abi::StatxTimestamp {
    fn from(tp: Timespec) -> Self {
        let ts = core::mem::MaybeUninit::zeroed();
        // SAFETY: All zeroes is a valid representation of statx_timestamp.
        let mut ts: crate::linux_abi::StatxTimestamp = unsafe { ts.assume_init() };
        ts.tv_sec = tp.tv_sec as _;
        ts.tv_nsec = tp.tv_nsec as _;
        ts
    }
}

// Moved verbatim from src/linux_abi.rs.
/// Query statx with the target-libc adapter for the kernel ABI.
///
/// GNU retains its existing libc wrapper semantics. Musl uses the syscall
/// directly, without requiring a libc-version-specific statx symbol.
///
/// # Safety
/// `path` must be NUL-terminated and `out` must designate a writable Statx.
pub unsafe fn statx(
    dirfd: libc::c_int,
    path: *const libc::c_char,
    flags: libc::c_int,
    mask: libc::c_uint,
    out: *mut Statx,
) -> libc::c_int {
    // SAFETY: the caller supplies the syscall's pointer validity requirements;
    // Statx has the kernel layout, checked against generated UAPI in tests.
    #[cfg(not(target_env = "musl"))]
    unsafe {
        libc::statx(dirfd, path, flags, mask, out)
    }
    #[cfg(target_env = "musl")]
    unsafe {
        libc::syscall(libc::SYS_statx, dirfd, path, flags, mask, out) as libc::c_int
    }
}

// Moved verbatim from src/reserved_fds.rs. The gate below is lib.rs's gate on
// `pub mod reserved_fds`, as on the two imports above.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
/// Runs a `close_range` with `args` without closing any of `reserved` (sorted
/// ascending), through `syscall`, the caller's raw syscall entry, which takes a
/// syscall number and its six arguments and returns the kernel's result. The
/// checks come first, in the kernel's order: flags other than
/// `CLOSE_RANGE_UNSHARE` and `CLOSE_RANGE_CLOEXEC`, then `first > last`, both
/// `EINVAL`. `CLOSE_RANGE_UNSHARE` unshares the descriptor table once, and then
/// each gap between the reserved descriptors is closed with the remaining
/// flags. Returns 0, or the first error.
///
/// # Safety
///
/// `args` must be a `close_range` the guest asked for, run in the guest's own
/// descriptor table: every descriptor in its range other than `reserved` is
/// closed. The caller must hold no live owner or borrow (`OwnedFd`, `File`,
/// `BorrowedFd` and the like) of a descriptor the call closes.
pub unsafe fn close_range_sparing(
    args: &[u64; 6],
    reserved: &[u64],
    mut syscall: impl FnMut(i64, [u64; 6]) -> i64,
) -> i64 {
    const CLOSE_RANGE_UNSHARE: u64 = 1 << 1;
    const CLOSE_RANGE_CLOEXEC: u64 = 1 << 2;

    let first = descriptor_arg(args, 0);
    let last = descriptor_arg(args, 1);
    let mut flags = descriptor_arg(args, 2);
    if flags & !(CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC) != 0 || first > last {
        return -i64::from(libc::EINVAL);
    }
    if flags & CLOSE_RANGE_UNSHARE != 0 {
        let result = syscall(libc::SYS_unshare, [libc::CLONE_FILES as u64, 0, 0, 0, 0, 0]);
        if result < 0 {
            return result;
        }
        flags &= !CLOSE_RANGE_UNSHARE;
    }
    for (gap_first, gap_last) in close_range_gaps(first as u32, last as u32, reserved) {
        let result = syscall(
            libc::SYS_close_range,
            [u64::from(gap_first), u64::from(gap_last), flags, 0, 0, 0],
        );
        if result < 0 {
            return result;
        }
    }
    0
}
