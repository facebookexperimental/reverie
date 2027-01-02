/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Linux ABI constants (gVisor: pkg/abi/linux).

use super::*;

/// The capacity of the guest descriptor table. A descriptor allocated
/// while the limit was higher stays usable after the limit is lowered, so
/// lookups that only test existence (`select`) bound by this capacity,
/// never by the current allocation limit.
pub(super) const GUEST_FD_TABLE_CAPACITY: libc::c_int = 1 << 20;

/// The bound on allocating a new guest descriptor, as Linux bounds it:
/// `alloc_fd` refuses a descriptor at or above the process's
/// `RLIMIT_NOFILE` soft limit
/// (<https://github.com/torvalds/linux/blob/v6.18/fs/file.c>). The guest's
/// descriptors live in this process, so this process's limit is the
/// guest's, exactly as it is for a traced guest process, which inherits
/// the same limit. Read at each allocation, as the kernel reads the
/// current limit. Detcore's virtual `prlimit64` reporting is its own
/// decision on every backend and is not this bound.
pub(super) fn guest_nofile_limit() -> libc::c_int {
    // SAFETY: limit is writable for the call.
    let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
    // Never the soft limit a copy's replacement raises for one call.
    let _adjustment = NOFILE_LIMIT_ADJUSTMENT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return GUEST_FD_TABLE_CAPACITY;
    }
    let soft = libc::c_int::try_from(limit.rlim_cur).unwrap_or(libc::c_int::MAX);
    soft.min(GUEST_FD_TABLE_CAPACITY)
}
/// The bound for this guest. A standalone process has its own limits,
/// seeded from the launcher's and changed by its own calls, so a
/// lowered NOFILE really stops allocations. With a tool above it the
/// host's limit stays the bound, exactly as before.
pub(super) fn state_nofile_limit<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
) -> libc::c_int {
    if state.extension_table.identity().is_none() {
        return guest_nofile_limit();
    }
    let soft = state
        .resource_limits
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .nofile
        .current;
    libc::c_int::try_from(soft)
        .unwrap_or(libc::c_int::MAX)
        .min(GUEST_FD_TABLE_CAPACITY)
}

/// Held while a retirement raises this process's soft `RLIMIT_NOFILE` for
/// one `dup3` over a copy above it (`replace_copy` in fd_table.rs), and while
/// the guest's limit is read (`guest_nofile_limit`), so that no guest
/// allocation sees the raised value. Nothing is taken while it is held.
pub(crate) static NOFILE_LIMIT_ADJUSTMENT: std::sync::Mutex<()> = std::sync::Mutex::new(());
/// The one bound on tracked rights in flight, across every kind: the
/// guest `RLIMIT_NOFILE`, as Linux counts a user's in-flight rights
/// together. A case injects a small one, since a shared test process
/// can't lower its limit.
pub(super) fn tracked_rights_bound() -> usize {
    #[cfg(test)]
    if let Some(bound) = TRACKED_RIGHTS_BOUND_TEST_HOOK.with(std::cell::Cell::get) {
        return bound;
    }
    usize::try_from(guest_nofile_limit()).unwrap_or(usize::MAX)
}

#[cfg(test)]
std::thread_local! {
    pub(crate) static TRACKED_RIGHTS_BOUND_TEST_HOOK: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
}

/// Sets the injected rights bound for a case, and clears it after.
#[cfg(test)]
pub(super) fn with_tracked_rights_bound<T>(bound: usize, run: impl FnOnce() -> T) -> T {
    TRACKED_RIGHTS_BOUND_TEST_HOOK.with(|hook| hook.set(Some(bound)));
    struct Clear;
    impl Drop for Clear {
        fn drop(&mut self) {
            TRACKED_RIGHTS_BOUND_TEST_HOOK.with(|hook| hook.set(None));
        }
    }
    let _clear = Clear;
    run()
}

pub(super) const ROBUST_LIST_HEAD_SIZE: u64 = 3 * std::mem::size_of::<u64>() as u64;
// prctl(2) PR_CAPBSET_READ and PR_CAPBSET_DROP options.
pub(super) const PR_CAPBSET_READ: u64 = 23;
pub(super) const PR_CAPBSET_DROP: u64 = 24;
pub(super) const CAP_SYS_PTRACE: u64 = 19;
pub(super) const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
pub(super) const PROCESS_CLONE_TID_FLAGS: u64 = libc::CLONE_PARENT_SETTID as u64
    | libc::CLONE_CHILD_SETTID as u64
    | libc::CLONE_CHILD_CLEARTID as u64;
pub(super) const THREAD_CLONE_REQUIRED_FLAGS: u64 = libc::CLONE_VM as u64
    | libc::CLONE_FS as u64
    | libc::CLONE_FILES as u64
    | libc::CLONE_SIGHAND as u64
    | libc::CLONE_THREAD as u64;
pub(super) const THREAD_CLONE_ALLOWED_FLAGS: u64 = THREAD_CLONE_REQUIRED_FLAGS
    | libc::CLONE_SYSVSEM as u64
    | libc::CLONE_SETTLS as u64
    | libc::CLONE_PARENT_SETTID as u64
    | libc::CLONE_CHILD_SETTID as u64
    | libc::CLONE_CHILD_CLEARTID as u64;
// TODO-HUMAN-REVIEW(PR-92): Review clone3 signal-disposition reset semantics.
// CLONE_CLEAR_SIGHAND (bit 32): reset the child's caught signal handlers to
// SIG_DFL. glibc >= 2.36 `posix_spawn` sets this in its clone3 alongside
// CLONE_VM|CLONE_VFORK, so modern `make`/`gcc` job spawning depends on it being
// accepted rather than rejected as unsupported. Defined locally as a `u64`
// because `libc::CLONE_CLEAR_SIGHAND` is (incorrectly) typed `c_int` on gnu and
// truncates to 0.
pub(super) const CLONE_CLEAR_SIGHAND: u64 = 0x1_0000_0000;
pub(super) const ARCH_SET_GS: u64 = 0x1001;
pub(super) const ARCH_SET_FS: u64 = 0x1002;
pub(super) const ARCH_GET_FS: u64 = 0x1003;
pub(super) const ARCH_GET_GS: u64 = 0x1004;
pub(super) const PROC_SUPER_MAGIC: libc::c_long = 0x9fa0;
// Linux UAPI value added with executable memfd policy. Keep the literal so
// this crate continues to build with libc versions that predate the binding.
pub(super) const LINUX_F_SEAL_EXEC: libc::c_int = 0x0020;
// x86_64 Linux fcntl UAPI commands not exported by the libc crate. These
// values also match reverie-syscalls/src/args/fcntl.rs:
// https://github.com/torvalds/linux/blob/7d0a66e4bb9081d75c82ec4957c50034cb0ea449/include/uapi/asm-generic/fcntl.h
pub(super) const LINUX_F_SETSIG: libc::c_int = 10;
pub(super) const LINUX_F_GETSIG: libc::c_int = 11;
pub(super) const LINUX_F_SETOWN_EX: libc::c_int = 15;
pub(super) const LINUX_F_GETOWN_EX: libc::c_int = 16;
pub(super) const LINUX_F_GETOWNER_UIDS: libc::c_int = 17;
// include/uapi/linux/fcntl.h, relative to F_LINUX_SPECIFIC_BASE.
pub(super) const LINUX_F_DUPFD_QUERY: libc::c_int = 1024 + 3;
pub(super) const LINUX_F_CREATED_QUERY: libc::c_int = 1024 + 4;
pub(super) const LINUX_F_GET_RW_HINT: libc::c_int = 1024 + 11;
pub(super) const LINUX_F_SET_RW_HINT: libc::c_int = 1024 + 12;
pub(super) const LINUX_F_GETDELEG: libc::c_int = 1024 + 15;
pub(super) const LINUX_F_SETDELEG: libc::c_int = 1024 + 16;
pub(super) const SYNTHETIC_PROC_REQUIRED_SEALS: libc::c_int =
    libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
pub(super) const SYNTHETIC_PROC_PRESERVED_STATUS_FLAGS: libc::c_int = libc::O_APPEND
    | libc::O_ASYNC
    | libc::O_DSYNC
    | libc::O_NOATIME
    | libc::O_NONBLOCK
    | libc::O_SYNC;
// TODO-HUMAN-REVIEW(PR-136): Review anonymous-object filesystem classification.
pub(super) const ANON_INODE_FS_MAGIC: libc::c_long = 0x0904_1934;
pub(super) const PIPEFS_MAGIC: libc::c_long = 0x5049_5045;
pub(super) const SOCKFS_MAGIC: libc::c_long = 0x534f_434b;
pub(super) const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
// Linux UAPI value from <linux/sockios.h>; libc does not expose it.
pub(super) const SIOCETHTOOL: libc::c_ulong = 0x8946;
// TODO-HUMAN-REVIEW(PR-136): Review the Linux UAPI value missing from pinned libc.
pub(super) const FALLOC_FL_WRITE_ZEROES: libc::c_int = 0x80;
// Linux UAPI values not exposed by every supported libc release.
pub(super) const SCM_PIDFD: libc::c_int = 0x04;
pub(super) const SCM_TIMESTAMP_OLD: libc::c_int = 29;
pub(super) const SCM_TIMESTAMPNS_OLD: libc::c_int = 35;
pub(super) const SCM_TIMESTAMPING_OLD: libc::c_int = 37;
pub(super) const SCM_TIMESTAMP_NEW: libc::c_int = 63;
pub(super) const SCM_TIMESTAMPNS_NEW: libc::c_int = 64;
pub(super) const SCM_TIMESTAMPING_NEW: libc::c_int = 65;
// Linux 7.1 adds RWF_NOSIGNAL after the flags exposed by pinned libc.
pub(super) const RWF_NOSIGNAL: libc::c_int = 0x0000_0100;
pub(super) const RWF_SUPPORTED_MASK: libc::c_int = libc::RWF_HIPRI
    | libc::RWF_DSYNC
    | libc::RWF_SYNC
    | libc::RWF_NOWAIT
    | libc::RWF_APPEND
    | libc::RWF_NOAPPEND
    | libc::RWF_ATOMIC
    | libc::RWF_DONTCACHE
    | RWF_NOSIGNAL;

pub(super) const FALLOCATE_VALID_MODES: &[libc::c_int] = &[
    0,
    libc::FALLOC_FL_KEEP_SIZE,
    libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
    libc::FALLOC_FL_COLLAPSE_RANGE,
    libc::FALLOC_FL_ZERO_RANGE,
    libc::FALLOC_FL_ZERO_RANGE | libc::FALLOC_FL_KEEP_SIZE,
    libc::FALLOC_FL_INSERT_RANGE,
    libc::FALLOC_FL_UNSHARE_RANGE,
    libc::FALLOC_FL_UNSHARE_RANGE | libc::FALLOC_FL_KEEP_SIZE,
    FALLOC_FL_WRITE_ZEROES,
];
pub(super) const LEGACY_OPEN_FLAGS: u64 = (libc::O_ACCMODE
    | libc::O_APPEND
    | libc::O_ASYNC
    | libc::O_CLOEXEC
    | libc::O_CREAT
    | libc::O_DIRECT
    | libc::O_DIRECTORY
    | libc::O_DSYNC
    | libc::O_EXCL
    | libc::O_LARGEFILE
    | libc::O_NOATIME
    | libc::O_NOCTTY
    | libc::O_NOFOLLOW
    | libc::O_NONBLOCK
    | libc::O_PATH
    | libc::O_SYNC
    | libc::O_TMPFILE
    | libc::O_TRUNC) as u64;
pub(super) const LEGACY_O_PATH_FLAGS: u64 =
    (libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64;
pub(super) const LEGACY_O_TMPFILE_PRIVATE: u64 = (libc::O_TMPFILE & !libc::O_DIRECTORY) as u64;

pub(super) fn invalid_legacy_tmpfile_flags(flags: u64) -> bool {
    if flags & libc::O_PATH as u64 != 0 || flags & LEGACY_O_TMPFILE_PRIVATE == 0 {
        return false;
    }
    let access_mode = flags & libc::O_ACCMODE as u64;
    let write_capable = access_mode == libc::O_WRONLY as u64
        || access_mode == libc::O_RDWR as u64
        || access_mode == libc::O_ACCMODE as u64;
    flags & libc::O_DIRECTORY as u64 == 0 || flags & libc::O_CREAT as u64 != 0 || !write_capable
}

pub(super) fn synthetic_proc_create_directory_errno(
    policy: RegularCreateDirectoryPolicy,
    flags: u64,
) -> libc::c_int {
    match policy {
        RegularCreateDirectoryPolicy::EarlyEinval => libc::EINVAL,
        RegularCreateDirectoryPolicy::LegacyLookup if flags & libc::O_EXCL as u64 != 0 => {
            libc::EEXIST
        }
        // Linux v6.3 fs/namei.c:3543 applies LOOKUP_DIRECTORY to the resolved
        // final dentry before may_open, so an existing regular file is
        // ENOTDIR here; O_EXCL above still yields EEXIST.
        RegularCreateDirectoryPolicy::LegacyLookup => libc::ENOTDIR,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_nofile_limit_is_the_host_soft_limit() {
        // SAFETY: limit is writable for the call.
        let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
            0
        );
        let expected = libc::c_int::try_from(limit.rlim_cur)
            .unwrap_or(libc::c_int::MAX)
            .min(GUEST_FD_TABLE_CAPACITY);
        assert_eq!(guest_nofile_limit(), expected);
        assert!(guest_nofile_limit() > 2, "standard descriptors must fit");
    }
}
