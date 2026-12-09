/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * Licensed under the BSD-style license in the root LICENSE file.
 */
//! Retained receipts for actual fresh tmpfs installations. Capture is allocation
//! free after fork. Claim and validation run later, in the installing process.

use std::ffi::CStr;
use std::fmt;
use std::os::fd::AsRawFd;
use std::os::fd::BorrowedFd;
use std::os::fd::FromRawFd;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::sync::atomic::AtomicI32;
use std::sync::atomic::AtomicU8;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

use syscalls::Errno;

const ARMED: u8 = 0;
const INSTALLING: u8 = 1;
const CAPTURED: u8 = 2;
const CLAIMED: u8 = 3;
const FAILED: u8 = 4;
const MOUNT_ID: u32 = 0x1000;
const UNIQUE_MOUNT_ID: u32 = 0x4000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Stamp([u64; 10]);

struct Slots {
    state: AtomicU8,
    root: AtomicI32,
    namespace: AtomicI32,
    stamp: [AtomicU64; 10],
}
impl Drop for Slots {
    fn drop(&mut self) {
        close_raw(self.root.load(Ordering::Relaxed));
        close_raw(self.namespace.load(Ordering::Relaxed));
    }
}

/// One-use installation receipt. Its slots are process-private COW after fork;
/// claim in the installing child, never treat the slots as an IPC channel.
#[derive(Clone)]
pub struct FreshTmpfsInstallation(Arc<Slots>);
impl fmt::Debug for FreshTmpfsInstallation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FreshTmpfsInstallation")
            .field("state", &self.0.state.load(Ordering::Acquire))
            .finish()
    }
}
impl PartialEq for FreshTmpfsInstallation {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for FreshTmpfsInstallation {}

impl FreshTmpfsInstallation {
    pub(crate) fn new() -> Self {
        Self(Arc::new(Slots {
            state: AtomicU8::new(ARMED),
            root: AtomicI32::new(-1),
            namespace: AtomicI32::new(-1),
            stamp: std::array::from_fn(|_| AtomicU64::new(0)),
        }))
    }
    pub(crate) fn begin_install(&self) -> Result<(), Errno> {
        self.0
            .state
            .compare_exchange(ARMED, INSTALLING, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(|_| Errno::EALREADY)
    }
    pub(crate) fn mount_failed(&self) {
        self.0.state.store(FAILED, Ordering::Release);
    }

    // Only Mount calls this, immediately after the actual fresh mount succeeds.
    // No allocation, mutex, Arc drop, procfs parsing or error formatting here.
    pub(crate) fn capture(&self, target: &CStr) -> Result<(), Errno> {
        if self.0.state.load(Ordering::Acquire) != INSTALLING {
            return Err(Errno::EINVAL);
        }
        let mut root = -1;
        let mut namespace = -1;
        let result = (|| {
            root = open_root(target)?;
            namespace = open_namespace()?;
            inspect(root, namespace)
        })();
        match result {
            Ok(stamp) => {
                for (slot, value) in self.0.stamp.iter().zip(stamp.0) {
                    slot.store(value, Ordering::Relaxed);
                }
                self.0.root.store(root, Ordering::Relaxed);
                self.0.namespace.store(namespace, Ordering::Relaxed);
                self.0.state.store(CAPTURED, Ordering::Release);
                Ok(())
            }
            Err(error) => {
                close_raw(root);
                close_raw(namespace);
                self.mount_failed();
                Err(error)
            }
        }
    }

    /// Claims retained kernel objects once, after restricted setup. Failure
    /// consumes the receipt. No arbitrary-fd or deserialization constructor exists.
    pub fn claim(&self) -> Result<FreshTmpfsRoot, Errno> {
        match self
            .0
            .state
            .compare_exchange(CAPTURED, CLAIMED, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => {}
            Err(ARMED | INSTALLING) => return Err(Errno::EAGAIN),
            Err(CLAIMED) => return Err(Errno::EALREADY),
            Err(_) => return Err(Errno::EIO),
        }
        let root = self.0.root.swap(-1, Ordering::Relaxed);
        let namespace = self.0.namespace.swap(-1, Ordering::Relaxed);
        if root < 0 || namespace < 0 {
            close_raw(root);
            close_raw(namespace);
            return Err(Errno::EIO);
        }
        let stamp = Stamp(std::array::from_fn(|i| {
            self.0.stamp[i].load(Ordering::Relaxed)
        }));
        // SAFETY: capture owns both descriptors; the successful CAS and swaps
        // transfer them to exactly one owner.
        let proof = FreshTmpfsRoot {
            root: unsafe { OwnedFd::from_raw_fd(root) },
            namespace: unsafe { OwnedFd::from_raw_fd(namespace) },
            stamp,
        };
        proof.validate_current()?;
        Ok(proof)
    }
}

/// Actual installation authority, not pathname or permission-query authority.
/// Not serializable; retained descriptors prevent identity reuse.
#[derive(Debug)]
pub struct FreshTmpfsRoot {
    root: OwnedFd,
    namespace: OwnedFd,
    stamp: Stamp,
}
impl FreshTmpfsRoot {
    /// The supplied descriptor must be freshly resolved from the original
    /// query under exclusive custody. A retained fd is not a lookup proof.
    pub fn validate_fd(&self, target: BorrowedFd<'_>) -> Result<(), Errno> {
        self.validate_current()?;
        if inspect(target.as_raw_fd(), self.namespace.as_raw_fd())? != self.stamp {
            return Err(Errno::ESTALE);
        }
        Ok(())
    }
    fn validate_current(&self) -> Result<(), Errno> {
        let fd = open_namespace()?;
        // SAFETY: open_namespace returned a new owned descriptor.
        let current = unsafe { OwnedFd::from_raw_fd(fd) };
        if namespace_identity(current.as_raw_fd())? != [self.stamp.0[8], self.stamp.0[9]] {
            return Err(Errno::ESTALE);
        }
        if inspect(self.root.as_raw_fd(), self.namespace.as_raw_fd())? != self.stamp {
            return Err(Errno::ESTALE);
        }
        // SAFETY: statfs is a plain output struct and its pointer remains live.
        let mut fs = std::mem::MaybeUninit::<libc::statfs>::uninit();
        Errno::result(unsafe { libc::fstatfs(self.root.as_raw_fd(), fs.as_mut_ptr()) })?;
        // SAFETY: successful fstatfs initialized the output.
        if unsafe { fs.assume_init() }.f_type != 0x0102_1994 {
            return Err(Errno::ESTALE);
        }
        require_private_root(self.stamp.0[0])
    }
}

fn open_root(path: &CStr) -> Result<i32, Errno> {
    // SAFETY: the borrowed path is NUL terminated; no mode is needed without O_CREAT.
    Errno::result(unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    })
}
fn open_namespace() -> Result<i32, Errno> {
    // SAFETY: fixed NUL-terminated path; the descriptor is owned on success.
    let fd = Errno::result(unsafe {
        libc::open(
            c"/proc/thread-self/ns/mnt".as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
    })?;
    // SAFETY: NS_GET_NSTYPE takes no pointed-to argument.
    let kind = Errno::result(unsafe { libc::ioctl(fd, 0xb703) });
    match kind {
        Ok(kind) if kind == libc::CLONE_NEWNS => Ok(fd),
        Ok(_) => {
            close_raw(fd);
            Err(Errno::EINVAL)
        }
        Err(error) => {
            close_raw(fd);
            Err(error)
        }
    }
}
fn close_raw(fd: i32) {
    if fd >= 0 {
        // SAFETY: the receipt owns the descriptor. Never retry close on error.
        let _ = unsafe { libc::close(fd) };
    }
}
fn statx_fd(fd: i32, mask: u32) -> Result<libc::statx, Errno> {
    let mut value = std::mem::MaybeUninit::<libc::statx>::uninit();
    // SAFETY: empty pathname and writable output remain live during statx.
    Errno::result(unsafe {
        libc::statx(
            fd,
            c"".as_ptr(),
            libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
            mask,
            value.as_mut_ptr(),
        )
    })?;
    // SAFETY: successful statx initialized the output.
    let value = unsafe { value.assume_init() };
    if value.stx_mask & mask != mask {
        return Err(Errno::EOPNOTSUPP);
    }
    Ok(value)
}
fn namespace_identity(fd: i32) -> Result<[u64; 2], Errno> {
    let mut value = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: valid writable output and owned namespace descriptor.
    Errno::result(unsafe { libc::fstat(fd, value.as_mut_ptr()) })?;
    // SAFETY: successful fstat initialized the output.
    let value = unsafe { value.assume_init() };
    Ok([value.st_dev, value.st_ino])
}
fn inspect(root: i32, namespace: i32) -> Result<Stamp, Errno> {
    let required =
        libc::STATX_TYPE | libc::STATX_MODE | libc::STATX_UID | libc::STATX_GID | libc::STATX_INO;
    // Different requests: unique mount IDs and mountinfo IDs are different domains.
    let unique = statx_fd(root, required | UNIQUE_MOUNT_ID)?;
    let ordinary = statx_fd(root, MOUNT_ID)?;
    if u32::from(unique.stx_mode) & libc::S_IFMT != libc::S_IFDIR {
        return Err(Errno::ENOTDIR);
    }
    let ns = namespace_identity(namespace)?;
    Ok(Stamp([
        ordinary.stx_mnt_id,
        unique.stx_mnt_id,
        unique.stx_ino,
        u64::from(unique.stx_dev_major),
        u64::from(unique.stx_dev_minor),
        u64::from(unique.stx_mode),
        u64::from(unique.stx_uid),
        u64::from(unique.stx_gid),
        ns[0],
        ns[1],
    ]))
}
fn require_private_root(mount_id: u64) -> Result<(), Errno> {
    // Claim/query validation may allocate; capture never calls this function.
    let text = std::fs::read_to_string("/proc/thread-self/mountinfo").map_err(|_| Errno::EIO)?;
    let mut found = false;
    for line in text.lines() {
        let mut fields = line.split_ascii_whitespace();
        if fields.next().and_then(|s| s.parse::<u64>().ok()) != Some(mount_id) {
            continue;
        }
        if found {
            return Err(Errno::EIO);
        }
        found = true;
        fields.next().ok_or(Errno::EIO)?;
        fields.next().ok_or(Errno::EIO)?;
        if fields.next() != Some("/") {
            return Err(Errno::ESTALE);
        }
        fields.next().ok_or(Errno::EIO)?;
        fields.next().ok_or(Errno::EIO)?;
        // Refuse shared/master/propagate_from, unbindable and unknown optional fields.
        if fields.next() != Some("-") || fields.next() != Some("tmpfs") {
            return Err(Errno::ESTALE);
        }
    }
    if found { Ok(()) } else { Err(Errno::ESTALE) }
}
