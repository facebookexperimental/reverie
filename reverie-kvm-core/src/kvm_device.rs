/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! `/dev/kvm`, found from the host root the process had at its first VM.
//!
//! A process the guest forks needs a new VM, and every capability check asks
//! the KVM device. `kvm_ioctls::Kvm::new` opens `/dev/kvm` by absolute path
//! from the calling thread. That thread is often the host thread of a guest
//! task, whose root and mount namespace follow the guest's. After a guest's
//! `pivot_root` into a root without `/dev/kvm`, that open fails with ENOENT,
//! and a fork then ended the run as an internal failure.
//!
//! [`kvm`] opens `dev/kvm` relative to an `O_PATH` handle on the host root
//! instead. The first call takes that handle: the supervisor, as it makes the
//! run's first VM, before any guest code runs. Every call still opens the
//! device afresh with the flags `Kvm::new` uses, so a caller's retry of an
//! interrupted open and its count of descriptors are what they were. A failed
//! open of the root is not kept; the next call tries again.

use std::os::fd::AsRawFd;
use std::os::fd::FromRawFd;
use std::os::fd::OwnedFd;
use std::sync::OnceLock;

use kvm_ioctls::Kvm;

/// An `O_PATH` handle on the host root, taken by the first [`kvm`].
static HOST_ROOT: OnceLock<OwnedFd> = OnceLock::new();

fn host_root() -> Result<&'static OwnedFd, kvm_ioctls::Error> {
    if let Some(root) = HOST_ROOT.get() {
        return Ok(root);
    }
    // SAFETY: a NUL-terminated path; the result is checked.
    let fd = unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(kvm_ioctls::Error::last());
    }
    // SAFETY: a descriptor the open just made, owned from here on. If another
    // first call stored its handle first, this one closes as `set` returns it.
    let _ = HOST_ROOT.set(unsafe { OwnedFd::from_raw_fd(fd) });
    Ok(HOST_ROOT.get().expect("a first call stored the handle"))
}

/// A `Kvm` on a new descriptor of the host's `/dev/kvm` (read and write,
/// close-on-exec, as `Kvm::new` opens it), whatever the calling thread's root.
pub fn kvm() -> Result<Kvm, kvm_ioctls::Error> {
    let root = host_root()?;
    // SAFETY: a live directory descriptor and a NUL-terminated relative path;
    // the result is checked.
    let fd = unsafe {
        libc::openat(
            root.as_raw_fd(),
            c"dev/kvm".as_ptr(),
            libc::O_RDWR | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(kvm_ioctls::Error::last());
    }
    // SAFETY: a descriptor of the KVM device the open just made, owned by the
    // `Kvm` from here on.
    Ok(unsafe { Kvm::from_raw_fd(fd) })
}

#[cfg(test)]
#[allow(clippy::disallowed_methods, reason = "tests may make threads freely")]
mod tests {
    use std::ffi::CString;
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;

    /// The child's ways to fail, by exit status.
    const UNSHARE: i32 = 10;
    const CHROOT: i32 = 11;
    const CHDIR: i32 = 12;
    const PATH_OPEN_SUCCEEDED: i32 = 13;
    const PATH_OPEN_NOT_ENOENT: i32 = 14;
    const KVM_FAILED: i32 = 15;
    const FSTAT: i32 = 16;
    const NOT_THE_DEVICE: i32 = 17;

    /// Only system calls, and no allocation: this runs in a child forked from
    /// the multithreaded test process.
    fn in_an_empty_root(empty: &CString, device: u64) -> i32 {
        // SAFETY: every path is NUL-terminated and live, the stat is a value
        // to fill, and every result is checked.
        unsafe {
            if libc::unshare(libc::CLONE_NEWUSER) != 0 {
                return UNSHARE;
            }
            if libc::chroot(empty.as_ptr()) != 0 {
                return CHROOT;
            }
            if libc::chdir(c"/".as_ptr()) != 0 {
                return CHDIR;
            }
            // The open Kvm::new makes now fails, as it did after a guest's
            // pivot_root.
            let by_path = libc::open(c"/dev/kvm".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
            if by_path >= 0 {
                return PATH_OPEN_SUCCEEDED;
            }
            if *libc::__errno_location() != libc::ENOENT {
                return PATH_OPEN_NOT_ENOENT;
            }
            let Ok(kvm) = super::kvm() else {
                return KVM_FAILED;
            };
            let mut stat: libc::stat = std::mem::zeroed();
            if libc::fstat(kvm.as_raw_fd(), &mut stat) != 0 {
                return FSTAT;
            }
            if stat.st_rdev != device {
                return NOT_THE_DEVICE;
            }
        }
        0
    }

    /// After the calling thread's root moves to an empty directory, where an
    /// open of `/dev/kvm` by path fails with ENOENT, `kvm` still opens the
    /// host's device. (A guest's fork after a `pivot_root` on KVM is the
    /// end-to-end test, in the CLI tests of Reverie's main consumer.)
    #[test]
    fn the_device_is_found_after_the_root_moves() {
        let device = std::fs::metadata("/dev/kvm").unwrap().rdev();
        // Takes the host-root handle, before the child moves its root.
        let first = super::kvm().unwrap();
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: a live descriptor and a stat to fill.
        assert_eq!(unsafe { libc::fstat(first.as_raw_fd(), &mut stat) }, 0);
        assert_eq!(stat.st_rdev, device);
        let empty = std::env::temp_dir().join(format!(
            "reverie-kvm-device-root-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir(&empty).unwrap();
        let path = CString::new(empty.as_os_str().as_bytes()).unwrap();
        // SAFETY: the child makes only system calls and allocates nothing
        // before _exit.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
        if pid == 0 {
            let status = in_an_empty_root(&path, device);
            // SAFETY: ends the forked child without running the parent's
            // destructors or the test harness.
            unsafe { libc::_exit(status) };
        }
        let mut status = 0;
        // SAFETY: waits for the child this test forked.
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        std::fs::remove_dir(&empty).unwrap();
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "the child in an empty root ended with {status:#x} (10 unshare, 11 chroot, \
             12 chdir, 13 the open by path succeeded, 14 the open by path failed but \
             not with ENOENT, 15 kvm() failed, 16 fstat, 17 not the device)"
        );
    }
}
