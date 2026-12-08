/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The supervisor's own `/proc`, reached through a handle that does not depend
//! on the calling host thread's root.
//!
//! A guest task's calls run on a host thread of its own, and that thread's
//! root is the task's: a `pivot_root` of the task's mount namespace moves it
//! (`executor::mount_ns`), possibly to a directory with no `/proc` at all. The
//! executor's own reads of the supervisor's state (its descriptors' links and
//! `fdinfo`, its `status`, `mountinfo` and `sys` settings) therefore go
//! through a handle on `/proc` opened on first use, which is before any task
//! can move a root: the first `unshare(CLONE_NEWNS)` opens it before it
//! unshares. A call that takes only a path, with no directory descriptor
//! (`truncate`, `inotify_add_watch`, the path forms of the extended-attribute
//! calls), still needs `/proc` below the thread's root: [`path_only`] gives the
//! path where that root reaches the supervisor's `/proc`, and a refusal by name
//! where it does not.

use std::ffi::CStr;
use std::ffi::CString;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::fd::FromRawFd;
use std::os::fd::RawFd;
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;
use std::sync::OnceLock;

static HOST_PROCFS: OnceLock<Option<File>> = OnceLock::new();

/// The handle on the supervisor's `/proc`, opened on first use; `None` when it
/// cannot be opened, where callers fall back to `/proc`'s path.
pub(crate) fn handle() -> Option<RawFd> {
    HOST_PROCFS
        .get_or_init(|| {
            // SAFETY: the path is NUL-terminated and the flags are a valid
            // O_PATH set.
            let fd = unsafe {
                libc::open(
                    c"/proc".as_ptr(),
                    libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            // SAFETY: open returned a new owned descriptor.
            (fd >= 0).then(|| unsafe { File::from_raw_fd(fd) })
        })
        .as_ref()
        .map(|file| file.as_raw_fd())
}

/// A name below the supervisor's `/proc` as a `*at` call takes it: the handle
/// and the name relative to it, or, with no handle, `AT_FDCWD` and the
/// absolute path.
pub(crate) struct ProcName {
    pub(crate) dirfd: RawFd,
    pub(crate) path: CString,
}

impl ProcName {
    /// `relative` (for example `self/fd/3`) below the supervisor's `/proc`.
    pub(crate) fn of(relative: &str) -> Self {
        let (dirfd, path) = match handle() {
            Some(procfs) => (procfs, relative.to_owned()),
            None => (libc::AT_FDCWD, format!("/proc/{relative}")),
        };
        Self {
            dirfd,
            path: CString::new(path).expect("a /proc name has no NUL"),
        }
    }

    /// The supervisor's link for its descriptor `fd`, `self/fd/<fd>`.
    pub(crate) fn fd(fd: RawFd) -> Self {
        Self::of(&format!("self/fd/{fd}"))
    }

    /// The name as a C string, for the `*at` call that takes `self.dirfd`.
    pub(crate) fn c_path(&self) -> &CStr {
        &self.path
    }
}

fn last_os_error<T>() -> std::io::Result<T> {
    Err(std::io::Error::last_os_error())
}

/// `openat` of `relative` below the supervisor's `/proc`, close-on-exec.
pub(crate) fn open(relative: &str, flags: libc::c_int) -> std::io::Result<File> {
    let name = ProcName::of(relative);
    // SAFETY: the path is NUL-terminated; the descriptor is owned below.
    let fd = unsafe { libc::openat(name.dirfd, name.path.as_ptr(), flags | libc::O_CLOEXEC) };
    if fd < 0 {
        return last_os_error();
    }
    // SAFETY: openat returned a new owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// The whole of `relative` below the supervisor's `/proc`.
pub(crate) fn read(relative: &str) -> std::io::Result<Vec<u8>> {
    let mut contents = Vec::new();
    std::io::Read::read_to_end(&mut open(relative, libc::O_RDONLY)?, &mut contents)?;
    Ok(contents)
}

/// The whole of `relative` below the supervisor's `/proc`, as text.
pub(crate) fn read_to_string(relative: &str) -> std::io::Result<String> {
    String::from_utf8(read(relative)?)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
}

/// The target of the link `relative` below the supervisor's `/proc`.
pub(crate) fn read_link(relative: &str) -> std::io::Result<PathBuf> {
    let name = ProcName::of(relative);
    let mut buffer = vec![0u8; libc::PATH_MAX as usize];
    // SAFETY: the path is NUL-terminated and the buffer is writable for its
    // length.
    let count = unsafe {
        libc::readlinkat(
            name.dirfd,
            name.path.as_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
        )
    };
    if count < 0 {
        return last_os_error();
    }
    buffer.truncate(count as usize);
    Ok(PathBuf::from(std::ffi::OsString::from_vec(buffer)))
}

/// `fstatat` of `relative` below the supervisor's `/proc`, following links.
pub(crate) fn stat(relative: &str) -> std::io::Result<libc::stat> {
    let name = ProcName::of(relative);
    // SAFETY: an all-zero stat is a valid output buffer.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: the path is NUL-terminated and stat is writable.
    if unsafe { libc::fstatat(name.dirfd, name.path.as_ptr(), &mut stat, 0) } != 0 {
        return last_os_error();
    }
    Ok(stat)
}

/// Whether this host thread's root reaches the supervisor's `/proc` at
/// `/proc`: a procfs whose `self` is this process.
fn root_reaches_host_procfs() -> bool {
    // SAFETY: an all-zero statfs is a valid output buffer.
    let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: the path is NUL-terminated and fs is writable.
    if unsafe { libc::statfs(c"/proc".as_ptr(), &mut fs) } != 0
        || fs.f_type != libc::PROC_SUPER_MAGIC
    {
        return false;
    }
    // A procfs of another PID namespace has no `self` for this process.
    let mut own = [0u8; 32];
    // SAFETY: the path is NUL-terminated and own is writable for its length.
    let count =
        unsafe { libc::readlink(c"/proc/self".as_ptr(), own.as_mut_ptr().cast(), own.len()) };
    // SAFETY: getpid takes no arguments.
    let pid = unsafe { libc::getpid() };
    count > 0 && own[..count as usize] == *pid.to_string().as_bytes()
}

/// The absolute path of `relative` below `/proc`, for a call that takes only a
/// path, where this thread's root reaches the supervisor's `/proc`; where it
/// does not (a task whose root `pivot_root` moved to one without it), the
/// refusal by name `call` answers with instead (ENOSYS, with its typed
/// refusal recorded for the call's end).
pub(crate) fn path_only(relative: &str, call: &'static str) -> Result<CString, i64> {
    path_only_bytes(relative.as_bytes(), call)
}

/// [`path_only`] for a name that need not be UTF-8. A guest name reaches
/// here without a NUL byte; one with a NUL byte is answered EINVAL.
pub(crate) fn path_only_bytes(relative: &[u8], call: &'static str) -> Result<CString, i64> {
    if handle().is_none() || root_reaches_host_procfs() {
        return CString::new([b"/proc/", relative].concat()).map_err(|_| -libc::EINVAL as i64);
    }
    Err(crate::executor::refuse_without_host_procfs(call))
}
