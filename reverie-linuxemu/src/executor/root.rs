/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! A task's root directory: `chroot(2)` and the lookups of a task whose root
//! it changed (Linux: `fs_struct.root`, fs/open.c `ksys_chroot`, and the
//! root that fs/namei.c `path_init` and `follow_dotdot` use).
//!
//! The executor runs every guest process in its own host process, whose root
//! it never changes. A guest's changed root is a handle on the directory
//! (`crate::elf::GuestRoot`), and its lookups are made from that handle with
//! `RESOLVE_IN_ROOT`, which gives them Linux's rules for a chrooted task: an
//! absolute name, or an absolute symbolic link met on the way, starts at the
//! root, and `..` at the root stays there.
//!
//! - An absolute name is looked up from the root.
//! - A relative name is looked up from its base, the working directory or a
//!   descriptor, as before when the base is outside the root: Linux lets a
//!   working directory or a descriptor kept from before the chroot reach
//!   outside it. When the base is the root or below it, the name is looked
//!   up from the root through the base's path below the root, so that `..`
//!   stops at the root as it does on Linux.
//! - A call that creates or removes a name looks up the name's directory in
//!   the root and makes the change there ([`MutationTarget`]).
//!
//! Known difference from Linux, kept rather than hidden: a relative lookup
//! from a base outside the root follows an absolute symbolic link from the
//! executor's root, where Linux restarts it at the task's root.

use std::os::unix::fs::MetadataExt;
use std::sync::Arc;

use super::*;

/// openat2's `RESOLVE_IN_ROOT` (include/uapi/linux/openat2.h).
pub(super) const RESOLVE_IN_ROOT: u64 = 0x10;

/// `CAP_SYS_CHROOT` (include/uapi/linux/capability.h).
const CAP_SYS_CHROOT: u32 = 18;

/// The host descriptor of the task's root, if `chroot` changed it.
pub(super) fn guest_root_fd(state: &LoadedStaticElf) -> Option<RawFd> {
    state
        .fs_context
        .root
        .as_ref()
        .map(|root| root.dir.as_raw_fd())
}

/// The resolve flag a lookup from `host_dirfd` takes: `RESOLVE_IN_ROOT` when
/// `host_dirfd` is the task's changed root, so that the lookup's `..` stops
/// there and an absolute symbolic link restarts there; none otherwise. Only
/// [`path_in_root`] hands out the root's descriptor as a base.
pub(super) fn root_resolve(state: &LoadedStaticElf, host_dirfd: RawFd) -> u64 {
    if guest_root_fd(state) == Some(host_dirfd) {
        RESOLVE_IN_ROOT
    } else {
        0
    }
}

/// Under a changed root, where a lookup of `path` starts and what it looks
/// up from there: the root and the name below it, for an absolute name and
/// for a relative name whose base (`base`, the host descriptor of the
/// working directory or of the descriptor the call names) is the root or
/// below it. `None` with the root unchanged, for an empty name (which names
/// the base itself), and for a relative name whose base is outside the root,
/// which is looked up from the base as before.
pub(super) fn path_in_root(
    state: &LoadedStaticElf,
    base: RawFd,
    path: &[u8],
) -> Result<Option<(RawFd, CString)>, i64> {
    let Some(root_fd) = guest_root_fd(state) else {
        return Ok(None);
    };
    if path.is_empty() {
        return Ok(None);
    }
    let below_root = if path.starts_with(b"/") {
        let rest = &path[path
            .iter()
            .position(|byte| *byte != b'/')
            .unwrap_or(path.len())..];
        if rest.is_empty() {
            b".".to_vec()
        } else {
            rest.to_vec()
        }
    } else {
        let Some(base_below_root) = path_below_root(root_fd, base)? else {
            return Ok(None);
        };
        if base_below_root.is_empty() {
            path.to_vec()
        } else {
            [&base_below_root[..], b"/", path].concat()
        }
    };
    CString::new(below_root)
        .map(|below_root| Some((root_fd, below_root)))
        .map_err(|_| negative_errno(libc::EINVAL))
}

/// The path of the directory `fd` below the directory `root_fd`, both host
/// descriptors, as their current host paths spell it: empty for the root
/// itself, `None` for a directory outside it, or one removed.
fn path_below_root(root_fd: RawFd, fd: RawFd) -> Result<Option<Vec<u8>>, i64> {
    let root = canonical_fd_path(root_fd)?.into_os_string().into_vec();
    let Ok(directory) = canonical_fd_path(fd) else {
        return Ok(None);
    };
    let directory = directory.into_os_string().into_vec();
    if directory.ends_with(b" (deleted)") || root.ends_with(b" (deleted)") {
        return Ok(None);
    }
    if directory == root {
        return Ok(Some(Vec::new()));
    }
    let mut prefix = root;
    if !prefix.ends_with(b"/") {
        prefix.push(b'/');
    }
    Ok(directory
        .strip_prefix(prefix.as_slice())
        .map(<[u8]>::to_vec))
}

/// `getcwd`'s text for the working directory whose host path is `path`, for
/// a task whose root is `root_fd`: its path below the root, `/` for the root,
/// and, for a directory outside the root, the path Linux prints after
/// `(unreachable)` (fs/d_path.c `prepend_unreachable`).
pub(super) fn cwd_text_in_root(root_fd: RawFd, path: Vec<u8>) -> Result<Vec<u8>, i64> {
    let root = canonical_fd_path(root_fd)?.into_os_string().into_vec();
    if path == root {
        return Ok(b"/".to_vec());
    }
    let mut prefix = root;
    if !prefix.ends_with(b"/") {
        prefix.push(b'/');
    }
    Ok(match path.strip_prefix(prefix.as_slice()) {
        Some(below) => [b"/", below].concat(),
        None => [&b"(unreachable)"[..], &path[..]].concat(),
    })
}

/// The directory and final name a call that creates, removes or renames the
/// name `path` (looked up from `host_dirfd`) changes. Under a changed root,
/// where `host_dirfd` is the root (`path_in_root`), the directory is looked
/// up in the root (`RESOLVE_IN_ROOT`) and the call names the final component
/// in it, so that neither `..` nor a symbolic link on the way leaves the
/// root; otherwise the call is made as before, on `host_dirfd` and `path`.
/// A trailing `/` stays on the final name, which keeps its meaning.
pub(super) struct MutationTarget {
    /// Keeps the looked-up directory open for the call.
    _directory: Option<std::fs::File>,
    pub(super) dirfd: RawFd,
    pub(super) name: CString,
}

impl MutationTarget {
    pub(super) fn of(state: &LoadedStaticElf, host_dirfd: RawFd, path: &CStr) -> Result<Self, i64> {
        if root_resolve(state, host_dirfd) == 0 {
            return Ok(Self {
                _directory: None,
                dirfd: host_dirfd,
                name: path.to_owned(),
            });
        }
        let bytes = path.to_bytes();
        let target_end = bytes
            .iter()
            .rposition(|byte| *byte != b'/')
            .map_or(0, |index| index + 1);
        let (parent, name) = match bytes[..target_end].iter().rposition(|byte| *byte == b'/') {
            Some(index) => (&bytes[..index], &bytes[index + 1..]),
            None => (&b""[..], bytes),
        };
        let parent = if parent.is_empty() { b"." } else { parent };
        let parent = CString::new(parent).map_err(|_| negative_errno(libc::EINVAL))?;
        let how = OpenHow {
            flags: (libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64,
            mode: 0,
            resolve: RESOLVE_NO_MAGICLINKS | RESOLVE_IN_ROOT,
        };
        // SAFETY: parent and how are live for the call and host_dirfd is the
        // task's root handle.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                host_dirfd,
                parent.as_ptr(),
                &how,
                std::mem::size_of::<OpenHow>(),
            )
        };
        if fd < 0 {
            return Err(io_error(std::io::Error::last_os_error()));
        }
        // SAFETY: openat2 returned a new owned descriptor.
        let directory = unsafe { std::fs::File::from_raw_fd(fd as RawFd) };
        ensure_path_object_allowed(state, &directory)?;
        let name = if name.is_empty() { b"." } else { name };
        Ok(Self {
            dirfd: directory.as_raw_fd(),
            _directory: Some(directory),
            name: CString::new(name).map_err(|_| negative_errno(libc::EINVAL))?,
        })
    }
}

/// Whether the directories open on host descriptors `a` and `b` are one:
/// the same inode on the same mount, as `path_equal` compares roots.
fn same_directory(a: RawFd, b: RawFd) -> Result<bool, i64> {
    let identity = |fd: RawFd| -> Result<(u64, u64, u32, u32), i64> {
        // SAFETY: an all-zero statx is a valid output buffer.
        let mut statx: libc::statx = unsafe { std::mem::zeroed() };
        // SAFETY: fd is live, the path is empty with AT_EMPTY_PATH, and
        // statx is writable.
        let result = unsafe {
            libc::statx(
                fd,
                c"".as_ptr(),
                libc::AT_EMPTY_PATH,
                libc::STATX_INO | libc::STATX_MNT_ID,
                &mut statx,
            )
        };
        if result != 0 {
            return Err(io_error(std::io::Error::last_os_error()));
        }
        Ok((
            statx.stx_ino,
            statx.stx_mnt_id,
            statx.stx_dev_major,
            statx.stx_dev_minor,
        ))
    };
    Ok(identity(a)? == identity(b)?)
}

/// `CAP_DAC_OVERRIDE` and `CAP_DAC_READ_SEARCH`.
const CAP_DAC_OVERRIDE: u32 = 1;
const CAP_DAC_READ_SEARCH: u32 = 2;

/// Whether the task may search `directory` (fs/namei.c `generic_permission`
/// for `MAY_EXEC` on a directory): the host's answer for the executor, whose
/// ids the task has (this executor changes no id), and, when the task has
/// neither `CAP_DAC_OVERRIDE` nor `CAP_DAC_READ_SEARCH` in its capabilities,
/// which the executor keeps for it, the directory's mode for those ids: the
/// owner's bit for its owner, the group's for a member of its group, the
/// others' for everyone else.
fn guest_may_search(state: &LoadedStaticElf, directory: &std::fs::File) -> Result<bool, i64> {
    // SAFETY: the descriptor is live and the path is empty with AT_EMPTY_PATH.
    let host = unsafe {
        libc::syscall(
            libc::SYS_faccessat2,
            directory.as_raw_fd(),
            c"".as_ptr(),
            libc::X_OK,
            libc::AT_EMPTY_PATH | libc::AT_EACCESS,
        )
    };
    if host != 0 {
        let error = std::io::Error::last_os_error();
        return if error.raw_os_error() == Some(libc::EACCES) {
            Ok(false)
        } else {
            Err(io_error(error))
        };
    }
    let overrides = (1 << CAP_DAC_OVERRIDE) | (1 << CAP_DAC_READ_SEARCH);
    if state.credentials.capability_effective & overrides != 0 {
        return Ok(true);
    }
    let metadata = directory.metadata().map_err(io_error)?;
    let mode = metadata.mode();
    // SAFETY: these calls take no arguments and cannot fail.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let in_group = metadata.gid() == gid || {
        let mut groups = [0 as libc::gid_t; 256];
        // SAFETY: groups is writable for its length.
        let count = unsafe { libc::getgroups(groups.len() as libc::c_int, groups.as_mut_ptr()) };
        count > 0 && groups[..count as usize].contains(&metadata.gid())
    };
    Ok(if metadata.uid() == uid {
        mode & libc::S_IXUSR != 0
    } else if in_group {
        mode & libc::S_IXGRP != 0
    } else {
        mode & libc::S_IXOTH != 0
    })
}

/// `chroot(path)` (fs/open.c `ksys_chroot`): the name is looked up as a
/// directory, following symbolic links (ENOENT, ENOTDIR, ELOOP, EACCES on
/// the way); then the caller needs search permission on it (EACCES), then
/// `CAP_SYS_CHROOT` in its user namespace (EPERM); then the directory is its
/// root. The working directory is left as it is, even outside the new root.
/// A root that is the one the task has, or the executor's own, keeps or
/// restores the task's original lookups.
// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW(nested-containers-kvm-chroot): Review chroot's per-task root on KVM.
pub(super) fn chroot(memory: &GuestMemory, state: &mut LoadedStaticElf, args: &[u64; 6]) -> i64 {
    let path = match read_c_string(&ProviderMemory(memory), args[0], 4096) {
        Ok(path) => path,
        Err(error) => return read_c_string_errno(error),
    };
    if path.is_empty() {
        return negative_errno(libc::ENOENT);
    }
    let (host_dirfd, path) = match host_dirfd_and_path(state, libc::AT_FDCWD, &path) {
        Ok(resolved) => resolved,
        Err(error) => return error,
    };
    let directory = match open_cwd_directory(state, host_dirfd, &path) {
        Ok(directory) => directory,
        Err(error) => return error,
    };
    match guest_may_search(state, &directory) {
        Ok(true) => {}
        Ok(false) => return negative_errno(libc::EACCES),
        Err(error) => return error,
    }
    if state.credentials.capability_effective & (1 << CAP_SYS_CHROOT) == 0 {
        return negative_errno(libc::EPERM);
    }
    if let Some(root_fd) = guest_root_fd(state) {
        match same_directory(directory.as_raw_fd(), root_fd) {
            Ok(true) => return 0,
            Ok(false) => {}
            Err(error) => return error,
        }
    }
    let own_root = match std::fs::File::open("/") {
        Ok(own_root) => own_root,
        Err(error) => return io_error(error),
    };
    match same_directory(directory.as_raw_fd(), own_root.as_raw_fd()) {
        Ok(true) => state.fs_context.root = None,
        Ok(false) => {
            state.fs_context.root = Some(Arc::new(crate::elf::GuestRoot { dir: directory }))
        }
        Err(error) => return error,
    }
    0
}
