/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Mount namespaces: `unshare(CLONE_NEWNS)`, `mount`, `umount2`,
//! `pivot_root`, `listmount` and `statmount`, performed by the kernel for the
//! calling task.
//!
//! Every guest task's calls run on a host thread of its own, and Linux keeps
//! a mount namespace per task (`nsproxy`), not per process: `unshare` with
//! `CLONE_NEWNS` moves only the calling thread to a new namespace, a copy of
//! its old one, with its own filesystem attributes (`CLONE_NEWNS` implies
//! `CLONE_FS`, kernel/fork.c `ksys_unshare`), and a thread created afterwards
//! starts in its creator's namespace. So this provider carries a guest
//! task's mount namespace as the namespace of the task's own host thread:
//!
//! - `unshare(CLONE_NEWNS)` unshares that thread's namespace, and moves the
//!   task's working-directory and root handles to the copies of their mounts
//!   in it, as `copy_mnt_ns` moves the task's `pwd` and `root`.
//! - `mount` and `umount2` run on that thread, so the kernel changes the
//!   task's namespace with Linux's rules (propagation, `EBUSY`, `MNT_DETACH`).
//!   Their paths are looked up as the task's (its working directory for a
//!   relative name, its changed root for an absolute one).
//! - `pivot_root` runs on that thread, and the kernel moves the root of every
//!   task of the namespace whose root was the old one (`chroot_fs_refs`):
//!   a task without a changed root looks its absolute names up from its host
//!   thread's root, so the move reaches the caller and the namespace's other
//!   processes alike.
//! - `listmount` and `statmount` run on that thread, so the kernel answers for
//!   the task's namespace, from the task's root.
//! - Every path lookup the task makes runs on that thread, so it resolves in
//!   the task's namespace with no further step, and a process the task
//!   creates starts in it, since its host thread is created by the task's.
//!
//! A task that never unshares keeps the executor's namespace, with no cost.
//! The alternatives: a model-only performer cannot back a tmpfs or make a bind
//! alias a directory, so the kernel must hold the mounts; and a context in a
//! separate host process, which a user namespace will need (only a
//! single-threaded process can create or join one), costs a process and an
//! exchange per call that a mount namespace does not need.
//!
//! The supervisor's own threads must stay in the run's first namespace, with
//! its root: so the run's first process, which runs on the thread that drives
//! the run, is refused `unshare(CLONE_NEWNS)`, and supervisor state reached by
//! path goes through handles opened before any task could move a root
//! ([`host_procfs`]).
//!
//! Not carried yet, each refused before it changes anything (ENOSYS, which
//! the caller names): `setns`, any other namespace flag of `unshare`,
//! `unshare(CLONE_NEWNS)` by the run's first process, and `pivot_root` by a
//! task with a changed root or one still in the run's first namespace. A
//! working-directory handle of another task that was the old root is not
//! moved by `pivot_root` (Linux moves it).

use super::*;

/// `statmount(2)` and `listmount(2)` (x86-64).
const SYS_STATMOUNT: libc::c_long = 457;
const SYS_LISTMOUNT: libc::c_long = 458;

/// The sizes of `struct mnt_id_req` Linux knows (`MNT_ID_REQ_SIZE_VER0` and
/// `MNT_ID_REQ_SIZE_VER1`); a request names its own size first.
const MNT_ID_REQ_SIZE_VER0: usize = 24;
const MNT_ID_REQ_SIZE_MAX: usize = 4096;

/// The largest `listmount` answer and `statmount` buffer taken here.
const LISTMOUNT_MAX_IDS: usize = 1 << 20;
const STATMOUNT_MAX_BUFFER: usize = 1 << 20;

/// Diagnostics of this provider's mount-namespace refusals
/// (`refuse_mount_namespace`).
pub(crate) const FIRST_PROCESS_UNSHARE_REFUSAL: &str = "KVM: the run's first process runs on \
     the thread that drives the run, whose mount namespace the supervisor uses, so it cannot \
     unshare(CLONE_NEWNS); a process it starts can";
pub(crate) const NO_HOST_PROCFS_REFUSAL: &str =
    "KVM: unshare(CLONE_NEWNS) needs the supervisor's /proc, which could not be opened";
pub(crate) const CHANGED_ROOT_PIVOT_REFUSAL: &str =
    "KVM does not implement pivot_root by a task whose root chroot changed";
pub(crate) const FIRST_NAMESPACE_PIVOT_REFUSAL: &str = "KVM: pivot_root in the run's first \
     mount namespace, which the supervisor uses, is refused; a task's own namespace \
     (unshare(CLONE_NEWNS)) can pivot";

/// The supervisor's `/proc`, opened before any task of this process can
/// change the mount namespace its host thread is in: the first `unshare`
/// opens it, before it unshares. A host thread's root moves when a task of
/// its namespace calls `pivot_root`, and the new root need not hold a
/// `/proc`; the handle reaches the same procfs whatever the thread's root.
static HOST_PROCFS: std::sync::OnceLock<Option<std::fs::File>> = std::sync::OnceLock::new();

/// [`HOST_PROCFS`], opened on first use.
pub(super) fn host_procfs() -> Option<RawFd> {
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
            (fd >= 0).then(|| unsafe { std::fs::File::from_raw_fd(fd) })
        })
        .as_ref()
        .map(|file| file.as_raw_fd())
}

/// The identity (device and inode) of the mount namespace of the task named
/// `task` below the supervisor's `/proc`: `thread-self` for this host
/// thread, `self` for the supervisor's first thread, which never leaves the
/// namespace the run started in.
fn mount_namespace_of(task: &std::ffi::CStr) -> Option<(u64, u64)> {
    let procfs = host_procfs()?;
    let mut path = task.to_bytes().to_vec();
    path.extend_from_slice(b"/ns/mnt\0");
    // SAFETY: an all-zero stat is a valid output buffer.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: path is NUL-terminated and stat is writable.
    let result = unsafe { libc::fstatat(procfs, path.as_ptr().cast(), &mut stat, 0) };
    (result == 0).then_some((stat.st_dev, stat.st_ino))
}

/// Whether this host thread is the supervisor's first thread, whose
/// `/proc/self` the other checks here compare against.
fn is_supervisor_first_thread() -> bool {
    // SAFETY: getpid and gettid take no arguments.
    unsafe { libc::getpid() == libc::gettid() }
}

/// Whether this host thread, and so the task it carries, is in a mount
/// namespace of its own (one a task created with `unshare(CLONE_NEWNS)`),
/// not the one the run started in, which the supervisor itself uses.
pub(super) fn in_task_mount_namespace() -> bool {
    match (
        mount_namespace_of(c"thread-self"),
        mount_namespace_of(c"self"),
    ) {
        (Some(thread), Some(supervisor)) => thread != supervisor,
        _ => false,
    }
}

/// `unshare(flags)` for the flags this provider carries: `CLONE_NEWNS`
/// (with the `CLONE_FS` it implies) moves the task to a new mount namespace;
/// `CLONE_FS` alone changes nothing, since every task here already has its
/// own working directory and root. Any other flag is not carried: ENOSYS,
/// before anything changes.
// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW(nested-containers-kvm-mntns): Review per-task mount namespaces on KVM.
pub(super) fn unshare(state: &mut LoadedStaticElf, args: &[u64; 6]) -> i64 {
    let flags = args[0] as libc::c_int;
    if flags & !(libc::CLONE_NEWNS | libc::CLONE_FS) != 0 {
        return negative_errno(libc::ENOSYS);
    }
    if flags & libc::CLONE_NEWNS == 0 {
        return 0;
    }
    // The run's first process runs on the thread that drives the run (the
    // embedder's), which on Hermit is the supervisor's own first thread: a
    // namespace or root that thread took would be the supervisor's too,
    // through the rest of the run and after it. Refused there; a process
    // the first one starts runs on a thread of its own and is not.
    if is_supervisor_first_thread() {
        return refuse_mount_namespace(FIRST_PROCESS_UNSHARE_REFUSAL);
    }
    if host_procfs().is_none() {
        return refuse_mount_namespace(NO_HOST_PROCFS_REFUSAL);
    }
    // The paths of the task's working directory and root, which the new
    // namespace's copies of their mounts take over (`copy_mnt_ns`).
    let cwd = canonical_fd_path(state.fs_context.cwd_fd.as_raw_fd()).ok();
    let root = match guest_root_fd(state) {
        Some(root_fd) => match canonical_fd_path(root_fd) {
            Ok(path) => Some(path),
            Err(error) => return error,
        },
        None => None,
    };
    // SAFETY: unshare takes no pointers; it changes only this thread.
    if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
        return io_error(std::io::Error::last_os_error());
    }
    let reopen = |path: &std::path::Path| -> Option<std::fs::File> {
        let path = CString::new(path.as_os_str().as_bytes()).ok()?;
        // SAFETY: path is NUL-terminated and the flags are a valid O_PATH set.
        let fd = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        // SAFETY: open returned a new owned descriptor.
        (fd >= 0).then(|| unsafe { std::fs::File::from_raw_fd(fd) })
    };
    // A directory that has been removed keeps its old handle.
    if let Some(directory) = cwd.as_deref().and_then(reopen) {
        state.fs_context.cwd_fd = directory;
    }
    if let Some(directory) = root.as_deref().and_then(reopen) {
        state.fs_context.root = Some(std::sync::Arc::new(crate::elf::GuestRoot {
            dir: directory,
        }));
    }
    0
}

/// A guest path as the kernel looks it up for a mount-family call on this
/// thread: an absolute name as it is under the executor's root; a relative
/// name below the task's working directory; and under a changed root, the
/// object the name reaches in it, named by this process's descriptor link.
/// Holds the descriptor the link names until the call is made.
struct MountPath {
    _held: Option<std::fs::File>,
    path: CString,
}

impl MountPath {
    fn of(state: &LoadedStaticElf, path: &[u8]) -> Result<Self, i64> {
        if path.is_empty() {
            return Err(negative_errno(libc::ENOENT));
        }
        if state.fs_context.root.is_some() {
            let (host_dirfd, below_root) = host_dirfd_and_path(state, libc::AT_FDCWD, path)?;
            let held = open_host_metadata_path(state, host_dirfd, &below_root, false)?;
            let path = CString::new(format!("/proc/self/fd/{}", held.as_raw_fd()))
                .expect("descriptor path has no NUL");
            return Ok(Self {
                _held: Some(held),
                path,
            });
        }
        let path = if path.starts_with(b"/") {
            path.to_vec()
        } else {
            [
                format!("/proc/self/fd/{}/", state.fs_context.cwd_fd.as_raw_fd()).as_bytes(),
                path,
            ]
            .concat()
        };
        Ok(Self {
            _held: None,
            path: CString::new(path).map_err(|_| negative_errno(libc::EINVAL))?,
        })
    }
}

/// The NUL-terminated guest string at `address`, `None` for a null pointer.
fn optional_string(memory: &GuestMemory, address: u64) -> Result<Option<Vec<u8>>, i64> {
    if address == 0 {
        return Ok(None);
    }
    read_c_string(&ProviderMemory(memory), address, libc::PATH_MAX as usize)
        .map(Some)
        .map_err(read_c_string_errno)
}

/// `mount(source, target, fstype, flags, data)` on this task's namespace:
/// the target is looked up as the task's path, and so is the source of a
/// bind or a move; the file system type and the option string go as the
/// guest gave them.
// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW(nested-containers-kvm-mntns): Review per-task mount namespaces on KVM.
pub(super) fn mount(memory: &GuestMemory, state: &LoadedStaticElf, args: &[u64; 6]) -> i64 {
    let flags = args[3] as libc::c_ulong;
    let strings = (|| {
        let source = optional_string(memory, args[0])?;
        let target =
            optional_string(memory, args[1])?.ok_or_else(|| negative_errno(libc::EFAULT))?;
        let fstype = optional_string(memory, args[2])?;
        let data = optional_string(memory, args[4])?;
        Ok::<_, i64>((source, target, fstype, data))
    })();
    let (source, target, fstype, data) = match strings {
        Ok(strings) => strings,
        Err(error) => return error,
    };
    let target = match MountPath::of(state, &target) {
        Ok(target) => target,
        Err(error) => return error,
    };
    let source = match source {
        Some(source) if flags & (libc::MS_BIND | libc::MS_MOVE) != 0 => {
            match MountPath::of(state, &source) {
                Ok(source) => Some(source),
                Err(error) => return error,
            }
        }
        Some(source) => match CString::new(source) {
            Ok(path) => Some(MountPath { _held: None, path }),
            Err(_) => return negative_errno(libc::EINVAL),
        },
        None => None,
    };
    let fstype = match fstype.map(CString::new).transpose() {
        Ok(fstype) => fstype,
        Err(_) => return negative_errno(libc::EINVAL),
    };
    let data = match data.map(CString::new).transpose() {
        Ok(data) => data,
        Err(_) => return negative_errno(libc::EINVAL),
    };
    // SAFETY: every pointer is NUL-terminated or null and lives for the call.
    let result = unsafe {
        libc::mount(
            source
                .as_ref()
                .map_or(std::ptr::null(), |source| source.path.as_ptr()),
            target.path.as_ptr(),
            fstype
                .as_ref()
                .map_or(std::ptr::null(), |fstype| fstype.as_ptr()),
            flags,
            data.as_ref().map_or(std::ptr::null(), |data| {
                data.as_ptr().cast::<libc::c_void>()
            }),
        )
    };
    if result == 0 {
        0
    } else {
        io_error(std::io::Error::last_os_error())
    }
}

/// `umount2(target, flags)` on this task's namespace, the target looked up as
/// the task's path.
// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW(nested-containers-kvm-mntns): Review per-task mount namespaces on KVM.
pub(super) fn umount2(memory: &GuestMemory, state: &LoadedStaticElf, args: &[u64; 6]) -> i64 {
    let target = match optional_string(memory, args[0]) {
        Ok(Some(target)) => target,
        Ok(None) => return negative_errno(libc::EFAULT),
        Err(error) => return error,
    };
    let target = match MountPath::of(state, &target) {
        Ok(target) => target,
        Err(error) => return error,
    };
    // SAFETY: the target is NUL-terminated and lives for the call.
    if unsafe { libc::umount2(target.path.as_ptr(), args[1] as libc::c_int) } == 0 {
        0
    } else {
        io_error(std::io::Error::last_os_error())
    }
}

/// `pivot_root(new_root, put_old)` in this task's mount namespace, on its
/// host thread, with both paths looked up as the task's. The kernel moves
/// the namespace's root mount to `put_old`, makes `new_root` the root, and
/// moves the root and working directory of every task of the namespace that
/// had the old root as either to the new one (`chroot_fs_refs`,
/// fs/namespace.c). A task here without a changed root looks its absolute
/// names up from its host thread's root, so the move reaches every task of
/// the namespace, the caller and other processes alike, as on Linux; the
/// caller's own working-directory handle moves with it when it was the old
/// root.
///
/// Not carried, refused before anything changes (ENOSYS, which the caller
/// names): a task with a changed root (`chroot`), whose root is this
/// provider's handle rather than its host thread's; and a task still in the
/// mount namespace the run started in, which the supervisor itself uses
/// (`unshare` keeps the supervisor's first thread there).
// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW(nested-containers-kvm-mntns): Review pivot_root on KVM.
pub(super) fn pivot_root(
    memory: &GuestMemory,
    state: &mut LoadedStaticElf,
    args: &[u64; 6],
) -> i64 {
    if state.fs_context.root.is_some() {
        return refuse_mount_namespace(CHANGED_ROOT_PIVOT_REFUSAL);
    }
    if !in_task_mount_namespace() {
        return refuse_mount_namespace(FIRST_NAMESPACE_PIVOT_REFUSAL);
    }
    let paths = (|| {
        let new_root =
            optional_string(memory, args[0])?.ok_or_else(|| negative_errno(libc::EFAULT))?;
        let put_old =
            optional_string(memory, args[1])?.ok_or_else(|| negative_errno(libc::EFAULT))?;
        Ok::<_, i64>((
            MountPath::of(state, &new_root)?,
            MountPath::of(state, &put_old)?,
        ))
    })();
    let (new_root, put_old) = match paths {
        Ok(paths) => paths,
        Err(error) => return error,
    };
    // Whether the task's working directory is the old root, which the
    // kernel moves for its host thread but not for this handle.
    let cwd_was_root = same_directory(state.fs_context.cwd_fd.as_raw_fd(), c"/");
    // SAFETY: both paths are NUL-terminated and live for the call.
    let result = unsafe {
        libc::syscall(
            libc::SYS_pivot_root,
            new_root.path.as_ptr(),
            put_old.path.as_ptr(),
        )
    };
    if result != 0 {
        return io_error(std::io::Error::last_os_error());
    }
    if cwd_was_root {
        // SAFETY: the path is NUL-terminated and the flags are a valid
        // O_PATH set.
        let fd = unsafe {
            libc::open(
                c"/".as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd >= 0 {
            // SAFETY: open returned a new owned descriptor.
            state.fs_context.cwd_fd = unsafe { std::fs::File::from_raw_fd(fd) };
        }
    }
    0
}

/// Whether descriptor `fd` and the host path `path`, looked up from this
/// host thread's root, name the same directory on the same mount.
fn same_directory(fd: RawFd, path: &std::ffi::CStr) -> bool {
    let identity = |stat: &libc::statx| {
        (
            stat.stx_mnt_id,
            stat.stx_ino,
            stat.stx_dev_major,
            stat.stx_dev_minor,
        )
    };
    // SAFETY: all-zero statx buffers are valid outputs.
    let mut by_fd: libc::statx = unsafe { std::mem::zeroed() };
    let mut by_path: libc::statx = unsafe { std::mem::zeroed() };
    let mask = libc::STATX_INO | libc::STATX_MNT_ID;
    // SAFETY: the paths are NUL-terminated and the buffers writable.
    let fd_ok =
        unsafe { libc::statx(fd, c"".as_ptr(), libc::AT_EMPTY_PATH, mask, &mut by_fd) } == 0;
    let path_ok = unsafe { libc::statx(libc::AT_FDCWD, path.as_ptr(), 0, mask, &mut by_path) } == 0;
    fd_ok && path_ok && identity(&by_fd) == identity(&by_path)
}

/// The guest's `struct mnt_id_req` at `address`, as its own size field
/// gives it.
fn read_mnt_id_req(memory: &GuestMemory, address: u64) -> Result<Vec<u8>, i64> {
    let mut size = [0u8; 4];
    memory
        .user()
        .read(address, &mut size)
        .map_err(|_| negative_errno(libc::EFAULT))?;
    let size = u32::from_ne_bytes(size) as usize;
    if !(MNT_ID_REQ_SIZE_VER0..=MNT_ID_REQ_SIZE_MAX).contains(&size) {
        return Err(negative_errno(libc::EINVAL));
    }
    let mut request = vec![0u8; size];
    memory
        .user()
        .read(address, &mut request)
        .map_err(|_| negative_errno(libc::EFAULT))?;
    Ok(request)
}

/// `listmount(req, mnt_ids, nr_mnt_ids, flags)` for this task's namespace.
// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW(nested-containers-kvm-mntns): Review per-task mount namespaces on KVM.
pub(super) fn listmount(memory: &GuestMemory, args: &[u64; 6]) -> i64 {
    let request = match read_mnt_id_req(memory, args[0]) {
        Ok(request) => request,
        Err(error) => return error,
    };
    let count = (args[2] as usize).min(LISTMOUNT_MAX_IDS);
    let mut ids = vec![0u64; count];
    // SAFETY: the request and the answer buffer are live host buffers of the
    // sizes given.
    let listed = unsafe {
        libc::syscall(
            SYS_LISTMOUNT,
            request.as_ptr(),
            ids.as_mut_ptr(),
            count,
            args[3] as libc::c_uint,
        )
    };
    if listed < 0 {
        return io_error(std::io::Error::last_os_error());
    }
    let bytes: Vec<u8> = ids[..listed as usize]
        .iter()
        .flat_map(|id| id.to_ne_bytes())
        .collect();
    if !bytes.is_empty() && memory.user().copy_to_user(args[1], &bytes).is_err() {
        return negative_errno(libc::EFAULT);
    }
    listed
}

/// `statmount(req, buf, bufsize, flags)` for this task's namespace: the
/// kernel's answer, copied back as long as its own size field says.
// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW(nested-containers-kvm-mntns): Review per-task mount namespaces on KVM.
pub(super) fn statmount(memory: &GuestMemory, args: &[u64; 6]) -> i64 {
    let request = match read_mnt_id_req(memory, args[0]) {
        Ok(request) => request,
        Err(error) => return error,
    };
    let size = (args[2] as usize).min(STATMOUNT_MAX_BUFFER);
    let mut buffer = vec![0u8; size];
    // SAFETY: the request and the answer buffer are live host buffers of the
    // sizes given.
    let result = unsafe {
        libc::syscall(
            SYS_STATMOUNT,
            request.as_ptr(),
            buffer.as_mut_ptr(),
            size,
            args[3] as libc::c_uint,
        )
    };
    if result < 0 {
        return io_error(std::io::Error::last_os_error());
    }
    let written = if buffer.len() >= 4 {
        (u32::from_ne_bytes(buffer[..4].try_into().expect("four bytes")) as usize).min(size)
    } else {
        0
    };
    if written > 0
        && memory
            .user()
            .copy_to_user(args[1], &buffer[..written])
            .is_err()
    {
        return negative_errno(libc::EFAULT);
    }
    result
}
