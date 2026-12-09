/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Mount namespaces: `unshare(CLONE_NEWNS)`, `mount`, `umount2`,
//! `pivot_root`, `listmount` and `statmount`, performed by the kernel for the
//! calling task; and the IPC and cgroup namespaces of `unshare`, carried the
//! same way (`HOST_THREAD_NAMESPACES`).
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
//! The supervisor's own threads stay in the run's first namespace, with its
//! root. Whether that namespace may change under them depends on who else
//! uses it:
//! - By default the provider cannot know that nothing outside the run uses
//!   the namespace the run started in (an embedder's own, or the host's), so
//!   it keeps it unchanged: only a thread a backend marked as one task's own
//!   (`mark_task_thread`) may unshare (the run's first process runs on the
//!   thread that drives the run, which is not one), and `mount` and `umount2`
//!   run only in a task's own namespace.
//! - An embedder that made the namespace for the run alone, before any of the
//!   run's threads, so that no process outside the run uses it and it ends
//!   with the run, declares it ([`PrivateMountNamespace`], set on the loaded
//!   image). Then the guest's mounts and unmounts there are the run's alone,
//!   as a ptrace tracer's guest shares its tracer's namespace: a task may
//!   mount and unmount in it, and the run's first process may unshare on
//!   the thread that drives the run, which takes that thread (and every
//!   thread it starts later) into the new namespaces.
//! - `pivot_root` stays refused in the run's first namespace, whose root
//!   every supervisor thread has (`chroot_fs_refs` would move them all), and
//!   on the thread that drives the run, whose root the embedder's own code
//!   uses after the run.
//! - Supervisor state reached by path goes through handles opened before any
//!   task could mount or move a root (`crate::host_proc`, which the first
//!   `unshare` or `mount` opens before it changes anything), and a call that
//!   takes only a path through the supervisor's `/proc` is refused where the
//!   task's root no longer reaches it.
//!
//! `pivot_root` moves the root and working-directory handles of the
//! namespace's other tasks that were the old root at each one's next call
//! (`follow_pivots`). A move's handle on its new root is held only while a
//! live task has not followed it ([`PivotsFollowed`]).
//!
//! A named gap: Linux moves the other tasks at the pivot itself
//! (`chroot_fs_refs`), so their `/proc/<pid>/cwd` and `/proc/<pid>/root`
//! show the new root at once; here a task blocked in a call shows the old
//! one until that call returns. No reader can see the difference now:
//! - from another mount namespace, Linux renders both as the namespace's own
//!   root, `/`, moved or not;
//! - inside the namespace after the pivot, a `/proc` is one the guest mounted
//!   there, and a lookup below a procfs the guest mounted is refused by
//!   name (`UnsupportedOperation::Procfs`).
//!
//! It becomes visible once a guest can mount a procfs this provider serves.
//!
//! Not carried yet, each refused before it changes anything (ENOSYS, which
//! the caller names): `setns`, the PID and network flags of `unshare`, the
//! namespace flags of `clone` and `clone3`, and `pivot_root` by a task with
//! a changed root. A PID namespace is not a host thread's to carry: this
//! provider's pids are its own, run-wide, so a PID namespace is a
//! translation of them at every place a pid crosses into the guest, with the
//! semantics from the composition's model.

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
pub(crate) const FIRST_PROCESS_UNSHARE_REFUSAL: &str = "KVM: unshare of a namespace on a thread \
     the supervisor also uses (the run's first process runs on the thread that drives the run) \
     is refused: the namespace would be the supervisor's too; a process it starts can unshare";
pub(crate) const NO_HOST_PROCFS_REFUSAL: &str =
    "KVM: unshare(CLONE_NEWNS) needs the supervisor's /proc, which could not be opened";
pub(crate) const CHANGED_ROOT_PIVOT_REFUSAL: &str =
    "KVM does not implement pivot_root by a task whose root chroot changed";
pub(crate) const FIRST_NAMESPACE_PIVOT_REFUSAL: &str = "KVM: pivot_root in the run's first \
     mount namespace, which the supervisor uses, is refused; a task's own namespace \
     (unshare(CLONE_NEWNS)) can pivot";
pub(crate) const FIRST_NAMESPACE_MOUNT_REFUSAL: &str = "KVM: mount in the run's first mount \
     namespace, which the supervisor uses, is refused; a task's own namespace \
     (unshare(CLONE_NEWNS)) can mount";
pub(crate) const FIRST_NAMESPACE_UMOUNT_REFUSAL: &str = "KVM: umount2 in the run's first mount \
     namespace, which the supervisor uses, is refused; a task's own namespace \
     (unshare(CLONE_NEWNS)) can unmount";
pub(crate) const DRIVING_THREAD_PIVOT_REFUSAL: &str = "KVM: pivot_root by the run's first \
     process, which runs on the thread that drives the run, is refused: that thread's root is \
     the supervisor's too; a process it starts can pivot";
pub(crate) const NO_HOST_PROCFS_MOUNT_REFUSAL: &str =
    "KVM: mount needs the supervisor's /proc, which could not be opened";

/// The supervisor's `/proc` (`crate::host_proc`), which the first `unshare`
/// opens before it unshares, so that it is open before any task can move a
/// root.
pub(super) fn host_procfs() -> Option<RawFd> {
    crate::host_proc::handle()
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

thread_local! {
    /// Whether this host thread runs one guest task's calls and nothing of
    /// the supervisor's own (`mark_task_thread`).
    static TASK_THREAD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Marks the calling host thread as one that runs one guest task's calls and
/// nothing of the supervisor's own, as a backend's thread for a guest
/// process or guest thread does: only on such a thread may a task move into
/// a mount namespace of its own (`unshare`), since every thread it starts
/// follows it there and nothing of the supervisor's does. The thread that
/// drives the run, which runs the run's first process, is not one.
pub fn mark_task_thread() {
    TASK_THREAD.with(|task| task.set(true));
}

fn is_task_thread() -> bool {
    TASK_THREAD.with(std::cell::Cell::get)
}

/// The mount namespace a run started in, declared by the embedder that made
/// it for the run alone: no process outside the run uses it, and it ends with
/// the run (as a container's namespace, made at the container's clone before
/// any of the run's threads, ends with the container). The declaration is the
/// embedder's; the provider keeps the namespace's identity, read on the
/// thread that declares it, which must be in it.
#[derive(Clone, Debug)]
pub struct PrivateMountNamespace {
    identity: (u64, u64),
    /// The mount namespace the thread that drives the run moved to with the
    /// run's first process's `unshare(CLONE_NEWNS)`, if it did: that thread
    /// has its root, so a `pivot_root` there would move the root the
    /// embedder's own code uses after the run (`chroot_fs_refs`). Shared by
    /// every task of the run.
    driving_thread_namespace: std::sync::Arc<std::sync::Mutex<Option<(u64, u64)>>>,
    /// Where the declaring thread, the one that drives the run, started.
    origin: std::sync::Arc<DrivingThreadOrigin>,
}

impl PrivateMountNamespace {
    /// The calling thread's mount namespace, declared the run's alone, with
    /// handles on where the thread is now (`DrivingThreadOrigin`), which it
    /// returns to after the run; `None` where its `/proc` or a handle cannot
    /// be opened.
    pub fn of_calling_thread() -> Option<Self> {
        let identity = mount_namespace_of(c"thread-self")?;
        let origin = DrivingThreadOrigin::of_calling_thread()?;
        Some(Self {
            identity,
            driving_thread_namespace: Default::default(),
            origin: std::sync::Arc::new(origin),
        })
    }

    fn driving_thread_namespace(&self) -> Option<(u64, u64)> {
        *self
            .driving_thread_namespace
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Where the thread that drives a run started: handles on its mount, IPC
/// and cgroup namespaces, its root and its working directory, opened when the
/// embedder declared the run's namespace (`PrivateMountNamespace`), before the
/// guest runs. The run's first process may unshare on that thread
/// (`unshare`); after the run the thread returns here
/// ([`return_driving_thread`]), so the embedder's code after the run looks its
/// paths up, and finds its IPC objects, where it did before the run.
#[derive(Debug)]
struct DrivingThreadOrigin {
    mount: std::fs::File,
    ipc: std::fs::File,
    cgroup: std::fs::File,
    root: std::fs::File,
    cwd: std::fs::File,
}

impl DrivingThreadOrigin {
    fn of_calling_thread() -> Option<Self> {
        let namespace = |name: &str| {
            crate::host_proc::open(&format!("thread-self/ns/{name}"), libc::O_RDONLY).ok()
        };
        let directory = |path: &std::ffi::CStr| {
            // SAFETY: the path is NUL-terminated and the flags are a valid
            // O_PATH set.
            let fd = unsafe {
                libc::open(
                    path.as_ptr(),
                    libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            // SAFETY: open returned a new owned descriptor.
            (fd >= 0).then(|| unsafe { std::fs::File::from_raw_fd(fd) })
        };
        Some(Self {
            mount: namespace("mnt")?,
            ipc: namespace("ipc")?,
            cgroup: namespace("cgroup")?,
            root: directory(c"/")?,
            cwd: directory(c".")?,
        })
    }

    /// Returns the calling thread here: see [`return_driving_thread`].
    fn return_calling_thread(&self) -> std::io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let moved = |handle: &std::fs::File, name: &str| -> std::io::Result<bool> {
            let origin = handle.metadata()?;
            let now = crate::host_proc::stat(&format!("thread-self/ns/{name}"))?;
            Ok((origin.dev(), origin.ino()) != (now.st_dev, now.st_ino))
        };
        let setns = |handle: &std::fs::File, kind: libc::c_int, step: &str| {
            // SAFETY: setns takes a descriptor this struct owns.
            if unsafe { libc::setns(handle.as_raw_fd(), kind) } == 0 {
                Ok(())
            } else {
                let error = std::io::Error::last_os_error();
                Err(std::io::Error::new(
                    error.kind(),
                    format!("{step}: {error}"),
                ))
            }
        };
        let last = |result: libc::c_int, step: &str| {
            if result == 0 {
                Ok(())
            } else {
                let error = std::io::Error::last_os_error();
                Err(std::io::Error::new(
                    error.kind(),
                    format!("{step}: {error}"),
                ))
            }
        };
        if moved(&self.ipc, "ipc")? {
            setns(&self.ipc, libc::CLONE_NEWIPC, "setns to the IPC namespace")?;
        }
        if moved(&self.mount, "mnt")? {
            // setns(CLONE_NEWNS) needs a filesystem context (`fs_struct`) of
            // the thread's own, which threads it started since its unshare
            // share (`mntns_install`); and it moves the thread's root and
            // working directory to the namespace's root, so the saved ones
            // are restored after it.
            // SAFETY: unshare(CLONE_FS) takes no pointers and changes only
            // this thread.
            last(
                unsafe { libc::unshare(libc::CLONE_FS) },
                "unshare(CLONE_FS)",
            )?;
            setns(
                &self.mount,
                libc::CLONE_NEWNS,
                "setns to the mount namespace",
            )?;
            // SAFETY: fchdir and chroot take a descriptor this struct owns and
            // a NUL-terminated path.
            last(
                unsafe { libc::fchdir(self.root.as_raw_fd()) },
                "fchdir to the root",
            )?;
            last(unsafe { libc::chroot(c".".as_ptr()) }, "chroot to the root")?;
            last(
                unsafe { libc::fchdir(self.cwd.as_raw_fd()) },
                "fchdir to the working directory",
            )?;
        }
        if moved(&self.cgroup, "cgroup")? {
            // SAFETY: setns takes a descriptor this struct owns.
            if unsafe { libc::setns(self.cgroup.as_raw_fd(), libc::CLONE_NEWCGROUP) } != 0 {
                let error = std::io::Error::last_os_error();
                // EPERM: a cgroup namespace the thread's user namespace does
                // not own (`cgroupns_install`), as the host's is not a
                // container's; the thread keeps the new one.
                if error.raw_os_error() != Some(libc::EPERM) {
                    return Err(std::io::Error::new(
                        error.kind(),
                        format!("setns to the cgroup namespace: {error}"),
                    ));
                }
            }
        }
        Ok(())
    }
}

thread_local! {
    /// Where this thread returns at the run's end ([`return_driving_thread`]):
    /// set by the run's first process's unshare on the thread that drives the
    /// run.
    static RETURN_TO: std::cell::RefCell<Option<std::sync::Arc<DrivingThreadOrigin>>> =
        const { std::cell::RefCell::new(None) };
}

/// At a run's end, returns the calling thread, where the run's first process
/// moved it into namespaces of its own on it (`unshare` on the thread that
/// drives the run, which a `PrivateMountNamespace` admits), to where it
/// started (`DrivingThreadOrigin`, taken before the guest ran): its mount and
/// IPC namespaces, root and working directory, or an error naming the step
/// that failed; and its cgroup namespace where the thread may enter it again.
/// A cgroup namespace changes no lookup of a path, only how the thread's
/// cgroup membership reads (`/proc/<pid>/cgroup`, a cgroup mount's root), and
/// one its user namespace does not own (the host's, from a container's user
/// namespace) cannot be entered again (`EPERM`, `cgroupns_install`): there the
/// thread keeps the new one. Nothing to do on a thread the run did not move.
pub fn return_driving_thread() -> std::io::Result<()> {
    match RETURN_TO.with(|origin| origin.borrow_mut().take()) {
        Some(origin) => origin.return_calling_thread(),
        None => Ok(()),
    }
}

/// Whether this host thread is in the mount namespace the run started in:
/// the one the embedder declared the run's own, or else the one the
/// supervisor's first thread is in. True where an identity cannot be read,
/// so that what is refused there stays refused.
fn in_first_mount_namespace(state: &LoadedStaticElf) -> bool {
    let first = match &state.private_mount_namespace {
        Some(namespace) => Some(namespace.identity),
        None => mount_namespace_of(c"self"),
    };
    match (mount_namespace_of(c"thread-self"), first) {
        (Some(thread), Some(first)) => thread == first,
        _ => true,
    }
}

/// Whether a mount-family call may change this thread's mount namespace:
/// one a task made (`unshare(CLONE_NEWNS)`), or the run's first one where
/// the embedder declared it the run's alone.
fn may_change_mounts(state: &LoadedStaticElf) -> bool {
    state.private_mount_namespace.is_some() || !in_first_mount_namespace(state)
}

/// Whether this host thread, and so the task it carries, is in a mount
/// namespace of its own (one a task created with `unshare(CLONE_NEWNS)`),
/// not the one the supervisor's first thread is in.
#[cfg(test)]
pub(super) fn in_task_mount_namespace() -> bool {
    match (
        mount_namespace_of(c"thread-self"),
        mount_namespace_of(c"self"),
    ) {
        (Some(thread), Some(supervisor)) => thread != supervisor,
        _ => false,
    }
}

/// The namespace kinds this provider carries as the namespaces of the task's
/// own host thread, each kept per task by Linux (`nsproxy`): mount, System V
/// IPC (with POSIX message queues) and cgroup namespaces. An IPC object the
/// task makes, and the root of a cgroup2 mount it makes, are then the host
/// thread's namespace's, as Linux's are the task's.
const HOST_THREAD_NAMESPACES: libc::c_int =
    libc::CLONE_NEWNS | libc::CLONE_NEWIPC | libc::CLONE_NEWCGROUP;

/// `unshare(flags)` for the flags this provider carries
/// ([`HOST_THREAD_NAMESPACES`]), all in one host call: `CLONE_NEWNS` (with
/// the `CLONE_FS` it implies) moves the task to a new mount namespace and
/// its working-directory and root handles to their copies; `CLONE_NEWIPC`
/// and `CLONE_NEWCGROUP` move it to a new IPC or cgroup namespace;
/// `CLONE_FS` alone changes nothing, since every task here already has its
/// own working directory and root. Any other flag is not carried: ENOSYS,
/// before anything changes (`CLONE_NEWUTS` never reaches here from Detcore,
/// which keeps the UTS namespace itself).
// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW(nested-containers-kvm-mntns): Review per-task namespaces on KVM.
pub(super) fn unshare(state: &mut LoadedStaticElf, args: &[u64; 6]) -> i64 {
    let flags = args[0] as libc::c_int;
    if flags & !(HOST_THREAD_NAMESPACES | libc::CLONE_FS | libc::CLONE_NEWPID) != 0 {
        return negative_errno(libc::ENOSYS);
    }
    // A PID namespace for the caller's next children, which this provider
    // keeps itself (`pid_ns`); the caller stays in its own.
    if flags & libc::CLONE_NEWPID != 0 {
        state.pid_namespaces.unshare_for_children();
    }
    let namespaces = flags & HOST_THREAD_NAMESPACES;
    if namespaces == 0 {
        if flags & libc::CLONE_NEWPID != 0 {
            note_namespace_change(state);
        }
        return 0;
    }
    // The run's first process runs on the thread that drives the run (the
    // embedder's), which also runs the supervisor's own work: a namespace or
    // root that thread took would be the supervisor's too, through the rest
    // of the run and after it. Refused there and on every thread not marked
    // as a task's own (`mark_task_thread`), unless the embedder made the
    // run's namespaces for the run alone (`PrivateMountNamespace`), where the
    // new ones are copies the run alone uses; a process the first one starts
    // runs on a thread of its own.
    if !is_task_thread() && state.private_mount_namespace.is_none() {
        return refuse_mount_namespace(FIRST_PROCESS_UNSHARE_REFUSAL);
    }
    let new_mounts = namespaces & libc::CLONE_NEWNS != 0;
    if new_mounts && host_procfs().is_none() {
        return refuse_mount_namespace(NO_HOST_PROCFS_REFUSAL);
    }
    // The paths of the task's working directory and root, which the new
    // namespace's copies of their mounts take over (`copy_mnt_ns`).
    let (cwd, root) = if new_mounts {
        let cwd = canonical_fd_path(state.fs_context.cwd_fd.as_raw_fd()).ok();
        let root = match guest_root_fd(state) {
            Some(root_fd) => match canonical_fd_path(root_fd) {
                Ok(path) => Some(path),
                Err(error) => return error,
            },
            None => None,
        };
        (cwd, root)
    } else {
        (None, None)
    };
    // Every kind in one call, as Linux applies one unshare's bits together.
    // SAFETY: unshare takes no pointers; it changes only this thread.
    if unsafe { libc::unshare(namespaces) } != 0 {
        return io_error(std::io::Error::last_os_error());
    }
    note_namespace_change(state);
    // The thread that drives the run returns where it started at the run's
    // end (`return_driving_thread`).
    let driving = (!is_task_thread())
        .then_some(state.private_mount_namespace.as_ref())
        .flatten();
    if let Some(private) = driving {
        RETURN_TO.with(|origin| {
            origin
                .borrow_mut()
                .get_or_insert_with(|| private.origin.clone());
        });
    }
    if !new_mounts {
        return 0;
    }
    if let Some(private) = driving {
        *private
            .driving_thread_namespace
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = mount_namespace_of(c"thread-self");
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

/// Records that the calling task changed its own namespaces, which its
/// process's other threads then may not share (`proc_ns`).
fn note_namespace_change(state: &LoadedStaticElf) {
    state
        .task_lifecycle
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .note_namespace_change(state.tid, state.pid);
}

/// The diagnostic of a child task's host thread that could not enter the
/// namespaces its clone asked for (`enter_pending_namespaces`).
pub(crate) const PENDING_NAMESPACES_REFUSAL: &str = "KVM: a task's host thread could not make \
     the namespaces its clone asked for (CLONE_NEWIPC) before its first call";

/// Before a task's first call: its host thread makes the namespaces the clone
/// that made it asked for (`pending_thread_namespaces`), which only that
/// thread can make for itself; Linux makes them in `copy_process`, before the
/// child runs. A failure is refused by name, here and at every later call.
// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW(nested-containers-kvm-mntns): Review clone's IPC namespace on KVM.
pub(super) fn enter_pending_namespaces(state: &mut LoadedStaticElf) -> Result<(), i64> {
    let namespaces = state.pending_thread_namespaces;
    if namespaces == 0 {
        return Ok(());
    }
    // SAFETY: unshare takes no pointers; it changes only this thread.
    if unsafe { libc::unshare(namespaces) } != 0 {
        return Err(refuse_mount_namespace(PENDING_NAMESPACES_REFUSAL));
    }
    state.pending_thread_namespaces = 0;
    Ok(())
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
    /// `call` names the call, for its refusal where the name must go through
    /// the supervisor's `/proc` and this thread's root does not reach it
    /// (`crate::host_proc::path_only`).
    fn of(state: &LoadedStaticElf, path: &[u8], call: &'static str) -> Result<Self, i64> {
        if path.is_empty() {
            return Err(negative_errno(libc::ENOENT));
        }
        // The caller's own `exe` link names the program the task runs, as
        // Linux follows `proc_exe_link`, not this host thread's (the
        // supervisor's): the executor's handle of it (`executable_file`),
        // through the supervisor's `/proc`.
        if state.fs_context.root.is_none()
            && crate::proc_mechanics::classify_exe_path(path, &|tid| {
                live_thread_in_process(state, tid)
            }) == Some(true)
        {
            let image = state
                .executable_file
                .as_ref()
                .ok_or_else(|| negative_errno(libc::ENOENT))?;
            let path =
                crate::host_proc::path_only(&format!("self/fd/{}", image.as_raw_fd()), call)?;
            return Ok(Self { _held: None, path });
        }
        // The task's own descriptor link (`/proc/self/fd/N` and its other
        // spellings), or a name below one, names the task's descriptor, as
        // Linux follows the magic link (`proc_fd_link`), never this host
        // thread's (the supervisor's) descriptor N, which the name spelled
        // literally would reach: crun walks up from its rootfs with
        // `mount(NULL, "/proc/self/fd/N", NULL, MS_PRIVATE)` until a mount
        // point takes it. The object is held, as under a changed root.
        if let Some(held) = own_descriptor_link_object(state, path)? {
            let path = crate::host_proc::path_only(&format!("self/fd/{}", held.as_raw_fd()), call)?;
            return Ok(Self {
                _held: Some(held),
                path,
            });
        }
        if state.fs_context.root.is_some() {
            let (host_dirfd, below_root) = host_dirfd_and_path(state, libc::AT_FDCWD, path)?;
            let held = open_host_metadata_path(state, host_dirfd, &below_root, false)?;
            let path = crate::host_proc::path_only(&format!("self/fd/{}", held.as_raw_fd()), call)?;
            return Ok(Self {
                _held: Some(held),
                path,
            });
        }
        let path = if path.starts_with(b"/") {
            CString::new(path).map_err(|_| negative_errno(libc::EINVAL))?
        } else {
            crate::host_proc::path_only_bytes(
                &[
                    format!("self/fd/{}/", state.fs_context.cwd_fd.as_raw_fd()).as_bytes(),
                    path,
                ]
                .concat(),
                call,
            )?
        };
        Ok(Self { _held: None, path })
    }
}

/// The object the absolute guest name `path` reaches where it is the task's
/// own descriptor link or a name below one (`crate::proc_mechanics::parse_fd_link`
/// of the name as the executor's root spells it,
/// `procfs_view::executor_spelling`): an `O_PATH` handle on the descriptor's
/// host file for the link itself, or on what the rest of the name reaches
/// below it (`host_dirfd_and_path`), checked as any looked-up object is
/// (`ensure_path_object_allowed`). ENOENT for another task's link, a
/// descriptor the task does not hold, and a synthetic `/proc` or `fdinfo`
/// carrier, as `host_dirfd_and_path` answers them. `Ok(None)` for any other
/// name.
fn own_descriptor_link_object(
    state: &LoadedStaticElf,
    path: &[u8],
) -> Result<Option<std::fs::File>, i64> {
    if !path.starts_with(b"/") {
        return Ok(None);
    }
    let Some(spelling) = super::procfs_view::executor_spelling(state, path) else {
        return Ok(None);
    };
    let held = match crate::proc_mechanics::parse_fd_link(&spelling, state.pid, state.tid) {
        None => return Ok(None),
        Some(crate::proc_mechanics::FdLinkPath::Exact(guest_fd)) => {
            if state.proc_files.contains_key(&guest_fd)
                || state.fdinfo_files.contains_key(&guest_fd)
            {
                return Err(negative_errno(libc::ENOENT));
            }
            let host = host_fd(state, guest_fd).ok_or_else(|| negative_errno(libc::ENOENT))?;
            open_host_fd_path(host, libc::O_PATH as u64)?
        }
        Some(_) => {
            let (host_dirfd, below) = host_dirfd_and_path(state, libc::AT_FDCWD, path)?;
            return open_host_metadata_path(state, host_dirfd, &below, false).map(Some);
        }
    };
    ensure_path_object_allowed(state, &held)?;
    Ok(Some(held))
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

/// Whether `mount(2)` with `flags` looks its source up as a path, as Linux's
/// `path_mount` (fs/namespace.c) dispatches: a bind (`do_loopback`) or an
/// old-style move (`do_move_mount_old`) does, and every other call takes it
/// as a device name or ignores it. A remount, a bind remount included
/// (`do_reconfigure_mnt`, crun's `MS_REMOUNT | MS_BIND | MS_RDONLY` with an
/// empty source), and a propagation change come first in that dispatch.
fn mount_source_is_path(flags: libc::c_ulong) -> bool {
    const PROPAGATION: libc::c_ulong =
        libc::MS_SHARED | libc::MS_PRIVATE | libc::MS_SLAVE | libc::MS_UNBINDABLE;
    if flags & libc::MS_REMOUNT != 0 {
        return false;
    }
    flags & libc::MS_BIND != 0 || (flags & PROPAGATION == 0 && flags & libc::MS_MOVE != 0)
}

/// `mount(source, target, fstype, flags, data)` on this task's namespace:
/// the target is looked up as the task's path, and so is the source of a
/// bind or a move; the file system type and the option string go as the
/// guest gave them.
// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW(nested-containers-kvm-mntns): Review per-task mount namespaces on KVM.
pub(super) fn mount(memory: &GuestMemory, state: &LoadedStaticElf, args: &[u64; 6]) -> i64 {
    // In the namespace the supervisor's threads share, a mount would change
    // the supervisor's view too, and, unless the embedder made it for the
    // run alone, the view of whatever else uses it.
    if !may_change_mounts(state) {
        return refuse_mount_namespace(FIRST_NAMESPACE_MOUNT_REFUSAL);
    }
    // The supervisor's `/proc` is opened before any mount, which could
    // cover it.
    if host_procfs().is_none() {
        return refuse_mount_namespace(NO_HOST_PROCFS_MOUNT_REFUSAL);
    }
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
    let target = match MountPath::of(state, &target, "mount") {
        Ok(target) => target,
        Err(error) => return error,
    };
    let source = match source {
        Some(source) if mount_source_is_path(flags) => {
            match MountPath::of(state, &source, "mount") {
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
    if !may_change_mounts(state) {
        return refuse_mount_namespace(FIRST_NAMESPACE_UMOUNT_REFUSAL);
    }
    let target = match optional_string(memory, args[0]) {
        Ok(Some(target)) => target,
        Ok(None) => return negative_errno(libc::EFAULT),
        Err(error) => return error,
    };
    let target = match MountPath::of(state, &target, "umount2") {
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

/// A directory's identity as `chroot_fs_refs` compares paths: the mount
/// (`STATX_MNT_ID_UNIQUE`, never reused) and the inode on it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct DirectoryIdentity {
    mount: u64,
    device: (u32, u32),
    inode: u64,
}

impl DirectoryIdentity {
    fn of(fd: RawFd) -> Option<Self> {
        const STATX_MNT_ID_UNIQUE: u32 = 0x4000;
        // SAFETY: an all-zero statx is a valid output buffer.
        let mut stat: libc::statx = unsafe { std::mem::zeroed() };
        // SAFETY: the path is NUL-terminated and stat is writable.
        let result = unsafe {
            libc::statx(
                fd,
                c"".as_ptr(),
                libc::AT_EMPTY_PATH,
                libc::STATX_INO | STATX_MNT_ID_UNIQUE,
                &mut stat,
            )
        };
        (result == 0).then_some(Self {
            mount: stat.stx_mnt_id,
            device: (stat.stx_dev_major, stat.stx_dev_minor),
            inode: stat.stx_ino,
        })
    }
}

/// One `pivot_root`'s move of the tasks of its namespace whose root or
/// working directory was the old root, which each such task other than the
/// caller makes at its next call (`follow_pivots`).
struct PivotMove {
    /// The mount namespace (`mount_namespace_of`) the pivot changed.
    namespace: (u64, u64),
    old_root: DirectoryIdentity,
    /// An `O_PATH` handle on the new root, held while a live task has not
    /// followed the move (`pending`), and closed once none has not.
    new_root: Option<std::fs::File>,
    /// How many live tasks have not followed the move yet.
    pending: usize,
}

/// Every `pivot_root` of the run, in order, and how many live tasks follow
/// them (each one's [`PivotsFollowed`]). [`PIVOT_COUNT`] is the moves'
/// count.
struct Pivots {
    moves: Vec<PivotMove>,
    followers: usize,
}

impl Pivots {
    /// A task now claims every move from `from` on, which it has not followed.
    fn claim(&mut self, from: usize) {
        self.followers += 1;
        for pivot in self.moves.iter_mut().skip(from) {
            pivot.pending += 1;
        }
    }

    /// A task no longer claims the moves from `from` to `to`, having followed
    /// them or ended; a move's handle closes once no task claims it.
    fn release(&mut self, from: usize, to: usize) {
        for pivot in self.moves.iter_mut().take(to).skip(from) {
            pivot.pending = pivot.pending.saturating_sub(1);
            if pivot.pending == 0 {
                pivot.new_root = None;
            }
        }
    }
}

static PIVOTS: std::sync::Mutex<Pivots> = std::sync::Mutex::new(Pivots {
    moves: Vec::new(),
    followers: 0,
});
static PIVOT_COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// How many recorded moves still hold their handle on the new root.
#[cfg(test)]
pub(super) fn held_pivot_handles() -> usize {
    lock_pivots()
        .moves
        .iter()
        .filter(|pivot| pivot.new_root.is_some())
        .count()
}

fn lock_pivots() -> std::sync::MutexGuard<'static, Pivots> {
    PIVOTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// How many of the run's `pivot_root` moves a task has followed
/// (`follow_pivots`), which is also its claim on those it has not: a move
/// holds its handle on its new root only while a live task has not followed
/// it, so no handle is kept for the process's life. A fork or clone gives
/// the child a claim of its own at the parent's position; an exec keeps the
/// task's (`crate::elf::FsContext`).
#[derive(Debug)]
pub struct PivotsFollowed {
    followed: usize,
    /// Whether the value is a live task's claim: not for a state whose task
    /// is not one yet, such as an exec's new image before it commits.
    counted: bool,
}

impl PivotsFollowed {
    /// The run's first task, made before any move, which follows every move.
    pub fn first() -> Self {
        lock_pivots().claim(0);
        Self {
            followed: 0,
            counted: true,
        }
    }

    /// No task's claim: for a state whose task is not one yet, which takes
    /// the claim of the task it becomes (an exec keeps the execing task's).
    pub fn none() -> Self {
        Self {
            followed: 0,
            counted: false,
        }
    }

    /// The claim of a task forked or cloned from this one: at the same
    /// position, its own.
    pub fn fork(&self) -> Self {
        let mut pivots = lock_pivots();
        let followed = self.followed.min(pivots.moves.len());
        pivots.claim(followed);
        Self {
            followed,
            counted: true,
        }
    }

    /// How many moves the task has followed.
    pub fn count(&self) -> usize {
        self.followed
    }
}

impl Drop for PivotsFollowed {
    fn drop(&mut self) {
        if !self.counted {
            return;
        }
        let mut pivots = lock_pivots();
        pivots.followers = pivots.followers.saturating_sub(1);
        let to = pivots.moves.len();
        pivots.release(self.followed, to);
    }
}

/// Moves this task's root and working-directory handles as each `pivot_root`
/// of its namespace it has not yet followed moved them on Linux: to that
/// pivot's new root, where they were its old root (`chroot_fs_refs`). Runs
/// before each of the task's calls; costs one atomic load when no pivot is
/// new.
pub(super) fn follow_pivots(state: &mut LoadedStaticElf) {
    let count = PIVOT_COUNT.load(std::sync::atomic::Ordering::Acquire);
    if state.fs_context.pivots_followed.followed < count {
        follow_pivots_from(state, count);
    }
}

fn follow_pivots_from(state: &mut LoadedStaticElf, count: usize) {
    let namespace = mount_namespace_of(c"thread-self");
    let mut pivots = lock_pivots();
    let from = state.fs_context.pivots_followed.followed;
    for pivot in &pivots.moves[from..count] {
        if Some(pivot.namespace) != namespace {
            continue;
        }
        // Held: this task has not followed the move, so it still claims it.
        let duplicate = || pivot.new_root.as_ref()?.try_clone().ok();
        if DirectoryIdentity::of(state.fs_context.cwd_fd.as_raw_fd()) == Some(pivot.old_root)
            && let Some(directory) = duplicate()
        {
            let _ = set_cwd(state, directory);
        }
        if state
            .fs_context
            .root
            .as_ref()
            .is_some_and(|root| DirectoryIdentity::of(root.dir.as_raw_fd()) == Some(pivot.old_root))
            && let Some(directory) = duplicate()
        {
            state.fs_context.root = Some(std::sync::Arc::new(crate::elf::GuestRoot {
                dir: directory,
            }));
        }
    }
    if state.fs_context.pivots_followed.counted {
        pivots.release(from, count);
    }
    state.fs_context.pivots_followed.followed = count;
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
/// provider's handle rather than its host thread's; a task still in the
/// mount namespace the run started in, which the supervisor itself uses
/// (`unshare` keeps the supervisor's first thread there); and the run's
/// first process on the thread that drives the run, even in a namespace of
/// its own.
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
    // The first namespace's root is every supervisor thread's root, which
    // the kernel would move with the guest's (`chroot_fs_refs`), whether or
    // not the embedder made the namespace for the run alone.
    if in_first_mount_namespace(state) {
        return refuse_mount_namespace(FIRST_NAMESPACE_PIVOT_REFUSAL);
    }
    // The run's first process can be in a namespace of its own on the thread
    // that drives the run (an unshare in a `PrivateMountNamespace`), whose
    // root the embedder's code uses during and after the run: refused on that
    // thread, and in that namespace, where the kernel would move that
    // thread's root with the caller's (`chroot_fs_refs`).
    let in_driving_thread_namespace = state
        .private_mount_namespace
        .as_ref()
        .and_then(PrivateMountNamespace::driving_thread_namespace)
        .is_some_and(|driving| mount_namespace_of(c"thread-self") == Some(driving));
    if !is_task_thread() || in_driving_thread_namespace {
        return refuse_mount_namespace(DRIVING_THREAD_PIVOT_REFUSAL);
    }
    let paths = (|| {
        let new_root =
            optional_string(memory, args[0])?.ok_or_else(|| negative_errno(libc::EFAULT))?;
        let put_old =
            optional_string(memory, args[1])?.ok_or_else(|| negative_errno(libc::EFAULT))?;
        Ok::<_, i64>((
            MountPath::of(state, &new_root, "pivot_root")?,
            MountPath::of(state, &put_old, "pivot_root")?,
        ))
    })();
    let (new_root, put_old) = match paths {
        Ok(paths) => paths,
        Err(error) => return error,
    };
    // The old root, which the kernel moves for host threads but not for
    // this provider's handles: the tasks of the namespace follow the move
    // at their next calls (`follow_pivots`), this one now.
    let open_root = || {
        // SAFETY: the path is NUL-terminated and the flags are a valid
        // O_PATH set.
        let fd = unsafe {
            libc::open(
                c"/".as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        // SAFETY: open returned a new owned descriptor.
        (fd >= 0).then(|| unsafe { std::fs::File::from_raw_fd(fd) })
    };
    let (Some(old_root), Some(namespace)) = (
        open_root().and_then(|root| DirectoryIdentity::of(root.as_raw_fd())),
        mount_namespace_of(c"thread-self"),
    ) else {
        return end_run_for_descriptors(
            "pivot_root: no descriptor left to identify the old root and the namespace".to_owned(),
        );
    };
    let mut pivots = lock_pivots();
    // A reservation first: once the kernel has pivoted, recording the move
    // must not fail.
    if pivots.moves.try_reserve(1).is_err() {
        return negative_errno(libc::ENOMEM);
    }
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
    match open_root() {
        Some(new_root) => {
            // Every live task, the caller included, has yet to follow it.
            let pending = pivots.followers;
            pivots.moves.push(PivotMove {
                namespace,
                old_root,
                new_root: Some(new_root),
                pending,
            });
        }
        // No handle on the new root: the other tasks' handles that were the
        // old root cannot move, and their next lookups would differ from
        // Linux's. The run stops by name instead.
        None => {
            return end_run_for_descriptors(
                "pivot_root: no descriptor left for a handle on the new root, which the \
                 namespace's other tasks move to"
                    .to_owned(),
            );
        }
    }
    PIVOT_COUNT.store(pivots.moves.len(), std::sync::atomic::Ordering::Release);
    drop(pivots);
    follow_pivots(state);
    0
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

#[cfg(test)]
mod mount_source_tests {
    use super::*;

    /// Linux looks the source up as a path only for a bind and an old-style
    /// move (`path_mount`'s dispatch order); a bind remount ignores it.
    #[test]
    fn only_a_bind_or_a_move_looks_its_source_up() {
        use libc::*;
        for (flags, path) in [
            (MS_BIND, true),
            (MS_BIND | MS_REC, true),
            (MS_MOVE, true),
            (MS_REMOUNT | MS_BIND | MS_RDONLY, false),
            (MS_REMOUNT | MS_RDONLY, false),
            (MS_REMOUNT | MS_MOVE, false),
            (MS_PRIVATE | MS_REC, false),
            (MS_MOVE | MS_PRIVATE, false),
            (MS_BIND | MS_PRIVATE, true),
            (0, false),
            (MS_NOSUID | MS_NODEV, false),
        ] {
            assert_eq!(mount_source_is_path(flags), path, "{flags:#x}");
        }
    }
}
