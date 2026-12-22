/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

use core::convert::Infallible;
use core::fmt;
use core::ptr;
use core::str::FromStr;
use std::collections::HashMap;
use std::ffi::CString;
use std::ffi::OsStr;
use std::mem::MaybeUninit;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;

pub use nix::mount::MsFlags as MountFlags;
use syscalls::Errno;
use syscalls::Sysno;

use super::error::Error;
use super::error::MountFailure;
use super::fd::Fd;
use super::fd::FileType;
use super::fd::create_dir_all;
use super::fd::touch_path;
use super::pinned_mount::PinnedMountSource;
use super::pinned_mount::descriptor_path;

/// Additional restrictions on the top mount of a checked bind. Recursive
/// binds retain the existing policy of their descendant mounts.
pub(super) const BIND_RESTRICTIONS: MountFlags = MountFlags::from_bits_retain(
    MountFlags::MS_RDONLY.bits()
        | MountFlags::MS_NOSUID.bits()
        | MountFlags::MS_NODEV.bits()
        | MountFlags::MS_NOEXEC.bits(),
);

/// A mount.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Mount {
    source: Option<CString>,
    target: CString,
    fstype: Option<CString>,
    flags: MountFlags,
    data: Option<CString>,
    touch_target: bool,
    allow_readonly_fallback: bool,
    optional: bool,
    pinned_source: Option<PinnedMountSource>,
    /// A path, fstype or data string that could not be represented as a C
    /// string, recorded at BUILD time and reported at [`Mount::mount`] time.
    ///
    /// ⚠️ WHY A FLAG AND NOT A `Result` FROM THE BUILDER. `mount()` runs AFTER
    /// FORK, where this module documents that it cannot allocate -- so the
    /// failure cannot be discovered or described there. And making the builder
    /// fallible would change `Mount::new(..) -> Self` into
    /// `-> Result<Self, _>` for every caller, including hermit, to report a
    /// condition none of them can do anything about except refuse the mount.
    /// Recording one bool costs nothing after fork and turns a panic into the
    /// `Errno` the caller already handles.
    unrepresentable: bool,
    /// The failure name for this mount, built by the builder in the
    /// parent so the post-clone setup path only clones the `Arc`.
    failure_name: Option<Arc<MountFailure>>,
}

/// Represents a bind mount. Can be converted into a [`Mount`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Bind {
    /// The source path of the bind mount. This path must exist. It can be either
    /// a file or directory.
    pub source: CString,

    /// The target of the bind mount. This does not need to exist and can be
    /// created when performing the bind mount.
    pub target: CString,

    /// Whether the bind is mounted read-only (the `:ro` suffix in the
    /// `source:target:ro` spelling; `:rw` and no suffix are writable).
    pub readonly: bool,
}

/// `util::to_cstring` panics on an interior NUL. Every mount path, source,
/// fstype and data string went through it, so a recoverable "this is not a
/// valid C string" was a panic inside the builder. Measured on reverie main
/// 200439dc8de9:
///
/// ```text
/// Mount::new(OsStr::from_bytes(b"/test/work\0dir"))
///   panicked at reverie-process/src/util.rs:17:41:
///   called `Result::unwrap()` on an `Err` value: NulError(10, [...])
/// ```
///
/// This returns the empty string on failure and says so, letting the caller
/// record it and refuse the mount instead of aborting the process.
fn checked_cstring<S: AsRef<OsStr>>(s: S) -> (CString, bool) {
    match CString::new(s.as_ref().as_bytes()) {
        Ok(c) => (c, true),
        Err(_) => (CString::default(), false),
    }
}

impl Mount {
    /// Creates a new mount at the path `target`.
    pub fn new<S: AsRef<OsStr>>(target: S) -> Self {
        let (t, ok) = checked_cstring(target);
        Self {
            unrepresentable: !ok,
            source: None,
            target: t,
            fstype: None,
            flags: MountFlags::empty(),
            data: None,
            touch_target: false,
            allow_readonly_fallback: false,
            optional: false,
            pinned_source: None,
            failure_name: None,
        }
        .refreshed_failure_name()
    }

    /// Rebuilds the pre-clone failure name from the current target
    /// and fstype. Allocation happens here, in builder (parent)
    /// context, never on the post-clone setup path.
    pub(crate) fn prepare_failure_name(&mut self) {
        self.failure_name = Some(Arc::new(MountFailure::new(
            self.target.as_bytes(),
            self.fstype.as_ref().map(|fstype| fstype.as_bytes()),
        )));
    }

    fn refreshed_failure_name(mut self) -> Self {
        self.prepare_failure_name();
        self
    }

    /// Creates a bind mount. This effectively creates hardlink of a directory,
    /// making the contents accessible at both places.
    ///
    /// By default, none of the mounts in the `source` directory are visible in
    /// `destination`. To make all mounts recursively visible, combine this with
    /// [`Mount::recursive`]. Can also be used with [`Mount::readonly`] to make
    /// the contents of `destination` read-only.
    pub fn bind<S: AsRef<OsStr>, D: AsRef<OsStr>>(source: S, destination: D) -> Self {
        Self::new(destination)
            .source(source)
            .flags(MountFlags::MS_BIND)
    }

    /// Binds a held source object after checking its child-namespace identity.
    ///
    /// Perform this ordered mount before covering the source path. The object,
    /// symlink bytes and complete mount flags must match the parent pin; missing
    /// or changed sources refuse. Unlike a pathname bind, a final symlink is
    /// installed as the link object. Target parents must not redirect through
    /// symlinks. Only recursive binding and an explicit readonly seal may be
    /// added; propagation isolation is a separate preceding operation.
    ///
    /// Keep the source's parent guard until reaping and retire all local source
    /// handles in the child after setup, before starting any workers. Pinned
    /// mounts refuse shared-memory or shared-descriptor clone configurations.
    pub fn bind_pinned<S: AsRef<OsStr>>(source: &PinnedMountSource, destination: S) -> Self {
        let mut mount = Self::bind(OsStr::from_bytes(source.path().to_bytes()), destination);
        mount.pinned_source = Some(source.clone());
        mount
    }

    pub(super) fn has_pinned_source(&self) -> bool {
        self.pinned_source.is_some()
    }

    /// Move/rename a mount.
    pub fn rename<S: AsRef<OsStr>, D: AsRef<OsStr>>(source: S, destination: D) -> Self {
        Self::new(destination)
            .source(source)
            .flags(MountFlags::MS_MOVE)
    }

    /// Mount a fresh devpts file system. The target is usually `/dev/pts`.
    ///
    /// In order for this devpts to be private and independent of other devpts
    /// (i.e., for containers), use:
    /// ```no_compile
    /// Mount::devpts("/dev/pts").data("newinstance,ptmxmode=0666")
    /// ```
    /// And either make `/dev/ptmx` a symlink pointing to `/dev/pts/ptmx` or
    /// bind-mount it.
    ///
    /// See also: <https://www.kernel.org/doc/Documentation/filesystems/devpts.txt>
    pub fn devpts<S: AsRef<OsStr>>(target: S) -> Self {
        Self::new(target).fstype("devpts")
    }

    /// Mount a fresh proc file system at `/proc`.
    pub fn proc() -> Self {
        Self::new("/proc").fstype("proc")
    }

    /// Mount an overlay file system.
    ///
    /// NOTE: This only works in Linux 5.11 or newer when mounted from a user
    /// namespace. Otherwise, you need real root privileges to mount an
    /// overlayfs.
    ///
    /// An overlay filesystem combines two filesystems - an upper filesystem and
    /// a lower filesystem. When a name exists in both filesystems, the object
    /// in the upper filesystem is visible while the object in the lower
    /// filesystem is either hidden or, in the case of directories, merged with
    /// the upper object.
    ///
    /// In other words, the `lowerdir` and `upperdir` are combined into a
    /// directory `merged` using `workdir` as a temporary work area.
    ///
    /// The lower filesystem can be any filesystem supported by Linux and does
    /// not need to be writable. The lower filesystem can even be another
    /// overlayfs. The upper filesystem should be writable.
    ///
    /// See <https://www.kernel.org/doc/html/latest/filesystems/overlayfs.html> for
    /// more information.
    ///
    /// # Arguments
    ///
    /// * `lowerdir` - The lower directory of the overlay. Can be any filesystem
    ///   and does not need to be writable. This directory is never
    ///   modified by writes to `merged`.
    /// * `upperdir` - The upper directory of the overlay. This is where all
    ///   changes to `merged` are collected. Does not need to be
    ///   empty, but should be when starting a new overlay from
    ///   scratch.
    /// * `workdir`  - The work directory. This should always be empty.
    /// * `merged`   - The combination of `lowerdir` and `upperdir`.
    pub fn overlay(lowerdir: &Path, upperdir: &Path, workdir: &Path, merged: &Path) -> Self {
        // TODO: Since there can actually be multiple lowerdirs, it might be
        // more ergonomic to return an `OverlayBuilder` instead.
        let options = format!(
            "lowerdir={},upperdir={},workdir={}",
            lowerdir.display(),
            upperdir.display(),
            workdir.display()
        );

        Self::new(merged)
            .fstype("overlay")
            .source("overlay")
            .data(options)
    }

    /// Creates a temporary file system at the location specified.
    pub fn tmpfs<S: AsRef<OsStr>>(target: S) -> Self {
        Self::new(target).fstype("tmpfs")
    }

    /// Creates a sys file system at the location specified. The target directory
    /// is usually `/sys`. This is useful when creating a network namespace.
    pub fn sysfs<S: AsRef<OsStr>>(target: S) -> Self {
        Self::new(target).fstype("sysfs")
    }

    /// Sets the mount point target.
    pub fn target<S: AsRef<OsStr>>(mut self, target: S) -> Self {
        let (t, ok) = checked_cstring(target);
        self.target = t;
        self.unrepresentable |= !ok;
        self.refreshed_failure_name()
    }

    /// Returns the mount point target path.
    pub fn get_target(&self) -> &Path {
        Path::new(OsStr::from_bytes(self.target.to_bytes()))
    }

    /// Sets the source of the mount.
    pub fn source<S: AsRef<OsStr>>(mut self, path: S) -> Self {
        let (v, ok) = checked_cstring(path);
        self.source = Some(v);
        self.unrepresentable |= !ok;
        // A new lexical source cannot silently replace a pinned object.
        self.unrepresentable |= self.pinned_source.is_some();
        self
    }

    /// Returns the mount point source path (if any).
    pub fn get_source(&self) -> Option<&Path> {
        self.source
            .as_ref()
            .map(|s| Path::new(OsStr::from_bytes(s.to_bytes())))
    }

    /// Creates a missing target for a bind mount or a new tmpfs mount.
    ///
    /// New tmpfs targets must be absolute directories with no symlink path
    /// components. Creation happens after preceding mounts, so a nested target
    /// can live in a fresh filesystem. Tmpfs remount, move, recursive and
    /// propagation operations do not create targets. Bind behavior is unchanged.
    pub fn touch_target(mut self) -> Self {
        self.touch_target = true;
        self
    }

    /// Adds mount flags.
    pub fn flags(mut self, flags: MountFlags) -> Self {
        self.flags |= flags;
        self
    }

    /// Make the file system read-only.
    pub fn readonly(mut self) -> Self {
        self.flags |= MountFlags::MS_RDONLY;
        self
    }

    // TODO-HUMAN-REVIEW(PR-615)
    /// Allows a new writable proc mount that fails with `EPERM` to retry read-only.
    ///
    /// This explicitly permits the resulting mount to be less capable than
    /// requested. It has no effect on non-proc or already-read-only mounts,
    /// remounts, bind mounts, moves, or propagation changes.
    pub fn allow_readonly_fallback(mut self) -> Self {
        self.allow_readonly_fallback = true;
        self
    }

    /// Skips this bind mount when its source no longer exists at install
    /// time (`ENOENT`), instead of failing container setup. Only bind
    /// mounts skip: an optional non-bind mount refuses every failure as
    /// usual. A bind whose source still exists is never skipped either:
    /// any other `ENOENT` (for example a missing target) refuses as usual.
    ///
    /// For mounts assembled from a directory snapshot taken before the
    /// clone: an entry that vanishes in between is then absent, as it
    /// would have been had the snapshot run a moment later. A skipped
    /// bind mount DELETES its target where `lstat` proves it is only a
    /// placeholder (an empty regular file, or a directory `rmdir` finds
    /// empty), so no empty placeholder remains where the entry would
    /// have been; any other target is left intact and still refuses
    /// setup. That check-then-delete is sound only where no one else can
    /// swap the target between the two calls: the target's parent
    /// directory has to be private to the caller. Every other failure
    /// still refuses setup. This has no effect
    /// on a pinned bind ([`Mount::bind_pinned`]), whose checked identity
    /// refusal is the point: a vanished pinned source reports
    /// `ENOENT`/`ESTALE` as before.
    pub fn optional(mut self) -> Self {
        self.optional = true;
        self
    }

    /// Makes a bind mount recursive.
    pub fn recursive(mut self) -> Self {
        self.flags |= MountFlags::MS_REC;
        self
    }

    /// Makes this mount point private. Mount and unmount events do not propagate
    /// into or out of this mount point.
    pub fn private(mut self) -> Self {
        self.flags |= MountFlags::MS_PRIVATE;
        self
    }

    /// Make this mount point shared. Mount and unmount events immediately under
    /// this mount point will propagate to the other mount points that are
    /// members of this mount's peer group. Propagation here means that the same
    /// mount or unmount will automatically occur under all of the other mount
    /// points in the peer group. Conversely, mount and unmount events that take
    /// place under peer mount points will propagate to this mount point.
    pub fn shared(mut self) -> Self {
        self.flags |= MountFlags::MS_SHARED;
        self
    }

    /// Same as specifying both [`Mount::recursive`] and [`Mount::private`].
    pub fn rprivate(mut self) -> Self {
        self.flags |= MountFlags::MS_REC | MountFlags::MS_PRIVATE;
        self
    }

    /// Same as specifying both [`Mount::recursive`] and [`Mount::shared`].
    pub fn rshared(mut self) -> Self {
        self.flags |= MountFlags::MS_REC | MountFlags::MS_SHARED;
        self
    }

    /// Sets the filesystem type.
    pub fn fstype<S: AsRef<OsStr>>(mut self, fstype: S) -> Self {
        let (v, ok) = checked_cstring(fstype);
        self.fstype = Some(v);
        self.unrepresentable |= !ok;
        self.refreshed_failure_name()
    }

    /// Sets any additional data required by the mount.
    pub fn data<S: AsRef<OsStr>>(mut self, data: S) -> Self {
        let (v, ok) = checked_cstring(data);
        self.data = Some(v);
        self.unrepresentable |= !ok;
        self
    }

    fn source_ptr(&self) -> *const libc::c_char {
        self.source.as_ref().map_or(ptr::null(), |s| s.as_ptr())
    }

    fn target_ptr(&self) -> *const libc::c_char {
        self.target.as_ptr()
    }

    fn fstype_ptr(&self) -> *const libc::c_char {
        self.fstype.as_ref().map_or(ptr::null(), |s| s.as_ptr())
    }

    fn data_ptr(&self) -> *const libc::c_void {
        self.data
            .as_ref()
            .map_or(ptr::null(), |s| s.as_ptr() as *const libc::c_void)
    }

    /// Performs the mount. For bind-mount operations, the target directory or
    /// file is created if [`Self::touch_target`] was used.
    ///
    /// NOTE: This function *must* not allocate since it is called after `fork`
    /// (or `clone`) and before `execve`. Any allocations could cause deadlocks
    /// (which are hard to track down).
    /// The flags the kernel will not let a read-only bind remount drop, read back
    /// from the mount that now exists at our target.
    ///
    /// ⚠️ WITHOUT THIS, A READ-ONLY BIND OF A `nosuid` OR `nodev` SOURCE FAILS
    /// WITH EPERM AND THE WHOLE CONTAINER NEVER SPAWNS. Inside a user namespace
    /// the kernel locks these flags, and `do_remount` refuses any remount that
    /// would clear one; passing only `MS_RDONLY` asks to clear every other flag
    /// the source had. Re-supplying them asks for exactly what is already there,
    /// which is permitted.
    ///
    /// Measured 2026-08-27: this cost a whole validate arm. Hermit places its
    /// frozen `/etc/group` and empty nscd directory in TMPDIR and binds each
    /// read-only, so a TMPDIR on `/run/user/<uid>` -- `nosuid,nodev` on any
    /// systemd host -- failed every container spawn. 610 of that arm's 612 e2e
    /// rows came from this single mount, each one reading as a test result while
    /// measuring nothing. `nosuid` alone and `nodev` alone were each sufficient.
    ///
    /// ⚠️ `statfs` FIRST, BECAUSE THIS RUNS AFTER FORK, where the surrounding
    /// contract forbids allocation. `statfs` is one syscall onto a
    /// caller-owned buffer and parses nothing. Only when `statfs` itself
    /// fails -- a host seccomp filter may deny that one syscall while
    /// allowing the mount -- are the same flags read from
    /// `/proc/self/mountinfo`. The fallback added for that case makes no
    /// Rust heap allocation, formatting or lock call: it streams through
    /// fixed stack buffers, matches by mount ID, and does its descriptor
    /// I/O (`openat`, `statx`, `read`, `close`) with direct syscalls rather
    /// than libc wrappers. That scoped claim is about the fallback code
    /// here, not a proof about every libc call on the wider post-clone
    /// mount path. Assuming no locked flags when the probe is denied would
    /// make the remount below fail with EPERM on exactly the `nosuid` /
    /// `nodev` sources this function exists for.
    ///
    /// ⚠️ NO ATIME SELECTOR IS RESTATED. Linux reports strict atime by
    /// absence: `show_mnt_opts` (fs/proc_namespace.c) prints no
    /// `strictatime` token and `flags_by_mnt` (fs/statfs.c) sets no
    /// strict-atime `ST_` bit, so a strict source can read exactly like
    /// `nodiratime` alone. Restating only `MS_NODIRATIME` would let
    /// `path_mount` (fs/namespace.c) default the rest of the mask to
    /// relatime, and `can_change_locked_flags` would then refuse the
    /// changed mask under `MNT_LOCK_ATIME`. Naming no atime selector at
    /// all lets the kernel preserve the source's whole atime mask, so
    /// only `NOSUID`, `NODEV` and `NOEXEC` are restated here.
    fn locked_source_flags(&self) -> Result<MountFlags, Errno> {
        locked_source_flags_from(self.locked_flags_via_statvfs(), || {
            self.locked_flags_via_mountinfo()
        })
    }

    fn locked_flags_via_statvfs(&self) -> Option<MountFlags> {
        // SAFETY: `statfs` writes only into `buffer`, and `target_ptr` is a
        // NUL-terminated C string owned by `self` for the whole call.
        let mut buffer = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        let flags = unsafe {
            if libc::statvfs(self.target_ptr(), buffer.as_mut_ptr()) != 0 {
                return None;
            }
            buffer.assume_init().f_flag
        };
        Some(locked_flags_from_statfs_flags(flags))
    }

    /// The target mount's locked flags from `/proc/self/mountinfo`, matched
    /// only by mount ID (`statx` on the target). Where no ID is available
    /// there is no mountpoint fallback: mountpoint spelling cannot reliably
    /// identify the same mount through relative paths, symlinks, repeated
    /// separators, a trailing slash, or a chroot, so this returns `None` and
    /// the caller keeps the base behaviour.
    ///
    /// The scanner is field-streaming, not line-buffering: it stores only
    /// the wanted row's options field. Once that field is delimited, the
    /// decision is complete and is returned at once, however long the rest
    /// of the row (optional fields, filesystem type, super options) then
    /// runs. If the wanted options field itself exceeds the fixed buffer,
    /// or a read error cuts the wanted row before that field completes,
    /// this returns `Err(EINVAL)` by name rather than guessing from a
    /// truncated prefix. Descriptor I/O here is direct `openat`/`statx`/
    /// `read`/`close` syscalls on fixed stack buffers: no Rust heap
    /// allocation, formatting or lock call in this fallback.
    fn locked_flags_via_mountinfo(&self) -> Result<Option<MountFlags>, Errno> {
        let Ok(target) = RawFd::open(self.target_ptr(), libc::O_PATH | libc::O_CLOEXEC) else {
            return Ok(None);
        };
        let Some(mount_id) = raw_statx_mnt_id(target.fd()) else {
            return Ok(None);
        };
        drop(target);
        let Ok(info) = RawFd::open(
            c"/proc/self/mountinfo".as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        ) else {
            return Ok(None);
        };
        locked_flags_from_mountinfo_reader(|chunk| raw_read(info.fd(), chunk), mount_id)
    }

    fn mount_with_flags(&self, flags: MountFlags) -> Result<(), Errno> {
        // SAFETY: Every non-null pointer comes from a live `CString` owned by
        // `self`, and `target` is always present. `mount` only borrows these
        // buffers for the duration of the syscall.
        Errno::result(unsafe {
            libc::mount(
                self.source_ptr(),
                self.target_ptr(),
                self.fstype_ptr(),
                flags.bits(),
                self.data_ptr(),
            )
        })?;

        Ok(())
    }

    fn readonly_proc_fallback(&self, error: Errno) -> Option<MountFlags> {
        let is_proc = self
            .fstype
            .as_ref()
            .is_some_and(|fstype| fstype.as_bytes() == b"proc");
        // These operations ignore the filesystem type, so `proc` does not
        // identify the filesystem being changed. Only a new mount can retry.
        let other_operations = MountFlags::MS_REMOUNT
            | MountFlags::MS_BIND
            | MountFlags::MS_MOVE
            | MountFlags::MS_SHARED
            | MountFlags::MS_PRIVATE
            | MountFlags::MS_SLAVE
            | MountFlags::MS_UNBINDABLE;
        (self.allow_readonly_fallback
            && error == Errno::EPERM
            && is_proc
            && !self.flags.intersects(other_operations)
            && !self.flags.contains(MountFlags::MS_RDONLY))
        .then_some(self.flags | MountFlags::MS_RDONLY)
    }

    fn mount_pinned(&self, source: &PinnedMountSource) -> Result<(), Errno> {
        let allowed = MountFlags::MS_BIND | MountFlags::MS_REC | BIND_RESTRICTIONS;
        if !self.flags.contains(MountFlags::MS_BIND)
            || !(self.flags - allowed).is_empty()
            || self.fstype.is_some()
            || self.data.is_some()
        {
            return Err(Errno::EINVAL);
        }
        // This nonblocking ownership lease remains alive through all mount
        // effects and destination validation. A concurrent retire must refuse.
        let lease = source.lease()?;
        let reopened = lease.reopen()?;
        self.prepare_pinned_target(lease.identity().is_dir())?;
        let mut path = [0; 64];
        let path = descriptor_path(b"/proc/self/fd/", reopened.as_raw_fd(), &mut path)?;
        // SAFETY: both paths are live NUL-terminated buffers, and reopened owns
        // the verified current-namespace object for this entire operation.
        Errno::result(unsafe {
            libc::mount(
                path.as_ptr(),
                self.target_ptr(),
                ptr::null(),
                self.flags.bits(),
                ptr::null(),
            )
        })?;
        let destination = Fd::open_c(
            self.target_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )?;
        lease.validate(destination.as_raw_fd(), MountFlags::empty())?;
        let restrictions = self.flags & BIND_RESTRICTIONS;
        if !restrictions.is_empty() {
            // Use the destination descriptor so a bound symlink's referent is
            // never mistaken for the mount being sealed.
            let mut path = [0; 64];
            let path = descriptor_path(b"/proc/self/fd/", destination.as_raw_fd(), &mut path)?;
            let flags = pinned_seal_flags(restrictions, lease.identity().flags);
            // SAFETY: the descriptor's magic path names the actual bound mount.
            Errno::result(unsafe {
                libc::mount(
                    ptr::null(),
                    path.as_ptr(),
                    ptr::null(),
                    flags.bits(),
                    ptr::null(),
                )
            })?;
        }
        lease.validate(destination.as_raw_fd(), restrictions)?;
        // The final bound link was checked through its nofollow descriptor.
        // Parent components must still be directories, including for links.
        self.verify_pinned_target(None, false)?;
        Ok(())
    }

    fn prepare_pinned_target(&self, directory: bool) -> Result<(), Errno> {
        self.verify_pinned_target(Some(directory), self.touch_target)?;
        if self.touch_target {
            if directory {
                create_dir_all(&self.target, 0o777)?;
            } else {
                touch_path(&self.target, 0o666, 0o777)?;
            }
        }
        self.verify_pinned_target(Some(directory), false)
    }

    fn verify_pinned_target(&self, directory: Option<bool>, missing: bool) -> Result<(), Errno> {
        let bytes = self.target.as_bytes_with_nul();
        if bytes.first() != Some(&b'/') {
            return Err(Errno::EINVAL);
        }
        let mut path = [0 as libc::c_char; libc::PATH_MAX as usize];
        if bytes.len() > path.len() {
            return Err(Errno::ENAMETOOLONG);
        }
        for (target, source) in path.iter_mut().zip(bytes) {
            *target = *source as libc::c_char;
        }
        for index in 1..bytes.len() {
            let final_component = index == bytes.len() - 1;
            if !final_component && bytes[index] != b'/' {
                continue;
            }
            if final_component && directory.is_none() {
                continue;
            }
            let saved = path[index];
            path[index] = 0;
            let mut object = MaybeUninit::<libc::stat>::uninit();
            // SAFETY: this prefix is NUL-terminated and the output is local.
            let result = unsafe { libc::lstat(path.as_ptr(), object.as_mut_ptr()) };
            path[index] = saved;
            if result != 0 {
                let error = Errno::last();
                if missing && error == Errno::ENOENT {
                    continue;
                }
                return Err(error);
            }
            // SAFETY: lstat succeeded and initialized object.
            let kind = unsafe { object.assume_init() }.st_mode & libc::S_IFMT;
            if kind == libc::S_IFLNK {
                return Err(Errno::ELOOP);
            }
            if !final_component || directory == Some(true) {
                if kind != libc::S_IFDIR {
                    return Err(Errno::ENOTDIR);
                }
            } else if kind == libc::S_IFDIR {
                return Err(Errno::EISDIR);
            }
        }
        Ok(())
    }

    /// Performs the mount, naming this mount's target and fstype in
    /// any failure. This is the one place mount errors get their
    /// name, so every container-setup mount refusal carries it.
    pub(super) fn mount(&mut self) -> Result<(), Error> {
        self.mount_impl().map_err(|errno| match &self.failure_name {
            // The normal path: the builder built the name before the
            // clone, so reporting it here only clones the `Arc`.
            Some(name) => Error::mount_named(errno, Arc::clone(name)),
            // Direct callers that never went through a builder refresh
            // still get a named error; this branch may allocate, which
            // is why the container builder prepares every name it takes.
            None => Error::mount(
                errno,
                self.target.as_bytes(),
                self.fstype.as_ref().map(|fstype| fstype.as_bytes()),
            ),
        })
    }

    fn mount_impl(&mut self) -> Result<(), Errno> {
        // ⚠️ REFUSE, DO NOT PANIC. A path/fstype/data string that is not a valid
        // C string was recorded at build time (see `unrepresentable`). This is
        // the first point that can report it, and it is a plain flag test
        // because this runs after fork where allocation is not available.
        // EINVAL is what the kernel returns for a malformed mount argument, so
        // the caller's existing error path already knows what to do with it.
        if self.unrepresentable {
            return Err(Errno::EINVAL);
        }
        if let Some(source) = &self.pinned_source {
            return self.mount_pinned(source);
        }
        let other_operations = MountFlags::MS_BIND
            | MountFlags::MS_REMOUNT
            | MountFlags::MS_MOVE
            | MountFlags::MS_SHARED
            | MountFlags::MS_PRIVATE
            | MountFlags::MS_SLAVE
            | MountFlags::MS_UNBINDABLE
            | MountFlags::MS_REC;
        if self.touch_target
            && self
                .fstype
                .as_ref()
                .is_some_and(|fstype| fstype.as_bytes() == b"tmpfs")
            && !self.flags.intersects(other_operations)
        {
            // The same allocation-free nofollow checks used for pinned targets
            // refuse links and non-directories before and after creation.
            self.prepare_pinned_target(true)?;
        }
        // NOTE: Although we can't allocate here, we can safely *modify* `self`.
        // When this function is called, we have forked virtual memory and any
        // modifications we make are copy-on-write and lost when `execve` is
        // called. Thus, this function takes `self` by mutable reference.
        if self.flags.contains(MountFlags::MS_BIND) && self.touch_target {
            // Bind mounts will fail unless the destination path exists, so it
            // is convenient to create it automatically.
            //
            // One reason for doing this here instead of the parent process is
            // because the target may not yet exist until we mount it. For
            // example, if we want to create a `/tmp` (tmpfs) folder and then
            // bind-mount some files or directories into it, pre-creating the
            // destination directories won't work because they'll get created in
            // a different tmpfs.
            if let Some(src) = &self.source {
                let is_dir = match FileType::new(src.as_ptr()) {
                    Ok(file_type) => file_type.is_dir(),
                    Err(Errno::ENOENT)
                        if self.optional && self.flags.contains(MountFlags::MS_BIND) =>
                    {
                        return Ok(());
                    }
                    Err(error) => return Err(error),
                };
                if is_dir {
                    create_dir_all(&self.target, 0o777)?;
                } else {
                    touch_path(&self.target, 0o666, 0o777)?;
                }
            }
        }

        match self.mount_with_flags(self.flags) {
            Err(Errno::ENOENT) if self.optional && self.flags.contains(MountFlags::MS_BIND) => {
                // Only a vanished source may skip: with the source still
                // present, the ENOENT names something else (a missing
                // target or parent), which refuses as usual.
                if let Some(source) = &self.source {
                    // SAFETY: `source` is a live NUL-terminated buffer
                    // owned by `self`, and the stat buffer is caller-owned.
                    let source_missing = unsafe {
                        let mut stat = MaybeUninit::<libc::stat>::uninit();
                        libc::lstat(source.as_ptr(), stat.as_mut_ptr()) != 0
                            && Errno::last() == Errno::ENOENT
                    };
                    if !source_missing {
                        return Err(Errno::ENOENT);
                    }
                }
                // A skipped bind leaves no entry behind: remove its
                // target only where `lstat` proves it is a placeholder
                // (an empty regular file, or a directory `rmdir` finds
                // empty), so the path is absent rather than an empty
                // placeholder. Anything else at the target -- a non-empty
                // or special file, a symbolic link, a directory with
                // contents -- is real data this skip must never delete:
                // it still refuses setup with the original `ENOENT`, the
                // target intact.
                if self.flags.contains(MountFlags::MS_BIND) {
                    // SAFETY: `target_ptr` is a live NUL-terminated buffer
                    // owned by `self`, and both calls write only into the
                    // caller-owned stat buffer.
                    let removed = unsafe {
                        let mut stat = MaybeUninit::<libc::stat>::uninit();
                        if libc::lstat(self.target_ptr(), stat.as_mut_ptr()) != 0 {
                            // Already absent is the skipped state itself.
                            Errno::last() == Errno::ENOENT
                        } else {
                            let stat = stat.assume_init();
                            let kind = stat.st_mode & libc::S_IFMT;
                            if kind == libc::S_IFREG && stat.st_size == 0 {
                                libc::unlink(self.target_ptr()) == 0
                            } else if kind == libc::S_IFDIR {
                                libc::rmdir(self.target_ptr()) == 0
                            } else {
                                false
                            }
                        }
                    };
                    if !removed {
                        return Err(Errno::ENOENT);
                    }
                }
                return Ok(());
            }
            Err(error) => match self.readonly_proc_fallback(error) {
                Some(flags) => self.mount_with_flags(flags),
                None => Err(error),
            },
            result => result,
        }?;

        // Linux ignores MS_RDONLY on the initial bind mount. Apply per-mount flags with the
        // required bind remount so a read-only bind cannot mutate its source inode.
        if self.flags.contains(MountFlags::MS_BIND) && self.flags.contains(MountFlags::MS_RDONLY) {
            remount_readonly_bind_with_locked_flags(
                self.flags,
                || self.locked_source_flags(),
                |flags| {
                    Errno::result(unsafe {
                        libc::mount(
                            ptr::null(),
                            self.target_ptr(),
                            ptr::null(),
                            flags.bits(),
                            ptr::null(),
                        )
                    })
                    .map(|_| ())
                },
            )?;
        }

        Ok(())
    }
}

/// Combine the statfs probe and the mountinfo fallback exactly as
/// `Mount::locked_source_flags` does. Cannot read the source either way
/// adds nothing, so the remount behaves as it did before this function
/// existed; a mountinfo refusal (`Err`) propagates instead.
fn locked_source_flags_from(
    statvfs_flags: Option<MountFlags>,
    mountinfo: impl FnOnce() -> Result<Option<MountFlags>, Errno>,
) -> Result<MountFlags, Errno> {
    if let Some(flags) = statvfs_flags {
        return Ok(flags);
    }
    Ok(mountinfo()?.unwrap_or_else(MountFlags::empty))
}

/// The read-only bind remount's locked-flag step, with the remount itself
/// as a seam: locked flags are read first, and `remount` runs only if
/// that read succeeds. Production passes the `mount` syscall; tests pass
/// a counter to prove no remount is attempted on a refusal.
fn remount_readonly_bind_with_locked_flags(
    base_flags: MountFlags,
    locked: impl FnOnce() -> Result<MountFlags, Errno>,
    remount: impl FnOnce(MountFlags) -> Result<(), Errno>,
) -> Result<(), Errno> {
    let locked = locked()?;
    remount(base_flags | MountFlags::MS_REMOUNT | locked)
}

/// The locked flags in a `statfs` `f_flag` word. Only the flags whose
/// `ST_` and `MS_` values coincide and that a user-namespace remount
/// cannot drop are restated. No atime selector is restated: strict atime
/// has no `ST_` bit or mountinfo token, so any atime bit copied from
/// here could change the mask the kernel would otherwise preserve.
fn locked_flags_from_statfs_flags(flags: libc::c_ulong) -> MountFlags {
    let mut preserved = MountFlags::empty();
    for (probe, flag) in [
        (libc::ST_NOSUID, MountFlags::MS_NOSUID),
        (libc::ST_NODEV, MountFlags::MS_NODEV),
        (libc::ST_NOEXEC, MountFlags::MS_NOEXEC),
    ] {
        if flags & probe != 0 {
            preserved |= flag;
        }
    }
    preserved
}

/// Flags for sealing a pinned bind with a bind remount: the caller's
/// restrictions plus the source's read-only state and locked flags. The
/// locked part reuses `locked_flags_from_statfs_flags`, so no atime
/// selector is named here either and the kernel preserves the source's
/// whole atime mask (a strict source reporting only `ST_NODIRATIME`
/// must not be restated as relatime+nodiratime).
fn pinned_seal_flags(restrictions: MountFlags, source_flags: libc::c_ulong) -> MountFlags {
    let mut flags = MountFlags::MS_BIND | MountFlags::MS_REMOUNT | restrictions;
    if source_flags & libc::ST_RDONLY != 0 {
        flags |= MountFlags::MS_RDONLY;
    }
    flags | locked_flags_from_statfs_flags(source_flags)
}

/// The locked flags named in one `mountinfo` line's mount-options field.
/// Atime tokens (`noatime`, `nodiratime`, `relatime`) deliberately map
/// to nothing, for the reason on `locked_flags_from_statfs_flags`.
fn locked_flags_from_options(options: &[u8]) -> MountFlags {
    let mut preserved = MountFlags::empty();
    for token in options.split(|byte| *byte == b',') {
        preserved |= match token {
            b"nosuid" => MountFlags::MS_NOSUID,
            b"nodev" => MountFlags::MS_NODEV,
            b"noexec" => MountFlags::MS_NOEXEC,
            _ => MountFlags::empty(),
        };
    }
    preserved
}

/// Drive the mountinfo scanner from `read`, the production read loop with
/// its reader as a seam: production passes the raw `read` syscall on the
/// mountinfo descriptor, and tests pass scripted chunks and errors.
/// `EINTR` is retried; any other read error goes through the scanner, so
/// an error after the wanted row is identified keeps its EINVAL refusal.
fn locked_flags_from_mountinfo_reader(
    mut read: impl FnMut(&mut [u8]) -> Result<usize, Errno>,
    mount_id: u64,
) -> Result<Option<MountFlags>, Errno> {
    let mut scanner = MountInfoScanner::new(mount_id);
    let mut chunk = [0_u8; 1024];
    loop {
        match read(&mut chunk) {
            Ok(0) => return scanner.finish(),
            Ok(count) => {
                if let Some(flags) = scanner.feed(&chunk[..count.min(chunk.len())])? {
                    return Ok(Some(flags));
                }
            }
            Err(Errno::EINTR) => continue,
            Err(_) => return scanner.read_error(),
        }
    }
}

/// An owned descriptor closed with the raw `close` syscall, for the
/// post-clone mountinfo fallback. It deliberately does not use `Fd`,
/// whose open/close go through libc wrappers.
struct RawFd(libc::c_int);

impl RawFd {
    fn open(path: *const libc::c_char, flags: libc::c_int) -> Result<Self, Errno> {
        // SAFETY: `path` is a NUL-terminated buffer owned by the caller for
        // the duration of the syscall; no mode is needed without O_CREAT.
        let fd = unsafe {
            syscalls::syscall4(
                Sysno::openat,
                libc::AT_FDCWD as isize as usize,
                path as usize,
                flags as usize,
                0,
            )?
        };
        Ok(Self(fd as libc::c_int))
    }

    fn fd(&self) -> libc::c_int {
        self.0
    }
}

impl Drop for RawFd {
    fn drop(&mut self) {
        // SAFETY: this descriptor is owned solely by this guard.
        let _ = unsafe { syscalls::syscall1(Sysno::close, self.0 as usize) };
    }
}

fn raw_read(fd: libc::c_int, buffer: &mut [u8]) -> Result<usize, Errno> {
    // SAFETY: `read` writes at most `buffer.len()` bytes into the live
    // stack buffer.
    unsafe {
        syscalls::syscall3(
            Sysno::read,
            fd as usize,
            buffer.as_mut_ptr() as usize,
            buffer.len(),
        )
    }
}

fn raw_statx_mnt_id(fd: libc::c_int) -> Option<u64> {
    let mut status = std::mem::MaybeUninit::<libc::statx>::uninit();
    // SAFETY: `statx` writes only into `status`; the empty path with
    // AT_EMPTY_PATH names `fd` itself.
    let result = unsafe {
        syscalls::syscall5(
            Sysno::statx,
            fd as usize,
            c"".as_ptr() as usize,
            libc::AT_EMPTY_PATH as usize,
            libc::STATX_MNT_ID as usize,
            status.as_mut_ptr() as usize,
        )
    };
    result.ok().and_then(|_| {
        // SAFETY: a successful statx initialized `status`.
        let status = unsafe { status.assume_init() };
        (status.stx_mask & libc::STATX_MNT_ID != 0).then_some(status.stx_mnt_id)
    })
}

/// Field-streaming `mountinfo` scanner for one wanted mount ID. It stores
/// no whole line: fields before the mount options are skipped byte by
/// byte (the mount ID is parsed as it arrives), and only the wanted row's
/// options field is buffered, up to the fixed stack capacity.
struct MountInfoScanner {
    wanted_id: u64,
    field: usize,
    id: Option<u64>,
    id_invalid: bool,
    wanted: bool,
    options: [u8; 4096],
    options_len: usize,
}

impl MountInfoScanner {
    fn new(wanted_id: u64) -> Self {
        Self {
            wanted_id,
            field: 0,
            id: None,
            id_invalid: false,
            wanted: false,
            options: [0; 4096],
            options_len: 0,
        }
    }

    fn reset_line(&mut self) {
        self.field = 0;
        self.id = None;
        self.id_invalid = false;
        self.wanted = false;
        self.options_len = 0;
    }

    /// Feed one read chunk. `Ok(Some(flags))` is returned the moment the
    /// wanted row's options field is delimited; the rest of that row is
    /// never read. `Err(EINVAL)` is returned the moment the wanted
    /// options field itself exceeds the fixed buffer.
    fn feed(&mut self, bytes: &[u8]) -> Result<Option<MountFlags>, Errno> {
        for byte in bytes {
            match *byte {
                b'\n' => {
                    if self.wanted {
                        if self.field == 5 {
                            return Ok(Some(locked_flags_from_options(
                                &self.options[..self.options_len],
                            )));
                        }
                        return Err(Errno::EINVAL);
                    }
                    self.reset_line();
                }
                b' ' => {
                    if self.field == 0 {
                        self.wanted = !self.id_invalid && self.id == Some(self.wanted_id);
                    } else if self.field == 5 && self.wanted {
                        return Ok(Some(locked_flags_from_options(
                            &self.options[..self.options_len],
                        )));
                    }
                    self.field += 1;
                }
                byte => {
                    if self.field == 0 {
                        if byte.is_ascii_digit() {
                            if !self.id_invalid {
                                self.id = match self.id {
                                    Some(value) => value
                                        .checked_mul(10)
                                        .and_then(|value| value.checked_add(u64::from(byte - b'0')))
                                        .or_else(|| {
                                            self.id_invalid = true;
                                            None
                                        }),
                                    None => Some(u64::from(byte - b'0')),
                                };
                            }
                        } else {
                            self.id_invalid = true;
                        }
                    } else if self.field == 5 && self.wanted {
                        if self.options_len == self.options.len() {
                            return Err(Errno::EINVAL);
                        }
                        self.options[self.options_len] = byte;
                        self.options_len += 1;
                    }
                }
            }
        }
        Ok(None)
    }

    /// End of file: a final unterminated wanted row is complete only if
    /// its options field has been fully read (field 5 at EOF).
    fn finish(self) -> Result<Option<MountFlags>, Errno> {
        if !self.wanted {
            return Ok(None);
        }
        if self.field == 5 {
            return Ok(Some(locked_flags_from_options(
                &self.options[..self.options_len],
            )));
        }
        Err(Errno::EINVAL)
    }

    /// A read error preserves a wanted-row refusal instead of discarding
    /// it for the empty-flags base behaviour.
    fn read_error(self) -> Result<Option<MountFlags>, Errno> {
        if self.wanted {
            return Err(Errno::EINVAL);
        }
        Ok(None)
    }
}

impl Bind {
    /// Creates a new bind mount. The `target` is optional because it is often
    /// convenient to use an identical `source` and `target` directory. If
    /// `target` is `None`, then it is interpretted as being the same as
    /// `source`.
    pub fn new<S, T>(source: S, target: T) -> Self
    where
        S: AsRef<OsStr>,
        T: AsRef<OsStr>,
    {
        let (src, src_ok) = checked_cstring(source);
        let (tgt, tgt_ok) = checked_cstring(target);
        debug_assert!(
            src_ok && tgt_ok,
            "Bind path not representable as a C string; the Mount it converts \
             into is marked unrepresentable and its mount() will fail EINVAL"
        );
        Self {
            source: src,
            target: tgt,
            readonly: false,
        }
    }

    /// Marks this bind read-only.
    pub fn readonly(mut self) -> Self {
        self.readonly = true;
        self
    }
}

impl From<Bind> for Mount {
    fn from(b: Bind) -> Self {
        let src_empty = b.source.as_bytes().is_empty();
        let tgt_empty = b.target.as_bytes().is_empty();
        Self {
            source: Some(b.source),
            target: b.target,
            fstype: None,
            flags: MountFlags::MS_BIND
                | if b.readonly {
                    MountFlags::MS_RDONLY
                } else {
                    MountFlags::empty()
                },
            data: None,
            touch_target: false,
            allow_readonly_fallback: false,
            optional: false,
            pinned_source: None,
            // A Bind built from a path that was not representable as a C string
            // holds an EMPTY CString (see `checked_cstring`). Empty source or
            // target is never a valid bind mount, so it carries the refusal
            // forward rather than attempting mount(2) with "".
            unrepresentable: src_empty || tgt_empty,
            failure_name: None,
        }
        .refreshed_failure_name()
    }
}

impl From<&str> for Bind {
    fn from(s: &str) -> Self {
        // Docker's `-v` option suffix: `source:target:ro` is read-only,
        // `:rw` is the writable default spelled out. The suffix is taken
        // from the right and only when a source:target split precedes it,
        // so a bare path never loses its tail. Any other suffix stays part
        // of the target, exactly as before this spelling existed.
        let (s, readonly) = match s
            .strip_suffix(":ro")
            .map(|rest| (rest, true))
            .or_else(|| s.strip_suffix(":rw").map(|rest| (rest, false)))
        {
            Some((rest, readonly)) if rest.contains(':') => (rest, readonly),
            _ => (s, false),
        };
        if let Some((source, target)) = s.split_once(':') {
            Self {
                source: checked_cstring(source).0,
                target: checked_cstring(target).0,
                readonly,
            }
        } else {
            // A Rust `&str` may contain an interior NUL, so this path panicked
            // too. An unrepresentable path becomes empty here and the Mount it
            // converts into refuses with EINVAL.
            let source = checked_cstring(s).0;
            let target = source.clone();
            Self {
                source,
                target,
                readonly,
            }
        }
    }
}

impl FromStr for Bind {
    type Err = Infallible;

    /// Parses bind mounts of the following forms:
    ///  1. "path/to/source"
    ///  2. "path/to/source:path/to/dest"
    ///  3. "path/to/source:path/to/dest:ro" (":rw" spells the default)
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self::from(s))
    }
}

/// An error from parsing a mount.
#[derive(thiserror::Error, Debug, Eq, PartialEq)]
pub enum MountParseError {
    /// The `target` key is missing. This is always required.
    MissingTarget,

    /// An invalid mount option was specified.
    Invalid(String, Option<String>),
}

impl fmt::Display for MountParseError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::MissingTarget => write!(f, "missing mount target"),
            Self::Invalid(k, v) => match v {
                Some(v) => write!(f, "invalid mount option '{}={}'", k, v),
                None => write!(f, "invalid mount option '{}'", k),
            },
        }
    }
}

impl FromStr for Mount {
    type Err = MountParseError;

    /// Parses a [`Mount`]. This accepts the same syntax as Docker mounts where
    /// each mount consists of a comma-separated key-value list.
    ///
    /// See <https://docs.docker.com/storage/bind-mounts/> for more information.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut map: HashMap<&str, Option<&str>> = HashMap::new();

        for item in s.split(',') {
            let item = item.trim();

            if item.is_empty() {
                continue;
            }

            let (key, value) = match item.split_once('=') {
                Some((key, value)) => (key, Some(value)),
                None => (item, None),
            };

            map.insert(key, value);
        }

        // The mount target is always required.
        let mut mount = match map
            .remove("target")
            .or_else(|| map.remove("destination"))
            .or_else(|| map.remove("dest"))
            .or_else(|| map.remove("dst"))
            .flatten()
        {
            Some(target) => Mount::new(target),
            None => {
                return Err(MountParseError::MissingTarget);
            }
        };

        if let Some(source) = map.remove("source").or_else(|| map.remove("src")).flatten() {
            mount = mount.source(source);
        }

        let is_bind_mount = if let Some(fstype) = map.remove("type").flatten() {
            if fstype == "bind" {
                true
            } else {
                mount = mount.fstype(fstype);
                false
            }
        } else {
            true
        };

        if is_bind_mount {
            mount = mount.flags(MountFlags::MS_BIND);
        } else {
            // A fresh filesystem's target is only a mountpoint: create it
            // (with the same nofollow checks as pinned targets) instead of
            // failing where it does not exist yet. Bind mounts keep
            // requiring their target.
            mount = mount.touch_target();
        }

        if let Some((key, value)) = map.remove_entry("readonly") {
            if let Some(value) = value {
                // No value should have been specified.
                return Err(MountParseError::Invalid(key.into(), Some(value.to_owned())));
            }

            mount = mount.readonly();
        }

        if let Some(propagation) = map.remove("bind-propagation").flatten() {
            if !is_bind_mount {
                return Err(MountParseError::Invalid(
                    "bind-propagation".into(),
                    Some(propagation.into()),
                ));
            }
            let flags = match propagation {
                "shared" => MountFlags::MS_SHARED,
                "slave" => MountFlags::MS_SLAVE,
                "private" => MountFlags::MS_PRIVATE,
                "rshared" => MountFlags::MS_REC | MountFlags::MS_SHARED,
                "rslave" => MountFlags::MS_REC | MountFlags::MS_SLAVE,
                "rprivate" => MountFlags::MS_REC | MountFlags::MS_PRIVATE,
                _ => {
                    return Err(MountParseError::Invalid(
                        "bind-propagation".into(),
                        Some(propagation.into()),
                    ));
                }
            };

            mount = mount.flags(flags);
        } else if is_bind_mount {
            // Bind mounts are private by default. Propagation flags are a
            // separate mount operation and are invalid on a fresh tmpfs mount.
            mount = mount.flags(MountFlags::MS_REC | MountFlags::MS_PRIVATE);
        }

        // Any left over keys are invalid.
        if let Some((k, v)) = map.into_iter().next() {
            return Err(MountParseError::Invalid(k.into(), v.map(ToOwned::to_owned)));
        }

        Ok(mount)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn getters_and_setters() {
        let m = Mount::bind("/foo", "/bar");
        assert_eq!(m.get_target(), Path::new("/bar"));
        assert_eq!(m.get_source(), Some(Path::new("/foo")));

        let m = m.target("/baz");
        assert_eq!(m.get_target(), Path::new("/baz"));
    }

    fn scan_mountinfo(wanted_id: u64, chunks: &[&[u8]]) -> Result<Option<MountFlags>, Errno> {
        let mut scanner = MountInfoScanner::new(wanted_id);
        for chunk in chunks {
            if let Some(flags) = scanner.feed(chunk)? {
                return Ok(Some(flags));
            }
        }
        scanner.finish()
    }

    #[test]
    fn locked_flags_come_from_mountinfo_options() {
        let line = b"36 25 0:32 / /etc/group rw,nosuid,nodev,relatime - tmpfs tmpfs rw\n";
        // Split mid-token: the scanner is driven chunk by chunk, as the
        // read loop drives it, not by whole lines.
        assert_eq!(
            scan_mountinfo(36, &[&line[..20], &line[20..]]),
            Ok(Some(MountFlags::MS_NOSUID | MountFlags::MS_NODEV))
        );
        assert_eq!(scan_mountinfo(37, &[line]), Ok(None));
        // No atime selector is ever restated. Kernel-shaped inputs: a
        // strict-atime source reports no atime token and no relatime bit
        // (for example options `rw,nodiratime`, or statfs flags with only
        // ST_NODIRATIME), so these must not acquire a relatime selector
        // by restating nodiratime alone.
        assert_eq!(
            locked_flags_from_options(b"rw,noexec,noatime,nodiratime"),
            MountFlags::MS_NOEXEC
        );
        assert_eq!(
            locked_flags_from_options(b"rw,nodiratime"),
            MountFlags::empty()
        );
        assert_eq!(
            locked_flags_from_options(b"rw,noatime"),
            MountFlags::empty()
        );
        assert_eq!(
            locked_flags_from_options(b"rw,relatime,nodiratime"),
            MountFlags::empty()
        );
        assert_eq!(locked_flags_from_options(b"rw"), MountFlags::empty());
        assert_eq!(
            locked_flags_from_statfs_flags(libc::ST_NODIRATIME),
            MountFlags::empty()
        );
        assert_eq!(
            locked_flags_from_statfs_flags(libc::ST_NOSUID | libc::ST_NODIRATIME),
            MountFlags::MS_NOSUID
        );
        assert_eq!(
            locked_flags_from_statfs_flags(libc::ST_NOSUID | libc::ST_NOATIME | libc::ST_RELATIME),
            MountFlags::MS_NOSUID
        );
        // An ID that overflows u64, or is not numeric, matches nothing.
        assert_eq!(
            scan_mountinfo(
                36,
                &[b"18446744073709551616 25 0:32 / /etc/group rw,nosuid - tmpfs tmpfs rw\n"]
            ),
            Ok(None)
        );
    }

    #[test]
    fn pinned_seal_flags_name_no_atime_selector() {
        // Kernel-shaped strict source: statfs reports only ST_NODIRATIME
        // (strict atime has no bit and no mountinfo token). Sealing must
        // not restate nodiratime alone, which would make the remount
        // relatime+nodiratime instead of preserving strict+nodiratime.
        let atime = MountFlags::MS_NOATIME
            | MountFlags::MS_NODIRATIME
            | MountFlags::MS_RELATIME
            | MountFlags::MS_STRICTATIME;
        for source_flags in [
            libc::ST_RDONLY | libc::ST_NODIRATIME,
            libc::ST_NOSUID | libc::ST_NODIRATIME,
            libc::ST_NOATIME | libc::ST_NODIRATIME,
        ] {
            let flags = pinned_seal_flags(MountFlags::MS_RDONLY, source_flags);
            assert!(flags.contains(MountFlags::MS_BIND));
            assert!(flags.contains(MountFlags::MS_REMOUNT));
            assert!(flags.contains(MountFlags::MS_RDONLY));
            assert!(!flags.intersects(atime), "source_flags={source_flags:#x}");
        }
        assert!(
            pinned_seal_flags(MountFlags::MS_RDONLY, libc::ST_NOSUID | libc::ST_NODIRATIME)
                .contains(MountFlags::MS_NOSUID)
        );
        // The source's read-only state is restated on its own, even when
        // the caller's restrictions do not already carry it.
        assert!(
            pinned_seal_flags(MountFlags::MS_NOSUID, libc::ST_RDONLY)
                .contains(MountFlags::MS_RDONLY)
        );
    }

    #[test]
    fn mountinfo_scanner_decides_at_the_options_delimiter() {
        // The wanted row's mount options are complete at the space after
        // them; a filesystem-type / super-options suffix that then runs
        // past 4096 bytes is irrelevant and is never needed to decide.
        let mut scanner = MountInfoScanner::new(36);
        let decided = scanner
            .feed(b"36 25 0:32 /a/very/long/root /etc/group rw,nosuid,nodev,relatime ")
            .unwrap();
        assert_eq!(decided, Some(MountFlags::MS_NOSUID | MountFlags::MS_NODEV));

        // The same decided row followed by a >4096-byte suffix in one feed
        // still returns the flags (the feed returns at the delimiter).
        let mut row = Vec::new();
        row.extend_from_slice(b"36 25 0:32 / /etc/group rw,nosuid,nodev - tmpfs tmpfs rw,");
        row.extend(vec![b'x'; 5000]);
        row.push(b'\n');
        assert_eq!(
            scan_mountinfo(36, &[&row]),
            Ok(Some(MountFlags::MS_NOSUID | MountFlags::MS_NODEV))
        );
    }

    #[test]
    fn mountinfo_scanner_refuses_incomplete_wanted_options() {
        // The wanted row's options field itself crosses the fixed buffer
        // with no delimiter: refuse EINVAL as soon as that is decided.
        // `locked_source_flags` propagates this with `?` before any
        // remount, so no remount is attempted on guessed flags.
        let mut row = Vec::new();
        row.extend_from_slice(b"36 25 0:32 / /etc/group rw,");
        row.extend(vec![b'x'; 5000]);
        assert_eq!(scan_mountinfo(36, &[&row]), Err(Errno::EINVAL));

        // A read error after the wanted row is identified but before its
        // options field completes preserves the refusal, instead of
        // discarding it for the empty-flags base behaviour.
        let mut scanner = MountInfoScanner::new(36);
        assert_eq!(scanner.feed(b"36 25 0:32 / /etc/group rw,nosuid"), Ok(None));
        assert_eq!(scanner.read_error(), Err(Errno::EINVAL));

        // A read error before any wanted row is identified keeps the base
        // behaviour (no flags), as before.
        let mut scanner = MountInfoScanner::new(36);
        assert_eq!(scanner.feed(b"25 1 0:50 / / rw,"), Ok(None));
        assert_eq!(scanner.read_error(), Ok(None));
    }

    #[test]
    fn mountinfo_scanner_skips_overlong_unwanted_rows() {
        // Planted negative: an over-long overlay root row is not wanted
        // for an unrelated target ID, and does not fail the scan closed;
        // the wanted row after it is still found.
        let mut data = Vec::new();
        data.extend_from_slice(b"25 1 0:50 / / rw,relatime - overlay overlay rw,lowerdir=/");
        data.extend(vec![b'x'; 5000]);
        data.push(b'\n');
        data.extend_from_slice(b"36 25 0:32 / /etc/group rw,nosuid,nodev - tmpfs tmpfs rw\n");
        assert_eq!(
            scan_mountinfo(36, &[&data]),
            Ok(Some(MountFlags::MS_NOSUID | MountFlags::MS_NODEV))
        );
        assert_eq!(scan_mountinfo(99, &[&data]), Ok(None));
    }

    /// A scripted reader for the production mountinfo read loop: each
    /// event is either a chunk to serve (in buffer-sized pieces, as a
    /// seq_file read may) or an error to return at that point.
    struct ScriptedReader {
        events: std::collections::VecDeque<Result<Vec<u8>, Errno>>,
        current: Vec<u8>,
        offset: usize,
        calls: usize,
    }

    impl ScriptedReader {
        fn new(events: Vec<Result<Vec<u8>, Errno>>) -> Self {
            Self {
                events: events.into(),
                current: Vec::new(),
                offset: 0,
                calls: 0,
            }
        }

        fn read(&mut self, buffer: &mut [u8]) -> Result<usize, Errno> {
            self.calls += 1;
            loop {
                if self.offset < self.current.len() {
                    let count = buffer.len().min(self.current.len() - self.offset);
                    buffer[..count]
                        .copy_from_slice(&self.current[self.offset..self.offset + count]);
                    self.offset += count;
                    if self.offset == self.current.len() {
                        self.current = Vec::new();
                        self.offset = 0;
                    }
                    return Ok(count);
                }
                match self.events.pop_front() {
                    Some(Ok(bytes)) if bytes.is_empty() => return Ok(0),
                    Some(Ok(bytes)) => {
                        self.current = bytes;
                        self.offset = 0;
                    }
                    Some(Err(errno)) => return Err(errno),
                    None => return Ok(0),
                }
            }
        }
    }

    #[test]
    fn mountinfo_reader_retries_eintr_and_decides_before_suffix_error() {
        // Short chunks split the wanted line, an EINTR is retried, and
        // the loop returns at the options delimiter: the trailing EIO
        // event is never consumed.
        let mut reader = ScriptedReader::new(vec![
            Err(Errno::EINTR),
            Ok(b"36 25 0:32 / /etc/group rw,".to_vec()),
            Ok(b"nosuid,nodev ".to_vec()),
            Err(Errno::EIO),
        ]);
        assert_eq!(
            locked_flags_from_mountinfo_reader(|buffer| reader.read(buffer), 36),
            Ok(Some(MountFlags::MS_NOSUID | MountFlags::MS_NODEV))
        );
        assert_eq!(reader.calls, 3);
        assert_eq!(reader.events.len(), 1);
    }

    #[test]
    fn mountinfo_reader_read_error_after_wanted_row_refuses() {
        // Data identifies the wanted row, then the read fails before its
        // options field completes: EINVAL, not empty flags.
        let mut reader = ScriptedReader::new(vec![
            Ok(b"36 25 0:32 / /etc/group rw,nosuid".to_vec()),
            Err(Errno::EIO),
        ]);
        assert_eq!(
            locked_flags_from_mountinfo_reader(|buffer| reader.read(buffer), 36),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn mountinfo_reader_refusal_attempts_no_remount() {
        // Drive the production loop and locked-flag combination into the
        // remount seam with a fake remount counter: the EIO-after-wanted
        // refusal must return before any remount call.
        let mut reader = ScriptedReader::new(vec![
            Ok(b"36 25 0:32 / /etc/group rw,nosuid".to_vec()),
            Err(Errno::EIO),
        ]);
        let remounts = std::cell::Cell::new(0_usize);
        let result = remount_readonly_bind_with_locked_flags(
            MountFlags::MS_BIND | MountFlags::MS_RDONLY,
            || {
                locked_source_flags_from(None, || {
                    locked_flags_from_mountinfo_reader(|buffer| reader.read(buffer), 36)
                })
            },
            |_flags| {
                remounts.set(remounts.get() + 1);
                Ok(())
            },
        );
        assert_eq!(result, Err(Errno::EINVAL));
        assert_eq!(remounts.get(), 0);
    }

    #[test]
    fn proc_mount_retries_readonly_only_after_permission_denial() {
        let proc_mount = Mount::proc();
        assert_eq!(proc_mount.readonly_proc_fallback(Errno::EPERM), None);
        assert_eq!(
            proc_mount
                .clone()
                .allow_readonly_fallback()
                .readonly_proc_fallback(Errno::EPERM),
            Some(MountFlags::MS_RDONLY)
        );
        assert_eq!(
            proc_mount
                .clone()
                .allow_readonly_fallback()
                .readonly_proc_fallback(Errno::ENOENT),
            None
        );
        assert_eq!(
            Mount::proc()
                .readonly()
                .allow_readonly_fallback()
                .readonly_proc_fallback(Errno::EPERM),
            None
        );
        // Sysfs gets no host-conditional fallback: the container's
        // fresh sysfs is requested read-only on every host instead.
        assert_eq!(
            Mount::sysfs("/sys")
                .allow_readonly_fallback()
                .readonly_proc_fallback(Errno::EPERM),
            None
        );
        assert_eq!(
            Mount::tmpfs("/tmp")
                .allow_readonly_fallback()
                .readonly_proc_fallback(Errno::EPERM),
            None
        );
        assert_eq!(
            Mount::new("/x")
                .fstype("procx")
                .allow_readonly_fallback()
                .readonly_proc_fallback(Errno::EPERM),
            None
        );
    }

    #[test]
    fn proc_mount_readonly_fallback_excludes_other_mount_operations() {
        let ordinary_flags = MountFlags::MS_NOSUID | MountFlags::MS_NODEV | MountFlags::MS_NOEXEC;
        for mount in [Mount::proc().allow_readonly_fallback()] {
            assert_eq!(
                mount
                    .clone()
                    .flags(ordinary_flags)
                    .readonly_proc_fallback(Errno::EPERM),
                Some(ordinary_flags | MountFlags::MS_RDONLY),
                "{mount:?}"
            );
            for flags in [
                MountFlags::MS_REMOUNT,
                MountFlags::MS_BIND,
                MountFlags::MS_MOVE,
                MountFlags::MS_SHARED,
                MountFlags::MS_PRIVATE,
                MountFlags::MS_SLAVE,
                MountFlags::MS_UNBINDABLE,
                MountFlags::MS_REMOUNT | MountFlags::MS_BIND,
                MountFlags::MS_BIND | MountFlags::MS_REC,
                MountFlags::MS_SHARED | MountFlags::MS_REC,
                MountFlags::MS_PRIVATE | MountFlags::MS_REC,
                MountFlags::MS_SLAVE | MountFlags::MS_REC,
                MountFlags::MS_UNBINDABLE | MountFlags::MS_REC,
            ] {
                assert_eq!(
                    mount
                        .clone()
                        .flags(flags)
                        .readonly_proc_fallback(Errno::EPERM),
                    None,
                    "must not retry a non-creation mount operation: {mount:?} {flags:?}"
                );
            }
        }
    }

    #[test]
    fn parse_mount() {
        assert_eq!(
            Mount::from_str("type=bind,source=/foo,target=/bar,readonly"),
            Ok(Mount::bind("/foo", "/bar").readonly().rprivate())
        );
        assert_eq!(
            Mount::from_str("src=/foo,target=/bar,readonly"),
            Ok(Mount::bind("/foo", "/bar").readonly().rprivate())
        );
        assert_eq!(
            Mount::from_str("src=/foo,target=/bar,bind-propagation=rshared"),
            Ok(Mount::bind("/foo", "/bar").rshared())
        );
        // A parsed fresh filesystem creates its target like Docker and like
        // Mount::tmpfs("/test").touch_target() in container setup: the
        // mountpoint must exist for mount(2), and creating it is always
        // right for a fresh filesystem. Bind mounts keep requiring their
        // target, so a typo'd path still fails instead of mounting empty.
        assert_eq!(
            Mount::from_str("type=tmpfs,target=/tmp"),
            Ok(Mount::tmpfs("/tmp").touch_target())
        );
        assert_eq!(
            Mount::from_str("type=tmpfs,target=/tmp,bind-propagation=rprivate"),
            Err(MountParseError::Invalid(
                "bind-propagation".into(),
                Some("rprivate".into())
            ))
        );
        assert_eq!(
            Mount::from_str("target=foo, ,,,"),
            Ok(Mount::new("foo").flags(MountFlags::MS_BIND).rprivate())
        );

        assert_eq!(Mount::from_str(""), Err(MountParseError::MissingTarget));
        assert_eq!(
            Mount::from_str("type=bind,source=/foo,readonly"),
            Err(MountParseError::MissingTarget)
        );
        assert_eq!(
            Mount::from_str("type=tmpfs,target=/foo,wat"),
            Err(MountParseError::Invalid("wat".into(), None))
        );
        assert_eq!(
            Mount::from_str("type=tmpfs,target=/foo,readonly=wat"),
            Err(MountParseError::Invalid(
                "readonly".into(),
                Some("wat".into())
            ))
        );
    }

    #[test]
    fn parse_bind() {
        assert_eq!(Bind::from("source:target"), Bind::new("source", "target"));
        assert_eq!(Bind::from("source"), Bind::new("source", "source"));

        assert_eq!(
            Mount::from(Bind::from("source:target")),
            Mount::bind("source", "target")
        );
    }

    #[test]
    fn parse_bind_readonly_suffix() {
        assert_eq!(
            Bind::from("source:target:ro"),
            Bind::new("source", "target").readonly(),
            "a trailing :ro is the read-only option, not part of the target"
        );
        assert_eq!(
            Bind::from("source:target:rw"),
            Bind::new("source", "target"),
            "a trailing :rw spells the writable default"
        );
        assert_eq!(
            Bind::from("/path:ro"),
            Bind::new("/path", "ro"),
            "a suffix is an option only after a source:target split"
        );
        assert_eq!(
            Bind::from("source:target:shared"),
            Bind::new("source", "target:shared"),
            "an unrecognized suffix stays part of the target, as before"
        );

        assert_eq!(
            Mount::from(Bind::from("source:target:ro")),
            Mount::bind("source", "target").readonly(),
            "a read-only bind converts to a read-only bind mount"
        );
    }
}

#[cfg(test)]
mod unrepresentable_paths_are_refused_not_panics {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    use syscalls::Errno;

    use super::Bind;
    use super::Mount;

    /// ⚠️ THIS PANICKED BEFORE, AND THE PANIC WAS THE WHOLE DEFECT. Every mount
    /// path went through `util::to_cstring`, which unwraps `CString::new`.
    /// Measured on reverie main 200439dc8de9:
    ///   panicked at reverie-process/src/util.rs:17:41:
    ///   called `Result::unwrap()` on an `Err` value: NulError(10, [...])
    /// A recoverable "this path is not a valid C string" aborted the process.
    #[test]
    fn a_target_with_an_interior_nul_refuses_instead_of_panicking() {
        let bad = OsStr::from_bytes(b"/test/work\0dir");
        let mut m = Mount::new(bad);
        assert_eq!(m.mount().map_err(|error| error.errno()), Err(Errno::EINVAL));
    }

    #[test]
    fn an_unrepresentable_source_fstype_or_data_also_refuses() {
        let bad = OsStr::from_bytes(b"bad\0value");
        for m in [
            Mount::new("/test").source(bad),
            Mount::new("/test").fstype(bad),
            Mount::new("/test").data(bad),
        ] {
            let mut m = m;
            assert_eq!(m.mount().map_err(|error| error.errno()), Err(Errno::EINVAL));
        }
    }

    /// ⚠️ THE CONTROL, WITHOUT WHICH THE THREE ABOVE PROVE NOTHING. A refusal
    /// that fired on every mount would pass them and break every real mount.
    /// A representable path must NOT be marked unrepresentable -- it must get
    /// past the flag test and fail (or succeed) on the real syscall instead.
    #[test]
    fn a_representable_path_is_not_refused_by_this_check() {
        let mut m = Mount::new("/test/workdir").fstype("tmpfs");
        let got = m.mount().map_err(|error| error.errno());
        assert_ne!(
            got,
            Err(Errno::EINVAL),
            "a valid path must reach mount(2); EINVAL here means the refusal \
             over-fired and no mount would ever work"
        );
    }

    #[test]
    fn a_bind_from_a_str_with_an_interior_nul_refuses() {
        let b = Bind::from("/test/a\0b");
        let mut m: Mount = b.into();
        assert_eq!(m.mount().map_err(|error| error.errno()), Err(Errno::EINVAL));
    }
}
