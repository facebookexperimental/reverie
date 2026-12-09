/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Requests, operand facts, decisions, and the pending-transition
//! handle. A consumer translates a guest call into a [`Request`],
//! identifies its path operands through its [`crate::Performer`],
//! and asks [`crate::Model::admit`] for a [`Decision`].

use alloc::string::String;
use alloc::vec::Vec;

use crate::Errno;
use crate::injected::Clock;
use crate::injected::IdSource;
use crate::model::Model;
use crate::types::FileType;
use crate::types::MountId;
use crate::types::NsId;
use crate::types::SbId;
use crate::types::TaskKey;

/// `mount(2)` flag: mount read-only. Ignored when a bind is created.
pub const MS_RDONLY: u64 = 1;
/// `mount(2)` flag: ignore setuid/setgid bits. Ignored on bind.
pub const MS_NOSUID: u64 = 2;
/// `mount(2)` flag: disallow device access. Ignored on bind.
pub const MS_NODEV: u64 = 4;
/// `mount(2)` flag: disallow program execution. Ignored on bind.
pub const MS_NOEXEC: u64 = 8;
/// `mount(2)` flag: synchronous writes. Ignored on bind.
pub const MS_SYNCHRONOUS: u64 = 16;
/// `mount(2)` flag: remount an existing mount.
pub const MS_REMOUNT: u64 = 32;
/// `mount(2)` flag: allow mandatory locks. Ignored on bind.
pub const MS_MANDLOCK: u64 = 64;
/// `mount(2)` flag: synchronous directory writes. Ignored on bind.
pub const MS_DIRSYNC: u64 = 128;
/// `mount(2)` flag: do not follow symlinks. Ignored on bind.
pub const MS_NOSYMFOLLOW: u64 = 256;
/// `mount(2)` flag: do not update access times. Ignored on bind.
pub const MS_NOATIME: u64 = 1024;
/// `mount(2)` flag: do not update directory access times.
pub const MS_NODIRATIME: u64 = 2048;
/// `mount(2)` flag: create a bind mount.
pub const MS_BIND: u64 = 4096;
/// `mount(2)` flag: move a mount.
pub const MS_MOVE: u64 = 8192;
/// `mount(2)` flag: recurse (with `MS_BIND`, copy submounts).
pub const MS_REC: u64 = 16384;
/// `mount(2)` flag: suppress kernel warnings. Ignored on bind.
pub const MS_SILENT: u64 = 32768;
/// `mount(2)` flag: POSIX ACLs. Ignored on bind.
pub const MS_POSIXACL: u64 = 65536;
/// `mount(2)` flag: mark unbindable (a propagation change).
pub const MS_UNBINDABLE: u64 = 131072;
/// `mount(2)` flag: mark private (a propagation change).
pub const MS_PRIVATE: u64 = 262144;
/// `mount(2)` flag: mark slave (a propagation change).
pub const MS_SLAVE: u64 = 524288;
/// `mount(2)` flag: mark shared (a propagation change).
pub const MS_SHARED: u64 = 1048576;
/// `mount(2)` flag: relative atime updates. Ignored on bind.
pub const MS_RELATIME: u64 = 2097152;
/// `mount(2)` flag: update the inode I_version field.
pub const MS_I_VERSION: u64 = 8388608;
/// `mount(2)` flag: always update access times. Ignored on bind.
pub const MS_STRICTATIME: u64 = 16777216;
/// `mount(2)` flag: lazy time updates. Ignored on bind.
pub const MS_LAZYTIME: u64 = 33554432;

/// The old `mount(2)` magic (`MS_MGC_VAL`): when bits 16 to 31 of
/// *mountflags* equal it, the kernel discards it — and, because the
/// mask is a 32-bit constant, every flag bit from 16 up with it
/// (`fs/namespace.c` `path_mount`).
pub const MS_MGC_VAL: u64 = 0xC0ED_0000;
/// The mask the magic is compared under (`MS_MGC_MSK`).
pub const MS_MGC_MSK: u64 = 0xFFFF_0000;

/// Per-mount attribute bits, as `statmount(2)` reports them in
/// `mnt_attr` and `mount_setattr(2)` takes them (`MOUNT_ATTR_*`,
/// `include/uapi/linux/mount.h`). The model stores each mount's
/// flags in this encoding and compares observed mounts in it.
pub const MOUNT_ATTR_RDONLY: u64 = 0x0000_0001;
/// `MOUNT_ATTR_NOSUID`.
pub const MOUNT_ATTR_NOSUID: u64 = 0x0000_0002;
/// `MOUNT_ATTR_NODEV`.
pub const MOUNT_ATTR_NODEV: u64 = 0x0000_0004;
/// `MOUNT_ATTR_NOEXEC`.
pub const MOUNT_ATTR_NOEXEC: u64 = 0x0000_0008;
/// `MOUNT_ATTR__ATIME`: the access-time field (one of the three
/// values below).
pub const MOUNT_ATTR__ATIME: u64 = 0x0000_0070;
/// `MOUNT_ATTR_RELATIME` (the zero value of the atime field).
pub const MOUNT_ATTR_RELATIME: u64 = 0x0000_0000;
/// `MOUNT_ATTR_NOATIME`.
pub const MOUNT_ATTR_NOATIME: u64 = 0x0000_0010;
/// `MOUNT_ATTR_STRICTATIME`.
pub const MOUNT_ATTR_STRICTATIME: u64 = 0x0000_0020;
/// `MOUNT_ATTR_NODIRATIME`.
pub const MOUNT_ATTR_NODIRATIME: u64 = 0x0000_0080;
/// `MOUNT_ATTR_IDMAP` (reported, never compared: the model does not
/// create idmapped mounts).
pub const MOUNT_ATTR_IDMAP: u64 = 0x0010_0000;
/// `MOUNT_ATTR_NOSYMFOLLOW`.
pub const MOUNT_ATTR_NOSYMFOLLOW: u64 = 0x0020_0000;
/// Every attribute bit the model tracks and compares.
pub const MOUNT_ATTR_MODELED: u64 = MOUNT_ATTR_RDONLY
    | MOUNT_ATTR_NOSUID
    | MOUNT_ATTR_NODEV
    | MOUNT_ATTR_NOEXEC
    | MOUNT_ATTR__ATIME
    | MOUNT_ATTR_NODIRATIME
    | MOUNT_ATTR_NOSYMFOLLOW;

/// `clone(2)`/`unshare(2)` flag: new mount namespace.
pub const CLONE_NEWNS: u64 = 0x0002_0000;
/// `clone(2)`/`unshare(2)` flag: new user namespace.
pub const CLONE_NEWUSER: u64 = 0x1000_0000;

/// `umount2(2)` flag: force unmount (meaningful for NFS; accepted
/// and without extra effect elsewhere, as on Linux).
pub const MNT_FORCE: u64 = 1;
/// `umount2(2)` flag: lazy unmount.
pub const MNT_DETACH: u64 = 2;
/// `umount2(2)` flag: mark expired / unmount if expired.
pub const MNT_EXPIRE: u64 = 4;
/// `umount2(2)` flag: do not dereference the target if it is a
/// symlink.
pub const UMOUNT_NOFOLLOW: u64 = 8;

/// Every `umount2(2)` flag bit (`umount2(2)` ERRORS: an unknown
/// flag fails with `EINVAL`).
pub(crate) const UMOUNT_KNOWN_MASK: u64 = MNT_FORCE | MNT_DETACH | MNT_EXPIRE | UMOUNT_NOFOLLOW;

/// A location in a namespace's visible tree: a mount plus a path
/// below that mount's visible root (no leading slash; empty means
/// the mount root itself).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathInNs {
    /// The mount the location is on.
    pub mount: MountId,
    /// Path below the mount's visible root.
    pub below_root: Vec<u8>,
}

/// Who is making a request, in facts the consumer supplies from
/// its process model. The model interprets; it does not look up
/// credentials or working directories itself.
#[derive(Clone, Debug)]
pub struct CallerContext {
    /// The calling task.
    pub task: TaskKey,
    /// The caller's mount namespace.
    pub mount_ns: NsId,
    /// The caller's root directory.
    pub root: PathInNs,
    /// The caller's working directory.
    pub cwd: PathInNs,
    /// Whether the caller holds `CAP_SYS_ADMIN` in the user
    /// namespace that owns `mount_ns`. `mount(2)` and `umount2(2)`
    /// fail with `EPERM` without it. Which credentials confer the
    /// capability is consumer policy, evaluated before admission.
    pub cap_sys_admin_in_owner: bool,
}

/// A bind request, from `mount(2)` with `MS_BIND` in *mountflags*.
/// The `filesystemtype` and `data` arguments are ignored by Linux
/// for a bind, so they are not carried here.
#[derive(Clone, Debug)]
pub struct BindRequest {
    /// The *source* argument, as the guest spelled it.
    pub source: Vec<u8>,
    /// The *target* argument, as the guest spelled it.
    pub target: Vec<u8>,
    /// The full *mountflags* argument, as the guest passed it.
    pub flags: u64,
}

/// An unmount request, from `umount2(2)` (or `umount(2)`, whose
/// flags are zero).
#[derive(Clone, Debug)]
pub struct UmountRequest {
    /// The *target* argument, as the guest spelled it.
    pub target: Vec<u8>,
    /// The *flags* argument (`MNT_*`, `UMOUNT_NOFOLLOW`).
    pub flags: u64,
}

/// A `mount(2)` call with its five arguments as the guest passed
/// them. The model classifies it the way the kernel's `path_mount`
/// does (see [`MountRequest::kind`]): bind-remount, remount, bind
/// (recursive with `MS_REC`), propagation change, move, or a new
/// filesystem. `None` stands for a NULL pointer argument.
#[derive(Clone, Debug)]
pub struct MountRequest {
    /// The *source* argument (a path for bind and move, a device or
    /// label string for a new filesystem, ignored otherwise).
    pub source: Option<Vec<u8>>,
    /// The *target* argument.
    pub target: Vec<u8>,
    /// The *filesystemtype* argument (used only for a new
    /// filesystem).
    pub fs_type: Option<Vec<u8>>,
    /// The full *mountflags* argument.
    pub flags: u64,
    /// The *data* argument, as bytes up to (not including) its NUL.
    pub data: Option<Vec<u8>>,
}

/// What a `mount(2)` call is, decided from its flags in the
/// kernel's order (`fs/namespace.c` `path_mount`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MountKind {
    /// Flag bits 31 and up (`MS_NOUSER`, sign-extended): `EINVAL`
    /// after the target lookup.
    InvalidFlags,
    /// `MS_REMOUNT|MS_BIND`: change per-mount flags only.
    BindRemount,
    /// `MS_REMOUNT`: reconfigure the superblock and set per-mount
    /// flags.
    Remount,
    /// `MS_BIND`, recursive with `MS_REC`.
    Bind {
        /// Whether `MS_REC` was given.
        recursive: bool,
    },
    /// `MS_SHARED`, `MS_PRIVATE`, `MS_SLAVE` or `MS_UNBINDABLE`,
    /// optionally with `MS_REC`.
    Propagation,
    /// `MS_MOVE`.
    Move,
    /// Anything else: create a filesystem instance and mount it.
    NewFilesystem,
}

impl MountRequest {
    /// The flags after the kernel discards the old magic
    /// (`MS_MGC_VAL`): with the magic present every bit from 16 up
    /// is cleared.
    pub fn effective_flags(&self) -> u64 {
        if self.flags & MS_MGC_MSK == MS_MGC_VAL {
            self.flags & !MS_MGC_MSK & 0xFFFF
        } else {
            self.flags
        }
    }

    /// Classify the call in `path_mount`'s order.
    pub fn kind(&self) -> MountKind {
        let flags = self.effective_flags();
        if flags & !0x7FFF_FFFF != 0 {
            MountKind::InvalidFlags
        } else if flags & (MS_REMOUNT | MS_BIND) == (MS_REMOUNT | MS_BIND) {
            MountKind::BindRemount
        } else if flags & MS_REMOUNT != 0 {
            MountKind::Remount
        } else if flags & MS_BIND != 0 {
            MountKind::Bind {
                recursive: flags & MS_REC != 0,
            }
        } else if flags & (MS_SHARED | MS_PRIVATE | MS_SLAVE | MS_UNBINDABLE) != 0 {
            MountKind::Propagation
        } else if flags & MS_MOVE != 0 {
            MountKind::Move
        } else {
            MountKind::NewFilesystem
        }
    }
}

/// A `pivot_root(2)` call.
#[derive(Clone, Debug)]
pub struct PivotRootRequest {
    /// The *new_root* argument.
    pub new_root: Vec<u8>,
    /// The *put_old* argument.
    pub put_old: Vec<u8>,
}

/// How a new mount namespace is being created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NsVia {
    /// `unshare(2)`: the caller moves into the new namespace (the
    /// model records the move at commit).
    Unshare,
    /// `clone(2)`/`clone3(2)`: a child starts in the new namespace;
    /// the consumer registers the child with
    /// [`crate::Model::register_task`] once it knows its key.
    Clone,
}

/// A namespace-creating call (`unshare(2)`, or `clone(2)`/
/// `clone3(2)` with namespace flags). The model acts on
/// `CLONE_NEWNS` (a copy of the caller's mount table) and records
/// `CLONE_NEWUSER` as a new user-namespace node owning the new
/// mount namespace; it ignores the other flag bits.
#[derive(Clone, Debug)]
pub struct NewNsRequest {
    /// The call's `CLONE_*` flags.
    pub flags: u64,
    /// The caller's current user namespace (a model node). The new
    /// mount namespace is owned by it, or by the new user
    /// namespace when `CLONE_NEWUSER` is also given; when that
    /// owner differs from the old mount namespace's owner, the
    /// copies are made less privileged as Linux does (shared
    /// mounts become slaves, flags and mounts are locked).
    pub caller_user_ns: NsId,
    /// Unshare or clone.
    pub via: NsVia,
}

/// One guest call the model can admit. Operations added in later
/// versions arrive as new variants; a consumer refuses any other
/// mount-family call itself until then.
#[derive(Clone, Debug)]
pub enum Request {
    /// A bind mount (`mount(2)` with `MS_BIND`). Equivalent to
    /// [`Request::Mount`] with the same flags and arguments; kept
    /// for consumers that classify binds themselves.
    Bind(BindRequest),
    /// An unmount (`umount2(2)`).
    Umount(UmountRequest),
    /// Any `mount(2)` call; the model classifies it
    /// ([`MountRequest::kind`]).
    Mount(MountRequest),
    /// A `pivot_root(2)` call.
    PivotRoot(PivotRootRequest),
    /// A namespace-creating call (`unshare(2)`, `clone(2)`).
    NewNs(NewNsRequest),
}

/// The role of one path operand of a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperandRole {
    /// The source of a bind or move.
    Source,
    /// The target of a mount, remount, propagation change or
    /// unmount.
    Target,
    /// `pivot_root`'s *new_root*.
    NewRoot,
    /// `pivot_root`'s *put_old*.
    PutOld,
}

/// One path operand the consumer must identify before admission
/// (with [`crate::Performer::identify`] and `follow`), in the
/// order [`Request::operands`] lists them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Operand<'r> {
    /// What the operand is.
    pub role: OperandRole,
    /// The path as the guest spelled it.
    pub path: &'r [u8],
    /// Whether identification follows a final symlink.
    pub follow: crate::injected::Follow,
}

impl Request {
    /// The path operands to identify, in the order
    /// [`crate::Model::admit`] and [`crate::Model::admit_lookups`]
    /// expect their facts. A consumer identifies every listed
    /// operand (passing a failed lookup to `admit_lookups` as
    /// `Err(errno)`); the model applies Linux's order among lookup
    /// errors and its own checks.
    pub fn operands(&self) -> Vec<Operand<'_>> {
        fn op(role: OperandRole, path: &[u8]) -> Operand<'_> {
            Operand {
                role,
                path,
                follow: crate::injected::Follow::FollowFinal,
            }
        }
        match self {
            Request::Bind(req) => alloc::vec![
                op(OperandRole::Source, &req.source),
                op(OperandRole::Target, &req.target),
            ],
            Request::Umount(req) => alloc::vec![op(OperandRole::Target, &req.target)],
            Request::Mount(req) => match req.kind() {
                MountKind::Bind { .. } | MountKind::Move => alloc::vec![
                    op(
                        OperandRole::Source,
                        req.source.as_deref().unwrap_or_default()
                    ),
                    op(OperandRole::Target, &req.target),
                ],
                _ => alloc::vec![op(OperandRole::Target, &req.target)],
            },
            Request::PivotRoot(req) => alloc::vec![
                op(OperandRole::NewRoot, &req.new_root),
                op(OperandRole::PutOld, &req.put_old),
            ],
            Request::NewNs(_) => Vec::new(),
        }
    }
}

/// What [`crate::Performer::identify`] reports about one operand:
/// the object a path resolved to, in terms of the mount that
/// contains it. The model correlates the kernel mount ID with its
/// own records; an ID the model has never seen means the facts and
/// the model disagree (a [`Divergence`]), never a guest error.
#[derive(Clone, Debug)]
pub struct IdentifiedPath {
    /// Unique (kernel) ID of the mount the path resolved on. For a
    /// path that ends at a mount point this is the topmost mount
    /// there, as `statx` reports it.
    pub kernel_mount_id: u64,
    /// Path of the object below that mount's visible root, without
    /// a leading slash; empty when the object is the mount root.
    pub below_mount_root: Vec<u8>,
    /// File type of the object.
    pub file_type: FileType,
    /// Whether the object is the root of its mount (the
    /// `STATX_ATTR_MOUNT_ROOT` attribute).
    pub is_mount_root: bool,
    /// Whether the final path component as spelled is a symlink.
    /// With [`crate::Follow::FollowFinal`] the remaining fields
    /// describe the link's target; this flag records that a
    /// no-follow form of the same call would have seen the link.
    pub final_is_symlink: bool,
}

/// One mount as the performer read it back after a performed call
/// (`statmount(2)` fields). *mount_point* is absolute from the
/// root of the mount namespace the mount belongs to — not from
/// the caller's (possibly narrower) root — so a performer whose
/// performing context is rooted below the namespace root converts
/// before reporting (its observation helper is not the guest's
/// chrooted thread).
#[derive(Clone, Debug)]
pub struct ObservedMount {
    /// Unique (kernel) mount ID of the new mount.
    pub kernel_mount_id: u64,
    /// Unique (kernel) mount ID of its parent mount.
    pub parent_kernel_mount_id: u64,
    /// Root of the mount within its filesystem. This is a deferred
    /// fact: only the call itself resolves it (a source path
    /// through a symlink can land anywhere on the source mount),
    /// and the model's prediction is a function of it.
    pub root: Vec<u8>,
    /// Mount point, absolute from the mount namespace's root.
    pub mount_point: Vec<u8>,
}

/// One mount as one `listmount(2)` + `statmount(2)` pass over a
/// mount namespace reports it. Identifiers are the kernel's: unique
/// mount IDs (never reused), and peer-group numbers (which the
/// kernel does reuse, so the model correlates them only within one
/// table). The model compares these rows with its own table through
/// identifier mappings; superblock options and capacities are host
/// facts and are never compared.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KernelMount {
    /// Unique mount ID (`statmount` `mnt_id`).
    pub mount_id: u64,
    /// Unique ID of the parent mount (`mnt_parent_id`); equal to
    /// `mount_id` for the absolute root of a namespace, and the ID
    /// of a mount not in the table when the listing starts below
    /// the namespace root.
    pub parent_id: u64,
    /// Mount point, absolute from the namespace root (or from the
    /// fixed root the consumer lists from, consistently for seeding
    /// and every observation).
    pub mount_point: Vec<u8>,
    /// Root of the mount within its filesystem (`mnt_root`).
    pub root: Vec<u8>,
    /// Filesystem type (`fs_type`).
    pub fs_type: Vec<u8>,
    /// Mount source (`sb_source`); a host fact, never compared.
    pub source: Vec<u8>,
    /// Superblock equality label (for example the packed
    /// `sb_dev_major`/`sb_dev_minor`): mounts on one filesystem
    /// instance carry the same label.
    pub superblock: u64,
    /// Per-mount attributes (`mnt_attr`, `MOUNT_ATTR_*` bits).
    pub attributes: u64,
    /// Peer group the mount belongs to (`mnt_peer_group`), 0 when
    /// it is not shared.
    pub peer_group: u64,
    /// Peer group it receives propagation from (`mnt_master`), 0
    /// when it is not a slave.
    pub master: u64,
    /// Whether it is unbindable (`MS_UNBINDABLE` in
    /// `mnt_propagation`).
    pub unbindable: bool,
}

/// What [`crate::Performer::perform`] reports: the kernel's return
/// value and, on success, the affected mounts read back by unique
/// ID. A failure carries no effect (a failed `mount(2)` or
/// `umount2(2)` changes nothing).
#[derive(Clone, Debug)]
pub enum Observed {
    /// The call failed with this errno.
    Failed(Errno),
    /// A bind succeeded; these mounts were created (the primary
    /// mount plus any propagation copies).
    Bind {
        /// Every mount the call created.
        created: Vec<ObservedMount>,
    },
    /// An unmount succeeded; these kernel mount IDs are gone (or,
    /// with `MNT_DETACH`, detached).
    Umount {
        /// Kernel mount IDs removed by the call, including
        /// propagation counterparts and, for a detach, subtrees.
        removed_kernel_ids: Vec<u64>,
    },
    /// The uniform observation, valid for every request: the call's
    /// return value and the whole mount table read back after it
    /// (`listmount(2)` + `statmount(2)`). For a namespace-creating
    /// request the table is the *new* namespace's (its mounts carry
    /// the new kernel IDs the model binds to its copies); for every
    /// other request it is the caller's namespace. A failed call may
    /// pass an empty table (nothing to compare) or the unchanged one.
    Table {
        /// `Ok(return value)` or `Err(errno)`.
        result: Result<i64, Errno>,
        /// The mount table after the call.
        mounts: Vec<KernelMount>,
    },
}

/// Which tasks an [`FsRetarget`] applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetargetScope {
    /// Only this task (the caller of `unshare(2)`), if its
    /// reference equals `from`.
    Task(TaskKey),
    /// The child a `clone(2)` with `CLONE_NEWNS` creates (its key is
    /// the consumer's), if its inherited reference equals `from`.
    NewChild,
    /// Every task whose reference equals `from` (`pivot_root(2)`
    /// moves the root and working directory of every task that had
    /// the old root there).
    AllTasks,
}

/// A rewrite of task filesystem references (root directory and
/// working directory) implied by a committed transition. The model
/// does not track every task's root and working directory (the
/// consumer does, as [`CallerContext`] values); it tells the
/// consumer which references moved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FsRetarget {
    /// Whose references move.
    pub scope: RetargetScope,
    /// The old location.
    pub from: PathInNs,
    /// The new location.
    pub to: PathInNs,
    /// Whether root directories equal to `from` move.
    pub roots: bool,
    /// Whether working directories equal to `from` move.
    pub cwds: bool,
}

/// Why a request was refused. Linux-rule variants carry Linux's
/// errno in [`Refusal::errno`]; [`RefuseReason::Unsupported`] is a
/// refusal by name of a request Linux would accept, always with
/// `EPERM`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RefuseReason {
    /// A path operand's lookup failed; the errno is the lookup's,
    /// returned in Linux's order among the call's checks.
    PathLookup,
    /// The operand is on a mount outside the caller's mount
    /// namespace (`EINVAL`).
    NotInNamespace,
    /// The mount is locked to its parent by a more privileged
    /// namespace (`MNT_LOCKED`): it cannot be unmounted or moved on
    /// its own (`EINVAL`).
    LockedMount,
    /// A remount would clear a per-mount flag a more privileged
    /// namespace locked (`MNT_LOCK_*`, `EPERM`).
    LockedFlags,
    /// A non-recursive bind of a location with locked submounts
    /// would reveal what they cover (`EINVAL`).
    LockedChildren,
    /// The caller lacks `CAP_SYS_ADMIN` over the superblock's user
    /// namespace (`EPERM`; plain remount).
    SuperblockNotCapable,
    /// No filesystem type given for a new mount (`EINVAL`).
    MissingFsType,
    /// No filesystem type answers to the name whatever the kernel
    /// registers: a dotted name on a type without subtypes
    /// (`get_fs_type`, `ENODEV`).
    UnknownFsType,
    /// Mount data the filesystem rejects (`EINVAL`).
    BadMountData,
    /// A new proc or sysfs instance would reveal more than the
    /// caller's namespace already shows (`EPERM`).
    TooRevealing,
    /// An operand that must be a directory is not (`ENOTDIR`).
    NotDirectory,
    /// A shared mount where the operation forbids one (`EINVAL`:
    /// moving from a shared parent; `pivot_root` with shared
    /// propagation).
    SharedPropagation,
    /// Moving a tree with an unbindable mount under a shared
    /// mount (`EINVAL`).
    UnbindableInTree,
    /// Moving a mount into its own subtree (`ELOOP`).
    MountLoop,
    /// `pivot_root` onto the current root (`EBUSY`).
    PivotBusy,
    /// `pivot_root` operands in the wrong relationship (`EINVAL`:
    /// not a mount point, not attached, or *put_old* not under
    /// *new_root*, or *new_root* not under the current root).
    PivotInvalid,
    /// `unshare(CLONE_NEWUSER)` by a chrooted caller (`EPERM`).
    Chrooted,
    /// Unknown or contradictory flag bits (`EINVAL`).
    InvalidFlags,
    /// The caller lacks `CAP_SYS_ADMIN` in the owning user
    /// namespace (`EPERM`; `mount(2)`/`umount2(2)` ERRORS).
    NotCapable,
    /// Bind source and target types disagree on directory-ness
    /// (`ENOTDIR`).
    TypeMismatch,
    /// The bind source is on an unbindable mount (`EINVAL`).
    UnbindableSource,
    /// The unmount target is not a mount point (`EINVAL`).
    NotMountPoint,
    /// `UMOUNT_NOFOLLOW` and the final component is a symlink, so
    /// the target is the link itself, not a mount point
    /// (`EINVAL`).
    NoFollowFinalSymlink,
    /// The unmount target is the root mount of its namespace
    /// (`EINVAL`).
    NamespaceRoot,
    /// Linux would accept this request; the model does not cover
    /// it. The string names what is unmodeled, for the consumer's
    /// refusal report.
    Unsupported(&'static str),
}

impl RefuseReason {
    /// Whether this is a refusal by name of an otherwise valid
    /// request (as opposed to Linux's own error).
    pub fn is_unsupported(self) -> bool {
        matches!(self, RefuseReason::Unsupported(_))
    }

    /// A short stable name for consumer refusal reports.
    pub fn name(self) -> &'static str {
        match self {
            RefuseReason::InvalidFlags => "invalid-flags",
            RefuseReason::NotCapable => "not-capable",
            RefuseReason::TypeMismatch => "type-mismatch",
            RefuseReason::UnbindableSource => "unbindable-source",
            RefuseReason::NotMountPoint => "not-mount-point",
            RefuseReason::NoFollowFinalSymlink => "nofollow-final-symlink",
            RefuseReason::NamespaceRoot => "namespace-root",
            RefuseReason::PathLookup => "path-lookup",
            RefuseReason::NotInNamespace => "not-in-namespace",
            RefuseReason::LockedMount => "locked-mount",
            RefuseReason::LockedFlags => "locked-flags",
            RefuseReason::LockedChildren => "locked-children",
            RefuseReason::SuperblockNotCapable => "superblock-not-capable",
            RefuseReason::MissingFsType => "missing-fs-type",
            RefuseReason::UnknownFsType => "unknown-fs-type",
            RefuseReason::BadMountData => "bad-mount-data",
            RefuseReason::TooRevealing => "too-revealing",
            RefuseReason::NotDirectory => "not-directory",
            RefuseReason::SharedPropagation => "shared-propagation",
            RefuseReason::UnbindableInTree => "unbindable-in-tree",
            RefuseReason::MountLoop => "mount-loop",
            RefuseReason::PivotBusy => "pivot-busy",
            RefuseReason::PivotInvalid => "pivot-invalid",
            RefuseReason::Chrooted => "chrooted",
            RefuseReason::Unsupported(what) => what,
        }
    }
}

/// A refused request: the errno the guest receives and the reason.
/// No host operation is performed for a refusal.
#[derive(Clone, Copy, Debug)]
pub struct Refusal {
    /// The errno returned to the guest.
    pub errno: Errno,
    /// Why the request was refused.
    pub reason: RefuseReason,
}

/// The performer's facts or observed effect disagree with the
/// model. This is never a guest-visible outcome: the consumer must
/// stop the affected run rather than pass an unmodeled result to
/// the guest. The model is left unchanged.
#[derive(Clone, Debug)]
pub struct Divergence {
    /// Human-readable detail naming the disagreement.
    pub detail: String,
    /// For a new mount namespace's table (`unshare(2)`, `clone(2)` with
    /// `CLONE_NEWNS`) that lacks copies the model predicted, and has no
    /// other disagreement with it: the mounts of the copied namespace
    /// whose copies are missing, each the top of a subtree none of whose
    /// copies is listed, while every listed row binds to a predicted
    /// copy. Linux copies the whole table (`copy_mnt_ns`), so such a
    /// mount was detached before the copy, or its copy right after it
    /// (a removed mount point detaches its mounts in every namespace,
    /// `__detach_mounts`), by no call of the consumer's guests. Whether
    /// to apply that detach to the copied namespace
    /// ([`Model::detach_vanished_during_call`]) and commit again is the
    /// consumer's decision. Empty for every other divergence.
    pub uncopied: Vec<MountId>,
}

impl Divergence {
    /// A divergence named by `detail` alone.
    pub fn new(detail: String) -> Self {
        Divergence {
            detail,
            uncopied: Vec::new(),
        }
    }
}

impl core::fmt::Display for Divergence {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "divergence: {}", self.detail)
    }
}

/// The result of a successful commit: what the guest call returns
/// and which model mounts the transition created or removed.
#[derive(Clone, Debug)]
pub struct Committed {
    /// The guest call's result. `Err(EBUSY)` for an unmount the
    /// kernel found busy — an outcome only the kernel can know,
    /// predicted as acceptable, with the model unchanged.
    pub guest: Result<(), Errno>,
    /// Mounts created, primary first.
    pub created: Vec<MountId>,
    /// Mounts removed from visibility (deleted, or detached under
    /// `MNT_DETACH`, whose records stay for descriptor lookups).
    pub removed: Vec<MountId>,
    /// Existing mounts whose flags, propagation, parent or mount
    /// point the transition changed.
    pub changed: Vec<MountId>,
    /// The mount namespace a namespace-creating request created.
    pub new_mount_ns: Option<NsId>,
    /// The user namespace node created for `CLONE_NEWUSER`.
    pub new_user_ns: Option<NsId>,
    /// Root and working-directory rewrites the consumer applies to
    /// its tasks (`unshare(2)` moves the caller's to the copies;
    /// `pivot_root(2)` moves every task's that were at the old
    /// root).
    pub retargets: Vec<FsRetarget>,
    /// The superblocks the transition created: a new filesystem's, where
    /// the kernel reused no existing superblock (a keyed type's,
    /// `get_tree_keyed`). A created mount whose superblock is not here
    /// shows an existing one: a bind's or a copy's source, or the keyed
    /// superblock the kernel reused.
    pub new_superblocks: Vec<SbId>,
}

impl Committed {
    pub(crate) fn simple(
        guest: Result<(), Errno>,
        created: Vec<MountId>,
        removed: Vec<MountId>,
    ) -> Self {
        Committed {
            guest,
            created,
            removed,
            changed: Vec::new(),
            new_mount_ns: None,
            new_user_ns: None,
            retargets: Vec::new(),
            new_superblocks: Vec::new(),
        }
    }
}

/// An admission decision.
pub enum Decision<'m> {
    /// Perform the request (at most one host operation), then
    /// commit the observed effect through the pending transition.
    Admit(Pending<'m>),
    /// Do not perform anything; return the refusal's errno.
    Refuse(Refusal),
}

/// The planned effect of an admitted request. Internal: consumers
/// only hold the [`Pending`] handle.
pub(crate) enum Plan {
    Bind(crate::bind::BindPlan),
    Umount(crate::umount::UmountPlan),
    /// A transition committed through the uniform table engine.
    Table(alloc::boxed::Box<crate::transition::TablePlan>),
}

/// An admitted, uncommitted transition. It borrows the model
/// mutably, so no second transition can start until this one is
/// committed or dropped — one transition at a time per model is a
/// compile-time property, not a runtime check. Dropping a
/// `Pending` without committing aborts the transition; the model
/// was never changed.
pub struct Pending<'m> {
    pub(crate) model: &'m mut Model,
    pub(crate) plan: Plan,
}

impl Pending<'_> {
    /// Check `observed` against the prediction and, iff it
    /// matches, apply it. `ids` and `clock` are consulted only
    /// after the check passes, so a divergence consumes neither.
    pub fn commit(
        self,
        observed: Observed,
        ids: &mut dyn IdSource,
        clock: &mut dyn Clock,
    ) -> Result<Committed, Divergence> {
        match (self.plan, observed) {
            (Plan::Bind(plan), observed @ Observed::Table { .. }) => {
                let plan = crate::transition::TablePlan::from_bind(self.model, plan);
                crate::transition::commit_table(self.model, plan, observed, ids, clock)
            }
            (Plan::Umount(plan), observed @ Observed::Table { .. }) => {
                let ns = self.model.mounts[&plan.victims[0]].ns;
                let plan = crate::transition::TablePlan::from_umount(plan, ns);
                crate::transition::commit_table(self.model, plan, observed, ids, clock)
            }
            (Plan::Bind(plan), observed) => {
                crate::bind::commit_bind(self.model, plan, observed, ids, clock)
            }
            (Plan::Umount(plan), observed) => {
                crate::umount::commit_umount(self.model, plan, observed)
            }
            (Plan::Table(plan), observed) => {
                crate::transition::commit_table(self.model, *plan, observed, ids, clock)
            }
        }
    }

    /// The mount data the performer passes instead of the guest's,
    /// when the model creates a filesystem and computed an
    /// effective option set (for example an omitted tmpfs `size=`
    /// made explicit from [`crate::Presentation::memory_size`]).
    /// `None`: perform the guest's call byte for byte.
    pub fn effective_data(&self) -> Option<&[u8]> {
        match &self.plan {
            Plan::Table(plan) => plan.effective_data(),
            _ => None,
        }
    }

    /// Abort the transition explicitly (equivalent to dropping).
    pub fn abort(self) {}
}
