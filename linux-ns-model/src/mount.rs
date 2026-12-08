/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Mount-table records: one [`Mount`] per mount, one [`Superblock`]
//! per filesystem instance. A bind creates mounts that share the
//! source's superblock, so device numbers follow the superblock
//! and mount IDs follow the mount (as `st_dev` and the `statx`
//! mount ID do on Linux).

use alloc::vec::Vec;

use crate::injected::FsFacts;
use crate::types::MountId;
use crate::types::NsId;
use crate::types::SbId;
use crate::types::Timespec;

/// How mounts under this mount propagate, per
/// `mount_namespaces(7)` "Mount propagation" and the kernel's
/// `sharedsubtree.rst`. Group numbers are model identities drawn
/// from [`crate::IdKind::PeerGroup`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Propagation {
    /// Mount and unmount events under this mount stay under it.
    Private,
    /// Events propagate neither way, and this mount cannot be the
    /// source of a bind (`EINVAL`, verified against the kernel).
    Unbindable,
    /// This mount is a member of the named peer group: events
    /// under any member appear under every member and under every
    /// slave of the group.
    Shared(u64),
    /// This mount receives events from the named peer group (its
    /// master) but propagates none back. `None` is a slave whose
    /// master group has no remaining member identity to name.
    Slave(Option<u64>),
    /// Both: member of `peer`, and a slave of `master`.
    SharedSlave {
        /// The peer group this mount belongs to.
        peer: u64,
        /// The peer group this mount receives from.
        master: Option<u64>,
    },
}

impl Propagation {
    /// The peer group this mount belongs to, if any.
    pub fn peer_group(self) -> Option<u64> {
        match self {
            Propagation::Shared(g) | Propagation::SharedSlave { peer: g, .. } => Some(g),
            _ => None,
        }
    }

    /// The peer group this mount receives events from, if any.
    pub fn master(self) -> Option<u64> {
        match self {
            Propagation::Slave(m) | Propagation::SharedSlave { master: m, .. } => m,
            _ => None,
        }
    }
}

/// One filesystem instance. Created when a namespace is seeded or
/// when the model admits a filesystem-creating mount; bind mounts
/// reference the source mount's superblock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Superblock {
    /// Model identity.
    pub id: SbId,
    /// Shown device major (from the seeded facts).
    pub dev_major: u32,
    /// Shown device minor, drawn from [`crate::IdKind::DeviceMinor`].
    pub dev_minor: u32,
    /// Shown `statfs` `f_fsid`, drawn from
    /// [`crate::IdKind::FilesystemId`].
    pub fsid: u64,
    /// The identity facts (type, source, super options, magic), as
    /// presented.
    pub facts: FsFacts,
    /// The user namespace owning the superblock (`s_user_ns`), when
    /// it is a model node; `None` for a superblock owned outside the
    /// model's tree (more privileged than any modeled namespace).
    /// Reconfiguring it (plain remount) needs `CAP_SYS_ADMIN` there.
    pub owner_user_ns: Option<NsId>,
    /// The filesystem type the kernel reports for it, when known
    /// (seeded from a kernel table, or created by the model);
    /// observed tables are compared against it, never against the
    /// presented type.
    pub kernel_fs_type: Option<Vec<u8>>,
    /// For a filesystem the model created: the guest's requested
    /// mount data and the effective data passed to the kernel.
    pub created_with: Option<CreatedWith>,
}

/// The options a model-created filesystem was mounted with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreatedWith {
    /// The guest's *data* argument.
    pub requested: Option<Vec<u8>>,
    /// The data passed to the kernel (the requested data with
    /// machine-derived defaults made explicit), when it differs.
    pub effective: Option<Vec<u8>>,
}

/// Locks a more privileged mount namespace placed on a mount
/// (Linux's `MNT_LOCK_*` flags and `MNT_LOCKED`), set when mounts
/// are copied into a namespace owned by a less privileged user
/// namespace (`mount_namespaces(7)`, "Restrictions on mount
/// namespaces").
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MountLocks {
    /// `MNT_LOCK_READONLY`: a remount may not clear `ro`.
    pub readonly: bool,
    /// `MNT_LOCK_NODEV`.
    pub nodev: bool,
    /// `MNT_LOCK_NOSUID`.
    pub nosuid: bool,
    /// `MNT_LOCK_NOEXEC`.
    pub noexec: bool,
    /// `MNT_LOCK_ATIME`: a remount may not change the atime mode.
    pub atime: bool,
    /// `MNT_LOCKED`: the mount is locked to its parent; it cannot be
    /// unmounted or moved on its own (`EINVAL`), only with its
    /// parent.
    pub to_parent: bool,
}

/// Whether a mount is attached in its namespace or lazily detached
/// (`umount2(2)` with `MNT_DETACH`): a detached mount vanishes from
/// path lookup and from `mountinfo`, but descriptors opened in it
/// beforehand still reach it, so its record stays.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MountState {
    /// Attached and visible in its namespace.
    Visible,
    /// Lazily detached; reachable only through open descriptors.
    Detached,
}

/// One mount in one mount namespace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mount {
    /// Model identity (shown in `mountinfo` field 1).
    pub id: MountId,
    /// The kernel's unique mount ID for this mount, as reported by
    /// the performer. Facts and observations correlate through it;
    /// it is never shown to the guest. `None` while the model has
    /// created the mount without an observation that names it (a
    /// copy made in a namespace whose table was not read back); the
    /// next table of that namespace binds it
    /// ([`crate::Model::sync_table`]).
    pub kernel_id: Option<u64>,
    /// The mount namespace this mount belongs to.
    pub ns: NsId,
    /// Parent mount (shown in `mountinfo` field 2). The root mount
    /// of a namespace is its own parent, as Linux reports it.
    pub parent: MountId,
    /// Path of the mount point below the parent mount's visible
    /// root, without a leading slash; empty when this mount is
    /// stacked on the parent's root (or is the namespace root).
    pub mountpoint_in_parent: Vec<u8>,
    /// Root of this mount within its filesystem (`mountinfo`
    /// field 4), an absolute in-filesystem path, as presented.
    pub root: Vec<u8>,
    /// The same root as the kernel reports it (differs from `root`
    /// where the consumer presents a filesystem's paths
    /// differently, for example an image root shown as `/`).
    pub kernel_root: Vec<u8>,
    /// The filesystem instance this mount belongs to.
    pub sb: SbId,
    /// The mount's own device name (`mnt_devname`, `mountinfo`'s
    /// mount source) where it differs from its superblock's presented
    /// source: a new mount of a keyed filesystem type (sysfs, mqueue,
    /// cgroup2) that the kernel gave an existing superblock is shown
    /// with the source its own call passed (`do_new_mount` sets
    /// `fc->source`, which becomes `mnt_devname`), not the source of
    /// whichever mount made the superblock. Copies keep their
    /// original's (`clone_mnt`). `None`: the superblock's.
    pub source: Option<Vec<u8>>,
    /// Per-mount options, verbatim (`mountinfo` field 6). A bind
    /// inherits the source mount's string: the kernel ignores
    /// option flags given when a bind is created. Rendered from
    /// `attrs` whenever a transition changes them.
    pub mount_options: Vec<u8>,
    /// Per-mount flags in `MOUNT_ATTR_*` encoding.
    pub attrs: u64,
    /// Locks from a more privileged namespace.
    pub locks: MountLocks,
    /// Propagation of events under this mount.
    pub propagation: Propagation,
    /// Attached or detached.
    pub state: MountState,
    /// When this mount point was created, by the consumer's clock.
    pub created: Timespec,
    /// Creation sequence within the model; rendering order follows
    /// it (a parent always precedes its children, as it was
    /// created first).
    pub seq: u64,
}

/// The `statfs` `f_flags` bits implied by option tokens. Linux
/// derives them from the mount and superblock flags; the model
/// keeps options verbatim and reads the flags back out of the
/// tokens (`statfs(2)` `f_flags`: `ST_RDONLY` etc.).
pub(crate) fn statfs_flags(mount_options: &[u8], super_options: &[u8]) -> u64 {
    let mut flags = 0u64;
    for token in mount_options
        .split(|b| *b == b',')
        .chain(super_options.split(|b| *b == b','))
    {
        flags |= match token {
            b"ro" => 1,            // ST_RDONLY
            b"nosuid" => 2,        // ST_NOSUID
            b"nodev" => 4,         // ST_NODEV
            b"noexec" => 8,        // ST_NOEXEC
            b"sync" => 16,         // ST_SYNCHRONOUS
            b"mand" => 64,         // ST_MANDLOCK
            b"noatime" => 1024,    // ST_NOATIME
            b"nodiratime" => 2048, // ST_NODIRATIME
            b"relatime" => 4096,   // ST_RELATIME
            _ => 0,
        };
    }
    flags
}
