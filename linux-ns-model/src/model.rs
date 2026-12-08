/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The model state: the namespace tree, the mount table of each
//! mount namespace, superblocks, and task membership, plus the
//! admission entry point. Semantics of individual operations live
//! in the `bind` and `umount` modules; rendering in `render`.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::Errno;
use crate::injected::FsFacts;
use crate::injected::IdSource;
use crate::injected::Presentation;
use crate::injected::StatfsView;
use crate::mount::Mount;
use crate::mount::MountLocks;
use crate::mount::MountState;
use crate::mount::Propagation;
use crate::mount::Superblock;
use crate::mount::statfs_flags;
use crate::request::CallerContext;
use crate::request::Decision;
use crate::request::Divergence;
use crate::request::IdentifiedPath;
use crate::request::KernelMount;
use crate::request::PathInNs;
use crate::request::Pending;
use crate::request::Request;
use crate::types::IdKind;
use crate::types::MountId;
use crate::types::NsId;
use crate::types::SbId;
use crate::types::TaskKey;
use crate::types::Timespec;

/// The kind of a namespace node. Mount namespaces carry a mount
/// table in this version; the other kinds exist as tree nodes so
/// ownership (a mount namespace is owned by a user namespace) and
/// later namespace operations have one home.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NsKind {
    /// A mount namespace.
    Mount,
    /// A user namespace.
    User,
    /// A PID namespace.
    Pid,
    /// A network namespace.
    Net,
    /// An IPC namespace.
    Ipc,
    /// A UTS namespace.
    Uts,
    /// A cgroup namespace.
    Cgroup,
    /// A time namespace.
    Time,
}

/// One node of the namespace tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Namespace {
    /// Model identity.
    pub id: NsId,
    /// Which kind of namespace.
    pub kind: NsKind,
    /// Parent namespace of the same kind, if any.
    pub parent: Option<NsId>,
    /// The user namespace that owns this namespace, if applicable.
    pub owner_user_ns: Option<NsId>,
    /// For a mount namespace, its root mount once seeded.
    pub root_mount: Option<MountId>,
    /// Whether the root mount is attached to a parent outside the
    /// model's table (a container's root sits on the namespace's
    /// hidden first mount); `pivot_root(2)` requires the caller's
    /// root to be attached (`EINVAL` otherwise). Seeded from a
    /// kernel table: true when the root row's parent is not in the
    /// table.
    pub root_attached: bool,
    /// The kernel ID of that hidden parent, when known.
    pub root_parent_kernel_id: Option<u64>,
}

/// One mount of a namespace being seeded. The consumer reads its
/// initial kernel mount table (for example from `listmount(2)`)
/// and restates it in these terms; from then on the model is the
/// authority. Peer-group numbers and the `superblock` field are
/// opaque equality labels: mounts seeded with the same label
/// share a peer group (or superblock), and the model replaces
/// labels with [`IdSource`] values, preserving equality.
#[derive(Clone, Debug)]
pub struct SeedMount {
    /// The kernel's unique mount ID for this mount.
    pub kernel_mount_id: u64,
    /// The kernel mount ID of the parent mount, or `None` for the
    /// namespace root (exactly one per namespace).
    pub parent_kernel_mount_id: Option<u64>,
    /// Mount point below the parent mount's visible root (see
    /// [`Mount::mountpoint_in_parent`]); empty for the root.
    pub mountpoint_in_parent: Vec<u8>,
    /// Root of the mount within its filesystem.
    pub root: Vec<u8>,
    /// Per-mount options, verbatim.
    pub mount_options: Vec<u8>,
    /// Propagation, with peer-group numbers as equality labels.
    pub propagation: Propagation,
    /// Superblock equality label; mounts sharing a label must
    /// carry equal `fs` facts.
    pub superblock: u64,
    /// Identity facts of the superblock.
    pub fs: FsFacts,
    /// Creation time to record for the mount point.
    pub created: Timespec,
    /// Locks a more privileged namespace placed on the mount.
    pub locks: MountLocks,
    /// The user namespace owning the superblock (`None`: owned
    /// outside the model's tree). Mounts sharing a superblock label
    /// must agree.
    pub sb_owner: Option<NsId>,
}

/// What the consumer supplies for one row of a kernel table being
/// seeded ([`Model::seed_from_kernel`]): presentation and policy
/// facts the kernel table does not carry.
#[derive(Clone, Debug)]
pub struct KernelSeed {
    /// Presented identity facts of the row's superblock (rows with
    /// the same `superblock` label must get equal facts).
    pub fs: FsFacts,
    /// The presented root (`mountinfo` field 4); `None` shows the
    /// kernel's root. Bind mounts made later from this mount are
    /// presented relative to it.
    pub root: Option<Vec<u8>>,
    /// Locks a more privileged namespace placed on the mount (the
    /// kernel table does not report them).
    pub locks: MountLocks,
    /// The user namespace owning the superblock (`None`: owned
    /// outside the model's tree).
    pub sb_owner: Option<NsId>,
    /// Creation time to record for the mount point.
    pub created: Timespec,
}

/// A defective seed (a consumer bug, never a guest outcome).
#[derive(Clone, Debug)]
pub struct SeedError {
    /// Human-readable detail.
    pub detail: String,
}

impl core::fmt::Display for SeedError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "seed error: {}", self.detail)
    }
}

fn seed_err(detail: String) -> SeedError {
    SeedError { detail }
}

/// The whole modeled state. Pure data: clone it, snapshot it,
/// compare renderings of it — only [`Model::admit`] transitions
/// and seeding mutate it.
#[derive(Clone, Debug, Default)]
pub struct Model {
    pub(crate) namespaces: BTreeMap<NsId, Namespace>,
    pub(crate) mounts: BTreeMap<MountId, Mount>,
    pub(crate) superblocks: BTreeMap<SbId, Superblock>,
    pub(crate) by_kernel: BTreeMap<u64, MountId>,
    pub(crate) members: BTreeMap<TaskKey, NsId>,
    pub(crate) next_sb: u64,
    pub(crate) next_seq: u64,
}

/// Whether a propagation receiver is a peer of the event's parent
/// mount or a slave of its peer group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReceiverKind {
    Peer,
    Slave,
}

/// Join an absolute visible path (`/` or `/a/b`) with a path below
/// it (`` or `c/d`, no leading slash).
pub(crate) fn join_path(base: &[u8], below: &[u8]) -> Vec<u8> {
    if below.is_empty() {
        return base.to_vec();
    }
    let mut out = Vec::with_capacity(base.len() + 1 + below.len());
    out.extend_from_slice(base);
    if base != b"/" {
        out.push(b'/');
    }
    out.extend_from_slice(below);
    out
}

/// The path of `child` below `parent` (both absolute visible
/// paths): `` when equal, the remainder without its leading slash
/// when `child` is below `parent`, `None` otherwise.
pub(crate) fn relative_below(parent: &[u8], child: &[u8]) -> Option<Vec<u8>> {
    if parent == child {
        return Some(Vec::new());
    }
    if parent == b"/" {
        return child.strip_prefix(b"/").map(<[u8]>::to_vec);
    }
    let rest = child.strip_prefix(parent)?;
    rest.strip_prefix(b"/").map(<[u8]>::to_vec)
}

/// Kernel-side facts kept alongside a seed row read from a kernel
/// table.
pub(crate) struct KernelExtra {
    pub(crate) kernel_root: Vec<u8>,
    pub(crate) kernel_fs_type: Vec<u8>,
    pub(crate) attrs: u64,
}

impl Model {
    /// An empty model, with no namespaces.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a namespace node. The ID is drawn from
    /// [`IdKind::Namespace`].
    pub fn add_namespace(
        &mut self,
        kind: NsKind,
        parent: Option<NsId>,
        owner_user_ns: Option<NsId>,
        ids: &mut dyn IdSource,
    ) -> NsId {
        let id = NsId(ids.next_id(IdKind::Namespace));
        self.namespaces.insert(
            id,
            Namespace {
                id,
                kind,
                parent,
                owner_user_ns,
                root_mount: None,
                root_attached: false,
                root_parent_kernel_id: None,
            },
        );
        id
    }

    /// Look up a namespace node.
    pub fn namespace(&self, id: NsId) -> Option<&Namespace> {
        self.namespaces.get(&id)
    }

    /// Look up a mount.
    pub fn mount(&self, id: MountId) -> Option<&Mount> {
        self.mounts.get(&id)
    }

    /// Look up a superblock.
    pub fn superblock(&self, id: SbId) -> Option<&Superblock> {
        self.superblocks.get(&id)
    }

    /// The model mount with this kernel (unique) mount ID, if the
    /// model has seen it.
    pub fn mount_by_kernel(&self, kernel_mount_id: u64) -> Option<MountId> {
        self.by_kernel.get(&kernel_mount_id).copied()
    }

    /// The presented mount ID for an object the kernel reports on
    /// the mount with this unique ID (`statx` `STATX_MNT_ID` /
    /// `STATX_MNT_ID_UNIQUE` presentation): the model mount's ID.
    /// `None` when the kernel ID is not (yet) bound; the consumer
    /// then reads the namespace's table into [`Model::sync_table`].
    pub fn mount_id_of(&self, kernel_mount_id: u64) -> Option<MountId> {
        self.mount_by_kernel(kernel_mount_id)
    }

    /// The root mount of a mount namespace, once seeded.
    pub fn namespace_root(&self, ns: NsId) -> Option<MountId> {
        self.namespaces.get(&ns).and_then(|n| n.root_mount)
    }

    /// All mounts of a namespace (visible and detached), in
    /// creation order.
    pub fn mounts_in(&self, ns: NsId) -> Vec<&Mount> {
        let mut out: Vec<&Mount> = self.mounts.values().filter(|m| m.ns == ns).collect();
        out.sort_by_key(|m| m.seq);
        out
    }

    /// Visible children of a mount, in creation order.
    pub fn children(&self, mount: MountId) -> Vec<MountId> {
        let mut out: Vec<MountId> = self
            .mounts
            .values()
            .filter(|m| m.parent == mount && m.id != mount && m.state == MountState::Visible)
            .map(|m| m.id)
            .collect();
        out.sort_by_key(|id| self.mounts[id].seq);
        out
    }

    /// Record which mount namespace a task belongs to.
    pub fn register_task(&mut self, task: TaskKey, mount_ns: NsId) {
        self.members.insert(task, mount_ns);
    }

    /// A fork: the child starts in the parent's mount namespace
    /// (membership is otherwise moved only by the caller itself,
    /// and kept across exec — consumers record those moves with
    /// [`Model::register_task`]).
    pub fn fork_task(&mut self, child: TaskKey, parent: TaskKey) {
        if let Some(ns) = self.members.get(&parent).copied() {
            self.members.insert(child, ns);
        }
    }

    /// Forget a task (it exited).
    pub fn forget_task(&mut self, task: TaskKey) {
        self.members.remove(&task);
    }

    /// The mount namespace a task belongs to, if recorded.
    pub fn task_mount_ns(&self, task: TaskKey) -> Option<NsId> {
        self.members.get(&task).copied()
    }

    /// Seed the mount table of a mount namespace from the
    /// consumer's initial reading of the kernel. The namespace
    /// must exist, be of kind [`NsKind::Mount`], and have no
    /// mounts yet. Exactly one entry has no parent: the root.
    pub fn seed_mounts(
        &mut self,
        ns: NsId,
        seeds: &[SeedMount],
        ids: &mut dyn IdSource,
    ) -> Result<(), SeedError> {
        self.seed_impl(ns, seeds, None, (false, None), ids)
    }

    /// Seed a mount namespace from one `listmount(2)`+`statmount(2)`
    /// reading of the kernel ([`KernelMount`] rows); `seed_of`
    /// supplies, per row, what the kernel does not report (presented
    /// filesystem facts and root, locks, superblock owner, creation
    /// time). The root is the one row whose parent is itself or not
    /// in the table; mount points must nest (each row's mount point
    /// at or below its parent's). Kernel peer-group numbers and
    /// superblock labels become equality labels. Per-mount options
    /// are rendered from `attributes` as the kernel renders them.
    pub fn seed_from_kernel(
        &mut self,
        ns: NsId,
        table: &[KernelMount],
        seed_of: &mut dyn FnMut(&KernelMount) -> KernelSeed,
        ids: &mut dyn IdSource,
    ) -> Result<(), SeedError> {
        let in_table = |id: u64| table.iter().any(|k| k.mount_id == id);
        let roots: Vec<&KernelMount> = table
            .iter()
            .filter(|k| k.parent_id == k.mount_id || !in_table(k.parent_id))
            .collect();
        if roots.len() != 1 {
            return Err(seed_err(format!(
                "kernel table has {} root rows, expected exactly one",
                roots.len()
            )));
        }
        let root_row = roots[0];
        let attached = root_row.parent_id != root_row.mount_id;
        let mut seeds: Vec<SeedMount> = Vec::with_capacity(table.len());
        let mut extra: Vec<KernelExtra> = Vec::with_capacity(table.len());
        for row in table {
            let info = seed_of(row);
            let is_root = core::ptr::eq(row, root_row);
            let (parent, at) = if is_root {
                (None, Vec::new())
            } else {
                let prow = table
                    .iter()
                    .find(|k| k.mount_id == row.parent_id)
                    .expect("non-root rows have an in-table parent");
                let rel = relative_below(&prow.mount_point, &row.mount_point).ok_or_else(|| {
                    seed_err(format!(
                        "mount point {} is not below its parent's {}",
                        String::from_utf8_lossy(&row.mount_point),
                        String::from_utf8_lossy(&prow.mount_point)
                    ))
                })?;
                (Some(row.parent_id), rel)
            };
            let propagation = crate::kernel::propagation_of(row);
            seeds.push(SeedMount {
                kernel_mount_id: row.mount_id,
                parent_kernel_mount_id: parent,
                mountpoint_in_parent: at,
                root: info.root.clone().unwrap_or_else(|| row.root.clone()),
                mount_options: crate::attrs::render_mount_options(row.attributes),
                propagation,
                superblock: row.superblock,
                fs: info.fs,
                created: info.created,
                locks: info.locks,
                sb_owner: info.sb_owner,
            });
            extra.push(KernelExtra {
                kernel_root: row.root.clone(),
                kernel_fs_type: row.fs_type.clone(),
                attrs: row.attributes & crate::request::MOUNT_ATTR_MODELED,
            });
        }
        self.seed_impl(
            ns,
            &seeds,
            Some(&extra),
            (attached, attached.then_some(root_row.parent_id)),
            ids,
        )
    }

    fn seed_impl(
        &mut self,
        ns: NsId,
        seeds: &[SeedMount],
        extra: Option<&[KernelExtra]>,
        attached: (bool, Option<u64>),
        ids: &mut dyn IdSource,
    ) -> Result<(), SeedError> {
        let node = self
            .namespaces
            .get(&ns)
            .ok_or_else(|| seed_err(format!("unknown namespace {ns:?}")))?;
        if node.kind != NsKind::Mount {
            return Err(seed_err(format!(
                "namespace {ns:?} is not a mount namespace"
            )));
        }
        if node.root_mount.is_some() {
            return Err(seed_err(format!("namespace {ns:?} is already seeded")));
        }
        // Validate everything against local maps first, so a
        // defective seed leaves the model unchanged.
        let mut seen: BTreeMap<u64, ()> = BTreeMap::new();
        let mut facts_of: BTreeMap<u64, &FsFacts> = BTreeMap::new();
        let mut root_count = 0usize;
        for seed in seeds {
            if self.by_kernel.contains_key(&seed.kernel_mount_id)
                || seen.insert(seed.kernel_mount_id, ()).is_some()
            {
                return Err(seed_err(format!(
                    "duplicate kernel mount id {}",
                    seed.kernel_mount_id
                )));
            }
            match facts_of.get(&seed.superblock) {
                Some(facts) if *facts != &seed.fs => {
                    return Err(seed_err(format!(
                        "superblock label {} seeded with unequal facts",
                        seed.superblock
                    )));
                }
                Some(_) => {}
                None => {
                    facts_of.insert(seed.superblock, &seed.fs);
                }
            }
            match seed.parent_kernel_mount_id {
                None => {
                    root_count += 1;
                    if !seed.mountpoint_in_parent.is_empty() {
                        return Err(seed_err("namespace root has a mount point path".into()));
                    }
                }
                Some(pk) if pk == seed.kernel_mount_id => {
                    return Err(seed_err(format!(
                        "mount {} is its own parent but not the root",
                        seed.kernel_mount_id
                    )));
                }
                Some(_) => {}
            }
        }
        for seed in seeds {
            if let Some(pk) = seed.parent_kernel_mount_id
                && !seen.contains_key(&pk)
            {
                return Err(seed_err(format!("unknown parent kernel mount id {pk}")));
            }
        }
        if root_count != 1 {
            return Err(seed_err(format!(
                "expected exactly one namespace root, got {root_count}"
            )));
        }
        // Validation passed: mint identities and superblocks.
        let mut id_of: BTreeMap<u64, MountId> = BTreeMap::new();
        let mut sb_of: BTreeMap<u64, SbId> = BTreeMap::new();
        let mut group_of: BTreeMap<u64, u64> = BTreeMap::new();
        for (i, seed) in seeds.iter().enumerate() {
            id_of.insert(seed.kernel_mount_id, MountId(ids.next_id(IdKind::Mount)));
            if let alloc::collections::btree_map::Entry::Vacant(slot) = sb_of.entry(seed.superblock)
            {
                let sb = SbId(self.next_sb);
                self.next_sb += 1;
                let dev_minor = ids.next_id(IdKind::DeviceMinor) as u32;
                let fsid = ids.next_id(IdKind::FilesystemId);
                slot.insert(sb);
                self.superblocks.insert(
                    sb,
                    Superblock {
                        id: sb,
                        dev_major: seed.fs.dev_major,
                        dev_minor,
                        fsid,
                        facts: seed.fs.clone(),
                        owner_user_ns: seed.sb_owner,
                        kernel_fs_type: extra.map(|e| e[i].kernel_fs_type.clone()),
                        created_with: None,
                    },
                );
            }
        }
        let remap =
            |prop: Propagation, group_of: &mut BTreeMap<u64, u64>, ids: &mut dyn IdSource| {
                let mut g = |label: u64| {
                    *group_of
                        .entry(label)
                        .or_insert_with(|| ids.next_id(IdKind::PeerGroup))
                };
                match prop {
                    Propagation::Shared(label) => Propagation::Shared(g(label)),
                    Propagation::Slave(m) => Propagation::Slave(m.map(g)),
                    Propagation::SharedSlave { peer, master } => {
                        let peer = g(peer);
                        Propagation::SharedSlave {
                            peer,
                            master: master.map(g),
                        }
                    }
                    other => other,
                }
            };
        // Second pass: link the table.
        let mut roots: Vec<MountId> = Vec::new();
        for (i, seed) in seeds.iter().enumerate() {
            let id = id_of[&seed.kernel_mount_id];
            let parent = match seed.parent_kernel_mount_id {
                None => {
                    roots.push(id);
                    if !seed.mountpoint_in_parent.is_empty() {
                        return Err(seed_err("namespace root has a mount point path".into()));
                    }
                    id
                }
                Some(pk) => *id_of
                    .get(&pk)
                    .ok_or_else(|| seed_err(format!("unknown parent kernel mount id {pk}")))?,
            };
            let seq = self.next_seq;
            self.next_seq += 1;
            self.mounts.insert(
                id,
                Mount {
                    id,
                    kernel_id: Some(seed.kernel_mount_id),
                    ns,
                    parent,
                    mountpoint_in_parent: seed.mountpoint_in_parent.clone(),
                    root: seed.root.clone(),
                    kernel_root: extra
                        .map(|e| e[i].kernel_root.clone())
                        .unwrap_or_else(|| seed.root.clone()),
                    sb: sb_of[&seed.superblock],
                    source: None,
                    mount_options: seed.mount_options.clone(),
                    attrs: extra
                        .map(|e| e[i].attrs)
                        .unwrap_or_else(|| crate::attrs::parse_mount_options(&seed.mount_options)),
                    locks: seed.locks,
                    propagation: remap(seed.propagation, &mut group_of, ids),
                    state: MountState::Visible,
                    created: seed.created,
                    seq,
                },
            );
            self.by_kernel.insert(seed.kernel_mount_id, id);
        }
        if roots.len() != 1 {
            return Err(seed_err(format!(
                "expected exactly one namespace root, got {}",
                roots.len()
            )));
        }
        let node = self.namespaces.get_mut(&ns).expect("checked");
        node.root_mount = Some(roots[0]);
        node.root_attached = attached.0;
        node.root_parent_kernel_id = attached.1;
        Ok(())
    }

    /// The namespace-absolute visible path of a mount (`/` for a
    /// namespace root), or `None` when the mount (or an ancestor)
    /// is detached or unknown.
    pub fn visible_path(&self, mount: MountId) -> Option<Vec<u8>> {
        let mut segments: Vec<&[u8]> = Vec::new();
        let mut cur = self.mounts.get(&mount)?;
        let mut steps = 0usize;
        loop {
            if cur.state != MountState::Visible {
                return None;
            }
            if cur.parent == cur.id {
                break;
            }
            if !cur.mountpoint_in_parent.is_empty() {
                segments.push(&cur.mountpoint_in_parent);
            }
            steps += 1;
            if steps > self.mounts.len() {
                return None;
            }
            cur = self.mounts.get(&cur.parent)?;
        }
        if segments.is_empty() {
            return Some(b"/".to_vec());
        }
        let mut out: Vec<u8> = Vec::new();
        for seg in segments.iter().rev() {
            out.push(b'/');
            out.extend_from_slice(seg);
        }
        Some(out)
    }

    /// The namespace-absolute visible path of a location.
    pub fn path_visible(&self, path: &PathInNs) -> Option<Vec<u8>> {
        Some(join_path(&self.visible_path(path.mount)?, &path.below_root))
    }

    /// The topmost visible mount at an absolute path in `ns`, if
    /// one is mounted exactly there. Stacked mounts share a path;
    /// the topmost is the one no other candidate descends from.
    pub fn mount_at_path(&self, ns: NsId, path: &[u8]) -> Option<MountId> {
        let candidates: Vec<MountId> = self
            .mounts_in(ns)
            .into_iter()
            .filter(|m| m.state == MountState::Visible)
            .filter(|m| self.visible_path(m.id).as_deref() == Some(path))
            .map(|m| m.id)
            .collect();
        candidates.iter().copied().find(|cand| {
            !candidates.iter().any(|other| {
                other != cand && {
                    let mut cur = *other;
                    let mut found = false;
                    for _ in 0..=self.mounts.len() {
                        let m = &self.mounts[&cur];
                        if m.parent == cur {
                            break;
                        }
                        if m.parent == *cand {
                            found = true;
                            break;
                        }
                        cur = m.parent;
                    }
                    found
                }
            })
        })
    }

    /// The visible mount attached to `parent` at `rel` itself, not
    /// followed through what is stacked on it (`__lookup_mnt`). Linux
    /// keeps at most one mount on a mount point of a parent, putting a
    /// later one beneath it (`attach_recursive_mnt`); the latest is
    /// taken should the model hold more.
    pub(crate) fn attached_at(&self, parent: MountId, rel: &[u8]) -> Option<MountId> {
        self.children(parent)
            .into_iter()
            .rev()
            .find(|id| self.mounts[id].mountpoint_in_parent == rel)
    }

    /// The topmost mount stacked on the root of `mount`, each mounted on
    /// the root of the one below it, or `mount` itself when none is
    /// (`topmost_overmount`).
    pub(crate) fn topmost_overmount(&self, mut mount: MountId) -> MountId {
        while let Some(above) = self.attached_at(mount, b"") {
            mount = above;
        }
        mount
    }

    /// Every mount in the propagation tree below `parent`, as
    /// `propagation_next(parent, parent)` walks it (fs/pnode.c): the
    /// peers of its group, the slaves of that group, and, for each slave
    /// that is shared, its own peers and slaves in turn. `parent` itself
    /// is not listed; a parent without a peer group has no tree.
    pub(crate) fn propagation_tree(&self, parent: MountId) -> Vec<MountId> {
        let Some(group) = self
            .mounts
            .get(&parent)
            .and_then(|m| m.propagation.peer_group())
        else {
            return Vec::new();
        };
        let mut groups = alloc::vec![group];
        let mut seen_groups: alloc::collections::BTreeSet<u64> =
            alloc::collections::BTreeSet::new();
        seen_groups.insert(group);
        let mut out: Vec<MountId> = Vec::new();
        let mut i = 0;
        while i < groups.len() {
            let g = groups[i];
            i += 1;
            for m in self.mounts.values() {
                if m.id == parent || m.state != MountState::Visible {
                    continue;
                }
                let member = m.propagation.peer_group() == Some(g);
                let slave = m.propagation.master() == Some(g);
                if !member && !slave {
                    continue;
                }
                if !out.contains(&m.id) {
                    out.push(m.id);
                }
                if slave
                    && let Some(own) = m.propagation.peer_group()
                    && seen_groups.insert(own)
                {
                    groups.push(own);
                }
            }
        }
        out.sort_by_key(|id| self.visible_path(*id));
        out
    }

    /// Mounts that receive a mount/unmount event under `parent`
    /// (`sharedsubtree.rst`: every peer of the parent's group and
    /// every slave of that group, in any namespace). Ordered by
    /// visible path for a stable prediction.
    pub(crate) fn propagation_receivers(&self, parent: MountId) -> Vec<(MountId, ReceiverKind)> {
        let Some(group) = self
            .mounts
            .get(&parent)
            .and_then(|m| m.propagation.peer_group())
        else {
            return Vec::new();
        };
        let mut out: Vec<(MountId, ReceiverKind)> = self
            .mounts
            .values()
            .filter(|m| m.id != parent && m.state == MountState::Visible)
            .filter_map(|m| {
                if m.propagation.peer_group() == Some(group) {
                    Some((m.id, ReceiverKind::Peer))
                } else if m.propagation.master() == Some(group) {
                    Some((m.id, ReceiverKind::Slave))
                } else {
                    None
                }
            })
            .collect();
        out.sort_by_key(|a| self.visible_path(a.0));
        out
    }

    /// Decide a request. `facts` are the identified operands in
    /// request order (bind: source, then target; unmount: the
    /// target), obtained from the consumer's
    /// [`crate::Performer::identify`] with the request's follow
    /// rules. Facts that disagree with the model return a
    /// [`Divergence`], never a guest errno.
    pub fn admit(
        &mut self,
        caller: &CallerContext,
        request: &Request,
        facts: &[IdentifiedPath],
    ) -> Result<Decision<'_>, Divergence> {
        let lookups: Vec<Result<IdentifiedPath, Errno>> = facts.iter().cloned().map(Ok).collect();
        self.admit_lookups(caller, request, &lookups)
    }

    /// Decide a request whose operand lookups may have failed:
    /// `lookups` has one entry per [`Request::operands`] entry, in
    /// that order, holding the identified path or the lookup's
    /// errno. The model returns a failed lookup's errno exactly
    /// where Linux's order of checks reaches that lookup (for
    /// example a bind with an invalid flag fails `EINVAL` before its
    /// source is looked up, but after its target is), as a refusal
    /// with [`crate::RefuseReason::PathLookup`].
    pub fn admit_lookups(
        &mut self,
        caller: &CallerContext,
        request: &Request,
        lookups: &[Result<IdentifiedPath, Errno>],
    ) -> Result<Decision<'_>, Divergence> {
        let planned = crate::transition::plan(self, caller, request, lookups, None)?;
        Ok(match planned {
            Ok(plan) => Decision::Admit(Pending { model: self, plan }),
            Err(refusal) => Decision::Refuse(refusal),
        })
    }

    /// [`Model::admit_lookups`] with the consumer's presentation,
    /// which filesystem-creating mounts need (the presented facts of
    /// the new filesystem, and the memory size behind tmpfs
    /// defaults). Without it those mounts are refused by name; every
    /// other request decides the same either way.
    pub fn admit_with_presentation(
        &mut self,
        caller: &CallerContext,
        request: &Request,
        lookups: &[Result<IdentifiedPath, Errno>],
        presentation: &dyn Presentation,
    ) -> Result<Decision<'_>, Divergence> {
        let planned = crate::transition::plan(self, caller, request, lookups, Some(presentation))?;
        Ok(match planned {
            Ok(plan) => Decision::Admit(Pending { model: self, plan }),
            Err(refusal) => Decision::Refuse(refusal),
        })
    }

    /// Check the model's table for `ns` against a fresh kernel
    /// reading of it, outside any transition, and bind kernel IDs
    /// to model mounts that have none yet (copies the model made in
    /// a namespace whose table was not read back at the time). A
    /// mismatch is a [`Divergence`] and changes nothing. Returns
    /// the newly bound mounts. Consumers call it when a fact names
    /// a kernel ID the model does not know, and test builds may
    /// call it after every commit as an online check.
    pub fn sync_table(
        &mut self,
        ns: NsId,
        mounts: &[KernelMount],
    ) -> Result<Vec<MountId>, Divergence> {
        let bindings = crate::kernel::verify_table(self, ns, mounts)?;
        let mut bound = Vec::new();
        for (mid, kid) in bindings {
            self.bind_kernel(mid, kid);
            bound.push(mid);
        }
        crate::kernel::note_root_parent(self, ns, mounts);
        Ok(bound)
    }

    /// Apply a removal made outside the model's transitions: Linux
    /// lazily detaches every mount whose mount point is unlinked or
    /// removed, in every mount namespace, whoever removes it
    /// (`detach_mounts`, fs/namespace.c, since Linux 3.18: "Lazily
    /// remove mounts on unlinked files and directories"). A host that
    /// removes such a directory (a login manager tearing down a user's
    /// runtime directory, say) thereby detaches the copies of the mount
    /// in a consumer's namespaces, which no request of the consumer's
    /// caused and no prediction can include.
    ///
    /// `observed` is a kernel reading of `ns` taken outside any
    /// transition. Every visible mount of `ns` bound to a kernel ID
    /// the reading lacks is detached, with its subtree, as
    /// `umount_tree` detaches it there; nothing else changes. The
    /// reading must account for the rest: each vanished mount's whole
    /// subtree vanished with it, every bound mount still listed is
    /// where the model has it (`verify_table`'s rules), and no row is
    /// new. Anything else is a [`Divergence`] and leaves the model
    /// unchanged. Returns the detached mounts, roots first.
    pub fn detach_vanished(
        &mut self,
        ns: NsId,
        observed: &[KernelMount],
    ) -> Result<Vec<MountId>, Divergence> {
        let listed: BTreeMap<u64, ()> = observed.iter().map(|k| (k.mount_id, ())).collect();
        let visible: Vec<MountId> = self
            .mounts_in(ns)
            .into_iter()
            .filter(|m| m.state == MountState::Visible)
            .map(|m| m.id)
            .collect();
        let vanished: Vec<MountId> = visible
            .iter()
            .copied()
            .filter(|id| {
                self.mounts[id]
                    .kernel_id
                    .is_some_and(|k| !listed.contains_key(&k))
            })
            .collect();
        if vanished.is_empty() {
            return Ok(Vec::new());
        }
        // Roots of the vanished subtrees: vanished mounts whose parent did
        // not vanish. Each root's whole subtree must have vanished.
        let gone: BTreeMap<MountId, ()> = vanished.iter().map(|id| (*id, ())).collect();
        let mut roots: Vec<MountId> = Vec::new();
        for id in &vanished {
            let parent = self.mounts[id].parent;
            if parent == *id {
                return Err(Divergence {
                    detail: format!(
                        "the namespace root (kernel {:?}) vanished outside a transition",
                        self.mounts[id].kernel_id
                    ),
                });
            }
            if !gone.contains_key(&parent) {
                roots.push(*id);
            }
        }
        let mut detached: Vec<MountId> = Vec::new();
        for root in &roots {
            for id in crate::propagation::subtree_preorder(self, *root) {
                if !gone.contains_key(&id) {
                    return Err(Divergence {
                        detail: format!(
                            "a mount below one that vanished outside a transition is still listed \
                             (kernel {:?})",
                            self.mounts[&id].kernel_id
                        ),
                    });
                }
                detached.push(id);
            }
        }
        // Apply on a copy, check the rest of the reading against it, and
        // keep it only if everything else agrees.
        let mut next = self.clone();
        for id in &detached {
            next.mounts.get_mut(id).expect("visible mount").state = MountState::Detached;
        }
        crate::kernel::verify_table(&next, ns, observed)?;
        *self = next;
        Ok(detached)
    }

    /// Apply removals made outside the model's transitions while a call was
    /// performed (between the consumer's reading before it and the reading
    /// back after it), the way [`Model::detach_vanished`] applies them
    /// between calls: each of `roots`, with its subtree, is detached, as
    /// `detach_mounts` detaches it everywhere. `observed` is the reading
    /// back, which also holds the call's own effects, so it is not checked
    /// as a whole here (the call's commit checks it next); each detached
    /// mount must be a visible mount of `ns` bound to a kernel ID the
    /// reading lacks. Anything else is a [`Divergence`] and leaves the model
    /// unchanged. Returns the detached mounts, roots first.
    pub fn detach_vanished_during_call(
        &mut self,
        ns: NsId,
        roots: &[MountId],
        observed: &[KernelMount],
    ) -> Result<Vec<MountId>, Divergence> {
        let listed: BTreeMap<u64, ()> = observed.iter().map(|k| (k.mount_id, ())).collect();
        let mut detached: Vec<MountId> = Vec::new();
        for root in roots {
            for id in crate::propagation::subtree_preorder(self, *root) {
                let m = &self.mounts[&id];
                if m.ns != ns || m.state != MountState::Visible {
                    return Err(Divergence {
                        detail: format!(
                            "a mount detached during the call is not a visible mount of the \
                             namespace (kernel {:?})",
                            m.kernel_id
                        ),
                    });
                }
                match m.kernel_id {
                    Some(k) if !listed.contains_key(&k) => {}
                    _ => {
                        return Err(Divergence {
                            detail: format!(
                                "a mount below one detached during the call is still listed or \
                                 was never read (kernel {:?})",
                                m.kernel_id
                            ),
                        });
                    }
                }
                if !detached.contains(&id) {
                    detached.push(id);
                }
            }
        }
        for id in &detached {
            self.mounts.get_mut(id).expect("visible mount").state = MountState::Detached;
        }
        Ok(detached)
    }

    /// Whether a caller whose user namespace is `caller`, holding a
    /// capability there, holds it in user namespace `target` too
    /// (`ns_capable(target, ...)`): `cap_capable` (security/commoncap.c)
    /// walks from `target` up through its parents and grants the
    /// capability where it meets the caller's namespace, so `caller` must
    /// be `target` or an ancestor of it. A `target` of `None` is owned
    /// outside the model's tree, above every namespace in it: never.
    pub(crate) fn capable_over(&self, target: Option<NsId>, caller: NsId) -> bool {
        let mut cur = target;
        for _ in 0..=self.namespaces.len() {
            match cur {
                Some(u) if u == caller => return true,
                Some(u) => cur = self.namespaces.get(&u).and_then(|n| n.parent),
                None => return false,
            }
        }
        false
    }

    /// Follow a change the host made, outside the model's transitions, to
    /// the kernel's name for the root of `mount`: when the host replaces or
    /// removes the file or directory a bind's root is (a rename over it, an
    /// unlink), the mount stays attached on the old dentry and Linux names
    /// its root with a `//deleted` suffix from then on (`d_path` of an
    /// unlinked dentry). Nothing else about the mount changes, and the
    /// presented root (`Mount::root`) is the consumer's to keep. A mount the
    /// model does not hold, or that is not visible, is a [`Divergence`].
    pub fn follow_kernel_root(
        &mut self,
        mount: MountId,
        kernel_root: Vec<u8>,
    ) -> Result<(), Divergence> {
        match self.mounts.get_mut(&mount) {
            Some(m) if m.state == MountState::Visible => {
                m.kernel_root = kernel_root;
                Ok(())
            }
            _ => Err(Divergence {
                detail: format!("a root change names mount {mount:?}, which is not visible"),
            }),
        }
    }

    /// Bind a kernel ID to a model mount that has none.
    pub(crate) fn bind_kernel(&mut self, mount: MountId, kernel_id: u64) {
        let m = self.mounts.get_mut(&mount).expect("bound mount exists");
        debug_assert!(m.kernel_id.is_none());
        m.kernel_id = Some(kernel_id);
        self.by_kernel.insert(kernel_id, mount);
    }

    /// Release a mount namespace whose last task has gone (Linux
    /// unmounts its whole table): every mount of `ns` is dropped
    /// from propagation and removed, and the namespace node is
    /// removed. Mounts elsewhere that were slaves of a peer group
    /// whose last member was here follow Linux's rule (they become
    /// slaves of that group's master, or private).
    pub fn release_mount_ns(&mut self, ns: NsId) {
        let ids: Vec<MountId> = self.mounts_in(ns).iter().map(|m| m.id).collect();
        for id in &ids {
            crate::propagation::make_private(self, *id);
        }
        for id in ids {
            if let Some(m) = self.mounts.remove(&id)
                && let Some(k) = m.kernel_id
            {
                self.by_kernel.remove(&k);
            }
        }
        self.members.retain(|_, n| *n != ns);
        self.namespaces.remove(&ns);
    }

    /// The presented `statfs` view of the filesystem `mount`
    /// belongs to. The presentation supplies capacities; the model
    /// is authoritative for the type magic, the filesystem ID, and
    /// the `ST_*` flags implied by the mount's options.
    pub fn statfs(&self, mount: MountId, presentation: &dyn Presentation) -> Option<StatfsView> {
        let m = self.mounts.get(&mount)?;
        let sb = &self.superblocks[&m.sb];
        let mut view = presentation.filesystem_view(&sb.facts);
        view.magic = sb.facts.magic;
        view.fsid = sb.fsid;
        view.flags = statfs_flags(&m.mount_options, &sb.facts.super_options);
        Some(view)
    }

    /// The shown device numbers (`st_dev` major/minor) of a
    /// mount's filesystem.
    pub fn device_of(&self, mount: MountId) -> Option<(u32, u32)> {
        let m = self.mounts.get(&mount)?;
        let sb = &self.superblocks[&m.sb];
        Some((sb.dev_major, sb.dev_minor))
    }
}
