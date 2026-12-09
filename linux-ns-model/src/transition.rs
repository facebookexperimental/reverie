/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Admission dispatch in Linux's order of checks, and the uniform
//! commit of a transition from a kernel table
//! ([`crate::Observed::Table`]).
//!
//! A table commit runs the planned effect twice: first on a scratch
//! copy of the model with provisional identifiers, whose resulting
//! table is compared with the kernel's (binding the kernel's IDs of
//! new mounts structurally); then, only if that matches, on the
//! model with the consumer's identifiers. So a divergence leaves the
//! model unchanged and consumes no identifier and no clock reading.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::Errno;
use crate::errno;
use crate::injected::Clock;
use crate::injected::IdSource;
use crate::injected::Presentation;
use crate::model::Model;
use crate::model::join_path;
use crate::model::relative_below;
use crate::mount::Mount;
use crate::mount::MountLocks;
use crate::mount::MountState;
use crate::mount::Propagation;
use crate::request::BindRequest;
use crate::request::CallerContext;
use crate::request::Committed;
use crate::request::Divergence;
use crate::request::FsRetarget;
use crate::request::IdentifiedPath;
use crate::request::KernelMount;
use crate::request::MountKind;
use crate::request::MountRequest;
use crate::request::Observed;
use crate::request::Plan;
use crate::request::Refusal;
use crate::request::RefuseReason;
use crate::request::Request;
use crate::request::UMOUNT_KNOWN_MASK;
use crate::types::IdKind;
use crate::types::MountId;
use crate::types::NsId;
use crate::types::Timespec;

fn divergence(detail: String) -> Divergence {
    Divergence::new(detail)
}

fn refuse(errno: Errno, reason: RefuseReason) -> Result<Result<Plan, Refusal>, Divergence> {
    Ok(Err(Refusal { errno, reason }))
}

/// Re-express `path` (under `from`) under `to`: `None` when `path`
/// is not `from` or below it. All three are absolute in-filesystem
/// paths.
pub(crate) fn rebase(path: &[u8], from: &[u8], to: &[u8]) -> Option<Vec<u8>> {
    let rel = relative_below(from, path)?;
    Some(join_path(to, &rel))
}

/// The planned effect of a table-committed transition.
pub(crate) enum TableOp {
    Bind(crate::bind::BindPlan),
    Umount(crate::umount::UmountPlan),
    Propagation(crate::propagation::PropagationPlan),
    NewNs(crate::newns::NewNsPlan),
    Pivot(crate::pivot::PivotPlan),
    Remount(crate::remount::RemountPlan),
    NewFs(crate::newfs::NewFsPlan),
    Move(crate::move_mount::MovePlan),
}

/// A transition committed through the table engine.
pub(crate) struct TablePlan {
    /// The caller's mount namespace (the observed one, except for a
    /// namespace-creating request).
    pub(crate) ns: NsId,
    /// Whether `EBUSY` is a predicted-acceptable outcome (only the
    /// kernel knows about open files).
    pub(crate) busy_ok: bool,
    /// Whether the kernel can succeed at all (an unmount the model
    /// proves busy cannot).
    pub(crate) success_possible: bool,
    /// Whether any positive return value is the success value (a
    /// `clone` returns the child's ID).
    pub(crate) positive_ok: bool,
    pub(crate) effective_data: Option<Vec<u8>>,
    pub(crate) op: TableOp,
}

impl TablePlan {
    fn new(ns: NsId, op: TableOp) -> Self {
        TablePlan {
            ns,
            busy_ok: false,
            success_possible: true,
            positive_ok: false,
            effective_data: None,
            op,
        }
    }

    pub(crate) fn from_bind(model: &Model, plan: crate::bind::BindPlan) -> Self {
        let ns = model.mounts[&plan.parent].ns;
        TablePlan::new(ns, TableOp::Bind(plan))
    }

    pub(crate) fn from_umount(plan: crate::umount::UmountPlan, ns: NsId) -> Self {
        let success_possible = plan.success_possible;
        let mut t = TablePlan::new(ns, TableOp::Umount(plan));
        t.busy_ok = true;
        t.success_possible = success_possible;
        t
    }

    pub(crate) fn effective_data(&self) -> Option<&[u8]> {
        self.effective_data.as_deref()
    }
}

/// What applying a plan did.
#[derive(Default)]
pub(crate) struct Applied {
    pub(crate) created: Vec<MountId>,
    pub(crate) removed: Vec<MountId>,
    pub(crate) changed: Vec<MountId>,
    pub(crate) new_mount_ns: Option<NsId>,
    pub(crate) new_user_ns: Option<NsId>,
    pub(crate) retargets: Vec<FsRetarget>,
    /// The namespace whose table the observation shows.
    pub(crate) observed_ns: Option<NsId>,
    /// The superblocks the transition created (`apply_new_fs`, where the
    /// kernel reused none).
    pub(crate) new_superblocks: Vec<crate::types::SbId>,
    /// A new namespace's copies, each with the mount it copies (`newns`).
    pub(crate) copied_from: BTreeMap<MountId, MountId>,
}

/// Facts only the performed call resolves, read from the
/// observation before the plan is applied.
#[derive(Default)]
pub(crate) struct Deferred {
    /// A bind's root within its source filesystem, as the kernel
    /// reports it.
    pub(crate) bind_root: Option<Vec<u8>>,
    /// For a new filesystem: the new mount's root as the kernel
    /// reports it, and the existing superblock the kernel reused
    /// (keyed filesystem types only).
    pub(crate) new_root: Option<Vec<u8>>,
    pub(crate) reused_sb: Option<crate::types::SbId>,
}

/// Identifiers for the scratch run: drawn downward from the top of
/// the range, skipping any value the model already uses.
struct ProvisionalIds<'m> {
    model: &'m Model,
    next: u64,
}

impl crate::injected::IdSource for ProvisionalIds<'_> {
    fn next_id(&mut self, kind: IdKind) -> u64 {
        loop {
            self.next -= 1;
            let v = self.next;
            let taken = match kind {
                IdKind::Mount => self.model.mounts.contains_key(&MountId(v)),
                IdKind::Namespace => self.model.namespaces.contains_key(&NsId(v)),
                IdKind::PeerGroup => self.model.mounts.values().any(|m| {
                    m.propagation.peer_group() == Some(v) || m.propagation.master() == Some(v)
                }),
                IdKind::DeviceMinor | IdKind::FilesystemId => false,
            };
            if !taken {
                return v;
            }
        }
    }
}

struct ZeroClock;
impl Clock for ZeroClock {
    fn now(&mut self) -> Timespec {
        Timespec { sec: 0, nsec: 0 }
    }
}

fn apply(
    model: &mut Model,
    plan: &TablePlan,
    deferred: &Deferred,
    ids: &mut dyn IdSource,
    clock: &mut dyn Clock,
) -> Result<Applied, Divergence> {
    let mut applied = match &plan.op {
        TableOp::Bind(p) => apply_bind(
            model,
            p,
            deferred.bind_root.as_deref().unwrap_or_default(),
            ids,
            clock,
        )?,
        TableOp::Umount(p) => {
            crate::umount::apply_umount(model, p);
            Applied {
                removed: p.victims.clone(),
                changed: p.reparents.iter().map(|(over, _, _)| *over).collect(),
                ..Applied::default()
            }
        }
        TableOp::Propagation(p) => Applied {
            changed: crate::propagation::apply(model, p, ids),
            ..Applied::default()
        },
        TableOp::NewNs(p) => crate::newns::apply(model, p, ids, clock),
        TableOp::Pivot(p) => crate::pivot::apply(model, p),
        TableOp::Remount(p) => Applied {
            changed: crate::remount::apply(model, p),
            ..Applied::default()
        },
        TableOp::NewFs(p) => apply_new_fs(model, p, deferred, ids, clock),
        TableOp::Move(p) => apply_move(model, p, ids, clock),
    };
    if applied.observed_ns.is_none() {
        applied.observed_ns = Some(plan.ns);
    }
    Ok(applied)
}

/// Read the deferred facts of a plan from the observed table.
fn deferred_facts(
    model: &Model,
    plan: &TablePlan,
    rows: &[KernelMount],
) -> Result<Deferred, Divergence> {
    let mut d = Deferred::default();
    if let TableOp::Bind(p) = &plan.op {
        let parent_k = model.mounts[&p.parent].kernel_id.ok_or_else(|| {
            divergence("bind target mount has no kernel ID; sync its namespace first".into())
        })?;
        let row = rows
            .iter()
            .filter(|r| {
                r.parent_id == parent_k
                    && r.mount_point == p.target_visible
                    && !model.by_kernel.contains_key(&r.mount_id)
            })
            .min_by_key(|r| r.mount_id)
            .ok_or_else(|| {
                divergence(format!(
                    "no new mount at the bind target {} in the kernel table",
                    String::from_utf8_lossy(&p.target_visible)
                ))
            })?;
        d.bind_root = Some(row.root.clone());
    }
    if let TableOp::NewFs(p) = &plan.op {
        let parent_k = model.mounts[&p.parent].kernel_id.ok_or_else(|| {
            divergence("mount target has no kernel ID; sync its namespace first".into())
        })?;
        let row = rows
            .iter()
            .filter(|r| {
                r.parent_id == parent_k
                    && r.mount_point == p.target_visible
                    && !model.by_kernel.contains_key(&r.mount_id)
            })
            .min_by_key(|r| r.mount_id)
            .ok_or_else(|| {
                divergence(format!(
                    "no new mount at the mount target {} in the kernel table",
                    String::from_utf8_lossy(&p.target_visible)
                ))
            })?;
        d.new_root = Some(row.root.clone());
        if crate::newfs::KEYED.contains(&p.fs_type.as_slice()) {
            d.reused_sb = rows
                .iter()
                .filter(|r| r.superblock == row.superblock && r.mount_id != row.mount_id)
                .filter_map(|r| model.by_kernel.get(&r.mount_id))
                .map(|mid| model.mounts[mid].sb)
                .next();
        }
    }
    Ok(d)
}

/// Create a new filesystem's mount (and its propagation copies).
fn apply_new_fs(
    model: &mut Model,
    plan: &crate::newfs::NewFsPlan,
    deferred: &Deferred,
    ids: &mut dyn IdSource,
    clock: &mut dyn Clock,
) -> Applied {
    let mut new_superblocks = Vec::new();
    let sb = match deferred.reused_sb {
        Some(sb) => sb,
        None => {
            let sb = crate::types::SbId(model.next_sb);
            model.next_sb += 1;
            new_superblocks.push(sb);
            let dev_minor = ids.next_id(IdKind::DeviceMinor) as u32;
            let fsid = ids.next_id(IdKind::FilesystemId);
            model.superblocks.insert(
                sb,
                crate::mount::Superblock {
                    id: sb,
                    dev_major: plan.facts.dev_major,
                    dev_minor,
                    fsid,
                    facts: plan.facts.clone(),
                    owner_user_ns: model
                        .mounts
                        .get(&plan.parent)
                        .and_then(|m| model.namespaces.get(&m.ns))
                        .and_then(|n| n.owner_user_ns),
                    kernel_fs_type: Some(plan.fs_type.clone()),
                    created_with: Some(crate::mount::CreatedWith {
                        requested: plan.requested.clone(),
                        effective: plan.effective.clone(),
                    }),
                },
            );
            sb
        }
    };
    let group = plan.parent_shared.then(|| ids.next_id(IdKind::PeerGroup));
    let created_at = clock.now();
    let root = deferred.new_root.clone().unwrap_or_else(|| b"/".to_vec());
    let mut sets: Vec<(MountId, Vec<u8>, Option<usize>)> =
        alloc::vec![(plan.parent, plan.rel.clone(), None)];
    for (k, c) in plan.copies.iter().enumerate() {
        sets.push((c.parent, c.rel.clone(), Some(k)));
    }
    let parent_group = model.mounts[&plan.parent].propagation.peer_group();
    let mut copy_groups = BTreeMap::new();
    let mut created = Vec::new();
    let mut changed = Vec::new();
    for (parent, at, copy) in sets {
        let tucked = model.attached_at(parent, &at);
        let id = MountId(ids.next_id(IdKind::Mount));
        let copy = copy.map(|k| &plan.copies[k]);
        let propagation = match (group, copy) {
            (None, _) => Propagation::Private,
            (Some(g), Some(c)) if c.kind == crate::model::ReceiverKind::Slave => {
                crate::bind::slave_copy_propagation(
                    model,
                    &plan.copies,
                    c,
                    parent_group,
                    g,
                    &mut copy_groups,
                    ids,
                )
            }
            (Some(g), _) => Propagation::Shared(g),
        };
        let seq = model.next_seq;
        model.next_seq += 1;
        let ns = model.mounts[&parent].ns;
        model.mounts.insert(
            id,
            Mount {
                id,
                kernel_id: None,
                ns,
                parent,
                mountpoint_in_parent: at,
                root: root.clone(),
                kernel_root: root.clone(),
                sb,
                // A reused superblock keeps the source of the mount that made
                // it; this mount shows the source its own call passed.
                source: deferred
                    .reused_sb
                    .is_some()
                    .then(|| plan.facts.source.clone()),
                mount_options: crate::attrs::render_mount_options(plan.attrs),
                attrs: plan.attrs,
                locks: MountLocks::default(),
                propagation,
                state: MountState::Visible,
                created: created_at,
                seq,
            },
        );
        created.push(id);
        if let Some(q) = tucked {
            tuck(model, q, id, copy.is_none());
            changed.push(q);
        }
    }
    Applied {
        created,
        changed,
        new_superblocks,
        ..Applied::default()
    }
}

/// Commit a table-planned transition (see the module comment).
pub(crate) fn commit_table(
    model: &mut Model,
    plan: TablePlan,
    observed: Observed,
    ids: &mut dyn IdSource,
    clock: &mut dyn Clock,
) -> Result<Committed, Divergence> {
    let (result, rows) = match observed {
        Observed::Table { result, mounts } => (result, mounts),
        Observed::Failed(e) => (Err(e), Vec::new()),
        Observed::Bind { .. } | Observed::Umount { .. } => {
            return Err(divergence(
                "this transition is committed from a table observation (Observed::Table)".into(),
            ));
        }
    };
    match result {
        Err(e) if e == errno::EBUSY && plan.busy_ok => {
            if !rows.is_empty() {
                let bindings = crate::kernel::verify_table(model, plan.ns, &rows)?;
                for (mid, kid) in bindings {
                    model.bind_kernel(mid, kid);
                }
            }
            return Ok(Committed::simple(Err(errno::EBUSY), Vec::new(), Vec::new()));
        }
        Err(e) => {
            return Err(divergence(format!(
                "the call failed with {e} but the model predicted success"
            )));
        }
        Ok(0) => {}
        Ok(v) if v > 0 && plan.positive_ok => {}
        Ok(v) => {
            return Err(divergence(format!(
                "the call returned {v}, the model predicted 0"
            )));
        }
    }
    if !plan.success_possible {
        return Err(divergence(
            "the call succeeded but the model proves it fails (a victim is busy with submounts)"
                .into(),
        ));
    }
    let deferred = deferred_facts(model, &plan, &rows)?;
    // Scratch run with provisional identifiers.
    let mut trial = model.clone();
    let trial_applied = {
        let mut pids = ProvisionalIds {
            model,
            next: u64::MAX,
        };
        apply(&mut trial, &plan, &deferred, &mut pids, &mut ZeroClock)?
    };
    let observed_ns = trial_applied.observed_ns.expect("set by apply");
    let bindings = crate::kernel::verify_table_naming_missing(&trial, observed_ns, &rows).map_err(
        |mut found| {
            // Missing copies are named by what they copy, in the copied
            // namespace, or not at all: a missing mount that copies nothing is
            // no copy Linux skipped.
            let sources: Option<Vec<MountId>> = found
                .uncopied
                .iter()
                .map(|copy| trial_applied.copied_from.get(copy).copied())
                .collect();
            found.uncopied = sources.unwrap_or_default();
            found
        },
    )?;
    // The real run, on a copy swapped in only when complete.
    let mut real = model.clone();
    let applied = apply(&mut real, &plan, &deferred, ids, clock)?;
    let map: BTreeMap<MountId, MountId> = trial_applied
        .created
        .iter()
        .copied()
        .zip(applied.created.iter().copied())
        .collect();
    for (mid, kid) in bindings {
        let real_mid = map.get(&mid).copied().unwrap_or(mid);
        real.bind_kernel(real_mid, kid);
    }
    crate::kernel::note_root_parent(&mut real, applied.observed_ns.expect("set"), &rows);
    *model = real;
    Ok(Committed {
        guest: Ok(()),
        created: applied.created,
        removed: applied.removed,
        changed: applied.changed,
        new_mount_ns: applied.new_mount_ns,
        new_user_ns: applied.new_user_ns,
        retargets: applied.retargets,
        new_superblocks: applied.new_superblocks,
    })
}

/// One node of a bind's source tree: the source mount, its parent
/// node, and its mount point below that parent.
struct TreeNode {
    source: MountId,
    parent: Option<usize>,
    at: Vec<u8>,
}

fn push_subtree(model: &Model, id: MountId, parent: usize, at: Vec<u8>, out: &mut Vec<TreeNode>) {
    let idx = out.len();
    out.push(TreeNode {
        source: id,
        parent: Some(parent),
        at,
    });
    for c in model.children(id) {
        let cm = &model.mounts[&c];
        if cm.propagation == Propagation::Unbindable {
            continue;
        }
        push_subtree(model, c, idx, cm.mountpoint_in_parent.clone(), out);
    }
}

/// Linux's tuck (`attach_recursive_mnt`): a mount attached where `q` is
/// already attached (a propagation copy reaching a receiver whose mount
/// point a mount already covers) takes `q`'s place, and `q` moves onto the
/// root of the topmost mount stacked on the new mount's root
/// (`mnt_change_mountpoint(topmost_overmount(child), root, q)`), so that
/// a lookup there still ends on what it ended on. A locked `q` hands its
/// lock to the new mount, which then hides what `q` hid; `q` keeps it
/// under a propagation copy, which goes when the original is unmounted,
/// and loses it under the mount the caller placed.
fn tuck(model: &mut Model, q: MountId, placed: MountId, primary: bool) {
    let top = model.topmost_overmount(placed);
    let locked = model.mounts[&q].locks.to_parent;
    {
        let mut moved = model.mounts.get_mut(&q).expect("the mount to tuck");
        moved.parent = top;
        moved.mountpoint_in_parent = Vec::new();
        if locked && primary {
            moved.locks.to_parent = false;
        }
    }
    if locked {
        model
            .mounts
            .get_mut(&placed)
            .expect("the placed mount")
            .locks
            .to_parent = true;
    }
}

/// A tree of mounts a mount event creates once per place it reaches
/// (the primary place and every propagation copy's): node 0 is the
/// root, the others hang below it as in `tree`, each copying the mount
/// `sources[i]`. Node 0 takes `root` and `kernel_root`; every other node
/// keeps its source's.
struct PropagatedTree {
    tree: Vec<TreeNode>,
    sources: Vec<Mount>,
    root: Vec<u8>,
    kernel_root: Vec<u8>,
}

impl PropagatedTree {
    /// Create one set of the tree's mounts, node 0 at (`set_parent`,
    /// `set_rel`), each node with `props[i]`, and tuck a mount already
    /// attached at that place ([`tuck`]; `primary` when the set is the
    /// one the caller placed). Appends the new mounts to `created` and a
    /// tucked mount to `changed`.
    #[expect(
        clippy::too_many_arguments,
        reason = "one set's place, propagation and outputs"
    )]
    fn insert_set(
        &self,
        model: &mut Model,
        set_parent: MountId,
        set_rel: &[u8],
        props: &[Propagation],
        primary: bool,
        ids: &mut dyn IdSource,
        created_at: Timespec,
        out: (&mut Vec<MountId>, &mut Vec<MountId>),
    ) {
        let (created, changed) = out;
        let tucked = model.attached_at(set_parent, set_rel);
        let mut ids_of: Vec<MountId> = Vec::with_capacity(self.tree.len());
        for (i, node) in self.tree.iter().enumerate() {
            let s = &self.sources[i];
            let id = MountId(ids.next_id(IdKind::Mount));
            let (parent, at) = match node.parent {
                None => (set_parent, set_rel.to_vec()),
                Some(p) => (ids_of[p], node.at.clone()),
            };
            let (root, kernel_root) = if i == 0 {
                (self.root.clone(), self.kernel_root.clone())
            } else {
                (s.root.clone(), s.kernel_root.clone())
            };
            let seq = model.next_seq;
            model.next_seq += 1;
            let ns = model.mounts[&parent].ns;
            model.mounts.insert(
                id,
                Mount {
                    id,
                    kernel_id: None,
                    ns,
                    parent,
                    mountpoint_in_parent: at,
                    root,
                    kernel_root,
                    sb: s.sb,
                    source: s.source.clone(),
                    mount_options: s.mount_options.clone(),
                    attrs: s.attrs,
                    locks: MountLocks {
                        to_parent: i != 0 && s.locks.to_parent,
                        ..s.locks
                    },
                    propagation: props[i],
                    state: MountState::Visible,
                    created: created_at,
                    seq,
                },
            );
            ids_of.push(id);
            created.push(id);
        }
        if let Some(q) = tucked {
            tuck(model, q, ids_of[0], primary);
            changed.push(q);
        }
    }

    /// The propagation of each node's copy at a receiver: at a slave
    /// receiver [`crate::bind::slave_copy_propagation`] from the node's
    /// primary peer group, elsewhere the node's primary propagation.
    #[expect(
        clippy::too_many_arguments,
        reason = "the receiver, the primary's groups and the id source"
    )]
    fn copy_props(
        &self,
        model: &Model,
        copies: &[crate::bind::CopySpec],
        copy: Option<&crate::bind::CopySpec>,
        parent_group: Option<u64>,
        primary: &[Propagation],
        copy_groups: &mut [BTreeMap<u64, u64>],
        ids: &mut dyn IdSource,
    ) -> Vec<Propagation> {
        let mut props = Vec::with_capacity(self.tree.len());
        for (i, prop) in primary.iter().enumerate() {
            props.push(match copy {
                Some(c) if c.kind == crate::model::ReceiverKind::Slave => {
                    crate::bind::slave_copy_propagation(
                        model,
                        copies,
                        c,
                        parent_group,
                        prop.peer_group()
                            .expect("a shared parent gives every mount of the tree a peer group"),
                        &mut copy_groups[i],
                        ids,
                    )
                }
                _ => *prop,
            });
        }
        props
    }
}

/// Create a bind's mounts (the primary tree and its propagation
/// copies) given the root the kernel resolved.
fn apply_bind(
    model: &mut Model,
    plan: &crate::bind::BindPlan,
    observed_root: &[u8],
    ids: &mut dyn IdSource,
    clock: &mut dyn Clock,
) -> Result<Applied, Divergence> {
    let src = model.mounts[&plan.source_mount].clone();
    let below = relative_below(&src.kernel_root, observed_root).ok_or_else(|| {
        divergence(format!(
            "observed bind root {} is not under the source mount's root {}",
            String::from_utf8_lossy(observed_root),
            String::from_utf8_lossy(&src.kernel_root)
        ))
    })?;
    let presented_root = join_path(&src.root, &below);
    let mut tree: Vec<TreeNode> = alloc::vec![TreeNode {
        source: src.id,
        parent: None,
        at: plan.rel.clone(),
    }];
    if plan.recursive {
        for c in model.children(src.id) {
            let cm = &model.mounts[&c];
            if cm.propagation == Propagation::Unbindable
                || !crate::bind::path_at_or_below(&cm.mountpoint_in_parent, &below)
            {
                continue;
            }
            let at = if below.is_empty() {
                cm.mountpoint_in_parent.clone()
            } else if cm.mountpoint_in_parent == below {
                Vec::new()
            } else {
                cm.mountpoint_in_parent[below.len() + 1..].to_vec()
            };
            push_subtree(model, c, 0, at, &mut tree);
        }
    }
    // Propagation of the primary tree: under a shared parent every
    // node is shared (a node whose source is not gets a new group),
    // keeping its source's master; otherwise each copy inherits its
    // source's propagation exactly.
    let sources: Vec<Mount> = tree
        .iter()
        .map(|n| model.mounts[&n.source].clone())
        .collect();
    let mut primary: Vec<Propagation> = Vec::with_capacity(tree.len());
    for s in &sources {
        primary.push(if plan.parent_shared {
            let g = s
                .propagation
                .peer_group()
                .unwrap_or_else(|| ids.next_id(IdKind::PeerGroup));
            match s.propagation.master() {
                Some(m) => Propagation::SharedSlave {
                    peer: g,
                    master: Some(m),
                },
                None => Propagation::Shared(g),
            }
        } else {
            s.propagation
        });
    }
    let propagated = PropagatedTree {
        tree,
        sources,
        root: presented_root,
        kernel_root: observed_root.to_vec(),
    };
    let created_at = clock.now();
    let parent_group = model.mounts[&plan.parent].propagation.peer_group();
    let mut copy_groups: Vec<BTreeMap<u64, u64>> =
        alloc::vec![BTreeMap::new(); propagated.tree.len()];
    let mut created: Vec<MountId> = Vec::new();
    let mut changed: Vec<MountId> = Vec::new();
    propagated.insert_set(
        model,
        plan.parent,
        &plan.rel,
        &primary,
        true,
        ids,
        created_at,
        (&mut created, &mut changed),
    );
    for c in &plan.copies {
        let props = propagated.copy_props(
            model,
            &plan.copies,
            Some(c),
            parent_group,
            &primary,
            &mut copy_groups,
            ids,
        );
        propagated.insert_set(
            model,
            c.parent,
            &c.rel,
            &props,
            false,
            ids,
            created_at,
            (&mut created, &mut changed),
        );
    }
    Ok(Applied {
        created,
        changed,
        ..Applied::default()
    })
}

/// A move (`attach_recursive_mnt` with a mount that has a parent). Under a
/// non-shared destination the moved mount only changes place. Under a
/// shared one, every mount of the moved tree without a peer group gets a
/// new one (`invent_group_ids`; a slave becomes a shared slave) and the
/// tree is shared; copies of it propagate to the destination's receivers
/// as a recursive bind's would, tucking what covers their places.
fn apply_move(
    model: &mut Model,
    plan: &crate::move_mount::MovePlan,
    ids: &mut dyn IdSource,
    clock: &mut dyn Clock,
) -> Applied {
    if !plan.dest_shared {
        return Applied {
            changed: crate::move_mount::apply(model, plan),
            ..Applied::default()
        };
    }
    let mut changed: Vec<MountId> = Vec::new();
    for id in crate::propagation::subtree_preorder(model, plan.moved) {
        let mut m = model
            .mounts
            .get_mut(&id)
            .expect("a mount of the moved tree");
        let shared = match m.propagation {
            Propagation::Private => Some(Propagation::Shared(ids.next_id(IdKind::PeerGroup))),
            Propagation::Slave(master) => Some(Propagation::SharedSlave {
                peer: ids.next_id(IdKind::PeerGroup),
                master,
            }),
            _ => None,
        };
        if let Some(p) = shared {
            m.propagation = p;
            changed.push(id);
        }
    }
    let moved = model.mounts[&plan.moved].clone();
    let mut tree: Vec<TreeNode> = alloc::vec![TreeNode {
        source: moved.id,
        parent: None,
        at: plan.rel.clone(),
    }];
    for c in model.children(moved.id) {
        let at = model.mounts[&c].mountpoint_in_parent.clone();
        push_subtree(model, c, 0, at, &mut tree);
    }
    let sources: Vec<Mount> = tree
        .iter()
        .map(|n| model.mounts[&n.source].clone())
        .collect();
    let primary: Vec<Propagation> = sources.iter().map(|s| s.propagation).collect();
    let propagated = PropagatedTree {
        tree,
        sources,
        root: moved.root.clone(),
        kernel_root: moved.kernel_root.clone(),
    };
    for id in crate::move_mount::apply(model, plan) {
        if !changed.contains(&id) {
            changed.push(id);
        }
    }
    let created_at = clock.now();
    let parent_group = model.mounts[&plan.dest].propagation.peer_group();
    let mut copy_groups: Vec<BTreeMap<u64, u64>> =
        alloc::vec![BTreeMap::new(); propagated.tree.len()];
    let mut created: Vec<MountId> = Vec::new();
    for c in &plan.copies {
        let props = propagated.copy_props(
            model,
            &plan.copies,
            Some(c),
            parent_group,
            &primary,
            &mut copy_groups,
            ids,
        );
        propagated.insert_set(
            model,
            c.parent,
            &c.rel,
            &props,
            false,
            ids,
            created_at,
            (&mut created, &mut changed),
        );
    }
    Applied {
        created,
        changed,
        ..Applied::default()
    }
}

/// Resolve a fact to a model mount: unknown kernel IDs are
/// divergences; a known mount outside the caller's visible
/// namespace is Linux's `EINVAL` (`check_mnt`).
pub(crate) fn resolve_in_ns(
    model: &Model,
    caller: &CallerContext,
    fact: &IdentifiedPath,
    what: &str,
) -> Result<Result<MountId, Refusal>, Divergence> {
    let id = model.mount_by_kernel(fact.kernel_mount_id).ok_or_else(|| {
        divergence(format!(
            "{what} fact names unknown kernel mount id {}",
            fact.kernel_mount_id
        ))
    })?;
    let m = &model.mounts[&id];
    if m.ns != caller.mount_ns || m.state != MountState::Visible {
        return Ok(Err(Refusal {
            errno: errno::EINVAL,
            reason: RefuseReason::NotInNamespace,
        }));
    }
    Ok(Ok(id))
}

fn lookup(
    lookups: &[Result<IdentifiedPath, Errno>],
    i: usize,
) -> Result<&Result<IdentifiedPath, Errno>, Divergence> {
    lookups.get(i).ok_or_else(|| {
        divergence(format!(
            "admission needs operand {i}, got {}",
            lookups.len()
        ))
    })
}

/// Admission for every request, in Linux's order of checks.
pub(crate) fn plan(
    model: &Model,
    caller: &CallerContext,
    request: &Request,
    lookups: &[Result<IdentifiedPath, Errno>],
    presentation: Option<&dyn Presentation>,
) -> Result<Result<Plan, Refusal>, Divergence> {
    match request {
        Request::Bind(req) => {
            let m = MountRequest {
                source: Some(req.source.clone()),
                target: req.target.clone(),
                fs_type: None,
                flags: req.flags,
                data: None,
            };
            if lookups.len() != 2 {
                return Err(divergence(format!(
                    "bind admission needs 2 identified operands, got {}",
                    lookups.len()
                )));
            }
            plan_mount(
                model,
                caller,
                &m,
                Some(&lookups[0]),
                &lookups[1],
                presentation,
            )
        }
        Request::Mount(req) => match req.kind() {
            MountKind::Bind { .. } | MountKind::Move => plan_mount(
                model,
                caller,
                req,
                Some(lookup(lookups, 0)?),
                lookup(lookups, 1)?,
                presentation,
            ),
            _ => plan_mount(model, caller, req, None, lookup(lookups, 0)?, presentation),
        },
        Request::Umount(req) => {
            // ksys_umount: flag validity first, then the lookup.
            if req.flags & !UMOUNT_KNOWN_MASK != 0 {
                return refuse(errno::EINVAL, RefuseReason::InvalidFlags);
            }
            let fact = match lookup(lookups, 0)? {
                Ok(f) => f.clone(),
                Err(e) => return refuse(*e, RefuseReason::PathLookup),
            };
            let planned = crate::umount::plan_umount(model, caller, req, &[fact])?;
            Ok(planned)
        }
        Request::PivotRoot(req) => {
            crate::pivot::plan(model, caller, req, lookup(lookups, 0)?, lookup(lookups, 1)?)
        }
        Request::NewNs(req) => crate::newns::plan(model, caller, req),
    }
}

fn plan_mount(
    model: &Model,
    caller: &CallerContext,
    req: &MountRequest,
    source: Option<&Result<IdentifiedPath, Errno>>,
    target: &Result<IdentifiedPath, Errno>,
    presentation: Option<&dyn Presentation>,
) -> Result<Result<Plan, Refusal>, Divergence> {
    // do_mount: the target lookup comes first; then path_mount's
    // MS_NOUSER check and may_mount.
    let tgt = match target {
        Ok(f) => f,
        Err(e) => return refuse(*e, RefuseReason::PathLookup),
    };
    let kind = req.kind();
    if kind == MountKind::InvalidFlags {
        return refuse(errno::EINVAL, RefuseReason::InvalidFlags);
    }
    if !caller.cap_sys_admin_in_owner {
        return refuse(errno::EPERM, RefuseReason::NotCapable);
    }
    let flags = req.effective_flags();
    match kind {
        MountKind::Bind { .. } => {
            // do_loopback: an empty source is EINVAL, then its lookup.
            if req.source.as_deref().is_none_or(<[u8]>::is_empty) {
                return refuse(errno::EINVAL, RefuseReason::PathLookup);
            }
            let src = match source {
                Some(Ok(f)) => f,
                Some(Err(e)) => return refuse(*e, RefuseReason::PathLookup),
                None => return Err(divergence("bind admission without a source operand".into())),
            };
            let bind = BindRequest {
                source: req.source.clone().unwrap_or_default(),
                target: req.target.clone(),
                flags,
            };
            crate::bind::plan_bind(model, caller, &bind, &[src.clone(), tgt.clone()])
        }
        MountKind::Propagation => {
            let target = match resolve_in_ns(model, caller, tgt, "target")? {
                Ok(id) => id,
                Err(r) => return Ok(Err(r)),
            };
            let is_root = tgt.is_mount_root && tgt.below_mount_root.is_empty();
            match crate::propagation::plan(target, is_root, flags) {
                Ok(p) => Ok(Ok(Plan::Table(alloc::boxed::Box::new(TablePlan::new(
                    caller.mount_ns,
                    TableOp::Propagation(p),
                ))))),
                Err(r) => Ok(Err(r)),
            }
        }
        MountKind::BindRemount | MountKind::Remount => {
            let target = match resolve_in_ns(model, caller, tgt, "target")? {
                Ok(id) => id,
                Err(r) => return Ok(Err(r)),
            };
            let is_root = tgt.is_mount_root && tgt.below_mount_root.is_empty();
            match crate::remount::plan(
                model,
                caller.mount_ns,
                target,
                is_root,
                flags,
                kind == MountKind::BindRemount,
                req.data.as_deref(),
            ) {
                Ok(p) => {
                    let mut t = TablePlan::new(caller.mount_ns, TableOp::Remount(p));
                    if let TableOp::Remount(p) = &t.op {
                        t.busy_ok = crate::remount::may_be_busy(model, p);
                    }
                    Ok(Ok(Plan::Table(alloc::boxed::Box::new(t))))
                }
                Err(r) => Ok(Err(r)),
            }
        }
        MountKind::Move => {
            if req.source.as_deref().is_none_or(<[u8]>::is_empty) {
                return refuse(errno::EINVAL, RefuseReason::PathLookup);
            }
            let src = match source {
                Some(Ok(f)) => f,
                Some(Err(e)) => return refuse(*e, RefuseReason::PathLookup),
                None => return Err(divergence("move admission without a source operand".into())),
            };
            let moved = match resolve_in_ns(model, caller, src, "source")? {
                Ok(id) => id,
                Err(r) => return Ok(Err(r)),
            };
            let dest = match resolve_in_ns(model, caller, tgt, "target")? {
                Ok(id) => id,
                Err(r) => return Ok(Err(r)),
            };
            match crate::move_mount::plan(model, moved, src, dest, tgt) {
                Ok(p) => Ok(Ok(Plan::Table(alloc::boxed::Box::new(TablePlan::new(
                    caller.mount_ns,
                    TableOp::Move(p),
                ))))),
                Err(r) => Ok(Err(r)),
            }
        }
        MountKind::NewFilesystem => {
            if let Err(r) = crate::newfs::classify(req.fs_type.as_deref()) {
                return Ok(Err(r));
            }
            let Some(presentation) = presentation else {
                return refuse(
                    errno::EPERM,
                    RefuseReason::Unsupported("new-filesystem-needs-presentation"),
                );
            };
            let fs_type = req.fs_type.clone().unwrap_or_default();
            let (facts, effective) = match crate::newfs::facts(
                &fs_type,
                req.source.as_deref().unwrap_or_default(),
                req.data.as_deref(),
                flags,
                presentation,
            ) {
                Ok(v) => v,
                Err(r) => return Ok(Err(r)),
            };
            let parent = match resolve_in_ns(model, caller, tgt, "target")? {
                Ok(id) => id,
                Err(r) => return Ok(Err(r)),
            };
            if tgt.file_type != crate::types::FileType::Directory {
                return refuse(errno::ENOTDIR, RefuseReason::TypeMismatch);
            }
            let rel = tgt.below_mount_root.clone();
            let target_visible = join_path(
                &model
                    .visible_path(parent)
                    .ok_or_else(|| divergence("target mount has no visible path".into()))?,
                &rel,
            );
            let copies = crate::bind::receivers_at(model, parent, &rel);
            let parent_shared = model.mounts[&parent].propagation.peer_group().is_some();
            let mut t = TablePlan::new(
                caller.mount_ns,
                TableOp::NewFs(crate::newfs::NewFsPlan {
                    parent,
                    rel,
                    target_visible,
                    fs_type,
                    facts,
                    attrs: crate::attrs::requested_attrs(flags, None),
                    requested: req.data.clone(),
                    effective: effective.clone(),
                    copies,
                    parent_shared,
                }),
            );
            t.effective_data = effective;
            Ok(Ok(Plan::Table(alloc::boxed::Box::new(t))))
        }
        MountKind::InvalidFlags => unreachable!("handled above"),
    }
}

/// Wrap a namespace-creating or pivot plan.
pub(crate) fn table_plan(ns: NsId, op: TableOp, positive_ok: bool) -> Plan {
    let mut t = TablePlan::new(ns, op);
    t.positive_ok = positive_ok;
    Plan::Table(alloc::boxed::Box::new(t))
}
