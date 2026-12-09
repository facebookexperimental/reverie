/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Bind mounts: admission and commit for `mount(2)` with `MS_BIND`.
//!
//! Rules applied here, each verified against the kernel:
//!
//! - flag bits 31 and above fail with `EINVAL` (bit 31 is the
//!   kernel-internal `MS_NOUSER`; the kernel rejects the whole
//!   upper half — verified with an untruncated 64-bit probe: an
//!   earlier probe through an untyped FFI binding truncated the
//!   flags to 32 bits and wrongly suggested they were ignored);
//!   unassigned bits below 31, and option and propagation bits
//!   given at bind creation, are ignored, and the new mount
//!   inherits the source mount's options;
//! - `MS_BIND|MS_REMOUNT` on distinct source and target objects
//!   fails with `EINVAL`; on the same object it is a remount, not
//!   modeled in this version and refused by name, as is `MS_REC`;
//! - the caller needs `CAP_SYS_ADMIN` in the owning user
//!   namespace (`EPERM`);
//! - a bind whose source is on an unbindable mount fails with
//!   `EINVAL`, whether the source is the mount root or below it;
//! - a directory binds only onto a directory and a non-directory
//!   only onto a non-directory (`ENOTDIR`);
//! - propagation of the new mount (`sharedsubtree.rst`): under a
//!   non-shared parent it inherits the source mount's propagation
//!   exactly. Under a shared parent the event also propagates to
//!   the parent's peers and slaves, and every created mount gets
//!   the source's peer group — or a new peer group, allocated for
//!   the set, when the source has none — preserving the source's
//!   master; copies under slave receivers become slaves of that
//!   peer group instead.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::errno;
use crate::injected::Clock;
use crate::injected::IdSource;
use crate::model::Model;
use crate::model::ReceiverKind;
use crate::model::join_path;
use crate::mount::Mount;
use crate::mount::MountState;
use crate::mount::Propagation;
use crate::request::BindRequest;
use crate::request::CallerContext;
use crate::request::Committed;
use crate::request::Divergence;
use crate::request::IdentifiedPath;
use crate::request::MS_BIND;
use crate::request::MS_REC;
use crate::request::MS_REMOUNT;
use crate::request::Observed;
use crate::request::Plan;
use crate::request::Refusal;
use crate::request::RefuseReason;
use crate::types::IdKind;
use crate::types::MountId;

pub(crate) struct CopySpec {
    pub(crate) parent: MountId,
    pub(crate) visible: Vec<u8>,
    pub(crate) kind: ReceiverKind,
    /// The copy's mount point below the receiver's root (differs
    /// from the primary's when the receiver's root differs).
    pub(crate) rel: Vec<u8>,
    /// The receiver's own peer group, when it is shared.
    pub(crate) receiver_group: Option<u64>,
    /// The receiver's master group, when it is a slave.
    pub(crate) receiver_master: Option<u64>,
}

/// Mountflag bits userspace may not pass: bit 31 (the
/// kernel-internal `MS_NOUSER`) and every bit above it. The
/// kernel rejects the whole upper half with `EINVAL` (verified
/// with a 64-bit probe sweep); unassigned bits below 31 are
/// ignored.
const MS_REJECTED_HIGH_BITS: u64 = !0x7FFF_FFFF;

pub(crate) struct BindPlan {
    pub(crate) parent: MountId,
    pub(crate) rel: Vec<u8>,
    pub(crate) target_visible: Vec<u8>,
    pub(crate) source_mount: MountId,
    pub(crate) copies: Vec<CopySpec>,
    pub(crate) parent_shared: bool,
    pub(crate) new_group_needed: bool,
    pub(crate) recursive: bool,
}

/// The receivers of a mount event at (`parent`, `rel`): every mount in
/// the parent's propagation tree (`propagate_mnt` walks every peer group
/// below it, depth first), each with the copy's mount point below the
/// receiver. A receiver gets a copy only when its root covers the mount
/// point (`need_secondary`: "skip if mountpoint isn't visible in m").
pub(crate) fn receivers_at(model: &Model, parent: MountId, rel: &[u8]) -> Vec<CopySpec> {
    let pm = &model.mounts[&parent];
    let point = join_path(&pm.kernel_root, rel);
    let group = pm.propagation.peer_group();
    model
        .propagation_tree(parent)
        .into_iter()
        .filter_map(|recv| {
            let rm = &model.mounts[&recv];
            let rel_in = crate::model::relative_below(&rm.kernel_root, &point)?;
            let visible = join_path(&model.visible_path(recv)?, &rel_in);
            let receiver_group = rm.propagation.peer_group();
            let kind = if receiver_group.is_some() && receiver_group == group {
                ReceiverKind::Peer
            } else {
                ReceiverKind::Slave
            };
            Some(CopySpec {
                parent: recv,
                visible,
                kind,
                rel: rel_in,
                receiver_group,
                receiver_master: rm.propagation.master(),
            })
        })
        .collect()
}

/// The propagation of a copy a mount event makes at a slave receiver
/// (`propagate_mnt` and `find_master`, fs/pnode.c; `clone_mnt` with
/// `CL_SLAVE`): the copy is a slave of the copy made in its receiver's
/// master group (where that group got no copy, of the copy its own master
/// got, up to the primary). Where the receiver is shared, the first copy
/// made in its peer group also starts a new peer group
/// (`CL_SLAVE | CL_MAKE_SHARED`), which that group's later copies join; a
/// copy at a slave that is not shared is a slave only. `primary` is the
/// peer group of the primary mount for this mount of the propagated tree,
/// `parent_group` the parent's, and `by_group` the peer groups already
/// made for this mount's copies, by receiver group.
pub(crate) fn slave_copy_propagation(
    model: &Model,
    copies: &[CopySpec],
    copy: &CopySpec,
    parent_group: Option<u64>,
    primary: u64,
    by_group: &mut alloc::collections::BTreeMap<u64, u64>,
    ids: &mut dyn IdSource,
) -> Propagation {
    let mut at = copy.receiver_master;
    let mut master = primary;
    for _ in 0..64 {
        let Some(group) = at else {
            break;
        };
        if Some(group) == parent_group {
            break;
        }
        if copies
            .iter()
            .any(|c| c.kind == ReceiverKind::Slave && c.receiver_group == Some(group))
        {
            master = *by_group
                .entry(group)
                .or_insert_with(|| ids.next_id(IdKind::PeerGroup));
            break;
        }
        // No copy in that group: the copy its own master got.
        at = model
            .mounts
            .values()
            .find(|m| m.state == MountState::Visible && m.propagation.peer_group() == Some(group))
            .and_then(|m| m.propagation.master());
    }
    match copy.receiver_group {
        Some(group) => Propagation::SharedSlave {
            peer: *by_group
                .entry(group)
                .or_insert_with(|| ids.next_id(IdKind::PeerGroup)),
            master: Some(master),
        },
        None => Propagation::Slave(Some(master)),
    }
}

/// Whether `mount` has a submount locked to it (`MNT_LOCKED`) at or
/// below `below` (a path under its root): binding that location
/// without its submounts would reveal what they cover
/// (`has_locked_children`).
pub(crate) fn has_locked_children(model: &Model, mount: MountId, below: &[u8]) -> bool {
    model.children(mount).into_iter().any(|c| {
        let cm = &model.mounts[&c];
        cm.locks.to_parent && path_at_or_below(&cm.mountpoint_in_parent, below)
    })
}

/// Whether relative path `p` is `base` or below it (`base` empty
/// means the mount root, which contains everything).
pub(crate) fn path_at_or_below(p: &[u8], base: &[u8]) -> bool {
    base.is_empty()
        || p == base
        || (p.len() > base.len() && p.starts_with(base) && p[base.len()] == b'/')
}

/// Whether `copy_tree` (fs/namespace.c) fails `EPERM` copying the subtree
/// of `mount`, a child of the source mount whose mount point is at or
/// below the source (`is_subdir`; the other children are never visited):
/// it walks the subtree in order and skips an unbindable mount with its
/// whole subtree (`skip_mnt_tree`), unless that mount is also locked to
/// its parent, since skipping it would reveal what it covers.
fn copy_meets_locked_unbindable(model: &Model, mount: MountId) -> bool {
    let m = &model.mounts[&mount];
    if m.propagation == Propagation::Unbindable {
        return m.locks.to_parent;
    }
    model
        .children(mount)
        .into_iter()
        .any(|c| copy_meets_locked_unbindable(model, c))
}

fn refuse(errno: crate::Errno, reason: RefuseReason) -> Result<Plan, Refusal> {
    Err(Refusal { errno, reason })
}

fn divergence(detail: String) -> Divergence {
    Divergence::new(detail)
}

pub(crate) fn plan_bind(
    model: &Model,
    caller: &CallerContext,
    req: &BindRequest,
    facts: &[IdentifiedPath],
) -> Result<Result<Plan, Refusal>, Divergence> {
    if facts.len() != 2 {
        return Err(divergence(format!(
            "bind admission needs 2 identified operands, got {}",
            facts.len()
        )));
    }
    if req.flags & MS_REJECTED_HIGH_BITS != 0 {
        return Ok(refuse(errno::EINVAL, RefuseReason::InvalidFlags));
    }
    if req.flags & MS_BIND == 0 {
        return Ok(refuse(errno::EINVAL, RefuseReason::InvalidFlags));
    }
    if req.flags & MS_REMOUNT != 0 {
        // Routed to the bind-remount rules before this point; a
        // direct call is a model bug, not a guest outcome.
        return Err(divergence("bind admission given a remount".into()));
    }
    let recursive = req.flags & MS_REC != 0;
    if !caller.cap_sys_admin_in_owner {
        return Ok(refuse(errno::EPERM, RefuseReason::NotCapable));
    }
    let (src_fact, tgt_fact) = (&facts[0], &facts[1]);
    let resolve = |fact: &IdentifiedPath, what: &str| -> Result<Option<&Mount>, Divergence> {
        let id = model.mount_by_kernel(fact.kernel_mount_id).ok_or_else(|| {
            divergence(format!(
                "{what} fact names unknown kernel mount id {}",
                fact.kernel_mount_id
            ))
        })?;
        let mount = &model.mounts[&id];
        Ok((mount.ns == caller.mount_ns && mount.state == MountState::Visible).then_some(mount))
    };
    // `do_loopback` checks the target's mount (`check_mnt`, EINVAL) before
    // `__do_loopback` checks the source's: a mount outside the caller's
    // namespace, such as one a lazy unmount detached, is EINVAL either way.
    let Some(tgt_mount) = resolve(tgt_fact, "target")? else {
        return Ok(refuse(errno::EINVAL, RefuseReason::NotInNamespace));
    };
    let Some(src_mount) = resolve(src_fact, "source")? else {
        return Ok(refuse(errno::EINVAL, RefuseReason::NotInNamespace));
    };
    if src_mount.propagation == Propagation::Unbindable {
        return Ok(refuse(errno::EINVAL, RefuseReason::UnbindableSource));
    }
    if !recursive && has_locked_children(model, src_mount.id, &src_fact.below_mount_root) {
        return Ok(refuse(errno::EINVAL, RefuseReason::LockedChildren));
    }
    if recursive
        && model
            .children(src_mount.id)
            .into_iter()
            .filter(|c| {
                path_at_or_below(
                    &model.mounts[c].mountpoint_in_parent,
                    &src_fact.below_mount_root,
                )
            })
            .any(|c| copy_meets_locked_unbindable(model, c))
    {
        return Ok(refuse(errno::EPERM, RefuseReason::LockedMount));
    }
    if !src_fact.file_type.bind_compatible(tgt_fact.file_type) {
        return Ok(refuse(errno::ENOTDIR, RefuseReason::TypeMismatch));
    }
    let parent = tgt_mount.id;
    let rel = tgt_fact.below_mount_root.clone();
    let target_visible = join_path(
        &model
            .visible_path(parent)
            .ok_or_else(|| divergence("target mount has no visible path".into()))?,
        &rel,
    );
    let copies: Vec<CopySpec> = receivers_at(model, parent, &rel);
    let parent_shared = tgt_mount.propagation.peer_group().is_some();
    Ok(Ok(Plan::Bind(BindPlan {
        parent,
        rel,
        target_visible,
        source_mount: src_mount.id,
        new_group_needed: parent_shared && src_mount.propagation.peer_group().is_none(),
        parent_shared,
        copies,
        recursive,
    })))
}

/// The propagation the primary mount, or a copy at a peer of its parent,
/// gets. All cases observed directly on the kernel: under a non-shared
/// parent the source propagation is inherited exactly; under a shared
/// parent the mount takes the source's peer group (a fresh one when the
/// source has none, even when no copy is propagated) and keeps the
/// source's master. A copy at a slave receiver gets
/// [`slave_copy_propagation`].
pub(crate) fn effective_propagation(
    source: Propagation,
    parent_shared: bool,
    new_group: Option<u64>,
) -> Propagation {
    if !parent_shared {
        return source;
    }
    let peer = source
        .peer_group()
        .or(new_group)
        .expect("shared parent with a peerless source allocates a group");
    match source.master() {
        Some(master) => Propagation::SharedSlave {
            peer,
            master: Some(master),
        },
        None => Propagation::Shared(peer),
    }
}

pub(crate) fn commit_bind(
    model: &mut Model,
    plan: BindPlan,
    observed: Observed,
    ids: &mut dyn IdSource,
    clock: &mut dyn Clock,
) -> Result<Committed, Divergence> {
    if plan.recursive {
        return Err(divergence(
            "a recursive bind is committed from a table observation (Observed::Table)".into(),
        ));
    }
    let created = match observed {
        Observed::Bind { created } => created,
        Observed::Table { .. } => {
            return Err(divergence(
                "table observation routed to the legacy bind commit".into(),
            ));
        }
        Observed::Failed(e) => {
            return Err(divergence(format!(
                "bind failed with {e} but admission predicted success"
            )));
        }
        Observed::Umount { .. } => {
            return Err(divergence(
                "bind transition observed an unmount outcome".into(),
            ));
        }
    };
    // Expected mounts: namespace-visible path -> parent model mount.
    let mut expected: Vec<(Vec<u8>, MountId, Option<usize>)> =
        Vec::with_capacity(plan.copies.len() + 1);
    expected.push((plan.target_visible.clone(), plan.parent, None));
    for (k, copy) in plan.copies.iter().enumerate() {
        expected.push((copy.visible.clone(), copy.parent, Some(k)));
        if copy.rel != plan.rel {
            return Err(divergence(
                "a propagation copy under a receiver with a different root is committed from a table observation".into(),
            ));
        }
    }
    if created.len() != expected.len() {
        return Err(divergence(format!(
            "bind created {} mounts, model predicted {}",
            created.len(),
            expected.len()
        )));
    }
    // Validate the whole observed set before changing anything.
    let mut root: Option<Vec<u8>> = None;
    let mut matched: Vec<Option<usize>> = alloc::vec![None; created.len()];
    for (i, obs) in created.iter().enumerate() {
        if !obs.root.starts_with(b"/") {
            return Err(divergence("observed bind root is not absolute".into()));
        }
        match &root {
            None => root = Some(obs.root.clone()),
            Some(r) if *r != obs.root => {
                return Err(divergence(
                    "propagation copies disagree on the bind root".into(),
                ));
            }
            _ => {}
        }
        if model.by_kernel.contains_key(&obs.kernel_mount_id)
            || created[..i]
                .iter()
                .any(|o| o.kernel_mount_id == obs.kernel_mount_id)
        {
            return Err(divergence(format!(
                "observed mount reuses kernel mount id {}",
                obs.kernel_mount_id
            )));
        }
        if !obs.mount_point.starts_with(b"/") {
            return Err(divergence("observed mount point is not absolute".into()));
        }
        let visible = &obs.mount_point;
        let Some(idx) = expected
            .iter()
            .position(|(v, parent, _)| {
                v == visible && model.mounts[parent].kernel_id == Some(obs.parent_kernel_mount_id)
            })
            .filter(|idx| matched.iter().all(|m| *m != Some(*idx)))
        else {
            return Err(divergence(format!(
                "unexpected created mount at {}",
                String::from_utf8_lossy(visible)
            )));
        };
        matched[i] = Some(idx);
    }
    let root = root.unwrap_or_default();
    // Apply.
    let src = model.mounts[&plan.source_mount].clone();
    let new_group = plan
        .new_group_needed
        .then(|| ids.next_id(IdKind::PeerGroup));
    let created_at = clock.now();
    let mut created_ids: Vec<MountId> = Vec::new();
    let mut by_expected: Vec<Option<&crate::request::ObservedMount>> =
        alloc::vec![None; expected.len()];
    for (i, obs) in created.iter().enumerate() {
        by_expected[matched[i].expect("matched")] = Some(obs);
    }
    let parent_group = model.mounts[&plan.parent].propagation.peer_group();
    let mut by_group = alloc::collections::BTreeMap::new();
    for (idx, (_, parent, copy)) in expected.iter().enumerate() {
        let obs = by_expected[idx].expect("every expected mount matched");
        let copy = copy.map(|k| &plan.copies[k]);
        let propagation = match copy {
            Some(c) if c.kind == ReceiverKind::Slave => slave_copy_propagation(
                model,
                &plan.copies,
                c,
                parent_group,
                src.propagation
                    .peer_group()
                    .or(new_group)
                    .expect("a shared parent gives the primary a peer group"),
                &mut by_group,
                ids,
            ),
            _ => effective_propagation(src.propagation, plan.parent_shared, new_group),
        };
        let id = MountId(ids.next_id(IdKind::Mount));
        let seq = model.next_seq;
        model.next_seq += 1;
        let presented_root = crate::transition::rebase(&root, &src.kernel_root, &src.root)
            .unwrap_or_else(|| root.clone());
        model.mounts.insert(
            id,
            Mount {
                id,
                kernel_id: Some(obs.kernel_mount_id),
                ns: model.mounts[parent].ns,
                parent: *parent,
                mountpoint_in_parent: plan.rel.clone(),
                root: presented_root,
                kernel_root: root.clone(),
                sb: src.sb,
                source: src.source.clone(),
                mount_options: src.mount_options.clone(),
                attrs: src.attrs,
                locks: crate::mount::MountLocks {
                    to_parent: false,
                    ..src.locks
                },
                propagation,
                state: MountState::Visible,
                created: created_at,
                seq,
            },
        );
        model.by_kernel.insert(obs.kernel_mount_id, id);
        created_ids.push(id);
    }
    Ok(Committed::simple(Ok(()), created_ids, Vec::new()))
}
