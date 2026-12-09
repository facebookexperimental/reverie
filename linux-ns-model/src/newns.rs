/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! New mount namespaces: `unshare(2)` and `clone(2)` with
//! `CLONE_NEWNS` (`mount_namespaces(7)`; the kernel's
//! `copy_mnt_ns`, `copy_tree`, `clone_mnt` and `lock_mnt_tree`).
//!
//! - The caller needs `CAP_SYS_ADMIN` in its user namespace
//!   (`EPERM`), unless `CLONE_NEWUSER` comes with it; with
//!   `CLONE_NEWUSER` a chrooted caller fails `EPERM`.
//! - The new namespace's table is a copy of the caller's whole
//!   table, unbindable mounts included, in tree order. Each copy is
//!   a new mount with a new kernel ID the observation binds. An
//!   unbindable mount's copy is private (the kernel, verified on
//!   7.1, does not copy the unbindable state).
//! - Owned by the same user namespace, copies keep their
//!   propagation: a shared mount's copy is a peer of the original
//!   (`mount_namespaces(7)`: "the new namespace's mounts are peers
//!   of the old"), slaves stay slaves of the same master.
//! - Owned by a different (less privileged) user namespace, shared
//!   copies become slaves of the original's peer group, every copy
//!   gets its atime and set `ro`/`nodev`/`nosuid`/`noexec` flags
//!   locked, and every copy but the copied tree's root is locked to
//!   its parent ("Restrictions on mount namespaces").
//! - The caller's root and working directory move to their copies
//!   (`unshare`); a cloned child starts there.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::errno;
use crate::injected::Clock;
use crate::injected::IdSource;
use crate::model::Model;
use crate::model::NsKind;
use crate::mount::Mount;
use crate::mount::MountState;
use crate::mount::Propagation;
use crate::request::CLONE_NEWNS;
use crate::request::CLONE_NEWUSER;
use crate::request::CallerContext;
use crate::request::Divergence;
use crate::request::FsRetarget;
use crate::request::MOUNT_ATTR_NODEV;
use crate::request::MOUNT_ATTR_NOEXEC;
use crate::request::MOUNT_ATTR_NOSUID;
use crate::request::MOUNT_ATTR_RDONLY;
use crate::request::NewNsRequest;
use crate::request::NsVia;
use crate::request::PathInNs;
use crate::request::Plan;
use crate::request::Refusal;
use crate::request::RefuseReason;
use crate::request::RetargetScope;
use crate::transition::Applied;
use crate::transition::TableOp;
use crate::types::MountId;
use crate::types::NsId;
use crate::types::TaskKey;

pub(crate) struct NewNsPlan {
    old_ns: NsId,
    caller_user_ns: NsId,
    new_user: bool,
    via: NsVia,
    task: TaskKey,
    root: PathInNs,
    cwd: PathInNs,
}

/// Whether the caller's root is not the namespace root (followed
/// through mounts stacked on it), as `current_chrooted` decides.
pub(crate) fn chrooted(model: &Model, caller: &CallerContext) -> bool {
    let Some(root) = model.namespace_root(caller.mount_ns) else {
        return false;
    };
    let mut top = root;
    while let Some(next) = model
        .children(top)
        .into_iter()
        .find(|c| model.mounts[c].mountpoint_in_parent.is_empty())
    {
        top = next;
    }
    !(caller.root.mount == top && caller.root.below_root.is_empty())
}

pub(crate) fn plan(
    model: &Model,
    caller: &CallerContext,
    req: &NewNsRequest,
) -> Result<Result<Plan, Refusal>, Divergence> {
    let refuse = |errno, reason| Ok(Err(Refusal { errno, reason }));
    if req.flags & CLONE_NEWNS == 0 {
        return refuse(
            errno::EPERM,
            RefuseReason::Unsupported("namespace-call-without-clone-newns"),
        );
    }
    let new_user = req.flags & CLONE_NEWUSER != 0;
    if new_user {
        if chrooted(model, caller) {
            return refuse(errno::EPERM, RefuseReason::Chrooted);
        }
    } else if !caller.cap_sys_admin_in_owner {
        return refuse(errno::EPERM, RefuseReason::NotCapable);
    }
    if model.namespace_root(caller.mount_ns).is_none() {
        return Err(Divergence::new(alloc::format!(
            "caller's mount namespace {:?} is not seeded",
            caller.mount_ns
        )));
    }
    if !model.namespaces.contains_key(&req.caller_user_ns) {
        return Err(Divergence::new(alloc::format!(
            "unknown caller user namespace {:?}",
            req.caller_user_ns
        )));
    }
    Ok(Ok(crate::transition::table_plan(
        caller.mount_ns,
        TableOp::NewNs(NewNsPlan {
            old_ns: caller.mount_ns,
            caller_user_ns: req.caller_user_ns,
            new_user,
            via: req.via,
            task: caller.task,
            root: caller.root.clone(),
            cwd: caller.cwd.clone(),
        }),
        req.via == NsVia::Clone,
    )))
}

pub(crate) fn apply(
    model: &mut Model,
    plan: &NewNsPlan,
    ids: &mut dyn IdSource,
    _clock: &mut dyn Clock,
) -> Applied {
    let new_user_ns = plan.new_user.then(|| {
        model.add_namespace(
            NsKind::User,
            Some(plan.caller_user_ns),
            Some(plan.caller_user_ns),
            ids,
        )
    });
    let owner = new_user_ns.unwrap_or(plan.caller_user_ns);
    let old = model.namespaces[&plan.old_ns].clone();
    let less_privileged = old.owner_user_ns != Some(owner);
    let new_ns = model.add_namespace(NsKind::Mount, Some(plan.old_ns), Some(owner), ids);
    let old_root = old.root_mount.expect("checked at admission");
    let order = crate::propagation::subtree_preorder(model, old_root);
    let mut map: BTreeMap<MountId, MountId> = BTreeMap::new();
    let mut created = Vec::with_capacity(order.len());
    for src_id in order {
        let src: Mount = model.mounts[&src_id].clone();
        let id = MountId(ids.next_id(crate::types::IdKind::Mount));
        let is_root = src_id == old_root;
        let parent = if is_root { id } else { map[&src.parent] };
        // An unbindable mount's copy is private: the kernel does not
        // carry the unbindable state into the new namespace (observed on
        // Linux 7.1.3: statmount reports MS_UNBINDABLE before an
        // unshare(CLONE_NEWNS) in the same user namespace and MS_PRIVATE
        // for the copy; tests/container_sequences.rs
        // `unshare_copies_an_unbindable_mount_as_private`).
        let propagation = match src.propagation {
            Propagation::Unbindable => Propagation::Private,
            Propagation::Shared(g) | Propagation::SharedSlave { peer: g, .. }
                if less_privileged =>
            {
                Propagation::Slave(Some(g))
            }
            other => other,
        };
        let mut locks = src.locks;
        // clone_mnt drops MNT_LOCKED; copy_tree restores it on
        // submounts; the copied tree's root is the namespace's
        // hidden first mount, so an attached model root is a
        // submount too.
        let submount = !is_root || old.root_attached;
        locks.to_parent = submount && src.locks.to_parent;
        if less_privileged {
            locks.atime = true;
            locks.readonly |= src.attrs & MOUNT_ATTR_RDONLY != 0;
            locks.nodev |= src.attrs & MOUNT_ATTR_NODEV != 0;
            locks.nosuid |= src.attrs & MOUNT_ATTR_NOSUID != 0;
            locks.noexec |= src.attrs & MOUNT_ATTR_NOEXEC != 0;
            locks.to_parent |= submount;
        }
        let seq = model.next_seq;
        model.next_seq += 1;
        model.mounts.insert(
            id,
            Mount {
                id,
                kernel_id: None,
                ns: new_ns,
                parent,
                propagation,
                locks,
                state: MountState::Visible,
                seq,
                ..src
            },
        );
        map.insert(src_id, id);
        created.push(id);
    }
    {
        let node = model.namespaces.get_mut(&new_ns).expect("just added");
        node.root_mount = Some(map[&old_root]);
        node.root_attached = old.root_attached;
        node.root_parent_kernel_id = None;
    }
    let scope = match plan.via {
        NsVia::Unshare => {
            model.members.insert(plan.task, new_ns);
            RetargetScope::Task(plan.task)
        }
        NsVia::Clone => RetargetScope::NewChild,
    };
    let mut retargets = Vec::new();
    for (loc, roots) in [(&plan.root, true), (&plan.cwd, false)] {
        if let Some(copy) = map.get(&loc.mount) {
            retargets.push(FsRetarget {
                scope,
                from: loc.clone(),
                to: PathInNs {
                    mount: *copy,
                    below_root: loc.below_root.clone(),
                },
                roots,
                cwds: !roots,
            });
        }
    }
    Applied {
        created,
        new_mount_ns: Some(new_ns),
        new_user_ns,
        retargets,
        observed_ns: Some(new_ns),
        copied_from: map.into_iter().map(|(src, copy)| (copy, src)).collect(),
        ..Applied::default()
    }
}
