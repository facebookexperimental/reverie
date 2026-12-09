/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! `pivot_root(2)`: admission in the kernel's order of checks and
//! the resulting move of the caller's root mount.
//!
//! Checks (`pivot_root(2)` ERRORS; `fs/namespace.c`), in order:
//! `EPERM` without `CAP_SYS_ADMIN`; the *new_root* and *put_old*
//! lookups (each must be a directory: `ENOTDIR`); `EINVAL` if
//! *put_old*'s mount, *new_root*'s parent or the current root's
//! parent is shared; `EINVAL` if either is outside the caller's
//! namespace or *new_root*'s mount is locked to its parent; `EBUSY`
//! if *new_root* or *put_old* is on the current root mount;
//! `EINVAL` if the current root is not a mount root or not
//! attached, if *new_root* is not a mount root or not attached, if
//! *put_old* is not at or under *new_root*, or if *new_root* is not
//! under the current root.
//!
//! Effect: *new_root*'s mount takes the current root mount's place,
//! and the current root mount is mounted at *put_old*. Every task
//! whose root or working directory was the old root moves to the
//! new root (the consumer applies the returned
//! [`crate::FsRetarget`]). A lock to the parent moves with the root
//! position.

use alloc::vec::Vec;

use crate::Errno;
use crate::errno;
use crate::model::Model;
use crate::request::CallerContext;
use crate::request::Divergence;
use crate::request::FsRetarget;
use crate::request::IdentifiedPath;
use crate::request::PathInNs;
use crate::request::PivotRootRequest;
use crate::request::Plan;
use crate::request::Refusal;
use crate::request::RefuseReason;
use crate::request::RetargetScope;
use crate::transition::Applied;
use crate::transition::TableOp;
use crate::types::FileType;
use crate::types::MountId;
use crate::types::NsId;

pub(crate) struct PivotPlan {
    ns: NsId,
    new_mnt: MountId,
    root_mnt: MountId,
    old_mnt: MountId,
    put_old_rel: Vec<u8>,
}

fn is_ancestor(model: &Model, anc: MountId, mut m: MountId) -> bool {
    for _ in 0..=model.mounts.len() {
        if m == anc {
            return true;
        }
        let p = model.mounts[&m].parent;
        if p == m {
            return false;
        }
        m = p;
    }
    false
}

fn parent_shared(model: &Model, m: MountId) -> bool {
    let mm = &model.mounts[&m];
    // The parent of a namespace root is the namespace's hidden
    // first mount; the model treats it as not shared (a kernel that
    // disagrees fails the call, which the commit reports).
    mm.parent != m && model.mounts[&mm.parent].propagation.peer_group().is_some()
}

pub(crate) fn plan(
    model: &Model,
    caller: &CallerContext,
    _req: &PivotRootRequest,
    new_root: &Result<IdentifiedPath, Errno>,
    put_old: &Result<IdentifiedPath, Errno>,
) -> Result<Result<Plan, Refusal>, Divergence> {
    let refuse = |errno, reason| Ok(Err(Refusal { errno, reason }));
    if !caller.cap_sys_admin_in_owner {
        return refuse(errno::EPERM, RefuseReason::NotCapable);
    }
    let new = match new_root {
        Ok(f) if f.file_type != FileType::Directory => {
            return refuse(errno::ENOTDIR, RefuseReason::NotDirectory);
        }
        Ok(f) => f,
        Err(e) => return refuse(*e, RefuseReason::PathLookup),
    };
    let old = match put_old {
        Ok(f) if f.file_type != FileType::Directory => {
            return refuse(errno::ENOTDIR, RefuseReason::NotDirectory);
        }
        Ok(f) => f,
        Err(e) => return refuse(*e, RefuseReason::PathLookup),
    };
    let new_mnt = match crate::transition::resolve_in_ns(model, caller, new, "new_root")? {
        Ok(id) => id,
        Err(r) => return Ok(Err(r)),
    };
    let old_mnt = match crate::transition::resolve_in_ns(model, caller, old, "put_old")? {
        Ok(id) => id,
        Err(r) => return Ok(Err(r)),
    };
    let root_mnt = caller.root.mount;
    let Some(root_m) = model.mounts.get(&root_mnt) else {
        return Err(Divergence {
            detail: alloc::format!("caller root mount {root_mnt:?} is unknown"),
        });
    };
    if model.mounts[&old_mnt].propagation.peer_group().is_some()
        || parent_shared(model, new_mnt)
        || parent_shared(model, root_mnt)
    {
        return refuse(errno::EINVAL, RefuseReason::SharedPropagation);
    }
    if root_m.ns != caller.mount_ns {
        return refuse(errno::EINVAL, RefuseReason::NotInNamespace);
    }
    if model.mounts[&new_mnt].locks.to_parent {
        return refuse(errno::EINVAL, RefuseReason::LockedMount);
    }
    if new_mnt == root_mnt || old_mnt == root_mnt {
        return refuse(errno::EBUSY, RefuseReason::PivotBusy);
    }
    let attached = |m: MountId| {
        let mm = &model.mounts[&m];
        mm.parent != m || model.namespaces[&mm.ns].root_attached
    };
    if !caller.root.below_root.is_empty() || !attached(root_mnt) {
        return refuse(errno::EINVAL, RefuseReason::PivotInvalid);
    }
    if !(new.is_mount_root && new.below_mount_root.is_empty()) || !attached(new_mnt) {
        return refuse(errno::EINVAL, RefuseReason::PivotInvalid);
    }
    if !is_ancestor(model, new_mnt, old_mnt) || !is_ancestor(model, root_mnt, new_mnt) {
        return refuse(errno::EINVAL, RefuseReason::PivotInvalid);
    }
    Ok(Ok(crate::transition::table_plan(
        caller.mount_ns,
        TableOp::Pivot(PivotPlan {
            ns: caller.mount_ns,
            new_mnt,
            root_mnt,
            old_mnt,
            put_old_rel: old.below_mount_root.clone(),
        }),
        false,
    )))
}

pub(crate) fn apply(model: &mut Model, plan: &PivotPlan) -> Applied {
    let (n, r, o) = (plan.new_mnt, plan.root_mnt, plan.old_mnt);
    let root_parent = model.mounts[&r].parent;
    let root_at = model.mounts[&r].mountpoint_in_parent.clone();
    let r_is_ns_root = root_parent == r;
    // The old root goes under put_old.
    {
        let mut rm = model.mounts.get_mut(&r).expect("root");
        rm.parent = o;
        rm.mountpoint_in_parent = plan.put_old_rel.clone();
    }
    let lock_moves = model.mounts[&r].locks.to_parent;
    if lock_moves {
        model.mounts.get_mut(&r).expect("root").locks.to_parent = false;
    }
    // The new root takes the old root's place.
    {
        let mut nm = model.mounts.get_mut(&n).expect("new root");
        if r_is_ns_root {
            nm.parent = n;
            nm.mountpoint_in_parent = Vec::new();
        } else {
            nm.parent = root_parent;
            nm.mountpoint_in_parent = root_at;
        }
        if lock_moves {
            nm.locks.to_parent = true;
        }
    }
    if r_is_ns_root {
        model.namespaces.get_mut(&plan.ns).expect("ns").root_mount = Some(n);
    }
    let from = PathInNs {
        mount: r,
        below_root: Vec::new(),
    };
    let to = PathInNs {
        mount: n,
        below_root: Vec::new(),
    };
    Applied {
        changed: alloc::vec![n, r],
        retargets: alloc::vec![FsRetarget {
            scope: RetargetScope::AllTasks,
            from,
            to,
            roots: true,
            cwds: true,
        }],
        observed_ns: Some(plan.ns),
        ..Applied::default()
    }
}
