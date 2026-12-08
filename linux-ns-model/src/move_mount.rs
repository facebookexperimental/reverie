/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! `mount(2)` with `MS_MOVE` (the kernel's `do_move_mount_old` and
//! `do_move_mount`).
//!
//! After the target lookup and the capability check, in order: an
//! empty or NULL source is `EINVAL`, then the source lookup; the
//! source must be a visible mount of the caller's namespace that has
//! a parent and is not locked to it, the target must be in the
//! caller's namespace, and the source's parent must not be shared
//! (each `EINVAL`); the source must be a mount root (`EINVAL`); source
//! and target must agree on being directories (`EINVAL`, not
//! `ENOTDIR`); a tree with an unbindable mount may not move under a
//! shared mount (`EINVAL`); and the target may not be inside the
//! moved tree (`ELOOP`). The moved mount keeps its subtree and goes
//! on top of whatever is mounted at the target. Moving under a
//! shared destination (which makes the moved tree shared and
//! propagates copies) is refused by name in this version.

use alloc::vec::Vec;

use crate::errno;
use crate::model::Model;
use crate::mount::Propagation;
use crate::request::IdentifiedPath;
use crate::request::Refusal;
use crate::request::RefuseReason;
use crate::types::FileType;
use crate::types::MountId;

pub(crate) struct MovePlan {
    pub(crate) moved: MountId,
    pub(crate) dest: MountId,
    pub(crate) rel: Vec<u8>,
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

/// Admission after both facts resolved to visible mounts of the
/// caller's namespace.
pub(crate) fn plan(
    model: &Model,
    moved: MountId,
    src: &IdentifiedPath,
    dest: MountId,
    tgt: &IdentifiedPath,
) -> Result<MovePlan, Refusal> {
    let refuse = |errno, reason| Err(Refusal { errno, reason });
    let m = &model.mounts[&moved];
    if m.parent == moved {
        return refuse(errno::EINVAL, RefuseReason::NamespaceRoot);
    }
    if m.locks.to_parent {
        return refuse(errno::EINVAL, RefuseReason::LockedMount);
    }
    if model.mounts[&m.parent].propagation.peer_group().is_some() {
        return refuse(errno::EINVAL, RefuseReason::SharedPropagation);
    }
    if !(src.is_mount_root && src.below_mount_root.is_empty()) {
        return refuse(errno::EINVAL, RefuseReason::NotMountPoint);
    }
    if (src.file_type == FileType::Directory) != (tgt.file_type == FileType::Directory) {
        return refuse(errno::EINVAL, RefuseReason::TypeMismatch);
    }
    let tree = crate::propagation::subtree_preorder(model, moved);
    let dest_shared = model.mounts[&dest].propagation.peer_group().is_some();
    if dest_shared
        && tree
            .iter()
            .any(|id| model.mounts[id].propagation == Propagation::Unbindable)
    {
        return refuse(errno::EINVAL, RefuseReason::UnbindableInTree);
    }
    if is_ancestor(model, moved, dest) {
        return refuse(errno::ELOOP, RefuseReason::MountLoop);
    }
    if dest_shared {
        return refuse(errno::EPERM, RefuseReason::Unsupported("move-under-shared"));
    }
    Ok(MovePlan {
        moved,
        dest,
        rel: tgt.below_mount_root.clone(),
    })
}

pub(crate) fn apply(model: &mut Model, plan: &MovePlan) -> Vec<MountId> {
    let m = model.mounts.get_mut(&plan.moved).expect("moved");
    m.parent = plan.dest;
    m.mountpoint_in_parent = plan.rel.clone();
    alloc::vec![plan.moved]
}
