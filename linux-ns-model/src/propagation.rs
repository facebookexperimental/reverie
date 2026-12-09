/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Propagation changes: `mount(2)` with exactly one of
//! `MS_SHARED`, `MS_PRIVATE`, `MS_SLAVE`, `MS_UNBINDABLE`, optionally
//! with `MS_REC` (`mount_namespaces(7)` "Mount propagation";
//! `sharedsubtree.rst` section 2; the kernel's `do_change_type`,
//! `change_mnt_propagation` and `do_make_slave`).
//!
//! Rules, in the kernel's order after the target lookup and the
//! capability check:
//!
//! - the target must be a mount root (`EINVAL`);
//! - the flags other than `MS_REC` and `MS_SILENT` must be exactly
//!   one propagation type (`EINVAL` otherwise);
//! - the target must be in the caller's namespace (`EINVAL`).
//!
//! Effects, applied to the target alone or, with `MS_REC`, to every
//! mount of its subtree in tree order (each step sees the previous
//! steps' results, as the kernel's loop does):
//!
//! - shared: a mount that is not shared gets a new peer group (a
//!   slave stays a slave too); unbindable is cleared;
//! - slave: a shared mount with other peers leaves its group and
//!   becomes a slave of it; the last member of a group stops being
//!   shared, stays a slave of the group's master if it had one, and
//!   hands the group's slaves to that master (or frees them); a
//!   private or unbindable mount is unchanged, so a slave of a
//!   private mount is private; a slave stays a slave of its master;
//! - private and unbindable: as slave, then the master is dropped;
//!   unbindable is set or cleared.

use alloc::vec::Vec;

use crate::errno;
use crate::injected::IdSource;
use crate::model::Model;
use crate::mount::MountState;
use crate::mount::Propagation;
use crate::request::MS_PRIVATE;
use crate::request::MS_REC;
use crate::request::MS_SHARED;
use crate::request::MS_SILENT;
use crate::request::MS_SLAVE;
use crate::request::MS_UNBINDABLE;
use crate::request::Refusal;
use crate::request::RefuseReason;
use crate::types::IdKind;
use crate::types::MountId;

/// The planned change: the target and its flags.
#[derive(Clone, Debug)]
pub(crate) struct PropagationPlan {
    pub(crate) target: MountId,
    pub(crate) kind: u64,
    pub(crate) recursive: bool,
}

/// `flags_to_propagation_type`: the single propagation type, or
/// `None` when other bits are set or not exactly one type is.
pub(crate) fn propagation_type(flags: u64) -> Option<u64> {
    let kind = flags & !(MS_REC | MS_SILENT);
    if kind & !(MS_SHARED | MS_PRIVATE | MS_SLAVE | MS_UNBINDABLE) != 0 {
        return None;
    }
    if kind == 0 || kind & (kind - 1) != 0 {
        return None;
    }
    Some(kind)
}

/// Admission after the target fact is resolved to a visible mount
/// of the caller's namespace (`target_is_root`: the target is that
/// mount's root).
pub(crate) fn plan(
    target: MountId,
    target_is_root: bool,
    flags: u64,
) -> Result<PropagationPlan, Refusal> {
    if !target_is_root {
        return Err(Refusal {
            errno: errno::EINVAL,
            reason: RefuseReason::NotMountPoint,
        });
    }
    let Some(kind) = propagation_type(flags) else {
        return Err(Refusal {
            errno: errno::EINVAL,
            reason: RefuseReason::InvalidFlags,
        });
    };
    Ok(PropagationPlan {
        target,
        kind,
        recursive: flags & MS_REC != 0,
    })
}

/// Every mount of `root`'s subtree, `root` first, in tree order
/// (children in creation order), visible mounts only.
pub(crate) fn subtree_preorder(model: &Model, root: MountId) -> Vec<MountId> {
    let mut out = Vec::new();
    let mut stack = alloc::vec![root];
    while let Some(id) = stack.pop() {
        out.push(id);
        let mut kids = model.children(id);
        kids.reverse();
        stack.extend(kids);
    }
    out
}

fn visible_peers(model: &Model, group: u64, except: MountId) -> Vec<MountId> {
    model
        .mounts
        .values()
        .filter(|m| m.id != except && m.state == MountState::Visible)
        .filter(|m| m.propagation.peer_group() == Some(group))
        .map(|m| m.id)
        .collect()
}

fn set_master(prop: Propagation, master: Option<u64>) -> Propagation {
    match (prop, master) {
        (Propagation::Slave(_), Some(m)) => Propagation::Slave(Some(m)),
        (Propagation::Slave(_), None) => Propagation::Private,
        (Propagation::SharedSlave { peer, .. }, Some(m)) => Propagation::SharedSlave {
            peer,
            master: Some(m),
        },
        (Propagation::SharedSlave { peer, .. }, None) => Propagation::Shared(peer),
        (other, _) => other,
    }
}

/// `do_make_slave`.
pub(crate) fn make_slave(model: &mut Model, id: MountId) {
    let prop = model.mounts[&id].propagation;
    let Some(group) = prop.peer_group() else {
        return;
    };
    if visible_peers(model, group, id).is_empty() {
        // Last member: the group goes; its slaves pass to the
        // group's master, or lose their master.
        let master = prop.master();
        let slaves: Vec<MountId> = model
            .mounts
            .values()
            .filter(|m| m.id != id && m.propagation.master() == Some(group))
            .map(|m| m.id)
            .collect();
        for s in slaves {
            let p = model.mounts[&s].propagation;
            model.mounts.get_mut(&s).expect("slave").propagation = set_master(p, master);
        }
        model.mounts.get_mut(&id).expect("mount").propagation = match master {
            Some(m) => Propagation::Slave(Some(m)),
            None => Propagation::Private,
        };
    } else {
        model.mounts.get_mut(&id).expect("mount").propagation = Propagation::Slave(Some(group));
    }
}

/// `change_mnt_propagation(mount, MS_PRIVATE)`, also what an
/// unmounted mount undergoes.
pub(crate) fn make_private(model: &mut Model, id: MountId) {
    make_slave(model, id);
    model.mounts.get_mut(&id).expect("mount").propagation = Propagation::Private;
}

/// Apply a planned change. Returns the mounts whose propagation
/// changed.
pub(crate) fn apply(
    model: &mut Model,
    plan: &PropagationPlan,
    ids: &mut dyn IdSource,
) -> Vec<MountId> {
    let scope = if plan.recursive {
        subtree_preorder(model, plan.target)
    } else {
        alloc::vec![plan.target]
    };
    let before: Vec<Propagation> = scope
        .iter()
        .map(|id| model.mounts[id].propagation)
        .collect();
    if plan.kind == MS_SHARED {
        for id in &scope {
            let prop = model.mounts[id].propagation;
            if prop.peer_group().is_some() {
                continue;
            }
            let g = ids.next_id(IdKind::PeerGroup);
            model.mounts.get_mut(id).expect("mount").propagation = match prop.master() {
                Some(m) => Propagation::SharedSlave {
                    peer: g,
                    master: Some(m),
                },
                None => Propagation::Shared(g),
            };
        }
    } else {
        for id in &scope {
            make_slave(model, *id);
            if plan.kind != MS_SLAVE {
                let mut m = model.mounts.get_mut(id).expect("mount");
                m.propagation = if plan.kind == MS_UNBINDABLE {
                    Propagation::Unbindable
                } else {
                    Propagation::Private
                };
            }
        }
    }
    scope
        .iter()
        .zip(before)
        .filter(|(id, b)| model.mounts[id].propagation != *b)
        .map(|(id, _)| *id)
        .collect()
}
