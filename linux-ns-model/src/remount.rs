/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Remounts: `mount(2)` with `MS_REMOUNT`, with or without
//! `MS_BIND` (`mount(2)` "Remounting an existing mount"; the
//! kernel's `do_reconfigure_mnt`, `do_remount`,
//! `can_change_locked_flags` and `set_mount_attributes`).
//!
//! Both forms, after the target lookup and the capability check:
//! the target must be in the caller's namespace (`EINVAL`) and be a
//! mount root (`EINVAL`), and may not clear a per-mount flag a more
//! privileged namespace locked, nor change a locked atime mode
//! (`EPERM`). The per-mount flags then become exactly the requested
//! ones (`ro`, `nosuid`, `nodev`, `noexec`, `nodiratime`,
//! `nosymfollow`, and the atime mode, which a remount naming no
//! atime flag keeps). Making a mount read-only can fail `EBUSY`
//! while files are open for writing: only the kernel knows, so the
//! guest receives it with the model unchanged.
//!
//! Without `MS_BIND` the superblock is reconfigured too: the caller
//! needs `CAP_SYS_ADMIN` over the superblock's user namespace
//! (`EPERM`), and its read-only state follows `MS_RDONLY`. New
//! filesystem options in *data* are refused by name in this version
//! (their effect is filesystem-specific).

use alloc::vec::Vec;

use crate::errno;
use crate::model::Model;
use crate::mount::MountLocks;
use crate::request::MOUNT_ATTR__ATIME;
use crate::request::MOUNT_ATTR_NODEV;
use crate::request::MOUNT_ATTR_NODIRATIME;
use crate::request::MOUNT_ATTR_NOEXEC;
use crate::request::MOUNT_ATTR_NOSUID;
use crate::request::MOUNT_ATTR_RDONLY;
use crate::request::MS_RDONLY;
use crate::request::Refusal;
use crate::request::RefuseReason;
use crate::types::MountId;
use crate::types::NsId;

pub(crate) struct RemountPlan {
    pub(crate) target: MountId,
    pub(crate) attrs: u64,
    /// For a plain remount: the superblock's new read-only state.
    pub(crate) sb_readonly: Option<bool>,
}

/// `can_change_locked_flags`.
pub(crate) fn locks_allow(locks: MountLocks, old: u64, new: u64) -> bool {
    let keeps = |locked: bool, bit: u64| !locked || new & bit != 0;
    keeps(locks.readonly, MOUNT_ATTR_RDONLY)
        && keeps(locks.nodev, MOUNT_ATTR_NODEV)
        && keeps(locks.nosuid, MOUNT_ATTR_NOSUID)
        && keeps(locks.noexec, MOUNT_ATTR_NOEXEC)
        && (!locks.atime
            || old & (MOUNT_ATTR__ATIME | MOUNT_ATTR_NODIRATIME)
                == new & (MOUNT_ATTR__ATIME | MOUNT_ATTR_NODIRATIME))
}

fn owns(model: &Model, owner: Option<NsId>, user: NsId) -> bool {
    // Whether `user` is `owner` or a descendant of it.
    let Some(owner) = owner else {
        return false;
    };
    let mut cur = Some(user);
    for _ in 0..=model.namespaces.len() {
        match cur {
            Some(u) if u == owner => return true,
            Some(u) => cur = model.namespaces.get(&u).and_then(|n| n.parent),
            None => return false,
        }
    }
    false
}

/// Admission after the target resolved to a visible mount of the
/// caller's namespace.
pub(crate) fn plan(
    model: &Model,
    caller_ns: NsId,
    target: MountId,
    target_is_root: bool,
    flags: u64,
    bind: bool,
    data: Option<&[u8]>,
) -> Result<RemountPlan, Refusal> {
    let refuse = |errno, reason| Err(Refusal { errno, reason });
    if !target_is_root {
        return refuse(errno::EINVAL, RefuseReason::NotMountPoint);
    }
    let m = &model.mounts[&target];
    let attrs = crate::attrs::requested_attrs(flags, Some(m.attrs));
    if !locks_allow(m.locks, m.attrs, attrs) {
        return refuse(errno::EPERM, RefuseReason::LockedFlags);
    }
    if bind {
        return Ok(RemountPlan {
            target,
            attrs,
            sb_readonly: None,
        });
    }
    let sb = &model.superblocks[&m.sb];
    let ns_owner = model.namespaces[&caller_ns].owner_user_ns;
    let capable = match (sb.owner_user_ns, ns_owner) {
        (Some(sb_owner), Some(ns_owner)) => owns(model, Some(sb_owner), ns_owner),
        _ => false,
    };
    if !capable {
        return refuse(errno::EPERM, RefuseReason::SuperblockNotCapable);
    }
    if data.is_some_and(|d| !d.is_empty()) {
        return refuse(
            errno::EPERM,
            RefuseReason::Unsupported("remount-filesystem-options"),
        );
    }
    Ok(RemountPlan {
        target,
        attrs,
        sb_readonly: Some(flags & MS_RDONLY != 0),
    })
}

/// Whether the remount makes a writable mount read-only (the case
/// the kernel can refuse with `EBUSY`).
pub(crate) fn may_be_busy(model: &Model, plan: &RemountPlan) -> bool {
    let m = &model.mounts[&plan.target];
    let to_ro = plan.attrs & MOUNT_ATTR_RDONLY != 0 && m.attrs & MOUNT_ATTR_RDONLY == 0;
    to_ro || plan.sb_readonly == Some(true)
}

/// Apply: per-mount flags, and the superblock's read-only state.
pub(crate) fn apply(model: &mut Model, plan: &RemountPlan) -> Vec<MountId> {
    let m = model.mounts.get_mut(&plan.target).expect("target");
    m.attrs = plan.attrs;
    m.mount_options = crate::attrs::render_mount_options(plan.attrs);
    if let Some(ro) = plan.sb_readonly {
        let sb = m.sb;
        let opts = &mut model
            .superblocks
            .get_mut(&sb)
            .expect("sb")
            .facts
            .super_options;
        let rest: Vec<u8> = match opts.iter().position(|b| *b == b',') {
            Some(i) if matches!(&opts[..i], b"ro" | b"rw") => opts[i..].to_vec(),
            None if matches!(&opts[..], b"ro" | b"rw") => Vec::new(),
            _ => {
                let mut r = alloc::vec![b','];
                r.extend_from_slice(opts);
                r
            }
        };
        let mut new: Vec<u8> = if ro { b"ro".to_vec() } else { b"rw".to_vec() };
        new.extend_from_slice(&rest);
        *opts = new;
    }
    alloc::vec![plan.target]
}
