/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Unmounts: admission and commit for `umount2(2)`.
//!
//! Rules applied here, each verified against the kernel:
//!
//! - unknown flag bits fail with `EINVAL` before the lookup
//!   (`ksys_umount`);
//! - the target is looked up with `LOOKUP_MOUNTPOINT`, so the walk
//!   steps onto the topmost mount stacked where it ends
//!   (`handle_lookup_down`), wherever that is;
//! - then `can_umount`'s order: the caller needs `CAP_SYS_ADMIN` in
//!   the owning user namespace (`EPERM`); the target must be a mount
//!   root (`EINVAL`; with `UMOUNT_NOFOLLOW` a final symlink is the
//!   target itself, never one), of the caller's namespace (`EINVAL`),
//!   and not locked to its parent (`EINVAL`); `MNT_FORCE` needs
//!   `CAP_SYS_ADMIN` over the superblock's user namespace (`EPERM`);
//! - then `do_umount`'s: `MNT_EXPIRE` on the caller's root mount or
//!   with `MNT_DETACH` or `MNT_FORCE` is `EINVAL`, and otherwise valid
//!   Linux the model does not cover (it needs the kernel's expiry
//!   bookkeeping), so it is refused by name; the caller's root mount
//!   without `MNT_DETACH` is remounted read-only instead
//!   (`do_umount_root`), which the model does not cover either; the
//!   root mount of a namespace fails with `EINVAL`;
//! - a busy mount fails with `EBUSY`. Submounts make a
//!   non-detach unmount busy in a way the model can prove, so a
//!   reported success there is a divergence; open descriptors
//!   make it busy in a way only the kernel can know, so `EBUSY`
//!   is a predicted-acceptable outcome and the guest receives it
//!   with the model unchanged;
//! - under a shared parent the unmount propagates to the
//!   counterpart mounts under the parent's peers and slaves
//!   (`sharedsubtree.rst`); `MNT_DETACH` detaches each victim's
//!   whole subtree, whose records stay for descriptor lookups.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::vec::Vec;

use crate::errno;
use crate::model::Model;
use crate::mount::MountState;
use crate::request::CallerContext;
use crate::request::Committed;
use crate::request::Divergence;
use crate::request::IdentifiedPath;
use crate::request::MNT_DETACH;
use crate::request::MNT_EXPIRE;
use crate::request::Observed;
use crate::request::Plan;
use crate::request::Refusal;
use crate::request::RefuseReason;
use crate::request::UMOUNT_KNOWN_MASK;
use crate::request::UMOUNT_NOFOLLOW;
use crate::request::UmountRequest;
use crate::types::MountId;

/// A surviving overmount of a propagated victim, with the parent and the
/// mount point it slides to (`reparent`).
pub(crate) type Reparent = (MountId, MountId, Vec<u8>);

pub(crate) struct UmountPlan {
    pub(crate) victims: Vec<MountId>,
    pub(crate) removed: Vec<MountId>,
    /// Surviving overmounts of propagated victims, each with where it
    /// slides to.
    pub(crate) reparents: Vec<Reparent>,
    pub(crate) detach: bool,
    pub(crate) success_possible: bool,
}

fn refuse(errno: crate::Errno, reason: RefuseReason) -> Result<Plan, Refusal> {
    Err(Refusal { errno, reason })
}

fn divergence(detail: alloc::string::String) -> Divergence {
    Divergence::new(detail)
}

fn subtree(model: &Model, root: MountId, out: &mut Vec<MountId>) {
    out.push(root);
    for child in model.children(root) {
        subtree(model, child, out);
    }
}

pub(crate) fn plan_umount(
    model: &Model,
    caller: &CallerContext,
    req: &UmountRequest,
    facts: &[IdentifiedPath],
) -> Result<Result<Plan, Refusal>, Divergence> {
    if facts.len() != 1 {
        return Err(divergence(format!(
            "unmount admission needs 1 identified operand, got {}",
            facts.len()
        )));
    }
    // ksys_umount (fs/namespace.c): flag validity, then the lookup (whose
    // errno `transition::plan` returns), then path_umount's checks.
    if req.flags & !UMOUNT_KNOWN_MASK != 0 {
        return Ok(refuse(errno::EINVAL, RefuseReason::InvalidFlags));
    }
    // can_umount: may_mount first.
    if !caller.cap_sys_admin_in_owner {
        return Ok(refuse(errno::EPERM, RefuseReason::NotCapable));
    }
    let fact = &facts[0];
    let Some(identified) = model.mount_by_kernel(fact.kernel_mount_id) else {
        return Err(divergence(format!(
            "target fact names unknown kernel mount id {}",
            fact.kernel_mount_id
        )));
    };
    if fact.is_mount_root && !fact.below_mount_root.is_empty() {
        return Err(divergence(
            "target fact claims a mount root below the mount root".into(),
        ));
    }
    if req.flags & UMOUNT_NOFOLLOW != 0 && fact.final_is_symlink {
        // The path is the link itself, on which nothing is mounted.
        return Ok(refuse(errno::EINVAL, RefuseReason::NoFollowFinalSymlink));
    }
    // `ksys_umount` looks its path up with LOOKUP_MOUNTPOINT: after the walk,
    // `path_lookupat` calls `handle_lookup_down`, which steps onto the
    // topmost mount stacked at the final position (`step_into`,
    // `traverse_mounts`, fs/namei.c), wherever the walk ended. A walk that
    // ends in "." or "..", at the caller's root, or at a working directory
    // a later mount covered (`cd /mnt; mount -t tmpfs t /mnt; umount .`)
    // crosses no mount by itself, so the identified object can be a mount
    // root with mounts stacked on it (the old root after
    // `pivot_root(".", ".")`, which `umount2(".", MNT_DETACH)` detaches), or
    // a directory with a mount on it.
    let stacked = mounted_at(model, identified, &fact.below_mount_root);
    let victim_id = stacked.unwrap_or(identified);
    let victim = &model.mounts[&victim_id];
    // can_umount: path_mounted, check_mnt, MNT_LOCKED.
    if !fact.is_mount_root && stacked.is_none() {
        return Ok(refuse(errno::EINVAL, RefuseReason::NotMountPoint));
    }
    // `check_mnt`: a mount outside the caller's namespace, such as one a lazy
    // unmount detached while the caller's working directory stayed on it
    // (container runtimes unmount `.` twice after `pivot_root(".", ".")`),
    // is EINVAL.
    if victim.ns != caller.mount_ns || victim.state != MountState::Visible {
        return Ok(refuse(errno::EINVAL, RefuseReason::NotInNamespace));
    }
    if victim.locks.to_parent {
        return Ok(refuse(errno::EINVAL, RefuseReason::LockedMount));
    }
    // can_umount: MNT_FORCE needs CAP_SYS_ADMIN over the superblock's user
    // namespace (the owner of the caller's mount namespace standing for its
    // user namespace).
    if req.flags & crate::request::MNT_FORCE != 0 {
        let sb_owner = model.superblocks[&victim.sb].owner_user_ns;
        let caller_user = model
            .namespaces
            .get(&caller.mount_ns)
            .and_then(|n| n.owner_user_ns);
        if !caller_user.is_some_and(|u| model.capable_over(sb_owner, u)) {
            return Ok(refuse(errno::EPERM, RefuseReason::SuperblockNotCapable));
        }
    }
    // do_umount: MNT_EXPIRE, then the caller's root mount, then a mount
    // without a parent.
    let detach = req.flags & MNT_DETACH != 0;
    let callers_root = victim_id == caller.root.mount;
    if req.flags & MNT_EXPIRE != 0 {
        return Ok(
            if callers_root || req.flags & (MNT_DETACH | crate::request::MNT_FORCE) != 0 {
                refuse(errno::EINVAL, RefuseReason::InvalidFlags)
            } else {
                refuse(errno::EPERM, RefuseReason::Unsupported("mnt-expire"))
            },
        );
    }
    if callers_root && !detach {
        // `do_umount_root`: Linux remounts the superblock read-only, whose
        // outcome depends on open files the model does not see.
        return Ok(refuse(
            errno::EPERM,
            RefuseReason::Unsupported("umount-caller-root"),
        ));
    }
    if victim.parent == victim.id {
        return Ok(refuse(errno::EINVAL, RefuseReason::NamespaceRoot));
    }
    // `umount_tree`: the unmount takes the victim, with its whole subtree
    // under MNT_DETACH (a victim with submounts is busy otherwise), and
    // then what propagation adds (`propagate_umount`).
    let mut set: Vec<MountId> = Vec::new();
    if detach {
        subtree(model, victim_id, &mut set);
    } else {
        set.push(victim_id);
    }
    let success_possible = detach || model.children(victim_id).is_empty();
    let (propagated, reparents) = propagate_umount(model, &set);
    let mut victims: Vec<MountId> = alloc::vec![victim_id];
    victims.extend(propagated.iter().copied());
    let mut removed = set;
    removed.extend(propagated);
    Ok(Ok(Plan::Umount(UmountPlan {
        victims,
        removed,
        reparents,
        detach,
        success_possible,
    })))
}

/// Linux's `propagate_umount` (fs/pnode.c as rewritten for 6.16;
/// Documentation/filesystems/propagate_umount.txt): the mounts an unmount
/// of `set` takes besides `set` itself, and where each surviving overmount
/// of one of them slides to.
///
/// - Candidates (`gather_candidates`): for each member of `set`, what each
///   mount in the propagation tree of its parent has attached at the
///   member's mount point itself (`__lookup_mnt`, not what is stacked on
///   it), where that place is below the receiver's root.
/// - Trimming (`trim_one`, `trim_ancestors`): a candidate is taken only if
///   no surviving mount would end up attached inside it at any place but
///   its root. A surviving mount on a candidate's root (a mount a
///   propagation tucked there) does not stop it: it slides down.
/// - Locks (`handle_locked`): a candidate locked to its parent is taken
///   only together with that parent, so that nothing it hides is revealed.
/// - Reparenting (`reparent`): each surviving overmount of a taken
///   candidate slides to where the bottom of the taken stack below it was
///   attached.
fn propagate_umount(model: &Model, set: &[MountId]) -> (Vec<MountId>, Vec<Reparent>) {
    let in_set: BTreeSet<MountId> = set.iter().copied().collect();
    let mut candidates: Vec<MountId> = Vec::new();
    for member in set {
        let mm = &model.mounts[member];
        if mm.parent == *member {
            continue;
        }
        let point = crate::model::join_path(
            &model.mounts[&mm.parent].kernel_root,
            &mm.mountpoint_in_parent,
        );
        for receiver in model.propagation_tree(mm.parent) {
            let Some(rel) =
                crate::model::relative_below(&model.mounts[&receiver].kernel_root, &point)
            else {
                continue;
            };
            if let Some(child) = model.attached_at(receiver, &rel)
                && !in_set.contains(&child)
                && !candidates.contains(&child)
            {
                candidates.push(child);
            }
        }
    }
    // Trim to a fixed point: `taken` holds the candidates still to go.
    let mut taken: BTreeSet<MountId> = candidates.iter().copied().collect();
    let survives =
        |taken: &BTreeSet<MountId>, m: MountId| !in_set.contains(&m) && !taken.contains(&m);
    // Whether a surviving mount ends up in the place of `child`: it
    // survives itself, or it goes while something on it survives.
    fn carries(
        model: &Model,
        child: MountId,
        survives: &dyn Fn(MountId) -> bool,
        depth: usize,
    ) -> bool {
        if survives(child) {
            return true;
        }
        if depth > 1_000 {
            return true;
        }
        model.children(child).into_iter().any(|n| {
            survives(n)
                || (model.mounts[&n].mountpoint_in_parent.is_empty()
                    && carries(model, n, survives, depth + 1))
        })
    }
    loop {
        let mut excluded = Vec::new();
        for &c in &candidates {
            if !taken.contains(&c) {
                continue;
            }
            let survives_now = |m: MountId| survives(&taken, m);
            let blocked = model.children(c).into_iter().any(|n| {
                !in_set.contains(&n)
                    && !model.mounts[&n].mountpoint_in_parent.is_empty()
                    && carries(model, n, &survives_now, 0)
            });
            if blocked {
                excluded.push(c);
            }
        }
        if excluded.is_empty() {
            break;
        }
        for c in excluded {
            taken.remove(&c);
        }
    }
    // Locks: a locked candidate goes only with its parent.
    fn goes(
        model: &Model,
        m: MountId,
        in_set: &BTreeSet<MountId>,
        taken: &BTreeSet<MountId>,
        depth: usize,
    ) -> bool {
        if in_set.contains(&m) {
            return true;
        }
        if !taken.contains(&m) || depth > 1_000 {
            return false;
        }
        let mm = &model.mounts[&m];
        !mm.locks.to_parent || (mm.parent != m && goes(model, mm.parent, in_set, taken, depth + 1))
    }
    let propagated: Vec<MountId> = candidates
        .iter()
        .copied()
        .filter(|c| goes(model, *c, &in_set, &taken, 0))
        .collect();
    let gone: BTreeSet<MountId> = in_set.iter().chain(propagated.iter()).copied().collect();
    let mut reparents: Vec<Reparent> = Vec::new();
    for &u in &propagated {
        let Some(over) = model.attached_at(u, b"") else {
            continue;
        };
        if gone.contains(&over) {
            continue;
        }
        let mut at = over;
        let (mut parent, mut point);
        loop {
            let am = &model.mounts[&at];
            point = am.mountpoint_in_parent.clone();
            parent = am.parent;
            if !gone.contains(&parent) || parent == at {
                break;
            }
            at = parent;
        }
        reparents.push((over, parent, point));
    }
    (propagated, reparents)
}

pub(crate) fn commit_umount(
    model: &mut Model,
    plan: UmountPlan,
    observed: Observed,
) -> Result<Committed, Divergence> {
    let removed_kernel_ids = match observed {
        Observed::Failed(e) => {
            return if e == errno::EBUSY {
                Ok(Committed::simple(Err(errno::EBUSY), Vec::new(), Vec::new()))
            } else {
                Err(divergence(format!(
                    "unmount failed with {e} but admission predicted success or EBUSY"
                )))
            };
        }
        Observed::Umount { removed_kernel_ids } => removed_kernel_ids,
        Observed::Bind { .. } => {
            return Err(divergence(
                "unmount transition observed a bind outcome".into(),
            ));
        }
        Observed::Table { .. } => {
            return Err(divergence(
                "table observation routed to the legacy unmount commit".into(),
            ));
        }
    };
    if !plan.success_possible {
        return Err(divergence(
            "unmount reported success but the model proves a victim busy with submounts".into(),
        ));
    }
    let expected: BTreeSet<u64> = plan
        .removed
        .iter()
        .filter_map(|id| model.mounts[id].kernel_id)
        .collect();
    let observed_set: BTreeSet<u64> = removed_kernel_ids.iter().copied().collect();
    if observed_set.len() != removed_kernel_ids.len() || observed_set != expected {
        return Err(divergence(format!(
            "unmount removed {removed_kernel_ids:?}, model predicted {:?}",
            expected.iter().collect::<Vec<_>>()
        )));
    }
    apply_umount(model, &plan);
    Ok(Committed::simple(Ok(()), Vec::new(), plan.victims))
}

/// Apply a planned unmount: every removed mount leaves propagation
/// (Linux makes unmounted mounts private, handing the slaves of a
/// group that loses its last member to that group's master), then
/// is detached (record kept for descriptor lookups) or deleted.
pub(crate) fn apply_umount(model: &mut Model, plan: &UmountPlan) {
    for (over, parent, point) in &plan.reparents {
        let mut m = model.mounts.get_mut(over).expect("planned overmount");
        m.parent = *parent;
        m.mountpoint_in_parent = point.clone();
    }
    for id in &plan.removed {
        crate::propagation::make_private(model, *id);
    }
    if plan.detach {
        for id in &plan.removed {
            model.mounts.get_mut(id).expect("planned").state = MountState::Detached;
        }
    } else {
        for id in &plan.removed {
            let mount = model.mounts.remove(id).expect("planned");
            if let Some(k) = mount.kernel_id {
                model.by_kernel.remove(&k);
            }
        }
    }
}

/// The mount `handle_lookup_down` steps onto at (`mount`, `below`), a
/// position the walk reached without crossing a mount: the topmost mount
/// stacked there, or `None` when nothing is mounted there.
fn mounted_at(model: &Model, mount: MountId, below: &[u8]) -> Option<MountId> {
    if below.is_empty() {
        let top = topmost_stacked(model, mount);
        return (top != mount).then_some(top);
    }
    model
        .children(mount)
        .into_iter()
        .rev()
        .find(|c| model.mounts[c].mountpoint_in_parent == below)
        .map(|c| topmost_stacked(model, c))
}

/// The topmost mount stacked on the root of `mount` (each mounted on the
/// root of the one below it), or `mount` itself when none is.
fn topmost_stacked(model: &Model, mut mount: MountId) -> MountId {
    while let Some(above) = model
        .children(mount)
        .into_iter()
        .rev()
        .find(|c| model.mounts[c].mountpoint_in_parent.is_empty())
    {
        mount = above;
    }
    mount
}
