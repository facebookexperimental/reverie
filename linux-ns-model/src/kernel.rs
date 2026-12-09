/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Comparing the model with one kernel reading of a mount
//! namespace ([`KernelMount`] rows from `listmount(2)` and
//! `statmount(2)`), and binding the kernel's IDs to mounts the model
//! created without one.
//!
//! Correlation is through identifier mappings, never through raw
//! values: unique kernel mount IDs are bound to model mounts for
//! life; kernel peer-group numbers (which the kernel reuses) and
//! superblock labels are related to the model's groups and
//! superblocks by a bijection built fresh for each table. A row the
//! model cannot account for, or a model mount missing from the
//! table, is a divergence.

use alloc::collections::BTreeMap;
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::model::Model;
use crate::mount::Mount;
use crate::mount::MountState;
use crate::mount::Propagation;
use crate::request::Divergence;
use crate::request::KernelMount;
use crate::request::MOUNT_ATTR_MODELED;
use crate::types::MountId;
use crate::types::NsId;
use crate::types::SbId;

fn divergence(detail: String) -> Divergence {
    Divergence::new(detail)
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// A kernel row's propagation with its group numbers as labels.
pub(crate) fn propagation_of(row: &KernelMount) -> Propagation {
    if row.unbindable {
        return Propagation::Unbindable;
    }
    match (row.peer_group, row.master) {
        (0, 0) => Propagation::Private,
        (0, m) => Propagation::Slave(Some(m)),
        (p, 0) => Propagation::Shared(p),
        (p, m) => Propagation::SharedSlave {
            peer: p,
            master: Some(m),
        },
    }
}

/// A bijection built while comparing one table.
struct Bijection<K: Ord + Copy, V: Ord + Copy> {
    fwd: BTreeMap<K, V>,
    rev: BTreeMap<V, K>,
}

impl<K: Ord + Copy + core::fmt::Debug, V: Ord + Copy + core::fmt::Debug> Bijection<K, V> {
    fn new() -> Self {
        Self {
            fwd: BTreeMap::new(),
            rev: BTreeMap::new(),
        }
    }

    fn link(&mut self, k: K, v: V, what: &str, at: &[u8]) -> Result<(), Divergence> {
        match (self.fwd.get(&k), self.rev.get(&v)) {
            (Some(prev), _) if *prev != v => Err(divergence(format!(
                "{what} at {}: kernel {k:?} corresponds to both model {prev:?} and {v:?}",
                lossy(at)
            ))),
            (_, Some(prev)) if *prev != k => Err(divergence(format!(
                "{what} at {}: model {v:?} corresponds to both kernel {prev:?} and {k:?}",
                lossy(at)
            ))),
            _ => {
                self.fwd.insert(k, v);
                self.rev.insert(v, k);
                Ok(())
            }
        }
    }
}

/// Whether a kernel row can be the model's namespace root: its
/// parent is itself or outside the table.
fn row_is_root(row: &KernelMount, rows: &BTreeMap<u64, &KernelMount>) -> bool {
    row.parent_id == row.mount_id || !rows.contains_key(&row.parent_id)
}

/// Structural fields every pair must agree on, apart from
/// identifiers.
fn same_shape(model: &Model, m: &Mount, path: &[u8], row: &KernelMount) -> bool {
    let sb = &model.superblocks[&m.sb];
    row.mount_point == path
        && row.root == m.kernel_root
        && sb.kernel_fs_type.as_ref().is_none_or(|t| *t == row.fs_type)
        && row.attributes & MOUNT_ATTR_MODELED == m.attrs & MOUNT_ATTR_MODELED
        && row.unbindable == (m.propagation == Propagation::Unbindable)
        && (row.peer_group != 0) == m.propagation.peer_group().is_some()
        && (row.master != 0)
            == (matches!(m.propagation, Propagation::Slave(_))
                || matches!(m.propagation, Propagation::SharedSlave { .. }))
}

/// Compare `model`'s visible table for `ns` with `observed`.
/// Returns the bindings to make (model mounts without a kernel ID,
/// matched structurally to rows the model has not seen), or the
/// first disagreement. The model is not changed.
pub(crate) fn verify_table(
    model: &Model,
    ns: NsId,
    observed: &[KernelMount],
) -> Result<Vec<(MountId, u64)>, Divergence> {
    verify_table_naming_missing(model, ns, observed).map_err(|mut found| {
        found.uncopied.clear();
        found
    })
}

/// [`verify_table`], where a disagreement that is only missing subtrees
/// of mounts without a kernel ID names their tops in
/// [`Divergence::uncopied`], as the model's IDs in `model`: a new
/// namespace's commit maps them to what they copy.
pub(crate) fn verify_table_naming_missing(
    model: &Model,
    ns: NsId,
    observed: &[KernelMount],
) -> Result<Vec<(MountId, u64)>, Divergence> {
    let mut rows: BTreeMap<u64, &KernelMount> = BTreeMap::new();
    for row in observed {
        if rows.insert(row.mount_id, row).is_some() {
            return Err(divergence(format!(
                "kernel table lists mount {} twice",
                row.mount_id
            )));
        }
    }
    let visible: Vec<&Mount> = model
        .mounts_in(ns)
        .into_iter()
        .filter(|m| m.state == MountState::Visible)
        .collect();
    let mut path_of: BTreeMap<MountId, Vec<u8>> = BTreeMap::new();
    for m in &visible {
        let path = model
            .visible_path(m.id)
            .ok_or_else(|| divergence(format!("model mount {:?} has no visible path", m.id)))?;
        path_of.insert(m.id, path);
    }
    let mut pair: BTreeMap<MountId, u64> = BTreeMap::new();
    let mut used: BTreeSet<u64> = BTreeSet::new();
    for m in &visible {
        if let Some(k) = m.kernel_id {
            if !rows.contains_key(&k) {
                return Err(divergence(format!(
                    "model mount at {} (kernel {k}) is missing from the kernel table",
                    lossy(&path_of[&m.id])
                )));
            }
            pair.insert(m.id, k);
            used.insert(k);
        }
    }
    for (k, row) in &rows {
        if !used.contains(k)
            && let Some(mid) = model.by_kernel.get(k)
        {
            return Err(divergence(format!(
                "kernel mount {k} at {} belongs to model mount {mid:?}, which is not visible in this namespace",
                lossy(&row.mount_point)
            )));
        }
    }
    // Bind unbound model mounts to unseen rows, parents first; among
    // structurally identical candidates the lowest kernel ID (the
    // earliest created) wins, matching creation order on both sides.
    let mut fresh: BTreeSet<u64> = rows.keys().copied().filter(|k| !used.contains(k)).collect();
    let mut unbound: Vec<&Mount> = visible
        .iter()
        .copied()
        .filter(|m| m.kernel_id.is_none())
        .collect();
    let mut bindings: Vec<(MountId, u64)> = Vec::new();
    loop {
        let mut progress = false;
        let mut still: Vec<&Mount> = Vec::new();
        for m in unbound {
            let is_root = m.parent == m.id;
            let parent_k = if is_root {
                None
            } else {
                match pair.get(&m.parent) {
                    Some(k) => Some(*k),
                    None => {
                        still.push(m);
                        continue;
                    }
                }
            };
            let path = &path_of[&m.id];
            let found = fresh.iter().copied().find(|k| {
                let row = rows[k];
                let parent_ok = match parent_k {
                    None => row_is_root(row, &rows),
                    Some(pk) => row.parent_id == pk,
                };
                parent_ok && same_shape(model, m, path, row)
            });
            match found {
                Some(k) => {
                    fresh.remove(&k);
                    pair.insert(m.id, k);
                    bindings.push((m.id, k));
                    progress = true;
                }
                None => still.push(m),
            }
        }
        unbound = still;
        if !progress || unbound.is_empty() {
            break;
        }
    }
    if let Some(m) = unbound.first() {
        let mut found = divergence(format!(
            "model mount at {} has no counterpart in the kernel table",
            lossy(&path_of[&m.id])
        ));
        // Missing subtrees and nothing else (every row bound to a model
        // mount): their tops, the unbound mounts whose parents are bound,
        // are reported. The commit maps them to what they copy
        // ([`Divergence::uncopied`]).
        if fresh.is_empty() {
            let missing: BTreeSet<MountId> = unbound.iter().map(|m| m.id).collect();
            found.uncopied = unbound
                .iter()
                .filter(|m| m.parent != m.id && !missing.contains(&m.parent))
                .map(|m| m.id)
                .collect();
        }
        return Err(found);
    }
    if let Some(k) = fresh.first() {
        let row = rows[k];
        return Err(divergence(format!(
            "kernel table has a mount the model did not predict: {} at {} (root {}, type {})",
            k,
            lossy(&row.mount_point),
            lossy(&row.root),
            lossy(&row.fs_type)
        )));
    }
    // Compare every pair through the mappings.
    let mut groups: Bijection<u64, u64> = Bijection::new();
    let mut sbs: Bijection<u64, SbId> = Bijection::new();
    for m in &visible {
        let k = pair[&m.id];
        let row = rows[&k];
        let path = &path_of[&m.id];
        if m.parent == m.id {
            if !row_is_root(row, &rows) {
                return Err(divergence(format!(
                    "namespace root at {} has in-table parent {} in the kernel",
                    lossy(path),
                    row.parent_id
                )));
            }
        } else if row.parent_id != pair[&m.parent] {
            return Err(divergence(format!(
                "mount at {}: kernel parent {} is not the model parent's {}",
                lossy(path),
                row.parent_id,
                pair[&m.parent]
            )));
        }
        if row.mount_point != *path {
            return Err(divergence(format!(
                "mount {k}: kernel mount point {} but model {}",
                lossy(&row.mount_point),
                lossy(path)
            )));
        }
        if row.root != m.kernel_root {
            return Err(divergence(format!(
                "mount at {}: kernel root {} but model {}",
                lossy(path),
                lossy(&row.root),
                lossy(&m.kernel_root)
            )));
        }
        if let Some(t) = &model.superblocks[&m.sb].kernel_fs_type
            && *t != row.fs_type
        {
            return Err(divergence(format!(
                "mount at {}: kernel type {} but model {}",
                lossy(path),
                lossy(&row.fs_type),
                lossy(t)
            )));
        }
        if row.attributes & MOUNT_ATTR_MODELED != m.attrs & MOUNT_ATTR_MODELED {
            return Err(divergence(format!(
                "mount at {}: kernel attributes {:#x} but model {:#x}",
                lossy(path),
                row.attributes & MOUNT_ATTR_MODELED,
                m.attrs & MOUNT_ATTR_MODELED
            )));
        }
        let want = propagation_of(row);
        let shape_ok = match (want, m.propagation) {
            (Propagation::Private, Propagation::Private)
            | (Propagation::Unbindable, Propagation::Unbindable) => true,
            (Propagation::Shared(kp), Propagation::Shared(mp)) => {
                groups.link(kp, mp, "peer group", path)?;
                true
            }
            (Propagation::Slave(Some(km)), Propagation::Slave(mm)) => {
                if let Some(mm) = mm {
                    groups.link(km, mm, "master group", path)?;
                }
                true
            }
            (
                Propagation::SharedSlave {
                    peer: kp,
                    master: Some(km),
                },
                Propagation::SharedSlave {
                    peer: mp,
                    master: mm,
                },
            ) => {
                groups.link(kp, mp, "peer group", path)?;
                if let Some(mm) = mm {
                    groups.link(km, mm, "master group", path)?;
                }
                true
            }
            _ => false,
        };
        if !shape_ok {
            return Err(divergence(format!(
                "mount at {}: kernel propagation {want:?} but model {:?}",
                lossy(path),
                m.propagation
            )));
        }
        sbs.link(row.superblock, m.sb, "superblock", path)?;
    }
    Ok(bindings)
}

/// Record the kernel ID of the hidden parent of `ns`'s root, as a
/// table shows it.
pub(crate) fn note_root_parent(model: &mut Model, ns: NsId, observed: &[KernelMount]) {
    let Some(root) = model.namespace_root(ns) else {
        return;
    };
    let Some(k) = model.mounts.get(&root).and_then(|m| m.kernel_id) else {
        return;
    };
    if let Some(row) = observed.iter().find(|r| r.mount_id == k) {
        let node = model.namespaces.get_mut(&ns).expect("root's namespace");
        node.root_attached = row.parent_id != row.mount_id;
        node.root_parent_kernel_id = node.root_attached.then_some(row.parent_id);
    }
}
