/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The model's mounts, with the indexes its queries need: every mount by
//! its parent and by its namespace, each in creation order. A query then
//! costs what it returns, instead of a scan of every mount the model
//! holds ([`Model::children`](crate::model::Model::children),
//! [`Model::mounts_in`](crate::model::Model::mounts_in)).
//!
//! The table derefs to its map for every read. Every write goes through
//! [`MountTable::insert`], [`MountTable::remove`] or [`MountTable::get_mut`],
//! whose guard re-indexes the mount when it is dropped if its parent,
//! namespace or creation sequence changed, so the indexes cannot fall out
//! of step with the map.

use alloc::collections::BTreeMap;
use alloc::collections::BTreeSet;
use core::fmt;
use core::ops::Deref;
use core::ops::DerefMut;

use crate::mount::Mount;
use crate::types::MountId;
use crate::types::NsId;

/// A mount's index keys: its parent, its namespace and its creation
/// sequence.
type Keys = (MountId, NsId, u64);

fn keys(mount: &Mount) -> Keys {
    (mount.parent, mount.ns, mount.seq)
}

/// The model's mounts by ID, with every mount also indexed by its parent
/// and by its namespace, in creation order (`seq`, then ID: the order the
/// scans these indexes replace sorted by).
#[derive(Clone, Default)]
pub(crate) struct MountTable {
    map: BTreeMap<MountId, Mount>,
    by_parent: BTreeMap<MountId, BTreeSet<(u64, MountId)>>,
    by_ns: BTreeMap<NsId, BTreeSet<(u64, MountId)>>,
}

impl fmt::Debug for MountTable {
    /// The map alone, as the model's `Debug` printed it before the indexes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.map.fmt(f)
    }
}

impl Deref for MountTable {
    type Target = BTreeMap<MountId, Mount>;

    fn deref(&self) -> &Self::Target {
        &self.map
    }
}

impl MountTable {
    fn index(&mut self, id: MountId, (parent, ns, seq): Keys) {
        self.by_parent.entry(parent).or_default().insert((seq, id));
        self.by_ns.entry(ns).or_default().insert((seq, id));
    }

    fn unindex(&mut self, id: MountId, (parent, ns, seq): Keys) {
        if let Some(children) = self.by_parent.get_mut(&parent) {
            children.remove(&(seq, id));
            if children.is_empty() {
                self.by_parent.remove(&parent);
            }
        }
        if let Some(mounts) = self.by_ns.get_mut(&ns) {
            mounts.remove(&(seq, id));
            if mounts.is_empty() {
                self.by_ns.remove(&ns);
            }
        }
    }

    /// Insert or replace the mount `id`, as [`BTreeMap::insert`].
    pub(crate) fn insert(&mut self, id: MountId, mount: Mount) -> Option<Mount> {
        let new = keys(&mount);
        let old = self.map.insert(id, mount);
        if let Some(old) = &old {
            self.unindex(id, keys(old));
        }
        self.index(id, new);
        old
    }

    /// Remove the mount `id`, as [`BTreeMap::remove`].
    pub(crate) fn remove(&mut self, id: &MountId) -> Option<Mount> {
        let mount = self.map.remove(id)?;
        self.unindex(*id, keys(&mount));
        Some(mount)
    }

    /// The mount `id`, to change: the guard re-indexes it when dropped.
    pub(crate) fn get_mut(&mut self, id: &MountId) -> Option<MountMut<'_>> {
        let keys = keys(self.map.get(id)?);
        Some(MountMut {
            table: self,
            id: *id,
            keys,
        })
    }

    /// Every mount whose parent is `parent` (a namespace's root, whose parent
    /// is itself, among them), in creation order, whatever its state.
    pub(crate) fn children_of(&self, parent: MountId) -> impl Iterator<Item = MountId> + '_ {
        self.by_parent
            .get(&parent)
            .into_iter()
            .flatten()
            .map(|(_, id)| *id)
    }

    /// Every mount of the namespace `ns`, in creation order, whatever its
    /// state.
    pub(crate) fn in_ns(&self, ns: NsId) -> impl Iterator<Item = &Mount> + '_ {
        self.by_ns
            .get(&ns)
            .into_iter()
            .flatten()
            .map(|(_, id)| &self.map[id])
    }
}

/// A mount of a [`MountTable`] being changed, from [`MountTable::get_mut`]:
/// when dropped, it re-indexes the mount if its parent, namespace or
/// creation sequence changed.
pub(crate) struct MountMut<'a> {
    table: &'a mut MountTable,
    id: MountId,
    keys: Keys,
}

impl Deref for MountMut<'_> {
    type Target = Mount;

    fn deref(&self) -> &Mount {
        &self.table.map[&self.id]
    }
}

impl DerefMut for MountMut<'_> {
    fn deref_mut(&mut self) -> &mut Mount {
        self.table
            .map
            .get_mut(&self.id)
            .expect("a guarded mount stays in its table")
    }
}

impl Drop for MountMut<'_> {
    fn drop(&mut self) {
        let new = keys(&self.table.map[&self.id]);
        if new != self.keys {
            self.table.unindex(self.id, self.keys);
            self.table.index(self.id, new);
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;
    use crate::mount::MountState;

    /// The scan [`MountTable::children_of`] and `Model::children` replace:
    /// visible children of `parent`, itself excluded, by creation order.
    fn children_by_scan(table: &MountTable, parent: MountId) -> Vec<MountId> {
        let mut out: Vec<MountId> = table
            .values()
            .filter(|m| m.parent == parent && m.id != parent && m.state == MountState::Visible)
            .map(|m| m.id)
            .collect();
        out.sort_by_key(|id| table[id].seq);
        out
    }

    /// `Model::children` from the index.
    fn children_by_index(table: &MountTable, parent: MountId) -> Vec<MountId> {
        table
            .children_of(parent)
            .filter(|id| *id != parent && table[id].state == MountState::Visible)
            .collect()
    }

    /// The scan `Model::mounts_in` replaces.
    fn mounts_in_by_scan(table: &MountTable, ns: NsId) -> Vec<MountId> {
        let mut out: Vec<&Mount> = table.values().filter(|m| m.ns == ns).collect();
        out.sort_by_key(|m| m.seq);
        out.into_iter().map(|m| m.id).collect()
    }

    fn mounts_in_by_index(table: &MountTable, ns: NsId) -> Vec<MountId> {
        table.in_ns(ns).map(|m| m.id).collect()
    }

    /// A fixed-seed linear congruential generator: the same sequence on
    /// every run.
    struct Lcg(u64);

    impl Lcg {
        fn below(&mut self, n: u64) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (self.0 >> 33) % n
        }
    }

    const STATES: [MountState; 2] = [MountState::Visible, MountState::Detached];

    /// Random insertions, replacements, removals and changes of parent,
    /// namespace, creation sequence and state, through every write path:
    /// after each, every parent's children and every namespace's mounts
    /// read from the indexes equal the scans', order included (sequences
    /// repeat, so ties fall back to the ID, as the scans' stable sorts do).
    #[test]
    fn the_indexes_answer_as_the_scans_over_random_mount_sequences() {
        const IDS: u64 = 24;
        const NAMESPACES: u64 = 4;
        let template = Mount {
            id: MountId(0),
            kernel_id: None,
            ns: NsId(0),
            parent: MountId(0),
            mountpoint_in_parent: Vec::new(),
            root: Vec::new(),
            kernel_root: Vec::new(),
            sb: crate::types::SbId(0),
            source: None,
            mount_options: Vec::new(),
            attrs: 0,
            locks: crate::mount::MountLocks::default(),
            propagation: crate::mount::Propagation::Private,
            state: MountState::Visible,
            created: crate::types::Timespec { sec: 0, nsec: 0 },
            seq: 0,
        };
        for seed in 0..32u64 {
            let mut rng = Lcg(seed * 7919 + 1);
            let mut table = MountTable::default();
            for _ in 0..600 {
                let id = MountId(rng.below(IDS));
                match rng.below(6) {
                    0 | 1 => {
                        let mut mount = template.clone();
                        mount.id = id;
                        mount.parent = MountId(rng.below(IDS));
                        mount.ns = NsId(rng.below(NAMESPACES));
                        mount.seq = rng.below(16);
                        mount.state = STATES[rng.below(2) as usize];
                        table.insert(id, mount);
                    }
                    2 => {
                        table.remove(&id);
                    }
                    3 => {
                        if let Some(mut m) = table.get_mut(&id) {
                            m.parent = MountId(rng.below(IDS));
                        }
                    }
                    4 => {
                        if let Some(mut m) = table.get_mut(&id) {
                            m.ns = NsId(rng.below(NAMESPACES));
                            m.seq = rng.below(16);
                        }
                    }
                    _ => {
                        if let Some(mut m) = table.get_mut(&id) {
                            m.state = STATES[rng.below(2) as usize];
                        }
                    }
                }
                for parent in 0..IDS {
                    assert_eq!(
                        children_by_index(&table, MountId(parent)),
                        children_by_scan(&table, MountId(parent)),
                        "seed {seed}: children of {parent}"
                    );
                }
                for ns in 0..NAMESPACES {
                    assert_eq!(
                        mounts_in_by_index(&table, NsId(ns)),
                        mounts_in_by_scan(&table, NsId(ns)),
                        "seed {seed}: mounts of namespace {ns}"
                    );
                }
            }
        }
    }
}
