/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The page-keyed host-side access maps, with two properties the Tool-scratch
//! fast paths rely on.
//!
//! - [`Versioned`] collections change only through their own page-keyed
//!   methods (`insert`, `remove`, `clear` and the like), which give the
//!   collection a process-unique version. Two collections with the same
//!   version therefore have the same contents: the only way to share a
//!   version is to clone the collection that drew it. The inner collection is
//!   private to this module, so a mutation that skips the version does not
//!   compile.
//! - [`UserPages`] is logically a `BTreeMap<u64, UserPageState>`. Its
//!   representation adds a tiny overlay of exposed Tool-scratch pages, each
//!   logically `Accessible { writable: true, declared: None }`, so exposing
//!   and hiding a scratch page touches no tree node. Every method answers for
//!   the logical map, and the overlay is never a key of the tree.
//! - [`UserPages`] can watch a range of pages ([`UserPages::watch`]): every
//!   method that changes the logical state of a watched page counts it, so
//!   no caller can change one unseen, and the watch stays certain while this
//!   map's own states tell everything about the watched pages. A clone
//!   shares the record until it takes one of its own
//!   ([`UserPages::detach_watch`]).
//! - [`UserPages`] counts, for each bit of the provider flags
//!   ([`super::DeclaredMapping::flags`]), the pages whose declared mapping
//!   carries it ([`UserPages::flagged_pages`]). Every method that changes a
//!   page's logical state keeps the counts, so a provider can tell at once
//!   that no page carries a flag without walking the pages. In the same way it
//!   keeps the set of the guard pages ([`UserPages::guard_pages`]).

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::fmt;
use std::ops::Bound;
use std::ops::Deref;
use std::ops::RangeBounds;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

use super::UserPageState;

static NEXT_VERSION: AtomicU64 = AtomicU64::new(1);

fn fresh_version() -> u64 {
    NEXT_VERSION.fetch_add(1, Ordering::Relaxed)
}

/// The physical pages whose facts a page-keyed map changed since the index of
/// mapping runs last read them (`AddressSpaceState::settle_runs`): inclusive
/// ranges, or every page. A map keyed by physical page ([`Versioned`],
/// [`PageKeyed`]) is written only by methods that change the entry of the one
/// page they are given, or every entry, and note exactly that, so its note is
/// the write's own key. The one map keyed by something else
/// ([`IncarnationKeyed`]) is written only by naming the pages the write
/// reaches. There is no other write, so no change can reach a map unseen by
/// the index.
#[derive(Clone, Debug, Default)]
pub(super) struct DirtyPages {
    every: bool,
    ranges: Vec<(u64, u64)>,
}

impl DirtyPages {
    /// Notes pages `first..=last`, joining the last range noted where they
    /// touch or overlap it (the common case: a call's pages in order).
    pub(super) fn mark(&mut self, first: u64, last: u64) {
        if self.every {
            return;
        }
        if let Some(back) = self.ranges.last_mut()
            && first <= back.1.saturating_add(1)
            && last.saturating_add(1) >= back.0
        {
            back.0 = back.0.min(first);
            back.1 = back.1.max(last);
            return;
        }
        // Past this many separate ranges, one rebuild from every page costs
        // less than settling each, and the record stays bounded.
        if self.ranges.len() >= 4096 {
            self.mark_every();
            return;
        }
        self.ranges.push((first, last));
    }

    /// Notes that any page may have changed.
    pub(super) fn mark_every(&mut self) {
        self.every = true;
        self.ranges.clear();
    }

    pub(super) fn is_empty(&self) -> bool {
        !self.every && self.ranges.is_empty()
    }

    /// Whether any page may have changed.
    pub(super) fn every(&self) -> bool {
        self.every
    }

    /// The ranges noted, in the order noted.
    pub(super) fn ranges(&self) -> &[(u64, u64)] {
        &self.ranges
    }

    /// Adds what `other` noted to this record.
    pub(super) fn absorb(&mut self, other: DirtyPages) {
        if other.every {
            self.mark_every();
        } else {
            for (first, last) in other.ranges {
                self.mark(first, last);
            }
        }
    }
}

/// A collection keyed by physical page, readable through `Deref` and
/// writable only through its own methods, each of which changes the entry of
/// the one page it is given, or every entry ([`Versioned::clear`]), and notes
/// exactly that. No method hands out the collection mutably, so no write can
/// reach a page its note does not name. See the module documentation.
#[derive(Clone)]
pub(super) struct Versioned<M> {
    inner: M,
    version: u64,
    dirty: DirtyPages,
}

impl<M> Versioned<M> {
    pub(super) fn new(inner: M) -> Self {
        Self {
            inner,
            version: fresh_version(),
            dirty: DirtyPages::default(),
        }
    }

    /// Readies a write to the entry of physical page `page` and no other:
    /// the collection takes a fresh version first, whether or not the write
    /// ends up changing it, so a stale version can only be conservative, and
    /// the page is noted for the index of mapping runs.
    fn write_page(&mut self, page: u64) -> &mut M {
        self.version = fresh_version();
        self.dirty.mark(page, page);
        &mut self.inner
    }

    /// Readies a write that may change every entry, as
    /// [`Versioned::write_page`] for every page.
    fn write_every(&mut self) -> &mut M {
        self.version = fresh_version();
        self.dirty.mark_every();
        &mut self.inner
    }

    /// Takes the pages noted since the last call.
    pub(super) fn take_dirty(&mut self) -> DirtyPages {
        std::mem::take(&mut self.dirty)
    }

    /// Whether no page was noted since the last [`Versioned::take_dirty`].
    pub(super) fn dirty_is_empty(&self) -> bool {
        self.dirty.is_empty()
    }

    pub(super) fn version(&self) -> u64 {
        self.version
    }
}

impl<V> Versioned<BTreeMap<u64, V>> {
    /// `BTreeMap::insert` at physical page `page`, noting that page.
    pub(super) fn insert(&mut self, page: u64, value: V) -> Option<V> {
        self.write_page(page).insert(page, value)
    }

    /// `BTreeMap::remove` of physical page `page`, noting that page.
    pub(super) fn remove(&mut self, page: &u64) -> Option<V> {
        self.write_page(*page).remove(page)
    }

    /// Gives physical page `page` the value `value` unless it has one,
    /// noting that page.
    pub(super) fn insert_if_absent(&mut self, page: u64, value: V) {
        self.write_page(page).entry(page).or_insert(value);
    }

    /// `BTreeMap::clear`, noting every page.
    pub(super) fn clear(&mut self) {
        self.write_every().clear();
    }
}

impl Versioned<BTreeSet<u64>> {
    /// `BTreeSet::insert` of physical page `page`, noting that page.
    pub(super) fn insert(&mut self, page: u64) -> bool {
        self.write_page(page).insert(page)
    }

    /// `BTreeSet::remove` of physical page `page`, noting that page.
    pub(super) fn remove(&mut self, page: &u64) -> bool {
        self.write_page(*page).remove(page)
    }

    /// `BTreeSet::clear`, noting every page.
    pub(super) fn clear(&mut self) {
        self.write_every().clear();
    }
}

/// A collection keyed by physical page behind an `Arc` that copies of an
/// address space share until one of them changes it (`Arc::make_mut`),
/// readable through `Deref` and writable, as [`Versioned`] is, only through
/// methods that change the entry of the one page they are given, or every
/// entry, and note exactly that.
#[derive(Clone, Default)]
pub(super) struct PageKeyed<M> {
    inner: Arc<M>,
    dirty: DirtyPages,
    /// The writes made through this map, noted or not
    /// ([`PageKeyed::writes`]).
    writes: u64,
}

impl<M> PageKeyed<M> {
    /// Takes the pages noted since the last call.
    pub(super) fn take_dirty(&mut self) -> DirtyPages {
        std::mem::take(&mut self.dirty)
    }

    /// How many writes went through this map's writers, whatever they
    /// noted: a count that moves with every write, as a [`Versioned`]
    /// collection's version does, for a check that nothing was written
    /// since a moment.
    pub(super) fn writes(&self) -> u64 {
        self.writes
    }
}

impl<V: Clone> PageKeyed<BTreeMap<u64, V>> {
    /// Readies a write to the entry of physical page `page` and no other,
    /// noting that page.
    fn write_page(&mut self, page: u64) -> &mut BTreeMap<u64, V> {
        self.dirty.mark(page, page);
        self.writes += 1;
        Arc::make_mut(&mut self.inner)
    }

    /// `BTreeMap::insert` at physical page `page`, noting that page.
    pub(super) fn insert(&mut self, page: u64, value: V) -> Option<V> {
        self.write_page(page).insert(page, value)
    }

    /// `BTreeMap::remove` of physical page `page`, noting that page.
    pub(super) fn remove(&mut self, page: &u64) -> Option<V> {
        self.write_page(*page).remove(page)
    }

    /// `BTreeMap::get_mut` of physical page `page`, noting that page: the
    /// value it gives is that page's entry and no other.
    pub(super) fn get_mut(&mut self, page: &u64) -> Option<&mut V> {
        self.write_page(*page).get_mut(page)
    }

    /// Empties the map and notes every page, for an address space laid out
    /// again from nothing. The copies that shared the map keep it.
    pub(super) fn reset(&mut self) {
        self.inner = Arc::new(BTreeMap::new());
        self.dirty.mark_every();
        self.writes += 1;
    }
}

impl<V> PageKeyed<BTreeMap<u64, V>> {
    /// Empties a map keyed by physical page, noting the pages of its keys
    /// (consecutive keys as one range) rather than every page: clearing an
    /// empty map notes nothing, so it costs the index of mapping runs no
    /// work, and clearing a full one costs the pages it held.
    pub(super) fn clear_noting_keys(&mut self) {
        if self.inner.is_empty() {
            return;
        }
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        for &page in self.inner.keys() {
            match ranges.last_mut() {
                Some(range) if range.1.checked_add(1) == Some(page) => range.1 = page,
                _ => ranges.push((page, page)),
            }
        }
        for (first, last) in ranges {
            self.dirty.mark(first, last);
        }
        self.inner = Arc::new(BTreeMap::new());
        self.writes += 1;
    }
}

impl<M> PageKeyed<M> {
    /// Whether `self` and `other` still share one collection (`Arc::ptr_eq`).
    pub(super) fn shares_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// Whether no page was noted since the last take.
    pub(super) fn dirty_is_empty(&self) -> bool {
        self.dirty.is_empty()
    }
}

impl<'a, M> IntoIterator for &'a PageKeyed<M>
where
    &'a M: IntoIterator,
{
    type Item = <&'a M as IntoIterator>::Item;
    type IntoIter = <&'a M as IntoIterator>::IntoIter;

    fn into_iter(self) -> Self::IntoIter {
        (&*self.inner).into_iter()
    }
}

impl<M> Deref for PageKeyed<M> {
    type Target = M;

    fn deref(&self) -> &M {
        &self.inner
    }
}

impl<M: fmt::Debug> fmt::Debug for PageKeyed<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.inner.fmt(f)
    }
}

/// When a test build runs a check that reads every page of an address
/// space: the index of mapping runs against a rebuild from every page after
/// a settle (`mapping_list`'s `check_after_settle`), and an identity write
/// against every placed page ([`IncarnationKeyed::insert_naming_pages`]).
///
/// This crate's own tests run both every time. A test build of another
/// crate (feature `test-support`) runs real guests, whose many writes over
/// many pages would each pay for every page, so there each runs at every
/// [`CheckCadence::EVERY`]-th occasion of its address space (a settle that
/// changed the index, or an identity write), the index's check also after
/// every rebuild and when the address space's last handle drops outside a
/// panic, and a check of the windows a settle derived at every other
/// settle, so that the checks cost about the pages each write changed.
/// `REVERIE_KVM_CHECK_EVERY_SETTLE=1` makes both, the settles' check and
/// the identity writes', run every time in any test build, to find the
/// write that broke one.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, Default)]
pub(super) struct CheckCadence {
    occasions: u64,
}

#[cfg(any(test, feature = "test-support"))]
impl CheckCadence {
    /// The occasions per full check in a test build of another crate.
    pub(super) const EVERY: u64 = 64;

    /// Whether the full checks run at every occasion (see the type).
    pub(super) fn every_time() -> bool {
        static EVERY_TIME: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        cfg!(test)
            || *EVERY_TIME.get_or_init(|| {
                std::env::var_os("REVERIE_KVM_CHECK_EVERY_SETTLE").is_some_and(|value| value == "1")
            })
    }

    /// Counts one occasion and gives whether the full check is due at it.
    pub(super) fn due(&mut self) -> bool {
        self.occasions += 1;
        Self::every_time() || self.occasions.is_multiple_of(Self::EVERY)
    }
}

/// The one collection the index of mapping runs reads that is not keyed by
/// physical page: a value per mapping incarnation, behind an `Arc` as
/// [`PageKeyed`] is. A change to an incarnation's value reaches every page of
/// that incarnation, which the key does not name, so the one write that sets
/// values names those pages ([`IncarnationKeyed::insert_naming_pages`]), and
/// a test build checks there, at the writes [`CheckCadence`] picks, that no
/// page of those incarnations lies outside them. That the named pages hold
/// every such page is an argument in a product build, which does not check
/// it. The other writes change no page: forgetting incarnations no page has,
/// and emptying the whole map.
#[derive(Clone)]
pub(super) struct IncarnationKeyed<V> {
    inner: Arc<BTreeMap<u64, V>>,
    dirty: DirtyPages,
    /// In a test build, which writes check the pages they name.
    #[cfg(any(test, feature = "test-support"))]
    cadence: CheckCadence,
    /// In a test build, the writes that set values and those of them
    /// checked against every placed page, since the last take
    /// ([`IncarnationKeyed::take_checks`]).
    #[cfg(any(test, feature = "test-support"))]
    checked: (u64, u64),
    /// In a test build, the writes made through this map, never taken
    /// ([`IncarnationKeyed::writes`]).
    #[cfg(any(test, feature = "test-support"))]
    writes: u64,
}

impl<V> Default for IncarnationKeyed<V> {
    fn default() -> Self {
        Self {
            inner: Arc::new(BTreeMap::new()),
            dirty: DirtyPages::default(),
            #[cfg(any(test, feature = "test-support"))]
            cadence: CheckCadence::default(),
            #[cfg(any(test, feature = "test-support"))]
            checked: (0, 0),
            #[cfg(any(test, feature = "test-support"))]
            writes: 0,
        }
    }
}

impl<V: Clone> IncarnationKeyed<V> {
    /// Gives each mapping incarnation in `incarnations` the value `value`,
    /// noting physical pages `first..=last`, which must hold every page
    /// whose incarnation (by `placements`, the incarnation of each physical
    /// page) is one of them. A test build checks that here, at the write,
    /// at the writes [`CheckCadence`] picks: the check reads every placed
    /// page.
    pub(super) fn insert_naming_pages(
        &mut self,
        first: u64,
        last: u64,
        incarnations: &BTreeSet<u64>,
        value: V,
        placements: &BTreeMap<u64, u64>,
    ) {
        #[cfg(any(test, feature = "test-support"))]
        {
            self.writes += 1;
            self.checked.0 += 1;
            if self.cadence.due() {
                self.checked.1 += 1;
                assert!(
                    placements
                        .iter()
                        .all(|(page, incarnation)| (first..=last).contains(page)
                            || !incarnations.contains(incarnation)),
                    "an identity reaches pages outside the range that names them"
                );
            }
        }
        #[cfg(not(any(test, feature = "test-support")))]
        let _ = placements;
        self.dirty.mark(first, last);
        let inner = Arc::make_mut(&mut self.inner);
        for &incarnation in incarnations {
            inner.insert(incarnation, value.clone());
        }
    }

    /// Forgets the value of every mapping incarnation that no page has (by
    /// `placements`), and gives how many values are left. That changes no
    /// page's value, so it notes nothing.
    pub(super) fn forget_unplaced(&mut self, placements: &BTreeMap<u64, u64>) -> usize {
        #[cfg(any(test, feature = "test-support"))]
        {
            self.writes += 1;
        }
        let placed: BTreeSet<u64> = placements.values().copied().collect();
        let inner = Arc::make_mut(&mut self.inner);
        inner.retain(|incarnation, _| placed.contains(incarnation));
        inner.len()
    }

    /// Empties the map and notes every page, for an address space laid out
    /// again from nothing. The copies that shared the map keep it.
    pub(super) fn reset(&mut self) {
        self.inner = Arc::new(BTreeMap::new());
        self.dirty.mark_every();
        #[cfg(any(test, feature = "test-support"))]
        {
            self.writes += 1;
        }
    }

    /// In a test build, how many writes went through this map's writers,
    /// whatever they noted (see [`PageKeyed::writes`]).
    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn writes(&self) -> u64 {
        self.writes
    }
}

impl<V> IncarnationKeyed<V> {
    /// Takes the pages noted since the last call.
    pub(super) fn take_dirty(&mut self) -> DirtyPages {
        std::mem::take(&mut self.dirty)
    }

    /// Whether no page was noted since the last take.
    pub(super) fn dirty_is_empty(&self) -> bool {
        self.dirty.is_empty()
    }

    /// In a test build, takes the writes that set values and those of them
    /// checked against every placed page, since the last call.
    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn take_checks(&mut self) -> (u64, u64) {
        std::mem::take(&mut self.checked)
    }
}

impl<V> Deref for IncarnationKeyed<V> {
    type Target = BTreeMap<u64, V>;

    fn deref(&self) -> &BTreeMap<u64, V> {
        &self.inner
    }
}

impl<V: fmt::Debug> fmt::Debug for IncarnationKeyed<V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.inner.fmt(f)
    }
}

impl<M> Deref for Versioned<M> {
    type Target = M;

    fn deref(&self) -> &M {
        &self.inner
    }
}

impl<'a, M> IntoIterator for &'a Versioned<M>
where
    &'a M: IntoIterator,
{
    type Item = <&'a M as IntoIterator>::Item;
    type IntoIter = <&'a M as IntoIterator>::IntoIter;

    fn into_iter(self) -> Self::IntoIter {
        (&self.inner).into_iter()
    }
}

impl<M: fmt::Debug> fmt::Debug for Versioned<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.inner.fmt(f)
    }
}

/// The logical state of every exposed Tool-scratch page.
const EXPOSED: UserPageState = UserPageState::Accessible {
    writable: true,
    declared: None,
};

/// The page-state map; see the module documentation.
#[derive(Clone)]
pub(super) struct UserPages {
    map: Versioned<BTreeMap<u64, UserPageState>>,
    /// Exposed Tool-scratch pages, ascending, never keys of `map`. One per
    /// Tool thread inside a callback, so a linear scan is the right search.
    scratch: Vec<u64>,
    /// The watched pages, if any; see [`UserPages::watch`].
    watch: Option<Watch>,
    /// For each bit of the provider flags, how many pages of the logical map
    /// carry it in their declared mapping ([`UserPages::flagged_pages`]).
    flag_pages: [usize; 16],
    /// The guard pages of the logical map ([`UserPages::guard_pages`]).
    guards: BTreeSet<u64>,
    /// How many watched pages have a logical state
    /// ([`UserPages::certain_watch_mapped`]): zero without a watch.
    watched_mapped: usize,
}

/// A range of pages whose logical state [`UserPages`] watches.
#[derive(Clone, Debug)]
struct Watch {
    /// The first watched page.
    first: u64,
    /// The last watched page.
    last: u64,
    /// The record this map shares with its clones.
    record: Arc<SharedRecord>,
    /// How many of the record's changes this map made.
    own: u64,
}

impl Watch {
    /// No note, and no change but this map's own.
    fn certain(&self) -> bool {
        !self.record.uncertain.load(Ordering::SeqCst)
            && self.record.changes.load(Ordering::SeqCst) == self.own
    }
}

/// What the maps that share a watch record have recorded since it began.
#[derive(Debug, Default)]
struct SharedRecord {
    /// The changes to the logical state of a watched page, by any of them.
    changes: AtomicU64,
    /// Whether something changed for a watched page that no logical state
    /// holds ([`UserPages::note_change`]). It only goes from false to true.
    uncertain: AtomicBool,
}

impl UserPages {
    pub(super) fn new() -> Self {
        Self {
            map: Versioned::new(BTreeMap::new()),
            scratch: Vec::new(),
            watch: None,
            flag_pages: [0; 16],
            guards: BTreeSet::new(),
            watched_mapped: 0,
        }
    }

    /// Whether `page` is watched.
    fn watched(&self, page: u64) -> bool {
        self.watch
            .as_ref()
            .is_some_and(|watch| (watch.first..=watch.last).contains(&page))
    }

    /// The provider flags a page in `state` carries.
    fn flags_of(state: Option<UserPageState>) -> u16 {
        state
            .and_then(UserPageState::declared)
            .map_or(0, |declared| declared.flags)
    }

    /// Keeps the flag counts and the guard pages as the logical state of
    /// `page` goes from `old` to `new` (`None`: absent).
    fn keep_facts(&mut self, page: u64, old: Option<UserPageState>, new: Option<UserPageState>) {
        let guarded = |state: Option<UserPageState>| state.is_some_and(UserPageState::is_guarded);
        if guarded(new) {
            self.guards.insert(page);
        } else if guarded(old) {
            self.guards.remove(&page);
        }
        let (old, new) = (Self::flags_of(old), Self::flags_of(new));
        if old == new {
            return;
        }
        for (bit, count) in self.flag_pages.iter_mut().enumerate() {
            let mask = 1u16 << bit;
            match (old & mask != 0, new & mask != 0) {
                (true, false) => *count -= 1,
                (false, true) => *count += 1,
                _ => {}
            }
        }
    }

    /// How many pages carry the provider flags in `mask`, counted once per
    /// bit: zero exactly when no page carries any bit of `mask`, and for one
    /// bit the number of pages that carry it.
    pub(super) fn flagged_pages(&self, mask: u16) -> usize {
        self.flag_pages
            .iter()
            .enumerate()
            .filter(|(bit, _)| mask & (1u16 << bit) != 0)
            .map(|(_, count)| count)
            .sum()
    }

    /// The pages that are guard pages.
    pub(super) fn guard_pages(&self) -> &BTreeSet<u64> {
        &self.guards
    }

    /// Watches pages `first..=last` from now on, with a record of its own,
    /// replacing any earlier watch. Every method of this map that changes
    /// the logical state of a watched page (inserts a page with another
    /// state, removes one, clears the map, or exposes or hides a scratch page
    /// over one) counts the change in the record, as one of this map's own.
    /// The watch is certain ([`UserPages::certain_watch`]) while this map's
    /// logical states tell everything about the watched pages: until
    /// [`UserPages::note_change`] names one, or until another map that
    /// shares the record changes one.
    ///
    /// A clone shares the record and its count of own changes, so a copy
    /// prepared from this map and installed in its place stays certain, one
    /// dropped after a change leaves this map uncertain, which only loses
    /// certainty, and a copy for a process that shares the address space (a
    /// vfork child's) makes either uncertain once the other changes a watched
    /// page. A copy that becomes another address space, a fork's, takes a
    /// record of its own ([`UserPages::detach_watch`]).
    pub(super) fn watch(&mut self, first: u64, last: u64) {
        self.watch = Some(Watch {
            first,
            last,
            record: Arc::default(),
            own: 0,
        });
        // Counted once as the watch begins (a loader's), then kept by every
        // change of a watched page's logical state.
        self.watched_mapped = self.range(first..=last).count();
    }

    /// The watched pages, `(first, last)`, if a watch is set and certain.
    pub(super) fn certain_watch(&self) -> Option<(u64, u64)> {
        self.watch
            .as_ref()
            .filter(|watch| watch.certain())
            .map(|watch| (watch.first, watch.last))
    }

    /// How many of the watched pages have a logical state, when the watch is
    /// of exactly pages `first..=last` and certain: kept as the pages change,
    /// so the answer costs no walk.
    pub(super) fn certain_watch_mapped(&self, first: u64, last: u64) -> Option<usize> {
        (self.certain_watch() == Some((first, last))).then_some(self.watched_mapped)
    }

    /// In a test build, checks the count of watched pages with a logical
    /// state against a recount.
    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn check_watched_count(&self) {
        let recount = self
            .watch
            .as_ref()
            .map_or(0, |watch| self.range(watch.first..=watch.last).count());
        assert_eq!(
            self.watched_mapped, recount,
            "the count of watched pages with a state differs from a recount"
        );
    }

    /// Records that something the logical states do not hold changed for
    /// pages `first..=last`: when they overlap the watch, it is no longer
    /// certain, for this map and for every map that shares its record.
    pub(super) fn note_change(&mut self, first: u64, last: u64) {
        if let Some(watch) = &self.watch
            && first <= watch.last
            && last >= watch.first
        {
            watch.record.uncertain.store(true, Ordering::SeqCst);
        }
    }

    /// Counts a change this map made to pages `first..=last`, which its own
    /// state holds, when they overlap the watch: a map that shares the
    /// record and lacks the change is no longer certain.
    pub(super) fn count_change(&mut self, first: u64, last: u64) {
        if let Some(watch) = &mut self.watch
            && first <= watch.last
            && last >= watch.first
        {
            watch.record.changes.fetch_add(1, Ordering::SeqCst);
            watch.own += 1;
        }
    }

    /// Gives this map's watch a record of its own, which starts certain
    /// exactly when the shared one is now for this map: changes by the maps
    /// that shared it no longer reach this one, and this one's no longer
    /// reach them.
    pub(super) fn detach_watch(&mut self) {
        if let Some(watch) = &mut self.watch {
            let record = SharedRecord::default();
            record.uncertain.store(!watch.certain(), Ordering::SeqCst);
            watch.record = Arc::new(record);
            watch.own = 0;
        }
    }

    /// The version of the tree. Overlay changes do not move it: they change
    /// no tree key.
    pub(super) fn map_version(&self) -> u64 {
        self.map.version()
    }

    /// Takes the pages whose tree entries changed since the last call, for
    /// the index of mapping runs. Overlay changes are not noted: an exposed
    /// or hidden scratch page lies in the Tool-scratch reservation, which no
    /// mapping run includes (`RegionKind::permanent`), so its logical state
    /// never moves a run; the test build's check of the index against a
    /// rebuild from the page maps holds that.
    pub(super) fn take_dirty(&mut self) -> DirtyPages {
        self.map.take_dirty()
    }

    /// Whether no tree entry changed since the last take.
    pub(super) fn dirty_is_empty(&self) -> bool {
        self.map.dirty_is_empty()
    }

    fn scratch_index(&self, page: u64) -> Result<usize, usize> {
        self.scratch.binary_search(&page)
    }

    fn take_scratch(&mut self, page: u64) -> bool {
        match self.scratch_index(page) {
            Ok(index) => {
                self.scratch.remove(index);
                true
            }
            Err(_) => false,
        }
    }

    pub(super) fn get(&self, page: &u64) -> Option<&UserPageState> {
        if !self.scratch.is_empty() && self.scratch_index(*page).is_ok() {
            return Some(&EXPOSED);
        }
        self.map.get(page)
    }

    pub(super) fn contains_key(&self, page: &u64) -> bool {
        self.get(page).is_some()
    }

    pub(super) fn len(&self) -> usize {
        self.map.len() + self.scratch.len()
    }

    /// `BTreeMap::insert` of the logical map.
    pub(super) fn insert(&mut self, page: u64, state: UserPageState) -> Option<UserPageState> {
        let exposed = self.take_scratch(page);
        let previous = self.map.insert(page, state);
        debug_assert!(!(exposed && previous.is_some()));
        let previous = if exposed { Some(EXPOSED) } else { previous };
        self.keep_facts(page, previous, Some(state));
        if previous.is_none() && self.watched(page) {
            self.watched_mapped += 1;
        }
        if previous != Some(state) {
            self.count_change(page, page);
        }
        previous
    }

    /// `BTreeMap::remove` of the logical map.
    pub(super) fn remove(&mut self, page: &u64) -> Option<UserPageState> {
        let previous = if self.take_scratch(*page) {
            Some(EXPOSED)
        } else {
            self.map.remove(page)
        };
        self.keep_facts(*page, previous, None);
        if previous.is_some() {
            if self.watched(*page) {
                self.watched_mapped -= 1;
            }
            self.count_change(*page, *page);
        }
        previous
    }

    pub(super) fn clear(&mut self) {
        if let Some((first, last)) = self.watch.as_ref().map(|watch| (watch.first, watch.last))
            && self.range(first..=last).next().is_some()
        {
            self.count_change(first, last);
        }
        self.scratch.clear();
        self.map.clear();
        self.flag_pages = [0; 16];
        self.guards.clear();
        self.watched_mapped = 0;
    }

    /// Exactly `insert(page, EXPOSED)` of the logical map, without touching
    /// the tree when `page` is known not to be one of its keys.
    /// `known_absent` must be a fact, not a guess: with it the tree is not
    /// searched. Whether the overlay changed, which notes nothing for the
    /// index of mapping runs (see [`UserPages::take_dirty`]).
    pub(super) fn expose_scratch(&mut self, page: u64, known_absent: bool) -> bool {
        let Err(index) = self.scratch_index(page) else {
            // Already exposed: inserting the same state changes nothing.
            return false;
        };
        let previous = if !known_absent && self.map.contains_key(&page) {
            self.map.remove(&page)
        } else {
            None
        };
        self.keep_facts(page, previous, Some(EXPOSED));
        self.scratch.insert(index, page);
        if previous.is_none() && self.watched(page) {
            self.watched_mapped += 1;
        }
        if previous != Some(EXPOSED) {
            self.count_change(page, page);
        }
        true
    }

    /// Exactly `remove(&page)` of the logical map, without touching the tree
    /// when `page` is known not to be one of its keys. Whether the overlay
    /// changed, which notes nothing for the index of mapping runs (see
    /// [`UserPages::take_dirty`]); a tree entry removed is noted.
    pub(super) fn hide_scratch(&mut self, page: u64, known_absent: bool) -> bool {
        if self.take_scratch(page) {
            if self.watched(page) {
                self.watched_mapped -= 1;
            }
            self.count_change(page, page);
            return true;
        }
        if known_absent {
            return false;
        }
        if self.map.contains_key(&page) {
            let previous = self.map.remove(&page);
            self.keep_facts(page, previous, None);
            if self.watched(page) {
                self.watched_mapped -= 1;
            }
            self.count_change(page, page);
        }
        false
    }

    /// The logical entries with keys in `range`, ascending, double-ended.
    pub(super) fn range<R: RangeBounds<u64> + Clone>(&self, range: R) -> Iter<'_> {
        let tree = self.map.range(range.clone());
        let lo = self
            .scratch
            .partition_point(|page| match range.start_bound() {
                Bound::Included(start) => page < start,
                Bound::Excluded(start) => page <= start,
                Bound::Unbounded => false,
            });
        let hi = self
            .scratch
            .partition_point(|page| match range.end_bound() {
                Bound::Included(end) => page <= end,
                Bound::Excluded(end) => page < end,
                Bound::Unbounded => true,
            });
        Iter {
            tree,
            scratch: &self.scratch[lo..hi.max(lo)],
            front: None,
            back: None,
        }
    }

    pub(super) fn iter(&self) -> Iter<'_> {
        self.range(..)
    }

    pub(super) fn keys(&self) -> impl DoubleEndedIterator<Item = &u64> + '_ {
        self.iter().map(|(page, _)| page)
    }

    /// The logical map as an ordinary map.
    #[cfg(test)]
    pub(super) fn to_map(&self) -> BTreeMap<u64, UserPageState> {
        self.iter().map(|(&page, &state)| (page, state)).collect()
    }
}

impl fmt::Debug for UserPages {
    /// Formats as the logical `BTreeMap` would.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

/// A sorted merge of tree entries and overlay pages, which are disjoint.
pub(super) struct Iter<'a> {
    tree: std::collections::btree_map::Range<'a, u64, UserPageState>,
    scratch: &'a [u64],
    /// A tree entry taken from the front and not yet yielded.
    front: Option<(&'a u64, &'a UserPageState)>,
    /// A tree entry taken from the back and not yet yielded.
    back: Option<(&'a u64, &'a UserPageState)>,
}

impl<'a> Iterator for Iter<'a> {
    type Item = (&'a u64, &'a UserPageState);

    fn next(&mut self) -> Option<Self::Item> {
        if self.front.is_none() {
            // Once the tree is drained from the front, its smallest remaining
            // entry may be the one already taken from the back.
            self.front = self.tree.next().or_else(|| self.back.take());
        }
        match (self.front, self.scratch.first()) {
            (Some((page, _)), Some(exposed)) if exposed < page => {
                self.scratch = &self.scratch[1..];
                Some((exposed, &EXPOSED))
            }
            (Some(_), _) => self.front.take(),
            (None, Some(exposed)) => {
                self.scratch = &self.scratch[1..];
                Some((exposed, &EXPOSED))
            }
            (None, None) => None,
        }
    }
}

impl DoubleEndedIterator for Iter<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        if self.back.is_none() {
            self.back = self.tree.next_back().or_else(|| self.front.take());
        }
        match (self.back, self.scratch.last()) {
            (Some((page, _)), Some(exposed)) if exposed > page => {
                self.scratch = &self.scratch[..self.scratch.len() - 1];
                Some((exposed, &EXPOSED))
            }
            (Some(_), _) => self.back.take(),
            (None, Some(exposed)) => {
                self.scratch = &self.scratch[..self.scratch.len() - 1];
                Some((exposed, &EXPOSED))
            }
            (None, None) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A small deterministic generator; the test needs coverage, not quality.
    struct Lcg(u64);

    impl Lcg {
        fn next(&mut self, bound: u64) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (self.0 >> 33) % bound
        }
    }

    fn state(choice: u64) -> UserPageState {
        let declared = |prot: libc::c_int, flags| super::super::DeclaredMapping {
            prot: prot as u8,
            flags,
            lineage: 0,
        };
        match choice % 7 {
            0 => UserPageState::undeclared(false, false),
            1 => UserPageState::undeclared(true, false),
            2 => UserPageState::undeclared(true, true),
            3 => UserPageState::of(declared(libc::PROT_READ | libc::PROT_WRITE, 0)),
            4 => UserPageState::of(declared(libc::PROT_READ | libc::PROT_WRITE, 1)),
            5 => UserPageState::of(declared(libc::PROT_READ, 0x1001)).guarded(),
            _ => UserPageState::NoAccess {
                declared: Some(declared(0, 0x8000)),
            },
        }
    }

    fn assert_same(pages: &UserPages, model: &BTreeMap<u64, UserPageState>, rng: &mut Lcg) {
        assert_eq!(pages.len(), model.len());
        // Each flag bit's count is the number of the model's pages that
        // carry it.
        for bit in 0..16 {
            let mask = 1u16 << bit;
            let carrying = model
                .values()
                .filter(|state| UserPages::flags_of(Some(**state)) & mask != 0)
                .count();
            assert_eq!(pages.flagged_pages(mask), carrying, "bit {bit}");
        }
        let any = model
            .values()
            .filter(|state| UserPages::flags_of(Some(**state)) & 0x1001 != 0)
            .count();
        assert_eq!(pages.flagged_pages(0x1001) == 0, any == 0);
        let guards = model.iter().filter(|(_, state)| state.is_guarded());
        assert!(pages.guard_pages().iter().eq(guards.map(|(page, _)| page)));
        assert_eq!(&pages.to_map(), model);
        assert!(pages.keys().eq(model.keys()));
        assert!(pages.keys().rev().eq(model.keys().rev()));
        assert_eq!(format!("{pages:?}"), format!("{model:?}"));
        for page in 0..24 {
            assert_eq!(pages.get(&page), model.get(&page), "page {page}");
            assert_eq!(pages.contains_key(&page), model.contains_key(&page));
        }
        // Random bounded ranges, both directions, and interleaved ends.
        for _ in 0..4 {
            let start = rng.next(24);
            let end = start + rng.next(24 - start + 1);
            assert!(pages.range(start..end).eq(model.range(start..end)));
            assert!(
                pages
                    .range(start..=end)
                    .rev()
                    .eq(model.range(start..=end).rev())
            );
            let (mut ours, mut theirs) = (pages.range(start..), model.range(start..));
            loop {
                let back = rng.next(2) == 0;
                let (a, b) = if back {
                    (ours.next_back(), theirs.next_back())
                } else {
                    (ours.next(), theirs.next())
                };
                assert_eq!(a, b);
                if a.is_none() {
                    break;
                }
            }
        }
    }

    /// Model check: every operation, overlay paths included, leaves the same
    /// logical map as the plain `BTreeMap` operation it stands for. The
    /// map's own changes, which its states hold, leave the watch certain, and
    /// a note that names a watched page leaves it uncertain for good; a clone
    /// starts as certain as the map.
    #[test]
    fn user_pages_behave_as_their_logical_btree_map() {
        let mut rng = Lcg(0x5eed);
        let mut changes = 0;
        let mut notes = 0;
        for _round in 0..64 {
            let mut pages = UserPages::new();
            let mut model = BTreeMap::new();
            assert_eq!(pages.certain_watch(), None);
            let first = rng.next(20);
            let last = first + rng.next(20 - first);
            let mut watching = false;
            let mut noted = false;
            for step in 0..200 {
                if step == 20 {
                    // A watch begun on a map that already holds pages.
                    pages.watch(first, last);
                    watching = true;
                }
                let page = rng.next(20);
                let before: Vec<_> = model
                    .range(first..=last)
                    .map(|(&page, &state)| (page, state))
                    .collect();
                match rng.next(8) {
                    0 | 1 => {
                        let value = state(rng.next(7));
                        assert_eq!(pages.insert(page, value), model.insert(page, value));
                    }
                    2 => assert_eq!(pages.remove(&page), model.remove(&page)),
                    3 => {
                        // `known_absent` only when it is true of the tree.
                        let absent = !pages.map.contains_key(&page) && rng.next(2) == 0;
                        pages.expose_scratch(page, absent);
                        model.insert(page, EXPOSED);
                    }
                    4 | 5 => {
                        let absent = !pages.map.contains_key(&page) && rng.next(2) == 0;
                        pages.hide_scratch(page, absent);
                        model.remove(&page);
                    }
                    6 => {
                        if rng.next(8) == 0 {
                            let end = page + rng.next(4);
                            pages.note_change(page, end);
                            if watching && page <= last && end >= first {
                                noted = true;
                                notes += 1;
                            }
                        }
                    }
                    _ => {
                        if rng.next(16) == 0 {
                            pages.clear();
                            model.clear();
                        }
                    }
                }
                let after: Vec<_> = model
                    .range(first..=last)
                    .map(|(&page, &state)| (page, state))
                    .collect();
                if watching && before != after {
                    changes += 1;
                }
                let expected = (watching && !noted).then_some((first, last));
                assert_eq!(pages.certain_watch(), expected, "step {step}");
                assert!(
                    pages
                        .scratch
                        .iter()
                        .all(|page| !pages.map.contains_key(page))
                );
                assert!(pages.scratch.windows(2).all(|w| w[0] < w[1]));
                assert_same(&pages, &model, &mut rng);
                let cloned = pages.clone();
                assert_same(&cloned, &model, &mut rng);
                assert_eq!(cloned.certain_watch(), expected);
            }
        }
        // The rounds exercised the watch, not only its absence.
        assert!(changes > 64 && notes > 0, "{changes} {notes}");
    }

    /// What leaves a watch uncertain: a note, by the map or by a clone that
    /// shares its record, and a change to a watched page by a clone, which
    /// the other's states lack; the map's own changes, and changes outside
    /// the watch, do not. A clone starts as certain as the map, a detached
    /// copy shares nothing and starts as certain as the record was for it,
    /// and a new watch shares with no one.
    #[test]
    fn a_watch_is_certain_until_a_map_sharing_its_record_changes_a_watched_page() {
        let watched = || {
            let mut pages = UserPages::new();
            pages.insert(5, state(0));
            pages.watch(4, 6);
            pages
        };
        let certain = Some((4, 6));

        // Its own changes keep it certain.
        let mut own = watched();
        own.remove(&5);
        own.insert(4, state(3));
        own.expose_scratch(6, true);
        own.hide_scratch(6, true);
        own.clear();
        assert_eq!(own.certain_watch(), certain);

        // A change by a clone, or by the original after the cloning, leaves
        // the other uncertain and the one that made it certain; a change
        // outside the watch reaches no one.
        for clone_changes in [true, false] {
            let mut original = watched();
            let mut clone = original.clone();
            let (changing, other) = if clone_changes {
                (&mut clone, &mut original)
            } else {
                (&mut original, &mut clone)
            };
            changing.insert(9, state(2));
            assert_eq!(other.certain_watch(), certain, "{clone_changes}");
            changing.remove(&5);
            assert_eq!(changing.certain_watch(), certain, "{clone_changes}");
            assert_eq!(other.certain_watch(), None, "{clone_changes}");
        }

        // A note by either leaves both uncertain.
        for clone_notes in [true, false] {
            let mut original = watched();
            let mut clone = original.clone();
            let noting = if clone_notes {
                &mut clone
            } else {
                &mut original
            };
            noting.note_change(6, 9);
            assert_eq!(original.certain_watch(), None, "{clone_notes}");
            assert_eq!(clone.certain_watch(), None, "{clone_notes}");
        }

        // A detached copy shares nothing, either way, and starts as certain
        // as the record was for it.
        for detach_copy in [true, false] {
            let mut original = watched();
            let mut copy = original.clone();
            if detach_copy {
                copy.detach_watch();
            } else {
                original.detach_watch();
            }
            copy.insert(6, state(2));
            copy.note_change(6, 6);
            assert_eq!(original.certain_watch(), certain, "{detach_copy}");
            original.remove(&5);
            original.note_change(5, 5);
            assert_eq!(original.certain_watch(), None, "{detach_copy}");
        }
        let mut original = watched();
        let mut clone = original.clone();
        clone.remove(&5);
        original.detach_watch();
        assert_eq!(original.certain_watch(), None);
        let mut noted = watched();
        noted.note_change(4, 4);
        noted.detach_watch();
        assert_eq!(noted.certain_watch(), None);

        // A clone of an uncertain map is uncertain, and a new watch starts
        // certain again.
        let mut uncertain = watched();
        uncertain.clone().remove(&5);
        assert_eq!(uncertain.clone().certain_watch(), None);
        uncertain.watch(4, 6);
        assert_eq!(uncertain.certain_watch(), certain);

        // A new watch has a record of its own.
        let mut original = watched();
        let mut clone = original.clone();
        clone.watch(4, 6);
        clone.insert(5, state(1));
        clone.note_change(5, 5);
        assert_eq!(original.certain_watch(), certain);
        let shared = original.clone();
        original.watch(4, 6);
        original.remove(&5);
        original.note_change(4, 4);
        assert_eq!(shared.certain_watch(), certain);

        // Without a watch there is nothing to detach or count.
        let mut none = UserPages::new();
        none.detach_watch();
        none.insert(5, state(1));
        none.note_change(0, u64::MAX);
        assert_eq!(none.certain_watch(), None);
    }

    #[test]
    fn scratch_overlay_moves_no_tree_version_and_tree_edits_do() {
        let mut pages = UserPages::new();
        pages.insert(3, UserPageState::undeclared(false, false));
        let version = pages.map_version();
        pages.expose_scratch(9, true);
        pages.hide_scratch(9, true);
        pages.expose_scratch(9, false);
        pages.hide_scratch(9, false);
        assert_eq!(pages.map_version(), version, "no tree key changed");
        // Negative controls: exposing over a tree key, or any tree edit,
        // takes a fresh version.
        pages.expose_scratch(3, false);
        let after_expose = pages.map_version();
        assert_ne!(after_expose, version);
        assert_eq!(pages.get(&3), Some(&EXPOSED));
        pages.insert(4, UserPageState::undeclared(false, false));
        assert_ne!(pages.map_version(), after_expose);
    }

    #[test]
    fn versions_are_shared_only_by_clones() {
        let mut first = Versioned::new(BTreeMap::<u64, u64>::new());
        let second = Versioned::new(BTreeMap::<u64, u64>::new());
        assert_ne!(first.version(), second.version());
        let clone = first.clone();
        assert_eq!(clone.version(), first.version());
        first.insert(1, 1);
        assert_ne!(clone.version(), first.version());
        let before = first.version();
        // Even an edit that changes nothing moves the version.
        first.remove(&7);
        assert_ne!(first.version(), before);
    }

    /// A test build checks the whole index of mapping runs against a rebuild
    /// from every page when the last handle of its address space drops,
    /// outside a panic (`AddressSpaceState::check_runs_at_teardown`), if a
    /// page map was written since its last whole check. A page map changed
    /// without a note is seen by no settle, so this is where it fails: here,
    /// a page in the middle of a mapping is given a file offset by a write
    /// that takes the map's fresh version, as every writer does, but notes
    /// nothing, which splits the page's run in a rebuild.
    #[test]
    #[should_panic(
        expected = "the index of mapping runs differs from a rebuild from the page maps"
    )]
    fn an_unnoted_change_fails_when_the_address_space_is_dropped() {
        use super::super::GuestMemory;
        use super::super::RegionKind;

        const MIB: u64 = 1 << 20;
        let rw = (libc::PROT_READ | libc::PROT_WRITE) as u8;
        let memory = GuestMemory::new(0, (16 * MIB) as usize).unwrap();
        memory
            .reserve_region(8 * MIB, MIB, RegionKind::Mmap)
            .unwrap()
            .commit();
        memory.map_user_protection(8 * MIB, MIB, rw).unwrap();
        memory.user_mapping_runs();
        let (middle, _) = memory
            .checked_page_range(8 * MIB + MIB / 2, 1)
            .unwrap()
            .unwrap();
        {
            let mut access = memory.mapping.address_space.lock().unwrap();
            assert!(
                access.pages.map.inner.contains_key(&middle),
                "a mapped page"
            );
            // A writer's write, fresh version and all, without its note.
            access.file_pages.inner.insert(middle, 0);
            access.file_pages.version = fresh_version();
            assert!(!access.runs_unsettled(), "the change noted nothing");
        }
        drop(memory);
    }

    /// Each write notes exactly the page it writes, and a clear notes every
    /// page, whatever the map holds.
    #[test]
    fn a_write_notes_exactly_its_own_page() {
        let mut map = Versioned::new(BTreeMap::<u64, u64>::new());
        map.insert(5, 1);
        map.remove(&9);
        map.insert_if_absent(5, 2);
        let dirty = map.take_dirty();
        assert!(!dirty.every());
        assert_eq!(dirty.ranges(), &[(5, 5), (9, 9), (5, 5)]);
        assert_eq!(map.get(&5), Some(&1));
        map.clear();
        assert!(map.take_dirty().every());

        let mut set = Versioned::new(BTreeSet::<u64>::new());
        set.insert(3);
        set.insert(4);
        set.remove(&8);
        assert_eq!(set.take_dirty().ranges(), &[(3, 4), (8, 8)]);

        let mut shared = PageKeyed::<BTreeMap<u64, u64>>::default();
        shared.insert(10, 1);
        let copy = shared.clone();
        *shared.get_mut(&10).unwrap() = 2;
        assert_eq!(shared.take_dirty().ranges(), &[(10, 10)]);
        assert_eq!(copy.get(&10), Some(&1), "a copy keeps its own entry");
        shared.reset();
        assert!(shared.take_dirty().every());
        assert!(shared.is_empty());
    }
}
