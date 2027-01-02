/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The range of this process's addresses its guests run in, and whose memory
//! it shows.
//!
//! The range is reserved whole before any guest exists, so nothing of this
//! process can ever land in it, and every address in it that the guest hasn't
//! mapped faults, as it would in the guest's own process. Each range of
//! addresses the guest has mapped is mapped here from the same file bytes that
//! LinuxEmu reads and writes through its own mapping of them, with the access
//! the guest gave it. So LinuxEmu never needs this range, and can work on one
//! guest's memory while another guest runs.

use std::ffi::c_int;
use std::ops::Range;
use std::os::fd::BorrowedFd;
use std::sync::Mutex;
use std::sync::MutexGuard;

use reverie_kvm_core::GuestMemory;
use reverie_kvm_core::memory::HostRange;
use reverie_kvm_core::memory::HostRanges;
use reverie_kvm_core::memory::Placement;

use crate::Error;
use crate::Result;
use crate::cpu::Cpu;
use crate::trap::Thread;
use crate::trap::Trap;
use crate::r#unsafe::addresses::Addresses;

/// The first address a guest may use. Linux keeps programs from mapping
/// anything lower unless the host says otherwise (`vm.mmap_min_addr`).
pub const WINDOW_START: u64 = 0x1_0000;
/// The end of the guests' addresses. This process's own program, heap,
/// libraries and stacks lie above it.
pub const WINDOW_END: u64 = 0x7d00_0000_0000;

/// How every guest's memory is made for this window.
pub const PLACEMENT: Placement =
    Placement::host(WINDOW_END).expect("the window has room for a program");

/// What the window did so far.
#[derive(Clone, Copy, Debug, Default)]
pub struct Counts {
    /// How often a guest was entered.
    pub entries: u64,
    /// How often that showed another memory than the entry before.
    pub switches: u64,
    /// How many ranges were mapped, unmapped or given other access.
    pub edits: u64,
}

/// The window, which one guest at a time runs in.
pub struct Window {
    addresses: Addresses,
    view: Mutex<View>,
}

/// Where the window's changes go: this process's addresses, or in a test a
/// record of what they would show.
pub(crate) trait Place {
    /// Makes `range` fault.
    fn clear(&self, range: Range<u64>) -> Result<()>;

    /// Makes `range` show the bytes of `file` from `offset` on, with the
    /// access `protection`.
    fn map(
        &self,
        range: Range<u64>,
        protection: c_int,
        file: BorrowedFd<'_>,
        offset: u64,
    ) -> Result<()>;

    /// Gives what `range` shows the access `protection`.
    fn protect(&self, range: Range<u64>, protection: c_int) -> Result<()>;
}

/// What the window shows.
#[derive(Default)]
struct View {
    shown: Option<Shown>,
    /// Whether a change has begun and not ended. One that fails never ends,
    /// and leaves parts of two memories in the window.
    changing: bool,
    counts: Counts,
}

/// One memory, as the window shows it.
struct Shown {
    memory: GuestMemory,
    mapped: HostRanges,
}

impl Window {
    /// Reserves the window in this process, and makes system calls from it
    /// come back here. This process can do that once, before it starts a
    /// thread that runs guests.
    pub fn reserve() -> Result<Self> {
        Ok(Self {
            addresses: Addresses::reserve()?,
            view: Mutex::default(),
        })
    }

    /// Runs the guest `cpu` in `memory` on this thread until it stops. Other
    /// guests wait meanwhile.
    pub fn run(&self, thread: &Thread, cpu: &mut Cpu, memory: &GuestMemory) -> Result<Trap> {
        let mut view = self.lock();
        view.show(memory, &self.addresses)?;
        view.counts.entries += 1;
        // The lock keeps the window as it is until the guest has stopped.
        thread.run(cpu, &self.addresses)
    }

    /// Stops showing `memory`, whose process has ended or runs another
    /// program now, so that the files it mapped can be closed.
    pub fn forget(&self, memory: &GuestMemory) -> Result<()> {
        let mut view = self.lock();
        match &view.shown {
            Some(shown) if shown.memory.same_address_space(memory) => {
                view.replace(None, &self.addresses)
            }
            _ => Ok(()),
        }
    }

    /// What the window did so far.
    pub fn counts(&self) -> Counts {
        self.lock().counts
    }

    fn lock(&self) -> MutexGuard<'_, View> {
        self.view.lock().expect("a guest's entry panicked")
    }
}

impl View {
    /// Makes the window show `memory` as it is now.
    fn show(&mut self, memory: &GuestMemory, place: &impl Place) -> Result<()> {
        match &self.shown {
            Some(shown) if shown.memory.same_address_space(memory) => {
                if shown.mapped.version == memory.host_ranges_version() {
                    return Ok(());
                }
            }
            _ => self.counts.switches += 1,
        }
        let mapped = memory.host_ranges()?;
        if let Some(range) = mapped
            .ranges
            .iter()
            .find(|range| range.start < WINDOW_START || range.end > WINDOW_END)
        {
            return Err(Error::Unsupported(format!(
                "guest memory at {:#x}, outside the window",
                range.start
            )));
        }
        let next = Shown {
            memory: memory.clone(),
            mapped,
        };
        self.replace(Some(next), place)
    }

    /// Changes the window from what it shows to `next`, touching only the
    /// addresses where the two differ. After a change that failed it refuses
    /// every other, so no guest runs in the window again.
    fn replace(&mut self, next: Option<Shown>, place: &impl Place) -> Result<()> {
        if std::mem::replace(&mut self.changing, true) {
            return Err(Error::Unsupported(
                "running a guest after a change of the guests' addresses failed".to_owned(),
            ));
        }
        let new = next.as_ref().map_or(&[][..], |shown| &shown.mapped.ranges);
        let old = self.shown.take();
        let old = old.as_ref().map_or(&[][..], |shown| &shown.mapped.ranges);
        for edit in edits(old, new) {
            self.counts.edits += 1;
            edit.apply(new, place)?;
        }
        self.shown = next;
        self.changing = false;
        Ok(())
    }
}

/// One change to the window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Edit {
    start: u64,
    end: u64,
    change: Change,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Change {
    /// The addresses are the guest's no more.
    Clear,
    /// The addresses name the same bytes as before, with the access of the
    /// new range with this index.
    Protect(usize),
    /// The addresses name the bytes of the new range with this index.
    Map(usize),
}

/// The changes that turn a window showing `old` into one showing `new`, in
/// address order.
fn edits(old: &[HostRange], new: &[HostRange]) -> Vec<Edit> {
    let mut edits: Vec<Edit> = Vec::new();
    let (mut old_index, mut new_index) = (0, 0);
    let mut at = 0;
    loop {
        // The first range of each list that ends above `at`.
        while old.get(old_index).is_some_and(|range| range.end <= at) {
            old_index += 1;
        }
        while new.get(new_index).is_some_and(|range| range.end <= at) {
            new_index += 1;
        }
        let (before, after) = (old.get(old_index), new.get(new_index));
        let Some(start) = [before, after]
            .into_iter()
            .flatten()
            .map(|range| range.start.max(at))
            .min()
        else {
            return edits;
        };
        // Up to the next boundary of either list, neither changes.
        let end = [before, after]
            .into_iter()
            .flatten()
            .map(|range| {
                if range.start > start {
                    range.start
                } else {
                    range.end
                }
            })
            .min()
            .expect("one of the ranges gave the start");
        let holds = |range: &&HostRange| range.start <= start;
        let change = match (before.filter(holds), after.filter(holds)) {
            (_, None) => Some(Change::Clear),
            (Some(before), Some(after)) if before.same_bytes(after) => {
                (before.protection != after.protection).then_some(Change::Protect(new_index))
            }
            (_, Some(_)) => Some(Change::Map(new_index)),
        };
        if let Some(change) = change {
            match edits.last_mut() {
                Some(last) if last.end == start && last.change == change => last.end = end,
                _ => edits.push(Edit { start, end, change }),
            }
        }
        at = end;
    }
}

impl Edit {
    /// Makes the change, where `new` is the list it indexes.
    fn apply(self, new: &[HostRange], place: &impl Place) -> Result<()> {
        let Self { start, end, change } = self;
        match change {
            Change::Clear => place.clear(start..end),
            Change::Protect(index) => place.protect(start..end, new[index].protection),
            Change::Map(index) => {
                let range = &new[index];
                place.map(
                    start..end,
                    range.protection,
                    range.file(),
                    range.offset + (start - range.start),
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::os::fd::AsRawFd;

    use super::*;

    const PAGE: u64 = 4096;
    const READ: c_int = libc::PROT_READ;
    const WRITE: c_int = libc::PROT_READ | libc::PROT_WRITE;
    const RUN: c_int = libc::PROT_READ | libc::PROT_EXEC;

    /// For each page that shows something: the file's descriptor, the page's
    /// offset in it, and the access.
    type Pages = BTreeMap<u64, (c_int, u64, c_int)>;

    /// A place that only notes what it would show.
    #[derive(Default)]
    struct Record {
        pages: RefCell<Pages>,
        maps: Cell<usize>,
        /// How many more changes succeed, where not all do.
        left: Cell<Option<usize>>,
    }

    impl Record {
        /// Takes note of a change, unless it is to fail.
        fn change(&self, range: Range<u64>, edit: impl Fn(&mut Pages, u64)) -> Result<()> {
            if let Some(left) = self.left.get() {
                self.left.set(Some(left.checked_sub(1).ok_or_else(|| {
                    Error::Unsupported("a change that fails".to_owned())
                })?));
            }
            assert!(range.start < range.end, "an empty change at {range:x?}");
            for page in range.step_by(PAGE as usize) {
                edit(&mut self.pages.borrow_mut(), page);
            }
            Ok(())
        }
    }

    impl Place for Record {
        fn clear(&self, range: Range<u64>) -> Result<()> {
            self.change(range, |pages, page| {
                pages.remove(&page);
            })
        }

        fn map(
            &self,
            range: Range<u64>,
            protection: c_int,
            file: BorrowedFd<'_>,
            offset: u64,
        ) -> Result<()> {
            self.maps.set(self.maps.get() + 1);
            let start = range.start;
            self.change(range, |pages, page| {
                pages.insert(
                    page,
                    (file.as_raw_fd(), offset + (page - start), protection),
                );
            })
        }

        fn protect(&self, range: Range<u64>, protection: c_int) -> Result<()> {
            self.change(range, |pages, page| {
                let shown = pages.get_mut(&page).expect("a page that shows something");
                shown.2 = protection;
            })
        }
    }

    /// What a window should show for `memory`.
    fn pages(memory: &GuestMemory) -> Pages {
        memory
            .host_ranges()
            .expect("list the guest's ranges")
            .ranges
            .iter()
            .flat_map(|range| {
                (range.start..range.end)
                    .step_by(PAGE as usize)
                    .map(move |page| {
                        let offset = range.offset + (page - range.start);
                        (page, (range.file().as_raw_fd(), offset, range.protection))
                    })
            })
            .collect()
    }

    /// A guest's memory with these pages of the window mapped, counted from
    /// its start.
    fn memory(mapped: &[(Range<u64>, c_int)]) -> GuestMemory {
        let memory = GuestMemory::placed(0, 1 << 20, PLACEMENT).expect("make a memory");
        memory.enable_user_access();
        for (range, protection) in mapped {
            map(&memory, range.clone(), *protection);
        }
        memory
    }

    fn map(memory: &GuestMemory, pages: Range<u64>, protection: c_int) {
        memory
            .map_user_protection(
                WINDOW_START + pages.start * PAGE,
                (pages.end - pages.start) * PAGE,
                protection as u8,
            )
            .expect("map guest pages");
    }

    /// Two guests map, unmap and change access at the same addresses in turn,
    /// five hundred times over. After each step the window shows the one that
    /// runs, page for page, and nothing of the other.
    #[test]
    fn the_window_shows_the_memory_of_the_guest_that_runs() {
        let memories = [memory(&[]), memory(&[])];
        let (mut view, record) = (View::default(), Record::default());
        let mut state = 1_u64;
        let mut below = |limit: u64| {
            state = state
                .wrapping_mul(0x5851_f42d_4c95_7f2d)
                .wrapping_add(0x1405_7b7e_f767_814f);
            (state >> 33) % limit
        };
        let mut most = 0;
        for step in 0..500 {
            let memory = &memories[below(2) as usize];
            let start = below(24);
            let range = start..start + 1 + below(8);
            let (address, length) = (
                WINDOW_START + range.start * PAGE,
                (range.end - range.start) * PAGE,
            );
            let protection = [libc::PROT_NONE, READ, WRITE, RUN][below(4) as usize];
            let mapped = pages(memory);
            match below(4) {
                0 => memory
                    .unmap_user_range(address, length)
                    .expect("unmap guest pages"),
                1 if (address..address + length)
                    .step_by(PAGE as usize)
                    .all(|page| mapped.contains_key(&page)) =>
                {
                    memory
                        .protect_user_range(address, length, protection as u8)
                        .expect("change the access to guest pages");
                }
                _ => map(memory, range, protection),
            }
            view.show(memory, &record).expect("show the memory");
            assert_eq!(*record.pages.borrow(), pages(memory), "after step {step}");
            most = most.max(pages(memory).len());
        }
        assert!(most > 16, "the guests mapped at most {most} pages");
        view.replace(None, &record).expect("show no guest");
        assert!(record.pages.borrow().is_empty());
    }

    /// A page's contents stay where they are when only its access changes, and
    /// nothing at all happens when the guest changed nothing.
    #[test]
    fn a_change_of_access_maps_nothing_again() {
        let memory = memory(&[(0..8, WRITE)]);
        let (mut view, record) = (View::default(), Record::default());
        view.show(&memory, &record).expect("show the memory");
        let (maps, edits) = (record.maps.get(), view.counts.edits);
        view.show(&memory, &record).expect("show it again");
        assert_eq!((record.maps.get(), view.counts.edits), (maps, edits));
        memory
            .protect_user_range(WINDOW_START + 2 * PAGE, 3 * PAGE, READ as u8)
            .expect("change the access to guest pages");
        view.show(&memory, &record).expect("show the new access");
        assert_eq!((record.maps.get(), view.counts.edits), (maps, edits + 1));
        assert_eq!(*record.pages.borrow(), pages(&memory));
    }

    /// Whichever change fails on the way from one guest to another, the window
    /// holds some of both, and neither runs in it again.
    #[test]
    fn a_window_that_failed_to_change_shows_no_guest_again() {
        let first = memory(&[(0..2, WRITE), (3..4, READ), (6..9, RUN)]);
        let second = memory(&[(1..3, WRITE), (5..7, READ)]);
        for working in 0.. {
            let (mut view, record) = (View::default(), Record::default());
            view.show(&first, &record).expect("show the first guest");
            record.left.set(Some(working));
            if view.show(&second, &record).is_ok() {
                assert!(working >= 4, "only {working} changes between the guests");
                break;
            }
            record.left.set(None);
            let left_behind = record.pages.borrow().clone();
            for memory in [&first, &second] {
                let error = view
                    .show(memory, &record)
                    .expect_err("a window left half done");
                assert!(error.to_string().contains("after a change"), "{error}");
            }
            view.replace(None, &record)
                .expect_err("a window left half done");
            assert_eq!(*record.pages.borrow(), left_behind);
        }
    }
}
