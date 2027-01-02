/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! What a host process maps to run a guest at the guest's own user
//! addresses: where a memory's pages run ([`Placement`]), and the files
//! behind its user addresses ([`GuestMemory::host_ranges`]).
//!
//! A virtual machine translates user addresses with page tables of its own.
//! A process that runs the guest itself has no second translation, so it maps
//! each range at the address the guest uses, with the access the guest has.

use std::ffi::c_int;
use std::os::fd::AsFd;
use std::os::fd::BorrowedFd;
use std::sync::Arc;

use super::AddressSpaceState;
use super::Backing;
use super::GuestMemory;
use super::PAGE_SIZE;
use super::USER_ADDRESS_END;
use super::UserMappingRun;
use crate::Result;

/// Where the pages of a memory run, and with it where its user addresses end.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Placement {
    /// RAM of a virtual machine, whose own page tables give the guest every
    /// user address x86-64 has.
    #[default]
    Machine,
    /// Pages a host process maps at the guest's user addresses and runs
    /// there ([`Placement::host`]).
    Host(HostEnd),
}

/// The exclusive end of the user addresses of a guest that a host process
/// runs. Only [`Placement::host`] makes one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostEnd(u64);

impl Placement {
    /// The lowest end a host process can give its guests. Linux starts a
    /// position-independent program at 0x5555_5555_4000, wherever the end is.
    /// A lower end would leave no room for one and its heap below the
    /// mappings and the stack, which hang from the end.
    pub const LOWEST_HOST_END: u64 = 0x6000_0000_0000;

    /// Pages that run in a host process, at the user addresses below
    /// `user_end`. Everything the process keeps for itself lies above it.
    /// `None` unless that is a page boundary between
    /// [`Placement::LOWEST_HOST_END`] and the end of x86-64's user addresses.
    pub const fn host(user_end: u64) -> Option<Self> {
        if user_end.is_multiple_of(PAGE_SIZE as u64)
            && user_end >= Self::LOWEST_HOST_END
            && user_end <= USER_ADDRESS_END
        {
            Some(Self::Host(HostEnd(user_end)))
        } else {
            None
        }
    }

    /// The exclusive end of the user addresses.
    pub fn user_end(self) -> u64 {
        match self {
            Self::Machine => USER_ADDRESS_END,
            Self::Host(HostEnd(user_end)) => user_end,
        }
    }

    /// Linux's `TASK_SIZE` and initial stack top in such a space, with
    /// address randomization off.
    pub fn stack_top(self) -> u64 {
        self.user_end() - PAGE_SIZE as u64
    }
}

/// User addresses `start..end` that one run of a file's bytes backs, all with
/// the same access.
#[derive(Clone, Debug)]
pub struct HostRange {
    /// The first user address.
    pub start: u64,
    /// The user address just past the range.
    pub end: u64,
    /// The access the guest has, as `mmap` protection bits.
    pub protection: libc::c_int,
    /// The offset of the first byte in [`HostRange::file`].
    pub offset: u64,
    backing: Arc<Backing>,
}

impl HostRange {
    /// The file whose bytes the addresses name.
    pub fn file(&self) -> BorrowedFd<'_> {
        self.backing.fd.as_fd()
    }

    /// Whether `self` and `other` give the addresses both hold the same
    /// bytes of the same file.
    pub fn same_bytes(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.backing, &other.backing)
            && self.offset.wrapping_sub(self.start) == other.offset.wrapping_sub(other.start)
    }

    /// The addresses `start..end` of this range, with access `protection`.
    fn part(&self, start: u64, end: u64, protection: libc::c_int) -> Self {
        Self {
            start,
            end,
            protection,
            offset: self.offset + (start - self.start),
            backing: self.backing.clone(),
        }
    }

    /// Takes in `next` where it continues this range.
    fn join(&mut self, next: &Self) -> bool {
        let joins =
            self.end == next.start && self.protection == next.protection && self.same_bytes(next);
        if joins {
            self.end = next.end;
        }
        joins
    }
}

/// What [`GuestMemory::host_ranges`] found at one moment.
#[derive(Clone, Debug)]
pub struct HostRanges {
    /// [`GuestMemory::host_ranges_version`] at that moment.
    pub version: [u64; 4],
    /// The ranges, in address order.
    pub ranges: Vec<HostRange>,
}

/// The access the guest has to a run's pages that aren't guard pages, as
/// `mmap` protection bits. A mapping the provider declared says itself. x86-64
/// has no mapping that can be written or run but not read.
fn protection(run: &UserMappingRun) -> libc::c_int {
    let declared = match run.declared {
        Some(declared) => libc::c_int::from(declared.prot),
        None if run.writable => libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
        None if run.accessible => libc::PROT_READ | libc::PROT_EXEC,
        None => libc::PROT_NONE,
    };
    if declared == libc::PROT_NONE {
        declared
    } else {
        declared | libc::PROT_READ
    }
}

impl AddressSpaceState {
    /// [`GuestMemory::host_ranges_version`] of this state.
    fn host_ranges_version(&self) -> [u64; 4] {
        [
            self.reservations.version(),
            self.pages.map_version(),
            self.backing_pages.writes(),
            self.layout_moves,
        ]
    }
}

impl GuestMemory {
    /// A value that changes with every change to [`GuestMemory::host_ranges`]
    /// of this memory. Two memories' values don't compare.
    pub fn host_ranges_version(&self) -> [u64; 4] {
        self.mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned")
            .host_ranges_version()
    }

    /// The guest's mapped user addresses in address order, each range with
    /// the file bytes behind it: this memory's own, or those of a file the
    /// guest shares. As in [`GuestMemory::user_mapping_runs`], the pages this
    /// implementation reserves for itself are left out. A guard page belongs to
    /// its mapping there, and here it has a range without access.
    ///
    /// The ranges and their version are of one state of the address space,
    /// whatever other threads change meanwhile: all of it is read under one
    /// acquisition of the address space's lock.
    pub fn host_ranges(&self) -> Result<HostRanges> {
        let mut state = self
            .mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned");
        let runs = state.mapping_runs();
        let arena = &self.mapping.slice;
        let page_size = PAGE_SIZE as u64;
        let mut ranges: Vec<HostRange> = Vec::with_capacity(runs.len());
        let mut push = |range: HostRange| {
            if !ranges.last_mut().is_some_and(|last| last.join(&range)) {
                ranges.push(range);
            }
        };
        for run in runs {
            let protection = protection(&run);
            let mut next = run.start;
            // A run ends where its mapping does, and its memory may continue
            // elsewhere before that.
            while next < run.end {
                let left = usize::try_from(run.end - next).expect("usize is 64 bits wide");
                let (physical, limit) = state.user_extent(next, left)?;
                let end = run.end.min(next + (limit - physical));
                // The guest can't touch a guard page, whatever its mapping
                // allows.
                let mut add = |range: HostRange| {
                    let page = |address: u64| (physical + (address - next)) / page_size;
                    let guards = state.pages.guard_pages();
                    let mut open = range.start;
                    for &guard in guards.range(page(range.start)..page(range.end)) {
                        let guard = next + (guard * page_size - physical);
                        if open < guard {
                            push(range.part(open, guard, protection));
                        }
                        open = guard + page_size;
                        push(range.part(guard, open, libc::PROT_NONE));
                    }
                    if open < range.end {
                        push(range.part(open, range.end, protection));
                    }
                };
                let arena_range = |start: u64, end: u64| HostRange {
                    start,
                    end,
                    protection,
                    offset: arena.offset as u64 + (physical - self.guest_base()) + (start - next),
                    backing: arena.backing.clone(),
                };
                let mut unshared = next;
                let pages = physical / page_size..(physical + (end - next)) / page_size;
                for (&page, installed) in state.backing_pages.range(pages) {
                    let start = next + (page * page_size - physical);
                    if unshared < start {
                        add(arena_range(unshared, start));
                    }
                    unshared = start + page_size;
                    add(HostRange {
                        start,
                        end: unshared,
                        protection,
                        offset: installed._slice.offset as u64,
                        backing: installed._slice.backing.clone(),
                    });
                }
                if unshared < end {
                    add(arena_range(unshared, end));
                }
                next = end;
            }
        }
        Ok(HostRanges {
            version: state.host_ranges_version(),
            ranges,
        })
    }

    /// The access that the guest has given the page at user address `address`,
    /// or nothing if it has none mapped there. To Linux a guard page isn't
    /// mapped.
    pub fn user_access_at(&self, address: u64) -> Option<c_int> {
        let guard = self
            .user_range_to_guest(address, 1)
            .is_some_and(|page| self.is_guard_page(page));
        if guard {
            return None;
        }
        let found = self.user_mapping_runs_in(address, 1);
        found.runs.first().map(protection)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::fs::File;
    use std::ops::Range;
    use std::os::fd::AsRawFd;
    use std::os::fd::FromRawFd;
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;

    use super::super::SharedFileRangePlan;
    use super::super::UserWindow;
    use super::*;

    const PAGE: u64 = PAGE_SIZE as u64;
    const READ: u8 = libc::PROT_READ as u8;
    const WRITE: u8 = (libc::PROT_READ | libc::PROT_WRITE) as u8;
    const NONE: u8 = libc::PROT_NONE as u8;
    /// What a page that can be written allows before its mapping is declared.
    const UNDECLARED: u8 = WRITE | libc::PROT_EXEC as u8;

    /// A memory of 64 pages for a guest that a host process runs.
    fn memory() -> GuestMemory {
        let placement = Placement::host(0x7d00_0000_0000).expect("an end programs fit below");
        let memory = GuestMemory::placed(0, 64 * PAGE_SIZE, placement).expect("make a memory");
        memory.enable_user_access();
        memory
    }

    fn map(memory: &GuestMemory, pages: Range<u64>, protection: u8) {
        memory
            .map_user_protection(
                pages.start * PAGE,
                (pages.end - pages.start) * PAGE,
                protection,
            )
            .expect("map guest pages");
    }

    fn ranges(memory: &GuestMemory) -> Vec<HostRange> {
        memory.host_ranges().expect("list the ranges").ranges
    }

    /// For each range its user pages, its access, and its first page in its
    /// file.
    type Pages = Vec<(Range<u64>, u8, u64)>;

    fn pages(ranges: &[HostRange]) -> Pages {
        ranges
            .iter()
            .map(|range| {
                (
                    range.start / PAGE..range.end / PAGE,
                    range.protection as u8,
                    range.offset / PAGE,
                )
            })
            .collect()
    }

    #[test]
    fn a_host_placement_has_room_for_a_program() {
        let end = |end| Placement::host(end).map(Placement::user_end);
        for good in [Placement::LOWEST_HOST_END, 0x7d00_0000_0000, 1 << 47] {
            assert_eq!(end(good), Some(good));
        }
        for bad in [
            0,
            PAGE,
            128 << 20,
            Placement::LOWEST_HOST_END - PAGE,
            0x7d00_0000_0000 + 1,
            (1 << 47) + PAGE,
        ] {
            assert_eq!(end(bad), None, "{bad:#x}");
        }
    }

    #[test]
    fn neighbours_are_one_range_while_their_access_is_the_same() {
        let memory = memory();
        map(&memory, 16..18, WRITE);
        map(&memory, 18..20, WRITE);
        map(&memory, 21..22, WRITE);
        let all = ranges(&memory);
        assert_eq!(pages(&all), [(16..20, WRITE, 16), (21..22, WRITE, 21)]);

        memory
            .protect_user_range(17 * PAGE, PAGE, READ)
            .expect("change the access to a page");
        let split = ranges(&memory);
        assert_eq!(
            pages(&split),
            [
                (16..17, WRITE, 16),
                (17..18, READ, 17),
                (18..20, WRITE, 18),
                (21..22, WRITE, 21),
            ]
        );
        // The bytes are the same, so a host process only changes the access.
        assert!(split.iter().all(|range| range.same_bytes(&all[0])));

        memory
            .protect_user_range(17 * PAGE, PAGE, WRITE)
            .expect("change the access back");
        assert_eq!(pages(&ranges(&memory)), pages(&all));
    }

    #[test]
    fn a_shared_files_pages_in_a_run_come_from_the_file() {
        let memory = memory();
        map(&memory, 16..22, WRITE);
        // SAFETY: the name is a C string, and the descriptor is new.
        let file = unsafe {
            let descriptor = libc::memfd_create(c"shared".as_ptr(), libc::MFD_CLOEXEC);
            assert!(descriptor >= 0);
            File::from_raw_fd(descriptor)
        };
        file.set_len(4 * PAGE).expect("give the file four pages");
        memory
            .publish_shared_file_range(
                memory.allocation_guard(),
                SharedFileRangePlan {
                    address: 18 * PAGE,
                    length: 2 * PAGE_SIZE,
                    file: file.try_clone().expect("another descriptor").into(),
                    offset: PAGE,
                    readable: true,
                    writable: true,
                    max_writable: true,
                    cursors: None,
                },
            )
            .expect("share two of the file's pages");

        let ranges = ranges(&memory);
        assert_eq!(
            pages(&ranges),
            [
                (16..18, WRITE, 16),
                (18..20, UNDECLARED, 1),
                (20..22, WRITE, 20),
            ]
        );
        let inode = |descriptor: BorrowedFd<'_>| {
            let descriptor = descriptor.as_raw_fd();
            std::fs::metadata(format!("/proc/self/fd/{descriptor}"))
                .map(|data| std::os::unix::fs::MetadataExt::ino(&data))
                .expect("look at the file")
        };
        assert_eq!(inode(ranges[1].file()), inode(file.as_fd()));
        assert_eq!(inode(ranges[0].file()), inode(ranges[2].file()));
        assert_ne!(inode(ranges[0].file()), inode(file.as_fd()));
        assert!(ranges[0].same_bytes(&ranges[2]));
        assert!(!ranges[0].same_bytes(&ranges[1]));

        // A guard over the last page before the file's and its first one.
        memory.set_user_guards(17 * PAGE, 2 * PAGE, true);
        assert_eq!(
            pages(&self::ranges(&memory)),
            [
                (16..17, WRITE, 16),
                (17..18, NONE, 17),
                (18..19, NONE, 1),
                (19..20, UNDECLARED, 2),
                (20..22, WRITE, 20),
            ]
        );
    }

    #[test]
    fn a_guard_page_has_no_access_until_its_guard_goes() {
        let memory = memory();
        map(&memory, 16..20, WRITE);
        let without = memory.host_ranges().expect("list the ranges");
        assert!(!memory.set_user_guards(17 * PAGE, PAGE, true).private_file);
        let with = memory.host_ranges().expect("list the ranges");
        assert_ne!(with.version, without.version);
        assert_eq!(
            pages(&with.ranges),
            [(16..17, WRITE, 16), (17..18, NONE, 17), (18..20, WRITE, 18)]
        );
        assert!(
            with.ranges
                .iter()
                .all(|range| range.same_bytes(&without.ranges[0]))
        );

        // A guard at either end of a mapping cuts it once, and two beside each
        // other are one range.
        memory.set_user_guards(16 * PAGE, PAGE, true);
        memory.set_user_guards(19 * PAGE, PAGE, true);
        assert_eq!(
            pages(&ranges(&memory)),
            [(16..18, NONE, 16), (18..19, WRITE, 18), (19..20, NONE, 19)]
        );
        // Under the guards the mapping gets another access.
        memory
            .protect_user_range(16 * PAGE, 4 * PAGE, READ)
            .expect("change the access to the mapping");
        assert_eq!(
            pages(&ranges(&memory)),
            [(16..18, NONE, 16), (18..19, READ, 18), (19..20, NONE, 19)]
        );
        memory.set_user_guards(16 * PAGE, 4 * PAGE, false);
        assert_eq!(pages(&ranges(&memory)), [(16..20, READ, 16)]);
    }

    /// One mapping can cross from a window into the next, where its bytes go
    /// on in another part of the memory.
    #[test]
    fn a_run_through_two_windows_follows_each_ones_bytes() {
        let memory = memory();
        let user = 0x5555_5555_0000;
        for (first, at) in [(40, user), (24, user + 2 * PAGE)] {
            memory
                .establish_user_window(UserWindow {
                    physical_start: first * PAGE,
                    physical_end: (first + 2) * PAGE,
                    user_start: at,
                    user_end: at + 2 * PAGE,
                })
                .expect("place a window");
            // This takes the memory's own addresses, like the window's.
            map(&memory, first..first + 2, WRITE);
        }
        let first = user / PAGE;
        assert_eq!(memory.user_mapping_runs().runs.len(), 1);
        assert_eq!(
            pages(&ranges(&memory)),
            [
                (first..first + 2, WRITE, 40),
                (first + 2..first + 4, WRITE, 24),
            ]
        );
    }

    /// The pages and their files stay as they are, but other addresses name
    /// them.
    #[test]
    fn a_change_of_the_layout_alone_changes_the_version() {
        let memory = memory();
        let user = 0x5555_5555_0000;
        let window = |first: u64| UserWindow {
            physical_start: first * PAGE,
            physical_end: (first + 2) * PAGE,
            user_start: user,
            user_end: user + 2 * PAGE,
        };
        memory
            .establish_user_window(window(40))
            .expect("place a window");
        for pages in [16..18, 24..26, 40..42] {
            map(&memory, pages, WRITE);
        }
        let first = user / PAGE;
        let list = || {
            let HostRanges { version, ranges } = memory.host_ranges().expect("list the ranges");
            assert_eq!(version, memory.host_ranges_version());
            (version, pages(&ranges))
        };
        let placed = list();
        assert_eq!(
            placed.1,
            [
                (16..18, WRITE, 16),
                (24..26, WRITE, 24),
                (first..first + 2, WRITE, 40),
            ]
        );
        memory
            .establish_user_window(window(24))
            .expect("place the window elsewhere");
        let moved = list();
        assert_eq!(
            moved.1,
            [(16..18, WRITE, 16), (first..first + 2, WRITE, 24)]
        );
        memory.set_user_identity_end(17 * PAGE);
        let shortened = list();
        assert_eq!(
            shortened.1,
            [(16..17, WRITE, 16), (first..first + 2, WRITE, 24)]
        );
        memory.clear_user_layout();
        let cleared = list();
        assert_eq!(
            cleared.1,
            [
                (16..18, WRITE, 16),
                (24..26, WRITE, 24),
                (40..42, WRITE, 40),
            ]
        );
        for (before, after) in [
            (&placed, &moved),
            (&moved, &shortened),
            (&shortened, &cleared),
        ] {
            assert_ne!(before.0, after.0);
        }
    }

    #[test]
    fn no_window_reaches_past_the_placements_end() {
        let memory = memory();
        let end = memory.placement().user_end();
        let window = |user_end: u64| UserWindow {
            physical_start: 40 * PAGE,
            physical_end: 42 * PAGE,
            user_start: user_end - 2 * PAGE,
            user_end,
        };
        for past in [end + PAGE, end + 2 * PAGE, USER_ADDRESS_END] {
            assert!(
                memory.establish_user_window(window(past)).is_err(),
                "a window that ends at {past:#x}"
            );
        }
        memory
            .establish_user_window(window(end))
            .expect("place a window at the end");
    }

    /// Another thread reads while the mappings change. Every list it gets is
    /// the one that belongs to the version that came with it.
    #[test]
    fn a_version_and_its_ranges_are_of_one_moment() {
        fn list(memory: &GuestMemory) -> ([u64; 4], Pages) {
            let HostRanges { version, ranges } = memory.host_ranges().expect("list the ranges");
            (version, pages(&ranges))
        }

        let memory = memory();
        let done = Arc::new(AtomicBool::new(false));
        let reads = Arc::new(AtomicUsize::new(0));
        let reader = {
            let (memory, done, reads) = (memory.clone(), done.clone(), reads.clone());
            crate::supervisor_thread::builder()
                .spawn(move || {
                    let mut read = Vec::new();
                    while !done.load(Ordering::Acquire) {
                        read.push(list(&memory));
                        reads.store(read.len(), Ordering::Release);
                    }
                    read
                })
                .expect("start the reader")
        };
        // Only this thread changes anything, so what it reads after each
        // change is what belongs to the version.
        let mut written = HashMap::new();
        for round in 0.. {
            // A busy host can start the reader late.
            let enough = round >= 4000 && reads.load(Ordering::Acquire) >= 100;
            if enough || reader.is_finished() {
                break;
            }
            let pages = 16 + round % 7..24 + round % 11;
            match round % 3 {
                0 => map(&memory, pages, WRITE),
                1 => map(&memory, pages, READ),
                _ => memory
                    .unmap_user_range(pages.start * PAGE, (pages.end - pages.start) * PAGE)
                    .expect("unmap guest pages"),
            }
            written.extend([list(&memory)]);
        }
        done.store(true, Ordering::Release);
        let read = reader.join().expect("read the ranges");
        let known = read
            .iter()
            .filter_map(|(version, ranges)| Some((written.get(version)?, ranges)));
        let mut checked = 0;
        for (expected, ranges) in known {
            assert_eq!(ranges, expected);
            checked += 1;
        }
        assert!(checked > 0);
    }
}
