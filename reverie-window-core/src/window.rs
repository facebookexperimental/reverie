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

use std::collections::VecDeque;
use std::ffi::c_int;
use std::ops::Range;
use std::os::fd::BorrowedFd;
use std::sync::Arc;
use std::sync::Condvar;
use std::sync::Mutex;
use std::sync::MutexGuard;
use std::time::Duration;
use std::time::Instant;

use reverie_kvm_core::GuestMemory;
use reverie_kvm_core::hosted::Traps;
use reverie_kvm_core::memory::HostRange;
use reverie_kvm_core::memory::HostRanges;
use reverie_kvm_core::memory::Placement;

use crate::Error;
use crate::Result;
use crate::cpu::Cpu;
use crate::trap::InterruptibleThread;
use crate::trap::Thread;
use crate::trap::Trap;
use crate::r#unsafe::addresses::Addresses;
use crate::r#unsafe::push;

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
    turns: Turns,
}

/// One guest task as the window can reach it: its id, whether another task
/// has pushed it, and the push itself. The pushed check is an acquire load
/// in the caller's implementation, because the window blocks the signal and
/// then checks it before entry, and that ordering prevents a lost push.
pub trait WindowGuest: Send + Sync {
    fn id(&self) -> i32;
    fn pushed(&self) -> bool;
    /// Takes the guest's host thread out of the guest's code, by a signal that
    /// has been sent when this returns. The window calls this only during the
    /// guest's turn, and that turn doesn't end before this has returned. So
    /// that thread is still there, and the signal doesn't reach it in
    /// something it does after the turn. This may use the window, but it
    /// mustn't wait for the turn to end.
    fn push(&self);
}

/// Whose turn it is to use the window, and what the window shows meanwhile.
///
/// Guests wait here in the open rather than inside a bare mutex, so the
/// choice of who runs next is one step this crate makes on purpose
/// (`who_runs_next`), with every waiting guest named. Today that choice is
/// the guest that has waited longest. A caller that schedules its guests
/// itself can own that one step later without touching how a guest enters
/// or leaves, which a mutex would have hidden from it.
///
/// The state lock is held only to choose a guest and to change what the
/// window shows, never while a guest runs or is pushed. Other guests can
/// therefore join the queue while one runs, and a guest that waits in a system
/// call isn't in the queue at all: LinuxEmu holds that host thread outside the
/// window.
#[derive(Default)]
struct Turns {
    state: Mutex<TurnState>,
    /// Woken when a push of the guest that runs has been sent.
    sent: Condvar,
}

#[derive(Default)]
struct TurnState {
    view: View,
    waiting: VecDeque<Waiting>,
    /// The guest using the window now, if one is, so a guest that has waited
    /// long enough can push it out.
    running: Option<Running>,
    next_ticket: u64,
    /// The two guests that met where no two may ([`Overlap::Fails`]), by their
    /// host threads: the one that was here, and the one that came.
    overlap: Option<(i32, i32)>,
}

struct Running {
    ticket: u64,
    task: Option<Arc<dyn WindowGuest>>,
    /// When a guest that waits may push this one. Nobody pushes housekeeping,
    /// which stops by itself, or a guest whose turn is about to end.
    until: Option<Instant>,
    push: Push,
}

/// What a guest does when another one has the window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Overlap {
    /// It waits for its turn.
    Waits,
    /// Both fail with [`Error::Overlap`], and so does every guest of this
    /// kind from then on. This is for a caller that decides itself which guest
    /// runs next and lets only one run at a time: if two meet here, that
    /// caller has made a mistake, and waiting would hide it.
    Fails,
}

/// How far the last push of the guest that runs has come.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Push {
    /// This turn has had none.
    Never,
    /// Another thread is sending it.
    OnItsWay,
    /// The guest's host thread has it, or gets it from its next system call.
    Sent,
}

/// How long a guest may compute while another waits for the window, from the
/// start of its turn. A guest that makes system calls gives the window up at
/// each one, so this only bounds one that doesn't.
const QUANTUM: Duration = Duration::from_millis(10);

/// One guest waiting for the window, in the order it arrived.
struct Waiting {
    ticket: u64,
    /// The guest task, or nothing for the runner's own housekeeping. The
    /// choice below doesn't read it yet, because waiting longest is enough
    /// for a prototype; a scheduler's choice can.
    guest: Option<i32>,
    /// This waiter's own wake, so a turn's end can wake only the next guest
    /// rather than every guest waiting behind it.
    chosen: Arc<Condvar>,
}

/// The ticket of the guest that runs next: the one that has waited longest.
fn who_runs_next(waiting: &VecDeque<Waiting>) -> Option<u64> {
    waiting.front().map(|waiting| waiting.ticket)
}

/// One guest's turn in the window. Dropping it lets the next guest be chosen,
/// even if the guest's entry panicked. A push from another guest arrives before
/// that, and none comes after it.
pub struct Turn<'a> {
    window: &'a Window,
    ticket: u64,
}

impl TurnState {
    /// How far the last push in this turn has come.
    fn push(&self) -> Push {
        self.running
            .as_ref()
            .map_or(Push::Never, |running| running.push)
    }

    /// The guest that has the window or waits for it, if one does.
    fn guest(&self) -> Option<i32> {
        let running = self
            .running
            .as_ref()
            .and_then(|running| running.task.as_ref());
        running
            .map(|task| task.id())
            .or_else(|| self.waiting.iter().find_map(|waiting| waiting.guest))
    }

    /// Fails once two guests have met where no two may.
    fn check_overlap(&self) -> Result<()> {
        match self.overlap {
            Some((running, entering)) => Err(Error::Overlap { running, entering }),
            None => Ok(()),
        }
    }
}

impl Turns {
    /// Waits until `guest` is chosen to use the window, or gives up its place
    /// if another task pushes it first. A process that's ending shouldn't
    /// wait for a turn it no longer needs, and a task with a signal to take
    /// shouldn't wait behind a guest that computes.
    ///
    /// The guest that's next pushes the one that has run for a whole quantum.
    /// That's what takes the processor away from a guest that spins: it stops
    /// like a fault would stop it, finds nothing pending, and queues again
    /// behind the guest that pushed it.
    fn take<'a>(
        &'a self,
        window: &'a Window,
        guest: Option<&Arc<dyn WindowGuest>>,
    ) -> Option<Turn<'a>> {
        self.wait(self.lock(), window, guest, Overlap::Waits)
    }

    /// As [`Self::take`], for a guest that fails where it would meet another
    /// one ([`Overlap::Fails`]). It still waits for housekeeping.
    fn take_alone<'a>(
        &'a self,
        window: &'a Window,
        guest: &Arc<dyn WindowGuest>,
    ) -> Result<Option<Turn<'a>>> {
        let mut state = self.lock();
        if let Some(other) = state.guest() {
            state.overlap.get_or_insert((other, guest.id()));
            // The other one has to learn of this. It may compute for good, or
            // wait for its turn.
            drop(self.push_running(state));
            self.wake();
            state = self.lock();
        }
        state.check_overlap()?;
        let turn = self.wait(state, window, Some(guest), Overlap::Fails);
        // Another guest may have come while this one waited.
        let checked = self.lock().check_overlap();
        checked.map(|()| turn)
    }

    fn wait<'a>(
        &'a self,
        mut state: MutexGuard<'a, TurnState>,
        window: &'a Window,
        guest: Option<&Arc<dyn WindowGuest>>,
        overlap: Overlap,
    ) -> Option<Turn<'a>> {
        let ticket = state.next_ticket;
        state.next_ticket += 1;
        let chosen = Arc::new(Condvar::new());
        state.waiting.push_back(Waiting {
            ticket,
            guest: guest.map(|task| task.id()),
            chosen: chosen.clone(),
        });
        loop {
            let fails = overlap == Overlap::Fails && state.overlap.is_some();
            if fails || guest.is_some_and(|task| task.pushed()) {
                state.waiting.retain(|waiting| waiting.ticket != ticket);
                let next = state.waiting.front().map(|waiting| waiting.chosen.clone());
                drop(state);
                // The guest behind this one may be next now.
                if let Some(next) = next {
                    next.notify_all();
                }
                return None;
            }
            // Only the guest at the front pushes, so a queue of waiters
            // doesn't signal the running guest once each.
            let mut wait = QUANTUM;
            if who_runs_next(&state.waiting) == Some(ticket) {
                let now = Instant::now();
                let Some(running) = &state.running else {
                    state.waiting.retain(|waiting| waiting.ticket != ticket);
                    state.running = Some(Running {
                        ticket,
                        task: guest.cloned(),
                        until: guest.map(|_| now + QUANTUM),
                        push: Push::Never,
                    });
                    return Some(Turn { window, ticket });
                };
                match running.until {
                    Some(until) if until <= now => {
                        state = self.push_running(state);
                        continue;
                    }
                    Some(until) => wait = until - now,
                    None => {}
                }
            }
            state = chosen
                .wait_timeout(state, wait)
                .expect("a guest's entry panicked")
                .0;
        }
    }

    /// Pushes the guest that runs, unless another thread is doing so, and
    /// gives it another quantum. The state isn't locked meanwhile, but that
    /// guest's turn doesn't end before the push has been sent ([`Turn`]).
    fn push_running<'a>(
        &'a self,
        mut state: MutexGuard<'a, TurnState>,
    ) -> MutexGuard<'a, TurnState> {
        /// Lets the turn end, even if the push panicked.
        struct Sending<'a>(&'a Turns);

        impl Drop for Sending<'_> {
            fn drop(&mut self) {
                let mut state = self.0.lock();
                let running = state.running.as_mut().expect("the turn lasts until now");
                running.push = Push::Sent;
                drop(state);
                self.0.sent.notify_all();
            }
        }

        let Some(Running {
            task: Some(task),
            until: Some(until),
            push,
            ..
        }) = &mut state.running
        else {
            return state;
        };
        *until = Instant::now() + QUANTUM;
        if *push == Push::OnItsWay {
            return state;
        }
        *push = Push::OnItsWay;
        let task = task.clone();
        drop(state);
        let sending = Sending(self);
        task.push();
        drop(sending);
        self.lock()
    }

    /// Wakes the queue, so a guest another task has just pushed can notice.
    /// The signal alone can't do this, because a host condition variable
    /// goes back to sleep after one.
    fn wake(&self) {
        let waiting: Vec<_> = self
            .lock()
            .waiting
            .iter()
            .map(|waiting| waiting.chosen.clone())
            .collect();
        for chosen in waiting {
            chosen.notify_all();
        }
    }

    fn lock(&self) -> MutexGuard<'_, TurnState> {
        self.state.lock().expect("a guest's entry panicked")
    }
}

impl Turn<'_> {
    /// Runs the guest until it stops, keeping this turn for the caller.
    pub fn run(
        &self,
        guest: &Arc<dyn WindowGuest>,
        thread: &Thread,
        cpu: &mut Cpu,
        memory: &GuestMemory,
    ) -> Result<Trap> {
        self.show(memory)?;
        // Block the push for the check, so one can't arrive between it and
        // the entry and then be forgotten by a guest that computes. The
        // guest's frame unblocks it again, so a push sent from here on stops
        // the guest itself.
        let blocked = push::block();
        if guest.pushed() {
            return Ok(Trap::Pushed);
        }
        let traps = Traps::default();
        thread.run(cpu, &self.window.addresses, traps, blocked)
    }

    /// Whether `memory` has changed since the guest was last let run. Another
    /// thread's system call can change it during this turn, and the window
    /// shows that only when the guest runs again.
    pub fn outdated(&self, memory: &GuestMemory) -> bool {
        self.view(|view| view.outdated(memory))
    }

    /// Makes the window show `memory` for the entry that comes next.
    fn show(&self, memory: &GuestMemory) -> Result<()> {
        self.view(|view| {
            view.show(memory, &self.window.addresses)?;
            view.counts.entries += 1;
            Ok(())
        })
    }

    /// Changes what the window shows. Only the guest whose turn it is may, and
    /// it does so before it runs rather than while it runs.
    fn view<T>(&self, change: impl FnOnce(&mut View) -> T) -> T {
        change(&mut self.window.turns.lock().view)
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let turns = &self.window.turns;
        let mut state = turns.lock();
        state
            .running
            .as_mut()
            .filter(|running| running.ticket == self.ticket)
            .expect("a turn ended twice")
            .until = None;
        state = turns
            .sent
            .wait_while(state, |state| state.push() == Push::OnItsWay)
            .expect("a guest's entry panicked");
        if state.push() == Push::Sent {
            push::receive();
        }
        state.running = None;
        let next = state.waiting.front().map(|waiting| waiting.chosen.clone());
        drop(state);
        if let Some(next) = next {
            next.notify_all();
        }
    }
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
            turns: Turns::default(),
        })
    }

    /// A window for tests of who uses it. It has no addresses.
    #[cfg(test)]
    pub(crate) fn unreserved() -> Self {
        Self {
            addresses: Addresses::unreserved(),
            turns: Turns::default(),
        }
    }

    /// Waits for `guest`'s turn. The caller may keep it through calls that
    /// can't wait, which is what stops two busy guests from remapping the
    /// window at every system call; it gives the turn up before a call that
    /// may wait, at an exit, and after a fixed number of calls.
    pub fn turn(&self, guest: &Arc<dyn WindowGuest>) -> Option<Turn<'_>> {
        self.turns.take(self, Some(guest))
    }

    /// Runs one guest entry, taking and dropping a turn for it alone.
    pub fn run(
        &self,
        guest: &Arc<dyn WindowGuest>,
        thread: &Thread,
        cpu: &mut Cpu,
        memory: &GuestMemory,
    ) -> Result<Trap> {
        match self.turn(guest) {
            Some(turn) => turn.run(guest, thread, cpu, memory),
            None => Ok(Trap::Pushed),
        }
    }

    /// Wakes guests waiting for the window, after another task pushes one.
    pub fn wake(&self) {
        self.turns.wake();
    }

    /// Does `work` while no guest runs, which is what copying a memory one
    /// of its threads is still writing needs.
    pub fn while_stopped<T>(&self, work: impl FnOnce() -> T) -> T {
        let _turn = self
            .turns
            .take(self, None)
            .expect("housekeeping isn't pushed");
        work()
    }

    /// As [`Self::run`], on a thread that keeps its own signal mask, with
    /// `traps` on while the guest runs, and with `overlap` if it meets another
    /// guest.
    #[expect(
        clippy::too_many_arguments,
        reason = "the counter descriptor rides with the entry it counts"
    )]
    pub(crate) fn run_interruptibly(
        &self,
        guest: &Arc<dyn WindowGuest>,
        thread: &InterruptibleThread,
        cpu: &mut Cpu,
        memory: &GuestMemory,
        traps: Traps,
        perf_fd: i64,
        overlap: Overlap,
    ) -> Result<(Trap, bool)> {
        // The turn lasts until the guest has stopped.
        let trap = thread.run(cpu, &self.addresses, traps, perf_fd, || {
            let turn = match overlap {
                Overlap::Waits => self.turn(guest),
                Overlap::Fails => self.turns.take_alone(self, guest)?,
            };
            if let Some(turn) = &turn {
                turn.show(memory)?;
            }
            Ok(turn.filter(|_| !guest.pushed()))
        })?;
        if overlap == Overlap::Fails {
            self.turns.lock().check_overlap()?;
        }
        Ok(trap)
    }

    /// A processor as the kernel leaves it at a program's start. Before any
    /// guest exists, one enters here where nothing is mapped and stops before
    /// its first instruction, so its state is the one every program starts
    /// with, as the kernel writes it down on this host.
    pub(crate) fn fresh_cpu(&self, thread: &InterruptibleThread) -> Result<Cpu> {
        let turn = self
            .turns
            .take(self, None)
            .expect("housekeeping isn't pushed");
        turn.view(|view| assert!(view.shown.is_none(), "a guest in the window already"));
        let mut cpu = Cpu::at_entry(WINDOW_START, WINDOW_START);
        match thread
            .run(&mut cpu, &self.addresses, Traps::default(), -1, || {
                Ok(Some(()))
            })?
            .0
        {
            Trap::Fault(fault) if fault.address == WINDOW_START => Ok(cpu),
            other => Err(Error::Unsupported(format!(
                "a host where an empty window stops a guest with {other:?}"
            ))),
        }
    }

    /// Stops showing `memory`, whose process has ended or runs another
    /// program now, so that the files it mapped can be closed.
    pub fn forget(&self, memory: &GuestMemory) -> Result<()> {
        // Housekeeping takes a turn like a guest does, since it changes the
        // same addresses a running guest is using.
        self.turns
            .take(self, None)
            .expect("housekeeping isn't pushed")
            .view(|view| match &view.shown {
                Some(shown) if shown.memory.same_address_space(memory) => {
                    view.replace(None, &self.addresses)
                }
                _ => Ok(()),
            })
    }

    /// What the window did so far.
    pub fn counts(&self) -> Counts {
        self.turns.lock().view.counts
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

    /// Whether the window shows something else than `memory` as it is now.
    fn outdated(&self, memory: &GuestMemory) -> bool {
        !self.shown.as_ref().is_some_and(|shown| {
            shown.memory.same_address_space(memory)
                && shown.mapped.version == memory.host_ranges_version()
        })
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
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::AtomicU32;
    use std::sync::atomic::Ordering::SeqCst;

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

    #[test]
    fn a_memory_that_changed_since_it_was_shown_is_outdated() {
        let memories = [memory(&[(0..8, WRITE)]), memory(&[(0..8, WRITE)])];
        let (mut view, record) = (View::default(), Record::default());
        assert!(view.outdated(&memories[0]), "nothing is shown");
        view.show(&memories[0], &record).expect("show a memory");
        assert!(!view.outdated(&memories[0]));
        assert!(view.outdated(&memories[1]), "another memory");
        map(&memories[0], 8..9, WRITE);
        assert!(view.outdated(&memories[0]), "one more page");
        view.show(&memories[0], &record).expect("show the change");
        assert!(!view.outdated(&memories[0]));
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

    /// A guest that waits for the window and never runs in it.
    #[derive(Default)]
    struct Waiter {
        id: i32,
        /// Whether another task wants it back.
        wanted: AtomicBool,
        /// How often it was to leave its guest code.
        pushes: AtomicU32,
    }

    impl WindowGuest for Waiter {
        fn id(&self) -> i32 {
            self.id
        }

        fn pushed(&self) -> bool {
            self.wanted.load(SeqCst)
        }

        fn push(&self) {
            self.pushes.fetch_add(1, SeqCst);
        }
    }

    fn waiter() -> (Arc<Waiter>, Arc<dyn WindowGuest>) {
        let waiter = Arc::new(Waiter::default());
        (waiter.clone(), waiter)
    }

    /// Waits until `reached`, which another thread sees to. A minute without it
    /// means it won't come.
    #[track_caller]
    fn until(reached: impl Fn() -> bool) {
        let start = Instant::now();
        while !reached() {
            assert!(start.elapsed().as_secs() < 60, "it doesn't come");
            std::thread::yield_now();
        }
    }

    /// Does `work` on another thread. If it waits for good, a minute is enough
    /// to tell.
    #[track_caller]
    fn within_a_minute<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
        let (sender, result) = std::sync::mpsc::channel();
        std::thread::spawn(move || sender.send(work()));
        result
            .recv_timeout(Duration::from_secs(60))
            .expect("work that ends")
    }

    #[test]
    fn the_guest_that_has_waited_longest_is_next() {
        let window = Window::unreserved();
        let first = window.turn(&waiter().1).expect("a free window");
        let order = Mutex::new(Vec::new());
        std::thread::scope(|scope| {
            for guest in 1..=5 {
                scope.spawn({
                    let (window, order) = (&window, &order);
                    move || {
                        let _turn = window.turn(&waiter().1).expect("a turn");
                        order.lock().expect("the order so far").push(guest);
                    }
                });
                // The next one comes when this one is in the queue.
                until(|| window.turns.lock().waiting.len() == guest);
            }
            drop(first);
        });
        assert_eq!(order.into_inner().expect("the order"), [1, 2, 3, 4, 5]);
    }

    /// The one that runs wouldn't stop by itself: it only ends its turn after
    /// it was pushed.
    #[test]
    fn a_guest_that_waits_pushes_the_one_that_runs() {
        let window = Window::unreserved();
        let (running, guest) = waiter();
        let turn = window.turn(&guest).expect("a free window");
        std::thread::scope(|scope| {
            let next = scope.spawn(|| window.turn(&waiter().1).is_some());
            until(|| running.pushes.load(SeqCst) > 0);
            drop(turn);
            assert!(next.join().expect("the guest that waited"));
        });
    }

    /// A guest whose push takes a while and uses the window itself.
    struct PushedSlowly {
        window: Arc<Window>,
        /// How many pushes of it have begun, and how many have ended.
        begun: AtomicU32,
        ended: AtomicU32,
    }

    impl WindowGuest for PushedSlowly {
        fn id(&self) -> i32 {
            0
        }

        fn pushed(&self) -> bool {
            false
        }

        fn push(&self) {
            self.window.wake();
            self.begun.fetch_add(1, SeqCst);
            std::thread::sleep(3 * QUANTUM);
            self.ended.fetch_add(1, SeqCst);
        }
    }

    #[test]
    fn a_turn_lasts_until_its_push_has_been_sent() {
        let window = Arc::new(Window::unreserved());
        let pushed = Arc::new(PushedSlowly {
            window: window.clone(),
            begun: AtomicU32::new(0),
            ended: AtomicU32::new(0),
        });
        // If a push waits for the window for good, so does everyone else.
        within_a_minute(move || {
            let guest: Arc<dyn WindowGuest> = pushed.clone();
            let turn = window.turn(&guest).expect("a free window");
            std::thread::scope(|scope| {
                let next = scope.spawn(|| window.turn(&waiter().1).is_some());
                until(|| pushed.begun.load(SeqCst) > 0);
                let before = pushed.begun.load(SeqCst);
                drop(turn);
                let (begun, ended) = (pushed.begun.load(SeqCst), pushed.ended.load(SeqCst));
                assert_eq!(begun, ended, "a push goes on after the turn");
                assert!(
                    begun <= before + 1,
                    "{} more pushes in a turn that was to end",
                    begun - before
                );
                assert!(next.join().expect("the guest that waited"));
            });
        });
    }

    /// How long the next guest has waited by then doesn't count.
    #[test]
    fn a_guest_has_a_quantum_from_the_start_of_its_turn() {
        let window = Window::unreserved();
        let first = window.turn(&waiter().1).expect("a free window");
        let (second, guest) = waiter();
        std::thread::scope(|scope| {
            let computes = scope.spawn(|| {
                let _turn = window.turn(&guest).expect("a turn");
                until(|| second.pushes.load(SeqCst) > 0);
                Instant::now()
            });
            until(|| window.turns.lock().waiting.len() == 1);
            scope.spawn(|| window.turn(&waiter().1).is_some());
            until(|| window.turns.lock().waiting.len() == 2);
            std::thread::sleep(QUANTUM / 2);
            let start = Instant::now();
            drop(first);
            let pushed = computes.join().expect("the guest that computes");
            assert!(
                pushed - start >= QUANTUM,
                "pushed after {:?}",
                pushed - start
            );
        });
    }

    /// The guest with this id, for a caller that lets one run at a time.
    fn alone(window: &Window, id: i32) -> Result<bool> {
        let guest: Arc<dyn WindowGuest> = Arc::new(Waiter {
            id,
            ..Waiter::default()
        });
        let turn = window.turns.take_alone(window, &guest)?;
        Ok(turn.is_some())
    }

    /// Whether the guests `running` and `entering` have met.
    fn met<T>(result: &Result<T>, running: i32, entering: i32) -> bool {
        matches!(result, Err(Error::Overlap { running: a, entering: b }) if (*a, *b) == (running, entering))
    }

    /// The one that runs is pushed for it, and its push may use the window.
    #[test]
    fn a_second_guest_fails_and_pushes_the_first() {
        let window = Arc::new(Window::unreserved());
        let pushed = Arc::new(PushedSlowly {
            window: window.clone(),
            begun: AtomicU32::new(0),
            ended: AtomicU32::new(0),
        });
        // If a push waits for the window for good, so does everyone else.
        let (second, first) = within_a_minute(move || {
            let guest: Arc<dyn WindowGuest> = pushed.clone();
            let turn = window.turns.take_alone(&window, &guest);
            let turn = turn.expect("nobody else").expect("a free window");
            let second = alone(&window, 2);
            assert_eq!(pushed.ended.load(SeqCst), 1);
            drop(turn);
            let first = window.turns.lock().check_overlap();
            (second, first)
        });
        assert!(met(&second, 0, 2), "{second:?}");
        assert!(met(&first, 0, 2), "{first:?}");
    }

    /// The first guest waits for housekeeping when the second one comes, so
    /// there's nothing to push. It fails all the same, and at once.
    #[test]
    fn a_guest_that_waits_hears_of_a_second_one() {
        let window = Window::unreserved();
        std::thread::scope(|scope| {
            let housekeeping = window.turns.take(&window, None);
            let first = scope.spawn(|| alone(&window, 1));
            until(|| window.turns.lock().waiting.len() == 1);
            let second = alone(&window, 2);
            assert!(met(&second, 1, 2), "{second:?}");
            until(|| first.is_finished());
            let first = first.join().expect("the first guest");
            assert!(met(&first, 1, 2), "{first:?}");
            drop(housekeeping);
        });
        // A guest that may meet others still gets its turn.
        assert!(window.turn(&waiter().1).is_some());
    }

    #[test]
    fn a_guest_that_is_wanted_back_leaves_the_queue() {
        let window = Window::unreserved();
        let turn = window.turn(&waiter().1).expect("a free window");
        let (wanted, guest) = waiter();
        std::thread::scope(|scope| {
            let leaves = scope.spawn(|| window.turn(&guest).is_none());
            until(|| window.turns.lock().waiting.len() == 1);
            let behind = scope.spawn(|| window.turn(&waiter().1).is_some());
            until(|| window.turns.lock().waiting.len() == 2);
            wanted.wanted.store(true, SeqCst);
            window.wake();
            assert!(leaves.join().expect("the guest that is wanted back"));
            // The one behind it is next now.
            drop(turn);
            assert!(behind.join().expect("the guest behind it"));
        });
    }
}
