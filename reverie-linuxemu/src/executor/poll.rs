/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! select, poll and epoll (gVisor: pkg/sentry/syscalls/linux/sys_poll.go, sys_epoll.go, pkg/sentry/vfs/epoll.go).

use std::time::Duration;
use std::time::Instant;

use super::*;
use crate::signal::SignalFdWaiter;

/// Positive provenance is minted only by the corresponding native creator.
/// In particular, a virtual signalfd's eventfd carrier is not NativeEventFd.
#[derive(Clone, Debug)]
pub(crate) enum NativePollDescription {
    EventFd(Arc<NativeEventFd>),
    Epoll(Arc<EpollIdentity>),
}

/// An epoll's open file description, which every descriptor of the epoll
/// shares, dup, fork and `SCM_RIGHTS` aliases included: it ends when its
/// last owner goes, as Linux frees an eventpoll with its file.
#[derive(Debug, Default)]
pub(crate) struct EpollIdentity {
    /// The epoll's owners, as Linux's references to its file: its live
    /// descriptor entries ([`NativePollBinding`]s), one for each descriptor
    /// of it in a table, and its holds ([`EpollHold`]): a call that reached
    /// a descriptor of it that another thread closed meanwhile, the close
    /// itself until its publication, and each `SCM_RIGHTS` message in flight
    /// that carries it. A stale snapshot's reference to an entry is no
    /// owner, so the epoll ends with its last owner, whatever snapshots still
    /// name it.
    live: std::sync::atomic::AtomicUsize,
    /// The pidfds registered in this epoll, each with the guest descriptor
    /// number of its registration (`GuestPidfd::epoll_control`). Their
    /// registrations end with the epoll, which closes the host descriptors
    /// that stood for them (`GuestPidfd::epoll_ended`).
    pidfd_registrations: Mutex<Vec<(std::sync::Weak<GuestPidfd>, libc::c_int)>>,
    /// Once an `SCM_RIGHTS` message has carried the epoll, a host descriptor
    /// of it, with which a receive compares what it got ([`EpollTransfer`]).
    /// It goes with the epoll's end.
    pin: Mutex<Option<std::fs::File>>,
    /// Whether the epoll came from outside the run ([`received_epoll`]),
    /// where a process the run does not see can hold it, in a descriptor or
    /// a message still to reach the run. Every descriptor of the epoll, a
    /// dup's, a fork's or a received one's, shares it, as they share the
    /// identity. No pidfd for a guest process is added to such an epoll
    /// (`PIDFD_IMPORTED_EPOLL_REFUSAL`): its registration would have to last
    /// while that process holds the epoll, which the run cannot see.
    from_outside: bool,
}

impl EpollIdentity {
    /// Whether the epoll came from outside the run (`from_outside`).
    pub(super) fn came_from_outside(&self) -> bool {
        self.from_outside
    }

    /// Records the registration of guest descriptor number `fd` of `pidfd`
    /// in this epoll, for the epoll's end to end. The call that registers
    /// it reached a descriptor of the epoll, which keeps the epoll until the
    /// call ends, as Linux's `fdget` does, so the epoll has not ended.
    pub(super) fn register_pidfd(&self, pidfd: &Arc<GuestPidfd>, fd: libc::c_int) {
        let mut registered = self
            .pidfd_registrations
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        debug_assert_ne!(
            self.live.load(Ordering::SeqCst),
            0,
            "a call that can use an epoll keeps it"
        );
        registered.retain(|(pidfd, _)| pidfd.strong_count() != 0);
        registered.push((Arc::downgrade(pidfd), fd));
    }

    /// Forgets the registration of guest descriptor number `fd` of `pidfd`,
    /// which a DEL ended.
    pub(super) fn unregister_pidfd(&self, pidfd: &GuestPidfd, fd: libc::c_int) {
        let mut registered = self
            .pidfd_registrations
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(held) = registered.iter().position(|(registered, number)| {
            *number == fd && std::ptr::eq(registered.as_ptr(), pidfd)
        }) {
            registered.swap_remove(held);
        }
    }

    /// Ends the epoll's pidfd registrations now that its last owner has gone.
    /// Called with no epoll domain lock held, a leaf lock that the ends,
    /// which take pidfd locks and close host descriptors, must not run
    /// under.
    fn end(&self) {
        let registrations = std::mem::take(
            &mut *self
                .pidfd_registrations
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        );
        self.end_registrations(registrations);
        let _pin = self
            .pin
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
    }

    fn end_registrations(&self, registrations: Vec<(std::sync::Weak<GuestPidfd>, libc::c_int)>) {
        for (pidfd, fd) in registrations {
            if let Some(pidfd) = pidfd.upgrade() {
                pidfd.epoll_ended(fd, self);
            }
        }
    }

    /// Releases one owner of the epoll: true if it was the last, and so the
    /// epoll has ended.
    fn release(&self) -> bool {
        self.live.fetch_sub(1, Ordering::SeqCst) == 1
    }
}

// TODO-HUMAN-REVIEW(https://github.com/rrnewton/reverie/pull/1410): Review epoll ends.
/// The last reference ends whatever registrations remain, as when the
/// epoll's entries went with no close, as its creation failing does.
impl Drop for EpollIdentity {
    fn drop(&mut self) {
        let registrations = std::mem::take(
            self.pidfd_registrations
                .get_mut()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        );
        self.end_registrations(registrations);
    }
}

/// One owner of an epoll other than a descriptor entry ([`EpollIdentity`]).
/// It releases the epoll when it goes, and ends it if it was the last
/// owner, so it goes with no epoll domain, copy ledger or identity table
/// lock held: an epoll's end takes pidfd locks and closes host descriptors.
/// A file table may be locked, as for any epoll's end (file table, then
/// pidfd keys).
#[derive(Debug)]
pub(crate) struct EpollHold(Arc<EpollIdentity>);

impl EpollHold {
    /// Another owner of `epoll`, which an owner keeps meanwhile.
    pub(crate) fn new(epoll: &Arc<EpollIdentity>) -> Self {
        let owners = epoll.live.fetch_add(1, Ordering::SeqCst);
        debug_assert_ne!(owners, 0, "an epoll gets an owner only from another");
        Self(epoll.clone())
    }

    /// Another owner of `epoll`, unless it has ended: its last owner can go
    /// meanwhile, as when another thread closes its last descriptor.
    fn another(epoll: &Arc<EpollIdentity>) -> Option<Self> {
        epoll
            .live
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |owners| {
                (owners != 0).then_some(owners + 1)
            })
            .ok()
            .map(|_| Self(epoll.clone()))
    }

    /// The first owner of a new epoll identity, which it names, of an epoll
    /// that came from outside the run if `from_outside`.
    fn first(from_outside: bool) -> Self {
        Self(Arc::new(EpollIdentity {
            live: std::sync::atomic::AtomicUsize::new(1),
            pidfd_registrations: Mutex::default(),
            pin: Mutex::default(),
            from_outside,
        }))
    }
}

impl Drop for EpollHold {
    fn drop(&mut self) {
        if self.0.release() {
            self.0.end();
        }
    }
}

// TODO-HUMAN-REVIEW(https://github.com/rrnewton/reverie/pull/1410): Review epoll rights in flight.
/// An epoll that a receive can get, as [`ProcTransfer`] is a procfs
/// description: one that `SCM_RIGHTS` messages carry, or one that a receive
/// got from outside the run. A receiver's descriptor of it joins its
/// identity: the receive finds this record by comparing the received host
/// descriptor with the epoll's pin (`EpollIdentity::pin`), as long as the
/// epoll lives ([`received_epoll`]). Its rights in flight own the epoll
/// (`hold`), as a Linux message in flight holds the files it carries, so a
/// sender's close of its last descriptor leaves the epoll, and its pidfd
/// registrations, to the receiver.
///
/// A right goes when a guest receives it, when the send that would carry it
/// queues nothing ([`release_epoll_transfers`]), and when a receive drops it
/// ([`release_dropped_epoll_transfers`]): one with too little room for its
/// rights; a read, readv, preadv2 or recv of a socket, which this backend
/// makes with room for every right and then drops those the guest does not
/// get, as Linux discards them (`receive_discarding_rights`); and a receive
/// whose copy into the guest's buffer faults after the host took the record
/// off the queue, which ends the run (`end_run_for_late_receive_fault`). One
/// that the host discards
/// unseen never goes: with the receiving socket closed while the message is
/// unread. Its record then keeps the epoll, with its pidfd registrations and
/// their host descriptors, for the rest of the run, and after
/// enough such rights to reach the bound, every later send of an epoll fails
/// with ETOOMANYREFS, where Linux's would succeed. Procfs rights have the
/// same bound, for the same reason.
///
/// While a peek is between its host receive and its lookup ([`PeekWindow`]),
/// the hold of an epoll whose last right a receive takes goes to the windows
/// open then, until each of them has closed: the peek may have got the epoll,
/// which it owns only once it has looked it up.
///
/// A message that may leave the run carries no epoll (`EPOLL_EXPORT_REFUSAL`):
/// a receiver outside the run would hold it where no record sees, so its
/// record could neither keep it as long as Linux does nor end it when Linux
/// does.
#[derive(Debug)]
pub(crate) struct EpollTransfer {
    epoll: std::sync::Weak<EpollIdentity>,
    /// While rights are in flight, their ownership of the epoll.
    hold: Option<EpollHold>,
    in_flight: usize,
}

/// Forgets the records of epolls that have ended: no receive can name one.
/// A record with rights in flight owns its epoll, so it stays. An upgrade
/// dropped here takes no lock: an epoll with an owner has another reference,
/// and one without has ended, with no registration left to end.
fn prune_epoll_transfers(table: &mut crate::elf::GuestFileIdentityTable) {
    table.epoll_transfers.retain(|transfer| {
        transfer.in_flight != 0
            || transfer
                .epoll
                .upgrade()
                .is_some_and(|epoll| epoll.live.load(Ordering::SeqCst) != 0)
    });
}

/// What [`register_epoll_transfer`] did with an epoll right.
pub(super) enum EpollRight {
    /// Recorded in flight: the message owns the epoll (`EpollTransfer`).
    Recorded,
    /// Not recorded, on a host that cannot compare open file descriptions.
    Unrecorded,
    /// Not recorded: the message may leave the run (`sends_into_the_run`).
    MayLeave,
}

/// Records one right in flight of `epoll`, whose host descriptor `host_fd` a
/// send from a socket at host object `sender` carries, if the send reaches a
/// receiver in the run (`sends_into_the_run`). The check and the record are
/// one critical section under the identity table's lock, so no export of the
/// pair's other end comes between them (`admit_socket_export`), and the send
/// relies on the pair's route until its host send ends (`route`), so no
/// connect of the socket does either (`RouteReliance`). On a host
/// that cannot compare open file descriptions no receive could find the
/// record, and no epoll has a pidfd registration to keep
/// (`descriptions_comparable`), so the right goes unrecorded. Past the bound
/// the send fails with ETOOMANYREFS, as Linux's does past its own. A pin that
/// cannot be made, under the hard descriptor limit either (`duplicate_epoll`),
/// ends the run (`end_run_for_descriptors`): no receive could find the
/// epoll's identity. Either way the host sees nothing.
pub(super) fn register_epoll_transfer<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    epoll: &Arc<EpollIdentity>,
    host_fd: RawFd,
    sender: Option<(libc::dev_t, libc::ino_t)>,
    route: &mut Option<RouteReliance>,
) -> Result<EpollRight, i64> {
    if !super::mapping_list::descriptions_comparable() {
        return Ok(EpollRight::Unrecorded);
    }
    let mut table = state
        .file_identity_table
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let Some(key) = sender.filter(|_| sends_into_the_run(&table, sender)) else {
        return Ok(EpollRight::MayLeave);
    };
    if route.is_none() {
        *route = Some(RouteReliance::take(state, &mut table, key));
    }
    prune_epoll_transfers(&mut table);
    if tracked_rights_in_flight_in(&table) >= tracked_rights_bound() {
        return Err(negative_errno(libc::ETOOMANYREFS));
    }
    {
        let mut pin = epoll
            .pin
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if pin.is_none() {
            match duplicate_epoll(host_fd) {
                Ok(copy) => *pin = Some(copy),
                Err(error) => {
                    return Err(end_run_for_descriptors(format!(
                        "KVM epoll identity: no host descriptor left to pin an epoll that a \
                         send carries (host descriptor {host_fd}): {error}, under {}; no \
                         receive of it could find its identity, so the run ends here",
                        reverie_kvm_core::host_limits::descriptor_limit_text(),
                    )));
                }
            }
        }
    }
    match table
        .epoll_transfers
        .iter_mut()
        .find(|transfer| std::ptr::eq(transfer.epoll.as_ptr(), Arc::as_ptr(epoll)))
    {
        Some(transfer) => {
            transfer.in_flight += 1;
            transfer.hold.get_or_insert_with(|| EpollHold::new(epoll));
        }
        None => table.epoll_transfers.push(EpollTransfer {
            epoll: Arc::downgrade(epoll),
            hold: Some(EpollHold::new(epoll)),
            in_flight: 1,
        }),
    }
    Ok(EpollRight::Recorded)
}

/// How many epoll rights sent in the run are in flight across the namespace,
/// by `table`, the identity table, locked.
pub(super) fn epoll_rights_in_flight_in(table: &crate::elf::GuestFileIdentityTable) -> usize {
    table
        .epoll_transfers
        .iter()
        .map(|transfer| transfer.in_flight)
        .sum()
}

/// A new host descriptor of the epoll whose host descriptor is `fd`, for a
/// pin, or the error that left the supervisor without one: past its soft
/// descriptor limit, it is made under its hard limit
/// (`with_hard_nofile_limit`).
pub(super) fn duplicate_epoll(fd: RawFd) -> std::io::Result<std::fs::File> {
    let duplicate = || {
        // SAFETY: fd is the caller's live host descriptor of the epoll;
        // F_DUPFD_CLOEXEC returns a new one above the standard descriptors.
        let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, libc::STDERR_FILENO + 1) };
        if copy < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: fcntl returned a new descriptor that nothing else owns.
        Ok(unsafe { std::fs::File::from_raw_fd(copy) })
    };
    match duplicate() {
        Err(error) if error.raw_os_error() == Some(libc::EMFILE) => {
            super::fd_table::with_hard_nofile_limit(duplicate)
        }
        duplicated => duplicated,
    }
}

/// Takes one right in flight of the record at `index`, if it has one, and
/// returns the record's hold if that was its last, for the caller to drop
/// once no lock is held, unless a peek window is open, which keeps it, with
/// the newest window open now: no window opened later can have got the epoll
/// ([`PeekWindow`]).
fn take_epoll_transfer(
    table: &mut crate::elf::GuestFileIdentityTable,
    index: usize,
) -> Option<EpollHold> {
    let transfer = &mut table.epoll_transfers[index];
    if transfer.in_flight == 0 {
        return None;
    }
    transfer.in_flight -= 1;
    if transfer.in_flight != 0 {
        return None;
    }
    let hold = transfer.hold.take()?;
    match table.open_peek_windows.last() {
        None => Some(hold),
        Some(&newest) => {
            table.peek_window_holds.push((newest, hold));
            None
        }
    }
}

/// Takes back one right of each epoll in `epolls`, whose send queued
/// nothing.
pub(super) fn release_epoll_transfers<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    epolls: &[Arc<EpollIdentity>],
) {
    // Declared before the table's guard, so that the holds are dropped, and
    // their epolls released, once the guard is released.
    let _released: Vec<_>;
    let mut table = state
        .file_identity_table
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    _released = epolls
        .iter()
        .filter_map(|epoll| {
            let index = table
                .epoll_transfers
                .iter()
                .position(|transfer| std::ptr::eq(transfer.epoll.as_ptr(), Arc::as_ptr(epoll)))?;
            take_epoll_transfer(&mut table, index)
        })
        .collect();
}

/// Whether host descriptor `fd` is an epoll.
fn is_epoll(fd: RawFd) -> bool {
    std::fs::read_link(format!("/proc/self/fd/{fd}"))
        .is_ok_and(|target| target.as_os_str() == "anon_inode:[eventpoll]")
}

/// The record that names the epoll whose host descriptor is `file`, with the
/// epoll, compared with each live epoll's pin by open file description. The
/// probe found a way to compare (`descriptions_comparable`), so a comparison
/// of two live descriptors that fails both ways breaks this backend's
/// invariant: it panics rather than give the epoll a second identity.
fn match_epoll_transfer(
    table: &crate::elf::GuestFileIdentityTable,
    file: &std::fs::File,
) -> Option<(usize, Arc<EpollIdentity>)> {
    table
        .epoll_transfers
        .iter()
        .enumerate()
        .find_map(|(index, transfer)| {
            let epoll = transfer.epoll.upgrade()?;
            let same = {
                let pin = epoll
                    .pin
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let pin = pin.as_ref()?;
                super::mapping_list::compare_descriptions(pin.as_raw_fd(), file.as_raw_fd())
                    .unwrap_or_else(|| {
                        panic!(
                            "neither kcmp nor F_DUPFD_QUERY compared host descriptor {} (an \
                             epoll's pin) with host descriptor {} (a received epoll), though \
                             the probe found {:?}",
                            pin.as_raw_fd(),
                            file.as_raw_fd(),
                            super::mapping_list::comparison_probe(),
                        )
                    })
            };
            same.then_some((index, epoll))
        })
}

#[cfg(test)]
std::thread_local! {
    /// Runs once on the calling thread when a receive has got an epoll from
    /// the host and has yet to look it up (`received_epoll`): where another
    /// process's receive can take the message meanwhile.
    pub(crate) static EPOLL_RECEIVED_TEST_HOOK: OneShotTestHook =
        const { std::cell::RefCell::new(None) };
}

/// An epoll a receive got: its identity, and the holds that keep it until
/// the received descriptor owns it ([`received_epoll`]).
pub(super) type ReceivedEpoll = (Arc<EpollIdentity>, Vec<EpollHold>);

/// The identity of the epoll whose host descriptor `file` a receive got, or
/// `None` if it is no epoll, with holds for the receive to drop once the
/// received descriptor owns the epoll: its own, which keeps the epoll until
/// then, and the record's, if the receive took the last right. The identity
/// is the one whose record matches the descriptor; a receive that consumes
/// the message, unlike a peek, takes one right of it. An epoll that no record
/// matches came from outside the run: it gets an identity of its own, marked
/// as from outside (`EpollIdentity::from_outside`), with a record of its pin,
/// so that later descriptors of it, in the same message or another, join it
/// while it lives.
/// A pin that cannot be made, under the hard descriptor limit either
/// (`duplicate_epoll`), ends the run (`end_run_for_descriptors`), whose
/// result the caller returns: the epoll's later descriptors would get
/// identities of their own. On a host that cannot compare open file
/// descriptions every received epoll gets an identity of its own, which no
/// pidfd registration tells apart (`descriptions_comparable`).
pub(super) fn received_epoll<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    file: &std::fs::File,
    peek: bool,
) -> Result<Option<ReceivedEpoll>, i64> {
    if !is_epoll(file.as_raw_fd()) {
        return Ok(None);
    }
    #[cfg(test)]
    run_one_shot_test_hook(&EPOLL_RECEIVED_TEST_HOOK);
    if !super::mapping_list::descriptions_comparable() {
        let hold = EpollHold::first(false);
        return Ok(Some((hold.0.clone(), vec![hold])));
    }
    let mut table = state
        .file_identity_table
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    prune_epoll_transfers(&mut table);
    if let Some((index, epoll)) = match_epoll_transfer(&table, file)
        && let Some(own) = EpollHold::another(&epoll)
    {
        let mut holds = vec![own];
        if !peek {
            holds.extend(take_epoll_transfer(&mut table, index));
        }
        return Ok(Some((epoll, holds)));
    }
    let pin = match duplicate_epoll(file.as_raw_fd()) {
        Ok(pin) => pin,
        Err(error) => {
            return Err(end_run_for_descriptors(format!(
                "KVM epoll identity: no host descriptor left to pin an epoll received from \
                 outside the run (host descriptor {}): {error}, under {}; its later \
                 descriptors would get identities of their own, so the run ends here",
                file.as_raw_fd(),
                reverie_kvm_core::host_limits::descriptor_limit_text(),
            )));
        }
    };
    let hold = EpollHold::first(true);
    let epoll = hold.0.clone();
    *epoll
        .pin
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(pin);
    table.epoll_transfers.push(EpollTransfer {
        epoll: Arc::downgrade(&epoll),
        hold: None,
        in_flight: 0,
    });
    Ok(Some((epoll, vec![hold])))
}

/// Takes back the rights of the epolls among `files`, which a receive got
/// from the host and drops. A peek leaves them queued, so in flight.
pub(super) fn release_dropped_epoll_transfers<'a, S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    files: impl IntoIterator<Item = &'a std::fs::File>,
    peek: bool,
) {
    if peek || !super::mapping_list::descriptions_comparable() {
        return;
    }
    let epolls: Vec<_> = files
        .into_iter()
        .filter(|file| is_epoll(file.as_raw_fd()))
        .collect();
    if epolls.is_empty() {
        return;
    }
    // Declared before the table's guard, as in `release_epoll_transfers`.
    let mut _released = Vec::new();
    let mut table = state
        .file_identity_table
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    for file in epolls {
        if let Some((index, _)) = match_epoll_transfer(&table, file) {
            _released.extend(take_epoll_transfer(&mut table, index));
        }
    }
}

/// A peek between its host receive and its lookup of the epolls it got
/// ([`received_epoll`]), which own nothing yet: another receive can take the
/// message meanwhile and close what it got. Opened before the host receive,
/// with a number above every earlier window's, it keeps the hold of an epoll
/// whose last right a receive takes meanwhile (`take_epoll_transfer`) until
/// it, and every other window open then, has closed, so the peeked epoll
/// outlives the window, and the peek's lookup holds it. A window opened after
/// the take cannot have got the epoll, whose last message was off the queue
/// by then, so it keeps no such hold.
pub(crate) struct PeekWindow {
    table: Arc<Mutex<crate::elf::GuestFileIdentityTable>>,
    number: u64,
}

impl PeekWindow {
    pub(crate) fn open<S: reverie::provider::AddressSpaceOwner>(
        state: &LoadedStaticElf<S>,
    ) -> Self {
        let mut table = state
            .file_identity_table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let number = table.next_peek_window;
        table.next_peek_window += 1;
        table.open_peek_windows.insert(number);
        Self {
            table: state.file_identity_table.clone(),
            number,
        }
    }
}

impl Drop for PeekWindow {
    /// Closes the window, and drops, with no lock held, the holds that no
    /// open window keeps: those taken while only windows that have closed
    /// were open.
    fn drop(&mut self) {
        // Declared before the table's guard, as in `release_epoll_transfers`.
        let _released: Vec<_>;
        let mut table = self
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        table.open_peek_windows.remove(&self.number);
        let oldest = table.open_peek_windows.first().copied();
        let (released, kept) = std::mem::take(&mut table.peek_window_holds)
            .into_iter()
            .partition(|(newest, _)| oldest.is_none_or(|oldest| *newest < oldest));
        table.peek_window_holds = kept;
        _released = released;
        // A description record whose last right went while a window
        // was open goes now, not at the next rights activity.
        let _pruned = prune_description_transfers(&mut table);
        drop(table);
        drop(_pruned);
    }
}

/// How many epoll rights are in flight across the namespace.
#[cfg(test)]
pub(super) fn epoll_rights_in_flight<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
) -> usize {
    state
        .file_identity_table
        .lock()
        .unwrap()
        .epoll_transfers
        .iter()
        .map(|transfer| transfer.in_flight)
        .sum()
}

/// The live epoll records, the open peek windows and the holds the windows
/// keep, across the namespace.
#[cfg(test)]
pub(super) fn epoll_transfer_census<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
) -> (usize, usize, usize) {
    let table = state.file_identity_table.lock().unwrap();
    let live = table
        .epoll_transfers
        .iter()
        .filter(|transfer| {
            transfer.in_flight != 0
                || transfer
                    .epoll
                    .upgrade()
                    .is_some_and(|epoll| epoll.live.load(Ordering::SeqCst) != 0)
        })
        .count();
    (
        live,
        table.open_peek_windows.len(),
        table.peek_window_holds.len(),
    )
}

/// Export can hand an eventfd writer to an untracked actor. This one-way bit
/// follows the open description through every dup/fork, so exporting any
/// alias removes admission from existing and future interest sets alike.
#[derive(Debug, Default)]
pub(crate) struct NativeEventFd {
    pub(super) escaped: AtomicBool,
}

/// Shared table identity, including histories that this backend does not
/// model. A later creator must not erase an earlier unsupported table split.
#[derive(Debug, Default)]
pub(crate) struct NativePollTable {
    pub(super) unsafe_history: AtomicBool,
}

impl NativePollTable {
    pub(crate) fn fork_identity(&self) -> Arc<Self> {
        // A fork has a new table, but cannot certify a snapshot descended from
        // an unmodeled split. CLONE_FILES keeps the original shared identity.
        Arc::new(Self {
            unsafe_history: AtomicBool::new(self.unsafe_history.load(Ordering::SeqCst)),
        })
    }
}

/// One logical descriptor entry, shared by CLONE_FILES snapshots. Its File
/// may outlive a guest close in a stale snapshot, so Arc liveness alone does
/// not establish that this binding is still part of the guest file table.
#[derive(Debug)]
pub(crate) struct NativePollBinding {
    pub(super) description: NativePollDescription,
    pub(super) live: AtomicBool,
}

impl NativePollBinding {
    fn new(description: NativePollDescription) -> Arc<Self> {
        Self::with_live(description, true)
    }

    /// A binding that is a live descriptor entry if `live`, which an epoll
    /// counts ([`EpollIdentity`]).
    fn with_live(description: NativePollDescription, live: bool) -> Arc<Self> {
        if live && let NativePollDescription::Epoll(epoll) = &description {
            epoll.live.fetch_add(1, Ordering::SeqCst);
        }
        Arc::new(Self {
            description,
            live: AtomicBool::new(live),
        })
    }

    pub(crate) fn fork_binding(&self) -> Arc<Self> {
        Self::with_live(self.description.clone(), self.live.load(Ordering::SeqCst))
    }

    /// Caller holds the family's epoll domain, serializing retirement with a
    /// zero-time wait. This token never becomes live again. For an epoll,
    /// returns the entry's ownership as a hold, which the caller keeps until
    /// its publication has left any copy of the entry that another thread's
    /// call reached to that call, with a hold of its own
    /// (`CopyLedger::retire_copy`), and drops with no lock held.
    #[must_use]
    pub(crate) fn retire(&self) -> Option<EpollHold> {
        if !self.live.swap(false, Ordering::SeqCst) {
            return None;
        }
        match &self.description {
            NativePollDescription::Epoll(epoll) => Some(EpollHold(epoll.clone())),
            NativePollDescription::EventFd(_) => None,
        }
    }
}

/// A live entry's binding goes without a close when its table ends, as
/// the last task's exit ends it: its epoll loses the entry then.
impl Drop for NativePollBinding {
    fn drop(&mut self) {
        if *self.live.get_mut()
            && let NativePollDescription::Epoll(epoll) = &self.description
            && epoll.release()
        {
            epoll.end();
        }
    }
}

#[derive(Debug)]
pub(super) struct EpollRegistration {
    pub(super) binding: std::sync::Weak<NativePollBinding>,
    pub(super) eventfd: Arc<NativeEventFd>,
    pub(super) host_key: RawFd,
}

#[derive(Debug)]
pub(super) struct EpollProof {
    pub(super) owner: std::sync::Weak<EpollIdentity>,
    pub(super) table: std::sync::Weak<NativePollTable>,
    pub(super) unsafe_history: bool,
    pub(super) registrations: std::collections::BTreeMap<i32, EpollRegistration>,
}

/// A leaf lock shared only within one guest family, not globally. Never hold
/// it while acquiring other locks, calling guest-memory APIs that can notify
/// or reenter, retiring a File, or constructing/finishing a writable alias.
/// Kernel copyout through an already-retained alias is allowed. The records contain no File,
/// memory, entry gate or callback, so their destruction cannot notify/reenter.
#[derive(Debug, Default)]
pub(crate) struct EpollDomain {
    pub(super) proofs: std::collections::BTreeMap<usize, EpollProof>,
}

pub(super) fn epoll_identity_key(identity: &Arc<EpollIdentity>) -> usize {
    // The record's Weak keeps this allocation from being reused until removal.
    // This private token is unrelated to a host fd or anonymous inode number.
    Arc::as_ptr(identity) as usize
}

pub(super) fn native_poll_description<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    fd: i32,
) -> Option<NativePollDescription> {
    state
        .native_poll(fd)
        .map(|binding| binding.description.clone())
}

pub(super) fn install_native_poll_description<S: reverie::provider::AddressSpaceOwner>(
    state: &mut LoadedStaticElf<S>,
    fd: i32,
    description: NativePollDescription,
) {
    state
        .set_native_poll(fd, Some(NativePollBinding::new(description)))
        .expect("a poll binding is set on a descriptor the call just installed");
}

impl EpollProof {
    fn admitted<S: reverie::provider::AddressSpaceOwner>(
        &self,
        state: &LoadedStaticElf<S>,
    ) -> bool {
        !self.unsafe_history
            && !state.poll_table_id.unsafe_history.load(Ordering::SeqCst)
            && self.table.ptr_eq(&Arc::downgrade(&state.poll_table_id))
            && self.registrations.values().all(|registration| {
                registration.binding.upgrade().is_some_and(|binding| {
                    binding.live.load(Ordering::SeqCst)
                        && !registration.eventfd.escaped.load(Ordering::SeqCst)
                        && matches!(&binding.description, NativePollDescription::EventFd(id)
                            if Arc::ptr_eq(id, &registration.eventfd))
                })
            })
    }
}

#[derive(Clone, Copy)]
#[repr(C)]
pub(super) struct Pselect6SigmaskArg {
    pub(super) sigmask: u64,
    pub(super) sigsetsize: u64,
}

/// Queries the current guest signal generations without dequeuing, acquiring a
/// delivery permit, or changing a mask. Keep the process-before-thread lock
/// order shared with the ordinary return-to-user signal boundary.
pub(super) fn has_eligible_pending_signal<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
) -> bool {
    let process_signals = state
        .process_signals
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let generations = &process_signals.pending_generations;
    let thread_signals = state.thread_signals.lock();
    let blocked = thread_signals.blocked;
    thread_signals.pending.any_eligible(blocked, generations)
        || process_signals
            .shared_pending
            .any_eligible(blocked, generations)
}

/// Implements one-word pselect6, with or without a temporary signal
/// mask. A tool-hosted run gets one instantaneous probe, since the
/// tool owns retries and guest time. A standalone run really waits:
/// readiness, a signal the call's mask lets in, or the timeout ends
/// it. Other valid forms stay unsupported, after Linux's original
/// argument-validation order.
pub(super) fn pselect6<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &M,
    state: &LoadedStaticElf<S>,
    args: &[u64; 6],
    capture_output: bool,
) -> i64 {
    // Linux first copies the complete outer { sigmask, sigsetsize } wrapper.
    let sigmask_argument = if args[5] == 0 {
        None
    } else {
        match read_guest_struct::<Pselect6SigmaskArg>(memory, args[5]) {
            Ok(argument) => Some(argument),
            Err(error) => return error,
        }
    };

    // do_pselect reads and validates the timeout before inspecting the inner
    // signal-mask pointer or size. NULL waits without a deadline.
    let wait_for = if args[4] != 0 {
        let timeout = match read_guest_struct::<libc::timespec>(memory, args[4]) {
            Ok(timeout) => timeout,
            Err(error) => return error,
        };
        if timeout.tv_sec < 0 || !(0..1_000_000_000).contains(&timeout.tv_nsec) {
            return negative_errno(libc::EINVAL);
        }
        Some(Duration::new(timeout.tv_sec as u64, timeout.tv_nsec as u32))
    } else {
        None
    };
    let zero_timeout = wait_for == Some(Duration::ZERO);
    let standalone = state.extension_table.identity().is_some();

    // set_user_sigmask ignores sigsetsize when the inner pointer is NULL.
    let mut temporary_mask = None;
    if let Some(argument) = sigmask_argument
        && argument.sigmask != 0
    {
        if argument.sigsetsize != KERNEL_SIGSET_SIZE as u64 {
            return negative_errno(libc::EINVAL);
        }
        let mut mask = [0; KERNEL_SIGSET_SIZE];
        if memory.read_exact(argument.sigmask, &mut mask).is_err() {
            return negative_errno(libc::EFAULT);
        }
        let mut mask = KernelSigset::from_bytes(mask);
        mask.clear_unmaskable();
        temporary_mask = Some(mask);
    }

    // The raw syscall argument is an int; Linux observes its signed low word.
    let nfds = args[0] as libc::c_int;
    if nfds < 0 {
        return negative_errno(libc::EINVAL);
    }
    // Linux clamps to the live fd-table capacity. One machine word is exact
    // even for its initial table; do not guess the size of a grown guest table.
    if nfds > u64::BITS as libc::c_int {
        return negative_errno(libc::ENOSYS);
    }
    let mut sets = [0_u64; 3];
    if nfds != 0 {
        // Snapshot every input before descriptor checks or any output, including
        // aliases. The n == 0 exemption must not inspect any fd-set pointer.
        for (word, &address) in sets.iter_mut().zip(&args[1..4]) {
            if address != 0 {
                let mut bytes = [0; 8];
                if memory.read_exact(address, &mut bytes).is_err() {
                    return negative_errno(libc::EFAULT);
                }
                *word = u64::from_ne_bytes(bytes);
            }
        }
    }
    // fs/select.c POLLIN_SET/POLLOUT_SET/POLLEX_SET include normal/band bits
    // and NVAL. An absent guest fd is EBADF, but poll's NVAL for an existing
    // O_PATH description is readiness in all requested sets, as in Linux.
    // https://github.com/torvalds/linux/blob/7d0a66e4bb9081d75c82ec4957c50034cb0ea449/fs/select.c#L459
    const READ: libc::c_short = libc::POLLIN
        | libc::POLLRDNORM
        | libc::POLLRDBAND
        | libc::POLLHUP
        | libc::POLLERR
        | libc::POLLNVAL;
    const WRITE: libc::c_short =
        libc::POLLOUT | libc::POLLWRNORM | libc::POLLWRBAND | libc::POLLERR | libc::POLLNVAL;
    const EXCEPT: libc::c_short = libc::POLLPRI | libc::POLLNVAL;
    let mut poll_fds = Vec::new();
    let mut requested = Vec::new();
    let mut captured_alias_selected = false;
    for fd in 0..nfds {
        let bit = 1_u64 << fd;
        let membership = sets.map(|word| word & bit != 0);
        if !membership.into_iter().any(|present| present) {
            continue;
        }
        // A pidfd for a guest process shows its readiness through its shadow
        // socket (`readiness_host_fd`).
        let Some(host_fd) = readiness_host_fd(state, crate::elf::GuestFd(fd)) else {
            return negative_errno(libc::EBADF);
        };
        captured_alias_selected |= capture_output && output_alias(state, fd).is_some();
        let signalfd = signalfd_mask(state, fd);
        let events = if signalfd.is_some() {
            if membership[0] { libc::POLLIN } else { 0 }
        } else if guest_pidfd(state, fd).is_some() {
            // Only ever readable, never writable or exceptional.
            if membership[0] { PIDFD_POLL_EVENTS } else { 0 }
        } else {
            // Linux includes the exception mask in its poll key unconditionally.
            EXCEPT | if membership[0] { READ } else { 0 } | if membership[1] { WRITE } else { 0 }
        };
        poll_fds.push(libc::pollfd {
            fd: host_fd.raw(),
            events,
            revents: 0,
        });
        requested.push((bit, membership, signalfd));
    }
    // Captured output lives in memory, not in the retained host carrier (or
    // ambient host stdout/stderr). Its readiness is not modeled yet. Validate
    // every selected fd first so a later absent fd still wins with EBADF, then
    // refuse before host polling or any guest copyout, including O_PATH aliases.
    if captured_alias_selected {
        return negative_errno(libc::ENOSYS);
    }
    // AUTONOMOUS-BOT-IMPLEMENTED
    // TODO-HUMAN-REVIEW: Review the standalone pselect6 wait.
    // Linux installs the temporary mask before it waits, and so does
    // this: the mark around the call reads the thread's blocked set,
    // so a SIGCHLD the thread blocks outside pselect6 can still end
    // the wait a mask inside it allows. An ordinary return puts the
    // thread's own mask back. A signal leaves the temporary mask in
    // place with the own mask saved for the handler's frame.
    let own_mask = state.thread_signals.lock().blocked;
    if standalone && let Some(mask) = temporary_mask {
        state.thread_signals.lock().blocked = mask;
    }
    let restore = |state: &LoadedStaticElf<S>| {
        if standalone {
            state.thread_signals.lock().blocked = own_mask;
        }
    };
    // A huge timeout has no representable deadline, so it waits
    // without one rather than panicking.
    let deadline = wait_for.and_then(|wait| Instant::now().checked_add(wait));
    let write_remaining = |memory: &M| {
        if standalone && !zero_timeout && let Some(deadline) = deadline {
            let left = deadline.saturating_duration_since(Instant::now());
            let remaining = libc::timespec {
                tv_sec: left.as_secs() as libc::time_t,
                tv_nsec: left.subsec_nanos() as libc::c_long,
            };
            // Linux ignores a failed copy of the remaining time.
            let _ = write_struct(memory, args[4], &remaining);
        }
    };
    // A signalfd's keeper shows only the shared queue. Registering
    // as poll does is what wakes this wait for the thread's own.
    let mut descriptions: Vec<SharedSignalFdMask> = Vec::new();
    for (_, membership, signalfd) in &requested {
        if let Some(mask) = signalfd
            && membership[0]
            && !descriptions.iter().any(|held| held.ptr_eq(mask))
        {
            descriptions.push(mask.clone());
        }
    }
    let (output, ready_count) = loop {
        let waiter = if standalone && !zero_timeout && !descriptions.is_empty() {
            match SignalFdWait::register(state, &descriptions) {
                Ok(waiter) => waiter,
                Err(error) => {
                    restore(state);
                    return io_error(error);
                }
            }
        } else {
            None
        };
        let signalfd_ready = standalone && !descriptions.is_empty() && waiter.is_none();
        // A signal that was already pending when the temporary mask
        // let it in woke nobody: its publication ran before the mask
        // changed, and the mark around the call read the old mask.
        // Probe instead of sleeping, and the pending check below
        // decides. A signal arriving after this check wakes the
        // marked call in the ordinary way.
        let pending = standalone && {
            let transaction = state.signal_transaction.clone();
            let _guard = transaction.lock().unwrap_or_else(|p| p.into_inner());
            !matches!(
                standalone_wait_signal(state, temporary_mask.unwrap_or(own_mask)),
                TemporaryMaskSignal::None
            )
        };
        let host_timeout = if !standalone || zero_timeout || signalfd_ready || pending {
            0
        } else {
            match deadline {
                None => -1,
                Some(deadline) => remaining_milliseconds(deadline),
            }
        };
        for entry in &mut poll_fds {
            entry.revents = 0;
        }
        let mut host_fds = poll_fds.clone();
        if let Some(waiter) = &waiter {
            host_fds.push(libc::pollfd { fd: waiter.fd(), events: libc::POLLIN, revents: 0 });
        }
        // SAFETY: poll sees only initialized host-owned storage; it never
        // sees a guest pointer or changes the host signal mask.
        let polled = unsafe {
            libc::poll(
                host_fds.as_mut_ptr(),
                host_fds.len() as libc::nfds_t,
                host_timeout,
            )
        };
        drop(waiter);
        for (entry, host) in poll_fds.iter_mut().zip(&host_fds) {
            entry.revents = host.revents;
        }
        if polled < 0 {
            let error = std::io::Error::last_os_error();
            if !(standalone && error.raw_os_error() == Some(libc::EINTR)) {
                restore(state);
                return io_error(error);
            }
            // The wake ended the host call. Nothing is ready on this
            // sample, so the pending signals below decide.
            for entry in &mut poll_fds {
                entry.revents = 0;
            }
        }
        let mut output = [0_u64; 3];
        let mut ready_count = 0;
        for (entry, (bit, membership, signalfd)) in poll_fds.iter().zip(&requested) {
            let readiness = if let Some(mask) = signalfd {
                [signalfd_readable(state, mask.snapshot()), false, false]
            } else {
                [READ, WRITE, EXCEPT].map(|mask| entry.revents & mask != 0)
            };
            for index in 0..3 {
                if membership[index] && readiness[index] {
                    output[index] |= bit;
                    ready_count += 1;
                }
            }
        }
        if ready_count != 0 {
            break (output, ready_count);
        }
        // Linux checks pending signals only after a zero-readiness
        // sample (core_sys_select): a signal the call's mask does not
        // block ends it with ERESTARTNOHAND and no copyout.
        let transaction = state.signal_transaction.clone();
        let transaction_guard = transaction.lock().unwrap_or_else(|p| p.into_inner());
        let mask = temporary_mask.unwrap_or(own_mask);
        let signal = if standalone {
            standalone_wait_signal(state, mask)
        } else {
            temporary_mask_signal(state, mask)
        };
        match signal {
            TemporaryMaskSignal::None => {}
            TemporaryMaskSignal::Interrupts => {
                if let Some(mask) = temporary_mask {
                    let mut thread = state.thread_signals.lock();
                    if standalone {
                        if thread.saved_sigmask.is_none() {
                            thread.saved_sigmask = Some(own_mask);
                        }
                        thread.blocked = mask;
                    } else {
                        drop(thread);
                        install_temporary_mask_for_delivery(state, mask);
                    }
                }
                write_remaining(memory);
                return negative_errno(libc::EINTR);
            }
            TemporaryMaskSignal::Unrepresentable => {
                restore(state);
                return negative_errno(libc::ENOSYS);
            }
        }
        drop(transaction_guard);
        if !standalone {
            if !zero_timeout {
                return negative_errno(libc::ENOSYS);
            }
            break (output, ready_count);
        }
        if zero_timeout || deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            break (output, ready_count);
        }
    };
    restore(state);
    if nfds != 0 {
        for (&address, word) in args[1..4].iter().zip(output) {
            if address != 0 && memory.copy_to_user(address, &word.to_ne_bytes()).is_err() {
                return negative_errno(libc::EFAULT);
            }
        }
    }
    // poll_select_finish takes its no-update path for an initially zero timeout,
    // on success AND failure. Even rewriting zero would wrongly fault on RO pages
    // or overwrite an aliased fd-set result. A standalone wait that had a
    // deadline writes back what is left, as the raw call does.
    write_remaining(memory);
    ready_count
}

// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW(PR-205): Review deterministic select readiness and timeout semantics.
pub(super) fn select<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &mut M,
    state: &LoadedStaticElf<S>,
    args: &[u64; 6],
) -> i64 {
    let Ok(nfds) = libc::c_int::try_from(args[0]) else {
        return negative_errno(libc::EINVAL);
    };
    // Linux clamps select's nfds to the descriptor table, with no
    // RLIMIT_NOFILE check (core_sys_select in fs/select.c), so a descriptor
    // opened under a higher limit stays selectable after a lowering.
    if !(0..=GUEST_FD_TABLE_CAPACITY).contains(&nfds) {
        return negative_errno(libc::EINVAL);
    }
    let word_count = (nfds as usize).div_ceil(u64::BITS as usize);
    let byte_length = word_count * std::mem::size_of::<u64>();
    if byte_length > MAX_HOST_IO {
        return negative_errno(libc::EINVAL);
    }

    let mut sets = [Vec::new(), Vec::new(), Vec::new()];
    for (set, address) in sets.iter_mut().zip(&args[1..4]) {
        *set = vec![0_u64; word_count];
        if *address != 0 && byte_length != 0 {
            // SAFETY: the vector contains initialized u64 words and the byte
            // view is exactly bounded to its allocation.
            let bytes = unsafe {
                std::slice::from_raw_parts_mut(set.as_mut_ptr().cast::<u8>(), byte_length)
            };
            if memory.read_exact(*address, bytes).is_err() {
                return negative_errno(libc::EFAULT);
            }
        }
    }

    if args[4] != 0 {
        let timeout = match read_guest_struct::<libc::timeval>(memory, args[4]) {
            Ok(timeout) => timeout,
            Err(error) => return error,
        };
        if timeout.tv_sec < 0 || !(0..1_000_000).contains(&timeout.tv_usec) {
            return negative_errno(libc::EINVAL);
        }
    }

    let mut poll_fds = Vec::new();
    let mut requested = Vec::new();
    for guest_fd in 0..nfds {
        let membership = sets.each_ref().map(|set| fd_set_contains(set, guest_fd));
        if !membership.into_iter().any(|present| present) {
            continue;
        }
        let Some(host_fd) = readiness_host_fd(state, crate::elf::GuestFd(guest_fd)) else {
            return negative_errno(libc::EBADF);
        };
        let signalfd = signalfd_mask(state, guest_fd);
        // A pidfd for a guest process is only ever readable, as is a signalfd.
        let read_only = signalfd.is_some() || guest_pidfd(state, guest_fd).is_some();
        let mut events = 0;
        if membership[0] {
            events |= libc::POLLIN;
        }
        if membership[1] && !read_only {
            events |= libc::POLLOUT;
        }
        if membership[2] && !read_only {
            events |= libc::POLLPRI;
        }
        poll_fds.push(libc::pollfd {
            fd: host_fd.raw(),
            events,
            revents: 0,
        });
        requested.push((guest_fd, membership, signalfd));
    }

    // Detcore owns guest time. Preserve readiness that exists now without
    // blocking the supervisor on host wall time for a guest timeout.
    let ready = unsafe { libc::poll(poll_fds.as_mut_ptr(), poll_fds.len() as libc::nfds_t, 0) };
    if ready < 0 {
        return io_error(std::io::Error::last_os_error());
    }

    let mut ready_sets = [
        vec![0_u64; word_count],
        vec![0_u64; word_count],
        vec![0_u64; word_count],
    ];
    let mut ready_count = 0_i64;
    for (poll_fd, (guest_fd, membership, signalfd)) in poll_fds.iter().zip(requested) {
        let ready = if let Some(mask) = signalfd {
            // Readable from this thread's queues. A Linux signalfd is
            // read-only and never reports the eventfd keeper's unconditional
            // POLLOUT readiness.
            [signalfd_readable(state, mask.snapshot()), false, false]
        } else {
            [
                poll_fd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0,
                poll_fd.revents & (libc::POLLOUT | libc::POLLERR) != 0,
                poll_fd.revents & libc::POLLPRI != 0,
            ]
        };
        for index in 0..ready_sets.len() {
            if membership[index] && ready[index] {
                fd_set_insert(&mut ready_sets[index], guest_fd);
                ready_count += 1;
            }
        }
    }

    for (address, ready_set) in args[1..4].iter().zip(&ready_sets) {
        if *address == 0 || byte_length == 0 {
            continue;
        }
        // SAFETY: the vector contains initialized u64 words and the byte view
        // is exactly bounded to its allocation.
        let bytes =
            unsafe { std::slice::from_raw_parts(ready_set.as_ptr().cast::<u8>(), byte_length) };
        if memory.write_exact(*address, bytes).is_err() {
            return negative_errno(libc::EFAULT);
        }
    }
    if args[4] != 0 {
        let timeout = libc::timeval {
            tv_sec: 0,
            tv_usec: 0,
        };
        if write_struct(memory, args[4], &timeout) != 0 {
            return negative_errno(libc::EFAULT);
        }
    }
    ready_count
}

fn fd_set_contains(set: &[u64], fd: libc::c_int) -> bool {
    let fd = fd as usize;
    set.get(fd / u64::BITS as usize)
        .is_some_and(|word| word & (1_u64 << (fd % u64::BITS as usize)) != 0)
}

fn fd_set_insert(set: &mut [u64], fd: libc::c_int) {
    let fd = fd as usize;
    set[fd / u64::BITS as usize] |= 1_u64 << (fd % u64::BITS as usize);
}

// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW(PR-92): Review guest descriptor translation and deterministic nonblocking poll semantics.
pub(super) fn poll<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &mut M,
    state: &LoadedStaticElf<S>,
    args: &[u64; 6],
) -> i64 {
    // A tool drives its own waits as probes, so its poll never parks
    // the supervisor. A standalone run has no tool, and dropping the
    // timeout there meant a shell waiting on a child got nothing
    // ready at once, twice, and a refusal for a wait nobody made.
    let timeout = if state.extension_table.identity().is_some() {
        args[2] as libc::c_int
    } else {
        0
    };
    poll_with_timeout(memory, state, args, timeout)
}

// TODO-HUMAN-REVIEW(PR-172): Review host-blocking KVM ppoll timeout and signal-mask semantics.
pub(super) fn ppoll<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &mut M,
    state: &LoadedStaticElf<S>,
    args: &[u64; 6],
) -> i64 {
    // Validate the timeout up front for every ppoll, mirroring detcore's
    // handle_ppoll (hermit detcore/src/syscalls/io.rs:824-828): the kernel
    // rejects a malformed timeout (bad pointer or out-of-range nanoseconds)
    // regardless of whether a signal mask is present.
    let (timeout, zero_timeout) = if args[2] == 0 {
        (-1, false)
    } else {
        let timeout = match read_guest_struct::<libc::timespec>(memory, args[2]) {
            Ok(timeout) => timeout,
            Err(error) => return error,
        };
        if timeout.tv_sec < 0 || !(0..1_000_000_000).contains(&timeout.tv_nsec) {
            return negative_errno(libc::EINVAL);
        }
        let milliseconds = (timeout.tv_sec as u128)
            .saturating_mul(1_000)
            .saturating_add((timeout.tv_nsec as u128).div_ceil(1_000_000));
        (
            milliseconds.min(libc::c_int::MAX as u128) as libc::c_int,
            timeout.tv_sec == 0 && timeout.tv_nsec == 0,
        )
    };
    if args[3] != 0 {
        if args[4] != KERNEL_SIGSET_SIZE as u64 {
            return negative_errno(libc::EINVAL);
        }
        // The kernel copies the signal mask out of user space (copy_from_user)
        // before it polls, so an unreadable mask pointer must fault with EFAULT
        // rather than return a readiness result. Detcore's golden
        // prepare_ppoll_probe does the same via read_value(signal_mask)? (hermit
        // detcore/src/syscalls/io.rs:874-892). Observe the mask here to
        // reproduce that fault semantics; its value is deliberately not applied
        // across the wait (see the note below), but a bogus pointer can never be
        // serviced as ready.
        let mut signal_mask = [0u8; KERNEL_SIGSET_SIZE];
        if memory.read_exact(args[3], &mut signal_mask).is_err() {
            return negative_errno(libc::EFAULT);
        }
        let mut signal_mask = KernelSigset::from_bytes(signal_mask);
        signal_mask.clear_unmaskable();
        // A zero-timeout poll honors a temporary signal mask atomically, but
        // keeping the mask in place across a parked wait would need
        // scheduler-level pending-signal state. The mask cannot affect an
        // instantaneous poll, so a plain non-blocking poll gives the kernel's
        // readiness: a ready descriptor returns its count exactly as the
        // unmasked path would, and a poll error propagates unchanged.
        let ready = poll_with_timeout(memory, state, args, 0);
        if ready != 0 {
            return ready;
        }
        // Nothing is ready, so the pending signals decide before any wait, as
        // in Linux's do_poll, which tests for one after a sample that found
        // nothing ready, whatever the timeout: ERESTARTNOHAND if a signal the
        // temporary mask lets in is pending. The descriptors were sampled
        // above, before signal_transaction is taken; the classification of the
        // pending signals and the mask's installation below are made under it,
        // as for pselect6. With no such signal, a zero timeout returns 0 and a
        // call that would wait is declined (ENOSYS): keeping the mask in place
        // across a parked wait needs scheduler-level pending-signal state. A
        // Tool that runs a masked wait as zero-timeout probes never asks for
        // that wait; one that passes the call on with its own timeout gets the
        // ENOSYS, which Linux's ppoll never returns.
        let transaction = state.signal_transaction.clone();
        let _transaction = transaction.lock().unwrap_or_else(|p| p.into_inner());
        return match temporary_mask_signal(state, signal_mask) {
            TemporaryMaskSignal::None if zero_timeout => 0,
            TemporaryMaskSignal::None => negative_errno(libc::ENOSYS),
            TemporaryMaskSignal::Interrupts => {
                install_temporary_mask_for_delivery(state, signal_mask);
                negative_errno(libc::EINTR)
            }
            // A signal Linux would discard (an ignored one) or stop on: Linux
            // then restarts or stops the call, which this scalar return cannot
            // express. Nothing is dequeued or installed; the Tool decides, by
            // its own rule, whether to discard ignored signals and ask again.
            TemporaryMaskSignal::Unrepresentable => negative_errno(libc::ENOSYS),
        };
    }
    poll_with_timeout(memory, state, args, timeout)
}

fn poll_with_timeout<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &mut M,
    state: &LoadedStaticElf<S>,
    args: &[u64; 6],
    timeout: libc::c_int,
) -> i64 {
    // Both Linux syscall entrypoints declare nfds as unsigned int, even on
    // x86-64 where the raw syscall register and host nfds_t are wider.
    let count = args[1] as u32 as usize;
    if count > state_nofile_limit(state) as usize {
        return negative_errno(libc::EINVAL);
    }
    let Some(byte_length) = count.checked_mul(std::mem::size_of::<libc::pollfd>()) else {
        return negative_errno(libc::EINVAL);
    };
    if byte_length > MAX_HOST_IO {
        return negative_errno(libc::EINVAL);
    }

    let mut poll_fds = vec![
        libc::pollfd {
            fd: -1,
            events: 0,
            revents: 0,
        };
        count
    ];
    {
        // SAFETY: poll_fds is initialized plain ABI data and the byte view is
        // exactly bounded to the vector allocation.
        let bytes = unsafe {
            std::slice::from_raw_parts_mut(poll_fds.as_mut_ptr().cast::<u8>(), byte_length)
        };
        if memory.read_exact(args[0], bytes).is_err() {
            return negative_errno(libc::EFAULT);
        }
    }

    let guest_fds = poll_fds
        .iter()
        .map(|poll_fd| poll_fd.fd)
        .collect::<Vec<_>>();
    let guest_events = poll_fds
        .iter()
        .map(|poll_fd| poll_fd.events)
        .collect::<Vec<_>>();
    let signalfds = guest_fds
        .iter()
        .map(|fd| (*fd >= 0).then(|| signalfd_mask(state, *fd)).flatten())
        .collect::<Vec<_>>();
    let mut invalid = vec![false; count];
    for (index, poll_fd) in poll_fds.iter_mut().enumerate() {
        poll_fd.revents = 0;
        if poll_fd.fd < 0 {
            continue;
        }
        if signalfds[index].is_some() {
            // A signalfd is only ever readable. Its eventfd keeper's POLLIN
            // shows the shared queue, which wakes a wait below.
            poll_fd.events &= libc::POLLIN;
        }
        if guest_pidfd(state, poll_fd.fd).is_some() {
            poll_fd.events &= PIDFD_POLL_EVENTS;
        }
        match readiness_host_fd(state, crate::elf::GuestFd(poll_fd.fd)) {
            Some(host_fd) => poll_fd.fd = host_fd.raw(),
            None => {
                poll_fd.fd = -1;
                invalid[index] = true;
            }
        }
    }
    // The descriptions of every signalfd asked for POLLIN, the only readiness
    // a signalfd reports: a signal for one asked only for POLLOUT ends no
    // wait. A poll may name a descriptor and its alias, so each description
    // is registered once. Their masks aren't read here, because an alias may
    // change one while the poll waits.
    let mut descriptions: Vec<SharedSignalFdMask> = Vec::new();
    for (mask, events) in signalfds.iter().zip(&guest_events) {
        if let Some(mask) = mask
            && events & libc::POLLIN != 0
            && !descriptions.iter().any(|held| held.ptr_eq(mask))
        {
            descriptions.push(mask.clone());
        }
    }
    let may_wait = timeout != 0 && !invalid.iter().any(|invalid| *invalid);

    // A tool-hosted SYS_poll passes a zero timeout, so it never blocks. A
    // standalone poll blocks in the host, and so may the concurrent KVM ppoll
    // path, so QEMU's root event loop can wait for worker eventfds without
    // spinning on virtual clock reads. A guest signal ends neither wait.
    // A missing guest descriptor is already ready with POLLNVAL. Still probe
    // the other descriptors, but never wait for them before reporting it.
    let deadline = u64::try_from(timeout)
        .ok()
        .map(|milliseconds| Instant::now() + Duration::from_millis(milliseconds));
    let mut first = true;
    let ready_count = loop {
        // Registration itself decides whether anything is already readable,
        // under the masks current at the check. A signalfd that is ends the
        // call at once, as an already-ready descriptor ends Linux's do_poll.
        let (waits, waiter) = if may_wait && !descriptions.is_empty() {
            match SignalFdWait::register(state, &descriptions) {
                Ok(Some(waiter)) => (true, Some(waiter)),
                Ok(None) => (false, None),
                Err(error) => return io_error(error),
            }
        } else {
            (may_wait, None)
        };
        let host_timeout = match (waits, first, deadline) {
            (false, _, _) => 0,
            (true, true, _) | (true, false, None) => timeout,
            (true, false, Some(deadline)) => remaining_milliseconds(deadline),
        };
        first = false;
        let mut host_fds = poll_fds.clone();
        if let Some(waiter) = &waiter {
            host_fds.push(libc::pollfd {
                fd: waiter.fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }
        // SAFETY: poll sees only initialized host-owned storage.
        let ready = unsafe {
            libc::poll(
                host_fds.as_mut_ptr(),
                host_fds.len() as libc::nfds_t,
                host_timeout,
            )
        };
        let error = std::io::Error::last_os_error();
        drop(waiter);
        if ready < 0 {
            return io_error(error);
        }
        for (index, poll_fd) in poll_fds.iter_mut().enumerate() {
            poll_fd.revents = host_fds[index].revents;
            if invalid[index] {
                poll_fd.revents = libc::POLLNVAL;
            } else if let Some(mask) = &signalfds[index] {
                // Readable from this thread's queues (fs/signalfd.c,
                // signalfd_poll), never from the keeper alone, which another
                // thread's read may already have emptied.
                poll_fd.revents = if signalfd_readable(state, mask.snapshot()) {
                    libc::POLLIN & guest_events[index]
                } else {
                    0
                };
            }
        }
        let ready_count = poll_fds
            .iter()
            .filter(|poll_fd| poll_fd.revents != 0)
            .count() as libc::c_int;
        // Nothing ready while time remains waits again, registering afresh
        // under whatever the masks are then. That covers a signal another
        // thread took, one an ignored disposition discarded, a mask change
        // that removed the last ready signal, and a signal taken between
        // registration's check and the sample above.
        if ready_count == 0
            && may_wait
            && !descriptions.is_empty()
            && deadline.is_none_or(|deadline| Instant::now() < deadline)
        {
            continue;
        }
        break ready_count;
    };
    for (index, poll_fd) in poll_fds.iter_mut().enumerate() {
        poll_fd.fd = guest_fds[index];
        poll_fd.events = guest_events[index];
    }
    // Linux writes only revents, one field at a time in array order. The
    // caller may change fd/events while a host-owned wait is blocked, and a
    // later output fault must retain earlier successful field stores.
    for (index, poll_fd) in poll_fds.iter().enumerate() {
        let offset = index * std::mem::size_of::<libc::pollfd>()
            + std::mem::offset_of!(libc::pollfd, revents);
        let Some(address) = args[0].checked_add(offset as u64) else {
            return negative_errno(libc::EFAULT);
        };
        if memory.put_user_i16(address, poll_fd.revents).is_err() {
            return negative_errno(libc::EFAULT);
        }
    }
    i64::from(ready_count)
}

/// The milliseconds from now until `deadline`, rounded up, for a host poll.
fn remaining_milliseconds(deadline: Instant) -> libc::c_int {
    let left = deadline.saturating_duration_since(Instant::now());
    left.as_nanos()
        .div_ceil(1_000_000)
        .min(libc::c_int::MAX as u128) as libc::c_int
}

/// This thread's registration as a signalfd waiter for one host poll
/// ([`SignalFdWaiter`]). Dropping it ends the registration.
struct SignalFdWait<'a, S: reverie::provider::AddressSpaceOwner> {
    state: &'a LoadedStaticElf<S>,
    waiter: SignalFdWaiter,
}

impl<'a, S: reverie::provider::AddressSpaceOwner> SignalFdWait<'a, S> {
    /// Registers this thread as waiting on `descriptions`, unless a signal
    /// they cover is already pending for it or its process.
    ///
    /// The waiter joins the descriptions and the thread first, and only then
    /// reads their live masks and checks both queues, all under the process's
    /// signal transaction. Joining first is what leaves no gap for a mask
    /// change: [`SharedSignalFdMask::replace`] swaps a mask and collects its
    /// waiters in one critical section, so a change before the join is
    /// visible to the check that follows, and a change after it wakes this
    /// waiter. A sender queuing a signal for this thread alone holds the same
    /// transaction, so it either queued before the check or finds the waiter
    /// afterwards and asks the descriptions what they cover then. The
    /// transaction also keeps the keepers' shared readiness consistent with
    /// the queues at the check.
    fn register(
        state: &'a LoadedStaticElf<S>,
        descriptions: &[SharedSignalFdMask],
    ) -> std::io::Result<Option<Self>> {
        let waiter = SignalFdWaiter::new(descriptions.to_vec())?;
        let transaction = state.signal_transaction.clone();
        let _transaction = transaction.lock().unwrap_or_else(|p| p.into_inner());
        let process = state
            .process_signals
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut thread = state.thread_signals.lock();
        waiter.join_descriptions();
        thread.signalfd_waiter = Some(waiter.clone());
        let mask = waiter.mask();
        if thread
            .pending
            .any_matching(mask, &process.pending_generations)
            || shared_queue_covers(&process, mask)
        {
            thread.signalfd_waiter = None;
            drop(thread);
            drop(process);
            waiter.leave_descriptions();
            return Ok(None);
        }
        Ok(Some(Self { state, waiter }))
    }

    fn fd(&self) -> RawFd {
        self.waiter.file().as_raw_fd()
    }
}

impl<S: reverie::provider::AddressSpaceOwner> Drop for SignalFdWait<'_, S> {
    fn drop(&mut self) {
        self.state.thread_signals.lock().signalfd_waiter = None;
        self.waiter.leave_descriptions();
    }
}

// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW(PR-92): Review deterministic event-loop and AF_UNIX syscall boundaries.
pub(super) fn epoll_create1<S: reverie::provider::AddressSpaceOwner>(
    state: &mut LoadedStaticElf<S>,
    raw_flags: u64,
) -> i64 {
    let flags = raw_flags as libc::c_int;
    if flags & !libc::EPOLL_CLOEXEC != 0 {
        return negative_errno(libc::EINVAL);
    }
    // Keep the supervisor descriptor private even when the guest did not ask
    // for close-on-exec; guest descriptor flags are modeled separately.
    let host_fd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
    if host_fd < 0 {
        return io_error(std::io::Error::last_os_error());
    }
    // SAFETY: epoll_create1 returned a new owned descriptor.
    let file = unsafe { std::fs::File::from_raw_fd(host_fd) };
    let fd = insert_file_with_flags(state, file, flags & libc::EPOLL_CLOEXEC != 0, None);
    if fd >= 0 {
        let identity = Arc::new(EpollIdentity::default());
        {
            let mut domain = state
                .epoll_domain
                .lock()
                .expect("KVM epoll provenance lock poisoned");
            domain
                .proofs
                .retain(|_, proof| proof.owner.strong_count() != 0);
            domain.proofs.insert(
                epoll_identity_key(&identity),
                EpollProof {
                    owner: Arc::downgrade(&identity),
                    table: Arc::downgrade(&state.poll_table_id),
                    unsafe_history: false,
                    registrations: Default::default(),
                },
            );
        }
        install_native_poll_description(state, fd as i32, NativePollDescription::Epoll(identity));
    }
    fd
}

// TODO-HUMAN-REVIEW(PR-92): Review this KVM compatibility implementation.
pub(super) fn epoll_ctl<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &M,
    state: &LoadedStaticElf<S>,
    args: &[u64; 6],
) -> i64 {
    let Some(epoll_fd) =
        host_fd(state, crate::elf::GuestFd(args[0] as libc::c_int)).map(crate::elf::HostFd::raw)
    else {
        return negative_errno(libc::EBADF);
    };
    let guest_target = args[2] as libc::c_int;
    let pidfd = guest_pidfd(state, guest_target);
    let Some(target_fd) =
        host_fd(state, crate::elf::GuestFd(guest_target)).map(crate::elf::HostFd::raw)
    else {
        return negative_errno(libc::EBADF);
    };
    let operation = args[1] as libc::c_int;
    let mut event = if operation == libc::EPOLL_CTL_DEL {
        libc::epoll_event { events: 0, u64: 0 }
    } else {
        match read_guest_struct::<libc::epoll_event>(memory, args[3]) {
            Ok(event) => event,
            Err(error) => return error,
        }
    };
    if matches!(operation, libc::EPOLL_CTL_ADD | libc::EPOLL_CTL_MOD)
        && signalfd_mask(state, guest_target).is_some()
    {
        // Otherwise a blocking ppoll of this epoll descriptor could wait on
        // virtual signal readiness without carrying signalfd metadata itself.
        return negative_errno(libc::ENOSYS);
    }
    match pidfd {
        // A registration of a pidfd for a guest process watches the pidfd's
        // shadow socket for what a pidfd can report, through a host
        // descriptor of the shadow for the guest descriptor number. That
        // descriptor closes with the number's last registration, which ends
        // where Linux ends it: at its DEL, or with the pidfd's or the epoll's
        // open file description (`GuestPidfd::epoll_control`).
        Some(pidfd) => {
            event.events = pidfd_epoll_events(event.events);
            let Some(NativePollDescription::Epoll(epoll)) =
                native_poll_description(state, args[0] as libc::c_int)
            else {
                // Every epoll in a table has an identity: its creation,
                // dup, fork and receipt give it one. So this descriptor is
                // no epoll, and the host answers for the shadow itself as
                // Linux answers: EINVAL, after its other checks.
                debug_assert!(!is_epoll(epoll_fd), "an epoll without an identity");
                return host_epoll_ctl(state, args, epoll_fd, pidfd.readiness_fd(), &mut event);
            };
            // Where open file descriptions cannot be compared, a received
            // descriptor of this epoll could not join its registrations, and
            // an epoll from outside the run can be held where the run cannot
            // see, past its last descriptor in the run, so the registration
            // is refused (`pidfd_epoll_refusal`).
            if operation == libc::EPOLL_CTL_ADD
                && (!super::mapping_list::descriptions_comparable() || epoll.came_from_outside())
            {
                return negative_errno(libc::ENOSYS);
            }
            pidfd.epoll_control(guest_target, operation, epoll_fd, &epoll, |key| {
                host_epoll_ctl(state, args, epoll_fd, key, &mut event)
            })
        }
        None => host_epoll_ctl(state, args, epoll_fd, target_fd, &mut event),
    }
}

/// The host `epoll_ctl` of guest `args`, on host descriptors `epoll_fd` and
/// `target_fd` with `event`, and the provenance it leaves for syscall 441.
fn host_epoll_ctl<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    args: &[u64; 6],
    epoll_fd: RawFd,
    target_fd: RawFd,
    event: &mut libc::epoll_event,
) -> i64 {
    let operation = args[1] as libc::c_int;
    // Complete guest copies and signal/capture classification before taking
    // the leaf domain lock. Existing ctl outcomes remain native; unsafe
    // histories only remove admission to the newly supported syscall 441.
    let epoll_identity = match native_poll_description(state, args[0] as i32) {
        Some(NativePollDescription::Epoll(identity)) => Some(identity),
        _ => None,
    };
    let target_binding = state.native_poll(args[2] as i32);
    let captured = output_alias(state, args[2] as i32).is_some();
    let mut domain = state
        .epoll_domain
        .lock()
        .expect("KVM epoll provenance lock poisoned");
    let proof = epoll_identity
        .as_ref()
        .and_then(|identity| domain.proofs.get_mut(&epoll_identity_key(identity)));
    let target_eventfd = target_binding
        .as_ref()
        .and_then(|binding| match &binding.description {
            NativePollDescription::EventFd(identity)
                if binding.live.load(Ordering::SeqCst)
                    && !identity.escaped.load(Ordering::SeqCst)
                    && !captured =>
            {
                Some(identity.clone())
            }
            _ => None,
        });
    let guest_target = args[2] as i32;
    let mut proof = proof;
    if let Some(proof) = proof.as_mut()
        && matches!(
            operation,
            libc::EPOLL_CTL_ADD | libc::EPOLL_CTL_MOD | libc::EPOLL_CTL_DEL
        )
    {
        let same_key = proof
            .registrations
            .get(&guest_target)
            .is_none_or(|registered| {
                target_binding.as_ref().is_some_and(|binding| {
                    registered.binding.ptr_eq(&Arc::downgrade(binding))
                        && registered.host_key == target_fd
                })
            });
        if !proof.admitted(state) || target_eventfd.is_none() || !same_key {
            proof.unsafe_history = true;
        }
    }
    // SAFETY: both descriptors were translated from live snapshot Files;
    // event is initialized and Linux validates the requested operation.
    let result = zero_or_errno(unsafe { libc::epoll_ctl(epoll_fd, operation, target_fd, event) });
    if result == 0
        && let Some(proof) = proof
        && !proof.unsafe_history
    {
        match operation {
            libc::EPOLL_CTL_ADD => {
                let registration = EpollRegistration {
                    binding: Arc::downgrade(target_binding.as_ref().unwrap()),
                    eventfd: target_eventfd.unwrap(),
                    host_key: target_fd,
                };
                if proof
                    .registrations
                    .insert(guest_target, registration)
                    .is_some()
                {
                    proof.unsafe_history = true;
                }
            }
            libc::EPOLL_CTL_DEL => {
                if proof.registrations.remove(&guest_target).is_none() {
                    proof.unsafe_history = true;
                }
            }
            libc::EPOLL_CTL_MOD => {
                if !proof.registrations.contains_key(&guest_target) {
                    proof.unsafe_history = true;
                }
            }
            _ => proof.unsafe_history = true,
        }
    }
    result
}

fn epoll_pwait2_bound<S: reverie::provider::AddressSpaceOwner>(
    domain: &EpollDomain,
    state: &LoadedStaticElf<S>,
    binding: &NativePollBinding,
) -> Option<usize> {
    if !binding.live.load(Ordering::SeqCst) {
        return None;
    }
    let NativePollDescription::Epoll(identity) = &binding.description else {
        return None;
    };
    let proof = domain.proofs.get(&epoll_identity_key(identity))?;
    proof.admitted(state).then_some(proof.registrations.len())
}

// Linux 6.1/6.6 validate count/range before fdget; 6.18 validates the fd
// first. Delegate only an absent guest fd through a guaranteed-invalid host
// descriptor, preserving that host ABI without touching any epoll object.
// do_epoll_wait primary sources:
// https://github.com/torvalds/linux/blob/830b3c68c1fb1e9176028d02ef86f3cf76aa2476/fs/eventpoll.c#L2221
// https://github.com/torvalds/linux/blob/7d0a66e4bb9081d75c82ec4957c50034cb0ea449/fs/eventpoll.c#L2451
pub(super) fn epoll_pwait2_missing_fd_with_host(
    output: u64,
    raw_count: u64,
    invoke_host: impl FnOnce(
        libc::c_int,
        usize,
        libc::c_int,
        &libc::timespec,
        usize,
        usize,
    ) -> std::io::Result<libc::c_long>,
) -> i64 {
    let count = raw_count as libc::c_int;
    // Even INT_MAX * 12 fits in x86-64 usize. Preserve oversized counts for
    // the kernel's count check; never shorten the ORIGINAL guest array here.
    let valid_range = count <= 0
        || (count as usize)
            .checked_mul(std::mem::size_of::<libc::epoll_event>())
            .is_some_and(|length| validate_guest_iovec_address(output, length).is_ok());
    let host_output = if valid_range { 0 } else { usize::MAX };
    let zero = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // Neither representative can be dereferenced: fd=-1 fails before ep_poll
    // on both orders. NULL mask and zero timeout cannot install a host mask,
    // wait, consume events, or write guest/output memory.
    match invoke_host(-1, host_output, count, &zero, 0, 0) {
        Err(error) => io_error(error),
        // A nonnegative result cannot describe Linux's invalid-fd path. Refuse
        // an unsupported host result rather than fabricate readiness success.
        Ok(_) => negative_errno(libc::ENOSYS),
    }
}

fn epoll_pwait2_missing_fd(output: u64, raw_count: u64) -> i64 {
    epoll_pwait2_missing_fd_with_host(
        output,
        raw_count,
        |fd, host_output, count, timeout, mask, mask_size| {
            // SAFETY: fd is -1, so no epoll or output memory can be accessed;
            // timeout is initialized input and the signal mask is NULL.
            let result = unsafe {
                libc::syscall(
                    libc::SYS_epoll_pwait2,
                    fd,
                    host_output,
                    count,
                    timeout,
                    mask,
                    mask_size,
                )
            };
            if result < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(result)
            }
        },
    )
}

/// Immediate, unmasked readiness for a proven native eventfd interest set.
/// Unknown/imported/nested/escaped descriptions and changed registration
/// bindings remain unsupported; this is not general epoll virtualization.
pub(super) fn epoll_pwait2<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &M,
    state: &LoadedStaticElf<S>,
    args: &[u64; 6],
) -> i64 {
    // Linux fs/eventpoll.c copies/validates timeout before mask and descriptors.
    let zero_timeout = if args[3] == 0 {
        false
    } else {
        let timeout = match read_guest_struct::<libc::timespec>(memory, args[3]) {
            Ok(timeout) => timeout,
            Err(error) => return error,
        };
        if timeout.tv_sec < 0 || !(0..1_000_000_000).contains(&timeout.tv_nsec) {
            return negative_errno(libc::EINVAL);
        }
        timeout.tv_sec == 0 && timeout.tv_nsec == 0
    };
    if args[4] != 0 {
        if args[5] != KERNEL_SIGSET_SIZE as u64 {
            return negative_errno(libc::EINVAL);
        }
        let mut mask = [0; KERNEL_SIGSET_SIZE];
        if memory.read_exact(args[4], &mut mask).is_err() {
            return negative_errno(libc::EFAULT);
        }
    }
    if !zero_timeout || args[4] != 0 {
        return negative_errno(libc::ENOSYS);
    }
    let guest_fd = args[0] as libc::c_int;
    let Some(fd) = host_fd(state, crate::elf::GuestFd(guest_fd)).map(crate::elf::HostFd::raw)
    else {
        return epoll_pwait2_missing_fd(args[1], args[2]);
    };
    let count = args[2] as libc::c_int;
    let event_size = std::mem::size_of::<libc::epoll_event>();
    if count <= 0 || count as usize > i32::MAX as usize / event_size {
        return negative_errno(libc::EINVAL);
    }
    // Preserve access_ok on the FULL original request before bounding the
    // alias by proven membership. This is numeric-only, not a mapping probe.
    if let Err(error) = validate_guest_iovec_address(args[1], count as usize * event_size) {
        return error;
    }
    let Some(binding) = state.native_poll(guest_fd) else {
        return negative_errno(libc::ENOSYS);
    };
    if matches!(binding.description, NativePollDescription::EventFd(_)) {
        return negative_errno(libc::EINVAL);
    }
    let capacity = {
        let domain = state
            .epoll_domain
            .lock()
            .expect("KVM epoll provenance lock poisoned");
        let Some(bound) = epoll_pwait2_bound(&domain, state, &binding) else {
            return negative_errno(libc::ENOSYS);
        };
        (count as usize).min(bound).max(1)
    };
    // Construction and finalization can notify reentrant wakers. Neither may
    // run under the provenance domain or an outer file-table transaction.
    let alias = match memory.lend_mut(args[1], capacity * event_size) {
        Ok(alias) => alias,
        Err(_) => return negative_errno(libc::EFAULT),
    };
    let result = {
        let domain = state
            .epoll_domain
            .lock()
            .expect("KVM epoll provenance lock poisoned");
        match epoll_pwait2_bound(&domain, state, &binding) {
            Some(bound) if (count as usize).min(bound).max(1) <= capacity => {
                let host_count = (count as usize).min(bound).max(1);
                let timeout = libc::timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                };
                // Linux ep_send_events writes each mask/data field before
                // committing that event's one-shot state. Direct alias copyout
                // preserves partial effects and leaves a faulting event queued.
                // A zero timeout returns before the ordinary pending-signal
                // check; do not dequeue guest signals or install a host mask.
                // SAFETY: alias owns a protected kernel operand of this size;
                // snapshot fd is live and timeout is initialized/read-only.
                let ready = unsafe {
                    libc::syscall(
                        libc::SYS_epoll_pwait2,
                        fd,
                        alias.host_pointer(),
                        host_count as libc::c_int,
                        &timeout,
                        std::ptr::null::<libc::sigset_t>(),
                        0usize,
                    )
                };
                if ready < 0 {
                    io_error(std::io::Error::last_os_error())
                } else {
                    ready as i64
                }
            }
            _ => negative_errno(libc::ENOSYS),
        }
    };
    // The domain guard drops before alias cleanup and notification, including
    // on unwind. A cleanup failure remains a sticky backend failure.
    if alias.finish().is_err() {
        return negative_errno(libc::EFAULT);
    }
    result
}

// TODO-HUMAN-REVIEW(PR-92): Review this KVM compatibility implementation.
pub(super) fn epoll_wait<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &mut M,
    state: &LoadedStaticElf<S>,
    args: &[u64; 6],
    pwait: bool,
) -> i64 {
    if pwait && args[4] != 0 {
        if args[5] != KERNEL_SIGSET_SIZE as u64 {
            return negative_errno(libc::EINVAL);
        }
        let mut signal_mask = [0; KERNEL_SIGSET_SIZE];
        if memory.read_exact(args[4], &mut signal_mask).is_err() {
            return negative_errno(libc::EFAULT);
        }
    }
    let Some(epoll_fd) =
        host_fd(state, crate::elf::GuestFd(args[0] as libc::c_int)).map(crate::elf::HostFd::raw)
    else {
        return negative_errno(libc::EBADF);
    };
    let Ok(max_events) = libc::c_int::try_from(args[2]) else {
        return negative_errno(libc::EINVAL);
    };
    if max_events <= 0 {
        return negative_errno(libc::EINVAL);
    }
    let Ok(count) = usize::try_from(max_events) else {
        return negative_errno(libc::EINVAL);
    };
    let Some(byte_length) = count.checked_mul(std::mem::size_of::<libc::epoll_event>()) else {
        return negative_errno(libc::EINVAL);
    };
    if byte_length > MAX_HOST_IO {
        return negative_errno(libc::EINVAL);
    }
    let mut events = vec![libc::epoll_event { events: 0, u64: 0 }; count];
    // A real-time host timeout is not a deterministic guest clock. Readiness
    // for already-available descriptor events is preserved with a zero timeout.
    // Guest signal masks are modeled in guest state and must not alter the
    // supervisor thread. With a zero timeout there is no guest blocking window.
    // SAFETY: the event array is writable for max_events entries.
    let ready = unsafe { libc::epoll_wait(epoll_fd, events.as_mut_ptr(), max_events, 0) };
    if ready < 0 {
        return io_error(std::io::Error::last_os_error());
    }
    let ready = ready as usize;
    if ready == 0 {
        return 0;
    }
    let bytes = unsafe {
        std::slice::from_raw_parts(
            events.as_ptr().cast::<u8>(),
            ready * std::mem::size_of::<libc::epoll_event>(),
        )
    };
    match memory.write_exact(args[1], bytes) {
        Ok(()) => ready as i64,
        Err(_) => negative_errno(libc::EFAULT),
    }
}
