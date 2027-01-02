/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Admission and retirement for one guest address space.
//!
//! Closing admission accounts for vCPU setup, running vCPUs, return cleanup,
//! and admitted host copies. It neither completes pending guest syscalls nor
//! waits for host operations using an already retained pointer. Those retained
//! operands are recorded separately, each with the arena range it may touch:
//! an unchanged close may finish around them, but a mapping publication must
//! refuse while one overlaps the range it replaces.
//!
//! A mapping publication closes admission for every vCPU of the address
//! space. Running vCPUs are interrupted with the reserved signal; the others
//! are already outside the guest, so a close made while a tool holds every
//! other vCPU outside the guest sends no signal and waits for no guest
//! progress.

use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::ops::Range;
use std::panic::AssertUnwindSafe;
use std::panic::catch_unwind;
use std::panic::resume_unwind;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::Condvar;
use std::sync::Mutex;
use std::sync::MutexGuard;
use std::time::Duration;
use std::time::Instant;

use futures::FutureExt;
use futures::channel::oneshot;
use futures::future::Shared;

use crate::Error;
use crate::error_ext::ErrorExt;
use crate::failure::FailureContext;
use crate::vcpu::Vcpu;

pub mod driver;
pub mod owner;
pub mod signal;
mod vcpu_run;
pub use signal::ImmediateExit;
#[cfg(any(test, feature = "test-support"))]
pub use signal::accept_delivered_for_test;
#[cfg(any(test, feature = "test-support"))]
pub use signal::delivered_for_test;

#[cfg(feature = "native-test-support")]
pub fn check_reserved_signal_handler() -> crate::Result<()> {
    signal::Control::arm(signal::participant_key(), None)?
        .finish(0)
        .map(drop)
}

type Change = Shared<oneshot::Receiver<()>>;
pub type GateResult<T> = Result<T, Arc<PendingFailure>>;

/// One installed guest-physical backing image. Every vCPU entry and short host
/// copy is admitted against exactly one generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MappingGeneration(u64);

impl MappingGeneration {
    pub const INITIAL: Self = Self(0);

    fn next(self) -> Option<Self> {
        self.0.checked_add(1).map(Self)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn get(self) -> u64 {
        self.0
    }
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CleanupPhase {
    BeforeWithdraw,
    AfterWithdraw,
    BeforeAcknowledge,
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CleanupIdentity {
    pub participant: u64,
    pub run: u64,
}

#[cfg(any(test, feature = "test-support"))]
type CleanupHook = Box<dyn FnOnce(CleanupIdentity) + Send>;

/// Observations of actual admission, activation and receiver polling.
/// Test controllers arm this only after ordinary driver setup has completed.
#[cfg(any(test, feature = "test-support"))]
#[derive(Default)]
pub struct PrepareProbe {
    pub armed: std::sync::atomic::AtomicBool,
    /// Entries that passed the final admission check under the registry lock.
    pub activations: std::sync::atomic::AtomicUsize,
    /// Entry cleanups that found a recorded kick.
    pub kicked_cleanups: std::sync::atomic::AtomicUsize,
    pub closed_admissions: std::sync::atomic::AtomicUsize,
    pub closed_waits: std::sync::atomic::AtomicUsize,
    pub pending_subscriptions: std::sync::atomic::AtomicUsize,
    subscription_notice: Mutex<Option<std::sync::mpsc::Sender<()>>>,
    wait_notice: Mutex<Option<std::sync::mpsc::Sender<()>>>,
    before_activate: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    cleanup: Mutex<[Option<CleanupHook>; 3]>,
    withdraw_contended: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

#[cfg(any(test, feature = "test-support"))]
impl PrepareProbe {
    pub fn on_withdraw_contention(&self, hook: impl FnOnce() + Send + 'static) {
        let previous = self
            .withdraw_contended
            .lock()
            .unwrap()
            .replace(Box::new(hook));
        assert!(
            previous.is_none(),
            "entry control replaced a withdrawal observation"
        );
    }

    pub fn on_cleanup(
        &self,
        phase: CleanupPhase,
        hook: impl FnOnce(CleanupIdentity) + Send + 'static,
    ) {
        let previous = self.cleanup.lock().unwrap()[phase as usize].replace(Box::new(hook));
        assert!(previous.is_none(), "entry control replaced a cleanup hook");
    }

    fn cleanup_hook(&self, phase: CleanupPhase, identity: CleanupIdentity) {
        let hook = self.cleanup.lock().unwrap()[phase as usize].take();
        if let Some(hook) = hook {
            hook(identity);
        }
    }

    pub fn before_activate(&self, hook: impl FnOnce() + Send + 'static) {
        let previous = self.before_activate.lock().unwrap().replace(Box::new(hook));
        assert!(
            previous.is_none(),
            "entry control replaced an activation hook"
        );
    }

    fn activate_hook(&self) {
        let hook = self.before_activate.lock().unwrap().take();
        if let Some(hook) = hook {
            hook();
        }
    }

    /// One notice per actual subscription that has been polled Pending after
    /// denied admission. Repeated polls keep their separate raw observation.
    pub fn set_subscription_notice(&self, sender: std::sync::mpsc::Sender<()>) {
        *self.subscription_notice.lock().unwrap() = Some(sender);
    }

    pub fn set_wait_notice(&self, sender: std::sync::mpsc::Sender<()>) {
        *self.wait_notice.lock().unwrap() = Some(sender);
    }

    pub fn increment(&self, counter: &std::sync::atomic::AtomicUsize) {
        if self.armed.load(std::sync::atomic::Ordering::Acquire) {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    fn pending_after_closed_admission(&self, observed: &std::sync::atomic::AtomicBool) {
        if self.armed.load(std::sync::atomic::Ordering::Acquire)
            && self
                .closed_admissions
                .load(std::sync::atomic::Ordering::Acquire)
                != 0
        {
            if !observed.swap(true, std::sync::atomic::Ordering::SeqCst) {
                self.pending_subscriptions
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let sender = self.subscription_notice.lock().unwrap().clone();
                if let Some(sender) = sender {
                    let _ = sender.send(());
                }
            }
            self.closed_waits
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let sender = self.wait_notice.lock().unwrap().clone();
            if let Some(sender) = sender {
                let _ = sender.send(());
            }
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone)]
pub struct ObservedChange {
    change: Change,
    probe: Option<Arc<PrepareProbe>>,
    // Clones represent the same subscription and share its first-Pending bit.
    pending_observed: Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(any(test, feature = "test-support"))]
impl std::future::Future for ObservedChange {
    type Output = Result<(), oneshot::Canceled>;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let result = std::future::Future::poll(std::pin::Pin::new(&mut self.change), cx);
        if result.is_pending()
            && let Some(probe) = &self.probe
        {
            probe.pending_after_closed_admission(&self.pending_observed);
        }
        result
    }
}

#[cfg(test)]
impl futures::future::FusedFuture for ObservedChange {
    fn is_terminated(&self) -> bool {
        futures::future::FusedFuture::is_terminated(&self.change)
    }
}

/// The issuing handle retains a callback generation independently of the
/// Mapping and of the optional run-wide publisher. Direct invocations have
/// an owner even when they have no FailureContext.
#[derive(Clone, Default)]
pub struct EntryOrigin {
    pub failure: Option<FailureContext>,
    pub operation: Option<owner::OperationOrigin>,
}

impl From<Option<FailureContext>> for EntryOrigin {
    fn from(failure: Option<FailureContext>) -> Self {
        Self {
            failure,
            operation: None,
        }
    }
}

/// Capturing a failure must not call a Tool while an inline RPC still owns
/// Tool locks. The driver drops that callback before publishing this cause.
/// Keep the issuing context even if a peer is first to observe the failure.
pub struct PendingFailure {
    pub(crate) origin: Option<crate::failure::FailureObservation>,
    pub operation: Option<owner::OperationOrigin>,
    primary: Arc<Error>,
    cleanup: Mutex<Vec<Arc<Error>>>,
    owner_registered: std::sync::atomic::AtomicBool,
}

impl PendingFailure {
    pub fn owner_registered(&self) -> bool {
        self.owner_registered
            .load(std::sync::atomic::Ordering::Acquire)
    }
    /// Keep the original shared identities when composing repeated observations.
    /// This is a snapshot; the owning driver must retain this PendingFailure
    /// itself until its final completion so later cleanup is still observable.
    pub fn causes(&self) -> Vec<Arc<Error>> {
        let mut causes = vec![self.primary.clone()];
        causes.extend(self.cleanup.lock().unwrap().iter().cloned());
        causes
    }

    pub fn error(&self) -> Error {
        let cleanup = self.cleanup.lock().unwrap().clone();
        if cleanup.is_empty() {
            Error::SharedFailure(self.primary.clone())
        } else {
            Error::WithCleanup {
                primary: self.primary.clone(),
                cleanup,
            }
        }
    }
}

impl std::fmt::Debug for PendingFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingFailure")
            .field("primary", &self.primary)
            .field("cleanup", &self.cleanup)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Admission {
    Open,
    Closing(u64),
    Closed(u64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Activity {
    Stopped,
    Setup,
    Running(HostThread),
    Retiring,
}

/// A running member's host thread, as a closer's kick reaches it
/// ([`EntryGate::try_close`]): the kernel's process and thread IDs, read on
/// the thread itself when its entry activated.
///
/// Not a `pthread_t`: glibc's `pthread_kill` sends to the thread ID cached in
/// the target's thread descriptor, and the initial thread of a process
/// created by a raw `clone(2)` or `clone3(2)` (as reverie-process creates its
/// children) holds its parent's ID there, since glibc's `clone` wrapper does
/// not update it. A kick of that thread would fail with ESRCH, or reach
/// whichever thread of the process has that ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostThread {
    process: libc::pid_t,
    thread: libc::pid_t,
}

#[cfg(test)]
thread_local! {
    /// How many times this thread read its kernel IDs (`HostThread::current`).
    static HOST_THREAD_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl HostThread {
    /// The calling thread.
    pub fn current() -> Self {
        #[cfg(test)]
        HOST_THREAD_READS.with(|reads| reads.set(reads.get() + 1));
        // SAFETY: getpid and gettid take no arguments and touch no memory.
        unsafe {
            Self {
                process: libc::syscall(libc::SYS_getpid) as libc::pid_t,
                thread: libc::syscall(libc::SYS_gettid) as libc::pid_t,
            }
        }
    }

    /// Sends `signal` to this thread (`tgkill(2)`).
    pub fn signal(self, signal: libc::c_int) -> std::io::Result<()> {
        // SAFETY: tgkill takes three integers and touches no memory.
        let sent = unsafe { libc::syscall(libc::SYS_tgkill, self.process, self.thread, signal) };
        if sent == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
}

thread_local! {
    /// This thread's serial (`thread_serial`), or 0 before its first use.
    static THREAD_SERIAL: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// The next thread serial (`thread_serial`).
static NEXT_THREAD_SERIAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// A number for the calling thread, unique among the threads of this process
/// and never reused, read without a system call.
fn thread_serial() -> u64 {
    THREAD_SERIAL.with(|serial| {
        if serial.get() == 0 {
            serial.set(NEXT_THREAD_SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
        }
        serial.get()
    })
}

/// What [`EntryGate::try_close`] did.
pub enum CloseAttempt {
    /// Admission is closing: [`Closing::finish`] waits until it has closed.
    Closing(Closing),
    /// Admission was not open, so nothing changed.
    NotOpen,
    /// The reserved signal could not be sent to a running member, for this
    /// error. The close was abandoned before it took effect: admission is
    /// open again and that member's kick is undone, and a member kicked
    /// before it leaves the guest once and enters again. Nothing is poisoned.
    SendFailed(std::io::Error),
}

impl CloseAttempt {
    /// The [`Closing`], for a caller that knows admission was open and that
    /// every send succeeds.
    ///
    /// # Panics
    ///
    /// When admission did not start closing.
    #[track_caller]
    pub fn unwrap(self) -> Closing {
        match self {
            Self::Closing(closing) => closing,
            other => panic!("admission did not start closing: {other:?}"),
        }
    }
}

impl std::fmt::Debug for CloseAttempt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Closing(closing) => f.debug_tuple("Closing").field(&closing.id).finish(),
            Self::NotOpen => f.write_str("NotOpen"),
            Self::SendFailed(error) => f.debug_tuple("SendFailed").field(error).finish(),
        }
    }
}

/// What [`EntryGate::close_blocking`] did.
pub(crate) enum BlockingClose {
    /// Every member stopped and every admitted copy retired.
    Closed(Closed),
    /// Admission was not open: another close was in progress.
    NotOpen,
    /// Members or copies did not stop within the bound; the close was
    /// abandoned with admission reopened.
    TimedOut,
    /// The reserved signal could not be sent to a running member
    /// ([`CloseAttempt::SendFailed`]).
    SendFailed(std::io::Error),
}

#[cfg(test)]
impl BlockingClose {
    #[track_caller]
    fn unwrap(self) -> Closed {
        match self {
            Self::Closed(closed) => closed,
            Self::NotOpen => panic!("admission was not open"),
            Self::TimedOut => panic!("the close timed out"),
            Self::SendFailed(error) => panic!("a kick was not sent: {error}"),
        }
    }

    fn is_closed(&self) -> bool {
        matches!(self, Self::Closed(_))
    }
}

/// A participant's shared record. Its failure attribution, the origin, is
/// not here: only the participant itself reads it (`Participant::origin`).
pub struct Member {
    pub run: u64,
    generation: Option<MappingGeneration>,
    pub activity: Activity,
    /// How many times a closer sent the reserved signal to this member's
    /// current entry. Counted under the registry lock before each send and
    /// taken by withdrawal, after which no closer can send to it.
    pub kicks: usize,
    /// Whether the member's guest thread has retired
    /// ([`Participant::retire_from_guest`]): it enters no more, and no longer
    /// counts as a user of the address space, though its host thread may
    /// still be tearing down and stays registered until it drops.
    retired: bool,
    /// Whether every other member had retired when this one retired, read
    /// under the same hold of the registry lock that set `retired`
    /// ([`Participant::retire_from_guest`]'s answer).
    last_at_retirement: bool,
}

pub struct State {
    pub admission: Admission,
    generation: MappingGeneration,
    next_member: u64,
    next_close: u64,
    pub members: BTreeMap<u64, Member>,
    copies: usize,
    /// The arena byte range each live retained operand may touch, by its
    /// identity. An unchanged close finishes around them; a publication
    /// refuses one that overlaps the range it replaces. Retaining one
    /// requires an admitted copy, so none is added while admission is closed.
    retained_operands: BTreeMap<u64, Range<usize>>,
    next_operand: u64,
    failure: Option<Arc<PendingFailure>>,
    /// The change future. Its fields are private to [`change`], so every
    /// subscriber must go through [`change::ChangeFuture::subscribe`], which
    /// marks the future taken; a direct clone cannot compile.
    change: change::ChangeFuture,
    // Completed once, by the first change notification after a failure is
    // recorded (`EntryGate::subscribe_failure`). A failure is never cleared.
    failed_sender: Option<oneshot::Sender<()>>,
    failed: Change,
    copy_changed: Arc<Condvar>,
    /// Copies parked in `copy_blocking` on `copy_changed`. A change wakes the
    /// condition variable only when one exists: Rust's futex `notify_all`
    /// always makes a FUTEX_WAKE syscall, and nearly every change (a copy's
    /// retirement, an entry's acknowledgement) happens with nobody waiting.
    blocked_copiers: usize,
    /// Closers parked on `copy_changed` until every member stops
    /// ([`Closing::finish_blocking`]) or an overlapping retained operand
    /// retires ([`Closed::wait_for_operands_outside`]). As for copies, a
    /// change wakes the condition variable only when one exists.
    blocked_closers: usize,
    owner_notifications: Vec<owner::OwnerNotification>,
    retired_origins: Vec<EntryOrigin>,
    /// Set, under this lock, right after `failure` is first recorded; shared
    /// with [`EntryGate::failure_recorded`] so `pending_failure` can skip the
    /// lock while no failure exists.
    failure_recorded: Arc<std::sync::atomic::AtomicBool>,
    #[cfg(any(test, feature = "test-support"))]
    copy_waits: usize,
    /// Every copy ever admitted, so tests can count admissions.
    #[cfg(any(test, feature = "test-support"))]
    copy_admissions: usize,
    #[cfg(any(test, feature = "test-support"))]
    copy_waiters: Vec<std::thread::ThreadId>,
}

/// The gate's change future, with its fields private to this module.
mod change {
    use futures::FutureExt;
    use futures::channel::oneshot;

    use super::Change;

    pub(super) struct ChangeFuture {
        sender: Option<oneshot::Sender<()>>,
        changed: Change,
        /// Whether anyone took `changed` since it was armed. Only then does a
        /// change allocate the next future and complete this one.
        taken: bool,
    }

    impl ChangeFuture {
        pub(super) fn new() -> Self {
            let (sender, receiver) = oneshot::channel();
            Self {
                sender: Some(sender),
                changed: receiver.shared(),
                taken: false,
            }
        }

        /// The current future, marked taken so the next change completes it.
        /// The caller holds the gate lock and has just checked the state.
        pub(super) fn subscribe(&mut self) -> Change {
            self.taken = true;
            self.changed.clone()
        }

        /// For a change: if the current future was taken, arm a new one and
        /// return the old sender for `notify` to complete; otherwise nothing.
        pub(super) fn rearm_if_taken(&mut self) -> Option<oneshot::Sender<()>> {
            if !std::mem::take(&mut self.taken) {
                return None;
            }
            let (sender, receiver) = oneshot::channel();
            self.changed = receiver.shared();
            self.sender.replace(sender)
        }

        #[cfg(test)]
        pub(super) fn taken(&self) -> bool {
            self.taken
        }
    }
}

struct ChangeSignal {
    sender: Option<oneshot::Sender<()>>,
    failed: Option<oneshot::Sender<()>>,
    /// Present only when a copy was parked when the change was made.
    copies: Option<Arc<Condvar>>,
    owners: Vec<owner::OwnerNotification>,
    origins: Vec<EntryOrigin>,
}

impl State {
    fn check(&self) -> GateResult<()> {
        match &self.failure {
            Some(failure) => Err(failure.clone()),
            None => Ok(()),
        }
    }

    fn fail(&mut self, origin: impl Into<EntryOrigin>, error: Error) -> Arc<PendingFailure> {
        let origin = origin.into();
        if let Some(failure) = &self.failure {
            failure.cleanup.lock().unwrap().push(Arc::new(error));
            // The context can own the last run sender. Its destruction must
            // not invoke a notification waker while the entry lock is held.
            self.retired_origins.push(origin);
            return failure.clone();
        }
        let failure = Arc::new(PendingFailure {
            origin: origin.failure.as_ref().map(FailureContext::observe),
            operation: origin.operation.clone(),
            primary: Arc::new(error),
            cleanup: Mutex::new(Vec::new()),
            owner_registered: std::sync::atomic::AtomicBool::new(false),
        });
        self.retired_origins.push(origin);
        self.failure = Some(failure.clone());
        self.failure_recorded
            .store(true, std::sync::atomic::Ordering::Release);
        if let Some(operation) = &failure.operation {
            match operation.capture(failure.clone()) {
                Ok(notification) => {
                    failure
                        .owner_registered
                        .store(true, std::sync::atomic::Ordering::Release);
                    self.owner_notifications.push(notification);
                }
                Err(rejected) => {
                    // A retained view can outlive its driver. Keep the typed
                    // cause and explicit origin lifetime in the gate; neither
                    // a lost owner nor closed registration permits publication
                    // through the old FailureContext.
                    debug_assert!(Arc::ptr_eq(&failure, &rejected.failure));
                    // The rejected registration may still hold the last
                    // strong driver reference. Its destruction can disconnect
                    // another subscriber, so defer that release as well.
                    self.owner_notifications.push(rejected.notification);
                }
            }
        }
        failure
    }

    /// The sender is consumed only after releasing the registry lock. A
    /// subscriber taken before a recheck therefore cannot miss this change.
    ///
    /// Both wake paths are skipped when nobody can be waiting, which is the
    /// common case. No wakeup is lost: a parked copy or closer registers in
    /// `blocked_copiers` or `blocked_closers`, and a subscriber marks the
    /// change future taken, under this same lock before it waits, so every
    /// later change sees it.
    fn changed(&mut self) -> ChangeSignal {
        let sender = self.change.rearm_if_taken();
        ChangeSignal {
            sender,
            failed: if self.failure.is_some() {
                self.failed_sender.take()
            } else {
                None
            },
            copies: (self.blocked_copiers != 0 || self.blocked_closers != 0)
                .then(|| self.copy_changed.clone()),
            owners: std::mem::take(&mut self.owner_notifications),
            origins: std::mem::take(&mut self.retired_origins),
        }
    }

    /// For a change a closer makes on its own stack while admission is
    /// closing or closed, holding its memory's allocation transaction: parked
    /// copies and closers recheck, as they would for any change (they wait on
    /// the condition variable and run no caller code), but no subscriber is
    /// completed. A subscriber's waker is caller code, and one that reads
    /// guest memory would wait for admission to reopen on the very stack that
    /// must reopen it. The change future stays taken, so the next change
    /// completes it: reopening admission (`Closed`'s drop, or an abandoned
    /// close) or a failure, each notified after the closer released its locks.
    fn changed_without_subscribers(&mut self) -> ChangeSignal {
        ChangeSignal {
            sender: None,
            failed: None,
            copies: (self.blocked_copiers != 0 || self.blocked_closers != 0)
                .then(|| self.copy_changed.clone()),
            owners: Vec::new(),
            origins: Vec::new(),
        }
    }

    /// The current change future, marked as taken so the next change
    /// completes it. Every subscriber goes through here, under the lock.
    fn subscribe(&mut self) -> Change {
        self.change.subscribe()
    }

    /// The members whose guest thread has not retired.
    fn live_members(&self) -> usize {
        self.members
            .values()
            .filter(|member| !member.retired)
            .count()
    }

    fn stopped(&self) -> bool {
        self.copies == 0
            && self
                .members
                .values()
                .all(|member| member.activity == Activity::Stopped)
    }

    /// The first live retained operand whose range overlaps `range`.
    fn overlapping_operand(&self, range: &Range<usize>) -> Option<Range<usize>> {
        self.retained_operands
            .values()
            .find(|operand| ranges_overlap(operand, range))
            .cloned()
    }
}

/// Whether two arena byte ranges share a byte. An empty range shares none.
fn ranges_overlap(first: &Range<usize>, second: &Range<usize>) -> bool {
    first.start < first.end
        && second.start < second.end
        && first.start < second.end
        && second.start < first.end
}

fn notify(change: ChangeSignal) {
    // Both kinds of waiter recheck the state under the registry lock. Notify
    // only after releasing it; no wake callback may run inside that lock.
    if let Some(copies) = change.copies {
        copies.notify_all();
    }
    for owner in change.owners {
        owner.notify();
    }
    drop(change.origins);
    if let Some(sender) = change.sender {
        let _ = sender.send(());
    }
    if let Some(failed) = change.failed {
        let _ = failed.send(());
    }
}

pub fn failure(operation: &'static str, source: std::io::Error) -> Error {
    Error::EntryControl { operation, source }
}

fn protocol_failure(operation: &'static str) -> Error {
    failure(operation, std::io::Error::other(operation))
}

pub struct EntryGate {
    pub state: Mutex<State>,
    /// The same flag as `State::failure_recorded`. A failure is recorded once
    /// and never cleared, so reading false is equivalent to taking the lock
    /// before the failure was recorded; any thread that learned of the
    /// failure through a synchronizing operation reads true.
    failure_recorded: Arc<std::sync::atomic::AtomicBool>,
    #[cfg(any(test, feature = "test-support"))]
    prepare_probe: Mutex<Option<Arc<PrepareProbe>>>,
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TestMemberState {
    pub id: u64,
    pub run: u64,
    pub generation: Option<MappingGeneration>,
    pub stopped: bool,
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TestGateState {
    pub open: bool,
    pub closed: bool,
    pub generation: MappingGeneration,
    pub copies: usize,
    pub retained_operands: usize,
    pub copy_waits: usize,
    pub copy_admissions: usize,
    pub copy_waiters: Vec<std::thread::ThreadId>,
    pub members: Vec<TestMemberState>,
}

impl std::fmt::Debug for EntryGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.state.lock().unwrap();
        f.debug_struct("EntryGate")
            .field("admission", &state.admission)
            .field("members", &state.members.len())
            .field("copies", &state.copies)
            .field("failure", &state.failure)
            .finish()
    }
}

impl EntryGate {
    /// The arena byte ranges of the live retained operands, in the order they
    /// were retained.
    #[cfg(any(test, feature = "test-support"))]
    pub fn retained_operand_ranges_for_test(&self) -> Vec<Range<usize>> {
        self.state
            .lock()
            .unwrap()
            .retained_operands
            .values()
            .cloned()
            .collect()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn test_state(&self) -> TestGateState {
        let state = self.state.lock().unwrap();
        TestGateState {
            open: state.admission == Admission::Open,
            closed: matches!(state.admission, Admission::Closed(_)),
            generation: state.generation,
            copies: state.copies,
            retained_operands: state.retained_operands.len(),
            copy_waits: state.copy_waits,
            copy_admissions: state.copy_admissions,
            copy_waiters: state.copy_waiters.clone(),
            members: state
                .members
                .iter()
                .map(|(&id, member)| TestMemberState {
                    id,
                    run: member.run,
                    generation: member.generation,
                    stopped: member.activity == Activity::Stopped,
                })
                .collect(),
        }
    }

    pub fn new() -> Arc<Self> {
        let (failed_sender, failed) = oneshot::channel();
        let failure_recorded = Arc::new(std::sync::atomic::AtomicBool::new(false));
        Arc::new(Self {
            #[cfg(any(test, feature = "test-support"))]
            prepare_probe: Mutex::new(None),
            failure_recorded: failure_recorded.clone(),
            state: Mutex::new(State {
                admission: Admission::Open,
                generation: MappingGeneration::INITIAL,
                next_member: 0,
                next_close: 0,
                members: BTreeMap::new(),
                copies: 0,
                retained_operands: BTreeMap::new(),
                next_operand: 0,
                failure: None,
                change: change::ChangeFuture::new(),
                failed_sender: Some(failed_sender),
                failed: failed.shared(),
                copy_changed: Arc::new(Condvar::new()),
                blocked_copiers: 0,
                blocked_closers: 0,
                owner_notifications: Vec::new(),
                retired_origins: Vec::new(),
                failure_recorded: failure_recorded.clone(),
                #[cfg(any(test, feature = "test-support"))]
                copy_waits: 0,
                #[cfg(any(test, feature = "test-support"))]
                copy_admissions: 0,
                #[cfg(any(test, feature = "test-support"))]
                copy_waiters: Vec::new(),
            }),
        })
    }

    #[cfg(not(any(test, feature = "test-support")))]
    pub fn subscribe(&self) -> Change {
        self.state.lock().unwrap().subscribe()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn subscribe(&self) -> ObservedChange {
        let change = self.state.lock().unwrap().subscribe();
        let probe = self.prepare_probe.lock().unwrap().clone();
        ObservedChange {
            change,
            probe,
            pending_observed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// Completes once the gate has recorded a failure (or the gate is gone).
    /// Unlike [`Self::subscribe`] it is not completed by the ordinary changes
    /// every copy, entry and exit makes, so a waiter that only cares about
    /// failure (`EntryDriverWatch`) is not woken by each of them.
    pub(crate) fn subscribe_failure(&self) -> Change {
        self.state.lock().unwrap().failed.clone()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn notify_unchanged_for_test(&self) {
        let sender = self.state.lock().unwrap().changed();
        notify(sender);
    }

    /// Whether [`Self::pending_failure`] may return a failure: the flag it
    /// reads first. False means it would return None.
    #[inline]
    pub(crate) fn failure_recorded(&self) -> bool {
        self.failure_recorded
            .load(std::sync::atomic::Ordering::Acquire)
    }

    pub fn pending_failure(&self) -> Option<Arc<PendingFailure>> {
        // Every guest-memory copy checks this, usually more than once.
        if !self
            .failure_recorded
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return None;
        }
        self.state.lock().unwrap().failure.clone()
    }

    pub fn generation(&self) -> GateResult<MappingGeneration> {
        let state = self.state.lock().unwrap();
        state.check()?;
        Ok(state.generation)
    }

    /// Serialize an operation's admission with poison capture, then release
    /// the lock before any RPC, syscall, callback poll, or asynchronous wait.
    pub fn admit_operation(&self) -> GateResult<()> {
        self.state.lock().unwrap().check()
    }

    /// `admit_operation`, and in the same critical section whether a copy
    /// admitted now would see the image `generation` names: admission is
    /// open and no publication has advanced the generation since. A caller
    /// that read bytes under an admission of `generation` may use them in
    /// place of a fresh copy only on `Ok(true)`: generations advance only by
    /// publication, publication requires a close, and a close completes only
    /// with no copy admitted, so on `Ok(true)` no installed image has changed
    /// since that admission. `Ok(false)` changes nothing; the caller admits a
    /// fresh copy exactly as it would have.
    pub fn admit_operation_unchanged(&self, generation: MappingGeneration) -> GateResult<bool> {
        let state = self.state.lock().unwrap();
        state.check()?;
        Ok(state.admission == Admission::Open && state.generation == generation)
    }

    pub fn poison(&self, origin: impl Into<EntryOrigin>, error: Error) -> Arc<PendingFailure> {
        let (failure, sender) = {
            let mut state = self.state.lock().unwrap();
            let failure = state.fail(origin, error);
            (failure, state.changed())
        };
        notify(sender);
        failure
    }

    /// Registration while closed is allowed, but grants no entry or access:
    /// the new member is stopped, so a close still holds, and it first enters
    /// against whatever image is installed when admission reopens.
    pub fn register(self: &Arc<Self>) -> GateResult<Participant> {
        let result = {
            let mut state = self.state.lock().unwrap();
            state.check()?;
            match state.next_member.checked_add(1) {
                Some(id) => {
                    state.next_member = id;
                    state.members.insert(
                        id,
                        Member {
                            run: 0,
                            generation: None,
                            activity: Activity::Stopped,
                            kicks: 0,
                            retired: false,
                            last_at_retirement: false,
                        },
                    );
                    Ok(Participant {
                        gate: self.clone(),
                        id,
                        key: signal::participant_key(),
                        origin: EntryOrigin::default(),
                        entry_outstanding: false,
                        host: None,
                        #[cfg(any(test, feature = "test-support"))]
                        prepare_probe: None,
                    })
                }
                None => Err(state.fail(None, protocol_failure("participant identity exhausted"))),
            }
        };
        if result.is_err() {
            let sender = self.state.lock().unwrap().changed();
            notify(sender);
        }
        result
    }

    /// Whether admission is open now: no close is in progress or held, so no
    /// mapping publication is under way. A recorded failure is returned
    /// instead. Every production closer holds its memory's allocation
    /// transaction, so a caller holding that transaction can check here that
    /// no closer bypassed it.
    pub fn admission_open(&self) -> GateResult<bool> {
        let state = self.state.lock().unwrap();
        state.check()?;
        Ok(state.admission == Admission::Open)
    }

    /// Close synchronously only when the sole participant is already stopped
    /// and no copy or retained host pointer exists. Unlike `try_close`, this
    /// never interrupts, waits, or notifies: `None` changes no state. Callers
    /// can therefore retain their allocation transaction during admission and
    /// construct any capability failure after releasing that transaction.
    pub(crate) fn try_close_quiescent_single(self: &Arc<Self>) -> GateResult<Option<Closed>> {
        self.try_close_quiescent_members(1)
    }

    /// Publish into an unexecuted arena without fabricating a stopped vCPU.
    /// This has the same copy and retained-pointer checks as the live
    /// single-member path, but requires that no participant exists at all.
    /// A participant registered while it is held enters only after it reopens.
    pub(crate) fn try_close_quiescent_unattached(self: &Arc<Self>) -> GateResult<Option<Closed>> {
        self.try_close_quiescent_members(0)
    }

    fn try_close_quiescent_members(self: &Arc<Self>, members: usize) -> GateResult<Option<Closed>> {
        self.try_close_quiescent_counting(members)
            .map(std::result::Result::ok)
    }

    /// How many members' guest threads have not retired: the threads that
    /// use the address space, in the guest's order.
    pub(crate) fn live_members(&self) -> GateResult<usize> {
        let state = self.state.lock().unwrap();
        state.check()?;
        Ok(state.live_members())
    }

    /// As [`Self::try_close_quiescent_single`], reporting instead of a
    /// refusal how many live members the gate had (members whose guest thread
    /// has not retired, [`Participant::retire_from_guest`]), read under the
    /// same lock as the attempt, so a caller can tell another live thread from
    /// the backend's own transient state (a copy or retained operand beside
    /// the one live member) without a second look that could see a different
    /// gate. A thread's vCPU registers when the thread is created and stops
    /// counting at the thread's retirement, which precedes everything that
    /// makes its exit observable, so the count follows the guest's order, not
    /// when a retired thread's host side finishes tearing down.
    pub(crate) fn try_close_quiescent_single_counting(
        self: &Arc<Self>,
    ) -> GateResult<std::result::Result<Closed, usize>> {
        self.try_close_quiescent_counting(1)
    }

    fn try_close_quiescent_counting(
        self: &Arc<Self>,
        members: usize,
    ) -> GateResult<std::result::Result<Closed, usize>> {
        let mut state = self.state.lock().unwrap();
        state.check()?;
        let live = state.live_members();
        if state.admission != Admission::Open
            || live != members
            || !state.stopped()
            || !state.retained_operands.is_empty()
            || state.generation.next().is_none()
        {
            return Ok(Err(live));
        }
        let Some(id) = state.next_close.checked_add(1) else {
            return Ok(Err(live));
        };
        state.next_close = id;
        state.admission = Admission::Closed(id);
        Ok(Ok(Closed {
            gate: self.clone(),
            id,
            published: false,
        }))
    }

    /// Close admission for every member, as [`Self::try_close`] does, and
    /// wait on this thread, for at most `timeout`, until every member is
    /// stopped and every admitted copy has retired
    /// ([`Closing::finish_blocking`]). Every outcome but
    /// [`BlockingClose::Closed`] leaves no lasting state: admission was not
    /// open, a send failed, or members or copies did not stop in time and
    /// the close was abandoned with admission reopened.
    ///
    /// The caller may hold its memory's allocation transaction: no admitted
    /// copy acquires it, and a member stops without it. It must hold no
    /// address-space or backing lock, which admitted copies take.
    pub(crate) fn close_blocking(self: &Arc<Self>, timeout: Duration) -> GateResult<BlockingClose> {
        Ok(match self.try_close()? {
            CloseAttempt::Closing(closing) => match closing.finish_blocking(timeout)? {
                Some(closed) => BlockingClose::Closed(closed),
                None => BlockingClose::TimedOut,
            },
            CloseAttempt::NotOpen => BlockingClose::NotOpen,
            CloseAttempt::SendFailed(error) => BlockingClose::SendFailed(error),
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn try_copy(
        self: &Arc<Self>,
        origin: impl Into<EntryOrigin>,
    ) -> GateResult<Option<CopyAccess>> {
        let state = self.state.lock().unwrap();
        state.check()?;
        if state.admission != Admission::Open {
            return Ok(None);
        }
        self.admit_copy(state, Origin::<fn() -> EntryOrigin>::Stored(origin.into()))
            .map(Some)
    }

    /// As `try_copy`, for an issuer that can rebuild its origin on
    /// demand. The copy stores no origin, so admitting it clones nothing;
    /// `origin` runs only to attribute a failure, and every failure path of
    /// the returned copy must be given it again (see [`CopyAccess::lazy`]).
    pub(crate) fn try_copy_lazy(
        self: &Arc<Self>,
        origin: impl FnOnce() -> EntryOrigin,
    ) -> GateResult<Option<CopyAccess>> {
        let state = self.state.lock().unwrap();
        state.check()?;
        if state.admission != Admission::Open {
            return Ok(None);
        }
        self.admit_copy(state, Origin::Lazy(origin)).map(Some)
    }

    /// Synchronous memory APIs wait without holding address-state or backing
    /// locks. An existing enclosing allocation transaction may remain held;
    /// the unchanged-mapping closer never acquires that allocation lock.
    pub(crate) fn copy_blocking(
        self: &Arc<Self>,
        origin: impl Into<EntryOrigin>,
    ) -> GateResult<CopyAccess> {
        self.copy_blocking_origin(Origin::<fn() -> EntryOrigin>::Stored(origin.into()))
    }

    /// As [`Self::copy_blocking`], with the origin rebuilt only on failure;
    /// see [`Self::try_copy_lazy`].
    pub(crate) fn copy_blocking_lazy(
        self: &Arc<Self>,
        origin: impl FnOnce() -> EntryOrigin,
    ) -> GateResult<CopyAccess> {
        self.copy_blocking_origin(Origin::Lazy(origin))
    }

    fn copy_blocking_origin(
        self: &Arc<Self>,
        origin: Origin<impl FnOnce() -> EntryOrigin>,
    ) -> GateResult<CopyAccess> {
        let mut state = self.state.lock().unwrap();
        loop {
            state.check()?;
            if state.admission == Admission::Open {
                return self.admit_copy(state, origin);
            }
            let changed = state.copy_changed.clone();
            #[cfg(any(test, feature = "test-support"))]
            {
                state.copy_waits += 1;
                state.copy_waiters.push(std::thread::current().id());
            }
            state.blocked_copiers += 1;
            state = changed.wait(state).unwrap();
            state.blocked_copiers -= 1;
            #[cfg(any(test, feature = "test-support"))]
            state
                .copy_waiters
                .retain(|thread| *thread != std::thread::current().id());
        }
    }

    fn admit_copy(
        self: &Arc<Self>,
        mut state: MutexGuard<'_, State>,
        origin: Origin<impl FnOnce() -> EntryOrigin>,
    ) -> GateResult<CopyAccess> {
        let Some(copies) = state.copies.checked_add(1) else {
            let failure = state.fail(origin.get(), protocol_failure("copy accounting exhausted"));
            let sender = state.changed();
            drop(state);
            notify(sender);
            return Err(failure);
        };
        state.copies = copies;
        #[cfg(any(test, feature = "test-support"))]
        {
            state.copy_admissions += 1;
        }
        let (origin, lazy) = match origin {
            Origin::Stored(origin) => (origin, false),
            Origin::Lazy(_) => (EntryOrigin::default(), true),
        };
        Ok(CopyAccess {
            gate: Some(self.clone()),
            origin,
            lazy,
            generation: state.generation,
            retired: false,
        })
    }

    /// Retain a host pointer after its short-copy admission ends. Closing still
    /// waits only for short copies, so ordinary unchanged fences do not wait on
    /// a blocking kernel operation. `range` is the arena byte range the host
    /// operation may touch; a mapping publication that would replace any of
    /// it fails before changing the backing image.
    #[cfg(test)]
    pub(crate) fn retain_operand(
        self: &Arc<Self>,
        copy: &CopyAccess,
        range: Range<usize>,
    ) -> GateResult<RetainedOperand> {
        assert!(!copy.lazy, "a lazily admitted copy must supply its origin");
        self.retain_operand_with(copy, range, || copy.origin.clone())
    }

    /// As `retain_operand`, for a lazily admitted copy, whose origin
    /// the retained operand keeps for its own failure paths.
    pub(crate) fn retain_operand_with(
        self: &Arc<Self>,
        copy: &CopyAccess,
        range: Range<usize>,
        origin: impl FnOnce() -> EntryOrigin,
    ) -> GateResult<RetainedOperand> {
        assert!(
            copy.gate
                .as_ref()
                .is_some_and(|gate| Arc::ptr_eq(self, gate))
        );
        assert!(
            range.start <= range.end,
            "retained operand range is reversed"
        );
        let mut state = self.state.lock().unwrap();
        state.check()?;
        assert!(state.copies != 0, "retained operand requires a live copy");
        assert_eq!(state.generation, copy.generation);
        let origin = origin();
        let Some(id) = state.next_operand.checked_add(1) else {
            let failure = state.fail(
                origin,
                protocol_failure("retained host operand accounting exhausted"),
            );
            let sender = state.changed();
            drop(state);
            notify(sender);
            return Err(failure);
        };
        state.next_operand = id;
        state.retained_operands.insert(id, range.clone());
        Ok(RetainedOperand {
            gate: self.clone(),
            origin,
            generation: copy.generation,
            id,
            range,
        })
    }

    /// Close admission, sending the reserved signal to every running member.
    /// [`Closing::finish`], or the crate's bounded blocking form
    /// (`Closing::finish_blocking`), then waits until every member is
    /// stopped and every admitted copy has retired.
    pub fn try_close(self: &Arc<Self>) -> GateResult<CloseAttempt> {
        // The registry mutex stays held through each send, and an entry
        // withdraws its target under the same mutex before its thread can
        // exit, so no thread ID sent to here can have been reused.
        self.try_close_with(|thread| thread.signal(signal::SIGNAL))
    }

    /// As [`Self::try_close`], with `send` interrupting each running member.
    pub fn try_close_with(
        self: &Arc<Self>,
        mut send: impl FnMut(HostThread) -> std::io::Result<()>,
    ) -> GateResult<CloseAttempt> {
        let mut state = self.state.lock().unwrap();
        state.check()?;
        if state.admission != Admission::Open {
            return Ok(CloseAttempt::NotOpen);
        }
        let Some(id) = state.next_close.checked_add(1) else {
            let error = state.fail(None, protocol_failure("close identity exhausted"));
            let sender = state.changed();
            drop(state);
            notify(sender);
            return Err(error);
        };
        state.next_close = id;
        state.admission = Admission::Closing(id);
        // Keep an operation's unwind from poisoning the registry mutex:
        // entry destructors still need it to withdraw and retire their target.
        let send_error = catch_unwind(AssertUnwindSafe(|| {
            state.members.values_mut().find_map(|member| {
                if let Activity::Running(thread) = member.activity {
                    // Record before sending: the entry's cleanup refuses any
                    // instance beyond the kicks recorded.
                    member.kicks = member.kicks.saturating_add(1);
                    let error = send(thread).err()?;
                    // Not sent: the entry's cleanup must not wait for it.
                    member.kicks -= 1;
                    Some(error)
                } else {
                    None
                }
            })
        }));
        let send_error = match send_error {
            Ok(result) => result,
            Err(payload) => {
                state.fail(None, protocol_failure("interrupt running vCPU unwound"));
                let sender = state.changed();
                drop(state);
                notify(sender);
                resume_unwind(payload);
            }
        };
        let (result, sender) = match send_error {
            // Abandon the close before it takes effect, as a bounded close
            // that times out does: a member's kick that was sent makes it
            // leave the guest once, and it enters again.
            Some(error) => {
                state.admission = Admission::Open;
                (CloseAttempt::SendFailed(error), state.changed())
            }
            // Admission is closing on the caller's stack, which may hold its
            // memory's allocation transaction: wake no subscriber here.
            None => (
                CloseAttempt::Closing(Closing {
                    gate: self.clone(),
                    id,
                    complete: false,
                }),
                state.changed_without_subscribers(),
            ),
        };
        drop(state);
        notify(sender);
        Ok(result)
    }
}

pub struct Participant {
    gate: Arc<EntryGate>,
    id: u64,
    /// Process-unique; see [`signal::participant_key`].
    key: u64,
    /// What a failure this participant records is attributed to, as last set
    /// by [`Self::update_origin`]. Only this participant reads it: its entry
    /// identity's exhaustion ([`Self::try_enter`]), its own retirement
    /// ([`Drop`]) and its entry's acknowledgement or abandonment
    /// ([`Entry::acknowledge`], `Entry`'s [`Drop`]), each on the thread that
    /// owns it, after the store in program order. No closer or peer reads
    /// another member's origin, so it lives here rather than under the
    /// gate's registry lock: storing it takes no lock, and the origin it
    /// replaces is dropped outside the lock, where a context that owns the
    /// last run sender may wake a waiter (`State::fail`).
    origin: EntryOrigin,
    /// Whether an entry of this participant is outstanding: set when
    /// [`Self::try_enter`] moves its member out of `Stopped` (to `Setup`),
    /// cleared only when [`Entry::acknowledge`] moves it back. It is
    /// therefore true exactly while the member is not `Stopped`, whether the
    /// entry guard is alive, was dropped unacknowledged (`Retiring`, for good)
    /// or was forgotten, so [`Self::update_origin`] refuses every state the
    /// member's own check refused, without reading the member under the
    /// registry lock.
    entry_outstanding: bool,
    /// The host thread of this participant's last activation, with the
    /// serial of the thread it was read on (`thread_serial`): an activation
    /// on the same thread reuses it, so an entry costs no system call for it.
    /// A serial is never reused, unlike a pthread_t, and the participant is
    /// created in the process that runs its entries, so a stale identity
    /// cannot match.
    host: Option<(u64, HostThread)>,
    #[cfg(any(test, feature = "test-support"))]
    prepare_probe: Option<Arc<PrepareProbe>>,
}

impl Participant {
    #[cfg(any(test, feature = "test-support"))]
    pub fn set_prepare_probe(&mut self, probe: Arc<PrepareProbe>) {
        *self.gate.prepare_probe.lock().unwrap() = Some(probe.clone());
        self.prepare_probe = Some(probe);
    }

    /// Attribute this participant's later failures to `origin`, replacing
    /// both parts: [`Self::update_origin`] with a whole new origin.
    #[cfg(test)]
    pub(crate) fn set_origin(&mut self, origin: impl Into<EntryOrigin>) {
        let origin = origin.into();
        self.update_origin(|current| *current = origin);
    }

    /// The attribution a failure this participant records would carry now.
    #[cfg(any(test, feature = "test-support"))]
    pub fn origin(&self) -> &EntryOrigin {
        &self.origin
    }

    /// Change what this participant's later failures are attributed to:
    /// `update` is given the stored origin to change in place, so a caller
    /// replacing one part moves it in without rebuilding (and recounting)
    /// the other. Its member must be stopped, as before the origin moved out
    /// of the registry: this refuses exactly when the member is not
    /// `Stopped` (`Participant::entry_outstanding`). The refusal panics with
    /// no lock held, so it does not poison the registry mutex, and before
    /// `update` runs, so a refused call changes nothing and consumes nothing
    /// `update` would have moved.
    pub fn update_origin(&mut self, update: impl FnOnce(&mut EntryOrigin)) {
        assert!(
            !self.entry_outstanding,
            "participant origin set while an entry is outstanding"
        );
        update(&mut self.origin);
    }

    /// Whether this participant's thread is the only one using its address
    /// space now: every other member's thread has retired
    /// ([`Self::retire_from_guest`]). A thread's vCPU registers when the
    /// thread is created and stops counting at the thread's retirement, in
    /// the guest's order, so the answer does not depend on when a retired
    /// thread's host side finishes tearing down.
    pub fn is_sole_member(&self) -> bool {
        let state = self.gate.state.lock().unwrap();
        state.members.contains_key(&self.id)
            && state
                .members
                .iter()
                .all(|(id, member)| *id == self.id || member.retired)
    }

    /// The participant's guest thread has retired: it has made its last
    /// guest-visible change, and what makes its exit observable to other
    /// threads (its clear_child_tid store and wake, its terminal receipt, a
    /// Tool's deregistration) comes after this. From here on it enters no
    /// more ([`Self::try_enter`] fails), and it no longer counts as a user of
    /// the address space ([`Self::is_sole_member`], the quiescent closes and
    /// their live count), though it stays
    /// registered, and protected like every member, until it drops. Must be
    /// called with no entry outstanding; idempotent.
    ///
    /// Returns whether every other member had already retired: whether this
    /// thread was its address space's last user when it retired. The answer
    /// is read under the same hold of the registry lock that retires it, so
    /// of two threads that retire concurrently exactly one sees the other
    /// still live, as of two tasks in exit_mm only the second can find
    /// mm_users at 1. A later call returns the first call's answer.
    pub fn retire_from_guest(&mut self) -> bool {
        assert!(
            !self.entry_outstanding,
            "participant retired from the guest with an entry outstanding"
        );
        let mut state = self.gate.state.lock().unwrap();
        let last = state
            .members
            .iter()
            .all(|(id, member)| *id == self.id || member.retired);
        let member = state.members.get_mut(&self.id).unwrap();
        assert_eq!(member.activity, Activity::Stopped);
        if !member.retired {
            member.retired = true;
            member.last_at_retirement = last;
        }
        member.last_at_retirement
    }

    pub fn try_enter(&mut self) -> GateResult<Option<Entry<'_>>> {
        let mut state = self.gate.state.lock().unwrap();
        state.check()?;
        if state.admission != Admission::Open {
            return Ok(None);
        }
        let generation = state.generation;
        let member = state.members.get_mut(&self.id).unwrap();
        assert_eq!(member.activity, Activity::Stopped);
        if member.retired {
            let origin = self.origin.clone();
            let error = state.fail(
                origin,
                protocol_failure("entry after the participant's thread retired"),
            );
            let sender = state.changed();
            drop(state);
            notify(sender);
            return Err(error);
        }
        let Some(run) = member.run.checked_add(1) else {
            let origin = self.origin.clone();
            let error = state.fail(origin, protocol_failure("entry identity exhausted"));
            let sender = state.changed();
            drop(state);
            notify(sender);
            return Err(error);
        };
        member.run = run;
        member.activity = Activity::Setup;
        drop(state);
        self.entry_outstanding = true;
        Ok(Some(Entry {
            participant: self,
            run,
            generation,
            acknowledged: false,
            _same_thread: PhantomData,
        }))
    }

    /// `immediate_exit` belongs to the vCPU this entry runs; tests that run
    /// no vCPU pass None.
    pub fn prepare(
        &mut self,
        immediate_exit: Option<ImmediateExit>,
    ) -> GateResult<Option<RunEntry<'_>>> {
        #[cfg(any(test, feature = "test-support"))]
        let probe = self.prepare_probe.clone();
        let key = self.key;
        let Some(mut entry) = self.try_enter()? else {
            #[cfg(any(test, feature = "test-support"))]
            if let Some(probe) = &probe {
                probe.increment(&probe.closed_admissions);
            }
            return Ok(None);
        };
        let control = match signal::Control::arm(key, immediate_exit) {
            Ok(control) => control,
            Err(error) => {
                entry.withdraw();
                entry.acknowledge(Err(error))?;
                unreachable!("failed signal setup acknowledged successfully");
            }
        };
        let mut guard = RunEntry {
            entry: Some(entry),
            control: Some(control),
        };
        // The test hook runs after signal setup and outside the registry lock.
        // The real final admission check and publication remain together below.
        #[cfg(any(test, feature = "test-support"))]
        if let Some(probe) = &probe {
            probe.activate_hook();
        }
        let admitted = guard.entry.as_mut().unwrap().activate();
        #[cfg(any(test, feature = "test-support"))]
        if let (Ok(true), Some(probe)) = (&admitted, &probe) {
            probe.increment(&probe.activations);
        }
        match admitted {
            Ok(true) => Ok(Some(guard)),
            Ok(false) => {
                // Never Running, so no closer sent to it and no KVM_RUN ran.
                guard.finish(Ok(()))?;
                Ok(None)
            }
            Err(error) => {
                // Retain a cleanup error alongside the original failure.
                let _ = guard.finish(Ok(()));
                Err(error)
            }
        }
    }
}

impl Drop for Participant {
    fn drop(&mut self) {
        let sender = {
            let mut state = self.gate.state.lock().unwrap();
            let member = state.members.get_mut(&self.id).unwrap();
            if member.activity == Activity::Stopped {
                state.members.remove(&self.id);
            } else {
                // Never leave a reusable pthread ID available to a sender,
                // and never report incomplete cleanup as a stopped member.
                member.activity = Activity::Retiring;
                let origin = self.origin.clone();
                state.fail(
                    origin,
                    protocol_failure("participant retired before entry cleanup"),
                );
            }
            state.changed()
        };
        notify(sender);
    }
}

/// This guard cannot move between pthreads and must not cross an async suspension.
/// Its caller owns signal accounting and clock cleanup. A lost guard
/// leaves failed accounting; it cannot manufacture a successful fence.
pub struct Entry<'a> {
    participant: &'a mut Participant,
    run: u64,
    generation: MappingGeneration,
    acknowledged: bool,
    _same_thread: PhantomData<Rc<()>>,
}

impl Entry<'_> {
    /// The final open check and target publication occur under the registry
    /// lock.
    pub fn activate(&mut self) -> GateResult<bool> {
        let current = thread_serial();
        let host = match self.participant.host {
            Some((serial, host)) if serial == current => host,
            _ => {
                let host = HostThread::current();
                self.participant.host = Some((current, host));
                host
            }
        };
        let mut state = self.participant.gate.state.lock().unwrap();
        state.check()?;
        let member = state.members.get(&self.participant.id).unwrap();
        assert_eq!(member.run, self.run);
        assert_eq!(member.activity, Activity::Setup);
        assert_eq!(state.generation, self.generation);
        if state.admission != Admission::Open {
            return Ok(false);
        }
        let member = state.members.get_mut(&self.participant.id).unwrap();
        // This guard remains on the current thread until withdrawal and
        // signal cleanup, so the thread outlives the target it publishes.
        member.activity = Activity::Running(host);
        member.generation = Some(self.generation);
        Ok(true)
    }

    /// Must precede signal cleanup. A closer cannot send after this returns.
    /// Retirement stays counted through the caller's signal cleanup. Returns
    /// how many times a closer sent the reserved signal to this entry.
    pub(crate) fn withdraw(&mut self) -> usize {
        #[cfg(any(test, feature = "test-support"))]
        let mut state = {
            let hook = self
                .participant
                .prepare_probe
                .as_ref()
                .and_then(|probe| probe.withdraw_contended.lock().unwrap().take());
            if let Some(hook) = hook {
                match self.participant.gate.state.try_lock() {
                    Ok(state) => state,
                    Err(std::sync::TryLockError::WouldBlock) => {
                        // This observation runs without the gate mutex. The
                        // actual blocking acquisition below remains required.
                        hook();
                        self.participant.gate.state.lock().unwrap()
                    }
                    Err(std::sync::TryLockError::Poisoned(error)) => {
                        panic!("entry registry lock poisoned during withdrawal: {error}")
                    }
                }
            } else {
                self.participant.gate.state.lock().unwrap()
            }
        };
        #[cfg(not(any(test, feature = "test-support")))]
        let mut state = self.participant.gate.state.lock().unwrap();
        let member = state.members.get_mut(&self.participant.id).unwrap();
        assert_eq!(member.run, self.run);
        assert!(matches!(
            member.activity,
            Activity::Setup | Activity::Running(_)
        ));
        member.activity = Activity::Retiring;
        std::mem::take(&mut member.kicks)
    }

    /// Called only after clock cleanup, withdrawal and signal cleanup.
    pub(crate) fn acknowledge(mut self, cleanup: crate::Result<()>) -> GateResult<()> {
        let mut state = self.participant.gate.state.lock().unwrap();
        let member = state.members.get_mut(&self.participant.id).unwrap();
        assert_eq!(member.run, self.run);
        assert_eq!(member.activity, Activity::Retiring);
        member.activity = Activity::Stopped;
        self.participant.entry_outstanding = false;
        // Cloned only for a failure: an ordinary entry takes no reference
        // counts for its attribution.
        if let Err(error) = cleanup {
            state.fail(self.participant.origin.clone(), error);
        }
        self.acknowledged = true;
        let result = state.check();
        let sender = state.changed();
        drop(state);
        notify(sender);
        result
    }
}

impl Drop for Entry<'_> {
    fn drop(&mut self) {
        if self.acknowledged {
            return;
        }
        let sender = {
            let mut state = self.participant.gate.state.lock().unwrap();
            let member = state.members.get_mut(&self.participant.id).unwrap();
            assert_eq!(member.run, self.run);
            member.activity = Activity::Retiring;
            let origin = self.participant.origin.clone();
            state.fail(origin, protocol_failure("entry cleanup was abandoned"));
            state.changed()
        };
        notify(sender);
    }
}

/// Owns the same-thread signal accounting from setup through final
/// withdrawal. CountedVcpu must finish its clock interval before calling
/// finish.
pub struct RunEntry<'a> {
    entry: Option<Entry<'a>>,
    control: Option<signal::Control>,
}

impl RunEntry<'_> {
    /// Run this entry's vCPU once (`KVM_RUN`) and decode the exit it
    /// reports, as kvm-ioctls' `VcpuFd::run` does, taking the vCPU's
    /// `immediate_exit` byte back from the kick handler in between. The
    /// handler stores to that byte of the mapped `kvm_run` page while an entry
    /// is published, and decoding forms a `&mut kvm_run` over the whole page,
    /// which no other store may overlap. The handler runs on this thread, so
    /// once the byte is taken back it stores there no more: a kick delivered
    /// afterwards is still counted, as every delivery is, and finds the vCPU
    /// already outside the guest, which is all a kick asks. An entry runs
    /// `KVM_RUN` once, so nothing needs the byte after this.
    ///
    /// A hosted vCPU runs its guest here as well, and its byte is taken back
    /// the same way.
    pub fn run_vcpu<'f>(&mut self, vcpu: &'f mut Vcpu) -> crate::Result<kvm_ioctls::VcpuExit<'f>> {
        let fd = match vcpu {
            Vcpu::Kvm(fd) => fd,
            Vcpu::Hosted(vcpu) => {
                let exit = vcpu.run();
                if let Some(control) = self.control.as_mut() {
                    control.retract();
                }
                return exit;
            }
        };
        let raw = vcpu_run::kvm_run(fd);
        if let Some(control) = self.control.as_mut() {
            control.retract();
        }
        #[cfg(test)]
        vcpu_run::after_run_for_test();
        Ok(vcpu_run::decode_exit(fd.get_kvm_run(), raw)?)
    }

    pub fn finish(mut self, clock: crate::Result<()>) -> GateResult<()> {
        self.cleanup(clock)
    }

    fn cleanup(&mut self, clock: crate::Result<()>) -> GateResult<()> {
        let mut entry = self.entry.take().unwrap();
        #[cfg(any(test, feature = "test-support"))]
        let probe = entry.participant.prepare_probe.clone();
        #[cfg(any(test, feature = "test-support"))]
        let identity = CleanupIdentity {
            participant: entry.participant.id,
            run: entry.run,
        };
        #[cfg(any(test, feature = "test-support"))]
        if let Some(probe) = &probe {
            probe.cleanup_hook(CleanupPhase::BeforeWithdraw, identity);
        }
        let kicks = entry.withdraw();
        #[cfg(any(test, feature = "test-support"))]
        if let Some(probe) = &probe {
            probe.cleanup_hook(CleanupPhase::AfterWithdraw, identity);
        }
        let signal = self.control.take().unwrap().finish(kicks);
        #[cfg(any(test, feature = "test-support"))]
        if let (true, Some(probe)) = (kicks != 0, &probe) {
            probe.increment(&probe.kicked_cleanups);
        }
        let signal = signal.map(drop);
        let cleanup = match (clock, signal) {
            (Ok(()), result) | (result, Ok(())) => result,
            (Err(primary), Err(cleanup)) => Err(primary.with_cleanup(vec![cleanup])),
        };
        #[cfg(any(test, feature = "test-support"))]
        if let Some(probe) = &probe {
            probe.cleanup_hook(CleanupPhase::BeforeAcknowledge, identity);
        }
        entry.acknowledge(cleanup)
    }
}

impl Drop for RunEntry<'_> {
    fn drop(&mut self) {
        if self.entry.is_some() {
            let _ = self.cleanup(Err(protocol_failure(
                "guest entry unwound or was abandoned",
            )));
        }
    }
}

pub struct CopyAccess {
    /// Present until [`Self::retire_deferred_with`] moves it into the
    /// [`CopyRetirement`] it returns, which keeps the gate alive until its
    /// notification is delivered, as a clone did, without counting a second
    /// reference.
    gate: Option<Arc<EntryGate>>,
    origin: EntryOrigin,
    /// Admitted with [`EntryGate::try_copy_lazy`] or
    /// [`EntryGate::copy_blocking_lazy`]: `origin` is empty, and the issuer
    /// supplies the real one to [`Self::retire_deferred_with`] and
    /// [`EntryGate::retain_operand_with`].
    lazy: bool,
    generation: MappingGeneration,
    retired: bool,
}

/// A copy's issuing context, either owned by the copy or rebuilt by its
/// issuer only when a failure must be attributed.
enum Origin<F> {
    Stored(EntryOrigin),
    Lazy(F),
}

impl<F: FnOnce() -> EntryOrigin> Origin<F> {
    fn get(self) -> EntryOrigin {
        match self {
            Self::Stored(origin) => origin,
            Self::Lazy(origin) => origin(),
        }
    }
}

impl CopyAccess {
    /// The mapping generation this copy was admitted against. It cannot
    /// change while the copy is held.
    pub(crate) fn generation(&self) -> MappingGeneration {
        self.generation
    }

    /// Retire the actual access now, while deferring every notification and
    /// the issuing context's destruction until the caller releases its locks.
    /// The returned token owns no memory or allocation transaction.
    #[cfg(test)]
    pub(crate) fn retire_deferred(self) -> CopyRetirement {
        assert!(!self.lazy, "a lazily admitted copy must supply its origin");
        self.retire_deferred_with(|| unreachable!("a stored origin is used"))
    }

    /// As `retire_deferred`, with `origin` attributing an unwinding
    /// retirement of a lazily admitted copy.
    pub(crate) fn retire_deferred_with(
        mut self,
        origin: impl FnOnce() -> EntryOrigin,
    ) -> CopyRetirement {
        let mut change = self.retire(origin);
        // A parked copy or closer only rechecks the gate under its registry
        // lock, so waking it now runs no waker and takes none of the caller's
        // locks. Without this, a close waiting for copies to drain, made by
        // a publication that holds the allocation transaction under which
        // this delivery is deferred, would wait out its bound.
        if let Some(copies) = change.copies.take() {
            copies.notify_all();
        }
        CopyRetirement {
            change: Some(change),
            origin: Some(std::mem::take(&mut self.origin)),
            lazy: self.lazy,
            // Retired, so this copy's own drop does nothing more with it.
            _gate: self.gate.take().expect("an unretired copy keeps its gate"),
        }
    }

    fn retire(&mut self, origin: impl FnOnce() -> EntryOrigin) -> ChangeSignal {
        assert!(!self.retired, "copy retired twice");
        {
            let mut state = self
                .gate
                .as_ref()
                .expect("an unretired copy keeps its gate")
                .state
                .lock()
                .unwrap();
            if std::thread::panicking() {
                let origin = if self.lazy {
                    origin()
                } else {
                    self.origin.clone()
                };
                state.fail(origin, protocol_failure("host copy unwound"));
            }
            state.copies = state.copies.checked_sub(1).expect("copy retired twice");
            self.retired = true;
            state.changed()
        }
    }
}

impl Drop for CopyAccess {
    fn drop(&mut self) {
        if !self.retired {
            // A lazily admitted copy is owned by an issuer that retires it
            // with its origin; this fallback has only the empty one.
            debug_assert!(
                !self.lazy || std::thread::panicking(),
                "a lazily admitted copy was dropped without its issuer's retirement"
            );
            notify(self.retire(EntryOrigin::default));
        }
    }
}

/// Linear notification ownership after a copy's count has already retired.
/// Dropping an unqueued token remains safe and notifies as a fallback; a caller
/// holding memory locks must retain the token until after releasing them.
pub(crate) struct CopyRetirement {
    change: Option<ChangeSignal>,
    origin: Option<EntryOrigin>,
    /// Retired from a lazily admitted copy, so `origin` is empty until
    /// [`Self::keep_issuer`] supplies it.
    lazy: bool,
    _gate: Arc<EntryGate>,
}

impl std::fmt::Debug for CopyRetirement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CopyRetirement")
            .field("notification_pending", &self.change.is_some())
            .finish_non_exhaustive()
    }
}

impl CopyRetirement {
    /// A retirement queued beyond its issuer's borrow must keep the issuing
    /// context alive until it is delivered, as an eagerly admitted copy's
    /// stored origin does: destroying a last FailureContext can wake its
    /// subscriber synchronously, which must not happen while the queue's
    /// owner still holds its locks. A lazily admitted copy stored nothing,
    /// so its issuer supplies the origin here; an eager copy already has it.
    pub(crate) fn keep_issuer(&mut self, origin: impl FnOnce() -> EntryOrigin) {
        if std::mem::take(&mut self.lazy) {
            self.origin = Some(origin());
        }
    }

    pub(crate) fn notify(mut self) {
        self.notify_pending();
    }

    fn notify_pending(&mut self) {
        if let Some(change) = self.change.take() {
            notify(change);
            // As with ordinary CopyAccess::drop, release the copy's own
            // issuing context after its retirement notification, not under
            // the gate mutex or while its caller still owns memory locks.
            drop(self.origin.take());
        }
    }
}

impl Drop for CopyRetirement {
    fn drop(&mut self) {
        self.notify_pending();
    }
}

pub(crate) struct RetainedOperand {
    gate: Arc<EntryGate>,
    origin: EntryOrigin,
    /// The generation it was retained against. A publication outside its
    /// range may advance the gate's generation before it retires; none can
    /// change the mapping of its range (`Closed::publish`).
    generation: MappingGeneration,
    id: u64,
    range: Range<usize>,
}

impl std::fmt::Debug for RetainedOperand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RetainedOperand")
            .field("generation", &self.generation)
            .field("range", &self.range)
            .finish_non_exhaustive()
    }
}

impl Drop for RetainedOperand {
    fn drop(&mut self) {
        let sender = {
            let mut state = self.gate.state.lock().unwrap();
            if std::thread::panicking() {
                state.fail(
                    self.origin.clone(),
                    protocol_failure("retained host operand unwound"),
                );
            }
            assert!(state.generation.0 >= self.generation.0);
            let range = state
                .retained_operands
                .remove(&self.id)
                .expect("retained host operand retired twice");
            assert_eq!(range, self.range);
            state.changed()
        };
        notify(sender);
    }
}

pub struct Closing {
    gate: Arc<EntryGate>,
    id: u64,
    complete: bool,
}

impl Closing {
    pub async fn finish(mut self) -> GateResult<Closed> {
        loop {
            let changed = {
                let mut state = self.gate.state.lock().unwrap();
                state.check()?;
                assert_eq!(state.admission, Admission::Closing(self.id));
                if state.stopped() {
                    state.admission = Admission::Closed(self.id);
                    self.complete = true;
                    return Ok(Closed {
                        gate: self.gate.clone(),
                        id: self.id,
                        published: false,
                    });
                }
                state.subscribe()
            };
            let _ = changed.await;
        }
    }

    /// As [`Self::finish`], waiting on this thread for at most `timeout`.
    /// A mapping publication closes from inside a guest's call, holding its
    /// memory's allocation transaction, which no stopping member and no
    /// admitted copy needs, so it waits here rather than on an executor. A
    /// member stops on its own thread: an interrupted one leaves the guest at
    /// the reserved signal, one in setup or cleanup finishes it, and an
    /// admitted copy is short. If they have not all stopped by the deadline,
    /// the close is abandoned: admission reopens, nothing is poisoned, and
    /// None is returned, so that a member that cannot stop costs the caller a
    /// failure it reports as the backend's own defect (a publication ends
    /// with the typed backend failure `Error::SharedFileCapability` and the
    /// reason `PUBLICATION_STOP_FAILURE`, never a refusal by name) rather
    /// than a hang.
    pub(crate) fn finish_blocking(mut self, timeout: Duration) -> GateResult<Option<Closed>> {
        let deadline = Instant::now() + timeout;
        let mut state = self.gate.state.lock().unwrap();
        loop {
            state.check()?;
            assert_eq!(state.admission, Admission::Closing(self.id));
            if state.stopped() {
                state.admission = Admission::Closed(self.id);
                self.complete = true;
                return Ok(Some(Closed {
                    gate: self.gate.clone(),
                    id: self.id,
                    published: false,
                }));
            }
            let now = Instant::now();
            if now >= deadline {
                state.admission = Admission::Open;
                self.complete = true;
                let sender = state.changed();
                drop(state);
                notify(sender);
                return Ok(None);
            }
            let changed = state.copy_changed.clone();
            state.blocked_closers += 1;
            state = changed.wait_timeout(state, deadline - now).unwrap().0;
            state.blocked_closers -= 1;
        }
    }
}

impl Drop for Closing {
    fn drop(&mut self) {
        if !self.complete {
            self.gate
                .poison(None, protocol_failure("unfinished close was abandoned"));
        }
    }
}

/// Exclusive stopped-address-space token. Dropping it reopens admission. A
/// mapping change is authorized only through [`Closed::publish`], which binds
/// the external change and the next admitted generation.
pub struct Closed {
    gate: Arc<EntryGate>,
    pub id: u64,
    published: bool,
}

impl Closed {
    pub(crate) fn belongs_to(&self, gate: &Arc<EntryGate>) -> bool {
        Arc::ptr_eq(&self.gate, gate)
    }

    /// The first live retained operand whose arena byte range overlaps
    /// `range`. While this token exists no copy is admitted, and retaining an
    /// operand requires one, so none is added: an answer can only change
    /// from an overlap to none, as operands retire.
    #[cfg(test)]
    pub(crate) fn overlapping_operand(&self, range: &Range<usize>) -> Option<Range<usize>> {
        self.gate.state.lock().unwrap().overlapping_operand(range)
    }

    /// Wait on this thread, for at most `timeout`, until no live retained
    /// operand overlaps `range`; whether none does. An operand retires when
    /// its host operation returns. One that waits for another guest thread,
    /// such as a host futex wait, may not retire before the deadline; the
    /// caller then refuses rather than wait for it, so no wakeup it needs can
    /// be held up behind this close.
    pub(crate) fn wait_for_operands_outside(
        &self,
        range: &Range<usize>,
        timeout: Duration,
    ) -> GateResult<bool> {
        let deadline = Instant::now() + timeout;
        let mut state = self.gate.state.lock().unwrap();
        loop {
            state.check()?;
            assert_eq!(state.admission, Admission::Closed(self.id));
            if state.overlapping_operand(range).is_none() {
                return Ok(true);
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(false);
            }
            let changed = state.copy_changed.clone();
            state.blocked_closers += 1;
            state = changed.wait_timeout(state, deadline - now).unwrap().0;
            state.blocked_closers -= 1;
        }
    }

    /// Publish exactly one prepared mapping image, replacing the arena byte
    /// range `replaced`, while every participant is stopped and short copies
    /// are drained. The operation runs without the registry mutex; admission
    /// remains closed through this token. A live retained operand overlapping
    /// `replaced`, which the caller must have refused first, and any error or
    /// unwind poison the gate, so a partially changed external mapping can
    /// never be followed by guest re-entry.
    /// Success requires the memory owner's opaque installed-view receipt. Its
    /// private constructor binds generation advancement to retained backing and
    /// pointer-provenance metadata instead of trusting an arbitrary callback.
    pub fn publish(
        &mut self,
        origin: impl Into<EntryOrigin>,
        expected: MappingGeneration,
        replaced: Range<usize>,
        operation: impl FnOnce(MappingGeneration) -> crate::Result<crate::memory::InstalledMapping>,
    ) -> GateResult<MappingGeneration> {
        let origin = origin.into();
        let next = {
            let mut state = self.gate.state.lock().unwrap();
            state.check()?;
            assert_eq!(state.admission, Admission::Closed(self.id));
            if state.generation != expected {
                let failure = state.fail(
                    origin.clone(),
                    protocol_failure("staged mapping generation changed before publication"),
                );
                let sender = state.changed();
                drop(state);
                drop(operation);
                notify(sender);
                return Err(failure);
            }
            if self.published {
                let failure = state.fail(
                    origin.clone(),
                    protocol_failure("mapping generation published twice"),
                );
                let sender = state.changed();
                drop(state);
                drop(operation);
                notify(sender);
                return Err(failure);
            }
            if state.overlapping_operand(&replaced).is_some() {
                let failure = state.fail(
                    origin.clone(),
                    protocol_failure("mapping publication overlaps a retained host operand"),
                );
                let sender = state.changed();
                drop(state);
                drop(operation);
                notify(sender);
                return Err(failure);
            }
            let Some(next) = state.generation.next() else {
                let failure = state.fail(
                    origin.clone(),
                    protocol_failure("mapping generation exhausted"),
                );
                let sender = state.changed();
                drop(state);
                drop(operation);
                notify(sender);
                return Err(failure);
            };
            next
        };

        let result = catch_unwind(AssertUnwindSafe(|| operation(next)));
        let installed = match result {
            Ok(Ok(installed)) => installed,
            Ok(Err(error)) => return Err(self.gate.poison(origin, error)),
            Err(payload) => {
                self.gate
                    .poison(origin, protocol_failure("mapping publication unwound"));
                resume_unwind(payload);
            }
        };
        if installed.generation() != next {
            return Err(self.gate.poison(
                origin,
                protocol_failure("installed mapping receipt has the wrong generation"),
            ));
        }
        let sender = {
            let mut state = self.gate.state.lock().unwrap();
            state.check()?;
            assert_eq!(state.admission, Admission::Closed(self.id));
            assert_eq!(state.generation.next(), Some(next));
            state.generation = next;
            self.published = true;
            // Admission stays closed until this token drops: subscribers
            // learn of the new generation when it reopens.
            state.changed_without_subscribers()
        };
        notify(sender);
        Ok(next)
    }
}

impl Drop for Closed {
    fn drop(&mut self) {
        let sender = {
            let mut state = self.gate.state.lock().unwrap();
            assert_eq!(state.admission, Admission::Closed(self.id));
            if std::thread::panicking() {
                state.fail(None, protocol_failure("closed operation unwound"));
            }
            state.admission = Admission::Open;
            state.changed()
        };
        notify(sender);
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods, reason = "tests may make threads freely")]
mod tests {
    use std::future::Future;
    use std::pin::pin;
    use std::task::Context;
    use std::task::Poll;

    use futures::executor::block_on;
    use futures::task::noop_waker;

    use super::*;

    fn poll<F: Future>(future: std::pin::Pin<&mut F>) -> Poll<F::Output> {
        future.poll(&mut Context::from_waker(&noop_waker()))
    }

    fn assert_quiescent_refusal_is_quiet(gate: &Arc<EntryGate>) {
        let before = gate.test_state();
        let bookkeeping = {
            let state = gate.state.lock().unwrap();
            (state.next_close, state.next_member, state.next_operand)
        };
        let changed = gate.subscribe();
        assert!(gate.try_close_quiescent_single().unwrap().is_none());
        assert_eq!(gate.test_state(), before);
        let state = gate.state.lock().unwrap();
        assert_eq!(
            (state.next_close, state.next_member, state.next_operand),
            bookkeeping
        );
        assert!(state.failure.is_none());
        drop(state);
        assert!(changed.now_or_never().is_none(), "quiet refusal notified");
    }

    #[test]
    fn quiescent_single_refuses_missing_or_multiple_members_without_effects() {
        let gate = EntryGate::new();
        assert_quiescent_refusal_is_quiet(&gate);
        let _first = gate.register().unwrap();
        let second = gate.register().unwrap();
        assert_quiescent_refusal_is_quiet(&gate);
        drop(second);
        let closed = gate.try_close_quiescent_single().unwrap().unwrap();
        assert!(gate.test_state().closed);
        drop(closed);
        assert!(gate.test_state().open);
    }

    #[test]
    fn quiescent_single_refuses_setup_running_and_retiring_without_interrupt() {
        let gate = EntryGate::new();
        let mut participant = gate.register().unwrap();
        let mut entry = participant.try_enter().unwrap().unwrap();
        assert_quiescent_refusal_is_quiet(&gate);
        // This only records this thread's identity. The quiescent operation
        // must never send its reserved signal to the unmasked test thread.
        assert!(entry.activate().unwrap());
        assert_quiescent_refusal_is_quiet(&gate);
        entry.withdraw();
        assert_quiescent_refusal_is_quiet(&gate);
        entry.acknowledge(Ok(())).unwrap();
        drop(gate.try_close_quiescent_single().unwrap().unwrap());
    }

    #[test]
    fn quiescent_single_refuses_copies_retained_operands_and_other_closes() {
        let gate = EntryGate::new();
        let _participant = gate.register().unwrap();
        let copy = gate.try_copy(None).unwrap().unwrap();
        assert_quiescent_refusal_is_quiet(&gate);
        let retained = gate.retain_operand(&copy, 0..8).unwrap();
        drop(copy);
        assert_quiescent_refusal_is_quiet(&gate);
        drop(retained);

        let closing = gate.try_close().unwrap().unwrap();
        assert_quiescent_refusal_is_quiet(&gate);
        let closed = block_on(closing.finish()).unwrap();
        assert_quiescent_refusal_is_quiet(&gate);
        drop(closed);
        drop(gate.try_close_quiescent_single().unwrap().unwrap());
    }

    #[test]
    fn quiescent_single_exhaustion_is_quiet_and_prior_failure_identity_survives() {
        for close_exhausted in [false, true] {
            let gate = EntryGate::new();
            let _participant = gate.register().unwrap();
            {
                let mut state = gate.state.lock().unwrap();
                if close_exhausted {
                    state.next_close = u64::MAX;
                } else {
                    state.generation = MappingGeneration(u64::MAX);
                }
            }
            assert_quiescent_refusal_is_quiet(&gate);
        }

        let gate = EntryGate::new();
        let _participant = gate.register().unwrap();
        let expected = gate.poison(None, protocol_failure("prior quiescent admission failure"));
        let before = gate.test_state();
        let changed = gate.subscribe();
        let Err(actual) = gate.try_close_quiescent_single() else {
            panic!("poisoned gate admitted quiescent publication");
        };
        assert!(Arc::ptr_eq(&expected, &actual));
        assert_eq!(actual.causes().len(), 1);
        assert_eq!(gate.test_state(), before);
        assert!(changed.now_or_never().is_none());
    }

    /// A published image restricts no later registration: a second vCPU
    /// registers, enters against the published generation, and a later
    /// publication closes around both.
    #[test]
    fn quiescent_publication_leaves_registration_open() {
        let gate = EntryGate::new();
        let _participant = gate.register().unwrap();
        let mut closed = gate.try_close_quiescent_single().unwrap().unwrap();
        let first = closed
            .publish(None, MappingGeneration::INITIAL, 0..4096, |next| {
                Ok(crate::memory::InstalledMapping::gate_control(next))
            })
            .unwrap();
        drop(closed);
        let mut second = gate.register().unwrap();
        assert_eq!(gate.test_state().members.len(), 2);
        let mut entry = second.try_enter().unwrap().unwrap();
        assert_eq!(entry.generation, first);
        entry.withdraw();
        entry.acknowledge(Ok(())).unwrap();
        assert!(gate.try_close_quiescent_single().unwrap().is_none());
        let mut closed = gate
            .close_blocking(Duration::from_secs(10))
            .unwrap()
            .unwrap();
        let next = closed
            .publish(None, first, 0..4096, |next| {
                Ok(crate::memory::InstalledMapping::gate_control(next))
            })
            .unwrap();
        drop(closed);
        assert_eq!(gate.generation().unwrap(), next);
        assert!(gate.pending_failure().is_none());
    }

    /// A participant registered while an unattached publication's close is
    /// held enters only after it reopens, against the published generation;
    /// so do participants registered later.
    #[test]
    fn quiescent_unattached_publication_admits_participants_after_it_reopens() {
        let gate = EntryGate::new();
        let mut closed = gate.try_close_quiescent_unattached().unwrap().unwrap();
        assert!(gate.test_state().members.is_empty());
        let mut early = gate.register().unwrap();
        assert!(early.try_enter().unwrap().is_none());
        closed
            .publish(None, MappingGeneration::INITIAL, 0..4096, |next| {
                Ok(crate::memory::InstalledMapping::gate_control(next))
            })
            .unwrap();
        drop(closed);
        let mut late = gate.register().unwrap();
        assert_eq!(gate.test_state().members.len(), 2);
        for participant in [&mut early, &mut late] {
            let mut entry = participant.try_enter().unwrap().unwrap();
            assert_eq!(entry.generation, MappingGeneration(1));
            entry.withdraw();
            entry.acknowledge(Ok(())).unwrap();
        }
        assert!(gate.pending_failure().is_none());
    }

    #[test]
    fn quiescent_unattached_requires_empty_quiet_arena_and_closed_registration_waits() {
        let gate = EntryGate::new();
        let first = gate.register().unwrap();
        let before = gate.test_state();
        let changed = gate.subscribe();
        assert!(gate.try_close_quiescent_unattached().unwrap().is_none());
        assert_eq!(gate.test_state(), before);
        assert!(changed.now_or_never().is_none());
        drop(first);

        let copy = gate.try_copy(None).unwrap().unwrap();
        let before = gate.test_state();
        let changed = gate.subscribe();
        assert!(gate.try_close_quiescent_unattached().unwrap().is_none());
        assert_eq!(gate.test_state(), before);
        assert!(changed.now_or_never().is_none());
        let retained = gate.retain_operand(&copy, 0..8).unwrap();
        drop(copy);
        let before = gate.test_state();
        let changed = gate.subscribe();
        assert!(gate.try_close_quiescent_unattached().unwrap().is_none());
        assert_eq!(gate.test_state(), before);
        assert!(changed.now_or_never().is_none());
        drop(retained);

        let closed = gate.try_close_quiescent_unattached().unwrap().unwrap();
        let mut participant = gate.register().unwrap();
        assert_eq!(gate.test_state().members.len(), 1);
        assert!(participant.try_enter().unwrap().is_none());
        drop(closed);
        let mut entry = participant.try_enter().unwrap().unwrap();
        entry.withdraw();
        entry.acknowledge(Ok(())).unwrap();
        assert!(gate.pending_failure().is_none());
    }

    #[test]
    fn quiescent_single_failed_publication_is_terminal() {
        let gate = EntryGate::new();
        let _participant = gate.register().unwrap();
        let mut closed = gate.try_close_quiescent_single().unwrap().unwrap();
        let failure = closed
            .publish(None, MappingGeneration::INITIAL, 0..4096, |_| {
                Err(protocol_failure("shared-file replacement failed"))
            })
            .unwrap_err();
        drop(closed);
        assert_eq!(gate.test_state().generation, MappingGeneration::INITIAL);
        let Err(refused) = gate.try_close_quiescent_single() else {
            panic!("failed shared-file publication admitted another close");
        };
        assert!(Arc::ptr_eq(&failure, &refused));
        assert!(gate.try_copy(None).is_err());
    }

    /// A registration racing a quiescent close either lands first, and the
    /// close refuses (two members), or lands while the close is held, as a
    /// stopped member that enters only after it reopens. Neither fails.
    #[test]
    fn quiescent_single_registration_race_enters_only_after_reopening() {
        let gate = EntryGate::new();
        let _first = gate.register().unwrap();
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let registering_gate = gate.clone();
        let registering_barrier = barrier.clone();
        let registering = std::thread::spawn(move || {
            registering_barrier.wait();
            registering_gate.register()
        });
        barrier.wait();
        let closed = gate.try_close_quiescent_single().unwrap();
        let mut second = registering.join().unwrap().unwrap();
        assert_eq!(gate.test_state().members.len(), 2);
        if let Some(closed) = closed {
            assert!(second.try_enter().unwrap().is_none());
            drop(closed);
        }
        let mut entry = second.try_enter().unwrap().unwrap();
        entry.withdraw();
        entry.acknowledge(Ok(())).unwrap();
        assert!(gate.pending_failure().is_none());
    }

    /// The general close publishes with several stopped members, each of
    /// which then enters against the new generation; `is_sole_member` names
    /// a gate with one member only.
    #[test]
    fn blocking_close_publishes_with_several_stopped_members() {
        let gate = EntryGate::new();
        let mut members: Vec<_> = (0..3).map(|_| gate.register().unwrap()).collect();
        assert!(members.iter().all(|member| !member.is_sole_member()));
        let mut closed = gate
            .close_blocking(Duration::from_secs(10))
            .unwrap()
            .unwrap();
        assert!(gate.test_state().closed);
        let next = closed
            .publish(None, MappingGeneration::INITIAL, 0..4096, |next| {
                Ok(crate::memory::InstalledMapping::gate_control(next))
            })
            .unwrap();
        drop(closed);
        for member in &mut members {
            let mut entry = member.try_enter().unwrap().unwrap();
            assert_eq!(entry.generation, next);
            entry.withdraw();
            entry.acknowledge(Ok(())).unwrap();
        }
        members.truncate(1);
        assert!(members[0].is_sole_member());
        assert!(gate.pending_failure().is_none());
    }

    /// A running member is interrupted once through the close's send hook,
    /// and the blocking close completes only after that member's entry
    /// withdraws and acknowledges, on its own thread.
    #[test]
    fn blocking_close_waits_for_an_interrupted_running_member() {
        let gate = EntryGate::new();
        let (running_sender, running) = std::sync::mpsc::channel();
        let (kick_sender, kick) = std::sync::mpsc::channel::<()>();
        let member_gate = gate.clone();
        let member = std::thread::spawn(move || {
            let mut participant = member_gate.register().unwrap();
            let mut entry = participant.try_enter().unwrap().unwrap();
            assert!(entry.activate().unwrap());
            running_sender.send(()).unwrap();
            kick.recv().unwrap();
            assert_eq!(entry.withdraw(), 1);
            entry.acknowledge(Ok(())).unwrap();
        });
        running.recv().unwrap();
        let mut sent = 0;
        let closing = gate
            .try_close_with(|_| {
                sent += 1;
                kick_sender.send(()).unwrap();
                Ok(())
            })
            .unwrap()
            .unwrap();
        assert_eq!(sent, 1);
        let closed = closing
            .finish_blocking(Duration::from_secs(10))
            .unwrap()
            .unwrap();
        assert!(
            gate.test_state()
                .members
                .iter()
                .all(|member| member.stopped)
        );
        drop(closed);
        member.join().unwrap();
        assert!(gate.pending_failure().is_none());
    }

    /// A copy whose retirement's delivery is deferred, as it is while another
    /// thread holds its memory's allocation transaction, still wakes a
    /// blocking close parked on it at once, well before the close's bound.
    #[test]
    fn deferred_copy_retirement_wakes_a_blocking_close_at_once() {
        let gate = EntryGate::new();
        let copy = gate.try_copy(None).unwrap().unwrap();
        let closer_gate = gate.clone();
        let (sender, receiver) = std::sync::mpsc::channel();
        let closer = std::thread::spawn(move || {
            let closed = closer_gate.close_blocking(Duration::from_secs(60)).unwrap();
            sender.send(closed.is_closed()).unwrap();
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        while gate.state.lock().unwrap().blocked_closers == 0 {
            assert!(Instant::now() < deadline, "the close never parked");
            std::thread::yield_now();
        }
        let retirement = copy.retire_deferred();
        assert_eq!(receiver.recv_timeout(Duration::from_secs(10)), Ok(true));
        drop(retirement);
        closer.join().unwrap();
        assert!(gate.test_state().open);
        assert!(gate.pending_failure().is_none());
    }

    /// A member that does not stop by the deadline makes the blocking close
    /// abandon itself: admission reopens, nothing is poisoned, and the
    /// member then enters as before.
    #[test]
    fn blocking_close_abandons_at_its_deadline_without_poisoning() {
        let gate = EntryGate::new();
        let mut participant = gate.register().unwrap();
        let mut entry = participant.try_enter().unwrap().unwrap();
        assert!(matches!(
            gate.close_blocking(Duration::from_millis(50)).unwrap(),
            BlockingClose::TimedOut
        ));
        assert!(gate.test_state().open);
        assert!(gate.pending_failure().is_none());
        assert!(entry.activate().unwrap());
        entry.withdraw();
        entry.acknowledge(Ok(())).unwrap();
        assert!(gate.pending_failure().is_none());
    }

    /// A publication refuses only a retained operand whose range overlaps
    /// the range it replaces: one ending where the replaced range starts, one
    /// starting where it ends, and an empty one do not overlap it. Waiting
    /// for an overlapping operand ends when it retires, or at the deadline
    /// without poisoning; publishing over it anyway poisons the gate.
    #[test]
    fn publication_refuses_only_overlapping_retained_operands() {
        let gate = EntryGate::new();
        let copy = gate.try_copy(None).unwrap().unwrap();
        let operands: Vec<_> = [4096..4100, 8188..8192, 12288..12288]
            .into_iter()
            .map(|range| gate.retain_operand(&copy, range).unwrap())
            .collect();
        drop(copy);
        // Another thread's operand, which it retires once told to.
        let (ready_sender, ready) = std::sync::mpsc::channel();
        let (go_sender, go) = std::sync::mpsc::channel::<()>();
        let retiring_gate = gate.clone();
        let retiring = std::thread::spawn(move || {
            let copy = retiring_gate.try_copy(None).unwrap().unwrap();
            let operand = retiring_gate.retain_operand(&copy, 0..4).unwrap();
            drop(copy);
            ready_sender.send(()).unwrap();
            go.recv().unwrap();
            std::thread::sleep(Duration::from_millis(20));
            drop(operand);
        });
        ready.recv().unwrap();
        assert_eq!(gate.test_state().retained_operands, 4);
        let mut closed = gate
            .close_blocking(Duration::from_secs(10))
            .unwrap()
            .unwrap();
        for range in [4..4096, 4100..8188, 8192..12288, 12288..16384] {
            assert_eq!(closed.overlapping_operand(&range), None, "{range:?}");
        }
        assert_eq!(closed.overlapping_operand(&(0..8192)), Some(4096..4100));
        assert_eq!(closed.overlapping_operand(&(3..4)), Some(0..4));
        assert_eq!(closed.overlapping_operand(&(8191..8192)), Some(8188..8192));
        assert!(
            !closed
                .wait_for_operands_outside(&(4096..8192), Duration::from_millis(20))
                .unwrap()
        );
        assert!(gate.pending_failure().is_none());

        // The other thread's operand retires while the close waits.
        go_sender.send(()).unwrap();
        assert!(
            closed
                .wait_for_operands_outside(&(0..4096), Duration::from_secs(10))
                .unwrap()
        );
        retiring.join().unwrap();
        assert_eq!(gate.test_state().retained_operands, 3);
        let next = closed
            .publish(None, MappingGeneration::INITIAL, 0..4096, |next| {
                Ok(crate::memory::InstalledMapping::gate_control(next))
            })
            .unwrap();
        assert_eq!(next, MappingGeneration(1));
        drop(closed);

        let mut closed = gate
            .close_blocking(Duration::from_secs(10))
            .unwrap()
            .unwrap();
        let called = std::cell::Cell::new(false);
        let failure = closed
            .publish(None, next, 8188..8192, |next| {
                called.set(true);
                Ok(crate::memory::InstalledMapping::gate_control(next))
            })
            .unwrap_err();
        assert!(!called.get());
        assert!(
            failure
                .primary
                .to_string()
                .contains("mapping publication overlaps a retained host operand")
        );
        drop(closed);
        drop(operands);
    }

    struct PublicationLockWake {
        gate: Arc<EntryGate>,
        allocation: Arc<Mutex<()>>,
        address: Arc<Mutex<()>>,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl std::task::Wake for PublicationLockWake {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            let _allocation = self.allocation.try_lock().expect("wake held allocation");
            let _address = self.address.try_lock().expect("wake held address state");
            let _state = self
                .gate
                .state
                .try_lock()
                .expect("wake held entry registry");
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[test]
    fn copy_retirement_decrements_now_and_notifies_once_after_external_unlock() {
        for explicit_notify in [false, true] {
            let gate = EntryGate::new();
            let copy = gate.try_copy(None).unwrap().unwrap();
            let observer = Arc::new(PublicationLockWake {
                gate: gate.clone(),
                allocation: Arc::new(Mutex::new(())),
                address: Arc::new(Mutex::new(())),
                calls: std::sync::atomic::AtomicUsize::new(0),
            });
            let waker = std::task::Waker::from(observer.clone());
            let mut changed = pin!(gate.subscribe());
            assert!(
                changed
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            let allocation = observer.allocation.lock().unwrap();
            let address = observer.address.lock().unwrap();
            let retirement = copy.retire_deferred();
            assert_eq!(gate.test_state().copies, 0);
            assert_eq!(observer.calls.load(std::sync::atomic::Ordering::SeqCst), 0);
            assert!(
                changed
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            drop((address, allocation));
            if explicit_notify {
                retirement.notify();
            } else {
                drop(retirement);
            }
            assert_eq!(
                gate.test_state().copies,
                0,
                "token decremented a retired copy again"
            );
            assert_eq!(observer.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
            // Shared::poll wakes its registered tasks when it observes Ready.
            // Use a non-counting waker only for this completion observation;
            // the Pending polls above still count the retirement's actual wake.
            assert!(
                changed
                    .as_mut()
                    .poll(&mut Context::from_waker(futures::task::noop_waker_ref()))
                    .is_ready()
            );
            assert_eq!(observer.calls.load(std::sync::atomic::Ordering::SeqCst), 1);

            let ordinary = gate.try_copy(None).unwrap().unwrap();
            let mut next = pin!(gate.subscribe());
            assert!(
                next.as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            drop(ordinary);
            assert_eq!(gate.test_state().copies, 0);
            assert_eq!(observer.calls.load(std::sync::atomic::Ordering::SeqCst), 2);
            assert!(
                next.as_mut()
                    .poll(&mut Context::from_waker(futures::task::noop_waker_ref()))
                    .is_ready()
            );
            assert_eq!(observer.calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        }
    }

    /// The failure subscription a parked callback waits on is not completed
    /// by the copies, entries and exits every sibling vCPU makes (each of which
    /// completes the ordinary change channel), only by a recorded failure.
    /// Before, `EntryDriverWatch` waited on the ordinary channel, so each guest
    /// syscall woke every parked sibling thread.
    #[test]
    fn failure_subscription_ignores_ordinary_changes_and_completes_on_failure() {
        let gate = EntryGate::new();
        let mut participant = gate.register().unwrap();
        let waker = noop_waker();
        let mut failed = pin!(gate.subscribe_failure());
        let mut changed = pin!(gate.subscribe());
        assert!(
            failed
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );

        drop(gate.try_copy(None).unwrap().unwrap());
        let mut entry = participant.try_enter().unwrap().unwrap();
        assert!(entry.activate().unwrap());
        entry.withdraw();
        entry.acknowledge(Ok(())).unwrap();
        assert!(
            changed
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_ready(),
            "the ordinary channel still reports every change"
        );
        assert!(
            failed
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending(),
            "an ordinary change completed the failure subscription"
        );

        gate.poison(None, protocol_failure("fail"));
        assert!(
            failed
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_ready()
        );
        // A subscription taken after the failure is already complete.
        assert!(
            pin!(gate.subscribe_failure())
                .poll(&mut Context::from_waker(&waker))
                .is_ready()
        );
    }

    #[test]
    fn copy_retirement_retains_then_releases_its_gate_without_leaking_a_copy() {
        let gate = EntryGate::new();
        let weak = Arc::downgrade(&gate);
        let copy = gate.try_copy(None).unwrap().unwrap();
        let retirement = copy.retire_deferred();
        assert_eq!(gate.test_state().copies, 0);
        drop(gate);
        assert!(
            weak.upgrade().is_some(),
            "retirement lost its gate lifetime"
        );
        retirement.notify();
        assert!(weak.upgrade().is_none(), "retirement leaked its gate");
    }

    #[test]
    fn copy_retirement_preserves_unwind_cause_before_deferred_notification() {
        struct DeferredCopy {
            copy: Option<CopyAccess>,
            queue: Arc<Mutex<Vec<CopyRetirement>>>,
        }
        impl Drop for DeferredCopy {
            fn drop(&mut self) {
                let retirement = self.copy.take().unwrap().retire_deferred();
                self.queue.lock().unwrap().push(retirement);
            }
        }
        let gate = EntryGate::new();
        let queue = Arc::new(Mutex::new(Vec::new()));
        let changed = gate.subscribe();
        let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
            let _copy = DeferredCopy {
                copy: Some(gate.try_copy(None).unwrap().unwrap()),
                queue: queue.clone(),
            };
            panic!("injected deferred copy unwind");
        }));
        assert!(result.is_err());
        assert_eq!(gate.test_state().copies, 0);
        let failure = gate.pending_failure().unwrap();
        assert!(failure.primary.to_string().contains("host copy unwound"));
        assert_eq!(failure.causes().len(), 1);
        assert!(changed.clone().now_or_never().is_none());
        let retirement = {
            let mut queue = queue.lock().unwrap();
            assert_eq!(queue.len(), 1);
            queue.pop().unwrap()
        };
        retirement.notify();
        assert!(changed.now_or_never().is_some());
        assert!(Arc::ptr_eq(&failure, &gate.pending_failure().unwrap()));
        assert_eq!(failure.causes().len(), 1);
    }

    #[test]
    fn publication_preoperation_failures_drop_owned_guards_before_notification() {
        for scenario in ["generation", "duplicate", "retained", "exhaustion", "prior"] {
            let gate = EntryGate::new();
            let retained = if scenario == "retained" {
                let copy = gate.try_copy(None).unwrap().unwrap();
                let retained = gate.retain_operand(&copy, 0..8).unwrap();
                drop(copy);
                Some(retained)
            } else {
                None
            };
            if scenario == "exhaustion" {
                gate.state.lock().unwrap().generation = MappingGeneration(u64::MAX);
            }
            let mut closed = block_on(gate.try_close().unwrap().unwrap().finish()).unwrap();
            if scenario == "duplicate" {
                closed
                    .publish(None, MappingGeneration::INITIAL, 0..4096, |next| {
                        Ok(crate::memory::InstalledMapping::gate_control(next))
                    })
                    .unwrap();
            }
            let expected = if scenario == "generation" {
                MappingGeneration(99)
            } else {
                gate.generation().unwrap()
            };
            let prior = (scenario == "prior")
                .then(|| gate.poison(None, protocol_failure("prior publication failure")));
            let observer = Arc::new(PublicationLockWake {
                gate: gate.clone(),
                allocation: Arc::new(Mutex::new(())),
                address: Arc::new(Mutex::new(())),
                calls: std::sync::atomic::AtomicUsize::new(0),
            });
            let waker = std::task::Waker::from(observer.clone());
            let mut changed = pin!(gate.subscribe());
            assert!(
                changed
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            let allocation = observer.allocation.lock().unwrap();
            let address = observer.address.lock().unwrap();
            let called = std::cell::Cell::new(false);
            let called_ref = &called;
            let failure = closed
                .publish(None, expected, 0..4096, move |next| {
                    called_ref.set(true);
                    drop((address, allocation));
                    Ok(crate::memory::InstalledMapping::gate_control(next))
                })
                .unwrap_err();
            assert!(!called.get(), "rejected operation ran for {scenario}");
            assert!(observer.allocation.try_lock().is_ok());
            assert!(observer.address.try_lock().is_ok());
            assert_eq!(
                observer.calls.load(std::sync::atomic::Ordering::SeqCst),
                usize::from(prior.is_none()),
                "unexpected wake count for {scenario}"
            );
            if let Some(prior) = prior {
                assert!(Arc::ptr_eq(&prior, &failure));
                assert_eq!(failure.causes().len(), 1);
                assert!(
                    changed
                        .as_mut()
                        .poll(&mut Context::from_waker(&waker))
                        .is_pending()
                );
            } else {
                assert!(
                    changed
                        .as_mut()
                        .poll(&mut Context::from_waker(&waker))
                        .is_ready()
                );
            }
            drop(retained);
            drop(closed);
        }
    }

    #[test]
    fn quiescent_publication_success_and_error_notify_after_owned_locks_drop() {
        for succeeds in [false, true] {
            let gate = EntryGate::new();
            let _participant = gate.register().unwrap();
            let mut closed = gate.try_close_quiescent_single().unwrap().unwrap();
            let observer = Arc::new(PublicationLockWake {
                gate: gate.clone(),
                allocation: Arc::new(Mutex::new(())),
                address: Arc::new(Mutex::new(())),
                calls: std::sync::atomic::AtomicUsize::new(0),
            });
            let waker = std::task::Waker::from(observer.clone());
            let mut changed = pin!(gate.subscribe());
            assert!(
                changed
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            let allocation = observer.allocation.lock().unwrap();
            let address = observer.address.lock().unwrap();
            let result = closed.publish(None, MappingGeneration::INITIAL, 0..4096, move |next| {
                drop((address, allocation));
                if succeeds {
                    Ok(crate::memory::InstalledMapping::gate_control(next))
                } else {
                    Err(protocol_failure("injected shared-file install failure"))
                }
            });
            assert_eq!(result.is_ok(), succeeds);
            assert_eq!(gate.pending_failure().is_none(), succeeds);
            if succeeds {
                // A success wakes no subscriber while admission is still
                // closed: the waker is caller code, and the token's holder
                // may still own locks a waker's read would need. Reopening
                // admission wakes it, after every owned lock dropped.
                assert_eq!(observer.calls.load(std::sync::atomic::Ordering::SeqCst), 0);
                assert!(
                    changed
                        .as_mut()
                        .poll(&mut Context::from_waker(&waker))
                        .is_pending()
                );
                drop(closed);
                assert_eq!(observer.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
            } else {
                // A failure is notified at once, after the operation's locks
                // dropped.
                assert_eq!(observer.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
                drop(closed);
            }
            assert!(
                changed
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_ready()
            );
        }
    }

    #[test]
    fn closed_registration_does_not_admit_an_entry_or_copy() {
        let gate = EntryGate::new();
        let closed = block_on(gate.try_close().unwrap().unwrap().finish()).unwrap();
        let mut participant = gate.register().unwrap();
        assert!(participant.try_enter().unwrap().is_none());
        assert!(gate.try_copy(None).unwrap().is_none());
        let changed = gate.subscribe();
        drop(closed);
        assert!(changed.now_or_never().is_some());
        let mut entry = participant.try_enter().unwrap().unwrap();
        entry.withdraw();
        entry.acknowledge(Ok(())).unwrap();
        drop(gate.try_copy(None).unwrap().unwrap());
    }

    #[test]
    fn successful_publication_advances_exactly_one_admission_generation() {
        let gate = EntryGate::new();
        let expected = gate.generation().unwrap();
        let mut closed = block_on(gate.try_close().unwrap().unwrap().finish()).unwrap();
        let generation = closed
            .publish(None, expected, 0..4096, |next| {
                assert_eq!(next.get(), expected.get() + 1);
                Ok(crate::memory::InstalledMapping::gate_control(next))
            })
            .unwrap();
        assert_eq!(generation.get(), 1);
        assert_eq!(gate.test_state().generation, generation);
        drop(closed);

        let copy = gate.try_copy(None).unwrap().unwrap();
        assert_eq!(copy.generation, generation);
        drop(copy);
    }

    /// The reuse check (`admit_operation_unchanged`) says yes only while the
    /// gate admits at the generation a copy saw. Closed, published-since and
    /// failed gates all refuse, a refusal changes no gate state, and a failure
    /// is reported as the same Arc admit_operation reports.
    #[test]
    fn unchanged_admission_admits_only_the_open_generation_a_copy_saw() {
        let gate = EntryGate::new();
        let copy = gate.try_copy(None).unwrap().unwrap();
        let seen = copy.generation();
        assert_eq!(seen, gate.generation().unwrap());
        // Held copies do not matter to the check; only admission does.
        assert!(gate.admit_operation_unchanged(seen).unwrap());
        drop(copy);
        assert!(gate.admit_operation_unchanged(seen).unwrap());

        // Closed (a closer may be changing the image): refused, quietly.
        let mut closed = block_on(gate.try_close().unwrap().unwrap().finish()).unwrap();
        let before = gate.test_state();
        let changed = gate.subscribe();
        assert!(!gate.admit_operation_unchanged(seen).unwrap());
        assert_eq!(gate.test_state(), before);
        assert!(changed.now_or_never().is_none(), "a refusal notified");

        // Published and reopened: the old generation is refused, the new
        // one admitted.
        let published = closed
            .publish(None, seen, 0..4096, |next| {
                Ok(crate::memory::InstalledMapping::gate_control(next))
            })
            .unwrap();
        drop(closed);
        assert_ne!(published, seen);
        assert!(!gate.admit_operation_unchanged(seen).unwrap());
        assert!(gate.admit_operation_unchanged(published).unwrap());
        let fresh = gate.try_copy(None).unwrap().unwrap();
        assert_eq!(fresh.generation(), published);
        drop(fresh);

        // Failed: refused with the gate's own failure, for any generation.
        let failure = gate.poison(None, protocol_failure("controlled reuse poison"));
        for generation in [seen, published] {
            let Err(actual) = gate.admit_operation_unchanged(generation) else {
                panic!("a failed gate admitted reuse");
            };
            assert!(Arc::ptr_eq(&actual, &failure));
        }
        let Err(expected) = gate.admit_operation() else {
            panic!("a failed gate admitted an operation");
        };
        assert!(Arc::ptr_eq(&expected, &failure));
    }

    #[test]
    fn failed_or_unwound_publication_never_reopens_an_usable_gate() {
        for unwinds in [false, true] {
            let gate = EntryGate::new();
            let expected = gate.generation().unwrap();
            let mut closed = block_on(gate.try_close().unwrap().unwrap().finish()).unwrap();
            let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| {
                closed.publish(None, expected, 0..4096, |next| {
                    if unwinds {
                        panic!("injected mapping publication unwind");
                    }
                    let _ = next;
                    Err(protocol_failure("injected mapping publication failure"))
                })
            }));
            if unwinds {
                assert!(outcome.is_err());
            } else {
                assert!(outcome.unwrap().is_err());
            }
            assert_eq!(gate.test_state().generation, expected);
            assert!(gate.pending_failure().is_some());
            drop(closed);
            assert!(gate.try_copy(None).is_err());
            assert!(gate.try_close().is_err());
        }
    }

    #[test]
    fn stale_publication_generation_refuses_before_running_the_operation() {
        let gate = EntryGate::new();
        let stale = gate.generation().unwrap();
        let mut closed = block_on(gate.try_close().unwrap().unwrap().finish()).unwrap();
        closed
            .publish(None, stale, 0..4096, |next| {
                Ok(crate::memory::InstalledMapping::gate_control(next))
            })
            .unwrap();
        drop(closed);

        let mut closed = block_on(gate.try_close().unwrap().unwrap().finish()).unwrap();
        let called = std::cell::Cell::new(false);
        let result = closed.publish(None, stale, 0..4096, |next| {
            called.set(true);
            Ok(crate::memory::InstalledMapping::gate_control(next))
        });
        assert!(result.is_err());
        assert!(!called.get());
        assert_eq!(gate.test_state().generation.get(), 1);
        drop(closed);
        assert!(gate.try_copy(None).is_err());
    }

    #[test]
    fn blocking_copies_wake_on_reopen_and_retained_poison() {
        for poisoned in [false, true] {
            let gate = EntryGate::new();
            let closed = block_on(gate.try_close().unwrap().unwrap().finish()).unwrap();
            let waiting_gate = gate.clone();
            let (sender, receiver) = std::sync::mpsc::channel();
            let worker = std::thread::spawn(move || {
                sender
                    .send(waiting_gate.copy_blocking(None).map(drop))
                    .unwrap();
            });
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            // Taking this same mutex after the counter changes proves the
            // production Condvar::wait released it, not merely that the worker
            // started or was about to call copy_blocking.
            loop {
                if gate.state.lock().unwrap().copy_waits != 0 {
                    break;
                }
                assert!(std::time::Instant::now() < deadline, "copy never waited");
                std::thread::yield_now();
            }
            // The parked copy is registered, so the waking change carries the
            // condition variable.
            assert_eq!(gate.state.lock().unwrap().blocked_copiers, 1);
            assert!(matches!(
                receiver.try_recv(),
                Err(std::sync::mpsc::TryRecvError::Empty)
            ));
            if poisoned {
                let expected = gate.poison(None, protocol_failure("copy wait control"));
                let actual = receiver
                    .recv_timeout(std::time::Duration::from_secs(2))
                    .unwrap()
                    .unwrap_err();
                assert!(Arc::ptr_eq(&actual, &expected));
                // Poison wakes the waiter while admission is still closed.
                drop(closed);
            } else {
                drop(closed);
                receiver
                    .recv_timeout(std::time::Duration::from_secs(2))
                    .unwrap()
                    .unwrap();
            }
            worker.join().unwrap();
            assert_eq!(gate.state.lock().unwrap().copies, 0);
            assert_eq!(gate.state.lock().unwrap().blocked_copiers, 0);
        }
    }

    #[test]
    fn an_unwatched_change_allocates_and_wakes_nothing() {
        let gate = EntryGate::new();
        // No subscriber and no parked copy: a copy's retirement, the most
        // frequent change, neither replaces the change future nor wakes the
        // copy condition variable.
        drop(gate.try_copy(None).unwrap().unwrap());
        let signal = gate.state.lock().unwrap().changed();
        assert!(signal.sender.is_none());
        assert!(signal.copies.is_none());
        notify(signal);
        // A subscription arms exactly the next change.
        let changed = gate.subscribe();
        assert!(gate.state.lock().unwrap().change.taken());
        let signal = gate.state.lock().unwrap().changed();
        assert!(signal.sender.is_some());
        assert!(signal.copies.is_none());
        notify(signal);
        assert!(changed.now_or_never().is_some());
        assert!(!gate.state.lock().unwrap().change.taken());
        let signal = gate.state.lock().unwrap().changed();
        assert!(signal.sender.is_none());
        notify(signal);
    }

    #[test]
    fn a_subscriber_taken_between_changes_sees_the_next_one() {
        let gate = EntryGate::new();
        // Changes nobody watched leave the current future pending...
        drop(gate.try_copy(None).unwrap().unwrap());
        drop(gate.try_copy(None).unwrap().unwrap());
        let changed = gate.subscribe();
        assert!(changed.clone().now_or_never().is_none());
        // ...and the first change after the subscription completes it.
        drop(gate.try_copy(None).unwrap().unwrap());
        assert!(changed.now_or_never().is_some());
        // A closer, which subscribes inside its own loop, still drains.
        let copy = gate.try_copy(None).unwrap().unwrap();
        let mut closing = Box::pin(gate.try_close().unwrap().unwrap().finish());
        let waker = futures::task::noop_waker();
        let mut cx = std::task::Context::from_waker(&waker);
        assert!(closing.as_mut().poll(&mut cx).is_pending());
        drop(copy);
        assert!(matches!(
            closing.as_mut().poll(&mut cx),
            std::task::Poll::Ready(Ok(_))
        ));
    }

    #[test]
    fn close_waits_for_setup_and_copies_and_retirement() {
        let gate = EntryGate::new();
        let mut participant = gate.register().unwrap();
        let mut entry = participant.try_enter().unwrap().unwrap();
        let copy = gate.try_copy(None).unwrap().unwrap();
        let close = gate.try_close().unwrap().unwrap();
        let mut closed = pin!(close.finish());
        assert!(poll(closed.as_mut()).is_pending());
        assert!(!entry.activate().unwrap());
        drop(copy);
        assert!(poll(closed.as_mut()).is_pending());
        entry.withdraw();
        assert!(poll(closed.as_mut()).is_pending());
        entry.acknowledge(Ok(())).unwrap();
        let Poll::Ready(Ok(token)) = poll(closed.as_mut()) else {
            panic!("all entries and copies stopped but close remained pending");
        };
        drop(token);
        assert!(gate.admit_operation().is_ok());
    }

    #[test]
    fn withdrawal_prevents_a_later_send_but_does_not_acknowledge() {
        let gate = EntryGate::new();
        let mut participant = gate.register().unwrap();
        let mut entry = participant.try_enter().unwrap().unwrap();
        assert!(entry.activate().unwrap());
        entry.withdraw();
        let close = gate
            .try_close_with(|_| panic!("sent to an already withdrawn target"))
            .unwrap()
            .unwrap();
        let mut closed = pin!(close.finish());
        assert!(poll(closed.as_mut()).is_pending());
        entry.acknowledge(Ok(())).unwrap();
        assert!(poll(closed.as_mut()).is_ready());
    }

    /// An entry costs no system call to name its host thread: a participant
    /// reads its thread's kernel IDs on its first activation on a thread and
    /// again only on another thread, so an entry stays one `KVM_RUN`.
    #[test]
    fn an_activation_reads_the_threads_kernel_ids_once_per_thread() {
        let gate = EntryGate::new();
        let mut participant = gate.register().unwrap();
        let reads = || HOST_THREAD_READS.with(std::cell::Cell::get);
        let before = reads();
        for _ in 0..3 {
            let mut entry = participant.try_enter().unwrap().unwrap();
            assert!(entry.activate().unwrap());
            assert_eq!(entry.withdraw(), 0);
            entry.acknowledge(Ok(())).unwrap();
        }
        assert_eq!(reads() - before, 1);
        // On another thread the participant reads that thread's IDs, once.
        let moved = std::thread::spawn(move || {
            let before = HOST_THREAD_READS.with(std::cell::Cell::get);
            for _ in 0..2 {
                let mut entry = participant.try_enter().unwrap().unwrap();
                assert!(entry.activate().unwrap());
                assert_eq!(entry.withdraw(), 0);
                entry.acknowledge(Ok(())).unwrap();
            }
            (
                HOST_THREAD_READS.with(std::cell::Cell::get) - before,
                participant,
            )
        });
        let (moved_reads, participant) = moved.join().unwrap();
        assert_eq!(moved_reads, 1);
        drop(participant);
    }

    /// A participant whose guest thread retired no longer counts as a user of
    /// the address space, though it stays registered until it drops: its
    /// sibling becomes the sole member, the one-member quiescent close goes
    /// ahead, and the live count leaves it out. It may not enter again: an
    /// entry after retirement is the backend's own defect, which fails the
    /// gate.
    /// A retirement answers whether every other member had already retired,
    /// read under the hold that retires it: of two members retiring in
    /// either order the first is not the last user and the second is, from
    /// two threads at once exactly one is, and a repeated call keeps the
    /// first answer.
    #[test]
    fn retirement_answers_whether_the_member_was_the_last_user_atomically() {
        let gate = EntryGate::new();
        let mut first = gate.register().unwrap();
        let mut second = gate.register().unwrap();
        assert!(!first.retire_from_guest());
        assert!(second.retire_from_guest());
        assert!(!first.retire_from_guest());
        drop((first, second));
        for _ in 0..200 {
            let gate = EntryGate::new();
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let racers: Vec<_> = (0..2)
                .map(|_| {
                    let mut member = gate.register().unwrap();
                    let barrier = barrier.clone();
                    crate::supervisor_thread::builder()
                        .spawn(move || {
                            barrier.wait();
                            let last = member.retire_from_guest();
                            (last, member)
                        })
                        .unwrap()
                })
                .collect();
            let answers: Vec<_> = racers
                .into_iter()
                .map(|racer| racer.join().unwrap())
                .collect();
            assert_eq!(answers.iter().filter(|(last, _)| *last).count(), 1);
        }
    }

    #[test]
    fn a_retired_participant_counts_as_no_user_of_the_address_space() {
        let gate = EntryGate::new();
        let live = gate.register().unwrap();
        let mut retired = gate.register().unwrap();
        assert!(!live.is_sole_member());
        assert!(matches!(
            gate.try_close_quiescent_single_counting(),
            Ok(Err(2))
        ));
        retired.retire_from_guest();
        retired.retire_from_guest();
        assert!(live.is_sole_member());
        assert!(!retired.is_sole_member());
        assert_eq!(gate.test_state().members.len(), 2);
        let closed = match gate.try_close_quiescent_single_counting() {
            Ok(Ok(closed)) => closed,
            Ok(Err(live)) => panic!("the close counted {live} live members"),
            Err(failure) => panic!("{:?}", failure.error()),
        };
        drop(closed);
        assert!(gate.pending_failure().is_none());
        let failure = match retired.try_enter() {
            Err(failure) => failure,
            Ok(_) => panic!("a retired participant entered"),
        };
        assert!(matches!(
            failure.error().primary(),
            Error::EntryControl { operation, .. }
                if *operation == "entry after the participant's thread retired"
        ));
        drop((live, retired));
    }

    /// A send that fails abandons the close before it takes effect, and
    /// poisons nothing: admission is open again, the failed member's kick is
    /// undone, and a member sent to before it keeps its one kick, which makes
    /// it leave the guest once. Both entries finish normally, and a later
    /// close goes ahead.
    #[test]
    fn a_failed_send_abandons_the_close_and_undoes_its_kick() {
        let gate = EntryGate::new();
        let mut first = gate.register().unwrap();
        let mut second = gate.register().unwrap();
        let (first_id, second_id) = (first.id, second.id);
        let mut first_entry = first.try_enter().unwrap().unwrap();
        assert!(first_entry.activate().unwrap());
        let mut second_entry = second.try_enter().unwrap().unwrap();
        assert!(second_entry.activate().unwrap());
        let changed = gate.subscribe();
        let mut sends = 0;
        let attempt = gate
            .try_close_with(|_| {
                sends += 1;
                if sends == 1 {
                    Ok(())
                } else {
                    Err(std::io::Error::from_raw_os_error(libc::ESRCH))
                }
            })
            .unwrap();
        assert!(
            matches!(&attempt, CloseAttempt::SendFailed(error) if error.raw_os_error() == Some(libc::ESRCH)),
            "{attempt:?}"
        );
        assert_eq!(sends, 2);
        assert!(changed.now_or_never().is_some());
        {
            let state = gate.state.lock().unwrap();
            assert_eq!(state.admission, Admission::Open);
            assert_eq!(state.members[&first_id].kicks, 1);
            assert_eq!(state.members[&second_id].kicks, 0);
            assert!(matches!(
                state.members[&first_id].activity,
                Activity::Running(_)
            ));
            assert!(matches!(
                state.members[&second_id].activity,
                Activity::Running(_)
            ));
        }
        assert!(gate.pending_failure().is_none());
        assert!(gate.admit_operation().is_ok());
        assert_eq!(first_entry.withdraw(), 1);
        first_entry.acknowledge(Ok(())).unwrap();
        assert_eq!(second_entry.withdraw(), 0);
        second_entry.acknowledge(Ok(())).unwrap();
        let close = gate.try_close().unwrap().unwrap();
        let mut closed = pin!(close.finish());
        assert!(poll(closed.as_mut()).is_ready());
        assert!(gate.pending_failure().is_none());
    }

    #[test]
    fn abandoned_close_poison_is_sticky_and_wakes_existing_waiters() {
        let gate = EntryGate::new();
        let copy = gate.try_copy(None).unwrap().unwrap();
        let close = gate.try_close().unwrap().unwrap();
        let changed = gate.subscribe();
        drop(close);
        assert!(changed.now_or_never().is_some());
        assert!(gate.try_copy(None).is_err());
        drop(copy);
        assert!(gate.register().is_err());
        assert!(gate.try_close().is_err());
        assert!(gate.pending_failure().is_some());
    }

    #[test]
    fn abandoned_entry_withdraws_without_claiming_cleanup() {
        let gate = EntryGate::new();
        let mut participant = gate.register().unwrap();
        let id = participant.id;
        let mut entry = participant.try_enter().unwrap().unwrap();
        assert!(entry.activate().unwrap());
        drop(entry);
        drop(participant);
        let state = gate.state.lock().unwrap();
        assert_eq!(state.members[&id].activity, Activity::Retiring);
        assert!(!state.stopped());
        assert!(state.failure.is_some());
    }

    #[test]
    fn primary_failure_is_not_replaced_by_cleanup() {
        let gate = EntryGate::new();
        let first = gate.poison(
            None,
            failure("first", std::io::Error::from_raw_os_error(libc::EIO)),
        );
        let second = gate.poison(
            None,
            failure("cleanup", std::io::Error::from_raw_os_error(libc::EINVAL)),
        );
        assert!(Arc::ptr_eq(&first, &second));
        let error = second.error();
        assert!(
            matches!(error.primary(), Error::EntryControl { operation: "first", source } if source.raw_os_error() == Some(libc::EIO))
        );
        let Error::WithCleanup { cleanup, .. } = error else {
            panic!("lost cleanup cause");
        };
        assert_eq!(cleanup.len(), 1);
        assert!(
            matches!(cleanup[0].as_ref(), Error::EntryControl { operation: "cleanup", source } if source.raw_os_error() == Some(libc::EINVAL))
        );
    }

    #[test]
    fn identities_never_wrap_and_a_poison_cannot_look_open() {
        let gate = EntryGate::new();
        gate.state.lock().unwrap().next_member = u64::MAX;
        let changed = gate.subscribe();
        assert!(gate.register().is_err());
        assert!(changed.now_or_never().is_some());
        assert!(gate.admit_operation().is_err());
        assert!(gate.try_copy(None).is_err());
    }

    #[test]
    fn unwinding_control_operations_preserve_cleanup_and_failure() {
        use std::panic::AssertUnwindSafe;
        use std::panic::catch_unwind;

        const CHILD: &str = "REVERIE_KVM_ENTRY_UNWIND_CHILD";
        let Ok(case) = std::env::var(CHILD) else {
            // The one control kicks its own thread; run it in a fresh process.
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "entry::tests::unwinding_control_operations_preserve_cleanup_and_failure",
                    "--nocapture",
                ])
                .env(CHILD, "send")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "send: status={}\n{}{}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        };

        fn mask_bits() -> u64 {
            // SAFETY: the query writes a live sigset and does not change it.
            unsafe {
                let mut mask: libc::sigset_t = std::mem::zeroed();
                assert_eq!(
                    libc::pthread_sigmask(libc::SIG_SETMASK, std::ptr::null(), &mut mask),
                    0
                );
                (1..=64).fold(0, |bits, signal| {
                    bits | ((libc::sigismember(&mask, signal) as u64) << (signal - 1))
                })
            }
        }

        if case == "send" {
            // Start with signal 64 blocked: the entry's setup unblocks it, so
            // the kick below reaches the handler and is counted.
            unsafe {
                let mut reserved: libc::sigset_t = std::mem::zeroed();
                assert_eq!(libc::sigemptyset(&mut reserved), 0);
                assert_eq!(libc::sigaddset(&mut reserved, 64), 0);
                assert_eq!(
                    libc::pthread_sigmask(libc::SIG_BLOCK, &reserved, std::ptr::null_mut()),
                    0
                );
            }
        }
        let original_mask = mask_bits();
        let global = Arc::new(());
        let run = crate::failure::RunFailure::new(&global);
        let origin = FailureContext::new(
            run.clone(),
            reverie::Pid::from_raw(37),
            reverie::Pid::from_raw(39),
        );
        let gate = EntryGate::new();
        let mut participant = gate.register().unwrap();
        participant.set_origin(Some(origin));
        let id = participant.id;
        let changed = gate.subscribe();
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            let key = participant.key;
            let entry = participant.try_enter().unwrap().unwrap();
            let control = signal::Control::arm(key, None).unwrap();
            let mut guard = RunEntry {
                entry: Some(entry),
                control: Some(control),
            };
            match case.as_str() {
                "send" => {
                    assert!(guard.entry.as_mut().unwrap().activate().unwrap());
                    let _ = gate.try_close_with(|thread| {
                        // Deliver a real control signal before the injected
                        // unwind. Cleanup must still account for it.
                        thread.signal(64).unwrap();
                        panic!("send operation unwound");
                    });
                }
                _ => panic!("unknown unwind control"),
            }
            panic!("injected operation did not unwind");
        }));
        let payload = outcome.expect_err("operation panic was swallowed");
        assert_eq!(
            payload.downcast_ref::<&str>().copied(),
            Some("send operation unwound")
        );
        assert_eq!(signal::delivered_for_test(), 1);
        // The reserved signal stays unblocked after any entry; nothing else
        // moves.
        assert_eq!(
            mask_bits(),
            original_mask & !(1 << 63),
            "unwind changed the host mask"
        );
        assert!(
            !gate.state.is_poisoned(),
            "cleanup would panic on registry lock"
        );
        assert!(
            changed.now_or_never().is_some(),
            "unwind lost the failure wake"
        );
        let pending = gate.pending_failure().unwrap();
        assert!(matches!(
            pending.error().primary(),
            Error::EntryControl {
                operation: "interrupt running vCPU unwound",
                ..
            }
        ));
        let Error::WithCleanup { cleanup, .. } = pending.error() else {
            panic!("unwind cleanup cause was lost");
        };
        assert!(cleanup.iter().any(|error| matches!(
            error.primary(),
            Error::EntryControl {
                operation: "guest entry unwound or was abandoned",
                ..
            }
        )));
        assert!(run.primary().is_none(), "capture published a Tool callback");
        assert_eq!(
            gate.state.lock().unwrap().members[&id].activity,
            Activity::Stopped
        );
        assert!(gate.admit_operation().is_err());
        assert!(participant.try_enter().is_err());
        assert!(gate.try_copy(None).is_err());
        assert!(gate.try_close().is_err());
        // A later entry on this thread finds the kick explained.
        signal::Control::arm(participant.key, None)
            .unwrap()
            .finish(0)
            .unwrap();
        assert_eq!(mask_bits(), original_mask & !(1 << 63));
        drop(participant);
        assert!(gate.state.lock().unwrap().members.is_empty());
    }

    #[cfg(feature = "native-test-support")]
    #[test]
    fn running_vcpu_is_interrupted_and_retires_before_close_completes() {
        const CHILD: &str = "REVERIE_KVM_ENTRY_VCPU_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "entry::tests::running_vcpu_is_interrupted_and_retires_before_close_completes",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let kvm = kvm_ioctls::Kvm::new().expect("this control requires /dev/kvm");
        let vm = kvm.create_vm().unwrap();
        let mut memory = crate::GuestMemory::new(0, 4096).unwrap();
        // Real-mode MOV byte [0x100], 1 followed by JMP to itself. Observing
        // the store establishes guest execution before the controller closes.
        memory
            .write(0, &[0xc6, 0x06, 0x00, 0x01, 0x01, 0xeb, 0xfe])
            .unwrap();
        let region = kvm_bindings::kvm_userspace_memory_region {
            slot: 0,
            guest_phys_addr: 0,
            memory_size: 4096,
            userspace_addr: memory.host_address(),
            flags: 0,
        };
        // SAFETY: memory retains this aligned mapping until after vCPU/VM
        // destruction, and this control never changes its address or length.
        unsafe { vm.set_user_memory_region(region).unwrap() };
        let mut vcpu = Vcpu::Kvm(vm.create_vcpu(0).unwrap());
        let mut segments = vcpu.get_sregs().unwrap();
        segments.cs.base = 0;
        segments.cs.selector = 0;
        vcpu.set_sregs(&segments).unwrap();
        vcpu.set_regs(&kvm_bindings::kvm_regs {
            rip: 0,
            rflags: 2,
            ..Default::default()
        })
        .unwrap();

        let gate = EntryGate::new();
        let mut participant = gate.register().unwrap();
        // SAFETY: vcpu outlives every entry prepared below.
        let immediate_exit = unsafe { ImmediateExit::new(&mut vcpu) };
        let entry = participant.prepare(Some(immediate_exit)).unwrap().unwrap();
        let controller_gate = gate.clone();
        let observer_memory = memory.clone();
        let (close_acquired, close_observed) = std::sync::mpsc::channel();
        let controller = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            // SAFETY: the owned Mapping stays alive and KVM alone writes this
            // byte. Volatile observation prevents a compiler-hoisted read of
            // externally modified memory; it supplies no snapshot guarantee.
            while unsafe {
                std::ptr::read_volatile((observer_memory.host_address() + 0x100) as *const u8)
            } == 0
            {
                if std::time::Instant::now() >= deadline {
                    let _ = controller_gate.try_close();
                    panic!("guest did not execute its marker before the control deadline");
                }
                std::thread::yield_now();
            }
            let closing = controller_gate.try_close().unwrap().unwrap();
            let token = block_on(closing.finish()).unwrap();
            close_acquired.send(()).unwrap();
            token
        });
        let result = vcpu.kvm_mut().unwrap().run();
        assert!(matches!(result, Err(error) if error.errno() == libc::EINTR));
        assert!(matches!(
            close_observed.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty)
        ));
        // The kick's handler set immediate_exit; cleanup clears it for the
        // next run.
        assert!(immediate_exit.get());
        entry.finish(Ok(())).unwrap();
        assert!(!immediate_exit.get());
        close_observed
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();
        let closed = controller.join().unwrap();
        assert!(participant.prepare(Some(immediate_exit)).unwrap().is_none());
        drop(closed);
        participant
            .prepare(Some(immediate_exit))
            .unwrap()
            .unwrap()
            .finish(Ok(()))
            .unwrap();
        drop(vcpu);
        drop(vm);
        drop(memory);
    }

    /// A kick that lands after `KVM_RUN` returned, while the entry is still
    /// published, goes through the real path, a closer's `tgkill` to the
    /// thread's kernel ID and the reserved signal's handler on the vCPU
    /// thread, and stores nothing
    /// into the `kvm_run` page: `RunEntry::run_vcpu` took the
    /// `immediate_exit` byte back from the handler before it decodes the exit
    /// through a `&mut kvm_run`. The kick is still counted, so the entry's
    /// cleanup accepts it and the close completes once the entry has retired.
    #[cfg(feature = "native-test-support")]
    #[test]
    fn a_kick_after_kvm_run_returned_stores_nothing_into_the_decoded_page() {
        const CHILD: &str = "REVERIE_KVM_ENTRY_LATE_KICK_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "entry::tests::a_kick_after_kvm_run_returned_stores_nothing_into_the_decoded_page",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let kvm = kvm_ioctls::Kvm::new().expect("this control requires /dev/kvm");
        let vm = kvm.create_vm().unwrap();
        let mut memory = crate::GuestMemory::new(0, 4096).unwrap();
        // Real-mode HLT: the run returns at once with a Hlt exit.
        memory.write(0, &[0xf4]).unwrap();
        let region = kvm_bindings::kvm_userspace_memory_region {
            slot: 0,
            guest_phys_addr: 0,
            memory_size: 4096,
            userspace_addr: memory.host_address(),
            flags: 0,
        };
        // SAFETY: memory retains this aligned mapping until after vCPU/VM
        // destruction, and this control never changes its address or length.
        unsafe { vm.set_user_memory_region(region).unwrap() };
        let mut vcpu = Vcpu::Kvm(vm.create_vcpu(0).unwrap());
        let mut segments = vcpu.get_sregs().unwrap();
        segments.cs.base = 0;
        segments.cs.selector = 0;
        vcpu.set_sregs(&segments).unwrap();
        vcpu.set_regs(&kvm_bindings::kvm_regs {
            rip: 0,
            rflags: 2,
            ..Default::default()
        })
        .unwrap();

        let gate = EntryGate::new();
        let mut participant = gate.register().unwrap();
        // SAFETY: vcpu outlives every entry prepared below.
        let immediate_exit = unsafe { ImmediateExit::new(&mut vcpu) };
        let mut entry = participant.prepare(Some(immediate_exit)).unwrap().unwrap();
        let (close, close_requested) = std::sync::mpsc::channel::<()>();
        let controller_gate = gate.clone();
        let controller = std::thread::spawn(move || {
            close_requested.recv().unwrap();
            // The member is still Running: the kick goes to the vCPU thread.
            let closing = controller_gate.try_close().unwrap().unwrap();
            block_on(closing.finish()).unwrap()
        });
        // Whether the byte was set once the late kick's handler had run, read
        // before the exit is decoded.
        let stored = std::rc::Rc::new(std::cell::Cell::new(None));
        let hook_stored = stored.clone();
        super::vcpu_run::set_after_run_for_test(move || {
            let before = delivered_for_test();
            close.send(()).unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while delivered_for_test() == before {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the closer's kick was never delivered"
                );
                // A real system call returns through the kernel, which
                // delivers the pending reserved signal to its handler here.
                // SAFETY: getppid has no arguments and no memory effects.
                unsafe { libc::syscall(libc::SYS_getppid) };
            }
            hook_stored.set(Some(immediate_exit.get()));
        });
        let exit = entry.run_vcpu(&mut vcpu);
        assert!(matches!(exit, Ok(kvm_ioctls::VcpuExit::Hlt)), "{exit:?}");
        // The handler ran for the kick, after the byte was taken back, and
        // stored nothing into the kvm_run page that is then decoded.
        assert_eq!(
            stored.get(),
            Some(false),
            "the late kick's handler stored into the kvm_run page"
        );
        assert!(!immediate_exit.get());
        entry.finish(Ok(())).unwrap();
        let closed = controller.join().unwrap();
        drop(closed);
        participant
            .prepare(Some(immediate_exit))
            .unwrap()
            .unwrap()
            .finish(Ok(()))
            .unwrap();
        drop(vcpu);
        drop(vm);
        drop(memory);
    }

    /// In a process created by a raw `clone(2)`, as reverie-process creates
    /// its children, glibc's descriptor of the initial thread keeps its
    /// parent's thread ID, so `pthread_kill` to that thread from another one
    /// fails with ESRCH (the test checks that it does). A closer's kick
    /// reaches a member running on that thread all the same, since it is
    /// sent to the kernel's thread ID: the close begins, the kick is
    /// delivered and counted, and the entry's cleanup accepts it.
    #[test]
    fn a_kick_reaches_the_initial_thread_of_a_process_made_by_a_raw_clone() {
        const CHILD: &str = "REVERIE_KVM_ENTRY_RAW_CLONE_CHILD";
        const NAME: &str =
            "entry::tests::a_kick_reaches_the_initial_thread_of_a_process_made_by_a_raw_clone";
        if std::env::var_os(CHILD).is_none() {
            // A fresh process, whose only test thread makes the raw clone.
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("raw-clone child: the kick arrived"),
                "{stdout}{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        extern "C" fn child(_: *mut libc::c_void) -> libc::c_int {
            let initial = unsafe { libc::pthread_self() };
            let gate = EntryGate::new();
            let mut participant = gate.register().unwrap();
            let key = participant.key;
            let entry = participant.try_enter().unwrap().unwrap();
            let control = signal::Control::arm(key, None).unwrap();
            let mut guard = RunEntry {
                entry: Some(entry),
                control: Some(control),
            };
            assert!(guard.entry.as_mut().unwrap().activate().unwrap());
            let before = delivered_for_test();
            let closer_gate = gate.clone();
            let closer = std::thread::spawn(move || {
                // What the kick sent before: glibc's cached ID is stale here.
                // Signal 0 checks the target and sends nothing.
                let cached = unsafe { libc::pthread_kill(initial, 0) };
                let attempt = closer_gate.try_close().unwrap();
                (cached, attempt)
            });
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while delivered_for_test() == before && std::time::Instant::now() < deadline {
                // A real system call returns through the kernel, which
                // delivers a pending reserved signal to its handler.
                // SAFETY: getppid has no arguments and no memory effects.
                unsafe { libc::syscall(libc::SYS_getppid) };
            }
            let (cached, attempt) = closer.join().unwrap();
            let delivered = delivered_for_test() - before;
            let closing = match attempt {
                CloseAttempt::Closing(closing) => closing,
                other => {
                    println!("raw-clone child: the close did not begin: {other:?}");
                    return 1;
                }
            };
            if cached != libc::ESRCH || delivered != 1 {
                println!(
                    "raw-clone child: pthread_kill gave {cached}, kicks delivered {delivered}"
                );
                return 1;
            }
            guard.finish(Ok(())).unwrap();
            let closed = block_on(closing.finish()).unwrap();
            drop(closed);
            assert!(gate.pending_failure().is_none());
            println!("raw-clone child: the kick arrived");
            0
        }

        let mut stack = vec![0_u8; 1 << 20];
        // SAFETY: the child runs on its own copy of this process, without
        // CLONE_VM, on the top of `stack`, which outlives the call.
        let pid = unsafe {
            libc::clone(
                child,
                stack.as_mut_ptr().add(stack.len()).cast(),
                libc::SIGCHLD,
                std::ptr::null_mut(),
            )
        };
        assert!(pid > 0, "clone: {}", std::io::Error::last_os_error());
        let mut status = 0;
        // SAFETY: status is a valid out-parameter.
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "raw-clone child status {status:#x}"
        );
    }
}
#[cfg(any(test, feature = "test-support"))]
#[test]
fn captured_owner_is_visible_before_wake_outside_registry_lock() {
    use std::future::Future;
    use std::task::Context;
    use std::task::Poll;
    use std::task::Wake;
    use std::task::Waker;

    struct InspectWake {
        gate: Arc<EntryGate>,
        owner: owner::DriverOwner,
        origin: owner::OperationOrigin,
        calls: std::sync::atomic::AtomicUsize,
    }
    impl Wake for InspectWake {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            let state = self.gate.state.try_lock().expect("wake held entry lock");
            let pending = self.owner.pending();
            assert_eq!(pending.len(), 1);
            assert!(Arc::ptr_eq(&pending[0], state.failure.as_ref().unwrap()));
            assert!(
                pending[0]
                    .operation
                    .as_ref()
                    .unwrap()
                    .same_callback(&self.origin)
            );
            assert!(!self.origin.callback_dropped());
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    let driver = owner::DriverScope::new();
    let owner = driver.owner();
    let callback = owner.begin_callback(None).unwrap();
    let origin = callback.origin();
    let gate = EntryGate::new();
    let observer = Arc::new(InspectWake {
        gate: gate.clone(),
        owner: owner.clone(),
        origin: origin.clone(),
        calls: std::sync::atomic::AtomicUsize::new(0),
    });
    let waker = Waker::from(observer.clone());
    let mut changed = std::pin::pin!(owner.subscribe());
    assert!(matches!(
        changed.as_mut().poll(&mut Context::from_waker(&waker)),
        Poll::Pending
    ));
    let failure = gate.poison(
        EntryOrigin {
            failure: None,
            operation: Some(origin.clone()),
        },
        protocol_failure("owner wake control"),
    );
    assert_eq!(observer.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(
        changed
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_ready()
    );
    assert!(!origin.callback_dropped());
    drop(callback);
    assert!(origin.callback_dropped());
    let retired = driver.retire();
    retired.result.unwrap();
    assert_eq!(retired.pending.len(), 1);
    assert!(Arc::ptr_eq(&retired.pending[0], &failure));
    retired.notification.notify();
}

/// The participant's origin, which lives in the participant rather than in
/// its member under the registry lock (`Participant::origin`).
#[cfg(test)]
#[allow(clippy::disallowed_methods, reason = "tests may make threads freely")]
mod participant_origin_tests {
    use std::sync::mpsc;
    use std::time::Duration;

    use super::*;

    fn operation(origin: &owner::OperationOrigin) -> EntryOrigin {
        EntryOrigin {
            failure: None,
            operation: Some(origin.clone()),
        }
    }

    /// The three failures a participant records itself, each with the origin
    /// it last set: an entry dropped without acknowledgement, a failed
    /// acknowledgement, and an exhausted entry identity.
    fn record(case: &str, gate: &Arc<EntryGate>, participant: &mut Participant) {
        match case {
            "abandoned" => {
                let mut entry = participant.try_enter().unwrap().unwrap();
                assert!(entry.activate().unwrap());
                drop(entry);
            }
            "acknowledged" => {
                let mut entry = participant.try_enter().unwrap().unwrap();
                entry.withdraw();
                assert!(
                    entry
                        .acknowledge(Err(Error::GuestClock("cleanup".into())))
                        .is_err()
                );
            }
            "exhausted" => {
                gate.state
                    .lock()
                    .unwrap()
                    .members
                    .get_mut(&participant.id)
                    .unwrap()
                    .run = u64::MAX;
                assert!(participant.try_enter().is_err());
            }
            _ => unreachable!("{case}"),
        }
    }

    /// Every failure a participant records names the origin it set last,
    /// through a nested callback's origin and the restore of the enclosing
    /// one that follows it, as the run loop sets them around a callback.
    /// (An entry cannot nest: it borrows its participant mutably.)
    #[test]
    fn each_failure_a_participant_records_names_the_origin_it_set_last() {
        for case in ["abandoned", "acknowledged", "exhausted"] {
            for restored in [false, true] {
                let driver = owner::DriverScope::new();
                let owner = driver.owner();
                let outer = owner.begin_callback(None).unwrap();
                let nested = owner.begin_callback(Some(&outer.origin())).unwrap();
                let gate = EntryGate::new();
                let mut participant = gate.register().unwrap();
                participant.set_origin(operation(&owner.origin()));
                participant.set_origin(operation(&outer.origin()));
                participant.set_origin(operation(&nested.origin()));
                let expected = if restored {
                    participant.set_origin(operation(&outer.origin()));
                    outer.origin()
                } else {
                    nested.origin()
                };
                record(case, &gate, &mut participant);
                let failure = gate.pending_failure().expect(case);
                assert!(
                    failure
                        .operation
                        .as_ref()
                        .is_some_and(|operation| operation.same_as(&expected)),
                    "{case}, restored {restored}: {:?}",
                    failure.operation
                );
                assert!(failure.owner_registered(), "{case}");
                drop(participant);
            }
        }
    }

    /// Setting the origin takes no registry lock: it completes while another
    /// thread holds the gate's registry mutex, and the origin it stored is
    /// the one a later failure names.
    #[test]
    fn setting_an_origin_takes_no_registry_lock() {
        let driver = owner::DriverScope::new();
        let owner = driver.owner();
        let callback = owner.begin_callback(None).unwrap();
        let gate = EntryGate::new();
        let mut participant = gate.register().unwrap();
        let (held_sender, held) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let (set_sender, set) = mpsc::channel();
        std::thread::scope(|scope| {
            let holder_gate = gate.clone();
            scope.spawn(move || {
                let _state = holder_gate.state.lock().unwrap();
                held_sender.send(()).unwrap();
                let _ = released.recv();
            });
            held.recv().unwrap();
            let origin = operation(&callback.origin());
            let participant = &mut participant;
            scope.spawn(move || {
                participant.set_origin(origin);
                set_sender.send(()).unwrap();
            });
            let completed = set.recv_timeout(Duration::from_secs(30));
            // Release the holder before judging, so a failure cannot hang.
            release.send(()).unwrap();
            assert!(completed.is_ok(), "set_origin waited for the registry lock");
        });
        record("abandoned", &gate, &mut participant);
        assert!(
            gate.pending_failure()
                .unwrap()
                .operation
                .as_ref()
                .is_some_and(|operation| operation.same_as(&callback.origin()))
        );
    }

    /// An origin set while the member is not stopped is refused, as it was
    /// when the origin lived in the member and `set_origin` checked its
    /// activity: after an entry dropped unacknowledged (`Retiring`), and after
    /// an entry guard forgotten in `Setup` or in `Running`, whose destructor
    /// never runs. After an acknowledgement the member is stopped again and
    /// the origin may be set.
    #[test]
    fn an_origin_set_while_an_entry_is_outstanding_is_refused() {
        use std::panic::AssertUnwindSafe;
        use std::panic::catch_unwind;

        for case in ["dropped", "forgotten in setup", "forgotten running"] {
            let gate = EntryGate::new();
            let mut participant = gate.register().unwrap();
            let expected = match case {
                "dropped" => {
                    record("abandoned", &gate, &mut participant);
                    Activity::Retiring
                }
                "forgotten in setup" => {
                    let entry = participant.try_enter().unwrap().unwrap();
                    std::mem::forget(entry);
                    Activity::Setup
                }
                _ => {
                    let mut entry = participant.try_enter().unwrap().unwrap();
                    assert!(entry.activate().unwrap());
                    std::mem::forget(entry);
                    Activity::Running(HostThread::current())
                }
            };
            assert_eq!(
                gate.state.lock().unwrap().members[&participant.id].activity,
                expected,
                "{case}"
            );
            let refused =
                catch_unwind(AssertUnwindSafe(|| participant.set_origin(None))).expect_err(case);
            assert_eq!(
                refused.downcast_ref::<&str>().copied(),
                Some("participant origin set while an entry is outstanding"),
                "{case}"
            );
            assert!(!gate.state.is_poisoned(), "{case}");
            drop(participant);
        }

        let gate = EntryGate::new();
        let mut participant = gate.register().unwrap();
        let mut entry = participant.try_enter().unwrap().unwrap();
        entry.withdraw();
        entry.acknowledge(Ok(())).unwrap();
        participant.set_origin(None);
        assert!(gate.pending_failure().is_none());
    }
}
