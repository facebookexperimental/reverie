/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

use std::future::Future;
use std::future::poll_fn;
use std::pin::Pin;
use std::pin::pin;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::task::Poll;

use futures::FutureExt;
use kvm_bindings::kvm_regs;
use kvm_ioctls::VcpuExit;
use reverie::Auxv;
use reverie::DetlogMemoryRegion;
use reverie::DetlogRegionKind;
use reverie::ExitStatus;
use reverie::GlobalRPC;
use reverie::GlobalTool;
use reverie::Guest;
use reverie::Never;
use reverie::Pid;
use reverie::SignalEvent;
use reverie::Stack;
use reverie::Subscription;
use reverie::ThreadOwnership;
use reverie::TimerSchedule;
use reverie::Tool;
use reverie::syscalls::Addr;
use reverie::syscalls::AddrMut;
use reverie::syscalls::Errno;
use reverie::syscalls::MemoryAccess;
use reverie::syscalls::RawSyscall;
use reverie::syscalls::RemoteIoVec;
use reverie::syscalls::ScalarDestination;
use reverie::syscalls::Syscall;
use reverie::syscalls::SyscallInfo;
use reverie_kvm_core::provider_memory::ProviderMemory;

use crate::Error;
use crate::GuestMemory;
use crate::KvmBackend;
use crate::Result;
use crate::SyscallRequest;
use crate::VMCALL_SYSCALL_TRANSPORT;
use crate::bootstrap::SegmentBase;
use crate::bootstrap::TOOL_STACK_SIZE;
use crate::bootstrap::process_syscall_return_registers;
use crate::bootstrap::process_syscall_return_registers_storing_result;
use crate::bootstrap::set_user_segment_base;
use crate::bootstrap::stage_process_signal_return;
use crate::bootstrap::stage_process_syscall_return;
use crate::error::ErrorExt;
use crate::executor::ChildStartCancellation;
#[cfg(test)]
use crate::executor::ChildStartCommand;
use crate::executor::ChildStartGate;
use crate::executor::ElfExecutor;
use crate::executor::PendingSignal;
use crate::executor::ProcessAction;
use crate::executor::ProcessExit;
use crate::executor::RunAdmission;
use crate::executor::SignalBoundaryEmptiness;
use crate::executor::StagedProcessAction;
use crate::executor::conventional_exit_code;
use crate::failure::FailureCheck;
use crate::failure::FailureContext;
use crate::failure::RunFailure;
use crate::failure::wait_for_failure;
use crate::syscall::DecodedSyscall;
use crate::syscall::UnknownSyscallDisposition;
use crate::syscall::unknown_syscall_disposition;

/// Bounded test observations around the existing wait registration boundary.
/// Registration is current-host scoped and invokes no closure under its borrow.
#[cfg(test)]
pub(crate) mod entry_wait_observation {
    use std::cell::RefCell;
    use std::sync::Arc;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) enum Site {
        HostMain,
        ToolMain,
        Parking,
    }
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) enum Boundary {
        BeforeSubscription,
        AfterSubscription,
    }
    type Observer = Arc<dyn Fn(Site, Boundary) + Send + Sync>;
    thread_local! {
        static OBSERVER: RefCell<Option<Observer>> = const { RefCell::new(None) };
    }
    pub(crate) struct Scope {
        prior: Option<Observer>,
        thread: std::thread::ThreadId,
        _same_thread: std::marker::PhantomData<std::rc::Rc<()>>,
    }
    impl Scope {
        pub(crate) fn new(observer: Observer) -> Self {
            Self {
                prior: OBSERVER.with(|slot| slot.replace(Some(observer))),
                thread: std::thread::current().id(),
                _same_thread: std::marker::PhantomData,
            }
        }
    }
    impl Drop for Scope {
        fn drop(&mut self) {
            assert_eq!(self.thread, std::thread::current().id());
            OBSERVER.with(|slot| slot.replace(self.prior.take()));
        }
    }
    pub(crate) fn observe(site: Site, boundary: Boundary) {
        let observer = OBSERVER.with(|slot| slot.borrow().clone());
        if let Some(observer) = observer {
            observer(site, boundary);
        }
    }
}
/// A test hook at the start of each signal selection after a timer event
/// (`KvmBackend::deliver_signal_at_timer_boundary`), per host thread. It can
/// stand in for what host timing decides there, such as an exception that KVM
/// has yet to inject.
#[cfg(test)]
pub(crate) mod timer_signal_observation {
    use std::cell::RefCell;

    use crate::clock::CountedVcpu;
    use crate::executor::ElfExecutor;

    pub(crate) type Hook = Box<dyn FnMut(&CountedVcpu, &mut ElfExecutor)>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// Installs `hook` on this thread until it is dropped.
    pub(crate) struct Scope {
        _same_thread: std::marker::PhantomData<std::rc::Rc<()>>,
    }

    impl Scope {
        pub(crate) fn new(hook: Hook) -> Self {
            HOOK.with(|slot| *slot.borrow_mut() = Some(hook));
            Self {
                _same_thread: std::marker::PhantomData,
            }
        }
    }

    impl Drop for Scope {
        fn drop(&mut self) {
            HOOK.with(|slot| *slot.borrow_mut() = None);
        }
    }

    pub(crate) fn observe(vcpu: &CountedVcpu, executor: &mut ElfExecutor) {
        HOOK.with(|slot| {
            if let Some(hook) = slot.borrow_mut().as_mut() {
                hook(vcpu, executor);
            }
        });
    }
}

/// Test-only observations of the synchronous start of a syscall-return
/// signal boundary. They are per host thread, like entry_wait_observation, and
/// a Scope resets them, so a test sees only its own guest's boundaries.
#[cfg(test)]
pub(crate) mod signal_return_observation {
    use std::cell::Cell;
    use std::cell::RefCell;

    use crate::executor::ElfExecutor;

    /// Where a test hook runs, on both the synchronous and the full path.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) enum HookPoint {
        /// On entry to signal_selection_start.
        BeforeSelectionStart,
        /// When signal_selection_start returns Skipped or Declined.
        AfterNothingSelected,
    }

    pub(crate) type Hook = Box<dyn FnMut(HookPoint, &ElfExecutor)>;

    thread_local! {
        static FULL_PATH: Cell<bool> = const { Cell::new(false) };
        static SYNC_RETURNS: Cell<u64> = const { Cell::new(0) };
        static FULL_RETURNS: Cell<u64> = const { Cell::new(0) };
        static SETTLED_INJECTIONS: Cell<u64> = const { Cell::new(0) };
        static UNSETTLED_INJECTIONS: Cell<u64> = const { Cell::new(0) };
        static RETURN_BOUNDARIES: Cell<u64> = const { Cell::new(0) };
        static FIRST_SIGNAL_AT: Cell<Option<u64>> = const { Cell::new(None) };
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// Installs one test's choices on this thread; dropping it restores the
    /// defaults.
    pub(crate) struct Scope {
        thread: std::thread::ThreadId,
        _same_thread: std::marker::PhantomData<std::rc::Rc<()>>,
    }

    impl Scope {
        /// With `full_path`, ordinary syscall returns and injections take the
        /// code as it was before the synchronous checks existed: the boundary
        /// builds `filter_one_pending_signal_with_tool` from its first
        /// iteration and `finish_signal_boundary` and `complete_signal_effects`
        /// are always awaited. `hook` runs at each HookPoint, on either path.
        pub(crate) fn new(full_path: bool, hook: Option<Hook>) -> Self {
            reset();
            FULL_PATH.with(|slot| slot.set(full_path));
            HOOK.with(|slot| *slot.borrow_mut() = hook);
            Self {
                thread: std::thread::current().id(),
                _same_thread: std::marker::PhantomData,
            }
        }

        /// Ordinary syscall returns that finished without building a future.
        pub(crate) fn sync_returns(&self) -> u64 {
            SYNC_RETURNS.with(Cell::get)
        }

        /// Ordinary syscall returns that built the selection future.
        pub(crate) fn full_returns(&self) -> u64 {
            FULL_RETURNS.with(Cell::get)
        }

        /// Injections whose signal effects were already settled, so the
        /// completion future was not built.
        pub(crate) fn settled_injections(&self) -> u64 {
            SETTLED_INJECTIONS.with(Cell::get)
        }

        /// Injections that built the completion future.
        pub(crate) fn unsettled_injections(&self) -> u64 {
            UNSETTLED_INJECTIONS.with(Cell::get)
        }

        /// The 1-based index of the first ordinary syscall-return boundary
        /// whose outcome was not NoHandler (a handler ran or the thread or
        /// group ended there).
        pub(crate) fn first_signal_at(&self) -> Option<u64> {
            FIRST_SIGNAL_AT.with(Cell::get)
        }
    }

    impl Drop for Scope {
        fn drop(&mut self) {
            assert_eq!(self.thread, std::thread::current().id());
            reset();
        }
    }

    fn reset() {
        FULL_PATH.with(|slot| slot.set(false));
        SYNC_RETURNS.with(|slot| slot.set(0));
        FULL_RETURNS.with(|slot| slot.set(0));
        SETTLED_INJECTIONS.with(|slot| slot.set(0));
        UNSETTLED_INJECTIONS.with(|slot| slot.set(0));
        RETURN_BOUNDARIES.with(|slot| slot.set(0));
        FIRST_SIGNAL_AT.with(|slot| slot.set(None));
        HOOK.with(|slot| *slot.borrow_mut() = None);
    }

    pub(crate) fn full_path() -> bool {
        FULL_PATH.with(Cell::get)
    }

    fn bump(slot: &'static std::thread::LocalKey<Cell<u64>>) {
        slot.with(|count| count.set(count.get() + 1));
    }

    pub(crate) fn note_sync_return() {
        bump(&SYNC_RETURNS);
    }

    pub(crate) fn note_full_return() {
        bump(&FULL_RETURNS);
    }

    pub(crate) fn note_injection(settled: bool) {
        bump(if settled {
            &SETTLED_INJECTIONS
        } else {
            &UNSETTLED_INJECTIONS
        });
    }

    pub(crate) fn note_return_boundary() {
        bump(&RETURN_BOUNDARIES);
    }

    /// How many ordinary syscall-return boundaries this thread has entered.
    pub(crate) fn return_boundaries() -> u64 {
        RETURN_BOUNDARIES.with(Cell::get)
    }

    pub(crate) fn note_boundary_outcome(outcome: reverie::SignalBoundaryOutcome) {
        if outcome != reverie::SignalBoundaryOutcome::NoHandler
            && FIRST_SIGNAL_AT.with(Cell::get).is_none()
        {
            let boundary = RETURN_BOUNDARIES.with(Cell::get);
            FIRST_SIGNAL_AT.with(|slot| slot.set(Some(boundary)));
        }
    }

    pub(crate) fn hook(point: HookPoint, executor: &ElfExecutor) {
        // Take the hook out so it never runs under this cell's borrow.
        let hook = HOOK.with(|slot| slot.borrow_mut().take());
        if let Some(mut hook) = hook {
            hook(point, executor);
            HOOK.with(|slot| *slot.borrow_mut() = Some(hook));
        }
    }
}

/// A test-only look at the result word of a syscall's transport frame around
/// the block of the vCPU loop that stores the syscall's result and builds the
/// registers the guest returns with. A [`Scope`] plants a sentinel in the
/// frame's result word as that block begins and records the word as the block
/// ends, with whether a handler's tail-injected exec had already replaced the
/// image the frame belongs to. It is per host thread, like the observations
/// above, and sees only the guest run on the thread that holds the Scope.
#[cfg(test)]
pub(crate) mod return_result_observation {
    use std::cell::RefCell;

    use crate::GuestMemory;
    use crate::syscall::RESULT_WORD;

    /// What the block did to the result word of one syscall's frame.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) struct Observation {
        /// A handler's tail-injected exec had replaced the image before the
        /// block began.
        pub(crate) image_replaced: bool,
        /// The result the loop held for the syscall when the block began.
        pub(crate) result: i64,
        /// The frame's result word when the block ended: the sentinel if the
        /// block stored nothing there, the result if it stored the result.
        pub(crate) result_word: u64,
    }

    thread_local! {
        static SENTINEL: RefCell<Option<u64>> = const { RefCell::new(None) };
        static OBSERVATIONS: RefCell<Vec<Observation>> = const { RefCell::new(Vec::new()) };
    }

    /// Installs a sentinel on this thread until it is dropped. A new Scope
    /// starts with no observations.
    pub(crate) struct Scope {
        thread: std::thread::ThreadId,
        _same_thread: std::marker::PhantomData<std::rc::Rc<()>>,
    }

    impl Scope {
        pub(crate) fn new(sentinel: u64) -> Self {
            SENTINEL.with(|slot| *slot.borrow_mut() = Some(sentinel));
            OBSERVATIONS.with(|slot| slot.borrow_mut().clear());
            Self {
                thread: std::thread::current().id(),
                _same_thread: std::marker::PhantomData,
            }
        }

        /// The returns observed so far, in order.
        pub(crate) fn observations(&self) -> Vec<Observation> {
            OBSERVATIONS.with(|slot| slot.borrow().clone())
        }
    }

    impl Drop for Scope {
        fn drop(&mut self) {
            assert_eq!(self.thread, std::thread::current().id());
            SENTINEL.with(|slot| *slot.borrow_mut() = None);
            OBSERVATIONS.with(|slot| slot.borrow_mut().clear());
        }
    }

    fn result_word_address(frame_address: u64) -> u64 {
        frame_address + (RESULT_WORD * std::mem::size_of::<u64>()) as u64
    }

    /// Plants the sentinel in the frame's result word, as the block begins.
    pub(crate) fn begin(memory: &GuestMemory, frame_address: u64) {
        let Some(sentinel) = SENTINEL.with(|slot| *slot.borrow()) else {
            return;
        };
        memory
            .write_raw(result_word_address(frame_address), &sentinel.to_le_bytes())
            .expect("the test sentinel is written to the syscall frame");
    }

    /// Records the frame's result word, as the block ends.
    pub(crate) fn end(memory: &GuestMemory, frame_address: u64, image_replaced: bool, result: i64) {
        if SENTINEL.with(|slot| slot.borrow().is_none()) {
            return;
        }
        let mut word = [0; std::mem::size_of::<u64>()];
        memory
            .read_raw(result_word_address(frame_address), &mut word)
            .expect("the syscall frame is read after the block");
        OBSERVATIONS.with(|slot| {
            slot.borrow_mut().push(Observation {
                image_replaced,
                result,
                result_word: u64::from_le_bytes(word),
            });
        });
    }
}

/// Test-only sizes of the futures around the syscall-return signal boundary,
/// as built at their call sites (the largest seen in this process).
#[cfg(test)]
pub(crate) mod signal_future_sizes {
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;

    pub(crate) static RUN_LOOP: AtomicUsize = AtomicUsize::new(0);
    pub(crate) static FILTER_ONE: AtomicUsize = AtomicUsize::new(0);
    pub(crate) static FILTER_NEXT: AtomicUsize = AtomicUsize::new(0);
    pub(crate) static FINISH_BOUNDARY: AtomicUsize = AtomicUsize::new(0);
    pub(crate) static FINISH_WITH_PERMIT: AtomicUsize = AtomicUsize::new(0);
    pub(crate) static COMPLETE_EFFECTS: AtomicUsize = AtomicUsize::new(0);

    pub(crate) fn record<F>(slot: &AtomicUsize, future: &F) {
        slot.fetch_max(std::mem::size_of_val(future), Ordering::Relaxed);
    }
}

use crate::memory::UserMemory;
use crate::provider::LinuxEmuMemoryMap;
use crate::provider::LinuxEmuSignalControl;
use crate::provider::LinuxProvider;
use crate::provider::ProviderOutcome;
use crate::provider::ProviderRequest;
use crate::vm::CompletedBoundarySlot;
use crate::vm::CompletedSyscallBoundary;
use crate::vm::ExecCancellation;
use crate::vm::ExecImage;
use crate::vm::HandlerEntry;
use crate::vm::ProcessActionContinuation;
use crate::vm::ProcessActionOutcome;
use crate::vm::SIGNAL_SELECTIONS_PER_RETURN;
use crate::vm::SyscallExitRead;
use crate::vm::UserTrap;

const STACK_CAPACITY: usize = TOOL_STACK_SIZE as usize;

#[cfg(any(test, feature = "native-test-support"))]
pub mod native_test_support;

enum HandlerSignal {
    ParkedFatal(reverie::PreparedSignalToken),
    ParkedCancelled(reverie::ParkedSignalFailureContext),
    ParkedRetired(reverie::ParkedSignalFailureContext),
    ThreadCancelled,
    GroupExit(ExitStatus),
    ThreadRetired,
    TailInjected {
        result: std::result::Result<i64, Errno>,
        image_replaced: bool,
        process_exited: bool,
    },
    RuntimeError(Error),
}

type SharedHandlerSignal = Arc<Mutex<Option<HandlerSignal>>>;
pub(crate) type SharedChildStarts = Arc<Mutex<Vec<PendingChildStart>>>;

/// The two per-callback slots one guest thread's syscall callbacks use,
/// kept from one callback to the next instead of allocated for each.
///
/// The context holds a slot only while it is the slot's sole owner (no other
/// `Arc` or `Weak`), the slot's mutex is not poisoned, and the slot is empty:
/// [`CallbackContext::keep_handler_signal`] and
/// [`CallbackContext::keep_child_starts`] are the only ways in, and they
/// check all three. [`CallbackContext::begin`] is the only way out and removes
/// the slots. So a kept slot is indistinguishable from
/// `Arc::new(Mutex::new(empty))`: no handler outcome, child start or
/// reference that a callback, an exec, a clone, fork or vfork, a thread exit,
/// a signal delivery or a descriptor-table change produced can survive into
/// the next callback through it. Each slot is returned where the callback
/// used to drop its last reference (the handler slot as soon as the driver
/// and the guest handle are gone, the child-start slot once its starts were
/// released), so a slot that is not kept, and anything left in it, is
/// dropped at the same point as before. The context carries no other
/// state.
#[derive(Default)]
struct CallbackContext {
    handler_signal: Option<SharedHandlerSignal>,
    pending_child_starts: Option<SharedChildStarts>,
}

impl CallbackContext {
    /// Empty slots for the next callback: the kept ones, or new ones.
    fn begin(&mut self) -> (SharedHandlerSignal, SharedChildStarts) {
        (
            self.handler_signal
                .take()
                .unwrap_or_else(|| Arc::new(Mutex::new(None))),
            self.pending_child_starts
                .take()
                .unwrap_or_else(|| Arc::new(Mutex::new(Vec::new()))),
        )
    }

    /// Return a callback's handler slot once its driver and guest handle are
    /// gone. It is kept only if it is empty and this is its last reference;
    /// otherwise it is dropped here.
    fn keep_handler_signal(&mut self, handler_signal: SharedHandlerSignal) {
        self.handler_signal = keep_if_empty_and_unique(handler_signal, Option::is_none);
    }

    /// Return a callback's child-start slot once its starts were released.
    /// It is kept only if it is empty and this is its last reference;
    /// otherwise it is dropped here.
    fn keep_child_starts(&mut self, pending_child_starts: SharedChildStarts) {
        self.pending_child_starts = keep_if_empty_and_unique(pending_child_starts, Vec::is_empty);
    }
}

fn keep_if_empty_and_unique<T>(
    mut slot: Arc<Mutex<T>>,
    is_empty: impl FnOnce(&T) -> bool,
) -> Option<Arc<Mutex<T>>> {
    let kept = Arc::get_mut(&mut slot)
        .and_then(|mutex| mutex.get_mut().ok())
        .is_some_and(|value| is_empty(value));
    kept.then_some(slot)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PendingChildKind {
    ForkProcess(i32),
    ToolThread(i32),
}

pub(crate) enum PendingChildCancellation {
    NewlyCancelled {
        child: PendingChildKind,
        delivery_failed: bool,
    },
    AlreadyStarted,
    AlreadyCancelled,
}

pub(crate) struct PendingChildStart {
    child: PendingChildKind,
    start: ChildStartGate,
}

impl PendingChildStart {
    pub(crate) fn fork_process(pid: i32, start: ChildStartGate) -> Self {
        Self {
            child: PendingChildKind::ForkProcess(pid),
            start,
        }
    }

    pub(crate) fn tool_thread(tid: i32, start: ChildStartGate) -> Self {
        Self {
            child: PendingChildKind::ToolThread(tid),
            start,
        }
    }

    fn start(&self) -> std::result::Result<(), std::sync::mpsc::SendError<()>> {
        self.start.start().map(|_| ())
    }

    fn is_pending(&self) -> bool {
        self.start.is_pending()
    }

    pub(crate) fn tool_thread_gate(&self) -> Option<(i32, &ChildStartGate)> {
        match self.child {
            PendingChildKind::ToolThread(tid) => Some((tid, &self.start)),
            PendingChildKind::ForkProcess(_) => None,
        }
    }

    pub(crate) fn cancel(self) -> PendingChildCancellation {
        self.cancel_with_reason(false)
    }

    pub(crate) fn cancel_after_failure(self) -> PendingChildCancellation {
        self.cancel_with_reason(true)
    }

    fn cancel_with_reason(self, failed: bool) -> PendingChildCancellation {
        let cancelled = if failed {
            self.start.cancel_after_failure()
        } else {
            self.start.cancel()
        };
        match cancelled {
            ChildStartCancellation::NewlyCancelled { delivery_failed } => {
                PendingChildCancellation::NewlyCancelled {
                    child: self.child,
                    delivery_failed,
                }
            }
            ChildStartCancellation::AlreadyStarted => PendingChildCancellation::AlreadyStarted,
            ChildStartCancellation::AlreadyCancelled => PendingChildCancellation::AlreadyCancelled,
        }
    }
}

// AUTONOMOUS-BOT-IMPLEMENTED: Keep root syscalls that share worker state in one backend.
// TODO-HUMAN-REVIEW(PR-173): Review KVM root syscall ownership.
pub(crate) fn is_backend_owned_syscall(number: u64, thread_ownership: ThreadOwnership) -> bool {
    // `futex` ownership follows the thread's `ThreadOwnership`, so it can never
    // disagree with how that thread executes:
    //
    // * `ThreadOwnership::Tool`: every thread — root and worker alike — is
    //   registered in the Tool's (Detcore's) scheduler. `futex` must therefore
    //   route to the Tool so that a join's `FUTEX_WAIT` becomes a logical
    //   scheduler wait woken by the exiting worker's logical `CLONE_CHILD_CLEARTID`
    //   wake. Executing it as a real host futex here deadlocks: the exiting
    //   worker's wake is only simulated inside Detcore and never reaches a real
    //   host futex word, so the waiter sleeps forever.
    // * `ThreadOwnership::Host`: workers run uninstrumented outside the Tool's
    //   scheduler, so the root's futex must use the same host-backed words as
    //   those siblings and stays backend-owned.
    if number == libc::SYS_futex as u64 {
        return thread_ownership.futex_is_host_owned();
    }

    // Host-owned workers execute outside the Tool and can create descriptors
    // that the root event loop consumes. Their scalar and vectored reads must
    // therefore use the backend's shared descriptor table. Tool-owned workers,
    // however, are registered with the Tool's scheduler, so their reads must
    // reach Tool::handle_syscall_event. In particular, Detcore makes internal
    // pipes physically nonblocking while keeping them logically blocking; if
    // the backend consumes those reads itself, the implementation-only EAGAIN
    // leaks to the guest instead of entering Detcore's polling retry path.
    //
    // ppoll follows the same rule. QEMU's root event loop waits on the
    // eventfds of host-owned workers, so with host-owned workers it uses the
    // backend's translated host descriptors. With Tool-owned threads it must
    // reach the Tool like every other syscall, which injects it (the executor
    // implements ppoll); otherwise the guest's ppoll would bypass the Tool's
    // scheduling and observation entirely.
    thread_ownership.executes_on_host()
        && (number == libc::SYS_read as u64
            || number == libc::SYS_readv as u64
            || number == libc::SYS_ppoll as u64)
}

/// Executes a syscall on behalf of a KVM guest.
///
/// A full KVM backend will delegate this operation to its guest kernel. The
/// current bare-guest prototype accepts an executor explicitly so that Reverie
/// tools can use `Guest::inject` and `Guest::tail_inject` with the same contract
/// as the ptrace backend.
pub trait SyscallExecutor: Send + Sync {
    /// Executes `request` and returns its raw Linux syscall result.
    fn execute(&mut self, request: &SyscallRequest, memory: &GuestMemory) -> i64;
}

impl<F> SyscallExecutor for F
where
    F: FnMut(&SyscallRequest, &GuestMemory) -> i64 + Send + Sync,
{
    fn execute(&mut self, request: &SyscallRequest, memory: &GuestMemory) -> i64 {
        self(request, memory)
    }
}

enum InjectionCompletion {
    ThreadCancelled,
    Returns {
        syscall_result: Option<i64>,
    },
    DoesNotReturn {
        image_replaced: bool,
        process_exited: bool,
    },
}

/// Restores a callback flag, and the signal guard beside it, however
/// the future holding it ends. A Tool that drops an injection inside a
/// dequeue notification or the exec-commit hook mustn't leave the rest
/// of the callback refused.
struct CallbackGuard {
    flag: Arc<std::sync::atomic::AtomicBool>,
    signal: Option<(Arc<Mutex<SignalGuard>>, SignalGuard)>,
}

impl CallbackGuard {
    fn set(flag: &Arc<std::sync::atomic::AtomicBool>) -> Self {
        flag.store(true, std::sync::atomic::Ordering::Release);
        Self {
            flag: flag.clone(),
            signal: None,
        }
    }
}

impl Drop for CallbackGuard {
    fn drop(&mut self) {
        if let Some((cell, previous)) = &self.signal {
            *cell.lock().unwrap() = *previous;
        }
        self.flag.store(false, std::sync::atomic::Ordering::Release);
    }
}

/// A lifecycle call whose injection future was dropped before it
/// finished, as the next injection finds it.
enum InjectionLeftover {
    /// A staged fork, thread or exec, with the key and raw result of the
    /// call that staged it, because that callback is gone.
    Action {
        plan: crate::executor::StagedProcessAction,
        raw: i64,
    },
    /// A pending exit. The next call never runs.
    Exit,
    /// An action that was taken and never finished, because the Tool
    /// dropped the call where it waited. Nothing can finish it now, so
    /// the run ends by name rather than losing a fork or an exec.
    Taken,
}

// TODO-HUMAN-REVIEW(PR-192): Review awaitable KVM injection Tool context.
pub(crate) struct ToolContext<'a, T: Tool> {
    /// The process (thread-group) identity of the thread issuing the action.
    pub(crate) pid: Pid,
    /// The thread identity of the thread issuing the action. Equals `pid` for a
    /// process leader; differs for a CLONE_THREAD worker.
    pub(crate) tid: Pid,
    /// Process Tool state shared by every CLONE_THREAD worker.
    pub(crate) process_state: Arc<T>,
    pub(crate) thread_state: &'a T::ThreadState,
    // TODO-HUMAN-REVIEW(PR-235): Review shared GlobalTool ownership across KVM forks.
    pub(crate) global_state: Option<Arc<T::GlobalState>>,
    /// Borrowed: only a fork or clone that starts a worker needs its own copy.
    pub(crate) config: &'a <T::GlobalState as GlobalTool>::Config,
    pub(crate) subscriptions: Subscription,
    // TODO-HUMAN-REVIEW(PR-235): Review child release on parent handler suspension.
    pub(crate) pending_child_starts: SharedChildStarts,
}

// TODO-HUMAN-REVIEW(PR-192): Review async KVM process-action completion.
/// The KVM backend's injection adapter: what `KvmGuest` needs to serve one
/// guest callback.
///
/// The Linux syscall provider is reached through the supertraits:
/// [`LinuxProvider`] is the provider-neutral core (`execute`,
/// `take_unsupported_refusal`), and [`LinuxEmuSignalControl`] and
/// [`LinuxEmuMemoryMap`] are today's executor's own extensions (see
/// `reverie-linuxemu/src/provider.rs`). The methods declared here are backend
/// mechanics, on no provider trait: the vCPU clock and its preemption timer, CPUID
/// interception, the run's failure subscription, the adapter's signal guard,
/// the two injection admission checks, the traced-parent query behind
/// `Guest::ppid`, the descriptor fact behind `Guest::descriptor_status`, the
/// signal fact behind `Guest::signal_sets`, the link fact behind
/// `Guest::link_path`, the map fact behind `Guest::memory_map`, and the
/// completion of process actions. The trait is generic over the Tool only
/// because `complete_injection` starts child Tool instances.
trait GuestSyscallExecutor<T: Tool>:
    LinuxProvider<Context = GuestMemory, Plan = StagedProcessAction, Error = Error>
    + LinuxEmuSignalControl
    + LinuxEmuMemoryMap
{
    fn read_clock(&self) -> Result<u64>;

    /// Requests a timer event of `kind` `ticks` RCBs from the clock's value
    /// now (see `Guest::set_timer` and `Guest::set_timer_precise`). An
    /// adapter whose run delivers no timer events refuses.
    fn request_timer(
        &mut self,
        _ticks: u64,
        _kind: crate::preemption_timer::TimerKind,
    ) -> Result<()> {
        Err(Error::GuestClock(
            "preemption timer: this execution delivers no timer events".to_owned(),
        ))
    }

    /// Cancels the outstanding timer request: another event is about to be
    /// delivered to the Tool.
    fn cancel_timer(&mut self) {}

    /// The error that ends the run for a refused injection of `request`, if
    /// this adapter's refusals end it (see `ProcessExecutionContext::Timer`).
    /// None means the refusal returns `ENOSYS` to the Tool, as before.
    fn terminal_injection_refusal(&self, _request: &SyscallRequest) -> Option<Error> {
        None
    }

    fn has_cpuid_interception(&self) -> bool {
        false
    }

    fn failure_subscription(&self) -> Option<crate::failure::FailureSubscription> {
        None
    }

    fn signal_guard_cell(&self) -> Option<Arc<Mutex<SignalGuard>>> {
        None
    }

    fn set_signal_guard(&mut self, _guard: SignalGuard) -> SignalGuard {
        SignalGuard::Ordinary
    }

    fn ordinary_injection_allowed(&self, _request: &SyscallRequest) -> bool {
        true
    }

    fn tail_injection_allowed(&self, _request: &SyscallRequest) -> bool {
        true
    }

    /// How this executor spells the pidfd self sentinels
    /// ([`reverie::pidfd_self`]). An executor states it; one that does not,
    /// such as a caller-supplied executor, is unknown.
    fn pidfd_self_spelling(&self) -> reverie::PidfdSelfSpelling {
        reverie::PidfdSelfSpelling::Unknown
    }

    /// Stages a segment base that a provider's `SegmentBase` outcome
    /// reported, for the next return to the guest. An adapter that cannot
    /// apply one refuses: it ends the run rather than dropping the base.
    fn stage_segment(&mut self, _segment: SegmentBase, _base: u64) -> Result<()> {
        Err(Error::UnexpectedVcpuExit(
            "this KVM adapter cannot apply a segment base".to_owned(),
        ))
    }

    // TODO-HUMAN-REVIEW(PR-235): Review virtual process ancestry exposed to Tool handlers.
    /// The traced parent of the issuing task: the task the Tool treats as
    /// this task's parent in the traced process tree, reported to the Tool as
    /// `Guest::ppid`. `None` for the Tool's root task, which is how the Tool
    /// recognises the root, and for an adapter that tracks no tree.
    ///
    /// This is not Linux `getppid(2)`: the root's `getppid` is its namespace
    /// parent (1, or 0 for the container init), and an orphan's `getppid`
    /// changes to the reaper when it is reparented, while this query keeps
    /// the fork-time parent, as the ptrace backend's `Guest::ppid` does.
    fn traced_parent(&self) -> Option<Pid> {
        None
    }

    /// The stack pointer the issuing task's current image started with, at
    /// its argc, which the loader laid out before the image's first
    /// instruction (`Guest::initial_stack_pointer`). `None` for an adapter
    /// that loaded no image.
    fn initial_stack_pointer(&self) -> Option<u64> {
        None
    }

    /// The issuing task's `Guest::descriptor_status(fd)`. An adapter whose
    /// provider keeps no descriptor table of its own, such as a
    /// caller-supplied executor, does not provide it.
    fn descriptor_status(
        &self,
        _fd: i32,
    ) -> std::result::Result<reverie::DescriptorStatus, reverie::FactError> {
        Err(reverie::FactError::NotProvided)
    }

    /// The issuing task's `Guest::signal_sets(tid)`. An adapter whose
    /// provider keeps no signal state of its own, such as a caller-supplied
    /// executor, does not provide it.
    fn signal_sets(
        &self,
        _tid: Pid,
    ) -> std::result::Result<reverie::SignalSets, reverie::FactError> {
        Err(reverie::FactError::NotProvided)
    }

    /// The creation mask of the requested guest thread, if available.
    fn task_umask(&self, _tid: Pid) -> std::result::Result<u16, reverie::FactError> {
        Err(reverie::FactError::NotProvided)
    }

    /// The issuing task's `Guest::link_path(tid, link)`. An adapter whose
    /// provider keeps no descriptor table, image or working directory of its
    /// own, such as a caller-supplied executor, does not provide it.
    fn link_path(
        &self,
        _tid: Pid,
        _link: reverie::PathLink,
    ) -> std::result::Result<reverie::LinkPath, reverie::FactError> {
        Err(reverie::FactError::NotProvided)
    }

    /// The issuing task's `Guest::memory_map(tid)`. An adapter whose provider
    /// keeps no record of the address space, such as a caller-supplied
    /// executor, does not provide it.
    fn memory_map(&self, _tid: Pid) -> std::result::Result<reverie::MemoryMap, reverie::FactError> {
        Err(reverie::FactError::NotProvided)
    }

    /// The issuing task's `Guest::memory_map_overlaps(tid, start, end)`:
    /// by default, from [`Self::memory_map`], as the trait's own default.
    fn memory_map_overlaps(
        &self,
        tid: Pid,
        start: u64,
        end: u64,
    ) -> std::result::Result<bool, reverie::FactError> {
        if end <= start {
            return Ok(false);
        }
        Ok(self.memory_map(tid)?.overlaps(start, end))
    }

    /// [`Self::complete_injection`]'s answer, when it is known at once without
    /// awaiting anything, so that the common injection, one that staged no
    /// process action, is completed without the boxed future and the
    /// [`ToolContext`] that `complete_injection` costs. `None` defers to
    /// `complete_injection`, which then runs exactly as it would have. An
    /// adapter that answers here answers exactly what `complete_injection`
    /// would have, with the same effects.
    fn complete_injection_now(
        &mut self,
        _plan: Option<&crate::executor::StagedProcessAction>,
    ) -> Option<InjectionCompletion> {
        None
    }

    /// Whether the process action the last injection staged is an exec, which
    /// can no longer fail: `KvmGuest::inject` then calls the Tool's
    /// `handle_exec_commit` before [`Self::complete_injection`] replaces the
    /// image. An adapter that stages no exec answers false.
    fn staged_exec(&self) -> bool {
        false
    }

    /// What an earlier dropped call left behind, if anything. `inject`
    /// finishes it before its own call runs.
    fn leftover(&self) -> Option<InjectionLeftover> {
        None
    }

    fn ordinary_guard(&self) -> bool {
        true
    }

    /// Opens this callback's lifecycle record before admission. An
    /// adapter that records nothing, such as a caller-supplied executor,
    /// answers `None`. An ordinary call still gets a place.
    fn begin_lifecycle_call(
        &mut self,
        _request: &SyscallRequest,
        _memory: &GuestMemory,
    ) -> Option<crate::executor::LifecycleGuard> {
        None
    }

    /// Names how the innermost call ends if it never runs.
    fn set_lifecycle_ending(&self, _ending: reverie::provider::lifecycle::CallClose) {}

    fn complete_injection<'a>(
        &'a mut self,
        _context: ToolContext<'a, T>,
        _plan: Option<crate::executor::StagedProcessAction>,
    ) -> Pin<Box<dyn Future<Output = Result<InjectionCompletion>> + Send + 'a>>
    where
        T: 'a,
    {
        Box::pin(async {
            Ok(InjectionCompletion::Returns {
                syscall_result: None,
            })
        })
    }
}

struct DirectSyscallExecutor<'a> {
    executor: &'a mut dyn SyscallExecutor,
    vcpu: &'a crate::clock::CountedVcpu,
}

/// The second, trivial [`LinuxProvider`]: it passes each request to a
/// caller-supplied [`SyscallExecutor`] and returns its raw result. It models
/// no process ancestry and records no refusals, and it takes every
/// [`LinuxEmuSignalControl`] and [`LinuxEmuMemoryMap`] default, so it refuses
/// the executor's signal parking protocol and reports no heap. That is what
/// it has always answered; it shows that `KvmGuest::inject` works with a
/// provider other than the static-ELF executor. It is bound to no task
/// table, so it does not check the issuing task it is given.
#[reverie::provider]
impl LinuxProvider for DirectSyscallExecutor<'_> {
    type Context = GuestMemory;
    type Plan = crate::executor::StagedProcessAction;
    type Error = crate::Error;

    async fn execute(
        &mut self,
        _task: reverie::Tid,
        request: &ProviderRequest,
        memory: &mut GuestMemory,
    ) -> Result<ProviderOutcome> {
        let request = SyscallRequest::from_provider(request);
        Ok(ProviderOutcome::Return(
            self.executor.execute(request, memory),
        ))
    }
}

impl LinuxEmuSignalControl for DirectSyscallExecutor<'_> {}

impl LinuxEmuMemoryMap for DirectSyscallExecutor<'_> {}

impl<T: Tool> GuestSyscallExecutor<T> for DirectSyscallExecutor<'_> {
    fn read_clock(&self) -> Result<u64> {
        self.vcpu.read_clock()
    }
}

/// What the signal selection at a user boundary after a timer event did (see
/// `KvmBackend::deliver_signal_at_timer_boundary`).
enum UserBoundarySignal {
    /// Nothing is left to do there: a signal was delivered, or none is
    /// eligible.
    Settled,
    /// An eligible signal waits: KVM still has an exception to inject first.
    Deferred,
    /// The signal or its hook ended the thread or its group: the thread's
    /// Tool loop returns this exit.
    Finished(ToolProcessExit),
}

/// How the guest enters the handlers of the frames a return to user mode
/// builds after its first, and what their signals' hooks are shown (see
/// `KvmBackend::deliver_stacked_signals_with_tool`).
#[derive(Clone, Copy, Debug)]
enum StackedFrames {
    /// Through the syscall frame at `frame_address`, at a syscall's or
    /// rt_sigreturn's return. A hook sees `syscall_number` as orig_rax and no
    /// segment registers, as the first frame's hook did.
    SyscallReturn {
        frame_address: u64,
        syscall_number: u64,
    },
    /// At a user instruction boundary, with the vCPU's registers: an
    /// unstarted clone, a timer event's boundary, or a fault's once the
    /// fault's frame has resumed the vCPU in user mode. A hook sees orig_rax
    /// -1 and the user segment registers.
    UserBoundary,
}

/// What `KvmBackend::deliver_stacked_signals_with_tool` left.
enum StackedSignals {
    /// No eligible signal is left, or the Tool authorized no selection: the
    /// guest enters the last frame's handler.
    Settled,
    /// A selected signal's default action, or the SIGSEGV that a frame it
    /// could not build forces, ended the thread or its group: the caller
    /// handles this exit as one taken at its own boundary.
    Exited(ProcessExit),
    /// A signal's hook ended the thread or its group: the thread's Tool loop
    /// returns this exit.
    Finished(ToolProcessExit),
}

/// How an instruction-boundary callback ended (see
/// `KvmBackend::run_tool_instruction_callback`).
enum InstructionCallback {
    /// The guest resumes from the boundary.
    Resumed,
    /// The callback ended the thread or its group: the thread's Tool loop
    /// returns this exit.
    Finished(ToolProcessExit),
}

/// The boundary variants lend the completed boundary rather than own it:
/// its owner (a syscall callback's capture slot, or a signal callback's
/// local) outlives the executor that holds this context, and a returning
/// process action copies it only when it runs one.
#[derive(Clone)]
enum ProcessExecutionContext<'a> {
    InitialExec(SyscallRequest),
    InitialExecCompleted,
    Lifecycle,
    Instruction,
    /// `Tool::handle_timer_event`, at a user instruction boundary or at the
    /// return of a syscall that made no Tool callback. It admits what
    /// `Instruction` admits, but a refused injection, including a signal-mask
    /// change that would make a pending signal deliverable, ends the run with
    /// `Error::TimerCallbackInjectionUnsupported` rather than returning an
    /// errno the Tool could take for an ordinary failure.
    Timer,
    /// A signal's callback at a user instruction boundary, where the vCPU has
    /// live user registers and there is no syscall transport: before an
    /// unstarted clone's first instruction, or after a timer event's callback
    /// there (see `KvmBackend::deliver_signal_at_timer_boundary`).
    UserInstructionSignal,
    SignalBoundary(&'a CompletedSyscallBoundary),
    FaultBoundary(Box<UserTrap>),
    SyscallBoundary(&'a CompletedSyscallBoundary),
    /// A syscall the guest itself issued, with no Tool callback. It isn't
    /// an injection, so callback admission doesn't apply.
    GuestSyscall,
}

impl ProcessExecutionContext<'_> {
    fn has_resumable_signal_boundary(&self) -> bool {
        // These contexts carry an exact user continuation for a signal frame.
        // Lifecycle and initial-exec callbacks have no such transport.
        matches!(
            self,
            Self::SignalBoundary(_)
                | Self::FaultBoundary(_)
                | Self::SyscallBoundary(_)
                | Self::UserInstructionSignal
        )
    }

    fn tail_injection_allowed(&self, request: &SyscallRequest) -> bool {
        if matches!(self, Self::Instruction | Self::Timer) {
            // Terminal exits do not need a syscall return frame. Every other
            // tail still requires a transport that can consume its result.
            return injection_is_explicit_exit(request);
        }
        !matches!(
            self,
            Self::SignalBoundary(_) | Self::FaultBoundary(_) | Self::UserInstructionSignal
        )
    }

    fn ordinary_injection_allowed(&self, request: &SyscallRequest) -> bool {
        if matches!(self, Self::Instruction | Self::Timer) && injection_is_explicit_exit(request) {
            // inject() itself is nonreturning once the real exit is staged;
            // tail_inject() uses that same path and both executor preflights.
            return true;
        }
        if matches!(
            self,
            Self::UserInstructionSignal | Self::Instruction | Self::Timer
        ) {
            // There is a real user continuation, but no consumed syscall
            // transport to restore after an injected process action.
            return !injection_can_be_nonreturning(request)
                && !matches!(
                    request.number() as libc::c_long,
                    libc::SYS_fork | libc::SYS_vfork | libc::SYS_clone | libc::SYS_clone3
                );
        }
        !matches!(self, Self::SignalBoundary(_) | Self::FaultBoundary(_))
            || !injection_can_be_nonreturning(request)
    }

    fn injected_signal_allowed(&self, request: &SyscallRequest) -> bool {
        !signal_request_requires_return_frame(request)
            || matches!(
                self,
                Self::SignalBoundary(_)
                    | Self::SyscallBoundary(_)
                    | Self::FaultBoundary(_)
                    | Self::UserInstructionSignal
            )
    }

    /// The run-ending error for a refused injection of `request`, in the one
    /// context whose refusals end the run: a timer event's callback.
    fn terminal_injection_refusal(&self, request: &SyscallRequest) -> Option<Error> {
        matches!(self, Self::Timer).then(|| Error::TimerCallbackInjectionUnsupported {
            syscall: request.number(),
        })
    }
}

/// Refuses, with `EINVAL`, a run whose Tool requires process signal control
/// (see [`Tool::requires_signal_control`]) but did not take the control this
/// backend offered it. Such a run would otherwise reach its first guest hook
/// with the capability present and nothing controlling it, so the backend
/// stops it before any Tool or thread is constructed. An installation error is
/// returned unchanged, keeping its original cause.
fn require_offered_signal_control<T: Tool>(
    config: &<T::GlobalState as GlobalTool>::Config,
    installed: std::result::Result<reverie::BackendSignalControlMode, reverie::Error>,
) -> std::result::Result<reverie::BackendSignalControlMode, reverie::Error> {
    let mode = installed?;
    if T::requires_signal_control(config)
        && mode != reverie::BackendSignalControlMode::ToolControlled
    {
        return Err(Errno::EINVAL.into());
    }
    Ok(mode)
}

fn injection_is_explicit_exit(request: &SyscallRequest) -> bool {
    matches!(
        request.number() as libc::c_long,
        libc::SYS_exit | libc::SYS_exit_group
    )
}

/// Returns whether a successful injected syscall can abandon the current Tool
/// handler instead of producing an ordinary scalar result.
fn injection_can_be_nonreturning(request: &SyscallRequest) -> bool {
    match request.number() {
        number
            if number == libc::SYS_execve as u64
                || number == libc::SYS_execveat as u64
                || number == libc::SYS_exit as u64
                || number == libc::SYS_exit_group as u64 =>
        {
            true
        }
        number if number == libc::SYS_kill as u64 || number == libc::SYS_tkill as u64 => {
            request.args()[1] == libc::SIGKILL as u64
        }
        number if number == libc::SYS_tgkill as u64 => request.args()[2] == libc::SIGKILL as u64,
        number if number == libc::SYS_rt_sigqueueinfo as u64 => {
            request.args()[1] == libc::SIGKILL as u64
        }
        number if number == libc::SYS_rt_tgsigqueueinfo as u64 => {
            request.args()[2] == libc::SIGKILL as u64
        }
        _ => false,
    }
}

/// Returns whether an injected request is the already-installed initial exec.
///
/// Tools may forward the synthetic `execve` unchanged, or use Reverie's
/// canonical `From<Execve> for Execveat` conversion. Only those two exact
/// requests are equivalent: accepting any other `execveat` would suppress a
/// real image replacement requested by the tool.
fn matches_initial_exec(expected: &SyscallRequest, request: &SyscallRequest) -> bool {
    if expected.number() != libc::SYS_execve as u64 || expected.args()[3..] != [0, 0, 0] {
        return false;
    }
    if expected == request {
        return true;
    }

    let [path, argv, envp, _, _, _] = *expected.args();
    request.number() == libc::SYS_execveat as u64
        && *request.args() == [libc::AT_FDCWD as u64, path, argv, envp, 0, 0]
}

fn signal_request_requires_return_frame(request: &SyscallRequest) -> bool {
    let signal = match request.number() {
        number if number == libc::SYS_kill as u64 || number == libc::SYS_tkill as u64 => {
            request.args()[1]
        }
        number if number == libc::SYS_tgkill as u64 => request.args()[2],
        number if number == libc::SYS_rt_sigqueueinfo as u64 => request.args()[1],
        number if number == libc::SYS_rt_tgsigqueueinfo as u64 => request.args()[2],
        _ => 0,
    };
    // Signal zero is an existence/permission probe and cannot create pending
    // delivery, so it is safe in lifecycle callbacks without a return frame.
    signal != 0
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SignalGuard {
    Ordinary,
    Observation,
    DequeueNotification,
}

struct StaticElfSyscallExecutor<'a> {
    backend: &'a mut KvmBackend,
    executor: &'a mut ElfExecutor,
    memory: GuestMemory,
    process_context: ProcessExecutionContext<'a>,
    last_result: Option<i64>,
    // Exact request/result pair for zero-effect original-read observation.
    // Invalidated by every attempted injected execution, including refusals.
    polled_read_attempt: Option<(SyscallRequest, i64)>,
    process_completed: &'a mut bool,
    callback_site: Option<reverie::CallbackSignalSite>,
    original_syscall: Option<SyscallRequest>,
    signal_guard: Arc<Mutex<SignalGuard>>,
}

impl Drop for StaticElfSyscallExecutor<'_> {
    fn drop(&mut self) {
        if matches!(
            self.process_context,
            ProcessExecutionContext::SyscallBoundary(_)
        ) && self.original_syscall.is_some_and(|request| {
            matches!(
                request.number() as libc::c_long,
                libc::SYS_execve | libc::SYS_execveat
            )
        }) && let Some(site) = self.callback_site
        {
            self.executor.retire_parent_death_exec(site);
        }
    }
}

impl StaticElfSyscallExecutor<'_> {
    /// Whether this thread's group has exited, or this worker was cancelled
    /// (by the group exit, an exec or a peer's failure). Either way no call
    /// may run for it any more: the vCPU loop makes the same check before it
    /// enters the guest again, and the copy and park paths make it too. Both
    /// halves are needed. A worker sees its own cancellation, but the root
    /// thread is never marked cancelled, and sees only the group's committed
    /// exit status. The thread that issues `exit_group` is not affected by
    /// its own call: the status is published only after its callback returns.
    fn thread_ended_by_its_group(&self) -> bool {
        self.backend.guest_thread_is_cancelled()
            || self.backend.guest_thread_group_exit_status().is_some()
    }

    /// How an injection that staged no process action completes: it does not
    /// return when it left an exit pending, and returns its own result
    /// otherwise.
    fn completion_without_action(&self) -> InjectionCompletion {
        if self.executor.has_pending_exit() {
            InjectionCompletion::DoesNotReturn {
                image_replaced: false,
                process_exited: true,
            }
        } else {
            InjectionCompletion::Returns {
                syscall_result: None,
            }
        }
    }
}

/// Converts the executor's two dispositional errors into the provider
/// outcomes that replaced them: a cancelled blocking read
/// ([`Error::TerminalReadCancelled`]) becomes [`ProviderOutcome::Cancelled`],
/// and a child wait that observed its own thread group's committed exit
/// ([`Error::ChildWaitGroupExit`]) becomes
/// [`ProviderOutcome::ThreadGroupExited`]. Only the exact, unwrapped variants
/// convert. Any other error is returned unchanged, including one of these two
/// wrapped with cleanup errors, which `KvmGuest::inject` reports as a run
/// failure as it always has.
fn provider_disposition(error: Error) -> Result<ProviderOutcome> {
    match error {
        Error::TerminalReadCancelled => Ok(ProviderOutcome::Cancelled),
        Error::ChildWaitGroupExit { status } => Ok(ProviderOutcome::ThreadGroupExited { status }),
        error => Err(error),
    }
}

/// Today's executor (LinuxEmu) as the run's [`LinuxProvider`].
///
/// KVM- and executor-specific facts that the provider-neutral trait does not
/// state:
///
/// - This adapter is the short-lived per-callback handle; the provider state
///   is the run's [`ElfExecutor`] state it borrows. The executor's lock order
///   is file table, then transaction, then lifecycle, then process, then
///   thread.
/// - The per-call context is the KVM guest arena ([`GuestMemory`]) itself
///   rather than a provider-neutral context object, because
///   [`crate::provider_memory::GuestMemoryAccess`] lends operands through a
///   generic associated type and so cannot yet be a trait object. The
///   executor only reads it through a shared reborrow.
/// - The adapter is bound to one task's executor. `execute` checks that the
///   issuing task is that executor's task and returns an error otherwise,
///   before it changes any state.
/// - `execute` never awaits. It runs the executor synchronously on the
///   vCPU's host thread, which a blocking read still blocks, exactly as when
///   the method was synchronous, and so its future completes on the first
///   poll.
/// - `Return`, `Process`, `SegmentBase`, `Cancelled` and `ThreadGroupExited`
///   are produced. `Process` reports that a successful call left a process
///   action (fork, clone, exec) staged in the executor. `complete_injection`
///   takes it from there and carries it out, and on any path that does not
///   complete the action keeps the executor's lifecycle. `SegmentBase`
///   carries the FS/GS base `arch_prctl` set; `KvmGuest::inject` stages it in
///   the backend's slot through `GuestSyscallExecutor::stage_segment`, and
///   the vCPU loop applies it. `Cancelled` and `ThreadGroupExited` come from
///   the executor's dispositional errors through [`provider_disposition`].
///   `Cancelled` also answers, without running the call, any call made after
///   the caller's thread group has exited or after the caller was cancelled
///   (see `thread_ended_by_its_group`). For a call made after that exit or
///   cancellation is published, this is the thread death Linux supplies: the
///   call does not return, so a callback that keeps injecting cannot outlive
///   the group. A call that has already started is not covered: one blocking
///   in a host call is ended only by the interrupt signal, and that wake can
///   be lost (https://github.com/rrnewton/hermit/issues/4823). A
///   staged exit is still left in the executor's side channel, consumed
///   after `execute` by the vCPU loop. Guest-issued calls cross this
///   adapter too, without callback admission; their loop then takes
///   process actions from the executor itself.
/// - `execute` still performs three backend admission checks before the
///   executor sees the request (the signal guard and prepared-signal state,
///   the lifecycle signal-mask preflight, and whether the callback context
///   can carry an injected signal), and it completes the synthetic initial
///   exec itself. The first and third answer a refused injection with
///   `-ENOSYS`; the signal-mask preflight answers `-ENOSYS` when the new mask
///   would make a pending signal deliverable, and otherwise may return the
///   real errno `rt_sigprocmask` gives for its arguments (for example
///   `-EFAULT` or `-EINVAL`). None of them records a refusal. Only the first
///   is duplicated by `KvmGuest::inject`'s ordinary admission check, as a
///   fail-closed backstop. Moving them to the backend side is left to a later
///   step so that this one changes no result.
/// - The executor does not yet meet the error model's refusal rule
///   everywhere. It records a typed refusal for a non-leader
///   `execve`/`execveat` (`NonLeaderExec`), `flock` (`Flock`), the signal
///   deliveries it cannot make (`Signal`), `setsid` and `setpgid`
///   (`ProcessGroups`), `seccomp` (`Seccomp`), the calls Detcore decides
///   on every backend (`ToolDecided`, listed in `TOOL_DECIDED_SYSCALLS`,
///   in a tool-hosted composition), and, in a standalone composition, a
///   known Linux call no core arm or extension answered
///   (`UnimplementedSyscall`). Other unsupported requests (`rseq`,
///   unsupported `fcntl` commands and `prctl` options, among others)
///   answer a bare `-ENOSYS` without a refusal, as do the admission
///   checks above. An absent refusal therefore does not establish that a
///   request was supported.
/// - The clock reads, `getrandom` and the random devices go to the host.
///   `uname` answers the run's configured identity instead. The
///   executor still makes up some values a guest sees: the synthetic `/proc`
///   files, and its signal model's decisions, which
///   Detcore owns too and which are scheduled for deletion; and a fixed
///   identity persona that Detcore passes through: getgroups' fixed group
///   list, the capability sets of `capget`/`capset`, and `prctl`
///   `PR_CAPBSET_READ` up to a fixed last capability.
#[reverie::provider]
impl LinuxProvider for StaticElfSyscallExecutor<'_> {
    type Context = GuestMemory;
    type Plan = crate::executor::StagedProcessAction;
    type Error = crate::Error;

    fn try_execute_sync(
        &mut self,
        task: reverie::Tid,
        request: &ProviderRequest,
        memory: &mut GuestMemory,
    ) -> reverie::provider::SyncStep<crate::executor::StagedProcessAction, crate::Error> {
        reverie::provider::SyncStep::Ready(self.execute_sync(task, request, memory))
    }

    async fn execute(
        &mut self,
        task: reverie::Tid,
        request: &ProviderRequest,
        memory: &mut GuestMemory,
    ) -> Result<ProviderOutcome> {
        self.execute_sync(task, request, memory)
    }

    fn take_unsupported_refusal(&mut self) -> Option<reverie::UnsupportedRefusal> {
        self.executor.take_unsupported_refusal()
    }
}

impl StaticElfSyscallExecutor<'_> {
    fn execute_sync(
        &mut self,
        task: reverie::Tid,
        request: &ProviderRequest,
        memory: &mut GuestMemory,
    ) -> Result<ProviderOutcome> {
        #[cfg(test)]
        crate::lifecycle_contract_tests::provider_entry(request.number());
        // This adapter is bound to one task's executor, so a call for any
        // other task is a broken backend invariant, never a syscall result.
        // Every KvmGuest is built with the tid its executor was created with
        // (root, fork and vfork children, and thread children), and an
        // executor's tid never changes afterwards: exec keeps it, and a
        // non-leader exec, where Linux would change the tid, is refused in
        // ElfExecutor before any process action. Whoever implements that
        // exec must move both ids together, or this check fails loudly.
        if task.as_raw() != self.executor.task_tid() {
            return Err(crate::Error::UnexpectedVcpuExit(format!(
                "KVM provider called for task {} on the executor of task {}",
                task.as_raw(),
                self.executor.task_tid(),
            )));
        }
        let request = SyscallRequest::from_provider(request);
        self.polled_read_attempt = None;
        // A refusal left by a syscall the guest issued without an injection
        // describes that syscall, not this one.
        let _stale = self.executor.take_unsupported_refusal();
        let guest = matches!(self.process_context, ProcessExecutionContext::GuestSyscall);
        if !guest && !self.signal_injection_allowed(request) {
            self.executor
                .set_lifecycle_ending(reverie::provider::lifecycle::CallClose::Refused(
                    reverie::provider::lifecycle::RefusalReason::NotAllowedInCallback,
                ));

            // KvmGuest performs the same check before dispatch. Keep the
            // production executor fail-closed as well: a future Guest caller
            // must not execute an irreversible transition and only then learn
            // that SignalBoundary cannot resume its Tool hook.
            if let Some(error) = self.process_context.terminal_injection_refusal(request) {
                return Err(error);
            }
            return Ok(ProviderOutcome::Return(
                -(i64::from(Errno::ENOSYS.into_raw())),
            ));
        }
        if matches!(
            self.process_context,
            ProcessExecutionContext::Lifecycle
                | ProcessExecutionContext::Instruction
                | ProcessExecutionContext::Timer
        ) && let Some(result) = self
            .executor
            .lifecycle_signal_mask_preflight(request, &ProviderMemory(memory))
        {
            // The preflight answers ENOSYS only for a valid mask change that
            // would make a pending signal deliverable, which these contexts
            // cannot deliver; malformed arguments get their own EINVAL or
            // EFAULT. A timer callback ends the run on that refusal.
            if result == -i64::from(Errno::ENOSYS.into_raw())
                && let Some(error) = self.process_context.terminal_injection_refusal(request)
            {
                return Err(error);
            }
            return Ok(ProviderOutcome::Return(result));
        }
        if !guest && !self.process_context.injected_signal_allowed(request) {
            self.executor
                .set_lifecycle_ending(reverie::provider::lifecycle::CallClose::Refused(
                    reverie::provider::lifecycle::RefusalReason::NotAllowedInCallback,
                ));

            // A successful injected self-signal would become pending, but a
            // lifecycle callback has no transported userspace context in which
            // to run the structured hook or build a signal frame. Refuse before
            // mutating pending state instead of delaying it to another syscall.
            if let Some(error) = self.process_context.terminal_injection_refusal(request) {
                return Err(error);
            }
            return Ok(ProviderOutcome::Return(
                -(i64::from(Errno::ENOSYS.into_raw())),
            ));
        }
        // AUTONOMOUS-BOT-IMPLEMENTED
        // TODO-HUMAN-REVIEW(PR-233): Review synthetic initial exec completion.
        if matches!(
            &self.process_context,
            ProcessExecutionContext::InitialExec(expected)
                if matches_initial_exec(expected, request)
        ) {
            if self.executor.parent_death_enrolled() {
                return Err(crate::Error::ParentDeathSignal {
                    operation: "enrolled synthetic initial exec has no original image authority",
                    errno: libc::ENOSYS,
                });
            }
            self.last_result = Some(0);
            self.process_context = ProcessExecutionContext::InitialExecCompleted;
            return Ok(ProviderOutcome::Return(0));
        }
        if !guest && self.thread_ended_by_its_group() {
            self.executor
                .set_lifecycle_ending(reverie::provider::lifecycle::CallClose::Refused(
                    reverie::provider::lifecycle::RefusalReason::AlreadyEnding,
                ));
            // Linux kills every other thread of a group that is exiting or
            // execing, and a syscall such a thread makes after that point never
            // returns to the caller. Answer the same for a call made after the
            // exit (or the exec, or a peer's failure) is published, before the
            // call runs, so a callback that keeps injecting, such as a retry
            // loop polling for an event that will never come, cannot keep this
            // thread alive and hold up the group's exit. KvmGuest::inject
            // turns Cancelled into this thread's cancellation, which retires it
            // with the group's exit status when there is one. This check does
            // not reach a call that has already started: one blocking in a host
            // call is ended only by the interrupt signal, and that wake can be
            // lost (https://github.com/rrnewton/hermit/issues/4823).
            return Ok(ProviderOutcome::Cancelled);
        }
        // Whether an action was already staged before this call, by an earlier
        // call whose completion did not run.
        let action_staged_before = self.executor.has_process_action();
        let result = self
            .backend
            .execute_static_elf_syscall(self.executor, request, memory);
        let result = match result {
            Ok(result) => result,
            // As before, neither a disposition nor an error records a result
            // or a polled-read attempt.
            Err(error) => return provider_disposition(error),
        };
        self.last_result = Some(result);
        if self.executor.has_pending_exit()
            && let Some(exit) = self.executor.commit_exit()
        {
            return Ok(ProviderOutcome::Exited { group: exit.group, status: exit.status });
        }
        self.polled_read_attempt = Some((*request, result));
        // A base staged by arch_prctl goes to the backend in the outcome: the
        // backend used to read it from the executor later in the same
        // callback, and no call reaches the executor in between. Only a
        // successful call stages one, and no call that stages one also stages
        // a process action; an action staged by an earlier call stays in the
        // executor either way, under its own key, for the next injection
        // to finish before its own call runs.
        if let Some((segment, base)) = self.executor.take_segment() {
            return Ok(ProviderOutcome::SegmentBase {
                result,
                register: segment.into(),
                base,
            });
        }
        // A successful call that staged a process action (none was staged
        // before it, one is now) reports it as a Process outcome. The action
        // itself stays in the executor, and complete_injection takes it from
        // there exactly where it always has, so on any path where completion
        // does not run (an early return, an error, or a dropped callback) the
        // action keeps the executor's lifecycle. An action staged by an
        // earlier call produces no token, and completion won't take it:
        // the next injection finishes it first, under its own key.
        // See StagedProcessAction.
        if raw_to_result(result).is_ok()
            && !action_staged_before
            && self.executor.has_process_action()
        {
            return Ok(ProviderOutcome::Process {
                result,
                plan: StagedProcessAction::staged(self.executor.staged_call_key()),
            });
        }
        Ok(ProviderOutcome::Return(result))
    }
}

impl LinuxEmuSignalControl for StaticElfSyscallExecutor<'_> {
    fn prepare_signal_effects(&mut self) -> std::result::Result<(), Errno> {
        self.executor.reserve_signal_effects(64)
    }

    fn defer_signal_delivery(&mut self, event: SignalEvent) -> std::result::Result<(), Errno> {
        if *self.signal_guard.lock().unwrap() == SignalGuard::DequeueNotification {
            return Err(Errno::ENOSYS);
        }
        if self.process_context.has_resumable_signal_boundary() {
            self.executor.defer_signal_delivery(event)
        } else {
            Err(Errno::ENOSYS)
        }
    }

    fn queue_child_exit_signal(&mut self, event: SignalEvent) -> reverie::ChildExitSignalOutcome {
        if *self.signal_guard.lock().unwrap() == SignalGuard::DequeueNotification {
            return reverie::ChildExitSignalOutcome::RejectedBeforeCommit {
                kind: reverie::ChildExitSignalErrorKind::Unsupported,
                errno: Errno::ENOSYS,
            };
        }
        if self.process_context.has_resumable_signal_boundary() {
            self.executor.queue_child_exit_signal(event)
        } else {
            reverie::ChildExitSignalOutcome::RejectedBeforeCommit {
                kind: reverie::ChildExitSignalErrorKind::Unsupported,
                errno: Errno::ENOSYS,
            }
        }
    }

    fn queue_process_alarm_signal(
        &mut self,
        event: SignalEvent,
    ) -> reverie::ProcessAlarmSignalOutcome {
        if *self.signal_guard.lock().unwrap() == SignalGuard::DequeueNotification {
            return reverie::ProcessAlarmSignalOutcome::RejectedBeforeCommit {
                kind: reverie::ProcessAlarmSignalErrorKind::Unsupported,
                errno: Errno::ENOSYS,
            };
        }
        // Opted-in timer Tools require the exact original boundary and ledger.
        // Preserve the existing primitive contexts for unopted Tools.
        if self.executor.signal_dequeues_enabled() && self.current_parked_site().is_none() {
            return reverie::ProcessAlarmSignalOutcome::RejectedBeforeCommit {
                kind: reverie::ProcessAlarmSignalErrorKind::Unsupported,
                errno: Errno::ENOSYS,
            };
        }
        // Process actions may consume and restore this transport. This bounded
        // primitive requires the callback's original, unconsumed boundary.
        if *self.process_completed {
            return reverie::ProcessAlarmSignalOutcome::RejectedBeforeCommit {
                kind: reverie::ProcessAlarmSignalErrorKind::Unsupported,
                errno: Errno::ENOSYS,
            };
        }
        if self.process_context.has_resumable_signal_boundary() {
            if let Some(site) = self.current_parked_site()
                && let Err(errno) = self.executor.retain_parked_effects(site)
            {
                return reverie::ProcessAlarmSignalOutcome::RejectedBeforeCommit {
                    kind: reverie::ProcessAlarmSignalErrorKind::Backend,
                    errno,
                };
            }
            let outcome = self.executor.queue_process_alarm_signal(event);
            self.executor.retain_signal_publication(outcome);
            outcome
        } else {
            reverie::ProcessAlarmSignalOutcome::RejectedBeforeCommit {
                kind: reverie::ProcessAlarmSignalErrorKind::Unsupported,
                errno: Errno::ENOSYS,
            }
        }
    }

    fn signal_controlled(&self) -> bool {
        self.executor.signal_controlled()
    }

    fn finish_parked_delivery(&mut self) {
        self.executor.finish_parked_delivery();
    }

    fn signal_task_identity(&self) -> Option<reverie::SignalTaskIdentity> {
        self.executor.signal_task_identity()
    }

    fn begin_signal_callback(&mut self) -> Option<reverie::CallbackSignalSite> {
        // Only the driver's dequeue/structured-signal reborrows supply a site.
        // They consume the same operation's ledger, rather than beginning a
        // new guest callback. Every other constructor (including post-exec)
        // supplies None and keeps the fresh-nonce invalidation fence.
        let continuation = !matches!(
            self.process_context,
            ProcessExecutionContext::SyscallBoundary(_)
        ) && self.callback_site.is_some_and(|site| {
            self.executor
                .signal_failure_context()
                .is_some_and(|context| {
                    context.site == site && self.executor.signal_failure_context_is_current(context)
                })
        });
        if !continuation {
            self.callback_site = self.executor.begin_signal_callback();
        }
        // A continuation does not acquire original-syscall parked admission.
        self.current_parked_site()
    }

    fn parked_signal_site(&self) -> Option<reverie::CallbackSignalSite> {
        self.current_parked_site()
    }

    fn invalidate_polled_read_attempt(&mut self) {
        self.polled_read_attempt = None;
    }

    fn polled_read_signal_site(
        &self,
        call: reverie::syscalls::Read,
    ) -> Option<reverie::CallbackSignalSite> {
        let request = SyscallRequest::from_syscall(call);
        if *self.signal_guard.lock().unwrap() != SignalGuard::Ordinary
            || self.original_syscall != Some(request)
            || !matches!(self.polled_read_attempt, Some((actual, result))
                if actual == request && result == -(i64::from(Errno::EAGAIN.into_raw())))
        {
            return None;
        }
        self.current_parked_site()
    }

    fn captured_write_signal_site(
        &self,
        call: reverie::syscalls::Write,
    ) -> Option<reverie::CallbackSignalSite> {
        let request = SyscallRequest::from_syscall(call);
        if *self.signal_guard.lock().unwrap() != SignalGuard::Ordinary
            || self.last_result.is_some()
            || self.original_syscall != Some(request)
        {
            return None;
        }
        let site = self.current_parked_site()?;
        // Descriptor lookup uses Linux's low 32 bits only after exact raw-call
        // equality above; distinct upper argument bits do not share admission.
        let fd = request.args()[0] as libc::c_int;
        self.executor.captured_write_site(site, fd)
    }

    fn parent_death_syscall_preflight(
        &self,
        call: reverie::syscalls::Syscall,
    ) -> std::result::Result<reverie::ParentDeathSyscallAdmission, reverie::Error> {
        let refuse = || {
            reverie::Error::Tool(
                Error::ParentDeathSignal {
                    operation: "original-call preflight outside active callback",
                    errno: libc::ENOSYS,
                }
                .into(),
            )
        };
        if *self.signal_guard.lock().unwrap() != SignalGuard::Ordinary
            || self.last_result.is_some()
            || *self.process_completed
            || self.executor.has_prepared_signal()
        {
            return Err(refuse());
        }
        let site = self.callback_site.ok_or_else(refuse)?;
        let original = matches!(
            self.process_context,
            ProcessExecutionContext::SyscallBoundary(_)
        )
        .then_some(self.original_syscall)
        .flatten();
        self.executor
            .parent_death_original_syscall_preflight(
                site,
                &SyscallRequest::from_syscall(call),
                original,
                self.current_parked_site() == Some(site),
            )
            .map_err(|error| reverie::Error::Tool(error.into()))
    }

    fn admit_signal_observation(
        &mut self,
        site: reverie::CallbackSignalSite,
        lease: reverie::ParkedObservationLease,
    ) -> std::result::Result<(), Errno> {
        self.executor.admit_signal_observation(site, lease)
    }

    fn signal_failure_context_is_current(
        &self,
        context: reverie::ParkedSignalFailureContext,
    ) -> bool {
        self.callback_site == Some(context.site)
            && !*self.process_completed
            && self.executor.signal_failure_context_is_current(context)
    }

    fn signal_dequeue_front(&self) -> Option<reverie::SignalDequeue> {
        self.executor.signal_dequeue_front()
    }

    fn signal_effects_settled(&self) -> bool {
        self.executor.signal_effects_settled()
    }

    fn poll_signal_dequeue(
        &self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<Option<reverie::SignalDequeue>>> {
        self.executor.poll_signal_dequeue(cx)
    }

    fn retain_signal_dequeue(&mut self, effect: reverie::SignalDequeue) {
        self.executor.retain_signal_dequeue(effect);
    }

    fn retain_signal_effect_result(&mut self, raw: Option<i64>) {
        self.executor.retain_signal_effect_result(raw);
    }

    fn acknowledge_signal_dequeue(
        &mut self,
        effect: reverie::SignalDequeue,
    ) -> std::result::Result<(), Errno> {
        self.executor.acknowledge_signal_dequeue(effect)?;
        self.executor
            .mark_signal_dequeue_acknowledged(effect.sequence);
        Ok(())
    }

    fn signal_failure_context(&self) -> Option<reverie::ParkedSignalFailureContext> {
        self.executor.signal_failure_context()
    }

    fn with_signal_effects(&mut self, error: Error, raw: Option<i64>) -> Error {
        self.executor.with_signal_effects(error, raw)
    }

    fn take_signal_for_observation(&mut self) -> std::result::Result<Option<PendingSignal>, Errno> {
        self.executor.reserve_signal_effects(1)?;
        // A parked syscall's signal observation is a delivery selection too:
        // Linux's get_signal takes a group exit before every dequeue. A
        // committed group exit stops the observation, with nothing selected,
        // and is published so that the thread ends before it next runs.
        Ok(
            match self
                .executor
                .take_pending_signal_for_delivery_unless_group_exit()?
            {
                crate::executor::GuardedSignal::Selected(pending) => Some(pending),
                crate::executor::GuardedSignal::Nothing => None,
                crate::executor::GuardedSignal::GroupExit(status) => {
                    #[cfg(test)]
                    crate::vm::guarded_selection_observation::found_group_exit(
                        crate::vm::guarded_selection_observation::Site::ParkedObservation,
                    );
                    self.backend.publish_committed_group_exit(status);
                    None
                }
            },
        )
    }

    fn filter_signal_replacement(
        &mut self,
        event: SignalEvent,
        domain: crate::executor::PendingSignalDomain,
    ) -> std::result::Result<Option<PendingSignal>, Errno> {
        self.executor
            .prepare_filtered_signal_delivery(event, domain)
    }

    fn signal_disposition(&self, signal: i32) -> crate::executor::SignalDisposition {
        self.executor.signal_disposition(signal)
    }

    fn reserve_signal_delivery(
        &mut self,
        pending: PendingSignal,
        id: reverie::DequeueId,
        fatal: bool,
    ) -> std::result::Result<reverie::PreparedSignalToken, Errno> {
        self.executor.reserve_signal_delivery(pending, id, fatal)
    }

    fn prepared_signal_is_fatal(&self, token: reverie::PreparedSignalToken) -> bool {
        self.callback_site == Some(token.site)
            && !*self.process_completed
            && self.executor.prepared_signal_is_fatal(token)
    }
}

impl LinuxEmuMemoryMap for StaticElfSyscallExecutor<'_> {
    fn heap_region(&self) -> Option<(u64, u64)> {
        Some(self.executor.heap_region())
    }
}

impl<T> GuestSyscallExecutor<T> for StaticElfSyscallExecutor<'_>
where
    T: Tool + 'static,
    T::ThreadState: 'static,
    T::GlobalState: 'static,
    <T::GlobalState as GlobalTool>::Config: 'static,
{
    fn read_clock(&self) -> Result<u64> {
        self.backend.vcpu.read_clock()
    }

    fn request_timer(
        &mut self,
        ticks: u64,
        kind: crate::preemption_timer::TimerKind,
    ) -> Result<()> {
        self.backend.vcpu.request_timer(ticks, kind)
    }

    fn cancel_timer(&mut self) {
        self.backend.vcpu.cancel_timer();
    }

    fn terminal_injection_refusal(&self, request: &SyscallRequest) -> Option<Error> {
        self.process_context.terminal_injection_refusal(request)
    }

    /// The static-ELF executor answers every syscall itself. Its
    /// `pidfd_send_signal` takes the self sentinels as Linux 6.17 and later
    /// spell them (`PIDFD_SELF_THREAD` -10000, `PIDFD_SELF_THREAD_GROUP`
    /// -10001), whatever the host kernel. It declares that, and nothing is
    /// probed.
    fn pidfd_self_spelling(&self) -> reverie::PidfdSelfSpelling {
        reverie::PidfdSelfSpelling::Modern
    }

    fn has_cpuid_interception(&self) -> bool {
        self.backend.has_cpuid_interception()
    }

    fn failure_subscription(&self) -> Option<crate::failure::FailureSubscription> {
        self.backend
            .tool_failure
            .as_ref()
            .map(|failure| failure.run.subscribe())
    }

    fn signal_guard_cell(&self) -> Option<Arc<Mutex<SignalGuard>>> {
        Some(self.signal_guard.clone())
    }

    fn set_signal_guard(&mut self, guard: SignalGuard) -> SignalGuard {
        std::mem::replace(&mut *self.signal_guard.lock().unwrap(), guard)
    }

    fn traced_parent(&self) -> Option<Pid> {
        self.executor.parent_pid()
    }

    // TODO-HUMAN-REVIEW(https://github.com/rrnewton/hermit/issues/4213): Review
    // reporting the loader's initial stack pointer to the Tool
    // (`Guest::initial_stack_pointer`).
    fn initial_stack_pointer(&self) -> Option<u64> {
        Some(self.executor.initial_stack_pointer())
    }

    fn descriptor_status(
        &self,
        fd: i32,
    ) -> std::result::Result<reverie::DescriptorStatus, reverie::FactError> {
        self.executor.descriptor_status(fd)
    }

    fn signal_sets(
        &self,
        tid: Pid,
    ) -> std::result::Result<reverie::SignalSets, reverie::FactError> {
        self.executor.signal_sets(tid.as_raw())
    }

    fn task_umask(&self, tid: Pid) -> std::result::Result<u16, reverie::FactError> {
        self.executor.task_umask(tid.as_raw())
    }

    fn link_path(
        &self,
        tid: Pid,
        link: reverie::PathLink,
    ) -> std::result::Result<reverie::LinkPath, reverie::FactError> {
        self.executor.link_path(tid.as_raw(), link)
    }

    fn memory_map(&self, tid: Pid) -> std::result::Result<reverie::MemoryMap, reverie::FactError> {
        self.executor.memory_map(&self.memory, tid.as_raw())
    }

    fn memory_map_overlaps(
        &self,
        tid: Pid,
        start: u64,
        end: u64,
    ) -> std::result::Result<bool, reverie::FactError> {
        self.executor
            .memory_map_overlaps(&self.memory, tid.as_raw(), start, end)
    }

    fn ordinary_injection_allowed(&self, request: &SyscallRequest) -> bool {
        self.signal_injection_allowed(request)
    }

    fn tail_injection_allowed(&self, request: &SyscallRequest) -> bool {
        *self.signal_guard.lock().unwrap() == SignalGuard::Ordinary
            && !self.executor.has_prepared_signal()
            && self.process_context.tail_injection_allowed(request)
    }

    fn stage_segment(&mut self, segment: SegmentBase, base: u64) -> Result<()> {
        self.backend.stage_segment(Some((segment, base)));
        Ok(())
    }

    fn complete_injection_now(
        &mut self,
        plan: Option<&crate::executor::StagedProcessAction>,
    ) -> Option<InjectionCompletion> {
        // Exactly the cases in which `complete_injection` below reaches its
        // `let Some(action) = action else` return having awaited nothing and
        // changed nothing: not the completed initial exec, no staged-action
        // token (with one, that function either runs the action or reports
        // that it vanished), and no staged action (taking an absent action
        // changes nothing).
        if plan.is_some()
            || self.executor.has_process_action()
            || matches!(
                self.process_context,
                ProcessExecutionContext::InitialExecCompleted
            )
        {
            return None;
        }
        Some(self.completion_without_action())
    }

    fn staged_exec(&self) -> bool {
        self.executor.has_staged_exec()
    }

    fn ordinary_guard(&self) -> bool {
        *self.signal_guard.lock().unwrap() == SignalGuard::Ordinary
    }

    fn begin_lifecycle_call(
        &mut self,
        request: &SyscallRequest,
        memory: &GuestMemory,
    ) -> Option<crate::executor::LifecycleGuard> {
        // The synthetic first exec gets no call record, because the
        // root's task record says "start of run". It still needs a
        // place, or a hook injecting it names endings underneath.
        if matches!(
            &self.process_context,
            ProcessExecutionContext::InitialExec(expected)
                if matches_initial_exec(expected, request)
        ) {
            return self.executor.begin_unrecorded_call();
        }
        self.executor.begin_lifecycle_call(request, memory)
    }

    fn set_lifecycle_ending(&self, ending: reverie::provider::lifecycle::CallClose) {
        self.executor.set_lifecycle_ending(ending);
    }

    fn leftover(&self) -> Option<InjectionLeftover> {
        if self.executor.has_taken_lifecycle_call() {
            Some(InjectionLeftover::Taken)
        } else if self.executor.has_process_action() {
            Some(InjectionLeftover::Action {
                plan: StagedProcessAction::staged(self.executor.staged_call_key()),
                raw: self.executor.staged_result().unwrap_or(0),
            })
        } else if self.executor.has_pending_exit() {
            Some(InjectionLeftover::Exit)
        } else {
            None
        }
    }

    fn complete_injection<'a>(
        &'a mut self,
        context: ToolContext<'a, T>,
        plan: Option<crate::executor::StagedProcessAction>,
    ) -> Pin<Box<dyn Future<Output = Result<InjectionCompletion>> + Send + 'a>>
    where
        T: 'a,
    {
        Box::pin(async move {
            if matches!(
                self.process_context,
                ProcessExecutionContext::InitialExecCompleted
            ) {
                *self.process_completed = true;
                return Ok(InjectionCompletion::DoesNotReturn {
                    image_replaced: true,
                    process_exited: false,
                });
            }
            let action = match self
                .executor
                .take_process_action_keyed(plan.as_ref().and_then(|plan| plan.key()))
            {
                Ok(action) => action,
                Err(mismatch) => {
                    return Err(Error::UnexpectedVcpuExit(format!(
                        "KVM completion asked for staged action {mismatch:?}"
                    )));
                }
            };
            if plan.is_some() && action.is_none() {
                // The token says this call staged an action. Nothing can take
                // it between the call and here: the only code that runs in
                // between is the Tool's signal-dequeue notification, and
                // signal_injection_allowed refuses any injection made under
                // SignalGuard::DequeueNotification before it reaches the
                // executor.
                return Err(Error::UnexpectedVcpuExit(
                    "KVM staged process action vanished before completion".to_owned(),
                ));
            }
            let Some(action) = action else {
                return Ok(self.completion_without_action());
            };
            if !action.returns_to_original_image() && self.executor.has_eligible_pending_signal() {
                self.executor.drain_process_action();
                return Err(Error::UnexpectedVcpuExit(
                    "KVM Tool exec with an eligible deferred signal is unsupported; \
                     delivery requires a syscall return frame"
                        .to_owned(),
                ));
            }
            if let Err(error) = hide_tool_scratch(&self.memory, self.backend.tool_stack_top()) {
                self.executor.drain_process_action();
                return Err(error);
            }
            let action_result: Result<ProcessActionOutcome> = async {
                match self.process_context.clone() {
                    ProcessExecutionContext::FaultBoundary(fault) => {
                        self.backend
                            .run_process_action_with_tool_from_fault(
                                self.executor,
                                action,
                                context,
                                &fault,
                            )
                            .await
                    }
                    ProcessExecutionContext::SignalBoundary(boundary)
                    | ProcessExecutionContext::SyscallBoundary(boundary) => {
                        // The action keeps its own result, because it can
                        // outlive the callback that staged it.
                        let Some(result) = self.executor.staged_result() else {
                            self.executor.drain_process_action();
                            return Err(Error::UnexpectedVcpuExit(
                                "KVM staged process action has no syscall result".to_owned(),
                            ));
                        };
                        boundary.stage_action_result(self.backend, result)?;
                        let continuation =
                            ProcessActionContinuation::from_captured(&action, boundary.clone());
                        self.backend
                            .run_injected_process_action_with_tool_at_boundary(
                                self.executor,
                                action,
                                context,
                                continuation,
                            )
                            .await
                    }
                    ProcessExecutionContext::InitialExec(_)
                    | ProcessExecutionContext::Lifecycle => match action {
                        ProcessAction::Exec {
                            executable_path,
                            executable_file,
                            interpreter,
                            execfn,
                            image,
                            argv,
                            envp,
                            plan,
                        } => {
                            self.backend.exec_process(
                                self.executor,
                                ExecImage {
                                    executable: (&executable_path, executable_file),
                                    interpreter: interpreter.as_ref(),
                                    execfn: execfn.as_deref(),
                                    image: &image,
                                    argv: &argv,
                                    envp: &envp,
                                    plan,
                                },
                            )?;
                            self.executor.record_staged_exec();
                            Ok(ProcessActionOutcome::replaced())
                        }
                        _ => Err(Error::UnexpectedVcpuExit(
                            "fork/clone injection requires a guest syscall boundary".to_owned(),
                        )),
                    },
                    ProcessExecutionContext::InitialExecCompleted => unreachable!(
                        "synthetic initial exec completes before process actions are inspected"
                    ),
                    ProcessExecutionContext::Instruction | ProcessExecutionContext::Timer => {
                        Err(Error::UnexpectedVcpuExit(
                            "process injection from an instruction callback is unsupported"
                                .to_owned(),
                        ))
                    }
                    ProcessExecutionContext::UserInstructionSignal => {
                        Err(Error::UnexpectedVcpuExit(
                            "process injection from a user-boundary signal hook is unsupported"
                                .to_owned(),
                        ))
                    }
                    ProcessExecutionContext::GuestSyscall => unreachable!(
                        "the vCPU loop takes guest process actions itself"
                    ),
                }
            }
            .await;
            let expose_result = expose_tool_scratch(&self.memory, self.backend.tool_stack_top());
            let outcome = match action_result {
                Ok(outcome) => outcome,
                Err(error) => {
                    // The action was consumed, so its record closes here
                    // rather than whenever the executor eventually drops.
                    self.executor.drain_process_action();
                    return Err(error);
                }
            };
            if let Err(error) = expose_result {
                self.executor.drain_process_action();
                return Err(error);
            }
            if outcome.cancelled {
                self.executor.record_staged_cancelled();
                return Ok(InjectionCompletion::ThreadCancelled);
            }
            *self.process_completed = true;
            if outcome.image_replaced || self.executor.has_pending_exit() {
                Ok(InjectionCompletion::DoesNotReturn {
                    image_replaced: outcome.image_replaced,
                    process_exited: self.executor.has_pending_exit(),
                })
            } else {
                Ok(InjectionCompletion::Returns {
                    syscall_result: Some(outcome.syscall_result),
                })
            }
        })
    }
}

include!("parked_signal_runtime.rs");

struct KvmGlobal<'a, G: GlobalTool> {
    // The scheduler derives the requesting DetTid from the RPC sender, so this
    // is the issuing thread's tid (equal to the pid for a process leader,
    // distinct for a CLONE_THREAD worker), not the thread-group pid.
    tid: Pid,
    state: &'a G,
    config: &'a G::Config,
}

#[reverie::tool]
impl<G: GlobalTool> GlobalRPC<G> for KvmGlobal<'_, G> {
    async fn send_rpc(&self, message: G::Request) -> G::Response {
        self.state.receive_rpc(self.tid, message).await
    }

    fn config(&self) -> &G::Config {
        self.config
    }
}

/// All-zero user registers, lent to test handles that never read them.
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) const ZEROED_USER_REGISTERS: libc::user_regs_struct =
    // SAFETY: user_regs_struct is plain integers, for which zero is valid.
    unsafe { std::mem::zeroed() };

struct KvmGuest<'a, T: Tool> {
    pid: Pid,
    tid: Pid,
    process_state: Arc<T>,
    memory: GuestMemory,
    auxv: &'a [(libc::c_ulong, libc::c_ulong)],
    // Lent, not copied: a handle only reads them, and the caller keeps them
    // for at least as long as the handle.
    registers: &'a libc::user_regs_struct,
    thread_state: &'a mut T::ThreadState,
    executor: &'a mut dyn GuestSyscallExecutor<T>,
    global_state: &'a T::GlobalState,
    shared_global_state: Option<Arc<T::GlobalState>>,
    config: &'a <T::GlobalState as GlobalTool>::Config,
    subscriptions: &'a Subscription,
    handler_signal: SharedHandlerSignal,
    pending_child_starts: SharedChildStarts,
    tool_stack_top: u64,
    stack_checked_out: Arc<AtomicBool>,
    observation_lease: Option<reverie::ParkedObservationLease>,
    notifying_dequeue: Arc<std::sync::atomic::AtomicBool>,
    // The caller's own watch when it is the one this handle's memory would
    // build (`KvmGuest::new_with_watch`), so a callback takes no reference
    // counts for it; otherwise built here.
    entry_watch: std::borrow::Cow<'a, crate::entry::driver::EntryDriverWatch>,
    // The typed refusal of this handler's most recent injection, if the
    // backend declined it as unsupported. Every injection replaces it.
    unsupported_refusal: Option<reverie::UnsupportedRefusal>,
    // The thread's kept failure wait for RPCs, where the caller keeps one
    // (the ordinary syscall callback); otherwise each RPC builds its own.
    rpc_failure: Option<&'a dyn crate::failure::RpcFailure>,
    // Injections made through this handle (`Guest::injected_syscalls`).
    injected_syscalls: u64,
    // Set once this timer callback had an injection refused; the refusal is
    // then its outcome (see `record_timer_refusal`).
    timer_refusal_recorded: bool,
    // Set while the Tool's `handle_exec_commit` runs (`commit_exec`), which
    // may not inject: `inject` fails the run instead.
    committing_exec: Arc<std::sync::atomic::AtomicBool>,
}

/// Why a callback ending can't resume the guest: completion took a
/// fork or exec, the Tool dropped it where it waited, and no action
/// remains for the loop to carry out. Injecting again isn't required
/// for the run to end by name.
fn taken_call_refusal(executor: &ElfExecutor, has_action: bool) -> Option<Error> {
    (!has_action && executor.has_taken_lifecycle_call()).then(|| {
        Error::UnexpectedVcpuExit(
            "KVM lifecycle call was taken and never finished; the Tool dropped it where it waited"
                .to_owned(),
        )
    })
}

/// Why a signal hook's ending can't resume the guest. The taken call is
/// asked about first, because draining closes its record and destroys
/// the evidence; an action the hook left staged is unsupported here.
fn signal_hook_ending(executor: &mut ElfExecutor) -> Option<Error> {
    if let Some(error) = taken_call_refusal(executor, executor.has_process_action()) {
        return Some(error);
    }
    executor.drain_process_action().map(|_| {
        Error::UnexpectedVcpuExit("process action from a KVM signal hook is unsupported".to_owned())
    })
}

impl<'a, T: Tool> KvmGuest<'a, T> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        pid: Pid,
        tid: Pid,
        process_state: Arc<T>,
        memory: GuestMemory,
        auxv: &'a [(libc::c_ulong, libc::c_ulong)],
        registers: &'a libc::user_regs_struct,
        thread_state: &'a mut T::ThreadState,
        executor: &'a mut dyn GuestSyscallExecutor<T>,
        global_state: &'a T::GlobalState,
        shared_global_state: Option<Arc<T::GlobalState>>,
        config: &'a <T::GlobalState as GlobalTool>::Config,
        subscriptions: &'a Subscription,
        handler_signal: SharedHandlerSignal,
        pending_child_starts: SharedChildStarts,
        tool_stack_top: u64,
        stack_checked_out: Arc<AtomicBool>,
    ) -> Self {
        Self::new_with_watch(
            pid,
            tid,
            process_state,
            memory,
            auxv,
            registers,
            thread_state,
            executor,
            global_state,
            shared_global_state,
            config,
            subscriptions,
            handler_signal,
            pending_child_starts,
            tool_stack_top,
            stack_checked_out,
            None,
        )
    }

    /// As [`Self::new`], lending the handle `watch`, the caller's watch for
    /// the same callback, in place of the one `new` builds from `memory`
    /// (`EntryDriverWatch::for_memory`). It is used only where it is that
    /// watch: the same driver allocation (or none) and the same entry gate
    /// (`EntryDriverWatch::observes_memory`). Anything else builds it, as
    /// `new` does. Either way the handle checks the same owner and gate.
    #[allow(clippy::too_many_arguments)]
    fn new_with_watch(
        pid: Pid,
        tid: Pid,
        process_state: Arc<T>,
        memory: GuestMemory,
        auxv: &'a [(libc::c_ulong, libc::c_ulong)],
        registers: &'a libc::user_regs_struct,
        thread_state: &'a mut T::ThreadState,
        executor: &'a mut dyn GuestSyscallExecutor<T>,
        global_state: &'a T::GlobalState,
        shared_global_state: Option<Arc<T::GlobalState>>,
        config: &'a <T::GlobalState as GlobalTool>::Config,
        subscriptions: &'a Subscription,
        handler_signal: SharedHandlerSignal,
        pending_child_starts: SharedChildStarts,
        tool_stack_top: u64,
        stack_checked_out: Arc<AtomicBool>,
        watch: Option<&'a crate::entry::driver::EntryDriverWatch>,
    ) -> Self {
        executor.begin_signal_callback();
        let entry_watch = match watch {
            Some(watch) if watch.observes_memory(&memory) => std::borrow::Cow::Borrowed(watch),
            _ => {
                std::borrow::Cow::Owned(crate::entry::driver::EntryDriverWatch::for_memory(&memory))
            }
        };
        Self {
            pid,
            tid,
            process_state,
            memory,
            auxv,
            registers,
            thread_state,
            executor,
            global_state,
            shared_global_state,
            config,
            subscriptions,
            handler_signal,
            pending_child_starts,
            tool_stack_top,
            stack_checked_out,
            observation_lease: None,
            notifying_dequeue: Arc::default(),
            entry_watch,
            unsupported_refusal: None,
            injected_syscalls: 0,
            rpc_failure: None,
            timer_refusal_recorded: false,
            committing_exec: Arc::default(),
        }
    }

    /// Lend this handle the thread's kept RPC failure wait. It must watch the
    /// same failures a per-RPC wait would: the run-wide subscription and the
    /// GlobalTool's backend failure (see `wait_for_failure`). It is set on
    /// the handle where it is, rather than by moving the whole handle
    /// through a builder.
    fn set_rpc_failure(&mut self, failure: &'a dyn crate::failure::RpcFailure) {
        self.rpc_failure = Some(failure);
    }

    /// Run the Tool's `Tool::handle_exec_commit` for the exec the current
    /// injection staged. The provider has finished every fallible step of
    /// the exec (`prepare_exec_image` read the path, argv and envp and
    /// validated the image before staging the action), and the old image is
    /// still this guest's: the action that replaces it runs only after this
    /// returns. The hook may not inject; `inject` fails the run while
    /// `committing_exec` is set.
    async fn commit_exec(&mut self) -> Result<()> {
        let tool = self.process_state.clone();
        let _committing = CallbackGuard::set(&self.committing_exec);
        let committed = tool.handle_exec_commit(self).await;
        committed.map_err(Error::ExecCommit)
    }

    /// The rest of an injection once its call has run: signal effects,
    /// the exec-commit hook, completion, and the final resume. `inject`
    /// and leftover finishing call this one function, so the two can't
    /// drift apart.
    async fn finish_injection(
        &mut self,
        raw: i64,
        plan: Option<crate::executor::StagedProcessAction>,
    ) -> std::result::Result<i64, Errno> {
        // With no stored dequeue failure, no aborted journal and no journal
        // entry of this thread's, complete_signal_effects would return
        // Ok(None) having changed nothing; one locked check says so without
        // building its future. The check goes through LinuxEmuSignalControl:
        // the ELF executor answers from its signal state, and an executor that
        // keeps the default (false) always flushes, as before.
        #[cfg(not(test))]
        let full_path = false;
        #[cfg(test)]
        let full_path = signal_return_observation::full_path();
        let settled = !full_path && self.executor.signal_effects_settled();
        #[cfg(test)]
        signal_return_observation::note_injection(settled);
        if !settled {
            let completion = self.complete_signal_effects(Some(raw));
            #[cfg(test)]
            signal_future_sizes::record(&signal_future_sizes::COMPLETE_EFFECTS, &completion);
            if let Err(error) = completion.await {
                self.signal_handler(HandlerSignal::RuntimeError(error));
                std::future::pending::<()>().await;
                unreachable!("a pending future never returns")
            }
        }
        self.resume_ordinary_operation(Some(raw)).await;
        let mut result = raw_to_result(raw);
        if result.is_ok() {
            let completion = match self.executor.complete_injection_now(plan.as_ref()) {
                Some(completion) => Ok(completion),
                None => {
                    // An exec this call staged can no longer fail, and the
                    // old image is still in place: the Tool's exec-commit
                    // hook runs now, before the action replaces the image.
                    if plan.is_some()
                        && self.executor.staged_exec()
                        && let Err(error) = self.commit_exec().await
                    {
                        self.signal_handler(HandlerSignal::RuntimeError(error));
                        std::future::pending::<()>().await;
                        unreachable!("a pending future never returns")
                    }
                    let context = ToolContext {
                        pid: self.pid,
                        tid: self.tid,
                        process_state: self.process_state.clone(),
                        thread_state: self.thread_state,
                        global_state: self.shared_global_state.clone(),
                        config: self.config,
                        subscriptions: self.subscriptions.clone(),
                        pending_child_starts: self.pending_child_starts.clone(),
                    };
                    self.executor.complete_injection(context, plan).await
                }
            };
            match completion {
                Ok(InjectionCompletion::ThreadCancelled) => {
                    self.signal_handler(HandlerSignal::ThreadCancelled);
                    std::future::pending::<()>().await;
                    unreachable!("a pending future never returns")
                }
                Ok(InjectionCompletion::DoesNotReturn {
                    image_replaced,
                    process_exited,
                }) => {
                    // TODO-HUMAN-REVIEW(PR-156): Review non-returning exec/exit injection.
                    // Successful exec and exit injection cannot resume the old
                    // handler after their process state transition completes.
                    self.signal_handler(HandlerSignal::TailInjected {
                        result,
                        image_replaced,
                        process_exited,
                    });
                    std::future::pending::<()>().await;
                    unreachable!("a pending future never returns")
                }
                Ok(InjectionCompletion::Returns { syscall_result }) => {
                    if let Some(raw) = syscall_result {
                        result = raw_to_result(raw);
                    }
                }
                Err(error) => {
                    self.signal_handler(HandlerSignal::RuntimeError(error));
                    std::future::pending::<()>().await;
                    unreachable!("a pending future never returns")
                }
            }
        }
        self.resume_ordinary_operation(Some(match result {
            Ok(raw) => raw,
            Err(errno) => -i64::from(errno.into_raw()),
        }))
        .await;
        result
    }

    /// Finishes whatever an earlier dropped call left behind, before a
    /// new call runs. A fork is finished first, so the child is copied
    /// before the Tool's next call can write memory or close a file. An
    /// exec or an exit ends the callback instead, and the new call never
    /// runs. Before this, a Tool could drop an exit, inject a `write`,
    /// and get it.
    ///
    /// Finishing runs the rest of `inject`, not just the action. Signal
    /// effects flush, the Tool's exec-commit hook runs for an exec, and a
    /// call that doesn't return ends the callback here. A named limit
    /// stays: a Tool that writes guest memory directly between dropping
    /// the fork and its next call still changes what the child sees,
    /// because that write isn't a call and nothing can hold it back. A
    /// vfork dropped while it waited for its child isn't finished either:
    /// the child exists and its record is closed, but the parent stops
    /// waiting.
    async fn finish_leftover(&mut self) {
        let Some(leftover) = self.executor.leftover() else {
            return;
        };
        let (plan, raw) = match leftover {
            InjectionLeftover::Action { plan, raw } => (Some(plan), raw),
            InjectionLeftover::Exit => (None, 0),
            InjectionLeftover::Taken => {
                // The Tool dropped a fork or an exec where it waited, so
                // its threads may already be cancelled and nothing can
                // finish it. Losing it quietly would run this call in an
                // image that should have been replaced.
                self.signal_handler(HandlerSignal::RuntimeError(Error::UnexpectedVcpuExit(
                    "KVM lifecycle call was taken and never finished; the Tool dropped it \
                     where it waited, so its fork or exec can't be carried out now"
                        .to_owned(),
                )));
                std::future::pending::<()>().await;
                unreachable!("a pending future never returns")
            }
        };
        let _ = self.finish_injection(raw, plan).await;
    }
    async fn inject_guarded<S: SyscallInfo>(
        &mut self,
        syscall: S,
        opened: Option<crate::executor::LifecycleGuard>,
    ) -> std::result::Result<i64, Errno> {
        let request = SyscallRequest::from_syscall(syscall);
        // The record opens before admission, so a call this callback
        // refuses, or one the Tool drops while it waits to be admitted,
        // is recorded too. A tail injection already opened its own.
        let _lifecycle = match opened {
            Some(guard) => Some(guard),
            None => {
                let guard = self.executor.begin_lifecycle_call(&request, &self.memory);
                if self.timer_refusal_recorded {
                    self.executor.set_lifecycle_ending(
                        reverie::provider::lifecycle::CallClose::Refused(
                            reverie::provider::lifecycle::RefusalReason::NotAllowedInCallback,
                        ),
                    );
                }
                guard
            }
        };
        if self
            .committing_exec
            .load(std::sync::atomic::Ordering::Acquire)
        {
            // `Tool::handle_exec_commit` may not inject: its exec can no
            // longer fail, and a call made now would run between the exec's
            // last fallible step and the image's replacement.
            self.executor
                .set_lifecycle_ending(reverie::provider::lifecycle::CallClose::Refused(
                    reverie::provider::lifecycle::RefusalReason::NotAllowedInCallback,
                ));
            self.signal_handler(HandlerSignal::RuntimeError(Error::ExecCommitInjection(
                request.number(),
            )));
            return std::future::pending().await;
        }
        self.hold_timer_refusal().await;
        self.admit_ordinary_operation().await;
        self.executor.invalidate_polled_read_attempt();
        self.unsupported_refusal = None;
        self.injected_syscalls += 1;
        if !self.executor.ordinary_injection_allowed(&request) {
            if let Some(error) = self.executor.terminal_injection_refusal(&request) {
                self.record_timer_refusal(error);
                return std::future::pending().await;
            }
            self.executor
                .set_lifecycle_ending(reverie::provider::lifecycle::CallClose::Refused(
                    reverie::provider::lifecycle::RefusalReason::NotAllowedInCallback,
                ));
            return Err(Errno::ENOSYS);
        }
        if injection_can_be_nonreturning(&request)
            && self
                .pending_child_starts
                .lock()
                .expect("KVM child-start lock poisoned")
                .iter()
                .any(PendingChildStart::is_pending)
        {
            self.executor
                .set_lifecycle_ending(reverie::provider::lifecycle::CallClose::Refused(
                    reverie::provider::lifecycle::RefusalReason::AnotherChildStarting,
                ));
            return Err(Errno::ENOSYS);
        }
        // Admission comes first. A call this callback refuses, above all
        // one a signal-dequeue hook makes, mustn't run a staged fork on
        // its way to ENOSYS: finishing flushes signal effects, so the
        // hook would be called again with the same effect still at the
        // front. A leftover only finishes under the ordinary guard, so a
        // nested observation hook can't run a staged fork in the middle of
        // parked-signal selection.
        if self.executor.ordinary_guard() {
            self.finish_leftover().await;
            // Finishing can start the child admission was judging, so the
            // checks whose inputs it changes run again.
            if injection_can_be_nonreturning(&request)
                && self
                    .pending_child_starts
                    .lock()
                    .expect("KVM child-start lock poisoned")
                    .iter()
                    .any(PendingChildStart::is_pending)
            {
                self.executor.set_lifecycle_ending(
                    reverie::provider::lifecycle::CallClose::Refused(
                        reverie::provider::lifecycle::RefusalReason::AnotherChildStarting,
                    ),
                );
                return Err(Errno::ENOSYS);
            }
        }
        if let Err(errno) = self.executor.prepare_signal_effects() {
            let error = self
                .executor
                .with_signal_effects(Error::Reverie(errno.into()), None);
            self.signal_handler(HandlerSignal::RuntimeError(error));
            return std::future::pending().await;
        }
        self.admit_ordinary_operation().await;
        // The syscall itself goes only through the run's Linux provider. Its
        // `execute` future is awaited at once; today's providers never await
        // inside it, so it completes on its first poll.
        let provider: &mut dyn LinuxProvider<Context = GuestMemory, Plan = StagedProcessAction, Error = Error> =
            &mut *self.executor;
        let outcome = provider
            .execute(self.tid, request.as_provider(), &mut self.memory)
            .await;
        let (raw, plan) = match outcome.map(|outcome| outcome.resumption()) {
            Ok(reverie::provider::Resumption::Resume(raw)) => {
                self.unsupported_refusal = provider.take_unsupported_refusal();
                (raw, None)
            }
            Ok(reverie::provider::Resumption::Process { result, plan }) => {
                self.unsupported_refusal = provider.take_unsupported_refusal();
                if raw_to_result(result).is_err() {
                    // The provider contract: a process action accompanies
                    // only a successful result. The static-ELF adapter hands
                    // one over only then, so this is a broken invariant.
                    self.signal_handler(HandlerSignal::RuntimeError(Error::UnexpectedVcpuExit(
                        format!("KVM provider returned a process action with result {result}"),
                    )));
                    return std::future::pending().await;
                }
                (result, Some(plan))
            }
            Ok(reverie::provider::Resumption::Segment {
                result,
                register,
                base,
            }) => {
                self.unsupported_refusal = provider.take_unsupported_refusal();
                if raw_to_result(result).is_err() {
                    // The provider contract: a segment base accompanies only a
                    // successful result. The static-ELF adapter reports one
                    // only then, so this is a broken invariant.
                    self.signal_handler(HandlerSignal::RuntimeError(Error::UnexpectedVcpuExit(
                        format!("KVM provider returned a segment base with result {result}"),
                    )));
                    return std::future::pending().await;
                }
                if let Err(error) = self.executor.stage_segment(register.into(), base) {
                    self.signal_handler(HandlerSignal::RuntimeError(error));
                    return std::future::pending().await;
                }
                (result, None)
            }
            Ok(reverie::provider::Resumption::GroupAlreadyExited(status)) => {
                // The group exit is already committed, not a request to cancel
                // an ordinary callback. Preserve its status across owned future
                // destruction and terminal signal-boundary settlement.
                self.signal_handler(HandlerSignal::GroupExit(status));
                return std::future::pending().await;
            }

            Ok(reverie::provider::Resumption::Exited { .. }) => (0, None),
            Ok(reverie::provider::Resumption::InterruptedBeforeEntry) => {
                // Only a provider whose kernel is the host kernel can report
                // a call that a signal stopped before it ran. KVM's provider
                // runs every call itself and never reports one, so this is a
                // broken invariant.
                self.signal_handler(HandlerSignal::RuntimeError(Error::UnexpectedVcpuExit(
                    "KVM provider reported an interrupted call".to_owned(),
                )));
                return std::future::pending().await;
            }
            Ok(reverie::provider::Resumption::Cancelled) => {
                // Reuse the existing nonreturning cancellation disposition,
                // including parked/dequeue ownership. No syscall result or
                // signal-effect wrapper may be manufactured for this call: a
                // cancelled blocking read, or any call made after this
                // thread's group exited or this thread was cancelled.
                match self.cancel_current_thread().await {}
            }
            Err(error) => {
                // The provider makes two of a timer callback's refusals
                // itself: a signal, and a mask change that would make a
                // pending signal deliverable.
                let timer_refusal =
                    matches!(error, Error::TimerCallbackInjectionUnsupported { .. });
                let error = self.executor.with_signal_effects(error, None);
                if timer_refusal {
                    self.record_timer_refusal(error);
                } else {
                    self.signal_handler(HandlerSignal::RuntimeError(error));
                }
                return std::future::pending().await;
            }
        };
        self.finish_injection(raw, plan).await
    }

    /// Preserve a previously selected nonlocal disposition. Its outer owner
    /// folds the sticky private cause after settling the selected effects.
    fn signal_ordinary_failure(&self, error: Error) {
        // Admission failure is the backend ending the run, so a call
        // still on the stack says that rather than abandoned. An
        // earlier refusal keeps its ending, since the first wins.
        self.executor
            .set_lifecycle_ending(reverie::provider::lifecycle::CallClose::BackendFailure);
        if self.timer_refusal_recorded {
            return;
        }
        let mut signal = self
            .handler_signal
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *signal = Some(match signal.take() {
            Some(HandlerSignal::RuntimeError(prior)) => HandlerSignal::RuntimeError(
                crate::entry::driver::combine_pending::<()>(Err(prior), Err(error)).unwrap_err(),
            ),
            Some(selected) => selected,
            None => HandlerSignal::RuntimeError(error),
        });
    }

    fn check_ordinary_operation(&self) -> Result<()> {
        self.entry_watch
            .check_operation(self.memory.operation_origin())
    }

    async fn admit_ordinary_operation(&self) {
        if let Err(error) = self.check_ordinary_operation() {
            self.signal_ordinary_failure(error);
            std::future::pending::<()>().await;
        }
    }

    /// Stop a continuation only after irreversible signal bookkeeping has
    /// been retained. The ordinary admission check does not own that ledger.
    async fn resume_ordinary_operation(&mut self, raw: Option<i64>) {
        if let Err(error) = self.check_ordinary_operation() {
            // A selected result already owns its ledger or nonlocal action.
            // Do not copy that ledger into another branch of the error tree.
            let selected = self
                .handler_signal
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .is_some();
            let error = if selected {
                error
            } else {
                self.executor.with_signal_effects(error, raw)
            };
            self.signal_ordinary_failure(error);
            std::future::pending::<()>().await;
        }
    }

    fn signal_handler(&self, signal: HandlerSignal) {
        // A call still in its cell never ran. Cancellation and a group
        // exit mean its task or group is already ending; anything else
        // that parks the callback is the backend ending the run by name.
        // A tail injection that completed has no record left to close.
        {
            use reverie::provider::lifecycle::CallClose;
            use reverie::provider::lifecycle::RefusalReason;
            self.executor.set_lifecycle_ending(match signal {
                HandlerSignal::ParkedCancelled(_)
                | HandlerSignal::ThreadCancelled
                | HandlerSignal::GroupExit(_) => CallClose::Refused(RefusalReason::AlreadyEnding),
                HandlerSignal::ParkedFatal(_) => CallClose::CallerGone,
                HandlerSignal::ParkedRetired(_)
                | HandlerSignal::ThreadRetired
                | HandlerSignal::RuntimeError(_) => CallClose::BackendFailure,
                // A leftover exit or exec ends the callback before this
                // call runs, so its task was already ending.
                HandlerSignal::TailInjected { .. } => {
                    CallClose::Refused(RefusalReason::AlreadyEnding)
                }
            });
        }
        if self.timer_refusal_recorded {
            return;
        }
        *self
            .handler_signal
            .lock()
            .expect("KVM handler signal lock poisoned") = Some(signal);
    }

    /// Record a timer callback's refused injection, `error`, as the
    /// callback's outcome, which nothing replaces afterwards: neither
    /// `signal_handler` nor `signal_ordinary_failure` writes over it, and
    /// every later injection waits in `hold_timer_refusal` before it does
    /// anything. A Tool that polls the refused injection, drops it and
    /// carries on can therefore neither exit, retire or cancel the thread in
    /// its place nor run another injection; the driver finds the refusal once
    /// the callback suspends or returns. Its writes to guest memory and its
    /// stack, through handles it already holds, are not held back: a named
    /// limit in `preemption_timer.rs`.
    fn record_timer_refusal(&mut self, error: Error) {
        self.executor
            .set_lifecycle_ending(reverie::provider::lifecycle::CallClose::Refused(
                reverie::provider::lifecycle::RefusalReason::NotAllowedInCallback,
            ));
        self.signal_handler(HandlerSignal::RuntimeError(error));
        self.timer_refusal_recorded = true;
    }

    /// Never returns once this timer callback has had an injection refused
    /// (see `record_timer_refusal`).
    async fn hold_timer_refusal(&self) {
        if self.timer_refusal_recorded {
            std::future::pending::<()>().await;
        }
    }
}

#[reverie::tool]
impl<T: Tool> GlobalRPC<T::GlobalState> for KvmGuest<'_, T> {
    async fn send_rpc(
        &self,
        message: <T::GlobalState as GlobalTool>::Request,
    ) -> <T::GlobalState as GlobalTool>::Response {
        if self
            .notifying_dequeue
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return self.global_state.receive_rpc(self.tid, message).await;
        }
        // Route by the issuing thread's tid: the scheduler keys each thread's
        // turn (and global-time accounting) on the RPC sender. For a
        // CLONE_THREAD worker this is the worker tid, not the thread-group pid.
        // An independent process may finish ordinary work after a peer fails,
        // but a pending ordinary RPC can prevent its owner's physical join.
        // Signal the driver and leave this response unconstructed on failure.
        // Consuming hooks use KvmGlobal instead and must still deregister.
        self.admit_ordinary_operation().await;
        let response = {
            let mut private_failure = pin!(self.entry_watch.wait());
            // Built but never polled when the thread lends its kept wait: an
            // unpolled async fn has taken no waiter and made no subscription.
            let mut failure = pin!(wait_for_failure(
                self.global_state,
                self.rpc_failure
                    .is_none()
                    .then(|| self.executor.failure_subscription())
                    .flatten(),
            ));
            let listener = self
                .rpc_failure
                .map(crate::failure::RpcFailureListener::new);
            let mut failure_check = |context: &mut std::task::Context<'_>| match &listener {
                Some(kept) => kept.poll(context),
                None if failure.as_mut().poll(context).is_ready() => FailureCheck::Failed,
                None => FailureCheck::Clear,
            };
            // Admission precedes construction: an implementation of receive_rpc
            // can perform work before returning its future.
            let mut response = pin!(self.global_state.receive_rpc(self.tid, message));
            // A response that completed while the failure check was Unknown,
            // held until a later check is Clear.
            let mut completed = None;
            poll_fn(|context| {
                let _ = private_failure.as_mut().poll(context);
                if let Err(error) = self.check_ordinary_operation() {
                    self.signal_ordinary_failure(error);
                    return Poll::Ready(None);
                }
                match failure_check(context) {
                    FailureCheck::Failed => {
                        self.signal_ordinary_failure(Error::RunAborted);
                        return Poll::Ready(None);
                    }
                    // Woken when the wait is released; until then a failure
                    // may already be published, so the response waits.
                    FailureCheck::Unknown => return Poll::Pending,
                    FailureCheck::Clear => {}
                }
                if completed.is_none() {
                    if let Poll::Ready(result) = response.as_mut().poll(context) {
                        completed = Some(result);
                    }
                    if let Err(error) = self.check_ordinary_operation() {
                        // Retain the cause before dropping a ready response: its
                        // destructor can unwind into the existing outer catcher.
                        self.signal_ordinary_failure(error);
                        return Poll::Ready(None);
                    }
                    match failure_check(context) {
                        FailureCheck::Failed => {
                            self.signal_ordinary_failure(Error::RunAborted);
                            return Poll::Ready(None);
                        }
                        FailureCheck::Unknown => return Poll::Pending,
                        FailureCheck::Clear => {}
                    }
                }
                match completed.take() {
                    Some(result) => Poll::Ready(Some(result)),
                    None => Poll::Pending,
                }
            })
            .await
        };
        match response {
            Some(response) => response,
            None => {
                // The signal already owns the cause before ordinary request
                // destruction. Repolling this losing future cannot dispatch.
                std::future::pending().await
            }
        }
    }

    fn config(&self) -> &<T::GlobalState as GlobalTool>::Config {
        self.config
    }
}

/// The message of the `Unsupported` error that `KvmGuest::set_timer_precise`
/// returns.
const INSTRUCTION_OFFSET_REFUSAL: &str = "the KVM backend delivers a precise timer event at \
     its RCB count; it does not step instructions past it (TimerSchedule::RcbsAndInstructions)";

#[reverie::tool]
impl<T: Tool> Guest<T> for KvmGuest<'_, T> {
    fn has_cpuid_interception(&self) -> bool {
        self.executor.has_cpuid_interception()
    }

    fn pidfd_self_spelling(&self) -> reverie::PidfdSelfSpelling {
        self.executor.pidfd_self_spelling()
    }

    // This backend has no stopped-generation private input implementation.
    // The typed default injection methods refuse without issuing a native call.
    fn reserved_input_control(&self) -> Option<reverie::reserved_input::ReservedInputControl> {
        None
    }

    type Memory = UserMemory;
    type Stack = KvmStack;

    fn tid(&self) -> Pid {
        self.tid
    }

    fn pid(&self) -> Pid {
        self.pid
    }

    fn ppid(&self) -> Option<Pid> {
        self.executor.traced_parent()
    }

    // The KVM bootstrap builds page tables and loads the image from the host;
    // no guest-resident runtime issues syscalls through the Tool.
    fn is_backend_runtime_bootstrap(&self) -> bool {
        false
    }

    fn memory(&self) -> Self::Memory {
        self.memory.user()
    }

    fn auxv(&self) -> Auxv {
        Auxv::from_entries(self.auxv.iter().copied())
    }

    // The loader builds the image's initial stack itself, so its stack
    // pointer is known exactly, for every task of the image.
    fn initial_stack_pointer(&self) -> Option<u64> {
        self.executor.initial_stack_pointer()
    }

    fn thread_state_mut(&mut self) -> &mut T::ThreadState {
        self.thread_state
    }

    fn thread_state(&self) -> &T::ThreadState {
        self.thread_state
    }

    async fn regs(&mut self) -> libc::user_regs_struct {
        *self.registers
    }

    async fn defer_signal_delivery(
        &mut self,
        event: SignalEvent,
    ) -> std::result::Result<(), reverie::Error> {
        self.admit_ordinary_operation().await;
        self.executor
            .defer_signal_delivery(event)
            .map_err(Into::into)
    }

    async fn queue_child_exit_signal(
        &mut self,
        event: SignalEvent,
    ) -> reverie::ChildExitSignalOutcome {
        self.admit_ordinary_operation().await;
        self.executor.queue_child_exit_signal(event)
    }

    async fn queue_process_alarm_signal(
        &mut self,
        event: SignalEvent,
    ) -> reverie::ProcessAlarmSignalOutcome {
        self.admit_ordinary_operation().await;
        self.executor.queue_process_alarm_signal(event)
    }

    fn signal_task_identity(&self) -> Option<reverie::SignalTaskIdentity> {
        self.executor.signal_task_identity()
    }
    fn signal_control_mode(&self) -> reverie::BackendSignalControlMode {
        // The run's shared signal registry records the installed mode. Only
        // the static-ELF executor can hold a ToolControlled installation.
        if self.executor.signal_controlled() {
            reverie::BackendSignalControlMode::ToolControlled
        } else {
            reverie::BackendSignalControlMode::Unchanged
        }
    }
    fn parked_signal_site(&self) -> Option<reverie::CallbackSignalSite> {
        if self
            .notifying_dequeue
            .load(std::sync::atomic::Ordering::Acquire)
            || self.stack_checked_out.load(Ordering::Acquire)
        {
            None
        } else {
            self.executor.parked_signal_site()
        }
    }
    fn polled_read_signal_site(
        &self,
        call: reverie::syscalls::Read,
    ) -> Option<reverie::CallbackSignalSite> {
        if self
            .notifying_dequeue
            .load(std::sync::atomic::Ordering::Acquire)
            || self.observation_lease.is_some()
            || self.stack_checked_out.load(Ordering::Acquire)
        {
            None
        } else {
            self.executor.polled_read_signal_site(call)
        }
    }
    fn captured_write_signal_site(
        &self,
        call: reverie::syscalls::Write,
    ) -> Option<reverie::CallbackSignalSite> {
        if self
            .notifying_dequeue
            .load(std::sync::atomic::Ordering::Acquire)
            || self.observation_lease.is_some()
            || self.stack_checked_out.load(Ordering::Acquire)
        {
            None
        } else {
            self.executor.captured_write_signal_site(call)
        }
    }
    fn parent_death_syscall_preflight(
        &self,
        call: reverie::syscalls::Syscall,
    ) -> std::result::Result<reverie::ParentDeathSyscallAdmission, reverie::Error> {
        if self
            .notifying_dequeue
            .load(std::sync::atomic::Ordering::Acquire)
            || self.observation_lease.is_some()
            || self.stack_checked_out.load(Ordering::Acquire)
        {
            return Err(reverie::Error::Tool(
                Error::ParentDeathSignal {
                    operation: "original-call preflight during foreign observation",
                    errno: libc::ENOSYS,
                }
                .into(),
            ));
        }
        self.executor.parent_death_syscall_preflight(call)
    }
    fn signal_observation_lease(&self) -> Option<reverie::ParkedObservationLease> {
        self.observation_lease
    }
    async fn observe_parked_signal(
        &mut self,
        site: reverie::CallbackSignalSite,
        lease: reverie::ParkedObservationLease,
    ) -> std::result::Result<reverie::ParkedSignalObservation, reverie::SignalObservationFailure>
    {
        self.admit_ordinary_operation().await;
        self.observe_parked_signal_impl(site, lease).await
    }
    fn parked_signal_failure_context(&self) -> Option<reverie::ParkedSignalFailureContext> {
        self.executor.signal_failure_context()
    }
    async fn terminate_from_parked_signal(
        &mut self,
        selection: reverie::PreparedSignalToken,
    ) -> std::result::Result<Never, reverie::SignalObservationFailure> {
        if !self.executor.prepared_signal_is_fatal(selection) {
            return Err(reverie::SignalObservationFailure::RejectedBeforeRemoval {
                errno: Errno::EINVAL,
            });
        }
        self.signal_handler(HandlerSignal::ParkedFatal(selection));
        std::future::pending().await
    }
    async fn cancel_parked_signal(
        &mut self,
        context: reverie::ParkedSignalFailureContext,
    ) -> std::result::Result<Never, reverie::SignalObservationFailure> {
        if !self.executor.signal_failure_context_is_current(context) {
            return Err(reverie::SignalObservationFailure::RejectedBeforeRemoval {
                errno: Errno::EINVAL,
            });
        }
        self.signal_handler(HandlerSignal::ParkedCancelled(context));
        std::future::pending().await
    }

    async fn stack(&mut self) -> Self::Stack {
        self.admit_ordinary_operation().await;
        KvmStack::new(
            self.memory.clone(),
            self.tool_stack_top,
            self.stack_checked_out.clone(),
        )
    }

    async fn daemonize(&mut self) {}

    async fn inject_with_purpose<S: SyscallInfo>(
        &mut self,
        syscall: S,
        purpose: reverie::InjectionPurpose,
    ) -> std::result::Result<i64, reverie::Error> {
        // This route keeps its existing guarded injection behavior.
        match purpose {
            reverie::InjectionPurpose::Application
            | reverie::InjectionPurpose::Pselect6WrapperValidation => {
                self.inject(syscall).await.map_err(reverie::Error::from)
            }
        }
    }

    async fn inject<S: SyscallInfo>(&mut self, syscall: S) -> std::result::Result<i64, Errno> {
        self.inject_guarded(syscall, None).await
    }

    async fn tail_inject<S: SyscallInfo>(&mut self, syscall: S) -> Never {
        let request = SyscallRequest::from_syscall(syscall);
        // One record per request, and the guard stays in this future.
        // Parking before the inner injection therefore closes it on
        // drop instead of stranding it in the guest for a later call.
        let guard = self.executor.begin_lifecycle_call(&request, &self.memory);
        if self.timer_refusal_recorded {
            self.executor
                .set_lifecycle_ending(reverie::provider::lifecycle::CallClose::Refused(
                    reverie::provider::lifecycle::RefusalReason::NotAllowedInCallback,
                ));
        }
        self.hold_timer_refusal().await;
        self.admit_ordinary_operation().await;
        self.executor.invalidate_polled_read_attempt();
        if !self.executor.tail_injection_allowed(&request) {
            // Refuse before executing any syscall so write/fd/process/address-
            // space/pending/exit state cannot change before the hook errors.
            match self.executor.terminal_injection_refusal(&request) {
                Some(error) => self.record_timer_refusal(error),
                None => {
                    self.executor.set_lifecycle_ending(
                        reverie::provider::lifecycle::CallClose::Refused(
                            reverie::provider::lifecycle::RefusalReason::NotAllowedInCallback,
                        ),
                    );
                    self.signal_handler(HandlerSignal::RuntimeError(Error::Reverie(
                        Errno::ENOSYS.into(),
                    )))
                }
            }
            drop(guard);
            return std::future::pending().await;
        }
        let result = self.inject_guarded(syscall, guard).await;
        self.signal_handler(HandlerSignal::TailInjected {
            result,
            image_replaced: false,
            process_exited: false,
        });
        std::future::pending().await
    }

    async fn cancel_current_thread(&mut self) -> Never {
        if let Some(context) = self.executor.signal_failure_context() {
            self.signal_handler(HandlerSignal::ParkedCancelled(context));
            return std::future::pending().await;
        }
        if self
            .notifying_dequeue
            .load(std::sync::atomic::Ordering::Acquire)
        {
            // A consuming notification cannot turn an irreversible removal
            // into a successful thread cancellation, even outside a parked wait.
            let error = self.executor.with_signal_effects(Error::RunAborted, None);
            self.signal_handler(HandlerSignal::RuntimeError(error));
        } else {
            self.signal_handler(HandlerSignal::ThreadCancelled);
        }
        std::future::pending().await
    }

    async fn retire_current_thread(&mut self) -> Never {
        if self
            .notifying_dequeue
            .load(std::sync::atomic::Ordering::Acquire)
        {
            // A consuming notification cannot turn an irreversible removal
            // into a successful thread retirement, even outside a parked wait.
            let error = self.executor.with_signal_effects(Error::RunAborted, None);
            self.signal_handler(HandlerSignal::RuntimeError(error));
        } else if let Some(context) = self.executor.signal_failure_context() {
            self.signal_handler(HandlerSignal::ParkedRetired(context));
        } else {
            self.signal_handler(HandlerSignal::ThreadRetired);
        }
        std::future::pending().await
    }

    /// Requests an imprecise timer event (see `preemption_timer.rs` for how it
    /// is decided and delivered). The schedule maps to RCBs as in
    /// reverie-ptrace: `Rcbs(r)` and `RcbsAndInstructions(r, _)` request `r`,
    /// since an imprecise event is not stepped past its count, and `Time` is
    /// converted at reverie-ptrace's rate. A request for 0 RCBs is refused
    /// with `EINVAL` and leaves the outstanding request in place.
    fn set_timer(&mut self, schedule: TimerSchedule) -> std::result::Result<(), reverie::Error> {
        if let Err(error) = self.check_ordinary_operation() {
            self.signal_ordinary_failure(error);
            return Err(Errno::EIO.into());
        }
        let ticks = match schedule {
            TimerSchedule::Rcbs(rcbs) | TimerSchedule::RcbsAndInstructions(rcbs, _) => rcbs,
            TimerSchedule::Time(duration) => crate::preemption_timer::rcbs_for_duration(duration),
        };
        if ticks == 0 {
            return Err(Errno::EINVAL.into());
        }
        self.executor
            .request_timer(ticks, crate::preemption_timer::TimerKind::Imprecise)
            .map_err(|error| reverie::Error::Io(std::io::Error::other(error)))
    }

    /// Requests a precise timer event (see `preemption_timer.rs`), delivered
    /// exactly when the clock reaches its count, with the schedule mapped as
    /// in reverie-ptrace: `Rcbs(r)` requests `r` RCBs, `Time` is converted
    /// at reverie-ptrace's rate, and a request for 0 RCBs is refused with
    /// `EINVAL`. `RcbsAndInstructions` is refused with an `Unsupported` I/O
    /// error, so that a Tool that propagates it fails the run: this backend
    /// does not step instructions past the count.
    fn set_timer_precise(
        &mut self,
        schedule: TimerSchedule,
    ) -> std::result::Result<(), reverie::Error> {
        if let Err(error) = self.check_ordinary_operation() {
            self.signal_ordinary_failure(error);
            return Err(Errno::EIO.into());
        }
        let ticks = match schedule {
            TimerSchedule::Rcbs(rcbs) => rcbs,
            TimerSchedule::Time(duration) => crate::preemption_timer::rcbs_for_duration(duration),
            TimerSchedule::RcbsAndInstructions(..) => {
                return Err(reverie::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    INSTRUCTION_OFFSET_REFUSAL,
                )));
            }
        };
        if ticks == 0 {
            return Err(Errno::EINVAL.into());
        }
        self.executor
            .request_timer(ticks, crate::preemption_timer::TimerKind::Precise)
            .map_err(|error| reverie::Error::Io(std::io::Error::other(error)))
    }

    fn read_clock(&mut self) -> std::result::Result<u64, reverie::Error> {
        if let Err(error) = self.check_ordinary_operation() {
            self.signal_ordinary_failure(error);
            return Err(Errno::EIO.into());
        }
        self.executor
            .read_clock()
            .map_err(|error| reverie::Error::Io(std::io::Error::other(error)))
    }

    fn detlog_memory_regions(&self) -> Option<Vec<DetlogMemoryRegion>> {
        // For KVM, `pid()` is the host VMM process, so the default
        // `/proc/<pid>/maps` enumeration would hash the VMM's own stack/heap at
        // host addresses that are not valid guest addresses. Report the real
        // guest-address regions instead, readable through `memory()`.
        let mut regions = Vec::new();

        // Heap: the brk-managed heap lies in [heap_base, program_break), where
        // heap_base is the initial break (align_up(main_end)). The guest can
        // unmap or protect pages inside it, so report each readable run as
        // its own region, as Linux's maps list each heap mapping: hashing
        // then reads only readable memory and cannot fail. The gap below
        // heap_base (down to BOOT_RESERVED_END) is never hashed. An empty
        // heap (the guest never grew its break) reports nothing.
        if let Some((heap_base, program_break)) = self.executor.heap_region() {
            for (start, end) in live_heap_extents(&self.memory, heap_base, program_break) {
                regions.push(DetlogMemoryRegion {
                    kind: DetlogRegionKind::Heap,
                    start,
                    end,
                });
            }
        }

        // Stack: the live stack spans [rsp, end of its accessible run). The
        // initial stack's run ends at most at USER_STACK_TOP, at the top of the
        // user address space as on Linux. A stack below it (a thread's, in
        // memory it mapped) ends at its first inaccessible page, at most at
        // the end of the window or identity addresses holding it. The unused
        // pages below rsp are deterministically zeroed at
        // setup, so hashing the live region is both cheaper than the full
        // mapping and deterministic across the two runs of a `--verify` pair
        // (execution is deterministic, so rsp is identical at the same syscall
        // stop).
        let rsp = self.registers.rsp;
        if let Some(end) = live_stack_end(&self.memory, rsp) {
            regions.push(DetlogMemoryRegion {
                kind: DetlogRegionKind::Stack,
                start: rsp,
                end,
            });
        }

        Some(regions)
    }

    fn take_unsupported_refusal(&mut self) -> Option<reverie::UnsupportedRefusal> {
        self.unsupported_refusal.take()
    }

    fn injected_syscalls(&self) -> Option<u64> {
        Some(self.injected_syscalls)
    }

    fn storable_memory_ranges(&self) -> std::result::Result<Vec<(u64, u64)>, reverie::Error> {
        // `pid()` is the host VMM process, whose `/proc/<pid>/maps` describes
        // host addresses, not guest ones. The executor stores a syscall's
        // output, such as `time(2)`'s `tloc`, through `UserMemory`, which
        // admits only the user pages that the guest's memory records as
        // accessible, so report those pages.
        Ok(self.memory.user_storable_ranges())
    }

    fn user_address_limit(&self) -> std::result::Result<reverie::UserAddressLimit, reverie::Error> {
        // The guest's page tables are four-level whatever the host's are, and
        // the executor checks guest ranges against this limit, not the host
        // kernel's, which can be the five-level one. Its vectored-I/O import
        // shortens a lone vector to MAX_RW_COUNT before the check, as Linux
        // 6.4 and later do, whatever the host kernel does.
        Ok(crate::executor::GUEST_USER_ADDRESS_LIMIT)
    }

    fn descriptor_status(
        &self,
        fd: i32,
    ) -> std::result::Result<reverie::DescriptorStatus, reverie::FactError> {
        // `pid()` and `tid()` name no host task whose `fdinfo` is the
        // guest's. The executor answers from the descriptor table the task's
        // syscalls use, through the host descriptors behind it; its gaps (a
        // record lock reported as the OFD lock it is held as, refused flock,
        // descriptions it keeps itself) are documented on the executor's
        // facts module.
        self.executor.descriptor_status(fd)
    }

    fn signal_sets(
        &self,
        tid: Pid,
    ) -> std::result::Result<reverie::SignalSets, reverie::FactError> {
        // `tid` is in the guest's own numbering, as `tid()` is, and no host
        // task has the guest's signal state. The executor answers from the
        // signal state it delivers from, for a live thread of the run in any
        // process; it refuses real-time signals, so none is ever pending.
        self.executor.signal_sets(tid)
    }

    fn task_umask(&self, tid: Pid) -> std::result::Result<u16, reverie::FactError> {
        self.executor.task_umask(tid)
    }

    fn link_path(
        &self,
        tid: Pid,
        link: reverie::PathLink,
    ) -> std::result::Result<reverie::LinkPath, reverie::FactError> {
        // `tid` is in the guest's own numbering, and no host task has the
        // guest's links. The executor answers from its own descriptor table,
        // image and working directory handles, for the asking thread's
        // process; its limits are documented on the executor's facts module.
        self.executor.link_path(tid, link)
    }

    fn memory_map(&self, tid: Pid) -> std::result::Result<reverie::MemoryMap, reverie::FactError> {
        // `pid()` is the host VMM process, whose `/proc/<pid>/maps` describes
        // host addresses, and no host task has the guest's address space. The
        // executor lists the mappings it can establish exactly (the stack
        // window's) for the asking thread's process, and marks the list
        // incomplete; its limits are documented on the executor's facts
        // module.
        self.executor.memory_map(tid)
    }

    fn memory_map_overlaps(
        &self,
        tid: Pid,
        start: u64,
        end: u64,
    ) -> std::result::Result<bool, reverie::FactError> {
        // As `memory_map`, from the executor's record of the address space.
        self.executor.memory_map_overlaps(tid, start, end)
    }
}

/// The readable runs of the heap `[heap_base, program_break)`, in address
/// order, for hashing: see `detlog_memory_regions`. A page the guest unmapped
/// or made unreadable splits the heap; each run can be read whole.
fn live_heap_extents(memory: &GuestMemory, heap_base: u64, program_break: u64) -> Vec<(u64, u64)> {
    const PAGE: u64 = 4096;
    let mut extents = Vec::new();
    let mut start = heap_base;
    while start < program_break {
        let readable = usize::try_from(program_break - start)
            .ok()
            .and_then(|length| memory.user().user_accessible_prefix(start, length).ok())
            .unwrap_or(0) as u64;
        if readable != 0 {
            extents.push((start, start + readable));
            start += readable;
        } else {
            // Skip the unreadable page holding `start`.
            start = (start / PAGE + 1) * PAGE;
        }
    }
    extents
}

/// The exclusive end of the live stack that starts at `rsp`, for hashing: see
/// `detlog_memory_regions`. The region runs over the accessible pages from
/// `rsp` upward and stops at the first page a read would fault on, so it can
/// always be read whole. `None` when `rsp` is not on an accessible page.
fn live_stack_end(memory: &GuestMemory, rsp: u64) -> Option<u64> {
    // The run cannot pass the end of the user addresses holding rsp: the
    // window holding it (the initial stack's, or the mmap window, where
    // threads' stacks are mapped), or else the identity addresses.
    let (windows, identity_end) = memory.user_layout();
    let limit = if let Some(window) = windows
        .iter()
        .find(|window| window.user_start <= rsp && rsp < window.user_end)
    {
        window.user_end
    } else if rsp >= memory.guest_base() && rsp < identity_end {
        identity_end
    } else {
        return None;
    };
    let length = usize::try_from(limit.checked_sub(rsp)?).ok()?;
    let accessible = memory.user().user_accessible_prefix(rsp, length).ok()?;
    (accessible != 0).then_some(rsp + accessible as u64)
}

/// A stack allocator backed by a low page reserved for Tool injection buffers.
pub struct KvmStack {
    memory: UserMemory,
    entry_watch: crate::entry::driver::EntryDriverWatch,
    operation_origin: Option<crate::entry::owner::OperationOrigin>,
    top: u64,
    stack_pointer: u64,
    capacity: usize,
    writes: Vec<(u64, Vec<u8>)>,
    checked_out: Option<Arc<AtomicBool>>,
}

impl KvmStack {
    fn new(memory: GuestMemory, top: u64, checked_out: Arc<AtomicBool>) -> Self {
        let bottom = top
            .checked_sub(TOOL_STACK_SIZE)
            .expect("KVM Tool stack address underflow");
        assert!(
            memory.guest_base() <= bottom && top <= memory.guest_end(),
            "KVM Tool stack lies outside guest memory"
        );
        assert!(
            !checked_out.swap(true, Ordering::SeqCst),
            "cannot retrieve a KVM guest stack while its previous guard is live",
        );
        Self {
            capacity: STACK_CAPACITY,
            entry_watch: crate::entry::driver::EntryDriverWatch::for_memory(&memory),
            operation_origin: memory.entry_origin().operation,
            memory: memory.user(),
            top,
            stack_pointer: top,
            writes: Vec::new(),
            checked_out: Some(checked_out),
        }
    }

    fn allocate<'stack, T>(&mut self, bytes: Vec<u8>) -> AddrMut<'stack, T> {
        let alignment = std::mem::align_of::<T>() as u64;
        let unaligned = self
            .stack_pointer
            .checked_sub(bytes.len() as u64)
            .expect("KVM guest stack address underflow");
        let address = unaligned & !(alignment - 1);
        assert!(
            self.top - address <= self.capacity as u64,
            "KVM guest stack overflow: capacity={} requested={}",
            self.capacity,
            self.top - address,
        );
        self.stack_pointer = address;
        self.writes.push((address, bytes));
        AddrMut::from_raw(address as usize)
            .expect("KVM guest stack allocation produced a null address")
    }
}

impl Drop for KvmStack {
    fn drop(&mut self) {
        if let Some(checked_out) = self.checked_out.take() {
            assert!(
                checked_out.swap(false, Ordering::SeqCst),
                "KVM stack dropped without a checked-out stack",
            );
        }
    }
}

/// Guard returned after KVM guest stack writes are committed.
pub struct KvmStackGuard {
    checked_out: Arc<AtomicBool>,
}

impl Drop for KvmStackGuard {
    fn drop(&mut self) {
        assert!(
            self.checked_out.swap(false, Ordering::SeqCst),
            "KVM stack guard dropped without a checked-out stack",
        );
    }
}

impl Stack for KvmStack {
    type StackGuard = KvmStackGuard;

    fn size(&self) -> usize {
        (self.top - self.stack_pointer) as usize
    }

    fn capacity(&self) -> usize {
        self.capacity
    }

    fn push<'stack, T>(&mut self, value: T) -> Addr<'stack, T> {
        let bytes = unsafe {
            std::slice::from_raw_parts(
                std::ptr::from_ref(&value).cast::<u8>(),
                std::mem::size_of::<T>(),
            )
        }
        .to_vec();
        self.allocate(bytes).into()
    }

    fn reserve<'stack, T>(&mut self) -> AddrMut<'stack, T> {
        self.allocate(vec![0; std::mem::size_of::<T>()])
    }

    fn commit(mut self) -> std::result::Result<Self::StackGuard, Errno> {
        self.entry_watch
            .check_operation(self.operation_origin.as_ref())
            .map_err(|_| Errno::EIO)?;
        for (address, bytes) in &self.writes {
            self.entry_watch
                .check_operation(self.operation_origin.as_ref())
                .map_err(|_| Errno::EIO)?;
            self.memory.write_injection(*address, bytes).map_err(|_| {
                if self
                    .entry_watch
                    .check_operation(self.operation_origin.as_ref())
                    .is_err()
                {
                    Errno::EIO
                } else {
                    Errno::EFAULT
                }
            })?;
            self.entry_watch
                .check_operation(self.operation_origin.as_ref())
                .map_err(|_| Errno::EIO)?;
        }
        Ok(KvmStackGuard {
            checked_out: self
                .checked_out
                .take()
                .expect("KVM stack commit lost its checkout"),
        })
    }
}

impl MemoryAccess for KvmStack {
    fn write_with_user_access(
        &mut self,
        addr: AddrMut<u8>,
        buf: &[u8],
    ) -> std::result::Result<usize, Errno> {
        self.memory.write_with_user_access(addr, buf)
    }

    fn check_scalar_destination(&mut self, addr: AddrMut<u8>, length: usize) -> ScalarDestination {
        self.memory.check_scalar_destination(addr, length)
    }

    fn read_remote_vectored(
        &self,
        read_from: &[RemoteIoVec],
        write_to: &mut [std::io::IoSliceMut],
    ) -> std::result::Result<usize, Errno> {
        self.memory.read_remote_vectored(read_from, write_to)
    }

    fn write_remote_vectored(
        &mut self,
        read_from: &[std::io::IoSlice],
        write_to: &[RemoteIoVec],
    ) -> std::result::Result<usize, Errno> {
        self.memory.write_remote_vectored(read_from, write_to)
    }
}

enum HandlerOutcome<T> {
    ParkedFatal(reverie::PreparedSignalToken),
    ParkedCancelled(reverie::ParkedSignalFailureContext),
    ParkedRetired(reverie::ParkedSignalFailureContext),
    Returned(T),
    RunFailed,
    ThreadCancelled,
    GroupExit(ExitStatus),
    ThreadRetired,
    TailInjected {
        result: std::result::Result<i64, Errno>,
        image_replaced: bool,
        process_exited: bool,
    },
    RuntimeError(Error),
}

/// Map only a completed callback value, after the actual Tool future has been
/// polled and destroyed by the driver. Nonlocal outcomes and payloads stay owned.
fn map_handler_completion<T, U>(
    completion: crate::failure::owned_future::CaughtFuture<HandlerOutcome<T>>,
    map: impl FnOnce(T) -> U,
) -> crate::failure::owned_future::CaughtFuture<HandlerOutcome<U>> {
    use crate::failure::owned_future::CaughtFuture;
    let output = completion.output.map(|outcome| match outcome {
        HandlerOutcome::Returned(value) => HandlerOutcome::Returned(map(value)),
        HandlerOutcome::ParkedFatal(value) => HandlerOutcome::ParkedFatal(value),
        HandlerOutcome::ParkedCancelled(value) => HandlerOutcome::ParkedCancelled(value),
        HandlerOutcome::ParkedRetired(value) => HandlerOutcome::ParkedRetired(value),
        HandlerOutcome::RunFailed => HandlerOutcome::RunFailed,
        HandlerOutcome::ThreadCancelled => HandlerOutcome::ThreadCancelled,
        HandlerOutcome::GroupExit(status) => HandlerOutcome::GroupExit(status),
        HandlerOutcome::ThreadRetired => HandlerOutcome::ThreadRetired,
        HandlerOutcome::TailInjected {
            result,
            image_replaced,
            process_exited,
        } => HandlerOutcome::TailInjected {
            result,
            image_replaced,
            process_exited,
        },
        HandlerOutcome::RuntimeError(error) => HandlerOutcome::RuntimeError(error),
    });
    CaughtFuture {
        output,
        panics: completion.panics,
    }
}

/// Scratch teardown follows destruction of the callback. An injected action
/// error has not yet been published, so keep it ahead of any teardown error.
fn finish_handler_scratch<T>(
    outcome: HandlerOutcome<T>,
    hidden: Result<()>,
) -> Result<HandlerOutcome<T>> {
    match outcome {
        HandlerOutcome::RuntimeError(error) => Ok(HandlerOutcome::RuntimeError(
            error.with_cleanup(hidden.err().into_iter().collect()),
        )),
        outcome => hidden.map(|()| outcome),
    }
}

/// Constant-time membership in a [`Subscription`]'s syscalls. `Subscription`
/// offers only iteration, and scanning its whole syscall set on every guest
/// syscall cost about 2.5% of a KVM guest syscall. Built once per loop.
struct SubscribedSyscalls {
    bits: [u64; 16],
    /// Numbers past the bitmap, kept so membership never depends on its size.
    wide: Vec<reverie::syscalls::Sysno>,
}

impl SubscribedSyscalls {
    fn new(subscriptions: &Subscription) -> Self {
        let mut bits = [0u64; 16];
        let mut wide = Vec::new();
        for number in subscriptions.iter_syscalls() {
            match usize::try_from(number.id()) {
                Ok(index) if index < bits.len() * 64 => bits[index / 64] |= 1 << (index % 64),
                _ => wide.push(number),
            }
        }
        Self { bits, wide }
    }

    fn contains(&self, number: reverie::syscalls::Sysno) -> bool {
        match usize::try_from(number.id()) {
            Ok(index) if index < self.bits.len() * 64 => {
                self.bits[index / 64] & (1 << (index % 64)) != 0
            }
            _ => self.wide.contains(&number),
        }
    }
}

#[cfg(test)]
#[test]
fn subscribed_syscalls_agree_with_the_subscription_for_every_number() {
    use reverie::syscalls::Sysno;
    let mut some = Subscription::none();
    some.syscalls([Sysno::read, Sysno::getppid, Sysno::execve, Sysno::clone3]);
    for subscription in [Subscription::all(), Subscription::none(), some] {
        let fast = SubscribedSyscalls::new(&subscription);
        // `Sysno::iter()` stops before `Sysno::last()`; check that one too.
        for number in Sysno::iter().chain(std::iter::once(Sysno::last())) {
            assert_eq!(
                fast.contains(number),
                subscription.iter_syscalls().any(|other| other == number),
                "{number}"
            );
        }
    }
}

#[cfg(test)]
mod handler_scratch_tests {
    use super::*;

    #[test]
    fn injected_error_survives_scratch_failure_after_callback_destruction() {
        struct CallbackGuard(Arc<AtomicBool>);
        impl Drop for CallbackGuard {
            fn drop(&mut self) {
                assert!(!self.0.swap(true, Ordering::SeqCst));
            }
        }

        for hide_fails in [false, true] {
            let destroyed = Arc::new(AtomicBool::new(false));
            let guard = CallbackGuard(destroyed.clone());
            let primary = Arc::new(Error::HostIo(std::io::Error::from_raw_os_error(
                libc::EAGAIN,
            )));
            let scratch = Arc::new(Error::GuestClock("scratch cleanup".to_owned()));
            let signal = Arc::new(Mutex::new(None));
            let callback_signal = signal.clone();
            let callback_error = primary.clone();
            let outcome = futures::executor::block_on(drive_handler(
                async move {
                    let _guard = guard;
                    *callback_signal.lock().unwrap() = Some(HandlerSignal::RuntimeError(
                        Error::SharedFailure(callback_error),
                    ));
                    std::future::pending::<()>().await
                },
                signal,
                Arc::new(Mutex::new(Vec::new())),
                std::future::pending(),
            ));
            assert!(destroyed.load(Ordering::SeqCst));
            let hidden = if hide_fails {
                Err(Error::SharedFailure(scratch.clone()))
            } else {
                Ok(())
            };
            let HandlerOutcome::RuntimeError(error) =
                finish_handler_scratch(outcome, hidden).unwrap()
            else {
                panic!("injected failure was replaced");
            };
            assert!(error.retains_primary(&primary));
            if hide_fails {
                let Error::WithCleanup { cleanup, .. } = error else {
                    panic!("scratch failure was discarded");
                };
                assert_eq!(cleanup.len(), 1);
                assert!(cleanup[0].retains_primary(&scratch));
            } else {
                assert!(
                    matches!(error, Error::SharedFailure(ref error) if Arc::ptr_eq(error, &primary))
                );
            }
        }
    }

    #[test]
    fn ordinary_callback_value_requires_successful_scratch_cleanup() {
        assert!(matches!(
            finish_handler_scratch(HandlerOutcome::Returned(29), Ok(())),
            Ok(HandlerOutcome::Returned(29))
        ));
        let error = Arc::new(Error::GuestClock("scratch cleanup".to_owned()));
        let failed = finish_handler_scratch(
            HandlerOutcome::Returned(29),
            Err(Error::SharedFailure(error.clone())),
        );
        assert!(matches!(failed, Err(ref returned) if returned.retains_primary(&error)));
    }
}

/// A callback can terminate the thread without selecting a guest continuation.
enum CallbackOutcome<T> {
    Completed(T),
    ThreadCancelled,
    GroupExit(ExitStatus),
    ThreadRetired,
}

/// Linux repeats signal selection on the same exit-to-user path when a tracer
/// suppresses a signal or the replacement disposition ignores it. There are at
/// most two standard-signal domains of 31 entries; the bound also prevents a
/// Tool that keeps generating events from monopolizing one boundary forever.
const SIGNAL_SELECTIONS_PER_BOUNDARY: u32 = 64;

/// What the synchronous start of one signal-selection iteration decided.
/// Skipped and Declined both end the iteration with `Completed(None)`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SignalSelectionStart {
    /// The Tool lets the backend skip empty boundaries and this one is empty
    /// (signal_boundary_emptiness). `mask_saved` is whether a temporary-mask
    /// call left a saved mask, read under the same lock.
    Skipped { mask_saved: bool },
    /// The Tool authorized no delivery permit.
    Declined,
    /// Selection continues under the permit, if any, that is now registered.
    Select,
}

/// Where `filter_one_pending_signal_with_tool` starts its bounded loop. A
/// caller that already ran part of the first iteration synchronously says
/// how much, so the iteration bound and every read stay as before.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SignalBoundaryResume {
    /// Nothing has run yet.
    Fresh,
    /// The first iteration's synchronous start ran and returned `Select`.
    AfterSelectionStart,
    /// The whole first iteration ran, selected nothing, and its exit test
    /// found the boundary unfinished.
    AfterFirstIteration,
}

/// The part of a syscall-return selection iteration before its first await,
/// moved here from filter_next_pending_signal_with_tool so the ordinary return
/// site can run it without building any future. Its reads, their order, its
/// errors and its Tool calls are unchanged; it now also says which way it
/// selected nothing and, for a skip, the saved-mask bit that
/// signal_boundary_emptiness reads under the lock it already holds. The
/// caller excludes fault boundaries, as filter_next always did.
fn signal_selection_start<G: GlobalTool>(
    executor: &ElfExecutor,
    global_state: &G,
) -> Result<SignalSelectionStart> {
    #[cfg(test)]
    signal_return_observation::hook(
        signal_return_observation::HookPoint::BeforeSelectionStart,
        executor,
    );
    if executor.signal_controlled() && executor.delivery_permit().is_none() {
        let identity = executor.signal_task_identity().ok_or_else(|| {
            Error::UnexpectedVcpuExit("signal return lost task generation".to_owned())
        })?;
        // Most syscall returns have nothing to deliver. When the Tool
        // allows it, skip the permit round trip and the locked selection
        // at a boundary that provably selects nothing and changes nothing;
        // see signal_boundary_emptiness.
        if global_state.skip_empty_signal_boundaries()
            && let SignalBoundaryEmptiness::Empty { mask_saved } =
                executor.signal_boundary_emptiness()
        {
            #[cfg(test)]
            signal_return_observation::hook(
                signal_return_observation::HookPoint::AfterNothingSelected,
                executor,
            );
            return Ok(SignalSelectionStart::Skipped { mask_saved });
        }
        let permit = global_state
            .authorize_backend_signal_boundary(identity)
            .map_err(Error::Reverie)?;
        if permit.is_none() {
            #[cfg(test)]
            signal_return_observation::hook(
                signal_return_observation::HookPoint::AfterNothingSelected,
                executor,
            );
            return Ok(SignalSelectionStart::Declined);
        }
        if executor.delivery_permit() != permit {
            return Err(Error::UnexpectedVcpuExit(
                "unregistered signal return permit".to_owned(),
            ));
        }
    }
    Ok(SignalSelectionStart::Select)
}

/// The exit test after each selection iteration: the boundary is finished
/// unless it selected nothing, no exit is pending, a signal the mask leaves
/// unblocked is (still or newly) pending, and the thread may still take a
/// signal (`takes_no_signal`, asked only when the rest leaves the boundary
/// unfinished). Linux's get_signal takes a group exit before its next
/// dequeue also when it comes back after a tracer suppressed a signal or it
/// discarded an ignored one.
fn signal_selection_finished(
    executor: &ElfExecutor,
    pending: &CallbackOutcome<Option<PendingSignal>>,
    takes_no_signal: impl FnOnce() -> bool,
) -> bool {
    matches!(
        pending,
        CallbackOutcome::ThreadCancelled
            | CallbackOutcome::GroupExit(_)
            | CallbackOutcome::ThreadRetired
            | CallbackOutcome::Completed(Some(_))
    ) || executor.has_pending_exit()
        || !executor.has_eligible_pending_signal()
        || takes_no_signal()
}

/// The part of finish_signal_boundary before its first await: a recorded
/// parent-death failure ends the boundary, and without an owned delivery
/// permit there is no receipt to send.
fn signal_boundary_receipt_permit(
    executor: &ElfExecutor,
) -> Result<Option<reverie::SignalDeliveryPermit>> {
    executor.check_parent_death_failure()?;
    Ok(executor.owned_delivery_permit())
}

fn handler_signal_outcome<T>(signal: HandlerSignal) -> HandlerOutcome<T> {
    match signal {
        HandlerSignal::ParkedFatal(selection) => HandlerOutcome::ParkedFatal(selection),
        HandlerSignal::ParkedCancelled(context) => HandlerOutcome::ParkedCancelled(context),
        HandlerSignal::ParkedRetired(context) => HandlerOutcome::ParkedRetired(context),
        HandlerSignal::ThreadCancelled => HandlerOutcome::ThreadCancelled,
        HandlerSignal::GroupExit(status) => HandlerOutcome::GroupExit(status),
        HandlerSignal::ThreadRetired => HandlerOutcome::ThreadRetired,
        HandlerSignal::TailInjected {
            result,
            image_replaced,
            process_exited,
        } => HandlerOutcome::TailInjected {
            result,
            image_replaced,
            process_exited,
        },
        HandlerSignal::RuntimeError(error) => HandlerOutcome::RuntimeError(error),
    }
}

/// A callback constructor can record a terminal signal before returning its
/// future. Retain that outcome even if construction itself then panics.
#[cfg(test)]
async fn drive_handler_completion_from<B, F, T>(
    build: B,
    handler_signal: SharedHandlerSignal,
    pending_child_starts: SharedChildStarts,
    failure: impl Future<Output = ()>,
) -> crate::failure::owned_future::CaughtFuture<HandlerOutcome<T>>
where
    B: FnOnce() -> F,
    F: Future<Output = T>,
{
    drive_handler_completion_from_inner(
        build,
        handler_signal,
        pending_child_starts,
        failure,
        None,
        None,
    )
    .await
}

/// `exec` is the calling thread's `KvmBackend::exec_cancellation`: a
/// worker's callback still suspended when another thread's exec cancels the
/// workers ends as `HandlerOutcome::ThreadCancelled` (see `ExecCancellation`).
async fn drive_entry_handler_completion_from<B, F, T>(
    build: B,
    handler_signal: SharedHandlerSignal,
    pending_child_starts: SharedChildStarts,
    failure: impl Future<Output = ()>,
    watch: &crate::entry::driver::EntryDriverWatch,
    exec: Option<&ExecCancellation>,
) -> crate::failure::owned_future::CaughtFuture<HandlerOutcome<T>>
where
    B: FnOnce() -> F,
    F: Future<Output = T>,
{
    drive_handler_completion_from_inner(
        build,
        handler_signal,
        pending_child_starts,
        failure,
        Some(watch),
        exec,
    )
    .await
}

async fn drive_handler_completion_from_inner<B, F, T>(
    build: B,
    handler_signal: SharedHandlerSignal,
    pending_child_starts: SharedChildStarts,
    failure: impl Future<Output = ()>,
    watch: Option<&crate::entry::driver::EntryDriverWatch>,
    exec: Option<&ExecCancellation>,
) -> crate::failure::owned_future::CaughtFuture<HandlerOutcome<T>>
where
    B: FnOnce() -> F,
    F: Future<Output = T>,
{
    use std::panic::AssertUnwindSafe;
    use std::panic::catch_unwind;

    use crate::failure::owned_future::CaughtFuture;

    if let Some(error) = watch.and_then(|watch| watch.check().err()) {
        // The factory itself can own user values with destructors. Keep the
        // pending typed cause outside their separate destruction catch.
        let mut completion = CaughtFuture {
            output: Some(HandlerOutcome::RuntimeError(error)),
            panics: Vec::new(),
        };
        if let Err(payload) = catch_unwind(AssertUnwindSafe(|| drop(build))) {
            completion.panics.push(payload);
        }
        if let Some(signal) = handler_signal
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            completion.output = Some(match signal {
                HandlerSignal::RuntimeError(error) => HandlerOutcome::RuntimeError(
                    crate::entry::driver::combine_pending::<()>(Err(error), watch.unwrap().check())
                        .unwrap_err(),
                ),
                signal => handler_signal_outcome(signal),
            });
        }
        if let Err(payload) = catch_unwind(AssertUnwindSafe(|| drop(failure))) {
            completion.panics.push(payload);
        }
        return completion;
    }

    match catch_unwind(AssertUnwindSafe(build)) {
        Ok(future) => {
            drive_handler_completion_inner(
                future,
                handler_signal,
                pending_child_starts,
                failure,
                watch,
                exec,
                HandlerFailureOrder::BeforeCallback,
            )
            .await
        }
        Err(payload) => {
            // Construction may have moved the only error owner into this slot
            // and poisoned its lock. Recover it before another destructor can
            // unwind. No callback future was returned, and no child may start.
            let output = handler_signal
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take()
                .map(handler_signal_outcome);
            let mut completion = CaughtFuture {
                output,
                panics: vec![payload],
            };
            if let Err(payload) = catch_unwind(AssertUnwindSafe(|| drop(failure))) {
                completion.panics.push(payload);
            }
            // The check is a pure read, so test the output first: a selected
            // outcome discards its answer.
            if completion.output.is_none()
                && let Some(error) = watch.and_then(|watch| watch.check().err())
            {
                completion.output = Some(HandlerOutcome::RuntimeError(error));
            }
            completion
        }
    }
}

#[cfg(any(test, feature = "native-test-support"))]
async fn drive_handler_completion<T>(
    future: impl Future<Output = T>,
    handler_signal: SharedHandlerSignal,
    pending_child_starts: SharedChildStarts,
    failure: impl Future<Output = ()>,
) -> crate::failure::owned_future::CaughtFuture<HandlerOutcome<T>> {
    drive_handler_completion_inner(
        future,
        handler_signal,
        pending_child_starts,
        failure,
        None,
        None,
        HandlerFailureOrder::BeforeCallback,
    )
    .await
}

enum HandlerFailureOrder {
    BeforeCallback,
    // Consuming signal cleanup keeps an already-ready result after failure.
    // A pending cleanup still cancels before releasing any child-start gate.
    AfterReadyCleanup,
}

async fn drive_handler_completion_inner<T>(
    future: impl Future<Output = T>,
    handler_signal: SharedHandlerSignal,
    pending_child_starts: SharedChildStarts,
    failure: impl Future<Output = ()>,
    watch: Option<&crate::entry::driver::EntryDriverWatch>,
    exec: Option<&ExecCancellation>,
    failure_order: HandlerFailureOrder,
) -> crate::failure::owned_future::CaughtFuture<HandlerOutcome<T>> {
    use std::panic::AssertUnwindSafe;
    use std::panic::catch_unwind;

    use crate::failure::owned_future::CaughtFuture;
    use crate::failure::owned_future::catch_pinned_future;

    // The callback may already have moved irreversible effects into this
    // terminal error. Failure still wins over ordinary values/child starts,
    // but must not replace the owned error with an empty cancellation marker.
    let terminal = || match handler_signal
        .lock()
        .expect("KVM handler signal lock poisoned")
        .take()
    {
        Some(HandlerSignal::RuntimeError(error)) => HandlerOutcome::RuntimeError(error),
        _ => HandlerOutcome::RunFailed,
    };
    // Own the pinned values: dropping a Pin<&mut F> would only end a borrow,
    // so each is destroyed in place, by setting its slot to None, at the
    // point the callback protocol requires. Any caller's callback receipt
    // must follow destruction of this future, including an inline RPC that
    // was pending when failure arrived. They are pinned in this driver's own
    // (already pinned) state rather than in two heap allocations per
    // callback.
    let mut future = std::pin::pin!(Some(future));
    let mut failure = std::pin::pin!(Some(failure));
    // The driver watch's wake is registered only once the callback suspends.
    // Most callbacks complete on their first poll, and registering subscribes
    // to the gate's failure and the owner's change channel, which costs a
    // subscription, a waker registration and, at the owner's next change, a
    // fresh channel. Its sticky state is still checked before and after the
    // callback's first poll, exactly as before.
    let mut private_failure: Option<Pin<Box<dyn Future<Output = ()> + Send>>> = None;
    let register_private_wake =
        |private_failure: &mut Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
         context: &mut std::task::Context<'_>| {
            let private_failure = private_failure.get_or_insert_with(|| {
                // The wake outlives this borrow, so it owns its own watch;
                // only a callback that suspends pays for the clone.
                let watch = watch.cloned();
                Box::pin(async move {
                    match watch {
                        Some(watch) => watch.wait().await,
                        None => std::future::pending::<()>().await,
                    }
                })
            });
            let _ = private_failure.as_mut().poll(context);
        };
    // A worker's exec wake (`ExecCancellation`) is likewise registered only
    // once the callback suspends; before that the flag alone is checked.
    // The group's cancellation wake fires for every cancellation, so one that
    // has fired is replaced before it is polled again.
    let mut exec_wake: Option<crate::vm::GuestCancellationSubscription> = None;
    let mut exec_cancelled_after_wake = |context: &mut std::task::Context<'_>| {
        let Some(exec) = exec else {
            return false;
        };
        loop {
            // Subscribe before the check: an exec after it still wakes us.
            let wake = exec_wake.get_or_insert_with(|| exec.subscribe());
            if Pin::new(wake).poll(context).is_pending() || exec.cancelled() {
                return exec.cancelled();
            }
            exec_wake = None;
        }
    };
    let mut selected = None;
    let mut select = |outcome| {
        selected = Some(outcome);
        Poll::Ready(())
    };
    // This driver only borrows the callback. Its caught poll cannot destroy the
    // callback allocation or an outcome already moved out of the signal slot.
    let caught = catch_pinned_future(std::pin::pin!(Some(poll_fn(|context| {
        // Once registered, renew the private wake before rechecking the
        // sticky obligation: this poll may carry a new waker.
        if private_failure.is_some() {
            register_private_wake(&mut private_failure, context);
        }
        if let Some(error) = watch.and_then(|watch| watch.check().err()) {
            let prior = handler_signal
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take();
            return select(match prior {
                Some(HandlerSignal::RuntimeError(prior)) => HandlerOutcome::RuntimeError(
                    crate::entry::driver::combine_pending::<()>(Err(prior), Err(error))
                        .unwrap_err(),
                ),
                Some(signal) => handler_signal_outcome(signal),
                None => HandlerOutcome::RuntimeError(error),
            });
        }
        if matches!(failure_order, HandlerFailureOrder::BeforeCallback)
            && failure
                .as_mut()
                .as_pin_mut()
                .expect("callback failure polled after destruction")
                .poll(context)
                .is_ready()
        {
            return select(terminal());
        }
        // Another thread's exec has killed this worker: its callback is not
        // polled again, as a thread SIGKILLed in a wait never runs on.
        if exec.is_some_and(ExecCancellation::cancelled) {
            return select(HandlerOutcome::ThreadCancelled);
        }
        let result = future
            .as_mut()
            .as_pin_mut()
            .expect("callback polled after destruction")
            .poll(context);
        if let Some(error) = watch.and_then(|watch| watch.check().err()) {
            // Keep a selected typed callback value/nonlocal result intact.
            // The outer finalizer maps its error before combining this sticky
            // cause; dropping a Ready Err here would lose its actual payload.
            let signal = handler_signal
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take();
            if let Some(signal) = signal {
                return select(handler_signal_outcome(signal));
            }
            return select(match result {
                Poll::Ready(value) => HandlerOutcome::Returned(value),
                Poll::Pending => HandlerOutcome::RuntimeError(error),
            });
        }
        if matches!(failure_order, HandlerFailureOrder::BeforeCallback)
            && failure
                .as_mut()
                .as_pin_mut()
                .expect("callback failure polled after destruction")
                .poll(context)
                .is_ready()
        {
            return select(terminal());
        }
        // A callback can select another ready future after an operation records
        // a nonlocal result. Consume that result before accepting either a
        // returned callback value or an ordinary suspension.
        let handler_signal = handler_signal
            .lock()
            .expect("KVM handler signal lock poisoned")
            .take();
        if let Some(signal) = handler_signal {
            return select(handler_signal_outcome(signal));
        }
        match result {
            Poll::Ready(result) => select(HandlerOutcome::Returned(result)),
            Poll::Pending => {
                // Register the private wake before the sticky recheck below,
                // so a failure published after that recheck still wakes us.
                if private_failure.is_none() {
                    register_private_wake(&mut private_failure, context);
                }
                if exec_cancelled_after_wake(context) {
                    return select(HandlerOutcome::ThreadCancelled);
                }
                if matches!(failure_order, HandlerFailureOrder::AfterReadyCleanup)
                    && failure
                        .as_mut()
                        .as_pin_mut()
                        .expect("callback failure polled after destruction")
                        .poll(context)
                        .is_ready()
                {
                    return select(terminal());
                }
                if let Some(error) = watch.and_then(|watch| watch.check().err()) {
                    return select(HandlerOutcome::RuntimeError(error));
                }
                let mut starts = pending_child_starts
                    .lock()
                    .expect("KVM child-start lock poisoned");
                if starts.iter().any(|start| start.start().is_err()) {
                    return select(HandlerOutcome::RuntimeError(Error::UnexpectedVcpuExit(
                        "KVM child exited before its parent suspended registration".to_owned(),
                    )));
                }
                starts.clear();
                Poll::Pending
            }
        }
    }))))
    .await;
    // Selection precedes unwinding any discarded callback value as well as
    // destruction of the callback future itself. Neither owns this outcome.
    let mut completion = CaughtFuture {
        output: selected,
        panics: caught.panics,
    };
    if completion.output.is_none() {
        // Polling may have stored the original error and then panicked while
        // holding this mutex. Keep that owned result before callback Drop can
        // panic too; lock poison must not replace the already-caught payload.
        completion.output = handler_signal
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
            .map(handler_signal_outcome);
    }
    // Keep the selected outcome outside both destruction catches. Neither a
    // callback panic nor destruction of the failure future may discard it.
    if let Err(payload) = catch_unwind(AssertUnwindSafe(|| future.set(None))) {
        completion.panics.push(payload);
    }
    if let Err(payload) = catch_unwind(AssertUnwindSafe(|| failure.set(None))) {
        completion.panics.push(payload);
    }
    // Destructors may themselves capture a cause. Do not discard a selected
    // value before its typed mapping; the production finalizer rechecks it.
    // The check (`check_entry`) only reads the owner's and the gate's state,
    // so it runs only where its answer is used: when nothing was selected,
    // which no ordinary completion is.
    if completion.output.is_none()
        && let Some(error) = watch.and_then(|watch| watch.check().err())
    {
        completion.output = Some(HandlerOutcome::RuntimeError(error));
    }
    completion
}

/// Compatibility for the old non-panicking controls. Production callers must
/// retain both fields of the completion instead of using this wrapper.
#[cfg(any(test, feature = "native-test-support"))]
async fn drive_handler<T>(
    future: impl Future<Output = T>,
    handler_signal: SharedHandlerSignal,
    pending_child_starts: SharedChildStarts,
    failure: impl Future<Output = ()>,
) -> HandlerOutcome<T> {
    let mut completion =
        drive_handler_completion(future, handler_signal, pending_child_starts, failure).await;
    if !completion.panics.is_empty() {
        std::panic::resume_unwind(completion.panics.remove(0));
    }
    completion
        .output
        .expect("non-panicking callback driver returned no outcome")
}

pub(crate) fn start_pending_children(pending_child_starts: &SharedChildStarts) -> Result<()> {
    let mut starts = pending_child_starts
        .lock()
        .expect("KVM child-start lock poisoned");
    for start in starts.iter() {
        // Both fork and Tool-thread workers block on this receiver as their
        // first operation after a successful host spawn. A disconnected
        // receiver therefore indicates an internal registration invariant
        // violation rather than a guest-visible failure.
        start.start().map_err(|_| {
            Error::UnexpectedVcpuExit("registered KVM child lost its parent start gate".to_owned())
        })?;
    }
    starts.clear();
    Ok(())
}

fn tool_stack_bottom(tool_stack_top: u64) -> u64 {
    tool_stack_top - TOOL_STACK_SIZE
}

fn expose_tool_scratch(memory: &GuestMemory, tool_stack_top: u64) -> Result<()> {
    memory.expose_tool_scratch(tool_stack_bottom(tool_stack_top), TOOL_STACK_SIZE)
}

fn hide_tool_scratch(memory: &GuestMemory, tool_stack_top: u64) -> Result<()> {
    memory.hide_tool_scratch(tool_stack_bottom(tool_stack_top), TOOL_STACK_SIZE)
}

// TODO-HUMAN-REVIEW(PR-156): Review repeated post-exec lifecycle delivery.
#[allow(clippy::too_many_arguments)]
async fn run_post_exec_handler<T>(
    backend: &mut KvmBackend,
    tool: &Arc<T>,
    pid: Pid,
    memory: &GuestMemory,
    auxv: &mut Vec<(libc::c_ulong, libc::c_ulong)>,
    thread_state: &mut T::ThreadState,
    executor: &mut ElfExecutor,
    global_state: Arc<T::GlobalState>,
    config: &<T::GlobalState as GlobalTool>::Config,
    subscriptions: &Subscription,
    stack_checked_out: &Arc<AtomicBool>,
) -> Result<CallbackOutcome<()>>
where
    T: Tool + 'static,
    T::ThreadState: 'static,
    T::GlobalState: 'static,
    <T::GlobalState as GlobalTool>::Config: 'static,
{
    let tool_stack_top = backend.tool_stack_top();
    let failure_subscription = backend.failure_subscription(executor.is_traced_tree_root());
    loop {
        if executor.has_eligible_pending_signal() {
            return Err(Error::UnexpectedVcpuExit(
                "KVM post-exec lifecycle has an eligible preserved signal; delivery requires a \
                 syscall return frame"
                    .to_owned(),
            ));
        }

        // An exec cancels an outstanding timer request: the exec event comes
        // before the post-exec callback, which may request another.
        backend.vcpu.cancel_timer();
        let registers = kvm_registers(backend.vcpu.get_regs()?, 0);
        let handler_signal = Arc::new(Mutex::new(None));
        let pending_child_starts = Arc::new(Mutex::new(Vec::new()));
        backend.check_entry_owner()?;
        expose_tool_scratch(memory, tool_stack_top)?;
        let mut _process_completed = false;
        let callback_scope = backend.begin_entry_callback()?;
        let callback_watch = backend.entry_driver_watch();
        let exec_cancellation = backend.exec_cancellation();
        let callback_memory = backend.memory.clone();
        executor.bind_address_space(&callback_memory);
        let outcome = {
            let memory = callback_memory;
            let mut guest_executor = StaticElfSyscallExecutor {
                backend,
                executor,
                memory: memory.clone(),
                process_context: ProcessExecutionContext::Lifecycle,
                callback_site: None,
                original_syscall: None,
                signal_guard: Arc::new(Mutex::new(SignalGuard::Ordinary)),
                last_result: None,
                polled_read_attempt: None,
                process_completed: &mut _process_completed,
            };
            let mut guest = KvmGuest::<T>::new_with_watch(
                pid,
                // A process leader (root, fork child, or the post-exec thread
                // that became the new leader) has tid == pid.
                pid,
                tool.clone(),
                memory.clone(),
                auxv,
                &registers,
                thread_state,
                &mut guest_executor,
                global_state.as_ref(),
                Some(global_state.clone()),
                config,
                subscriptions,
                handler_signal.clone(),
                pending_child_starts.clone(),
                tool_stack_top,
                stack_checked_out.clone(),
                Some(&callback_watch),
            );
            drive_entry_handler_completion_from(
                || tool.handle_post_exec(&mut guest),
                handler_signal,
                pending_child_starts.clone(),
                wait_for_failure(global_state.as_ref(), failure_subscription.clone()),
                &callback_watch,
                exec_cancellation.as_ref(),
            )
            .await
        };
        drop(callback_scope);
        backend.restore_entry_origin();
        executor.bind_address_space(&backend.memory);

        let outcome = backend
            .finish_entry_handler_completion(
                outcome,
                hide_tool_scratch(memory, tool_stack_top),
                Error::PostExec,
                &callback_watch,
            )
            .await?;
        match outcome {
            HandlerOutcome::Returned(Ok(())) => return Ok(CallbackOutcome::Completed(())),
            HandlerOutcome::Returned(Err(error)) => return Err(Error::PostExec(error)),
            HandlerOutcome::GroupExit(status) => {
                backend
                    .prepare_wait_group_exit(executor, status, &pending_child_starts)
                    .await?;
                return Ok(CallbackOutcome::GroupExit(status));
            }
            HandlerOutcome::ThreadCancelled => {
                backend
                    .start_pending_tool_children(executor, &pending_child_starts)
                    .await?;
                return Ok(CallbackOutcome::ThreadCancelled);
            }
            HandlerOutcome::ThreadRetired => {
                backend
                    .start_pending_tool_children(executor, &pending_child_starts)
                    .await?;
                return Ok(CallbackOutcome::ThreadRetired);
            }
            HandlerOutcome::RunFailed => {
                return Err(backend
                    .cleanup_unstarted_tool_children_after_error(
                        executor,
                        &pending_child_starts,
                        Error::RunAborted,
                    )
                    .await);
            }
            HandlerOutcome::ParkedFatal(_)
            | HandlerOutcome::ParkedCancelled(_)
            | HandlerOutcome::ParkedRetired(_) => {
                return Err(Error::UnexpectedVcpuExit(
                    "parked outcome outside its original syscall callback".to_owned(),
                ));
            }
            HandlerOutcome::RuntimeError(error) => return Err(error),
            HandlerOutcome::TailInjected {
                process_exited: true,
                ..
            } => return Ok(CallbackOutcome::Completed(())),
            HandlerOutcome::TailInjected {
                image_replaced: true,
                ..
            } => *auxv = executor.auxv().to_vec(),
            HandlerOutcome::TailInjected { .. } => {
                return Err(Error::UnexpectedVcpuExit(
                    "post-exec handler tail-injected a syscall".to_owned(),
                ));
            }
        }
    }
}

fn initial_exec_request(memory: &GuestMemory, stack_pointer: u64) -> Result<SyscallRequest> {
    fn read_word(memory: &GuestMemory, address: u64) -> Result<u64> {
        let mut bytes = [0; std::mem::size_of::<u64>()];
        memory.user().read(address, &mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    let argc = read_word(memory, stack_pointer)?;
    let argv = stack_pointer
        .checked_add(std::mem::size_of::<u64>() as u64)
        .ok_or(Error::LongModeMemoryTooSmall)?;
    let path = read_word(memory, argv)?;
    let envp = argc
        .checked_add(1)
        .and_then(|words| words.checked_mul(std::mem::size_of::<u64>() as u64))
        .and_then(|offset| argv.checked_add(offset))
        .ok_or(Error::LongModeMemoryTooSmall)?;

    Ok(SyscallRequest::new(
        libc::SYS_execve as u64,
        [path, argv, envp, 0, 0, 0],
    ))
}

// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW(PR-233): Review synthetic initial exec Tool delivery.
// TODO-HUMAN-REVIEW(PR-235): Review shared Tool state during initial exec.
#[allow(clippy::too_many_arguments)]
async fn run_initial_exec_handler<T>(
    backend: &mut KvmBackend,
    tool: &Arc<T>,
    pid: Pid,
    memory: &GuestMemory,
    auxv: &[(libc::c_ulong, libc::c_ulong)],
    thread_state: &mut T::ThreadState,
    executor: &mut ElfExecutor,
    global_state: &Arc<T::GlobalState>,
    config: &<T::GlobalState as GlobalTool>::Config,
    subscriptions: &Subscription,
    stack_checked_out: &Arc<AtomicBool>,
) -> Result<CallbackOutcome<()>>
where
    T: Tool + 'static,
    T::ThreadState: 'static,
    T::GlobalState: 'static,
    <T::GlobalState as GlobalTool>::Config: 'static,
{
    let tool_stack_top = backend.tool_stack_top();
    let failure_subscription = backend.failure_subscription(executor.is_traced_tree_root());
    let request = initial_exec_request(memory, executor.initial_stack_pointer())?;
    let syscall = request.into_syscall()?;
    let mut registers = kvm_registers(backend.vcpu.get_regs()?, request.number());
    registers.rdi = request.args()[0];
    registers.rsi = request.args()[1];
    registers.rdx = request.args()[2];
    // The initial exec's syscall event cancels a timer request made before it,
    // as reverie-ptrace retires one at the initial exec.
    backend.vcpu.cancel_timer();

    let handler_signal = Arc::new(Mutex::new(None));
    let pending_child_starts = Arc::new(Mutex::new(Vec::new()));
    backend.check_entry_owner()?;
    expose_tool_scratch(memory, tool_stack_top)?;
    let mut _process_completed = false;
    let callback_scope = backend.begin_entry_callback()?;
    let callback_watch = backend.entry_driver_watch();
    let exec_cancellation = backend.exec_cancellation();
    let callback_memory = backend.memory.clone();
    executor.bind_address_space(&callback_memory);
    let outcome = {
        let memory = callback_memory;
        let mut guest_executor = StaticElfSyscallExecutor {
            backend,
            executor,
            memory: memory.clone(),
            process_context: ProcessExecutionContext::InitialExec(request),
            callback_site: None,
            original_syscall: None,
            signal_guard: Arc::new(Mutex::new(SignalGuard::Ordinary)),
            last_result: None,
            polled_read_attempt: None,
            process_completed: &mut _process_completed,
        };
        let mut guest = KvmGuest::<T>::new_with_watch(
            pid,
            // The initial exec runs on the root thread, where tid == pid.
            pid,
            tool.clone(),
            memory.clone(),
            auxv,
            &registers,
            thread_state,
            &mut guest_executor,
            global_state.as_ref(),
            Some(global_state.clone()),
            config,
            subscriptions,
            handler_signal.clone(),
            pending_child_starts.clone(),
            tool_stack_top,
            stack_checked_out.clone(),
            Some(&callback_watch),
        );
        drive_entry_handler_completion_from(
            || tool.handle_syscall_event(&mut guest, syscall),
            handler_signal,
            pending_child_starts.clone(),
            wait_for_failure(global_state.as_ref(), failure_subscription.clone()),
            &callback_watch,
            exec_cancellation.as_ref(),
        )
        .await
    };
    drop(callback_scope);
    backend.restore_entry_origin();
    executor.bind_address_space(&backend.memory);

    let outcome = backend
        .finish_entry_handler_completion(
            outcome,
            hide_tool_scratch(memory, tool_stack_top),
            Error::Reverie,
            &callback_watch,
        )
        .await?;

    match outcome {
        HandlerOutcome::Returned(result) => result
            .map(|_| CallbackOutcome::Completed(()))
            .map_err(Error::Reverie),
        HandlerOutcome::TailInjected {
            result: Ok(_),
            process_exited: true,
            ..
        } => Ok(CallbackOutcome::Completed(())),
        HandlerOutcome::TailInjected {
            result: Ok(_),
            image_replaced: true,
            ..
        } => Ok(CallbackOutcome::Completed(())),
        HandlerOutcome::TailInjected {
            result: Err(error), ..
        } => Err(Error::Reverie(error.into())),
        HandlerOutcome::TailInjected { .. } => Err(Error::UnexpectedVcpuExit(
            "initial exec handler tail-injected without completing exec".to_owned(),
        )),
        HandlerOutcome::GroupExit(status) => {
            backend
                .prepare_wait_group_exit(executor, status, &pending_child_starts)
                .await?;
            Ok(CallbackOutcome::GroupExit(status))
        }
        HandlerOutcome::ThreadCancelled => {
            backend
                .start_pending_tool_children(executor, &pending_child_starts)
                .await?;
            Ok(CallbackOutcome::ThreadCancelled)
        }
        HandlerOutcome::ThreadRetired => {
            backend
                .start_pending_tool_children(executor, &pending_child_starts)
                .await?;
            Ok(CallbackOutcome::ThreadRetired)
        }
        HandlerOutcome::RunFailed => Err(backend
            .cleanup_unstarted_tool_children_after_error(
                executor,
                &pending_child_starts,
                Error::RunAborted,
            )
            .await),
        HandlerOutcome::ParkedFatal(_)
        | HandlerOutcome::ParkedCancelled(_)
        | HandlerOutcome::ParkedRetired(_) => Err(Error::UnexpectedVcpuExit(
            "parked outcome during initial exec".to_owned(),
        )),
        HandlerOutcome::RuntimeError(error) => Err(error),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ToolExitDisposition {
    GuestExit,
    /// Already retired through an authenticated existing group decision; this
    /// completion must not freeze a second logical death in the finalizer.
    CommittedGroupFollower,
    ExplicitCancellation,
    Retirement,
}

#[derive(Clone, Copy)]
struct ToolProcessExit {
    exit: ProcessExit,
    disposition: ToolExitDisposition,
}

/// `ProcessExit` is LinuxEmu's type; this backend reports it at a signal
/// boundary.
trait ProcessExitBoundary {
    fn signal_boundary_outcome(self) -> reverie::SignalBoundaryOutcome;
}

impl ProcessExitBoundary for ProcessExit {
    fn signal_boundary_outcome(self) -> reverie::SignalBoundaryOutcome {
        reverie::SignalBoundaryOutcome::Terminated {
            group: self.group,
            wait_status: self.status.into_raw(),
        }
    }
}

impl ToolProcessExit {
    fn commit_guest_death(&mut self, executor: &mut ElfExecutor) {
        if self.disposition == ToolExitDisposition::GuestExit {
            self.exit = executor.retire_guest_thread(self.exit.status, self.exit.group);
        }
    }

    fn joins_live_peers(self) -> bool {
        self.disposition != ToolExitDisposition::ExplicitCancellation && !self.exit.group
    }

    fn signal_boundary_outcome(self) -> reverie::SignalBoundaryOutcome {
        match self.disposition {
            ToolExitDisposition::GuestExit | ToolExitDisposition::CommittedGroupFollower => {
                self.exit.signal_boundary_outcome()
            }
            ToolExitDisposition::ExplicitCancellation | ToolExitDisposition::Retirement => {
                reverie::SignalBoundaryOutcome::Cancelled
            }
        }
    }
}

impl From<ProcessExit> for ToolProcessExit {
    fn from(exit: ProcessExit) -> Self {
        Self {
            exit,
            disposition: ToolExitDisposition::GuestExit,
        }
    }
}

pub(crate) use crate::failure::is_peer_cancelled_tool_worker;

/// Keep the interrupted worker's error tree for final cleanup while preserving
/// ordinary cancellation retirement and any established guest exit status.
fn retire_peer_cancelled_tool_worker(
    executor: &mut ElfExecutor,
    identity: (Pid, Pid),
    start_permitted: bool,
    group_status: Option<ExitStatus>,
    outcome: &Result<ToolProcessExit>,
) -> Option<ToolProcessExit> {
    if !is_peer_cancelled_tool_worker(identity, start_permitted, outcome) {
        return None;
    }
    let exit = match group_status {
        Some(status) => executor.retire_current_thread(status, true),
        None => executor.cancel_current_thread(),
    };
    Some(ToolProcessExit {
        exit,
        disposition: ToolExitDisposition::ExplicitCancellation,
    })
}

#[derive(Clone, Copy)]
struct ToolExit {
    status: ExitStatus,
    process_exited: bool,
}

/// Execution panic may bypass the affected worker's consuming hook. Destroy
/// each remaining owner separately: neither destructor may unwind through the
/// other owner or replace the retained execution error and original payload.
fn drop_panicked_worker_tool<T: Tool>(
    tool: Arc<T>,
    thread_state: T::ThreadState,
    panics: &crate::failure::tool_panics::ToolPanics,
) -> Result<()> {
    let thread = panics.drop_value(thread_state, "panicked worker thread-state destruction");
    let process = panics.drop_value(tool, "panicked worker Tool destruction");
    Error::combine(
        [thread, process]
            .into_iter()
            .filter_map(Result::err)
            .collect(),
    )
}

#[allow(clippy::too_many_arguments)]
async fn notify_tool_exit_with_panics<T: Tool>(
    tool: Arc<T>,
    pid: Pid,
    tid: Pid,
    global_state: &T::GlobalState,
    config: &<T::GlobalState as GlobalTool>::Config,
    thread_state: T::ThreadState,
    exit: ToolExit,
    failure: Option<&FailureContext>,
    panics: &crate::failure::tool_panics::ToolPanics,
) -> Result<()> {
    use crate::failure::owned_future::CaughtFuture;
    use crate::failure::owned_future::catch_owned_future_from;

    // on_exit_thread deregisters this thread from the scheduler, so its RPCs
    // must be attributed to the exiting thread's tid.
    let thread_global = KvmGlobal {
        tid,
        state: global_state,
        config,
    };
    let caught = catch_owned_future_from(|| {
        tool.on_exit_thread(tid, &thread_global, thread_state, exit.status)
    })
    .await;
    let thread_result = panics
        .finish(
            CaughtFuture {
                output: caught.output.map(|result| result.map_err(Error::Reverie)),
                panics: caught.panics,
            },
            "thread exit hook",
        )
        .map_err(|error| match failure {
            Some(failure) => failure.publish("thread exit hook", error),
            None => {
                global_state.report_backend_failure(reverie::BackendFailure {
                    pid,
                    tid,
                    phase: "thread exit hook",
                });
                error
            }
        });
    if !exit.process_exited {
        return thread_result;
    }
    // The process-exit hook belongs to the thread-group leader (tid == pid).
    let process_global = KvmGlobal {
        tid: pid,
        state: global_state,
        config,
    };
    // A failed thread hook has still consumed ThreadState. Attempt the
    // process hook as well, after every worker has dropped its process Arc.
    let process_result = match Arc::try_unwrap(tool) {
        Ok(tool) => {
            let caught =
                catch_owned_future_from(|| tool.on_exit_process(pid, &process_global, exit.status))
                    .await;
            panics.finish(
                CaughtFuture {
                    output: caught.output.map(|result| result.map_err(Error::Reverie)),
                    panics: caught.panics,
                },
                "process exit hook",
            )
        }
        Err(_) => Err(Error::UnexpectedVcpuExit(
            "KVM worker retained process Tool state after exit".to_owned(),
        )),
    };
    let process_result = process_result.map_err(|error| match failure {
        Some(failure) => failure.publish("process exit hook", error),
        None => {
            global_state.report_backend_failure(reverie::BackendFailure {
                pid,
                tid,
                phase: "process exit hook",
            });
            error
        }
    });
    match (thread_result, process_result) {
        (Ok(()), process) => process,
        (Err(error), Ok(())) => Err(error),
        (Err(thread), Err(process)) => Err(thread.with_cleanup(vec![process])),
    }
}

/// Compatibility for existing non-panicking controls. Production owners retain
/// their ToolPanics through all hooks and joins instead of using this wrapper.
#[cfg(any(test, feature = "native-test-support"))]
#[allow(clippy::too_many_arguments)]
async fn notify_tool_exit<T: Tool>(
    tool: Arc<T>,
    pid: Pid,
    tid: Pid,
    global_state: &T::GlobalState,
    config: &<T::GlobalState as GlobalTool>::Config,
    thread_state: T::ThreadState,
    exit: ToolExit,
    failure: Option<&FailureContext>,
) -> Result<()> {
    let panics = crate::failure::tool_panics::ToolPanics::default();
    let result = notify_tool_exit_with_panics(
        tool,
        pid,
        tid,
        global_state,
        config,
        thread_state,
        exit,
        failure,
        &panics,
    )
    .await;
    let mut payloads = panics.take();
    if !payloads.is_empty() {
        std::panic::resume_unwind(payloads.remove(0));
    }
    result
}

/// Compatibility for existing native controls which expect panic propagation.
#[cfg(any(test, feature = "native-test-support"))]
#[allow(clippy::too_many_arguments)]
async fn finish_tool_process_after_workers<T: Tool>(
    executor: &mut ElfExecutor,
    tool: Arc<T>,
    identity: (Pid, Pid),
    global_state: &T::GlobalState,
    config: &<T::GlobalState as GlobalTool>::Config,
    thread_state: T::ThreadState,
    outcome: Result<ToolProcessExit>,
    cancelled_exit: Option<ToolProcessExit>,
    workers: Result<()>,
    failure: Option<&FailureContext>,
) -> Result<(ExitStatus, Vec<u8>, Vec<u8>)> {
    let panics = crate::failure::tool_panics::ToolPanics::default();
    let result = finish_tool_process_after_workers_with_panics(
        executor,
        tool,
        identity,
        global_state,
        config,
        thread_state,
        outcome,
        cancelled_exit,
        workers,
        failure,
        &panics,
        None,
        None,
        false,
    )
    .await;
    let mut payloads = panics.take();
    if !payloads.is_empty() {
        std::panic::resume_unwind(payloads.remove(0));
    }
    result
}

/// Result of a Tool run after owned workers and children have completed.
pub struct ToolRunCompletion<G> {
    /// Global Tool state, retained on runtime failure for consuming cleanup.
    pub global_state: G,
    /// Guest wait status and output, or a typed fatal runtime/Tool cause. The
    /// status keeps death by signal (and its core-dump bit) distinct from an
    /// ordinary exit with the same shell code.
    pub result: Result<(ExitStatus, Vec<u8>, Vec<u8>)>,
}

/// Complete the owner after physical worker joins. A fork child's logical wait
/// result and callback publish immediately after its authoritative process
/// status, before recursively joining descendants.
fn validate_tool_child_completion(
    completion: reverie::ChildExitCompletion,
    expected_child: reverie::SignalProcessId,
    process_status: ExitStatus,
    raw_child_pid: i32,
) -> Result<()> {
    if completion.child != expected_child {
        return Err(Error::UnexpectedVcpuExit(format!(
            "KVM child process {raw_child_pid} family identity {:?} disagrees with admitted identity {expected_child:?}",
            completion.child,
        )));
    }
    validate_tool_child_status(completion.status, process_status, raw_child_pid)
}

fn validate_tool_child_status(
    family_status: ExitStatus,
    process_status: ExitStatus,
    raw_child_pid: i32,
) -> Result<()> {
    if family_status != process_status {
        return Err(Error::UnexpectedVcpuExit(format!(
            "KVM child process {raw_child_pid} family status {family_status:?} disagrees with its process status {process_status:?}",
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn finish_tool_process_after_workers_with_panics<T: Tool>(
    executor: &mut ElfExecutor,
    tool: Arc<T>,
    identity: (Pid, Pid),
    global_state: &T::GlobalState,
    config: &<T::GlobalState as GlobalTool>::Config,
    thread_state: T::ThreadState,
    outcome: Result<ToolProcessExit>,
    cancelled_exit: Option<ToolProcessExit>,
    workers: Result<()>,
    failure: Option<&FailureContext>,
    panics: &crate::failure::tool_panics::ToolPanics,
    backend: Option<&KvmBackend>,
    child_exit: Option<crate::vm::OwnChildExitContext>,
    start_permitted: bool,
) -> Result<(ExitStatus, Vec<u8>, Vec<u8>)> {
    let (pid, tid) = identity;
    let report = |phase, error| match failure {
        Some(failure) => failure.publish(phase, error),
        None => {
            global_state.report_backend_failure(reverie::BackendFailure { pid, tid, phase });
            error
        }
    };
    let workers = workers.map_err(|error| {
        let worker_tid = error.worker_tid().map(Pid::from_raw).unwrap_or(tid);
        match failure {
            Some(failure) => failure
                .for_thread(worker_tid)
                .publish("worker teardown", error),
            None => {
                global_state.report_backend_failure(reverie::BackendFailure {
                    pid,
                    tid: worker_tid,
                    phase: "worker teardown",
                });
                error
            }
        }
    });
    let mut status = cancelled_exit.map_or_else(
        || {
            outcome
                .as_ref()
                .map_or(ExitStatus::Exited(255), |exit| exit.exit.status)
        },
        |exit| exit.exit.status,
    );
    let mut process_status = Ok(());
    if pid == tid && outcome.is_ok() {
        match executor.process_exit_status() {
            Some(final_status) => status = final_status,
            None if workers.is_err() => status = ExitStatus::Exited(255),
            None => {
                status = ExitStatus::Exited(255);
                process_status = Err(report(
                    "process exit status",
                    Error::UnexpectedVcpuExit(
                        "KVM process has no final task exit status after joining workers"
                            .to_owned(),
                    ),
                ));
            }
        }
    }
    let mut hook = Some((tool, thread_state));
    let mut owner = None;
    macro_rules! run_owner {
        () => {
            if let Some((tool, thread_state)) = hook.take() {
                let result = if pid != tid && panics.worker_execution_panicked() {
                    drop_panicked_worker_tool(tool, thread_state, panics)
                } else {
                    notify_tool_exit_with_panics(
                        tool,
                        pid,
                        tid,
                        global_state,
                        config,
                        thread_state,
                        ToolExit {
                            status,
                            process_exited: pid == tid,
                        },
                        failure,
                        panics,
                    )
                    .await
                };
                owner = Some(result.map_err(|error| report("owner exit", error)));
            }
        };
    }
    let child_wait = match (
        child_exit,
        outcome.is_ok() && workers.is_ok() && process_status.is_ok(),
    ) {
        (Some(context), true) => {
            // Claiming decides, atomically with the parent's exit, whether this
            // status is announced to a live parent or reaped by the namespace
            // init that adopted the parent's children.
            let family_exit = executor
                .claim_process_family_exit()
                .map_err(|error| report("child family exit", error));
            match family_exit {
                Err(error) => Err(error),
                Ok(crate::executor::ProcessFamilyExit::Child(snapshot)) => {
                    match validate_tool_child_completion(
                        snapshot.completion,
                        context.child,
                        status,
                        context.raw_child_pid,
                    ) {
                        Err(error) => Err(report("child family exit", error)),
                        Ok(()) => {
                            let completion = crate::executor::ChildCompletion::from_waitability(
                                snapshot.completion.status,
                                snapshot.completion.waitable,
                            );
                            if let Err(error) = executor
                                .begin_child_wait_publication(context.child, &context.completion)
                            {
                                Err(report("child wait completion", error))
                            } else {
                                let forced = executor.forced_frame_failure_exit()
                                    || executor.frame_failure_forced(context.child);
                                debug_assert!(
                                    !forced
                                        || snapshot.completion.status.signal()
                                            == Some(libc::SIGSEGV),
                                    "forced provenance with a non-SIGSEGV published status"
                                );
                                let event = reverie::BackendChildWaitEvent {
                                    parent: snapshot.completion.parent,
                                    child: context.child,
                                    state: reverie::BackendChildWaitState::Exited {
                                        status: snapshot.completion.status,
                                        waitable: snapshot.completion.waitable,
                                        uid: snapshot.completion.uid,
                                        user_ticks: snapshot.completion.user_ticks,
                                        system_ticks: snapshot.completion.system_ticks,
                                    },
                                    forced,
                                };
                                let mut callback = Box::pin(
                                    crate::failure::owned_future::catch_owned_future_from(|| {
                                        global_state.on_backend_child_wait_event(event)
                                    }),
                                );
                                // Poll through the Tool's synchronous admission prefix
                                // before exposing waitability. The retained future may
                                // then suspend on parent progress without hiding the
                                // already-committed publication decision.
                                let first_poll =
                                    poll_fn(|cx| Poll::Ready(callback.as_mut().poll(cx))).await;
                                // The Tool has admitted the exit; it also hears it before
                                // the parent's wait can return.
                                run_owner!();
                                let waitability = executor
                                    .publish_child_wait(
                                        context.child,
                                        completion,
                                        &context.completion,
                                        true,
                                    )
                                    .map_err(|error| report("child wait completion", error));
                                let caught = match first_poll {
                                    Poll::Ready(caught) => caught,
                                    Poll::Pending => callback.await,
                                };
                                let hook = panics
                                    .finish(
                                        crate::failure::owned_future::CaughtFuture {
                                            output: caught
                                                .output
                                                .map(|result| result.map_err(Error::Reverie)),
                                            panics: caught.panics,
                                        },
                                        "child wait hook",
                                    )
                                    .map_err(|error| report("child wait hook", error));
                                match (waitability, hook) {
                                    (Ok(()), result) | (result, Ok(())) => result,
                                    (Err(error), Err(hook)) => Err(error.with_cleanup(vec![hook])),
                                }
                            }
                        }
                    }
                }
                // An orphan reaped by an outside namespace init completes
                // exactly like teardown: the host slot is auto-reaped and no
                // traced parent receives a Tool child event.
                Ok(
                    crate::executor::ProcessFamilyExit::RunTeardownChild {
                        status: family_status,
                    }
                    | crate::executor::ProcessFamilyExit::ReapedByNamespaceInit {
                        status: family_status,
                    },
                ) => {
                    if let Err(error) =
                        validate_tool_child_status(family_status, status, context.raw_child_pid)
                    {
                        Err(report("child family exit", error))
                    } else {
                        executor
                            .publish_child_wait(
                                context.child,
                                crate::executor::ChildCompletion::AutoReaped(family_status),
                                &context.completion,
                                false,
                            )
                            .map_err(|error| report("child teardown completion", error))
                    }
                }
                Ok(crate::executor::ProcessFamilyExit::Root) => Err(report(
                    "child family exit",
                    Error::UnexpectedVcpuExit(format!(
                        "KVM child process {} was recorded as a traced root",
                        context.raw_child_pid
                    )),
                )),
                Ok(crate::executor::ProcessFamilyExit::Failed) => {
                    unreachable!("executor maps failed family state to an error")
                }
                Ok(crate::executor::ProcessFamilyExit::DescendantReparentingUnsupported {
                    ..
                }) => unreachable!("executor maps unsupported reparenting to an error"),
                Ok(crate::executor::ProcessFamilyExit::ParentGenerationUnavailable { .. }) => {
                    unreachable!("executor maps a missing parent generation to an error")
                }
                Ok(crate::executor::ProcessFamilyExit::ParentChildRelationUnavailable {
                    ..
                }) => {
                    unreachable!("executor maps a missing parent-child relation to an error")
                }
                Ok(crate::executor::ProcessFamilyExit::AncestryCycle { .. }) => {
                    unreachable!("executor maps a family ancestry cycle to an error")
                }
                Ok(crate::executor::ProcessFamilyExit::MultipleParents { .. }) => {
                    unreachable!("executor maps ambiguous family parents to an error")
                }
            }
        }
        (None, true) if pid == tid => executor
            .process_family_exit()
            .map(|_| ())
            .map_err(|error| report("process family exit", error)),
        (Some(_), false) | (None, _) => Ok(()),
    };
    let retirement = if start_permitted
        && pid == tid
        && outcome.is_ok()
        && workers.is_ok()
        && process_status.is_ok()
        && child_wait.is_ok()
    {
        // The leader has joined every peer's cleanup. If a controlled terminal
        // receipt established a Tool fence, it can now open before independent
        // children need further deterministic turns. A synchronous hardware
        // fault can reach this callback without such a receipt or fence.
        let event = reverie::BackendProcessRetirement {
            process: executor.retired_process_identity(),
            status,
        };
        let caught = crate::failure::owned_future::catch_owned_future_from(|| {
            std::future::ready(global_state.on_backend_process_retired(event))
        })
        .await;
        panics
            .finish(
                crate::failure::owned_future::CaughtFuture {
                    output: caught.output.map(|result| result.map_err(Error::Reverie)),
                    panics: caught.panics,
                },
                "process retirement",
            )
            .map_err(|error| report("process retirement", error))
    } else {
        Ok(())
    };
    // Every path that didn't run the owner's hook before waitability runs it now.
    run_owner!();
    let owner = owner.expect("the owner's exit hook ran");
    // Consuming hooks may use retained memory. Route their newly captured
    // obligation before any physical child join, outside all callback scopes.
    let entry = match backend {
        Some(backend) => backend.route_entry_outcome(Ok(())).await,
        None => Ok(()),
    }
    .map_err(|error| report("entry completion", error));
    // A peer can publish after this process's successful local outcome. Its
    // terminal state must still select Cancel for every pending child gate.
    let terminal = wait_for_failure(global_state, failure.map(|failure| failure.run.subscribe()))
        .now_or_never()
        .is_some();
    let children = if pid == tid {
        if terminal
            || outcome.is_err()
            || owner.is_err()
            || workers.is_err()
            || process_status.is_err()
            || child_wait.is_err()
            || retirement.is_err()
            || entry.is_err()
        {
            executor.join_child_processes_after_failure_async().await
        } else {
            executor.join_all_child_processes_async().await
        }
    } else {
        executor.transfer_child_processes_to_owner();
        Ok(())
    };
    let errors = [
        outcome.map(|_| ()),
        workers,
        process_status,
        child_wait,
        retirement,
        owner,
        entry,
        children,
    ]
    .into_iter()
    .filter_map(Result::err)
    .collect();
    Error::combine(errors)?;
    let (stdout, stderr) = executor.take_output();
    Ok((status, stdout, stderr))
}

/// Failed spawns transfer their unpolled consuming cleanup out of the parent
/// callback. Its driver publishes the parent failure before calling this;
/// a bare RunAborted is the child's derived failure-cleanup marker only.
#[cfg(test)]
async fn finish_unstarted_tool_cleanups(executor: &mut ElfExecutor) -> Result<()> {
    let mut errors = Vec::new();
    for cleanup in executor.take_unstarted_tool_cleanup() {
        match cleanup.await {
            Ok(()) | Err(Error::RunAborted) => {}
            Err(error) => errors.push(error),
        }
    }
    Error::combine(errors)
}

/// Drain constructed children in order while retaining each completed panic
/// before polling the next child. A child's own transfer guard may also append
/// payloads while its future is polled or destroyed.
pub(crate) async fn finish_unstarted_tool_cleanups_with_panics(
    executor: &mut ElfExecutor,
    panics: &crate::failure::tool_panics::ToolPanics,
) -> Result<()> {
    let cleanups = executor.take_unstarted_tool_cleanup();
    let mut errors = Vec::new();
    for cleanup in cleanups {
        let caught = crate::failure::owned_future::catch_owned_future(cleanup).await;
        match panics.finish(caught, "unstarted-child cleanup") {
            Ok(()) | Err(Error::RunAborted) => {}
            Err(error) => errors.push(error),
        }
    }
    Error::combine(errors)
}

/// Drain the retained consumers after their owner's caught panic. Publication
/// and propagation of that panic remain the caller's responsibility.
#[cfg(test)]
pub(crate) async fn finish_unstarted_tool_cleanups_after_panic(
    executor: &mut ElfExecutor,
) -> crate::failure::owned_future::CaughtFuture<Result<()>> {
    use crate::failure::owned_future::CaughtFuture;
    use crate::failure::owned_future::catch_owned_future;

    // Take the whole queue before polling a consumer. The iterator and all
    // prior outcomes stay outside each individual poll/destruction catch.
    let cleanups = executor.take_unstarted_tool_cleanup();
    let mut errors = Vec::new();
    let mut panics = Vec::new();
    for cleanup in cleanups {
        let caught = catch_owned_future(cleanup).await;
        match caught.output {
            None | Some(Ok(())) | Some(Err(Error::RunAborted)) => {}
            Some(Err(error)) => errors.push(error),
        }
        panics.extend(caught.panics);
    }
    CaughtFuture {
        output: Some(Error::combine(errors)),
        panics,
    }
}

#[cfg(test)]
mod unstarted_cleanup_panic_tests {
    use std::panic::resume_unwind;
    use std::sync::atomic::AtomicUsize;
    use std::task::Context;
    use std::task::Waker;

    use futures::channel::oneshot;

    use super::*;
    use crate::failure::owned_future::PanicPayload;

    #[derive(Default)]
    struct Counts {
        polls: AtomicUsize,
        drops: AtomicUsize,
    }

    struct Consumer {
        counts: Arc<Counts>,
        output: Option<Result<()>>,
        release: Option<oneshot::Receiver<()>>,
        poll_panic: Option<PanicPayload>,
        drop_panic: Option<PanicPayload>,
    }

    impl Consumer {
        fn ready(output: Result<()>, counts: Arc<Counts>) -> Self {
            Self {
                counts,
                output: Some(output),
                release: None,
                poll_panic: None,
                drop_panic: None,
            }
        }
    }

    impl Future for Consumer {
        type Output = Result<()>;

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let this = self.get_mut();
            this.counts.polls.fetch_add(1, Ordering::SeqCst);
            if let Some(payload) = this.poll_panic.take() {
                resume_unwind(payload);
            }
            if let Some(release) = this.release.as_mut() {
                match Pin::new(release).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(_)) => panic!("consumer release was dropped"),
                }
            }
            this.release.take();
            Poll::Ready(this.output.take().expect("completed consumer was repolled"))
        }
    }

    impl Drop for Consumer {
        fn drop(&mut self) {
            self.counts.drops.fetch_add(1, Ordering::SeqCst);
            if let Some(payload) = self.drop_panic.take() {
                resume_unwind(payload);
            }
        }
    }

    struct PanicMarker(&'static str);

    fn payload(label: &'static str) -> (PanicPayload, usize) {
        let marker = Box::new(PanicMarker(label));
        let address = std::ptr::from_ref(marker.as_ref()) as usize;
        (marker, address)
    }

    fn assert_payload(payload: &PanicPayload, address: usize, label: &'static str) {
        let marker = payload.downcast_ref::<PanicMarker>().unwrap();
        assert_eq!(std::ptr::from_ref(marker) as usize, address);
        assert_eq!(marker.0, label);
    }

    fn executor() -> ElfExecutor {
        ElfExecutor::<GuestMemory>::new(
            crate::executor::native_loaded_state(std::path::Path::new("/")),
            false,
        )
    }

    #[test]
    fn poll_and_drop_panics_preserve_pending_and_later_consumers() {
        let mut executor = executor();
        let first = Arc::new(Counts::default());
        let second = Arc::new(Counts::default());
        let third = Arc::new(Counts::default());
        let (poll_panic, poll_address) = payload("first poll");
        let (drop_panic, drop_address) = payload("first drop");
        let mut consumer = Consumer::ready(Ok(()), first.clone());
        consumer.poll_panic = Some(poll_panic);
        consumer.drop_panic = Some(drop_panic);
        executor.retain_unstarted_tool_cleanup(Box::pin(consumer));
        let (release, wait) = oneshot::channel();
        let mut consumer = Consumer::ready(Ok(()), second.clone());
        consumer.release = Some(wait);
        executor.retain_unstarted_tool_cleanup(Box::pin(consumer));
        executor.retain_unstarted_tool_cleanup(Box::pin(Consumer::ready(Ok(()), third.clone())));

        let mut drain = Box::pin(finish_unstarted_tool_cleanups_after_panic(&mut executor));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(drain.as_mut().poll(&mut cx).is_pending());
        assert_eq!(first.polls.load(Ordering::SeqCst), 1);
        assert_eq!(first.drops.load(Ordering::SeqCst), 1);
        assert_eq!(second.polls.load(Ordering::SeqCst), 1);
        assert_eq!(second.drops.load(Ordering::SeqCst), 0);
        assert_eq!(third.polls.load(Ordering::SeqCst), 0);
        assert_eq!(third.drops.load(Ordering::SeqCst), 0);

        release.send(()).unwrap();
        let Poll::Ready(caught) = drain.as_mut().poll(&mut cx) else {
            panic!("released consumer stayed pending");
        };
        assert!(matches!(caught.output, Some(Ok(()))));
        assert_eq!(caught.panics.len(), 2);
        assert_payload(&caught.panics[0], poll_address, "first poll");
        assert_payload(&caught.panics[1], drop_address, "first drop");
        drop(drain);
        assert_eq!(first.polls.load(Ordering::SeqCst), 1);
        assert_eq!(first.drops.load(Ordering::SeqCst), 1);
        assert_eq!(second.polls.load(Ordering::SeqCst), 2);
        assert_eq!(second.drops.load(Ordering::SeqCst), 1);
        assert_eq!(third.polls.load(Ordering::SeqCst), 1);
        assert_eq!(third.drops.load(Ordering::SeqCst), 1);
        assert!(executor.take_unstarted_tool_cleanup().is_empty());
    }

    #[test]
    fn returned_error_and_drop_panic_preserve_later_real_errors() {
        let mut executor = executor();
        let first = Arc::new(Counts::default());
        let second = Arc::new(Counts::default());
        let third = Arc::new(Counts::default());
        let first_cause = Arc::new(Error::GuestClock("first consumer error".to_owned()));
        let second_cause = Arc::new(Error::HostIo(std::io::Error::from_raw_os_error(libc::EIO)));
        let (drop_panic, drop_address) = payload("drop after returned error");
        let (later_panic, later_address) = payload("drop after later error");
        let mut consumer = Consumer::ready(
            Err(Error::SharedFailure(first_cause.clone())),
            first.clone(),
        );
        consumer.drop_panic = Some(drop_panic);
        executor.retain_unstarted_tool_cleanup(Box::pin(consumer));
        let mut consumer = Consumer::ready(
            Err(Error::RunAborted.with_cleanup(vec![Error::SharedFailure(second_cause.clone())])),
            second.clone(),
        );
        consumer.drop_panic = Some(later_panic);
        executor.retain_unstarted_tool_cleanup(Box::pin(consumer));
        executor.retain_unstarted_tool_cleanup(Box::pin(Consumer::ready(Ok(()), third.clone())));

        let mut drain = Box::pin(finish_unstarted_tool_cleanups_after_panic(&mut executor));
        let mut cx = Context::from_waker(Waker::noop());
        let Poll::Ready(caught) = drain.as_mut().poll(&mut cx) else {
            panic!("ready consumers stayed pending");
        };
        let Some(Err(error)) = caught.output else {
            panic!("consumer errors were lost");
        };
        let Error::WithCleanup { primary, cleanup } = error else {
            panic!("later error was not retained");
        };
        assert!(matches!(
            primary.as_ref(),
            Error::SharedFailure(cause) if Arc::ptr_eq(cause, &first_cause)
        ));
        assert_eq!(cleanup.len(), 1);
        let Error::WithCleanup { primary, cleanup } = cleanup[0].as_ref() else {
            panic!("wrapped abort hid its real cleanup error");
        };
        assert!(matches!(primary.as_ref(), Error::RunAborted));
        assert_eq!(cleanup.len(), 1);
        assert!(matches!(
            cleanup[0].as_ref(),
            Error::SharedFailure(cause) if Arc::ptr_eq(cause, &second_cause)
        ));
        assert_eq!(caught.panics.len(), 2);
        assert_payload(&caught.panics[0], drop_address, "drop after returned error");
        assert_payload(&caught.panics[1], later_address, "drop after later error");
        drop(drain);
        for counts in [&first, &second, &third] {
            assert_eq!(counts.polls.load(Ordering::SeqCst), 1);
            assert_eq!(counts.drops.load(Ordering::SeqCst), 1);
        }
        assert!(executor.take_unstarted_tool_cleanup().is_empty());
    }

    #[test]
    fn only_bare_abort_is_ignored_and_empty_drain_has_an_output() {
        let mut executor = executor();
        let shared_abort = Arc::new(Error::RunAborted);
        for error in [
            Error::RunAborted,
            Error::SharedFailure(shared_abort.clone()),
            Error::RunAborted.cleanup("retained phase"),
        ] {
            executor.retain_unstarted_tool_cleanup(Box::pin(std::future::ready(Err(error))));
        }
        let mut drain = Box::pin(finish_unstarted_tool_cleanups_after_panic(&mut executor));
        let mut cx = Context::from_waker(Waker::noop());
        let Poll::Ready(caught) = drain.as_mut().poll(&mut cx) else {
            panic!("ready consumers stayed pending");
        };
        let Some(Err(Error::WithCleanup { primary, cleanup })) = caught.output else {
            panic!("wrapped abort was incorrectly ignored");
        };
        assert!(matches!(
            primary.as_ref(),
            Error::SharedFailure(cause) if Arc::ptr_eq(cause, &shared_abort)
        ));
        assert_eq!(cleanup.len(), 1);
        assert!(matches!(
            cleanup[0].as_ref(),
            Error::Cleanup { phase: "retained phase", error }
                if matches!(error.as_ref(), Error::RunAborted)
        ));
        assert!(caught.panics.is_empty());
        drop(drain);
        assert!(executor.take_unstarted_tool_cleanup().is_empty());

        let mut empty = Box::pin(finish_unstarted_tool_cleanups_after_panic(&mut executor));
        let Poll::Ready(caught) = empty.as_mut().poll(&mut cx) else {
            panic!("empty drain stayed pending");
        };
        assert!(matches!(caught.output, Some(Ok(()))));
        assert!(caught.panics.is_empty());
    }
}

impl KvmBackend {
    /// Runs a guest-issued call through the same `LinuxProvider` adapter a
    /// callback uses. The loops keep taking process actions and exits from
    /// the executor, so this only translates the outcome back to their
    /// raw result and dispositional errors.
    pub(crate) fn execute_guest_syscall(
        &mut self,
        executor: &mut ElfExecutor,
        request: &SyscallRequest,
        memory: &GuestMemory,
    ) -> Result<i64> {
        let mut process_completed = false;
        let mut memory = memory.clone();
        let outcome = {
            let mut adapter = StaticElfSyscallExecutor {
                backend: self,
                executor,
                memory: memory.clone(),
                process_context: ProcessExecutionContext::GuestSyscall,
                callback_site: None,
                original_syscall: Some(*request),
                signal_guard: Arc::new(Mutex::new(SignalGuard::Ordinary)),
                last_result: None,
                polled_read_attempt: None,
                process_completed: &mut process_completed,
            };
            let task = Pid::from_raw(adapter.executor.task_tid());
            match <StaticElfSyscallExecutor<'_> as LinuxProvider>::try_execute_sync(
                &mut adapter, task, request.as_provider(), &mut memory,
            ) {
                reverie::provider::SyncStep::Ready(outcome) => outcome?,
                reverie::provider::SyncStep::Unstarted => unreachable!("KVM always runs synchronously"),
            }
        };
        match outcome.resumption() {
            reverie::provider::Resumption::Resume(raw) => Ok(raw),
            reverie::provider::Resumption::Process { result, plan } => {
                // The loop takes the staged action itself, but the plan
                // still has to name that exact action.
                if plan.key() != executor.staged_call_key() {
                    return Err(Error::UnexpectedVcpuExit(
                        "KVM process plan doesn't name the staged action".to_owned(),
                    ));
                }
                Ok(result)
            }
            reverie::provider::Resumption::Segment { result, register, base } => {
                self.stage_segment(Some((register.into(), base)));
                Ok(result)
            }
            reverie::provider::Resumption::Cancelled => Err(Error::TerminalReadCancelled),
            reverie::provider::Resumption::GroupAlreadyExited(status) => Err(Error::ChildWaitGroupExit { status }),
            reverie::provider::Resumption::Exited { .. } => Ok(0),
            reverie::provider::Resumption::InterruptedBeforeEntry => Err(Error::UnexpectedVcpuExit(
                "KVM provider reported an outcome the guest loop can't take".to_owned())),
        }
    }

    fn finish_tool_execution_completion<R>(
        &self,
        caught: crate::failure::owned_future::CaughtFuture<Result<R>>,
        phase: &'static str,
    ) -> Result<R> {
        let panics = self.tool_panic_owner();
        if self.is_tool_guest_worker() {
            panics.finish_worker_execution(caught, phase)
        } else {
            panics.finish(caught, phase)
        }
    }

    /// The callback borrow scope has ended. Keep its selected error and panic
    /// until this concrete owner's outer cleanup and publication have finished.
    fn finish_handler_completion<T, E>(
        &self,
        completion: crate::failure::owned_future::CaughtFuture<
            HandlerOutcome<std::result::Result<T, E>>,
        >,
        hidden: Result<()>,
        map_error: impl FnOnce(E) -> Error,
    ) -> Result<HandlerOutcome<std::result::Result<T, E>>> {
        use crate::failure::owned_future::CaughtFuture;

        if completion.panics.is_empty() {
            let outcome = completion.output.expect("Tool callback lost its outcome");
            return match (outcome, hidden) {
                (HandlerOutcome::Returned(Err(error)), Err(hidden)) => Ok(
                    HandlerOutcome::RuntimeError(map_error(error).with_cleanup(vec![hidden])),
                ),
                (outcome, hidden) => finish_handler_scratch(outcome, hidden),
            };
        }
        let original = match completion.output {
            Some(HandlerOutcome::RuntimeError(error)) => Some(Err(error)),
            Some(HandlerOutcome::Returned(Err(error))) => Some(Err(map_error(error))),
            Some(HandlerOutcome::RunFailed) => Some(Err(Error::RunAborted)),
            _ => None,
        };
        let caught = CaughtFuture {
            output: original,
            panics: completion.panics,
        };
        let error = self
            .finish_tool_execution_completion::<()>(caught, "Tool callback")
            .expect_err("callback panic must remain fatal");
        Ok(HandlerOutcome::RuntimeError(
            error.with_cleanup(hidden.err().into_iter().collect()),
        ))
    }

    /// Recheck after actual callback destruction and typed result mapping.
    /// Nonlocal outcomes keep their existing settlement path; the sticky entry
    /// obligation is routed before the outer boundary publishes or joins.
    async fn finish_entry_handler_completion<T, E>(
        &mut self,
        completion: crate::failure::owned_future::CaughtFuture<
            HandlerOutcome<std::result::Result<T, E>>,
        >,
        hidden: Result<()>,
        map_error: impl Fn(E) -> Error + Copy,
        watch: &crate::entry::driver::EntryDriverWatch,
    ) -> Result<HandlerOutcome<std::result::Result<T, E>>> {
        let outcome = self.finish_handler_completion(completion, hidden, map_error)?;
        let entry = watch.check();
        self.route_finished_entry_handler(outcome, entry, map_error)
            .await
    }

    /// The rest of [`Self::finish_entry_handler_completion`], after its entry
    /// check: `entry` is that check's result. It awaits only when
    /// [`entry_handler_outcome_needs_routing`] holds; otherwise it returns
    /// `outcome` unchanged, which a caller may then do itself without
    /// building this future.
    async fn route_finished_entry_handler<T, E>(
        &mut self,
        outcome: HandlerOutcome<std::result::Result<T, E>>,
        entry: Result<()>,
        map_error: impl Fn(E) -> Error + Copy,
    ) -> Result<HandlerOutcome<std::result::Result<T, E>>> {
        let outcome = if let Err(entry) = entry {
            let error = match outcome {
                HandlerOutcome::RuntimeError(error) => {
                    crate::entry::driver::combine_pending::<()>(Err(error), Err(entry)).unwrap_err()
                }
                HandlerOutcome::Returned(Err(error)) => {
                    crate::entry::driver::combine_pending::<()>(Err(map_error(error)), Err(entry))
                        .unwrap_err()
                }
                HandlerOutcome::RunFailed => {
                    crate::entry::driver::combine_pending::<()>(Err(Error::RunAborted), Err(entry))
                        .unwrap_err()
                }
                HandlerOutcome::Returned(Ok(value)) => {
                    // Retain the typed cause while discarding an ordinary success.
                    // A user value destructor must not unwind through that cause.
                    let panics =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(value)))
                            .err()
                            .into_iter()
                            .collect();
                    self.finish_tool_execution_completion::<()>(
                        crate::failure::owned_future::CaughtFuture {
                            output: Some(Err(entry)),
                            panics,
                        },
                        "Tool callback result",
                    )
                    .unwrap_err()
                }
                outcome => {
                    // Preserve the actual nonlocal continuation and its settlement
                    // ownership. Routing releases foreign observers first; the
                    // retained cause still stops the next ordinary operation.
                    let _ = self.route_entry_outcome::<()>(Err(entry)).await;
                    return Ok(outcome);
                }
            };
            HandlerOutcome::RuntimeError(error)
        } else {
            outcome
        };
        match outcome {
            HandlerOutcome::RuntimeError(error) => Ok(HandlerOutcome::RuntimeError(
                self.route_entry_outcome::<()>(Err(error))
                    .await
                    .unwrap_err(),
            )),
            outcome => Ok(outcome),
        }
    }

    /// Requests a delivery permit for a CPU exception the Tool has just let
    /// through, immediately before its frame or default action is committed.
    ///
    /// The exception is raised by the running task at its faulting
    /// instruction, a deterministic point in that task's own execution. The
    /// permit is requested after the Tool's signal callback, with no further
    /// Tool request before `finish_signal_boundary` settles it, so the Tool
    /// does not hold it across a scheduling point where a sibling's exit could
    /// need one. A fatal fault then reaches the Tool as a terminal receipt
    /// before its parent can observe the death, as a fatal signal taken at a
    /// syscall boundary does. When the Tool declines, the fault is still
    /// synchronous and is still delivered: it cannot be deferred.
    fn authorize_fault_boundary<G: GlobalTool>(
        &self,
        executor: &ElfExecutor,
        global: &G,
    ) -> Result<()> {
        if !executor.signal_controlled() || executor.delivery_permit().is_some() {
            return Ok(());
        }
        let identity = executor.signal_task_identity().ok_or_else(|| {
            Error::UnexpectedVcpuExit("CPU exception lost task generation".to_owned())
        })?;
        let permit = global
            .authorize_backend_signal_boundary(identity)
            .map_err(Error::Reverie)?;
        if permit.is_some() && executor.delivery_permit() != permit {
            return Err(Error::UnexpectedVcpuExit(
                "unregistered CPU exception permit".to_owned(),
            ));
        }
        Ok(())
    }

    async fn finish_signal_boundary<G: GlobalTool>(
        &mut self,
        executor: &mut ElfExecutor,
        global: &G,
        outcome: reverie::SignalBoundaryOutcome,
    ) -> Result<()> {
        let Some(permit) = signal_boundary_receipt_permit(executor)? else {
            return Ok(());
        };
        self.finish_signal_boundary_with_permit(executor, global, outcome, permit)
            .await
    }

    /// The rest of finish_signal_boundary once signal_boundary_receipt_permit
    /// returned `permit`; nothing between the two reads it again.
    async fn finish_signal_boundary_with_permit<G: GlobalTool>(
        &mut self,
        executor: &mut ElfExecutor,
        global: &G,
        outcome: reverie::SignalBoundaryOutcome,
        permit: reverie::SignalDeliveryPermit,
    ) -> Result<()> {
        if matches!(
            outcome,
            reverie::SignalBoundaryOutcome::Terminated { group: false, .. }
        ) {
            // This receipt is the Tool's observation of the thread's death, and
            // a Tool may wake a joiner from it. Linux clears CLONE_CHILD_CLEARTID
            // before that death is observable, so the joiner must not see the
            // stale TID word.
            self.clear_thread_tid_before_terminal_receipt(executor);
        }
        if let reverie::SignalBoundaryOutcome::Terminated {
            group: true,
            wait_status,
        } = outcome
        {
            // Publish the already-committed winner before the scheduler wakes
            // any peer's pending RPC. This does not join or run a guest hook.
            self.request_guest_thread_group_exit(ExitStatus::from_raw(wait_status));
        }
        if matches!(outcome, reverie::SignalBoundaryOutcome::Terminated { .. }) {
            // Retire only this task's descriptor references before its terminal
            // receipt. Peers keep their copies and shared-table references until
            // their own cleanup; a process-retirement fence must cover those
            // owners through the leader's final worker join.
            executor.finish_terminal_cleanup().await?;
            self.release_stdin_on_exit();
        }
        // Consuming notification is after the actual frame/register/mask commit,
        // or on owned terminal/image cleanup. It is never an ordinary posthook
        // request and never waits for a guest rt_sigreturn.
        let completion = crate::failure::owned_future::catch_owned_future_from(|| {
            global.on_backend_signal_boundary(reverie::SignalBoundaryReceipt { permit, outcome })
        })
        .await;
        self.tool_panic_owner().finish(
            crate::failure::owned_future::CaughtFuture {
                output: completion
                    .output
                    .map(|result| result.map_err(Error::Reverie)),
                panics: completion.panics,
            },
            "signal boundary receipt",
        )?;
        executor.check_parent_death_boundary(reverie::SignalBoundaryReceipt { permit, outcome })?;
        executor
            .backend_signal_control()
            .process
            .release_delivery(permit)
            .map_err(|errno| Error::Reverie(errno.into()))
    }

    async fn prepare_wait_group_exit(
        &mut self,
        executor: &mut ElfExecutor,
        status: ExitStatus,
        starts: &SharedChildStarts,
    ) -> Result<()> {
        if let Err(error) = executor.validate_child_wait_group_exit(status) {
            return Err(self
                .cleanup_unstarted_tool_children_after_error(executor, starts, error)
                .await);
        }
        // Keep the existing nonlocal callback child-start settlement, but make
        // the committed group cancellation visible before releasing any gate.
        self.request_guest_thread_group_exit(status);
        self.start_pending_tool_children(executor, starts).await
    }

    fn wait_group_exit_status(
        &self,
        executor: &mut ElfExecutor,
        status: ExitStatus,
    ) -> Result<ToolProcessExit> {
        let exit = executor.retire_child_wait_group_exit(status)?;
        self.request_guest_thread_group_exit(exit.status);
        // This is an acknowledgement of the existing group death, not another
        // source of events. Only a previously owned permit can have an empty
        // retained batch; finalization must not recreate removed task authority.
        Ok(ToolProcessExit {
            exit,
            disposition: ToolExitDisposition::CommittedGroupFollower,
        })
    }

    fn cancelled_tool_thread_status(&self, executor: &mut ElfExecutor) -> ToolProcessExit {
        let exit = if let Some(status) = self.guest_thread_group_exit_status() {
            executor.retire_current_thread(status, true)
        } else {
            executor.cancel_current_thread()
        };
        if exit.group {
            self.request_guest_thread_group_exit(exit.status);
        }
        ToolProcessExit {
            exit,
            disposition: ToolExitDisposition::ExplicitCancellation,
        }
    }

    // Retain the exact terminal status without turning retirement of a leader
    // into a request to cancel the still-owned issuer of a later group exit.
    fn retired_tool_thread_status(&self, executor: &mut ElfExecutor) -> Result<ToolProcessExit> {
        executor.validate_signal_retirement(executor.signal_failure_context())?;
        let exit = if let Some(status) = self.guest_thread_group_exit_status() {
            executor.retire_current_thread(status, true)
        } else {
            // A group exit the Tool ordered may be published only after this
            // thread retires; its answer must still count this thread.
            self.note_tool_retirement();
            executor.cancel_current_thread()
        };
        if exit.group {
            self.request_guest_thread_group_exit(exit.status);
        }
        Ok(ToolProcessExit {
            exit,
            disposition: ToolExitDisposition::Retirement,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_tool_process<T: Tool>(
        &mut self,
        executor: &mut ElfExecutor,
        tool: Arc<T>,
        identity: (Pid, Pid),
        global_state: &T::GlobalState,
        config: &<T::GlobalState as GlobalTool>::Config,
        thread_state: T::ThreadState,
        outcome: Result<ToolProcessExit>,
        start_permitted: bool,
        child_exit: Option<crate::vm::OwnChildExitContext>,
    ) -> Result<(ExitStatus, Vec<u8>, Vec<u8>)> {
        let (pid, tid) = identity;
        // Failed exec already reports the joined worker errors as its primary
        // cause. Do not add those same cached diagnostics a second time.
        let (outcome, exec_worker_failure) = match outcome {
            Err(Error::ExecWorkerTeardown(primary)) => (Err(*primary), true),
            outcome => (outcome, false),
        };
        let mut outcome = self.route_entry_outcome(outcome).await;
        // Preserve the committed group's winning status in BOTH the retained
        // death batch and the emitted receipt. Cleanup/cancellation is distinct.
        if let Ok(exit) = &mut outcome {
            exit.commit_guest_death(executor);
        }
        let settlement = self
            .finish_signal_boundary(
                executor,
                global_state,
                match &outcome {
                    Err(_) => reverie::SignalBoundaryOutcome::Failed,
                    Ok(exit) => exit.signal_boundary_outcome(),
                },
            )
            .await;
        let outcome = match (outcome, settlement) {
            (Ok(exit), Ok(())) => Ok(exit),
            (Err(error), Ok(())) | (Ok(_), Err(error)) => Err(error),
            (Err(error), Err(settlement)) => Err(error.with_cleanup(vec![settlement])),
        };
        if outcome
            .as_ref()
            .is_ok_and(|exit| exit.disposition == ToolExitDisposition::Retirement)
        {
            executor.finish_parked_delivery();
        }
        let outcome = outcome.map_err(|error| executor.with_signal_effects(error, None));
        let outcome = self.route_entry_outcome(outcome).await;
        let outcome = outcome.map_err(|error| self.report_tool_failure("execution", error));
        // These futures own child ThreadState and consuming hooks. They were
        // never polled inside the now-destroyed parent callback. Complete all
        // of them before the parent's hooks can unwrap its shared Tool state.
        let unstarted =
            finish_unstarted_tool_cleanups_with_panics(executor, &self.tool_panic_owner()).await;
        let outcome = match (outcome, unstarted) {
            (Ok(exit), Ok(())) => Ok(exit),
            (Err(error), Ok(())) => Err(error),
            (Ok(_), Err(error)) => Err(self.report_tool_failure("unstarted-child cleanup", error)),
            (Err(error), Err(cleanup)) => Err(error.with_cleanup(vec![cleanup])),
        };
        let outcome = self
            .route_entry_outcome(outcome)
            .await
            .map_err(|error| self.report_tool_failure("unstarted-child entry cleanup", error));
        let natural_exit = outcome.as_ref().is_ok_and(|exit| exit.joins_live_peers());
        let cancelled_exit = retire_peer_cancelled_tool_worker(
            executor,
            identity,
            start_permitted,
            self.guest_thread_group_exit_status(),
            &outcome,
        );
        if let Some(exit) = cancelled_exit
            && exit.exit.group
        {
            self.request_guest_thread_group_exit(exit.exit.status);
        }
        // Retire the exact task generation before consuming hooks can wake a
        // peer. No guest callback can still borrow Tool or descriptor state.
        if cancelled_exit.is_none() {
            match &outcome {
                Ok(exit) => {
                    executor.retire_current_thread(exit.exit.status, exit.exit.group);
                }
                Err(_) => executor.retire_failed_thread(),
            }
        }
        self.release_thread_slot();
        // A thread its Tool retired dies in its group's death, whose answer
        // it takes (`KvmBackend::note_tool_retirement`).
        let dies_in_group = cancelled_exit.as_ref().map_or_else(
            || {
                outcome.as_ref().is_ok_and(|exit| {
                    exit.exit.group || exit.disposition == ToolExitDisposition::Retirement
                })
            },
            |exit| exit.exit.group,
        );
        self.clear_registered_worker_tid_before_exit(executor, dies_in_group);
        // A vfork child whose last thread has ended can change its copy no
        // more. Its window's end releases its address space now
        // (`release_vfork_mm`: its changes to private memory go back, with
        // what the provider makes of mm_release() around them), before its
        // descriptors close, as Linux releases a vfork child's mm
        // (`exit_mm()`) before it closes the child's files (`exit_files()`):
        // another thread of the parent that sees a pipe the child held close
        // sees them too. With another thread of the child still running in
        // the copy they go back below, once that thread has been joined.
        let outcome = match outcome {
            Ok(exit) if pid == tid && !executor.has_live_sibling_thread() => self
                .release_vfork_mm(executor)
                .map(|_| exit)
                .map_err(|error| self.report_tool_failure("vfork write-back", error)),
            outcome => outcome,
        };
        let cleanup = executor.finish_terminal_cleanup().await;
        self.release_stdin_on_exit();
        let outcome = match (outcome, cleanup) {
            (result, Ok(())) => result,
            (Ok(_), Err(error)) => Err(error),
            (Err(error), Err(cleanup)) => Err(error.with_cleanup(vec![cleanup])),
        };
        let outcome = self
            .route_entry_outcome(outcome)
            .await
            .map_err(|error| self.report_tool_failure("thread retirement entry cleanup", error));
        let cancelled_exit = cancelled_exit
            .filter(|_| is_peer_cancelled_tool_worker(identity, start_permitted, &outcome));
        let failed = outcome.is_err() && cancelled_exit.is_none();
        let workers = if pid == tid {
            let exit = if failed {
                crate::vm::WorkerExit::Failed
            } else if natural_exit {
                crate::vm::WorkerExit::Natural
            } else {
                crate::vm::WorkerExit::Cancel
            };
            self.finish_guest_workers(exit, exec_worker_failure).await
        } else {
            if failed {
                self.record_guest_worker_failure(tid.as_raw());
            }
            Ok(())
        };
        let outcome = if pid == tid {
            // A vfork child that did not exec ends its window with its
            // process: its changes to private memory reach the parent (above,
            // or here once its other threads have been joined) before the
            // parent, kept inside its call, goes on, and before a wait can
            // see this exit. The parent goes on only after the child's
            // descriptors have closed. A refused write-back is published as
            // the run's failure before the release, so the parent's wait
            // returns no result.
            let returned = match (&outcome, &workers) {
                (Ok(_), Ok(())) => self.end_vfork_window(executor).map(drop),
                _ => Ok(()),
            };
            let outcome = match (outcome, returned) {
                (outcome, Ok(())) => outcome,
                (Ok(_), Err(error)) => Err(self.report_tool_failure("vfork write-back", error)),
                (Err(error), Err(_)) => Err(error),
            };
            // After a failure too, once it has been published.
            self.release_vfork_parent();
            outcome
        } else {
            outcome
        };
        finish_tool_process_after_workers_with_panics(
            executor,
            tool,
            identity,
            global_state,
            config,
            thread_state,
            outcome,
            cancelled_exit,
            workers,
            self.tool_failure.as_ref(),
            &self.tool_panic_owner(),
            Some(self),
            child_exit,
            start_permitted,
        )
        .await
    }

    /// Consume a constructed child whose start gate was cancelled or whose
    /// host spawn failed. Do not manufacture handle_thread_start or admission.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn finish_unstarted_tool<T: Tool>(
        &mut self,
        executor: &mut ElfExecutor,
        tool: Arc<T>,
        identity: (Pid, Pid),
        global_state: &T::GlobalState,
        config: &<T::GlobalState as GlobalTool>::Config,
        thread_state: T::ThreadState,
        failure: Option<Error>,
    ) -> Result<(ExitStatus, Vec<u8>, Vec<u8>)> {
        let outcome = match failure {
            Some(error) => Err(error),
            None => Ok(self.cancelled_tool_thread_status(executor)),
        };
        self.finish_tool_process(
            executor,
            tool,
            identity,
            global_state,
            config,
            thread_state,
            outcome,
            false,
            None,
        )
        .await
    }

    /// Releases a worker's reusable slot before its exit becomes visible to
    /// the scheduler. A newly admitted guest thread can then make the same
    /// first-free choice independent of host-thread destruction timing.
    pub(crate) async fn notify_tool_exit<T: Tool>(
        &mut self,
        tool: Arc<T>,
        identity: (Pid, Pid),
        global_state: &T::GlobalState,
        config: &<T::GlobalState as GlobalTool>::Config,
        thread_state: T::ThreadState,
        status: ExitStatus,
    ) -> Result<()> {
        let (pid, tid) = identity;
        let workers = if pid == tid {
            // Lifecycle hook failure can arrive here before worker collection.
            self.finish_guest_workers(crate::vm::WorkerExit::Cancel, false)
                .await
        } else {
            Ok(())
        };
        // No guest execution or Tool callback can use this backend's transport
        // or scratch page after a terminal exit has been observed. Release it
        // before on_exit_thread can wake and admit another guest thread.
        self.release_thread_slot();
        let panics = self.tool_panic_owner();
        let result = notify_tool_exit_with_panics(
            tool,
            pid,
            tid,
            global_state,
            config,
            thread_state,
            ToolExit {
                status,
                process_exited: pid == tid,
            },
            self.tool_failure.as_ref(),
            &panics,
        )
        .await;
        // Run the owner's consuming hooks even when an earlier worker failed.
        // Intermediate joins retain errors, so no earlier caller can silently
        // turn the final process result into success.
        match (result, workers) {
            (Ok(()), workers) => workers,
            (Err(error), Ok(())) => Err(error),
            (Err(error), Err(workers)) => Err(error.with_cleanup(vec![workers])),
        }
    }

    /// Runs the installed guest program through a shared Reverie `Tool`.
    ///
    /// The executor supplies Linux syscall semantics that a future guest kernel
    /// will provide. Tool lifecycle, typed syscall dispatch, thread state,
    /// global RPC, memory, stack, injection, and tail injection use the same
    /// Reverie contracts as the ptrace backend.
    pub async fn run_with_tool<T, E>(
        &mut self,
        config: <T::GlobalState as GlobalTool>::Config,
        executor: E,
    ) -> Result<T::GlobalState>
    where
        T: Tool,
        E: SyscallExecutor,
    {
        T::facility_admission(&config).map_err(Error::Reverie)?;
        // Any return finishes the run. Only a dropped or unwinding run leaves
        // its backend abandoned.
        let admission = RunAdmission::begin(&self.abandoned_runs)?;
        let global_state = self.run_admitted_with_tool::<T, E>(config, executor).await;
        self.finish_run(admission);
        global_state
    }

    async fn run_admitted_with_tool<T, E>(
        &mut self,
        config: <T::GlobalState as GlobalTool>::Config,
        mut executor: E,
    ) -> Result<T::GlobalState>
    where
        T: Tool,
        E: SyscallExecutor,
    {
        // This public non-ELF loop has no instruction consumer. Establish its
        // ownership locally even if the vCPU previously ran a subscribed Tool.
        self.set_rdtsc_interception(false)?;
        self.set_cpuid_interception(false)?;
        self.vcpu.track_clock()?;
        let tool_stack_top = self.tool_stack_top();
        let pid = Pid::from_raw(self.root_pid);
        let global_state = T::GlobalState::init_global_state(&config).await;
        if T::requires_signal_control(&config) {
            // This loop has no process signal control to offer, so it cannot
            // serve a Tool whose run requires it. Refuse before the Tool is
            // asked about control or any guest code runs. The global state
            // already exists, as it did when the Tool itself refused the
            // missing control here, so whatever it records at startup is kept.
            // A Tool that only admits dequeue observation runs as before.
            return Err(Error::Reverie(Errno::ENOSYS.into()));
        }
        let mode = global_state
            .install_backend_signal_control(None)
            .map_err(Error::Reverie)?;
        if mode == reverie::BackendSignalControlMode::ToolControlled {
            // A Tool cannot control a capability this loop never offered.
            return Err(Error::Reverie(Errno::EINVAL.into()));
        }
        let entry_scope = self.start_entry_driver();
        let tool = Arc::new(T::new(pid, &config));
        let subscriptions = T::subscriptions(&config);
        let subscribed_syscalls = SubscribedSyscalls::new(&subscriptions);
        let mut thread_state = tool.init_thread_state(pid, None);
        let memory = self.memory.clone();
        let auxv = Vec::new();
        let stack_checked_out = Arc::new(AtomicBool::new(false));

        let panics = self.tool_panic_owner();
        let execution = async {
            let registers = kvm_registers(self.vcpu.get_regs()?, 0);
            let handler_signal = Arc::new(Mutex::new(None));
            let pending_child_starts = Arc::new(Mutex::new(Vec::new()));
            self.check_entry_owner()?;
            expose_tool_scratch(&memory, tool_stack_top)?;
            let callback_scope = self.begin_entry_callback()?;
            let callback_watch = self.entry_driver_watch();
            let exec_cancellation = self.exec_cancellation();
            let callback_memory = self.memory.clone();
            let start_outcome = {
                let memory = callback_memory;
                let mut guest_executor = DirectSyscallExecutor {
                    executor: &mut executor,
                    vcpu: &self.vcpu,
                };
                let mut guest = KvmGuest::<T>::new_with_watch(
                    pid,
                    // run_with_tool drives a single root thread (tid == pid).
                    pid,
                    tool.clone(),
                    memory.clone(),
                    &auxv,
                    &registers,
                    &mut thread_state,
                    &mut guest_executor,
                    &global_state,
                    None,
                    &config,
                    &subscriptions,
                    handler_signal.clone(),
                    pending_child_starts.clone(),
                    tool_stack_top,
                    stack_checked_out.clone(),
                    Some(&callback_watch),
                );
                drive_entry_handler_completion_from(
                    || tool.handle_thread_start(&mut guest),
                    handler_signal,
                    pending_child_starts,
                    wait_for_failure(&global_state, None),
                    &callback_watch,
                    exec_cancellation.as_ref(),
                )
                .await
            };
            drop(callback_scope);
            self.restore_entry_origin();

            let start_outcome = self
                .finish_entry_handler_completion(
                    start_outcome,
                    hide_tool_scratch(&memory, tool_stack_top),
                    Error::Reverie,
                    &callback_watch,
                )
                .await?;
            match start_outcome {
                HandlerOutcome::Returned(result) => result.map_err(Error::Reverie)?,
                HandlerOutcome::GroupExit(_) => {
                    return Err(Error::UnexpectedVcpuExit(
                        "group wait exit outside a static-ELF process".to_owned(),
                    ));
                }
                HandlerOutcome::ThreadCancelled => {
                    return Ok(ExitStatus::SUCCESS);
                }
                HandlerOutcome::ThreadRetired => {
                    return Ok(ExitStatus::SUCCESS);
                }
                HandlerOutcome::RunFailed => return Err(Error::RunAborted),
                HandlerOutcome::ParkedFatal(_)
                | HandlerOutcome::ParkedCancelled(_)
                | HandlerOutcome::ParkedRetired(_) => {
                    return Err(Error::UnexpectedVcpuExit(
                        "parked outcome outside its original syscall callback".to_owned(),
                    ));
                }
                HandlerOutcome::RuntimeError(error) => return Err(error),
                HandlerOutcome::TailInjected { .. } => {}
            }

            loop {
                self.check_entry_owner()?;
                let changed = memory.entry_gate().subscribe();
                memory
                    .entry_gate()
                    .admit_operation()
                    .map_err(|failure| failure.error())?;
                if wait_for_failure(&global_state, None)
                    .now_or_never()
                    .is_some()
                {
                    return Err(Error::RunAborted);
                }
                let Some(vcpu_exit) = self.vcpu.run()? else {
                    let failure = pin!(wait_for_failure(&global_state, None));
                    let _ = futures::future::select(changed, failure).await;
                    continue;
                };
                Self::record_exit(self.exit_collector.as_deref(), &vcpu_exit);
                match vcpu_exit {
                    VcpuExit::Hypercall(exit) => {
                        if exit.nr != VMCALL_SYSCALL_TRANSPORT {
                            return Err(Error::UnexpectedHypercall(exit.nr));
                        }
                        let frame_address = exit.args[0];
                        let return_slot = std::ptr::from_mut(exit.ret) as usize;
                        let registers = self.vcpu.get_regs()?;
                        let mut request = SyscallRequest::read_from(&memory, frame_address)?;
                        let mut pending = match request.decode() {
                            DecodedSyscall::Known(syscall) => PendingCall::Known(syscall),
                            DecodedSyscall::Unknown(raw) => {
                                match unknown_syscall_disposition(
                                    subscriptions.unknown_syscall_policy(),
                                ) {
                                    UnknownSyscallDisposition::Answer(result) => {
                                        self.check_entry_owner()?;
                                        // SAFETY: as the handled-result write
                                        // below, return_slot points into this
                                        // vCPU's stable KVM_RUN mapping while
                                        // it remains stopped.
                                        unsafe {
                                            (return_slot as *mut u64).write(result as u64);
                                        }
                                        continue;
                                    }
                                    UnknownSyscallDisposition::AskTool => PendingCall::Unknown(raw),
                                    UnknownSyscallDisposition::Execute => PendingCall::Unknown(raw),
                                }
                            }
                        };
                        // An unknown number is subscribed only when the
                        // policy traps it to the Tool; under Execute it
                        // falls through to the executor below.
                        let subscribed = match pending {
                            PendingCall::Known(syscall) => {
                                subscribed_syscalls.contains(syscall.number())
                            }
                            PendingCall::Unknown(_) => matches!(
                                unknown_syscall_disposition(subscriptions.unknown_syscall_policy()),
                                UnknownSyscallDisposition::AskTool
                            ),
                        };
                        let result = if subscribed {
                            // Same restart protocol as the process-syscall
                            // path below; see `classify_handler_result`. This
                            // transport delivers no signals, so a restart class
                            // always takes Linux's no-handler rule
                            // (`RestartClass::number_without_handler`).
                            loop {
                                let handler_signal = Arc::new(Mutex::new(None));
                                let pending_child_starts = Arc::new(Mutex::new(Vec::new()));
                                self.check_entry_owner()?;
                                expose_tool_scratch(&memory, tool_stack_top)?;
                                let callback_scope = self.begin_entry_callback()?;
                                let callback_watch = self.entry_driver_watch();
                                let exec_cancellation = self.exec_cancellation();
                                let callback_memory = self.memory.clone();
                                let outcome = {
                                    let memory = callback_memory;
                                    let mut guest_executor = DirectSyscallExecutor {
                                        executor: &mut executor,
                                        vcpu: &self.vcpu,
                                    };
                                    let callback_registers =
                                        kvm_registers(registers, request.number());
                                    let mut guest = KvmGuest::<T>::new_with_watch(
                                        pid,
                                        // run_with_tool drives a single root thread.
                                        pid,
                                        tool.clone(),
                                        memory.clone(),
                                        &auxv,
                                        &callback_registers,
                                        &mut thread_state,
                                        &mut guest_executor,
                                        &global_state,
                                        None,
                                        &config,
                                        &subscriptions,
                                        handler_signal.clone(),
                                        pending_child_starts.clone(),
                                        tool_stack_top,
                                        stack_checked_out.clone(),
                                        Some(&callback_watch),
                                    );
                                    drive_entry_handler_completion_from(
                                        || async {
                                            match pending {
                                                PendingCall::Known(syscall) => {
                                                    tool.handle_syscall_event(&mut guest, syscall)
                                                        .await
                                                }
                                                PendingCall::Unknown(raw) => {
                                                    tool.handle_unknown_syscall(&mut guest, raw)
                                                        .await
                                                }
                                            }
                                        },
                                        handler_signal,
                                        pending_child_starts,
                                        wait_for_failure(&global_state, None),
                                        &callback_watch,
                                        exec_cancellation.as_ref(),
                                    )
                                    .await
                                };
                                drop(callback_scope);
                                self.restore_entry_origin();

                                let outcome = self
                                    .finish_entry_handler_completion(
                                        outcome,
                                        hide_tool_scratch(&memory, tool_stack_top),
                                        Error::Reverie,
                                        &callback_watch,
                                    )
                                    .await?;
                                break match outcome {
                                    HandlerOutcome::Returned(result) => {
                                        match classify_handler_result(result)? {
                                            HandlerResult::Complete(raw) => raw,
                                            HandlerResult::Restart(class)
                                                if class.reruns_same_syscall() =>
                                            {
                                                continue;
                                            }
                                            // `restart_syscall` with the
                                            // interrupted call's arguments.
                                            HandlerResult::Restart(class) => {
                                                request = SyscallRequest::new(
                                                    class.number_without_handler(request.number()),
                                                    *request.args(),
                                                );
                                                let restarted = request.into_syscall()?;
                                                pending = PendingCall::Known(restarted);
                                                if subscribed_syscalls.contains(restarted.number())
                                                {
                                                    continue;
                                                }
                                                executor.execute(&request, &memory)
                                            }
                                        }
                                    }
                                    HandlerOutcome::TailInjected { result, .. } => {
                                        result_to_raw(result)
                                    }
                                    HandlerOutcome::GroupExit(_) => {
                                        return Err(Error::UnexpectedVcpuExit(
                                            "group wait exit outside a static-ELF process"
                                                .to_owned(),
                                        ));
                                    }
                                    HandlerOutcome::ThreadCancelled => {
                                        return Ok(ExitStatus::SUCCESS);
                                    }
                                    HandlerOutcome::ThreadRetired => {
                                        return Ok(ExitStatus::SUCCESS);
                                    }
                                    HandlerOutcome::RunFailed => return Err(Error::RunAborted),
                                    HandlerOutcome::ParkedFatal(_)
                                    | HandlerOutcome::ParkedCancelled(_)
                                    | HandlerOutcome::ParkedRetired(_) => {
                                        return Err(Error::UnexpectedVcpuExit(
                                            "parked outcome outside its original syscall callback"
                                                .to_owned(),
                                        ));
                                    }
                                    HandlerOutcome::RuntimeError(error) => return Err(error),
                                };
                            }
                        } else {
                            executor.execute(&request, &memory)
                        };
                        self.check_entry_owner()?;
                        // SAFETY: return_slot points into this vCPU's stable KVM_RUN
                        // mapping. The vCPU remains stopped and is not run again while
                        // the tool callback is active.
                        unsafe {
                            (return_slot as *mut u64).write(result as u64);
                        }
                    }
                    VcpuExit::Hlt => {
                        return Ok(ExitStatus::SUCCESS);
                    }
                    exit => return Err(Error::UnexpectedVcpuExit(format!("{exit:?}"))),
                }
            }
        };
        let outcome: Result<ExitStatus> = panics.finish(
            crate::failure::owned_future::catch_owned_future(execution).await,
            "direct Tool execution",
        );
        self.restore_entry_origin();
        let entry_was_failed = self.check_entry_owner().is_err();
        let outcome = self.route_entry_outcome(outcome).await;
        if outcome.is_err() {
            global_state.report_backend_failure(reverie::BackendFailure {
                pid,
                tid: pid,
                phase: "direct Tool execution",
            });
        }
        let status = outcome.as_ref().copied().unwrap_or(ExitStatus::Exited(255));
        let cleanup = self
            .notify_tool_exit(
                tool,
                (pid, pid),
                &global_state,
                &config,
                thread_state,
                status,
            )
            .await;
        let result = Error::combine(
            [outcome.map(|_| ()), cleanup]
                .into_iter()
                .filter_map(Result::err)
                .collect(),
        );
        let late_entry = !entry_was_failed && self.check_entry_owner().is_err();
        let result = self.route_entry_outcome(result).await;
        let before_retirement_ok = result.is_ok();
        let result = self.finish_entry_driver(entry_scope, result);
        if (late_entry || before_retirement_ok) && result.is_err() {
            global_state.report_backend_failure(reverie::BackendFailure {
                pid,
                tid: pid,
                phase: "direct entry completion",
            });
        }
        self.finish_public_tool_panic(result, None)?;
        Ok(global_state)
    }

    /// Runs an installed static ELF through a Reverie `Tool`.
    ///
    /// This is the integration of the M1 ELF guest kernel
    /// ([`Self::run_static_elf`]) with the tool-interception path of
    /// [`Self::run_with_tool`]. A static ELF loaded by
    /// [`Self::install_static_elf`]/[`Self::install_static_elf_with_args`] runs
    /// in long mode. Root-thread syscalls selected by the tool's subscriptions
    /// are delivered to `Tool::handle_syscall_event`, including deferred
    /// fork/clone/exec/wait operations. A successful injected exec replaces the
    /// image without resuming the old handler. Forked process children receive
    /// their own process/thread tool state and dispatch subscribed syscalls through
    /// the same global state. `CLONE_THREAD` workers are Tool-owned by default and
    /// may explicitly opt into host ownership through the existing thread-ownership
    /// contract. Tool `inject`/`tail_inject` calls are serviced by the ELF guest kernel
    /// (`ElfExecutor`). Unlike [`Self::run_with_tool`], results are written
    /// back into the guest's syscall frame (the trampoline reads them and
    /// `SYSRET`s) and the guest exits via `exit`/`exit_group` rather than `HLT`.
    ///
    /// Returns the tool's global state, guest exit code, stdout, and stderr.
    ///
    /// The guest's first process runs on the thread that polls this future,
    /// not on a supervisor thread of its own, so that thread needs as much
    /// stack as one: about 2.3 MiB for a large Tool in a debug build, more
    /// than Rust's 2 MiB default for a spawned thread. Poll it from a thread
    /// with at least
    /// [`KVM_SUPERVISOR_THREAD_STACK_BYTES`](reverie_kvm_core::supervisor_thread::KVM_SUPERVISOR_THREAD_STACK_BYTES)
    /// of stack; every process and thread the guest creates later gets that
    /// much on its own.
    pub async fn run_static_elf_with_tool<T>(
        &mut self,
        config: <T::GlobalState as GlobalTool>::Config,
        capture_output: bool,
    ) -> Result<(T::GlobalState, i32, Vec<u8>, Vec<u8>)>
    where
        T: Tool + 'static,
        T::ThreadState: 'static,
        T::GlobalState: 'static,
        <T::GlobalState as GlobalTool>::Config: 'static,
    {
        let completion = self
            .run_static_elf_with_tool_completion::<T>(config, capture_output)
            .await?;
        let (status, stdout, stderr) = completion.result?;
        Ok((
            completion.global_state,
            conventional_exit_code(status),
            stdout,
            stderr,
        ))
    }

    /// Runs the installed ELF and retains GlobalState even after a runtime
    /// failure, so its owner can finish scheduler/global cleanup. An outer
    /// error means setup failed before the global state existed, or ownership
    /// could not be recovered after all owned children were joined.
    ///
    /// As with [`Self::run_static_elf_with_tool`], the guest's first process
    /// runs on the thread that polls this future: poll it from a thread with
    /// at least
    /// [`KVM_SUPERVISOR_THREAD_STACK_BYTES`](reverie_kvm_core::supervisor_thread::KVM_SUPERVISOR_THREAD_STACK_BYTES)
    /// of stack.
    pub async fn run_static_elf_with_tool_completion<T>(
        &mut self,
        config: <T::GlobalState as GlobalTool>::Config,
        capture_output: bool,
    ) -> Result<ToolRunCompletion<T::GlobalState>>
    where
        T: Tool + 'static,
        T::ThreadState: 'static,
        T::GlobalState: 'static,
        <T::GlobalState as GlobalTool>::Config: 'static,
    {
        T::facility_admission(&config).map_err(Error::Reverie)?;
        // Any return, including a setup error, finishes the run. Only a
        // dropped or unwinding run leaves its backend abandoned.
        let admission = RunAdmission::begin(&self.abandoned_runs)?;
        let completion = self
            .run_admitted_static_elf_with_tool::<T>(&admission, config, capture_output)
            .await;
        self.finish_run(admission);
        completion
    }

    async fn run_admitted_static_elf_with_tool<T>(
        &mut self,
        admission: &RunAdmission,
        config: <T::GlobalState as GlobalTool>::Config,
        capture_output: bool,
    ) -> Result<ToolRunCompletion<T::GlobalState>>
    where
        T: Tool + 'static,
        T::ThreadState: 'static,
        T::GlobalState: 'static,
        <T::GlobalState as GlobalTool>::Config: 'static,
    {
        // Resolve thread ownership before any CLONE_THREAD worker is created: an
        // explicit caller override wins, otherwise follow the tool's
        // `Tool::thread_ownership` (default: Tool-owned "follow children"). This
        // is why the KVM backend no longer needs the caller to opt threads in.
        self.resolve_thread_ownership(T::thread_ownership(&config));
        if T::may_observe_signal_dequeues(&config) && self.thread_ownership.executes_on_host() {
            // This combination is known before GlobalState initialization or
            // consuming the installed image. An uninstrumented worker has no
            // removing Guest on which to acknowledge its pending-state effects.
            return Err(Error::SignalObservationRequiresToolThreads);
        }
        self.admit_host_metadata_timestamps(self.thread_ownership.executes_on_tool())?;
        // Capture setup can fail before image consumption or any Tool state.
        // Keep this root owner until the later executor and its workers retire.
        let capture_owner = self.prepare_captured_output(capture_output)?;
        let mut loaded = self.static_elf.take().ok_or(Error::StaticElfNotInstalled)?;
        // A new root executor starts with an empty segment slot.
        self.clear_pending_segment();
        // Output capture replaces stdout and stderr with the executor's pipes,
        // but an explicitly configured stdin remains the guest's input. Use
        // /dev/null only when the caller supplied no stdin, matching
        // `run_static_elf_captured` while keeping the no-input default.
        if capture_output && loaded.stdin.is_none() {
            loaded.stdin = Some(std::fs::File::open("/dev/null")?);
        }
        let pid = Pid::from_raw(self.root_pid);
        let global_state = Arc::new(T::GlobalState::init_global_state(&config).await);
        let failure = RunFailure::new(&global_state);
        self.set_tool_failure(Some(FailureContext::new(failure.clone(), pid, pid)));
        let entry_scope = self.start_entry_driver();
        let mut executor = ElfExecutor::with_output_and_system_identity(
            loaded,
            capture_owner.clone(),
            self.system_identity.clone(),
        );
        if let Some(observer) = &self.lifecycle_observer {
            executor.set_lifecycle_observer(observer.clone());
        }
        let executor = executor;
        // Atomic run-level installation precedes Tool/thread construction and
        // the first handle_thread_start. No capability is inferred from a PID.
        // A Tool that requires the control and declines it is refused here,
        // through the same failure path as an installation error.
        let mode = match require_offered_signal_control::<T>(
            &config,
            global_state.install_backend_signal_control(Some(executor.backend_signal_control())),
        ) {
            Ok(mode) => mode,
            Err(error) => {
                let context = FailureContext::new(failure.clone(), pid, pid);
                let result = self
                    .route_entry_outcome::<()>(Err(Error::Reverie(error)))
                    .await;
                let error = context.publish(
                    "process signal control installation",
                    self.finish_entry_driver(entry_scope, result).unwrap_err(),
                );
                self.set_tool_failure(None);
                let global_state = Arc::try_unwrap(global_state).map_err(|_| {
                    Error::UnexpectedVcpuExit("signal setup retained GlobalState".to_owned())
                })?;
                return Ok(ToolRunCompletion {
                    global_state,
                    result: Err(error),
                });
            }
        };
        executor.install_signal_control(mode, &failure);
        let tool = Arc::new(T::new(pid, &config));
        let subscriptions = T::subscriptions(&config);
        let thread_state = tool.init_thread_state(pid, None);
        let mut root = admission.root(executor);
        if let Some(client) = self.native_exit_broker.clone() {
            root.configure_terminal_cleanup(
                admission.terminal_factory(client),
                self.stdin.clone(),
            )?;
        }
        let result = self
            .run_static_elf_process_with_tool(
                &mut root,
                pid,
                // The root process leader has tid == pid.
                pid,
                tool,
                thread_state,
                global_state.clone(),
                &config,
                &subscriptions,
                true,
                None,
            )
            .await;
        let executor = root.returned();
        let result = match (result, executor.take_process_publication_failure()) {
            (result, None) => result,
            (Ok(_), Some(publication)) => Err(publication),
            (Err(error), Some(publication)) => Err(error.with_cleanup(vec![publication])),
        };
        let result = self.route_entry_outcome(result).await;
        let result = self
            .finish_entry_driver(entry_scope, result)
            .map_err(|error| self.report_tool_failure("entry driver completion", error));
        // All owned children have returned. Do not leave the backend holding
        // a reporter whose Weak owner is about to be consumed or released.
        self.set_tool_failure(None);
        let global_state = match Arc::try_unwrap(global_state) {
            Ok(global) => global,
            Err(_) => {
                let ownership = Error::UnexpectedVcpuExit(
                    "KVM child retained global Tool state after exit".to_owned(),
                );
                let result = Err(match result {
                    Err(primary) => primary.with_cleanup(vec![ownership]),
                    Ok(_) => ownership,
                });
                return self
                    .finish_public_tool_panic(failure.complete(result), Some(failure.clone()));
            }
        };
        let result = failure.complete(result);
        let result = self.finish_public_tool_panic(result, Some(failure.clone()));
        Ok(ToolRunCompletion {
            global_state,
            result,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn filter_one_pending_signal_with_tool<T>(
        &mut self,
        executor: &mut ElfExecutor,
        pid: Pid,
        tid: Pid,
        tool: &Arc<T>,
        memory: &GuestMemory,
        auxv: &[(libc::c_ulong, libc::c_ulong)],
        registers: kvm_regs,
        syscall_number: u64,
        frame_address: u64,
        thread_state: &mut T::ThreadState,
        global_state: &Arc<T::GlobalState>,
        config: &<T::GlobalState as GlobalTool>::Config,
        subscriptions: &Subscription,
        stack_checked_out: &Arc<AtomicBool>,
        user_instruction: bool,
        resume: SignalBoundaryResume,
    ) -> Result<CallbackOutcome<Option<PendingSignal>>>
    where
        T: Tool + 'static,
        T::ThreadState: 'static,
        T::GlobalState: 'static,
        <T::GlobalState as GlobalTool>::Config: 'static,
    {
        let (first, mut selection_started) = match resume {
            SignalBoundaryResume::Fresh => (0, false),
            SignalBoundaryResume::AfterSelectionStart => (0, true),
            SignalBoundaryResume::AfterFirstIteration => (1, false),
        };
        for _ in first..SIGNAL_SELECTIONS_PER_BOUNDARY {
            let selection = self.filter_next_pending_signal_with_tool(
                executor,
                pid,
                tid,
                tool,
                memory,
                auxv,
                registers,
                syscall_number,
                frame_address,
                thread_state,
                global_state,
                config,
                subscriptions,
                stack_checked_out,
                None,
                user_instruction,
                selection_started,
            );
            #[cfg(test)]
            signal_future_sizes::record(&signal_future_sizes::FILTER_NEXT, &selection);
            let pending = selection.await?;
            selection_started = false;
            if signal_selection_finished(executor, &pending, || {
                self.guest_thread_takes_no_signal(executor)
            }) {
                return Ok(pending);
            }
        }
        Err(Error::UnexpectedVcpuExit(
            "KVM signal hook exhausted one return boundary without selecting delivery".to_owned(),
        ))
    }

    /// Runs the Tool callback of a boundary at which the guest is between two
    /// user instructions: a CPUID or RDTSC that the guest executed, or a due
    /// timer request (see `timer_instruction_boundary` and
    /// `syscall_return_timer_boundary`). The callback is an event of its own,
    /// so it first cancels an outstanding timer request, as every Tool
    /// callback for another event does; a timer boundary has already taken
    /// its own request. Then it resumes the guest from the boundary, or
    /// returns the thread's exit when the callback ended the thread or its
    /// group.
    #[allow(clippy::too_many_arguments)]
    async fn run_tool_instruction_callback<T>(
        &mut self,
        executor: &mut ElfExecutor,
        pid: Pid,
        tid: Pid,
        tool: &Arc<T>,
        memory: &GuestMemory,
        auxv: &[(libc::c_ulong, libc::c_ulong)],
        thread_state: &mut T::ThreadState,
        global_state: &Arc<T::GlobalState>,
        config: &<T::GlobalState as GlobalTool>::Config,
        subscriptions: &Subscription,
        stack_checked_out: &Arc<AtomicBool>,
        boundary: crate::vm::ToolInstructionBoundary,
    ) -> Result<InstructionCallback>
    where
        T: Tool + 'static,
        T::ThreadState: 'static,
        T::GlobalState: 'static,
        <T::GlobalState as GlobalTool>::Config: 'static,
    {
        let tool_stack_top = self.tool_stack_top();
        let failure_subscription = self.failure_subscription(executor.is_traced_tree_root());
        executor.set_current_user_stack_pointer(boundary.user_registers().rsp);
        self.vcpu.cancel_timer();
        let handler_signal = Arc::new(Mutex::new(None));
        let pending_child_starts = Arc::new(Mutex::new(Vec::new()));
        let mut process_completed = false;
        self.check_entry_owner()?;
        expose_tool_scratch(memory, tool_stack_top)?;
        let callback_scope = self.begin_entry_callback()?;
        let callback_watch = self.entry_driver_watch();
        let exec_cancellation = self.exec_cancellation();
        let callback_memory = self.memory.clone();
        executor.bind_address_space(&callback_memory);
        let result = {
            let memory = callback_memory;
            let mut guest_executor = StaticElfSyscallExecutor {
                backend: self,
                executor,
                memory: memory.clone(),
                process_context: match &boundary {
                    crate::vm::ToolInstructionBoundary::Timer(_) => ProcessExecutionContext::Timer,
                    _ => ProcessExecutionContext::Instruction,
                },
                callback_site: None,
                original_syscall: None,
                signal_guard: Arc::new(Mutex::new(SignalGuard::Ordinary)),
                last_result: None,
                polled_read_attempt: None,
                process_completed: &mut process_completed,
            };
            let callback_registers = boundary.user_registers();
            let mut guest = KvmGuest::<T>::new_with_watch(
                pid,
                tid,
                tool.clone(),
                memory.clone(),
                auxv,
                &callback_registers,
                thread_state,
                &mut guest_executor,
                global_state.as_ref(),
                Some(global_state.clone()),
                config,
                subscriptions,
                handler_signal.clone(),
                pending_child_starts.clone(),
                tool_stack_top,
                stack_checked_out.clone(),
                Some(&callback_watch),
            );
            match &boundary {
                crate::vm::ToolInstructionBoundary::Timestamp(boundary) => {
                    let completion = drive_entry_handler_completion_from(
                        || tool.handle_rdtsc_event(&mut guest, boundary.instruction.request),
                        handler_signal,
                        pending_child_starts.clone(),
                        wait_for_failure(global_state.as_ref(), failure_subscription.clone()),
                        &callback_watch,
                        exec_cancellation.as_ref(),
                    )
                    .await;
                    map_handler_completion(completion, |result| {
                        result.map(crate::vm::ToolInstructionResult::Timestamp)
                    })
                }
                crate::vm::ToolInstructionBoundary::Cpuid(boundary) => {
                    let completion = drive_entry_handler_completion_from(
                        || {
                            tool.handle_cpuid_event(
                                &mut guest,
                                boundary.registers.rax as u32,
                                boundary.registers.rcx as u32,
                            )
                        },
                        handler_signal,
                        pending_child_starts.clone(),
                        wait_for_failure(global_state.as_ref(), failure_subscription.clone()),
                        &callback_watch,
                        exec_cancellation.as_ref(),
                    )
                    .await;
                    map_handler_completion(completion, |result| {
                        result.map(crate::vm::ToolInstructionResult::Cpuid)
                    })
                }
                crate::vm::ToolInstructionBoundary::Timer(_) => {
                    let completion = drive_entry_handler_completion_from(
                        || tool.handle_timer_event(&mut guest),
                        handler_signal,
                        pending_child_starts.clone(),
                        wait_for_failure(global_state.as_ref(), failure_subscription.clone()),
                        &callback_watch,
                        exec_cancellation.as_ref(),
                    )
                    .await;
                    map_handler_completion(completion, |()| {
                        Ok::<_, Errno>(crate::vm::ToolInstructionResult::Timer)
                    })
                }
            }
        };
        drop(callback_scope);
        self.restore_entry_origin();
        executor.bind_address_space(&self.memory);

        // Hide scratch even on callback failure. The outer
        // process supervisor retains any committed effects.
        let hidden = hide_tool_scratch(memory, tool_stack_top);
        let result = self
            .finish_entry_handler_completion(
                result,
                Ok(()),
                |error| Error::Reverie(error.into()),
                &callback_watch,
            )
            .await?;
        let value = match result {
            HandlerOutcome::Returned(Ok(value)) => value,
            HandlerOutcome::Returned(Err(error)) => {
                return Err(
                    Error::Reverie(error.into()).with_cleanup(hidden.err().into_iter().collect())
                );
            }
            HandlerOutcome::GroupExit(status) => {
                hidden?;
                self.prepare_wait_group_exit(executor, status, &pending_child_starts)
                    .await?;
                return Ok(InstructionCallback::Finished(
                    self.wait_group_exit_status(executor, status)?,
                ));
            }
            HandlerOutcome::ThreadCancelled => {
                hidden?;
                return Ok(InstructionCallback::Finished(
                    self.cancelled_tool_thread_status(executor),
                ));
            }
            HandlerOutcome::ThreadRetired => {
                hidden?;
                return Ok(InstructionCallback::Finished(
                    self.retired_tool_thread_status(executor)?,
                ));
            }
            HandlerOutcome::RunFailed => {
                return Err(Error::RunAborted.with_cleanup(hidden.err().into_iter().collect()));
            }
            HandlerOutcome::RuntimeError(error) => {
                return Err(error.with_cleanup(hidden.err().into_iter().collect()));
            }
            HandlerOutcome::TailInjected {
                result: Ok(_),
                image_replaced: false,
                process_exited: true,
            } => {
                hidden?;
                let exit = executor.take_exit().ok_or_else(|| {
                    Error::UnexpectedVcpuExit(
                        "terminal instruction injection lost its exit".to_owned(),
                    )
                })?;
                if exit.group {
                    self.request_guest_thread_group_exit(exit.status);
                }
                // The original instruction never resumes. Normal
                // retirement and consuming hooks own cleanup.
                return Ok(InstructionCallback::Finished(exit.into()));
            }
            HandlerOutcome::TailInjected { .. }
            | HandlerOutcome::ParkedFatal(_)
            | HandlerOutcome::ParkedCancelled(_)
            | HandlerOutcome::ParkedRetired(_) => {
                return Err(Error::UnexpectedVcpuExit(
                    "nonreturning instruction callback outcome".to_owned(),
                )
                .with_cleanup(hidden.err().into_iter().collect()));
            }
        };
        hidden?;
        if process_completed {
            return Err(Error::UnexpectedVcpuExit(
                "instruction callback changed the process continuation".to_owned(),
            ));
        }
        if let Some((segment, address)) = self.take_pending_segment() {
            set_user_segment_base(&self.vcpu, segment, address)?;
        }
        self.resume_tool_instruction(boundary, value)?;
        Ok(InstructionCallback::Resumed)
    }

    /// After a timer event's callback at a user instruction boundary (see
    /// `timer_instruction_boundary`), delivers the pending signals there.
    /// Linux's return to user mode after the interrupt that preempted the
    /// thread calls `schedule()` before `arch_do_signal_or_restart()`
    /// (`exit_to_user_mode_loop`), so the preemption comes first, and that
    /// interrupt entered with `orig_ax` -1, so nothing restarts. Linux then
    /// delivers every eligible signal on the same return, and so does this
    /// boundary: one selection, and then the frames on top of its frame (see
    /// `deliver_stacked_signals_with_tool`). A signal another thread sent
    /// while the callback ran counts. Selection, masking, the Tool's signal
    /// hook and the frame are those of every other boundary. The vCPU's
    /// continuation is changed directly, as for an unstarted clone. Returns
    /// [`UserBoundarySignal::Finished`] when a signal or its hook ended the
    /// thread or its group.
    ///
    /// A boundary with no eligible pending signal makes no selection, and so
    /// no Tool callback, as an unstarted clone's makes none. Nor does one
    /// where KVM has an exception still to inject (see
    /// `timer_boundary_takes_signal`): that returns
    /// [`UserBoundarySignal::Deferred`], and the run loop calls this again
    /// before each entry until it settles, at the first user boundary with no
    /// event left to inject: the one that exception's own boundary leaves,
    /// after a fault's signal (the signal's frame then goes on top of the
    /// fault's, under the mask that delivery left) or after an intercepted
    /// CPUID or RDTSC's callback.
    #[allow(clippy::too_many_arguments)]
    async fn deliver_signal_at_timer_boundary<T>(
        &mut self,
        executor: &mut ElfExecutor,
        pid: Pid,
        tid: Pid,
        tool: &Arc<T>,
        memory: &GuestMemory,
        auxv: &[(libc::c_ulong, libc::c_ulong)],
        thread_state: &mut T::ThreadState,
        global_state: &Arc<T::GlobalState>,
        config: &<T::GlobalState as GlobalTool>::Config,
        subscriptions: &Subscription,
        stack_checked_out: &Arc<AtomicBool>,
    ) -> Result<UserBoundarySignal>
    where
        T: Tool + 'static,
        T::ThreadState: 'static,
        T::GlobalState: 'static,
        <T::GlobalState as GlobalTool>::Config: 'static,
    {
        #[cfg(test)]
        timer_signal_observation::observe(&self.vcpu, executor);
        // Linux's get_signal takes a group exit before it dequeues any signal
        // (SIGNAL_GROUP_EXIT, at the top of its loop): a thread whose group
        // began to exit, or that was cancelled, while its timer callback ran
        // takes no signal here, and the run loop's next iteration ends it.
        if self.guest_thread_takes_no_signal(executor) {
            return Ok(UserBoundarySignal::Settled);
        }
        if !executor.has_eligible_pending_signal() {
            return Ok(UserBoundarySignal::Settled);
        }
        if !self.timer_boundary_takes_signal()? {
            return Ok(UserBoundarySignal::Deferred);
        }
        let interrupted = self.vcpu.get_regs()?;
        executor.set_current_user_stack_pointer(interrupted.rsp);
        let pending = match self
            .filter_one_pending_signal_with_tool(
                executor,
                pid,
                tid,
                tool,
                memory,
                auxv,
                interrupted,
                u64::MAX,
                self.syscall_frame_address,
                thread_state,
                global_state,
                config,
                subscriptions,
                stack_checked_out,
                true,
                SignalBoundaryResume::Fresh,
            )
            .await?
        {
            CallbackOutcome::Completed(pending) => pending,
            CallbackOutcome::GroupExit(status) => {
                return self
                    .wait_group_exit_status(executor, status)
                    .map(UserBoundarySignal::Finished);
            }
            CallbackOutcome::ThreadCancelled => {
                return Ok(UserBoundarySignal::Finished(
                    self.cancelled_tool_thread_status(executor),
                ));
            }
            CallbackOutcome::ThreadRetired => {
                return self
                    .retired_tool_thread_status(executor)
                    .map(UserBoundarySignal::Finished);
            }
        };
        if let Some((segment, address)) = self.take_pending_segment() {
            set_user_segment_base(&self.vcpu, segment, address)?;
        }
        let delivered = match pending {
            Some(pending) if !executor.has_pending_exit() => {
                self.deliver_selected_signal_at_timer_boundary(executor, interrupted, pending)?
            }
            _ => None,
        };
        let exit = executor.take_exit();
        let outcome = if let Some(exit) = exit {
            exit.signal_boundary_outcome()
        } else if delivered.is_some() {
            reverie::SignalBoundaryOutcome::Caught
        } else {
            reverie::SignalBoundaryOutcome::NoHandler
        };
        self.finish_signal_boundary(executor, global_state.as_ref(), outcome)
            .await?;
        let mut exit = exit.or_else(|| executor.take_exit());
        if exit.is_none()
            && let Some(handler) = delivered
        {
            match self
                .deliver_stacked_signals_with_tool(
                    executor,
                    pid,
                    tid,
                    tool,
                    memory,
                    auxv,
                    thread_state,
                    global_state,
                    config,
                    subscriptions,
                    stack_checked_out,
                    handler,
                    StackedFrames::UserBoundary,
                )
                .await?
            {
                StackedSignals::Settled => {}
                StackedSignals::Exited(stacked) => exit = Some(stacked),
                StackedSignals::Finished(exit) => return Ok(UserBoundarySignal::Finished(exit)),
            }
        }
        let Some(exit) = exit else {
            return Ok(UserBoundarySignal::Settled);
        };
        self.discard_process_clear_tid_at_signal_return(executor);
        if exit.group {
            self.request_guest_thread_group_exit(exit.status);
        }
        Ok(UserBoundarySignal::Finished(exit.into()))
    }

    /// Linux's `exit_to_user_mode_loop` after the first selection of a return
    /// to user mode, where the guest would now resume with `resume`: the
    /// handler of the frame that selection built, at its first instruction,
    /// or the faulting instruction of a fault whose hook suppressed its
    /// signal. While a signal the mask leaves unblocked is pending (the mask
    /// the last delivery left: its sa_mask, and the signal itself unless
    /// SA_NODEFER), selects one and builds its frame on top of the last, with
    /// `resume` as the interrupted context, and resumes at its handler. So
    /// the handler of the last signal selected runs first, and each frame's
    /// rt_sigreturn returns to the handler of the frame below, as on Linux.
    ///
    /// Each selection is a boundary of its own, as the first was: a delivery
    /// permit when the Tool controls signals, the hooks of the signals it
    /// selects, the frame of the one it delivers, and the permit's receipt,
    /// in selection order. So each signal delivered has a boundary of its own,
    /// as each signal has its own signal-delivery stop under ptrace; a signal
    /// whose hook suppresses it, or that is ignored, shares the boundary of the
    /// signal selected after it, and one selected last ends its boundary with
    /// a NoHandler receipt. The loop ends when
    /// nothing eligible is left, when a selection delivers nothing (the Tool
    /// authorized none, or its hook suppressed every eligible signal), or when
    /// a signal ends the thread or its group, which Linux's `get_signal` does
    /// for a fatal default action before it builds any more frames. `frames`
    /// says how each handler is entered and what the hooks see. The return
    /// builds at most [`SIGNAL_SELECTIONS_PER_RETURN`] frames, the first
    /// selection's included.
    #[allow(clippy::too_many_arguments)]
    async fn deliver_stacked_signals_with_tool<T>(
        &mut self,
        executor: &mut ElfExecutor,
        pid: Pid,
        tid: Pid,
        tool: &Arc<T>,
        memory: &GuestMemory,
        auxv: &[(libc::c_ulong, libc::c_ulong)],
        thread_state: &mut T::ThreadState,
        global_state: &Arc<T::GlobalState>,
        config: &<T::GlobalState as GlobalTool>::Config,
        subscriptions: &Subscription,
        stack_checked_out: &Arc<AtomicBool>,
        mut resume: kvm_regs,
        frames: StackedFrames,
    ) -> Result<StackedSignals>
    where
        T: Tool + 'static,
        T::ThreadState: 'static,
        T::GlobalState: 'static,
        <T::GlobalState as GlobalTool>::Config: 'static,
    {
        let (syscall_number, frame_address, user_instruction, entry) = match frames {
            StackedFrames::SyscallReturn {
                frame_address,
                syscall_number,
            } => (
                syscall_number,
                frame_address,
                false,
                HandlerEntry::SyscallFrame(frame_address),
            ),
            StackedFrames::UserBoundary => (
                u64::MAX,
                self.syscall_frame_address,
                true,
                HandlerEntry::UserBoundary,
            ),
        };
        for _ in 1..SIGNAL_SELECTIONS_PER_RETURN {
            // As at a timer boundary's first selection, a group exit or a
            // cancellation that came during the last selection's hook ends
            // the loop before another signal is selected.
            if executor.has_pending_exit()
                || !executor.has_eligible_pending_signal()
                || self.guest_thread_takes_no_signal(executor)
            {
                break;
            }
            executor.set_current_user_stack_pointer(resume.rsp);
            let pending = match self
                .filter_one_pending_signal_with_tool(
                    executor,
                    pid,
                    tid,
                    tool,
                    memory,
                    auxv,
                    resume,
                    syscall_number,
                    frame_address,
                    thread_state,
                    global_state,
                    config,
                    subscriptions,
                    stack_checked_out,
                    user_instruction,
                    SignalBoundaryResume::Fresh,
                )
                .await?
            {
                CallbackOutcome::Completed(pending) => pending,
                CallbackOutcome::GroupExit(status) => {
                    return self
                        .wait_group_exit_status(executor, status)
                        .map(StackedSignals::Finished);
                }
                CallbackOutcome::ThreadCancelled => {
                    return Ok(StackedSignals::Finished(
                        self.cancelled_tool_thread_status(executor),
                    ));
                }
                CallbackOutcome::ThreadRetired => {
                    return self
                        .retired_tool_thread_status(executor)
                        .map(StackedSignals::Finished);
                }
            };
            if let Some((segment, address)) = self.take_pending_segment() {
                set_user_segment_base(&self.vcpu, segment, address)?;
            }
            let mut exit = executor.take_exit();
            let delivered = match pending {
                Some(pending) if exit.is_none() => {
                    self.deliver_selected_signal_at_boundary(executor, resume, pending, entry)?
                }
                _ => None,
            };
            exit = exit.or_else(|| executor.take_exit());
            let outcome = if let Some(exit) = exit {
                exit.signal_boundary_outcome()
            } else if delivered.is_some() {
                reverie::SignalBoundaryOutcome::Caught
            } else {
                reverie::SignalBoundaryOutcome::NoHandler
            };
            self.finish_signal_boundary(executor, global_state.as_ref(), outcome)
                .await?;
            if let Some(exit) = exit.or_else(|| executor.take_exit()) {
                return Ok(StackedSignals::Exited(exit));
            }
            match delivered {
                Some(next) => resume = next,
                None => break,
            }
        }
        Ok(StackedSignals::Settled)
    }

    #[allow(clippy::too_many_arguments)]
    async fn filter_next_pending_signal_with_tool<T>(
        &mut self,
        executor: &mut ElfExecutor,
        pid: Pid,
        tid: Pid,
        tool: &Arc<T>,
        memory: &GuestMemory,
        auxv: &[(libc::c_ulong, libc::c_ulong)],
        registers: kvm_regs,
        syscall_number: u64,
        frame_address: u64,
        thread_state: &mut T::ThreadState,
        global_state: &Arc<T::GlobalState>,
        config: &<T::GlobalState as GlobalTool>::Config,
        subscriptions: &Subscription,
        stack_checked_out: &Arc<AtomicBool>,
        fault: Option<&UserTrap>,
        user_instruction: bool,
        selection_started: bool,
    ) -> Result<CallbackOutcome<Option<PendingSignal>>>
    where
        T: Tool + 'static,
        T::ThreadState: 'static,
        T::GlobalState: 'static,
        <T::GlobalState as GlobalTool>::Config: 'static,
    {
        // A caller that already ran signal_selection_start for this iteration
        // passes selection_started, and it returned Select.
        if fault.is_none()
            && !selection_started
            && signal_selection_start(executor, global_state.as_ref())?
                != SignalSelectionStart::Select
        {
            return Ok(CallbackOutcome::Completed(None));
        }
        // What the signal and dequeue hooks are shown. At a user instruction
        // boundary the vCPU holds the user's segment registers and FS and GS
        // bases; at a syscall's return it is in the ring-zero trampoline, and
        // those stay zero there, as before.
        let hook_registers = match fault {
            Some(fault) => fault.user_registers(),
            None if user_instruction => self.user_boundary_registers(registers, syscall_number)?,
            None => kvm_registers(registers, syscall_number),
        };
        // Linux's get_signal takes a group exit, or another thread's exec,
        // before every dequeue, a fault's signal included. A thread whose
        // group exit or cancellation this backend has published selects
        // nothing here and ends at the run loop's next iteration. LinuxEmu
        // tests a committed group exit under the lock that commits it,
        // together with the dequeue, or with a fault's admission, so none can
        // commit between the two; a commit it finds that this backend has yet
        // to publish is published here, so that the same next iteration ends
        // the thread before any entry into the guest.
        #[cfg(test)]
        if fault.is_some() {
            crate::vm::guarded_selection_observation::hold_fault(
                crate::vm::group_exit_publication_gap::is_held,
            );
        }
        let selected = if self.guest_thread_group_exit_status().is_some()
            || self.guest_thread_is_cancelled()
        {
            Ok(None)
        } else {
            #[cfg(test)]
            let site = match fault {
                Some(_) => crate::vm::guarded_selection_observation::Site::FaultAdmission,
                None => crate::vm::guarded_selection_observation::Site::Dequeue {
                    eligible: executor.has_eligible_pending_signal(),
                },
            };
            let guarded = match fault {
                Some(fault) => {
                    let admitted = executor.admit_signal_unless_group_exit(fault.pending());
                    #[cfg(test)]
                    crate::vm::guarded_selection_observation::fault_admitted(matches!(
                        admitted,
                        crate::executor::GuardedSignal::GroupExit(_)
                    ));
                    Ok(admitted)
                }
                None => executor.take_pending_signal_for_delivery_unless_group_exit(),
            };
            guarded.map(|guarded| match guarded {
                crate::executor::GuardedSignal::Selected(pending) => Some(pending),
                crate::executor::GuardedSignal::Nothing => None,
                crate::executor::GuardedSignal::GroupExit(status) => {
                    #[cfg(test)]
                    crate::vm::guarded_selection_observation::found_group_exit(site);
                    self.publish_committed_group_exit(status);
                    None
                }
            })
        };
        flush_pending_signal_effects_with_tool(
            self,
            executor,
            pid,
            tid,
            tool,
            memory,
            auxv,
            hook_registers,
            thread_state,
            global_state,
            config,
            subscriptions,
            stack_checked_out,
            None,
        )
        .await?;
        let Some(pending) = selected.map_err(|errno| Error::Reverie(errno.into()))? else {
            return Ok(CallbackOutcome::Completed(None));
        };
        // The signal's event cancels an outstanding timer request before its
        // callback.
        self.vcpu.cancel_timer();

        let handler_signal = Arc::new(Mutex::new(None));
        let pending_child_starts = Arc::new(Mutex::new(Vec::new()));
        let mut process_completed = false;
        let tool_stack_top = self.tool_stack_top();
        let failure_subscription = self.failure_subscription(executor.is_traced_tree_root());
        self.check_entry_owner()?;
        expose_tool_scratch(memory, tool_stack_top)?;
        let signal_boundary;
        let process_context = if let Some(fault) = fault {
            ProcessExecutionContext::FaultBoundary(Box::new(fault.clone()))
        } else if user_instruction {
            ProcessExecutionContext::UserInstructionSignal
        } else {
            let mut stop = pin!(wait_for_failure(
                global_state.as_ref(),
                failure_subscription.clone(),
            ));
            let Some(boundary) = CompletedSyscallBoundary::capture_admitted(
                self,
                frame_address,
                Some(registers),
                stop.as_mut(),
            )
            .await?
            else {
                hide_tool_scratch(memory, tool_stack_top)?;
                return Ok(CallbackOutcome::ThreadCancelled);
            };
            signal_boundary = boundary;
            ProcessExecutionContext::SignalBoundary(&signal_boundary)
        };
        let continuation_site = executor
            .signal_failure_context()
            .map(|context| context.site);
        let callback_scope = self.begin_entry_callback()?;
        let callback_watch = self.entry_driver_watch();
        let exec_cancellation = self.exec_cancellation();
        let callback_memory = self.memory.clone();
        executor.bind_address_space(&callback_memory);
        let outcome = {
            let memory = callback_memory;
            let mut guest_executor = StaticElfSyscallExecutor {
                backend: self,
                executor,
                memory: memory.clone(),
                process_context,
                callback_site: continuation_site,
                original_syscall: None,
                signal_guard: Arc::new(Mutex::new(SignalGuard::Ordinary)),
                last_result: None,
                polled_read_attempt: None,
                process_completed: &mut process_completed,
            };
            let callback_registers = hook_registers;
            let mut guest = KvmGuest::<T>::new_with_watch(
                pid,
                tid,
                tool.clone(),
                memory.clone(),
                auxv,
                &callback_registers,
                thread_state,
                &mut guest_executor,
                global_state.as_ref(),
                Some(global_state.clone()),
                config,
                subscriptions,
                handler_signal.clone(),
                pending_child_starts.clone(),
                tool_stack_top,
                stack_checked_out.clone(),
                Some(&callback_watch),
            );
            drive_entry_handler_completion_from(
                || tool.handle_structured_signal_event(&mut guest, pending.event),
                handler_signal,
                pending_child_starts.clone(),
                wait_for_failure(global_state.as_ref(), failure_subscription.clone()),
                &callback_watch,
                exec_cancellation.as_ref(),
            )
            .await
        };
        drop(callback_scope);
        self.restore_entry_origin();
        executor.bind_address_space(&self.memory);

        let outcome = match self
            .finish_entry_handler_completion(
                outcome,
                hide_tool_scratch(memory, tool_stack_top),
                |error| Error::Reverie(error.into()),
                &callback_watch,
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => HandlerOutcome::RuntimeError(
                self.route_entry_outcome::<()>(Err(error))
                    .await
                    .unwrap_err(),
            ),
        };
        // Every failure here still owns this signal callback's exact gates.
        // Its caller has a separate batch for the interrupted syscall.
        let replacement = match outcome {
            HandlerOutcome::Returned(result) => {
                result.map_err(|errno| Error::Reverie(errno.into()))
            }
            HandlerOutcome::ParkedRetired(context) => {
                match executor.validate_signal_retirement(Some(context)) {
                    Ok(()) => {
                        self.start_pending_tool_children(executor, &pending_child_starts)
                            .await?;
                        return Ok(CallbackOutcome::ThreadRetired);
                    }
                    Err(error) => Err(error),
                }
            }
            HandlerOutcome::GroupExit(status) => {
                self.prepare_wait_group_exit(executor, status, &pending_child_starts)
                    .await?;
                return Ok(CallbackOutcome::GroupExit(status));
            }
            HandlerOutcome::ThreadCancelled => {
                self.start_pending_tool_children(executor, &pending_child_starts)
                    .await?;
                return Ok(CallbackOutcome::ThreadCancelled);
            }
            HandlerOutcome::ThreadRetired => {
                self.start_pending_tool_children(executor, &pending_child_starts)
                    .await?;
                return Ok(CallbackOutcome::ThreadRetired);
            }
            HandlerOutcome::RunFailed => Err(Error::RunAborted),
            HandlerOutcome::ParkedFatal(_) | HandlerOutcome::ParkedCancelled(_) => {
                Err(Error::UnexpectedVcpuExit(
                    "parked outcome outside its original syscall callback".to_owned(),
                ))
            }
            HandlerOutcome::RuntimeError(error) => Err(error),
            HandlerOutcome::TailInjected { .. } => Err(Error::UnexpectedVcpuExit(
                "tail injection from a KVM signal hook is unsupported".to_owned(),
            )),
        };
        let replacement = match replacement {
            Ok(replacement) => replacement,
            Err(error) => {
                return Err(self
                    .cleanup_unstarted_tool_children_after_error(
                        executor,
                        &pending_child_starts,
                        error,
                    )
                    .await);
            }
        };
        self.start_pending_tool_children(executor, &pending_child_starts)
            .await?;
        if let Some(error) = signal_hook_ending(executor) {
            return Err(self
                .cleanup_unstarted_tool_children_after_error(executor, &pending_child_starts, error)
                .await);
        }
        match replacement {
            Some(event) => {
                let pending = if let Some(fault) = fault.filter(|fault| event == fault.event) {
                    Some(fault.pending())
                } else {
                    executor
                        .prepare_filtered_signal_delivery(event, pending.domain)
                        .map_err(|errno| Error::Reverie(errno.into()))?
                };
                if pending.is_some_and(|pending| {
                    executor.signal_disposition(pending.event.signal())
                        == crate::executor::SignalDisposition::Ignore
                }) {
                    Ok(CallbackOutcome::Completed(None))
                } else {
                    Ok(CallbackOutcome::Completed(pending))
                }
            }
            None => Ok(CallbackOutcome::Completed(None)),
        }
    }

    // TODO-HUMAN-REVIEW(PR-192): Review recursive KVM process Tool runtime.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn run_static_elf_process_with_tool<T>(
        &mut self,
        executor: &mut ElfExecutor,
        pid: Pid,
        tid: Pid,
        tool: Arc<T>,
        mut thread_state: T::ThreadState,
        global_state: Arc<T::GlobalState>,
        config: &<T::GlobalState as GlobalTool>::Config,
        subscriptions: &Subscription,
        initial_post_exec: bool,
        child_exit: Option<crate::vm::OwnChildExitContext>,
    ) -> Result<(ExitStatus, Vec<u8>, Vec<u8>)>
    where
        T: Tool + 'static,
        T::ThreadState: 'static,
        T::GlobalState: 'static,
        <T::GlobalState as GlobalTool>::Config: 'static,
    {
        if let Some(failure) = &self.tool_failure {
            self.set_tool_failure(Some(failure.for_thread(tid)));
        }
        executor.observe_ignored_signals_with_tool();
        // The configuration bound admits observation; the mode installed for
        // the run, shared by every process through its signal registry,
        // decides it.
        if T::may_observe_signal_dequeues(config)
            && global_state.observe_signal_dequeues(executor.signal_control_mode())
        {
            executor.enable_signal_dequeues();
        }
        let tool_stack_top = self.tool_stack_top();
        let failure_subscription = self.failure_subscription(executor.is_traced_tree_root());
        // One failure wait for every Tool callback this thread runs. Building
        // one takes the GlobalTool's failure waiter (Detcore locks its
        // scheduler for it) and two subscriptions, once per guest syscall.
        // A kept one is polled again only after it woke (GatedFailure), so
        // the several polls of each syscall cost a waker registration each.
        // It stays Ready once it has fired, so every later callback still
        // sees the failure first. It is destroyed under a catch after the
        // execution completes.
        let mut callback_failure = crate::failure::GatedFailure::new(Box::pin(wait_for_failure(
            global_state.as_ref(),
            failure_subscription.clone(),
        )));
        // One failure wait for every RPC those callbacks send, likewise kept.
        // Not the callbacks' wait: an RPC watches the run-wide subscription
        // (StaticElfSyscallExecutor::failure_subscription), where a process
        // other than the traced tree's root drives on its process scope.
        let rpc_failure = crate::failure::KeptRpcFailure::new(Box::pin(wait_for_failure(
            global_state.as_ref(),
            self.tool_failure
                .as_ref()
                .map(|failure| failure.run.subscribe()),
        )));
        let mut _registration = None;
        let mut auxv = executor.auxv().to_vec();
        // Clones share the MAP_SHARED guest mapping; a mutable handle lets the
        // loop write syscall results back into the guest's frame.
        let mut memory = self.memory.clone();
        let stack_checked_out = Arc::new(AtomicBool::new(false));
        // The slots of this thread's ordinary syscall callbacks, kept between
        // callbacks (see CallbackContext for why nothing can leak through).
        let mut callback_context = CallbackContext::default();
        // Where each syscall callback's completed boundary is captured, in
        // place, and lent to the callback (see CompletedBoundarySlot).
        let mut boundary_slot = CompletedBoundarySlot::new();
        // Where each syscall exit's first copy is read, in place; every exit
        // overwrites it before anything reads it.
        let mut exit_read = SyscallExitRead::empty();

        let handler_signal = Arc::new(Mutex::new(None));
        let pending_child_starts = Arc::new(Mutex::new(Vec::new()));
        // Keep a syscall or direct action's exact batch outside the execution
        // future. A failed boundary, early return or unwind can bypass the
        // normal start and leave gates here for the final error path.
        let mut active_starts = None;
        let mut _process_completed = false;
        let execution = async {
            // Host cleanup capability must be genuinely ready before the first
            // guest hook. Resource setup failure is a run failure, not a late
            // guest-exit fallback to ordinary socket close.
            executor.ready_terminal_cleanup().await?;
            // Each actual Tool consumer admits its own subscription before
            // any user instruction. New fork/thread vCPUs start unarmed; the
            // tool-less Host worker loop never inherits trapping without a hook.
            // A Tool that subscribes to CPUID answers every guest CPUID; for
            // one that does not, the vCPU's table holds the host's own rows
            // (`vm::vcpu_cpuid`), so its guest reads what it reads natively.
            self.set_rdtsc_interception(subscriptions.has_rdtsc())?;
            self.set_cpuid_interception(subscriptions.has_cpuid())?;
            self.vcpu.track_clock()?;
            _registration = Some(self.register_guest_thread()?);
            let registers = kvm_registers(self.vcpu.get_regs()?, 0);
            self.check_entry_owner()?;
            expose_tool_scratch(&memory, tool_stack_top)?;
            let callback_scope = self.begin_entry_callback()?;
            let callback_watch = self.entry_driver_watch();
            let exec_cancellation = self.exec_cancellation();
            let callback_memory = self.memory.clone();
            executor.bind_address_space(&callback_memory);
            let start_outcome = {
                let memory = callback_memory;
                let mut guest_executor = StaticElfSyscallExecutor {
                    backend: self,
                    executor,
                    memory: memory.clone(),
                    process_context: ProcessExecutionContext::Lifecycle,
                    callback_site: None,
                    original_syscall: None,
                    signal_guard: Arc::new(Mutex::new(SignalGuard::Ordinary)),
                    last_result: None,
                    polled_read_attempt: None,
                    process_completed: &mut _process_completed,
                };
                let mut guest = KvmGuest::<T>::new_with_watch(
                    pid,
                    tid,
                    tool.clone(),
                    memory.clone(),
                    &auxv,
                    &registers,
                    &mut thread_state,
                    &mut guest_executor,
                    global_state.as_ref(),
                    Some(global_state.clone()),
                    config,
                    subscriptions,
                    handler_signal.clone(),
                    pending_child_starts.clone(),
                    tool_stack_top,
                    stack_checked_out.clone(),
                    Some(&callback_watch),
                );
                drive_entry_handler_completion_from(
                    || tool.handle_thread_start(&mut guest),
                    handler_signal,
                    pending_child_starts.clone(),
                    wait_for_failure(global_state.as_ref(), failure_subscription.clone()),
                    &callback_watch,
                    exec_cancellation.as_ref(),
                )
                .await
            };
            drop(callback_scope);
            self.restore_entry_origin();
            executor.bind_address_space(&self.memory);

            let start_outcome = self
                .finish_entry_handler_completion(
                    start_outcome,
                    hide_tool_scratch(&memory, tool_stack_top),
                    Error::Reverie,
                    &callback_watch,
                )
                .await?;
            match start_outcome {
                HandlerOutcome::GroupExit(status) => {
                    self.prepare_wait_group_exit(executor, status, &pending_child_starts)
                        .await?;
                    return self.wait_group_exit_status(executor, status);
                }
                HandlerOutcome::ThreadCancelled => {
                    self.start_pending_tool_children(executor, &pending_child_starts)
                        .await?;
                    return Ok(self.cancelled_tool_thread_status(executor));
                }
                HandlerOutcome::ThreadRetired => {
                    self.start_pending_tool_children(executor, &pending_child_starts)
                        .await?;
                    return self.retired_tool_thread_status(executor);
                }
                HandlerOutcome::Returned(result) => result.map_err(Error::Reverie)?,
                HandlerOutcome::RunFailed => return Err(Error::RunAborted),
                HandlerOutcome::ParkedFatal(_)
                | HandlerOutcome::ParkedCancelled(_)
                | HandlerOutcome::ParkedRetired(_) => {
                    return Err(Error::UnexpectedVcpuExit(
                        "parked outcome outside its original syscall callback".to_owned(),
                    ));
                }
                HandlerOutcome::RuntimeError(error) => return Err(error),
                HandlerOutcome::TailInjected { .. } => {}
            }
            if self.guest_thread_is_cancelled() {
                // The parent releases the start gate after it has begun scheduler
                // registration. handle_thread_start completes the child-side
                // ordering. Preserve handle_thread_start -> on_exit ordering,
                // but do not execute post-exec hooks or a guest instruction after
                // cancellation. Clear CHILD_CLEARTID immediately before the Tool
                // exit callback; the worker wrapper then observes that the address
                // has already been consumed.
                return Ok(self.cancelled_tool_thread_status(executor));
            }
            auxv = executor.auxv().to_vec();
            if let Some(exit) = executor.take_exit() {
                if exit.group {
                    self.request_guest_thread_group_exit(exit.status);
                }
                return Ok(exit.into());
            }

            if initial_post_exec {
                // The root ELF image is already installed when this backend begins.
                // Present the same initial exec syscall and successful-exec lifecycle
                // boundaries as ptrace without loading the installed image twice.
                if subscriptions
                    .iter_syscalls()
                    .any(|number| number == reverie::syscalls::Sysno::execve)
                {
                    let initial_outcome = run_initial_exec_handler(
                        self,
                        &tool,
                        pid,
                        &memory,
                        &auxv,
                        &mut thread_state,
                        executor,
                        &global_state,
                        config,
                        subscriptions,
                        &stack_checked_out,
                    )
                    .await?;
                    if let CallbackOutcome::GroupExit(status) = initial_outcome {
                        return self.wait_group_exit_status(executor, status);
                    }
                    if matches!(initial_outcome, CallbackOutcome::ThreadCancelled) {
                        return Ok(self.cancelled_tool_thread_status(executor));
                    }
                    if matches!(initial_outcome, CallbackOutcome::ThreadRetired) {
                        return self.retired_tool_thread_status(executor);
                    }
                    auxv = executor.auxv().to_vec();
                    if let Some(exit) = executor.take_exit() {
                        if exit.group {
                            self.request_guest_thread_group_exit(exit.status);
                        }
                        return Ok(exit.into());
                    }
                }
                let post_exec_outcome = run_post_exec_handler(
                    self,
                    &tool,
                    pid,
                    &memory,
                    &mut auxv,
                    &mut thread_state,
                    executor,
                    global_state.clone(),
                    config,
                    subscriptions,
                    &stack_checked_out,
                )
                .await;
                let post_exec_error = match post_exec_outcome {
                    Ok(CallbackOutcome::GroupExit(status)) => {
                        return self.wait_group_exit_status(executor, status);
                    }
                    Ok(CallbackOutcome::ThreadCancelled) => {
                        return Ok(self.cancelled_tool_thread_status(executor));
                    }
                    Ok(CallbackOutcome::ThreadRetired) => {
                        return self.retired_tool_thread_status(executor);
                    }
                    Ok(CallbackOutcome::Completed(())) => None,
                    Err(error) => Some(error),
                };
                if let Some(error) = post_exec_error {
                    return Err(error);
                }
            }

            // CLONE_THREAD has a complete user continuation before its first
            // KVM_RUN. Admission comes first; then deliver an already queued event
            // without executing a synthetic guest syscall or the child's first
            // instruction. Root/exec lifecycle contexts keep their existing limit.
            if pid != tid && executor.has_eligible_pending_signal() {
                let entry_registers = self.vcpu.get_regs()?;
                executor.set_current_user_stack_pointer(entry_registers.rsp);
                let pending = self
                    .filter_one_pending_signal_with_tool(
                        executor,
                        pid,
                        tid,
                        &tool,
                        &memory,
                        &auxv,
                        entry_registers,
                        u64::MAX,
                        self.syscall_frame_address,
                        &mut thread_state,
                        &global_state,
                        config,
                        subscriptions,
                        &stack_checked_out,
                        true,
                        SignalBoundaryResume::Fresh,
                    )
                    .await?;
                let pending = match pending {
                    CallbackOutcome::Completed(pending) => pending,
                    CallbackOutcome::GroupExit(status) => {
                        return self.wait_group_exit_status(executor, status);
                    }
                    CallbackOutcome::ThreadCancelled => {
                        return Ok(self.cancelled_tool_thread_status(executor));
                    }
                    CallbackOutcome::ThreadRetired => {
                        return self.retired_tool_thread_status(executor);
                    }
                };
                // A segment base the hook set reaches the vCPU before the
                // next selection's hook, as at every other delivery point:
                // the backend stages one base at a time, and that hook reads
                // the vCPU's registers.
                if let Some((segment, address)) = self.take_pending_segment() {
                    set_user_segment_base(&self.vcpu, segment, address)?;
                }
                let delivered = if !executor.has_pending_exit()
                    && let Some(pending) = pending
                {
                    self.deliver_selected_signal_before_thread_entry(
                        executor,
                        entry_registers,
                        pending,
                    )?
                } else {
                    None
                };
                let mut exit = executor.take_exit();
                let outcome = if let Some(exit) = exit {
                    exit.signal_boundary_outcome()
                } else if delivered.is_some() {
                    reverie::SignalBoundaryOutcome::Caught
                } else {
                    reverie::SignalBoundaryOutcome::NoHandler
                };
                self.finish_signal_boundary(executor, global_state.as_ref(), outcome)
                    .await?;
                // Every other eligible signal, each frame on top of the last,
                // before the thread's first instruction.
                if exit.is_none()
                    && let Some(handler) = delivered
                {
                    match self
                        .deliver_stacked_signals_with_tool(
                            executor,
                            pid,
                            tid,
                            &tool,
                            &memory,
                            &auxv,
                            &mut thread_state,
                            &global_state,
                            config,
                            subscriptions,
                            &stack_checked_out,
                            handler,
                            StackedFrames::UserBoundary,
                        )
                        .await?
                    {
                        StackedSignals::Settled => {}
                        StackedSignals::Exited(stacked) => exit = Some(stacked),
                        StackedSignals::Finished(exit) => return Ok(exit),
                    }
                }
                if let Some(exit) = exit {
                    if exit.group {
                        self.request_guest_thread_group_exit(exit.status);
                    }
                    return Ok(exit.into());
                }
            }

            if let Some((segment, address)) = self.take_pending_segment() {
                set_user_segment_base(&self.vcpu, segment, address)?;
            }
            if let Some(exit) = executor.take_exit() {
                if exit.group {
                    self.request_guest_thread_group_exit(exit.status);
                }
                return Ok(exit.into());
            }

            // Read once so the per-syscall classifier can borrow it while `self` is
            // borrowed elsewhere in the loop body.
            let thread_ownership = self.thread_ownership;
            let subscribed_syscalls = SubscribedSyscalls::new(subscriptions);
            // Only a closed gate or a cancellation makes vcpu.run() return
            // None, and only then does this loop need a wake. Subscribing to
            // the gate marks its change future taken, so its next change (this
            // vCPU's own exit) would allocate a fresh channel. So an entry
            // subscribes only after an attempt found admission closed, and then
            // takes both subscriptions before the same checks, until an entry
            // succeeds: a change after those checks still wakes it.
            let mut subscribe_entry_wait = false;
            // A timer boundary's signal selection waits for a boundary where
            // KVM has no exception left to inject (see the loop below).
            let mut signal_deferred = false;
            loop {
                self.check_entry_owner()?;
                #[cfg(test)]
                entry_wait_observation::observe(
                    entry_wait_observation::Site::ToolMain,
                    entry_wait_observation::Boundary::BeforeSubscription,
                );
                let entry_wait = subscribe_entry_wait
                    .then(|| (memory.entry_gate().subscribe(), self.entry_cancellation()));
                #[cfg(test)]
                entry_wait_observation::observe(
                    entry_wait_observation::Site::ToolMain,
                    entry_wait_observation::Boundary::AfterSubscription,
                );
                memory
                    .entry_gate()
                    .admit_operation()
                    .map_err(|failure| failure.error())?;
                if Pin::new(&mut callback_failure).now_or_never().is_some() {
                    return Err(Error::RunAborted);
                }
                if let Some(status) = self.guest_thread_group_exit_status() {
                    return Ok(ProcessExit {
                        status,
                        group: true,
                    }
                    .into());
                }
                if self.guest_thread_is_cancelled() {
                    return Ok(self.cancelled_tool_thread_status(executor));
                }
                // A timer request that the last exit made due is delivered
                // before the guest runs on, if the vCPU stopped in user mode
                // (see `timer_instruction_boundary`), and then one pending
                // signal (see `deliver_signal_at_timer_boundary`).
                if let Some(boundary) = self.timer_instruction_boundary()? {
                    match self
                        .run_tool_instruction_callback(
                            executor,
                            pid,
                            tid,
                            &tool,
                            &memory,
                            &auxv,
                            &mut thread_state,
                            &global_state,
                            config,
                            subscriptions,
                            &stack_checked_out,
                            boundary,
                        )
                        .await?
                    {
                        InstructionCallback::Resumed => {}
                        InstructionCallback::Finished(exit) => return Ok(exit),
                    }
                    match self
                        .deliver_signal_at_timer_boundary(
                            executor,
                            pid,
                            tid,
                            &tool,
                            &memory,
                            &auxv,
                            &mut thread_state,
                            &global_state,
                            config,
                            subscriptions,
                            &stack_checked_out,
                        )
                        .await?
                    {
                        // This boundary's own selection supersedes an earlier
                        // deferred one, which must not select again at the
                        // next loop top.
                        UserBoundarySignal::Settled => signal_deferred = false,
                        UserBoundarySignal::Deferred => signal_deferred = true,
                        UserBoundarySignal::Finished(exit) => return Ok(exit),
                    }
                    continue;
                }
                // A selection that a timer boundary deferred, because KVM had an
                // exception to inject there, is tried again before each entry:
                // it settles at the first user boundary with none, the one that
                // exception's own boundary leaves. Until then the entry goes
                // ahead, so that KVM can inject it.
                if signal_deferred {
                    match self
                        .deliver_signal_at_timer_boundary(
                            executor,
                            pid,
                            tid,
                            &tool,
                            &memory,
                            &auxv,
                            &mut thread_state,
                            &global_state,
                            config,
                            subscriptions,
                            &stack_checked_out,
                        )
                        .await?
                    {
                        UserBoundarySignal::Settled => {
                            signal_deferred = false;
                            continue;
                        }
                        UserBoundarySignal::Deferred => {}
                        UserBoundarySignal::Finished(exit) => return Ok(exit),
                    }
                }
                // A precise request within its stepping window steps the
                // guest to its target (see `prepare_timer_steps`).
                self.prepare_timer_steps()?;
                let vcpu_exit = match self.vcpu.run() {
                    Ok(Some(exit)) => {
                        subscribe_entry_wait = false;
                        exit
                    }
                    Ok(None) => {
                        let Some((changed, cancelled)) = entry_wait else {
                            subscribe_entry_wait = true;
                            continue;
                        };
                        let _ = futures::future::select(
                            futures::future::select(changed, cancelled),
                            Pin::new(&mut callback_failure),
                        )
                        .await;
                        continue;
                    }
                    // An interrupted entry, by a timer kick or another signal:
                    // the next iteration delivers a request that the clock
                    // read at this exit made due.
                    Err(Error::Kvm(error)) if error.errno() == libc::EINTR => {
                        self.note_interrupted_entry()?;
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                Self::record_exit(self.exit_collector.as_deref(), &vcpu_exit);
                let (frame_address, return_slot) = match vcpu_exit {
                    VcpuExit::Hypercall(exit) => {
                        if exit.nr != VMCALL_SYSCALL_TRANSPORT {
                            return Err(Error::UnexpectedHypercall(exit.nr));
                        }
                        (exit.args[0], std::ptr::from_mut(exit.ret) as usize)
                    }
                    // A single step, or a breakpoint the steps ran to: the next
                    // iteration delivers a request the step made due.
                    VcpuExit::Debug(debug) => {
                        self.finish_timer_step(debug)?;
                        continue;
                    }
                    VcpuExit::Hlt => {
                        self.scrub_stepped_exception_frame()?;
                        if let Some(boundary) = self.tool_instruction_exception()? {
                            match self
                                .run_tool_instruction_callback(
                                    executor,
                                    pid,
                                    tid,
                                    &tool,
                                    &memory,
                                    &auxv,
                                    &mut thread_state,
                                    &global_state,
                                    config,
                                    subscriptions,
                                    &stack_checked_out,
                                    boundary,
                                )
                                .await?
                            {
                                InstructionCallback::Resumed => continue,
                                InstructionCallback::Finished(exit) => return Ok(exit),
                            }
                        }
                        if self.try_resume_vmware_backdoor_probe()? {
                            continue;
                        }
                        let Some(fault) = self.capture_user_trap(executor)? else {
                            return Err(self.static_elf_halt_error()?);
                        };
                        if self.try_resume_stack_growth(executor, &fault)? {
                            continue;
                        }
                        fault.prepare_delivery(executor);
                        executor.set_current_user_stack_pointer(fault.registers.rsp);
                        let pending = self
                            .filter_next_pending_signal_with_tool(
                                executor,
                                pid,
                                tid,
                                &tool,
                                &memory,
                                &auxv,
                                fault.registers,
                                u64::MAX,
                                self.syscall_frame_address,
                                &mut thread_state,
                                &global_state,
                                config,
                                subscriptions,
                                &stack_checked_out,
                                Some(&fault),
                                false,
                                false,
                            )
                            .await?;
                        let pending = match pending {
                            CallbackOutcome::Completed(pending) => pending,
                            CallbackOutcome::GroupExit(status) => {
                                return self.wait_group_exit_status(executor, status);
                            }
                            CallbackOutcome::ThreadCancelled => {
                                return Ok(self.cancelled_tool_thread_status(executor));
                            }
                            CallbackOutcome::ThreadRetired => {
                                return self.retired_tool_thread_status(executor);
                            }
                        };
                        if let Some((segment, address)) = self.take_pending_segment() {
                            set_user_segment_base(&self.vcpu, segment, address)?;
                        }
                        if pending.is_some() && !executor.has_pending_exit() {
                            self.authorize_fault_boundary(executor, global_state.as_ref())?;
                        }
                        // Where the guest resumes once this fault's signal is
                        // settled: its handler, or, when the hook suppressed
                        // it, the faulting instruction.
                        let mut resume = None;
                        let mut delivered = false;
                        if !executor.has_pending_exit() {
                            if let Some(pending) = pending {
                                resume = self.deliver_user_trap(executor, &fault, pending)?;
                                delivered = resume.is_some();
                            } else {
                                fault.resume_user(self, fault.registers)?;
                                resume = Some(fault.registers);
                            }
                        }
                        let mut fault_exit = executor.take_exit();
                        let outcome = if let Some(exit) = fault_exit {
                            exit.signal_boundary_outcome()
                        } else if delivered {
                            reverie::SignalBoundaryOutcome::Caught
                        } else {
                            reverie::SignalBoundaryOutcome::NoHandler
                        };
                        // Settles a permit granted for this fault; a permitless
                        // fault has nothing to settle and returns immediately.
                        self.finish_signal_boundary(executor, global_state.as_ref(), outcome)
                            .await?;
                        fault_exit = fault_exit.or_else(|| executor.take_exit());
                        // Then every other eligible signal, at the user
                        // boundary where the vCPU now stands, as Linux's
                        // get_signal selects them after the fault's own
                        // signal, also when a tracer suppressed it.
                        if fault_exit.is_none()
                            && let Some(resume) = resume
                        {
                            match self
                                .deliver_stacked_signals_with_tool(
                                    executor,
                                    pid,
                                    tid,
                                    &tool,
                                    &memory,
                                    &auxv,
                                    &mut thread_state,
                                    &global_state,
                                    config,
                                    subscriptions,
                                    &stack_checked_out,
                                    resume,
                                    StackedFrames::UserBoundary,
                                )
                                .await?
                            {
                                StackedSignals::Settled => {}
                                StackedSignals::Exited(stacked) => fault_exit = Some(stacked),
                                StackedSignals::Finished(exit) => return Ok(exit),
                            }
                        }
                        if let Some(exit) = fault_exit {
                            self.discard_process_clear_tid_at_signal_return(executor);
                            if exit.group {
                                self.request_guest_thread_group_exit(exit.status);
                            }
                            return Ok(exit.into());
                        }
                        continue;
                    }
                    exit => return Err(Error::UnexpectedVcpuExit(format!("{exit:?}"))),
                };
                // A CLONE_THREAD worker runs on its own vCPU with a per-thread
                // syscall area, so the transported frame is `self.syscall_frame_address`
                // (equal to the root constant for the process leader, distinct for
                // each worker), not the fixed root `SYSCALL_FRAME_ADDRESS`.
                if frame_address != self.syscall_frame_address {
                    return Err(Error::UnexpectedVcpuExit(format!(
                        "syscall frame is at unexpected address {frame_address:#x}"
                    )));
                }
                // Read into place: one copy from KVM's synced registers
                // rather than a second one out of a returned `Result`.
                let mut registers = kvm_regs::default();
                self.vcpu.get_regs_into(&mut registers)?;
                // The same copy also reads what a Tool callback's completed
                // boundary would copy again; the first callback below reuses
                // it when the gate allows (see `SyscallExitRead`).
                let request =
                    self.read_syscall_exit_into(&memory, frame_address, &mut exit_read)?;
                // What a Tool callback at this syscall is shown; see
                // `kvm_syscall_registers`.
                let callback_registers =
                    kvm_syscall_registers(registers, request.number(), exit_read.user_entry());
                // Whether the exit read is still unused: only the first
                // callback attempt below may lend it.
                let mut exit_read_unused = true;
                // The KVM_RUN hypercall return slot is one-shot storage. Publish
                // its unused value exactly once while this decoded exit is live;
                // process actions may re-enter the vCPU before the Tool callback
                // returns, after which this pointer must never be reused.
                unsafe {
                    (return_slot as *mut u64).write(0);
                }
                // The trampoline does not move RSP, and the return registers
                // keep it when no stack pointer is supplied, so the guest's
                // user stack pointer is the exit's RSP. Rebuilding the whole
                // return register file here only to read that field cost a
                // second admitted copy of the frame read_from just copied.
                executor.set_current_user_stack_pointer(registers.rsp);
                self.grow_user_stack_for_call(executor, registers.rsp)?;
                if request.number() == libc::SYS_rt_sigreturn as u64 {
                    // `rt_sigreturn` is backend-owned: its apparent syscall result
                    // is the register file restored from the guest frame, not an
                    // ordinary scalar return value that a Tool can replace.
                    let mut signal_exit = None;
                    let mut signal_delivered = None;
                    if let Some(restored) = self.restore_rt_sigreturn(executor, frame_address)? {
                        executor.set_current_user_stack_pointer(restored.rsp);
                        // A timer request this exit found due is delivered
                        // here, with the user registers the call restores, as
                        // at any other syscall's return.
                        if let Some(boundary) = self.syscall_return_timer_boundary(restored)? {
                            match self
                                .run_tool_instruction_callback(
                                    executor,
                                    pid,
                                    tid,
                                    &tool,
                                    &memory,
                                    &auxv,
                                    &mut thread_state,
                                    &global_state,
                                    config,
                                    subscriptions,
                                    &stack_checked_out,
                                    boundary,
                                )
                                .await?
                            {
                                InstructionCallback::Resumed => {}
                                InstructionCallback::Finished(exit) => return Ok(exit),
                            }
                        }
                        let pending = self
                            .filter_one_pending_signal_with_tool(
                                executor,
                                pid,
                                tid,
                                &tool,
                                &memory,
                                &auxv,
                                restored,
                                request.number(),
                                frame_address,
                                &mut thread_state,
                                &global_state,
                                config,
                                subscriptions,
                                &stack_checked_out,
                                false,
                                SignalBoundaryResume::Fresh,
                            )
                            .await?;
                        let pending = match pending {
                            CallbackOutcome::Completed(pending) => pending,
                            CallbackOutcome::GroupExit(status) => {
                                return self.wait_group_exit_status(executor, status);
                            }
                            CallbackOutcome::ThreadCancelled => {
                                return Ok(self.cancelled_tool_thread_status(executor));
                            }
                            CallbackOutcome::ThreadRetired => {
                                return self.retired_tool_thread_status(executor);
                            }
                        };
                        if let Some((segment, address)) = self.take_pending_segment() {
                            set_user_segment_base(&self.vcpu, segment, address)?;
                        }
                        signal_exit = executor.take_exit();
                        let delivered = if signal_exit.is_none()
                            && let Some(pending) = pending
                        {
                            self.deliver_selected_signal_from_registers(
                                executor,
                                frame_address,
                                restored,
                                pending,
                            )?
                        } else {
                            None
                        };
                        signal_exit = signal_exit.or_else(|| executor.take_exit());
                        signal_delivered = delivered;
                        if delivered.is_none() && signal_exit.is_none() {
                            stage_process_signal_return(
                                &mut memory,
                                &self.vcpu,
                                frame_address,
                                restored,
                            )?;
                        }
                    }
                    signal_exit = signal_exit.or_else(|| executor.take_exit());
                    let outcome = if let Some(exit) = signal_exit {
                        exit.signal_boundary_outcome()
                    } else if signal_delivered.is_some() {
                        reverie::SignalBoundaryOutcome::Caught
                    } else {
                        reverie::SignalBoundaryOutcome::NoHandler
                    };
                    self.finish_signal_boundary(executor, global_state.as_ref(), outcome)
                        .await?;
                    signal_exit = signal_exit.or_else(|| executor.take_exit());
                    // Every other eligible signal under the mask the first
                    // frame left, each frame on top of the last.
                    if signal_exit.is_none()
                        && let Some(handler) = signal_delivered
                    {
                        match self
                            .deliver_stacked_signals_with_tool(
                                executor,
                                pid,
                                tid,
                                &tool,
                                &memory,
                                &auxv,
                                &mut thread_state,
                                &global_state,
                                config,
                                subscriptions,
                                &stack_checked_out,
                                handler,
                                StackedFrames::SyscallReturn {
                                    frame_address,
                                    syscall_number: request.number(),
                                },
                            )
                            .await?
                        {
                            StackedSignals::Settled => {}
                            StackedSignals::Exited(stacked) => signal_exit = Some(stacked),
                            StackedSignals::Finished(exit) => return Ok(exit),
                        }
                    }
                    if let Some(exit) = signal_exit {
                        self.discard_process_clear_tid_at_signal_return(executor);
                        if exit.group {
                            self.request_guest_thread_group_exit(exit.status);
                        }
                        return Ok(exit.into());
                    }
                    continue;
                }
                let (pending, answered) = match request.decode() {
                    DecodedSyscall::Known(syscall) => (PendingCall::Known(syscall), None),
                    DecodedSyscall::Unknown(raw) => {
                        match unknown_syscall_disposition(subscriptions.unknown_syscall_policy()) {
                            UnknownSyscallDisposition::Answer(result) => {
                                (PendingCall::Unknown(raw), Some(result))
                            }
                            UnknownSyscallDisposition::Execute => (PendingCall::Unknown(raw), None),
                            UnknownSyscallDisposition::AskTool => (PendingCall::Unknown(raw), None),
                        }
                    }
                };
                // TODO-HUMAN-REVIEW(PR-156): Review root process-syscall Tool dispatch.
                // CLONE_THREAD is deliberately NOT backend-owned: the parent's
                // clone is delivered to the Tool (Detcore) so the worker inherits
                // process-shared Tool state (fd table, memory identity) and joins
                // Detcore's scheduler. `run_process_action_with_tool` then spawns
                // the worker on the Tool loop, which issues the matching
                // `handle_thread_start` the parent's clone handler waits for.
                let backend_owned = is_backend_owned_syscall(request.number(), thread_ownership)
                    && !executor.is_tool_visible_read(&request);
                // An unknown number is never backend-owned (the owned set is
                // futex/read/readv/ppoll); unanswered, it reaches the Tool
                // only under AskTool, and the executor under Execute.
                let subscribed = !backend_owned
                    && match pending {
                        PendingCall::Known(syscall) => {
                            subscribed_syscalls.contains(syscall.number())
                        }
                        PendingCall::Unknown(_) => {
                            answered.is_none()
                                && matches!(
                                    unknown_syscall_disposition(
                                        subscriptions.unknown_syscall_policy()
                                    ),
                                    UnknownSyscallDisposition::AskTool
                                )
                        }
                    };
                let (
                    mut result,
                    handler_replaced_image,
                    _handler_process_completed,
                    restart_requested,
                ) = if let Some(result) = answered {
                    // Answered by the backend without executing the call or
                    // running a callback, in the shape of an emulated return.
                    (result, false, false, None)
                } else if subscribed {
                    let mut handler_process_completed = false;
                    // With no eligible virtual signal, a restart class that
                    // re-runs the same syscall immediately re-enters the
                    // callback. With one, or for ERESTART_RESTARTBLOCK, leave
                    // the loop so the structured signal hook, the disposition,
                    // SA_RESTART and the class decide whether the saved context
                    // reports EINTR or rewinds the syscall (`RestartClass`).
                    // The private errno itself never reaches userspace.
                    loop {
                        // The syscall event cancels an outstanding timer
                        // request before its callback, which may request
                        // another. A callback run again after a restart class
                        // is the syscall's event again.
                        self.vcpu.cancel_timer();
                        let (handler_signal, starts) = callback_context.begin();
                        let pending_child_starts = active_starts.insert(starts);
                        self.check_entry_owner()?;
                        expose_tool_scratch(&memory, tool_stack_top)?;
                        let boundary = {
                            let stop = Pin::new(&mut callback_failure);
                            let stop: Pin<&mut (dyn Future<Output = ()> + Send)> = stop;
                            // Only the first attempt may reuse the exit's copy:
                            // a restarted callback follows a Tool callback,
                            // which may have written guest memory.
                            let exit_read = std::mem::replace(&mut exit_read_unused, false)
                                .then_some(&exit_read);
                            CompletedSyscallBoundary::capture_admitted_reusing(
                                self,
                                frame_address,
                                stop,
                                exit_read.map(|exit_read| (exit_read, &memory)),
                                &mut boundary_slot,
                            )
                            .await?
                        };
                        let Some(boundary) = boundary else {
                            hide_tool_scratch(&memory, tool_stack_top)?;
                            return Ok(self.cancelled_tool_thread_status(executor));
                        };
                        let callback_scope = self.begin_entry_callback()?;
                        let callback_watch = self.entry_driver_watch();
                        let exec_cancellation = self.exec_cancellation();
                        let callback_memory = self.memory.clone();
                        executor.bind_address_space(&callback_memory);
                        let outcome = {
                            let memory = callback_memory;
                            let mut guest_executor = StaticElfSyscallExecutor {
                                backend: self,
                                executor,
                                memory: memory.clone(),
                                process_context: ProcessExecutionContext::SyscallBoundary(boundary),
                                callback_site: None,
                                original_syscall: Some(request),
                                signal_guard: Arc::new(Mutex::new(SignalGuard::Ordinary)),
                                last_result: None,
                                polled_read_attempt: None,
                                process_completed: &mut handler_process_completed,
                            };
                            // The guest handle takes the callback view itself:
                            // nothing else in this block reads it, and it is
                            // released with the handle, still inside the block.
                            let mut guest = KvmGuest::<T>::new_with_watch(
                                pid,
                                tid,
                                tool.clone(),
                                memory,
                                &auxv,
                                &callback_registers,
                                &mut thread_state,
                                &mut guest_executor,
                                global_state.as_ref(),
                                Some(global_state.clone()),
                                config,
                                subscriptions,
                                handler_signal.clone(),
                                pending_child_starts.clone(),
                                tool_stack_top,
                                stack_checked_out.clone(),
                                Some(&callback_watch),
                            );
                            guest.set_rpc_failure(&rpc_failure);
                            drive_entry_handler_completion_from(
                                || async {
                                    match pending {
                                        PendingCall::Known(syscall) => {
                                            tool.handle_syscall_event(&mut guest, syscall).await
                                        }
                                        PendingCall::Unknown(raw) => {
                                            tool.handle_unknown_syscall(&mut guest, raw).await
                                        }
                                    }
                                },
                                handler_signal.clone(),
                                pending_child_starts.clone(),
                                Pin::new(&mut callback_failure),
                                &callback_watch,
                                exec_cancellation.as_ref(),
                            )
                            .await
                        };
                        // The driver and the guest handle, the slot's other
                        // holders, are gone: this was its last reference.
                        callback_context.keep_handler_signal(handler_signal);
                        drop(callback_scope);
                        self.restore_entry_origin();
                        executor.bind_address_space(&self.memory);

                        // `finish_entry_handler_completion`, with its usual
                        // result (no routing) returned without building and
                        // moving its future: the same steps in the same order.
                        let outcome = self.finish_handler_completion(
                            outcome,
                            hide_tool_scratch(&memory, tool_stack_top),
                            Error::Reverie,
                        )?;
                        let entry = callback_watch.check();
                        let outcome = if entry_handler_outcome_needs_routing(&outcome, &entry) {
                            self.route_finished_entry_handler(outcome, entry, Error::Reverie)
                                .await?
                        } else {
                            outcome
                        };
                        let classified = match outcome {
                            HandlerOutcome::Returned(result) => {
                                let classified = match classify_handler_result(result) {
                                    Ok(classified) => classified,
                                    Err(error) => {
                                        return Err(self
                                            .cleanup_unstarted_tool_children_after_error(
                                                executor,
                                                pending_child_starts,
                                                error,
                                            )
                                            .await);
                                    }
                                };
                                match classified {
                                    HandlerResult::Complete(raw) => {
                                        (raw, false, handler_process_completed, None)
                                    }
                                    HandlerResult::Restart(class)
                                        if !handler_process_completed
                                            && (executor.has_prepared_signal()
                                                || executor.has_eligible_pending_signal()) =>
                                    {
                                        // A prepared signal was already removed from
                                        // pending. Deliver its frame before another
                                        // callback invalidates the selection's nonce;
                                        // the class and the frame's SA_RESTART decide
                                        // whether the syscall runs again after the
                                        // handler.
                                        (-(libc::EINTR as i64), false, false, Some(class))
                                    }
                                    // A restart is only meaningful while the process
                                    // is still live to re-run the syscall.
                                    HandlerResult::Restart(class)
                                        if !handler_process_completed
                                            && class.reruns_same_syscall() =>
                                    {
                                        self.start_pending_tool_children(
                                            executor,
                                            pending_child_starts,
                                        )
                                        .await?;
                                        callback_context.keep_child_starts(
                                            active_starts
                                                .take()
                                                .expect("missing syscall child starts"),
                                        );
                                        continue;
                                    }
                                    // ERESTART_RESTARTBLOCK with no signal: the
                                    // return boundary resumes the guest at the
                                    // syscall instruction with restart_syscall in
                                    // rax, which the Tool then sees as its own
                                    // event, unless a signal selected there runs a
                                    // handler, which makes it EINTR.
                                    HandlerResult::Restart(class) if !handler_process_completed => {
                                        (-(libc::EINTR as i64), false, false, Some(class))
                                    }
                                    HandlerResult::Restart(class) => {
                                        (class.raw(), false, handler_process_completed, None)
                                    }
                                }
                            }
                            HandlerOutcome::TailInjected {
                                result,
                                image_replaced,
                                ..
                            } => (
                                result_to_raw(result),
                                image_replaced,
                                handler_process_completed,
                                None,
                            ),
                            HandlerOutcome::GroupExit(status) => {
                                self.prepare_wait_group_exit(
                                    executor,
                                    status,
                                    pending_child_starts,
                                )
                                .await?;
                                return self.wait_group_exit_status(executor, status);
                            }
                            HandlerOutcome::ThreadCancelled => {
                                self.start_pending_tool_children(executor, pending_child_starts)
                                    .await?;
                                return Ok(self.cancelled_tool_thread_status(executor));
                            }
                            HandlerOutcome::ThreadRetired => {
                                self.start_pending_tool_children(executor, pending_child_starts)
                                    .await?;
                                return self.retired_tool_thread_status(executor);
                            }
                            HandlerOutcome::RunFailed => {
                                return Err(self
                                    .cleanup_unstarted_tool_children_after_error(
                                        executor,
                                        pending_child_starts,
                                        Error::RunAborted,
                                    )
                                    .await);
                            }
                            HandlerOutcome::ParkedFatal(selection) => {
                                if !executor.prepared_signal_is_fatal(selection) {
                                    return Err(Error::UnexpectedVcpuExit(
                                        "fatal selection identity changed".to_owned(),
                                    ));
                                }
                                let pending = executor
                                    .take_prepared_signal()
                                    .map_err(|errno| Error::Reverie(errno.into()))?
                                    .expect("validated fatal selection");
                                self.deliver_selected_signal_from_registers(
                                    executor,
                                    frame_address,
                                    registers,
                                    pending,
                                )?;
                                let exit = executor.take_exit().ok_or_else(|| {
                                    Error::UnexpectedVcpuExit(
                                        "fatal parked selection did not terminate".to_owned(),
                                    )
                                })?;
                                self.finish_signal_boundary(
                                    executor,
                                    global_state.as_ref(),
                                    exit.signal_boundary_outcome(),
                                )
                                .await?;
                                executor.finish_parked_delivery();
                                if exit.group {
                                    self.request_guest_thread_group_exit(exit.status);
                                }
                                return Ok(exit.into());
                            }
                            HandlerOutcome::ParkedRetired(context) => {
                                executor.validate_signal_retirement(Some(context))?;
                                self.start_pending_tool_children(executor, pending_child_starts)
                                    .await?;
                                return self.retired_tool_thread_status(executor);
                            }
                            HandlerOutcome::ParkedCancelled(context) => {
                                if !executor.signal_failure_context_is_current(context) {
                                    return Err(Error::UnexpectedVcpuExit(
                                        "parked cancellation ledger identity changed".to_owned(),
                                    ));
                                }
                                return Err(executor.with_signal_effects(Error::RunAborted, None));
                            }
                            HandlerOutcome::RuntimeError(error) => {
                                let error = self
                                    .cleanup_unstarted_tool_children_after_error(
                                        executor,
                                        pending_child_starts,
                                        error,
                                    )
                                    .await;
                                return Err(error);
                            }
                        };
                        self.start_pending_tool_children(executor, pending_child_starts)
                            .await?;
                        callback_context.keep_child_starts(
                            active_starts.take().expect("missing syscall child starts"),
                        );
                        break classified;
                    }
                } else {
                    executor.reserve_signal_effects(64).map_err(|errno| {
                        executor.with_signal_effects(Error::Reverie(errno.into()), None)
                    })?;
                    let raw = match self.execute_guest_syscall(executor, &request, &memory) {
                        Ok(raw) => raw,
                        Err(Error::ChildWaitGroupExit { status }) => {
                            return self.wait_group_exit_status(executor, status);
                        }
                        Err(Error::TerminalReadCancelled) => {
                            return Ok(self.cancelled_tool_thread_status(executor));
                        }
                        Err(error) => return Err(executor.with_signal_effects(error, None)),
                    };
                    flush_pending_signal_effects_with_tool(
                        self,
                        executor,
                        pid,
                        tid,
                        &tool,
                        &memory,
                        &auxv,
                        callback_registers,
                        &mut thread_state,
                        &global_state,
                        config,
                        subscriptions,
                        &stack_checked_out,
                        Some(raw),
                    )
                    .await?;
                    (raw, false, false, None)
                };
                // The ring0 trampoline reads the result from the frame and then
                // SYSRETs, so the hypercall return slot is unused here.
                // Both are built where they are kept rather than moved out of
                // returned values and a tuple.
                #[cfg(test)]
                return_result_observation::begin(&memory, frame_address);
                let mut returned_registers = None;
                let mut restarted_registers = None;
                if handler_replaced_image {
                    // The handler's exec replaced the image this frame belongs
                    // to, so the call returns to nothing: nothing is read from
                    // the old frame, rewound in it or stored into it, and the
                    // call has no return registers.
                } else if let Some(class) = restart_requested {
                    // A rewind can fail between the read and the store, and
                    // then nothing may be stored: keep the two copies.
                    // `restarted_registers` holds the no-handler restart; a
                    // caught signal uses it only for a class that restarts
                    // after a handler, whose number is the interrupted
                    // syscall's (`RestartClass::restarts_after_handler`).
                    let returned = process_syscall_return_registers(
                        &memory,
                        registers,
                        frame_address,
                        result,
                        None,
                    )?;
                    restarted_registers = Some(restart_syscall_registers(
                        returned,
                        class.number_without_handler(request.number()),
                    )?);
                    SyscallRequest::write_result(&mut memory, frame_address, result)?;
                    returned_registers = Some(returned);
                } else {
                    // Nothing runs between reading the return words and
                    // storing the result, so one admission covers both.
                    let mut returned = registers;
                    process_syscall_return_registers_storing_result(
                        &memory,
                        &mut returned,
                        frame_address,
                        result,
                        None,
                    )?;
                    returned_registers = Some(returned);
                }
                #[cfg(test)]
                return_result_observation::end(
                    &memory,
                    frame_address,
                    handler_replaced_image,
                    result,
                );
                let pending_segment = self.take_pending_segment();
                let mut pending_exit = executor.take_exit();
                let pending_process = executor.take_process_action();
                // A callback that simply returns can't lose a taken call
                // either: the guest would resume in an image that should
                // have been replaced.
                if let Some(error) = taken_call_refusal(executor, pending_process.is_some()) {
                    return Err(error);
                }

                if let Some((segment, address)) = pending_segment {
                    set_user_segment_base(&self.vcpu, segment, address)?;
                }
                let mut replaced_image = handler_replaced_image;
                if let Some(action) = pending_process {
                    let continuation = {
                        let mut stop = pin!(wait_for_failure(
                            global_state.as_ref(),
                            failure_subscription.clone(),
                        ));
                        CompletedSyscallBoundary::capture_for_action_admitted(
                            self,
                            frame_address,
                            None,
                            &action,
                            stop.as_mut(),
                        )
                        .await?
                    };
                    let Some(continuation) = continuation else {
                        executor.record_staged_cancelled();
                        return Ok(self.cancelled_tool_thread_status(executor));
                    };
                    let pending_child_starts =
                        active_starts.insert(Arc::new(Mutex::new(Vec::new())));
                    let context: ToolContext<'_, T> = ToolContext {
                        pid,
                        tid,
                        process_state: tool.clone(),
                        thread_state: &thread_state,
                        global_state: Some(global_state.clone()),
                        config,
                        subscriptions: subscriptions.clone(),
                        pending_child_starts: pending_child_starts.clone(),
                    };
                    let outcome = self
                        .run_process_action_with_tool_at_boundary(
                            executor,
                            action,
                            context,
                            continuation,
                        )
                        .await;
                    let outcome = outcome?;
                    if outcome.cancelled {
                        executor.record_staged_cancelled();
                        return Ok(self.cancelled_tool_thread_status(executor));
                    }
                    if !replaced_image && !outcome.image_replaced {
                        result = outcome.syscall_result;
                        let returned = process_syscall_return_registers(
                            &memory,
                            registers,
                            frame_address,
                            result,
                            None,
                        )?;
                        restarted_registers = restart_requested
                            .map(|class| {
                                restart_syscall_registers(
                                    returned,
                                    class.number_without_handler(request.number()),
                                )
                            })
                            .transpose()?;
                        returned_registers = Some(returned);
                    }
                    replaced_image |= outcome.image_replaced;
                    self.start_pending_tool_children(executor, pending_child_starts)
                        .await?;
                    active_starts = None;
                }
                if replaced_image {
                    self.finish_signal_boundary(
                        executor,
                        global_state.as_ref(),
                        reverie::SignalBoundaryOutcome::ImageReplaced,
                    )
                    .await?;
                }
                if replaced_image {
                    auxv = executor.auxv().to_vec();
                    let post_exec_outcome = run_post_exec_handler(
                        self,
                        &tool,
                        pid,
                        &memory,
                        &mut auxv,
                        &mut thread_state,
                        executor,
                        global_state.clone(),
                        config,
                        subscriptions,
                        &stack_checked_out,
                    )
                    .await;
                    let post_exec_error = match post_exec_outcome {
                        Ok(CallbackOutcome::GroupExit(status)) => {
                            return self.wait_group_exit_status(executor, status);
                        }
                        Ok(CallbackOutcome::ThreadCancelled) => {
                            return Ok(self.cancelled_tool_thread_status(executor));
                        }
                        Ok(CallbackOutcome::ThreadRetired) => {
                            return self.retired_tool_thread_status(executor);
                        }
                        Ok(CallbackOutcome::Completed(())) => None,
                        Err(error) => Some(error),
                    };
                    if let Some(error) = post_exec_error {
                        return Err(error);
                    }
                }
                if let Some((segment, address)) = self.take_pending_segment() {
                    set_user_segment_base(&self.vcpu, segment, address)?;
                }
                // A timer request that this syscall's exit found due: the
                // syscall made no Tool callback, which would have cancelled
                // it, so it is delivered at the syscall's return, with the
                // user registers the guest resumes with, before any pending
                // signal is selected there.
                if !replaced_image
                    && pending_exit.is_none()
                    && let Some(boundary) = self.syscall_return_timer_boundary(
                        returned_registers.expect("return registers were constructed"),
                    )?
                {
                    match self
                        .run_tool_instruction_callback(
                            executor,
                            pid,
                            tid,
                            &tool,
                            &memory,
                            &auxv,
                            &mut thread_state,
                            &global_state,
                            config,
                            subscriptions,
                            &stack_checked_out,
                            boundary,
                        )
                        .await?
                    {
                        InstructionCallback::Resumed => {}
                        InstructionCallback::Finished(exit) => return Ok(exit),
                    }
                }
                let mut signal_boundary_outcome = reverie::SignalBoundaryOutcome::NoHandler;
                // The registers the handler of this return's first frame
                // starts with, on which the frames of the other eligible
                // signals go.
                let mut stacked_on = None;
                #[cfg(not(test))]
                let full_path = false;
                #[cfg(test)]
                let full_path = signal_return_observation::full_path();
                if !replaced_image && pending_exit.is_none() {
                    #[cfg(test)]
                    signal_return_observation::note_return_boundary();
                    let returned_registers =
                        returned_registers.expect("return registers were constructed");
                    // False only when an empty, skipped boundary found no
                    // saved mask; then the restore below has nothing to do.
                    let mut mask_may_be_saved = true;
                    let pending = if let Some(prepared) = executor
                        .take_prepared_signal()
                        .map_err(|errno| Error::Reverie(errno.into()))?
                    {
                        CallbackOutcome::Completed(Some(prepared))
                    } else {
                        // Run the first selection iteration's synchronous
                        // start here rather than inside the selection future.
                        // Its reads, their order and their program point are
                        // the ones the future's first poll would make.
                        //
                        // None: the first iteration selected nothing and the
                        // boundary is finished, as filter_one would return.
                        let resume = if full_path {
                            Some(SignalBoundaryResume::Fresh)
                        } else {
                            match signal_selection_start(executor, global_state.as_ref())? {
                                SignalSelectionStart::Select => {
                                    Some(SignalBoundaryResume::AfterSelectionStart)
                                }
                                start @ (SignalSelectionStart::Skipped { .. }
                                | SignalSelectionStart::Declined) => {
                                    // The first iteration selected nothing.
                                    // Run its exit test here, as filter_one
                                    // would: a signal another thread made
                                    // pending since the start sends the
                                    // boundary on to the second iteration.
                                    let nothing = CallbackOutcome::Completed(None);
                                    if signal_selection_finished(executor, &nothing, || {
                                        self.guest_thread_takes_no_signal(executor)
                                    }) {
                                        // A finished, skipped boundary whose
                                        // emptiness read found no saved mask
                                        // has nothing to restore: only this
                                        // thread's executor writes that mask.
                                        if let SignalSelectionStart::Skipped { mask_saved } = start
                                        {
                                            mask_may_be_saved = mask_saved;
                                        }
                                        None
                                    } else {
                                        Some(SignalBoundaryResume::AfterFirstIteration)
                                    }
                                }
                            }
                        };
                        if let Some(resume) = resume {
                            #[cfg(test)]
                            signal_return_observation::note_full_return();
                            let selection = self.filter_one_pending_signal_with_tool(
                                executor,
                                pid,
                                tid,
                                &tool,
                                &memory,
                                &auxv,
                                returned_registers,
                                request.number(),
                                frame_address,
                                &mut thread_state,
                                &global_state,
                                config,
                                subscriptions,
                                &stack_checked_out,
                                false,
                                resume,
                            );
                            #[cfg(test)]
                            signal_future_sizes::record(
                                &signal_future_sizes::FILTER_ONE,
                                &selection,
                            );
                            selection.await?
                        } else {
                            #[cfg(test)]
                            signal_return_observation::note_sync_return();
                            CallbackOutcome::Completed(None)
                        }
                    };
                    let pending = match pending {
                        CallbackOutcome::Completed(pending) => pending,
                        CallbackOutcome::GroupExit(status) => {
                            return self.wait_group_exit_status(executor, status);
                        }
                        CallbackOutcome::ThreadCancelled => {
                            return Ok(self.cancelled_tool_thread_status(executor));
                        }
                        CallbackOutcome::ThreadRetired => {
                            return self.retired_tool_thread_status(executor);
                        }
                    };
                    if let Some((segment, address)) = self.take_pending_segment() {
                        set_user_segment_base(&self.vcpu, segment, address)?;
                    }
                    pending_exit = pending_exit.or_else(|| executor.take_exit());
                    let mut delivered = false;
                    if pending_exit.is_none()
                        && let Some(pending) = pending
                    {
                        let signal_registers = if restart_requested
                            .is_some_and(|class| caught_signal_restarts(executor, pending, class))
                        {
                            restarted_registers.expect("restart registers were constructed")
                        } else {
                            returned_registers
                        };
                        stacked_on = self.deliver_selected_signal_from_registers(
                            executor,
                            frame_address,
                            signal_registers,
                            pending,
                        )?;
                        delivered = stacked_on.is_some();
                    }
                    if !delivered && mask_may_be_saved {
                        // No handler frame saved a temporary-mask call's
                        // mask, so put it back (`restore_saved_sigmask`).
                        executor.restore_saved_signal_mask();
                    }
                    pending_exit = pending_exit.or_else(|| executor.take_exit());
                    signal_boundary_outcome = if let Some(exit) = pending_exit {
                        exit.signal_boundary_outcome()
                    } else if delivered {
                        reverie::SignalBoundaryOutcome::Caught
                    } else {
                        reverie::SignalBoundaryOutcome::NoHandler
                    };
                    #[cfg(test)]
                    signal_return_observation::note_boundary_outcome(signal_boundary_outcome);
                    if restart_requested.is_some() && !delivered && pending_exit.is_none() {
                        // No signal, suppression, an ignored replacement, or a
                        // replacement newly blocked by its signal number means no
                        // handler ran; resume by re-executing the syscall the
                        // class names (`RestartClass::number_without_handler`)
                        // rather than leaking EINTR or the kernel-private value.
                        stage_process_syscall_return(
                            &mut memory,
                            &self.vcpu,
                            frame_address,
                            restarted_registers.expect("restart registers were constructed"),
                        )?;
                    }
                }
                if let Some(exit) = pending_exit {
                    signal_boundary_outcome = exit.signal_boundary_outcome();
                }
                // finish_signal_boundary, with its synchronous start run here
                // so a boundary with no owned permit builds no future.
                if full_path {
                    let finish = self.finish_signal_boundary(
                        executor,
                        global_state.as_ref(),
                        signal_boundary_outcome,
                    );
                    #[cfg(test)]
                    signal_future_sizes::record(&signal_future_sizes::FINISH_BOUNDARY, &finish);
                    finish.await?;
                } else if let Some(permit) = signal_boundary_receipt_permit(executor)? {
                    let finish = self.finish_signal_boundary_with_permit(
                        executor,
                        global_state.as_ref(),
                        signal_boundary_outcome,
                        permit,
                    );
                    #[cfg(test)]
                    signal_future_sizes::record(&signal_future_sizes::FINISH_WITH_PERMIT, &finish);
                    finish.await?;
                }
                executor.finish_parked_delivery();
                pending_exit = pending_exit.or_else(|| executor.take_exit());
                // Every other eligible signal under the mask the first frame
                // left, each frame on top of the last.
                if pending_exit.is_none()
                    && let Some(handler) = stacked_on
                {
                    match self
                        .deliver_stacked_signals_with_tool(
                            executor,
                            pid,
                            tid,
                            &tool,
                            &memory,
                            &auxv,
                            &mut thread_state,
                            &global_state,
                            config,
                            subscriptions,
                            &stack_checked_out,
                            handler,
                            StackedFrames::SyscallReturn {
                                frame_address,
                                syscall_number: request.number(),
                            },
                        )
                        .await?
                    {
                        StackedSignals::Settled => {}
                        StackedSignals::Exited(stacked) => pending_exit = Some(stacked),
                        StackedSignals::Finished(exit) => return Ok(exit),
                    }
                }
                if let Some(exit) = pending_exit {
                    if exit.group {
                        self.request_guest_thread_group_exit(exit.status);
                    }
                    return Ok(exit.into());
                }
            }
        };
        #[cfg(test)]
        signal_future_sizes::record(&signal_future_sizes::RUN_LOOP, &execution);
        let mut caught = crate::failure::owned_future::catch_owned_future(execution).await;
        // The thread has made its last exit: its exit event cancels an
        // outstanding timer request before the exit callback.
        self.vcpu.cancel_timer();
        // The kept failure wait outlived every callback that borrowed it.
        // Destroy it under a catch, as each callback's own wait was: a
        // GlobalTool's wait future may panic when dropped, and that panic
        // must join the execution's panics rather than discard its outcome.
        if let Err(payload) =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(callback_failure)))
        {
            caught.panics.push(payload);
        }
        // Likewise the kept RPC failure wait.
        if let Err(payload) =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(rpc_failure)))
        {
            caught.panics.push(payload);
        }
        let outcome: Result<ToolProcessExit> =
            self.finish_tool_execution_completion(caught, "Tool execution");
        self.restore_entry_origin();
        executor.bind_address_space(&self.memory);
        let outcome = self.route_entry_outcome(outcome).await;
        let outcome = match outcome {
            Ok(exit) => Ok(exit),
            Err(error) => {
                let starts = active_starts.as_ref().unwrap_or(&pending_child_starts);
                Err(self
                    .cleanup_unstarted_tool_children_after_error(executor, starts, error)
                    .await)
            }
        };
        self.finish_tool_process(
            executor,
            tool,
            (pid, tid),
            global_state.as_ref(),
            config,
            thread_state,
            outcome,
            true,
            child_exit,
        )
        .await
    }
}

/// Whether [`KvmBackend::route_finished_entry_handler`] has anything to do
/// for `outcome` after an entry check that returned `entry`: a failed check
/// is routed, and so is a runtime error. Anything else it returns unchanged.
fn entry_handler_outcome_needs_routing<R>(outcome: &HandlerOutcome<R>, entry: &Result<()>) -> bool {
    entry.is_err() || matches!(outcome, HandlerOutcome::RuntimeError(_))
}

/// A Linux-internal syscall restart class a Tool handler returned
/// (include/linux/errno.h, v6.17: `ERESTARTSYS` 512, `ERESTARTNOINTR` 513,
/// `ERESTARTNOHAND` 514, `ERESTART_RESTARTBLOCK` 516). Linux never delivers
/// one to userspace: its signal-delivery path consumes it at the syscall's
/// return and either reports `EINTR` or restarts the syscall.
///
/// Under `reverie-ptrace` the host kernel does that: the tracee's return
/// register holds the class and Linux's signal path applies the rule below.
/// A KVM guest is not a host process resumed through that path, so this
/// backend applies the same rule at its own syscall-return boundary. It only
/// rewrites the frame the guest resumes with (the return word, or the syscall
/// number and instruction pointer of a restart); it emulates no syscall.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RestartClass {
    /// `ERESTARTSYS`: `EINTR` after a handler unless its action has
    /// `SA_RESTART`; restarted when no handler runs.
    Sys,
    /// `ERESTARTNOINTR`: always restarted, handler or not.
    NoIntr,
    /// `ERESTARTNOHAND`: `EINTR` after a handler; restarted when none runs.
    NoHand,
    /// `ERESTART_RESTARTBLOCK`: `EINTR` after a handler; when none runs the
    /// thread resumes at the syscall instruction with `restart_syscall` in
    /// `rax` and its argument registers as they were.
    RestartBlock,
}

impl RestartClass {
    fn from_errno(errno: Errno) -> Option<Self> {
        match errno {
            Errno::ERESTARTSYS => Some(Self::Sys),
            Errno::ERESTARTNOINTR => Some(Self::NoIntr),
            Errno::ERESTARTNOHAND => Some(Self::NoHand),
            Errno::ERESTART_RESTARTBLOCK => Some(Self::RestartBlock),
            _ => None,
        }
    }

    /// The class as the raw negative word Linux leaves in `rax`.
    fn raw(self) -> i64 {
        let errno = match self {
            Self::Sys => Errno::ERESTARTSYS,
            Self::NoIntr => Errno::ERESTARTNOINTR,
            Self::NoHand => Errno::ERESTARTNOHAND,
            Self::RestartBlock => Errno::ERESTART_RESTARTBLOCK,
        };
        -i64::from(errno.into_raw())
    }

    /// Whether the syscall restarts when a caught signal's handler frame is
    /// set up, given whether that handler's action has `SA_RESTART`.
    ///
    /// arch/x86/kernel/signal.c (v6.17) `handle_signal`:
    /// `-ERESTART_RESTARTBLOCK` and `-ERESTARTNOHAND` become `-EINTR`;
    /// `-ERESTARTSYS` becomes `-EINTR` unless `SA_RESTART` is set, and
    /// otherwise falls through to `-ERESTARTNOINTR`, which always restarts
    /// (`regs->ax = regs->orig_ax; regs->ip -= 2`).
    fn restarts_after_handler(self, sa_restart: bool) -> bool {
        match self {
            Self::Sys => sa_restart,
            Self::NoIntr => true,
            Self::NoHand | Self::RestartBlock => false,
        }
    }

    /// The syscall number the thread re-executes when no handler runs: no
    /// signal, or one that was ignored or suppressed.
    ///
    /// arch/x86/kernel/signal.c (v6.17) `arch_do_signal_or_restart`:
    /// `-ERESTARTNOHAND`, `-ERESTARTSYS` and `-ERESTARTNOINTR` restore
    /// `orig_ax`; `-ERESTART_RESTARTBLOCK` loads `get_nr_restart_syscall()`
    /// (`__NR_restart_syscall` for a 64-bit task). Both rewind `ip` by two.
    fn number_without_handler(self, interrupted: u64) -> u64 {
        match self {
            Self::RestartBlock => libc::SYS_restart_syscall as u64,
            Self::Sys | Self::NoIntr | Self::NoHand => interrupted,
        }
    }

    /// Whether a restart without a handler re-runs the interrupted syscall
    /// itself, so the backend may re-enter the same Tool callback in place
    /// rather than resume the guest at the rewound instruction. A
    /// `restart_syscall` is a different syscall the guest then makes: the
    /// Tool sees it as its own event, which is how it finds the restart
    /// record it kept when it returned `ERESTART_RESTARTBLOCK` (Linux's
    /// `current->restart_block`, kernel/signal.c `sys_restart_syscall`).
    fn reruns_same_syscall(self) -> bool {
        !matches!(self, Self::RestartBlock)
    }
}

/// A guest syscall awaiting its Tool callback: the typed syscall, or the
/// raw request when its number has no `Sysno` and the unknown-syscall
/// policy traps it to the Tool.
#[derive(Clone, Copy)]
enum PendingCall {
    Known(Syscall),
    Unknown(RawSyscall),
}

/// What a Tool handler's return value asks of the syscall frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HandlerResult {
    /// The raw word the guest's syscall returns.
    Complete(i64),
    /// A Linux-internal restart class, which signal disposition resolves.
    Restart(RestartClass),
}

/// Resolve a Tool handler's return value into the raw word written to the
/// guest's syscall frame, or the [`RestartClass`] whose Linux rule the
/// backend then applies.
///
/// Detcore returns these classes exactly as Linux's own syscalls do:
/// `ERESTARTSYS` from `signal_interrupt_errno()` for the syscalls it models
/// as restartable (`read`, `futex`, ...), `ERESTARTNOINTR` for a transparent
/// restart, `ERESTARTNOHAND` for a wait a handler interrupts, and
/// `ERESTART_RESTARTBLOCK` for a timed wait it keeps a restart record for.
/// Without this resolution a private value would reach the guest as an
/// application-visible errno.
///
/// With no eligible virtual signal, a class that re-runs the same syscall
/// (all but `ERESTART_RESTARTBLOCK`) re-enters the callback immediately. If a
/// signal is pending, or the class is `ERESTART_RESTARTBLOCK`, the static-ELF
/// loop goes on to its return boundary: the structured signal hook runs
/// first, then the frame saves `EINTR` or a rewound syscall according to the
/// final signal's disposition, its `SA_RESTART`, and the class
/// ([`RestartClass::restarts_after_handler`],
/// [`RestartClass::number_without_handler`]).
///
/// Isolating the policy in one pure function keeps it directly testable. Note
/// that testing it does not test restart execution; integration tests cover
/// both callback re-entry and signal-disposition-dependent frame restoration.
fn classify_handler_result(
    result: std::result::Result<i64, reverie::Error>,
) -> Result<HandlerResult> {
    match result {
        Ok(value) => Ok(HandlerResult::Complete(value)),
        Err(error) => {
            let errno = error.into_errno().map_err(Error::Reverie)?;
            Ok(match RestartClass::from_errno(errno) {
                Some(class) => HandlerResult::Restart(class),
                None => HandlerResult::Complete(-(i64::from(errno.into_raw()))),
            })
        }
    }
}

/// Whether a caught signal's handler frame saves the rewound syscall for
/// `class` rather than `EINTR` (`RestartClass::restarts_after_handler`). Only
/// a signal whose disposition is a handler sets up a frame; any other leaves
/// the no-handler restart to the caller.
fn caught_signal_restarts(
    executor: &ElfExecutor,
    pending: PendingSignal,
    class: RestartClass,
) -> bool {
    executor.signal_disposition(pending.event.signal())
        == crate::executor::SignalDisposition::Handled
        && class.restarts_after_handler(executor.caught_signal_restarts_syscall(pending))
}

fn restart_syscall_registers(mut registers: kvm_regs, syscall_number: u64) -> Result<kvm_regs> {
    registers.rip = registers.rip.checked_sub(2).ok_or_else(|| {
        Error::UnexpectedVcpuExit(
            "cannot rewind a syscall at an instruction pointer below two".to_owned(),
        )
    })?;
    registers.rax = syscall_number;
    Ok(registers)
}

fn raw_to_result(result: i64) -> std::result::Result<i64, Errno> {
    Errno::from_ret(result as usize).map(|value| value as i64)
}

fn result_to_raw(result: std::result::Result<i64, Errno>) -> i64 {
    match result {
        Ok(value) => value,
        Err(error) => -(error.into_raw() as i64),
    }
}

/// The registers a Tool callback at a syscall the trampoline transported is
/// shown: the guest's registers at its `syscall` instruction, which is what
/// a Linux tracer sees at a syscall-entry stop. The vCPU itself is stopped
/// inside the ring-zero trampoline, so the registers the trampoline
/// overwrote come from the frame it saved them in first (`entry`, from
/// `SyscallExitRead::user_entry`): RIP and RFLAGS are the return RIP and
/// RFLAGS that SYSCALL loaded into RCX and R11, so RCX == RIP and R11 ==
/// RFLAGS; RSI, RDX and RBX are the guest's. Every other register the
/// trampoline leaves alone.
///
/// An ordinary return keeps RCX == RIP and R11 == RFLAGS: it reloads RCX and
/// R11 from the frame's return words, into which the return's RIP and
/// RFLAGS are staged (`stage_process_syscall_return`), and executes SYSRETQ.
/// This snapshot is the entry state, not where the guest resumes: an exec,
/// or a signal frame set up at the return, resumes elsewhere.
///
/// Known limit: RAX still holds the trampoline's hypercall number. A Linux
/// tracer sees -ENOSYS there at entry and the result after the call; this
/// snapshot reports neither, and `orig_rax` carries the syscall number.
pub(crate) fn kvm_syscall_registers(
    registers: kvm_regs,
    syscall_number: u64,
    entry: crate::vm::UserSyscallEntry,
) -> libc::user_regs_struct {
    libc::user_regs_struct {
        rip: entry.return_rip,
        eflags: entry.return_flags,
        rcx: entry.return_rip,
        r11: entry.return_flags,
        rsi: entry.rsi,
        rdx: entry.rdx,
        rbx: entry.rbx,
        ..kvm_registers(registers, syscall_number)
    }
}

pub(crate) fn kvm_registers(registers: kvm_regs, syscall_number: u64) -> libc::user_regs_struct {
    libc::user_regs_struct {
        r15: registers.r15,
        r14: registers.r14,
        r13: registers.r13,
        r12: registers.r12,
        rbp: registers.rbp,
        rbx: registers.rbx,
        r11: registers.r11,
        r10: registers.r10,
        r9: registers.r9,
        r8: registers.r8,
        rax: registers.rax,
        rcx: registers.rcx,
        rdx: registers.rdx,
        rsi: registers.rsi,
        rdi: registers.rdi,
        orig_rax: syscall_number,
        rip: registers.rip,
        cs: 0,
        eflags: registers.rflags,
        rsp: registers.rsp,
        ss: 0,
        fs_base: 0,
        gs_base: 0,
        ds: 0,
        es: 0,
        fs: 0,
        gs: 0,
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods, reason = "tests may make threads freely")]
mod tests {
    use super::*;
    use crate::bootstrap::BOOT_RESERVED_END;
    use crate::bootstrap::TOOL_STACK_TOP;
    use crate::bootstrap::thread_tool_stack_top;
    use crate::memory::RegionKind;

    fn synthetic_initial_exec() -> SyscallRequest {
        SyscallRequest::new(libc::SYS_execve as u64, [0x100, 0x200, 0x300, 0, 0, 0])
    }

    /// `complete_injection_now` answers exactly when `complete_injection`
    /// would finish without awaiting or changing anything, and then with the
    /// same completion; in every other case it defers. Each case runs both on
    /// identically prepared adapters over a real KVM backend.
    #[test]
    fn complete_injection_now_answers_only_what_complete_injection_would() {
        #[derive(Debug, PartialEq)]
        enum Seen {
            ThreadCancelled,
            Returns(Option<i64>),
            DoesNotReturn(bool, bool),
            Failed,
        }
        fn seen(completion: Result<InjectionCompletion>) -> Seen {
            match completion {
                Ok(InjectionCompletion::ThreadCancelled) => Seen::ThreadCancelled,
                Ok(InjectionCompletion::Returns { syscall_result }) => {
                    Seen::Returns(syscall_result)
                }
                Ok(InjectionCompletion::DoesNotReturn {
                    image_replaced,
                    process_exited,
                }) => Seen::DoesNotReturn(image_replaced, process_exited),
                Err(_) => Seen::Failed,
            }
        }
        // (context, staged-action token, exit pending, expected fast answer,
        // expected completion)
        let cases = [
            (
                ProcessExecutionContext::Lifecycle,
                false,
                false,
                Some(Seen::Returns(None)),
                Seen::Returns(None),
            ),
            (
                ProcessExecutionContext::Lifecycle,
                false,
                true,
                Some(Seen::DoesNotReturn(false, true)),
                Seen::DoesNotReturn(false, true),
            ),
            // A token without its action: complete_injection reports it.
            (
                ProcessExecutionContext::Lifecycle,
                true,
                false,
                None,
                Seen::Failed,
            ),
            (
                ProcessExecutionContext::InitialExecCompleted,
                false,
                false,
                None,
                Seen::DoesNotReturn(true, false),
            ),
        ];
        let tool = Arc::new(crate::StraceTool);
        let child_starts: SharedChildStarts = Arc::new(Mutex::new(Vec::new()));
        for (context, token, exit_pending, fast, full) in cases {
            let run = |use_fast: bool| {
                let mut backend =
                    KvmBackend::new(16 * 1024 * 1024).expect("actual KVM is mandatory");
                let mut executor = crate::executor::ElfExecutor::<GuestMemory>::new(
                    crate::executor::native_loaded_state(std::path::Path::new(".")),
                    false,
                );
                let memory = GuestMemory::new(0, 0x4000).unwrap();
                if exit_pending {
                    executor.execute(
                        &SyscallRequest::new(libc::SYS_exit as u64, [3, 0, 0, 0, 0, 0]),
                        &memory,
                    );
                    assert!(executor.has_pending_exit());
                }
                let mut process_completed = false;
                let mut adapter = StaticElfSyscallExecutor {
                    backend: &mut backend,
                    executor: &mut executor,
                    memory,
                    process_context: context.clone(),
                    last_result: Some(0),
                    polled_read_attempt: None,
                    process_completed: &mut process_completed,
                    callback_site: None,
                    original_syscall: None,
                    signal_guard: Arc::new(Mutex::new(SignalGuard::Ordinary)),
                };
                let plan = token.then(|| crate::executor::StagedProcessAction::staged(None));
                if use_fast {
                    return <StaticElfSyscallExecutor<'_> as GuestSyscallExecutor<
                        crate::StraceTool,
                    >>::complete_injection_now(
                        &mut adapter, plan.as_ref()
                    )
                    .map(|completion| seen(Ok(completion)));
                }
                let thread_state = ();
                let context = ToolContext::<crate::StraceTool> {
                    pid: Pid::from_raw(1),
                    tid: Pid::from_raw(1),
                    process_state: tool.clone(),
                    thread_state: &thread_state,
                    global_state: None,
                    config: &(),
                    subscriptions: Subscription::none(),
                    pending_child_starts: child_starts.clone(),
                };
                Some(seen(futures::executor::block_on(
                    adapter.complete_injection(context, plan),
                )))
            };
            assert_eq!(run(true), fast, "fast answer, exit pending {exit_pending}");
            assert_eq!(
                run(false),
                Some(full),
                "full completion, exit pending {exit_pending}"
            );
            if let Some(fast) = run(true) {
                assert_eq!(Some(fast), run(false));
            }
        }
    }

    /// Only the two exact dispositional errors become provider outcomes. A
    /// wrapped one, and every other error, stays an error, so
    /// `KvmGuest::inject` keeps reporting it as a run failure.
    #[test]
    fn provider_disposition_converts_only_the_two_unwrapped_dispositions() {
        assert!(matches!(
            provider_disposition(Error::TerminalReadCancelled),
            Ok(ProviderOutcome::Cancelled)
        ));
        let status = reverie::ExitStatus::Exited(3);
        assert!(matches!(
            provider_disposition(Error::ChildWaitGroupExit { status }),
            Ok(ProviderOutcome::ThreadGroupExited { status: actual }) if actual == status
        ));
        assert!(matches!(
            provider_disposition(Error::RunAborted),
            Err(Error::RunAborted)
        ));
        let wrapped = Error::TerminalReadCancelled.with_cleanup(vec![Error::RunAborted]);
        assert!(matches!(
            provider_disposition(wrapped),
            Err(Error::WithCleanup { .. })
        ));
    }

    /// The live stack region is the run of accessible pages from rsp upward: up
    /// to USER_STACK_TOP in the stack window, and, for a stack below it (a
    /// thread's), up to its first unmapped page. The whole region can be read,
    /// as Detcore's stack hashing reads it, and the read sees stack writes.
    #[test]
    fn live_stack_end_covers_window_and_low_stacks() {
        use reverie::syscalls::Addr;
        use reverie::syscalls::AddrMut;
        use reverie::syscalls::MemoryAccess;

        const MIB: u64 = 1024 * 1024;
        let mut memory = GuestMemory::new(0, (16 * MIB) as usize).unwrap();
        let window = memory.establish_user_stack_window(8 * MIB).unwrap();
        memory.map_user_range(8 * MIB, 8 * MIB, false).unwrap();
        // A 64 KiB thread stack in low memory, followed by an unmapped gap.
        let thread_stack = 4 * MIB;
        memory
            .map_user_range(thread_stack, 64 * 1024, false)
            .unwrap();
        memory.enable_user_access();

        assert_eq!(
            super::live_stack_end(&memory, window + 16),
            Some(crate::memory::USER_STACK_TOP)
        );
        let rsp = thread_stack + 60 * 1024;
        let end = super::live_stack_end(&memory, rsp).unwrap();
        assert_eq!(end, thread_stack + 64 * 1024);
        assert_eq!(
            super::live_stack_end(&memory, thread_stack + 64 * 1024),
            None
        );
        assert_eq!(super::live_stack_end(&memory, 8 * MIB), None);
        assert_eq!(
            super::live_stack_end(&memory, crate::memory::USER_STACK_TOP),
            None
        );

        let read = |memory: &GuestMemory| {
            let mut bytes = vec![0; (end - rsp) as usize];
            memory
                .read_exact(Addr::<u8>::from_raw(rsp as usize).unwrap(), &mut bytes)
                .unwrap();
            bytes
        };
        let before = read(&memory);
        MemoryAccess::write(
            &mut memory,
            AddrMut::<u8>::from_raw((rsp + 8) as usize).unwrap(),
            &[0x5a],
        )
        .unwrap();
        assert_ne!(read(&memory), before);
    }

    /// In Linux's layout a thread's stack is mapped in the mmap window. Its live
    /// region runs from rsp to its first unmapped page, can be read whole, and
    /// the read sees writes to the stack.
    #[test]
    fn live_stack_end_covers_thread_stacks_in_the_mmap_window() {
        use reverie::syscalls::Addr;
        use reverie::syscalls::AddrMut;
        use reverie::syscalls::MemoryAccess;

        const MIB: u64 = 1024 * 1024;
        let mut memory = GuestMemory::new(0, (16 * MIB) as usize).unwrap();
        crate::elf::establish_linux_layout(&ProviderMemory(&memory), 0x20_2000, MIB, None)
            .unwrap()
            .unwrap();
        memory.establish_user_stack_window(8 * MIB).unwrap();
        // A 64 KiB thread stack 1 MiB below mmap_base, with unmapped pages
        // above it.
        let thread_stack = crate::memory::MMAP_BASE - MIB;
        let physical = memory.user_range_to_guest(thread_stack, 64 * 1024).unwrap();
        assert!(physical >= memory.user_layout().1);
        memory.map_user_range(physical, 64 * 1024, false).unwrap();
        memory.enable_user_access();

        let rsp = thread_stack + 60 * 1024;
        let end = super::live_stack_end(&memory, rsp).unwrap();
        assert_eq!(end, thread_stack + 64 * 1024);
        assert_eq!(super::live_stack_end(&memory, end), None);
        // The stack's physical address is not a user address.
        assert_eq!(super::live_stack_end(&memory, physical + 60 * 1024), None);

        let read = |memory: &GuestMemory| {
            let mut bytes = vec![0; (end - rsp) as usize];
            memory
                .read_exact(Addr::<u8>::from_raw(rsp as usize).unwrap(), &mut bytes)
                .unwrap();
            bytes
        };
        let before = read(&memory);
        MemoryAccess::write(
            &mut memory,
            AddrMut::<u8>::from_raw((rsp + 8) as usize).unwrap(),
            &[0x5a],
        )
        .unwrap();
        assert_ne!(read(&memory), before);
    }

    /// A heap the guest punched a hole in (munmap) or protected is reported
    /// as its readable runs, each of which reads whole and sees writes.
    #[test]
    fn live_heap_extents_skip_unreadable_pages() {
        use reverie::syscalls::Addr;
        use reverie::syscalls::AddrMut;
        use reverie::syscalls::MemoryAccess;

        const PAGE: u64 = 4096;
        let mut memory = GuestMemory::new(0, 16 * 1024 * 1024).unwrap();
        let base = 0x30_0000;
        memory.map_user_range(base, 4 * PAGE, false).unwrap();
        memory.unmap_user_range(base + PAGE, PAGE).unwrap();
        memory
            .map_user_permissions(base + 3 * PAGE, PAGE, false, false)
            .unwrap();
        memory.enable_user_access();

        let extents = super::live_heap_extents(&memory, base, base + 3 * PAGE + 0x800);
        assert_eq!(
            extents,
            [(base, base + PAGE), (base + 2 * PAGE, base + 3 * PAGE)]
        );
        assert_eq!(
            super::live_heap_extents(&memory, base, base + 2 * PAGE + 0x800),
            [
                (base, base + PAGE),
                (base + 2 * PAGE, base + 2 * PAGE + 0x800)
            ]
        );
        assert!(super::live_heap_extents(&memory, base, base).is_empty());
        let read = |memory: &GuestMemory| {
            extents
                .iter()
                .map(|&(start, end)| {
                    let mut bytes = vec![0; (end - start) as usize];
                    memory
                        .read_exact(Addr::<u8>::from_raw(start as usize).unwrap(), &mut bytes)
                        .unwrap();
                    bytes
                })
                .collect::<Vec<_>>()
        };
        let before = read(&memory);
        MemoryAccess::write(
            &mut memory,
            AddrMut::<u8>::from_raw((base + 2 * PAGE + 8) as usize).unwrap(),
            &[0x5a],
        )
        .unwrap();
        assert_ne!(read(&memory), before);
    }

    #[test]
    fn tool_child_completion_validation_is_exact_and_release_active() {
        let parent = reverie::SignalProcessId {
            tgid: Pid::from_raw(1),
            generation: 10,
        };
        let child = reverie::SignalProcessId {
            tgid: Pid::from_raw(2),
            generation: 11,
        };
        let completion = reverie::ChildExitCompletion {
            parent,
            child,
            status: ExitStatus::Exited(7),
            waitable: true,
            uid: 0,
            user_ticks: 0,
            system_ticks: 0,
        };

        validate_tool_child_completion(completion, child, ExitStatus::Exited(7), 2).unwrap();

        let stale_child = reverie::SignalProcessId {
            generation: 12,
            ..child
        };
        assert!(matches!(
            validate_tool_child_completion(completion, stale_child, ExitStatus::Exited(7), 2),
            Err(Error::UnexpectedVcpuExit(message))
                if message.contains("family identity")
                    && message.contains("admitted identity")
        ));
        assert!(matches!(
            validate_tool_child_completion(completion, child, ExitStatus::Exited(8), 2),
            Err(Error::UnexpectedVcpuExit(message))
                if message.contains("family status Exited(7)")
                    && message.contains("process status Exited(8)")
        ));
    }

    #[test]
    fn initial_exec_matches_original_and_canonical_execveat() {
        let expected = synthetic_initial_exec();
        assert!(matches_initial_exec(&expected, &expected));
        assert!(matches_initial_exec(
            &expected,
            &SyscallRequest::new(
                libc::SYS_execveat as u64,
                [libc::AT_FDCWD as u64, 0x100, 0x200, 0x300, 0, 0],
            )
        ));
    }

    #[test]
    fn initial_exec_rejects_every_other_execveat_shape() {
        let expected = synthetic_initial_exec();
        let canonical = [libc::AT_FDCWD as u64, 0x100, 0x200, 0x300, 0, 0];

        for index in 0..canonical.len() {
            let mut args = canonical;
            args[index] ^= 1;
            assert!(
                !matches_initial_exec(
                    &expected,
                    &SyscallRequest::new(libc::SYS_execveat as u64, args),
                ),
                "accepted execveat with argument {index} changed"
            );
        }

        assert!(!matches_initial_exec(
            &expected,
            &SyscallRequest::new(libc::SYS_execve as u64 + 1, *expected.args()),
        ));
    }

    #[test]
    fn initial_exec_match_requires_a_well_formed_execve_expectation() {
        let non_exec = SyscallRequest::new(libc::SYS_read as u64, [0x100, 0x200, 0x300, 0, 0, 0]);
        assert!(!matches_initial_exec(&non_exec, &non_exec));

        let malformed =
            SyscallRequest::new(libc::SYS_execve as u64, [0x100, 0x200, 0x300, 1, 0, 0]);
        assert!(!matches_initial_exec(&malformed, &malformed));
    }

    #[test]
    fn converts_linux_error_results() {
        assert_eq!(raw_to_result(7), Ok(7));
        assert_eq!(raw_to_result(-(libc::EIO as i64)), Err(Errno::EIO));
        assert_eq!(result_to_raw(Err(Errno::EFAULT)), -(libc::EFAULT as i64));
    }

    #[test]
    fn worker_shared_syscall_ownership_follows_thread_ownership() {
        // ppoll is backend-owned only with host-owned workers (QEMU's event
        // loop waits on their eventfds); with Tool-owned threads it reaches
        // the Tool, which injects it.
        assert!(is_backend_owned_syscall(
            libc::SYS_ppoll as u64,
            ThreadOwnership::Host
        ));
        assert!(!is_backend_owned_syscall(
            libc::SYS_ppoll as u64,
            ThreadOwnership::Tool
        ));
        for ownership in [ThreadOwnership::Host, ThreadOwnership::Tool] {
            assert!(!is_backend_owned_syscall(
                libc::SYS_clock_gettime as u64,
                ownership
            ));
        }

        // Host-owned workers share descriptors outside the Tool, so reads stay
        // backend-owned. Tool-owned reads must reach the Tool's subscriptions.
        for number in [libc::SYS_read, libc::SYS_readv] {
            assert!(is_backend_owned_syscall(
                number as u64,
                ThreadOwnership::Host
            ));
            assert!(!is_backend_owned_syscall(
                number as u64,
                ThreadOwnership::Tool
            ));
        }
    }

    #[test]
    fn futex_ownership_follows_thread_ownership() {
        // Host-owned threads (uninstrumented workers): the root shares host
        // futex words, so futex stays backend-owned.
        assert!(is_backend_owned_syscall(
            libc::SYS_futex as u64,
            ThreadOwnership::Host
        ));
        // Tool-owned threads: futex routes to the Tool (Detcore) so joins are
        // logical scheduler waits woken by the exiting worker's CLEARTID.
        assert!(!is_backend_owned_syscall(
            libc::SYS_futex as u64,
            ThreadOwnership::Tool
        ));
    }

    #[test]
    fn handler_suspension_releases_registered_child_start() {
        let handler_signal = Arc::new(Mutex::new(None));
        let pending_child_starts = Arc::new(Mutex::new(Vec::new()));
        let (start_sender, start_receiver) = std::sync::mpsc::channel();
        let start_gate = ChildStartGate::new(start_sender);
        pending_child_starts
            .lock()
            .unwrap()
            .push(PendingChildStart::fork_process(2, start_gate));
        let handler = poll_fn(|context| match start_receiver.try_recv() {
            Ok(ChildStartCommand::Start) => Poll::Ready(true),
            Ok(ChildStartCommand::Cancel) => Poll::Ready(false),
            Ok(ChildStartCommand::CancelAfterFailure) => {
                panic!("normal handler sent fatal cancellation")
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {
                context.waker().wake_by_ref();
                Poll::Pending
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => Poll::Ready(false),
        });

        assert!(matches!(
            futures::executor::block_on(drive_handler(
                handler,
                handler_signal,
                pending_child_starts,
                std::future::pending(),
            )),
            HandlerOutcome::Returned(true)
        ));
    }

    #[test]
    fn handler_failure_destroys_owned_callback_before_scope_acknowledgement() {
        use std::task::Context;
        use std::task::Waker;

        use crate::entry::owner::DriverScope;
        use crate::entry::owner::OperationOrigin;

        struct CallbackGuard {
            origin: OperationOrigin,
            destroyed: Arc<AtomicBool>,
        }
        impl Drop for CallbackGuard {
            fn drop(&mut self) {
                assert!(!self.origin.callback_dropped());
                assert!(!self.destroyed.swap(true, Ordering::SeqCst));
            }
        }

        for fail_during_poll in [false, true] {
            let driver = DriverScope::new();
            let owner = driver.owner();
            let callback = owner.begin_callback(None).unwrap();
            let origin = callback.origin();
            let destroyed = Arc::new(AtomicBool::new(false));
            let guard = CallbackGuard {
                origin: origin.clone(),
                destroyed: destroyed.clone(),
            };
            let (sender, receiver) = futures::channel::oneshot::channel();
            let sender = Arc::new(Mutex::new(Some(sender)));
            let callback_sender = sender.clone();
            let future = async move {
                let _guard = guard;
                poll_fn(|_| {
                    if fail_during_poll {
                        callback_sender
                            .lock()
                            .unwrap()
                            .take()
                            .unwrap()
                            .send(())
                            .unwrap();
                        Poll::Ready(17)
                    } else {
                        Poll::Pending
                    }
                })
                .await
            };
            let mut driven = Box::pin(drive_handler(
                future,
                Arc::new(Mutex::new(None)),
                Arc::new(Mutex::new(Vec::new())),
                async {
                    receiver.await.unwrap();
                },
            ));
            fn require_send<T: Send>(_: &T) {}
            require_send(&driven);
            let mut context = Context::from_waker(Waker::noop());
            if !fail_during_poll {
                assert!(driven.as_mut().poll(&mut context).is_pending());
                assert!(!destroyed.load(Ordering::SeqCst));
                assert!(!origin.callback_dropped());
                sender.lock().unwrap().take().unwrap().send(()).unwrap();
            }
            assert!(matches!(
                driven.as_mut().poll(&mut context),
                Poll::Ready(HandlerOutcome::RunFailed)
            ));
            assert!(
                destroyed.load(Ordering::SeqCst),
                "returned while callback still owned its guard"
            );
            assert!(
                !origin.callback_dropped(),
                "driver acknowledged caller's scope"
            );
            drop(driven);
            drop(callback);
            assert!(origin.callback_dropped());
            let retirement = driver.retire();
            retirement.result.unwrap();
            assert!(retirement.pending.is_empty());
            retirement.notification.notify();
        }
    }

    #[test]
    fn unstarted_cleanup_retains_pending_future_and_real_errors() {
        use std::sync::atomic::AtomicUsize;
        use std::task::Context;
        use std::task::Waker;

        struct OwnedState(Arc<AtomicUsize>);
        impl Drop for OwnedState {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        let mut executor = ElfExecutor::<GuestMemory>::new(
            crate::executor::native_loaded_state(std::path::Path::new("/")),
            false,
        );
        let global = Arc::new(());
        let run = RunFailure::new(&global);
        let context = FailureContext::new(run.clone(), Pid::from_raw(1), Pid::from_raw(1));
        let drops = Arc::new(AtomicUsize::new(0));
        let polls = Arc::new(AtomicUsize::new(0));
        let (release, wait) = futures::channel::oneshot::channel();
        let cleanup_cause = Arc::new(Error::GuestClock("retained cleanup error".to_owned()));
        let owned = OwnedState(drops.clone());
        let observed_run = run.clone();
        let observed_polls = polls.clone();
        executor.retain_unstarted_tool_cleanup(Box::pin(async move {
            let _owned = owned;
            assert!(observed_run.published_primary().is_some());
            observed_polls.fetch_add(1, Ordering::SeqCst);
            wait.await.unwrap();
            Err(Error::RunAborted)
        }));
        let owned = OwnedState(drops.clone());
        let observed_polls = polls.clone();
        let cause = cleanup_cause.clone();
        executor.retain_unstarted_tool_cleanup(Box::pin(async move {
            let _owned = owned;
            observed_polls.fetch_add(1, Ordering::SeqCst);
            Err(Error::RunAborted.with_cleanup(vec![Error::SharedFailure(cause)]))
        }));
        let owned = OwnedState(drops.clone());
        let observed_polls = polls.clone();
        executor.retain_unstarted_tool_cleanup(Box::pin(async move {
            let _owned = owned;
            assert_eq!(observed_polls.fetch_add(1, Ordering::SeqCst), 2);
            Err(Error::RunAborted)
        }));
        assert_eq!(polls.load(Ordering::SeqCst), 0);
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        let parent = context.publish(
            "failed spawn",
            Error::HostIo(std::io::Error::from_raw_os_error(libc::EAGAIN)),
        );
        let first = run.published_primary().unwrap();
        let mut cleanup = Box::pin(finish_unstarted_tool_cleanups(&mut executor));
        let mut context = Context::from_waker(Waker::noop());
        assert!(cleanup.as_mut().poll(&mut context).is_pending());
        assert_eq!(polls.load(Ordering::SeqCst), 1);
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        release.send(()).unwrap();
        let Poll::Ready(Err(error)) = cleanup.as_mut().poll(&mut context) else {
            panic!("cleanup did not retain its real failure");
        };
        drop(cleanup);
        assert_eq!(polls.load(Ordering::SeqCst), 3);
        assert_eq!(drops.load(Ordering::SeqCst), 3);
        assert!(executor.take_unstarted_tool_cleanup().is_empty());
        let Error::WithCleanup { primary, cleanup } = &error else {
            panic!("derived marker hid the cleanup aggregate");
        };
        assert!(matches!(primary.as_ref(), Error::RunAborted));
        assert_eq!(cleanup.len(), 1);
        assert!(cleanup[0].retains_primary(&cleanup_cause));
        let combined = parent.with_cleanup(vec![error]);
        assert!(combined.retains_primary(&first));
        assert!(
            matches!(combined.primary(), Error::HostIo(error) if error.raw_os_error() == Some(libc::EAGAIN))
        );
        assert!(Arc::ptr_eq(&first, &run.published_primary().unwrap()));
    }

    #[test]
    fn handler_runtime_error_precedes_and_preserves_unstarted_child_gate() {
        let handler_signal = Arc::new(Mutex::new(Some(HandlerSignal::RuntimeError(
            Error::UnexpectedVcpuExit("forced boundary restore failure".to_owned()),
        ))));
        let pending_child_starts = Arc::new(Mutex::new(Vec::new()));
        let (start_sender, start_receiver) = std::sync::mpsc::channel();
        let start_gate = ChildStartGate::new(start_sender);
        pending_child_starts
            .lock()
            .unwrap()
            .push(PendingChildStart::tool_thread(2, start_gate));

        let outcome = futures::executor::block_on(drive_handler(
            std::future::pending::<()>(),
            handler_signal,
            pending_child_starts.clone(),
            std::future::pending(),
        ));
        assert!(matches!(
            outcome,
            HandlerOutcome::RuntimeError(Error::UnexpectedVcpuExit(message))
                if message == "forced boundary restore failure"
        ));
        assert!(matches!(
            start_receiver.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty)
        ));

        let pending = pending_child_starts.lock().unwrap().pop().unwrap();
        assert!(matches!(
            pending.cancel(),
            PendingChildCancellation::NewlyCancelled {
                child: PendingChildKind::ToolThread(2),
                delivery_failed: false
            }
        ));
        assert_eq!(start_receiver.recv().unwrap(), ChildStartCommand::Cancel);
    }

    #[test]
    fn restart_classes_request_a_restart_and_every_other_result_is_returned() {
        // The whole point of the protocol: no kernel-private restart class
        // may become the guest's syscall result, so each maps to a restart
        // whose Linux rule the return boundary applies, not to a raw word.
        // include/linux/errno.h (v6.17) numbers them 512, 513, 514 and 516.
        for (raw, class) in [
            (512, RestartClass::Sys),
            (513, RestartClass::NoIntr),
            (514, RestartClass::NoHand),
            (516, RestartClass::RestartBlock),
        ] {
            assert_eq!(
                classify_handler_result(Err(Errno::new(raw).into())).unwrap(),
                HandlerResult::Restart(class),
                "restart class {raw}",
            );
            assert_eq!(class.raw(), -i64::from(raw));
        }

        // 515 (ENOIOCTLCMD) is kernel-private too but is no restart class;
        // it is not this function's business to reinterpret it.
        assert_eq!(
            classify_handler_result(Err(Errno::new(515).into())).unwrap(),
            HandlerResult::Complete(-515)
        );

        // Ordinary errnos still reach the guest, negated, exactly as before.
        assert_eq!(
            classify_handler_result(Err(Errno::EINTR.into())).unwrap(),
            HandlerResult::Complete(-(libc::EINTR as i64))
        );
        assert_eq!(
            classify_handler_result(Err(Errno::EBADF.into())).unwrap(),
            HandlerResult::Complete(-(libc::EBADF as i64))
        );

        // Success values pass through untouched, including 0 and large reads.
        assert_eq!(
            classify_handler_result(Ok(0)).unwrap(),
            HandlerResult::Complete(0)
        );
        assert_eq!(
            classify_handler_result(Ok(4096)).unwrap(),
            HandlerResult::Complete(4096)
        );
    }

    #[test]
    fn restart_classes_follow_linux_handle_signal_and_arch_do_signal_or_restart() {
        const INTERRUPTED: u64 = libc::SYS_getpid as u64;
        const RESTART_SYSCALL: u64 = libc::SYS_restart_syscall as u64;
        // (class, restarts after a handler without SA_RESTART, with it,
        // syscall number re-executed when no handler runs)
        for (class, without, with, no_handler) in [
            (RestartClass::Sys, false, true, INTERRUPTED),
            (RestartClass::NoIntr, true, true, INTERRUPTED),
            (RestartClass::NoHand, false, false, INTERRUPTED),
            (RestartClass::RestartBlock, false, false, RESTART_SYSCALL),
        ] {
            assert_eq!(class.restarts_after_handler(false), without, "{class:?}");
            assert_eq!(class.restarts_after_handler(true), with, "{class:?}");
            assert_eq!(
                class.number_without_handler(INTERRUPTED),
                no_handler,
                "{class:?}"
            );
            assert_eq!(
                class.reruns_same_syscall(),
                no_handler == INTERRUPTED,
                "{class:?}"
            );
        }
    }

    #[derive(Debug, Default, Eq, PartialEq)]
    struct TailInjectionSideEffects {
        output_bytes: usize,
        descriptors: usize,
        tasks: usize,
        address_space_generation: usize,
        pending_signal: bool,
        pending_process_action: bool,
        exited: bool,
        completion_callbacks: usize,
    }

    #[derive(Default)]
    struct SideEffectingExecutor {
        state: TailInjectionSideEffects,
    }

    struct FailingSyscallExecutor;

    #[reverie::provider]
    impl LinuxProvider for FailingSyscallExecutor {
        type Context = GuestMemory;
        type Plan = crate::executor::StagedProcessAction;
        type Error = crate::Error;

        async fn execute(
            &mut self,
            _task: reverie::Tid,
            _: &ProviderRequest,
            _: &mut GuestMemory,
        ) -> Result<ProviderOutcome> {
            Err(Error::FamilyWaitLedgerMismatch {
                parent: reverie::SignalProcessId {
                    tgid: Pid::from_raw(1),
                    generation: 7,
                },
                child_pid: 2,
            })
        }
    }

    impl LinuxEmuSignalControl for FailingSyscallExecutor {}

    impl LinuxEmuMemoryMap for FailingSyscallExecutor {}

    impl GuestSyscallExecutor<crate::StraceTool> for FailingSyscallExecutor {
        fn read_clock(&self) -> Result<u64> {
            Err(Error::GuestClock(
                "failing executor has no guest counter".into(),
            ))
        }
    }

    #[reverie::provider]
    impl LinuxProvider for SideEffectingExecutor {
        type Context = GuestMemory;
        type Plan = crate::executor::StagedProcessAction;
        type Error = crate::Error;

        async fn execute(
            &mut self,
            _task: reverie::Tid,
            request: &ProviderRequest,
            _memory: &mut GuestMemory,
        ) -> Result<ProviderOutcome> {
            let request = SyscallRequest::from_provider(request);
            match request.number() as libc::c_long {
                libc::SYS_write => self.state.output_bytes += request.args()[2] as usize,
                libc::SYS_pipe2 => self.state.descriptors += 2,
                libc::SYS_fork | libc::SYS_clone => {
                    self.state.tasks += 1;
                    self.state.pending_process_action = true;
                }
                libc::SYS_execve | libc::SYS_execveat => {
                    self.state.address_space_generation += 1;
                    self.state.pending_process_action = true;
                }
                libc::SYS_mmap => self.state.address_space_generation += 1,
                libc::SYS_kill | libc::SYS_tkill | libc::SYS_tgkill => {
                    self.state.pending_signal = true
                }
                libc::SYS_exit | libc::SYS_exit_group => self.state.exited = true,
                number => panic!("unexpected side-effect probe syscall {number}"),
            }
            Ok(ProviderOutcome::Return(0))
        }
    }

    impl LinuxEmuSignalControl for SideEffectingExecutor {}

    impl LinuxEmuMemoryMap for SideEffectingExecutor {}

    impl GuestSyscallExecutor<crate::StraceTool> for SideEffectingExecutor {
        fn read_clock(&self) -> Result<u64> {
            Err(Error::GuestClock(
                "side-effect test has no guest counter".into(),
            ))
        }

        fn ordinary_injection_allowed(&self, request: &SyscallRequest) -> bool {
            !injection_can_be_nonreturning(request)
        }

        fn complete_injection<'a>(
            &'a mut self,
            _context: ToolContext<'a, crate::StraceTool>,
            _plan: Option<crate::executor::StagedProcessAction>,
        ) -> Pin<Box<dyn Future<Output = Result<InjectionCompletion>> + Send + 'a>>
        where
            crate::StraceTool: 'a,
        {
            self.state.completion_callbacks += 1;
            Box::pin(async {
                Ok(InjectionCompletion::DoesNotReturn {
                    image_replaced: true,
                    process_exited: true,
                })
            })
        }

        fn tail_injection_allowed(&self, _request: &SyscallRequest) -> bool {
            false
        }
    }

    #[derive(Default)]
    struct PermissiveSideEffectingExecutor {
        state: TailInjectionSideEffects,
    }

    #[reverie::provider]
    impl LinuxProvider for PermissiveSideEffectingExecutor {
        type Context = GuestMemory;
        type Plan = crate::executor::StagedProcessAction;
        type Error = crate::Error;

        async fn execute(
            &mut self,
            _task: reverie::Tid,
            request: &ProviderRequest,
            _memory: &mut GuestMemory,
        ) -> Result<ProviderOutcome> {
            let request = SyscallRequest::from_provider(request);
            match request.number() as libc::c_long {
                libc::SYS_execve | libc::SYS_execveat => {
                    self.state.address_space_generation += 1;
                    self.state.pending_process_action = true;
                }
                libc::SYS_kill | libc::SYS_tkill | libc::SYS_tgkill => {
                    self.state.pending_signal = true
                }
                libc::SYS_exit | libc::SYS_exit_group => self.state.exited = true,
                number => panic!("unexpected nonreturning probe syscall {number}"),
            }
            Ok(ProviderOutcome::Return(0))
        }
    }

    impl LinuxEmuSignalControl for PermissiveSideEffectingExecutor {}

    impl LinuxEmuMemoryMap for PermissiveSideEffectingExecutor {}

    impl GuestSyscallExecutor<crate::StraceTool> for PermissiveSideEffectingExecutor {
        fn read_clock(&self) -> Result<u64> {
            Err(Error::GuestClock(
                "side-effect test has no guest counter".into(),
            ))
        }

        fn complete_injection<'a>(
            &'a mut self,
            _context: ToolContext<'a, crate::StraceTool>,
            _plan: Option<crate::executor::StagedProcessAction>,
        ) -> Pin<Box<dyn Future<Output = Result<InjectionCompletion>> + Send + 'a>>
        where
            crate::StraceTool: 'a,
        {
            self.state.completion_callbacks += 1;
            Box::pin(async {
                Ok(InjectionCompletion::Returns {
                    syscall_result: None,
                })
            })
        }
    }

    #[test]
    fn injected_backend_failure_is_runtime_fatal_not_a_guest_errno() {
        let memory = GuestMemory::new(0, STACK_CAPACITY).unwrap();
        let auxv = [];
        let mut thread_state = ();
        let global_state = crate::StraceLog::default();
        let config = ();
        let subscriptions = Subscription::none();
        let handler_signal = Arc::new(Mutex::new(None));
        let pending_child_starts = Arc::new(Mutex::new(Vec::new()));
        let mut executor = FailingSyscallExecutor;
        let mut guest = KvmGuest::<crate::StraceTool>::new(
            Pid::from_raw(1),
            Pid::from_raw(1),
            Arc::new(crate::StraceTool),
            memory,
            &auxv,
            &crate::runtime::ZEROED_USER_REGISTERS,
            &mut thread_state,
            &mut executor,
            &global_state,
            None,
            &config,
            &subscriptions,
            handler_signal.clone(),
            pending_child_starts.clone(),
            crate::bootstrap::TOOL_STACK_TOP,
            Arc::new(AtomicBool::new(false)),
        );
        let syscall = SyscallRequest::new(libc::SYS_getpid as u64, [0; 6])
            .into_syscall()
            .unwrap();
        let outcome = futures::executor::block_on(drive_handler(
            guest.inject(syscall),
            handler_signal,
            pending_child_starts,
            std::future::pending(),
        ));
        assert!(matches!(
            outcome,
            HandlerOutcome::RuntimeError(Error::FamilyWaitLedgerMismatch {
                parent,
                child_pid: 2,
            }) if parent.tgid == Pid::from_raw(1) && parent.generation == 7
        ));
    }

    /// A provider whose first `execute` is refused with a typed refusal and
    /// whose second succeeds without one.
    #[derive(Default)]
    struct RefusingThenSupportingProvider {
        executed: usize,
        refusal: Option<reverie::UnsupportedRefusal>,
    }

    const TEST_REFUSAL: reverie::UnsupportedRefusal = reverie::UnsupportedRefusal::new(
        reverie::UnsupportedOperation::NonLeaderExec,
        Errno::ENOSYS,
        "test provider refusal",
    );

    #[reverie::provider]
    impl LinuxProvider for RefusingThenSupportingProvider {
        type Context = GuestMemory;
        type Plan = crate::executor::StagedProcessAction;
        type Error = crate::Error;

        async fn execute(
            &mut self,
            _task: reverie::Tid,
            _: &ProviderRequest,
            _: &mut GuestMemory,
        ) -> Result<ProviderOutcome> {
            self.executed += 1;
            if self.executed == 1 {
                self.refusal = Some(TEST_REFUSAL);
                Ok(ProviderOutcome::Return(-i64::from(libc::ENOSYS)))
            } else {
                Ok(ProviderOutcome::Return(0))
            }
        }

        fn take_unsupported_refusal(&mut self) -> Option<reverie::UnsupportedRefusal> {
            self.refusal.take()
        }
    }

    impl LinuxEmuSignalControl for RefusingThenSupportingProvider {}

    impl LinuxEmuMemoryMap for RefusingThenSupportingProvider {}

    impl GuestSyscallExecutor<crate::StraceTool> for RefusingThenSupportingProvider {
        fn read_clock(&self) -> Result<u64> {
            Err(Error::GuestClock(
                "refusal test has no guest counter".into(),
            ))
        }
    }

    #[test]
    fn inject_reads_the_refusal_through_the_provider_override() {
        let memory = GuestMemory::new(0, STACK_CAPACITY).unwrap();
        let auxv = [];
        let mut thread_state = ();
        let global_state = crate::StraceLog::default();
        let config = ();
        let subscriptions = Subscription::none();
        let handler_signal = Arc::new(Mutex::new(None));
        let pending_child_starts = Arc::new(Mutex::new(Vec::new()));
        let mut executor = RefusingThenSupportingProvider::default();
        let mut guest = KvmGuest::<crate::StraceTool>::new(
            Pid::from_raw(1),
            Pid::from_raw(1),
            Arc::new(crate::StraceTool),
            memory,
            &auxv,
            &crate::runtime::ZEROED_USER_REGISTERS,
            &mut thread_state,
            &mut executor,
            &global_state,
            None,
            &config,
            &subscriptions,
            handler_signal,
            pending_child_starts,
            crate::bootstrap::TOOL_STACK_TOP,
            Arc::new(AtomicBool::new(false)),
        );
        let syscall = || {
            SyscallRequest::new(libc::SYS_getpid as u64, [0; 6])
                .into_syscall()
                .unwrap()
        };
        // The default `take_unsupported_refusal` answers None, so seeing the
        // refusal proves inject reached the override through the provider.
        assert_eq!(
            futures::executor::block_on(guest.inject(syscall())),
            Err(Errno::ENOSYS)
        );
        assert_eq!(
            Guest::take_unsupported_refusal(&mut guest),
            Some(TEST_REFUSAL)
        );
        assert_eq!(Guest::take_unsupported_refusal(&mut guest), None);
        // A later injection without a refusal replaces nothing stale.
        assert_eq!(futures::executor::block_on(guest.inject(syscall())), Ok(0));
        assert_eq!(Guest::take_unsupported_refusal(&mut guest), None);
        drop(guest);
        assert_eq!(executor.executed, 2);
    }

    #[test]
    fn unresolved_children_refuse_every_nonreturning_injection_before_mutation() {
        let requests = [
            SyscallRequest::new(libc::SYS_execve as u64, [0x100, 0x200, 0x300, 0, 0, 0]),
            SyscallRequest::new(
                libc::SYS_execveat as u64,
                [libc::AT_FDCWD as u64, 0x100, 0x200, 0x300, 0, 0],
            ),
            SyscallRequest::new(libc::SYS_exit as u64, [7, 0, 0, 0, 0, 0]),
            SyscallRequest::new(libc::SYS_exit_group as u64, [8, 0, 0, 0, 0, 0]),
            SyscallRequest::new(libc::SYS_kill as u64, [1, libc::SIGKILL as u64, 0, 0, 0, 0]),
            SyscallRequest::new(
                libc::SYS_tkill as u64,
                [1, libc::SIGKILL as u64, 0, 0, 0, 0],
            ),
            SyscallRequest::new(
                libc::SYS_tgkill as u64,
                [1, 1, libc::SIGKILL as u64, 0, 0, 0],
            ),
        ];
        for thread in [false, true] {
            for request in requests {
                let memory = GuestMemory::new(0, STACK_CAPACITY).unwrap();
                let auxv = [];
                let mut thread_state = ();
                let global_state = crate::StraceLog::default();
                let config = ();
                let subscriptions = Subscription::none();
                let handler_signal = Arc::new(Mutex::new(None));
                let pending_child_starts = Arc::new(Mutex::new(Vec::new()));
                let (start_sender, start_receiver) = std::sync::mpsc::channel();
                let start_gate = ChildStartGate::new(start_sender);
                pending_child_starts.lock().unwrap().push(if thread {
                    PendingChildStart::tool_thread(2, start_gate)
                } else {
                    PendingChildStart::fork_process(2, start_gate)
                });
                let child = std::thread::spawn(move || {
                    assert_eq!(start_receiver.recv().unwrap(), ChildStartCommand::Cancel);
                });
                let mut executor = PermissiveSideEffectingExecutor::default();
                let mut guest = KvmGuest::<crate::StraceTool>::new(
                    Pid::from_raw(1),
                    Pid::from_raw(1),
                    Arc::new(crate::StraceTool),
                    memory,
                    &auxv,
                    &crate::runtime::ZEROED_USER_REGISTERS,
                    &mut thread_state,
                    &mut executor,
                    &global_state,
                    None,
                    &config,
                    &subscriptions,
                    handler_signal.clone(),
                    pending_child_starts.clone(),
                    crate::bootstrap::TOOL_STACK_TOP,
                    Arc::new(AtomicBool::new(false)),
                );
                let result =
                    futures::FutureExt::now_or_never(guest.inject(request.into_syscall().unwrap()));
                assert_eq!(result, Some(Err(Errno::ENOSYS)));
                assert!(handler_signal.lock().unwrap().is_none());
                assert_eq!(executor.state, TailInjectionSideEffects::default());

                let pending = pending_child_starts.lock().unwrap().pop().unwrap();
                let expected = if thread {
                    PendingChildKind::ToolThread(2)
                } else {
                    PendingChildKind::ForkProcess(2)
                };
                assert!(matches!(
                    pending.cancel(),
                    PendingChildCancellation::NewlyCancelled {
                        child,
                        delivery_failed: false
                    } if child == expected
                ));
                child.join().unwrap();
            }
        }

        for started_gate in [false, true] {
            let memory = GuestMemory::new(0, STACK_CAPACITY).unwrap();
            let auxv = [];
            let mut thread_state = ();
            let global_state = crate::StraceLog::default();
            let config = ();
            let subscriptions = Subscription::none();
            let handler_signal = Arc::new(Mutex::new(None));
            let pending_child_starts = Arc::new(Mutex::new(Vec::new()));
            if started_gate {
                let (start_sender, start_receiver) = std::sync::mpsc::channel();
                let start_gate = ChildStartGate::new(start_sender);
                assert_eq!(start_gate.start(), Ok(true));
                assert_eq!(start_receiver.recv().unwrap(), ChildStartCommand::Start);
                pending_child_starts
                    .lock()
                    .unwrap()
                    .push(PendingChildStart::fork_process(2, start_gate));
            }
            let mut executor = PermissiveSideEffectingExecutor::default();
            let mut guest = KvmGuest::<crate::StraceTool>::new(
                Pid::from_raw(1),
                Pid::from_raw(1),
                Arc::new(crate::StraceTool),
                memory,
                &auxv,
                &crate::runtime::ZEROED_USER_REGISTERS,
                &mut thread_state,
                &mut executor,
                &global_state,
                None,
                &config,
                &subscriptions,
                handler_signal,
                pending_child_starts,
                crate::bootstrap::TOOL_STACK_TOP,
                Arc::new(AtomicBool::new(false)),
            );
            let result = futures::FutureExt::now_or_never(
                guest.inject(
                    SyscallRequest::new(libc::SYS_execve as u64, [0x100, 0x200, 0x300, 0, 0, 0])
                        .into_syscall()
                        .unwrap(),
                ),
            );
            assert_eq!(result, Some(Ok(0)));
            assert_eq!(executor.state.address_space_generation, 1);
            assert_eq!(executor.state.completion_callbacks, 1);
        }
    }

    fn assert_tail_injection_rejected_before_execute(
        executor: &mut SideEffectingExecutor,
        request: SyscallRequest,
    ) {
        let memory = GuestMemory::new(0, STACK_CAPACITY).unwrap();
        let auxv = [];
        let mut thread_state = ();
        let global_state = crate::StraceLog::default();
        let config = ();
        let subscriptions = Subscription::none();
        let handler_signal = Arc::new(Mutex::new(None));
        let pending_child_starts = Arc::new(Mutex::new(Vec::new()));
        let mut guest = KvmGuest::<crate::StraceTool>::new(
            Pid::from_raw(1),
            Pid::from_raw(1),
            Arc::new(crate::StraceTool),
            memory,
            &auxv,
            &crate::runtime::ZEROED_USER_REGISTERS,
            &mut thread_state,
            executor,
            &global_state,
            None,
            &config,
            &subscriptions,
            handler_signal.clone(),
            pending_child_starts.clone(),
            crate::bootstrap::TOOL_STACK_TOP,
            Arc::new(AtomicBool::new(false)),
        );
        let syscall = request.into_syscall().unwrap();
        match futures::executor::block_on(drive_handler(
            guest.tail_inject(syscall),
            handler_signal,
            pending_child_starts,
            std::future::pending(),
        )) {
            HandlerOutcome::RuntimeError(Error::Reverie(reverie::Error::Errno(errno))) => {
                assert_eq!(errno, Errno::ENOSYS)
            }
            HandlerOutcome::ParkedFatal(_)
            | HandlerOutcome::ParkedCancelled(_)
            | HandlerOutcome::ParkedRetired(_) => {
                panic!("tail refusal produced unrelated parked outcome")
            }
            HandlerOutcome::RuntimeError(error) => panic!("unexpected tail refusal: {error}"),
            HandlerOutcome::TailInjected { .. } => panic!("tail injection unexpectedly ran"),
            HandlerOutcome::GroupExit(_) => panic!("tail injection unexpectedly exited the group"),
            HandlerOutcome::ThreadCancelled => {
                panic!("tail injection unexpectedly cancelled the thread")
            }
            HandlerOutcome::ThreadRetired => {
                panic!("tail injection unexpectedly retired the thread")
            }
            HandlerOutcome::Returned(_) => panic!("tail injection unexpectedly returned"),
            HandlerOutcome::RunFailed => panic!("unexpected run failure"),
        }
    }

    fn test_process_boundary() -> &'static CompletedSyscallBoundary {
        &CompletedSyscallBoundary::FOR_TEST
    }

    #[test]
    fn signal_hook_tail_injection_is_rejected_before_every_executor_side_effect() {
        let boundary = test_process_boundary();
        let request = SyscallRequest::new(libc::SYS_write as u64, [1, 0x100, 4, 0, 0, 0]);
        assert!(
            !ProcessExecutionContext::SignalBoundary(boundary).tail_injection_allowed(&request)
        );
        assert!(
            ProcessExecutionContext::SyscallBoundary(boundary).tail_injection_allowed(&request)
        );
        assert!(ProcessExecutionContext::Lifecycle.tail_injection_allowed(&request));

        let nonfatal_signal =
            SyscallRequest::new(libc::SYS_kill as u64, [1, libc::SIGUSR1 as u64, 0, 0, 0, 0]);
        assert!(
            ProcessExecutionContext::SignalBoundary(boundary)
                .injected_signal_allowed(&nonfatal_signal)
        );
        assert!(
            !ProcessExecutionContext::Lifecycle.injected_signal_allowed(&nonfatal_signal),
            "a lifecycle callback still lacks a resumable signal frame",
        );

        let requests = [
            SyscallRequest::new(libc::SYS_write as u64, [1, 0x100, 4, 0, 0, 0]),
            SyscallRequest::new(libc::SYS_pipe2 as u64, [0x200, 0, 0, 0, 0, 0]),
            SyscallRequest::new(libc::SYS_fork as u64, [0; 6]),
            SyscallRequest::new(
                libc::SYS_clone as u64,
                [libc::SIGCHLD as u64, 0, 0, 0, 0, 0],
            ),
            SyscallRequest::new(libc::SYS_execve as u64, [0x300, 0, 0, 0, 0, 0]),
            SyscallRequest::new(
                libc::SYS_mmap as u64,
                [
                    0,
                    4096,
                    (libc::PROT_READ | libc::PROT_WRITE) as u64,
                    (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64,
                    (-1_i32) as u64,
                    0,
                ],
            ),
            SyscallRequest::new(libc::SYS_kill as u64, [1, libc::SIGUSR1 as u64, 0, 0, 0, 0]),
            SyscallRequest::new(libc::SYS_exit as u64, [7, 0, 0, 0, 0, 0]),
        ];
        let mut executor = SideEffectingExecutor::default();
        for request in requests {
            assert_tail_injection_rejected_before_execute(&mut executor, request);
        }
        assert_eq!(executor.state, TailInjectionSideEffects::default());
    }

    #[test]
    fn signal_hook_ordinary_nonreturning_injection_is_rejected_before_side_effects() {
        let requests = [
            SyscallRequest::new(libc::SYS_execve as u64, [0x100, 0x200, 0x300, 0, 0, 0]),
            SyscallRequest::new(
                libc::SYS_execveat as u64,
                [libc::AT_FDCWD as u64, 0x100, 0x200, 0x300, 0, 0],
            ),
            SyscallRequest::new(libc::SYS_exit as u64, [7, 0, 0, 0, 0, 0]),
            SyscallRequest::new(libc::SYS_exit_group as u64, [8, 0, 0, 0, 0, 0]),
            SyscallRequest::new(libc::SYS_kill as u64, [1, libc::SIGKILL as u64, 0, 0, 0, 0]),
            SyscallRequest::new(
                libc::SYS_tkill as u64,
                [1, libc::SIGKILL as u64, 0, 0, 0, 0],
            ),
            SyscallRequest::new(
                libc::SYS_tgkill as u64,
                [1, 1, libc::SIGKILL as u64, 0, 0, 0],
            ),
        ];
        let mut executor = SideEffectingExecutor::default();
        for request in requests {
            let boundary = test_process_boundary();
            assert!(
                !ProcessExecutionContext::SignalBoundary(boundary)
                    .ordinary_injection_allowed(&request)
            );
            let memory = GuestMemory::new(0, STACK_CAPACITY).unwrap();
            let auxv = [];
            let mut thread_state = ();
            let global_state = crate::StraceLog::default();
            let config = ();
            let subscriptions = Subscription::none();
            let handler_signal = Arc::new(Mutex::new(None));
            let pending_child_starts = Arc::new(Mutex::new(Vec::new()));
            let mut guest = KvmGuest::<crate::StraceTool>::new(
                Pid::from_raw(1),
                Pid::from_raw(1),
                Arc::new(crate::StraceTool),
                memory,
                &auxv,
                &crate::runtime::ZEROED_USER_REGISTERS,
                &mut thread_state,
                &mut executor,
                &global_state,
                None,
                &config,
                &subscriptions,
                handler_signal.clone(),
                pending_child_starts.clone(),
                crate::bootstrap::TOOL_STACK_TOP,
                Arc::new(AtomicBool::new(false)),
            );
            let result =
                futures::FutureExt::now_or_never(guest.inject(request.into_syscall().unwrap()));
            assert_eq!(result, Some(Err(Errno::ENOSYS)));
            assert!(handler_signal.lock().unwrap().is_none());
            assert!(pending_child_starts.lock().unwrap().is_empty());
            assert_eq!(executor.state, TailInjectionSideEffects::default());
        }

        // Returning injections remain available to a structured hook.
        assert!(
            ProcessExecutionContext::SignalBoundary(test_process_boundary())
                .ordinary_injection_allowed(&SyscallRequest::new(
                    libc::SYS_write as u64,
                    [1, 0x100, 4, 0, 0, 0],
                ))
        );
        assert!(
            ProcessExecutionContext::SignalBoundary(test_process_boundary())
                .ordinary_injection_allowed(&SyscallRequest::new(
                    libc::SYS_kill as u64,
                    [1, libc::SIGUSR1 as u64, 0, 0, 0, 0],
                ))
        );
    }

    #[test]
    fn hidden_scratch_commit_initializes_physical_bytes_without_exposing_tool_access() {
        let memory = GuestMemory::new(0, TOOL_STACK_TOP as usize).unwrap();
        expose_tool_scratch(&memory, TOOL_STACK_TOP).unwrap();
        memory.enable_user_access();
        hide_tool_scratch(&memory, TOOL_STACK_TOP).unwrap();
        let checked_out = Arc::new(AtomicBool::new(false));
        let mut stack = KvmStack::new(memory.clone(), TOOL_STACK_TOP, checked_out.clone());
        let address = stack.push(0x1122_3344_u32);
        assert!(stack.read_value(address).is_err());
        let guard = stack.commit().unwrap();
        let mut bytes = [0; 4];
        memory
            .read_raw(address.as_raw() as u64, &mut bytes)
            .unwrap();
        assert_eq!(bytes, 0x1122_3344_u32.to_ne_bytes());
        assert!(memory.user().read_value(address).is_err());
        assert_eq!(
            memory.reservation_kind(TOOL_STACK_TOP - TOOL_STACK_SIZE),
            Some(RegionKind::ToolScratch)
        );
        assert!(checked_out.load(Ordering::SeqCst));
        drop(guard);
        assert!(!checked_out.load(Ordering::SeqCst));
    }

    #[test]
    fn user_copy_stack_forwarder_enforces_permissions_and_exact_prefix() {
        for accessible in [false, true] {
            for (offset, copied) in [(4096, 0), (4093, 3), (0, 8)] {
                let memory = GuestMemory::new(0, TOOL_STACK_TOP as usize).unwrap();
                let base = TOOL_STACK_TOP - 8192;
                memory.write_raw(base, &[0xa5; 8192]).unwrap();
                memory.map_user_permissions(base, 8192, true, true).unwrap();
                memory
                    .map_user_permissions(base + 4096, 4096, accessible, false)
                    .unwrap();
                memory.enable_user_access();
                let checked_out = Arc::new(AtomicBool::new(false));
                let mut stack = KvmStack::new(memory.clone(), TOOL_STACK_TOP, checked_out.clone());
                let address = AddrMut::from_raw((base + offset) as usize).unwrap();
                assert_eq!(
                    stack.write_with_user_access(address, b"12345678"),
                    if copied == 0 {
                        Err(Errno::EFAULT)
                    } else {
                        Ok(copied)
                    }
                );
                assert_eq!(
                    stack.write_with_user_access(AddrMut::from_raw(usize::MAX).unwrap(), &[]),
                    Ok(0)
                );
                let mut actual = [0; 8192];
                memory.read_raw(base, &mut actual).unwrap();
                let mut expected = [0xa5; 8192];
                expected[offset as usize..offset as usize + copied]
                    .copy_from_slice(&b"12345678"[..copied]);
                assert_eq!(actual, expected);
                drop(stack);
                assert!(!checked_out.load(Ordering::SeqCst));
            }
        }
    }

    #[test]
    fn stack_commits_to_shared_guest_memory() {
        let memory = GuestMemory::new(0, TOOL_STACK_TOP as usize).unwrap();
        let checked_out = Arc::new(AtomicBool::new(false));
        let mut stack = KvmStack::new(memory.clone(), TOOL_STACK_TOP, checked_out.clone());
        let address = stack.push(0x1122_3344_u32);
        let guard = stack.commit().unwrap();

        let value = memory.read_value(address).unwrap();
        assert_eq!(value, 0x1122_3344_u32);
        assert!(checked_out.load(Ordering::SeqCst));

        drop(guard);
        assert!(!checked_out.load(Ordering::SeqCst));
    }

    #[test]
    fn dropping_uncommitted_stack_releases_checkout() {
        let memory = GuestMemory::new(0, TOOL_STACK_TOP as usize).unwrap();
        let checked_out = Arc::new(AtomicBool::new(false));

        drop(KvmStack::new(
            memory.clone(),
            TOOL_STACK_TOP,
            checked_out.clone(),
        ));
        assert!(!checked_out.load(Ordering::SeqCst));

        drop(KvmStack::new(memory, TOOL_STACK_TOP, checked_out));
    }

    #[test]
    fn failed_stack_commit_releases_checkout() {
        let memory = GuestMemory::new(0, TOOL_STACK_TOP as usize).unwrap();
        let checked_out = Arc::new(AtomicBool::new(false));
        let mut stack = KvmStack::new(memory.clone(), TOOL_STACK_TOP, checked_out.clone());
        stack.writes.push((memory.guest_end(), vec![0]));

        assert!(matches!(stack.commit(), Err(Errno::EFAULT)));
        assert!(!checked_out.load(Ordering::SeqCst));

        drop(KvmStack::new(memory, TOOL_STACK_TOP, checked_out));
    }

    #[test]
    fn guest_threads_use_disjoint_tool_stacks() {
        let memory = GuestMemory::new(0, BOOT_RESERVED_END as usize).unwrap();
        let first_top = thread_tool_stack_top(0);
        let second_top = thread_tool_stack_top(1);
        let first_checked_out = Arc::new(AtomicBool::new(false));
        let second_checked_out = Arc::new(AtomicBool::new(false));

        expose_tool_scratch(&memory, first_top).unwrap();
        expose_tool_scratch(&memory, second_top).unwrap();
        let mut first = KvmStack::new(memory.clone(), first_top, first_checked_out.clone());
        let mut second = KvmStack::new(memory.clone(), second_top, second_checked_out.clone());
        let first_address = first.push(0x1122_3344_u32);
        let second_address = second.push(0x5566_7788_u32);
        let first_guard = first.commit().unwrap();
        let second_guard = second.commit().unwrap();

        assert_ne!(first_address, second_address);
        assert_eq!(memory.read_value(first_address).unwrap(), 0x1122_3344_u32);
        assert_eq!(memory.read_value(second_address).unwrap(), 0x5566_7788_u32);
        assert!(first_checked_out.load(Ordering::SeqCst));
        assert!(second_checked_out.load(Ordering::SeqCst));

        hide_tool_scratch(&memory, first_top).unwrap();
        assert!(!memory.user_range_is_mapped(tool_stack_bottom(first_top), TOOL_STACK_SIZE));
        assert!(memory.user_range_is_mapped(tool_stack_bottom(second_top), TOOL_STACK_SIZE));

        drop(first_guard);
        drop(second_guard);
        hide_tool_scratch(&memory, second_top).unwrap();
    }

    #[test]
    #[should_panic(expected = "cannot retrieve a KVM guest stack while its previous guard is live")]
    fn same_thread_stack_checkout_still_panics() {
        let memory = GuestMemory::new(0, TOOL_STACK_TOP as usize).unwrap();
        let checked_out = Arc::new(AtomicBool::new(false));
        let _first = KvmStack::new(memory.clone(), TOOL_STACK_TOP, checked_out.clone());

        let _second = KvmStack::new(memory, TOOL_STACK_TOP, checked_out);
    }
}

#[cfg(test)]
#[path = "terminal_runtime_tests.rs"]
mod terminal_tests;

#[cfg(test)]
#[path = "child_exit_runtime_tests.rs"]
mod child_exit_tests;

#[cfg(test)]
#[path = "runtime/failure_tests.rs"]
#[allow(clippy::disallowed_methods, reason = "tests may make threads freely")]
mod failure_tests;

#[cfg(test)]
#[path = "process_alarm_runtime_tests.rs"]
mod process_alarm_tests;

#[cfg(test)]
#[path = "captured_write_runtime_tests.rs"]
mod captured_write_tests;

#[cfg(test)]
#[path = "descriptor_status_runtime_tests.rs"]
mod descriptor_status_tests;

#[cfg(test)]
#[path = "signal_sets_runtime_tests.rs"]
mod signal_sets_tests;

#[cfg(test)]
#[path = "link_path_runtime_tests.rs"]
mod link_path_tests;

#[cfg(test)]
#[path = "memory_map_runtime_tests.rs"]
mod memory_map_tests;

#[cfg(test)]
mod callback_completion_tests;

#[cfg(test)]
mod exec_cancellation_tests;

#[cfg(test)]
mod signal_cleanup_completion_tests;

#[cfg(test)]
mod consuming_panic_tests;

#[cfg(test)]
mod worker_execution_panic_tests;

#[cfg(test)]
mod entry_owner_tests;

#[cfg(test)]
#[allow(clippy::disallowed_methods, reason = "tests may make threads freely")]
mod callback_context_tests;

#[cfg(test)]
mod entry_operation_tests;

#[cfg(test)]
mod exit_descriptor_tests;

#[cfg(test)]
#[path = "runtime/parent_death_tests.rs"]
mod parent_death_tests;

#[cfg(test)]
#[path = "runtime/signal_return_start_tests.rs"]
mod signal_return_start_tests;

#[cfg(test)]
#[path = "runtime/process_plan_tests.rs"]
mod process_plan_tests;

#[cfg(test)]
#[path = "runtime/segment_slot_tests.rs"]
mod segment_slot_tests;

#[cfg(test)]
#[path = "runtime/group_exit_call_tests.rs"]
mod group_exit_call_tests;

#[cfg(test)]
#[path = "runtime/replaced_image_result_tests.rs"]
mod replaced_image_result_tests;
