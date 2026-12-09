/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The API that a Reverie tool (client) should implement.
//!
//! Reverie tools consist of two portions: the global and local (per-guest
//! thread) instrumentation, though in some backends these will execute in the
//! same process.

use async_trait::async_trait;
use reverie_syscalls::RawSyscall;
use reverie_syscalls::Syscall;
use reverie_syscalls::Sysno;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::ConnectionIdentity;
use crate::ExitStatus;
use crate::Pid;
use crate::Signal;
use crate::SignalEvent;
use crate::Subscription;
use crate::Tid;
use crate::error::Errno;
use crate::error::Error;
use crate::guest::Guest;
use crate::rdtsc::Rdtsc;
use crate::rdtsc::RdtscResult;

/// Static stream role of a Tool, independent of mutable run configuration.
///
/// This pure declaration is not serialized. A composing Tool must explicitly
/// propagate its inner role; absence of a declaration is not a plain stream.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ToolStreamRole {
    /// The stream contract is not known.
    #[default]
    Unknown,
    /// No binary recording or replay stream is interpreted.
    Plain,
    /// Produces a binary stream.
    BinaryRecord,
    /// Interprets a binary stream.
    BinaryReplay,
}

/// How an opted-in compute region handles a completed imprecise timer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum ComputeRegionTimerPolicy {
    /// Timer delivery closes the region before the ordinary timer callback.
    #[default]
    OrdinaryCallbacks,
    /// Report stopped progress without closing the region. Precise timers
    /// still close the region and invoke the ordinary timer callback. Ptrace
    /// requires overflow records so disregarded stops preserve timer requests.
    RetainedImprecisePolls,
}

/// Progress at an actual stopped task, including every counted branch.
///
/// The notification may be arbitrarily late. Neither its arrival nor its
/// observed clock is a repeatable instruction boundary. This value grants no
/// authority to resume the task or to execute an effect in another task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComputeRegionProgress {
    clock: u64,
    minimum: u64,
}

impl ComputeRegionProgress {
    /// Construct a report from a backend's stopped continuous counter and the
    /// active imprecise request's minimum. Tool callers do not authenticate
    /// stopped custody by constructing a copy of this report.
    pub fn from_backend(clock: u64, minimum: u64) -> Self {
        Self { clock, minimum }
    }

    /// The full continuous counter at the actual stop, in `Guest::read_clock`
    /// units. It is not truncated to the requested minimum.
    pub fn clock(self) -> u64 {
        self.clock
    }

    /// The imprecise request's minimum counter value, not its actual stop.
    pub fn minimum(self) -> u64 {
        self.minimum
    }
}

/// The full continuous counter at an observable stopped endpoint.
///
/// The backend captures this after its counter switch-out requirement and
/// before invoking Arrived. Constructing a report does not establish stopped
/// custody; the backend retains that custody across the callback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComputeRegionEndpoint {
    clock: u64,
    seccomp: Option<ComputeRegionSyscall>,
}

/// Description of an original syscall-entry stop, not execution authority.
///
/// The backend retains its original stopped generation and checks the actual
/// kernel entry again before dispatching the original syscall. Copying this
/// value, or its local boundary ordinal, cannot preserve that custody. Pointer
/// arguments describe addresses, not a snapshot or proof of immutable memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComputeRegionSyscall {
    boundary: u64,
    request: crate::native_syscall::NativeSyscallRequest,
    instruction_pointer: u64,
    stack_pointer: u64,
}

impl ComputeRegionSyscall {
    /// Construct copied facts from a backend-owned, checked seccomp stop.
    /// This does not itself establish custody or grant execution permission.
    pub fn from_backend(
        boundary: u64,
        request: crate::native_syscall::NativeSyscallRequest,
        instruction_pointer: u64,
        stack_pointer: u64,
    ) -> Self {
        Self {
            boundary,
            request,
            instruction_pointer,
            stack_pointer,
        }
    }

    /// Backend-local correlation ordinal, never scheduling priority or time.
    pub fn boundary(self) -> u64 {
        self.boundary
    }

    /// Actual audit ABI, untruncated number and six raw arguments.
    pub fn request(self) -> crate::native_syscall::NativeSyscallRequest {
        self.request
    }

    /// Kernel-reported instruction pointer at the original entry.
    pub fn instruction_pointer(self) -> u64 {
        self.instruction_pointer
    }

    /// Kernel-reported stack pointer at the original entry.
    pub fn stack_pointer(self) -> u64 {
        self.stack_pointer
    }
}

impl ComputeRegionEndpoint {
    /// Construct a report from the backend's authentic stopped counter.
    /// No original seccomp entry is asserted by this constructor.
    pub fn from_backend(clock: u64) -> Self {
        Self {
            clock,
            seccomp: None,
        }
    }

    /// Attach an original seccomp entry whose custody the backend retains
    /// across this callback and checks again before original syscall dispatch.
    pub fn from_backend_seccomp(clock: u64, seccomp: ComputeRegionSyscall) -> Self {
        Self {
            clock,
            seccomp: Some(seccomp),
        }
    }

    /// Every counted branch at the endpoint, in `Guest::read_clock` units.
    pub fn clock(self) -> u64 {
        self.clock
    }

    /// Some only for an authenticated original seccomp entry. Other endpoint
    /// causes, including signals, instruction traps and lifecycle stops, are
    /// None and grant no original-syscall classification.
    pub fn seccomp(self) -> Option<ComputeRegionSyscall> {
        self.seccomp
    }
}

/// Resume the same compute region with another physical polling backstop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ComputeRegionResume {
    /// Request another imprecise notification after this positive number of
    /// counter ticks. This does not reset the continuous counter.
    AfterRcbs(std::num::NonZeroU64),
}

/// A genuine signal-delivery stop inside an open retained compute region.
///
/// These are the original kernel siginfo bytes, before an ordinary signal
/// callback can replace them. Constructing a report does not itself establish
/// stopped custody; the backend owns that custody across the callback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComputeRegionSignal {
    signal: i32,
    info: [u8; crate::SIGNAL_INFO_SIZE],
}

impl ComputeRegionSignal {
    /// Construct the report from a backend's actual signal-delivery stop.
    pub fn from_backend(signal: i32, info: [u8; crate::SIGNAL_INFO_SIZE]) -> Self {
        Self { signal, info }
    }

    /// The signal reported by this stop.
    pub fn signal(&self) -> i32 {
        self.signal
    }

    /// The unmodified kernel siginfo read at this stop.
    pub fn info(&self) -> &[u8; crate::SIGNAL_INFO_SIZE] {
        &self.info
    }
}

/// Whether an actual signal stop is an observable compute-region endpoint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum ComputeRegionSignalAction {
    /// Close the region, then report the ordinary signal callback as usual.
    #[default]
    Observable,
    /// Suppress a notification the Tool has proved carries no guest effect.
    /// Keep the same region and its continuous counter and timer request.
    SuppressTransport,
}

/// Whether code running in the observed address space creates execution only
/// through the backend's managed runtime.
///
/// This is a maintained contract, not a census of the threads currently alive.
/// It covers the Tool and its inner Tools, constructors, callbacks, codecs,
/// destructors, installed hooks, FFI, and dependencies. Controller workers in a
/// separate address space are outside this contract. A backend must separately
/// establish its own runtime's executor membership and lifecycle authority.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum NativeMmOwnership {
    /// No guarantee is available. This is the default for arbitrary Tools.
    #[default]
    Unavailable,
    /// Code in the observed address space creates no unreported native executor
    /// or kernel worker sharing that address space. Any executor creation must
    /// use a managed path that withdraws capture eligibility before attempting
    /// the birth, including an attempt that subsequently fails.
    ///
    /// An implementation must reconsider this declaration when its dependency,
    /// feature, hook, or FFI construction changes. It does not authorize capture
    /// by itself, nor promise that ordinary guest programs are single-threaded.
    ManagedRuntimeOnly,
}

/// Who owns a guest thread: the single axis that governs *both* how the thread
/// executes *and* who owns its thread-synchronization primitives (`futex`,
/// `CLONE_CHILD_CLEARTID`).
///
/// These two concerns must never disagree. If a thread executes under the Tool
/// (registered in the Tool's scheduler) while its `futex` is serviced by the
/// host — or vice versa — a `pthread_join` deadlocks: the joiner's `FUTEX_WAIT`
/// waits in one domain while the exiting thread's `CLEARTID` wake fires in the
/// other, so the wake never reaches the waiter. Collapsing both concerns onto
/// this single enum makes that split-brain state *unrepresentable*: a thread is
/// either wholly `Tool`-owned or wholly `Host`-owned, never half of each.
///
/// A backend that runs child threads (e.g. the KVM backend, where each guest
/// thread runs on its own vCPU) selects the ownership for a tool's threads from
/// [`Tool::thread_ownership`] and uses the *same* value to decide (a) whether to
/// drive the thread through the Tool loop and (b) whether its `futex` routes to
/// the Tool. Backends that do not run child threads (e.g. ptrace, which already
/// routes every subscribed `futex` to the Tool) may ignore this value.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Default,
    Serialize,
    serde::Deserialize
)]
pub enum ThreadOwnership {
    /// The Tool owns the thread: it is driven through the Tool loop (so the Tool
    /// observes every one of its syscalls and schedules it) and its `futex` /
    /// `CLEARTID` synchronization is serviced by the Tool. This is the safe,
    /// "follow children" default — it matches the golden ptrace backend, where
    /// the Tool (Detcore) owns every futex and no thread synchronization touches
    /// the host. Determinism can only be guaranteed for `Tool`-owned threads.
    #[default]
    Tool,
    /// The host owns the thread: it runs uninstrumented on the backend's direct
    /// execution personality and its `futex` / `CLEARTID` synchronization uses
    /// real host futex words.
    ///
    /// This is the `unmonitored_` opt-out. It is internally consistent (host
    /// execution + host futex, so it does not by itself deadlock a join), but it
    /// is a determinism/coverage hazard, **not** a correctness shortcut:
    ///
    /// * The Tool never sees the thread's syscalls, so it cannot sanitize,
    ///   record, or schedule them — determinism is **not** guaranteed for it or
    ///   for anything ordered against it.
    /// * Mixing `Host`-owned threads into a tool that expects to schedule the
    ///   whole thread group (e.g. Detcore) breaks that tool's model.
    ///
    /// It is deliberately not named `unsafe_`: it cannot cause undefined
    /// behavior, only nondeterminism and missed instrumentation.
    Host,
}

impl ThreadOwnership {
    /// Whether a thread with this ownership executes under the Tool loop (as
    /// opposed to the backend's direct host execution personality).
    pub fn executes_on_tool(self) -> bool {
        matches!(self, ThreadOwnership::Tool)
    }

    /// Whether a thread with this ownership executes on the backend's direct
    /// host execution personality (as opposed to the Tool loop). The exact
    /// inverse of [`Self::executes_on_tool`].
    pub fn executes_on_host(self) -> bool {
        matches!(self, ThreadOwnership::Host)
    }

    /// Whether the thread's `futex` / `CLEARTID` synchronization is serviced by
    /// the host rather than the Tool. This is the exact inverse of
    /// [`Self::executes_on_tool`]; the two are derived from the same value so
    /// execution and synchronization ownership can never disagree.
    pub fn futex_is_host_owned(self) -> bool {
        matches!(self, ThreadOwnership::Host)
    }
}

/// The global half of a complete Reverie tool.
///
/// One global instance of this type will exist at runtime (singleton). This
/// global state is shared by the tool across the whole process tree being
/// instrumented.
#[async_trait]
pub trait GlobalTool: Send + Sync + Default {
    /// The message to send to the global tool.
    type Request: Serialize + DeserializeOwned + Send;

    /// The result of sending the message.
    type Response: Serialize + DeserializeOwned + Send;

    /// Static, read-only configuration data that is available everywhere the
    /// tool runs code.
    type Config: Serialize + DeserializeOwned + Send + Sync + Clone + Default;

    /// Initialize the tool, allocating the global state.
    async fn init_global_state(_cfg: &Self::Config) -> Self {
        Default::default()
    }

    /// Install the backend-owned local input registry before guest creation.
    /// The handle is never part of Config, RPC, or serialized thread state.
    fn install_reserved_input_control(
        &mut self,
        _control: crate::reserved_input::ReservedInputControl,
    ) -> Result<(), Error> {
        Ok(())
    }

    /// Observe a native task incarnation before logical retirement can name it.
    /// Called synchronously outside all registry locks.
    fn on_reserved_input_task(
        &self,
        _task: crate::reserved_input::InputTaskRegistration,
    ) -> Result<(), Error> {
        Ok(())
    }

    /// Admit physical initial facts before callbacks can expose a target image.
    /// The default does not certify an environment for private input.
    fn admit_reserved_input_initial_state(
        &self,
        _facts: &crate::reserved_input::InputNativeFacts,
    ) -> Result<crate::reserved_input::InputAdmission, Error> {
        Ok(crate::reserved_input::InputAdmission::Unqualified(
            crate::reserved_input::InputUnavailable::new("input-native-state-not-admitted"),
        ))
    }

    /// Observe actual target-image setup, including unsuccessful qualification.
    /// A launch bootstrap is not a target image. No default or Drop path emits it.
    fn on_reserved_input_setup(
        &self,
        _receipt: crate::reserved_input::InputSetupReceipt,
    ) -> Result<(), Error> {
        Ok(())
    }

    /// Offer the actual launcher-created input before sharing this run's global
    /// state or starting any guest hook. The default does not need the binding.
    ///
    /// The launcher prepares this temporary read-end lease before global-state
    /// initialization, so installing it introduces no fallible startup work.
    /// A Tool that uses it consumes the
    /// binding only for the registered root's initial image, validating the
    /// installed endpoint before marking its open-file description. It must not
    /// grant the fact to inherited/unknown FIFOs or later reconnects, and must
    /// release the lease at that handoff (or startup failure), not at run end.
    fn install_inherited_input(&mut self, _input: crate::InheritedInputLease) {}

    /// Install launcher-owned capture accounting before the first guest hook.
    /// Only an external controller may retain this handle. Capture authority is
    /// enabled only when existing containment performs whole-run cleanup;
    /// disabled accounting retains refusals without authorizing capture.
    /// Default Tools do not use it. See [`crate::MappingCaptureRun`].
    /// This capability does not certify the controller's filesystem context.
    /// A Tool reading path-rendered procfs views must independently authenticate
    /// an equal target/reader root and mount namespace and ensure that no
    /// controller callback or shared-FS executor changes that context during
    /// the synchronous read. Endpoint equality alone does not exclude ABA.
    fn install_mapping_capture_run(&mut self, _run: crate::MappingCaptureRun) {}

    /// Install one run-scoped backend capability before the first guest hook.
    /// The default preserves backend-owned selection. A Tool may reject a
    /// missing capability here. A Tool whose
    /// [`Tool::requires_signal_control`] holds need not: reverie-kvm refuses
    /// that run with `EINVAL` when it offered a control and this did not
    /// return `ToolControlled`, and with `ENOSYS`, before asking, when it has
    /// no control to offer.
    ///
    /// `ToolControlled` is valid only when `control` is `Some`: a backend
    /// refuses a run whose Tool claims control of a capability it did not
    /// receive.
    fn install_backend_signal_control(
        &self,
        _control: Option<crate::BackendSignalControl>,
    ) -> Result<crate::BackendSignalControlMode, Error> {
        Ok(crate::BackendSignalControlMode::Unchanged)
    }

    /// Whether this run observes signal dequeues through
    /// [`Tool::handle_signal_dequeue`], given the mode that
    /// [`Self::install_backend_signal_control`] returned.
    ///
    /// The backend asks only when [`Tool::may_observe_signal_dequeues`]
    /// admitted observation for the run's configuration, and enables
    /// observation only when both answers are `true`. It asks after
    /// installation, once for each process it starts, so the answer must
    /// depend only on `mode` and on state fixed before installation returned.
    /// The default observes whenever the configuration admitted it, whatever
    /// the mode.
    fn observe_signal_dequeues(&self, _mode: crate::BackendSignalControlMode) -> bool {
        true
    }

    /// Whether the backend may skip a user-return boundary at which nothing
    /// could be delivered, without calling
    /// [`Self::authorize_backend_signal_boundary`]. Such a boundary is one
    /// where the task holds no reserved permit and the backend's own state
    /// shows no pending signal that the task's mask leaves unblocked, no
    /// recorded dequeue or dequeue failure to report, no signalfd readiness to
    /// refresh, and no parked ledger. A skipped boundary also has no
    /// [`Self::on_backend_signal_boundary`] receipt.
    ///
    /// Return `true` only if authorization never publishes a signal or
    /// otherwise changes what that boundary would select, and if the Tool
    /// does not depend on being asked at every boundary; the answer must not
    /// change during a run. The default `false` authorizes every boundary.
    fn skip_empty_signal_boundaries(&self) -> bool {
        false
    }

    /// Authorize the current real user-return boundary. The backend calls
    /// this outside signal locks; host callback arrival is not authorization.
    /// See [`Self::skip_empty_signal_boundaries`] for the boundaries a Tool
    /// may let the backend skip.
    fn authorize_backend_signal_boundary(
        &self,
        _task: crate::SignalTaskIdentity,
    ) -> Result<Option<crate::SignalDeliveryPermit>, Error> {
        Ok(None)
    }

    /// Consume a real signal boundary before user entry. This hook must retain
    /// ownership across cancellation; it is not an ordinary grant or syscall.
    async fn on_backend_signal_boundary(
        &self,
        _receipt: crate::SignalBoundaryReceipt,
    ) -> Result<(), Error> {
        Ok(())
    }

    /// Reports final process cleanup after the leader has joined every guest
    /// thread and released their descriptor references, including its own.
    /// Only a backend offering `BackendSignalControl` sends this callback. A
    /// Tool may retain a fence awaiting it only with that capability installed
    /// in `ToolControlled` mode; a backend offering that mode must complete the
    /// callback after successful process retirement. A terminal boundary receipt
    /// can establish this fence and must remain able to cancel peer RPCs.
    /// The fence then keeps other processes from observing host-timed EOF.
    ///
    /// There need not be a preceding terminal boundary receipt: synchronous
    /// hardware faults can terminate a process without a delivery permit.
    /// Consumers must distinguish an exact known process with no outstanding
    /// controlled boundary from an early callback for a still-pending boundary.
    /// This notification alone does not order an otherwise unfenced exit.
    ///
    /// KVM emits this once from a successfully retired process leader, before
    /// its consuming hooks or joins of independent child processes. It is not
    /// a child-wait publication or an ordinary scheduling request. The callback
    /// must settle its exact process generation synchronously and must not wait
    /// for guest progress. A backend failure ends the run instead of emitting
    /// a successful retirement notification.
    fn on_backend_process_retired(&self, _event: BackendProcessRetirement) -> Result<(), Error> {
        Ok(())
    }

    /// Reports that guest process `pid` has physically left the host, for a
    /// backend whose process exits complete asynchronously
    /// ([`crate::BackendCapabilities::process_exits_complete_asynchronously`]),
    /// or that the kernel has published `pid`'s exit to its guest parent, for a
    /// backend that reports child-exit publication
    /// ([`crate::BackendCapabilities::reports_child_exit_publication`]: under
    /// ptrace, right after the tracer consumes the final wait status of an
    /// ordinary, initialized process leader; see that capability for the
    /// processes it does not cover). The backend calls it once per process,
    /// after the kernel has published the exit to the parent, and possibly
    /// before the tool has granted that process's exit. It must not wait for
    /// guest progress.
    fn on_backend_process_exited(&self, _pid: i32) {}

    /// The guest processes whose exit the tool has granted and whose physical
    /// exit has not been reported through
    /// [`GlobalTool::on_backend_process_exited`] yet. A backend whose process
    /// exits complete asynchronously reads it from a watchdog, to notice an
    /// exit that never completes. It must not wait for guest progress.
    fn backend_pending_process_exits(&self) -> Vec<i32> {
        Vec::new()
    }

    /// Receive a (potentially) inter-process upcall on the global state object.
    /// This intended to be IPC, inter-process communication, in some backends,
    /// and a local method call in others, but never truly a communication
    /// between different machines.
    ///
    /// It receives a shared reference to the global state object, which must
    /// manage its own synchronization.
    ///
    /// On a fatal KVM or ordinary-ptrace run failure, an in-flight Tool callback and its inline
    /// RPC future may be dropped at any await point. RPC implementations must
    /// leave shared state safe for concurrent consuming cleanup when dropped;
    /// a normal response is not manufactured to complete the abandoned RPC.
    /// The terminal transition in `report_backend_failure` must also make
    /// cleanup possible for requests that were admitted but did not complete.
    async fn receive_rpc(&self, _from: Tid, _message: Self::Request) -> Self::Response;

    /// [`GlobalTool::receive_rpc`] for a request that arrived on a connection
    /// whose opening process the transport identified, for a coordinator that
    /// asked for that (`reverie_rpc_transport::RpcServer::require_connection_identity`).
    /// `identity` names the process that opened the connection; see
    /// [`ConnectionIdentity`] for what it does and does not prove.
    ///
    /// The default ignores `identity` and forwards to
    /// [`GlobalTool::receive_rpc`], so a tool that does not use it behaves as
    /// before.
    async fn receive_rpc_with_identity(
        &self,
        from: Tid,
        message: Self::Request,
        _identity: ConnectionIdentity,
    ) -> Self::Response {
        self.receive_rpc(from, message).await
    }

    /// Reports a fatal backend failure before cleanup can wait on another Tool
    /// callback. This is a failed run, not a guest exit, signal, or RPC reply.
    /// Implementations must finish their terminal transition synchronously,
    /// including making concurrent consuming cleanup safe, before returning.
    /// Complete that transition before waking any failure subscriber. Several
    /// workers may report distinct errors in one run, so this method must be
    /// idempotent and preserve the first terminal cause. It must not wait for
    /// Tool callbacks or physical worker joins that depend on that transition.
    fn report_backend_failure(&self, _event: BackendFailure) {}

    /// Called by a backend that holds guest thread `exit.tid` at its exit stop
    /// while the thread's whole process is exiting because of a signal whose
    /// default action dumps core, before the thread is released to finish
    /// exiting. The kernel has already made the fatal decision and its own
    /// core dump step is over, so the thread's exit status cannot change.
    ///
    /// The thread's memory is normally still mapped and may be read through
    /// `/proc/<tid>/mem`, but holding the thread does not keep it there. The
    /// kernel's OOM reaper, any process that calls `process_mrelease` on the
    /// dying process, or anything that ends the exit stop early can unmap it
    /// before or during the call, including after the backend's last
    /// successful register read, and a process outside the thread group that
    /// shares the address space can keep writing to it. A read can therefore fail, come back short, or
    /// return pages that were reaped or are being changed. A consumer must
    /// treat unavailable or partial memory as a normal outcome and keep
    /// whatever it got rather than fail.
    ///
    /// The call is per thread: each thread of the dying process reaches its
    /// own exit stop, in host order, so one process death can produce several
    /// calls. At most one of them has `exit.dumping` set: the thread that
    /// took the signal, when the kernel ran its core dump step. A thread that
    /// ends with a core-dumping signal number but without a process-wide
    /// fatal signal, such as one killed by `SECCOMP_RET_KILL_THREAD` while
    /// its process lives on, is not offered.
    ///
    /// Delivery is best effort. A death is not offered when the backend never
    /// holds the thread at a readable exit stop, for example when the stop has
    /// already been advanced, the registers or `/proc/<tid>/stat` cannot be
    /// read, the root dies during backend initialization, or the thread is
    /// reaped as a zombie.
    ///
    /// The call runs synchronously on the backend's tracing thread, which
    /// drives every guest task, so its host time stalls the whole guest tree.
    /// It can come after `report_backend_failure`, when `exit.deadline` names
    /// the instant by which cleanup must finish. The method must be bounded,
    /// must not panic, must not wait for guest progress, and must not modify
    /// the guest. The default does nothing. Only the ptrace backend calls it.
    fn on_fatal_signal_exit(&self, _exit: &FatalSignalExit) {}

    /// Receives an access that a hardware watchpoint caught
    /// ([`Guest::set_watchpoints`](crate::Guest::set_watchpoints)). Hits of
    /// one thread arrive in the order the thread made the accesses.
    ///
    /// The call runs synchronously on the tracing thread of the accessing
    /// thread while that thread is stopped, between two of its instructions,
    /// so its host time stalls the guest. Hits of different threads can be
    /// reported at the same time on different tracing threads, so their order
    /// across threads is the host's unless the Tool runs one guest thread at
    /// a time ([`Tool::enforces_serialized_execution`](crate::Tool::enforces_serialized_execution));
    /// the method must be safe to call concurrently. It is not a Tool
    /// callback: nothing is injected, no request is sent and the guest is not
    /// modified. The method must be bounded, must not panic, must not wait
    /// for guest progress and must not take a lock that a Tool callback holds
    /// across an `await`; the default does nothing. Only the ptrace backend
    /// calls it.
    ///
    /// [`WatchHit::sigtrap`](crate::WatchHit::sigtrap) says whether the hit's
    /// SIGTRAP may have changed the guest's SIGTRAP mask bit or action.
    ///
    /// The hit's stop is one the Tool does not observe, so the thread's
    /// timer event is finished as it would have been without it, where
    /// [`Guest::watch_hits_keep_timer_events`](crate::Guest::watch_hits_keep_timer_events)
    /// holds.
    fn on_watchpoint_hit(&self, _hit: &crate::WatchHit) {}

    /// Waits until this run cannot continue faithfully. Each call must subscribe
    /// independently: multiple Tool callbacks and the scheduler may be waiting.
    /// The default preserves Tools that do not own a scheduler.
    /// Returning allows the backend to drop in-flight callbacks, including
    /// `receive_rpc`, and proceed to consuming exit hooks. Shared state must
    /// already support that cleanup; returning is not an ordinary RPC reply.
    /// A backend may poll the returned future again only after the waker it
    /// was last polled with fires (the ptrace backend does, and so does the
    /// KVM backend's kept callback failure wait), so a pending future must
    /// arrange that wake rather than rely on being polled again for another
    /// reason.
    async fn wait_for_backend_failure(&self) {
        std::future::pending::<()>().await
    }

    /// Reports that a backend observed a child transition and committed its
    /// waitability for the parent process.
    ///
    /// Backends that model child lifecycle outside the host kernel should
    /// invoke this at that boundary rather than inferring state from signal
    /// delivery. Backends whose host kernel owns child waitability may retain
    /// the default no-op.
    ///
    /// KVM polls this callback through its first suspension before making the
    /// status visible to a parent wait. A Tool-controlled signal scheduler must
    /// commit its publication or suppression decision in that synchronous
    /// prefix: it must neither reach an `.await` nor otherwise block on parent
    /// progress. The backend may already be holding a concurrent parent wait
    /// across the whole prefix, so waiting for that parent would deadlock.
    /// Work after that admission point may await parent progress; the backend
    /// retains and finishes the same pinned future after publishing waitability.
    /// If that synchronous prefix makes a concurrent parent runnable, the
    /// backend fences its wait until publication completes; the parent cannot
    /// observe the callback decision while still receiving a no-child-ready
    /// result.
    ///
    /// No callback is emitted when the exact parent generation is already
    /// terminal. Such a child is run-teardown state rather than a new waitable
    /// transition, and the backend auto-reaps its status. A terminal transitive
    /// ancestor does not suppress a child event while the direct parent remains
    /// logically live; that parent retains its exact wait semantics.
    /// For a live parent, callback admission only controls when waitability is
    /// exposed. It does not reap the backend status: a Tool-controlled wait must
    /// still be injected into the Guest before Tool shadow state is consumed.
    async fn on_backend_child_wait_event(
        &self,
        _event: BackendChildWaitEvent,
    ) -> Result<(), Error> {
        Ok(())
    }
}

/// Final descriptor cleanup and worker joins for one exact process lifetime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BackendProcessRetirement {
    /// Process identity retained after its last live task has retired.
    pub process: crate::SignalProcessId,
    /// Authoritative process status after all guest threads have exited.
    pub status: ExitStatus,
}

/// The location of a fatal backend failure. The backend retains its typed cause;
/// this notification only ends dependent waits and must not invent guest status.
/// Host-side ordinary-ptrace capture failures use the run root's PID/TID with
/// a `ptrace stdout capture` or `ptrace stderr capture` phase. Those locations
/// identify the host run owner, not an inferred guest writer or guest failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BackendFailure {
    /// Guest process owning the failed operation.
    pub pid: Pid,
    /// Guest thread owning the failed operation.
    pub tid: Tid,
    /// Backend operation that failed.
    pub phase: &'static str,
}

/// Why a backend cannot let the kernel resolve a restart code that a Tool
/// returned. See [`Tool::handle_unresolved_restart`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum UnresolvedRestart {
    /// The tracer thread may be under a seccomp filter, which can refuse the
    /// requests the backend makes to hand the code to the kernel.
    TracerMayBeFiltered,
    /// The guest thread has a seccomp filter besides the backend's own, which
    /// could act on the syscall the backend runs to hand the code to the
    /// kernel.
    GuestSeccompFilter,
}

/// What a backend read at the stop where it must write the outcome of a
/// restart code a Tool returned while a temporary signal mask's restore is
/// pending and a signal is held for the resume. Facts only: deciding the
/// outcome Linux would take from them is the Tool's. See
/// [`Tool::resolve_restart_under_pending_mask_restore`]. Signal sets are
/// bitmasks with bit `n - 1` for signal `n`, as procfs shows them.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub struct PendingMaskRestore {
    /// The thread whose syscall the Tool answered.
    pub tid: Tid,
    /// The syscall the Tool answered.
    pub syscall: Sysno,
    /// The restart code it answered it with.
    pub code: Errno,
    /// The signal the backend delivers at the resume, or `None` when the
    /// Tool dropped the one held for it.
    pub delivered: Option<i32>,
    /// The temporary mask in effect (procfs `SigBlk`).
    pub mask_in_effect: u64,
    /// The signals with a handler (procfs `SigCgt`).
    pub caught: u64,
    /// The signals pending for the thread or its process (procfs `SigPnd`
    /// and `ShdPnd`).
    pub pending: u64,
}

impl PendingMaskRestore {
    /// The facts a backend read (see the fields).
    pub fn new(
        tid: Tid,
        syscall: Sysno,
        code: Errno,
        delivered: Option<i32>,
        mask_in_effect: u64,
        caught: u64,
        pending: u64,
    ) -> Self {
        Self {
            tid,
            syscall,
            code,
            delivered,
            mask_in_effect,
            caught,
            pending,
        }
    }
}

/// The outcome a backend writes for a restart code under a pending
/// temporary mask's restore ([`Tool::resolve_restart_under_pending_mask_restore`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum MaskRestoreOutcome {
    /// The call returns `-EINTR`.
    Interrupted {
        /// A handler runs, and its frame saves the mask to restore;
        /// otherwise the saved mask is restored now.
        handler_runs: bool,
    },
    /// The call restarts, as `restart_syscall` for `ERESTART_RESTARTBLOCK`.
    Restart {
        /// As for [`MaskRestoreOutcome::Interrupted`].
        handler_runs: bool,
    },
}

/// The default [`Tool::resolve_restart_under_pending_mask_restore`]'s
/// refusal: a Tool that does not decide the outcome of a restart code under
/// a pending temporary mask's restore ends the run with it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error(
    "restart code refused (NotDecidedByTool): {syscall} was answered with {code} while a \
     temporary signal mask's restore is pending and a signal is held, and the Tool decides \
     no outcome"
)]
pub struct RestartUndecidable {
    /// The syscall the Tool answered.
    pub syscall: Sysno,
    /// The restart code it answered it with.
    pub code: Errno,
}

/// A guest thread held at its exit stop while a core-dumping fatal signal
/// ends its process. See [`GlobalTool::on_fatal_signal_exit`].
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct FatalSignalExit {
    /// Host thread ID of the dying thread.
    pub tid: Tid,
    /// The signal that is ending the thread's process. It is the same for
    /// every thread of the process and always equals the signal in `status`.
    pub signal: Signal,
    /// This thread's exit status at its exit stop. Its core-dumped flag is
    /// per thread: the kernel sets it only on the thread that dumped core,
    /// and only when a core was written, so it can differ between threads
    /// and from the status the process finally reports to its waiter.
    pub status: ExitStatus,
    /// Whether this thread took the signal and ran the kernel's core dump
    /// step, whether or not that step wrote a core. At most one thread of a
    /// dying process has it, and none when the kernel skipped the step, for
    /// example for a process that is not dumpable.
    pub dumping: bool,
    /// The instant by which the backend must finish cleaning up a run that
    /// has already failed, or `None` while the run has not failed.
    pub deadline: Option<std::time::Instant>,
    /// The thread's general-purpose registers at its exit stop.
    pub regs: libc::user_regs_struct,
}

impl FatalSignalExit {
    /// Describes a thread held at its exit stop, for backends that offer it.
    pub fn new(
        tid: Tid,
        status: ExitStatus,
        dumping: bool,
        deadline: Option<std::time::Instant>,
        regs: libc::user_regs_struct,
    ) -> Option<Self> {
        let ExitStatus::Signaled(signal, _) = status else {
            return None;
        };
        Some(Self {
            tid,
            signal,
            status,
            dumping,
            deadline,
            regs,
        })
    }
}

/// Whether the default action of `signal` dumps core (signal(7)).
pub fn signal_dumps_core(signal: Signal) -> bool {
    matches!(
        signal,
        Signal::SIGABRT
            | Signal::SIGBUS
            | Signal::SIGFPE
            | Signal::SIGILL
            | Signal::SIGQUIT
            | Signal::SIGSEGV
            | Signal::SIGSYS
            | Signal::SIGTRAP
            | Signal::SIGXCPU
            | Signal::SIGXFSZ
    )
}

/// A child state and waitability decision observed by an execution backend.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackendChildWaitState {
    /// The child terminated with this exit status.
    Exited {
        /// The terminal status reported by the backend.
        status: ExitStatus,
        /// Whether the parent may consume this status with a wait syscall.
        /// Explicit `SIGCHLD` ignore and `SA_NOCLDWAIT` make this false.
        waitable: bool,
        /// Virtual child uid reported through `siginfo_t`.
        uid: u32,
        /// Child user CPU time in signed Linux clock ticks.
        user_ticks: i64,
        /// Child system CPU time in signed Linux clock ticks.
        system_ticks: i64,
    },
    /// The child entered a job-control stop for this signal number.
    Stopped(i32),
    /// A previously stopped child resumed.
    Continued,
}

/// A backend-observed child waitability decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BackendChildWaitEvent {
    /// Exact process lifetime whose wait syscalls may observe the transition.
    pub parent: crate::SignalProcessId,
    /// Exact child process lifetime that changed state.
    pub child: crate::SignalProcessId,
    /// The observed child state and whether it remains waitable.
    pub state: BackendChildWaitState,
    /// Whether the backend forced this exit itself for a signal frame it
    /// could not build or refused to restore, where no controlled exit
    /// boundary exists. This is only that boundary-less frame-failure
    /// class: a fatal signal's default action applied at a boundary, a
    /// guest-sent kill, and ordinary exits all report `false`. A backend
    /// reports `true` only where it can attribute the published status
    /// to that frame failure; where it cannot attribute it, it reports
    /// `false`, so `false` does not by itself prove that no frame
    /// failure occurred. A Tool may key exceptional admission of an
    /// unreserved exit on this typed provenance instead of inferring it
    /// from the status alone.
    pub forced: bool,
}

impl BackendChildWaitEvent {
    /// Returns the complete terminal publication payload when the receiving
    /// parent remains inside the traced process tree.
    pub fn child_exit_completion(self) -> Option<crate::ChildExitCompletion> {
        let BackendChildWaitState::Exited {
            status,
            waitable,
            uid,
            user_ticks,
            system_ticks,
        } = self.state
        else {
            return None;
        };
        Some(crate::ChildExitCompletion {
            parent: self.parent,
            child: self.child,
            status,
            waitable,
            uid,
            user_ticks,
            system_ticks,
        })
    }
}

#[async_trait]
impl GlobalTool for () {
    type Request = ();
    type Response = ();
    type Config = ();

    async fn receive_rpc(&self, _from: Tid, _message: ()) {}
}

/// A trait that every Reverie *tool* must implement. The primary function of the
/// tool specifies how syscalls and signals are handled.
///
/// The type that a `Tool` is implemented for represents the process-level state.
/// That is, one runtime instance of this type will be created for each guest
/// process. This type is in turn a factory for *thread level states*, which are
/// allocated dynamically upon guest thread creation. Instances of the thread
/// state are also managed by Reverie.
///
/// During fatal KVM run cleanup, asynchronous event callbacks may be dropped
/// at any await point. Their thread state is then passed to `on_exit_thread`
/// even if the start callback was never entered or did not finish. Exit hooks
/// must consume partially initialized state without requiring guest execution
/// or a normal response from an abandoned callback. This contract covers
/// returned runtime errors; arbitrary panic unwinding is not guaranteed to
/// invoke consuming hooks.
///
/// The ordinary ptrace backend owns execution-control state and wait statuses.
/// Tools must use Guest/backend APIs for resumes, stepping, detach/attach,
/// tracing options, wait/reap, and mutations of registers or signal information
/// (including PTRACE_SETSIGINFO). Raw operations outside those APIs invalidate
/// its current-stop ownership contract. Read-only ptrace/memory observations
/// are permitted; supported Guest injection can replace the current stop.
///
/// For ordinary non-syscall Errno-only callbacks, the return type erases causal
/// provenance. If a same-generation observation justifies yielding to the
/// original lifecycle owner, the callback's errno is retained as a diagnostic
/// while that owner supplies actual exit or exec status. A live callback error
/// remains fatal; an actually received Error::Tool or Error::Io is always fatal.
/// This is cancellation/death precedence, not attribution of an errno to a
/// memory access. The ptrace completion API exposes these records; successful
/// legacy waits project them away. No host timeout is used to choose death.
///
/// # Example
///
/// Here is an example of a tool that simply counts the number of syscalls
/// intercepted for each thread:
/// ```
/// use reverie::syscalls::*;
/// use reverie::*;
///
/// /// Our process-level state.
/// #[derive(Debug, Default, Clone)]
/// struct MyTool;
///
/// #[reverie::tool]
/// impl Tool for MyTool {
///     /// The global state type.
///     type GlobalState = ();
///     /// Count of syscalls.
///     type ThreadState = u64;
///
///     async fn handle_syscall_event<T: Guest<Self>>(
///         &self,
///         guest: &mut T,
///         syscall: Syscall,
///     ) -> Result<i64, Error> {
///         *guest.thread_state_mut() += 1;
///
///         // Inject the syscall. If we don't do this, the syscall will be
///         // supressed.
///         let ret = guest.inject(syscall).await?;
///
///         Ok(ret)
///     }
/// }
/// ```
#[async_trait]
pub trait Tool: Send + Sync + Default {
    /// The type of the global half that goes along with this Local tool. By
    /// including this type, the Tool is actually a complete specification for an
    /// instrumentation tool.
    type GlobalState: GlobalTool;

    /// Tool-state specific to each guest thread. If unset, this defaults to the
    /// unit type `()`, indicating that the tool does not have thread-level
    /// state.
    ///
    /// Both thread-local and process-local state may have to be migrated between
    /// address spaces by a Reverie backend. Hence the `ThreadState` type must
    /// implement [`Serialize`] and [`DeserializeOwned`].
    ///
    /// The thread-local storage must be in a good, consistent state when each
    /// handler returns, and also when handlers yield.
    ///
    /// [`Serialize`]: serde::Serialize
    /// [`DeserializeOwned`]: serde::de::DeserializeOwned
    type ThreadState: Serialize + DeserializeOwned + Default + Send + Sync;

    /// A common constructor that initializes state when a process is created,
    /// including the guest's initial, root process. Of course, every process
    /// includes at least one thread, but the process level state is allocated
    /// before thread level-state for the process's main thread is allocated.
    ///
    /// For now this method assumes access to the global state, but that may
    /// change.
    fn new(_pid: Pid, _cfg: &<Self::GlobalState as GlobalTool>::Config) -> Self {
        Default::default()
    }

    /// Pure static role of this Tool's stream, independent of Config booleans.
    fn stream_role() -> ToolStreamRole {
        ToolStreamRole::Unknown
    }

    /// Pure opt-in to synchronous final-native-call observations. The default
    /// performs no additional native queries or descriptor pinning.
    fn observes_native_syscalls(_cfg: &<Self::GlobalState as GlobalTool>::Config) -> bool {
        false
    }

    /// Opt in to ptrace's ordinary user-execution region callbacks. Other
    /// backends do not currently implement this optional mechanism.
    ///
    /// This is independent of the retained execution-boundary observer. It
    /// does not prove isolation, complete interception, or ownership of other
    /// tasks. The Tool must supply those policies before releasing a region.
    /// Ptrace selects Linux's task-attached synchronous `TRAP_PERF` sampling
    /// transport and an earlier notification point. The continuous counting
    /// event, requested branch target and instruction offset are unchanged.
    /// Only the sampling event is replaced after exec. The kernel must support
    /// `sigtrap`/`remove_on_exec`; selection has no fasync fallback. SIGTRAP
    /// must remain unblocked in both the effective and saved signal masks;
    /// ptrace checks this before ordinary compute resumption and refuses a
    /// blocked mask. Owned perf reports are consumed before guest SIGTRAP
    /// handling. Their cookie correlates events but does not authenticate
    /// siginfo against guest forgery.
    ///
    /// The larger exact-alignment runway costs more stepping; a finite runway
    /// cannot bound arbitrary host interrupt delay. A notification already
    /// at/past its target keeps the existing overshoot report/refusal. Explicit
    /// skid-margin fault injection still controls notification placement.
    fn observes_compute_regions(_config: &<Self::GlobalState as GlobalTool>::Config) -> bool {
        false
    }

    /// Select how imprecise timers complete inside ordinary compute regions.
    /// Only ptrace currently implements retained progress. Selecting it also
    /// requires `observes_compute_regions` to return true.
    ///
    /// The default retains the existing timer API. In retained mode, an
    /// imprecise `Guest::set_timer` completion invokes
    /// `handle_compute_region_progress` instead of closing the region or
    /// invoking `handle_timer_event`. A precise timer keeps its existing
    /// delivery, alignment and failure behavior in either policy.
    ///
    /// Ptrace requires its initialized timer to retain overflow records in
    /// this policy. It checks before compute continuations, even when no
    /// ignored signal happens to arrive; unsupported retention is refused
    /// before executing guest code, not decided by notification coalescing.
    fn compute_region_timer_policy(
        _config: &<Self::GlobalState as GlobalTool>::Config,
    ) -> ComputeRegionTimerPolicy {
        ComputeRegionTimerPolicy::OrdinaryCallbacks
    }

    /// Report an imprecise timer's authentic stopped progress while retaining
    /// the current compute region. There is no Arrived or new Ready callback.
    ///
    /// This callback may await permission while the backend keeps the task
    /// stopped. Return a positive distance to rearm before that same region
    /// resumes. A syscall, observable guest signal, intercepted instruction or
    /// other endpoint still closes the region through Arrived first. A signal
    /// proved to be transport by `handle_compute_region_signal` stays inside.
    ///
    /// The callback must not inject, execute guest instructions, or modify
    /// guest registers or memory. Ptrace rejects syscall injection; the full
    /// read-only restriction is an API obligation, not a memory capability.
    /// The Tool owns the policy for safely using these host-timed observations.
    /// The backend does not round the count, invent an instruction location at
    /// the requested minimum, or establish isolation from another task.
    /// An error fails the run and does not become a guest syscall errno.
    /// Ptrace's optional `REVERIE_RETAINED_POLL_SEED` diagnostic splits a new
    /// retained poll into shorter physical requests. In that diagnostic,
    /// `minimum()` names the selected physical lower bound; the Tool must
    /// retain its own requested horizon independently of these reports.
    async fn handle_compute_region_progress<T: Guest<Self>>(
        &self,
        _guest: &mut T,
        _progress: ComputeRegionProgress,
    ) -> Result<ComputeRegionResume, Error> {
        Err(anyhow::anyhow!("compute-region-progress-handler-unimplemented").into())
    }

    /// Classify a real signal-delivery stop before it closes an open retained
    /// compute region. Only ptrace's `RetainedImprecisePolls` policy invokes
    /// this hook; ordinary mode, precise mode, backend-owned timer/trap
    /// transport, and group stops retain their existing handling.
    ///
    /// The default is an observable endpoint: Arrived and the ordinary signal
    /// callback follow. A Tool may suppress only a notification it independently
    /// proves has no guest-visible effect. Suppression invokes neither Arrived,
    /// Ready nor the ordinary signal callback, and preserves the same region,
    /// all counted progress, and the timer request. It does not grant another
    /// task permission to execute or confer exclusive custody.
    ///
    /// The backend holds the task stopped across this await. The callback must
    /// not execute guest instructions, change guest registers or memory, or
    /// change timer requests. Ptrace rejects syscall injection here; the other
    /// restrictions are API obligations, not memory capabilities. An error
    /// fails the run with the original cause before any continuation; it never
    /// becomes a guest errno or falls through to an observable endpoint.
    /// Ptrace refuses suppression if its timer cannot retain events across
    /// disregarded stops, rather than risk cancelling the polling backstop.
    async fn handle_compute_region_signal<T: Guest<Self>>(
        &self,
        _guest: &mut T,
        _signal: ComputeRegionSignal,
    ) -> Result<ComputeRegionSignalAction, Error> {
        Ok(ComputeRegionSignalAction::Observable)
    }

    /// The task is stopped immediately before an ordinary, unbounded user
    /// continuation. The callback may wait before allowing it to resume.
    /// Native syscall transport and initial launcher setup remain outside
    /// these regions. Internal timer notifications and precise alignment
    /// retain the current region instead of requesting another one. Debugger
    /// execution and a rewritten syscall trap's native sigreturn continuation
    /// are unsupported.
    ///
    /// This callback must not inject syscalls or perform guest execution.
    /// An error fails the run; it is never returned as a guest syscall errno.
    async fn handle_compute_region_ready<T: Guest<Self>>(
        &self,
        _guest: &mut T,
    ) -> Result<(), Error> {
        Ok(())
    }

    /// The first observable endpoint following a released compute region,
    /// before its ordinary Tool callback or native effect. This closes that
    /// region exactly once. A timer's transport notifications and alignment
    /// remain inside the region: only its ordinary delivered callback, or
    /// another observable stop that interrupts alignment, closes it. Retained
    /// imprecise progress callbacks also leave it open. A Tool watch hit
    /// during alignment stops the stepping and waits here before reporting
    /// the hit. Internal traps, duplicate group stops, and signal transport
    /// proved by `handle_compute_region_signal` do not close it.
    /// Opted-in ptrace processes keep a fixed CPU placement for stable PMU
    /// counting; the placement identity is not a callback input or a logical
    /// ordering key.
    ///
    /// Alignment in an open region requires complete syscall interception,
    /// including sigreturn and unknown numbers. The ptrace backend refuses
    /// an internal syscall-entry-to-exit continuation and a step at its
    /// untraced stub. These local checks do not establish that arbitrary
    /// ordinary guest execution cannot reach that stub; isolation and full
    /// interception remain the opting-in Tool's obligations.
    ///
    /// This callback must not inject syscalls or perform guest execution.
    /// It may wait while other released tasks reach their own stops. An error
    /// fails the run. A task that dies without a stop instead fails the run.
    ///
    /// Ptrace supplies `Some(endpoint)` in `RetainedImprecisePolls` policy,
    /// carrying the full counter it already captured after forcing the task
    /// off the CPU. Tools requiring that endpoint must consume this value,
    /// rather than rely on another read's side effects. Ordinary/precise
    /// policy supplies `None` and performs no extra counter read here.
    async fn handle_compute_region_arrived<T: Guest<Self>>(
        &self,
        _guest: &mut T,
        _endpoint: Option<ComputeRegionEndpoint>,
    ) -> Result<(), Error> {
        Ok(())
    }

    /// Observe an actual request after all guest-capable preparation and before
    /// native issue. The provider cannot inject, resume or await. Returned
    /// cookies are retained by the backend, independently of callback lifetime.
    fn observe_native_syscall(
        &self,
        _state: &Self::ThreadState,
        _facts: &dyn crate::native_syscall::NativeSyscallFacts,
        _call: &crate::native_syscall::NativeSyscallCall,
    ) -> Result<Option<std::sync::Arc<dyn crate::native_syscall::NativeSyscallObserver>>, Error>
    {
        Ok(None)
    }

    /// Operational facility admission before global initialization or launch.
    /// Backends call this explicitly; subscription queries must remain pure.
    fn facility_admission(_cfg: &<Self::GlobalState as GlobalTool>::Config) -> Result<(), Error> {
        Ok(())
    }

    /// Pure request for one fixed private input page, or no mapping at all.
    /// Backends additionally require serialized execution before enabling it.
    fn reserved_input_requirement(
        _cfg: &<Self::GlobalState as GlobalTool>::Config,
    ) -> Option<crate::reserved_input::ReservedInputRequirement> {
        None
    }

    /// Events the tool subscribes to. This is only called *once* for the entire
    /// tree. By default, all syscalls are traced (but CPUID/RDTSC instructions
    /// are not).
    fn subscriptions(_cfg: &<Self::GlobalState as GlobalTool>::Config) -> Subscription {
        Subscription::all_syscalls()
    }

    /// What this tool needs from whichever cell runs it: unmonitored
    /// window tolerance, instruction classes beyond
    /// [`Tool::subscriptions`], lifecycle guarantees, placement, debugger
    /// coexistence, and density. See [`crate::selection`].
    ///
    /// This is only called once for the entire tree, next to
    /// `subscriptions`, and is pure like it. The default is the strictest
    /// reading: where a host runs selection admission, a tool that says
    /// nothing gets reference semantics or a typed refusal — never a
    /// window or weaker lifecycle it did not declare. Collecting the
    /// value alone enforces nothing; enforcement happens in
    /// [`selection::admit`](crate::selection::admit). Relaxation is
    /// explicit and appears in run reports.
    ///
    /// These are guest-behaviour requirements, not event interests: they
    /// are never inferred from (or relaxed by) syscall subscriptions.
    fn requirements(
        _cfg: &<Self::GlobalState as GlobalTool>::Config,
    ) -> crate::selection::ToolRequirements {
        crate::selection::ToolRequirements::default()
    }

    /// Declare native executor ownership for Tool code running in the observed
    /// address space. See [`NativeMmOwnership`] for the complete obligation.
    ///
    /// Wrapping Tools must compose an explicit declaration from every inner
    /// Tool; a trait bound or a known type name is not such a declaration.
    fn native_mm_ownership(_cfg: &<Self::GlobalState as GlobalTool>::Config) -> NativeMmOwnership {
        NativeMmOwnership::Unavailable
    }

    /// How this tool's guest threads (children created via `CLONE_THREAD`) are
    /// owned. See [`ThreadOwnership`]. Called once per tree, like
    /// [`Tool::subscriptions`].
    ///
    /// The default is [`ThreadOwnership::Tool`] — the tool follows its children:
    /// every guest thread is driven through the Tool loop and its `futex`
    /// synchronization is serviced by the Tool. This is what a determinizing
    /// tool such as Detcore needs (it owns every futex and schedules every
    /// thread, matching the golden ptrace backend), and it is the safe default
    /// for any tool. Override it to return [`ThreadOwnership::Host`] only to opt
    /// a tool's child threads *out* of instrumentation, accepting the
    /// determinism/coverage hazard documented on that variant.
    ///
    /// Only backends that themselves run child threads (e.g. KVM) consult this;
    /// backends like ptrace that already route every subscribed `futex` to the
    /// Tool ignore it.
    fn thread_ownership(_cfg: &<Self::GlobalState as GlobalTool>::Config) -> ThreadOwnership {
        ThreadOwnership::Tool
    }

    /// A guest process creates additional threads, which need their tool state
    /// initialized. This method returns a newly-allocated thread state. This
    /// method necessarily runs before the first instruction of a newly created
    /// guest thread.
    ///
    /// If the parent thread is running a handler which injects a fork, this
    /// callback executes on behalf of the child and may observe the parent's
    /// thread-local state just this one time. It is important to know WHEN that
    /// view into the parent's thread-state occurs. We currently guarantee that
    /// this is *immediately* upon the `.inject()` call that creates the child
    /// thread. Any later point of execution for `init_thread_state` could delay
    /// the creation of the child arbitrarily long, waiting for the parent to
    /// relinquish its hold on its own thread-local state.
    ///
    /// The parent Tid always refers to the thread-ID that called
    /// fork/clone/vfork in order to create the new guest thread. Access to the
    /// parent's state allows the child state to be defined in terms of modifying
    /// the parent's, such as tracking the depth in a tree of threads.
    ///
    /// # Arguments
    ///
    /// * `&self`: a handle on the process-level state.
    /// * `child`: the new child thread's ID.
    /// * `parent`: A tuple of the parent thread ID and a snapshot of the
    ///    parent's thread-local state. This is `None` if the current thread is the
    ///    root of the guest process tree.
    fn init_thread_state(
        &self,
        _child: Tid,
        _parent: Option<(Tid, &Self::ThreadState)>,
    ) -> Self::ThreadState {
        Default::default()
    }

    /// Bind a fresh root state to an initial image whose launch exec has
    /// already completed before this Tool's first registration.
    ///
    /// A backend may call this synchronous hook only under its existing
    /// authenticated, one-use initial-image owner, after constructing this
    /// exact state and before `handle_thread_start` or any registration/RPC.
    /// A root TID, missing parent, image address or serialized flag alone is
    /// not this fact. It is not used for a preserved or restored exec state.
    /// The default changes nothing. An error is fatal initialization failure;
    /// the backend must retain physical ownership and must not resume Guest.
    fn on_initial_image_attached(
        &self,
        _tid: Tid,
        _thread_state: &mut Self::ThreadState,
    ) -> Result<(), Error> {
        Ok(())
    }

    /// Similar to `handle_syscall_event`, except this traps the first
    /// instruction executed by a new thread. Typical uses of this method include
    /// delaying thread execution or running initialization actions (injections
    /// or rpcs).
    ///
    /// `init_thread_state` runs once for every constructed thread state. This
    /// callback runs once when that thread is allowed to start; cancellation
    /// before admission can consume the state without entering this callback.
    /// Fatal run failure may also drop it before completion. This callback is
    /// guaranteed to run independently from the parent. It does not view the
    /// parents state, and this handler runs in its own asynchronous task.
    /// Blocking this task on an `.await` will not interfere with the progress of
    /// the parent thread.
    ///
    /// # Arguments
    ///
    ///  * `&self`: The process-level state for this thread.
    ///  * `guest`: A handle to the guest thread.
    async fn handle_thread_start<T: Guest<Self>>(&self, _guest: &mut T) -> Result<(), Error> {
        Ok(())
    }

    /// Observe this backend's actual thread state after a successful
    /// `handle_thread_start` or `handle_post_exec`, before ordinary guest
    /// execution resumes. The ptrace backend supplies this synchronous hook;
    /// other backends must implement an equivalent owned lifecycle boundary
    /// before relying on it. The default performs no work.
    ///
    /// This associates Tool objects, not kernel FD identity or an injected
    /// operation. It supplies no capability, preparation, selection, result,
    /// or scheduler turn. Request serialization remains unchanged. A Tool must
    /// still validate current owner/MM/table authority when using an association.
    /// Never await or wait for guest progress here. A failure is a backend/run
    /// failure: the backend reports it and must stop before guest resume.
    fn on_thread_state_ready(
        &self,
        _tid: Tid,
        _global_state: &Self::GlobalState,
        _thread_state: &Self::ThreadState,
    ) -> Result<(), Error> {
        Ok(())
    }

    /// Opt in to native process-lifecycle observations.
    ///
    /// The default allocates no lifecycle ledger and inspects no mappings.
    /// Opting in requests a mechanism, never changes process semantics, and
    /// never qualifies an otherwise unavailable provider. Check its evidence.
    fn observes_process_lifecycle(_cfg: &<Self::GlobalState as GlobalTool>::Config) -> bool {
        false
    }

    /// Called upon a *successful* execve. In `handle_syscall_event`, after
    /// injecting `execve`, it is not possible to run code after a successful
    /// `execve` because it never returns.
    ///
    /// NOTE: Thread and process state are unchanged across this execve boundary.
    /// Thus, this can be useful for doing something like counting the number of
    /// times a process successfully calls `execve`.
    async fn handle_post_exec<T: Guest<Self>>(&self, _guest: &mut T) -> Result<(), Errno> {
        Ok(())
    }

    /// Called once an `execve` or `execveat` this Tool injected can no longer
    /// fail, on a backend that carries the exec out itself rather than through
    /// a host kernel exec (today the KVM backend). The backend has finished
    /// every step that could fail: it has read the path, the argument strings
    /// and the environment strings out of guest memory and validated the new
    /// image. The old image's memory is still this guest's, and the image is
    /// replaced only after this returns; `handle_post_exec` then follows in
    /// the new image, and the injection does not return. This is the point
    /// Linux's `begin_new_exec` reaches past `point_of_no_return`, where
    /// `exec_mmap` runs `exec_mm_release` on the old address space
    /// (`fs/exec.c`), after `do_execveat_common` has copied the strings. A
    /// Tool that models what Linux does to the old image there, such as the
    /// robust-futex walk `futex_exec_release` makes, does it here, where the
    /// strings the new image receives can no longer change.
    ///
    /// The handler may read and write guest memory and its own state. It must
    /// not inject a syscall: the backend refuses one and the run fails. Other
    /// threads of the process have not been stopped yet; a Tool that runs one
    /// thread at a time already holds them off. An exec that fails never
    /// reaches this point, and a backend whose exec is the host kernel's
    /// (ptrace, for one) does not call it. An error fails the run.
    async fn handle_exec_commit<T: Guest<Self>>(&self, _guest: &mut T) -> Result<(), Errno> {
        Ok(())
    }

    /// The tool receives an event from the guest, via the Reverie program
    /// instrumentation. A Reverie syscall handler fires in the moment *before* a
    /// guest syscall executes (like a "prehook").
    ///
    /// After the event is trapped, control transfers to `handle_syscall_event`
    /// which is put in temporary control of the guest thread. Via `guest`, we
    /// can directly access the thread/process local state, and we can also
    /// remotely access (1) the global state and (2) the memory/registers of the
    /// guest thread it controls.
    ///
    /// NOTE: Only syscalls we have subscribed to [`Tool::subscriptions`] will
    /// have this handler invoked.
    async fn handle_syscall_event<T: Guest<Self>>(
        &self,
        guest: &mut T,
        c: Syscall,
    ) -> Result<i64, Error> {
        guest.tail_inject(c).await
    }

    /// Handles a guest syscall whose number the syscall table cannot name
    /// (a number with no `Sysno`, so no [`Syscall`] can be built for it),
    /// in the moment *before* it executes, like
    /// [`Tool::handle_syscall_event`]. `raw` carries the number and the six
    /// arguments exactly as the guest issued them.
    ///
    /// This is called only when the subscriptions choose
    /// [`crate::UnknownSyscallPolicy::TrapToTool`]
    /// ([`Subscription::set_unknown_syscall_policy`]); under every other
    /// policy the backend answers such a call itself and this hook never
    /// runs.
    ///
    /// The return value means exactly what `handle_syscall_event`'s does:
    /// `Ok(value)` is the raw word the guest's syscall returns, and an
    /// `Err` carrying an [`Errno`] answers the guest with `-errno`. The
    /// backend skips the guest's own call and delivers that result;
    /// nothing runs natively unless this hook injects it through `guest`.
    ///
    /// The default answers `-ENOSYS`, as Linux does for a number it does
    /// not implement, so a Tool that selects `TrapToTool` but does not
    /// implement this hook still gives the guest a faithful result.
    async fn handle_unknown_syscall<T: Guest<Self>>(
        &self,
        _guest: &mut T,
        _raw: RawSyscall,
    ) -> Result<i64, Error> {
        Err(Errno::ENOSYS.into())
    }

    /// CPUID is trapped, the tool should implement this function to return
    /// `[eax, ebx, ecx, edx]`.
    ///
    /// NOTE:
    ///  * This is never called by default unless cpuid events are subscribed
    ///    to.
    ///  * Delivered only where instruction faulting is admitted
    ///    (x86_64 today); other architectures refuse the subscription.
    async fn handle_cpuid_event<T: Guest<Self>>(
        &self,
        _guest: &mut T,
        eax: u32,
        ecx: u32,
    ) -> Result<raw_cpuid::CpuIdResult, Errno> {
        #[cfg(target_arch = "x86_64")]
        {
            Ok(raw_cpuid::cpuid!(eax, ecx))
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = (eax, ecx);
            Ok(raw_cpuid::CpuIdResult {
                eax: 0,
                ebx: 0,
                ecx: 0,
                edx: 0,
            })
        }
    }

    /// rdtsc/rdtscp is trapped, the tool should implement this function to
    /// return the counter.
    ///
    /// NOTE:
    ///  * This is never called by default unless rdtsc events are subscribed
    ///    to.
    ///  * Delivered only where instruction faulting is admitted
    ///    (x86_64 today); other architectures refuse the subscription.
    async fn handle_rdtsc_event<T: Guest<Self>>(
        &self,
        _guest: &mut T,
        request: Rdtsc,
    ) -> Result<RdtscResult, Errno> {
        Ok(RdtscResult::new(request))
    }

    /// Handles a guest's signal before it is delivered to guest.
    ///
    /// # Return value
    ///  - `Some(sig)`: The signal `sig` will be delivered to guest.
    ///  - `None`: The signal is supressed and never delivered to the guest.
    async fn handle_signal_event<T: Guest<Self>>(
        &self,
        _guest: &mut T,
        signal: Signal,
    ) -> Result<Option<Signal>, Errno> {
        Ok(Some(signal))
    }

    /// Handles a guest's signal that [`Signal`] cannot name before it is
    /// delivered to the guest: a realtime signal, numbered 32 to 64 (glibc
    /// reserves 32 and 33, so `SIGRTMIN()` is 34). `signal` is the raw number.
    /// A backend reports every other signal to [`Tool::handle_signal_event`]
    /// (<https://github.com/rrnewton/reverie/issues/207>).
    ///
    /// # Return value
    ///  - `Some(sig)`: the raw signal `sig` will be delivered to the guest.
    ///  - `None`: the signal is suppressed and never delivered to the guest.
    ///
    /// The default delivers it unchanged, as a backend that could not report
    /// it would.
    async fn handle_raw_signal_event<T: Guest<Self>>(
        &self,
        _guest: &mut T,
        signal: i32,
    ) -> Result<Option<i32>, Errno> {
        Ok(Some(signal))
    }

    /// The first half of a signal delivery reported in two phases, by a
    /// backend that knows of a delivery before the kernel dequeues the signal:
    /// an in-guest backend predicts the deliveries the kernel will make when
    /// its runtime returns to guest code. `signal` is the raw number, 1 to 64;
    /// any other is `EINVAL`.
    ///
    /// The protocol, at one return to guest code:
    /// 1. Before its final read of the thread's pending signals, the backend
    ///    announces each delivery it predicts. The Tool may wait for its turn
    ///    in its schedule here. It must not assume that the kernel has
    ///    dequeued `signal`, and must do nothing that only a delivery
    ///    justifies.
    /// 2. An announcement may return `Ok(None)`: the Tool suppresses that
    ///    delivery. The backend removes that pending instance from the
    ///    kernel's queue and predicts again; announcements already made stay
    ///    outstanding. Suppression is decided here, before the final read,
    ///    so that no commit ever rests on a read a suppression voids.
    /// 3. After the final read, the backend calls
    ///    [`Tool::commit_signal_event`] for each outstanding announcement the
    ///    read confirms the kernel delivers at the return, in the order the
    ///    kernel delivers them (the read's predicted order), and
    ///    [`Tool::withdraw_signal_event`], in any order, for each other one.
    ///    It settles every announcement, and makes no other Tool call between
    ///    the final read and the return, with one exception: when the read
    ///    predicts that a delivery at this return ends the thread group (a
    ///    default-fatal signal; [`crate::predict_deliveries`]), the backend
    ///    first withdraws every announcement behind that delivery, which the
    ///    kernel will never make, then commits the ones before it and the
    ///    fatal one itself in order, then calls
    ///    [`Tool::exit_for_predicted_death`] once with the death's status,
    ///    and then runs the thread's exit lifecycle (the exit callbacks with
    ///    that status). Nothing else is called before the return, at which
    ///    the kernel ends the group.
    /// 4. Any `Err` from either half ends the run: the backend fails closed.
    ///    Two errors from an announcement tell the backend why, so that it
    ///    can name the refusal:
    ///    - `EOPNOTSUPP`: the Tool has not opted in (below), so the backend
    ///      cannot report its deliveries to it;
    ///    - `EPROTONOSUPPORT`: the Tool has opted in, but cannot keep the
    ///      protocol in this run's configuration or for this thread's state;
    ///      the Tool names the reason itself.
    ///
    ///    A Tool that implements the hooks never returns `EOPNOTSUPP` from
    ///    them, so that the backend can tell the two apart.
    ///
    /// Neither half may read or rewrite the delivery's siginfo: the kernel
    /// has not dequeued it, and the backend answers [`Guest::signal_info`]
    /// and [`Guest::set_signal_info`] as having none.
    ///
    /// A backend that reports each delivery once, after the kernel dequeued
    /// it (the ptrace backend's signal-delivery stop), calls
    /// [`Tool::handle_signal_event`] or [`Tool::handle_raw_signal_event`]
    /// instead, and never these.
    ///
    /// A Tool opts in by implementing every method the protocol uses:
    /// - this hook, [`Tool::commit_signal_event`] and
    ///   [`Tool::withdraw_signal_event`], for every two-phase delivery;
    /// - [`Tool::exit_for_predicted_death`], for a final read that predicts
    ///   the thread group's death (step 3), whose default refuses with
    ///   `EOPNOTSUPP` and so ends such a run;
    /// - [`Tool::in_guest_signal_delivery`], answering `true` for the
    ///   configuration, for an in-guest backend to deliver signals from its
    ///   runtime at all; its default answers `false`, and the backend then
    ///   keeps its existing delivery.
    ///
    /// The default of this hook checks the signal's range, then refuses with
    /// `EOPNOTSUPP`: a delivery reported whole cannot be split without the
    /// Tool's knowledge of which of its effects only a delivery justifies.
    async fn announce_signal_event<T: Guest<Self>>(
        &self,
        _guest: &mut T,
        signal: i32,
    ) -> Result<Option<crate::SignalAnnouncement>, Errno> {
        not_opted_in_announcement(signal)
    }

    /// The second half of a two-phase delivery
    /// ([`Tool::announce_signal_event`]): the backend's final read confirmed
    /// that the kernel delivers the announced signal when the runtime returns
    /// to guest code, and the Tool records the delivery. It must not wait for
    /// a turn in its schedule, and cannot suppress or replace the signal; an
    /// `Err` ends the run. The default refuses with `EOPNOTSUPP`.
    async fn commit_signal_event<T: Guest<Self>>(
        &self,
        _guest: &mut T,
        _announcement: crate::SignalAnnouncement,
    ) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }

    /// Settles an announcement ([`Tool::announce_signal_event`]) whose
    /// delivery does not happen at the runtime's return: another signal
    /// pushed it out. The signal stays pending in the kernel, to be announced
    /// again at a later return. It can only record: it gets the thread's
    /// state and no access to the guest. The default records nothing.
    fn withdraw_signal_event(
        &self,
        _thread_state: &mut Self::ThreadState,
        _announcement: crate::SignalAnnouncement,
    ) {
    }

    /// Called once, after the commits of a final read that predicts the
    /// thread group's death at the runtime's return
    /// ([`Tool::announce_signal_event`], step 3): the last committed delivery
    /// is default-fatal, and `status` names the signal it dies of
    /// ([`crate::PredictionEnd::Death`]). `status` is not a wait status and
    /// must not be forwarded as one: its core flag is always false, because
    /// whether a core is written is known only when the kernel has tried
    /// (whether the default action asks for one is
    /// [`crate::PredictedAction::Fatal`]'s `core_dump`); the wait status a
    /// parent sees comes from the kernel at the reap. The backend has already
    /// withdrawn every announcement behind that delivery.
    ///
    /// The Tool makes the death a scheduled one: it may keep the turn it
    /// holds and file the requests that end the group, so that no other
    /// guest thread runs between the decision and the end. The hook may wait
    /// for the Tool's schedule. After it returns, the backend runs the
    /// thread's exit lifecycle (the exit callbacks with `status`, then the
    /// thread's end) and returns to guest code, where the kernel ends the
    /// group; it calls no other Tool hook in between.
    ///
    /// Any `Err` ends the run: the backend fails closed. `EOPNOTSUPP` means
    /// the Tool has not opted in, as for the announcement, so the backend can
    /// name that refusal; a Tool that implements the hook never returns it.
    /// The default refuses with `EOPNOTSUPP`. Only a backend that reports
    /// deliveries in two phases calls it.
    async fn exit_for_predicted_death<T: Guest<Self>>(
        &self,
        _guest: &mut T,
        _status: ExitStatus,
    ) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }

    /// Decides whether a signal that the backend passes to the guest without
    /// reporting it to [`Tool::handle_signal_event`] reaches the guest at all.
    ///
    /// A backend may pass a signal on unreported where reporting it could
    /// change what the guest observes: the ptrace backend does so for many
    /// signals it held while a Tool injection ran, and for signals that arrive
    /// while it steps the guest through its own setup. Such a signal is
    /// otherwise invisible to the Tool, so a Tool that must keep exactly one
    /// copy of a signal (for example, its own copy of one the kernel also
    /// sent) needs to see it here. Every such signal is shown, whatever its
    /// number (realtime signals included), siginfo or sender, including the backend's own, which Linux
    /// does not tell apart from a guest's signal of the same number (the
    /// ptrace backend's: a SIGSTOP of a gdb freeze or of a group-stop request,
    /// and its timer's signal, SIGSTKFLT). Dropping one of those breaks the
    /// backend, so keep every signal you do not own. The hook can be called
    /// before the guest's first exec, while the backend initializes it; a
    /// failed GlobalTool ends a hook still waiting on its RPC then as at any
    /// other time.
    ///
    /// The hook can only decide: it gets the signal's read-only description
    /// and a handle that can send RPCs to the global tool, and no access to
    /// the guest, so it cannot inject a syscall or change the guest's
    /// registers or memory. Drop only a signal identified by its siginfo; a
    /// signal shown without one is one the backend could not record.
    ///
    /// # Return value
    ///  - `true`: the signal is passed on as before.
    ///  - `false`: the signal is dropped and never delivered to the guest.
    ///
    /// The default keeps every signal. A backend that never passes a signal
    /// on unreported never calls it.
    async fn filter_unreported_signal<R: GlobalRPC<Self::GlobalState>>(
        &self,
        _rpc: &R,
        _signal: crate::UnreportedSignal,
    ) -> bool {
        true
    }

    /// Called when a backend cannot let the kernel resolve a restart code
    /// (`ERESTARTSYS`, `ERESTARTNOINTR`, `ERESTARTNOHAND` or
    /// `ERESTART_RESTARTBLOCK`) that [`Tool::handle_syscall_event`] returned
    /// as the result of `syscall`, for `reason`. Linux never returns these
    /// codes to user space: its signal delivery turns them into a restart or
    /// `EINTR`.
    ///
    /// # Return value
    ///  - `Ok(value)` or `Err(Error::Errno(errno))`: the syscall's result
    ///    instead of `code`, as from [`Tool::handle_syscall_event`].
    ///  - Any other error: the Tool refuses the code, and the error ends the
    ///    run.
    ///
    /// The hook can only decide: it gets the thread's ID and a handle that
    /// can send RPCs to the global tool, and no access to the guest, so it
    /// cannot inject a syscall or change the guest's registers, signal mask
    /// or memory. The default returns `code` itself, which the guest then
    /// sees as the result. Only the ptrace backend on aarch64 calls it;
    /// elsewhere the kernel resolves every code.
    async fn handle_unresolved_restart<R: GlobalRPC<Self::GlobalState>>(
        &self,
        _rpc: &R,
        _tid: Tid,
        _syscall: Sysno,
        code: Errno,
        _reason: UnresolvedRestart,
    ) -> Result<i64, Error> {
        Err(code.into())
    }

    /// Called when a backend must write the outcome of a restart code that
    /// [`Tool::handle_syscall_event`] returned while a temporary signal
    /// mask's restore is pending and a signal is held for the resume: the
    /// kernel's restart decision is past at that stop, so the backend writes
    /// the outcome to the registers, from the facts it read there (`facts`).
    /// The backend decides nothing: it writes the outcome this returns, and
    /// any error ends the run.
    ///
    /// The default decides nothing either: it refuses every case with
    /// [`RestartUndecidable`], which ends the run. As for
    /// [`Tool::handle_unresolved_restart`], the hook gets a handle that can
    /// send RPCs and no access to the guest. Only the ptrace backend on
    /// aarch64 calls it.
    async fn resolve_restart_under_pending_mask_restore<R: GlobalRPC<Self::GlobalState>>(
        &self,
        _rpc: &R,
        facts: PendingMaskRestore,
    ) -> Result<MaskRestoreOutcome, Error> {
        Err(Error::Tool(anyhow::Error::new(RestartUndecidable {
            syscall: facts.syscall,
            code: facts.code,
        })))
    }

    /// Whether this Tool wants every guest `rt_sigreturn` reported to
    /// [`Tool::handle_sigreturn`], known from configuration alone. A backend
    /// whose capabilities say it reports sigreturns
    /// ([`BackendCapabilities::reports_sigreturns`](crate::BackendCapabilities::reports_sigreturns))
    /// then reports each one, except those the capability names; the ptrace
    /// backend stops at each guest `rt_sigreturn` for such a Tool, and in a
    /// gdb session for its own signal records (without reporting them to a
    /// Tool that does not ask). The default wants none reported, so a
    /// backend adds no stop of its own outside a gdb session.
    fn observes_sigreturns(_config: &<Self::GlobalState as GlobalTool>::Config) -> bool {
        false
    }

    /// Whether this Tool, known from configuration alone, takes an in-guest
    /// backend's own signal delivery: while its runtime runs, the runtime
    /// blocks every signal it does not reserve, and at each return to guest
    /// code it predicts the kernel's deliveries
    /// ([`crate::predict_deliveries`]), reports them in two phases
    /// ([`Tool::announce_signal_event`]), and makes a predicted death a
    /// scheduled one ([`Tool::exit_for_predicted_death`]). Such a backend
    /// reads it once, when its runtime starts in a process, and keeps its
    /// existing delivery when it does not hold.
    ///
    /// A Tool answers `true` only for a configuration in which it can keep
    /// that whole protocol, for every thread of the run. The default answers
    /// `false`, so a backend keeps its existing delivery. The ptrace backend,
    /// whose kernel delivers at its own stops, never reads it.
    fn in_guest_signal_delivery(_config: &<Self::GlobalState as GlobalTool>::Config) -> bool {
        false
    }

    /// Whether this Tool, known from configuration alone, enforces a
    /// serialized-execution contract:
    /// - at most one guest thread runs at any time, so no guest thread runs
    ///   while the backend works on another, stopped one;
    /// - the guest cannot install a seccomp filter: the Tool refuses
    ///   `seccomp(SECCOMP_SET_MODE_FILTER)` and `prctl(PR_SET_SECCOMP)`; and
    /// - no seccomp filter is installed on the tracer's own threads once the
    ///   trace has started, by the Tool or the program that embeds it: the
    ///   backend reads each tracer thread's filter state once, and a filter
    ///   that comes later goes unseen.
    ///
    /// The backend trusts the declaration and does not check it. The ptrace
    /// backend keeps the guest's SIGTRAP action and mask across its own
    /// single-steps only for such a Tool, on x86-64: that repair injects
    /// `rt_sigaction` into a stopped thread, which a guest thread running
    /// meanwhile could defeat, for example by installing with
    /// `SECCOMP_FILTER_FLAG_TSYNC` a filter that kills the injected call
    /// (<https://github.com/rrnewton/hermit/issues/4409>). The default
    /// declares nothing, and the backend then leaves SIGTRAP as Linux's step
    /// traps leave it.
    fn enforces_serialized_execution(_config: &<Self::GlobalState as GlobalTool>::Config) -> bool {
        false
    }

    /// Records one guest `rt_sigreturn` before it runs, for a Tool for which
    /// [`Tool::observes_sigreturns`] holds, on a backend that reports
    /// sigreturns. The backend then carries the call out exactly as it would
    /// without the hook.
    ///
    /// The hook can only record: it gets the calling thread's state and the
    /// report, and no access to the guest, so it cannot inject a syscall or
    /// change the guest's registers or memory.
    fn handle_sigreturn(
        &self,
        _thread_state: &mut Self::ThreadState,
        _report: crate::SigreturnReport,
    ) {
    }

    /// Records, in the taking thread's state, one signal the backend passes
    /// on unreported, after [`Tool::filter_unreported_signal`] decided about
    /// it: `kept` is that hook's answer. A kept signal is resumed into the
    /// guest, and Linux then delivers it, puts it back in the queue when the
    /// thread's mask blocks it (a later stop can take the same instance again
    /// and pass it once more), queues a new instance with a kernel siginfo
    /// (a syscall stop), or discards it (an ignored signal, or a ptrace event
    /// stop or group stop); a dropped one is not resumed. So the hook sees
    /// passes, not deliveries. The signal's
    /// [`crate::UnreportedSignal::reason`] says why it was not reported, so
    /// that a Tool can count what its signal callback never saw.
    ///
    /// The hook can only record: it gets the thread's state and the signal's
    /// read-only description, and no access to the guest. The default
    /// records nothing.
    fn note_unreported_signal(
        &self,
        _thread_state: &mut Self::ThreadState,
        _signal: &crate::UnreportedSignal,
        _kept: bool,
    ) {
    }

    /// Admits acknowledgment of real KVM pending removals before thread start.
    /// Other Tools retain their existing pending-state behavior by default.
    ///
    /// This is an upper bound known from configuration alone: a run observes
    /// dequeues only when this returns `true` and, after installation,
    /// [`GlobalTool::observe_signal_dequeues`] also returns `true` for the
    /// installed mode. The bound exists for refusals that must precede
    /// installation and any guest code. The static-ELF runner requires
    /// effective [`ThreadOwnership::Tool`], including caller overrides, and
    /// rejects an incompatible Host choice before initializing GlobalState or
    /// consuming/executing the installed ELF. Admitting observation does not
    /// require process signal control: see [`Tool::requires_signal_control`].
    fn may_observe_signal_dequeues(_config: &<Self::GlobalState as GlobalTool>::Config) -> bool {
        false
    }

    /// Whether this run cannot proceed without process signal control, known
    /// from configuration alone.
    ///
    /// reverie-kvm's non-ELF loop, which has no process signal control to
    /// offer, rejects a `true` answer with `ENOSYS` after initializing
    /// GlobalState, so that state's startup records are kept, and before
    /// asking it to install a control. reverie-kvm's runners that offer
    /// control consult this after
    /// [`GlobalTool::install_backend_signal_control`] returns: a `true` answer
    /// with any mode other than `ToolControlled` is refused with `EINVAL`
    /// before the first guest hook, through the same failure path as an
    /// installation error. The default requires nothing, so a Tool that only
    /// observes dequeues runs everywhere it ran before.
    fn requires_signal_control(_config: &<Self::GlobalState as GlobalTool>::Config) -> bool {
        false
    }

    /// Acknowledges one irreversible pending removal before any later Tool/guest work.
    /// The backend retains the journal entry until this returns success. An error
    /// is terminal; it is never a rollback or an ordinary guest syscall errno.
    /// Notifications are process-wide FIFO, but each runs on its removing Guest.
    /// Another owner can wait here before posting its next Tool scheduler request.
    /// An opted-in Tool must complete this acknowledgment without requiring that
    /// waiting owner to make progress or relinquish its scheduler token. FIFO
    /// sequencing alone does not establish deterministic event membership.
    async fn handle_signal_dequeue<G: Guest<Self>>(
        &self,
        _guest: &mut G,
        _dequeue: crate::SignalDequeue,
    ) -> Result<(), Errno> {
        Ok(())
    }

    /// Handles a structured guest signal immediately before a virtual backend
    /// delivers it.
    ///
    /// The default is a compatibility bridge to [`Self::handle_signal_event`]
    /// for signal numbers represented by [`Signal`]. It preserves the complete
    /// event when the legacy hook keeps it and preserves suppression when that
    /// hook drops it. Legacy signal-number replacement and raw real-time signal
    /// numbers are rejected with `ENOSYS`, because neither path can produce
    /// coherent replacement `siginfo_t`; a structured override must do that
    /// rather than silently losing information in the legacy enum.
    async fn handle_structured_signal_event<T: Guest<Self>>(
        &self,
        guest: &mut T,
        event: SignalEvent,
    ) -> Result<Option<SignalEvent>, Errno> {
        let signal = Signal::try_from(event.signal()).map_err(|_| Errno::ENOSYS)?;
        match self.handle_signal_event(guest, signal).await? {
            None => Ok(None),
            Some(replacement) if replacement as i32 == event.signal() => Ok(Some(event)),
            // Linux's ptrace reinjection path clears the old siginfo and
            // synthesizes SI_USER with the tracer parent's credentials when a
            // tracer changes the signal number. A virtual backend has no
            // faithful guest-visible identity for that host tracer. Refuse the
            // lossy legacy replacement; a structured-hook override can return
            // a new SignalEvent with coherent replacement metadata.
            Some(_) => Err(Errno::ENOSYS),
        }
    }

    /// Handles a timer event generated by a call to `Guest::set_timer`
    async fn handle_timer_event<T: Guest<Self>>(&self, _guest: &mut T) {}

    /// Called when a thread will exit shortly or has exited. That means there
    /// will be no more intercepted events on this thread.
    ///
    /// Serves as a "destructor" for the thread state, and thus takes it by move.
    /// KVM cleanup consumes each constructed state once on returned runtime
    /// errors or cancellation, including states whose `handle_thread_start`
    /// was never entered or completed. No further guest event is started to
    /// perform this cleanup. Panic unwinding may bypass the hook.
    ///
    /// # Exit status: exact, or predicted
    ///
    /// A backend that observes the death from outside the guest (ptrace)
    /// passes the kernel's status. A backend that runs the Tool inside the
    /// guest reports a death before it happens, because the Tool dies with
    /// the guest; then only part of the status is known. For an exit, the
    /// code is exact. For a death by a signal the guest sends itself (the
    /// in-guest host's `deliver_staged_signals`), the signal is exact, and the
    /// core-dump flag of [`ExitStatus::Signaled`] is a prediction from the
    /// inputs Linux checks before it writes a core (the signal's default
    /// action, the dumpable mode, `RLIMIT_CORE` and `core_pattern`); the
    /// kernel's own flag differs when its write of the core fails. For a
    /// death a backend's final read predicts
    /// ([`Tool::exit_for_predicted_death`]: a default-fatal delivery at its
    /// runtime's return), the signal is exact and the core-dump flag is
    /// always false, whatever the default action asks for
    /// ([`crate::PredictionEnd::Death`]). A Tool must not rely on that flag
    /// from such a backend. The same holds for [`Tool::on_exit_process`].
    ///
    /// # Signals a Tool sends its own guest, under an in-guest backend
    ///
    /// The in-guest host holds a signal a Tool's injection sends the guest
    /// itself, when it would end the process, until the callback that sent
    /// it returns, and then delivers it as a tracer delivers a held signal.
    /// An injection that ends the guest (an exit, or a SIGKILL of the guest
    /// itself) ends the callback that made it there, as under a tracer; the
    /// callback does not resume. That ending is latched when the injection
    /// is made, and the guest ends even if the callback then returns. A Tool
    /// that abandons the injection's future and goes on gets no further
    /// effect on the guest through its [`Guest`]:
    ///
    /// - `inject`, `tail_inject`, `set_regs`, the signal deliveries
    ///   (`defer_signal_delivery`, `defer_signal_delivery_before_syscall`)
    ///   and `send_rpc` never complete: the callback stays parked until the
    ///   host ends the process, so a request that could block on the
    ///   coordinator is never sent;
    /// - every read and write through a `memory()` handle, one obtained
    ///   before the injection included, fails with ESRCH and copies nothing,
    ///   as a tracer's access to a tracee its injection killed fails;
    /// - the backend's blocking coordinator request for synchronous Tool
    ///   code (LiteInst's `blocking_global_rpc`) fails with ESRCH, unsent.
    ///
    /// The rest of the interface has no effect on the guest (`regs`, `pid`,
    /// `thread_state` and the other reads; `stack`, whose storage is the
    /// host's; `set_timer`, which the in-guest host refuses). The exit
    /// callbacks run afterwards with their own coordinator connection and no
    /// [`Guest`], and may use both the connection and the blocking request.
    /// Effects a Tool makes outside these interfaces (its own system calls,
    /// direct stores to guest memory, a `LocalMemory` it constructs itself)
    /// are not seen by the host, and remain the Tool's responsibility, as
    /// every such effect is.
    ///
    /// These cases are unsupported, and the host ends the process as a Tool
    /// error that names the case (exit status 125) before anything is made
    /// for it: a `tail_inject` of a call that does not end the guest outside
    /// a syscall handler (in a start-up, instruction or signal callback); a
    /// process creation (fork, vfork, clone or clone3, refused by syscall
    /// number without reading guest memory) injected outside a syscall
    /// handler; and a signal callback that has SIGALRM
    /// delivered while the guest's SIGALRM handler is kept virtual (signal
    /// phase 1), which only the backend's own delivery can reach: in place of
    /// another signal, or as the guest's own SIGALRM, held while the Tool
    /// installed the guest's handler; and installing a seccomp filter after a
    /// self-signal has been staged, including during its signal callback or
    /// while the delivery drain owns pending signals. The filter installation
    /// is refused before it executes, through both `inject` and `tail_inject`.
    ///
    /// # Supported self-signal deaths
    ///
    /// Staging covers `kill`, `tkill`, and `tgkill` aimed at the calling
    /// process or thread, for unblocked standard signals 1 through 31 with
    /// a terminating default action and no admitted guest seccomp filter.
    /// SIGTRAP uses the guest's action behind the runtime's routing handler.
    /// Explicit self-kill with SIGPIPE is included; SIGPIPE raised by a failed
    /// write is a different source and is excluded. Real-time signals cannot
    /// be named by the Tool's `Signal` and are excluded. Process-group and
    /// broadcast kill targets are excluded as well.
    ///
    /// # Self-signal deaths that remain a recorded loss
    ///
    /// The in-guest host stages a guest's self-directed fatal signal (and
    /// runs the exit callbacks before it) only when the signal's action is
    /// the guest's own default. Two cases keep the earlier behaviour, where
    /// the process dies without its exit callbacks and the Tool records that
    /// it exited without deregistering (an explicit determinism loss, never a
    /// silent pass): a signal the runtime itself handles for the guest
    /// (SIGSEGV while LiteInst routes instruction subscriptions through it,
    /// and SIGSYS, the runtime's seccomp trap), and any self-directed signal
    /// once a guest seccomp filter has been admitted, where the call runs as
    /// the guest's own, so a filter's errno is honoured. Filter admission is
    /// possible only without a creation hook and without virtual SIGALRM
    /// handler admission; a Tool such as Hermit may refuse guest filters
    /// independently. Installing the runtime before any seccomp filter is
    /// active remains the backend's unsafe launch precondition.
    ///
    /// Hardware faults, signals from another process or the scheduler, and
    /// syscall-generated SIGPIPE also retain their existing recorded loss.
    /// A standalone Tool must arrange to detect missing exit callbacks;
    /// Hermit's coordinator records the deregistration loss and strict
    /// verification refuses it.
    async fn on_exit_thread<G: GlobalRPC<Self::GlobalState>>(
        &self,
        _tid: Tid,
        _global_state: &G,
        _thread_state: Self::ThreadState,
        _exit_status: ExitStatus,
    ) -> Result<(), Error> {
        Ok(())
    }

    /// Called when a process will exit shortly or has exited. That means there
    /// will be no more intercepted events on from any thread within this
    /// process.
    ///
    /// Serves as a "destructor" for the process state (`self`), and thus takes
    /// it by move.
    /// On KVM this also consumes a constructed process cancelled before its
    /// initial thread starts, after the thread states have been consumed. It
    /// must support cleanup after fatal failure without ordinary guest RPC
    /// progress. Panic unwinding may bypass the hook.
    ///
    /// The status is exact or predicted as described for
    /// [`Tool::on_exit_thread`].
    async fn on_exit_process<G: GlobalRPC<Self::GlobalState>>(
        self,
        _pid: Pid,
        _global_state: &G,
        _exit_status: ExitStatus,
    ) -> Result<(), Error> {
        Ok(())
    }
}

/// A "noop" tool that doesn't do anything.
impl Tool for () {
    type GlobalState = ();
    type ThreadState = ();

    fn subscriptions(_cfg: &()) -> Subscription {
        Subscription::none()
    }
}

/// A handle to send messages to the global state (potentially a remote,
/// inter-process communication).
#[async_trait]
pub trait GlobalRPC<G: GlobalTool>: Sync {
    /// Send an RPC message to wherever the global state is stored, synchronously
    /// blocks the current thread until a response is received.
    async fn send_rpc(&self, message: G::Request) -> G::Response;

    /// Optionally complete an RPC without constructing or polling a future.
    ///
    /// An unsupported implementation returns the original request without
    /// sending any part of it or changing transport admission. An implementation
    /// returning `Ok` uses its ordinary authenticated channel and wire contract.
    /// This does not grant a scheduler turn, promise nonallocating arbitrary
    /// serialization, or permit a request whose completion requires this caller
    /// to yield. Transport failures retain that implementation's normal failure
    /// behavior; they must not be relabeled as an unsupported request.
    fn try_send_rpc_sync(&self, message: G::Request) -> Result<G::Response, G::Request> {
        Err(message)
    }

    /// Return the read-only tool configuration
    fn config(&self) -> &G::Config;
}

/// The default [`Tool::announce_signal_event`]: `EINVAL` for a number that is
/// not a signal, then `EOPNOTSUPP`, the Tool has not opted in.
fn not_opted_in_announcement(signal: i32) -> Result<Option<crate::SignalAnnouncement>, Errno> {
    if !(1..=64).contains(&signal) {
        return Err(Errno::EINVAL);
    }
    Err(Errno::EOPNOTSUPP)
}

#[cfg(test)]
mod pending_mask_restore_tests {
    use super::*;

    /// A handle that answers every RPC to the unit global tool.
    struct NoRpc;

    #[async_trait]
    impl GlobalRPC<()> for NoRpc {
        async fn send_rpc(&self, _message: ()) {}

        fn config(&self) -> &() {
            &()
        }
    }

    #[test]
    fn the_default_decision_refuses_every_case_by_name() {
        let usr1 = libc::SIGUSR1;
        let tid = Tid::from_raw(7);
        for (code, delivered, caught) in [
            (Errno::ERESTARTNOHAND, Some(usr1), 1u64 << (usr1 - 1)),
            (Errno::ERESTARTSYS, Some(usr1), 1 << (usr1 - 1)),
            (Errno::ERESTARTNOINTR, None, 0),
            (Errno::ERESTART_RESTARTBLOCK, Some(usr1), 0),
        ] {
            let facts = PendingMaskRestore::new(tid, Sysno::ppoll, code, delivered, 0, caught, 0);
            // The default awaits nothing, so one poll finishes it.
            let mut decided =
                <() as Tool>::resolve_restart_under_pending_mask_restore(&(), &NoRpc, facts);
            let std::task::Poll::Ready(decided) = std::future::Future::poll(
                decided.as_mut(),
                &mut std::task::Context::from_waker(std::task::Waker::noop()),
            ) else {
                panic!("the default decision awaited");
            };
            match decided {
                Err(Error::Tool(error)) => {
                    let refusal = error
                        .downcast_ref::<RestartUndecidable>()
                        .unwrap_or_else(|| panic!("{error:?}"));
                    assert_eq!(
                        *refusal,
                        RestartUndecidable {
                            syscall: Sysno::ppoll,
                            code
                        }
                    );
                    assert!(
                        refusal
                            .to_string()
                            .starts_with("restart code refused (NotDecidedByTool): ppoll"),
                        "{refusal}"
                    );
                }
                other => panic!("{code}: {other:?}"),
            }
        }
    }
}
