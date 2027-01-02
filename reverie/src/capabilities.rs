/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Static facts about how a backend runs a guest.
//!
//! A tool that models a guest (for example a deterministic scheduler) sometimes
//! has to act differently depending on what the backend underneath it does: is a
//! guest thread a host task that a host signal can reach, does the kernel finish
//! robust-list cleanup before the tool hears about a thread exit, does the tool
//! share the guest's descriptor table? [`BackendCapabilities`] answers those
//! questions, one field per fact, so the tool reads the fact it needs instead of
//! asking which backend it is running on.
//!
//! # Scope: one answer per run
//!
//! Every field is a property of the backend for the whole run. One backend runs
//! every guest thread of a run, none of these facts change while it runs, and a
//! tool that runs inside the guest receives its configuration (including this
//! struct) once, before the first guest callback. Facts that depend on a
//! particular thread or a particular request (for example where a parked signal
//! may be observed) are not here; they stay queries on [`Guest`](crate::Guest).
//!
//! # Where the values live
//!
//! The per-backend values are associated constants of this type, in the core
//! crate, rather than only in each backend crate. A host such as Hermit selects
//! a backend at run time and must configure its tool for backends it was not
//! built to link (some backends are optional, heavy builds). Each backend crate
//! still answers for itself: [`Backend::capabilities`](crate::Backend::capabilities)
//! for [`Backend`](crate::Backend) implementors, and an inherent
//! `capabilities()` on backends that do not implement that trait. Those return
//! the matching constant. The tests below pin every constant field by field.
//!
//! # What every backend does
//!
//! A fact that holds on every backend is part of the backend contract, not a
//! field here. Three that used to be fields:
//!
//! - **Registers a `syscall` instruction clobbers.** On x86-64, when a guest
//!   resumes at the instruction after its `syscall`, `%rcx` holds that
//!   instruction's address and `%r11` the guest's RFLAGS, as after a native
//!   Linux return, however the backend serviced the call. `rt_sigreturn` is not
//!   such a resumption (it restores both registers from the signal frame), nor
//!   is a successful `execve`, whose new image starts afresh.
//!   - reverie-ptrace leaves the kernel's values, and restores the guest's own
//!     after an injected call. With e9patch preprocessing, the frame a
//!     rewritten site restores is given the native values (the site's address
//!     plus two, and the guest's RFLAGS) before the call is dispatched.
//!   - reverie-dbt's client sets them after each call it skips or completes,
//!     except the private call its signal continuation makes, whose registers
//!     are the interrupted context's.
//!   - reverie-kvm returns with SYSRETQ from the staged return address and
//!     RFLAGS.
//!   - The in-guest backends (LiteInst) set them from the context captured at
//!     the guest's `syscall`: its address plus two, and the RFLAGS saved there.
//!   - SaBRe's rewriter loads them before its handler runs: the trampoline of
//!     each rewritten `syscall` sets `%r11` from RFLAGS and `%rcx` to the site's
//!     next address (SaBRe's rewriter.c, now in hermit-3rdparty-patching).
//!
//!   Two known exceptions remain:
//!   - On reverie-kvm, a signal handler whose frame is set up at a syscall's
//!     return starts with the handler's address in `%rcx` and the handler's
//!     RFLAGS in `%r11`, where Linux leaves the interrupted call's values.
//!   - On reverie-dbt, the child of a `vfork` starts with a DynamoRIO address
//!     in `%rcx` (the same value in four runs of one probe). DynamoRIO delivers
//!     no post-syscall event to it, so the client's correction does not reach
//!     it. The child of a shared-memory clone takes the same path and has not
//!     been measured.
//!
//! - **`madvise`.** A tool may forward any advice to the backend. A backend
//!   that does not implement an advice whose effect, or whose possible
//!   failure, a program can observe (what a fork copies, what a core dump
//!   holds, a punched hole) answers it with ENOSYS and the typed refusal
//!   [`UnsupportedOperation::MemoryAdvice`](crate::UnsupportedOperation::MemoryAdvice),
//!   which names the advice. Every backend implements `MADV_DONTNEED` over
//!   anonymous memory: private pages then read as zeros, and shared contents
//!   survive.
//!   - reverie-ptrace, e9patch preprocessing, reverie-dbt, the in-guest
//!     backends (LiteInst) and SaBRe let the host kernel perform the call.
//!   - reverie-kvm implements `MADV_DONTNEED` over anonymous memory; refuses
//!     it over a private file mapping, and refuses the fork, core-dump,
//!     locked-page, hole-punching, population, collapse, memory-failure and
//!     guard-region advice; answers an advice Linux does not know with EINVAL;
//!     and answers the rest (the access-pattern hints, `MADV_FREE`,
//!     `MADV_COLD`, `MADV_PAGEOUT`, the KSM and huge-page advice) as hints it
//!     does not act on, with Linux's result for the range. Linux may refuse
//!     some of those for a mapping of the wrong kind, which reverie-kvm does
//!     not model.
//!
//! - **When a `vfork` child registers.** When the tool injects a `clone`,
//!   `clone3` or `vfork` with `CLONE_VFORK`, a failed call's child never
//!   registers with the tool, and a successful call's child may register
//!   before or after the parent's call returns to the tool. A missing child at
//!   the parent's return is therefore not a failed call. A successful call's
//!   child can also be torn down before it starts (killed before its first
//!   stop), and then never registers: the tool learns of that only through
//!   the child's own teardown, so a tool that waits for the child waits for
//!   its registration, the call's failure, or that teardown.
//!   - reverie-ptrace: the kernel keeps the parent inside the call until the
//!     child execs or exits, so the child has registered before the parent's
//!     call returns.
//!   - reverie-kvm, likewise, keeps the parent inside the call until the
//!     child execs or exits (and the child's changes to its copy of the
//!     parent's private memory went back), and starts the child while the
//!     call is pending, so the child has registered before the parent's call
//!     returns.
//!
//! # Adding a field
//!
//! The struct is `#[non_exhaustive]`, so code outside this crate cannot build
//! one field by field: it starts from a constant. A new field must be given a
//! value in every constant below; there is no default to fall back on.

use serde::Deserialize;
use serde::Serialize;

/// Static, per-run facts about a backend that a tool may need to model the
/// guest correctly. The documentation at the top of
/// `reverie/src/capabilities.rs` gives their scope and ownership.
///
/// Field names describe what the backend does, never which backend it is.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BackendCapabilities {
    /// The tool runs inside the guest process and shares its descriptor table,
    /// so it can describe a guest descriptor it has not seen opened (an
    /// inherited stdio descriptor, or one passed through a descriptor-passing
    /// call) by inspecting it directly.
    pub tool_shares_guest_descriptor_table: bool,

    /// The transport between a guest thread's tool and the run's global
    /// tool carries live descriptor tables in memory, as the same Rust
    /// objects, rather than encoding each request (which can carry no
    /// table). A tool may therefore hand its descriptor table to the
    /// global tool and receive a captured descriptor back. False is
    /// fail-closed: the tool must not send a live table, because an
    /// encoding transport would deliver none and the global tool would
    /// have to refuse the run at that thread's first naming. Only a
    /// backend whose tool and global tool run in one process over an
    /// in-memory channel states true; a transport that encodes in any
    /// build (for example under debug assertions) states false even if
    /// another build passes objects directly. Absent from an older
    /// serialized value, which reads as false.
    #[serde(default)]
    pub global_rpc_carries_live_tables: bool,

    /// After a successful `execve`, the backend starts the tool afresh in the
    /// new image, and the tool rediscovers the guest's live descriptors from
    /// the process rather than keeping its own model. Descriptor state that only
    /// the tool's model holds (for example a pipe the tool made physically
    /// nonblocking while the guest still sees it as blocking) must therefore be
    /// handed across the exec explicitly.
    pub rediscovers_descriptors_after_exec: bool,

    /// A zero-timeout poll by a task that owns a loopback connection must
    /// yield its turn to another runnable task first; without that yield a
    /// poller can starve the loopback peer it is waiting for.
    pub loopback_pollers_yield_to_peers: bool,

    /// Guest clock reads may bypass the backend's time virtualization, so an
    /// absolute futex deadline may have been computed from the host clock
    /// rather than from the tool's logical clock.
    pub guest_clock_reads_bypass_backend: bool,

    /// A pending tool request from a thread that the tool has logically killed
    /// is not resolved by the kernel's exit-group teardown, so the tool must
    /// cancel it explicitly.
    pub needs_killed_thread_rpc_cancellation: bool,

    /// The backend reports a process's final physical exit separately, after
    /// the tool's logical cleanup for that process, so the tool can order
    /// guest-visible child-exit events after the kernel publishes them.
    pub reports_physical_process_exits: bool,

    /// A process leaves the host some time after its scheduler-granted exit,
    /// outside any turn, and the backend reports each such exit, once the
    /// kernel has published it to the parent, through the tool's
    /// physical-exit completion. The tool must not select another turn while
    /// such an exit is pending, or a peer could observe the exiting process's
    /// descriptors still open.
    pub process_exits_complete_asynchronously: bool,

    /// The backend reports every process child through the tool's
    /// child-registration callbacks, so the tool's own record of children is
    /// complete. When this is false the tool must not conclude ECHILD from an
    /// empty record.
    pub tracks_process_children: bool,

    /// The kernel completes a thread's robust-futex list cleanup before the
    /// backend delivers that thread's exit to the tool, so the tool can leave
    /// the owner-word update to the kernel.
    pub runs_exit_robust_list: bool,

    /// No Linux task exits for a guest thread, so Linux's exit-time walk of a
    /// thread's robust-futex list (`exit_robust_list`, run by
    /// `futex_exit_release` and `futex_exec_release`) never runs for one:
    /// nothing marks an owner word `FUTEX_OWNER_DIED` or wakes its waiter. A
    /// tool that models robust-futex owner death must make that transition
    /// itself, with the guest compare-and-exchange
    /// ([`MemoryAccess::compare_exchange_u32`](crate::syscalls::MemoryAccess::compare_exchange_u32)),
    /// which such a backend implements. Such a backend also carries an exec
    /// out itself, so it calls
    /// [`Tool::handle_exec_commit`](crate::Tool::handle_exec_commit) at each
    /// exec's point of no return, where the tool makes the walk Linux's
    /// `futex_exec_release` makes. Never true together with
    /// `runs_exit_robust_list`: a backend whose kernel walks the list must
    /// leave the word to that walk, or the word would be marked twice.
    /// - reverie-ptrace (and e9patch preprocessing, which runs on it),
    ///   reverie-dbt, the in-guest backends (LiteInst) and SaBRe run every
    ///   guest thread as a host task, whose exit runs Linux's walk;
    /// - reverie-kvm runs guest threads on its own vCPUs: their exits are the
    ///   backend's, and no Linux task exits with them.
    pub kernel_never_walks_robust_lists: bool,

    /// The backend cannot execute a process-directed signal syscall with the
    /// tool's process identifier, so the tool must translate an unambiguous
    /// process target to a specific thread.
    pub requires_thread_directed_process_signals: bool,

    /// The backend can interrupt a pipe write that the tool's scheduler has
    /// parked when another task signals the writer, preserving Linux's signal
    /// mask, disposition and syscall-restart behavior.
    pub supports_parked_write_signal_interruption: bool,

    /// The backend reports, through
    /// [`GlobalTool::on_backend_process_exited`](crate::GlobalTool::on_backend_process_exited),
    /// the moment the kernel publishes a guest child process's exit to its
    /// guest parent. Under ptrace that is when the tracer consumes the
    /// process leader's final wait status: the kernel notifies the real parent
    /// of a traced child only then. A tool can hold its schedule until the
    /// report, so the parent's exit notification is generated at a
    /// scheduler-chosen point.
    ///
    /// The report covers every ordinary, initialized process leader whose
    /// final status the tracer consumes, once each, including one killed
    /// before its exit was scheduled (it can arrive before the tool grants
    /// that exit). Processes the tool never registered or initialized (a fork
    /// child that dies during initialization, the root before it starts,
    /// unregistered children reaped at cleanup) are not reported; the tool
    /// never schedules an exit for them.
    pub reports_child_exit_publication: bool,

    /// The kernel's own child-exit `SIGCHLD` (`si_code` `CLD_EXITED`,
    /// `CLD_KILLED` or `CLD_DUMPED`) reaches the tool's signal callback with
    /// the siginfo the kernel gave it ([`Guest::signal_info`](crate::Guest::signal_info)),
    /// and the callback can suppress that instance or replace its siginfo
    /// ([`Guest::set_signal_info`](crate::Guest::set_signal_info)). A tool that
    /// also sends its own copy of a child's exit notification can then deliver
    /// one of the two and drop the other, as Linux delivers one `SIGCHLD` per
    /// child exit.
    pub reports_kernel_child_exit_signals: bool,

    /// The backend owns guest signal delivery: a host signal sent to a host
    /// task cannot reach a guest thread, and the backend offers a run-scoped
    /// process signal control (see
    /// [`BackendSignalControlMode`](crate::BackendSignalControlMode)) through
    /// which a tool publishes process signals. A tool that models real-time
    /// interval timers must publish their expiries through that control rather
    /// than by sending host signals.
    pub provides_process_signal_control: bool,

    /// The backend implements the child-wait syscalls (`wait4`, `waitid`)
    /// itself against its own process records, including the copy of the
    /// result to guest memory. A child can become waitable before the backend
    /// reports its final CPU time, and only terminal events (exits and the
    /// terminal subset of `WUNTRACED`) are waitable.
    pub emulates_child_waits: bool,

    /// While a guest installs a SIGALRM handler, the backend keeps the
    /// guest's SIGALRM action and signal mask virtual (signal phase 1): the
    /// physical action is the backend's own, the physical mask always blocks
    /// SIGALRM, and the tool owns the process's pending SIGALRM. A tool must
    /// then publish the disposition and the guest's SIGALRM blocked bit to
    /// its scheduler, and deliver pending SIGALRMs through the backend rather
    /// than by sending host signals. A backend reports this only when it can
    /// admit a handler at all; when it does not admit one in a given process,
    /// the guest's `rt_sigaction` fails and nothing is published.
    pub virtualizes_guest_sigalrm: bool,

    /// At a syscall stop the backend hands the kernel's signal delivery a
    /// restart errno (such as `ERESTARTNOHAND`), which the kernel turns into
    /// `EINTR` or a restart as Linux does, and it reports a thread's signal
    /// state in `/proc` (measured on ptrace,
    /// <https://github.com/rrnewton/hermit/issues/3146>). A tool may then let a
    /// guest signal end a blocked wait the way Linux ends it. Without it a
    /// restart errno could reach guest code, so a tool keeps such waits from
    /// being interrupted by signals.
    pub supports_blocked_wait_signal_interruption: bool,

    /// The kernel's signal state for a guest thread (actions, mask, pending
    /// sets), outside any signal the backend reserves for its own use, is the
    /// guest's own: the thread is a host task, and nothing the backend runs in
    /// the guest's process changes an action, mask bit or pending bit of an
    /// unreserved signal. A tool may then keep a copy of that state, compare
    /// it with the kernel outside the reserved signals, and decide a
    /// process-directed signal to the guest's own process from the kernel's
    /// per-thread signal sets.
    ///
    /// Until 2026-10 tools read this from
    /// `supports_blocked_wait_signal_interruption`, and every backend keeps
    /// the value that field has. False is not a statement that a backend's
    /// runtime changes the guest's signal state: a backend whose guest threads
    /// are not host tasks states false too. In-guest runtimes do install a
    /// mask of their own today, and state false until they keep it to their
    /// reserved signals.
    pub kernel_signal_state_is_guests: bool,

    /// A tool can predict which guest thread the kernel gives a
    /// process-directed signal, from each thread's guest signal mask (read
    /// from the kernel, or, where the kernel's mask is a runtime's, as that
    /// runtime publishes the guest's mask to the tool), when guest threads are
    /// serialized, so that a mask the tool reads cannot change before the
    /// kernel acts on it.
    ///
    /// On KVM no kernel makes that choice: under Tool-controlled signal
    /// delivery a guest thread takes a process-directed signal only with a
    /// delivery permit the tool reserves for it, so the target is the tool's
    /// choice, made from the masks the backend reports (`Guest::signal_sets`).
    ///
    /// Until 2026-10 tools read this from
    /// `supports_blocked_wait_signal_interruption`, and every backend but KVM
    /// keeps the value that field has. False is not a statement that the
    /// kernel's choice is unpredictable on that backend, only that no tool may
    /// rely on predicting it there yet.
    pub kernel_signal_targets_are_predictable: bool,

    /// A tool may read or signal a guest thread through the host task of the
    /// same ID (its `/proc/<tid>` entries and memory maps, or a host signal
    /// the tool sends it), and get the guest thread's own answer.
    ///
    /// Until 2026-10 tools read this from
    /// `supports_blocked_wait_signal_interruption`, and every backend keeps
    /// the value that field has. False is not a statement that guest threads are not host
    /// tasks: in-guest LiteInst and SaBRe run them as host tasks, but no tool
    /// read through them has been validated there.
    pub host_task_reads_reach_guest_threads: bool,

    /// Signals that Linux sends at host-chosen moments (a terminal's signals,
    /// a child's exit signal, those an orphaned process group receives, and
    /// those an `fcntl`, `ioctl`, `open` or `prctl` arms) reach the guest's
    /// threads as the kernel sends them, so a tool treats them as input from
    /// the host and makes no scheduler decision depend on when they arrive.
    ///
    /// Until 2026-10 tools read this from
    /// `supports_blocked_wait_signal_interruption`, and every backend keeps
    /// the value that field has. False is not a statement that such signals do not reach
    /// the guest.
    pub host_timed_signals_are_physical: bool,

    /// The backend arms a preemption timer and delivers its events, so a
    /// tool's time slice really preempts a thread that makes no syscall
    /// (<https://github.com/rrnewton/hermit/issues/4068>).
    pub delivers_preemption_timer_events: bool,

    /// Guest code can run while a tool handler is between two of its injected
    /// syscalls: the backend runs an accepted native guest signal handler
    /// inside the tool's handler, and passes that handler's syscalls to
    /// Linux. A tool must then not make two injected calls that need a
    /// descriptor number to stay unchanged between them.
    pub runs_guest_code_between_injections: bool,

    /// The tool runs inside each guest process, and before every native fork,
    /// process-copying clone or exec the backend performs for a guest, the
    /// open-file descriptions whose model must stay one copy are promoted to
    /// the tool's shared global state, and the promoted ones survive exec.
    /// Either the backend's runtime promotes them itself, because it performs
    /// those calls natively without the tool's handler (DBT), or the backend
    /// performs every such call only from the tool's handler for it, so the
    /// handler promotes first (in-guest LiteInst). A tool may then keep such a
    /// description's model (a timerfd's virtual-time expirations, say) inside
    /// the guest: every process that shares the description reaches the same
    /// copy. A backend whose tool runs outside the guest shares one copy
    /// without promoting, and reports false.
    pub promotes_open_files_before_native_lifecycle: bool,

    /// For a Tool for which [`Tool::observes_sigreturns`](crate::Tool::observes_sigreturns)
    /// holds, the backend calls [`Tool::handle_sigreturn`](crate::Tool::handle_sigreturn)
    /// once for every guest `rt_sigreturn` made through the x86-64 or aarch64
    /// syscall ABI, before it runs. Three are not reported:
    /// - an x32-ABI `rt_sigreturn`;
    /// - one the guest makes from the backend's own private page;
    /// - one that a seccomp filter of higher precedence than the backend's
    ///   (the guest's own, or one the guest inherited) turns into a
    ///   `SECCOMP_RET_USER_NOTIF` notification, which another thread can
    ///   answer with `SECCOMP_USER_NOTIF_FLAG_CONTINUE` so that the call runs
    ///   without a stop.
    ///
    /// A tool that follows handler returns from these reports must therefore
    /// still fail closed when the kernel's state disagrees with what the
    /// reports predict.
    pub reports_sigreturns: bool,

    /// How many hardware watchpoints a guest thread can hold at once
    /// ([`Guest::set_watchpoints`](crate::Guest::set_watchpoints), see
    /// [`WatchSpec`](crate::WatchSpec)); 0 when the backend sets none.
    /// The count is the thread's registers in all: where the backend
    /// serves a debugger in the same registers, watches the debugger
    /// holds occupy slots of it, so a Tool may fit fewer than this many
    /// while a debugger is attached.
    /// Whether a hit can change a timer event is a per-thread fact,
    /// [`Guest::watch_hits_keep_timer_events`](crate::Guest::watch_hits_keep_timer_events).
    pub hardware_watchpoints: u8,

    /// [`Guest::backtrace`](crate::Guest::backtrace) unwinds the current
    /// guest thread's stack and returns its frames. It may still return
    /// `None` at a particular stop, for example where the thread's registers
    /// are unavailable. False where it never returns a backtrace, so that a
    /// tool asked to report a stack at every event of some kind can refuse
    /// the request before the guest starts, rather than report no stack each
    /// time.
    /// - reverie-ptrace (and e9patch preprocessing, which runs on it) unwinds
    ///   remotely with libunwind;
    /// - reverie-dbt walks the guest's frame-pointer chain in process;
    /// - reverie-sabre returns one frame, the site of the trapped syscall;
    /// - reverie-kvm and reverie-liteinst's in-guest runtime never return one.
    pub provides_guest_backtraces: bool,

    /// The backend's process signal control (see
    /// [`provides_process_signal_control`](Self::provides_process_signal_control))
    /// lets a tool name the new parent of each child of an exiting process:
    /// after [`ProcessSignalControl::enable_orphan_placement`](crate::ProcessSignalControl::enable_orphan_placement),
    /// a process's exit leaves its children waiting for
    /// [`ProcessSignalControl::place_orphans`](crate::ProcessSignalControl::place_orphans),
    /// which moves each one to a live process of the run (a child subreaper,
    /// as Linux's `find_new_reaper` chooses one) or to the PID namespace's
    /// init. A tool that models `PR_SET_CHILD_SUBREAPER` on a backend that
    /// emulates child waits itself (`emulates_child_waits`) needs this, so
    /// that the backend's waits, `SIGCHLD` and `getppid` follow the parent the
    /// tool chose.
    pub places_orphans: bool,

    /// The parent-death signals the backend's process signal control
    /// publishes for a tool that decided them
    /// ([`ProcessSignalControl::publish_parent_death_signal`](crate::ProcessSignalControl::publish_parent_death_signal)),
    /// as a kernel signal set (bit `n - 1` for signal `n`), each with Linux's
    /// siginfo to an exact process lifetime; it rejects any other. 0: it
    /// publishes none. A tool that holds `PR_SET_PDEATHSIG` values itself can
    /// then send these on a backend whose guest threads no host signal
    /// reaches, and leave any other to the backend's own `PR_SET_PDEATHSIG`.
    pub publishable_parent_death_signals: u64,

    /// How the backend counts the RCB clock whose coordinates a tool records
    /// and replays, or `None` where that counter is not a qualified contract.
    /// Absent from an older serialized value, which reads as `None`.
    #[serde(default)]
    pub rcb_clock_contract: Option<RcbClockContract>,

    /// Whether the backend's branch count is exact at every event, so a tool
    /// may build virtual time from it whether or not slices are on.
    #[serde(default)]
    pub exact_branch_count: bool,
}

/// A qualified way of counting the RCB clock.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RcbClockContract {
    /// A perf counter on the guest thread's own host task, counting its user
    /// mode only (kernel, hypervisor and guest-mode execution excluded), read
    /// as the raw count with no offsets: the ptrace backend's timer and clock.
    PerfCounterOnTargetThreadUserOnly,
}

/// Bit `signal - 1` of a kernel signal set.
const fn signal_bit(signal: libc::c_int) -> u64 {
    1 << (signal - 1)
}

/// The parent-death signals reverie-kvm's process signal control publishes
/// (`BackendCapabilities::publishable_parent_death_signals`): every standard
/// signal (1 to 31), `SIGKILL` included, but `SIGCHLD`, which its signal
/// queues carry only for a child's exit, and the stop signals (`SIGSTOP`,
/// `SIGTSTP`, `SIGTTIN`, `SIGTTOU`), as it has no stopped state.
const KVM_PUBLISHABLE_PARENT_DEATH_SIGNALS: u64 = (signal_bit(32) - 1)
    & !(signal_bit(libc::SIGCHLD)
        | signal_bit(libc::SIGSTOP)
        | signal_bit(libc::SIGTSTP)
        | signal_bit(libc::SIGTTIN)
        | signal_bit(libc::SIGTTOU));

impl BackendCapabilities {
    /// `reverie-ptrace`: every guest thread is a host task stopped and resumed
    /// through ptrace, so the kernel does most of the work.
    pub const PTRACE: Self = Self {
        tool_shares_guest_descriptor_table: false,
        // Ptrace encodes its RPC requests under debug assertions, so a
        // live table cannot be promised to reach the global tool.
        global_rpc_carries_live_tables: false,
        rediscovers_descriptors_after_exec: false,
        loopback_pollers_yield_to_peers: false,
        guest_clock_reads_bypass_backend: false,
        needs_killed_thread_rpc_cancellation: false,
        reports_physical_process_exits: false,
        process_exits_complete_asynchronously: false,
        tracks_process_children: true,
        runs_exit_robust_list: true,
        kernel_never_walks_robust_lists: false,
        requires_thread_directed_process_signals: false,
        supports_parked_write_signal_interruption: true,
        reports_child_exit_publication: true,
        reports_kernel_child_exit_signals: true,
        provides_process_signal_control: false,
        emulates_child_waits: false,
        virtualizes_guest_sigalrm: false,
        supports_blocked_wait_signal_interruption: true,
        kernel_signal_state_is_guests: true,
        kernel_signal_targets_are_predictable: true,
        host_task_reads_reach_guest_threads: true,
        host_timed_signals_are_physical: true,
        delivers_preemption_timer_events: true,
        runs_guest_code_between_injections: false,
        promotes_open_files_before_native_lifecycle: false,
        // The report reads an x86-64 or aarch64 signal frame.
        reports_sigreturns: cfg!(target_arch = "x86_64") || cfg!(target_arch = "aarch64"),
        // DR0-DR3 on x86-64; arm64 watchpoints are not implemented yet.
        hardware_watchpoints: if cfg!(target_arch = "x86_64") { 4 } else { 0 },
        provides_guest_backtraces: true,
        // The kernel re-parents orphans and sends parent-death signals itself.
        places_orphans: false,
        publishable_parent_death_signals: 0,
        rcb_clock_contract: Some(RcbClockContract::PerfCounterOnTargetThreadUserOnly),
        exact_branch_count: false,
    };

    /// `reverie-e9patch`: the guest is rewritten ahead of time and then run
    /// under the ptrace tracer, so its run-time facts are ptrace's, except
    /// that a rewritten `rt_sigreturn` site runs the call without a seccomp
    /// stop (an injected trap, or the ahead-of-time dispatcher's direct tail
    /// execution), so it does not report sigreturns.
    pub const E9PATCH: Self = Self {
        reports_sigreturns: false,
        // Not qualified for recorded RCB coordinates.
        rcb_clock_contract: None,
        ..Self::PTRACE
    };

    /// `reverie-liteinst` with its in-guest runtime: the tool runs in the
    /// guest, with no ptrace exit-group teardown behind it.
    pub const LITEINST_IN_GUEST: Self = Self {
        needs_killed_thread_rpc_cancellation: true,
        process_exits_complete_asynchronously: true,
        runs_exit_robust_list: false,
        supports_parked_write_signal_interruption: false,
        reports_child_exit_publication: false,
        // Its in-guest runtime gives the tool no siginfo.
        reports_kernel_child_exit_signals: false,
        virtualizes_guest_sigalrm: true,
        supports_blocked_wait_signal_interruption: false,
        kernel_signal_state_is_guests: false,
        kernel_signal_targets_are_predictable: false,
        host_task_reads_reach_guest_threads: false,
        host_timed_signals_are_physical: false,
        delivers_preemption_timer_events: false,
        runs_guest_code_between_injections: true,
        promotes_open_files_before_native_lifecycle: true,
        reports_sigreturns: false,
        hardware_watchpoints: 0,
        provides_guest_backtraces: false,
        // Not qualified for recorded RCB coordinates.
        rcb_clock_contract: None,
        ..Self::PTRACE
    };

    /// `reverie-sabre`: the tool runs inside the guest process as a SaBRe
    /// plugin, under a ptrace supervisor that reaps processes.
    pub const SABRE: Self = Self {
        tool_shares_guest_descriptor_table: true,
        rediscovers_descriptors_after_exec: true,
        loopback_pollers_yield_to_peers: true,
        guest_clock_reads_bypass_backend: true,
        needs_killed_thread_rpc_cancellation: true,
        reports_physical_process_exits: true,
        runs_exit_robust_list: false,
        supports_parked_write_signal_interruption: false,
        reports_child_exit_publication: false,
        supports_blocked_wait_signal_interruption: false,
        kernel_signal_state_is_guests: false,
        kernel_signal_targets_are_predictable: false,
        host_task_reads_reach_guest_threads: false,
        host_timed_signals_are_physical: false,
        delivers_preemption_timer_events: false,
        runs_guest_code_between_injections: true,
        reports_sigreturns: false,
        hardware_watchpoints: 0,
        // Not qualified for recorded RCB coordinates.
        rcb_clock_contract: None,
        ..Self::PTRACE
    };

    /// `reverie-dbt`: the guest runs under dynamic binary translation with the
    /// tool in the guest process.
    pub const DBT: Self = Self {
        tool_shares_guest_descriptor_table: true,
        rediscovers_descriptors_after_exec: true,
        needs_killed_thread_rpc_cancellation: true,
        tracks_process_children: false,
        runs_exit_robust_list: false,
        requires_thread_directed_process_signals: true,
        supports_parked_write_signal_interruption: false,
        reports_child_exit_publication: false,
        // The callback gets the siginfo and can suppress or replace it, but no
        // run has yet shown the kernel's own child-exit copy reaching it.
        reports_kernel_child_exit_signals: false,
        supports_blocked_wait_signal_interruption: false,
        kernel_signal_state_is_guests: false,
        kernel_signal_targets_are_predictable: false,
        host_task_reads_reach_guest_threads: false,
        host_timed_signals_are_physical: false,
        delivers_preemption_timer_events: false,
        promotes_open_files_before_native_lifecycle: true,
        reports_sigreturns: false,
        hardware_watchpoints: 0,
        // Not qualified for recorded RCB coordinates.
        rcb_clock_contract: None,
        ..Self::PTRACE
    };

    /// `reverie-kvm`: guest threads run in a virtual machine that the backend
    /// drives, and the backend implements many syscalls itself.
    pub const KVM: Self = Self {
        // The tool and the global tool run in this one process and the
        // channel between them passes requests as objects in memory.
        global_rpc_carries_live_tables: true,
        needs_killed_thread_rpc_cancellation: true,
        runs_exit_robust_list: false,
        // Guest threads run on the backend's vCPUs: no Linux task exits with
        // one, so no kernel walk marks its robust-futex owner words.
        kernel_never_walks_robust_lists: true,
        provides_process_signal_control: true,
        emulates_child_waits: true,
        reports_child_exit_publication: false,
        // No run has shown the kernel's own child-exit copy reaching the tool.
        reports_kernel_child_exit_signals: false,
        supports_blocked_wait_signal_interruption: false,
        kernel_signal_state_is_guests: false,
        // The backend chooses no receiver for a process-directed signal: under
        // Tool-controlled signal delivery a thread takes one only with the
        // delivery permit the tool reserves for it, and the tool reads every
        // thread's guest mask from the backend (`Guest::signal_sets`) while
        // guest threads are serialized. The tool's choice is the target.
        kernel_signal_targets_are_predictable: true,
        host_task_reads_reach_guest_threads: false,
        host_timed_signals_are_physical: false,
        reports_sigreturns: false,
        hardware_watchpoints: 0,
        provides_guest_backtraces: false,
        places_orphans: true,
        publishable_parent_death_signals: KVM_PUBLISHABLE_PARENT_DEATH_SIGNALS,
        // Not qualified for recorded RCB coordinates.
        rcb_clock_contract: None,
        exact_branch_count: true,
        ..Self::PTRACE
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every field of `caps`, by name, so a test can compare a whole constant
    /// against a literal table. Serializing covers every field, including ones
    /// added later, and a new field makes every table below fail until it is
    /// given a value.
    fn table(caps: BackendCapabilities) -> serde_json::Value {
        serde_json::to_value(caps).unwrap()
    }

    fn ptrace_table() -> serde_json::Value {
        serde_json::json!({
            "tool_shares_guest_descriptor_table": false,
            "global_rpc_carries_live_tables": false,
            "rediscovers_descriptors_after_exec": false,
            "loopback_pollers_yield_to_peers": false,
            "guest_clock_reads_bypass_backend": false,
            "needs_killed_thread_rpc_cancellation": false,
            "reports_physical_process_exits": false,
            "process_exits_complete_asynchronously": false,
            "tracks_process_children": true,
            "runs_exit_robust_list": true,
            "kernel_never_walks_robust_lists": false,
            "requires_thread_directed_process_signals": false,
            "supports_parked_write_signal_interruption": true,
            "reports_child_exit_publication": true,
            "reports_kernel_child_exit_signals": true,
            "provides_process_signal_control": false,
            "emulates_child_waits": false,
            "virtualizes_guest_sigalrm": false,
            "supports_blocked_wait_signal_interruption": true,
            "kernel_signal_state_is_guests": true,
            "kernel_signal_targets_are_predictable": true,
            "host_task_reads_reach_guest_threads": true,
            "host_timed_signals_are_physical": true,
            "delivers_preemption_timer_events": true,
            "runs_guest_code_between_injections": false,
            "promotes_open_files_before_native_lifecycle": false,
            "reports_sigreturns": cfg!(target_arch = "x86_64") || cfg!(target_arch = "aarch64"),
            "hardware_watchpoints": if cfg!(target_arch = "x86_64") { 4 } else { 0 },
            "provides_guest_backtraces": true,
            "places_orphans": false,
            "publishable_parent_death_signals": 0,
            "rcb_clock_contract": "PerfCounterOnTargetThreadUserOnly",
            "exact_branch_count": false,
        })
    }

    /// The ptrace table with `changes` applied; every key in `changes` must
    /// already exist and must actually change, so a table cannot list a no-op.
    /// Off x86-64 ptrace sets no watchpoints, so there a
    /// `hardware_watchpoints: 0` change is the no-op it would be, and is
    /// dropped.
    fn ptrace_with(mut changes: serde_json::Value) -> serde_json::Value {
        if !cfg!(target_arch = "x86_64") {
            let changes = changes.as_object_mut().unwrap();
            changes.remove("hardware_watchpoints");
        }
        let mut table = ptrace_table();
        for (key, value) in changes.as_object().unwrap() {
            let slot = table
                .get_mut(key)
                .unwrap_or_else(|| panic!("unknown field {key}"));
            assert_ne!(slot, value, "{key} does not differ from ptrace");
            *slot = value.clone();
        }
        table
    }

    #[test]
    fn ptrace_capabilities() {
        assert_eq!(table(BackendCapabilities::PTRACE), ptrace_table());
    }

    #[test]
    fn e9patch_capabilities_are_ptraces_but_for_sigreturn_reports() {
        assert_eq!(
            table(BackendCapabilities::E9PATCH),
            ptrace_with(serde_json::json!({
                "reports_sigreturns": false,
                "rcb_clock_contract": null,
            }))
        );
    }

    #[test]
    fn liteinst_in_guest_capabilities() {
        assert_eq!(
            table(BackendCapabilities::LITEINST_IN_GUEST),
            ptrace_with(serde_json::json!({
                "needs_killed_thread_rpc_cancellation": true,
                "process_exits_complete_asynchronously": true,
                "runs_exit_robust_list": false,
                "supports_parked_write_signal_interruption": false,
                "reports_child_exit_publication": false,
                "reports_kernel_child_exit_signals": false,
                "virtualizes_guest_sigalrm": true,
                "supports_blocked_wait_signal_interruption": false,
                "kernel_signal_state_is_guests": false,
                "kernel_signal_targets_are_predictable": false,
                "host_task_reads_reach_guest_threads": false,
                "host_timed_signals_are_physical": false,
                "delivers_preemption_timer_events": false,
                "runs_guest_code_between_injections": true,
                "promotes_open_files_before_native_lifecycle": true,
                "reports_sigreturns": false,
                "hardware_watchpoints": 0,
                "provides_guest_backtraces": false,
                "rcb_clock_contract": null,
            }))
        );
    }

    #[test]
    fn sabre_capabilities() {
        assert_eq!(
            table(BackendCapabilities::SABRE),
            ptrace_with(serde_json::json!({
                "tool_shares_guest_descriptor_table": true,
                "rediscovers_descriptors_after_exec": true,
                "loopback_pollers_yield_to_peers": true,
                "guest_clock_reads_bypass_backend": true,
                "needs_killed_thread_rpc_cancellation": true,
                "reports_physical_process_exits": true,
                "runs_exit_robust_list": false,
                "supports_parked_write_signal_interruption": false,
                "reports_child_exit_publication": false,
                "supports_blocked_wait_signal_interruption": false,
                "kernel_signal_state_is_guests": false,
                "kernel_signal_targets_are_predictable": false,
                "host_task_reads_reach_guest_threads": false,
                "host_timed_signals_are_physical": false,
                "delivers_preemption_timer_events": false,
                "runs_guest_code_between_injections": true,
                "reports_sigreturns": false,
                "hardware_watchpoints": 0,
                "rcb_clock_contract": null,
            }))
        );
    }

    #[test]
    fn dbt_capabilities() {
        assert_eq!(
            table(BackendCapabilities::DBT),
            ptrace_with(serde_json::json!({
                "tool_shares_guest_descriptor_table": true,
                "rediscovers_descriptors_after_exec": true,
                "needs_killed_thread_rpc_cancellation": true,
                "tracks_process_children": false,
                "runs_exit_robust_list": false,
                "requires_thread_directed_process_signals": true,
                "supports_parked_write_signal_interruption": false,
                "reports_child_exit_publication": false,
                "reports_kernel_child_exit_signals": false,
                "supports_blocked_wait_signal_interruption": false,
                "kernel_signal_state_is_guests": false,
                "kernel_signal_targets_are_predictable": false,
                "host_task_reads_reach_guest_threads": false,
                "host_timed_signals_are_physical": false,
                "delivers_preemption_timer_events": false,
                "promotes_open_files_before_native_lifecycle": true,
                "reports_sigreturns": false,
                "hardware_watchpoints": 0,
                "rcb_clock_contract": null,
            }))
        );
    }

    #[test]
    fn kvm_capabilities() {
        assert_eq!(
            table(BackendCapabilities::KVM),
            ptrace_with(serde_json::json!({
                "needs_killed_thread_rpc_cancellation": true,
                "runs_exit_robust_list": false,
                "kernel_never_walks_robust_lists": true,
                "provides_process_signal_control": true,
                "emulates_child_waits": true,
                "reports_child_exit_publication": false,
                "reports_kernel_child_exit_signals": false,
                "supports_blocked_wait_signal_interruption": false,
                "kernel_signal_state_is_guests": false,
                "host_task_reads_reach_guest_threads": false,
                "host_timed_signals_are_physical": false,
                "reports_sigreturns": false,
                "hardware_watchpoints": 0,
                "provides_guest_backtraces": false,
                "places_orphans": true,
                // Signals 1 to 31 but SIGCHLD (17) and SIGSTOP, SIGTSTP,
                // SIGTTIN and SIGTTOU (19 to 22).
                "publishable_parent_death_signals": 0x7fc2_ffff_u64,
                "global_rpc_carries_live_tables": true,
                "rcb_clock_contract": null,
                "exact_branch_count": true,
            }))
        );
    }

    /// A kernel either walks a dying thread's robust list or never does: no
    /// constant claims both, so a tool never marks a word that Linux's own
    /// walk marks again.
    #[test]
    fn no_backend_both_runs_and_never_runs_the_kernel_robust_list_walk() {
        for (name, caps) in [
            ("PTRACE", BackendCapabilities::PTRACE),
            ("E9PATCH", BackendCapabilities::E9PATCH),
            ("LITEINST_IN_GUEST", BackendCapabilities::LITEINST_IN_GUEST),
            ("SABRE", BackendCapabilities::SABRE),
            ("DBT", BackendCapabilities::DBT),
            ("KVM", BackendCapabilities::KVM),
        ] {
            assert!(
                !(caps.runs_exit_robust_list && caps.kernel_never_walks_robust_lists),
                "{name}"
            );
        }
    }

    /// A value serialized before `rcb_clock_contract` existed reads as no
    /// qualified RCB clock, never as ptrace's.
    #[test]
    fn an_older_serialized_value_has_no_rcb_clock_contract() {
        let mut older = table(BackendCapabilities::PTRACE);
        older.as_object_mut().unwrap().remove("rcb_clock_contract");
        let caps: BackendCapabilities = serde_json::from_value(older).unwrap();
        assert_eq!(caps.rcb_clock_contract, None);
        assert_eq!(
            BackendCapabilities {
                rcb_clock_contract: BackendCapabilities::PTRACE.rcb_clock_contract,
                ..caps
            },
            BackendCapabilities::PTRACE
        );
    }

    #[test]
    fn capabilities_round_trip_through_serde() {
        for caps in [
            BackendCapabilities::PTRACE,
            BackendCapabilities::E9PATCH,
            BackendCapabilities::LITEINST_IN_GUEST,
            BackendCapabilities::SABRE,
            BackendCapabilities::DBT,
            BackendCapabilities::KVM,
        ] {
            let json = serde_json::to_string(&caps).unwrap();
            assert_eq!(
                serde_json::from_str::<BackendCapabilities>(&json).unwrap(),
                caps
            );
        }
    }
}
