/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Guest (i.e. thread) structure and traits

use async_trait::async_trait;
use reverie_syscalls::Errno;
use reverie_syscalls::MemoryAccess;
use reverie_syscalls::SyscallInfo;
use reverie_syscalls::Sysno;

use crate::Never;
use crate::Pid;
use crate::SignalEvent;
use crate::auxv::Auxv;
use crate::backtrace::Backtrace;
use crate::error::Error;
use crate::stack::Stack;
use crate::timer::TimerSchedule;
use crate::tool::GlobalRPC;
use crate::tool::GlobalTool;
use crate::tool::Tool;

/// The interception semantics of one returning Tool injection.
///
/// This is a closed contract, not a general "read-only syscall" mode.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InjectionPurpose {
    /// Preserve ordinary application syscall interposition.
    Application = 0,
    /// Validate only a pselect6 outer signal-mask wrapper.
    ///
    /// The trusted Tool must supply pselect6 with nfds zero, null fdsets, the
    /// original outer-wrapper pointer, and readable Guest::stack scratch
    /// containing { tv_sec: 0, tv_nsec: 1_000_000_000 }. The scratch and its
    /// unchanged contents must remain live through the awaited injection.
    /// Linux then rejects after copying the outer wrapper and before reading
    /// the inner mask, installing it, waiting, copying output or changing state.
    ///
    /// Instrumentation must not apply the application's temporary mask or
    /// consume/deliver pending signals because of this probe. Genuine async
    /// arrivals and authenticated pre-entry interruption keep their existing
    /// semantics. This purpose is invalid for other syscall families or a
    /// valid timeout. The backend trusts this construction; it does not
    /// duplicate Linux argument validation.
    Pselect6WrapperValidation = 1,
}

/// An optional process-local delivery hook for the one shared tail-start event.
/// It owns no sequence, subscriber or socket. A runtime may install it once;
/// the callback must use that runtime's admitted logging cut synchronously,
/// before an ending tail is published. Installing it grants no Guest authority.
pub type TailStartForwarder = fn(Pid, Sysno);
static TAIL_START_FORWARDER: std::sync::OnceLock<TailStartForwarder> = std::sync::OnceLock::new();

/// Select explicit delivery for the shared tail-start diagnostic. Other Tools
/// and runtimes retain the ordinary tracing event by default.
pub fn set_tail_start_forwarder(forwarder: TailStartForwarder) -> Result<(), &'static str> {
    TAIL_START_FORWARDER
        .set(forwarder)
        .map_err(|_| "tail-start forwarder installed twice")
}

/// Observe one admitted tail handoff, before its first effect or ending latch.
/// Callers retain all their existing guards. Polls, ending re-entry and refused
/// callback scopes must not call this function. This is not syscall completion.
pub fn observe_tail_start(tid: Pid, number: Sysno) {
    if let Some(forwarder) = TAIL_START_FORWARDER.get() {
        forwarder(tid, number);
    } else {
        // This shared Guest operation owns its diagnostic independently of
        // an ambient backend setup/dispatch span. The real TID is explicit.
        tracing::info!(target: "reverie::guest", parent: None,
            "[tool] (tid {}) admitted tail syscall: {}", tid, number);
    }
}

/// Backend facts permitting a shared controller to inspect this physical task.
///
/// The procfs identity names the authenticated root directory of the backend's
/// initial procfs view, not a task directory. A controller must match that view
/// and its registered task incarnation, and exclude all other guest execution,
/// before opening a temporary metadata descriptor. This is not itself a
/// scheduling grant or permission to inspect an arbitrary process.
///
/// `Some` also attests that RPCs use an external controller and that no native
/// child admission or copied-execution uncertainty remains. Under the shared
/// controller's exclusive-execution guard, that certainty lasts through a
/// non-yielding synchronous request; the caller must not inject a lifecycle or
/// namespace operation between obtaining the fact and sending that request.
/// The numeric fields alone convey none of this authority.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    serde::Serialize,
    serde::Deserialize
)]
pub struct ControllerCaptureFact {
    /// Physical process ID in the authenticated procfs view.
    pub physical_pid: Pid,
    /// Physical thread ID in the authenticated procfs view.
    pub physical_tid: Pid,
    /// Device of the authenticated procfs root directory.
    pub procfs_device: u64,
    /// Inode of the authenticated procfs root directory.
    pub procfs_inode: u64,
}

/// What a backend reports about a task whose next successful exec it can
/// carry opaque Tool bytes into ([`Guest::exec_handoff_supported`],
/// [`Guest::set_exec_handoff`]).
///
/// The backend reads every field from the live task when it answers. None of
/// them is copied from the Tool's own records, so a Tool may compare them with
/// those records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExecHandoffSite {
    /// The task's thread ID as the kernel names it, read by the backend from
    /// the live task (for example with a raw `gettid`).
    pub physical_tid: Pid,
}

impl ExecHandoffSite {
    /// The facts a backend read from the live task.
    pub fn new(physical_tid: Pid) -> Self {
        Self { physical_tid }
    }
}

/// How a backend answers a seccomp filter install that the image this task's
/// next successful exec starts makes before the backend's runtime is
/// installed in it ([`Guest::set_exec_filter_install_answer`]), for a backend
/// that carries the image across that interval itself.
///
/// The install is `seccomp(SECCOMP_SET_MODE_FILTER, flags, program)` or
/// `prctl(PR_SET_SECCOMP, mode, program)`; Linux reads the first argument of
/// each as 32 bits. Every other seccomp operation and prctl option is the
/// image's own call either way, and Linux answers it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FilterInstallAnswer {
    /// Linux answers the install: it installs a valid filter, or refuses the
    /// call with its own errno. The default.
    #[default]
    Undeclared,
    /// The backend answers an install Linux would accept, without installing
    /// anything ([`DeclaredFilterInstallAnswer`]).
    Declared(DeclaredFilterInstallAnswer),
}

/// The errnos of a [`FilterInstallAnswer::Declared`] answer. Built only by
/// [`DeclaredFilterInstallAnswer::new`], so every errno is one Linux can
/// return (1 to 4095).
///
/// The backend first makes the install with its program pointer NULL. Linux
/// answers that call with EFAULT only when it accepted the call's operation,
/// flags or mode and reached the copy of the program, and installs nothing; any
/// other answer (an errno, or a decision of another filter) is the install's
/// answer. After EFAULT, a `seccomp` install gets `flags_errno` when its flags
/// name a bit outside `flags_admitted`, else `null_errno` when its program
/// pointer is NULL, else `seccomp_errno`; a `prctl` install gets
/// `prctl_errno`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeclaredFilterInstallAnswer {
    flags_admitted: u32,
    flags_errno: Errno,
    null_errno: Errno,
    seccomp_errno: Errno,
    prctl_errno: Errno,
}

impl DeclaredFilterInstallAnswer {
    /// A declared answer. Refuses with `EINVAL`, building nothing, when an
    /// errno is outside 1 to 4095, the range Linux returns errnos in.
    pub fn new(
        flags_admitted: u32,
        flags_errno: Errno,
        null_errno: Errno,
        seccomp_errno: Errno,
        prctl_errno: Errno,
    ) -> Result<Self, Errno> {
        if [flags_errno, null_errno, seccomp_errno, prctl_errno]
            .iter()
            .any(|errno| !(1..=4095).contains(&errno.into_raw()))
        {
            return Err(Errno::EINVAL);
        }
        Ok(Self {
            flags_admitted,
            flags_errno,
            null_errno,
            seccomp_errno,
            prctl_errno,
        })
    }

    /// The `seccomp` filter flags an answered install may name.
    pub fn flags_admitted(&self) -> u32 {
        self.flags_admitted
    }

    /// The answer to a `seccomp` install whose flags name a bit outside
    /// [`Self::flags_admitted`].
    pub fn flags_errno(&self) -> Errno {
        self.flags_errno
    }

    /// The answer to a `seccomp` install whose program pointer is NULL.
    pub fn null_errno(&self) -> Errno {
        self.null_errno
    }

    /// The answer to any other `seccomp` install.
    pub fn seccomp_errno(&self) -> Errno {
        self.seccomp_errno
    }

    /// The answer to a `prctl(PR_SET_SECCOMP, ...)` install.
    pub fn prctl_errno(&self) -> Errno {
        self.prctl_errno
    }
}

/// The logical kind of a guest memory region reported by
/// [`Guest::detlog_memory_regions`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetlogRegionKind {
    /// The current thread's user stack.
    Stack,
    /// The program-break heap.
    Heap,
}

/// A guest-address-space memory region a backend can expose for deterministic
/// memory-map logging (`--detlog-stack` / `--detlog-heap`).
///
/// The `[start, end)` bounds are guest virtual addresses readable through
/// [`Guest::memory`]. This exists for out-of-process backends (for example the
/// KVM backend) where [`Guest::pid`] is the host VMM process rather than a
/// process whose `/proc/<pid>/maps` describes the guest's own address space, so
/// the default `/proc`-based enumeration would read the wrong process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetlogMemoryRegion {
    /// Which logical region this is.
    pub kind: DetlogRegionKind,
    /// Inclusive start guest virtual address.
    pub start: u64,
    /// Exclusive end guest virtual address.
    pub end: u64,
}

/// Why [`Guest::set_blocked_signals`] did not set the mask. `Unsupported` and
/// `RestorePending` are refusals made before anything changed; `Gone` and
/// `Failed` can follow a write.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    thiserror::Error,
    serde::Serialize,
    serde::Deserialize
)]
pub enum MaskChangeRefused {
    /// The backend cannot change the mask at this stop. Nothing was changed.
    #[error("the backend cannot set the blocked-signal mask at this stop")]
    Unsupported,
    /// A mask-swapping syscall's temporary mask (`effective`) is in effect and
    /// its restore of `saved` is pending; changing the mask would discard that
    /// restore. Nothing was changed.
    #[error("a temporary signal mask {effective:#x} is in effect, restoring {saved:#x}")]
    RestorePending {
        /// The mask the pending restore would put back.
        saved: u64,
        /// The mask the kernel dequeues under now.
        effective: u64,
    },
    /// The thread is gone. Nothing will resume it.
    #[error("the thread is gone")]
    Gone,
    /// The change failed with `errno`, possibly after the new mask was
    /// written. The backend then tried to put the old mask back: when
    /// `mask_unknown` is false, the thread's mask is the one before the call;
    /// when it is true, the mask could not be confirmed, and the caller must
    /// not resume the guest as if it were known.
    #[error("setting the blocked-signal mask failed ({errno}); mask unknown: {mask_unknown}")]
    Failed {
        /// The error that stopped the change.
        errno: Errno,
        /// Whether the thread's mask may be neither the old nor the new one.
        mask_unknown: bool,
    },
}

/// An exclusively runtime-owned half-open interval in a guest address space.
///
/// These facts do not describe a complete guest VMA inventory. Tools decide
/// how to project them into observations without hiding adjacent guest bytes.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    serde::Serialize,
    serde::Deserialize
)]
pub struct RuntimePrivateMemoryRegion {
    /// Inclusive virtual address.
    pub start: u64,
    /// Exclusive virtual address.
    pub end: u64,
}

/// A bounded set of private intervals belonging to one address-space image.
///
/// The opaque owner and version are meaningful only within the authenticated
/// run that supplied them. They must not be reconstructed from a PID or an
/// address. A Tool may retain the snapshot for a bound target, but must validate
/// it before and after observing that target. Validation cannot silently
/// substitute the calling task's image.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RuntimePrivateMemorySnapshot {
    /// Backend-owned lifetime identity, opaque to the Tool.
    pub owner: [u64; 4],
    /// Non-reused revision of this owner's authority.
    pub version: u64,
    /// Exclusively owned intervals; no allocator lock is retained.
    pub regions: Vec<RuntimePrivateMemoryRegion>,
}

/// Result from a backend that advertises private-memory ownership facts.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RuntimePrivateMemory {
    /// Current authoritative facts, subject to live validation.
    Ready(RuntimePrivateMemorySnapshot),
    /// The provider cannot establish current ownership. This is not the
    /// absence of a provider and must not authorize a best-effort projection.
    Unavailable,
}

/// A representation of a guest task (thread).
#[async_trait]
pub trait Guest<T: Tool>: Send + GlobalRPC<T::GlobalState> {
    /// Access to guest memory
    type Memory: MemoryAccess + Send;

    /// Access to guest stack
    type Stack: Send + Stack;

    /// Thread ID of the guest task.
    fn tid(&self) -> Pid;

    /// Process ID of the process containing the guest task.
    fn pid(&self) -> Pid;

    /// Facts for a synchronous controller capture while this task is stopped.
    ///
    /// `Some` additionally certifies that no backend-native child is outside
    /// Tool admission. It remains valid only while the caller retains its
    /// exclusive shared execution turn and does not resume or inject a guest
    /// lifecycle operation. Unknown ownership, lost state, or an unmediated
    /// execution history must return `None`. Other backends default to no fact.
    fn controller_capture_fact(&self) -> Option<ControllerCaptureFact> {
        None
    }

    /// Process ID of the parent process. Returns `None` if this is the root of
    /// the traced process tree. A return value of `None` does not necessarily
    /// mean it is the root process in the system.
    fn ppid(&self) -> Option<Pid>;

    /// Returns true if this thread is the thread group leader (i.e., the main
    /// thread).
    fn is_main_thread(&self) -> bool {
        self.tid() == self.pid()
    }

    /// Returns true if this is considered the root process of the traced task
    /// tree (i.e., if `getppid()` returns `None`).
    fn is_root_process(&self) -> bool {
        self.ppid().is_none()
    }

    /// Returns true if this is considered the root thread of the traced task
    /// tree (i.e., if `getppid()` returns `None` and `is_main_thread` returns
    /// true).
    fn is_root_thread(&self) -> bool {
        self.is_root_process() && self.is_main_thread()
    }

    /// Whether this task is still executing the launcher for a spawned Command.
    ///
    /// This is logging provenance, not a guest identity or execution-mode test.
    /// A backend may return true only for its Command-launch root before the
    /// first successful exec replaces the inherited launcher address space.
    /// Function tests, attached tasks, descendants and post-exec guest tasks
    /// must return false. Callers must additionally establish the type of any
    /// value before formatting a launch-image pointer as a host address.
    fn is_command_bootstrap(&self) -> bool {
        false
    }

    /// Whether this task is executing a backend-owned, guest-resident
    /// runtime's bootstrap on the guest's behalf, rather than guest code.
    ///
    /// A backend may return true only for the one thread that executed a
    /// validated runtime-begin event, and only until the matching event that
    /// ends the bootstrap of that exec generation: the runtime's ready report,
    /// or its report that preparation failed. These events are trap points at
    /// fixed positions in the traced program, so the window is deterministic.
    /// Backends without a guest-resident runtime, every other thread or forked
    /// process, and every task outside such a window, return false.
    ///
    /// The window covers the runtime's own preparation between those two
    /// events. Guest constructors that run before the begin event (for example
    /// those of the executable's `DT_NEEDED` libraries) or after the ending
    /// event are outside it. One kind of guest code is inside it: code that
    /// the runtime reaches through an import the guest interposes on, such as
    /// an exported `malloc` or `open64`. It runs on the bootstrapping thread
    /// and is reported as part of the bootstrap.
    ///
    /// The syscalls issued in this window are still delivered to the Tool,
    /// which must still handle them: the Tool keeps full knowledge of the file
    /// descriptors and mappings they create. A Tool that models guest-visible
    /// resource consumption, such as a virtual clock charged per syscall, must
    /// not attribute these syscalls to the guest. Otherwise the same program
    /// observes a different state under a backend that performs no such
    /// bootstrap.
    fn is_backend_runtime_bootstrap(&self) -> bool {
        false
    }

    /// Whether `fd` in this task's current descriptor table is owned by the
    /// backend runtime rather than the guest application.
    ///
    /// This reports an actual live ownership fact, not a reserved numeric
    /// range. A backend must not report a descriptor after releasing its slot
    /// for application reuse, or apply another process's ownership to this
    /// task. Tools decide how to project these facts into guest observations.
    /// Backends without guest-resident private descriptors return false.
    fn is_runtime_owned_fd(&self, _fd: i32) -> bool {
        false
    }

    /// Reports this image's known runtime-private memory intervals.
    ///
    /// The default has no provider and preserves the Tool's existing behavior.
    /// A provider must return `Some(Unavailable)` when its authority is lost,
    /// including a retired image, rather than masquerading as this default.
    /// Returned intervals must remain exclusively owned while their token is
    /// valid; internal commitment/protection changes do not alter that fact.
    fn runtime_private_memory_regions(&self) -> Option<RuntimePrivateMemory> {
        None
    }

    /// Validates a previously supplied target's ownership snapshot in this run.
    ///
    /// This may be a different task's image. The backend must validate the
    /// supplied opaque owner and version, not the caller's current addresses.
    /// A false result forbids using the snapshot. Calls must not retain a lock
    /// or borrowed runtime storage across subsequent Tool work.
    fn runtime_private_memory_is_current(&self, _snapshot: &RuntimePrivateMemorySnapshot) -> bool {
        false
    }

    /// Execute one prepared controller observation without yielding the guest's
    /// existing turn. A capable backend excludes every certified MM executor,
    /// validates private ownership before and after the complete exchange, and
    /// restores helpers, transport leases and physical signal masks before
    /// returning or decoding Tool data. No runtime authority is inferred from
    /// ownership tokens alone. The default advertises no such capability.
    fn try_mapping_capture(
        &self,
        _prepared: crate::PreparedMappingCapture<<T::GlobalState as GlobalTool>::Request>,
    ) -> Result<<T::GlobalState as GlobalTool>::Response, crate::MappingCaptureError> {
        Err(crate::MappingCaptureError::Unavailable)
    }

    /// The guest's stack pointer at the current image's first instruction:
    /// the address of `argc`, above which the kernel (or a loader standing
    /// in for it) laid out `argv`, `envp` and the auxiliary vector. `Some`
    /// only when the backend observed that stack pointer itself, at the exec
    /// stop or the image's entry, before any guest instruction ran; a task
    /// forked or cloned from such an image reports the same value, as it
    /// shares that image. `None` where the backend did not observe it, for
    /// example where the post-exec callback runs only at the image's first
    /// syscall, by which point the stack pointer has moved.
    ///
    /// A Tool that reads the initial stack through `Guest::memory` must take
    /// its address from here and never from `regs()` in the post-exec
    /// callback, which on some backends is not the image's first
    /// instruction.
    fn initial_stack_pointer(&self) -> Option<u64> {
        None
    }

    /// Reads and returns the auxv table for this process.
    fn auxv(&self) -> Auxv {
        Auxv::new(self.pid()).expect("failed to read auxv table")
    }

    /// Returns a representation of the address space associated with this guest
    /// thread.
    fn memory(&self) -> Self::Memory;

    /// Store the longest prefix of `bytes` at guest `address` with the
    /// forced access of the guest's own `/proc/<task>/mem` write: through
    /// page protections, breaking copy-on-write, stopping at the first
    /// byte that forced access cannot reach. An unbacked mapping, or a
    /// mapping even the forced access cannot write (for example a shared
    /// mapping without write permission), stops the store there, and so
    /// does a backend-owned page that is not guest memory, even where a
    /// host mapping backs it.
    /// Returns the stored length; `Err` only when no byte could be
    /// stored, the backend itself failed, or the backend has no such
    /// store (`ENOSYS`, the default).
    ///
    /// An empty `bytes` stores nothing: a backend that provides this
    /// store returns `Ok(0)` without accessing guest memory, at any
    /// address. The default is not such a backend and returns `ENOSYS`
    /// even for empty input, so that answer remains its capability
    /// refusal. A non-`ENOSYS` `Err` is backend-diagnostic, not a
    /// guest-visible errno: the Tool normalizes it itself (Linux's
    /// `mem_rw` answers `EIO` when its first forced access copies no
    /// byte). The store always forces; host `/proc/<task>/mem` force
    /// policy is deliberately not probed.
    ///
    /// This is a system-call service, not a memory-access operation: a
    /// Tool calls it only for one descriptor it has already bound to the
    /// caller's own address space, and owns every access decision and
    /// guest-visible errno around it. Ordinary [`Self::memory`] writes,
    /// including a backend's private-page Tool-write guard where it has
    /// one, are unchanged and cannot reach this store.
    fn write_proc_mem_prefix(
        &mut self,
        _address: u64,
        _bytes: &[u8],
    ) -> Result<usize, crate::Errno> {
        Err(crate::Errno::ENOSYS)
    }

    /// Execute one synchronous syscall on behalf of the Tool, on the calling
    /// operating-system thread. This is a host operation, not guest injection:
    /// the syscall number, six arguments, result and errno pass through unchanged.
    /// The executor adds no allocation, lock, RPC, callback dispatch, retry or
    /// caching, and retains no pointers after returning to the original stack.
    /// Normal syscall interception and kernel-delivered signals still apply.
    ///
    /// # Safety
    ///
    /// The caller must supply valid Tool-owned addresses and physical file
    /// descriptors, with every memory access and other syscall effect respecting
    /// Rust's invariants. Guest addresses and logical descriptors must first be
    /// resolved by their owning abstractions. The call must return normally on
    /// this thread and stack: replacement-stack clone, `rt_sigreturn`, and other
    /// operations that invalidate the calling Rust context are not supported.
    /// Kernel-delivered signals and an `EINTR` result retain their normal meaning.
    unsafe fn tool_syscall(&self, number: Sysno, args: [usize; 6]) -> Result<usize, Errno> {
        unsafe { syscalls::syscall6(number, args[0], args[1], args[2], args[3], args[4], args[5]) }
    }

    /// Returns a mutable reference to thread state.
    fn thread_state_mut(&mut self) -> &mut T::ThreadState;

    /// Returns an immutable reference to thread state.
    fn thread_state(&self) -> &T::ThreadState;

    /// Returns the current register values of the guest thread.
    async fn regs(&mut self) -> libc::user_regs_struct;

    /// Overwrites the register values of the guest thread. This is the write
    /// counterpart to [`Guest::regs`].
    ///
    /// This is a generic, determinism-agnostic mechanism: it lets a tool control
    /// the guest's register file at a stop, and the tool decides what values to
    /// write. For example, a determinism tool can use it to canonicalize
    /// registers that the syscall instruction clobbers (`%rcx`/`%r11` on
    /// x86-64) so that even a misbehaving guest observes deterministic state.
    ///
    /// Preconditions: the guest is in a stopped state and Reverie is currently
    /// running a handler on that guest thread's behalf.
    ///
    /// The default implementation returns [`Errno::ENOSYS`] for backends that
    /// cannot write guest registers.
    async fn set_regs(&mut self, regs: libc::user_regs_struct) -> Result<(), Error> {
        let _ = regs;
        Err(Errno::ENOSYS.into())
    }

    /// Reads a raw register set of the guest thread into `buf`.
    ///
    /// `nt` is the kernel regset type (`NT_PRSTATUS`, `NT_PRFPREG`,
    /// `NT_X86_XSTATE`, `NT_ARM_SVE`, ...); the mechanism is generic
    /// and carries no tool policy. Returns the kernel's post-call
    /// length, the smaller of the request and the regset maximum:
    /// `ptrace_regset` writes it back, and rejects a length that is
    /// not a multiple of the regset element size, or an unknown
    /// type, with `EINVAL`. A variable-size regset can carry its
    /// payload size in its own header, and bytes past it are
    /// untouched. A guest that died under the request returns
    /// `ESRCH`. Portable general-register access uses
    /// [`Guest::regs`] and [`Guest::set_regs`].
    ///
    /// Preconditions: the guest is in a stopped state and Reverie is
    /// currently running a handler on that guest thread's behalf,
    /// as for [`Guest::regs`].
    ///
    /// The default implementation returns [`Errno::ENOSYS`] for
    /// backends that cannot read guest register sets. That means
    /// the backend lacks the mechanism; it is not a ptrace answer,
    /// and a tool must not forward it unchanged to a guest tracer.
    async fn get_regset(&mut self, nt: u32, buf: &mut [u8]) -> Result<usize, Error> {
        let _ = (nt, buf);
        Err(Errno::ENOSYS.into())
    }

    /// Writes a raw register set of the guest thread from `buf`.
    /// The write counterpart to [`Guest::get_regset`], with the same
    /// length and error semantics. A regset's own setter may reject
    /// a partial write with its own errno. An injected frame returns
    /// ENOTSUPP for a change it cannot represent; that is
    /// kernel-internal, so a tool must translate it before answering
    /// a guest tracer. A backend whose tool forbade FP writes returns
    /// EPERM for FP-state regsets.
    ///
    /// The default implementation returns [`Errno::ENOSYS`] for
    /// backends that cannot write guest register sets.
    async fn set_regset(&mut self, nt: u32, buf: &[u8]) -> Result<usize, Error> {
        let _ = (nt, buf);
        Err(Errno::ENOSYS.into())
    }

    /// Returns the current stack pointer with this guest thread.
    async fn stack(&mut self) -> Self::Stack;

    /// Task is trying to become a daemon. The tracer may choose to kill all
    /// remaining tasks when daemons are the only ones left.
    async fn daemonize(&mut self);

    /// Inject a system call into the guest and wait for the return value. This
    /// function temporarily changes the computational and control-register
    /// frame to execute the injection, then restores that frame on return.
    ///
    /// Preconditions: the guest is in a stopped state and Reverie is currently
    /// running a handler on that guest thread's behalf.
    ///
    /// Postconditions: general-purpose registers (including the return-value
    /// register), instruction and stack pointers, and flags are restored to
    /// their values before this call. Architectural segment/TLS state changed
    /// by the syscall, such as FS/GS bases, is retained, as are other syscall
    /// side effects, including changes to guest memory. The syscall's result is
    /// returned separately from the restored register frame.
    ///
    /// # Caveats
    ///
    /// A few syscalls are special and behave differently from the rest:
    ///  - `exit` or `exit_group` will never return when injected. Since these
    ///    syscalls will cause the current thread or process to exit, no code that
    ///    comes after can be executed.
    ///  - `execve` will never return when *successfully* injected. If you wish to
    ///    handle successful calls to `execve`, use [`Tool::handle_post_exec`].
    ///    Failed calls to `execve` will still return, however. Thus, it is safe to
    ///    use [`Result::unwrap_err`] on the result of the `inject`.
    ///  - An injection by a thread whose thread group has exited (another thread
    ///    called `exit_group`, for example) never returns: the thread is dead.
    ///    On the ptrace backend the kernel kills it; on the KVM backend the call
    ///    is cancelled before it runs, for a call made after the group's exit
    ///    is published.
    ///
    /// A signal can stop the injected syscall before it runs. The call then
    /// returns `Err(ERESTARTSYS)` rather than a value read from the register
    /// file, and the syscall has had no effect; [`Guest::inject_with_retry`]
    /// injects it again.
    async fn inject<S: SyscallInfo>(&mut self, syscall: S) -> Result<i64, Errno>;

    /// What this backend holds for the guest thread because a signal stopped
    /// an injection, or was held during one — a mask-swapping call's
    /// synchronous signal after the call ran, and an absorbed `SIGTRAP`, land
    /// in the same single slot. A later stop replaces what an earlier one left
    /// there, and resume doesn't guarantee delivery.
    ///
    /// A tool needs this because nothing outside the backend can name that
    /// signal: the stop took it off the kernel's queue, so the guest's pending
    /// sets no longer show it, and [`Guest::inject`] reports only that the call
    /// did not run. Which signal it was, with its siginfo and whether the
    /// backend proved it is its own, is mechanism; what a tool makes of it
    /// stays the tool's decision. The queue it came off isn't reported.
    fn injection_held_signal(&mut self) -> crate::InjectionHeldSignal {
        crate::InjectionHeldSignal::Unknown
    }

    /// Whether the held signal will be reported through
    /// `Tool::handle_signal_event` when the guest resumes, judged against
    /// `prospective_ret`: the return value the tool is about to write for the
    /// current callback, or `None` outside a syscall callback. The backend
    /// owns every check behind this answer, including restart blocks and
    /// temporary masks, so a tool doesn't keep a copy that can drift. `false`
    /// where nothing is held or the backend doesn't track a held signal.
    fn held_signal_reportable(&mut self, prospective_ret: Option<i64>) -> bool {
        let _ = prospective_ret;
        false
    }

    /// The exact explicitly bound caller operation, if this is a forwarding
    /// operation wrapper. Backends and nested Tool callbacks default to None.
    fn native_operation(&self) -> Option<crate::native_syscall::NativeOperation> {
        None
    }

    /// Whether this backend transports explicit native-operation ownership.
    /// False by default; constructing NativeOperationGuest then fails before
    /// issuing anything. Backends returning true implement every method below.
    fn supports_native_operations(&self) -> bool {
        false
    }

    /// Bind this exact physical request while the caller still owns its live
    /// execution grant, before releasing coverage for a background operation.
    /// The result retains the same operation owner/completion proof. Later
    /// operand or ABI changes fail native ownership before issue, not as errno.
    /// Helpers must use their own view rather than inherit this constraint.
    fn bind_native_request<S: SyscallInfo>(
        &self,
        _operation: &crate::native_syscall::NativeOperation,
        _syscall: S,
    ) -> Result<crate::native_syscall::NativeOperation, Error> {
        Err(Error::Tool(anyhow::anyhow!(
            "native-request-binding-unsupported"
        )))
    }

    /// Issue with an explicit operation owner. Call only after checking support.
    async fn inject_with_native_operation<S: SyscallInfo>(
        &mut self,
        _syscall: S,
        _operation: crate::native_syscall::NativeOperation,
    ) -> Result<i64, Errno> {
        panic!("native-operation injection is unsupported by this backend")
    }

    /// Restartable injection with the same explicit caller operation.
    async fn inject_restartable_with_native_operation<S: SyscallInfo>(
        &mut self,
        _syscall: S,
        _operation: crate::native_syscall::NativeOperation,
    ) -> Result<i64, Errno> {
        panic!("native-operation restart is unsupported by this backend")
    }

    /// Transfer the explicit operation to this exact nonreturning injection.
    async fn tail_inject_with_native_operation<S: SyscallInfo>(
        &mut self,
        _syscall: S,
        _operation: crate::native_syscall::NativeOperation,
    ) -> Never {
        panic!("native-operation tail is unsupported by this backend")
    }

    /// Observed injection with both independent call-local capabilities.
    async fn inject_observed_with_native_operation<S: SyscallInfo>(
        &mut self,
        _syscall: S,
        _receipt: crate::reserved_input::PhysicalInjectionReceipt,
        _operation: crate::native_syscall::NativeOperation,
    ) -> Result<Result<i64, Errno>, crate::reserved_input::InputInjectionError> {
        Err(crate::reserved_input::InputUnavailable::new("native-operation-unsupported").into())
    }

    /// Staged injection with an explicit caller operation; scope remains borrowed.
    async fn inject_staged_with_native_operation<S: SyscallInfo>(
        &mut self,
        _syscall: S,
        _scope: &crate::reserved_input::InputOperationScope,
        _image: crate::reserved_input::ReservedInputImage,
        _receipt: crate::reserved_input::PhysicalInjectionReceipt,
        _operation: crate::native_syscall::NativeOperation,
    ) -> Result<Result<i64, Errno>, crate::reserved_input::InputInjectionError> {
        Err(crate::reserved_input::InputUnavailable::new("native-operation-unsupported").into())
    }

    /// Run-local private-input facade, when this backend installed one.
    /// This observation alone grants neither execution nor stopped memory access.
    fn reserved_input_control(&self) -> Option<crate::reserved_input::ReservedInputControl> {
        None
    }

    /// Current native task incarnation in the installed input registry.
    fn reserved_input_task(&self) -> Option<crate::reserved_input::InputTaskId> {
        None
    }

    /// Complete actual native descriptor snapshot, retaining every OFD pin.
    /// Pins must be dropped before logical readmission or an await.
    fn reserved_input_descriptors(
        &self,
    ) -> Result<
        crate::reserved_input::InputDescriptorSnapshot,
        crate::reserved_input::InputUnavailable,
    > {
        Err(crate::reserved_input::InputUnavailable::new(
            "input-native-descriptors-unsupported",
        ))
    }

    /// Actual inherited exit signal of the caller's owned native process.
    /// This is a native observation, not the requested creation argument.
    fn reserved_input_process_exit_signal(
        &self,
    ) -> Result<i32, crate::reserved_input::InputUnavailable> {
        Err(crate::reserved_input::InputUnavailable::new(
            "input-native-exit-signal-unsupported",
        ))
    }

    /// Inspect an actual native descriptor while retaining its open description.
    /// The returned pin must be dropped before logical readmission or an await.
    fn reserved_input_descriptor(
        &self,
        _fd: i32,
    ) -> Result<crate::reserved_input::PinnedInputDescriptor, crate::reserved_input::InputUnavailable>
    {
        Err(crate::reserved_input::InputUnavailable::new(
            "input-native-descriptor-unsupported",
        ))
    }

    /// Inject one physical call with an explicit, backend-owned receipt.
    /// Helper and preparation injections cannot consume this receipt.
    async fn inject_observed<S: SyscallInfo>(
        &mut self,
        _syscall: S,
        _receipt: crate::reserved_input::PhysicalInjectionReceipt,
    ) -> Result<Result<i64, Errno>, crate::reserved_input::InputInjectionError> {
        Err(
            crate::reserved_input::InputUnavailable::new("input-observed-injection-unsupported")
                .into(),
        )
    }

    /// Prepare an injection before filling the authenticated private input page.
    /// On Ok, the exact full image was read back and the native return settled;
    /// the inner result is the unchanged native value or errno. Unavailable is
    /// permitted only after proved no-effect/normalization and entry settlement.
    /// The operation scope is borrowed so a settled fallback uses the same grant.
    async fn inject_staged_input<S: SyscallInfo>(
        &mut self,
        _syscall: S,
        _scope: &crate::reserved_input::InputOperationScope,
        _image: crate::reserved_input::ReservedInputImage,
        _receipt: crate::reserved_input::PhysicalInjectionReceipt,
    ) -> Result<Result<i64, Errno>, crate::reserved_input::InputInjectionError> {
        Err(
            crate::reserved_input::InputUnavailable::new("input-staged-injection-unsupported")
                .into(),
        )
    }

    /// Inject with the closed interception purpose described by [InjectionPurpose].
    ///
    /// The actual task/provider, ownership checks and register restoration are
    /// the same as [Guest::inject]. Kernel errno is returned as Error::Errno;
    /// unsupported interception semantics are a non-errno mechanism failure.
    ///
    /// Explicit ptrace, KVM, InGuest/LiteInst, SaBRe, successor-image and e9patch
    /// implementations delegate their existing guarded injection. This API
    /// adds no measured coverage claim for those backends. DBT needs a scoped
    /// interposition disposition for the validation purpose.
    async fn inject_with_purpose<S: SyscallInfo>(
        &mut self,
        syscall: S,
        purpose: InjectionPurpose,
    ) -> Result<i64, Error> {
        match purpose {
            InjectionPurpose::Application => self.inject(syscall).await.map_err(Error::from),
            InjectionPurpose::Pselect6WrapperValidation => Err(Error::Tool(anyhow::anyhow!(
                "pselect6-wrapper-validation-unsupported: {}",
                std::any::type_name::<Self>()
            ))),
        }
    }

    /// Similar to [`Guest::inject`], except that it never returns. Since it does
    /// not return to the caller, the syscall return value cannot be altered or
    /// inspected. This method exists as an optimization for the `ptrace`
    /// backend, so that we can avoid interrupting the guest if we don't care
    /// about the syscall return value.
    ///
    /// # Caveats
    ///
    /// This method comes with a major footgun. Any code written after
    /// `tail_inject` will never be executed:
    ///
    /// ```no_run
    /// use reverie::syscalls::*;
    /// use reverie::*;
    ///
    /// #[derive(Debug, Default, Clone)]
    /// struct MyTool;
    ///
    /// #[reverie::tool]
    /// impl Tool for MyTool {
    ///     /// Global state is unused
    ///     type GlobalState = ();
    ///     /// Count of successful syscalls.
    ///     type ThreadState = u64;
    ///
    ///     async fn handle_syscall_event<T: Guest<Self>>(
    ///         &self,
    ///         guest: &mut T,
    ///         syscall: Syscall,
    ///     ) -> Result<i64, Error> {
    ///         let ret = match syscall {
    ///             Syscall::Open(syscall) => guest.tail_inject(syscall).await,
    ///             _ => guest.inject(syscall).await?,
    ///         };
    ///
    ///         // This is never called if we got the `open` syscall above!!
    ///         *guest.thread_state_mut() += 1;
    ///
    ///         Ok(ret)
    ///     }
    /// }
    /// ```
    async fn tail_inject<S: SyscallInfo>(&mut self, syscall: S) -> Never;

    /// Terminates the current guest thread with status zero after the Tool has
    /// determined that this thread must never resume guest execution.
    ///
    /// This abandons the current callback and runs the backend's consuming
    /// thread-exit cleanup exactly once. It accepts no syscall and does not
    /// authorize other nonreturning injections from restricted callbacks.
    /// It does not request termination of other live threads. Backends whose
    /// ordinary exit injection already provides this contract use that path.
    /// An already-established backend exit retains its status.
    ///
    /// Backend process-lifetime limits still apply. Explicit KVM leader cancellation
    /// cancels live siblings, while normal raw leader `SYS_exit` leaves them running.
    /// Nonleader cancellation also leaves live siblings running.
    async fn cancel_current_thread(&mut self) -> Never {
        self.tail_inject(reverie_syscalls::Exit::default()).await
    }

    /// Retires only the current guest thread after the Tool has determined
    /// that it must never resume, without requesting cancellation of peers.
    ///
    /// This abandons the callback and runs consuming thread cleanup once. It
    /// defaults to a raw thread exit with status zero; an established backend
    /// exit keeps its status. A KVM leader retains and joins live workers, then
    /// adopts the final process status, including a peer's later group exit.
    /// Unlike explicit cancellation, retirement does not discard their work.
    /// Restricted signal callbacks do not gain arbitrary syscall injection.
    ///
    /// A retirement before any group exit of the thread's process is
    /// published is taken as the start of that thread's death with its
    /// group (a peer's exit_group, a fatal signal, an exec): a backend that
    /// decides whether a dying thread is its address space's last user (KVM,
    /// for CLONE_CHILD_CLEARTID) counts the retired thread as live for the
    /// group's decision if another thread was live when it retired. A Tool
    /// that retires a thread for any other reason, and then lets a lone
    /// thread call exit_group, gets a store where Linux, with mm_users at 1,
    /// would skip it.
    async fn retire_current_thread(&mut self) -> Never {
        self.tail_inject(reverie_syscalls::Exit::default()).await
    }

    /// Defers one already-selected signal for delivery by the backend at its
    /// next safe return-to-userspace boundary.
    ///
    /// Backends may return `ENOSYS` when the current callback has no resumable
    /// userspace register context (for example, a lifecycle callback), when
    /// signal provenance is unsupported, or when deterministic recipient
    /// selection is not available. Callers must handle that refusal rather
    /// than assuming the event was queued.
    ///
    /// This is additive to the historical host-signal path. Backends that do
    /// not own a virtual guest signal frame retain the default explicit
    /// `ENOSYS`; adding this method does not change ptrace signal delivery.
    async fn defer_signal_delivery(&mut self, _event: SignalEvent) -> Result<(), Error> {
        Err(Errno::ENOSYS.into())
    }

    /// Like [`Guest::defer_signal_delivery`], but from a syscall's entry: the
    /// current syscall has not run and the Tool must not run it. The backend
    /// delivers the signal first and the syscall then starts from the
    /// beginning, with its registers as the guest left them; whatever the
    /// callback returns is discarded.
    ///
    /// This is a pending signal that became deliverable without passing a
    /// delivery point: Linux delivers it before the next guest instruction,
    /// so before this syscall. Backends without a virtual guest signal frame
    /// keep the default `ENOSYS`, and the Tool then runs the syscall as usual.
    async fn defer_signal_delivery_before_syscall(
        &mut self,
        _event: SignalEvent,
    ) -> Result<(), Error> {
        Err(Errno::ENOSYS.into())
    }

    /// Queues a Tool-selected terminal child event for the current process.
    ///
    /// The caller supplies a complete process-directed `SIGCHLD` event with
    /// `CLD_EXITED`, `CLD_KILLED`, or `CLD_DUMPED`, and owns its child-status
    /// provenance and deterministic ordering. `CLD_EXITED` carries an unsigned
    /// exit byte; `CLD_KILLED` carries a terminal-default Linux signal number;
    /// `CLD_DUMPED` carries a core-default signal number. The backend validates
    /// the receiver and that class-specific status domain, preserves
    /// process-wide pending ownership and first-siginfo coalescing, and reports
    /// whether queue publication preceded any failure. Wait status and child reaping remain
    /// independent. This operation never recursively invokes a Tool hook or
    /// resumes guest instructions; normal receiver boundaries own delivery.
    ///
    /// Backends may refuse unsupported contexts or process lifetimes. In
    /// particular, KVM initially supports only a live single-thread parent at
    /// a transported return-to-user boundary. A KVM run that installs
    /// [`crate::BackendSignalControlMode::ToolControlled`] must instead use the
    /// generation-bound run-scoped
    /// [`crate::ProcessSignalControl::publish_child_exit`] operation; this
    /// generation-free compatibility surface is then refused before mutation.
    /// The historical private deferral operation and its refusal policy are
    /// otherwise unchanged.
    async fn queue_child_exit_signal(
        &mut self,
        _event: SignalEvent,
    ) -> crate::ChildExitSignalOutcome {
        crate::ChildExitSignalOutcome::RejectedBeforeCommit {
            kind: crate::ChildExitSignalErrorKind::Unsupported,
            errno: Errno::ENOSYS,
        }
    }

    /// Publishes a Tool-selected process alarm at this stopped task's boundary.
    ///
    /// The caller owns deterministic ordering and supplies the complete normal
    /// Linux SIGALRM/SI_KERNEL siginfo (zero except for signo and code). KVM
    /// supports only the current sole live receiver, with no pending process
    /// action and a resumable transported boundary that has not completed an
    /// injected process action. The operation preserves
    /// shared pending ownership and first siginfo, including when blocked or
    /// ignored. Installing SIG_IGN later invalidates older pending generations.
    ///
    /// No Tool hook, guest instruction, timer operation, or wait completion is
    /// performed. The receipt is only pending-state publication. The historical
    /// private [`Guest::defer_signal_delivery`] operation remains independent.
    async fn queue_process_alarm_signal(
        &mut self,
        _event: SignalEvent,
    ) -> crate::ProcessAlarmSignalOutcome {
        crate::ProcessAlarmSignalOutcome::RejectedBeforeCommit {
            kind: crate::ProcessAlarmSignalErrorKind::Unsupported,
            errno: Errno::ENOSYS,
        }
    }

    /// The siginfo of the signal [`Tool::handle_signal_event`] is reporting,
    /// while that callback runs: the Linux `siginfo_t` bytes the kernel
    /// delivered with it, as in [`crate::SignalEvent`]. `None` outside that
    /// callback, and where the backend cannot read it.
    fn signal_info(&self) -> Option<[u8; crate::SIGNAL_INFO_SIZE]> {
        None
    }

    /// From inside [`Tool::handle_signal_event`], replaces the siginfo that the
    /// reported signal is delivered with, if the callback returns it to be
    /// delivered. A later call replaces an earlier one. Fails, and changes
    /// nothing, with `EINVAL` outside that callback or for a siginfo whose
    /// `si_signo` is not the reported signal's, with `ENOSYS` where the
    /// backend cannot set a siginfo, and with the backend's error where it
    /// cannot set this one now (the ptrace backend: `EBUSY` after an
    /// injection left the thread at a stop other than a signal-delivery stop,
    /// or `PTRACE_SETSIGINFO`'s error). The backend fails the guest's resume,
    /// rather than deliver another siginfo, if an injection after a successful
    /// call makes the replacement impossible.
    fn set_signal_info(&mut self, _info: [u8; crate::SIGNAL_INFO_SIZE]) -> Result<(), Errno> {
        Err(Errno::ENOSYS)
    }

    /// From inside [`Tool::handle_signal_event`] (or
    /// [`Tool::handle_raw_signal_event`]), approves the reported signal for
    /// delivery with what Linux will do with it, as the tool computed from its
    /// own copy of the thread's signal state: its caught action, the mask the
    /// frame saves, the mask in effect now, the handler's mask, and what the
    /// thread was doing ([`crate::SignalDelivery`]).
    ///
    /// A backend whose kernel delivers the signal (ptrace) checks the
    /// approval against the kernel at the stop, reading only, and answers
    /// [`crate::SignalDeliveryOutcome::Accepted`] when every check passes; the
    /// callback then returns the signal, and the kernel delivers exactly that
    /// instance, with masks equal to the approved ones on every checked bit;
    /// the handler's mask holds as far as the tool's copy of the action is
    /// right.
    /// A check that fails answers
    /// [`crate::SignalDeliveryOutcome::Mismatch`] naming the field, and a
    /// point where it cannot check answers
    /// [`crate::SignalDeliveryOutcome::Unavailable`] naming why. Neither
    /// approves anything or changes the guest. A backend that builds the
    /// handler's frame itself answers
    /// [`crate::SignalDeliveryOutcome::Installed`] or
    /// [`crate::SignalDeliveryOutcome::FrameFault`], and its callback returns
    /// no signal. The default refuses
    /// ([`crate::UnsupportedOperation::SignalDelivery`]) and changes nothing.
    ///
    /// The contract, for every backend:
    /// - It never replaces, emulates or reorders a kernel mask-swapping
    ///   syscall (`rt_sigsuspend`, `ppoll`, `pselect6`, `epoll_pwait`).
    /// - It is offered only the signal instance the backend reported, from
    ///   the callback that reports it: at that signal's own stop or at its
    ///   held-signal report, or at a later signal-delivery stop an injection
    ///   of that callback ended at, from which the backend resumes the
    ///   recorded instance. A held signal whose temporary mask's restore is
    ///   pending is not reported, so it is never offered; the backend passes
    ///   it on unreported, and [`Tool::note_unreported_signal`] records it
    ///   with [`crate::UnreportedSignalReason::HeldRestorePending`] unless an
    ///   earlier reason applies (for example, the temporary mask blocks it:
    ///   [`crate::UnreportedSignalReason::HeldBlocked`]).
    /// - An approval is consumed at most once, by the resume of the callback
    ///   it was made in, and only from the stop it was checked at. It must be
    ///   the last thing the callback does before it returns the signal. An
    ///   injection or a register write after it voids it, and a tail
    ///   injection after it ends the run before it injects. A callback that
    ///   made an approval and then returns anything but that signal, returns
    ///   it after the approval was voided, or executes a program, fails
    ///   rather than deliver something unchecked: the backend ends the run.
    ///   [`Guest::set_signal_info`] changes neither registers nor masks and
    ///   composes with an approval; the signal is then delivered with the
    ///   replacement siginfo.
    /// - After a check fails, the callback cannot approve that signal again.
    /// - In a two-phase delivery ([`Tool::commit_signal_event`]) it is offered
    ///   only the announced signal, from its commit, after the backend's
    ///   final read. There it checks the backend's prediction (the kernel
    ///   builds the frame when the runtime returns, so nothing is installed),
    ///   and must not wait for a turn in the Tool's schedule. The approval is
    ///   consumed by that commit returning `Ok(())`, and must be the last
    ///   `Guest` operation that changes the guest the commit makes: an
    ///   injection or a register write after it would change what the kernel
    ///   delivers. The Tool may still read the guest and update its own state
    ///   after it. A commit that made an approval and
    ///   returns an `Err` ends the run, as every commit `Err` does.
    async fn deliver_signal(
        &mut self,
        _delivery: crate::SignalDelivery,
    ) -> crate::SignalDeliveryOutcome {
        crate::SignalDeliveryOutcome::Refused(crate::UnsupportedRefusal::new(
            crate::UnsupportedOperation::SignalDelivery,
            Errno::ENOSYS,
            "Guest::deliver_signal: this backend keeps its own signal delivery (the default refusal)",
        ))
    }

    /// From inside [`Tool::handle_signal_event`] (or
    /// [`Tool::handle_raw_signal_event`]), how the backend reports the signal
    /// the callback is handling ([`crate::SignalReportPath`]): at its own
    /// stop, or held during a Tool's injection and reported after the
    /// callback that held it. `None` outside a signal callback, and from a
    /// backend that does not tell (the default).
    fn signal_report_path(&self) -> Option<crate::SignalReportPath> {
        None
    }

    /// Backend process/task lifetime identity, including at thread start.
    fn signal_task_identity(&self) -> Option<crate::SignalTaskIdentity> {
        None
    }

    /// The process signal control mode installed for this run: what
    /// [`GlobalTool::install_backend_signal_control`] returned when the
    /// backend offered its control. The answer is fixed before the first
    /// guest hook and is the same for every task of the run. A backend that
    /// offers no control answers `Unchanged`.
    fn signal_control_mode(&self) -> crate::BackendSignalControlMode {
        crate::BackendSignalControlMode::Unchanged
    }

    /// Current parked-observation capability, bound to this exact callback.
    fn parked_signal_site(&self) -> Option<crate::CallbackSignalSite> {
        None
    }

    /// Authenticates a zero-effect attempt of this exact original scalar read.
    ///
    /// A site is returned only after an actual injection of the identical raw
    /// syscall and arguments returned EAGAIN/EWOULDBLOCK, while its original
    /// callback remains live. A later injection invalidates that attempt. A
    /// positive/partial result, EOF, another errno or another syscall is never
    /// eligible. This query does not execute or restart the read, consume a
    /// signal or grant scheduler ownership. Unsupported backends return None.
    fn polled_read_signal_site(
        &self,
        _call: crate::syscalls::Read,
    ) -> Option<crate::CallbackSignalSite> {
        None
    }

    /// Admission without guest-visible effects, before Tool metadata changes.
    ///
    /// Unenrolled requires a live exact task/process generation and grants no
    /// descriptor authority. Admitted additionally authenticates the current,
    /// unconsumed original callback and every raw operand. The result must not
    /// be cached: later or rewritten injection is checked independently. The
    /// backend may privately stage the authenticated current-image exec target
    /// for this callback. Repeated preflight reuses its first immutable snapshot;
    /// a new callback, cancellation, or consumption cannot reuse that authority.
    /// Unsupported backends fail closed; this is not a default-success opt-in.
    fn parent_death_syscall_preflight(
        &self,
        _call: crate::syscalls::Syscall,
    ) -> Result<crate::ParentDeathSyscallAdmission, crate::Error> {
        Err(crate::syscalls::Errno::ENOSYS.into())
    }

    /// Authenticates the current original scalar write to backend-captured output.
    ///
    /// This read-only query returns the full callback identity only when `call`
    /// is the exact unconsumed original syscall (including all raw arguments)
    /// and its current descriptor aliases an enabled captured stdout/stderr
    /// stream. It does not execute the write, publish or consume a signal,
    /// validate the buffer, or promise a successful byte count.
    ///
    /// The caller must query again with the identical call immediately before
    /// publication and require the same identity, without an intervening guest
    /// operation or injection. KVM additionally requires its existing sole-live-
    /// leader boundary, no prior injected execution, and no active observation
    /// or checked-out stack. Ordinary files, pipes, sockets and uncaptured host
    /// streams are not admitted by this query. The query does not change signal
    /// publication admission; callers must act on `None` themselves. Unsupported
    /// backends return `None`.
    fn captured_write_signal_site(
        &self,
        _call: crate::syscalls::Write,
    ) -> Option<crate::CallbackSignalSite> {
        None
    }

    /// Active nested observation, available to the Tool's real signal-hook RPCs.
    fn signal_observation_lease(&self) -> Option<crate::ParkedObservationLease> {
        None
    }

    /// Sequentially observes real pending events without abandoning the original syscall.
    async fn observe_parked_signal(
        &mut self,
        _site: crate::CallbackSignalSite,
        _lease: crate::ParkedObservationLease,
    ) -> Result<crate::ParkedSignalObservation, crate::SignalObservationFailure> {
        Err(crate::SignalObservationFailure::RejectedBeforeRemoval {
            errno: Errno::ENOSYS,
        })
    }

    /// Transfers a reserved fatal selection to the driver; success never returns.
    async fn terminate_from_parked_signal(
        &mut self,
        _selection: crate::PreparedSignalToken,
    ) -> Result<Never, crate::SignalObservationFailure> {
        Err(crate::SignalObservationFailure::RejectedBeforeRemoval {
            errno: Errno::ENOSYS,
        })
    }

    /// Retained irreversible effects, independently of the current observation lease.
    fn parked_signal_failure_context(&self) -> Option<crate::ParkedSignalFailureContext> {
        None
    }

    /// Cancels through the driver without tail-injecting Exit or rolling back effects.
    async fn cancel_parked_signal(
        &mut self,
        _context: crate::ParkedSignalFailureContext,
    ) -> Result<Never, crate::SignalObservationFailure> {
        Err(crate::SignalObservationFailure::RejectedBeforeRemoval {
            errno: Errno::ENOSYS,
        })
    }

    /// Sets the stopped thread's blocked-signal mask to `mask`, without
    /// running any guest code, and returns the mask it replaced. Bit `n - 1`
    /// stands for signal `n`.
    ///
    /// No instruction runs, so no pending signal is dequeued: every signal
    /// pending when this is called is still pending afterwards, and is
    /// delivered by the kernel, in its own order, once the guest runs with a
    /// mask that admits it. The caller owns putting the returned mask back
    /// before the guest resumes. That second call is refused under the same
    /// rules: for example with `RestorePending` after the caller injected a
    /// mask-swapping syscall that ended with its restore pending, or with
    /// `Unsupported` outside a syscall callback. So a caller that blocks
    /// must also handle a refused restore, typically by restoring another
    /// way or by ending the run before the guest resumes.
    ///
    /// The signals a backend needs for itself (on ptrace: SIGTRAP and the
    /// timer signal, besides SIGKILL and SIGSTOP, which cannot be blocked) are
    /// never added, and a guest's own block of them is kept: their bits in the
    /// new mask are those of the replaced one. Putting the returned mask back
    /// therefore restores exactly the mask that was there.
    ///
    /// Both refusals happen before anything is changed. A backend refuses
    /// ([`MaskChangeRefused::Unsupported`]) outside the stops where it can
    /// make the change atomically, and when the thread runs under a
    /// mask-swapping syscall's temporary mask whose restore is still pending
    /// ([`MaskChangeRefused::RestorePending`]): changing the mask then would
    /// discard that restore. The default refuses always and changes nothing.
    /// A failure after the write is reported as [`MaskChangeRefused::Failed`],
    /// which says whether the old mask could be put back, or as
    /// [`MaskChangeRefused::Gone`].
    async fn set_blocked_signals(&mut self, _mask: u64) -> Result<u64, MaskChangeRefused> {
        Err(MaskChangeRefused::Unsupported)
    }

    /// The signal mask the guest thread runs under when this callback
    /// returns to its code, bit `n - 1` for signal `n`, from a backend whose
    /// runtime runs with a mask of its own while it handles the guest's
    /// event: the kernel's current mask is then the runtime's, and the
    /// guest's is the one the runtime saved and puts back at its return.
    /// Inside a mask-swapping syscall (`rt_sigsuspend`, `ppoll`, `pselect6`,
    /// `epoll_pwait`) whose temporary mask governs the wait, it is that
    /// temporary mask. It reads only the backend's own record, never the
    /// kernel, and changes nothing.
    ///
    /// `None` from a backend whose kernel mask at the event is the guest's
    /// own, and from one that does not keep the guest's mask apart (the
    /// default).
    fn resume_signal_mask(&self) -> Option<u64> {
        None
    }

    /// Like [`Guest::inject`], but will retry the syscall if `EINTR` or
    /// `ERESTARTSYS` are returned.
    ///
    /// This is useful if we need to inject a syscall other than the one
    /// currently being handled in `handle_syscall_event`. If we don't retry
    /// interrupted syscalls, we could end up running the real syscall more than
    /// once.
    async fn inject_with_retry<S: SyscallInfo>(&mut self, syscall: S) -> Result<i64, Errno> {
        loop {
            match self.inject(syscall).await {
                Ok(x) => return Ok(x),
                Err(Errno::EINTR) | Err(Errno::ERESTARTSYS) => continue,
                Err(other) => return Err(other),
            }
        }
    }

    /// Like [`Guest::inject_with_retry`], but for a call whose callback can be
    /// re-run: a backend may return `EINTR` or `ERESTARTSYS` from a syscall
    /// that ran, instead of retrying it, when it will deliver a signal as the
    /// guest resumes. The caller must return that code unchanged as the
    /// guest's syscall result. For `ERESTARTSYS`, Linux then restarts the
    /// guest's syscall or fails it with `EINTR`, by the handler's
    /// `SA_RESTART`; a returned `EINTR` stays `EINTR`. A restart runs
    /// the whole callback again, including every injection before this one,
    /// so those must be safe to repeat.
    ///
    /// A syscall that a signal stopped before it ran is retried, as by
    /// `inject_with_retry`. The default retries every interrupted call; the
    /// ptrace backend returns the code when a signal is held for delivery
    /// (<https://github.com/rrnewton/reverie/issues/998>).
    async fn inject_restartable<S: SyscallInfo>(&mut self, syscall: S) -> Result<i64, Errno> {
        self.inject_with_retry(syscall).await
    }

    /// Converts this `Guest<T>` such that it implements `Guest<U>`. This is
    /// useful when forwarding callbacks to a "child" tool.
    #[allow(clippy::wrong_self_convention)]
    fn into_guest(&mut self) -> IntoGuest<'_, Self, T> {
        IntoGuest::new(self)
    }

    /// Request that a single timer event occur in the future according to
    /// `sched`.
    ///
    /// There is only a single timer, so repeatedly setting a timer event delays
    /// the delivery of the single timer event that will eventually fire.
    ///
    /// Timer events are cancelled by the delivery of other event types. If
    /// receiving timer events is critical, your tool must override all event
    /// listeners and reschedule your timer within them.
    ///
    /// This requests a non-deterministic timer event, which will occur after _at
    /// least_ `sched` has elapsed, but no guarantees are made for delivery. As a
    /// result, the event will likely have much less overhead than one set with
    /// [`Guest::set_timer_precise`].
    fn set_timer(&mut self, sched: TimerSchedule) -> Result<(), Error>;

    /// Request that a single timer event occur in the future according to
    /// `sched`.
    ///
    /// Functions identically to [`Guest::set_timer`], except that the resulting
    /// event will be delivered _exactly_ when `sched` has elapsed. This results
    /// in a far higher overhead to deliver an event.
    fn set_timer_precise(&mut self, sched: TimerSchedule) -> Result<(), Error>;

    /// Read a thread-local monotonic clock which is never reset. The starting
    /// value, resolution, and semantics of the ticks are
    /// implementation-specific.
    fn read_clock(&mut self) -> Result<u64, Error>;

    /// Returns a stack trace starting at the current location of the guest
    /// thread. If a backtrace is not available, returns `None`.
    ///
    /// # Example
    ///
    /// ```
    /// use reverie::syscalls::*;
    /// use reverie::*;
    ///
    /// #[derive(Debug, Default, Clone)]
    /// struct MyTool;
    ///
    /// #[reverie::tool]
    /// impl Tool for MyTool {
    ///     type GlobalState = ();
    ///     type ThreadState = ();
    ///
    ///     async fn handle_syscall_event<T: Guest<Self>>(
    ///         &self,
    ///         guest: &mut T,
    ///         syscall: Syscall,
    ///     ) -> Result<i64, Error> {
    ///         // Generate a backtrace whenever we receive a call to getpid().
    ///         if let Syscall::Getpid(_) = &syscall {
    ///             if let Some(frames) = guest.backtrace() {
    ///                 println!("Backtrace for getpid():");
    ///                 for frame in frames {
    ///                     println!("  {}", frame);
    ///                 }
    ///             }
    ///         }
    ///
    ///         Ok(guest.inject(syscall).await?)
    ///     }
    /// }
    /// ```
    fn backtrace(&mut self) -> Option<Backtrace> {
        None
    }

    /// Arms this thread's hardware watchpoints with `specs`, replacing the
    /// ones it had: an empty slice disarms them. Every access a watch catches
    /// is reported to [`GlobalTool::on_watchpoint_hit`] as a
    /// [`WatchHit`](crate::WatchHit) whose `slot` is the watch's index in
    /// `specs`. Only the thread's own instructions are watched: an access the
    /// kernel makes for one of its syscalls (a `read` into the watched
    /// bytes) is not reported, as Linux excludes the kernel from a
    /// debugger's watchpoints.
    ///
    /// The watches are this thread's own. A thread or process it starts has
    /// none, and a successful `execve` disarms them, as Linux does. The
    /// backend refuses, changing nothing, more watches than
    /// [`BackendCapabilities::hardware_watchpoints`](crate::BackendCapabilities::hardware_watchpoints),
    /// a length or alignment the hardware cannot watch, and any watch this
    /// call newly arms on a thread that blocks or ignores SIGTRAP: Linux
    /// reports a hit by forcing a SIGTRAP on the thread, which unblocks it
    /// and resets its action to the default (`force_sig_info_to_task`).
    /// Replacing the watches with a subset of them, or with none, is never
    /// refused for that state — it arms nothing the thread does not already
    /// hold. A thread can still block or ignore SIGTRAP after its watches
    /// are armed; what its next hit then changes, and what the backend puts
    /// back, is [`WatchHit::sigtrap`](crate::WatchHit::sigtrap). A backend
    /// puts back only what it knows, so a Tool that must not change the
    /// guest checks each hit.
    ///
    /// The thread's debug registers may be shared with a debugger the
    /// backend serves (reverie-ptrace's GDB server): watches the debugger
    /// sets occupy slots of the same registers, arm beside these — the
    /// Tool's first, so a hit's `slot` keeps naming its place in `specs` —
    /// and stay armed across this call. While the debugger holds a watch
    /// on the thread, every hit's
    /// [`WatchHit::sigtrap`](crate::WatchHit::sigtrap) is
    /// [`SigtrapAtHit::Unknown`](crate::SigtrapAtHit::Unknown): the
    /// backend repairs what a hit reset for the debugger's watches, but
    /// does not claim that outcome as known to the Tool. A call can therefore be refused
    /// with [`WatchError::TooMany`](crate::WatchError::TooMany) for a
    /// request that alone would fit, when the debugger's watches hold the
    /// remaining slots; the error names this call's count, not the
    /// combined one. A failed arming that restores the watches both owners
    /// had reports [`WatchError::Failed`](crate::WatchError::Failed) with
    /// `disarmed` saying whether that restore left no watch armed (so
    /// `false` exactly where it restored a nonempty set). Re-arming for
    /// the debugger's change does not
    /// refill a watch's stack budget (`WatchSpec::backtraces`); only this
    /// call does.
    ///
    /// A thread that glibc's `pthread_create` starts runs with every signal
    /// blocked until its start code restores its mask with an
    /// `rt_sigprocmask`, before the program's start routine: arming it in
    /// [`Tool::handle_thread_start`](crate::Tool::handle_thread_start) is
    /// refused ([`WatchError::SigtrapBlocked`](crate::WatchError::SigtrapBlocked)),
    /// and the first stop at which it can be armed is the end of that
    /// syscall. The thread's accesses before then, in glibc's start code,
    /// are not watched.
    ///
    /// A hit stops the thread briefly and makes no Tool callback other than
    /// `on_watchpoint_hit`: it does not count as an event the Tool observes.
    /// Whether it can still change when a timer event
    /// ([`Guest::set_timer_precise`]) is delivered is
    /// [`Guest::watch_hits_keep_timer_events`].
    ///
    /// The default refuses ([`WatchError::Unsupported`](crate::WatchError::Unsupported)).
    fn set_watchpoints(&mut self, _specs: &[crate::WatchSpec]) -> Result<(), crate::WatchError> {
        Err(crate::WatchError::Unsupported)
    }

    /// Whether a watch hit on this thread ([`Guest::set_watchpoints`]) leaves
    /// every timer event of the thread as it would have been without the
    /// hit: delivered at the same clock and instruction, or not at all. A
    /// backend that cannot tell whether a hit's stop came before the timer's
    /// notification answers `false`, and so does the default.
    ///
    /// On reverie-ptrace this holds when the thread's precise timer maps its
    /// overflow records, or when the thread has no timer at all. Without the
    /// records (a `PREEMPT_RT` kernel, or a host whose perf locked-memory
    /// budget ran out), a hit's stop within the keep margin of a precise
    /// event's target cancels the event, as Reverie's other traps without a
    /// Tool callback do. A Tool that must not let a hit move a timer event
    /// checks this on every thread it arms.
    fn watch_hits_keep_timer_events(&self) -> bool {
        false
    }

    /// Returns true if all of the following conditions are true:
    ///  1. [`Tool::subscriptions`] returns an interest in intercepting CPUID.
    ///  2. We're able to trap and intercept the CPUID instruction. We may not
    ///     be able to do this for virtual machines as this functionality is
    ///     often disabled for VMs.
    ///  3. We're running on x86-64. Other architectures don't have the CPUID
    ///     instruction.
    fn has_cpuid_interception(&self) -> bool {
        false
    }

    /// Returns the guest-address memory regions this backend wants hashed for
    /// deterministic memory-map logging, or `None` to fall back to reading
    /// `/proc/<pid>/maps` for the process returned by [`Guest::pid`].
    ///
    /// The default is `None`, which preserves the historical behavior used by
    /// the ptrace backend, where `pid()` is the guest process and its
    /// `/proc/<pid>/maps` correctly describes the guest address space.
    ///
    /// Out-of-process backends whose `pid()` is not the guest (for example the
    /// KVM backend, where it is the host VMM process) override this to return
    /// real guest stack/heap ranges readable through [`Guest::memory`], so the
    /// determinism engine hashes the guest's memory instead of the VMM's.
    fn detlog_memory_regions(&self) -> Option<Vec<DetlogMemoryRegion>> {
        None
    }

    /// Takes the backend's typed refusal of the most recent syscall that this
    /// handler injected, if the backend refused it as an operation it cannot
    /// perform.
    ///
    /// A refused injection returns the errno named in the refusal, which can
    /// also be an ordinary Linux failure of the same syscall. This query is how
    /// a tool tells the two apart without knowing which backend it runs on.
    ///
    /// Every injection through this guest replaces the record, whether or not
    /// it was refused, and taking it clears it, so a second call returns
    /// `None`. Call it before injecting anything else. Backends that perform
    /// every operation they accept always return `None`, which is the default.
    fn take_unsupported_refusal(&mut self) -> Option<crate::UnsupportedRefusal> {
        None
    }

    /// Whether this backend can carry opaque bytes from the Tool into the
    /// image that this task's next successful `execve` or `execveat` starts
    /// ([`Guest::set_exec_handoff`]), and if so, what it read from the live
    /// task for that purpose.
    ///
    /// `Some` holds only while the backend has an exec route armed for this
    /// task that carries such bytes. `None`, the default, means it has none:
    /// the Tool then handles the exec exactly as it would without this method.
    /// The answer belongs to the current callback and can change between
    /// callbacks.
    fn exec_handoff_supported(&self) -> Option<ExecHandoffSite> {
        None
    }

    /// Give the backend opaque bytes for the image that this task's next
    /// successful exec starts, while [`Guest::exec_handoff_supported`] answers
    /// `Some`.
    ///
    /// The backend carries the bytes unchanged into that image and only into
    /// it. When the exec fails, it drops them, and a later exec carries none
    /// unless the Tool sets them again. A second call before the exec replaces
    /// the bytes. The default, for a backend without such a route, refuses
    /// with `ENOSYS` and keeps nothing.
    fn set_exec_handoff(&mut self, _bytes: Vec<u8>) -> Result<(), Errno> {
        Err(Errno::ENOSYS)
    }

    /// Choose how the backend answers a seccomp filter install that the image
    /// this task's next successful exec starts makes before the backend's
    /// runtime is installed in it ([`FilterInstallAnswer`]), while
    /// [`Guest::exec_handoff_supported`] answers `Some`.
    ///
    /// The backend carries the answer into that image only, as it carries
    /// [`Guest::set_exec_handoff`]'s bytes. When the exec fails, it drops it,
    /// and a later exec carries [`FilterInstallAnswer::Undeclared`] unless the
    /// Tool sets an answer again. A second call before the exec replaces the
    /// answer. The default, for a backend without such a route, refuses with
    /// `ENOSYS` and keeps nothing.
    fn set_exec_filter_install_answer(
        &mut self,
        _answer: FilterInstallAnswer,
    ) -> Result<(), Errno> {
        Err(Errno::ENOSYS)
    }

    /// How many syscalls this guest has handed to the backend through
    /// [`Guest::inject`] and its variants so far, counting each attempt,
    /// refused or retried ones included; `None` when the backend does not
    /// count them, which is the default.
    ///
    /// Only the difference between two readings in one callback means
    /// anything: a tool reads it before and after handling an event to learn
    /// whether the backend executed anything for it. Counting has no effect on
    /// the guest. Raw calls the tool makes for itself
    /// ([`Guest::tool_syscall`]) are not injections and are not counted.
    fn injected_syscalls(&self) -> Option<u64> {
        None
    }

    /// How the kernel that physically executes this guest's syscalls spells
    /// the pidfd self sentinels ([`crate::pidfd_self`]): a stable fact of the
    /// backend's execution, qualified once by the backend at its own raw
    /// native leaf, or declared by a backend that executes these calls itself.
    /// A tool that forwards a call naming a sentinel spells it this way below
    /// any record of the call. The default, for a backend that states nothing,
    /// is [`crate::PidfdSelfSpelling::Unknown`].
    fn pidfd_self_spelling(&self) -> crate::PidfdSelfSpelling {
        crate::PidfdSelfSpelling::Unknown
    }

    /// Returns half-open guest address ranges, `(start, end)`, that together
    /// contain every address at which a syscall could store its output into
    /// guest memory, as Linux's `put_user` does for `time(2)`'s `tloc`.
    ///
    /// A tool uses this to rule out a store it cannot observe: a word that
    /// does not lie wholly inside these ranges cannot have been stored by a
    /// syscall, because a syscall's store to any of its bytes faults. The
    /// ranges may also contain addresses at which such a store faults, so a
    /// word inside them proves nothing. They may be unsorted, overlapping or
    /// adjacent.
    ///
    /// The default lists every mapping in `/proc/<pid>/maps` for the process
    /// returned by [`Guest::pid`], whatever its protection. That is correct
    /// when `pid()` is the guest process. Backends whose `pid()` is not the
    /// guest (for example the KVM backend, where it is the host VMM process)
    /// override this with their own record of the guest's address space.
    fn storable_memory_ranges(&self) -> Result<Vec<(u64, u64)>, crate::Error> {
        let maps = {
            let _open = crate::process::launch_window::TransientOpen::begin();
            procfs::process::Process::new(self.pid().as_raw()).and_then(|process| process.maps())
        };
        match maps {
            Ok(maps) => Ok(maps.into_iter().map(|map| map.address).collect()),
            Err(procfs::ProcError::Io(err, _)) => Err(crate::Error::Io(err)),
            Err(err) => Err(crate::Error::Tool(anyhow::anyhow!(err))),
        }
    }

    /// Returns how the guest's kernel checks a range of guest memory before a
    /// syscall reads or writes it: the user address limit that Linux's
    /// `access_ok` enforces (a syscall accepts `[base, base + len)` exactly
    /// when `base + len` does not overflow and is at most
    /// [`max_end`](crate::UserAddressLimit::max_end)), and whether a lone I/O
    /// vector is shortened to `MAX_RW_COUNT` bytes before that check
    /// ([`caps_single_vector`](crate::UserAddressLimit::caps_single_vector)).
    /// On x86-64 Linux the limit is `TASK_SIZE_MAX`, which is
    /// [`X86_64_FOUR_LEVEL_USER_ADDRESS_LIMIT`](crate::X86_64_FOUR_LEVEL_USER_ADDRESS_LIMIT)
    /// under four-level paging.
    ///
    /// The limit says nothing about what is mapped: copying a range within it
    /// can still fault.
    ///
    /// The default asks the running kernel and caches the answer for the
    /// tool's process after the first successful measurement, which is
    /// correct when the guest runs as a host process: both facts belong to
    /// the kernel, so the tool's process and the guest's share them. Backends
    /// whose guest address space has its own bound (for example the KVM
    /// backend, whose guest page tables are four-level whatever the host's
    /// are) override this with the rule their own syscall emulation applies.
    fn user_address_limit(&self) -> Result<crate::UserAddressLimit, crate::Error> {
        crate::user_address::host_user_address_limit()
    }

    /// This run's [`DescriptorProvider`](crate::DescriptorProvider):
    /// the backend-owned handle through which the descriptor facts
    /// and duplication of this run's tables are answered, retained
    /// by the tool for the run at its first pre-execution boundary.
    /// A backend that runs the guest's syscalls itself returns the
    /// provider over the descriptor tables it keeps; the returned
    /// handle is the run's identity for those facts, told apart from
    /// every other run's even where task numbers coincide.
    ///
    /// The default states nothing (`None`): a backend whose guest
    /// threads are host tasks needs no handle for a tool to read the
    /// kernel's state for them itself, and an unimplemented provider
    /// must not be mistaken for an empty answer from a real one.
    fn descriptor_provider(&self) -> Option<std::sync::Arc<dyn crate::DescriptorProvider>> {
        None
    }

    /// Returns the state of this thread's open descriptor `fd` that no
    /// syscall reads without changing it: an eventfd's counter, a Unix domain
    /// socket's queued `SCM_RIGHTS` descriptors, and the locks held through
    /// the descriptor's open file description. Linux shows the same state in
    /// `/proc/<pid>/fdinfo/<fd>`; see [`crate::DescriptorStatus`].
    ///
    /// `Err(FactError::Errno(EBADF))` means that `fd` is not open in this
    /// thread's descriptor table. Other errnos come from the backend's own
    /// read of the state. `Err(FactError::NotProvided)` means the backend
    /// does not report this fact, for any descriptor or for this one; it is
    /// the default, for a backend that states nothing.
    ///
    /// The answer describes the moment of the call, while this thread is
    /// stopped in the callback. Any task that shares the descriptor's open
    /// file description, or the socket's peer, can change it afterwards.
    ///
    /// A backend whose guest threads are host tasks the tool may read
    /// ([`crate::BackendCapabilities::host_task_reads_reach_guest_threads`])
    /// reads the thread's own `fdinfo`. A backend that runs the guest's
    /// syscalls itself answers from the descriptor table it keeps, with the
    /// differences from Linux that its documentation names. Any other backend
    /// does not report it, because a host read there would describe another
    /// task.
    fn descriptor_status(&self, _fd: i32) -> Result<crate::DescriptorStatus, crate::FactError> {
        Err(crate::FactError::NotProvided)
    }

    /// Returns the signal sets of thread `tid`, a live guest thread of this
    /// tool instance in any of its processes: what is pending for the thread
    /// and for its process, its mask, and its process's ignored and caught
    /// signals. Linux shows the same sets to any reader in the thread's
    /// `/proc/<pid>/task/<tid>/status` (`SigPnd`, `ShdPnd`, `SigBlk`, `SigIgn`
    /// and `SigCgt`); see [`crate::SignalSets`]. `tid` is numbered as
    /// [`Guest::tid`] numbers this thread.
    ///
    /// `Err(FactError::Errno(ESRCH))` means that `tid` names no live thread
    /// the backend runs for this tool instance: a thread that has exited,
    /// reaped or not, a host task that is not one of its guest threads, or a
    /// number no task has, zero and below included. ESRCH is the errno Linux
    /// gives a thread-directed call such as `tgkill(2)` for a thread it
    /// cannot find. Other errnos come from the backend's own read of the
    /// state. `Err(FactError::NotProvided)` means the backend does not report
    /// this fact, for any thread or for this one; it is the default, for a
    /// backend that states nothing.
    ///
    /// The answer describes the moment of the call. This thread is stopped in
    /// the callback, but other guest threads may run unless the tool keeps
    /// them from it, and any thread can change another's sets by signalling
    /// it. A tool that needs a stable answer for another thread asks while
    /// that thread, and every thread that could signal it, cannot run; the
    /// backend's read is a snapshot taken under the locks the target's own
    /// signal syscalls take.
    ///
    /// A backend whose guest threads are host tasks the tool may read
    /// ([`crate::BackendCapabilities::host_task_reads_reach_guest_threads`])
    /// reads the kernel's sets of a thread it traces, every bit as Linux
    /// shows it, including any signal the backend reserves for its own use.
    /// It reads them through a handle on that task taken while it traced it,
    /// so it reads no other task's state, not even that of a task that took
    /// over the number of one it traced. A backend that runs the guest's
    /// syscalls and delivers its signals itself answers from the signal
    /// state it keeps, with the differences from Linux that its documentation
    /// names. Any other backend does not report it, because a host read
    /// there would describe another task.
    ///
    /// Like [`Guest::descriptor_status`], the call is synchronous: the
    /// backend reads state it reaches without running the guest or injecting
    /// anything, while this thread stays stopped.
    fn signal_sets(&self, _tid: Pid) -> Result<crate::SignalSets, crate::FactError> {
        Err(crate::FactError::NotProvided)
    }

    /// Returns the nine file creation mask bits of the live guest thread
    /// numbered `tid` (as in [`Guest::tid`]) in any process of this run.
    /// The tool decides whether its caller may observe the target.
    ///
    /// KVM with LinuxEmu reads the target's shared filesystem context
    /// synchronously, without running the guest. A pending exit remains
    /// live until retirement. An absent or retired task, including an
    /// unreaped child, gives [`crate::Errno::ESRCH`]. An unavailable
    /// context gives [`crate::FactError::NotProvided`], as do ptrace,
    /// in-guest, DBT, LiteInst and adapters without this fact.
    fn task_umask(&self, _tid: Pid) -> Result<u16, crate::FactError> {
        Err(crate::FactError::NotProvided)
    }

    /// Returns what Linux's `readlink(2)` gives for the path link `link` of
    /// thread `tid`, a live guest thread of this tool instance in any of its
    /// processes: the name of the file one of its descriptors refers to, of
    /// the file its process executes, or of its working directory, as its
    /// `/proc/<pid>/task/<tid>/fd/<fd>`, `exe` and `cwd` show them to a reader
    /// Linux lets read them; see [`crate::PathLink`] and [`crate::LinkPath`].
    /// `tid` is numbered as [`Guest::tid`] numbers this thread.
    ///
    /// `Err(FactError::Errno(ESRCH))` means that `tid` names no live thread
    /// the backend runs for this tool instance, exactly as for
    /// [`Guest::signal_sets`]: a thread that has exited, reaped or not, a host
    /// task that is not one of its guest threads, or a number no task has,
    /// zero and below included. `Err(FactError::Errno(EBADF))` means that the
    /// descriptor of a [`crate::PathLink::Descriptor`] is not open in the
    /// thread's descriptor table, a negative number included (Linux's
    /// `readlink` answers `ENOENT` there, as for any name `/proc` does not
    /// have). Other errnos come from the backend's own read: for example
    /// `ENAMETOOLONG`, Linux's answer for a name that does not fit in
    /// `PATH_MAX` bytes. `Err(FactError::NotProvided)` means the backend does
    /// not report this fact, for any link or for this one; it is the default,
    /// for a backend that states nothing.
    ///
    /// The answer describes the moment of the call. This thread is stopped in
    /// the callback, but other guest threads may run unless the tool keeps
    /// them from it: a thread that shares the target's descriptor table can
    /// close or replace the descriptor, and any file can be renamed or
    /// unlinked. Linux renders a path from the root of the task that reads
    /// the link, which here is the backend's reader: the guest's root unless
    /// a guest thread changed its own.
    ///
    /// A backend whose guest threads are host tasks the tool may read
    /// ([`crate::BackendCapabilities::host_task_reads_reach_guest_threads`])
    /// reads the kernel's link of a thread it traces, through a handle on
    /// that task taken while it traced it, so it reads no other task's link,
    /// not even that of a task that took over the number of one it traced. A
    /// backend that runs the guest's syscalls itself answers from the state
    /// it keeps, with the differences from Linux that its documentation
    /// names. Any other backend does not report it, because a host read there
    /// would describe another task.
    ///
    /// Like [`Guest::descriptor_status`], the call is synchronous: the
    /// backend reads state it reaches without running the guest or injecting
    /// anything, while this thread stays stopped.
    fn link_path(
        &self,
        _tid: Pid,
        _link: crate::PathLink,
    ) -> Result<crate::LinkPath, crate::FactError> {
        Err(crate::FactError::NotProvided)
    }

    /// Returns the mappings of the address space of thread `tid`, a live
    /// guest thread of this tool instance in any of its processes, as its
    /// `/proc/<pid>/task/<tid>/maps` lists them to a reader Linux lets read
    /// it, and whether the list is all of them; see [`crate::MemoryMap`]. The
    /// threads of a process share its address space, so they have the same
    /// list. `tid` is numbered as [`Guest::tid`] numbers this thread.
    ///
    /// `Err(FactError::Errno(ESRCH))` means that `tid` names no live thread
    /// the backend runs for this tool instance, exactly as for
    /// [`Guest::signal_sets`]: a thread that has exited, reaped or not, a host
    /// task that is not one of its guest threads, or a number no task has,
    /// zero and below included. Other errnos come from the backend's own
    /// read. `Err(FactError::NotProvided)` means the backend does not report
    /// this fact, for any thread or for this one; it is the default, for a
    /// backend that states nothing.
    ///
    /// Every listed mapping is exact for the backend's own address space, as
    /// Linux prints it, whether or not the list is complete: a backend that
    /// cannot establish a mapping's fields leaves the mapping out. That
    /// address space can differ from the one a native process would have
    /// after the same calls (a backend may map a whole stack at once, for
    /// example); the backend's documentation names how. A list with
    /// [`complete`](crate::MemoryMap::complete) false omits mappings that
    /// exist, which the backend's documentation names. A tool must not infer
    /// from a missing entry that no mapping is there, such as that an address
    /// is unmapped or free, and a tool that renders such a list as a `maps`
    /// file must name the omissions as a difference of the backend.
    ///
    /// The answer describes the moment of the call. This thread is stopped in
    /// the callback, but other guest threads may run unless the tool keeps
    /// them from it, and any thread of the process can map, unmap or protect
    /// memory. Linux renders a file's name from the root of the task that
    /// reads the map, which here is the backend's reader: the guest's root
    /// unless a guest thread changed its own.
    ///
    /// A backend whose guest threads are host tasks the tool may read
    /// ([`crate::BackendCapabilities::host_task_reads_reach_guest_threads`])
    /// reads the kernel's map of a thread it traces, through a handle on that
    /// task taken while it traced it, so it reads no other task's map, not
    /// even that of a task that took over the number of one it traced. A
    /// backend that runs the guest's syscalls itself answers from the address
    /// space it keeps, and each mapping it lists is exact for that address
    /// space. Any other backend does not report it, because a host read there
    /// would describe another task.
    ///
    /// Like [`Guest::descriptor_status`], the call is synchronous: the
    /// backend reads state it reaches without running the guest or injecting
    /// anything, while this thread stays stopped.
    fn memory_map(&self, _tid: Pid) -> Result<crate::MemoryMap, crate::FactError> {
        Err(crate::FactError::NotProvided)
    }

    /// Whether a mapping that [`Guest::memory_map`] lists for thread `tid`
    /// overlaps the addresses `[start, end)`, as
    /// [`MemoryMap::overlaps`](crate::MemoryMap::overlaps) answers for that
    /// list. A tool that only needs to know whether a range it acted on
    /// reaches a listed mapping asks this instead of reading the whole list.
    /// A range with `end` at or below `start` overlaps nothing, and the
    /// default answers it without asking for the list.
    ///
    /// The default asks [`Guest::memory_map`] and looks, so it answers, and
    /// fails, exactly as that list does. A backend that keeps the address
    /// space itself may instead answer from the part of it around the range,
    /// which can cost far less than listing every mapping. Such an answer is
    /// the default's wherever [`Guest::memory_map`] would give a list. Where
    /// that list fails only because some mapping's fields cannot be stated,
    /// such as a mapped file whose name cannot be read, the backend may still
    /// answer, counting that mapping as listed, as it would be if its fields
    /// could be stated. Read an incomplete list's
    /// `false` with the same care as the list (see [`Guest::memory_map`]).
    ///
    /// Like [`Guest::memory_map`], the call is synchronous and describes the
    /// moment of the call.
    fn memory_map_overlaps(
        &self,
        tid: Pid,
        start: u64,
        end: u64,
    ) -> Result<bool, crate::FactError> {
        if end <= start {
            return Ok(false);
        }
        Ok(self.memory_map(tid)?.overlaps(start, end))
    }
}

/// Wraps a `Guest<T>` such that it implements `Guest<U>`.
///
/// # Limitations
///
/// `T` and `U` must have the same global state. This limitation may be removed
/// in the future.
pub struct IntoGuest<'a, G: ?Sized, U> {
    inner: &'a mut G,
    _phantom: core::marker::PhantomData<U>,
}

impl<'a, G: ?Sized, U> IntoGuest<'a, G, U> {
    /// Creates a new `IntoGuest`.
    pub fn new(guest: &'a mut G) -> Self {
        Self {
            inner: guest,
            _phantom: core::marker::PhantomData,
        }
    }
}

#[async_trait]
impl<'a, G, U> GlobalRPC<U::GlobalState> for IntoGuest<'a, G, U>
where
    G: Guest<U> + ?Sized,
    U: Tool,
{
    async fn send_rpc(
        &self,
        message: <U::GlobalState as GlobalTool>::Request,
    ) -> <U::GlobalState as GlobalTool>::Response {
        self.inner.send_rpc(message).await
    }

    fn try_send_rpc_sync(
        &self,
        message: <U::GlobalState as GlobalTool>::Request,
    ) -> Result<<U::GlobalState as GlobalTool>::Response, <U::GlobalState as GlobalTool>::Request>
    {
        self.inner.try_send_rpc_sync(message)
    }

    fn config(&self) -> &<U::GlobalState as GlobalTool>::Config {
        self.inner.config()
    }
}

#[async_trait]
impl<'a, G, U, L> Guest<L> for IntoGuest<'a, G, U>
where
    G: Guest<U> + ?Sized,
    L: Tool<GlobalState = U::GlobalState>,
    U: Tool + AsMut<L>,
    U::ThreadState: AsRef<L::ThreadState> + AsMut<L::ThreadState>,
{
    type Memory = G::Memory;
    type Stack = G::Stack;

    fn tid(&self) -> Pid {
        self.inner.tid()
    }

    fn pid(&self) -> Pid {
        self.inner.pid()
    }

    fn controller_capture_fact(&self) -> Option<ControllerCaptureFact> {
        self.inner.controller_capture_fact()
    }

    fn exec_handoff_supported(&self) -> Option<ExecHandoffSite> {
        self.inner.exec_handoff_supported()
    }

    fn set_exec_handoff(&mut self, bytes: Vec<u8>) -> Result<(), Errno> {
        self.inner.set_exec_handoff(bytes)
    }

    fn set_exec_filter_install_answer(&mut self, answer: FilterInstallAnswer) -> Result<(), Errno> {
        self.inner.set_exec_filter_install_answer(answer)
    }

    fn ppid(&self) -> Option<Pid> {
        self.inner.ppid()
    }

    fn is_command_bootstrap(&self) -> bool {
        self.inner.is_command_bootstrap()
    }

    fn is_backend_runtime_bootstrap(&self) -> bool {
        self.inner.is_backend_runtime_bootstrap()
    }

    fn is_runtime_owned_fd(&self, fd: i32) -> bool {
        self.inner.is_runtime_owned_fd(fd)
    }

    fn runtime_private_memory_regions(&self) -> Option<RuntimePrivateMemory> {
        self.inner.runtime_private_memory_regions()
    }

    fn runtime_private_memory_is_current(&self, snapshot: &RuntimePrivateMemorySnapshot) -> bool {
        self.inner.runtime_private_memory_is_current(snapshot)
    }

    fn try_mapping_capture(
        &self,
        prepared: crate::PreparedMappingCapture<<L::GlobalState as GlobalTool>::Request>,
    ) -> Result<<L::GlobalState as GlobalTool>::Response, crate::MappingCaptureError> {
        self.inner.try_mapping_capture(prepared)
    }

    fn is_main_thread(&self) -> bool {
        self.inner.is_main_thread()
    }

    fn is_root_process(&self) -> bool {
        self.inner.is_root_process()
    }

    fn is_root_thread(&self) -> bool {
        self.inner.is_root_thread()
    }

    fn memory(&self) -> Self::Memory {
        self.inner.memory()
    }

    fn write_proc_mem_prefix(&mut self, address: u64, bytes: &[u8]) -> Result<usize, crate::Errno> {
        self.inner.write_proc_mem_prefix(address, bytes)
    }

    unsafe fn tool_syscall(&self, number: Sysno, args: [usize; 6]) -> Result<usize, Errno> {
        // SAFETY: forwarding preserves the caller's syscall and safety obligations.
        unsafe { self.inner.tool_syscall(number, args) }
    }

    fn thread_state_mut(&mut self) -> &mut L::ThreadState {
        self.inner.thread_state_mut().as_mut()
    }

    fn thread_state(&self) -> &L::ThreadState {
        self.inner.thread_state().as_ref()
    }

    async fn regs(&mut self) -> libc::user_regs_struct {
        self.inner.regs().await
    }

    async fn set_regs(&mut self, regs: libc::user_regs_struct) -> Result<(), Error> {
        self.inner.set_regs(regs).await
    }

    async fn get_regset(&mut self, nt: u32, buf: &mut [u8]) -> Result<usize, Error> {
        self.inner.get_regset(nt, buf).await
    }

    async fn set_regset(&mut self, nt: u32, buf: &[u8]) -> Result<usize, Error> {
        self.inner.set_regset(nt, buf).await
    }

    async fn stack(&mut self) -> Self::Stack {
        self.inner.stack().await
    }

    async fn daemonize(&mut self) {
        self.inner.daemonize().await
    }

    async fn inject<S: SyscallInfo>(&mut self, syscall: S) -> Result<i64, Errno> {
        self.inner.inject(syscall).await
    }

    fn injection_held_signal(&mut self) -> crate::InjectionHeldSignal {
        self.inner.injection_held_signal()
    }

    fn held_signal_reportable(&mut self, prospective_ret: Option<i64>) -> bool {
        self.inner.held_signal_reportable(prospective_ret)
    }

    fn native_operation(&self) -> Option<crate::native_syscall::NativeOperation> {
        self.inner.native_operation()
    }

    fn supports_native_operations(&self) -> bool {
        self.inner.supports_native_operations()
    }
    fn bind_native_request<S: SyscallInfo>(
        &self,
        operation: &crate::native_syscall::NativeOperation,
        syscall: S,
    ) -> Result<crate::native_syscall::NativeOperation, Error> {
        self.inner.bind_native_request(operation, syscall)
    }
    async fn inject_with_native_operation<S: SyscallInfo>(
        &mut self,
        syscall: S,
        operation: crate::native_syscall::NativeOperation,
    ) -> Result<i64, Errno> {
        self.inner
            .inject_with_native_operation(syscall, operation)
            .await
    }
    async fn inject_restartable_with_native_operation<S: SyscallInfo>(
        &mut self,
        syscall: S,
        operation: crate::native_syscall::NativeOperation,
    ) -> Result<i64, Errno> {
        self.inner
            .inject_restartable_with_native_operation(syscall, operation)
            .await
    }
    async fn tail_inject_with_native_operation<S: SyscallInfo>(
        &mut self,
        syscall: S,
        operation: crate::native_syscall::NativeOperation,
    ) -> Never {
        self.inner
            .tail_inject_with_native_operation(syscall, operation)
            .await
    }
    async fn inject_observed_with_native_operation<S: SyscallInfo>(
        &mut self,
        syscall: S,
        receipt: crate::reserved_input::PhysicalInjectionReceipt,
        operation: crate::native_syscall::NativeOperation,
    ) -> Result<Result<i64, Errno>, crate::reserved_input::InputInjectionError> {
        self.inner
            .inject_observed_with_native_operation(syscall, receipt, operation)
            .await
    }
    async fn inject_staged_with_native_operation<S: SyscallInfo>(
        &mut self,
        syscall: S,
        scope: &crate::reserved_input::InputOperationScope,
        image: crate::reserved_input::ReservedInputImage,
        receipt: crate::reserved_input::PhysicalInjectionReceipt,
        operation: crate::native_syscall::NativeOperation,
    ) -> Result<Result<i64, Errno>, crate::reserved_input::InputInjectionError> {
        self.inner
            .inject_staged_with_native_operation(syscall, scope, image, receipt, operation)
            .await
    }

    fn reserved_input_control(&self) -> Option<crate::reserved_input::ReservedInputControl> {
        self.inner.reserved_input_control()
    }

    fn reserved_input_task(&self) -> Option<crate::reserved_input::InputTaskId> {
        self.inner.reserved_input_task()
    }

    /// Complete actual native descriptor snapshot, retaining every OFD pin.
    fn reserved_input_descriptors(
        &self,
    ) -> Result<
        crate::reserved_input::InputDescriptorSnapshot,
        crate::reserved_input::InputUnavailable,
    > {
        self.inner.reserved_input_descriptors()
    }

    fn reserved_input_process_exit_signal(
        &self,
    ) -> Result<i32, crate::reserved_input::InputUnavailable> {
        self.inner.reserved_input_process_exit_signal()
    }

    fn reserved_input_descriptor(
        &self,
        fd: i32,
    ) -> Result<crate::reserved_input::PinnedInputDescriptor, crate::reserved_input::InputUnavailable>
    {
        self.inner.reserved_input_descriptor(fd)
    }

    async fn inject_observed<S: SyscallInfo>(
        &mut self,
        syscall: S,
        receipt: crate::reserved_input::PhysicalInjectionReceipt,
    ) -> Result<Result<i64, Errno>, crate::reserved_input::InputInjectionError> {
        self.inner.inject_observed(syscall, receipt).await
    }

    async fn inject_staged_input<S: SyscallInfo>(
        &mut self,
        syscall: S,
        scope: &crate::reserved_input::InputOperationScope,
        image: crate::reserved_input::ReservedInputImage,
        receipt: crate::reserved_input::PhysicalInjectionReceipt,
    ) -> Result<Result<i64, Errno>, crate::reserved_input::InputInjectionError> {
        self.inner
            .inject_staged_input(syscall, scope, image, receipt)
            .await
    }

    async fn inject_with_purpose<S: SyscallInfo>(
        &mut self,
        syscall: S,
        purpose: InjectionPurpose,
    ) -> Result<i64, Error> {
        self.inner.inject_with_purpose(syscall, purpose).await
    }

    async fn inject_restartable<S: SyscallInfo>(&mut self, syscall: S) -> Result<i64, Errno> {
        self.inner.inject_restartable(syscall).await
    }

    async fn tail_inject<S: SyscallInfo>(&mut self, syscall: S) -> Never {
        #![allow(unreachable_code)]
        self.inner.tail_inject(syscall).await
    }

    async fn cancel_current_thread(&mut self) -> Never {
        self.inner.cancel_current_thread().await
    }

    async fn retire_current_thread(&mut self) -> Never {
        self.inner.retire_current_thread().await
    }

    async fn defer_signal_delivery(&mut self, event: SignalEvent) -> Result<(), Error> {
        self.inner.defer_signal_delivery(event).await
    }

    async fn queue_child_exit_signal(
        &mut self,
        event: SignalEvent,
    ) -> crate::ChildExitSignalOutcome {
        self.inner.queue_child_exit_signal(event).await
    }

    async fn queue_process_alarm_signal(
        &mut self,
        event: SignalEvent,
    ) -> crate::ProcessAlarmSignalOutcome {
        self.inner.queue_process_alarm_signal(event).await
    }

    fn signal_info(&self) -> Option<[u8; crate::SIGNAL_INFO_SIZE]> {
        self.inner.signal_info()
    }
    fn set_signal_info(&mut self, info: [u8; crate::SIGNAL_INFO_SIZE]) -> Result<(), Errno> {
        self.inner.set_signal_info(info)
    }
    async fn deliver_signal(
        &mut self,
        delivery: crate::SignalDelivery,
    ) -> crate::SignalDeliveryOutcome {
        self.inner.deliver_signal(delivery).await
    }
    fn signal_report_path(&self) -> Option<crate::SignalReportPath> {
        self.inner.signal_report_path()
    }
    fn signal_task_identity(&self) -> Option<crate::SignalTaskIdentity> {
        self.inner.signal_task_identity()
    }
    fn signal_control_mode(&self) -> crate::BackendSignalControlMode {
        self.inner.signal_control_mode()
    }
    fn parked_signal_site(&self) -> Option<crate::CallbackSignalSite> {
        self.inner.parked_signal_site()
    }
    fn polled_read_signal_site(
        &self,
        call: crate::syscalls::Read,
    ) -> Option<crate::CallbackSignalSite> {
        self.inner.polled_read_signal_site(call)
    }
    fn captured_write_signal_site(
        &self,
        call: crate::syscalls::Write,
    ) -> Option<crate::CallbackSignalSite> {
        self.inner.captured_write_signal_site(call)
    }
    fn parent_death_syscall_preflight(
        &self,
        call: crate::syscalls::Syscall,
    ) -> Result<crate::ParentDeathSyscallAdmission, crate::Error> {
        self.inner.parent_death_syscall_preflight(call)
    }
    fn signal_observation_lease(&self) -> Option<crate::ParkedObservationLease> {
        self.inner.signal_observation_lease()
    }
    async fn observe_parked_signal(
        &mut self,
        site: crate::CallbackSignalSite,
        lease: crate::ParkedObservationLease,
    ) -> Result<crate::ParkedSignalObservation, crate::SignalObservationFailure> {
        self.inner.observe_parked_signal(site, lease).await
    }
    async fn terminate_from_parked_signal(
        &mut self,
        selection: crate::PreparedSignalToken,
    ) -> Result<Never, crate::SignalObservationFailure> {
        self.inner.terminate_from_parked_signal(selection).await
    }
    fn parked_signal_failure_context(&self) -> Option<crate::ParkedSignalFailureContext> {
        self.inner.parked_signal_failure_context()
    }
    async fn cancel_parked_signal(
        &mut self,
        context: crate::ParkedSignalFailureContext,
    ) -> Result<Never, crate::SignalObservationFailure> {
        self.inner.cancel_parked_signal(context).await
    }

    async fn set_blocked_signals(&mut self, mask: u64) -> Result<u64, MaskChangeRefused> {
        self.inner.set_blocked_signals(mask).await
    }

    fn resume_signal_mask(&self) -> Option<u64> {
        self.inner.resume_signal_mask()
    }

    fn set_timer(&mut self, sched: TimerSchedule) -> Result<(), Error> {
        self.inner.set_timer(sched)
    }

    fn set_timer_precise(&mut self, sched: TimerSchedule) -> Result<(), Error> {
        self.inner.set_timer_precise(sched)
    }

    fn read_clock(&mut self) -> Result<u64, Error> {
        self.inner.read_clock()
    }

    fn backtrace(&mut self) -> Option<Backtrace> {
        self.inner.backtrace()
    }

    fn set_watchpoints(&mut self, specs: &[crate::WatchSpec]) -> Result<(), crate::WatchError> {
        self.inner.set_watchpoints(specs)
    }

    fn watch_hits_keep_timer_events(&self) -> bool {
        self.inner.watch_hits_keep_timer_events()
    }

    fn has_cpuid_interception(&self) -> bool {
        self.inner.has_cpuid_interception()
    }

    fn detlog_memory_regions(&self) -> Option<Vec<DetlogMemoryRegion>> {
        self.inner.detlog_memory_regions()
    }

    fn take_unsupported_refusal(&mut self) -> Option<crate::UnsupportedRefusal> {
        self.inner.take_unsupported_refusal()
    }

    fn injected_syscalls(&self) -> Option<u64> {
        self.inner.injected_syscalls()
    }

    fn pidfd_self_spelling(&self) -> crate::PidfdSelfSpelling {
        self.inner.pidfd_self_spelling()
    }

    fn storable_memory_ranges(&self) -> Result<Vec<(u64, u64)>, crate::Error> {
        self.inner.storable_memory_ranges()
    }

    fn user_address_limit(&self) -> Result<crate::UserAddressLimit, crate::Error> {
        self.inner.user_address_limit()
    }

    fn descriptor_status(&self, fd: i32) -> Result<crate::DescriptorStatus, crate::FactError> {
        self.inner.descriptor_status(fd)
    }

    fn signal_sets(&self, tid: Pid) -> Result<crate::SignalSets, crate::FactError> {
        self.inner.signal_sets(tid)
    }

    fn task_umask(&self, tid: Pid) -> Result<u16, crate::FactError> {
        self.inner.task_umask(tid)
    }

    fn link_path(
        &self,
        tid: Pid,
        link: crate::PathLink,
    ) -> Result<crate::LinkPath, crate::FactError> {
        self.inner.link_path(tid, link)
    }

    fn descriptor_provider(&self) -> Option<std::sync::Arc<dyn crate::DescriptorProvider>> {
        self.inner.descriptor_provider()
    }

    fn memory_map(&self, tid: Pid) -> Result<crate::MemoryMap, crate::FactError> {
        self.inner.memory_map(tid)
    }

    fn memory_map_overlaps(
        &self,
        tid: Pid,
        start: u64,
        end: u64,
    ) -> Result<bool, crate::FactError> {
        self.inner.memory_map_overlaps(tid, start, end)
    }
}

/// A forwarding Guest carrying one explicit caller-owned native operation.
/// Nested Tool callbacks receive the backend Guest, not this wrapper. Dropping
/// the wrapper does not settle its operation or any copyout/readmission lease.
pub struct NativeOperationGuest<'a, G: ?Sized, U> {
    inner: &'a mut G,
    operation: Option<crate::native_syscall::NativeOperation>,
    _phantom: core::marker::PhantomData<U>,
}
impl<'a, G: Guest<U> + ?Sized, U: Tool> NativeOperationGuest<'a, G, U> {
    /// Bind an operation before releasing logical ownership. Unsupported
    /// backends fail here, before any native call; no guest errno is invented.
    pub fn new(
        guest: &'a mut G,
        operation: crate::native_syscall::NativeOperation,
    ) -> Result<Self, Error> {
        Self::optional(guest, Some(operation))
    }

    /// Forward unchanged when no operation is supplied; this arm does not
    /// require support or introduce native observations on other backends.
    pub fn optional(
        guest: &'a mut G,
        operation: Option<crate::native_syscall::NativeOperation>,
    ) -> Result<Self, Error> {
        if operation.is_some() && !guest.supports_native_operations() {
            return Err(Error::Tool(anyhow::anyhow!("native-operation-unsupported")));
        }
        Ok(Self {
            inner: guest,
            operation,
            _phantom: core::marker::PhantomData,
        })
    }
}

#[async_trait]
impl<'a, G, U> GlobalRPC<U::GlobalState> for NativeOperationGuest<'a, G, U>
where
    G: Guest<U> + ?Sized,
    U: Tool,
{
    async fn send_rpc(
        &self,
        message: <U::GlobalState as GlobalTool>::Request,
    ) -> <U::GlobalState as GlobalTool>::Response {
        self.inner.send_rpc(message).await
    }

    fn try_send_rpc_sync(
        &self,
        message: <U::GlobalState as GlobalTool>::Request,
    ) -> Result<<U::GlobalState as GlobalTool>::Response, <U::GlobalState as GlobalTool>::Request>
    {
        self.inner.try_send_rpc_sync(message)
    }

    fn config(&self) -> &<U::GlobalState as GlobalTool>::Config {
        self.inner.config()
    }
}

#[async_trait]
impl<'a, G, U> Guest<U> for NativeOperationGuest<'a, G, U>
where
    G: Guest<U> + ?Sized,
    U: Tool,
{
    type Memory = G::Memory;
    type Stack = G::Stack;

    fn tid(&self) -> Pid {
        self.inner.tid()
    }

    fn pid(&self) -> Pid {
        self.inner.pid()
    }

    fn controller_capture_fact(&self) -> Option<ControllerCaptureFact> {
        self.inner.controller_capture_fact()
    }

    fn exec_handoff_supported(&self) -> Option<ExecHandoffSite> {
        self.inner.exec_handoff_supported()
    }

    fn set_exec_handoff(&mut self, bytes: Vec<u8>) -> Result<(), Errno> {
        self.inner.set_exec_handoff(bytes)
    }

    fn set_exec_filter_install_answer(&mut self, answer: FilterInstallAnswer) -> Result<(), Errno> {
        self.inner.set_exec_filter_install_answer(answer)
    }

    fn ppid(&self) -> Option<Pid> {
        self.inner.ppid()
    }

    fn is_command_bootstrap(&self) -> bool {
        self.inner.is_command_bootstrap()
    }

    fn is_backend_runtime_bootstrap(&self) -> bool {
        self.inner.is_backend_runtime_bootstrap()
    }

    fn is_runtime_owned_fd(&self, fd: i32) -> bool {
        self.inner.is_runtime_owned_fd(fd)
    }

    fn runtime_private_memory_regions(&self) -> Option<RuntimePrivateMemory> {
        self.inner.runtime_private_memory_regions()
    }

    fn runtime_private_memory_is_current(&self, snapshot: &RuntimePrivateMemorySnapshot) -> bool {
        self.inner.runtime_private_memory_is_current(snapshot)
    }

    fn try_mapping_capture(
        &self,
        prepared: crate::PreparedMappingCapture<<U::GlobalState as GlobalTool>::Request>,
    ) -> Result<<U::GlobalState as GlobalTool>::Response, crate::MappingCaptureError> {
        self.inner.try_mapping_capture(prepared)
    }

    fn is_main_thread(&self) -> bool {
        self.inner.is_main_thread()
    }

    fn is_root_process(&self) -> bool {
        self.inner.is_root_process()
    }

    fn is_root_thread(&self) -> bool {
        self.inner.is_root_thread()
    }

    fn memory(&self) -> Self::Memory {
        self.inner.memory()
    }

    fn write_proc_mem_prefix(&mut self, address: u64, bytes: &[u8]) -> Result<usize, crate::Errno> {
        self.inner.write_proc_mem_prefix(address, bytes)
    }

    unsafe fn tool_syscall(&self, number: Sysno, args: [usize; 6]) -> Result<usize, Errno> {
        // SAFETY: forwarding preserves the caller's syscall and safety obligations.
        unsafe { self.inner.tool_syscall(number, args) }
    }

    fn thread_state_mut(&mut self) -> &mut U::ThreadState {
        self.inner.thread_state_mut()
    }

    fn thread_state(&self) -> &U::ThreadState {
        self.inner.thread_state()
    }

    async fn regs(&mut self) -> libc::user_regs_struct {
        self.inner.regs().await
    }

    async fn set_regs(&mut self, regs: libc::user_regs_struct) -> Result<(), Error> {
        self.inner.set_regs(regs).await
    }

    async fn get_regset(&mut self, nt: u32, buf: &mut [u8]) -> Result<usize, Error> {
        self.inner.get_regset(nt, buf).await
    }

    async fn set_regset(&mut self, nt: u32, buf: &[u8]) -> Result<usize, Error> {
        self.inner.set_regset(nt, buf).await
    }

    async fn stack(&mut self) -> Self::Stack {
        self.inner.stack().await
    }

    async fn daemonize(&mut self) {
        self.inner.daemonize().await
    }

    async fn inject<S: SyscallInfo>(&mut self, syscall: S) -> Result<i64, Errno> {
        match self.operation.clone() {
            Some(operation) => {
                self.inner
                    .inject_with_native_operation(syscall, operation)
                    .await
            }
            None => self.inner.inject(syscall).await,
        }
    }

    fn injection_held_signal(&mut self) -> crate::InjectionHeldSignal {
        self.inner.injection_held_signal()
    }

    fn held_signal_reportable(&mut self, prospective_ret: Option<i64>) -> bool {
        self.inner.held_signal_reportable(prospective_ret)
    }

    fn native_operation(&self) -> Option<crate::native_syscall::NativeOperation> {
        self.operation
            .clone()
            .or_else(|| self.inner.native_operation())
    }

    fn supports_native_operations(&self) -> bool {
        self.inner.supports_native_operations()
    }
    fn bind_native_request<S: SyscallInfo>(
        &self,
        operation: &crate::native_syscall::NativeOperation,
        syscall: S,
    ) -> Result<crate::native_syscall::NativeOperation, Error> {
        self.inner.bind_native_request(operation, syscall)
    }
    async fn inject_with_native_operation<S: SyscallInfo>(
        &mut self,
        syscall: S,
        operation: crate::native_syscall::NativeOperation,
    ) -> Result<i64, Errno> {
        self.inner
            .inject_with_native_operation(syscall, operation)
            .await
    }
    async fn inject_restartable_with_native_operation<S: SyscallInfo>(
        &mut self,
        syscall: S,
        operation: crate::native_syscall::NativeOperation,
    ) -> Result<i64, Errno> {
        self.inner
            .inject_restartable_with_native_operation(syscall, operation)
            .await
    }
    async fn tail_inject_with_native_operation<S: SyscallInfo>(
        &mut self,
        syscall: S,
        operation: crate::native_syscall::NativeOperation,
    ) -> Never {
        self.inner
            .tail_inject_with_native_operation(syscall, operation)
            .await
    }
    async fn inject_observed_with_native_operation<S: SyscallInfo>(
        &mut self,
        syscall: S,
        receipt: crate::reserved_input::PhysicalInjectionReceipt,
        operation: crate::native_syscall::NativeOperation,
    ) -> Result<Result<i64, Errno>, crate::reserved_input::InputInjectionError> {
        self.inner
            .inject_observed_with_native_operation(syscall, receipt, operation)
            .await
    }
    async fn inject_staged_with_native_operation<S: SyscallInfo>(
        &mut self,
        syscall: S,
        scope: &crate::reserved_input::InputOperationScope,
        image: crate::reserved_input::ReservedInputImage,
        receipt: crate::reserved_input::PhysicalInjectionReceipt,
        operation: crate::native_syscall::NativeOperation,
    ) -> Result<Result<i64, Errno>, crate::reserved_input::InputInjectionError> {
        self.inner
            .inject_staged_with_native_operation(syscall, scope, image, receipt, operation)
            .await
    }

    fn reserved_input_control(&self) -> Option<crate::reserved_input::ReservedInputControl> {
        self.inner.reserved_input_control()
    }

    fn reserved_input_task(&self) -> Option<crate::reserved_input::InputTaskId> {
        self.inner.reserved_input_task()
    }

    /// Complete actual native descriptor snapshot, retaining every OFD pin.
    fn reserved_input_descriptors(
        &self,
    ) -> Result<
        crate::reserved_input::InputDescriptorSnapshot,
        crate::reserved_input::InputUnavailable,
    > {
        self.inner.reserved_input_descriptors()
    }

    fn reserved_input_process_exit_signal(
        &self,
    ) -> Result<i32, crate::reserved_input::InputUnavailable> {
        self.inner.reserved_input_process_exit_signal()
    }

    fn reserved_input_descriptor(
        &self,
        fd: i32,
    ) -> Result<crate::reserved_input::PinnedInputDescriptor, crate::reserved_input::InputUnavailable>
    {
        self.inner.reserved_input_descriptor(fd)
    }

    async fn inject_observed<S: SyscallInfo>(
        &mut self,
        syscall: S,
        receipt: crate::reserved_input::PhysicalInjectionReceipt,
    ) -> Result<Result<i64, Errno>, crate::reserved_input::InputInjectionError> {
        match self.operation.clone() {
            Some(operation) => {
                self.inner
                    .inject_observed_with_native_operation(syscall, receipt, operation)
                    .await
            }
            None => self.inner.inject_observed(syscall, receipt).await,
        }
    }

    async fn inject_staged_input<S: SyscallInfo>(
        &mut self,
        syscall: S,
        scope: &crate::reserved_input::InputOperationScope,
        image: crate::reserved_input::ReservedInputImage,
        receipt: crate::reserved_input::PhysicalInjectionReceipt,
    ) -> Result<Result<i64, Errno>, crate::reserved_input::InputInjectionError> {
        match self.operation.clone() {
            Some(operation) => {
                self.inner
                    .inject_staged_with_native_operation(syscall, scope, image, receipt, operation)
                    .await
            }
            None => {
                self.inner
                    .inject_staged_input(syscall, scope, image, receipt)
                    .await
            }
        }
    }

    async fn inject_with_purpose<S: SyscallInfo>(
        &mut self,
        syscall: S,
        purpose: InjectionPurpose,
    ) -> Result<i64, Error> {
        if self.operation.is_none() {
            return self.inner.inject_with_purpose(syscall, purpose).await;
        }
        match purpose {
            InjectionPurpose::Application | InjectionPurpose::Pselect6WrapperValidation => {
                self.inject(syscall).await.map_err(Error::from)
            }
        }
    }

    async fn inject_restartable<S: SyscallInfo>(&mut self, syscall: S) -> Result<i64, Errno> {
        match self.operation.clone() {
            Some(operation) => {
                self.inner
                    .inject_restartable_with_native_operation(syscall, operation)
                    .await
            }
            None => self.inner.inject_restartable(syscall).await,
        }
    }

    async fn tail_inject<S: SyscallInfo>(&mut self, syscall: S) -> Never {
        match self.operation.clone() {
            Some(operation) => {
                self.inner
                    .tail_inject_with_native_operation(syscall, operation)
                    .await
            }
            None => self.inner.tail_inject(syscall).await,
        }
    }

    async fn cancel_current_thread(&mut self) -> Never {
        self.inner.cancel_current_thread().await
    }

    async fn retire_current_thread(&mut self) -> Never {
        self.inner.retire_current_thread().await
    }

    async fn defer_signal_delivery(&mut self, event: SignalEvent) -> Result<(), Error> {
        self.inner.defer_signal_delivery(event).await
    }

    async fn queue_child_exit_signal(
        &mut self,
        event: SignalEvent,
    ) -> crate::ChildExitSignalOutcome {
        self.inner.queue_child_exit_signal(event).await
    }

    async fn queue_process_alarm_signal(
        &mut self,
        event: SignalEvent,
    ) -> crate::ProcessAlarmSignalOutcome {
        self.inner.queue_process_alarm_signal(event).await
    }

    fn signal_info(&self) -> Option<[u8; crate::SIGNAL_INFO_SIZE]> {
        self.inner.signal_info()
    }
    fn set_signal_info(&mut self, info: [u8; crate::SIGNAL_INFO_SIZE]) -> Result<(), Errno> {
        self.inner.set_signal_info(info)
    }
    async fn deliver_signal(
        &mut self,
        delivery: crate::SignalDelivery,
    ) -> crate::SignalDeliveryOutcome {
        self.inner.deliver_signal(delivery).await
    }
    fn signal_report_path(&self) -> Option<crate::SignalReportPath> {
        self.inner.signal_report_path()
    }
    fn signal_task_identity(&self) -> Option<crate::SignalTaskIdentity> {
        self.inner.signal_task_identity()
    }
    fn signal_control_mode(&self) -> crate::BackendSignalControlMode {
        self.inner.signal_control_mode()
    }
    fn parked_signal_site(&self) -> Option<crate::CallbackSignalSite> {
        self.inner.parked_signal_site()
    }
    fn polled_read_signal_site(
        &self,
        call: crate::syscalls::Read,
    ) -> Option<crate::CallbackSignalSite> {
        self.inner.polled_read_signal_site(call)
    }
    fn captured_write_signal_site(
        &self,
        call: crate::syscalls::Write,
    ) -> Option<crate::CallbackSignalSite> {
        self.inner.captured_write_signal_site(call)
    }
    fn parent_death_syscall_preflight(
        &self,
        call: crate::syscalls::Syscall,
    ) -> Result<crate::ParentDeathSyscallAdmission, crate::Error> {
        self.inner.parent_death_syscall_preflight(call)
    }
    fn signal_observation_lease(&self) -> Option<crate::ParkedObservationLease> {
        self.inner.signal_observation_lease()
    }
    async fn observe_parked_signal(
        &mut self,
        site: crate::CallbackSignalSite,
        lease: crate::ParkedObservationLease,
    ) -> Result<crate::ParkedSignalObservation, crate::SignalObservationFailure> {
        self.inner.observe_parked_signal(site, lease).await
    }
    async fn terminate_from_parked_signal(
        &mut self,
        selection: crate::PreparedSignalToken,
    ) -> Result<Never, crate::SignalObservationFailure> {
        self.inner.terminate_from_parked_signal(selection).await
    }
    fn parked_signal_failure_context(&self) -> Option<crate::ParkedSignalFailureContext> {
        self.inner.parked_signal_failure_context()
    }
    async fn cancel_parked_signal(
        &mut self,
        context: crate::ParkedSignalFailureContext,
    ) -> Result<Never, crate::SignalObservationFailure> {
        self.inner.cancel_parked_signal(context).await
    }

    async fn set_blocked_signals(&mut self, mask: u64) -> Result<u64, MaskChangeRefused> {
        self.inner.set_blocked_signals(mask).await
    }

    fn resume_signal_mask(&self) -> Option<u64> {
        self.inner.resume_signal_mask()
    }

    fn set_timer(&mut self, sched: TimerSchedule) -> Result<(), Error> {
        self.inner.set_timer(sched)
    }

    fn set_timer_precise(&mut self, sched: TimerSchedule) -> Result<(), Error> {
        self.inner.set_timer_precise(sched)
    }

    fn read_clock(&mut self) -> Result<u64, Error> {
        self.inner.read_clock()
    }

    fn backtrace(&mut self) -> Option<Backtrace> {
        self.inner.backtrace()
    }

    fn set_watchpoints(&mut self, specs: &[crate::WatchSpec]) -> Result<(), crate::WatchError> {
        self.inner.set_watchpoints(specs)
    }

    fn watch_hits_keep_timer_events(&self) -> bool {
        self.inner.watch_hits_keep_timer_events()
    }

    fn has_cpuid_interception(&self) -> bool {
        self.inner.has_cpuid_interception()
    }

    fn detlog_memory_regions(&self) -> Option<Vec<DetlogMemoryRegion>> {
        self.inner.detlog_memory_regions()
    }

    fn take_unsupported_refusal(&mut self) -> Option<crate::UnsupportedRefusal> {
        self.inner.take_unsupported_refusal()
    }

    fn injected_syscalls(&self) -> Option<u64> {
        self.inner.injected_syscalls()
    }

    fn pidfd_self_spelling(&self) -> crate::PidfdSelfSpelling {
        self.inner.pidfd_self_spelling()
    }

    fn storable_memory_ranges(&self) -> Result<Vec<(u64, u64)>, crate::Error> {
        self.inner.storable_memory_ranges()
    }

    fn user_address_limit(&self) -> Result<crate::UserAddressLimit, crate::Error> {
        self.inner.user_address_limit()
    }

    fn descriptor_status(&self, fd: i32) -> Result<crate::DescriptorStatus, crate::FactError> {
        self.inner.descriptor_status(fd)
    }

    fn signal_sets(&self, tid: Pid) -> Result<crate::SignalSets, crate::FactError> {
        self.inner.signal_sets(tid)
    }

    fn task_umask(&self, tid: Pid) -> Result<u16, crate::FactError> {
        self.inner.task_umask(tid)
    }

    fn link_path(
        &self,
        tid: Pid,
        link: crate::PathLink,
    ) -> Result<crate::LinkPath, crate::FactError> {
        self.inner.link_path(tid, link)
    }

    fn descriptor_provider(&self) -> Option<std::sync::Arc<dyn crate::DescriptorProvider>> {
        self.inner.descriptor_provider()
    }

    fn memory_map(&self, tid: Pid) -> Result<crate::MemoryMap, crate::FactError> {
        self.inner.memory_map(tid)
    }

    fn memory_map_overlaps(
        &self,
        tid: Pid,
        start: u64,
        end: u64,
    ) -> Result<bool, crate::FactError> {
        self.inner.memory_map_overlaps(tid, start, end)
    }
}
