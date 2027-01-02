/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Optional LinuxEmu extension seams.
//!
//! The core executor owns syscall routing, task lifecycle, and the
//! synthetic `/proc` carriers. An extension registers syscall
//! handlers and synthetic `/proc/self` claims, and precedence
//! decides whether either runs: dispatch consults a handler only
//! where no core route answered the number, so a handler for a
//! number the core answers registers fine and simply never runs,
//! and a proc claim serves only a path the core serves no content
//! for. It receives the narrow [`ExtensionCtx`]
//! facade and its own per-task slot; it never names
//! [`LoadedStaticElf`], a scheduler, a
//! clock, or host state.
//!
//! A tool-hosted composition may install the empty table, so every
//! seam below is an absent-extension no-op there: dispatch reaches
//! the same ENOSYS default and synthetic `/proc` content is
//! byte-identical. [`CompositionMode`] says which composition a
//! table belongs to, because the two kinds admit different syscall
//! handlers and name an unanswered call differently. There is
//! deliberately no signal adjuster registry in this slice; that
//! seam is deferred with the rseq design that first needs it.

use std::any::Any;
use std::collections::BTreeMap;
use std::fmt::Debug;
use std::sync::Arc;
use std::sync::Mutex;

pub use reverie::Errno;
pub use reverie::UnsupportedOperation;
pub use reverie::UnsupportedRefusal;

#[cfg(test)]
use crate::GuestMemory;
use crate::credentials::LauncherIdentity;
use crate::elf::LoadedStaticElf;
use crate::elf::TASK_COMM_LEN;
use crate::provider_memory::GuestMemoryAccess;

/// Which kind of run an [`ExtensionTable`] composes.
///
/// The mode is a property of the table, chosen when its builder is
/// made, because it decides two things no single registration can:
/// whether an extension may answer a call whose answer a tool
/// decides on every backend, and what an unanswered call's typed
/// refusal is called. A standalone run has no tool to blame, so it
/// records an unimplemented call under that name; a tool-hosted run
/// keeps the tool-decided refusal and records nothing for a call
/// the core simply has no arm for.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CompositionMode {
    /// A tool runs the guest and decides the calls in the core's
    /// tool-decided set, so no extension may register one. This is
    /// the default, and the mode of [`ExtensionTable::empty`].
    #[default]
    ToolHosted,
    /// No tool decides anything, so an extension may register the
    /// tool-decided calls, and a known Linux call nobody answered
    /// records [`UnsupportedOperation::UnimplementedSyscall`]
    /// unless a more specific refusal names it. `seccomp` is
    /// refused in this mode too.
    Standalone,
}

/// One refusal a standalone run recorded, and how often. The number
/// rides along because a refusal alone can't name the call: every
/// unimplemented call carries the same one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecordedRefusal {
    /// The syscall number the guest made.
    pub syscall: u64,
    /// What the backend refused, and what the guest got instead.
    pub refusal: UnsupportedRefusal,
    /// How many times this run refused it, across every process.
    pub count: u64,
}

/// Every refusal one standalone run recorded, folded by call. Fork,
/// thread clone and exec share the one log, since a shell's children
/// are where most refusals happen; a tool-hosted run records nothing,
/// because its tool takes each refusal as it happens. Folding isn't
/// tidiness: a guest can loop on a refused call, so the log holds one
/// row per call rather than one per attempt.
#[derive(Debug, Default)]
pub struct RefusalLog {
    rows: Mutex<Vec<RecordedRefusal>>,
}

impl RefusalLog {
    pub(crate) fn record(&self, syscall: u64, refusal: UnsupportedRefusal) {
        let mut rows = self.rows.lock().unwrap_or_else(|p| p.into_inner());
        match rows
            .iter_mut()
            .find(|row| row.syscall == syscall && row.refusal == refusal)
        {
            Some(row) => row.count += 1,
            None => rows.push(RecordedRefusal {
                syscall,
                refusal,
                count: 1,
            }),
        }
    }

    /// The rows so far, in the order this run first refused each call.
    pub fn snapshot(&self) -> Vec<RecordedRefusal> {
        self.rows.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

/// The slot an extension's per-task state occupies in registration
/// order. Only the builder mints one.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ExtensionSlotId(usize);

impl ExtensionSlotId {
    pub(crate) const fn get(self) -> usize {
        self.0
    }
}

/// How the task an extension slot is cloned for was created. The kind
/// is flag-shaped from the first API because state such as rseq
/// follows `CLONE_VM`: a thread clone inherits it and a vfork child
/// resets it, which a fork/thread boolean pair cannot express.
///
/// `kind()` names the three creation shapes LinuxEmu admits.
/// [`ExtensionClone::flags`] is authoritative for combinations
/// outside them -- a VM-only process clone, which the staged paths
/// refuse -- should a direct API caller ever supply one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExtensionCloneKind {
    /// `fork`, or a process `clone`/`clone3` without `CLONE_VFORK`.
    ProcessFork,
    /// A `CLONE_THREAD` clone (`CLONE_VM` without `CLONE_VFORK`).
    Thread,
    /// `vfork`, or a process clone with `CLONE_VM | CLONE_VFORK`.
    Vfork,
}

/// The validated clone that created a task, as an extension's
/// [`ExtensionState::on_clone`] sees it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExtensionClone {
    kind: ExtensionCloneKind,
    flags: u64,
}

impl ExtensionClone {
    pub(crate) const fn process_fork(flags: u64) -> Self {
        Self {
            kind: ExtensionCloneKind::ProcessFork,
            flags,
        }
    }

    pub(crate) const fn thread(flags: u64) -> Self {
        Self {
            kind: ExtensionCloneKind::Thread,
            flags,
        }
    }

    pub(crate) const fn vfork(flags: u64) -> Self {
        Self {
            kind: ExtensionCloneKind::Vfork,
            flags,
        }
    }

    /// The clone for a process creation with validated `flags`:
    /// `CLONE_VFORK` decides the kind, so a VM-only process clone is
    /// a `ProcessFork` whose `flags()` still carries the VM bit.
    pub(crate) fn for_process(flags: u64) -> Self {
        if flags & libc::CLONE_VFORK as u64 != 0 {
            Self::vfork(flags)
        } else {
            Self::process_fork(flags)
        }
    }

    /// Which kind of clone created the child task.
    pub const fn kind(self) -> ExtensionCloneKind {
        self.kind
    }

    /// The clone flags LinuxEmu validated for this creation. A plain
    /// `fork` carries 0 and `vfork` carries `CLONE_VM | CLONE_VFORK`.
    pub const fn flags(self) -> u64 {
        self.flags
    }
}

/// Per-task state owned by one extension.
///
/// A slot is per-task by construction: the table gives a handler only
/// its own task's slot, and there is no API by which one task can read
/// another task's slot. Exec drops every slot and recreates it from
/// the factory, so there is no exec hook to keep stale state alive;
/// a failed exec never reaches the state replacement, so the slots
/// it would have dropped are the identical objects.
///
/// `Sync` is required because an executor is shared by reference
/// across the backend's futures; it does not widen access, since a
/// slot is still only handed mutably to its own task's handler.
///
/// Task-owned state obligation: factories and `on_clone` must
/// return state owned by that one task, with no mutable interior
/// shared across slots -- no shared `Arc<Mutex<...>>`, statics, or
/// parent/child aliases of mutable buffers. Thread clones run in
/// parallel, so shared mutable interior would let tasks observe
/// each other at host-chosen times and break determinism, and the
/// core would faithfully transport it. The type system cannot
/// prove this for an arbitrary factory, so compositions are
/// reviewed against this obligation (Slice 4's rseq state is the
/// first real consumer).
pub trait ExtensionState: Any + Debug + Send + Sync {
    /// The child's slot for `clone`, derived from this (the parent's)
    /// slot. Infallible, as the factories are: task creation has no
    /// extension failure channel in this slice.
    fn on_clone(&self, clone: ExtensionClone) -> Box<dyn ExtensionState>;

    /// This state as [`Any`], for the owning extension's downcasts.
    fn as_any(&self) -> &dyn Any;

    /// This state as [`Any`], mutably.
    fn as_any_mut(&mut self) -> &mut dyn Any;
}

/// Creates one task's slot at load and after a successful exec.
pub type ExtensionStateFactory = fn() -> Box<dyn ExtensionState>;

/// What an extension syscall handler did with a call.
///
/// A bare result cannot say whether an `ENOSYS` was the extension's
/// Linux answer or its refusal to implement the call, so the two
/// are different variants and the dispatch needs to invent neither.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExtensionOutcome {
    /// The extension answered the call with this raw Linux result:
    /// a value, or a negative errno Linux itself would report. The
    /// call carries no typed refusal, whatever the result is.
    Handled(i64),
    /// The extension refused the call, or a sub-operation of it,
    /// for want of support. The guest sees the refusal's own errno,
    /// and the refusal itself is what the syscall boundary records.
    Refused(UnsupportedRefusal),
}

impl ExtensionOutcome {
    /// The raw result the guest sees.
    pub(crate) fn result(self) -> i64 {
        match self {
            Self::Handled(result) => result,
            Self::Refused(refusal) => -(refusal.errno.into_raw() as i64),
        }
    }
}

/// What the core dispatch's default arm found, recorded on the task
/// for the syscall boundary that assembles the typed refusal.
///
/// The default arm is the one authority that the core has no handler
/// for a number, since every core route returns before reaching it.
/// Recording its outcome there, rather than classifying an `ENOSYS`
/// afterwards, keeps a core arm's own `ENOSYS` (the explicit `rseq`
/// arm, say) and an extension's answered `ENOSYS` from ever looking
/// like an unanswered call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SyscallFallback {
    /// No core arm and no extension handler answered the number.
    Unanswered,
    /// The registered extension handler refused the call itself.
    Refused(UnsupportedRefusal),
}

/// Answers one syscall the core dispatch does not.
pub type ExtensionSyscallHandler = fn(&mut ExtensionCtx<'_>) -> ExtensionOutcome;

/// Renders one claimed synthetic `/proc/self` path from the core's
/// facts snapshot, or declines it with `None`.
pub type ExtensionProcRender = fn(&dyn ExtensionState, &ProcFacts) -> Option<Vec<u8>>;

/// Why an extension registration was refused. Precedence is fixed --
/// the tool where one runs, then the core arm or core proc claim,
/// then an extension -- so a number a tool decides on every backend
/// can never be an extension's in a tool-hosted table, and a call
/// the core refuses in every composition can never be one at all.
///
/// Registration does not refuse a number the core answers. Dispatch
/// owns no table of its arms for registration to consult, and a
/// hand-kept copy of that list would drift from the arms
/// themselves, so precedence stays the rule: such a handler simply
/// never runs, which the seam's tests pin.
#[derive(Debug, thiserror::Error)]
pub enum ExtensionRegistrationError {
    #[error("LinuxEmu extension slot {slot} was not registered with this builder")]
    UnknownSlot { slot: usize },
    #[error("duplicate LinuxEmu extension syscall handler for {number}")]
    DuplicateSyscall { number: u64 },
    #[error("LinuxEmu extension syscall {number} is decided by the Tool on every backend")]
    ToolDecidedSyscall { number: u64 },
    #[error("LinuxEmu refuses syscall {number} in every composition")]
    AlwaysRefusedSyscall { number: u64 },
    #[error("duplicate LinuxEmu extension proc claim for {path:?}")]
    DuplicateProcClaim { path: &'static [u8] },
    #[error("LinuxEmu extension proc claim {path:?} is not a /proc/self path")]
    InvalidProcPath { path: &'static [u8] },
    #[error("LinuxEmu machine describes {cpus} CPUs, outside 1 through 1024")]
    InvalidCpuCount { cpus: u32 },
}

#[derive(Debug)]
struct Extension {
    name: &'static str,
    factory: ExtensionStateFactory,
}

/// The immutable extension composition of one run, built once by
/// [`ExtensionTableBuilder`] and carried by every task's state.
#[derive(Debug, Default)]
pub struct ExtensionTable {
    mode: CompositionMode,
    identity: Option<Arc<LauncherIdentity>>,
    machine: crate::machine::FixedMachine,
    host_clock: bool,
    extensions: Vec<Extension>,
    syscalls: BTreeMap<u64, (ExtensionSlotId, ExtensionSyscallHandler)>,
    proc_claims: BTreeMap<&'static [u8], (ExtensionSlotId, ExtensionProcRender)>,
}

impl ExtensionTable {
    /// The table with no extensions, tool-hosted.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Which kind of run this table composes.
    pub const fn mode(&self) -> CompositionMode {
        self.mode
    }

    /// Who a standalone guest is, and `None` exactly when the table
    /// isn't standalone. The two can't disagree, because the builder
    /// makes one choice.
    pub fn identity(&self) -> Option<&LauncherIdentity> {
        self.identity.as_deref()
    }

    /// Whether this run has a clock of its own, which only its guests'
    /// calls and sleeps move. Otherwise guests read the host's clock: a
    /// tool-hosted run's, whose tool answers time itself, and those of a
    /// run built [with the host's clock](ExtensionTableBuilder::with_host_clock).
    pub fn has_logical_clock(&self) -> bool {
        self.identity.is_some() && !self.host_clock
    }

    /// The machine this guest is told it runs on.
    pub fn machine(&self) -> &crate::machine::FixedMachine {
        &self.machine
    }

    /// Whether no extension, syscall handler, or proc claim is
    /// registered.
    pub fn is_empty(&self) -> bool {
        self.extensions.is_empty() && self.syscalls.is_empty() && self.proc_claims.is_empty()
    }

    /// The registered extension names, in slot order.
    pub fn names(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.extensions.iter().map(|extension| extension.name)
    }

    pub(crate) fn new_slots(&self) -> Box<[Option<Box<dyn ExtensionState>>]> {
        self.extensions
            .iter()
            .map(|extension| Some((extension.factory)()))
            .collect()
    }

    pub(crate) fn clone_slots(
        &self,
        parent: &[Option<Box<dyn ExtensionState>>],
        clone: ExtensionClone,
    ) -> Box<[Option<Box<dyn ExtensionState>>]> {
        parent
            .iter()
            .map(|slot| slot.as_ref().map(|state| state.on_clone(clone)))
            .collect()
    }

    pub(crate) fn syscall(
        &self,
        number: u64,
    ) -> Option<(ExtensionSlotId, ExtensionSyscallHandler)> {
        self.syscalls.get(&number).copied()
    }

    pub(crate) fn proc_claim(&self, path: &[u8]) -> Option<(ExtensionSlotId, ExtensionProcRender)> {
        self.proc_claims.get(path).copied()
    }
}

/// Builds an [`ExtensionTable`], refusing registrations that would
/// break the fixed precedence or name the same surface twice.
#[derive(Debug, Default)]
pub struct ExtensionTableBuilder {
    mode: CompositionMode,
    identity: Option<Arc<LauncherIdentity>>,
    machine: crate::machine::FixedMachine,
    host_clock: bool,
    extensions: Vec<Extension>,
    syscalls: BTreeMap<u64, (ExtensionSlotId, ExtensionSyscallHandler)>,
    proc_claims: BTreeMap<&'static [u8], (ExtensionSlotId, ExtensionProcRender)>,
}

impl ExtensionTableBuilder {
    /// A builder for a run a tool hosts. The same table
    /// [`Default`] makes, spelled where a composition wants to say
    /// so.
    pub fn tool_hosted() -> Self {
        Self::default()
    }

    /// A builder for a run with no tool, where an extension may
    /// answer the calls a tool would otherwise decide. The identity
    /// isn't optional, because a standalone guest that doesn't know
    /// who it is would answer its stack one way and its calls another.
    pub fn standalone(identity: Arc<LauncherIdentity>) -> Self {
        Self {
            mode: CompositionMode::Standalone,
            identity: Some(identity),
            ..Self::default()
        }
    }

    /// Which kind of run the table under construction composes.
    pub const fn mode(&self) -> CompositionMode {
        self.mode
    }

    /// Let the guests of a standalone run read the host's clock and really
    /// sleep, instead of keeping a clock that starts at a fixed date. The
    /// files a guest writes carry the host's dates either way, and a build
    /// compares the two: `make` takes a file dated after the present for a
    /// broken clock. What a call charges to a task's CPU time stays as it is.
    pub fn with_host_clock(mut self) -> Self {
        self.host_clock = true;
        self
    }

    /// Describe the machine this run's guest reads. Without it the
    /// table carries [`FixedMachine::standalone`], so a caller that
    /// configures nothing still gets a fixed count rather than the
    /// launcher's. Every extension reads this one description.
    ///
    /// [`FixedMachine::standalone`]: crate::machine::FixedMachine::standalone
    pub fn with_machine(
        mut self,
        machine: crate::machine::FixedMachine,
    ) -> Result<Self, ExtensionRegistrationError> {
        // Zero CPUs is no machine, and past glibc's CPU_SETSIZE a
        // guest can't name them in a mask anyway, while every
        // per-CPU table still pays for them. This is the one place
        // the caller can be told, so neither end is hidden later.
        if !(1..=1024).contains(&machine.cpus) {
            return Err(ExtensionRegistrationError::InvalidCpuCount { cpus: machine.cpus });
        }
        self.machine = machine;
        Ok(self)
    }

    /// Registers one extension and returns the slot its per-task
    /// state will occupy.
    pub fn register_extension(
        &mut self,
        name: &'static str,
        factory: ExtensionStateFactory,
    ) -> ExtensionSlotId {
        let slot = ExtensionSlotId(self.extensions.len());
        self.extensions.push(Extension { name, factory });
        slot
    }

    fn check_slot(&self, slot: ExtensionSlotId) -> Result<(), ExtensionRegistrationError> {
        if slot.get() < self.extensions.len() {
            Ok(())
        } else {
            Err(ExtensionRegistrationError::UnknownSlot { slot: slot.get() })
        }
    }

    /// Registers `handler` for syscall `number`, answered only when
    /// the core dispatch has no arm for it.
    pub fn register_syscall(
        &mut self,
        slot: ExtensionSlotId,
        number: u64,
        handler: ExtensionSyscallHandler,
    ) -> Result<(), ExtensionRegistrationError> {
        self.check_slot(slot)?;
        if crate::executor::is_always_refused_syscall(number) {
            return Err(ExtensionRegistrationError::AlwaysRefusedSyscall { number });
        }
        if self.mode == CompositionMode::ToolHosted
            && crate::executor::is_tool_decided_syscall(number)
        {
            return Err(ExtensionRegistrationError::ToolDecidedSyscall { number });
        }
        if self.syscalls.contains_key(&number) {
            return Err(ExtensionRegistrationError::DuplicateSyscall { number });
        }
        self.syscalls.insert(number, (slot, handler));
        Ok(())
    }

    /// Registers `render` for the normalized synthetic proc `path`,
    /// served only when the core serves no content for it.
    pub fn register_proc_claim(
        &mut self,
        slot: ExtensionSlotId,
        path: &'static [u8],
        render: ExtensionProcRender,
    ) -> Result<(), ExtensionRegistrationError> {
        self.check_slot(slot)?;
        if !path.starts_with(b"/proc/self/") || path.contains(&0) {
            return Err(ExtensionRegistrationError::InvalidProcPath { path });
        }
        if self.proc_claims.contains_key(path) {
            return Err(ExtensionRegistrationError::DuplicateProcClaim { path });
        }
        self.proc_claims.insert(path, (slot, render));
        Ok(())
    }

    /// The immutable table these registrations compose.
    pub fn build(self) -> ExtensionTable {
        ExtensionTable {
            mode: self.mode,
            identity: self.identity,
            machine: self.machine,
            host_clock: self.host_clock,
            extensions: self.extensions,
            syscalls: self.syscalls,
            proc_claims: self.proc_claims,
        }
    }
}

/// The narrow facade an extension syscall handler runs against: the
/// request, this task's identity, checked guest-memory copies (the
/// same `copy_from_user`/`copy_to_user` rules the core arms use),
/// and its own slot. Nothing else: no raw task state, no host file
/// system or syscalls, no time, no randomness, and no scheduler.
pub struct ExtensionCtx<'a> {
    number: u64,
    args: [u64; 6],
    pid: i32,
    tid: i32,
    pgid: i32,
    table: Arc<ExtensionTable>,
    effective_capabilities: u64,
    lifecycle: Arc<std::sync::Mutex<crate::elf::TaskLifecycleTable>>,
    limits: Arc<std::sync::Mutex<crate::credentials::ResourceLimits>>,
    clock_nanos: u64,
    peak_rss: u64,
    read_exact: &'a dyn Fn(u64, &mut [u8]) -> crate::Result<()>,
    copy_from: &'a dyn Fn(u64, &mut [u8]) -> crate::Result<usize>,
    write_exact: &'a dyn Fn(u64, &[u8]) -> crate::Result<()>,
    copy_to: &'a dyn Fn(u64, &[u8]) -> crate::Result<()>,
    copy_to_prefix: &'a dyn Fn(u64, &[u8]) -> crate::Result<usize>,
    put_i32: &'a dyn Fn(u64, i32) -> crate::Result<()>,
    put_u64: &'a dyn Fn(u64, u64) -> crate::Result<()>,
    state: &'a mut dyn ExtensionState,
}

pub(crate) struct ExtensionCopies<'a> {
    pub read_exact: &'a dyn Fn(u64, &mut [u8]) -> crate::Result<()>,
    pub copy_from: &'a dyn Fn(u64, &mut [u8]) -> crate::Result<usize>,
    pub write_exact: &'a dyn Fn(u64, &[u8]) -> crate::Result<()>,
    pub copy_to: &'a dyn Fn(u64, &[u8]) -> crate::Result<()>,
    pub copy_to_prefix: &'a dyn Fn(u64, &[u8]) -> crate::Result<usize>,
    pub put_i32: &'a dyn Fn(u64, i32) -> crate::Result<()>,
    pub put_u64: &'a dyn Fn(u64, u64) -> crate::Result<()>,
}
impl<'a> ExtensionCtx<'a> {
    pub(crate) fn new<S: reverie::provider::AddressSpaceOwner>(
        copies: ExtensionCopies<'a>,
        state: &'a mut LoadedStaticElf<S>,
        slot: ExtensionSlotId,
        number: u64,
        args: [u64; 6],
    ) -> Option<Self> {
        let ExtensionCopies {
            read_exact,
            copy_from,
            write_exact,
            copy_to,
            copy_to_prefix,
            put_i32,
            put_u64,
        } = copies;
        let pid = state.pid;
        let tid = state.tid;
        let pgid = state.pgid;
        let table = state.extension_table.clone();
        let effective_capabilities = state.credentials.capability_effective;
        let limits = state.resource_limits.clone();
        let lifecycle = state.task_lifecycle.clone();
        let peak_rss = state.peak_rss.load(std::sync::atomic::Ordering::SeqCst);
        let clock_nanos = crate::executor::monotonic_nanos(state);
        let slot = state.extensions.get_mut(slot.get())?.as_deref_mut()?;
        Some(Self {
            number,
            args,
            pid,
            tid,
            pgid,
            table,
            effective_capabilities,
            lifecycle,
            limits,
            clock_nanos,
            peak_rss,
            read_exact,
            copy_from,
            write_exact,
            copy_to,
            copy_to_prefix,
            put_i32,
            put_u64,
            state: slot,
        })
    }

    /// The syscall number being answered.
    pub const fn number(&self) -> u64 {
        self.number
    }

    /// The syscall's six argument words.
    pub const fn args(&self) -> [u64; 6] {
        self.args
    }

    /// The calling task's thread-group id (`getpid`).
    pub const fn pid(&self) -> i32 {
        self.pid
    }

    /// The calling task's thread-group id; an alias of [`Self::pid`]
    /// under the name proc facts use.
    pub const fn tgid(&self) -> i32 {
        self.pid
    }

    /// The calling thread's id (`gettid`).
    pub const fn tid(&self) -> i32 {
        self.tid
    }

    /// The calling task's process-group id (`getpgrp`), as the core
    /// keeps it: the same group a group signal finds, inherited
    /// across fork and preserved across exec. Read-only, because
    /// process groups are core state and no extension changes them.
    pub const fn pgid(&self) -> i32 {
        self.pgid
    }

    /// The thread group a live task belongs to, or `None` where the
    /// run has no such task. Linux looks most IDs up as tasks, so a
    /// sibling thread's ID names its process.
    pub fn task_tgid(&self, tid: i32) -> Option<i32> {
        self.lifecycle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(tid)
            .map(|task| task.tgid)
    }

    /// Who a standalone guest is, and `None` where a tool hosts the
    /// run. Handlers for the identity calls only register in a
    /// standalone table, so they always find one.
    pub fn identity(&self) -> Option<&LauncherIdentity> {
        self.table.identity()
    }

    /// The calling task's effective capability set. That's the set
    /// Linux checks, not the launcher's, and capabilities are per
    /// task, so a sibling's `capset` doesn't move it.
    pub const fn effective_capabilities(&self) -> u64 {
        self.effective_capabilities
    }

    /// This process's resource limits, which the core enforces from
    /// inside descriptor allocation and core dumps. A handler changes
    /// them here rather than keeping a second copy.
    pub fn resource_limits(&self) -> &Arc<std::sync::Mutex<crate::credentials::ResourceLimits>> {
        &self.limits
    }

    /// The machine this guest is told it runs on, which procfs and
    /// affinity both read.
    pub fn machine(&self) -> &crate::machine::FixedMachine {
        self.table.machine()
    }

    /// Whether `tid` names a live task of this run, reading the live
    /// lifecycle table. That's what separates a
    /// sibling from a number nobody holds.
    pub fn knows_task(&self, tid: i32) -> bool {
        self.lifecycle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(tid)
            .is_some()
    }
    /// This thread's, its process's and its reaped children's CPU
    /// totals, in nanoseconds.
    pub fn cpu_totals(&self) -> ((u64, u64), (u64, u64), (u64, u64)) {
        // On demand: three calls read this, and the rest shouldn't
        // lock the run's table or scan its tasks.
        self.lifecycle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .cpu_totals(self.tid)
    }

    /// The guest's monotonic clock, in nanoseconds.
    pub const fn clock_nanos(&self) -> u64 {
        self.clock_nanos
    }
    /// The run's process count.
    pub fn processes(&self) -> usize {
        self.lifecycle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .process_count()
    }
    pub const fn peak_rss(&self) -> u64 {
        self.peak_rss
    }

    /// This task's own extension slot.
    pub fn state(&self) -> &dyn ExtensionState {
        self.state
    }

    /// This task's own extension slot, mutably.
    pub fn state_mut(&mut self) -> &mut dyn ExtensionState {
        self.state
    }

    /// This task's slot as the owning extension's concrete state.
    pub fn state_as<T: ExtensionState>(&self) -> Option<&T> {
        self.state.as_any().downcast_ref()
    }

    /// This task's slot as the owning extension's concrete state,
    /// mutably.
    pub fn state_as_mut<T: ExtensionState>(&mut self) -> Option<&mut T> {
        self.state.as_any_mut().downcast_mut()
    }

    /// `copy_from_user`, all or nothing.
    pub fn read_exact(&self, address: u64, destination: &mut [u8]) -> crate::Result<()> {
        (self.read_exact)(address, destination)
    }

    /// `copy_from_user` of the longest readable prefix.
    pub fn copy_from_user_prefix(
        &self,
        address: u64,
        destination: &mut [u8],
    ) -> crate::Result<usize> {
        (self.copy_from)(address, destination)
    }

    /// Stores all of `source` if every byte is mapped user memory.
    pub fn write_exact(&self, address: u64, source: &[u8]) -> crate::Result<()> {
        (self.write_exact)(address, source)
    }

    /// Linux `copy_to_user`: the writable prefix stays stored even
    /// when the whole copy faults.
    pub fn copy_to_user(&self, address: u64, source: &[u8]) -> crate::Result<()> {
        (self.copy_to)(address, source)
    }

    /// [`Self::copy_to_user`], returning the stored prefix length.
    pub fn copy_to_user_prefix(&self, address: u64, source: &[u8]) -> crate::Result<usize> {
        (self.copy_to_prefix)(address, source)
    }

    /// Linux `put_user` of a 32-bit value.
    pub fn put_user_i32(&self, address: u64, value: i32) -> crate::Result<()> {
        (self.put_i32)(address, value)
    }

    /// Linux `put_user` of a 64-bit value.
    pub fn put_user_u64(&self, address: u64, value: u64) -> crate::Result<()> {
        (self.put_u64)(address, value)
    }
}

/// One memory mapping in a [`ProcFacts`] snapshot, as
/// `/proc/<pid>/maps` reports it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcMapEntry {
    pub start: u64,
    pub end: u64,
    pub perms: String,
    pub offset: u64,
    pub dev_major: u32,
    pub dev_minor: u32,
    pub inode: u64,
    pub name: Option<String>,
}

/// The core-owned facts an extension proc claim renders from. The
/// core builds the snapshot and owns the seq/carrier machinery; the
/// claim returns content bytes or declines.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcFacts {
    pub pid: i32,
    pub ppid: i32,
    pub tgid: i32,
    /// The calling thread's `comm`, without its terminating NUL.
    pub comm: Vec<u8>,
    /// The thread-group leader's `comm`, without its terminating NUL.
    pub leader_name: Vec<u8>,
    pub umask: libc::mode_t,
    pub maps: Vec<ProcMapEntry>,
}

fn comm_bytes(name: &[u8; TASK_COMM_LEN]) -> Vec<u8> {
    let length = name
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(TASK_COMM_LEN);
    name[..length].to_vec()
}

impl ProcFacts {
    pub(crate) fn of_state<S: reverie::provider::AddressSpaceOwner>(
        state: &LoadedStaticElf<S>,
    ) -> Self {
        let leader_name = {
            let name = state
                .thread_group_leader_name
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            comm_bytes(&name)
        };
        Self {
            pid: state.pid,
            ppid: state.guest_parent_pid(),
            tgid: state.pid,
            comm: comm_bytes(&state.thread_name),
            leader_name,
            umask: state.fs_context.umask(),
            maps: vec![ProcMapEntry {
                start: state.stack_window.start,
                end: state.stack_window.end,
                perms: "rw-p".to_owned(),
                offset: 0,
                dev_major: 0,
                dev_minor: 0,
                inode: 0,
                name: Some("[stack]".to_owned()),
            }],
        }
    }
}

impl<S: reverie::provider::AddressSpaceOwner> LoadedStaticElf<S> {
    /// Installs `table` as this task's extension composition and
    /// creates its slots from the factories. Composition installs a
    /// table on the loaded state before handing it to a backend, or
    /// through a backend setter on its loaded image where the backend
    /// owns the loading.
    pub fn install_extension_table(&mut self, table: Arc<ExtensionTable>) -> crate::Result<()> {
        if table.mode() == CompositionMode::Standalone {
            return Err(crate::Error::StandaloneTableAfterLoad);
        }
        let slots = table.new_slots();
        self.extension_table = table;
        self.extensions = slots;
        Ok(())
    }

    /// This task's extension composition.
    pub fn extension_table(&self) -> &Arc<ExtensionTable> {
        &self.extension_table
    }

    /// Sets a table and its slots without a load, for tests that need
    /// chosen process IDs a real load can't give them.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn set_table_for_test(&mut self, table: Arc<ExtensionTable>) {
        if table.identity().is_some() {
            self.resource_limits = Arc::new(std::sync::Mutex::new(
                crate::credentials::ResourceLimits::from_launcher(true),
            ));
        }
        self.extensions = table.new_slots();
        self.extension_table = table;
    }

    pub(crate) fn clone_extension_slots(
        &self,
        clone: ExtensionClone,
    ) -> Box<[Option<Box<dyn ExtensionState>>]> {
        self.extension_table.clone_slots(&self.extensions, clone)
    }

    /// The extension content for a normalized synthetic proc path
    /// the core does not serve, if a claim renders it.
    pub(crate) fn extension_proc_content(&self, normalized_path: &[u8]) -> Option<Vec<u8>> {
        let table = self.extension_table.clone();
        let (slot, render) = table.proc_claim(normalized_path)?;
        let state = self.extensions.get(slot.get())?.as_deref()?;
        render(state, &ProcFacts::of_state(self))
    }
}

/// Answers `number` from `state`'s extension table, or `None` when
/// no extension registered it. Called only from the core dispatch's
/// default arm, so a core arm always wins over an extension.
pub(crate) fn execute_extension_syscall<
    O: reverie::provider::AddressSpaceOwner<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &O,
    state: &mut LoadedStaticElf<S>,
    number: u64,
    args: &[u64; 6],
) -> Option<ExtensionOutcome> {
    if state.extension_table.is_empty() {
        return None;
    }
    let table = state.extension_table.clone();
    let (slot, handler) = table.syscall(number)?;
    let view = memory.view();
    let read_exact = |a, d: &mut [u8]| view.read_exact(a, d).map_err(Into::into);
    let copy_from = |a, d: &mut [u8]| view.copy_from_user_prefix(a, d).map_err(Into::into);
    let write_exact = |a, s: &[u8]| view.write_exact(a, s).map_err(Into::into);
    let copy_to = |a, s: &[u8]| view.copy_to_user(a, s).map_err(Into::into);
    let copy_to_prefix = |a, s: &[u8]| view.copy_to_user_prefix(a, s).map_err(Into::into);
    let put_i32 = |a, v| view.put_user_i32(a, v).map_err(Into::into);
    let put_u64 = |a, v| view.put_user_u64(a, v).map_err(Into::into);
    let mut ctx = ExtensionCtx::new(
        ExtensionCopies {
            read_exact: &read_exact,
            copy_from: &copy_from,
            write_exact: &write_exact,
            copy_to: &copy_to,
            copy_to_prefix: &copy_to_prefix,
            put_i32: &put_i32,
            put_u64: &put_u64,
        },
        state,
        slot,
        number,
        *args,
    )?;
    Some(handler(&mut ctx))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::SyscallRequest;
    use crate::executor::ElfExecutor;
    use crate::executor::native_loaded_state;

    const TEST_SYSCALL: u64 = 9999;

    #[derive(Debug)]
    struct TestState {
        value: i64,
        cloned_as: Option<(ExtensionCloneKind, u64)>,
    }

    impl ExtensionState for TestState {
        fn on_clone(&self, clone: ExtensionClone) -> Box<dyn ExtensionState> {
            Box::new(Self {
                value: self.value,
                cloned_as: Some((clone.kind(), clone.flags())),
            })
        }

        fn as_any(&self) -> &dyn Any {
            self
        }

        fn as_any_mut(&mut self) -> &mut dyn Any {
            self
        }
    }

    fn test_factory() -> Box<dyn ExtensionState> {
        Box::new(TestState {
            value: 7,
            cloned_as: None,
        })
    }

    fn test_handler(ctx: &mut ExtensionCtx<'_>) -> ExtensionOutcome {
        let add = ctx.args()[0] as i64;
        let state = ctx
            .state_as_mut::<TestState>()
            .expect("handler runs with its own slot");
        state.value += add;
        ExtensionOutcome::Handled(state.value)
    }

    const TEST_EXTENSION_REFUSAL: &str = "test extension does not implement this sub-operation";

    fn refusing_handler(_ctx: &mut ExtensionCtx<'_>) -> ExtensionOutcome {
        ExtensionOutcome::Refused(UnsupportedRefusal::new(
            UnsupportedOperation::UnimplementedSyscall,
            Errno::EOPNOTSUPP,
            TEST_EXTENSION_REFUSAL,
        ))
    }

    fn enosys_handler(_ctx: &mut ExtensionCtx<'_>) -> ExtensionOutcome {
        ExtensionOutcome::Handled(-i64::from(libc::ENOSYS))
    }

    fn sentinel_handler(_ctx: &mut ExtensionCtx<'_>) -> ExtensionOutcome {
        ExtensionOutcome::Handled(999)
    }

    fn pgid_handler(ctx: &mut ExtensionCtx<'_>) -> ExtensionOutcome {
        ExtensionOutcome::Handled(i64::from(ctx.pgid()))
    }

    /// One checked call on a fresh executor carrying `table`, with the
    /// typed refusal the call recorded, if any.
    fn call_with(table: Arc<ExtensionTable>, number: u64) -> (i64, Option<UnsupportedRefusal>) {
        let mut state = native_loaded_state(&std::env::temp_dir());
        state.set_table_for_test(table);
        let mut executor = ElfExecutor::new(state, false);
        let memory = GuestMemory::new(0, 4096).expect("test guest memory");
        let result = executor
            .execute_checked(&SyscallRequest::new(number, [0; 6]), &memory)
            .expect("checked dispatch answers");
        (result, executor.take_unsupported_refusal())
    }

    fn operation(refusal: Option<UnsupportedRefusal>) -> Option<UnsupportedOperation> {
        refusal.map(|refusal| refusal.operation)
    }

    fn test_render(state: &dyn ExtensionState, facts: &ProcFacts) -> Option<Vec<u8>> {
        let state = state.as_any().downcast_ref::<TestState>()?;
        Some(
            format!(
                "{}:{}:{}\n",
                facts.pid,
                String::from_utf8_lossy(&facts.comm),
                state.value
            )
            .into_bytes(),
        )
    }

    fn test_table() -> Arc<ExtensionTable> {
        let mut builder = ExtensionTableBuilder::default();
        let slot = builder.register_extension("test", test_factory);
        builder
            .register_syscall(slot, TEST_SYSCALL, test_handler)
            .expect("test syscall registers");
        builder
            .register_proc_claim(slot, b"/proc/self/test-extension", test_render)
            .expect("test proc claim registers");
        Arc::new(builder.build())
    }

    fn slot_value<S: reverie::provider::AddressSpaceOwner>(state: &LoadedStaticElf<S>) -> i64 {
        state.extensions[0]
            .as_deref()
            .expect("slot is populated")
            .as_any()
            .downcast_ref::<TestState>()
            .expect("slot holds the test state")
            .value
    }

    fn set_slot_value<S: reverie::provider::AddressSpaceOwner>(
        state: &mut LoadedStaticElf<S>,
        value: i64,
    ) {
        state.extensions[0]
            .as_deref_mut()
            .expect("slot is populated")
            .as_any_mut()
            .downcast_mut::<TestState>()
            .expect("slot holds the test state")
            .value = value;
    }

    #[test]
    fn registration_refusals_are_named() {
        let mut builder = ExtensionTableBuilder::default();
        let slot = builder.register_extension("test", test_factory);
        builder
            .register_syscall(slot, TEST_SYSCALL, test_handler)
            .expect("first registration succeeds");
        assert!(matches!(
            builder.register_syscall(slot, TEST_SYSCALL, test_handler),
            Err(ExtensionRegistrationError::DuplicateSyscall { number }) if number == TEST_SYSCALL
        ));
        assert!(matches!(
            builder.register_syscall(slot, libc::SYS_getuid as u64, test_handler),
            Err(ExtensionRegistrationError::ToolDecidedSyscall { .. })
        ));
        assert!(matches!(
            builder.register_syscall(ExtensionSlotId(99), TEST_SYSCALL + 1, test_handler),
            Err(ExtensionRegistrationError::UnknownSlot { slot: 99 })
        ));
        builder
            .register_proc_claim(slot, b"/proc/self/test-extension", test_render)
            .expect("first claim succeeds");
        assert!(matches!(
            builder.register_proc_claim(slot, b"/proc/self/test-extension", test_render),
            Err(ExtensionRegistrationError::DuplicateProcClaim { .. })
        ));
        assert!(matches!(
            builder.register_proc_claim(slot, b"/etc/passwd", test_render),
            Err(ExtensionRegistrationError::InvalidProcPath { .. })
        ));
    }

    #[test]
    fn empty_table_has_no_slots_or_answers() {
        let state = native_loaded_state(Path::new("/"));
        assert!(state.extension_table.is_empty(), "default table is empty");
        assert!(state.extensions.is_empty(), "empty table makes no slots");
        assert_eq!(
            state.extension_proc_content(b"/proc/self/test-extension"),
            None
        );
    }

    #[test]
    fn dispatch_and_proc_claim_use_the_owning_slot() {
        let mut state = native_loaded_state(Path::new("/"));
        state
            .install_extension_table(test_table())
            .expect("tool-hosted table installs");
        let memory = GuestMemory::new(0, 4096).expect("test guest memory");
        assert_eq!(
            execute_extension_syscall(&memory, &mut state, TEST_SYSCALL, &[5, 0, 0, 0, 0, 0]),
            Some(ExtensionOutcome::Handled(12)),
            "factory value 7 plus the first argument"
        );
        assert_eq!(
            execute_extension_syscall(&memory, &mut state, TEST_SYSCALL, &[5, 0, 0, 0, 0, 0]),
            Some(ExtensionOutcome::Handled(17)),
            "the slot persists across calls of one task"
        );
        assert_eq!(
            execute_extension_syscall(&memory, &mut state, TEST_SYSCALL + 1, &[0; 6]),
            None,
            "an unregistered number stays the core default's"
        );
        assert_eq!(
            state.extension_proc_content(b"/proc/self/test-extension"),
            Some(b"1:test:17\n".to_vec()),
            "the claim renders core facts with its own slot"
        );
        assert_eq!(state.extension_proc_content(b"/proc/self/other"), None);
    }

    #[test]
    fn clone_slots_carry_kind_and_flags_and_stay_per_task() {
        let table = test_table();
        let parent = table.new_slots();
        for clone in [
            ExtensionClone::process_fork(0),
            ExtensionClone::thread(libc::CLONE_VM as u64 | libc::CLONE_THREAD as u64),
            ExtensionClone::vfork(libc::CLONE_VM as u64 | libc::CLONE_VFORK as u64),
        ] {
            let mut child = table.clone_slots(&parent, clone);
            let child_state = child[0]
                .as_deref_mut()
                .expect("child slot is populated")
                .as_any_mut()
                .downcast_mut::<TestState>()
                .expect("child slot holds the test state");
            assert_eq!(child_state.cloned_as, Some((clone.kind(), clone.flags())));
            child_state.value = 99;
        }
        let parent_state = parent[0]
            .as_deref()
            .expect("parent slot is populated")
            .as_any()
            .downcast_ref::<TestState>()
            .expect("parent slot holds the test state");
        assert_eq!(
            parent_state.value, 7,
            "child slots never alias the parent's"
        );
    }

    #[test]
    fn factory_produces_independent_slots_per_task() {
        // The task-owned-state obligation, witnessed for a conforming
        // factory: two tasks' slots from one factory share nothing.
        let table = test_table();
        let mut first = table.new_slots();
        let second = table.new_slots();
        first[0]
            .as_deref_mut()
            .expect("first slot is populated")
            .as_any_mut()
            .downcast_mut::<TestState>()
            .expect("first slot holds the test state")
            .value = 99;
        let second_value = second[0]
            .as_deref()
            .expect("second slot is populated")
            .as_any()
            .downcast_ref::<TestState>()
            .expect("second slot holds the test state")
            .value;
        assert_eq!(second_value, 7, "one task's slot never aliases another's");
    }

    #[test]
    fn process_clone_kind_comes_from_the_vfork_flag() {
        let vm = libc::CLONE_VM as u64;
        let vfork = vm | libc::CLONE_VFORK as u64;
        assert_eq!(
            ExtensionClone::for_process(0).kind(),
            ExtensionCloneKind::ProcessFork
        );
        assert_eq!(
            ExtensionClone::for_process(vfork).kind(),
            ExtensionCloneKind::Vfork
        );
        // A VM-only process clone is not a vfork; the raw flags
        // remain authoritative for the combination.
        let vm_only = ExtensionClone::for_process(vm);
        assert_eq!(vm_only.kind(), ExtensionCloneKind::ProcessFork);
        assert_eq!(vm_only.flags(), vm);
    }

    #[test]
    fn fork_clones_slots_and_exec_recreates_them() {
        let mut parent = native_loaded_state(Path::new("/"));
        parent
            .install_extension_table(test_table())
            .expect("tool-hosted table installs");
        set_slot_value(&mut parent, 33);

        let mut child = parent
            .try_clone_for_fork(2)
            .expect("fork clone of the test state");
        assert_eq!(slot_value(&child), 33, "fork derives the child slot");
        set_slot_value(&mut child, 44);
        assert_eq!(slot_value(&parent), 33, "the forked slot is independent");

        // A failed exec never replaces the state, so the parent slot
        // above is still the identical object; a successful one drops
        // it and recreates from the factory under the carried table.
        let mut replacement = native_loaded_state(Path::new("/"));
        replacement.inherit_process_state(parent);
        assert_eq!(slot_value(&replacement), 7, "exec recreates slots");
        assert_eq!(
            replacement.extension_table.names().collect::<Vec<_>>(),
            ["test"],
            "exec carries the composition"
        );
    }

    #[test]
    fn composition_mode_partitions_tool_decided_from_always_refused() {
        // The default every existing caller takes stays tool-hosted,
        // and so does the empty table.
        assert_eq!(
            ExtensionTableBuilder::default().mode(),
            CompositionMode::ToolHosted
        );
        assert_eq!(ExtensionTable::empty().mode(), CompositionMode::ToolHosted);
        // The census itself, so the loops below cannot stay green
        // while a member quietly leaves the set they iterate.
        assert_eq!(
            crate::executor::TOOL_DECIDED_SYSCALLS,
            [
                libc::SYS_getcpu,
                libc::SYS_sched_getaffinity,
                libc::SYS_sched_getscheduler,
                libc::SYS_sched_setscheduler,
                libc::SYS_sched_getparam,
                libc::SYS_sched_setparam,
                libc::SYS_sched_getattr,
                libc::SYS_sched_setattr,
                libc::SYS_getpriority,
                libc::SYS_setpriority,
                libc::SYS_ioprio_get,
                libc::SYS_ioprio_set,
                libc::SYS_membarrier,
                libc::SYS_prlimit64,
                libc::SYS_getuid,
                libc::SYS_geteuid,
                libc::SYS_getgid,
                libc::SYS_getegid,
                libc::SYS_getresuid,
                libc::SYS_getresgid,
                libc::SYS_setuid,
                libc::SYS_setgid,
                libc::SYS_setreuid,
                libc::SYS_setregid,
                libc::SYS_setresuid,
                libc::SYS_setresgid,
                libc::SYS_setfsuid,
                libc::SYS_setfsgid,
                libc::SYS_setgroups,
                libc::SYS_getpgrp,
            ]
        );
        assert!(
            !crate::executor::TOOL_DECIDED_SYSCALLS.contains(&libc::SYS_seccomp),
            "seccomp left the openable set"
        );
        assert_eq!(
            crate::executor::ALWAYS_REFUSED_SYSCALLS,
            [(
                libc::SYS_seccomp,
                UnsupportedOperation::Seccomp,
                crate::executor::SECCOMP_REFUSAL,
            )]
        );

        for mut builder in [
            ExtensionTableBuilder::default(),
            ExtensionTableBuilder::tool_hosted(),
        ] {
            let slot = builder.register_extension("test", test_factory);
            for &number in &crate::executor::TOOL_DECIDED_SYSCALLS {
                assert!(
                    matches!(
                        builder.register_syscall(slot, number as u64, test_handler),
                        Err(ExtensionRegistrationError::ToolDecidedSyscall { number: refused })
                            if refused == number as u64
                    ),
                    "tool-hosted registration of {number}"
                );
            }
            assert!(matches!(
                builder.register_syscall(slot, libc::SYS_seccomp as u64, test_handler),
                Err(ExtensionRegistrationError::AlwaysRefusedSyscall { number })
                    if number == libc::SYS_seccomp as u64
            ));
        }

        // Standalone opens exactly the calls a tool may decide, in the
        // same table as a proc claim, and seccomp stays refused.
        let mut builder = ExtensionTableBuilder::standalone(LauncherIdentity::for_test(
            4321,
            8765,
            &[1111, 2222],
        ));
        assert_eq!(builder.mode(), CompositionMode::Standalone);
        let slot = builder.register_extension("test", test_factory);
        for &number in &crate::executor::TOOL_DECIDED_SYSCALLS {
            builder
                .register_syscall(slot, number as u64, test_handler)
                .unwrap_or_else(|error| panic!("standalone registration of {number}: {error}"));
        }
        assert!(matches!(
            builder.register_syscall(slot, libc::SYS_seccomp as u64, test_handler),
            Err(ExtensionRegistrationError::AlwaysRefusedSyscall { .. })
        ));
        builder
            .register_proc_claim(slot, b"/proc/self/test-extension", test_render)
            .expect("proc claims compose in a standalone table");
        assert_eq!(builder.build().mode(), CompositionMode::Standalone);
    }

    #[test]
    fn empty_table_refusals_are_unchanged_apart_from_seccomp_gaining_its_name() {
        let table = Arc::new(ExtensionTable::empty());
        let enosys = -i64::from(libc::ENOSYS);
        for (number, expected) in [
            (
                libc::SYS_getuid as u64,
                Some(UnsupportedOperation::ToolDecided),
            ),
            (
                libc::SYS_getpgrp as u64,
                Some(UnsupportedOperation::ToolDecided),
            ),
            (
                libc::SYS_seccomp as u64,
                Some(UnsupportedOperation::Seccomp),
            ),
            (
                libc::SYS_setsid as u64,
                Some(UnsupportedOperation::ProcessGroups),
            ),
            (
                libc::SYS_setpgid as u64,
                Some(UnsupportedOperation::ProcessGroups),
            ),
            (
                libc::SYS_userfaultfd as u64,
                Some(UnsupportedOperation::Userfaultfd),
            ),
            // No core arm and no typed refusal before this seam, and a
            // tool-hosted run still records none: the unimplemented
            // name belongs to a run with no tool to decide the call.
            (libc::SYS_getrusage as u64, None),
            (libc::SYS_sysinfo as u64, None),
            // The core's explicit rseq arm and numbers Linux does not
            // define stay plain ENOSYS.
            (libc::SYS_rseq as u64, None),
            (9999, None),
        ] {
            let (result, refusal) = call_with(table.clone(), number);
            assert_eq!(result, enosys, "syscall {number}");
            assert_eq!(operation(refusal), expected, "syscall {number}");
            if let Some(refusal) = refusal {
                assert_eq!(refusal.errno, Errno::ENOSYS, "syscall {number}");
            }
        }
        let (_, seccomp) = call_with(table, libc::SYS_seccomp as u64);
        assert_eq!(
            seccomp.expect("seccomp refusal").diagnostic,
            "KVM does not install guest seccomp filters: \
             seccomp is refused in every composition"
        );
    }

    #[test]
    fn standalone_unimplemented_refusal_keeps_every_specific_name() {
        let table = Arc::new(
            ExtensionTableBuilder::standalone(LauncherIdentity::for_test(
                4321,
                8765,
                &[1111, 2222],
            ))
            .build(),
        );
        let enosys = -i64::from(libc::ENOSYS);
        // The first hole in Linux's own table below 512 (337 today,
        // between uprobe and pidfd_send_signal), derived rather than
        // pinned so a number Linux assigns later moves the row
        // instead of falsifying it. This is the row a `number < 512`
        // bound would fail, since 9999 and u64::MAX sit outside
        // such a bound and the hole sits inside it.
        let table_gap = (0..512)
            .find(|&number| reverie::syscalls::Sysno::new(number).is_none())
            .expect("Linux's x86-64 table has a hole below 512") as u64;
        for (number, expected) in [
            // A call a tool may decide, left unregistered where no
            // tool runs, is unimplemented rather than blamed on one.
            (
                libc::SYS_getuid as u64,
                Some(UnsupportedOperation::UnimplementedSyscall),
            ),
            (
                libc::SYS_ioprio_set as u64,
                Some(UnsupportedOperation::UnimplementedSyscall),
            ),
            // Known Linux calls with no core arm gain the name too,
            // because the dispatch's own default arm is what says the
            // core has no arm for them.
            (
                libc::SYS_getrusage as u64,
                Some(UnsupportedOperation::UnimplementedSyscall),
            ),
            (
                libc::SYS_sysinfo as u64,
                Some(UnsupportedOperation::UnimplementedSyscall),
            ),
            // The specific refusals earlier in the chain keep their
            // names; the general one must not overwrite them.
            (
                libc::SYS_setsid as u64,
                Some(UnsupportedOperation::ProcessGroups),
            ),
            (
                libc::SYS_setpgid as u64,
                Some(UnsupportedOperation::ProcessGroups),
            ),
            (
                libc::SYS_userfaultfd as u64,
                Some(UnsupportedOperation::Userfaultfd),
            ),
            (
                libc::SYS_seccomp as u64,
                Some(UnsupportedOperation::Seccomp),
            ),
            // A core arm's own ENOSYS is not an unanswered call, and
            // a number Linux does not define is Linux's ENOSYS,
            // whether it's a hole in the table or far outside it.
            (libc::SYS_rseq as u64, None),
            (table_gap, None),
            (9999, None),
            (u64::MAX, None),
        ] {
            let (result, refusal) = call_with(table.clone(), number);
            assert_eq!(result, enosys, "syscall {number}");
            assert_eq!(operation(refusal), expected, "syscall {number}");
        }
    }

    #[test]
    fn typed_extension_outcome_and_core_precedence_reach_the_boundary() {
        let mut builder = ExtensionTableBuilder::standalone(LauncherIdentity::for_test(
            4321,
            8765,
            &[1111, 2222],
        ));
        let slot = builder.register_extension("test", test_factory);
        builder
            .register_syscall(slot, TEST_SYSCALL, refusing_handler)
            .expect("refusing handler registers");
        builder
            .register_syscall(slot, libc::SYS_setsid as u64, enosys_handler)
            .expect("setsid is an extension's to answer");
        // Registration does not second-guess dispatch: a number the
        // core answers registers, and the core arm still wins.
        builder
            .register_syscall(slot, libc::SYS_getpid as u64, sentinel_handler)
            .expect("a core-answered number registers under precedence");
        builder
            .register_syscall(slot, libc::SYS_getpgrp as u64, pgid_handler)
            .expect("standalone getpgrp registers");
        let table = Arc::new(builder.build());

        let (result, refusal) = call_with(table.clone(), TEST_SYSCALL);
        assert_eq!(result, -i64::from(libc::EOPNOTSUPP));
        assert_eq!(
            refusal,
            Some(UnsupportedRefusal::new(
                UnsupportedOperation::UnimplementedSyscall,
                Errno::EOPNOTSUPP,
                TEST_EXTENSION_REFUSAL,
            )),
            "the extension's own refusal is the recorded one"
        );
        assert_eq!(
            call_with(table.clone(), libc::SYS_setsid as u64),
            (-i64::from(libc::ENOSYS), None),
            "an answered ENOSYS carries no refusal the chain invents"
        );
        assert_eq!(
            call_with(table.clone(), libc::SYS_getpid as u64),
            (1, None),
            "the core arm wins over the extension"
        );
        assert_eq!(
            call_with(table, libc::SYS_getpgrp as u64),
            (1, None),
            "the context reads the core's pgid"
        );
    }
}
