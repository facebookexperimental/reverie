/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Remote ptrace direct-block substrate (P1b I1-B through
//! I1-G2, internal and unstable).
//!
//! A traced fixture child executes the same translations as
//! the in-process executor, with this tracer as dispatcher:
//! common exits trap (`ExitStyle::TrapToDispatcher`), faults
//! and signal stops are turned into exact source state by the
//! shared recovery core (`crate::recovery`), and the corpus
//! syscalls/nondeterministic instructions the stage admits are
//! serviced by stepping the original instruction in the child.
//! I1-C mirrors the guest signal registry from kernel
//! readback. I1-D through I1-G1 add genuine delivery on top
//! of that mirror (async SIGUSR1/SIGUSR2 and the real-time
//! range 34..=64 with masks, altstack, nesting to an 8-frame
//! cap, and kernel back-to-back frame setup; guest
//! self-queueing through `rt_sigqueueinfo` /
//! `rt_tgsigqueueinfo` with `SI_QUEUE` payloads; synchronous
//! SIGSEGV/SIGFPE at copied insns on an empty frame stack; an
//! `SA_SIGINFO` handler at a translated block start; recovery
//! to a block start or an exact mid-block generated re-entry;
//! and, I1-G2, delivery at a stepped syscall's exit when a
//! signal interrupted it, with the kernel applying the
//! `SA_RESTART`/`-EINTR` rule — see `P1B-DESIGN.md` §8): custom
//! handlers are stubbed in the kernel disposition, the kernel
//! queues, orders, and builds the frame at the recovered
//! source PC, the handler runs translated, and the guest
//! restorer's `rt_sigreturn` resumes in cache.
//! I1-H H2b also delivers async stops in the common exit of a
//! RETURN, SYSCALL, NONDET or POLL exit (W1), and before the
//! original cpuid runs (W3). That cpuid is never single-stepped:
//! it runs with `PTRACE_CONT` to an int3 planted
//! at its successor (`step_original`). I1-H H2d delivers an
//! async stop before a stepped syscall enters the kernel (W3s)
//! when a four-part provenance guard (RIP, every GPR, RFLAGS,
//! and `orig_rax` still -1) shows the exact pre-step state; the
//! call is stepped again after sigreturn, and any other stop at
//! that point is refused by name.
//! Every other delivery shape still stops as a recovered
//! outcome by name — including async stops in the common exit
//! of an INDIRECT exit and at generated PCs with no pcmap entry; no transparency
//! claim is made beyond the tested shapes. In-region indirect transfers resolve
//! as in-process (P1b.1), with new code installed through the tracee's
//! `write_code` (by default a `/proc/<pid>/mem` write) and
//! refused by name while a signal frame is live; threads and exec
//! successors stay refused exactly as in-process. Every ptrace,
//! cross-process memory, code-install and wait request to the child
//! goes through the tracee seam (`crate::tracee`); `/proc` reads use
//! the child's pid directly, and the tracer's own signals (test seams
//! only) live in `remote/seams.rs`. Custody of the child (`Custody`)
//! holds the only kill: an owned child's drop. This module
//! is a substrate for later P1b stages, not a public API
//! contract, and makes no whole-program claim.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::process::{Command, Stdio};

use crate::ArenaPlacement;
use crate::decode::{InsnClass, NondetKind};
use crate::exec::{
    BudgetEnd, BudgetRun, CODE_CAP, Fault, IndirectStop, Outcome, POLL_BUDGET, RunError,
    budget_finish_into, outcome_at, syscall_guard,
};
use crate::indirect::{IndirectKind, ResolveError, Resolved};
use crate::owned::OwnedChild;
use crate::pcmap::{CallStage, CommonStage, ExitStage, Phase as MapPhase, Recovery as MapRecovery};
use crate::procfs::{HostProc, ProcReader, parse_maps_line};
use crate::recovery::{FaultInput, RecoveryInput};
use crate::refuse::Refuse;
use crate::state::{GuestState, JitData, exit_kind};
use crate::tracee::{Errno, PtraceTracee, Tracee};
use crate::translate::{
    ExitStyle, TranslateOptions, Translation, translate_roots_with_options, translate_with_options,
};
use crate::types::{CountProfile, Generation, RegionFacts};

#[cfg(feature = "test-seams")]
use crate::owned::LAST_REAP;

#[cfg(feature = "test-seams")]
mod seams;

pub(crate) mod checked;

use self::checked::Checked;

/// The owned child's ptrace options (W1 K1'): syscall
/// stops are distinguishable from plain traps, and with EXITKILL the
/// kernel sends the child SIGKILL when this tracing thread exits
/// (kernel/ptrace.c, `exit_ptrace`), so a tracer that dies never leaves
/// its child to run on untraced. The one use is the owned spawn's
/// `set_options`; the source guard pins both.
const OWNED_PTRACE_OPTIONS: libc::c_int = libc::PTRACE_O_TRACESYSGOOD | libc::PTRACE_O_EXITKILL;

const PAGE: usize = 4096;
/// Child arena layout mirrors the in-process arena: code in the
/// first `CODE_CAP` bytes, `JitData` immediately after.
pub const ARENA_LEN: usize = CODE_CAP + 64 * PAGE;
/// Mailbox command: publish the code region RX, then park again.
pub const MAILBOX_PUBLISH: u64 = 1;
/// Mailbox acknowledgement written by the child after publish.
pub const MAILBOX_PUBLISHED: u64 = 2;
/// The exact syscall numbers pass-through stepping may execute
/// in this stage: `SYS_write` (the sole corpus syscall from
/// I1-B), the I1-C registry set (`rt_sigaction`,
/// `rt_sigprocmask`, `rt_sigpending`, `sigaltstack`, each
/// observed for the tracer mirror), the I1-F self-send
/// pair (`getpid`, `kill` — kill is additionally gated at the
/// dispatch site to the traced child's own pid, so a guest
/// can only signal itself), and the I1-G1 queueing pair
/// (`rt_sigqueueinfo`, `rt_tgsigqueueinfo` — gated by
/// `prepare_sigqueue_step` to `SI_QUEUE` self-sends of an
/// admitted signal, or to forged-code calls the kernel itself
/// refuses), and the I1-G2 blocking set that a signal can
/// interrupt (`rt_sigsuspend`; `futex` gated at the dispatch
/// site to `FUTEX_WAIT_PRIVATE` with a NULL timeout; plain
/// relative `nanosleep` — `clock_nanosleep` is not listed).
/// The lifecycle guard always runs first; any other number
/// stops by name (`NoHandler`) rather than executing. This is
/// a stage bound, not a generic guest-syscall claim.
const PASS_THROUGH_SYSCALLS: &[u32] = &[
    libc::SYS_write as u32,
    libc::SYS_rt_sigaction as u32,
    libc::SYS_rt_sigprocmask as u32,
    libc::SYS_rt_sigpending as u32,
    libc::SYS_sigaltstack as u32,
    libc::SYS_getpid as u32,
    libc::SYS_kill as u32,
    libc::SYS_rt_sigqueueinfo as u32,
    libc::SYS_rt_tgsigqueueinfo as u32,
    libc::SYS_rt_sigsuspend as u32,
    libc::SYS_futex as u32,
    libc::SYS_nanosleep as u32,
];

/// The only `futex` operation passed through (I1-G2):
/// `FUTEX_WAIT | FUTEX_PRIVATE_FLAG`, and only with a NULL
/// timeout (a timed wait would restart through
/// `restart_syscall`, which stays refused).
const FUTEX_WAIT_PRIVATE: u64 = 128;

/// The syscalls whose interruption is delivered (I1-G2): the
/// tested blocking set. Any other pass-through call that
/// returns a restart code (a blocking `write`, say) keeps the
/// named stop at its exit. Classified by the low 32 bits of
/// `orig_rax`, as the kernel dispatches and as pass-through
/// admission classifies (`0x1_000000ca` runs futex); the full
/// `orig_rax` stays the provenance check and the predicted
/// frame RAX of a restart.
const RESTART_DELIVERY_SYSCALLS: &[u32] = &[
    libc::SYS_rt_sigsuspend as u32,
    libc::SYS_futex as u32,
    libc::SYS_nanosleep as u32,
];

/// Kernel syscall-restart codes (`include/linux/errno.h`).
const ERESTARTSYS: i64 = -512;
const ERESTARTNOINTR: i64 = -513;
const ERESTARTNOHAND: i64 = -514;
const ERESTART_RESTARTBLOCK: i64 = -516;

/// Real-time signals admitted for delivery and self-queueing
/// (I1-G1): glibc's SIGRTMIN (34) through SIGRTMAX (64). The
/// kernel's 32 and 33 are reserved by glibc/NPTL and stay
/// outside, for delivery and for queueing alike.
const RT_ADMITTED: core::ops::RangeInclusive<i32> = 34..=64;

/// The asynchronous signals this stage delivers, and the only
/// signals a guest may queue with `rt_(tg)sigqueueinfo`:
/// SIGUSR1/SIGUSR2 (I1-D/I1-F) and `RT_ADMITTED` (I1-G1). One
/// predicate for both, so delivery and queueing cannot drift.
fn async_delivery_admitted(sig: i32) -> bool {
    sig == libc::SIGUSR1 || sig == libc::SIGUSR2 || RT_ADMITTED.contains(&sig)
}

/// Kernel `si_code` values (`asm-generic/siginfo.h`) the
/// sigqueue gate distinguishes: `SI_QUEUE` is what `sigqueue(3)`
/// sends; `SI_TKILL` is the code the kernel reserves for
/// `tkill`/`tgkill`, which `rt_(tg)sigqueueinfo` treats as forged
/// like any `si_code >= 0`.
const SI_QUEUE: i32 = -1;
const SI_TKILL: i32 = -6;
/// Bytes of a user `siginfo_t` the sigqueue gate reads and
/// stages: the whole 128-byte user record. This is a
/// conservative admission policy, not the kernel's copy size:
/// `__copy_siginfo_from_user` copies the 48-byte
/// `kernel_siginfo` prefix and checks the remaining expansion
/// bytes only for an unknown layout, so a failed 128-byte read
/// here does not establish that the kernel would fail with
/// `EFAULT` (hence `NoHandler`, not a stepped call).
const SIGINFO_LEN: usize = 128;

/// Bytes reserved at the tail of the child code arena for the
/// I1-D common signal-entry stub (a single `int3` at the tail
/// start; the rest is padding). Translations must fit in
/// `CODE_CAP - STUB_TAIL`.
const STUB_TAIL: usize = 16;

/// Byte offsets of `uc_mcontext` gregs inside a kernel
/// `rt_sigframe` ucontext (`uc_flags`/`uc_link`/`uc_stack`
/// precede `uc_mcontext` at 40; gregs order is the kernel
/// `sigcontext` order r8..r15, rdi, rsi, rbp, rbx, rdx, rax,
/// rcx, rsp, rip, eflags). These are never trusted blindly:
/// delivery validates the frame RIP/RSP read through them
/// against the independently recovered source state before
/// the handler is entered, and sigreturn validates the
/// restored registers, so a wrong offset fails closed by name.
const UC_GREG: u64 = 40;
const GREG_R8: u64 = 0;
const GREG_R9: u64 = 1;
const GREG_R10: u64 = 2;
const GREG_R11: u64 = 3;
const GREG_R12: u64 = 4;
const GREG_R13: u64 = 5;
const GREG_R14: u64 = 6;
const GREG_R15: u64 = 7;
const GREG_RDI: u64 = 8;
const GREG_RSI: u64 = 9;
const GREG_RBP: u64 = 10;
const GREG_RBX: u64 = 11;
const GREG_RDX: u64 = 12;
const GREG_RAX: u64 = 13;
const GREG_RCX: u64 = 14;
const GREG_RSP: u64 = 15;
const GREG_RIP: u64 = 16;
const GREG_EFLAGS: u64 = 17;

const fn uc_greg_addr(uc: u64, greg: u64) -> u64 {
    uc + UC_GREG + greg * 8
}

/// `SA_RESTORER` flag word (not exported by libc on this
/// target; value from the kernel `signal.h` ABI).
const SA_RESTORER_FLAG: u64 = 0x0400_0000;

/// The only restorer shape I1-D ever executes: exactly
/// `mov eax, __NR_rt_sigreturn (15); syscall` (7 bytes). Its
/// two retired instructions are the sigreturn credit; any
/// other restorer bytes make the action ineligible before
/// anything is injected (translating arbitrary restorers is
/// later-stage work).
const SIGRETURN_RESTORER: [u8; 7] = [0xb8, 0x0f, 0x00, 0x00, 0x00, 0x0f, 0x05];

/// One guest signal action exactly as the kernel reports it:
/// all four `rt_sigaction` words are retained for every
/// disposition, including `SIG_DFL`/`SIG_IGN`, whose
/// flags/restorer/mask words are part of the queried state.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GuestAction {
    pub handler: u64,
    pub flags: u64,
    pub restorer: u64,
    pub sa_mask: u64,
}

impl GuestAction {
    pub fn is_default(&self) -> bool {
        self.handler == 0
    }
    pub fn is_ignore(&self) -> bool {
        self.handler == 1
    }
    /// A guest-installed handler address (neither `SIG_DFL`
    /// nor `SIG_IGN`). Only custom actions are stubbed in the
    /// kernel disposition by I1-D.
    pub fn is_custom(&self) -> bool {
        self.handler > 1
    }
}

/// Guest alternate signal stack triple (`SS_DISABLE` in flags
/// means disabled, with zeroed sp/size as the kernel reports).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GuestAltstack {
    pub sp: u64,
    pub flags: i32,
    pub size: u64,
}

/// Tracer mirror of the guest's kernel-owned signal registry.
/// The child kernel is authoritative; this mirror is populated
/// only from verified kernel readback (initial child state at
/// spawn and post-call reconciliation after stepped registry
/// syscalls), never from raw guest input, so dispatcher queries
/// answer with the same values the guest kernel holds. Index
/// 0 is unused; signals are 1..=64.
#[derive(Clone, Debug)]
pub struct SignalRegistry {
    actions: [GuestAction; 65],
    mask: u64,
    altstack: GuestAltstack,
}

impl Default for SignalRegistry {
    fn default() -> Self {
        Self {
            actions: [GuestAction::default(); 65],
            mask: 0,
            altstack: GuestAltstack {
                sp: 0,
                flags: libc::SS_DISABLE,
                size: 0,
            },
        }
    }
}

impl SignalRegistry {
    pub fn action(&self, sig: i32) -> GuestAction {
        self.actions.get(sig as usize).copied().unwrap_or_default()
    }
    pub fn is_blocked(&self, sig: i32) -> bool {
        (1..=64).contains(&sig) && self.mask & (1u64 << (sig - 1)) != 0
    }
    pub fn mask(&self) -> u64 {
        self.mask
    }
    pub fn altstack(&self) -> GuestAltstack {
        self.altstack
    }

    /// Record an action read back from the child kernel.
    /// Changing SIGKILL/SIGSTOP dispositions is rejected by
    /// the kernel with EINVAL, so a readback for them always
    /// yields the prior (default) words.
    fn set_action(&mut self, sig: i32, act: GuestAction) {
        if (1..=64).contains(&sig) {
            self.actions[sig as usize] = act;
        }
    }

    /// Record the blocked mask read back from the child kernel
    /// (`SigBlk`), exactly as reported.
    fn set_mask(&mut self, mask: u64) {
        self.mask = mask;
    }

    /// Record the altstack triple read back from the child
    /// kernel, exactly as queried (including dynamic flags).
    fn set_altstack(&mut self, alt: GuestAltstack) {
        self.altstack = alt;
    }
}

/// Interrupts allowed at a pending original-instruction step with
/// no progress between them. Two kinds of counter use it:
/// - H2c's aggregate (I1-H H2c): consecutive W3 deliveries at
///   `cpuid` steps with no completed original step between them.
///   Over the limit it refuses with "original step interrupted
///   without progress".
/// - The per-frame-depth counters (I1-H H2d): interrupts of the
///   step pending at one depth, a `cpuid` (W3) or a `syscall`
///   stopped before the call entered (W3s). Over the limit they
///   refuse with "frame-depth bound: cpuid step ..." or
///   "frame-depth bound: syscall step interrupted without
///   progress".
///
/// Each refusal is a named `BudgetExceeded`, so a step that keeps
/// being interrupted before it makes progress ends the run
/// fail-closed rather than retrying the instruction forever.
///
/// 64 is an interruption-count policy only. The counters look at
/// neither signal rates nor time, so whether a given signal source
/// reaches the bound depends on handler work and on how the tracer
/// and the guest are scheduled. Even a slow source can leave a
/// signal pending before every attempt if the tracer is delayed
/// between attempts, so no timer rate is guaranteed to pass.
///
/// Recorded averages, for scale only; their reciprocals are
/// examples from those runs, not thresholds:
/// - `cpuid` (W3): one interrupt, delivery, sigreturn and retry
///   round trip averaged about 84 us (11,946 per second, release
///   build, in the I1-H H2b record-pass hang). The reciprocal is
///   about 12 kHz, and 64 round trips at that average is about
///   5.4 ms.
/// - `syscall` (W3s): one delivery averaged about 118.7 us (one
///   release run, 64 deliveries in 7.6 ms with setup included, so
///   not an isolated latency). The reciprocal is about 8.4 kHz.
///
/// This is a liveness bound, not a determinism change: given the
/// same delivery sequence, the refusal is deterministic. It is a
/// policy constant, not a timing claim.
const W3_RETRY_LIMIT: u32 = 64;

/// Outcome of one single-stepped original instruction
/// (I1-H H2b, W3).
enum OrigStep {
    Done(GuestState),
    /// A signal-delivery stop presented before the instruction
    /// ran, proven by `step_original`'s provenance guard; the
    /// child is still stopped there and the instruction has not
    /// retired.
    Interrupted {
        sig: i32,
        addr: u64,
    },
}

/// Outcome of one stepped guest syscall.
enum Stepped {
    Done(GuestState),
    /// Exit stop with a kernel restart code; the child is still
    /// stopped there (I1-G2).
    Interrupted(libc::user_regs_struct),
    /// A signal-delivery stop before the `syscall` ran (I1-H H2d,
    /// W3s), proven by `w3s_provenance` (g1-g4). The child is still
    /// stopped there, the call was not made, and nothing is
    /// credited. A redirected step has already restored its staged
    /// scratch; the frame is built from the caller's guest state.
    EntryInterrupted {
        sig: i32,
        addr: u64,
    },
}

/// The run loop's totals that a delivery before a step replaces
/// (I1-H H2d, `deliver_before_step`).
struct RunTotals<'a> {
    exits: &'a mut u64,
    branches: &'a mut u64,
    instructions: &'a mut u64,
    poll_remaining: &'a mut u64,
}

/// Which registry state (if any) a stepped syscall must have
/// reconciled from post-call kernel readback. Identified at
/// the generated common-exit stop, before stepping, from
/// registers alone — no guest memory is read speculatively, so
/// an unreadable guest argument can never replace the
/// kernel's own result for an admitted call.
#[derive(Clone, Copy, Debug)]
enum SyscallObs {
    None,
    Sigprocmask,
    Sigaltstack,
}

/// Prepared `rt_sigaction` step (I1-D stubbing). `prev_visible`
/// is the guest-visible action before the call (the old-action
/// value the guest must observe); `requested` is the source
/// handler of a custom install whose kernel copy was stubbed
/// through `JitData` scratch (`step_rsi`), with the scratch
/// bytes saved for exact restoration. When the guest act is
/// unreadable no stub copy is made and the call steps
/// genuinely so the kernel produces the guest's own `EFAULT`.
#[derive(Clone, Copy, Debug)]
struct SigactionStep {
    sig: i32,
    oldact_addr: u64,
    prev_visible: GuestAction,
    requested: Option<u64>,
    step_rsi: Option<u64>,
    saved_scratch: Option<[u8; 32]>,
}

/// Prepared `rt_sigqueueinfo` / `rt_tgsigqueueinfo` step
/// (I1-G1). The guest siginfo is copied verbatim into tracer
/// scratch and the call steps with its pointer argument
/// (`rdx`, or `r10` for the tg form) replaced by `staged`, so
/// the kernel copies in exactly the bytes the gate classified
/// — no later write to guest memory can change `si_code`
/// between the check and the copy. `step_redirected_syscall`
/// puts the guest's own pointer back into every returned guest
/// state and `saved` into scratch on every path.
/// `kernel_refuses` marks a call the kernel must answer with
/// an error (forged code to a foreign target, or the tg form
/// with the caller's TID and a foreign TGID).
#[derive(Clone, Copy, Debug)]
struct SigqueueStep {
    tg: bool,
    staged: u64,
    saved: [u8; SIGINFO_LEN],
    kernel_refuses: bool,
}

/// Syscall argument register a redirected step rewrites.
#[derive(Clone, Copy, Debug)]
enum ArgReg {
    Rsi,
    Rdx,
    R10,
}

impl ArgReg {
    fn get(self, s: &GuestState) -> u64 {
        match self {
            ArgReg::Rsi => s.rsi,
            ArgReg::Rdx => s.rdx,
            ArgReg::R10 => s.r10,
        }
    }

    fn set(self, s: &mut GuestState, v: u64) {
        match self {
            ArgReg::Rsi => s.rsi = v,
            ArgReg::Rdx => s.rdx = v,
            ArgReg::R10 => s.r10 = v,
        }
    }
}

/// Kernel handler word -> guest-visible handler word. A
/// readback equal to the stub stands for `requested` only
/// when the install provably landed: result 0, or `-EFAULT`
/// after a stubbed step (copy-in read tracer scratch, which
/// cannot fault, so `EFAULT` there is copy-out after a real
/// install). Any other error (`EINVAL`) installed nothing and
/// the stub still stands for the previous visible handler.
/// `None` means the readback cannot be named guest-visibly
/// and the caller fails closed.
fn visible_handler(
    kernel_handler: u64,
    stub: u64,
    requested: Option<u64>,
    prev_visible: GuestAction,
    step_rax: u64,
) -> Option<u64> {
    if kernel_handler != stub {
        return Some(kernel_handler);
    }
    let landed = step_rax == 0 || step_rax == (-(libc::EFAULT as i64)) as u64;
    match (landed, requested) {
        (true, Some(handler)) => Some(handler),
        _ if prev_visible.is_custom() => Some(prev_visible.handler),
        _ => None,
    }
}

/// One in-flight genuine signal frame (I1-D admits at most
/// one; nesting is I1-F). Populated at the signal-entry stub
/// trap from kernel-supplied registers and validated frame
/// words; popped exactly once by the restorer sigreturn flow.
#[derive(Clone, Copy, Debug)]
struct ActiveFrame {
    restorer: u64,
    frame_rsp: u64,
    uc_addr: u64,
    resume_src_pc: u64,
    /// Counters exactly as credited in `JitData` at the
    /// interruption (block precredit included), for exact
    /// mid-block generated re-entry.
    raw_branches: u64,
    raw_instructions: u64,
    raw_poll: u64,
    /// Recovery-resolved counters the handler run was
    /// seeded from; the handler delta is re-based onto the
    /// raw totals for a mid-block resume.
    resolved_branches: u64,
    resolved_instructions: u64,
    /// Generated entry for `resume_src_pc` when it is not a
    /// block start (exact insn re-entry); `None` for the
    /// normal block-start resume.
    gen_mid: Option<u64>,
}

/// Child-to-tracer setup report (7 little-endian u64s): fixture
/// base, stack top, data buffer, rep destination, rep source,
/// arena base, publish mailbox address.
#[derive(Clone, Copy, Debug, Default)]
pub struct RemoteChildInfo {
    pub base: u64,
    pub stack_top: u64,
    pub data: u64,
    pub dst: u64,
    pub src: u64,
    pub arena_base: u64,
    pub mailbox: u64,
}

impl RemoteChildInfo {
    pub fn to_bytes(&self) -> [u8; 56] {
        let mut b = [0u8; 56];
        for (i, v) in [
            self.base,
            self.stack_top,
            self.data,
            self.dst,
            self.src,
            self.arena_base,
            self.mailbox,
        ]
        .iter()
        .enumerate()
        {
            b[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
        }
        b
    }
    pub fn from_bytes(b: &[u8; 56]) -> RemoteChildInfo {
        let get = |i: usize| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
        RemoteChildInfo {
            base: get(0),
            stack_top: get(1),
            data: get(2),
            dst: get(3),
            src: get(4),
            arena_base: get(5),
            mailbox: get(6),
        }
    }
}

fn remote_err(operation: &'static str) -> Refuse {
    Refuse::RemoteSubstrate {
        operation,
        errno: std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
    }
}

/// The refusal for a failed tracee request: the `RemoteSubstrate`
/// shape `remote_err` builds, named by `operation`, with the errno
/// the request returned.
pub(crate) fn seam_err(operation: &'static str) -> impl FnOnce(Errno) -> Refuse {
    move |Errno(errno)| Refuse::RemoteSubstrate { operation, errno }
}

/// The errno a substrate refusal carries (0 for any other refusal).
fn substrate_errno(r: &Refuse) -> i32 {
    match r {
        Refuse::RemoteSubstrate { errno, .. } => *errno,
        _ => 0,
    }
}

/// One failed memory request, classified (W1 K1').
#[derive(Debug, PartialEq)]
enum MemErr {
    /// EFAULT: the address is not mapped as the access needs, which is
    /// what native execution meets too, so the caller keeps its
    /// native-faithful result (a guest fault, or the guest call's own
    /// EFAULT).
    Fault,
    /// Any other errno (EPERM, EACCES, EIO, or ESRCH after which the
    /// checked seam is `Gone`): the tracer's failure, not the guest's,
    /// refused by `operation` with the errno, never relabelled as a
    /// guest fault and never read as success.
    Refuse(Refuse),
}

/// The one place a memory failure is classified.
fn mem_err(e: Refuse, operation: &'static str) -> MemErr {
    match substrate_errno(&e) {
        libc::EFAULT => MemErr::Fault,
        errno => MemErr::Refuse(Refuse::RemoteSubstrate { operation, errno }),
    }
}

/// The P1b.1 indirect resolve's read fault at `addr`, given the failed
/// read the resolve's reader kept: EFAULT is a guest fault, as an
/// unmapped operand faults natively too; any other errno is refused by
/// name, never reported as a guest SIGSEGV; a fault with no failed read
/// recorded cannot be classified and is refused by name too.
fn indirect_read_fault(failed: Option<Refuse>, addr: u64) -> IndirectStop {
    let operation = "indirect resolve: read the branch operand";
    match failed.map(|e| mem_err(e, operation)) {
        Some(MemErr::Fault) => IndirectStop::Fault { addr },
        Some(MemErr::Refuse(r)) => IndirectStop::Refuse(r),
        None => IndirectStop::Refuse(Refuse::RemoteSubstrate {
            operation,
            errno: 0,
        }),
    }
}

pub(crate) fn get_regs(t: &(impl Tracee + ?Sized)) -> Result<libc::user_regs_struct, Refuse> {
    t.get_regs().map_err(seam_err("PTRACE_GETREGS"))
}

pub(crate) fn set_regs(
    t: &(impl Tracee + ?Sized),
    regs: &libc::user_regs_struct,
) -> Result<(), Refuse> {
    t.set_regs(regs).map_err(seam_err("PTRACE_SETREGS"))
}

pub(crate) fn get_siginfo(t: &(impl Tracee + ?Sized)) -> Result<libc::siginfo_t, Refuse> {
    t.get_siginfo().map_err(seam_err("PTRACE_GETSIGINFO"))
}

pub(crate) fn read_mem(
    t: &(impl Tracee + ?Sized),
    addr: u64,
    buf: &mut [u8],
) -> Result<(), Refuse> {
    t.read_mem(addr, buf).map_err(seam_err("process_vm_readv"))
}

/// Test seam (record only): every attempted tracer write into
/// a child, as `(pid, addr, len)`. `write_mem` is the tracer's
/// only guest-memory write path, so a test can prove the tracer
/// never wrote a guest range (for example the `nanosleep`
/// remainder, which must be the kernel's own value). Compiled
/// only with the test-only `test-seams` feature.
#[cfg(feature = "test-seams")]
static TRACER_WRITES: std::sync::Mutex<Vec<(i32, u64, usize)>> = std::sync::Mutex::new(Vec::new());

/// The step a `remote_child` test-setup exit status names (H3k; see
/// `spawn_bytes_with_args_for_test`).
#[cfg(feature = "test-seams")]
fn setup_step(status: i32) -> Option<&'static str> {
    Some(match status {
        80 => "test setup: helper pipe2",
        81 => "test setup: fork",
        82 => "test setup: helper dup2",
        83 => "test setup: fsetsig pipe2",
        84 => "test setup: F_SETOWN",
        85 => "test setup: F_SETSIG",
        86 => "test setup: F_SETFL",
        87 => "test setup: fsetsig dup2",
        88 => "test setup: setitimer",
        89 => "test setup: malformed argument",
        _ => return None,
    })
}

pub(crate) fn write_mem(t: &(impl Tracee + ?Sized), addr: u64, buf: &[u8]) -> Result<(), Refuse> {
    #[cfg(feature = "test-seams")]
    TRACER_WRITES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push((t.pid(), addr, buf.len()));
    t.write_mem(addr, buf)
        .map_err(seam_err("process_vm_writev"))
}

/// The child's signal masks from one `/proc/<pid>/status` text
/// (I1-H H2 W5): the pending set (`SigPnd | ShdPnd`) and the
/// blocked set (`SigBlk`), the authoritative kernel answers.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StatusMasks {
    pub pending: u64,
    pub blocked: u64,
}

/// The single parser of the status mask lines. Each of
/// `SigPnd:`, `ShdPnd:` and `SigBlk:` must appear exactly once
/// with a hex value; anything else is a named refusal, never an
/// empty mask (a fail-open parse would read a blocked signal as
/// unblocked, or a pending one as absent).
pub fn status_masks(text: &str) -> Result<StatusMasks, Refuse> {
    let field = |name: &str| -> Result<u64, Refuse> {
        let mut found = None;
        for line in text.lines() {
            if let Some(v) = line.strip_prefix(name) {
                if found.is_some() {
                    return Err(Refuse::RemoteSubstrate {
                        operation: "child status mask line repeated",
                        errno: 0,
                    });
                }
                let v = v.trim();
                if v.is_empty() || !v.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(Refuse::RemoteSubstrate {
                        operation: "parse child status mask",
                        errno: 0,
                    });
                }
                found = Some(
                    u64::from_str_radix(v, 16).map_err(|_| Refuse::RemoteSubstrate {
                        operation: "parse child status mask",
                        errno: 0,
                    })?,
                );
            }
        }
        found.ok_or(Refuse::RemoteSubstrate {
            operation: "child status mask line absent",
            errno: 0,
        })
    };
    Ok(StatusMasks {
        pending: field("SigPnd:")? | field("ShdPnd:")?,
        blocked: field("SigBlk:")?,
    })
}

/// The `NSpid:` proof over one status text: exactly one pid on
/// the line (no nested pid namespace), equal to `pid` (the
/// tracer's view). Anything else, including a missing or
/// malformed line, is `None`, and callers fail closed.
pub fn parse_nspid(text: &str, pid: i32) -> Option<i32> {
    let mut lines = text.lines().filter_map(|l| l.strip_prefix("NSpid:"));
    let line = lines.next()?;
    if lines.next().is_some() {
        return None;
    }
    let mut fields = line.split_whitespace();
    let first: i32 = fields.next()?.parse().ok()?;
    (fields.next().is_none() && first == pid).then_some(first)
}

/// One read of the child's `/proc/<pid>/status`, parsed by
/// [`status_masks`]. Reading it neither dequeues nor delivers
/// anything.
fn read_status_masks(pid: i32) -> Result<StatusMasks, Refuse> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .map_err(|_| remote_err("read child status"))?;
    status_masks(&text)
}

/// The child thread's actual blocked mask (`SigBlk`), used both
/// for initial mirror seeding and post-`rt_sigprocmask`
/// reconciliation; the same parser as the poll's.
fn read_sigblk(pid: i32) -> Result<u64, Refuse> {
    Ok(read_status_masks(pid)?.blocked)
}

pub(crate) fn wait_stop(t: &(impl Tracee + ?Sized)) -> Result<i32, Refuse> {
    t.wait_stop().map_err(seam_err("waitpid"))
}

pub(crate) fn regs_to_state(r: &libc::user_regs_struct) -> GuestState {
    GuestState {
        rax: r.rax,
        rbx: r.rbx,
        rcx: r.rcx,
        rdx: r.rdx,
        rsi: r.rsi,
        rdi: r.rdi,
        rbp: r.rbp,
        rsp: r.rsp,
        r8: r.r8,
        r9: r.r9,
        r10: r.r10,
        r11: r.r11,
        r12: r.r12,
        r13: r.r13,
        r14: r.r14,
        r15: r.r15,
        rflags: r.eflags,
        rip: r.rip,
    }
}

pub(crate) fn apply_state(r: &mut libc::user_regs_struct, s: &GuestState) {
    r.rax = s.rax;
    r.rbx = s.rbx;
    r.rcx = s.rcx;
    r.rdx = s.rdx;
    r.rsi = s.rsi;
    r.rdi = s.rdi;
    r.rbp = s.rbp;
    r.rsp = s.rsp;
    r.r8 = s.r8;
    r.r9 = s.r9;
    r.r10 = s.r10;
    r.r11 = s.r11;
    r.r12 = s.r12;
    r.r13 = s.r13;
    r.r14 = s.r14;
    r.r15 = s.r15;
    r.eflags = s.rflags;
    r.rip = s.rip;
}

/// Which address space the child was executing when a stop
/// arrived. Generated stops are recovered through the shared
/// recovery core against the generated PC map; original stops
/// are recovered as exact source state and never touch that
/// map. Mixing the two was the delta-review provenance defect.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Generated,
    /// A single-stepped original instruction. Since `step_original`
    /// runs to a planted int3, no path single-steps one; the phase and
    /// its `classify_stop` rules stay unchanged, with their unit tests.
    #[cfg_attr(not(test), allow(dead_code))]
    OriginalStep,
    /// An original instruction run with `PTRACE_CONT` to the int3 its
    /// plant wrote at the instruction's successor.
    /// It holds the plant's token, so it cannot exist without a plant.
    OriginalBreakpoint(JitPlantedBreakpoint),
    SyscallEntry,
    SyscallExit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StopClass {
    /// Proven common-exit breakpoint trap (Generated only).
    ExitTrap,
    /// Proven single-step completion (OriginalStep only).
    StepComplete,
    /// A breakpoint stop's cause, SIGTRAP with `SI_KERNEL`
    /// (OriginalBreakpoint only). Not yet a completion:
    /// `judge_breakpoint_stop` also requires the RIP, `orig_rax`
    /// and the token.
    BreakpointTrap,
    /// Proven syscall entry/exit stop (syscall phases only).
    SyscallStop,
    /// The existing asynchronous-code class (`si_code <= 0`):
    /// asynchronous in every phase that can establish its exact
    /// state.
    Async,
    /// A positive `si_code` on a number outside the fault set
    /// (`recovery::is_fault_signal`): SIGALRM from `setitimer`,
    /// SIGCHLD, an `F_SETSIG` signal. Asynchronous provenance;
    /// it takes the path of an `Async` stop with no eligible
    /// handler wherever exact state is established, and is never
    /// delivered.
    KernelAsync,
    /// Kernel fault/trap while executing generated code.
    GeneratedFault,
    /// Kernel fault/trap while executing an original
    /// instruction or its syscall entry.
    SourceFault,
    /// Provenance cannot be established: fail closed.
    Unexpected,
}

const TRAP_BRKPT: i32 = 1;
const TRAP_TRACE: i32 = 2;
/// Ptrace-report int3 stops carry SI_KERNEL on this kernel
/// (observed live), while the in-process signal frame names
/// the same breakpoint cause TRAP_BRKPT. Both are kernel
/// breakpoint conventions with RIP after the trap byte.
/// A signal another process sends cannot carry a positive
/// si_code (the kernel refuses `si_code >= 0` aimed at another
/// task), but a task's `rt_(tg)sigqueueinfo` aimed at itself
/// can carry any code, including SI_KERNEL. Positive codes
/// stay unforgeable here only because the pass-through gate
/// (`prepare_sigqueue_step`) admits self-queueing with exactly
/// `SI_QUEUE` and refuses every forged self-send by name.
/// A positive code is a fault or trap only on a fault-set number
/// (`recovery::is_fault_signal`); on any other number (SIGALRM
/// with SI_KERNEL from `setitimer`, SIGCHLD's `CLD_*`, an
/// `F_SETSIG` signal's `POLL_*`) it classifies `KernelAsync`.
const SI_KERNEL: i32 = 128;

fn is_breakpoint_cause(si_code: i32) -> bool {
    matches!(si_code, TRAP_BRKPT | SI_KERNEL)
}

/// Linux syscall-restart results visible at a ptrace
/// syscall-exit stop while a signal is pending
/// (`-ERESTARTSYS`, `-ERESTARTNOINTR`, `-ERESTARTNOHAND`,
/// `-ERESTART_RESTARTBLOCK`). The syscall has not completed
/// and would restart on resume; it must never be credited.
fn is_syscall_restart(rax: u64) -> bool {
    matches!(rax as i64, -512 | -513 | -514 | -516)
}

/// Classify one ptrace stop from wait status **and** siginfo
/// cause. `exact_exit_trap` is the caller-computed exactness
/// proof for the common-exit trap byte (PC-map entry is the
/// final `AllSaved` common-exit segment and `rip - 1` is its
/// exact start); it is only consulted for a kernel breakpoint
/// trap in the generated phase. User-sent SIGTRAP
/// (`si_code <= 0`) is asynchronous in every phase and never
/// completes a step, a syscall, or a dispatcher exit.
fn classify_stop(
    phase: Phase,
    sig: i32,
    event: i32,
    si: Option<(i32, i32)>,
    exact_exit_trap: bool,
) -> StopClass {
    if event != 0 {
        return StopClass::Unexpected;
    }
    if sig == (libc::SIGTRAP | 0x80) {
        return if matches!(phase, Phase::SyscallEntry | Phase::SyscallExit) {
            StopClass::SyscallStop
        } else {
            StopClass::Unexpected
        };
    }
    let Some((si_signo, si_code)) = si else {
        return StopClass::Unexpected;
    };
    if si_signo != sig {
        return StopClass::Unexpected;
    }
    if si_code <= 0 {
        // At syscall-exit the kernel orders the exit stop
        // before signal delivery on this substrate; an async
        // stop here cannot establish whether the syscall
        // completed, so it fails closed instead of guessing.
        return if phase == Phase::SyscallExit {
            StopClass::Unexpected
        } else {
            StopClass::Async
        };
    }
    if !crate::recovery::is_fault_signal(sig) {
        // A positive code on a number outside the fault set is
        // asynchronous too (same syscall-exit rule as above).
        return if phase == Phase::SyscallExit {
            StopClass::Unexpected
        } else {
            StopClass::KernelAsync
        };
    }
    match phase {
        Phase::Generated => {
            if sig == libc::SIGTRAP && is_breakpoint_cause(si_code) && exact_exit_trap {
                StopClass::ExitTrap
            } else if sig == libc::SIGTRAP && si_code == TRAP_TRACE {
                StopClass::Unexpected // no step was issued
            } else {
                StopClass::GeneratedFault
            }
        }
        Phase::OriginalStep => {
            if sig == libc::SIGTRAP && si_code == TRAP_TRACE {
                StopClass::StepComplete
            } else {
                StopClass::SourceFault
            }
        }
        // SI_KERNEL only: TRAP_BRKPT is a stepped
        // SYSCALL's code, and no trap flag is set on this path.
        Phase::OriginalBreakpoint(_) => {
            if sig == libc::SIGTRAP && si_code == SI_KERNEL {
                StopClass::BreakpointTrap
            } else {
                StopClass::SourceFault
            }
        }
        Phase::SyscallEntry => {
            if sig == libc::SIGTRAP {
                StopClass::Unexpected // not a syscall-enter stop
            } else {
                StopClass::SourceFault
            }
        }
        Phase::SyscallExit => StopClass::Unexpected,
    }
}

/// W3 provenance guard (I1-H H2b) for an asynchronous stop before
/// an original step at `guard_pc`: (g1) the stop's RIP is
/// `guard_pc`; (g2) every GPR equals the recorded pre-step copy;
/// (g3) RFLAGS equals it exactly. Shared by the `Async` and
/// `KernelAsync` arms of `step_original`.
fn w3_guard_holds(got: &GuestState, guard_pc: u64, recorded: &GuestState) -> bool {
    let rip_ok = got.rip == guard_pc;
    let gprs_ok = GuestState {
        rip: 0,
        rflags: 0,
        ..*got
    } == GuestState {
        rip: 0,
        rflags: 0,
        ..*recorded
    };
    let rflags_ok = got.rflags == recorded.rflags;
    rip_ok && gprs_ok && rflags_ok
}

/// Step by breakpoint for `step_original`: the int3 the jit plants at
/// a native step's successor. `JitPlantedBreakpoint`'s fields, and so
/// its constructor, are private to this module: only `plant` makes
/// one (and, in unit tests only, `fake_for_test`), so a breakpoint
/// phase without a plant is unrepresentable. The token is `Copy`
/// (`Phase` is), so it is not move-only; what makes reuse impossible
/// is its `serial`, stamped by the plant from the engine's counter and
/// accepted once (`judge_breakpoint_stop`). The text write is a
/// FOLL_FORCE `/proc/<pid>/mem` write, as `install_remote`'s:
/// `process_vm_writev` cannot write the r-x page.
mod planted {
    use crate::refuse::Refuse;
    use crate::tracee::{Errno, Tracee};

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(super) struct JitPlantedBreakpoint {
        planted_at: u64,
        saved_word: u64,
        word_addr: u64,
        serial: u64,
    }

    impl JitPlantedBreakpoint {
        /// The planted int3's address: the step's successor.
        pub(super) fn planted_at(&self) -> u64 {
            self.planted_at
        }

        /// The serial the plant stamped from the engine's counter.
        pub(super) fn serial(&self) -> u64 {
            self.serial
        }

        /// A token no plant made, for the breakpoint classifier's unit
        /// tests only: nothing is ever written with it.
        #[cfg(test)]
        pub(super) fn fake_for_test(planted_at: u64, serial: u64) -> JitPlantedBreakpoint {
            JitPlantedBreakpoint {
                planted_at,
                saved_word: 0,
                word_addr: planted_at & !7,
                serial,
            }
        }
    }

    /// Why `plant` made no token.
    pub(super) enum PlantError {
        /// Refused by name; the guest text is unchanged, or was put
        /// back and read back.
        Refused(Refuse),
        /// The text may still hold the int3 and could not be put back:
        /// the caller poisons the executable.
        Torn(Refuse),
    }

    fn refuse(operation: &'static str, errno: i32) -> Refuse {
        Refuse::RemoteSubstrate { operation, errno }
    }

    /// The successor precondition over one `/proc/<pid>/maps` text: the
    /// mapping that holds `addr` must be exactly `r-xp` (private,
    /// readable and executable, not writable). Each failure has its
    /// own name; a line this cannot parse fails closed.
    pub(super) fn successor_mapping(maps: &str, addr: u64) -> Result<(), &'static str> {
        let hex = |s: &str| u64::from_str_radix(s, 16).ok();
        for line in maps.lines() {
            let mut fields = line.split_whitespace();
            let range = fields.next().and_then(|r| r.split_once('-'));
            let (Some((lo, hi)), Some(perms)) = (range, fields.next()) else {
                return Err("parse child maps");
            };
            let (Some(lo), Some(hi)) = (hex(lo), hex(hi)) else {
                return Err("parse child maps");
            };
            if !(lo..hi).contains(&addr) {
                continue;
            }
            return match perms.as_bytes() {
                [_, _, _, b's'] => Err("native step successor in shared mapping"),
                [b'r', b'-', b'x', b'p'] => Ok(()),
                [_, _, b'x', b'p'] => Err("native step successor mapping not r-xp"),
                [_, _, _, b'p'] => Err("native step successor page not executable"),
                _ => Err("parse child maps"),
            };
        }
        Err("native step successor not mapped")
    }

    fn read_word(t: &(impl Tracee + ?Sized), addr: u64) -> Result<u64, i32> {
        let mut word = [0u8; 8];
        t.read_mem(addr, &mut word).map_err(|Errno(errno)| errno)?;
        Ok(u64::from_le_bytes(word))
    }

    /// Check the successor mapping, peek the ALIGNED word
    /// holding `at` (so only an unmapped `at` itself fails the peek,
    /// never the last bytes of a mapping), patch the byte at `at` to
    /// 0xCC, write the word, read it back, and return the token stamped
    /// with `serial`. A failed write or readback puts the saved word
    /// back before refusing.
    pub(super) fn plant(
        t: &(impl Tracee + ?Sized),
        at: u64,
        serial: u64,
    ) -> Result<JitPlantedBreakpoint, PlantError> {
        let pid = t.pid();
        let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).map_err(|e| {
            PlantError::Refused(refuse("read child maps", e.raw_os_error().unwrap_or(0)))
        })?;
        successor_mapping(&maps, at).map_err(|op| PlantError::Refused(refuse(op, 0)))?;
        let word_addr = at & !7;
        let saved_word = read_word(t, word_addr).map_err(|errno| {
            PlantError::Refused(refuse("native step successor not mapped", errno))
        })?;
        let mut bytes = saved_word.to_le_bytes();
        bytes[(at - word_addr) as usize] = 0xcc;
        let patched = u64::from_le_bytes(bytes);
        let token = JitPlantedBreakpoint {
            planted_at: at,
            saved_word,
            word_addr,
            serial,
        };
        // The int3 goes through the tracee's code write (W1 K1'), so the
        // checked seam sees it like every other write.
        let failed = match t.write_code(word_addr, &bytes) {
            Err(Errno(errno)) => Some(refuse("native step breakpoint write failed", errno)),
            Ok(()) if read_word(t, word_addr) != Ok(patched) => {
                Some(refuse("native step breakpoint readback mismatch", 0))
            }
            Ok(()) => None,
        };
        match failed {
            None => Ok(token),
            Some(r) => Err(match restore(t, &token) {
                Ok(()) => PlantError::Refused(r),
                Err(torn) => PlantError::Torn(torn),
            }),
        }
    }

    /// Write the saved word back, then read it back.
    pub(super) fn restore(
        t: &(impl Tracee + ?Sized),
        token: &JitPlantedBreakpoint,
    ) -> Result<(), Refuse> {
        t.write_code(token.word_addr, &token.saved_word.to_le_bytes())
            .map_err(|Errno(errno)| refuse("breakpoint restore failed", errno))?;
        verify_restored(t, token)
    }

    /// The readback half of `restore`: the word must equal the saved
    /// one.
    pub(super) fn verify_restored(
        t: &(impl Tracee + ?Sized),
        token: &JitPlantedBreakpoint,
    ) -> Result<(), Refuse> {
        match read_word(t, token.word_addr) {
            Ok(word) if word == token.saved_word => Ok(()),
            Ok(_) => Err(refuse("breakpoint restore failed", 0)),
            Err(errno) => Err(refuse("breakpoint restore failed", errno)),
        }
    }
}

use planted::JitPlantedBreakpoint;

/// One breakpoint-phase stop as `step_original` read it: the wait
/// status's signal and event, the siginfo `(si_signo, si_code)`, and
/// the registers.
#[derive(Clone, Copy)]
struct BreakpointObs {
    sig: i32,
    event: i32,
    si: Option<(i32, i32)>,
    regs: libc::user_regs_struct,
}

/// What a breakpoint-phase stop is judged against: the state
/// `step_original` wrote (its `rip` is the instruction); the successor
/// the caller's own nondet term names (`exit_src + term.len`, never
/// the plant helper's address); and the W3 guard's comparands, which
/// only `perturb_w3_guard` moves off that state.
#[derive(Clone, Copy)]
struct PreStep {
    state: GuestState,
    successor: u64,
    guard_pc: u64,
    guard_state: GuestState,
}

/// What `step_original` does with one breakpoint-phase stop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BreakpointStop {
    /// Every check passed and the token's serial is now consumed; the
    /// instruction retired.
    Completed,
    /// A stop at the instruction with the pre-step state; it did not
    /// run. The class (`Async`, `KernelAsync` or
    /// `SourceFault`) whose existing handling applies.
    NotExecuted(StopClass),
    /// Every other stop: a named refusal.
    Refused(&'static str),
}

/// The breakpoint-phase acceptance, judged before the rewind. A
/// completion needs all of: SIGTRAP with `SI_KERNEL` (`classify_stop`);
/// the token planted at `pre.successor`; the token's serial equal to
/// `serial`, the next one
/// expected; RIP at the successor plus one (the RIP check on the trap
/// address minus one); and `orig_rax` -1. Accepting consumes the
/// serial (`serial` moves past it), so the same token presented again
/// refuses as "breakpoint token already consumed". Every other stop is
/// classified by its RIP: at the instruction with the pre-step state,
/// not executed; at the successor, retired then interrupted; at the
/// trap address, an unexpected siginfo; anywhere else, its class's
/// refusal.
fn judge_breakpoint_stop(
    serial: &core::cell::Cell<u64>,
    token: JitPlantedBreakpoint,
    obs: &BreakpointObs,
    pre: &PreStep,
) -> BreakpointStop {
    let phase = Phase::OriginalBreakpoint(token);
    let class = classify_stop(phase, obs.sig, obs.event, obs.si, false);
    let at = token.planted_at();
    let rip = obs.regs.rip;
    let got = regs_to_state(&obs.regs);
    let by_rip = |other: &'static str| {
        BreakpointStop::Refused(if rip == at {
            "native step interrupted after retirement"
        } else if rip == at.wrapping_add(1) {
            "breakpoint stop with unexpected siginfo"
        } else {
            other
        })
    };
    match class {
        StopClass::BreakpointTrap => {
            if at != pre.successor {
                BreakpointStop::Refused("original step: breakpoint token not at the successor")
            } else if token.serial() < serial.get() {
                BreakpointStop::Refused("breakpoint token already consumed")
            } else if token.serial() != serial.get() {
                BreakpointStop::Refused("breakpoint token serial not expected")
            } else if rip != at.wrapping_add(1) {
                BreakpointStop::Refused("original step: rip not at successor")
            } else if obs.regs.orig_rax != u64::MAX {
                BreakpointStop::Refused("breakpoint stop: orig_rax not -1")
            } else {
                serial.set(serial.get() + 1);
                BreakpointStop::Completed
            }
        }
        StopClass::Async | StopClass::KernelAsync => {
            if w3_guard_holds(&got, pre.guard_pc, &pre.guard_state) {
                BreakpointStop::NotExecuted(class)
            } else {
                by_rip("original step: signal stop not at the pre-step state")
            }
        }
        StopClass::SourceFault => {
            if w3_guard_holds(&got, pre.state.rip, &pre.state) {
                BreakpointStop::NotExecuted(class)
            } else {
                by_rip("unexpected original-step stop provenance")
            }
        }
        _ => BreakpointStop::Refused("unexpected original-step stop provenance"),
    }
}

/// Restores a planted breakpoint on every exit path of `step_original`:
/// `finish` before the stop is acted on, and
/// `Drop` on an early return or an unwind. A failed restore poisons the
/// executable, so the guest is never resumed on a torn text.
struct BreakpointScope<'a, T: Tracee> {
    exe: &'a RemoteExecutable<T>,
    token: JitPlantedBreakpoint,
    armed: bool,
}

impl<T: Tracee> BreakpointScope<'_, T> {
    /// Restore and read back, once; a failure poisons the executable
    /// and refuses as "breakpoint restore failed".
    fn finish(&mut self) -> Result<(), RunError> {
        self.armed = false;
        #[cfg(feature = "test-seams")]
        let restored = if self.exe.skip_breakpoint_restore {
            planted::verify_restored(&self.exe.guard.tracee, &self.token)
        } else {
            planted::restore(&self.exe.guard.tracee, &self.token)
        };
        #[cfg(not(feature = "test-seams"))]
        let restored = planted::restore(&self.exe.guard.tracee, &self.token);
        restored.map_err(|r| {
            self.exe.poisoned.set(true);
            RunError::from(r)
        })
    }

    /// The guest ended at this stop and the wait reaped it. It is
    /// single-threaded (thread creation is refused), so the planted
    /// text went with its only task: nothing is left to restore.
    fn reaped(&mut self) {
        self.armed = false;
    }
}

impl<T: Tracee> Drop for BreakpointScope<'_, T> {
    /// After an ECHILD (the custody `Retired`) or a reap, the checked
    /// seam refuses the restore's write with no request at all, so the
    /// executable is poisoned and nothing is written into a pid that may
    /// be reused (W1 K1').
    fn drop(&mut self) {
        if self.armed && planted::restore(&self.exe.guard.tracee, &self.token).is_err() {
            self.exe.poisoned.set(true);
        }
    }
}

/// Resume entry for an asynchronous stop at generated PC
/// `gen_pc` recovered to source PC `src`: `Some(None)` =
/// block-start entry through the block index,
/// `Some(Some(gen))` = exact mid-block re-entry, `None` =
/// not resumable (the recovered stop stays a named fault).
///
/// Generated PCs with no PC-map entry (recovered src 0) are
/// never resumable. A common-exit stop (I1-H H2b, W1) is
/// resumable only for the exit kinds whose source state
/// recovery makes exact: RETURN, SYSCALL and NONDET resume at
/// `exit_src` (the terminator has not run; the exit stub's
/// pristine entry, or the block index, re-runs it once), and
/// POLL resumes at its block start. INDIRECT (refused right
/// after the exit anyway), 0 and unknown kinds keep the named
/// refusal: every `jmp CommonExit` follows a stub that has
/// just written its kind, so the last two are unreachable.
fn resume_gen(t: &Translation, gen_pc: u64, src: u64, kind: u64) -> Option<Option<u64>> {
    let entry = t.pcmap.lookup(gen_pc)?;
    if matches!(entry.recovery, MapRecovery::CommonExit { .. })
        && !matches!(
            kind,
            exit_kind::RETURN | exit_kind::SYSCALL | exit_kind::NONDET | exit_kind::POLL
        )
    {
        return None;
    }
    src_resume_entry(t, src)
}

/// Resume entry for source PC `src`: the block index when
/// `src` is a block start, else the exact mid-block re-entry
/// from `gen_for_midblock`, else `None`. The block index is
/// checked first, like `sigreturn_resume` does.
fn src_resume_entry(t: &Translation, src: u64) -> Option<Option<u64>> {
    if t.block_gen.contains_key(&src) {
        return Some(None);
    }
    gen_for_midblock(t, src).map(Some)
}

/// Generated entry that re-executes exactly the source
/// instruction at `src` from its pre-insn state, for a
/// mid-block resume: a copied insn start, a pristine direct
/// call sequence start, or a pristine exit-stub start.
/// Block starts are served by `block_gen` and return `None`
/// here only in the sense that callers check those first;
/// machinery interiors have no exact re-entry and miss.
fn gen_for_midblock(t: &Translation, src: u64) -> Option<u64> {
    t.pcmap.entries().iter().find_map(|e| match e.recovery {
        MapRecovery::Copied if e.src_pc == src => Some(e.gen_start),
        MapRecovery::Call {
            call_pc,
            stage: CallStage::Pristine,
            ..
        } if call_pc == src => Some(e.gen_start),
        MapRecovery::ExitStub {
            stage: ExitStage::Pristine,
        } if e.src_pc == src => Some(e.gen_start),
        _ => None,
    })
}

/// Rewrite the pending signal's `si_addr` (offset 16 in the
/// kernel `siginfo` layout) via `PTRACE_SETSIGINFO`, for
/// instruction-address faults whose generated address must
/// be presented in source form. All other siginfo words are
/// preserved byte-for-byte from the kernel's own record.
fn set_siginfo_addr(t: &(impl Tracee + ?Sized), addr: u64) -> Result<(), Refuse> {
    let mut info = get_siginfo(t)?;
    let bytes = crate::r#unsafe::siginfo_as_bytes_mut(&mut info);
    bytes[16..24].copy_from_slice(&addr.to_le_bytes());
    t.set_siginfo(&info).map_err(seam_err("PTRACE_SETSIGINFO"))
}

/// Siginfo cause for a stop, as `(si_signo, si_code, si_addr)`.
/// Syscall stops carry no siginfo and return `None` by design;
/// any other stop without retrievable siginfo also returns
/// `None` and classifies `Unexpected` (fail closed).
fn stop_siginfo(t: &(impl Tracee + ?Sized), sig: i32) -> Option<(i32, i32, u64)> {
    if sig == (libc::SIGTRAP | 0x80) {
        return None;
    }
    let info = get_siginfo(t).ok()?;
    let addr = crate::r#unsafe::siginfo_addr(&info);
    Some((info.si_signo, info.si_code, addr))
}

/// Custody of the traced thread: the tracee every
/// request goes through, behind the checked seam ([`Checked`]), and,
/// for a child this executable spawned, the owned child. Custody itself
/// can neither kill nor reap. A spawned child (`owned: Some`) ends when
/// the custody drops, on every path (success, refusal, fault or
/// substrate error), as the one decision `owned::cleanup` over the
/// seam's state says, so no early return can leak a process. An
/// attached custody (`attach_inner`, `owned: None`) is never killed,
/// reaped, resumed or waited on by its drop, and its caller owns the
/// process.
pub(crate) struct Custody<T> {
    /// The thread as the tracee seam reaches it, through the checked
    /// seam: no request can go around its state.
    pub(crate) tracee: Checked<T>,
    /// The child this executable spawned; `None` for an attached
    /// tracee, and after the engine's own wait reaped an ended guest
    /// (`OwnedChild::release_reaped`).
    pub(crate) owned: Option<OwnedChild>,
}

#[cfg(any(test, feature = "test-seams"))]
impl<T> Custody<T> {
    /// Custody of a tracee the caller owns: nothing in it can kill,
    /// reap or wait on the process.
    fn attached(tracee: T) -> Custody<T> {
        Custody {
            tracee: Checked::new(tracee),
            owned: None,
        }
    }
}

impl<T> Drop for Custody<T> {
    /// The owned child ends as the seam's state decides (the one
    /// cleanup decision); an attached custody owns none and makes no request.
    fn drop(&mut self) {
        if let Some(owned) = self.owned.take() {
            owned.finish(crate::owned::cleanup(self.tracee.state()));
        }
    }
}

/// Test seam (I1-H H1): deterministic signal arrival at a
/// generated PC. One hardware execute breakpoint (DR0, local
/// enable in DR7) is armed at `gen_pc` for the run; on its
/// `hit`-th execution the tracer disarms it, clears the RF flag
/// the breakpoint left in RFLAGS, sends `sig` to its own traced
/// child, and resumes, so the kernel presents that signal's
/// delivery stop exactly at `gen_pc` before the instruction
/// there executes. No trace flag is used, so nothing can leak
/// into spilled guest flags. Earlier hits only resume (with RF
/// set, so the instruction runs once without re-trapping).
#[cfg(feature = "test-seams")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArrivalSeam {
    pub gen_pc: u64,
    pub hit: u64,
    pub sig: i32,
}

/// Test seam (I1-H H2b, W3 provenance guard): perturb one
/// comparand of `step_original`'s guard, never the child's
/// registers. A real stop can never fail the guard (the kernel
/// dequeues the step's synchronous SIGTRAP ahead of any
/// asynchronous signal), so only this seam can show that each
/// conjunct refuses by name.
#[cfg(feature = "test-seams")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum W3Perturb {
    /// The PC the stop's RIP is compared against.
    Pc,
    /// One GPR (rbx) of the recorded pre-step copy.
    Gpr,
    /// RFLAGS (CF) of the recorded pre-step copy.
    Rflags,
    /// The `orig_rax` value g4 expects of a W3s stop (I1-H H2d).
    OrigRax,
}

/// Which steps a [`StepPlan`] signals before (I1-H H2d).
#[cfg(feature = "test-seams")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StepKind {
    /// Original `cpuid` steps (the NONDET arm).
    Cpuid,
    /// Guest `syscall` steps of the SYSCALL arm (never the sigreturn
    /// interception's own stepping).
    Syscall,
}

/// Test seam state (I1-H H2c, H2d): signals to send before the steps
/// of one kind at one frame depth. `per_step[0]` is how many are
/// still to be sent before attempts at the current step; the front
/// pops when that step makes progress (`cpuid` done; a syscall's enter
/// stop), or when a sigreturn pop truncates its depth while it is
/// marked attempted (the abandoned step of a resume-RIP skip).
#[cfg(feature = "test-seams")]
#[derive(Debug)]
struct StepPlan {
    kind: StepKind,
    depth: usize,
    sig: i32,
    per_step: std::collections::VecDeque<u32>,
    attempted: bool,
}

/// Which call site delivered a signal (I1-H H2d delivery log).
#[cfg(feature = "test-seams")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliveryClass {
    /// A generated-phase stop (the Async arm).
    Generated,
    /// Before an original `cpuid` step (W3).
    OriginalStep,
    /// Before a `syscall` entered the kernel (W3s).
    EntryInterrupted,
    /// At a syscall's exit stop with a restart code (I1-G2).
    SyscallExit,
}

/// One delivery as the log records it: its call site, signal, the
/// source instruction's PC and RAX at the stop.
#[cfg(feature = "test-seams")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeliveryRecord {
    pub class: DeliveryClass,
    pub signum: i32,
    pub src_pc: u64,
    pub raw_rax: u64,
    /// `sigaction_finishes` when this delivery was made (the FX3
    /// counts "at the interrupted delivery").
    pub sigaction_finishes: u64,
}

/// One genuine delivery made from a generated-phase stop,
/// recorded by the test seam (records only).
#[cfg(feature = "test-seams")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SeamDelivery {
    pub signum: i32,
    pub gen_pc: u64,
    /// The recovered source state's PC and the retired totals
    /// before it, as the frame was built.
    pub src_pc: u64,
    pub instructions: u64,
    pub branches: u64,
}

/// One arrival-breakpoint hit as recovery names it (I1-H H2):
/// the source state an asynchronous arrival at that generated
/// PC, at that hit, recovers to (the same `recover` call the
/// arrival itself takes), and the exit kind the dispatcher data
/// holds there (meaningful in the common exit).
#[cfg(feature = "test-seams")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SeamHit {
    pub src_pc: u64,
    pub instructions: u64,
    pub branches: u64,
    pub exit_kind: u64,
}

/// What the test seams observed during the last run.
#[cfg(feature = "test-seams")]
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ArrivalReport {
    /// Arrival breakpoint hits, firing hit included.
    pub hits: u64,
    /// The arrival signal was sent.
    pub sent: bool,
    /// RFLAGS.RF as the kernel left it at each hit, in order.
    pub rf_at_hits: Vec<bool>,
    /// Recovery at each hit, in order (firing hit included).
    pub hit_stops: Vec<SeamHit>,
    /// Every delivery from a generated-phase stop, in order.
    pub deliveries: Vec<SeamDelivery>,
    /// POLL-kind dispatcher exits that did not stop the run.
    pub poll_exits: u64,
    /// Of those, the ones after the last intercepted sigreturn.
    pub poll_exits_after_sigreturn: u64,
    /// Every delivery, from every call site, in order (I1-H H2d).
    pub delivery_log: Vec<DeliveryRecord>,
    /// Frames popped by the sigreturn interception (I1-H H2d).
    pub sigreturn_pops: u64,
    /// Completed `rt_sigaction` steps (`finish_sigaction_step`).
    pub sigaction_finishes: u64,
    /// The staged scratch bytes read back right after each restore,
    /// when the canary seam is on (I1-H H2d).
    pub scratch_after_cleanup: Vec<Vec<u8>>,
    /// `si_code` rewrites the kgen seam made, each counted only
    /// after its readback matched (H3k; see `set_kgen_seam_for_test`).
    pub kgen_rewrites: u64,
    /// Ordinary signal-delivery stops seen at the five provenance
    /// sites, in order, with the code the classifier then read (H3k).
    pub siginfo_seen: Vec<SeenSiginfo>,
    /// One record per guest `syscall` step, taken at its entry stop
    /// (H3k): no generated code runs inside a stepped call, so the
    /// poll-exit count there is also the count when the call returns.
    pub syscall_marks: Vec<SyscallMark>,
}

/// The provenance site an ordinary signal-delivery stop reached
/// (H3k observation log).
#[cfg(feature = "test-seams")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SeenSite {
    /// A stop while generated code ran.
    Generated,
    /// Before an original `cpuid` step.
    OriginalStep,
    /// During a guest `syscall` step (entry or exit phase).
    SyscallStep,
    /// The delivery stop after an interrupted syscall's exit (I1-G2).
    RestartExit,
    /// The executor's signal stub (frame setup, back to back).
    Stub,
}

/// One ordinary signal-delivery stop as the classifier saw it:
/// `si_signo`, `si_code` and the siginfo words at offsets 16 and 24
/// (`si_pid`/`si_uid` and `si_status` for SIGCHLD; `si_band` and
/// `si_fd` for a `POLL_*` signal).
#[cfg(feature = "test-seams")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SeenSiginfo {
    pub site: SeenSite,
    pub signo: i32,
    pub code: i32,
    pub word16: u64,
    pub word24: u64,
}

/// One guest `syscall` step at its entry stop: the call number
/// (`orig_rax`), its first argument, and the run's poll exits so far.
#[cfg(feature = "test-seams")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SyscallMark {
    pub nr: u64,
    pub rdi: u64,
    pub poll_exits: u64,
}

#[cfg(feature = "test-seams")]
fn poke_debugreg(t: &(impl Tracee + ?Sized), n: usize, value: u64) -> Result<(), Refuse> {
    t.set_debugreg(n, value)
        .map_err(seam_err("PTRACE_POKEUSER debug register"))
}

#[cfg(feature = "test-seams")]
fn peek_debugreg(t: &(impl Tracee + ?Sized), n: usize) -> Option<u64> {
    t.get_debugreg(n).ok()
}

/// DR7 local-enable bit for DR0 (execute, length 1: RW0 and
/// LEN0 both zero).
#[cfg(feature = "test-seams")]
const DR7_L0: u64 = 1;
/// RFLAGS.RF: suppresses an instruction breakpoint for one
/// instruction.
#[cfg(feature = "test-seams")]
const RFLAGS_RF: u64 = 0x1_0000;
/// `si_code` of a hardware-breakpoint SIGTRAP.
#[cfg(feature = "test-seams")]
const TRAP_HWBKPT: i32 = 4;

/// Clears DR7 then DR0 on every exit path of a run that armed
/// the arrival breakpoint: success, refusal, fault, substrate
/// error, and panic unwinding. Errors are ignored (a child that
/// already ended has no debug registers left to clear).
#[cfg(feature = "test-seams")]
struct DebugRegGuard<'a, T: Tracee> {
    tracee: &'a T,
}

#[cfg(feature = "test-seams")]
impl<T: Tracee> Drop for DebugRegGuard<'_, T> {
    fn drop(&mut self) {
        let _ = poke_debugreg(self.tracee, 7, 0);
        let _ = poke_debugreg(self.tracee, 0, 0);
    }
}

/// The test-seam state of one [`RemoteExecutable`] (test seams only).
/// Every field is inert until a `*_for_test` setter, or
/// `force_install_failure_after`, sets it; `Default` is that inert
/// state, which every constructor starts from.
#[cfg(feature = "test-seams")]
#[derive(Default)]
struct Seams {
    /// Test seam, inert unless set: see
    /// `set_pre_redirected_step_signal_for_test` (one-shot: taken
    /// by the first redirected step).
    pre_redirected_step_signal: core::cell::Cell<Option<i32>>,
    /// Test seams, inert unless set: see
    /// `set_pre_original_step_plan_for_test` (the one-shot
    /// `set_pre_original_step_signal_for_test` is the plan [1])
    /// and `set_arrival_for_test`.
    step_plans: core::cell::RefCell<Vec<StepPlan>>,
    /// The frame depth of the step being attempted (I1-H H2d seams).
    seam_depth: core::cell::Cell<usize>,
    /// `(depth, index, sig)`: signals to send at SYSCALL-arm enter
    /// stops (I1-H H2d), and the enter stops seen per depth this run.
    enter_stop_signals: core::cell::RefCell<Vec<(usize, usize, i32)>>,
    enter_stops: core::cell::RefCell<Vec<usize>>,
    /// Fill the scratch with this byte before staging and read it back
    /// after each restore (I1-H H2d).
    scratch_canary: Option<u8>,
    /// Fail the staged-scratch restore after a step that ended
    /// `EntryInterrupted` (I1-H H2d).
    fail_scratch_restore: bool,
    arrival: Option<ArrivalSeam>,
    arrival_report: std::cell::RefCell<ArrivalReport>,
    poll_budget: Option<u64>,
    /// Test seam, inert unless set: see
    /// `set_nspid_status_for_test`.
    nspid_status_override: Option<String>,
    /// Test seam, inert unless set: see
    /// `set_zero_raw_poll_at_restore_for_test`.
    zero_raw_poll_at_restore: bool,
    /// Test seam, inert unless set: see
    /// `set_w3_guard_perturb_for_test`.
    w3_guard_perturb: Option<W3Perturb>,
    /// Test seam, inert unless set: see `set_kgen_seam_for_test`.
    kgen_seam: core::cell::Cell<Option<(i32, u32)>>,
    /// Test seam, one-shot: see `force_install_failure_after`.
    install_failure_after: core::cell::Cell<Option<usize>>,
}

/// A prepared remote direct-block executable over the tracee `T`.
/// Dropping one that spawned its child kills and reaps that child on
/// every path (its custody's owned child); one over an attached
/// tracee never kills, reaps or waits.
pub struct RemoteExecutable<T: Tracee = PtraceTracee> {
    guard: Custody<T>,
    info: RemoteChildInfo,
    translation: Option<Translation>,
    profile: CountProfile,
    registry: SignalRegistry,
    /// Every test seam's state (test seams only).
    #[cfg(feature = "test-seams")]
    seams: Seams,
    /// The translation carries budget stubs (`prepare_budgeted`).
    rcb_budget: bool,
    /// The budget run in progress, if any (`run_budgeted`).
    budget_run: Option<BudgetRun>,
    /// `PTRACE_SINGLESTEP` requests made since the last budget run
    /// started (witness W2; see `single_steps_for_test`).
    #[cfg(feature = "test-seams")]
    single_steps: core::cell::Cell<u64>,
    /// Original-step ATTEMPTS, in every build (W1 I11):
    /// `step_original` counts one after its plant and before its resume
    /// request, so a step that is refused or interrupted later is still
    /// counted. A landing with a nonzero count is `landed.stepped` and
    /// earns no credit. Distinct from `breakpoint_steps`, which counts
    /// accepted completions (test seams). Reset with the W2 witnesses.
    original_step_attempts: core::cell::Cell<u64>,
    /// Original instructions run to a planted int3 and accepted
    /// (`step_original`) since the last budget run
    /// started (witness W2; see `breakpoint_steps_for_test`).
    #[cfg(feature = "test-seams")]
    breakpoint_steps: core::cell::Cell<u64>,
    /// The serial the next accepted breakpoint token must carry: the
    /// plant stamps it on the token, and an accepted stop moves it on,
    /// so a token is accepted at most once (`judge_breakpoint_stop`).
    expected_breakpoint_serial: core::cell::Cell<u64>,
    /// Test seam, inert unless set: see
    /// `set_breakpoint_rip_offset_for_test`.
    #[cfg(feature = "test-seams")]
    breakpoint_rip_offset: Option<u64>,
    /// Test seam, inert unless set: see
    /// `set_skip_breakpoint_restore_for_test`.
    #[cfg(feature = "test-seams")]
    skip_breakpoint_restore: bool,
    /// The admitted region and entry, kept for P1b.1 closure
    /// retranslation (`None` until prepared).
    region: Option<RegionFacts>,
    entry: u64,
    /// The sorted root set the live translation was made from.
    roots: BTreeSet<u64>,
    /// Successful retranslations (`retranslations()` test seam).
    retranslations: u64,
    /// Code writes (the tracee's `write_code`, by default a
    /// `/proc/<pid>/mem` write) made by P1b.1 installs
    /// (`proc_mem_writes()` test seam).
    proc_mem_writes: core::cell::Cell<u64>,
    /// An install's code write failed (and may have written part of a
    /// new image), so the arena may be torn: every later run refuses by
    /// name and the guest is never resumed on it.
    poisoned: core::cell::Cell<bool>,
}

impl RemoteExecutable<PtraceTracee> {
    pub fn spawn_named(child_bin: &std::path::Path, fixture_name: &str) -> Result<Self, Refuse> {
        Self::spawn(child_bin, vec![fixture_name.to_string()])
    }

    /// Spawn with the named signals blocked in the child from
    /// the start (a legitimate guest initial mask): queued
    /// signals then stay pending until a poll exit observes
    /// them, which is how tests arrange a genuine poll-boundary
    /// stop deterministically.
    pub fn spawn_named_with_blocked(
        child_bin: &std::path::Path,
        fixture_name: &str,
        blocked: &[i32],
    ) -> Result<Self, Refuse> {
        let list: Vec<String> = blocked.iter().map(i32::to_string).collect();
        let exe = Self::spawn(
            child_bin,
            vec![
                fixture_name.to_string(),
                format!("block:{}", list.join(",")),
            ],
        )?;
        Self::verify_initial_blocked(&exe.registry, blocked)?;
        Ok(exe)
    }

    /// The mirror mask was seeded from the child's actual
    /// SigBlk at spawn; a requested signal the child could
    /// not actually block (e.g. glibc-reserved 32/33, or
    /// SIGKILL/SIGSTOP) is refused by name here instead of
    /// being replayed into the mirror as if honored.
    fn verify_initial_blocked(registry: &SignalRegistry, blocked: &[i32]) -> Result<(), Refuse> {
        let mut requested: u64 = 0;
        for &sig in blocked {
            if (1..=64).contains(&sig) {
                requested |= 1u64 << (sig - 1);
            } else {
                return Err(Refuse::RemoteSubstrate {
                    operation: "initial blocked signal out of range",
                    errno: 0,
                });
            }
        }
        if registry.mask & requested != requested {
            return Err(Refuse::RemoteSubstrate {
                operation: "initial blocked mask not honored",
                errno: 0,
            });
        }
        Ok(())
    }

    pub fn spawn_bytes(child_bin: &std::path::Path, bytes: &[u8]) -> Result<Self, Refuse> {
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        Self::spawn(child_bin, vec![format!("hex:{hex}")])
    }

    /// `spawn_bytes` with the named signals blocked in the
    /// child from the start, for deterministic I1-D delivery:
    /// a signal sent before the run stays pending until the
    /// guest itself unblocks it after installing its handler.
    pub fn spawn_bytes_with_blocked(
        child_bin: &std::path::Path,
        bytes: &[u8],
        blocked: &[i32],
    ) -> Result<Self, Refuse> {
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let list: Vec<String> = blocked.iter().map(i32::to_string).collect();
        let exe = Self::spawn(
            child_bin,
            vec![format!("hex:{hex}"), format!("block:{}", list.join(","))],
        )?;
        Self::verify_initial_blocked(&exe.registry, blocked)?;
        Ok(exe)
    }

    /// Spawn with the child's destination buffer backed by an
    /// explicit two-page guarded allocation (usable tail plus
    /// an inaccessible second page), for partial-input tests
    /// that must prove an exact readable byte count.
    pub fn spawn_bytes_guarded(child_bin: &std::path::Path, bytes: &[u8]) -> Result<Self, Refuse> {
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        Self::spawn(
            child_bin,
            vec![format!("hex:{hex}"), "guarded-dst".to_string()],
        )
    }

    /// Test seam (H3k): [`Self::spawn_bytes_with_blocked`] plus the
    /// child's test-only setup arguments (`sigchld-helper`,
    /// `fsetsig:<signo>`, `itimer-real-us:<us>`; see the remote
    /// child). They follow the block slot, which carries an empty
    /// `block:` when `blocked` is empty. A child that exits with a
    /// setup status (80-89) before its handshake is refused with the
    /// step's name, from the wait status its owned child (`OwnedChild`)
    /// reaped when it dropped.
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn spawn_bytes_with_args_for_test(
        child_bin: &std::path::Path,
        bytes: &[u8],
        blocked: &[i32],
        extra: &[&str],
    ) -> Result<Self, Refuse> {
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let list: Vec<String> = blocked.iter().map(i32::to_string).collect();
        let mut args = vec![format!("hex:{hex}"), format!("block:{}", list.join(","))];
        args.extend(extra.iter().map(|a| a.to_string()));
        LAST_REAP.with(|c| c.set(None));
        let exe = match Self::spawn(child_bin, args) {
            Ok(exe) => exe,
            Err(e) => {
                let step = LAST_REAP
                    .with(|c| c.take())
                    .filter(|&(_, st)| libc::WIFEXITED(st))
                    .and_then(|(_, st)| setup_step(libc::WEXITSTATUS(st)));
                return Err(step.map_or(e, |operation| Refuse::RemoteSubstrate {
                    operation,
                    errno: 0,
                }));
            }
        };
        Self::verify_initial_blocked(&exe.registry, blocked)?;
        Ok(exe)
    }

    fn spawn(child_bin: &std::path::Path, spawn_args: Vec<String>) -> Result<Self, Refuse> {
        let child = Command::new(child_bin)
            .args(&spawn_args)
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|_| remote_err("spawn remote child"))?;
        let pid = child.id() as i32;
        // A reused pid must not inherit an earlier child's
        // recorded writes.
        #[cfg(feature = "test-seams")]
        TRACER_WRITES
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|w| w.0 != pid);
        let owned = OwnedChild::new(child).map_err(|Errno(errno)| Refuse::RemoteSubstrate {
            operation: "owned child: open its pidfd",
            errno,
        })?;
        let mut guard = Custody {
            tracee: Checked::new(PtraceTracee::new(pid)),
            owned: Some(owned),
        };
        let mut raw = [0u8; 56];
        let mut dump = [0u8; 65 * 32];
        {
            let out =
                guard
                    .owned
                    .as_mut()
                    .and_then(|o| o.stdout())
                    .ok_or(Refuse::RemoteSubstrate {
                        operation: "remote child stdout",
                        errno: 0,
                    })?;
            out.read_exact(&mut raw)
                .map_err(|_| Refuse::RemoteSubstrate {
                    operation: "read remote child setup",
                    errno: std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
                })?;
            out.read_exact(&mut dump)
                .map_err(|_| Refuse::RemoteSubstrate {
                    operation: "read remote child action dump",
                    errno: std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
                })?;
        }
        let info = RemoteChildInfo::from_bytes(&raw);
        // Seed every action from the child's kernel answers
        // verbatim, before the initial stop is serviced. No
        // action word is invented by the tracer.
        let mut seeded_actions = [GuestAction::default(); 65];
        for (sig, slot) in seeded_actions.iter_mut().enumerate().skip(1) {
            let w = |word: usize| {
                let o = sig * 32 + word * 8;
                u64::from_le_bytes(dump[o..o + 8].try_into().unwrap())
            };
            *slot = GuestAction {
                handler: w(0),
                flags: w(1),
                restorer: w(2),
                sa_mask: w(3),
            };
        }
        Self::finish_initial_stop(&guard)?;
        // Seed the mirror mask from the stopped child's actual
        // kernel state, never from the request that produced it.
        let mut registry = SignalRegistry {
            actions: seeded_actions,
            ..SignalRegistry::default()
        };
        registry.set_mask(read_sigblk(pid)?);
        Ok(Self::with_custody(guard, info, registry))
    }

    pub(crate) fn finish_initial_stop(guard: &Custody<PtraceTracee>) -> Result<(), Refuse> {
        let status = wait_stop(&guard.tracee)?;
        if !libc::WIFSTOPPED(status) || libc::WSTOPSIG(status) != libc::SIGTRAP {
            return Err(Refuse::RemoteSubstrate {
                operation: "remote child initial stop",
                errno: 0,
            });
        }
        // OWNED_PTRACE_OPTIONS: syscall stops distinguishable from plain
        // traps, and kernel kill-on-tracer-exit (see the constant).
        guard
            .tracee
            .set_options(OWNED_PTRACE_OPTIONS)
            .map_err(seam_err("PTRACE_SETOPTIONS"))?;
        Ok(())
    }
}

impl<T: Tracee> RemoteExecutable<T> {
    /// An unprepared executable over `guard`: the state `spawn` and
    /// `attach_inner` both start from (no translation, every counter
    /// 0, not poisoned, every test seam inert).
    fn with_custody(guard: Custody<T>, info: RemoteChildInfo, registry: SignalRegistry) -> Self {
        RemoteExecutable {
            guard,
            info,
            translation: None,
            profile: CountProfile::BranchesAndInstructions,
            registry,
            #[cfg(feature = "test-seams")]
            seams: Seams::default(),
            rcb_budget: false,
            budget_run: None,
            #[cfg(feature = "test-seams")]
            single_steps: core::cell::Cell::new(0),
            original_step_attempts: core::cell::Cell::new(0),
            #[cfg(feature = "test-seams")]
            breakpoint_steps: core::cell::Cell::new(0),
            expected_breakpoint_serial: core::cell::Cell::new(0),
            #[cfg(feature = "test-seams")]
            breakpoint_rip_offset: None,
            #[cfg(feature = "test-seams")]
            skip_breakpoint_restore: false,
            region: None,
            entry: 0,
            roots: BTreeSet::new(),
            retranslations: 0,
            proc_mem_writes: core::cell::Cell::new(0),
            poisoned: core::cell::Cell::new(false),
        }
    }

    pub fn info(&self) -> RemoteChildInfo {
        self.info
    }

    /// Tracer mirror of the guest's kernel-owned signal
    /// registry (see module docs for the ownership rules).
    pub fn registry(&self) -> &SignalRegistry {
        &self.registry
    }

    /// Identify which registry state (if any) a stepped
    /// syscall must have reconciled from post-call kernel
    /// readback, from registers alone at the generated
    /// common-exit stop (before stepping). No guest memory is
    /// read here: an unreadable guest argument must reach the
    /// kernel and produce the guest's own errno, never an
    /// observer refusal.
    fn observe_syscall_entry(&self, nr: u32, _state: &GuestState) -> SyscallObs {
        match nr {
            x if x == libc::SYS_rt_sigprocmask as u32 => SyscallObs::Sigprocmask,
            x if x == libc::SYS_sigaltstack as u32 => SyscallObs::Sigaltstack,
            _ => SyscallObs::None,
        }
    }

    /// Prepare one stepped `rt_sigaction` (I1-D). A readable
    /// custom-handler act is copied to tracer scratch with
    /// only its handler word replaced by the common stub, so
    /// the kernel disposition traps to this dispatcher while
    /// flags/restorer/mask stay guest-genuine; guest act
    /// memory is never written. An unreadable act prepares no
    /// copy and steps genuinely (kernel `EFAULT`). A source
    /// handler equal to the stub address cannot be told apart
    /// from the stub on readback and is refused by name before
    /// anything steps.
    fn prepare_sigaction_step(&self, state: &GuestState) -> Result<SigactionStep, Refuse> {
        let sig = state.rdi as i32;
        let mut step = SigactionStep {
            sig,
            oldact_addr: state.rdx,
            prev_visible: self.registry.action(sig),
            requested: None,
            step_rsi: None,
            saved_scratch: None,
        };
        if state.rsi == 0 {
            return Ok(step);
        }
        let mut raw = [0u8; 32];
        if let Err(e) = read_mem(&self.guard.tracee, state.rsi, &mut raw) {
            // EFAULT: an unmapped `act`, which the guest's own call meets
            // natively too (it returns EFAULT), so it runs unmirrored as
            // before. Any other errno is the tracer's failure: refused by
            // name before the guest's call can run.
            return match mem_err(e, "sigaction pre-step: read the guest's new action") {
                MemErr::Fault => Ok(step),
                MemErr::Refuse(r) => Err(r),
            };
        }
        let handler = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        if handler <= 1 {
            return Ok(step);
        }
        if handler == self.signal_stub_addr() {
            return Err(Refuse::RemoteSubstrate {
                operation: "guest handler aliases signal stub",
                errno: 0,
            });
        }
        let scratch = self.scratch_addr();
        #[cfg(feature = "test-seams")]
        if let Some(c) = self.seams.scratch_canary {
            write_mem(&self.guard.tracee, scratch, &[c; 32])?;
        }
        let mut saved = [0u8; 32];
        read_mem(&self.guard.tracee, scratch, &mut saved)?;
        raw[0..8].copy_from_slice(&self.signal_stub_addr().to_le_bytes());
        write_mem(&self.guard.tracee, scratch, &raw)?;
        step.requested = Some(handler);
        step.step_rsi = Some(scratch);
        step.saved_scratch = Some(saved);
        Ok(step)
    }

    /// The traced child's own pid exactly as its kernel
    /// compares it (`task_pid_vnr(current)`), proven equal to
    /// the tracer's view: `/proc/<pid>/status` `NSpid` must list
    /// exactly one pid, ours. Any other shape (a nested pid
    /// namespace, unreadable status) is `None` and the caller
    /// fails closed.
    ///
    /// Both self-send gates use it: queueing (I1-G1) and `kill`
    /// (I1-H H2). A host whose `/proc` shows nested `NSpid`
    /// entries for the child therefore refuses every self-send
    /// by name.
    fn own_pid_in_child_ns(&self) -> Option<i32> {
        #[cfg(feature = "test-seams")]
        if let Some(text) = &self.seams.nspid_status_override {
            return parse_nspid(text, self.guard.tracee.pid());
        }
        let text =
            std::fs::read_to_string(format!("/proc/{}/status", self.guard.tracee.pid())).ok()?;
        parse_nspid(&text, self.guard.tracee.pid())
    }

    /// Gate one guest `rt_sigqueueinfo` (`pid, sig, info`) or
    /// `rt_tgsigqueueinfo` (`tgid, tid, sig, info`) at its
    /// syscall exit, before anything steps (I1-G1). Target ids
    /// are compared as the kernel sees them (low 32 bits as
    /// `pid_t`); the guest is single-threaded (thread creation
    /// is refused), so its own TID and TGID both equal its pid.
    ///
    /// Calls the kernel provably refuses with no side effect
    /// step genuinely, so the guest sees the kernel's own errno
    /// (`kernel/signal.c`): a forged code (`si_code >= 0` or
    /// `SI_TKILL`) whose compared target (`pid`, or `tid` for
    /// the tg form) is not the caller gets `-EPERM` before any
    /// lookup (`do_rt_sigqueueinfo`, `do_rt_tgsigqueueinfo`;
    /// the tg form answers `-EINVAL` first for a non-positive
    /// id); and the tg form with the caller's own TID but a
    /// foreign TGID gets `-ESRCH` from `do_send_specific`
    /// whatever the code. A forged code aimed at the caller
    /// itself is accepted by Linux but would forge kernel
    /// provenance on delivery (`SI_KERNEL` SIGTRAP reads as an
    /// exit trap, a positive SIGSEGV code as a synchronous
    /// fault), so it is refused by name — a deliberate
    /// divergence from native. Every other call steps only as
    /// the tested shape: `si_code == SI_QUEUE`, an admitted
    /// signal, and every target word (full 64-bit register)
    /// equal to the child's own pid. `si_signo` is not checked:
    /// the kernel overwrites it with the requested signal
    /// (`__copy_siginfo_from_user`), as natively. A non-forged
    /// call to another task is refused by name even where
    /// native might fail (a nonexistent pid gets `ESRCH`),
    /// because nothing proves the kernel would not queue it; so
    /// is an unreadable siginfo.
    ///
    /// Invariant: staging is sound only while the guest cannot
    /// change the arena's or its own pages' protections —
    /// `mprotect` and `pkey_*` are not passed through. The
    /// kernel reads the tracer-written copy, so readability of
    /// the guest buffer is decided by this tracer's
    /// `process_vm_readv` (which does not apply protection
    /// keys), not by the guest's own `copy_from_user`.
    fn prepare_sigqueue_step(
        &self,
        state: &GuestState,
        src_pc: u64,
    ) -> Result<SigqueueStep, Refuse> {
        let refuse = Refuse::NoHandler { src_pc };
        let tg = state.rax as u32 == libc::SYS_rt_tgsigqueueinfo as u32;
        let (sig_word, info_addr) = if tg {
            (state.rdx, state.r10)
        } else {
            (state.rsi, state.rdx)
        };
        let mut info = [0u8; SIGINFO_LEN];
        if read_mem(&self.guard.tracee, info_addr, &mut info).is_err() {
            return Err(refuse);
        }
        let si_code = i32::from_le_bytes(info[8..12].try_into().unwrap());
        let own = self.own_pid_in_child_ns().ok_or(refuse.clone())?;
        let forged = si_code >= 0 || si_code == SI_TKILL;
        // Kernel views: `pid` (tgid for the tg form) and `tid`.
        let k_pid = state.rdi as u32 as i32;
        let k_tid = state.rsi as u32 as i32;
        let kernel_target = if tg { k_tid } else { k_pid };
        let kernel_refuses =
            (forged && kernel_target != own) || (tg && k_tid == own && k_pid != own);
        if !kernel_refuses {
            if forged {
                return Err(refuse);
            }
            let own_word = own as u64;
            let self_target = state.rdi == own_word && (!tg || state.rsi == own_word);
            let sig_ok = i32::try_from(sig_word).is_ok_and(async_delivery_admitted);
            if si_code != SI_QUEUE || !self_target || !sig_ok {
                return Err(refuse);
            }
        }
        let staged = self.scratch_addr();
        #[cfg(feature = "test-seams")]
        if let Some(c) = self.seams.scratch_canary {
            write_mem(&self.guard.tracee, staged, &[c; SIGINFO_LEN])?;
        }
        let mut saved = [0u8; SIGINFO_LEN];
        read_mem(&self.guard.tracee, staged, &mut saved)?;
        write_mem(&self.guard.tracee, staged, &info)?;
        Ok(SigqueueStep {
            tg,
            staged,
            saved,
            kernel_refuses,
        })
    }

    /// Finish one stepped `rt_sigaction` (the caller restores
    /// scratch on every path first): virtualize the old-action
    /// handler word the guest observes, and reconcile the
    /// mirror from post-call kernel readback translated
    /// through `visible_handler`. The old-action rewrite
    /// ignores write failure: a bad old-action pointer already
    /// produced the guest's own copy-out `EFAULT`, and the
    /// mirror still follows the real mutation through readback.
    fn finish_sigaction_step(
        &self,
        registry: &mut SignalRegistry,
        step: &SigactionStep,
        step_rax: u64,
        gadget_pc: u64,
    ) -> Result<(), Refuse> {
        #[cfg(feature = "test-seams")]
        {
            self.seams.arrival_report.borrow_mut().sigaction_finishes += 1;
        }
        // Only a successful call copied the previous kernel
        // action out; an errored call (EINVAL/EFAULT) left
        // guest oldact memory untouched and so must we.
        // The guest's call succeeded, so the guest now holds that its
        // `oldact` names its previous handler: a write that fails must
        // stop the run by name, never let it continue as if the write
        // happened (W1 K1').
        if step_rax == 0 && step.oldact_addr != 0 && step.prev_visible.is_custom() {
            write_mem(
                &self.guard.tracee,
                step.oldact_addr,
                &step.prev_visible.handler.to_le_bytes(),
            )
            .map_err(|e| Refuse::RemoteSubstrate {
                operation: "sigaction finish: write the guest's old action",
                errno: substrate_errno(&e),
            })?;
        }
        if !(1..=64).contains(&step.sig) {
            return Ok(());
        }
        let mut act =
            Self::query_action(&self.guard.tracee, self.data_addr(), step.sig, gadget_pc)?;
        act.handler = visible_handler(
            act.handler,
            self.signal_stub_addr(),
            step.requested,
            step.prev_visible,
            step_rax,
        )
        .ok_or(Refuse::RemoteSubstrate {
            operation: "registry action readback unnamed",
            errno: 0,
        })?;
        registry.set_action(step.sig, act);
        Ok(())
    }

    /// Execute one query syscall in the stopped child at a
    /// known syscall instruction, restoring the full register
    /// set and the scratch bytes it used afterwards, on every
    /// path. Returns the query result register and the 32
    /// scratch bytes the kernel wrote. The guest's own result
    /// from the preceding stepped syscall lives in tracer-side
    /// state and is never disturbed: child registers are
    /// restored byte-exact before returning.
    fn injected_query(
        t: &(impl Tracee + ?Sized),
        data_addr: u64,
        nr: u64,
        args: [u64; 4],
        gadget_pc: u64,
    ) -> Result<(i64, [u8; 32]), Refuse> {
        let [rdi, rsi, rdx, r10] = args;
        let saved = get_regs(t)?;
        let scratch = data_addr + core::mem::offset_of!(JitData, scratch) as u64;
        let mut saved_scratch = [0u8; 32];
        read_mem(t, scratch, &mut saved_scratch)?;
        let run = (|| -> Result<(i64, [u8; 32]), Refuse> {
            let mut regs = saved;
            regs.rax = nr;
            regs.rdi = rdi;
            regs.rsi = rsi;
            regs.rdx = rdx;
            regs.r10 = r10;
            regs.rip = gadget_pc;
            set_regs(t, &regs)?;
            for phase in [Phase::SyscallEntry, Phase::SyscallExit] {
                t.cont_syscall(0)
                    .map_err(seam_err("PTRACE_SYSCALL readback"))?;
                let status = wait_stop(t)?;
                if !libc::WIFSTOPPED(status) {
                    return Err(Refuse::RemoteSubstrate {
                        operation: "remote guest ended during registry readback",
                        errno: 0,
                    });
                }
                let sig = libc::WSTOPSIG(status);
                let si = stop_siginfo(t, sig);
                if classify_stop(
                    phase,
                    sig,
                    status >> 16,
                    si.map(|(signo, code, _)| (signo, code)),
                    false,
                ) != StopClass::SyscallStop
                {
                    return Err(Refuse::RemoteSubstrate {
                        operation: "registry readback stop provenance",
                        errno: 0,
                    });
                }
            }
            let out_regs = get_regs(t)?;
            if is_syscall_restart(out_regs.rax) {
                return Err(Refuse::RemoteSubstrate {
                    operation: "registry readback restart pending",
                    errno: 0,
                });
            }
            let mut out = [0u8; 32];
            read_mem(t, scratch, &mut out)?;
            Ok((out_regs.rax as i64, out))
        })();
        // Restore guest registers and scratch exactly, whatever
        // the query did; a restore failure is itself fatal.
        let restore = set_regs(t, &saved).and_then(|()| write_mem(t, scratch, &saved_scratch));
        match (run, restore) {
            (Ok(v), Ok(())) => Ok(v),
            (Err(e), _) => Err(e),
            (Ok(_), Err(e)) => Err(e),
        }
    }

    fn query_action(
        t: &(impl Tracee + ?Sized),
        data_addr: u64,
        sig: i32,
        gadget_pc: u64,
    ) -> Result<GuestAction, Refuse> {
        let scratch = data_addr + core::mem::offset_of!(JitData, scratch) as u64;
        let (ret, raw) = Self::injected_query(
            t,
            data_addr,
            libc::SYS_rt_sigaction as u64,
            [sig as u64, 0, scratch, 8],
            gadget_pc,
        )?;
        if ret != 0 {
            return Err(Refuse::RemoteSubstrate {
                operation: "registry action readback failed",
                errno: 0,
            });
        }
        let w = |o: usize| u64::from_le_bytes(raw[o..o + 8].try_into().unwrap());
        Ok(GuestAction {
            handler: w(0),
            flags: w(8),
            restorer: w(16),
            sa_mask: w(24),
        })
    }

    fn query_altstack(
        t: &(impl Tracee + ?Sized),
        data_addr: u64,
        gadget_pc: u64,
    ) -> Result<GuestAltstack, Refuse> {
        let scratch = data_addr + core::mem::offset_of!(JitData, scratch) as u64;
        let (ret, raw) = Self::injected_query(
            t,
            data_addr,
            libc::SYS_sigaltstack as u64,
            [0, scratch, 0, 0],
            gadget_pc,
        )?;
        if ret != 0 {
            return Err(Refuse::RemoteSubstrate {
                operation: "registry altstack readback failed",
                errno: 0,
            });
        }
        Ok(GuestAltstack {
            sp: u64::from_le_bytes(raw[0..8].try_into().unwrap()),
            flags: i32::from_le_bytes(raw[8..12].try_into().unwrap()),
            size: u64::from_le_bytes(raw[16..24].try_into().unwrap()),
        })
    }

    /// Reconcile the mirror with authoritative post-call
    /// kernel state after a stepped registry syscall, whatever
    /// its result (including copy-out `EFAULT` after a real
    /// mutation). A readback that cannot be performed fails
    /// closed by name; the mirror is never updated by guessing
    /// from raw guest input.
    fn reconcile_registry(
        registry: &mut SignalRegistry,
        t: &(impl Tracee + ?Sized),
        data_addr: u64,
        obs: &SyscallObs,
        gadget_pc: u64,
    ) -> Result<(), Refuse> {
        match *obs {
            SyscallObs::Sigprocmask => {
                let mask = read_sigblk(t.pid())?;
                registry.set_mask(mask);
                Ok(())
            }
            SyscallObs::Sigaltstack => {
                let alt = Self::query_altstack(t, data_addr, gadget_pc)?;
                registry.set_altstack(alt);
                Ok(())
            }
            SyscallObs::None => Ok(()),
        }
    }

    #[doc(hidden)]
    pub fn child_pid_for_test(&self) -> i32 {
        self.guard.tracee.pid()
    }

    /// Test seam: when set, the tracer sends `sig` to its own
    /// traced child after a redirected syscall's argument has
    /// been staged and immediately before the step resumes the
    /// child, so an asynchronous stop lands deterministically
    /// at that boundary (before syscall entry). One-shot (I1-H
    /// H2c): the first redirected step takes it. A persistent
    /// seam would re-signal every retry once the stepped-syscall
    /// stop delivers and retries, the shape of the I1-H H2b
    /// record-pass hang. Inert (`None`) by default; it never
    /// signals any other process. Compiled only with the
    /// test-only `test-seams` feature.
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn set_pre_redirected_step_signal_for_test(&mut self, sig: Option<i32>) {
        self.seams.pre_redirected_step_signal.set(sig);
    }

    /// Current test-seam setting: `None` unless a test set it, and
    /// `None` again once a redirected step has taken it.
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn pre_redirected_step_signal_for_test(&self) -> Option<i32> {
        self.seams.pre_redirected_step_signal.get()
    }

    /// Test seam (I1-H W3 evidence): when set, the tracer sends
    /// `sig` to its own traced child immediately before it
    /// single-steps the next original (nondeterministic)
    /// instruction, so an asynchronous stop lands
    /// deterministically in that step. One-shot: the first
    /// original step takes it. Since I1-H H2b that stop is
    /// delivered and the step retried, so a persistent seam
    /// would re-signal every retry without end (the I1-H H2b
    /// record pass hung on exactly that). Inert (`None`) by
    /// default. Equivalent to the plan `[1]`
    /// (`set_pre_original_step_plan_for_test`).
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn set_pre_original_step_signal_for_test(&mut self, sig: Option<i32>) {
        match sig {
            Some(sig) => self.set_pre_original_step_plan_for_test(sig, vec![1]),
            None => self.set_pre_original_step_plan_for_test(0, Vec::new()),
        }
    }

    /// Test seam (I1-H H2c, the W3 retry bound): `per_insn[i]` is
    /// how many times the tracer sends `sig` to its own traced
    /// child before attempts at the i-th original instruction
    /// stepped from now: one signal before each attempt until
    /// that many are sent; a completed step moves to the next
    /// entry. The plan `[65]` interrupts one `cpuid` 65 times in a
    /// row; `[64, 1]` interrupts the first 64 times and the next
    /// once. An empty plan is inert.
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn set_pre_original_step_plan_for_test(&mut self, sig: i32, per_insn: Vec<u32>) {
        self.seams.step_plans.get_mut().clear();
        self.set_step_plan_for_test(StepKind::Cpuid, 0, sig, per_insn);
    }

    /// Test seam (I1-H H2d): add (or replace) the plan for steps of
    /// `kind` at frame `depth`. `per_step[i]` is the number of signals
    /// sent before the i-th such step at that depth, counted from the
    /// start of the run, prologue steps included. Plans with distinct
    /// `(kind, depth)` coexist, each with its own signal.
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn set_step_plan_for_test(
        &mut self,
        kind: StepKind,
        depth: usize,
        sig: i32,
        per_step: Vec<u32>,
    ) {
        let plans = self.seams.step_plans.get_mut();
        plans.retain(|p| (p.kind, p.depth) != (kind, depth));
        plans.push(StepPlan {
            kind,
            depth,
            sig,
            per_step: per_step.into(),
            attempted: false,
        });
    }

    /// Test seam (I1-H H2d): at the `index`-th SYSCALL-arm enter stop
    /// at `depth` (counted from 0 at the run start), send `sig` to the
    /// traced child with `tkill` before resuming into the call.
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn set_enter_stop_signals_for_test(&mut self, depth: usize, signals: &[(usize, i32)]) {
        let v = self.seams.enter_stop_signals.get_mut();
        v.retain(|e| e.0 != depth);
        v.extend(signals.iter().map(|&(index, sig)| (depth, index, sig)));
    }

    /// Test seam (I1-H H2d): fill the scratch with `canary` before each
    /// staging and record its readback after each restore.
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn set_scratch_canary_for_test(&mut self, canary: Option<u8>) {
        self.seams.scratch_canary = canary;
    }

    /// Test seam (I1-H H2d): make the staged-scratch restore fail after
    /// a step that ended `EntryInterrupted` (completed steps restore
    /// normally), so the refusal is the one on the delivery path.
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn set_fail_scratch_restore_for_test(&mut self, fail: bool) {
        self.seams.fail_scratch_restore = fail;
    }

    /// Test seam: arm (or clear) the [`ArrivalSeam`] for the
    /// next run, and reset the [`ArrivalReport`].
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn set_arrival_for_test(&mut self, arrival: Option<ArrivalSeam>) {
        self.seams.arrival = arrival;
        *self.seams.arrival_report.borrow_mut() = ArrivalReport::default();
    }

    /// Test seam: replace `POLL_BUDGET` (block entries between
    /// poll exits) for later runs, so a short loop crosses many
    /// poll exits; the poll machinery is otherwise unchanged.
    /// `None` restores the production budget.
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn set_poll_budget_for_test(&mut self, budget: Option<u64>) {
        // A budget of 0 would hand every poll a raw 0 to `dec`
        // (wrap to 2^64-1) and break the invariant the mid-block
        // restore check relies on (I1-H H2b, P3-5): refuse it.
        assert!(
            budget != Some(0),
            "poll budget seam: 0 breaks the raw-0-only-on-the-poll-path invariant"
        );
        self.seams.poll_budget = budget;
    }

    /// Test seam (I1-H H2): replace the status text the `NSpid`
    /// self-send proof reads (both the `kill` and the queueing
    /// gate), so a nested pid namespace can be presented. Only
    /// that proof reads it: the pending and blocked masks still
    /// come from the real `/proc` status. `None` (the default)
    /// reads the real status.
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn set_nspid_status_for_test(&mut self, text: Option<String>) {
        self.seams.nspid_status_override = text;
    }

    /// Test seam (I1-H H2a): present a raw poll budget of 0 at
    /// every mid-block sigreturn restore, the broken invariant
    /// that path refuses by name. Inert (`false`) by default.
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn set_zero_raw_poll_at_restore_for_test(&mut self, on: bool) {
        self.seams.zero_raw_poll_at_restore = on;
    }

    /// Test seam (I1-H H2b): perturb one comparand of the W3
    /// provenance guard in `step_original` (see [`W3Perturb`]),
    /// so the guard's named refusal can be shown per conjunct.
    /// Inert (`None`) by default.
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn set_w3_guard_perturb_for_test(&mut self, perturb: Option<W3Perturb>) {
        self.seams.w3_guard_perturb = perturb;
    }

    /// Test seam (H3k): `Some((code, skip))` rewrites the `si_code`
    /// of one ordinary signal-delivery stop at the five provenance
    /// sites to `code`, after passing over `skip` such stops. Only a
    /// stop with event 0, a signal other than SIGTRAP (plain or
    /// syscall), and readable siginfo naming that signal counts;
    /// group stops, events, syscall and breakpoint traps neither
    /// consume `skip` nor get rewritten. The rewrite is written with
    /// `PTRACE_SETSIGINFO`, read back, and counted in
    /// [`ArrivalReport::kgen_rewrites`] only when the readback
    /// matches. One-shot. Inert (`None`) by default; it never
    /// touches any other process.
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn set_kgen_seam_for_test(&mut self, seam: Option<(i32, u32)>) {
        self.seams.kgen_seam.set(seam);
    }

    /// Test seam (H3k): the kgen seam as it stands
    /// now, `(code, skip)`, or `None` once it fired (or if never set).
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn kgen_seam_for_test(&self) -> Option<(i32, u32)> {
        self.seams.kgen_seam.get()
    }

    /// Test seam: add `offset` to the RIP that
    /// `step_original`'s breakpoint acceptance reads, a comparand only
    /// (the child's registers are never changed), so its RIP check
    /// refuses by name on a real stop. Inert (`None`) by default.
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn set_breakpoint_rip_offset_for_test(&mut self, offset: Option<u64>) {
        self.breakpoint_rip_offset = offset;
    }

    /// Test seam: the mutation that skips the
    /// planted byte's restore write after a breakpoint step (the
    /// readback still runs), so the readback's refusal and the poison
    /// show on a real stop. Inert (`false`) by default.
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn set_skip_breakpoint_restore_for_test(&mut self, skip: bool) {
        self.skip_breakpoint_restore = skip;
    }

    /// The siginfo of an ordinary signal-delivery stop (see
    /// `set_kgen_seam_for_test`), or `None` for any other stop.
    #[cfg(feature = "test-seams")]
    fn delivery_stop_siginfo(&self, status: i32) -> Option<libc::siginfo_t> {
        let sig = libc::WSTOPSIG(status);
        if !libc::WIFSTOPPED(status)
            || status >> 16 != 0
            || sig == libc::SIGTRAP
            || sig == (libc::SIGTRAP | 0x80)
        {
            return None;
        }
        get_siginfo(&self.guard.tracee)
            .ok()
            .filter(|info| info.si_signo == sig)
    }

    /// Test seam (H3k): apply the armed kgen seam to this stop, if
    /// it is an ordinary signal-delivery stop. Runs before the
    /// site's own `stop_siginfo`.
    #[cfg(feature = "test-seams")]
    fn apply_kgen_seam(&self, status: i32) -> Result<(), Refuse> {
        let Some((code, skip)) = self.seams.kgen_seam.get() else {
            return Ok(());
        };
        let Some(mut info) = self.delivery_stop_siginfo(status) else {
            return Ok(());
        };
        if skip > 0 {
            self.seams.kgen_seam.set(Some((code, skip - 1)));
            return Ok(());
        }
        info.si_code = code;
        self.guard
            .tracee
            .set_siginfo(&info)
            .map_err(seam_err("PTRACE_SETSIGINFO (test kgen seam)"))?;
        if get_siginfo(&self.guard.tracee)?.si_code == code {
            self.seams.kgen_seam.set(None);
            self.seams.arrival_report.borrow_mut().kgen_rewrites += 1;
        }
        Ok(())
    }

    /// Test seam (H3k): record an ordinary signal-delivery stop at
    /// `site` in [`ArrivalReport::siginfo_seen`]. Runs after the
    /// site's own `stop_siginfo`.
    #[cfg(feature = "test-seams")]
    fn note_siginfo(&self, site: SeenSite, status: i32) {
        let Some(info) = self.delivery_stop_siginfo(status) else {
            return;
        };
        let bytes = crate::r#unsafe::siginfo_as_bytes(&info);
        let word = |o: usize| u64::from_le_bytes(bytes[o..o + 8].try_into().unwrap());
        self.seams
            .arrival_report
            .borrow_mut()
            .siginfo_seen
            .push(SeenSiginfo {
                site,
                signo: info.si_signo,
                code: info.si_code,
                word16: word(16),
                word24: word(24),
            });
    }

    /// Test seam (H3k): record this guest `syscall` step at its entry
    /// stop in [`ArrivalReport::syscall_marks`].
    #[cfg(feature = "test-seams")]
    fn mark_syscall_entry(&self) {
        if let Ok(regs) = get_regs(&self.guard.tracee) {
            let mut report = self.seams.arrival_report.borrow_mut();
            let poll_exits = report.poll_exits;
            report.syscall_marks.push(SyscallMark {
                nr: regs.orig_rax,
                rdi: regs.rdi,
                poll_exits,
            });
        }
    }

    /// The poll budget a context resumed after a delivery starts
    /// with (I1-H H2a). The poll stub is
    /// `dec qword [poll]; jnz` and exits to the dispatcher's
    /// poll when the budget reaches 0, so a stop anywhere from
    /// that `dec` to the poll exit has a raw budget of 0. Handed
    /// on, the next `dec` would wrap it to 2^64 - 1 and no poll
    /// would fire for the rest of the run; it restarts at the
    /// full budget instead, as the poll exit it interrupted
    /// would have. It is a pure function of the stop state (the
    /// raw budget in the dispatcher data, and the run's fixed
    /// budget), so a repeated run resets identically.
    ///
    /// Only deliveries take it. The sigreturn re-base (a
    /// mid-block resume) refuses a raw 0 by name instead: every
    /// stop with a raw budget of 0 lies on the poll path (PollStub,
    /// PollExitStub, or a POLL-kind common exit since I1-H H2b),
    /// all recovering to the block start, so a mid-block restore
    /// of a 0 is a broken invariant, not a case to repair.
    fn resume_budget(&self, raw: u64) -> u64 {
        if raw == 0 { self.poll_budget() } else { raw }
    }

    /// Block entries between poll exits for a run.
    fn poll_budget(&self) -> u64 {
        #[cfg(feature = "test-seams")]
        {
            self.seams.poll_budget.unwrap_or(POLL_BUDGET)
        }
        #[cfg(not(feature = "test-seams"))]
        {
            POLL_BUDGET
        }
    }

    /// Test seam: what the seams observed during the last run.
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn arrival_report_for_test(&self) -> ArrivalReport {
        self.seams.arrival_report.borrow().clone()
    }

    /// Test seam: the child's DR0 and DR7 as `PTRACE_PEEKUSER`
    /// reads them now (`None` if the child cannot be read).
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn debug_regs_for_test(&self) -> Option<(u64, u64)> {
        Some((
            peek_debugreg(&self.guard.tracee, 0)?,
            peek_debugreg(&self.guard.tracee, 7)?,
        ))
    }

    /// Test seam: the prepared translation (read-only), for
    /// enumerating generated PCs by PC-map class.
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn translation_for_test(&self) -> Option<&Translation> {
        self.translation.as_ref()
    }

    /// Arm `arrival`'s breakpoint in `tracee` for one run; the guard
    /// clears it on every exit path. It borrows only the tracee, so
    /// the run can still change the executable's other fields.
    #[cfg(feature = "test-seams")]
    fn arm_arrival(
        tracee: &Checked<T>,
        arrival: Option<ArrivalSeam>,
    ) -> Result<Option<DebugRegGuard<'_, Checked<T>>>, Refuse> {
        let Some(seam) = arrival else {
            return Ok(None);
        };
        let guard = DebugRegGuard { tracee };
        poke_debugreg(tracee, 0, seam.gen_pc)?;
        poke_debugreg(tracee, 7, DR7_L0)?;
        Ok(Some(guard))
    }

    /// Consume arrival-breakpoint stops after a generated-phase
    /// wait and return the first other stop. Fails closed on a
    /// hardware-breakpoint stop at any other PC.
    #[cfg(feature = "test-seams")]
    fn filter_arrival_stops(&self, mut status: i32) -> Result<i32, Refuse> {
        let Some(seam) = self.seams.arrival else {
            return Ok(status);
        };
        let t = &self.guard.tracee;
        loop {
            if !libc::WIFSTOPPED(status)
                || libc::WSTOPSIG(status) != libc::SIGTRAP
                || status >> 16 != 0
                || stop_siginfo(t, libc::SIGTRAP).map(|s| s.1) != Some(TRAP_HWBKPT)
            {
                return Ok(status);
            }
            let mut regs = get_regs(t)?;
            if regs.rip != seam.gen_pc || self.seams.arrival_report.borrow().sent {
                return Err(remote_err("arrival breakpoint stop at an unexpected pc"));
            }
            // What an arrival at this hit would recover to: the
            // registers and dispatcher data here are exactly the
            // ones the delivery stop of a signal sent now presents
            // (RF aside), and `kill` sends it with si_code SI_USER.
            let data = self.read_jit_data()?;
            let at = self.recovered_stop(seam.sig, 0, 0, regs.rip, &regs, &data);
            let mut report = self.seams.arrival_report.borrow_mut();
            report.hits += 1;
            report.rf_at_hits.push(regs.eflags & RFLAGS_RF != 0);
            report.hit_stops.push(SeamHit {
                src_pc: at.src_pc,
                instructions: at.instructions,
                branches: at.branches,
                exit_kind: data.exit_kind,
            });
            if report.hits < seam.hit {
                // Not yet: let the instruction run once without
                // re-trapping, and suppress the SIGTRAP.
                if regs.eflags & RFLAGS_RF == 0 {
                    regs.eflags |= RFLAGS_RF;
                    set_regs(t, &regs)?;
                }
            } else {
                poke_debugreg(t, 7, 0)?;
                poke_debugreg(t, 0, 0)?;
                if regs.eflags & RFLAGS_RF != 0 {
                    regs.eflags &= !RFLAGS_RF;
                    set_regs(t, &regs)?;
                }
                // This tracer's own traced, stopped, unreaped child
                // (the call lives in `remote/seams.rs`).
                seams::send_signal(t.pid(), seam.sig).map_err(seam_err("arrival seam signal"))?;
                report.sent = true;
            }
            drop(report);
            self.cont(0)?;
            status = wait_stop(t)?;
        }
    }

    /// Test seam log: one delivery from a generated-phase stop.
    #[cfg(feature = "test-seams")]
    fn record_seam_delivery(
        &self,
        signum: i32,
        gen_pc: u64,
        recovered: &crate::recovery::RecoveredStop,
    ) {
        self.seams
            .arrival_report
            .borrow_mut()
            .deliveries
            .push(SeamDelivery {
                signum,
                gen_pc,
                src_pc: recovered.src_pc,
                instructions: recovered.instructions,
                branches: recovered.branches,
            });
    }

    /// Test seam: every guest-memory write this tracer attempted
    /// into its child since spawn, as `(addr, len)`, in order
    /// (see `TRACER_WRITES`). Compiled only with the test-only
    /// `test-seams` feature.
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn tracer_writes_for_test(&self) -> Vec<(u64, usize)> {
        TRACER_WRITES
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|w| w.0 == self.guard.tracee.pid())
            .map(|w| (w.1, w.2))
            .collect()
    }

    /// Step one guest syscall at `pc` whose pointer argument in
    /// `reg` was redirected to tracer scratch (`staged`):
    /// `rt_sigaction` stubbing (I1-D) and `rt_(tg)sigqueueinfo`
    /// staging (I1-G1). On every path the saved scratch bytes
    /// are restored first, and the guest's own register value is
    /// put back into any guest state returned, `Done` or a
    /// recovered `Fault`, whose live registers would otherwise
    /// carry the private scratch address. A failed scratch restore
    /// is a named substrate refusal, never a clean step.
    ///
    /// An asynchronous stop before syscall entry (I1-H H2d, W3s)
    /// returns `Stepped::EntryInterrupted` when the provenance
    /// guard holds; it carries no state, and the caller builds the
    /// frame from its own copy, which holds the guest's register.
    /// When the guard fails it is a named `RemoteSubstrate`
    /// refusal. Before W3s every such stop came back as a `Fault`;
    /// both refuse, so the change fails closed. A recovered
    /// `Fault` now comes only from a fault-set signal at entry
    /// (`SourceFault`) or, under the same provenance guard, a
    /// positive-code signal outside the fault set (`KernelAsync`).
    fn step_redirected_syscall(
        &self,
        state: GuestState,
        reg: ArgReg,
        staged: u64,
        saved: &[u8],
        pc: u64,
        data: &JitData,
    ) -> Result<Stepped, RunError> {
        let mut step_state = state;
        reg.set(&mut step_state, staged);
        #[cfg(feature = "test-seams")]
        if let Some(sig) = self.seams.pre_redirected_step_signal.take() {
            // This tracer's own traced child (`remote/seams.rs`).
            if let Err(errno) = seams::send_signal(self.guard.tracee.pid(), sig) {
                // Cleanup first: the staged bytes never stay.
                write_mem(&self.guard.tracee, self.scratch_addr(), saved)?;
                return Err(seam_err("test pre-step signal")(errno).into());
            }
        }
        let stepped = self.step_syscall(step_state, pc, data);
        let restored = write_mem(&self.guard.tracee, self.scratch_addr(), saved);
        #[cfg(feature = "test-seams")]
        let restored = if self.seams.fail_scratch_restore
            && matches!(stepped, Ok(Stepped::EntryInterrupted { .. }))
        {
            Err(remote_err("test forced restore failure"))
        } else {
            restored
        };
        #[cfg(feature = "test-seams")]
        if self.seams.scratch_canary.is_some() {
            let mut back = vec![0u8; saved.len()];
            if read_mem(&self.guard.tracee, self.scratch_addr(), &mut back).is_ok() {
                self.seams
                    .arrival_report
                    .borrow_mut()
                    .scratch_after_cleanup
                    .push(back);
            }
        }
        let orig = reg.get(&state);
        let stepped = match stepped {
            Ok(Stepped::Done(mut s)) => {
                reg.set(&mut s, orig);
                Ok(Stepped::Done(s))
            }
            // W3s (I1-H H2d): the scratch is restored below before this
            // returns, and the caller builds the frame from its own guest
            // state, which holds the guest's register, not `staged`.
            Ok(stepped) => Ok(stepped),
            Err(RunError::Fault(mut f)) => {
                reg.set(&mut f.state, orig);
                Err(RunError::Fault(f))
            }
            Err(e) => Err(e),
        };
        if restored.is_err() {
            return Err(remote_err("restore staged scratch").into());
        }
        stepped
    }

    pub fn initial_state(&self) -> GuestState {
        GuestState {
            rsp: self.info.stack_top,
            rflags: 0x202,
            rip: self.info.base,
            ..GuestState::default()
        }
    }

    fn data_addr(&self) -> u64 {
        self.info.arena_base + CODE_CAP as u64
    }

    /// Child address of the I1-D common signal-entry stub
    /// (`int3` at the reserved arena tail, published RX with
    /// the translation by `prepare`).
    fn signal_stub_addr(&self) -> u64 {
        self.info.arena_base + (CODE_CAP - STUB_TAIL) as u64
    }

    fn scratch_addr(&self) -> u64 {
        self.data_addr() + core::mem::offset_of!(JitData, scratch) as u64
    }

    fn read_word(&self, addr: u64) -> Result<u64, Refuse> {
        let mut buf = [0u8; 8];
        read_mem(&self.guard.tracee, addr, &mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn cont(&self, sig: i32) -> Result<(), Refuse> {
        self.guard.tracee.cont(sig).map_err(seam_err("PTRACE_CONT"))
    }

    fn read_jit_data(&self) -> Result<JitData, Refuse> {
        let mut buf = vec![0u8; core::mem::size_of::<JitData>()];
        read_mem(&self.guard.tracee, self.data_addr(), &mut buf)?;
        Ok(crate::r#unsafe::jit_data_from_bytes(&buf))
    }

    fn write_jit_data(&self, data: &JitData) -> Result<(), Refuse> {
        write_mem(
            &self.guard.tracee,
            self.data_addr(),
            crate::r#unsafe::jit_data_as_bytes(data),
        )
    }

    /// Read child memory (test/differential support).
    pub fn read_mem(&self, addr: u64, buf: &mut [u8]) -> bool {
        read_mem(&self.guard.tracee, addr, buf).is_ok()
    }

    /// Translate for the child arena, copy the code in, and have
    /// the child publish it RX (mailbox handshake in the child
    /// park loop). One-shot per spawn, mirroring flush-and-
    /// reprepare: a second prepare refuses by name.
    pub fn prepare(
        &mut self,
        region: &RegionFacts,
        entry: u64,
        profile: CountProfile,
    ) -> Result<(), Refuse> {
        self.prepare_inner(region, entry, profile, false)
    }

    /// As [`RemoteExecutable::prepare`], with the remaining-RCB
    /// budget check in every branch credit stub. Such an executable
    /// runs only through [`RemoteExecutable::run_budgeted`].
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn prepare_budgeted(
        &mut self,
        region: &RegionFacts,
        entry: u64,
        profile: CountProfile,
    ) -> Result<(), Refuse> {
        self.prepare_inner(region, entry, profile, true)
    }

    fn prepare_inner(
        &mut self,
        region: &RegionFacts,
        entry: u64,
        profile: CountProfile,
        rcb_budget: bool,
    ) -> Result<(), Refuse> {
        if self.translation.is_some() {
            return Err(Refuse::Arch {
                what: "remote executable already prepared",
            });
        }
        if region.base != self.info.base {
            return Err(Refuse::Unrelocatable {
                src_pc: entry,
                reason: "remote region base does not match child fixture mapping",
            });
        }
        let translation = translate_with_options(
            region,
            entry,
            profile,
            self.info.arena_base,
            self.data_addr(),
            TranslateOptions {
                exit_style: ExitStyle::TrapToDispatcher,
                rcb_budget,
            },
        )?;
        if translation.code.len() > CODE_CAP - STUB_TAIL {
            return Err(Refuse::BudgetExceeded { what: "code cache" });
        }
        write_mem(&self.guard.tracee, self.info.arena_base, &translation.code)?;
        // Common signal-entry stub at the reserved tail; the
        // publish handshake below makes it RX with the rest of
        // the code region. Only the first byte is ever entered.
        let mut stub = [0x90u8; STUB_TAIL];
        stub[0] = 0xcc;
        write_mem(&self.guard.tracee, self.signal_stub_addr(), &stub)?;
        // Publish: command the parked child to mprotect the code
        // region RX and park again; resume only on its ack.
        write_mem(
            &self.guard.tracee,
            self.info.mailbox,
            &MAILBOX_PUBLISH.to_le_bytes(),
        )?;
        self.cont(0)?;
        let status = wait_stop(&self.guard.tracee)?;
        if !libc::WIFSTOPPED(status) || libc::WSTOPSIG(status) != libc::SIGTRAP {
            return Err(Refuse::RemoteSubstrate {
                operation: "remote publish stop",
                errno: 0,
            });
        }
        let mut ack = [0u8; 8];
        read_mem(&self.guard.tracee, self.info.mailbox, &mut ack)?;
        if u64::from_le_bytes(ack) != MAILBOX_PUBLISHED {
            return Err(Refuse::RemoteSubstrate {
                operation: "remote publish ack",
                errno: 0,
            });
        }
        self.translation = Some(translation);
        self.profile = profile;
        self.rcb_budget = rcb_budget;
        self.region = Some(region.clone());
        self.entry = entry;
        self.roots = BTreeSet::from([entry]);
        Ok(())
    }

    /// Test seam: successful P1b.1 retranslations (each one a
    /// closure retranslation installed through `/proc/<pid>/mem`).
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn retranslations(&self) -> u64 {
        self.retranslations
    }

    /// Test seam: code writes (the tracee's `write_code`, by default a
    /// `/proc/<pid>/mem` write) made by P1b.1 installs.
    /// `tracer_writes_for_test` records only `write_mem`.
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn proc_mem_writes(&self) -> u64 {
        self.proc_mem_writes.get()
    }

    /// Test seam: whether a failed install poisoned this executable.
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn is_poisoned(&self) -> bool {
        self.poisoned.get()
    }

    /// Test seam, one-shot: the next P1b.1 install fails (`EIO`)
    /// once `bytes` bytes of the new image are written.
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn force_install_failure_after(&self, bytes: usize) {
        self.seams.install_failure_after.set(Some(bytes));
    }

    /// The P1b.1 install, remote: write `code` over the arena's code
    /// region through the tracee's `write_code` (by default a
    /// FOLL_FORCE `/proc/<pid>/mem` write by the tracer: no tracee
    /// instruction, no protection change, the vma stays r-x), then
    /// `0xCC` up to `old_len` when the new image is shorter, so a stray
    /// jump past it traps. The signal-entry stub at the arena tail is
    /// never written (the caller's cap). Each `write_code` call is
    /// counted in `proc_mem_writes`, and writes the whole image, or
    /// under the failure seam the part up to its limit. A failure
    /// refuses `CodeInstall` "/proc mem write" with the errno. A
    /// `write_code` failure always POISONS the executable: the call
    /// writes all or fails and cannot say how much it wrote, so any
    /// failure may have torn the arena (fail closed). The failure
    /// seam fires before a call, so it poisons only if an earlier
    /// call already wrote part of the image.
    fn install_remote(&self, code: &[u8], old_len: usize, src: u64) -> Result<(), Refuse> {
        let fail = |errno: i32| Refuse::CodeInstall {
            src_pc: src,
            reason: "/proc mem write",
            errno,
        };
        let mut image = code.to_vec();
        if image.len() < old_len {
            image.resize(old_len, 0xcc);
        }
        #[cfg(feature = "test-seams")]
        let limit = self.seams.install_failure_after.take();
        let mut done = 0usize;
        while done < image.len() {
            #[cfg(feature = "test-seams")]
            let end = match limit {
                Some(n) if done >= n => {
                    if done > 0 {
                        self.poisoned.set(true);
                    }
                    return Err(fail(libc::EIO));
                }
                Some(n) => image.len().min(n),
                None => image.len(),
            };
            #[cfg(not(feature = "test-seams"))]
            let end = image.len();
            let at = self.info.arena_base + done as u64;
            self.proc_mem_writes.set(self.proc_mem_writes.get() + 1);
            if let Err(Errno(errno)) = self.guard.tracee.write_code(at, &image[done..end]) {
                // Fail closed: a failed call may have written part of
                // its range, so the arena may be torn even when
                // `done == 0`.
                self.poisoned.set(true);
                return Err(fail(errno));
            }
            done = end;
        }
        Ok(())
    }

    /// P1b.1 closure retranslation, remote, in E1's order: (i) refuse
    /// while any signal frame is live (a frame's resume PC is a
    /// generated PC of the old layout); (ii) emit the new image
    /// tracer-side (translation refusals happen here, nothing
    /// written); (iii) the cap, `CODE_CAP - STUB_TAIL`; (iv) only then
    /// the `/proc/<pid>/mem` install, the only step that can poison.
    /// Returns the new translation for the caller to swap.
    fn retranslate_remote(
        &self,
        t: &Translation,
        roots: &BTreeSet<u64>,
        src: u64,
        live_frames: usize,
    ) -> Result<Translation, Refuse> {
        if live_frames > 0 {
            return Err(Refuse::CodeInstall {
                src_pc: src,
                reason: "live signal frame",
                errno: 0,
            });
        }
        let Some(region) = self.region.as_ref() else {
            return Err(Refuse::Arch {
                what: "remote executable not prepared",
            });
        };
        let next = translate_roots_with_options(
            region,
            self.entry,
            roots,
            self.profile,
            self.info.arena_base,
            self.data_addr(),
            TranslateOptions {
                exit_style: ExitStyle::TrapToDispatcher,
                rcb_budget: self.rcb_budget,
            },
        )?;
        if next.code.len() > CODE_CAP - STUB_TAIL {
            return Err(Refuse::BudgetExceeded { what: "code cache" });
        }
        self.install_remote(&next.code, t.code.len(), src)?;
        Ok(next)
    }

    /// P1b.1 §1.2 steps 1-4, remote (as the in-process arm), from the
    /// state before the instruction at `src`: decode it from the
    /// admitted bytes, read the target, check the region BEFORE any
    /// push, and translate and install new roots. `Ok` carries the
    /// transfer and, after an install, the new translation and root
    /// set, which the caller swaps before anything else can stop.
    #[allow(clippy::type_complexity)]
    fn indirect_steps(
        &self,
        t: &Translation,
        state: &GuestState,
        src: u64,
        live_frames: usize,
    ) -> Result<(Resolved, Option<(Translation, BTreeSet<u64>)>), IndirectStop> {
        let unresolved = || IndirectStop::Refuse(Refuse::IndirectUnresolved { src_pc: src });
        let insn = t
            .blocks
            .range(..=src)
            .next_back()
            .and_then(|(_, b)| b.term.as_ref())
            .filter(|i| i.pc == src)
            .ok_or_else(unresolved)?;
        let tracee = &self.guard.tracee;
        // `resolve` makes a single read and stops at its first failure,
        // so the refusal kept here is exactly the failing read's.
        let mut failed: Option<Refuse> = None;
        let mut read = |a: u64| {
            let mut buf = [0u8; 8];
            match read_mem(tracee, a, &mut buf) {
                Ok(()) => Some(u64::from_le_bytes(buf)),
                Err(e) => {
                    failed = Some(e);
                    None
                }
            }
        };
        let resolved =
            crate::indirect::resolve(&insn.instruction, insn.pc, insn.len, state, &mut read);
        let r = match resolved {
            Ok(r) => r,
            Err(ResolveError::Unsupported) => return Err(unresolved()),
            // EFAULT: an unmapped operand faults natively too (a guest
            // fault). Any other errno is the tracer's failure, refused by
            // name, never reported as a guest SIGSEGV.
            Err(ResolveError::ReadFault { addr }) => return Err(indirect_read_fault(failed, addr)),
            Err(ResolveError::AddressSize32) => {
                let bytes = self
                    .region
                    .as_ref()
                    .and_then(|r| r.slice_from(insn.pc))
                    .and_then(|b| b.get(..insn.len))
                    .map(<[u8]>::to_vec)
                    .unwrap_or_default();
                return Err(IndirectStop::Refuse(Refuse::IndirectAddressSize32 {
                    src_pc: src,
                    bytes,
                }));
            }
        };
        let Some(region) = self.region.as_ref() else {
            return Err(unresolved());
        };
        if !region.contains(r.target) {
            return Err(unresolved());
        }
        // As the in-process arm: a call whose push slot crosses a page
        // could store part of the slot before `write_mem` fails; refuse
        // it before any retranslation, install or write.
        if r.kind == IndirectKind::Call && crate::indirect::push_crosses_page(state.rsp) {
            return Err(IndirectStop::Refuse(Refuse::IndirectPushCrossesPage {
                src_pc: src,
                slot: state.rsp.wrapping_sub(8),
            }));
        }
        let add = crate::indirect::new_roots(&r, region, &t.block_gen);
        if add.is_empty() {
            return Ok((r, None));
        }
        let mut roots = self.roots.clone();
        roots.extend(add);
        let next = self
            .retranslate_remote(t, &roots, src, live_frames)
            .map_err(IndirectStop::Refuse)?;
        Ok((r, Some((next, roots))))
    }

    /// P1b.1 §1.2 steps 5-6, remote: push a call's next IP (a tracer
    /// write into the guest stack; a fault leaves rsp unchanged),
    /// then the state at the target.
    fn indirect_push(&self, state: &GuestState, r: &Resolved) -> Result<GuestState, IndirectStop> {
        let mut next = *state;
        if r.kind == IndirectKind::Call {
            let slot = state.rsp.wrapping_sub(8);
            if let Err(e) = write_mem(&self.guard.tracee, slot, &r.next_ip.to_le_bytes()) {
                // EFAULT: an unwritable push slot faults natively too.
                // Any other errno is refused by name.
                return Err(
                    match mem_err(e, "indirect push: write the return address") {
                        MemErr::Fault => IndirectStop::Fault { addr: slot },
                        MemErr::Refuse(r) => IndirectStop::Refuse(r),
                    },
                );
            }
            next.rsp = slot;
        }
        next.rip = r.target;
        Ok(next)
    }

    /// The RETURN exit's read of the return slot at `rsp`:
    /// `Ok(Some(target))`; `Ok(None)` for EFAULT, an unmapped slot that
    /// faults natively too (the caller raises the guest fault); and the
    /// named refusal for any other errno, never a guest fault.
    fn read_return_slot(&self, rsp: u64) -> Result<Option<u64>, Refuse> {
        let mut buf = [0u8; 8];
        match read_mem(&self.guard.tracee, rsp, &mut buf) {
            Ok(()) => Ok(Some(u64::from_ne_bytes(buf))),
            Err(e) => match mem_err(e, "return exit: read the return address") {
                MemErr::Fault => Ok(None),
                MemErr::Refuse(r) => Err(r),
            },
        }
    }

    /// Test seam: `PTRACE_SINGLESTEP` requests since the last
    /// [`RemoteExecutable::run_budgeted`] started (W2 witness: a
    /// budget stretch must make none).
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn single_steps_for_test(&self) -> u64 {
        self.single_steps.get()
    }

    /// Test seam: original instructions run to a planted int3 and
    /// accepted since the last [`RemoteExecutable::run_budgeted`]
    /// started (the other half of the sum W2 judges: single-steps plus
    /// these).
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn breakpoint_steps_for_test(&self) -> u64 {
        self.breakpoint_steps.get()
    }

    /// Original-step attempts since the last reset (W1 I11), in
    /// every build: the production count that classifies a
    /// landing as `landed.stepped`. Unlike `breakpoint_steps_for_test`
    /// it counts each attempt, refused or interrupted ones included.
    pub fn original_step_attempts(&self) -> u64 {
        self.original_step_attempts.get()
    }

    /// The remote mirror of `Executable::run_budgeted`: run until
    /// exactly `target` RCBs are credited (`Landed`), a named
    /// handoff at a syscall or nondet exit or a refused indirect
    /// transfer (`Handoff`; a resolved one continues, P1b.1), or
    /// a return to the sentinel (`Ended`). A signal delivery inside
    /// the stretch refuses as `Refuse::RcbBudget`; it never steps.
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn run_budgeted(
        &mut self,
        state: GuestState,
        return_sentinel: u64,
        target: u64,
    ) -> Result<crate::exec::BudgetStop, RunError> {
        if !self.rcb_budget {
            return Err(Refuse::RcbBudget {
                what: "translation has no budget stubs",
            }
            .into());
        }
        self.single_steps.set(0);
        self.breakpoint_steps.set(0);
        self.original_step_attempts.set(0);
        self.budget_run = Some(BudgetRun::new(target));
        let r = self.run(state, return_sentinel);
        let run = self.budget_run.take().unwrap_or_default();
        let outcome = r?;
        let end = run.end.ok_or(Refuse::RcbBudget {
            what: "budget run returned without a recorded end",
        })?;
        Ok(crate::exec::BudgetStop {
            end,
            outcome,
            target,
            remaining: run.remaining,
            entries: run.entries,
            poll_entries: run.poll_entries,
        })
    }

    /// GETREGS, then `apply_state`, then SETREGS. `apply_state` never
    /// writes `orig_rax`, so the kernel's value is written back
    /// unchanged. The W3s guard's g4 relies on this (the invariant in
    /// `w3s_provenance`'s doc): keep `orig_rax` out of what this
    /// writes.
    fn set_guest_regs(&self, state: &GuestState) -> Result<(), Refuse> {
        let mut regs = get_regs(&self.guard.tracee)?;
        apply_state(&mut regs, state);
        set_regs(&self.guard.tracee, &regs)
    }

    /// The pending async signals (ascending) and the kernel's
    /// blocked mask, from one `/proc` status read (W5: the poll
    /// takes blocking from `SigBlk`, never from the mirror, so a
    /// running handler's `sa_mask` and its own signal count).
    fn pending_and_blocked(&self) -> Result<(Vec<i32>, u64), Refuse> {
        let masks = read_status_masks(self.guard.tracee.pid())?;
        let pending = crate::exec::async_signal_range()
            .filter(|&sig| masks.pending & (1u64 << (sig - 1)) != 0)
            .collect();
        Ok((pending, masks.blocked))
    }

    /// Generated-phase fault: recover through the shared core
    /// against the generated PC map. `gen_pc` has already had
    /// the cause-specific breakpoint adjustment applied by the
    /// caller (subtract one only for a proven TRAP_BRKPT).
    /// Ptrace has no REG_ERR, so fetch-provenance address
    /// translation is unavailable on this substrate (err stays
    /// 0); the I1-B fault fixtures are data faults and FPE,
    /// which do not need it.
    fn recovered_stop(
        &self,
        sig: i32,
        si_code: i32,
        addr: u64,
        gen_pc: u64,
        regs: &libc::user_regs_struct,
        data: &JitData,
    ) -> crate::recovery::RecoveredStop {
        let t = self.translation.as_ref().expect("prepared");
        crate::recovery::recover(
            t,
            self.profile,
            RecoveryInput {
                provenance: FaultInput {
                    gen_pc,
                    addr,
                    signum: sig,
                    si_code,
                    err: 0,
                },
                interrupted: regs_to_state(regs),
                saved: data.state,
                spill_rax: data.spill_rax,
                spill_flags: data.spill_flags,
                branches: data.branch_count,
                instructions: data.instruction_count,
                exit_kind: data.exit_kind,
                exit_src: data.exit_src,
            },
        )
    }

    fn fault_from(stop: crate::recovery::RecoveredStop) -> Fault {
        Fault {
            also_pending: Vec::new(),
            kind: stop.kind,
            src_pc: stop.src_pc,
            addr: stop.addr,
            signum: stop.signum,
            state: stop.state,
            branches: stop.branches,
            instructions: stop.instructions,
        }
    }

    /// I1-D admitted delivery shape for `sig`, or `None` when
    /// this stop must keep the pre-I1-D recovered-async
    /// outcome. Registry/translation checks plus the exact
    /// restorer-bytes proof; frame and resume facts are
    /// validated in `deliver_signal`/`sigreturn_resume`.
    /// Every exclusion here is a named stage boundary, not a
    /// silent fallback: frames past the 8-frame cap, signals
    /// outside the admitted sets (including the glibc-reserved
    /// 32/33), flag words beyond `SA_SIGINFO` plus optional
    /// `SA_NODEFER`/`SA_ONSTACK`/`SA_RESTART`, an
    /// enabled altstack below the size floor, synchronous
    /// delivery on a non-empty stack, and handlers outside the
    /// translated block set.
    fn delivery_action(
        &self,
        sig: i32,
        active: &[ActiveFrame],
        synchronous: bool,
    ) -> Option<GuestAction> {
        // Explicit frame-stack cap (I1-F bound) and, in this
        // slice, synchronous delivery only on an empty stack.
        const MAX_ACTIVE_FRAMES: usize = 8;
        if active.len() >= MAX_ACTIVE_FRAMES || (synchronous && !active.is_empty()) {
            return None;
        }
        // Tested sets only: asynchronous delivery admits
        // exactly SIGUSR1/SIGUSR2 (I1-D/I1-F) and the RT range
        // 34..=64 (I1-G1); synchronous fault delivery admits
        // exactly SIGSEGV/SIGFPE at copied insns (I1-E, phase
        // checked by the caller). Broadening either set needs
        // its own witnesses.
        let admitted = if synchronous {
            sig == libc::SIGSEGV || sig == libc::SIGFPE
        } else {
            async_delivery_admitted(sig)
        };
        if !admitted {
            return None;
        }
        let action = self.registry.action(sig);
        if !action.is_custom() || action.restorer == 0 {
            return None;
        }
        // Tested flag words only: the I1-D base plus,
        // independently, SA_NODEFER and/or SA_ONSTACK (I1-F)
        // and SA_RESTART (I1-G2: it only decides whether an
        // interrupted `-ERESTARTSYS` call restarts). Anything
        // else (RESETHAND would stale the mirror when the
        // kernel resets the disposition on delivery; NOCLD*)
        // keeps the stop. sa_mask is arbitrary: the kernel
        // applies it and the mirror retains its readback
        // verbatim.
        let base_flags = SA_RESTORER_FLAG | (libc::SA_SIGINFO as u64);
        let allowed_flags = base_flags
            | (libc::SA_NODEFER as u64)
            | (libc::SA_ONSTACK as u64)
            | (libc::SA_RESTART as u64);
        if action.flags & base_flags != base_flags || action.flags & !allowed_flags != 0 {
            return None;
        }
        // SA_ONSTACK onto an enabled altstack needs the
        // witnessed size floor; onto a disabled altstack the
        // kernel's normal-stack fallback is admitted as-is.
        if action.flags & (libc::SA_ONSTACK as u64) != 0 {
            let alt = self.registry.altstack();
            let enabled = alt.flags & libc::SS_DISABLE == 0;
            if enabled && (alt.sp == 0 || alt.size < 8192) {
                return None;
            }
        }
        let t = self.translation.as_ref()?;
        if !t.block_gen.contains_key(&action.handler) {
            return None;
        }
        // The restorer is the only guest code the sigreturn
        // flow executes untranslated, so its bytes are proven
        // to be exactly the two-instruction sigreturn
        // trampoline here, before injection. Any other shape
        // (extra insns, unreadable) keeps the recovered stop.
        let mut restorer_bytes = [0u8; 7];
        if read_mem(&self.guard.tracee, action.restorer, &mut restorer_bytes).is_err()
            || restorer_bytes != SIGRETURN_RESTORER
        {
            return None;
        }
        Some(action)
    }

    /// One genuine delivery's front half: rewrite the stopped
    /// tracee to exact recovered source state, inject the
    /// signal so the kernel builds the real frame and enters
    /// the common stub, validate the frame against recovery,
    /// and return the handler-entry source state (kernel
    /// arguments intact, RIP at the source handler) together
    /// with the frames built, bottom first.
    ///
    /// Back-to-back setup (I1-G1): when another signal is
    /// pending and unblocked under the handler-entry mask, the
    /// kernel builds that signal's frame immediately on top,
    /// before the stub ever runs, and reports its delivery
    /// stop with RIP at the stub entry. The frame just built is
    /// validated and recorded exactly as at a stub trap; its
    /// guest-visible handler entry (the source handler, never
    /// the stub address) becomes the interrupted state the next
    /// signal is injected over, so the next frame's ucontext
    /// names the source handler as Linux would natively. An
    /// ineligible next signal, or a positive-code one outside the
    /// fault set, is a recovered `AsyncSignal` stop at that
    /// handler entry (no handler insn retired);
    /// any other provenance mismatch once injection starts is
    /// a named substrate refusal with the guest left stopped.
    fn deliver_signal(
        &self,
        action: GuestAction,
        recovered: &crate::recovery::RecoveredStop,
        data: &JitData,
        gen_mid: Option<u64>,
        active: &[ActiveFrame],
    ) -> Result<(GuestState, Vec<ActiveFrame>), RunError> {
        let mut regs = get_regs(&self.guard.tracee)?;
        apply_state(&mut regs, &recovered.state);
        set_regs(&self.guard.tracee, &regs)?;
        let stub = self.signal_stub_addr();
        let mut frames: Vec<ActiveFrame> = Vec::new();
        // What the frame about to be built must record: the
        // signal, its action, and the interrupted source PC/RSP
        // (plus the exact mid-block re-entry for the first).
        let (mut sig, mut action) = (recovered.signum, action);
        let (mut resume_src, mut resume_rsp) = (recovered.src_pc, recovered.state.rsp);
        let mut resume_gen_mid = gen_mid;
        self.cont(sig)?;
        loop {
            let status = wait_stop(&self.guard.tracee)?;
            if !libc::WIFSTOPPED(status) {
                return Err(self.unexpected_stop("signal stub stop provenance"));
            }
            let stop_sig = libc::WSTOPSIG(status);
            let stub_regs = get_regs(&self.guard.tracee)?;
            #[cfg(feature = "test-seams")]
            self.apply_kgen_seam(status)?;
            let si = stop_siginfo(&self.guard.tracee, stop_sig);
            #[cfg(feature = "test-seams")]
            self.note_siginfo(SeenSite::Stub, status);
            let stub_trap = stop_sig == libc::SIGTRAP
                && stub_regs.rip == stub + 1
                && si.is_some_and(|(signo, code, _)| {
                    signo == libc::SIGTRAP && is_breakpoint_cause(code)
                });
            let class = classify_stop(
                Phase::Generated,
                stop_sig,
                status >> 16,
                si.map(|(signo, code, _)| (signo, code)),
                false,
            );
            let back_to_back = !stub_trap
                && stub_regs.rip == stub
                && matches!(class, StopClass::Async | StopClass::KernelAsync);
            if !stub_trap && !back_to_back {
                return Err(self.unexpected_stop("signal stub stop provenance"));
            }
            // Either way the kernel has just built `sig`'s frame
            // and set up its handler arguments: validate it.
            let frame_rsp = stub_regs.rsp;
            let uc_addr = stub_regs.rdx;
            let frame_rip = self.read_word(uc_greg_addr(uc_addr, GREG_RIP))?;
            let frame_rsp_word = self.read_word(uc_greg_addr(uc_addr, GREG_RSP))?;
            let pretcode = self.read_word(frame_rsp)?;
            if uc_addr != frame_rsp + 8
                || frame_rip != resume_src
                || frame_rsp_word != resume_rsp
                || pretcode != action.restorer
                || stub_regs.rdi != sig as u64
            {
                return Err(self.unexpected_stop("signal frame state mismatch"));
            }
            frames.push(ActiveFrame {
                restorer: action.restorer,
                frame_rsp,
                uc_addr,
                resume_src_pc: resume_src,
                raw_branches: data.branch_count,
                raw_instructions: data.instruction_count,
                raw_poll: data.poll_remaining,
                resolved_branches: recovered.branches,
                resolved_instructions: recovered.instructions,
                gen_mid: resume_gen_mid,
            });
            let mut handler_state = regs_to_state(&stub_regs);
            handler_state.rip = action.handler;
            if stub_trap {
                return Ok((handler_state, frames));
            }
            // Back-to-back: `stop_sig` interrupts `sig`'s handler
            // before its first instruction. Same eligibility as
            // any async stop, against the stack including every
            // frame built so far.
            // A positive-code signal outside the fault set is never
            // delivered: it skips the lookup and takes the
            // ineligible branch.
            let mut stack = active.to_vec();
            stack.extend_from_slice(&frames);
            let next = if class == StopClass::KernelAsync {
                None
            } else {
                self.delivery_action(stop_sig, &stack, false)
            };
            let Some(next_action) = next else {
                return Err(RunError::Fault(Box::new(Fault {
                    also_pending: Vec::new(),
                    kind: crate::recovery::FaultKind::AsyncSignal,
                    src_pc: action.handler,
                    addr: si.map_or(0, |s| s.2),
                    signum: stop_sig,
                    state: handler_state,
                    branches: recovered.branches,
                    instructions: recovered.instructions,
                })));
            };
            let mut next_regs = stub_regs;
            next_regs.rip = action.handler;
            set_regs(&self.guard.tracee, &next_regs)?;
            resume_src = action.handler;
            resume_rsp = frame_rsp;
            resume_gen_mid = None;
            sig = stop_sig;
            action = next_action;
            self.cont(sig)?;
        }
    }

    /// Read the full resume state from a live signal frame's
    /// ucontext gregs (handler mutations included, by design).
    fn frame_resume_state(&self, uc_addr: u64) -> Result<GuestState, Refuse> {
        let g = |greg: u64| self.read_word(uc_greg_addr(uc_addr, greg));
        Ok(GuestState {
            rax: g(GREG_RAX)?,
            rbx: g(GREG_RBX)?,
            rcx: g(GREG_RCX)?,
            rdx: g(GREG_RDX)?,
            rsi: g(GREG_RSI)?,
            rdi: g(GREG_RDI)?,
            rbp: g(GREG_RBP)?,
            rsp: g(GREG_RSP)?,
            r8: g(GREG_R8)?,
            r9: g(GREG_R9)?,
            r10: g(GREG_R10)?,
            r11: g(GREG_R11)?,
            r12: g(GREG_R12)?,
            r13: g(GREG_R13)?,
            r14: g(GREG_R14)?,
            r15: g(GREG_R15)?,
            rflags: g(GREG_EFLAGS)?,
            rip: g(GREG_RIP)?,
        })
    }

    /// Back half of the round trip, entered at the translated
    /// handler's return exit (`handler_state` is the common
    /// exit's saved state, RSP still at the frame): read the
    /// resume state from the frame, require a block start
    /// there (mid-block splitting is I1-E), rewrite only the
    /// frame resume RIP to that block's generated entry, and
    /// execute the guest restorer's `rt_sigreturn` genuinely
    /// under syscall stops. Returns the resume source state;
    /// the dispatcher loop re-enters it through the normal
    /// JitData write, so no generated code runs on stale data.
    /// The restorer's two retired instructions (`mov` +
    /// `syscall`) are credited by the caller: they are guest
    /// code the kernel really executed.
    /// Returns the resume source state plus the one-shot
    /// generated-entry override for an exact mid-block
    /// re-entry (`None` = normal block-start entry).
    fn sigreturn_resume(
        &self,
        registry: &mut SignalRegistry,
        frame: &ActiveFrame,
        handler_state: &GuestState,
    ) -> Result<(GuestState, Option<u64>), RunError> {
        let t = self.translation.as_ref().expect("prepared");
        let resume = self.frame_resume_state(frame.uc_addr)?;
        // Disposition changes under a live frame (I1-F)
        // affect future deliveries only; this frame's
        // recorded restorer stays authoritative for its pop.
        // Re-prove the exact restorer shape at resume time:
        // admission-time proof alone would credit +2 to
        // whatever the handler left at the restorer address.
        let mut restorer_now = [0u8; 7];
        if read_mem(&self.guard.tracee, frame.restorer, &mut restorer_now).is_err()
            || restorer_now != SIGRETURN_RESTORER
        {
            return Err(self.unexpected_stop("restorer shape changed under live frame"));
        }
        // Block-start resume (including a handler-mutated RIP
        // that lands on a block start) re-enters through the
        // normal dispatcher credit path. Mid-block resume is
        // admitted only at the exact interrupted insn, whose
        // block precredit is already in the raw totals the
        // caller re-bases onto; a mutated mid-block RIP would
        // miscount the skipped prefix and fails closed.
        let (gen_entry, gen_override) = if let Some(&gpc) = t.block_gen.get(&resume.rip) {
            (gpc, None)
        } else if resume.rip == frame.resume_src_pc {
            match frame.gen_mid {
                Some(gpc) => (gpc, Some(gpc)),
                None => {
                    return Err(self.unexpected_stop("sigreturn resume has no exact re-entry"));
                }
            }
        } else {
            return Err(self.unexpected_stop("sigreturn resume PC mutated off block start"));
        };
        write_mem(
            &self.guard.tracee,
            uc_greg_addr(frame.uc_addr, GREG_RIP),
            &gen_entry.to_le_bytes(),
        )?;
        if self.read_word(uc_greg_addr(frame.uc_addr, GREG_RIP))? != gen_entry {
            return Err(self.unexpected_stop("sigreturn frame rewrite"));
        }
        let mut regs = get_regs(&self.guard.tracee)?;
        apply_state(&mut regs, handler_state);
        regs.rip = frame.restorer;
        regs.rsp = frame.frame_rsp + 8;
        set_regs(&self.guard.tracee, &regs)?;
        for phase in [Phase::SyscallEntry, Phase::SyscallExit] {
            self.guard
                .tracee
                .cont_syscall(0)
                .map_err(seam_err("PTRACE_SYSCALL sigreturn"))?;
            let status = wait_stop(&self.guard.tracee)?;
            if !libc::WIFSTOPPED(status) {
                return Err(Refuse::RemoteSubstrate {
                    operation: "remote guest ended during sigreturn",
                    errno: 0,
                }
                .into());
            }
            let sig = libc::WSTOPSIG(status);
            let si = stop_siginfo(&self.guard.tracee, sig);
            if classify_stop(
                phase,
                sig,
                status >> 16,
                si.map(|(signo, code, _)| (signo, code)),
                false,
            ) != StopClass::SyscallStop
            {
                return Err(self.unexpected_stop("sigreturn stop provenance"));
            }
            if phase == Phase::SyscallEntry {
                let entry = get_regs(&self.guard.tracee)?;
                if entry.orig_rax != libc::SYS_rt_sigreturn as u64 {
                    return Err(self.unexpected_stop("restorer did not enter rt_sigreturn"));
                }
            }
        }
        let restored = get_regs(&self.guard.tracee)?;
        let mut expected = resume;
        expected.rip = gen_entry;
        let got = regs_to_state(&restored);
        // Full GPR equality against the frame; flags compare
        // only guest-visible status/DF bits (the kernel
        // sanitizes privilege-adjacent flag bits on restore).
        const FLAG_CMP: u64 = 0x8d5 | 0x400;
        let gprs_match = got.rax == expected.rax
            && got.rbx == expected.rbx
            && got.rcx == expected.rcx
            && got.rdx == expected.rdx
            && got.rsi == expected.rsi
            && got.rdi == expected.rdi
            && got.rbp == expected.rbp
            && got.rsp == expected.rsp
            && got.r8 == expected.r8
            && got.r9 == expected.r9
            && got.r10 == expected.r10
            && got.r11 == expected.r11
            && got.r12 == expected.r12
            && got.r13 == expected.r13
            && got.r14 == expected.r14
            && got.r15 == expected.r15
            && got.rip == expected.rip;
        if !gprs_match || got.rflags & FLAG_CMP != expected.rflags & FLAG_CMP {
            return Err(self.unexpected_stop("sigreturn restored state mismatch"));
        }
        // The kernel restored the pre-delivery mask from the
        // frame; re-mirror it from authoritative readback.
        let mask = read_sigblk(self.guard.tracee.pid())?;
        registry.set_mask(mask);
        Ok((resume, gen_override))
    }

    /// Original-phase stop: exact source state at `src_pc`,
    /// never a generated-map lookup. The stepped instruction
    /// has not retired, so instruction credit is the exact
    /// retired-before total for its block; branches stand as
    /// credited at the preceding exit trap.
    fn source_fault(
        &self,
        class: StopClass,
        sig: i32,
        addr: u64,
        src_pc: u64,
        regs: &libc::user_regs_struct,
        data: &JitData,
    ) -> Fault {
        let t = self.translation.as_ref().expect("prepared");
        let mut state = regs_to_state(regs);
        state.rip = src_pc;
        let (kind, instructions) = crate::recovery::kind_and_retired(
            t,
            self.profile,
            if matches!(class, StopClass::Async | StopClass::KernelAsync) {
                crate::recovery::FaultKind::AsyncSignal
            } else {
                crate::recovery::FaultKind::GuestFault
            },
            data.instruction_count,
            src_pc,
        );
        Fault {
            also_pending: Vec::new(),
            kind,
            src_pc,
            addr,
            signum: sig,
            state,
            branches: data.branch_count,
            instructions,
        }
    }

    fn unexpected_stop(&self, operation: &'static str) -> RunError {
        Refuse::RemoteSubstrate {
            operation,
            errno: 0,
        }
        .into()
    }

    /// Run one original instruction at `pc` in the child (nondet
    /// pass-through) with `PTRACE_CONT` to an int3
    /// planted at its successor `pc + len`, never by single-step:
    /// some hypervisors lose the single-step trap of an intercepted
    /// CPUID. `len` is the length of the caller's own nondet term at
    /// `pc`. Returns the resulting guest state, or
    /// `OrigStep::Interrupted` when the kernel presented an
    /// asynchronous signal-delivery stop before the instruction ran
    /// (I1-H H2b, W3).
    ///
    /// This is the engine's ONE original-step path (W1 I11):
    /// `original_step_attempts` counts each attempt here, in
    /// every build, after the plant and before the resume request (a
    /// resume that fails is counted too). The source guard pins the
    /// plant call at exactly one site, this one.
    ///
    /// Provenance guard for `Interrupted`, all three of:
    /// (g1) the stop's RIP is `pc`; (g2) every GPR equals the
    /// recorded copy; (g3) RFLAGS equals the recorded copy
    /// exactly. The recorded copy is the state written just
    /// below, kept in a local: never a re-read of the child's
    /// registers (I1-H H2 note c). There is no TF exception:
    /// the kernel's `get_flags` hides a ptrace-forced TF, so a
    /// TF difference is the guest's own and refuses by name.
    ///
    /// Every stop is judged by `judge_breakpoint_stop`: only SIGTRAP
    /// with `SI_KERNEL` at `pc + len + 1`, `orig_rax` -1 and the live
    /// token completes, and then RIP is set to `pc + len` and read
    /// back; any other stop that is not the guarded pre-step stop
    /// refuses by name. The planted byte is restored, and read back,
    /// before any stop is acted on (`BreakpointScope`); a failed
    /// restore poisons the executable.
    fn step_original(
        &self,
        mut state: GuestState,
        pc: u64,
        len: usize,
        data: &JitData,
    ) -> Result<OrigStep, RunError> {
        state.rip = pc;
        self.set_guest_regs(&state)?;
        let recorded = state;
        #[cfg(feature = "test-seams")]
        let (guard_pc, recorded) = self.perturb_w3_guard(pc, recorded);
        #[cfg(not(feature = "test-seams"))]
        let guard_pc = pc;
        let pre = PreStep {
            state,
            successor: pc.wrapping_add(len as u64),
            guard_pc,
            guard_state: recorded,
        };
        let serial = self.expected_breakpoint_serial.get();
        let token = match planted::plant(&self.guard.tracee, pre.successor, serial) {
            Ok(token) => token,
            Err(planted::PlantError::Refused(r)) => return Err(r.into()),
            Err(planted::PlantError::Torn(r)) => {
                self.poisoned.set(true);
                return Err(r.into());
            }
        };
        let mut scope = BreakpointScope {
            exe: self,
            token,
            armed: true,
        };
        // The pre-original-step signal still lands before the resume,
        // so its stop is the guarded pre-step stop.
        #[cfg(feature = "test-seams")]
        if let Some(sig) = self.take_step_plan_signal(StepKind::Cpuid) {
            // This tracer's own traced child (`remote/seams.rs`).
            seams::send_signal(self.guard.tracee.pid(), sig)
                .map_err(seam_err("test pre-original-step signal"))?;
        }
        // W1 I11: the attempt is counted before the resume
        // request, so a resume that fails is counted too.
        self.original_step_attempts
            .set(self.original_step_attempts.get() + 1);
        self.guard.tracee.cont(0).map_err(seam_err("PTRACE_CONT"))?;
        let status = wait_stop(&self.guard.tracee)?;
        if !libc::WIFSTOPPED(status) {
            scope.reaped();
            return Err(Refuse::RemoteSubstrate {
                operation: "remote guest ended during step",
                errno: 0,
            }
            .into());
        }
        let regs = get_regs(&self.guard.tracee)?;
        let sig = libc::WSTOPSIG(status);
        #[cfg(feature = "test-seams")]
        self.apply_kgen_seam(status)?;
        let si = stop_siginfo(&self.guard.tracee, sig);
        #[cfg(feature = "test-seams")]
        self.note_siginfo(SeenSite::OriginalStep, status);
        #[cfg_attr(not(feature = "test-seams"), allow(unused_mut))]
        let mut obs = BreakpointObs {
            sig,
            event: status >> 16,
            si: si.map(|(signo, code, _)| (signo, code)),
            regs,
        };
        // The RIP-offset seam moves the judged comparand only.
        #[cfg(feature = "test-seams")]
        if let Some(offset) = self.breakpoint_rip_offset {
            obs.regs.rip = obs.regs.rip.wrapping_add(offset);
        }
        let verdict = judge_breakpoint_stop(&self.expected_breakpoint_serial, token, &obs, &pre);
        scope.finish()?;
        match verdict {
            BreakpointStop::Completed => {
                let mut rewound = regs;
                rewound.rip = pre.successor;
                set_regs(&self.guard.tracee, &rewound)?;
                let back = get_regs(&self.guard.tracee)?;
                if back.rip != pre.successor {
                    return Err(self.unexpected_stop("original step: rip not at successor"));
                }
                #[cfg(feature = "test-seams")]
                {
                    self.breakpoint_steps.set(self.breakpoint_steps.get() + 1);
                    self.step_plan_progress(StepKind::Cpuid);
                }
                Ok(OrigStep::Done(regs_to_state(&back)))
            }
            BreakpointStop::NotExecuted(StopClass::Async) => Ok(OrigStep::Interrupted {
                sig,
                addr: si.map_or(0, |s| s.2),
            }),
            // The same guard for a kernel-async stop: the signal is never
            // delivered, so it stops as an asynchronous fault at the
            // cpuid. A fault there is the guest's own (SourceFault).
            BreakpointStop::NotExecuted(class) => Err(RunError::Fault(Box::new(
                self.source_fault(class, sig, si.map_or(0, |s| s.2), pc, &regs, data),
            ))),
            BreakpointStop::Refused(operation) => Err(self.unexpected_stop(operation)),
        }
    }

    /// Test seam (I1-H H2c, H2d): the signal to send before this
    /// attempt at a step of `kind`, if the plan for this kind at the
    /// current depth still owes one for the current step. Either way
    /// the front entry is marked attempted.
    #[cfg(feature = "test-seams")]
    fn take_step_plan_signal(&self, kind: StepKind) -> Option<i32> {
        let depth = self.seams.seam_depth.get();
        let mut plans = self.seams.step_plans.borrow_mut();
        let plan = plans
            .iter_mut()
            .find(|p| p.kind == kind && p.depth == depth)?;
        let sig = plan.sig;
        let owed = plan.per_step.front_mut()?;
        plan.attempted = true;
        if *owed > 0 {
            *owed -= 1;
            Some(sig)
        } else {
            None
        }
    }

    /// Test seam (I1-H H2d): the step of `kind` at the current depth
    /// made progress, so its plan moves to the next step.
    #[cfg(feature = "test-seams")]
    fn step_plan_progress(&self, kind: StepKind) {
        let depth = self.seams.seam_depth.get();
        for p in self.seams.step_plans.borrow_mut().iter_mut() {
            if p.kind == kind && p.depth == depth {
                p.per_step.pop_front();
                p.attempted = false;
            }
        }
    }

    /// Test seam (I1-H H2d): a sigreturn pop left `depth` frames. A
    /// plan deeper than that whose front step was attempted lost that
    /// step (a resume-RIP skip abandoned it), so its front pops. This
    /// is independent of the production counters.
    #[cfg(feature = "test-seams")]
    fn plans_on_frame_pop(&self, depth: usize) {
        for p in self.seams.step_plans.borrow_mut().iter_mut() {
            if p.depth > depth && p.attempted {
                p.per_step.pop_front();
                p.attempted = false;
            }
        }
    }

    /// Test seam (I1-H H2d): send the enter-stop signal planned for
    /// this SYSCALL-arm enter stop at the current depth, if any.
    #[cfg(feature = "test-seams")]
    fn enter_stop_signal(&self) -> Result<(), Refuse> {
        let depth = self.seams.seam_depth.get();
        let index = {
            let mut seen = self.seams.enter_stops.borrow_mut();
            if seen.len() <= depth {
                seen.resize(depth + 1, 0);
            }
            seen[depth] += 1;
            seen[depth] - 1
        };
        let mut planned = self.seams.enter_stop_signals.borrow_mut();
        if let Some(at) = planned.iter().position(|e| e.0 == depth && e.1 == index) {
            let (_, _, sig) = planned.remove(at);
            // This tracer's own traced (single-threaded) child
            // (`remote/seams.rs`).
            seams::send_thread_signal(self.guard.tracee.pid(), sig)
                .map_err(seam_err("test enter-stop signal"))?;
        }
        Ok(())
    }

    /// Test seam (I1-H H2d): record one delivery in the log.
    #[cfg(feature = "test-seams")]
    fn log_delivery(&self, class: DeliveryClass, signum: i32, src_pc: u64, raw_rax: u64) {
        let mut report = self.seams.arrival_report.borrow_mut();
        let sigaction_finishes = report.sigaction_finishes;
        report.delivery_log.push(DeliveryRecord {
            class,
            signum,
            src_pc,
            raw_rax,
            sigaction_finishes,
        });
    }

    /// Test seam (I1-H H2d): the signals the step plans still owe.
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn plan_unsent_for_test(&self) -> u64 {
        self.seams
            .step_plans
            .borrow()
            .iter()
            .flat_map(|p| p.per_step.iter())
            .map(|&n| u64::from(n))
            .sum()
    }

    /// Test seam (I1-H H2b): apply `set_w3_guard_perturb_for_test`
    /// to the W3 guard's comparands only: the PC the stop's RIP
    /// is compared against, or the recorded pre-step copy.
    #[cfg(feature = "test-seams")]
    fn perturb_w3_guard(&self, pc: u64, mut recorded: GuestState) -> (u64, GuestState) {
        match self.seams.w3_guard_perturb {
            Some(W3Perturb::Pc) => return (pc ^ 1, recorded),
            Some(W3Perturb::Gpr) => recorded.rbx ^= 1,
            Some(W3Perturb::Rflags) => recorded.rflags ^= 1,
            Some(W3Perturb::OrigRax) | None => {}
        }
        (pc, recorded)
    }

    /// Test seam (I1-H H2d): `perturb_w3_guard` for the W3s guard,
    /// plus the `orig_rax` value g4 expects.
    #[cfg(feature = "test-seams")]
    fn perturb_w3s_guard(&self, pc: u64, recorded: GuestState) -> (u64, GuestState, u64) {
        let (pc, recorded) = self.perturb_w3_guard(pc, recorded);
        let orig_rax = if self.seams.w3_guard_perturb == Some(W3Perturb::OrigRax) {
            u64::MAX ^ 1
        } else {
            u64::MAX
        };
        (pc, recorded, orig_rax)
    }

    /// The W3s provenance guard (I1-H H2d, g1-g4). An entry-phase
    /// signal stop is the unexecuted `syscall` at `pc` only if: RIP
    /// is `pc` (g1); every general register equals the recorded copy
    /// of the state this step wrote (g2); RFLAGS are equal (g3); and
    /// the raw `orig_rax` is -1 (g4). The interrupt and exception
    /// entries in scope set `orig_rax` to -1, `apply_state` never
    /// writes it, and an entered syscall holds its number there
    /// (arch/x86/entry/entry_64.S idtentry; asm/syscall.h).
    ///
    /// g4 rests on an invariant that the rest of this file must keep.
    /// In a restart-rewound state (RIP back at `pc`) g1-g3 can all
    /// pass, and `orig_rax` holding the call number is what tells it
    /// apart. That works only because the stop before this step was
    /// an exception entry (the common exit's int3), which leaves
    /// `orig_rax` at -1, and because `set_guest_regs` never writes
    /// `orig_rax` (see the note there). If a path ever stepped a
    /// `syscall` straight after a syscall-exit stop, `orig_rax` would
    /// still hold the old number and W3s would refuse: fail-closed,
    /// at a cost in liveness only.
    fn w3s_provenance(
        &self,
        pc: u64,
        recorded: &GuestState,
        regs: &libc::user_regs_struct,
    ) -> bool {
        #[cfg(feature = "test-seams")]
        let (pc, recorded, orig_rax) = self.perturb_w3s_guard(pc, *recorded);
        #[cfg(not(feature = "test-seams"))]
        let (recorded, orig_rax) = (*recorded, u64::MAX);
        let got = regs_to_state(regs);
        let gprs = |s: GuestState| GuestState {
            rip: 0,
            rflags: 0,
            ..s
        };
        let rip_ok = got.rip == pc;
        let gprs_ok = gprs(got) == gprs(recorded);
        let rflags_ok = got.rflags == recorded.rflags;
        // g4: sound only while `set_guest_regs` never writes
        // `orig_rax` (the invariant in this function's doc).
        let orig_rax_ok = regs.orig_rax == orig_rax;
        rip_ok && gprs_ok && rflags_ok && orig_rax_ok
    }

    /// Execute one genuine guest syscall at `pc` via
    /// PTRACE_SYSCALL entry/exit stops. Returns the resulting
    /// guest state (kernel-produced clobbers included). An
    /// interrupted call (restart code at the exit stop) fails
    /// closed by name here; only the I1-G2 pass-through arm
    /// handles it, through `step_syscall_or_interrupt`.
    fn step_syscall(
        &self,
        state: GuestState,
        pc: u64,
        data: &JitData,
    ) -> Result<Stepped, RunError> {
        match self.step_syscall_or_interrupt(state, pc, data)? {
            Stepped::Interrupted(_) => {
                Err(self.unexpected_stop("syscall restart pending at exit stop"))
            }
            stepped => Ok(stepped),
        }
    }

    /// `step_syscall`, but an exit stop whose result is a
    /// kernel restart code returns `Stepped::Interrupted` with
    /// the child still at that stop: a signal interrupted the
    /// call in the kernel, which has not yet decided between
    /// restarting it and `-EINTR`. Nothing is credited.
    fn step_syscall_or_interrupt(
        &self,
        state: GuestState,
        pc: u64,
        data: &JitData,
    ) -> Result<Stepped, RunError> {
        self.step_syscall_or_interrupt_checked(state, pc, data, false)
    }

    fn step_syscall_or_interrupt_checked(
        &self,
        mut state: GuestState,
        pc: u64,
        data: &JitData,
        verify_entry: bool,
    ) -> Result<Stepped, RunError> {
        state.rip = pc;
        self.set_guest_regs(&state)?;
        // The copy the W3s guard compares against: exactly the state
        // written, staged argument included (I1-H H2d, g2).
        let recorded = state;
        #[cfg(feature = "test-seams")]
        if let Some(sig) = self.take_step_plan_signal(StepKind::Syscall) {
            // This tracer's own traced child (`remote/seams.rs`).
            seams::send_signal(self.guard.tracee.pid(), sig)
                .map_err(seam_err("test pre-syscall-step signal"))?;
        }
        for phase in [Phase::SyscallEntry, Phase::SyscallExit] {
            self.guard
                .tracee
                .cont_syscall(0)
                .map_err(seam_err("PTRACE_SYSCALL"))?;
            let status = wait_stop(&self.guard.tracee)?;
            if !libc::WIFSTOPPED(status) {
                return Err(Refuse::RemoteSubstrate {
                    operation: "remote guest ended during syscall",
                    errno: 0,
                }
                .into());
            }
            let sig = libc::WSTOPSIG(status);
            #[cfg(feature = "test-seams")]
            self.apply_kgen_seam(status)?;
            let si = stop_siginfo(&self.guard.tracee, sig);
            #[cfg(feature = "test-seams")]
            self.note_siginfo(SeenSite::SyscallStep, status);
            match classify_stop(
                phase,
                sig,
                status >> 16,
                si.map(|(signo, code, _)| (signo, code)),
                false,
            ) {
                StopClass::SyscallStop => {
                    if phase == Phase::SyscallEntry && verify_entry {
                        let entry_regs = get_regs(&self.guard.tracee)?;
                        if entry_regs.rip != pc.wrapping_add(2)
                            || entry_regs.orig_rax as u32 != recorded.rax as u32
                        {
                            return Err(self.unexpected_stop(
                                "elf syscall entry: rip or orig_rax disagrees with exit_src",
                            ));
                        }
                    }
                    #[cfg(feature = "test-seams")]
                    if phase == Phase::SyscallEntry {
                        self.mark_syscall_entry();
                        self.step_plan_progress(StepKind::Syscall);
                        self.enter_stop_signal()?;
                    }
                }
                // I1-H H2d, W3s: a signal reported before the `syscall`
                // ran (on return to user at `pc`). Delivered by the
                // caller only with the full provenance proof.
                StopClass::Async if phase == Phase::SyscallEntry => {
                    let regs = get_regs(&self.guard.tracee)?;
                    if self.w3s_provenance(pc, &recorded, &regs) {
                        return Ok(Stepped::EntryInterrupted {
                            sig,
                            addr: si.map_or(0, |s| s.2),
                        });
                    }
                    return Err(
                        self.unexpected_stop("syscall step: signal stop not at the pre-step state")
                    );
                }
                // The same proof; the signal is never delivered, so it
                // stops as an asynchronous fault at the `syscall`.
                StopClass::KernelAsync if phase == Phase::SyscallEntry => {
                    let regs = get_regs(&self.guard.tracee)?;
                    if self.w3s_provenance(pc, &recorded, &regs) {
                        return Err(RunError::Fault(Box::new(self.source_fault(
                            StopClass::KernelAsync,
                            sig,
                            si.map_or(0, |s| s.2),
                            pc,
                            &regs,
                            data,
                        ))));
                    }
                    return Err(
                        self.unexpected_stop("syscall step: signal stop not at the pre-step state")
                    );
                }
                class @ (StopClass::Async | StopClass::SourceFault) => {
                    let regs = get_regs(&self.guard.tracee)?;
                    return Err(RunError::Fault(Box::new(self.source_fault(
                        class,
                        sig,
                        si.map_or(0, |s| s.2),
                        pc,
                        &regs,
                        data,
                    ))));
                }
                _ => return Err(self.unexpected_stop("unexpected syscall stop provenance")),
            }
        }
        // A syscall-exit stop whose result is a kernel restart
        // code is not completion: a signal interrupted the
        // syscall in the kernel and it would restart on resume.
        // Never credit it, never translate it into an async
        // fault, and never resume the child on presumed
        // completion: the caller either delivers the signal
        // (I1-G2) or fails closed.
        let regs = get_regs(&self.guard.tracee)?;
        if is_syscall_restart(regs.rax) {
            return Ok(Stepped::Interrupted(regs));
        }
        Ok(Stepped::Done(regs_to_state(&regs)))
    }

    /// Deliver `sig`, which stopped the child before the step at
    /// `data.exit_src` ran: an original `cpuid` step (I1-H H2b, W3) or
    /// a `syscall` that never entered the kernel (I1-H H2d, W3s). It
    /// recovers exactly what a common-exit stop at that instruction
    /// recovers: the source state there, nothing credited for it. It
    /// owns every effect of the transition: the delivery, the new
    /// frames, the exit count, the resumed poll budget and both totals.
    /// Without an eligible action (or a resume entry) it returns the
    /// recovered `Fault` and changes nothing. It does the same, as an
    /// `ExecutorError`, when the block-head instruction credit is
    /// missing (`recovery::kind_and_retired`). After sigreturn the exit
    /// stub re-exits, and the whole step runs again against the
    /// handler's registers, memory and registry. The raw poll budget
    /// here is at least 1 (the block body was entered past a non-zero
    /// `jnz`).
    fn deliver_before_step(
        &self,
        sig: i32,
        addr: u64,
        state: &GuestState,
        data: &JitData,
        active: &mut Vec<ActiveFrame>,
        totals: RunTotals<'_>,
    ) -> Result<GuestState, RunError> {
        let Some(t) = self.translation.as_ref() else {
            return Err(Refuse::Arch {
                what: "remote executable not prepared",
            }
            .into());
        };
        let src = data.exit_src;
        let (kind, instructions) = crate::recovery::kind_and_retired(
            t,
            self.profile,
            crate::recovery::FaultKind::AsyncSignal,
            data.instruction_count,
            src,
        );
        let recovered = crate::recovery::RecoveredStop {
            kind,
            src_pc: src,
            addr,
            signum: sig,
            state: GuestState { rip: src, ..*state },
            branches: data.branch_count,
            instructions,
        };
        let resume = src_resume_entry(t, src);
        let action = self
            .delivery_action(sig, active, false)
            .filter(|_| resume.is_some() && kind == crate::recovery::FaultKind::AsyncSignal);
        let Some(action) = action else {
            return Err(RunError::Fault(Box::new(Self::fault_from(recovered))));
        };
        // Before a step: no generated PC.
        #[cfg(feature = "test-seams")]
        self.record_seam_delivery(sig, 0, &recovered);
        let (handler_state, frames) =
            self.deliver_signal(action, &recovered, data, resume.unwrap_or_default(), active)?;
        active.extend(frames);
        *totals.exits += 1;
        *totals.poll_remaining = self.resume_budget(data.poll_remaining);
        *totals.branches = recovered.branches;
        *totals.instructions = recovered.instructions;
        Ok(handler_state)
    }

    /// I1-G2: deliver the signal that interrupted the syscall
    /// at `pc`, from its exit stop (`regs`, result a restart
    /// code). The child resumes once and must stop for the
    /// interrupting signal with the restart code intact; that
    /// signal must be eligible for delivery, or the run stops
    /// by name without injecting anything (no transparent
    /// no-handler restart, no `restart_syscall`). It is
    /// injected with RAX still holding the restart code, so the
    /// kernel's `handle_signal` applies the restart rule itself:
    /// `-ERESTARTNOHAND`/`-ERESTART_RESTARTBLOCK` become
    /// `-EINTR`, `-ERESTARTSYS` restarts only under
    /// `SA_RESTART`. The tracer predicts the outcome and the
    /// frame must match it: ucontext RIP at the syscall (restart)
    /// or after it (`-EINTR`), ucontext RAX the syscall number
    /// or `-EINTR`. A `-EINTR` completion credits the syscall
    /// instruction once (returned as `credit`); a restarted
    /// attempt is not credited, and its frame resumes at the
    /// syscall through the existing exact re-entry (the exit
    /// stub's pristine entry, counters exact) so the call steps
    /// again after the handler.
    fn deliver_at_syscall_exit(
        &self,
        regs: libc::user_regs_struct,
        pc: u64,
        data: &JitData,
        active: &[ActiveFrame],
    ) -> Result<(GuestState, Vec<ActiveFrame>, u64), RunError> {
        let t = self.translation.as_ref().expect("prepared");
        let code = regs.rax as i64;
        let nr = regs.orig_rax;
        // PTRACE_SYSCALL, not CONT: if no signal were pending,
        // the kernel's no-handler restart must stop at the next
        // syscall entry instead of running the guest.
        self.guard
            .tracee
            .cont_syscall(0)
            .map_err(seam_err("PTRACE_SYSCALL restart"))?;
        let status = wait_stop(&self.guard.tracee)?;
        if !libc::WIFSTOPPED(status) || libc::WSTOPSIG(status) == (libc::SIGTRAP | 0x80) {
            return Err(self.unexpected_stop("syscall restart without a delivery stop"));
        }
        let sig = libc::WSTOPSIG(status);
        #[cfg(feature = "test-seams")]
        self.apply_kgen_seam(status)?;
        let si = stop_siginfo(&self.guard.tracee, sig);
        #[cfg(feature = "test-seams")]
        self.note_siginfo(SeenSite::RestartExit, status);
        let stop = get_regs(&self.guard.tracee)?;
        // Asynchronous provenance: the existing asynchronous-code
        // class, or a positive code outside the fault set.
        let async_stop = status >> 16 == 0
            && si.is_some_and(|(signo, si_code, _)| {
                signo == sig && (si_code <= 0 || !crate::recovery::is_fault_signal(sig))
            });
        if !async_stop || stop.rip != pc + 2 || stop.rax != regs.rax || stop.orig_rax != nr {
            return Err(self.unexpected_stop("syscall restart stop provenance"));
        }
        // A positive-code signal outside the fault set is never
        // delivered: nothing is credited, restarted or injected.
        let positive = si.is_some_and(|(_, si_code, _)| si_code > 0);
        let action = if positive {
            None
        } else {
            self.delivery_action(sig, active, false)
        };
        let Some(action) = action else {
            return Err(self.unexpected_stop("syscall restart: signal not eligible for delivery"));
        };
        let restart = match code {
            ERESTARTSYS => action.flags & (libc::SA_RESTART as u64) != 0,
            ERESTARTNOHAND | ERESTART_RESTARTBLOCK => false,
            // Always restarts, even with a handler; no admitted
            // syscall produces it.
            ERESTARTNOINTR => {
                return Err(self.unexpected_stop("syscall restart code not admitted"));
            }
            _ => return Err(self.unexpected_stop("syscall restart code unknown")),
        };
        let eintr = (-(libc::EINTR as i64)) as u64;
        let (resume_pc, uc_rax) = if restart { (pc, nr) } else { (pc + 2, eintr) };
        let gen_mid = if restart && !t.block_gen.contains_key(&pc) {
            let Some(gpc) = gen_for_midblock(t, pc) else {
                return Err(self.unexpected_stop("syscall restart has no exact re-entry"));
            };
            Some(gpc)
        } else {
            None
        };
        let credit = u64::from(!restart);
        let recovered = crate::recovery::RecoveredStop {
            kind: crate::recovery::FaultKind::AsyncSignal,
            src_pc: resume_pc,
            addr: si.map_or(0, |s| s.2),
            signum: sig,
            state: regs_to_state(&stop),
            branches: data.branch_count,
            instructions: data.instruction_count + credit,
        };
        let (handler_state, frames) =
            self.deliver_signal(action, &recovered, data, gen_mid, active)?;
        #[cfg(feature = "test-seams")]
        self.log_delivery(DeliveryClass::SyscallExit, sig, pc, regs.rax);
        if self.read_word(uc_greg_addr(frames[0].uc_addr, GREG_RAX))? != uc_rax {
            return Err(self.unexpected_stop("syscall restart frame state mismatch"));
        }
        Ok((handler_state, frames, credit))
    }

    /// Step a terminating guest syscall (`SYS_exit` or `SYS_exit_group`)
    /// at `exit_src` through its syscall-entry stop to process exit,
    /// returning the kernel exit code. The checked tracee seam observes
    /// `WIFEXITED` and transitions to `Reaped`, so custody teardown neither
    /// signals nor reaps a second time.
    fn step_exit_syscall(
        &self,
        mut state: GuestState,
        exit_src: u64,
        nr: u32,
    ) -> Result<i32, RunError> {
        state.rip = exit_src;
        self.set_guest_regs(&state)?;
        self.guard
            .tracee
            .cont_syscall(0)
            .map_err(seam_err("PTRACE_SYSCALL (exit entry)"))?;
        let status = wait_stop(&self.guard.tracee)?;
        if !libc::WIFSTOPPED(status)
            || libc::WSTOPSIG(status) != (libc::SIGTRAP | 0x80)
            || (status >> 16) != 0
        {
            return Err(self.unexpected_stop("elf exit syscall: unexpected entry stop"));
        }
        let regs = get_regs(&self.guard.tracee)?;
        if regs.orig_rax as u32 != nr || regs.rip != exit_src.wrapping_add(2) {
            return Err(self.unexpected_stop("elf exit syscall: entry provenance mismatch"));
        }
        self.guard
            .tracee
            .cont_syscall(0)
            .map_err(seam_err("PTRACE_SYSCALL (exit finish)"))?;
        let status = wait_stop(&self.guard.tracee)?;
        if !libc::WIFEXITED(status) {
            return Err(self.unexpected_stop("elf exit syscall: guest did not exit cleanly"));
        }
        Ok(libc::WEXITSTATUS(status))
    }

    /// Run from `state.rip` until a return pops
    /// `return_sentinel`, a named refusal, or a fault — the
    /// remote mirror of the in-process dispatcher loop, with
    /// pass-through stepping in place of handler emulation.
    pub fn run(&mut self, state: GuestState, return_sentinel: u64) -> Result<Outcome, RunError> {
        self.run_inner(state, return_sentinel, None)
    }

    fn run_inner(
        &mut self,
        mut state: GuestState,
        return_sentinel: u64,
        mut elf: Option<&mut ElfRunState>,
    ) -> Result<Outcome, RunError> {
        if self.translation.is_none() {
            return Err(Refuse::Arch {
                what: "remote executable not prepared",
            }
            .into());
        }
        // P1b.1: a failed install may have left the arena torn; such
        // an executable never resumes the guest.
        if self.poisoned.get() {
            return Err(Refuse::CodeInstall {
                src_pc: state.rip,
                reason: "poisoned after a failed install",
                errno: 0,
            }
            .into());
        }
        // A budgeted translation always decrements the budget; run
        // without one, it would wrap below zero and never stop.
        if self.rcb_budget && self.budget_run.is_none() {
            return Err(Refuse::RcbBudget {
                what: "budgeted translation run without a budget",
            }
            .into());
        }
        let mut exits: u64 = 0;
        let (mut tot_branches, mut tot_instructions) = (0u64, 0u64);
        let mut poll_remaining = self.poll_budget();
        // W3 deliveries since the last completed original step
        // (I1-H H2c, `W3_RETRY_LIMIT`).
        let mut w3_consecutive: u32 = 0;
        // Interrupts of the step pending at each frame depth since that
        // step's last progress (I1-H H2d, `W3_RETRY_LIMIT`). Indexed by
        // `active.len()` at the attempt; zero-filled before any index.
        let mut step_retries: Vec<u32> = Vec::new();
        let mut active: Vec<ActiveFrame> = Vec::new();
        let mut pending_gen: Option<u64> = None;
        #[cfg(feature = "test-seams")]
        let _debug_regs = Self::arm_arrival(&self.guard.tracee, self.seams.arrival)?;
        #[cfg(feature = "test-seams")]
        self.seams.enter_stops.borrow_mut().clear();
        loop {
            // The live translation, borrowed afresh each entry: a
            // P1b.1 retranslation replaces it at an INDIRECT exit.
            let Some(t) = self.translation.as_ref() else {
                return Err(Refuse::Arch {
                    what: "remote executable not prepared",
                }
                .into());
            };
            // A mid-block sigreturn resume supplies its exact
            // generated entry once; every other entry resolves
            // through the block index.
            // Budget runs never enter with a budget of 0 (the stub's
            // `dec` would wrap): 0 here is a landing at this point.
            if self.budget_run.as_ref().is_some_and(|b| b.remaining == 0) {
                let out = outcome_at(state, tot_branches, tot_instructions, exits);
                return budget_finish_into(&mut self.budget_run, BudgetEnd::Landed, out);
            }
            let gen_entry = match pending_gen.take() {
                Some(gpc) => gpc,
                None => {
                    let Some(&gpc) = t.block_gen.get(&state.rip) else {
                        let refusal = Refuse::IndirectUnresolved { src_pc: state.rip };
                        if self.budget_run.is_some() {
                            let at = state.rip;
                            let out = outcome_at(state, tot_branches, tot_instructions, exits);
                            let end = BudgetEnd::Handoff { refusal, at };
                            return budget_finish_into(&mut self.budget_run, end, out);
                        }
                        return Err(refusal.into());
                    };
                    gpc
                }
            };
            let seeded_poll = poll_remaining;
            let seeded_budget = self.budget_run.as_ref().map_or(0, |b| b.remaining);
            let mut fresh = JitData::new(state);
            fresh.branch_count = tot_branches;
            fresh.instruction_count = tot_instructions;
            fresh.poll_remaining = poll_remaining;
            fresh.budget_remaining = seeded_budget;
            self.write_jit_data(&fresh)?;
            // The guest state written by the common exit is the
            // source-PC state; only the register RIP is generated.
            if let Some(es) = elf.as_deref_mut() {
                let code_lo = self.info.arena_base;
                let code_hi = code_lo.wrapping_add(t.code.len() as u64);
                if gen_entry < code_lo || gen_entry >= code_hi {
                    return Err(Refuse::RemoteSubstrate {
                        operation: "elf entry outside translated code cache",
                        errno: 0,
                    }
                    .into());
                }
                es.counts.cache_entries += 1;
            }
            let mut entry_state = state;
            entry_state.rip = gen_entry;
            self.set_guest_regs(&entry_state)?;
            self.cont(0)?;
            let status = wait_stop(&self.guard.tracee)?;
            #[cfg(feature = "test-seams")]
            let status = self.filter_arrival_stops(status)?;
            if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                // The wait above already reaped the guest: release an
                // owned child with no second kill or reap, which could
                // reach a reused pid (an attached custody owns none).
                if let Some(owned) = self.guard.owned.take() {
                    owned.release_reaped();
                }
                return Err(Refuse::RemoteSubstrate {
                    operation: "remote guest ended during run",
                    errno: 0,
                }
                .into());
            }
            if !libc::WIFSTOPPED(status) {
                return Err(Refuse::RemoteSubstrate {
                    operation: "remote guest wait state",
                    errno: 0,
                }
                .into());
            }
            let sig = libc::WSTOPSIG(status);
            let regs = get_regs(&self.guard.tracee)?;
            let data = self.read_jit_data()?;
            #[cfg(feature = "test-seams")]
            self.apply_kgen_seam(status)?;
            let si = stop_siginfo(&self.guard.tracee, sig);
            #[cfg(feature = "test-seams")]
            self.note_siginfo(SeenSite::Generated, status);
            // Exact exit-trap proof: the byte before the stopped
            // RIP is itself the final AllSaved common-exit
            // segment (complete save by construction), not
            // merely somewhere inside the common-exit recipe.
            let exact_exit_trap = t.pcmap.lookup(regs.rip.saturating_sub(1)).is_some_and(|e| {
                e.gen_start == regs.rip.saturating_sub(1)
                    && matches!(
                        e.recovery,
                        MapRecovery::CommonExit {
                            stage: CommonStage::AllSaved
                        }
                    )
            });
            match classify_stop(
                Phase::Generated,
                sig,
                status >> 16,
                si.map(|(signo, code, _)| (signo, code)),
                exact_exit_trap,
            ) {
                StopClass::ExitTrap => {}
                StopClass::Async => {
                    let (si_code, addr) = si.map_or((0, 0), |(_, c, a)| (c, a));
                    let gen_pc = if sig == libc::SIGTRAP && is_breakpoint_cause(si_code) {
                        regs.rip.saturating_sub(1)
                    } else {
                        regs.rip
                    };
                    let recovered = self.recovered_stop(sig, si_code, addr, gen_pc, &regs, &data);
                    // I1-E: block-start recovery resumes through
                    // the block index; any other recovered PC
                    // needs an exact mid-block generated
                    // re-entry. Unmapped generated PCs, and
                    // common-exit stops of an INDIRECT (or
                    // unknown) exit, are excluded by
                    // `resume_gen` and keep the outcome below
                    // (I1-H H2b, W1).
                    let resume = resume_gen(t, gen_pc, recovered.src_pc, data.exit_kind);
                    let gen_mid = resume.unwrap_or_default();
                    let resumable = resume.is_some();
                    let action = self.delivery_action(sig, &active, false).filter(|_| {
                        recovered.kind == crate::recovery::FaultKind::AsyncSignal && resumable
                    });
                    if action.is_some() && self.budget_run.is_some() {
                        return Err(Refuse::RcbBudget {
                            what: "signal delivery inside a budgeted stretch",
                        }
                        .into());
                    }
                    if let Some(action) = action {
                        #[cfg(feature = "test-seams")]
                        self.record_seam_delivery(sig, gen_pc, &recovered);
                        #[cfg(feature = "test-seams")]
                        self.log_delivery(
                            DeliveryClass::Generated,
                            sig,
                            recovered.src_pc,
                            regs.rax,
                        );
                        let (handler_state, frames) =
                            self.deliver_signal(action, &recovered, &data, gen_mid, &active)?;
                        active.extend(frames);
                        state = handler_state;
                        exits += 1;
                        poll_remaining = self.resume_budget(data.poll_remaining);
                        tot_branches = recovered.branches;
                        tot_instructions = recovered.instructions;
                        continue;
                    }
                    return Err(RunError::Fault(Box::new(Self::fault_from(recovered))));
                }
                // Never delivered: the recovered stop an `Async` one
                // with no eligible handler gives (never SIGTRAP, so
                // the stop PC is the generated PC).
                StopClass::KernelAsync => {
                    let (si_code, addr) = si.map_or((0, 0), |(_, c, a)| (c, a));
                    let recovered = self.recovered_stop(sig, si_code, addr, regs.rip, &regs, &data);
                    return Err(RunError::Fault(Box::new(Self::fault_from(recovered))));
                }
                StopClass::GeneratedFault => {
                    let (si_code, addr) = si.map_or((0, 0), |(_, c, a)| (c, a));
                    let gen_pc = if sig == libc::SIGTRAP && is_breakpoint_cause(si_code) {
                        regs.rip.saturating_sub(1)
                    } else {
                        regs.rip
                    };
                    // I1-E synchronous delivery: guest faults
                    // (never executor/machinery faults) at
                    // copied insns with an exact resume entry
                    // go through the same genuine frame flow;
                    // instruction-address siginfo is first
                    // rewritten to source form so the kernel
                    // frame the handler sees is source-faithful.
                    let recovered = self.recovered_stop(sig, si_code, addr, gen_pc, &regs, &data);
                    let copied_fault = t
                        .pcmap
                        .lookup(gen_pc)
                        .is_some_and(|e| e.phase == MapPhase::Copied);
                    let gen_mid = if t.block_gen.contains_key(&recovered.src_pc) {
                        None
                    } else {
                        gen_for_midblock(t, recovered.src_pc)
                    };
                    let resumable =
                        t.block_gen.contains_key(&recovered.src_pc) || gen_mid.is_some();
                    let action = self.delivery_action(sig, &active, true).filter(|_| {
                        recovered.kind == crate::recovery::FaultKind::GuestFault
                            && copied_fault
                            && resumable
                    });
                    if action.is_some() && self.budget_run.is_some() {
                        return Err(Refuse::RcbBudget {
                            what: "signal delivery inside a budgeted stretch",
                        }
                        .into());
                    }
                    if let Some(action) = action {
                        if recovered.addr != addr {
                            set_siginfo_addr(&self.guard.tracee, recovered.addr)?;
                        }
                        #[cfg(feature = "test-seams")]
                        self.record_seam_delivery(sig, gen_pc, &recovered);
                        #[cfg(feature = "test-seams")]
                        self.log_delivery(
                            DeliveryClass::Generated,
                            sig,
                            recovered.src_pc,
                            regs.rax,
                        );
                        let (handler_state, frames) =
                            self.deliver_signal(action, &recovered, &data, gen_mid, &active)?;
                        active.extend(frames);
                        state = handler_state;
                        exits += 1;
                        poll_remaining = self.resume_budget(data.poll_remaining);
                        tot_branches = recovered.branches;
                        tot_instructions = recovered.instructions;
                        continue;
                    }
                    return Err(RunError::Fault(Box::new(Self::fault_from(recovered))));
                }
                _ => return Err(self.unexpected_stop("unexpected generated stop provenance")),
            }
            state = data.state;
            exits += 1;
            if let Some(es) = elf.as_deref_mut() {
                es.counts.poll_entries += seeded_poll.wrapping_sub(data.poll_remaining);
            }
            if let Some(run) = self.budget_run.as_mut() {
                run.exited(seeded_poll, &data);
            }
            poll_remaining = data.poll_remaining;
            tot_branches = data.branch_count;
            tot_instructions = data.instruction_count;
            let done = Outcome {
                state,
                branches: tot_branches,
                instructions: tot_instructions,
                exits,
                also_pending: Vec::new(),
            };
            // Budget runs: a landing, or an exit the cache does not
            // execute in a tail (named handoff, exact count owed).
            // Nothing is stepped for it.
            if self.budget_run.is_some() {
                let src = data.exit_src;
                let handoff = |refusal: Refuse| BudgetEnd::Handoff { refusal, at: src };
                // INDIRECT is resolved by the arm below (P1b.1); only
                // its refusals hand off.
                let end = match data.exit_kind {
                    exit_kind::BUDGET => Some(BudgetEnd::Landed),
                    exit_kind::SYSCALL | exit_kind::NONDET => {
                        Some(handoff(Refuse::NoHandler { src_pc: src }))
                    }
                    _ => None,
                };
                if let Some(end) = end {
                    let mut out = done;
                    out.state.rip = src;
                    return budget_finish_into(&mut self.budget_run, end, out);
                }
            }
            match data.exit_kind {
                exit_kind::RETURN => {
                    if let Some(es) = elf.as_deref_mut() {
                        es.counts.returns += 1;
                    }
                    let slot = self.read_return_slot(state.rsp)?;
                    let Some(target) = slot else {
                        state.rip = data.exit_src;
                        let (kind, instructions) = crate::recovery::kind_and_retired(
                            t,
                            self.profile,
                            crate::recovery::FaultKind::GuestFault,
                            data.instruction_count,
                            data.exit_src,
                        );
                        return Err(RunError::Fault(Box::new(Fault {
                            also_pending: Vec::new(),
                            kind,
                            src_pc: data.exit_src,
                            addr: state.rsp,
                            signum: libc::SIGSEGV,
                            state,
                            branches: data.branch_count,
                            instructions,
                        })));
                    };
                    // Handler return to the frame restorer is
                    // the sigreturn interception point, proven
                    // by target, exact frame RSP, and a plain
                    // `ret` (no imm16 pop).
                    if let Some(frame) = active.last().copied()
                        && target == frame.restorer
                        && state.rsp == frame.frame_rsp
                        && data.exit_next == 0
                    {
                        let mut registry = std::mem::take(&mut self.registry);
                        let resumed = self.sigreturn_resume(&mut registry, &frame, &state);
                        self.registry = registry;
                        let (resume_state, gen_override) = resumed?;
                        active.pop();
                        // Counters of abandoned deeper steps go with
                        // their frames (I1-H H2d).
                        step_retries.truncate(active.len() + 1);
                        #[cfg(feature = "test-seams")]
                        {
                            self.plans_on_frame_pop(active.len());
                            let mut report = self.seams.arrival_report.borrow_mut();
                            report.poll_exits_after_sigreturn = 0;
                            report.sigreturn_pops += 1;
                        }
                        state = resume_state;
                        if let Some(gpc) = gen_override {
                            // Mid-block re-entry: the block's
                            // precredit is already inside the
                            // raw totals, so re-base the handler
                            // delta onto them (no double credit,
                            // no lost credit) and restore the
                            // interrupted poll budget.
                            tot_branches =
                                frame.raw_branches + (tot_branches - frame.resolved_branches);
                            tot_instructions = frame.raw_instructions
                                + (tot_instructions - frame.resolved_instructions);
                            // Unreachable with a raw 0 on any real
                            // path (I1-H H2a rule 2; proof extended
                            // in H2b, P3-5):
                            // (A) `sigreturn_resume` gives a
                            //     `gen_override` only for a resume
                            //     PC that is not a block start; that
                            //     alone blocks every block-start PC.
                            // (B) `gen_mid` is set only for a
                            //     delivery's first frame, and every
                            //     caller tries the block index first.
                            // (C) `raw_poll` is the delivering
                            //     stop's `data.poll_remaining`.
                            // (D) That is 0 only from the poll
                            //     stub's `dec` to the next reset;
                            //     the only stops there are PollStub,
                            //     PollExitStub and a POLL-kind
                            //     common exit, all recovering to the
                            //     block start. Other exits hold >= 1
                            //     (the I1-G2 syscall-exit delivery
                            //     writes no budget and keeps that).
                            // (E) Every poll stub's block is a
                            //     `block_gen` key (translate.rs).
                            // A 0 here is a broken invariant: refuse
                            // by name rather than reset it, which
                            // would hide the bug (lead review).
                            #[cfg(feature = "test-seams")]
                            let raw_poll = if self.seams.zero_raw_poll_at_restore {
                                0
                            } else {
                                frame.raw_poll
                            };
                            #[cfg(not(feature = "test-seams"))]
                            let raw_poll = frame.raw_poll;
                            if raw_poll == 0 {
                                return Err(Refuse::RemoteSubstrate {
                                    operation: "poll budget zero at mid-block restore",
                                    errno: 0,
                                }
                                .into());
                            }
                            poll_remaining = raw_poll;
                            pending_gen = Some(gpc);
                        }
                        tot_instructions += 2;
                        continue;
                    }
                    state.rsp = state.rsp.wrapping_add(8).wrapping_add(data.exit_next);
                    state.rip = target;
                    if target == return_sentinel {
                        let mut out = done;
                        out.state = state;
                        if self.budget_run.is_some() {
                            return budget_finish_into(&mut self.budget_run, BudgetEnd::Ended, out);
                        }
                        return Ok(out);
                    }
                }
                exit_kind::POLL => {
                    if let Some(es) = elf.as_deref_mut() {
                        es.counts.polls += 1;
                    }
                    // Delivery happens only from ptrace
                    // signal-delivery stops. An eligible
                    // UNBLOCKED pending signal observed here is
                    // therefore deferred one entry: re-entering
                    // the cache makes the kernel present its
                    // delivery stop at the block head, where the
                    // Async arm delivers it. A pending signal the
                    // kernel shows as blocked is not an event:
                    // natively it just stays pending until the
                    // guest unblocks it, and the kernel then
                    // presents it (the I1-F unblock path), so it
                    // does not stop the run here. An ineligible
                    // pending signal the kernel shows as
                    // unblocked keeps the recovered stop.
                    // Blocking comes from the kernel's `SigBlk`
                    // in the same status read as the pending
                    // sets, never from the mirror (I1-H W5): the
                    // mirror is not refreshed at handler entry,
                    // so inside a handler it would miss the
                    // handler's `sa_mask` and its own signal
                    // (without `SA_NODEFER`), which the kernel
                    // blocks for the handler's duration.
                    state.rip = data.exit_src;
                    let (pending, blocked) = self.pending_and_blocked()?;
                    let unblocked: Vec<i32> = pending
                        .iter()
                        .copied()
                        .filter(|&sig| blocked & (1u64 << (sig - 1)) == 0)
                        .collect();
                    // The kernel presents the lowest-numbered
                    // UNBLOCKED pending signal first, so any
                    // eligible unblocked pending entry defers,
                    // even behind a blocked lower signal.
                    let defer = unblocked
                        .iter()
                        .any(|&sig| self.delivery_action(sig, &active, false).is_some());
                    if !defer && let Some(&sig) = unblocked.first() {
                        return Err(RunError::Fault(Box::new(Fault {
                            also_pending: pending.iter().copied().filter(|&s| s != sig).collect(),
                            kind: crate::recovery::FaultKind::AsyncSignal,
                            src_pc: data.exit_src,
                            addr: 0,
                            signum: sig,
                            state,
                            branches: done.branches,
                            instructions: done.instructions,
                        })));
                    }
                    #[cfg(feature = "test-seams")]
                    {
                        let mut report = self.seams.arrival_report.borrow_mut();
                        report.poll_exits += 1;
                        report.poll_exits_after_sigreturn += 1;
                    }
                    poll_remaining = self.poll_budget();
                }
                exit_kind::INDIRECT => {
                    if let Some(es) = elf.as_deref_mut() {
                        es.counts.indirects += 1;
                    }
                    // P1b.1 §1.2, as the in-process arm. Every stop
                    // on this arm reports the state before the
                    // instruction, its block-head pre-credit excluded
                    // (F3); a resolved transfer retires it and leaves
                    // the budget unchanged. Nothing is stepped.
                    let src = data.exit_src;
                    state.rip = src;
                    let (kind, retired_before) = crate::recovery::kind_and_retired(
                        t,
                        self.profile,
                        crate::recovery::FaultKind::GuestFault,
                        data.instruction_count,
                        src,
                    );
                    let stop = match self.indirect_steps(t, &state, src, active.len()) {
                        Ok((r, swap)) => {
                            if let Some((next, roots)) = swap {
                                let target_was_untranslated = !t.blocks.contains_key(&r.target);
                                // The arena already holds the new
                                // image: swap before anything else
                                // can stop the run.
                                self.translation = Some(next);
                                self.roots = roots;
                                self.retranslations += 1;
                                if target_was_untranslated && let Some(es) = elf.as_deref_mut() {
                                    es.counts.discovered_indirect_targets.push(r.target);
                                }
                            }
                            match self.indirect_push(&state, &r) {
                                Ok(next) => {
                                    state = next;
                                    continue;
                                }
                                Err(stop) => stop,
                            }
                        }
                        Err(stop) => stop,
                    };
                    match stop {
                        IndirectStop::Refuse(refusal) => {
                            if self.budget_run.is_some() {
                                let out =
                                    outcome_at(state, data.branch_count, retired_before, exits);
                                let end = BudgetEnd::Handoff { refusal, at: src };
                                return budget_finish_into(&mut self.budget_run, end, out);
                            }
                            return Err(refusal.into());
                        }
                        IndirectStop::Fault { addr } => {
                            return Err(RunError::Fault(Box::new(Fault {
                                also_pending: Vec::new(),
                                kind,
                                src_pc: src,
                                addr,
                                signum: libc::SIGSEGV,
                                state,
                                branches: data.branch_count,
                                instructions: retired_before,
                            })));
                        }
                    }
                }
                exit_kind::SYSCALL => {
                    state.rip = data.exit_src;
                    syscall_guard(t, data.exit_src, state.rax)?;
                    let nr = state.rax as u32;
                    if let Some(es) = elf.as_deref_mut() {
                        match es.policy {
                            ProgramSyscallPolicy::StaticMinimal => {}
                            #[cfg(feature = "test-seams")]
                            ProgramSyscallPolicy::DenyWriteForControl
                                if nr == libc::SYS_write as u32 =>
                            {
                                return Err(Refuse::NoHandler {
                                    src_pc: data.exit_src,
                                }
                                .into());
                            }
                            #[cfg(feature = "test-seams")]
                            ProgramSyscallPolicy::DenyWriteForControl => {}
                        }
                        let is_exit =
                            nr == libc::SYS_exit as u32 || nr == libc::SYS_exit_group as u32;
                        let is_static_allowed = is_exit || nr == libc::SYS_write as u32;
                        if !is_static_allowed {
                            return Err(Refuse::NoHandler {
                                src_pc: data.exit_src,
                            }
                            .into());
                        }
                        if is_exit {
                            let code = self.step_exit_syscall(state, data.exit_src, nr)?;
                            tot_instructions += 1;
                            es.counts.syscalls += 1;
                            *es.counts.syscall_nrs.entry(nr).or_insert(0) += 1;
                            es.counts.blocks_translated = t.blocks.len();
                            es.counts.blocks_live = t.blocks.len();
                            es.counts.regions_admitted = 1;
                            es.counts.arenas_placed = 1;
                            es.counts.retranslations = self.retranslations;
                            es.counts.single_steps = self.guard.tracee.single_step_calls();
                            es.counts.cont_requests = self.guard.tracee.cont_calls();
                            es.counts.cont_syscall_requests =
                                self.guard.tracee.cont_syscall_calls();
                            es.counts.original_step_attempts =
                                Some(self.original_step_attempts.get());
                            es.exit_status = Some(code);
                            let mut out = done;
                            out.state = state;
                            out.instructions = tot_instructions;
                            return Ok(out);
                        }
                    } else if !PASS_THROUGH_SYSCALLS.contains(&nr) {
                        return Err(Refuse::NoHandler {
                            src_pc: data.exit_src,
                        }
                        .into());
                    }
                    // Self-send bound: kill may target only
                    // the traced child's own pid, proven to be
                    // its own-namespace pid through `NSpid`
                    // exactly as the queueing gate proves it
                    // (I1-H H2), and compared as the full 64-bit
                    // register.
                    if state.rax as u32 == libc::SYS_kill as u32
                        && self
                            .own_pid_in_child_ns()
                            .is_none_or(|own| state.rdi != own as u64)
                    {
                        return Err(Refuse::NoHandler {
                            src_pc: data.exit_src,
                        }
                        .into());
                    }
                    // futex bound (I1-G2): FUTEX_WAIT_PRIVATE
                    // with a NULL timeout only, full words.
                    if state.rax as u32 == libc::SYS_futex as u32
                        && (state.rsi != FUTEX_WAIT_PRIVATE || state.r10 != 0)
                    {
                        return Err(Refuse::NoHandler {
                            src_pc: data.exit_src,
                        }
                        .into());
                    }
                    // Step the call genuinely whatever its
                    // arguments point at, then reconcile the
                    // mirror from post-call kernel readback —
                    // a copy-out failure after a real mutation
                    // is a genuine guest completion here, not
                    // an observer refusal, and the mirror still
                    // follows it. `rt_sigaction` additionally
                    // stubs custom handlers through scratch
                    // (I1-D) and virtualizes the old action.
                    // Same low-32 syscall-number classification
                    // as admission (`syscall_guard` and the
                    // pass-through list): a high-32 alias like
                    // 0x1_0000000d is rt_sigaction to the kernel
                    // and must take the stubbing path too.
                    // The frame depth of this step, for the per-depth
                    // bound (I1-H H2d).
                    let d = active.len();
                    if step_retries.len() <= d {
                        step_retries.resize(d + 1, 0);
                    }
                    #[cfg(feature = "test-seams")]
                    self.seams.seam_depth.set(d);
                    let interrupted = if state.rax as u32 == libc::SYS_rt_sigaction as u32 {
                        let step = self.prepare_sigaction_step(&state)?;
                        let stepped = match (step.step_rsi, step.saved_scratch) {
                            (Some(rsi), Some(saved)) => self.step_redirected_syscall(
                                state,
                                ArgReg::Rsi,
                                rsi,
                                &saved,
                                data.exit_src,
                                &data,
                            )?,
                            _ => self.step_syscall(state, data.exit_src, &data)?,
                        };
                        match stepped {
                            Stepped::Done(s) => {
                                state = s;
                                let step_rax = state.rax;
                                let mut registry = std::mem::take(&mut self.registry);
                                let finished = self.finish_sigaction_step(
                                    &mut registry,
                                    &step,
                                    step_rax,
                                    data.exit_src,
                                );
                                self.registry = registry;
                                finished?;
                                None
                            }
                            Stepped::EntryInterrupted { sig, addr } => Some((sig, addr)),
                            Stepped::Interrupted(_) => {
                                return Err(
                                    self.unexpected_stop("syscall restart pending at exit stop")
                                );
                            }
                        }
                    } else if state.rax as u32 == libc::SYS_rt_sigqueueinfo as u32
                        || state.rax as u32 == libc::SYS_rt_tgsigqueueinfo as u32
                    {
                        let step = self.prepare_sigqueue_step(&state, data.exit_src)?;
                        let reg = if step.tg { ArgReg::R10 } else { ArgReg::Rdx };
                        match self.step_redirected_syscall(
                            state,
                            reg,
                            step.staged,
                            &step.saved,
                            data.exit_src,
                            &data,
                        )? {
                            Stepped::Done(s) => {
                                state = s;
                                // A kernel-refused call (forged code to a
                                // foreign target, or own TID with a foreign
                                // TGID) stepped only on the kernel's
                                // documented refusal; an accepted one means
                                // the model is wrong and fails closed by
                                // name.
                                if step.kernel_refuses && (state.rax as i64) >= 0 {
                                    return Err(
                                        self.unexpected_stop("kernel accepted forged sigqueue")
                                    );
                                }
                                None
                            }
                            Stepped::EntryInterrupted { sig, addr } => Some((sig, addr)),
                            Stepped::Interrupted(_) => {
                                return Err(
                                    self.unexpected_stop("syscall restart pending at exit stop")
                                );
                            }
                        }
                    } else {
                        let obs = self.observe_syscall_entry(state.rax as u32, &state);
                        match self.step_syscall_or_interrupt_checked(
                            state,
                            data.exit_src,
                            &data,
                            elf.is_some(),
                        )? {
                            Stepped::Done(s) => {
                                state = s;
                                let tracee = &self.guard.tracee;
                                let da = self.data_addr();
                                Self::reconcile_registry(
                                    &mut self.registry,
                                    tracee,
                                    da,
                                    &obs,
                                    data.exit_src,
                                )?;
                                None
                            }
                            Stepped::Interrupted(regs)
                                if !RESTART_DELIVERY_SYSCALLS.contains(&(regs.orig_rax as u32)) =>
                            {
                                return Err(
                                    self.unexpected_stop("syscall restart pending at exit stop")
                                );
                            }
                            Stepped::Interrupted(regs) => {
                                // I1-G2: deliver the interrupting
                                // signal at the syscall exit; the
                                // credit is 1 for -EINTR, 0 for a
                                // restart (the call steps again). The
                                // call entered: progress at this depth.
                                step_retries[d] = 0;
                                let (handler_state, frames, credit) = self
                                    .deliver_at_syscall_exit(regs, data.exit_src, &data, &active)?;
                                active.extend(frames);
                                state = handler_state;
                                exits += 1;
                                tot_instructions += credit;
                                continue;
                            }
                            Stepped::EntryInterrupted { sig, addr } => Some((sig, addr)),
                        }
                    };
                    if let Some((sig, addr)) = interrupted {
                        // I1-H H2d, W3s: this depth's bound on the pending
                        // syscall. H2c's aggregate is not touched, and a
                        // refused interrupt is not delivered.
                        step_retries[d] += 1;
                        if step_retries[d] > W3_RETRY_LIMIT {
                            return Err(Refuse::BudgetExceeded {
                                what: "frame-depth bound: syscall step interrupted without progress",
                            }
                            .into());
                        }
                        #[cfg(feature = "test-seams")]
                        let raw_rax = state.rax;
                        let totals = RunTotals {
                            exits: &mut exits,
                            branches: &mut tot_branches,
                            instructions: &mut tot_instructions,
                            poll_remaining: &mut poll_remaining,
                        };
                        state = self.deliver_before_step(
                            sig,
                            addr,
                            &state,
                            &data,
                            &mut active,
                            totals,
                        )?;
                        #[cfg(feature = "test-seams")]
                        self.log_delivery(
                            DeliveryClass::EntryInterrupted,
                            sig,
                            data.exit_src,
                            raw_rax,
                        );
                        continue;
                    }
                    // The call entered and completed: progress at this
                    // depth.
                    if let Some(es) = elf.as_deref_mut() {
                        if state.rip != data.exit_src.wrapping_add(2) {
                            return Err(self.unexpected_stop(
                                "elf syscall: post-syscall rip is not exit_src + 2",
                            ));
                        }
                        es.counts.syscalls += 1;
                        *es.counts.syscall_nrs.entry(nr).or_insert(0) += 1;
                    }
                    step_retries[d] = 0;
                    tot_instructions += 1;
                }
                exit_kind::NONDET => {
                    if let Some(es) = elf.as_deref_mut() {
                        es.counts.nondets += 1;
                        *es.counts.nondet_kinds.entry("cpuid").or_insert(0) += 1;
                    }
                    state.rip = data.exit_src;
                    // The term's own decoded length gives the successor
                    // the breakpoint step must stop at.
                    let kind = t.blocks.values().find_map(|b| match &b.term {
                        Some(term) if term.pc == data.exit_src => match term.class {
                            InsnClass::Nondet(k) => Some((k, term.len)),
                            _ => None,
                        },
                        _ => None,
                    });
                    let Some((NondetKind::Cpuid, term_len)) = kind else {
                        return Err(Refuse::NoHandler {
                            src_pc: data.exit_src,
                        }
                        .into());
                    };
                    let d = active.len();
                    if step_retries.len() <= d {
                        step_retries.resize(d + 1, 0);
                    }
                    #[cfg(feature = "test-seams")]
                    self.seams.seam_depth.set(d);
                    match self.step_original(state, data.exit_src, term_len, &data)? {
                        OrigStep::Done(stepped) => {
                            state = stepped;
                            tot_instructions += 1;
                            w3_consecutive = 0;
                            step_retries[d] = 0;
                        }
                        OrigStep::Interrupted { sig, addr } => {
                            // I1-H H2c, H2d: the liveness bound. H2c's
                            // aggregate is checked first, with its own
                            // string; then this depth's counter. A
                            // refused interrupt is not delivered.
                            w3_consecutive += 1;
                            step_retries[d] += 1;
                            if w3_consecutive > W3_RETRY_LIMIT {
                                return Err(Refuse::BudgetExceeded {
                                    what: "original step interrupted without progress",
                                }
                                .into());
                            }
                            if step_retries[d] > W3_RETRY_LIMIT {
                                return Err(Refuse::BudgetExceeded {
                                    what: "frame-depth bound: cpuid step interrupted without progress",
                                }
                                .into());
                            }
                            // I1-H H2b, W3: a signal arrived before the
                            // cpuid ran; after sigreturn the cpuid is
                            // stepped again.
                            #[cfg(feature = "test-seams")]
                            let raw_rax = state.rax;
                            let totals = RunTotals {
                                exits: &mut exits,
                                branches: &mut tot_branches,
                                instructions: &mut tot_instructions,
                                poll_remaining: &mut poll_remaining,
                            };
                            state = self.deliver_before_step(
                                sig,
                                addr,
                                &state,
                                &data,
                                &mut active,
                                totals,
                            )?;
                            #[cfg(feature = "test-seams")]
                            self.log_delivery(
                                DeliveryClass::OriginalStep,
                                sig,
                                data.exit_src,
                                raw_rax,
                            );
                            continue;
                        }
                    }
                }
                other => {
                    return Err(Refuse::Unrelocatable {
                        src_pc: data.exit_src,
                        reason: if other == 0 {
                            "cache returned without exit kind"
                        } else {
                            "unknown exit kind"
                        },
                    }
                    .into());
                }
            }
        }
    }
}

impl RemoteExecutable<PtraceTracee> {
    /// Install a translation into a caller-placed RX/RW arena with no
    /// mailbox handshake: translate, install code through `write_code`,
    /// then install the signal-entry stub at the arena tail.
    pub(crate) fn prepare_placed_arena(
        &mut self,
        region: &RegionFacts,
        entry: u64,
        profile: CountProfile,
        rcb_budget: bool,
    ) -> Result<(), Refuse> {
        if self.translation.is_some() {
            return Err(Refuse::Arch {
                what: "remote executable already prepared",
            });
        }
        if region.base != self.info.base {
            return Err(Refuse::Unrelocatable {
                src_pc: entry,
                reason: "remote region base does not match child fixture mapping",
            });
        }
        let translation = translate_with_options(
            region,
            entry,
            profile,
            self.info.arena_base,
            self.data_addr(),
            TranslateOptions {
                exit_style: ExitStyle::TrapToDispatcher,
                rcb_budget,
            },
        )?;
        if translation.code.len() > CODE_CAP - STUB_TAIL {
            return Err(Refuse::BudgetExceeded { what: "code cache" });
        }
        self.install_remote(&translation.code, 0, entry)?;
        // The common signal-entry stub at the reserved tail. A failed
        // write refuses and POISONS, even if no stub byte was written:
        // the code image above is already installed, so the arena no
        // longer matches an unprepared executable.
        let mut stub = [0x90u8; STUB_TAIL];
        stub[0] = 0xcc;
        let stub_at = self.signal_stub_addr();
        if let Err(Errno(errno)) = self.guard.tracee.write_code(stub_at, &stub) {
            self.poisoned.set(true);
            return Err(Refuse::CodeInstall {
                src_pc: entry,
                reason: "signal stub /proc mem write",
                errno,
            });
        }
        self.translation = Some(translation);
        self.profile = profile;
        self.rcb_budget = rcb_budget;
        self.region = Some(region.clone());
        self.entry = entry;
        self.roots = BTreeSet::from([entry]);
        Ok(())
    }
}

/// The attach-mode driver's two entries into this executable:
/// an executable over a host the caller already traces, whose arena
/// the caller placed (code RX, data RW), installed with no mailbox.
/// Test seams only, like every attach entry (`crate::attach`).
#[cfg(feature = "test-seams")]
impl RemoteExecutable<PtraceTracee> {
    /// An executable over an attached tracee. Its custody owns no
    /// child (`Custody::attached`), so it never kills, reaps or waits
    /// on the process, which its caller owns. `actions` is the queried
    /// signal-action mirror (index 0 unused), seeded verbatim, as
    /// `spawn` seeds its dump; the blocked mask comes from `/proc`, as
    /// in `spawn`.
    pub(crate) fn attach_inner(
        tracee: PtraceTracee,
        info: RemoteChildInfo,
        actions: [GuestAction; 65],
    ) -> Result<Self, Refuse> {
        let pid = tracee.pid();
        // A reused pid must not inherit an earlier child's recorded
        // writes (as `spawn` does).
        TRACER_WRITES
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|w| w.0 != pid);
        let guard = Custody::attached(tracee);
        let mut registry = SignalRegistry {
            actions,
            ..SignalRegistry::default()
        };
        registry.set_mask(read_sigblk(pid)?);
        Ok(Self::with_custody(guard, info, registry))
    }

    /// The attached prepare: `prepare_inner`'s checks and translation,
    /// then the code through the P1b.1 install, then the signal-entry
    /// stub by its own code write, both through the tracee's
    /// `write_code` (by default a `/proc/<pid>/mem` write). The
    /// arena is RX, so `write_mem` (`process_vm_writev`) cannot reach
    /// it. No mailbox. One-shot, as `prepare_inner`.
    pub(crate) fn prepare_attached(
        &mut self,
        region: &RegionFacts,
        entry: u64,
        profile: CountProfile,
        rcb_budget: bool,
    ) -> Result<(), Refuse> {
        self.prepare_placed_arena(region, entry, profile, rcb_budget)
    }
}

// ---------------------------------------------------------------------------
// Standalone ELF program runner (Stage 1: static/no-libc ELF64 executables)
// ---------------------------------------------------------------------------

/// Breakdown of dispatcher exits, every-build `Checked<T>` seam resume counts,
/// and translation coverage for an ELF run.
///
/// Execution model: every non-syscall guest instruction executes as translated
/// code in the placed RX arena(s) (or dispatcher emulation for `ret`, indirect
/// transfers, and Stage 2 `cpuid`/`xgetbv`/`rdtsc`/`rseq`). Each allowlisted
/// `syscall` instruction retires natively at its original `exit_src` PC bounded
/// strictly to one 2-byte `syscall` under `PTRACE_SYSCALL` (`SyscallEntry` and
/// `SyscallExit` both checked at `exit_src + 2`, `orig_rax == nr`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ExitCounts {
    pub returns: u64,
    pub indirects: u64,
    pub syscalls: u64,
    pub syscall_nrs: BTreeMap<u32, u64>,
    pub nondets: u64,
    pub nondet_kinds: BTreeMap<&'static str, u64>,
    pub polls: u64,
    pub untranslated_edges: u64,
    pub edges_patched: u64,
    pub regions_admitted: usize,
    pub arenas_placed: usize,
    pub cache_entries: u64,
    /// Dynamic translated basic-block entries executed (sum of poll-budget
    /// decrements across cache entries).
    pub poll_entries: u64,
    /// Blocks translated before guest execution started (initial closure or
    /// entry block).
    pub initial_blocks_translated: usize,
    /// Blocks installed over the whole run, evicted ones included.
    pub blocks_translated: usize,
    /// Blocks still in the cache when the run ended.
    pub blocks_live: usize,
    /// Whole-cache evictions because an arena filled. The static runner
    /// translates its closure once and never evicts.
    pub cache_flushes: u64,
    /// Indirect transfer targets that were absent when an indirect
    /// transfer first named them, each once, in discovery order.
    pub discovered_indirect_targets: Vec<u64>,
    pub retranslations: u64,
    /// Every-build counter of `Checked::single_step` calls during the run.
    pub single_steps: u64,
    /// Every-build counter of `Checked::cont` calls during the run.
    pub cont_requests: u64,
    /// Every-build counter of `Checked::cont_syscall` calls during the run.
    pub cont_syscall_requests: u64,
    /// Every-build counter of planted-breakpoint `step_original` attempts on
    /// runners that have a `planted::plant` path (`Some(n)` in `remote.rs`;
    /// `None` in `program.rs`, which has no `planted::plant` path as enforced
    /// by `source_guard` `plant-pin`).
    pub original_step_attempts: Option<u64>,
}

/// Syscall admission policy for [`ElfExecutable`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProgramSyscallPolicy {
    /// Strict minimal static/no-libc allowlist: ONLY `SYS_write`, `SYS_exit`,
    /// and `SYS_exit_group`; every other syscall refuses `Refuse::NoHandler`.
    StaticMinimal,
    /// Test-only negative control: refuses `SYS_write` with `Refuse::NoHandler`
    /// to prove guest output exits through `exit_kind::SYSCALL`.
    #[cfg(feature = "test-seams")]
    DenyWriteForControl,
}

/// Completed ELF program execution and witness counts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProgramOutcome {
    pub exit_status: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub branches: u64,
    pub instructions: u64,
    pub exits: u64,
    pub exit_counts: ExitCounts,
    pub entry_rip: u64,
    pub arena_code_base: u64,
    pub region_base: u64,
    pub region_len: usize,
}

struct ElfRunState {
    policy: ProgramSyscallPolicy,
    counts: ExitCounts,
    exit_status: Option<i32>,
}

/// Choose a page-aligned gap of `arena_len` bytes from `/proc/<pid>/maps`
/// strictly inside `±1 GiB` of `[region_start, region_end)` so RIP-relative
/// instructions re-encode within signed `i32` displacement reach at their
/// original source length. Leaves at least one guard page from every existing
/// VMA and prefers 16 MiB clearance from the guest region to stay clear of
/// the `brk` heap.
pub fn choose_arena_addr(
    maps: &str,
    region_start: u64,
    region_end: u64,
    arena_len: u64,
) -> Result<u64, Refuse> {
    const MAX_SPAN: u64 = 0x4000_0000;
    const MIN_USER: u64 = 0x0010_0000;
    const MAX_USER: u64 = 0x7fff_f000_0000;
    const PREFERRED_GAP: u64 = 0x0100_0000;
    let page = PAGE as u64;
    let round_up = |v: u64| v.checked_add(page - 1).map(|x| x & !(page - 1));
    let round_down = |v: u64| v & !(page - 1);

    if arena_len == 0 || !arena_len.is_multiple_of(page) || region_start >= region_end {
        return Err(Refuse::MappingPolicy {
            operation: "elf arena chooser: invalid region or length",
            errno: 0,
        });
    }
    let lo = round_up(region_end.saturating_sub(MAX_SPAN).max(MIN_USER)).ok_or(
        Refuse::MappingPolicy {
            operation: "elf arena chooser: lower bound overflow",
            errno: 0,
        },
    )?;
    let hi = round_down(region_start.saturating_add(MAX_SPAN).min(MAX_USER));
    if lo.checked_add(arena_len).is_none_or(|end| end > hi) {
        return Err(Refuse::MappingPolicy {
            operation: "elf arena chooser: empty rel32 window",
            errno: 0,
        });
    }

    let mut occupied: Vec<(u64, u64)> = Vec::new();
    for line in maps.lines() {
        let m = parse_maps_line(line)?;
        occupied.push((m.start.saturating_sub(page), m.end.saturating_add(page)));
    }
    occupied.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (s, e) in occupied {
        if let Some(last) = merged.last_mut()
            && s <= last.1
        {
            last.1 = last.1.max(e);
        } else {
            merged.push((s, e));
        }
    }

    let mut free_gaps: Vec<(u64, u64)> = Vec::new();
    let mut cursor = lo;
    for (s, e) in merged {
        if e <= cursor {
            continue;
        }
        if s >= hi {
            break;
        }
        let gap_end = round_down(s.min(hi));
        if gap_end > cursor && gap_end - cursor >= arena_len {
            free_gaps.push((cursor, gap_end));
        }
        cursor = match round_up(e.max(cursor)) {
            Some(c) if c < hi => c,
            _ => {
                cursor = hi;
                break;
            }
        };
    }
    if hi > cursor && hi - cursor >= arena_len {
        free_gaps.push((cursor, hi));
    }

    let fits = |cand: u64| {
        cand.checked_add(arena_len).is_some_and(|cand_end| {
            free_gaps
                .iter()
                .any(|&(g_lo, g_hi)| cand >= g_lo && cand_end <= g_hi)
        })
    };
    if let Some(pref_hi) = region_end
        .checked_add(PREFERRED_GAP)
        .and_then(round_up)
        .filter(|&c| fits(c))
    {
        return Ok(pref_hi);
    }
    if let Some(pref_lo) = region_start
        .checked_sub(PREFERRED_GAP.saturating_add(arena_len))
        .map(round_down)
        .filter(|&c| fits(c))
    {
        return Ok(pref_lo);
    }
    free_gaps
        .first()
        .map(|&(g_lo, _)| g_lo)
        .ok_or(Refuse::MappingPolicy {
            operation: "elf arena chooser: no free gap within rel32 reach",
            errno: libc::EEXIST,
        })
}

fn inject_err_to_refuse(e: crate::inject::InjectError) -> Refuse {
    if e.restored {
        e.refusal
    } else {
        Refuse::RemoteSubstrate {
            operation: "elf inject: site bytes not restored",
            errno: 0,
        }
    }
}

/// A real standalone ELF64 process stopped at its entry point (`_start`),
/// equipped with a placed RX/RW JIT arena and translated code ready to execute
/// entirely through `liteinst-jit`.
pub struct ElfExecutable {
    inner: RemoteExecutable<PtraceTracee>,
    initial_state: GuestState,
    arena: ArenaPlacement,
    region_base: u64,
    region_len: usize,
    stdout_pipe: Option<std::process::ChildStdout>,
    stderr_pipe: Option<std::process::ChildStderr>,
}

impl ElfExecutable {
    /// Spawn `prog` with `args` under ptrace, stop it at `_start` before any
    /// guest instruction runs, verify its executable mapping from
    /// `/proc/<pid>/maps`, place an RX/RW JIT arena within rel32 reach, query
    /// initial signal dispositions, and translate from `_start`.
    pub fn spawn(prog: &std::path::Path, args: &[&str]) -> Result<Self, Refuse> {
        let owned = OwnedChild::spawn_traced_elf(prog, args).map_err(|Errno(errno)| {
            Refuse::RemoteSubstrate {
                operation: "spawn traced elf",
                errno,
            }
        })?;
        let pid = owned.pid();
        #[cfg(feature = "test-seams")]
        TRACER_WRITES
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|w| w.0 != pid);
        let mut guard = Custody {
            tracee: Checked::new(PtraceTracee::new(pid)),
            owned: Some(owned),
        };
        RemoteExecutable::finish_initial_stop(&guard)?;
        let (stdout_pipe, stderr_pipe) = guard
            .owned
            .as_mut()
            .map(OwnedChild::take_output_pipes)
            .unwrap_or((None, None));
        let mut regs = get_regs(&guard.tracee)?;
        // Post-execve PTRACE_TRACEME stop arrives at `_start` with `orig_rax == SYS_execve`;
        // normalize `orig_rax` to -1 (no syscall in progress) before arena syscall injection.
        if regs.orig_rax != u64::MAX && regs.orig_rax != libc::SYS_execve as u64 {
            return Err(Refuse::RemoteSubstrate {
                operation: "elf initial stop: unexpected orig_rax",
                errno: 0,
            });
        }
        if regs.orig_rax == libc::SYS_execve as u64 {
            regs.orig_rax = u64::MAX;
            set_regs(&guard.tracee, &regs)?;
        }
        let entry_rip = regs.rip;
        let maps = HostProc
            .maps(pid)
            .map_err(|Errno(errno)| Refuse::RemoteSubstrate {
                operation: "elf spawn: read /proc maps",
                errno,
            })?;
        let mut found = None;
        for line in maps.lines() {
            let m = parse_maps_line(line)?;
            if m.start <= entry_rip && entry_rip < m.end {
                found = Some((m.start, m.end, m.read, m.write, m.exec, m.private));
                break;
            }
        }
        let Some((m_start, m_end, m_read, m_write, m_exec, m_private)) = found else {
            return Err(Refuse::UnmappedCode {
                src_pc: entry_rip,
                generation: 1,
            });
        };
        if !m_read || m_write || !m_exec || !m_private {
            return Err(Refuse::SelfModifyingOrWritableCode { src: m_start });
        }
        let region_len = usize::try_from(m_end - m_start).map_err(|_| Refuse::BudgetExceeded {
            what: "elf code region size",
        })?;
        let mut bytes = vec![0u8; region_len];
        read_mem(&guard.tracee, m_start, &mut bytes)?;
        let region = RegionFacts {
            base: m_start,
            bytes,
            generation: Generation(1),
            immutable_private: true,
        };
        let arena_at = choose_arena_addr(&maps, m_start, m_end, ARENA_LEN as u64)?;
        let site = crate::inject::PatchSite::capture(&guard.tracee)?;
        let arena = crate::inject::place_arena(&guard.tracee, &site, arena_at)
            .map_err(|e| inject_err_to_refuse(e.error))?;
        arena.verify(&HostProc, pid)?;
        let scratch = arena.data_addr() + core::mem::offset_of!(JitData, scratch) as u64;
        let mut actions = [GuestAction::default(); 65];
        for (sig, slot) in actions.iter_mut().enumerate().skip(1) {
            let rax = crate::inject::inject_syscall(
                &guard.tracee,
                &site,
                libc::SYS_rt_sigaction as u64,
                [sig as u64, 0, scratch, 8, 0, 0],
            )
            .map_err(inject_err_to_refuse)?;
            if rax != 0 {
                return Err(Refuse::RemoteSubstrate {
                    operation: "elf spawn: rt_sigaction query",
                    errno: crate::inject::syscall_errno(rax).unwrap_or(0),
                });
            }
            let mut words = [0u8; 32];
            read_mem(&guard.tracee, scratch, &mut words)?;
            let w = |i: usize| u64::from_le_bytes(words[i * 8..i * 8 + 8].try_into().unwrap());
            *slot = GuestAction {
                handler: w(0),
                flags: w(1),
                restorer: w(2),
                sa_mask: w(3),
            };
        }
        let info = RemoteChildInfo {
            base: m_start,
            stack_top: site.regs.rsp,
            data: 0,
            dst: 0,
            src: 0,
            arena_base: arena.code_base(),
            mailbox: 0,
        };
        let mut registry = SignalRegistry {
            actions,
            ..SignalRegistry::default()
        };
        registry.set_mask(read_sigblk(pid)?);
        let mut inner = RemoteExecutable::with_custody(guard, info, registry);
        inner.prepare_placed_arena(
            &region,
            entry_rip,
            CountProfile::BranchesAndInstructions,
            false,
        )?;
        Ok(ElfExecutable {
            inner,
            initial_state: regs_to_state(&site.regs),
            arena,
            region_base: m_start,
            region_len,
            stdout_pipe,
            stderr_pipe,
        })
    }

    pub fn pid(&self) -> i32 {
        self.inner.guard.tracee.pid()
    }

    pub fn arena(&self) -> ArenaPlacement {
        self.arena
    }

    pub fn entry_rip(&self) -> u64 {
        self.initial_state.rip
    }

    pub fn region_base(&self) -> u64 {
        self.region_base
    }

    pub fn region_len(&self) -> usize {
        self.region_len
    }

    /// Execute the ELF process through `liteinst-jit`, draining stdout and
    /// stderr concurrently and returning both the result and any bytes written
    /// before termination or refusal.
    pub fn run_with_output(
        mut self,
        policy: ProgramSyscallPolicy,
    ) -> (Result<ProgramOutcome, RunError>, Vec<u8>, Vec<u8>) {
        let out_pipe = self.stdout_pipe.take();
        let err_pipe = self.stderr_pipe.take();
        let out_reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut p) = out_pipe {
                let _ = p.read_to_end(&mut buf);
            }
            buf
        });
        let err_reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut p) = err_pipe {
                let _ = p.read_to_end(&mut buf);
            }
            buf
        });
        let initial_blocks_translated = self
            .inner
            .translation
            .as_ref()
            .map_or(0, |t| t.blocks.len());
        let counts = ExitCounts {
            initial_blocks_translated,
            ..Default::default()
        };
        let mut elf_state = ElfRunState {
            policy,
            counts,
            exit_status: None,
        };
        self.inner.guard.tracee.reset_resume_counts();
        let run_res = self
            .inner
            .run_inner(self.initial_state, u64::MAX, Some(&mut elf_state));
        // Drop `inner` (tearing down the child on refusal/error so its pipe
        // write ends close) BEFORE joining the pipe readers.
        let entry_rip = self.initial_state.rip;
        let arena_code_base = self.arena.code_base();
        let region_base = self.region_base;
        let region_len = self.region_len;
        drop(self.inner);
        let stdout = out_reader.join().unwrap_or_default();
        let stderr = err_reader.join().unwrap_or_default();
        let res = match run_res {
            Ok(outcome) => match elf_state.exit_status {
                Some(exit_status) => Ok(ProgramOutcome {
                    exit_status,
                    stdout: stdout.clone(),
                    stderr: stderr.clone(),
                    branches: outcome.branches,
                    instructions: outcome.instructions,
                    exits: outcome.exits,
                    exit_counts: elf_state.counts,
                    entry_rip,
                    arena_code_base,
                    region_base,
                    region_len,
                }),
                None => Err(Refuse::RemoteSubstrate {
                    operation: "elf run returned without exit syscall",
                    errno: 0,
                }
                .into()),
            },
            Err(e) => Err(e),
        };
        (res, stdout, stderr)
    }

    /// Execute the ELF process through `liteinst-jit`.
    pub fn run(self, policy: ProgramSyscallPolicy) -> Result<ProgramOutcome, RunError> {
        self.run_with_output(policy).0
    }

    /// Negative control (test-seams only): bypass the JIT arena and resume the
    /// stopped ELF natively at `_start` until it exits, returning zero JIT
    /// counts alongside the real stdout/stderr/exit status so the witness
    /// verifier can be proven to reject bypassed execution.
    #[cfg(feature = "test-seams")]
    #[doc(hidden)]
    pub fn run_native_bypass_control_for_test(mut self) -> Result<ProgramOutcome, RunError> {
        let out_pipe = self.stdout_pipe.take();
        let err_pipe = self.stderr_pipe.take();
        let out_reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut p) = out_pipe {
                let _ = p.read_to_end(&mut buf);
            }
            buf
        });
        let err_reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut p) = err_pipe {
                let _ = p.read_to_end(&mut buf);
            }
            buf
        });
        let entry_rip = self.initial_state.rip;
        let arena_code_base = self.arena.code_base();
        let region_base = self.region_base;
        let region_len = self.region_len;
        let exit_res = (|| -> Result<i32, RunError> {
            self.inner.set_guest_regs(&self.initial_state)?;
            loop {
                self.inner.cont(0)?;
                let status = wait_stop(&self.inner.guard.tracee)?;
                if libc::WIFEXITED(status) {
                    return Ok(libc::WEXITSTATUS(status));
                }
                if !libc::WIFSTOPPED(status) {
                    return Err(Refuse::RemoteSubstrate {
                        operation: "native bypass control: unexpected status",
                        errno: 0,
                    }
                    .into());
                }
            }
        })();
        drop(self.inner);
        let stdout = out_reader.join().unwrap_or_default();
        let stderr = err_reader.join().unwrap_or_default();
        let exit_status = exit_res?;
        Ok(ProgramOutcome {
            exit_status,
            stdout,
            stderr,
            branches: 0,
            instructions: 0,
            exits: 0,
            exit_counts: ExitCounts::default(),
            entry_rip,
            arena_code_base,
            region_base,
            region_len,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `/proc/<pid>/status` excerpt with the three mask lines.
    fn status(pnd: &str, shd: &str, blk: &str) -> String {
        format!(
            "Name:\tchild\nNSpid:\t4242\nSigQ:\t0/63426\nSigPnd:\t{pnd}\nShdPnd:\t{shd}\n\
             SigBlk:\t{blk}\nSigIgn:\t0000000000000000\n"
        )
    }

    #[test]
    fn status_masks_parse_fail_closed() {
        // Pending is SigPnd | ShdPnd; blocked is SigBlk.
        assert_eq!(
            status_masks(&status(
                "0000000000000200",
                "0000000000000800",
                "0000000000000a00"
            )),
            Ok(StatusMasks {
                pending: 0xa00,
                blocked: 0xa00
            })
        );
        assert_eq!(
            status_masks(&status("0", "8000000000000000", "ffffffffffffffff")),
            Ok(StatusMasks {
                pending: 1 << 63,
                blocked: u64::MAX
            })
        );
        let refused = |op: &'static str| -> Result<StatusMasks, Refuse> {
            Err(Refuse::RemoteSubstrate {
                operation: op,
                errno: 0,
            })
        };
        // A missing line is never an empty mask.
        let no_blk = status("0", "0", "0").replace("SigBlk:\t0\n", "");
        assert_eq!(
            status_masks(&no_blk),
            refused("child status mask line absent")
        );
        let no_shd = status("0", "0", "0").replace("ShdPnd:\t0\n", "");
        assert_eq!(
            status_masks(&no_shd),
            refused("child status mask line absent")
        );
        // Malformed or empty values, and repeated lines, refuse.
        assert_eq!(
            status_masks(&status("0", "0", "00zz")),
            refused("parse child status mask")
        );
        assert_eq!(
            status_masks(&status("", "0", "0")),
            refused("parse child status mask")
        );
        assert_eq!(
            status_masks(&status("-1", "0", "0")),
            refused("parse child status mask")
        );
        assert_eq!(
            status_masks(&status("0", "0", "10000000000000000")),
            refused("parse child status mask")
        );
        let twice = format!("{}SigBlk:\t0\n", status("0", "0", "0"));
        assert_eq!(
            status_masks(&twice),
            refused("child status mask line repeated")
        );
    }

    #[test]
    fn nspid_proof_requires_one_entry_equal_to_ours() {
        assert_eq!(parse_nspid("Name:\tx\nNSpid:\t4242\n", 4242), Some(4242));
        assert_eq!(
            parse_nspid("NSpid:\t4242\t1\n", 4242),
            None,
            "nested pid namespace"
        );
        assert_eq!(
            parse_nspid("NSpid:\t1\t4242\n", 4242),
            None,
            "nested, ours second"
        );
        assert_eq!(parse_nspid("NSpid:\t4243\n", 4242), None, "another pid");
        assert_eq!(parse_nspid("Name:\tx\n", 4242), None, "no NSpid line");
        assert_eq!(parse_nspid("NSpid:\n", 4242), None, "empty line");
        assert_eq!(parse_nspid("NSpid:\tabc\n", 4242), None, "garbage");
        assert_eq!(
            parse_nspid("NSpid:\t4242\nNSpid:\t4242\n", 4242),
            None,
            "repeated line"
        );
    }

    fn class(phase: Phase, sig: i32, si: Option<(i32, i32)>, exact: bool) -> StopClass {
        classify_stop(phase, sig, 0, si, exact)
    }

    #[test]
    fn stop_classification_requires_proven_cause() {
        let user_trap = Some((libc::SIGTRAP, 0)); // SI_USER via kill
        let tkill_trap = Some((libc::SIGTRAP, -6)); // SI_TKILL
        let brk = Some((libc::SIGTRAP, TRAP_BRKPT));
        let trace = Some((libc::SIGTRAP, TRAP_TRACE));
        let user_usr1 = Some((libc::SIGUSR1, 0));
        let kern_segv = Some((libc::SIGSEGV, 1));
        // Genuine user SIGTRAP is asynchronous in every phase
        // that can establish its state; never an exit or a step.
        assert_eq!(
            class(Phase::Generated, libc::SIGTRAP, user_trap, true),
            StopClass::Async
        );
        assert_eq!(
            class(Phase::Generated, libc::SIGTRAP, tkill_trap, true),
            StopClass::Async
        );
        assert_eq!(
            class(Phase::OriginalStep, libc::SIGTRAP, user_trap, false),
            StopClass::Async
        );
        assert_eq!(
            class(Phase::SyscallEntry, libc::SIGTRAP, user_trap, false),
            StopClass::Async
        );
        assert_eq!(
            class(Phase::SyscallExit, libc::SIGTRAP, user_trap, false),
            StopClass::Unexpected
        );
        // Breakpoint traps need the exact final-byte proof.
        assert_eq!(
            class(Phase::Generated, libc::SIGTRAP, brk, true),
            StopClass::ExitTrap
        );
        assert_eq!(
            class(
                Phase::Generated,
                libc::SIGTRAP,
                Some((libc::SIGTRAP, SI_KERNEL)),
                true
            ),
            StopClass::ExitTrap
        );
        assert_eq!(
            class(Phase::Generated, libc::SIGTRAP, brk, false),
            StopClass::GeneratedFault
        );
        assert_eq!(
            class(Phase::OriginalStep, libc::SIGTRAP, brk, false),
            StopClass::SourceFault
        );
        // Step completion requires TRAP_TRACE in the step phase.
        assert_eq!(
            class(Phase::OriginalStep, libc::SIGTRAP, trace, false),
            StopClass::StepComplete
        );
        assert_eq!(
            class(Phase::Generated, libc::SIGTRAP, trace, false),
            StopClass::Unexpected
        );
        assert_eq!(
            class(Phase::SyscallEntry, libc::SIGTRAP, trace, false),
            StopClass::Unexpected
        );
        // Syscall stops are phase-bound; async at entry is exact,
        // async at exit cannot establish completion.
        assert_eq!(
            class(Phase::SyscallEntry, libc::SIGTRAP | 0x80, None, false),
            StopClass::SyscallStop
        );
        assert_eq!(
            class(Phase::SyscallExit, libc::SIGTRAP | 0x80, None, false),
            StopClass::SyscallStop
        );
        assert_eq!(
            class(Phase::Generated, libc::SIGTRAP | 0x80, None, false),
            StopClass::Unexpected
        );
        assert_eq!(
            class(Phase::SyscallEntry, libc::SIGUSR1, user_usr1, false),
            StopClass::Async
        );
        assert_eq!(
            class(Phase::SyscallExit, libc::SIGUSR1, user_usr1, false),
            StopClass::Unexpected
        );
        // Kernel faults split by executing address space.
        assert_eq!(
            class(Phase::Generated, libc::SIGSEGV, kern_segv, false),
            StopClass::GeneratedFault
        );
        assert_eq!(
            class(Phase::OriginalStep, libc::SIGSEGV, kern_segv, false),
            StopClass::SourceFault
        );
        assert_eq!(
            class(Phase::SyscallEntry, libc::SIGSEGV, kern_segv, false),
            StopClass::SourceFault
        );
        // No siginfo, mismatched signo, or a ptrace event fails closed.
        assert_eq!(
            class(Phase::Generated, libc::SIGUSR1, None, false),
            StopClass::Unexpected
        );
        assert_eq!(
            class(
                Phase::Generated,
                libc::SIGUSR1,
                Some((libc::SIGUSR2, 0)),
                false
            ),
            StopClass::Unexpected
        );
        assert_eq!(
            classify_stop(Phase::Generated, libc::SIGUSR1, 1, user_usr1, false),
            StopClass::Unexpected
        );
    }

    /// H3k: a positive code on a number outside the fault set is
    /// `KernelAsync` in every phase that can establish exact state
    /// (`Unexpected` at syscall exit, like the existing asynchronous
    /// code class); fault-set numbers, positive SIGTRAP, nonpositive
    /// codes and events keep their classes. Rows in a fixed order;
    /// each assertion names its row.
    #[test]
    fn classify_stop_kernel_async_per_phase() {
        use Phase::{Generated as G, OriginalStep as O, SyscallEntry as E, SyscallExit as X};
        let check =
            |phase: Phase, sig: i32, code: i32, event: i32, exact: bool, want: StopClass| {
                assert_eq!(
                    classify_stop(phase, sig, event, Some((sig, code)), exact),
                    want,
                    "classify {phase:?} sig {sig} code {code} event {event}"
                );
            };
        // 1. The event guard comes first.
        check(G, 10, 1, 1, false, StopClass::Unexpected);
        // 2. The class: positive codes outside the fault set (SIGALRM
        // SI_KERNEL, SIGCHLD CLD_EXITED, SIGUSR1 and RT 34 POLL_IN,
        // SIGWINCH SI_KERNEL, SIGPOLL POLL_IN, SIGINT SI_KERNEL).
        for (sig, code) in [
            (14, 128),
            (17, 1),
            (10, 1),
            (34, 1),
            (28, 128),
            (29, 1),
            (2, 128),
        ] {
            for phase in [G, O, E] {
                check(phase, sig, code, 0, false, StopClass::KernelAsync);
            }
            check(X, sig, code, 0, false, StopClass::Unexpected);
        }
        // 3. The fault set, positive codes: unchanged (BUS_MCEERR_AO
        // included: a number-and-code policy, not a synchrony proof).
        for (sig, code) in [(11, 1), (7, 2), (7, 5), (4, 2), (8, 1)] {
            check(G, sig, code, 0, false, StopClass::GeneratedFault);
            check(O, sig, code, 0, false, StopClass::SourceFault);
            check(E, sig, code, 0, false, StopClass::SourceFault);
            check(X, sig, code, 0, false, StopClass::Unexpected);
        }
        // 4. Seccomp SIGSYS (SYS_SECCOMP) at entry.
        check(E, 31, 1, 0, false, StopClass::SourceFault);
        // 5. Positive SIGTRAP keeps its phase-bound rules.
        check(O, 5, TRAP_TRACE, 0, false, StopClass::StepComplete);
        check(G, 5, 4, 0, false, StopClass::GeneratedFault);
        check(G, 5, SI_KERNEL, 0, true, StopClass::ExitTrap);
        check(G, 5, SI_KERNEL, 0, false, StopClass::GeneratedFault);
        // 6. The existing asynchronous-code class (SI_USER, SI_QUEUE,
        // SI_TKILL, SI_TIMER, SI_SIGIO), fault-set numbers included.
        for (sig, code) in [
            (10, 0),
            (10, -1),
            (10, -6),
            (11, 0),
            (11, -6),
            (31, -6),
            (34, -2),
            (29, -5),
            (14, 0),
        ] {
            for phase in [G, O, E] {
                check(phase, sig, code, 0, false, StopClass::Async);
            }
            check(X, sig, code, 0, false, StopClass::Unexpected);
        }
    }

    #[test]
    fn registry_mirror_retains_full_kernel_words() {
        // Readback setters record exactly what the kernel
        // reported, for every disposition: a Default action
        // with nonzero flags/restorer/mask words round-trips
        // instead of collapsing to a unit variant.
        let mut reg = SignalRegistry::default();
        assert!(reg.action(libc::SIGUSR1).is_default());
        let full = GuestAction {
            handler: 0,
            flags: 0x0400_0004,
            restorer: 0x401008,
            sa_mask: 0x800,
        };
        reg.set_action(libc::SIGUSR1, full);
        assert_eq!(reg.action(libc::SIGUSR1), full);
        assert!(reg.action(libc::SIGUSR1).is_default());
        reg.set_action(libc::SIGUSR1, GuestAction { handler: 1, ..full });
        assert!(reg.action(libc::SIGUSR1).is_ignore());
        assert_eq!(reg.action(libc::SIGUSR1).flags, 0x0400_0004);
        reg.set_mask(0x1800_0000_0000_0a00);
        assert_eq!(reg.mask(), 0x1800_0000_0000_0a00);
        reg.set_altstack(GuestAltstack {
            sp: 0x500000,
            flags: 0,
            size: 8192,
        });
        assert_eq!(reg.altstack().sp, 0x500000);
        // Out-of-range signals are never recorded.
        reg.set_action(0, full);
        reg.set_action(65, full);
        assert_eq!(reg.action(0), GuestAction::default());
    }

    #[test]
    fn stub_readback_maps_only_on_proven_install() {
        let stub = 0x7000_0000u64;
        let prev = GuestAction {
            handler: 0x401000,
            ..GuestAction::default()
        };
        let efault = (-(libc::EFAULT as i64)) as u64;
        let einval = (-(libc::EINVAL as i64)) as u64;
        // Non-stub readbacks are already guest-visible.
        assert_eq!(visible_handler(0, stub, None, prev, 0), Some(0));
        assert_eq!(visible_handler(1, stub, None, prev, 0), Some(1));
        // Successful or copy-out-failed stubbed installs land.
        assert_eq!(
            visible_handler(stub, stub, Some(0x402000), prev, 0),
            Some(0x402000)
        );
        assert_eq!(
            visible_handler(stub, stub, Some(0x402000), prev, efault),
            Some(0x402000)
        );
        // EINVAL installed nothing: stub still means previous.
        assert_eq!(
            visible_handler(stub, stub, Some(0x402000), prev, einval),
            Some(0x401000)
        );
        // Query with no request keeps the previous handler.
        assert_eq!(visible_handler(stub, stub, None, prev, 0), Some(0x401000));
        // Stub with neither source fails closed.
        assert_eq!(
            visible_handler(stub, stub, None, GuestAction::default(), 0),
            None
        );
        assert_eq!(uc_greg_addr(0x1000, GREG_RIP), 0x1000 + 168);
        assert_eq!(uc_greg_addr(0x1000, GREG_R13), 0x1000 + 80);
    }

    #[test]
    fn midblock_gen_entry_recovers_exact_insn() {
        let fix = crate::fixtures::by_name("sum_loop");
        let region = crate::types::RegionFacts {
            base: 0x10_0000,
            bytes: fix.bytes,
            generation: crate::types::Generation(1),
            immutable_private: true,
        };
        let t = crate::translate::translate(
            &region,
            0x10_0000,
            CountProfile::BranchesAndInstructions,
            0x80_0000,
            0x81_0000,
        )
        .unwrap();
        // Every non-block-start copied insn in the fixture
        // has an exact generated re-entry recovering to it.
        let mut checked = 0;
        for block in t.blocks.values() {
            for &pc in block.insn_pcs().iter().skip(1) {
                if t.block_gen.contains_key(&pc) {
                    continue;
                }
                let gpc = gen_for_midblock(&t, pc).expect("midblock entry");
                assert_eq!(t.pcmap.recover(gpc), Some(pc));
                checked += 1;
            }
        }
        assert!(checked > 0, "fixture has mid-block insns");
        assert_eq!(gen_for_midblock(&t, 0xdead_0000), None);
        // Named exclusions: a common-exit stop resumes only for
        // RETURN, SYSCALL, NONDET and POLL exits (I1-H H2b, W1),
        // never for INDIRECT, 0 or an unknown kind, even for a
        // source PC that otherwise has an exact re-entry; an
        // unmapped generated PC (entry-loader bridge class)
        // never resumes, whatever the kind.
        let common = t
            .pcmap
            .entries()
            .iter()
            .find(|e| matches!(e.recovery, MapRecovery::CommonExit { .. }))
            .expect("translation has common exit");
        let mut any_mid = None;
        for block in t.blocks.values() {
            for pc in block.insn_pcs().iter().skip(1) {
                if !t.block_gen.contains_key(pc) {
                    any_mid = Some(*pc);
                    break;
                }
            }
            if any_mid.is_some() {
                break;
            }
        }
        let any_mid = any_mid.expect("a mid-block insn");
        let copied_gen = gen_for_midblock(&t, any_mid).expect("midblock gen");
        let block_src = *t.block_gen.keys().next().expect("a block");
        let block_gen_pc = t.block_gen[&block_src];
        for kind in [exit_kind::INDIRECT, 0, 99] {
            assert_eq!(
                resume_gen(&t, common.gen_start, any_mid, kind),
                None,
                "kind {kind}"
            );
            assert_eq!(
                resume_gen(&t, common.gen_start, block_src, kind),
                None,
                "kind {kind}"
            );
        }
        for kind in [
            exit_kind::RETURN,
            exit_kind::SYSCALL,
            exit_kind::NONDET,
            exit_kind::POLL,
        ] {
            assert_eq!(
                resume_gen(&t, common.gen_start, any_mid, kind),
                Some(Some(copied_gen)),
                "kind {kind}"
            );
            assert_eq!(
                resume_gen(&t, common.gen_start, block_src, kind),
                Some(None),
                "kind {kind}"
            );
            assert_eq!(resume_gen(&t, common.gen_start, 0xdead_0000, kind), None);
        }
        for kind in [0, exit_kind::RETURN, exit_kind::INDIRECT] {
            assert_eq!(resume_gen(&t, 0xdead_0000, any_mid, kind), None);
            assert_eq!(
                resume_gen(&t, copied_gen, any_mid, kind),
                Some(Some(copied_gen))
            );
            assert_eq!(resume_gen(&t, block_gen_pc, block_src, kind), Some(None));
        }
    }

    #[test]
    fn syscall_restart_family_is_not_completion() {
        for code in [512u64, 513, 514, 516] {
            assert!(is_syscall_restart(code.wrapping_neg()), "-{code}");
        }
        for rax in [0u64, 1, 5, (-9i64) as u64, (-4i64) as u64, (-11i64) as u64] {
            assert!(!is_syscall_restart(rax), "rax {rax:#x}");
        }
    }

    // Unit controls for the breakpoint phase
    // (`judge_breakpoint_stop`), on fabricated stops and tokens.

    /// A cpuid (2 bytes) at `BP_PC`, its int3 at `BP_AT`.
    const BP_PC: u64 = 0x10_0005;
    const BP_AT: u64 = BP_PC + 2;

    /// The pre-step comparands for the cpuid at `BP_PC`.
    fn bp_pre() -> PreStep {
        let state = GuestState {
            rsp: 0x7000,
            rflags: 0x202,
            rip: BP_PC,
            ..GuestState::default()
        };
        PreStep {
            state,
            successor: BP_AT,
            guard_pc: BP_PC,
            guard_state: state,
        }
    }

    /// A stop with the pre-step registers, then `rip` and `orig_rax`.
    fn bp_obs(sig: i32, code: i32, rip: u64, orig_rax: u64) -> BreakpointObs {
        // SAFETY: user_regs_struct holds only integers; all-zero is valid.
        let mut regs: libc::user_regs_struct = unsafe { core::mem::zeroed() };
        apply_state(&mut regs, &bp_pre().state);
        regs.rip = rip;
        regs.orig_rax = orig_rax;
        BreakpointObs {
            sig,
            event: 0,
            si: Some((sig, code)),
            regs,
        }
    }

    /// The int3's own stop for a token at `BP_AT`.
    fn bp_good() -> BreakpointObs {
        bp_obs(libc::SIGTRAP, SI_KERNEL, BP_AT + 1, u64::MAX)
    }

    /// Judge `obs` for a fresh token planted at `at`, serial 0.
    fn bp_judge(at: u64, obs: &BreakpointObs) -> BreakpointStop {
        let serial = core::cell::Cell::new(0);
        let token = JitPlantedBreakpoint::fake_for_test(at, 0);
        judge_breakpoint_stop(&serial, token, obs, &bp_pre())
    }

    /// Judge one fabricated stop for a fresh token at `at`, serial 0.
    fn bp_case(at: u64, sig: i32, code: i32, rip: u64, orig_rax: u64) -> BreakpointStop {
        bp_judge(at, &bp_obs(sig, code, rip, orig_rax))
    }

    fn bp_refused(operation: &'static str) -> BreakpointStop {
        BreakpointStop::Refused(operation)
    }

    /// The breakpoint phase accepts only the planted int3's
    /// own stop. `classify_stop` gives the new phase SI_KERNEL only (the
    /// `OriginalStep` rows above are unchanged). Each violating case is
    /// refused by name, paired with the passing case: (a) TRAP_BRKPT,
    /// (b) TRAP_TRACE, (c) RIP at the planted address, not one past it,
    /// (d) `orig_rax` not -1, (e) a token planted for another address.
    #[test]
    fn breakpoint_phase_accepts_only_the_planted_trap() {
        let token = JitPlantedBreakpoint::fake_for_test(BP_AT, 0);
        let phase = Phase::OriginalBreakpoint(token);
        let sigtrap = |code: i32| class(phase, libc::SIGTRAP, Some((libc::SIGTRAP, code)), false);
        assert_eq!(sigtrap(SI_KERNEL), StopClass::BreakpointTrap);
        assert_eq!(sigtrap(TRAP_BRKPT), StopClass::SourceFault);
        assert_eq!(sigtrap(TRAP_TRACE), StopClass::SourceFault);
        assert_eq!(sigtrap(0), StopClass::Async);
        let t = libc::SIGTRAP;
        assert_eq!(
            bp_case(BP_AT, t, SI_KERNEL, BP_AT + 1, u64::MAX),
            BreakpointStop::Completed,
            "the passing case"
        );
        assert_eq!(
            bp_case(BP_AT, t, TRAP_BRKPT, BP_AT + 1, u64::MAX),
            bp_refused("breakpoint stop with unexpected siginfo"),
            "(a) TRAP_BRKPT instead of SI_KERNEL"
        );
        assert_eq!(
            bp_case(BP_AT, t, TRAP_TRACE, BP_AT + 1, u64::MAX),
            bp_refused("breakpoint stop with unexpected siginfo"),
            "(b) TRAP_TRACE"
        );
        assert_eq!(
            bp_case(BP_AT, t, SI_KERNEL, BP_AT, u64::MAX),
            bp_refused("original step: rip not at successor"),
            "(c) RIP at the planted address"
        );
        assert_eq!(
            bp_case(BP_AT, t, SI_KERNEL, BP_AT + 1, 0),
            bp_refused("breakpoint stop: orig_rax not -1"),
            "(d) orig_rax not -1"
        );
        let other = BP_AT + 0x10;
        assert_eq!(
            bp_case(other, t, SI_KERNEL, other + 1, u64::MAX),
            bp_refused("original step: breakpoint token not at the successor"),
            "(e) a token planted for another address, stopped at its own trap address"
        );
    }

    /// `step_original`'s RIP check. An int3 stop at the
    /// planted address plus two, or at the planted address itself, is
    /// refused by name; plus one passes.
    #[test]
    fn breakpoint_phase_refuses_a_wrong_rip() {
        let t = libc::SIGTRAP;
        for rip in [BP_AT + 2, BP_AT] {
            assert_eq!(
                bp_case(BP_AT, t, SI_KERNEL, rip, u64::MAX),
                bp_refused("original step: rip not at successor"),
                "an int3 stop at {rip:#x}"
            );
        }
        assert_eq!(
            bp_case(BP_AT, t, SI_KERNEL, BP_AT + 1, u64::MAX),
            BreakpointStop::Completed
        );
    }

    /// Acceptance consumes the token's serial. A
    /// refused stop consumes nothing; the first accepting stop completes
    /// and moves the expected serial on; the same token value presented
    /// again, with a second fabricated accepting stop, is refused as
    /// already consumed; a serial ahead of the expected one is refused.
    #[test]
    fn breakpoint_token_is_accepted_once() {
        let serial = core::cell::Cell::new(7);
        let token = JitPlantedBreakpoint::fake_for_test(BP_AT, 7);
        let pre = bp_pre();
        let wrong = bp_obs(libc::SIGTRAP, SI_KERNEL, BP_AT + 2, u64::MAX);
        assert_eq!(
            judge_breakpoint_stop(&serial, token, &wrong, &pre),
            bp_refused("original step: rip not at successor")
        );
        assert_eq!(serial.get(), 7, "a refused stop consumes nothing");
        assert_eq!(
            judge_breakpoint_stop(&serial, token, &bp_good(), &pre),
            BreakpointStop::Completed,
            "the first acceptance"
        );
        assert_eq!(serial.get(), 8, "acceptance consumed the serial");
        assert_eq!(
            judge_breakpoint_stop(&serial, token, &bp_good(), &pre),
            bp_refused("breakpoint token already consumed"),
            "the replayed token"
        );
        assert_eq!(serial.get(), 8);
        let ahead = JitPlantedBreakpoint::fake_for_test(BP_AT, 9);
        assert_eq!(
            judge_breakpoint_stop(&serial, ahead, &bp_good(), &pre),
            bp_refused("breakpoint token serial not expected")
        );
    }

    /// Every other breakpoint-phase stop by its RIP, one control
    /// each. (a) At the instruction with the pre-step state, an
    /// asynchronous, kernel-asynchronous or fault stop did not run it
    /// (the existing handling); with another register image it is
    /// refused. (b) At the successor: retired, then interrupted. (c) At
    /// the trap address with a siginfo that is not the int3's (a
    /// coalesced user SIGTRAP). (d) Anywhere else. A stop with a ptrace
    /// event is refused too.
    #[test]
    fn breakpoint_phase_classifies_every_other_stop_by_rip() {
        let usr1 = libc::SIGUSR1;
        for (sig, code, want) in [
            (usr1, 0, StopClass::Async),
            (libc::SIGALRM, SI_KERNEL, StopClass::KernelAsync),
            (libc::SIGSEGV, 1, StopClass::SourceFault),
        ] {
            assert_eq!(
                bp_case(BP_AT, sig, code, BP_PC, u64::MAX),
                BreakpointStop::NotExecuted(want),
                "(a) signal {sig} code {code} before the instruction ran"
            );
        }
        let mut moved = bp_obs(usr1, 0, BP_PC, u64::MAX);
        moved.regs.rbx ^= 1;
        assert_eq!(
            bp_judge(BP_AT, &moved),
            bp_refused("original step: signal stop not at the pre-step state"),
            "(a) needs the pre-step state"
        );
        assert_eq!(
            bp_case(BP_AT, usr1, 0, BP_AT, u64::MAX),
            bp_refused("native step interrupted after retirement"),
            "(b) at the successor"
        );
        assert_eq!(
            bp_case(BP_AT, libc::SIGTRAP, 0, BP_AT + 1, u64::MAX),
            bp_refused("breakpoint stop with unexpected siginfo"),
            "(c) a user SIGTRAP at the trap address"
        );
        assert_eq!(
            bp_case(BP_AT, usr1, 0, BP_AT + 9, u64::MAX),
            bp_refused("original step: signal stop not at the pre-step state"),
            "(d) an asynchronous stop anywhere else"
        );
        assert_eq!(
            bp_case(BP_AT, libc::SIGSEGV, 1, 0, u64::MAX),
            bp_refused("unexpected original-step stop provenance"),
            "(d) a fault anywhere else"
        );
        let mut event = bp_good();
        event.event = 1;
        assert_eq!(
            bp_judge(BP_AT, &event),
            bp_refused("unexpected original-step stop provenance"),
            "a ptrace event"
        );
    }

    /// Unit level: each W3 guard perturbation (the comparand PC, a
    /// GPR, RFLAGS) reaches the pre-step stop's guard, which then
    /// refuses, and never the breakpoint acceptance.
    #[test]
    fn w3_perturbation_never_reaches_breakpoint_acceptance() {
        let early = bp_obs(libc::SIGUSR1, 0, BP_PC, u64::MAX);
        for perturb in 0..3 {
            let mut pre = bp_pre();
            match perturb {
                0 => pre.guard_pc ^= 1,
                1 => pre.guard_state.rbx ^= 1,
                _ => pre.guard_state.rflags ^= 1,
            }
            let serial = core::cell::Cell::new(0);
            let token = JitPlantedBreakpoint::fake_for_test(BP_AT, 0);
            assert_eq!(
                judge_breakpoint_stop(&serial, token, &early, &pre),
                bp_refused("original step: signal stop not at the pre-step state"),
                "perturbation {perturb}: the guard refuses the pre-step stop"
            );
            assert_eq!(
                judge_breakpoint_stop(&serial, token, &bp_good(), &pre),
                BreakpointStop::Completed,
                "perturbation {perturb}: the int3's own stop is accepted"
            );
        }
    }

    /// Unit level: the jit's successor mapping check (the oracle has
    /// its own copy, with the same names). A cpuid in the last two
    /// bytes of an r-x page has its successor at the page end, where
    /// nothing is mapped, and the aligned word holding it starts there.
    /// Only an exact `r-xp` mapping is accepted: a writable or an
    /// unreadable executable successor is refused by name.
    #[test]
    fn successor_mapping_names_each_refusal() {
        let maps = "7f0000000000-7f0000001000 r-xp 00000000 00:00 0\n\
                    7f0000002000-7f0000003000 r-xs 00000000 00:05 12 /dev/zero\n\
                    7f0000003000-7f0000004000 rw-p 00000000 00:00 0\n\
                    7f0000004000-7f0000005000 rwxp 00000000 00:00 0\n\
                    7f0000005000-7f0000006000 --xp 00000000 00:00 0\n";
        assert_eq!(planted::successor_mapping(maps, 0x7f00_0000_0ffe), Ok(()));
        assert_eq!(
            planted::successor_mapping(maps, 0x7f00_0000_1000),
            Err("native step successor not mapped"),
            "a cpuid in the last two bytes of the r-x page"
        );
        assert_eq!(
            planted::successor_mapping(maps, 0x7f00_0000_2008),
            Err("native step successor in shared mapping")
        );
        assert_eq!(
            planted::successor_mapping(maps, 0x7f00_0000_3008),
            Err("native step successor page not executable")
        );
        assert_eq!(
            planted::successor_mapping(maps, 0x7f00_0000_4008),
            Err("native step successor mapping not r-xp"),
            "a writable executable successor"
        );
        assert_eq!(
            planted::successor_mapping(maps, 0x7f00_0000_5008),
            Err("native step successor mapping not r-xp"),
            "an unreadable executable successor"
        );
        assert_eq!(
            planted::successor_mapping("x\n", 0x1000),
            Err("parse child maps")
        );
        assert_eq!(0x7f00_0000_1000_u64 & !7, 0x7f00_0000_1000);
    }
}

#[cfg(test)]
mod custody_tests {
    //! W1 custody and the production single-step witness. Nothing here
    //! spawns, traces, signals or waits on a process: the tracees are
    //! a pid no process can have and the recording fake.

    use super::*;
    use crate::remote::checked::SeamState;
    use crate::tracee::ScriptedTracee;

    /// Above pid_max (at most 2^22): no process has it.
    const NO_PID: i32 = i32::MAX;

    /// #1: attached custody, as `attach_inner` builds it, owns no
    /// child, so nothing in it can kill, reap or wait (CONTROL).
    #[test]
    fn attached_custody_has_no_owned_child() {
        let custody = Custody::attached(PtraceTracee::new(NO_PID));
        assert!(
            custody.owned.is_none(),
            "ASSERT[#1:owned] attached custody must own no child"
        );
        assert_eq!(
            custody.tracee.pid(),
            NO_PID,
            "ASSERT[#1:tracee] attached custody must keep the tracee it was given"
        );
    }

    /// A function whose code lies in this test binary's own private r-xp
    /// text: the scripted original step's successor, so `plant`'s real
    /// read of this process's `/proc/<pid>/maps` finds an exact r-xp
    /// mapping there. Nothing executes or writes at that address: every
    /// write goes to the scripted tracee's own memory.
    #[inline(never)]
    fn text_marker() -> u64 {
        std::hint::black_box(7)
    }

    /// The raw wait status of a SIGTRAP signal-delivery stop.
    const SIGTRAP_STOP: i32 = (libc::SIGTRAP << 8) | 0x7f;
    /// `si_code` of a kernel-sent SIGTRAP (an int3).
    const SI_KERNEL_CODE: i32 = 0x80;

    /// A scripted tracee for one original step of a 2-byte instruction
    /// whose successor is `text_marker`: the stop after `cont` shows the
    /// int3 trap (RIP = successor + 1, `orig_rax` -1, SIGTRAP from the
    /// kernel). Returns the tracee, the step's PC and its length.
    fn scripted_step() -> (ScriptedTracee, u64, usize) {
        let successor = text_marker as fn() -> u64 as usize as u64;
        let len = 2usize;
        let t = ScriptedTracee::new(std::process::id() as i32);
        t.waits
            .borrow_mut()
            .push_back((Ok(SIGTRAP_STOP), Some((successor + 1, u64::MAX))));
        let mut si = t.siginfo.get();
        si.si_signo = libc::SIGTRAP;
        si.si_code = SI_KERNEL_CODE;
        t.siginfo.set(si);
        (t, successor - len as u64, len)
    }

    /// An engine over a borrowed fake, so the test can read the fake's
    /// log after the engine is dropped.
    fn engine(t: &ScriptedTracee) -> RemoteExecutable<&ScriptedTracee> {
        RemoteExecutable::with_custody(
            Custody::attached(t),
            RemoteChildInfo::default(),
            SignalRegistry::default(),
        )
    }

    /// One original step through `step_original`.
    fn step(
        exe: &RemoteExecutable<&ScriptedTracee>,
        pc: u64,
        len: usize,
    ) -> Result<OrigStep, RunError> {
        exe.step_original(
            GuestState::default(),
            pc,
            len,
            &JitData::new(GuestState::default()),
        )
    }

    /// #12b: one original step counts exactly one ATTEMPT: the
    /// count starts at 0, is 1 after the step, the step's resumes are
    /// exactly one `cont` with signal 0 and no single-step request, the
    /// int3 and its restore go through the tracee's `write_code`, and a
    /// step whose resume fails is counted too, while the test-seams
    /// completion count stays 0 for it.
    #[test]
    fn original_step_requests_are_counted() {
        let (t, pc, len) = scripted_step();
        let exe = engine(&t);
        assert_eq!(
            exe.original_step_attempts(),
            0,
            "ASSERT[#12b:start] a new engine has counted no original step"
        );
        assert!(
            matches!(step(&exe, pc, len), Ok(OrigStep::Done(_))),
            "ASSERT[#12b:complete] the scripted step must complete"
        );
        assert_eq!(
            exe.original_step_attempts(),
            1,
            "ASSERT[#12b:count] one original step must count exactly one attempt"
        );
        assert!(
            t.count("cont") == 1 && t.count("single_step") == 0 && t.count("cont_syscall") == 0,
            "ASSERT[#12b:request] the step's resumes must be exactly one cont and no single step: {:?}",
            t.requests.borrow()
        );
        assert_eq!(
            *t.resume_signals.borrow(),
            [0],
            "ASSERT[#12b:signal] the step must resume with no signal"
        );
        assert_eq!(
            t.count("write_code"),
            2,
            "ASSERT[#12b:plant-via-seam] the int3 and its restore must be the tracee's code writes"
        );
        drop(exe);
        let (t2, pc2, len2) = scripted_step();
        t2.fail("cont", 1, libc::EIO);
        let exe2 = engine(&t2);
        assert!(
            step(&exe2, pc2, len2).is_err(),
            "ASSERT[#12b:resume-fails] a failed resume must fail the step"
        );
        assert_eq!(
            exe2.original_step_attempts(),
            1,
            "ASSERT[#12b:attempt] a step whose resume fails must still count one attempt"
        );
        assert_eq!(
            exe2.breakpoint_steps_for_test(),
            0,
            "ASSERT[#12b:separate] the attempt count must stay distinct from the completion count"
        );
    }

    /// The provider requests a checked seam has made, `pid` excluded
    /// (the scripted fake never logs `pid`).
    fn calls(c: &Checked<ScriptedTracee>) -> usize {
        c.provider_for_test().requests.borrow().len()
    }

    /// #12j: after ESRCH, every register, siginfo, debug-register,
    /// memory and resume call refuses with ESRCH and makes no provider
    /// request; `wait_stop` still reaches the provider.
    #[test]
    fn esrch_is_absorbing() {
        let t = ScriptedTracee::new(NO_PID);
        t.fail("get_regs", 1, libc::ESRCH);
        let c = Checked::new(t);
        assert_eq!(
            c.get_regs().err(),
            Some(Errno(libc::ESRCH)),
            "ASSERT[#12j:esrch] the provider's ESRCH must reach the caller"
        );
        assert_eq!(
            c.state(),
            SeamState::Gone,
            "ASSERT[#12j:gone] ESRCH must move the seam to Gone"
        );
        let before = calls(&c);
        let mut buf = [0u8; 8];
        let refused = [
            c.get_regs().err(),
            c.set_regs(&c.provider_for_test().regs.get()).err(),
            c.get_siginfo().err(),
            c.get_debugreg(7).err(),
            c.set_debugreg(7, 0).err(),
            c.read_mem(0x1000, &mut buf).err(),
            c.write_mem(0x1000, &buf).err(),
            c.write_code(0x1000, &buf).err(),
            c.cont(0).err(),
            c.cont_syscall(0).err(),
        ];
        assert!(
            refused.iter().all(|e| *e == Some(Errno(libc::ESRCH))) && calls(&c) == before,
            "ASSERT[#12j:absorbing] after ESRCH every ordinary call must refuse with ESRCH and no request: {refused:?}"
        );
        c.provider_for_test()
            .waits
            .borrow_mut()
            .push_back((Ok(0), None));
        assert!(
            c.wait_stop().is_ok(),
            "ASSERT[#12j:wait-open] wait_stop must stay open after ESRCH"
        );
        assert_eq!(
            calls(&c),
            before + 1,
            "ASSERT[#12j:wait-reaches] the wait must reach the provider"
        );
    }

    /// #12k: EPERM from a stop-dependent call quarantines register,
    /// siginfo, debug-register, memory and resume calls until a wait
    /// observes a new stop; a memory call's own EPERM or EACCES starts
    /// no quarantine; and an original step whose register
    /// write is refused makes no wait.
    #[test]
    fn eperm_quarantines_stop_dependent_calls_until_a_new_stop() {
        let t = ScriptedTracee::new(NO_PID);
        t.fail("set_regs", 1, libc::EPERM);
        let c = Checked::new(t);
        let regs = c.provider_for_test().regs.get();
        assert_eq!(
            c.set_regs(&regs).err(),
            Some(Errno(libc::EPERM)),
            "ASSERT[#12k:eperm] the provider's EPERM must reach the caller"
        );
        let before = calls(&c);
        let mut buf = [0u8; 8];
        let refused = [
            c.get_regs().err(),
            c.get_siginfo().err(),
            c.read_mem(0x1000, &mut buf).err(),
            c.write_code(0x1000, &buf).err(),
            c.cont(0).err(),
        ];
        assert!(
            refused.iter().all(|e| *e == Some(Errno(libc::EPERM))) && calls(&c) == before,
            "ASSERT[#12k:quarantine] a quarantined seam must refuse with EPERM and no request: {refused:?}"
        );
        c.provider_for_test()
            .waits
            .borrow_mut()
            .push_back((Ok(SIGTRAP_STOP), None));
        assert!(
            c.wait_stop().is_ok() && c.get_regs().is_ok() && c.state() == SeamState::Live,
            "ASSERT[#12k:exit] a new stop must lift the quarantine"
        );
        for (request, errno) in [
            ("read_mem", libc::EPERM),
            ("write_mem", libc::EPERM),
            ("write_code", libc::EACCES),
        ] {
            let t = ScriptedTracee::new(NO_PID);
            t.fail(request, 1, errno);
            let c = Checked::new(t);
            let r = match request {
                "read_mem" => c.read_mem(0x1000, &mut buf),
                "write_mem" => c.write_mem(0x1000, &buf),
                _ => c.write_code(0x1000, &buf),
            };
            assert_eq!(
                r.err(),
                Some(Errno(errno)),
                "ASSERT[#12k:memory-errno] {request} must return its own errno {errno}"
            );
            assert!(
                c.state() == SeamState::Live && c.get_regs().is_ok(),
                "ASSERT[#12k:memory-not-quarantined] {request}'s own errno {errno} must start no quarantine"
            );
        }
        let (t, pc, len) = scripted_step();
        t.fail("set_regs", 1, libc::EPERM);
        let exe = engine(&t);
        assert!(
            step(&exe, pc, len).is_err(),
            "ASSERT[#12k:step-fails] a refused register write must fail the step"
        );
        assert_eq!(
            t.count("wait_stop"),
            0,
            "ASSERT[#12k:no-wait] the engine must never wait inside a quarantine"
        );
    }

    /// #12l: a wait whose outcome was lost leaves the wait custody
    /// unknown, and the next wait refuses with no provider request.
    #[test]
    fn wait_refuses_when_wait_custody_is_unknown() {
        let t = ScriptedTracee::new(NO_PID);
        t.waits.borrow_mut().push_back((Err(libc::EINVAL), None));
        let c = Checked::new(t);
        assert!(
            c.wait_stop().is_err(),
            "ASSERT[#12l:lost] a wait that fails must report its error"
        );
        assert_eq!(
            c.state(),
            SeamState::WaitUnknown,
            "ASSERT[#12l:unknown] a lost wait outcome must leave the wait custody unknown"
        );
        let before = calls(&c);
        assert!(
            c.wait_stop() == Err(Errno(libc::EIO)) && calls(&c) == before,
            "ASSERT[#12l:no-wait] an unknown wait custody must refuse the next wait with no request"
        );
    }

    /// #12m2: ECHILD from the engine's wait retires the custody. Inside
    /// an original step, the armed breakpoint scope then poisons the
    /// executable instead of writing to a pid that may be reused, and
    /// every later call, `wait_stop` included, refuses with no request.
    #[test]
    fn echild_from_wait_stop_retires_the_custody() {
        let (t, pc, len) = scripted_step();
        t.waits.borrow_mut().clear();
        t.waits.borrow_mut().push_back((Err(libc::ECHILD), None));
        let exe = engine(&t);
        assert!(
            step(&exe, pc, len).is_err(),
            "ASSERT[#12m2:step-fails] a wait that returns ECHILD must fail the step"
        );
        assert_eq!(
            exe.guard.tracee.state(),
            SeamState::Retired,
            "ASSERT[#12m2:retired] ECHILD from wait_stop must retire the custody"
        );
        assert!(
            exe.poisoned.get() && t.count("write_code") == 1,
            "ASSERT[#12m2:scope-poisons] the armed scope must poison with no restore write: {:?}",
            t.requests.borrow()
        );
        let before = t.requests.borrow().len();
        let mut buf = [0u8; 8];
        let refused = [
            exe.guard.tracee.wait_stop().err(),
            exe.guard.tracee.read_mem(0x1000, &mut buf).err(),
            exe.guard.tracee.write_code(0x1000, &buf).err(),
            exe.guard.tracee.cont(0).err(),
        ];
        assert!(
            refused.iter().all(|e| *e == Some(Errno(libc::ESRCH)))
                && t.requests.borrow().len() == before,
            "ASSERT[#12m2:no-call] a retired custody must refuse every call with no request: {refused:?}"
        );
        assert!(
            exe.guard.tracee.wait_stop() == Err(Errno(libc::ESRCH))
                && exe.guard.tracee.state() == SeamState::Retired,
            "ASSERT[#12m2:still-retired] a retired custody has no outgoing edge"
        );
    }

    /// #12r: dropping an attached engine makes no request of its thread:
    /// no resume and no wait (kill and detach are structural, guard #2).
    #[test]
    fn attached_drop_makes_no_resume_wait_or_kill() {
        let t = ScriptedTracee::new(NO_PID);
        drop(engine(&t));
        assert!(
            t.requests.borrow().is_empty(),
            "ASSERT[#12r:no-request] an attached engine's drop must make no request: {:?}",
            t.requests.borrow()
        );
    }

    /// #12s: a code write the kernel denies (EACCES at the `/proc/<pid>/mem`
    /// open) refuses the original step by name with no resume and leaves
    /// the custody Live (case A); when the restore is denied too, the
    /// plant is torn, the executable is poisoned, and the refusal is the
    /// restore's (case B).
    #[test]
    fn memory_eperm_refuses_the_step_by_name() {
        let (t, pc, len) = scripted_step();
        t.fail("write_code", 1, libc::EACCES);
        let exe = engine(&t);
        let r = step(&exe, pc, len).err();
        assert!(
            matches!(&r, Some(RunError::Refuse(Refuse::RemoteSubstrate { operation, errno }))
                if *operation == "native step breakpoint write failed" && *errno == libc::EACCES),
            "ASSERT[#12s:named] a denied int3 write must refuse by name with its errno: {r:?}"
        );
        assert_eq!(
            t.count("cont"),
            0,
            "ASSERT[#12s:no-continue] the step must not resume"
        );
        assert_eq!(
            exe.guard.tracee.state(),
            SeamState::Live,
            "ASSERT[#12s:state-live] a memory denial must not change the custody state"
        );
        drop(exe);
        let (t2, pc2, len2) = scripted_step();
        t2.fail("write_code", 1, libc::EACCES);
        t2.fail("write_code", 2, libc::EACCES);
        let exe2 = engine(&t2);
        let r2 = step(&exe2, pc2, len2).err();
        assert!(
            exe2.poisoned.get()
                && matches!(&r2, Some(RunError::Refuse(Refuse::RemoteSubstrate { operation, .. }))
                    if *operation == "breakpoint restore failed"),
            "ASSERT[#12s:torn-poisons] a denied restore must poison and refuse by name: {r2:?}"
        );
    }

    /// #12t: a successful emulated sigaction whose `oldact` cannot be
    /// written refuses by name, never continues as if written.
    #[test]
    fn sigaction_finish_refuses_when_oldact_cannot_be_written() {
        let t = ScriptedTracee::new(NO_PID);
        t.fail("write_mem", 1, libc::EPERM);
        let exe = engine(&t);
        let step = SigactionStep {
            sig: libc::SIGUSR1,
            oldact_addr: 0x7000_0000,
            prev_visible: GuestAction {
                handler: 0x4000,
                ..GuestAction::default()
            },
            requested: None,
            step_rsi: None,
            saved_scratch: None,
        };
        let mut registry = SignalRegistry::default();
        assert_eq!(
            exe.finish_sigaction_step(&mut registry, &step, 0, 0),
            Err(Refuse::RemoteSubstrate {
                operation: "sigaction finish: write the guest's old action",
                errno: libc::EPERM,
            }),
            "ASSERT[#12t:named] an unwritable oldact must refuse by name"
        );
    }

    /// #12u: the sigaction pre-step's read of the new action refuses a
    /// tracer failure by name before anything resumes, and keeps the
    /// native-faithful result for EFAULT; `mem_err` classifies each errno.
    #[test]
    fn sigaction_prestep_refuses_a_tracer_read_failure_by_name() {
        let state = GuestState {
            rdi: libc::SIGUSR1 as u64,
            rsi: 0x7000_0000,
            ..GuestState::default()
        };
        let t = ScriptedTracee::new(NO_PID);
        t.fail("read_mem", 1, libc::EPERM);
        let exe = engine(&t);
        assert!(
            matches!(exe.prepare_sigaction_step(&state), Err(Refuse::RemoteSubstrate { operation, errno })
                if operation == "sigaction pre-step: read the guest's new action" && errno == libc::EPERM),
            "ASSERT[#12u:named] a tracer read failure must refuse by name"
        );
        assert!(
            t.count("cont") == 0 && t.count("cont_syscall") == 0,
            "ASSERT[#12u:no-resume] nothing may resume before the refusal"
        );
        let t2 = ScriptedTracee::new(NO_PID);
        t2.fail("read_mem", 1, libc::EFAULT);
        let exe2 = engine(&t2);
        assert!(
            matches!(
                exe2.prepare_sigaction_step(&state),
                Ok(SigactionStep {
                    requested: None,
                    ..
                })
            ),
            "ASSERT[#12u:efault-native] an unmapped act must keep the unmirrored native result"
        );
        let substrate = |errno| Refuse::RemoteSubstrate {
            operation: "process_vm_readv",
            errno,
        };
        for errno in [libc::ESRCH, libc::EPERM, libc::EACCES, libc::EIO] {
            assert_eq!(
                mem_err(substrate(errno), "op"),
                MemErr::Refuse(Refuse::RemoteSubstrate {
                    operation: "op",
                    errno
                }),
                "ASSERT[#12u:classify] errno {errno} must be refused by name"
            );
        }
        assert_eq!(
            mem_err(substrate(libc::EFAULT), "op"),
            MemErr::Fault,
            "ASSERT[#12u:classify] EFAULT is the native fault"
        );
    }

    /// #12v: the indirect resolve's read fault and the indirect call's
    /// push refuse a tracer failure by name, not as a guest SIGSEGV, and
    /// keep the guest fault for EFAULT.
    #[test]
    fn indirect_resolve_and_push_refuse_a_tracer_failure_by_name() {
        let substrate = |errno| Refuse::RemoteSubstrate {
            operation: "process_vm_readv",
            errno,
        };
        assert!(
            matches!(indirect_read_fault(Some(substrate(libc::EPERM)), 0x10), IndirectStop::Refuse(Refuse::RemoteSubstrate { operation, errno })
                if operation == "indirect resolve: read the branch operand" && errno == libc::EPERM),
            "ASSERT[#12v:resolve] a tracer read failure in the resolve must refuse by name"
        );
        assert!(
            matches!(
                indirect_read_fault(Some(substrate(libc::EFAULT)), 0x10),
                IndirectStop::Fault { addr: 0x10 }
            ) && matches!(indirect_read_fault(None, 0x10), IndirectStop::Refuse(_)),
            "ASSERT[#12v:efault-native] EFAULT must stay the guest fault; an unrecorded read must refuse"
        );
        let call = Resolved {
            kind: IndirectKind::Call,
            target: 0x5000,
            next_ip: 0x4002,
        };
        let state = GuestState {
            rsp: 0x8000,
            ..GuestState::default()
        };
        let t = ScriptedTracee::new(NO_PID);
        t.fail("write_mem", 1, libc::EPERM);
        let exe = engine(&t);
        assert!(
            matches!(exe.indirect_push(&state, &call), Err(IndirectStop::Refuse(Refuse::RemoteSubstrate { operation, errno }))
                if operation == "indirect push: write the return address" && errno == libc::EPERM),
            "ASSERT[#12v:push] a tracer write failure in the push must refuse by name"
        );
        let t2 = ScriptedTracee::new(NO_PID);
        t2.fail("write_mem", 1, libc::EFAULT);
        let exe2 = engine(&t2);
        assert!(
            matches!(
                exe2.indirect_push(&state, &call),
                Err(IndirectStop::Fault { addr: 0x7ff8 })
            ),
            "ASSERT[#12v:efault-native] an unwritable push slot must stay the guest fault"
        );
    }

    /// #12w: the RETURN exit's read of the return slot refuses a tracer
    /// failure by name, not as a guest fault, and keeps the guest fault
    /// for EFAULT.
    #[test]
    fn return_exit_refuses_a_tracer_read_failure_by_name() {
        let t = ScriptedTracee::new(NO_PID);
        t.fail("read_mem", 1, libc::EPERM);
        let exe = engine(&t);
        assert_eq!(
            exe.read_return_slot(0x8000),
            Err(Refuse::RemoteSubstrate {
                operation: "return exit: read the return address",
                errno: libc::EPERM,
            }),
            "ASSERT[#12w:named] a tracer read failure must refuse by name"
        );
        let t2 = ScriptedTracee::new(NO_PID);
        t2.fail("read_mem", 1, libc::EFAULT);
        let exe2 = engine(&t2);
        assert_eq!(
            exe2.read_return_slot(0x8000),
            Ok(None),
            "ASSERT[#12w:efault-native] an unmapped slot must stay the guest fault"
        );
    }

    #[test]
    fn choose_arena_addr_stays_within_rel32_reach_and_clear_of_vmas() {
        let maps = "\
00400000-00401000 r--p 00000000 00:20 1 /tmp/hello
00401000-00402000 r-xp 00001000 00:20 1 /tmp/hello
00402000-00403000 rw-p 00002000 00:20 1 /tmp/hello
7ffffffde000-7ffffffff000 rw-p 00000000 00:00 0 [stack]
";
        let at = choose_arena_addr(maps, 0x40_1000, 0x40_2000, ARENA_LEN as u64).unwrap();
        assert_eq!(at % (PAGE as u64), 0);
        assert!(at >= 0x40_3000 + PAGE as u64);
        assert!(at.abs_diff(0x40_1000) < 0x4000_0000);

        let pie_maps = "\
555555554000-555555555000 r--p 00000000 00:20 2 /tmp/hello_pie
555555555000-555555556000 r-xp 00001000 00:20 2 /tmp/hello_pie
555555556000-555555557000 rw-p 00002000 00:20 2 /tmp/hello_pie
";
        let at_pie = choose_arena_addr(
            pie_maps,
            0x5555_5555_5000,
            0x5555_5555_6000,
            ARENA_LEN as u64,
        )
        .unwrap();
        assert_eq!(at_pie % (PAGE as u64), 0);
        assert!(at_pie.abs_diff(0x5555_5555_5000) < 0x4000_0000);
    }

    #[test]
    fn choose_arena_addr_refuses_when_rel32_window_is_full() {
        let full = "00001000-7ffffff00000 r-xp 00000000 00:00 0 \n";
        assert_eq!(
            choose_arena_addr(full, 0x40_1000, 0x40_2000, ARENA_LEN as u64),
            Err(Refuse::MappingPolicy {
                operation: "elf arena chooser: no free gap within rel32 reach",
                errno: libc::EEXIST,
            })
        );
    }
}
