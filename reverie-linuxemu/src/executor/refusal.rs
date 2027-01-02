/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Typed refusals for unsupported operations (Reverie's `UnsupportedRefusal`); gVisor reports these as unimplemented syscalls.

use super::*;
use crate::extension::CompositionMode;
use crate::extension::SyscallFallback;

pub(super) const MAX_HOST_IO: usize = 16 * 1024 * 1024;
pub(super) const MAX_CAPTURED_OUTPUT: usize = 64 * 1024 * 1024;
pub(super) const PAGE_SIZE: u64 = 4096;
pub(super) const MAX_RW_COUNT: usize = (i32::MAX as usize) & !(PAGE_SIZE as usize - 1);
pub(super) use reverie_kvm_core::host_limits::HostResource;
pub(super) use reverie_kvm_core::host_limits::HostResourceExhaustion;
pub use reverie_kvm_core::layout::GUEST_USER_ADDRESS_LIMIT;
pub use reverie_kvm_core::layout::X86_64_GUEST_USER_LIMIT;
/// Diagnostic carried by this backend's typed refusal of an exec from a thread
/// that is not its group's leader.
pub(crate) const NONLEADER_EXEC_REFUSAL: &str = "KVM nonleader exec is unsupported";

/// The typed refusal, if any, that an exec result from thread `tid` of
/// process `pid` carries.
///
/// Linux's execve never fails with ENOSYS, so every ENOSYS this backend
/// returns to a non-leader exec is its own refusal. That covers the explicit
/// refusal after image preflight and an ENOSYS from a host syscall the
/// preflight makes, such as the host `faccessat2` permission check on a
/// kernel or sandbox that lacks it. Every other result, and every result for
/// a group leader, carries none.
pub(super) fn nonleader_exec_refusal(
    result: i64,
    tid: i32,
    pid: i32,
) -> Option<reverie::UnsupportedRefusal> {
    (result == negative_errno(libc::ENOSYS) && tid != pid).then(|| {
        reverie::UnsupportedRefusal::new(
            reverie::UnsupportedOperation::NonLeaderExec,
            reverie::Errno::ENOSYS,
            NONLEADER_EXEC_REFUSAL,
        )
    })
}

/// Diagnostic of this backend's typed refusal of an exec whose path lookup
/// the host refused (`exec_path_lookup_refusal`).
pub(crate) const EXEC_PATH_LOOKUP_REFUSAL: &str = "KVM exec: the host refused an openat2 call \
     that looks up a path the exec names, the program's or its interpreter's (ENOSYS, EPERM, \
     E2BIG or EINVAL); the exec is refused rather than looked up another way";

/// The typed refusal of an exec whose path lookup the host refused: this
/// executor looks an exec path up only with openat2, which can refuse to
/// follow a magic link, and resolves it no other way.
pub(super) fn exec_path_lookup_refusal() -> reverie::UnsupportedRefusal {
    reverie::UnsupportedRefusal::new(
        reverie::UnsupportedOperation::Exec,
        reverie::Errno::EOPNOTSUPP,
        EXEC_PATH_LOOKUP_REFUSAL,
    )
}

/// Diagnostic of this backend's typed refusal of an exec whose preparation a
/// host call or allocation failed with ENOMEM, where no more specific
/// diagnostic was recorded, and the one every refusal of host resources falls
/// back to once [`MAX_HOST_RESOURCES_DIAGNOSTICS`] distinct ones are kept.
pub(crate) const HOST_RESOURCES_REFUSAL: &str = "KVM exec: host memory ran out: a host call or \
     allocation preparing the new image failed with ENOMEM";

/// The most distinct host-resource diagnostics this process keeps (see
/// [`intern_host_resources_diagnostic`]).
pub(crate) const MAX_HOST_RESOURCES_DIAGNOSTICS: usize = 64;

/// `text` as the `&'static str` that a [`reverie::UnsupportedRefusal`]
/// carries. A host-resource diagnostic names values known only when it is
/// made (the request and the limit), so each distinct text is allocated once
/// and kept for the rest of the process. That stays small: an embedder that
/// ends the run on the first refusal makes one, and one that lets the guest
/// continue repeats the same few texts, since the request (the guest memory
/// size) and the limit do not change. Past
/// [`MAX_HOST_RESOURCES_DIAGNOSTICS`] distinct texts, [`HOST_RESOURCES_REFUSAL`].
pub(super) fn intern_host_resources_diagnostic(text: String) -> &'static str {
    static KEPT: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
    keep_host_resources_diagnostic(
        &mut KEPT.lock().unwrap_or_else(|poisoned| poisoned.into_inner()),
        text,
    )
}

/// [`intern_host_resources_diagnostic`], with `kept` the texts kept so far.
///
/// Invariant the returned references rely on: the store only ever
/// appends - it exposes no remove, clear, replace or Drop path, and
/// it lives in a `static` that is never torn down - so a leaked text
/// is never freed, moved, or mutated for the process lifetime. The
/// leak itself is intentional and bounded (at most
/// [`MAX_HOST_RESOURCES_DIAGNOSTICS`] distinct texts); the bound
/// test keeps its store reachable from a static at exit so
/// LeakSanitizer reports nothing, exactly as production's static
/// store stays reachable.
pub(super) fn keep_host_resources_diagnostic(
    kept: &mut Vec<&'static str>,
    text: String,
) -> &'static str {
    if let Some(existing) = kept.iter().find(|kept| **kept == text) {
        return existing;
    }
    if kept.len() >= MAX_HOST_RESOURCES_DIAGNOSTICS {
        return HOST_RESOURCES_REFUSAL;
    }
    // Intentional bounded leak (see the invariant above): diagnostics
    // are kept once each up to the bound for the process lifetime.
    let text: &'static str = Box::leak(text.into_boxed_str());
    kept.push(text);
    text
}

/// A typed `HostResources` refusal of an exec, answered ENOMEM, with
/// `diagnostic`.
fn exec_host_resources_refusal(diagnostic: String) -> reverie::UnsupportedRefusal {
    reverie::UnsupportedRefusal::new(
        reverie::UnsupportedOperation::HostResources,
        reverie::Errno::ENOMEM,
        intern_host_resources_diagnostic(diagnostic),
    )
}

/// The typed refusal of an exec whose preparation could not reserve the
/// `request` bytes of guest memory it validates the new image in before it
/// replaces the old one: the host refused them with `error`. Every such
/// failure is this backend's own (the layout is the caller's live one, so it
/// is valid), and no guest request decides it. The answer is ENOMEM, and the
/// diagnostic names the request, the error and the limit it ran out under:
/// this process's `RLIMIT_AS` when memory ran out (the reservation is host
/// address space), its `RLIMIT_NOFILE` when the memfd behind it found no
/// descriptor.
pub(super) fn exec_validation_memory_refusal(
    request: usize,
    error: &crate::Error,
) -> reverie::UnsupportedRefusal {
    let detail = match error {
        crate::Error::MemoryMapping(host) | crate::Error::HostIo(host) => host.to_string(),
        other => other.to_string(),
    };
    let (resource, limit) = match error.host_resource_exhaustion() {
        Some(exhaustion) if exhaustion.resource == HostResource::Memory => {
            ("host address space ran out", exhaustion.limit)
        }
        Some(exhaustion) => (exhaustion.resource.ran_out(), exhaustion.limit),
        None => (
            "a host resource ran out",
            format!(
                "this process's RLIMIT_AS ({})",
                reverie_kvm_core::host_limits::address_space_limit_text()
            ),
        ),
    };
    exec_host_resources_refusal(format!(
        "KVM exec: {resource}: reserving {request} bytes of host address space for the guest \
         memory that validates the new image failed ({detail}) under {limit}; this backend \
         reserves its guest memory size for every guest process and once more during each exec"
    ))
}

/// The typed refusal of an exec whose preparation could not allocate the
/// `request` bytes it needs for `what`: an image, or a copy of one, whose
/// size the file decides. The answer is ENOMEM, and the diagnostic names the
/// request and this process's `RLIMIT_AS`.
pub(super) fn exec_allocation_refusal(request: usize, what: &str) -> reverie::UnsupportedRefusal {
    exec_host_resources_refusal(format!(
        "KVM exec: {}: allocating {request} bytes for {what} failed under this process's \
         RLIMIT_AS ({})",
        HostResource::Memory.ran_out(),
        reverie_kvm_core::host_limits::address_space_limit_text(),
    ))
}

/// The typed refusal of an exec whose preparation failed in `step` with
/// `error` because a host resource of this process's own ran out
/// (`exhaustion`). The answer is ENOMEM, and the diagnostic names the
/// resource, the step, the error and the limit.
pub(super) fn exec_host_resource_refusal(
    step: &str,
    error: &dyn std::fmt::Display,
    exhaustion: &HostResourceExhaustion,
) -> reverie::UnsupportedRefusal {
    exec_host_resources_refusal(format!(
        "KVM exec: {}: {step} failed ({error}) under {}",
        exhaustion.resource.ran_out(),
        exhaustion.limit,
    ))
}

/// The answer to a host call that an exec preparation made in `step` and
/// that failed with `error`. When a host resource of this process's own ran
/// out (a descriptor, memory), the exec is this backend's to refuse:
/// `refusal` records the typed refusal and the answer is ENOMEM. Any other
/// error is the guest's, as Linux reports it.
pub(super) fn exec_step_io_error(
    error: std::io::Error,
    step: &str,
    refusal: &mut Option<reverie::UnsupportedRefusal>,
) -> i64 {
    match HostResourceExhaustion::of(&error) {
        Some(exhaustion) => {
            *refusal = Some(exec_host_resource_refusal(step, &error, &exhaustion));
            negative_errno(libc::ENOMEM)
        }
        None => io_error(error),
    }
}

/// The answer to an exec whose new image the loader refused in `step` with
/// `error`. A host resource this process ran out of while loading (memory
/// for the image's copy or its PT_INTERP image) says nothing about the
/// image, so `refusal` records the typed refusal and the answer is ENOMEM.
/// Every other loader failure is an image that is malformed or that this
/// loader cannot place: ENOEXEC.
pub(super) fn exec_image_load_error(
    step: &str,
    error: &crate::Error,
    refusal: &mut Option<reverie::UnsupportedRefusal>,
) -> i64 {
    if let crate::Error::GuestCallRefused(typed) = error {
        *refusal = Some(*typed);
        return negative_errno(libc::ENOSYS);
    }
    match error.host_resource_exhaustion() {
        Some(exhaustion) => {
            *refusal = Some(exec_host_resource_refusal(step, error, &exhaustion));
            negative_errno(libc::ENOMEM)
        }
        None => negative_errno(libc::ENOEXEC),
    }
}

/// [`exec_step_io_error`] for a host call whose failure is already the
/// negative errno `errno`.
pub(super) fn exec_step_errno(
    errno: i64,
    step: &str,
    refusal: &mut Option<reverie::UnsupportedRefusal>,
) -> i64 {
    match i32::try_from(-errno) {
        Ok(raw) if raw > 0 => {
            exec_step_io_error(std::io::Error::from_raw_os_error(raw), step, refusal)
        }
        _ => errno,
    }
}

/// The typed refusal, if any, that an exec preparation result carries for a
/// host that ran out of memory, where the step that failed recorded no more
/// specific refusal. Linux's execve answers ENOMEM only when the kernel
/// cannot allocate what the exec needs, and this executor models no limit of
/// the guest's own that an exec could exceed, so every ENOMEM its exec
/// preparation returns comes from a host call or allocation of this process:
/// reading the image or its interpreter, or loading it into the validation
/// memory. Every other result carries none.
///
/// This maps by value, so it holds only while no exec preparation step
/// returns an ENOMEM that is the guest's own. A step that comes to model one
/// (an exec exceeding a limit the guest set, say) must answer it without
/// passing through here, or this refusal would end a run Linux continues;
/// steps that fail for want of a host resource record their own refusal
/// where they observe it (`exec_step_io_error`, `exec_allocation_refusal`).
pub(super) fn exec_host_memory_refusal(result: i64) -> Option<reverie::UnsupportedRefusal> {
    (result == negative_errno(libc::ENOMEM)).then(|| {
        exec_host_resources_refusal(format!(
            "{HOST_RESOURCES_REFUSAL}, under this process's RLIMIT_AS ({})",
            reverie_kvm_core::host_limits::address_space_limit_text(),
        ))
    })
}

/// Diagnostic carried by this backend's typed refusal of `flock`.
pub(crate) const FLOCK_REFUSAL: &str =
    "KVM flock is unsupported: no host lock can follow the guest description's lifetime";

/// Whether `operation` is a valid `flock(2)` lock operation, which the kernel
/// would apply to the descriptor's open file description: exactly `LOCK_SH`,
/// `LOCK_EX` or `LOCK_UN`, optionally with `LOCK_NB`. Anything else is a
/// malformed operation (EINVAL) or the ignored legacy `LOCK_MAND` bit (0),
/// which the kernel answers before it looks at a descriptor.
pub(super) fn flock_takes_effect(operation: u32) -> bool {
    matches!(
        (operation & !(libc::LOCK_NB as u32)) as libc::c_int,
        libc::LOCK_SH | libc::LOCK_EX | libc::LOCK_UN
    )
}

/// The typed refusal, if any, that a `flock` result carries. Linux's flock
/// never fails with ENOSYS, so every ENOSYS answer to a valid lock operation is
/// this backend's own refusal; every other result carries none.
/// A core wait arm's ENOSYS, in a standalone run. Linux's own
/// pselect6, ppoll, epoll_pwait2 and sleeps never answer ENOSYS, so
/// every such answer is this backend declining a wait: a timeout it
/// doesn't implement, a mask it can't wait under, or a stop signal a
/// scalar return can't express. A tool-hosted run records nothing,
/// since the tool owns guest time and retries.
pub(super) fn waiting_refusal(
    request: &SyscallRequest,
    result: i64,
    mode: CompositionMode,
    skipped: Option<&'static str>,
) -> Option<reverie::UnsupportedRefusal> {
    if mode != CompositionMode::Standalone {
        return None;
    }
    if let Some(diagnostic) = skipped {
        return Some(reverie::UnsupportedRefusal::new(
            reverie::UnsupportedOperation::Waiting,
            reverie::Errno::ENOSYS,
            diagnostic,
        ));
    }
    (result == negative_errno(libc::ENOSYS)
        && matches!(
            request.number(),
            x if x == libc::SYS_pselect6 as u64
                || x == libc::SYS_ppoll as u64
                || x == libc::SYS_epoll_pwait2 as u64
                || x == libc::SYS_nanosleep as u64
                || x == libc::SYS_clock_nanosleep as u64
                || x == libc::SYS_rt_sigsuspend as u64
        ))
    .then(|| {
        reverie::UnsupportedRefusal::new(
            reverie::UnsupportedOperation::Waiting,
            reverie::Errno::ENOSYS,
            "this waiting form isn't implemented for a standalone run",
        )
    })
}

/// An unmodeled prctl option or personality change, standalone only.
pub(super) fn process_state_refusal(
    request: &SyscallRequest,
    result: i64,
    mode: CompositionMode,
) -> Option<reverie::UnsupportedRefusal> {
    (mode == CompositionMode::Standalone
        && result == negative_errno(libc::ENOSYS)
        && matches!(request.number(), x if x == libc::SYS_prctl as u64 || x == libc::SYS_personality as u64))
    .then(|| {
        reverie::UnsupportedRefusal::new(
            reverie::UnsupportedOperation::ProcessState,
            reverie::Errno::ENOSYS,
            "this process state isn't modeled for a standalone run",
        )
    })
}

pub(super) fn flock_refusal(
    request: &SyscallRequest,
    result: i64,
) -> Option<reverie::UnsupportedRefusal> {
    (request.number() == libc::SYS_flock as u64
        && flock_takes_effect(request.args()[1] as u32)
        && result == negative_errno(libc::ENOSYS))
    .then(|| {
        reverie::UnsupportedRefusal::new(
            reverie::UnsupportedOperation::Flock,
            reverie::Errno::ENOSYS,
            FLOCK_REFUSAL,
        )
    })
}

/// Diagnostic carried by this backend's typed refusal of a clone that would
/// make a new process sharing its parent's memory.
pub(crate) const SHARED_MEMORY_PROCESS_REFUSAL: &str =
    "KVM cannot create a process that shares its parent's memory: CLONE_VM without CLONE_VFORK";

/// Diagnostic carried by this backend's typed refusal of a clone that would
/// make a thread with a working directory or descriptor table of its own.
pub(crate) const UNSHARED_THREAD_REFUSAL: &str = "KVM cannot create a thread with a working \
     directory or descriptor table of its own: CLONE_THREAD without CLONE_FS or CLONE_FILES";

/// Diagnostic carried by this backend's typed refusal of a thread clone that
/// names no stack, whose child would run on its parent's stack.
pub(crate) const STACKLESS_THREAD_REFUSAL: &str =
    "KVM cannot create a thread on its parent's stack: CLONE_THREAD with no child stack";

/// Diagnostic carried by this backend's typed refusal of any other clone it
/// declines.
pub(crate) const CLONE_FLAGS_REFUSAL: &str = "KVM does not implement this clone: it creates only \
     a forked process, a vfork child sharing memory until it execs or exits, or a thread sharing \
     what a pthread shares";

/// Why this backend refuses a clone: the errno it answers with, and, unless
/// the answer is a rule of Linux's own that the backend checks, the
/// diagnostic of the typed refusal it carries (`UnsupportedOperation::Clone`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct CloneFlagsRefused {
    errno: libc::c_int,
    diagnostic: Option<&'static str>,
}

impl CloneFlagsRefused {
    /// Refused with `errno` by a rule of Linux's own, with no typed refusal.
    pub(super) const fn linux(errno: libc::c_int) -> Self {
        Self {
            errno,
            diagnostic: None,
        }
    }

    /// Refused with `errno` for want of support, which `diagnostic` names.
    pub(super) const fn unsupported(errno: libc::c_int, diagnostic: &'static str) -> Self {
        Self {
            errno,
            diagnostic: Some(diagnostic),
        }
    }

    /// The clone's answer.
    pub(super) const fn result(self) -> i64 {
        negative_errno(self.errno)
    }

    /// The typed refusal the answer carries, if any.
    pub(super) fn refusal(self) -> Option<reverie::UnsupportedRefusal> {
        self.diagnostic.map(|diagnostic| {
            reverie::UnsupportedRefusal::new(
                reverie::UnsupportedOperation::Clone,
                reverie::Errno::new(self.errno),
                diagnostic,
            )
        })
    }
}

/// Diagnostic carried by this backend's typed refusal of `userfaultfd`.
pub(crate) const USERFAULTFD_REFUSAL: &str = "KVM does not implement userfaultfd";

/// Whether the dispatch's default arm found nobody to answer this
/// call, which it answered with ENOSYS before any effect of the call
/// itself. The refusals of calls with no core arm all require this,
/// so an extension that answers one of them, whatever it answers,
/// never has a refusal invented for it.
fn unanswered(fallback: Option<SyscallFallback>, result: i64) -> bool {
    fallback == Some(SyscallFallback::Unanswered) && result == negative_errno(libc::ENOSYS)
}

/// The typed refusal, if any, that a `userfaultfd` result carries. This
/// executor does not forward it and has no arm for it, so an
/// unanswered ENOSYS is its own refusal; every other result carries
/// none.
pub(super) fn userfaultfd_refusal(
    request: &SyscallRequest,
    result: i64,
    fallback: Option<SyscallFallback>,
) -> Option<reverie::UnsupportedRefusal> {
    (request.number() == libc::SYS_userfaultfd as u64 && unanswered(fallback, result)).then(|| {
        reverie::UnsupportedRefusal::new(
            reverie::UnsupportedOperation::Userfaultfd,
            reverie::Errno::ENOSYS,
            USERFAULTFD_REFUSAL,
        )
    })
}

/// The typed refusal for a signal syscall the backend refused (`reason`, set
/// by `refuse_signal`) when it answered ENOSYS. Linux's signal syscalls
/// never return ENOSYS, so the answer cannot be mistaken for a kernel one.
pub(super) fn signal_refusal_record(
    reason: Option<&'static str>,
    result: i64,
) -> Option<reverie::UnsupportedRefusal> {
    reason
        .filter(|_| result == negative_errno(libc::ENOSYS))
        .map(|reason| {
            reverie::UnsupportedRefusal::new(
                reverie::UnsupportedOperation::Signal,
                reverie::Errno::ENOSYS,
                reason,
            )
        })
}

/// Why this backend refused `prctl(PR_SET_PDEATHSIG)` with a nonzero signal.
/// Each is the diagnostic of the typed refusal
/// `UnsupportedOperation::ParentDeathSignal`; the refused call armed nothing.
///
/// Outside its own parent-death protocol (which a tool adopts with
/// `ProcessSignalControl::enable_parent_death_control`) the executor holds no
/// parent-death signal: a tool that sends them through
/// `ProcessSignalControl::publish_parent_death_signal` keeps the signal itself
/// and arms the executor with 0. A nonzero signal reaches the executor only
/// when the tool cannot send it, so the refusal names why this backend could
/// not send it either.
pub(crate) struct ParentDeathSignalRefusal;

impl ParentDeathSignalRefusal {
    pub(crate) const STOP: &'static str = "KVM parent-death signal refused: KVM cannot send a \
         stop signal (SIGSTOP, SIGTSTP, SIGTTIN or SIGTTOU), because it has no stopped state";
    pub(crate) const REALTIME: &'static str = "KVM parent-death signal refused: KVM cannot \
         send a real-time signal, because its signal queues hold standard signals only";
    pub(crate) const SIGCHLD: &'static str = "KVM parent-death signal refused: KVM cannot \
         send SIGCHLD, which its signal queues carry only for a child's exit";
    pub(crate) const UNSENT: &'static str = "KVM parent-death signal refused: KVM sends a \
         parent-death signal only for a tool that publishes it or that adopted KVM's \
         parent-death protocol, and this run's tool did neither";
}

/// The typed refusal of `prctl(PR_SET_PDEATHSIG, signal)` with `signal` from 1
/// to 64, which this executor answers with ENOSYS when no parent-death
/// protocol is adopted (Linux refuses a larger value with EINVAL first, and
/// accepts every one of these). Linux's prctl never answers a valid signal
/// with ENOSYS, so the answer cannot be mistaken for a kernel one.
pub(super) fn parent_death_signal_refusal(signal: u64) -> reverie::UnsupportedRefusal {
    let reason = match signal {
        stop if [libc::SIGSTOP, libc::SIGTSTP, libc::SIGTTIN, libc::SIGTTOU]
            .iter()
            .any(|candidate| *candidate as u64 == stop) =>
        {
            ParentDeathSignalRefusal::STOP
        }
        32..=64 => ParentDeathSignalRefusal::REALTIME,
        sigchld if sigchld == libc::SIGCHLD as u64 => ParentDeathSignalRefusal::SIGCHLD,
        _ => ParentDeathSignalRefusal::UNSENT,
    };
    reverie::UnsupportedRefusal::new(
        reverie::UnsupportedOperation::ParentDeathSignal,
        reverie::Errno::ENOSYS,
        reason,
    )
}

/// The calls whose answer Detcore decides on every backend, which this
/// executor therefore leaves unimplemented: the CPU, affinity, scheduling
/// policy and parameter, priority and I/O-priority calls; `membarrier`;
/// `prlimit64`; the user and group id queries and setters; and
/// `getpgrp`. Detcore answers each of them itself; no Detcore
/// path injects one on this backend, except getpgrp after a clone3 argument
/// rewrite races Detcore under --no-sequentialize-threads
/// (https://github.com/rrnewton/hermit/issues/4531), which Detcore then
/// ends as an internal failure. A tool-hosted run that injects one gets
/// ENOSYS with the typed refusal `ToolDecided` (see
/// `tool_decided_refusal`); so does a guest of a run without a Tool,
/// because the default empty table is tool-hosted and the mode is what
/// decides. No extension in such a run may register
/// one. A standalone run has no tool, so its extensions may answer
/// these calls, and one nobody answered records the unimplemented
/// refusal instead. `sched_get_priority_min` and
/// `sched_get_priority_max` are not here, because Detcore passes them
/// through to the host. Nor is `getrandom`: a backend only intercepts, and an
/// injected call runs on the host on every backend, so this executor forwards
/// it (see `getrandom`) and a program run without a Tool sees the host's
/// answer, as under ptrace.
pub(crate) const TOOL_DECIDED_SYSCALLS: [libc::c_long; 30] = [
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
];

/// The calls this executor refuses in every composition, whoever
/// runs the guest: `seccomp`, whose filters it does not install. No
/// tool decides it on this backend and no extension may register
/// it, so it isn't part of the set a standalone composition opens.
///
/// Each number carries its own operation and diagnostic, so a
/// second member cannot inherit the first one's guest-facing name.
pub(crate) const ALWAYS_REFUSED_SYSCALLS: [(libc::c_long, reverie::UnsupportedOperation, &str); 1] =
    [(
        libc::SYS_seccomp,
        reverie::UnsupportedOperation::Seccomp,
        SECCOMP_REFUSAL,
    )];

/// Whether `number` is one of the calls in `ALWAYS_REFUSED_SYSCALLS`.
pub(crate) fn is_always_refused_syscall(number: u64) -> bool {
    ALWAYS_REFUSED_SYSCALLS
        .iter()
        .any(|&(always_refused, _, _)| number == always_refused as u64)
}

/// Whether `number` is one of the calls in `TOOL_DECIDED_SYSCALLS`.
pub(crate) fn is_tool_decided_syscall(number: u64) -> bool {
    TOOL_DECIDED_SYSCALLS
        .iter()
        .any(|&tool_decided| number == tool_decided as u64)
}

/// Diagnostic carried by this backend's typed refusal of a call in
/// `TOOL_DECIDED_SYSCALLS`.
pub(crate) const TOOL_DECIDED_REFUSAL: &str = "KVM leaves this call to the Tool: Detcore \
     decides it on every backend, so this executor keeps no copy of the answer";

/// The typed refusal, if any, that the result of a call in
/// `TOOL_DECIDED_SYSCALLS` carries in a tool-hosted run. This executor
/// forwards none of these calls and answers each unanswered one with
/// ENOSYS before any effect of the call itself (the bookkeeping every
/// checked syscall does, such as installing the shared descriptor
/// table, still runs). A standalone run records no refusal here,
/// because no tool was there to decide the call; an extension answers
/// it, or the unimplemented refusal at the end of the chain names it.
pub(super) fn tool_decided_refusal(
    request: &SyscallRequest,
    result: i64,
    fallback: Option<SyscallFallback>,
    mode: CompositionMode,
) -> Option<reverie::UnsupportedRefusal> {
    (mode == CompositionMode::ToolHosted
        && is_tool_decided_syscall(request.number())
        && unanswered(fallback, result))
    .then(|| {
        reverie::UnsupportedRefusal::new(
            reverie::UnsupportedOperation::ToolDecided,
            reverie::Errno::ENOSYS,
            TOOL_DECIDED_REFUSAL,
        )
    })
}

/// Diagnostic carried by this backend's typed refusal of `seccomp`.
pub(crate) const SECCOMP_REFUSAL: &str = "KVM does not install guest seccomp filters: \
     seccomp is refused in every composition";

/// The typed refusal, if any, that a result for a call in
/// `ALWAYS_REFUSED_SYSCALLS` carries, under that call's own name.
/// The core has no arm for such a call and no composition may
/// register one, so every call reaches the default arm unanswered,
/// in both modes.
pub(super) fn always_refused_refusal(
    request: &SyscallRequest,
    result: i64,
    fallback: Option<SyscallFallback>,
) -> Option<reverie::UnsupportedRefusal> {
    if !unanswered(fallback, result) {
        return None;
    }
    ALWAYS_REFUSED_SYSCALLS
        .iter()
        .find(|&&(number, _, _)| request.number() == number as u64)
        .map(|&(_, operation, diagnostic)| {
            reverie::UnsupportedRefusal::new(operation, reverie::Errno::ENOSYS, diagnostic)
        })
}

/// The refusal an extension handler recorded for itself, if the
/// default arm ran one and it refused. This stands first in the
/// chain, since it's the one refusal nobody has to infer from a
/// number and a result.
pub(super) fn extension_refusal_record(
    fallback: Option<SyscallFallback>,
) -> Option<reverie::UnsupportedRefusal> {
    match fallback {
        Some(SyscallFallback::Refused(refusal)) => Some(refusal),
        Some(SyscallFallback::Unanswered) | None => None,
    }
}

/// Diagnostic carried by this backend's typed refusal of a Linux
/// syscall a standalone composition left unanswered.
pub(crate) const UNIMPLEMENTED_SYSCALL_REFUSAL: &str = "KVM does not implement this Linux \
     syscall, and no extension in this standalone composition answered it";

/// The retired x86_64 numbers, measured against a 7.1 kernel that
/// answers each with ENOSYS: `uselib`, `_sysctl`, `create_module`,
/// `get_kernel_syms`, `query_module`, `nfsservctl` through
/// `security`, `set_thread_area`, `get_thread_area`,
/// `lookup_dcookie`, `epoll_ctl_old`, `epoll_wait_old` and `vserver`.
const RETIRED_SYSCALLS: [u64; 17] = [
    134, 156, 174, 177, 178, 180, 181, 182, 183, 184, 185, 205, 211, 212, 214, 215, 236,
];
/// The typed refusal, if any, that a call nobody answered carries in
/// a standalone run: a call Linux defines, with no core arm and no
/// registered extension handler. It stands last in the chain, so
/// every more specific name wins, `ProcessGroups` for `setsid` and
/// `setpgid` included. A tool-hosted run records nothing here, which
/// keeps the empty table's behaviour as it was apart from `seccomp`
/// gaining its name.
///
/// Two existing authorities decide the domain, and neither is a list
/// kept beside them. The dispatch's default arm says the core has no
/// arm for the number (`unanswered`), and `Sysno::new` says Linux
/// defines it, so a number Linux doesn't define keeps Linux's own
/// plain ENOSYS and a core arm's ENOSYS is never unanswered. The
/// syscall table also names calls Linux retired, which its own kernel
/// answers with ENOSYS, and those aren't this refusal either: a guest
/// that probes one got the right answer, so recording a refusal would
/// fail evidence for correct behaviour.
pub(super) fn unimplemented_syscall_refusal(
    request: &SyscallRequest,
    result: i64,
    fallback: Option<SyscallFallback>,
    mode: CompositionMode,
) -> Option<reverie::UnsupportedRefusal> {
    let known = usize::try_from(request.number())
        .ok()
        .and_then(reverie::syscalls::Sysno::new)
        .is_some();
    (mode == CompositionMode::Standalone
        && known
        && !RETIRED_SYSCALLS.contains(&request.number())
        && unanswered(fallback, result))
    .then(|| {
        reverie::UnsupportedRefusal::new(
            reverie::UnsupportedOperation::UnimplementedSyscall,
            reverie::Errno::ENOSYS,
            UNIMPLEMENTED_SYSCALL_REFUSAL,
        )
    })
}

/// Diagnostic carried by this backend's typed refusal of `setsid` and
/// `setpgid`.
pub(crate) const PROCESS_GROUP_REFUSAL: &str = "KVM keeps no process groups or sessions a guest can change: setsid and setpgid are unsupported";

/// The typed refusal, if any, that a `setsid` or `setpgid` result carries.
/// The core has no arm for either, so an unanswered ENOSYS is this
/// backend's own refusal; every other result carries none.
pub(super) fn process_group_refusal(
    request: &SyscallRequest,
    result: i64,
    fallback: Option<SyscallFallback>,
) -> Option<reverie::UnsupportedRefusal> {
    (matches!(
        request.number(),
        n if n == libc::SYS_setsid as u64 || n == libc::SYS_setpgid as u64
    ) && unanswered(fallback, result))
    .then(|| {
        reverie::UnsupportedRefusal::new(
            reverie::UnsupportedOperation::ProcessGroups,
            reverie::Errno::ENOSYS,
            PROCESS_GROUP_REFUSAL,
        )
    })
}

/// The diagnostic for this backend's refusal of madvise `advice`, naming it.
pub(super) fn madvise_refusal_diagnostic(advice: libc::c_int) -> &'static str {
    match advice {
        libc::MADV_DONTNEED => {
            "KVM does not implement madvise MADV_DONTNEED on a private file mapping: \
             it cannot read the file again"
        }
        libc::MADV_DONTFORK => "KVM does not implement madvise MADV_DONTFORK",
        libc::MADV_DOFORK => "KVM does not implement madvise MADV_DOFORK",
        libc::MADV_DONTDUMP => "KVM does not implement madvise MADV_DONTDUMP",
        libc::MADV_DODUMP => "KVM does not implement madvise MADV_DODUMP",
        libc::MADV_WIPEONFORK => "KVM does not implement madvise MADV_WIPEONFORK",
        libc::MADV_KEEPONFORK => "KVM does not implement madvise MADV_KEEPONFORK",
        libc::MADV_DONTNEED_LOCKED => "KVM does not implement madvise MADV_DONTNEED_LOCKED",
        libc::MADV_REMOVE => "KVM does not implement madvise MADV_REMOVE",
        libc::MADV_POPULATE_READ => "KVM does not implement madvise MADV_POPULATE_READ",
        libc::MADV_POPULATE_WRITE => "KVM does not implement madvise MADV_POPULATE_WRITE",
        25 => "KVM does not implement madvise MADV_COLLAPSE",
        libc::MADV_HWPOISON => "KVM does not implement madvise MADV_HWPOISON",
        libc::MADV_SOFT_OFFLINE => "KVM does not implement madvise MADV_SOFT_OFFLINE",
        102 => {
            "KVM does not implement madvise MADV_GUARD_INSTALL on a private file mapping \
             or in a vfork child: it cannot read the file again, and a vfork child runs \
             on a copy of its parent's address space"
        }
        103 => {
            "KVM does not implement madvise MADV_GUARD_REMOVE in a vfork child: \
             it runs on a copy of its parent's address space"
        }
        _ => "KVM does not implement this madvise advice",
    }
}

/// Diagnostic for this backend's refusal to send a pidfd for a guest process
/// in an `SCM_RIGHTS` message: the receiver would get the stand-in alone, a
/// pidfd for the supervisor (`GuestPidfd`), without the process it names or
/// its readiness.
pub(crate) const PIDFD_RIGHTS_REFUSAL: &str =
    "KVM does not send a pidfd for a guest process in an SCM_RIGHTS message";

/// Diagnostic for this backend's refusal to duplicate a virtual signalfd
/// from another process in `pidfd_getfd`: the signalfd's description is
/// the private eventfd that backs it plus its mask in the owner's own
/// process state, and the duplicate would be a writable plain eventfd in
/// the caller. Fork refuses to cross a process with one for the same
/// reason.
pub(crate) const GETFD_SIGNALFD_REFUSAL: &str = "KVM does not duplicate a virtual signalfd \
     from another process in pidfd_getfd";

/// Diagnostic for this backend's refusal to duplicate a descriptor with
/// a native poll binding (an epoll) from another process in
/// `pidfd_getfd`: the binding's registrations live in the owner's epoll
/// domain, which the caller's table cannot join here.
pub(crate) const GETFD_EPOLL_REFUSAL: &str = "KVM does not duplicate an epoll from another \
     process in pidfd_getfd";

/// Diagnostic for this backend's refusal of `pidfd_getfd` on a pidfd
/// whose descriptor has no guest-process record (a stand-in opened for
/// the caller's own process outside any process family): the descriptor
/// is a pidfd, so `EBADF` would misname it, and no record names a target
/// table to duplicate from.
pub(crate) const GETFD_WITHOUT_RECORD_REFUSAL: &str = "KVM does not duplicate through a \
     pidfd with no guest-process record in pidfd_getfd";

/// Diagnostic for this backend's refusal to send an epoll set in an
/// `SCM_RIGHTS` message that may leave the run (`sends_into_the_run`): a
/// receiver outside the run would hold the epoll where this backend cannot
/// see, so the backend could neither keep the epoll, and the pidfd
/// registrations it keeps in it, while that receiver holds it, nor let it end
/// when Linux would.
pub(crate) const EPOLL_EXPORT_REFUSAL: &str = "KVM does not send an epoll set in an SCM_RIGHTS \
     message on a socket that may carry it out of the run";

/// Diagnostic for this backend's refusal to send a Unix socket in an
/// `SCM_RIGHTS` message that may leave the run while an epoll right sent in
/// the run is in flight (`admit_socket_export`): the socket takes its queue
/// with it, and an epoll queued there, or in the queue of a socket queued
/// there, would reach a receiver outside the run, where the backend could
/// neither keep the epoll while that receiver holds it nor let it end when
/// Linux would.
pub(crate) const SOCKET_EXPORT_REFUSAL: &str = "KVM does not send a Unix socket in an \
     SCM_RIGHTS message on a socket that may carry it out of the run while an epoll set sent in \
     the run is in flight";

/// Diagnostic for this backend's refusal to connect a datagram socket that
/// is an end of a socket pair the run made while a send from it relies on
/// the pair's route (`forget_pair_before_connect`): the connect could give
/// the socket a peer outside the run between that send's check and its
/// host send, and an epoll set or a Unix socket the send carries would
/// leave the run unseen.
pub(crate) const CONNECT_REFUSAL: &str = "KVM does not connect an end of a socket pair while a \
     send from it that carries an epoll set or a Unix socket into the run is in progress";

/// Diagnostic for this backend's refusal to add a pidfd for a guest process
/// to an epoll set where open file descriptions cannot be compared: a
/// descriptor of the epoll passed in an `SCM_RIGHTS` message could not join
/// its registrations (`descriptions_comparable`).
pub(crate) const PIDFD_EPOLL_REFUSAL: &str = "KVM does not add a pidfd for a guest process to an \
     epoll set on a host where neither kcmp nor F_DUPFD_QUERY compares open file descriptions";

/// Diagnostic for this backend's refusal to add a pidfd for a guest process
/// to an epoll set that came from outside the run
/// (`EpollIdentity::from_outside`): a process outside the run can hold the
/// epoll past its last descriptor in the run, where the backend cannot see,
/// so the registration could neither last while that process holds the
/// epoll nor end when it lets go.
pub(crate) const PIDFD_IMPORTED_EPOLL_REFUSAL: &str = "KVM does not add a pidfd for a guest \
     process to an epoll set that came from outside the run";

/// The typed refusal, if any, that an `epoll_ctl` result carries for a pidfd
/// for a guest process. Linux's epoll_ctl never fails with ENOSYS, so an
/// ENOSYS answer to an EPOLL_CTL_ADD of such a pidfd is this backend's own
/// refusal (`epoll_ctl`): of an epoll that came from outside the run where
/// open file descriptions can be compared, and of every epoll where they
/// cannot. Every other result carries none.
pub(super) fn pidfd_epoll_refusal<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    request: &SyscallRequest,
    result: i64,
) -> Option<reverie::UnsupportedRefusal> {
    let args = request.args();
    (result == negative_errno(libc::ENOSYS)
        && request.number() == libc::SYS_epoll_ctl as u64
        && args[1] as libc::c_int == libc::EPOLL_CTL_ADD
        && guest_pidfd(state, args[2] as libc::c_int).is_some())
    .then(|| {
        let imported = super::mapping_list::descriptions_comparable()
            && matches!(
                native_poll_description(state, args[0] as libc::c_int),
                Some(NativePollDescription::Epoll(epoll)) if epoll.came_from_outside()
            );
        reverie::UnsupportedRefusal::new(
            reverie::UnsupportedOperation::Pidfd,
            reverie::Errno::ENOSYS,
            if imported {
                PIDFD_IMPORTED_EPOLL_REFUSAL
            } else {
                PIDFD_EPOLL_REFUSAL
            },
        )
    })
}

/// Diagnostic for this backend's refusal of a receive from a Unix socket
/// with fewer than `SCM_MAX_FD` descriptors free under the descriptor limit
/// it receives with: the host would drop, unseen, the rights it could not
/// install (`host_receive_room`).
pub(crate) const RECEIVE_DESCRIPTORS_REFUSAL: &str = "KVM does not receive from a Unix socket \
     with fewer than 253 descriptors free under its RLIMIT_NOFILE: the host would drop, unseen, \
     the rights it could not install";

/// The typed refusal, if any, of the receive this call made: one that
/// refused for want of host descriptors answered ENOMEM and said so
/// (`refuse_receive_for_descriptors`); every other result carries none.
pub(super) fn receive_descriptors_refusal(result: i64) -> Option<reverie::UnsupportedRefusal> {
    (take_receive_refused_for_descriptors() && result == negative_errno(libc::ENOMEM)).then(|| {
        reverie::UnsupportedRefusal::new(
            reverie::UnsupportedOperation::HostResources,
            reverie::Errno::ENOMEM,
            RECEIVE_DESCRIPTORS_REFUSAL,
        )
    })
}

/// Diagnostic for this backend's refusal of a consuming receive from a Unix
/// datagram or seqpacket socket into a buffer that is not all writable while
/// a right it tracks is in flight (`refuse_unwritable_record_buffer`).
pub(crate) const UNWRITABLE_RECORD_BUFFER_REFUSAL: &str = "KVM does not take a record from a \
     Unix datagram or seqpacket socket into a buffer that is not all writable while an epoll \
     set or a process proc description sent in the run is in flight: a faulting copy would \
     discard the record's rights unseen. This conservative restriction also refuses receives \
     that Linux completes, of a record that fits the writable part, of an empty record, or \
     from an empty queue";

/// The typed refusal, if any, of the receive this call made: one refused
/// for a buffer that is not all writable, while a right this backend tracks
/// was in flight, answered ENOSYS and said so
/// (`refuse_unwritable_record_buffer`); every other result carries none.
pub(super) fn unwritable_record_buffer_refusal(result: i64) -> Option<reverie::UnsupportedRefusal> {
    (take_receive_refused_for_unwritable_buffer() && result == negative_errno(libc::ENOSYS)).then(
        || {
            reverie::UnsupportedRefusal::new(
                reverie::UnsupportedOperation::UnwritableRecordBuffer,
                reverie::Errno::ENOSYS,
                UNWRITABLE_RECORD_BUFFER_REFUSAL,
            )
        },
    )
}

/// The typed refusal, if any, that a call refused for a pidfd for a guest
/// process carries: `reason` is the one the call recorded, and the call
/// answered ENOSYS, which Linux's sendmsg and connect never answer.
pub(super) fn pidfd_refusal_record(
    reason: Option<&'static str>,
    result: i64,
) -> Option<reverie::UnsupportedRefusal> {
    reason
        .filter(|_| result == negative_errno(libc::ENOSYS))
        .map(|reason| {
            reverie::UnsupportedRefusal::new(
                reverie::UnsupportedOperation::Pidfd,
                reverie::Errno::ENOSYS,
                reason,
            )
        })
}

/// Diagnostic of this backend's refusal of an access check for a guest that
/// holds a capability this process does not: no thread of this process can
/// take the guest's capability sets to check with, so the host is asked
/// nothing, its path walk included
/// (`crate::credentials::GuestCapabilitiesError::Unheld`).
pub(crate) const UNHELD_CAPABILITY_REFUSAL: &str = "KVM does not check access for a guest that \
     holds a capability this process does not hold";

/// Diagnostic of this backend's refusal of an access check whose plan it could
/// not make: the host refused the calling thread's capget of its own sets
/// (`crate::credentials::GuestCapabilitiesError::Capget`).
pub(crate) const CAPGET_CAPABILITY_REFUSAL: &str = "KVM could not check access with the guest's \
     capability sets: the host refused this thread's capget of its own sets";

/// Diagnostic of this backend's refusal of an access check whose helper thread,
/// which takes the guest's capability sets, could not start
/// (`crate::credentials::GuestCapabilitiesError::HelperThread`): a thread or
/// memory limit of this process.
pub(crate) const HELPER_CAPABILITY_REFUSAL: &str = "KVM could not check access with the guest's \
     capability sets: the helper thread that takes them could not start (a thread or memory \
     limit of this process)";

/// Diagnostic of this backend's refusal of an access check whose helper thread
/// the host refused the capset to the guest's capability sets
/// (`crate::credentials::GuestCapabilitiesError::Capset`): a security policy.
pub(crate) const CAPSET_CAPABILITY_REFUSAL: &str = "KVM could not check access with the guest's \
     capability sets: the host refused the helper thread's capset to them (a security policy)";

/// Records why an access check was refused for the guest's capability sets,
/// as `state.capability_refusal` (the syscall boundary turns it into the typed
/// refusal `UnsupportedOperation::CapabilitySets`), and returns the call's
/// answer, ENOSYS: one diagnostic for each `GuestCapabilitiesError`.
pub(super) fn refuse_capability_check<S: reverie::provider::AddressSpaceOwner>(
    state: &mut LoadedStaticElf<S>,
    error: crate::credentials::GuestCapabilitiesError,
) -> i64 {
    use crate::credentials::GuestCapabilitiesError;
    state.capability_refusal = Some(match error {
        GuestCapabilitiesError::Unheld => UNHELD_CAPABILITY_REFUSAL,
        GuestCapabilitiesError::Capget => CAPGET_CAPABILITY_REFUSAL,
        GuestCapabilitiesError::HelperThread => HELPER_CAPABILITY_REFUSAL,
        GuestCapabilitiesError::Capset => CAPSET_CAPABILITY_REFUSAL,
    });
    negative_errno(libc::ENOSYS)
}

/// The typed refusal, if any, that an access check refused for the guest's
/// capability sets carries: `reason` is the one the check recorded, and the
/// call answered ENOSYS, which Linux's access, faccessat and faccessat2 never
/// answer where they exist.
pub(super) fn capability_refusal_record(
    reason: Option<&'static str>,
    result: i64,
) -> Option<reverie::UnsupportedRefusal> {
    reason
        .filter(|_| result == negative_errno(libc::ENOSYS))
        .map(|reason| {
            reverie::UnsupportedRefusal::new(
                reverie::UnsupportedOperation::CapabilitySets,
                reverie::Errno::ENOSYS,
                reason,
            )
        })
}

/// Diagnostic for this backend's refusal of a signalfd read that would wait,
/// with no covered signal pending for the caller or its process.
pub(crate) const SIGNALFD_WAITING_READ_REFUSAL: &str =
    "KVM does not wait in a blocking signalfd read: no covered signal is pending";
/// Diagnostic for this backend's refusal to add a signalfd to an epoll set.
pub(crate) const SIGNALFD_EPOLL_REFUSAL: &str = "KVM does not add a signalfd to an epoll set";
/// Diagnostic for this backend's refusal to create a process while a signalfd
/// is open: the child's copy would have to read the child's own signals.
pub(crate) const SIGNALFD_FORK_REFUSAL: &str =
    "KVM does not create a process while a signalfd is open";

/// The typed refusal, if any, that a result carries for a signalfd operation
/// this backend does not model. Linux's read, readv, preadv, preadv2 and
/// epoll_ctl never fail with ENOSYS, so an ENOSYS answer naming a signalfd
/// descriptor is this backend's own refusal; every other result carries none.
/// Process creation records its refusal where it decides it (`prepare_fork`).
pub(super) fn signalfd_refusal<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    request: &SyscallRequest,
    result: i64,
) -> Option<reverie::UnsupportedRefusal> {
    if result != negative_errno(libc::ENOSYS) {
        return None;
    }
    let number = request.number();
    let args = request.args();
    let reads = [
        libc::SYS_read,
        libc::SYS_readv,
        libc::SYS_preadv,
        libc::SYS_preadv2,
    ];
    let diagnostic = if reads.iter().any(|read| number == *read as u64)
        && signalfd_mask(state, args[0] as libc::c_int).is_some()
    {
        SIGNALFD_WAITING_READ_REFUSAL
    } else if number == libc::SYS_epoll_ctl as u64
        && matches!(
            args[1] as libc::c_int,
            libc::EPOLL_CTL_ADD | libc::EPOLL_CTL_MOD
        )
        && signalfd_mask(state, args[2] as libc::c_int).is_some()
    {
        SIGNALFD_EPOLL_REFUSAL
    } else {
        return None;
    };
    Some(reverie::UnsupportedRefusal::new(
        reverie::UnsupportedOperation::Signalfd,
        reverie::Errno::ENOSYS,
        diagnostic,
    ))
}

/// The typed refusal, if any, that a `madvise` result carries. Linux's
/// madvise fails with ENOSYS only where the whole syscall is configured out
/// (`CONFIG_ADVISE_SYSCALLS`), which this executor does not model, so every
/// ENOSYS answer is this backend's own refusal of the advice (see `madvise`);
/// every other result carries none.
pub(super) fn madvise_refusal(
    request: &SyscallRequest,
    result: i64,
) -> Option<reverie::UnsupportedRefusal> {
    (request.number() == libc::SYS_madvise as u64 && result == negative_errno(libc::ENOSYS)).then(
        || {
            reverie::UnsupportedRefusal::new(
                reverie::UnsupportedOperation::MemoryAdvice,
                reverie::Errno::ENOSYS,
                madvise_refusal_diagnostic(request.args()[2] as libc::c_int),
            )
        },
    )
}

/// Diagnostic carried by this backend's typed terminal refusals, at an open
/// (`file.rs`) or an ioctl (`ioctl.rs`).
pub(crate) const TERMINAL_REFUSAL: &str = "KVM drives only pseudoterminals the \
     guest opened itself, gives it no controlling terminal and does not wait on \
     one in the caller's turn: opening any other terminal, opening a slave \
     without O_NOCTTY, driving an inherited terminal, TIOCSCTTY, TIOCNOTTY, \
     TIOCSPGRP, the drain-waiting TCSETSW/TCSETSF/TCSBRK forms and \
     unimplemented terminal ioctls are refused";

/// The typed refusal, if any, that an `ioctl` result carries. The executor
/// answers ENOSYS only for those forms, and only once the descriptor is
/// known to be a terminal (or a pty master, for the peer), so an ENOSYS here
/// can't be the kernel's answer for a file or a pipe. The command is read as
/// Linux reads it, its low 32 bits.
pub(super) fn terminal_refusal(
    request: &SyscallRequest,
    result: i64,
) -> Option<reverie::UnsupportedRefusal> {
    if request.number() != libc::SYS_ioctl as u64 || result != negative_errno(libc::ENOSYS) {
        return None;
    }
    let command = u64::from(request.args()[1] as u32);
    Some(
        reverie::UnsupportedRefusal::new(
            reverie::UnsupportedOperation::Terminal,
            reverie::Errno::ENOSYS,
            TERMINAL_REFUSAL,
        )
        .with_request(command),
    )
}

/// The typed refusal for an open the terminal guard refused with ENOSYS
/// (`file.rs`), taken from the state's record at the same boundary.
pub(super) fn terminal_open_refusal(
    refused: bool,
    result: i64,
) -> Option<reverie::UnsupportedRefusal> {
    (refused && result == negative_errno(libc::ENOSYS)).then(|| {
        reverie::UnsupportedRefusal::new(
            reverie::UnsupportedOperation::Terminal,
            reverie::Errno::ENOSYS,
            TERMINAL_REFUSAL,
        )
    })
}
