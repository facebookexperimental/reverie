/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Typed refusals of operations that a backend cannot perform.

use crate::Errno;

/// An operation that Linux defines and a backend may decline to perform.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum UnsupportedOperation {
    /// `execve` or `execveat` from a thread that is not its thread group's
    /// leader. Linux makes the caller the new leader while it tears down
    /// every other thread of the group. A backend that refuses it ran none of
    /// the new image and left every thread of the group, the old image and
    /// the address space in place.
    NonLeaderExec,
    /// The installed in-guest native exec route declined its owned dispatch,
    /// original operation, live cut or controlled successor launch chain.
    /// No replacement image ran; ordinary exec preparation can roll back.
    NativeExec,
    /// `clone`, `clone3` or `vfork` that would create a thread or a vfork
    /// child, on a backend that runs one thread of the guest and cannot add
    /// another. No child was created and the caller runs on unchanged.
    ThreadCreation,
    /// Every valid `flock(2)` operation (`LOCK_SH`, `LOCK_EX` or `LOCK_UN`,
    /// with or without `LOCK_NB`). A backend that refuses it took no lock and
    /// released none. A backend refuses when it cannot keep the host open file
    /// description behind a guest descriptor identical in identity and
    /// lifetime to the guest's description, so that a forwarded host lock
    /// would be held or released at the wrong time.
    Flock,
    /// A signal delivery (`kill`, `tkill`, `tgkill`, `rt_sigqueueinfo` or
    /// `rt_tgsigqueueinfo`) the backend cannot perform, for example to
    /// another process. A backend that refuses it queued no signal and
    /// changed no signal state; the refusal's diagnostic names the reason.
    Signal,
    /// `setsid` or `setpgid`, on a backend that keeps no process groups or
    /// sessions a guest can change. A backend that refuses changed none. A
    /// tool that models process groups itself may keep its own answer, as no
    /// kernel state is left to disagree with it.
    ProcessGroups,
    /// `execve` or `execveat` on a backend that cannot replace the process
    /// image at all. No replacement image ran; the caller runs on unchanged.
    /// A backend running under an external exec watcher (a supervisor that
    /// catches the kernel exec event and re-bootstraps the successor)
    /// forwards the exec instead and records no refusal: this name covers
    /// only the unwatched configuration.
    Exec,
    /// A scheduling, priority or I/O-priority call (`setpriority`,
    /// `getpriority`, the `sched_set*` and `sched_get*` calls that name a
    /// task, `ioprio_set` or `ioprio_get`) for a task other than the caller,
    /// a process group or a user, on a backend that can perform it only for
    /// the calling task. A backend that refuses it changed no scheduling
    /// state and read none. No backend currently records it.
    Scheduling,
    /// `rt_sigaction` installing a handler, or `SIG_IGN`, for a signal the
    /// backend reserves for its own use, so the guest's disposition could not
    /// take effect. A backend that refuses changed no disposition; resetting
    /// the signal to `SIG_DFL` is not refused. The refusal's diagnostic names
    /// the signal and its use.
    ReservedSignal,
    /// Delivering a caught signal that the tool selected and approved
    /// ([`crate::Guest::deliver_signal`]), on a backend that does not deliver
    /// signals that way. Nothing was delivered or changed; the backend's own
    /// delivery path is unchanged.
    SignalDelivery,
    /// A call whose answer the tool decides on every backend, on a backend
    /// that therefore keeps no copy of that answer: for example the CPU,
    /// scheduling and priority queries and changes, `prlimit64`, the user
    /// and group id calls, or `getpgrp`. A backend that refuses one
    /// performed none of the call's own effects. A tool that answers the call
    /// itself never sees this refusal, and a standalone composition
    /// records [`Self::UnimplementedSyscall`] for such a call instead,
    /// since no tool was there to decide it. The composition's mode
    /// decides this, not whether a tool exists: a run with no tool and
    /// no standalone table still records this refusal.
    ToolDecided,
    /// `seccomp(2)`, on a backend that does not install guest seccomp
    /// filters. A backend that refuses it installed no filter and changed
    /// no thread's filtering state, in every composition: this is the
    /// backend's own refusal, never a call it leaves to a tool or to an
    /// extension.
    Seccomp,
    /// A Linux syscall the backend has no implementation of, in a
    /// composition where nothing else decides the call either: no core
    /// handler, no registered extension handler, and no tool answering
    /// it. A backend that refuses one performed none of the call's
    /// effects. A number Linux does not define is not this refusal,
    /// because Linux itself answers it with `ENOSYS`, and neither is a
    /// call a more specific operation here names.
    UnimplementedSyscall,
    /// `madvise(2)` advice whose effect a program can observe, such as what a
    /// fork copies or a core dump holds, on a backend that does not implement
    /// that advice. A backend that refuses it changed no mapping and no page;
    /// the refusal's diagnostic names the advice.
    MemoryAdvice,
    /// An operation on a `signalfd(2)` descriptor that the backend does not
    /// model, such as a read that would wait for a signal, or creating a
    /// process that inherits the descriptor. A backend that refuses it read no
    /// signal, created nothing and registered nothing; the refusal's
    /// diagnostic names the operation.
    Signalfd,
    /// `clone` or `clone3` asking for a child the backend cannot create: flags,
    /// an exit signal or `struct clone_args` fields it does not implement,
    /// such as `CLONE_VM` for a new process without `CLONE_VFORK`, or
    /// `CLONE_THREAD` without `CLONE_FS` or `CLONE_FILES`. The backend does
    /// not check every rule by which Linux refuses a clone, so a tool that
    /// gives Linux's answers to those first sees this only for clones Linux
    /// would perform. A backend that refuses one created no child and the
    /// caller runs on unchanged; the refusal's diagnostic names the case.
    Clone,
    /// `pkey_alloc`, `pkey_mprotect` or `pkey_free`, on a backend that does
    /// not implement memory protection keys. A backend that refuses one
    /// allocated, applied and freed no key and changed no mapping.
    ProtectionKeys,
    /// `userfaultfd(2)`, on a backend that does not implement it. A backend
    /// that refuses it created no descriptor.
    Userfaultfd,
    /// An operation Linux would perform for the guest, which the backend could
    /// not carry out because a host resource of its own ran out: for example
    /// host address space, when the host refuses the memory the backend
    /// reserves for an `execve` under the supervisor's `RLIMIT_AS`. The guest's
    /// request was valid, and the errno says nothing Linux would report for
    /// the guest's own reasons. A backend that refuses it performed none of
    /// the operation: an exec ran none of the new image and left the old
    /// image, its threads and its address space in place. The refusal's
    /// diagnostic names the resource, the request and the limit.
    HostResources,
    /// `prctl(PR_SET_PDEATHSIG)` arming a signal the backend cannot send when
    /// the caller's parent thread exits, such as a stop signal on a backend
    /// with no stopped state, a real-time signal on one whose signal queues
    /// hold standard signals only, or `SIGCHLD` on one whose queues carry it
    /// only for a child's exit. Linux accepts every signal from 1 to 64. A
    /// backend that refuses it armed nothing and kept the caller's previous
    /// parent-death signal; the refusal's diagnostic names the reason.
    ParentDeathSignal,
    /// `prctl(PR_TASK_PERF_EVENTS_DISABLE)` or
    /// `prctl(PR_TASK_PERF_EVENTS_ENABLE)`, on a backend that reserves
    /// task-wide perf-event control for its own per-thread branch clock:
    /// the options act on every perf event the guest task owns, so the
    /// guest call could freeze or revive the backend's counter when one
    /// is armed. The refusal is unconditional, whether or not a counter
    /// is currently armed. A backend that refuses it changed no counter
    /// state; the refusal's diagnostic names the reason.
    PerfEventsPrctl,
    /// An operation on a pidfd that the backend does not model, such as
    /// sending a pidfd for a process of the run in an `SCM_RIGHTS` message,
    /// or adding one to an epoll set where the backend cannot tell open file
    /// descriptions apart, or to an epoll set that came from outside the run,
    /// where a process the backend cannot see may hold it. It also names the
    /// refusal of an epoll set, whose pidfd registrations the backend keeps,
    /// in an `SCM_RIGHTS` message that may leave the run, where the backend
    /// could not follow its lifetime, and of a Unix socket in such a message
    /// while an epoll set sent in the run may be queued in it. A backend that
    /// refuses one changed nothing; the refusal's diagnostic names the
    /// operation.
    Pidfd,
    /// A receive that takes a record from a Unix datagram or seqpacket socket
    /// into a buffer that is not all writable, on a backend that must see
    /// every right such a receive takes, and whose own receive, like Linux's,
    /// would free the record with its rights unseen where the copy faults.
    /// The refusal is conservative: it also covers receives that Linux
    /// completes, such as of a record that fits the writable part, and the
    /// refusal's diagnostic names when the backend makes it. A backend that
    /// refuses one received nothing.
    UnwritableRecordBuffer,
    /// An operation whose answer depends on the caller's capability sets, the
    /// part of its Linux credentials that `capset(2)` changes, such as
    /// `access(2)`, on a backend that has the host decide it with the guest's
    /// capability sets, when the backend cannot take those sets: the guest
    /// holds a capability that the backend's own process does not, or the host
    /// refused the backend the read of its own capability sets, or the thread
    /// or the change of capability sets it decides with. The host's answer for
    /// other capability sets need not be Linux's answer for the guest, so none
    /// is given. A backend that refuses one changed nothing; the refusal's
    /// diagnostic names the case.
    CapabilitySets,
    /// A terminal operation a backend won't perform because its own
    /// process isn't the guest session, because the guest didn't create the
    /// terminal, or because the call would wait on the host in the caller's
    /// turn: making, dropping or signalling through a controlling terminal
    /// (`TIOCSCTTY`, `TIOCNOTTY`, `TIOCSPGRP`, opening a slave without
    /// `O_NOCTTY`), opening or driving a terminal the guest didn't create,
    /// the drain-waiting termios forms, and terminal ioctls the backend
    /// doesn't implement. Several of these wouldn't have succeeded for this
    /// caller anyway, and the refusal doesn't check every argument Linux
    /// would, so it can answer where Linux would have said EINVAL or EIO. A
    /// refused ioctl never reached the terminal, and a refused open gave the
    /// guest no descriptor. That open normally never reaches the driver
    /// either, but a path swapped after the backend's check can be opened,
    /// never as a controlling terminal, and closed at once.
    Terminal,
    /// A change to the caller's user ID, group ID or supplementary
    /// groups that Linux would really make for a task holding the
    /// capability, or an exec of a program whose set-ID bits or file
    /// capabilities would change the guest's credentials, on a backend
    /// whose guest keeps the identity of whoever launched it for the
    /// whole run. A backend that refuses one changed no ID or group
    /// and ran none of a new image; the refusal's diagnostic names the
    /// call. Calls Linux itself refuses keep Linux's errno and aren't
    /// this refusal.
    Credentials,
    /// A resource-limit change Linux would really make, on a backend
    /// that doesn't enforce that resource or can't back the new value
    /// with its own host resources. A backend that refuses one kept
    /// every limit it had, so a later read never shows a value nothing
    /// enforces. Changes Linux itself refuses keep Linux's errno.
    ResourceLimits,
    /// A wait Linux would really perform, on a backend that only
    /// samples readiness or doesn't implement that waiting form: a
    /// `pselect6` with a timeout, a masked `ppoll` that would wait,
    /// or a `select`, `poll` or `epoll_wait` that returned nothing
    /// ready without waiting. The call changed no readiness; the
    /// diagnostic names the form. A tool that owns guest time and
    /// retries readiness itself never sees this.
    Waiting,
    /// Process state Linux carries and this backend doesn't model:
    /// a `prctl` option it doesn't know, or a `personality` change
    /// beyond the flags it tracks. Nothing changed, and the call
    /// answered ENOSYS rather than pretending.
    ProcessState,
}

/// A backend's refusal of an injected syscall, or of a `Guest` operation,
/// that it cannot perform, as distinct from a failure that Linux itself would
/// report with the same errno.
///
/// A backend records one when it refuses an operation that it does not
/// implement, and [`Guest::take_unsupported_refusal`](crate::Guest::take_unsupported_refusal)
/// reports it to the tool after the injection returns the refusal's errno. A
/// `Guest` operation that answers with a refusal directly, such as
/// [`Guest::deliver_signal`](crate::Guest::deliver_signal), returns it
/// instead, and its `errno` is the one the operation stands for (`ENOSYS`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct UnsupportedRefusal {
    /// The operation the backend refused.
    pub operation: UnsupportedOperation,
    /// The errno the refused injection returned, or the one a refused `Guest`
    /// operation stands for.
    pub errno: Errno,
    /// The backend's one-line description of the refusal, naming the backend
    /// or, for a default trait method, the operation, for the tool's
    /// diagnostics.
    pub diagnostic: &'static str,
    /// The ioctl request, where one request caused the refusal.
    pub request: Option<u64>,
}

impl UnsupportedRefusal {
    /// A refusal of `operation`, returned to the injecting tool as `errno`.
    pub const fn new(
        operation: UnsupportedOperation,
        errno: Errno,
        diagnostic: &'static str,
    ) -> Self {
        Self {
            operation,
            errno,
            diagnostic,
            request: None,
        }
    }

    /// Record the ioctl request that caused this refusal.
    pub const fn with_request(mut self, request: u64) -> Self {
        self.request = Some(request);
        self
    }
}
