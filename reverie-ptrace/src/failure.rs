/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Failed ordinary-ptrace runs retain their causes independently of guest status.

use std::fmt;
use std::sync::Arc;

use reverie::BackendFailure;
use reverie::Error;
use reverie::ExitStatus;

/// Bytes actually read from a captured run, without a fabricated guest status.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct CapturedPrefix {
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
}

impl CapturedPrefix {
    /// The exact stdout bytes read before EOF, a reader error, or a pending yield.
    pub fn stdout(&self) -> &[u8] {
        &self.stdout
    }

    /// The exact stderr bytes read before EOF, a reader error, or a pending yield.
    pub fn stderr(&self) -> &[u8] {
        &self.stderr
    }
}

/// An actual later error, retained without replacing the run's first cause.
#[derive(Clone, Debug)]
pub struct PtraceCleanupFailure {
    pub(crate) origin: BackendFailure,
    pub(crate) error: Arc<Error>,
}

impl PtraceCleanupFailure {
    /// The task and operation which reported this error.
    pub fn origin(&self) -> BackendFailure {
        self.origin
    }

    /// The original typed error, including a Tool or I/O error's source payload.
    pub fn error(&self) -> &Error {
        &self.error
    }
}

/// A failed backend run. This is not a guest exit status.
#[derive(Debug)]
pub struct PtraceRunFailure {
    pub(crate) primary: Arc<Error>,
    pub(crate) origin: BackendFailure,
    pub(crate) secondary: Vec<PtraceCleanupFailure>,
    pub(crate) captured_prefix: Option<CapturedPrefix>,
}

impl PtraceRunFailure {
    /// The exact first error, available for typed Tool-error downcasts.
    pub fn primary(&self) -> &Error {
        &self.primary
    }

    /// The origin captured atomically with the first error.
    pub fn origin(&self) -> BackendFailure {
        self.origin
    }

    /// Actual subsequent failures in capture order.
    pub fn secondary(&self) -> &[PtraceCleanupFailure] {
        &self.secondary
    }

    /// Captured bytes, including empty buffers when capture was requested.
    ///
    /// Plain and discarding waits return `None`. A pending outcome's prefix is
    /// the prefix at that yield; only completed EOF certifies a complete stream.
    pub fn captured_prefix(&self) -> Option<&CapturedPrefix> {
        self.captured_prefix.as_ref()
    }

    pub(crate) fn snapshot(&self) -> Self {
        Self {
            primary: self.primary.clone(),
            origin: self.origin,
            secondary: self.secondary.clone(),
            captured_prefix: None,
        }
    }

    pub(crate) fn into_legacy_error(self) -> Error {
        let Self {
            primary,
            origin,
            secondary,
            captured_prefix,
        } = self;
        match Arc::try_unwrap(primary) {
            Ok(error) if secondary.is_empty() => error,
            Ok(Error::Tool(error)) => {
                let primary_display = error.to_string();
                Error::Tool(error.context(LegacyCleanupDiagnostics {
                    primary_display,
                    origin,
                    secondary,
                    captured_prefix,
                }))
            }
            Ok(error) => Error::Tool(anyhow::Error::new(LegacyFailureProjection {
                failure: Self {
                    primary: Arc::new(error),
                    origin,
                    secondary,
                    captured_prefix,
                },
            })),
            Err(primary) => Error::Tool(anyhow::Error::new(LegacyFailureProjection {
                failure: Self {
                    primary,
                    origin,
                    secondary,
                    captured_prefix,
                },
            })),
        }
    }
}

/// Typed cleanup context attached to a uniquely owned legacy Tool error.
///
/// The original Anyhow error remains the cause: its direct payload downcasts
/// still work. This context retains the actual later errors in capture order,
/// their origins, and any captured bytes. The primary text is only a display
/// snapshot; it never substitutes for the original typed cause.
#[derive(Debug)]
pub struct LegacyCleanupDiagnostics {
    primary_display: String,
    origin: BackendFailure,
    secondary: Vec<PtraceCleanupFailure>,
    captured_prefix: Option<CapturedPrefix>,
}

impl LegacyCleanupDiagnostics {
    /// The original primary failure's origin.
    pub fn origin(&self) -> BackendFailure {
        self.origin
    }

    /// The original typed subsequent errors, in capture order.
    pub fn secondary(&self) -> &[PtraceCleanupFailure] {
        &self.secondary
    }

    /// The actual captured bytes, if this wait requested capture.
    pub fn captured_prefix(&self) -> Option<&CapturedPrefix> {
        self.captured_prefix.as_ref()
    }
}

impl fmt::Display for LegacyCleanupDiagnostics {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} ({} at pid={}, tid={})",
            self.primary_display, self.origin.phase, self.origin.pid, self.origin.tid
        )?;
        for secondary in &self.secondary {
            write!(f, "; {}: {}", secondary.origin.phase, secondary.error)?;
        }
        Ok(())
    }
}

impl fmt::Display for PtraceRunFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} ({} at pid={}, tid={})",
            self.primary, self.origin.phase, self.origin.pid, self.origin.tid
        )?;
        for secondary in &self.secondary {
            write!(f, "; {}: {}", secondary.origin.phase, secondary.error)?;
        }
        Ok(())
    }
}

impl std::error::Error for PtraceRunFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.primary())
    }
}

/// A confirmed failed run could not move its primary into the legacy error.
///
/// This typed diagnostic is returned when another diagnostic still shares the
/// primary, or a non-Tool primary has later cleanup failures. It retains the
/// complete failure, including the primary's original variant and typed cause.
/// Callers downcast to this type and inspect [`Self::failure`]. A unique Tool
/// primary instead keeps its direct payload downcast and carries any later
/// failures in [`LegacyCleanupDiagnostics`].
#[derive(Debug)]
pub struct LegacyFailureProjection {
    failure: PtraceRunFailure,
}

impl LegacyFailureProjection {
    /// The complete original failed run, including its typed primary.
    pub fn failure(&self) -> &PtraceRunFailure {
        &self.failure
    }
}

impl fmt::Display for LegacyFailureProjection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "legacy ptrace failure projection retained the original failure: {}",
            self.failure
        )
    }
}

impl std::error::Error for LegacyFailureProjection {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.failure)
    }
}

/// The actual kernel-derived class of the callback's current held stop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PtraceCallbackStop {
    /// A signal-delivery stop, containing its signal number.
    Signal(i32),
    /// A ptrace event, containing the Linux PTRACE_EVENT_* number.
    Event(i32),
    /// A TRACESYSGOOD syscall stop.
    Syscall,
    /// A seized/group-stop class; unexpected for the ordinary TRACEME path.
    Stop,
}

/// A typed refusal to resolve a raw callback errno against its held lifecycle.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum PtraceCallbackRefusal {
    /// No current armed stop with the task's original Event generation exists.
    #[error("callback has no matching armed held stop")]
    HeldStop,
    /// Callback observation left the ordinary session's original ptracer thread.
    #[error("callback observation left its original ptracer thread")]
    WrongThread,
    /// The observational handle refused its binding.
    #[error("callback stop observation: {0}")]
    Binding(safeptrace::StopObservationError),
    /// A raw GETSIGINFO error other than the interrupted-stop ESRCH case.
    #[error("callback GETSIGINFO refused: {0}")]
    Query(reverie::Errno),
    /// The exact retained thread-pidfd query failed.
    #[error("callback thread-pidfd observation refused: {0}")]
    Pidfd(reverie::Errno),
    /// A retained proc read or parser refused the bounded record.
    #[error("callback retained proc observation refused: {0}")]
    Proc(safeptrace::ProcStatError),
    /// An expected raw fact is absent or inconsistent with the actual held class.
    #[error("callback stop observation is inconsistent: {0}")]
    Inconsistent(&'static str),
}

/// The decision made when the backend actually received a raw callback errno.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PtraceCallbackDecision {
    /// The live callback's original errno was published as a fatal cause.
    Fatal,
    /// A typed observation refusal accompanied that original fatal cause.
    Refused,
    /// The original lifecycle owner must supply EXIT, terminal or Exec status.
    AwaitingOwner,
    /// Another already-published failure owns cancellation of this callback.
    Cancelled,
}

/// The actual result subsequently obtained by the callback's original owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PtraceCallbackOutcome {
    /// An actual terminal wait status, not inferred from an error or flag.
    Exited(ExitStatus),
    /// An actual Exec transfer after the old leader's real EXIT stop.
    Exec {
        /// The former thread named by the kernel's Exec event.
        former: reverie::Pid,
        /// The preceding EXIT event's status, not a fabricated terminal wait.
        exit_stop_status: ExitStatus,
    },
}

/// Original raw callback error and the lifecycle observations that followed it.
///
/// Errno-only APIs erase causal provenance. An AwaitingOwner decision describes
/// cancellation/death precedence, not proof that memory access caused this errno.
#[derive(Clone, Debug)]
pub struct PtraceCallbackDiagnostic {
    pub(crate) origin: BackendFailure,
    pub(crate) errno: reverie::Errno,
    pub(crate) held: Option<PtraceCallbackStop>,
    pub(crate) sample: Option<safeptrace::StopObservationSample>,
    pub(crate) refusal: Option<PtraceCallbackRefusal>,
    pub(crate) decision: PtraceCallbackDecision,
    pub(crate) outcome: Option<PtraceCallbackOutcome>,
    pub(crate) failure_published_at_outcome: bool,
    pub(crate) backend_signalling_at_outcome: bool,
}
impl PtraceCallbackDiagnostic {
    /// The exact callback PID, TID and operation.
    pub fn origin(&self) -> BackendFailure {
        self.origin
    }
    /// The original raw return value, independently of later observations.
    pub fn errno(&self) -> reverie::Errno {
        self.errno
    }
    /// The actual current held class, including changes due to Guest injection.
    pub fn held_stop(&self) -> Option<PtraceCallbackStop> {
        self.held
    }
    /// All attempted raw sample facts, when observation was admitted.
    pub fn sample(&self) -> Option<&safeptrace::StopObservationSample> {
        self.sample.as_ref()
    }
    /// The concrete typed refusal, if observation did not justify a decision.
    pub fn refusal(&self) -> Option<&PtraceCallbackRefusal> {
        self.refusal.as_ref()
    }
    /// The decision at the observed callback return.
    pub fn decision(&self) -> PtraceCallbackDecision {
        self.decision
    }
    /// The original owner's actual result, absent while unresolved.
    pub fn owner_outcome(&self) -> Option<PtraceCallbackOutcome> {
        self.outcome
    }
    /// Failure-publication flag sampled when the sole owner received its actual
    /// result, before any later retirement wait. The two flag reads are separate
    /// monotonic observations, not an atomic multi-field snapshot.
    pub fn failure_published_at_outcome(&self) -> bool {
        self.failure_published_at_outcome
    }
    /// Backend-signalling flag sampled at that same result-receipt boundary,
    /// before any later retirement wait. This is a separate monotonic read.
    /// This is observation ordering, not attribution of this task's death.
    pub fn backend_signalling_at_outcome(&self) -> bool {
        self.backend_signalling_at_outcome
    }
}

/// Confirmed physical and consuming completion, including failed global state.
#[derive(Debug)]
pub struct ToolRunCompletion<G, R = ExitStatus> {
    /// The original global Tool state, after every backend-owned consumer joined.
    pub global_state: G,
    /// A genuine guest result, or a typed failed run with any captured prefixes.
    pub result: Result<R, PtraceRunFailure>,
    pub(crate) callback_diagnostics: Vec<PtraceCallbackDiagnostic>,
}

impl<G, R> ToolRunCompletion<G, R> {
    /// Original Errno-only callback returns, including those cancelled by a real
    /// lifecycle outcome. Legacy successful waits project this collection away.
    pub fn callback_diagnostics(&self) -> &[PtraceCallbackDiagnostic] {
        &self.callback_diagnostics
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Debug, thiserror::Error)]
    #[error("non-clone original marker {0}")]
    struct Marker(Box<u64>);

    fn failure() -> PtraceRunFailure {
        PtraceRunFailure {
            primary: Arc::new(Error::Tool(anyhow::Error::new(Marker(Box::new(71))))),
            origin: BackendFailure {
                pid: reverie::Pid::from_raw(17),
                tid: reverie::Pid::from_raw(18),
                phase: "test original",
            },
            secondary: Vec::new(),
            captured_prefix: Some(CapturedPrefix {
                stdout: vec![0, 255, 7],
                stderr: vec![9, 0],
            }),
        }
    }

    #[test]
    fn unique_legacy_projection_preserves_direct_nonclone_marker() {
        let Error::Tool(error) = failure().into_legacy_error() else {
            panic!("lost Tool variant")
        };
        assert_eq!(
            *error
                .downcast_ref::<Marker>()
                .expect("original direct downcast")
                .0,
            71
        );
    }

    #[test]
    fn unique_legacy_projection_preserves_secondary_and_direct_nonclone_marker() {
        let mut failure = failure();
        let Error::Tool(primary) = failure.primary() else {
            panic!("original Tool variant")
        };
        let original = &*primary.downcast_ref::<Marker>().unwrap().0 as *const u64;
        failure.secondary.push(PtraceCleanupFailure {
            origin: BackendFailure {
                pid: reverie::Pid::from_raw(17),
                tid: reverie::Pid::from_raw(18),
                phase: "injected tracee cleanup confirmation",
            },
            error: Arc::new(std::io::Error::from_raw_os_error(libc::EIO).into()),
        });
        let Error::Tool(error) = failure.into_legacy_error() else {
            panic!("lost Tool variant")
        };
        let marker = error
            .downcast_ref::<Marker>()
            .expect("original direct downcast");
        assert_eq!(*marker.0, 71);
        assert_eq!(
            &*marker.0 as *const u64, original,
            "original payload replaced"
        );
        assert!(
            error.to_string().contains("Input/output error"),
            "actual cleanup failure disappeared from legacy diagnostic: {error}"
        );
    }

    #[test]
    fn legacy_cleanup_context_retains_typed_order_origins_and_prefix() {
        let mut failure = failure();
        let origin = failure.origin();
        for (phase, errno) in [("discovery", libc::EIO), ("scan", libc::EBADF)] {
            failure.secondary.push(PtraceCleanupFailure {
                origin: BackendFailure { phase, ..origin },
                error: Arc::new(std::io::Error::from_raw_os_error(errno).into()),
            });
        }
        let Error::Tool(error) = failure.into_legacy_error() else {
            panic!("Tool error")
        };
        assert_eq!(*error.downcast_ref::<Marker>().unwrap().0, 71);
        let context = error.downcast_ref::<LegacyCleanupDiagnostics>().unwrap();
        assert_eq!(context.origin(), origin);
        assert_eq!(context.secondary().len(), 2);
        for (actual, (phase, errno)) in context
            .secondary()
            .iter()
            .zip([("discovery", libc::EIO), ("scan", libc::EBADF)])
        {
            assert_eq!(actual.origin(), BackendFailure { phase, ..origin });
            assert!(
                matches!(actual.error(), Error::Io(error) if error.raw_os_error() == Some(errno))
            );
        }
        assert_eq!(context.captured_prefix().unwrap().stdout(), &[0, 255, 7]);
        assert_eq!(context.captured_prefix().unwrap().stderr(), &[9, 0]);
    }

    #[test]
    fn non_tool_legacy_projection_retains_primary_variant_and_secondary() {
        for primary in [
            Error::Errno(reverie::Errno::ENOTSUPP),
            std::io::Error::from_raw_os_error(libc::EPIPE).into(),
        ] {
            let mut failure = failure();
            failure.primary = Arc::new(primary);
            failure.secondary.push(PtraceCleanupFailure {
                origin: failure.origin(),
                error: Arc::new(std::io::Error::from_raw_os_error(libc::EIO).into()),
            });
            let was_errno = matches!(failure.primary(), Error::Errno(_));
            let Error::Tool(error) = failure.into_legacy_error() else {
                panic!("typed projection")
            };
            let failure = error
                .downcast_ref::<LegacyFailureProjection>()
                .unwrap()
                .failure();
            if was_errno {
                assert!(
                    matches!(failure.primary(), Error::Errno(error) if *error == reverie::Errno::ENOTSUPP)
                );
            } else {
                assert!(
                    matches!(failure.primary(), Error::Io(error) if error.raw_os_error() == Some(libc::EPIPE))
                );
            }
            assert_eq!(failure.secondary().len(), 1);
            assert!(
                matches!(failure.secondary()[0].error(), Error::Io(error) if error.raw_os_error() == Some(libc::EIO))
            );
            assert_eq!(failure.captured_prefix().unwrap().stdout(), &[0, 255, 7]);
            assert!(error.to_string().contains("Input/output error"));
        }
    }

    #[test]
    fn shared_legacy_projection_is_typed_and_keeps_complete_original_failure() {
        let failure = failure();
        let snapshot = failure.snapshot();
        let origin = failure.origin();
        let Error::Tool(error) = failure.into_legacy_error() else {
            panic!("lost projection diagnostic")
        };
        let projection = error
            .downcast_ref::<LegacyFailureProjection>()
            .expect("typed shared-primary refusal");
        assert_eq!(projection.failure().origin(), origin);
        assert_eq!(
            projection.failure().captured_prefix().unwrap().stdout(),
            &[0, 255, 7]
        );
        assert_eq!(
            projection.failure().captured_prefix().unwrap().stderr(),
            &[9, 0]
        );
        let Error::Tool(primary) = projection.failure().primary() else {
            panic!("original Tool cause")
        };
        assert_eq!(*primary.downcast_ref::<Marker>().unwrap().0, 71);
        assert!(Arc::ptr_eq(&projection.failure.primary, &snapshot.primary));
    }
}

/// Why the ptrace backend ends a run rather than return a restart code
/// (`ERESTARTSYS`, `ERESTARTNOINTR`, `ERESTARTNOHAND` or
/// `ERESTART_RESTARTBLOCK`) that a Tool answered a guest syscall with
/// ([`RestartRefusal`]). Linux never returns these codes to user space, and in
/// each case the backend cannot carry the code to the kernel's restart
/// processing. Only the aarch64 backend refuses: x86-64's kernel resolves
/// every code. An outcome a Tool cannot decide is its own refusal
/// (`reverie::RestartUndecidable`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum RestartRefusalReason {
    /// Every realtime signal is pending for the thread, so none is free to
    /// carry the resume into the kernel's restart processing.
    #[error("every realtime signal is pending for the thread, so none can carry the resume")]
    NoFreeCarrierSignal,
    /// The stop the carrier signal was to make took an instance of its number
    /// that the tracer did not send: one the guest queued between the
    /// tracer's check and its send, a timing race of the backend's own.
    #[error("the carrier signal's stop took an instance of its number the tracer did not send")]
    CarrierInstanceNotTheTracers,
    /// The Tool decided an outcome for the code under a pending temporary
    /// mask's restore (`reverie::MaskRestoreOutcome`) that this backend
    /// cannot write.
    #[error("the Tool decided an outcome for the code that this backend cannot write")]
    OutcomeNotWritable,
}

/// The ptrace backend ended the run rather than return the restart code a
/// Tool answered a guest syscall with ([`RestartRefusalReason`]). The guest's
/// thread did not resume past the syscall.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "restart code refused ({reason:?}): thread {tid}'s {syscall} was answered with {code}; {reason}"
)]
pub struct RestartRefusal {
    /// The thread whose syscall was answered.
    pub tid: i32,
    /// The syscall the Tool answered.
    pub syscall: reverie::syscalls::Sysno,
    /// The restart code the Tool answered it with.
    pub code: reverie::Errno,
    /// Why the backend refused it.
    pub reason: RestartRefusalReason,
}

/// A guest thread had SIGTRAP blocked and one pending when Reverie had to
/// single-step it (<https://github.com/rrnewton/hermit/issues/4409>).
///
/// Linux reports each single-step with `force_sig(SIGTRAP)`. While SIGTRAP is
/// blocked, that trap is absorbed into the pending one, which is consumed,
/// and SIGTRAP's action is reset to `SIG_DFL`; while it is unblocked, the
/// pending SIGTRAP is taken before the stepped instruction. Either way the
/// guest's signal cannot be kept as it would be natively, so Reverie ends the
/// run rather than continue without it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "thread {tid} has SIGTRAP blocked with one pending, which Reverie's \
     single-step at the {site} cannot keep; the run is ended instead of \
     continuing without it"
)]
pub struct PendingSigtrapAtStep {
    /// The thread that was to be stepped.
    pub tid: i32,
    /// The step that was to be made.
    pub site: &'static str,
}

/// An injected syscall that Reverie ran between syscall stops, without a
/// single-step, reached its exit stop with its return register equal to what
/// a seccomp trap leaves there (its own number on x86-64, its first argument
/// on aarch64) and SIGSYS pending for the thread (or that state unreadable).
///
/// That is what a guest seccomp filter's `SECCOMP_RET_TRAP` leaves: Linux
/// rolls the return register back (`syscall_rollback`), skips the call and
/// forces SIGSYS, whose siginfo can be lost to an older pending SIGSYS. A
/// call that ran and returned that value while another SIGSYS was pending
/// looks the same. Reverie cannot tell which, so it ends the run rather than report
/// a result for a call that may not have run. Threads with a guest seccomp
/// filter of their own are never run this way, so reaching this takes a
/// filter installed by another thread after that check, or that coincidence
/// (named limits L9, and L8 for a SIGSYS another thread ignored meanwhile, of
/// <https://github.com/rrnewton/reverie/issues/1262>).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[cfg_attr(
    not(target_arch = "aarch64"),
    error(
        "injected syscall {nr} in thread {tid} returned its own number with \
         SIGSYS pending, which a guest seccomp trap also leaves; Reverie cannot \
         tell whether it ran, so the run is ended (limit L9 of \
         https://github.com/rrnewton/reverie/issues/1262)"
    )
)]
#[cfg_attr(
    target_arch = "aarch64",
    error(
        "injected syscall {nr} in thread {tid} returned its own first argument \
         with SIGSYS pending, which a guest seccomp trap also leaves; Reverie \
         cannot tell whether it ran, so the run is ended (limit L9 of \
         https://github.com/rrnewton/reverie/issues/1262)"
    )
)]
pub struct UnprovenPrivateSyscallCompletion {
    /// The thread that made the injection.
    pub tid: i32,
    /// The injected syscall's number.
    pub nr: i64,
}

/// A guest thread had a SIGTRAP of its own queued, with a code that Reverie's
/// own traps also use, when Reverie had to single-step it.
///
/// Linux queues at most one SIGTRAP per thread, so the step's own trap was
/// dropped, and the guest's SIGTRAP took its place at the step's stop, or
/// would have, for a call that can queue one at the step that reaches a
/// precise timer's target. Nothing tells the two apart afterwards: taken
/// for the step's trap, the guest's signal would be lost. Reverie ends the
/// run rather than continue without it. A SIGTRAP a process sent (a code of
/// zero or below) is not this: it is delivered.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "thread {tid} has a SIGTRAP of its own queued with a trap's code, which \
     Reverie's single-step at the {site} cannot tell from its own trap; the \
     run is ended instead of losing it"
)]
pub struct QueuedSigtrapAtStep {
    /// The thread that was stepped.
    pub tid: i32,
    /// The step at which it was found.
    pub site: &'static str,
}

/// A guest thread took a SIGTRAP that no process sent and that no trap at
/// its stop explains (<https://github.com/rrnewton/reverie/issues/1268>).
///
/// A thread may queue itself a SIGTRAP with any code, a trap's included
/// (`rt_tgsigqueueinfo` and `rt_sigqueueinfo` check the code only for another
/// target). At its delivery, nothing claims it: it is not sender-coded, and
/// it is no breakpoint, step or injected-syscall trap of Reverie's or the
/// guest's. The step and debug traps the kernel reports name the stop's own
/// address, and an `int3`'s, which names none, is claimed as the guest's
/// breakpoint or Reverie's; this one is neither, so it is the guest's own
/// signal, which Reverie cannot deliver as Linux would. Before, it was taken for one
/// of Reverie's traps and dropped, so the guest's handler never ran or its
/// default action never killed it. Reverie ends the run rather than continue
/// without it. One the guest ignores is dropped as Linux drops it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "thread {tid} took a SIGTRAP with code {code} at address {addr:#x}, \
     which no process sent and no trap at its stop explains; Reverie cannot \
     deliver it as Linux would, so the run is ended instead of dropping it"
)]
pub struct UnattributedSigtrap {
    /// The thread that took it.
    pub tid: i32,
    /// Its `si_code`.
    pub code: i32,
    /// The address its siginfo names (`si_addr`).
    pub addr: u64,
}

/// A guest thread in a pid namespace of its own took a SIGTRAP with a
/// child-death code: Linux's notice that a child cloned with SIGTRAP as
/// its exit signal died, or a copy a thread queued itself.
///
/// Reverie cannot corroborate either one there. The siginfo's pid is in
/// the receiver's pid namespace and procfs shows the tracer's, so the
/// zombie, the published terminal status and the child's own record all
/// name a different number, and guessing a translation could deliver a
/// forgery on a real death. The run ends, and it ends by this name
/// rather than as a SIGTRAP no trap explains, because a real program in
/// its own pid namespace reaches this without forging anything and
/// should be told what the backend cannot do.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "thread {tid} took a SIGTRAP with child-death code {code} for child {child} in a guest pid namespace, which Reverie does not support: the siginfo pid is in the guest's namespace and procfs shows the tracer's, so the notice cannot be corroborated; the run is ended instead of guessing a translation"
)]
pub struct ChildSigtrapInPidNamespace {
    /// The thread that took it, in the tracer's namespace.
    pub tid: i32,
    /// The child the siginfo names, in the guest's namespace.
    pub child: i32,
    /// Its `si_code`.
    pub code: i32,
}

/// A guest made a syscall through the untraced `syscall` of Reverie's private
/// page, outside any injection, and took the SIGILL of the `ud2` after it.
///
/// Reverie's seccomp filter lets every syscall issued from that instruction
/// through untraced, because Reverie's own injections need it, and the page is
/// at a fixed, public address. Reverie's injections single-step that `syscall`
/// and never reach the `ud2`, so a SIGILL there is the guest's own call, which
/// no tool saw. The call has already taken effect; Reverie ends the run rather
/// than deliver the SIGILL, which a handler or a forked child could otherwise
/// use to keep the result and continue
/// (<https://github.com/rrnewton/reverie/issues/1523>).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the guest made a syscall through Reverie's untraced private-page stub \
     (thread {tid}, instruction {address:#x}), which no tool sees; the run is \
     ended instead of continuing without it"
)]
pub struct UntracedStubSyscall {
    /// The thread that made the call.
    pub tid: i32,
    /// The address of the `ud2` it faulted on.
    pub address: u64,
}

/// The host wouldn't finish building a guest thread's perf timer, so the
/// ptrace backend ended the run rather than trace the thread without the
/// clock and timer every traced thread carries.
///
/// That's an ordinary condition of a loaded or policy-restricted host, not
/// a defect in the guest or the Tool. A sweep at high parallelism met
/// `ENOSPC` while building timers for threads of several unrelated runs at
/// once, and a bounded ramp afterwards found the same errno at
/// `fcntl(F_SETOWN_EX)` with 256 held tracees: the counters had opened,
/// and wiring the timer's signal delivery is what the host refused. The
/// limit is shared rather than per-process, since 32 children holding
/// eight tracees each left the 257th, in a new process, failing the same
/// way. It is
/// also not the same as a host without perf or without a PMU profile,
/// where threads get no timer at all. Here perf is present and only this
/// thread's timer failed, so running on would give one thread of the run
/// no clock while its peers kept theirs.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "perf timer refused for thread {tid} in process {pid}: {errno}; \
     the run is ended rather than tracing the thread without its clock and timer"
)]
pub struct PerfTimerRefused {
    /// The guest process the thread belongs to.
    pub pid: i32,
    /// The thread whose timer couldn't be built.
    pub tid: i32,
    /// What the host returned while the timer was built.
    pub errno: reverie::Errno,
}

/// A Tool's signal callback approved a delivery (`Guest::deliver_signal`)
/// and then broke the approval: an injection or a register write changed the
/// stop the checks read, it returned another signal or none, or it executed a
/// program. Delivering would hand the guest something the checks did not
/// cover, and suppressing would lose an approved signal, so Reverie ends the
/// run. It is a Tool defect.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "a signal callback approved signal {signal} for delivery to thread {tid} but {reason}; \
     the run is ended rather than resume the guest unchecked"
)]
pub struct BrokenSignalApproval {
    /// The thread the signal was approved for.
    pub tid: i32,
    /// The approved signal's number.
    pub signal: i32,
    /// How the callback broke the approval.
    pub reason: &'static str,
}
