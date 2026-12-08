/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

// Included inside notifier::test. Each case owns real tracees and runs in a
// bounded exact-test subprocess, so a failed inhibition assertion cannot
// strand the surrounding test runner behind an intentionally closed interlock.
#[cfg(not(sanitized))]
mod resume_interlock_tests {
    use super::*;
    use crate::ResumeInterlockError;
    use crate::ResumeInterlockState;

    fn run_outer(name: &str, marker: &str) -> bool {
        const INNER: &str = "SAFEPTRACE_RESUME_INTERLOCK_INNER";
        if env::var(INNER).as_deref() == Ok(name) {
            return false;
        }
        let result = run_exact_test_bounded(
            &format!("notifier::test::resume_interlock_tests::{name}"),
            &[(INNER, name)],
            false,
            EXACT_TEST_SUBPROCESS_TIMEOUT,
        )
        .expect("start bounded resume-interlock test");
        assert!(!result.timed_out, "interlock test timed out: {result:?}");
        assert!(
            result.output.status.success(),
            "interlock test failed: {result:?}"
        );
        assert!(
            String::from_utf8_lossy(&result.output.stdout)
                .lines()
                .any(|line| line == marker),
            "interlock test omitted actual outcome marker {marker}: {result:?}"
        );
        emit_completion_marker(marker);
        true
    }

    fn spawn_child(extra_stop: bool) -> (Pid, Stopped, TraceeCleanupGuard) {
        let pid = match unsafe { fork() }.expect("fork interlock child") {
            ForkResult::Parent { child } => child,
            ForkResult::Child => {
                crate::traceme_and_stop().expect("interlock child TRACEME");
                unsafe {
                    if extra_stop {
                        libc::raise(libc::SIGTRAP);
                    }
                    libc::_exit(42);
                }
            }
        };
        let mut cleanup = TraceeCleanupGuard::new(pid).unwrap_or_else(|error| {
            let _ = unsafe { libc::kill(pid.as_raw(), libc::SIGKILL) };
            let _ = reap_tracee_bounded(pid);
            panic!("open interlock child pidfd: {error}");
        });
        let stopped = stopped_tracee_bounded(pid, |pid| {
            Stopped::new_unchecked_on_ptracer_thread(pid).expect("capture actual ptracer token")
        })
        .unwrap_or_else(|error| {
            let result = cleanup.cleanup();
            panic!("initial interlock stop: {error}; cleanup: {result:?}");
        });
        assert_eq!(stopped.getsiginfo().unwrap().si_signo, libc::SIGSTOP);
        (pid, stopped, cleanup)
    }

    // These are copies of the same genuinely observed capability, not invented
    // stops or alternate numeric identities. Every execution attempt below is
    // required to refuse before any copy can advance the task.
    fn alias(stopped: &Stopped) -> Stopped {
        stopped.generation().assume_stopped()
    }

    fn assert_inhibited(result: Result<Running, Error>, route: &str) {
        assert!(
            matches!(result, Err(Error::ResumeInhibited)),
            "{route} did not return the named inhibition: {result:?}"
        );
    }

    fn assert_initial_stop(stopped: &Stopped, terminal: &TerminalCleanup) {
        assert_eq!(stopped.getsiginfo().unwrap().si_signo, libc::SIGSTOP);
        assert!(
            !terminal.wait(Duration::ZERO),
            "refusal acknowledged retirement"
        );
    }

    async fn finish_child(pid: Pid, stopped: Stopped, mut cleanup: TraceeCleanupGuard) {
        let terminal = stopped.terminal_cleanup();
        let result = tokio::time::timeout(
            TRACEE_WAIT_TIMEOUT,
            stopped.resume(None).unwrap().wait_owned_on_ptracer_thread(),
        )
        .await
        .expect("released child terminal wait timed out")
        .expect("released child terminal wait");
        assert_eq!(
            result.assume_exited(),
            (pid.into(), crate::ExitStatus::Exited(42))
        );
        assert!(
            terminal.wait(TRACEE_WAIT_TIMEOUT),
            "notifier did not retire"
        );
        assert!(pidfd_exited(&cleanup.pidfd).unwrap());
        cleanup.disarm();
    }

    #[test]
    fn guarded_interlock_drivers_are_send_and_local_handles_stay_local() {
        fn assert_send<T: Send>() {}
        assert_send::<crate::ResumeInterlockDriver>();
        assert_send::<crate::ResumeInterlockRecoveryDriver>();
        macro_rules! not_trait {
            ($ty:ty, $bound:path) => {{
                trait Ambiguous<A> {
                    fn witness() {}
                }
                impl<T: ?Sized> Ambiguous<()> for T {}
                struct Forbidden;
                impl<T: ?Sized + $bound> Ambiguous<Forbidden> for T {}
                let _ = <$ty as Ambiguous<_>>::witness;
            }};
        }
        not_trait!(crate::ResumeInterlock, Send);
        not_trait!(crate::ResumeInterlock, Sync);
        not_trait!(crate::ResumeInterlockRecovery, Send);
        not_trait!(crate::ResumeInterlockRecovery, Sync);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn guarded_native_interlock_covers_aliases_captured_before_registration() {
        const NAME: &str = "guarded_native_interlock_covers_aliases_captured_before_registration";
        const MARKER: &str = "ACTUAL_GUARDED_NATIVE_PREREGISTRATION_INTERLOCK_EXERCISED";
        if run_outer(NAME, MARKER) {
            return;
        }
        let (pid, stopped, mut cleanup) = spawn_child(false);
        let native = Stopped::try_new_current_unchecked(pid.into()).unwrap();
        let earlier = Stopped::try_new_current_unchecked(pid.into()).unwrap();
        let guard = native.generation().ptracer_thread_guard().unwrap();
        assert_eq!(native.1.policy, WaitPolicy::Native);
        assert!(Arc::ptr_eq(
            native.1.event().event(),
            stopped.1.event().event()
        ));
        assert!(Arc::ptr_eq(
            earlier.1.event().event(),
            native.1.event().event()
        ));
        assert!(!NOTIFIER.pids.lock().contains_key(&pid.into()));
        assert!(matches!(
            native.inhibit_resume_with_guard(&guard),
            Err(ResumeInterlockError::Unregistered)
        ));
        cleanup.bind_notifier(&stopped).unwrap();
        let terminal = stopped.terminal_cleanup();
        let (mut hold, recovery) = native.inhibit_resume_with_guard(&guard).unwrap();
        assert_eq!(hold.state(), ResumeInterlockState::Active);
        assert_eq!(recovery.state(), ResumeInterlockState::Active);
        assert_inhibited(
            earlier.resume(None),
            "Native alias captured before registration",
        );
        assert_inhibited(alias(&stopped).syscall(None), "original explicit alias");
        assert_inhibited(alias(&native).detach(None), "Native alias detach");
        assert_initial_stop(&stopped, &terminal);
        hold.release().unwrap();
        assert_eq!(recovery.state(), ResumeInterlockState::Released);
        finish_child(pid, stopped, cleanup).await;
        emit_completion_marker(MARKER);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn guarded_native_interlock_refuses_wrong_controller_and_unregistered_generation() {
        const NAME: &str =
            "guarded_native_interlock_refuses_wrong_controller_and_unregistered_generation";
        const MARKER: &str = "ACTUAL_GUARDED_NATIVE_INTERLOCK_AUTHORITY_REFUSALS_EXERCISED";
        if run_outer(NAME, MARKER) {
            return;
        }
        let (pid, stopped, mut cleanup) = spawn_child(false);
        let native = Stopped::try_new_current_unchecked(pid.into()).unwrap();
        let guard = native.generation().ptracer_thread_guard().unwrap();
        cleanup.bind_notifier(&stopped).unwrap();
        let terminal = stopped.terminal_cleanup();
        assert!(matches!(
            stopped.inhibit_resume_with_guard(&guard),
            Err(ResumeInterlockError::UnsupportedToken)
        ));
        let foreign = alias(&native);
        let original_guard = guard.clone();
        thread::spawn(move || {
            assert!(matches!(
                foreign.inhibit_resume_with_guard(&original_guard),
                Err(ResumeInterlockError::WrongOwner)
            ));
            // A newly authenticated host identity still grants no attachment
            // to this tracee: its actual TracerPid belongs to the original host.
            let wrong_controller = foreign.generation().ptracer_thread_guard().unwrap();
            assert!(matches!(
                foreign.inhibit_resume_with_guard(&wrong_controller),
                Err(ResumeInterlockError::WrongOwner)
            ));
        })
        .join()
        .unwrap();
        // Carry the real retained target identity through a different Event.
        // It was never the registered authority and must not get a second gate.
        let separate = EventHandle::with_identity(Arc::clone(native.1.event().identity().unwrap()));
        let impostor = Stopped::from_token(pid.into(), TraceeToken::from_event(separate));
        assert!(matches!(
            impostor.inhibit_resume_with_guard(&guard),
            Err(ResumeInterlockError::IdentityChanged)
        ));
        assert!(
            native
                .1
                .event()
                .event()
                .terminal_reaping
                .read()
                .interlock
                .is_none()
        );
        assert_initial_stop(&stopped, &terminal);
        let (mut hold, _) = native.inhibit_resume_with_guard(&guard).unwrap();
        hold.release().unwrap();
        finish_child(pid, stopped, cleanup).await;
        emit_completion_marker(MARKER);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn guarded_native_drivers_retain_abandoned_custody_across_foreign_threads() {
        const NAME: &str = "guarded_native_drivers_retain_abandoned_custody_across_foreign_threads";
        const MARKER: &str = "ACTUAL_GUARDED_NATIVE_INTERLOCK_RECOVERY_EXERCISED";
        if run_outer(NAME, MARKER) {
            return;
        }
        let (pid, stopped, mut cleanup) = spawn_child(false);
        let native = Stopped::try_new_current_unchecked(pid.into()).unwrap();
        let guard = native.generation().ptracer_thread_guard().unwrap();
        cleanup.bind_notifier(&stopped).unwrap();
        let terminal = stopped.terminal_cleanup();
        let (mut hold, mut recovery) = native.inhibit_resume_with_guard(&guard).unwrap();
        let (hold, recovery) = thread::spawn(move || {
            assert_eq!(hold.release(), Err(ResumeInterlockError::WrongOwner));
            assert_eq!(recovery.release(), Err(ResumeInterlockError::WrongOwner));
            assert_eq!(hold.state(), ResumeInterlockState::Active);
            assert_eq!(recovery.state(), ResumeInterlockState::Active);
            (hold, recovery)
        })
        .join()
        .unwrap();
        // Cancellation may drop the Send primary on a different host. The
        // supervisor's separately retained recovery still owns the closed gate.
        thread::spawn(move || drop(hold)).join().unwrap();
        assert_eq!(recovery.state(), ResumeInterlockState::Abandoned);
        assert_inhibited(alias(&native).resume(None), "abandoned Native driver");
        assert!(matches!(
            native.inhibit_resume_with_guard(&guard),
            Err(ResumeInterlockError::AlreadyHeld)
        ));
        let mut recovery = thread::spawn(move || {
            let mut recovery = recovery;
            assert_eq!(recovery.release(), Err(ResumeInterlockError::WrongOwner));
            assert_eq!(recovery.state(), ResumeInterlockState::Abandoned);
            recovery
        })
        .join()
        .unwrap();
        assert_initial_stop(&stopped, &terminal);
        recovery.release().unwrap();
        let (mut next, _) = native.inhibit_resume_with_guard(&guard).unwrap();
        assert_eq!(
            recovery.release(),
            Err(ResumeInterlockError::AlreadyReleased)
        );
        assert_eq!(next.state(), ResumeInterlockState::Active);
        assert_inhibited(
            alias(&native).resume(None),
            "new hold after old recovery release",
        );
        next.release().unwrap();
        finish_child(pid, stopped, cleanup).await;
        emit_completion_marker(MARKER);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn copied_stops_refuse_every_execution_family_until_release() {
        const NAME: &str = "copied_stops_refuse_every_execution_family_until_release";
        const MARKER: &str = "ACTUAL_RESUME_INTERLOCK_TRANSITIONS_EXERCISED";
        if run_outer(NAME, MARKER) {
            return;
        }
        let (pid, stopped, mut cleanup) = spawn_child(false);
        cleanup.bind_notifier(&stopped).unwrap();
        let terminal = stopped.terminal_cleanup();
        let (mut hold, recovery) = stopped.inhibit_resume().unwrap();
        assert_eq!(hold.state(), ResumeInterlockState::Active);
        assert_eq!(recovery.state(), ResumeInterlockState::Active);
        assert!(matches!(
            stopped.inhibit_resume(),
            Err(ResumeInterlockError::AlreadyHeld)
        ));

        // The contract prevents execution, not register writes. Keep the
        // ordinary flush placement observable: a refused resume still flushes
        // dirty registers, and a kernel reread sees that exact value.
        let original_regs = stopped.getregs().unwrap();
        let mut changed_regs = original_regs;
        let changed_scratch = regs_scratch(&original_regs) ^ 0x1234;
        regs_scratch_set(&mut changed_regs, changed_scratch);
        let writes_before = regs_kernel_writes(&stopped);
        stopped.setregs(&changed_regs).unwrap();
        assert_eq!(regs_kernel_writes(&stopped), writes_before);
        assert_inhibited(alias(&stopped).resume(None), "dirty-register resume");
        assert_eq!(regs_kernel_writes(&stopped), writes_before + 1);
        stopped.1.event().invalidate_regs();
        assert_eq!(regs_scratch(&stopped.getregs().unwrap()), changed_scratch);
        assert_initial_stop(&stopped, &terminal);
        stopped.setregs(&original_regs).unwrap();

        type TransitionFn = fn(Stopped) -> Result<Running, Error>;
        let routes: &[(&str, TransitionFn)] = &[
            ("resume", |s| s.resume(None)),
            ("resume_raw", |s| s.resume_raw(0)),
            ("syscall", |s| s.syscall(None)),
            ("syscall_raw", |s| s.syscall_raw(0)),
            ("step", |s| s.step(None)),
            ("step_raw", |s| s.step_raw(0)),
            ("listen", Stopped::listen),
            ("detach", |s| s.detach(None)),
            ("detach_raw", |s| s.detach_raw(0)),
        ];
        let detach_before = detach_epoch(stopped.pid());
        for &(name, transition) in routes {
            assert_inhibited(transition(alias(&stopped)), name);
            assert_initial_stop(&stopped, &terminal);
        }
        #[cfg(target_arch = "x86_64")]
        assert_inhibited(alias(&stopped).block_step(), "block_step");
        #[cfg(target_arch = "aarch64")]
        assert_inhibited(alias(&stopped).sysemu_step_raw(0), "sysemu_step_raw");

        let transitions = [
            crate::Transition::Cont(0),
            crate::Transition::Syscall(0),
            crate::Transition::Step(0),
            #[cfg(target_arch = "x86_64")]
            crate::Transition::BlockStep,
            #[cfg(target_arch = "aarch64")]
            crate::Transition::SysemuStep(0),
        ];
        for transition in transitions {
            assert_inhibited(
                alias(&stopped).transition_unless_left_for_exit(transition),
                "transition_unless_left_for_exit",
            );
            assert_initial_stop(&stopped, &terminal);
        }

        type RetainingFn = fn(Stopped) -> Result<Running, (Stopped, Errno)>;
        let retaining: &[(&str, RetainingFn)] = &[
            ("resume_retaining", |s| s.resume_retaining(None)),
            ("syscall_retaining", |s| s.syscall_retaining(None)),
            ("syscall_raw_retaining", |s| s.syscall_raw_retaining(0)),
            ("detach_retaining", |s| s.detach_retaining(None)),
        ];
        for &(name, transition) in retaining {
            let (retained, error) = transition(alias(&stopped)).expect_err(name);
            assert_eq!(error, Errno::EBUSY, "{name}");
            assert_eq!(retained, stopped, "{name} replaced the owner");
            assert_eq!(retained.generation(), stopped.generation());
            assert_initial_stop(&retained, &terminal);
        }
        assert_eq!(detach_epoch(stopped.pid()), detach_before);

        // A constructor facade resolves to the already registered Event even
        // though its generic token cannot itself acquire an interlock.
        let generic = Stopped::new_unchecked(pid.into());
        assert_eq!(generic.generation(), stopped.generation());
        assert_inhibited(generic.resume(None), "registered generic facade");
        assert_initial_stop(&stopped, &terminal);
        hold.release().unwrap();
        assert_eq!(hold.state(), ResumeInterlockState::Released);
        assert_eq!(recovery.state(), ResumeInterlockState::Released);
        finish_child(pid, stopped, cleanup).await;
        emit_completion_marker(MARKER);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn abandonment_requires_recovery_and_old_release_cannot_open_new_hold() {
        const NAME: &str = "abandonment_requires_recovery_and_old_release_cannot_open_new_hold";
        const MARKER: &str = "ACTUAL_RESUME_INTERLOCK_ABANDONMENT_EXERCISED";
        if run_outer(NAME, MARKER) {
            return;
        }
        let (pid, stopped, mut cleanup) = spawn_child(false);
        cleanup.bind_notifier(&stopped).unwrap();
        let terminal = stopped.terminal_cleanup();
        let (hold, mut recovery) = stopped.inhibit_resume().unwrap();
        drop(hold);
        assert_eq!(recovery.state(), ResumeInterlockState::Abandoned);
        assert_inhibited(alias(&stopped).resume(None), "abandoned hold");
        assert_initial_stop(&stopped, &terminal);
        assert!(matches!(
            stopped.inhibit_resume(),
            Err(ResumeInterlockError::AlreadyHeld)
        ));
        recovery.release().unwrap();
        assert_eq!(recovery.state(), ResumeInterlockState::Released);
        let (mut next, next_recovery) = stopped.inhibit_resume().unwrap();
        assert_eq!(
            recovery.release(),
            Err(ResumeInterlockError::AlreadyReleased)
        );
        assert_eq!(next.state(), ResumeInterlockState::Active);
        assert_eq!(next_recovery.state(), ResumeInterlockState::Active);
        assert_inhibited(
            alias(&stopped).resume(None),
            "later hold after stale release",
        );
        next.release().unwrap();
        finish_child(pid, stopped, cleanup).await;
        emit_completion_marker(MARKER);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn acquisition_requires_registration_and_the_original_ptracer_token() {
        const NAME: &str = "acquisition_requires_registration_and_the_original_ptracer_token";
        const MARKER: &str = "ACTUAL_RESUME_INTERLOCK_AUTHORITY_REFUSALS_EXERCISED";
        if run_outer(NAME, MARKER) {
            return;
        }
        let (pid, stopped, mut cleanup) = spawn_child(false);
        assert!(matches!(
            stopped.inhibit_resume(),
            Err(ResumeInterlockError::Unregistered)
        ));
        let unbound = Stopped::from_token(pid.into(), TraceeToken::new());
        assert!(matches!(
            unbound.inhibit_resume(),
            Err(ResumeInterlockError::UnsupportedToken)
        ));
        cleanup.bind_notifier(&stopped).unwrap();
        let generic = Stopped::new_unchecked(pid.into());
        assert!(matches!(
            generic.inhibit_resume(),
            Err(ResumeInterlockError::UnsupportedToken)
        ));
        let foreign = alias(&stopped);
        thread::spawn(move || {
            assert!(matches!(
                foreign.inhibit_resume(),
                Err(ResumeInterlockError::WrongOwner)
            ));
        })
        .join()
        .expect("foreign-host-thread acquisition assertion");
        let (mut hold, _) = stopped.inhibit_resume().unwrap();
        assert_eq!(hold.state(), ResumeInterlockState::Active);
        hold.release().unwrap();
        finish_child(pid, stopped, cleanup).await;
        emit_completion_marker(MARKER);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fatal_cleanup_preserves_the_real_fifo_until_explicit_release() {
        const NAME: &str = "fatal_cleanup_preserves_the_real_fifo_until_explicit_release";
        const MARKER: &str = "ACTUAL_RESUME_INTERLOCK_FATAL_FIFO_EXERCISED";
        if run_outer(NAME, MARKER) {
            return;
        }
        let (pid, stopped, mut cleanup) = spawn_child(true);
        stopped.setoptions(Options::PTRACE_O_TRACEEXIT).unwrap();
        cleanup.bind_notifier(&stopped).unwrap();
        let terminal = stopped.terminal_cleanup();
        let running = stopped.resume(None).unwrap();
        let reservation = terminal
            .reserve_pending_for_cleanup(TRACEE_WAIT_TIMEOUT)
            .expect("actual SIGTRAP is queued");
        let (queued_stop, event) = reservation.decode().unwrap().assume_stopped();
        assert_eq!(event, crate::Event::Signal(Signal::SIGTRAP));
        assert_eq!(queued_stop.getsiginfo().unwrap().si_signo, libc::SIGTRAP);
        // Keep the actual front for cleanup. No wait or execution request can
        // race this single controller. Capture the explicit token only after
        // the raw status and GETSIGINFO have proved the real physical stop.
        drop(queued_stop);
        drop(reservation);
        let stopped = Stopped::new_unchecked_on_ptracer_thread(pid.into()).unwrap();
        let (mut hold, recovery) = stopped.inhibit_resume().unwrap();
        let before = terminal.queued_raw_statuses();
        assert_eq!(before, [(libc::SIGTRAP << 8) | 0x7f]);
        terminal.request_sigkill().unwrap();
        let deadline = Instant::now() + TRACEE_WAIT_TIMEOUT;
        while !terminal.exit_stop_observed() {
            assert!(
                Instant::now() < deadline,
                "actual fatal EXIT was not observed"
            );
            thread::sleep(SUBPROCESS_POLL_INTERVAL);
        }
        assert_eq!(terminal.queued_raw_statuses(), before);
        assert_eq!(hold.state(), ResumeInterlockState::Active);
        assert_inhibited(
            alias(&stopped).resume(None),
            "fatal supersession of held stop",
        );
        assert!(matches!(
            terminal.wait_after_sigkill(),
            Err(Error::ResumeInhibited)
        ));
        assert_eq!(
            terminal.queued_raw_statuses(),
            before,
            "inhibition consumed FIFO ownership"
        );
        assert!(
            !terminal.wait(Duration::ZERO),
            "inhibition fabricated retirement"
        );
        assert_eq!(recovery.state(), ResumeInterlockState::Active);
        hold.release().unwrap();
        terminal.wait_after_sigkill().unwrap();
        let result =
            tokio::time::timeout(TRACEE_WAIT_TIMEOUT, running.wait_owned_on_ptracer_thread())
                .await
                .expect("fatal terminal wait timed out")
                .expect("fatal terminal wait");
        assert_eq!(
            result.assume_exited(),
            (
                pid.into(),
                crate::ExitStatus::Signaled(Signal::SIGKILL, false)
            )
        );
        assert!(terminal.wait(TRACEE_WAIT_TIMEOUT));
        assert!(terminal.pending_is_empty());
        assert!(pidfd_exited(&cleanup.pidfd).unwrap());
        cleanup.disarm();
        emit_completion_marker(MARKER);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn actual_retirement_closes_the_generation_without_implicit_release() {
        const NAME: &str = "actual_retirement_closes_the_generation_without_implicit_release";
        const MARKER: &str = "ACTUAL_RESUME_INTERLOCK_RETIREMENT_EXERCISED";
        if run_outer(NAME, MARKER) {
            return;
        }
        // No TRACEEXIT: Linux can kill and reap this task without any resume
        // request. The interlock must not pretend to freeze that lifecycle.
        let (pid, stopped, mut cleanup) = spawn_child(false);
        cleanup.bind_notifier(&stopped).unwrap();
        let terminal = stopped.terminal_cleanup();
        let stale = alias(&stopped);
        let (mut hold, recovery) = stopped.inhibit_resume().unwrap();
        terminal.request_sigkill().unwrap();
        let result =
            tokio::time::timeout(TRACEE_WAIT_TIMEOUT, stopped.wait_owned_on_ptracer_thread())
                .await
                .expect("actual retirement wait timed out")
                .expect("actual retirement wait");
        assert_eq!(
            result.assume_exited(),
            (
                pid.into(),
                crate::ExitStatus::Signaled(Signal::SIGKILL, false)
            )
        );
        assert!(terminal.wait(TRACEE_WAIT_TIMEOUT));
        assert!(pidfd_exited(&cleanup.pidfd).unwrap());
        assert_eq!(hold.state(), ResumeInterlockState::Retired);
        assert_eq!(recovery.state(), ResumeInterlockState::Retired);
        assert!(matches!(stale.resume(None), Err(Error::Died(_))));
        // Reaping left the same interlock record present. Only this explicit
        // operation changes its diagnostic state to Released.
        hold.release().unwrap();
        assert_eq!(hold.state(), ResumeInterlockState::Released);
        assert_eq!(recovery.state(), ResumeInterlockState::Released);
        cleanup.disarm();
        emit_completion_marker(MARKER);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn installation_orders_after_requests_and_adoption_preserves_inhibition() {
        const NAME: &str = "installation_orders_after_requests_and_adoption_preserves_inhibition";
        const MARKER: &str = "ACTUAL_RESUME_INTERLOCK_AUTHORITY_ORDER_EXERCISED";
        if run_outer(NAME, MARKER) {
            return;
        }
        let (pid, stopped, mut cleanup) = spawn_child(false);
        cleanup.bind_notifier(&stopped).unwrap();
        let original = stopped.1.event().clone();
        let request_event = original.clone();
        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let (left_tx, left_rx) = mpsc::sync_channel(1);
        let request = thread::spawn(move || {
            // Exercise the same gate an in-flight numeric request retains,
            // without issuing ptrace from a foreign host owner.
            let held = request_event.hold_tid().unwrap();
            assert!(!held.execution_inhibited());
            entered_tx.send(()).unwrap();
            let deadline = Instant::now() + TRACEE_WAIT_TIMEOUT;
            while request_event.event().terminal_reaping.try_read().is_some() {
                assert!(
                    Instant::now() < deadline,
                    "installer did not reach exclusive gate"
                );
                thread::yield_now();
            }
            // parking_lot's fair writer admission proves the installer is
            // queued, not merely that a host-time delay elapsed.
            assert!(!held.execution_inhibited());
            drop(held);
            left_tx.send(()).unwrap();
        });
        entered_rx.recv_timeout(TRACEE_WAIT_TIMEOUT).unwrap();
        let (hold, mut recovery) = stopped.inhibit_resume().unwrap();
        left_rx.recv_timeout(TRACEE_WAIT_TIMEOUT).unwrap();
        request.join().unwrap();
        assert_eq!(hold.state(), ResumeInterlockState::Active);

        // A private authority-redirect request on this real retained identity
        // must refuse; this does not pretend the alternate Event is registered
        // or that Linux reused the TID. Adoption in the other direction may
        // join an already inhibited authority and must inherit its gate.
        let alternate = EventHandle::with_identity(Arc::clone(original.identity().unwrap()));
        assert_eq!(original.adopt_authoritative(&alternate), Err(Errno::EBUSY));
        assert!(Arc::ptr_eq(original.event(), stopped.1.event().event()));
        alternate.adopt_authoritative(&original).unwrap();
        assert!(Arc::ptr_eq(alternate.event(), original.event()));
        let joined = Stopped::from_token(pid.into(), TraceeToken::from_event(alternate));
        assert_inhibited(joined.resume(None), "facade joining inhibited authority");
        drop(hold);
        assert_eq!(recovery.state(), ResumeInterlockState::Abandoned);
        let fresh = EventHandle::with_identity(Arc::clone(original.identity().unwrap()));
        assert_eq!(original.adopt_authoritative(&fresh), Err(Errno::EBUSY));
        assert_inhibited(alias(&stopped).resume(None), "abandoned authority");
        recovery.release().unwrap();
        finish_child(pid, stopped, cleanup).await;
        emit_completion_marker(MARKER);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn cancelled_sync_raw_resume_keeps_the_actual_queued_stop() {
        const NAME: &str = "cancelled_sync_raw_resume_keeps_the_actual_queued_stop";
        const MARKER: &str = "ACTUAL_RESUME_INTERLOCK_CANCELLED_RAW_RESUME_EXERCISED";
        if run_outer(NAME, MARKER) {
            return;
        }
        let (pid, stopped, mut cleanup) = spawn_child(true);
        cleanup.bind_notifier(&stopped).unwrap();
        let terminal = stopped.terminal_cleanup();
        let running = stopped.resume(None).unwrap();
        let reservation = terminal
            .reserve_pending_for_cleanup(TRACEE_WAIT_TIMEOUT)
            .unwrap();
        let (actual, event) = reservation.decode().unwrap().assume_stopped();
        assert_eq!(event, crate::Event::Signal(Signal::SIGTRAP));
        assert_eq!(actual.getsiginfo().unwrap().si_signo, libc::SIGTRAP);
        drop(actual);
        drop(reservation);
        let stopped = Stopped::new_unchecked_on_ptracer_thread(pid.into()).unwrap();
        let (mut hold, _) = stopped.inhibit_resume().unwrap();
        let before = terminal.queued_raw_statuses();
        assert_eq!(before, [(libc::SIGTRAP << 8) | 0x7f]);
        // Direct coverage of cancellation's private raw-cont route. Its caller
        // has already rolled its reservation back, exactly as above; no test
        // cancellation flag or fabricated kernel status is required here.
        assert!(matches!(
            resume_cancelled_sync_status(pid.into(), before[0], &terminal.event),
            Err(Error::ResumeInhibited)
        ));
        assert_eq!(terminal.queued_raw_statuses(), before);
        assert_eq!(stopped.getsiginfo().unwrap().si_signo, libc::SIGTRAP);
        assert!(!terminal.wait(Duration::ZERO));
        hold.release().unwrap();
        terminal
            .reserve_pending_for_cleanup(Duration::ZERO)
            .unwrap()
            .commit();
        resume_cancelled_sync_status(pid.into(), before[0], &terminal.event).unwrap();
        let result =
            tokio::time::timeout(TRACEE_WAIT_TIMEOUT, running.wait_owned_on_ptracer_thread())
                .await
                .expect("raw-cont terminal wait timed out")
                .expect("raw-cont terminal wait");
        assert_eq!(
            result.assume_exited(),
            (pid.into(), crate::ExitStatus::Exited(42))
        );
        assert!(terminal.wait(TRACEE_WAIT_TIMEOUT));
        assert!(terminal.pending_is_empty());
        cleanup.disarm();
        emit_completion_marker(MARKER);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn real_nonleader_exec_preserves_the_held_leader_event() {
        const NAME: &str = "real_nonleader_exec_preserves_the_held_leader_event";
        const MARKER: &str = "ACTUAL_RESUME_INTERLOCK_NONLEADER_EXEC_EXERCISED";
        if run_outer(NAME, MARKER) {
            return;
        }
        let root = match unsafe { fork() }.unwrap() {
            ForkResult::Parent { child } => child,
            ForkResult::Child => {
                crate::traceme_and_stop().unwrap();
                spawn_exec_true_thread_in_fork_child();
                loop {
                    unsafe { libc::pause() };
                }
            }
        };
        // Exercise actual legacy nonleader authority as well as the leader's
        // exec-stable Event. The fixture remains real; only PIDFD_THREAD open
        // takes its existing old-kernel fallback.
        let _legacy = LegacyThreadGroup::new(root);
        let mut root_cleanup = TraceeCleanupGuard::new(root).unwrap();
        let stopped = stopped_tracee_bounded(root, |pid| {
            Stopped::new_unchecked_on_ptracer_thread(pid).unwrap()
        })
        .unwrap();
        // Deliberately omit TRACEEXIT: de_thread must be able to replace the
        // stopped leader without any resume of that leader by the tracer.
        stopped
            .setoptions(
                Options::PTRACE_O_TRACECLONE
                    | Options::PTRACE_O_TRACEEXEC
                    | Options::PTRACE_O_EXITKILL,
            )
            .unwrap();
        root_cleanup.bind_notifier(&stopped).unwrap();
        let terminal = stopped.terminal_cleanup();
        let wait = tokio::time::timeout(
            TRACEE_WAIT_TIMEOUT,
            stopped.resume(None).unwrap().wait_owned_on_ptracer_thread(),
        )
        .await
        .unwrap()
        .unwrap();
        let (leader, crate::Event::NewChild(crate::ChildOp::Clone, child)) = wait.assume_stopped()
        else {
            panic!("missing actual pthread clone stop");
        };
        let former = child.pid();
        assert_ne!(former, root.into());
        let mut child_cleanup = legacy_child_cleanup(&child);
        let child_terminal = child.terminal_cleanup();
        let (child, event) =
            tokio::time::timeout(TRACEE_WAIT_TIMEOUT, child.wait_owned_on_ptracer_thread())
                .await
                .unwrap()
                .unwrap()
                .assume_stopped();
        assert_eq!(event, crate::Event::Signal(Signal::SIGSTOP));

        let (mut child_hold, _) = child.inhibit_resume().unwrap();
        let child_event = child.1.event().clone();
        assert!(matches!(
            child_event.identity().unwrap().pidfd,
            ThreadHandle::Procfs { .. }
        ));
        let reconnected = child_event.reconnect_attachment(former);
        assert!(Arc::ptr_eq(reconnected.event(), child_event.event()));
        let reconnect_alias = Stopped::from_token(former, TraceeToken::from_event(reconnected));
        assert_inhibited(
            reconnect_alias.resume(None),
            "legacy reconnect retains active hold",
        );
        child_hold.release().unwrap();

        let stale_leader = alias(&leader);
        let (hold, mut recovery) = leader.inhibit_resume().unwrap();
        drop(hold);
        assert_eq!(recovery.state(), ResumeInterlockState::Abandoned);
        let former_running = child.resume(None).unwrap();
        let next = tokio::time::timeout(TRACEE_WAIT_TIMEOUT, leader.wait_owned_on_ptracer_thread())
            .await
            .expect("nonleader exec did not supersede held leader")
            .expect("actual nonleader exec wait");
        let (replacement, crate::Event::Exec(actual_former)) = next.assume_stopped() else {
            panic!("missing actual replacement-image exec stop");
        };
        assert_eq!(actual_former, former);
        assert_eq!(replacement.pid(), root.into());
        assert!(replacement.terminal_cleanup().same_generation(&terminal));
        assert_eq!(recovery.state(), ResumeInterlockState::Abandoned);
        assert_inhibited(
            stale_leader.resume(None),
            "old facade after actual nonleader exec",
        );
        assert_inhibited(
            alias(&replacement).resume(None),
            "replacement image before recovery",
        );
        assert!(!terminal.wait(Duration::ZERO));
        recovery.release().unwrap();
        let final_wait = tokio::time::timeout(
            TRACEE_WAIT_TIMEOUT,
            replacement
                .resume(None)
                .unwrap()
                .wait_owned_on_ptracer_thread(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            final_wait.assume_exited(),
            (root.into(), crate::ExitStatus::Exited(0))
        );
        assert!(matches!(
            tokio::time::timeout(
                TRACEE_WAIT_TIMEOUT,
                former_running.wait_owned_on_ptracer_thread()
            )
            .await
            .unwrap(),
            Err(OwnedWaitError::Errno(Errno::ECHILD))
        ));
        assert!(terminal.wait(TRACEE_WAIT_TIMEOUT));
        assert!(child_terminal.wait(TRACEE_WAIT_TIMEOUT));
        root_cleanup.disarm();
        child_cleanup.disarm(); // Actual Exec transferred the member into the reaped leader.
        emit_completion_marker(MARKER);
    }
}
