/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

#[test]
fn explicit_ptracer_namespace_guard_requires_complete_original_self_field() {
    require_aligned_proc_pid_namespace().unwrap();
    let tid = super::Pid::from_raw(123);
    // A kernel with PID namespaces, where only a missing NSpid line asks.
    let pid_namespaces = || Ok(true);
    assert_eq!(
        aligned_proc_pid_namespace(b"Name:\t\xff-name\nNSpid:\t123\n", tid, pid_namespaces),
        Ok(())
    );
    assert_eq!(
        aligned_proc_pid_namespace(b"NSpid:\t123 1\n", tid, pid_namespaces),
        Err(Errno::EXDEV)
    );
    assert_eq!(
        aligned_proc_pid_namespace(b"NSpid:\t456\n", tid, pid_namespaces),
        Err(Errno::EXDEV)
    );
    assert_eq!(
        aligned_proc_pid_namespace(b"NSpid:\t123", tid, pid_namespaces),
        Err(Errno::EOPNOTSUPP)
    );
    assert_eq!(
        aligned_proc_pid_namespace(b"NSpid:\t123 ", tid, pid_namespaces),
        Err(Errno::EOPNOTSUPP)
    );
    let mut large = b"Name:\tlarge-groups\nGroups:\t".to_vec();
    for _ in 0..65536 {
        large.extend_from_slice(b"4294967294 ");
    }
    large.extend_from_slice(b"\nNSpid:\t123\n");
    assert!(large.len() < 1024 * 1024);
    assert_eq!(
        aligned_proc_pid_namespace(&large, tid, pid_namespaces),
        Ok(())
    );
}

#[test]
#[cfg(not(sanitized))]
fn explicit_ptracer_namespace_guard_refuses_inherited_outer_proc() {
    const NAME: &str = "explicit_ptracer_namespace_guard_refuses_inherited_outer_proc";
    const INNER: &str = "SAFEPTRACE_PROC_NAMESPACE_GUARD_INNER";
    const MARKER: &str = "ACTUAL_EXPLICIT_PTRACER_PROC_NAMESPACE_GUARD_EXERCISED";
    if env::var_os(INNER).is_none() {
        let output =
            run_exact_in_pid_namespace_bounded(&format!("notifier::test::{NAME}"), &[(INNER, "1")]);
        match classify_exact_reuse_output(
            output.as_ref(),
            MARKER,
            "PROC_NAMESPACE_GUARD_UNAVAILABLE",
        )
        .unwrap()
        {
            ExactReuseOutcome::Exercised => emit_completion_marker(MARKER),
            ExactReuseOutcome::Unavailable => println!("PROC_NAMESPACE_GUARD_UNAVAILABLE"),
        }
        return;
    }
    require_aligned_proc_pid_namespace().unwrap();
    assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWPID) }, 0);
    let child = match unsafe { fork() }.unwrap() {
        ForkResult::Parent { child } => child,
        ForkResult::Child => {
            let tid = super::Pid::from(nix::unistd::gettid());
            assert_eq!(tid.as_raw(), 1);
            // The inherited proc mount still names the outer namespace.
            // Both the exact target capture and host anchor must refuse it
            // before opening a numeric proc target or sending any signal.
            assert_eq!(require_aligned_proc_pid_namespace(), Err(Errno::EXDEV));
            assert_eq!(
                Running::new_on_ptracer_thread(tid).unwrap_err(),
                Errno::EXDEV
            );
            assert_eq!(
                LegacyWaitOwner::capture_current().unwrap_err(),
                Errno::EXDEV
            );
            let exact_self = pidfd_open_with_flags(tid, 0).unwrap();
            assert_eq!(descriptor_is_live(exact_self.as_raw_fd()), Ok(true));
            unsafe { libc::_exit(0) };
        }
    };
    let status = waitpid_status_bounded(child, 0, TRACEE_WAIT_TIMEOUT).unwrap();
    assert!(libc::WIFEXITED(status));
    assert_eq!(libc::WEXITSTATUS(status), 0);
    emit_completion_marker(MARKER);
}

#[tokio::test(flavor = "current_thread")]
#[cfg(not(sanitized))]
async fn explicit_ptracer_drivers_retain_authority_after_foreign_polls() {
    const MARKER: &str = "ACTUAL_EXPLICIT_PTRACER_DRIVER_RECOVERY_EXERCISED";
    if run_legacy_test_outer_with_outcome(
        "explicit_ptracer_drivers_retain_authority_after_foreign_polls",
        Some(MARKER),
    ) {
        return;
    }
    for forced in [false, true] {
        let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
        let _force = forced.then(|| LegacyThreadGroup::new(root));
        let running =
            Running::seize_on_ptracer_thread(tid.into(), legacy_thread_options()).unwrap();
        let terminal = running.terminal_cleanup();
        let native = terminal.has_thread_pidfd().unwrap();
        if forced {
            assert!(!native);
            let before = terminal.registration_error();
            assert_eq!(
                EventHandle::current_or_new(tid.into()).unwrap_err(),
                Errno::EINVAL
            );
            assert_eq!(
                NOTIFIER.event(tid.into(), running.1.event()).unwrap_err(),
                Errno::EINVAL
            );
            assert_eq!(terminal.registration_error(), before);
        }
        running.interrupt().unwrap();
        let mut driver = running.wait_owned_on_ptracer_thread().into_driver();
        driver = thread::spawn(move || {
            let waker = futures::task::noop_waker();
            assert!(matches!(
                driver.poll_on_ptracer_thread(&mut Context::from_waker(&waker)),
                Poll::Ready(Err(OwnedWaitError::Errno(Errno::EPERM)))
            ));
            driver
        })
        .join()
        .unwrap();
        let (stopped, event) = tokio::time::timeout(
            TRACEE_WAIT_TIMEOUT,
            futures::future::poll_fn(|cx| driver.poll_on_ptracer_thread(cx)),
        )
        .await
        .unwrap()
        .unwrap()
        .assume_stopped();
        assert_eq!(event, crate::Event::Stop);
        assert_eq!(stopped.pid(), tid.into());
        assert!(matches!(
            driver.poll_on_ptracer_thread(&mut Context::from_waker(&futures::task::noop_waker())),
            Poll::Ready(Err(OwnedWaitError::Completed))
        ));

        let mut exit = stopped.exit_event_on_ptracer_thread().into_driver();
        let running = stopped.resume(None).unwrap();
        assert_eq!(
            unsafe { libc::write(release.as_raw_fd(), b"x".as_ptr().cast(), 1) },
            1
        );
        exit = thread::spawn(move || {
            let waker = futures::task::noop_waker();
            assert!(matches!(
                exit.poll_on_ptracer_thread(&mut Context::from_waker(&waker)),
                Poll::Ready(Err(Error::Errno(Errno::EPERM)))
            ));
            exit
        })
        .join()
        .unwrap();
        let stopped = tokio::time::timeout(
            TRACEE_WAIT_TIMEOUT,
            futures::future::poll_fn(|cx| exit.poll_on_ptracer_thread(cx)),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(stopped.getevent().unwrap(), 23 << 8);
        drop(running);
        let mut final_wait = stopped
            .resume(None)
            .unwrap()
            .wait_owned_on_ptracer_thread()
            .into_driver();
        final_wait = thread::spawn(move || {
            let waker = futures::task::noop_waker();
            assert!(matches!(
                final_wait.poll_on_ptracer_thread(&mut Context::from_waker(&waker)),
                Poll::Ready(Err(OwnedWaitError::Errno(Errno::EPERM)))
            ));
            final_wait
        })
        .join()
        .unwrap();
        assert!(matches!(
            tokio::time::timeout(TRACEE_WAIT_TIMEOUT,
                futures::future::poll_fn(|cx| final_wait.poll_on_ptracer_thread(cx)),
            ).await.unwrap().unwrap(),
            Wait::Exited(pid, crate::ExitStatus::Exited(23)) if pid == tid.into()
        ));
        assert!(terminal.wait(TRACEE_WAIT_TIMEOUT));
        assert_eq!(
            terminal.observed_exit_status(),
            Ok(Some(crate::ExitStatus::Exited(23)))
        );
        assert!(matches!(
            exit.poll_on_ptracer_thread(&mut Context::from_waker(&futures::task::noop_waker())),
            Poll::Ready(Err(Error::Errno(Errno::EALREADY | Errno::ECHILD)))
        ));
        legacy_owner_reap_root(root, &mut root_cleanup);
        assert!(!std::path::Path::new(&format!("/proc/{tid}")).exists());
        println!(
            "EXPLICIT_PTRACER_DRIVER_RECOVERY native={native} forced={forced} actual_exit=23 done=true root_reaped=true member_absent=true"
        );
    }
    emit_completion_marker(MARKER);
}

#[test]
#[cfg(not(sanitized))]
fn explicit_ptracer_mode_cannot_recapture_an_unbound_generic_token() {
    let (pid, mut cleanup) = spawn_stopped_process(None).unwrap();
    let _force = LegacyThreadGroup::new(pid);
    let unbound = Running::new(pid.into());
    assert!(unbound.1.event().identity().is_none());
    let mut driver = unbound.wait_owned_on_ptracer_thread().into_driver();
    let waker = futures::task::noop_waker();
    assert!(matches!(
        driver.poll_on_ptracer_thread(&mut Context::from_waker(&waker)),
        Poll::Ready(Err(OwnedWaitError::Errno(Errno::ENODATA)))
    ));
    assert!(
        driver
            .inner
            .inner
            .as_ref()
            .unwrap()
            .token
            .event()
            .identity()
            .is_none()
    );
    let running = Running::new_on_ptracer_thread(pid.into()).unwrap();
    cleanup.bind_running_notifier(&running).unwrap();
    let terminal = running.terminal_cleanup();
    terminal.request_sigkill().unwrap();
    assert!(terminal.wait(TRACEE_WAIT_TIMEOUT));
    cleanup.disarm();
    assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
}

#[tokio::test(flavor = "current_thread")]
#[cfg(all(feature = "memory", not(sanitized)))]
async fn explicit_native_user_write_enforces_original_ptracer_owner() {
    use std::io::IoSlice;

    use reverie_memory::Addr;
    use reverie_memory::AddrMut;
    use reverie_memory::MemoryAccess;
    use reverie_memory::RemoteIoVec;

    if run_legacy_test_outer("explicit_native_user_write_enforces_original_ptracer_owner") {
        return;
    }
    for forced in [false, true] {
        // The child inherits this private mapping before creating its member.
        // Its remote bytes and the parent's unchanged bytes are independent.
        let canary = vec![0x5au8; 32];
        let address = canary.as_ptr() as usize;
        std::hint::black_box(&canary);
        let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
        let _force = forced.then(|| LegacyThreadGroup::new(root));
        let running =
            Running::seize_on_ptracer_thread(tid.into(), legacy_thread_options()).unwrap();
        let terminal = running.terminal_cleanup();
        running.interrupt().unwrap();
        let (mut stopped, event) = running
            .wait_sync_on_ptracer_thread()
            .wait()
            .unwrap()
            .assume_stopped();
        assert_eq!(event, crate::Event::Stop);
        let generation = stopped.generation();
        let native = terminal.has_thread_pidfd().unwrap();
        if forced {
            assert!(!native);
            assert!(matches!(
                stopped.1.event().identity().unwrap().pidfd,
                ThreadHandle::Procfs { .. }
            ));
        }
        let remote = [RemoteIoVec::new(AddrMut::from_raw(address + 12).unwrap(), 8).unwrap()];
        let mut expected = [0x5au8; 32];
        let mut observed = [0u8; 32];
        stopped
            .read_exact(Addr::from_raw(address).unwrap(), &mut observed)
            .unwrap();
        assert_eq!(observed, expected);
        let first = [0x33u8; 8];
        assert_eq!(
            stopped.write_native_user_vectored(tid.as_raw(), &[IoSlice::new(&first)], &remote),
            Ok(8)
        );
        expected[12..20].copy_from_slice(&first);
        stopped
            .read_exact(Addr::from_raw(address).unwrap(), &mut observed)
            .unwrap();
        assert_eq!(observed, expected);
        assert_eq!(canary, [0x5a; 32]);

        stopped = thread::spawn(move || {
            let forbidden = [0x77u8; 8];
            assert_eq!(
                stopped.write_native_user_vectored(
                    tid.as_raw(),
                    &[IoSlice::new(&forbidden)],
                    &remote,
                ),
                Err(Errno::EPERM)
            );
            stopped
        })
        .join()
        .unwrap();
        assert_eq!(stopped.generation(), generation);
        stopped
            .read_exact(Addr::from_raw(address).unwrap(), &mut observed)
            .unwrap();
        assert_eq!(
            observed, expected,
            "foreign native write changed the target"
        );
        assert_eq!(canary, [0x5a; 32]);

        let second = [0x44u8; 8];
        let remote = [RemoteIoVec::new(AddrMut::from_raw(address + 12).unwrap(), 8).unwrap()];
        assert_eq!(
            stopped.write_native_user_vectored(tid.as_raw(), &[IoSlice::new(&second)], &remote),
            Ok(8)
        );
        expected[12..20].copy_from_slice(&second);
        stopped
            .read_exact(Addr::from_raw(address).unwrap(), &mut observed)
            .unwrap();
        assert_eq!(observed, expected);
        assert_eq!(canary, [0x5a; 32]);

        let exit = stopped.exit_event_on_ptracer_thread();
        let running = stopped.resume(None).unwrap();
        assert_eq!(
            unsafe { libc::write(release.as_raw_fd(), b"x".as_ptr().cast(), 1) },
            1
        );
        let stopped = tokio::time::timeout(TRACEE_WAIT_TIMEOUT, exit)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stopped.getevent().unwrap(), 23 << 8);
        drop(running);
        assert!(matches!(
            tokio::time::timeout(
                TRACEE_WAIT_TIMEOUT,
                stopped.resume(None).unwrap().wait_owned_on_ptracer_thread(),
            )
            .await
            .unwrap()
            .unwrap(),
            Wait::Exited(pid, crate::ExitStatus::Exited(23)) if pid == tid.into()
        ));
        assert!(terminal.wait(TRACEE_WAIT_TIMEOUT));
        assert_eq!(
            terminal.observed_exit_status(),
            Ok(Some(crate::ExitStatus::Exited(23)))
        );
        legacy_owner_reap_root(root, &mut root_cleanup);
        assert!(!std::path::Path::new(&format!("/proc/{tid}")).exists());
        println!(
            "NATIVE_USER_WRITE_OWNER forced={forced} native={native} foreign=EPERM canaries_preserved=true owner_recovered=true exit=23 done=true"
        );
    }
}

#[test]
fn explicit_ptracer_interfaces_preserve_portable_auto_trait_contracts() {
    fn send<T: Send>() {}
    fn sync<T: Sync>() {}
    send::<WaitFuture>();
    send::<OwnedWaitFuture>();
    send::<ExitFuture>();
    send::<TerminalCleanup>();
    sync::<TerminalCleanup>();
    send::<PtracerWaitDriver>();
    send::<PtracerExitDriver>();
    send::<PtracerCleanupDriver>();
    send::<PtracerSyncDriver>();

    // Stable negative auto-trait checks: the inferred marker becomes
    // ambiguous if the concrete interface ever acquires the forbidden trait.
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
    macro_rules! local {
        ($ty:ty) => {{
            not_trait!($ty, Send);
            not_trait!($ty, Sync);
        }};
    }
    local!(PtracerOwnedWaitFuture);
    local!(PtracerExitFuture);
    local!(PtracerTerminalCleanup);
    local!(PtracerPendingStatusReservation<'static>);
    local!(PtracerSyncWait);
    not_trait!(PtracerWaitDriver, Future);
    not_trait!(PtracerExitDriver, Future);
    not_trait!(PtracerCleanupDriver, Future);
    not_trait!(PtracerSyncDriver, Future);
}

#[test]
#[cfg(not(sanitized))]
fn explicit_attachment_retains_successful_state_and_exact_capture_refusal() {
    if run_legacy_test_outer(
        "explicit_attachment_retains_successful_state_and_exact_capture_refusal",
    ) {
        return;
    }
    for seize in [false, true] {
        for error in [Errno::EMFILE, Errno::EPERM, Errno::EIO] {
            let (root, tid, _release, mut root_cleanup) = legacy_owner_guest();
            let _force = LegacyThreadGroup::new(root);
            CAPTURE_ERRORS.lock().insert(tid.into(), error);
            let running = if seize {
                Running::seize_on_ptracer_thread(tid.into(), legacy_thread_options()).unwrap()
            } else {
                Running::attach_on_ptracer_thread(tid.into()).unwrap()
            };
            assert_eq!(
                worker_proc_snapshot(tid.into()).unwrap().tracer_pid,
                nix::unistd::gettid().into()
            );
            assert!(running.1.event().identity().is_none());
            let original = running.1.event().clone();
            let terminal = running.terminal_cleanup();
            assert_eq!(terminal.ensure_registered(), Err(error));
            assert_eq!(terminal.registration_error(), Some(error));
            assert_eq!(running.interrupt(), Err(error));
            let mut driver = running.wait_owned_on_ptracer_thread().into_driver();
            let waker = futures::task::noop_waker();
            for _ in 0..2 {
                assert!(matches!(
                    driver.poll_on_ptracer_thread(&mut Context::from_waker(&waker)),
                    Poll::Ready(Err(OwnedWaitError::Errno(actual))) if actual == error
                ));
                assert_eq!(
                    *driver.inner.inner.as_ref().unwrap().token.event(),
                    original
                );
                assert!(original.identity().is_none());
            }
            // The controlled fixture cannot exec or allocate a replacement.
            // Its real parent's already-retained regular pidfd terminates the
            // group; this raw fixture cleanup consumes only this member's
            // genuine owned stops and final SIGKILL report, never a SDK hint.
            pidfd_send_signal(&root_cleanup.pidfd, libc::SIGKILL).unwrap();
            let deadline = Instant::now() + TRACEE_WAIT_TIMEOUT;
            loop {
                assert!(
                    Instant::now() < deadline,
                    "original attachment cleanup deadline"
                );
                let flags = WaitPidFlag::from_bits_retain(
                    WaitPidFlag::WEXITED.bits()
                        | WaitPidFlag::WSTOPPED.bits()
                        | WaitPidFlag::WNOHANG.bits()
                        | libc::__WALL
                        | libc::__WNOTHREAD,
                );
                let Some(status) = waitid::wait_raw(waitid::IdType::Pid(tid), flags).unwrap()
                else {
                    thread::sleep(Duration::from_millis(1));
                    continue;
                };
                if libc::WIFSTOPPED(status) {
                    assert_eq!(
                        unsafe {
                            libc::ptrace(
                                libc::PTRACE_CONT,
                                tid.as_raw(),
                                std::ptr::null_mut::<libc::c_void>(),
                                std::ptr::null_mut::<libc::c_void>(),
                            )
                        },
                        0
                    );
                    continue;
                }
                assert!(libc::WIFSIGNALED(status));
                assert_eq!(libc::WTERMSIG(status), libc::SIGKILL);
                break;
            }
            legacy_owner_reap_root(root, &mut root_cleanup);
            assert!(!std::path::Path::new(&format!("/proc/{tid}")).exists());
        }
    }
}

#[tokio::test(flavor = "current_thread")]
#[cfg(not(sanitized))]
async fn explicit_legacy_cache_admits_real_native_sibling_without_another_owner() {
    const NAME: &str = "explicit_legacy_cache_admits_real_native_sibling_without_another_owner";
    const INNER: &str = "SAFEPTRACE_NATIVE_CACHE_CONTROL_INNER";
    const MARKER: &str = "ACTUAL_NATIVE_CACHE_PROMOTION_EXERCISED";
    const UNAVAILABLE: &str = "NATIVE_THREAD_PIDFD_UNAVAILABLE_FOR_CACHE_CONTROL";
    if env::var_os(INNER).is_none() {
        let output = run_exact_test_bounded(
            &format!("notifier::test::{NAME}"),
            &[(INNER, "1")],
            false,
            EXACT_TEST_SUBPROCESS_TIMEOUT,
        )
        .unwrap();
        match classify_exact_reuse_output(Some(&output.output), MARKER, UNAVAILABLE).unwrap() {
            ExactReuseOutcome::Exercised => emit_completion_marker(MARKER),
            ExactReuseOutcome::Unavailable => println!("{UNAVAILABLE}"),
        }
        assert!(!output.timed_out);
        return;
    }
    let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
    match pidfd_open_with_flags(tid.into(), libc::O_EXCL) {
        Ok(reference) => drop(reference),
        Err(Errno::EINVAL) => {
            legacy_owner_reap_root(root, &mut root_cleanup);
            println!("NATIVE_THREAD_PIDFD_UNAVAILABLE_FOR_CACHE_CONTROL");
            return;
        }
        Err(error) => panic!("native reference acquisition refused: {error}"),
    }
    let force = LegacyThreadGroup::new(root);
    let running = Running::seize_on_ptracer_thread(tid.into(), legacy_thread_options()).unwrap();
    let generation = running.generation();
    let legacy = running.terminal_cleanup();
    assert_eq!(legacy.has_thread_pidfd(), Ok(false));
    assert_eq!(legacy.request_sigstop(), Err(Errno::EOPNOTSUPP));
    running.interrupt().unwrap();
    // A consumes a genuine original stop before admission. Whether it is
    // still in the consumed-producer queue or already in the published FIFO,
    // B must receive that exact report before the one worker waits natively.
    legacy_owner_until(|| {
        running.1.event().try_assist_legacy_wait().unwrap();
        !running
            .1
            .event()
            .event()
            .legacy_wait
            .lock()
            .consumed
            .is_empty()
            || !legacy.queued_raw_statuses().is_empty()
    });
    let pid = super::Pid::from(tid);
    let stopped = thread::spawn(move || {
        let native_reference = pidfd_open_with_flags(pid, libc::O_EXCL).unwrap();
        assert_eq!(descriptor_is_live(native_reference.as_raw_fd()), Ok(true));
        let native = Running::try_new(pid).unwrap();
        let native_terminal = native.terminal_cleanup();
        assert_eq!(native_terminal.has_thread_pidfd(), Ok(true));
        let reservation = native_terminal
            .reserve_pending_for_cleanup(TRACEE_WAIT_TIMEOUT)
            .expect("actual native shared FIFO reservation");
        let (stopped, event) = reservation.decode().unwrap().assume_stopped();
        assert_eq!(event, crate::Event::Stop);
        assert!(native_terminal.same_generation(&stopped.terminal_cleanup()));
        reservation.commit();
        drop(native);
        stopped
    })
    .join()
    .unwrap();
    assert_eq!(
        generation,
        stopped.generation(),
        "mode/view does not change generation identity"
    );
    assert!(legacy.same_generation(&stopped.terminal_cleanup()));
    assert_eq!(legacy.has_thread_pidfd(), Ok(false));
    assert_eq!(legacy.request_sigstop(), Err(Errno::EOPNOTSUPP));
    assert_eq!(SPAWN_WORKER_COUNTS.lock().get(&pid).copied(), Some(1));
    // The new facade retains a real native descriptor, including actual
    // exact-thread SIGSTOP and the existing original siginfo contract.
    let native_terminal = stopped.terminal_cleanup();
    assert_eq!(native_terminal.has_thread_pidfd(), Ok(true));
    native_terminal.request_sigstop().unwrap();
    let native = stopped.resume(None).unwrap();
    let stopped = thread::spawn(move || {
        let (stopped, event) = futures::executor::block_on(native.next_state())
            .unwrap()
            .assume_stopped();
        assert_eq!(event, crate::Event::Signal(Signal::SIGSTOP));
        stopped
    })
    .join()
    .unwrap();
    assert_eq!(stopped.getsiginfo().unwrap().si_signo, libc::SIGSTOP);
    let native = stopped.resume(None).unwrap();
    native.interrupt().unwrap();
    let stopped = thread::spawn(move || {
        let (stopped, event) = futures::executor::block_on(native.next_state())
            .unwrap()
            .assume_stopped();
        assert_eq!(event, crate::Event::Stop);
        stopped
    })
    .join()
    .unwrap();
    let exit = stopped.exit_event();
    let native = stopped.resume(None).unwrap();
    assert_eq!(
        unsafe { libc::write(release.as_raw_fd(), b"x".as_ptr().cast(), 1) },
        1
    );
    let stopped = thread::spawn(move || futures::executor::block_on(exit).unwrap())
        .join()
        .unwrap();
    assert_eq!(stopped.getevent().unwrap(), 23 << 8);
    drop(native);
    let native = stopped.resume(None).unwrap();
    assert!(
        matches!(thread::spawn(move || futures::executor::block_on(native.next_state()).unwrap()).join().unwrap(),
        Wait::Exited(pid, crate::ExitStatus::Exited(23)) if pid == tid.into())
    );
    assert!(native_terminal.wait(TRACEE_WAIT_TIMEOUT));
    assert!(legacy.wait(TRACEE_WAIT_TIMEOUT));
    assert_eq!(
        legacy.observed_exit_status(),
        Ok(Some(crate::ExitStatus::Exited(23)))
    );
    assert_eq!(SPAWN_WORKER_COUNTS.lock().get(&pid).copied(), Some(1));
    drop(force);
    legacy_owner_reap_root(root, &mut root_cleanup);
    assert!(!std::path::Path::new(&format!("/proc/{tid}")).exists());
    emit_completion_marker(MARKER);
}

#[tokio::test(flavor = "current_thread")]
#[cfg(not(sanitized))]
async fn native_capture_before_legacy_open_refusal_keeps_native_wait_authority() {
    const NAME: &str = "native_capture_before_legacy_open_refusal_keeps_native_wait_authority";
    const INNER: &str = "SAFEPTRACE_NATIVE_BEFORE_REFUSAL_INNER";
    const MARKER: &str = "ACTUAL_NATIVE_BEFORE_REFUSAL_EXERCISED";
    const UNAVAILABLE: &str = "NATIVE_THREAD_PIDFD_UNAVAILABLE_FOR_REGISTRATION_CONTROL";
    if env::var_os(INNER).is_none() {
        let output = run_exact_test_bounded(
            &format!("notifier::test::{NAME}"),
            &[(INNER, "1")],
            false,
            EXACT_TEST_SUBPROCESS_TIMEOUT,
        )
        .unwrap();
        match classify_exact_reuse_output(Some(&output.output), MARKER, UNAVAILABLE).unwrap() {
            ExactReuseOutcome::Exercised => emit_completion_marker(MARKER),
            ExactReuseOutcome::Unavailable => println!("{UNAVAILABLE}"),
        }
        assert!(!output.timed_out);
        return;
    }
    for local_registration in [false, true] {
        let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
        let running = match Running::seize(tid.into(), legacy_thread_options()) {
            Ok(running) => running,
            Err(Errno::EINVAL) => {
                legacy_owner_reap_root(root, &mut root_cleanup);
                println!("{UNAVAILABLE}");
                return;
            }
            Err(error) => panic!("original native attachment refused: {error}"),
        };
        let generation = running.generation();
        let original = running.1.event().clone();
        assert!(matches!(
            original.identity().unwrap().pidfd,
            ThreadHandle::Pidfd(_)
        ));
        let force = LegacyThreadGroup::new(root);
        let terminal = if local_registration {
            // Explicit registration may capture a fresh legacy view under
            // this caller's refusal. The already bound native descriptor
            // must remain the worker's exact consuming authority.
            NOTIFIER
                .event_for_policy(tid.into(), &original, WaitPolicy::PtracerThread)
                .unwrap();
            assert!(matches!(
                NOTIFIER
                    .pids
                    .lock()
                    .get(&tid.into())
                    .unwrap()
                    .identity
                    .pidfd,
                ThreadHandle::Pidfd(_)
            ));
            TerminalCleanup::new_unregistered(tid.into(), &running.1)
        } else {
            // A native-bound shared facade preserves the original typed
            // registration EINVAL; it must not silently downgrade to an
            // observer-only worker that the generic waiter cannot progress.
            let terminal = running.terminal_cleanup();
            assert_eq!(terminal.ensure_registered(), Err(Errno::EINVAL));
            assert_eq!(terminal.registration_error(), Some(Errno::EINVAL));
            assert_eq!(
                original.event().worker_state.load(Ordering::Acquire),
                WORKER_NOT_STARTED
            );
            terminal
        };
        assert_eq!(terminal.has_thread_pidfd(), Ok(true));
        running.interrupt().unwrap();
        let owned = running.wait_owned();
        let stopped = thread::spawn(move || {
            let (stopped, event) = futures::executor::block_on(owned).unwrap().assume_stopped();
            assert_eq!(event, crate::Event::Stop);
            stopped
        })
        .join()
        .unwrap();
        assert_eq!(stopped.generation(), generation);
        assert!(terminal.same_generation(&stopped.terminal_cleanup()));
        assert_eq!(terminal.registration_error(), None);
        assert_eq!(
            SPAWN_WORKER_COUNTS.lock().get(&tid.into()).copied(),
            Some(1)
        );
        let exit = stopped.exit_event();
        let running = stopped.resume(None).unwrap();
        assert_eq!(
            unsafe { libc::write(release.as_raw_fd(), b"x".as_ptr().cast(), 1) },
            1
        );
        let stopped = thread::spawn(move || futures::executor::block_on(exit).unwrap())
            .join()
            .unwrap();
        assert_eq!(stopped.getevent().unwrap(), 23 << 8);
        drop(running);
        let running = stopped.resume(None).unwrap();
        assert!(
            matches!(thread::spawn(move || futures::executor::block_on(running.wait_owned()).unwrap()).join().unwrap(),
            Wait::Exited(pid, crate::ExitStatus::Exited(23)) if pid == tid.into())
        );
        assert!(terminal.wait(TRACEE_WAIT_TIMEOUT));
        assert_eq!(
            terminal.observed_exit_status(),
            Ok(Some(crate::ExitStatus::Exited(23)))
        );
        assert_eq!(
            SPAWN_WORKER_COUNTS.lock().get(&tid.into()).copied(),
            Some(1)
        );
        drop(force);
        legacy_owner_reap_root(root, &mut root_cleanup);
        assert!(!std::path::Path::new(&format!("/proc/{tid}")).exists());
    }
    emit_completion_marker(MARKER);
}

#[test]
#[cfg(not(sanitized))]
fn explicit_native_cache_admission_preserves_actual_local_sync_claim() {
    const NAME: &str = "explicit_native_cache_admission_preserves_actual_local_sync_claim";
    const INNER: &str = "SAFEPTRACE_NATIVE_SYNC_CLAIM_INNER";
    const MARKER: &str = "ACTUAL_NATIVE_CACHE_SYNC_ARBITRATION_EXERCISED";
    const UNAVAILABLE: &str = "NATIVE_THREAD_PIDFD_UNAVAILABLE_FOR_SYNC_CONTROL";
    if env::var_os(INNER).is_none() {
        let output = run_exact_test_bounded(
            &format!("notifier::test::{NAME}"),
            &[(INNER, "1")],
            false,
            EXACT_TEST_SUBPROCESS_TIMEOUT,
        )
        .unwrap();
        match classify_exact_reuse_output(Some(&output.output), MARKER, UNAVAILABLE).unwrap() {
            ExactReuseOutcome::Exercised => emit_completion_marker(MARKER),
            ExactReuseOutcome::Unavailable => println!("{UNAVAILABLE}"),
        }
        assert!(!output.timed_out);
        return;
    }
    let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
    match pidfd_open_with_flags(tid.into(), libc::O_EXCL) {
        Ok(reference) => drop(reference),
        Err(Errno::EINVAL) => {
            legacy_owner_reap_root(root, &mut root_cleanup);
            println!("{UNAVAILABLE}");
            return;
        }
        Err(error) => panic!("native sync reference refused: {error}"),
    }
    let force = LegacyThreadGroup::new(root);
    let running = Running::seize_on_ptracer_thread(tid.into(), legacy_thread_options()).unwrap();
    let generation = running.generation();
    let original = running.1.event().clone();
    let legacy = TerminalCleanup::new_unregistered(tid.into(), &running.1);
    running.interrupt().unwrap();
    let claimed = Arc::new(Barrier::new(2));
    let resume = Arc::new(Barrier::new(2));
    SYNC_WAIT_CLAIM_PAUSES.lock().insert(
        tid.into(),
        EventCapturePause {
            captured: claimed.clone(),
            resume: resume.clone(),
        },
    );
    let controller_original = original.clone();
    let controller = thread::spawn(move || {
        claimed.wait();
        assert_eq!(
            controller_original
                .event()
                .wait_owner
                .load(Ordering::Acquire),
            WAIT_OWNER_SYNC
        );
        assert_eq!(
            controller_original
                .event()
                .worker_state
                .load(Ordering::Acquire),
            WORKER_NOT_STARTED
        );
        let native = Running::try_new(tid.into()).unwrap();
        assert_eq!(*native.1.event(), controller_original);
        assert!(matches!(
            native.1.event().identity().unwrap().pidfd,
            ThreadHandle::Pidfd(_)
        ));
        assert_eq!(
            controller_original
                .event()
                .wait_owner
                .load(Ordering::Acquire),
            WAIT_OWNER_SYNC
        );
        assert_eq!(SPAWN_WORKER_COUNTS.lock().get(&tid.into()).copied(), None);
        let observe = WaitPidFlag::from_bits_retain(
            WaitPidFlag::WSTOPPED.bits()
                | WaitPidFlag::WNOHANG.bits()
                | WaitPidFlag::WNOWAIT.bits()
                | libc::__WALL,
        );
        let identity = native.1.event().identity().unwrap();
        legacy_owner_until(|| identity.pidfd.wait_status(observe).unwrap().is_some());
        // Admission retains the same actual synchronous claim; no native
        // worker consumes the report before that owner returns its stop.
        assert_eq!(
            controller_original
                .event()
                .wait_owner
                .load(Ordering::Acquire),
            WAIT_OWNER_SYNC
        );
        assert_eq!(
            controller_original
                .event()
                .worker_state
                .load(Ordering::Acquire),
            WORKER_NOT_STARTED
        );
        resume.wait();
        native
    });
    let mut sync_wait = running.wait_sync_on_ptracer_thread().into_driver();
    let (stopped, event) = sync_wait.wait_on_ptracer_thread().unwrap().assume_stopped();
    assert_eq!(event, crate::Event::Stop);
    assert_eq!(stopped.generation(), generation);
    assert_eq!(
        original.event().wait_owner.load(Ordering::Acquire),
        WAIT_OWNER_NONE
    );
    assert_eq!(SPAWN_WORKER_COUNTS.lock().get(&tid.into()).copied(), None);
    let native = controller.join().unwrap();
    let running = stopped.resume(None).unwrap();
    running.interrupt().unwrap();
    drop(running);
    let stopped = thread::spawn(move || {
        let (stopped, event) = futures::executor::block_on(native.wait_owned())
            .unwrap()
            .assume_stopped();
        assert_eq!(event, crate::Event::Stop);
        stopped
    })
    .join()
    .unwrap();
    assert_eq!(stopped.generation(), generation);
    assert_eq!(legacy.has_thread_pidfd(), Ok(false));
    let native_terminal = stopped.terminal_cleanup();
    assert_eq!(native_terminal.has_thread_pidfd(), Ok(true));
    let exit = stopped.exit_event();
    let running = stopped.resume(None).unwrap();
    assert_eq!(
        unsafe { libc::write(release.as_raw_fd(), b"x".as_ptr().cast(), 1) },
        1
    );
    let stopped = thread::spawn(move || futures::executor::block_on(exit).unwrap())
        .join()
        .unwrap();
    assert_eq!(stopped.getevent().unwrap(), 23 << 8);
    drop(running);
    let running = stopped.resume(None).unwrap();
    assert!(
        matches!(thread::spawn(move || futures::executor::block_on(running.wait_owned()).unwrap()).join().unwrap(),
        Wait::Exited(pid, crate::ExitStatus::Exited(23)) if pid == tid.into())
    );
    assert!(native_terminal.wait(TRACEE_WAIT_TIMEOUT));
    assert!(legacy.wait(TRACEE_WAIT_TIMEOUT));
    assert_eq!(
        SPAWN_WORKER_COUNTS.lock().get(&tid.into()).copied(),
        Some(1)
    );
    drop(force);
    legacy_owner_reap_root(root, &mut root_cleanup);
    assert!(!std::path::Path::new(&format!("/proc/{tid}")).exists());
    emit_completion_marker(MARKER);
}

#[tokio::test(flavor = "current_thread")]
#[cfg(not(sanitized))]
async fn explicit_cleanup_retains_identity_before_starting_any_wait_owner() {
    if run_legacy_test_outer("explicit_cleanup_retains_identity_before_starting_any_wait_owner") {
        return;
    }
    for forced in [false, true] {
        let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
        let _force = forced.then(|| LegacyThreadGroup::new(root));
        let running =
            Running::seize_on_ptracer_thread(tid.into(), legacy_thread_options()).unwrap();
        let original = running.1.event().clone();
        let generation = running.generation();
        let mut cleanup = running.terminal_cleanup_on_ptracer_thread().into_driver();
        assert!(cleanup.shared().event == original);
        assert_eq!(
            original.event().worker_state.load(Ordering::Acquire),
            WORKER_NOT_STARTED
        );
        assert_eq!(
            original.event().wait_owner.load(Ordering::Acquire),
            WAIT_OWNER_NONE
        );
        assert_eq!(SPAWN_WORKER_COUNTS.lock().get(&tid.into()).copied(), None);
        running.interrupt().unwrap();
        cleanup.progress_on_ptracer_thread().unwrap();
        assert_eq!(
            SPAWN_WORKER_COUNTS.lock().get(&tid.into()).copied(),
            Some(1)
        );
        let (stopped, event) =
            tokio::time::timeout(TRACEE_WAIT_TIMEOUT, running.wait_owned_on_ptracer_thread())
                .await
                .unwrap()
                .unwrap()
                .assume_stopped();
        assert_eq!(event, crate::Event::Stop);
        assert_eq!(stopped.generation(), generation);
        let exit = stopped.exit_event_on_ptracer_thread();
        let running = stopped.resume(None).unwrap();
        assert_eq!(
            unsafe { libc::write(release.as_raw_fd(), b"x".as_ptr().cast(), 1) },
            1
        );
        let stopped = tokio::time::timeout(TRACEE_WAIT_TIMEOUT, exit)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stopped.getevent().unwrap(), 23 << 8);
        drop(running);
        assert!(matches!(tokio::time::timeout(TRACEE_WAIT_TIMEOUT,
            stopped.resume(None).unwrap().wait_owned_on_ptracer_thread()).await.unwrap().unwrap(),
            Wait::Exited(pid, crate::ExitStatus::Exited(23)) if pid == tid.into()));
        assert!(cleanup.wait_on_ptracer_thread(TRACEE_WAIT_TIMEOUT).unwrap());
        legacy_owner_reap_root(root, &mut root_cleanup);
        assert!(!std::path::Path::new(&format!("/proc/{tid}")).exists());
    }
}

#[tokio::test(flavor = "current_thread")]
#[cfg(not(sanitized))]
async fn explicit_child_capture_policy_follows_each_request_before_parent_commit() {
    const NAME: &str = "explicit_child_capture_policy_follows_each_request_before_parent_commit";
    const INNER: &str = "SAFEPTRACE_CHILD_CAPTURE_POLICY_INNER";
    const MARKER: &str = "ACTUAL_REQUEST_CHILD_CAPTURE_POLICY_EXERCISED";
    const UNAVAILABLE: &str = "NATIVE_THREAD_PIDFD_UNAVAILABLE_FOR_CHILD_POLICY_CONTROL";
    if env::var_os(INNER).is_none() {
        let output = run_exact_test_bounded(
            &format!("notifier::test::{NAME}"),
            &[(INNER, "1")],
            false,
            EXACT_TEST_SUBPROCESS_TIMEOUT,
        )
        .unwrap();
        match classify_exact_reuse_output(Some(&output.output), MARKER, UNAVAILABLE).unwrap() {
            ExactReuseOutcome::Exercised => emit_completion_marker(MARKER),
            ExactReuseOutcome::Unavailable => println!("{UNAVAILABLE}"),
        }
        assert!(!output.timed_out);
        return;
    }
    async fn finish(stopped: Stopped, deadline: Instant) {
        let terminal = stopped.terminal_cleanup();
        let exit = stopped.exit_event_on_ptracer_thread();
        terminal.request_sigkill().unwrap();
        let stopped = tokio::time::timeout_at(deadline.into(), exit)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stopped.getevent().unwrap(), libc::SIGKILL as i64);
        assert_eq!(
            tokio::time::timeout_at(
                deadline.into(),
                stopped.resume(None).unwrap().wait_owned_on_ptracer_thread()
            )
            .await
            .unwrap()
            .unwrap()
            .assume_exited(),
            (
                terminal.pid,
                crate::ExitStatus::Signaled(Signal::SIGKILL, false)
            )
        );
        assert!(terminal.wait(deadline.saturating_duration_since(Instant::now())));
        assert!(!std::path::Path::new(&format!("/proc/{}", terminal.pid)).exists());
    }
    for explicit_request in [false, true] {
        let deadline = Instant::now() + TRACEE_WAIT_TIMEOUT;
        let root = match unsafe { fork() }.unwrap() {
            ForkResult::Parent { child } => child,
            ForkResult::Child => {
                crate::traceme_and_stop().unwrap();
                // The genuine event parent is this tracee; CLONE_PARENT gives
                // the harness actual natural-parent reap authority as well.
                if unsafe {
                    libc::syscall(
                        libc::SYS_clone,
                        libc::CLONE_PARENT | libc::SIGCHLD,
                        0,
                        0,
                        0,
                        0,
                    )
                } < 0
                {
                    unsafe { libc::_exit(126) };
                }
                loop {
                    unsafe { libc::pause() };
                }
            }
        };
        let mut root_cleanup = TraceeCleanupGuard::new(root).unwrap();
        let initial = waitpid_status_bounded(root, libc::WUNTRACED, TRACEE_WAIT_TIMEOUT).unwrap();
        assert_eq!(initial, (libc::SIGSTOP << 8) | 0x7f);
        match pidfd_open_with_flags(root.into(), libc::O_EXCL) {
            Ok(reference) => drop(reference),
            Err(Errno::EINVAL) => {
                pidfd_send_signal(&root_cleanup.pidfd, libc::SIGKILL).unwrap();
                let killed = waitpid_status_bounded(root, 0, TRACEE_WAIT_TIMEOUT).unwrap();
                assert!(libc::WIFSIGNALED(killed));
                assert_eq!(libc::WTERMSIG(killed), libc::SIGKILL);
                root_cleanup.disarm();
                println!("{UNAVAILABLE}");
                return;
            }
            Err(error) => panic!("native parent descriptor refused: {error}"),
        }
        let stopped = Stopped::new_unchecked(root.into());
        let generation = stopped.generation();
        stopped
            .setoptions(
                Options::PTRACE_O_TRACEFORK
                    | Options::PTRACE_O_TRACEEXIT
                    | Options::PTRACE_O_EXITKILL,
            )
            .unwrap();
        // Merely retaining an explicit facade must not turn a subsequent
        // generic request into an implicit legacy child capture.
        let mut local = stopped.terminal_cleanup_on_ptracer_thread().into_driver();
        let terminal = stopped.terminal_cleanup();
        let running = stopped.resume(None).unwrap();
        root_cleanup.bind_running_notifier(&running).unwrap();
        let fork_status = (libc::PTRACE_EVENT_FORK << 16) | (libc::SIGTRAP << 8) | 0x7f;
        legacy_owner_until(|| terminal.queued_raw_statuses() == [fork_status]);
        let child_pid = super::Pid::from_raw(nix::sys::ptrace::getevent(root).unwrap() as i32);
        let child_native_before = PIDFD_OPEN_ERRORS.lock().insert(child_pid, Errno::EINVAL);
        assert!(child_native_before.is_none());
        let forced = explicit_request.then(|| LegacyThreadGroup::new(child_pid.into()));
        let (parent, child) = if explicit_request {
            let pending = local
                .reserve_pending_on_ptracer_thread(Duration::ZERO)
                .unwrap()
                .unwrap();
            let (parent, event) = pending.decode().unwrap().assume_stopped();
            let crate::Event::NewChild(crate::ChildOp::Fork, child) = event else {
                panic!("real fork request lost its child");
            };
            assert_eq!(child.1.policy, WaitPolicy::PtracerThread);
            assert!(child.1.event().identity().is_some());
            assert!(child.1.ptracer_owner.is_some());
            assert_eq!(
                child
                    .terminal_cleanup_on_ptracer_thread()
                    .shared()
                    .has_thread_pidfd(),
                Ok(false)
            );
            assert_eq!(parent.generation(), generation);
            assert_eq!(
                pending.inner.state.pending.front().copied(),
                Some(fork_status),
                "child identity must be captured before parent FIFO commit"
            );
            pending.commit();
            drop(running);
            (parent, child)
        } else {
            let mut original = running.wait_owned();
            assert!(matches!(
                tokio::time::timeout_at(deadline.into(), &mut original)
                    .await
                    .unwrap(),
                Err(OwnedWaitError::Errno(Errno::EINVAL))
            ));
            assert!(original.inner.is_some());
            assert_eq!(
                original.inner.as_ref().unwrap().token.policy,
                WaitPolicy::Native
            );
            assert_eq!(terminal.queued_raw_statuses(), [fork_status]);
            assert_eq!(terminal.registration_error(), None);
            let (parent, event) = tokio::time::timeout_at(deadline.into(), &mut original)
                .await
                .unwrap()
                .unwrap()
                .assume_stopped();
            let crate::Event::NewChild(crate::ChildOp::Fork, child) = event else {
                panic!("generic retry lost its original fork front");
            };
            assert_eq!(child.1.policy, WaitPolicy::Native);
            assert!(matches!(
                child.1.event().identity().unwrap().pidfd,
                ThreadHandle::Pidfd(_)
            ));
            (parent, child)
        };
        assert!(
            PIDFD_OPEN_ERRORS.lock().get(&child_pid).is_none(),
            "actual child thread-open refusal was consumed"
        );
        assert!(terminal.queued_raw_statuses().is_empty());
        assert_eq!(parent.generation(), generation);
        let before_local = child.generation();
        let (child, event) =
            tokio::time::timeout_at(deadline.into(), child.wait_owned_on_ptracer_thread())
                .await
                .unwrap()
                .unwrap()
                .assume_stopped();
        assert_eq!(event, crate::Event::Signal(Signal::SIGSTOP));
        assert_eq!(
            child.generation(),
            before_local,
            "generic-native to explicit request keeps original generation equality"
        );
        let mut before_hash = DefaultHasher::new();
        before_local.hash(&mut before_hash);
        let mut after_hash = DefaultHasher::new();
        child.generation().hash(&mut after_hash);
        assert_eq!(before_hash.finish(), after_hash.finish());
        finish(child, deadline).await;
        finish(parent, deadline).await;
        root_cleanup.disarm();
        drop(forced);
        assert!(Instant::now() <= deadline);
    }
    emit_completion_marker(MARKER);
}

#[tokio::test(flavor = "current_thread")]
#[cfg(not(sanitized))]
async fn explicit_native_reattach_preserves_current_owner_and_original_driver() {
    const NAME: &str = "explicit_native_reattach_preserves_current_owner_and_original_driver";
    const INNER: &str = "SAFEPTRACE_NATIVE_REATTACH_INNER";
    const MARKER: &str = "ACTUAL_EXPLICIT_NATIVE_REATTACH_EXERCISED";
    const UNAVAILABLE: &str = "NATIVE_THREAD_PIDFD_UNAVAILABLE_FOR_REATTACH_CONTROL";
    if env::var_os(INNER).is_none() {
        let output = run_exact_test_bounded(
            &format!("notifier::test::{NAME}"),
            &[(INNER, "1")],
            false,
            EXACT_TEST_SUBPROCESS_TIMEOUT,
        )
        .unwrap();
        match classify_exact_reuse_output(Some(&output.output), MARKER, UNAVAILABLE).unwrap() {
            ExactReuseOutcome::Exercised => emit_completion_marker(MARKER),
            ExactReuseOutcome::Unavailable => println!("{UNAVAILABLE}"),
        }
        assert!(!output.timed_out);
        return;
    }
    for method in [LegacyAttachMethod::Attach, LegacyAttachMethod::Seize] {
        for changed_owner in [false, true] {
            let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
            match pidfd_open_with_flags(tid.into(), libc::O_EXCL) {
                Ok(reference) => drop(reference),
                Err(Errno::EINVAL) => {
                    legacy_owner_reap_root(root, &mut root_cleanup);
                    println!("{UNAVAILABLE}");
                    return;
                }
                Err(error) => panic!("native reattachment reference refused: {error}"),
            }
            let running =
                Running::seize_on_ptracer_thread(tid.into(), legacy_thread_options()).unwrap();
            assert_eq!(running.terminal_cleanup().has_thread_pidfd(), Ok(true));
            running.interrupt().unwrap();
            let (stopped, event) =
                tokio::time::timeout(TRACEE_WAIT_TIMEOUT, running.wait_owned_on_ptracer_thread())
                    .await
                    .unwrap()
                    .unwrap()
                    .assume_stopped();
            assert_eq!(event, crate::Event::Stop);
            let generation = stopped.generation();
            let terminal = stopped.terminal_cleanup();
            let event = terminal.event.event().clone();
            let count = SPAWN_WORKER_COUNTS
                .lock()
                .get(&tid.into())
                .copied()
                .unwrap();
            let mut original = stopped
                .detach(None)
                .unwrap()
                .wait_owned_on_ptracer_thread()
                .into_driver();
            let original_owner = original.affinity.owner.as_ref().unwrap().tid;
            assert_eq!(original_owner, super::Pid::from(nix::unistd::gettid()));
            let release_fd = release.as_raw_fd();
            if changed_owner {
                let (captured, capture) = mpsc::sync_channel(1);
                let (resume, resumed) = mpsc::sync_channel(1);
                let owner = thread::spawn(move || {
                    let running = if method == LegacyAttachMethod::Attach {
                        Running::attach_on_ptracer_thread(tid.into()).unwrap()
                    } else {
                        let running =
                            Running::seize_on_ptracer_thread(tid.into(), legacy_thread_options())
                                .unwrap();
                        running.interrupt().unwrap();
                        running
                    };
                    let current_owner = super::Pid::from(nix::unistd::gettid());
                    let fresh = running.terminal_cleanup();
                    captured.send((current_owner, fresh)).unwrap();
                    resumed.recv_timeout(TRACEE_WAIT_TIMEOUT).unwrap();
                    tokio::runtime::Builder::new_current_thread()
                        .enable_time()
                        .build()
                        .unwrap()
                        .block_on(legacy_owner_finish_member(running, tid, release_fd, method))
                });
                let (new_owner, fresh) = capture.recv_timeout(TRACEE_WAIT_TIMEOUT).unwrap();
                assert_ne!(new_owner, original_owner);
                assert!(fresh.same_generation(&terminal));
                assert!(Arc::ptr_eq(fresh.event.event(), &event));
                legacy_owner_until(|| !terminal.queued_raw_statuses().is_empty());
                let pending_before = terminal.queued_raw_statuses();
                let waker = futures::task::noop_waker();
                for _ in 0..2 {
                    assert!(matches!(
                        original.poll_on_ptracer_thread(&mut Context::from_waker(&waker)),
                        Poll::Ready(Err(OwnedWaitError::Errno(Errno::EPERM)))
                    ));
                    assert_eq!(
                        original.inner.inner.as_ref().unwrap().token.event(),
                        &terminal.event
                    );
                    assert_eq!(
                        original.affinity.owner.as_ref().unwrap().tid,
                        original_owner
                    );
                    assert_eq!(
                        terminal.queued_raw_statuses(),
                        pending_before,
                        "old owner's refusal must leave the new owner's actual stop untouched"
                    );
                }
                resume.send(()).unwrap();
                let fresh = owner.join().unwrap();
                assert!(fresh.same_generation(&terminal));
                assert_eq!(
                    fresh.observed_exit_status(),
                    Ok(Some(crate::ExitStatus::Exited(23)))
                );
            } else {
                let running = if method == LegacyAttachMethod::Attach {
                    Running::attach_on_ptracer_thread(tid.into()).unwrap()
                } else {
                    let running =
                        Running::seize_on_ptracer_thread(tid.into(), legacy_thread_options())
                            .unwrap();
                    running.interrupt().unwrap();
                    running
                };
                assert_eq!(running.1.event(), &terminal.event);
                drop(running);
                let (stopped, decoded) = tokio::time::timeout(
                    TRACEE_WAIT_TIMEOUT,
                    futures::future::poll_fn(|cx| original.poll_on_ptracer_thread(cx)),
                )
                .await
                .unwrap()
                .unwrap()
                .assume_stopped();
                assert_eq!(
                    decoded,
                    if method == LegacyAttachMethod::Attach {
                        crate::Event::Signal(Signal::SIGSTOP)
                    } else {
                        crate::Event::Stop
                    }
                );
                assert_eq!(stopped.generation(), generation);
                stopped.setoptions(legacy_thread_options()).unwrap();
                let exit = stopped.exit_event_on_ptracer_thread();
                assert_eq!(
                    unsafe { libc::write(release_fd, b"x".as_ptr().cast(), 1) },
                    1
                );
                let running = stopped.resume(None).unwrap();
                let stopped = tokio::time::timeout(TRACEE_WAIT_TIMEOUT, exit)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(stopped.getevent().unwrap(), 23 << 8);
                drop(running);
                assert_eq!(
                    tokio::time::timeout(
                        TRACEE_WAIT_TIMEOUT,
                        stopped.resume(None).unwrap().wait_owned_on_ptracer_thread()
                    )
                    .await
                    .unwrap()
                    .unwrap()
                    .assume_exited(),
                    (tid.into(), crate::ExitStatus::Exited(23))
                );
            }
            assert!(terminal.wait(TRACEE_WAIT_TIMEOUT));
            assert_eq!(
                terminal.observed_exit_status(),
                Ok(Some(crate::ExitStatus::Exited(23)))
            );
            assert_eq!(
                SPAWN_WORKER_COUNTS.lock().get(&tid.into()).copied(),
                Some(count)
            );
            legacy_owner_reap_root(root, &mut root_cleanup);
            assert!(!std::path::Path::new(&format!("/proc/{tid}")).exists());
            drop(release);
        }
    }
    emit_completion_marker(MARKER);
}

/// Seizes the guest member with a synchronous wait and returns its
/// stopped capability. No notifier worker is started for the
/// generation yet: registration happens when the caller creates a
/// terminal cleanup handle, which the controls below do only after
/// detaching, so the worker's first wait deterministically observes
/// the detached state.
#[cfg(not(sanitized))]
fn seized_stopped_sync(tid: Pid) -> Stopped {
    let running = Running::seize_on_ptracer_thread(tid.into(), legacy_thread_options()).unwrap();
    running.interrupt().unwrap();
    let (stopped, event) = running
        .wait_sync_on_ptracer_thread()
        .wait()
        .unwrap()
        .assume_stopped();
    assert_eq!(event, crate::Event::Stop);
    stopped
}

/// A permanent detach (no generation-bound wait created while detached)
/// retires the generation promptly: the worker must not be retained by
/// the detach -> reattach handoff exemption.
#[test]
#[cfg(not(sanitized))]
fn permanent_detach_retires_native_generation() {
    let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
    let stopped = seized_stopped_sync(tid);
    let running = stopped.detach(None).unwrap();
    let terminal = running.terminal_cleanup();
    drop(running);
    assert!(
        terminal.wait(TRACEE_WAIT_TIMEOUT),
        "permanently detached generation must retire"
    );
    legacy_owner_reap_root(root, &mut root_cleanup);
    drop(release);
}

/// Owner-thread exit after a detach into a retained driver retires the
/// generation: the driver's detached-wait note ends when the exiting
/// thread drops it, so no live thread can reattach this generation.
#[test]
#[cfg(not(sanitized))]
fn owner_exit_retires_native_generation() {
    let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
    let (sent, received) = mpsc::channel();
    let owner = thread::spawn(move || {
        let stopped = seized_stopped_sync(tid);
        let running = stopped.detach(None).unwrap();
        let terminal = running.terminal_cleanup();
        let driver = running.wait_sync_on_ptracer_thread().into_driver();
        sent.send(terminal).unwrap();
        // The retained driver (and its detached-wait note) drops with
        // this thread's stack at exit.
        drop(driver);
    });
    let terminal = received.recv_timeout(TRACEE_WAIT_TIMEOUT).unwrap();
    owner.join().unwrap();
    assert!(
        terminal.wait(TRACEE_WAIT_TIMEOUT),
        "generation whose owner thread exited must retire"
    );
    legacy_owner_reap_root(root, &mut root_cleanup);
    drop(release);
}

/// An unreaped zombie retires even while a detached wait is held: Linux
/// refuses ptrace attach once exit_state is set, so no reattach can
/// consume it and retirement must not wait for the real parent's reap.
#[test]
#[cfg(not(sanitized))]
fn unreaped_zombie_retires_native_generation() {
    let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
    let stopped = seized_stopped_sync(tid);
    let running = stopped.detach(None).unwrap();
    let terminal = running.terminal_cleanup();
    let driver = running.wait_sync_on_ptracer_thread().into_driver();
    // Kill the whole guest group; the member is then a zombie (or gone)
    // while the root remains unreaped by this test process.
    assert_eq!(unsafe { libc::kill(root.as_raw(), libc::SIGKILL) }, 0);
    assert!(
        terminal.wait(TRACEE_WAIT_TIMEOUT),
        "zombie generation must retire without waiting for reap"
    );
    drop(driver);
    legacy_owner_reap_root(root, &mut root_cleanup);
    drop(release);
}

/// A synchronous detached wait that already completed a successful
/// reattach wait no longer protects the generation: its handoff note
/// ends at the successful transfer, so a later permanent detach
/// retires even while the completed driver object is still held.
#[test]
#[cfg(not(sanitized))]
fn completed_sync_driver_does_not_retain_generation() {
    let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
    let stopped = seized_stopped_sync(tid);
    let running = stopped.detach(None).unwrap();
    let mut driver = running.wait_sync_on_ptracer_thread().into_driver();
    let reattached = Running::seize_on_ptracer_thread(tid.into(), legacy_thread_options()).unwrap();
    reattached.interrupt().unwrap();
    let (stopped, event) = driver.wait_on_ptracer_thread().unwrap().assume_stopped();
    assert_eq!(event, crate::Event::Stop);
    assert!(matches!(
        driver.wait_on_ptracer_thread(),
        Err(OwnedWaitError::Completed)
    ));
    let running = stopped.detach(None).unwrap();
    // Register the worker only after the permanent detach, so its first
    // wait deterministically observes the detached state.
    let terminal = running.terminal_cleanup();
    drop(running);
    drop(reattached);
    assert!(
        terminal.wait(TRACEE_WAIT_TIMEOUT),
        "completed-but-retained sync driver must not retain the generation"
    );
    drop(driver);
    legacy_owner_reap_root(root, &mut root_cleanup);
    drop(release);
}

/// Waits until the worker of `event` has found its task untraced during a
/// detach -> reattach handoff and kept the generation for a pending
/// detached wait. Fails if it retired the generation (ECHILD) instead.
#[cfg(not(sanitized))]
fn wait_for_detached_wait_kept(event: &Event, what: &str) {
    let deadline = Instant::now() + TRACEE_WAIT_TIMEOUT;
    while event.detached_echild_kept.load(Ordering::Relaxed) == 0 {
        assert_ne!(
            event.status.lock().terminal,
            ECHILD_STATUS,
            "{what}: the worker retired the generation (ECHILD) during the detach -> reattach handoff"
        );
        assert!(
            Instant::now() < deadline,
            "{what}: the worker never found the task untraced"
        );
        thread::sleep(Duration::from_micros(200));
    }
}

/// The async counterpart: a completed owned wait releases its handoff
/// note at the successful poll, not only at Drop.
#[tokio::test(flavor = "current_thread")]
#[cfg(not(sanitized))]
async fn completed_async_driver_does_not_retain_generation() {
    completed_async_driver_case(false).await;
}

/// The forced-procfs arm of [`completed_async_driver_does_not_retain_generation`]
/// (https://github.com/rrnewton/reverie/issues/1477): a procfs worker, too,
/// keeps the generation through the detach -> reattach handoff.
#[tokio::test(flavor = "current_thread")]
#[cfg(not(sanitized))]
async fn forced_legacy_completed_async_driver_does_not_retain_generation() {
    completed_async_driver_case(true).await;
}

#[cfg(not(sanitized))]
async fn completed_async_driver_case(force_legacy: bool) {
    let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
    let _legacy = force_legacy.then(|| LegacyThreadGroup::new(root));
    let stopped = seized_stopped_sync(tid);
    if force_legacy {
        assert_procfs_identity(&stopped.1);
    }
    let running = stopped.detach(None).unwrap();
    // Record the detached wait before the worker is registered, as the sync
    // counterpart does. A worker registered first can find the task
    // untraced with no detached wait recorded and retire the generation
    // (ECHILD) before the reattach.
    let mut driver = running.wait_owned_on_ptracer_thread().into_driver();
    let terminal = driver.terminal_cleanup().unwrap();
    if force_legacy {
        assert_eq!(terminal.has_thread_pidfd(), Ok(false));
    }
    // The worker's first wait finds the detached task untraced: before the
    // reattach, it must keep the generation for the recorded wait. A procfs
    // worker keeps it in its attachment check (`LegacyAttachment::Handoff`).
    wait_for_detached_wait_kept(terminal.event.event(), "the detached gap");
    let reattached = Running::seize_on_ptracer_thread(tid.into(), legacy_thread_options()).unwrap();
    // The kept generation's Event serves the reattachment.
    assert!(Arc::ptr_eq(
        reattached.1.event().event(),
        terminal.event.event()
    ));
    reattached.interrupt().unwrap();
    let (stopped, event) = tokio::time::timeout(
        TRACEE_WAIT_TIMEOUT,
        futures::future::poll_fn(|cx| driver.poll_on_ptracer_thread(cx)),
    )
    .await
    .unwrap()
    .unwrap()
    .assume_stopped();
    assert_eq!(event, crate::Event::Stop);
    // The successful poll released the handoff note exactly once; a native
    // worker is blocked in its next waitid and cannot re-evaluate
    // retirement until the guest next changes state (true at base as
    // well), and a procfs worker's attachment check now reads the
    // reattached owner. So assert the released note directly and then
    // finish the guest through the traced exit path with the completed
    // driver still held.
    assert!(
        !terminal.event.event().detach_handoff_pending(),
        "successful async wait must release its detached-wait note"
    );
    stopped.setoptions(legacy_thread_options()).unwrap();
    let exit = stopped.exit_event_on_ptracer_thread();
    assert_eq!(
        unsafe { libc::write(release.as_raw_fd(), b"x".as_ptr().cast(), 1) },
        1
    );
    let running = stopped.resume(None).unwrap();
    let stopped = tokio::time::timeout(TRACEE_WAIT_TIMEOUT, exit)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stopped.getevent().unwrap(), 23 << 8);
    drop(running);
    drop(reattached);
    assert_eq!(
        tokio::time::timeout(
            TRACEE_WAIT_TIMEOUT,
            stopped.resume(None).unwrap().wait_owned_on_ptracer_thread()
        )
        .await
        .unwrap()
        .unwrap()
        .assume_exited(),
        (tid.into(), crate::ExitStatus::Exited(23))
    );
    assert!(
        terminal.wait(TRACEE_WAIT_TIMEOUT),
        "completed-but-retained async driver must not retain the generation"
    );
    drop(driver);
    legacy_owner_reap_root(root, &mut root_cleanup);
    drop(release);
}

/// A Send driver that outlives its dead owner thread does not retain
/// the generation: pending-handoff validity is bound to the recorded
/// wait owner remaining live, not to the driver object existing.
#[test]
#[cfg(not(sanitized))]
fn dead_owner_retained_driver_does_not_retain_generation() {
    let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
    let (sent, received) = mpsc::channel();
    let owner = thread::spawn(move || {
        let stopped = seized_stopped_sync(tid);
        let running = stopped.detach(None).unwrap();
        let terminal = running.terminal_cleanup();
        let driver = running.wait_sync_on_ptracer_thread().into_driver();
        sent.send((terminal, driver)).unwrap();
    });
    let (terminal, driver) = received.recv_timeout(TRACEE_WAIT_TIMEOUT).unwrap();
    owner.join().unwrap();
    assert!(
        terminal.wait(TRACEE_WAIT_TIMEOUT),
        "dead owner's retained driver must not retain the generation"
    );
    drop(driver);
    legacy_owner_reap_root(root, &mut root_cleanup);
    drop(release);
}

/// The generic-attach conversion of the dead-owner control: the token
/// carries no ptracer owner at driver creation, so the note must follow
/// the explicit driver's authoritative affinity owner. That thread
/// returns the Send driver to the main thread and exits; the generation
/// retires while the driver is still held.
#[test]
#[cfg(not(sanitized))]
fn dead_generic_owner_retained_driver_does_not_retain_generation() {
    let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
    let (sent, received) = mpsc::channel();
    let owner = thread::spawn(move || {
        // Generic attach + generic synchronous wait: neither stamps a
        // ptracer owner into the returned Stopped token, so the explicit
        // driver created after detach starts from an ownerless token and
        // must follow its affinity binding instead.
        let running = Running::attach(tid.into()).unwrap();
        let stopped = running.wait().unwrap().assume_stopped().0;
        let running = stopped.detach(None).unwrap();
        // Passive cleanup: registration (and therefore worker start) is
        // deferred until the main thread asks, after the owner is gone.
        let terminal = running.generation().terminal_cleanup();
        let driver = running.wait_sync_on_ptracer_thread().into_driver();
        sent.send((terminal, driver)).unwrap();
    });
    let (terminal, mut driver) = received.recv_timeout(TRACEE_WAIT_TIMEOUT).unwrap();
    owner.join().unwrap();
    // The explicit driver really is bound to the dead original owner,
    // not an unbound generic wait that this thread could adopt.
    assert!(matches!(
        driver.wait_on_ptracer_thread(),
        Err(OwnedWaitError::Errno(Errno::EPERM))
    ));
    terminal.ensure_registered().unwrap();
    assert_eq!(terminal.has_thread_pidfd(), Ok(true));
    assert!(
        terminal.wait(TRACEE_WAIT_TIMEOUT),
        "dead generic owner's retained driver must not retain the generation"
    );
    drop(driver);
    legacy_owner_reap_root(root, &mut root_cleanup);
    drop(release);
}

/// The forced-legacy arm of [`permanent_detach_retires_native_generation`]:
/// with no detached wait recorded, the `Procfs` worker retires.
#[test]
#[cfg(not(sanitized))]
fn forced_legacy_permanent_detach_retires_generation() {
    let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
    let _legacy = LegacyThreadGroup::new(root);
    let stopped = seized_stopped_sync(tid);
    assert_procfs_identity(&stopped.1);
    let running = stopped.detach(None).unwrap();
    let terminal = running.terminal_cleanup();
    assert_eq!(terminal.has_thread_pidfd(), Ok(false));
    drop(running);
    assert!(
        terminal.wait(TRACEE_WAIT_TIMEOUT),
        "permanently detached legacy generation must retire"
    );
    legacy_owner_reap_root(root, &mut root_cleanup);
    drop(release);
}

/// The forced-legacy arm of [`unreaped_zombie_retires_native_generation`].
/// The `Procfs` worker first keeps the generation for the recorded wait,
/// whose owner is live. Then the group is killed: no reattach can consume
/// the generation any more, so the keep must end and the worker retire it.
#[test]
#[cfg(not(sanitized))]
fn forced_legacy_killed_generation_retires_with_its_wait_recorded() {
    let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
    let _legacy = LegacyThreadGroup::new(root);
    let stopped = seized_stopped_sync(tid);
    assert_procfs_identity(&stopped.1);
    let running = stopped.detach(None).unwrap();
    let terminal = running.generation().terminal_cleanup();
    let driver = running.wait_sync_on_ptracer_thread().into_driver();
    assert!(terminal.event.event().detach_handoff_pending());
    terminal.ensure_registered().unwrap();
    assert_eq!(terminal.has_thread_pidfd(), Ok(false));
    wait_for_detached_wait_kept(terminal.event.event(), "before the kill");
    assert_eq!(unsafe { libc::kill(root.as_raw(), libc::SIGKILL) }, 0);
    assert!(
        terminal.wait(TRACEE_WAIT_TIMEOUT),
        "killed legacy generation must retire although its wait is recorded"
    );
    drop(driver);
    legacy_owner_reap_root(root, &mut root_cleanup);
    drop(release);
}

/// A procfs read error during the handoff, such as EMFILE, shows neither a
/// live generation nor its exit, and the keep needs a positive answer. So
/// the `Procfs` worker retires the generation, as the native rule
/// (`mark_echild_if_unowned`) does on the same error.
#[test]
#[cfg(not(sanitized))]
fn forced_legacy_procfs_error_during_the_handoff_does_not_keep_the_generation() {
    let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
    let _legacy = LegacyThreadGroup::new(root);
    let stopped = seized_stopped_sync(tid);
    assert_procfs_identity(&stopped.1);
    let running = stopped.detach(None).unwrap();
    let driver = running.wait_owned_on_ptracer_thread().into_driver();
    // The worker's first attachment check reads this error as its
    // generation answer.
    PROCFS_OBSERVATION_ERRORS
        .lock()
        .insert(tid.into(), Errno::EMFILE);
    let terminal = driver.terminal_cleanup().unwrap();
    assert_eq!(terminal.has_thread_pidfd(), Ok(false));
    assert!(terminal.event.event().detach_handoff_pending());
    assert!(
        terminal.wait(TRACEE_WAIT_TIMEOUT),
        "a procfs read error during the handoff must not keep the generation"
    );
    assert!(
        !PROCFS_OBSERVATION_ERRORS.lock().contains_key(&tid.into()),
        "the injected procfs error was not read"
    );
    drop(driver);
    legacy_owner_reap_root(root, &mut root_cleanup);
    drop(release);
}

/// The forced-legacy arm of
/// [`dead_owner_retained_driver_does_not_retain_generation`]: the detached
/// wait's owner thread registers the `Procfs` worker, then exits after
/// handing its Send driver to this thread. Once the owner is dead its
/// record grants no exemption, so the worker retires the generation, even
/// if it had kept it for the handoff while the owner lived.
#[test]
#[cfg(not(sanitized))]
fn forced_legacy_dead_owner_retained_driver_does_not_retain_generation() {
    let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
    let (sent, received) = mpsc::channel();
    let owner = thread::spawn(move || {
        let _legacy = LegacyThreadGroup::new(root);
        let stopped = seized_stopped_sync(tid);
        assert_procfs_identity(&stopped.1);
        let running = stopped.detach(None).unwrap();
        let terminal = running.generation().terminal_cleanup();
        let driver = running.wait_sync_on_ptracer_thread().into_driver();
        assert!(terminal.event.event().detach_handoff_pending());
        terminal.ensure_registered().unwrap();
        assert_eq!(terminal.has_thread_pidfd(), Ok(false));
        sent.send((terminal, driver)).unwrap();
    });
    let (terminal, driver) = received.recv_timeout(TRACEE_WAIT_TIMEOUT).unwrap();
    owner.join().unwrap();
    assert!(
        terminal.wait(TRACEE_WAIT_TIMEOUT),
        "dead owner's retained legacy driver must not retain the generation"
    );
    drop(driver);
    legacy_owner_reap_root(root, &mut root_cleanup);
    drop(release);
}

/// TracerPid reads made so far on this thread by the detached-wait check
/// (`note_detached_wait_if_untraced`).
#[cfg(not(sanitized))]
fn tracer_pid_reads() -> usize {
    TRACER_PID_READS_FOR_TEST.with(Cell::get)
}

/// Resumes a seized, stopped member and interrupts it again, so that the
/// generation has seen a resume (whose running state carries a
/// `ResumeMark`) before the caller detaches.
#[cfg(not(sanitized))]
fn resumed_and_stopped_again(stopped: Stopped) -> Stopped {
    let running = stopped.resume(None).unwrap();
    running.interrupt().unwrap();
    let (stopped, event) = running
        .wait_sync_on_ptracer_thread()
        .wait()
        .unwrap()
        .assume_stopped();
    assert_eq!(event, crate::Event::Stop);
    stopped
}

/// A wait built on the running state of a detach still reads TracerPid and
/// records its detached-wait note after the generation has been resumed
/// before: a detach never yields a `ResumeMark`. Covers the explicit
/// synchronous and asynchronous drivers, which bind the live owner the
/// handoff needs, and the generic wait, whose note is ownerless.
#[test]
#[cfg(not(sanitized))]
fn detached_waits_after_a_resume_still_record_the_handoff() {
    for driver in ["sync", "async", "generic"] {
        let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
        let stopped = resumed_and_stopped_again(seized_stopped_sync(tid));
        let running = stopped.detach(None).unwrap();
        let terminal = running.terminal_cleanup();
        let reads = tracer_pid_reads();
        // Each wait drops at the end of its arm, which ends its note.
        let noted = match driver {
            "sync" => running
                .wait_sync_on_ptracer_thread()
                .into_driver()
                .detached_wait
                .is_some(),
            "async" => running
                .wait_owned_on_ptracer_thread()
                .into_driver()
                .inner
                .detached_wait
                .is_some(),
            _ => running.wait_owned().detached_wait.is_some(),
        };
        assert_eq!(
            tracer_pid_reads(),
            reads + 1,
            "a wait on a detach's running state must read TracerPid ({driver})"
        );
        assert!(
            noted,
            "a wait created after a detach must record its note ({driver})"
        );
        assert!(
            terminal.wait(TRACEE_WAIT_TIMEOUT),
            "the generation retires once the detached wait is dropped ({driver})"
        );
        legacy_owner_reap_root(root, &mut root_cleanup);
        drop(release);
    }
}

/// The explicit drivers' notes are bound to the live owner, so the Event
/// reports the handoff pending while they are held. This takes the
/// retaining detach, as reverie-inguest's mapped handover does.
#[test]
#[cfg(not(sanitized))]
fn owned_detached_wait_after_a_resume_keeps_the_handoff_pending() {
    let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
    let stopped = resumed_and_stopped_again(seized_stopped_sync(tid));
    let running = stopped
        .detach_retaining(None)
        .map_err(|(_, error)| error)
        .unwrap();
    let terminal = running.terminal_cleanup();
    let reads = tracer_pid_reads();
    let driver = running.wait_owned_on_ptracer_thread().into_driver();
    assert_eq!(
        tracer_pid_reads(),
        reads + 1,
        "a wait on a retaining detach's running state must read TracerPid"
    );
    assert!(driver.inner.detached_wait.is_some());
    assert!(
        terminal.event.event().detach_handoff_pending(),
        "a held explicit wait created after a detach keeps the handoff pending"
    );
    drop(driver);
    assert!(terminal.wait(TRACEE_WAIT_TIMEOUT));
    legacy_owner_reap_root(root, &mut root_cleanup);
    drop(release);
}

/// Waits until `tid` is in a ptrace stop (`/proc/<tid>/stat` state `t`),
/// without consuming its report.
#[cfg(not(sanitized))]
fn wait_for_tracing_stop(tid: Pid) {
    let deadline = Instant::now() + TRACEE_WAIT_TIMEOUT;
    loop {
        let stat = fs::read_to_string(format!("/proc/{tid}/stat")).unwrap();
        let state = stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().next())
            .unwrap();
        if state == "t" {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{tid} reached no ptrace stop (state {state})"
        );
        thread::sleep(Duration::from_millis(1));
    }
}

/// A resume's mark does not survive a detach made through another
/// capability of the same generation before the wait is built: the detach
/// epoch moved, so the wait reads TracerPid, finds the task untraced and
/// records the handoff. Covers both `Stopped::detach` and
/// `Stopped::detach_raw` (reverie-inguest's fork-child teardown), each of
/// which counts its detach before the request.
#[test]
#[cfg(not(sanitized))]
fn resume_mark_does_not_survive_a_detach_through_another_capability() {
    resume_mark_after_detach_case(DetachThrough::Generation);
    resume_mark_after_detach_case(DetachThrough::GenerationRaw);
}

/// The same through a capability on an unrelated Event. Before Linux 6.9
/// (forced here) `Stopped::new_unchecked` cannot capture a thread pidfd, so
/// it resolves to a fresh Event that shares nothing with the resumed
/// generation but the task. The detach is counted for the task, so the
/// mark still lapses.
#[test]
#[cfg(not(sanitized))]
fn forced_legacy_resume_mark_does_not_survive_a_detach_through_a_fresh_event() {
    resume_mark_after_detach_case(DetachThrough::FreshEvent);
}

/// Which capability [`resume_mark_after_detach_case`] detaches through.
#[cfg(not(sanitized))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DetachThrough {
    /// `Stopped::detach` on a clone of the resumed generation's token.
    Generation,
    /// `Stopped::detach_raw` on such a clone.
    GenerationRaw,
    /// `Stopped::detach` on `Stopped::new_unchecked`, under forced legacy.
    FreshEvent,
}

#[cfg(not(sanitized))]
fn resume_mark_after_detach_case(through: DetachThrough) {
    let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
    let _legacy = (through == DetachThrough::FreshEvent).then(|| LegacyThreadGroup::new(root));
    let stopped = seized_stopped_sync(tid);
    let generation = stopped.generation();
    let running = stopped.resume(None).unwrap();
    running.interrupt().unwrap();
    wait_for_tracing_stop(tid);
    let detached = match through {
        DetachThrough::Generation => generation.assume_stopped().detach(None).unwrap(),
        DetachThrough::GenerationRaw => generation.assume_stopped().detach_raw(0).unwrap(),
        DetachThrough::FreshEvent => {
            let alias = Stopped::new_unchecked(tid.into());
            assert!(
                !Arc::ptr_eq(alias.1.event().event(), running.1.event().event()),
                "the unchecked capability must resolve to an unrelated Event"
            );
            alias.detach(None).unwrap()
        }
    };
    let terminal = running.terminal_cleanup();
    let reads = tracer_pid_reads();
    let driver = running.wait_owned_on_ptracer_thread().into_driver();
    assert_eq!(
        tracer_pid_reads(),
        reads + 1,
        "a resume's mark must not skip the read after a later detach ({through:?})"
    );
    assert!(driver.inner.detached_wait.is_some());
    assert!(
        terminal.event.event().detach_handoff_pending(),
        "the wait finds the task untraced and must record the handoff ({through:?})"
    );
    drop(driver);
    drop(detached);
    assert!(
        terminal.wait(TRACEE_WAIT_TIMEOUT),
        "the generation retires once the detached wait is dropped ({through:?})"
    );
    legacy_owner_reap_root(root, &mut root_cleanup);
    drop(release);
}

/// A mark from a resume through an ownerless token does not survive its
/// tracer's exit. Tracer thread A seizes a non-leader generically, without
/// `PTRACE_O_EXITKILL`; a generic synchronous wait collects the stop
/// without starting an observation worker, and A resumes it, all without
/// capturing an owner. A exits, so the kernel detaches the task, and no
/// detach is counted. Sibling thread B, whose process is the task's parent,
/// then builds an explicit driver, which captures B as its owner. The wait
/// must read TracerPid and record a note owned by B: B is alive, so the
/// note keeps the handoff pending.
#[test]
#[cfg(not(sanitized))]
fn ownerless_resume_mark_does_not_survive_tracer_exit() {
    let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
    let running = thread::spawn(move || {
        let running = Running::seize(tid.into(), Options::empty()).unwrap();
        running.interrupt().unwrap();
        let (stopped, event) = running.wait().unwrap().assume_stopped();
        assert_eq!(event, crate::Event::Stop);
        assert!(stopped.1.ptracer_owner.is_none());
        stopped.resume(None).unwrap()
    })
    .join()
    .unwrap();
    assert!(running.1.ptracer_owner.is_none());
    assert_eq!(
        running
            .1
            .event()
            .event()
            .worker_state
            .load(Ordering::Acquire),
        WORKER_NOT_STARTED
    );
    legacy_owner_until(|| {
        fs::read_to_string(format!("/proc/{tid}/status"))
            .unwrap_or_default()
            .lines()
            .any(|line| line == "TracerPid:\t0")
    });
    let reads = tracer_pid_reads();
    let driver = running.wait_owned_on_ptracer_thread().into_driver();
    assert_eq!(
        tracer_pid_reads(),
        reads + 1,
        "an ownerless resume's mark must not skip the read for a new owner"
    );
    assert!(driver.inner.detached_wait.is_some());
    assert!(
        handle_detach_handoff_pending(driver.inner.inner.as_ref().unwrap().token.event()),
        "the new live owner's note must keep the handoff pending"
    );
    drop(driver);
    legacy_owner_reap_root(root, &mut root_cleanup);
    drop(release);
}

/// The other half: a wait built on a resume's running state, with no detach
/// since, makes no TracerPid read (the per-step cost of
/// https://github.com/rrnewton/reverie/issues/1439), on the synchronous and
/// the asynchronous waits. The member is detached before the cleanup kill,
/// so that no exit stop holds it.
///
/// It runs alone in its own process, as do the other tests that require no
/// read (`zero_read_test_runs_alone`): a mark is cancelled only by a detach
/// request naming the marked TID, and there no other test can issue one.
#[tokio::test(flavor = "current_thread")]
#[cfg(not(sanitized))]
async fn resumed_waits_skip_the_tracer_pid_read() {
    if zero_read_test_runs_alone("resumed_waits_skip_the_tracer_pid_read") {
        return;
    }
    let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
    let stopped = seized_stopped_sync(tid);
    let reads = tracer_pid_reads();
    // The synchronous wait on a resume's running state.
    let stopped = resumed_and_stopped_again(stopped);
    // The asynchronous driver on another resume's.
    let running = stopped.resume(None).unwrap();
    running.interrupt().unwrap();
    let mut driver = running.wait_owned_on_ptracer_thread().into_driver();
    assert!(driver.inner.detached_wait.is_none());
    let (stopped, event) = tokio::time::timeout(
        TRACEE_WAIT_TIMEOUT,
        futures::future::poll_fn(|cx| driver.poll_on_ptracer_thread(cx)),
    )
    .await
    .unwrap()
    .unwrap()
    .assume_stopped();
    assert_eq!(event, crate::Event::Stop);
    assert_eq!(
        tracer_pid_reads(),
        reads,
        "waits on a resume's running state must not read TracerPid"
    );
    drop(driver);
    drop(stopped.detach(None).unwrap());
    legacy_owner_reap_root(root, &mut root_cleanup);
    drop(release);
    emit_completion_marker(ZERO_READ_ALONE_MARKER);
}

/// Detach counts are kept per exact TID: a detach moves the count of the TID
/// it names only, not another TID in the same block nor the TID 4,096 above,
/// and a value that is not a Linux TID has no count. The TIDs are near the
/// top of the range; the test runs alone, so no other test's detach of a
/// task that happens to hold one of them can move a count in between.
#[test]
#[cfg(not(sanitized))]
fn detach_counts_are_exact_per_tid() {
    if zero_read_test_runs_alone("detach_counts_are_exact_per_tid") {
        return;
    }
    let tid = super::Pid::from_raw((DETACH_EPOCH_TID_LIMIT - 1 - DETACH_EPOCH_BLOCK) as i32);
    let same_block = super::Pid::from_raw(tid.as_raw() - 1);
    let next_block = super::Pid::from_raw(tid.as_raw() + DETACH_EPOCH_BLOCK as i32);
    let before = [tid, same_block, next_block].map(detach_epoch);
    assert!(before.iter().all(Option::is_some));
    note_detach(tid);
    assert_eq!(detach_epoch(tid), before[0].map(|count| count + 1));
    assert_eq!(detach_epoch(same_block), before[1]);
    assert_eq!(detach_epoch(next_block), before[2]);
    for not_a_tid in [-1, 0x7fff_ffff, DETACH_EPOCH_TID_LIMIT as i32] {
        let not_a_tid = super::Pid::from_raw(not_a_tid);
        assert_eq!(detach_epoch(not_a_tid), None);
        note_detach(not_a_tid);
        assert_eq!(detach_epoch(not_a_tid), None);
    }
    emit_completion_marker(ZERO_READ_ALONE_MARKER);
}

/// Printed by a zero-read test's inner run once its body passed.
#[cfg(not(sanitized))]
const ZERO_READ_ALONE_MARKER: &str = "ACTUAL_ZERO_READ_TEST_RAN_ALONE";

/// Runs the named test, which requires that a resume's mark holds (no
/// TracerPid read), alone in its own process; returns true in the outer run
/// and false in that inner run, which executes the body. The lib's tests
/// otherwise run in parallel in one process. A mark is cancelled only by a
/// detach request naming the marked TID ([`note_detach`]), and while the
/// tracee lives, only a capability left from an earlier task with the same
/// TID could name it. In its own process no other test can hold one.
#[cfg(not(sanitized))]
fn zero_read_test_runs_alone(name: &str) -> bool {
    run_legacy_test_outer_with_outcome(name, Some(ZERO_READ_ALONE_MARKER))
}

/// Status opens on this thread through every retained status reader.
#[cfg(not(sanitized))]
fn status_opens_on_this_thread() -> usize {
    RETAINED_STATUS_READS.with(Cell::get) + OTHER_STATUS_OPENS.with(Cell::get)
}

#[cfg(not(sanitized))]
fn handle_detach_handoff_pending(handle: &EventHandle) -> bool {
    handle.event().detach_handoff_pending()
}

/// Generic attach and generic synchronous wait, then detach: neither
/// stamps a ptracer owner, so the detached Running is ownerless.
#[cfg(not(sanitized))]
fn ownerless_detached_running(tid: Pid) -> Running {
    let running = Running::attach(tid.into()).unwrap();
    let stopped = running.wait().unwrap().assume_stopped().0;
    assert!(stopped.1.ptracer_owner.is_none());
    stopped.detach(None).unwrap()
}

/// An ownerless public wait opens no status, attached or detached. Its
/// record could only be `(id, None)`, which confers no handoff
/// exemption, so its creation reads nothing.
#[tokio::test(flavor = "current_thread")]
#[cfg(not(sanitized))]
async fn ownerless_public_wait_opens_no_status() {
    let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
    let running = Running::attach(tid.into()).unwrap();
    assert!(running.1.ptracer_owner.is_none());
    let before = status_opens_on_this_thread();
    let attached = running.wait_owned();
    assert_eq!(
        status_opens_on_this_thread() - before,
        0,
        "attached ownerless public wait opened status"
    );
    assert!(!handle_detach_handoff_pending(
        attached.inner.as_ref().unwrap().token.event()
    ));
    // A Native decode stamps no owner into the returned stop.
    let stopped = tokio::time::timeout(TRACEE_WAIT_TIMEOUT, attached)
        .await
        .unwrap()
        .unwrap()
        .assume_stopped()
        .0;
    assert!(stopped.1.ptracer_owner.is_none());
    let running = stopped.detach(None).unwrap();
    let before = status_opens_on_this_thread();
    let detached = running.wait_owned();
    assert_eq!(
        status_opens_on_this_thread() - before,
        0,
        "detached ownerless public wait opened status"
    );
    assert!(!handle_detach_handoff_pending(
        detached.inner.as_ref().unwrap().token.event()
    ));
    drop(detached);
    legacy_owner_reap_root(root, &mut root_cleanup);
    drop(release);
}

/// An owner-bearing public wait created after detach still reads status
/// once and records the handoff note its live owner protects.
#[test]
#[cfg(not(sanitized))]
fn owner_bearing_public_wait_after_detach_notes_handoff() {
    let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
    let stopped = seized_stopped_sync(tid);
    assert!(stopped.1.ptracer_owner.is_some());
    let running = stopped.detach(None).unwrap();
    let before = status_opens_on_this_thread();
    let wait = running.wait_owned();
    assert_eq!(status_opens_on_this_thread() - before, 1);
    assert!(handle_detach_handoff_pending(
        wait.inner.as_ref().unwrap().token.event()
    ));
    drop(wait);
    legacy_owner_reap_root(root, &mut root_cleanup);
    drop(release);
}

/// An explicit async driver created from an ownerless token after detach
/// still notes the handoff: its affinity binds this owner thread.
#[test]
#[cfg(not(sanitized))]
fn ownerless_explicit_async_driver_after_detach_notes_handoff() {
    let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
    let running = ownerless_detached_running(tid);
    let driver = running.wait_owned_on_ptracer_thread().into_driver();
    assert!(handle_detach_handoff_pending(
        driver.inner.inner.as_ref().unwrap().token.event()
    ));
    drop(driver);
    legacy_owner_reap_root(root, &mut root_cleanup);
    drop(release);
}

/// The synchronous counterpart of the explicit-driver control above.
#[test]
#[cfg(not(sanitized))]
fn ownerless_explicit_sync_driver_after_detach_notes_handoff() {
    let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
    let running = ownerless_detached_running(tid);
    let driver = running.wait_sync_on_ptracer_thread().into_driver();
    assert!(handle_detach_handoff_pending(
        driver.input.as_ref().unwrap().1.event()
    ));
    drop(driver);
    legacy_owner_reap_root(root, &mut root_cleanup);
    drop(release);
}

/// Spawns a two-thread guest whose real parent is an intermediate
/// process, not this test. Its leader pauses; its member writes
/// `[leader, member]` and then execs `/bin/sleep` on command. Returns
/// the intermediate's cleanup, the guest leader, and the command pipe.
#[cfg(not(sanitized))]
fn grandchild_exec_guest() -> (Pid, TraceeCleanupGuard, Pid, OwnedFd) {
    extern "C" fn member(argument: *mut libc::c_void) -> *mut libc::c_void {
        let descriptors = unsafe { &*argument.cast::<[i32; 2]>() };
        let ids = [
            unsafe { libc::getpid() },
            unsafe { libc::syscall(libc::SYS_gettid) } as i32,
        ];
        if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) } != 0
            || unsafe { libc::write(descriptors[0], ids.as_ptr().cast(), 8) } != 8
        {
            unsafe { libc::_exit(125) };
        }
        let mut byte = 0u8;
        if unsafe { libc::read(descriptors[1], (&mut byte as *mut u8).cast(), 1) } != 1 {
            unsafe { libc::_exit(126) };
        }
        let argv = [c"sleep".as_ptr(), c"30".as_ptr(), std::ptr::null()];
        unsafe {
            libc::execv(c"/bin/sleep".as_ptr(), argv.as_ptr());
            libc::_exit(127);
        }
    }
    let [receipt, send_receipt] = legacy_pipe();
    let [execute, release_execute] = legacy_pipe();
    let intermediate = match unsafe { fork() }.unwrap() {
        ForkResult::Parent { child } => child,
        ForkResult::Child => {
            unsafe {
                libc::close(receipt.as_raw_fd());
                libc::close(release_execute.as_raw_fd());
            }
            if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) } != 0 {
                unsafe { libc::_exit(124) };
            }
            match unsafe { libc::fork() } {
                -1 => unsafe { libc::_exit(123) },
                0 => {
                    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) } != 0 {
                        unsafe { libc::_exit(122) };
                    }
                    let mut descriptors = [send_receipt.as_raw_fd(), execute.as_raw_fd()];
                    let mut thread = mem::MaybeUninit::<libc::pthread_t>::uninit();
                    if unsafe {
                        libc::pthread_create(
                            thread.as_mut_ptr(),
                            std::ptr::null(),
                            member,
                            descriptors.as_mut_ptr().cast(),
                        )
                    } != 0
                    {
                        unsafe { libc::_exit(121) };
                    }
                    loop {
                        unsafe { libc::pause() };
                    }
                }
                _ => loop {
                    // Never waits: the guest stays this process's child.
                    unsafe { libc::pause() };
                },
            }
        }
    };
    drop((send_receipt, execute));
    let cleanup = TraceeCleanupGuard::new(intermediate).unwrap();
    let mut readiness = libc::pollfd {
        fd: receipt.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    assert_eq!(
        unsafe { libc::poll(&mut readiness, 1, TRACEE_WAIT_TIMEOUT.as_millis() as i32) },
        1
    );
    let mut ids = [0u8; 8];
    fs::File::from(receipt).read_exact(&mut ids).unwrap();
    let leader = Pid::from_raw(i32::from_ne_bytes(ids[..4].try_into().unwrap()));
    let member = Pid::from_raw(i32::from_ne_bytes(ids[4..].try_into().unwrap()));
    assert_ne!(leader, intermediate);
    assert_ne!(leader, member);
    (intermediate, cleanup, leader, release_execute)
}

/// Liveness: an owner-bearing explicit wait created while attached must
/// not keep a generation from retiring once its task becomes permanently
/// untraced. Only the leader is seized (no PTRACE_O_TRACECLONE); its
/// untraced member execs, so de_thread gives the member the leader's PID
/// and start time. The owner stays alive, nothing reattaches, and this
/// test is not the guest's parent, so the worker's wait reports ECHILD.
#[tokio::test(flavor = "current_thread")]
#[cfg(not(sanitized))]
async fn attached_owner_wait_resolves_after_nonleader_exec_untraces() {
    attached_owner_wait_after_nonleader_exec_case(false).await;
}

/// The forced-legacy arm: the seized leader has a `LegacyLeader` identity.
/// A non-leader `Procfs` target cannot take this shape, because the exec
/// that untraces it also ends its generation.
#[tokio::test(flavor = "current_thread")]
#[cfg(not(sanitized))]
async fn forced_legacy_attached_owner_wait_resolves_after_nonleader_exec_untraces() {
    attached_owner_wait_after_nonleader_exec_case(true).await;
}

#[cfg(not(sanitized))]
async fn attached_owner_wait_after_nonleader_exec_case(force_legacy: bool) {
    let (intermediate, mut intermediate_cleanup, leader, execute) = grandchild_exec_guest();
    let _legacy = force_legacy.then(|| LegacyThreadGroup::new(leader));
    let running =
        Running::seize_on_ptracer_thread(leader.into(), Options::PTRACE_O_EXITKILL).unwrap();
    running.interrupt().unwrap();
    let (stopped, event) = running
        .wait_sync_on_ptracer_thread()
        .wait()
        .unwrap()
        .assume_stopped();
    assert_eq!(event, crate::Event::Stop);
    assert!(stopped.1.ptracer_owner.is_some());
    let identity = stopped.1.event().identity().unwrap();
    assert_eq!(
        matches!(identity.pidfd, ThreadHandle::LegacyLeader { .. }),
        force_legacy
    );
    let running = stopped.resume(None).unwrap();
    let mut driver = running.wait_owned_on_ptracer_thread().into_driver();
    assert_eq!(
        unsafe { libc::write(execute.as_raw_fd(), b"x".as_ptr().cast(), 1) },
        1
    );
    // Poll, which starts the worker, only once the exec has replaced the
    // leader. A worker already blocked in waitid across de_thread can miss
    // its only wakeup and hang: de_thread swaps the PIDs before it wakes
    // the tracer, so the wakeup names a task that no longer carries the
    // waited PID. That separate hang is tracked as dev-hermit bead
    // dh-12yeks; this test pins retirement, not that wakeup.
    legacy_owner_until(|| {
        let status = fs::read_to_string(format!("/proc/{leader}/status")).unwrap_or_default();
        status.lines().any(|line| line == "Name:\tsleep")
            && status.lines().any(|line| line == "TracerPid:\t0")
    });
    let result = tokio::time::timeout(
        TRACEE_WAIT_TIMEOUT,
        futures::future::poll_fn(|cx| driver.poll_on_ptracer_thread(cx)),
    )
    .await;
    println!("ACTUAL_UNTRACED_AFTER_NONLEADER_EXEC_RESULT {result:?}");
    assert!(
        matches!(result, Ok(Err(OwnedWaitError::Errno(Errno::ECHILD)))),
        "owner-bearing attached wait did not retire with ECHILD after its task became untraced: {result:?}"
    );
    drop(driver);
    assert_eq!(unsafe { libc::kill(leader.as_raw(), libc::SIGKILL) }, 0);
    legacy_owner_reap_root(intermediate, &mut intermediate_cleanup);
}

/// The de_thread window: once an untraced non-leader has exec'd, it holds
/// the resumed leader's TID (`exchange_tids`), so a TracerPid read made now
/// returns 0. A wait built on the resume's running state only after the
/// exec still skips the read, by deliberate choice: the release is treated
/// as retirement, not as a handoff that no reattach will complete. The wait
/// records no note, as the wait built before the exec in
/// [`attached_owner_wait_resolves_after_nonleader_exec_untraces`] does, and
/// retires with ECHILD in the same way: the better-defined outcome. A read
/// here would instead record a note bound to the live owner and hold off
/// retirement for as long as the wait lives.
#[tokio::test(flavor = "current_thread")]
#[cfg(not(sanitized))]
async fn resumed_owner_wait_built_after_nonleader_exec_records_no_note() {
    const NAME: &str = "resumed_owner_wait_built_after_nonleader_exec_records_no_note";
    if zero_read_test_runs_alone(NAME) {
        return;
    }
    assert!(resumed_owner_wait_after_nonleader_exec_case(false, false).await);
    emit_completion_marker(ZERO_READ_ALONE_MARKER);
}

/// The forced-legacy arm of
/// [`resumed_owner_wait_built_after_nonleader_exec_records_no_note`]: the
/// seized leader has a `LegacyLeader` identity, as on a kernel without
/// thread pidfds.
#[tokio::test(flavor = "current_thread")]
#[cfg(not(sanitized))]
async fn forced_legacy_resumed_owner_wait_built_after_nonleader_exec_records_no_note() {
    const NAME: &str =
        "forced_legacy_resumed_owner_wait_built_after_nonleader_exec_records_no_note";
    if zero_read_test_runs_alone(NAME) {
        return;
    }
    assert!(resumed_owner_wait_after_nonleader_exec_case(true, false).await);
    emit_completion_marker(ZERO_READ_ALONE_MARKER);
}

/// The colliding-task variant of
/// [`resumed_owner_wait_built_after_nonleader_exec_records_no_note`].
/// Between the exec and the wait build, the tracer detaches another task it
/// holds stopped, whose TID is the leader's plus 4,096: unrelated to the
/// leader, but sharing its slot in a table indexed by TID modulo 4,096. That
/// detach must not cancel the leader's mark: the wait still makes no read,
/// records no note and retires with ECHILD. It runs in a fresh PID
/// namespace, where clone3 can choose the other task's TID.
#[cfg_attr(
    fbcode_build,
    ignore = "fbsource-disabled: sandcastle-env: needs mount(2) of /proc in a fresh user and PID namespace"
)]
#[tokio::test(flavor = "current_thread")]
#[cfg(not(sanitized))]
async fn resumed_owner_wait_after_nonleader_exec_ignores_another_tasks_detach() {
    another_tasks_detach_case(
        "resumed_owner_wait_after_nonleader_exec_ignores_another_tasks_detach",
        false,
    )
    .await;
}

/// The forced-legacy arm of
/// [`resumed_owner_wait_after_nonleader_exec_ignores_another_tasks_detach`].
#[cfg_attr(
    fbcode_build,
    ignore = "fbsource-disabled: sandcastle-env: needs mount(2) of /proc in a fresh user and PID namespace"
)]
#[tokio::test(flavor = "current_thread")]
#[cfg(not(sanitized))]
async fn forced_legacy_resumed_owner_wait_after_nonleader_exec_ignores_another_tasks_detach() {
    another_tasks_detach_case(
        "forced_legacy_resumed_owner_wait_after_nonleader_exec_ignores_another_tasks_detach",
        true,
    )
    .await;
}

/// How far above the leader's TID the colliding task's TID is.
#[cfg(not(sanitized))]
const COLLIDING_TID_OFFSET: i32 = 4096;

/// Runs one colliding-task test in a fresh user and PID namespace.
///
/// Unlike the other PID-namespace tests, which pass when the namespace or
/// clone3(set_tid) is refused, these two then fail, always, naming the test
/// and the refused facility: they are the only check that another task's
/// detach cannot cancel the resumed leader's mark, so they must not pass
/// without running. There is no opt-out.
#[cfg(not(sanitized))]
async fn another_tasks_detach_case(name: &str, force_legacy: bool) {
    const INNER: &str = "SAFEPTRACE_ANOTHER_TASKS_DETACH_INNER";
    const MARKER: &str = "ACTUAL_ANOTHER_TASKS_DETACH_EXERCISED";
    const UNAVAILABLE: &str = "ANOTHER_TASKS_DETACH_UNAVAILABLE";
    if env::var_os(INNER).is_none() {
        let output =
            run_exact_in_pid_namespace_bounded(&format!("notifier::test::{name}"), &[(INNER, "1")]);
        match classify_exact_reuse_output(output.as_ref(), MARKER, UNAVAILABLE).unwrap() {
            ExactReuseOutcome::Exercised => emit_completion_marker(MARKER),
            ExactReuseOutcome::Unavailable => panic!(
                "{name} FAILED: it did not run, because {}. It has no opt-out",
                colliding_task_refusal(output.as_ref(), UNAVAILABLE)
            ),
        }
        return;
    }
    if resumed_owner_wait_after_nonleader_exec_case(force_legacy, true).await {
        emit_completion_marker(MARKER);
    } else {
        println!("{UNAVAILABLE}");
    }
}

/// Which facility an unavailable colliding-task run was refused, as
/// classified by `classify_exact_reuse_output`.
#[cfg(not(sanitized))]
fn colliding_task_refusal(output: Option<&Output>, unavailable: &str) -> String {
    let Some(output) = output else {
        return "`unshare` is not installed, so no user and PID namespace could be created"
            .to_owned();
    };
    if String::from_utf8_lossy(&output.stdout).contains(unavailable) {
        return "clone3(set_tid) was refused inside the user and PID namespace".to_owned();
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let denial = stderr
        .lines()
        .find(|line| line.starts_with("unshare: "))
        .unwrap_or("no unshare error line");
    format!("the user and PID namespace was refused ({denial})")
}

/// A child of this thread at exactly TID `requested`, stopped by
/// PTRACE_TRACEME and SIGSTOP and held through an explicit capability; once
/// resumed it exits 42. `None` when clone3(set_tid) is refused, as it is
/// outside a PID namespace this process owns.
#[cfg(not(sanitized))]
fn traced_child_at(requested: Pid) -> Option<Stopped> {
    #[repr(C)]
    #[derive(Default)]
    struct CloneArgs {
        flags: u64,
        pidfd: u64,
        child_tid: u64,
        parent_tid: u64,
        exit_signal: u64,
        stack: u64,
        stack_size: u64,
        tls: u64,
        set_tid: u64,
        set_tid_size: u64,
        cgroup: u64,
    }
    let mut tid = requested.as_raw();
    let args = CloneArgs {
        exit_signal: libc::SIGCHLD as u64,
        set_tid: std::ptr::from_mut(&mut tid) as u64,
        set_tid_size: 1,
        ..CloneArgs::default()
    };
    // Under the spawn/fork lock, like every raw creation in the lib tests;
    // errno is read inside it, before the guard's release.
    let (result, error) = crate::test_fork::exclusive(|| {
        let result = unsafe { libc::syscall(libc::SYS_clone3, &args, mem::size_of::<CloneArgs>()) };
        (result, Errno::last())
    });
    if result == -1 {
        assert!(
            matches!(error, Errno::EPERM | Errno::EACCES | Errno::ENOSYS),
            "unexpected clone3(set_tid) refusal: {error}"
        );
        return None;
    }
    if result == 0 {
        crate::traceme_and_stop().unwrap();
        unsafe { libc::_exit(42) };
    }
    let child = Pid::from_raw(result as i32);
    assert_eq!(child, requested, "clone3 did not create the requested TID");
    Some(
        stopped_tracee_bounded(child, |pid| {
            Stopped::new_unchecked_on_ptracer_thread(pid).unwrap()
        })
        .unwrap(),
    )
}

/// T5's body. With `colliding`, the tracer also holds a stopped task at the
/// leader's TID plus [`COLLIDING_TID_OFFSET`] and detaches it between the
/// exec and the wait build. Returns false, having done nothing else, when
/// that task cannot be created.
#[cfg(not(sanitized))]
async fn resumed_owner_wait_after_nonleader_exec_case(force_legacy: bool, colliding: bool) -> bool {
    let (intermediate, mut intermediate_cleanup, leader, execute) = grandchild_exec_guest();
    let other = if colliding {
        let Some(other) = traced_child_at(Pid::from_raw(leader.as_raw() + COLLIDING_TID_OFFSET))
        else {
            assert_eq!(unsafe { libc::kill(leader.as_raw(), libc::SIGKILL) }, 0);
            legacy_owner_reap_root(intermediate, &mut intermediate_cleanup);
            return false;
        };
        Some(other)
    } else {
        None
    };
    let _legacy = force_legacy.then(|| LegacyThreadGroup::new(leader));
    let running =
        Running::seize_on_ptracer_thread(leader.into(), Options::PTRACE_O_EXITKILL).unwrap();
    running.interrupt().unwrap();
    let (stopped, event) = running
        .wait_sync_on_ptracer_thread()
        .wait()
        .unwrap()
        .assume_stopped();
    assert_eq!(event, crate::Event::Stop);
    assert!(stopped.1.ptracer_owner.is_some());
    let running = stopped.resume(None).unwrap();
    assert_eq!(
        unsafe { libc::write(execute.as_raw_fd(), b"x".as_ptr().cast(), 1) },
        1
    );
    legacy_owner_until(|| {
        let status = fs::read_to_string(format!("/proc/{leader}/status")).unwrap_or_default();
        status.lines().any(|line| line == "Name:\tsleep")
            && status.lines().any(|line| line == "TracerPid:\t0")
    });
    // The other task's detach, by the same tracer, before the wait exists.
    let other = other.map(|other| {
        let pid = other.pid();
        drop(other.detach(None).unwrap());
        pid
    });
    // Built only now, when a TracerPid read would return 0.
    let reads = tracer_pid_reads();
    let mut driver = running.wait_owned_on_ptracer_thread().into_driver();
    assert_eq!(
        tracer_pid_reads(),
        reads,
        "a wait on the resume's running state must not read TracerPid after the exec"
    );
    assert!(
        driver.inner.detached_wait.is_none(),
        "a wait on the resume's running state must record no note after the exec"
    );
    let result = tokio::time::timeout(
        TRACEE_WAIT_TIMEOUT,
        futures::future::poll_fn(|cx| driver.poll_on_ptracer_thread(cx)),
    )
    .await;
    assert!(
        matches!(result, Ok(Err(OwnedWaitError::Errno(Errno::ECHILD)))),
        "a wait built after the exec did not retire with ECHILD: {result:?}"
    );
    drop(driver);
    assert_eq!(unsafe { libc::kill(leader.as_raw(), libc::SIGKILL) }, 0);
    legacy_owner_reap_root(intermediate, &mut intermediate_cleanup);
    if let Some(other) = other {
        let status = waitpid_status_bounded(other.into(), 0, TRACEE_WAIT_TIMEOUT).unwrap();
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 42);
    }
    true
}

#[cfg(not(sanitized))]
fn assert_procfs_identity(token: &TraceeToken) {
    assert!(matches!(
        token.event().identity().unwrap().pidfd,
        ThreadHandle::Procfs { .. }
    ));
}

/// Seizes the forced-legacy member on this thread, then returns an
/// ownerless Running for it after detaching. The ownerless tokens are built
/// on a second thread: that thread is not the tracer, so it cannot capture
/// an owner, and it shares this thread's `Procfs` identity. Also returns
/// the attached ownerless public wait's status opens and handoff state.
#[cfg(not(sanitized))]
fn forced_legacy_ownerless_running(tid: Pid) -> (Running, usize, bool) {
    let stopped = seized_stopped_sync(tid);
    assert_procfs_identity(&stopped.1);
    let (opens, pending, ownerless) = thread::spawn(move || {
        let running = Running::new_on_ptracer_thread(tid.into()).unwrap();
        assert!(running.1.ptracer_owner.is_none());
        assert_procfs_identity(&running.1);
        let before = status_opens_on_this_thread();
        let wait = running.wait_owned();
        let opens = status_opens_on_this_thread() - before;
        let pending = handle_detach_handoff_pending(wait.inner.as_ref().unwrap().token.event());
        drop(wait);
        let kept = Running::new_on_ptracer_thread(tid.into()).unwrap();
        assert!(kept.1.ptracer_owner.is_none());
        (opens, pending, kept)
    })
    .join()
    .unwrap();
    // Detach through the owner's capability. The kept ownerless Running
    // names the same generation, now untraced.
    drop(stopped.detach(None).unwrap());
    assert_procfs_identity(&ownerless.1);
    (ownerless, opens, pending)
}

/// The forced-legacy arm of [`ownerless_public_wait_opens_no_status`]: a
/// non-leader with a `Procfs` identity. The skip runs before any identity
/// inspection, so it applies to legacy identities too.
#[test]
#[cfg(not(sanitized))]
fn forced_legacy_ownerless_public_wait_opens_no_status() {
    let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
    let _legacy = LegacyThreadGroup::new(root);
    let (running, attached_opens, attached_pending) = forced_legacy_ownerless_running(tid);
    assert_eq!(
        attached_opens, 0,
        "attached ownerless legacy public wait opened status"
    );
    assert!(!attached_pending);
    let before = status_opens_on_this_thread();
    let detached = running.wait_owned();
    assert_eq!(
        status_opens_on_this_thread() - before,
        0,
        "detached ownerless legacy public wait opened status"
    );
    assert!(!handle_detach_handoff_pending(
        detached.inner.as_ref().unwrap().token.event()
    ));
    drop(detached);
    legacy_owner_reap_root(root, &mut root_cleanup);
    drop(release);
}

/// The forced-legacy arm of
/// [`owner_bearing_public_wait_after_detach_notes_handoff`].
#[test]
#[cfg(not(sanitized))]
fn forced_legacy_owner_bearing_public_wait_after_detach_notes_handoff() {
    let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
    let _legacy = LegacyThreadGroup::new(root);
    let stopped = seized_stopped_sync(tid);
    assert!(stopped.1.ptracer_owner.is_some());
    assert_procfs_identity(&stopped.1);
    let running = stopped.detach(None).unwrap();
    let before = status_opens_on_this_thread();
    let wait = running.wait_owned();
    assert_eq!(status_opens_on_this_thread() - before, 1);
    assert!(handle_detach_handoff_pending(
        wait.inner.as_ref().unwrap().token.event()
    ));
    drop(wait);
    legacy_owner_reap_root(root, &mut root_cleanup);
    drop(release);
}

/// The forced-legacy counterpart of the explicit-driver controls. A
/// `Procfs` identity cannot bind an owner once its task is untraced, so an
/// explicit driver built from an ownerless token after detach records an
/// ownerless detached wait that grants no exemption, at base as here. What
/// N0 must keep is that both explicit drivers still take that record.
#[test]
#[cfg(not(sanitized))]
fn forced_legacy_ownerless_explicit_drivers_after_detach_keep_their_record() {
    let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
    let _legacy = LegacyThreadGroup::new(root);
    let (running, _, _) = forced_legacy_ownerless_running(tid);
    let generation = running.generation();
    let driver = running.wait_owned_on_ptracer_thread().into_driver();
    assert!(driver.inner.detached_wait.is_some());
    assert!(!handle_detach_handoff_pending(
        driver.inner.inner.as_ref().unwrap().token.event()
    ));
    drop(driver);
    // The same ownerless generation, retained before the first driver.
    let running = Running::from_token(generation.0, generation.1);
    assert!(running.1.ptracer_owner.is_none());
    let driver = running.wait_sync_on_ptracer_thread().into_driver();
    assert!(driver.detached_wait.is_some());
    assert!(!handle_detach_handoff_pending(
        driver.input.as_ref().unwrap().1.event()
    ));
    drop(driver);
    legacy_owner_reap_root(root, &mut root_cleanup);
    drop(release);
}

#[tokio::test(flavor = "current_thread")]
#[cfg(not(sanitized))]
async fn explicit_copied_owner_namespace_refuses_before_consuming_any_report() {
    const NAME: &str = "explicit_copied_owner_namespace_refuses_before_consuming_any_report";
    const INNER: &str = "SAFEPTRACE_COPIED_OWNER_NAMESPACE_INNER";
    const MARKER: &str = "ACTUAL_EXPLICIT_COPIED_OWNER_NAMESPACE_REFUSAL_EXERCISED";
    if env::var_os(INNER).is_none() {
        let output =
            run_exact_in_pid_namespace_bounded(&format!("notifier::test::{NAME}"), &[(INNER, "1")])
                .expect("start copied-owner namespace control");
        assert!(output.status.success(), "copied-owner control: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .any(|line| line == MARKER)
        );
        print!("{}", String::from_utf8_lossy(&output.stdout));
        eprint!("{}", String::from_utf8_lossy(&output.stderr));
        return;
    }
    assert_eq!(nix::unistd::getpid().as_raw(), 1);
    // The harness thread number is not fixed. The proof below constructs
    // an actual equal-TID owner collision in its fresh descendant namespace.
    assert_ne!(
        nix::unistd::gettid().as_raw(),
        nix::unistd::getpid().as_raw()
    );
    for forced in [false, true] {
        for realign_proc in [false, true] {
            let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
            let _force = forced.then(|| LegacyThreadGroup::new(root));
            let running =
                Running::seize_on_ptracer_thread(tid.into(), legacy_thread_options()).unwrap();
            let terminal = running.terminal_cleanup();
            let native = terminal.has_thread_pidfd().unwrap();
            if forced {
                assert!(
                    !native,
                    "forced copied-owner cell did not select legacy mode"
                );
            }
            terminal.ensure_registered().unwrap();
            let original = running.1.event().clone();
            let sync = Running::from_token(running.0, running.1.clone())
                .wait_sync_on_ptracer_thread()
                .into_driver();
            let exit = running.exit_event_on_ptracer_thread().into_driver();
            let cleanup = running.terminal_cleanup_on_ptracer_thread().into_driver();
            running.interrupt().unwrap();
            let mut owned = running.wait_owned_on_ptracer_thread().into_driver();
            let owner = owned.affinity.owner.as_ref().unwrap().clone();
            assert_eq!(owner.tid.as_raw(), nix::unistd::gettid().as_raw());
            assert!(owner.is_current().unwrap());
            assert_eq!(original.identity().unwrap().pidfd_is_live(), Ok(true));
            let (resume, capture) = if native {
                legacy_owner_until(|| !terminal.queued_raw_statuses().is_empty());
                (None, None)
            } else {
                // Park the original observer outside its progress/status
                // locks before copying the process. The child never uses
                // the copied observer's channels or publication thread.
                let (captured, capture) = mpsc::sync_channel(1);
                let (resume, resumed) = mpsc::sync_channel(1);
                *original.event().legacy_worker_cycle_pause.lock() = Some(BoundedTestPause {
                    captured,
                    resume: resumed,
                });
                capture.recv_timeout(TRACEE_WAIT_TIMEOUT).unwrap();
                (Some(resume), Some(capture))
            };
            // libc fork first leaves one host thread. Only that intermediate
            // child unshares its own future PID/mount namespace; the original
            // owner A remains live and holds its actual original tracee.
            let intermediate = match unsafe { fork() }.unwrap() {
                ForkResult::Parent { child } => child,
                ForkResult::Child => {
                    assert_eq!(
                        unsafe { libc::unshare(libc::CLONE_NEWPID | libc::CLONE_NEWNS) },
                        0
                    );
                    assert_eq!(
                        unsafe {
                            libc::mount(
                                std::ptr::null(),
                                c"/".as_ptr(),
                                std::ptr::null(),
                                libc::MS_REC | libc::MS_PRIVATE,
                                std::ptr::null(),
                            )
                        },
                        0
                    );
                    let inner = match unsafe { fork() }.unwrap() {
                        ForkResult::Parent { child } => child,
                        ForkResult::Child => {
                            assert_eq!(nix::unistd::getpid().as_raw(), 1);
                            if realign_proc {
                                assert_eq!(
                                    unsafe {
                                        libc::mount(
                                            c"proc".as_ptr(),
                                            c"/proc".as_ptr(),
                                            c"proc".as_ptr(),
                                            0,
                                            std::ptr::null(),
                                        )
                                    },
                                    0
                                );
                            }
                            let proof = spawn_namespace_owner_collision(owner.tid, move || {
                                let mut sync = sync;
                                let mut exit = exit;
                                let mut cleanup = cleanup;
                                assert_eq!(nix::unistd::gettid().as_raw(), owner.tid.as_raw());
                                assert_eq!(nix::unistd::getpid().as_raw(), owner.tgid.as_raw());
                                assert!(
                                    owner.is_live().unwrap(),
                                    "original A retired during the control"
                                );
                                assert_eq!(
                                    original.identity().unwrap().current_tracer_pid(),
                                    Ok(owner.tid)
                                );
                                let target = retained_proc_status(
                                    original.identity().unwrap().proc_dir.as_raw_fd(),
                                )
                                .unwrap();
                                assert_eq!(target.pid, tid.into());
                                assert_eq!(target.tgid, root.into());
                                assert_eq!(target.tracer_pid, owner.tid);
                                // pidfd_send_signal refuses signaling an
                                // ancestor PID namespace from a descendant
                                // with EINVAL before permission/delivery.
                                // Keep that error exact; original liveness
                                // above comes from the retained directory,
                                // not from interpreting this denial.
                                assert_eq!(
                                    original.identity().unwrap().pidfd_is_live(),
                                    Err(Errno::EINVAL)
                                );
                                assert_eq!(
                                    require_aligned_proc_pid_namespace(),
                                    if realign_proc {
                                        Ok(())
                                    } else {
                                        Err(Errno::EXDEV)
                                    }
                                );
                                // Same namespace-relative gettid is not the
                                // same host task in the original pinned mount.
                                assert!(!owner.is_current().unwrap());
                                let (replacement, replacement_cleanup, stop) =
                                    legacy_owner_replacement(Some(tid))
                                        .expect("actual inner same-number child");
                                assert_eq!(replacement, tid);
                                let pending: Vec<_> = original
                                    .event()
                                    .status
                                    .lock()
                                    .pending
                                    .iter()
                                    .copied()
                                    .collect();
                                let exit_epoch =
                                    original.event().exit_epoch.load(Ordering::Acquire);
                                let waker = futures::task::noop_waker();
                                for _ in 0..2 {
                                    assert!(matches!(
                                        owned.poll_on_ptracer_thread(&mut Context::from_waker(
                                            &waker
                                        )),
                                        Poll::Ready(Err(OwnedWaitError::Errno(Errno::EPERM)))
                                    ));
                                    assert!(matches!(
                                        exit.poll_on_ptracer_thread(&mut Context::from_waker(
                                            &waker
                                        )),
                                        Poll::Ready(Err(Error::Errno(Errno::EPERM)))
                                    ));
                                    assert_eq!(
                                        cleanup.progress_on_ptracer_thread(),
                                        Err(Errno::EPERM)
                                    );
                                    assert!(matches!(
                                        cleanup.reserve_pending_on_ptracer_thread(Duration::ZERO),
                                        Err(Errno::EPERM)
                                    ));
                                    assert!(matches!(
                                        sync.wait_on_ptracer_thread(),
                                        Err(OwnedWaitError::Errno(Errno::EPERM))
                                    ));
                                    assert_eq!(
                                        owned.inner.inner.as_ref().unwrap().token.event(),
                                        &original
                                    );
                                    assert_eq!(sync.input.as_ref().unwrap().1.event(), &original);
                                    assert_eq!(
                                        original
                                            .event()
                                            .status
                                            .lock()
                                            .pending
                                            .iter()
                                            .copied()
                                            .collect::<Vec<_>>(),
                                        pending
                                    );
                                    assert_eq!(
                                        original.event().exit_epoch.load(Ordering::Acquire),
                                        exit_epoch
                                    );
                                    assert_eq!(
                                        legacy_owner_observe(replacement, WaitPidFlag::WSTOPPED),
                                        stop,
                                        "copied authority consumed an inner replacement report"
                                    );
                                }
                                // Report preservation above is checked in
                                // the inherited mount as well. Align only
                                // this child's cleanup view afterward so
                                // the unchanged actual-reap/absence helper
                                // names B's reaped child rather than A's
                                // still-live ancestor target.
                                if !realign_proc {
                                    assert_eq!(
                                        unsafe {
                                            libc::mount(
                                                c"proc".as_ptr(),
                                                c"/proc".as_ptr(),
                                                c"proc".as_ptr(),
                                                0,
                                                std::ptr::null(),
                                            )
                                        },
                                        0
                                    );
                                }
                                legacy_owner_finish_replacement(
                                    replacement,
                                    replacement_cleanup,
                                    stop,
                                );
                                assert!(owner.is_live().unwrap());
                                let target = retained_proc_status(
                                    original.identity().unwrap().proc_dir.as_raw_fd(),
                                )
                                .unwrap();
                                assert_eq!(target.pid, tid.into());
                                assert_eq!(target.tgid, root.into());
                                assert_eq!(target.tracer_pid, owner.tid);
                                assert_eq!(
                                    original.identity().unwrap().pidfd_is_live(),
                                    Err(Errno::EINVAL)
                                );
                                println!(
                                    "COPIED_OWNER_REFUSAL native={native} forced={forced} realigned={realign_proc} current_tid={} original_tid={} original_live=true target_live=true ancestor_signal0=EINVAL replacement_stop_preserved=true replacement_exit=42",
                                    nix::unistd::gettid(),
                                    owner.tid
                                );
                            });
                            proof.join().unwrap();
                            unsafe { libc::_exit(0) };
                        }
                    };
                    let status = waitpid_status_bounded(inner, 0, TRACEE_WAIT_TIMEOUT).unwrap();
                    assert!(libc::WIFEXITED(status));
                    assert_eq!(libc::WEXITSTATUS(status), 0);
                    unsafe { libc::_exit(0) };
                }
            };
            let status = waitpid_status_bounded(intermediate, 0, TRACEE_WAIT_TIMEOUT).unwrap();
            assert!(libc::WIFEXITED(status));
            assert_eq!(libc::WEXITSTATUS(status), 0);
            assert!(owner.is_current().unwrap());
            assert_eq!(original.identity().unwrap().pidfd_is_live(), Ok(true));
            if let Some(resume) = resume {
                resume.send(()).unwrap();
            }
            drop(capture);
            // A's SAME original driver remains usable after every foreign
            // copy refuses. Finish actual original stop, EXIT23 and DONE.
            let (stopped, event) = tokio::time::timeout(
                TRACEE_WAIT_TIMEOUT,
                futures::future::poll_fn(|cx| owned.poll_on_ptracer_thread(cx)),
            )
            .await
            .unwrap()
            .unwrap()
            .assume_stopped();
            assert_eq!(event, crate::Event::Stop);
            let exit = stopped.exit_event_on_ptracer_thread();
            let running = stopped.resume(None).unwrap();
            assert_eq!(
                unsafe { libc::write(release.as_raw_fd(), b"x".as_ptr().cast(), 1) },
                1
            );
            let stopped = tokio::time::timeout(TRACEE_WAIT_TIMEOUT, exit)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(stopped.getevent().unwrap(), 23 << 8);
            drop(running);
            assert_eq!(
                tokio::time::timeout(
                    TRACEE_WAIT_TIMEOUT,
                    stopped.resume(None).unwrap().wait_owned_on_ptracer_thread()
                )
                .await
                .unwrap()
                .unwrap()
                .assume_exited(),
                (tid.into(), crate::ExitStatus::Exited(23))
            );
            assert!(terminal.wait(TRACEE_WAIT_TIMEOUT));
            legacy_owner_reap_root(root, &mut root_cleanup);
            assert!(!std::path::Path::new(&format!("/proc/{tid}")).exists());
        }
    }
    emit_completion_marker(MARKER);
}

#[tokio::test(flavor = "current_thread")]
#[cfg(not(sanitized))]
async fn explicit_original_owner_progresses_through_retained_proc_overmount() {
    const NAME: &str = "explicit_original_owner_progresses_through_retained_proc_overmount";
    const INNER: &str = "SAFEPTRACE_OWNER_PROC_OVERMOUNT_INNER";
    const MARKER: &str = "ACTUAL_EXPLICIT_OWNER_PROC_OVERMOUNT_EXERCISED";
    if env::var_os(INNER).is_none() {
        let output =
            run_exact_in_pid_namespace_bounded(&format!("notifier::test::{NAME}"), &[(INNER, "1")])
                .expect("start original-owner overmount control");
        assert!(
            output.status.success(),
            "owner overmount control: {output:?}"
        );
        assert!(
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .any(|line| line == MARKER)
        );
        print!("{}", String::from_utf8_lossy(&output.stdout));
        eprint!("{}", String::from_utf8_lossy(&output.stderr));
        return;
    }
    for forced in [false, true] {
        let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
        let _force = forced.then(|| LegacyThreadGroup::new(root));
        let running =
            Running::seize_on_ptracer_thread(tid.into(), legacy_thread_options()).unwrap();
        let terminal = running.terminal_cleanup();
        terminal.ensure_registered().unwrap();
        let native = terminal.has_thread_pidfd().unwrap();
        if forced {
            assert!(!native, "forced overmount cell did not select legacy mode");
        }
        let generation = running.generation();
        let owner = running.1.ptracer_owner.as_ref().unwrap().clone();
        let mut cleanup = running.terminal_cleanup_on_ptracer_thread().into_driver();
        let mut owned = running.wait_owned_on_ptracer_thread().into_driver();
        assert_eq!(
            unsafe {
                libc::mount(
                    c"tmpfs".as_ptr(),
                    c"/proc".as_ptr(),
                    c"tmpfs".as_ptr(),
                    libc::MS_NOSUID | libc::MS_NODEV,
                    c"size=4096".as_ptr().cast(),
                )
            },
            0
        );
        assert!(
            matches!(fs::read("/proc/thread-self/status"), Err(error) if error.raw_os_error() == Some(libc::ENOENT))
        );
        assert_eq!(require_aligned_proc_pid_namespace(), Err(Errno::EXDEV));
        assert!(
            owner.is_current().unwrap(),
            "a later absolute overmount changed the original host identity"
        );
        assert_eq!(
            owner.proc_root.current_thread_status().unwrap().pid,
            owner.tid
        );
        // Retained root/target/host descriptors permit the actual original
        // owner to register progress, consume a stop, resume and reap.
        let event_handle = owned.inner.inner.as_ref().unwrap().token.event();
        Running::from_token(
            tid.into(),
            owned.inner.inner.as_ref().unwrap().token.clone(),
        )
        .interrupt()
        .unwrap();
        let event_before = event_handle.clone();
        cleanup.progress_on_ptracer_thread().unwrap();
        let (stopped, event) = tokio::time::timeout(
            TRACEE_WAIT_TIMEOUT,
            futures::future::poll_fn(|cx| owned.poll_on_ptracer_thread(cx)),
        )
        .await
        .unwrap()
        .unwrap()
        .assume_stopped();
        assert_eq!(event, crate::Event::Stop);
        assert_eq!(stopped.generation(), generation);
        assert_eq!(stopped.1.event(), &event_before);
        let observed = stopped.observation().sample(false);
        assert_eq!(observed.refusal(), None);
        assert_eq!(observed.siginfo().unwrap().unwrap().signo, libc::SIGTRAP);
        assert_eq!(observed.pidfd_live(), Some(Ok(true)));
        let exit = stopped.exit_event_on_ptracer_thread();
        let running = stopped.resume(None).unwrap();
        assert_eq!(
            unsafe { libc::write(release.as_raw_fd(), b"x".as_ptr().cast(), 1) },
            1
        );
        let stopped = tokio::time::timeout(TRACEE_WAIT_TIMEOUT, exit)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stopped.getevent().unwrap(), 23 << 8);
        drop(running);
        assert_eq!(
            tokio::time::timeout(
                TRACEE_WAIT_TIMEOUT,
                stopped.resume(None).unwrap().wait_owned_on_ptracer_thread()
            )
            .await
            .unwrap()
            .unwrap()
            .assume_exited(),
            (tid.into(), crate::ExitStatus::Exited(23))
        );
        assert!(cleanup.wait_on_ptracer_thread(TRACEE_WAIT_TIMEOUT).unwrap());
        assert_eq!(
            terminal.observed_exit_status(),
            Ok(Some(crate::ExitStatus::Exited(23)))
        );
        assert_eq!(
            terminal.event.identity().unwrap().pidfd_is_live(),
            Ok(false)
        );
        assert_eq!(
            unsafe { libc::umount2(c"/proc".as_ptr(), libc::MNT_DETACH) },
            0
        );
        require_aligned_proc_pid_namespace().unwrap();
        legacy_owner_reap_root(root, &mut root_cleanup);
        assert!(!std::path::Path::new(&format!("/proc/{tid}")).exists());
        println!(
            "ORIGINAL_OWNER_OVERMOUNT native={native} forced={forced} actual_exit=23 done=true root_reaped=true member_absent=true"
        );
    }
    emit_completion_marker(MARKER);
}

#[tokio::test(flavor = "current_thread")]
#[cfg(not(sanitized))]
async fn explicit_copied_stopped_namespace_refuses_numeric_ptrace() {
    const NAME: &str = "explicit_copied_stopped_namespace_refuses_numeric_ptrace";
    const INNER: &str = "SAFEPTRACE_COPIED_STOPPED_NAMESPACE_INNER";
    const MARKER: &str = "ACTUAL_EXPLICIT_COPIED_PTRACE_NAMESPACE_REFUSAL_EXERCISED";
    if env::var_os(INNER).is_none() {
        let output =
            run_exact_in_pid_namespace_bounded(&format!("notifier::test::{NAME}"), &[(INNER, "1")])
                .expect("start copied stopped-state control");
        assert!(
            output.status.success(),
            "copied stopped-state control: {output:?}"
        );
        assert!(
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .any(|line| line == MARKER)
        );
        print!("{}", String::from_utf8_lossy(&output.stdout));
        eprint!("{}", String::from_utf8_lossy(&output.stderr));
        return;
    }
    assert_eq!(nix::unistd::getpid().as_raw(), 1);
    // The harness thread number is not fixed. The proof below constructs
    // an actual equal-TID owner collision in its fresh descendant namespace.
    assert_ne!(
        nix::unistd::gettid().as_raw(),
        nix::unistd::getpid().as_raw()
    );
    for forced in [false, true] {
        for realign_proc in [false, true] {
            let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
            let _force = forced.then(|| LegacyThreadGroup::new(root));
            let running =
                Running::seize_on_ptracer_thread(tid.into(), legacy_thread_options()).unwrap();
            running.interrupt().unwrap();
            // A actually consumes the kernel's original stop through the
            // named synchronous API before copying its stopped generation.
            let (stopped, event) = running
                .wait_sync_on_ptracer_thread()
                .wait()
                .unwrap()
                .assume_stopped();
            assert_eq!(event, crate::Event::Stop);
            let generation = stopped.generation();
            let terminal = stopped.terminal_cleanup_on_ptracer_thread().into_driver();
            let native = terminal.shared().has_thread_pidfd().unwrap();
            if forced {
                assert!(
                    !native,
                    "forced copied ptrace cell did not select legacy mode"
                );
            }
            let original = stopped.1.event().clone();
            assert_eq!(
                original.event().worker_state.load(Ordering::Acquire),
                WORKER_NOT_STARTED
            );
            assert_eq!(
                original.event().wait_owner.load(Ordering::Acquire),
                WAIT_OWNER_NONE
            );
            let owner = stopped.1.ptracer_owner.as_ref().unwrap().clone();
            assert!(owner.is_current().unwrap());
            assert_eq!(original.identity().unwrap().pidfd_is_live(), Ok(true));
            let original_siginfo = stopped.getsiginfo().unwrap();
            assert_eq!(original_siginfo.si_signo, libc::SIGTRAP);
            assert_eq!(
                original_siginfo.si_code,
                libc::SIGTRAP | (libc::PTRACE_EVENT_STOP << 8)
            );
            let original_regs = stopped.getregs().unwrap();
            let original_observation = stopped.observation().sample(false);
            assert_eq!(original_observation.refusal(), None);
            assert_eq!(
                original_observation.siginfo().unwrap().unwrap().signo,
                libc::SIGTRAP
            );
            assert_eq!(original_observation.pidfd_live(), Some(Ok(true)));
            let copied_generation = generation.clone();
            let intermediate = match unsafe { fork() }.unwrap() {
                ForkResult::Parent { child } => child,
                ForkResult::Child => {
                    assert_eq!(
                        unsafe { libc::unshare(libc::CLONE_NEWPID | libc::CLONE_NEWNS) },
                        0
                    );
                    assert_eq!(
                        unsafe {
                            libc::mount(
                                std::ptr::null(),
                                c"/".as_ptr(),
                                std::ptr::null(),
                                libc::MS_REC | libc::MS_PRIVATE,
                                std::ptr::null(),
                            )
                        },
                        0
                    );
                    let inner = match unsafe { fork() }.unwrap() {
                        ForkResult::Parent { child } => child,
                        ForkResult::Child => {
                            if realign_proc {
                                assert_eq!(
                                    unsafe {
                                        libc::mount(
                                            c"proc".as_ptr(),
                                            c"/proc".as_ptr(),
                                            c"proc".as_ptr(),
                                            0,
                                            std::ptr::null(),
                                        )
                                    },
                                    0
                                );
                            }
                            let proof = spawn_namespace_owner_collision(owner.tid, move || {
                                assert_eq!(nix::unistd::gettid().as_raw(), owner.tid.as_raw());
                                assert_eq!(nix::unistd::getpid().as_raw(), owner.tgid.as_raw());
                                assert!(owner.is_live().unwrap());
                                assert!(!owner.is_current().unwrap());
                                let target = retained_proc_status(
                                    original.identity().unwrap().proc_dir.as_raw_fd(),
                                )
                                .unwrap();
                                assert_eq!(target.pid, tid.into());
                                assert_eq!(target.tgid, root.into());
                                assert_eq!(target.tracer_pid, owner.tid);
                                assert_eq!(
                                    original.identity().unwrap().pidfd_is_live(),
                                    Err(Errno::EINVAL)
                                );
                                assert_eq!(
                                    require_aligned_proc_pid_namespace(),
                                    if realign_proc {
                                        Ok(())
                                    } else {
                                        Err(Errno::EXDEV)
                                    }
                                );
                                let (receipt, emit) = nix::unistd::pipe().unwrap();
                                let emit_fd = emit.as_raw_fd();
                                let (replacement, replacement_cleanup, original_stop) = legacy_owner_replacement_after_stop(Some(tid), move || {
                                    assert_eq!(unsafe { libc::write(emit_fd, b"Q".as_ptr().cast(), 1) }, 1);
                                    assert_eq!(unsafe { libc::raise(libc::SIGSTOP) }, 0);
                                }).expect("actual same-number replacement with IPC and two real stops");
                                assert_eq!(replacement, tid);
                                let flags = WaitPidFlag::from_bits_retain(
                                    WaitPidFlag::WSTOPPED.bits()
                                        | WaitPidFlag::WNOHANG.bits()
                                        | libc::__WALL
                                        | libc::__WNOTHREAD,
                                );
                                assert_eq!(
                                    waitid::wait_raw(waitid::IdType::Pid(replacement), flags)
                                        .unwrap(),
                                    Some(original_stop)
                                );
                                let own_info = nix::sys::ptrace::getsiginfo(replacement).unwrap();
                                assert_eq!(own_info.si_signo, libc::SIGSTOP);
                                let mut copied = copied_generation.assume_stopped();
                                for _ in 0..2 {
                                    assert!(matches!(
                                        copied.getsiginfo(),
                                        Err(Error::Errno(Errno::EPERM))
                                    ));
                                    // A new observer constructed by B must
                                    // keep the copied explicit token's actual
                                    // owner instead of querying B's child.
                                    let observed = copied.observation().sample(false);
                                    assert_eq!(observed.refusal(), None);
                                    assert_eq!(observed.siginfo(), Some(Err(Errno::EPERM)));
                                    assert_eq!(observed.flags(), None);
                                    assert_eq!(observed.pidfd_live(), Some(Err(Errno::EINVAL)));
                                    let (retained, refusal) =
                                        copied.resume_retaining(None).unwrap_err();
                                    assert_eq!(refusal, Errno::EPERM);
                                    assert_eq!(retained.generation(), copied_generation);
                                    assert_eq!(retained.1.event(), &original);
                                    assert!(Arc::ptr_eq(
                                        retained.1.ptracer_owner.as_ref().unwrap(),
                                        &owner
                                    ));
                                    copied = retained;
                                    let still_held =
                                        nix::sys::ptrace::getsiginfo(replacement).unwrap();
                                    assert_eq!(still_held.si_signo, own_info.si_signo);
                                    assert_eq!(still_held.si_code, own_info.si_code);
                                    assert_eq!(unsafe { still_held.si_pid() }, unsafe {
                                        own_info.si_pid()
                                    });
                                    assert_eq!(
                                        waitid::wait_raw(
                                            waitid::IdType::Pid(replacement),
                                            flags | WaitPidFlag::WNOWAIT
                                        )
                                        .unwrap(),
                                        None
                                    );
                                }
                                // B's own actual authority still resumes its
                                // child, observes real Q IPC and a new STOP,
                                // then consumes/reaps the actual exit42.
                                nix::sys::ptrace::cont(replacement, None).unwrap();
                                let mut readiness = libc::pollfd {
                                    fd: receipt.as_raw_fd(),
                                    events: libc::POLLIN,
                                    revents: 0,
                                };
                                assert_eq!(
                                    unsafe {
                                        libc::poll(
                                            &mut readiness,
                                            1,
                                            TRACEE_WAIT_TIMEOUT.as_millis() as i32,
                                        )
                                    },
                                    1
                                );
                                let mut byte = [0u8; 1];
                                fs::File::from(receipt).read_exact(&mut byte).unwrap();
                                assert_eq!(byte, [b'Q']);
                                let fresh =
                                    legacy_owner_observe(replacement, WaitPidFlag::WSTOPPED);
                                assert!(libc::WIFSTOPPED(fresh));
                                assert_eq!(libc::WSTOPSIG(fresh), libc::SIGSTOP);
                                if !realign_proc {
                                    assert_eq!(
                                        unsafe {
                                            libc::mount(
                                                c"proc".as_ptr(),
                                                c"/proc".as_ptr(),
                                                c"proc".as_ptr(),
                                                0,
                                                std::ptr::null(),
                                            )
                                        },
                                        0
                                    );
                                }
                                legacy_owner_finish_replacement(
                                    replacement,
                                    replacement_cleanup,
                                    fresh,
                                );
                                assert!(owner.is_live().unwrap());
                                assert_eq!(
                                    original.identity().unwrap().current_tracer_pid(),
                                    Ok(owner.tid)
                                );
                                println!(
                                    "COPIED_EXPLICIT_PTRACE_REFUSAL native={native} forced={forced} realigned={realign_proc} original_sync_stop_consumed=true copied_getsiginfo=EPERM copied_observation=EPERM copied_resume=EPERM same_original_stopped_retained=true own_ipc=Q fresh_stop=SIGSTOP actual_replacement_exit=42"
                                );
                            });
                            proof.join().unwrap();
                            unsafe { libc::_exit(0) };
                        }
                    };
                    let status = waitpid_status_bounded(inner, 0, TRACEE_WAIT_TIMEOUT).unwrap();
                    assert!(libc::WIFEXITED(status));
                    assert_eq!(libc::WEXITSTATUS(status), 0);
                    unsafe { libc::_exit(0) };
                }
            };
            let status = waitpid_status_bounded(intermediate, 0, TRACEE_WAIT_TIMEOUT).unwrap();
            assert!(libc::WIFEXITED(status));
            assert_eq!(libc::WEXITSTATUS(status), 0);
            assert!(owner.is_current().unwrap());
            assert_eq!(original.identity().unwrap().pidfd_is_live(), Ok(true));
            let still_held = stopped.getsiginfo().unwrap();
            assert_eq!(still_held.si_signo, original_siginfo.si_signo);
            assert_eq!(still_held.si_code, original_siginfo.si_code);
            assert_eq!(unsafe { still_held.si_pid() }, unsafe {
                original_siginfo.si_pid()
            });
            assert_eq!(stopped.getregs().unwrap(), original_regs);
            let observed = stopped.observation().sample(false);
            assert_eq!(observed.refusal(), None);
            assert_eq!(observed.siginfo(), original_observation.siginfo());
            assert_eq!(observed.pidfd_live(), Some(Ok(true)));
            assert_eq!(stopped.generation(), generation);
            let exit = stopped.exit_event_on_ptracer_thread();
            let running = stopped.resume(None).unwrap();
            assert_eq!(
                unsafe { libc::write(release.as_raw_fd(), b"x".as_ptr().cast(), 1) },
                1
            );
            let stopped = tokio::time::timeout(TRACEE_WAIT_TIMEOUT, exit)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(stopped.getevent().unwrap(), 23 << 8);
            drop(running);
            assert_eq!(
                tokio::time::timeout(
                    TRACEE_WAIT_TIMEOUT,
                    stopped.resume(None).unwrap().wait_owned_on_ptracer_thread()
                )
                .await
                .unwrap()
                .unwrap()
                .assume_exited(),
                (tid.into(), crate::ExitStatus::Exited(23))
            );
            let mut terminal = terminal;
            assert!(
                terminal
                    .wait_on_ptracer_thread(TRACEE_WAIT_TIMEOUT)
                    .unwrap()
            );
            assert_eq!(
                terminal.shared().observed_exit_status(),
                Ok(Some(crate::ExitStatus::Exited(23)))
            );
            legacy_owner_reap_root(root, &mut root_cleanup);
            assert!(!std::path::Path::new(&format!("/proc/{tid}")).exists());
        }
    }
    emit_completion_marker(MARKER);
}

#[tokio::test(flavor = "current_thread")]
#[cfg(not(sanitized))]
async fn explicit_first_binding_uses_original_native_event_mount() {
    const NAME: &str = "explicit_first_binding_uses_original_native_event_mount";
    const INNER: &str = "SAFEPTRACE_FIRST_OWNER_NAMESPACE_INNER";
    const MARKER: &str = "ACTUAL_EXPLICIT_NATIVE_FIRST_BINDING_REFUSAL_EXERCISED";
    const UNAVAILABLE: &str = "NATIVE_THREAD_PIDFD_UNAVAILABLE_FOR_FIRST_BINDING_CONTROL";
    if env::var_os(INNER).is_none() {
        let output =
            run_exact_in_pid_namespace_bounded(&format!("notifier::test::{NAME}"), &[(INNER, "1")])
                .expect("start original native Event first-binding control");
        assert!(output.status.success(), "first-binding control: {output:?}");
        match classify_exact_reuse_output(Some(&output), MARKER, UNAVAILABLE).unwrap() {
            ExactReuseOutcome::Exercised => {}
            ExactReuseOutcome::Unavailable => {}
        }
        print!("{}", String::from_utf8_lossy(&output.stdout));
        eprint!("{}", String::from_utf8_lossy(&output.stderr));
        return;
    }
    assert_eq!(nix::unistd::getpid().as_raw(), 1);
    // The harness thread number is not fixed. The proof below constructs
    // an actual equal-TID owner collision in its fresh descendant namespace.
    assert_ne!(
        nix::unistd::gettid().as_raw(),
        nix::unistd::getpid().as_raw()
    );
    for realign_proc in [false, true] {
        let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
        match pidfd_open_with_flags(tid.into(), libc::O_EXCL) {
            Ok(reference) => drop(reference),
            Err(Errno::EINVAL) => {
                legacy_owner_reap_root(root, &mut root_cleanup);
                println!("{UNAVAILABLE}");
                return;
            }
            Err(error) => panic!("native first-binding reference refused: {error}"),
        }
        // This generic root is an untraced direct child. Keep its original
        // Event passive so the fixture's real parent remains its sole reaper.
        let untraced = Running::try_new(root.into()).unwrap();
        assert!(untraced.1.ptracer_owner.is_none());
        assert_eq!(
            untraced.1.event().current_tracer_pid(),
            Ok(super::Pid::from_raw(0))
        );
        assert!(untraced.1.event().identity().unwrap().proc_root.is_none());
        let untraced_generation = untraced.generation();
        let untraced_token = untraced.1.clone();
        let running = Running::seize(tid.into(), legacy_thread_options()).unwrap();
        assert!(running.1.ptracer_owner.is_none());
        let generation = running.generation();
        let original = running.1.event().clone();
        assert!(original.identity().unwrap().proc_root.is_none());
        let host = LegacyWaitOwner::capture_current().unwrap();
        assert!(host.is_current().unwrap());
        let terminal = running.terminal_cleanup();
        assert_eq!(terminal.has_thread_pidfd(), Ok(true));
        running.interrupt().unwrap();
        legacy_owner_until(|| !terminal.queued_raw_statuses().is_empty());
        let queued = terminal.queued_raw_statuses();
        assert_eq!(queued.len(), 1);
        assert_eq!((queued[0] >> 16) & 0xffff, libc::PTRACE_EVENT_STOP);
        // The genuine generic Native interface retains its original kernel
        // refusal from a sibling. Its token has no explicit-mode owner, and
        // this known physical stop/FIFO stays with A through that refusal.
        let foreign = Stopped::from_token(tid.into(), running.1.clone());
        let expected_siginfo = nix::sys::ptrace::getsiginfo(tid).unwrap();
        let expected_regs = foreign.getregs().unwrap();
        let refusal = thread::spawn(move || foreign.detach(None))
            .join()
            .unwrap()
            .unwrap_err();
        let Error::Died(refused) = refusal else {
            panic!("generic Native foreign detach changed its original refusal");
        };
        assert_eq!(refused.pid(), tid.into());
        assert_eq!(refused.0.1.policy, WaitPolicy::Native);
        assert_eq!(refused.0.1.event(), &original);
        assert!(refused.0.1.ptracer_owner.is_none());
        assert_eq!(refused.0.generation(), generation);
        drop(refused);
        assert_eq!(terminal.queued_raw_statuses(), queued);
        assert_eq!(original.identity().unwrap().pidfd_is_live(), Ok(true));
        let after = nix::sys::ptrace::getsiginfo(tid).unwrap();
        assert_eq!(after.si_signo, expected_siginfo.si_signo);
        assert_eq!(after.si_code, expected_siginfo.si_code);
        assert_eq!(unsafe { after.si_pid() }, unsafe {
            expected_siginfo.si_pid()
        });
        assert_eq!(
            Stopped::from_token(tid.into(), running.1.clone())
                .getregs()
                .unwrap(),
            expected_regs
        );
        let copied = running.1.clone();
        let intermediate = match unsafe { fork() }.unwrap() {
            ForkResult::Parent { child } => child,
            ForkResult::Child => {
                assert_eq!(
                    unsafe { libc::unshare(libc::CLONE_NEWPID | libc::CLONE_NEWNS) },
                    0
                );
                assert_eq!(
                    unsafe {
                        libc::mount(
                            std::ptr::null(),
                            c"/".as_ptr(),
                            std::ptr::null(),
                            libc::MS_REC | libc::MS_PRIVATE,
                            std::ptr::null(),
                        )
                    },
                    0
                );
                let inner = match unsafe { fork() }.unwrap() {
                    ForkResult::Parent { child } => child,
                    ForkResult::Child => {
                        if realign_proc {
                            assert_eq!(
                                unsafe {
                                    libc::mount(
                                        c"proc".as_ptr(),
                                        c"/proc".as_ptr(),
                                        c"proc".as_ptr(),
                                        0,
                                        std::ptr::null(),
                                    )
                                },
                                0
                            );
                        }
                        let proof = spawn_namespace_owner_collision(host.tid, move || {
                            assert_eq!(nix::unistd::gettid().as_raw(), host.tid.as_raw());
                            assert_eq!(nix::unistd::getpid().as_raw(), host.tgid.as_raw());
                            assert!(host.is_live().unwrap());
                            assert!(!host.is_current().unwrap());
                            assert_eq!(original.current_tracer_pid(), Ok(host.tid));
                            assert_eq!(
                                original.identity().unwrap().pidfd_is_live(),
                                Err(Errno::EINVAL)
                            );
                            assert_eq!(
                                require_aligned_proc_pid_namespace(),
                                if realign_proc {
                                    Ok(())
                                } else {
                                    Err(Errno::EXDEV)
                                }
                            );
                            let (replacement, replacement_cleanup, stop) =
                                legacy_owner_replacement(Some(tid))
                                    .expect("actual first-binding same-number child");
                            assert_eq!(replacement, tid);
                            let before = terminal.queued_raw_statuses();
                            let epoch = original.event().exit_epoch.load(Ordering::Acquire);
                            assert!(copied.ptracer_owner.is_none());
                            let mut driver = Running::from_token(tid.into(), copied)
                                .wait_owned_on_ptracer_thread()
                                .into_driver();
                            let mut cleanup = terminal.on_ptracer_thread().into_driver();
                            let mut zero_tracer = Running::from_token(root.into(), untraced_token)
                                .wait_owned_on_ptracer_thread()
                                .into_driver();
                            let waker = futures::task::noop_waker();
                            for _ in 0..2 {
                                assert_eq!(
                                    original.capture_current_ptracer_owner().unwrap_err(),
                                    Errno::EXDEV
                                );
                                assert_eq!(
                                    zero_tracer
                                        .inner
                                        .inner
                                        .as_ref()
                                        .unwrap()
                                        .token
                                        .event()
                                        .capture_current_constructor_owner()
                                        .unwrap_err(),
                                    Errno::EXDEV
                                );
                                assert!(matches!(
                                    driver.poll_on_ptracer_thread(&mut Context::from_waker(&waker)),
                                    Poll::Ready(Err(OwnedWaitError::Errno(Errno::EXDEV)))
                                ));
                                assert!(matches!(
                                    zero_tracer
                                        .poll_on_ptracer_thread(&mut Context::from_waker(&waker)),
                                    Poll::Ready(Err(OwnedWaitError::Errno(Errno::EXDEV)))
                                ));
                                assert_eq!(cleanup.progress_on_ptracer_thread(), Err(Errno::EXDEV));
                                assert!(driver.affinity.owner.is_none());
                                assert!(zero_tracer.affinity.owner.is_none());
                                assert!(cleanup.affinity.owner.is_none());
                                let input = driver.inner.inner.as_ref().unwrap();
                                assert_eq!(input.token.event(), &original);
                                assert_eq!(input.token.policy, WaitPolicy::Native);
                                assert!(input.token.ptracer_owner.is_none());
                                assert_eq!(terminal.queued_raw_statuses(), before);
                                assert_eq!(
                                    original.event().exit_epoch.load(Ordering::Acquire),
                                    epoch
                                );
                                assert_eq!(
                                    legacy_owner_observe(replacement, WaitPidFlag::WSTOPPED),
                                    stop,
                                    "first conversion consumed B's actual report"
                                );
                            }
                            if !realign_proc {
                                assert_eq!(
                                    unsafe {
                                        libc::mount(
                                            c"proc".as_ptr(),
                                            c"/proc".as_ptr(),
                                            c"proc".as_ptr(),
                                            0,
                                            std::ptr::null(),
                                        )
                                    },
                                    0
                                );
                            }
                            legacy_owner_finish_replacement(replacement, replacement_cleanup, stop);
                            assert!(host.is_live().unwrap());
                            assert_eq!(original.current_tracer_pid(), Ok(host.tid));
                            assert_eq!(terminal.queued_raw_statuses(), before);
                            println!(
                                "EXPLICIT_NATIVE_FIRST_BINDING_REFUSAL realigned={realign_proc} original_tracer_live=true original_generic_stop_queued=true first_owner=EXDEV zero_tracer_owner=EXDEV original_fifo_preserved=true replacement_stop_preserved=true actual_replacement_exit=42"
                            );
                        });
                        proof.join().unwrap();
                        unsafe { libc::_exit(0) };
                    }
                };
                let status = waitpid_status_bounded(inner, 0, TRACEE_WAIT_TIMEOUT).unwrap();
                assert!(libc::WIFEXITED(status));
                assert_eq!(libc::WEXITSTATUS(status), 0);
                unsafe { libc::_exit(0) };
            }
        };
        let status = waitpid_status_bounded(intermediate, 0, TRACEE_WAIT_TIMEOUT).unwrap();
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0);
        assert_eq!(terminal.queued_raw_statuses(), queued);
        assert_eq!(original.identity().unwrap().pidfd_is_live(), Ok(true));
        // A foreign same-namespace constructor also retains owner=None and
        // the same input through its refusal. Return THAT driver to A and
        // finish the already-published original status without recapture.
        let foreign_generation = generation.clone();
        let mut driver = thread::spawn(move || {
            let mut driver = running.wait_owned_on_ptracer_thread().into_driver();
            assert!(driver.affinity.owner.is_none());
            let waker = futures::task::noop_waker();
            for _ in 0..2 {
                assert!(matches!(
                    driver.poll_on_ptracer_thread(&mut Context::from_waker(&waker)),
                    Poll::Ready(Err(OwnedWaitError::Errno(Errno::EPERM)))
                ));
                assert!(driver.affinity.owner.is_none());
                assert_eq!(driver.generation(), Some(foreign_generation.clone()));
            }
            driver
        })
        .join()
        .unwrap();
        assert!(driver.affinity.owner.is_none());
        let (stopped, event) = tokio::time::timeout(
            TRACEE_WAIT_TIMEOUT,
            futures::future::poll_fn(|cx| driver.poll_on_ptracer_thread(cx)),
        )
        .await
        .unwrap()
        .unwrap()
        .assume_stopped();
        assert_eq!(event, crate::Event::Stop);
        assert_eq!(stopped.1.event(), &original);
        assert!(
            stopped
                .1
                .ptracer_owner
                .as_ref()
                .unwrap()
                .is_current()
                .unwrap()
        );
        assert_eq!(stopped.generation(), generation);
        assert!(terminal.queued_raw_statuses().is_empty());
        let local_untraced = Running::new_on_ptracer_thread(root.into()).unwrap();
        assert_eq!(local_untraced.generation(), untraced_generation);
        assert!(
            local_untraced
                .1
                .ptracer_owner
                .as_ref()
                .unwrap()
                .is_current()
                .unwrap()
        );
        assert_eq!(
            local_untraced
                .1
                .event()
                .event()
                .worker_state
                .load(Ordering::Acquire),
            WORKER_NOT_STARTED
        );
        drop(local_untraced);
        drop(untraced);
        let exit = stopped.exit_event_on_ptracer_thread();
        let running = stopped.resume(None).unwrap();
        assert_eq!(
            unsafe { libc::write(release.as_raw_fd(), b"x".as_ptr().cast(), 1) },
            1
        );
        let stopped = tokio::time::timeout(TRACEE_WAIT_TIMEOUT, exit)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stopped.getevent().unwrap(), 23 << 8);
        drop(running);
        assert_eq!(
            tokio::time::timeout(
                TRACEE_WAIT_TIMEOUT,
                stopped.resume(None).unwrap().wait_owned_on_ptracer_thread()
            )
            .await
            .unwrap()
            .unwrap()
            .assume_exited(),
            (tid.into(), crate::ExitStatus::Exited(23))
        );
        assert!(terminal.wait(TRACEE_WAIT_TIMEOUT));
        assert_eq!(
            terminal.observed_exit_status(),
            Ok(Some(crate::ExitStatus::Exited(23)))
        );
        legacy_owner_reap_root(root, &mut root_cleanup);
        assert!(!std::path::Path::new(&format!("/proc/{tid}")).exists());
    }
    emit_completion_marker(MARKER);
}

#[tokio::test(flavor = "current_thread")]
#[cfg(not(sanitized))]
async fn explicit_untraced_nonleader_constructor_retains_original_host() {
    const NAME: &str = "explicit_untraced_nonleader_constructor_retains_original_host";
    const MARKER: &str = "ACTUAL_EXPLICIT_UNTRACED_NONLEADER_CONSTRUCTOR_EXERCISED";
    if run_legacy_test_outer_with_outcome(NAME, Some(MARKER)) {
        return;
    }
    for forced in [false, true] {
        let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
        let _force = forced.then(|| LegacyThreadGroup::new(root));
        let running = Running::new_on_ptracer_thread(tid.into()).unwrap();
        let generation = running.generation();
        let identity = running.1.event().identity().unwrap();
        assert_eq!(identity.current_tracer_pid(), Ok(super::Pid::from_raw(0)));
        assert!(
            running
                .1
                .ptracer_owner
                .as_ref()
                .unwrap()
                .is_current()
                .unwrap()
        );
        assert_eq!(
            running
                .1
                .event()
                .event()
                .worker_state
                .load(Ordering::Acquire),
            WORKER_NOT_STARTED
        );
        if forced {
            assert!(matches!(identity.pidfd, ThreadHandle::Procfs { .. }));
        }
        let running =
            Running::seize_on_ptracer_thread(tid.into(), legacy_thread_options()).unwrap();
        assert_eq!(running.generation(), generation);
        running.interrupt().unwrap();
        let (stopped, event) =
            tokio::time::timeout(TRACEE_WAIT_TIMEOUT, running.wait_owned_on_ptracer_thread())
                .await
                .unwrap()
                .unwrap()
                .assume_stopped();
        assert_eq!(event, crate::Event::Stop);
        assert_eq!(stopped.generation(), generation);
        let mut terminal = stopped.terminal_cleanup_on_ptracer_thread().into_driver();
        let native = terminal.shared().has_thread_pidfd().unwrap();
        if forced {
            assert!(!native);
        }
        let exit = stopped.exit_event_on_ptracer_thread();
        let running = stopped.resume(None).unwrap();
        assert_eq!(
            unsafe { libc::write(release.as_raw_fd(), b"x".as_ptr().cast(), 1) },
            1
        );
        let stopped = tokio::time::timeout(TRACEE_WAIT_TIMEOUT, exit)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stopped.getevent().unwrap(), 23 << 8);
        drop(running);
        assert_eq!(
            tokio::time::timeout(
                TRACEE_WAIT_TIMEOUT,
                stopped.resume(None).unwrap().wait_owned_on_ptracer_thread()
            )
            .await
            .unwrap()
            .unwrap()
            .assume_exited(),
            (tid.into(), crate::ExitStatus::Exited(23))
        );
        assert!(
            terminal
                .wait_on_ptracer_thread(TRACEE_WAIT_TIMEOUT)
                .unwrap()
        );
        assert_eq!(
            terminal.shared().observed_exit_status(),
            Ok(Some(crate::ExitStatus::Exited(23)))
        );
        legacy_owner_reap_root(root, &mut root_cleanup);
        assert!(!std::path::Path::new(&format!("/proc/{tid}")).exists());
        println!(
            "EXPLICIT_UNTRACED_NONLEADER native={native} forced={forced} original_host_retained=true original_generation_preserved=true actual_exit=23 done=true root_reaped=true member_absent=true"
        );
    }
    emit_completion_marker(MARKER);
}

#[tokio::test(flavor = "current_thread")]
#[cfg(not(sanitized))]
async fn explicit_untraced_wait_requires_original_parent_role() {
    const NAME: &str = "explicit_untraced_wait_requires_original_parent_role";
    const MARKER: &str = "ACTUAL_EXPLICIT_UNTRACED_WAIT_ROLE_EXERCISED";
    const NATIVE_MARKER: &str = "ACTUAL_EXPLICIT_GENERIC_NATIVE_WAIT_ROLE_REFUSAL_EXERCISED";
    if run_explicit_wait_role_outer(NAME, MARKER, "UNTRACED_WAIT_ROLE_REFUSAL ") {
        return;
    }
    let mut native_control_exercised = false;
    for forced in [false, true] {
        let (root, member, release, mut root_cleanup) = legacy_owner_guest();
        let _force = forced.then(|| LegacyThreadGroup::new(root));
        // When actually supported, the first Event comes from a genuine
        // generic Native capture. Old kernels/forced EINVAL still run ALL
        // portable explicit cells; only this separate Native control differs.
        let generic = match Running::try_new(root.into()) {
            Ok(running) => {
                assert!(running.1.ptracer_owner.is_none());
                assert_eq!(running.1.policy, WaitPolicy::Native);
                assert!(running.1.event().identity().unwrap().proc_root.is_none());
                Some(running.generation())
            }
            Err(Errno::EINVAL) => None,
            Err(error) => panic!("actual generic acquisition refused unexpectedly: {error}"),
        };
        let running = Running::new_on_ptracer_thread(root.into()).unwrap();
        let original = running.1.event().clone();
        let generation = running.generation();
        let owner = running.1.ptracer_owner.clone().unwrap();
        assert!(owner.is_current().unwrap());
        assert!(running.1.ptracer_wait_role);
        assert_eq!(original.current_tracer_pid(), Ok(super::Pid::from_raw(0)));
        assert_eq!(
            retained_proc_parent(original.identity().unwrap().proc_dir.as_raw_fd()),
            Ok(owner.tgid)
        );
        let terminal = running.terminal_cleanup();
        let native = terminal.has_thread_pidfd().unwrap();
        assert_eq!(generic.is_some(), native);
        if let Some(generic) = &generic {
            assert_eq!(generic, &generation);
        }
        if forced {
            assert!(!native);
            assert!(matches!(
                original.identity().unwrap().pidfd,
                ThreadHandle::LegacyLeader { .. }
            ));
        }
        // A genuine job-control stop of A's untraced direct child is
        // published by the original descriptor waiter, before B is forked.
        pidfd_send_signal(&root_cleanup.pidfd, libc::SIGSTOP).unwrap();
        let raw_stop = (libc::SIGSTOP << 8) | 0x7f;
        legacy_owner_until(|| terminal.queued_raw_statuses() == vec![raw_stop]);
        let epoch = original.event().exit_epoch.load(Ordering::Acquire);
        let child = match unsafe { fork() }.unwrap() {
            ForkResult::Parent { child } => child,
            ForkResult::Child => {
                // B is in the SAME PID namespace and aligned proc mount.
                // Its real host identity passes the namespace guard, while
                // the retained target's real parent remains A's TGID.
                require_aligned_proc_pid_namespace().unwrap();
                assert!(owner.is_live().unwrap());
                assert!(!owner.is_current().unwrap());
                assert_eq!(original.current_tracer_pid(), Ok(super::Pid::from_raw(0)));
                assert_eq!(
                    retained_proc_parent(original.identity().unwrap().proc_dir.as_raw_fd()),
                    Ok(owner.tgid)
                );
                assert_ne!(owner.tgid, super::Pid::from(nix::unistd::getpid()));
                assert_eq!(original.identity().unwrap().pidfd_is_live(), Ok(true));
                let mut info = mem::MaybeUninit::<libc::siginfo_t>::zeroed();
                assert_eq!(
                    unsafe {
                        libc::waitid(
                            libc::P_PIDFD,
                            root_cleanup.pidfd.as_raw_fd() as u32,
                            info.as_mut_ptr(),
                            libc::WSTOPPED | libc::WNOHANG | libc::WNOWAIT | libc::__WALL,
                        )
                    },
                    -1
                );
                assert_eq!(Errno::last(), Errno::ECHILD);
                // Selecting an untraced nonchild still succeeds and retains
                // the SAME original generation. Host ownership alone does
                // not authorize any of its copied cached wait results.
                let nonchild = Running::new_on_ptracer_thread(root.into()).unwrap();
                assert_eq!(nonchild.generation(), generation);
                assert!(
                    nonchild
                        .1
                        .ptracer_owner
                        .as_ref()
                        .unwrap()
                        .is_current()
                        .unwrap()
                );
                assert!(!nonchild.1.ptracer_wait_role);
                let selected = nonchild.1.clone();
                let mut sync = nonchild.wait_sync_on_ptracer_thread().into_driver();
                let mut wait = Running::from_token(root.into(), selected.clone())
                    .wait_owned_on_ptracer_thread()
                    .into_driver();
                let mut exit = Running::from_token(root.into(), selected.clone())
                    .exit_event_on_ptracer_thread()
                    .into_driver();
                let mut selected_cleanup = Running::from_token(root.into(), selected.clone())
                    .terminal_cleanup_on_ptracer_thread()
                    .into_driver();
                // This shared facade has no previous target-local role. It
                // must also refuse before minting any first local owner.
                let mut unbound_cleanup = terminal.on_ptracer_thread().into_driver();
                assert!(unbound_cleanup.affinity.owner.is_none());
                let mut generic_wait = generic.as_ref().map(|generation| {
                    generation
                        .assume_stopped()
                        .wait_owned_on_ptracer_thread()
                        .into_driver()
                });
                let waker = futures::task::noop_waker();
                for _ in 0..2 {
                    if let Some(wait) = &mut generic_wait {
                        assert!(matches!(
                            wait.poll_on_ptracer_thread(&mut Context::from_waker(&waker)),
                            Poll::Ready(Err(OwnedWaitError::Errno(Errno::EPERM)))
                        ));
                        assert!(wait.affinity.owner.is_none());
                        assert!(!wait.affinity.wait_role);
                        let input = wait.inner.inner.as_ref().unwrap();
                        assert_eq!(input.token.event(), &original);
                        assert_eq!(input.token.policy, WaitPolicy::Native);
                        assert!(input.token.ptracer_owner.is_none());
                    }
                    assert_eq!(
                        sync.wait_on_ptracer_thread(),
                        Err(OwnedWaitError::Errno(Errno::EPERM))
                    );
                    assert!(matches!(
                        wait.poll_on_ptracer_thread(&mut Context::from_waker(&waker)),
                        Poll::Ready(Err(OwnedWaitError::Errno(Errno::EPERM)))
                    ));
                    assert!(matches!(
                        exit.poll_on_ptracer_thread(&mut Context::from_waker(&waker)),
                        Poll::Ready(Err(Error::Errno(Errno::EPERM)))
                    ));
                    for cleanup in [&mut selected_cleanup, &mut unbound_cleanup] {
                        assert_eq!(cleanup.progress_on_ptracer_thread(), Err(Errno::EPERM));
                        assert_eq!(
                            cleanup.wait_on_ptracer_thread(Duration::ZERO),
                            Err(Errno::EPERM)
                        );
                        assert!(matches!(
                            cleanup.reserve_pending_on_ptracer_thread(Duration::ZERO),
                            Err(Errno::EPERM)
                        ));
                        assert!(!cleanup.affinity.wait_role);
                    }
                    assert!(unbound_cleanup.affinity.owner.is_none());
                    assert!(!wait.affinity.wait_role);
                    assert!(!exit.affinity.wait_role);
                    let input = sync.input.as_ref().unwrap();
                    assert_eq!(input.1.event(), &original);
                    assert!(!input.1.ptracer_wait_role);
                    assert_eq!(wait.generation(), Some(generation.clone()));
                    assert_eq!(terminal.queued_raw_statuses(), vec![raw_stop]);
                    assert_eq!(original.event().exit_epoch.load(Ordering::Acquire), epoch);
                }
                println!(
                    "UNTRACED_WAIT_ROLE_REFUSAL native={native} forced={forced} same_namespace=true real_parent={} current_tgid={} kernel_wait=ECHILD constructor_retained=true named_waits=EPERM original_fifo_preserved=true original_epoch_preserved=true",
                    owner.tgid,
                    nix::unistd::getpid()
                );
                unsafe { libc::_exit(0) };
            }
        };
        let status = waitpid_status_bounded(child, 0, TRACEE_WAIT_TIMEOUT).unwrap();
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0);
        assert_eq!(terminal.queued_raw_statuses(), vec![raw_stop]);
        assert_eq!(original.event().exit_epoch.load(Ordering::Acquire), epoch);
        // A, the genuine original parent thread, still claims THAT stop.
        let (stopped, event) =
            tokio::time::timeout(TRACEE_WAIT_TIMEOUT, running.wait_owned_on_ptracer_thread())
                .await
                .unwrap()
                .unwrap()
                .assume_stopped();
        assert_eq!(event, crate::Event::Signal(Signal::SIGSTOP));
        assert_eq!(stopped.generation(), generation);
        assert!(stopped.1.ptracer_wait_role);
        assert!(terminal.queued_raw_statuses().is_empty());
        pidfd_send_signal(&root_cleanup.pidfd, libc::SIGCONT).unwrap();
        pidfd_send_signal(&root_cleanup.pidfd, libc::SIGKILL).unwrap();
        let (pid, status) =
            tokio::time::timeout(TRACEE_WAIT_TIMEOUT, stopped.wait_owned_on_ptracer_thread())
                .await
                .unwrap()
                .unwrap()
                .assume_exited();
        assert_eq!(pid, root.into());
        assert_eq!(status.signal(), Some(libc::SIGKILL));
        assert!(terminal.wait(TRACEE_WAIT_TIMEOUT));
        assert_eq!(terminal.observed_exit_status(), Ok(Some(status)));
        root_cleanup.disarm();
        drop(release);
        assert!(!std::path::Path::new(&format!("/proc/{root}")).exists());
        assert!(!std::path::Path::new(&format!("/proc/{member}")).exists());
        native_control_exercised |= generic.is_some();
    }
    if native_control_exercised {
        emit_completion_marker(NATIVE_MARKER);
    } else {
        println!("NATIVE_THREAD_PIDFD_UNAVAILABLE_FOR_WAIT_ROLE_CONTROL");
    }
    emit_completion_marker(MARKER);
}

#[tokio::test(flavor = "current_thread")]
#[cfg(not(sanitized))]
async fn explicit_untraced_nonchild_constructor_can_attach() {
    const NAME: &str = "explicit_untraced_nonchild_constructor_can_attach";
    const MARKER: &str = "ACTUAL_EXPLICIT_UNTRACED_NONCHILD_ATTACH_EXERCISED";
    if run_explicit_wait_role_outer(NAME, MARKER, "UNTRACED_NONCHILD_ATTACH ") {
        return;
    }
    for forced in [false, true] {
        let [receipt, send_receipt] = legacy_pipe();
        let [start, release] = legacy_pipe();
        let [natural_receipt, send_natural_receipt] = legacy_pipe();
        let parent = match unsafe { fork() }.unwrap() {
            ForkResult::Parent { child } => child,
            ForkResult::Child => {
                let child = match unsafe { fork() }.unwrap() {
                    ForkResult::Parent { child } => child,
                    ForkResult::Child => {
                        let pid = nix::unistd::getpid().as_raw();
                        assert_eq!(
                            unsafe {
                                libc::write(
                                    send_receipt.as_raw_fd(),
                                    (&pid as *const i32).cast(),
                                    4,
                                )
                            },
                            4
                        );
                        let mut byte = 0u8;
                        assert_eq!(
                            unsafe {
                                libc::read(start.as_raw_fd(), (&mut byte as *mut u8).cast(), 1)
                            },
                            1
                        );
                        unsafe { libc::_exit(23) };
                    }
                };
                let status = waitpid_status_bounded(child, 0, TRACEE_WAIT_TIMEOUT).unwrap();
                assert!(libc::WIFEXITED(status));
                assert_eq!(libc::WEXITSTATUS(status), 23);
                assert_eq!(
                    unsafe {
                        libc::write(
                            send_natural_receipt.as_raw_fd(),
                            (&status as *const i32).cast(),
                            4,
                        )
                    },
                    4
                );
                unsafe { libc::_exit(0) };
            }
        };
        drop((send_receipt, start, send_natural_receipt));
        let mut parent_cleanup = TraceeCleanupGuard::new(parent).unwrap();
        let mut readiness = libc::pollfd {
            fd: receipt.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        assert_eq!(
            unsafe { libc::poll(&mut readiness, 1, TRACEE_WAIT_TIMEOUT.as_millis() as i32) },
            1
        );
        let mut bytes = [0u8; 4];
        fs::File::from(receipt).read_exact(&mut bytes).unwrap();
        let child = Pid::from_raw(i32::from_ne_bytes(bytes));
        let mut child_cleanup = TraceeCleanupGuard::new(child).unwrap();
        let _force = forced.then(|| LegacyThreadGroup::new(child));
        let running = Running::new_on_ptracer_thread(child.into()).unwrap();
        let generation = running.generation();
        let owner = running.1.ptracer_owner.as_ref().unwrap();
        assert!(owner.is_current().unwrap());
        assert!(!running.1.ptracer_wait_role);
        assert!(
            generation
                .retained_ptracer_thread_guard()
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            generation.ptracer_thread_guard_for_wait(),
            Err(Errno::EPERM)
        ));
        assert!(!running.1.ptracer_wait_role);
        assert_eq!(
            running.1.event().current_tracer_pid(),
            Ok(super::Pid::from_raw(0))
        );
        assert_eq!(
            retained_proc_parent(running.1.event().identity().unwrap().proc_dir.as_raw_fd()),
            Ok(parent.into())
        );
        let mut refused = running.wait_sync_on_ptracer_thread().into_driver();
        for _ in 0..2 {
            assert_eq!(
                refused.wait_on_ptracer_thread(),
                Err(OwnedWaitError::Errno(Errno::EPERM))
            );
            assert!(!refused.input.as_ref().unwrap().1.ptracer_wait_role);
        }
        // Host selection of an untraced nonchild has preserved its original
        // generation. A successful actual SEIZE now establishes wait role.
        let running =
            Running::seize_on_ptracer_thread(child.into(), legacy_thread_options()).unwrap();
        assert_eq!(running.generation(), generation);
        assert!(running.1.ptracer_wait_role);
        let controller = running
            .generation()
            .retained_ptracer_thread_guard()
            .unwrap()
            .unwrap();
        assert!(Arc::ptr_eq(
            &controller.owner,
            running.1.ptracer_owner.as_ref().unwrap()
        ));
        assert_eq!(controller.check_current(), Ok(()));
        running.interrupt().unwrap();
        let (stopped, event) =
            tokio::time::timeout(TRACEE_WAIT_TIMEOUT, running.wait_owned_on_ptracer_thread())
                .await
                .unwrap()
                .unwrap()
                .assume_stopped();
        assert_eq!(event, crate::Event::Stop);
        assert!(stopped.1.ptracer_wait_role);
        let mut cleanup = stopped.terminal_cleanup_on_ptracer_thread().into_driver();
        let native = cleanup.shared().has_thread_pidfd().unwrap();
        if forced {
            assert!(!native);
        }
        let exit = stopped.exit_event_on_ptracer_thread();
        let running = stopped.resume(None).unwrap();
        assert_eq!(
            unsafe { libc::write(release.as_raw_fd(), b"x".as_ptr().cast(), 1) },
            1
        );
        let stopped = tokio::time::timeout(TRACEE_WAIT_TIMEOUT, exit)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stopped.getevent().unwrap(), 23 << 8);
        assert!(stopped.1.ptracer_wait_role);
        drop(running);
        assert_eq!(
            tokio::time::timeout(
                TRACEE_WAIT_TIMEOUT,
                stopped.resume(None).unwrap().wait_owned_on_ptracer_thread()
            )
            .await
            .unwrap()
            .unwrap()
            .assume_exited(),
            (child.into(), crate::ExitStatus::Exited(23))
        );
        assert!(cleanup.wait_on_ptracer_thread(TRACEE_WAIT_TIMEOUT).unwrap());
        assert_eq!(
            cleanup.shared().observed_exit_status(),
            Ok(Some(crate::ExitStatus::Exited(23)))
        );
        let mut readiness = libc::pollfd {
            fd: natural_receipt.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        assert_eq!(
            unsafe { libc::poll(&mut readiness, 1, TRACEE_WAIT_TIMEOUT.as_millis() as i32) },
            1
        );
        fs::File::from(natural_receipt)
            .read_exact(&mut bytes)
            .unwrap();
        let natural = i32::from_ne_bytes(bytes);
        assert!(libc::WIFEXITED(natural));
        assert_eq!(libc::WEXITSTATUS(natural), 23);
        let status = waitpid_status_bounded(parent, 0, TRACEE_WAIT_TIMEOUT).unwrap();
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0);
        parent_cleanup.disarm();
        child_cleanup.disarm();
        assert!(!std::path::Path::new(&format!("/proc/{child}")).exists());
        assert!(!std::path::Path::new(&format!("/proc/{parent}")).exists());
        println!(
            "UNTRACED_NONCHILD_ATTACH native={native} forced={forced} constructor_retained=true pre_attach_wait=EPERM same_generation=true actual_seize=true actual_exit=23 done=true natural_parent_reaped=true"
        );
    }
    emit_completion_marker(MARKER);
}

#[cfg(not(sanitized))]
fn run_explicit_wait_role_outer(name: &str, marker: &str, cell_prefix: &str) -> bool {
    const INNER: &str = "SAFEPTRACE_LEGACY_THREAD_INNER";
    if env::var(INNER).as_deref() == Ok(name) {
        return false;
    }
    let result = run_exact_test_bounded(
        &format!("notifier::test::{name}"),
        &[(INNER, name)],
        false,
        EXACT_TEST_SUBPROCESS_TIMEOUT,
    )
    .expect("start bounded original wait-role control");
    assert!(!result.timed_out, "wait-role control timed out: {result:?}");
    assert!(
        result.output.status.success(),
        "wait-role control failed: {result:?}"
    );
    let stdout = String::from_utf8_lossy(&result.output.stdout);
    assert_eq!(stdout.lines().filter(|line| *line == marker).count(), 1);
    // At one test thread (a one-CPU quota, affinity or RUST_TEST_THREADS=1)
    // libtest prints "test <path> ... " before the inner test runs, so the
    // first cell shares that line. Strip exactly that prefix, nothing else.
    let started = format!("test notifier::test::{name} ... ");
    let cells: Vec<_> = stdout
        .lines()
        .map(|line| line.strip_prefix(started.as_str()).unwrap_or(line))
        .filter(|line| line.starts_with(cell_prefix))
        .collect();
    assert_eq!(
        cells.len(),
        2,
        "missing actual normal/forced cells: {stdout}"
    );
    for forced in [false, true] {
        assert_eq!(
            cells
                .iter()
                .filter(|line| line.contains(&format!("forced={forced}")))
                .count(),
            1
        );
    }
    print!("{stdout}");
    eprint!("{}", String::from_utf8_lossy(&result.output.stderr));
    true
}

/// Construct the original owner's *actual* namespace-relative TID in this
/// fresh descendant namespace. The caller already performed unshare + fork;
/// it is the single-threaded namespace init, and the proof must remain a
/// different kernel task even though the numeric TID is exactly equal.
///
/// This is fixed-count padding, not a search for a passing identity. Each
/// joined padding thread must get its predetermined next TID; any unexpected
/// allocation fails immediately. No numeric equality is conditional, and no
/// arbitrary allocator cursor, new capability, or fallback is introduced.
#[cfg(not(sanitized))]
fn spawn_namespace_owner_collision<F, T>(owner_tid: super::Pid, proof: F) -> thread::JoinHandle<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    assert_eq!(nix::unistd::getpid().as_raw(), 1);
    assert_eq!(nix::unistd::gettid().as_raw(), 1);
    let requested = owner_tid.as_raw();
    assert!(requested > 1, "the original owner must be a nonleader");
    // This only adds a stricter setup check. The existing parent tracee wait
    // and the outer namespace subprocess deadline remain unchanged. A check
    // before spawn does not itself preempt a blocked spawn or join.
    let deadline = Instant::now() + TRACEE_WAIT_TIMEOUT;
    for expected in 2..requested {
        assert!(Instant::now() < deadline, "owner-collision setup deadline");
        let observed = thread::spawn(|| nix::unistd::gettid().as_raw())
            .join()
            .unwrap();
        assert_eq!(
            observed, expected,
            "fresh namespace allocation did not match the fixed collision construction"
        );
    }
    assert!(Instant::now() < deadline, "owner-collision setup deadline");
    thread::spawn(move || {
        assert_eq!(
            nix::unistd::gettid().as_raw(),
            requested,
            "proof thread must collide with the actual original owner TID"
        );
        proof()
    })
}

/// Runs the exit-refusal wake test `name` alone in a bounded child process and
/// asserts that it passed and printed `marker`, as
/// run_legacy_test_outer_with_outcome does, but under the backstop bound
/// EXACT_TEST_SUBPROCESS_TIMEOUT instead of that runner's 5 s: these tests'
/// bounded set-up waits, STOP bounds and clean-up reaps can exceed 5 s. Every
/// test this diff adds runs through it, so that one matching procedure scores
/// all of their cells. In that child process, returns false.
#[cfg(not(sanitized))]
fn run_exit_refusal_wake_outer(name: &str, marker: &str) -> bool {
    const INNER: &str = "SAFEPTRACE_LEGACY_THREAD_INNER";
    if env::var(INNER).as_deref() == Ok(name) {
        return false;
    }
    let result = run_exact_test_bounded(
        &format!("notifier::test::{name}"),
        &[(INNER, name)],
        false,
        EXACT_TEST_SUBPROCESS_TIMEOUT,
    )
    .expect("start bounded exit-refusal wake test");
    assert!(
        !result.timed_out,
        "exit-refusal wake test timed out: {result:?}"
    );
    assert!(
        result.output.status.success(),
        "exit-refusal wake test failed: {result:?}"
    );
    assert!(
        String::from_utf8_lossy(&result.output.stdout)
            .lines()
            .any(|line| line == marker),
        "exit-refusal wake test omitted actual outcome marker {marker}: {result:?}"
    );
    emit_completion_marker(marker);
    true
}

/// A control exit waiter on `event`, to register right after the waiter under
/// test. ExitWaiters wakes in registration order, so once the control is
/// woken, a registered waiter under test has been woken by the same pass: a
/// test waits for the control (bounded, a STOP; `await_control_wake`), then
/// reads the waiter under test with no clock.
#[cfg(not(sanitized))]
fn control_exit_waiter(event: &Event) -> (Arc<ExitWaiter>, Arc<WakeCounter>) {
    let waiter = Arc::new(ExitWaiter::default());
    let counter = Arc::new(WakeCounter::default());
    event
        .exit_waiters
        .register(&waiter, &Waker::from(Arc::clone(&counter)));
    (waiter, counter)
}

/// Waits for the control waiter's wake. Only a run in which the exit stop's
/// wake never comes ends here, at a STOP; no kill rests on this bound.
#[cfg(not(sanitized))]
fn await_control_wake(control: &WakeCounter) {
    const CONTROL_STOP: Duration = Duration::from_secs(20);
    let deadline = Instant::now() + CONTROL_STOP;
    while control.0.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(1));
    }
    assert!(
        control.0.load(Ordering::SeqCst) > 0,
        "STOP (incomplete): the exit stop's wake never reached the control waiter"
    );
}

/// Whether `lock` could be taken here within 100 tries, yielding in between.
/// A lock this thread already holds is never free, so a wake run under it is
/// always seen. Another thread that holds the lock through all 100 tries also
/// reads as taken; that can only fail a PASS cell visibly, never make a kill.
/// No clock is involved, but this is not an ownership test.
#[cfg(not(sanitized))]
fn lock_is_free<T>(lock: &parking_lot::Mutex<T>) -> bool {
    (0..100).any(|_| {
        let free = lock.try_lock().is_some();
        if !free {
            thread::yield_now();
        }
        free
    })
}

/// Counts wakes, and how many ran while the registry lock was held, by the
/// probe `lock_is_free`: a wake callback that would take the registry lock
/// again, on the thread that holds it, finds it taken.
#[cfg(not(sanitized))]
#[derive(Default)]
struct LockProbe {
    wakes: AtomicUsize,
    under_registry: AtomicUsize,
}

#[cfg(not(sanitized))]
impl Wake for LockProbe {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if !lock_is_free(&NOTIFIER.pids) {
            self.under_registry.fetch_add(1, Ordering::SeqCst);
        }
        self.wakes.fetch_add(1, Ordering::SeqCst);
    }
}

/// A waker whose first wake after `armed` forks. The copy returns through that
/// wake into the poll that ran it, and reports one byte (`report_and_exit`).
/// The original closes its own write end, then waits for the report and reaps
/// the copy. The verdict is the byte, never a clock: a copy that dies without
/// a report reads as end of file, and one that reports nothing within
/// REPORT_STOP is killed; both leave no byte, which the test reads as a STOP.
#[cfg(not(sanitized))]
struct ForkingWake {
    origin: libc::pid_t,
    armed: AtomicBool,
    fired: AtomicBool,
    report: std::sync::atomic::AtomicU8,
    read: OwnedFd,
    write: std::sync::Mutex<Option<OwnedFd>>,
}

#[cfg(not(sanitized))]
impl ForkingWake {
    fn new() -> Arc<Self> {
        let mut pipe = [-1; 2];
        assert_eq!(
            unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        Arc::new(Self {
            origin: unsafe { libc::getpid() },
            armed: AtomicBool::new(false),
            fired: AtomicBool::new(false),
            report: std::sync::atomic::AtomicU8::new(0),
            read: unsafe { OwnedFd::from_raw_fd(pipe[0]) },
            write: std::sync::Mutex::new(Some(unsafe { OwnedFd::from_raw_fd(pipe[1]) })),
        })
    }

    fn is_copy(&self) -> bool {
        (unsafe { libc::getpid() }) != self.origin
    }

    fn report_and_exit(&self, byte: u8) -> ! {
        let write = self.write.lock().unwrap();
        let fd = write.as_ref().unwrap().as_raw_fd();
        unsafe {
            libc::write(fd, (&byte as *const u8).cast(), 1);
            libc::_exit(0)
        }
    }
}

#[cfg(not(sanitized))]
impl Wake for ForkingWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if !self.armed.load(Ordering::Acquire) || self.fired.swap(true, Ordering::AcqRel) {
            return;
        }
        let child = unsafe { crate::test_fork::libc_fork() };
        assert!(child >= 0);
        if child == 0 {
            return;
        }
        // Only ends a copy that never reports, as a STOP.
        const REPORT_STOP: libc::c_int = 20_000;
        drop(self.write.lock().unwrap().take());
        let mut ready = libc::pollfd {
            fd: self.read.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let polled = loop {
            let polled = unsafe { libc::poll(&mut ready, 1, REPORT_STOP) };
            if polled >= 0 || Errno::last() != Errno::EINTR {
                break polled;
            }
        };
        let mut byte = 0_u8;
        let read = if polled > 0 {
            loop {
                let read =
                    unsafe { libc::read(self.read.as_raw_fd(), (&mut byte as *mut u8).cast(), 1) };
                if read >= 0 || Errno::last() != Errno::EINTR {
                    break read;
                }
            }
        } else {
            unsafe { libc::kill(child, libc::SIGKILL) };
            0
        };
        self.report
            .store(if read == 1 { byte } else { 0 }, Ordering::SeqCst);
        let mut status = 0;
        while unsafe { libc::waitpid(child, &mut status, 0) } == -1 && Errno::last() == Errno::EINTR
        {
        }
    }
}

/// One leg of the exit-refusal wake check. A refused exit-claim poll keeps its
/// epoch for a retry, so it must still be woken when that epoch's exit stop
/// arrives: on a native thread pidfd by the exit stop's publication, and on a
/// forced Procfs generation by the legacy worker's observation hint. The
/// refusal is a foreign thread's poll (check_host: EPERM), made before the
/// release, with no owner poll until the wake has been seen. A control waiter
/// registered after it marks the exit stop's wake (`control_exit_waiter`), so
/// the refused poll's wake is read with no clock.
#[cfg(not(sanitized))]
async fn exit_refusal_wake_leg(forced: bool) {
    struct CountingWake(std::sync::atomic::AtomicUsize);
    impl std::task::Wake for CountingWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
    let _force = forced.then(|| LegacyThreadGroup::new(root));
    let running = Running::seize_on_ptracer_thread(tid.into(), legacy_thread_options()).unwrap();
    let terminal = running.terminal_cleanup();
    let native = terminal.has_thread_pidfd().unwrap();
    if forced {
        assert!(!native);
    } else {
        // The native leg counts only where the thread pidfd exists: its
        // marker cannot print on the Procfs path.
        assert!(
            native,
            "STOP (incomplete): the native leg found no thread pidfd on this host"
        );
    }
    running.interrupt().unwrap();
    let mut driver = running.wait_owned_on_ptracer_thread().into_driver();
    let (stopped, event) = tokio::time::timeout(
        TRACEE_WAIT_TIMEOUT,
        futures::future::poll_fn(|cx| driver.poll_on_ptracer_thread(cx)),
    )
    .await
    .unwrap()
    .unwrap()
    .assume_stopped();
    assert_eq!(event, crate::Event::Stop);
    let mut exit = stopped.exit_event_on_ptracer_thread().into_driver();
    let running = stopped.resume(None).unwrap();
    let woken = Arc::new(CountingWake(std::sync::atomic::AtomicUsize::new(0)));
    let foreign = woken.clone();
    exit = thread::spawn(move || {
        let waker = std::task::Waker::from(foreign);
        assert!(matches!(
            exit.poll_on_ptracer_thread(&mut Context::from_waker(&waker)),
            Poll::Ready(Err(Error::Errno(Errno::EPERM)))
        ));
        exit
    })
    .join()
    .unwrap();
    // No wake before the release, so the wake counted below follows the exit
    // stop.
    assert_eq!(
        woken.0.load(Ordering::SeqCst),
        0,
        "a refused exit-claim poll was woken before the release"
    );
    let (_control, control) = control_exit_waiter(exit.inner.event.event());
    assert_eq!(
        unsafe { libc::write(release.as_raw_fd(), b"x".as_ptr().cast(), 1) },
        1
    );
    await_control_wake(&control);
    assert!(
        woken.0.load(Ordering::SeqCst) > 0,
        "a refused exit-claim poll was not woken by the exit stop (forced={forced})"
    );
    let stopped = tokio::time::timeout(
        TRACEE_WAIT_TIMEOUT,
        futures::future::poll_fn(|cx| exit.poll_on_ptracer_thread(cx)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(stopped.getevent().unwrap(), 23 << 8);
    drop(running);
    let mut final_wait = stopped
        .resume(None)
        .unwrap()
        .wait_owned_on_ptracer_thread()
        .into_driver();
    assert!(matches!(
        tokio::time::timeout(
            TRACEE_WAIT_TIMEOUT,
            futures::future::poll_fn(|cx| final_wait.poll_on_ptracer_thread(cx)),
        )
        .await
        .unwrap()
        .unwrap(),
        Wait::Exited(pid, crate::ExitStatus::Exited(23)) if pid == tid.into()
    ));
    assert!(terminal.wait(TRACEE_WAIT_TIMEOUT));
    legacy_owner_reap_root(root, &mut root_cleanup);
    assert!(!std::path::Path::new(&format!("/proc/{tid}")).exists());
    println!(
        "EXPLICIT_PTRACER_EXIT_REFUSAL_WAKE native={native} forced={forced} woken=true actual_exit=23 root_reaped=true"
    );
}

#[tokio::test(flavor = "current_thread")]
#[cfg(not(sanitized))]
async fn explicit_ptracer_exit_refusal_is_woken_by_the_exit_stop_native() {
    const MARKER: &str = "ACTUAL_EXPLICIT_PTRACER_EXIT_REFUSAL_WAKE_NATIVE_EXERCISED";
    if run_exit_refusal_wake_outer(
        "explicit_ptracer_exit_refusal_is_woken_by_the_exit_stop_native",
        MARKER,
    ) {
        return;
    }
    exit_refusal_wake_leg(false).await;
    emit_completion_marker(MARKER);
}

#[tokio::test(flavor = "current_thread")]
#[cfg(not(sanitized))]
async fn explicit_ptracer_exit_refusal_is_woken_by_the_exit_stop_forced_procfs() {
    const MARKER: &str = "ACTUAL_EXPLICIT_PTRACER_EXIT_REFUSAL_WAKE_PROCFS_EXERCISED";
    if run_exit_refusal_wake_outer(
        "explicit_ptracer_exit_refusal_is_woken_by_the_exit_stop_forced_procfs",
        MARKER,
    ) {
        return;
    }
    exit_refusal_wake_leg(true).await;
    emit_completion_marker(MARKER);
}

/// Counts wakes, and how many of them ran before `generation` was redirected:
/// a waiter woken before the redirect would poll again, and register again,
/// on the generation it is about to leave.
#[cfg(not(sanitized))]
struct RedirectWitness {
    generation: Weak<EventGeneration>,
    wakes: AtomicUsize,
    early: AtomicUsize,
}

#[cfg(not(sanitized))]
impl RedirectWitness {
    fn new(handle: &EventHandle) -> Arc<Self> {
        Arc::new(Self {
            generation: Arc::downgrade(&handle.0),
            wakes: AtomicUsize::new(0),
            early: AtomicUsize::new(0),
        })
    }
}

#[cfg(not(sanitized))]
impl Wake for RedirectWitness {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let redirected = self
            .generation
            .upgrade()
            .is_some_and(|generation| generation.authoritative.get().is_some());
        if !redirected {
            self.early.fetch_add(1, Ordering::SeqCst);
        }
        self.wakes.fetch_add(1, Ordering::SeqCst);
    }
}

/// A refused exit-claim poll on a handle that then adopts another generation
/// of the same task must still be woken. The refused poll registers on its
/// own generation, not yet redirected; here it is refused because that handle
/// is unbound (check_handle: ENODATA). The adoption redirects the handle to
/// the registered generation, which the exit stop reaches, so the adoption
/// itself must wake that registration, and a status waiter registered beside
/// it, to poll again on the generation the handle now names. Those wakes run
/// on this thread before adopt_authoritative returns, so they are asserted at
/// once, with no wait, and before the release: no exit stop has happened yet.
/// Each wake must also come after the redirect, and the woken driver's next
/// poll must register on the generation the handle now names.
#[tokio::test(flavor = "current_thread")]
#[cfg(not(sanitized))]
async fn explicit_ptracer_exit_refusal_is_woken_across_an_adoption() {
    const MARKER: &str = "ACTUAL_EXPLICIT_PTRACER_EXIT_REFUSAL_ADOPTION_WAKE_EXERCISED";
    if run_exit_refusal_wake_outer(
        "explicit_ptracer_exit_refusal_is_woken_across_an_adoption",
        MARKER,
    ) {
        return;
    }
    let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
    let running = Running::seize_on_ptracer_thread(tid.into(), legacy_thread_options()).unwrap();
    let terminal = running.terminal_cleanup();
    running.interrupt().unwrap();
    let mut driver = running.wait_owned_on_ptracer_thread().into_driver();
    let (stopped, event) = tokio::time::timeout(
        TRACEE_WAIT_TIMEOUT,
        futures::future::poll_fn(|cx| driver.poll_on_ptracer_thread(cx)),
    )
    .await
    .unwrap()
    .unwrap()
    .assume_stopped();
    assert_eq!(event, crate::Event::Stop);
    let mut exit = stopped.exit_event_on_ptracer_thread().into_driver();
    // G, the generation the exit stop reaches, and H, a second handle for the
    // same task: unbound and not yet redirected, with the host of G's driver.
    assert!(exit.affinity.owner.is_some() && exit.affinity.wait_role);
    let authoritative = stopped.1.event().clone();
    let requested = EventHandle::new();
    let mut token = stopped.1.clone();
    token.event = requested.clone();
    token.ptracer_owner = exit.affinity.owner.clone();
    token.ptracer_wait_role = true;
    let mut refused = PtracerExitDriver::new(stopped.0, &token);
    let exit_woken = RedirectWitness::new(&requested);
    let status_woken = RedirectWitness::new(&requested);
    let exit_waker = Waker::from(Arc::clone(&exit_woken));
    let status_waker = Waker::from(Arc::clone(&status_woken));
    assert!(matches!(
        refused.poll_on_ptracer_thread(&mut Context::from_waker(&exit_waker)),
        Poll::Ready(Err(Error::Errno(Errno::ENODATA)))
    ));
    assert_eq!(requested.event().poll_status(&status_waker), Poll::Pending);
    assert_eq!(exit_woken.wakes.load(Ordering::SeqCst), 0);
    assert_eq!(status_woken.wakes.load(Ordering::SeqCst), 0);
    requested
        .adopt_authoritative(&authoritative)
        .expect("adopt the registered generation");
    assert!(
        exit_woken.wakes.load(Ordering::SeqCst) > 0,
        "a refused exit-claim poll was not woken across the adoption"
    );
    assert!(
        status_woken.wakes.load(Ordering::SeqCst) > 0,
        "a status waiter was not woken across the adoption"
    );
    assert_eq!(
        exit_woken.early.load(Ordering::SeqCst) + status_woken.early.load(Ordering::SeqCst),
        0,
        "a waiter was woken before the redirect it must follow"
    );
    // Resumed before the re-poll registers, so that a wake the resume itself
    // makes (a Procfs deferral) cannot be counted below.
    let running = stopped.resume(None).unwrap();
    // The woken driver polls again, from another thread, so that check_host
    // refuses it after its own registration and nothing else: that
    // registration must be on G, the generation H now names, for G's exit stop
    // to wake it.
    let repolled = Arc::new(WakeCounter::default());
    let foreign = Arc::clone(&repolled);
    refused = thread::spawn(move || {
        let waker = Waker::from(foreign);
        assert!(matches!(
            refused.poll_on_ptracer_thread(&mut Context::from_waker(&waker)),
            Poll::Ready(Err(Error::Errno(Errno::EPERM)))
        ));
        refused
    })
    .join()
    .unwrap();
    assert_eq!(repolled.0.load(Ordering::SeqCst), 0);
    let (_control, control) = control_exit_waiter(authoritative.event());
    assert_eq!(
        unsafe { libc::write(release.as_raw_fd(), b"x".as_ptr().cast(), 1) },
        1
    );
    await_control_wake(&control);
    assert!(
        repolled.0.load(Ordering::SeqCst) > 0,
        "a re-poll after the adoption was not woken by the exit stop of the generation it names"
    );
    drop(refused);
    let stopped = tokio::time::timeout(
        TRACEE_WAIT_TIMEOUT,
        futures::future::poll_fn(|cx| exit.poll_on_ptracer_thread(cx)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(stopped.getevent().unwrap(), 23 << 8);
    drop(running);
    let mut final_wait = stopped
        .resume(None)
        .unwrap()
        .wait_owned_on_ptracer_thread()
        .into_driver();
    assert!(matches!(
        tokio::time::timeout(
            TRACEE_WAIT_TIMEOUT,
            futures::future::poll_fn(|cx| final_wait.poll_on_ptracer_thread(cx)),
        )
        .await
        .unwrap()
        .unwrap(),
        Wait::Exited(pid, crate::ExitStatus::Exited(23)) if pid == tid.into()
    ));
    assert!(terminal.wait(TRACEE_WAIT_TIMEOUT));
    legacy_owner_reap_root(root, &mut root_cleanup);
    assert!(!std::path::Path::new(&format!("/proc/{tid}")).exists());
    println!(
        "EXPLICIT_PTRACER_EXIT_REFUSAL_ADOPTION_WAKE woken=true actual_exit=23 root_reaped=true"
    );
    emit_completion_marker(MARKER);
}

/// A waker whose first clone after `arm` (a clone only: never a wake or a
/// drop) runs `hold` once. A registration clones the waker it stores, so the
/// hold marks a real registration. A refused poll that never registers only
/// drops its waker, which runs nothing, so its test STOPs at the registration
/// it never reached instead of mistaking the drop for one. `counts` is
/// (holds, wakes).
#[cfg(not(sanitized))]
struct CloneHoldWaker {
    hold: Box<dyn Fn() + Send + Sync>,
    armed: std::sync::atomic::AtomicBool,
    holds: std::sync::atomic::AtomicUsize,
    wakes: std::sync::atomic::AtomicUsize,
}

#[cfg(not(sanitized))]
static CLONE_HOLD_WAKER_VTABLE: std::task::RawWakerVTable = std::task::RawWakerVTable::new(
    clone_hold_waker_clone,
    clone_hold_waker_wake,
    clone_hold_waker_wake,
    clone_hold_waker_drop,
);

#[cfg(not(sanitized))]
fn clone_hold_waker(data: *const ()) -> &'static CloneHoldWaker {
    // SAFETY: every waker of this vtable is made by `CloneHoldWaker::waker`
    // from a leaked, never freed `CloneHoldWaker`.
    unsafe { &*data.cast::<CloneHoldWaker>() }
}

#[cfg(not(sanitized))]
fn clone_hold_waker_clone(data: *const ()) -> std::task::RawWaker {
    let state = clone_hold_waker(data);
    if state.armed.swap(false, Ordering::SeqCst) {
        state.holds.fetch_add(1, Ordering::SeqCst);
        (state.hold)();
    }
    std::task::RawWaker::new(data, &CLONE_HOLD_WAKER_VTABLE)
}

#[cfg(not(sanitized))]
fn clone_hold_waker_wake(data: *const ()) {
    clone_hold_waker(data).wakes.fetch_add(1, Ordering::SeqCst);
}

#[cfg(not(sanitized))]
fn clone_hold_waker_drop(_data: *const ()) {}

#[cfg(not(sanitized))]
impl CloneHoldWaker {
    /// Leaks a new disarmed state, so that its wakers need no reference
    /// count.
    fn leak(hold: impl Fn() + Send + Sync + 'static) -> &'static Self {
        Box::leak(Box::new(Self {
            hold: Box::new(hold),
            armed: std::sync::atomic::AtomicBool::new(false),
            holds: std::sync::atomic::AtomicUsize::new(0),
            wakes: std::sync::atomic::AtomicUsize::new(0),
        }))
    }

    fn waker(&'static self) -> Waker {
        let data = std::ptr::from_ref(self).cast::<()>();
        // SAFETY: the vtable's functions only read the leaked state behind
        // `data`, which lives for the rest of the process and is `Sync`.
        unsafe { Waker::from_raw(std::task::RawWaker::new(data, &CLONE_HOLD_WAKER_VTABLE)) }
    }

    fn arm(&self) {
        self.armed.store(true, Ordering::SeqCst);
    }

    fn counts(&self) -> (usize, usize) {
        (
            self.holds.load(Ordering::SeqCst),
            self.wakes.load(Ordering::SeqCst),
        )
    }
}

/// A redirect that lands after a refused poll looked up its handle's
/// generation, and before it inserted its waiter there, has already run its
/// wakes: the poll must register again on the generation the handle now
/// names, so that generation's exit-stop wake reaches it. The waker's clone,
/// which the registration runs just before the insertion, holds the poll at
/// that point while the adoption lands.
#[test]
#[cfg(not(sanitized))]
fn exit_refusal_registration_follows_an_adoption_that_lands_mid_registration() {
    const MARKER: &str = "ACTUAL_EXIT_REFUSAL_MID_REGISTRATION_ADOPTION_EXERCISED";
    const SETUP_STOP: Duration = Duration::from_secs(20);
    if run_exit_refusal_wake_outer(
        "exit_refusal_registration_follows_an_adoption_that_lands_mid_registration",
        MARKER,
    ) {
        return;
    }
    let requested = EventHandle::new();
    let authoritative = EventHandle::new();
    let token = crate::TraceeToken {
        event: requested.clone(),
        policy: WaitPolicy::PtracerThread,
        ptracer_owner: None,
        ptracer_wait_role: false,
    };
    // The PID is never used: check_host refuses every poll here first.
    let mut refused = PtracerExitDriver::new(super::Pid::from_raw(4242), &token);
    let (captured, at_registration) = mpsc::sync_channel(1);
    let (resume, resumed) = mpsc::sync_channel::<()>(1);
    let resumed = std::sync::Mutex::new(resumed);
    // The hold has no clock: it ends when this test resumes it.
    let pausing = CloneHoldWaker::leak(move || {
        let _ = captured.send(());
        let _ = resumed.lock().unwrap().recv();
    });
    pausing.arm();
    let polling = thread::spawn(move || {
        let waker = pausing.waker();
        let refusal = matches!(
            refused.poll_on_ptracer_thread(&mut Context::from_waker(&waker)),
            Poll::Ready(Err(Error::Errno(Errno::ENODATA)))
        );
        (refused, refusal)
    });
    at_registration
        .recv_timeout(SETUP_STOP)
        .expect("STOP (incomplete): the poll never reached its registration");
    requested
        .adopt_authoritative(&authoritative)
        .expect("adopt while the poll is held");
    resume.send(()).unwrap();
    let (refused, refusal) = polling.join().unwrap();
    assert!(refusal, "the held poll was not refused by check_host");
    assert_eq!(pausing.counts(), (1, 0));
    authoritative.event().exit_waiters.wake_all();
    assert_eq!(
        pausing.counts(),
        (1, 1),
        "an adoption that landed mid-registration stranded a refused poll's waiter"
    );
    drop(refused);
    emit_completion_marker(MARKER);
}

/// As the test above, but the generation the handle now names also publishes
/// its exit stop while the poll is held: that publication's wake runs before
/// the waiter is on its list. The refused poll must still wake its caller,
/// from the epoch's readiness after the registration, with no further wake
/// and no owner poll.
#[test]
#[cfg(not(sanitized))]
fn exit_refusal_registration_sees_a_publication_that_lands_mid_registration() {
    const MARKER: &str = "ACTUAL_EXIT_REFUSAL_MID_REGISTRATION_PUBLICATION_EXERCISED";
    const SETUP_STOP: Duration = Duration::from_secs(20);
    if run_exit_refusal_wake_outer(
        "exit_refusal_registration_sees_a_publication_that_lands_mid_registration",
        MARKER,
    ) {
        return;
    }
    let requested = EventHandle::new();
    let authoritative = EventHandle::new();
    let token = crate::TraceeToken {
        event: requested.clone(),
        policy: WaitPolicy::PtracerThread,
        ptracer_owner: None,
        ptracer_wait_role: false,
    };
    // The PID is never used: check_host refuses every poll here first.
    let mut refused = PtracerExitDriver::new(super::Pid::from_raw(4242), &token);
    let (captured, at_registration) = mpsc::sync_channel(1);
    let (resume, resumed) = mpsc::sync_channel::<()>(1);
    let resumed = std::sync::Mutex::new(resumed);
    // The hold has no clock: it ends when this test resumes it.
    let pausing = CloneHoldWaker::leak(move || {
        let _ = captured.send(());
        let _ = resumed.lock().unwrap().recv();
    });
    pausing.arm();
    let polling = thread::spawn(move || {
        let waker = pausing.waker();
        let refusal = matches!(
            refused.poll_on_ptracer_thread(&mut Context::from_waker(&waker)),
            Poll::Ready(Err(Error::Errno(Errno::ENODATA)))
        );
        (refused, refusal)
    });
    at_registration
        .recv_timeout(SETUP_STOP)
        .expect("STOP (incomplete): the poll never reached its registration");
    requested
        .adopt_authoritative(&authoritative)
        .expect("adopt while the poll is held");
    assert_eq!(authoritative.event().update(PTRACE_EVENT_EXIT_STOP), None);
    assert_eq!(pausing.counts(), (1, 0));
    resume.send(()).unwrap();
    let (refused, refusal) = polling.join().unwrap();
    assert!(refusal, "the held poll was not refused by check_host");
    assert_eq!(
        pausing.counts(),
        (1, 1),
        "a refused poll registered after its generation's exit stop was published was not woken"
    );
    drop(refused);
    emit_completion_marker(MARKER);
}

/// An adoption wakes its generation's status waiter even where the generation
/// has no exit waiter: the status wake does not depend on the exit wake.
#[test]
#[cfg(not(sanitized))]
fn adoption_wakes_a_status_waiter_without_an_exit_waiter() {
    const MARKER: &str = "ACTUAL_ADOPTION_STATUS_ONLY_WAKE_EXERCISED";
    if run_exit_refusal_wake_outer(
        "adoption_wakes_a_status_waiter_without_an_exit_waiter",
        MARKER,
    ) {
        return;
    }
    let requested = EventHandle::new();
    let woken = Arc::new(WakeCounter::default());
    assert_eq!(
        requested
            .event()
            .poll_status(&Waker::from(Arc::clone(&woken))),
        Poll::Pending
    );
    requested
        .adopt_authoritative(&EventHandle::new())
        .expect("adopt a fresh generation");
    assert!(
        woken.0.load(Ordering::SeqCst) > 0,
        "an adoption did not wake its generation's status waiter"
    );
    emit_completion_marker(MARKER);
}

/// An adoption made inside a registry transaction, here `sync_handle`'s under
/// `pids`, delivers its wakes only after that transaction has released its
/// locks. The wake callback tries the registry lock, as one that entered the
/// registry again would take it (`LockProbe`): a wake run under it finds it
/// taken, with no clock and no deadlock.
#[test]
#[cfg(not(sanitized))]
fn adoption_wakes_run_after_the_registry_lock_is_released() {
    const MARKER: &str = "ACTUAL_ADOPTION_WAKE_AFTER_REGISTRY_LOCK_EXERCISED";
    if run_exit_refusal_wake_outer(
        "adoption_wakes_run_after_the_registry_lock_is_released",
        MARKER,
    ) {
        return;
    }
    let (pid, registered, mut cleanup) = spawn_traced_process(None).unwrap();
    cleanup
        .bind_notifier(&registered)
        .expect("register the first capability");
    let requested = Stopped::from_token(pid.into(), crate::TraceeToken::new());
    let probe = Arc::new(LockProbe::default());
    assert_eq!(
        requested
            .1
            .event()
            .event()
            .poll_status(&Waker::from(Arc::clone(&probe))),
        Poll::Pending
    );
    NOTIFIER
        .sync_handle(pid.into(), requested.1.event())
        .expect("resolve the second capability through the registry");
    assert!(Arc::ptr_eq(
        requested.1.event().event(),
        registered.1.event().event()
    ));
    assert!(
        probe.wakes.load(Ordering::SeqCst) > 0,
        "the registry's adoption did not wake the redirected generation's status waiter"
    );
    assert_eq!(
        probe.under_registry.load(Ordering::SeqCst),
        0,
        "an adoption's wake ran under the registry lock"
    );
    drop((requested, registered));
    drop(cleanup);
    emit_completion_marker(MARKER);
}

/// The second registry entry point: an adoption made by an asynchronous
/// registration (`ensure_registered`, through event_with_owner_for_policy and
/// register_with_owner's occupied arm) also delivers its wakes, and not under
/// the registry lock.
#[test]
#[cfg(not(sanitized))]
fn registration_adoption_wakes_its_status_waiter_outside_the_registry_lock() {
    const MARKER: &str = "ACTUAL_REGISTRATION_ADOPTION_WAKE_OUTSIDE_REGISTRY_LOCK_EXERCISED";
    if run_exit_refusal_wake_outer(
        "registration_adoption_wakes_its_status_waiter_outside_the_registry_lock",
        MARKER,
    ) {
        return;
    }
    let (pid, registered, mut cleanup) = spawn_traced_process(None).unwrap();
    cleanup
        .bind_notifier(&registered)
        .expect("register the first capability");
    let requested = Stopped::from_token(pid.into(), crate::TraceeToken::new());
    let probe = Arc::new(LockProbe::default());
    assert_eq!(
        requested
            .1
            .event()
            .event()
            .poll_status(&Waker::from(Arc::clone(&probe))),
        Poll::Pending
    );
    TerminalCleanup::new_unregistered(pid.into(), &requested.1)
        .ensure_registered()
        .expect("register the second capability through the registry");
    assert!(Arc::ptr_eq(
        requested.1.event().event(),
        registered.1.event().event()
    ));
    assert!(
        probe.wakes.load(Ordering::SeqCst) > 0,
        "the registration's adoption did not wake the redirected generation's status waiter"
    );
    assert_eq!(
        probe.under_registry.load(Ordering::SeqCst),
        0,
        "an adoption's wake ran under the registry lock"
    );
    drop((requested, registered));
    drop(cleanup);
    emit_completion_marker(MARKER);
}

/// The explicit exit driver checks its host again after the claim, before it
/// delivers: a wake callback that the claim runs may fork, and the copy must
/// get a refusal with the claimed stop kept, never the stop, while the
/// original host gets the stop.
#[tokio::test(flavor = "current_thread")]
#[cfg(not(sanitized))]
async fn explicit_ptracer_exit_rechecks_the_host_after_the_claim() {
    const MARKER: &str = "ACTUAL_EXPLICIT_PTRACER_EXIT_HOST_RECHECK_EXERCISED";
    if run_exit_refusal_wake_outer(
        "explicit_ptracer_exit_rechecks_the_host_after_the_claim",
        MARKER,
    ) {
        return;
    }
    let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
    let running = Running::seize_on_ptracer_thread(tid.into(), legacy_thread_options()).unwrap();
    let terminal = running.terminal_cleanup();
    // The claim follows the exit stop's publication at once only on a native
    // thread pidfd, so the test counts only there.
    assert!(
        terminal.has_thread_pidfd().unwrap(),
        "STOP (incomplete): the host-recheck test found no thread pidfd on this host"
    );
    running.interrupt().unwrap();
    let mut driver = running.wait_owned_on_ptracer_thread().into_driver();
    let (stopped, event) = tokio::time::timeout(
        TRACEE_WAIT_TIMEOUT,
        futures::future::poll_fn(|cx| driver.poll_on_ptracer_thread(cx)),
    )
    .await
    .unwrap()
    .unwrap()
    .assume_stopped();
    assert_eq!(event, crate::Event::Stop);
    let mut exit = stopped.exit_event_on_ptracer_thread().into_driver();
    let running = stopped.resume(None).unwrap();
    // See the exit stop published before the forking waker is armed, so that
    // no publication wake runs it.
    let (_control, control) = control_exit_waiter(exit.inner.event.event());
    assert_eq!(
        unsafe { libc::write(release.as_raw_fd(), b"x".as_ptr().cast(), 1) },
        1
    );
    await_control_wake(&control);
    let epoch = exit.inner.waiter.epoch;
    let state = ForkingWake::new();
    let waker = Waker::from(Arc::clone(&state));
    state.armed.store(true, Ordering::Release);
    let result = exit.poll_on_ptracer_thread(&mut Context::from_waker(&waker));
    if state.is_copy() {
        // The copy reports K only for a refusal that kept the claimed stop,
        // followed by a second refusal that neither delivers it nor claims
        // again; anything else reports D.
        let kept = matches!(result, Poll::Ready(Err(Error::Errno(Errno::EPERM))))
            && exit
                .inner
                .managed_delivery
                .as_ref()
                .is_some_and(|stopped| stopped.2.0 == Some(epoch))
            && matches!(
                exit.poll_on_ptracer_thread(&mut Context::from_waker(&waker)),
                Poll::Ready(Err(Error::Errno(Errno::EPERM)))
            );
        state.report_and_exit(if kept { b'K' } else { b'D' });
    }
    assert!(
        state.fired.load(Ordering::Acquire),
        "STOP (incomplete): the claim's wake never ran the forking waker"
    );
    match state.report.load(Ordering::SeqCst) {
        b'K' => {}
        b'D' => panic!("a forked copy was given the claimed exit stop, or claimed it again"),
        _ => panic!("STOP (incomplete): the forked copy gave no report"),
    }
    let stopped = match result {
        Poll::Ready(Ok(stopped)) => stopped,
        other => panic!("the original host did not get the claimed exit stop: {other:?}"),
    };
    assert_eq!(stopped.2.0, Some(epoch));
    assert!(exit.inner.managed_delivery.is_none());
    assert_eq!(stopped.getevent().unwrap(), 23 << 8);
    drop(running);
    let mut final_wait = stopped
        .resume(None)
        .unwrap()
        .wait_owned_on_ptracer_thread()
        .into_driver();
    assert!(matches!(
        tokio::time::timeout(
            TRACEE_WAIT_TIMEOUT,
            futures::future::poll_fn(|cx| final_wait.poll_on_ptracer_thread(cx)),
        )
        .await
        .unwrap()
        .unwrap(),
        Wait::Exited(pid, crate::ExitStatus::Exited(23)) if pid == tid.into()
    ));
    assert!(terminal.wait(TRACEE_WAIT_TIMEOUT));
    legacy_owner_reap_root(root, &mut root_cleanup);
    emit_completion_marker(MARKER);
}

/// A poll refused by the attachment check also registers first, so the exit
/// stop still wakes it. Its host is a second thread that holds the wait role
/// for this generation but is not the tracee's tracer: check_host passes, and
/// check_attachment refuses.
#[tokio::test(flavor = "current_thread")]
#[cfg(not(sanitized))]
async fn explicit_ptracer_exit_attachment_refusal_is_woken_by_the_exit_stop() {
    const MARKER: &str = "ACTUAL_EXPLICIT_PTRACER_EXIT_ATTACHMENT_REFUSAL_WAKE_EXERCISED";
    if run_exit_refusal_wake_outer(
        "explicit_ptracer_exit_attachment_refusal_is_woken_by_the_exit_stop",
        MARKER,
    ) {
        return;
    }
    let (root, tid, release, mut root_cleanup) = legacy_owner_guest();
    let running = Running::seize_on_ptracer_thread(tid.into(), legacy_thread_options()).unwrap();
    let terminal = running.terminal_cleanup();
    running.interrupt().unwrap();
    let mut driver = running.wait_owned_on_ptracer_thread().into_driver();
    let (stopped, event) = tokio::time::timeout(
        TRACEE_WAIT_TIMEOUT,
        futures::future::poll_fn(|cx| driver.poll_on_ptracer_thread(cx)),
    )
    .await
    .unwrap()
    .unwrap()
    .assume_stopped();
    assert_eq!(event, crate::Event::Stop);
    let mut exit = stopped.exit_event_on_ptracer_thread().into_driver();
    let token = stopped.1.clone();
    let pid = stopped.0;
    let running = stopped.resume(None).unwrap();
    let woken = Arc::new(WakeCounter::default());
    let counted = Arc::clone(&woken);
    let (other, refusal, attachment_reads) = thread::spawn(move || {
        let mut token = token;
        // The second host's own owner, captured without the tracer check
        // that capture_current_constructor_owner applies (it refuses EPERM
        // on any thread that is not the tracee's current tracer): this thread
        // is the host, the test thread stays the tracer.
        token.ptracer_owner = Some(token.event().capture_host_thread_guard().unwrap().owner);
        token.ptracer_wait_role = true;
        let mut other = PtracerExitDriver::new(pid, &token);
        let reads = PTRACER_ATTACHMENT_STATUS_READS.with(Cell::get);
        let waker = Waker::from(counted);
        let refusal = matches!(
            other.poll_on_ptracer_thread(&mut Context::from_waker(&waker)),
            Poll::Ready(Err(Error::Errno(Errno::EPERM)))
        );
        (
            other,
            refusal,
            PTRACER_ATTACHMENT_STATUS_READS.with(Cell::get) - reads,
        )
    })
    .join()
    .unwrap();
    assert!(refusal, "the second host's poll was not refused");
    assert_eq!(
        attachment_reads, 1,
        "STOP (incomplete): the refusal did not come from the attachment check"
    );
    assert_eq!(woken.0.load(Ordering::SeqCst), 0);
    let (_control, control) = control_exit_waiter(exit.inner.event.event());
    assert_eq!(
        unsafe { libc::write(release.as_raw_fd(), b"x".as_ptr().cast(), 1) },
        1
    );
    await_control_wake(&control);
    assert!(
        woken.0.load(Ordering::SeqCst) > 0,
        "a poll refused by the attachment check was not woken by the exit stop"
    );
    drop(other);
    let stopped = tokio::time::timeout(
        TRACEE_WAIT_TIMEOUT,
        futures::future::poll_fn(|cx| exit.poll_on_ptracer_thread(cx)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(stopped.getevent().unwrap(), 23 << 8);
    drop(running);
    let mut final_wait = stopped
        .resume(None)
        .unwrap()
        .wait_owned_on_ptracer_thread()
        .into_driver();
    assert!(matches!(
        tokio::time::timeout(
            TRACEE_WAIT_TIMEOUT,
            futures::future::poll_fn(|cx| final_wait.poll_on_ptracer_thread(cx)),
        )
        .await
        .unwrap()
        .unwrap(),
        Wait::Exited(pid, crate::ExitStatus::Exited(23)) if pid == tid.into()
    ));
    assert!(terminal.wait(TRACEE_WAIT_TIMEOUT));
    legacy_owner_reap_root(root, &mut root_cleanup);
    emit_completion_marker(MARKER);
}

/// The status slot holds one task (the rule documented on Event's
/// `status_waker`): a poll with a second waker replaces the first without
/// waking it, and a status then wakes only the second.
#[test]
#[cfg(not(sanitized))]
fn status_slot_replaces_an_earlier_waiter_without_waking_it() {
    const MARKER: &str = "ACTUAL_STATUS_SLOT_DISPLACEMENT_EXERCISED";
    if run_exit_refusal_wake_outer(
        "status_slot_replaces_an_earlier_waiter_without_waking_it",
        MARKER,
    ) {
        return;
    }
    let event = Event::new();
    let first = Arc::new(WakeCounter::default());
    let second = Arc::new(WakeCounter::default());
    assert_eq!(
        event.poll_status(&Waker::from(Arc::clone(&first))),
        Poll::Pending
    );
    assert_eq!(
        event.poll_status(&Waker::from(Arc::clone(&second))),
        Poll::Pending
    );
    let stopped = (libc::SIGSTOP << 8) | 0x7f;
    assert_eq!(event.update(stopped), None);
    assert_eq!(first.0.load(Ordering::SeqCst), 0);
    assert_eq!(second.0.load(Ordering::SeqCst), 1);
    emit_completion_marker(MARKER);
}
