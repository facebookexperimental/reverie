/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * Licensed under the BSD-style license in the root LICENSE file.
 */

//! Real-kernel controls for the selected sampling transport. No mock stop,
//! assumed perf report, tolerance or fallback establishes success here.

use std::sync::Arc;

use nix::sys::ptrace::Options;
use nix::unistd::ForkResult;

use super::*;

#[derive(Clone, Copy)]
enum ChildProgram {
    Spin,
    BlockTrap,
    ExecShell,
}

/// A pidfd keeps cleanup bound to this child even if an unexpected exit was
/// already reaped by a failed assertion. The fixture never signals a reused
/// numeric PID. TRACEEXIT is deliberately absent, so SIGKILL needs no resume.
struct Child {
    pid: i32,
    pidfd: i32,
}

impl Drop for Child {
    fn drop(&mut self) {
        // SAFETY: this owns the pidfd and only waits for its own child.
        unsafe {
            libc::syscall(libc::SYS_pidfd_send_signal, self.pidfd, libc::SIGKILL, 0, 0);
            let mut status = 0;
            while libc::waitpid(self.pid, &mut status, libc::__WALL) < 0
                && *libc::__errno_location() == libc::EINTR
            {}
            libc::close(self.pidfd);
        }
    }
}

fn spawn(program: ChildProgram) -> (Child, Stopped) {
    // Pin only the child, to one CPU already allowed by the runner. This
    // avoids testing RCB migration behavior instead of signal transport.
    let mut allowed: libc::cpu_set_t = unsafe { core::mem::zeroed() };
    assert_eq!(
        unsafe { libc::sched_getaffinity(0, core::mem::size_of_val(&allowed), &mut allowed) },
        0
    );
    let cpu = (0..libc::CPU_SETSIZE as usize)
        .find(|cpu| unsafe { libc::CPU_ISSET(*cpu, &allowed) })
        .expect("the bounded runner must allow a CPU");
    let mut pinned: libc::cpu_set_t = unsafe { core::mem::zeroed() };
    unsafe { libc::CPU_SET(cpu, &mut pinned) };
    let shell = c"/bin/sh";
    let option = c"-c";
    let command = c"kill -STOP $$; while :; do :; done";
    let argv = [
        shell.as_ptr(),
        option.as_ptr(),
        command.as_ptr(),
        core::ptr::null(),
    ];

    // SAFETY: the child uses only plain libc syscalls and register arithmetic
    // after fork; all argv storage exists before fork. It never returns into
    // the multithreaded test harness. The runner supplies the outer wall and
    // parent-CPU backstops; this child additionally has a 60 CPU-second cap.
    let raw = match unsafe { nix::unistd::fork() }.expect("fork synchronous timer child") {
        ForkResult::Child => unsafe {
            let limit = libc::rlimit {
                rlim_cur: 60,
                rlim_max: 60,
            };
            let empty = 0u64;
            if libc::setrlimit(libc::RLIMIT_CPU, &limit) != 0
                || libc::sched_setaffinity(0, core::mem::size_of_val(&pinned), &pinned) != 0
                || libc::syscall(libc::SYS_rt_sigprocmask, libc::SIG_SETMASK, &empty, 0, 8) != 0
                || libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) != 0
                || libc::raise(libc::SIGSTOP) != 0
            {
                libc::_exit(110);
            }
            match program {
                ChildProgram::Spin => {}
                ChildProgram::BlockTrap => {
                    let trap = 1u64 << (libc::SIGTRAP - 1);
                    if libc::syscall(libc::SYS_rt_sigprocmask, libc::SIG_BLOCK, &trap, 0, 8) != 0
                        || libc::raise(libc::SIGSTOP) != 0
                    {
                        libc::_exit(111);
                    }
                }
                ChildProgram::ExecShell => {
                    crate::perf::do_branches(1_000_000);
                    libc::execv(shell.as_ptr(), argv.as_ptr());
                    libc::_exit(112);
                }
            }
            // Only register arithmetic and conditional branches. Overflow of
            // the accumulator does not terminate this loop.
            core::arch::asm!(
                "xor rax, rax",
                "2:",
                "inc rax",
                "test rax, rax",
                "jnz 2b",
                "jmp 2b",
                options(noreturn, nostack),
            );
        },
        ForkResult::Parent { child } => child.as_raw(),
    };
    // The child cannot exit normally: it is stopped or will spin. A failed
    // pidfd_open is a real host capability failure, never a skipped control.
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, raw, 0) } as i32;
    if pidfd < 0 {
        unsafe {
            libc::kill(raw, libc::SIGKILL);
            libc::waitpid(raw, core::ptr::null_mut(), libc::__WALL);
        }
        panic!("synchronous timer control requires pidfd_open");
    }
    let child = Child { pid: raw, pidfd };
    let (task, event) = Running::new_on_ptracer_thread(Pid::from_raw(raw))
        .expect("capture child")
        .wait()
        .expect("wait for child stop")
        .assume_stopped();
    assert_eq!(event, TraceEvent::Signal(Signal::SIGSTOP));
    task.setoptions(
        Options::PTRACE_O_TRACEEXEC | Options::PTRACE_O_TRACESYSGOOD | Options::PTRACE_O_EXITKILL,
    )
    .expect("trace real exec and syscall events");
    (child, task)
}

/// Run the actual Timer request through its actual PMU notifications, staging
/// and precision driver. Returns the number of real TRAP_PERF notifications.
fn reach_target(timer: &mut Timer, mut task: Stopped, ticks: u64) -> (Stopped, usize) {
    let before = timer
        .try_read_clock_at(&task)
        .expect("current counting clock");
    let clock_id = timer.inner().clock.id().expect("counting event identity");
    timer
        .request_event(TimerEventRequest::Precise(ticks))
        .expect("precise request");
    let target = before.checked_add(ticks).unwrap();
    let event = timer.inner().event;
    let guard = timer.inner().retained_request_guard;
    assert_eq!(
        event,
        ActiveEvent::Precise {
            clock_target: target,
            offset: 0
        }
    );
    assert!(
        guard.is_some(),
        "selected transport retains its request guard"
    );
    let waits = Arc::new(PtracerWaitOwner::default());
    let mut real_perf = 0;
    for _notification in 0..64 {
        assert_eq!(timer.inner().event, event, "transport changed exact target");
        assert_eq!(
            timer.inner().retained_request_guard,
            guard,
            "transport changed request guard"
        );
        timer
            .check_synchronous_resume(&task)
            .expect("SIGTRAP unblocked before compute");
        timer.finalize_requests();
        let (stopped, stop) = task
            .resume(None)
            .expect("resume computation")
            .wait()
            .expect("wait for actual timer notification")
            .assume_stopped();
        task = stopped;
        assert!(
            matches!(stop, TraceEvent::Signal(signal) if signal == Signal::SIGTRAP || signal == MARKER_SIGNAL),
            "unexpected stop {stop:?}",
        );
        {
            let info = task.getsiginfo().expect("real PTRACE_GETSIGINFO");
            if info.si_signo == libc::SIGTRAP {
                let identity = timer.inner().synchronous_perf.expect("selected counter");
                assert_eq!(
                    info.si_code, PERF_TRAP_CODE,
                    "kernel must deliver TRAP_PERF"
                );
                assert_eq!(info.si_errno, 0);
                assert_eq!(
                    perf_signal_info(&info),
                    PerfSignalInfo {
                        data: identity.cookie,
                        event_type: RAW_PERF_TYPE,
                        flags: 0,
                    },
                    "real kernel identity/layout"
                );
                assert_eq!(timer.owns_synchronous_perf_siginfo(&info), Ok(true));
                real_perf += 1;
            }
        }
        timer
            .observe_stop(&task, &stop)
            .expect("classify actual timer stop");
        let accepted = timer
            .accept_signal(task)
            .expect("actual owned notification accepted");
        waits.bind_stopped(&accepted);
        let mut step = |stopped: Stopped, request: StepRequest| -> Result<Running, TraceError> {
            match request.unit {
                StepUnit::Requeue(signal) => stopped.step(Some(signal)),
                StepUnit::Syscall | StepUnit::SyscallExit => stopped.syscall(None),
                StepUnit::Block => stopped.block_step(),
                _ => stopped.step(None),
            }
        };
        let mut observe = |_: &Wait, _: StepStop| Ok(StepObservation::Continue);
        match futures::executor::block_on(timer.deliver_accepted(
            accepted,
            &mut step,
            &mut observe,
            &waits,
        )) {
            Ok(stopped) => {
                assert_eq!(
                    timer.try_read_clock_at(&stopped).unwrap(),
                    target,
                    "exact target, no overshoot tolerance"
                );
                assert_eq!(
                    timer.inner().clock.id().unwrap(),
                    clock_id,
                    "counting event replaced"
                );
                assert_eq!(timer.inner().event, event, "delivery changed target/offset");
                assert_eq!(
                    timer.inner().retained_request_guard,
                    guard,
                    "delivery changed guard"
                );
                return (stopped, real_perf);
            }
            Err(HandleFailure::Cancelled(stopped)) => task = stopped,
            Err(error) => panic!("actual Timer delivery failed: {error:?}"),
        }
    }
    panic!("timer transport exceeded 64 notification events for one fixed request");
}

#[test]
fn synchronous_perf_reaches_exact_targets_on_the_continuous_counter() {
    let (_child, mut task) = spawn(ChildProgram::Spin);
    let tid = Tid::from_raw(task.pid().as_raw());
    let mut timer = Timer::new(task.pid(), tid);
    timer
        .use_synchronous_compute_transport(&task)
        .expect("select real synchronous sampling event");
    let clock_id = timer.inner().clock.id().unwrap();
    for ticks in [2_000_000, 2_000_003] {
        let (stopped, reports) = reach_target(&mut timer, task, ticks);
        task = stopped;
        assert!(
            reports > 0,
            "artificial kicks alone do not exercise TRAP_PERF"
        );
        let count = timer.try_read_clock_at(&task).unwrap();
        timer
            .use_synchronous_compute_transport(&task)
            .expect("idempotent selection");
        assert_eq!(
            timer.try_read_clock_at(&task).unwrap(),
            count,
            "selection reset a nonzero clock"
        );
        assert_eq!(timer.inner().clock.id().unwrap(), clock_id);
    }
    // The short-target marker still drives the same exact clock after real
    // perf deliveries; it is not reclassified as TRAP_PERF.
    let (_stopped, _reports) = reach_target(&mut timer, task, 1);
}

/// Short lower-bound requests need a real overflow, not an artificial kick
/// that can arrive before any guest instruction and request itself again.
fn short_imprecise_requests(synchronous: bool) {
    let (_child, mut task) = spawn(ChildProgram::Spin);
    let tid = Tid::from_raw(task.pid().as_raw());
    let mut timer = Timer::new(task.pid(), tid);
    let clock_id = timer.inner().clock.id().expect("continuous counting event");
    if synchronous {
        timer
            .use_synchronous_compute_transport(&task)
            .expect("select real synchronous sampling transport");
    }
    let waits = Arc::new(PtracerWaitOwner::default());
    for ticks in 1..=SINGLESTEP_TIMEOUT_RCBS + 1 {
        let before = timer.try_read_clock_at(&task).unwrap();
        let minimum = before.checked_add(ticks).unwrap();
        timer
            .request_retained_imprecise_poll(ticks)
            .expect("short imprecise request");
        assert_eq!(
            timer.inner().event,
            ActiveEvent::RetainedImprecise { clock_min: minimum },
            "physical notification must not raise the requested minimum"
        );
        assert!(
            !timer.inner().send_artificial_signal,
            "short imprecise request must arm real sampling, not an artificial kick: ticks={ticks}"
        );
        assert_eq!(
            timer.inner().overflow_period,
            Some(ticks.max(SINGLESTEP_TIMEOUT_RCBS + 1)),
            "sampling period must permit real execution for a short lower bound"
        );
        let mut delivered = false;
        for _notification in 0..64 {
            timer.finalize_requests();
            let (stopped, event) = task
                .resume(None)
                .expect("resume arithmetic child")
                .wait()
                .expect("wait for real sampling notification")
                .assume_stopped();
            task = stopped;
            assert_eq!(
                event,
                TraceEvent::Signal(if synchronous {
                    Signal::SIGTRAP
                } else {
                    MARKER_SIGNAL
                }),
                "actual sampling transport"
            );
            timer.observe_stop(&task, &event).unwrap();
            let accepted = timer.accept_signal(task).expect("owned PMU notification");
            waits.bind_stopped(&accepted);
            let mut step = |_: Stopped, _: StepRequest| -> Result<Running, TraceError> {
                panic!("an imprecise lower bound must not require precise stepping")
            };
            let mut observe = |_: &Wait, _: StepStop| Ok(StepObservation::Continue);
            match futures::executor::block_on(timer.deliver_accepted(
                accepted,
                &mut step,
                &mut observe,
                &waits,
            )) {
                Ok(stopped) => {
                    task = stopped;
                    delivered = true;
                    break;
                }
                Err(HandleFailure::Cancelled(stopped)) => task = stopped,
                Err(error) => panic!("short imprecise delivery failed: {error:?}"),
            }
        }
        assert!(
            delivered,
            "short imprecise request exceeded 64 notifications"
        );
        let after = timer.try_read_clock_at(&task).unwrap();
        assert!(after >= minimum, "delivery missed its unchanged minimum");
        assert!(after > before, "real computation must advance the clock");
        assert_eq!(
            timer.inner().clock.id().unwrap(),
            clock_id,
            "clock replaced"
        );
        assert_eq!(
            timer.inner().event,
            ActiveEvent::RetainedImprecise { clock_min: minimum },
            "delivery changed the minimum"
        );
    }
}

#[test]
fn short_imprecise_fasync_requests_make_real_progress() {
    short_imprecise_requests(false);
}

#[test]
fn short_imprecise_synchronous_requests_make_real_progress() {
    short_imprecise_requests(true);
}

#[test]
fn ordinary_short_imprecise_requests_keep_their_existing_transport() {
    let (_child, task) = spawn(ChildProgram::Spin);
    let mut timer = Timer::new(task.pid(), Tid::from_raw(task.pid().as_raw()));
    let clock_id = timer.inner().clock.id().unwrap();
    let before = timer.try_read_clock_at(&task).unwrap();
    for ticks in 1..=SINGLESTEP_TIMEOUT_RCBS {
        timer
            .request_event(TimerEventRequest::Imprecise(ticks))
            .unwrap();
        assert_eq!(
            timer.inner().event,
            ActiveEvent::Imprecise {
                clock_min: before + ticks
            }
        );
        assert!(timer.inner().send_artificial_signal);
        assert_eq!(timer.inner().overflow_period, None);
        assert_eq!(timer.try_read_clock_at(&task).unwrap(), before);
        assert_eq!(timer.inner().clock.id().unwrap(), clock_id);
    }
}

#[test]
fn short_precise_request_keeps_artificial_kick_and_exact_steps() {
    let (_child, task) = spawn(ChildProgram::Spin);
    let mut timer = Timer::new(task.pid(), Tid::from_raw(task.pid().as_raw()));
    timer
        .use_synchronous_compute_transport(&task)
        .expect("select synchronous sampling transport");
    let before = timer.try_read_clock_at(&task).unwrap();
    timer.request_event(TimerEventRequest::Precise(1)).unwrap();
    assert!(timer.inner().send_artificial_signal);
    assert_eq!(timer.inner().overflow_period, None);
    let (task, reports) = reach_target(&mut timer, task, 1);
    assert_eq!(
        reports, 0,
        "short precise transport uses its artificial kick"
    );
    assert_eq!(timer.try_read_clock_at(&task).unwrap(), before + 1);
}

#[test]
fn grouped_samples_read_the_original_clock_during_real_overflows() {
    check_sample_layout_overflows(CounterSampleLayout::Paired);
}

#[test]
fn independent_samples_keep_the_original_clock_separate_during_real_overflows() {
    check_sample_layout_overflows(CounterSampleLayout::Independent);
}

fn check_sample_layout(timer: &Timer, layout: CounterSampleLayout) {
    let inner = timer.inner();
    let probe = inner
        .grouped_probe
        .as_ref()
        .expect("selected counter samples");
    assert_eq!(probe.layout, layout);
    assert_eq!(inner.clock.id().unwrap(), probe.clock_id);
    let group = inner
        .timer
        .read_group()
        .expect("real stopped kernel group read");
    assert_eq!(group.values.len(), layout.members());
    assert!(
        group.value(probe.sampler_id).is_ok(),
        "group must name the actual sampler"
    );
    match layout {
        CounterSampleLayout::Paired => {
            assert_eq!(
                group.value(probe.clock_id).unwrap(),
                inner.clock.ctr_value().unwrap(),
                "paired leader must be the existing continuous event"
            );
        }
        CounterSampleLayout::Independent => {
            assert!(
                group.values.iter().all(|entry| entry.id != probe.clock_id),
                "independent sample group must not contain the continuous event"
            );
            assert_ne!(probe.clock_id, probe.sampler_id);
        }
        CounterSampleLayout::Off => panic!("this control requires real sample records"),
    }
}

fn check_sample_layout_overflows(layout: CounterSampleLayout) {
    let (_child, mut task) = spawn(ChildProgram::Spin);
    let tid = Tid::from_raw(task.pid().as_raw());
    let mut timer = Timer {
        inner: Some(
            TimerImpl::new_with_sample_layout(task.pid(), tid, false, layout)
                .expect("create original continuous counter"),
        ),
    };
    let original_clock = timer.inner().clock.id().unwrap();
    timer
        .use_synchronous_compute_transport(&task)
        .expect("select real synchronous sampling transport");
    check_sample_layout(&timer, layout);
    for ticks in [2_000_000, 2_000_003] {
        let before = timer
            .inner()
            .grouped_probe
            .as_ref()
            .unwrap()
            .observed_samples;
        let (stopped, reports) = reach_target(&mut timer, task, ticks);
        task = stopped;
        assert!(reports > 0, "must exercise real kernel perf samples");
        let probe = timer.inner().grouped_probe.as_ref().unwrap();
        assert!(
            probe.observed_samples > before,
            "must decode each new overflow"
        );
        assert_eq!(probe.clock_id, original_clock);
        assert_eq!(
            probe.sampler_origin,
            Some(0),
            "sampler reset origin was not observed"
        );
        assert_eq!(timer.inner().clock.id().unwrap(), original_clock);
        check_sample_layout(&timer, layout);
        assert_eq!(
            timer.inner().clock.ctr_value().unwrap(),
            timer.try_read_clock_at(&task).unwrap(),
            "forced kernel read and Tool clock must name the same event"
        );
    }
    let before_reset = timer.inner().clock.ctr_value().unwrap();
    assert!(
        before_reset > 0,
        "reset control requires actual guest progress"
    );
    timer
        .inner()
        .timer
        .reset()
        .expect("reset only the sampling counter");
    assert_eq!(timer.inner().timer.grouped_ctr_value().unwrap(), 0);
    assert_eq!(timer.inner().clock.id().unwrap(), original_clock);
    assert_eq!(
        timer.inner().clock.ctr_value().unwrap(),
        before_reset,
        "sampling reset changed the original continuous counter at a real stopped task"
    );
}

#[test]
fn a_real_guest_blocked_sigtrap_refuses_before_compute_resumption() {
    let (_child, task) = spawn(ChildProgram::BlockTrap);
    let tid = Tid::from_raw(task.pid().as_raw());
    let mut timer = Timer::new(task.pid(), tid);
    timer
        .use_synchronous_compute_transport(&task)
        .expect("select while SIGTRAP is unblocked");
    let (task, event) = task
        .resume(None)
        .expect("run guest's rt_sigprocmask")
        .wait()
        .expect("wait for guest's following stop")
        .assume_stopped();
    assert_eq!(event, TraceEvent::Signal(Signal::SIGSTOP));
    assert_ne!(task.getsigmask().unwrap() & signal_bit(Signal::SIGTRAP), 0);
    assert_eq!(
        timer.check_synchronous_resume(&task),
        Err(SyncPerfTimerError::BlockedSigtrap)
    );
    assert_eq!(
        SyncPerfTimerError::BlockedSigtrap.to_string(),
        "sync-perf-timer-blocked-sigtrap"
    );
    // No resume follows the refused check; the pidfd guard owns cleanup.
}

#[test]
fn real_leader_exec_replaces_only_the_synchronous_sampling_event() {
    check_leader_exec(CounterSampleLayout::Off);
}

#[test]
fn grouped_samples_keep_the_original_clock_across_real_exec() {
    check_leader_exec(CounterSampleLayout::Paired);
}

#[test]
fn independent_samples_keep_the_original_clock_across_real_exec() {
    check_leader_exec(CounterSampleLayout::Independent);
}

#[test]
fn diagnostic_layout_aliases_preserve_existing_selection() {
    for value in ["0", "off"] {
        assert_eq!(
            CounterSampleLayout::from_selector(value),
            CounterSampleLayout::Off
        );
    }
    for value in ["1", "paired"] {
        assert_eq!(
            CounterSampleLayout::from_selector(value),
            CounterSampleLayout::Paired
        );
    }
    assert_eq!(
        CounterSampleLayout::from_selector("independent"),
        CounterSampleLayout::Independent
    );
}

fn check_leader_exec(layout: CounterSampleLayout) {
    let (_child, task) = spawn(ChildProgram::ExecShell);
    let pid = task.pid();
    let tid = Tid::from_raw(pid.as_raw());
    let mut timer = Timer {
        inner: Some(
            TimerImpl::new_with_sample_layout(pid, tid, false, layout)
                .expect("construct original counting clock"),
        ),
    };
    timer
        .use_synchronous_compute_transport(&task)
        .expect("select before real exec");
    let clock_id = timer.inner().clock.id().unwrap();
    let sampling_id = timer.inner().timer.id().unwrap();
    if layout != CounterSampleLayout::Off {
        check_sample_layout(&timer, layout);
    }
    let cookie = timer.inner().synchronous_perf.unwrap().cookie;
    let before = timer.try_read_clock_at(&task).unwrap();
    let (task, event) = task
        .resume(None)
        .expect("run arithmetic then exec")
        .wait()
        .expect("wait for actual exec")
        .assume_stopped();
    assert!(
        matches!(event, TraceEvent::Exec(_)),
        "expected real exec, got {event:?}"
    );
    assert_eq!(task.pid(), pid, "leader identity changed");
    let at_exec = timer.try_read_clock_at(&task).unwrap();
    assert!(
        at_exec >= before + 1_000_000,
        "pre-exec arithmetic was lost"
    );
    assert_eq!(timer.inner().clock.id().unwrap(), clock_id);
    timer
        .observe_stop(&task, &event)
        .expect("observe real exec");
    timer
        .replace_sampling_after_exec(&task, pid, tid)
        .expect("replace removed sampling event");
    assert_ne!(
        timer.inner().timer.id().unwrap(),
        sampling_id,
        "sampling event survived remove_on_exec"
    );
    assert_ne!(timer.inner().synchronous_perf.unwrap().cookie, cookie);
    assert_eq!(
        timer.inner().clock.id().unwrap(),
        clock_id,
        "continuous counter was reopened"
    );
    assert_eq!(
        timer.try_read_clock_at(&task).unwrap(),
        at_exec,
        "replacement reset or advanced clock at a held stop"
    );
    if layout != CounterSampleLayout::Off {
        check_sample_layout(&timer, layout);
    }
    let (task, event) = task
        .resume(None)
        .expect("start real replacement image")
        .wait()
        .expect("wait for shell's stop before its loop")
        .assume_stopped();
    assert_eq!(event, TraceEvent::Signal(Signal::SIGSTOP));
    assert!(
        timer.try_read_clock_at(&task).unwrap() > at_exec,
        "new image did not advance the surviving clock"
    );
    let (_task, reports) = reach_target(&mut timer, task, 2_000_000);
    assert!(
        reports > 0,
        "replacement sampling event never delivered TRAP_PERF"
    );
    assert_eq!(timer.inner().clock.id().unwrap(), clock_id);
    if layout != CounterSampleLayout::Off {
        check_sample_layout(&timer, layout);
        assert!(
            timer
                .inner()
                .grouped_probe
                .as_ref()
                .unwrap()
                .observed_samples
                > 0,
            "replacement sampling event produced no decoded counter sample"
        );
    }
}
