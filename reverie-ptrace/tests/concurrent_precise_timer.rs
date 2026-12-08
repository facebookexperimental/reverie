/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Independent processes stop at the same exact PMU endpoint when the Tool
//! releases them singly or in cohorts of two and four. A marker parks all
//! children before any cohort starts; each child has its own counter and is
//! placed on a different allowed CPU. The measured region is one assembly
//! loop with no memory access, syscall, clock read, or shared state.
//!
//! Endpoint equality is a hard assertion. Host CPU accounting is sampled
//! separately for diagnostics. Linux may credit user CPU time at ticks;
//! `clock_getres` is not an absolute bound on the sampling error. Reported CPU
//! time exceeding the wall interval therefore does not establish physical
//! overlap, even after subtracting the reported resolutions. Physical overlap
//! remains unproved, and CPU accounting is never a pass condition.

#![cfg(target_arch = "x86_64")]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::thread::JoinHandle;
use std::time::Duration;
use std::time::Instant;

use reverie::Error;
use reverie::GlobalTool;
use reverie::Guest;
use reverie::Pid;
use reverie::Subscription;
use reverie::TimerSchedule;
use reverie::Tool;
use reverie::syscalls::ExitGroup;
use reverie::syscalls::Syscall;
use reverie::syscalls::SyscallInfo;
use reverie::syscalls::Sysno;
use reverie_ptrace::testing::check_fn_with_config;
use reverie_ptrace::testing::take_skid_witnesses;
use serde::Deserialize;
use serde::Serialize;
use tokio::sync::Notify;

const WORKERS: usize = 4;
// Allows host CPU accounting samples during the loop. The exact branch
// endpoint, not elapsed time, ends each child's execution.
const TARGET_RCBS: u64 = 400_000_000;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct Endpoint {
    worker: usize,
    rcbs: u64,
    ip_offset: u64,
    iterations: u64,
    remaining: u64,
}

#[derive(Debug, Serialize, Deserialize)]
enum Request {
    Ready { worker: usize },
    Stopped(Endpoint),
}

#[derive(Debug)]
struct CpuStart {
    worker: usize,
    tid: Pid,
    user_nanos: u64,
    resolution_nanos: u64,
}

#[derive(Debug)]
struct CpuAccountingObservation {
    first_worker: usize,
    members: usize,
    user_nanos: u64,
    sample_resolution_sum_nanos: u64,
    wall_nanos: u128,
}

impl CpuAccountingObservation {
    /// A diagnostic comparison, with no bound on CPU accounting error.
    fn accounting_exceeds_wall(&self) -> bool {
        u128::from(
            self.user_nanos
                .saturating_sub(self.sample_resolution_sum_nanos),
        ) > self.wall_nanos
    }
}

#[derive(Default)]
struct State {
    ready: BTreeMap<usize, Pid>,
    endpoints: BTreeMap<usize, Endpoint>,
    next_worker: usize,
    active: Vec<CpuStart>,
    start: Option<Instant>,
    observations: Vec<CpuAccountingObservation>,
    sample_windows: Vec<CpuAccountingObservation>,
    samples: usize,
}

struct CpuSample {
    first_worker: usize,
    started: Instant,
    tasks: Vec<CpuStart>,
}

/// Collect CPU accounting over shorter windows as well as the whole cohort.
/// The observer never writes guest state or controls its progress. Its sleeps
/// are entirely host-side.
struct Observer {
    done: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Observer {
    fn new(state: Arc<Mutex<State>>) -> Self {
        let done = Arc::new(AtomicBool::new(false));
        let finished = done.clone();
        let thread = std::thread::spawn(move || {
            let mut previous: Option<CpuSample> = None;
            while !finished.load(Ordering::Acquire) {
                {
                    // Cohort retirement takes this same lock, so every sampled
                    // process remains alive until all samples have completed.
                    let mut state = state.lock().unwrap();
                    if state.active.len() > 1
                        && !state
                            .sample_windows
                            .iter()
                            .any(|window| window.first_worker == state.next_worker)
                    {
                        let started = Instant::now();
                        let tasks: Vec<_> = state
                            .active
                            .iter()
                            .map(|task| {
                                let (user_nanos, resolution_nanos) = user_cpu(task.tid);
                                CpuStart {
                                    worker: task.worker,
                                    tid: task.tid,
                                    user_nanos,
                                    resolution_nanos,
                                }
                            })
                            .collect();
                        let ended = Instant::now();
                        if let Some(before) = &previous
                            && before.first_worker == state.next_worker
                        {
                            let mut user_nanos = 0;
                            let mut sample_resolution_sum_nanos = 0;
                            assert_eq!(before.tasks.len(), tasks.len());
                            for (old, new) in before.tasks.iter().zip(&tasks) {
                                assert_eq!((old.worker, old.tid), (new.worker, new.tid));
                                user_nanos += new.user_nanos.checked_sub(old.user_nanos).unwrap();
                                sample_resolution_sum_nanos +=
                                    old.resolution_nanos + new.resolution_nanos;
                            }
                            let window = CpuAccountingObservation {
                                first_worker: state.next_worker,
                                members: tasks.len(),
                                user_nanos,
                                sample_resolution_sum_nanos,
                                // Encloses the sampling calls, but Linux's CPU
                                // accounting updates need not describe execution
                                // confined to this wall interval.
                                wall_nanos: ended.duration_since(before.started).as_nanos(),
                            };
                            state.samples += 1;
                            if window.accounting_exceeds_wall() {
                                // Retain the first window meeting this diagnostic
                                // threshold, which does not establish overlap.
                                state.sample_windows.push(window);
                            }
                        }
                        previous = Some(CpuSample {
                            first_worker: state.next_worker,
                            started,
                            tasks,
                        });
                    } else {
                        previous = None;
                    }
                }
                std::thread::park_timeout(Duration::from_millis(10));
            }
        });
        Self {
            done,
            thread: Some(thread),
        }
    }

    fn finish(&mut self) {
        self.done.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            thread.thread().unpark();
            thread.join().expect("host CPU observer");
        }
    }
}

impl Drop for Observer {
    fn drop(&mut self) {
        self.finish();
    }
}

/// Read Linux's reported user CPU accounting for this guest process.
/// Every measured process has exactly one thread. A per-thread CPU clock is
/// restricted to the caller's thread group and cannot sample a traced child.
/// CPUCLOCK_VIRT names user CPU rather than total CPU, but Linux may credit a
/// full tick to the task running when that tick arrives. `clock_getres` is not
/// an absolute sampling-error bound. Subtracting both reported resolutions
/// is only a diagnostic threshold; it cannot establish physical overlap.
fn user_cpu(tid: Pid) -> (u64, u64) {
    let clock = ((!tid.as_raw()) << 3) | 1; // CPUCLOCK_VIRT, process scope
    let mut now: libc::timespec = unsafe { std::mem::zeroed() };
    let mut resolution: libc::timespec = unsafe { std::mem::zeroed() };
    assert_eq!(
        unsafe { libc::clock_gettime(clock, &mut now) },
        0,
        "guest user CPU clock: {}",
        std::io::Error::last_os_error()
    );
    assert_eq!(
        unsafe { libc::clock_getres(clock, &mut resolution) },
        0,
        "guest user CPU resolution: {}",
        std::io::Error::last_os_error()
    );
    let nanos = |time: libc::timespec| {
        u64::try_from(time.tv_sec)
            .unwrap()
            .checked_mul(1_000_000_000)
            .unwrap()
            .checked_add(u64::try_from(time.tv_nsec).unwrap())
            .unwrap()
    };
    (nanos(now), nanos(resolution))
}

impl State {
    fn start_cohort(&mut self, width: usize) {
        assert!(self.active.is_empty());
        if self.next_worker == WORKERS {
            return;
        }
        // Starts before every CPU sample, ends after every end sample.
        self.start = Some(Instant::now());
        for worker in self.next_worker..(self.next_worker + width).min(WORKERS) {
            let tid = self.ready[&worker];
            let (user_nanos, resolution_nanos) = user_cpu(tid);
            self.active.push(CpuStart {
                worker,
                tid,
                user_nanos,
                resolution_nanos,
            });
        }
    }
}

struct TimerLog {
    width: usize,
    state: Arc<Mutex<State>>,
    changed: Notify,
    observer: Observer,
}

impl Default for TimerLog {
    fn default() -> Self {
        let state = Arc::new(Mutex::new(State::default()));
        Self {
            width: 1,
            observer: Observer::new(state.clone()),
            state,
            changed: Notify::new(),
        }
    }
}

#[reverie::global_tool]
impl GlobalTool for TimerLog {
    type Request = Request;
    type Response = ();
    type Config = usize;

    async fn init_global_state(width: &usize) -> Self {
        Self {
            width: *width,
            ..Self::default()
        }
    }

    async fn receive_rpc(&self, from: Pid, request: Request) {
        match request {
            Request::Ready { worker } => {
                {
                    let mut state = self.state.lock().unwrap();
                    assert!(worker < WORKERS);
                    assert!(state.ready.insert(worker, from).is_none());
                    if state.ready.len() == WORKERS {
                        state.start_cohort(self.width);
                        self.changed.notify_waiters();
                    }
                }
                loop {
                    let changed = self.changed.notified();
                    if self
                        .state
                        .lock()
                        .unwrap()
                        .active
                        .iter()
                        .any(|start| start.worker == worker)
                    {
                        break;
                    }
                    changed.await;
                }
            }
            Request::Stopped(endpoint) => {
                let worker = endpoint.worker;
                {
                    let mut state = self.state.lock().unwrap();
                    assert!(
                        state
                            .active
                            .iter()
                            .any(|start| start.worker == endpoint.worker && start.tid == from)
                    );
                    assert!(state.endpoints.insert(endpoint.worker, endpoint).is_none());
                    if state
                        .active
                        .iter()
                        .all(|start| state.endpoints.contains_key(&start.worker))
                    {
                        let mut user_nanos = 0u64;
                        let mut sample_resolution_sum_nanos = 0u64;
                        for start in &state.active {
                            let (end, resolution) = user_cpu(start.tid);
                            user_nanos += end.checked_sub(start.user_nanos).unwrap();
                            sample_resolution_sum_nanos += start.resolution_nanos + resolution;
                        }
                        let observation = CpuAccountingObservation {
                            first_worker: state.next_worker,
                            members: state.active.len(),
                            user_nanos,
                            sample_resolution_sum_nanos,
                            wall_nanos: state.start.take().unwrap().elapsed().as_nanos(),
                        };
                        state.next_worker += state.active.len();
                        state.active.clear();
                        state.observations.push(observation);
                        state.start_cohort(self.width);
                        self.changed.notify_waiters();
                    }
                }
                // Keep every cohort member alive and stopped until all CPU
                // endpoints have been sampled; an early exit would destroy
                // that task's CPU clock before the final member stops.
                loop {
                    let changed = self.changed.notified();
                    if self.state.lock().unwrap().next_worker > worker {
                        break;
                    }
                    changed.await;
                }
            }
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Task {
    worker: usize,
    origin: u64,
}

#[derive(Clone, Debug, Default)]
struct ConcurrentTimers;

#[reverie::tool]
impl Tool for ConcurrentTimers {
    type GlobalState = TimerLog;
    type ThreadState = Task;

    fn subscriptions(_width: &usize) -> Subscription {
        let mut subscription = Subscription::none();
        subscription.syscalls([Sysno::clock_getres]);
        subscription
    }

    async fn handle_syscall_event<G: Guest<Self>>(
        &self,
        guest: &mut G,
        call: Syscall,
    ) -> Result<i64, Error> {
        if call.number() != Sysno::clock_getres {
            guest.tail_inject(call).await
        }
        let worker = call.into_parts().1.arg0;
        let origin = guest.read_clock().unwrap();
        *guest.thread_state_mut() = Task { worker, origin };
        guest.set_timer_precise(TimerSchedule::Rcbs(TARGET_RCBS))?;
        guest.send_rpc(Request::Ready { worker }).await;
        Ok(0)
    }

    async fn handle_timer_event<G: Guest<Self>>(&self, guest: &mut G) {
        let regs = guest.regs().await;
        let endpoint = Endpoint {
            worker: guest.thread_state().worker,
            rcbs: guest.read_clock().unwrap() - guest.thread_state().origin,
            ip_offset: regs
                .rip
                .checked_sub(branch_loop as *const () as u64)
                .expect("endpoint is in the assembly loop"),
            iterations: regs.r8,
            remaining: regs.r9,
        };
        guest.send_rpc(Request::Stopped(endpoint)).await;
        guest.tail_inject(ExitGroup::new().with_status(0)).await
    }
}

/// After the marker there is one conditional branch per loop iteration and
/// no stack access, function return, syscall, or compiler-generated branch.
#[unsafe(naked)]
extern "C" fn branch_loop(_worker: usize) -> ! {
    core::arch::naked_asm!(
        "mov rax, {marker}",
        "syscall",
        "xor r8, r8",
        "mov r9, -1",
        "2:",
        "inc r8",
        "dec r9",
        "jnz 2b",
        "ud2",
        marker = const libc::SYS_clock_getres,
    );
}

fn guest_processes(cpus: [usize; WORKERS]) {
    let mut children = [0; WORKERS];
    for (worker, cpu) in cpus.into_iter().enumerate() {
        let child = unsafe { libc::syscall(libc::SYS_fork) as i32 };
        assert!(child >= 0, "fork");
        if child == 0 {
            let mut affinity: libc::cpu_set_t = unsafe { std::mem::zeroed() };
            unsafe { libc::CPU_SET(cpu, &mut affinity) };
            assert_eq!(
                unsafe { libc::sched_setaffinity(0, std::mem::size_of_val(&affinity), &affinity) },
                0
            );
            branch_loop(worker);
        }
        children[worker] = child;
    }
    for child in children {
        let mut status = 0;
        loop {
            let result = unsafe { libc::waitpid(child, &mut status, 0) };
            if result == child {
                break;
            }
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EINTR)
            );
        }
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0);
    }
}

#[test]
fn independent_processes_reach_identical_precise_endpoints_at_each_width() {
    if !reverie_ptrace::is_perf_supported() {
        eprintln!("REVERIE_SKIP concurrent precise timers: host perf counters unavailable");
        return;
    }
    let affinity = nix::sched::sched_getaffinity(nix::unistd::Pid::from_raw(0)).unwrap();
    let cpus: Vec<_> = (0..libc::CPU_SETSIZE as usize)
        .filter(|cpu| affinity.is_set(*cpu).unwrap())
        .take(WORKERS)
        .collect();
    let Ok(cpus) = <[usize; WORKERS]>::try_from(cpus) else {
        eprintln!("REVERIE_SKIP concurrent precise timers: fewer than four allowed host CPUs");
        return;
    };
    eprintln!(
        "concurrent precise timer setup: target_rcbs={TARGET_RCBS} workers={WORKERS} explicit_host_cpus={cpus:?}"
    );
    let mut oracle = None;
    for width in [1, 2, 4] {
        let _ = take_skid_witnesses();
        let mut log =
            check_fn_with_config::<ConcurrentTimers, _>(move || guest_processes(cpus), width, true);
        log.observer.finish();
        let state = Arc::try_unwrap(log.state)
            .unwrap_or_else(|_| panic!("host observer released its state"))
            .into_inner()
            .unwrap();
        let witnesses = take_skid_witnesses();
        eprintln!("width={width} precise_timer_skid_witnesses={witnesses:?}");
        eprintln!("width={width} observed_cpu_windows={}", state.samples);
        for (source, observation) in state
            .observations
            .iter()
            .map(|observation| ("whole_cohort", observation))
            .chain(
                state
                    .sample_windows
                    .iter()
                    .map(|observation| ("sample_window", observation)),
            )
        {
            eprintln!(
                "width={width} source={source} cohort_first={} members={} reported_user_cpu_ns={} sample_resolution_sum_ns={} wall_ns={} accounting_exceeds_wall_after_deduction={} physical_overlap=unproved",
                observation.first_worker,
                observation.members,
                observation.user_nanos,
                observation.sample_resolution_sum_nanos,
                observation.wall_nanos,
                observation.accounting_exceeds_wall()
            );
        }
        assert_eq!(
            state.endpoints.len(),
            WORKERS,
            "every process stopped at its own timer"
        );
        for endpoint in state.endpoints.values() {
            eprintln!("width={width} endpoint={endpoint:?}");
            assert_eq!(
                endpoint.rcbs, TARGET_RCBS,
                "precise endpoint, with no skid exception"
            );
            assert_eq!(endpoint.iterations, TARGET_RCBS);
            assert_eq!(endpoint.remaining, u64::MAX - TARGET_RCBS);
        }
        if let Some(oracle) = &oracle {
            assert_eq!(
                &state.endpoints, oracle,
                "same branch count, instruction location, and loop registers at width {width}"
            );
        } else {
            oracle = Some(state.endpoints);
        }
    }
}
