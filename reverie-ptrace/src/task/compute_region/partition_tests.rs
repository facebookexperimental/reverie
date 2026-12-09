/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 * Licensed under the BSD-style license in the root LICENSE file.
 */

//! Real PMU partition controls. Each environment selection gets a fresh test
//! process; no test changes the environment of concurrent tracing threads.

use std::cell::RefCell;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::sync::Mutex;

use reverie::ComputeRegionEndpoint;
use reverie::ComputeRegionProgress;
use reverie::ComputeRegionResume;
use reverie::ComputeRegionTimerPolicy;
use reverie::Error;
use reverie::ExitStatus;
use reverie::GlobalRPC;
use reverie::GlobalTool;
use reverie::Guest;
use reverie::Pid;
use reverie::Subscription;
use reverie::TimerSchedule;
use reverie::Tool;
use reverie::UnknownSyscallPolicy;
use reverie::syscalls::Syscall;
use reverie::syscalls::SyscallInfo;
use reverie::syscalls::Sysno;
use serde::Deserialize;
use serde::Serialize;

const REQUESTED: u64 = 2_000_000;
const BRANCHES: u64 = 5_000_000;
const RESULT: i64 = 731;
const WORKER: &str = "REVERIE_TEST_RETAINED_PARTITION_WORKER";
const SEED: &str = "REVERIE_RETAINED_POLL_SEED";
const TEST: &str =
    "task::compute_region::partition_tests::seeded_physical_partitions_keep_exact_endpoint_counts";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct State {
    calls: usize,
    measuring: bool,
    start: Option<u64>,
    endpoint: Option<u64>,
    polls: Vec<(u64, u64)>,
}

thread_local! {
    static COMPLETED: RefCell<Arc<Mutex<Option<State>>>> = RefCell::new(Arc::default());
}

#[derive(Default)]
struct Global;

#[reverie::global_tool]
impl GlobalTool for Global {
    type Config = ();
    type Request = ();
    type Response = ();

    async fn receive_rpc(&self, _: Pid, _: ()) {}
}

#[derive(Default)]
struct PartitionTool {
    completed: Arc<Mutex<Option<State>>>,
}

#[reverie::tool]
impl Tool for PartitionTool {
    type GlobalState = Global;
    type ThreadState = State;

    fn new(_: Pid, _: &()) -> Self {
        Self {
            completed: COMPLETED.with(|slot| slot.borrow().clone()),
        }
    }

    fn subscriptions(_: &()) -> Subscription {
        let mut subscriptions = Subscription::all_syscalls();
        subscriptions.set_unknown_syscall_policy(UnknownSyscallPolicy::TrapToTool);
        subscriptions
    }

    fn observes_compute_regions(_: &()) -> bool {
        true
    }
    fn observes_sigreturns(_: &()) -> bool {
        true
    }
    fn compute_region_timer_policy(_: &()) -> ComputeRegionTimerPolicy {
        ComputeRegionTimerPolicy::RetainedImprecisePolls
    }

    async fn handle_compute_region_ready<G: Guest<Self>>(
        &self,
        guest: &mut G,
    ) -> Result<(), Error> {
        if guest.thread_state().calls == 1 {
            assert!(
                guest.thread_state().start.is_none(),
                "poll introduced Ready"
            );
            let start = guest.read_clock()?;
            guest.thread_state_mut().start = Some(start);
            guest.thread_state_mut().measuring = true;
            guest.set_timer(TimerSchedule::Rcbs(REQUESTED))?;
        }
        Ok(())
    }

    async fn handle_compute_region_progress<G: Guest<Self>>(
        &self,
        guest: &mut G,
        progress: ComputeRegionProgress,
    ) -> Result<ComputeRegionResume, Error> {
        assert_eq!(
            progress.clock(),
            guest.read_clock()?,
            "poll dropped counted progress"
        );
        let state = guest.thread_state_mut();
        assert!(state.measuring, "poll outside the measured region");
        assert!(state.endpoint.is_none(), "poll followed Arrived");
        assert!(
            state.polls.len() < 4096,
            "physical-poll event budget exhausted"
        );
        let previous = state
            .polls
            .last()
            .map_or(state.start.unwrap(), |poll| poll.0);
        assert!(
            progress.minimum() > previous,
            "poll minimum did not advance"
        );
        assert!(
            progress.clock() >= progress.minimum(),
            "poll preceded its minimum"
        );
        state.polls.push((progress.clock(), progress.minimum()));
        Ok(ComputeRegionResume::AfterRcbs(
            NonZeroU64::new(REQUESTED).unwrap(),
        ))
    }

    async fn handle_compute_region_arrived<G: Guest<Self>>(
        &self,
        guest: &mut G,
        endpoint: Option<ComputeRegionEndpoint>,
    ) -> Result<(), Error> {
        if guest.thread_state().measuring {
            let clock = endpoint.expect("retained endpoint missing").clock();
            assert_eq!(
                clock,
                guest.read_clock()?,
                "endpoint payload lost actual counted progress"
            );
            let state = guest.thread_state_mut();
            assert!(
                state.endpoint.replace(clock).is_none(),
                "duplicate endpoint"
            );
            state.measuring = false;
        }
        Ok(())
    }

    async fn handle_timer_event<G: Guest<Self>>(&self, _: &mut G) {
        panic!("physical poll became an observable timer callback");
    }

    async fn handle_syscall_event<G: Guest<Self>>(
        &self,
        guest: &mut G,
        syscall: Syscall,
    ) -> Result<i64, Error> {
        if syscall.number() == Sysno::getpid {
            let state = guest.thread_state_mut();
            assert!(!state.measuring, "effect ran before Arrived");
            state.calls += 1;
            assert!(state.calls <= 2);
            return Ok(RESULT);
        }
        guest.inject(syscall).await.map_err(Into::into)
    }

    async fn on_exit_thread<G: GlobalRPC<Self::GlobalState>>(
        &self,
        _: Pid,
        _: &G,
        state: State,
        _: ExitStatus,
    ) -> Result<(), Error> {
        *self.completed.lock().unwrap() = Some(state);
        Ok(())
    }
}

fn run_worker() {
    let completed = Arc::new(Mutex::new(None));
    COMPLETED.with(|slot| *slot.borrow_mut() = completed.clone());
    crate::testing::run_tokio_test(async {
        let tracer = crate::spawn_fn_with_config::<PartitionTool, _>(
            || {
                let result: i64;
                // Between the two syscall instructions only the fixed conditional
                // branch loop executes. There is no libc, memory input or timer
                // call in that measured interval.
                unsafe {
                    core::arch::asm!(
                        "mov rax, {getpid}", "syscall",
                        "mov r8, {branches}",
                        "2:", "sub r8, 1", "jnz 2b",
                        "mov rax, {getpid}", "syscall",
                        getpid = const libc::SYS_getpid,
                        branches = const BRANCHES,
                        lateout("rax") result, out("r8") _,
                        lateout("rcx") _, lateout("r11") _,
                        options(nostack),
                    );
                }
                assert_eq!(result, RESULT);
            },
            (),
            false,
        )
        .await
        .expect("spawn real partition control");
        let (status, _) = tracer.wait().await.expect("real partition control failed");
        assert_eq!(status, ExitStatus::Exited(0));
    });
    let state = completed
        .lock()
        .unwrap()
        .clone()
        .expect("missing final control state");
    assert_eq!(state.calls, 2);
    let start = state.start.unwrap();
    let endpoint = state.endpoint.unwrap();
    assert_eq!(
        endpoint - start,
        BRANCHES,
        "endpoint must count every loop branch exactly"
    );
    assert!(
        !state.polls.is_empty(),
        "NOT_EXERCISED: no real interior PMU poll"
    );
    println!("\nRETAINED_ENDPOINT {start} {endpoint}");
    for (clock, minimum) in state.polls {
        println!("RETAINED_POLL {clock} {minimum}");
    }
}

fn pair(text: &str) -> (u64, u64) {
    let fields: Vec<_> = text.split_whitespace().collect();
    assert_eq!(fields.len(), 2, "malformed numeric control receipt");
    (fields[0].parse().unwrap(), fields[1].parse().unwrap())
}

#[test]
fn seeded_physical_partitions_keep_exact_endpoint_counts() {
    if std::env::var_os(WORKER).is_some() {
        run_worker();
        return;
    }
    let mut partitions = Vec::new();
    for seed in [None, Some("0"), Some("17"), Some("invalid")] {
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args([TEST, "--exact", "--nocapture", "--test-threads=1"])
            .env(WORKER, "1")
            .env_remove(SEED);
        if let Some(seed) = seed {
            command.env(SEED, seed);
        }
        let output = command.output().expect("run isolated seed control");
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        println!("seed={seed:?}\n{stdout}");
        if seed == Some("invalid") {
            assert!(!output.status.success(), "invalid seed was accepted");
            assert!(
                stderr.contains("compute-region-retained-poll-seed-invalid"),
                "{stderr}"
            );
            assert!(
                !stdout.contains("RETAINED_ENDPOINT"),
                "invalid seed ran the measured region"
            );
            continue;
        }
        assert!(output.status.success(), "seed={seed:?}: {stderr}");
        let endpoints: Vec<_> = stdout
            .lines()
            .filter_map(|line| line.strip_prefix("RETAINED_ENDPOINT ").map(pair))
            .collect();
        assert_eq!(endpoints.len(), 1, "missing/duplicate endpoint receipt");
        let (start, endpoint) = endpoints[0];
        assert_eq!(endpoint - start, BRANCHES);
        let polls: Vec<_> = stdout
            .lines()
            .filter_map(|line| line.strip_prefix("RETAINED_POLL ").map(pair))
            .map(|(clock, minimum)| (clock - start, minimum - start))
            .collect();
        assert!(!polls.is_empty(), "NOT_EXERCISED: no real PMU partition");
        if seed.is_none() {
            assert_eq!(
                polls[0].1, REQUESTED,
                "absent knob changed the initial request"
            );
        } else {
            assert!(
                polls[0].1 < REQUESTED,
                "seeded request did not split its physical minimum"
            );
            assert!(
                polls[0].0 < REQUESTED,
                "NOT_EXERCISED: skid hid the interior seeded poll"
            );
        }
        // Programmed minima alone are not evidence of different stopping
        // positions. Keep both fields above, but compare actual counters.
        partitions.push(polls.into_iter().map(|poll| poll.0).collect::<Vec<_>>());
    }
    assert_ne!(
        partitions[0], partitions[1],
        "NOT_EXERCISED: seed zero did not change actual polls"
    );
    assert_ne!(
        partitions[1], partitions[2],
        "NOT_EXERCISED: seeds did not change actual polls"
    );
}
