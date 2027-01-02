/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The lifecycle contract in-guest: which forks, vforks, execs and exits
//! happen without the provider being asked first.
//!
//! The witness here is weaker than KVM's and ptrace's, and nobody should
//! read these rows as equal to theirs. Those backends run an unmodified
//! guest making raw calls. This crate's real-guest lanes can't do that for
//! the layer under test: the preload dispatcher isn't a Reverie Tool going
//! through the provider, and the exec-stop lane compiles its tool into a
//! runtime artifact that test-only observers wouldn't join. So this test
//! dispatches syscall events into a real `ToolHost` in an isolated process,
//! as the neighbouring tests do, and guest-side code writes the witness
//! lines from what dispatch returned. The witness still can't see the
//! records, and the children, wait statuses and errnos are the kernel's,
//! but the guest and the harness share a process in a way they don't
//! elsewhere.
//!
//! Notes live in a file-backed shared mapping with fixed slots, because a
//! fork splits the caller into two processes and a successful exec
//! replaces the image entirely. Writing a note allocates nothing and takes
//! no lock, which also keeps it safe in a forked child whose heap locks may
//! be copies. An exec's effect note goes in before the raw call and comes
//! back out if the call returns, since a successful exec never returns to
//! report itself and a failed one mustn't count as an effect.
//!
//! What the runs show: fork, vfork and exit go
//! straight to the kernel or the ending machinery in every mode, so the
//! provider is never asked about them. Only a watched exec reaches it,
//! because an unwatched one is refused by name first. The watch is armed
//! only in exec-only runs, never in a process that forks, as
//! `HostRuntime::exec_watch_armed` requires. In-guest vfork and exec in a
//! forked child stay named gaps when the in-guest records land.

use std::ffi::CString;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::AtomicI64;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;

#[path = "../../../reverie-test-support/src/lifecycle.rs"]
pub(crate) mod lifecycle;

use lifecycle::*;
use reverie::Subscription;

use super::*;

/// Slots in the shared record. A run makes a handful of notes; overflow
/// panics in the parent rather than dropping evidence.
const SLOTS: usize = 64;
/// Words per slot: sequence, kind and leg, task, other, detail, initial.
const WORDS: usize = 6;
const RECORD_BYTES: usize = 4096;

static BASE: AtomicUsize = AtomicUsize::new(0);

fn header() -> Option<&'static AtomicU64> {
    let base = BASE.load(Ordering::Acquire);
    // SAFETY: a nonzero base is the mapping `map_record` installed for
    // this process, and it outlives every note.
    (base != 0).then(|| unsafe { &*(base as *const AtomicU64) })
}

fn slot(index: usize) -> &'static [AtomicI64; WORDS] {
    let base = BASE.load(Ordering::Acquire);
    // SAFETY: as `header`, with `index` below SLOTS by construction.
    unsafe { &*((base + 8 + index * WORDS * 8) as *const [AtomicI64; WORDS]) }
}

/// Writes one note into a fixed slot and returns its index, or `None` when
/// no run is recording. Nothing here allocates or locks.
fn shared_note(
    kind: Kind,
    leg: Leg,
    task: i32,
    other: i32,
    detail: i64,
    initial: bool,
) -> Option<usize> {
    let header = header()?;
    let seq = header.fetch_add(1, Ordering::SeqCst);
    let index = usize::try_from(seq).ok().filter(|index| *index < SLOTS)?;
    let kind = match kind {
        Kind::Fork => 1,
        Kind::Vfork => 2,
        Kind::Exec => 3,
        Kind::Exit => 4,
    };
    let leg = match leg {
        Leg::Asked => 1,
        Leg::Effect => 2,
        Leg::Closed => 3,
    };
    let words = slot(index);
    words[1].store(kind * 10 + leg, Ordering::SeqCst);
    words[2].store(i64::from(task), Ordering::SeqCst);
    words[3].store(i64::from(other), Ordering::SeqCst);
    words[4].store(detail, Ordering::SeqCst);
    words[5].store(i64::from(initial), Ordering::SeqCst);
    // The sequence lands last, so a reader never sees half a note.
    words[0].store(seq as i64 + 1, Ordering::SeqCst);
    Some(index)
}

/// Notes the provider being asked about a lifecycle call, and for an exec
/// also its tentative effect: a successful exec never returns to report
/// itself, so the effect goes in first and `provider_closed` takes it back
/// out when the call returns. Returns the effect slot to retract.
pub(crate) fn provider_asked(number: i64, task: i32) -> Option<usize> {
    let kind = Kind::try_from(number).ok()?;
    shared_note(kind, Leg::Asked, task, 0, 0, false);
    (kind == Kind::Exec)
        .then(|| shared_note(kind, Leg::Effect, task, 0, 0, false))
        .flatten()
}

/// Notes the provider returning, retracting a tentative exec effect first:
/// an exec that returned didn't replace anything.
pub(crate) fn provider_closed(number: i64, task: i32, detail: i64, effect: Option<usize>) {
    if let Some(index) = effect {
        slot(index)[0].store(0, Ordering::SeqCst);
    }
    if let Ok(kind) = Kind::try_from(number) {
        shared_note(kind, Leg::Closed, task, 0, detail, false);
    }
}

/// Notes an unsubscribed exec about to forward to the kernel, tentatively,
/// as `provider_asked` does for a subscribed one.
pub(crate) fn exec_forwarding(number: i64, task: i32) -> Option<usize> {
    (Kind::try_from(number) == Ok(Kind::Exec))
        .then(|| shared_note(Kind::Exec, Leg::Effect, task, 0, 0, false))
        .flatten()
}

/// Takes back a tentative exec effect whose call returned.
pub(crate) fn exec_returned(effect: Option<usize>) {
    if let Some(index) = effect {
        slot(index)[0].store(0, Ordering::SeqCst);
    }
}

/// Notes a plain fork or vfork reaching the kernel. Only the parent notes
/// it, once, with the child the kernel named; the parent's return is also
/// the only completion report the event gets.
pub(crate) fn effect_fork(number: i64, result: i64) {
    if result > 0
        && let Ok(kind) = Kind::try_from(number)
    {
        let task = raw_pid(libc::SYS_getpid).as_raw();
        shared_note(kind, Leg::Effect, task, result as i32, 0, false);
        shared_note(kind, Leg::Closed, task, result as i32, result, false);
    }
}

/// Notes the exit callbacks running for a death. That's the backend's one
/// completion report for an exit, and the kernel call follows it.
pub(crate) fn effect_exit(task: i32) {
    shared_note(Kind::Exit, Leg::Effect, task, 0, 0, false);
    shared_note(Kind::Exit, Leg::Closed, task, 0, 0, false);
}

/// Maps the record file this run's parent created.
fn map_record(path: &str) {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    // SAFETY: a fixed-size shared mapping of a file the parent sized, kept
    // for the process's life. A fork inherits it, which is the point.
    let base = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            RECORD_BYTES,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            file.as_raw_fd(),
            0,
        )
    };
    assert_ne!(base, libc::MAP_FAILED, "mmap the lifecycle record");
    BASE.store(base as usize, Ordering::Release);
    std::mem::forget(file);
}

/// Reads a finished run's record back from its file.
fn read_record(path: &std::path::Path) -> Vec<Observation> {
    let bytes = std::fs::read(path).unwrap();
    assert_eq!(bytes.len(), RECORD_BYTES);
    let word = |offset: usize| i64::from_ne_bytes(bytes[offset..offset + 8].try_into().unwrap());
    let mut observations = Vec::new();
    for index in 0..SLOTS {
        let at = 8 + index * WORDS * 8;
        let seq = word(at);
        if seq == 0 {
            continue;
        }
        let (kind, leg) = (word(at + 8) / 10, word(at + 8) % 10);
        observations.push(Observation {
            seq: (seq - 1) as u64,
            kind: match kind {
                1 => Kind::Fork,
                2 => Kind::Vfork,
                3 => Kind::Exec,
                _ => Kind::Exit,
            },
            leg: match leg {
                1 => Leg::Asked,
                2 => Leg::Effect,
                _ => Leg::Closed,
            },
            task: word(at + 16) as i32,
            other: word(at + 24) as i32,
            detail: word(at + 32),
            initial: word(at + 40) != 0,
        });
    }
    observations.sort_by_key(|note| note.seq);
    observations
}

fn mode_of(config: u8) -> Mode {
    Mode::ALL[usize::from(config)]
}

struct Remote;
impl Default for Remote {
    fn default() -> Self {
        panic!("test requires a remote global owner")
    }
}
#[reverie::global_tool]
impl GlobalTool for Remote {
    type Config = u8;
    type Request = ();
    type Response = ();
    async fn receive_rpc(&self, _: Pid, _: ()) {
        panic!("test must not construct a local global owner")
    }
}

#[derive(Default)]
struct LifecycleTool;

#[reverie::tool]
impl Tool for LifecycleTool {
    type GlobalState = Remote;
    type ThreadState = ();

    fn subscriptions(config: &u8) -> Subscription {
        match mode_of(*config) {
            Mode::Nothing => Subscription::none(),
            Mode::Inject | Mode::Tail => Subscription::all_syscalls(),
        }
    }

    async fn handle_syscall_event<T: Guest<Self>>(
        &self,
        guest: &mut T,
        syscall: Syscall,
    ) -> Result<i64, Error> {
        match mode_of(*guest.config()) {
            Mode::Inject => Ok(guest.inject(syscall).await?),
            Mode::Nothing | Mode::Tail => guest.tail_inject(syscall).await,
        }
    }
}

/// The services a real backend would give the host, reduced to what these
/// scenarios reach. `watched` is set only for exec-only runs.
struct Runtime {
    watched: bool,
}
impl HostRuntime for Runtime {
    fn fork_child_rebind(&self) {}
    fn emit_stage(&self, _stage: &[u8]) {}
    fn fork_child_reset(&self, _: &SyscallEvent) {}
    fn cpuid_interception_enabled(&self) -> bool {
        false
    }
    fn exit_process_stats(&self, _: Pid) -> io::Result<()> {
        Ok(())
    }
    fn read_clock(&self) -> io::Result<u64> {
        Ok(0)
    }
    fn signal_action_supported(&self, number: i64, args: [u64; 6]) -> bool {
        super::super::signal::signal_action_supported(number, args)
    }
    fn reserved_signal_mask(&self) -> u64 {
        0
    }
    fn exec_watch_armed(&self) -> bool {
        self.watched
    }
}

fn host(mode: Mode, watched: bool) -> (ToolHost<LifecycleTool, Runtime>, UnixStream) {
    let (client, mut peer) = UnixStream::pair().unwrap();
    let config = Mode::ALL.iter().position(|m| *m == mode).unwrap() as u8;
    let config = reverie_rpc_transport::codec::encode(&config).unwrap();
    peer.write_all(&(config.len() as u32).to_be_bytes())
        .unwrap();
    peer.write_all(&config).unwrap();
    let tid = raw_pid(libc::SYS_gettid);
    let client = reverie_rpc_transport::BlockingRpcClient::from_connected_stream(
        super::super::rpc::GuestRpcStream::from(client),
        tid,
    )
    .unwrap();
    let rpc = CoordinatorRpc::from_live_client("unused-lifecycle-test", client, |_, _| {
        panic!("test hooks must not request reconnection")
    })
    .unwrap();
    let pid = raw_pid(libc::SYS_getpid);
    let selected = ToolConfiguration::<LifecycleTool>::select(rpc.shared_config());
    let subscriptions = selected.subscriptions().iter_syscalls().collect();
    let tool = selected.new_process(pid);
    (
        ToolHost::with_configuration(tool, rpc, pid, selected, subscriptions, Runtime { watched }),
        peer,
    )
}

fn event(number: i64, args: [u64; 6]) -> SyscallEvent {
    SyscallEvent {
        number,
        args,
        instruction_pointer: 0,
        result: -1,
        context: 0,
        stack_pointer: None,
        dispatch: SyscallDispatch::InstalledHook,
        guest_pkru: None,
        unsupported_refusal: None,
    }
}

/// One witness line, by raw write so a forked child doesn't touch std's
/// locks. The shape matches the shared guest's exactly.
fn witness(name: &str, result: i64, status: i64) {
    let line = format!(
        "W {name} pid={} result={result} status={status}\n",
        raw_pid(libc::SYS_getpid).as_raw()
    );
    // SAFETY: a live buffer and the inherited stdout.
    unsafe { libc::write(1, line.as_ptr().cast(), line.len()) };
}

fn die(code: i64) -> ! {
    // The scenario runs on a test thread, so a plain exit would end that
    // thread and leave the harness waiting forever. The shared guest is
    // single-threaded and can use exit; this process can't.
    // SAFETY: the raw exit this scenario ends with.
    unsafe { raw_syscall6(libc::SYS_exit_group, [code as u64, 0, 0, 0, 0, 0]) };
    unreachable!()
}

fn dispatch(host: &ToolHost<LifecycleTool, Runtime>, number: i64, args: [u64; 6]) -> i64 {
    let mut call = event(number, args);
    // SAFETY: these are this thread's live syscall operands, as the
    // neighbouring dispatch tests arrange, and the tool only injects or
    // tail-injects the call it's given.
    unsafe { host.dispatch(&mut call) };
    call.result
}

fn exec_args(
    path: &CString,
    token: Option<&CString>,
) -> (
    [u64; 6],
    Box<[*const libc::c_char; 4]>,
    Box<[*const libc::c_char; 1]>,
) {
    // Boxed, because the args hold pointers to these arrays and a move
    // would leave those pointers naming the old copy.
    let argv = Box::new([
        path.as_ptr(),
        path.as_ptr(),
        token.map_or(std::ptr::null(), |token| token.as_ptr()),
        std::ptr::null(),
    ]);
    let envp = Box::new([std::ptr::null()]);
    (
        [
            path.as_ptr() as u64,
            argv.as_ptr() as u64,
            envp.as_ptr() as u64,
            0,
            0,
            0,
        ],
        argv,
        envp,
    )
}

/// Runs one scenario in this process and ends it with the shared guest's
/// exit code. The parent reads the record and the witness back.
fn run_scenario(mode: Mode, scenario: Scenario, watched: bool, guest: &str) -> ! {
    let (host, _peer) = host(mode, watched);
    witness("root", 0, 0);
    match scenario {
        Scenario::Fork | Scenario::Vfork | Scenario::ForkExec => {
            let (number, child_code) = match scenario {
                Scenario::Vfork => (libc::SYS_vfork, 12),
                _ => (libc::SYS_fork, 11),
            };
            let child = dispatch(&host, number, [0; 6]);
            if child == 0 {
                if scenario == Scenario::ForkExec {
                    let path = CString::new(guest).unwrap();
                    let token = CString::new("execed-child").unwrap();
                    let (args, _argv, _envp) = exec_args(&path, Some(&token));
                    let result = dispatch(&host, libc::SYS_execve, args);
                    witness("exec-child-refused", result, 0);
                    die(23);
                }
                witness(
                    if scenario == Scenario::Vfork {
                        "vfork-child"
                    } else {
                        "fork-child"
                    },
                    0,
                    0,
                );
                die(child_code);
            }
            if child < 0 {
                witness(scenario.name(), child, 0);
                die(10);
            }
            let mut status = 0;
            // SAFETY: waiting for the child the kernel just named.
            let waited = unsafe {
                raw_syscall6(
                    libc::SYS_wait4,
                    [child as u64, (&raw mut status) as u64, 0, 0, 0, 0],
                )
            };
            witness(
                scenario.name(),
                if waited < 0 { waited } else { child },
                i64::from(status),
            );
            die(10);
        }
        Scenario::ExecFailed => {
            let path = CString::new("/nonexistent/reverie-lifecycle-guest").unwrap();
            let (args, _argv, _envp) = exec_args(&path, None);
            let result = dispatch(&host, libc::SYS_execve, args);
            witness("exec-failed", result, 0);
            die(10);
        }
        Scenario::ExecRoot => {
            let path = CString::new(guest).unwrap();
            let token = CString::new("execed-root").unwrap();
            let (args, _argv, _envp) = exec_args(&path, Some(&token));
            let result = dispatch(&host, libc::SYS_execve, args);
            witness("exec-root-refused", result, 0);
            die(24);
        }
        Scenario::Exit => {
            // exit_group, for the reason `die` gives: the dispatch and its
            // ending machinery are the same, and a plain exit would end
            // only the test thread.
            dispatch(&host, libc::SYS_exit_group, [14, 0, 0, 0, 0, 0]);
            // Dispatch ends the process for an exit; reaching here is
            // itself the result, and the parent sees a wrong code.
            die(25);
        }
    }
}

/// Five gaps stay named: vfork, exec in a forked child, unwatched
/// exec, built-in tools without a runtime, and images after a native
/// exec. The launcher test reads the table for the routes that work.
///
/// Today's in-guest table. Fork, vfork and exit never reach the provider
/// in any mode; an exec reaches it only when a watch is armed and the tool
/// subscribed, because the refusal comes first otherwise.
fn expected(mode: Mode, scenario: Scenario, watched: bool) -> Expected {
    let direct = (
        "forks go straight to the kernel from dispatch, inject and tail alike",
        "L5 provider crossing; table records landed",
    );
    match scenario {
        Scenario::Fork => Expected {
            gap: Some(direct),
            row: row(
                0,
                1,
                1,
                true,
                &["root", "fork-child", "fork"],
                &[(0, 0), (0, 0), (1, exited(11))],
                10,
            ),
        },
        Scenario::Vfork => Expected {
            gap: Some((
                "vfork is really a fork whose parent waits for exit; a named gap that stays when the in-guest records land",
                "LiteInst exec",
            )),
            row: row(
                0,
                1,
                1,
                true,
                &["root", "vfork-child", "vfork"],
                &[(0, 0), (0, 0), (1, exited(12))],
                10,
            ),
        },
        Scenario::ForkExec => Expected {
            gap: Some((
                "exec in a forked child is refused by name; a named gap that stays when the in-guest records land",
                "LiteInst exec",
            )),
            row: row(
                0,
                0,
                0,
                true,
                &["root", "exec-child-refused", "fork-exec"],
                &[(0, 0), (-95, 0), (1, exited(23))],
                10,
            ),
        },
        Scenario::ExecFailed if !watched => Expected {
            gap: Some((
                "an unwatched exec is refused before the provider, so a missing path reads EOPNOTSUPP, not ENOENT",
                "L5 provider crossing; table records landed",
            )),
            row: row(
                0,
                0,
                0,
                true,
                &["root", "exec-failed"],
                &[(0, 0), (-95, 0)],
                10,
            ),
        },
        Scenario::ExecFailed => {
            let asked = usize::from(mode != Mode::Nothing);
            Expected {
                gap: (mode == Mode::Nothing).then_some((
                    "an unsubscribed watched exec forwards unasked",
                    "L5 provider crossing; table records landed",
                )),
                row: row(
                    asked,
                    0,
                    asked,
                    true,
                    &["root", "exec-failed"],
                    &[(0, 0), (-2, 0)],
                    10,
                ),
            }
        }
        Scenario::ExecRoot if !watched => Expected {
            gap: Some((
                "an unwatched exec is refused by name before the provider",
                "L5 provider crossing; table records landed",
            )),
            row: row(
                0,
                0,
                0,
                true,
                &["root", "exec-root-refused"],
                &[(0, 0), (-95, 0)],
                24,
            ),
        },
        Scenario::ExecRoot => {
            let asked = usize::from(mode != Mode::Nothing);
            Expected {
                gap: Some(if mode == Mode::Nothing {
                    (
                        "an unsubscribed watched exec forwards unasked",
                        "L5 provider crossing; table records landed",
                    )
                } else {
                    (
                        "a successful exec never closes: the image that would report it is gone",
                        "L5 provider crossing; table records landed",
                    )
                }),
                row: row(
                    asked,
                    1,
                    0,
                    true,
                    &["root", "exec-root"],
                    &[(0, 0), (0, 0)],
                    14,
                ),
            }
        }
        Scenario::Exit => Expected {
            gap: Some((
                "exit ends the process through the host, unasked",
                "L5 provider crossing; table records landed",
            )),
            row: row(0, 1, 1, true, &["root"], &[(0, 0)], 14),
        },
    }
}

const CHILD_ENV: &str = "REVERIE_INGUEST_LIFECYCLE_CONTRACT";

#[test]
fn lifecycle_contract_inguest() {
    // One subprocess per run: a scenario forks, execs or exits this
    // process, so none of them can share one. The child names its run in
    // the environment as mode:scenario:watched:record:guest.
    if let Ok(spec) = std::env::var(CHILD_ENV) {
        let mut parts = spec.split(':');
        let mode = mode_from_name(parts.next().unwrap()).unwrap();
        let scenario_name = parts.next().unwrap();
        let scenario = Scenario::ALL
            .into_iter()
            .find(|s| s.name() == scenario_name)
            .unwrap();
        let watched = parts.next().unwrap() == "watched";
        map_record(parts.next().unwrap());
        run_scenario(mode, scenario, watched, parts.next().unwrap());
    }

    let scratch = Scratch::new("inguest");
    let guest = compile_guest(&scratch.0);
    let guest = guest.to_str().unwrap().to_owned();
    let runs: Vec<(Mode, Scenario, bool)> = Mode::ALL
        .into_iter()
        .flat_map(|mode| {
            Scenario::ALL
                .into_iter()
                .map(move |scenario| (mode, scenario, false))
                .chain(
                    [Scenario::ExecFailed, Scenario::ExecRoot]
                        .into_iter()
                        .map(move |scenario| (mode, scenario, true)),
                )
        })
        .collect();
    let mut failures = Vec::new();
    for (mode, scenario, watched) in runs {
        let label = format!(
            "{}-{}-{}",
            mode.name(),
            scenario.name(),
            if watched { "watched" } else { "unwatched" }
        );
        let record = scratch.0.join(format!("{label}.record"));
        std::fs::write(&record, vec![0; RECORD_BYTES]).unwrap();
        let stdout_path = scratch.0.join(format!("{label}.stdout"));
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("guest::host::lifecycle_contract_tests::lifecycle_contract_inguest")
            .arg("--exact")
            .arg("--nocapture")
            .env(
                CHILD_ENV,
                format!(
                    "{}:{}:{}:{}:{}",
                    mode.name(),
                    scenario.name(),
                    if watched { "watched" } else { "unwatched" },
                    record.display(),
                    guest,
                ),
            )
            .stdout(std::fs::File::create(&stdout_path).unwrap())
            .stderr(std::fs::File::create(scratch.0.join(format!("{label}.stderr"))).unwrap())
            .spawn()
            .expect("run one in-guest lifecycle scenario");
        // A dispatch that parks on something nobody answers must fail by
        // name in seconds, not eat the whole suite budget.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!(
                    "in-guest {label}: scenario did not finish in 20s; record={:?} stdout={}",
                    read_record(&record),
                    std::fs::read_to_string(&stdout_path).unwrap_or_default(),
                );
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        let output_stdout = std::fs::read(&stdout_path).unwrap();
        let observations = read_record(&record);
        let witness = parse_witness(&output_stdout);
        let code = status.code().unwrap_or_else(|| {
            panic!("in-guest {label}: ended as {status:?}, witness={witness:?}")
        });
        let stderr =
            std::fs::read_to_string(scratch.0.join(format!("{label}.stderr"))).unwrap_or_default();
        if !stderr.is_empty() {
            eprintln!("in-guest {label} subprocess stderr:\n{stderr}");
        }
        let expected = expected(mode, scenario, watched);
        let actual = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            check(
                &format!("in-guest{}", if watched { " watched" } else { "" }),
                mode,
                scenario,
                &observations,
                &witness,
                code,
                &expected,
            )
        })) {
            Ok(actual) => actual,
            Err(_) => {
                failures.push(label.clone());
                continue;
            }
        };
        println!(
            "in-guest {label:32} asked={} effect={} closed={} ordered={} witness={} exit={}",
            actual.asked,
            actual.effect,
            actual.closed,
            actual.ordered,
            actual.witness.len(),
            actual.exit_code,
        );
    }
    assert!(failures.is_empty(), "in-guest rows failed: {failures:?}");
}

/// The mode a name came from. Only this test passes a mode through the
/// environment, so the shared comparator doesn't carry it.
fn mode_from_name(name: &str) -> Option<Mode> {
    Mode::ALL.into_iter().find(|mode| mode.name() == name)
}

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    r#"
.text
.p2align 4
.global lifecycle_thread_stub
.hidden lifecycle_thread_stub
.type lifecycle_thread_stub,@function
lifecycle_thread_stub:
 endbr64
 mov rax, 186
 syscall
 mov [rdi], rax
1: mov rax, 34
 syscall
 jmp 1b
.size lifecycle_thread_stub, .-lifecycle_thread_stub
"#
);
#[cfg(target_arch = "x86_64")]
#[used]
#[unsafe(link_section = ".init_array")]
static FULL_GUEST: extern "C" fn() = {
    extern "C" fn run() {
        if std::env::var("REVERIE_INGUEST_LIFECYCLE_FULL").is_ok() {
            the_table_records_a_fork();
        }
    }
    run
};

/// What the table shows for a fork driven through the real dispatch, in a
/// subprocess because the scenario ends it with a raw exit that never
/// enters dispatch, so this proves no exits. The table lives in shared
/// memory, so the child claims its own slot.
#[test]
fn the_table_records_a_fork() {
    use crate::fork::lifecycle_table::*;
    const ENV: &str = "REVERIE_INGUEST_LIFECYCLE_TABLE";
    if let Ok(path) = std::env::var(ENV) {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        // SAFETY: the parent sized this file for one table.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                std::mem::size_of::<LifecycleTable>(),
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        assert_ne!(base, libc::MAP_FAILED);
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let full = std::env::var("REVERIE_INGUEST_LIFECYCLE_FULL").is_ok();
        install(
            unsafe {
                if full {
                    crate::r#unsafe::live_lifecycle_table_at(base.cast())
                } else {
                    crate::r#unsafe::lifecycle_table_at(base.cast())
                }
            },
            fds[1],
        )
        .unwrap();
        let table = table().unwrap();
        if full {
            adopt_root();
            let (mut host0, _peer) = host(Mode::Nothing, true);
            host0.set_thread_admission(true);
            let host: &'static ToolHost<LifecycleTool, Runtime> = Box::leak(Box::new(host0));
            let mut exec = [0; 2];
            assert_eq!(
                unsafe { libc::pipe2(exec.as_mut_ptr(), libc::O_CLOEXEC) },
                0
            );
            let child = dispatch(host, libc::SYS_fork, [0; 6]);
            if child == 0 {
                let mut byte = 0_u8;
                unsafe { libc::close(exec[1]) };
                assert_eq!(unsafe { libc::read(exec[0], (&raw mut byte).cast(), 1) }, 0);
                dispatch(host, libc::SYS_exit_group, [42, 0, 0, 0, 0, 0]);
                die(42);
            }
            assert!(child > 0);
            // Real thread birth through ToolHost dispatch.
            static SEEN: AtomicI64 = AtomicI64::new(0);
            let stack = unsafe {
                libc::mmap(
                    core::ptr::null_mut(),
                    65536,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            unsafe extern "C" {
                fn lifecycle_thread_stub();
            }
            let mut saved = RegisterContext::default();
            saved.rdi = core::ptr::addr_of!(SEEN) as u64;
            let tls = super::process_owner_tests::synthetic_child_tls();
            let flags = (libc::CLONE_VM
                | libc::CLONE_FS
                | libc::CLONE_FILES
                | libc::CLONE_SIGHAND
                | libc::CLONE_THREAD
                | libc::CLONE_SYSVSEM
                | libc::CLONE_SETTLS) as u64;
            let mut call = event(
                libc::SYS_clone,
                [flags, stack as u64 + 65536, 0, 0, tls.tp as u64, 0],
            );
            call.instruction_pointer = lifecycle_thread_stub as *const () as usize as u64;
            call.context = &raw const saved as usize;
            call.dispatch = SyscallDispatch::Trap;
            unsafe { host.dispatch(&mut call) };
            assert!(call.result > 0, "thread {}", call.result);
            for _ in 0..500 {
                if SEEN.load(Ordering::Acquire) != 0 {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            assert_eq!(SEEN.load(Ordering::Acquire), call.result);
            let path = CString::new("/bin/true").unwrap();
            let (args, _argv, _envp) = exec_args(&path, None);
            let result = dispatch(host, libc::SYS_execve, args);
            witness("full-exec-refused", result, 0);
            die(24);
        }
        let root = table.reserve_task(None).unwrap();
        claimed(root, std::process::id() as i32);
        if std::env::var("REVERIE_INGUEST_LIFECYCLE_THREAD").is_ok() {
            // A live thread claims its own slot; its process's first
            // task doesn't move.
            let (slot, child, _) =
                begin(reverie::provider::lifecycle::CallKind::Thread, true).unwrap();
            table.issue_call(slot);
            let child = child.unwrap();
            let thread = std::thread::spawn(move || {
                claimed_thread(child, std::process::id() as i32);
                exiting(false, 5);
            });
            thread.join().unwrap();
            table.close_call(
                slot,
                reverie::provider::lifecycle::CallClose::TookEffect(
                    reverie::provider::lifecycle::ChildIdentity::Known(
                        reverie::provider::lifecycle::TaskKey::Slot(
                            reverie::provider::lifecycle::TableSlot::new(child),
                        ),
                    ),
                ),
            );
            std::process::exit(10);
        }
        if std::env::var("REVERIE_INGUEST_LIFECYCLE_EXEC_FAILED").is_ok() {
            // Watched, or the guard refuses the exec before forwarding
            // it. On this thread, which has already claimed the root's
            // slot. Inject covers host_linux.rs, where a Tool makes
            // the call; Nothing covers host.rs.
            let mode = if std::env::var("REVERIE_INGUEST_LIFECYCLE_INJECT").is_ok() {
                Mode::Inject
            } else {
                Mode::Nothing
            };
            run_scenario(mode, Scenario::ExecFailed, true, "/bin/true");
        }
        run_scenario(Mode::Nothing, Scenario::Fork, false, "/bin/true");
    }
    let scratch = Scratch::new("inguest-table");
    let path = scratch.0.join("table");
    std::fs::write(&path, vec![0; std::mem::size_of::<LifecycleTable>()]).unwrap();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("guest::host::lifecycle_contract_tests::the_table_records_a_fork")
        .arg("--exact")
        .arg("--nocapture")
        .env(ENV, &path)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(10), "the guest's own exit code");
    let file = std::fs::File::open(&path).unwrap();
    let base = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            std::mem::size_of::<LifecycleTable>(),
            libc::PROT_READ,
            libc::MAP_SHARED,
            file.as_raw_fd(),
            0,
        )
    };
    assert_ne!(base, libc::MAP_FAILED);
    let table = unsafe { &*(base as *const LifecycleTable) };
    println!(
        "table used={:?} tasks={:?} {:?} calls={:?} {:?} {:?}",
        table.used(),
        table.task(0),
        table.task(1),
        table.call(0),
        table.call(1),
        table.call(2)
    );
    assert_eq!(table.used().0, 2, "root and child");
    let (child, root) = (table.task(1).unwrap().1, table.task(0).unwrap().1);
    assert!(child > 0 && child != root, "the child claimed its own slot");
    assert_eq!(
        table.call_close(0),
        Some(reverie::provider::lifecycle::CallClose::TookEffect(
            reverie::provider::lifecycle::ChildIdentity::Known(
                reverie::provider::lifecycle::TaskKey::Slot(
                    reverie::provider::lifecycle::TableSlot::new(1)
                )
            )
        ))
    );
}

/// A thread claims its own slot and exits with its own status.
#[test]
fn the_table_records_a_thread() {
    use crate::fork::lifecycle_table::*;
    let scratch = Scratch::new("inguest-thread");
    let path = scratch.0.join("table");
    std::fs::write(&path, vec![0; std::mem::size_of::<LifecycleTable>()]).unwrap();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("guest::host::lifecycle_contract_tests::the_table_records_a_fork")
        .arg("--exact")
        .arg("--nocapture")
        .env("REVERIE_INGUEST_LIFECYCLE_TABLE", &path)
        .env("REVERIE_INGUEST_LIFECYCLE_THREAD", "1")
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(10));
    let file = std::fs::File::open(&path).unwrap();
    let base = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            std::mem::size_of::<LifecycleTable>(),
            libc::PROT_READ,
            libc::MAP_SHARED,
            file.as_raw_fd(),
            0,
        )
    };
    assert_ne!(base, libc::MAP_FAILED);
    let table = unsafe { &*(base as *const LifecycleTable) };
    assert_eq!(
        table.used().0,
        2,
        "root and thread: {:?} {:?}",
        table.task(0),
        table.task(1)
    );
    assert_eq!(
        table.task_full(1).unwrap().4,
        Some(reverie::provider::lifecycle::TaskClose::OwnExit(
            reverie::ExitStatus::Exited(5)
        )),
        "{:?}",
        table.task_full(1)
    );
    assert_eq!(
        table.task_full(1).unwrap().3,
        0,
        "its first task didn't move"
    );
    assert!(
        matches!(
            table.call_close(0),
            Some(reverie::provider::lifecycle::CallClose::TookEffect(_))
        ),
        "{:?}",
        table.call(0)
    );
}

/// A failed exec through dispatch, forwarded and Tool-made.
#[test]
fn the_table_records_a_failed_exec() {
    for inject in [false, true] {
        failed_exec_case(inject);
    }
}
fn failed_exec_case(inject: bool) {
    use crate::fork::lifecycle_table::*;
    let scratch = Scratch::new("inguest-exec-failed");
    let path = scratch.0.join("table");
    std::fs::write(&path, vec![0; std::mem::size_of::<LifecycleTable>()]).unwrap();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("guest::host::lifecycle_contract_tests::the_table_records_a_fork")
        .arg("--exact")
        .arg("--nocapture")
        .env("REVERIE_INGUEST_LIFECYCLE_TABLE", &path)
        .env("REVERIE_INGUEST_LIFECYCLE_EXEC_FAILED", "1")
        .envs(inject.then_some(("REVERIE_INGUEST_LIFECYCLE_INJECT", "1")))
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(10));
    let file = std::fs::File::open(&path).unwrap();
    let base = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            std::mem::size_of::<LifecycleTable>(),
            libc::PROT_READ,
            libc::MAP_SHARED,
            file.as_raw_fd(),
            0,
        )
    };
    assert_ne!(base, libc::MAP_FAILED);
    let table = unsafe { &*(base as *const LifecycleTable) };
    assert!(
        (0..table.used().1).any(|slot| {
            table
                .call(slot)
                .is_some_and(|call| call.1 == reverie::provider::lifecycle::CallKind::Exec)
                && table.call_close(slot)
                    == Some(reverie::provider::lifecycle::CallClose::Failed(-2))
        }),
        "the failed exec: {:?}",
        (0..table.used().1)
            .map(|slot| table.call(slot))
            .collect::<Vec<_>>()
    );
}
