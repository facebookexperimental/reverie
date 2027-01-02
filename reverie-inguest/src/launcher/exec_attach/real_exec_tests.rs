/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The service's own loop, serving real processes that execute real images.
//!
//! Every process is this test binary, run again as
//! [`a_process_of_these_tests`] with its role in the environment. A caller does
//! what an executing runtime does on the exec socket and nothing more: no
//! runtime is installed in it, and a seccomp filter is in force only in the
//! case "filtered". The image it executes sends the notices a runtime would.
//! The library the launcher takes for the runtime is libc, which each image
//! loads anyway.
//!
//! A caller's exit code, where its exec did not happen: 20 and the service's
//! reply, 30 for ENOENT, 31 for another errno. An image's: 7 when it found
//! itself prepared, 40 and up for what it found wrong. A caller's parent exits
//! with the caller's own code, or 100 and the signal that ended it.

use std::ffi::CString;
use std::os::fd::IntoRawFd as _;
use std::os::unix::ffi::OsStringExt as _;
use std::process::Command;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::Mutex;

use reverie::provider::lifecycle::CallClose;
use reverie::provider::lifecycle::CallKey;
use reverie::provider::lifecycle::CallKind;
use reverie::provider::lifecycle::CallNumber;
use reverie::provider::lifecycle::ChildIdentity;
use reverie::provider::lifecycle::TableSlot;
use reverie::provider::lifecycle::TaskClose;
use reverie::provider::lifecycle::TaskKey;

use super::*;
use crate::fork::lifecycle_table;
use crate::fork::lifecycle_table::PendingCall;

const ROLE: &str = "REVERIE_EXEC_SERVICE_ROLE";
const SOCKET: &str = "REVERIE_EXEC_SERVICE_SOCKET";
const RUNTIME: &str = "REVERIE_EXEC_SERVICE_RUNTIME";
/// The lifecycle table a caller records its exec in, where a test made one.
const TABLE: &str = "REVERIE_EXEC_SERVICE_TABLE";
/// The bound on each wait.
const BOUND: Duration = Duration::from_secs(60);
/// The mask the new image starts with: SIGUSR2 blocked.
const GUEST_MASK: u64 = 1 << (libc::SIGUSR2 - 1);
/// A prepared image that found itself as it should be.
const PREPARED: i32 = 7;

/// The one entry of every process these tests start; without a role it is a
/// test that does nothing.
#[test]
fn a_process_of_these_tests() {
    let Ok(role) = std::env::var(ROLE) else {
        return;
    };
    crate::r#unsafe::start_test_process();
    let words: Vec<&str> = role.split(' ').collect();
    let status = match words[..] {
        ["image", image] => start_as(image),
        // The caller is a process's only thread.
        ["leader", case, image] => {
            // SAFETY: the child runs only the branch below.
            let child = unsafe { libc::fork() };
            if child == 0 {
                exit(execute(case, image));
            }
            let mut status = 0;
            // SAFETY: waits for this process's own child; writes one int.
            assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
            let status = ExitStatus::from_raw(status);
            status
                .code()
                .unwrap_or_else(|| 100 + status.signal().unwrap())
        }
        // The caller is another thread than its process's leader: libtest runs
        // a test on a thread of its own.
        ["thread", case, image] => {
            let (process, thread) = (std::process::id(), crate::r#unsafe::current_tid());
            assert_ne!(process as i32, thread);
            execute(case, image)
        }
        // The same, where the leader has a slot of its own in the table, which
        // is still open at the exec or has closed.
        ["sibling", leader, image] => {
            record_in(&std::env::var(TABLE).unwrap());
            let table = lifecycle_table::table().unwrap();
            let creation = CallKey {
                task: TaskKey::Slot(TableSlot::new(0)),
                call: CallNumber::new(0),
            };
            let slot = table.reserve_thread(creation, 0).unwrap();
            let thread = ChildIdentity::Known(TaskKey::Slot(TableSlot::new(slot)));
            let call = table.open_call(creation, CallKind::Thread, Some(slot));
            assert!(table.issue_call(call.unwrap()));
            assert!(table.close_call(call.unwrap(), CallClose::TookEffect(thread)));
            lifecycle_table::claimed_thread(slot, crate::r#unsafe::current_tid());
            if leader == "ended" {
                let status = reverie::ExitStatus::Exited(0);
                table.close_task(0, TaskClose::OwnExit(status));
            }
            execute("recorded", image)
        }
        _ => panic!("no such role: {role}"),
    };
    exit(status)
}

fn exit(status: i32) -> ! {
    // SAFETY: ends this process at once, its other threads with it.
    unsafe { libc::_exit(status) }
}

/// The caller: asks the service to hold it and executes `image`, as `case`
/// says. Returns only if the exec did not happen.
fn execute(case: &str, image: &str) -> i32 {
    // What the injected calls need of a gate page: a `syscall` at its place.
    let mut gate_page = [0xcc_u8; FIXED_GATE_BYTES as usize];
    gate_page[0x80..0x82].copy_from_slice(&[0x0f, 0x05]);
    map_gate_page(&gate_page);
    let mut answer_page = [0_u8; SUCCESSOR_ANSWER_PAGE_BYTES];
    crate::bootstrap::stamp_answer_pass_action(&mut answer_page);
    let file = |gate: &[u8], answers: &[u8]| {
        crate::r#unsafe::sealed_memfd(&[(0, gate), (FIXED_GATE_BYTES as usize, answers)])
            .unwrap()
            .into_raw_fd()
    };
    let bootstrap = file(&gate_page, &answer_page);
    // SAFETY: descriptors of this process, which nothing else uses.
    let replace = |with: i32| assert_eq!(unsafe { libc::dup2(with, bootstrap) }, bootstrap);
    match case {
        "other-gate" => replace(file(&[0xcc; FIXED_GATE_BYTES as usize], &answer_page)),
        "other-action" => replace(file(&gate_page, &[0; SUCCESSOR_ANSWER_PAGE_BYTES])),
        "unsealed" => {
            let memory = std::env::temp_dir().join(format!("unsealed{}", std::process::id()));
            std::fs::write(&memory, [gate_page, answer_page].concat()).unwrap();
            replace(File::open(&memory).unwrap().into_raw_fd());
            std::fs::remove_file(&memory).unwrap();
        }
        _ => {}
    }
    let missing = case == "missing";
    let program = if missing {
        c"/nonexistent/image".to_owned()
    } else {
        text(std::env::current_exe().unwrap().into_os_string())
    };
    let arguments: Vec<CString> = std::iter::once(program.clone())
        .chain(test_arguments().map(|argument| text(argument.into())))
        .collect();
    let mut environment: Vec<CString> = std::env::vars_os()
        .filter(|(name, _)| name != ROLE && name != "LD_PRELOAD")
        .map(|(name, value)| text([name, value].join("=".as_ref())))
        .collect();
    environment.push(text(format!("{ROLE}=image {image}").into()));
    let runtime = std::env::var(RUNTIME).unwrap();
    environment.push(text(format!("LD_PRELOAD={runtime}").into()));
    if case == "audit" {
        environment.push(c"LD_AUDIT=/nonexistent/audit.so".to_owned());
    }
    if case != "recorded"
        && let Ok(path) = std::env::var(TABLE)
    {
        record_in(&path);
    }
    let pointers = |texts: &[CString]| -> Vec<*const libc::c_char> {
        texts
            .iter()
            .map(|text| text.as_ptr())
            .chain([core::ptr::null()])
            .collect()
    };
    let (arguments, environment) = (pointers(&arguments), pointers(&environment));

    let all = u64::MAX;
    // SAFETY: one live 8-byte mask, which the kernel copies.
    unsafe {
        libc::syscall(
            libc::SYS_rt_sigprocmask,
            libc::SIG_SETMASK,
            &raw const all,
            0,
            8,
        );
    }
    if case == "filtered" {
        admit_the_window_only_at_the_gate();
    }
    let mut stream = UnixStream::connect(std::env::var_os(SOCKET).unwrap()).unwrap();
    let flags = if case == "tsc" {
        // SAFETY: from here to the exec this thread reads no clock.
        let set = unsafe { libc::prctl(libc::PR_SET_TSC, libc::PR_TSC_SIGSEGV) };
        assert_eq!(set, 0);
        FLAG_TSC_FAULTING
    } else {
        0
    };
    let request = ExecAttachRequest {
        flags,
        mask: GUEST_MASK,
        bootstrap_fd: bootstrap,
        tid: crate::r#unsafe::current_tid(),
    }
    .encode();
    let (first, rest) = request.split_at(16);
    stream.write_all(first).unwrap();
    if case == "stops-asking" {
        // SAFETY: stops this process until SIGCONT.
        unsafe { libc::kill(libc::getpid(), libc::SIGSTOP) };
    }
    stream.write_all(rest).unwrap();
    let mut reply = [0xff_u8];
    stream.read_exact(&mut reply).unwrap();
    if reply != [REPLY_ATTACHED] {
        return 20 + i32::from(reply[0]);
    }
    // What a sibling thread could do to the descriptor from here on.
    match case {
        "replaced" => replace(file(&gate_page, &answer_page)),
        // SAFETY: this process's own descriptor.
        "closed" => assert_eq!(unsafe { libc::close(bootstrap) }, 0),
        // One call more than a runtime may make before its exec.
        "strays" => (0..=MAX_WINDOW_SYSCALLS).for_each(|_| {
            // SAFETY: getppid reads and writes no memory.
            unsafe { libc::syscall(libc::SYS_getppid) };
        }),
        _ => {}
    }
    // As the guest's route records it (`exec_route`).
    let recorded = PendingCall::issued(CallKind::Exec, false);
    // SAFETY: a path and two null-terminated arrays, all live.
    unsafe { libc::execve(program.as_ptr(), arguments.as_ptr(), environment.as_ptr()) };
    let failed = io::Error::last_os_error().raw_os_error();
    recorded.failed(-i64::from(failed.unwrap()));
    if failed == Some(libc::ENOENT) { 30 } else { 31 }
}

/// Records this process as the run's first task in the table at `path`.
fn record_in(path: &str) {
    let file = File::options().read(true).write(true).open(path).unwrap();
    let table = crate::r#unsafe::map_lifecycle_table(file.into_raw_fd()).unwrap();
    let (_ended, writing) = std::io::pipe().unwrap();
    lifecycle_table::install(table, OwnedFd::from(writing).into_raw_fd()).unwrap();
    let root = table.reserve_task(None).unwrap();
    lifecycle_table::claimed(root, std::process::id() as i32);
}

/// Puts a filter on this process and what it executes: the mapping of the gate
/// page and the install of the window's action get EPERM unless they show the
/// native gate's return address, as the production filter would trap them.
/// Every other call is allowed.
fn admit_the_window_only_at_the_gate() {
    // Offsets in struct seccomp_data, and results (linux/seccomp.h).
    const NUMBER: u32 = 0;
    const IP: u32 = 8;
    const FIRST_ARGUMENT: u32 = 16;
    const SECOND_ARGUMENT: u32 = 24;
    const RET_ERRNO: u32 = 0x0005_0000;
    const RET_ALLOW: u32 = 0x7fff_0000;
    let load = |k| libc::sock_filter {
        code: (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
        jt: 0,
        jf: 0,
        k,
    };
    // Jumps over `jt` steps where the loaded word is `k`, else over `jf`.
    let equal = |k, jt, jf| libc::sock_filter {
        code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
        jt,
        jf,
        k,
    };
    let answer = |k| libc::sock_filter {
        code: (libc::BPF_RET | libc::BPF_K) as u16,
        jt: 0,
        jf: 0,
        k,
    };
    let (high, low) = (|word: u64| (word >> 32) as u32, |word: u64| word as u32);
    let mut program = [
        load(NUMBER),
        equal(libc::SYS_mmap as u32, 0, 4),
        load(FIRST_ARGUMENT + 4),
        equal(high(FIXED_GATE_BASE), 0, 12),
        load(FIRST_ARGUMENT),
        equal(low(FIXED_GATE_BASE), 5, 10),
        equal(libc::SYS_rt_sigaction as u32, 0, 9),
        load(SECOND_ARGUMENT + 4),
        equal(high(FIXED_WINDOW_PASS_ACTION), 0, 7),
        load(SECOND_ARGUMENT),
        equal(low(FIXED_WINDOW_PASS_ACTION), 0, 5),
        // One of the two calls: where does it come from?
        load(IP + 4),
        equal(high(NATIVE_GATE_RETURN), 0, 2),
        load(IP),
        equal(low(NATIVE_GATE_RETURN), 1, 0),
        answer(RET_ERRNO | libc::EPERM as u32),
        answer(RET_ALLOW),
    ];
    let filter = libc::sock_fprog {
        len: program.len() as u16,
        filter: program.as_mut_ptr(),
    };
    let mode = libc::SECCOMP_SET_MODE_FILTER;
    // SAFETY: a live program, which the kernel copies, for this thread only.
    let installed = unsafe {
        assert_eq!(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
        libc::syscall(libc::SYS_seccomp, mode, 0, &raw const filter)
    };
    assert_eq!(installed, 0, "{}", io::Error::last_os_error());
    // The filter bites: this call comes from libc.
    // SAFETY: maps nothing, since the filter refuses it.
    let mapped = unsafe {
        let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE;
        let address = FIXED_GATE_BASE as *mut libc::c_void;
        libc::mmap(address, 4096, libc::PROT_READ, flags, -1, 0)
    };
    let refused = io::Error::last_os_error().raw_os_error();
    assert_eq!((mapped, refused), (libc::MAP_FAILED, Some(libc::EPERM)));
}

fn text(text: std::ffi::OsString) -> CString {
    CString::new(text.into_vec()).unwrap()
}

fn map_gate_page(bytes: &[u8]) {
    let address = FIXED_GATE_BASE as *mut libc::c_void;
    let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE;
    let written = libc::PROT_READ | libc::PROT_WRITE;
    // SAFETY: a new mapping at an address nothing else uses, written while it
    // is writable and then protected.
    unsafe {
        let mapped = libc::mmap(address, bytes.len(), written, flags, -1, 0);
        assert_eq!(mapped, address);
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), mapped.cast(), bytes.len());
        let run = libc::PROT_READ | libc::PROT_EXEC;
        assert_eq!(libc::mprotect(mapped, bytes.len(), run), 0);
    }
}

/// The new image.
fn start_as(image: &str) -> i32 {
    let tell = |notice: ExecAttachNotice| {
        let mut stream = UnixStream::connect(std::env::var_os(SOCKET).unwrap()).unwrap();
        stream.write_all(&notice.encode()).unwrap();
    };
    match image {
        // It never starts its runtime.
        "silent" => 0,
        // Its loader never ends.
        "hangs" => {
            std::thread::sleep(BOUND * 2);
            0
        }
        "adopted" | "stops-first" => {
            if image == "stops-first" {
                // Sent to this thread: Linux can give a signal for the process
                // to its first thread, and this one would run on meanwhile.
                // SAFETY: stops this process until SIGCONT.
                unsafe { libc::raise(libc::SIGSTOP) };
            }
            tell(ExecAttachNotice::Started);
            let status = found_prepared();
            tell(ExecAttachNotice::Adopted);
            status
        }
        "terminated" | "aborted" => {
            tell(ExecAttachNotice::Started);
            let signal = if image == "aborted" {
                libc::SIGABRT
            } else {
                libc::SIGTERM
            };
            // SAFETY: ends this process by the signal's default action.
            unsafe { libc::kill(libc::getpid(), signal) };
            std::thread::sleep(BOUND);
            40
        }
        _ => panic!("no such image: {image}"),
    }
}

/// [`PREPARED`] if this image started as the service should have left it.
fn found_prepared() -> i32 {
    let field = |file: &str, name: &str| -> String {
        let status = std::fs::read_to_string(file).unwrap();
        let line = status.lines().find_map(|line| line.strip_prefix(name));
        line.unwrap().trim().to_owned()
    };
    if field("/proc/self/status", "TracerPid:") != "0" {
        return 41;
    }
    let mask = field("/proc/thread-self/status", "SigBlk:");
    if u64::from_str_radix(&mask, 16) != Ok(GUEST_MASK) {
        return 42;
    }
    let mut action = [0_u64; 4];
    // SAFETY: a query into one live 32-byte sigaction.
    unsafe {
        libc::syscall(
            libc::SYS_rt_sigaction,
            libc::SIGSYS,
            0,
            action.as_mut_ptr(),
            8,
        );
    }
    if action[0] != crate::trap::FIXED_WINDOW_HANDLER {
        return 43;
    }
    let memory = File::open("/proc/self/mem").unwrap();
    let mut instruction = [0_u8; 2];
    let gate = memory.read_exact_at(&mut instruction, NATIVE_GATE_SYSCALL);
    if gate.is_err() || instruction != [0x0f, 0x05] {
        return 44;
    }
    let mut tsc = 0;
    // SAFETY: writes one int into this live local.
    unsafe { libc::prctl(libc::PR_GET_TSC, &raw mut tsc) };
    if tsc != libc::PR_TSC_ENABLE {
        return 45;
    }
    PREPARED
}

/// What makes this test binary run [`a_process_of_these_tests`] alone.
fn test_arguments() -> impl Iterator<Item = String> {
    let module = module_path!();
    let module = module.split_once("::").map_or(module, |(_, inner)| inner);
    let test = format!("{module}::a_process_of_these_tests");
    ["--exact".to_owned(), test]
        .into_iter()
        .chain(["--nocapture", "--test-threads=1"].map(str::to_owned))
}

/// The library these tests call the runtime.
fn runtime() -> PathBuf {
    std::fs::read_to_string("/proc/self/maps")
        .unwrap()
        .lines()
        .filter_map(|line| line.split_once('/'))
        .map(|(_, path)| PathBuf::from(format!("/{path}")))
        .find(|path| path.ends_with("libc.so.6"))
        .expect("this test binary runs with a shared libc")
}

/// One run, served turn by turn.
struct Served {
    run: Run,
    failures: Arc<Mutex<Vec<ExecAttachFailure>>>,
    directory: tempfile::TempDir,
}

impl Served {
    /// A run whose first process has `role`.
    fn start(role: &str) -> Self {
        Self::recording(role, None)
    }

    /// The same, recording in `table`, whose file is at the path beside it.
    fn recording(
        role: &str,
        table: Option<(&'static lifecycle_table::LifecycleTable, &Path)>,
    ) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let failures = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&failures);
        let mut service = ExecAttachService::bind(
            directory.path(),
            &runtime(),
            Box::new(move |failure| {
                // The run hears of a caller the service ends before its exit
                // can be seen.
                if matches!(
                    failure.kind,
                    ExecAttachFailureKind::ImageRefused | ExecAttachFailureKind::CallerEnded
                ) {
                    assert!(is_stopped(failure.process), "{failure:?}: already ended");
                }
                recorded.lock().unwrap().push(failure)
            }),
        )
        .unwrap();
        service.lifecycle = table.map(|(table, _)| table);
        let child = Self::spawn(&directory, role, table.map(|(_, path)| path));
        Self {
            run: Run::new(service, child, true).unwrap(),
            failures,
            directory,
        }
    }

    fn spawn(directory: &tempfile::TempDir, role: &str, table: Option<&Path>) -> Child {
        Command::new(std::env::current_exe().unwrap())
            .envs(table.map(|path| (TABLE, path)))
            .args(test_arguments())
            .env(ROLE, role)
            .env(SOCKET, directory.path().join(EXEC_ATTACH_SOCKET))
            .env(RUNTIME, runtime())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    /// Serves turns until `done`.
    fn until(&mut self, what: &str, mut done: impl FnMut(&mut Run) -> bool) {
        let give_up = Instant::now() + BOUND;
        while !done(&mut self.run) {
            assert!(Instant::now() < give_up, "no end to the wait for {what}");
            let failures = self.failures.lock().unwrap();
            assert!(failures.is_empty(), "before {what}: {failures:?}");
            drop(failures);
            // No turn waits for longer than a look at the condition is worth.
            let timeout = self.run.patience();
            let timeout = if timeout < 0 { 10 } else { timeout.min(10) };
            self.run.turn(timeout).unwrap();
        }
    }

    /// The first process's exit code, and what the service said of the run. A
    /// failure ends that process wherever it is, so the code then says nothing.
    fn end(mut self) -> (Option<i32>, Vec<ExecAttachFailure>) {
        self.until("the run's end", Run::is_over);
        let ChildWait::Output(output) = self.run.finish().unwrap() else {
            unreachable!("the run captures output");
        };
        // Nobody listens any more. A process that another test is starting can
        // hold a copy of the socket until its exec.
        let socket = self.directory.path().join(EXEC_ATTACH_SOCKET);
        let give_up = Instant::now() + BOUND;
        while UnixStream::connect(&socket).is_ok() {
            assert!(Instant::now() < give_up, "the exec socket is still open");
            std::thread::sleep(Duration::from_millis(1));
        }
        let failures = std::mem::take(&mut *self.failures.lock().unwrap());
        if !failures.is_empty() {
            return (None, failures);
        }
        let code = output.status.code();
        if code.is_none_or(|code| code > 100 || code == 101) {
            eprint!("{}", String::from_utf8_lossy(&output.stderr));
        }
        (code, failures)
    }

    /// Serves the one caller up to its stop number `point`, which it has then
    /// reached and the service has not looked at. `None` if its window ended
    /// before that.
    fn reach(&mut self, point: u32) -> Option<libc::pid_t> {
        self.until("a caller", |run| !run.windows.is_empty());
        loop {
            let window = self.run.windows.first()?;
            let (process, next) = (window.pid, window.stops + 1);
            wait_for_stop(process);
            if next == point {
                return Some(process);
            }
            self.run.turn(0).unwrap();
        }
    }

    /// Another process of the run, with `role`.
    fn another(&self, role: &str) -> Child {
        Self::spawn(&self.directory, role, None)
    }

    /// The image that was prepared and is not adopted, once there is one.
    fn image(&mut self) -> libc::pid_t {
        let mut image = None;
        self.until("a prepared image", |run| {
            image = run.prepared.first().map(|image| image.tgid);
            image.is_some()
        });
        image.unwrap()
    }

    /// Another process of the run, that executes while this one is as it is,
    /// goes through.
    fn another_goes_through(&mut self) {
        let mut other = self.another("leader plain adopted");
        let mut status = None;
        self.until("another caller", |_| {
            status = other.try_wait().unwrap();
            status.is_some()
        });
        assert_eq!(status.unwrap().code(), Some(PREPARED));
    }
}

/// Waits until this process can collect a status of `process`, and leaves it.
fn wait_for_stop(process: libc::pid_t) {
    // SAFETY: a siginfo is plain integers, and the kernel fills this one.
    let waited = unsafe {
        let mut info: libc::siginfo_t = core::mem::zeroed();
        let options = libc::WEXITED | libc::WSTOPPED | libc::WNOWAIT | libc::__WALL;
        libc::waitid(libc::P_PID, process as libc::id_t, &mut info, options)
    };
    assert_eq!(waited, 0, "{}", io::Error::last_os_error());
}

/// Waits until `process` has ended, whether or not its parent collected it.
fn wait_for_end(process: libc::pid_t) {
    let give_up = Instant::now() + BOUND;
    while let Ok(stat) = std::fs::read_to_string(format!("/proc/{process}/stat")) {
        if stat.contains(") Z ") || stat.contains(") X ") {
            return;
        }
        assert!(Instant::now() < give_up, "{stat} did not end");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn kill(process: libc::pid_t, signal: libc::c_int) {
    // SAFETY: signals a process this test started.
    assert_eq!(unsafe { libc::kill(process, signal) }, 0);
}

fn only_kind(failures: &[ExecAttachFailure]) -> Option<ExecAttachFailureKind> {
    match failures {
        [failure] => Some(failure.kind),
        _ => None,
    }
}

#[test]
fn an_image_is_prepared_whichever_thread_executes_it() {
    for role in [
        "leader plain adopted",
        "leader tsc adopted",
        "thread plain adopted",
        // The injected calls pass a filter that judges their address.
        "leader filtered adopted",
    ] {
        assert_eq!(
            Served::start(role).end(),
            (Some(PREPARED), vec![]),
            "{role}"
        );
    }
}

#[test]
fn a_failed_exec_returns_the_kernels_errno() {
    for role in ["leader missing adopted", "thread missing adopted"] {
        assert_eq!(Served::start(role).end(), (Some(30), vec![]), "{role}");
    }
}

/// SIGSTOP can't be blocked, so it can come at any stop of the window. The
/// caller is then stopped until SIGCONT, others are served meanwhile, and its
/// exec goes on after it.
#[test]
fn a_stop_anywhere_in_the_window_only_delays_the_exec() {
    let mut point = 1;
    loop {
        let mut served = Served::start("leader plain adopted");
        let Some(caller) = served.reach(point) else {
            assert_eq!(served.end(), (Some(PREPARED), vec![]));
            break;
        };
        kill(caller, libc::SIGSTOP);
        // The stop that was waiting, the signal's own, then the group stop. At
        // the last stop of the window it takes effect once the image is let go.
        served.until("the group stop", |run| {
            run.windows
                .first()
                .is_none_or(|window| window.stops == point + 2)
        });
        served.another_goes_through();
        kill(caller, libc::SIGCONT);
        assert_eq!(served.end(), (Some(PREPARED), vec![]), "stopped at {point}");
        point += 1;
    }
    // The window's fixed number of stops, without TSC faulting.
    assert_eq!(point, 11);
}

/// A caller killed in the window dies of it, as it would without the service,
/// whether the kill comes before the service looks at a stop, after it, or
/// while the caller is at its exit stop.
#[test]
fn a_kill_anywhere_in_the_window_is_the_callers_own_death() {
    for moment in ["before", "after", "exiting"] {
        let mut point = 1;
        loop {
            let mut served = Served::start("leader plain adopted");
            let Some(caller) = served.reach(point) else {
                assert_eq!(served.end(), (Some(PREPARED), vec![]));
                break;
            };
            if moment == "before" {
                kill(caller, libc::SIGKILL);
            } else {
                let mut window = served.run.windows.remove(0);
                let stop = window.next_stop().unwrap().unwrap();
                kill(caller, libc::SIGKILL);
                if moment == "exiting" {
                    wait_for_stop(caller);
                }
                let step = window.take(stop, &served.run.service);
                served.run.settle(window, step);
            }
            // The last stop is where the image is let go: killed after it, the
            // image died while loading.
            let prepared = !served.run.prepared.is_empty();
            let (code, failures) = served.end();
            let killed = (!prepared).then_some(100 + libc::SIGKILL);
            assert_eq!(code, killed, "{moment} {point}");
            let kind = prepared.then_some(ExecAttachFailureKind::DiedBeforeRuntime);
            assert_eq!(only_kind(&failures), kind, "{moment} {point}: {failures:?}");
            assert_eq!(failures.is_empty(), !prepared, "{moment} {point}");
            point += 1;
        }
        assert_eq!(point, 11, "{moment}");
    }
}

/// The first process's pidfd can say that it ended while another thread of it
/// is held and executes. Collecting it then would take that thread's stop for
/// its end, and the exec would never go on.
#[test]
fn a_held_first_process_is_not_collected() {
    let mut served = Served::start("thread plain adopted");
    let mut looks = 0;
    served.until("the run's end", |run| {
        if !run.windows.is_empty() {
            run.collect_leader().unwrap();
            assert_eq!(run.exited, None, "look {looks}");
            looks += 1;
        }
        run.is_over()
    });
    assert_ne!(looks, 0);
    assert_eq!(served.end(), (Some(PREPARED), vec![]));
}

/// A caller stopped before its request is whole holds nobody up either.
#[test]
fn a_caller_stopped_while_asking_holds_nobody_up() {
    let mut served = Served::start("leader stops-asking adopted");
    let mut caller = None;
    served.until("the stopped caller", |run| {
        caller = run.connections.first().map(|connection| connection.tgid);
        caller.is_some_and(|caller| {
            let stat = std::fs::read_to_string(format!("/proc/{caller}/stat")).unwrap();
            stat.contains(") T ")
        })
    });
    served.another_goes_through();
    kill(caller.unwrap(), libc::SIGCONT);
    assert_eq!(served.end(), (Some(PREPARED), vec![]));
}

/// An image that ends without starting its runtime ran outside it, whatever
/// its status, here a clean exit.
#[test]
fn an_image_that_never_starts_its_runtime_fails_the_run() {
    let (_, failures) = Served::start("leader plain silent").end();
    let kind = only_kind(&failures);
    assert_eq!(kind, Some(ExecAttachFailureKind::DiedBeforeRuntime));
    let reason = &failures[0].reason;
    assert!(reason.contains("exit status: 0"), "{reason}");
    assert!(reason.contains("it ran outside the runtime"), "{reason}");
}

/// A loader that hangs ends the run, though the first process waits for it and
/// holds its output open. Neither outlives the run.
#[test]
fn a_loader_that_hangs_fails_the_run() {
    let mut served = Served::start("leader plain hangs");
    served.run.look_every = Duration::from_millis(1);
    let (image, leader) = (served.image(), served.run.leader);
    let (_, failures) = served.end();
    let kind = only_kind(&failures);
    assert_eq!(kind, Some(ExecAttachFailureKind::DiedBeforeRuntime));
    let reason = &failures[0].reason;
    assert!(
        reason.contains("it had not started its runtime"),
        "{reason}"
    );
    wait_for_end(image);
    wait_for_end(leader);
}

/// A process that is stopped while it is loading doesn't hang, however long the
/// stop lasts.
#[test]
fn a_stop_while_loading_does_not_count_as_a_hang() {
    let mut served = Served::start("leader plain stops-first");
    let image = served.image();
    served.until("the image's stop", |_| is_stopped(image));
    let looks = served.run.prepared[0].looks;
    served.run.look_every = Duration::from_millis(1);
    served.run.next_look = None;
    let enough = Instant::now() + Duration::from_millis(3 * u64::from(LOADER_LOOKS));
    served.until("a long stop", |_| Instant::now() > enough);
    assert_eq!(served.run.prepared[0].looks, looks);
    served.run.look_every = LOOK_EVERY;
    served.run.next_look = None;
    kill(image, libc::SIGCONT);
    assert_eq!(served.end(), (Some(PREPARED), vec![]));
}

/// A failure of one process ends the service: what it holds and what it waits
/// for would otherwise stay for good. The first process here runs an image that
/// never ends, and a caller is stopped inside its window.
#[test]
fn a_failure_ends_what_the_service_holds_and_waits_for() {
    let mut served = Served::start("image hangs");
    let leader = served.run.leader;
    let mut held = served.another("leader plain adopted");
    let caller = served.reach(5).unwrap();
    kill(caller, libc::SIGSTOP);
    served.until("the group stop", |run| run.windows[0].stops == 7);
    let mut failing = served.another("leader plain silent");
    let (_, failures) = served.end();
    let kind = only_kind(&failures);
    assert_eq!(kind, Some(ExecAttachFailureKind::DiedBeforeRuntime));
    wait_for_end(leader);
    wait_for_end(caller);
    // Their images ended, so these end by themselves.
    assert_eq!(held.wait().unwrap().code(), Some(100 + libc::SIGKILL));
    assert_eq!(failing.wait().unwrap().code(), Some(0));
}

/// Once the runtime started, a signal someone sent is the process's own end,
/// and a crash is a failed installation.
#[test]
fn a_signal_sent_to_a_starting_runtime_is_not_its_failure() {
    let sent = Served::start("leader plain terminated").end();
    assert_eq!(sent, (Some(100 + libc::SIGTERM), vec![]));
    let (_, failures) = Served::start("leader plain aborted").end();
    let kind = only_kind(&failures);
    assert_eq!(kind, Some(ExecAttachFailureKind::InstallFailed));
    let reason = &failures[0].reason;
    assert!(reason.contains("SIGABRT"), "{reason}");
}

/// A request whose descriptor names something else than the bootstrap a
/// runtime wrote is refused while the caller can still go on.
#[test]
fn a_bootstrap_replaced_before_the_hold_refuses_the_exec() {
    for case in ["other-gate", "other-action", "unsealed"] {
        let role = format!("leader {case} adopted");
        let refused = 20 + i32::from(REPLY_BOOTSTRAP_REFUSED);
        assert_eq!(
            Served::start(&role).end(),
            (Some(refused), vec![]),
            "{case}"
        );
    }
}

/// A caller that makes more calls than a runtime would before its exec has lost
/// step with the service. It is killed there, and the run fails.
#[test]
fn a_caller_out_of_step_is_ended_and_fails_the_run() {
    // Its parent lives on to say how it ended, as in the test below.
    let served = Served::start("image hangs");
    let mut caller = served.another("leader strays adopted");
    let (_, failures) = served.end();
    assert_eq!(caller.wait().unwrap().code(), Some(100 + libc::SIGKILL));
    let kind = only_kind(&failures);
    assert_eq!(kind, Some(ExecAttachFailureKind::CallerEnded));
    let reason = &failures[0].reason;
    assert!(reason.contains("more than 16 syscalls"), "{reason}");
}

/// Nothing is mapped into the new image from a descriptor that was closed or
/// replaced while the caller was held, and an image that asks for an audit
/// library doesn't start.
#[test]
fn an_image_that_cannot_be_prepared_is_refused_by_name() {
    for (case, reason) in [
        ("replaced", "another thread closed or replaced"),
        ("closed", "another thread closed or replaced"),
        ("audit", "audit library"),
    ] {
        // The first process is killed with the run, so the caller's parent is
        // another one, which lives on to say how the image ended. A refused
        // image that was let go would end in its own way, not by SIGKILL.
        let served = Served::start("image hangs");
        let mut caller = served.another(&format!("leader {case} adopted"));
        let (_, failures) = served.end();
        assert_eq!(
            caller.wait().unwrap().code(),
            Some(100 + libc::SIGKILL),
            "{case}"
        );
        let kind = only_kind(&failures);
        assert_eq!(kind, Some(ExecAttachFailureKind::ImageRefused), "{case}");
        assert!(failures[0].reason.contains(reason), "{case}: {failures:?}");
    }
}

/// An exec by a thread with a slot of its own closes that thread's record: the
/// service knows only the process, whose ID the leader's slot carries.
#[test]
fn an_exec_by_a_thread_with_its_own_slot_closes_that_threads_record() {
    for leader in ["open", "ended"] {
        let scratch = tempfile::tempdir().unwrap();
        let (table, path) = recorded_in(&scratch);
        let role = format!("sibling {leader} adopted");
        let (code, failures) = Served::recording(&role, Some((table, &path))).end();
        assert!(failures.is_empty(), "{leader}: {failures:?}");
        assert_eq!(code, Some(PREPARED), "{leader}");
        assert_eq!(table.used(), (2, 2), "{leader}");
        // The thread's creation, by the leader, then its exec.
        assert_eq!(table.call(0).map(|call| call.1), Some(CallKind::Thread));
        assert_eq!(table.call(1).map(|call| call.1), Some(CallKind::Exec));
        let caller = table.call_key(1).map(|call| call.0.task);
        assert_eq!(caller, Some(TaskKey::Slot(TableSlot::new(1))), "{leader}");
        assert_eq!(
            table.call_close(1),
            Some(CallClose::ImageReplaced),
            "{leader}"
        );
        assert_eq!(table.process_mark(0), 2, "{leader}");
    }
}

/// A table in a file of `scratch`, and the file's path.
fn recorded_in(scratch: &tempfile::TempDir) -> (&'static lifecycle_table::LifecycleTable, PathBuf) {
    let path = scratch.path().join("table");
    let file = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    (crate::r#unsafe::lifecycle_table_file(&file).unwrap(), path)
}

/// An exec the service prepared closes its caller's record as replaced, and
/// one the kernel refused closes as failed, from a process's only thread and
/// from another thread than its leader.
#[test]
fn an_exec_closes_its_callers_lifecycle_record() {
    for (role, expected) in [
        ("leader plain adopted", CallClose::ImageReplaced),
        ("thread plain adopted", CallClose::ImageReplaced),
        (
            "leader missing adopted",
            CallClose::Failed(-i64::from(libc::ENOENT)),
        ),
    ] {
        let scratch = tempfile::tempdir().unwrap();
        let (table, path) = recorded_in(&scratch);
        let (code, failures) = Served::recording(role, Some((table, &path))).end();
        assert!(failures.is_empty(), "{role}: {failures:?}");
        let ended = if matches!(expected, CallClose::ImageReplaced) {
            PREPARED
        } else {
            30
        };
        assert_eq!(code, Some(ended), "{role}");
        assert_eq!(table.used(), (1, 1), "{role}");
        assert_eq!(table.call(0).map(|call| call.1), Some(CallKind::Exec));
        assert_eq!(table.call_key(0).map(|call| call.1), Some(true), "{role}");
        assert_eq!(table.call_close(0), Some(expected), "{role}");
    }
}
