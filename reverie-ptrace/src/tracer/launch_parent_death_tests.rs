/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The launch's parent-death guard (`arm_launch_parent_death` and
//! `disarm_launch_parent_death`;
//! <https://github.com/facebookexperimental/reverie/issues/200>).
//!
//! The first two tests kill the tracer at a chosen point of the launch and
//! require the launch child to end. Each runs the test binary in three
//! roles: a reaper, which is a child subreaper so that it inherits the
//! orphaned launch child and can wait for it; the tracer the reaper starts;
//! and the launch child the tracer forks. The child's caller-supplied
//! `pre_exec` callback, which runs before Reverie's own, sends the reaper
//! the child's PID and waits for the reaper to let it go on. The reaper
//! orders every step by what it observes: no step waits for time to pass.

use std::io::Read;
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::os::unix::process::ExitStatusExt;

use super::*;

/// The role this process plays; unset in the test itself.
const ROLE: &str = "REVERIE_LAUNCH_PARENT_DEATH_ROLE";

/// The wall-clock backstop of each wait. In a passing run every wait ends as
/// soon as another process takes its next step; the backstop only ends a
/// run that hangs.
const WALL_BACKSTOP: Duration = Duration::from_secs(60);

/// Where the reaper kills the tracer.
#[derive(Clone, Copy, Debug)]
enum TracerDeath {
    /// While the child waits in its launch stop: the tracer has neither
    /// resumed it nor set `PTRACE_O_EXITKILL`.
    AtLaunchStop,
    /// Before the child sets its death signal: the child is still in the
    /// caller's callback, so its parent is the reaper by the time it does.
    BeforeDeathSignal,
}

#[test]
fn tracer_exit_at_the_launch_stop_kills_the_child() {
    in_role(
        "tracer_exit_at_the_launch_stop_kills_the_child",
        TracerDeath::AtLaunchStop,
    );
}

#[test]
fn tracer_exit_before_the_death_signal_kills_the_child() {
    in_role(
        "tracer_exit_before_the_death_signal_kills_the_child",
        TracerDeath::BeforeDeathSignal,
    );
}

/// A guest that prints the parent-death signal it runs with.
const PDEATHSIG_GUEST: &str = r#"
#include <stdio.h>
#include <sys/prctl.h>

int main(void) {
    int signal = -1;
    if (prctl(PR_GET_PDEATHSIG, &signal) != 0)
        return 2;
    printf("pdeathsig=%d\n", signal);
    return 0;
}
"#;

#[tokio::test(flavor = "current_thread")]
async fn an_executed_guest_does_not_inherit_the_launch_death_signal() {
    let guest = PdeathsigGuest::compile("default");
    let mut command = Command::new(&guest.path);
    command.stdout(reverie::process::Stdio::piped());
    let tracer = TracerBuilder::<()>::new(command).spawn().await.unwrap();
    let (output, ()) = tokio::time::timeout(WALL_BACKSTOP, tracer.wait_with_output())
        .await
        .expect("the guest outlived the wall backstop")
        .unwrap();
    assert_eq!(output.status, ExitStatus::Exited(0));
    assert_eq!(String::from_utf8_lossy(&output.stdout), "pdeathsig=0\n");
}

/// A launch keeps the parent-death signal its caller's own `pre_exec` set:
/// the executed guest reads what it reads without Reverie. The caller's
/// callbacks run before Reverie's, so the launch guard replaces that value
/// while it lasts, and must put it back.
#[tokio::test(flavor = "current_thread")]
async fn an_executed_guest_keeps_the_death_signal_its_caller_set() {
    let guest = PdeathsigGuest::compile("caller-set");
    let command = || {
        let mut command = Command::new(&guest.path);
        command.stdout(reverie::process::Stdio::piped());
        // SAFETY: the callback makes one prctl call with integer arguments.
        unsafe {
            command.pre_exec(|| {
                let set = libc::prctl(
                    libc::PR_SET_PDEATHSIG,
                    libc::SIGUSR1 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                );
                if set != 0 {
                    return Err(Errno::last());
                }
                Ok(())
            });
        }
        command
    };
    let expected = format!("pdeathsig={}\n", libc::SIGUSR1);
    let native = tokio::time::timeout(WALL_BACKSTOP, command().spawn().unwrap().wait_with_output())
        .await
        .expect("the guest outlived the wall backstop without Reverie")
        .unwrap();
    assert_eq!(native.status, ExitStatus::Exited(0), "without Reverie");
    assert_eq!(
        String::from_utf8_lossy(&native.stdout),
        expected,
        "without Reverie"
    );
    let tracer = TracerBuilder::<()>::new(command()).spawn().await.unwrap();
    let (output, ()) = tokio::time::timeout(WALL_BACKSTOP, tracer.wait_with_output())
        .await
        .expect("the guest outlived the wall backstop")
        .unwrap();
    assert_eq!(output.status, ExitStatus::Exited(0), "under Reverie");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        expected,
        "under Reverie"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_function_guest_does_not_inherit_the_launch_death_signal() {
    // The guest's exit status is its parent-death signal, or 255 if it
    // cannot read it.
    let tracer = spawn_fn_with_config::<(), _>(
        || {
            let mut signal: libc::c_int = -1;
            // SAFETY: prctl writes one int through the pointer it is given;
            // _exit ends the guest.
            unsafe {
                if libc::prctl(libc::PR_GET_PDEATHSIG, &mut signal) != 0 {
                    libc::_exit(255);
                }
                libc::_exit(signal);
            }
        },
        (),
        true,
    )
    .await
    .unwrap();
    let (output, ()) = tokio::time::timeout(WALL_BACKSTOP, tracer.wait_with_output())
        .await
        .expect("the guest outlived the wall backstop")
        .unwrap();
    assert_eq!(output.status, ExitStatus::Exited(0));
}

/// [`PDEATHSIG_GUEST`], compiled for one test in a directory of its own under
/// the temporary directory, which is removed when this is dropped.
struct PdeathsigGuest {
    directory: PathBuf,
    path: PathBuf,
}

impl PdeathsigGuest {
    fn compile(test: &str) -> Self {
        let directory = std::env::temp_dir().join(format!(
            "reverie-launch-pdeathsig-{}-{test}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        // Made before anything can fail, so a failure still removes it.
        let guest = Self {
            path: directory.join("pdeathsig"),
            directory,
        };
        let source = guest.directory.join("pdeathsig.c");
        std::fs::write(&source, PDEATHSIG_GUEST).unwrap();
        let status = crate::compile_c_fixture(&source, &guest.path);
        assert!(status.success(), "compiling the guest failed: {status}");
        guest
    }
}

impl Drop for PdeathsigGuest {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

/// Runs this process's part of the test `name`.
fn in_role(name: &str, death: TracerDeath) {
    let test = format!("tracer::launch_parent_death_tests::{name}");
    match std::env::var(ROLE).as_deref() {
        Err(_) => run_reaper(&test),
        Ok("reaper") => reaper(&test, death),
        Ok("tracer") => tracer(),
        Ok(role) => panic!("unknown {ROLE}: {role}"),
    }
}

/// This test binary, running only `test`, in `role`.
fn role_command(test: &str, role: &str) -> std::process::Command {
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args([test, "--exact", "--nocapture", "--test-threads=1"])
        .env(ROLE, role);
    command
}

/// Runs `test` again as the reaper and requires it to pass. The reaper's own
/// waits each end within [`WALL_BACKSTOP`]; this backstop covers them all.
fn run_reaper(test: &str) {
    let mut reaper = role_command(test, "reaper");
    // SAFETY: the callback makes one prctl call, which is async-signal-safe.
    unsafe {
        reaper.pre_exec(|| {
            if libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut reaper = reaper.spawn().unwrap();
    let backstop = Instant::now() + 4 * WALL_BACKSTOP;
    let status = loop {
        if let Some(status) = reaper.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= backstop {
            let _ = reaper.kill();
            let _ = reaper.wait();
            panic!("the reaper outlived its wall backstop");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(status.success(), "the reaper failed: {status}");
}

/// The tracer: launches `/bin/true` with a callback that runs in the launch
/// child before Reverie's launch setup. The callback sends the child's PID
/// over its stdin, the reaper's control socket, and waits for one byte back.
/// The reaper kills this process while `spawn` is still waiting on the child.
fn tracer() {
    let mut command = Command::new("/bin/true");
    // SAFETY: the callback makes only write and read system calls on a
    // descriptor the child inherited; nothing allocates.
    unsafe {
        command.pre_exec(|| {
            let pid = libc::getpid().to_ne_bytes();
            if libc::write(0, pid.as_ptr().cast(), pid.len()) != pid.len() as isize {
                return Err(Errno::last());
            }
            let mut go = 0_u8;
            if libc::read(0, (&mut go as *mut u8).cast(), 1) != 1 {
                return Err(Errno::last());
            }
            Ok(())
        });
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let spawned = runtime.block_on(TracerBuilder::<()>::new(command).spawn());
    panic!(
        "the tracer outlived the launch: spawn returned {:?}",
        spawned.map(|tracer| tracer.guest_pid())
    );
}

/// The reaper: starts the tracer, kills it where `death` says, and requires
/// the launch child to end by SIGKILL.
fn reaper(test: &str, death: TracerDeath) {
    let mut subreaper: libc::c_int = 0;
    // SAFETY: prctl writes one int through the pointer it is given.
    let result = unsafe { libc::prctl(libc::PR_GET_CHILD_SUBREAPER, &mut subreaper) };
    assert_eq!((result, subreaper), (0, 1), "the reaper is not a subreaper");

    let (mut control, tracer_end) = UnixStream::pair().unwrap();
    control.set_read_timeout(Some(WALL_BACKSTOP)).unwrap();
    let mut tracer = role_command(test, "tracer")
        .stdin(std::process::Stdio::from(OwnedFd::from(tracer_end)))
        .spawn()
        .unwrap();
    let tracer_pid = libc::pid_t::try_from(tracer.id()).unwrap();

    let mut pid = [0; 4];
    control
        .read_exact(&mut pid)
        .expect("the launch child's PID from its callback");
    let child = libc::pid_t::from_ne_bytes(pid);
    // The child is unreaped until this process reaps it, so its PID names
    // it throughout; the descriptor is for `poll`.
    // SAFETY: pidfd_open takes a PID and flags and returns a new descriptor.
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, child, 0) };
    assert!(
        pidfd >= 0,
        "pidfd_open: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: pidfd_open returned this descriptor, owned here alone.
    let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd as libc::c_int) };

    match death {
        TracerDeath::AtLaunchStop => {
            // Frozen, the tracer can neither resume the child nor set its
            // options at the launch stop.
            signal(tracer_pid, libc::SIGSTOP);
            let mut status = 0;
            // SAFETY: waitpid writes the status through the pointer given.
            let stopped = unsafe { libc::waitpid(tracer_pid, &mut status, libc::WUNTRACED) };
            assert!(
                stopped == tracer_pid && libc::WIFSTOPPED(status),
                "tracer status {status:#x}"
            );
            control.write_all(&[0]).unwrap();
            wait_for_state(child, b't');
            signal(tracer_pid, libc::SIGKILL);
            assert_killed(tracer.wait().unwrap().into_raw(), "tracer");
        }
        TracerDeath::BeforeDeathSignal => {
            signal(tracer_pid, libc::SIGKILL);
            assert_killed(tracer.wait().unwrap().into_raw(), "tracer");
            // SAFETY: getpid has no preconditions.
            let reaper = unsafe { libc::getpid() };
            assert_eq!(stat_fields(child).1, reaper, "the child's parent");
            control.write_all(&[0]).unwrap();
        }
    }

    let mut ready = libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let backstop = libc::c_int::try_from(WALL_BACKSTOP.as_millis()).unwrap();
    // SAFETY: poll reads and writes the one pollfd it is given.
    let ended = unsafe { libc::poll(&mut ready, 1, backstop) } == 1;
    if !ended {
        let (state, parent) = stat_fields(child);
        signal(child, libc::SIGKILL);
        reap(child);
        panic!(
            "the launch child {child} outlived its tracer (state {}, parent {parent})",
            state as char
        );
    }
    assert_killed(reap(child), "launch child");
}

fn signal(pid: libc::pid_t, signal: libc::c_int) {
    // SAFETY: kill takes a PID and a signal number.
    let result = unsafe { libc::kill(pid, signal) };
    assert_eq!(result, 0, "kill: {}", std::io::Error::last_os_error());
}

/// Reaps `pid`, a child of this process, and returns how it ended. A stop it
/// reports first, as a tracee of this process can, is passed over.
fn reap(pid: libc::pid_t) -> libc::c_int {
    loop {
        let mut status = 0;
        // SAFETY: waitpid writes the status through the pointer it is given.
        let result = unsafe { libc::waitpid(pid, &mut status, libc::__WALL) };
        assert_eq!(result, pid, "waitpid: {}", std::io::Error::last_os_error());
        if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
            return status;
        }
    }
}

fn assert_killed(status: libc::c_int, what: &str) {
    assert!(
        libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGKILL,
        "the {what} did not end by SIGKILL: status {status:#x}"
    );
}

/// The state letter and parent PID of `pid`, from `/proc/<pid>/stat`.
fn stat_fields(pid: libc::pid_t) -> (u8, libc::pid_t) {
    let stat = std::fs::read(format!("/proc/{pid}/stat")).unwrap();
    // The command name, in parentheses, may contain anything but ends at
    // the last parenthesis.
    let end = stat.iter().rposition(|&byte| byte == b')').unwrap();
    let rest = std::str::from_utf8(&stat[end + 1..]).unwrap();
    let mut fields = rest.split_ascii_whitespace();
    let state = fields.next().unwrap().as_bytes()[0];
    let parent = fields.next().unwrap().parse().unwrap();
    (state, parent)
}

/// Waits until `/proc` shows `pid` in `state`.
fn wait_for_state(pid: libc::pid_t, state: u8) {
    let backstop = Instant::now() + WALL_BACKSTOP;
    while stat_fields(pid).0 != state {
        assert!(
            Instant::now() < backstop,
            "{pid} did not reach state {} within the wall backstop",
            state as char
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}
