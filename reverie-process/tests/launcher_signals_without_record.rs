/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Without a record of the launcher's signal dispositions (this test binary
//! does not register `register_before_constructors!`), every path that would
//! use the record behaves as before the record existed: a child gets this
//! process's ignores, apart from SIGPIPE, which the standard library and this
//! crate's `Command` reset to the default action.

use std::os::unix::process::CommandExt;

use reverie_process::launcher_signals;
use reverie_process::launcher_signals::LauncherSignalsError;

/// Whether this process ignores `signal` now.
fn ignored(signal: i32) -> bool {
    let mut action = std::mem::MaybeUninit::<libc::sigaction>::uninit();
    // SAFETY: a query into storage of the right type.
    assert_eq!(
        unsafe { libc::sigaction(signal, std::ptr::null(), action.as_mut_ptr()) },
        0
    );
    // SAFETY: the successful query initialized it.
    unsafe { action.assume_init() }.sa_sigaction == libc::SIG_IGN
}

/// Ignores SIGUSR2 in this whole process, standing for an ignore this process
/// holds that a child inherits without a record. Every test here wants it.
fn ignore_sigusr2() {
    // SAFETY: a plain ignore; no test here relies on SIGUSR2's default.
    assert_ne!(
        unsafe { libc::signal(libc::SIGUSR2, libc::SIG_IGN) },
        libc::SIG_ERR
    );
}

/// The exit status of a shell that tests the SigIgn its children inherit (read
/// by grep from grep's own status, since awk ignores SIGPIPE itself): 0 when
/// SIGUSR2 (bit 11) is ignored and SIGPIPE (bit 12) is not, which is what a
/// child gets without a record; 1 otherwise.
const PROBE: &str = "set -e; m=$(grep '^SigIgn:' /proc/self/status | sed 's/^SigIgn:[[:space:]]*//'); \
     [ $(( 0x$m & 0x800 )) -ne 0 ] && [ $(( 0x$m & 0x1000 )) -eq 0 ]";

#[test]
fn there_is_no_record() {
    assert_eq!(
        launcher_signals::launcher_ignored_signals(),
        Err(LauncherSignalsError::NotRecorded)
    );
    assert_eq!(
        launcher_signals::signals_differing_from_launcher(),
        Err(LauncherSignalsError::NotRecorded)
    );
}

/// The restore changes nothing: in a forked child that ignores SIGUSR2 and
/// (from Rust's runtime) SIGPIPE, both stay ignored.
#[test]
fn the_restore_changes_nothing() {
    ignore_sigusr2();
    // SAFETY: the child makes only async-signal-safe calls, then _exit.
    let child = unsafe { libc::fork() };
    assert!(child >= 0);
    if child == 0 {
        // SAFETY: this child execs nothing and exits at once.
        let restored = unsafe { launcher_signals::restore_launcher_dispositions() }.is_ok();
        let code = if restored && ignored(libc::SIGUSR2) && ignored(libc::SIGPIPE) {
            0
        } else {
            1
        };
        // SAFETY: ends the forked child without running destructors.
        unsafe { libc::_exit(code) };
    }
    let mut status = 0;
    // SAFETY: waits for the child forked above.
    assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "{status:#x}"
    );
}

/// `with_launcher_dispositions` adds nothing: the child gets the standard
/// library's behaviour, this process's SIGUSR2 ignore and SIGPIPE's default.
#[test]
fn a_std_command_keeps_the_standard_librarys_behaviour() {
    ignore_sigusr2();
    let mut command = std::process::Command::new("/bin/sh");
    command
        .args(["-c", PROBE])
        .stdin(std::process::Stdio::null());
    let status = launcher_signals::with_launcher_dispositions(&mut command)
        .status()
        .unwrap();
    assert!(status.success(), "{status:?}");
}

/// A `Command` of this crate, which execs through the container's exec path,
/// gives the program the previous behaviour too.
#[test]
fn a_container_exec_keeps_the_previous_behaviour() {
    ignore_sigusr2();
    let status = reverie_process::Command::new("/bin/sh")
        .args(["-c", PROBE])
        .spawn()
        .unwrap()
        .wait_blocking()
        .unwrap();
    assert!(status.success(), "{status:?}");
}

/// An exec in place just runs its closure: no thread check (libtest runs this
/// test beside its main thread, and one more thread is started here) and no
/// disposition changes.
#[test]
fn an_exec_in_place_just_runs_its_closure() {
    let (stop, wait) = std::sync::mpsc::channel::<()>();
    let thread = std::thread::spawn(move || wait.recv());
    let before = ignored(libc::SIGPIPE);
    // SAFETY: the closure execs nothing; without a record nothing is changed.
    let result = unsafe { launcher_signals::exec_with_launcher_dispositions(|| 7) };
    stop.send(()).unwrap();
    thread.join().unwrap().unwrap();
    assert_eq!(result.unwrap(), 7);
    assert_eq!(ignored(libc::SIGPIPE), before);
}

/// Self-check of the probe: under a parent that leaves SIGUSR2 at its default
/// the probe fails, so a passing probe above means SIGUSR2 was inherited.
#[test]
fn the_probe_fails_without_the_sigusr2_ignore() {
    let mut command = std::process::Command::new("/bin/sh");
    command
        .args(["-c", PROBE])
        .stdin(std::process::Stdio::null());
    // SAFETY: an async-signal-safe call in the child about to exec.
    unsafe {
        command.pre_exec(|| {
            if libc::signal(libc::SIGUSR2, libc::SIG_DFL) == libc::SIG_ERR {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    assert!(!command.status().unwrap().success());
}

/// Self-check of the probe's other half: under a parent that leaves SIGPIPE
/// ignored (and SIGUSR2 ignored, so only SIGPIPE decides) the probe fails, so
/// the shell and grep keep SIGPIPE as they inherit it, and a passing probe
/// above means SIGPIPE was at its default.
#[test]
fn the_probe_fails_with_sigpipe_ignored() {
    ignore_sigusr2();
    let mut command = std::process::Command::new("/bin/sh");
    command
        .args(["-c", PROBE])
        .stdin(std::process::Stdio::null());
    // SAFETY: an async-signal-safe call in the child about to exec, after the
    // standard library's own SIGPIPE reset.
    unsafe {
        command.pre_exec(|| {
            if libc::signal(libc::SIGPIPE, libc::SIG_IGN) == libc::SIG_ERR {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    assert!(!command.status().unwrap().success());
}
