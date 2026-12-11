/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The signal dispositions this process's launcher left it.
//!
//! An exec resets every handler to the default action but keeps an ignore, so
//! a program starts with the signals its launcher ignored still ignored. An
//! executable that wants the programs it starts to see what its launcher left
//! records which signals those are, once, before its constructors run:
//! [`register_before_constructors!`](crate::register_before_constructors)
//! puts [`record_launcher_signals`] in the executable's `.preinit_array`.
//!
//! When that runs:
//! - Dynamic executables: the dynamic loader runs the executable's
//!   `.preinit_array` before the constructors of every shared library it loads
//!   (glibc `elf/dl-init.c`, `_dl_init`), and the executable's own
//!   `.init_array` runs later still, from `__libc_start_main`
//!   (`csu/libc-start.c`).
//! - Static and static-PIE executables: `__libc_start_main` runs
//!   `.preinit_array` right before `_init` and `.init_array`
//!   (`csu/libc-start.c`).
//! - So the record precedes every constructor of the program and its
//!   libraries, Rust's runtime (which ignores SIGPIPE before `main`), and any
//!   thread (the C library installs its own handler for signal 33 when a
//!   second thread starts). Only code that the C runtime runs before the
//!   preinit array comes earlier: the constructors of a library marked
//!   `DF_1_INITFIRST`, and an `LD_AUDIT` module.
//! - The executable's own `.preinit_array` entries run in link order, so an
//!   entry before the recorder that changed a disposition would be recorded as
//!   the launcher's. Register the recorder before any such entry.
//! - musl does not run `.preinit_array`: a musl-linked executable gets no
//!   record (see below).
//! - The record is meant to be executable-owned: a shared library cannot have
//!   a `.preinit_array` (the linker refuses one), so the macro cannot put the
//!   recorder into a library that this crate is linked into, such as a
//!   runtime preloaded into a guest. [`record_launcher_signals`] is meant to
//!   be reached only through the macro; any other use breaks its documented
//!   safety contract. Nothing automated checks that no library calls it from
//!   its own `.init_array`.
//!
//! A fork copies the record with the rest of memory, so a child that does not
//! exec has its parent's.
//!
//! [`restore_launcher_dispositions`] gives a child about to exec the
//! launcher's disposition back for every signal whose ignore in this process
//! has come to differ from the launcher's: SIGPIPE, which Rust's runtime
//! ignores, a signal this process took over for its own use
//! ([`crate::host_signal`]), or any other. [`with_launcher_dispositions`] does
//! that for a `std::process::Command`, and [`exec_with_launcher_dispositions`]
//! for an exec in place.
//!
//! WITHOUT a record (an executable that did not register, or a record the
//! kernel refused to take), every one of these leaves the dispositions as
//! they are, the behaviour before the record existed: a child gets this
//! process's ignores, apart from SIGPIPE, which `std::process::Command` and
//! this crate's `Command` reset to the default action. (A backend that builds
//! its first guest from the record, rather than from a child process, starts
//! that guest with every signal at its default action instead.) A library a
//! program links, which cannot register, gets this behaviour. A consumer that
//! must have the launcher's dispositions checks [`launcher_ignored_signals`]
//! at startup and refuses without a record.
//!
//! The kernel `struct sigaction` (handler, flags, restorer, mask) and its
//! 8-byte signal set have the same layout on x86_64 and aarch64, so the raw
//! `rt_sigaction` calls below are architecture-neutral.

use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

use syscalls::Errno;

/// The kernel's signal set, `_NSIG` (64) bits, on x86_64 and aarch64.
const KERNEL_SIGSET_BYTES: usize = 8;

/// The record before [`record_launcher_signals`] has run. No real record has
/// this value: SIGKILL and SIGSTOP cannot be ignored, so their bits are never
/// set.
const NOT_RECORDED: u64 = u64::MAX;

/// The record when the kernel refused to report a disposition. Never a real
/// record either: SIGKILL's bit is set.
const UNREADABLE: u64 = u64::MAX - 1;

/// The launcher's ignored signals, bit `n - 1` for signal `n`, or a sentinel.
static LAUNCHER_IGNORED: AtomicU64 = AtomicU64::new(NOT_RECORDED);

/// Why the dispositions this process's launcher left are not known.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LauncherSignalsError {
    /// The executable did not record them before its constructors
    /// ([`register_before_constructors!`](crate::register_before_constructors)).
    #[error(
        "the signal dispositions this process's launcher left were not recorded: \
         the executable did not run reverie-process's recorder from its .preinit_array"
    )]
    NotRecorded,
    /// The kernel refused to report a disposition when the record was taken.
    #[error("the kernel refused to report a signal disposition when the launcher's were recorded")]
    Unreadable,
}

/// Signals that did not get this process's own disposition back after an
/// exec in place. Each keeps the disposition it had then: the launcher's, or
/// one the exec's closure set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "the kernel refused to give back this process's own disposition for the signals {signals:#x} \
     (bit n - 1 for signal n): {errno}"
)]
pub struct NotReinstated {
    /// The signals, bit `n - 1` for signal `n`.
    pub signals: u64,
    /// The kernel's error for the first of them.
    pub errno: Errno,
}

/// Why an exec in place did not run with the launcher's dispositions, or did
/// not give this process its own back. `T` is what the exec's closure
/// returns.
#[derive(Debug, thiserror::Error)]
pub enum ExecInPlaceError<T> {
    /// Another thread could rely on this process's dispositions while they are
    /// the launcher's.
    #[error(
        "an exec in place with the launcher's signal dispositions needs a single-threaded \
         process; this one has {0} threads"
    )]
    MoreThanOneThread(u64),
    /// This process's thread count could not be read.
    #[error("cannot read this process's thread count from /proc/self/status: {0}")]
    ThreadCount(std::io::Error),
    /// The kernel refused to report a disposition, before any changed.
    #[error("the kernel refused to report a signal disposition: {0}")]
    Kernel(Errno),
    /// The kernel refused to report a signal's disposition or to give it the
    /// launcher's, so the exec did not run. The signals changed before the
    /// refusal were given back; `reinstated` says whether that worked.
    #[error("the kernel refused to report or set a signal disposition while giving the launcher's, so the exec did not run: {errno}{}", .reinstated.map(|failure| format!("; and {failure}")).unwrap_or_default())]
    Restore {
        /// The kernel's error for the signal it refused.
        errno: Errno,
        /// The signals that then did not get this process's disposition back,
        /// if any.
        reinstated: Option<NotReinstated>,
    },
    /// The exec returned (it failed), and some signals did not get this
    /// process's own disposition back.
    #[error("the exec returned {exec:?}, and {failure}")]
    NotReinstated {
        /// What the exec's closure returned, such as the exec's error.
        exec: T,
        /// The signals that did not get this process's disposition back.
        failure: NotReinstated,
    },
}

/// The handler word of `signal`'s disposition in this process, or `None` if
/// the kernel refuses to report it. Async-signal-safe.
fn handler(signal: i32) -> Option<u64> {
    // The kernel `struct sigaction`: handler, flags, restorer and mask.
    let mut current = [0u64; 4];
    // SAFETY: a query: no new action, and the old one is written to storage
    // that outlives the call and is as large as the kernel's.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_rt_sigaction,
            libc::c_long::from(signal),
            std::ptr::null::<u64>(),
            current.as_mut_ptr(),
            KERNEL_SIGSET_BYTES,
        )
    };
    (rc == 0).then_some(current[0])
}

/// Sets `signal` to `SIG_IGN` or `SIG_DFL`, with the raw system call (the C
/// library refuses its own signals 32 and 33). Async-signal-safe.
fn set_handler(signal: i32, handler: libc::sighandler_t) -> Result<(), Errno> {
    let action = [handler as u64, 0, 0, 0];
    // SAFETY: a plain disposition, no handler code, in storage as large as
    // the kernel's `struct sigaction`.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_rt_sigaction,
            libc::c_long::from(signal),
            action.as_ptr(),
            std::ptr::null_mut::<u64>(),
            KERNEL_SIGSET_BYTES,
        )
    };
    if rc == 0 { Ok(()) } else { Err(Errno::last()) }
}

/// The whole kernel `struct sigaction` of `signal` in this process.
/// Async-signal-safe.
fn action(signal: i32) -> Result<[u64; 4], Errno> {
    let mut current = [0u64; 4];
    // SAFETY: a query, into storage as large as the kernel's `struct sigaction`.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_rt_sigaction,
            libc::c_long::from(signal),
            std::ptr::null::<u64>(),
            current.as_mut_ptr(),
            KERNEL_SIGSET_BYTES,
        )
    };
    if rc == 0 {
        Ok(current)
    } else {
        Err(Errno::last())
    }
}

/// The signals 1 to 64 this process ignores now, bit `n - 1` for signal `n`,
/// or `None` if the kernel refuses to report one. Async-signal-safe.
fn ignored_now() -> Option<u64> {
    let mut ignored = 0u64;
    for signal in 1..=64 {
        if handler(signal)? == libc::SIG_IGN as u64 {
            ignored |= 1 << (signal - 1);
        }
    }
    Some(ignored)
}

/// Records which signals this process's launcher left ignored. For an
/// executable's `.preinit_array` only, through
/// [`register_before_constructors!`](crate::register_before_constructors):
/// called anywhere later, it would record the dispositions of that moment.
/// The first record stands; a later call changes nothing.
///
/// # Safety
///
/// Call it only from an executable's `.preinit_array`, before any other thread
/// exists.
pub unsafe extern "C" fn record_launcher_signals() {
    let record = ignored_now().unwrap_or(UNREADABLE);
    let _ = LAUNCHER_IGNORED.compare_exchange(
        NOT_RECORDED,
        record,
        Ordering::Relaxed,
        Ordering::Relaxed,
    );
}

/// Puts [`launcher_signals::record_launcher_signals`] in this executable's
/// `.preinit_array`, so that it runs before every constructor of the program
/// and its libraries (see [`launcher_signals`]). Use it once, in an
/// executable crate or in a `#[cfg(test)]` item of a crate whose test binary
/// needs the record; never in a library that a shared object links, which
/// cannot have a `.preinit_array`.
///
/// [`launcher_signals`]: crate::launcher_signals
/// [`launcher_signals::record_launcher_signals`]: crate::launcher_signals::record_launcher_signals
#[macro_export]
macro_rules! register_before_constructors {
    () => {
        #[used]
        #[unsafe(link_section = ".preinit_array")]
        static REVERIE_PROCESS_RECORD_LAUNCHER_SIGNALS: unsafe extern "C" fn() =
            $crate::launcher_signals::record_launcher_signals;
    };
}

fn decode(record: u64) -> Result<u64, LauncherSignalsError> {
    match record {
        NOT_RECORDED => Err(LauncherSignalsError::NotRecorded),
        UNREADABLE => Err(LauncherSignalsError::Unreadable),
        ignored => Ok(ignored),
    }
}

/// The signals 1 to 64 this process's launcher left ignored, bit `n - 1` for
/// signal `n`, as recorded before the executable's constructors.
pub fn launcher_ignored_signals() -> Result<u64, LauncherSignalsError> {
    decode(LAUNCHER_IGNORED.load(Ordering::Relaxed))
}

/// The signals whose ignore in this process differs from the launcher's:
/// ignored here but not by the launcher, or the reverse. These are the ones
/// [`restore_launcher_dispositions`] changes.
pub fn signals_differing_from_launcher() -> Result<u64, LauncherSignalsError> {
    let launcher = launcher_ignored_signals()?;
    let now = ignored_now().ok_or(LauncherSignalsError::Unreadable)?;
    Ok(launcher ^ now)
}

/// Gives this process the launcher's disposition back for every signal whose
/// ignore differs from the launcher's ([`signals_differing_from_launcher`]):
/// `SIG_IGN` where the launcher ignored it, `SIG_DFL` where it did not. For a
/// child about to exec, where a handler becomes the default action anyway, so
/// that the program it starts sees what the launcher left, as on Linux.
/// Without a record it changes nothing (see the module documentation).
///
/// Async-signal-safe: no allocation and no lock, only `rt_sigaction`. Fails
/// with the kernel's error if it refuses a disposition.
///
/// # Safety
///
/// It changes this process's signal dispositions. Call it only in a child
/// about to exec, never in a process that relies on its own handlers or on a
/// signal it took over.
pub unsafe fn restore_launcher_dispositions() -> Result<(), Errno> {
    let Ok(launcher) = launcher_ignored_signals() else {
        return Ok(());
    };
    restore_to(launcher).map_err(|(_, errno)| errno)
}

/// Gives every signal whose ignore differs from `launcher` the launcher's
/// disposition. On a refusal, of a query or a setting, returns the signals it
/// had changed before it and the kernel's error. Async-signal-safe.
fn restore_to(launcher: u64) -> Result<(), (u64, Errno)> {
    let mut changed = 0u64;
    for signal in 1..=64 {
        if signal == libc::SIGKILL || signal == libc::SIGSTOP {
            continue;
        }
        let ignored =
            handler(signal).ok_or_else(|| (changed, Errno::last()))? == libc::SIG_IGN as u64;
        let launcher_ignored = launcher & (1 << (signal - 1)) != 0;
        if ignored != launcher_ignored {
            set_handler(
                signal,
                if launcher_ignored {
                    libc::SIG_IGN
                } else {
                    libc::SIG_DFL
                },
            )
            .map_err(|errno| (changed, errno))?;
            changed |= 1 << (signal - 1);
        }
    }
    Ok(())
}

/// Puts back this process's own action, saved in `own`, for every signal in
/// `changed`, attempting each even after one fails. Async-signal-safe.
fn reinstate(own: &[[u64; 4]; 64], changed: u64) -> Result<(), NotReinstated> {
    let mut failed = None::<NotReinstated>;
    for signal in 1..=64 {
        if changed & (1 << (signal - 1)) == 0 {
            continue;
        }
        // SAFETY: puts back the exact action this process had, read before
        // the change, in storage as large as the kernel's.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_rt_sigaction,
                libc::c_long::from(signal),
                own[(signal - 1) as usize].as_ptr(),
                std::ptr::null_mut::<u64>(),
                KERNEL_SIGSET_BYTES,
            )
        };
        if rc != 0 {
            let errno = Errno::last();
            let failure = failed.get_or_insert(NotReinstated { signals: 0, errno });
            failure.signals |= 1 << (signal - 1);
        }
    }
    failed.map_or(Ok(()), Err)
}

/// Makes `command` start its program with the launcher's dispositions
/// ([`restore_launcher_dispositions`]). The standard library resets SIGPIPE to
/// the default action in the child first; this runs after that, among the
/// `pre_exec` callbacks in the order they were added, so add it BEFORE any
/// callback that sets a disposition on purpose, and that callback's setting
/// stays.
///
/// Without a record it adds nothing, and `command` keeps the standard
/// library's behaviour. With one, the `pre_exec` callback makes the standard
/// library start the child with `fork` rather than `posix_spawn`.
pub fn with_launcher_dispositions(
    command: &mut std::process::Command,
) -> &mut std::process::Command {
    use std::os::unix::process::CommandExt;
    let Ok(launcher) = launcher_ignored_signals() else {
        return command;
    };
    // SAFETY: the callback runs in the child between fork and exec, and makes
    // only async-signal-safe calls.
    unsafe {
        command.pre_exec(move || {
            restore_to(launcher)
                .map_err(|(_, errno)| std::io::Error::from_raw_os_error(errno.into_raw()))
        })
    }
}

/// The signals whose actions an exec in place saves and gives back: 1 to 64
/// but SIGKILL and SIGSTOP, whose actions cannot change.
const SAVED: u64 = !((1 << (libc::SIGKILL - 1)) | (1 << (libc::SIGSTOP - 1)));

/// The number of threads in this process, from `/proc/self/status`.
fn thread_count() -> std::io::Result<u64> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    status
        .lines()
        .find_map(|line| line.strip_prefix("Threads:"))
        .and_then(|count| count.trim().parse().ok())
        .ok_or_else(|| std::io::Error::other("no Threads line"))
}

/// Runs `exec`, which replaces this process's image in place or returns,
/// with the launcher's dispositions ([`restore_launcher_dispositions`]). If
/// `exec` returns, the exec failed: this process then gets back the action it
/// had for every signal but SIGKILL and SIGSTOP, saved before anything
/// changed, including any action the closure itself changed, before this
/// returns `exec`'s result. Without a record it just runs `exec`.
///
/// It refuses by name, before changing anything, unless this process has
/// exactly one thread: another thread could otherwise see the launcher's
/// dispositions in place of this process's own.
///
/// Giving this process its own dispositions back can fail (a seccomp filter
/// the closure installed, for one). Then every saved signal is still
/// attempted, and [`ExecInPlaceError::NotReinstated`] names the signals that
/// did not get their own action back, with what `exec` returned. When the
/// launcher's dispositions could not all be set in the first place, the exec
/// does not run, and the signals changed before the refusal are given back
/// ([`ExecInPlaceError::Restore`]). It is never reported as success.
///
/// # Safety
///
/// `exec` must replace this process's image or return, and no thread may be
/// created while it runs.
pub unsafe fn exec_with_launcher_dispositions<T>(
    exec: impl FnOnce() -> T,
) -> Result<T, ExecInPlaceError<T>> {
    let Ok(launcher) = launcher_ignored_signals() else {
        return Ok(exec());
    };
    match thread_count() {
        Ok(1) => {}
        Ok(count) => return Err(ExecInPlaceError::MoreThanOneThread(count)),
        Err(error) => return Err(ExecInPlaceError::ThreadCount(error)),
    }
    let mut own = [[0u64; 4]; 64];
    for signal in 1..=64 {
        if SAVED & (1 << (signal - 1)) != 0 {
            own[(signal - 1) as usize] = action(signal).map_err(ExecInPlaceError::Kernel)?;
        }
    }
    if let Err((changed, errno)) = restore_to(launcher) {
        return Err(ExecInPlaceError::Restore {
            errno,
            reinstated: reinstate(&own, changed).err(),
        });
    }
    let result = exec();
    // The closure may have changed any disposition before its exec failed,
    // not only those the restore changed: give back every saved action.
    match reinstate(&own, SAVED) {
        Ok(()) => Ok(result),
        Err(failure) => Err(ExecInPlaceError::NotReinstated {
            exec: result,
            failure,
        }),
    }
}

#[cfg(test)]
crate::register_before_constructors!();

/// A test constructor that ignores SIGUSR2 when the environment asks it to,
/// so that a test can show the record precedes the executable's constructors.
#[cfg(test)]
extern "C" fn test_constructor_ignores_sigusr2_if_asked() {
    // SAFETY: before `main`, the environment is the initial one and no other
    // thread exists.
    let asked = unsafe { !libc::getenv(c"REVERIE_PROCESS_TEST_CONSTRUCTOR".as_ptr()).is_null() };
    if asked {
        let _ = set_handler(libc::SIGUSR2, libc::SIG_IGN);
    }
}

#[cfg(test)]
#[used]
#[unsafe(link_section = ".init_array.00050")]
static TEST_CONSTRUCTOR: extern "C" fn() = test_constructor_ignores_sigusr2_if_asked;

#[cfg(test)]
pub(crate) mod tests {
    use std::os::unix::process::CommandExt;

    use super::*;

    /// Set only in the fresh process a test starts for itself.
    const CHILD: &str = "REVERIE_PROCESS_LAUNCHER_SIGNALS_CHILD";
    /// The ignored signals the fresh process's launcher left it, in hex.
    const LAUNCHER: &str = "REVERIE_PROCESS_LAUNCHER_SIGNALS_LAUNCHER";

    pub(crate) fn bit(signal: i32) -> u64 {
        1 << (signal - 1)
    }

    /// In the test harness: runs `test` again in a fresh process whose launcher
    /// (this process) ignores `ignored` in it before exec, on top of what this
    /// process ignores (the standard library gives the child SIGPIPE's default
    /// first), with `env` set, passes it those launcher dispositions in
    /// [`LAUNCHER`], and returns `true` once it passed. In the fresh process
    /// returns `false`.
    pub(crate) fn in_fresh_process(
        test: &str,
        ignored: &'static [i32],
        env: &[(&str, &str)],
    ) -> bool {
        if std::env::var_os(CHILD).is_some() {
            return false;
        }
        let added = ignored.iter().fold(0, |set, &signal| set | bit(signal));
        let launcher = (ignored_now().unwrap() & !bit(libc::SIGPIPE)) | added;
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args([test, "--exact", "--test-threads=1", "--nocapture"])
            .env(CHILD, "1")
            .env(LAUNCHER, format!("{launcher:x}"))
            .envs(env.iter().copied())
            .stdin(std::process::Stdio::null());
        // SAFETY: async-signal-safe calls in the child about to exec.
        unsafe {
            command.pre_exec(move || {
                for &signal in ignored {
                    set_handler(signal, libc::SIG_IGN)
                        .map_err(|errno| std::io::Error::from_raw_os_error(errno.into_raw()))?;
                }
                Ok(())
            });
        }
        let output = command.output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("test result: ok. 1 passed;"),
            "{test} in its own process: {:?}\n{stdout}{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        true
    }

    /// In the fresh process: the ignored signals its launcher left it.
    pub(crate) fn launcher() -> u64 {
        u64::from_str_radix(&std::env::var(LAUNCHER).unwrap(), 16).unwrap()
    }

    /// The record is what the launcher left, taken before the executable's
    /// constructors: in a fresh process whose launcher ignored SIGUSR1, SIGCHLD,
    /// SIGPIPE and signal 33 before exec, on top of its own ignores, the record
    /// is exactly that, though Rust's runtime and the C library have changed
    /// SIGPIPE and 33 since.
    #[test]
    fn the_record_is_what_the_launcher_left() {
        let ignored = &[libc::SIGUSR1, libc::SIGCHLD, libc::SIGPIPE, 33];
        if in_fresh_process(
            "launcher_signals::tests::the_record_is_what_the_launcher_left",
            ignored,
            &[],
        ) {
            return;
        }
        assert_eq!(launcher_ignored_signals(), Ok(launcher()));
    }

    /// The record precedes Rust's runtime and every `.init_array` constructor
    /// of the executable: in a fresh process whose launcher left SIGPIPE and
    /// SIGUSR2 at their defaults, and whose test constructor (`.init_array`,
    /// priority 50) ignores SIGUSR2, the record has neither, while the process
    /// ignores both now; exactly those two differ.
    #[test]
    fn the_record_is_taken_before_constructors_and_rusts_runtime() {
        if in_fresh_process(
            "launcher_signals::tests::the_record_is_taken_before_constructors_and_rusts_runtime",
            &[],
            &[("REVERIE_PROCESS_TEST_CONSTRUCTOR", "1")],
        ) {
            return;
        }
        assert_eq!(launcher_ignored_signals(), Ok(launcher()));
        assert_eq!(launcher() & (bit(libc::SIGPIPE) | bit(libc::SIGUSR2)), 0);
        let now = ignored_now().unwrap();
        assert_ne!(now & bit(libc::SIGPIPE), 0);
        assert_ne!(now & bit(libc::SIGUSR2), 0);
        assert_eq!(
            signals_differing_from_launcher(),
            Ok(bit(libc::SIGPIPE) | bit(libc::SIGUSR2))
        );
    }

    /// A second record changes nothing: the first one stands.
    #[test]
    fn a_later_record_changes_nothing() {
        if in_fresh_process(
            "launcher_signals::tests::a_later_record_changes_nothing",
            &[],
            &[],
        ) {
            return;
        }
        let first = launcher_ignored_signals();
        set_handler(libc::SIGUSR1, libc::SIG_IGN).unwrap();
        // SAFETY: this fresh process runs one test thread.
        unsafe { record_launcher_signals() };
        assert_eq!(launcher_ignored_signals(), first);
        assert_eq!(first.unwrap() & bit(libc::SIGUSR1), 0);
    }

    /// A record never taken, or taken when the kernel refused, is refused by
    /// name; neither sentinel can be a real record, which never has SIGKILL.
    #[test]
    fn a_missing_record_is_refused_by_name() {
        assert_eq!(decode(NOT_RECORDED), Err(LauncherSignalsError::NotRecorded));
        assert_eq!(decode(UNREADABLE), Err(LauncherSignalsError::Unreadable));
        assert_ne!(NOT_RECORDED & bit(libc::SIGKILL), 0);
        assert_ne!(UNREADABLE & bit(libc::SIGKILL), 0);
        let real = bit(libc::SIGUSR1) | bit(libc::SIGPIPE);
        assert_eq!(decode(real), Ok(real));
    }

    /// A child about to exec gets the launcher's dispositions back. In a fresh
    /// process whose launcher ignored SIGCHLD and left SIGPIPE at its default,
    /// which takes SIGCHLD back to its default for its own waits while Rust's
    /// runtime ignores SIGPIPE, exactly those two differ; a forked child that
    /// restores them ignores exactly what the launcher left again.
    #[test]
    fn a_child_about_to_exec_gets_the_launchers_dispositions_back() {
        if in_fresh_process(
            "launcher_signals::tests::a_child_about_to_exec_gets_the_launchers_dispositions_back",
            &[libc::SIGCHLD],
            &[],
        ) {
            return;
        }
        set_handler(libc::SIGCHLD, libc::SIG_DFL).unwrap();
        assert_eq!(
            signals_differing_from_launcher(),
            Ok(bit(libc::SIGCHLD) | bit(libc::SIGPIPE))
        );
        let launcher = launcher();
        // SAFETY: the child makes only async-signal-safe calls, then _exit.
        let child = unsafe { libc::fork() };
        assert!(child >= 0, "{}", std::io::Error::last_os_error());
        if child == 0 {
            // SAFETY: this child execs nothing and exits at once.
            let code = match unsafe { restore_launcher_dispositions() } {
                Err(_) => 2,
                Ok(()) if ignored_now() == Some(launcher) => 0,
                Ok(()) => 1,
            };
            // SAFETY: ends the forked child without running the parent's
            // destructors.
            unsafe { libc::_exit(code) };
        }
        let mut status = 0;
        // SAFETY: waits for the child forked above; SIGCHLD is at its default.
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "restored child status {status:#x}"
        );
        assert_eq!(handler(libc::SIGCHLD), Some(libc::SIG_DFL as u64));
    }

    /// Writes one check's result to stderr with a raw write, so that a forked
    /// child of a threaded process can report without taking a lock.
    fn report(check: &[u8], ok: bool) -> bool {
        let verdict: &[u8] = if ok { b": ok\n" } else { b": FAILED\n" };
        for part in [b"exec-in-place check: ".as_slice(), check, verdict] {
            // SAFETY: writes bytes this function borrows to the standard error.
            unsafe { libc::write(libc::STDERR_FILENO, part.as_ptr().cast(), part.len()) };
        }
        ok
    }

    /// An exec in place runs with the launcher's dispositions, and a failed one
    /// gives this process its own back. In a fresh process whose launcher
    /// ignored SIGCHLD, and which took SIGCHLD over, a forked child (single
    /// threaded, as an exec in place requires; the test harness itself runs a
    /// second thread) runs an exec that fails: while it runs, the process
    /// ignores exactly what the launcher left and execv returns -1; afterwards
    /// its own dispositions are back, SIGCHLD at its default and SIGPIPE
    /// ignored. The child reports each check on stderr and fails by status.
    #[test]
    fn a_failed_exec_in_place_gives_this_process_its_own_dispositions_back() {
        if in_fresh_process(
            "launcher_signals::tests::a_failed_exec_in_place_gives_this_process_its_own_dispositions_back",
            &[libc::SIGCHLD],
            &[],
        ) {
            return;
        }
        set_handler(libc::SIGCHLD, libc::SIG_DFL).unwrap();
        let launcher = launcher();
        let before = ignored_now();
        let argv = [std::ptr::null::<libc::c_char>()];
        // SAFETY: glibc's fork leaves the child's allocator usable; the child
        // exits without returning.
        let child = unsafe { libc::fork() };
        assert!(child >= 0, "{}", std::io::Error::last_os_error());
        if child == 0 {
            // SAFETY: this forked child is single-threaded; the exec fails.
            let during = unsafe {
                exec_with_launcher_dispositions(|| {
                    let seen = ignored_now();
                    // SAFETY: a program that does not exist, so it returns -1.
                    let rc = libc::execv(c"/nonexistent/program".as_ptr(), argv.as_ptr());
                    (seen, rc)
                })
            };
            let mut ok = report(b"it ran in a single-threaded process", during.is_ok());
            if let Ok((seen, rc)) = during {
                ok &= report(
                    b"during the exec, exactly the launcher's ignores",
                    seen == Some(launcher),
                );
                ok &= report(b"the exec failed with -1", rc == -1);
            }
            ok &= report(
                b"after it, this process's own ignores are back",
                ignored_now() == before,
            );
            ok &= report(
                b"after it, SIGCHLD is at its default",
                handler(libc::SIGCHLD) == Some(libc::SIG_DFL as u64),
            );
            ok &= report(
                b"after it, SIGPIPE is ignored as before",
                before.is_some_and(|set| set & bit(libc::SIGPIPE) != 0),
            );
            // SAFETY: ends the forked child without running the parent's
            // destructors.
            unsafe { libc::_exit(if ok { 0 } else { 1 }) };
        }
        let mut status = 0;
        // SAFETY: waits for the child forked above; SIGCHLD is at its default.
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "the exec-in-place child failed a check (see its exec-in-place check lines): status {status:#x}"
        );
    }

    /// Installs, in this process, a seccomp filter that makes `rt_sigaction`
    /// fail with EPERM when it would SET `signal`'s action (queries still
    /// work). Needs no privilege after `PR_SET_NO_NEW_PRIVS`.
    fn deny_setting(signal: i32) -> bool {
        const LD_ABS_W: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
        const JEQ_K: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
        const RET_K: u16 = 0x06; // BPF_RET | BPF_K
        const ALLOW: u32 = 0x7fff_0000; // SECCOMP_RET_ALLOW
        let deny = 0x0005_0000 | libc::EPERM as u32; // SECCOMP_RET_ERRNO | EPERM
        let op = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
        let program = [
            op(LD_ABS_W, 0, 0, 0),                          // nr
            op(JEQ_K, 0, 6, libc::SYS_rt_sigaction as u32), // not rt_sigaction: allow
            op(LD_ABS_W, 0, 0, 16),                         // args[0], low word
            op(JEQ_K, 0, 4, signal as u32),                 // another signal: allow
            op(LD_ABS_W, 0, 0, 24),                         // args[1] (act), low word
            op(JEQ_K, 0, 3, 0),                             // non-null: deny
            op(LD_ABS_W, 0, 0, 28),                         // args[1], high word
            op(JEQ_K, 0, 1, 0),                             // null: allow, else deny
            op(RET_K, 0, 0, ALLOW),
            op(RET_K, 0, 0, deny),
        ];
        let filter = libc::sock_fprog {
            len: program.len() as u16,
            filter: program.as_ptr().cast_mut(),
        };
        // SAFETY: prctl calls with a filter that lives across the call.
        unsafe {
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
                && libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &filter) == 0
        }
    }

    /// Runs `check` in a forked, single-threaded child of this fresh process
    /// and asserts that it passed; the child reports each check on stderr.
    fn in_forked_child(check: impl FnOnce() -> bool) {
        // SAFETY: glibc's fork leaves the child's allocator usable; the child
        // exits without returning.
        let child = unsafe { libc::fork() };
        assert!(child >= 0, "{}", std::io::Error::last_os_error());
        if child == 0 {
            let ok = check();
            // SAFETY: ends the forked child without running the parent's
            // destructors.
            unsafe { libc::_exit(if ok { 0 } else { 1 }) };
        }
        let mut status = 0;
        // SAFETY: waits for the child forked above; SIGCHLD is at its default.
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "the forked child failed a check (see its exec-in-place check lines): status {status:#x}"
        );
    }

    /// A reinstatement the kernel refuses after a failed exec in place is
    /// reported, never as success, and every signal after the refused one is
    /// still given back. In a fresh process whose launcher ignored SIGCHLD,
    /// and which took SIGCHLD over (so SIGPIPE, 13, and SIGCHLD, 17, differ):
    /// the exec's closure installs a filter that refuses to set SIGPIPE, then
    /// returns; the result names only SIGPIPE, with EPERM, and keeps what the
    /// closure returned; SIGPIPE keeps the launcher's default; SIGCHLD, given
    /// back after the refusal, is at this process's default again; and every
    /// other signal's ignore is this process's own.
    #[test]
    fn a_refused_reinstatement_after_an_exec_in_place_is_reported() {
        if in_fresh_process(
            "launcher_signals::tests::a_refused_reinstatement_after_an_exec_in_place_is_reported",
            &[libc::SIGCHLD],
            &[],
        ) {
            return;
        }
        set_handler(libc::SIGCHLD, libc::SIG_DFL).unwrap();
        let before = ignored_now();
        in_forked_child(|| {
            // SAFETY: this forked child is single-threaded; the closure only
            // installs a filter and returns.
            let result = unsafe { exec_with_launcher_dispositions(|| deny_setting(libc::SIGPIPE)) };
            let named = matches!(
                result,
                Err(ExecInPlaceError::NotReinstated {
                    exec: true,
                    failure: NotReinstated { signals, errno },
                }) if signals == bit(libc::SIGPIPE) && errno == Errno::EPERM
            );
            let mut ok = report(
                b"the refused reinstatement is reported, naming only SIGPIPE and EPERM, with the closure's result",
                named,
            );
            ok &= report(
                b"SIGPIPE keeps the launcher's default",
                handler(libc::SIGPIPE) == Some(libc::SIG_DFL as u64),
            );
            ok &= report(
                b"SIGCHLD, given back after the refusal, is at this process's default",
                handler(libc::SIGCHLD) == Some(libc::SIG_DFL as u64),
            );
            ok &= report(
                b"every other signal's ignore is this process's own",
                ignored_now()
                    .zip(before)
                    .is_some_and(|(now, before)| now == before & !bit(libc::SIGPIPE)),
            );
            ok
        });
    }

    /// When the launcher's dispositions cannot all be set, the exec does not
    /// run, the signals already changed get this process's dispositions back,
    /// and the error says so. In a fresh process whose launcher ignored
    /// SIGCHLD, and which took SIGCHLD over: with a filter that refuses to set
    /// SIGCHLD in place before the call, SIGPIPE (signal 13) is set first and
    /// SIGCHLD (17) is refused; the closure never runs, the error is `Restore`
    /// with EPERM and nothing left unreinstated, and both signals have this
    /// process's dispositions.
    #[test]
    fn a_refused_restore_before_an_exec_in_place_rolls_back_and_is_reported() {
        if in_fresh_process(
            "launcher_signals::tests::a_refused_restore_before_an_exec_in_place_rolls_back_and_is_reported",
            &[libc::SIGCHLD],
            &[],
        ) {
            return;
        }
        set_handler(libc::SIGCHLD, libc::SIG_DFL).unwrap();
        in_forked_child(|| {
            let mut ok = report(b"the filter is installed", deny_setting(libc::SIGCHLD));
            let mut ran = false;
            // SAFETY: this forked child is single-threaded.
            let result = unsafe { exec_with_launcher_dispositions(|| ran = true) };
            ok &= report(b"the exec did not run", !ran);
            ok &= report(
                b"the error is Restore with EPERM, and everything changed was given back",
                matches!(
                    result,
                    Err(ExecInPlaceError::Restore { errno, reinstated: None }) if errno == Errno::EPERM
                ),
            );
            ok &= report(
                b"SIGPIPE has this process's ignore again",
                handler(libc::SIGPIPE) == Some(libc::SIG_IGN as u64),
            );
            ok &= report(
                b"SIGCHLD has this process's default",
                handler(libc::SIGCHLD) == Some(libc::SIG_DFL as u64),
            );
            ok
        });
    }

    /// Every action an exec in place saved comes back after a failed exec,
    /// not only those the restore changed. In a fresh process that first sets
    /// SIGPIPE back to the launcher's default, so that no ignore differs from
    /// the launcher's and the restore changes nothing, a forked child's closure
    /// flips SIGUSR1, which matched the launcher, runs an exec that fails and
    /// returns its error: the result is that error, SIGUSR1 has this process's
    /// own disposition back, and every saved action reads as before.
    #[test]
    fn a_failed_exec_in_place_gives_back_an_action_its_closure_changed() {
        if in_fresh_process(
            "launcher_signals::tests::a_failed_exec_in_place_gives_back_an_action_its_closure_changed",
            &[],
            &[],
        ) {
            return;
        }
        set_handler(libc::SIGPIPE, libc::SIG_DFL).unwrap();
        assert_eq!(signals_differing_from_launcher(), Ok(0));
        let own_usr1 = handler(libc::SIGUSR1).unwrap();
        let flipped = if own_usr1 == libc::SIG_IGN as u64 {
            libc::SIG_DFL
        } else {
            libc::SIG_IGN
        };
        let argv = [std::ptr::null::<libc::c_char>()];
        in_forked_child(|| {
            let actions = || -> Vec<Option<[u64; 4]>> {
                (1..=64)
                    .filter(|&signal| signal != libc::SIGKILL && signal != libc::SIGSTOP)
                    .map(|signal| action(signal).ok())
                    .collect()
            };
            let before = actions();
            // SAFETY: this forked child is single-threaded; the exec fails.
            let result = unsafe {
                exec_with_launcher_dispositions(|| {
                    let differing = signals_differing_from_launcher();
                    let flipped_usr1 = set_handler(libc::SIGUSR1, flipped).is_ok();
                    // SAFETY: a program that does not exist, so it returns -1.
                    let rc = libc::execv(c"/nonexistent/program".as_ptr(), argv.as_ptr());
                    (differing, flipped_usr1, rc, std::io::Error::last_os_error())
                })
            }
            // As Hermit's dispatch does with a refusal.
            .map_err(std::io::Error::other);
            let mut ok = report(b"it returned the closure's result", result.is_ok());
            if let Ok((differing, flipped_usr1, rc, error)) = &result {
                ok &= report(
                    b"during the exec, nothing differed from the launcher",
                    *differing == Ok(0),
                );
                ok &= report(b"the closure flipped SIGUSR1", *flipped_usr1);
                ok &= report(
                    b"the exec failed with -1 and ENOENT",
                    *rc == -1 && error.raw_os_error() == Some(libc::ENOENT),
                );
            }
            ok &= report(
                b"SIGUSR1 has this process's own disposition back",
                handler(libc::SIGUSR1) == Some(own_usr1),
            );
            ok &= report(b"every saved action reads as before", actions() == before);
            ok
        });
    }

    /// An exec in place refuses by name, before changing anything, while a
    /// second thread exists.
    #[test]
    fn an_exec_in_place_refuses_with_a_second_thread() {
        let (stop, wait) = std::sync::mpsc::channel::<()>();
        let thread = std::thread::spawn(move || wait.recv());
        let before = ignored_now();
        // SAFETY: the exec closure is never run: the refusal comes first.
        let result = unsafe { exec_with_launcher_dispositions::<()>(|| unreachable!()) };
        stop.send(()).unwrap();
        thread.join().unwrap().unwrap();
        let error = result.unwrap_err();
        assert!(
            matches!(error, ExecInPlaceError::MoreThanOneThread(count) if count >= 2),
            "{error}"
        );
        assert_eq!(ignored_now(), before);
    }

    /// A program a `Command` of this crate execs starts with the launcher's
    /// dispositions; a child that runs a closure in this image keeps this
    /// process's. In a fresh process whose launcher ignored SIGCHLD, and which
    /// took SIGCHLD over: the exec'd program's SigIgn is the launcher's; the
    /// closure's child does not ignore SIGCHLD.
    #[tokio::test]
    async fn an_exec_gets_the_launchers_dispositions_and_a_closure_child_does_not() {
        if in_fresh_process(
            "launcher_signals::tests::an_exec_gets_the_launchers_dispositions_and_a_closure_child_does_not",
            &[libc::SIGCHLD],
            &[],
        ) {
            return;
        }
        set_handler(libc::SIGCHLD, libc::SIG_DFL).unwrap();
        let output = crate::Command::new("/bin/grep")
            .args(["^SigIgn:", "/proc/self/status"])
            .output()
            .await
            .unwrap();
        let line = String::from_utf8(output.stdout).unwrap();
        let sigign = u64::from_str_radix(line.trim_start_matches("SigIgn:").trim(), 16).unwrap();
        assert_eq!(sigign, launcher(), "{line}");
        let closure = crate::Container::new().run(ignored_now).unwrap();
        assert_eq!(closure.map(|set| set & bit(libc::SIGCHLD)), Some(0));
    }
}
