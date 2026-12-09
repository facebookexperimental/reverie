/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! A drop-in replacement for `std::process::Command` that provides the ability
//! to set up namespaces, a seccomp filter, and more.

#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]
#![cfg(target_os = "linux")]
#![cfg_attr(feature = "nightly", feature(internal_output_capture))]

mod builder;
mod child;
mod clone;
mod container;
mod env;
mod error;
mod exit_status;
mod fd;
mod id_map;
#[doc(hidden)]
pub mod launch_window;
mod mount;
mod namespace;
mod net;
mod pid;
mod pinned_mount;
mod pty;
pub mod sanitizer;
pub mod seccomp;
mod spawn;
mod stdio;
mod util;

use std::ffi::CString;
use std::io;

pub use child::Child;
pub use child::Output;
pub use clone::CHILD_STACK_SIZE;
pub use container::ChildCleanupObservation;
pub use container::ChildParentResourceStartContext;
pub use container::ChildStartContext;
pub use container::Container;
pub use container::DeferredContainerRun;
pub use container::LinuxMonotonicDeadline;
pub use container::MAX_STARTUP_FDS;
pub use container::OwnedContainerCleanup;
pub use container::OwnedDecodeFailure;
pub use container::OwnedDeferredContainerRun;
pub use container::OwnedFinalization;
pub use container::OwnedFinalize;
pub use container::OwnedReapedResult;
pub use container::OwnedRunFailure;
pub use container::ParentResourcePublication;
pub use container::ParentResourceStartContext;
pub use container::ParentResourceStartupFailure;
pub use container::ParentResourceStartupPhase;
pub use container::ParentResourceStartupResult;
pub use container::ParentStartContext;
pub use container::RunError;
pub use container::StartupError;
pub use container::StartupOwnedFailure;
pub use container::StartupRunError;
pub use container::lock_mounts_of_current_process;
pub use error::Context;
pub use error::Error;
pub use error::MountFailure;
pub use exit_status::ExitStatus;
pub use mount::Bind;
pub use mount::Mount;
pub use mount::MountFlags;
pub use mount::MountParseError;
pub use namespace::Namespace;
// Re-export Signal since it is used by `Child::signal`.
pub use nix::sys::signal::Signal;
pub use pid::Pid;
pub use pinned_mount::PinnedMountSource;
pub use pty::Pty;
pub use pty::PtyChild;
pub use stdio::ChildStderr;
pub use stdio::ChildStdin;
pub use stdio::ChildStdout;
pub use stdio::ParentStdio;
pub use stdio::PreparedStdio;
pub use stdio::Stdio;
use syscalls::Errno;

/// Trusted terminal execution entry using the command's exact prepared vectors.
///
/// Successful kernel exec never returns. An entry must also terminate through
/// its own admitted gate on failure; it cannot return into the ordinary spawn
/// error path after publishing an inherited filter.
pub type TerminalExecve = unsafe extern "C" fn(
    *const libc::c_char,
    *const *const libc::c_char,
    *const *const libc::c_char,
) -> !;

/// A builder for spawning a process.
// See the builder.rs for documentation of each field.
pub struct Command {
    program: CString,
    args: util::CStringArray,
    pre_exec: Vec<Box<dyn FnMut() -> Result<(), Errno> + Send + Sync>>,
    terminal_execve: Option<TerminalExecve>,
    container: Container,
    /// The process ID the child is to get, if the caller chose one
    /// ([`Command::pid`]).
    pid: Option<Pid>,
}

impl Command {
    /// Converts [`std::process::Command`] into [`Command`]. Note that this is a
    /// very basic and *lossy* conversion.
    ///
    /// This only preserves the
    ///  - program path,
    ///  - arguments,
    ///  - environment variables,
    ///  - and working directory.
    ///
    /// # Caveats
    ///
    /// Since [`std::process::Command`] is rather opaque and doesn't provide
    /// access to all fields, this will *not* preserve:
    ///  - stdio handles,
    ///  - `env_clear`,
    ///  - any `pre_exec` callbacks,
    ///  - `arg0` (if not the same as `program`),
    ///  - `uid`, `gid`, or `groups`.
    pub fn from_std_lossy(cmd: &std::process::Command) -> Command {
        let mut result = Command::new(cmd.get_program());
        result.args(cmd.get_args());

        for (key, value) in cmd.get_envs() {
            match value {
                Some(value) => result.env(key, value),
                None => result.env_remove(key),
            };
        }

        if let Some(dir) = cmd.get_current_dir() {
            result.current_dir(dir);
        }

        result
    }

    /// Converts this command to [`std::process::Command`].
    ///
    /// This fails if the command contains container configuration that cannot
    /// be represented by [`std::process::Command`], rather than silently
    /// discarding that configuration. This includes namespaces, mounts,
    /// seccomp filters, pseudoterminals, CPU affinity, and a requested process
    /// ID.
    pub fn try_into_std(self) -> io::Result<std::process::Command> {
        let mut blockers = self.container.std_conversion_blockers();
        if self.pid.is_some() {
            blockers.push("a requested process ID");
        }
        if self.terminal_execve.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot convert a command with a terminal execution entry",
            ));
        }
        if !blockers.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "cannot convert to std::process::Command without losing: {}",
                    blockers.join(", ")
                ),
            ));
        }

        Ok(self.into_std())
    }

    /// Converts this command to [`std::process::Command`], refusing to discard
    /// any container configuration.
    ///
    /// This compatibility shim preserves the former return type for callers
    /// whose commands are representable. It panics instead of silently losing
    /// unsupported configuration. New callers should use [`Self::try_into_std`]
    /// to handle that refusal explicitly.
    pub fn into_std_lossy(self) -> std::process::Command {
        self.try_into_std().unwrap_or_else(|error| {
            panic!("Command::into_std_lossy refused unsupported configuration: {error}")
        })
    }

    fn into_std(self) -> std::process::Command {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        // Keep this exhaustive: adding Command state must fail to compile until
        // the standard-command conversion explicitly preserves or refuses it.
        let Self {
            program,
            args,
            pre_exec,
            terminal_execve,
            container,
            pid,
        } = self;

        assert!(
            pid.is_none(),
            "a requested process ID requires the native command owner"
        );

        assert!(
            terminal_execve.is_none(),
            "terminal entry requires the native command owner"
        );
        let mut result = std::process::Command::new(OsStr::from_bytes(program.to_bytes()));
        result.args(
            args.iter()
                .skip(1)
                .map(|arg| OsStr::from_bytes(arg.to_bytes())),
        );

        if container.env.is_cleared() {
            result.env_clear();
        }

        for (key, value) in container.get_envs() {
            match value {
                Some(value) => result.env(key, value),
                None => result.env_remove(key),
            };
        }

        if let Some(dir) = container.get_current_dir() {
            result.current_dir(dir);
        }

        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;

            result.arg0(OsStr::from_bytes(args.get(0).to_bytes()));

            for mut f in pre_exec {
                unsafe {
                    result.pre_exec(move || f().map_err(Into::into));
                }
            }
        }

        result.stdin(container.stdin);
        result.stdout(container.stdout);
        result.stderr(container.stderr);

        result
    }
}

/// Names the unit test that a fresh single-test process was started to run; it
/// is set only in that process, never in the libtest harness process.
#[cfg(test)]
pub(crate) const ISOLATED_TEST_MARKER: &str = "REVERIE_PROCESS_ISOLATED_TEST";

/// Runs the calling unit test in a fresh single-test process.
///
/// Returns `true` in the libtest harness process, after the fresh process has
/// run the test body and passed; the caller must then return without running
/// the body itself. Returns `false` inside the fresh process, where the caller
/// runs the body. Use it as the first statement of every test that creates a
/// child process:
///
/// ```ignore
/// if crate::test_runs_in_own_process() {
///     return;
/// }
/// ```
///
/// The children these tests create are made with a raw `clone` that shares
/// neither the file-descriptor table nor glibc's `atfork` handlers, and most of
/// them never `execve`. Such a child therefore receives a copy of every
/// descriptor open anywhere in the process that runs the test, including the
/// pipe ends and pidfds of tests running on other libtest threads, and a copy
/// of every userspace lock another thread held at the instant of the clone.
/// That is why the `Container` entry points require a single-threaded caller.
/// The multi-threaded libtest harness breaks that requirement: another test's
/// child can hold this test's pipe ends open (so a closed reader raises no
/// `SIGPIPE` and a drain to end-of-file waits forever), a startup child counts
/// another test's pidfd, a closed descriptor number is reused by another
/// thread, and a panicking child can block forever on an allocator lock that
/// one of libtest's own threads held at the clone. A mutex around the tests
/// cannot stop libtest's own threads from allocating. The fresh process runs
/// with `--test-threads=1`, where the only other thread is libtest's main
/// thread blocked in a channel receive, which is the documented
/// single-threaded setting.
#[cfg(test)]
#[must_use]
pub(crate) fn test_runs_in_own_process() -> bool {
    let thread = std::thread::current();
    let name = thread
        .name()
        .expect("libtest names each test thread after its test")
        .to_owned();
    if let Some(marker) = std::env::var_os(ISOLATED_TEST_MARKER) {
        assert_eq!(
            marker.to_str(),
            Some(name.as_str()),
            "the isolated test process ran a test other than the one it was started for"
        );
        return false;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([name.as_str(), "--exact", "--test-threads=1", "--nocapture"])
        .env(ISOLATED_TEST_MARKER, &name)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    print!("{stdout}");
    eprint!("{}", String::from_utf8_lossy(&output.stderr));
    assert!(
        output.status.success(),
        "the isolated process for {name} failed: {:?}",
        output.status
    );
    assert!(
        stdout.contains("test result: ok. 1 passed; 0 failed;"),
        "the isolated process for {name} did not run exactly that one test"
    );
    true
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::Path;
    use std::str::from_utf8;

    use super::*;
    use crate::ExitStatus;

    #[tokio::test]
    async fn spawn() {
        if crate::test_runs_in_own_process() {
            return;
        }
        assert_eq!(
            Command::new("true").spawn().unwrap().wait().await.unwrap(),
            ExitStatus::Exited(0)
        );

        assert_eq!(
            Command::new("false").spawn().unwrap().wait().await.unwrap(),
            ExitStatus::Exited(1)
        );
    }

    #[test]
    fn wait_blocking() {
        if crate::test_runs_in_own_process() {
            return;
        }
        assert_eq!(
            Command::new("true")
                .spawn()
                .unwrap()
                .wait_blocking()
                .unwrap(),
            ExitStatus::Exited(0)
        );

        assert_eq!(
            Command::new("false")
                .spawn()
                .unwrap()
                .wait_blocking()
                .unwrap(),
            ExitStatus::Exited(1)
        );
    }

    #[tokio::test]
    async fn spawn_fail() {
        if crate::test_runs_in_own_process() {
            return;
        }
        assert_eq!(
            Command::new("/iprobablydonotexist").spawn().unwrap_err(),
            Error::new(Errno::ENOENT, Context::Exec)
        );
    }

    /// A child spawned with a requested PID has exactly that PID, as its own
    /// `$$` shows, and can have it again once reaped; the kernel's refusals
    /// reach the caller unchanged. Run as the init of a new user and PID
    /// namespace, where this test may choose PIDs without privilege on the
    /// host; and in a new user namespace alone, whose PID namespace (the
    /// host's) it has no capability over, where the kernel answers `EPERM`.
    #[test]
    fn spawn_with_requested_pid() {
        if crate::test_runs_in_own_process() {
            return;
        }
        let outcomes = Container::new()
            .unshare(Namespace::USER | Namespace::PID)
            .run(|| {
                let spawn = |pid: libc::pid_t, unshare: Namespace| {
                    let mut command = Command::new("/bin/sh");
                    command
                        .arg("-c")
                        .arg(format!("[ $$ -eq {pid} ]"))
                        .unshare(unshare)
                        .pid(Pid::from_raw(pid));
                    let mut child = command.spawn()?;
                    let status = child.wait_blocking().map_err(|_| Errno::ECHILD)?;
                    Ok::<_, Error>((child.id().as_raw(), status == ExitStatus::Exited(0)))
                };
                let pid_max: libc::pid_t = fs::read_to_string("/proc/sys/kernel/pid_max")
                    .unwrap()
                    .trim()
                    .parse()
                    .unwrap();
                [
                    spawn(4242, Namespace::empty()),
                    spawn(4242, Namespace::empty()),
                    // This test's own process holds PID 1 here.
                    spawn(1, Namespace::empty()),
                    spawn(pid_max, Namespace::empty()),
                    spawn(4243, Namespace::UTS),
                ]
            })
            .unwrap();
        assert_eq!(
            outcomes,
            [
                Ok((4242, true)),
                Ok((4242, true)),
                Err(Error::new(Errno::EEXIST, Context::Clone)),
                Err(Error::new(Errno::EINVAL, Context::Clone)),
                Err(Error::new(Errno::EINVAL, Context::Clone)),
            ]
        );

        let unprivileged = Container::new()
            .unshare(Namespace::USER)
            .map_root()
            .run(|| {
                Command::new("/bin/true")
                    .pid(Pid::from_raw(4244))
                    .spawn()
                    .map(|child| child.id().as_raw())
            })
            .unwrap();
        assert_eq!(unprivileged, Err(Error::new(Errno::EPERM, Context::Clone)));
    }

    #[tokio::test]
    async fn double_wait() {
        if crate::test_runs_in_own_process() {
            return;
        }
        let mut child = Command::new("true").spawn().unwrap();
        assert_eq!(child.wait().await.unwrap(), ExitStatus::Exited(0));
        assert_eq!(child.wait().await.unwrap(), ExitStatus::Exited(0));
    }

    #[tokio::test]
    async fn output() {
        if crate::test_runs_in_own_process() {
            return;
        }
        let output = Command::new("echo")
            .arg("foo")
            .arg("bar")
            .output()
            .await
            .unwrap();
        assert_eq!(output.stdout, b"foo bar\n");
        assert_eq!(output.stderr, b"");
        assert_eq!(output.status, ExitStatus::Exited(0));
    }

    fn parse_proc_status(stdout: &[u8]) -> BTreeMap<&str, &str> {
        from_utf8(stdout)
            .unwrap()
            .trim_end()
            .split('\n')
            .map(|line| {
                let (first, second) = line.split_once(':').unwrap();
                (first, second.trim())
            })
            .collect()
    }

    #[tokio::test]
    async fn uid_namespace() {
        if crate::test_runs_in_own_process() {
            return;
        }
        let output = Command::new("cat")
            .arg("/proc/self/status")
            .map_root()
            .output()
            .await
            .unwrap();
        assert_eq!(output.status, ExitStatus::Exited(0));

        let proc_status = parse_proc_status(&output.stdout);

        // We should be root user inside of the container.
        assert_eq!(proc_status["Uid"], "0\t0\t0\t0");
    }

    #[tokio::test]
    async fn pid_namespace() {
        if crate::test_runs_in_own_process() {
            return;
        }
        let output = Command::new("cat")
            .arg("/proc/self/status")
            .map_root()
            .unshare(Namespace::PID)
            .output()
            .await
            .unwrap();
        assert_eq!(output.status, ExitStatus::Exited(0));

        let proc_status = parse_proc_status(&output.stdout);

        assert_eq!(proc_status["NSpid"].split('\t').nth(1), Some("1"),);

        // Note that, since we haven't mounted a fresh /proc into the container,
        // the child still sees what the parent sees and so the PID will *not*
        // be 1.
        assert_ne!(proc_status["Pid"], "1");
    }

    #[tokio::test]
    async fn mount_proc() {
        if crate::test_runs_in_own_process() {
            return;
        }
        let output = Command::new("cat")
            .arg("/proc/self/status")
            .map_root()
            .unshare(Namespace::PID)
            .mount(Mount::proc())
            .output()
            .await
            .unwrap();
        assert_eq!(output.status, ExitStatus::Exited(0));

        let proc_status = parse_proc_status(&output.stdout);

        // With /proc mounted, the child really believes it is the root process.
        assert_eq!(proc_status["NSpid"], "1");
        assert_eq!(proc_status["Pid"], "1");
    }

    #[tokio::test]
    async fn mount_proc_with_readonly_fallback() {
        if crate::test_runs_in_own_process() {
            return;
        }
        let proc = tempfile::tempdir().unwrap();
        let proc_path = proc.path().to_str().unwrap();
        let output = Command::new("sh")
            .arg("-c")
            .arg(
                "cat \"$REVERIE_PROC_PATH/mounts\"; echo __STATUS__; \
                 exec cat \"$REVERIE_PROC_PATH/self/status\"",
            )
            .env("REVERIE_PROC_PATH", proc_path)
            .map_root()
            .unshare(Namespace::PID)
            .mount(
                Mount::new(proc.path())
                    .fstype("proc")
                    .allow_readonly_fallback(),
            )
            .output()
            .await
            .unwrap();
        assert_eq!(output.status, ExitStatus::Exited(0));

        let stdout = from_utf8(&output.stdout).unwrap();
        let (mounts, status) = stdout.split_once("__STATUS__\n").unwrap();
        let proc_options = mounts
            .lines()
            .find_map(|line| {
                let mut fields = line.split_whitespace();
                let _source = fields.next()?;
                let target = fields.next()?;
                let fstype = fields.next()?;
                let options = fields.next()?;
                (target == proc_path && fstype == "proc").then_some(options)
            })
            .unwrap();
        assert!(
            proc_options
                .split(',')
                .any(|option| option == "ro" || option == "rw")
        );
        println!("nested_proc_options={proc_options}");

        let proc_status = parse_proc_status(status.as_bytes());
        assert_eq!(proc_status["NSpid"], "1");
        assert_eq!(proc_status["Pid"], "1");
    }

    /// Records the sysfs test's environment skip with Reverie's named,
    /// counted marker (`scripts/libtest-counts.rs` harvests these lines
    /// from test output and JUnit reports).
    fn record_sysfs_skip(reason: &str) {
        println!("REVERIE_SKIP: mount_sysfs_with_readonly_fallback: {reason}");
    }

    #[test]
    fn mount_sysfs_with_readonly_fallback() {
        const STAGE: &str = "REVERIE_SYSFS_FALLBACK_STAGE";
        if std::env::var_os(STAGE).is_none() {
            if crate::test_runs_in_own_process() {
                return;
            }
            // Outer stage: re-exec only this test under an outer user
            // namespace. The inner stage below makes that namespace's
            // /sys read-only, then asks for a fresh container sysfs.
            let name = std::thread::current()
                .name()
                .expect("libtest names each test thread after its test")
                .to_owned();
            let output = std::process::Command::new("unshare")
                .args([
                    "--user",
                    "--map-root-user",
                    "--mount",
                    "--propagation",
                    "private",
                ])
                .arg(std::env::current_exe().unwrap())
                .args([name.as_str(), "--exact", "--test-threads=1", "--nocapture"])
                .env(STAGE, "inner")
                .env("LC_ALL", "C")
                .stdin(std::process::Stdio::null())
                .output();
            let output = match output {
                Ok(output) => output,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    record_sysfs_skip("no unshare binary");
                    return;
                }
                Err(error) => panic!("spawning unshare failed: {error}"),
            };
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            print!("{stdout}");
            eprint!("{stderr}");
            if !output.status.success()
                && stderr.lines().next().is_some_and(|line| {
                    line.starts_with("unshare: unshare failed: ")
                        && (line.ends_with("Operation not permitted")
                            || line.ends_with("Permission denied"))
                })
            {
                record_sysfs_skip("unprivileged user namespaces are denied here");
                return;
            }
            assert!(
                output.status.success(),
                "outer user-namespace stage failed: {:?}",
                output.status
            );
            assert!(
                stdout.contains("nested_sysfs_options[open parent]=")
                    && stdout.contains("nested_sysfs_options[masked parent]="),
                "inner stage did not report both sysfs options: {stdout}"
            );
            return;
        }

        // Inner stage: root in the outer user namespace. Pin the host
        // /sys read-only (this vfsmount only; the tree is private),
        // prove it took, then require a container fresh sysfs to start.
        assert_eq!(
            unsafe { libc::geteuid() },
            0,
            "inner stage must run as mapped root in the outer namespace"
        );
        let inner_netns = fs::read_link("/proc/self/ns/net")
            .unwrap_or_else(|error| panic!("inner stage network namespace is unreadable: {error}"))
            .to_string_lossy()
            .into_owned();
        println!("inner_stage_netns={inner_netns}");
        fn guest_sysfs_and_net(
            stage: &str,
            row: String,
            net: Vec<String>,
            guest_netns: &str,
            oracle_net: &[String],
            oracle_netns: &str,
            inner_netns: &str,
        ) {
            println!("selected_sysfs_row[{stage}]={row}");
            println!(
                "netns[{stage}] inner_stage={inner_netns} oracle={oracle_netns} guest={guest_netns}"
            );
            assert_ne!(
                oracle_netns, inner_netns,
                "{stage}: native oracle must run in a fresh network namespace"
            );
            assert_ne!(
                guest_netns, inner_netns,
                "{stage}: guest must run in a fresh network namespace"
            );
            let mut fields = row.split_whitespace();
            let _source = fields.next().unwrap();
            let _target = fields.next().unwrap();
            let _fstype = fields.next().unwrap();
            let options = fields.next().unwrap();
            assert!(
                options.split(',').any(|option| option == "ro"),
                "{stage}: guest /sys must be read-only, got options {options}"
            );
            // A fresh network namespace can carry kernel-created fallback
            // tunnel devices besides loopback when the host has the
            // tunnel modules loaded and permits them outside the initial
            // namespace. Exact equality with a native fresh-netns oracle
            // from this same run and host catches a real host-interface
            // leak without assuming one fixed device list.
            let guest_only: Vec<&String> = net
                .iter()
                .filter(|name| !oracle_net.contains(name))
                .collect();
            let oracle_only: Vec<&String> = oracle_net
                .iter()
                .filter(|name| !net.contains(name))
                .collect();
            assert!(
                guest_only.is_empty() && oracle_only.is_empty(),
                "{stage}: fresh sysfs net list differs from native oracle: \
                 guest-only={guest_only:?} oracle-only={oracle_only:?} \
                 guest={net:?} oracle={oracle_net:?}"
            );
            assert_eq!(
                net, oracle_net,
                "{stage}: a fresh sysfs must exactly match the native oracle"
            );
            println!("nested_sysfs_options[{stage}]={options}");
        }
        fn native_oracle_net() -> (Vec<String>, String) {
            let output = std::process::Command::new("unshare")
                .args([
                    "--user",
                    "--map-root-user",
                    "--mount",
                    "--net",
                    "--propagation",
                    "private",
                    "sh",
                    "-c",
                    "mount -t sysfs -o ro sysfs /sys && ls -1 /sys/class/net && printf '__NETNS__ ' && readlink /proc/self/ns/net",
                ])
                .env("LC_ALL", "C")
                .stdin(std::process::Stdio::null())
                .output()
                .unwrap_or_else(|error| {
                    panic!("native oracle: spawning unshare failed: {error}")
                });
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success(),
                "native oracle: fresh-netns sysfs command failed: {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
                output.status
            );
            let mut net = Vec::new();
            let mut netns = None;
            for line in stdout.lines().map(str::trim) {
                if let Some(value) = line.strip_prefix("__NETNS__ ") {
                    netns = Some(value.to_owned());
                } else if !line.is_empty() {
                    net.push(line.to_owned());
                }
            }
            net.sort();
            let netns = netns.unwrap_or_else(|| {
                panic!(
                    "native oracle: fresh-netns identity is missing or unreadable\nstdout:\n{stdout}\nstderr:\n{stderr}"
                )
            });
            assert!(
                !net.is_empty() && net.iter().any(|name| name == "lo"),
                "native oracle: fresh-netns sysfs listing is empty or unreadable: {net:?}\nstderr:\n{stderr}"
            );
            println!("native_oracle_net={net:?} native_oracle_netns={netns}");
            (net, netns)
        }
        let run_guest = || {
            Container::new().map_root().local_networking_only().run(|| {
                let mounts = fs::read_to_string("/proc/self/mounts").unwrap();
                // The LAST /sys row is the fresh mount; earlier rows
                // are the outer stage's own remount and prove nothing
                // alone.
                let row = mounts
                    .lines()
                    .rev()
                    .find(|line| {
                        let mut fields = line.split_whitespace();
                        let _source = fields.next();
                        let target = fields.next();
                        let fstype = fields.next();
                        target == Some("/sys") && fstype == Some("sysfs")
                    })
                    .unwrap()
                    .to_owned();
                let mut net: Vec<String> = fs::read_dir("/sys/class/net")
                    .unwrap()
                    .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                    .collect();
                net.sort();
                let guest_netns = fs::read_link("/proc/self/ns/net")
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                (row, net, guest_netns)
            })
        };
        // Every-host half of the ruling: with the parent /sys still
        // writable, the fresh guest /sys is already read-only.
        let (oracle_net, oracle_netns) = native_oracle_net();
        let (row, net, guest_netns) =
            run_guest().expect("fresh sysfs must start read-only on an open parent");
        guest_sysfs_and_net(
            "open parent",
            row,
            net,
            &guest_netns,
            &oracle_net,
            &oracle_netns,
            &inner_netns,
        );

        let sys = std::ffi::CString::new("/sys").unwrap();
        // Resupply the inherited locked flags: asking a remount in this
        // user namespace to clear nosuid/nodev/noexec is itself EPERM.
        let remounted = unsafe {
            libc::mount(
                sys.as_ptr(),
                sys.as_ptr(),
                std::ptr::null(),
                (libc::MS_REMOUNT
                    | libc::MS_BIND
                    | libc::MS_RDONLY
                    | libc::MS_NOSUID
                    | libc::MS_NODEV
                    | libc::MS_NOEXEC) as _,
                std::ptr::null(),
            )
        };
        assert_eq!(
            remounted,
            0,
            "bind-remounting the outer /sys read-only failed: {}",
            std::io::Error::last_os_error()
        );
        assert!(
            nix::sys::statvfs::statvfs("/sys")
                .unwrap()
                .flags()
                .contains(nix::sys::statvfs::FsFlags::ST_RDONLY),
            "outer /sys must be read-only before the container starts"
        );
        // Negative control in the same read-only stage: a writable
        // sysfs request without the read-only form is refused here.
        let refused = Container::new()
            .unshare(Namespace::USER | Namespace::MOUNT | Namespace::NETWORK)
            .map_root()
            .mount(Mount::sysfs("/sys"))
            .run(|| ());
        let Err(RunError::Spawn(refused)) = refused else {
            panic!("a writable sysfs under a read-only parent must refuse setup")
        };
        assert_eq!(refused.errno(), Errno::EPERM);
        assert_eq!(refused.context(), Context::Mount);
        let refused_mount = refused
            .mount_failure()
            .expect("the refused mount must be named");
        assert_eq!(refused_mount.target(), std::path::Path::new("/sys"));
        assert_eq!(refused_mount.fstype_bytes(), Some(b"sysfs".as_slice()));

        let (oracle_net, oracle_netns) = native_oracle_net();
        let (row, net, guest_netns) =
            run_guest().expect("fresh sysfs must start read-only under a read-only parent");
        guest_sysfs_and_net(
            "masked parent",
            row,
            net,
            &guest_netns,
            &oracle_net,
            &oracle_netns,
            &inner_netns,
        );
    }

    #[tokio::test]
    async fn hostname() {
        if crate::test_runs_in_own_process() {
            return;
        }
        let output = Command::new("cat")
            .arg("/proc/sys/kernel/hostname")
            .map_root()
            .hostname("foobar.local")
            .output()
            .await
            .unwrap();
        assert_eq!(output.status, ExitStatus::Exited(0));

        let hostname = from_utf8(&output.stdout).unwrap().trim();

        assert_eq!(hostname, "foobar.local");
    }

    #[tokio::test]
    async fn domainname() {
        if crate::test_runs_in_own_process() {
            return;
        }
        let output = Command::new("cat")
            .arg("/proc/sys/kernel/domainname")
            .map_root()
            .domainname("foobar")
            .output()
            .await
            .unwrap();

        assert_eq!(output.status, ExitStatus::Exited(0));

        let domainname = from_utf8(&output.stdout).unwrap().trim();

        assert_eq!(domainname, "foobar");
    }

    #[tokio::test]
    async fn pty() {
        if crate::test_runs_in_own_process() {
            return;
        }
        use tokio::io::AsyncReadExt;

        let mut pty = Pty::open().unwrap();
        let pty_child = pty.child().unwrap();

        let mut tty = pty_child.terminal_params().unwrap();
        // Prevent post-processing of output so `\n` isn't translated to `\r\n`.
        tty.c_oflag &= !libc::OPOST;
        pty_child.set_terminal_params(&tty).unwrap();

        pty_child.set_window_size(40, 80).unwrap();

        // stty is in coreutils and should be available on most systems.
        let mut child = Command::new("stty")
            .arg("size")
            .pty(pty_child)
            .spawn()
            .unwrap();

        // NOTE: read_to_end returns an EIO error once the child has exited.
        let mut buf = Vec::new();
        assert!(pty.read_to_end(&mut buf).await.is_err());

        assert_eq!(from_utf8(&buf).unwrap(), "40 80\n");

        assert_eq!(child.wait().await.unwrap(), ExitStatus::SUCCESS);
    }

    #[tokio::test]
    async fn mount_devpts_basic() {
        if crate::test_runs_in_own_process() {
            return;
        }
        let output = Command::new("ls")
            .arg("/dev/pts")
            .map_root()
            .mount(Mount::devpts("/dev/pts"))
            .output()
            .await
            .unwrap();

        assert_eq!(output.status, ExitStatus::Exited(0));

        // Should be totally empty except for `/dev/pts/ptmx` since we mounted a
        // new devpts.
        assert_eq!(output.stderr, b"");
        assert_eq!(output.stdout, b"ptmx\n");
    }

    #[tokio::test]
    async fn mount_devpts_isolated() {
        if crate::test_runs_in_own_process() {
            return;
        }
        let output = Command::new("ls")
            .arg("/dev/pts")
            .map_root()
            .mount(Mount::devpts("/dev/pts").data("newinstance,ptmxmode=0666"))
            .mount(Mount::bind("/dev/pts/ptmx", "/dev/ptmx"))
            .output()
            .await
            .unwrap();

        assert_eq!(output.status, ExitStatus::Exited(0));

        // Should be totally empty except for `/dev/pts/ptmx` since we mounted a
        // new devpts.
        assert_eq!(output.stderr, b"");
        assert_eq!(output.stdout, b"ptmx\n");
    }

    #[tokio::test]
    async fn mount_tmpfs() {
        if crate::test_runs_in_own_process() {
            return;
        }
        let mount = "type=tmpfs,target=/tmp"
            .parse::<Mount>()
            .expect("tmpfs mount syntax should parse");
        let output = Command::new("ls")
            .arg("/tmp")
            .map_root()
            .mount(mount)
            .output()
            .await
            .unwrap();

        assert_eq!(output.status, ExitStatus::Exited(0));

        // Should be totally empty since we mounted a new tmpfs.
        assert_eq!(output.stderr, b"");
        assert_eq!(output.stdout, b"");
    }

    /// `lock_mounts` locks the mounts the setup made: Linux refuses to
    /// unmount one (EINVAL) or to clear its `nosuid` (EPERM), which an
    /// unlocked container allows, while the process keeps its IDs (each
    /// mapped to itself one level down) and still sets its host name in its
    /// copy of the UTS namespace.
    #[test]
    fn lock_mounts_locks_the_containers_mounts() {
        if crate::test_runs_in_own_process() {
            return;
        }
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("covered");
        fs::create_dir(&target).unwrap();
        let path = CString::new(target.as_os_str().as_bytes()).unwrap();
        let errno_of = |result: libc::c_int| {
            if result == 0 {
                0
            } else {
                Errno::last().into_raw()
            }
        };
        let probe = |lock: bool| {
            let mut container = Container::new();
            container
                .unshare(Namespace::USER | Namespace::MOUNT | Namespace::UTS)
                .map_root()
                .mount(Mount::tmpfs(&target).flags(MountFlags::MS_NOSUID));
            if lock {
                container.lock_mounts();
            }
            container
                .run(|| {
                    let uid_map = fs::read_to_string("/proc/self/uid_map").unwrap_or_default();
                    let uid_map: Vec<String> =
                        uid_map.split_whitespace().map(str::to_owned).collect();
                    let hostname =
                        errno_of(unsafe { libc::sethostname(b"locked".as_ptr().cast(), 6) });
                    // MS_REMOUNT | MS_BIND without MS_NOSUID clears nosuid.
                    let remount = errno_of(unsafe {
                        libc::mount(
                            std::ptr::null(),
                            path.as_ptr(),
                            std::ptr::null(),
                            libc::MS_REMOUNT | libc::MS_BIND,
                            std::ptr::null(),
                        )
                    });
                    let umount = errno_of(unsafe { libc::umount2(path.as_ptr(), 0) });
                    (
                        unsafe { libc::getuid() },
                        uid_map,
                        hostname,
                        remount,
                        umount,
                    )
                })
                .unwrap()
        };
        let host_uid = unsafe { libc::geteuid() }.to_string();
        assert_eq!(
            probe(false),
            (0, vec!["0".to_owned(), host_uid, "1".to_owned()], 0, 0, 0)
        );
        assert_eq!(
            probe(true),
            (
                0,
                vec!["0".to_owned(), "0".to_owned(), "1".to_owned()],
                0,
                libc::EPERM,
                libc::EINVAL
            )
        );
    }

    /// `lock_mounts` makes the container's PID, IPC, network and UTS
    /// namespaces in the nested user namespace, which then owns them, and
    /// runs the function as PID 1 of that PID namespace. The container's
    /// `/proc`, made before the lock by a process in that namespace, shows
    /// it and is locked (EINVAL), and so is its `/sys`, read-only for its
    /// mount; the process may `setns` into its own namespaces, mount a new
    /// `proc`, `mqueue` or writable `sysfs` of them (as crun does), which
    /// Linux refuses (EPERM) in namespaces a user namespace above it owns;
    /// its first child gets PID 2; its loopback is up, and `/sys` is a sysfs
    /// of its network namespace.
    #[test]
    fn lock_mounts_gives_the_nested_user_namespace_its_namespaces() {
        if crate::test_runs_in_own_process() {
            return;
        }
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let target = CString::new(dir.path().as_os_str().as_bytes()).unwrap();
        let errno_of = |result: libc::c_int| {
            if result == 0 {
                0
            } else {
                Errno::last().into_raw()
            }
        };
        let outcome = Container::new()
            .unshare(
                Namespace::USER
                    | Namespace::MOUNT
                    | Namespace::UTS
                    | Namespace::PID
                    | Namespace::IPC,
            )
            .map_root()
            .mount(Mount::proc())
            .local_networking_only()
            .lock_mounts()
            .run(|| {
                // NS_GET_USERNS: the user namespace that owns each namespace,
                // which must be this process's own.
                let owned: Vec<bool> = ["pid", "ipc", "net", "uts"]
                    .iter()
                    .map(|kind| {
                        let namespace = fs::File::open(format!("/proc/self/ns/{kind}")).unwrap();
                        let owner = unsafe {
                            libc::ioctl(std::os::fd::AsRawFd::as_raw_fd(&namespace), 0xb701)
                        };
                        owner >= 0 && {
                            let owner =
                                unsafe { <fs::File as std::os::fd::FromRawFd>::from_raw_fd(owner) };
                            owner.metadata().unwrap().ino()
                                == fs::metadata("/proc/self/ns/user").unwrap().ino()
                        }
                    })
                    .collect();
                let pid = unsafe { libc::getpid() };
                let proc_self = fs::read_link("/proc/self")
                    .map(|link| link.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let umount_proc = errno_of(unsafe { libc::umount2(c"/proc".as_ptr(), 0) });
                let umount_sys = errno_of(unsafe { libc::umount2(c"/sys".as_ptr(), 0) });
                let sys_read_only = {
                    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
                    let read = unsafe { libc::statvfs(c"/sys".as_ptr(), &mut stat) };
                    read == 0 && stat.f_flag & libc::ST_RDONLY != 0
                };
                let pid_namespace = fs::File::open("/proc/self/ns/pid").unwrap();
                let setns_pid = errno_of(unsafe {
                    libc::setns(
                        std::os::fd::AsRawFd::as_raw_fd(&pid_namespace),
                        libc::CLONE_NEWPID,
                    )
                });
                let mount_new = |fstype: &std::ffi::CStr| {
                    let made = errno_of(unsafe {
                        libc::mount(
                            fstype.as_ptr(),
                            target.as_ptr(),
                            fstype.as_ptr(),
                            0,
                            std::ptr::null(),
                        )
                    });
                    if made == 0 {
                        unsafe { libc::umount2(target.as_ptr(), 0) };
                    }
                    made
                };
                let mounts = (
                    mount_new(c"proc"),
                    mount_new(c"mqueue"),
                    mount_new(c"sysfs"),
                );
                let child = unsafe { libc::fork() };
                if child == 0 {
                    unsafe { libc::_exit(libc::getpid()) };
                }
                let mut status = 0;
                unsafe { libc::waitpid(child, &mut status, 0) };
                let lo_up = fs::read_to_string("/sys/class/net/lo/operstate")
                    .map(|state| state.trim().to_owned())
                    .unwrap_or_default();
                (
                    owned,
                    pid,
                    proc_self,
                    (umount_proc, umount_sys, sys_read_only),
                    setns_pid,
                    mounts,
                    libc::WEXITSTATUS(status),
                    lo_up,
                )
            })
            .unwrap();
        assert_eq!(
            outcome.0,
            vec![true; 4],
            "the nested user namespace owns the pid, ipc, net and uts namespaces"
        );
        assert_eq!(outcome.1, 1, "the function runs as PID 1");
        assert_eq!(outcome.2, "1", "/proc is a proc of its PID namespace");
        assert_eq!(
            outcome.3,
            (libc::EINVAL, libc::EINVAL, true),
            "the container's /proc and /sys are locked, /sys read-only for its mount"
        );
        assert_eq!(outcome.4, 0, "setns into its own PID namespace");
        assert_eq!(outcome.5, (0, 0, 0), "new proc, mqueue and sysfs mount");
        assert_eq!(outcome.6, 2, "its first child gets PID 2");
        assert_ne!(outcome.7, "", "the network namespace's sysfs is at /sys");
    }

    /// The PID levels `NSpid` lists in a `/proc/<pid>/status`: one per PID
    /// namespace from the reading procfs's inward.
    fn nspid_levels(status: &str) -> Option<usize> {
        status
            .lines()
            .find_map(|line| line.strip_prefix("NSpid:"))
            .map(|pids| pids.split_whitespace().count())
    }

    /// The live children of `pid`, from `/proc`.
    fn children_of(pid: libc::pid_t) -> Vec<libc::pid_t> {
        fs::read_dir("/proc")
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| entry.file_name().to_str()?.parse::<libc::pid_t>().ok())
            .filter(|child| {
                fs::read_to_string(format!("/proc/{child}/stat"))
                    .ok()
                    .and_then(|stat| {
                        stat.rsplit_once(')')?
                            .1
                            .split_whitespace()
                            .nth(1)?
                            .parse::<libc::pid_t>()
                            .ok()
                    })
                    == Some(pid)
            })
            .collect()
    }

    /// Whether `pid` runs: present in `/proc` and neither a zombie nor dead.
    fn runs(pid: libc::pid_t) -> bool {
        fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|stat| {
                stat.rsplit_once(')')
                    .map(|(_, rest)| rest.trim_start().to_owned())
            })
            .is_some_and(|rest| !rest.starts_with('Z') && !rest.starts_with('X'))
    }

    /// `lock_mounts` makes the init's PID namespace the only one the container
    /// makes, one level below the caller's, as a rootless runtime's is; the
    /// container's first process and keeper stay in the caller's. The init
    /// reads its own `NSpid` through a descriptor of the caller's `/proc`,
    /// which lists its PID in every namespace from the caller's inward.
    #[test]
    fn lock_mounts_makes_one_pid_namespace_one_level_below_the_callers() {
        if crate::test_runs_in_own_process() {
            return;
        }
        let host_proc = fs::File::open("/proc").unwrap();
        let host_proc_fd = std::os::fd::AsRawFd::as_raw_fd(&host_proc);
        let own = nspid_levels(&fs::read_to_string("/proc/self/status").unwrap()).unwrap();
        let init = Container::new()
            .unshare(Namespace::USER | Namespace::MOUNT | Namespace::PID)
            .map_root()
            .lock_mounts()
            .run(|| {
                let fd = unsafe {
                    libc::openat(
                        host_proc_fd,
                        c"self/status".as_ptr(),
                        libc::O_RDONLY | libc::O_CLOEXEC,
                    )
                };
                if fd < 0 {
                    return None;
                }
                let mut file = unsafe { <fs::File as std::os::fd::FromRawFd>::from_raw_fd(fd) };
                let mut status = String::new();
                std::io::Read::read_to_string(&mut file, &mut status).ok()?;
                nspid_levels(&status)
            })
            .unwrap();
        assert_eq!(
            init,
            Some(own + 1),
            "the init's PID namespace is one level below the caller's"
        );
    }

    /// A wait for a container whose setup nests returns only once its init,
    /// and with it every process of the init's PID namespace, has ended, even
    /// where the container's first process is killed: the kernel kills the
    /// keeper and the init (`PR_SET_PDEATHSIG`) only after the first
    /// process's death is reported, and the wait also waits for the pidfds of
    /// both, which the first process sent (`NestedProcesses`). It also shows
    /// that `spawn` returns once the init has run its program: the first
    /// process and the keeper hold none of the descriptors it waits on.
    #[test]
    fn a_wait_for_a_locked_container_returns_only_after_its_init_has_ended() {
        if crate::test_runs_in_own_process() {
            return;
        }
        let mut child = Command::new("/bin/sleep")
            .arg("600")
            .unshare(Namespace::USER | Namespace::MOUNT | Namespace::PID)
            .map_root()
            .lock_mounts()
            .spawn()
            .unwrap();
        let first = child.id().as_raw();
        // The init is the keeper's child, running the program once its comm
        // is the program's.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let init = loop {
            let init = children_of(first)
                .into_iter()
                .flat_map(children_of)
                .find(|pid| {
                    fs::read_to_string(format!("/proc/{pid}/comm"))
                        .is_ok_and(|comm| comm.trim_end() == "sleep")
                });
            if let Some(init) = init {
                break init;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the container's init never ran its program"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        assert_eq!(unsafe { libc::kill(first, libc::SIGKILL) }, 0);
        let status = child.wait_blocking().unwrap();
        assert_eq!(status, ExitStatus::Signaled(Signal::SIGKILL, false));
        assert!(
            !runs(init),
            "the init {init} still runs after the wait for the container returned"
        );
    }

    /// The init of a nested setup ends before the container's function where
    /// the keeper that forked it ended before the init armed its death signal,
    /// which the kernel then never sends: its parent is outside its PID
    /// namespace, where getppid answers 0, so it reads that end from a pidfd
    /// of the keeper the keeper opened before forking it
    /// (`keep_nested_namespaces`). Here the keeper exits right after the fork,
    /// and the init waits for that before it arms (a test hook).
    #[test]
    fn a_nested_init_whose_keeper_ended_before_it_armed_does_not_run_the_function() {
        if crate::test_runs_in_own_process() {
            return;
        }
        container::KEEPER_EXITS_BEFORE_INIT_ARMS.store(true, std::sync::atomic::Ordering::Relaxed);
        let ran = Container::new()
            .unshare(Namespace::USER | Namespace::MOUNT | Namespace::PID)
            .map_root()
            .lock_mounts()
            .run(|| true);
        container::KEEPER_EXITS_BEFORE_INIT_ARMS.store(false, std::sync::atomic::Ordering::Relaxed);
        assert!(
            ran.is_err(),
            "the function ran in an init whose keeper had already ended: {ran:?}"
        );
    }

    /// `lock_mounts_later` nests the container as `lock_mounts` does but
    /// leaves the mounts unlocked until `lock_mounts_of_current_process`
    /// copies the mount namespace: the process, in the nested user namespace,
    /// may not change the container's mount namespace before (EPERM: a user
    /// namespace above it owns that namespace), and its mounts are locked
    /// after (EINVAL). A process whose user namespace owns its mount
    /// namespace is refused that lock (EINVAL), which would lock nothing.
    #[test]
    fn lock_mounts_later_locks_when_the_process_asks() {
        if crate::test_runs_in_own_process() {
            return;
        }
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("covered");
        fs::create_dir(&target).unwrap();
        let path = CString::new(target.as_os_str().as_bytes()).unwrap();
        let errno_of = |result: libc::c_int| {
            if result == 0 {
                0
            } else {
                Errno::last().into_raw()
            }
        };
        let outcome = Container::new()
            .unshare(Namespace::USER | Namespace::MOUNT | Namespace::PID)
            .map_root()
            .mount(Mount::tmpfs(&target))
            .lock_mounts_later()
            .run(|| {
                let before = errno_of(unsafe {
                    libc::mount(
                        std::ptr::null(),
                        path.as_ptr(),
                        std::ptr::null(),
                        libc::MS_PRIVATE,
                        std::ptr::null(),
                    )
                });
                let lock =
                    lock_mounts_of_current_process().map_err(|error| error.errno().into_raw());
                let after = errno_of(unsafe { libc::umount2(path.as_ptr(), 0) });
                (before, lock, after)
            })
            .unwrap();
        assert_eq!(outcome, (libc::EPERM, Ok(()), libc::EINVAL));
        let unnested = Container::new()
            .unshare(Namespace::USER | Namespace::MOUNT)
            .map_root()
            .run(|| lock_mounts_of_current_process().map_err(|error| error.errno().into_raw()))
            .unwrap();
        assert_eq!(unnested, Err(libc::EINVAL));
    }

    #[tokio::test]
    async fn mount_and_move_tmpfs() {
        if crate::test_runs_in_own_process() {
            return;
        }
        let tmpfs = tempfile::tempdir().unwrap();

        // Create a temporary directory that will be the only thing to remain in
        // the `/tmp` mount.
        let persistent = tempfile::tempdir().unwrap();
        fs::write(persistent.path().join("foobar"), b"").unwrap();

        let output = Command::new("ls")
            .arg("/tmp")
            .map_root()
            .mount(Mount::tmpfs(tmpfs.path()))
            // Bind-mount a directory from our upper /tmp to our new /tmp.
            .mount(Mount::bind(persistent.path(), tmpfs.path().join("my-dir")).touch_target())
            // Move our newly-created tmpfs to hide the upper /tmp folder.
            .mount(Mount::rename(tmpfs.path(), Path::new("/tmp")))
            .output()
            .await
            .unwrap();

        assert_eq!(output.status, ExitStatus::Exited(0));

        // The only thing there should be our bind-mounted directory.
        assert_eq!(output.stderr, b"");
        assert_eq!(output.stdout, b"my-dir\n");
    }

    #[tokio::test]
    async fn mount_bind() {
        if crate::test_runs_in_own_process() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let a = temp.path().join("a");
        let b = temp.path().join("b");

        fs::create_dir(&a).unwrap();
        fs::create_dir(&b).unwrap();

        fs::write(a.join("foobar"), "im a test").unwrap();

        let output = Command::new("ls")
            .arg(&b)
            .map_root()
            .mount(Mount::bind(&a, &b))
            .output()
            .await
            .unwrap();

        assert_eq!(output.status, ExitStatus::Exited(0));
        assert_eq!(output.stdout, b"foobar\n");
        assert_eq!(output.stderr, b"");
    }

    #[tokio::test]
    async fn mount_bind_readonly_rejects_writes() {
        if crate::test_runs_in_own_process() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        let target = temp.path().join("target");
        fs::create_dir(&source).unwrap();
        fs::create_dir(&target).unwrap();
        fs::write(source.join("data"), "original").unwrap();

        let output = Command::new("sh")
            .args(["-c", "printf changed > \"$TARGET\""])
            .env("TARGET", target.join("data"))
            .map_root()
            .mount(Mount::bind(&source, &target).readonly())
            .output()
            .await
            .unwrap();

        assert_ne!(output.status, ExitStatus::Exited(0));
        assert_eq!(fs::read(source.join("data")).unwrap(), b"original");
    }

    #[tokio::test]
    async fn mount_optional_skips_a_missing_source() {
        if crate::test_runs_in_own_process() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("target");
        fs::create_dir(&target).unwrap();
        let missing = temp.path().join("missing");

        // List the parent: a skipped bind removes its placeholder target,
        // so the entry is absent rather than an empty directory.
        let output = Command::new("ls")
            .arg(temp.path())
            .map_root()
            .mount(Mount::bind(&missing, &target).optional())
            .output()
            .await
            .unwrap();
        assert_eq!(output.status, ExitStatus::Exited(0));
        assert_eq!(output.stdout, b"");

        // Recreate the placeholder the skip removed, so the control below
        // refuses for the missing SOURCE, not the missing target.
        fs::create_dir(&target).unwrap();
        let refused = Command::new("ls")
            .arg(&target)
            .map_root()
            .mount(Mount::bind(&missing, &target))
            .output()
            .await;
        assert!(
            refused.is_err(),
            "the same bind without optional must refuse setup: {refused:?}"
        );
    }

    #[tokio::test]
    async fn mount_optional_pinned_bind_still_refuses_a_missing_source() {
        if crate::test_runs_in_own_process() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        let target = temp.path().join("target");
        fs::write(&source, "pinned").unwrap();
        let pinned = crate::PinnedMountSource::open(&source).unwrap();
        fs::remove_file(&source).unwrap();

        let refused = Command::new("ls")
            .arg(&target)
            .map_root()
            .mount(
                Mount::bind_pinned(&pinned, &target)
                    .optional()
                    .touch_target(),
            )
            .output()
            .await;
        match refused {
            Err(error) => assert_eq!(
                error.raw_os_error(),
                Some(libc::ENOENT),
                "expected pinned mount refusal ENOENT, received {error:?}"
            ),
            other => panic!("expected pinned mount refusal ENOENT, received {other:?}"),
        }
    }

    #[tokio::test]
    async fn mount_optional_still_refuses_other_errors() {
        if crate::test_runs_in_own_process() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        fs::create_dir(&source).unwrap();
        // The target's parent is a regular file: installing the bind
        // fails ENOTDIR, which optional must not tolerate.
        let blocker = temp.path().join("blocker");
        fs::write(&blocker, "file").unwrap();
        let target = blocker.join("target");

        let refused = Command::new("ls")
            .arg(&target)
            .map_root()
            .mount(Mount::bind(&source, &target).optional())
            .output()
            .await;
        assert!(
            refused.is_err(),
            "optional must refuse a non-ENOENT failure: {refused:?}"
        );
    }

    #[tokio::test]
    async fn mount_optional_never_deletes_a_real_target() {
        if crate::test_runs_in_own_process() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let missing = temp.path().join("missing");
        // Real targets the skip must refuse over, intact: a non-empty
        // regular file and a non-empty directory.
        let file_target = temp.path().join("file-target");
        fs::write(&file_target, "real data").unwrap();
        let dir_target = temp.path().join("dir-target");
        fs::create_dir(&dir_target).unwrap();
        fs::write(dir_target.join("kept"), "real data").unwrap();

        for target in [&file_target, &dir_target] {
            let refused = Command::new("ls")
                .arg(target)
                .map_root()
                .mount(Mount::bind(&missing, target).optional())
                .output()
                .await;
            assert!(
                refused.is_err(),
                "optional must refuse over a real target {target:?}: {refused:?}"
            );
        }
        assert_eq!(fs::read(&file_target).unwrap(), b"real data");
        assert_eq!(fs::read(dir_target.join("kept")).unwrap(), b"real data");
    }

    #[tokio::test]
    async fn mount_optional_refuses_when_only_the_target_is_missing() {
        if crate::test_runs_in_own_process() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        fs::create_dir(&source).unwrap();
        // The source exists; only the target is missing. Optional must
        // not skip: the ENOENT names the target, not a vanished entry.
        let target = temp.path().join("no-such-parent/target");

        let refused = Command::new("ls")
            .arg(&target)
            .map_root()
            .mount(Mount::bind(&source, &target).optional())
            .output()
            .await;
        assert!(
            refused.is_err(),
            "optional must refuse when the source still exists: {refused:?}"
        );
    }

    #[tokio::test]
    async fn mount_optional_non_bind_mount_never_skips() {
        if crate::test_runs_in_own_process() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        // A missing target for an optional tmpfs mount: only bind mounts
        // may skip, so this refuses like any other failed mount.
        let target = temp.path().join("no-such-parent/target");

        let refused = Command::new("ls")
            .arg(&target)
            .map_root()
            .mount(Mount::tmpfs(&target).optional())
            .output()
            .await;
        assert!(
            refused.is_err(),
            "optional must not skip a non-bind mount: {refused:?}"
        );
    }

    #[tokio::test]
    async fn local_networking_ping() {
        if crate::test_runs_in_own_process() {
            return;
        }
        const CHILD_ENV: &str = "REVERIE_PROCESS_LOOPBACK_TEST_CHILD";

        if std::env::var_os(CHILD_ENV).is_some() {
            let socket = std::net::UdpSocket::bind("[::1]:0").unwrap();
            let address = socket.local_addr().unwrap();
            assert_eq!(socket.send_to(b"ping", address).unwrap(), 4);

            let mut buffer = [0; 4];
            let (length, source) = socket.recv_from(&mut buffer).unwrap();
            assert_eq!(source, address);
            assert_eq!(&buffer[..length], b"ping");
            return;
        }

        let output = Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("tests::local_networking_ping")
            .env(CHILD_ENV, "1")
            .map_root()
            .local_networking_only()
            .output()
            .await
            .unwrap();

        assert_eq!(output.status, ExitStatus::Exited(0), "{:?}", output);
    }

    #[tokio::test]
    async fn local_networking_loopback_flags() {
        if crate::test_runs_in_own_process() {
            return;
        }
        let output = Command::new("cat")
            .arg("/sys/class/net/lo/flags")
            .map_root()
            .local_networking_only()
            .output()
            .await
            .unwrap();

        assert_eq!(output.status, ExitStatus::Exited(0), "{:?}", output);
        assert_eq!(output.stdout, b"0x9\n", "{:?}", output);
    }

    /// Show that processes in two separate network namespaces can bind to the
    /// same port.
    #[tokio::test]
    async fn port_isolation() {
        if crate::test_runs_in_own_process() {
            return;
        }
        use std::thread::sleep;
        use std::time::Duration;

        let mut command = Command::new("nc");
        command
            .arg("-l")
            .arg("127.0.0.1")
            // Can bind to a low port without real root inside the namespace.
            .arg("80")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .map_root()
            .local_networking_only();

        let server1 = match command.spawn() {
            // If netcat is not installed just exit successfully.
            Err(error) if error.errno() == Errno::ENOENT => return,
            other => other,
        }
        .unwrap();

        let server2 = command.spawn().unwrap();

        // Give them both time to start up.
        sleep(Duration::from_millis(100));

        // Stop them with a signal that cannot be ignored. A test binary launched
        // as a background shell job inherits SIGINT as ignored, and that
        // disposition survives exec into nc.
        server1.signal(Signal::SIGKILL).unwrap();
        server2.signal(Signal::SIGKILL).unwrap();

        let (output1, output2) = tokio::join!(
            tokio::time::timeout(Duration::from_secs(1), server1.wait_with_output()),
            tokio::time::timeout(Duration::from_secs(1), server2.wait_with_output()),
        );
        let output1 = output1
            .expect("port_isolation: server 1 did not exit within 1 second after SIGKILL")
            .unwrap();
        let output2 = output2
            .expect("port_isolation: server 2 did not exit within 1 second after SIGKILL")
            .unwrap();

        // Without network isolation, one of the servers would exit with an
        // "Address already in use" (exit status 2) error.
        assert_eq!(
            output1.status,
            ExitStatus::Signaled(Signal::SIGKILL, false),
            "{:?}",
            output1
        );
        assert_eq!(
            output2.status,
            ExitStatus::Signaled(Signal::SIGKILL, false),
            "{:?}",
            output2
        );
    }

    /// Make sure we can call `.local_networking_only` more than once.
    #[tokio::test]
    async fn local_networking_there_can_be_only_one() {
        if crate::test_runs_in_own_process() {
            return;
        }
        let output = Command::new("true")
            .map_root()
            .local_networking_only()
            // If calling this twice mounted /sys twice, then we'd get a "Device
            // or resource busy" error.
            .local_networking_only()
            .output()
            .await
            .unwrap();
        assert_eq!(output.status, ExitStatus::Exited(0), "{:?}", output);
        assert_eq!(output.stdout, b"", "{:?}", output);
        assert_eq!(output.stderr, b"", "{:?}", output);
    }

    #[test]
    fn from_std_lossy() {
        if crate::test_runs_in_own_process() {
            return;
        }
        let mut stdcmd = std::process::Command::new("echo");
        stdcmd.args(["arg1", "arg2"]);
        stdcmd.current_dir("/foo/bar");
        stdcmd.env_clear();
        stdcmd.env("FOO", "1");
        stdcmd.env("BAR", "2");

        let cmd = Command::from_std_lossy(&stdcmd);

        assert_eq!(cmd.get_program(), "echo");
        assert_eq!(cmd.get_arg0(), "echo");
        assert_eq!(cmd.get_args().collect::<Vec<_>>(), ["arg1", "arg2"]);

        let envs = cmd
            .get_envs()
            .filter_map(|(k, v)| Some((k.to_str()?, v.and_then(|v| v.to_str()))))
            .collect::<Vec<_>>();
        assert_eq!(envs, [("BAR", Some("2")), ("FOO", Some("1"))]);
    }

    #[test]
    fn into_std_lossy_compatibility() {
        if crate::test_runs_in_own_process() {
            return;
        }
        let mut cmd = Command::new("env");
        cmd.args(["-0"]);
        cmd.current_dir("/foo/bar");
        cmd.env_clear();
        cmd.env("FOO", "1");
        cmd.env("BAR", "2");

        let stdcmd = cmd.into_std_lossy();

        assert_eq!(stdcmd.get_program(), "env");
        assert_eq!(stdcmd.get_args().collect::<Vec<_>>(), ["-0"]);

        let envs = stdcmd
            .get_envs()
            .filter_map(|(k, v)| Some((k.to_str()?, v.and_then(|v| v.to_str()))))
            .collect::<Vec<_>>();

        assert_eq!(envs, [("BAR", Some("2")), ("FOO", Some("1"))]);
    }

    #[test]
    fn try_into_std_refuses_container_configuration() {
        if crate::test_runs_in_own_process() {
            return;
        }
        use syscalls::Sysno;

        use super::seccomp::Action;
        use super::seccomp::FilterBuilder;

        let filter = FilterBuilder::new()
            .default_action(Action::Allow)
            .syscalls([(Sysno::brk, Action::KillProcess)])
            .build();
        let mut command = Command::new("true");
        command.seccomp(filter);
        let error = command.try_into_std().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            error.to_string(),
            "cannot convert to std::process::Command without losing: seccomp filter"
        );

        let filter = FilterBuilder::new()
            .default_action(Action::Allow)
            .syscalls([(Sysno::brk, Action::KillProcess)])
            .build();
        let mut command = Command::new("true");
        command.seccomp(filter);
        let panic =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| command.into_std_lossy()))
                .unwrap_err();
        let message = panic
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| panic.downcast_ref::<&str>().copied())
            .expect("legacy conversion panic must carry a string diagnostic");
        assert_eq!(
            message,
            "Command::into_std_lossy refused unsupported configuration: cannot convert to std::process::Command without losing: seccomp filter"
        );

        let mut command = Command::new("true");
        command.unshare(Namespace::MOUNT);
        let error = command.try_into_std().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            error.to_string(),
            "cannot convert to std::process::Command without losing: Linux namespaces"
        );

        let mut command = Command::new("true");
        command.container.affinity(0);
        let error = command.try_into_std().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            error.to_string(),
            "cannot convert to std::process::Command without losing: CPU affinity"
        );
        let mut command = Command::new("true");
        command.pid(Pid::from_raw(4242));
        let error = command.try_into_std().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            error.to_string(),
            "cannot convert to std::process::Command without losing: a requested process ID"
        );
    }

    #[tokio::test]
    async fn seccomp() {
        if crate::test_runs_in_own_process() {
            return;
        }
        use syscalls::Sysno;

        use super::seccomp::*;

        let filter = FilterBuilder::new()
            .default_action(Action::Allow)
            .syscalls([(Sysno::brk, Action::KillProcess)])
            .build();

        let output = Command::new("cat")
            .arg("/proc/self/status")
            .seccomp(filter)
            .output()
            .await
            .unwrap();
        assert!(
            matches!(output.status, ExitStatus::Signaled(Signal::SIGSYS, _)),
            "Expected Signaled(SIGSYS, _), got {:?}",
            output.status
        );
    }

    /// The launcher's `execve` must reach the kernel with the argument
    /// registers that `execve` ignores (arg3..arg5: r10, r8 and r9) set to
    /// zero. A ptrace tracer records all six argument registers at the seccomp
    /// stop, so whatever the launcher's own code last left in them would
    /// otherwise enter the recorded launch as host-dependent state.
    ///
    /// A SIGSYS handler observes the registers at the `execve` instruction:
    /// the filter traps `execve`, the handler reports the three registers
    /// through a pipe, and the child exits before any exec happens. The
    /// `pre_exec` callback leaves a recognizable value in those registers, the
    /// way arbitrary launcher code can.
    #[cfg(target_arch = "x86_64")]
    #[tokio::test]
    async fn exec_zeroes_unused_argument_registers() {
        if crate::test_runs_in_own_process() {
            return;
        }
        use std::sync::atomic::AtomicI32;
        use std::sync::atomic::Ordering;

        use syscalls::Sysno;

        use super::seccomp::*;

        const POISON: u64 = 0x5a5a_0000_0000_0030;
        static REPORT_FD: AtomicI32 = AtomicI32::new(-1);

        extern "C" fn on_sigsys(
            _sig: libc::c_int,
            _info: *mut libc::siginfo_t,
            ctx: *mut libc::c_void,
        ) {
            // SAFETY: SA_SIGINFO handlers receive a valid ucontext_t.
            let gregs = unsafe { &(*(ctx as *const libc::ucontext_t)).uc_mcontext.gregs };
            let words = [
                gregs[libc::REG_R10 as usize] as u64,
                gregs[libc::REG_R8 as usize] as u64,
                gregs[libc::REG_R9 as usize] as u64,
            ];
            let fd = REPORT_FD.load(Ordering::Relaxed);
            // SAFETY: write and _exit are async-signal-safe.
            unsafe {
                libc::write(fd, words.as_ptr() as *const libc::c_void, 24);
                libc::_exit(0);
            }
        }

        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let (reader, writer) = (fds[0], fds[1]);
        REPORT_FD.store(writer, Ordering::Relaxed);

        let filter = FilterBuilder::new()
            .default_action(Action::Allow)
            .syscalls([(Sysno::execve, Action::Trap)])
            .build();

        let mut command = Command::new("/bin/true");
        command.seccomp(filter);
        // SAFETY: the callback only calls async-signal-safe sigaction and
        // writes registers; it does not allocate.
        unsafe {
            command.pre_exec(|| {
                let mut action: libc::sigaction = std::mem::zeroed();
                action.sa_sigaction = on_sigsys as *const () as usize;
                action.sa_flags = libc::SA_SIGINFO;
                if libc::sigaction(libc::SIGSYS, &action, std::ptr::null_mut()) != 0 {
                    return Err(Errno::last());
                }
                std::arch::asm!(
                    "mov r8, {poison}",
                    "mov r9, {poison}",
                    "mov r10, {poison}",
                    poison = in(reg) POISON,
                    out("r8") _,
                    out("r9") _,
                    out("r10") _,
                );
                Ok(())
            });
        }

        let status = command.spawn().unwrap().wait().await.unwrap();
        unsafe { libc::close(writer) };
        let mut words = [0u64; 3];
        let n = unsafe { libc::read(reader, words.as_mut_ptr() as *mut libc::c_void, 24) };
        unsafe { libc::close(reader) };

        assert_eq!(status, ExitStatus::SUCCESS);
        assert_eq!(
            n, 24,
            "the SIGSYS handler did not report the execve registers"
        );
        assert_eq!(
            words,
            [0, 0, 0],
            "execve reached the kernel with leftover launcher registers \
             [r10, r8, r9] = [{:#x}, {:#x}, {:#x}]",
            words[0],
            words[1],
            words[2],
        );
    }

    /// `Command` resolves its program the way glibc's `execvpe(3)` does: the
    /// `PATH` of the spawning process (default `/bin:/usr/bin`), an empty entry
    /// meaning the current directory, `EACCES` remembered while the search
    /// continues past `ENOENT` and `ENOTDIR`, any other error ending the
    /// search, and a script without a shebang (`ENOEXEC`) run through
    /// `/bin/sh`. The expected values are glibc's results, so this passes
    /// whether the launcher calls glibc's `execvpe` or reimplements its search.
    #[tokio::test]
    async fn exec_path_search_matches_glibc_execvpe() {
        if crate::test_runs_in_own_process() {
            return;
        }
        use std::os::unix::fs::PermissionsExt;

        const NAME: &str = "reverie-exec-probe";

        // The directory holding this test binary is on a mount that allows
        // exec, which the script cases need; a temporary directory may not be.
        let exe = std::env::current_exe().unwrap();
        let scratch = tempfile::tempdir_in(exe.parent().unwrap()).unwrap();
        let make_dir = |name: &str| {
            let dir = scratch.path().join(name);
            fs::create_dir(&dir).unwrap();
            dir
        };
        let empty = make_dir("empty");
        let not_executable = make_dir("not-executable");
        let script = make_dir("script");
        let symlink_loop = make_dir("symlink-loop");
        let regular_file = scratch.path().join("regular-file");
        fs::write(&regular_file, "").unwrap();

        let write_probe = |dir: &Path, mode: u32| {
            let path = dir.join(NAME);
            fs::write(&path, "exit 7\n").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        };
        write_probe(&not_executable, 0o644);
        // No shebang: `execve` fails with ENOEXEC and the shell runs it.
        write_probe(&script, 0o755);
        std::os::unix::fs::symlink(NAME, symlink_loop.join(NAME)).unwrap();

        // The search reads PATH from this process, not from the child's
        // environment. This test runs alone in its own process.
        let set_path = |entries: &[&Path]| {
            let value = entries
                .iter()
                .map(|entry| entry.to_str().unwrap())
                .collect::<Vec<_>>()
                .join(":");
            unsafe { std::env::set_var("PATH", value) };
        };
        let exec_error = |errno| Error::new(errno, Context::Exec);

        assert_eq!(
            Command::new("").spawn().unwrap_err(),
            exec_error(Errno::ENOENT),
            "an empty program name"
        );
        assert_eq!(
            Command::new("x".repeat(libc::NAME_MAX as usize + 1))
                .spawn()
                .unwrap_err(),
            exec_error(Errno::ENAMETOOLONG),
            "a program name longer than NAME_MAX"
        );

        set_path(&[&empty]);
        assert_eq!(
            Command::new(NAME).spawn().unwrap_err(),
            exec_error(Errno::ENOENT),
            "a program that is on no PATH entry"
        );

        set_path(&[&not_executable, &empty]);
        assert_eq!(
            Command::new(NAME).spawn().unwrap_err(),
            exec_error(Errno::EACCES),
            "EACCES from an earlier entry outranks a later ENOENT"
        );

        set_path(&[&symlink_loop, &script]);
        assert_eq!(
            Command::new(NAME).spawn().unwrap_err(),
            exec_error(Errno::ELOOP),
            "an error other than EACCES, ENOENT or ENOTDIR ends the search"
        );

        set_path(&[&not_executable, &regular_file, &script]);
        assert_eq!(
            Command::new(NAME).spawn().unwrap().wait().await.unwrap(),
            ExitStatus::Exited(7),
            "the search continues past EACCES and ENOTDIR to a script without a shebang"
        );

        set_path(&[&empty, Path::new("")]);
        assert_eq!(
            Command::new(NAME)
                .current_dir(&script)
                .spawn()
                .unwrap()
                .wait()
                .await
                .unwrap(),
            ExitStatus::Exited(7),
            "an empty PATH entry means the current directory"
        );

        assert_eq!(
            Command::new(script.join(NAME))
                .spawn()
                .unwrap()
                .wait()
                .await
                .unwrap(),
            ExitStatus::Exited(7),
            "a name containing a slash is executed without a search"
        );

        unsafe { std::env::remove_var("PATH") };
        assert_eq!(
            Command::new("true").spawn().unwrap().wait().await.unwrap(),
            ExitStatus::Exited(0),
            "an unset PATH defaults to /bin:/usr/bin"
        );
    }

    #[tokio::test]
    async fn seccomp_notify() {
        if crate::test_runs_in_own_process() {
            return;
        }
        use std::collections::HashMap;

        use futures::future::Either;
        use futures::future::select;
        use futures::stream::TryStreamExt;
        use syscalls::Sysno;

        use super::seccomp::*;

        let filter = FilterBuilder::new()
            .default_action(Action::Notify)
            .syscalls([
                // FIXME: Because the first execve happens when the child is
                // spawned, we must allow this through. Otherwise, the
                // `.spawn()` below will deadlock because we can't process
                // seccomp notifications until after it returns.
                (Sysno::execve, Action::Allow),
            ])
            .build();

        let mut child = Command::new("cat")
            .arg("/proc/self/status")
            .seccomp(filter)
            .seccomp_notify()
            .stdout(Stdio::null())
            .spawn()
            .unwrap();

        let mut summary = HashMap::new();

        let exit_status = {
            let seccomp_notif = child.seccomp_notif.take();

            let notifier = async {
                if let Some(mut notifier) = seccomp_notif {
                    while let Some(notif) = notifier.try_next().await.unwrap() {
                        *summary.entry(Sysno::from(notif.data.nr)).or_insert(0u64) += 1;

                        // Simply let the syscall through.
                        let resp = seccomp_notif_resp {
                            id: notif.id,
                            val: 0,
                            error: 0,
                            flags: SECCOMP_USER_NOTIF_FLAG_CONTINUE,
                        };
                        notifier.send(&resp).unwrap();
                    }
                }
            };

            let exit_status = child.wait();

            futures::pin_mut!(notifier);
            futures::pin_mut!(exit_status);

            match select(notifier, exit_status).await {
                Either::Left((_, _)) => unreachable!(),
                Either::Right((exit_status, _)) => exit_status.unwrap(),
            }
        };

        assert_eq!(exit_status, ExitStatus::SUCCESS);

        assert!(summary[&Sysno::read] > 0);
        assert!(summary[&Sysno::write] > 0);
        assert!(summary[&Sysno::close] > 0);
    }
}
