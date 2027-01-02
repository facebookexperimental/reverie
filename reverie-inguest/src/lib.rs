/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Shared LD_PRELOAD + seccomp/SIGSYS instrumentation runtime for Reverie's
//! in-guest backends (e9patch, LiteInst and SaBRe).
//!
//! This crate factors the primitives every ld-preload backend needs out of any
//! one backend so they are written and reviewed **once**:
//!
//! * [`seccomp`] — the trap-everything-but-the-trusted-gate BPF filter;
//! * [`trap`] — the trusted syscall gate, the `SIGSYS` handler, and dispatcher
//!   registration;
//! * [`dispatch`] — the [`SyscallDispatcher`] seam
//!   and the shared fail-closed [`PassthroughDispatcher`];
//! * [`fork`] — fork-following (the filter is inherited atomically; only
//!   per-process state must be reset);
//! * [`signal`] — signal multiplexing / reserved-signal policy;
//! * [`sync`] — the async-signal-safe [`SpinMutex`](sync::SpinMutex) the
//!   in-guest tool hosts use for RPC and per-thread state;
//! * [`lifecycle`] — the [`LifecycleController`]
//!   seam that makes switching to a hybrid in-process-trap + ptrace backend an
//!   additive change rather than a rewrite;
//! * `rpc` (feature `coordinator-rpc`) — a synchronous coordinator RPC client
//!   wire-compatible with the async `reverie-rpc-transport`;
//! * `tool_host` (feature `coordinator-rpc`) — the backend-agnostic driver
//!   that polls an in-guest Reverie tool's `async` handlers with a no-op waker
//!   and carries the shared `ERESTARTSYS` restart protocol.
//!
//! # Coverage boundaries
//!
//! Established by the `research-ldpreload-derisking` task and enforced here:
//! this runtime is for **trusted, dynamically linked, non-`AT_SECURE`, no-exec**
//! guests. This crate does not itself rewrite vDSO fast paths (LiteInst
//! replaces the subscribed ones with trapping stubs), and it does not cover the
//! ~40 loader/startup syscalls before the constructor runs, static binaries, or
//! `execve`. `fork` *is* fully covered because the kernel inherits the filter
//! atomically.
//!
//! # Two ways to use it
//!
//! * **As a library (`rlib`):** e9patch/liteinst embed the runtime, register a
//!   custom [`SyscallDispatcher`], and call
//!   [`install`].
//! * **As a standalone `LD_PRELOAD` (`cdylib`):** set `REVERIE_INGUEST_TOOL` and
//!   preload `libreverie_inguest.so`; the constructor installs a built-in tool.

#![forbid(unsafe_op_in_unsafe_fn)]

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
compile_error!("reverie-inguest requires Linux x86-64 or aarch64");

// Named aarch64 refusal for the exec-private feature family: guest
// exec_private is x86-64 only. This boundary is the one stated exception to
// the aarch64 LiteInst port's F(1) confinement (arch cfgs live in
// reverie-liteinst backend modules): the refusal must live here because
// reverie-inguest compiles before every consumer, so a consumer-side
// message would never print.
#[cfg(all(
    target_arch = "aarch64",
    any(
        feature = "exec-private-init",
        feature = "loader-private-runtime",
        feature = "exec-private-successor",
        feature = "exec-native-injection"
    )
))]
compile_error!(
    "reverie-inguest exec-private features are not supported on aarch64 (exec_private is x86-64 only)"
);

/// The invoking test's full module path plus its function name, for
/// [`run_isolated`]: derived, never hand-typed, so a rename cannot leave a
/// stale `--exact` literal behind. Defined before the module declarations so
/// every test module below can name it as `crate::isolated_name!`.
#[cfg(test)]
macro_rules! isolated_name {
    ($f:ident) => {
        concat!(module_path!(), "::", stringify!($f))
    };
}
#[cfg(test)]
pub(crate) use isolated_name;

pub mod arch;
pub mod bootstrap;
pub mod bootstrap_recipe;
// The core dependency is optional here, and the preload lookup isn't, so
// this one file comes in by path rather than through reverie-core.
#[path = "../../reverie/src/cargo_layout.rs"]
#[doc(hidden)]
pub mod cargo_layout;
pub mod dispatch;
pub mod exec_attach_abi;
pub mod fmt;
pub mod fork;
pub mod guest;
#[cfg(all(feature = "coordinator-rpc", feature = "exec-private-init"))]
#[doc(hidden)]
pub mod initial_image_stats;
#[cfg(feature = "launcher")]
pub mod launcher;
pub mod lifecycle;
#[cfg(feature = "exec-native-injection")]
pub mod native_exec_sources;
/// Explicit private-musl libc/TLS mechanism; never enables startup or readiness.
#[cfg(all(feature = "loader-private-runtime", target_env = "musl"))]
pub mod private_runtime;
pub use reverie_syscalls::reserved_fds;
pub mod seccomp;
pub mod signal;
#[cfg(feature = "coordinator-rpc")]
pub mod stats;
pub mod sync;
pub mod trap;
mod r#unsafe;

#[cfg(feature = "coordinator-rpc")]
pub mod rpc;

#[cfg(feature = "coordinator-rpc")]
pub mod tool_host;

use std::env;
use std::ffi::OsStr;
use std::io;
use std::path::PathBuf;
use std::process::Command;

use crate::dispatch::PassthroughDispatcher;
use crate::dispatch::SyscallDispatcher;
use crate::dispatch::SyscallEvent;
use crate::lifecycle::InProcessSeccomp;
use crate::lifecycle::LifecycleController;
use crate::lifecycle::RuntimeConfig;

/// Environment variable selecting a built-in tool for the standalone cdylib.
pub const TOOL_ENV: &str = "REVERIE_INGUEST_TOOL";
/// Environment variable overriding the located preload library path.
pub const LIB_ENV: &str = "REVERIE_INGUEST_LIB";

/// The built-in tools the standalone `LD_PRELOAD` cdylib can install.
///
/// Real backends register their own [`SyscallDispatcher`]; these exist so the
/// `.so` is useful and testable on its own.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BuiltinTool {
    /// Forward every syscall (with the shared fail-closed guards). Proves the
    /// trap path end to end without altering guest behavior.
    Passthrough,
    /// Forward everything except `getpid`, which returns [`SPOOF_PID`]. Proves
    /// the trap can *mutate* a syscall result.
    SpoofGetpid,
}

/// The value [`BuiltinTool::SpoofGetpid`] returns for `getpid`.
pub const SPOOF_PID: i64 = 424_242;

impl BuiltinTool {
    fn as_str(self) -> &'static str {
        match self {
            Self::Passthrough => "passthrough",
            Self::SpoofGetpid => "spoof-getpid",
        }
    }

    fn parse(value: &OsStr) -> Option<Self> {
        if value == OsStr::new("passthrough") {
            Some(Self::Passthrough)
        } else if value == OsStr::new("spoof-getpid") {
            Some(Self::SpoofGetpid)
        } else {
            None
        }
    }

    fn into_dispatcher(self) -> Box<dyn SyscallDispatcher> {
        match self {
            Self::Passthrough => Box::new(PassthroughDispatcher::new()),
            Self::SpoofGetpid => Box::new(SpoofGetpidDispatcher),
        }
    }
}

/// A demo dispatcher that spoofs `getpid` and forwards everything else.
struct SpoofGetpidDispatcher;

impl SyscallDispatcher for SpoofGetpidDispatcher {
    fn dispatch(&self, event: &mut SyscallEvent) {
        // AUTONOMOUS-BOT-IMPLEMENTED
        if event.number() == libc::SYS_getpid {
            event.set_result(SPOOF_PID);
            return;
        }
        PassthroughDispatcher::new().dispatch(event);
    }
}

/// Install the runtime with a caller-provided dispatcher and controller.
///
/// This is the library entry point for e9patch/liteinst. Registers `dispatcher`,
/// then installs `controller` (which puts the SIGSYS handler and seccomp filter
/// in place).
///
/// # Safety
///
/// Installs process-global, irreversible state. Call exactly once, before
/// untrusted application threads start.
pub unsafe fn install(
    dispatcher: Box<dyn SyscallDispatcher>,
    controller: &dyn LifecycleController,
    config: &RuntimeConfig,
) -> io::Result<()> {
    trap::set_dispatcher(dispatcher);
    unsafe { controller.install(config) }
}

/// Install a built-in tool with the default in-process controller.
///
/// # Safety
///
/// See [`install`].
pub unsafe fn install_builtin(tool: BuiltinTool) -> io::Result<()> {
    let config = RuntimeConfig::default();
    unsafe { install(tool.into_dispatcher(), &InProcessSeccomp, &config) }
}

/// Install a shared built-in with an explicit storage choice. Existing
/// [`install_builtin`] callers keep the generic controller and old backing.
///
/// # Safety
/// See [`install`].
pub unsafe fn install_builtin_with_stack_backing(
    tool: BuiltinTool,
    backing: crate::guest::tool_region::StackBacking,
) -> io::Result<()> {
    let config = RuntimeConfig::default();
    let controller = InProcessSeccomp::with_stack_backing(backing);
    unsafe { install(tool.into_dispatcher(), &controller, &config) }
}

/// Read [`TOOL_ENV`] and, if it names a built-in tool, install the runtime.
///
/// Absent env var → the preload is inert (returns `Ok(())`), so an unrelated
/// process that happens to have the `.so` on `LD_PRELOAD` is unaffected.
pub fn initialize_from_environment() -> io::Result<()> {
    let Some(value) = env::var_os(TOOL_ENV) else {
        return Ok(());
    };
    let tool = BuiltinTool::parse(&value).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported {TOOL_ENV} value {value:?}"),
        )
    })?;
    unsafe { install_builtin(tool) }
}

/// Locate the preload cdylib beside the current executable, or via [`LIB_ENV`].
pub fn preload_library_path() -> io::Result<PathBuf> {
    if let Some(path) = env::var_os(LIB_ENV) {
        let path = PathBuf::from(path);
        return path.is_file().then_some(path).ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, format!("{LIB_ENV} is not a file"))
        });
    }

    let executable = env::current_exe()?;
    let parent = executable.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "current executable has no parent")
    })?;
    cargo_layout::cargo_sibling_artifact_candidates(parent, "libreverie_inguest.so")
        .into_iter()
        .find(|path| path.is_file())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "cannot find libreverie_inguest.so beside {}",
                    executable.display()
                ),
            )
        })
}

/// Configure `command` to load the runtime and select a built-in `tool`.
///
/// Prepends the located cdylib to `LD_PRELOAD` and sets [`TOOL_ENV`].
pub fn configure_command(command: &mut Command, tool: BuiltinTool) -> io::Result<()> {
    let mut preload = preload_library_path()?.into_os_string();
    if let Some(existing) = env::var_os("LD_PRELOAD").filter(|value| !value.is_empty()) {
        preload.push(OsStr::new(":"));
        preload.push(existing);
    }
    command
        .env("LD_PRELOAD", preload)
        .env(TOOL_ENV, tool.as_str());
    Ok(())
}

// TODO-HUMAN-REVIEW(#100): this constructor installs process-wide
// signal and seccomp state. Only a human reviewer may clear this marker.
/// Constructor entry point invoked by the dynamic loader for the cdylib.
///
/// # Safety
///
/// The loader must call this exactly once before application threads start.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn reverie_inguest_initialize() {
    if let Err(error) = initialize_from_environment() {
        eprintln!(
            "reverie-inguest initialization failed: {}",
            crate::guest::support::describe_io_error(&error)
        );
        // libc's _exit, not a raw exit_group from this library: an exit_group
        // issued from the runtime's own code bypasses the runtime's exit path,
        // so an installed runtime would not report the process's statistics
        // to the coordinator. The process ends here, so an interposed _exit
        // can change only a heap that is about to disappear.
        unsafe { libc::_exit(127) };
    }
}

#[cfg(feature = "preload-constructor")]
#[used]
#[unsafe(link_section = ".init_array")]
static REVERIE_INGUEST_INIT: unsafe extern "C" fn() = reverie_inguest_initialize;

/// Serializes the long-window forked-child holders (the five
/// `before_seize`-sleep supervisor tests and every
/// `native_exec_tests::isolated` fork) with the prepared-stdio
/// tests in one libtest process. Such a child inherits every open
/// parent pipe writer, so a concurrent stdio test can otherwise
/// miss POLLHUP until that child execs or exits. Gated to the
/// test subsets that fork (`exec-stop` or
/// `exec-native-injection`) so it is not dead code in other
/// test builds.
#[cfg(all(test, any(feature = "exec-stop", feature = "exec-native-injection")))]
static FORKED_CHILD_TEST_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(all(test, any(feature = "exec-stop", feature = "exec-native-injection")))]
pub(crate) fn forked_child_test_guard() -> std::sync::MutexGuard<'static, ()> {
    FORKED_CHILD_TEST_MUTEX
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Runs `body` alone in a re-executed test-binary child selected by `--exact
/// name`, for tests whose assertions depend on this process's descriptor
/// table, one-shot process globals, or last-holder socket state: under
/// parallel libtest every other test thread shares that state, and a fork
/// child only inherits a racy snapshot of it. The child is a fresh process
/// (clean table, fresh statics, its own limits); a test that itself needs a
/// fork forks inside `body`, in that single-threaded child. The parent
/// requires the child's named-test line and 1-passed summary, so a wrong
/// `name` running zero tests fails here instead of passing. The 60-second bound is a wall
/// backstop against a wedged child, not a work budget; it stays above the
/// 30-second supervisors nested tests run themselves, so their kill, reap
/// and diagnostics run first.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn run_isolated(name: &str, body: impl FnOnce()) {
    run_isolated_bounded(name, body, std::time::Duration::from_secs(60));
}

#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn run_isolated_bounded(name: &str, body: impl FnOnce(), backstop: std::time::Duration) {
    const CHILD: &str = "REVERIE_INGUEST_ISOLATED_CHILD";
    // Callers pass `isolated_name!` (crate-qualified); libtest names carry
    // no crate segment.
    let exact = name.strip_prefix("reverie_inguest::").unwrap_or(name);
    if std::env::var(CHILD).ok().as_deref() == Some(exact) {
        body();
        return;
    }
    // Capture through a file, not pipes: a fork grandchild inside `body`
    // inherits the child's descriptors, and a pipe's EOF would then wait
    // for that grandchild too — past the backstop, with no test to blame.
    static SPAWN_COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let capture = std::env::temp_dir().join(format!(
        "reverie-isolated-{}-{}.log",
        std::process::id(),
        SPAWN_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let log = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&capture)
        .unwrap();
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", exact, "--test-threads=1", "--include-ignored"])
        .env(CHILD, exact)
        .stdin(std::process::Stdio::null())
        .stdout(log.try_clone().unwrap())
        .stderr(log);
    // Own process group so the backstop ends fork grandchildren too.
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    // Fresh-process isolation must include the descriptor table: the exec
    // would inherit whatever non-CLOEXEC descriptors the parent test
    // process holds (pidfds, sockets), which can crowd the child's table
    // to EMFILE under full-suite load. Closing above stderr in pre_exec
    // runs once, at this spawn only: a body that itself self-execs with
    // deliberately inherited descriptors is unaffected.
    unsafe {
        std::os::unix::process::CommandExt::pre_exec(&mut command, || {
            if libc::syscall(libc::SYS_close_range, 3_u32, u32::MAX, 0_u32) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().unwrap();
    // Observe exit with WNOWAIT so the leader stays unreaped — and its
    // group id reserved — until descendants are counted and killed; only
    // then reap. (Same pattern as installed_stack_tests::isolated.)
    let group_members = |pgid: u32| -> usize {
        let mut count = 0;
        if let Ok(entries) = std::fs::read_dir("/proc") {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name) = name.to_str() else { continue };
                if !name.bytes().all(|byte| byte.is_ascii_digit()) {
                    continue;
                }
                let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
                    continue;
                };
                let Some((_, fields)) = stat.rsplit_once(')') else {
                    continue;
                };
                if fields
                    .split_whitespace()
                    .nth(2)
                    .is_some_and(|group| group == pgid.to_string())
                {
                    count += 1;
                }
            }
        }
        count
    };
    let deadline = std::time::Instant::now() + backstop;
    let mut exited = false;
    loop {
        let mut info = core::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
        let result = unsafe {
            libc::waitid(
                libc::P_PID,
                child.id(),
                info.as_mut_ptr(),
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        assert_eq!(result, 0, "waitid: {}", std::io::Error::last_os_error());
        if unsafe { info.assume_init().si_pid() } != 0 {
            exited = true;
            break;
        }
        if std::time::Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    // A descendant outliving the child (the unreaped leader is the only
    // legitimate remaining member) is a leak this isolation exists to
    // refuse. Kill the group in both cases, then reap the leader.
    let leaked = exited && group_members(child.id()) > 1;
    // SAFETY: the child leads its own group (process_group(0)), so the
    // negated pid names exactly its group.
    unsafe { libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL) };
    let status = child.wait().ok();
    // Read and remove the capture before any failure is reported, so no
    // panic can drop the child's output or leave the file behind for a
    // later reused pid to collide with at create_new.
    let output = std::fs::File::open(&capture)
        .and_then(|mut file| {
            use std::io::Read;
            let mut bytes = Vec::new();
            file.by_ref()
                .take(4 * 1024 * 1024)
                .read_to_end(&mut bytes)
                .map(|_| bytes)
        })
        .unwrap_or_default();
    let _ = std::fs::remove_file(&capture);
    let output = String::from_utf8_lossy(&output);
    // The test's own output can land on libtest's `test NAME ...` line
    // (a print without newline pushes `ok` to the next line), so require
    // the named-test line plus the child's 1-passed summary: a zero-test
    // child prints neither.
    let named = output
        .lines()
        .any(|line| line.starts_with(&format!("test {exact} ...")))
        && output.contains("test result: ok. 1 passed");
    assert!(
        exited && status.is_some_and(|status| status.success()) && !leaked && named,
        "{} (exited={exited} status={status:?} leaked={leaked} named={named}): {output}",
        if exited {
            "isolated child failed"
        } else {
            "isolated child exceeded its wall backstop"
        }
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_tool_names_round_trip() {
        for tool in [BuiltinTool::Passthrough, BuiltinTool::SpoofGetpid] {
            let name = tool.as_str();
            assert_eq!(BuiltinTool::parse(OsStr::new(name)), Some(tool));
        }
        assert_eq!(BuiltinTool::parse(OsStr::new("nope")), None);
    }

    #[test]
    fn isolated_backstop_kills_wedged_child_and_grandchild() {
        const NOTE: &str = "reverie-isolated-grandchild-note";
        let setup = std::env::var_os("REVERIE_INGUEST_ISOLATED_CHILD").is_none();
        let note = std::env::temp_dir().join(format!("{NOTE}-{}", std::process::id()));
        if setup {
            let _ = std::fs::remove_file(&note);
        }
        let result = std::panic::catch_unwind(|| {
            crate::run_isolated_bounded(
                crate::isolated_name!(isolated_backstop_kills_wedged_child_and_grandchild),
                || {
                    let grandchild = unsafe { libc::fork() };
                    assert!(grandchild >= 0);
                    if grandchild == 0 {
                        std::thread::sleep(std::time::Duration::from_secs(60));
                        unsafe { libc::_exit(0) };
                    }
                    let note =
                        std::env::temp_dir().join(format!("{NOTE}-{}", unsafe { libc::getppid() }));
                    std::fs::write(note, grandchild.to_string()).unwrap();
                    std::thread::sleep(std::time::Duration::from_secs(60));
                },
                std::time::Duration::from_secs(8),
            );
        });
        if !setup {
            return;
        }
        let payload = result.unwrap_err();
        let message = payload
            .downcast_ref::<String>()
            .map(|text| text.as_str())
            .or_else(|| payload.downcast_ref::<&str>().copied())
            .unwrap_or("");
        assert!(message.contains("wall backstop"), "{message}");
        let grandchild: i32 = std::fs::read_to_string(&note)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let _ = std::fs::remove_file(&note);
        // The group kill must have ended the grandchild too; allow its
        // reaper a brief moment, then require it gone. A zombie counts
        // as dead: kill(pid, 0) still succeeds on one.
        let mut gone = false;
        for _ in 0..200 {
            if unsafe { libc::kill(grandchild, 0) } == -1
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
            {
                gone = true;
                break;
            }
            if let Ok(stat) = std::fs::read_to_string(format!("/proc/{grandchild}/stat"))
                && stat
                    .rsplit_once(')')
                    .and_then(|(_, fields)| fields.split_whitespace().next())
                    == Some("Z")
            {
                gone = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(gone, "grandchild {grandchild} survived the backstop");
    }

    #[test]
    fn isolated_child_closes_inherited_descriptors() {
        const NOTE: &str = "reverie-isolated-fd-note";
        // In the child, dispatch straight to the body: recreating the
        // parent setup here would open a fresh descriptor at the very
        // number under test.
        let setup = std::env::var_os("REVERIE_INGUEST_ISOLATED_CHILD").is_none();
        let note = std::env::temp_dir().join(format!("{NOTE}-{}", std::process::id()));
        let inherited = if setup {
            let inherited = unsafe { libc::eventfd(0, 0) };
            assert!(inherited >= 3, "eventfd failed: {inherited}");
            std::fs::write(&note, inherited.to_string()).unwrap();
            inherited
        } else {
            -1
        };
        crate::run_isolated(
            crate::isolated_name!(isolated_child_closes_inherited_descriptors),
            || {
                let text = std::fs::read_to_string(
                    std::env::temp_dir().join(format!("{NOTE}-{}", unsafe { libc::getppid() })),
                )
                .unwrap();
                let fd: i32 = text.trim().parse().unwrap();
                assert_eq!(unsafe { libc::fcntl(fd, libc::F_GETFD) }, -1);
                assert_eq!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(libc::EBADF)
                );
            },
        );
        if setup {
            assert!(unsafe { libc::fcntl(inherited, libc::F_GETFD) } >= 0);
            unsafe { libc::close(inherited) };
            let _ = std::fs::remove_file(&note);
        }
    }

    #[test]
    fn spoof_dispatcher_keeps_shared_fail_closed_guards() {
        let dispatcher = SpoofGetpidDispatcher;
        let mut mask_args = [0; 6];
        mask_args[0] = libc::SIG_BLOCK as u64;
        mask_args[1] = 0xdead_beef;
        let mut mask = SyscallEvent::new(libc::SYS_rt_sigprocmask, mask_args, 0);
        dispatcher.dispatch(&mut mask);
        assert_eq!(mask.result(), Some(-i64::from(libc::EPERM)));

        let mut exec = SyscallEvent::new(libc::SYS_execve, [0; 6], 0);
        dispatcher.dispatch(&mut exec);
        assert_eq!(exec.result(), Some(-i64::from(libc::ENOTSUP)));
    }
}
