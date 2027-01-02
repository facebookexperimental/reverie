/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The in-guest half of attach-around-exec ([`crate::exec_attach_abi`]).
//!
//! The route is armed in a process image when its launcher bound the exec
//! socket beside the coordinator socket (or, in an image a process of the run
//! executed, when its successor record names that socket). An exec the Tool
//! injects then runs while the launcher's exec service holds the calling
//! thread: the runtime hands the new image a version 5 bootstrap (the gate
//! page, the exec window's answer page, the launch's fields, the successor
//! record and the Tool's handoff), makes sure the new image's loader loads the
//! runtime (`LD_PRELOAD`), asks the service, and executes through its gate.
//! The launcher maps the gate page and the answer page and installs the exec
//! window's `SIGSYS` action in the new image before its first instruction; the
//! new image's runtime adopts both pages.
//!
//! Everything here runs inside the runtime's `SIGSYS` handler, where `SIGSYS`
//! is blocked: a syscall that missed the gate would end the process. So every
//! call is raw, through the gate, and so is the close of every descriptor
//! ([`GateFd`]).
//!
//! An exec that the runtime can't carry across is refused by name, and never
//! with an errno of the runtime's own calls: natively, such an exec can still
//! succeed (in a process whose descriptor table is full, say). Only the errno
//! of the exec itself is the kernel's answer to the guest.

use core::sync::atomic::AtomicBool;
use core::sync::atomic::Ordering;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::path::PathBuf;
use std::sync::OnceLock;

use reverie::ExecHandoffSite;
use reverie::FilterInstallAnswer;
use reverie::Pid;
use reverie::syscalls::Errno;

use crate::bootstrap::SUCCESSOR_GATE_PAGE_BYTES;
use crate::bootstrap::SUCCESSOR_HANDOFF_MAX_BYTES;
use crate::bootstrap::SuccessorRecord;
#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
use crate::exec_attach_abi::ExecAttachNotice;
use crate::exec_attach_abi::ExecAttachRequest;
use crate::exec_attach_abi::FLAG_TSC_FAULTING;
#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
use crate::exec_attach_abi::NOTICE_REASON_MAX_BYTES;
use crate::exec_attach_abi::REPLY_ATTACHED;
use crate::exec_attach_abi::REPLY_BOOTSTRAP_REFUSED;
use crate::exec_attach_abi::REPLY_SEIZE_REFUSED;
use crate::sync::SpinMutex;
use crate::r#unsafe::ExecCall;
use crate::r#unsafe::GateFd;

/// What every exec of this image hands on unchanged.
struct Route {
    /// Where the exec service of this image's launch listens.
    exec_socket: PathBuf,
    /// The runtime library each new image must load.
    runtime: PathBuf,
    /// This runtime's own settings, in its backend's encoding
    /// (`PatchHost::successor_selectors`).
    selectors: Vec<u8>,
}

static ROUTE: OnceLock<Route> = OnceLock::new();

/// Set in the child of a copying vfork. Its parent waits for the child to
/// exit (the copying vfork's only completion boundary), so an exec the child
/// completed would leave the parent waiting through the whole new program;
/// the route stays closed there and the exec keeps its refusal.
static COPYING_VFORK_CHILD: AtomicBool = AtomicBool::new(false);

/// The Tool's handoff for the next exec of this process (`set_exec_handoff`).
pub(crate) static HANDOFF: SpinMutex<Option<Vec<u8>>> = SpinMutex::new(None);

/// The Tool's answer to a seccomp filter install in the exec window of the
/// next exec of this process (`set_exec_filter_install_answer`); unset means
/// undeclared.
pub(crate) static FILTER_INSTALL_ANSWER: SpinMutex<Option<FilterInstallAnswer>> =
    SpinMutex::new(None);

/// The most environment entries the route rewrites. Linux takes more, up to a
/// quarter of the stack limit in bytes, so an exec past this is refused by
/// name: executed as it is, the new image would start without the runtime.
const MAX_ENVIRONMENT_ENTRIES: usize = 1 << 16;
/// Linux's bound on one environment entry, its NUL included
/// (`MAX_ARG_STRLEN`, 32 pages); it fails the exec past it.
const MAX_ENTRY_BYTES: usize = 32 * 4096;

/// Arm the route for this process image, once, after the coordinator
/// connection exists: from the successor record when this image has one,
/// else when the exec socket exists beside `coordinator`. `selectors` is this
/// runtime's own settings, for the images it executes.
#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
pub(crate) fn arm(coordinator: &Path, selectors: Vec<u8>) {
    if ROUTE.get().is_some() {
        return;
    }
    let route = match crate::bootstrap::bootstrap_successor() {
        Some(record) => Some((record.exec_socket.clone(), record.runtime.clone())),
        None => coordinator
            .parent()
            .map(|directory| directory.join(crate::exec_attach_abi::EXEC_ATTACH_SOCKET))
            .filter(|socket| path_exists(socket))
            .and_then(|exec_socket| preloadable_runtime().map(|runtime| (exec_socket, runtime))),
    };
    if let Some((exec_socket, runtime)) = route {
        let _ = ROUTE.set(Route {
            exec_socket,
            runtime,
            selectors,
        });
    }
}

/// Tells the launcher how this successor image's runtime got on. `Ok` in an
/// image that isn't one. An error means the launcher didn't hear it, and would
/// take this image's later end for a failed start.
#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
pub(crate) fn announce(notice: ExecAttachNotice) -> std::io::Result<()> {
    announce_bytes(&notice.encode())
}

/// Tells the launcher why this successor image's runtime could not install.
/// The caller ends the process either way, so a launcher that can't be reached
/// learns of the failure from the death itself.
#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
pub(crate) fn announce_failure(reason: &str) {
    let reason = &reason.as_bytes()[..reason.len().min(NOTICE_REASON_MAX_BYTES)];
    let notice = ExecAttachNotice::InstallFailed {
        reason_bytes: reason.len() as u32,
    };
    let mut message = notice.encode().to_vec();
    message.extend_from_slice(reason);
    let _ = announce_bytes(&message);
}

#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
fn announce_bytes(message: &[u8]) -> std::io::Result<()> {
    let Some(record) = crate::bootstrap::bootstrap_successor() else {
        return Ok(());
    };
    let failed = |what: &str| {
        std::io::Error::other(format!(
            "the launcher's exec service could not be told how this image's start went: {what}"
        ))
    };
    let socket = connect(&record.exec_socket).map_err(|error| failed(&error.to_string()))?;
    // A fresh socket's buffer takes the whole message or none of it.
    let sent = crate::r#unsafe::terminal_send_nowait(socket.number(), message);
    if sent == message.len() as i64 {
        Ok(())
    } else {
        Err(failed("the message was not taken"))
    }
}

/// Why the exec service could not be reached.
#[derive(Debug)]
enum Unreachable {
    /// No socket could be made.
    Socket(Errno),
    /// The path doesn't fit a Unix socket address.
    PathTooLong,
    /// Nobody answers there.
    NoAnswer(Errno),
}

impl core::fmt::Display for Unreachable {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Socket(errno) => write!(f, "no socket ({errno})"),
            Self::PathTooLong => f.write_str("its path is too long for a Unix socket address"),
            Self::NoAnswer(errno) => write!(f, "no answer ({errno})"),
        }
    }
}

/// A new close-on-exec connection to the exec service, through the gate.
fn connect(exec_socket: &Path) -> Result<GateFd, Unreachable> {
    let socket = crate::r#unsafe::unix_stream_socket()
        .map_err(|errno| Unreachable::Socket(Errno::new(errno)))?;
    match crate::r#unsafe::connect_unix(socket.number(), exec_socket.as_os_str().as_bytes()) {
        Some(connected) if connected >= 0 => Ok(socket),
        Some(error) => Err(Unreachable::NoAnswer(Errno::new(-error as i32))),
        None => Err(Unreachable::PathTooLong),
    }
}

/// Whether an exec the Tool injects in this process goes through the route.
pub(crate) fn open() -> bool {
    ROUTE.get().is_some() && !COPYING_VFORK_CHILD.load(Ordering::Acquire)
}

/// The route's site for `Guest::exec_handoff_supported`: the calling thread's
/// physical ID, read through the gate.
pub(crate) fn handoff_site() -> Option<ExecHandoffSite> {
    open().then(|| {
        // SAFETY: gettid takes no arguments.
        let tid = i64::from(crate::r#unsafe::current_tid());
        ExecHandoffSite::new(Pid::from_raw(tid as i32))
    })
}

/// `Guest::set_exec_handoff`: keep `bytes` for the next exec of this process.
pub(crate) fn set_handoff(bytes: Vec<u8>) -> Result<(), Errno> {
    if !open() {
        return Err(Errno::ENOSYS);
    }
    if bytes.len() > SUCCESSOR_HANDOFF_MAX_BYTES {
        return Err(Errno::E2BIG);
    }
    *HANDOFF.lock() = Some(bytes);
    Ok(())
}

/// `Guest::set_exec_filter_install_answer`: keep `answer` for the next exec
/// of this process, whose bootstrap carries it as its answer page.
pub(crate) fn set_filter_install_answer(answer: FilterInstallAnswer) -> Result<(), Errno> {
    if !open() {
        return Err(Errno::ENOSYS);
    }
    *FILTER_INSTALL_ANSWER.lock() = Some(answer);
    Ok(())
}

/// Takes what the Tool set for the next exec of this process (`set_handoff`,
/// `set_filter_install_answer`): the handoff, empty when none is set, and the
/// answer, `FilterInstallAnswer::Undeclared` when none is set. Every exec
/// attempt takes them once, so they are that attempt's alone: `forward` takes
/// them before anything that can fail and carries them into the new image,
/// and an exec that does not enter the route takes them where it fails or
/// where another route takes it (host.rs). A failed exec thus drops them,
/// and a later exec carries no handoff and an undeclared answer unless the
/// Tool sets them again. A take, never a store: what another thread sets
/// after the take stays for the next exec.
pub(crate) fn take_exec_state() -> (Vec<u8>, FilterInstallAnswer) {
    let handoff = HANDOFF.lock().take().unwrap_or_default();
    let answer = FILTER_INSTALL_ANSWER.lock().take().unwrap_or_default();
    (handoff, answer)
}

/// Sets a handoff as a Tool would, in a process that has no route.
#[cfg(all(test, feature = "exec-native-injection"))]
pub(crate) fn set_handoff_for_test() {
    *HANDOFF.lock() = Some(vec![1]);
}

/// Whether a later exec would carry a handoff or an answer a Tool set.
#[cfg(all(test, feature = "exec-native-injection"))]
pub(crate) fn exec_state_is_set() -> bool {
    HANDOFF.lock().is_some() || FILTER_INSTALL_ANSWER.lock().is_some()
}

/// The answer page (page 1 of a version 5 bootstrap) for `answer`, in the
/// format `bootstrap::answer_page_format_error` checks and the exec window
/// reads: all zero for an undeclared answer; for a declared one, the mode
/// byte, the admitted flags and the four errnos, each 1 to 4095 by
/// `reverie::DeclaredFilterInstallAnswer`'s construction.
fn answer_page(
    answer: &FilterInstallAnswer,
) -> Box<[u8; crate::bootstrap::SUCCESSOR_ANSWER_PAGE_BYTES]> {
    use crate::bootstrap::ANSWER_FLAGS_ADMITTED_OFFSET;
    use crate::bootstrap::ANSWER_FLAGS_ERRNO_OFFSET;
    use crate::bootstrap::ANSWER_MODE_DECLARED;
    use crate::bootstrap::ANSWER_MODE_OFFSET;
    use crate::bootstrap::ANSWER_NULL_ERRNO_OFFSET;
    use crate::bootstrap::ANSWER_PRCTL_ERRNO_OFFSET;
    use crate::bootstrap::ANSWER_SECCOMP_ERRNO_OFFSET;
    let mut page = Box::new([0_u8; crate::bootstrap::SUCCESSOR_ANSWER_PAGE_BYTES]);
    if let FilterInstallAnswer::Declared(declared) = answer {
        page[ANSWER_MODE_OFFSET] = ANSWER_MODE_DECLARED;
        let flags = ANSWER_FLAGS_ADMITTED_OFFSET..ANSWER_FLAGS_ADMITTED_OFFSET + 4;
        page[flags].copy_from_slice(&declared.flags_admitted().to_le_bytes());
        for (offset, errno) in [
            (ANSWER_FLAGS_ERRNO_OFFSET, declared.flags_errno()),
            (ANSWER_NULL_ERRNO_OFFSET, declared.null_errno()),
            (ANSWER_SECCOMP_ERRNO_OFFSET, declared.seccomp_errno()),
            (ANSWER_PRCTL_ERRNO_OFFSET, declared.prctl_errno()),
        ] {
            let errno = (errno.into_raw() as u16).to_le_bytes();
            page[offset..offset + 2].copy_from_slice(&errno);
        }
    }
    page
}

/// Called in the child of a copying vfork.
pub(crate) fn mark_copying_vfork_child() {
    COPYING_VFORK_CHILD.store(true, Ordering::Release);
}

/// In a fork child, forgets what the Tool set for the next exec of its parent
/// (`set_handoff`, `set_filter_install_answer`). That exec is the parent's,
/// which keeps them; the child's own next exec carries no handoff and an
/// undeclared answer unless the Tool sets them again there. Called in every
/// fork child the Tool host finishes, a copying vfork's included
/// (`ToolHost::reinit_after_fork`), right after it force-released both locks
/// with its own.
pub(crate) fn forget_exec_state_in_fork_child() {
    // A thread that does not exist here may have held either lock mid-store
    // at the fork instant. `set_handoff`'s store drops the old bytes under the
    // lock, so the copied handoff may be torn or already freed: it is moved
    // out and forgotten, never dropped, as the Tool host forgets its copied
    // birth-stack map. The answer is plain data without a destructor, so a
    // store over whatever was copied is sound.
    core::mem::forget(HANDOFF.lock().take());
    *FILTER_INSTALL_ANSWER.lock() = None;
}

/// Why an exec through the route did not run.
pub(crate) enum ExecRouteFailure {
    /// Linux failed the exec itself with this errno, which the guest gets
    /// untagged, as it would without the runtime.
    Kernel(Errno),
    /// The route cannot serve this exec: a named refusal.
    Refused(&'static str),
}

/// Execute `call(args)` through the route. Returns only when the exec did not
/// happen; the guest's own mask is `guest_mask`.
///
/// Called inside the runtime's `SIGSYS` handler, on the calling guest thread,
/// after every admission check of the exec; `args` are the guest's own.
pub(crate) fn forward(call: ExecCall, args: [u64; 6], guest_mask: u64) -> ExecRouteFailure {
    // This attempt's handoff and answer, taken before anything below can
    // fail: every return drops them (`take_exec_state`).
    let (handoff, answer) = take_exec_state();
    let Some(Route {
        exec_socket,
        runtime,
        selectors,
    }) = ROUTE.get()
    else {
        return ExecRouteFailure::Refused("the exec route is not armed in this process");
    };
    let Some((coordinator, tool_data)) = crate::bootstrap::bootstrap_launch() else {
        return ExecRouteFailure::Refused(
            "this process image took no launch bootstrap, so it has none to hand to the new image",
        );
    };
    if !crate::trap::fixed_gates_published() {
        return ExecRouteFailure::Refused(
            "this process has no fixed gate page, which the new image needs under the inherited filter",
        );
    }
    let Some(filters) = crate::r#unsafe::seccomp_filter_count() else {
        return ExecRouteFailure::Refused("this process's Seccomp_filters count cannot be read");
    };
    let Ok(filters) = u32::try_from(filters) else {
        return ExecRouteFailure::Refused("this process's Seccomp_filters count is out of range");
    };
    let envp_index = match call {
        ExecCall::Execve => 2,
        ExecCall::Execveat => 3,
    };
    let mut args = args;
    let environment = match environment_with_runtime(args[envp_index], runtime) {
        Rewrite::Done(environment) => {
            args[envp_index] = environment.pointers.as_ptr() as u64;
            Some(environment)
        }
        Rewrite::KernelFails => None,
        Rewrite::Refused(reason) => return ExecRouteFailure::Refused(reason),
    };
    let Some(gate_page) = own_gate_page() else {
        return ExecRouteFailure::Refused("this process's fixed gate page cannot be read");
    };
    // The Tool output socket, when the embedder reserved one, goes to the new
    // image as a copy without close-on-exec.
    let tool_output = crate::guest::protect::tool_output_fd()
        .map(crate::r#unsafe::duplicate_descriptor)
        .transpose();
    let Ok(tool_output) = tool_output else {
        return ExecRouteFailure::Refused(
            "the Tool output descriptor could not be copied for the new image",
        );
    };
    let record = SuccessorRecord {
        exec_socket: exec_socket.clone(),
        runtime: runtime.clone(),
        seccomp_filters: filters,
        guest_filter: super::guest_filter_admitted(),
        tool_output_fd: tool_output.as_ref().map(GateFd::number),
        selectors: selectors.clone(),
        handoff,
        answer_page: answer_page(&answer),
    };
    let built = crate::bootstrap::create_successor_bootstrap(
        coordinator,
        crate::bootstrap::bootstrap_stats_coordinator(),
        crate::bootstrap::bootstrap_site_patching(),
        None,
        tool_data,
        &record,
        &gate_page,
    );
    let bootstrap = match built {
        Ok(bootstrap) => GateFd::from(bootstrap),
        // Of the calls that build it, only memfd_create answers EACCES.
        Err(error) if error.raw_os_error() == Some(libc::EACCES) => {
            return ExecRouteFailure::Refused(
                "the kernel refuses the successor bootstrap's executable memfd, \
                 as vm.memfd_noexec=2 makes it",
            );
        }
        Err(error) if error.raw_os_error() == Some(libc::EFBIG) => {
            return ExecRouteFailure::Refused(
                "this process's file-size limit (RLIMIT_FSIZE) is too small for the successor \
                 bootstrap",
            );
        }
        Err(_) => {
            return ExecRouteFailure::Refused("the successor bootstrap could not be built");
        }
    };
    let failure = attach_and_execute(call, args, exec_socket, guest_mask, &bootstrap);
    drop(environment);
    failure
}

/// Ask the service, then execute; returns why the exec did not happen.
fn attach_and_execute(
    call: ExecCall,
    args: [u64; 6],
    exec_socket: &Path,
    guest_mask: u64,
    bootstrap: &GateFd,
) -> ExecRouteFailure {
    // Every signal stays blocked from the request to the exec (the new image
    // starts with them blocked until the launcher installs the guest's mask).
    // One that comes meanwhile waits for the new image, where a handler of the
    // old one no longer exists, as it would had it come just after the exec.
    let Ok(_blocked) = crate::r#unsafe::block_signals() else {
        return ExecRouteFailure::Refused("this thread's signals could not be blocked");
    };
    let socket = match connect(exec_socket) {
        Ok(socket) => socket,
        Err(unreachable) => {
            return ExecRouteFailure::Refused(match unreachable {
                Unreachable::Socket(_) => "no socket could be made to ask the launcher with",
                Unreachable::PathTooLong => {
                    "the exec socket's path is too long for a Unix socket address"
                }
                Unreachable::NoAnswer(_) => "the launcher's exec service does not answer",
            });
        }
    };
    match hold(&socket, guest_mask, bootstrap) {
        // Held: execute through the gate. A successful exec does not return.
        Ok(()) => {
            let recorded = crate::fork::lifecycle_table::PendingCall::issued(
                reverie::provider::lifecycle::CallKind::Exec,
                false,
            );
            let result = crate::r#unsafe::execute_image(call, args);
            recorded.failed(result);
            ExecRouteFailure::Kernel(Errno::new(-result as i32))
        }
        Err(reason) => ExecRouteFailure::Refused(reason),
    }
}

/// Asks the service on `socket` to hold this thread for an exec; returns once
/// it is held, or why it is not.
fn hold(socket: &GateFd, guest_mask: u64, bootstrap: &GateFd) -> Result<(), &'static str> {
    let faulting = crate::r#unsafe::tsc_faulting();
    let request = ExecAttachRequest {
        flags: if faulting { FLAG_TSC_FAULTING } else { 0 },
        mask: guest_mask,
        bootstrap_fd: bootstrap.number(),
        tid: crate::r#unsafe::current_tid(),
    }
    .encode();
    let mut sent = 0;
    while sent < request.len() {
        let wrote = crate::r#unsafe::write_descriptor(socket.number(), &request[sent..]);
        if wrote <= 0 {
            return Err("the exec request could not be sent to the launcher");
        }
        sent += wrote as usize;
    }
    let mut reply = 0xff_u8;
    let read = crate::r#unsafe::read_descriptor(socket.number(), core::slice::from_mut(&mut reply));
    if read != 1 {
        return Err("the launcher's exec service closed without a reply");
    }
    match reply {
        REPLY_ATTACHED => Ok(()),
        REPLY_SEIZE_REFUSED => Err("the launcher could not hold this thread for its exec"),
        REPLY_BOOTSTRAP_REFUSED => Err(
            "another thread closed or replaced the successor bootstrap's descriptor while this \
             one asked for its exec",
        ),
        _ => Err("the launcher refused the exec request"),
    }
}

/// The guest's environment for the new image, with the runtime first in every
/// `LD_PRELOAD` entry (or one such entry added). Every other entry keeps the
/// guest's own pointer, so the kernel still reads (and refuses) it as it
/// would.
///
/// The guest sees the runtime there, as it does in the first image: nothing
/// removes it from an environment, so a program that prints its environment
/// shows it. The added bytes also count against the kernel's limit, so an exec
/// within those bytes of it fails with E2BIG.
struct Environment {
    pointers: Vec<u64>,
    _strings: Vec<Vec<u8>>,
}

/// What became of the guest's environment.
enum Rewrite {
    /// The new image gets this one.
    Done(Environment),
    /// The kernel can't read the guest's own, or won't take it, and fails the
    /// exec given it as it is. (Another thread could repair it first; the
    /// launcher checks what the new image really got.)
    KernelFails,
    /// The kernel would take it, but no rewritten form of it.
    Refused(&'static str),
}

fn environment_with_runtime(envp: u64, runtime: &Path) -> Rewrite {
    const PRELOAD: &[u8] = b"LD_PRELOAD=";
    let runtime = runtime.as_os_str().as_bytes();
    let mut pointers = Vec::new();
    let mut strings = Vec::new();
    let mut seen_preload = false;
    if envp != 0 {
        loop {
            let mut word = [0_u8; 8];
            let read = envp
                .checked_add(8 * pointers.len() as u64)
                .map_or(0, |at| crate::r#unsafe::read_own_memory(at, &mut word));
            if read != word.len() {
                return Rewrite::KernelFails;
            }
            let entry = u64::from_ne_bytes(word);
            if entry == 0 {
                break;
            }
            if pointers.len() == MAX_ENVIRONMENT_ENTRIES {
                return Rewrite::Refused(
                    "the environment has more than 65536 entries, too many to put the runtime \
                     in, and without it the new image would run outside the runtime",
                );
            }
            let mut prefix = [0_u8; PRELOAD.len()];
            if crate::r#unsafe::read_own_memory(entry, &mut prefix) == prefix.len()
                && prefix == PRELOAD
            {
                seen_preload = true;
                let Some(own) = read_entry(entry) else {
                    return Rewrite::KernelFails;
                };
                if let Some(merged) = preload_with_runtime_first(&own[PRELOAD.len()..], runtime) {
                    if merged.len() > MAX_ENTRY_BYTES {
                        return Rewrite::Refused(
                            "LD_PRELOAD has no room left for the runtime within the kernel's \
                             limit on one entry",
                        );
                    }
                    pointers.push(merged.as_ptr() as u64);
                    strings.push(merged);
                    continue;
                }
            }
            pointers.push(entry);
        }
    }
    if !seen_preload && let Some(entry) = preload_with_runtime_first(b"", runtime) {
        pointers.push(entry.as_ptr() as u64);
        strings.push(entry);
    }
    pointers.push(0);
    Rewrite::Done(Environment {
        pointers,
        _strings: strings,
    })
}

/// The `LD_PRELOAD` entry, its NUL included, that names `runtime` before all
/// of the guest's own `value`, or `None` when `value` already does. The first
/// place is the runtime's, so the runtime is always loaded. Naming it first
/// doesn't run it first, since glibc runs the first preloaded library's
/// constructor last; constructors of the program's and the guest's preloaded
/// libraries run before it. A loader splits the value at colons and spaces, and
/// loads a library named twice once, so the guest's own value stays whole.
fn preload_with_runtime_first(value: &[u8], runtime: &[u8]) -> Option<Vec<u8>> {
    if value.split(|b| matches!(b, b':' | b' ')).next() == Some(runtime) {
        return None;
    }
    let mut entry = b"LD_PRELOAD=".to_vec();
    entry.extend_from_slice(runtime);
    if !value.is_empty() {
        entry.push(b':');
        entry.extend_from_slice(value);
    }
    entry.push(0);
    Some(entry)
}

/// The NUL-terminated environment entry at `address`, without its NUL; `None`
/// where the kernel fails an exec given it: part of it can't be read, or it is
/// longer than [`MAX_ENTRY_BYTES`].
fn read_entry(address: u64) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut chunk = [0_u8; 256];
    while bytes.len() < MAX_ENTRY_BYTES {
        let at = address.checked_add(bytes.len() as u64)?;
        let read = crate::r#unsafe::read_own_memory(at, &mut chunk);
        if read == 0 {
            return None;
        }
        if let Some(end) = chunk[..read].iter().position(|b| *b == 0) {
            bytes.extend_from_slice(&chunk[..end]);
            return (bytes.len() < MAX_ENTRY_BYTES).then_some(bytes);
        }
        bytes.extend_from_slice(&chunk[..read]);
    }
    None
}

/// The published gate page's bytes, if all of it can be read.
fn own_gate_page() -> Option<Vec<u8>> {
    let mut page = vec![0_u8; SUCCESSOR_GATE_PAGE_BYTES];
    let read = crate::r#unsafe::read_own_memory(crate::trap::FIXED_GATE_BASE, &mut page);
    (read == page.len()).then_some(page)
}

/// Whether `path` exists, by a raw `faccessat`.
#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
fn path_exists(path: &Path) -> bool {
    crate::r#unsafe::path_exists(path)
}

/// The file this runtime was loaded from, if an `LD_PRELOAD` can name it for an
/// image that starts in another directory: a loader splits the value at colons
/// and spaces.
#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
fn preloadable_runtime() -> Option<PathBuf> {
    crate::r#unsafe::own_library_path().filter(|path| {
        path.is_absolute()
            && !path
                .as_os_str()
                .as_bytes()
                .iter()
                .any(|b| b": ".contains(b))
    })
}

/// The version 5 bootstrap the successor fixture (`successor_install_tests`)
/// hands its image, built as `forward` builds one: `gate_page` at offset 0,
/// `answer_page` as page 1, and a record with `seccomp_filters` and
/// `guest_filter`, whose exec socket and runtime paths name nothing.
#[cfg(all(
    test,
    feature = "coordinator-rpc",
    feature = "rcb-clock",
    feature = "fixed-syscall-gates",
    target_arch = "x86_64"
))]
fn test_successor_bootstrap(
    coordinator: &Path,
    seccomp_filters: u32,
    guest_filter: bool,
    gate_page: &[u8],
    answer_page: &[u8; 4096],
) -> std::io::Result<std::os::fd::OwnedFd> {
    let record = SuccessorRecord {
        exec_socket: coordinator.with_extension("exec"),
        runtime: PathBuf::from("/nonexistent/runtime.so"),
        seccomp_filters,
        guest_filter,
        tool_output_fd: None,
        selectors: Vec::new(),
        handoff: Vec::new(),
        answer_page: Box::new(*answer_page),
    };
    crate::bootstrap::create_successor_bootstrap(
        coordinator,
        None,
        None,
        None,
        &[],
        &record,
        gate_page,
    )
}

#[cfg(test)]
mod environment_tests {
    use super::*;

    const RUNTIME: &str = "/r/lib.so";

    /// The entries a new image would get for `entries`, or what stops it.
    fn rewrite(entries: &[&[u8]]) -> Result<Vec<Vec<u8>>, &'static str> {
        let owned: Vec<Vec<u8>> = entries.iter().map(|e| [*e, b"\0"].concat()).collect();
        let mut envp: Vec<u64> = owned.iter().map(|e| e.as_ptr() as u64).collect();
        envp.push(0);
        match environment_with_runtime(envp.as_ptr() as u64, Path::new(RUNTIME)) {
            Rewrite::Done(environment) => {
                let (last, entries) = environment.pointers.split_last().unwrap();
                assert_eq!(*last, 0);
                Ok(entries
                    .iter()
                    .map(|entry| read_entry(*entry).unwrap())
                    .collect())
            }
            Rewrite::KernelFails => Err("the kernel"),
            Rewrite::Refused(reason) => Err(reason),
        }
    }

    #[test]
    fn the_runtime_comes_first_in_every_preload_entry() {
        type Entries = &'static [&'static [u8]];
        let cases: [(Entries, Entries); 7] = [
            (&[], &[b"LD_PRELOAD=/r/lib.so"]),
            (&[b"A=1"], &[b"A=1", b"LD_PRELOAD=/r/lib.so"]),
            (&[b"LD_PRELOAD="], &[b"LD_PRELOAD=/r/lib.so"]),
            (&[b"LD_PRELOAD=/g.so"], &[b"LD_PRELOAD=/r/lib.so:/g.so"]),
            // Present, but behind a library of the guest's.
            (
                &[b"LD_PRELOAD=/g.so:/r/lib.so"],
                &[b"LD_PRELOAD=/r/lib.so:/g.so:/r/lib.so"],
            ),
            (
                &[b"LD_PRELOAD=/r/lib.so /g.so", b"B=2", b"LD_PRELOAD=/g.so"],
                &[
                    b"LD_PRELOAD=/r/lib.so /g.so",
                    b"B=2",
                    b"LD_PRELOAD=/r/lib.so:/g.so",
                ],
            ),
            (
                &[b"LD_PRELOADS=/g.so"],
                &[b"LD_PRELOADS=/g.so", b"LD_PRELOAD=/r/lib.so"],
            ),
        ];
        for (own, new) in cases {
            let got = rewrite(own).unwrap();
            assert_eq!(got, new.iter().map(|e| e.to_vec()).collect::<Vec<_>>());
            // What an image got, its own exec hands on unchanged.
            let again: Vec<&[u8]> = got.iter().map(Vec::as_slice).collect();
            assert_eq!(rewrite(&again).unwrap(), got);
        }
    }

    #[test]
    fn an_environment_past_the_route_is_refused_and_past_the_kernel_is_not_ours() {
        let entry: &[u8] = b"A=1";
        let most = vec![entry; MAX_ENVIRONMENT_ENTRIES];
        assert_eq!(rewrite(&most).unwrap().len(), MAX_ENVIRONMENT_ENTRIES + 1);
        let more = vec![entry; MAX_ENVIRONMENT_ENTRIES + 1];
        assert!(rewrite(&more).unwrap_err().contains("65536 entries"));

        let preload = |bytes: usize| {
            let mut entry = b"LD_PRELOAD=/g".to_vec();
            entry.resize(bytes, b'g');
            entry
        };
        let added = RUNTIME.len() + 1;
        // With its NUL, each bound is the last length that fits.
        let fits = preload(MAX_ENTRY_BYTES - 1 - added);
        assert_eq!(rewrite(&[&fits]).unwrap()[0].len(), MAX_ENTRY_BYTES - 1);
        for bytes in [MAX_ENTRY_BYTES - added, MAX_ENTRY_BYTES - 1] {
            assert!(
                rewrite(&[&preload(bytes)])
                    .unwrap_err()
                    .contains("no room left")
            );
        }
        assert_eq!(rewrite(&[&preload(MAX_ENTRY_BYTES)]), Err("the kernel"));
        let unreadable = environment_with_runtime(8, Path::new(RUNTIME));
        assert!(matches!(unreadable, Rewrite::KernelFails));
    }
}

// Tests of what the Tool sets for the next exec (`set_handoff`,
// `set_filter_install_answer`) across an exec that fails and across a fork.
// They carry their own copy of the successor fixture below, whose helpers are
// private to `successor_install_tests`.
#[cfg(all(
    test,
    feature = "coordinator-rpc",
    feature = "rcb-clock",
    feature = "fixed-syscall-gates",
    target_arch = "x86_64"
))]
#[path = "failed_exec_tests.rs"]
mod failed_exec_tests;

