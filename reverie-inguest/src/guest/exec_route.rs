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
//! executed, when its successor record names that socket). An exec then runs
//! while the launcher's exec service holds the calling thread, whether the Tool
//! injects it, tail-injects it or doesn't subscribe to it: the runtime hands the
//! new image a version 5 bootstrap (the gate page, the exec window's answer
//! page, the launch's fields, the successor record and the Tool's handoff),
//! makes sure the new image's loader loads the runtime (`LD_PRELOAD`), asks the
//! service, and executes through its gate.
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
use reverie::provider::exec::StringRoom;
use reverie::provider::exec::follow_script_lines;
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
use crate::exec_attach_abi::image::ImageRefusal;
use crate::exec_attach_abi::image::check_image;
use crate::exec_attach_abi::image::reserve;
use crate::sync::SpinMutex;
use crate::r#unsafe::ExecCall;
use crate::r#unsafe::GateFd;
use crate::r#unsafe::descriptor_flags;
use crate::r#unsafe::open_program;
use crate::r#unsafe::read_descriptor_at;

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

/// Set in the child of a copying vfork that has no completion socket
/// (a full descriptor table, say), so its parent can only wait for it to
/// exit. An exec there would leave the parent waiting through the whole
/// new program, so every exec route stays closed and the exec keeps its
/// named refusal. A child whose pair exists isn't marked: the kernel
/// closes its end at the exec and releases the parent then.
static COPYING_VFORK_CHILD: AtomicBool = AtomicBool::new(false);

/// What the Tool set for a thread's next exec, with that thread's ID. Linux lets
/// one of a process's threads execute at a time, so there is one place for the
/// process: what one thread sets replaces another's, whose exec then carries
/// nothing.
type ForNextExec<T> = SpinMutex<Option<(i32, T)>>;

/// The Tool's handoff (`set_exec_handoff`).
pub(crate) static HANDOFF: ForNextExec<Vec<u8>> = SpinMutex::new(None);

/// The Tool's answer to a seccomp filter install in the new image's exec window
/// (`set_exec_filter_install_answer`); unset means undeclared.
pub(crate) static FILTER_INSTALL_ANSWER: ForNextExec<FilterInstallAnswer> = SpinMutex::new(None);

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

/// Whether an exec of this process goes through the route.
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

/// `Guest::set_exec_handoff`: keep `bytes` for the next exec of this thread.
pub(crate) fn set_handoff(bytes: Vec<u8>) -> Result<(), Errno> {
    if !open() {
        return Err(Errno::ENOSYS);
    }
    if bytes.len() > SUCCESSOR_HANDOFF_MAX_BYTES {
        return Err(Errno::E2BIG);
    }
    *HANDOFF.lock() = Some((crate::r#unsafe::current_tid(), bytes));
    Ok(())
}

/// `Guest::set_exec_filter_install_answer`: keep `answer` for the next exec
/// of this thread, whose bootstrap carries it as its answer page.
pub(crate) fn set_filter_install_answer(answer: FilterInstallAnswer) -> Result<(), Errno> {
    if !open() {
        return Err(Errno::ENOSYS);
    }
    *FILTER_INSTALL_ANSWER.lock() = Some((crate::r#unsafe::current_tid(), answer));
    Ok(())
}

/// Takes what the Tool set for the next exec of this thread (`set_handoff`,
/// `set_filter_install_answer`): the handoff, empty when none is set, and the
/// answer, `FilterInstallAnswer::Undeclared` when none is set. Every exec
/// attempt takes them once, so they are that attempt's alone: `forward` takes
/// them before anything that can fail and carries them into the new image,
/// and an exec that does not enter the route takes them where it fails or
/// where another route takes it (host.rs). A failed exec thus drops them,
/// and a later exec carries no handoff and an undeclared answer unless the
/// Tool sets them again. What another thread set stays.
pub(crate) fn take_exec_state() -> (Vec<u8>, FilterInstallAnswer) {
    let handoff = take_own(&HANDOFF).unwrap_or_default();
    let answer = take_own(&FILTER_INSTALL_ANSWER).unwrap_or_default();
    (handoff, answer)
}

/// Takes what `place` holds for this thread.
fn take_own<T>(place: &ForNextExec<T>) -> Option<T> {
    let thread = crate::r#unsafe::current_tid();
    let own = place.lock().take_if(|(setter, _)| *setter == thread);
    own.map(|(_, set)| set)
}

/// A guest's exec call while the runtime handles it. Once it is answered it
/// started no image, whether or not the Tool had it executed, so what the Tool
/// set for it goes when this is dropped.
pub(crate) struct GuestExec(());

impl GuestExec {
    /// The guest's call `number`, if that is an exec.
    pub(crate) fn of(number: i64) -> Option<Self> {
        matches!(number, libc::SYS_execve | libc::SYS_execveat).then_some(Self(()))
    }
}

impl Drop for GuestExec {
    fn drop(&mut self) {
        drop(take_exec_state());
    }
}

/// Sets a handoff as a Tool would, in a process that has no route.
#[cfg(all(test, feature = "exec-native-injection"))]
pub(crate) fn set_handoff_for_test() {
    *HANDOFF.lock() = Some((crate::r#unsafe::current_tid(), vec![1]));
}

/// Whether this thread's next exec would carry a handoff or an answer a Tool
/// set.
#[cfg(all(test, feature = "exec-native-injection"))]
pub(crate) fn exec_state_is_set() -> bool {
    let thread = crate::r#unsafe::current_tid();
    (HANDOFF.lock().as_ref()).is_some_and(|(setter, _)| *setter == thread)
        || (FILTER_INSTALL_ANSWER.lock().as_ref()).is_some_and(|(setter, _)| *setter == thread)
}

/// What one thread set for its next exec is no other thread's to take.
#[cfg(test)]
#[test]
fn what_a_tool_set_belongs_to_the_thread_it_was_set_for() {
    static PLACE: ForNextExec<u8> = SpinMutex::new(None);
    *PLACE.lock() = Some((crate::r#unsafe::current_tid(), 7));
    let other = std::thread::spawn(|| take_own(&PLACE)).join();
    assert_eq!(other.unwrap(), None);
    assert_eq!(take_own(&PLACE), Some(7));
    assert_eq!(take_own(&PLACE), None);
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

/// Whether this process is a copying vfork's child with no completion
/// socket, whose parent waits for its exit.
pub(crate) fn copying_vfork_child() -> bool {
    COPYING_VFORK_CHILD.load(Ordering::Acquire)
}

/// Settled in every fork child, before anything else runs in it: marked
/// only when this creation was a vfork with no completion socket. The
/// explicit store matters as much as the mark, since a grandchild of a
/// marked child inherits the flag although nobody waits for its exit,
/// and its own exec is ordinary.
pub(crate) fn set_copying_vfork_child(marked: bool) {
    COPYING_VFORK_CHILD.store(marked, Ordering::Release);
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
    if let Some(reason) = refusal_before_exec(call, &args) {
        return ExecRouteFailure::Refused(reason);
    }
    let envp_index = match call {
        ExecCall::Execve => 2,
        ExecCall::Execveat => 3,
    };
    let mut args = args;
    let environment = match environment_with_runtime(args[envp_index], runtime, exec_room()) {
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

/// Why the program this exec names can't run under the runtime, for a program
/// that Linux would start.
///
/// The launcher checks the image Linux did start, and ends it, and the run
/// with it, when it can't be served. Asked here, before the exec, the same
/// question costs the caller only its exec. `None` leaves the exec to Linux
/// and then to the launcher: for a program this can serve, and for a file that
/// it can't find, open, read or make sense of, or that the caller may not
/// execute, where the guest must get Linux's own errno. So an exec is refused
/// here only if it could not have succeeded, though Linux might have failed it
/// for another reason: its arguments' size (E2BIG) or address (EFAULT), or a
/// program that is open for writing (ETXTBSY).
///
/// Closing the file it read drops the record locks (`fcntl`) this process
/// holds on that file, as any close does, so a program that locks the very
/// file it executes loses that lock, even if the exec then fails.
fn refusal_before_exec(call: ExecCall, args: &[u64; 6]) -> Option<&'static str> {
    let (directory, path, flags) = match call {
        ExecCall::Execve => (libc::AT_FDCWD, args[0], 0),
        ExecCall::Execveat => (args[0] as i32, args[1], args[4] as i32),
    };
    if flags & !(libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW) != 0 {
        return None;
    }
    let mut first = [0_u8];
    let empty = crate::r#unsafe::read_own_memory(path, &mut first) == 1 && first == [0];
    let program = if empty && flags & libc::AT_EMPTY_PATH != 0 {
        let held = format!("/proc/thread-self/fd/{directory}\0");
        open_program(libc::AT_FDCWD, held.as_ptr() as u64, 0)
    } else {
        open_program(directory, path, flags)
    };
    // An interpreter could not open a script again that was found through a
    // descriptor which the exec closes, so Linux answers ENOENT (`load_script`).
    let script_closes = directory != libc::AT_FDCWD
        && first != *b"/"
        && descriptor_flags(directory) == i64::from(libc::FD_CLOEXEC);
    let program = follow_script_lines(
        program.ok()?,
        |file, head| {
            let read = read_descriptor_at(file, head, 0);
            usize::try_from(read).map_err(|_| -read as i32)
        },
        |line| {
            if script_closes {
                return Err(libc::ENOENT);
            }
            let interpreter = [&line.interpreter[..], b"\0"].concat();
            open_program(libc::AT_FDCWD, interpreter.as_ptr() as u64, 0)
        },
    )
    .ok()?;
    let read_exact_at = |bytes: &mut [u8], offset: u64| {
        if read_descriptor_at(&program, bytes, offset) == bytes.len() as i64 {
            Ok(())
        } else {
            Err(std::io::ErrorKind::UnexpectedEof.into())
        }
    };
    match check_image(read_exact_at) {
        Err(ImageRefusal::Unserved(reason)) => Some(reason),
        Ok(()) | Err(ImageRefusal::Unchecked(_)) => None,
    }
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
    /// The entries that aren't the guest's own, one after the other.
    _strings: Vec<u8>,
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

/// What every entry that the loader reads its preloads from starts with.
const PRELOAD: &[u8] = b"LD_PRELOAD=";

/// `room` is what the kernel gives the exec for all of its strings and
/// pointers together ([`StringRoom::total`]).
///
/// The kernel's own way: everything is counted first, and copied only if it
/// fits. So the copy is made once, at its size, and is never larger than
/// `room`. The runtime's memory is fixed, and several threads of the guest can
/// be here at once; where it has no such piece left, the exec is refused.
///
/// An entry becomes `LD_PRELOAD=`, the runtime's name and, behind a colon, the
/// guest's own value, unless that already starts with the runtime's name. The
/// first place is the runtime's, so the runtime is always loaded. Naming it
/// first doesn't run it first, since glibc runs the first preloaded library's
/// constructor last; constructors of the program's and the guest's preloaded
/// libraries run before it. A loader splits the value at colons and spaces, and
/// loads a library named twice once, so the guest's own value stays whole.
fn environment_with_runtime(envp: u64, runtime: &Path, room: usize) -> Rewrite {
    const NO_MEMORY: Rewrite =
        Rewrite::Refused("the runtime has no memory left for the new image's environment");
    const NO_ROOM: Rewrite = Rewrite::Refused(
        "LD_PRELOAD has no room left for the runtime within the kernel's limits on one entry and \
         on all of them",
    );
    const CHANGED: Rewrite =
        Rewrite::Refused("another thread changed the environment while the exec copied it");
    let runtime = runtime.as_os_str().as_bytes();
    let mut lead = Vec::new();
    if reserve(&mut lead, PRELOAD.len() + runtime.len()).is_err() {
        return NO_MEMORY;
    }
    lead.extend_from_slice(PRELOAD);
    lead.extend_from_slice(runtime);

    let mut entries = PointerVector::new(envp);
    let mut count = 0;
    let mut has_preload = false;
    // What the kernel needs at least for the guest's own environment and for
    // the new one, and what of the new one is copied here. An entry takes its
    // pointer and its string with the NUL, and an entry that stays as it is
    // isn't read to its end: the kernel does that.
    let (mut own, mut new, mut copied) = (0, 0, 0);
    loop {
        let entry = match entries.next() {
            None => return Rewrite::KernelFails,
            Some(0) => break,
            Some(entry) => entry,
        };
        count += 1;
        let (mut now, mut then) = (1, 1);
        if starts_with(entry, PRELOAD) {
            has_preload = true;
            let Some(length) = read_entry(entry, |_| ()) else {
                return Rewrite::KernelFails;
            };
            (now, then) = (length + 1, length + 1);
            if !names_runtime_first(entry, &lead) {
                let value = length - PRELOAD.len();
                then = lead.len() + usize::from(value > 0) + value + 1;
                copied += then;
                if then > StringRoom::LONGEST {
                    return NO_ROOM;
                }
            }
        }
        own += 8 + now;
        new += 8 + then;
        if own > room {
            return Rewrite::KernelFails;
        }
    }
    if !has_preload {
        copied = lead.len() + 1;
        new += 8 + copied;
    }
    if new > room {
        return NO_ROOM;
    }

    let mut pointers = Vec::new();
    let mut strings = Vec::new();
    // The pointers with an added entry's and the null pointer at the end.
    if reserve(&mut pointers, count + 2).is_err() || reserve(&mut strings, copied).is_err() {
        return NO_MEMORY;
    }
    // Another thread can change all of it between the count and the copy. What
    // no longer fits the count, or can no longer be read, is refused: the
    // kernel hasn't counted yet, and could take the guest's own as it is now.
    let mut fits = true;
    let mut add = |part: &[u8]| {
        fits &= part.len() <= strings.capacity() - strings.len();
        if fits {
            strings.extend_from_slice(part);
        }
        strings.as_ptr() as u64 + strings.len() as u64
    };
    let mut has_preload = false;
    let mut entries = PointerVector::new(envp);
    for _ in 0..count {
        let entry = match entries.next() {
            None | Some(0) => return CHANGED,
            Some(entry) => entry,
        };
        let preload = starts_with(entry, PRELOAD);
        has_preload |= preload;
        if !preload || names_runtime_first(entry, &lead) {
            pointers.push(entry);
            continue;
        }
        pointers.push(add(b""));
        add(&lead);
        let mut separator: &[u8] = b":";
        let value = read_entry(entry + PRELOAD.len() as u64, |part| {
            add(separator);
            separator = b"";
            add(part);
        });
        if value.is_none() {
            return CHANGED;
        }
        add(b"\0");
    }
    if !has_preload {
        pointers.push(add(b""));
        add(&lead);
        add(b"\0");
    }
    if !fits {
        return CHANGED;
    }
    pointers.push(0);
    Rewrite::Done(Environment {
        pointers,
        _strings: strings,
    })
}

/// What the kernel gives an exec of this process for all of its strings and
/// pointers together, or the most it gives any where the limit can't be read.
fn exec_room() -> usize {
    StringRoom::total(crate::r#unsafe::stack_limit().unwrap_or(u64::MAX))
}

/// Bytes at an address that the guest named, as many as can be read.
fn read_guest_memory(address: u64, out: &mut [u8]) -> usize {
    crate::r#unsafe::read_own_memory(address, out)
}

/// A vector of pointers in the guest's memory, read in blocks.
struct PointerVector {
    /// Where the next block starts, or 0 for a null vector, which is empty.
    at: u64,
    block: [[u8; 8]; 32],
    /// The pointers of `block` that were read and not yet taken.
    left: core::ops::Range<usize>,
}

impl PointerVector {
    fn new(at: u64) -> Self {
        Self {
            at,
            block: [[0; 8]; 32],
            left: 0..0,
        }
    }

    /// The next pointer, or `None` where the kernel can't read it.
    fn next(&mut self) -> Option<u64> {
        if self.at == 0 {
            return Some(0);
        }
        if self.left.is_empty() {
            let mut read = read_guest_memory(self.at, self.block.as_flattened_mut()) / 8;
            if read == 0 {
                // The block runs past the end of what can be read.
                read = read_guest_memory(self.at, &mut self.block[0]) / 8;
            }
            self.at = self.at.checked_add(8 * read as u64)?;
            self.left = 0..read;
        }
        self.left.next().map(|i| u64::from_ne_bytes(self.block[i]))
    }
}

/// Whether the memory at `address` can be read and starts with `expected`.
fn starts_with(address: u64, expected: &[u8]) -> bool {
    let mut block = [0_u8; 256];
    expected.chunks(block.len()).enumerate().all(|(i, part)| {
        let read = address
            .checked_add((i * block.len()) as u64)
            .map_or(0, |at| read_guest_memory(at, &mut block[..part.len()]));
        block[..read] == *part
    })
}

/// Whether the entry at `address` is `lead`, which ends in the runtime's name,
/// alone or before further names.
fn names_runtime_first(address: u64, lead: &[u8]) -> bool {
    let mut next = [0_u8];
    starts_with(address, lead)
        && read_guest_memory(address + lead.len() as u64, &mut next) == 1
        && matches!(next, [0 | b':' | b' '])
}

/// Hands the NUL-terminated string at `address` to `each`, in parts and
/// without its NUL, and returns its length; `None` where the kernel fails an
/// exec given it: part of it can't be read, or it is longer than
/// [`StringRoom::LONGEST`].
fn read_entry(address: u64, mut each: impl FnMut(&[u8])) -> Option<usize> {
    let mut length = 0;
    let mut block = [0_u8; 256];
    while length < StringRoom::LONGEST {
        let read = read_guest_memory(address.checked_add(length as u64)?, &mut block);
        if read == 0 {
            return None;
        }
        let end = block[..read].iter().position(|b| *b == 0);
        let part = &block[..end.unwrap_or(read)];
        length += part.len();
        if !part.is_empty() {
            each(part);
        }
        if end.is_some() {
            return (length < StringRoom::LONGEST).then_some(length);
        }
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
    use core::sync::atomic::AtomicU64;

    use super::*;
    use crate::exec_attach_abi::image::full_memory;

    const RUNTIME: &str = "/r/lib.so";
    /// What a rewritten entry takes besides the guest's own value.
    const ADDED: usize = "LD_PRELOAD=/r/lib.so:".len() + 1;

    /// The most room that any exec has, and the least.
    const MOST_ROOM: usize = 6 << 20;
    const LEAST_ROOM: usize = 128 << 10;

    /// What `environment_with_runtime` does with `entries` and a null pointer.
    fn rewrite_all(entries: &[*const u8], room: usize) -> Rewrite {
        let envp = [entries, &[core::ptr::null()]].concat();
        environment_with_runtime(envp.as_ptr() as u64, Path::new(RUNTIME), room)
    }

    fn text(entry: u64) -> Vec<u8> {
        let mut text = Vec::new();
        read_entry(entry, |part| text.extend_from_slice(part)).unwrap();
        text
    }

    /// The entries that the new image gets.
    fn texts(environment: &Environment) -> Vec<Vec<u8>> {
        let (last, entries) = environment.pointers.split_last().unwrap();
        assert_eq!(*last, 0);
        entries.iter().map(|entry| text(*entry)).collect()
    }

    /// The entries a new image would get for `entries`, or what stops it.
    fn rewrite(entries: &[&[u8]]) -> Result<Vec<Vec<u8>>, &'static str> {
        let owned: Vec<Vec<u8>> = entries.iter().map(|e| [*e, b"\0"].concat()).collect();
        let pointers: Vec<*const u8> = owned.iter().map(|e| e.as_ptr()).collect();
        match rewrite_all(&pointers, MOST_ROOM) {
            Rewrite::Done(environment) => Ok(texts(&environment)),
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

    /// An entry `LD_PRELOAD=ggg...` of `length` bytes, NUL included.
    fn preload(length: usize) -> Vec<u8> {
        let mut entry = b"LD_PRELOAD=".to_vec();
        entry.resize(length - 1, b'g');
        entry.push(0);
        entry
    }

    #[test]
    fn one_entry_is_bounded_as_the_kernel_bounds_it() {
        let longest = StringRoom::LONGEST;
        let bounded = |length: usize| rewrite(&[&preload(length)[..length - 1]]);
        // The last length that fits with the runtime, and the last that does
        // without it.
        let fits = longest - (ADDED - "LD_PRELOAD=".len() - 1);
        assert_eq!(bounded(fits).unwrap()[0].len(), longest - 1);
        for length in [fits + 1, longest] {
            assert!(bounded(length).unwrap_err().contains("no room left"));
        }
        assert_eq!(bounded(longest + 1), Err("the kernel"));
        let unreadable = environment_with_runtime(8, Path::new(RUNTIME), MOST_ROOM);
        assert!(matches!(unreadable, Rewrite::KernelFails));
    }

    /// Each takes at least its pointer and a NUL. Past that the kernel fails
    /// the guest's own environment.
    #[test]
    fn a_vector_is_bounded_by_the_room() {
        let entry = c"".as_ptr().cast();
        for room in [LEAST_ROOM, 2 << 20] {
            let most = room / 9;
            let with_runtime = (room - 8 - (ADDED - 1)) / 9;
            for (entries, expected) in [
                (with_runtime, "done"),
                (with_runtime + 1, "no room"),
                (most, "no room"),
                (most + 1, "the kernel"),
                (most * 3, "the kernel"),
            ] {
                let got = match rewrite_all(&vec![entry; entries], room) {
                    Rewrite::Done(environment) => {
                        assert_eq!(environment.pointers.len(), entries + 2);
                        "done"
                    }
                    Rewrite::KernelFails => "the kernel",
                    Rewrite::Refused(reason) => {
                        assert!(reason.contains("no room left"));
                        "no room"
                    }
                };
                assert_eq!(got, expected, "{entries} entries in {room}");
            }
        }
    }

    /// The guest can name one string many times, so what its entries would
    /// take together has nothing to do with what it has in memory.
    #[test]
    fn what_is_copied_is_bounded_by_the_room() {
        for (length, room) in [(1000, LEAST_ROOM), (12, 2 << 20), (100_000, MOST_ROOM)] {
            let entry = preload(length);
            let added = if length == 12 {
                ADDED - 1
            } else {
                ADDED + length - 12
            };
            let (most, with_runtime) = (room / (8 + length), room / (8 + added));
            assert!(with_runtime < most || length == 100_000);
            for (entries, done, fails) in [
                (with_runtime, true, false),
                (most, most == with_runtime, false),
                (most + 1, false, true),
                (most * 4, false, true),
            ] {
                let named = vec![entry.as_ptr(); entries];
                match rewrite_all(&named, room) {
                    Rewrite::Done(environment) => {
                        assert!(done, "{entries} of {length}");
                        // Made once, at its size.
                        let strings = &environment._strings;
                        assert_eq!(strings.len(), entries * added);
                        assert_eq!(strings.capacity(), strings.len());
                        assert_eq!(environment.pointers.capacity(), entries + 2);
                        let last = text(environment.pointers[entries - 1]);
                        assert_eq!(last.len(), added - 1);
                    }
                    Rewrite::KernelFails => assert!(fails, "{entries} of {length}"),
                    Rewrite::Refused(_) => assert!(!done && !fails, "{entries} of {length}"),
                }
            }
        }
        // Behind the runtime's name already, an entry isn't copied.
        let kept = [b"LD_PRELOAD=/r/lib.so:", &[b'g'; 1000][..], b"\0"].concat();
        let most = LEAST_ROOM / (8 + kept.len());
        match rewrite_all(&vec![kept.as_ptr(); most], LEAST_ROOM) {
            Rewrite::Done(environment) => assert!(environment._strings.is_empty()),
            _ => panic!("{most} entries that stay as they are"),
        }
    }

    /// A vector that ends at the end of a mapping, or lies off a pointer's
    /// alignment, is read to its null pointer and no further.
    #[test]
    fn a_vector_is_read_wherever_it_lies() {
        let entry = c"A=1".as_ptr() as u64;
        let rewrite = |at| environment_with_runtime(at, Path::new(RUNTIME), MOST_ROOM);
        for entries in [0, 1, 31, 32, 33, 64, 511, 512] {
            let pointers = vec![entry; entries];
            let whole: Vec<u8> = pointers.iter().flat_map(|e| e.to_ne_bytes()).collect();
            let ended = [&whole[..], &[0; 8]].concat();
            for before in [0, 3] {
                let bytes = [&vec![7; before][..], &ended[..]].concat();
                let at = crate::r#unsafe::copy_before_a_hole(&bytes) + before as u64;
                let Rewrite::Done(environment) = rewrite(at) else {
                    panic!("{entries} entries behind {before} bytes");
                };
                let (own, added) = environment.pointers.split_at(entries);
                assert!(own == pointers && added.len() == 2 && added[1] == 0);
            }
            // Without the null pointer it runs into the hole.
            for cut in [1, 8] {
                let at = crate::r#unsafe::copy_before_a_hole(&ended[..ended.len() - cut]);
                assert!(
                    matches!(rewrite(at), Rewrite::KernelFails),
                    "{entries} {cut}"
                );
            }
        }
    }

    #[test]
    fn a_full_memory_refuses_the_exec_and_leaves_the_next_one() {
        let entries = [c"A=1".as_ptr().cast(), c"LD_PRELOAD=/g.so".as_ptr().cast()];
        let rewrite = || rewrite_all(&entries, LEAST_ROOM);
        // The runtime's name, the pointers and the strings.
        for reservation in 0..3 {
            let (answer, failed) = full_memory::at(reservation, rewrite);
            assert!(failed, "{reservation}");
            match answer {
                Rewrite::Refused(reason) => assert!(reason.contains("no memory left")),
                _ => panic!("reservation {reservation} failed"),
            }
            assert!(matches!(rewrite(), Rewrite::Done(_)));
        }
        assert!(!full_memory::at(3, rewrite).1);
    }

    /// While another thread changes an entry all the time, the new image gets
    /// the runtime first in every preload entry, in a copy that never outgrew
    /// what was counted, or there is no exec.
    #[test]
    fn a_change_during_the_copy_never_leaves_the_runtime_out() {
        let long = preload(3000);
        let choices = [
            c"A=1".as_ptr() as u64,
            c"LD_PRELOAD=".as_ptr() as u64,
            c"LD_PRELOAD=/r/lib.so:/g.so".as_ptr() as u64,
            long.as_ptr() as u64,
            0,
        ];
        let first = c"B=2".as_ptr() as u64;
        let envp = [first, choices[0], 0].map(AtomicU64::new);
        let done = AtomicBool::new(false);
        /// Ends the other thread, also where an assertion fails.
        struct Ended<'a>(&'a AtomicBool);
        impl Drop for Ended<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Relaxed);
            }
        }
        let (mut made, mut refused) = (0, 0);
        std::thread::scope(|scope| {
            let _ended = Ended(&done);
            scope.spawn(|| {
                for choice in choices.iter().cycle() {
                    envp[1].store(*choice, Ordering::Relaxed);
                    if done.load(Ordering::Relaxed) {
                        break;
                    }
                }
            });
            while made + refused < 20_000 {
                let at = envp.as_ptr() as u64;
                match environment_with_runtime(at, Path::new(RUNTIME), LEAST_ROOM) {
                    Rewrite::Done(environment) => {
                        made += 1;
                        // One or two entries, an added one and the null pointer.
                        assert!(environment.pointers.capacity() <= 4);
                        let new = texts(&environment);
                        let mut preloads = new.iter().filter(|e| e.starts_with(PRELOAD)).peekable();
                        assert!(preloads.peek().is_some(), "{new:?}");
                        for preload in preloads {
                            assert!(preload.starts_with(b"LD_PRELOAD=/r/lib.so"), "{new:?}");
                        }
                    }
                    Rewrite::Refused(_) => refused += 1,
                    // Every form of it is one that the kernel takes.
                    Rewrite::KernelFails => panic!("the kernel would get the guest's own"),
                }
            }
        });
        assert!(made > 0 && refused > 0, "{made} made, {refused} refused");
    }
}

/// The check before an exec, on real files, each also executed by Linux where
/// the check leaves the exec to it.
#[cfg(test)]
mod before_exec_tests {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;
    use crate::exec_attach_abi::image::elf;

    const AT: i32 = libc::AT_FDCWD;
    const AMD64: u16 = 62;
    const STATIC: Option<&str> = Some("PT_INTERP");

    /// A new directory, removed on drop. `tempfile` comes only with the
    /// `launcher` feature, which this module doesn't need.
    struct Directory(PathBuf);

    impl Directory {
        fn new() -> Self {
            let name = format!("reverie-before-exec-{}", std::process::id());
            let path = std::env::temp_dir().join(name);
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// The check's answer for execveat(`directory`, `path`, `flags`), and for
    /// execve where that asks the same.
    fn ask(directory: i32, path: &Path, flags: i32) -> Option<&'static str> {
        let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        let path = path.as_ptr() as u64;
        let args = [directory as u64, path, 0, 0, flags as u64, 0];
        let answer = refusal_before_exec(ExecCall::Execveat, &args);
        if (directory, flags) == (AT, 0) {
            let same = refusal_before_exec(ExecCall::Execve, &[path, 0, 0, 0, 0, 0]);
            assert_eq!(answer, same);
        }
        answer
    }

    #[test]
    fn only_a_program_that_linux_would_start_outside_the_runtime_is_refused() {
        use libc::PT_DYNAMIC;
        use libc::PT_INTERP;
        use libc::PT_LOAD;
        let directory = Directory::new();
        let at = |name: &str| directory.0.join(name);
        let write = |name: &str, mode: u32, bytes: &[u8]| {
            std::fs::write(at(name), bytes).unwrap();
            std::fs::set_permissions(at(name), std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let script = |name: &str, interpreter: &str| {
            let line = format!("#! {} -x\n", at(interpreter).display());
            write(name, 0o755, line.as_bytes());
        };
        let plain = elf(AMD64, &[PT_LOAD, PT_INTERP, PT_DYNAMIC], &[1, 0]);
        write("static", 0o755, &elf(AMD64, &[PT_LOAD], &[]));
        write("dynamic", 0o755, &plain);
        let audit = elf(
            AMD64,
            &[PT_LOAD, PT_INTERP, PT_DYNAMIC],
            &[1, 0x6fff_fefc, 0],
        );
        write("audit", 0o755, &audit);
        script("script", "static");
        script("nested", "script");
        script("loop", "loop");
        script("orphan", "missing");
        write("unnamed", 0o755, b"#!  \n");
        write("forbidden", 0o644, &elf(AMD64, &[PT_LOAD], &[]));
        write("machineless", 0o755, &elf(0, &[PT_LOAD], &[]));
        write("aarch64", 0o755, &elf(183, &[PT_LOAD], &[]));
        write("text", 0o755, b"echo\n");
        write("empty", 0o755, b"");
        write("cut", 0o755, &elf(AMD64, &[PT_LOAD], &[])[..100]);
        std::os::unix::fs::symlink("static", at("link")).unwrap();
        let fifo = std::ffi::CString::new(at("fifo").as_os_str().as_bytes()).unwrap();
        // SAFETY: a live path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o755) }, 0);

        let found = |name: &str| ask(AT, &at(name), 0);
        for (name, refused) in [
            ("static", STATIC),
            ("script", STATIC),
            ("nested", STATIC),
            ("link", STATIC),
            ("audit", Some("audit library")),
            ("dynamic", None),
        ] {
            let answer = found(name);
            assert_eq!(answer.is_some(), refused.is_some(), "{name}: {answer:?}");
            assert!(
                answer.unwrap_or("").contains(refused.unwrap_or("")),
                "{name}: {answer:?}"
            );
        }
        // Linux answers these itself, so the guest gets its errno.
        for (name, errno) in [
            ("missing", libc::ENOENT),
            ("orphan", libc::ENOENT),
            ("loop", libc::ELOOP),
            ("unnamed", libc::ENOEXEC),
            ("forbidden", libc::EACCES),
            ("fifo", libc::EACCES),
            (".", libc::EACCES),
            ("text/below", libc::ENOTDIR),
            ("machineless", libc::ENOEXEC),
            ("text", libc::ENOEXEC),
            ("empty", libc::ENOEXEC),
            ("cut", libc::ENOEXEC),
        ] {
            assert_eq!(found(name), None, "{name}");
            let linux = std::process::Command::new(at(name)).spawn().unwrap_err();
            assert_eq!(linux.raw_os_error(), Some(errno), "{name}");
        }
        assert_eq!(
            refusal_before_exec(ExecCall::Execve, &[8, 0, 0, 0, 0, 0]),
            None
        );
        // Linux may have a handler for it (binfmt_misc).
        assert_eq!(found("aarch64"), None);

        // By a directory, by a descriptor, and with flags.
        let folder = std::fs::File::open(&directory.0).unwrap();
        let held = std::fs::File::open(at("static")).unwrap();
        let (nofollow, by_descriptor) = (libc::AT_SYMLINK_NOFOLLOW, libc::AT_EMPTY_PATH);
        let refused = |directory: i32, path: &str, flags: i32| {
            ask(directory, Path::new(path), flags).is_some()
        };
        assert!(refused(folder.as_raw_fd(), "static", 0));
        assert!(refused(
            folder.as_raw_fd(),
            "static",
            nofollow | by_descriptor
        ));
        assert!(refused(held.as_raw_fd(), "", by_descriptor));
        assert!(!refused(held.as_raw_fd(), "", 0));
        // Linux doesn't follow a descriptor of the link itself (ELOOP), nor does
        // the check.
        let link = std::fs::File::options()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
            .open(at("link"));
        let link = link.unwrap();
        assert!(!refused(link.as_raw_fd(), "", by_descriptor));
        assert!(!refused(link.as_raw_fd(), "", nofollow | by_descriptor));
        assert!(!refused(folder.as_raw_fd(), "link", nofollow));
        // A script found through a descriptor is ENOENT if the exec closes it,
        // and runs its interpreter if not. An absolute path uses no descriptor.
        let script = std::fs::File::open(at("nested")).unwrap();
        let absolute = at("script").to_str().unwrap().to_owned();
        for (held, path, flags) in [(&folder, "script", 0), (&script, "", by_descriptor)] {
            let held = held.as_raw_fd();
            assert!(!refused(held, path, flags), "{path}");
            let name = std::ffi::CString::new(path).unwrap();
            let none = [core::ptr::null::<libc::c_char>()];
            // SAFETY: live arguments, for an exec that fails.
            let linux = unsafe {
                libc::syscall(libc::SYS_execveat, held, name.as_ptr(), &none, &none, flags)
            };
            let errno = std::io::Error::last_os_error().raw_os_error();
            assert_eq!((linux, errno), (-1, Some(libc::ENOENT)), "{path}");
            assert!(refused(held, &absolute, flags));
            // SAFETY: fcntl takes only numbers.
            assert_eq!(unsafe { libc::fcntl(held, libc::F_SETFD, 0) }, 0);
            assert!(refused(held, path, flags), "{path}");
        }
        // AT_EXECVE_CHECK executes nothing.
        assert!(!refused(folder.as_raw_fd(), "static", 0x10000));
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

/// A successor image's installation under the lineage filter it inherited
/// (attach-around-exec). Each test re-executes this test binary as a child
/// that holds what a launcher leaves in a new image: the gate page mapped at
/// its fixed address (private RX, the template's bytes, not yet published),
/// the exec window's pass action for SIGSYS with SIGSYS unblocked, the
/// production filter built for the fixed gates (installed as an inherited
/// filter: the runtime's record of its own filter stays unset), and a
/// version 5 bootstrap, whose page 1 (the window's answer page) is mapped
/// right after the gate page. The child then calls `install_tool_with`, whose
/// coordinator connection is libc's socket and connect, and whose probe Tool
/// makes an inline raw pipe2 and a std read of /proc/self/maps during
/// installation. The parent is the coordinator. Witness bytes on fd 0: S a
/// filter the guest stacked is in force (the foreign and ipkeyed cases), N
/// the probe's checks passed, I installed, E an installation error (its text
/// follows); the child modules name their own.
#[cfg(all(
    test,
    feature = "coordinator-rpc",
    feature = "rcb-clock",
    feature = "fixed-syscall-gates",
    target_arch = "x86_64"
))]
mod successor_install_tests {
    use std::io::Read as _;
    use std::io::Write as _;
    use std::os::fd::IntoRawFd as _;
    use std::os::unix::net::UnixListener;
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::ExitStatusExt as _;
    use std::path::PathBuf;
    use std::process::Command;
    use std::process::ExitStatus;
    use std::process::Stdio;
    use std::sync::atomic::AtomicU32;
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    use std::time::Instant;

    use reverie::GlobalTool;
    use reverie::Pid;
    use reverie::Subscription;
    use reverie::Tool;
    use reverie_rpc_transport::codec::encode;

    use crate::bootstrap::take_preload_bootstrap;
    use crate::exec_attach_abi::ExecAttachMessage;
    use crate::exec_attach_abi::ExecAttachNotice;
    use crate::exec_attach_abi::REQUEST_BYTES;
    use crate::guest::sigalrm::seccomp_filter_count;
    use crate::guest::tool_install::TrapHost;
    use crate::guest::tool_install::TrapOptions;
    use crate::guest::tool_install::install_tool_with;
    use crate::seccomp::SeccompFilter;
    use crate::seccomp::TrustedGate;
    use crate::trap::FIXED_GATE_BASE;
    use crate::trap::FIXED_GATE_BYTES;
    use crate::trap::FIXED_SIGNAL_RESTORER_RETURN_IP;
    use crate::trap::raw_syscall6;
    use crate::trap::window_pass_sigaction;

    mod filter_answers;

    const CHILD: &str = "REVERIE_SUCCESSOR_INSTALL_CHILD";
    const SOCKET: &str = "REVERIE_SUCCESSOR_INSTALL_SOCKET";
    const CONFIG: u64 = 73;
    /// The bound on each wait for the child: its connection, its witness
    /// bytes and its end.
    const BOUND: Duration = Duration::from_secs(60);
    const GREEN: &str = "a_successor_install_completes_under_its_inherited_filter";
    const FOREIGN: &str = "a_filter_the_guest_stacked_before_exec_ends_the_successor_by_sigsys";
    const UNRELATED: &str = "a_successor_without_the_runs_filter_ends_at_adoption_by_name";
    const GATE_ADDRESS: &str =
        "a_filter_keyed_on_the_gate_address_ends_the_successor_on_the_terminal_path";
    // Classic BPF and seccomp words (linux/filter.h, linux/seccomp.h).
    const BPF_LD_W_ABS: u16 = 0x20;
    const BPF_JMP_JEQ_K: u16 = 0x15;
    const BPF_RET_K: u16 = 0x06;
    const SECCOMP_RET_TRAP: u32 = 0x0003_0000;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

    unsafe extern "C" {
        static reverie_inguest_fixed_gate_template: u8;
        static reverie_inguest_fixed_gate_template_end: u8;
        /// One syscall at the native gate of the page at its fixed address
        /// (`trap/fixed_gates.rs`), published or not.
        fn reverie_inguest_fixed_trusted_syscall(
            number: u64,
            arg0: u64,
            arg1: u64,
            arg2: u64,
            arg3: u64,
            arg4: u64,
            arg5: u64,
        ) -> i64;
    }

    /// The gate page's template bytes, as `trap/fixed_gates.rs` emits them.
    fn template() -> &'static [u8] {
        let start = core::ptr::addr_of!(reverie_inguest_fixed_gate_template) as usize;
        let end = core::ptr::addr_of!(reverie_inguest_fixed_gate_template_end) as usize;
        assert_eq!(end - start, FIXED_GATE_BYTES as usize);
        // SAFETY: the assembler's immutable template, its whole extent.
        unsafe { std::slice::from_raw_parts(start as *const u8, end - start) }
    }

    /// The name libtest gives this module's test `name`.
    fn libtest_name(name: &str) -> String {
        let module = module_path!();
        let module = module.split_once("::").map_or(module, |(_, inner)| inner);
        format!("{module}::{name}")
    }

    fn witness(event: u8) {
        // SAFETY: fd 0 is the child's witness socket; one live byte.
        let written =
            unsafe { raw_syscall6(libc::SYS_write, [0, (&raw const event) as u64, 1, 0, 0, 0]) };
        if written != 1 {
            exit(125);
        }
    }

    /// Tells the parent `text` in one write. Written a byte at a time, a long error
    /// fills the socket before the parent reads, and the child waits a minute.
    fn witness_text(text: &str) {
        let (bytes, length) = (text.as_ptr() as u64, text.len() as u64);
        // SAFETY: fd 0 is the child's witness socket; the live text's own bytes.
        let written = unsafe { raw_syscall6(libc::SYS_write, [0, bytes, length, 0, 0, 0]) };
        if written != text.len() as i64 {
            exit(125);
        }
    }

    fn exit(status: i32) -> ! {
        // SAFETY: exit_group takes a status only.
        unsafe { raw_syscall6(libc::SYS_exit_group, [status as u64, 0, 0, 0, 0, 0]) };
        unreachable!("exit_group returned")
    }

    /// A syscall instruction in this test's own code: outside both gates.
    unsafe fn inline_syscall(number: i64, args: [u64; 6]) -> i64 {
        let result: i64;
        // SAFETY: the caller's arguments; the kernel clobbers rcx and r11.
        unsafe {
            core::arch::asm!(
                "syscall",
                inlateout("rax") number => result,
                in("rdi") args[0],
                in("rsi") args[1],
                in("rdx") args[2],
                in("r10") args[3],
                in("r8") args[4],
                in("r9") args[5],
                lateout("rcx") _,
                lateout("r11") _,
                options(nostack),
            );
        }
        result
    }

    /// pipe2, one byte written and read back, and both ends closed, each by
    /// an inline syscall instruction.
    fn inline_pipe_round_trip() -> bool {
        let mut fds = [-1_i32; 2];
        let pipe = fds.as_mut_ptr() as u64;
        let flags = libc::O_CLOEXEC as u64;
        // SAFETY: pipe2 fills the live two-descriptor array.
        let made = unsafe { inline_syscall(libc::SYS_pipe2, [pipe, flags, 0, 0, 0, 0]) };
        if made != 0 {
            return false;
        }
        let byte = 0x5a_u8;
        let mut got = 0_u8;
        let (read_end, write_end) = (fds[0] as u64, fds[1] as u64);
        let source = (&raw const byte) as u64;
        let target = (&raw mut got) as u64;
        // SAFETY: one byte from a live local into the new pipe.
        let wrote = unsafe { inline_syscall(libc::SYS_write, [write_end, source, 1, 0, 0, 0]) };
        // An empty pipe would keep the read waiting.
        if wrote != 1 {
            return false;
        }
        // SAFETY: one byte from the new pipe into a live local.
        let read = unsafe { inline_syscall(libc::SYS_read, [read_end, target, 1, 0, 0, 0]) };
        for fd in [read_end, write_end] {
            // SAFETY: closing this probe's own descriptor.
            unsafe { inline_syscall(libc::SYS_close, [fd, 0, 0, 0, 0, 0]) };
        }
        read == 1 && got == byte
    }

    fn sock_filter(code: u16, jt: u8, jf: u8, k: u32) -> libc::sock_filter {
        libc::sock_filter { code, jt, jf, k }
    }

    /// Stacks `program` on every thread, as a filter the guest stacked before
    /// its exec is inherited: newer than the run's filter. The call is made at
    /// the page's native gate, which the run's filter admits, so it is not a
    /// call the exec window sees (the window forwards or answers a filter
    /// install, from its answer page). Exits 97 if the filter is not
    /// installed.
    fn stack_guest_filter(program: &mut [libc::sock_filter]) {
        let foreign = libc::sock_fprog {
            len: program.len() as u16,
            filter: program.as_mut_ptr(),
        };
        let number = libc::SYS_seccomp as u64;
        let mode = u64::from(libc::SECCOMP_SET_MODE_FILTER);
        let tsync = libc::SECCOMP_FILTER_FLAG_TSYNC;
        let fprog = (&raw const foreign) as u64;
        // SAFETY: a live program; this thread already set no_new_privs; the
        // page is mapped at its fixed address with the template's bytes.
        let installed =
            unsafe { reverie_inguest_fixed_trusted_syscall(number, mode, tsync, fprog, 0, 0, 0) };
        if installed != 0 {
            exit(97);
        }
    }

    struct Remote;
    impl Default for Remote {
        fn default() -> Self {
            panic!("the test coordinator owns this state")
        }
    }
    #[reverie::global_tool]
    impl GlobalTool for Remote {
        type Config = u64;
        type Request = ();
        type Response = ();
        async fn receive_rpc(&self, _: Pid, _: ()) {
            panic!("this probe sends no Tool RPC")
        }
    }

    #[derive(Default)]
    struct SuccessorProbe;
    #[reverie::tool]
    impl Tool for SuccessorProbe {
        type GlobalState = Remote;
        type ThreadState = ();
        fn subscriptions(config: &u64) -> Subscription {
            if *config != CONFIG {
                exit(96);
            }
            Subscription::none()
        }
        /// Runs inside the interval, after the guest signal state is prepared
        /// and before the runtime's own SIGSYS action: an inline raw pipe2
        /// with a byte written and read back, and a std read of
        /// /proc/self/maps that must list the gate page.
        fn new(_pid: Pid, config: &u64) -> Self {
            if *config != CONFIG {
                exit(96);
            }
            if !inline_pipe_round_trip() {
                exit(94);
            }
            let end = FIXED_GATE_BASE + FIXED_GATE_BYTES;
            let gate = format!("{FIXED_GATE_BASE:x}-{end:x} r-xp ");
            let listed = std::fs::read_to_string("/proc/self/maps")
                .is_ok_and(|maps| maps.lines().any(|line| line.starts_with(&gate)));
            if !listed {
                exit(93);
            }
            witness(b'N');
            Self
        }
        fn init_thread_state(&self, _: Pid, _: Option<(Pid, &Self::ThreadState)>) {}
    }

    /// This process's `Seccomp_filters` count, as adoption reads it: that of
    /// /proc/self/status, the thread group leader's. Read without allocating:
    /// a line scan with a digit parser on the stack.
    fn filter_count() -> Option<u64> {
        let status = c"/proc/self/status";
        // SAFETY: raw reads of a status file of this process, through a gate
        // or the window.
        unsafe {
            crate::guest::support::scan_proc_lines(status, |line| {
                let digits = line.strip_prefix(b"Seccomp_filters:")?;
                let mut count = None::<u64>;
                for byte in digits.iter().copied() {
                    match byte {
                        b' ' | b'\t' if count.is_none() => {}
                        b'0'..=b'9' => {
                            let digit = u64::from(byte - b'0');
                            count = Some(count.unwrap_or(0).checked_mul(10)?.checked_add(digit)?);
                        }
                        _ => break,
                    }
                }
                count
            })
        }
    }

    /// Maps page 1 of the bootstrap memfd `fd` right after the gate page,
    /// private and read-execute, as a launcher maps pages 0 and 1 before the
    /// image's first instruction. Exits 97 if it is not mapped there.
    fn map_answer_page(fd: i32) {
        let address = (FIXED_GATE_BASE + FIXED_GATE_BYTES) as *mut libc::c_void;
        let bytes = FIXED_GATE_BYTES as usize;
        let rx = libc::PROT_READ | libc::PROT_EXEC;
        let flags = libc::MAP_PRIVATE | libc::MAP_FIXED_NOREPLACE;
        let offset = FIXED_GATE_BYTES as libc::off_t;
        // SAFETY: a new private mapping at an address nothing else uses.
        let mapped = unsafe { libc::mmap(address, bytes, rx, flags, fd, offset) };
        if mapped != address {
            exit(97);
        }
    }

    /// What a launcher leaves in a new image before its first instruction,
    /// in this child: the gate page at its fixed address, the exec window's
    /// pass action for SIGSYS with SIGSYS unblocked, and the production
    /// filter as an inherited filter. Returns the coordinator's socket path;
    /// exits 97 if any step fails. The answer page and the bootstrap are each
    /// case's own.
    fn inherited_window_image() -> PathBuf {
        let path = window_image_without_a_filter();
        install_run_filter();
        path
    }

    /// [`inherited_window_image`] before its filter.
    fn window_image_without_a_filter() -> PathBuf {
        crate::r#unsafe::start_test_process();
        // This test binary allocates through its System allocator, which
        // makes syscalls where a runtime's Tool heap makes none: grow this
        // thread's malloc arena now, so that installation's own small
        // allocations make none before its coordinator connection.
        drop(std::hint::black_box(vec![0_u8; 96 * 1024]));
        let path = PathBuf::from(std::env::var_os(SOCKET).unwrap());
        // The gate page at its fixed address, private RX with the template's
        // bytes, as a launcher maps it before the image's first instruction.
        let base = FIXED_GATE_BASE as *mut libc::c_void;
        let bytes = FIXED_GATE_BYTES as usize;
        let rw = libc::PROT_READ | libc::PROT_WRITE;
        let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE;
        // SAFETY: a new anonymous mapping at an address nothing else uses.
        let mapped = unsafe { libc::mmap(base, bytes, rw, flags, -1, 0) };
        if mapped != base {
            exit(97);
        }
        // SAFETY: the new mapping is writable and one page long.
        unsafe { std::ptr::copy_nonoverlapping(template().as_ptr(), mapped.cast(), bytes) };
        let rx = libc::PROT_READ | libc::PROT_EXEC;
        // SAFETY: the same mapping, now read-execute.
        if unsafe { libc::mprotect(mapped, bytes, rx) } != 0 {
            exit(97);
        }
        // The exec window's pass action for SIGSYS, with SIGSYS unblocked.
        // The answer page that holds the action is mapped only later, by each case,
        // so this installs the same action from the stack.
        let window = window_pass_sigaction();
        let pass = [libc::SIGSYS as u64, (&raw const window) as u64, 0, 8, 0, 0];
        // SAFETY: one live sigaction, which the kernel copies.
        let action = unsafe { inline_syscall(libc::SYS_rt_sigaction, pass) };
        let mask = 1_u64 << (libc::SIGSYS - 1);
        let mask_address = (&raw const mask) as u64;
        let unblock = [libc::SIG_UNBLOCK as u64, mask_address, 0, 8, 0, 0];
        // SAFETY: unblocks one signal on this thread.
        let unblocked = unsafe { inline_syscall(libc::SYS_rt_sigprocmask, unblock) };
        if action != 0 || unblocked != 0 {
            exit(97);
        }
        path
    }

    /// The run's filter, as an inherited one.
    fn install_run_filter() {
        // The production filter as a published predecessor builds it: the
        // coordinates `trap::trusted_gate`, `trap::guest_syscall_gate` and
        // `signal::signal_restorer_return_ip` name once the page is
        // published. Installed as an inherited filter, on every thread.
        let runtime = TrustedGate {
            syscall_ip: FIXED_GATE_BASE + 0x80,
            return_ip: FIXED_GATE_BASE + 0x82,
        };
        let guest = TrustedGate {
            syscall_ip: FIXED_GATE_BASE + 0x200,
            return_ip: FIXED_GATE_BASE + 0x202,
        };
        let restorer = Some(FIXED_SIGNAL_RESTORER_RETURN_IP);
        let built = SeccompFilter::for_trusted_gates_with_signal_return(runtime, guest, restorer);
        let mut filter = built.unwrap_or_else(|_| exit(97));
        // SAFETY: this child's own process, with the pass action in place.
        if unsafe { filter.install_as_inherited_for_test() }.is_err() {
            exit(97);
        }
    }

    /// The child: what a launcher leaves in a new image, then installation.
    fn child(case: &str) -> ! {
        // As many filters as the record says, but none is the run's. Two answer
        // for what the exec window would do: a call that changes the signal mask,
        // and a mapping of nothing, except from the native gate.
        let unrelated = match case {
            "unrelated" => Some(None),
            "unrelated-eperm" => Some(Some(libc::EPERM as u32)),
            "unrelated-success" => Some(Some(0)),
            _ => None,
        };
        let path = if let Some(answer) = unrelated {
            let path = window_image_without_a_filter();
            // SAFETY: sets this process's own flag, which the install needs.
            unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
            let allow = sock_filter(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW);
            match answer {
                None => stack_guest_filter(&mut [allow]),
                Some(errno) => stack_guest_filter(&mut [
                    sock_filter(BPF_LD_W_ABS, 0, 0, 0),
                    sock_filter(BPF_JMP_JEQ_K, 0, 3, libc::SYS_rt_sigprocmask as u32),
                    sock_filter(BPF_LD_W_ABS, 0, 0, 8),
                    sock_filter(BPF_JMP_JEQ_K, 5, 0, (FIXED_GATE_BASE + 0x82) as u32),
                    sock_filter(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO | errno),
                    sock_filter(BPF_JMP_JEQ_K, 0, 3, libc::SYS_mmap as u32),
                    // The protection, PROT_NONE.
                    sock_filter(BPF_LD_W_ABS, 0, 0, 32),
                    sock_filter(BPF_JMP_JEQ_K, 0, 1, 0),
                    sock_filter(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO | libc::EPERM as u32),
                    allow,
                ]),
            }
            path
        } else {
            inherited_window_image()
        };
        // From here every call outside the gate traps, and the window
        // forwards it.
        if case == "foreign" {
            // A second filter, as the guest stacked before its exec, trapping
            // socket; on every thread, as an inherited filter is.
            let socket = libc::SYS_socket as u32;
            let mut program = [
                sock_filter(BPF_LD_W_ABS, 0, 0, 0),
                sock_filter(BPF_JMP_JEQ_K, 0, 1, socket),
                sock_filter(BPF_RET_K, 0, 0, SECCOMP_RET_TRAP),
                sock_filter(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW),
            ];
            stack_guest_filter(&mut program);
            witness(b'S');
        }
        if case == "ipkeyed" {
            // A filter keyed on the calling address, as the guest
            // stacked it before its exec: socket traps with data 0x1234
            // unless the call's address is the native gate's return
            // (FIXED_GATE_BASE + 0x82), where it is allowed. Both instruction
            // pointer words are compared.
            let socket = libc::SYS_socket as u32;
            let gate = FIXED_GATE_BASE + 0x82;
            let mut program = [
                sock_filter(BPF_LD_W_ABS, 0, 0, 0),
                sock_filter(BPF_JMP_JEQ_K, 0, 5, socket),
                sock_filter(BPF_LD_W_ABS, 0, 0, 12),
                sock_filter(BPF_JMP_JEQ_K, 0, 2, (gate >> 32) as u32),
                sock_filter(BPF_LD_W_ABS, 0, 0, 8),
                sock_filter(BPF_JMP_JEQ_K, 1, 0, gate as u32),
                sock_filter(BPF_RET_K, 0, 0, SECCOMP_RET_TRAP | 0x1234),
                sock_filter(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW),
            ];
            stack_guest_filter(&mut program);
            witness(b'S');
        }
        // The successor's bootstrap, as its predecessor hands it across the
        // exec, with the filter count now in force, read as adoption reads
        // it, and an undeclared (all-zero) answer page, mapped as a launcher
        // maps it.
        // SAFETY: raw reads of this process's status.
        let count = unsafe { seccomp_filter_count() };
        let filters = count.and_then(|count| u32::try_from(count).ok());
        let filters = filters.unwrap_or_else(|| exit(97));
        let guest_filter = case == "foreign" || case == "ipkeyed";
        let undeclared = [0_u8; 4096];
        let created =
            super::test_successor_bootstrap(&path, filters, guest_filter, template(), &undeclared);
        let inherited = created.unwrap_or_else(|_| exit(97)).into_raw_fd();
        map_answer_page(inherited);
        // SAFETY: as a preload constructor takes it, before installation.
        let taken = unsafe { take_preload_bootstrap() };
        if !matches!(&taken, Ok(Some(bootstrap)) if bootstrap.successor.is_some()) {
            exit(97);
        }
        let host = TrapHost::new(TrapOptions::default());
        // SAFETY: this child, on its test thread, before any thread of its
        // own; TrapHost never patches.
        let installed = unsafe { install_tool_with::<SuccessorProbe, _>(&path, false, host) };
        match installed {
            Ok(()) => {
                witness(b'I');
                exit(0)
            }
            Err(error) => {
                witness(b'E');
                witness_text(&error.to_string());
                exit(90)
            }
        }
    }

    /// One child run, as its coordinator saw it.
    struct Outcome {
        status: ExitStatus,
        witnessed: String,
        connected: bool,
        /// What the child told the launcher's exec service, in order, each
        /// with its reason.
        notices: Vec<(ExecAttachNotice, String)>,
        stderr: String,
    }

    impl Outcome {
        /// Every field, for a failed assertion's message.
        fn report(&self) -> String {
            let Outcome {
                status,
                witnessed,
                connected,
                notices,
                stderr,
            } = self;
            format!(
                "{status}; witness {witnessed:?}; connected {connected}; \
                 notices {notices:?}; stderr {stderr:?}"
            )
        }

        /// The reason of the one notice an image that refused to install
        /// sends: nothing before it, so the runtime never said it started.
        fn only_failure(&self) -> Option<&str> {
            match self.notices.as_slice() {
                [(ExecAttachNotice::InstallFailed { .. }, reason)] => Some(reason),
                _ => None,
            }
        }
    }

    /// The notices waiting on `service`, once the child has ended. A notice
    /// asks for no reply and its sender doesn't wait to be accepted, so the
    /// listener's queue still holds each one whole.
    fn notices(service: &UnixListener) -> Vec<(ExecAttachNotice, String)> {
        let mut notices = Vec::new();
        loop {
            let mut stream = match service.accept() {
                Ok((stream, _)) => stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return notices,
                Err(error) => panic!("accept on the exec socket: {error}"),
            };
            stream.set_read_timeout(Some(BOUND)).unwrap();
            let mut frame = [0_u8; REQUEST_BYTES];
            stream.read_exact(&mut frame).unwrap();
            let Some(ExecAttachMessage::Notice(notice)) = ExecAttachMessage::decode(&frame) else {
                panic!("not a notice: {frame:?}");
            };
            let mut reason = String::new();
            stream.read_to_string(&mut reason).unwrap();
            notices.push((notice, reason));
        }
    }

    /// Run this module's test `test` as a child in `case`, as its
    /// coordinator, each wait within `BOUND`.
    fn run_child(test: &str, case: &str) -> Outcome {
        // A short name: sun_path holds 108 bytes with the terminating NUL.
        static RUNS: AtomicU32 = AtomicU32::new(0);
        let run = RUNS.fetch_add(1, Ordering::Relaxed);
        let name = format!("si{}-{run}.sock", std::process::id());
        let path = std::env::temp_dir().join(name);
        assert!(
            path.as_os_str().len() < 108,
            "the socket path {} does not fit sun_path; run with a shorter TMPDIR",
            path.display()
        );
        // Where the child's successor record says the launcher's exec service
        // is (`test_successor_bootstrap`).
        let exec_socket = path.with_extension("exec");
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&exec_socket);
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let service = UnixListener::bind(&exec_socket).unwrap();
        service.set_nonblocking(true).unwrap();
        let (mut witness, child_witness) = UnixStream::pair().unwrap();
        witness.set_read_timeout(Some(BOUND)).unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--nocapture", "--test-threads=1"])
            .env(CHILD, case)
            .env(SOCKET, &path)
            .stdin(Stdio::from(std::os::fd::OwnedFd::from(child_witness)))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let accept_by = Instant::now() + BOUND;
        let mut server = None;
        while server.is_none() && Instant::now() < accept_by {
            match listener.accept() {
                Ok((stream, _)) => server = Some(stream),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    if child.try_wait().unwrap().is_some() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("accept: {error}"),
            }
        }
        let connected = server.is_some();
        if let Some(server) = server.as_mut() {
            let bytes = encode(&CONFIG).unwrap();
            let length = (bytes.len() as u32).to_be_bytes();
            server.write_all(&length).unwrap();
            server.write_all(&bytes).unwrap();
        }
        let mut events = Vec::new();
        let _ = witness.read_to_end(&mut events);
        let end_by = Instant::now() + BOUND;
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            assert!(
                Instant::now() < end_by,
                "the child ({case}) did not end within {BOUND:?}"
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        let mut stderr = String::new();
        if let Some(mut pipe) = child.stderr.take() {
            let _ = pipe.read_to_string(&mut stderr);
        }
        let notices = notices(&service);
        drop(server);
        drop(listener);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&exec_socket);
        Outcome {
            status,
            witnessed: String::from_utf8_lossy(&events).into_owned(),
            connected,
            notices,
            stderr,
        }
    }

    /// The installation completes: the coordinator connection (libc's
    /// socket and connect) reaches the parent, the probe's inline pipe2 and
    /// its read of /proc/self/maps pass, and the child exits 0, having told
    /// the launcher that it started and that it adopted the image. Without the
    /// adoption the install reporter refuses the socket call ("traps syscall
    /// 41", exit 127).
    #[test]
    fn a_successor_install_completes_under_its_inherited_filter() {
        if let Some(case) = std::env::var_os(CHILD) {
            child(&case.to_string_lossy());
        }
        let outcome = run_child(&libtest_name(GREEN), "green");
        let report = outcome.report();
        assert!(outcome.connected, "no coordinator connection: {report}");
        assert_eq!(outcome.status.code(), Some(0), "{report}");
        assert_eq!(outcome.witnessed, "NI", "{report}");
        let told = [ExecAttachNotice::Started, ExecAttachNotice::Adopted];
        let told = told.map(|notice| (notice, String::new()));
        assert_eq!(outcome.notices, told, "{report}");
    }

    /// The image runs under as many filters as its predecessor recorded, but the
    /// run's isn't among them, so no call of the guest's would trap. Adoption ends
    /// it by name, before its coordinator connection, also where that other filter
    /// answers the calls that the exec window would answer.
    #[test]
    fn a_successor_without_the_runs_filter_ends_at_adoption_by_name() {
        if let Some(case) = std::env::var_os(CHILD) {
            child(&case.to_string_lossy());
        }
        for (case, why) in [
            ("unrelated", "Linux carried it out"),
            ("unrelated-eperm", "another filter answered it"),
            ("unrelated-success", "another filter answered it"),
        ] {
            let outcome = run_child(&libtest_name(UNRELATED), case);
            let report = outcome.report();
            assert_eq!(outcome.status.code(), Some(127), "{case}: {report}");
            assert_eq!(outcome.witnessed, "", "{case}: {report}");
            assert!(
                !outcome.connected,
                "{case}: the coordinator accepted: {report}"
            );
            let said = outcome.only_failure().unwrap_or_default();
            for part in ["seccomp filters is the runtime's own", why] {
                assert!(said.contains(part), "{case}: no {part:?}: {report}");
            }
        }
    }

    /// A filter the guest stacked before its exec traps socket, with data 0:
    /// the image ends by SIGSYS, never with exit 0, within the bound. The
    /// window ends it on its terminal path, since the trap's data is not the
    /// run's own; a window that forwarded the call would meet that filter's
    /// trap again inside its handler, with the same death.
    #[test]
    fn a_filter_the_guest_stacked_before_exec_ends_the_successor_by_sigsys() {
        if let Some(case) = std::env::var_os(CHILD) {
            child(&case.to_string_lossy());
        }
        let outcome = run_child(&libtest_name(FOREIGN), "foreign");
        let report = outcome.report();
        assert_ne!(outcome.status.code(), Some(0), "{report}");
        assert!(!outcome.status.success(), "{report}");
        assert_eq!(outcome.status.signal(), Some(libc::SIGSYS), "{report}");
        assert!(!outcome.connected, "the coordinator accepted: {report}");
        assert_eq!(outcome.witnessed, "S", "{report}");
        // The first notice needs a socket too, so the launcher hears nothing
        // and judges the death by its signal.
        assert_eq!(outcome.notices, [], "{report}");
    }

    /// A filter keyed on the calling address, stacked by the guest
    /// before its exec, newer than the run's: socket traps with data 0x1234
    /// except at the native gate's return address. The trap at libc's socket
    /// carries that data, not the run's own, so the window ends the image on
    /// its terminal path: by SIGSYS, never with exit 0, before the coordinator
    /// accepts a connection, with only the stacked filter's witness. A window
    /// that forwarded the call would run socket at the native gate, where that
    /// filter allows it, and the installation would complete (N, I, exit 0).
    #[test]
    fn a_filter_keyed_on_the_gate_address_ends_the_successor_on_the_terminal_path() {
        if let Some(case) = std::env::var_os(CHILD) {
            child(&case.to_string_lossy());
        }
        let outcome = run_child(&libtest_name(GATE_ADDRESS), "ipkeyed");
        let report = outcome.report();
        assert_ne!(outcome.status.code(), Some(0), "{report}");
        assert!(!outcome.status.success(), "{report}");
        assert_eq!(outcome.status.signal(), Some(libc::SIGSYS), "{report}");
        assert!(!outcome.connected, "the coordinator accepted: {report}");
        assert_eq!(outcome.witnessed, "S", "{report}");
        // The runtime makes its own calls at the gate, which this filter
        // allows, so its first notice went out before libc's socket trapped:
        // the launcher takes the death for a failed installation.
        let told = [(ExecAttachNotice::Started, String::new())];
        assert_eq!(outcome.notices, told, "{report}");
    }
}
