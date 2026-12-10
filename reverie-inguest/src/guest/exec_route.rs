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
//! thread: the runtime hands the new image a version 4 bootstrap (the gate
//! page, the exec window's answer page, the launch's fields, the successor
//! record and the Tool's handoff), makes sure the new image's loader loads the
//! runtime (`LD_PRELOAD`), asks the service, and executes through its gate.
//! The launcher maps the gate page and the answer page and installs the exec
//! window's `SIGSYS` action in the new image before its first instruction; the
//! new image's runtime adopts both pages.
//!
//! Everything here runs inside the runtime's `SIGSYS` handler, where `SIGSYS`
//! is blocked: a syscall that missed the gate would end the process. So every
//! call is raw, through the gate, and no descriptor is closed by a destructor.

use core::sync::atomic::AtomicBool;
use core::sync::atomic::Ordering;
use std::os::fd::IntoRawFd as _;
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
use crate::exec_attach_abi::ExecAttachRequest;
use crate::exec_attach_abi::FLAG_TSC_FAULTING;
use crate::exec_attach_abi::REPLY_ATTACHED;
use crate::exec_attach_abi::REPLY_SEIZE_REFUSED;
use crate::sync::SpinMutex;
use crate::trap::raw_syscall6;

/// Where the exec service of this image's launch listens (the exec socket),
/// and the runtime library each new image must load.
static ROUTE: OnceLock<(PathBuf, PathBuf)> = OnceLock::new();

/// Set in the child of a copying vfork. Its parent waits for the child to
/// exit (the copying vfork's only completion boundary), so an exec the child
/// completed would leave the parent waiting through the whole new program;
/// the route stays closed there and the exec keeps its refusal.
static COPYING_VFORK_CHILD: AtomicBool = AtomicBool::new(false);

/// The Tool's handoff for the next exec of this process (`set_exec_handoff`).
static HANDOFF: SpinMutex<Option<Vec<u8>>> = SpinMutex::new(None);

/// The Tool's answer to a seccomp filter install in the exec window of the
/// next exec of this process (`set_exec_filter_install_answer`); unset means
/// undeclared.
static FILTER_INSTALL_ANSWER: SpinMutex<Option<FilterInstallAnswer>> = SpinMutex::new(None);

/// A bound on the guest's environment entries, as the kernel's byte limit
/// bounds them in practice; past it the exec goes to the kernel as it is.
const MAX_ENVIRONMENT_ENTRIES: usize = 1 << 16;
/// A bound on one `LD_PRELOAD` entry's length.
const MAX_PRELOAD_ENTRY_BYTES: usize = 128 * 1024;

/// Arm the route for this process image, once, after the coordinator
/// connection exists: from the successor record when this image has one,
/// else when the exec socket exists beside `coordinator`.
#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
pub(crate) fn arm(coordinator: &Path) {
    if ROUTE.get().is_some() {
        return;
    }
    let route = match crate::bootstrap::bootstrap_successor() {
        Some(record) => Some((record.exec_socket.clone(), record.runtime.clone())),
        None => coordinator
            .parent()
            .map(|directory| directory.join(crate::exec_attach_abi::EXEC_ATTACH_SOCKET))
            .filter(|socket| path_exists(socket))
            .and_then(|exec_socket| own_library_path().map(|runtime| (exec_socket, runtime))),
    };
    if let Some(route) = route {
        let _ = ROUTE.set(route);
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
        let tid = unsafe { raw_syscall6(libc::SYS_gettid, [0; 6]) };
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

/// The answer page (page 1 of a version 4 bootstrap) for `answer`, in the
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
/// (`ToolHost::reinit_after_fork`).
///
/// # Safety
///
/// `SpinMutex::force_unlock`'s contract: a fork child, before it creates any
/// thread, on the forking thread, which holds neither lock.
pub(crate) unsafe fn forget_exec_state_in_fork_child() {
    // SAFETY: the caller's contract.
    unsafe {
        HANDOFF.force_unlock();
        FILTER_INSTALL_ANSWER.force_unlock();
    }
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
    /// Linux failed the exec (or a call before it) with this errno, which the
    /// guest gets untagged, as it would without the runtime.
    Kernel(Errno),
    /// The route cannot serve this exec: a named refusal.
    Refused(&'static str),
}

/// Execute `number(args)` (execve or execveat) through the route. Returns
/// only when the exec did not happen; the guest's own mask is `guest_mask`.
///
/// # Safety
/// Inside the runtime's `SIGSYS` handler, on the calling guest thread, after
/// every admission check of the exec; `args` are the guest's own.
pub(crate) unsafe fn forward(number: i64, args: [u64; 6], guest_mask: u64) -> ExecRouteFailure {
    // This attempt's handoff and answer, taken before anything below can
    // fail: every return drops them (`take_exec_state`).
    let (handoff, answer) = take_exec_state();
    let Some((exec_socket, runtime)) = ROUTE.get() else {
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
    // SAFETY: raw reads through the gate.
    let Some(filters) = (unsafe { crate::guest::sigalrm::seccomp_filter_count() }) else {
        return ExecRouteFailure::Refused("this process's Seccomp_filters count cannot be read");
    };
    let Ok(filters) = u32::try_from(filters) else {
        return ExecRouteFailure::Refused("this process's Seccomp_filters count is out of range");
    };
    let envp_index = if number == libc::SYS_execveat { 3 } else { 2 };
    let mut args = args;
    let environment = unsafe { environment_with_runtime(args[envp_index], runtime) };
    if let Some(environment) = &environment {
        args[envp_index] = environment.pointers.as_ptr() as u64;
    }
    let gate_page = unsafe { own_gate_page() };
    // The Tool output socket, when the embedder reserved one, goes to the new
    // image as a copy without close-on-exec.
    let tool_output = crate::guest::protect::tool_output_fd().map(|fd| unsafe {
        raw_syscall6(
            libc::SYS_fcntl,
            [fd as u64, libc::F_DUPFD as u64, 3, 0, 0, 0],
        )
    });
    if let Some(error) = tool_output.filter(|fd| *fd < 0) {
        return ExecRouteFailure::Kernel(Errno::new(-error as i32));
    }
    let tool_output = tool_output.map(|fd| fd as i32);
    let record = SuccessorRecord {
        exec_socket: exec_socket.clone(),
        runtime: runtime.clone(),
        seccomp_filters: filters,
        guest_filter: super::guest_filter_admitted(),
        tool_output_fd: tool_output,
        selectors: Vec::new(),
        handoff,
        answer_page: answer_page(&answer),
    };
    let bootstrap = match crate::bootstrap::create_successor_bootstrap(
        coordinator,
        crate::bootstrap::bootstrap_stats_coordinator(),
        crate::bootstrap::bootstrap_site_patching(),
        tool_data,
        &record,
        &gate_page,
    ) {
        Ok(bootstrap) => bootstrap.into_raw_fd(),
        Err(error) => {
            unsafe { close_all(&[tool_output.unwrap_or(-1)]) };
            return match error.raw_os_error() {
                Some(errno) => ExecRouteFailure::Kernel(Errno::new(errno)),
                None => ExecRouteFailure::Refused("the successor bootstrap could not be built"),
            };
        }
    };
    let failure = unsafe { attach_and_execute(number, args, exec_socket, guest_mask, bootstrap) };
    unsafe { close_all(&[bootstrap, tool_output.unwrap_or(-1)]) };
    drop(environment);
    failure
}

/// Ask the service, then execute; returns why the exec did not happen.
unsafe fn attach_and_execute(
    number: i64,
    args: [u64; 6],
    exec_socket: &Path,
    guest_mask: u64,
    bootstrap: i32,
) -> ExecRouteFailure {
    // Every signal stays blocked from the request to the exec (the new image
    // starts with them blocked until the launcher installs the guest's mask).
    let all = u64::MAX;
    let mut previous = 0_u64;
    if let Err(errno) = unsafe {
        crate::signal::raw_sigprocmask(libc::SIG_SETMASK, Some(&all), Some(&mut previous))
    } {
        return ExecRouteFailure::Kernel(Errno::new(errno));
    }
    let failure = unsafe { request_and_execute(number, args, exec_socket, guest_mask, bootstrap) };
    let _ = unsafe { crate::signal::raw_sigprocmask(libc::SIG_SETMASK, Some(&previous), None) };
    failure
}

unsafe fn request_and_execute(
    number: i64,
    args: [u64; 6],
    exec_socket: &Path,
    guest_mask: u64,
    bootstrap: i32,
) -> ExecRouteFailure {
    let socket = unsafe {
        raw_syscall6(
            libc::SYS_socket,
            [
                libc::AF_UNIX as u64,
                (libc::SOCK_STREAM | libc::SOCK_CLOEXEC) as u64,
                0,
                0,
                0,
                0,
            ],
        )
    };
    if socket < 0 {
        return ExecRouteFailure::Kernel(Errno::new(-socket as i32));
    }
    let socket = socket as i32;
    let failure = unsafe { on_socket(socket, number, args, exec_socket, guest_mask, bootstrap) };
    unsafe { close_all(&[socket]) };
    failure
}

unsafe fn on_socket(
    socket: i32,
    number: i64,
    args: [u64; 6],
    exec_socket: &Path,
    guest_mask: u64,
    bootstrap: i32,
) -> ExecRouteFailure {
    // SAFETY: sockaddr_un is plain bytes.
    let mut address: libc::sockaddr_un = unsafe { core::mem::zeroed() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let path = exec_socket.as_os_str().as_bytes();
    if path.len() >= address.sun_path.len() {
        return ExecRouteFailure::Refused(
            "the exec socket's path is too long for a Unix socket address",
        );
    }
    for (slot, byte) in address.sun_path.iter_mut().zip(path) {
        *slot = *byte as libc::c_char;
    }
    let connected = unsafe {
        raw_syscall6(
            libc::SYS_connect,
            [
                socket as u64,
                (&raw const address) as u64,
                core::mem::size_of::<libc::sockaddr_un>() as u64,
                0,
                0,
                0,
            ],
        )
    };
    if connected < 0 {
        return ExecRouteFailure::Refused("the launcher's exec service does not answer");
    }
    let mut tsc = 0_i32;
    // SAFETY: PR_GET_TSC writes one int.
    let faulting = unsafe {
        raw_syscall6(
            libc::SYS_prctl,
            [libc::PR_GET_TSC as u64, (&raw mut tsc) as u64, 0, 0, 0, 0],
        )
    } == 0
        && tsc == libc::PR_TSC_SIGSEGV;
    let request = ExecAttachRequest {
        flags: if faulting { FLAG_TSC_FAULTING } else { 0 },
        mask: guest_mask,
        bootstrap_fd: bootstrap,
        // SAFETY: gettid takes no arguments.
        tid: unsafe { raw_syscall6(libc::SYS_gettid, [0; 6]) } as i32,
    }
    .encode();
    let mut sent = 0;
    while sent < request.len() {
        let wrote = unsafe {
            raw_syscall6(
                libc::SYS_write,
                [
                    socket as u64,
                    request[sent..].as_ptr() as u64,
                    (request.len() - sent) as u64,
                    0,
                    0,
                    0,
                ],
            )
        };
        if wrote <= 0 {
            return ExecRouteFailure::Refused("the exec request could not be sent to the launcher");
        }
        sent += wrote as usize;
    }
    let mut reply = 0xff_u8;
    let read = unsafe {
        raw_syscall6(
            libc::SYS_read,
            [socket as u64, (&raw mut reply) as u64, 1, 0, 0, 0],
        )
    };
    if read != 1 {
        return ExecRouteFailure::Refused("the launcher's exec service closed without a reply");
    }
    match reply {
        REPLY_ATTACHED => {}
        REPLY_SEIZE_REFUSED => {
            return ExecRouteFailure::Refused(
                "the launcher could not hold this thread for its exec",
            );
        }
        _ => return ExecRouteFailure::Refused("the launcher refused the exec request"),
    }
    // Held: execute through the gate. A successful exec does not return.
    let result = unsafe { raw_syscall6(number, args) };
    ExecRouteFailure::Kernel(Errno::new(-result as i32))
}

unsafe fn close_all(descriptors: &[i32]) {
    for fd in descriptors.iter().copied().filter(|fd| *fd >= 0) {
        unsafe { raw_syscall6(libc::SYS_close, [fd as u64, 0, 0, 0, 0, 0]) };
    }
}

/// The guest's environment for the new image, with the runtime first in
/// every `LD_PRELOAD` entry (or one such entry added). Unchanged entries keep
/// the guest's own pointers, so the kernel still reads (and refuses) them as
/// it would. `None` when the guest's array cannot be read: the exec then
/// goes to the kernel as it is, which fails it.
struct Environment {
    pointers: Vec<u64>,
    _strings: Vec<Vec<u8>>,
}

unsafe fn environment_with_runtime(envp: u64, runtime: &Path) -> Option<Environment> {
    let runtime = runtime.as_os_str().as_bytes();
    let mut pointers = Vec::new();
    let mut strings = Vec::new();
    let mut seen_preload = false;
    if envp != 0 {
        loop {
            if pointers.len() >= MAX_ENVIRONMENT_ENTRIES {
                return None;
            }
            let at = envp.checked_add(8 * pointers.len() as u64)?;
            let mut word = [0_u8; 8];
            if unsafe { read_own(at, &mut word) } != 8 {
                return None;
            }
            let entry = u64::from_ne_bytes(word);
            if entry == 0 {
                break;
            }
            let mut prefix = [0_u8; 11];
            if unsafe { read_own(entry, &mut prefix) } == prefix.len() && &prefix == b"LD_PRELOAD="
            {
                seen_preload = true;
                if let Some(value) = unsafe { read_string(entry + 11) } {
                    if !value
                        .split(|b| *b == b':' || *b == b' ')
                        .any(|element| element == runtime)
                    {
                        let mut merged = b"LD_PRELOAD=".to_vec();
                        merged.extend_from_slice(runtime);
                        if !value.is_empty() {
                            merged.push(b':');
                            merged.extend_from_slice(&value);
                        }
                        merged.push(0);
                        pointers.push(merged.as_ptr() as u64);
                        strings.push(merged);
                        continue;
                    }
                }
            }
            pointers.push(entry);
        }
    }
    if !seen_preload {
        let mut entry = b"LD_PRELOAD=".to_vec();
        entry.extend_from_slice(runtime);
        entry.push(0);
        pointers.push(entry.as_ptr() as u64);
        strings.push(entry);
    }
    pointers.push(0);
    Some(Environment {
        pointers,
        _strings: strings,
    })
}

/// A NUL-terminated string at `address`, without its NUL; `None` if part of
/// it cannot be read or it is longer than [`MAX_PRELOAD_ENTRY_BYTES`].
unsafe fn read_string(address: u64) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut chunk = [0_u8; 256];
    while bytes.len() < MAX_PRELOAD_ENTRY_BYTES {
        let read = unsafe { read_own(address.checked_add(bytes.len() as u64)?, &mut chunk) };
        if read == 0 {
            return None;
        }
        if let Some(end) = chunk[..read].iter().position(|b| *b == 0) {
            bytes.extend_from_slice(&chunk[..end]);
            return Some(bytes);
        }
        bytes.extend_from_slice(&chunk[..read]);
    }
    None
}

/// Copy up to `out.len()` bytes at `address` of this process without a fault
/// (`process_vm_readv` on itself); returns how many leading bytes it read.
unsafe fn read_own(address: u64, out: &mut [u8]) -> usize {
    let local = libc::iovec {
        iov_base: out.as_mut_ptr().cast(),
        iov_len: out.len(),
    };
    let remote = libc::iovec {
        iov_base: address as usize as *mut libc::c_void,
        iov_len: out.len(),
    };
    // SAFETY: getpid takes no arguments.
    let pid = unsafe { raw_syscall6(libc::SYS_getpid, [0; 6]) };
    let read = unsafe {
        raw_syscall6(
            libc::SYS_process_vm_readv,
            [
                pid as u64,
                (&raw const local) as u64,
                1,
                (&raw const remote) as u64,
                1,
                0,
            ],
        )
    };
    if read > 0 { read as usize } else { 0 }
}

/// The published gate page's bytes.
unsafe fn own_gate_page() -> Vec<u8> {
    let mut page = vec![0_u8; SUCCESSOR_GATE_PAGE_BYTES];
    for (offset, byte) in page.iter_mut().enumerate() {
        // SAFETY: the published gate page is a readable page at the fixed address.
        *byte = unsafe {
            ((crate::trap::FIXED_GATE_BASE as usize + offset) as *const u8).read_volatile()
        };
    }
    page
}

/// Whether `path` exists, by a raw `faccessat`.
#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
fn path_exists(path: &Path) -> bool {
    let mut bytes = path.as_os_str().as_bytes().to_vec();
    bytes.push(0);
    // SAFETY: a NUL-terminated path in a live buffer.
    let accessed = unsafe {
        raw_syscall6(
            libc::SYS_faccessat,
            [
                libc::AT_FDCWD as u64,
                bytes.as_ptr() as u64,
                libc::F_OK as u64,
                0,
                0,
                0,
            ],
        )
    };
    accessed == 0
}

/// The file this runtime was loaded from, as its loader named it.
#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
fn own_library_path() -> Option<PathBuf> {
    // SAFETY: Dl_info is plain pointers.
    let mut info: libc::Dl_info = unsafe { core::mem::zeroed() };
    // SAFETY: dladdr fills `info` for an address of this library.
    if unsafe { libc::dladdr(own_library_path as *const libc::c_void, &mut info) } == 0
        || info.dli_fname.is_null()
    {
        return None;
    }
    // SAFETY: the loader's NUL-terminated name of the object.
    let name = unsafe { core::ffi::CStr::from_ptr(info.dli_fname) };
    (!name.to_bytes().is_empty())
        .then(|| PathBuf::from(std::ffi::OsStr::from_bytes(name.to_bytes())))
}

/// The version 4 bootstrap the successor fixture (`successor_install_tests`)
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
        exec_socket: PathBuf::from("/nonexistent/exec.sock"),
        runtime: PathBuf::from("/nonexistent/runtime.so"),
        seccomp_filters,
        guest_filter,
        tool_output_fd: None,
        selectors: Vec::new(),
        handoff: Vec::new(),
        answer_page: Box::new(*answer_page),
    };
    crate::bootstrap::create_successor_bootstrap(coordinator, None, None, &[], &record, gate_page)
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
/// version 4 bootstrap, whose page 1 (the window's answer page) is mapped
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
    use std::time::Duration;
    use std::time::Instant;

    use reverie::GlobalTool;
    use reverie::Pid;
    use reverie::Subscription;
    use reverie::Tool;
    use reverie_rpc_transport::codec::encode;

    use crate::bootstrap::take_preload_bootstrap;
    use crate::guest::sigalrm::seccomp_filter_count;
    use crate::guest::tool_install::TrapHost;
    use crate::guest::tool_install::TrapOptions;
    use crate::guest::tool_install::install_tool_with;
    use crate::seccomp::SeccompFilter;
    use crate::seccomp::TrustedGate;
    use crate::trap::FIXED_GATE_BASE;
    use crate::trap::FIXED_GATE_BYTES;
    use crate::trap::FIXED_SIGNAL_RESTORER_RETURN_IP;
    use crate::trap::FIXED_WINDOW_PASS_ACTION;
    use crate::trap::raw_syscall6;

    mod filter_answers;
    mod steady_filters;

    const CHILD: &str = "REVERIE_SUCCESSOR_INSTALL_CHILD";
    const SOCKET: &str = "REVERIE_SUCCESSOR_INSTALL_SOCKET";
    const CONFIG: u64 = 73;
    /// The bound on each wait for the child: its connection, its witness
    /// bytes and its end.
    const BOUND: Duration = Duration::from_secs(60);
    const GREEN: &str = "a_successor_install_completes_under_its_inherited_filter";
    const FOREIGN: &str = "a_filter_the_guest_stacked_before_exec_ends_the_successor_by_sigsys";
    const GATE_ADDRESS: &str =
        "a_filter_keyed_on_the_gate_address_ends_the_successor_on_the_terminal_path";
    // Classic BPF and seccomp words (linux/filter.h, linux/seccomp.h).
    const BPF_LD_W_ABS: u16 = 0x20;
    const BPF_JMP_JEQ_K: u16 = 0x15;
    const BPF_RET_K: u16 = 0x06;
    const SECCOMP_RET_TRAP: u32 = 0x0003_0000;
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
        // SAFETY: one byte from the new pipe into a live local.
        let read = unsafe { inline_syscall(libc::SYS_read, [read_end, target, 1, 0, 0, 0]) };
        for fd in [read_end, write_end] {
            // SAFETY: closing this probe's own descriptor.
            unsafe { inline_syscall(libc::SYS_close, [fd, 0, 0, 0, 0, 0]) };
        }
        wrote == 1 && read == 1 && got == byte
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
    /// /proc/self/status, the thread group leader's.
    fn filter_count() -> Option<u64> {
        status_filter_count(c"/proc/self/status")
    }

    /// This thread's `Seccomp_filters` count, from /proc/thread-self/status.
    /// A filter installed without TSYNC is the installing thread's alone, and
    /// libtest runs each test on a thread it spawns, not on the thread group
    /// leader that /proc/self/status describes.
    fn thread_filter_count() -> Option<u64> {
        status_filter_count(c"/proc/thread-self/status")
    }

    /// The `Seccomp_filters` count in the status file `status`, read without
    /// allocating: a line scan with a digit parser on the stack.
    fn status_filter_count(status: &core::ffi::CStr) -> Option<u64> {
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
        // The child may end by a signal. A core limit of 1 makes the kernel skip
        // the core dump, for a piped core_pattern too, so no core-dump helper
        // starts; and the child stays dumpable, so /proc/self/auxv stays readable
        // to it (a non-dumpable task's /proc files belong to root).
        let no_core = libc::rlimit {
            rlim_cur: 1,
            rlim_max: 1,
        };
        // SAFETY: a resource limit of this process only.
        if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &no_core) } != 0 {
            exit(97);
        }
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
        let pass = [libc::SIGSYS as u64, FIXED_WINDOW_PASS_ACTION, 0, 8, 0, 0];
        // SAFETY: the action is the mapped page's constant pass action.
        let action = unsafe { inline_syscall(libc::SYS_rt_sigaction, pass) };
        let mask = 1_u64 << (libc::SIGSYS - 1);
        let mask_address = (&raw const mask) as u64;
        let unblock = [libc::SIG_UNBLOCK as u64, mask_address, 0, 8, 0, 0];
        // SAFETY: unblocks one signal on this thread.
        let unblocked = unsafe { inline_syscall(libc::SYS_rt_sigprocmask, unblock) };
        if action != 0 || unblocked != 0 {
            exit(97);
        }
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
        path
    }

    /// The child: what a launcher leaves in a new image, then installation.
    fn child(case: &str) -> ! {
        let path = inherited_window_image();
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
            // The seat review's filter (REVIEW-B-R6, HIGH), as the guest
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
                error.to_string().bytes().for_each(witness);
                exit(90)
            }
        }
    }

    /// One child run, as its coordinator saw it.
    struct Outcome {
        status: ExitStatus,
        witnessed: String,
        connected: bool,
        stderr: String,
    }

    impl Outcome {
        /// Every field, for a failed assertion's message.
        fn report(&self) -> String {
            let Outcome {
                status,
                witnessed,
                connected,
                stderr,
            } = self;
            format!("{status}; witness {witnessed:?}; connected {connected}; stderr {stderr:?}")
        }
    }

    /// Run this module's test `test` as a child in `case`, as its
    /// coordinator, each wait within `BOUND`.
    fn run_child(test: &str, case: &str) -> Outcome {
        // A short name: sun_path holds 108 bytes with the terminating NUL.
        let name = format!("si{}{}.sock", std::process::id(), &case[..1]);
        let path = std::env::temp_dir().join(name);
        assert!(
            path.as_os_str().len() < 108,
            "the socket path {} does not fit sun_path; run with a shorter TMPDIR",
            path.display()
        );
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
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
        drop(server);
        drop(listener);
        let _ = std::fs::remove_file(&path);
        Outcome {
            status,
            witnessed: String::from_utf8_lossy(&events).into_owned(),
            connected,
            stderr,
        }
    }

    /// The installation completes: the coordinator connection (libc's
    /// socket and connect) reaches the parent, the probe's inline pipe2 and
    /// its read of /proc/self/maps pass, and the child exits 0. At the base
    /// (65140cb1) the install reporter refuses the socket call ("traps
    /// syscall 41", exit 127).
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
    }

    /// The seat review's filter (REVIEW-B-R6, HIGH), stacked by the guest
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
    }
}
