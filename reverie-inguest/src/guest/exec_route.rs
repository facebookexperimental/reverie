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
//! page, the launch's fields, the successor record and the Tool's handoff),
//! makes sure the new image's loader loads the runtime (`LD_PRELOAD`), asks
//! the service, and executes through its gate. The launcher maps the gate page
//! and installs the exec window's `SIGSYS` action in the new image before its
//! first instruction; the new image's runtime adopts the page.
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

/// Called in the child of a copying vfork.
pub(crate) fn mark_copying_vfork_child() {
    COPYING_VFORK_CHILD.store(true, Ordering::Release);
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
        handoff: HANDOFF.lock().take().unwrap_or_default(),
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
