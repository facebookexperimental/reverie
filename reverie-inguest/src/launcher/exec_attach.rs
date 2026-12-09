/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The launcher's exec service (attach-around-exec): it lets a guest runtime
//! execute a new image under the seccomp filter its lineage keeps, by
//! preparing that image before its first instruction.
//!
//! It runs on the launcher's leader-wait thread, the only waiter for the
//! leader, so it adds no thread (a thread would take a guest-visible PID when
//! the launcher shares the guest's PID namespace) and every ptrace request
//! comes from the one tracer thread.
//!
//! Bounded window: PTRACE_SYSCALL stepping covers only the runtime's own few
//! syscalls inside the attach window, never the guest's run. The caller is
//! seized only after it asked and while it waits for the reply; every resume
//! inside the window is PTRACE_SYSCALL (PTRACE_CONT would end the stepping);
//! the caller is detached at a failed exec's exit stop, or once the new image
//! is prepared, before that image's first instruction. The stops are fixed:
//! a failed exec takes 5 (interrupt, reply receive entry and exit, exec entry
//! and exit), a successful one 12 with TSC faulting on (PTRACE_EVENT_EXEC, the
//! exec's exit, then three injected calls of two stops each) and 10 off.

use std::fs::File;
use std::io;
use std::io::Read as _;
use std::io::Write as _;
use std::os::fd::AsRawFd;
use std::os::fd::FromRawFd;
use std::os::fd::OwnedFd;
use std::os::unix::fs::FileExt as _;
use std::os::unix::net::UnixListener;
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt as _;
use std::path::Path;
use std::path::PathBuf;
use std::process::Child;
use std::process::ExitStatus;
use std::process::Output;
use std::time::Duration;

use super::ChildWait;
use crate::exec_attach_abi::EXEC_ATTACH_SOCKET;
use crate::exec_attach_abi::ExecAttachRequest;
use crate::exec_attach_abi::FLAG_TSC_FAULTING;
use crate::exec_attach_abi::REPLY_ATTACHED;
use crate::exec_attach_abi::REPLY_BAD_REQUEST;
use crate::exec_attach_abi::REPLY_SEIZE_REFUSED;
use crate::exec_attach_abi::REQUEST_BYTES;
use crate::trap::FIXED_GATE_BASE;
use crate::trap::FIXED_GATE_BYTES;
use crate::trap::FIXED_WINDOW_PASS_ACTION;

/// More runtime syscalls than this between the request and the exec is a
/// protocol break: the runtime makes one (the reply's receive).
const MAX_WINDOW_SYSCALLS: u32 = 16;
/// Exit values with which the kernel restarts the call after the stop
/// (-ERESTARTSYS, -ERESTARTNOINTR, -ERESTARTNOHAND, -ERESTART_RESTARTBLOCK).
const RESTART_CODES: [i64; 4] = [-512, -513, -514, -516];
const OPTIONS: libc::c_int = libc::PTRACE_O_TRACESYSGOOD
    | libc::PTRACE_O_TRACEEXEC
    | libc::PTRACE_O_TRACEEXIT
    | libc::PTRACE_O_EXITKILL;
const PTRACE_GET_SYSCALL_INFO: libc::c_uint = 0x420e;
const SYSCALL_INFO_ENTRY: u8 = 1;
const SYSCALL_INFO_EXIT: u8 = 2;
const SYSCALL_STOP: libc::c_int = libc::SIGTRAP | 0x80;
/// The native gate's `syscall` instruction and the return address the
/// lineage filter admits.
const NATIVE_GATE_SYSCALL: u64 = FIXED_GATE_BASE + 0x80;
const NATIVE_GATE_RETURN: u64 = FIXED_GATE_BASE + 0x82;

/// The exec service of one launch.
pub(super) struct ExecAttachService {
    listener: UnixListener,
    runtime: PathBuf,
    vdso_syscall_offset: u64,
}

impl ExecAttachService {
    /// Arm the route: bind the exec socket beside the coordinator socket in
    /// `directory`. `runtime` is the runtime library each new image's loader
    /// must reach.
    pub(super) fn bind(directory: &Path, runtime: &Path) -> io::Result<Self> {
        let listener = UnixListener::bind(directory.join(EXEC_ATTACH_SOCKET))?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            runtime: runtime.to_owned(),
            vdso_syscall_offset: own_vdso_syscall_offset()?,
        })
    }

    /// Serve exec requests on this thread until the leader has exited and,
    /// when `capture_output`, its stdout and stderr have closed; returns what
    /// `Child::wait` or `Child::wait_with_output` would.
    pub(super) fn serve_until_exit(
        self,
        mut child: Child,
        capture_output: bool,
    ) -> io::Result<ChildWait> {
        let leader = child.id() as libc::pid_t;
        // SAFETY: pidfd_open takes no pointers.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, leader, 0) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: pidfd_open returned this new descriptor.
        let pidfd = unsafe { OwnedFd::from_raw_fd(raw as libc::c_int) };
        let mut pipes: [(Option<File>, Vec<u8>); 2] = [(None, Vec::new()), (None, Vec::new())];
        if capture_output {
            pipes[0].0 = child
                .stdout
                .take()
                .map(|pipe| File::from(OwnedFd::from(pipe)));
            pipes[1].0 = child
                .stderr
                .take()
                .map(|pipe| File::from(OwnedFd::from(pipe)));
        }
        let mut exited: Option<ExitStatus> = None;
        while exited.is_none() || pipes.iter().any(|(pipe, _)| pipe.is_some()) {
            let poll_entry = |fd: libc::c_int| libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let mut fds = vec![poll_entry(self.listener.as_raw_fd())];
            let pid_slot = exited.is_none().then(|| {
                fds.push(poll_entry(pidfd.as_raw_fd()));
                fds.len() - 1
            });
            let mut pipe_slots = [None, None];
            for (slot, (pipe, _)) in pipe_slots.iter_mut().zip(pipes.iter()) {
                if let Some(pipe) = pipe {
                    fds.push(poll_entry(pipe.as_raw_fd()));
                    *slot = Some(fds.len() - 1);
                }
            }
            // SAFETY: `fds` is a live array of `fds.len()` pollfd entries.
            if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) } < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if let Some(slot) = pid_slot {
                if fds[slot].revents != 0 {
                    exited = Some(child.wait()?);
                }
            }
            for (slot, (pipe, buffer)) in pipe_slots.iter().zip(pipes.iter_mut()) {
                let Some(slot) = slot else { continue };
                if fds[*slot].revents == 0 {
                    continue;
                }
                let mut chunk = [0_u8; 65536];
                match pipe.as_mut().map(|pipe| pipe.read(&mut chunk)) {
                    Some(Ok(0)) => *pipe = None,
                    Some(Ok(read)) => buffer.extend_from_slice(&chunk[..read]),
                    Some(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {}
                    Some(Err(error)) => return Err(error),
                    None => {}
                }
            }
            if fds[0].revents & libc::POLLIN != 0 {
                match self.listener.accept() {
                    Ok((stream, _)) => {
                        if let Some(status) = self.serve(stream, leader) {
                            // The leader died while held and this tracer, also
                            // its parent, collected its status.
                            exited = Some(status);
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(error) => return Err(error),
                }
            }
        }
        let status = exited.expect("the loop ends only once the leader has exited");
        let [(_, stdout), (_, stderr)] = pipes;
        Ok(if capture_output {
            ChildWait::Output(Output {
                status,
                stdout,
                stderr,
            })
        } else {
            ChildWait::Status(status)
        })
    }

    /// One exec request. Returns the leader's status when the leader died
    /// while held and its status was collected here.
    fn serve(&self, mut stream: UnixStream, leader: libc::pid_t) -> Option<ExitStatus> {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let tgid = peer_process(&stream).ok()?;
        let mut bytes = [0_u8; REQUEST_BYTES];
        stream.read_exact(&mut bytes).ok()?;
        let Some(request) = ExecAttachRequest::decode(&bytes) else {
            let _ = stream.write_all(&[REPLY_BAD_REQUEST]);
            return None;
        };
        let seized = caller_thread(tgid, request.tid).and_then(|tid| Window::seize(tid, tgid));
        let mut window = match seized {
            Ok(window) => window,
            Err(error) => {
                tracing::warn!(tgid, %error, "exec service: the caller could not be seized");
                let _ = stream.write_all(&[REPLY_SEIZE_REFUSED]);
                return None;
            }
        };
        let outcome = match window.held() {
            Ok(()) => {
                // Only now may the caller execute: it is held.
                if stream.write_all(&[REPLY_ATTACHED]).is_err() {
                    window.kill("the exec request's reply could not be written")
                } else {
                    window.drive(&request, self)
                }
            }
            Err(outcome) => outcome,
        };
        drop(stream);
        let stops = window.stops;
        match outcome {
            Outcome::Rearmed => {
                tracing::debug!(tgid, stops, "exec service: new image prepared");
                None
            }
            Outcome::FailedExec => {
                tracing::debug!(tgid, stops, "exec service: the exec failed");
                None
            }
            Outcome::Died(status) => {
                tracing::debug!(tgid, stops, "exec service: the caller died while held");
                if tgid == leader { status } else { None }
            }
            Outcome::Refused(reason) | Outcome::Killed(reason) => {
                eprintln!("reverie: the exec of process {tgid} was ended: {reason}");
                None
            }
        }
    }
}

/// How one attach window ended.
enum Outcome {
    /// The new image is prepared and running.
    Rearmed,
    /// The exec failed with the errno its caller now returns.
    FailedExec,
    /// The caller died while held; its status if this tracer collected it.
    Died(Option<ExitStatus>),
    /// The new image cannot run with the runtime; it was ended before its
    /// first instruction.
    Refused(String),
    /// A protocol break; the caller was ended.
    Killed(String),
}

fn ptrace(
    request: libc::c_uint,
    pid: libc::pid_t,
    addr: u64,
    data: u64,
) -> io::Result<libc::c_long> {
    // SAFETY: ptrace requests on a tracee this thread seized; pointer
    // arguments point at live locals of the size each request writes or reads.
    let result = unsafe {
        libc::ptrace(
            request,
            pid,
            addr as *mut libc::c_void,
            data as *mut libc::c_void,
        )
    };
    if result == -1 {
        // glibc clears errno on a successful PEEK, whose word may be -1.
        let error = io::Error::last_os_error();
        if error.raw_os_error().is_some_and(|errno| errno != 0) {
            return Err(error);
        }
    }
    Ok(result)
}

/// One seized caller.
struct Window {
    /// The tracee's thread ID in this process's PID namespace.
    pid: libc::pid_t,
    /// Its thread group's ID.
    tgid: libc::pid_t,
    /// The caller entered an exec, which renumbers a non-leader thread to
    /// `tgid` when it succeeds.
    exec_entered: bool,
    stops: u32,
}

impl Window {
    fn seize(pid: libc::pid_t, tgid: libc::pid_t) -> io::Result<Self> {
        ptrace(libc::PTRACE_SEIZE, pid, 0, OPTIONS as u64)?;
        if let Err(error) = ptrace(libc::PTRACE_INTERRUPT, pid, 0, 0) {
            let _ = ptrace(libc::PTRACE_DETACH, pid, 0, 0);
            return Err(error);
        }
        Ok(Self {
            pid,
            tgid,
            exec_entered: false,
            stops: 0,
        })
    }

    fn wait(&mut self) -> io::Result<libc::c_int> {
        loop {
            let mut status = 0;
            // SAFETY: `status` is a live local.
            let waited = unsafe { libc::waitpid(self.pid, &mut status, libc::__WALL) };
            if waited == self.pid {
                if libc::WIFSTOPPED(status) {
                    self.stops += 1;
                }
                return Ok(status);
            }
            let error = io::Error::last_os_error();
            match error.raw_os_error() {
                Some(libc::EINTR) => {}
                // A successful exec from a thread other than the leader
                // gives the thread the thread group's ID (de_thread).
                Some(libc::ECHILD) if self.exec_entered && self.pid != self.tgid => {
                    self.pid = self.tgid
                }
                _ => return Err(error),
            }
        }
    }

    fn resume(&self, signal: libc::c_int) -> io::Result<()> {
        ptrace(libc::PTRACE_SYSCALL, self.pid, 0, signal as u64).map(drop)
    }

    /// Wait for the interrupt's trap. A caller in a group stop (stopped
    /// before the seize) is parked with PTRACE_LISTEN until SIGCONT's
    /// notification trap.
    fn held(&mut self) -> Result<(), Outcome> {
        loop {
            let status = self
                .wait()
                .map_err(|error| Outcome::Killed(error.to_string()))?;
            if !libc::WIFSTOPPED(status) {
                return Err(Outcome::Died(Some(ExitStatus::from_raw(status))));
            }
            let event = status >> 16;
            let signal = libc::WSTOPSIG(status);
            let resumed = if event == libc::PTRACE_EVENT_STOP {
                if signal == libc::SIGTRAP {
                    return Ok(());
                }
                ptrace(libc::PTRACE_LISTEN, self.pid, 0, 0).map(drop)
            } else if event == libc::PTRACE_EVENT_EXIT {
                let _ = ptrace(libc::PTRACE_DETACH, self.pid, 0, 0);
                return Err(Outcome::Died(None));
            } else {
                // The interrupt's trap comes before any signal is dequeued;
                // forward whatever else stops here, and keep waiting for it.
                self.resume(if signal == SYSCALL_STOP { 0 } else { signal })
            };
            resumed.map_err(|error| Outcome::Killed(error.to_string()))?;
        }
    }

    /// End the caller at this stop: PTRACE_DETACH with SIGKILL, which Linux
    /// delivers after the detach, so the real parent reaps an ordinary zombie.
    fn kill(&mut self, reason: &str) -> Outcome {
        let _ = ptrace(libc::PTRACE_DETACH, self.pid, 0, libc::SIGKILL as u64);
        Outcome::Killed(reason.to_owned())
    }

    /// The stop's (operation, number or return value, error flag), from
    /// PTRACE_GET_SYSCALL_INFO.
    fn syscall_info(&self) -> io::Result<(u8, u64, bool)> {
        let mut info = [0_u8; 88];
        ptrace(
            PTRACE_GET_SYSCALL_INFO,
            self.pid,
            info.len() as u64,
            info.as_mut_ptr() as u64,
        )?;
        let word = u64::from_ne_bytes(info[24..32].try_into().expect("8 bytes"));
        Ok((info[0], word, info[32] != 0))
    }

    fn drive(&mut self, request: &ExecAttachRequest, service: &ExecAttachService) -> Outcome {
        if let Err(error) = self.resume(0) {
            return self.kill(&error.to_string());
        }
        let mut last_entry = -1_i64;
        let mut execd = false;
        let mut others = 0_u32;
        loop {
            let status = match self.wait() {
                Ok(status) => status,
                Err(error) => return Outcome::Killed(error.to_string()),
            };
            if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                return Outcome::Died(Some(ExitStatus::from_raw(status)));
            }
            let event = status >> 16;
            let signal = libc::WSTOPSIG(status);
            let resumed = if signal == SYSCALL_STOP {
                let (op, value, error) = match self.syscall_info() {
                    Ok(info) => info,
                    Err(error) => return self.kill(&error.to_string()),
                };
                match op {
                    SYSCALL_INFO_ENTRY => {
                        last_entry = value as i64;
                        if is_exec(last_entry) {
                            self.exec_entered = true;
                        } else {
                            others += 1;
                            if others > MAX_WINDOW_SYSCALLS {
                                return self.kill(&format!(
                                    "the runtime made more than {MAX_WINDOW_SYSCALLS} syscalls between \
                                     its exec request and the exec"
                                ));
                            }
                        }
                    }
                    SYSCALL_INFO_EXIT if execd => {
                        // The exec's exit stop, in the new image.
                        return match self.rearm(request, service) {
                            Ok(()) => Outcome::Rearmed,
                            Err(reason) => {
                                let _ = self.kill(&reason);
                                Outcome::Refused(reason)
                            }
                        };
                    }
                    SYSCALL_INFO_EXIT if is_exec(last_entry) && error => {
                        if !RESTART_CODES.contains(&(value as i64)) {
                            // The exec failed: detach here, and the kernel's
                            // errno returns to the caller.
                            let _ = ptrace(libc::PTRACE_DETACH, self.pid, 0, 0);
                            return Outcome::FailedExec;
                        }
                    }
                    _ => {}
                }
                self.resume(0)
            } else if event == libc::PTRACE_EVENT_EXEC {
                execd = true;
                self.resume(0)
            } else if event == libc::PTRACE_EVENT_EXIT {
                let _ = ptrace(libc::PTRACE_DETACH, self.pid, 0, 0);
                return Outcome::Died(None);
            } else if event == libc::PTRACE_EVENT_STOP {
                if signal == libc::SIGTRAP {
                    self.resume(0)
                } else {
                    ptrace(libc::PTRACE_LISTEN, self.pid, 0, 0).map(drop)
                }
            } else {
                // A signal-delivery stop: forward the signal, keep stepping.
                self.resume(signal)
            };
            if let Err(error) = resumed {
                return self.kill(&error.to_string());
            }
        }
    }

    /// Prepare the new image at its exec's exit stop, before its first
    /// instruction: check that its loader will load the runtime, map the gate
    /// page from the request's bootstrap at the fixed address, install the
    /// exec window's SIGSYS action, enable TSC reads where faulting was on,
    /// restore the entry registers with the guest's mask, and detach.
    fn rearm(
        &mut self,
        request: &ExecAttachRequest,
        service: &ExecAttachService,
    ) -> Result<(), String> {
        let pid = self.pid;
        // SAFETY: user_regs_struct is plain integers.
        let mut saved: libc::user_regs_struct = unsafe { std::mem::zeroed() };
        ptrace(libc::PTRACE_GETREGS, pid, 0, (&raw mut saved) as u64).map_err(|e| e.to_string())?;
        let auxv = read_auxv(pid).map_err(|_| {
            "the kernel withholds the new image's memory from the launcher".to_owned()
        })?;
        let aux = |key: u64| auxv.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);
        if aux(libc::AT_SECURE).unwrap_or(0) != 0 {
            return Err(
                "the new image runs in secure-execution mode: its loader ignores LD_PRELOAD, so \
                 the runtime would never load and the image would run outside it"
                    .to_owned(),
            );
        }
        check_image(pid)?;
        let root = PathBuf::from(format!("/proc/{pid}/root"));
        let runtime = service
            .runtime
            .strip_prefix("/")
            .unwrap_or(&service.runtime);
        if !root.join(runtime).is_file() {
            return Err(
                "the runtime library is not reachable under the new image's root, so its loader \
                 could not load it"
                    .to_owned(),
            );
        }
        let vdso = aux(libc::AT_SYSINFO_EHDR).ok_or("the new image has no vDSO")?;
        let syscall_ip = vdso + service.vdso_syscall_offset;
        let word = ptrace(libc::PTRACE_PEEKDATA, pid, syscall_ip, 0).map_err(|e| e.to_string())?;
        if word as u16 != 0x050f {
            return Err("the new image's vDSO differs from the launcher's".to_owned());
        }
        // One mapping of the bootstrap's pages 0 and 1: the gate page at the
        // fixed address, and the exec window's answer page right after it,
        // where the window reads it. The vDSO's `syscall` runs the mapping
        // with its entry IP set to the native gate's return address, which the
        // inherited filter admits: seccomp reads the IP after the entry stop.
        let mapped = self.inject(
            &saved,
            syscall_ip,
            Some(NATIVE_GATE_RETURN),
            libc::SYS_mmap,
            [
                FIXED_GATE_BASE,
                2 * FIXED_GATE_BYTES,
                (libc::PROT_READ | libc::PROT_EXEC) as u64,
                (libc::MAP_PRIVATE | libc::MAP_FIXED_NOREPLACE) as u64,
                request.bootstrap_fd as u64,
                0,
            ],
        )?;
        if mapped == -i64::from(libc::EEXIST) {
            return Err(
                "the new image already maps the fixed gate address or the answer page after it"
                    .to_owned(),
            );
        }
        if mapped != FIXED_GATE_BASE as i64 {
            return Err(format!(
                "mapping the gate page into the new image failed ({mapped})"
            ));
        }
        let action = self.inject(
            &saved,
            NATIVE_GATE_SYSCALL,
            None,
            libc::SYS_rt_sigaction,
            [libc::SIGSYS as u64, FIXED_WINDOW_PASS_ACTION, 0, 8, 0, 0],
        )?;
        if action != 0 {
            return Err(format!(
                "installing the exec window's SIGSYS action failed ({action})"
            ));
        }
        if request.flags & FLAG_TSC_FAULTING != 0 {
            let tsc = self.inject(
                &saved,
                NATIVE_GATE_SYSCALL,
                None,
                libc::SYS_prctl,
                [
                    libc::PR_SET_TSC as u64,
                    libc::PR_TSC_ENABLE as u64,
                    0,
                    0,
                    0,
                    0,
                ],
            )?;
            if tsc != 0 {
                return Err(format!(
                    "enabling TSC reads in the new image failed ({tsc})"
                ));
            }
        }
        ptrace(libc::PTRACE_SETREGS, pid, 0, (&raw const saved) as u64)
            .map_err(|e| e.to_string())?;
        let mask = request.mask & !(1_u64 << (libc::SIGSYS - 1));
        ptrace(libc::PTRACE_SETSIGMASK, pid, 8, (&raw const mask) as u64)
            .map_err(|e| e.to_string())?;
        ptrace(libc::PTRACE_DETACH, pid, 0, 0).map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Run one syscall in the stopped tracee: registers from `base` with the
    /// call's number and arguments, resumed at `ip` (a `syscall`
    /// instruction); at the entry stop the IP becomes `entry_ip` when given.
    /// Returns the call's result from its exit stop.
    fn inject(
        &mut self,
        base: &libc::user_regs_struct,
        ip: u64,
        entry_ip: Option<u64>,
        number: i64,
        args: [u64; 6],
    ) -> Result<i64, String> {
        let pid = self.pid;
        let mut regs = *base;
        regs.rax = number as u64;
        regs.orig_rax = u64::MAX;
        regs.rdi = args[0];
        regs.rsi = args[1];
        regs.rdx = args[2];
        regs.r10 = args[3];
        regs.r8 = args[4];
        regs.r9 = args[5];
        regs.rip = ip;
        ptrace(libc::PTRACE_SETREGS, pid, 0, (&raw const regs) as u64)
            .map_err(|e| e.to_string())?;
        self.resume(0).map_err(|e| e.to_string())?;
        self.injected_stop(number, SYSCALL_INFO_ENTRY)?;
        if let Some(entry_ip) = entry_ip {
            // SAFETY: user_regs_struct is plain integers.
            let mut entry: libc::user_regs_struct = unsafe { std::mem::zeroed() };
            ptrace(libc::PTRACE_GETREGS, pid, 0, (&raw mut entry) as u64)
                .map_err(|e| e.to_string())?;
            entry.rip = entry_ip;
            ptrace(libc::PTRACE_SETREGS, pid, 0, (&raw const entry) as u64)
                .map_err(|e| e.to_string())?;
        }
        self.resume(0).map_err(|e| e.to_string())?;
        Ok(self.injected_stop(number, SYSCALL_INFO_EXIT)? as i64)
    }

    /// Wait for the injected call's `op` stop; returns the stop's number
    /// (entry) or return value (exit).
    fn injected_stop(&mut self, number: i64, op: u8) -> Result<u64, String> {
        let status = self.wait().map_err(|e| e.to_string())?;
        if !libc::WIFSTOPPED(status) || libc::WSTOPSIG(status) != SYSCALL_STOP {
            return Err(format!(
                "the injected call {number} stopped as {status:#x} before its syscall stop"
            ));
        }
        let (stopped, value, _) = self.syscall_info().map_err(|e| e.to_string())?;
        if stopped != op || (op == SYSCALL_INFO_ENTRY && value as i64 != number) {
            return Err(format!(
                "the injected call {number} stopped as {stopped}/{value}"
            ));
        }
        Ok(value)
    }
}

fn is_exec(number: i64) -> bool {
    number == libc::SYS_execve || number == libc::SYS_execveat
}

/// The connecting process, from the socket's peer credentials (in this
/// process's PID namespace).
fn peer_process(stream: &UnixStream) -> io::Result<libc::pid_t> {
    // SAFETY: ucred is plain integers.
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: SO_PEERCRED writes one ucred into the live local.
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut credentials).cast(),
            &mut length,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(credentials.pid)
}

/// The thread of process `tgid` whose ID in its own PID namespace is `tid`:
/// the innermost entry of its `NSpid` line, which holds in every namespace
/// arrangement between the launcher and the guest.
fn caller_thread(tgid: libc::pid_t, tid: i32) -> io::Result<libc::pid_t> {
    for entry in std::fs::read_dir(format!("/proc/{tgid}/task"))? {
        let entry = entry?;
        let Some(thread) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<libc::pid_t>().ok())
        else {
            continue;
        };
        let Ok(status) = std::fs::read_to_string(entry.path().join("status")) else {
            continue;
        };
        let innermost = status
            .lines()
            .find_map(|line| line.strip_prefix("NSpid:"))
            .and_then(|ids| ids.split_whitespace().last())
            .and_then(|id| id.parse::<i32>().ok());
        if innermost == Some(tid) {
            return Ok(thread);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("process {tgid} has no thread {tid}"),
    ))
}

fn read_auxv(pid: libc::pid_t) -> io::Result<Vec<(u64, u64)>> {
    let bytes = std::fs::read(format!("/proc/{pid}/auxv"))?;
    Ok(bytes
        .chunks_exact(16)
        .map(|pair| {
            (
                u64::from_ne_bytes(pair[..8].try_into().expect("8 bytes")),
                u64::from_ne_bytes(pair[8..].try_into().expect("8 bytes")),
            )
        })
        .take_while(|(key, _)| *key != libc::AT_NULL)
        .collect())
}

/// The new image must be a 64-bit x86-64 ELF with a program interpreter, so
/// that a loader runs and loads the runtime through LD_PRELOAD.
fn check_image(pid: libc::pid_t) -> Result<(), String> {
    let file = File::open(format!("/proc/{pid}/exe")).map_err(|e| e.to_string())?;
    let mut header = [0_u8; 64];
    file.read_exact_at(&mut header, 0)
        .map_err(|e| e.to_string())?;
    if &header[..4] != b"\x7fELF" {
        return Err("the new image is not an ELF file".to_owned());
    }
    if header[4] != 2 || u16::from_le_bytes([header[18], header[19]]) != 62 {
        return Err(
            "the new image is not 64-bit x86-64: the inherited filter's architecture check \
             would end it at its first syscall"
                .to_owned(),
        );
    }
    let phoff = u64::from_le_bytes(header[32..40].try_into().expect("8 bytes"));
    let phentsize = u16::from_le_bytes([header[54], header[55]]) as usize;
    let phnum = u16::from_le_bytes([header[56], header[57]]) as usize;
    if phentsize < 4 {
        return Err("the new image's program headers are malformed".to_owned());
    }
    let mut table = vec![0_u8; phentsize * phnum];
    file.read_exact_at(&mut table, phoff)
        .map_err(|e| e.to_string())?;
    let has_interpreter = table.chunks_exact(phentsize).any(|entry| {
        u32::from_le_bytes(entry[..4].try_into().expect("4 bytes")) == libc::PT_INTERP
    });
    if !has_interpreter {
        // A static or static-pie image (or the loader run directly, which
        // this check cannot tell apart) runs no loader that reads LD_PRELOAD.
        return Err(
            "the new image has no program interpreter (PT_INTERP): no loader loads the \
             runtime, so the image would run outside it"
                .to_owned(),
        );
    }
    Ok(())
}

/// Offset in the vDSO of a `syscall` instruction: the first one that follows
/// a `mov eax, imm32` (a fallback's syscall number). The vDSO is the same
/// image in every 64-bit process on one kernel; `rearm` checks the bytes.
fn own_vdso_syscall_offset() -> io::Result<u64> {
    let maps = std::fs::read_to_string("/proc/self/maps")?;
    let line = maps
        .lines()
        .find(|line| line.ends_with("[vdso]"))
        .ok_or_else(|| io::Error::other("this process has no vDSO"))?;
    let range = line.split(' ').next().unwrap_or(line);
    let (start, end) = range
        .split_once('-')
        .ok_or_else(|| io::Error::other("unreadable vDSO line in /proc/self/maps"))?;
    let start = u64::from_str_radix(start, 16).map_err(io::Error::other)?;
    let end = u64::from_str_radix(end, 16).map_err(io::Error::other)?;
    // SAFETY: the vDSO mapping is readable for its whole listed extent.
    let bytes = unsafe { std::slice::from_raw_parts(start as *const u8, (end - start) as usize) };
    bytes
        .windows(7)
        .position(|w| w[0] == 0xb8 && w[3] == 0 && w[4] == 0 && w[5] == 0x0f && w[6] == 0x05)
        .map(|at| at as u64 + 5)
        .ok_or_else(|| io::Error::other("no syscall instruction in the vDSO"))
}
