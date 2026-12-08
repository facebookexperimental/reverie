/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Seccomp filters the process inherited, beneath the runtime's own.
//!
//! The runtime installs its filter on top of whatever filters the process
//! inherited (a container profile, a service manager's system call filter, a
//! parent's sandbox). Linux runs every filter of a task on each syscall and
//! takes the action with the lowest value (kernel/seccomp.c
//! `seccomp_run_filters`: KILL, then TRAP, then ERRNO, USER_NOTIF, TRACE,
//! LOG, ALLOW). So a guest syscall traps to the runtime first, and the call
//! the runtime forwards through a gate, which its own filter allows, meets
//! the inherited filter's own verdict, as the guest's call would without the
//! runtime: an errno is the guest's errno, a kill kills.
//!
//! One case the runtime cannot serve: an inherited filter that traps
//! (`SECCOMP_RET_TRAP`) a syscall the runtime itself makes. Linux sends that
//! SIGSYS to the runtime's handler, not to guest code (kernel/signal.c
//! `force_sig_seccomp`), and the runtime cannot go on without the call. The
//! runtime names the call and ends the process: during installation through
//! `InstallReporter`, before its own handler exists, and afterwards from
//! that handler ([`trapped_runtime_call`]). A trap that arrives while SIGSYS
//! is blocked, inside a runtime signal handler, kills the process before any
//! handler runs (kernel/signal.c `force_sig_info_to_task`), so it still ends
//! by SIGSYS, unnamed.
//!
//! A terminal reason goes to standard error through a write that never waits
//! for a reader ([`report_terminal_reason`]): a full pipe must not keep an
//! ending process alive.

#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
use std::io;

#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
use crate::guest::support::KernelSigaction;
use crate::guest::support::StackLine;
use crate::trap::raw_syscall6;

/// The status with which the runtime ends a process it cannot serve, during
/// installation or after it: the status of a failed installation.
pub const TERMINAL_STATUS: i32 = 127;

// Offsets of the SIGSYS fields of a 64-bit Linux `siginfo_t`
// (include/uapi/asm-generic/siginfo.h): `si_errno` at 4, then the union at
// 16, whose `_sigsys` member is `_call_addr`, `_syscall` and `_arch`. For a
// seccomp trap Linux sets `si_errno` to the filter's SECCOMP_RET_DATA and
// `_call_addr` to the address after the syscall instruction
// (kernel/signal.c `force_sig_seccomp`).
const SIGINFO_ERRNO: usize = 4;
const SIGINFO_CALL_ADDR: usize = 16;
const SIGINFO_SYSCALL: usize = 24;

/// What a seccomp SIGSYS says about the syscall a filter trapped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SeccompTrap {
    /// The address after the trapped syscall instruction.
    pub(crate) call_address: u64,
    /// The trapped syscall's number.
    pub(crate) number: i64,
    /// The trapping filter's SECCOMP_RET_DATA.
    pub(crate) data: u32,
}

impl SeccompTrap {
    /// Reads the SIGSYS fields of `info`.
    ///
    /// # Safety
    /// `info` must point to a readable kernel `siginfo_t` of a seccomp
    /// SIGSYS (`si_code` `SYS_SECCOMP`).
    pub(crate) unsafe fn from_siginfo(info: *const libc::siginfo_t) -> Self {
        let base = info.cast::<u8>();
        unsafe {
            Self {
                call_address: base.add(SIGINFO_CALL_ADDR).cast::<u64>().read_unaligned(),
                number: i64::from(base.add(SIGINFO_SYSCALL).cast::<i32>().read_unaligned()),
                data: base.add(SIGINFO_ERRNO).cast::<u32>().read_unaligned(),
            }
        }
    }
}

/// Whether `trap` is a syscall the runtime made itself, through one of its
/// gates or its signal restorer. Only a filter other than the runtime's can
/// trap those: the runtime's filter allows every call from its gates except
/// `rt_sigreturn`, and admits `rt_sigreturn` at the restorer.
pub(crate) fn trapped_runtime_call(trap: &SeccompTrap) -> bool {
    if super::is_rt_sigreturn(trap.number) {
        trap.call_address == crate::signal::signal_restorer_return_ip()
    } else {
        trap.call_address == super::trusted_gate().return_ip
            || trap.call_address == super::guest_syscall_gate().return_ip
    }
}

/// When an inherited filter trapped the runtime's syscall.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TrapPhase {
    /// While the runtime installs, before its own SIGSYS handler exists
    /// (`InstallReporter`, which only the shared installer uses).
    #[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
    Installing,
    /// Once the runtime runs, through one of its gates or its restorer.
    Running,
}

/// Ends the process for `trap`, a syscall the runtime made that a filter the
/// process inherited traps, after naming the call on standard error.
///
/// # Safety
/// Ends the process at once; no destructor runs. Signal context is fine.
pub(crate) unsafe fn refuse_trapped_runtime_call(trap: &SeccompTrap, phase: TrapPhase) -> ! {
    let mut line = StackLine::new();
    line.push_bytes(b"reverie-inguest: a seccomp filter this process inherited traps syscall ");
    line.push_signed(trap.number);
    line.push_bytes(b" (filter data ");
    line.push_unsigned(u64::from(trap.data));
    line.push_bytes(b") at 0x");
    line.push_hex(trap.call_address);
    line.push_bytes(match phase {
        #[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
        TrapPhase::Installing => b", which the runtime makes while it installs".as_slice(),
        TrapPhase::Running => b", which the runtime makes through its own gate",
    });
    line.push_bytes(b"; the runtime cannot serve this process under that filter, so it ends\n");
    unsafe {
        report_terminal_reason(line.as_bytes());
        super::exit_now(TERMINAL_STATUS)
    }
}

/// Writes `message`, one terminal line, to standard error without waiting
/// for a reader ([`write_without_waiting`]), after blocking every signal of
/// the calling thread: a SIGPIPE from a reader that is gone must not end the
/// process before its caller does.
///
/// # Safety
/// Blocks every signal for good: call it only on the way to ending the
/// process.
pub unsafe fn report_terminal_reason(message: &[u8]) {
    let every = u64::MAX;
    unsafe {
        raw_syscall6(
            libc::SYS_rt_sigprocmask,
            [
                libc::SIG_BLOCK as u64,
                (&raw const every) as u64,
                0,
                core::mem::size_of::<u64>() as u64,
                0,
                0,
            ],
        );
        write_without_waiting(libc::STDERR_FILENO, message);
    }
}

/// One write of `bytes` to `fd` that cannot wait for a reader. First
/// `pwritev2(RWF_NOWAIT)` at the current position (pipes, sockets,
/// `/dev/null` and files on file systems that support it; a full pipe
/// answers EAGAIN and is left unwritten). Where the file takes no
/// non-waiting write (EOPNOTSUPP: a terminal, a named FIFO, an ext4 file): a
/// regular file gets a plain write, which waits for no reader, and a
/// terminal or FIFO a write through a non-blocking description of its own,
/// `/proc/self/fd/N` opened `O_NONBLOCK`, which leaves the guest's
/// description as it is. Nothing else is written; a short write is not
/// resumed.
///
/// # Safety
/// `fd` is any descriptor number; the calls go through the trusted gate.
pub(crate) unsafe fn write_without_waiting(fd: libc::c_int, bytes: &[u8]) {
    let vector = libc::iovec {
        iov_base: bytes.as_ptr() as *mut libc::c_void,
        iov_len: bytes.len(),
    };
    // The offset -1 writes at the current position, as write(2) does
    // (fs/read_write.c pwritev2 with pos -1).
    let written = unsafe {
        raw_syscall6(
            libc::SYS_pwritev2,
            [
                fd as u64,
                (&raw const vector) as u64,
                1,
                u64::MAX,
                0,
                libc::RWF_NOWAIT as u64,
            ],
        )
    };
    if written != -i64::from(libc::EOPNOTSUPP) {
        return;
    }
    let mut status = core::mem::MaybeUninit::<libc::stat>::zeroed();
    if unsafe {
        raw_syscall6(
            libc::SYS_fstat,
            [fd as u64, status.as_mut_ptr() as u64, 0, 0, 0, 0],
        )
    } != 0
    {
        return;
    }
    // SAFETY: fstat filled the whole structure.
    let kind = unsafe { status.assume_init() }.st_mode & libc::S_IFMT;
    if kind == libc::S_IFREG {
        unsafe {
            raw_syscall6(
                libc::SYS_write,
                [
                    fd as u64,
                    bytes.as_ptr() as u64,
                    bytes.len() as u64,
                    0,
                    0,
                    0,
                ],
            )
        };
    } else if kind == libc::S_IFCHR || kind == libc::S_IFIFO {
        let mut path = StackLine::new();
        path.push_bytes(b"/proc/self/fd/");
        path.push_unsigned(fd as u64);
        path.push_bytes(b"\0");
        let own = unsafe {
            raw_syscall6(
                libc::SYS_openat,
                [
                    libc::AT_FDCWD as u64,
                    path.as_bytes().as_ptr() as u64,
                    (libc::O_WRONLY | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC) as u64,
                    0,
                    0,
                    0,
                ],
            )
        };
        if own >= 0 {
            unsafe {
                raw_syscall6(
                    libc::SYS_write,
                    [
                        own as u64,
                        bytes.as_ptr() as u64,
                        bytes.len() as u64,
                        0,
                        0,
                        0,
                    ],
                );
                raw_syscall6(libc::SYS_close, [own as u64, 0, 0, 0, 0, 0]);
            }
        }
    }
}

/// The SIGSYS action the runtime holds while it installs, until its own
/// handler replaces it. No filter of the runtime's exists yet, so a seccomp
/// SIGSYS here is a filter the process inherited trapping a syscall the
/// installation made, which [`refuse_trapped_runtime_call`] names. Dropped,
/// it puts back the action it replaced unless the runtime's handler has
/// replaced it. The shared installer (`guest::tool_install`) uses it.
#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
pub(crate) struct InstallReporter {
    previous: KernelSigaction,
}

#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
impl InstallReporter {
    /// Installs the reporter as the SIGSYS action.
    ///
    /// # Safety
    /// On the installing thread, before any runtime signal action or filter
    /// is installed.
    pub(crate) unsafe fn arm() -> io::Result<Self> {
        let mut previous = KernelSigaction::default();
        unsafe { install_reporter(Some(&mut previous))? };
        Ok(Self { previous })
    }

    /// Installs the reporter again and lets SIGSYS through. Preparing the
    /// guest's signal state resets every inherited handler, this one too, and
    /// blocks every signal until installation ends, where the restored mask
    /// lets SIGSYS through anyway.
    ///
    /// # Safety
    /// As [`Self::arm`], after the guest signal state is prepared.
    pub(crate) unsafe fn rearm(&self) -> io::Result<()> {
        unsafe { install_reporter(None)? };
        let sigsys = 1_u64 << (libc::SIGSYS - 1);
        unsafe { crate::signal::raw_sigprocmask(libc::SIG_UNBLOCK, Some(&sigsys), None) }
            .map_err(io::Error::from_raw_os_error)
    }
}

#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
impl Drop for InstallReporter {
    fn drop(&mut self) {
        let mut current = KernelSigaction::default();
        // SAFETY: a query, then the installing thread's own earlier action.
        unsafe {
            if crate::signal::raw_sigaction(libc::SIGSYS, None, Some(&mut current)).is_ok()
                && current.handler == report_installation_trap as *const () as u64
            {
                let _ = crate::signal::raw_sigaction(libc::SIGSYS, Some(&self.previous), None);
            }
        }
    }
}

/// Installs [`report_installation_trap`] for SIGSYS, every signal blocked
/// while it runs. It never returns, so its restorer is never reached.
#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
unsafe fn install_reporter(previous: Option<&mut KernelSigaction>) -> io::Result<()> {
    let action = KernelSigaction {
        handler: report_installation_trap as *const () as u64,
        flags: (libc::SA_SIGINFO | crate::signal::SA_RESTORER) as u64,
        restorer: crate::signal::signal_restorer(),
        mask: u64::MAX,
    };
    unsafe { crate::signal::raw_sigaction(libc::SIGSYS, Some(&action), previous) }
        .map_err(io::Error::from_raw_os_error)
}

/// The installation reporter's SIGSYS handler.
#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
unsafe extern "C" fn report_installation_trap(
    signal_number: libc::c_int,
    info: *mut libc::siginfo_t,
    _context: *mut libc::c_void,
) {
    if signal_number != libc::SIGSYS
        || info.is_null()
        || unsafe { (*info).si_code } != super::SYS_SECCOMP_CODE
    {
        // A SIGSYS another process sent: ended as the runtime's own handler
        // ends it.
        unsafe { super::exit_now(126) };
    }
    unsafe { refuse_trapped_runtime_call(&SeccompTrap::from_siginfo(info), TrapPhase::Installing) }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd;
    use std::os::fd::FromRawFd;
    use std::os::fd::OwnedFd;
    use std::sync::atomic::AtomicU64;
    use std::sync::atomic::Ordering;

    use super::*;
    use crate::guest::support::KernelSigaction;

    /// The SIGSYS fields come from a real seccomp trap: a forked child
    /// traps its own `getpid` (filter data 0x2a) at a known instruction and
    /// its handler reads them. By exit status.
    #[test]
    #[cfg(target_arch = "x86_64")]
    fn the_sigsys_fields_are_those_of_a_real_seccomp_trap() {
        static ADDRESS: AtomicU64 = AtomicU64::new(0);
        static NUMBER: AtomicU64 = AtomicU64::new(0);
        static DATA: AtomicU64 = AtomicU64::new(0);
        unsafe extern "C" fn note(_: i32, info: *mut libc::siginfo_t, _: *mut libc::c_void) {
            let trap = unsafe { SeccompTrap::from_siginfo(info) };
            ADDRESS.store(trap.call_address, Ordering::SeqCst);
            NUMBER.store(trap.number as u64, Ordering::SeqCst);
            DATA.store(u64::from(trap.data), Ordering::SeqCst);
        }
        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            // No panic or allocation in the child: report by exit status.
            let status = unsafe {
                // getpid traps with data 0x2a; everything else is allowed.
                let mut program = [
                    libc::sock_filter {
                        code: 0x20,
                        jt: 0,
                        jf: 0,
                        k: 0,
                    },
                    libc::sock_filter {
                        code: 0x15,
                        jt: 0,
                        jf: 1,
                        k: libc::SYS_getpid as u32,
                    },
                    libc::sock_filter {
                        code: 0x06,
                        jt: 0,
                        jf: 0,
                        k: libc::SECCOMP_RET_TRAP | 0x2a,
                    },
                    libc::sock_filter {
                        code: 0x06,
                        jt: 0,
                        jf: 0,
                        k: libc::SECCOMP_RET_ALLOW,
                    },
                ];
                let filter = libc::sock_fprog {
                    len: program.len() as u16,
                    filter: program.as_mut_ptr(),
                };
                let action = KernelSigaction {
                    handler: note as *const () as u64,
                    flags: (libc::SA_SIGINFO | crate::signal::SA_RESTORER) as u64,
                    restorer: crate::signal::signal_restorer(),
                    mask: 0,
                };
                if crate::signal::raw_sigaction(libc::SIGSYS, Some(&action), None).is_err()
                    || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                    || libc::syscall(
                        libc::SYS_seccomp,
                        libc::SECCOMP_SET_MODE_FILTER,
                        0,
                        &raw const filter,
                    ) != 0
                {
                    2
                } else {
                    let after: u64;
                    core::arch::asm!(
                        "lea {after}, [rip + 2f]",
                        "syscall",
                        "2:",
                        after = out(reg) after,
                        inlateout("rax") libc::SYS_getpid => _,
                        lateout("rcx") _,
                        lateout("r11") _,
                        options(nostack),
                    );
                    if ADDRESS.load(Ordering::SeqCst) != after {
                        3
                    } else if NUMBER.load(Ordering::SeqCst) != libc::SYS_getpid as u64 {
                        4
                    } else if DATA.load(Ordering::SeqCst) != 0x2a {
                        5
                    } else {
                        0
                    }
                }
            };
            unsafe { libc::_exit(status) };
        }
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        assert!(libc::WIFEXITED(status), "{status:#x}");
        assert_eq!(
            libc::WEXITSTATUS(status),
            0,
            "2 setup, 3 call address, 4 number, 5 filter data"
        );
    }

    /// Only the runtime's own sites count as the runtime's calls: either
    /// gate's return address for any number but `rt_sigreturn`, and the
    /// restorer's for `rt_sigreturn` alone.
    #[test]
    fn only_the_runtimes_sites_are_its_calls() {
        let gate = crate::trap::trusted_gate().return_ip;
        let guest = crate::trap::guest_syscall_gate().return_ip;
        let restorer = crate::signal::signal_restorer_return_ip();
        let trap = |call_address, number| SeccompTrap {
            call_address,
            number,
            data: 0,
        };
        assert!(trapped_runtime_call(&trap(gate, libc::SYS_getpid)));
        assert!(trapped_runtime_call(&trap(guest, libc::SYS_mkdirat)));
        assert!(trapped_runtime_call(&trap(
            restorer,
            libc::SYS_rt_sigreturn
        )));
        assert!(!trapped_runtime_call(&trap(gate, libc::SYS_rt_sigreturn)));
        assert!(!trapped_runtime_call(&trap(restorer, libc::SYS_getpid)));
        assert!(!trapped_runtime_call(&trap(gate + 1, libc::SYS_getpid)));
        assert!(!trapped_runtime_call(&trap(0x1000, libc::SYS_getpid)));
    }

    fn pipe(flags: libc::c_int) -> (OwnedFd, OwnedFd) {
        let mut ends = [-1; 2];
        assert_eq!(unsafe { libc::pipe2(ends.as_mut_ptr(), flags) }, 0);
        unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) }
    }

    fn set_blocking(fd: &OwnedFd, blocking: bool) {
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0);
        let flags = if blocking {
            flags & !libc::O_NONBLOCK
        } else {
            flags | libc::O_NONBLOCK
        };
        assert_eq!(
            unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags) },
            0
        );
    }

    fn fill(fd: &OwnedFd) {
        set_blocking(fd, false);
        let chunk = [b'x'; 4096];
        while unsafe { libc::write(fd.as_raw_fd(), chunk.as_ptr().cast(), chunk.len()) } > 0 {}
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EAGAIN)
        );
        set_blocking(fd, true);
    }

    fn read_all(fd: &OwnedFd) -> Vec<u8> {
        set_blocking(fd, false);
        let mut bytes = Vec::new();
        let mut chunk = [0_u8; 4096];
        loop {
            let count =
                unsafe { libc::read(fd.as_raw_fd(), chunk.as_mut_ptr().cast(), chunk.len()) };
            if count <= 0 {
                return bytes;
            }
            bytes.extend_from_slice(&chunk[..count as usize]);
        }
    }

    /// On a pipe with room the line arrives whole; on a full pipe whose
    /// writing end blocks, the write returns at once and leaves the pipe as
    /// it was. In a forked child with an alarm of its own, so a write that
    /// waited would end the child by SIGALRM instead of hanging the harness.
    #[test]
    fn a_full_blocking_pipe_does_not_hold_the_write() {
        let (reader, writer) = pipe(libc::O_CLOEXEC);
        unsafe { write_without_waiting(writer.as_raw_fd(), b"reason\n") };
        assert_eq!(read_all(&reader), b"reason\n");

        fill(&writer);
        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            unsafe {
                libc::alarm(20);
                write_without_waiting(writer.as_raw_fd(), b"reason\n");
                libc::_exit(0);
            }
        }
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "the write waited on a full pipe: {status:#x}"
        );
        let held = read_all(&reader);
        assert!(!held.is_empty() && held.iter().all(|&byte| byte == b'x'));
    }

    /// A named FIFO takes no RWF_NOWAIT write (EOPNOTSUPP): the line goes
    /// through a non-blocking description of its own, and the guest's
    /// blocking description stays blocking.
    #[test]
    fn a_named_fifo_gets_the_line_through_a_description_of_its_own() {
        let path = std::env::temp_dir().join(format!(
            "reverie-inguest-terminal-fifo-{}",
            std::process::id()
        ));
        let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        struct Unlink(std::path::PathBuf);
        impl Drop for Unlink {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let _unlink = Unlink(path);
        let reader = unsafe { libc::open(name.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK) };
        assert!(reader >= 0);
        let reader = unsafe { OwnedFd::from_raw_fd(reader) };
        let writer = unsafe { libc::open(name.as_ptr(), libc::O_WRONLY) };
        assert!(writer >= 0);
        let writer = unsafe { OwnedFd::from_raw_fd(writer) };
        let vector = libc::iovec {
            iov_base: b"x".as_ptr() as *mut libc::c_void,
            iov_len: 1,
        };
        assert_eq!(
            unsafe { libc::pwritev2(writer.as_raw_fd(), &vector, 1, -1, libc::RWF_NOWAIT) },
            -1,
            "a named FIFO took an RWF_NOWAIT write"
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EOPNOTSUPP)
        );
        unsafe { write_without_waiting(writer.as_raw_fd(), b"reason\n") };
        assert_eq!(read_all(&reader), b"reason\n");
        let flags = unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_GETFL) };
        assert_eq!(flags & libc::O_NONBLOCK, 0);
    }
}
