/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The tracee seam (internal and unstable): every request the remote
//! substrate (`remote`) makes of the traced thread it drives.
//!
//! [`Tracee`] carries register and memory access, the stop's
//! `siginfo`, the debug registers, the three resumptions (continue,
//! continue to the next syscall stop, single-step) and the wait for
//! the next stop. It carries nothing about what a system call means:
//! the substrate classifies every stop itself, from the raw wait
//! status, the registers and the `siginfo`.
//!
//! The in-crate implementation, `PtraceTracee`, is raw `ptrace(2)`,
//! `process_vm_readv(2)`/`process_vm_writev(2)` and `waitpid(2)` on
//! one pid: the requests the substrate made directly before this seam
//! existed, unchanged. The O1 oracle (`o1`) does not use this seam,
//! so that it stays independent of the code it checks.
//!
//! Code writes ([`Tracee::write_code`]) default to a FOLL_FORCE write
//! through `/proc/<pid>/mem`. The kill and reap of a child the crate
//! spawned are not part of the seam: they belong to `crate::owned`.

/// The errno a failed request left, as the kernel reported it (0 if
/// the call failed without setting one).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Errno(pub i32);

impl Errno {
    /// The calling thread's errno now.
    fn last() -> Errno {
        Errno(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
    }
}

/// One traced thread, as the remote substrate drives it.
///
/// What an implementation provides:
/// - every request addresses the same thread, and register, memory,
///   `siginfo`, debug-register and resume requests are made only
///   while it is in a ptrace-stop;
/// - a resume's `sig` is the signal to deliver, 0 for none, as the
///   `data` argument of `PTRACE_CONT`;
/// - [`Tracee::wait_stop`] returns the raw `waitpid(2)` status of the
///   thread's next state change, with syscall stops reported as
///   `SIGTRAP | 0x80` (`PTRACE_O_TRACESYSGOOD`);
/// - a memory request moves the whole buffer or fails, and callers
///   write only ranges the thread maps writable;
/// - a code write ([`Tracee::write_code`]) may target a mapping the
///   thread cannot write, and on failure may leave a prefix written;
/// - a failed request returns the errno of the call that failed.
pub trait Tracee {
    /// The thread's id, for what the seam does not carry: the
    /// substrate's `/proc` reads, its own signals to the thread, and
    /// its checks that a guest call names this thread.
    fn pid(&self) -> i32;
    /// The general-purpose registers (`PTRACE_GETREGS`).
    fn get_regs(&self) -> Result<libc::user_regs_struct, Errno>;
    /// Replace the general-purpose registers (`PTRACE_SETREGS`).
    fn set_regs(&self, regs: &libc::user_regs_struct) -> Result<(), Errno>;
    /// Fill `buf` from the thread's memory at `addr`.
    fn read_mem(&self, addr: u64, buf: &mut [u8]) -> Result<(), Errno>;
    /// Write all of `buf` into the thread's memory at `addr`.
    fn write_mem(&self, addr: u64, buf: &[u8]) -> Result<(), Errno>;
    /// Write all of `bytes` into the thread's code at `addr`, which may
    /// lie in a mapping the thread cannot write (an r-x arena or a
    /// patch site). The default is a FOLL_FORCE write by the tracer
    /// through `/proc/<pid>/mem`, which `process_vm_writev` cannot do:
    /// no tracee instruction runs and no protection changes. A short
    /// write continues with the rest, an interrupted one is retried,
    /// and a write of 0 bytes fails with `EIO`. On failure a prefix of
    /// `bytes` may already be written.
    fn write_code(&self, addr: u64, bytes: &[u8]) -> Result<(), Errno> {
        use std::os::unix::fs::FileExt;
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(format!("/proc/{}/mem", self.pid()))
            .map_err(|e| Errno(e.raw_os_error().unwrap_or(0)))?;
        let mut done = 0usize;
        while done < bytes.len() {
            match file.write_at(&bytes[done..], addr + done as u64) {
                Ok(n) if n > 0 => done += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Ok(_) => return Err(Errno(libc::EIO)),
                Err(e) => return Err(Errno(e.raw_os_error().unwrap_or(0))),
            }
        }
        Ok(())
    }
    /// The stop's `siginfo` (`PTRACE_GETSIGINFO`).
    fn get_siginfo(&self) -> Result<libc::siginfo_t, Errno>;
    /// Replace the stop's `siginfo` (`PTRACE_SETSIGINFO`).
    fn set_siginfo(&self, info: &libc::siginfo_t) -> Result<(), Errno>;
    /// Debug register `n`, 0 to 7 (`PTRACE_PEEKUSER`).
    fn get_debugreg(&self, n: usize) -> Result<u64, Errno>;
    /// Set debug register `n`, 0 to 7 (`PTRACE_POKEUSER`).
    fn set_debugreg(&self, n: usize, value: u64) -> Result<(), Errno>;
    /// Resume until the next stop (`PTRACE_CONT`).
    fn cont(&self, sig: i32) -> Result<(), Errno>;
    /// Resume until the next stop, which may also be a syscall entry
    /// or exit stop (`PTRACE_SYSCALL`).
    fn cont_syscall(&self, sig: i32) -> Result<(), Errno>;
    /// Execute one instruction, then stop (`PTRACE_SINGLESTEP`).
    fn single_step(&self, sig: i32) -> Result<(), Errno>;
    /// Wait for the thread's next state change and return its raw
    /// wait status; an interrupted wait is retried.
    fn wait_stop(&self) -> Result<i32, Errno>;
}

/// The in-crate [`Tracee`]: raw `ptrace(2)` requests on a pid this
/// thread traces, `process_vm_readv(2)`/`process_vm_writev(2)` for
/// memory and `waitpid(2)` for stops.
///
/// The type is public only because it is the default tracee of
/// `remote::RemoteExecutable` (so that code outside the crate can
/// name that type with no parameter); it cannot be built outside
/// this crate.
#[derive(Clone, Copy, Debug)]
pub struct PtraceTracee {
    pid: i32,
}

/// The `ptrace` request type of the target libc: glibc declares
/// `ptrace(c_uint, ...)` with `c_uint` `PTRACE_*` constants, musl
/// declares `ptrace(c_int, ...)` with `c_int` constants. Naming the
/// libc's own type lets call sites pass `PTRACE_*` constants with no
/// cast on either libc.
#[cfg(target_env = "musl")]
type PtraceRequest = libc::c_int;
#[cfg(not(target_env = "musl"))]
type PtraceRequest = libc::c_uint;

fn ptrace(req: PtraceRequest, pid: i32, addr: *mut u8, data: *mut u8) -> i64 {
    // SAFETY: raw ptrace passthrough; callers pass valid operands
    // for the specific request.
    unsafe { libc::ptrace(req, pid, addr, data) }
}

fn ptrace_ok(req: PtraceRequest, pid: i32, addr: *mut u8, data: *mut u8) -> Result<(), Errno> {
    if ptrace(req, pid, addr, data) == 0 {
        Ok(())
    } else {
        Err(Errno::last())
    }
}

/// `PTRACE_POKEUSER` offset of debug register `n`.
fn debugreg_offset(n: usize) -> usize {
    core::mem::offset_of!(libc::user, u_debugreg) + 8 * n
}

impl PtraceTracee {
    /// The thread `pid`, which the calling thread traces.
    pub(crate) fn new(pid: i32) -> PtraceTracee {
        PtraceTracee { pid }
    }

    /// `PTRACE_SETOPTIONS`. Part of the in-crate child's lifecycle,
    /// not of the seam.
    pub(crate) fn set_options(&self, options: libc::c_int) -> Result<(), Errno> {
        ptrace_ok(
            libc::PTRACE_SETOPTIONS,
            self.pid,
            core::ptr::null_mut(),
            options as usize as *mut u8,
        )
    }
}

/// The attach-mode driver's tracee (test seams only): a [`Tracee`] over an
/// EXISTING traced pid, which the calling thread already traces (for
/// example a child that ran `PTRACE_TRACEME`). It performs no
/// `PTRACE_ATTACH` or `PTRACE_SEIZE`.
#[cfg(feature = "test-seams")]
#[derive(Clone, Copy, Debug)]
pub struct AttachTracee(pub(crate) PtraceTracee);

#[cfg(feature = "test-seams")]
impl AttachTracee {
    /// The traced thread `pid`, in a ptrace-stop, with
    /// `PTRACE_O_TRACESYSGOOD | PTRACE_O_EXITKILL` set, as the
    /// substrate's contract requires (syscall stops reported as
    /// `SIGTRAP | 0x80`; the thread killed if this tracer exits).
    /// It can fail only in `PTRACE_SETOPTIONS`.
    pub fn attach(pid: i32) -> Result<AttachTracee, Errno> {
        let inner = PtraceTracee::new(pid);
        inner.set_options(libc::PTRACE_O_TRACESYSGOOD | libc::PTRACE_O_EXITKILL)?;
        Ok(AttachTracee(inner))
    }
}

#[cfg(feature = "test-seams")]
impl Tracee for AttachTracee {
    fn pid(&self) -> i32 {
        self.0.pid()
    }
    fn get_regs(&self) -> Result<libc::user_regs_struct, Errno> {
        self.0.get_regs()
    }
    fn set_regs(&self, regs: &libc::user_regs_struct) -> Result<(), Errno> {
        self.0.set_regs(regs)
    }
    fn read_mem(&self, addr: u64, buf: &mut [u8]) -> Result<(), Errno> {
        self.0.read_mem(addr, buf)
    }
    fn write_mem(&self, addr: u64, buf: &[u8]) -> Result<(), Errno> {
        self.0.write_mem(addr, buf)
    }
    fn write_code(&self, addr: u64, bytes: &[u8]) -> Result<(), Errno> {
        self.0.write_code(addr, bytes)
    }
    fn get_siginfo(&self) -> Result<libc::siginfo_t, Errno> {
        self.0.get_siginfo()
    }
    fn set_siginfo(&self, info: &libc::siginfo_t) -> Result<(), Errno> {
        self.0.set_siginfo(info)
    }
    fn get_debugreg(&self, n: usize) -> Result<u64, Errno> {
        self.0.get_debugreg(n)
    }
    fn set_debugreg(&self, n: usize, value: u64) -> Result<(), Errno> {
        self.0.set_debugreg(n, value)
    }
    fn cont(&self, sig: i32) -> Result<(), Errno> {
        self.0.cont(sig)
    }
    fn cont_syscall(&self, sig: i32) -> Result<(), Errno> {
        self.0.cont_syscall(sig)
    }
    fn single_step(&self, sig: i32) -> Result<(), Errno> {
        self.0.single_step(sig)
    }
    fn wait_stop(&self) -> Result<i32, Errno> {
        self.0.wait_stop()
    }
}

impl Tracee for PtraceTracee {
    fn pid(&self) -> i32 {
        self.pid
    }

    fn get_regs(&self) -> Result<libc::user_regs_struct, Errno> {
        let mut regs: libc::user_regs_struct = unsafe { core::mem::zeroed() };
        ptrace_ok(
            libc::PTRACE_GETREGS,
            self.pid,
            core::ptr::null_mut(),
            core::ptr::addr_of_mut!(regs).cast(),
        )?;
        Ok(regs)
    }

    fn set_regs(&self, regs: &libc::user_regs_struct) -> Result<(), Errno> {
        ptrace_ok(
            libc::PTRACE_SETREGS,
            self.pid,
            core::ptr::null_mut(),
            (regs as *const libc::user_regs_struct).cast_mut().cast(),
        )
    }

    fn read_mem(&self, addr: u64, buf: &mut [u8]) -> Result<(), Errno> {
        let mut done = 0usize;
        while done < buf.len() {
            let local = libc::iovec {
                iov_base: buf[done..].as_mut_ptr().cast(),
                iov_len: buf.len() - done,
            };
            let remote = libc::iovec {
                iov_base: (addr + done as u64) as usize as *mut libc::c_void,
                iov_len: buf.len() - done,
            };
            // SAFETY: both iovecs describe the live remaining ranges.
            let n = unsafe { libc::process_vm_readv(self.pid, &local, 1, &remote, 1, 0) };
            if n <= 0 {
                return Err(Errno::last());
            }
            done += n as usize;
        }
        Ok(())
    }

    fn write_mem(&self, addr: u64, buf: &[u8]) -> Result<(), Errno> {
        let mut done = 0usize;
        while done < buf.len() {
            let local = libc::iovec {
                iov_base: buf[done..].as_ptr().cast_mut().cast(),
                iov_len: buf.len() - done,
            };
            let remote = libc::iovec {
                iov_base: (addr + done as u64) as usize as *mut libc::c_void,
                iov_len: buf.len() - done,
            };
            // SAFETY: both iovecs describe the live remaining ranges;
            // the remote range is a writable child mapping by the
            // substrate setup contract.
            let n = unsafe { libc::process_vm_writev(self.pid, &local, 1, &remote, 1, 0) };
            if n <= 0 {
                return Err(Errno::last());
            }
            done += n as usize;
        }
        Ok(())
    }

    fn get_siginfo(&self) -> Result<libc::siginfo_t, Errno> {
        let mut info: libc::siginfo_t = unsafe { core::mem::zeroed() };
        ptrace_ok(
            libc::PTRACE_GETSIGINFO,
            self.pid,
            core::ptr::null_mut(),
            core::ptr::addr_of_mut!(info).cast(),
        )?;
        Ok(info)
    }

    fn set_siginfo(&self, info: &libc::siginfo_t) -> Result<(), Errno> {
        ptrace_ok(
            libc::PTRACE_SETSIGINFO,
            self.pid,
            core::ptr::null_mut(),
            (info as *const libc::siginfo_t).cast_mut().cast(),
        )
    }

    fn get_debugreg(&self, n: usize) -> Result<u64, Errno> {
        // SAFETY: errno is thread-local; cleared so a legitimate
        // all-ones value is told apart from a failed peek.
        unsafe { *libc::__errno_location() = 0 };
        let v = ptrace(
            libc::PTRACE_PEEKUSER,
            self.pid,
            debugreg_offset(n) as *mut u8,
            core::ptr::null_mut(),
        );
        // SAFETY: as above.
        let errno = unsafe { *libc::__errno_location() };
        if v != -1 || errno == 0 {
            Ok(v as u64)
        } else {
            Err(Errno(errno))
        }
    }

    fn set_debugreg(&self, n: usize, value: u64) -> Result<(), Errno> {
        ptrace_ok(
            libc::PTRACE_POKEUSER,
            self.pid,
            debugreg_offset(n) as *mut u8,
            value as usize as *mut u8,
        )
    }

    fn cont(&self, sig: i32) -> Result<(), Errno> {
        ptrace_ok(
            libc::PTRACE_CONT,
            self.pid,
            core::ptr::null_mut(),
            sig as usize as *mut u8,
        )
    }

    fn cont_syscall(&self, sig: i32) -> Result<(), Errno> {
        ptrace_ok(
            libc::PTRACE_SYSCALL,
            self.pid,
            core::ptr::null_mut(),
            sig as usize as *mut u8,
        )
    }

    fn single_step(&self, sig: i32) -> Result<(), Errno> {
        ptrace_ok(
            libc::PTRACE_SINGLESTEP,
            self.pid,
            core::ptr::null_mut(),
            sig as usize as *mut u8,
        )
    }

    fn wait_stop(&self) -> Result<i32, Errno> {
        loop {
            let mut status: i32 = 0;
            // SAFETY: waiting for our own traced child. `__WALL`: any
            // traced child, clone or not (hygiene; since Linux 4.7 the
            // kernel assumes it for a traced child anyway).
            let w = unsafe { libc::waitpid(self.pid, &mut status, libc::__WALL) };
            if w == self.pid {
                return Ok(status);
            }
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::EINTR) {
                return Err(Errno(e.raw_os_error().unwrap_or(0)));
            }
        }
    }
}

/// A scripted fake tracee for the W1 K1' unit tests. It
/// records every request but `pid` by name, in order; keeps registers,
/// the stop's `siginfo` and a sparse memory (unwritten bytes read as 0);
/// returns its scripted wait results in order, each optionally moving
/// the RIP and `orig_rax` as a real stop would; and fails the n-th call
/// of a named request with a scripted errno. It makes no system call:
/// `pid` returns the scripted pid, which a test sets to its own pid only
/// where the code under test reads that pid's `/proc/<pid>/maps`.
#[cfg(test)]
pub(crate) struct ScriptedTracee {
    pub(crate) pid: i32,
    /// Every request but `pid`, by name, in order.
    pub(crate) requests: std::cell::RefCell<Vec<&'static str>>,
    /// The signal of each resume request (`cont`, `cont_syscall`,
    /// `single_step`), in order.
    pub(crate) resume_signals: std::cell::RefCell<Vec<i32>>,
    /// `(request, n, errno)`: the n-th call (from 1) of `request` fails
    /// with `errno` and changes nothing.
    pub(crate) failures: std::cell::RefCell<Vec<(&'static str, usize, i32)>>,
    pub(crate) regs: std::cell::Cell<libc::user_regs_struct>,
    pub(crate) siginfo: std::cell::Cell<libc::siginfo_t>,
    pub(crate) memory: std::cell::RefCell<std::collections::BTreeMap<u64, u8>>,
    /// The wait results, in order: the raw status or an errno, and
    /// optionally the `(rip, orig_rax)` the thread shows at that stop.
    #[allow(clippy::type_complexity)]
    pub(crate) waits:
        std::cell::RefCell<std::collections::VecDeque<(Result<i32, i32>, Option<(u64, u64)>)>>,
}

#[cfg(test)]
impl ScriptedTracee {
    pub(crate) fn new(pid: i32) -> ScriptedTracee {
        ScriptedTracee {
            pid,
            requests: Default::default(),
            resume_signals: Default::default(),
            failures: Default::default(),
            // SAFETY: both are plain C structs for which all-zero bytes
            // are a valid value.
            regs: std::cell::Cell::new(unsafe { core::mem::zeroed() }),
            siginfo: std::cell::Cell::new(unsafe { core::mem::zeroed() }),
            memory: Default::default(),
            waits: Default::default(),
        }
    }

    /// Script the n-th call (from 1) of `request` to fail with `errno`.
    pub(crate) fn fail(&self, request: &'static str, n: usize, errno: i32) {
        self.failures.borrow_mut().push((request, n, errno));
    }

    /// A fake that refuses every request but `pid` with `errno`, each
    /// still logged by name: the first 64 calls of every request are
    /// scripted to fail, far more than any case makes.
    pub(crate) fn refusing(errno: i32) -> ScriptedTracee {
        let t = ScriptedTracee::new(i32::MAX);
        for request in [
            "get_regs",
            "set_regs",
            "read_mem",
            "write_mem",
            "write_code",
            "get_siginfo",
            "set_siginfo",
            "get_debugreg",
            "set_debugreg",
            "cont",
            "cont_syscall",
            "single_step",
            "wait_stop",
        ] {
            for n in 1..=64 {
                t.fail(request, n, errno);
            }
        }
        t
    }

    /// The number of logged requests named `request`.
    pub(crate) fn count(&self, request: &str) -> usize {
        self.requests
            .borrow()
            .iter()
            .filter(|r| **r == request)
            .count()
    }

    /// Log `request`, then fail it if this call is scripted to fail.
    fn enter(&self, request: &'static str) -> Result<(), Errno> {
        self.requests.borrow_mut().push(request);
        let n = self.count(request);
        match self
            .failures
            .borrow()
            .iter()
            .find(|(r, at, _)| *r == request && *at == n)
        {
            Some(&(_, _, errno)) => Err(Errno(errno)),
            None => Ok(()),
        }
    }

    fn store(&self, addr: u64, bytes: &[u8]) {
        let mut memory = self.memory.borrow_mut();
        for (i, b) in bytes.iter().enumerate() {
            memory.insert(addr + i as u64, *b);
        }
    }
}

#[cfg(test)]
impl Tracee for ScriptedTracee {
    fn pid(&self) -> i32 {
        self.pid
    }
    fn get_regs(&self) -> Result<libc::user_regs_struct, Errno> {
        self.enter("get_regs")?;
        Ok(self.regs.get())
    }
    fn set_regs(&self, regs: &libc::user_regs_struct) -> Result<(), Errno> {
        self.enter("set_regs")?;
        self.regs.set(*regs);
        Ok(())
    }
    fn read_mem(&self, addr: u64, buf: &mut [u8]) -> Result<(), Errno> {
        self.enter("read_mem")?;
        let memory = self.memory.borrow();
        for (i, b) in buf.iter_mut().enumerate() {
            *b = memory.get(&(addr + i as u64)).copied().unwrap_or(0);
        }
        Ok(())
    }
    fn write_mem(&self, addr: u64, buf: &[u8]) -> Result<(), Errno> {
        self.enter("write_mem")?;
        self.store(addr, buf);
        Ok(())
    }
    fn write_code(&self, addr: u64, bytes: &[u8]) -> Result<(), Errno> {
        self.enter("write_code")?;
        self.store(addr, bytes);
        Ok(())
    }
    fn get_siginfo(&self) -> Result<libc::siginfo_t, Errno> {
        self.enter("get_siginfo")?;
        Ok(self.siginfo.get())
    }
    fn set_siginfo(&self, info: &libc::siginfo_t) -> Result<(), Errno> {
        self.enter("set_siginfo")?;
        self.siginfo.set(*info);
        Ok(())
    }
    fn get_debugreg(&self, _n: usize) -> Result<u64, Errno> {
        self.enter("get_debugreg")?;
        Ok(0)
    }
    fn set_debugreg(&self, _n: usize, _value: u64) -> Result<(), Errno> {
        self.enter("set_debugreg")?;
        Ok(())
    }
    fn cont(&self, sig: i32) -> Result<(), Errno> {
        self.enter("cont")?;
        self.resume_signals.borrow_mut().push(sig);
        Ok(())
    }
    fn cont_syscall(&self, sig: i32) -> Result<(), Errno> {
        self.enter("cont_syscall")?;
        self.resume_signals.borrow_mut().push(sig);
        Ok(())
    }
    fn single_step(&self, sig: i32) -> Result<(), Errno> {
        self.enter("single_step")?;
        self.resume_signals.borrow_mut().push(sig);
        Ok(())
    }
    fn wait_stop(&self) -> Result<i32, Errno> {
        self.enter("wait_stop")?;
        // An unscripted wait is a test bug: ENOSYS makes it visible.
        let (result, at) = self
            .waits
            .borrow_mut()
            .pop_front()
            .unwrap_or((Err(libc::ENOSYS), None));
        if let Some((rip, orig_rax)) = at {
            let mut regs = self.regs.get();
            regs.rip = rip;
            regs.orig_rax = orig_rax;
            self.regs.set(regs);
        }
        result.map_err(Errno)
    }
}

/// A borrowed tracee is a tracee (tests only): an engine over `&T` lets a
/// test inspect the fake's request log after the engine is dropped.
#[cfg(test)]
impl<T: Tracee + ?Sized> Tracee for &T {
    fn pid(&self) -> i32 {
        (**self).pid()
    }
    fn get_regs(&self) -> Result<libc::user_regs_struct, Errno> {
        (**self).get_regs()
    }
    fn set_regs(&self, regs: &libc::user_regs_struct) -> Result<(), Errno> {
        (**self).set_regs(regs)
    }
    fn read_mem(&self, addr: u64, buf: &mut [u8]) -> Result<(), Errno> {
        (**self).read_mem(addr, buf)
    }
    fn write_mem(&self, addr: u64, buf: &[u8]) -> Result<(), Errno> {
        (**self).write_mem(addr, buf)
    }
    fn write_code(&self, addr: u64, bytes: &[u8]) -> Result<(), Errno> {
        (**self).write_code(addr, bytes)
    }
    fn get_siginfo(&self) -> Result<libc::siginfo_t, Errno> {
        (**self).get_siginfo()
    }
    fn set_siginfo(&self, info: &libc::siginfo_t) -> Result<(), Errno> {
        (**self).set_siginfo(info)
    }
    fn get_debugreg(&self, n: usize) -> Result<u64, Errno> {
        (**self).get_debugreg(n)
    }
    fn set_debugreg(&self, n: usize, value: u64) -> Result<(), Errno> {
        (**self).set_debugreg(n, value)
    }
    fn cont(&self, sig: i32) -> Result<(), Errno> {
        (**self).cont(sig)
    }
    fn cont_syscall(&self, sig: i32) -> Result<(), Errno> {
        (**self).cont_syscall(sig)
    }
    fn single_step(&self, sig: i32) -> Result<(), Errno> {
        (**self).single_step(sig)
    }
    fn wait_stop(&self) -> Result<i32, Errno> {
        (**self).wait_stop()
    }
}
