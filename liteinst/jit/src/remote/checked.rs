/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The checked tracee seam (W1 K1'): the type of the custody's
//! tracee, so every request the
//! engine makes of the thread passes through one state machine.
//!
//! Only provider RESULTS drive the state:
//! - ESRCH from any call: [`SeamState::Gone`] (the thread is not ours to
//!   drive: dead, or not traced or stopped by us);
//! - EPERM from a stop-dependent call or a resume:
//!   [`SeamState::Quarantined`], lifted when `wait_stop` newly observes
//!   a stop. A memory call's own EPERM or EACCES starts no quarantine:
//!   with `PtraceTracee` it is the kernel's `ptrace_may_access` verdict
//!   (credentials, dumpability, LSM), which says nothing about the stop,
//!   and the caller refuses that operation by name;
//! - `wait_stop` returning a terminal status: [`SeamState::Reaped`];
//!   returning ECHILD: [`SeamState::Retired`]; failing otherwise (EINTR
//!   is retried below the seam): [`SeamState::WaitUnknown`].
//!
//! `Retired` and `Reaped` have no outgoing edge, and in them every call
//! but `pid` refuses with ESRCH and makes no provider request, `wait_stop`
//! included: the pid may already be reused. `Gone` refuses every call but
//! `pid` and `wait_stop` (the thread may still be our zombie, and the
//! owner may collect it). `Quarantined` refuses register, siginfo,
//! debug-register, memory and resume calls with EPERM; `wait_stop`
//! passes. `WaitUnknown` refuses `wait_stop` with EIO ("wait custody
//! unknown"): a wait whose outcome was lost is never retried.

use core::cell::Cell;

use crate::tracee::{Errno, Tracee};

/// The custody state the seam keeps.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SeamState {
    /// The thread is ours and every call may reach it.
    Live,
    /// A call returned ESRCH.
    Gone,
    /// A stop-dependent call or a resume returned EPERM.
    Quarantined,
    /// `wait_stop` returned ECHILD: this process has no such waitable
    /// child.
    Retired,
    /// `wait_stop` returned the thread's terminal status.
    Reaped,
    /// `wait_stop` failed and its outcome is unknown.
    WaitUnknown,
}

/// What a request is, for the gate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    StopDependent,
    Memory,
    Resume,
    Wait,
}

/// The checked seam over the provider `T`. The provider is private,
/// with no accessor: no request can go around the state. Every-build
/// resume counters track `cont`, `cont_syscall` and `single_step` calls
/// made through this seam.
pub(crate) struct Checked<T> {
    inner: T,
    state: Cell<SeamState>,
    single_step_calls: Cell<u64>,
    cont_calls: Cell<u64>,
    cont_syscall_calls: Cell<u64>,
}

impl<T> Checked<T> {
    pub(crate) fn new(inner: T) -> Checked<T> {
        Checked {
            inner,
            state: Cell::new(SeamState::Live),
            single_step_calls: Cell::new(0),
            cont_calls: Cell::new(0),
            cont_syscall_calls: Cell::new(0),
        }
    }

    /// The state now.
    pub(crate) fn state(&self) -> SeamState {
        self.state.get()
    }

    /// Reset the per-run resume counters (called after setup/arena placement,
    /// before guest execution begins).
    pub(crate) fn reset_resume_counts(&self) {
        self.single_step_calls.set(0);
        self.cont_calls.set(0);
        self.cont_syscall_calls.set(0);
    }

    pub(crate) fn single_step_calls(&self) -> u64 {
        self.single_step_calls.get()
    }

    pub(crate) fn cont_calls(&self) -> u64 {
        self.cont_calls.get()
    }

    pub(crate) fn cont_syscall_calls(&self) -> u64 {
        self.cont_syscall_calls.get()
    }

    /// The provider, for the crate's tests only (the recording fakes'
    /// request logs). Not compiled into any other build.
    #[cfg(test)]
    pub(crate) fn provider_for_test(&self) -> &T {
        &self.inner
    }
}

impl<T: Tracee> Checked<T> {
    /// Refuse `kind` in the current state, or let it through.
    fn gate(&self, kind: Kind) -> Result<(), Errno> {
        match (self.state.get(), kind) {
            (SeamState::Retired | SeamState::Reaped, _) => Err(Errno(libc::ESRCH)),
            (SeamState::Gone, Kind::Wait) => Ok(()),
            (SeamState::Gone, _) => Err(Errno(libc::ESRCH)),
            (SeamState::Quarantined, Kind::Wait) => Ok(()),
            (SeamState::Quarantined, _) => Err(Errno(libc::EPERM)),
            (SeamState::WaitUnknown, Kind::Wait) => Err(Errno(libc::EIO)),
            (SeamState::Live | SeamState::WaitUnknown, _) => Ok(()),
        }
    }

    /// Record a provider result of `kind` (ordinary calls).
    fn record<R>(&self, kind: Kind, r: Result<R, Errno>) -> Result<R, Errno> {
        if let Err(Errno(errno)) = r {
            if errno == libc::ESRCH {
                self.state.set(SeamState::Gone);
            } else if errno == libc::EPERM && matches!(kind, Kind::StopDependent | Kind::Resume) {
                self.state.set(SeamState::Quarantined);
            }
        }
        r
    }

    fn call<R>(&self, kind: Kind, f: impl FnOnce(&T) -> Result<R, Errno>) -> Result<R, Errno> {
        self.gate(kind)?;
        self.record(kind, f(&self.inner))
    }
}

impl Checked<crate::tracee::PtraceTracee> {
    /// `PTRACE_SETOPTIONS` on the owned child, through the gate (a
    /// stop-dependent request).
    pub(crate) fn set_options(&self, options: libc::c_int) -> Result<(), Errno> {
        self.call(Kind::StopDependent, |t| t.set_options(options))
    }
}

impl<T: Tracee> Tracee for Checked<T> {
    fn pid(&self) -> i32 {
        self.inner.pid()
    }
    fn get_regs(&self) -> Result<libc::user_regs_struct, Errno> {
        self.call(Kind::StopDependent, |t| t.get_regs())
    }
    fn set_regs(&self, regs: &libc::user_regs_struct) -> Result<(), Errno> {
        self.call(Kind::StopDependent, |t| t.set_regs(regs))
    }
    fn read_mem(&self, addr: u64, buf: &mut [u8]) -> Result<(), Errno> {
        self.call(Kind::Memory, |t| t.read_mem(addr, buf))
    }
    fn write_mem(&self, addr: u64, buf: &[u8]) -> Result<(), Errno> {
        self.call(Kind::Memory, |t| t.write_mem(addr, buf))
    }
    fn write_code(&self, addr: u64, bytes: &[u8]) -> Result<(), Errno> {
        self.call(Kind::Memory, |t| t.write_code(addr, bytes))
    }
    fn get_siginfo(&self) -> Result<libc::siginfo_t, Errno> {
        self.call(Kind::StopDependent, |t| t.get_siginfo())
    }
    fn set_siginfo(&self, info: &libc::siginfo_t) -> Result<(), Errno> {
        self.call(Kind::StopDependent, |t| t.set_siginfo(info))
    }
    fn get_debugreg(&self, n: usize) -> Result<u64, Errno> {
        self.call(Kind::StopDependent, |t| t.get_debugreg(n))
    }
    fn set_debugreg(&self, n: usize, value: u64) -> Result<(), Errno> {
        self.call(Kind::StopDependent, |t| t.set_debugreg(n, value))
    }
    fn cont(&self, sig: i32) -> Result<(), Errno> {
        self.cont_calls.set(self.cont_calls.get() + 1);
        self.call(Kind::Resume, |t| t.cont(sig))
    }
    fn cont_syscall(&self, sig: i32) -> Result<(), Errno> {
        self.cont_syscall_calls
            .set(self.cont_syscall_calls.get() + 1);
        self.call(Kind::Resume, |t| t.cont_syscall(sig))
    }
    fn single_step(&self, sig: i32) -> Result<(), Errno> {
        self.single_step_calls.set(self.single_step_calls.get() + 1);
        self.call(Kind::Resume, |t| t.single_step(sig))
    }
    fn wait_stop(&self) -> Result<i32, Errno> {
        self.gate(Kind::Wait)?;
        match self.inner.wait_stop() {
            Ok(status) => {
                if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                    self.state.set(SeamState::Reaped);
                } else if libc::WIFSTOPPED(status) && self.state.get() == SeamState::Quarantined {
                    self.state.set(SeamState::Live);
                }
                Ok(status)
            }
            Err(Errno(libc::ECHILD)) => {
                self.state.set(SeamState::Retired);
                Err(Errno(libc::ECHILD))
            }
            Err(e) => {
                self.state.set(SeamState::WaitUnknown);
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tracee::ScriptedTracee;

    /// A `wait_stop` status: the thread stopped with SIGTRAP.
    const STOP: i32 = (libc::SIGTRAP << 8) | 0x7f;

    /// One request through the checked seam.
    type Call = fn(&Checked<ScriptedTracee>) -> Result<(), Errno>;

    /// Every `Tracee` request but `pid` (which never reaches the
    /// provider), by the name the scripted fake logs, with its kind as
    /// W1 K1' classifies it: register, siginfo and debug-register
    /// calls are stop-dependent; memory and code reads and writes are
    /// memory calls; the three resumes are resumes; and the wait.
    const CALLS: &[(&str, Kind, Call)] = &[
        ("get_regs", Kind::StopDependent, |c| c.get_regs().map(drop)),
        ("set_regs", Kind::StopDependent, |c| {
            c.set_regs(&c.inner.regs.get())
        }),
        ("read_mem", Kind::Memory, |c| {
            c.read_mem(0x1000, &mut [0u8; 8])
        }),
        ("write_mem", Kind::Memory, |c| {
            c.write_mem(0x1000, &[0u8; 8])
        }),
        ("write_code", Kind::Memory, |c| {
            c.write_code(0x1000, &[0u8; 8])
        }),
        ("get_siginfo", Kind::StopDependent, |c| {
            c.get_siginfo().map(drop)
        }),
        ("set_siginfo", Kind::StopDependent, |c| {
            c.set_siginfo(&c.inner.siginfo.get())
        }),
        ("get_debugreg", Kind::StopDependent, |c| {
            c.get_debugreg(7).map(drop)
        }),
        ("set_debugreg", Kind::StopDependent, |c| {
            c.set_debugreg(7, 0)
        }),
        ("cont", Kind::Resume, |c| c.cont(0)),
        ("cont_syscall", Kind::Resume, |c| c.cont_syscall(0)),
        ("single_step", Kind::Resume, |c| c.single_step(0)),
        ("wait_stop", Kind::Wait, |c| c.wait_stop().map(drop)),
    ];

    /// The gate, per state, for each kind in the order stop-dependent,
    /// memory, resume, wait: `None` = the request reaches the provider;
    /// `Some(errno)` = it is refused with `errno` and makes no request
    /// (W1 K1'; refusals carry errnos, as the seam carries no text).
    const GATE: [(SeamState, [Option<i32>; 4]); 6] = [
        (SeamState::Live, [None, None, None, None]),
        (
            SeamState::Gone,
            [
                Some(libc::ESRCH),
                Some(libc::ESRCH),
                Some(libc::ESRCH),
                None,
            ],
        ),
        (
            SeamState::Quarantined,
            [
                Some(libc::EPERM),
                Some(libc::EPERM),
                Some(libc::EPERM),
                None,
            ],
        ),
        (SeamState::Retired, [Some(libc::ESRCH); 4]),
        (SeamState::Reaped, [Some(libc::ESRCH); 4]),
        (SeamState::WaitUnknown, [None, None, None, Some(libc::EIO)]),
    ];

    fn column(kind: Kind) -> usize {
        match kind {
            Kind::StopDependent => 0,
            Kind::Memory => 1,
            Kind::Resume => 2,
            Kind::Wait => 3,
        }
    }

    fn seam(state: SeamState) -> Checked<ScriptedTracee> {
        let c = Checked::new(ScriptedTracee::new(i32::MAX));
        c.state.set(state);
        c
    }

    /// #12x: every request in every custody state, by request kind.
    /// The gate passes or refuses each request as the table says, and a
    /// refused request makes no provider request; from Live, a provider
    /// ESRCH moves every non-wait request to Gone, and a provider EPERM
    /// quarantines exactly the stop-dependent requests and the resumes;
    /// and the wait's own results move the state as the module doc says.
    #[test]
    fn every_call_obeys_every_seam_state() {
        for (state, row) in GATE {
            for &(name, kind, call) in CALLS {
                let c = seam(state);
                // A wait that reaches the provider sees a stop.
                c.inner.waits.borrow_mut().push_back((Ok(STOP), None));
                let r = call(&c);
                match row[column(kind)] {
                    None => assert!(
                        r.is_ok() && c.inner.count(name) == 1,
                        "ASSERT[#12x:gate] {name} in {state:?} must reach the provider: {r:?}"
                    ),
                    Some(errno) => assert!(
                        r == Err(Errno(errno)) && c.inner.requests.borrow().is_empty(),
                        "ASSERT[#12x:gate] {name} in {state:?} must refuse with errno {errno} \
                         and no request: {r:?}, {:?}",
                        c.inner.requests.borrow()
                    ),
                }
            }
        }
        for &(name, kind, call) in CALLS {
            if kind == Kind::Wait {
                continue;
            }
            let quarantines = matches!(kind, Kind::StopDependent | Kind::Resume);
            for (errno, want) in [
                (libc::ESRCH, SeamState::Gone),
                (
                    libc::EPERM,
                    if quarantines {
                        SeamState::Quarantined
                    } else {
                        SeamState::Live
                    },
                ),
            ] {
                let c = seam(SeamState::Live);
                c.inner.fail(name, 1, errno);
                let r = call(&c);
                assert!(
                    r == Err(Errno(errno)) && c.state() == want,
                    "ASSERT[#12x:record] {name} failing with errno {errno} must leave {want:?}, \
                     not {:?}: {r:?}",
                    c.state()
                );
                if name == "single_step" {
                    assert_eq!(c.single_step_calls(), 1);
                } else if name == "cont" {
                    assert_eq!(c.cont_calls(), 1);
                } else if name == "cont_syscall" {
                    assert_eq!(c.cont_syscall_calls(), 1);
                }
                c.reset_resume_counts();
                assert_eq!(
                    (
                        c.single_step_calls(),
                        c.cont_calls(),
                        c.cont_syscall_calls()
                    ),
                    (0, 0, 0)
                );
            }
        }
        let exited = 0;
        let killed = libc::SIGKILL;
        for (from, result, want) in [
            (SeamState::Live, Ok(STOP), SeamState::Live),
            (SeamState::Live, Ok(exited), SeamState::Reaped),
            (SeamState::Live, Err(libc::ECHILD), SeamState::Retired),
            (SeamState::Live, Err(libc::EINVAL), SeamState::WaitUnknown),
            (SeamState::Quarantined, Ok(STOP), SeamState::Live),
            (SeamState::Gone, Ok(killed), SeamState::Reaped),
        ] {
            let c = seam(from);
            c.inner.waits.borrow_mut().push_back((result, None));
            let r = c.wait_stop();
            assert!(
                r == result.map_err(Errno) && c.state() == want,
                "ASSERT[#12x:wait] a wait returning {result:?} in {from:?} must leave {want:?}, \
                 not {:?}",
                c.state()
            );
        }
    }
}
