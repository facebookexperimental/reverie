/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Production syscall injection into a thread the caller traces, and
//! the arena placement built on it.
//!
//! The caller owns a traced thread stopped in a signal-delivery stop
//! and captures a [`PatchSite`] there. [`inject_syscall`] then runs one
//! system call in the thread, from that site, and restores the site
//! bytes and the saved registers. Only the calls in [`INJECTABLE`] can
//! be injected: the two calls [`place_arena`] makes and the signal
//! action query the attach driver makes. Any other number, an `mmap`
//! with `MAP_FIXED`, or an `rt_sigaction` that sets an action refuses
//! before any request is made of the thread.
//!
//! [`place_arena`] maps the arena (`mmap` with `MAP_FIXED_NOREPLACE`)
//! and turns its code part read-execute (`mprotect`); a refusal names
//! its step and what it left mapped. [`ArenaPlacement::verify`] checks
//! the arena's shape in the thread group's `maps`.
//!
//! Every request goes through the thread's [`Tracee`]: no kill, no
//! detach, no request outside that seam.

use crate::exec::CODE_CAP;
use crate::placement::ArenaPlacement;
use crate::procfs::{MapsLine, ProcReader, parse_maps_line};
use crate::refuse::Refuse;
use crate::remote::ARENA_LEN;
use crate::tracee::{Errno, Tracee};

/// `syscall; int3`: the injected instruction pair.
const SYSCALL_INT3: [u8; 3] = [0x0f, 0x05, 0xcc];

/// The closed set of system calls [`inject_syscall`] injects, and the
/// single source of truth for it: `mmap` and
/// `mprotect` ([`place_arena`]'s two calls) and `rt_sigaction` (the
/// attach driver's signal action queries). Any other number refuses at
/// once, before any request of the thread, so no call by number can
/// kill, detach from or wait on a thread through this route. Two of
/// the three are also closed by operation, again before any request:
/// an `mmap` whose flags hold `MAP_FIXED` (which replaces whatever is
/// mapped) refuses, and so does an `rt_sigaction` whose new action is
/// not null (a change, not a query). `mprotect` is closed by number
/// only.
pub const INJECTABLE: [u64; 3] = [
    libc::SYS_mmap as u64,
    libc::SYS_mprotect as u64,
    libc::SYS_rt_sigaction as u64,
];

/// The host's injection site: its stop RIP, the 3 original bytes
/// there, and the full register set at the stop. Every
/// [`inject_syscall`] starts from these saved registers and restores
/// both the bytes and the registers.
///
/// The site keeps no signal: each injection resumes with signal 0, so
/// the signal of the stop it was captured at is never delivered. That
/// is right for the harness's own `int3` stop; a caller that captures
/// at another signal-delivery stop must keep that signal and deliver
/// it itself.
#[derive(Clone, Copy)]
pub struct PatchSite {
    pub rip: u64,
    pub orig: [u8; 3],
    pub regs: libc::user_regs_struct,
}

impl PatchSite {
    /// Capture the site at the host's current stop: its registers,
    /// then the 3 bytes at its RIP.
    pub fn capture<T: Tracee>(tracee: &T) -> Result<PatchSite, Refuse> {
        let regs = tracee
            .get_regs()
            .map_err(seam("attach: PTRACE_GETREGS at the patch site"))?;
        let mut orig = [0u8; 3];
        tracee
            .read_mem(regs.rip, &mut orig)
            .map_err(seam("attach: read the patch site bytes"))?;
        Ok(PatchSite {
            rip: regs.rip,
            orig,
            regs,
        })
    }
}

impl ArenaPlacement {
    /// The placement is live in the thread group `pid`, read from
    /// its `maps` through `reader`. After the layout check, exactly one
    /// mapping must overlap the code range, and it must cover that
    /// range whole, read-execute, private and anonymous; and exactly
    /// one must overlap the data range, and cover it whole, read-write,
    /// private and anonymous. Covering, not equal: the kernel backs an
    /// unrounded data extent through its page boundary, and may merge
    /// either part with an adjacent mapping of the same kind.
    ///
    /// It is a check of shape at one moment. A guest `munmap`,
    /// `mprotect` or `MAP_FIXED` that, before the read, left either
    /// part unmapped, split, partly covered, of another protection,
    /// file-backed or shared is a named refusal. It cannot tell the
    /// arena from a guest's private anonymous mapping that covers the
    /// range with the same protection, and it reads one snapshot of
    /// `maps`, so another thread of the group may change the mapping
    /// after the read.
    ///
    /// # Errors
    ///
    /// - the layout refusals of the placement's own check
    ///   (`Refuse::Arch`);
    /// - `Refuse::RemoteSubstrate` "arena verify: read the maps", with
    ///   the reader's errno;
    /// - a maps parser refusal (`Refuse::RemoteSubstrate`, "procfs
    ///   maps: ...") for any malformed line;
    /// - `Refuse::MappingPolicy` "arena changed: code" or "arena
    ///   changed: data", with errno 0.
    pub fn verify<P: ProcReader>(&self, reader: &P, pid: i32) -> Result<(), Refuse> {
        self.check()?;
        let changed = |operation: &'static str| Refuse::MappingPolicy {
            operation,
            errno: 0,
        };
        let code_end = self
            .code_base
            .checked_add(self.code_len as u64)
            .ok_or_else(|| changed("arena changed: code"))?;
        let data_end = self
            .data_addr
            .checked_add(self.data_len as u64)
            .ok_or_else(|| changed("arena changed: data"))?;
        let maps = reader
            .maps(pid)
            .map_err(|Errno(errno)| Refuse::RemoteSubstrate {
                operation: "arena verify: read the maps",
                errno,
            })?;
        let mut code = 0usize;
        let mut data = 0usize;
        for line in maps.lines() {
            let m = parse_maps_line(line)?;
            if m.start < code_end && self.code_base < m.end {
                if !covering_anonymous(&m, self.code_base, code_end, false, true) {
                    return Err(changed("arena changed: code"));
                }
                code += 1;
            }
            if m.start < data_end && self.data_addr < m.end {
                if !covering_anonymous(&m, self.data_addr, data_end, true, false) {
                    return Err(changed("arena changed: data"));
                }
                data += 1;
            }
        }
        if code != 1 {
            return Err(changed("arena changed: code"));
        }
        if data != 1 {
            return Err(changed("arena changed: data"));
        }
        Ok(())
    }
}

/// True when `m` covers all of `start..end`, readable, private and
/// anonymous, with exactly the given write and execute permissions.
fn covering_anonymous(m: &MapsLine<'_>, start: u64, end: u64, write: bool, exec: bool) -> bool {
    m.start <= start
        && m.end >= end
        && m.read
        && m.write == write
        && m.exec == exec
        && m.private
        && m.offset == 0
        && m.dev_major == 0
        && m.dev_minor == 0
        && m.inode == 0
        && m.path.is_empty()
}

fn seam(operation: &'static str) -> impl FnOnce(Errno) -> Refuse {
    move |Errno(errno)| Refuse::RemoteSubstrate { operation, errno }
}

fn substrate(operation: &'static str, errno: i32) -> Refuse {
    Refuse::RemoteSubstrate { operation, errno }
}

/// The errno an injected syscall returned, if its RAX is -1..=-4095.
pub fn syscall_errno(rax: u64) -> Option<i32> {
    let v = rax as i64;
    (-4095..=-1).contains(&v).then(|| (-v) as i32)
}

/// The stop an injection's wait took when it was not the injection's
/// own `int3` trap: the raw wait status, and the stop's siginfo when
/// `PTRACE_GETSIGINFO` succeeded. A signal it carries was not
/// delivered; the caller decides what to do with it.
#[derive(Clone, Copy)]
pub struct ConsumedStop {
    pub status: i32,
    pub siginfo: Option<libc::siginfo_t>,
}

/// The bytes of a siginfo, for an exact comparison: the libc crate
/// gives `siginfo_t` no equality of its own here.
fn siginfo_bytes(info: &libc::siginfo_t) -> &[u8] {
    // SAFETY: on x86-64 Linux `siginfo_t` is 32 `c_int`s (three named
    // fields and a 29-int payload) with 8-byte alignment and no
    // padding, so all of its bytes are initialized integer bytes,
    // readable as `u8` for the borrow's lifetime.
    unsafe {
        core::slice::from_raw_parts(
            core::ptr::from_ref(info).cast::<u8>(),
            core::mem::size_of::<libc::siginfo_t>(),
        )
    }
}

impl PartialEq for ConsumedStop {
    fn eq(&self, other: &ConsumedStop) -> bool {
        self.status == other.status
            && match (&self.siginfo, &other.siginfo) {
                (None, None) => true,
                (Some(a), Some(b)) => siginfo_bytes(a) == siginfo_bytes(b),
                _ => false,
            }
    }
}

impl Eq for ConsumedStop {}

impl core::fmt::Debug for ConsumedStop {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ConsumedStop")
            .field("status", &self.status)
            .field(
                "siginfo (signo, errno, code)",
                &self
                    .siginfo
                    .as_ref()
                    .map(|i| (i.si_signo, i.si_errno, i.si_code)),
            )
            .finish()
    }
}

/// A refused injection, with the thread's state stated (what
/// the caller may assume about the thread and the site).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InjectError {
    /// The first failure, by name.
    pub refusal: Refuse,
    /// The 3 site bytes were written back and read back equal, and the
    /// saved registers were restored. True also when nothing was
    /// changed. When false, the site may still hold `syscall; int3`.
    pub restored: bool,
    /// The injected call may have run: false only when the thread was
    /// never resumed, or a wrong stop's RIP was the site itself (the
    /// stop came before the `syscall`).
    pub syscall_may_have_run: bool,
    /// The wrong stop the injection's wait took, if any.
    pub consumed: Option<ConsumedStop>,
}

/// The requests one injection makes of the thread: the part of
/// `Tracee` that [`inject_syscall`] uses, under names of its own.
/// Every `Tracee` provides it (the blanket implementation below). It
/// exists so that this module's tests can script these requests: an
/// implementation of `Tracee` must also define the single-step
/// request, and source guard #2 allows that request only in
/// `tracee.rs`, which is not this module.
trait InjectRequests {
    fn regs(&self) -> Result<libc::user_regs_struct, Errno>;
    fn put_regs(&self, regs: &libc::user_regs_struct) -> Result<(), Errno>;
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<(), Errno>;
    fn patch(&self, addr: u64, bytes: &[u8]) -> Result<(), Errno>;
    fn siginfo(&self) -> Result<libc::siginfo_t, Errno>;
    /// Resume with signal 0: the stop is a SIGTRAP delivery stop,
    /// which must not be delivered.
    fn resume(&self) -> Result<(), Errno>;
    fn next_stop(&self) -> Result<i32, Errno>;
}

impl<T: Tracee> InjectRequests for T {
    fn regs(&self) -> Result<libc::user_regs_struct, Errno> {
        self.get_regs()
    }
    fn put_regs(&self, regs: &libc::user_regs_struct) -> Result<(), Errno> {
        self.set_regs(regs)
    }
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<(), Errno> {
        self.read_mem(addr, buf)
    }
    fn patch(&self, addr: u64, bytes: &[u8]) -> Result<(), Errno> {
        self.write_code(addr, bytes)
    }
    fn siginfo(&self) -> Result<libc::siginfo_t, Errno> {
        self.get_siginfo()
    }
    fn resume(&self) -> Result<(), Errno> {
        self.cont(0)
    }
    fn next_stop(&self) -> Result<i32, Errno> {
        self.wait_stop()
    }
}

/// The one route for every syscall this module and the attach path
/// inject. (The remote engine's signal-action query, `remote.rs`'s
/// `injected_query`, injects through a gadget of its own, outside
/// [`INJECTABLE`]; moving it onto this route is a later change.) Each
/// call is self-contained:
/// - first, `nr` must be in [`INJECTABLE`]; any other number refuses
///   before any request of the thread;
/// - then the operation must be one the set allows: no `MAP_FIXED` in
///   an `mmap`'s flags (`args[3]`), and a null new action
///   (`args[1]`) in an `rt_sigaction`; otherwise it refuses, again
///   before any request;
/// - the saved `orig_rax` must be -1 (a signal-delivery stop, no
///   syscall in progress); otherwise it refuses, again with no
///   request ("inject from a syscall stop");
/// - registers start from the SAVED set; RAX = `nr`, RDI, RSI, RDX,
///   R10, R8 and R9 = `args`, and RIP = the site;
/// - `syscall; int3` is written at the site through the tracee's
///   `write_code` (by default a FOLL_FORCE `/proc/<pid>/mem` write,
///   which can write the RX site; `process_vm_writev` cannot);
/// - the thread resumes with signal 0;
/// - the expected stop is SIGTRAP, with no ptrace event, at RIP =
///   site + 3; RAX there is the result, returned raw: the caller
///   decodes -errno ([`syscall_errno`]) and checks the call's own
///   success value;
/// - on every path after the checks, the 3 saved bytes are written
///   back (through `write_code`) and read back, and the saved
///   registers are restored.
///
/// The whole procedure is the body, `inject_through`, whose first
/// statement is the closed-set check.
///
/// # Errors
///
/// An [`InjectError`] whose `refusal` is `Refuse::RemoteSubstrate`
/// with one of these operations:
/// - "inject: syscall number outside the closed set" (errno 0;
///   restored, not run, nothing consumed);
/// - "inject: operation outside the closed set" (errno 0; restored,
///   not run, nothing consumed);
/// - "inject from a syscall stop" (errno 0; restored, not run);
/// - "inject: write syscall; int3", "inject: PTRACE_SETREGS",
///   "inject: PTRACE_CONT" (each with its errno; not run);
/// - "inject: wait for the stop after the syscall" (its errno; may
///   have run);
/// - a wrong stop, with the stop in `consumed`: "inject: the stop
///   after the syscall is not SIGTRAP", "inject: the stop after the
///   syscall is a ptrace event stop", "inject: PTRACE_GETREGS after
///   the syscall" (its errno) or "inject: the stop RIP is not the
///   site + 3"; `syscall_may_have_run` is false only for a stop at the
///   site itself;
/// - after the expected stop, a failed restore: "inject: restore the
///   site bytes", "inject: read back the site bytes" (each with its
///   errno), "inject: the restored site bytes differ" or "inject:
///   restore the saved registers" (its errno); then `restored` is
///   false and `syscall_may_have_run` true.
///
/// On every path `restored` reports the restore, so `restored: true`
/// hides nothing: a consumed signal comes back in `consumed`, and a
/// call that may have run in `syscall_may_have_run`.
#[allow(
    clippy::result_large_err,
    reason = "InjectError carries its restore report by value; boxing it would change the public API"
)]
pub fn inject_syscall<T: Tracee>(
    tracee: &T,
    site: &PatchSite,
    nr: u64,
    args: [u64; 6],
) -> Result<u64, InjectError> {
    inject_through(tracee, site, nr, args)
}

/// The body of [`inject_syscall`], over its requests.
#[allow(
    clippy::result_large_err,
    reason = "returns inject_syscall's InjectError unchanged"
)]
fn inject_through<R: InjectRequests>(
    r: &R,
    site: &PatchSite,
    nr: u64,
    args: [u64; 6],
) -> Result<u64, InjectError> {
    if !INJECTABLE.contains(&nr) {
        return Err(InjectError {
            refusal: substrate("inject: syscall number outside the closed set", 0),
            restored: true,
            syscall_may_have_run: false,
            consumed: None,
        });
    }
    let allowed = match nr {
        n if n == libc::SYS_mmap as u64 => (args[3] & libc::MAP_FIXED as u64) == 0,
        n if n == libc::SYS_rt_sigaction as u64 => args[1] == 0,
        _ => true,
    };
    if !allowed {
        return Err(InjectError {
            refusal: substrate("inject: operation outside the closed set", 0),
            restored: true,
            syscall_may_have_run: false,
            consumed: None,
        });
    }
    if site.regs.orig_rax != u64::MAX {
        return Err(InjectError {
            refusal: substrate("inject from a syscall stop", 0),
            restored: true,
            syscall_may_have_run: false,
            consumed: None,
        });
    }
    let mut regs = site.regs;
    regs.rax = nr;
    regs.rdi = args[0];
    regs.rsi = args[1];
    regs.rdx = args[2];
    regs.r10 = args[3];
    regs.r8 = args[4];
    regs.r9 = args[5];
    regs.rip = site.rip;
    // A failure before the resume: the call cannot have run.
    let before = |refusal: Refuse| InjectError {
        refusal,
        restored: restore(r, site).is_none(),
        syscall_may_have_run: false,
        consumed: None,
    };
    if let Err(Errno(errno)) = r.patch(site.rip, &SYSCALL_INT3) {
        return Err(before(substrate("inject: write syscall; int3", errno)));
    }
    if let Err(Errno(errno)) = r.put_regs(&regs) {
        return Err(before(substrate("inject: PTRACE_SETREGS", errno)));
    }
    if let Err(Errno(errno)) = r.resume() {
        return Err(before(substrate("inject: PTRACE_CONT", errno)));
    }
    let status = match r.next_stop() {
        Ok(status) => status,
        Err(Errno(errno)) => {
            return Err(InjectError {
                refusal: substrate("inject: wait for the stop after the syscall", errno),
                restored: restore(r, site).is_none(),
                syscall_may_have_run: true,
                consumed: None,
            });
        }
    };
    let stopped = libc::WIFSTOPPED(status);
    let sigtrap = stopped && libc::WSTOPSIG(status) == libc::SIGTRAP;
    let event = status >> 16 != 0;
    let after = if stopped { Some(r.regs()) } else { None };
    if sigtrap
        && !event
        && let Some(Ok(a)) = after
        && site.rip.checked_add(SYSCALL_INT3.len() as u64) == Some(a.rip)
    {
        let result = a.rax;
        return match restore(r, site) {
            None => Ok(result),
            Some(refusal) => Err(InjectError {
                refusal,
                restored: false,
                syscall_may_have_run: true,
                consumed: None,
            }),
        };
    }
    // A wrong stop: record it, classify it by its RIP, then restore.
    let siginfo = if stopped { r.siginfo().ok() } else { None };
    let syscall_may_have_run = !matches!(after, Some(Ok(a)) if a.rip == site.rip);
    let refusal = match after {
        _ if !sigtrap => substrate("inject: the stop after the syscall is not SIGTRAP", 0),
        _ if event => substrate(
            "inject: the stop after the syscall is a ptrace event stop",
            0,
        ),
        Some(Err(Errno(errno))) => substrate("inject: PTRACE_GETREGS after the syscall", errno),
        _ => substrate("inject: the stop RIP is not the site + 3", 0),
    };
    let restored = restore(r, site).is_none();
    Err(InjectError {
        refusal,
        restored,
        syscall_may_have_run,
        consumed: Some(ConsumedStop { status, siginfo }),
    })
}

/// Write the 3 saved bytes back, read them back, and restore the
/// saved registers (always attempted). `None` when all three
/// succeeded, else the first failure by name.
fn restore<R: InjectRequests>(r: &R, site: &PatchSite) -> Option<Refuse> {
    let mut failure = match r.patch(site.rip, &site.orig) {
        Err(Errno(errno)) => Some(substrate("inject: restore the site bytes", errno)),
        Ok(()) => {
            let mut back = [0u8; 3];
            match r.read(site.rip, &mut back) {
                Err(Errno(errno)) => Some(substrate("inject: read back the site bytes", errno)),
                Ok(()) if back != site.orig => {
                    Some(substrate("inject: the restored site bytes differ", 0))
                }
                Ok(()) => None,
            }
        }
    };
    if let Err(Errno(errno)) = r.put_regs(&site.regs)
        && failure.is_none()
    {
        failure = Some(substrate("inject: restore the saved registers", errno));
    }
    failure
}

/// The step of [`place_arena`] that refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlaceStep {
    /// The stated address, before any request of the thread.
    Address,
    /// The `mmap` injection, or its result.
    Mmap,
    /// The `mprotect` injection, or its result.
    Mprotect,
    /// The checked constructor (`ArenaPlacement::new`); the earlier
    /// checks make its refusal unreachable.
    Placement,
}

/// What a refused [`place_arena`] left mapped in the thread.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArenaMapping {
    /// No arena mapping: the `mmap` was never run, or it ran and
    /// returned an errno.
    Absent,
    /// The `mmap` ran and mapped `ARENA_LEN` bytes, private, anonymous
    /// and read-write, at this address (the stated address, or for
    /// "arena mmap did not map at the stated address" the one the
    /// kernel chose). It stays: `munmap` is outside the closed set. Its
    /// code part is read-execute only if the `mprotect` ran and
    /// succeeded.
    Mapped(u64),
    /// The `mmap` may have run but its result was lost (a failed
    /// wait, a wrong stop, or a failed restore after the call), so a
    /// mapping may or may not be there.
    Unknown,
}

/// A refused [`place_arena`]: the step, what it left mapped, and the
/// refusal with the thread's state as an injection states it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlaceError {
    pub step: PlaceStep,
    pub mapping: ArenaMapping,
    pub error: InjectError,
}

/// Place the arena at `at` in the traced thread: `mmap(at,
/// ARENA_LEN, RW, PRIVATE | ANONYMOUS | MAP_FIXED_NOREPLACE)` (never
/// `MAP_FIXED`), then `mprotect(at, CODE_CAP, RX)`; the data part
/// stays RW. Both calls go through [`inject_syscall`].
///
/// # Errors
///
/// A [`PlaceError`] with its step and mapping:
/// - `Address`, `Absent`: "arena address not page-aligned or out of
///   range" (`Refuse::MappingPolicy`, errno 0; restored, not run);
/// - `Mmap`: any [`InjectError`] of the `mmap` injection, unchanged,
///   with `Absent` when the call cannot have run and `Unknown` when it
///   may have;
/// - `Mmap`, `Absent`: `Refuse::MappingPolicy` "arena address already
///   mapped" (EEXIST) or "arena mmap" (its errno);
/// - `Mmap`, `Mapped` at the kernel's address: "arena mmap did not
///   map at the stated address" (errno 0);
/// - `Mprotect`, `Mapped(at)`: any [`InjectError`] of the `mprotect`
///   injection, unchanged, or "arena mprotect code RX" (its errno);
/// - `Placement`, `Mapped(at)`: the constructor's refusal.
///
/// Each result refusal (not an injection's own) has `restored: true`
/// and `syscall_may_have_run: true`.
#[allow(
    clippy::result_large_err,
    reason = "PlaceError carries its restore report by value; boxing it would change the public API"
)]
pub fn place_arena<T: Tracee>(
    tracee: &T,
    site: &PatchSite,
    at: u64,
) -> Result<ArenaPlacement, PlaceError> {
    place_through(tracee, site, at)
}

/// The body of [`place_arena`], over the injection's requests.
#[allow(
    clippy::result_large_err,
    reason = "returns place_arena's PlaceError unchanged"
)]
fn place_through<R: InjectRequests>(
    r: &R,
    site: &PatchSite,
    at: u64,
) -> Result<ArenaPlacement, PlaceError> {
    let len = ARENA_LEN as u64;
    if !at.is_multiple_of(4096) || at.checked_add(len).is_none() {
        return Err(PlaceError {
            step: PlaceStep::Address,
            mapping: ArenaMapping::Absent,
            error: InjectError {
                refusal: Refuse::MappingPolicy {
                    operation: "arena address not page-aligned or out of range",
                    errno: 0,
                },
                restored: true,
                syscall_may_have_run: false,
                consumed: None,
            },
        });
    }
    // A refusal of a call's result: the call ran and the site and
    // registers were restored.
    let ran = |step: PlaceStep, mapping: ArenaMapping, refusal: Refuse| PlaceError {
        step,
        mapping,
        error: InjectError {
            refusal,
            restored: true,
            syscall_may_have_run: true,
            consumed: None,
        },
    };
    let rax = inject_through(
        r,
        site,
        libc::SYS_mmap as u64,
        [
            at,
            len,
            (libc::PROT_READ | libc::PROT_WRITE) as u64,
            (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE) as u64,
            u64::MAX,
            0,
        ],
    )
    .map_err(|error| PlaceError {
        step: PlaceStep::Mmap,
        mapping: if error.syscall_may_have_run {
            ArenaMapping::Unknown
        } else {
            ArenaMapping::Absent
        },
        error,
    })?;
    match syscall_errno(rax) {
        Some(libc::EEXIST) => {
            return Err(ran(
                PlaceStep::Mmap,
                ArenaMapping::Absent,
                Refuse::MappingPolicy {
                    operation: "arena address already mapped",
                    errno: libc::EEXIST,
                },
            ));
        }
        Some(errno) => {
            return Err(ran(
                PlaceStep::Mmap,
                ArenaMapping::Absent,
                Refuse::MappingPolicy {
                    operation: "arena mmap",
                    errno,
                },
            ));
        }
        None if rax != at => {
            return Err(ran(
                PlaceStep::Mmap,
                ArenaMapping::Mapped(rax),
                Refuse::MappingPolicy {
                    operation: "arena mmap did not map at the stated address",
                    errno: 0,
                },
            ));
        }
        None => {}
    }
    let rax = inject_through(
        r,
        site,
        libc::SYS_mprotect as u64,
        [
            at,
            CODE_CAP as u64,
            (libc::PROT_READ | libc::PROT_EXEC) as u64,
            0,
            0,
            0,
        ],
    )
    .map_err(|error| PlaceError {
        step: PlaceStep::Mprotect,
        mapping: ArenaMapping::Mapped(at),
        error,
    })?;
    if rax != 0 {
        return Err(ran(
            PlaceStep::Mprotect,
            ArenaMapping::Mapped(at),
            Refuse::MappingPolicy {
                operation: "arena mprotect code RX",
                errno: syscall_errno(rax).unwrap_or(0),
            },
        ));
    }
    // The checked constructor decides what a valid placement is; the
    // checks above make its refusal unreachable here.
    ArenaPlacement::new(at, CODE_CAP, at + CODE_CAP as u64, ARENA_LEN - CODE_CAP)
        .map_err(|refusal| ran(PlaceStep::Placement, ArenaMapping::Mapped(at), refusal))
}

#[cfg(test)]
mod tests {
    //! The injection's refusals, arguments, stop acceptance and restore,
    //! over a scripted tracee that refuses every request and a scripted
    //! fake of the injection's own requests (#3, #4, #5, #5b, #5d, #5i,
    //! #5k, #5m); `place_arena`
    //! over the same fake (#5g, #5h); `ArenaPlacement::verify` over a
    //! fixed `maps` text (#5e, #5f); and, moved from `attach` with
    //! unchanged bodies, `syscall_errno` at its boundaries. (The
    //! `ArenaPlacement` layout cases stay in `attach::tests`.) Nothing is
    //! spawned, traced or signalled, and no `/proc` file is opened.

    use super::*;

    use std::cell::{Cell, RefCell};

    use crate::tracee::ScriptedTracee;

    #[test]
    fn errno_zero_is_success() {
        assert_eq!(syscall_errno(0), None);
    }

    #[test]
    fn errno_minus_one_is_eperm() {
        assert_eq!(syscall_errno(-1_i64 as u64), Some(1));
    }

    #[test]
    fn errno_minus_4095_is_the_last_errno() {
        assert_eq!(syscall_errno(-4095_i64 as u64), Some(4095));
    }

    #[test]
    fn errno_minus_4096_is_not_an_errno() {
        assert_eq!(syscall_errno(-4096_i64 as u64), None);
    }

    #[test]
    fn errno_large_pointer_is_not_an_errno() {
        assert_eq!(syscall_errno(0x7fff_ffff_f000), None);
        assert_eq!(syscall_errno(0x7f12_3456_7000), None);
    }

    /// The injection tests' patch site.
    const SITE: u64 = 0x0040_1000;
    /// The 3 bytes at the site before any patch.
    const ORIG: [u8; 3] = [0x48, 0x89, 0xc7];

    fn regs_at(rip: u64, orig_rax: u64) -> libc::user_regs_struct {
        // SAFETY: user_regs_struct holds only integers, so all-zero is valid.
        let mut regs: libc::user_regs_struct = unsafe { core::mem::zeroed() };
        regs.rip = rip;
        regs.orig_rax = orig_rax;
        regs
    }

    /// The site, saved at a stop whose `orig_rax` is `orig_rax`
    /// (`u64::MAX`, that is -1, for a signal-delivery stop).
    fn site(orig_rax: u64) -> PatchSite {
        PatchSite {
            rip: SITE,
            orig: ORIG,
            regs: regs_at(SITE, orig_rax),
        }
    }

    fn signal_info(signo: i32) -> libc::siginfo_t {
        // SAFETY: siginfo_t holds only integers, so all-zero is valid.
        let mut info: libc::siginfo_t = unsafe { core::mem::zeroed() };
        info.si_signo = signo;
        info
    }

    /// The raw wait status of a stop by signal `sig`.
    fn stopped_by(sig: i32) -> i32 {
        (sig << 8) | 0x7f
    }

    /// A scripted thread for one or more injections. It records every
    /// request by name, in order, and every register set written. Its
    /// site memory holds `ORIG` until patched, and patch number
    /// `fail_patch` (counted from 0, across injections) fails with EIO.
    /// Each stop has the raw status `stop` and RIP `stop_rip`; its RAX
    /// is the next value scripted by `with_results`, then `stop_rax`;
    /// its siginfo names the stop's signal. The wait and the register
    /// read fail only when `with_wait_error` or `with_regs_error` says
    /// so; register write number n (counted from 0) fails only when
    /// `with_put_error` names it; the site read-back fails, or returns
    /// bytes other than the site's, only when `with_read_error` or
    /// `with_read_corrupt` says so. Every other request succeeds.
    struct Script {
        requests: RefCell<Vec<&'static str>>,
        put: RefCell<Vec<libc::user_regs_struct>>,
        code: RefCell<[u8; 3]>,
        patches: Cell<usize>,
        fail_patch: Option<usize>,
        stop: i32,
        stop_rip: u64,
        stop_rax: u64,
        results: RefCell<Vec<u64>>,
        wait_errno: Option<i32>,
        regs_errno: Option<i32>,
        puts: Cell<usize>,
        fail_put: Option<(usize, i32)>,
        read_errno: Option<i32>,
        read_corrupt: bool,
    }

    impl Script {
        fn new(stop: i32, stop_rip: u64, stop_rax: u64, fail_patch: Option<usize>) -> Script {
            Script {
                requests: RefCell::new(Vec::new()),
                put: RefCell::new(Vec::new()),
                code: RefCell::new(ORIG),
                patches: Cell::new(0),
                fail_patch,
                stop,
                stop_rip,
                stop_rax,
                results: RefCell::new(Vec::new()),
                wait_errno: None,
                regs_errno: None,
                puts: Cell::new(0),
                fail_put: None,
                read_errno: None,
                read_corrupt: false,
            }
        }

        /// The RAX values of the next stops, in order.
        fn with_results(self, results: &[u64]) -> Script {
            *self.results.borrow_mut() = results.to_vec();
            self
        }

        /// Every wait fails with `errno`.
        fn with_wait_error(self, errno: i32) -> Script {
            Script {
                wait_errno: Some(errno),
                ..self
            }
        }

        /// Every register read fails with `errno`.
        fn with_regs_error(self, errno: i32) -> Script {
            Script {
                regs_errno: Some(errno),
                ..self
            }
        }

        /// Register write number `n` (from 0) fails with `errno`.
        fn with_put_error(self, n: usize, errno: i32) -> Script {
            Script {
                fail_put: Some((n, errno)),
                ..self
            }
        }

        /// Every site read-back fails with `errno`.
        fn with_read_error(self, errno: i32) -> Script {
            Script {
                read_errno: Some(errno),
                ..self
            }
        }

        /// Every site read-back returns bytes other than the site's.
        fn with_read_corrupt(self) -> Script {
            Script {
                read_corrupt: true,
                ..self
            }
        }

        fn record(&self, request: &'static str) {
            self.requests.borrow_mut().push(request);
        }
    }

    impl InjectRequests for Script {
        fn regs(&self) -> Result<libc::user_regs_struct, Errno> {
            self.record("regs");
            if let Some(errno) = self.regs_errno {
                return Err(Errno(errno));
            }
            let mut regs = regs_at(self.stop_rip, u64::MAX);
            let mut results = self.results.borrow_mut();
            regs.rax = if results.is_empty() {
                self.stop_rax
            } else {
                results.remove(0)
            };
            Ok(regs)
        }
        fn put_regs(&self, regs: &libc::user_regs_struct) -> Result<(), Errno> {
            self.record("put_regs");
            let n = self.puts.get();
            self.puts.set(n + 1);
            if let Some((fail, errno)) = self.fail_put
                && fail == n
            {
                return Err(Errno(errno));
            }
            self.put.borrow_mut().push(*regs);
            Ok(())
        }
        fn read(&self, addr: u64, buf: &mut [u8]) -> Result<(), Errno> {
            self.record("read");
            if let Some(errno) = self.read_errno {
                return Err(Errno(errno));
            }
            if addr != SITE || buf.len() != 3 {
                return Err(Errno(libc::EFAULT));
            }
            buf.copy_from_slice(&*self.code.borrow());
            if self.read_corrupt {
                buf[0] ^= 0xff;
            }
            Ok(())
        }
        fn patch(&self, addr: u64, bytes: &[u8]) -> Result<(), Errno> {
            self.record("patch");
            let n = self.patches.get();
            self.patches.set(n + 1);
            if self.fail_patch == Some(n) || addr != SITE || bytes.len() != 3 {
                return Err(Errno(libc::EIO));
            }
            self.code.borrow_mut().copy_from_slice(bytes);
            Ok(())
        }
        fn siginfo(&self) -> Result<libc::siginfo_t, Errno> {
            self.record("siginfo");
            Ok(signal_info((self.stop >> 8) & 0x7f))
        }
        fn resume(&self) -> Result<(), Errno> {
            self.record("resume");
            Ok(())
        }
        fn next_stop(&self) -> Result<i32, Errno> {
            self.record("next_stop");
            match self.wait_errno {
                Some(errno) => Err(Errno(errno)),
                None => Ok(self.stop),
            }
        }
    }

    /// #3: at a syscall stop (the saved `orig_rax` is a syscall number,
    /// not -1) the injection refuses before any request of the thread:
    /// no `write_code` and no `set_regs`. `mmap` is in the closed set,
    /// so the refusal is the syscall-stop one, not the closed-set one.
    #[test]
    fn inject_refuses_at_a_syscall_stop_without_writing() {
        let tracee = ScriptedTracee::refusing(libc::ENOSYS);
        assert_eq!(
            inject_syscall(
                &tracee,
                &site(libc::SYS_nanosleep as u64),
                libc::SYS_mmap as u64,
                [0; 6]
            ),
            Err(InjectError {
                refusal: Refuse::RemoteSubstrate {
                    operation: "inject from a syscall stop",
                    errno: 0,
                },
                restored: true,
                syscall_may_have_run: false,
                consumed: None,
            }),
            "ASSERT[#3:refusal] an injection from a syscall stop must refuse by that name, \
             restored and not run"
        );
        assert_eq!(
            *tracee.requests.borrow(),
            Vec::<&'static str>::new(),
            "ASSERT[#3:untouched] it must make no request of the tracee: no write_code, no set_regs"
        );
    }

    /// #4: a failed restore write is reported as `restored: false`.
    /// First a tracee that refuses every request (ENOSYS): the
    /// patch write fails, the restore is still attempted (a failed
    /// write may leave a prefix), and its write fails too. That is the
    /// script #5c drives through the attach adapter. Then a script in
    /// which the call completes at its `int3` and only the restore
    /// write fails.
    #[test]
    fn inject_reports_unrestored_when_the_restore_write_fails() {
        let tracee = ScriptedTracee::refusing(libc::ENOSYS);
        assert_eq!(
            inject_syscall(&tracee, &site(u64::MAX), libc::SYS_mmap as u64, [0; 6]),
            Err(InjectError {
                refusal: Refuse::RemoteSubstrate {
                    operation: "inject: write syscall; int3",
                    errno: libc::ENOSYS,
                },
                restored: false,
                syscall_may_have_run: false,
                consumed: None,
            }),
            "ASSERT[#4:unrestored] a failed restore write must give restored: false"
        );
        assert_eq!(
            *tracee.requests.borrow(),
            ["write_code", "write_code", "set_regs"],
            "ASSERT[#4:restore-attempted] after the failed patch write, the restore must write \
             the saved bytes and restore the saved registers"
        );
        let script = Script::new(
            stopped_by(libc::SIGTRAP),
            SITE + 3,
            0x7000_0000_0000,
            Some(1),
        );
        assert_eq!(
            inject_through(&script, &site(u64::MAX), libc::SYS_mmap as u64, [0; 6]),
            Err(InjectError {
                refusal: Refuse::RemoteSubstrate {
                    operation: "inject: restore the site bytes",
                    errno: libc::EIO,
                },
                restored: false,
                syscall_may_have_run: true,
                consumed: None,
            }),
            "ASSERT[#4:unrestored-after-run] a failed restore write after the call ran must give \
             restored: false and syscall_may_have_run: true"
        );
        assert_eq!(
            *script.requests.borrow(),
            [
                "patch",
                "put_regs",
                "resume",
                "next_stop",
                "regs",
                "patch",
                "put_regs"
            ],
            "ASSERT[#4:requests] the restore must still restore the saved registers"
        );
    }

    /// #5: scripted wrong stops (SIGUSR1) at RIP = the site, at the
    /// site + 2 and at another address give `syscall_may_have_run`
    /// false, true and true; each hands the stop back in `consumed`,
    /// with its siginfo, and restores the site.
    #[test]
    fn inject_classifies_whether_the_syscall_may_have_run() {
        let signal = stopped_by(libc::SIGUSR1);
        for (rip, may_have_run) in [(SITE, false), (SITE + 2, true), (0x0012_3000, true)] {
            let script = Script::new(signal, rip, 0, None);
            assert_eq!(
                inject_through(&script, &site(u64::MAX), libc::SYS_mmap as u64, [0; 6]),
                Err(InjectError {
                    refusal: Refuse::RemoteSubstrate {
                        operation: "inject: the stop after the syscall is not SIGTRAP",
                        errno: 0,
                    },
                    restored: true,
                    syscall_may_have_run: may_have_run,
                    consumed: Some(ConsumedStop {
                        status: signal,
                        siginfo: Some(signal_info(libc::SIGUSR1)),
                    }),
                }),
                "ASSERT[#5:may-have-run] a wrong stop at RIP {rip:#x} must give \
                 syscall_may_have_run {may_have_run}, with the stop consumed and the site restored"
            );
            assert_eq!(
                *script.requests.borrow(),
                [
                    "patch",
                    "put_regs",
                    "resume",
                    "next_stop",
                    "regs",
                    "siginfo",
                    "patch",
                    "read",
                    "put_regs"
                ],
                "ASSERT[#5:restore] a wrong stop at RIP {rip:#x} must be read, then the site \
                 bytes written back, read back, and the registers restored"
            );
        }
    }

    /// #5b: the closed set is exactly `mmap`, `mprotect` and
    /// `rt_sigaction`, and every number outside it refuses by name,
    /// restored and not run, before any request of the thread.
    #[test]
    fn inject_refuses_a_syscall_outside_the_closed_set_without_writing() {
        assert_eq!(
            INJECTABLE,
            [
                libc::SYS_mmap as u64,
                libc::SYS_mprotect as u64,
                libc::SYS_rt_sigaction as u64,
            ],
            "ASSERT[#5b:set] the closed set must be exactly mmap, mprotect and rt_sigaction"
        );
        let tracee = ScriptedTracee::refusing(libc::ENOSYS);
        // The last three are raw x86-64 numbers: the thread-directed
        // kill (200), the thread-group-directed kill (234) and the
        // pidfd signal call (424). Their libc names hold source guard
        // tokens, and this file is scanned whole.
        for nr in [
            libc::SYS_kill as u64,
            libc::SYS_ptrace as u64,
            libc::SYS_exit as u64,
            libc::SYS_exit_group as u64,
            libc::SYS_wait4 as u64,
            libc::SYS_waitid as u64,
            libc::SYS_rt_sigqueueinfo as u64,
            libc::SYS_rt_tgsigqueueinfo as u64,
            200,
            234,
            424,
        ] {
            assert_eq!(
                inject_syscall(&tracee, &site(u64::MAX), nr, [0; 6]),
                Err(InjectError {
                    refusal: Refuse::RemoteSubstrate {
                        operation: "inject: syscall number outside the closed set",
                        errno: 0,
                    },
                    restored: true,
                    syscall_may_have_run: false,
                    consumed: None,
                }),
                "ASSERT[#5b:refused] syscall {nr} must refuse as outside the closed set"
            );
        }
        assert_eq!(
            *tracee.requests.borrow(),
            Vec::<&'static str>::new(),
            "ASSERT[#5b:untouched] no refused number may make any request of the tracee"
        );
    }

    /// Every field of a register set, in `user_regs_struct` order, for
    /// an exact comparison: the libc crate gives it no equality here.
    fn key(r: &libc::user_regs_struct) -> [u64; 27] {
        [
            r.r15, r.r14, r.r13, r.r12, r.rbp, r.rbx, r.r11, r.r10, r.r9, r.r8, r.rax, r.rcx,
            r.rdx, r.rsi, r.rdi, r.orig_rax, r.rip, r.cs, r.eflags, r.rsp, r.ss, r.fs_base,
            r.gs_base, r.ds, r.es, r.fs, r.gs,
        ]
    }

    /// #5d: a successful injection writes exactly the requested call
    /// (RAX the number, RDI, RSI, RDX, R10, R8 and R9 the arguments, RIP
    /// the site, the rest the saved set), and then restores the saved
    /// registers exactly. Every saved register holds its own value, and
    /// the saved RIP is not the site's, so a swapped, dropped or
    /// misplaced register shows.
    #[test]
    fn inject_sets_the_arguments_and_restores_the_saved_registers() {
        let script = Script::new(stopped_by(libc::SIGTRAP), SITE + 3, 0x1234, None);
        let mut regs = regs_at(0x0099_0000, u64::MAX);
        (regs.r15, regs.r14, regs.r13, regs.r12) = (1, 2, 3, 4);
        (regs.rbp, regs.rbx, regs.r11, regs.r10) = (5, 6, 7, 8);
        (regs.r9, regs.r8, regs.rax, regs.rcx) = (9, 10, 11, 12);
        (regs.rdx, regs.rsi, regs.rdi, regs.cs) = (13, 14, 15, 16);
        (regs.eflags, regs.rsp, regs.ss, regs.fs_base) = (17, 18, 19, 20);
        (regs.gs_base, regs.ds, regs.es, regs.fs, regs.gs) = (21, 22, 23, 24, 25);
        let saved = PatchSite {
            rip: SITE,
            orig: ORIG,
            regs,
        };
        let args = [111, 222, 333, 444, 555, 666];
        assert_eq!(
            inject_through(&script, &saved, libc::SYS_mprotect as u64, args),
            Ok(0x1234),
            "ASSERT[#5d:result] the call's RAX must come back unchanged"
        );
        let put = script.put.borrow();
        let mut want = saved.regs;
        want.rax = libc::SYS_mprotect as u64;
        (want.rdi, want.rsi, want.rdx) = (111, 222, 333);
        (want.r10, want.r8, want.r9) = (444, 555, 666);
        want.rip = SITE;
        assert_eq!(
            put.first().map(key),
            Some(key(&want)),
            "ASSERT[#5d:arguments] the injected registers must be exactly the call"
        );
        assert!(
            put.len() == 2 && put.last().map(key) == Some(key(&saved.regs)),
            "ASSERT[#5d:restored] the saved registers must be restored exactly, last: {:?}",
            put.iter().map(key).collect::<Vec<_>>()
        );
    }

    /// #5i: only the injection's own stop is its result: SIGTRAP, with
    /// no ptrace event, at RIP = the site + 3. A SIGTRAP at another
    /// RIP, a SIGTRAP event stop, or a failed register read there is a
    /// wrong stop, consumed and restored, the call possibly run; a
    /// failed wait may have run the call and still restores the site.
    #[test]
    fn inject_accepts_only_its_own_trap_stop() {
        let trap = stopped_by(libc::SIGTRAP);
        let wrong = |operation: &'static str, errno: i32, status: i32| InjectError {
            refusal: substrate(operation, errno),
            restored: true,
            syscall_may_have_run: true,
            consumed: Some(ConsumedStop {
                status,
                siginfo: Some(signal_info(libc::SIGTRAP)),
            }),
        };
        let rip_refusal = "inject: the stop RIP is not the site + 3";
        for rip in [SITE + 2, SITE + 4, 0x0012_3000] {
            let script = Script::new(trap, rip, 0, None);
            assert_eq!(
                inject_through(&script, &site(u64::MAX), libc::SYS_mmap as u64, [0; 6]),
                Err(wrong(rip_refusal, 0, trap)),
                "ASSERT[#5i:rip] a SIGTRAP at RIP {rip:#x} must refuse by name, consumed"
            );
        }
        let event = ((libc::SIGTRAP | (libc::PTRACE_EVENT_EXEC << 8)) << 8) | 0x7f;
        let script = Script::new(event, SITE + 3, 0, None);
        assert_eq!(
            inject_through(&script, &site(u64::MAX), libc::SYS_mmap as u64, [0; 6]),
            Err(wrong(
                "inject: the stop after the syscall is a ptrace event stop",
                0,
                event
            )),
            "ASSERT[#5i:event] a SIGTRAP event stop at the site + 3 must refuse by name"
        );
        let script = Script::new(trap, SITE + 3, 0, None).with_regs_error(libc::ESRCH);
        assert_eq!(
            inject_through(&script, &site(u64::MAX), libc::SYS_mmap as u64, [0; 6]),
            Err(wrong(
                "inject: PTRACE_GETREGS after the syscall",
                libc::ESRCH,
                trap
            )),
            "ASSERT[#5i:getregs] a failed register read at the stop must refuse with its errno"
        );
        let script = Script::new(trap, SITE + 3, 0, None).with_wait_error(libc::ECHILD);
        assert_eq!(
            inject_through(&script, &site(u64::MAX), libc::SYS_mmap as u64, [0; 6]),
            Err(InjectError {
                refusal: substrate("inject: wait for the stop after the syscall", libc::ECHILD),
                restored: true,
                syscall_may_have_run: true,
                consumed: None,
            }),
            "ASSERT[#5i:wait] a failed wait must refuse with its errno, the call possibly run"
        );
        assert_eq!(
            *script.requests.borrow(),
            [
                "patch",
                "put_regs",
                "resume",
                "next_stop",
                "patch",
                "read",
                "put_regs"
            ],
            "ASSERT[#5i:restore] after a failed wait the site must still be restored"
        );
    }

    /// #5m: after a completed call (its own trap at the site + 3), each
    /// restore failure is reported by its own name, `restored: false`
    /// and the call possibly run: the saved registers not restored; the
    /// site read-back failing; the read-back differing from the saved
    /// bytes. The registers are restored even when the bytes failed,
    /// and the first failure is the one named.
    #[test]
    fn inject_reports_each_restore_failure_after_a_completed_call() {
        let trap = stopped_by(libc::SIGTRAP);
        let unrestored = |operation: &'static str, errno: i32| InjectError {
            refusal: substrate(operation, errno),
            restored: false,
            syscall_may_have_run: true,
            consumed: None,
        };
        let completed = || Script::new(trap, SITE + 3, 0x77, None);
        // Register write 0 is the injected set; write 1 is the restore.
        let script = completed().with_put_error(1, libc::EIO);
        assert_eq!(
            inject_through(&script, &site(u64::MAX), libc::SYS_mmap as u64, [0; 6]),
            Err(unrestored("inject: restore the saved registers", libc::EIO)),
            "ASSERT[#5m:regs] a failed register restore must refuse by name, unrestored"
        );
        let script = completed().with_read_error(libc::EIO);
        assert_eq!(
            inject_through(&script, &site(u64::MAX), libc::SYS_mmap as u64, [0; 6]),
            Err(unrestored("inject: read back the site bytes", libc::EIO)),
            "ASSERT[#5m:readback] a failed read-back must refuse by name, unrestored"
        );
        assert_eq!(
            script.requests.borrow().last(),
            Some(&"put_regs"),
            "ASSERT[#5m:attempted] the registers must be restored even after the bytes failed"
        );
        let script = completed().with_read_corrupt();
        assert_eq!(
            inject_through(&script, &site(u64::MAX), libc::SYS_mmap as u64, [0; 6]),
            Err(unrestored("inject: the restored site bytes differ", 0)),
            "ASSERT[#5m:differ] a read-back that differs must refuse by name, unrestored"
        );
    }

    /// #5k: the closed set is closed by operation too: an `mmap` with
    /// `MAP_FIXED` in its flags (alone or beside `MAP_FIXED_NOREPLACE`)
    /// and an `rt_sigaction` with a new action refuse by name, restored
    /// and not run, before any request; the attach driver's query (a
    /// null new action) and `place_arena`'s `mmap` proceed.
    #[test]
    fn inject_refuses_an_operation_outside_the_closed_set_without_writing() {
        let tracee = ScriptedTracee::refusing(libc::ENOSYS);
        let anonymous = (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64;
        for (call, nr, args) in [
            (
                "mmap MAP_FIXED",
                libc::SYS_mmap as u64,
                [
                    0x1000,
                    0x1000,
                    3,
                    anonymous | libc::MAP_FIXED as u64,
                    u64::MAX,
                    0,
                ],
            ),
            (
                "mmap MAP_FIXED beside MAP_FIXED_NOREPLACE",
                libc::SYS_mmap as u64,
                [
                    0x1000,
                    0x1000,
                    3,
                    anonymous | (libc::MAP_FIXED | libc::MAP_FIXED_NOREPLACE) as u64,
                    u64::MAX,
                    0,
                ],
            ),
            (
                "rt_sigaction with a new action",
                libc::SYS_rt_sigaction as u64,
                [libc::SIGSEGV as u64, 0x5000, 0, 8, 0, 0],
            ),
        ] {
            assert_eq!(
                inject_syscall(&tracee, &site(u64::MAX), nr, args),
                Err(InjectError {
                    refusal: substrate("inject: operation outside the closed set", 0),
                    restored: true,
                    syscall_may_have_run: false,
                    consumed: None,
                }),
                "ASSERT[#5k:refused] {call} must refuse as outside the closed set"
            );
        }
        assert_eq!(
            *tracee.requests.borrow(),
            Vec::<&'static str>::new(),
            "ASSERT[#5k:untouched] no refused operation may make any request of the tracee"
        );
        for (call, nr, args) in [
            (
                "rt_sigaction query",
                libc::SYS_rt_sigaction as u64,
                [libc::SIGSEGV as u64, 0, 0x5000, 8, 0, 0],
            ),
            (
                "mmap MAP_FIXED_NOREPLACE",
                libc::SYS_mmap as u64,
                [
                    0x1000,
                    0x1000,
                    3,
                    anonymous | libc::MAP_FIXED_NOREPLACE as u64,
                    u64::MAX,
                    0,
                ],
            ),
        ] {
            let script = Script::new(stopped_by(libc::SIGTRAP), SITE + 3, 0, None);
            assert_eq!(
                inject_through(&script, &site(u64::MAX), nr, args),
                Ok(0),
                "ASSERT[#5k:allowed] a {call} must be injected"
            );
        }
    }

    /// A `/proc` reader that returns one fixed `maps` text.
    struct MapsText(String);

    impl ProcReader for MapsText {
        fn maps(&self, _pid: i32) -> Result<String, Errno> {
            Ok(self.0.clone())
        }
        fn tasks(&self, _pid: i32) -> Result<Vec<i32>, Errno> {
            Err(Errno(libc::ENOSYS))
        }
        fn task_stat(&self, _pid: i32, _tid: i32) -> Result<String, Errno> {
            Err(Errno(libc::ENOSYS))
        }
        fn task_status(&self, _pid: i32, _tid: i32) -> Result<String, Errno> {
            Err(Errno(libc::ENOSYS))
        }
    }

    const ARENA_AT: u64 = 0x7000_0000_0000;

    /// The placement `place_arena` returns at `ARENA_AT`, with the data
    /// extent `data_len`.
    fn arena(data_len: usize) -> ArenaPlacement {
        ArenaPlacement::new(ARENA_AT, CODE_CAP, ARENA_AT + CODE_CAP as u64, data_len)
            .expect("a valid test placement")
    }

    /// One maps line for an anonymous private mapping, `perms` and its
    /// tail (offset, device, inode and path) given.
    fn vma(start: u64, end: u64, perms: &str, tail: &str) -> String {
        format!("{start:x}-{end:x} {perms} {tail}\n")
    }

    const ANON: &str = "00000000 00:00 0";

    /// #5e: `verify` accepts an arena backed by one private anonymous
    /// mapping of the right permissions over each range: the exact
    /// layout; a data extent that is not a page multiple, whose mapping
    /// Linux rounds up to the page; and code and data mappings that
    /// Linux merged with compatible neighbours.
    #[test]
    fn verify_accepts_a_backed_arena_including_an_unrounded_data_extent() {
        let code_end = ARENA_AT + CODE_CAP as u64;
        let data_end = ARENA_AT + ARENA_LEN as u64;
        let exact = format!(
            "{}{}",
            vma(ARENA_AT, code_end, "r-xp", ANON),
            vma(code_end, data_end, "rw-p", ANON)
        );
        let full = arena(ARENA_LEN - CODE_CAP);
        let unrounded = arena(core::mem::size_of::<crate::state::JitData>());
        assert_eq!(
            full.verify(&MapsText(exact.clone()), 1),
            Ok(()),
            "ASSERT[#5e:exact] the exact arena must verify"
        );
        assert_eq!(
            unrounded.verify(&MapsText(exact), 1),
            Ok(()),
            "ASSERT[#5e:unrounded] a data extent the page-rounded mapping covers must verify"
        );
        let merged = format!(
            "{}{}",
            vma(ARENA_AT - 0x1000, code_end, "r-xp", ANON),
            vma(code_end, data_end + 0x1000, "rw-p", ANON)
        );
        assert_eq!(
            full.verify(&MapsText(merged), 1),
            Ok(()),
            "ASSERT[#5e:merged] code and data mappings merged with compatible neighbours must verify"
        );
    }

    /// #5f: `verify` refuses by name a range that no mapping backs, that
    /// two mappings split, that a mapping only partly covers, or whose
    /// one mapping has the wrong permissions, is file-backed or shared:
    /// for the data part, and for the code part a missing, foreign-split
    /// or writable mapping. A malformed maps line refuses with the
    /// parser's own name.
    #[test]
    fn verify_refuses_a_missing_split_partial_or_foreign_mapping() {
        let code_end = ARENA_AT + CODE_CAP as u64;
        let data_end = ARENA_AT + ARENA_LEN as u64;
        let code = vma(ARENA_AT, code_end, "r-xp", ANON);
        let full = arena(ARENA_LEN - CODE_CAP);
        let data = |text: String| full.verify(&MapsText(format!("{code}{text}")), 1);
        let changed = Err(Refuse::MappingPolicy {
            operation: "arena changed: data",
            errno: 0,
        });
        let mid = code_end + 0x1000;
        for (case, maps) in [
            ("missing", String::new()),
            (
                "split",
                format!(
                    "{}{}",
                    vma(code_end, mid, "rw-p", ANON),
                    vma(mid, data_end, "rw-p", ANON)
                ),
            ),
            ("partial", vma(code_end, data_end - 0x1000, "rw-p", ANON)),
            ("read-only", vma(code_end, data_end, "r--p", ANON)),
            ("executable", vma(code_end, data_end, "rwxp", ANON)),
            (
                "file",
                vma(code_end, data_end, "rw-p", "00000000 00:20 4242 /x"),
            ),
            ("shared", vma(code_end, data_end, "rw-s", ANON)),
        ] {
            assert_eq!(
                data(maps),
                changed,
                "ASSERT[#5f:refused] a {case} data mapping must refuse by name"
            );
        }
        let rw_data = vma(code_end, data_end, "rw-p", ANON);
        let edge = code_end - 0x1000;
        for (case, code) in [
            ("missing", String::new()),
            (
                "foreign",
                format!(
                    "{}{}",
                    vma(ARENA_AT, edge, "r-xp", ANON),
                    vma(edge, code_end, "r-xp", "00000000 00:20 4242 /x")
                ),
            ),
            ("writable", vma(ARENA_AT, code_end, "rwxp", ANON)),
        ] {
            assert_eq!(
                full.verify(&MapsText(format!("{code}{rw_data}")), 1),
                Err(Refuse::MappingPolicy {
                    operation: "arena changed: code",
                    errno: 0,
                }),
                "ASSERT[#5f:code] a {case} code mapping must refuse by name"
            );
        }
        assert_eq!(
            full.verify(&MapsText(format!("{code}{rw_data}garbage\n")), 1),
            Err(Refuse::RemoteSubstrate {
                operation: "procfs maps: short line",
                errno: 0,
            }),
            "ASSERT[#5f:malformed] a malformed maps line must refuse with the parser's name"
        );
    }

    /// The script for `place_arena`: each injection stops at its own
    /// `int3` with the next of `results` in RAX.
    fn placing(results: &[u64], fail_patch: Option<usize>) -> Script {
        Script::new(stopped_by(libc::SIGTRAP), SITE + 3, 0, fail_patch).with_results(results)
    }

    /// The raw RAX of a call that failed with `errno`.
    fn failed(errno: i32) -> u64 {
        (-(errno as i64)) as u64
    }

    /// #5g: `place_arena` maps `ARENA_LEN` bytes read-write, private,
    /// anonymous and never replacing, at the stated address; then turns
    /// exactly the code part read-execute; restores the saved registers
    /// after each call; and returns the full layout at that address.
    #[test]
    fn place_arena_maps_and_protects_with_the_exact_arguments() {
        let script = placing(&[ARENA_AT, 0], None);
        let saved = site(u64::MAX);
        assert_eq!(
            place_through(&script, &saved, ARENA_AT),
            Ok(arena(ARENA_LEN - CODE_CAP)),
            "ASSERT[#5g:placement] a placed arena must be the full layout at the stated address"
        );
        let call = |nr: u64, args: [u64; 6]| {
            let mut want = saved.regs;
            want.rax = nr;
            (want.rdi, want.rsi, want.rdx) = (args[0], args[1], args[2]);
            (want.r10, want.r8, want.r9) = (args[3], args[4], args[5]);
            want.rip = SITE;
            key(&want)
        };
        let mmap = call(
            libc::SYS_mmap as u64,
            [
                ARENA_AT,
                ARENA_LEN as u64,
                (libc::PROT_READ | libc::PROT_WRITE) as u64,
                (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE) as u64,
                u64::MAX,
                0,
            ],
        );
        let mprotect = call(
            libc::SYS_mprotect as u64,
            [
                ARENA_AT,
                CODE_CAP as u64,
                (libc::PROT_READ | libc::PROT_EXEC) as u64,
                0,
                0,
                0,
            ],
        );
        let put: Vec<[u64; 27]> = script.put.borrow().iter().map(key).collect();
        assert_eq!(
            put,
            vec![mmap, key(&saved.regs), mprotect, key(&saved.regs)],
            "ASSERT[#5g:calls] the calls must be exactly the mmap then the mprotect, each \
             followed by the saved registers"
        );
    }

    /// #5h: a refused `place_arena` names its step and what it left
    /// mapped. A bad address refuses before any request. A refusal
    /// before or of the `mmap` leaves nothing mapped; one after the
    /// `mmap` succeeded, including a failure of the `mprotect` before
    /// its thread resumed (restored, not run), states the mapping that
    /// stays; a lost `mmap` result states that one may.
    #[test]
    fn place_arena_names_the_step_and_what_stays_mapped() {
        let policy =
            |operation: &'static str, errno: i32| Refuse::MappingPolicy { operation, errno };
        let refused = |step, mapping, refusal, syscall_may_have_run| PlaceError {
            step,
            mapping,
            error: InjectError {
                refusal,
                restored: true,
                syscall_may_have_run,
                consumed: None,
            },
        };
        let saved = site(u64::MAX);
        for at in [ARENA_AT + 1, !0xfff] {
            let script = placing(&[], None);
            assert_eq!(
                place_through(&script, &saved, at),
                Err(refused(
                    PlaceStep::Address,
                    ArenaMapping::Absent,
                    policy("arena address not page-aligned or out of range", 0),
                    false
                )),
                "ASSERT[#5h:address] the address {at:#x} must refuse by name, nothing mapped"
            );
            assert!(
                script.requests.borrow().is_empty(),
                "ASSERT[#5h:untouched] a bad address must make no request of the thread"
            );
        }
        let elsewhere = ARENA_AT + 0x10_0000;
        let write = substrate("inject: write syscall; int3", libc::EIO);
        for (case, results, fail_patch, want) in [
            (
                "mmap write",
                vec![],
                Some(0),
                refused(PlaceStep::Mmap, ArenaMapping::Absent, write.clone(), false),
            ),
            (
                "mmap EEXIST",
                vec![failed(libc::EEXIST)],
                None,
                refused(
                    PlaceStep::Mmap,
                    ArenaMapping::Absent,
                    policy("arena address already mapped", libc::EEXIST),
                    true,
                ),
            ),
            (
                "mmap errno",
                vec![failed(libc::ENOMEM)],
                None,
                refused(
                    PlaceStep::Mmap,
                    ArenaMapping::Absent,
                    policy("arena mmap", libc::ENOMEM),
                    true,
                ),
            ),
            (
                "mmap elsewhere",
                vec![elsewhere],
                None,
                refused(
                    PlaceStep::Mmap,
                    ArenaMapping::Mapped(elsewhere),
                    policy("arena mmap did not map at the stated address", 0),
                    true,
                ),
            ),
            (
                "mprotect write",
                vec![ARENA_AT],
                Some(2),
                refused(
                    PlaceStep::Mprotect,
                    ArenaMapping::Mapped(ARENA_AT),
                    write,
                    false,
                ),
            ),
            (
                "mprotect errno",
                vec![ARENA_AT, failed(libc::EACCES)],
                None,
                refused(
                    PlaceStep::Mprotect,
                    ArenaMapping::Mapped(ARENA_AT),
                    policy("arena mprotect code RX", libc::EACCES),
                    true,
                ),
            ),
        ] {
            let script = placing(&results, fail_patch);
            assert_eq!(
                place_through(&script, &saved, ARENA_AT),
                Err(want),
                "ASSERT[#5h:refused] the {case} refusal must name its step and mapping"
            );
        }
        let lost = Script::new(stopped_by(libc::SIGSEGV), SITE + 3, ARENA_AT, None);
        assert_eq!(
            place_through(&lost, &saved, ARENA_AT),
            Err(PlaceError {
                step: PlaceStep::Mmap,
                mapping: ArenaMapping::Unknown,
                error: InjectError {
                    refusal: substrate("inject: the stop after the syscall is not SIGTRAP", 0),
                    restored: true,
                    syscall_may_have_run: true,
                    consumed: Some(ConsumedStop {
                        status: stopped_by(libc::SIGSEGV),
                        siginfo: Some(signal_info(libc::SIGSEGV)),
                    }),
                },
            }),
            "ASSERT[#5h:unknown] a lost mmap result must state that a mapping may be there"
        );
    }
}
