/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! What the in-guest runtime keeps the guest from: the descriptors it owns
//! (the coordinator connection, the Tool's reserved output socket, each
//! thread's performance-counter descriptor and a copying vfork's completion
//! socket ends) and the process controls it relies on
//! (forking when the launcher forbids it, signal actions and alternate
//! stacks). To the guest the runtime's descriptors are not there: a guest
//! syscall that would reach one fails as Linux would fail it on a descriptor
//! the guest does not have (`close` included, with `EBADF`), a `close_range`
//! over one closes the rest of its range without touching it, and a guest
//! `dup2`, `dup3` or `F_DUPFD` that Linux would answer with one of their
//! numbers gets that number, the runtime moving its own descriptor elsewhere
//! first.
//!
//! The runtime's descriptors live at or above [`RUNTIME_FD_MIN`] (1025), or
//! just below a soft `RLIMIT_NOFILE` that leaves no number free there (see
//! [`runtime_fd_minimums`]), clear of the numbers a program allocates first,
//! so a guest's own descriptor numbers are the ones it would get without the
//! runtime. [`is_runtime_owned_fd`] answers for the complete set this process
//! holds, its native-exec leases included.

use std::io;
use std::sync::OnceLock;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicI32;
use std::sync::atomic::AtomicU32;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

use crate::arch::SYS_FORK;
use crate::arch::SYS_VFORK;
use crate::dispatch::is_fork_like;
use crate::guest::event::SyscallEvent;
use crate::guest::signal::signal_action_supported;
use crate::reserved_fds;
use crate::trap::raw_syscall6;

static COORDINATOR_FD: AtomicI32 = AtomicI32::new(-1);

#[cfg(any(
    feature = "exec-native-injection",
    feature = "loader-private-runtime",
    all(test, feature = "coordinator-rpc")
))]
pub(super) fn coordinator_fd() -> Option<libc::c_int> {
    let fd = COORDINATOR_FD.load(Ordering::Acquire);
    (fd >= 0).then_some(fd)
}

/// An output descriptor the in-guest Tool owns; see [`reserve_tool_output_fd`].
static TOOL_OUTPUT_FD: AtomicI32 = AtomicI32::new(-1);
/// The write end of the pipe that says this run has ended. Each process
/// keeps its own number: a fork inherits it, and a later move changes it
/// only in the process that moved.
static LIFECYCLE_PIPE_FD: AtomicI32 = AtomicI32::new(-1);

/// Takes the pipe's write end into the runtime's range, with plain
/// `F_DUPFD`, because it has to survive an exec. Where no number is free
/// it stays where it is and is protected there.
pub fn adopt_lifecycle_pipe(fd: libc::c_int) -> io::Result<()> {
    let mut moved = -1;
    for minimum in runtime_fd_minimums() {
        moved = crate::r#unsafe::duplicate_descriptor_above(fd, minimum);
        if moved >= 0 {
            break;
        }
    }
    // No free number keeps the old one. Anything else means the packet
    // named a descriptor that isn't open, and recording without a pipe
    // would tell the launcher a live run had ended.
    if moved < 0
        && !matches!(-moved, x if x == i64::from(libc::EMFILE) || x == i64::from(libc::EINVAL))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "lifecycle pipe descriptor isn't open",
        ));
    }
    let kept = if moved >= 0 { moved as i32 } else { fd };
    LIFECYCLE_PIPE_FD.store(kept, Ordering::Release);
    if kept != fd {
        crate::r#unsafe::close_descriptor(fd);
    }
    Ok(())
}
/// The lowest number a runtime descriptor takes where `RLIMIT_NOFILE` leaves
/// one free: the Tool output socket, the coordinator connection
/// ([`place_runtime_fd`]) and the performance counters
/// ([`record_runtime_fd`]). A program gets the lowest free number for its own
/// descriptors, so these stay out of its way unless it asks for this range.
pub const RUNTIME_FD_MIN: libc::c_int = 1025;
/// How many numbers just below the soft `RLIMIT_NOFILE` the runtime falls back
/// to when no number at or above [`RUNTIME_FD_MIN`] is free under that limit
/// (the common default soft limit is 1024), and the size of each lower block
/// it tries after that ([`runtime_fd_minimums`]). A process holds at most a few at
/// once (the coordinator connection, the Tool output socket, a counter, a fork
/// child's inherited copies until it closes them).
const RUNTIME_FD_RESERVE: libc::c_int = 8;

/// The minimums the runtime tries, in order, when it places or moves one of
/// its descriptors: [`RUNTIME_FD_MIN`]; then, when the soft `RLIMIT_NOFILE` is
/// below `RUNTIME_FD_MIN + RUNTIME_FD_RESERVE`, the top `RUNTIME_FD_RESERVE` (8)
/// numbers below that limit; then successively lower blocks of
/// `RUNTIME_FD_RESERVE` numbers, down to 3. `F_DUPFD` takes the lowest free
/// number at or above a minimum, so a descriptor lands in the highest block
/// with a free number: clear of a program's first descriptors (3, 4 and so on,
/// as without the runtime, whatever limit the process started with), and, when
/// the guest has taken the higher numbers, on any number it has not, which it
/// does not see either. The runtime changes no limit. The guest sees the
/// descriptors' numbers only by allocating up to them with calls that take
/// the lowest free number (a `dup2`, `dup3` or `F_DUPFD` that names one moves
/// the runtime's descriptor away first; see
/// [`protect_runtime_descriptors`]).
pub fn runtime_fd_minimums() -> impl Iterator<Item = libc::c_int> {
    let fallback = runtime_fd_fallback_floor();
    let start = fallback.unwrap_or(RUNTIME_FD_MIN);
    let lower = (1..)
        .map(move |block| start - block * RUNTIME_FD_RESERVE)
        .take_while(|&minimum| minimum > 3)
        .chain((start > 3).then_some(3));
    core::iter::once(RUNTIME_FD_MIN)
        .chain(fallback)
        .chain(lower)
}

/// The fallback band's lowest number; see [`runtime_fd_minimums`].
fn runtime_fd_fallback_floor() -> Option<libc::c_int> {
    let wanted = (RUNTIME_FD_MIN + RUNTIME_FD_RESERVE) as u64;
    soft_nofile_limit()
        .filter(|&soft| soft < wanted)
        .map(|soft| (soft as libc::c_int - RUNTIME_FD_RESERVE).max(3))
}

/// This process's soft `RLIMIT_NOFILE`, read with the runtime's own syscall,
/// or `None` when it cannot be read.
fn soft_nofile_limit() -> Option<u64> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let queried = unsafe {
        raw_syscall6(
            libc::SYS_prlimit64,
            [
                0,
                libc::RLIMIT_NOFILE as u64,
                0,
                (&raw mut limit) as u64,
                0,
                0,
            ],
        )
    };
    (queried == 0).then_some(limit.rlim_cur)
}

/// Duplicates `fd`, close-on-exec, to the lowest free number at the first of
/// [`runtime_fd_minimums`] that has one. Returns the new number, or the negated
/// errno of the last attempt.
pub(crate) fn dup_into_runtime_range(fd: libc::c_int) -> i64 {
    let mut result = -i64::from(libc::EINVAL);
    for minimum in runtime_fd_minimums() {
        result = unsafe {
            raw_syscall6(
                libc::SYS_fcntl,
                [
                    fd as u64,
                    libc::F_DUPFD_CLOEXEC as u64,
                    minimum as u64,
                    0,
                    0,
                    0,
                ],
            )
        };
        if result >= 0 {
            break;
        }
    }
    result
}
/// How many descriptors one process records beside the coordinator connection
/// and the Tool output socket: a performance counter per thread that has one
/// (an in-guest process runs one guest thread, and a fork child holds its
/// parent's counter only until it binds its own), and any old number a
/// placement could not close.
const RECORDED_FD_CAPACITY: usize = 8;
/// The descriptors the runtime owns beside the coordinator connection and the
/// Tool output socket, each with the process that recorded it, packed as
/// `pid << 32 | fd` (0 is a free slot; see [`record_runtime_fd`]). A fork
/// child starts with its parent's record, which matches the copies of those
/// descriptors it inherits, until [`close_inherited_runtime_fds`] closes them.
static RECORDED_FDS: [AtomicU64; RECORDED_FD_CAPACITY] =
    [const { AtomicU64::new(0) }; RECORDED_FD_CAPACITY];

fn recorded_slot(pid: libc::pid_t, fd: libc::c_int) -> u64 {
    (u64::from(pid as u32) << 32) | u64::from(fd as u32)
}

fn recorded_slot_fd(slot: u64) -> Option<libc::c_int> {
    (slot != 0).then_some(slot as u32 as libc::c_int)
}

pub(super) fn current_pid() -> libc::pid_t {
    unsafe { raw_syscall6(libc::SYS_getpid, [0; 6]) as libc::pid_t }
}
/// The message the runtime sends on the Tool output socket if it ever has to
/// give the socket up; see [`reserve_tool_output_fd`].
static TOOL_OUTPUT_RETIREMENT: OnceLock<&'static [u8]> = OnceLock::new();
static PROCESS_FORKS_ALLOWED: AtomicBool = AtomicBool::new(true);

/// Whether the guest may fork. Recorded once at installation from the
/// launcher's setting; [`protect_runtime_control`] refuses fork-like calls when
/// it is false.
pub fn set_process_forks_allowed(allowed: bool) {
    PROCESS_FORKS_ALLOWED.store(allowed, Ordering::Release);
}

/// Records `fd` as the coordinator connection, which the runtime then keeps
/// the guest away from (see [`protect_runtime_descriptors`]). Fails with
/// `AlreadyExists` if one is already recorded.
pub fn reserve_coordinator_fd(fd: libc::c_int) -> io::Result<()> {
    COORDINATOR_FD
        .compare_exchange(-1, fd, Ordering::AcqRel, Ordering::Acquire)
        .map(|_| ())
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "coordinator FD reserved twice",
            )
        })
}

/// Rebinds the protected coordinator descriptor after a fork child reconnects.
///
/// The recorded descriptor is process-local after fork, so this changes only the
/// child's protection slot; the parent's connection and descriptor are intact.
pub fn replace_coordinator_fd(old: libc::c_int, new: libc::c_int) -> io::Result<()> {
    COORDINATOR_FD
        .compare_exchange(old, new, Ordering::AcqRel, Ordering::Acquire)
        .map(|_| ())
        .map_err(|actual| {
            io::Error::other(format!(
                "coordinator FD changed concurrently: expected {old}, observed {actual}"
            ))
        })
}

/// Adds every signal to the calling thread's mask until the returned guard
/// drops, which restores the mask it found (the process ends with status 126
/// if that fails). Between the runtime's close of a number and its check of the
/// same number ([`record_if_open`]) no guest handler can then run and open a
/// descriptor of its own there, whichever signal and however it is sent. A
/// signal the guest left pending and blocked stays so. Fails when the mask
/// cannot be changed (a seccomp filter the guest installed can refuse it).
///
/// Code inside the window must make every syscall through the runtime's own
/// gate (`raw_syscall6`), never through libc, and must not execute CPUID or
/// RDTSC: a syscall from a patched or trapped site arrives as SIGSYS, and
/// while either instruction is subscribed it faults into SIGSEGV; the kernel
/// forces both, and a blocked forced signal takes its default action, killing
/// the process. This is the one deliberate exception to
/// [`crate::guest::signal::reserved_signal_mask`], which keeps those two
/// signals unblocked everywhere else; it holds because nothing in a window
/// raises either. The installer's placement is narrower: while its reporter
/// holds SIGSYS and never returns, `place_runtime_fd_reported` leaves that
/// one signal open so the reporter can name a trapped call.
pub fn block_all_signals() -> io::Result<crate::guest::support::SignalInstallGuard> {
    block_signals(!0)
}

/// Blocks signals for a vfork parent's wait, and says what that does
/// and doesn't protect.
///
/// Under the signal-delivery gate (`guest::runtime_mask`, on main) the
/// dispatch already runs under the gate's runtime mask, which blocks
/// every signal the runtime doesn't reserve, and the continuation's
/// completion installs the guest's saved mask only as it returns to
/// guest code. This therefore adds the runtime mask's bits and leaves
/// them in force, with no guard to drop: restoring anything here
/// would be the one way to let a guest signal into the rest of the
/// dispatch.
///
/// With the gate off there's no saved guest mask and no completion
/// that could install one, on the hook path or the trap path, so this
/// blocks every signal until the returned guard drops. That keeps a
/// caught signal's handler out of the wait itself, and no more. The
/// guard restores the mask it found while the dispatch is still
/// running, so a signal that arrived during the wait is delivered
/// then, nested in the runtime, exactly as one that arrives at any
/// other point of a gate-off dispatch is; a trapped call from that
/// handler can still force `SIGSYS` where `SIGSYS` is blocked. The
/// block isn't a fix for that exposure, and it doesn't widen it
/// either, since an unblocked wait would deliver the same handler
/// inside the wait instead. Closing it needs the gate's whole
/// protocol, or a return-to-guest mask on every dispatch path.
pub fn block_signals_for_vfork_wait() -> Option<crate::guest::support::SignalInstallGuard> {
    if crate::guest::runtime_mask::delivers_signals() {
        if let Ok(guard) = block_signals(crate::guest::runtime_mask::runtime_mask()) {
            core::mem::forget(guard);
        }
        None
    } else {
        block_all_signals().ok()
    }
}

fn block_signals(all: u64) -> io::Result<crate::guest::support::SignalInstallGuard> {
    let mut previous: u64 = 0;
    crate::guest::support::raw_zero_result(unsafe {
        raw_syscall6(
            libc::SYS_rt_sigprocmask,
            [
                libc::SIG_BLOCK as u64,
                (&raw const all) as u64,
                (&raw mut previous) as u64,
                core::mem::size_of::<u64>() as u64,
                0,
                0,
            ],
        )
    })?;
    Ok(crate::guest::support::SignalInstallGuard::restoring(
        previous,
    ))
}

/// Moves `fd`, a descriptor the runtime is about to own, to the first of
/// [`runtime_fd_minimums`] with a free number, close-on-exec, closes `fd`, and
/// returns the new number. When no number is free (the table is full up to
/// the limit), returns `fd` unchanged: the runtime still owns and protects it
/// there, and only the guest's own numbering differs.
///
/// When `fd` stays open after its close (a seccomp filter the guest installed
/// can report success without running it, or refuse it), the runtime records
/// that number too ([`record_runtime_fd`]), so both are protected and
/// reported. When the record is full that fails, and so does this: one close
/// of the moved number is attempted ([`place_runtime_fd_and`]), the old one
/// stays open (the filter keeps it so), and the caller must not let the guest
/// run on. Signals stay blocked throughout ([`block_all_signals`]).
///
/// The returned number is not protected until the caller records it, and a
/// signal held during the placement is delivered as this returns; use
/// [`place_runtime_fd_and`] to record it first. Installation's coordinator
/// connection is still recorded after its handshake (`tool_install`), so a
/// handler the guest installed before the runtime's constructor could reach it
/// in between; installation resets the guest's handlers shortly after.
pub fn place_runtime_fd(fd: libc::c_int) -> io::Result<libc::c_int> {
    place_runtime_fd_and(fd, |_| Ok(()))
}

/// [`place_runtime_fd`], then `record(placed)` before signals are unblocked,
/// so a handler of a signal held during the placement already finds the
/// number protected. `record` runs inside the window and follows
/// [`block_all_signals`]'s rule. When `record` returns `Err` it must leave
/// nothing recorded for `placed`, because this call then closes that number:
/// a record that published it would name a closed descriptor. `record` must
/// not close `placed` either; this call still owns it.
///
/// On `Err`, this call has attempted one close of the number derived from `fd`
/// that it still held, and returns the original error: of `fd` when the
/// descriptor was not moved (signals could not be blocked, or no number was
/// free), of the moved number when it was. Where signals were blocked, that
/// close runs before they are unblocked. Nothing queries, records or closes
/// the number afterwards, because once that close has run, another thread can
/// open a descriptor that takes the number. Linux releases the number even
/// when the close reports an I/O error or `EINTR`, so its result cannot say
/// whether that happened. So a seccomp filter that fakes that close (reports
/// success without running it) or refuses it leaves the number open and
/// unrecorded, and the caller must not let the guest run on after an `Err`.
/// Without such a filter, a caller that handed over its only descriptor
/// (`into_raw_fd`) has nothing to clean up.
///
/// No caller in this repository lets the guest run on. The coordinator
/// connection's per-thread and fork-child placements (guest/rpc.rs:663 and
/// :832) exit through `rpc_fatal` (:983). `CoordinatorRpc::connect` (:529)
/// returns the error (:539) to installation (guest/tool_install.rs:296), which
/// returns it from the public `install_tool_with` family and from
/// reverie-liteinst's `install_tool` family (tool_host.rs:186, :222, :256,
/// :300); the example preload exits on it (reverie-examples/src/lib.rs:286),
/// and the remaining callers here are tests. A caller outside this repository
/// that ignores the error from `CoordinatorRpc::connect` or `install_tool*`
/// could resume the guest with that number open and unrecorded. That needs a
/// filter installed before the placement that fakes or refuses the cleanup
/// close; without one, that close releases the number. Examples of how the
/// placement fails on that path, not a complete list: a filter refuses
/// `rt_sigprocmask` or `F_GETFD`; or a filter fakes or refuses the close of the
/// old number after the move while the record is full (`RECORDED_FD_CAPACITY`
/// numbers), so [`record_if_open`] fails with `OutOfMemory`. With no filter at
/// all, another thread can open a descriptor at the old number between the
/// move's close and that check, and a full record fails the placement the same
/// way. Installation with fixed syscall gates refuses an inherited filter
/// before it connects (guest/tool_install.rs:285-290); a direct caller of
/// `CoordinatorRpc::connect` gets no such check.
///
/// After a move `fd` was already closed; this call never attempts a second
/// close of that number, because another thread may have reopened it. A filter
/// that faked or refused that close keeps it open, and [`record_if_open`] has
/// then recorded it or failed this call.
pub fn place_runtime_fd_and(
    fd: libc::c_int,
    record: impl FnOnce(libc::c_int) -> io::Result<()>,
) -> io::Result<libc::c_int> {
    place_with(fd, block_all_signals, record)
}

/// [`place_runtime_fd_and`] with SIGSYS left open, for a caller that holds the
/// armed reporter: that handler never returns, so still no guest code runs.
#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
pub(crate) fn place_runtime_fd_reported(
    fd: libc::c_int,
    _armed: &crate::trap::inherited_filter::InstallReporter,
) -> io::Result<libc::c_int> {
    place_with(fd, || block_signals(!(1 << (libc::SIGSYS - 1))), |_| Ok(()))
}

fn place_with(
    fd: libc::c_int,
    block: impl FnOnce() -> io::Result<crate::guest::support::SignalInstallGuard>,
    record: impl FnOnce(libc::c_int) -> io::Result<()>,
) -> io::Result<libc::c_int> {
    // The one close attempt of a number this call still owns.
    let close = |number: libc::c_int| unsafe {
        raw_syscall6(libc::SYS_close, [number as u64, 0, 0, 0, 0, 0]);
    };
    let _blocked = block().inspect_err(|_| close(fd))?;
    let moved = dup_into_runtime_range(fd);
    let placed = if moved < 0 {
        fd
    } else {
        let moved = moved as libc::c_int;
        close(fd);
        record_if_open(fd).inspect_err(|_| close(moved))?;
        moved
    };
    record(placed).inspect_err(|_| close(placed))?;
    Ok(placed)
}

/// Records `fd` ([`record_runtime_fd`]) if it is still open: the old number of
/// a runtime descriptor the runtime has just closed, which a close a seccomp
/// filter faked or failed would leave as a second name for the descriptor.
/// Fails when the record is full or when the kernel does not say whether `fd`
/// is open ([`descriptor_is_open`]); the caller must not let the guest run on
/// then. The caller keeps signals blocked from the close to this check
/// ([`block_all_signals`]), so an open `fd` here is the old descriptor, not one
/// a guest handler opened at its number.
pub fn record_if_open(fd: libc::c_int) -> io::Result<()> {
    if descriptor_is_open(fd)? {
        record_runtime_fd(fd)?;
    }
    Ok(())
}

/// Whether `fd` is an open descriptor of this process, as the kernel answers
/// it: `F_GETFD` succeeds (open) or fails with `EBADF` (closed). Any other
/// failure (a seccomp filter the guest installed can refuse the query) proves
/// neither and is returned as the error. Linux releases a number even when
/// `close` reports `EINTR`, so a caller that must know asks again.
pub fn descriptor_is_open(fd: libc::c_int) -> io::Result<bool> {
    let flags = unsafe {
        raw_syscall6(
            libc::SYS_fcntl,
            [fd as u64, libc::F_GETFD as u64, 0, 0, 0, 0],
        )
    };
    if flags >= 0 {
        Ok(true)
    } else if flags == -i64::from(libc::EBADF) {
        Ok(false)
    } else {
        Err(io::Error::from_raw_os_error(-flags as i32))
    }
}

/// Records `fd` as a descriptor the runtime owns (a thread's performance
/// counter, or an old number a placement could not close), which the runtime
/// then keeps the guest away from as it does the coordinator connection
/// ([`protect_runtime_descriptors`]) and reports ([`is_runtime_owned_fd`]). A
/// counter is placed first (`InGuestRcbCounter::move_descriptor_at_least`).
/// Fails with `OutOfMemory` when `RECORDED_FD_CAPACITY` (8) descriptors are
/// already recorded.
pub fn record_runtime_fd(fd: libc::c_int) -> io::Result<()> {
    if fd < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a counter descriptor must be open",
        ));
    }
    if try_record_runtime_fd(fd) {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::OutOfMemory,
        "every recorded runtime descriptor slot is in use",
    ))
}

/// [`record_runtime_fd`] without the error, for the windows that hold
/// the Tool-heap locks and so may not allocate (`io::Error::new` boxes
/// its message): whether a slot took `fd`, which the caller has
/// already proved is a number. The only syscall is the raw `getpid`
/// behind [`current_pid`].
fn try_record_runtime_fd(fd: libc::c_int) -> bool {
    let entry = recorded_slot(current_pid(), fd);
    RECORDED_FDS.iter().any(|slot| {
        slot.compare_exchange(0, entry, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    })
}

/// Replaces this process's record of `old` with `new`, for a recorded
/// descriptor the runtime moved (clock::relocate_rcb_counter). Fails with
/// `NotFound` when this process has not recorded `old`.
#[cfg(feature = "rcb-clock")]
pub(crate) fn replace_recorded_fd(old: libc::c_int, new: libc::c_int) -> io::Result<()> {
    let pid = current_pid();
    let (entry, replacement) = (recorded_slot(pid, old), recorded_slot(pid, new));
    RECORDED_FDS
        .iter()
        .any(|slot| {
            slot.compare_exchange(entry, replacement, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        })
        .then_some(())
        .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
}

/// How many per-thread coordinator connections one process protects beside
/// the root connection ([`COORDINATOR_FD`]): a hard cap of 64 extra
/// threads' connections. Each admitted guest thread past the first opens
/// its own connection (W7 per-thread RPC); every such descriptor is
/// runtime-owned exactly like the root connection. Failure mode at the
/// cap: [`register_coordinator_conn_fd`] returns `OutOfMemory`, the lazy
/// connect that was recording the descriptor fails, and the RPC layer
/// ends the process with the tool-RPC failure exit (rpc_fatal) -- the
/// 65th simultaneous guest thread is refused at its first RPC, never
/// silently unprotected.
pub(crate) const COORDINATOR_CONN_CAPACITY: usize = 64;

/// The per-thread coordinator connection descriptors (-1 is a free slot).
/// Plain descriptors, not pid-packed: connections are process-scoped (any
/// thread may need to relocate another thread's connection when the guest
/// takes its number), and a fork child unregisters the inherited copies
/// as it closes them (`CoordinatorRpc` fork reset).
static COORDINATOR_CONN_FDS: [AtomicI32; COORDINATOR_CONN_CAPACITY] =
    [const { AtomicI32::new(-1) }; COORDINATOR_CONN_CAPACITY];

/// Records `fd` as one of this process's per-thread coordinator
/// connections. Fails with `OutOfMemory` when every slot is in use;
/// registering the same descriptor twice is a no-op success.
pub fn register_coordinator_conn_fd(fd: libc::c_int) -> io::Result<()> {
    if fd < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a coordinator connection descriptor must be open",
        ));
    }
    if is_coordinator_conn_fd(fd) {
        return Ok(());
    }
    for slot in &COORDINATOR_CONN_FDS {
        if slot
            .compare_exchange(-1, fd, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return Ok(());
        }
    }
    Err(io::Error::new(
        io::ErrorKind::OutOfMemory,
        "every coordinator connection descriptor slot is in use",
    ))
}

/// Forgets `fd` as a per-thread coordinator connection (its owner is
/// closing it). Absence is not an error.
pub fn unregister_coordinator_conn_fd(fd: libc::c_int) {
    for slot in &COORDINATOR_CONN_FDS {
        let _ = slot.compare_exchange(fd, -1, Ordering::AcqRel, Ordering::Acquire);
    }
}

/// Takes every recorded per-thread connection descriptor out of the
/// registry (fork child: the entries are copies of the parent threads'
/// connections, which the child closes without ever consulting the
/// RPC layer's copied connection map). Returns how many were written
/// to `out`.
pub fn take_coordinator_conn_fds(out: &mut [libc::c_int; COORDINATOR_CONN_CAPACITY]) -> usize {
    let mut count = 0;
    for slot in &COORDINATOR_CONN_FDS {
        let fd = slot.swap(-1, Ordering::AcqRel);
        if fd >= 0 {
            out[count] = fd;
            count += 1;
        }
    }
    count
}

/// Rebinds the per-thread coordinator connection record after a move
/// (`CoordinatorRpc::relocate`). Fails when `old` is not recorded.
pub fn replace_coordinator_conn_fd(old: libc::c_int, new: libc::c_int) -> io::Result<()> {
    COORDINATOR_CONN_FDS
        .iter()
        .any(|slot| {
            slot.compare_exchange(old, new, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        })
        .then_some(())
        .ok_or_else(|| {
            io::Error::other(format!(
                "coordinator connection FD changed concurrently: {old} not recorded"
            ))
        })
}

/// Whether `fd` is a recorded per-thread coordinator connection.
fn is_coordinator_conn_fd(fd: libc::c_int) -> bool {
    fd >= 0
        && COORDINATOR_CONN_FDS
            .iter()
            .any(|slot| slot.load(Ordering::Acquire) == fd)
}

/// How many vfork completion socket ends one process protects: enough
/// for the root thread and every per-thread coordinator connection
/// ([`COORDINATOR_CONN_CAPACITY`]) to vfork at once beside an inherited
/// end, with room to spare. A process with more threads than that, or no
/// free slot for another pair, keeps the copying vfork's exit-only wait
/// (`guest::host`), so the cap costs an exec refusal rather than a
/// silently unprotected socket.
const VFORK_COMPLETION_CAPACITY: usize = 144;
/// A completion slot a pair has claimed but not yet filled.
#[cfg(feature = "coordinator-rpc")]
const VFORK_COMPLETION_CLAIMED: libc::c_int = -2;
/// One vfork completion socket end this process holds: the number it
/// sits at now (-1 is a free slot), and the device and inode number
/// `fstat` gave for the socket itself while the runtime still knew
/// which file that number named. The identity is written before the
/// number is published and it never changes for that end, because a
/// duplicate of a socket is the same file, so it tells the runtime's
/// socket from a new descriptor a sibling thread opened at a number
/// the runtime had just closed. A number alone can't: an open check
/// after a close would read the sibling's descriptor as a socket that
/// survived, and then hide that descriptor from its owner.
///
/// Protected slots, not recorded ones: a guest `dup2` onto an end's
/// number moves the socket through its slot
/// (`relocate_vfork_completion`) rather than taking it.
struct VforkCompletionSlot {
    fd: AtomicI32,
    device: AtomicU64,
    inode: AtomicU64,
}

impl VforkCompletionSlot {
    const fn new() -> Self {
        Self {
            fd: AtomicI32::new(-1),
            device: AtomicU64::new(0),
            inode: AtomicU64::new(0),
        }
    }
}

static VFORK_COMPLETION_SLOTS: [VforkCompletionSlot; VFORK_COMPLETION_CAPACITY] =
    [const { VforkCompletionSlot::new() }; VFORK_COMPLETION_CAPACITY];
/// How many completion slots aren't free, claimed ones included, so the
/// protected list every checked guest syscall builds
/// ([`protected_descriptors`]) can skip 144 slots in the usual case of
/// no vfork at all. A claim raises it before any number is published
/// and freeing a slot lowers it after the slot is already -1, so zero
/// never sits beside a published end. A fork can still copy the count
/// between those two stores of a close, which leaves it too high in
/// the child rather than too low, and `vfork_completion_in_fork_child`
/// recounts the slots it settled.
static VFORK_COMPLETION_LIVE: AtomicU32 = AtomicU32::new(0);

/// Claims one free completion slot, if one is free.
#[cfg(feature = "coordinator-rpc")]
fn claim_vfork_completion_slot() -> Option<usize> {
    let index = VFORK_COMPLETION_SLOTS.iter().position(|slot| {
        slot.fd
            .compare_exchange(
                -1,
                VFORK_COMPLETION_CLAIMED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    })?;
    VFORK_COMPLETION_LIVE.fetch_add(1, Ordering::AcqRel);
    Some(index)
}

/// Frees `index` while it still holds `expected`, and says whether this
/// call freed it. Only the call that makes the transition lowers the
/// live count.
fn free_vfork_completion_slot(index: usize, expected: libc::c_int) -> bool {
    let freed = VFORK_COMPLETION_SLOTS[index]
        .fd
        .compare_exchange(expected, -1, Ordering::AcqRel, Ordering::Acquire)
        .is_ok();
    if freed {
        VFORK_COMPLETION_LIVE.fetch_sub(1, Ordering::AcqRel);
    }
    freed
}

/// What a number holds, against the socket `index` records.
enum CompletionNumber {
    /// That socket: the same device and inode number.
    ThisSocket,
    /// Not that socket. The number is closed, or a sibling thread has
    /// opened something of its own there, which isn't the runtime's to
    /// close, record or hide.
    NotThisSocket,
    /// `fstat` wouldn't say, with its negated errno: a seccomp filter
    /// can refuse it, and neither the socket nor a sibling's descriptor
    /// can be proved.
    Unknown(i64),
}

fn completion_number_state(index: usize, fd: libc::c_int) -> CompletionNumber {
    let slot = &VFORK_COMPLETION_SLOTS[index];
    let recorded = (
        slot.device.load(Ordering::Acquire),
        slot.inode.load(Ordering::Acquire),
    );
    match crate::r#unsafe::descriptor_identity(fd) {
        Ok(identity) if identity == recorded => CompletionNumber::ThisSocket,
        Ok(_) => CompletionNumber::NotThisSocket,
        Err(error) if error == -i64::from(libc::EBADF) => CompletionNumber::NotThisSocket,
        Err(error) => CompletionNumber::Unknown(error),
    }
}

/// Closes `fd`, a second number for the socket `index` records (the old
/// number of a move, or a probe duplicate), and says whether the
/// socket went with it. A number a sibling thread has already reused
/// counts as closed and is left alone. The socket itself surviving
/// its close, which a seccomp filter the guest installed can fake or
/// refuse, is recorded so the number stays protected, and the caller
/// decides what that costs. When `fstat` won't say which file the
/// number holds, or the record is full, a runtime socket could be
/// left reachable or a sibling's descriptor hidden, so the process
/// ends (status 126, as [`record_survivor_or_exit`] ends it) rather
/// than guess.
///
/// Nothing here allocates, so it can run under the Tool-heap locks.
fn close_completion_duplicate(index: usize, fd: libc::c_int) -> bool {
    crate::r#unsafe::close_descriptor(fd);
    match completion_number_state(index, fd) {
        CompletionNumber::NotThisSocket => true,
        CompletionNumber::ThisSocket if try_record_runtime_fd(fd) => false,
        CompletionNumber::ThisSocket | CompletionNumber::Unknown(_) => {
            crate::r#unsafe::exit_process(126)
        }
    }
}

/// One copying vfork's completion socket, named by its slots because a
/// guest `dup2` can move either number. The child keeps the writing end,
/// whose close-on-exec flag the kernel honours at a successful exec and
/// whose descriptor the child's death closes too; the parent reads the
/// other end to end of file. A failed exec closes nothing, so the parent
/// stays suspended, exactly as Linux leaves it.
#[cfg(feature = "coordinator-rpc")]
pub(crate) struct VforkCompletion {
    reading: usize,
    writing: usize,
}

/// Makes a completion pair for a copying vfork about to fork, or `None`
/// when the pair can't be made soundly: signals can't be blocked, no
/// slot is free, the descriptor table hasn't two numbers (or, when
/// `leave_spare`, the third a reported creation's pidfd needs, since
/// taking its last number would end a process whose vfork works today),
/// `fstat` won't identify an end, or a close doesn't actually close.
/// The caller then keeps today's exit-only wait, which is still safe
/// here because no child exists yet and the one it makes keeps its
/// exec refusal; nothing here lets an unprotected or duplicated end
/// reach the guest.
///
/// The Tool-heap locks (`alloc::quiesce_for_fork`) are held from the
/// slot claims, through the `socketpair`, until both ends are recorded
/// in their slots and any duplicate of them is closed or recorded,
/// because every physical fork the Tool host makes takes the same
/// locks. A sibling thread's fork therefore lands either before the
/// socket exists or after the slots name every copy of it, so its
/// child can't inherit an end no slot names and hold a vfork parent
/// until that unrelated child execs or exits. The guard drops as this
/// returns, before the vfork's own fork takes the locks again.
/// Nothing in the window allocates: the syscalls are raw, the slots
/// are atomics, and recording a survivor goes through
/// `try_record_runtime_fd`, whose error path boxes no message.
/// Signals are blocked before the locks are taken, so no handler can
/// allocate on this thread while it holds them, and the signal block
/// itself stays outside the window because its error path can format.
///
/// Each end's device and inode number are read while this thread still
/// knows which file the kernel just gave it, and written before the
/// number is published. Both ends are published before either moves
/// into the runtime's range ([`runtime_fd_minimums`]), and an end no
/// number is free to move to stays where the kernel put it, protected
/// there, as [`place_runtime_fd`] leaves a descriptor. A socket rather
/// than a pipe matters for the reason [`reserve_tool_output_fd`] gives:
/// the guest can't reopen it through `/proc/self/fd`.
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn vfork_completion_pair(leave_spare: bool) -> Option<VforkCompletion> {
    let _blocked = block_all_signals().ok()?;
    let _quiesce = super::alloc::quiesce_for_fork();
    let reading = claim_vfork_completion_slot()?;
    let Some(writing) = claim_vfork_completion_slot() else {
        free_vfork_completion_slot(reading, VFORK_COMPLETION_CLAIMED);
        return None;
    };
    let pair = VforkCompletion { reading, writing };
    let Ok(ends) = crate::r#unsafe::unix_socket_pair() else {
        discard_vfork_completion_locked(&pair);
        return None;
    };
    let identities = [
        crate::r#unsafe::descriptor_identity(ends[0]),
        crate::r#unsafe::descriptor_identity(ends[1]),
    ];
    let (Ok(reading_identity), Ok(writing_identity)) = (identities[0], identities[1]) else {
        // No slot names these ends yet, and without an identity no
        // later check could tell them from a sibling's descriptor.
        for end in ends {
            close_unrecorded_completion_end(end);
        }
        discard_vfork_completion_locked(&pair);
        return None;
    };
    for (index, end, identity) in [
        (reading, ends[0], reading_identity),
        (writing, ends[1], writing_identity),
    ] {
        let slot = &VFORK_COMPLETION_SLOTS[index];
        slot.device.store(identity.0, Ordering::Release);
        slot.inode.store(identity.1, Ordering::Release);
        slot.fd.store(end, Ordering::Release);
    }
    if !move_vfork_completion_slot(reading)
        || !move_vfork_completion_slot(writing)
        || (leave_spare && !a_descriptor_number_is_free(reading))
    {
        discard_vfork_completion_locked(&pair);
        return None;
    }
    Some(pair)
}

/// Closes an end no slot names, because `fstat` wouldn't identify it,
/// and records the number when the kernel won't say it's closed, so a
/// socket a filter kept open stays protected; the record being full
/// ends the process (status 126). Identity is exactly what this end
/// hasn't got, so a sibling that reused the number in the meantime
/// would have its descriptor recorded here. That takes a filter that
/// refuses `fstat` beside a sibling opening a descriptor at that
/// instant, and the pair is refused either way. Nothing allocates.
#[cfg(feature = "coordinator-rpc")]
fn close_unrecorded_completion_end(fd: libc::c_int) {
    crate::r#unsafe::close_descriptor(fd);
    if !matches!(descriptor_is_open(fd), Ok(false)) && !try_record_runtime_fd(fd) {
        crate::r#unsafe::exit_process(126);
    }
}

/// Moves one completion end into the runtime's range when a number is
/// free there. False when the socket itself survives the old number's
/// close: that number is a second name for the socket, recorded so it
/// stays protected, and no wait on the pair could tell the child's
/// exec from its parent's own copy. A sibling's new descriptor at the
/// old number is neither. The caller blocks signals and holds the
/// Tool-heap locks, so no fork can copy the duplicate before the slot
/// names it and nothing here may allocate.
#[cfg(feature = "coordinator-rpc")]
fn move_vfork_completion_slot(index: usize) -> bool {
    let slot = &VFORK_COMPLETION_SLOTS[index];
    let fd = slot.fd.load(Ordering::Acquire);
    let moved = dup_into_runtime_range(fd);
    if moved < 0 {
        return true;
    }
    let moved = moved as libc::c_int;
    if slot
        .fd
        .compare_exchange(fd, moved, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        // The slot changed under the move, which the locks should
        // prevent; the duplicate is still this socket, so it goes
        // through the same checked close.
        return close_completion_duplicate(index, moved);
    }
    close_completion_duplicate(index, fd)
}

/// Whether one more descriptor can still be allocated, proven by
/// duplicating a completion end and closing the duplicate again. False
/// when the duplicate can't be made or the socket survives its close
/// (recorded then, as in `move_vfork_completion_slot`). The caller
/// blocks signals and holds the Tool-heap locks.
#[cfg(feature = "coordinator-rpc")]
fn a_descriptor_number_is_free(index: usize) -> bool {
    let probe = dup_into_runtime_range(VFORK_COMPLETION_SLOTS[index].fd.load(Ordering::Acquire));
    if probe < 0 {
        return false;
    }
    close_completion_duplicate(index, probe as libc::c_int)
}

/// Closes the end in `index` and frees its slot once the number no
/// longer names that socket, with signals blocked and the Tool-heap
/// locks held where signals can be blocked. The locks put this close
/// in the same exclusion as a relocation and a fork, so a sibling's
/// `dup2` can't move the socket and let the guest take the number
/// between this thread reading the slot and closing it. When a filter
/// won't let signals be blocked the close still runs without the
/// locks, since holding them could deadlock in a handler, and the
/// identity checks are what remain.
#[cfg(feature = "coordinator-rpc")]
fn close_vfork_completion_slot(index: usize) -> bool {
    let blocked = block_all_signals().ok();
    let _quiesce = blocked.as_ref().map(|_| super::alloc::quiesce_for_fork());
    close_vfork_completion_slot_locked(index)
}

/// [`close_vfork_completion_slot`] for a caller that already holds the
/// locks, or for a fork child, which has one thread and nothing to
/// exclude. The number is identified before it's closed as well as
/// after: a number that isn't this socket any more belongs to whoever
/// opened it since, so the slot is simply freed. An end a guest
/// seccomp filter keeps open, or one `fstat` won't identify, stays in
/// its slot, protected, rather than becoming a descriptor the guest
/// can reach; the caller decides what its survival costs. Nothing
/// here allocates.
#[cfg(feature = "coordinator-rpc")]
fn close_vfork_completion_slot_locked(index: usize) -> bool {
    let fd = VFORK_COMPLETION_SLOTS[index].fd.load(Ordering::Acquire);
    if fd < 0 {
        return fd == -1 || free_vfork_completion_slot(index, fd);
    }
    match completion_number_state(index, fd) {
        CompletionNumber::NotThisSocket => free_vfork_completion_slot(index, fd),
        CompletionNumber::Unknown(_) => false,
        CompletionNumber::ThisSocket => {
            crate::r#unsafe::close_descriptor(fd);
            match completion_number_state(index, fd) {
                CompletionNumber::NotThisSocket => free_vfork_completion_slot(index, fd),
                CompletionNumber::ThisSocket | CompletionNumber::Unknown(_) => false,
            }
        }
    }
}

/// Gives up both ends of a pair that won't be waited on, as a fork that
/// failed leaves it.
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn discard_vfork_completion(pair: &VforkCompletion) {
    let blocked = block_all_signals().ok();
    let _quiesce = blocked.as_ref().map(|_| super::alloc::quiesce_for_fork());
    discard_vfork_completion_locked(pair);
}

/// [`discard_vfork_completion`] for a caller that already holds the
/// locks: a pair that couldn't be made soundly.
#[cfg(feature = "coordinator-rpc")]
fn discard_vfork_completion_locked(pair: &VforkCompletion) {
    close_vfork_completion_slot_locked(pair.reading);
    close_vfork_completion_slot_locked(pair.writing);
}

/// A fork child's completion ends, settled before anything else runs in
/// it, at the fork's return: every inherited end closes, and a vfork
/// child keeps only the writing end of the pair its own fork created
/// (`own`). Only the child itself may hold that end, or a grandchild
/// forked before the exec would keep the parent waiting past it.
///
/// No claimed-but-unfilled slot reaches here through the Tool host,
/// because a pair holds the Tool-heap locks from its claims until its
/// ends are recorded and the fork took the same locks, so freeing one
/// isn't what makes the child safe; the close below still frees one if
/// it finds it. The child has one thread, so it needs no locks of its
/// own, and it recounts the live slots afterwards because the fork
/// may have copied the count in the middle of a sibling's close.
/// Threads share the table and need nothing.
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn vfork_completion_in_fork_child(own: Option<&VforkCompletion>) {
    // A grandchild isn't the spawn child its parent was, and the host
    // marks this child again at this same return when it is one.
    OWN_SPAWN_WRITING.store(-1, Ordering::Release);
    let _blocked = block_all_signals().ok();
    for index in 0..VFORK_COMPLETION_CAPACITY {
        if own.is_some_and(|pair| pair.writing == index) {
            continue;
        }
        if !close_vfork_completion_slot_locked(index) {
            // Ending this child is what closes the end the kernel
            // wouldn't: carrying it on would hold a vfork parent
            // past the exec or exit that should've released it, and
            // no later step in the child can tell that end from one
            // it owns.
            end_vfork_completion_wait(
                b"an inherited completion end is still open in a fork child after its close, \
                  or can't be identified",
                None,
            );
        }
    }
    let live = VFORK_COMPLETION_SLOTS
        .iter()
        .filter(|slot| slot.fd.load(Ordering::Acquire) != -1)
        .count();
    VFORK_COMPLETION_LIVE.store(live as u32, Ordering::Release);
}

/// The completion slot this process writes to when it's a spawn-shaped
/// copying vfork's child, or -1. A slot rather than a number, since a
/// guest `dup2` can move the end, and one value rather than a table,
/// since a child has one parent waiting on it however many children of
/// its own it makes.
#[cfg(feature = "coordinator-rpc")]
static OWN_SPAWN_WRITING: AtomicI32 = AtomicI32::new(-1);

/// Marks this fork child as a spawn-shaped one holding `pair`'s writing
/// end, or clears the mark for every other child. The host calls this at
/// every fork's return, beside `vfork_completion_in_fork_child`.
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn spawn_child_holds(pair: Option<&VforkCompletion>) {
    OWN_SPAWN_WRITING.store(
        pair.map_or(-1, |pair| pair.writing as i32),
        Ordering::Release,
    );
}

/// Tells a waiting parent that this spawn child is ending without an
/// exec, with the one byte that parent's wait reads as that ending.
///
/// The child ran on a copy of its parent's memory. glibc's failed
/// `posix_spawn` writes the errno into memory it believes it shares, so
/// a parent released by end of file alone would return success for a
/// program that never ran, and nothing in the run would say so. Until
/// the pages a child wrote can be copied back, the honest answer is to
/// end the run by name at the parent, which this byte asks for. An exec
/// sends nothing: the close-on-exec end closes in the kernel, and the
/// parent resumes exactly as Linux resumes it. A death no dispatch
/// sees, such as a fault or an outside signal, still sends nothing, so
/// this covers every ending the host finalizes and no more.
///
/// A write that fails is only retried on `EINTR`, which is the one
/// answer that says the byte may still go. Anything else, a missing
/// end included, ends this process by name: carrying on would let the
/// child's own exit close the socket, and the parent would read that
/// end of file as the successful exec it wasn't.
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn spawn_child_ending_without_exec() {
    let index = OWN_SPAWN_WRITING.load(Ordering::Acquire);
    if index < 0 {
        return;
    }
    loop {
        let fd = VFORK_COMPLETION_SLOTS[index as usize]
            .fd
            .load(Ordering::Acquire);
        if fd < 0 {
            end_spawn_byte_unsent(None);
        }
        let written = crate::r#unsafe::write_descriptor(fd, b"X");
        if written == 1 {
            return;
        }
        if written != -i64::from(libc::EINTR) {
            end_spawn_byte_unsent(Some(written));
        }
    }
}

/// Ends the process because a spawn child ending without an exec
/// couldn't tell its parent, after one line naming that and, when the
/// write gave one, its errno. `error` is the negated errno the raw
/// write returned, or a count that wasn't the one byte. Nothing here
/// allocates, and the line goes out through the terminal report.
#[cfg(feature = "coordinator-rpc")]
fn end_spawn_byte_unsent(error: Option<i64>) -> ! {
    let mut line = crate::guest::support::StackLine::new();
    line.push_bytes(
        b"reverie-inguest: a posix_spawn-shaped child ending without execing couldn't \
          tell its parent",
    );
    if let Some(error) = error {
        line.push_bytes(b" (the write answered ");
        line.push_signed(error);
        line.push_bytes(b")");
    }
    line.push_bytes(
        b"; its exit alone would read as a successful exec, so the process ends \
          rather than letting the parent report success for a program that never ran\n",
    );
    crate::trap::inherited_filter::report_terminal_reason(line.as_bytes());
    crate::r#unsafe::exit_process(crate::trap::inherited_filter::TERMINAL_STATUS)
}

/// Waits for a copying vfork's child the way Linux does: close this
/// process's writing end, then read to end of file, which the kernel
/// delivers when the child's copy closes at its successful exec or its
/// death. Nothing is reaped, so the guest's own wait still finds its
/// child. The read loops on `EINTR`. One byte may arrive instead: a
/// spawn child ending without an exec writes it
/// (`spawn_child_ending_without_exec`), and that ending ends the run
/// by name here, because the child's copy holds writes its parent
/// can't see.
///
/// This returns only at that end of file. A child that had a pair
/// wasn't marked, so it may exec, and after an exec no other wait
/// releases its parent before the new program exits: falling back to
/// the child's exit would be the hang the socket exists to remove.
/// Every failure here therefore ends the process by name
/// (`end_vfork_completion_wait`) rather than answering the caller,
/// which is why there's no answer for a caller to fall back from. A
/// writing end whose number a sibling already reused isn't a failure,
/// because the identity check sees the socket is gone.
///
/// A sibling's `dup2` can move the reading end while the parent waits,
/// and the blocking read can't hold the locks a relocation needs.
/// Each attempt instead re-reads the slot, proves the number still
/// names this socket, and throws its result away when the slot changed
/// underneath it, since end of file on the moved socket is still there
/// to be read. That leaves one window, between the identity check and
/// the kernel resolving the number, in which a relocation and a reuse
/// could still put the read on a sibling's descriptor. Closing it
/// means a wait a relocation can wake, which is the protected
/// descriptors' own concurrency problem and a bigger change than this
/// one; guest threads are off by default, and no failure it produces
/// can reach an exit-only wait.
///
/// Signals stay out of the whole wait
/// ([`block_signals_for_vfork_wait`]). Under the signal-delivery gate
/// that's the gate's runtime mask, left in force for the rest of the
/// dispatch, and the completion installs the guest's saved mask as it
/// returns to guest code, which is where Linux leaves a signal that
/// arrived while a vfork parent was suspended. With the gate off the
/// block protects the wait and nothing after it: the mask comes back
/// inside the dispatch, so a signal that arrived during the wait runs
/// its handler nested in the runtime then, as one arriving at any
/// other point of a gate-off dispatch does. Nothing inside the window
/// goes through libc or executes CPUID or RDTSC, as
/// [`block_all_signals`] requires. A filter that won't let the mask
/// change leaves the wait as it found it, since there's no other wait
/// to fall back to.
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn wait_for_vfork_completion(pair: &VforkCompletion) {
    let _blocked = block_signals_for_vfork_wait();
    if !close_vfork_completion_slot(pair.writing) {
        end_vfork_completion_wait(
            b"the parent's writing end is still open after its close, or can't be identified",
            None,
        );
    }
    loop {
        let fd = VFORK_COMPLETION_SLOTS[pair.reading]
            .fd
            .load(Ordering::Acquire);
        if fd < 0 {
            end_vfork_completion_wait(b"the reading end is gone", None);
        }
        let state = completion_number_state(pair.reading, fd);
        if !matches!(state, CompletionNumber::ThisSocket) {
            if VFORK_COMPLETION_SLOTS[pair.reading]
                .fd
                .load(Ordering::Acquire)
                != fd
            {
                continue;
            }
            match state {
                CompletionNumber::Unknown(error) => {
                    end_vfork_completion_wait(b"the reading end can't be identified", Some(error))
                }
                _ => end_vfork_completion_wait(
                    b"the reading number no longer names the completion socket",
                    None,
                ),
            }
        }
        let mut byte = [0_u8; 1];
        let result = crate::r#unsafe::read_descriptor(fd, &mut byte);
        if VFORK_COMPLETION_SLOTS[pair.reading]
            .fd
            .load(Ordering::Acquire)
            != fd
        {
            continue;
        }
        match result {
            0 => {
                // A close a filter fakes leaves the end in its slot,
                // protected; the child has already released the parent.
                close_vfork_completion_slot(pair.reading);
                return;
            }
            result if result > 0 => end_spawn_child_without_exec(),
            result if result == -i64::from(libc::EINTR) => {}
            result => end_vfork_completion_wait(b"the read failed", Some(result)),
        }
    }
}

/// Ends the process because a spawn child ended without an exec. This
/// process may be a spawn child itself, so it tells its own parent
/// first; without that, an outer parent would resume at end of file
/// and the run the inner ending should have stopped would carry on.
#[cfg(feature = "coordinator-rpc")]
fn end_spawn_child_without_exec() -> ! {
    spawn_child_ending_without_exec();
    crate::trap::inherited_filter::report_terminal_reason(
        b"reverie-inguest: a posix_spawn-shaped child ended without execing, and it ran on a copy of its parent's memory; glibc writes a failed spawn's errno into memory it believes it shares, so the parent can't see it and would report success for a program that never ran, and the process ends rather than giving that wrong answer\n",
    );
    crate::r#unsafe::exit_process(crate::trap::inherited_filter::TERMINAL_STATUS)
}

/// Ends the process because a vfork completion socket can't carry its
/// parent's wait, after one line naming `reason` and, when a syscall
/// gave one, its errno. `error` is the negated errno a raw call
/// returned. The line goes out through the terminal report, which
/// never waits for a reader, and nothing here allocates.
#[cfg(feature = "coordinator-rpc")]
fn end_vfork_completion_wait(reason: &[u8], error: Option<i64>) -> ! {
    let mut line = crate::guest::support::StackLine::new();
    line.push_bytes(
        b"reverie-inguest: the vfork completion socket can't carry its parent's wait: ",
    );
    line.push_bytes(reason);
    if let Some(error) = error {
        line.push_bytes(b" (errno ");
        line.push_signed(-error);
        line.push_bytes(b")");
    }
    line.push_bytes(
        b"; the child may exec, and no other wait would release the parent before the \
          new program exits, so the process ends\n",
    );
    crate::trap::inherited_filter::report_terminal_reason(line.as_bytes());
    crate::r#unsafe::exit_process(crate::trap::inherited_filter::TERMINAL_STATUS)
}

fn vfork_completion_slot_at(fd: libc::c_int) -> Option<usize> {
    (VFORK_COMPLETION_LIVE.load(Ordering::Acquire) != 0)
        .then(|| {
            VFORK_COMPLETION_SLOTS
                .iter()
                .position(|slot| slot.fd.load(Ordering::Acquire) == fd)
        })
        .flatten()
}

/// Moves the completion end at `fd` off that number through its slot, or
/// `None` when no completion end sits there. A table with no free number
/// refuses with `EBADF`, as a native-exec lease does: giving the socket
/// up would release the vfork parent before the child's exec or exit, which
/// no guest `dup2` is entitled to.
///
/// This is the same shape as making a pair, so it takes the Tool-heap
/// locks for the same reason (the caller has already blocked signals):
/// between the duplicate and the slot naming it, a sibling's fork
/// would copy an end no slot names. The old number's close is checked
/// against the socket's identity here rather than by the caller's
/// general survivor check, which only asks whether the number is open
/// and would record a sibling's new descriptor as the runtime's,
/// hiding it from its owner. A socket that does survive is recorded
/// and the guest's call still goes ahead, since that call replaces the
/// number and `observe_guest_descriptor_change` forgets the record.
fn relocate_vfork_completion(fd: libc::c_int) -> Option<Result<(), i64>> {
    vfork_completion_slot_at(fd)?;
    // Without the coordinator RPC no pair is ever made, so no slot is
    // ever filled and the scan above has already answered.
    #[cfg(feature = "coordinator-rpc")]
    let _quiesce = super::alloc::quiesce_for_fork();
    // The end that sat here may have moved while this thread waited
    // for the locks, and another pair's end may have taken the number
    // since, so the slots are scanned again now that nothing can move
    // them. Checking only the slot found first would call that number
    // free and let the guest's call close the new end where it sits.
    // When no slot holds the number any more the runtime doesn't hold
    // it either, and the guest's call simply goes ahead. A number a
    // sibling reused keeps its stale slot until the identity check
    // below frees it, so it can't hide the new descriptor. Only a
    // number `fstat` won't identify refuses, because moving it could
    // move a sibling's descriptor and leaving it could give the
    // socket away.
    let Some(index) = vfork_completion_slot_at(fd) else {
        return Some(Ok(()));
    };
    let slot = &VFORK_COMPLETION_SLOTS[index];
    match completion_number_state(index, fd) {
        CompletionNumber::ThisSocket => {}
        CompletionNumber::NotThisSocket => {
            free_vfork_completion_slot(index, fd);
            return Some(Ok(()));
        }
        CompletionNumber::Unknown(error) => return Some(Err(error)),
    }
    let moved = dup_into_runtime_range(fd);
    if moved < 0 {
        return Some(Err(-i64::from(libc::EBADF)));
    }
    let moved = moved as libc::c_int;
    if slot
        .fd
        .compare_exchange(fd, moved, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        close_completion_duplicate(index, moved);
        return Some(Ok(()));
    }
    close_completion_duplicate(index, fd);
    Some(Ok(()))
}

/// Forgets every record of `fd`, whichever process recorded it.
fn forget_recorded_fd(fd: libc::c_int) {
    for slot in &RECORDED_FDS {
        let entry = slot.load(Ordering::Acquire);
        if recorded_slot_fd(entry) == Some(fd) {
            let _ = slot.compare_exchange(entry, 0, Ordering::AcqRel, Ordering::Acquire);
        }
    }
}

/// Whether any process's record holds `fd`.
fn is_recorded(fd: libc::c_int) -> bool {
    RECORDED_FDS
        .iter()
        .any(|slot| recorded_slot_fd(slot.load(Ordering::Acquire)) == Some(fd))
}

/// Closes the copies of its parent's recorded descriptors that a fork child
/// inherited, and forgets them. A counter measures the parent's thread, so
/// the child has no use for it; it binds a counter of its own. A slot is
/// inherited when the process that recorded it is not this one: threads of
/// one process share the record and their counters stay open.
///
/// A descriptor is forgotten only once the kernel says it is closed, with
/// signals blocked from the close to that check ([`block_all_signals`]). A
/// seccomp filter the guest installed can report success for `close` without
/// running it; then the copy stays recorded, and so protected, rather than
/// becoming a descriptor the guest can reach. When the kernel does not answer
/// whether it is open, this fails rather than guess.
pub fn close_inherited_runtime_fds() -> io::Result<()> {
    let _blocked = block_all_signals()?;
    let pid = current_pid();
    for slot in &RECORDED_FDS {
        let entry = slot.load(Ordering::Acquire);
        let Some(fd) = recorded_slot_fd(entry) else {
            continue;
        };
        if (entry >> 32) as u32 == pid as u32 {
            continue;
        }
        crate::r#unsafe::close_descriptor(fd);
        if !descriptor_is_open(fd)? {
            let _ = slot.compare_exchange(entry, 0, Ordering::AcqRel, Ordering::Acquire);
        }
    }
    Ok(())
}

/// Whether `fd` is one of the descriptors the runtime owns in this process:
/// the coordinator connection, the Tool output socket, a recorded descriptor
/// ([`record_runtime_fd`]: a performance counter, or an old number a placement
/// could not close), or a native-exec lease. This is the live set the
/// protections apply to, so
/// a number the runtime has released or never held is never reported.
pub fn is_runtime_owned_fd(fd: libc::c_int) -> bool {
    if fd < 0 {
        return false;
    }
    let (protected, count) = protected_descriptors(true);
    protected[..count].contains(&(fd as u64))
}

/// Moves `fd`, a socket the in-guest Tool owns for its own output (for example
/// one end of a socket pair its log records go to), to a reserved number in
/// the runtime's range ([`runtime_fd_minimums`]), closes `fd`, and returns the
/// reserved number.
/// From then on the runtime keeps the guest away from it exactly as it does
/// from the coordinator connection: a `close_range` over it spares it, and a
/// guest `close`, `read`, `write`, `shutdown`, `send`, `setsockopt` or other
/// descriptor operation on it fails with `EBADF`, as on a number the guest does
/// not have open. A guest `dup2`/`dup3` onto its number succeeds as it would if
/// the number were free: the runtime first moves the socket to another free
/// number ([`runtime_fd_minimums`]), so the Tool must read the current
/// number from [`tool_output_fd`] for each use. Tool code writes to it through
/// its own syscalls, which the runtime does not dispatch to the guest's
/// protections. A forked child inherits the descriptor and its protection.
///
/// A guest dup onto the number needs one more free descriptor to move the
/// socket to. When there is none (the descriptor table is full),
/// the runtime gives the socket up so the guest's call keeps its native
/// outcome: it sends `retirement` on the socket, closes the socket, and
/// [`tool_output_fd`] then returns `None`. The Tool chooses a message its
/// reader treats as "output incomplete". The send waits for room, as a
/// blocking write of any Tool record does, and finishes a partial send, so a
/// reader that keeps reading always receives the whole message, even when a
/// forked child still holds the socket open and no end-of-file comes.
///
/// The runtime itself may send one more message on the socket: its terminal
/// line (`trap::inherited_filter::report_terminal_reason`). When the runtime
/// ends the process for a reason of its own (a failed installation after its
/// fixed gates were published, a syscall of its own that an inherited
/// seccomp filter traps, or a vfork completion socket that can't carry its
/// parent's wait) and standard error did not take that line whole, it
/// sends the same line here once, with `MSG_DONTWAIT | MSG_NOSIGNAL`, right
/// before the process exits with status 127.
/// - Format: one line of text that starts with `reverie-inguest: `, is at
///   most 512 bytes long and ends in one newline. It carries no tag and no
///   framing of the Tool's own; a reader tells it from the Tool's records by
///   that prefix.
/// - On a `SOCK_SEQPACKET` or `SOCK_DGRAM` socket it is one message. On a
///   `SOCK_STREAM` socket a send cut short by a full buffer leaves part of
///   the line, without its newline, as the stream's last bytes; a reader
///   should treat a final line without its newline as cut short.
/// - The send does not wait: on a socket without room the line is lost.
///
/// Only a socket is accepted (`InvalidInput` otherwise, leaving `fd` open), as
/// for the coordinator connection: the guest can reach a regular file, pipe or
/// FIFO through other names, such as `/proc/self/fd/<n>`, and truncate, map or
/// reopen it, none of which a descriptor protection can stop; a socket cannot
/// be reopened, truncated or mapped.
///
/// # Safety
///
/// Call at most once per process, before the runtime is installed (for
/// LiteInst, before `reverie_liteinst::install_tool`), while the process is
/// still single-threaded.
pub unsafe fn reserve_tool_output_fd(
    fd: libc::c_int,
    retirement: &'static [u8],
) -> io::Result<libc::c_int> {
    // Raw syscalls throughout: this runs inside the guest, whose program or
    // preloaded libraries may define libc's wrappers.
    let mut metadata: libc::stat = unsafe { core::mem::zeroed() };
    crate::guest::support::raw_zero_result(unsafe {
        raw_syscall6(
            libc::SYS_fstat,
            [fd as u64, (&raw mut metadata) as u64, 0, 0, 0, 0],
        )
    })?;
    if metadata.st_mode & libc::S_IFMT != libc::S_IFSOCK {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a Tool output descriptor must be a socket",
        ));
    }
    let _blocked = block_all_signals()?;
    let reserved = crate::guest::support::raw_result(dup_into_runtime_range(fd))? as libc::c_int;
    if let Err(actual) =
        TOOL_OUTPUT_FD.compare_exchange(-1, reserved, Ordering::AcqRel, Ordering::Acquire)
    {
        unsafe { raw_syscall6(libc::SYS_close, [reserved as u64, 0, 0, 0, 0, 0]) };
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("a Tool output descriptor is already reserved ({actual})"),
        ));
    }
    let _ = TOOL_OUTPUT_RETIREMENT.set(retirement);
    unsafe { raw_syscall6(libc::SYS_close, [fd as u64, 0, 0, 0, 0, 0]) };
    record_if_open(fd)?;
    Ok(reserved)
}

/// The Tool output socket's current number, if one is reserved
/// ([`reserve_tool_output_fd`]). It can change when the guest `dup2`s onto it,
/// so the Tool reads it for each use.
pub fn tool_output_fd() -> Option<libc::c_int> {
    let fd = TOOL_OUTPUT_FD.load(Ordering::Acquire);
    (fd >= 0).then_some(fd)
}

/// Sends all of `message` on `socket`, waiting for room as a blocking write
/// does (also when the socket was made non-blocking) and resuming a partial
/// send. It stops early only when the socket cannot take the message at all,
/// such as when its reader has gone; `MSG_NOSIGNAL` keeps that from raising
/// SIGPIPE in the guest.
fn send_retirement(socket: libc::c_int, message: &[u8]) {
    let mut rest = message;
    while !rest.is_empty() {
        let sent = unsafe {
            raw_syscall6(
                libc::SYS_sendto,
                [
                    socket as u64,
                    rest.as_ptr() as u64,
                    rest.len() as u64,
                    libc::MSG_NOSIGNAL as u64,
                    0,
                    0,
                ],
            )
        };
        if sent > 0 {
            rest = &rest[sent as usize..];
        } else if sent == -i64::from(libc::EAGAIN) {
            let mut writable = libc::pollfd {
                fd: socket,
                events: libc::POLLOUT,
                revents: 0,
            };
            // Infinite wait for writability: `poll` where that number
            // exists, `ppoll` with a null timeout where only it does
            // (aarch64 generic table has no `poll`).
            let polled = unsafe {
                #[cfg(target_arch = "x86_64")]
                {
                    raw_syscall6(
                        libc::SYS_poll,
                        [(&raw mut writable) as u64, 1, -1i64 as u64, 0, 0, 0],
                    )
                }
                #[cfg(not(target_arch = "x86_64"))]
                {
                    raw_syscall6(libc::SYS_ppoll, [(&raw mut writable) as u64, 1, 0, 0, 0, 0])
                }
            };
            if polled < 0 && polled != -i64::from(libc::EINTR) {
                return;
            }
        } else if sent != -i64::from(libc::EINTR) {
            return;
        }
    }
}

/// The signals whose new action [`protect_runtime_control`] refused since the
/// Tool last took them ([`take_refused_signal_controls`]), bit `n - 1` for
/// signal `n`.
static REFUSED_SIGNAL_ACTIONS: AtomicU64 = AtomicU64::new(0);

/// The guest signal controls [`protect_runtime_control`] refused with `EPERM`,
/// which the Tool never sees as calls.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RefusedSignalControls {
    /// The signals whose new action was refused, bit `n - 1` for signal `n`.
    pub actions: u64,
    /// Retired, and always false: the guest's stack is virtual now, so
    /// nothing refuses one. The field stays while the Tool's RPC carries
    /// the pair, because a revision bump for a dead bool isn't worth it.
    pub alternate_stack: bool,
}

/// Takes the guest signal controls refused in this process since the last
/// call, so that the Tool can report them (each refusal is reported once:
/// taking clears them). A forked child starts with its parent's record.
pub fn take_refused_signal_controls() -> RefusedSignalControls {
    // The Tool asks at every syscall; almost always nothing was refused.
    if REFUSED_SIGNAL_ACTIONS.load(Ordering::Acquire) == 0 {
        return RefusedSignalControls::default();
    }
    RefusedSignalControls {
        actions: REFUSED_SIGNAL_ACTIONS.swap(0, Ordering::AcqRel),
        alternate_stack: false,
    }
}

/// Records the refusal of the guest signal control `event` asked for.
fn record_refused_signal_control(event: &SyscallEvent) {
    // Linux reads the signal argument as a C int. A number that is not a
    // signal is never refused (`signal_action_supported`).
    let signal = event.args[0] as i32;
    if (1..=64).contains(&signal) {
        REFUSED_SIGNAL_ACTIONS.fetch_or(1 << (signal - 1), Ordering::AcqRel);
    }
}

/// The kinds of fork-like call [`protect_runtime_control`] refused since the
/// last [`take_refused_process_creations`], one `REFUSED_*` bit per kind.
static REFUSED_PROCESS_CREATIONS: AtomicU32 = AtomicU32::new(0);

/// The same refused kinds accumulated separately for the process's
/// required statistics exit report. The public take above is a Tool
/// reporting channel and can run in a Tool exit callback, before the
/// runtime submits that report; it must not be able to erase the
/// report's evidence. Each channel therefore has its own
/// exactly-once accumulation, and recording sets both.
static STATS_REFUSED_PROCESS_CREATIONS: AtomicU32 = AtomicU32::new(0);
const REFUSED_CLONE_THREAD: u32 = 1 << 0;
const REFUSED_CLONE_PROCESS: u32 = 1 << 1;
const REFUSED_CLONE3: u32 = 1 << 2;
const REFUSED_FORK: u32 = 1 << 3;
const REFUSED_VFORK: u32 = 1 << 4;

/// The SET of fork-like call kinds [`protect_runtime_control`] refused with
/// `ENOTSUP` because process forks are not allowed; the Tool never sees these
/// calls. It records which of five kinds were refused, not how many times or
/// in what order: repeats of a kind between two takes merge into one.
///
/// With `coordinator-rpc` it is also wire data: each process's statistics
/// report carries the set it took at exit (`stats::LiteinstProcessStats`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(
    feature = "coordinator-rpc",
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct RefusedProcessCreations {
    /// A `clone` whose flags held `CLONE_THREAD` (a thread). Of `clone`'s
    /// flags only that bit is kept.
    pub clone_thread: bool,
    /// A `clone` whose flags did not hold `CLONE_THREAD` (a process, as a C
    /// library's `fork` issues it), whatever its other flags.
    pub clone_process: bool,
    /// A `clone3`, thread or process: clone3 flags not read (they live in
    /// guest memory).
    pub clone3: bool,
    /// A `fork`.
    pub fork: bool,
    /// A `vfork`.
    pub vfork: bool,
}

impl RefusedProcessCreations {
    /// Whether nothing was refused.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

fn refused_process_creations_from_bits(bits: u32) -> RefusedProcessCreations {
    RefusedProcessCreations {
        clone_thread: bits & REFUSED_CLONE_THREAD != 0,
        clone_process: bits & REFUSED_CLONE_PROCESS != 0,
        clone3: bits & REFUSED_CLONE3 != 0,
        fork: bits & REFUSED_FORK != 0,
        vfork: bits & REFUSED_VFORK != 0,
    }
}

/// Takes the set of fork-like call kinds refused in this process image since
/// the last take; taking clears the set. A forked child starts with its
/// parent's set. An `execve` replaces the image and loses a set not yet taken.
///
/// This is the Tool's reporting channel. With `coordinator-rpc`, the
/// statistics exit report does NOT read this set: it has its own
/// accumulation (`take_refused_process_creations_for_stats`), so a Tool
/// taking this set in an exit callback cannot erase the set the required
/// report carries.
pub fn take_refused_process_creations() -> RefusedProcessCreations {
    // A caller may ask often; almost always nothing was refused.
    if REFUSED_PROCESS_CREATIONS.load(Ordering::Acquire) == 0 {
        return RefusedProcessCreations::default();
    }
    let bits = REFUSED_PROCESS_CREATIONS.swap(0, Ordering::AcqRel);
    refused_process_creations_from_bits(bits)
}

/// Takes the statistics channel's refused set: every kind refused in this
/// process image since its last take, whether or not the Tool already
/// took the public set. Reserved for the process's statistics exit
/// report, its one required consumer; taking clears only this channel.
#[cfg(any(feature = "coordinator-rpc", test))]
pub(crate) fn take_refused_process_creations_for_stats() -> RefusedProcessCreations {
    if STATS_REFUSED_PROCESS_CREATIONS.load(Ordering::Acquire) == 0 {
        return RefusedProcessCreations::default();
    }
    let bits = STATS_REFUSED_PROCESS_CREATIONS.swap(0, Ordering::AcqRel);
    refused_process_creations_from_bits(bits)
}

/// Adds the kind of the fork-like call `event` asked for to the refused set.
fn record_refused_process_creation(event: &SyscallEvent) {
    let bit = if event.number == libc::SYS_clone {
        // Linux reads clone's flags as an unsigned long; CLONE_THREAD is in
        // the low word on every architecture.
        if event.args[0] & libc::CLONE_THREAD as u64 != 0 {
            REFUSED_CLONE_THREAD
        } else {
            REFUSED_CLONE_PROCESS
        }
    } else if event.number == libc::SYS_clone3 {
        REFUSED_CLONE3
    } else if Some(event.number) == SYS_FORK {
        REFUSED_FORK
    } else if Some(event.number) == SYS_VFORK {
        REFUSED_VFORK
    } else {
        return;
    };
    REFUSED_PROCESS_CREATIONS.fetch_or(bit, Ordering::AcqRel);
    STATS_REFUSED_PROCESS_CREATIONS.fetch_or(bit, Ordering::AcqRel);
}

// TODO-HUMAN-REVIEW(PR-127): Review process-global preload safety guards.
/// Refuses a guest syscall that would take control from the runtime: a
/// fork-like call when process forks are not allowed (`ENOTSUP`), and a
/// signal action [`signal_action_supported`] refuses (`EPERM`). A
/// `sigaltstack` isn't refused here: the guest's stack is virtual, so a
/// patched hook and a trap both let the call reach the Tool and take a
/// scheduler turn, and the host decides it. Returns whether `event` was
/// refused, with its result set.
/// Each refusal is recorded for the Tool to report
/// ([`take_refused_process_creations`], [`take_refused_signal_controls`]).
pub fn protect_runtime_control(event: &mut SyscallEvent) -> bool {
    refuse_runtime_control(event, PROCESS_FORKS_ALLOWED.load(Ordering::Acquire))
}

/// [`protect_runtime_control`] with the fork setting given.
fn refuse_runtime_control(event: &mut SyscallEvent, process_forks_allowed: bool) -> bool {
    let unsupported_process = is_fork_like(event.number) && !process_forks_allowed;
    let protected_signal =
        // AUTONOMOUS-BOT-IMPLEMENTED
        // TODO-HUMAN-REVIEW(PR-133): Review fail-closed guest signal-handler policy.
        !signal_action_supported(event.number, event.args)
            && !crate::guest::sigalrm::decides_action(event.number, event.args);

    if unsupported_process {
        record_refused_process_creation(event);
        event.result = -i64::from(libc::ENOTSUP);
    } else if protected_signal {
        record_refused_signal_control(event);
        event.result = -i64::from(libc::EPERM);
    } else {
        return false;
    }
    true
}

/// The runtime-owned descriptors a syscall is kept from, sorted: the
/// coordinator connection, the recorded descriptors (counters, old
/// numbers) and the vfork completion ends, and for guest syscalls also
/// the Tool output socket and the
/// native-exec leases.
/// Returns the array and how many of its leading entries are in use.
#[cfg(any(feature = "exec-native-injection", feature = "loader-private-runtime"))]
const PROTECTED_FD_CAPACITY: usize =
    10 + RECORDED_FD_CAPACITY + COORDINATOR_CONN_CAPACITY + VFORK_COMPLETION_CAPACITY;
#[cfg(not(any(feature = "exec-native-injection", feature = "loader-private-runtime")))]
const PROTECTED_FD_CAPACITY: usize =
    3 + RECORDED_FD_CAPACITY + COORDINATOR_CONN_CAPACITY + VFORK_COMPLETION_CAPACITY;

fn protected_descriptors(guest_syscall: bool) -> ([u64; PROTECTED_FD_CAPACITY], usize) {
    let mut protected = [u64::MAX; PROTECTED_FD_CAPACITY];
    let mut count = 0;
    let slots: &[&AtomicI32] = if guest_syscall {
        &[&COORDINATOR_FD, &TOOL_OUTPUT_FD, &LIFECYCLE_PIPE_FD]
    } else {
        &[&COORDINATOR_FD, &LIFECYCLE_PIPE_FD]
    };
    for slot in slots {
        let fd = slot.load(Ordering::Acquire);
        if fd >= 0 {
            protected[count] = fd as u64;
            count += 1;
        }
    }
    for slot in &RECORDED_FDS {
        if let Some(fd) = recorded_slot_fd(slot.load(Ordering::Acquire)) {
            protected[count] = fd as u64;
            count += 1;
        }
    }
    for slot in &COORDINATOR_CONN_FDS {
        let fd = slot.load(Ordering::Acquire);
        if fd >= 0 {
            protected[count] = fd as u64;
            count += 1;
        }
    }
    // 144 slots on every checked syscall is the cost the live count
    // exists to avoid; no vfork in flight is the usual case, and zero
    // can't sit beside a published end (`VFORK_COMPLETION_LIVE`).
    if VFORK_COMPLETION_LIVE.load(Ordering::Acquire) != 0 {
        for slot in &VFORK_COMPLETION_SLOTS {
            let fd = slot.fd.load(Ordering::Acquire);
            if fd >= 0 {
                protected[count] = fd as u64;
                count += 1;
            }
        }
    }
    #[cfg(any(feature = "exec-native-injection", feature = "loader-private-runtime"))]
    if guest_syscall {
        super::native_exec_fds::append_protected(&mut protected, &mut count);
    }
    protected[..count].sort_unstable();
    (protected, count)
}

/// Keeps the guest away from the descriptors the runtime owns in Tool mode:
/// the coordinator connection, the performance counters and, for a guest
/// syscall, the Tool's reserved output descriptor. A syscall the Tool itself
/// makes (`guest_syscall` false) may use the output descriptor, which is the
/// Tool's.
///
/// Returns whether `event` was handled here, with its result set.
///
/// # Safety
///
/// `event` must be the syscall being dispatched, not yet run. A guest
/// `close_range` over a protected descriptor is run here, closing the rest
/// of its range, and a guest `dup2`/`dup3`/`F_DUPFD` that would take a
/// runtime number moves the runtime's descriptor off it: both act on the
/// process's descriptor table as the guest's own call would.
/// The caller must hold no live owner or borrow (`OwnedFd`, `File`,
/// `BorrowedFd` and the like) of a descriptor the call closes or moves, other
/// than the runtime's own protected descriptors, which it spares or moves
/// through their slots; a descriptor the guest closes is the guest's to close.
pub unsafe fn protect_runtime_descriptors(event: &mut SyscallEvent, guest_syscall: bool) -> bool {
    unsafe { protect_runtime_descriptors_inner(event, guest_syscall, false, None) }
}

/// [`protect_runtime_descriptors`] for a guest syscall that a Tool dispatches
/// next: a `close` or `close_range` is left to the Tool, so the Tool accounts
/// for the guest descriptors it closes (Detcore's descriptor table, holders
/// and port release). The Tool forwards the call through `inject` or
/// `tail_inject`, which apply [`protect_forwarded_descriptor_change`] at
/// physical execution, so the guest-visible result is the same as when this
/// function handled the call itself. Every other protection is unchanged.
///
/// # Safety
///
/// As [`protect_runtime_descriptors`].
pub unsafe fn protect_runtime_descriptors_before_tool(event: &mut SyscallEvent) -> bool {
    unsafe { protect_runtime_descriptors_inner(event, true, true, None) }
}

/// A guest `close` or `close_range` that a Tool forwards after
/// [`protect_runtime_descriptors_before_tool`] left it to the Tool: the same
/// protection, applied at physical execution. A `close` of a protected
/// descriptor fails with `EBADF` without closing it; a `close_range` over one
/// closes the rest of its range. Returns the result to give the Tool instead of
/// running the call, or `None` to run the call as asked.
///
/// # Safety
///
/// As [`close_range_preserving_fds`]: `number` and `args` are a `close` or
/// `close_range` the Tool runs for the guest, in the guest's own descriptor
/// table, whether the guest's call forwarded unchanged or one the Tool issues
/// on the guest's behalf. Every descriptor it closes, other than the
/// runtime's own (which are spared), is the guest's to close, and the caller
/// holds no live owner or borrow of one.
pub unsafe fn protect_forwarded_descriptor_change(number: i64, args: [u64; 6]) -> Option<i64> {
    if !is_descriptor_change_left_to_tool(number) {
        return None;
    }
    let (mut protected, count) = protected_descriptors(true);
    let protected = &mut protected[..count];
    if protected.is_empty() {
        return None;
    }
    if number == libc::SYS_close && protected.contains(&reserved_fds::descriptor_arg(&args, 0)) {
        Some(-i64::from(libc::EBADF))
    } else if number == libc::SYS_close_range && reserved_fds::close_range_covers(&args, protected)
    {
        Some(unsafe { close_range_preserving_args(args, protected) })
    } else {
        None
    }
}

/// The descriptor-closing calls a Tool must see (see
/// [`protect_runtime_descriptors_before_tool`]).
fn is_descriptor_change_left_to_tool(number: i64) -> bool {
    matches!(number, libc::SYS_close | libc::SYS_close_range)
}

unsafe fn protect_runtime_descriptors_inner(
    event: &mut SyscallEvent,
    guest_syscall: bool,
    leave_descriptor_changes_to_tool: bool,
    extra: Option<u64>,
) -> bool {
    if leave_descriptor_changes_to_tool && is_descriptor_change_left_to_tool(event.number) {
        return false;
    }
    let (slots, mut count) = protected_descriptors(guest_syscall);
    let mut protected = [u64::MAX; PROTECTED_FD_CAPACITY + 1];
    protected[..count].copy_from_slice(&slots[..count]);
    if let Some(fd) = extra
        && !protected[..count].contains(&fd)
    {
        protected[count] = fd;
        count += 1;
    }
    protected[..count].sort_unstable();
    let protected = &mut protected[..count];
    if protected.is_empty() {
        return false;
    }
    if guest_syscall {
        match unsafe { make_room_for_guest_descriptor(event, protected) } {
            GuestTarget::NotThis => {}
            GuestTarget::Proceed => return false,
            GuestTarget::Refuse(result) => {
                event.result = result;
                return true;
            }
        }
    }
    if let Some(errno) =
        reserved_fds::refusal_errno_before_descriptor_match(event.number, &event.args)
    {
        // Linux answers this shape before any descriptor lookup (for
        // example an undefined perf_event_open flag: EINVAL), whether or
        // not an argument names a protected descriptor.
        event.result = -errno;
    } else if event.number == libc::SYS_close && protected.contains(&fd_arg(event, 0)) {
        event.result = -i64::from(libc::EBADF);
    } else if event.number == libc::SYS_close_range
        && reserved_fds::close_range_covers(&event.args, protected)
    {
        event.result = unsafe { close_range_preserving_fds(event, protected) };
    } else if let Some(result) = protected
        .iter()
        .find_map(|&fd| reserved_fds::epoll_wait_result(event.number, &event.args, fd))
    {
        event.result = result;
    } else if protected.iter().any(|&fd| {
        syscall_targets_event_fd(event, fd)
            || (guest_syscall
                && reserved_fds::socket_call_names_descriptor(event.number, &event.args, fd))
            || (extra == Some(fd)
                && reserved_fds::socket_call_names_descriptor(event.number, &event.args, fd))
    }) {
        event.result = -i64::from(libc::EBADF);
    } else {
        return false;
    }
    true
}

/// How many of a guest `sendmmsg`'s messages one dispatch carries on the
/// copy ([`dispatch_with_scm_rights_copy`]): one. The caller issues one
/// dispatch per message, in order, until the whole vector is sent or one
/// message fails. Linux stores each sent message's `msg_len` into the
/// caller's vector before it sends the next, and stops at a store that
/// fails. With one message per dispatch the runtime makes that store
/// itself, into the guest's vector, after the send and before any later
/// message is sent. Linux clamps vlen to UIO_MAXIOV (1024).
pub const SCM_COPY_MESSAGES: usize = 1;
/// The control data one call copies. Linux's own limit is
/// net.core.optmem_max.
pub const SCM_COPY_CONTROL_BYTES: usize = 4096;
/// The bytes of a 64-bit `struct user_msghdr`, which Linux reads for each
/// message, and where its `msg_control` and `msg_controllen` sit.
const MSGHDR_BYTES: usize = 56;
const MSG_IOV: usize = 16;
const MSG_IOVLEN: usize = 24;
const MSG_CONTROL: usize = 32;
const MSG_CONTROLLEN: usize = 40;
/// The size of a `struct mmsghdr`, and where its `msg_len` sits.
const MMSGHDR_BYTES: usize = 64;
const MMSG_LEN: usize = 56;

/// A guest `sendmsg`'s or `sendmmsg`'s message headers and control data,
/// copied into runtime memory and checked, for the kernel to read in place of
/// the guest's (<https://github.com/facebookexperimental/reverie/issues/56>).
struct ScmRightsCopy {
    /// One `struct mmsghdr` per message; a `sendmsg` uses the first one's
    /// `msghdr`.
    headers: [[u64; MMSGHDR_BYTES / 8]; SCM_COPY_MESSAGES],
    control: [u64; SCM_COPY_CONTROL_BYTES / 8],
    messages: usize,
}

/// Entry `index` of a copy's headers, as bytes. It borrows the headers alone,
/// never the whole copy, whose control words a raw pointer addresses.
fn header_bytes(
    headers: &mut [[u64; MMSGHDR_BYTES / 8]; SCM_COPY_MESSAGES],
    index: usize,
) -> &mut [u8] {
    // SAFETY: each entry is MMSGHDR_BYTES of plain u64 words.
    unsafe { core::slice::from_raw_parts_mut(headers[index].as_mut_ptr().cast(), MMSGHDR_BYTES) }
}

/// Copies `buffer.len()` bytes of guest memory at `address` into `buffer`,
/// reading them the way Linux reads the guest's own call. The copy is
/// `process_vm_writev` from this process (`pid`, which the caller reads once
/// for all of a call's copies) to itself, issued through the guest
/// gate with the interrupted guest's protection-key rights `guest_pkru` (the
/// rights the forwarded call itself runs under; `None` where none were
/// observed). The kernel reads its source side with `copy_from_user` under
/// those rights, so what the guest's sendmsg could read is read here: a
/// write-only page, and a `VM_PFNMAP` page such as a perf ring buffer, which
/// `process_vm_readv`'s page lookup refuses (mm/gup.c `check_vma_flags`). A
/// page under a key the guest denies is refused, as Linux refuses it. The
/// runtime buffer is the remote side, pinned by GUP, which checks no key.
/// Anything short of every byte fails: a negative result is returned as it is
/// (a guest seccomp filter can choose it), and a short or zero count is
/// EFAULT.
fn copy_from_guest(
    pid: u64,
    address: u64,
    buffer: &mut [u8],
    guest_pkru: Option<u32>,
) -> Result<(), i64> {
    let copied = count_from_guest(pid, address, buffer, guest_pkru);
    if copied == buffer.len() as i64 {
        Ok(())
    } else if copied < 0 {
        Err(copied)
    } else {
        Err(-i64::from(libc::EFAULT))
    }
}

/// [`copy_from_guest`]'s call, with its result as it is: the bytes copied, or a
/// negative errno. Linux copies none of a nonempty buffer only with an errno,
/// so 0 is a filter's answer in its place. The steady state's filter-program
/// screen (`guest::host`) needs that difference.
pub(super) fn count_from_guest(
    pid: u64,
    address: u64,
    buffer: &mut [u8],
    guest_pkru: Option<u32>,
) -> i64 {
    let source = libc::iovec {
        iov_base: address as *mut libc::c_void,
        iov_len: buffer.len(),
    };
    let target = libc::iovec {
        iov_base: buffer.as_mut_ptr().cast(),
        iov_len: buffer.len(),
    };
    let args = [
        pid,
        (&raw const source) as u64,
        1,
        (&raw const target) as u64,
        1,
        0,
    ];
    // SAFETY: the iovecs and the buffer are this frame's and outlive the
    // call; the kernel writes only `buffer`.
    unsafe { crate::trap::raw_syscall6_with_result(libc::SYS_process_vm_writev, args, guest_pkru) }
        .result
}

/// Writes `bytes` to guest memory at `address` the way Linux writes the
/// guest's own call's results: by `process_vm_readv` from this process to
/// itself through the guest gate with the guest's rights `guest_pkru`, whose
/// destination side the kernel writes with `copy_to_user` under those rights.
/// False unless every byte was written.
fn write_to_guest(address: u64, bytes: &[u8], guest_pkru: Option<u32>) -> bool {
    let target = libc::iovec {
        iov_base: address as *mut libc::c_void,
        iov_len: bytes.len(),
    };
    let source = libc::iovec {
        iov_base: bytes.as_ptr() as *mut libc::c_void,
        iov_len: bytes.len(),
    };
    let pid = unsafe { raw_syscall6(libc::SYS_getpid, [0; 6]) };
    if pid <= 0 {
        return false;
    }
    let args = [
        pid as u64,
        (&raw const target) as u64,
        1,
        (&raw const source) as u64,
        1,
        0,
    ];
    // SAFETY: the iovecs and `bytes` are this frame's; the kernel writes only
    // guest memory, under the guest's rights, as the guest's own call would.
    unsafe { crate::trap::raw_syscall6_with_result(libc::SYS_process_vm_readv, args, guest_pkru) }
        .result
        == bytes.len() as i64
}

/// Runs `dispatch` on `event`, a genuine guest syscall not yet run. A guest
/// `sendmsg` or `sendmmsg` runs on a runtime-owned copy of its message headers
/// and control data (<https://github.com/facebookexperimental/reverie/issues/56>):
///
/// - Each message's 56-byte `msghdr` is copied, then its control data when
///   `msg_controllen` is above 0 (`copy_from_guest`, which reads what the
///   guest's own call could read, with the interrupted guest's protection-key
///   rights). In the copy, every reserved descriptor that `SCM_RIGHTS` data
///   names becomes -1 ([`reserved_fds::scm_rights_hide_reserved`]), and each
///   copied header's `msg_control` points at the copied control data.
/// - The call's message pointer (and a `sendmmsg`'s count) then point at the
///   copy for the Tool's handling and the kernel's read; this frame holds the
///   copy until the call returns. Nothing else can change it between the
///   check and the read: not another process writing shared memory, not an
///   I/O completion, not a guest thread. `msg_name` and the iovec stay guest
///   memory: only the control data carries descriptors.
/// - Linux runs every check of its own, in its own order, on the copy. Its
///   only reader of `SCM_RIGHTS` numbers is `scm_fp_copy` (net/core/scm.c),
///   reached for AF_UNIX only. It fails the call with EBADF for a -1 as for
///   any number the caller does not have open, before AF_UNIX queues any of
///   the message (net/unix/af_unix.c: `scm_send` comes first). Netlink
///   refuses the record with EINVAL before any lookup, and a family such as
///   IP ignores it (net/core/sock.c `__sock_cmsg_send`): the answers Linux
///   gives for a closed number.
/// - A `sendmmsg` carries one message per dispatch ([`SCM_COPY_MESSAGES`]),
///   with control data or without; the caller dispatches once per message
///   until the whole vector is sent. Linux sends messages in order, stores
///   each sent message's `msg_len` into the caller's vector before it sends
///   the next, and stops at a store that fails, answering EFAULT when it has
///   counted no message (net/socket.c `__sys_sendmmsg`). After each dispatch,
///   the sent message's `msg_len`, which the kernel wrote into the copy, is
///   stored into the guest's vector with the guest's rights, before the next
///   message is dispatched. When a later message's dispatch or store fails
///   after earlier messages went out, the result is the count already sent,
///   not that error; an error on the first message is the result itself. A
///   -1 in a message fails that message as Linux fails it for a closed
///   number. The guest's own arguments are put back.
/// - The call never runs after a failed copy of its first message. A header
///   or control data that cannot be copied ends the call with the copy's
///   error (EFAULT, or an error a guest seccomp filter chose), and a first
///   message's control data over [`SCM_COPY_CONTROL_BYTES`] ends it with
///   ENOBUFS, Linux's answer for control data over its own limit. A later
///   message that cannot be copied, or whose control data is over the
///   bound, ends the call with the count already sent, as Linux does; the
///   guest's retry of the remainder meets it as a first message.
///
/// The Tool sees the copy. During `dispatch`, `args[1]` is the copy's address
/// and a `sendmmsg`'s `args[2]` the count carried (1), and the result there is
/// the kernel's, before a failed `msg_len` store makes it EFAULT. The copy
/// lives in this frame, so the call must be issued before `dispatch` returns:
/// the local forward and an inline injection are, and a kernel restart reuses
/// the live frame.
///
/// The copy, and the iovecs its `process_vm_*` calls pass, are on the
/// dispatching frame's stack, which the kernel reads with the guest's rights.
/// That stack is key-zero runtime memory, so a guest whose rights deny key
/// zero gets EFAULT. This needs guest-readable dispatch stacks: if the keyed
/// owner (`tool_region_keyed`) ever keys the callback stacks, every guest
/// sendmsg made while a reserved descriptor exists fails with EFAULT.
///
/// # Safety
///
/// As [`protect_runtime_descriptors`]: `event` is a genuine guest syscall of
/// this thread, not yet run. `dispatch` runs it once per message carried (a
/// `sendmmsg` may therefore run it several times, once for each message the
/// guest asked to send), always before this returns, and keeps no pointer
/// from its arguments.
pub unsafe fn dispatch_with_scm_rights_copy(
    event: &mut SyscallEvent,
    mut dispatch: impl FnMut(&mut SyscallEvent),
) {
    let sendmmsg = event.number == libc::SYS_sendmmsg;
    if !sendmmsg && event.number != libc::SYS_sendmsg {
        return dispatch(event);
    }
    // vlen is an unsigned int; a vlen of 0 sends nothing and reads nothing.
    // Linux clamps vlen to UIO_MAXIOV (1024) (net/socket.c `__sys_sendmmsg`);
    // the loop clamps it the same way, so at most 1024 messages are sent,
    // each from the checked copy.
    let wanted = if sendmmsg {
        (event.args[2] as u32 as usize).min(1024)
    } else {
        1
    };
    if wanted == 0 {
        return dispatch(event);
    }
    // The interrupted guest's rights, which the forwarded call runs under.
    let guest_pkru = event.guest_pkru;
    let guest_args = event.args;
    let stride = if sendmmsg { MMSGHDR_BYTES as u64 } else { 0 };
    // One dispatch carries one message on the checked copy. A sendmmsg is
    // issued as one dispatch per message, in order, until every message is
    // sent or one fails: Linux's own sendmmsg may return a short count, but
    // a blocking guest call that asked for all of them must not lose the
    // rest to the copy's framing. When a later message's kernel dispatch
    // fails after earlier ones went out, or its header cannot be copied,
    // the result is the count sent, not the error, as on Linux: a later
    // message's header or control data that cannot be copied, and
    // control data over the copy's bound, answer the count too. The only
    // result that stays after sends is a named Tool refusal, kept through
    // `unsupported_refusal` below.
    let mut sent = 0usize;
    for index in 0..wanted {
        // The descriptor state and this process's identity are re-read
        // before every dispatch: a blocking call spans many dispatches,
        // the Tool's dispatch may fork, and other threads of this process
        // open and close runtime descriptors meanwhile.
        let (protected, count) = protected_descriptors(true);
        let reserved = &protected[..count];
        if reserved.is_empty() && index == 0 {
            // Nothing was protected at entry: the vector runs as the
            // guest wrote it, in one dispatch, as before this loop. Once
            // the copy loop has started it keeps copying message by
            // message even if the set empties mid-call, so a descriptor
            // another thread makes the runtime open while a later
            // dispatch blocks is still hidden from the messages after it.
            event.args = guest_args;
            if sendmmsg {
                event.args[1] = guest_args[1].wrapping_add(stride * sent as u64);
                event.args[2] = (wanted - sent) as u64;
            }
            dispatch(event);
            if sendmmsg && event.result > 0 {
                event.result += sent as i64;
            } else if sendmmsg
                && event.result < 0
                && sent > 0
                && event.unsupported_refusal.is_none()
            {
                // A named Tool refusal stays the result; a plain kernel
                // failure after sends answers the count, as on Linux.
                event.result = sent as i64;
            }
            event.args = guest_args;
            return;
        }
        let pid = unsafe { raw_syscall6(libc::SYS_getpid, [0; 6]) };
        if pid <= 0 {
            event.result = if sent > 0 {
                sent as i64
            } else if pid < 0 {
                pid
            } else {
                -i64::from(libc::EFAULT)
            };
            event.args = guest_args;
            return;
        }
        let pid = pid as u64;
        let mut copy = ScmRightsCopy {
            headers: [[0; MMSGHDR_BYTES / 8]; SCM_COPY_MESSAGES],
            control: [0; SCM_COPY_CONTROL_BYTES / 8],
            messages: 0,
        };
        let control_base = copy.control.as_mut_ptr().cast::<u8>();
        let source = guest_args[1].wrapping_add(stride * index as u64);
        let entry = header_bytes(&mut copy.headers, 0);
        let refused = match copy_from_guest(pid, source, &mut entry[..MSGHDR_BYTES], guest_pkru) {
            Err(result) => Some(result),
            Ok(()) => {
                let length = u64::from_ne_bytes(
                    entry[MSG_CONTROLLEN..MSG_CONTROLLEN + 8]
                        .try_into()
                        .unwrap(),
                );
                let pointer =
                    u64::from_ne_bytes(entry[MSG_CONTROL..MSG_CONTROL + 8].try_into().unwrap());
                if length == 0 || length > i32::MAX as u64 {
                    // No control data, or more than Linux takes: it answers
                    // ENOBUFS at this message before reading any.
                    None
                } else if length > SCM_COPY_CONTROL_BYTES as u64 {
                    Some(-i64::from(libc::ENOBUFS))
                } else {
                    let length = length as usize;
                    // SAFETY: length is within the control words.
                    let area = unsafe { core::slice::from_raw_parts_mut(control_base, length) };
                    match copy_from_guest(pid, pointer, area, guest_pkru) {
                        Err(result) => Some(result),
                        Ok(()) => {
                            reserved_fds::scm_rights_hide_reserved(area, reserved);
                            entry[MSG_CONTROL..MSG_CONTROL + 8]
                                .copy_from_slice(&(area.as_ptr() as u64).to_ne_bytes());
                            None
                        }
                    }
                }
            }
        };
        if let Some(result) = refused {
            if sent > 0 {
                // Linux answers the count already sent when a later
                // message cannot be read or copied, header and control
                // data alike (net/socket.c `__sys_sendmmsg` breaks out
                // and returns the datagrams sent). The guest's retry of
                // the remainder then meets the same failure on its first
                // message, where it is the result itself.
                event.unsupported_refusal = None;
                event.result = sent as i64;
            } else {
                event.result = result;
            }
            event.args = guest_args;
            return;
        }
        copy.messages = 1;
        // The message's total iovec length, read from the guest now, for
        // the partial-send stop below.
        let iov_total = if sendmmsg {
            guest_iov_total(pid, &*entry, guest_pkru)
        } else {
            None
        };
        event.args = guest_args;
        event.args[1] = copy.headers.as_mut_ptr() as u64;
        if sendmmsg {
            event.args[2] = 1;
        }
        dispatch(event);
        if event.result < 0 {
            if sent > 0 && event.unsupported_refusal.is_none() {
                // A plain kernel failure after sends answers the count,
                // as on Linux. A named Tool refusal
                // (`unsupported_refusal`) stays the result instead: the
                // typed refusal behind a result must be that result.
                event.result = sent as i64;
            }
            event.args = guest_args;
            return;
        }
        if sendmmsg {
            if event.result == 0 {
                event.unsupported_refusal = None;
                event.result = sent as i64;
                event.args = guest_args;
                return;
            }
            // This message was sent, in whole or in part. Linux stores its
            // msg_len into the caller's vector after the send and before
            // the next message; the runtime makes that store into the
            // guest's vector, with the guest's rights, now. write_to_guest
            // reads this process's id again: the Tool's dispatch may have
            // forked.
            let target = guest_args[1]
                .wrapping_add(stride * index as u64)
                .wrapping_add(MMSG_LEN as u64);
            let entry = header_bytes(&mut copy.headers, 0);
            let stored_len = u32::from_ne_bytes(entry[MMSG_LEN..MMSG_LEN + 4].try_into().unwrap());
            if !write_to_guest(target, &entry[MMSG_LEN..MMSG_LEN + 4], guest_pkru) {
                if sent > 0 {
                    event.unsupported_refusal = None;
                }
                event.result = if sent > 0 {
                    sent as i64
                } else {
                    -i64::from(libc::EFAULT)
                };
                event.args = guest_args;
                return;
            }
            sent += 1;
            // A partly sent message ends the call, as Linux stops at its
            // msg_data_left check: the next message's bytes would otherwise
            // continue this message's stream. An unreadable iovec ends it
            // too, since fullness cannot be shown.
            if iov_total.is_none_or(|total| (stored_len as u64) < total) {
                event.result = sent as i64;
                event.args = guest_args;
                return;
            }
        } else {
            event.args = guest_args;
            return;
        }
    }
    if sendmmsg {
        event.unsupported_refusal = None;
        event.result = sent as i64;
    }
    event.args = guest_args;
}

/// The total length of the iovecs a copied message header names, read from
/// the guest, or `None` when any of it cannot be read. `header` is the
/// runtime's checked copy of the guest's `struct msghdr` (56 bytes, without
/// the `mmsghdr` length word).
fn guest_iov_total(pid: u64, header: &[u8], guest_pkru: Option<u32>) -> Option<u64> {
    let pointer = u64::from_ne_bytes(header[MSG_IOV..MSG_IOV + 8].try_into().unwrap());
    let count = u64::from_ne_bytes(header[MSG_IOVLEN..MSG_IOVLEN + 8].try_into().unwrap());
    if count > 1024 {
        return None;
    }
    let mut total = 0u64;
    for at in 0..count {
        let mut iovec = [0u8; 16];
        copy_from_guest(pid, pointer.wrapping_add(at * 16), &mut iovec, guest_pkru).ok()?;
        let length = u64::from_ne_bytes(iovec[8..16].try_into().unwrap());
        total = total.checked_add(length)?;
    }
    Some(total)
}

/// Same runtime descriptor protections plus the mapped owner's actual sealed
/// input lease. The ordinary owned startup socket is not an extra reserved FD.
/// # Safety
/// Same ownership contract as protect_runtime_descriptors; `extra` is borrowed
/// from the sole retained NativeControl, not a new descriptor close authority.
#[cfg(all(feature = "loader-private-runtime", target_env = "musl"))]
pub(crate) unsafe fn protect_tool_init_descriptors(
    event: &mut SyscallEvent,
    extra: Option<u64>,
) -> bool {
    unsafe { protect_runtime_descriptors_inner(event, false, false, extra) }
}

/// What to do with a guest syscall that may create a descriptor at a number
/// the runtime holds.
enum GuestTarget {
    /// Not such a call: protect as usual.
    NotThis,
    /// The number is free now; run the guest's call.
    Proceed,
    /// The call fails as Linux would fail it, before anything moved.
    Refuse(i64),
}

/// A guest `dup2`/`dup3` onto a number the runtime holds, or a guest
/// `F_DUPFD`/`F_DUPFD_CLOEXEC` whose answer would be such a number, is an
/// ordinary operation the guest is entitled to: to the guest that number is
/// free. The runtime moves its descriptor off that number
/// ([`relocate_runtime_fd`]) and lets the guest's call run with its native
/// outcome; see [`make_room_for_dup`] and [`make_room_for_f_dupfd`].
unsafe fn make_room_for_guest_descriptor(event: &SyscallEvent, protected: &[u64]) -> GuestTarget {
    match event.number {
        number if crate::arch::is_dup_number(number) => unsafe {
            make_room_for_dup(event, protected)
        },
        libc::SYS_fcntl
            if matches!(
                event.args[1] as u32 as libc::c_int,
                libc::F_DUPFD | libc::F_DUPFD_CLOEXEC
            ) =>
        unsafe { make_room_for_f_dupfd(event, protected) },
        _ => GuestTarget::NotThis,
    }
}

/// A guest `dup2`/`dup3` that names a runtime number as its source or target
/// gets Linux's answer, checked in Linux's order (sys_dup2, ksys_dup3) before
/// anything moves: `dup3` flags other than `O_CLOEXEC` (`EINVAL`), a `dup3`
/// whose source and target are the same number (`EINVAL`), then a runtime
/// source, which is not open as far as the guest knows (`EBADF`), a target at
/// or above `RLIMIT_NOFILE` (`EBADF`) and a source that is not open (`EBADF`).
/// Only then does the runtime move its descriptor off the target.
unsafe fn make_room_for_dup(event: &SyscallEvent, protected: &[u64]) -> GuestTarget {
    let source = fd_arg(event, 0);
    let target = fd_arg(event, 1);
    let hidden_source = protected.contains(&source);
    if !hidden_source && !protected.contains(&target) {
        return GuestTarget::NotThis;
    }
    if event.number == libc::SYS_dup3
        && (fd_arg(event, 2) & !(libc::O_CLOEXEC as u64) != 0 || source == target)
    {
        return GuestTarget::Refuse(-i64::from(libc::EINVAL));
    }
    if hidden_source || soft_nofile_limit().is_some_and(|soft| target >= soft) {
        return GuestTarget::Refuse(-i64::from(libc::EBADF));
    }
    match descriptor_is_open(source as libc::c_int) {
        Ok(true) => {}
        Ok(false) => return GuestTarget::Refuse(-i64::from(libc::EBADF)),
        // The check of the runtime's old number after the move would go
        // unanswered too: refuse while nothing has moved.
        Err(error) => return GuestTarget::Refuse(errno_of(error)),
    }
    match unsafe { relocate_runtime_fd(target as libc::c_int) } {
        Ok(()) => GuestTarget::Proceed,
        Err(errno) => GuestTarget::Refuse(errno),
    }
}

/// A guest `F_DUPFD`/`F_DUPFD_CLOEXEC` gets the number Linux would give it: the
/// lowest at or above its minimum that is free or the runtime's. After the
/// guest's source checks out (`F_GETFD`; otherwise the guest's call fails as
/// it would), the runtime makes the same call on one of its own descriptors
/// and closes the result, which yields the lowest free number (or the same
/// `EINVAL`/`EMFILE`) without touching the guest's file: closing a duplicate of
/// the guest's file would drop the process's POSIX locks on it
/// (locks_remove_posix in filp_flush) and flush it. The lowest runtime number
/// below that free number is the guest's answer, and the runtime moves its
/// descriptor off it. A probe that survives its close (a seccomp filter the
/// guest installed can fake one) is recorded as the runtime's and made
/// close-on-exec, and a number
/// that cannot move (a native-exec lease, or none free) leaves the guest's
/// call to take the next free number, as before.
///
/// A vfork completion end is never the probe's descriptor. The probe
/// holds a duplicate that no slot names until its close, so a sibling's
/// fork in that window would copy a writing end the child doesn't know
/// to close, and a close a filter fakes would leave that duplicate
/// recorded in this process, where its parent could never see end of
/// file. The other runtime descriptors carry neither risk, and a list
/// holding nothing else leaves the guest's call to take the next free
/// number.
unsafe fn make_room_for_f_dupfd(event: &SyscallEvent, protected: &[u64]) -> GuestTarget {
    let source = fd_arg(event, 0);
    let minimum = fd_arg(event, 2);
    if protected.contains(&source)
        || !protected.iter().any(|&fd| fd >= minimum)
        || !descriptor_is_open(source as libc::c_int).unwrap_or(false)
    {
        return GuestTarget::NotThis;
    }
    let Ok(_blocked) = block_all_signals() else {
        return GuestTarget::NotThis;
    };
    let mut probe = -i64::from(libc::EBADF);
    for &own in protected {
        // Checked against the slots as they stand, not the caller's
        // snapshot alone: a number in that snapshot may have become a
        // completion end since it was taken.
        if vfork_completion_slot_at(own as libc::c_int).is_some() {
            continue;
        }
        // The guest's own command and minimum, on a runtime descriptor.
        probe = unsafe {
            raw_syscall6(
                libc::SYS_fcntl,
                [own, event.args[1], event.args[2], 0, 0, 0],
            )
        };
        if probe != -i64::from(libc::EBADF) {
            break;
        }
    }
    let free = if probe >= 0 {
        unsafe { raw_syscall6(libc::SYS_close, [probe as u64, 0, 0, 0, 0, 0]) };
        record_survivor_or_exit(probe as libc::c_int);
        if is_recorded(probe as libc::c_int) {
            // The record does not outlive this image: a survivor made with the
            // guest's F_DUPFD must not reach the next one either.
            unsafe {
                raw_syscall6(
                    libc::SYS_fcntl,
                    [
                        probe as u64,
                        libc::F_SETFD as u64,
                        libc::FD_CLOEXEC as u64,
                        0,
                        0,
                        0,
                    ],
                )
            };
        }
        probe as u64
    } else if probe == -i64::from(libc::EMFILE) {
        // Every number from `minimum` up to the limit is taken.
        match soft_nofile_limit() {
            Some(limit) => limit,
            None => return GuestTarget::NotThis,
        }
    } else {
        // EINVAL (a minimum at or above the limit): the guest's call fails the
        // same way.
        return GuestTarget::NotThis;
    };
    match protected
        .iter()
        .copied()
        .filter(|&fd| fd >= minimum && fd < free)
        .min()
    {
        Some(target) if unsafe { relocate_runtime_fd(target as libc::c_int) }.is_ok() => {
            GuestTarget::Proceed
        }
        _ => GuestTarget::NotThis,
    }
}

/// Moves the runtime's descriptor at `fd` off that number, for a guest call
/// about to take it, with every signal blocked ([`block_all_signals`]):
///
/// - the Tool output socket moves to another free number (see
///   [`runtime_fd_minimums`]), or, when none is free, is given up (see
///   [`reserve_tool_output_fd`]);
/// - the coordinator connection moves (`CoordinatorRpc::relocate`);
/// - this thread's performance counter moves (`clock::relocate_rcb_counter`);
/// - a vfork completion end moves (`relocate_vfork_completion`), and a
///   table with no free number refuses rather than giving it up;
/// - any other recorded number (a fork child's inherited copy, an old number a
///   faked close left) is closed and forgotten.
///
/// All or nothing for the guest: when the old number survives its close (a
/// seccomp filter the guest installed can fake one), it stays recorded, and so
/// protected, whatever the guest's call then does; a successful guest call
/// that takes the number replaces it, and the record goes then
/// ([`observe_guest_descriptor_change`]). A native-exec lease cannot move:
/// `EBADF`. Returns the negated errno when nothing moved.
unsafe fn relocate_runtime_fd(fd: libc::c_int) -> Result<(), i64> {
    let _blocked = block_all_signals().map_err(errno_of)?;
    if LIFECYCLE_PIPE_FD.load(Ordering::Acquire) == fd {
        // Never given up, as the Tool's socket may be: losing it loses
        // the end of the run, so a failed move fails the table instead.
        let mut moved = -1;
        for minimum in runtime_fd_minimums() {
            moved = crate::r#unsafe::duplicate_descriptor_above(fd, minimum);
            if moved >= 0 {
                break;
            }
        }
        if moved < 0 {
            if LIFECYCLE_PIPE_FD.load(Ordering::Acquire) != fd {
                return Ok(());
            }
            #[cfg(feature = "coordinator-rpc")]
            if let Some(table) = crate::fork::lifecycle_table::table() {
                table.fail(crate::fork::lifecycle_table::TableFailure::PipeLost);
            }
            return Err(-i64::from(libc::EMFILE));
        }
        if LIFECYCLE_PIPE_FD
            .compare_exchange(fd, moved as i32, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            // Another thread moved it first. Our copy goes, and `fd` may
            // already hold that thread's guest file, so we don't touch it.
            crate::r#unsafe::close_descriptor(moved as i32);
            return Ok(());
        }
        crate::r#unsafe::close_descriptor(fd);
    } else if TOOL_OUTPUT_FD.load(Ordering::Acquire) == fd {
        unsafe { relocate_tool_output(fd) };
    } else if COORDINATOR_FD.load(Ordering::Acquire) == fd || is_coordinator_conn_fd(fd) {
        relocate_coordinator(fd).map_err(errno_of)?;
        crate::r#unsafe::close_descriptor(fd);
    } else if let Some(moved) = relocate_vfork_completion(fd) {
        // Its own survivor check compared the socket's identity. The
        // general one below only asks whether the number is open, so
        // running it here would record a sibling's new descriptor.
        return moved;
    } else if is_recorded(fd) {
        if !relocate_counter(fd).map_err(errno_of)? {
            crate::r#unsafe::close_descriptor(fd);
            forget_recorded_fd(fd);
        }
    } else {
        return Err(-i64::from(libc::EBADF));
    }
    record_survivor_or_exit(fd);
    Ok(())
}

/// `error`'s errno, negated, as a syscall result (`EBADF` when it has none).
fn errno_of(error: io::Error) -> i64 {
    -i64::from(error.raw_os_error().unwrap_or(libc::EBADF))
}

/// Records `fd` if it survived the runtime's close of it ([`record_if_open`]).
/// When that cannot be done (the record is full, or the kernel will not say
/// whether `fd` is open), a runtime descriptor could be left reachable, so the
/// process ends (status 126) rather than let the guest run on.
fn record_survivor_or_exit(fd: libc::c_int) {
    if record_if_open(fd).is_err() {
        unsafe { crate::guest::support::exit_now(126) };
    }
}

/// After a guest `dup2`, `dup3` or `F_DUPFD`/`F_DUPFD_CLOEXEC` ran
/// (`runtime_seam::process_tool_syscall_with`): the number it returned now
/// holds the guest's descriptor, so a record of that number (an old runtime
/// number that survived a faked close, kept protected in case the call
/// failed; see `relocate_runtime_fd`) is forgotten.
pub fn observe_guest_descriptor_change(event: &SyscallEvent) {
    let creates = crate::arch::is_dup_number(event.number)
        || (event.number == libc::SYS_fcntl
            && matches!(
                event.args[1] as u32 as libc::c_int,
                libc::F_DUPFD | libc::F_DUPFD_CLOEXEC
            ));
    if creates && event.result >= 0 {
        forget_recorded_fd(event.result as libc::c_int);
    }
}

/// Moves the installed Tool's coordinator connection off `fd`
/// (`CoordinatorRpc::relocate`); without a coordinator RPC in this build,
/// fails with `EBADF`.
fn relocate_coordinator(fd: libc::c_int) -> io::Result<()> {
    #[cfg(feature = "coordinator-rpc")]
    {
        crate::guest::installed_tool::relocate_coordinator(fd).map(|_| ())
    }
    #[cfg(not(feature = "coordinator-rpc"))]
    {
        let _ = fd;
        Err(io::Error::from_raw_os_error(libc::EBADF))
    }
}

/// Moves this thread's performance counter off `fd` when `fd` is its number
/// (`clock::relocate_rcb_counter`) and says whether it did; without the clock
/// in this build there is no counter to move.
fn relocate_counter(fd: libc::c_int) -> io::Result<bool> {
    #[cfg(feature = "rcb-clock")]
    {
        crate::guest::clock::relocate_rcb_counter(fd).map(|moved| moved.is_some())
    }
    #[cfg(not(feature = "rcb-clock"))]
    {
        let _ = fd;
        Ok(false)
    }
}

/// Moves the Tool output socket off `tool`, its current number, to another
/// free number ([`runtime_fd_minimums`]) and closes `tool`. When no number is
/// free, gives the socket up instead (see [`reserve_tool_output_fd`]). No
/// unprotected copy of the socket is left behind on any path.
unsafe fn relocate_tool_output(tool: libc::c_int) {
    let moved = dup_into_runtime_range(tool);
    let replacement = if moved >= 0 { moved as i32 } else { -1 };
    if TOOL_OUTPUT_FD
        .compare_exchange(tool, replacement, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        if moved >= 0 {
            unsafe { raw_syscall6(libc::SYS_close, [moved as u64, 0, 0, 0, 0, 0]) };
        }
        return;
    }
    if moved < 0 {
        // No descriptor to move the socket to: tell its reader the output is
        // incomplete, then give it up.
        if let Some(message) = TOOL_OUTPUT_RETIREMENT.get() {
            send_retirement(tool, message);
        }
    }
    // The socket lives on as `moved`, or not at all; the guest's call gets the
    // old number.
    unsafe { raw_syscall6(libc::SYS_close, [tool as u64, 0, 0, 0, 0, 0]) };
}

/// Runs a guest `close_range` without closing any of `preserved`, which is sorted.
///
/// # Safety
///
/// `event` must be a `close_range` the guest asked for: the descriptors in its
/// range other than `preserved` are closed.
/// The caller must hold no live owner or borrow (`OwnedFd`, `File`,
/// `BorrowedFd` and the like) of a descriptor the call closes, other than
/// those in `preserved`; a descriptor the guest closes is the guest's to
/// close.
pub unsafe fn close_range_preserving_fds(event: &SyscallEvent, preserved: &[u64]) -> i64 {
    unsafe { close_range_preserving_args(event.args, preserved) }
}

/// [`close_range_preserving_fds`] on the call's raw argument registers.
///
/// # Safety
///
/// As [`close_range_preserving_fds`].
unsafe fn close_range_preserving_args(args: [u64; 6], preserved: &[u64]) -> i64 {
    unsafe {
        reserved_fds::close_range_sparing(&args, preserved, |number, args| {
            raw_syscall6(number, args)
        })
    }
}

/// Syscall argument `index` as the kernel reads a descriptor, `close_range`
/// bound or flags argument: the low 32 bits of the register. Comparing the full
/// register would let `fd | 1 << 32` reach the descriptor past a protection.
pub fn fd_arg(event: &SyscallEvent, index: usize) -> u64 {
    reserved_fds::descriptor_arg(&event.args, index)
}

/// Whether `event` operates on descriptor `event_fd` through one of its
/// descriptor arguments, by the shared rule
/// [`reserved_fds::names_descriptor`]. It does not cover the socket calls,
/// close, close_range or epoll readiness; [`protect_runtime_descriptors`]
/// checks all of those for the runtime's own descriptors.
pub fn syscall_targets_event_fd(event: &SyscallEvent, event_fd: u64) -> bool {
    reserved_fds::names_descriptor(event.number, &event.args, event_fd)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::guest::event::SyscallDispatch;

    /// The dup numbers to exercise: dup3 everywhere, plus dup2 where it
    /// exists (its error order differs: no flags EINVAL pre-check in the
    /// kernel, EBADF for a closed source including old == new).
    pub(crate) fn dup_numbers() -> Vec<i64> {
        let mut numbers = vec![libc::SYS_dup3];
        #[cfg(target_arch = "x86_64")]
        numbers.push(libc::SYS_dup2);
        numbers
    }

    /// Held by the tests here that take the signal-control record and
    /// assert on what it holds, so that one does not take another's.
    static SIGNAL_RECORD_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn lock_signal_record() -> std::sync::MutexGuard<'static, ()> {
        SIGNAL_RECORD_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Held by the tests here that record or take refused process
    /// creations (either channel), whose state is process-global
    /// atomics parallel libtest could otherwise share between them.
    static REFUSAL_RECORD_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn lock_refusal_record() -> std::sync::MutexGuard<'static, ()> {
        REFUSAL_RECORD_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn event(number: i64, args: [u64; 6]) -> SyscallEvent {
        SyscallEvent {
            number,
            args,
            instruction_pointer: 0x1234,
            result: 0,
            context: 0,
            stack_pointer: None,
            dispatch: SyscallDispatch::Trap,
            guest_pkru: None,
            unsupported_refusal: None,
        }
    }

    pub(crate) fn open_eventfd() -> libc::c_int {
        let fd = unsafe {
            raw_syscall6(
                libc::SYS_eventfd2,
                [0, libc::EFD_CLOEXEC as u64, 0, 0, 0, 0],
            )
        };
        assert!(fd >= 0, "eventfd2 failed: {fd}");
        fd as libc::c_int
    }

    pub(crate) fn is_open(fd: libc::c_int) -> bool {
        unsafe {
            raw_syscall6(
                libc::SYS_fcntl,
                [fd as u64, libc::F_GETFD as u64, 0, 0, 0, 0],
            ) >= 0
        }
    }

    /// Runs `body` in a forked child and requires it to finish without
    /// panicking. The registry and the descriptor table are process-wide, so a
    /// test that records a descriptor or changes the limit does it in a child,
    /// where it cannot reach a test running beside it. The child's SIGALRM ends
    /// it after 60 seconds, so a child stuck on a lock another test thread held
    /// at the fork fails the test instead of hanging it.
    pub(crate) fn in_child(body: impl FnOnce()) {
        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            unsafe { libc::alarm(60) };
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(body));
            unsafe { libc::_exit(if result.is_ok() { 0 } else { 125 }) };
        }
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "child status {status:#x}"
        );
    }

    /// [`in_child`] with the child's soft `RLIMIT_NOFILE` set to `soft`.
    pub(crate) fn in_child_with_soft_nofile(soft: libc::rlim_t, body: impl FnOnce()) {
        in_child(|| {
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            assert_eq!(
                unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
                0
            );
            assert!(limit.rlim_max >= soft, "hard limit {}", limit.rlim_max);
            limit.rlim_cur = soft;
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
            body();
        });
    }

    fn dup_at_least(fd: libc::c_int, minimum: libc::c_int) -> i64 {
        unsafe {
            raw_syscall6(
                libc::SYS_fcntl,
                [fd as u64, libc::F_DUPFD as u64, minimum as u64, 0, 0, 0],
            )
        }
    }

    /// Takes every free number at or above `minimum` (the child's inherited
    /// descriptors there count as taken too) until the table is full.
    fn fill_from(fd: libc::c_int, minimum: libc::c_int) {
        loop {
            let taken = dup_at_least(fd, minimum);
            if taken == -i64::from(libc::EMFILE) {
                return;
            }
            assert!(taken >= 0, "F_DUPFD failed: {taken}");
        }
    }

    /// An AF_UNIX datagram socket pair, close-on-exec.
    fn unix_pair() -> [libc::c_int; 2] {
        let mut pair = [0 as libc::c_int; 2];
        let kind = libc::SOCK_DGRAM | libc::SOCK_CLOEXEC;
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, kind, 0, pair.as_mut_ptr()) },
            0
        );
        pair
    }

    /// A pipe's read end: unlike eventfds, which share one inode, it has an
    /// inode of its own, so a received duplicate can be told apart.
    fn pipe_file() -> libc::c_int {
        let mut ends = [0 as libc::c_int; 2];
        assert_eq!(
            unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        ends[0]
    }

    fn inode(fd: libc::c_int) -> u64 {
        let mut stat: libc::stat = unsafe { core::mem::zeroed() };
        assert_eq!(unsafe { libc::fstat(fd, &mut stat) }, 0, "fstat {fd}");
        stat.st_ino
    }

    /// Control data of (level, type, payload words) entries in 8-byte words,
    /// each header's `cmsg_len` covering its payload and each entry starting
    /// `CMSG_ALIGN`ed, and its `msg_controllen`.
    fn cmsgs(entries: &[(i32, i32, &[i32])]) -> (Vec<u64>, usize) {
        let mut bytes = Vec::new();
        for &(level, kind, words) in entries {
            let start = bytes.len();
            bytes.extend_from_slice(&((16 + 4 * words.len()) as u64).to_ne_bytes());
            bytes.extend_from_slice(&level.to_ne_bytes());
            bytes.extend_from_slice(&kind.to_ne_bytes());
            for word in words {
                bytes.extend_from_slice(&word.to_ne_bytes());
            }
            bytes.resize(start + ((bytes.len() - start + 7) & !7), 0);
        }
        let length = bytes.len();
        let mut words = vec![0_u64; length.div_ceil(8).max(1)];
        for (index, chunk) in bytes.chunks(8).enumerate() {
            let mut word = [0_u8; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            words[index] = u64::from_ne_bytes(word);
        }
        (words, length)
    }

    /// One `SCM_RIGHTS` message carrying `fds`.
    fn rights(fds: &[libc::c_int]) -> (Vec<u64>, usize) {
        cmsgs(&[(libc::SOL_SOCKET, libc::SCM_RIGHTS, fds)])
    }

    /// A msghdr sending `iov`'s byte with `length` bytes of `control`.
    fn msghdr_with(iov: &mut libc::iovec, control: &mut [u64], length: usize) -> libc::msghdr {
        let mut message: libc::msghdr = unsafe { core::mem::zeroed() };
        message.msg_iov = iov;
        message.msg_iovlen = 1;
        if length > 0 {
            message.msg_control = control.as_mut_ptr().cast();
            message.msg_controllen = length as _;
        }
        message
    }

    /// Runs a guest send as `runtime_seam::process_tool_syscall_with` runs a
    /// guest syscall, with a dispatch that first runs `writer` (another writer
    /// of guest memory, after the check) and then the call itself, as a Tool's
    /// forward does. Returns the call's result.
    fn guest_send(number: i64, args: [u64; 6], writer: impl FnOnce()) -> i64 {
        let mut call = event(number, args);
        let mut writer = Some(writer);
        unsafe {
            dispatch_with_scm_rights_copy(&mut call, |call| {
                if let Some(writer) = writer.take() {
                    writer();
                }
                call.result = raw_syscall6(call.number, call.args);
            })
        };
        assert_eq!(call.args, args, "the guest's own arguments are put back");
        call.result
    }

    /// Every message queued on `socket`, without waiting: each one's first
    /// byte, and the descriptors its `SCM_RIGHTS` data carried (now open
    /// here, close-on-exec).
    fn receive_all(socket: libc::c_int) -> Vec<(u8, Vec<libc::c_int>)> {
        let mut messages = Vec::new();
        loop {
            let mut byte = [0_u8; 8];
            let mut iov = libc::iovec {
                iov_base: byte.as_mut_ptr().cast(),
                iov_len: byte.len(),
            };
            let mut control = [0_u64; 64];
            let mut message: libc::msghdr = unsafe { core::mem::zeroed() };
            message.msg_iov = &raw mut iov;
            message.msg_iovlen = 1;
            message.msg_control = control.as_mut_ptr().cast();
            message.msg_controllen = core::mem::size_of_val(&control) as _;
            let flags = libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC;
            if unsafe { libc::recvmsg(socket, &raw mut message, flags) } < 0 {
                assert_eq!(
                    io::Error::last_os_error().raw_os_error(),
                    Some(libc::EAGAIN)
                );
                return messages;
            }
            let mut fds = Vec::new();
            let mut header = unsafe { libc::CMSG_FIRSTHDR(&raw const message) };
            while !header.is_null() {
                let (level, kind, length) = unsafe {
                    (
                        (*header).cmsg_level,
                        (*header).cmsg_type,
                        (*header).cmsg_len,
                    )
                };
                if level == libc::SOL_SOCKET && kind == libc::SCM_RIGHTS {
                    let data = unsafe { libc::CMSG_DATA(header) }.cast::<libc::c_int>();
                    let count = (length - unsafe { libc::CMSG_LEN(0) } as usize) / 4;
                    for index in 0..count {
                        fds.push(unsafe { data.add(index).read_unaligned() });
                    }
                }
                header = unsafe { libc::CMSG_NXTHDR(&raw const message, header) };
            }
            messages.push((byte[0], fds));
        }
    }

    /// The runtime's counter for these tests: an eventfd placed and recorded
    /// as the runtime's own.
    fn runtime_counter() -> libc::c_int {
        let counter = place_runtime_fd(open_eventfd()).unwrap();
        record_runtime_fd(counter).unwrap();
        counter
    }

    /// A guest sendmsg whose `SCM_RIGHTS` data names a runtime descriptor
    /// fails with EBADF and sends nothing: Linux reads the runtime's copy, in
    /// which that number is -1, and refuses the whole message
    /// (<https://github.com/facebookexperimental/reverie/issues/56>). The
    /// guest's own control data is untouched. One naming only a descriptor the
    /// guest owns, or carrying no control data, is sent as Linux sends it.
    #[test]
    fn scm_rights_never_sends_a_runtime_descriptor() {
        crate::run_isolated(
            crate::isolated_name!(scm_rights_never_sends_a_runtime_descriptor),
            scm_rights_never_sends_a_runtime_descriptor_isolated,
        );
    }

    fn scm_rights_never_sends_a_runtime_descriptor_isolated() {
        in_child_with_soft_nofile(2048, || {
            let counter = runtime_counter();
            let file = pipe_file();
            let pair = unix_pair();
            let mut byte = *b"m";
            let mut iov = libc::iovec {
                iov_base: byte.as_mut_ptr().cast(),
                iov_len: 1,
            };

            let (mut control, length) = rights(&[file, counter]);
            let message = msghdr_with(&mut iov, &mut control, length);
            let args = [pair[0] as u64, (&raw const message) as u64, 0, 0, 0, 0];
            let result = guest_send(libc::SYS_sendmsg, args, || {});
            let delivered = receive_all(pair[1]);
            assert!(
                delivered.is_empty(),
                "a runtime descriptor was sent: {delivered:?}"
            );
            assert_eq!(result, -i64::from(libc::EBADF));
            assert_eq!(control, rights(&[file, counter]).0);

            let (mut control, length) = rights(&[file]);
            let message = msghdr_with(&mut iov, &mut control, length);
            let args = [pair[0] as u64, (&raw const message) as u64, 0, 0, 0, 0];
            assert_eq!(guest_send(libc::SYS_sendmsg, args, || {}), 1);
            let delivered = receive_all(pair[1]);
            assert_eq!(delivered.len(), 1, "{delivered:?}");
            assert_eq!(delivered[0].1.len(), 1);
            assert_eq!(inode(delivered[0].1[0]), inode(file));

            let plain = msghdr_with(&mut iov, &mut [], 0);
            let args = [pair[0] as u64, (&raw const plain) as u64, 0, 0, 0, 0];
            assert_eq!(guest_send(libc::SYS_sendmsg, args, || {}), 1);
            let delivered = receive_all(pair[1]);
            assert_eq!(delivered.len(), 1, "{delivered:?}");
            assert!(delivered[0].1.is_empty());
        });
    }

    /// The kernel reads the runtime's checked copy, never guest memory: a
    /// writer that changes the guest's control data, and its msghdr's
    /// `msg_control`, after the check (another process writing shared memory,
    /// an I/O completion) changes nothing that is sent.
    #[test]
    fn the_kernel_reads_the_checked_copy_not_guest_memory() {
        crate::run_isolated(
            crate::isolated_name!(the_kernel_reads_the_checked_copy_not_guest_memory),
            the_kernel_reads_the_checked_copy_not_guest_memory_isolated,
        );
    }

    fn the_kernel_reads_the_checked_copy_not_guest_memory_isolated() {
        in_child_with_soft_nofile(2048, || {
            let counter = runtime_counter();
            let file = pipe_file();
            let pair = unix_pair();
            let mut byte = *b"c";
            let mut iov = libc::iovec {
                iov_base: byte.as_mut_ptr().cast(),
                iov_len: 1,
            };
            let (mut control, length) = rights(&[file]);
            let (mut other, _) = rights(&[counter]);
            let mut message = msghdr_with(&mut iov, &mut control, length);
            let args = [pair[0] as u64, (&raw const message) as u64, 0, 0, 0, 0];
            let control_at = control.as_mut_ptr();
            let other_at = other.as_mut_ptr();
            let message_at = &raw mut message;
            let result = guest_send(libc::SYS_sendmsg, args, || unsafe {
                // The guest's control data now names the runtime's counter,
                // and its msghdr points at other data naming it too.
                control_at.add(2).cast::<libc::c_int>().write(counter);
                (*message_at).msg_control = other_at.cast();
            });
            let delivered = receive_all(pair[1]);
            assert_eq!(delivered.len(), 1, "{delivered:?}");
            assert_eq!(delivered[0].1.len(), 1, "{delivered:?}");
            assert_ne!(
                inode(delivered[0].1[0]),
                inode(counter),
                "the kernel read guest memory after the check: the runtime's descriptor was sent"
            );
            assert_eq!(inode(delivered[0].1[0]), inode(file));
            assert_eq!(result, 1);
        });
    }

    /// A guest sendmmsg whose second message names a runtime descriptor sends
    /// the first and returns 1, Linux's answer for a closed number in message
    /// 1 (net/socket.c `__sys_sendmmsg`) and the count one call carries. The
    /// peer receives exactly message 0, with no runtime descriptor, and
    /// message 0's `msg_len` is stored into the guest's vector. The guest's
    /// retry of the remainder, message 1 alone, fails with EBADF and sends
    /// nothing, as Linux fails a message naming a closed number.
    #[test]
    fn sendmmsg_sends_only_the_messages_before_a_reserved_descriptor() {
        crate::run_isolated(
            crate::isolated_name!(sendmmsg_sends_only_the_messages_before_a_reserved_descriptor),
            sendmmsg_sends_only_the_messages_before_a_reserved_descriptor_isolated,
        );
    }

    fn sendmmsg_sends_only_the_messages_before_a_reserved_descriptor_isolated() {
        in_child_with_soft_nofile(2048, || {
            let counter = runtime_counter();
            let file = pipe_file();
            let pair = unix_pair();
            let mut first = *b"0";
            let mut second = *b"1";
            let mut iov0 = libc::iovec {
                iov_base: first.as_mut_ptr().cast(),
                iov_len: 1,
            };
            let mut iov1 = libc::iovec {
                iov_base: second.as_mut_ptr().cast(),
                iov_len: 1,
            };
            let (mut clean, clean_length) = rights(&[file]);
            let (mut reserved, reserved_length) = rights(&[counter]);
            let mut vector: [libc::mmsghdr; 2] = unsafe { core::mem::zeroed() };
            vector[0].msg_hdr = msghdr_with(&mut iov0, &mut clean, clean_length);
            vector[1].msg_hdr = msghdr_with(&mut iov1, &mut reserved, reserved_length);
            let args = [pair[0] as u64, vector.as_mut_ptr() as u64, 2, 0, 0, 0];
            let result = guest_send(libc::SYS_sendmmsg, args, || {});
            let delivered = receive_all(pair[1]);
            assert_eq!(
                result, 1,
                "sendmmsg sent {result} messages; Linux stops at the reserved descriptor: {delivered:?}"
            );
            assert_eq!(delivered.len(), 1, "{delivered:?}");
            assert_eq!(delivered[0].0, b'0');
            assert_eq!(delivered[0].1.len(), 1);
            assert_eq!(inode(delivered[0].1[0]), inode(file));
            assert_eq!(vector[0].msg_len, 1);
            assert_eq!(vector[1].msg_len, 0);
            assert_eq!(
                vector[0].msg_hdr.msg_control,
                clean.as_mut_ptr().cast::<libc::c_void>()
            );
            let rest = [pair[0] as u64, vector[1..].as_mut_ptr() as u64, 1, 0, 0, 0];
            assert_eq!(
                guest_send(libc::SYS_sendmmsg, rest, || {}),
                -i64::from(libc::EBADF)
            );
            let delivered = receive_all(pair[1]);
            assert!(
                delivered.is_empty(),
                "a runtime descriptor was sent: {delivered:?}"
            );
            assert_eq!(vector[1].msg_len, 0);
        });
    }

    /// A blocking guest `sendmmsg` of three messages, the second carrying a
    /// guest descriptor, sends all three and returns 3: the checked copy
    /// carries one message per dispatch, and the caller dispatches until the
    /// whole vector is sent. Every message's `msg_len` is stored, and the
    /// peer receives all three in order, the descriptor with the second.
    #[test]
    fn sendmmsg_sends_the_whole_blocking_vector() {
        crate::run_isolated(
            crate::isolated_name!(sendmmsg_sends_the_whole_blocking_vector),
            sendmmsg_sends_the_whole_blocking_vector_isolated,
        );
    }

    fn sendmmsg_sends_the_whole_blocking_vector_isolated() {
        in_child_with_soft_nofile(2048, || {
            let _counter = runtime_counter();
            let file = pipe_file();
            let pair = unix_pair();
            let mut first = *b"0";
            let mut second = *b"1";
            let mut third = *b"2";
            let mut iov0 = libc::iovec {
                iov_base: first.as_mut_ptr().cast(),
                iov_len: 1,
            };
            let mut iov1 = libc::iovec {
                iov_base: second.as_mut_ptr().cast(),
                iov_len: 1,
            };
            let mut iov2 = libc::iovec {
                iov_base: third.as_mut_ptr().cast(),
                iov_len: 1,
            };
            let (mut control, length) = rights(&[file]);
            let mut vector: [libc::mmsghdr; 3] = unsafe { core::mem::zeroed() };
            vector[0].msg_hdr = msghdr_with(&mut iov0, &mut [], 0);
            vector[1].msg_hdr = msghdr_with(&mut iov1, &mut control, length);
            vector[2].msg_hdr = msghdr_with(&mut iov2, &mut [], 0);
            let args = [pair[0] as u64, vector.as_mut_ptr() as u64, 3, 0, 0, 0];
            let result = guest_send(libc::SYS_sendmmsg, args, || {});
            assert_eq!(result, 3, "blocking sendmmsg sent {result} of 3 messages");
            assert_eq!(vector[0].msg_len, 1);
            assert_eq!(vector[1].msg_len, 1);
            assert_eq!(vector[2].msg_len, 1);
            let delivered = receive_all(pair[1]);
            assert_eq!(delivered.len(), 3, "{delivered:?}");
            assert_eq!(delivered[0].0, b'0');
            assert_eq!(delivered[1].0, b'1');
            assert_eq!(delivered[2].0, b'2');
            assert!(delivered[0].1.is_empty());
            assert_eq!(delivered[1].1.len(), 1);
            assert_eq!(inode(delivered[1].1[0]), inode(file));
            assert!(delivered[2].1.is_empty());
        });
    }

    /// A guest `sendmmsg` naming 1025 messages is clamped to Linux's own
    /// UIO_MAXIOV the same way the kernel clamps it, and the first message
    /// still goes through the checked copy: its runtime descriptor is
    /// hidden, the kernel refuses with EBADF, and nothing is delivered.
    /// (The pass-through this replaces sent the guest's own headers, with
    /// the descriptor in them, straight to the kernel.)
    #[test]
    fn sendmmsg_over_uio_maxiov_is_clamped_and_checked() {
        crate::run_isolated(
            crate::isolated_name!(sendmmsg_over_uio_maxiov_is_clamped_and_checked),
            sendmmsg_over_uio_maxiov_is_clamped_and_checked_isolated,
        );
    }

    fn sendmmsg_over_uio_maxiov_is_clamped_and_checked_isolated() {
        in_child_with_soft_nofile(2048, || {
            let counter = runtime_counter();
            let pair = unix_pair();
            let mut byte = *b"s";
            let mut iov = libc::iovec {
                iov_base: byte.as_mut_ptr().cast(),
                iov_len: 1,
            };
            let (mut control, length) = rights(&[counter]);
            let mut vector: Vec<libc::mmsghdr> = (0..1025)
                .map(|_| {
                    let mut entry: libc::mmsghdr = unsafe { core::mem::zeroed() };
                    entry.msg_hdr = msghdr_with(&mut iov, &mut control, length);
                    entry
                })
                .collect();
            let args = [pair[0] as u64, vector.as_mut_ptr() as u64, 1025, 0, 0, 0];
            let result = guest_send(libc::SYS_sendmmsg, args, || {});
            assert_eq!(
                result,
                -i64::from(libc::EBADF),
                "a 1025-message sendmmsg was not refused at its checked first message: {result}"
            );
            assert!(
                receive_all(pair[1]).is_empty(),
                "a runtime descriptor was delivered"
            );
        });
    }

    /// A partly sent stream message ends the call: the next message's bytes
    /// would otherwise continue this message's stream. The peer is drained
    /// inside the dispatch, right after the first dispatch, so the second
    /// message would fit if it were sent: without the stop it goes out and
    /// the result is 2. With the stop the result is 1, its msg_len is the
    /// part sent, and nothing of the second message is delivered.
    #[test]
    fn sendmmsg_stops_after_a_partly_sent_message() {
        crate::run_isolated(
            crate::isolated_name!(sendmmsg_stops_after_a_partly_sent_message),
            sendmmsg_stops_after_a_partly_sent_message_isolated,
        );
    }

    fn sendmmsg_stops_after_a_partly_sent_message_isolated() {
        in_child_with_soft_nofile(2048, || {
            let _counter = runtime_counter();
            let mut pair = [0 as libc::c_int; 2];
            assert_eq!(
                unsafe {
                    libc::socketpair(
                        libc::AF_UNIX,
                        libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                        0,
                        pair.as_mut_ptr(),
                    )
                },
                0
            );
            let small: libc::c_int = 4096;
            unsafe {
                libc::setsockopt(
                    pair[0],
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    core::ptr::addr_of!(small).cast(),
                    core::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
            let mut first = vec![b'a'; 1 << 18];
            let mut second = *b"z";
            let mut iov0 = libc::iovec {
                iov_base: first.as_mut_ptr().cast(),
                iov_len: first.len(),
            };
            let mut iov1 = libc::iovec {
                iov_base: second.as_mut_ptr().cast(),
                iov_len: 1,
            };
            let total = iov0.iov_len;
            let mut vector: [libc::mmsghdr; 2] = unsafe { core::mem::zeroed() };
            vector[0].msg_hdr = msghdr_with(&mut iov0, &mut [], 0);
            vector[1].msg_hdr = msghdr_with(&mut iov1, &mut [], 0);
            let args = [
                pair[0] as u64,
                vector.as_mut_ptr() as u64,
                2,
                libc::MSG_DONTWAIT as u64,
                0,
                0,
            ];
            // Drain the peer inside the dispatch, right after the first
            // dispatch: the partly sent prefix is read out, so the second
            // message would fit if the call went on.
            let mut drained = Vec::new();
            let mut calls = 0;
            let mut call = event(libc::SYS_sendmmsg, args);
            unsafe {
                dispatch_with_scm_rights_copy(&mut call, |call| {
                    calls += 1;
                    call.result = raw_syscall6(call.number, call.args);
                    if calls == 1 {
                        let flags = libc::fcntl(pair[1], libc::F_GETFL);
                        libc::fcntl(pair[1], libc::F_SETFL, flags | libc::O_NONBLOCK);
                        let mut chunk = [0u8; 8192];
                        loop {
                            let n = libc::recv(pair[1], chunk.as_mut_ptr().cast(), chunk.len(), 0);
                            if n > 0 {
                                drained.extend_from_slice(&chunk[..n as usize]);
                            } else {
                                break;
                            }
                        }
                    }
                })
            };
            let result = call.result;
            assert_eq!(
                result, 1,
                "a partly sent message did not end the call: {result}"
            );
            let sent = vector[0].msg_len as usize;
            assert!(
                sent > 0 && sent < total,
                "first message was not partly sent: msg_len {sent} of {total}"
            );
            assert_eq!(vector[1].msg_len, 0);
            assert_eq!(
                drained.len(),
                sent,
                "more than the partly sent message arrived"
            );
            assert!(drained.iter().all(|&b| b == b'a'));
        });
    }

    /// The reserved descriptors are re-read before every dispatch: a
    /// runtime descriptor opened by the first dispatch (here, a fresh
    /// runtime counter reusing a number the runtime has forgotten) is
    /// protected for the second message, whose descriptor is hidden and
    /// refused, so only the first message is delivered and the count
    /// is 1. The number is forgotten through the runtime's own path and
    /// asserted absent from the reserved set before the call, so a
    /// snapshot taken once at entry cannot contain it.
    #[test]
    fn sendmmsg_rereads_the_reserved_descriptors_before_each_dispatch() {
        crate::run_isolated(
            crate::isolated_name!(sendmmsg_rereads_the_reserved_descriptors_before_each_dispatch),
            sendmmsg_rereads_the_reserved_descriptors_before_each_dispatch_isolated,
        );
    }

    fn sendmmsg_rereads_the_reserved_descriptors_before_each_dispatch_isolated() {
        in_child_with_soft_nofile(2048, || {
            let _counter = runtime_counter();
            let pair = unix_pair();
            let fd = runtime_counter();
            forget_recorded_fd(fd);
            unsafe {
                libc::close(fd);
            }
            let (slots, count) = protected_descriptors(true);
            assert!(
                !slots[..count].contains(&(fd as u64)),
                "the forgotten number is still reserved before the call"
            );
            let mut first = *b"a";
            let mut second = *b"b";
            let mut iov0 = libc::iovec {
                iov_base: first.as_mut_ptr().cast(),
                iov_len: 1,
            };
            let mut iov1 = libc::iovec {
                iov_base: second.as_mut_ptr().cast(),
                iov_len: 1,
            };
            let (mut control, length) = rights(&[fd]);
            let mut vector: [libc::mmsghdr; 2] = unsafe { core::mem::zeroed() };
            vector[0].msg_hdr = msghdr_with(&mut iov0, &mut [], 0);
            vector[1].msg_hdr = msghdr_with(&mut iov1, &mut control, length);
            let args = [pair[0] as u64, vector.as_mut_ptr() as u64, 2, 0, 0, 0];
            let mut call = event(libc::SYS_sendmmsg, args);
            let mut opened = -1;
            let mut calls = 0;
            unsafe {
                dispatch_with_scm_rights_copy(&mut call, |call| {
                    calls += 1;
                    if calls == 1 {
                        opened = runtime_counter();
                    }
                    call.result = raw_syscall6(call.number, call.args);
                })
            };
            assert_eq!(opened, fd, "the counter did not reuse the closed number");
            assert_eq!(call.result, 1, "the reopened descriptor was not protected");
            assert_eq!(receive_all(pair[1]).len(), 1);
        });
    }

    /// A control-data copy fault on a later message answers the count
    /// already sent, as Linux does (net/socket.c `__sys_sendmmsg` breaks
    /// out of its loop and returns the datagrams sent): the first message
    /// goes out, the second message's control data cannot be copied, and
    /// the result is 1, the same result Linux gives the same vector on a
    /// second socket pair. The guest's retry of the remainder then meets
    /// the fault as a first message, where it answers EFAULT.
    #[test]
    fn sendmmsg_a_later_control_copy_fault_returns_the_count() {
        crate::run_isolated(
            crate::isolated_name!(sendmmsg_a_later_control_copy_fault_returns_the_count),
            sendmmsg_a_later_control_copy_fault_returns_the_count_isolated,
        );
    }

    fn sendmmsg_a_later_control_copy_fault_returns_the_count_isolated() {
        in_child_with_soft_nofile(2048, || {
            let _counter = runtime_counter();
            let pair = unix_pair();
            let mut first = *b"a";
            let mut second = *b"b";
            let mut iov0 = libc::iovec {
                iov_base: first.as_mut_ptr().cast(),
                iov_len: 1,
            };
            let mut iov1 = libc::iovec {
                iov_base: second.as_mut_ptr().cast(),
                iov_len: 1,
            };
            let mut vector: [libc::mmsghdr; 2] = unsafe { core::mem::zeroed() };
            vector[0].msg_hdr = msghdr_with(&mut iov0, &mut [], 0);
            vector[1].msg_hdr = msghdr_with(&mut iov1, &mut [], 0);
            vector[1].msg_hdr.msg_control = core::ptr::without_provenance_mut(1);
            vector[1].msg_hdr.msg_controllen = 16;
            let args = [pair[0] as u64, vector.as_mut_ptr() as u64, 2, 0, 0, 0];
            let result = guest_send(libc::SYS_sendmmsg, args, || {});
            let native = unix_pair();
            let mut native_vector: [libc::mmsghdr; 2] = unsafe { core::mem::zeroed() };
            native_vector[0].msg_hdr = msghdr_with(&mut iov0, &mut [], 0);
            native_vector[1].msg_hdr = msghdr_with(&mut iov1, &mut [], 0);
            native_vector[1].msg_hdr.msg_control = core::ptr::without_provenance_mut(1);
            native_vector[1].msg_hdr.msg_controllen = 16;
            let linux = unsafe {
                raw_syscall6(
                    libc::SYS_sendmmsg,
                    [
                        native[0] as u64,
                        native_vector.as_mut_ptr() as u64,
                        2,
                        0,
                        0,
                        0,
                    ],
                )
            };
            assert_eq!(linux, 1, "Linux did not answer the count: {linux}");
            assert_eq!(result, linux, "a later control fault did not match Linux");
            assert_eq!(receive_all(pair[1]).len(), 1);
            assert_eq!(receive_all(native[1]).len(), 1);
        });
    }

    /// A msg_len store that fails on the second message (the vector's page
    /// is made unreadable during the second dispatch) returns the one
    /// stored count, with both messages delivered and the second message's
    /// msg_len left as it was.
    #[test]
    fn sendmmsg_a_later_msg_len_store_failure_returns_the_stored_count() {
        crate::run_isolated(
            crate::isolated_name!(sendmmsg_a_later_msg_len_store_failure_returns_the_stored_count),
            sendmmsg_a_later_msg_len_store_failure_returns_the_stored_count_isolated,
        );
    }

    fn sendmmsg_a_later_msg_len_store_failure_returns_the_stored_count_isolated() {
        in_child_with_soft_nofile(2048, || {
            let _counter = runtime_counter();
            let pair = unix_pair();
            let page = unsafe {
                libc::mmap(
                    core::ptr::null_mut(),
                    4096,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            assert_ne!(page, libc::MAP_FAILED);
            let mut first = *b"a";
            let mut second = *b"b";
            let mut iov0 = libc::iovec {
                iov_base: first.as_mut_ptr().cast(),
                iov_len: 1,
            };
            let mut iov1 = libc::iovec {
                iov_base: second.as_mut_ptr().cast(),
                iov_len: 1,
            };
            let vector = page.cast::<libc::mmsghdr>();
            unsafe {
                vector.write(libc::mmsghdr {
                    msg_hdr: msghdr_with(&mut iov0, &mut [], 0),
                    msg_len: 0,
                });
                vector.add(1).write(libc::mmsghdr {
                    msg_hdr: msghdr_with(&mut iov1, &mut [], 0),
                    msg_len: 0,
                });
            }
            let args = [pair[0] as u64, vector as u64, 2, 0, 0, 0];
            let mut call = event(libc::SYS_sendmmsg, args);
            let mut calls = 0;
            unsafe {
                dispatch_with_scm_rights_copy(&mut call, |call| {
                    calls += 1;
                    call.result = raw_syscall6(call.number, call.args);
                    if calls == 2 {
                        libc::mprotect(page, 4096, libc::PROT_NONE);
                    }
                })
            };
            assert_eq!(call.result, 1, "the stored count was not returned");
            assert_eq!(receive_all(pair[1]).len(), 2);
            // Restore read access: the second message's msg_len was never
            // stored, so it is still the 0 the test wrote.
            assert_eq!(unsafe { libc::mprotect(page, 4096, libc::PROT_READ) }, 0);
            assert_eq!(unsafe { (*vector.add(1)).msg_len }, 0);
        });
    }

    /// Sends `control` from `place`, a page the test has prepared, naming the
    /// runtime's counter, and returns the result and what was delivered.
    fn send_control_at(
        pair: [libc::c_int; 2],
        place: *mut u8,
        control: &[u64],
        length: usize,
    ) -> (i64, Vec<(u8, Vec<libc::c_int>)>) {
        unsafe { core::ptr::copy_nonoverlapping(control.as_ptr().cast::<u8>(), place, length) };
        let mut byte = *b"p";
        let mut iov = libc::iovec {
            iov_base: byte.as_mut_ptr().cast(),
            iov_len: 1,
        };
        let mut message: libc::msghdr = unsafe { core::mem::zeroed() };
        message.msg_iov = &raw mut iov;
        message.msg_iovlen = 1;
        message.msg_control = place.cast();
        message.msg_controllen = length as _;
        let args = [pair[0] as u64, (&raw const message) as u64, 0, 0, 0, 0];
        let result = guest_send(libc::SYS_sendmsg, args, || {});
        (result, receive_all(pair[1]))
    }

    /// Control data on a write-only page, which Linux reads (an x86-64 page
    /// cannot be writable but unreadable) and process_vm_readv refuses (it
    /// requires VM_READ), is copied and checked as Linux reads it. So is a
    /// msghdr on a write-only page, and a sendmmsg vector on one: its first
    /// message, naming a pipe the guest owns, is sent and its `msg_len`
    /// stored into the write-only page, and the retry of its second, naming
    /// the runtime's counter, fails with EBADF and sends nothing.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn write_only_control_data_is_checked_as_linux_reads_it() {
        crate::run_isolated(
            crate::isolated_name!(write_only_control_data_is_checked_as_linux_reads_it),
            write_only_control_data_is_checked_as_linux_reads_it_isolated,
        );
    }

    #[cfg(target_arch = "x86_64")]
    fn write_only_control_data_is_checked_as_linux_reads_it_isolated() {
        in_child_with_soft_nofile(2048, || {
            let counter = runtime_counter();
            let pair = unix_pair();
            let page = unsafe {
                libc::mmap(
                    core::ptr::null_mut(),
                    4096,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            assert_ne!(page, libc::MAP_FAILED);
            let (control, length) = rights(&[counter]);
            unsafe {
                core::ptr::copy_nonoverlapping(
                    control.as_ptr().cast::<u8>(),
                    page.cast::<u8>(),
                    length,
                )
            };
            assert_eq!(unsafe { libc::mprotect(page, 4096, libc::PROT_WRITE) }, 0);
            let mut byte = *b"w";
            let mut iov = libc::iovec {
                iov_base: byte.as_mut_ptr().cast(),
                iov_len: 1,
            };
            let mut message: libc::msghdr = unsafe { core::mem::zeroed() };
            message.msg_iov = &raw mut iov;
            message.msg_iovlen = 1;
            message.msg_control = page;
            message.msg_controllen = length as _;
            let args = [pair[0] as u64, (&raw const message) as u64, 0, 0, 0, 0];
            let result = guest_send(libc::SYS_sendmsg, args, || {});
            let delivered = receive_all(pair[1]);
            assert!(
                delivered.is_empty(),
                "write-only control data let a runtime descriptor through: {delivered:?}"
            );
            assert_eq!(result, -i64::from(libc::EBADF));

            let fresh_page = || {
                let page = unsafe {
                    libc::mmap(
                        core::ptr::null_mut(),
                        4096,
                        libc::PROT_READ | libc::PROT_WRITE,
                        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                        -1,
                        0,
                    )
                };
                assert_ne!(page, libc::MAP_FAILED);
                page
            };
            // The msghdr on a write-only page; its control data, naming the
            // runtime's counter, in ordinary memory.
            let (mut named, named_length) = rights(&[counter]);
            let header_page = fresh_page();
            let header = header_page.cast::<libc::msghdr>();
            unsafe { header.write(msghdr_with(&mut iov, &mut named, named_length)) };
            assert_eq!(
                unsafe { libc::mprotect(header_page, 4096, libc::PROT_WRITE) },
                0
            );
            let args = [pair[0] as u64, header as u64, 0, 0, 0, 0];
            assert_eq!(
                guest_send(libc::SYS_sendmsg, args, || {}),
                -i64::from(libc::EBADF)
            );
            assert!(receive_all(pair[1]).is_empty());

            // A sendmmsg vector on a write-only page.
            let file = pipe_file();
            let (mut clean, clean_length) = rights(&[file]);
            let vector_page = fresh_page();
            let vector = vector_page.cast::<libc::mmsghdr>();
            unsafe {
                vector.write(core::mem::zeroed());
                (*vector).msg_hdr = msghdr_with(&mut iov, &mut clean, clean_length);
                vector.add(1).write(core::mem::zeroed());
                (*vector.add(1)).msg_hdr = msghdr_with(&mut iov, &mut named, named_length);
            }
            assert_eq!(
                unsafe { libc::mprotect(vector_page, 4096, libc::PROT_WRITE) },
                0
            );
            let args = [pair[0] as u64, vector as u64, 2, 0, 0, 0];
            assert_eq!(guest_send(libc::SYS_sendmmsg, args, || {}), 1);
            let delivered = receive_all(pair[1]);
            assert_eq!(delivered.len(), 1, "{delivered:?}");
            assert_eq!(delivered[0].1.len(), 1, "{delivered:?}");
            assert_eq!(inode(delivered[0].1[0]), inode(file));
            let rest = [pair[0] as u64, unsafe { vector.add(1) } as u64, 1, 0, 0, 0];
            assert_eq!(
                guest_send(libc::SYS_sendmmsg, rest, || {}),
                -i64::from(libc::EBADF)
            );
            assert!(receive_all(pair[1]).is_empty());
            let readable = libc::PROT_READ | libc::PROT_WRITE;
            assert_eq!(unsafe { libc::mprotect(vector_page, 4096, readable) }, 0);
            assert_eq!(unsafe { (*vector).msg_len }, 1);
            assert_eq!(unsafe { (*vector.add(1)).msg_len }, 0);
        });
    }

    /// Control data in a perf ring buffer's page, a VM_PFNMAP mapping which
    /// Linux reads and process_vm_readv refuses (mm/gup.c `check_vma_flags`),
    /// is copied and checked as Linux reads it. The guest's own disabled
    /// software event's user page is mapped writable; the data sits in its
    /// reserved second half, which the kernel does not write.
    #[test]
    fn perf_buffer_control_data_is_checked_as_linux_reads_it() {
        crate::run_isolated(
            crate::isolated_name!(perf_buffer_control_data_is_checked_as_linux_reads_it),
            perf_buffer_control_data_is_checked_as_linux_reads_it_isolated,
        );
    }

    fn perf_buffer_control_data_is_checked_as_linux_reads_it_isolated() {
        in_child_with_soft_nofile(2048, || {
            let counter = runtime_counter();
            let pair = unix_pair();
            let mut attr = [0_u64; 8];
            attr[0] = 1 | (64 << 32); // PERF_TYPE_SOFTWARE; size PERF_ATTR_SIZE_VER0
            attr[1] = 9; // PERF_COUNT_SW_DUMMY
            attr[5] = 0x61; // disabled, exclude_kernel, exclude_hv
            let no_cpu = u64::from(u32::MAX);
            let perf = unsafe {
                raw_syscall6(
                    libc::SYS_perf_event_open,
                    [attr.as_ptr() as u64, 0, no_cpu, u64::MAX, 8, 0],
                )
            };
            assert!(
                perf >= 0,
                "a software perf event is needed here (perf_event_paranoid <= 2): {perf}"
            );
            let page = unsafe {
                libc::mmap(
                    core::ptr::null_mut(),
                    4096,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    perf as libc::c_int,
                    0,
                )
            };
            assert_ne!(page, libc::MAP_FAILED, "{}", io::Error::last_os_error());
            let (control, length) = rights(&[counter]);
            let place = unsafe { page.cast::<u8>().add(2048) };
            let (result, delivered) = send_control_at(pair, place, &control, length);
            assert!(
                delivered.is_empty(),
                "control data in a perf buffer page let a runtime descriptor through: {delivered:?}"
            );
            assert_eq!(result, -i64::from(libc::EBADF));
        });
    }

    /// A copy that a guest seccomp filter fakes, answering process_vm_writev
    /// with 0 as if nothing were copied, never lets the call run, and neither
    /// does a copy it denies with EPERM. The call fails with EFAULT or with
    /// the filter's errno, for a sendmsg and for a sendmmsg, and nothing is
    /// sent. A filter cannot be removed, so each runs in a child of its own.
    #[test]
    fn a_faked_copy_never_sends_a_reserved_descriptor() {
        crate::run_isolated(
            crate::isolated_name!(a_faked_copy_never_sends_a_reserved_descriptor),
            a_faked_copy_never_sends_a_reserved_descriptor_isolated,
        );
    }

    fn a_faked_copy_never_sends_a_reserved_descriptor_isolated() {
        for (data, expected) in [
            (0_u32, -i64::from(libc::EFAULT)),
            (libc::EPERM as u32, -i64::from(libc::EPERM)),
        ] {
            in_child_with_soft_nofile(2048, move || {
                let counter = runtime_counter();
                let pair = unix_pair();
                // Load the syscall number; process_vm_writev returns -data
                // (SECCOMP_RET_ERRNO); everything else is allowed.
                let filter = [
                    libc::sock_filter {
                        code: 0x20, // BPF_LD | BPF_W | BPF_ABS
                        jt: 0,
                        jf: 0,
                        k: 0,
                    },
                    libc::sock_filter {
                        code: 0x15, // BPF_JMP | BPF_JEQ | BPF_K
                        jt: 0,
                        jf: 1,
                        k: libc::SYS_process_vm_writev as u32,
                    },
                    libc::sock_filter {
                        code: 0x06, // BPF_RET | BPF_K
                        jt: 0,
                        jf: 0,
                        k: 0x0005_0000 | data, // SECCOMP_RET_ERRNO | data
                    },
                    libc::sock_filter {
                        code: 0x06,
                        jt: 0,
                        jf: 0,
                        k: 0x7fff_0000, // SECCOMP_RET_ALLOW
                    },
                ];
                let program = libc::sock_fprog {
                    len: filter.len() as u16,
                    filter: filter.as_ptr().cast_mut(),
                };
                let no_new_privs = [libc::PR_SET_NO_NEW_PRIVS as u64, 1, 0, 0, 0, 0];
                assert_eq!(unsafe { raw_syscall6(libc::SYS_prctl, no_new_privs) }, 0);
                // seccomp(SECCOMP_SET_MODE_FILTER, 0, &program).
                let install = [1, 0, (&raw const program) as u64, 0, 0, 0];
                assert_eq!(unsafe { raw_syscall6(libc::SYS_seccomp, install) }, 0);
                let (mut control, length) = rights(&[counter]);
                let mut byte = *b"f";
                let mut iov = libc::iovec {
                    iov_base: byte.as_mut_ptr().cast(),
                    iov_len: 1,
                };
                let message = msghdr_with(&mut iov, &mut control, length);
                let args = [pair[0] as u64, (&raw const message) as u64, 0, 0, 0, 0];
                let result = guest_send(libc::SYS_sendmsg, args, || {});
                let delivered = receive_all(pair[1]);
                assert!(
                    delivered.is_empty(),
                    "a faked copy let a runtime descriptor through: {delivered:?}"
                );
                assert_eq!(result, expected);

                let mut vector: [libc::mmsghdr; 1] = unsafe { core::mem::zeroed() };
                vector[0].msg_hdr = msghdr_with(&mut iov, &mut control, length);
                let args = [pair[0] as u64, vector.as_mut_ptr() as u64, 1, 0, 0, 0];
                assert_eq!(guest_send(libc::SYS_sendmmsg, args, || {}), expected);
                assert!(receive_all(pair[1]).is_empty());
                assert_eq!(vector[0].msg_len, 0);
            });
        }
    }

    /// The call never runs after a failed copy: a msghdr or control data the
    /// copy cannot read ends it with the copy's error, EFAULT here, which is
    /// also Linux's answer for memory nobody can read. For a sendmmsg whose
    /// second header cannot be read, the first message is sent and the call
    /// returns 1, as Linux returns, and the guest's retry of the remainder,
    /// which starts at that header, fails with EFAULT. (This replaces r2's
    /// unreadable_guest_memory_is_left_to_linux, which let the call run.)
    #[test]
    fn unreadable_guest_memory_is_refused() {
        crate::run_isolated(
            crate::isolated_name!(unreadable_guest_memory_is_refused),
            unreadable_guest_memory_is_refused_isolated,
        );
    }

    fn unreadable_guest_memory_is_refused_isolated() {
        in_child_with_soft_nofile(2048, || {
            let counter = runtime_counter();
            let file = pipe_file();
            let pair = unix_pair();
            let pages = unsafe {
                libc::mmap(
                    core::ptr::null_mut(),
                    8192,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            assert_ne!(pages, libc::MAP_FAILED);
            let unreadable = unsafe { pages.cast::<u8>().add(4096) };
            assert_eq!(
                unsafe { libc::mprotect(unreadable.cast(), 4096, libc::PROT_NONE) },
                0
            );
            let mut byte = *b"u";
            let mut iov = libc::iovec {
                iov_base: byte.as_mut_ptr().cast(),
                iov_len: 1,
            };
            // Unreadable control data.
            let (_, length) = rights(&[counter]);
            let mut message: libc::msghdr = unsafe { core::mem::zeroed() };
            message.msg_iov = &raw mut iov;
            message.msg_iovlen = 1;
            message.msg_control = unreadable.cast();
            message.msg_controllen = length as _;
            let args = [pair[0] as u64, (&raw const message) as u64, 0, 0, 0, 0];
            assert_eq!(
                guest_send(libc::SYS_sendmsg, args, || {}),
                -i64::from(libc::EFAULT)
            );
            // An unreadable msghdr.
            let args = [pair[0] as u64, unreadable as u64, 0, 0, 0, 0];
            assert_eq!(
                guest_send(libc::SYS_sendmsg, args, || {}),
                -i64::from(libc::EFAULT)
            );
            assert!(receive_all(pair[1]).is_empty());
            // A sendmmsg whose second header is on the unreadable page.
            let (mut clean, clean_length) = rights(&[file]);
            let entry = unsafe { unreadable.sub(64) }.cast::<libc::mmsghdr>();
            unsafe {
                entry.write(core::mem::zeroed());
                (*entry).msg_hdr = msghdr_with(&mut iov, &mut clean, clean_length);
            }
            let args = [pair[0] as u64, entry as u64, 2, 0, 0, 0];
            assert_eq!(guest_send(libc::SYS_sendmmsg, args, || {}), 1);
            let delivered = receive_all(pair[1]);
            assert_eq!(delivered.len(), 1, "{delivered:?}");
            assert_eq!(inode(delivered[0].1[0]), inode(file));
            let rest = [pair[0] as u64, unreadable as u64, 1, 0, 0, 0];
            assert_eq!(
                guest_send(libc::SYS_sendmmsg, rest, || {}),
                -i64::from(libc::EFAULT)
            );
            assert!(receive_all(pair[1]).is_empty());
        });
    }

    /// A message naming a runtime descriptor gets exactly the answer Linux
    /// gives the same message naming a number nobody has open, each computed
    /// here, in every order of checks: an invalid SCM_CREDENTIALS first, an
    /// unknown SOL_SOCKET type first, a malformed header first, and a clean
    /// SCM_RIGHTS message first. On the AF_UNIX socket each one fails and
    /// nothing is sent. A UDP socket ignores SCM_CREDENTIALS and SCM_RIGHTS
    /// records (net/core/sock.c `__sock_cmsg_send`), so there Linux sends the
    /// credentials-first and clean-rights-first messages: the results are
    /// compared with Linux's, and the bound receiver is not read. Control data
    /// over the copy's bound fails with ENOBUFS, Linux's answer over its own
    /// limit, and is not sent.
    #[test]
    fn a_runtime_descriptor_gets_linux_s_answer_for_a_closed_number() {
        crate::run_isolated(
            crate::isolated_name!(a_runtime_descriptor_gets_linux_s_answer_for_a_closed_number),
            a_runtime_descriptor_gets_linux_s_answer_for_a_closed_number_isolated,
        );
    }

    fn a_runtime_descriptor_gets_linux_s_answer_for_a_closed_number_isolated() {
        in_child_with_soft_nofile(2048, || {
            let counter = runtime_counter();
            let file = pipe_file();
            let pair = unix_pair();
            let closed = 1000;
            assert_eq!(unsafe { libc::fcntl(closed, libc::F_GETFD) }, -1);
            let me = unsafe { [1, libc::getuid() as i32, libc::getgid() as i32] };
            type Layout = fn(i32, i32, [i32; 3]) -> (Vec<u64>, usize);
            let layouts: [(&str, Layout); 4] = [
                ("credentials first", |fd, _, creds| {
                    cmsgs(&[
                        (libc::SOL_SOCKET, libc::SCM_CREDENTIALS, &creds),
                        (libc::SOL_SOCKET, libc::SCM_RIGHTS, &[fd]),
                    ])
                }),
                ("unknown type first", |fd, _, _| {
                    cmsgs(&[
                        (libc::SOL_SOCKET, 99, &[0]),
                        (libc::SOL_SOCKET, libc::SCM_RIGHTS, &[fd]),
                    ])
                }),
                ("clean rights first", |fd, file, _| {
                    cmsgs(&[
                        (libc::SOL_SOCKET, libc::SCM_RIGHTS, &[file]),
                        (libc::SOL_SOCKET, libc::SCM_RIGHTS, &[fd]),
                    ])
                }),
                ("malformed header first", |fd, _, _| {
                    let (mut words, length) = cmsgs(&[
                        (libc::SOL_SOCKET, libc::SCM_RIGHTS, &[0]),
                        (libc::SOL_SOCKET, libc::SCM_RIGHTS, &[fd]),
                    ]);
                    words[0] = 8; // cmsg_len below a header: CMSG_OK fails
                    (words, length)
                }),
            ];
            let mut byte = *b"l";
            let mut iov = libc::iovec {
                iov_base: byte.as_mut_ptr().cast(),
                iov_len: 1,
            };
            // A bound receiver, so that no ICMP port-unreachable makes a later
            // send on the connected socket fail with ECONNREFUSED.
            let receiver =
                unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
            assert!(receiver >= 0);
            let mut address: libc::sockaddr_in = unsafe { core::mem::zeroed() };
            address.sin_family = libc::AF_INET as libc::sa_family_t;
            address.sin_addr.s_addr = u32::from_be_bytes([127, 0, 0, 1]).to_be();
            let mut size = core::mem::size_of_val(&address) as libc::socklen_t;
            assert_eq!(
                unsafe { libc::bind(receiver, (&raw const address).cast(), size) },
                0
            );
            assert_eq!(
                unsafe { libc::getsockname(receiver, (&raw mut address).cast(), &mut size) },
                0
            );
            let udp =
                unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
            assert!(udp >= 0);
            assert_eq!(
                unsafe { libc::connect(udp, (&raw const address).cast(), size) },
                0
            );
            for socket in [pair[0], udp] {
                for (name, layout) in layouts {
                    let (mut named, length) = layout(counter, file, me);
                    let message = msghdr_with(&mut iov, &mut named, length);
                    let args = [socket as u64, (&raw const message) as u64, 0, 0, 0, 0];
                    let result = guest_send(libc::SYS_sendmsg, args, || {});
                    let (mut closed_data, length) = layout(closed, file, me);
                    let message = msghdr_with(&mut iov, &mut closed_data, length);
                    let args = [socket as u64, (&raw const message) as u64, 0, 0, 0, 0];
                    let linux = unsafe { raw_syscall6(libc::SYS_sendmsg, args) };
                    assert_eq!(result, linux, "{name} on socket {socket}");
                    if socket == pair[0] {
                        assert!(linux < 0, "{name} on the AF_UNIX socket: {linux}");
                    }
                }
            }
            assert!(receive_all(pair[1]).is_empty());

            let (mut words, _) = rights(&[counter]);
            words.resize(SCM_COPY_CONTROL_BYTES / 8 + 2, 0);
            let length = SCM_COPY_CONTROL_BYTES + 16;
            let message = msghdr_with(&mut iov, &mut words, length);
            let args = [pair[0] as u64, (&raw const message) as u64, 0, 0, 0, 0];
            assert_eq!(
                guest_send(libc::SYS_sendmsg, args, || {}),
                -i64::from(libc::ENOBUFS)
            );
            assert!(receive_all(pair[1]).is_empty());
        });
    }

    /// A two-message sendmmsg whose vector the guest cannot write: Linux sends
    /// message 0, cannot write its msg_len and stops before message 1,
    /// answering EFAULT (net/socket.c `__sys_sendmmsg`). The wrapper gives the
    /// same result, and its peer receives the same messages, as Linux gives
    /// and delivers for the same vector on a second socket pair.
    #[test]
    fn sendmmsg_stops_where_linux_cannot_write_msg_len() {
        crate::run_isolated(
            crate::isolated_name!(sendmmsg_stops_where_linux_cannot_write_msg_len),
            sendmmsg_stops_where_linux_cannot_write_msg_len_isolated,
        );
    }

    fn sendmmsg_stops_where_linux_cannot_write_msg_len_isolated() {
        in_child_with_soft_nofile(2048, || {
            let _counter = runtime_counter();
            let mut first = *b"a";
            let mut second = *b"b";
            let mut iov0 = libc::iovec {
                iov_base: first.as_mut_ptr().cast(),
                iov_len: 1,
            };
            let mut iov1 = libc::iovec {
                iov_base: second.as_mut_ptr().cast(),
                iov_len: 1,
            };
            let page = unsafe {
                libc::mmap(
                    core::ptr::null_mut(),
                    4096,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            assert_ne!(page, libc::MAP_FAILED);
            let vector = page.cast::<libc::mmsghdr>();
            unsafe {
                vector.write(core::mem::zeroed());
                (*vector).msg_hdr = msghdr_with(&mut iov0, &mut [], 0);
                vector.add(1).write(core::mem::zeroed());
                (*vector.add(1)).msg_hdr = msghdr_with(&mut iov1, &mut [], 0);
            }
            assert_eq!(unsafe { libc::mprotect(page, 4096, libc::PROT_READ) }, 0);
            let ours = unix_pair();
            let args = [ours[0] as u64, vector as u64, 2, 0, 0, 0];
            let result = guest_send(libc::SYS_sendmmsg, args, || {});
            let delivered = receive_all(ours[1]);
            let native = unix_pair();
            let linux = unsafe {
                raw_syscall6(
                    libc::SYS_sendmmsg,
                    [native[0] as u64, vector as u64, 2, 0, 0, 0],
                )
            };
            let expected = receive_all(native[1]);
            let bytes = |messages: &[(u8, Vec<libc::c_int>)]| -> Vec<u8> {
                messages.iter().map(|message| message.0).collect()
            };
            assert_eq!(
                (result, bytes(&delivered)),
                (linux, bytes(&expected)),
                "sendmmsg went past a msg_len Linux cannot write"
            );
            assert_eq!(linux, -i64::from(libc::EFAULT));
            assert_eq!(bytes(&expected), [b'a']);
        });
    }

    /// A two-message vector on a fresh page, sending `iov0`'s and `iov1`'s
    /// bytes with no control data.
    fn two_message_vector(iov0: &mut libc::iovec, iov1: &mut libc::iovec) -> *mut libc::mmsghdr {
        let page = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(page, libc::MAP_FAILED);
        let vector = page.cast::<libc::mmsghdr>();
        unsafe {
            vector.write(core::mem::zeroed());
            (*vector).msg_hdr = msghdr_with(iov0, &mut [], 0);
            vector.add(1).write(core::mem::zeroed());
            (*vector.add(1)).msg_hdr = msghdr_with(iov1, &mut [], 0);
        }
        vector
    }

    /// A msg_len that becomes unwritable after the check: a writer that makes
    /// a two-message vector read-only once the copy is made (another guest
    /// thread's mprotect) leaves the call where Linux leaves it. Linux sends
    /// message 0, cannot store its msg_len and answers EFAULT, never sending
    /// message 1 (net/socket.c `__sys_sendmmsg`). The wrapper gives the same
    /// result, and its peer receives the same messages, as Linux gives and
    /// delivers for the same vector, made read-only before the call, on a
    /// second socket pair.
    #[test]
    fn sendmmsg_stops_where_a_msg_len_becomes_unwritable_after_the_check() {
        crate::run_isolated(
            crate::isolated_name!(
                sendmmsg_stops_where_a_msg_len_becomes_unwritable_after_the_check
            ),
            sendmmsg_stops_where_a_msg_len_becomes_unwritable_after_the_check_isolated,
        );
    }

    fn sendmmsg_stops_where_a_msg_len_becomes_unwritable_after_the_check_isolated() {
        in_child_with_soft_nofile(2048, || {
            let _counter = runtime_counter();
            let mut first = *b"a";
            let mut second = *b"b";
            let mut iov0 = libc::iovec {
                iov_base: first.as_mut_ptr().cast(),
                iov_len: 1,
            };
            let mut iov1 = libc::iovec {
                iov_base: second.as_mut_ptr().cast(),
                iov_len: 1,
            };
            let read_only = |vector: *mut libc::mmsghdr| {
                assert_eq!(
                    unsafe { libc::mprotect(vector.cast(), 4096, libc::PROT_READ) },
                    0
                );
            };
            let ours = unix_pair();
            let vector = two_message_vector(&mut iov0, &mut iov1);
            let args = [ours[0] as u64, vector as u64, 2, 0, 0, 0];
            let result = guest_send(libc::SYS_sendmmsg, args, || read_only(vector));
            let delivered = receive_all(ours[1]);
            let native = unix_pair();
            let native_vector = two_message_vector(&mut iov0, &mut iov1);
            read_only(native_vector);
            let linux = unsafe {
                raw_syscall6(
                    libc::SYS_sendmmsg,
                    [native[0] as u64, native_vector as u64, 2, 0, 0, 0],
                )
            };
            let expected = receive_all(native[1]);
            let bytes = |messages: &[(u8, Vec<libc::c_int>)]| -> Vec<u8> {
                messages.iter().map(|message| message.0).collect()
            };
            assert_eq!(
                (result, bytes(&delivered)),
                (linux, bytes(&expected)),
                "sendmmsg went past a msg_len that became unwritable after the check"
            );
            assert_eq!(linux, -i64::from(libc::EFAULT));
            assert_eq!(bytes(&expected), [b'a']);
            assert_eq!(
                unsafe { ((*vector).msg_len, (*vector.add(1)).msg_len) },
                (0, 0)
            );
        });
    }

    /// Whether this host enables protection keys (CPUID.(EAX=7,ECX=0):ECX
    /// bit 4, OSPKE), and if so a page under a fresh key that this test may
    /// read and write.
    #[cfg(target_arch = "x86_64")]
    fn keyed_page() -> Option<(*mut u8, u32)> {
        #[allow(unused_unsafe)]
        let leaf = unsafe { core::arch::x86_64::__cpuid_count(7, 0) };
        if leaf.ecx & (1 << 4) == 0 {
            println!("SKIPPED: protection keys are not enabled on this host");
            return None;
        }
        let key = unsafe { raw_syscall6(libc::SYS_pkey_alloc, [0; 6]) };
        assert!(key > 0, "pkey_alloc: {key}");
        let page = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(page, libc::MAP_FAILED);
        let rights = (libc::PROT_READ | libc::PROT_WRITE) as u64;
        let protect = [page as u64, 4096, rights, key as u64, 0, 0];
        assert_eq!(unsafe { raw_syscall6(libc::SYS_pkey_mprotect, protect) }, 0);
        Some((page.cast(), key as u32))
    }

    /// This thread's PKRU.
    #[cfg(target_arch = "x86_64")]
    fn current_pkru() -> u32 {
        let pkru: u32;
        unsafe {
            core::arch::asm!(
                "rdpkru",
                in("ecx") 0,
                out("eax") pkru,
                out("edx") _,
                options(nomem, nostack, preserves_flags)
            )
        };
        pkru
    }

    /// Sets this thread's PKRU. Not `nomem`: it changes which memory may be
    /// accessed, so no access may move across it.
    #[cfg(target_arch = "x86_64")]
    fn set_pkru(value: u32) {
        unsafe {
            core::arch::asm!(
                "wrpkru",
                in("eax") value,
                in("ecx") 0,
                in("edx") 0,
                options(nostack, preserves_flags)
            )
        };
    }

    /// Runs a guest call with the interrupted guest's PKRU `pkru`, as the
    /// dispatcher does: the wrapper's copies and the forwarded call itself
    /// both use it.
    #[cfg(target_arch = "x86_64")]
    fn keyed_send(number: i64, args: [u64; 6], pkru: u32) -> i64 {
        let mut call = event(number, args);
        call.guest_pkru = Some(pkru);
        unsafe {
            dispatch_with_scm_rights_copy(&mut call, |call| {
                call.result =
                    crate::trap::raw_syscall6_with_result(call.number, call.args, call.guest_pkru)
                        .result;
            })
        };
        assert_eq!(call.args, args, "the guest's own arguments are put back");
        call.result
    }

    /// The copy has the interrupted guest's protection-key rights. Control
    /// data, or a msghdr, on a page under a key the guest denies fails with
    /// EFAULT and nothing is sent, as the guest's own call fails. With the key
    /// allowed, the same message is sent. A sendmmsg vector under a key the
    /// guest may read but not write sends message 0 and answers EFAULT, as
    /// Linux does when it cannot write msg_len.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn the_copy_has_the_guest_s_protection_key_rights() {
        crate::run_isolated(
            crate::isolated_name!(the_copy_has_the_guest_s_protection_key_rights),
            the_copy_has_the_guest_s_protection_key_rights_isolated,
        );
    }

    #[cfg(target_arch = "x86_64")]
    fn the_copy_has_the_guest_s_protection_key_rights_isolated() {
        in_child_with_soft_nofile(2048, || {
            let Some((page, key)) = keyed_page() else {
                return;
            };
            let _counter = runtime_counter();
            let file = pipe_file();
            let pair = unix_pair();
            let allow = current_pkru() & !(3 << (2 * key));
            let deny = allow | 1 << (2 * key);
            let write_deny = allow | 2 << (2 * key);
            let mut byte = *b"k";
            let mut iov = libc::iovec {
                iov_base: byte.as_mut_ptr().cast(),
                iov_len: 1,
            };
            // Control data naming the guest's own pipe, at offset 512.
            let (control, length) = rights(&[file]);
            let keyed_control = unsafe { page.add(512) };
            unsafe {
                core::ptr::copy_nonoverlapping(control.as_ptr().cast::<u8>(), keyed_control, length)
            };
            let mut header: libc::msghdr = unsafe { core::mem::zeroed() };
            header.msg_iov = &raw mut iov;
            header.msg_iovlen = 1;
            header.msg_control = keyed_control.cast();
            header.msg_controllen = length as _;
            let args = [pair[0] as u64, (&raw const header) as u64, 0, 0, 0, 0];
            let result = keyed_send(libc::SYS_sendmsg, args, deny);
            let delivered = receive_all(pair[1]);
            assert!(
                delivered.is_empty(),
                "control data under a key the guest denies was sent: {delivered:?}"
            );
            assert_eq!(result, -i64::from(libc::EFAULT));
            // The msghdr itself on the keyed page.
            let keyed_header = page.cast::<libc::msghdr>();
            unsafe { keyed_header.write(header) };
            let args = [pair[0] as u64, keyed_header as u64, 0, 0, 0, 0];
            assert_eq!(
                keyed_send(libc::SYS_sendmsg, args, deny),
                -i64::from(libc::EFAULT)
            );
            assert!(receive_all(pair[1]).is_empty());
            // The key allowed: sent, with the guest's pipe.
            assert_eq!(keyed_send(libc::SYS_sendmsg, args, allow), 1);
            let delivered = receive_all(pair[1]);
            assert_eq!(delivered.len(), 1, "{delivered:?}");
            assert_eq!(inode(delivered[0].1[0]), inode(file));
            // A two-message vector the guest may read but not write.
            let vector = unsafe { page.add(1024) }.cast::<libc::mmsghdr>();
            unsafe {
                vector.write(core::mem::zeroed());
                (*vector).msg_hdr = msghdr_with(&mut iov, &mut [], 0);
                vector.add(1).write(core::mem::zeroed());
                (*vector.add(1)).msg_hdr = msghdr_with(&mut iov, &mut [], 0);
            }
            let args = [pair[0] as u64, vector as u64, 2, 0, 0, 0];
            assert_eq!(
                keyed_send(libc::SYS_sendmmsg, args, write_deny),
                -i64::from(libc::EFAULT),
                "a sendmmsg went past a msg_len the guest's key cannot write"
            );
            assert_eq!(receive_all(pair[1]).len(), 1);
            assert_eq!(unsafe { (*vector).msg_len }, 0);
        });
    }

    /// The guest's key rights apply where the runtime's deny the key. Linux
    /// starts a signal handler with init_pkru, which denies keys 1 to 15
    /// (arch/x86/kernel/signal.c `handle_signal`, arch/x86/mm/pkeys.c), and
    /// the in-guest SIGSYS handler keeps it, while the guest may allow a key
    /// it uses. Here this thread denies the key, as that handler does, and
    /// the guest allows it. A two-message sendmmsg vector on the keyed page,
    /// whose message 0 names the guest's pipe in control data on that page,
    /// is sent as a program that honours a short count sends it: the
    /// remainder again until both messages are counted. The headers and
    /// control data are copied, and each sent message's msg_len stored, with
    /// the guest's rights. The peer then holds both messages, the first with
    /// the pipe, and both msg_len words are 1, as after Linux's one call that
    /// sends both.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn the_guest_s_key_rights_apply_where_the_runtime_s_deny_the_key() {
        crate::run_isolated(
            crate::isolated_name!(the_guest_s_key_rights_apply_where_the_runtime_s_deny_the_key),
            the_guest_s_key_rights_apply_where_the_runtime_s_deny_the_key_isolated,
        );
    }

    #[cfg(target_arch = "x86_64")]
    fn the_guest_s_key_rights_apply_where_the_runtime_s_deny_the_key_isolated() {
        in_child_with_soft_nofile(2048, || {
            let Some((page, key)) = keyed_page() else {
                return;
            };
            let _counter = runtime_counter();
            let file = pipe_file();
            let pair = unix_pair();
            let own = current_pkru();
            let allow = own & !(3 << (2 * key));
            let deny = allow | 1 << (2 * key);
            let mut bytes = *b"01";
            let (zero, one) = bytes.split_at_mut(1);
            let mut iov0 = libc::iovec {
                iov_base: zero.as_mut_ptr().cast(),
                iov_len: 1,
            };
            let mut iov1 = libc::iovec {
                iov_base: one.as_mut_ptr().cast(),
                iov_len: 1,
            };
            let (control, length) = rights(&[file]);
            let keyed_control = unsafe { page.add(2048) };
            unsafe {
                core::ptr::copy_nonoverlapping(control.as_ptr().cast::<u8>(), keyed_control, length)
            };
            let vector = page.cast::<libc::mmsghdr>();
            unsafe {
                vector.write(core::mem::zeroed());
                (*vector).msg_hdr = msghdr_with(&mut iov0, &mut [], 0);
                (*vector).msg_hdr.msg_control = keyed_control.cast();
                (*vector).msg_hdr.msg_controllen = length as _;
                vector.add(1).write(core::mem::zeroed());
                (*vector.add(1)).msg_hdr = msghdr_with(&mut iov1, &mut [], 0);
            }
            let mut results = Vec::new();
            let mut sent = 0;
            // This thread now has the handler's rights for the key: none.
            set_pkru(deny);
            while sent < 2 {
                let rest = unsafe { vector.add(sent) } as u64;
                let args = [pair[0] as u64, rest, (2 - sent) as u64, 0, 0, 0];
                let result = keyed_send(libc::SYS_sendmmsg, args, allow);
                results.push(result);
                if result <= 0 {
                    break;
                }
                sent += result as usize;
            }
            set_pkru(own);
            let delivered = receive_all(pair[1]);
            let efault = -i64::from(libc::EFAULT);
            assert!(
                !(results[0] == efault && delivered.is_empty()),
                "the copy had the runtime's rights, which deny the key: nothing was sent"
            );
            assert!(
                !results.contains(&efault),
                "the msg_len store had the runtime's rights, which deny the key: {results:?} {delivered:?}"
            );
            assert_eq!(sent, 2, "{results:?}");
            assert_eq!(delivered.len(), 2, "{delivered:?}");
            assert_eq!((delivered[0].0, delivered[1].0), (b'0', b'1'));
            assert_eq!(delivered[0].1.len(), 1, "{delivered:?}");
            assert_eq!(inode(delivered[0].1[0]), inode(file));
            assert!(delivered[1].1.is_empty(), "{delivered:?}");
            assert_eq!(
                unsafe { ((*vector).msg_len, (*vector.add(1)).msg_len) },
                (1, 1)
            );
        });
    }

    /// A two-message sendmmsg sends both messages in the one call and
    /// stores both msg_len words. The peer then holds what Linux's one
    /// call sends for the same vector on a second socket pair, both
    /// messages in order with message 0's descriptor, and both msg_len
    /// words equal Linux's, 1 and 2.
    #[test]
    fn a_sendmmsg_sends_both_messages_in_one_call_as_linux_does() {
        crate::run_isolated(
            crate::isolated_name!(a_sendmmsg_sends_both_messages_in_one_call_as_linux_does),
            a_sendmmsg_sends_both_messages_in_one_call_as_linux_does_isolated,
        );
    }

    fn a_sendmmsg_sends_both_messages_in_one_call_as_linux_does_isolated() {
        in_child_with_soft_nofile(2048, || {
            let _counter = runtime_counter();
            let file = pipe_file();
            let mut first = *b"a";
            let mut second = *b"bc";
            let mut iov0 = libc::iovec {
                iov_base: first.as_mut_ptr().cast(),
                iov_len: 1,
            };
            let mut iov1 = libc::iovec {
                iov_base: second.as_mut_ptr().cast(),
                iov_len: 2,
            };
            let (mut control, length) = rights(&[file]);
            let mut vector: [libc::mmsghdr; 2] = unsafe { core::mem::zeroed() };
            vector[0].msg_hdr = msghdr_with(&mut iov0, &mut control, length);
            vector[1].msg_hdr = msghdr_with(&mut iov1, &mut [], 0);
            let mut native_vector: [libc::mmsghdr; 2] = unsafe { core::mem::zeroed() };
            native_vector[0].msg_hdr = msghdr_with(&mut iov0, &mut control, length);
            native_vector[1].msg_hdr = msghdr_with(&mut iov1, &mut [], 0);
            let ours = unix_pair();
            let args = [ours[0] as u64, vector.as_mut_ptr() as u64, 2, 0, 0, 0];
            let result = guest_send(libc::SYS_sendmmsg, args, || {});
            assert_eq!(
                result, 2,
                "a two-message sendmmsg did not send both messages: {result}"
            );
            assert_eq!((vector[0].msg_len, vector[1].msg_len), (1, 2));
            let delivered = receive_all(ours[1]);
            let native = unix_pair();
            let linux = unsafe {
                raw_syscall6(
                    libc::SYS_sendmmsg,
                    [
                        native[0] as u64,
                        native_vector.as_mut_ptr() as u64,
                        2,
                        0,
                        0,
                        0,
                    ],
                )
            };
            assert_eq!(linux, 2);
            let expected = receive_all(native[1]);
            let shape = |messages: &[(u8, Vec<libc::c_int>)]| -> Vec<(u8, Vec<u64>)> {
                messages
                    .iter()
                    .map(|(byte, fds)| (*byte, fds.iter().map(|&fd| inode(fd)).collect()))
                    .collect()
            };
            assert_eq!(shape(&delivered), shape(&expected));
            assert_eq!(
                shape(&delivered),
                vec![(b'a', vec![inode(file)]), (b'b', vec![])]
            );
            assert_eq!(
                (vector[0].msg_len, vector[1].msg_len),
                (native_vector[0].msg_len, native_vector[1].msg_len)
            );
            assert_eq!((native_vector[0].msg_len, native_vector[1].msg_len), (1, 2));
        });
    }

    /// `perf_event_open` of a software task-clock event on this thread,
    /// counting user time only (`perf_event_paranoid` up to 2 allows it), in
    /// the group led by `group` (-1 for its own), disabled if `disabled`.
    /// Returns the call's arguments; the attribute words are in `attr`.
    fn task_clock_args(attr: &mut [u64; 8], group: i64, disabled: bool) -> [u64; 6] {
        *attr = [0; 8];
        attr[0] = 1 | (64 << 32); // PERF_TYPE_SOFTWARE; size PERF_ATTR_SIZE_VER0
        attr[1] = 1; // PERF_COUNT_SW_TASK_CLOCK
        attr[5] = 0x60 | u64::from(disabled); // exclude_kernel, exclude_hv, disabled
        let no_cpu = u64::from(u32::MAX);
        let cloexec = 8; // PERF_FLAG_FD_CLOEXEC
        [attr.as_ptr() as u64, 0, no_cpu, group as u64, cloexec, 0]
    }

    /// A task-clock event of the test's own, placed and recorded as the
    /// runtime's counter is (guest/clock.rs).
    fn runtime_task_clock() -> libc::c_int {
        let mut attr = [0u64; 8];
        let created = unsafe {
            raw_syscall6(
                libc::SYS_perf_event_open,
                task_clock_args(&mut attr, -1, false),
            )
        };
        assert!(
            created >= 0,
            "a software perf event is needed here (perf_event_paranoid <= 2): {created}"
        );
        let counter = place_runtime_fd(created as libc::c_int).unwrap();
        record_runtime_fd(counter).unwrap();
        counter
    }

    /// The count `read` gives for perf event `fd`.
    fn perf_count(fd: libc::c_int) -> u64 {
        let mut count = 0u64;
        let read = unsafe { libc::read(fd, (&raw mut count).cast(), 8) };
        assert_eq!(read, 8, "read of perf event {fd}");
        count
    }

    /// Spins for five milliseconds of wall time, running all along, so that
    /// a task clock of this thread advances.
    fn spin() {
        let start = std::time::Instant::now();
        while start.elapsed() < std::time::Duration::from_millis(5) {
            core::hint::spin_loop();
        }
    }

    /// Wiring (in-guest route): an undefined-flag `perf_event_open` is
    /// answered -EINVAL by the early refusal, whether it names the
    /// runtime counter or nothing at all. Deleting the early call in
    /// protect_runtime_descriptors turns THIS test red: the first call
    /// would then answer -EBADF through descriptor matching, the second
    /// would not be refused at all. The native route's own wiring is
    /// covered by native_rpc_tests.rs, not by this test.
    #[test]
    fn an_undefined_perf_flag_is_answered_einval_before_matching() {
        in_child_with_soft_nofile(2048, || {
            let counter = runtime_task_clock();
            let undefined = 1_u64 << 4;
            let mut attr = [0u64; 8];
            let mut args = task_clock_args(&mut attr, i64::from(counter), false);
            args[4] = undefined;
            let mut naming = event(libc::SYS_perf_event_open, args);
            assert!(unsafe { protect_runtime_descriptors(&mut naming, true) });
            assert_eq!(naming.result, -i64::from(libc::EINVAL));

            let mut own = [0u64; 8];
            let mut args = task_clock_args(&mut own, -1, false);
            args[4] = undefined;
            let mut naming_nothing = event(libc::SYS_perf_event_open, args);
            assert!(unsafe { protect_runtime_descriptors(&mut naming_nothing, true) });
            assert_eq!(naming_nothing.result, -i64::from(libc::EINVAL));

            // Valid-attribute native comparison: the same two
            // argument sets issued natively in this child answer
            // -EINVAL from the kernel itself. On a kernel that defines
            // bit 4 this would fail, which is the review signal the
            // pinned flag list's doc asks for.
            let mut native_attr = [0u64; 8];
            let mut native_args = task_clock_args(&mut native_attr, i64::from(counter), false);
            native_args[4] = undefined;
            assert_eq!(
                unsafe { raw_syscall6(libc::SYS_perf_event_open, native_args) },
                -i64::from(libc::EINVAL)
            );
            let mut native_attr2 = [0u64; 8];
            let mut native_args2 = task_clock_args(&mut native_attr2, -1, false);
            native_args2[4] = undefined;
            assert_eq!(
                unsafe { raw_syscall6(libc::SYS_perf_event_open, native_args2) },
                -i64::from(libc::EINVAL)
            );
        });
    }

    /// A guest `perf_event_open` whose group leader is the runtime's counter
    /// fails with EBADF. Run, it would make the guest's event a sibling of the
    /// counter, and a DISABLE with PERF_IOC_FLAG_GROUP on the sibling disables
    /// the whole group, the counter included (perf_event_for_each starts at
    /// the group leader). A call that is not refused runs here as the
    /// dispatcher would run it, so on a build without the check the counter
    /// stops. A guest event in a group of its own, and one led by the guest's
    /// own event, are admitted and open.
    #[test]
    fn a_guest_perf_event_cannot_join_the_runtime_counter() {
        in_child_with_soft_nofile(2048, || {
            let counter = runtime_task_clock();
            let mut attr = [0u64; 8];
            let args = task_clock_args(&mut attr, i64::from(counter), false);
            let mut join = event(libc::SYS_perf_event_open, args);
            let checked = unsafe { protect_runtime_descriptors(&mut join, true) };
            if !checked {
                let sibling = unsafe { raw_syscall6(libc::SYS_perf_event_open, args) };
                if sibling >= 0 {
                    // PERF_EVENT_IOC_DISABLE with PERF_IOC_FLAG_GROUP.
                    let disable = [sibling as u64, 0x2401, 1, 0, 0, 0];
                    unsafe { raw_syscall6(libc::SYS_ioctl, disable) };
                }
            }
            let before = perf_count(counter);
            spin();
            let after = perf_count(counter);
            assert!(
                after > before,
                "the runtime counter stopped counting: {before} then {after}"
            );
            assert!(
                checked,
                "a guest perf_event_open joined the runtime counter"
            );
            assert_eq!(join.result, -i64::from(libc::EBADF));

            // A guest event in a group of its own is admitted and opens, and
            // so does one whose leader is the guest's own event.
            let mut own = [0u64; 8];
            let alone_args = task_clock_args(&mut own, -1, false);
            let mut alone = event(libc::SYS_perf_event_open, alone_args);
            assert!(!unsafe { protect_runtime_descriptors(&mut alone, true) });
            let leader = unsafe { raw_syscall6(libc::SYS_perf_event_open, alone_args) };
            assert!(leader >= 0, "the guest's own event: {leader}");
            let mut sibling_attr = [0u64; 8];
            let sibling_args = task_clock_args(&mut sibling_attr, leader, false);
            let mut grouped = event(libc::SYS_perf_event_open, sibling_args);
            assert!(!unsafe { protect_runtime_descriptors(&mut grouped, true) });
            let sibling = unsafe { raw_syscall6(libc::SYS_perf_event_open, sibling_args) };
            assert!(
                sibling >= 0,
                "a sibling of the guest's own event: {sibling}"
            );
        });
    }

    /// A guest `PERF_EVENT_IOC_SET_OUTPUT` into the runtime's counter fails
    /// with EBADF. Run, it would attach the guest's event to the counter's
    /// buffer, and every update of the guest's event would rewrite the
    /// counter's user page, which the runtime reads its count through
    /// (_perf_event_reset calls perf_event_update_userpage). A call that is
    /// not refused runs here as the dispatcher would run it, so on a build
    /// without the check the guest's RESET writes its own time_enabled, 0 for
    /// an event never enabled, over the counter's. A SET_OUTPUT between two
    /// guest events is admitted and succeeds.
    #[test]
    fn a_guest_perf_event_cannot_write_the_runtime_counter_user_page() {
        in_child_with_soft_nofile(2048, || {
            let counter = runtime_task_clock();
            // The runtime maps its counter's user page, as the RCB clock does.
            let page = unsafe {
                libc::mmap(
                    core::ptr::null_mut(),
                    4096,
                    libc::PROT_READ,
                    libc::MAP_SHARED,
                    counter,
                    0,
                )
            };
            assert_ne!(page, libc::MAP_FAILED, "{}", io::Error::last_os_error());
            // perf_event_mmap_page: time_enabled at byte 24.
            let time_enabled = unsafe { page.cast::<u8>().add(24).cast::<u64>() };
            spin();
            let mut attr = [0u64; 8];
            let guest = unsafe {
                raw_syscall6(
                    libc::SYS_perf_event_open,
                    task_clock_args(&mut attr, -1, true),
                )
            };
            assert!(guest >= 0, "the guest's own perf event: {guest}");
            let set_output = 0x2405; // PERF_EVENT_IOC_SET_OUTPUT
            let args = [guest as u64, set_output, counter as u64, 0, 0, 0];
            let mut redirect = event(libc::SYS_ioctl, args);
            let checked = unsafe { protect_runtime_descriptors(&mut redirect, true) };
            let redirected = !checked && unsafe { raw_syscall6(libc::SYS_ioctl, args) } == 0;
            // PERF_EVENT_IOC_RESET of the guest's event updates the user page
            // of the buffer it writes. Repeated, so that the counter's own
            // update at a reschedule cannot hide a rewrite.
            let reset = [guest as u64, 0x2403, 0, 0, 0, 0];
            for _ in 0..64 {
                unsafe { raw_syscall6(libc::SYS_ioctl, reset) };
                let enabled = unsafe { time_enabled.read_volatile() };
                assert_ne!(
                    enabled, 0,
                    "the guest's event rewrote the runtime counter's user page \
                     (SET_OUTPUT returned 0: {redirected})"
                );
            }
            assert!(checked, "a guest SET_OUTPUT into the runtime counter ran");
            assert_eq!(redirect.result, -i64::from(libc::EBADF));

            let mut other_attr = [0u64; 8];
            let other = unsafe {
                raw_syscall6(
                    libc::SYS_perf_event_open,
                    task_clock_args(&mut other_attr, -1, true),
                )
            };
            assert!(other >= 0);
            // A SET_OUTPUT between two guest events is admitted and runs: the
            // guest's event gets a buffer of its own, which Linux requires of
            // the output event (kernel/events/core.c:13739-13751).
            let guest_page = unsafe {
                libc::mmap(
                    core::ptr::null_mut(),
                    4096,
                    libc::PROT_READ,
                    libc::MAP_SHARED,
                    guest as libc::c_int,
                    0,
                )
            };
            assert_ne!(
                guest_page,
                libc::MAP_FAILED,
                "{}",
                io::Error::last_os_error()
            );
            let between_args = [other as u64, set_output, guest as u64, 0, 0, 0];
            let mut between = event(libc::SYS_ioctl, between_args);
            assert!(!unsafe { protect_runtime_descriptors(&mut between, true) });
            assert_eq!(
                unsafe { raw_syscall6(libc::SYS_ioctl, between_args) },
                0,
                "SET_OUTPUT between two guest events"
            );
            unsafe { libc::munmap(guest_page, 4096) };
            unsafe { libc::munmap(page, 4096) };
        });
    }

    /// A descriptor the runtime records sits at or above [`RUNTIME_FD_MIN`]
    /// where the limit leaves room, is reported as the runtime's, and is
    /// invisible to the guest as the coordinator connection is: a `close` of
    /// it fails with EBADF, as on a number that is not open, and a
    /// `close_range` over it closes the rest of the range only. A fork child
    /// closes its copy of its parent's ([`close_inherited_runtime_fds`]); the
    /// parent's stays open and recorded.
    #[test]
    fn recorded_descriptors_are_protected_and_a_fork_child_closes_its_copy() {
        crate::run_isolated(
            crate::isolated_name!(
                recorded_descriptors_are_protected_and_a_fork_child_closes_its_copy
            ),
            recorded_descriptors_are_protected_and_a_fork_child_closes_its_copy_isolated,
        );
    }

    fn recorded_descriptors_are_protected_and_a_fork_child_closes_its_copy_isolated() {
        in_child_with_soft_nofile(2048, || {
            let counter = place_runtime_fd(open_eventfd()).unwrap();
            assert!(counter >= RUNTIME_FD_MIN, "placed at {counter}");
            record_runtime_fd(counter).unwrap();
            assert!(is_runtime_owned_fd(counter));
            assert!(!is_runtime_owned_fd(0));
            let neighbour = unsafe {
                raw_syscall6(
                    libc::SYS_fcntl,
                    [
                        counter as u64,
                        libc::F_DUPFD as u64,
                        counter as u64 + 1,
                        0,
                        0,
                        0,
                    ],
                )
            } as libc::c_int;
            assert!(neighbour > counter);

            let mut close = event(libc::SYS_close, [counter as u64, 0, 0, 0, 0, 0]);
            assert!(unsafe { protect_runtime_descriptors(&mut close, true) });
            assert_eq!(close.result, -i64::from(libc::EBADF));
            let mut range = event(
                libc::SYS_close_range,
                [counter as u64, neighbour as u64, 0, 0, 0, 0],
            );
            assert!(unsafe { protect_runtime_descriptors(&mut range, true) });
            assert_eq!(range.result, 0);
            assert!(is_open(counter));
            assert!(!is_open(neighbour), "the unprotected neighbour is closed");

            let child = unsafe { libc::fork() };
            assert!(child >= 0);
            if child == 0 {
                close_inherited_runtime_fds().unwrap();
                let status = if is_open(counter) {
                    1
                } else if is_runtime_owned_fd(counter) {
                    2
                } else {
                    0
                };
                unsafe { libc::_exit(status) };
            }
            let mut status = 0;
            assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
            assert!(
                libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
                "child status {status:#x}"
            );
            // The parent's own counter is not inherited: it stays open and recorded.
            close_inherited_runtime_fds().unwrap();
            assert!(is_open(counter));
            assert!(is_runtime_owned_fd(counter));
        });
    }

    /// A guest `dup2` onto a recorded number that is not this thread's counter
    /// (here an old number a faked close left, or a fork child's inherited
    /// copy) runs as Linux would run it: the runtime closes and forgets its
    /// copy first, and the guest's call goes ahead on the free number.
    #[test]
    fn a_guest_dup2_onto_a_recorded_number_goes_ahead() {
        crate::run_isolated(
            crate::isolated_name!(a_guest_dup2_onto_a_recorded_number_goes_ahead),
            a_guest_dup2_onto_a_recorded_number_goes_ahead_isolated,
        );
    }

    fn a_guest_dup2_onto_a_recorded_number_goes_ahead_isolated() {
        for dup_number in dup_numbers() {
            in_child_with_soft_nofile(2048, move || {
                let recorded = place_runtime_fd(open_eventfd()).unwrap();
                record_runtime_fd(recorded).unwrap();
                let mut dup = event(dup_number, [0, recorded as u64, 0, 0, 0, 0]);
                assert!(!unsafe { protect_runtime_descriptors(&mut dup, true) });
                assert!(!is_runtime_owned_fd(recorded));
                assert!(!is_open(recorded), "the runtime's copy is closed");
                // Linux's own checks come first, before anything moves: dup3 flags
                // other than O_CLOEXEC, then a source that is not open.
                let other = place_runtime_fd(open_eventfd()).unwrap();
                record_runtime_fd(other).unwrap();
                let mut flags = event(libc::SYS_dup3, [0, other as u64, 1, 0, 0, 0]);
                assert!(unsafe { protect_runtime_descriptors(&mut flags, true) });
                assert_eq!(flags.result, -i64::from(libc::EINVAL));
                let mut closed_source = event(dup_number, [9999, other as u64, 0, 0, 0, 0]);
                assert!(unsafe { protect_runtime_descriptors(&mut closed_source, true) });
                assert_eq!(closed_source.result, -i64::from(libc::EBADF));
                assert!(
                    is_runtime_owned_fd(other) && is_open(other),
                    "nothing moved"
                );
            });
        }
    }

    /// A vfork completion end isn't a recorded descriptor a guest `dup2`
    /// can close: `close_range` spares it, a `dup3` onto its number moves
    /// the socket through its slot, and a table with no free number
    /// refuses that `dup3` rather than releasing the parent early. A pair
    /// that would take the last number a reported creation's pidfd needs
    /// isn't made at all.
    #[cfg(feature = "coordinator-rpc")]
    #[test]
    fn vfork_completion_ends_move_rather_than_close() {
        crate::run_isolated(
            crate::isolated_name!(vfork_completion_ends_move_rather_than_close),
            vfork_completion_ends_move_rather_than_close_isolated,
        );
    }

    #[cfg(feature = "coordinator-rpc")]
    fn vfork_completion_ends_move_rather_than_close_isolated() {
        in_child_with_soft_nofile(2048, || {
            let pair = vfork_completion_pair(true).expect("a pair where numbers are free");
            let end = |index: usize| VFORK_COMPLETION_SLOTS[index].fd.load(Ordering::Acquire);
            let (reading, writing) = (end(pair.reading), end(pair.writing));
            assert!(reading >= RUNTIME_FD_MIN && writing >= RUNTIME_FD_MIN);
            assert!(is_runtime_owned_fd(reading) && is_runtime_owned_fd(writing));
            let neighbour = open_eventfd();
            let mut range = event(libc::SYS_close_range, [3, 2047, 0, 0, 0, 0]);
            assert!(unsafe { protect_runtime_descriptors(&mut range, true) });
            assert_eq!(range.result, 0);
            assert!(!is_open(neighbour), "the guest's own descriptors close");
            assert!(is_open(reading) && is_open(writing), "both ends are spared");

            let mut dup = event(libc::SYS_dup3, [0, writing as u64, 0, 0, 0, 0]);
            assert!(!unsafe { protect_runtime_descriptors(&mut dup, true) });
            let moved = end(pair.writing);
            assert_ne!(moved, writing, "the socket moved through its slot");
            assert!(is_open(moved) && is_runtime_owned_fd(moved));
            assert!(!is_open(writing), "the guest's call gets the old number");

            fill_from(0, 3);
            let mut full = event(libc::SYS_dup3, [0, moved as u64, 0, 0, 0, 0]);
            assert!(unsafe { protect_runtime_descriptors(&mut full, true) });
            assert_eq!(full.result, -i64::from(libc::EBADF));
            assert_eq!(end(pair.writing), moved, "nothing moved or closed");
            assert!(
                vfork_completion_pair(false).is_none(),
                "a full table has no pair"
            );
        });
        in_child_with_soft_nofile(64, || {
            fill_from(0, 3);
            for fd in [62, 63] {
                crate::r#unsafe::close_descriptor(fd);
            }
            assert!(
                vfork_completion_pair(true).is_none(),
                "two numbers can't carry a pair beside a pidfd"
            );
            assert!(
                vfork_completion_pair(false).is_some(),
                "the refused pair gave both numbers back"
            );
        });
    }

    /// A number a sibling thread reused isn't the completion socket
    /// that used to sit there. This is the state the parent's close
    /// check meets when a sibling opens a descriptor between the close
    /// and the check: asking only whether the number is open read the
    /// sibling's pipe as a socket that had survived, so the wait gave
    /// up and the caller waited for the child's exit, with the pipe
    /// hidden from its owner beside it. The device and inode number
    /// tell them apart on both paths that meet the state, the wait and
    /// a guest `dup3` onto the number.
    #[cfg(feature = "coordinator-rpc")]
    #[test]
    fn a_reused_number_is_not_the_vfork_completion_socket() {
        crate::run_isolated(
            crate::isolated_name!(a_reused_number_is_not_the_vfork_completion_socket),
            a_reused_number_is_not_the_vfork_completion_socket_isolated,
        );
    }

    #[cfg(feature = "coordinator-rpc")]
    fn a_reused_number_is_not_the_vfork_completion_socket_isolated() {
        in_child_with_soft_nofile(2048, || {
            let live = || VFORK_COMPLETION_LIVE.load(Ordering::Acquire);
            assert_eq!(live(), 0, "no vfork, so no protected scan of the slots");
            let reuse = |fd: libc::c_int| {
                crate::r#unsafe::close_descriptor(fd);
                let pipe = pipe_file();
                assert_eq!(unsafe { libc::dup3(pipe, fd, libc::O_CLOEXEC) }, fd);
                crate::r#unsafe::close_descriptor(pipe);
            };

            // The wait: the writing end is gone and the number is a
            // pipe's, so the reading end is already at end of file.
            let pair = vfork_completion_pair(true).expect("a pair");
            assert_eq!(live(), 2);
            let writing = VFORK_COMPLETION_SLOTS[pair.writing]
                .fd
                .load(Ordering::Acquire);
            reuse(writing);
            wait_for_vfork_completion(&pair);
            assert!(is_open(writing), "the sibling's pipe wasn't closed");
            assert!(
                !is_runtime_owned_fd(writing),
                "the sibling's pipe isn't hidden from its owner"
            );
            assert_eq!(live(), 0, "both slots are free again");

            // A guest dup3 onto the reused number goes ahead, and the
            // stale slot is freed rather than recording the pipe.
            let pair = vfork_completion_pair(true).expect("another pair");
            let writing = VFORK_COMPLETION_SLOTS[pair.writing]
                .fd
                .load(Ordering::Acquire);
            reuse(writing);
            let mut dup = event(libc::SYS_dup3, [0, writing as u64, 0, 0, 0, 0]);
            assert!(!unsafe { protect_runtime_descriptors(&mut dup, true) });
            assert!(is_open(writing) && !is_runtime_owned_fd(writing));
            discard_vfork_completion(&pair);
            assert_eq!(live(), 0);
        });
    }

    /// A completion read that fails ends the process by name, because
    /// the child had a pair and so it may exec: no wait for its exit
    /// would release the parent before the new program ends. Making
    /// the reading end non-blocking drives the failure honestly, with
    /// a copy of the writing end held open as the child's would be, so
    /// the read answers `EAGAIN` instead of end of file. The process
    /// that waits is a child of this test's child, since the wait
    /// doesn't return from it.
    #[cfg(feature = "coordinator-rpc")]
    #[test]
    fn a_failed_vfork_completion_read_ends_the_process_by_name() {
        crate::run_isolated(
            crate::isolated_name!(a_failed_vfork_completion_read_ends_the_process_by_name),
            a_failed_vfork_completion_read_ends_the_process_by_name_isolated,
        );
    }

    #[cfg(feature = "coordinator-rpc")]
    fn a_failed_vfork_completion_read_ends_the_process_by_name_isolated() {
        in_child_with_soft_nofile(2048, || {
            let mut report = [0 as libc::c_int; 2];
            assert_eq!(
                unsafe { libc::pipe2(report.as_mut_ptr(), libc::O_CLOEXEC) },
                0
            );
            let waiter = unsafe { libc::fork() };
            assert!(waiter >= 0);
            if waiter == 0 {
                assert_eq!(unsafe { libc::dup2(report[1], 2) }, 2);
                let pair = vfork_completion_pair(true).expect("a pair");
                let reading = VFORK_COMPLETION_SLOTS[pair.reading]
                    .fd
                    .load(Ordering::Acquire);
                let writing = VFORK_COMPLETION_SLOTS[pair.writing]
                    .fd
                    .load(Ordering::Acquire);
                // The child's copy, in this process: without it the
                // reading end would be at end of file and the read
                // wouldn't fail at all.
                assert!(unsafe { libc::fcntl(writing, libc::F_DUPFD_CLOEXEC, 40) } >= 40);
                let flags = unsafe { libc::fcntl(reading, libc::F_GETFL) };
                assert!(flags >= 0);
                assert_eq!(
                    unsafe { libc::fcntl(reading, libc::F_SETFL, flags | libc::O_NONBLOCK) },
                    0
                );
                wait_for_vfork_completion(&pair);
                unsafe { libc::_exit(42) };
            }
            crate::r#unsafe::close_descriptor(report[1]);
            let mut line = Vec::new();
            loop {
                let mut bytes = [0_u8; 256];
                let read = unsafe { libc::read(report[0], bytes.as_mut_ptr().cast(), bytes.len()) };
                if read <= 0 {
                    break;
                }
                line.extend_from_slice(&bytes[..read as usize]);
            }
            let mut status = 0;
            assert_eq!(unsafe { libc::waitpid(waiter, &mut status, 0) }, waiter);
            let line = String::from_utf8_lossy(&line);
            assert!(
                libc::WIFEXITED(status)
                    && libc::WEXITSTATUS(status) == crate::trap::inherited_filter::TERMINAL_STATUS,
                "waiter status {status:#x}, line {line:?}"
            );
            assert!(
                line.contains("the vfork completion socket can't carry its parent's wait")
                    && line.contains(&format!("the read failed (errno {})", libc::EAGAIN))
                    && line.contains("the child may exec"),
                "the terminal line names the failure: {line:?}"
            );
        });
    }

    /// A fork child that can't close an inherited end ends by name,
    /// since its death is what closes that end. A filter fakes the
    /// close of the writing end, which is the one that would hold a
    /// vfork parent past its child's exec.
    #[cfg(feature = "coordinator-rpc")]
    #[test]
    fn a_fork_child_that_cant_close_an_inherited_end_ends_by_name() {
        crate::run_isolated(
            crate::isolated_name!(a_fork_child_that_cant_close_an_inherited_end_ends_by_name),
            a_fork_child_that_cant_close_an_inherited_end_ends_by_name_isolated,
        );
    }

    #[cfg(feature = "coordinator-rpc")]
    fn a_fork_child_that_cant_close_an_inherited_end_ends_by_name_isolated() {
        in_child_with_soft_nofile(2048, || {
            let mut report = [0 as libc::c_int; 2];
            assert_eq!(
                unsafe { libc::pipe2(report.as_mut_ptr(), libc::O_CLOEXEC) },
                0
            );
            let child = unsafe { libc::fork() };
            assert!(child >= 0);
            if child == 0 {
                assert_eq!(unsafe { libc::dup2(report[1], 2) }, 2);
                let pair = vfork_completion_pair(true).expect("a pair");
                suppress_close_of(
                    VFORK_COMPLETION_SLOTS[pair.writing]
                        .fd
                        .load(Ordering::Acquire),
                );
                vfork_completion_in_fork_child(None);
                unsafe { libc::_exit(42) };
            }
            crate::r#unsafe::close_descriptor(report[1]);
            let mut line = Vec::new();
            loop {
                let mut bytes = [0_u8; 256];
                let read = unsafe { libc::read(report[0], bytes.as_mut_ptr().cast(), bytes.len()) };
                if read <= 0 {
                    break;
                }
                line.extend_from_slice(&bytes[..read as usize]);
            }
            let mut status = 0;
            assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
            let line = String::from_utf8_lossy(&line);
            assert!(
                libc::WIFEXITED(status)
                    && libc::WEXITSTATUS(status) == crate::trap::inherited_filter::TERMINAL_STATUS,
                "child status {status:#x}, line {line:?}"
            );
            assert!(
                line.contains("an inherited completion end is still open in a fork child"),
                "the terminal line names the failure: {line:?}"
            );
        });
    }

    /// A spawn child whose ending-without-exec byte can't be written
    /// ends by name. Closing the writing end under its slot makes the
    /// write answer `EBADF`, which isn't `EINTR`; carrying on would
    /// let this child's exit close the socket and its parent read a
    /// successful exec.
    #[cfg(feature = "coordinator-rpc")]
    #[test]
    fn an_unsent_spawn_byte_ends_the_child_by_name() {
        crate::run_isolated(
            crate::isolated_name!(an_unsent_spawn_byte_ends_the_child_by_name),
            an_unsent_spawn_byte_ends_the_child_by_name_isolated,
        );
    }

    #[cfg(feature = "coordinator-rpc")]
    fn an_unsent_spawn_byte_ends_the_child_by_name_isolated() {
        in_child_with_soft_nofile(2048, || {
            let mut report = [0 as libc::c_int; 2];
            assert_eq!(
                unsafe { libc::pipe2(report.as_mut_ptr(), libc::O_CLOEXEC) },
                0
            );
            let child = unsafe { libc::fork() };
            assert!(child >= 0);
            if child == 0 {
                assert_eq!(unsafe { libc::dup2(report[1], 2) }, 2);
                let pair = vfork_completion_pair(true).expect("a pair");
                spawn_child_holds(Some(&pair));
                crate::r#unsafe::close_descriptor(
                    VFORK_COMPLETION_SLOTS[pair.writing]
                        .fd
                        .load(Ordering::Acquire),
                );
                spawn_child_ending_without_exec();
                unsafe { libc::_exit(42) };
            }
            crate::r#unsafe::close_descriptor(report[1]);
            let mut line = Vec::new();
            loop {
                let mut bytes = [0_u8; 256];
                let read = unsafe { libc::read(report[0], bytes.as_mut_ptr().cast(), bytes.len()) };
                if read <= 0 {
                    break;
                }
                line.extend_from_slice(&bytes[..read as usize]);
            }
            let mut status = 0;
            assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
            let line = String::from_utf8_lossy(&line);
            assert!(
                libc::WIFEXITED(status)
                    && libc::WEXITSTATUS(status) == crate::trap::inherited_filter::TERMINAL_STATUS,
                "child status {status:#x}, line {line:?}"
            );
            assert!(
                line.contains("couldn't tell its parent") && line.contains("-9"),
                "the terminal line names the failed write: {line:?}"
            );
        });
    }

    /// A caught signal that arrives during the completion wait stays
    /// pending until the wait ends. The sibling sends it, gives a
    /// handler every chance to run, and only then marks the second
    /// stage and closes the child's copy of the writing end, so the
    /// stage the handler records says when it ran: the first without
    /// the block, the second with it. This is the gate-off case, and
    /// the second stage is still inside a real dispatch, since the
    /// guard restores the mask as the wait returns; the block keeps
    /// the handler out of the wait, and
    /// `the_delivery_gates_mask_stays_in_force_after_the_wait` is the
    /// case where it can't run until the return to guest code.
    #[cfg(feature = "coordinator-rpc")]
    #[test]
    fn a_caught_signal_waits_for_the_vfork_completion_wait() {
        crate::run_isolated(
            crate::isolated_name!(a_caught_signal_waits_for_the_vfork_completion_wait),
            a_caught_signal_waits_for_the_vfork_completion_wait_isolated,
        );
    }

    #[cfg(feature = "coordinator-rpc")]
    fn a_caught_signal_waits_for_the_vfork_completion_wait_isolated() {
        static STAGE: AtomicU32 = AtomicU32::new(1);
        static HANDLER_STAGE: AtomicU32 = AtomicU32::new(0);
        extern "C" fn record_stage(_signal: libc::c_int) {
            HANDLER_STAGE.store(STAGE.load(Ordering::Acquire), Ordering::Release);
        }
        in_child_with_soft_nofile(2048, || {
            let mut action: libc::sigaction = unsafe { core::mem::zeroed() };
            action.sa_sigaction = record_stage as extern "C" fn(libc::c_int) as usize;
            assert_eq!(unsafe { libc::sigemptyset(&raw mut action.sa_mask) }, 0);
            assert_eq!(
                unsafe { libc::sigaction(libc::SIGUSR1, &raw const action, core::ptr::null_mut()) },
                0
            );
            let pair = vfork_completion_pair(true).expect("a pair");
            let writing = VFORK_COMPLETION_SLOTS[pair.writing]
                .fd
                .load(Ordering::Acquire);
            // The child's copy: the wait closes this process's own
            // end, so without the copy the read would end at once.
            let child_copy = unsafe { libc::fcntl(writing, libc::F_DUPFD_CLOEXEC, 40) };
            assert!(child_copy >= 40);
            let waiter = unsafe { libc::pthread_self() };
            let sibling = std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(50));
                assert_eq!(unsafe { libc::pthread_kill(waiter, libc::SIGUSR1) }, 0);
                // Long enough for an unblocked handler on a loaded
                // host, and it ends as soon as one runs.
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
                while HANDLER_STAGE.load(Ordering::Acquire) == 0
                    && std::time::Instant::now() < deadline
                {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                STAGE.store(2, Ordering::Release);
                crate::r#unsafe::close_descriptor(child_copy);
            });
            wait_for_vfork_completion(&pair);
            sibling.join().unwrap();
            assert_eq!(
                HANDLER_STAGE.load(Ordering::Acquire),
                2,
                "the guest's handler ran inside the wait"
            );
            assert_eq!(VFORK_COMPLETION_LIVE.load(Ordering::Acquire), 0);
        });
    }

    /// Under the signal-delivery gate the wait's mask is the gate's
    /// runtime mask and it stays in force after the wait, so a caught
    /// signal sent during the wait is still pending when the wait
    /// returns rather than delivered into the rest of the dispatch.
    /// The completion is what installs the guest's saved mask, and it
    /// isn't here, so this checks the kernel's mask and the pending
    /// signal directly.
    #[cfg(feature = "coordinator-rpc")]
    #[test]
    fn the_delivery_gates_mask_stays_in_force_after_the_wait() {
        crate::run_isolated(
            crate::isolated_name!(the_delivery_gates_mask_stays_in_force_after_the_wait),
            the_delivery_gates_mask_stays_in_force_after_the_wait_isolated,
        );
    }

    #[cfg(feature = "coordinator-rpc")]
    fn the_delivery_gates_mask_stays_in_force_after_the_wait_isolated() {
        static RAN: AtomicU32 = AtomicU32::new(0);
        extern "C" fn record(_signal: libc::c_int) {
            RAN.store(1, Ordering::Release);
        }
        in_child_with_soft_nofile(2048, || {
            // SAFETY: this isolated child installs the gate once, before
            // any runtime signal action of its own.
            unsafe {
                crate::guest::runtime_mask::enable(
                    true,
                    crate::guest::runtime_mask::reserved_for(false, 0),
                );
            }
            let mut action: libc::sigaction = unsafe { core::mem::zeroed() };
            action.sa_sigaction = record as extern "C" fn(libc::c_int) as usize;
            assert_eq!(unsafe { libc::sigemptyset(&raw mut action.sa_mask) }, 0);
            assert_eq!(
                unsafe { libc::sigaction(libc::SIGUSR1, &raw const action, core::ptr::null_mut()) },
                0
            );
            // The guest's mask as a dispatch wouldn't find it under the
            // gate, so the wait has to add the runtime mask itself.
            let empty = 0_u64;
            assert_eq!(
                unsafe {
                    raw_syscall6(
                        libc::SYS_rt_sigprocmask,
                        [
                            libc::SIG_SETMASK as u64,
                            (&raw const empty) as u64,
                            0,
                            core::mem::size_of::<u64>() as u64,
                            0,
                            0,
                        ],
                    )
                },
                0
            );
            let pair = vfork_completion_pair(true).expect("a pair");
            let writing = VFORK_COMPLETION_SLOTS[pair.writing]
                .fd
                .load(Ordering::Acquire);
            let child_copy = unsafe { libc::fcntl(writing, libc::F_DUPFD_CLOEXEC, 40) };
            assert!(child_copy >= 40);
            let waiter = unsafe { libc::pthread_self() };
            let sibling = std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(50));
                assert_eq!(unsafe { libc::pthread_kill(waiter, libc::SIGUSR1) }, 0);
                std::thread::sleep(std::time::Duration::from_millis(50));
                crate::r#unsafe::close_descriptor(child_copy);
            });
            wait_for_vfork_completion(&pair);
            sibling.join().unwrap();
            assert_eq!(RAN.load(Ordering::Acquire), 0, "the handler ran in the dispatch");
            let mut mask = 0_u64;
            let mut pending = 0_u64;
            assert_eq!(
                unsafe {
                    raw_syscall6(
                        libc::SYS_rt_sigprocmask,
                        [
                            libc::SIG_BLOCK as u64,
                            0,
                            (&raw mut mask) as u64,
                            core::mem::size_of::<u64>() as u64,
                            0,
                            0,
                        ],
                    )
                },
                0
            );
            assert_eq!(
                unsafe {
                    raw_syscall6(
                        libc::SYS_rt_sigpending,
                        [
                            (&raw mut pending) as u64,
                            core::mem::size_of::<u64>() as u64,
                            0,
                            0,
                            0,
                            0,
                        ],
                    )
                },
                0
            );
            assert_eq!(
                mask & crate::guest::runtime_mask::runtime_mask(),
                crate::guest::runtime_mask::runtime_mask(),
                "the runtime mask isn't in force after the wait: {mask:#x}"
            );
            assert!(
                pending & (1_u64 << (libc::SIGUSR1 - 1)) != 0,
                "the signal isn't pending for the completion: {pending:#x}"
            );
        });
    }

    /// The `F_DUPFD` probe never duplicates a completion end. A filter
    /// fakes the probe's close, so what stays open names the
    /// descriptor the probe copied: the recorded one, although both
    /// ends sit below it in the protected list. A copy of a writing
    /// end there would be recorded in the parent, which could then
    /// never see end of file.
    #[cfg(feature = "coordinator-rpc")]
    #[test]
    fn the_f_dupfd_probe_never_copies_a_completion_end() {
        crate::run_isolated(
            crate::isolated_name!(the_f_dupfd_probe_never_copies_a_completion_end),
            the_f_dupfd_probe_never_copies_a_completion_end_isolated,
        );
    }

    #[cfg(feature = "coordinator-rpc")]
    fn the_f_dupfd_probe_never_copies_a_completion_end_isolated() {
        in_child_with_soft_nofile(2048, || {
            let pair = vfork_completion_pair(true).expect("a pair");
            let ends = [
                VFORK_COMPLETION_SLOTS[pair.reading]
                    .fd
                    .load(Ordering::Acquire),
                VFORK_COMPLETION_SLOTS[pair.writing]
                    .fd
                    .load(Ordering::Acquire),
            ];
            let recorded = place_runtime_fd(open_eventfd()).unwrap();
            record_runtime_fd(recorded).unwrap();
            assert!(
                ends.iter().all(|&end| end < recorded),
                "the ends {ends:?} don't come first in the protected list"
            );
            let lowest = dup_at_least(0, 0);
            assert!(lowest >= 0);
            let lowest = lowest as libc::c_int;
            assert_eq!(unsafe { libc::close(lowest) }, 0);
            suppress_close_of(lowest);
            let mut dup = event(libc::SYS_fcntl, [0, libc::F_DUPFD as u64, 0, 0, 0, 0]);
            assert!(!unsafe { protect_runtime_descriptors(&mut dup, true) });
            assert!(is_open(lowest), "the filter kept the probe open");
            assert_eq!(identity_of(lowest), identity_of(recorded));
            for end in ends {
                assert_ne!(identity_of(lowest), identity_of(end));
                assert!(is_open(end) && is_runtime_owned_fd(end));
            }
        });
    }

    /// A relocation that waited for the Tool-heap locks looks at the
    /// slots again once it holds them. This test holds a heap lock
    /// directly while a sibling relocates a writing end, and in that
    /// window it moves the first end away and puts another pair's end
    /// at the same number, which is the state a sibling's `dup2` and
    /// a later vfork leave together. Checking only the slot found
    /// before the locks would call the number free and leave the new
    /// end there for the guest's call to close.
    #[cfg(all(feature = "coordinator-rpc", target_arch = "x86_64"))]
    #[test]
    fn a_relocation_rescans_the_completion_slots_after_the_locks() {
        crate::run_isolated(
            crate::isolated_name!(a_relocation_rescans_the_completion_slots_after_the_locks),
            a_relocation_rescans_the_completion_slots_after_the_locks_isolated,
        );
    }

    #[cfg(all(feature = "coordinator-rpc", target_arch = "x86_64"))]
    fn a_relocation_rescans_the_completion_slots_after_the_locks_isolated() {
        in_child_with_soft_nofile(2048, || {
            let pair = vfork_completion_pair(true).expect("a pair");
            let number = VFORK_COMPLETION_SLOTS[pair.writing]
                .fd
                .load(Ordering::Acquire);
            let guard = super::super::alloc::hold_tool_heap_lock_for_test();
            let entered = std::sync::Arc::new(AtomicBool::new(false));
            let sibling = {
                let entered = std::sync::Arc::clone(&entered);
                std::thread::spawn(move || {
                    entered.store(true, Ordering::Release);
                    relocate_vfork_completion(number)
                })
            };
            while !entered.load(Ordering::Acquire) {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            // Well past the sibling's first scan: without the rescan
            // it has already settled on the first pair's slot.
            std::thread::sleep(std::time::Duration::from_millis(200));
            // The first end moves away, and another pair's end takes
            // its number. The second pair is staged by hand because
            // making one takes the locks this thread holds.
            let moved = unsafe { libc::fcntl(number, libc::F_DUPFD_CLOEXEC, 40) };
            assert!(moved >= 40 && moved != number);
            VFORK_COMPLETION_SLOTS[pair.writing]
                .fd
                .store(moved, Ordering::Release);
            crate::r#unsafe::close_descriptor(number);
            let other = unix_pair();
            assert_eq!(unsafe { libc::dup3(other[0], number, libc::O_CLOEXEC) }, number);
            crate::r#unsafe::close_descriptor(other[0]);
            let index = VFORK_COMPLETION_SLOTS
                .iter()
                .position(|slot| slot.fd.load(Ordering::Acquire) == -1)
                .expect("a free slot");
            let (device, inode) = identity_of(number);
            VFORK_COMPLETION_SLOTS[index]
                .device
                .store(device, Ordering::Release);
            VFORK_COMPLETION_SLOTS[index]
                .inode
                .store(inode, Ordering::Release);
            VFORK_COMPLETION_SLOTS[index]
                .fd
                .store(number, Ordering::Release);
            VFORK_COMPLETION_LIVE.fetch_add(1, Ordering::AcqRel);
            drop(guard);

            assert_eq!(sibling.join().unwrap(), Some(Ok(())));
            let now = VFORK_COMPLETION_SLOTS[index].fd.load(Ordering::Acquire);
            assert_ne!(now, number, "the new end was left where the guest takes it");
            assert!(is_open(now) && is_runtime_owned_fd(now));
            assert_eq!(identity_of(now), (device, inode));
            assert!(!is_open(number), "the guest's call gets the number");
            assert_eq!(
                VFORK_COMPLETION_SLOTS[pair.writing]
                    .fd
                    .load(Ordering::Acquire),
                moved,
                "the first end wasn't moved twice"
            );
            crate::r#unsafe::close_descriptor(other[1]);
        });
    }

    /// A guest `F_DUPFD` whose answer under Linux would be a number the runtime
    /// holds gets that number: the runtime frees it first. One with a minimum
    /// above every runtime number is left alone.
    #[test]
    fn a_guest_f_dupfd_gets_the_number_the_runtime_held() {
        crate::run_isolated(
            crate::isolated_name!(a_guest_f_dupfd_gets_the_number_the_runtime_held),
            a_guest_f_dupfd_gets_the_number_the_runtime_held_isolated,
        );
    }

    fn a_guest_f_dupfd_gets_the_number_the_runtime_held_isolated() {
        in_child_with_soft_nofile(2048, || {
            let recorded = place_runtime_fd(open_eventfd()).unwrap();
            record_runtime_fd(recorded).unwrap();
            let mut above = event(
                libc::SYS_fcntl,
                [0, libc::F_DUPFD as u64, recorded as u64 + 1, 0, 0, 0],
            );
            assert!(!unsafe { protect_runtime_descriptors(&mut above, true) });
            assert!(is_runtime_owned_fd(recorded), "nothing moved");
            let mut at = event(
                libc::SYS_fcntl,
                [0, libc::F_DUPFD_CLOEXEC as u64, recorded as u64, 0, 0, 0],
            );
            assert!(!unsafe { protect_runtime_descriptors(&mut at, true) });
            assert!(!is_runtime_owned_fd(recorded));
            // The guest's own call now gets the number, as on Linux.
            let got = unsafe {
                raw_syscall6(
                    libc::SYS_fcntl,
                    [0, libc::F_DUPFD_CLOEXEC as u64, recorded as u64, 0, 0, 0],
                )
            };
            assert_eq!(got, i64::from(recorded));
        });
    }

    /// Under the common default soft `RLIMIT_NOFILE` of 1024, which leaves no
    /// number at or above [`RUNTIME_FD_MIN`], a runtime descriptor goes to the
    /// top [`RUNTIME_FD_RESERVE`] numbers below the limit instead, still clear
    /// of the guest's first numbers; lower blocks follow, down to 3.
    #[test]
    fn a_descriptor_goes_just_below_a_limit_that_excludes_the_runtime_range() {
        crate::run_isolated(
            crate::isolated_name!(
                a_descriptor_goes_just_below_a_limit_that_excludes_the_runtime_range
            ),
            a_descriptor_goes_just_below_a_limit_that_excludes_the_runtime_range_isolated,
        );
    }

    fn a_descriptor_goes_just_below_a_limit_that_excludes_the_runtime_range_isolated() {
        in_child_with_soft_nofile(1024, || {
            let minimums = runtime_fd_minimums().collect::<Vec<_>>();
            assert_eq!(
                minimums[..3],
                [
                    RUNTIME_FD_MIN,
                    1024 - RUNTIME_FD_RESERVE,
                    1024 - 2 * RUNTIME_FD_RESERVE
                ]
            );
            assert_eq!(minimums.last(), Some(&3));
            assert!(
                minimums[1..]
                    .windows(2)
                    .all(|pair| pair[0] > pair[1] && pair[0] - pair[1] <= RUNTIME_FD_RESERVE),
                "{minimums:?}"
            );
            let fd = open_eventfd();
            let placed = place_runtime_fd(fd).unwrap();
            assert!(
                (1024 - RUNTIME_FD_RESERVE..1024).contains(&placed),
                "placed at {placed}"
            );
            assert!(!is_open(fd) && is_open(placed));
        });
    }

    /// A soft limit just above [`RUNTIME_FD_MIN`] still places at or above it
    /// while a number there is free, and falls back to the band below the
    /// limit only once none is.
    #[test]
    fn the_fallback_band_takes_a_descriptor_only_when_none_is_free_above_1025() {
        crate::run_isolated(
            crate::isolated_name!(
                the_fallback_band_takes_a_descriptor_only_when_none_is_free_above_1025
            ),
            the_fallback_band_takes_a_descriptor_only_when_none_is_free_above_1025_isolated,
        );
    }

    fn the_fallback_band_takes_a_descriptor_only_when_none_is_free_above_1025_isolated() {
        in_child_with_soft_nofile(1030, || {
            let first = place_runtime_fd(open_eventfd()).unwrap();
            assert!((RUNTIME_FD_MIN..1030).contains(&first), "placed at {first}");
            let spare = open_eventfd();
            fill_from(spare, RUNTIME_FD_MIN);
            let fallback = place_runtime_fd(open_eventfd()).unwrap();
            assert!(
                (1030 - RUNTIME_FD_RESERVE..RUNTIME_FD_MIN).contains(&fallback),
                "placed at {fallback}"
            );
        });
    }

    /// With the band below the limit taken, a descriptor goes to the highest
    /// lower block with a free number rather than stay where it is.
    #[test]
    fn a_full_band_sends_a_descriptor_to_the_next_block_down() {
        crate::run_isolated(
            crate::isolated_name!(a_full_band_sends_a_descriptor_to_the_next_block_down),
            a_full_band_sends_a_descriptor_to_the_next_block_down_isolated,
        );
    }

    fn a_full_band_sends_a_descriptor_to_the_next_block_down_isolated() {
        in_child_with_soft_nofile(1024, || {
            let spare = open_eventfd();
            fill_from(spare, 1024 - RUNTIME_FD_RESERVE);
            let placed = place_runtime_fd(open_eventfd()).unwrap();
            assert!(
                (1024 - 2 * RUNTIME_FD_RESERVE..1024 - RUNTIME_FD_RESERVE).contains(&placed),
                "placed at {placed}"
            );
        });
    }

    /// With every number up to the limit taken, a descriptor keeps the number
    /// it has (the `EMFILE` fallback) and stays open.
    #[test]
    fn a_descriptor_keeps_its_number_when_the_table_is_full() {
        crate::run_isolated(
            crate::isolated_name!(a_descriptor_keeps_its_number_when_the_table_is_full),
            a_descriptor_keeps_its_number_when_the_table_is_full_isolated,
        );
    }

    fn a_descriptor_keeps_its_number_when_the_table_is_full_isolated() {
        in_child_with_soft_nofile(1024, || {
            let fd = open_eventfd();
            fill_from(fd, 0);
            assert_eq!(place_runtime_fd(fd).unwrap(), fd);
            assert!(is_open(fd));
        });
    }

    /// A record that fails after a move leaves nothing open: the moved number
    /// is closed, and the old one was closed by the move.
    #[test]
    fn a_failed_record_closes_the_moved_number() {
        crate::run_isolated(
            crate::isolated_name!(a_failed_record_closes_the_moved_number),
            a_failed_record_closes_the_moved_number_isolated,
        );
    }

    fn a_failed_record_closes_the_moved_number_isolated() {
        in_child_with_soft_nofile(2048, || {
            let fd = open_eventfd();
            let mut seen = -1;
            let refused = place_runtime_fd_and(fd, |placed| {
                seen = placed;
                Err(io::Error::other("refused by the test"))
            })
            .unwrap_err();
            assert_eq!(refused.kind(), io::ErrorKind::Other);
            assert!(seen >= RUNTIME_FD_MIN, "placed at {seen}");
            assert!(!is_open(seen));
            assert!(!is_open(fd));
        });
    }

    /// A record that fails when the descriptor kept its number (the table is
    /// full) closes that number.
    #[test]
    fn a_failed_record_closes_a_descriptor_that_kept_its_number() {
        crate::run_isolated(
            crate::isolated_name!(a_failed_record_closes_a_descriptor_that_kept_its_number),
            a_failed_record_closes_a_descriptor_that_kept_its_number_isolated,
        );
    }

    fn a_failed_record_closes_a_descriptor_that_kept_its_number_isolated() {
        in_child_with_soft_nofile(1024, || {
            let fd = open_eventfd();
            fill_from(fd, 0);
            let mut seen = -1;
            place_runtime_fd_and(fd, |placed| {
                seen = placed;
                Err(io::Error::other("refused by the test"))
            })
            .unwrap_err();
            assert_eq!(seen, fd);
            assert!(!is_open(fd));
        });
    }

    /// A placement that cannot block signals does not start, and closes the
    /// descriptor it was given.
    #[test]
    fn a_placement_that_cannot_block_signals_closes_the_descriptor() {
        crate::run_isolated(
            crate::isolated_name!(a_placement_that_cannot_block_signals_closes_the_descriptor),
            a_placement_that_cannot_block_signals_closes_the_descriptor_isolated,
        );
    }

    fn a_placement_that_cannot_block_signals_closes_the_descriptor_isolated() {
        in_child(|| {
            let fd = open_eventfd();
            install_filter(
                libc::SYS_rt_sigprocmask,
                0,
                libc::SIG_BLOCK as u32,
                libc::SECCOMP_RET_ERRNO | libc::EPERM as u32,
            );
            let refused = place_runtime_fd(fd).unwrap_err();
            assert_eq!(refused.raw_os_error(), Some(libc::EPERM));
            assert!(!is_open(fd));
        });
    }

    /// Blocks `rt_sigprocmask(SIG_BLOCK)` so that a placement cannot start.
    fn refuse_signal_blocking() {
        install_filter(
            libc::SYS_rt_sigprocmask,
            0,
            libc::SIG_BLOCK as u32,
            libc::SECCOMP_RET_ERRNO | libc::EPERM as u32,
        );
    }

    /// The number a move will take: the lowest free one from RUNTIME_FD_MIN.
    fn next_runtime_number(fd: libc::c_int) -> libc::c_int {
        let next = dup_at_least(fd, RUNTIME_FD_MIN) as libc::c_int;
        assert!(next >= RUNTIME_FD_MIN);
        unsafe { libc::close(next) };
        next
    }

    /// How a supervisor answers a `close` it holds.
    #[derive(Clone, Copy)]
    enum CloseAnswer {
        /// The close runs.
        Run,
        /// The close reports success without running, as a filter can fake it.
        Fake,
        /// The close fails with EIO without running.
        Refuse,
        /// The close is never answered: the supervisor gives up
        /// [`HOLD_EXPIRY`] after receiving it.
        Hold,
    }

    /// A forked child that is killed and reaped if this is dropped before
    /// [`OwnedChild::try_reap`] has reaped it, so a supervisor that fails or
    /// panics leaves no process behind. SIGKILL ends a child even with every
    /// signal blocked and while a seccomp notification holds one of its calls.
    struct OwnedChild(libc::pid_t);

    impl OwnedChild {
        /// The child's wait status once it has exited, or `None` while it runs.
        fn try_reap(&mut self) -> Option<i32> {
            let mut status = 0;
            let reaped = unsafe { libc::waitpid(self.0, &mut status, libc::WNOHANG) };
            if reaped == self.0 {
                self.0 = -1;
                return Some(status);
            }
            assert_eq!(reaped, 0, "waitpid: {}", io::Error::last_os_error());
            None
        }
    }

    impl Drop for OwnedChild {
        fn drop(&mut self) {
            if self.0 > 0 {
                unsafe {
                    libc::kill(self.0, libc::SIGKILL);
                    libc::waitpid(self.0, core::ptr::null_mut(), 0);
                }
            }
        }
    }

    /// The last child [`closes_held`] forked in this process.
    static SUPERVISED_CHILD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

    /// How many closes the last [`closes_held`] call in this process received
    /// from its child, answered or not.
    static SUPERVISED_CLOSES: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);

    /// How long [`closes_held`] lets its child work, handshake included,
    /// before it fails the test. Generous: it is a bound on real work under
    /// load, which takes milliseconds when the host is idle.
    const WORK_LIMIT: std::time::Duration = std::time::Duration::from_secs(20);

    /// How long [`closes_held`] keeps a [`CloseAnswer::Hold`] close held
    /// before it gives up. Its timer starts only when the close has been
    /// received, so a slow fork or handshake cannot make it fire early.
    const HOLD_EXPIRY: std::time::Duration = std::time::Duration::from_millis(300);

    /// Runs `guest` in a forked process under a filter that holds its every
    /// `close` of `numbers[0]` or `numbers[1]` for this process (a seccomp
    /// user notification), answers each with the matching `answers` entry,
    /// requires `guest` to finish without panicking, and returns how many
    /// closes of each number it made. Fails once [`WORK_LIMIT`] has passed,
    /// handshake included, or [`HOLD_EXPIRY`] after a [`CloseAnswer::Hold`]
    /// close arrives. The child is killed and reaped on every failure
    /// ([`OwnedChild`]).
    fn closes_held(
        numbers: [libc::c_int; 2],
        answers: [CloseAnswer; 2],
        guest: impl FnOnce(),
    ) -> [usize; 2] {
        let start = std::time::Instant::now();
        let mut deadline = start + WORK_LIMIT;
        let remaining_ms = |deadline: std::time::Instant| {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            assert!(!left.is_zero(), "the guest never finished");
            left.as_millis().clamp(1, 50) as libc::c_int
        };
        let mut pipe = [-1; 2];
        assert_eq!(
            unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        let forked = unsafe { libc::fork() };
        assert!(forked >= 0);
        if forked == 0 {
            // A backstop for a supervisor that dies without unwinding, which
            // its guard cannot cover; a child with every signal blocked relies
            // on the guard alone.
            unsafe { libc::alarm(60) };
            unsafe { libc::close(pipe[0]) };
            let listener = notify_on_close(numbers);
            let written = unsafe { libc::write(pipe[1], (&raw const listener).cast(), 4) };
            if listener < 0 || written != 4 {
                unsafe { libc::_exit(124) };
            }
            unsafe { libc::close(pipe[1]) };
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(guest));
            unsafe { libc::_exit(if result.is_ok() { 0 } else { 125 }) };
        }
        let mut child = OwnedChild(forked);
        SUPERVISED_CHILD.store(forked, Ordering::SeqCst);
        SUPERVISED_CLOSES.store(0, Ordering::SeqCst);
        unsafe { libc::close(pipe[1]) };
        // The handshake: the child's listener number, or end of file if the
        // child ended before sending it.
        let mut ready = libc::pollfd {
            fd: pipe[0],
            events: libc::POLLIN,
            revents: 0,
        };
        while unsafe { libc::poll(&mut ready, 1, remaining_ms(deadline)) } <= 0 {}
        let mut remote_listener = -1_i32;
        let read = unsafe { libc::read(pipe[0], (&raw mut remote_listener).cast(), 4) };
        unsafe { libc::close(pipe[0]) };
        assert_eq!(read, 4, "the child ended before its handshake");
        assert!(remote_listener >= 0, "listener: {remote_listener}");
        // Seen only with --nocapture: the handshake time the limits are sized
        // against.
        eprintln!("closes_held: handshake after {:?}", start.elapsed());
        let pidfd = unsafe { raw_syscall6(libc::SYS_pidfd_open, [forked as u64, 0, 0, 0, 0, 0]) };
        assert!(pidfd >= 0, "pidfd_open: {pidfd}");
        let listener = unsafe {
            raw_syscall6(
                libc::SYS_pidfd_getfd,
                [pidfd as u64, remote_listener as u64, 0, 0, 0, 0],
            )
        };
        unsafe { libc::close(pidfd as libc::c_int) };
        assert!(listener >= 0, "pidfd_getfd: {listener}");
        let mut closes = [0; 2];
        let status = loop {
            if let Some(status) = child.try_reap() {
                break status;
            }
            let mut ready = libc::pollfd {
                fd: listener as i32,
                events: libc::POLLIN,
                revents: 0,
            };
            if unsafe { libc::poll(&mut ready, 1, remaining_ms(deadline)) } <= 0 {
                continue;
            }
            let mut notification: libc::seccomp_notif = unsafe { core::mem::zeroed() };
            if unsafe {
                libc::ioctl(
                    listener as i32,
                    libc::SECCOMP_IOCTL_NOTIF_RECV,
                    &mut notification,
                )
            } != 0
            {
                continue;
            }
            assert_eq!(notification.data.nr, libc::SYS_close as i32);
            SUPERVISED_CLOSES.fetch_add(1, Ordering::SeqCst);
            let which = numbers
                .iter()
                .position(|&number| notification.data.args[0] == number as u64)
                .expect("the filter holds only these numbers");
            closes[which] += 1;
            let (error, flags) = match answers[which] {
                CloseAnswer::Run => (0, libc::SECCOMP_USER_NOTIF_FLAG_CONTINUE as u32),
                CloseAnswer::Fake => (0, 0),
                CloseAnswer::Refuse => (-libc::EIO, 0),
                CloseAnswer::Hold => {
                    eprintln!("closes_held: close held after {:?}", start.elapsed());
                    deadline = deadline.min(std::time::Instant::now() + HOLD_EXPIRY);
                    continue;
                }
            };
            let response = libc::seccomp_notif_resp {
                id: notification.id,
                val: 0,
                error,
                flags,
            };
            let sent =
                unsafe { libc::ioctl(listener as i32, libc::SECCOMP_IOCTL_NOTIF_SEND, &response) };
            assert_eq!(
                sent,
                0,
                "notification reply: {}",
                io::Error::last_os_error()
            );
        };
        unsafe { libc::close(listener as libc::c_int) };
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "guest status {status:#x}"
        );
        closes
    }

    /// Installs a seccomp filter that holds `close(numbers[0])` and
    /// `close(numbers[1])` for a supervisor (`SECCOMP_RET_USER_NOTIF`) and
    /// returns the listener, or a negative errno.
    fn notify_on_close(numbers: [libc::c_int; 2]) -> i32 {
        let load = |offset: u32| libc::sock_filter {
            code: (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
            jt: 0,
            jf: 0,
            k: offset,
        };
        let jump_if = |value: u32, if_equal: u8, if_not: u8| libc::sock_filter {
            code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
            jt: if_equal,
            jf: if_not,
            k: value,
        };
        let ret = |action: u32| libc::sock_filter {
            code: (libc::BPF_RET | libc::BPF_K) as u16,
            jt: 0,
            jf: 0,
            k: action,
        };
        let mut instructions = [
            load(0),
            jump_if(libc::SYS_close as u32, 0, 4),
            load(16),
            jump_if(numbers[0] as u32, 1, 0),
            jump_if(numbers[1] as u32, 0, 1),
            ret(libc::SECCOMP_RET_USER_NOTIF),
            ret(libc::SECCOMP_RET_ALLOW),
        ];
        let program = libc::sock_fprog {
            len: instructions.len() as u16,
            filter: instructions.as_mut_ptr(),
        };
        let no_new_privileges = unsafe {
            raw_syscall6(
                libc::SYS_prctl,
                [libc::PR_SET_NO_NEW_PRIVS as u64, 1, 0, 0, 0, 0],
            )
        };
        if no_new_privileges != 0 {
            return no_new_privileges as i32;
        }
        unsafe {
            raw_syscall6(
                libc::SYS_seccomp,
                [
                    libc::SECCOMP_SET_MODE_FILTER as u64,
                    libc::SECCOMP_FILTER_FLAG_NEW_LISTENER,
                    (&raw const program) as u64,
                    0,
                    0,
                    0,
                ],
            ) as i32
        }
    }

    /// A placement that cannot block signals attempts one close of the
    /// descriptor it was given. When a filter fakes or refuses that close, the
    /// descriptor stays open and is not recorded, the placement returns its
    /// own error, and nothing else is closed.
    fn a_failed_cleanup_close_of_the_unmoved_descriptor(answer: CloseAnswer) {
        // The spare number is above RUNTIME_FD_MIN, which a soft limit of
        // 1024 would not admit.
        in_child_with_soft_nofile(2048, || {
            let fd = open_eventfd();
            let spare = next_runtime_number(fd);
            let closes = closes_held([fd, spare], [answer, CloseAnswer::Run], || {
                refuse_signal_blocking();
                let refused = place_runtime_fd(fd).unwrap_err();
                assert_eq!(refused.raw_os_error(), Some(libc::EPERM));
                assert!(is_open(fd));
                assert!(!is_runtime_owned_fd(fd));
            });
            assert_eq!(closes, [1, 0]);
        });
    }

    #[test]
    fn a_faked_cleanup_close_is_attempted_once_and_records_nothing() {
        crate::run_isolated(
            crate::isolated_name!(a_faked_cleanup_close_is_attempted_once_and_records_nothing),
            a_faked_cleanup_close_is_attempted_once_and_records_nothing_isolated,
        );
    }

    fn a_faked_cleanup_close_is_attempted_once_and_records_nothing_isolated() {
        a_failed_cleanup_close_of_the_unmoved_descriptor(CloseAnswer::Fake);
    }

    #[test]
    fn a_refused_cleanup_close_is_attempted_once_and_records_nothing() {
        crate::run_isolated(
            crate::isolated_name!(a_refused_cleanup_close_is_attempted_once_and_records_nothing),
            a_refused_cleanup_close_is_attempted_once_and_records_nothing_isolated,
        );
    }

    fn a_refused_cleanup_close_is_attempted_once_and_records_nothing_isolated() {
        a_failed_cleanup_close_of_the_unmoved_descriptor(CloseAnswer::Refuse);
    }

    /// A supervisor that fails (here it gives up on a close it holds, with
    /// every signal blocked in the guest) kills and reaps its child instead of
    /// leaving it behind.
    #[test]
    fn a_failing_close_supervisor_kills_and_reaps_its_child() {
        crate::run_isolated(
            crate::isolated_name!(a_failing_close_supervisor_kills_and_reaps_its_child),
            a_failing_close_supervisor_kills_and_reaps_its_child_isolated,
        );
    }

    fn a_failing_close_supervisor_kills_and_reaps_its_child_isolated() {
        in_child(|| {
            let fd = open_eventfd();
            let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                closes_held([fd, fd], [CloseAnswer::Hold; 2], || {
                    let _blocked = block_all_signals().unwrap();
                    crate::r#unsafe::close_descriptor(fd);
                })
            }));
            assert!(failed.is_err(), "the held close never timed out");
            // The supervisor gave up on the held close, not on slow setup.
            assert_eq!(SUPERVISED_CLOSES.load(Ordering::SeqCst), 1);
            let child = SUPERVISED_CHILD.load(Ordering::SeqCst);
            assert!(child > 0);
            assert_eq!(
                unsafe { libc::waitpid(child, core::ptr::null_mut(), libc::WNOHANG) },
                -1
            );
            assert_eq!(
                io::Error::last_os_error().raw_os_error(),
                Some(libc::ECHILD)
            );
            assert_eq!(unsafe { libc::kill(child, 0) }, -1);
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));
        });
    }

    /// After a move and a record that fails, the placement attempts one close
    /// of the moved number and never closes the old number again. When a
    /// filter fakes or refuses the moved number's close, it stays open and is
    /// not recorded, and the record's error is returned.
    fn a_failed_cleanup_close_of_the_moved_number(answer: CloseAnswer) {
        in_child_with_soft_nofile(2048, || {
            let fd = open_eventfd();
            let moved = next_runtime_number(fd);
            let closes = closes_held([fd, moved], [CloseAnswer::Run, answer], || {
                let refused = place_runtime_fd_and(fd, |placed| {
                    assert_eq!(placed, moved);
                    Err(io::Error::other("refused by the test"))
                })
                .unwrap_err();
                assert_eq!(refused.kind(), io::ErrorKind::Other);
                assert_eq!(refused.to_string(), "refused by the test");
                assert!(is_open(moved));
                assert!(!is_runtime_owned_fd(moved));
                assert!(!is_open(fd));
                assert!(!is_runtime_owned_fd(fd));
            });
            assert_eq!(closes, [1, 1]);
        });
    }

    #[test]
    fn a_faked_cleanup_close_of_the_moved_number_is_attempted_once_and_records_nothing() {
        crate::run_isolated(crate::isolated_name!(a_faked_cleanup_close_of_the_moved_number_is_attempted_once_and_records_nothing), a_faked_cleanup_close_of_the_moved_number_is_attempted_once_and_records_nothing_isolated);
    }

    fn a_faked_cleanup_close_of_the_moved_number_is_attempted_once_and_records_nothing_isolated() {
        a_failed_cleanup_close_of_the_moved_number(CloseAnswer::Fake);
    }

    #[test]
    fn a_refused_cleanup_close_of_the_moved_number_is_attempted_once_and_records_nothing() {
        crate::run_isolated(crate::isolated_name!(a_refused_cleanup_close_of_the_moved_number_is_attempted_once_and_records_nothing), a_refused_cleanup_close_of_the_moved_number_is_attempted_once_and_records_nothing_isolated);
    }

    fn a_refused_cleanup_close_of_the_moved_number_is_attempted_once_and_records_nothing_isolated()
    {
        a_failed_cleanup_close_of_the_moved_number(CloseAnswer::Refuse);
    }

    /// A soft limit so low that the band would reach below 3 starts it at 3,
    /// and nothing lower follows.
    #[test]
    fn the_fallback_band_never_reaches_the_standard_descriptors() {
        crate::run_isolated(
            crate::isolated_name!(the_fallback_band_never_reaches_the_standard_descriptors),
            the_fallback_band_never_reaches_the_standard_descriptors_isolated,
        );
    }

    fn the_fallback_band_never_reaches_the_standard_descriptors_isolated() {
        in_child_with_soft_nofile(8, || {
            assert_eq!(
                runtime_fd_minimums().collect::<Vec<_>>(),
                [RUNTIME_FD_MIN, 3]
            );
        });
    }

    /// The device and inode of the file open at `fd`.
    fn identity_of(fd: libc::c_int) -> (u64, u64) {
        let mut metadata: libc::stat = unsafe { core::mem::zeroed() };
        assert_eq!(unsafe { libc::fstat(fd, &mut metadata) }, 0, "fstat({fd})");
        (metadata.st_dev, metadata.st_ino)
    }

    /// A connected socket pair, close-on-exec.
    fn socket_pair() -> [libc::c_int; 2] {
        let mut pair = [0; 2];
        let result = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                0,
                pair.as_mut_ptr(),
            )
        };
        // Read straight after the call, so a failure names its errno (EMFILE
        // when no number is free under the limit).
        let error = std::io::Error::last_os_error();
        assert_eq!(result, 0, "socketpair: {error}");
        pair
    }

    /// Runs `dup` through the protections as a guest syscall, requires that it
    /// is left to run, runs it, and reports its result as the runtime seam does
    /// after the Tool ([`observe_guest_descriptor_change`]).
    fn run_guest_dup(mut dup: SyscallEvent) -> i64 {
        assert!(
            !unsafe { protect_runtime_descriptors(&mut dup, true) },
            "{} {:?} was refused with {}",
            dup.number,
            &dup.args[..3],
            dup.result
        );
        dup.result = unsafe { raw_syscall6(dup.number, dup.args) };
        observe_guest_descriptor_change(&dup);
        dup.result
    }

    /// The reviewers' case under the common soft `RLIMIT_NOFILE` of 1024: a
    /// guest `dup2`s onto every number of the band below the limit, where the
    /// runtime's descriptors sit, and each call gets its number as on Linux,
    /// while the Tool output socket moves ahead of it and finally to a lower
    /// block, staying the same socket throughout.
    #[test]
    fn every_guest_dup2_onto_the_band_under_a_1024_limit_goes_ahead() {
        crate::run_isolated(
            crate::isolated_name!(every_guest_dup2_onto_the_band_under_a_1024_limit_goes_ahead),
            every_guest_dup2_onto_the_band_under_a_1024_limit_goes_ahead_isolated,
        );
    }

    fn every_guest_dup2_onto_the_band_under_a_1024_limit_goes_ahead_isolated() {
        for dup_number in dup_numbers() {
            in_child_with_soft_nofile(1024, move || {
                let pair = socket_pair();
                let tool = unsafe { reserve_tool_output_fd(pair[0], b"retired") }.unwrap();
                assert!(
                    (1024 - RUNTIME_FD_RESERVE..1024).contains(&tool),
                    "reserved at {tool}"
                );
                let socket = identity_of(tool);
                for _ in 0..2 {
                    record_runtime_fd(place_runtime_fd(open_eventfd()).unwrap()).unwrap();
                }
                for target in 1024 - RUNTIME_FD_RESERVE..1024 {
                    let dup = event(dup_number, [1, target as u64, 0, 0, 0, 0]);
                    assert_eq!(run_guest_dup(dup), i64::from(target));
                    let tool = tool_output_fd().expect("the Tool output socket is kept");
                    assert_eq!(identity_of(tool), socket);
                }
                let tool = tool_output_fd().unwrap();
                assert!(tool < 1024 - RUNTIME_FD_RESERVE, "moved to {tool}");
                assert_eq!(unsafe { libc::write(tool, b"x".as_ptr().cast(), 1) }, 1);
                let mut byte = 0_u8;
                assert_eq!(unsafe { libc::read(pair[1], (&raw mut byte).cast(), 1) }, 1);
                assert_eq!(byte, b'x');
            });
        }
    }

    /// All or nothing: when the runtime's close of the old number is faked
    /// and the guest's `dup2` onto it is then refused (both by seccomp filters
    /// the guest installed), the old number, which still holds the Tool output
    /// socket, stays the runtime's: protected and reported, never the guest's.
    #[test]
    fn a_refused_guest_dup2_leaves_a_surviving_old_number_protected() {
        crate::run_isolated(
            crate::isolated_name!(a_refused_guest_dup2_leaves_a_surviving_old_number_protected),
            a_refused_guest_dup2_leaves_a_surviving_old_number_protected_isolated,
        );
    }

    fn a_refused_guest_dup2_leaves_a_surviving_old_number_protected_isolated() {
        for dup_number in dup_numbers() {
            in_child_with_soft_nofile(2048, move || {
                let pair = socket_pair();
                let tool = unsafe { reserve_tool_output_fd(pair[0], b"retired") }.unwrap();
                suppress_close_of(tool);
                install_filter(
                    dup_number,
                    1,
                    tool as u32,
                    libc::SECCOMP_RET_ERRNO | libc::EPERM as u32,
                );
                let mut dup = event(dup_number, [0, tool as u64, 0, 0, 0, 0]);
                assert!(!unsafe { protect_runtime_descriptors(&mut dup, true) });
                assert_ne!(tool_output_fd(), Some(tool), "the socket moved");
                assert!(is_open(tool), "the filter kept the old number open");
                assert!(is_runtime_owned_fd(tool), "the old number stays protected");
                dup.result = unsafe { raw_syscall6(dup.number, dup.args) };
                assert_eq!(dup.result, -i64::from(libc::EPERM));
                observe_guest_descriptor_change(&dup);
                assert!(is_runtime_owned_fd(tool), "a refused dup2 replaced nothing");
                for number in [libc::SYS_write, libc::SYS_close] {
                    let mut call = event(number, [tool as u64, 0, 0, 0, 0, 0]);
                    assert!(unsafe { protect_runtime_descriptors(&mut call, true) });
                    assert_eq!(call.result, -i64::from(libc::EBADF));
                }
            });
        }
    }

    /// The other half: once the guest's `dup2` onto a surviving old number
    /// succeeds, the number holds the guest's descriptor and is no longer
    /// the runtime's.
    #[test]
    fn a_guest_dup2_onto_a_surviving_old_number_makes_it_the_guests() {
        crate::run_isolated(
            crate::isolated_name!(a_guest_dup2_onto_a_surviving_old_number_makes_it_the_guests),
            a_guest_dup2_onto_a_surviving_old_number_makes_it_the_guests_isolated,
        );
    }

    fn a_guest_dup2_onto_a_surviving_old_number_makes_it_the_guests_isolated() {
        for dup_number in dup_numbers() {
            in_child_with_soft_nofile(2048, move || {
                let recorded = place_runtime_fd(open_eventfd()).unwrap();
                record_runtime_fd(recorded).unwrap();
                suppress_close_of(recorded);
                let mut dup = event(dup_number, [0, recorded as u64, 0, 0, 0, 0]);
                assert!(!unsafe { protect_runtime_descriptors(&mut dup, true) });
                assert!(
                    is_runtime_owned_fd(recorded),
                    "protected until the guest's call replaces it"
                );
                dup.result = unsafe { raw_syscall6(dup.number, dup.args) };
                assert_eq!(dup.result, i64::from(recorded));
                observe_guest_descriptor_change(&dup);
                assert!(
                    !is_runtime_owned_fd(recorded),
                    "the number is the guest's now"
                );
                assert_eq!(identity_of(recorded), identity_of(0));
            });
        }
    }

    /// Whether a process other than this one finds `fd`'s whole file
    /// write-locked (POSIX record locks never conflict with their owner's).
    fn locked_for_another_process(fd: libc::c_int) -> bool {
        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            let mut lock: libc::flock = unsafe { core::mem::zeroed() };
            lock.l_type = libc::F_WRLCK as libc::c_short;
            lock.l_whence = libc::SEEK_SET as libc::c_short;
            let queried = unsafe { libc::fcntl(fd, libc::F_GETLK, &mut lock) };
            let status = if queried != 0 {
                2
            } else if lock.l_type == libc::F_UNLCK as libc::c_short {
                1
            } else {
                0
            };
            unsafe { libc::_exit(status) };
        }
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) != 2);
        libc::WEXITSTATUS(status) == 0
    }

    /// A guest `F_DUPFD` keeps the process's POSIX record locks. The runtime
    /// finds Linux's answer by duplicating one of its own descriptors and
    /// closing the copy; closing a copy of the guest's descriptor instead
    /// would drop every POSIX lock the process holds on that file
    /// (locks_remove_posix).
    #[test]
    fn a_guest_f_dupfd_keeps_the_processs_posix_locks() {
        crate::run_isolated(
            crate::isolated_name!(a_guest_f_dupfd_keeps_the_processs_posix_locks),
            a_guest_f_dupfd_keeps_the_processs_posix_locks_isolated,
        );
    }

    fn a_guest_f_dupfd_keeps_the_processs_posix_locks_isolated() {
        in_child_with_soft_nofile(2048, || {
            let recorded = place_runtime_fd(open_eventfd()).unwrap();
            record_runtime_fd(recorded).unwrap();
            let file = unsafe { libc::memfd_create(c"locked".as_ptr(), libc::MFD_CLOEXEC) };
            assert!(file >= 0);
            assert_eq!(unsafe { libc::ftruncate(file, 16) }, 0);
            let mut lock: libc::flock = unsafe { core::mem::zeroed() };
            lock.l_type = libc::F_WRLCK as libc::c_short;
            lock.l_whence = libc::SEEK_SET as libc::c_short;
            assert_eq!(unsafe { libc::fcntl(file, libc::F_SETLK, &lock) }, 0);
            assert!(locked_for_another_process(file));
            // The first answer is a free low number; the second is the
            // runtime's number, which moves.
            for minimum in [0, recorded] {
                let dup = event(
                    libc::SYS_fcntl,
                    [
                        file as u64,
                        libc::F_DUPFD_CLOEXEC as u64,
                        minimum as u64,
                        0,
                        0,
                        0,
                    ],
                );
                assert!(run_guest_dup(dup) >= i64::from(minimum));
                assert!(
                    locked_for_another_process(file),
                    "the lock was dropped by an F_DUPFD from {minimum}"
                );
            }
            assert!(!is_runtime_owned_fd(recorded));
        });
    }

    /// The probe's copy is the runtime's: when a filter fakes its close, the
    /// copy that stays open is recorded and protected, it is a copy of a
    /// runtime descriptor (not of the guest's), and it is close-on-exec, since
    /// its record does not outlive the image. The probe uses the guest's own
    /// command (`F_DUPFD` here): a filter that refuses `F_DUPFD_CLOEXEC`
    /// leaves it working.
    #[test]
    fn a_probe_that_survives_its_close_is_the_runtimes() {
        crate::run_isolated(
            crate::isolated_name!(a_probe_that_survives_its_close_is_the_runtimes),
            a_probe_that_survives_its_close_is_the_runtimes_isolated,
        );
    }

    fn a_probe_that_survives_its_close_is_the_runtimes_isolated() {
        in_child_with_soft_nofile(2048, || {
            let recorded = place_runtime_fd(open_eventfd()).unwrap();
            record_runtime_fd(recorded).unwrap();
            let lowest = dup_at_least(0, 0);
            assert!(lowest >= 0);
            let lowest = lowest as libc::c_int;
            assert_eq!(unsafe { libc::close(lowest) }, 0);
            suppress_close_of(lowest);
            install_filter(
                libc::SYS_fcntl,
                1,
                libc::F_DUPFD_CLOEXEC as u32,
                libc::SECCOMP_RET_ERRNO | libc::EPERM as u32,
            );
            let mut dup = event(libc::SYS_fcntl, [0, libc::F_DUPFD as u64, 0, 0, 0, 0]);
            assert!(!unsafe { protect_runtime_descriptors(&mut dup, true) });
            assert!(is_open(lowest), "the filter kept the probe open");
            assert!(is_runtime_owned_fd(lowest), "and it is recorded");
            assert_eq!(identity_of(lowest), identity_of(recorded));
            assert_ne!(identity_of(lowest), identity_of(0));
            let flags = unsafe {
                raw_syscall6(
                    libc::SYS_fcntl,
                    [lowest as u64, libc::F_GETFD as u64, 0, 0, 0, 0],
                )
            };
            assert_eq!(
                flags,
                i64::from(libc::FD_CLOEXEC),
                "the survivor is close-on-exec"
            );
        });
    }

    /// A `dup2`/`dup3` that names a runtime number, as source or target, gets
    /// exactly the answer Linux gives when that number is not open (measured
    /// here on a number that really is not open), in Linux's order: `dup3`
    /// flags and a `dup3` onto its own source (`EINVAL`) come before the
    /// source's check (`EBADF`). Nothing moves.
    #[test]
    fn a_dup_naming_a_runtime_number_gets_linuxs_answer_for_a_closed_one() {
        crate::run_isolated(
            crate::isolated_name!(
                a_dup_naming_a_runtime_number_gets_linuxs_answer_for_a_closed_one
            ),
            a_dup_naming_a_runtime_number_gets_linuxs_answer_for_a_closed_one_isolated,
        );
    }

    fn a_dup_naming_a_runtime_number_gets_linuxs_answer_for_a_closed_one_isolated() {
        in_child_with_soft_nofile(2048, || {
            const RUNTIME: u64 = u64::MAX;
            let recorded = place_runtime_fd(open_eventfd()).unwrap();
            record_runtime_fd(recorded).unwrap();
            let closed = 1500;
            assert!(!is_open(closed) && !is_open(100));
            let o_cloexec = libc::O_CLOEXEC as u64;
            let mut cases: Vec<(i64, [u64; 3])> = vec![
                (libc::SYS_dup3, [RUNTIME, RUNTIME, 0]),
                (libc::SYS_dup3, [RUNTIME, 100, 1]),
                (libc::SYS_dup3, [RUNTIME, 100, o_cloexec]),
                (libc::SYS_dup3, [RUNTIME, 4096, 0]),
                (libc::SYS_dup3, [RUNTIME, 100, 0]),
                (libc::SYS_dup3, [0, RUNTIME, 1]),
                (libc::SYS_dup3, [9999, RUNTIME, 0]),
            ];
            // The dup2 rows are distinct Linux error-order cases (old ==
            // new is EBADF-checked, no flags EINVAL first); keep them
            // wherever dup2 exists.
            #[cfg(target_arch = "x86_64")]
            cases.extend([
                (libc::SYS_dup2, [RUNTIME, RUNTIME, 0]),
                (libc::SYS_dup2, [RUNTIME, 100, 0]),
            ]);
            for (number, [source, target, flags]) in cases {
                let with = |runtime: u64| {
                    let at = |fd: u64| if fd == RUNTIME { runtime } else { fd };
                    [at(source), at(target), flags, 0, 0, 0]
                };
                let native = unsafe { raw_syscall6(number, with(closed as u64)) };
                assert!(
                    native < 0,
                    "{number} {:?} succeeded natively",
                    with(closed as u64)
                );
                let mut call = event(number, with(recorded as u64));
                assert!(unsafe { protect_runtime_descriptors(&mut call, true) });
                assert_eq!(call.result, native, "{number} {:?}", with(recorded as u64));
            }
            assert!(
                is_runtime_owned_fd(recorded) && is_open(recorded),
                "nothing moved"
            );
            assert!(!is_open(100));
        });
    }

    /// Makes a forked child's descriptor state what a fresh process's is: the
    /// three standard descriptors and nothing else open, and no number under
    /// the case's limit recorded as the runtime's. [`in_child`] forks the
    /// multi-threaded test harness, so its child inherits whatever the tests
    /// running beside it held at the fork, their runtime records included. A
    /// case that counts free numbers under a low limit needs the table it
    /// would have alone. Only the child's copies are closed; the parent and
    /// the tests beside it keep theirs.
    fn as_a_fresh_process() {
        TOOL_OUTPUT_FD.store(-1, Ordering::Release);
        COORDINATOR_FD.store(-1, Ordering::Release);
        for slot in &COORDINATOR_CONN_FDS {
            slot.store(-1, Ordering::Release);
        }
        for slot in &RECORDED_FDS {
            slot.store(0, Ordering::Release);
        }
        for fd in 0..64 {
            assert!(
                !is_runtime_owned_fd(fd),
                "descriptor {fd} is still recorded"
            );
        }
        let closed =
            unsafe { raw_syscall6(libc::SYS_close_range, [3, u64::from(u32::MAX), 0, 0, 0, 0]) };
        assert_eq!(closed, 0, "close_range(3, ~0U, 0) failed: {closed}");
        for fd in 3..64 {
            assert!(!is_open(fd), "descriptor {fd} is still open");
        }
    }

    /// The case of the test that follows, in a child with a soft
    /// `RLIMIT_NOFILE` of 64.
    fn f_dupfd_with_every_number_above_its_minimum_taken() {
        in_child_with_soft_nofile(64, || {
            as_a_fresh_process();
            let pair = socket_pair();
            let tool = unsafe { reserve_tool_output_fd(pair[0], b"retired") }.unwrap();
            assert!(
                (64 - RUNTIME_FD_RESERVE..64).contains(&tool),
                "reserved at {tool}"
            );
            let spare = open_eventfd();
            fill_from(spare, 40);
            let dup = event(libc::SYS_fcntl, [0, libc::F_DUPFD as u64, 40, 0, 0, 0]);
            assert_eq!(run_guest_dup(dup), i64::from(tool));
            let moved = tool_output_fd().expect("the Tool output socket is kept");
            assert!(moved < 40, "moved to {moved}");
        });
    }

    /// A guest `F_DUPFD` whose minimum leaves no free number up to the limit
    /// gets the runtime's number there, as on Linux, when a free number is
    /// left below the minimum for the runtime's descriptor to move to.
    #[test]
    fn a_guest_f_dupfd_with_every_number_above_its_minimum_taken_gets_the_runtimes() {
        crate::run_isolated(
            crate::isolated_name!(
                a_guest_f_dupfd_with_every_number_above_its_minimum_taken_gets_the_runtimes
            ),
            a_guest_f_dupfd_with_every_number_above_its_minimum_taken_gets_the_runtimes_isolated,
        );
    }

    fn a_guest_f_dupfd_with_every_number_above_its_minimum_taken_gets_the_runtimes_isolated() {
        f_dupfd_with_every_number_above_its_minimum_taken();
    }

    /// The case above holds whatever the harness left open at the fork. Here
    /// the forking process holds every number from 3 to 64, which leaves no
    /// room under the case's limit of 64, and runtime records for three of
    /// them, one (50) inside the numbers the case fills, as the tests running
    /// beside it can. The forking process sets its own soft limit (65), so the
    /// flood does not depend on the runner's.
    #[test]
    fn the_f_dupfd_case_holds_whatever_the_harness_left_open() {
        crate::run_isolated(
            crate::isolated_name!(the_f_dupfd_case_holds_whatever_the_harness_left_open),
            the_f_dupfd_case_holds_whatever_the_harness_left_open_isolated,
        );
    }

    fn the_f_dupfd_case_holds_whatever_the_harness_left_open_isolated() {
        in_child_with_soft_nofile(65, || {
            as_a_fresh_process();
            loop {
                let taken = dup_at_least(0, 3);
                assert!(taken >= 0, "F_DUPFD failed: {taken}");
                if taken >= 64 {
                    break;
                }
            }
            register_coordinator_conn_fd(3).unwrap();
            register_coordinator_conn_fd(50).unwrap();
            reserve_coordinator_fd(4).unwrap();
            f_dupfd_with_every_number_above_its_minimum_taken();
        });
    }

    /// Installs a seccomp filter that makes `close(fd)` report success without
    /// closing anything, as a filter the guest installed could.
    pub(crate) fn suppress_close_of(fd: libc::c_int) {
        install_filter(libc::SYS_close, 0, fd as u32, libc::SECCOMP_RET_ERRNO);
    }

    /// Installs a seccomp filter under which a syscall `number` whose argument
    /// `argument` has `value` in its low half returns `action` instead of
    /// running.
    fn install_filter(number: i64, argument: u32, value: u32, action: u32) {
        let mut instructions = [
            libc::sock_filter {
                code: (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
                jt: 0,
                jf: 0,
                k: 0,
            },
            libc::sock_filter {
                code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
                jt: 0,
                jf: 3,
                k: number as u32,
            },
            // The low half of the argument (seccomp_data.args starts at 16).
            libc::sock_filter {
                code: (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
                jt: 0,
                jf: 0,
                k: 16 + 8 * argument,
            },
            libc::sock_filter {
                code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
                jt: 0,
                jf: 1,
                k: value,
            },
            libc::sock_filter {
                code: (libc::BPF_RET | libc::BPF_K) as u16,
                jt: 0,
                jf: 0,
                k: action,
            },
            libc::sock_filter {
                code: (libc::BPF_RET | libc::BPF_K) as u16,
                jt: 0,
                jf: 0,
                k: libc::SECCOMP_RET_ALLOW,
            },
        ];
        let program = libc::sock_fprog {
            len: instructions.len() as u16,
            filter: instructions.as_mut_ptr(),
        };
        let no_new_privileges = unsafe {
            raw_syscall6(
                libc::SYS_prctl,
                [libc::PR_SET_NO_NEW_PRIVS as u64, 1, 0, 0, 0, 0],
            )
        };
        assert_eq!(no_new_privileges, 0);
        let installed = unsafe {
            raw_syscall6(
                libc::SYS_seccomp,
                [
                    libc::SECCOMP_SET_MODE_FILTER as u64,
                    0,
                    (&raw const program) as u64,
                    0,
                    0,
                    0,
                ],
            )
        };
        assert_eq!(installed, 0);
    }

    /// When a placement's close of the old number reports success without
    /// closing it, the runtime records that number too, so neither name for the
    /// descriptor is left reachable or unreported.
    #[test]
    fn an_old_number_that_survives_its_close_is_recorded_too() {
        crate::run_isolated(
            crate::isolated_name!(an_old_number_that_survives_its_close_is_recorded_too),
            an_old_number_that_survives_its_close_is_recorded_too_isolated,
        );
    }

    fn an_old_number_that_survives_its_close_is_recorded_too_isolated() {
        in_child_with_soft_nofile(2048, || {
            let fd = open_eventfd();
            suppress_close_of(fd);
            let placed = place_runtime_fd(fd).unwrap();
            assert!(placed >= RUNTIME_FD_MIN, "placed at {placed}");
            assert!(is_open(fd), "the filter kept the old number open");
            assert!(
                is_runtime_owned_fd(fd),
                "the surviving old number is recorded"
            );
            // The caller records the placed number as its own, as
            // connect_ordinary does through reserve_coordinator_fd.
            record_runtime_fd(placed).unwrap();
            assert!(is_runtime_owned_fd(placed));
            let mut close = event(libc::SYS_close, [fd as u64, 0, 0, 0, 0, 0]);
            assert!(unsafe { protect_runtime_descriptors(&mut close, true) });
            assert_eq!(close.result, -i64::from(libc::EBADF));
        });
    }

    /// When the kernel will not say whether the old number is still open (a
    /// filter refuses `F_GETFD`), a placement fails rather than guess: a guess
    /// of "open" would protect a number the guest may reuse, a guess of
    /// "closed" could leave a second name unprotected.
    #[test]
    fn a_placement_fails_when_the_kernel_will_not_say_whether_the_old_number_is_open() {
        crate::run_isolated(
            crate::isolated_name!(
                a_placement_fails_when_the_kernel_will_not_say_whether_the_old_number_is_open
            ),
            a_placement_fails_when_the_kernel_will_not_say_whether_the_old_number_is_open_isolated,
        );
    }

    fn a_placement_fails_when_the_kernel_will_not_say_whether_the_old_number_is_open_isolated() {
        in_child_with_soft_nofile(2048, || {
            let fd = open_eventfd();
            // The number the move takes: the lowest free one from RUNTIME_FD_MIN.
            let moved = dup_at_least(fd, RUNTIME_FD_MIN) as libc::c_int;
            assert!(moved >= RUNTIME_FD_MIN);
            unsafe { libc::close(moved) };
            install_filter(
                libc::SYS_fcntl,
                1,
                libc::F_GETFD as u32,
                libc::SECCOMP_RET_ERRNO | libc::EPERM as u32,
            );
            let refused = place_runtime_fd(fd).unwrap_err();
            assert_eq!(refused.raw_os_error(), Some(libc::EPERM));
            assert!(!is_runtime_owned_fd(fd));
            // The failed placement closed the moved number (F_GETFL, because
            // the filter refuses F_GETFD).
            assert!(unsafe { libc::fcntl(moved, libc::F_GETFL) } < 0);
        });
    }

    /// The order Codex's round-4 review described: the runtime really closes
    /// a number, a signal arrives before it checks that number, and the
    /// guest's handler opens a descriptor, which takes the released number.
    /// A supervisor process holds the check itself (a seccomp user
    /// notification on `fcntl(number, F_GETFD)`), reads the child's blocked
    /// set there, and sends SIGFPE, one of the numbers the executing code can
    /// also raise synchronously. Every signal must be blocked at that point,
    /// so the handler runs only after the check, and its descriptor is not
    /// recorded as the runtime's.
    #[test]
    fn a_handler_cannot_run_between_the_close_and_the_check() {
        crate::run_isolated(
            crate::isolated_name!(a_handler_cannot_run_between_the_close_and_the_check),
            a_handler_cannot_run_between_the_close_and_the_check_isolated,
        );
    }

    /// The same held check, with SIGSYS left open for the armed reporter:
    /// every other signal still stays blocked, so the guest handler still
    /// can't run between the close and the check. Removing the whole block
    /// fails this, because the blocked set at the check wouldn't match.
    #[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
    #[test]
    fn a_handler_cannot_run_between_the_close_and_the_check_with_sigsys_open() {
        crate::run_isolated(
            crate::isolated_name!(
                a_handler_cannot_run_between_the_close_and_the_check_with_sigsys_open
            ),
            a_handler_cannot_run_between_the_close_and_the_check_with_sigsys_open_isolated,
        );
    }

    #[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
    fn a_handler_cannot_run_between_the_close_and_the_check_with_sigsys_open_isolated() {
        a_handler_cannot_run_between_the_close_and_the_check_body(true);
    }

    fn a_handler_cannot_run_between_the_close_and_the_check_isolated() {
        a_handler_cannot_run_between_the_close_and_the_check_body(false);
    }

    fn a_handler_cannot_run_between_the_close_and_the_check_body(reported: bool) {
        use std::sync::atomic::AtomicI32;
        static HANDLER_FD: AtomicI32 = AtomicI32::new(-1);
        extern "C" fn open_from_handler(_: libc::c_int) {
            let fd = unsafe {
                raw_syscall6(
                    libc::SYS_eventfd2,
                    [0, libc::EFD_CLOEXEC as u64, 0, 0, 0, 0],
                )
            };
            HANDLER_FD.store(fd as i32, Ordering::SeqCst);
        }
        in_child_with_soft_nofile(2048, || {
            let mut pipe = [-1; 2];
            assert_eq!(
                unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) },
                0
            );
            let guest = unsafe { libc::fork() };
            assert!(guest >= 0);
            if guest == 0 {
                let status = (|| {
                    let handler = open_from_handler as extern "C" fn(libc::c_int);
                    if unsafe { libc::signal(libc::SIGFPE, handler as libc::sighandler_t) }
                        == libc::SIG_ERR
                    {
                        return 10;
                    }
                    let number = open_eventfd();
                    let listener = notify_on_getfd(number);
                    if listener < 0 {
                        return 11;
                    }
                    let message = [number, listener];
                    let written = unsafe { libc::write(pipe[1], message.as_ptr().cast(), 8) };
                    if written != 8 {
                        return 12;
                    }
                    let placed = if reported {
                        #[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
                        {
                            let Ok(armed) = crate::trap::inherited_filter::InstallReporter::arm()
                            else {
                                return 17;
                            };
                            place_runtime_fd_reported(number, &armed)
                        }
                        #[cfg(not(all(feature = "coordinator-rpc", feature = "rcb-clock")))]
                        place_runtime_fd(number)
                    } else {
                        place_runtime_fd(number)
                    };
                    let Ok(placed) = placed else {
                        return 13;
                    };
                    if placed < RUNTIME_FD_MIN {
                        return 14;
                    }
                    let opened = HANDLER_FD.load(Ordering::SeqCst);
                    if opened != number {
                        // The handler did not run, or did not reuse the
                        // number: the order under test did not happen.
                        return 15;
                    }
                    if is_runtime_owned_fd(opened) {
                        return 16;
                    }
                    0
                })();
                unsafe { libc::_exit(status) };
            }
            let mut message = [-1_i32; 2];
            assert_eq!(
                unsafe { libc::read(pipe[0], message.as_mut_ptr().cast(), 8) },
                8
            );
            let [number, remote_listener] = message;
            let pidfd =
                unsafe { raw_syscall6(libc::SYS_pidfd_open, [guest as u64, 0, 0, 0, 0, 0]) };
            assert!(pidfd >= 0, "pidfd_open: {pidfd}");
            let listener = unsafe {
                raw_syscall6(
                    libc::SYS_pidfd_getfd,
                    [pidfd as u64, remote_listener as u64, 0, 0, 0, 0],
                )
            };
            assert!(listener >= 0, "pidfd_getfd: {listener}");
            let mut blocked_at_check = None;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
            let status = loop {
                let mut status = 0;
                let reaped = unsafe { libc::waitpid(guest, &mut status, libc::WNOHANG) };
                if reaped == guest {
                    break status;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "the guest never finished"
                );
                let mut ready = libc::pollfd {
                    fd: listener as i32,
                    events: libc::POLLIN,
                    revents: 0,
                };
                if unsafe { libc::poll(&mut ready, 1, 50) } <= 0 {
                    continue;
                }
                let mut notification: libc::seccomp_notif = unsafe { core::mem::zeroed() };
                if unsafe {
                    libc::ioctl(
                        listener as i32,
                        libc::SECCOMP_IOCTL_NOTIF_RECV,
                        &mut notification,
                    )
                } != 0
                {
                    continue;
                }
                assert_eq!(notification.data.nr, libc::SYS_fcntl as i32);
                assert_eq!(notification.data.args[0], number as u64);
                if blocked_at_check.is_none() {
                    let status =
                        std::fs::read_to_string(format!("/proc/{}/status", notification.pid))
                            .unwrap();
                    blocked_at_check = status
                        .lines()
                        .find_map(|line| line.strip_prefix("SigBlk:"))
                        .map(|mask| mask.trim().to_owned());
                    assert_eq!(unsafe { libc::kill(guest, libc::SIGFPE) }, 0);
                }
                let response = libc::seccomp_notif_resp {
                    id: notification.id,
                    val: 0,
                    error: 0,
                    flags: libc::SECCOMP_USER_NOTIF_FLAG_CONTINUE as u32,
                };
                unsafe { libc::ioctl(listener as i32, libc::SECCOMP_IOCTL_NOTIF_SEND, &response) };
            };
            // Every signal but SIGKILL and SIGSTOP, which the kernel never
            // blocks, and SIGSYS too when the reporter holds it.
            assert_eq!(
                blocked_at_check.as_deref(),
                Some(if reported {
                    "ffffffffbffbfeff"
                } else {
                    "fffffffffffbfeff"
                })
            );
            assert!(
                libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
                "guest status {status:#x}"
            );
        });
    }

    /// Installs a seccomp filter that holds `fcntl(fd, F_GETFD)` for a
    /// supervisor (`SECCOMP_RET_USER_NOTIF`) and returns the listener, or a
    /// negative errno.
    fn notify_on_getfd(fd: libc::c_int) -> i32 {
        let load = |offset: u32| libc::sock_filter {
            code: (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
            jt: 0,
            jf: 0,
            k: offset,
        };
        let skip_to_allow_unless = |value: u32, skip: u8| libc::sock_filter {
            code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
            jt: 0,
            jf: skip,
            k: value,
        };
        let ret = |action: u32| libc::sock_filter {
            code: (libc::BPF_RET | libc::BPF_K) as u16,
            jt: 0,
            jf: 0,
            k: action,
        };
        let mut instructions = [
            load(0),
            skip_to_allow_unless(libc::SYS_fcntl as u32, 5),
            load(16),
            skip_to_allow_unless(fd as u32, 3),
            load(24),
            skip_to_allow_unless(libc::F_GETFD as u32, 1),
            ret(libc::SECCOMP_RET_USER_NOTIF),
            ret(libc::SECCOMP_RET_ALLOW),
        ];
        let program = libc::sock_fprog {
            len: instructions.len() as u16,
            filter: instructions.as_mut_ptr(),
        };
        let no_new_privileges = unsafe {
            raw_syscall6(
                libc::SYS_prctl,
                [libc::PR_SET_NO_NEW_PRIVS as u64, 1, 0, 0, 0, 0],
            )
        };
        if no_new_privileges != 0 {
            return no_new_privileges as i32;
        }
        unsafe {
            raw_syscall6(
                libc::SYS_seccomp,
                [
                    libc::SECCOMP_SET_MODE_FILTER as u64,
                    libc::SECCOMP_FILTER_FLAG_NEW_LISTENER,
                    (&raw const program) as u64,
                    0,
                    0,
                    0,
                ],
            ) as i32
        }
    }

    /// The caller's record runs while every signal is still blocked, so a
    /// handler of a signal held during the placement cannot run before it.
    #[test]
    fn a_placements_record_runs_before_signals_are_unblocked() {
        crate::run_isolated(
            crate::isolated_name!(a_placements_record_runs_before_signals_are_unblocked),
            a_placements_record_runs_before_signals_are_unblocked_isolated,
        );
    }

    fn a_placements_record_runs_before_signals_are_unblocked_isolated() {
        in_child(|| {
            let mut blocked_in_record = 0_u64;
            let placed = place_runtime_fd_and(open_eventfd(), |_| {
                let read = unsafe {
                    raw_syscall6(
                        libc::SYS_rt_sigprocmask,
                        [
                            libc::SIG_BLOCK as u64,
                            0,
                            (&raw mut blocked_in_record) as u64,
                            8,
                            0,
                            0,
                        ],
                    )
                };
                assert_eq!(read, 0);
                Ok(())
            })
            .unwrap();
            assert!(placed >= runtime_fd_minimums().last().unwrap());
            // Every signal but SIGKILL and SIGSTOP, which the kernel never blocks.
            assert_eq!(blocked_in_record, 0xffff_ffff_fffb_feff);
        });
    }

    /// A placement blocks every signal only while it runs and leaves the
    /// caller's signal mask as it found it.
    #[test]
    fn a_placement_restores_the_signal_mask() {
        crate::run_isolated(
            crate::isolated_name!(a_placement_restores_the_signal_mask),
            a_placement_restores_the_signal_mask_isolated,
        );
    }

    fn a_placement_restores_the_signal_mask_isolated() {
        in_child(|| {
            let read_mask = || {
                let mut mask: u64 = 0;
                let read = unsafe {
                    raw_syscall6(
                        libc::SYS_rt_sigprocmask,
                        [libc::SIG_BLOCK as u64, 0, (&raw mut mask) as u64, 8, 0, 0],
                    )
                };
                assert_eq!(read, 0);
                mask
            };
            let usr1: u64 = 1 << (libc::SIGUSR1 - 1);
            let set = unsafe {
                raw_syscall6(
                    libc::SYS_rt_sigprocmask,
                    [
                        libc::SIG_SETMASK as u64,
                        (&raw const usr1) as u64,
                        0,
                        8,
                        0,
                        0,
                    ],
                )
            };
            assert_eq!(set, 0);
            place_runtime_fd(open_eventfd()).unwrap();
            assert_eq!(read_mask(), usr1);
        });
    }

    /// A refused handler is recorded for the Tool, once: taking the record
    /// clears it. A query, a default action and an alternate-stack call,
    /// setting one included, are not refused and not recorded: the guest's
    /// stack is virtual now, so its call reaches the Tool and takes a turn.
    #[test]
    fn refused_signal_controls_are_recorded_for_the_tool_once() {
        crate::run_isolated(
            crate::isolated_name!(refused_signal_controls_are_recorded_for_the_tool_once),
            refused_signal_controls_are_recorded_for_the_tool_once_isolated,
        );
    }

    fn refused_signal_controls_are_recorded_for_the_tool_once_isolated() {
        let _record = lock_signal_record();
        // A struct sigaction whose handler is an address, read from this
        // process's own memory as the runtime reads the guest's.
        let handler: [u64; 4] = [0x4000, 0, 0, 0];
        let default: [u64; 4] = [libc::SIG_DFL as u64, 0, 0, 0];
        let stack = [0u64; 3];
        let _ = take_refused_signal_controls();

        let mut install = event(
            libc::SYS_rt_sigaction,
            [libc::SIGUSR1 as u64, handler.as_ptr() as u64, 0, 8, 0, 0],
        );
        assert!(protect_runtime_control(&mut install));
        assert_eq!(install.result, -i64::from(libc::EPERM));
        let mut alternate = event(
            libc::SYS_sigaltstack,
            [stack.as_ptr() as u64, 0, 0, 0, 0, 0],
        );
        assert!(
            !protect_runtime_control(&mut alternate),
            "a guest stack set passes through unrecorded"
        );
        for allowed in [
            event(
                libc::SYS_rt_sigaction,
                [libc::SIGUSR2 as u64, 0, 0, 8, 0, 0],
            ),
            // Not signals: Linux refuses them (EINVAL), so the runtime does
            // not, and there is nothing to record.
            event(
                libc::SYS_rt_sigaction,
                [0, handler.as_ptr() as u64, 0, 8, 0, 0],
            ),
            event(
                libc::SYS_rt_sigaction,
                [65, handler.as_ptr() as u64, 0, 8, 0, 0],
            ),
            event(
                libc::SYS_rt_sigaction,
                [libc::SIGUSR2 as u64, default.as_ptr() as u64, 0, 8, 0, 0],
            ),
            event(
                libc::SYS_sigaltstack,
                [0, stack.as_ptr() as u64, 0, 0, 0, 0],
            ),
        ] {
            let mut allowed = allowed;
            assert!(!protect_runtime_control(&mut allowed), "{:?}", allowed.args);
        }
        assert_eq!(
            take_refused_signal_controls(),
            RefusedSignalControls {
                actions: 1 << (libc::SIGUSR1 - 1),
                alternate_stack: false,
            }
        );
        assert_eq!(
            take_refused_signal_controls(),
            RefusedSignalControls::default(),
            "taken once"
        );
    }

    /// Where handlers are not admitted (always so for a private initial
    /// image), a new SIGALRM handler is refused like any other signal's and
    /// recorded as signal 14, and the refusal leaves SIGALRM handlers off:
    /// not admitted and no handler installed.
    #[test]
    fn a_refused_sigalrm_handler_leaves_sigalrm_handlers_off() {
        crate::run_isolated(
            crate::isolated_name!(a_refused_sigalrm_handler_leaves_sigalrm_handlers_off),
            a_refused_sigalrm_handler_leaves_sigalrm_handlers_off_isolated,
        );
    }

    fn a_refused_sigalrm_handler_leaves_sigalrm_handlers_off_isolated() {
        let _admission = crate::guest::sigalrm::lock_admission_for_test();
        let _record = lock_signal_record();
        crate::guest::sigalrm::set_admitted(false);
        let _ = take_refused_signal_controls();
        let handler: [u64; 4] = [0x4000, 0, 0, 0];
        let mut install = event(
            libc::SYS_rt_sigaction,
            [libc::SIGALRM as u64, handler.as_ptr() as u64, 0, 8, 0, 0],
        );
        assert!(protect_runtime_control(&mut install));
        assert_eq!(install.result, -i64::from(libc::EPERM));
        assert!(!crate::guest::sigalrm::admitted());
        assert!(!crate::guest::sigalrm::handled());
        assert_eq!(
            take_refused_signal_controls(),
            RefusedSignalControls {
                actions: 1 << (libc::SIGALRM - 1),
                alternate_stack: false,
            }
        );
    }

    /// Each fork-like call refused alone records exactly its one kind, and
    /// is taken once. A `clone` is a thread only by `CLONE_THREAD`: a process
    /// clone carrying every other thread flag is still a process, with or
    /// without `CLONE_VFORK` and an exit signal, and so is glibc's `fork()`.
    /// With forks allowed nothing is refused or recorded. Several kinds
    /// before one take merge into one set.
    #[test]
    fn refused_process_creations_are_recorded_for_the_tool_once() {
        crate::run_isolated(
            crate::isolated_name!(refused_process_creations_are_recorded_for_the_tool_once),
            refused_process_creations_are_recorded_for_the_tool_once_isolated,
        );
    }

    fn refused_process_creations_are_recorded_for_the_tool_once_isolated() {
        let _record = lock_refusal_record();
        let _ = take_refused_process_creations();
        let none = RefusedProcessCreations::default();
        let thread = (libc::CLONE_VM
            | libc::CLONE_FS
            | libc::CLONE_FILES
            | libc::CLONE_SIGHAND
            | libc::CLONE_THREAD) as u64;
        let process = (libc::CLONE_VM
            | libc::CLONE_FS
            | libc::CLONE_FILES
            | libc::CLONE_SIGHAND
            | libc::CLONE_VFORK) as u64
            | libc::SIGCHLD as u64;
        // Exit signal 0 and no CLONE_VFORK: only CLONE_THREAD separates it
        // from the thread case.
        let process_no_signal =
            (libc::CLONE_VM | libc::CLONE_FS | libc::CLONE_FILES | libc::CLONE_SIGHAND) as u64;
        // glibc's fork().
        let glibc_fork =
            (libc::CLONE_CHILD_CLEARTID | libc::CLONE_CHILD_SETTID) as u64 | libc::SIGCHLD as u64;
        let clone = |flags: u64| [flags, 0, 0, 0, 0, 0];
        let clone_process = RefusedProcessCreations {
            clone_process: true,
            ..none
        };
        let mut cases = vec![
            (
                libc::SYS_clone,
                clone(thread),
                RefusedProcessCreations {
                    clone_thread: true,
                    ..none
                },
            ),
            (libc::SYS_clone, clone(process), clone_process),
            (libc::SYS_clone, clone(process_no_signal), clone_process),
            (libc::SYS_clone, clone(glibc_fork), clone_process),
            (
                // clone3(args, size): a null args pointer with the size of a
                // current `struct clone_args`; the flags are not read.
                libc::SYS_clone3,
                [0, 88, 0, 0, 0, 0],
                RefusedProcessCreations {
                    clone3: true,
                    ..none
                },
            ),
        ];
        cases.extend(
            SYS_FORK.map(|fork| (fork, [0; 6], RefusedProcessCreations { fork: true, ..none })),
        );
        cases.extend(SYS_VFORK.map(|vfork| {
            (
                vfork,
                [0; 6],
                RefusedProcessCreations {
                    vfork: true,
                    ..none
                },
            )
        }));
        for &(number, args, expected) in &cases {
            let mut allowed = event(number, args);
            assert!(!refuse_runtime_control(&mut allowed, true), "{number}");
            assert_eq!(take_refused_process_creations(), none, "{number} allowed");
            let mut refused = event(number, args);
            assert!(refuse_runtime_control(&mut refused, false), "{number}");
            assert_eq!(refused.result, -i64::from(libc::ENOTSUP), "{number}");
            assert_eq!(take_refused_process_creations(), expected, "{number}");
            assert_eq!(
                take_refused_process_creations(),
                none,
                "{number} taken once"
            );
        }
        // Every kind before one take: one merged set, a repeat adding nothing.
        for &(number, args, _) in cases.iter().chain(cases.iter()) {
            let mut refused = event(number, args);
            assert!(refuse_runtime_control(&mut refused, false), "{number}");
        }
        assert_eq!(
            take_refused_process_creations(),
            RefusedProcessCreations {
                clone_thread: true,
                clone_process: true,
                clone3: true,
                fork: SYS_FORK.is_some(),
                vfork: SYS_VFORK.is_some(),
            }
        );
    }

    /// The statistics channel keeps its own accumulation: a Tool taking
    /// the public set in an exit callback (which runs before the
    /// runtime submits the process's statistics report) must not erase
    /// the set that report reads, and either take order reports each
    /// refusal once per channel.
    #[test]
    fn stats_refusals_survive_a_public_take() {
        let _record = lock_refusal_record();
        let _ = take_refused_process_creations();
        let _ = take_refused_process_creations_for_stats();
        let none = RefusedProcessCreations::default();
        let glibc_fork =
            (libc::CLONE_CHILD_CLEARTID | libc::CLONE_CHILD_SETTID) as u64 | libc::SIGCHLD as u64;
        let forked = RefusedProcessCreations {
            clone_process: true,
            ..none
        };
        let mut refused = event(libc::SYS_clone, [glibc_fork, 0, 0, 0, 0, 0]);
        assert!(refuse_runtime_control(&mut refused, false));
        // The Tool's exit-callback take comes first.
        assert_eq!(take_refused_process_creations(), forked);
        assert_eq!(take_refused_process_creations_for_stats(), forked);
        assert_eq!(take_refused_process_creations(), none);
        assert_eq!(take_refused_process_creations_for_stats(), none);

        // The reverse order (statistics first) reports the same way.
        let mut refused = event(libc::SYS_clone3, [0, 88, 0, 0, 0, 0]);
        assert!(refuse_runtime_control(&mut refused, false));
        let clone3 = RefusedProcessCreations {
            clone3: true,
            ..none
        };
        assert_eq!(take_refused_process_creations_for_stats(), clone3);
        assert_eq!(take_refused_process_creations(), clone3);
        assert_eq!(take_refused_process_creations(), none);
        assert_eq!(take_refused_process_creations_for_stats(), none);
    }

    /// The Tool's own signal controls are refused on their own path, before
    /// `protect_runtime_control`, and are not the guest's: nothing is
    /// recorded for them. Routes through `guest::trap_dispatch`, which is
    /// x86-64-only until the continuation machinery is ported.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn the_tools_own_signal_controls_are_not_recorded() {
        crate::run_isolated(
            crate::isolated_name!(the_tools_own_signal_controls_are_not_recorded),
            the_tools_own_signal_controls_are_not_recorded_isolated,
        );
    }

    #[cfg(target_arch = "x86_64")]
    fn the_tools_own_signal_controls_are_not_recorded_isolated() {
        let _record = lock_signal_record();
        let handler: [u64; 4] = [0x4000, 0, 0, 0];
        let stack = [0u64; 3];
        let _ = take_refused_signal_controls();
        for (number, args) in [
            (
                libc::SYS_rt_sigaction,
                [libc::SIGUSR1 as u64, handler.as_ptr() as u64, 0, 8, 0, 0],
            ),
            (
                libc::SYS_sigaltstack,
                [stack.as_ptr() as u64, 0, 0, 0, 0, 0],
            ),
        ] {
            let mut nested = event(number, args);
            // SAFETY: both calls are refused before anything is forwarded.
            unsafe {
                crate::guest::trap_dispatch::forward_nested_tool_syscall(&mut nested, |_| {})
            };
            assert_eq!(nested.result, -i64::from(libc::EPERM), "{number}");
        }
        assert_eq!(
            take_refused_signal_controls(),
            RefusedSignalControls::default()
        );
    }
}

#[cfg(all(test, feature = "loader-private-runtime", target_env = "musl"))]
mod mapped_input_lease_tests {
    use super::*;
    use crate::guest::event::SyscallDispatch;
    #[test]
    fn actual_input_lease_is_guarded_with_kernel_fd_width_before_publication() {
        let fd = 0x7fff_fffdu64;
        let mut cases: Vec<(i64, [u64; 6])> = vec![
            (libc::SYS_close, [fd | (1u64 << 32), 0, 0, 0, 0, 0]),
            (libc::SYS_dup3, [12, fd | (1u64 << 32), 0, 0, 0, 0]),
            (libc::SYS_fcntl, [fd, libc::F_SETFD as u64, 0, 0, 0, 0]),
            (libc::SYS_sendmsg, [fd, 0, 0, 0, 0, 0]),
        ];
        #[cfg(target_arch = "x86_64")]
        cases.push((libc::SYS_dup2, [12, fd | (1u64 << 32), 0, 0, 0, 0]));
        for (number, args) in cases {
            let mut event = SyscallEvent {
                number,
                args,
                instruction_pointer: 0,
                result: 0,
                context: 0,
                stack_pointer: None,
                dispatch: SyscallDispatch::Trap,
                guest_pkru: None,
                unsupported_refusal: None,
            };
            // Every case is numerically refused before any physical operation.
            assert!(unsafe { protect_tool_init_descriptors(&mut event, Some(fd)) });
            assert_eq!(event.result, -i64::from(libc::EBADF));
        }
        // An ordinary newly owned stream is not this extra input lease; neither
        // source nor target field is broadened into an all-descriptor guard.
        let stream = fd - 1;
        assert!(!reserved_fds::socket_call_names_descriptor(
            libc::SYS_connect,
            &[stream, 0, 0, 0, 0, 0],
            fd
        ));
        assert!(!reserved_fds::names_descriptor(
            libc::SYS_close,
            &[stream, 0, 0, 0, 0, 0],
            fd
        ));
        assert!(reserved_fds::close_range_covers(
            &[fd - 1, fd + 1, 0, 0, 0, 0],
            &[fd]
        ));
    }
}
