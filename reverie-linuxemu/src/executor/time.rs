/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Clocks, sleeps and scheduling queries (gVisor: pkg/sentry/syscalls/linux/sys_time.go, sys_sched.go).

use super::*;

// TODO-HUMAN-REVIEW(PR-110): Review scheduler policy priority bounds.
// TODO-HUMAN-REVIEW(PR-119): Review modern policy-bound compatibility.
/// `sched_get_priority_min(2)` or `sched_get_priority_max(2)` from the host.
/// Detcore passes both through, so the host kernel's answer is the guest's.
pub(super) fn sched_priority_bound(number: libc::c_long, policy: u64) -> i64 {
    // SAFETY: neither call takes a pointer.
    let result = unsafe { libc::syscall(number, policy as usize) };
    if result < 0 {
        io_error(std::io::Error::last_os_error())
    } else {
        result
    }
}

// The time family goes to the host clock and host sleeps, as Linux answers the
// guest's host process. Detcore answers all of it on every backend: with
// virtual time it never injects these calls, and without it, it injects
// gettimeofday, time, clock_gettime and clock_getres to read the host clock,
// which is what these forwards return (ai_docs/2026-10-16-a2-kvm-keep-in-detcore-proof.md in
// the dev-hermit workspace).

/// Whether `clock_id` names a clock by itself, rather than a process, thread or
/// descriptor by its host-side number, which is not the guest's: a negative
/// id encodes a pid (CPU-time clocks) or a descriptor (posix clocks), and is
/// refused with Linux's answer for a clock id that names nothing.
fn host_clock_id(clock_id: libc::clockid_t) -> Result<libc::clockid_t, i64> {
    if clock_id < 0 {
        Err(negative_errno(libc::EINVAL))
    } else {
        Ok(clock_id)
    }
}

// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW: Review the standalone logical clock and its sleeps.

/// What guest work charges, in nanoseconds. Dispatch charges both
/// for every call it serves: the entry that reached the call is user
/// time, serving it is system time, and the run's clock moves by the
/// two together. That's what keeps CPU time from outrunning the
/// monotonic clock. A compute-bound guest under-reports, since KVM
/// gives LinuxEmu no instruction count and a stretch without an exit
/// charges nothing until the next one.
///
/// Two routes around these calls deserve naming. The vDSO isn't one:
/// the canonical image's `__vdso_clock_gettime` is a syscall stub, so
/// glibc's reading arrives here as a call. File times are, and they're
/// still the host's. A guest's clock says 2026 while `stat` reports
/// the host's date, and builds compare exactly those two. A run that
/// builds takes the host's clock instead
/// (`ExtensionTableBuilder::with_host_clock`), which the forwards above
/// then answer.
const LOGICAL_USER_NANOS: u64 = 1_000_000;
const LOGICAL_SYSTEM_NANOS: u64 = 1_000_000;
/// A standalone run's date at its epoch, 2026-01-01 UTC. Fixed, so a
/// guest can't learn when its launcher ran it.
const LOGICAL_EPOCH_SECONDS: u64 = 1_767_225_600;

/// Move the clock forward by `nanos`, saturating. An enormous sleep
/// must not wrap time backwards.
fn advance_logical_clock<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    nanos: u64,
) {
    let _ = state.logical_clock.try_update(
        std::sync::atomic::Ordering::SeqCst,
        std::sync::atomic::Ordering::SeqCst,
        |now| Some(now.saturating_add(nanos)),
    );
}

/// Charge one call dispatch is about to serve, to the caller's own
/// CPU totals and to the run's clock. A run with a tool above it
/// charges nothing, since the tool answers time itself.
pub(super) fn charge_logical_call<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
) {
    if state.extension_table.identity().is_none() {
        return;
    }
    // The clock moves first, so a sibling can't read more CPU time
    // than monotonic time between the two updates.
    if state.extension_table.has_logical_clock() {
        advance_logical_clock(state, LOGICAL_USER_NANOS + LOGICAL_SYSTEM_NANOS);
    }
    state
        .task_lifecycle
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .charge_cpu(state.tid, LOGICAL_USER_NANOS, LOGICAL_SYSTEM_NANOS);
}

/// The readings themselves don't charge anything. Dispatch already
/// charged the call that asked, and charging here too would make the
/// unit clock reads again.
pub(super) fn logical_nanos<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
) -> Option<u64> {
    state.extension_table.has_logical_clock().then(|| {
        state
            .logical_clock
            .load(std::sync::atomic::Ordering::SeqCst)
    })
}

/// The guest's monotonic clock, in nanoseconds: the run's own, or the
/// host's where the run has none.
pub(crate) fn monotonic_nanos<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
) -> u64 {
    logical_nanos(state).unwrap_or_else(|| {
        nix::time::clock_gettime(nix::time::ClockId::CLOCK_MONOTONIC).map_or(0, |now| {
            (now.tv_sec() as u64)
                .saturating_mul(1_000_000_000)
                .saturating_add(now.tv_nsec() as u64)
        })
    })
}

/// How long a standalone guest's absolute deadline still has to run,
/// in nanoseconds, or `None` in a run whose tool answers time. A
/// deadline already reached is zero, and one too far away saturates
/// rather than looking like the past. Guest deadlines computed from
/// the logical clock sit near zero or at the fixed epoch, so handing
/// one to the host untranslated expires every timed wait at once.
pub(super) fn logical_target<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    deadline: libc::timespec,
    realtime: bool,
) -> Option<u64> {
    logical_nanos(state)?;
    let base = if realtime {
        i128::from(LOGICAL_EPOCH_SECONDS)
    } else {
        0
    };
    let target =
        (i128::from(deadline.tv_sec) - base) * 1_000_000_000 + i128::from(deadline.tv_nsec);
    let target = u64::try_from(target.max(0)).unwrap_or(u64::MAX);
    Some(target)
}

pub(super) fn logical_remaining<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    deadline: libc::timespec,
    realtime: bool,
) -> Option<u64> {
    Some(logical_target(state, deadline, realtime)?.saturating_sub(logical_nanos(state)?))
}

/// The host's absolute deadline `remaining` nanoseconds from now, on
/// `clock`. Zero stays in the host's past, as Linux has a deadline
/// already reached.
pub(super) fn host_deadline(clock: libc::clockid_t, remaining: u64) -> libc::timespec {
    if remaining == 0 {
        return libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
    }
    let now = nix::time::clock_gettime(nix::time::ClockId::from_raw(clock))
        .map(|t| *t.as_ref())
        .unwrap_or(libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        });
    let nanos = (now.tv_sec.max(0) as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(now.tv_nsec.max(0) as u64)
        .saturating_add(remaining);
    libc::timespec {
        tv_sec: (nanos / 1_000_000_000).min(i64::MAX as u64) as i64,
        tv_nsec: (nanos % 1_000_000_000) as i64,
    }
}

/// A wait that timed out reached its deadline, so the run's clock
/// moves up to that target and no further. Adding the distance
/// instead would let eight threads on one deadline move the clock
/// eight times. A wait something woke charges only the call itself,
/// since measuring the host would put the host's speed in a
/// guest-visible clock.
pub(super) fn logical_wait_timed_out<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    target: u64,
) {
    if state.extension_table.has_logical_clock() {
        state
            .logical_clock
            .fetch_max(target, std::sync::atomic::Ordering::SeqCst);
    }
}

fn logical_timespec(nanos: u64, realtime: bool) -> libc::timespec {
    libc::timespec {
        tv_sec: (nanos / 1_000_000_000 + if realtime { LOGICAL_EPOCH_SECONDS } else { 0 }) as i64,
        tv_nsec: (nanos % 1_000_000_000) as i64,
    }
}

/// What a pending signal does to a logical sleep that would have to
/// wait, or `None` where nothing stops it. The helper wants the
/// signal transaction held, as the poll paths hold it.
fn logical_sleep_signal<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
) -> Option<i64> {
    let transaction = state.signal_transaction.clone();
    let _transaction = transaction.lock().unwrap_or_else(|p| p.into_inner());
    // Bind the mask first: a guard in the argument would live for the
    // whole call, and the helper takes that same lock.
    let blocked = state.thread_signals.lock().blocked;
    match temporary_mask_signal(state, blocked) {
        TemporaryMaskSignal::None => None,
        TemporaryMaskSignal::Interrupts => Some(negative_errno(libc::EINTR)),
        // A signal Linux would discard or stop on leaves a restart a
        // scalar return can't express, so this stays refused, as poll
        // refuses it.
        TemporaryMaskSignal::Unrepresentable => Some(negative_errno(libc::ENOSYS)),
    }
}

fn read_logical_request<M: GuestMemoryAccess<Error: crate::RunMemoryError>>(
    memory: &mut M,
    address: u64,
) -> Result<libc::timespec, i64> {
    if address == 0 {
        return Err(negative_errno(libc::EFAULT));
    }
    let request = read_guest_struct::<libc::timespec>(memory, address)?;
    if request.tv_sec < 0 || !(0..1_000_000_000).contains(&request.tv_nsec) {
        return Err(negative_errno(libc::EINVAL));
    }
    Ok(request)
}

/// A logical sleep: the clock moves by the request instead of anyone
/// waiting. A signal that's pending and unblocked interrupts it with
/// the whole request remaining, as Linux does for a sleep that never
/// got to wait, and the clock doesn't move by the request.
fn logical_sleep<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &mut M,
    state: &LoadedStaticElf<S>,
    request_address: u64,
    remainder_address: u64,
) -> i64 {
    let request = match read_logical_request(memory, request_address) {
        Ok(request) => request,
        Err(error) => return error,
    };
    if let Some(error) = logical_sleep_signal(state) {
        if error == negative_errno(libc::EINTR)
            && remainder_address != 0
            && write_struct(memory, remainder_address, &request) != 0
        {
            return negative_errno(libc::EFAULT);
        }
        return error;
    }
    let nanos = (request.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(request.tv_nsec as u64);
    let target = logical_nanos(state).unwrap_or(0).saturating_add(nanos);
    logical_wait_timed_out(state, target);
    0
}

/// Whether `clock` is a CPU clock that a standalone run keeps for its guests.
/// It reads the caller's own counter, never the run's clock: a sleep moves
/// that one by seconds the guest didn't spend, and another process's calls
/// move it too. The host's counter would be this process's, with every guest
/// in it.
fn is_guests_cpu_clock<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    clock: libc::clockid_t,
) -> bool {
    state.extension_table.identity().is_some()
        && matches!(
            clock,
            libc::CLOCK_PROCESS_CPUTIME_ID | libc::CLOCK_THREAD_CPUTIME_ID
        )
}

pub(super) fn nanosleep<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &mut M,
    state: &LoadedStaticElf<S>,
    args: &[u64; 6],
) -> i64 {
    if state.extension_table.has_logical_clock() {
        return logical_sleep(memory, state, args[0], args[1]);
    }
    host_sleep(memory, None, 0, args[0], args[1])
}

pub(super) fn clock_nanosleep<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &mut M,
    state: &LoadedStaticElf<S>,
    args: &[u64; 6],
) -> i64 {
    let clock_id = match host_clock_id(args[0] as libc::clockid_t) {
        Ok(clock_id) => clock_id,
        Err(error) => return error,
    };
    // Linux sleeps on the process CPU clock. Here that clock only moves with
    // the guest's own calls, so nobody can wait for it. Such a sleep answers
    // EOPNOTSUPP with no refusal recorded, which is a named gap rather than a
    // claim that Linux refuses it too.
    if is_guests_cpu_clock(state, clock_id) {
        return negative_errno(libc::EOPNOTSUPP);
    }
    if state.extension_table.has_logical_clock() {
        // Sleeping on TAI is a gap of the same kind.
        if !matches!(
            clock_id,
            libc::CLOCK_REALTIME | libc::CLOCK_MONOTONIC | libc::CLOCK_BOOTTIME
        ) {
            return negative_errno(if (0..=11).contains(&clock_id) {
                libc::EOPNOTSUPP
            } else {
                libc::EINVAL
            });
        }
        // Linux reads TIMER_ABSTIME and ignores the rest.
        let flags = args[1] as libc::c_int;
        if flags & libc::TIMER_ABSTIME == 0 {
            return logical_sleep(memory, state, args[2], args[3]);
        }
        // An absolute logical deadline. One already reached needs no
        // wait, so a pending signal doesn't interrupt it; one ahead
        // waits, and the signal check comes before the clock moves.
        // Linux stores no remainder for an absolute sleep.
        let request = match read_logical_request(memory, args[2]) {
            Ok(request) => request,
            Err(error) => return error,
        };
        let remaining =
            logical_remaining(state, request, clock_id == libc::CLOCK_REALTIME).unwrap_or(0);
        if remaining == 0 {
            return 0;
        }
        if let Some(error) = logical_sleep_signal(state) {
            return error;
        }
        let target = logical_target(state, request, clock_id == libc::CLOCK_REALTIME).unwrap_or(0);
        logical_wait_timed_out(state, target);
        return 0;
    }
    host_sleep(
        memory,
        Some(clock_id),
        args[1] as libc::c_int,
        args[2],
        args[3],
    )
}

/// `nanosleep(2)` (no clock) or `clock_nanosleep(2)` on the host. The request
/// is read from the guest first (EFAULT if it cannot be); the remainder is
/// stored only where Linux stores it, after an interrupted relative sleep.
fn host_sleep<M: GuestMemoryAccess<Error: crate::RunMemoryError>>(
    memory: &mut M,
    clock_id: Option<libc::clockid_t>,
    flags: libc::c_int,
    request_address: u64,
    remainder_address: u64,
) -> i64 {
    if request_address == 0 {
        return negative_errno(libc::EFAULT);
    }
    let request = match read_guest_struct::<libc::timespec>(memory, request_address) {
        Ok(request) => request,
        Err(error) => return error,
    };
    let mut remainder = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: both pointers name live host timespecs for the call's duration.
    let result = unsafe {
        match clock_id {
            None => libc::syscall(libc::SYS_nanosleep, &request, &mut remainder),
            Some(clock_id) => libc::syscall(
                libc::SYS_clock_nanosleep,
                clock_id,
                flags,
                &request,
                &mut remainder,
            ),
        }
    };
    if result == 0 {
        return 0;
    }
    let error = std::io::Error::last_os_error();
    let interrupted_relative = error.raw_os_error() == Some(libc::EINTR)
        && flags & libc::TIMER_ABSTIME == 0
        && remainder_address != 0;
    if interrupted_relative && write_struct(memory, remainder_address, &remainder) != 0 {
        return negative_errno(libc::EFAULT);
    }
    io_error(error)
}

pub(super) fn clock_gettime<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &mut M,
    state: &LoadedStaticElf<S>,
    args: &[u64; 6],
) -> i64 {
    let clock_id = match host_clock_id(args[0] as libc::clockid_t) {
        Ok(clock_id) => clock_id,
        Err(error) => return error,
    };
    if is_guests_cpu_clock(state, clock_id) {
        let (thread, process, _) = state
            .task_lifecycle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .cpu_totals(state.tid);
        let (user, system) = if clock_id == libc::CLOCK_THREAD_CPUTIME_ID {
            thread
        } else {
            process
        };
        let nanos = user.saturating_add(system);
        return write_struct(memory, args[1], &logical_timespec(nanos, false));
    }
    if let Some(nanos) = logical_nanos(state) {
        let (nanos, realtime) = match clock_id {
            libc::CLOCK_REALTIME | libc::CLOCK_REALTIME_COARSE | libc::CLOCK_REALTIME_ALARM => {
                (nanos, true)
            }
            // TAI runs 37 seconds ahead of UTC at the fixed epoch.
            libc::CLOCK_TAI => (nanos.saturating_add(37_000_000_000), true),
            libc::CLOCK_MONOTONIC
            | libc::CLOCK_MONOTONIC_COARSE
            | libc::CLOCK_MONOTONIC_RAW
            | libc::CLOCK_BOOTTIME
            | libc::CLOCK_BOOTTIME_ALARM => (nanos, false),
            _ => return negative_errno(libc::EINVAL),
        };
        return write_struct(memory, args[1], &logical_timespec(nanos, realtime));
    }
    let time = match nix::time::clock_gettime(nix::time::ClockId::from_raw(clock_id)) {
        Ok(time) => time,
        Err(error) => return io_error(error.into()),
    };
    write_struct(memory, args[1], time.as_ref())
}

/// A CPU-time clock id's fields (include/linux/posix-timers_types.h in
/// v7.1.3): the low two bits pick the clock (`CPUCLOCK_WHICH`), bit 2 makes it
/// a thread's rather than a process's (`CPUCLOCK_PERTHREAD_MASK`), and the bits
/// above hold the complement of the pid (`CPUCLOCK_PID`). The clock value 3 is
/// `CLOCKFD`, a descriptor clock, when the thread bit is clear, and is past
/// `CPUCLOCK_MAX` when it is set.
const CPUCLOCK_WHICH_MASK: libc::clockid_t = 3;
const CPUCLOCK_PERTHREAD_MASK: libc::clockid_t = 4;
const CPUCLOCK_FIELDS_MASK: libc::clockid_t = 7;
const CLOCKFD: libc::clockid_t = 3;

/// `clock_getres(2)`, answered in Linux's order (kernel/time/posix-timers.c in
/// v7.1.3): an id that names no clock is EINVAL, before `res` is looked at;
/// the resolution is stored only for a valid clock and only when `res` is not
/// NULL; a failed store is EFAULT.
///
/// A clock named by itself (a non-negative id) goes to the host, whose answer
/// is the guest's, as for `clock_gettime`. A CPU-time clock (a negative id)
/// names a guest process or thread by its guest number, which the host does
/// not know, so it is checked against the guest's own tasks
/// ([`guest_cpu_clock_is_valid`]); its resolution depends only on the clock's
/// kind (posix-cpu-timers.c: 1 ns for the scheduler clock, else one tick), so
/// the host answers for the same kind of clock of the calling process (pid 0).
/// A descriptor clock is EINVAL, a limit: its id names a guest descriptor,
/// which is not resolved to a host posix-clock file, so a guest that opened a
/// posix-clock device gets EINVAL where Linux answers for it. Linux answers
/// EINVAL for every other descriptor (posix-clock.c).
pub(super) fn clock_getres<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &mut M,
    state: &LoadedStaticElf<S>,
    args: &[u64; 6],
) -> i64 {
    let clock_id = args[0] as libc::clockid_t;
    let host_id = if clock_id < 0 {
        if !guest_cpu_clock_is_valid(state, clock_id) {
            return negative_errno(libc::EINVAL);
        }
        (!0 << 3) | (clock_id & CPUCLOCK_FIELDS_MASK)
    } else {
        clock_id
    };
    let mut resolution = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: the pointer names a live host timespec.
    if unsafe { libc::syscall(libc::SYS_clock_getres, host_id, &mut resolution) } != 0 {
        return io_error(std::io::Error::last_os_error());
    }
    if args[1] == 0 {
        return 0;
    }
    // Linux stores it with put_timespec64, which is copy_to_user: the
    // writable prefix is stored, and a short store is EFAULT
    // (kernel/time/time.c). A read-only page takes no byte.
    let bytes = [
        resolution.tv_sec.to_ne_bytes(),
        resolution.tv_nsec.to_ne_bytes(),
    ]
    .concat();
    if memory.copy_to_user(args[1], &bytes).is_err() {
        return negative_errno(libc::EFAULT);
    }
    0
}

/// Whether the negative `clock_id` names a CPU-time clock that the calling
/// thread may name, as Linux's `pid_for_clock(clock, false)` decides
/// (kernel/time/posix-cpu-timers.c in v7.1.3). A descriptor clock and the
/// clock value past `CPUCLOCK_MAX` name none. Pid 0 is the caller itself. A
/// thread clock names a thread of the caller's own thread group, the group
/// leader included even after it has exited, as it stays until the whole group
/// has. A process clock names a thread group leader's pid: a live process, even
/// once its leader has exited, or one that has exited and has not been reaped,
/// which is what `pidfd_open` finds ([`pidfd_target`]); or pid 1 where the
/// namespace init is synthesized, as `getppid` reports it alive.
///
/// The task table's lock is taken alone and released before [`pidfd_target`]
/// takes it again, so no lock is held across the host call or the store.
fn guest_cpu_clock_is_valid<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    clock_id: libc::clockid_t,
) -> bool {
    if clock_id & CPUCLOCK_WHICH_MASK == CLOCKFD {
        return false;
    }
    let pid = !(clock_id >> 3);
    if pid == 0 {
        return true;
    }
    let lifecycle = state
        .task_lifecycle
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if clock_id & CPUCLOCK_PERTHREAD_MASK != 0 {
        return pid == state.tid
            || pid == state.pid
            || lifecycle
                .get(pid)
                .is_some_and(|task| task.tgid == state.pid);
    }
    let synthesized_init =
        pid == crate::elf::CONTAINER_INIT_PID && lifecycle.synthesizes_namespace_init();
    drop(lifecycle);
    synthesized_init || pidfd_target(state, pid).is_ok()
}

/// `gettimeofday(2)` from the host. As Linux, `tv_sec` and then `tv_usec` are
/// each stored with `put_user` (all eight bytes or none, writable pages only,
/// shared-file pages included), and the first failed store returns EFAULT,
/// leaving an already stored `tv_sec` in place. `tz` is then copied with
/// `copy_to_user`, which stores the writable prefix before it faults.
pub(super) fn gettimeofday<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &mut M,
    state: &LoadedStaticElf<S>,
    args: &[u64; 6],
) -> i64 {
    const TV_USEC_OFFSET: u64 = std::mem::offset_of!(libc::timeval, tv_usec) as u64;
    let mut time = libc::timeval {
        tv_sec: 0,
        tv_usec: 0,
    };
    let mut zone = [0 as libc::c_int; 2];
    if let Some(nanos) = logical_nanos(state) {
        let t = logical_timespec(nanos, true);
        time = libc::timeval {
            tv_sec: t.tv_sec,
            tv_usec: t.tv_nsec / 1000,
        };
        if args[0] != 0 {
            let stored = memory.put_user_u64(args[0], time.tv_sec as u64).is_ok()
                && args[0]
                    .checked_add(TV_USEC_OFFSET)
                    .is_some_and(|a| memory.put_user_u64(a, time.tv_usec as u64).is_ok());
            if !stored {
                return negative_errno(libc::EFAULT);
            }
        }
        if args[1] != 0 && memory.copy_to_user(args[1], &[0; 8]).is_err() {
            return negative_errno(libc::EFAULT);
        }
        return 0;
    }
    // SAFETY: both pointers name live host storage of the kernel's layouts.
    if unsafe { libc::syscall(libc::SYS_gettimeofday, &mut time, zone.as_mut_ptr()) } != 0 {
        return io_error(std::io::Error::last_os_error());
    }
    if args[0] != 0 {
        let stored = memory.put_user_u64(args[0], time.tv_sec as u64).is_ok()
            && args[0]
                .checked_add(TV_USEC_OFFSET)
                .is_some_and(|tv_usec| memory.put_user_u64(tv_usec, time.tv_usec as u64).is_ok());
        if !stored {
            return negative_errno(libc::EFAULT);
        }
    }
    if args[1] != 0 {
        let zone = [zone[0].to_ne_bytes(), zone[1].to_ne_bytes()].concat();
        if memory.copy_to_user(args[1], &zone).is_err() {
            return negative_errno(libc::EFAULT);
        }
    }
    0
}

/// `time(2)` from the host clock, also stored at `tloc` when it is not null.
/// As Linux's `put_user`, the store writes all eight bytes or none, only to
/// writable pages (shared-file pages included), and a failed store returns
/// EFAULT.
pub(super) fn time<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &mut M,
    state: &LoadedStaticElf<S>,
    args: &[u64; 6],
) -> i64 {
    // SAFETY: a null tloc asks only for the value.
    let seconds = match logical_nanos(state) {
        Some(nanos) => logical_timespec(nanos, true).tv_sec,
        // SAFETY: a null tloc asks only for the value.
        None => unsafe { libc::time(std::ptr::null_mut()) },
    };
    if args[0] != 0 && memory.put_user_u64(args[0], seconds as u64).is_err() {
        return negative_errno(libc::EFAULT);
    }
    seconds as i64
}

// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW: Review standalone alarm and interval timers.

/// Linux clamps an enormous timer instead of refusing it. A guest
/// passing LONG_MAX seconds gets a timer that outlives the run, and
/// the host deadline never wraps.
pub(super) fn timer_deadline(delay: std::time::Duration) -> std::time::Instant {
    let now = std::time::Instant::now();
    now.checked_add(delay.min(std::time::Duration::from_secs(9_000_000_000)))
        .unwrap_or(now)
}

pub(super) fn timer_process<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
) -> Option<(
    reverie::SignalProcessId,
    std::sync::Arc<process_signal_publication::TimerService>,
)> {
    let table = state.task_lifecycle.lock().unwrap_or_else(|p| p.into_inner());
    let generation = table.get(state.tid)?.process_generation;
    Some((
        reverie::SignalProcessId {
            tgid: reverie::Pid::from_raw(state.pid),
            generation,
        },
        table.timers.clone(),
    ))
}

fn write_itimerval<M: GuestMemoryAccess<Error: crate::RunMemoryError>>(
    memory: &mut M,
    at: u64,
    interval: std::time::Duration,
    value: std::time::Duration,
) -> i64 {
    let mut bytes = [0u8; 32];
    for (offset, duration) in [(0, interval), (16, value)] {
        bytes[offset..offset + 8].copy_from_slice(&(duration.as_secs() as i64).to_ne_bytes());
        bytes[offset + 8..offset + 16]
            .copy_from_slice(&(duration.subsec_micros() as i64).to_ne_bytes());
    }
    if memory.write_exact(at, &bytes).is_ok() {
        0
    } else {
        negative_errno(libc::EFAULT)
    }
}

/// `alarm`, `setitimer(ITIMER_REAL)` and `getitimer` for a run with
/// no tool above it, as ordinary dispatch arms. Timeout arms an
/// alarm and waits in sigsuspend, and shells rearm theirs in a
/// loop; both now change one entry in the run's timer service,
/// whose single thread publishes the expiry. A later call cancels
/// or replaces the earlier timer, an exec keeps it, and process
/// exit removes it. None where the call isn't ours, so a
/// tool-hosted run keeps the tool's answers.
pub(super) fn standalone_interval_timer<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &mut M,
    state: &LoadedStaticElf<S>,
    number: u64,
    args: &[u64; 6],
) -> Option<i64> {
    if state.extension_table.mode() != crate::extension::CompositionMode::Standalone {
        return None;
    }
    if number != libc::SYS_alarm as u64 && args[0] != 0 {
        return None;
    }
    let (process, timers) = timer_process(state)?;
    let key = (
        process.tgid.as_raw(),
        process.generation,
        process_signal_publication::TimerKind::Interval,
    );
    let remaining = |entry: &Option<process_signal_publication::TimerEntry>| {
        entry.as_ref().map_or(std::time::Duration::ZERO, |entry| {
            entry.deadline.map_or(std::time::Duration::ZERO, |deadline| {
                deadline
                    .saturating_duration_since(std::time::Instant::now())
                    .max(std::time::Duration::from_micros(1))
            })
        })
    };
    if number == libc::SYS_getitimer as u64 {
        let entry = timers.get(key);
        let interval = entry.as_ref().map_or(std::time::Duration::ZERO, |e| e.interval);
        return Some(write_itimerval(memory, args[1], interval, remaining(&entry)));
    }
    let (delay, interval) = if number == libc::SYS_setitimer as u64 && args[1] == 0 {
        (std::time::Duration::ZERO, std::time::Duration::ZERO)
    } else if number == libc::SYS_alarm as u64 {
        // alarm takes an unsigned int, whatever the guest put above it.
        (
            std::time::Duration::from_secs(u64::from(args[0] as u32)),
            std::time::Duration::ZERO,
        )
    } else {
        let mut bytes = [0u8; 32];
        if memory.read_exact(args[1], &mut bytes).is_err() {
            return Some(negative_errno(libc::EFAULT));
        }
        let field = |at: usize| i64::from_ne_bytes(bytes[at..at + 8].try_into().unwrap());
        if [0, 8, 16, 24].iter().any(|&at| field(at) < 0)
            || field(8) >= 1_000_000
            || field(24) >= 1_000_000
        {
            return Some(negative_errno(libc::EINVAL));
        }
        (
            std::time::Duration::new(field(16) as u64, (field(24) * 1000) as u32),
            std::time::Duration::new(field(0) as u64, (field(8) * 1000) as u32),
        )
    };
    if !delay.is_zero() {
        let Some(registry) = state.children.registry() else {
            return Some(negative_errno(libc::EAGAIN));
        };
        if timers.ensure_thread(registry.control()).is_err() {
            return Some(negative_errno(libc::EAGAIN));
        }
    }
    let old = timers.with(|entries| {
        let old = entries.get(key);
        entries.put(
            key,
            process_signal_publication::TimerEntry {
                process,
                deadline: (!delay.is_zero()).then(|| timer_deadline(delay)),
                interval: if delay.is_zero() { std::time::Duration::ZERO } else { interval.min(std::time::Duration::from_secs(9_000_000_000)) },
                signal: libc::SIGALRM,
                value: 0,
                clock: None,
            },
        );
        old
    });
    let left = remaining(&old);
    if number == libc::SYS_setitimer as u64 && args[2] != 0 {
        // The new timer is already running. Linux reports a failed
        // old-value store without taking the timer back.
        let interval = old.as_ref().map_or(std::time::Duration::ZERO, |e| e.interval);
        let written = write_itimerval(memory, args[2], interval, left);
        if written != 0 {
            return Some(written);
        }
    }
    Some(if number == libc::SYS_alarm as u64 {
        // The rest to the nearest second, at least one while armed.
        if left.is_zero() {
            0
        } else {
            (left.as_secs() + u64::from(left.subsec_millis() >= 500)).max(1) as i64
        }
    } else {
        0
    })
}

/// POSIX timers for a standalone run, on the same one thread as
/// the alarm. Absolute times convert through the clock
/// `clock_gettime` answers, TAI's offset included. CPU-time clocks
/// and thread-directed notification stay named refusals, since
/// Linux accepts both and neither is modeled.
pub(super) fn standalone_posix_timer<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &mut M,
    state: &LoadedStaticElf<S>,
    number: u64,
    args: &[u64; 6],
) -> Option<i64> {
    use process_signal_publication::TimerEntry;
    use process_signal_publication::TimerKind;
    if state.extension_table.mode() != crate::extension::CompositionMode::Standalone {
        return None;
    }
    let (process, timers) = timer_process(state)?;
    let own = (process.tgid.as_raw(), process.generation);
    let remaining = |entry: &TimerEntry| {
        entry.deadline.map_or(std::time::Duration::ZERO, |deadline| {
            deadline.saturating_duration_since(std::time::Instant::now()).max(std::time::Duration::from_nanos(1))
        })
    };
    let write_spec = |memory: &mut M, at, interval: std::time::Duration, value: std::time::Duration| {
        let mut bytes = [0u8; 32];
        for (offset, d) in [(0, interval), (16, value)] {
            bytes[offset..offset + 8].copy_from_slice(&(d.as_secs() as i64).to_ne_bytes());
            bytes[offset + 8..offset + 16]
                .copy_from_slice(&(d.subsec_nanos() as i64).to_ne_bytes());
        }
        if memory.write_exact(at, &bytes).is_ok() {
            0
        } else {
            negative_errno(libc::EFAULT)
        }
    };
    if number == libc::SYS_timer_create as u64 {
        match args[0] as i32 {
            0 | 1 | 7 | 11 => {}
            // MONOTONIC_RAW and the coarse clocks can't back a timer.
            4..=6 => return Some(negative_errno(libc::EOPNOTSUPP)),
            // CPU-time and alarm clocks exist on Linux; refuse by name.
            2 | 3 | 8 | 9 => return None,
            c if c < 0 => return None,
            _ => return Some(negative_errno(libc::EINVAL)),
        }
        let (mut signal, mut value, mut notify) = (libc::SIGALRM, 0_u64, 0_i32);
        if args[1] != 0 {
            let mut event = [0u8; 64];
            if memory.read_exact(args[1], &mut event).is_err() {
                return Some(negative_errno(libc::EFAULT));
            }
            value = u64::from_ne_bytes(event[..8].try_into().unwrap());
            signal = i32::from_ne_bytes(event[8..12].try_into().unwrap());
            notify = i32::from_ne_bytes(event[12..16].try_into().unwrap());
        }
        if notify == 2 || notify == 4 {
            return None;
        }
        if ![0, 1].contains(&notify) {
            return Some(negative_errno(libc::EINVAL));
        }
        // Real-time signals, SIGKILL and SIGSTOP can't be published
        // as timer expiries here. Refuse them by name at creation
        // rather than letting the timer vanish at its first expiry.
        if notify == 0 && !(1..=64).contains(&signal) {
            return Some(negative_errno(libc::EINVAL));
        }
        if notify == 0
            && (!(1..=31).contains(&signal) || signal == libc::SIGKILL || signal == libc::SIGSTOP)
        {
            return None;
        }
        let id = timers.with(|entries| {
            let id = entries.next_posix_id(own)?;
            if args[1] == 0 {
                value = id as u64;
            }
            entries.put(
                (own.0, own.1, TimerKind::Posix(id)),
                TimerEntry {
                    process,
                    deadline: None,
                    interval: std::time::Duration::ZERO,
                    signal: if notify == 1 { 0 } else { signal },
                    value,
                    clock: Some(args[0] as i32),
                },
            );
            Some(id)
        });
        if let Some(id) = id {
            state.process_signals.lock().unwrap_or_else(|p| p.into_inner()).timer_overruns.insert(id, (0, 0));
        }
        let Some(id) = id else {
            return Some(negative_errno(libc::EAGAIN));
        };
        // An id the guest never received names no timer.
        if memory.write_exact(args[2], &id.to_ne_bytes()).is_err() {
            timers.with(|entries| entries.remove((own.0, own.1, TimerKind::Posix(id))));
            return Some(negative_errno(libc::EFAULT));
        }
        return Some(0);
    }
    let key = (own.0, own.1, TimerKind::Posix(args[0] as i32));
    if number == libc::SYS_timer_delete as u64 {
        return Some(timers.with(|entries| {
            let Some(entry) = entries.remove(key) else {
                return negative_errno(libc::EINVAL);
            };
            drop_timer_signal(state, entry.signal, args[0] as i32);
            state.process_signals.lock().unwrap_or_else(|p| p.into_inner()).timer_overruns.remove(&(args[0] as i32));
            0
        }));
    }
    if number == libc::SYS_timer_gettime as u64 || number == libc::SYS_timer_getoverrun as u64 {
        let Some(entry) = timers.get(key) else {
            return Some(negative_errno(libc::EINVAL));
        };
        if number == libc::SYS_timer_getoverrun as u64 {
            return Some(i64::from(
                state.process_signals.lock().unwrap_or_else(|p| p.into_inner())
                    .timer_overruns.get(&(args[0] as i32)).map_or(0, |row| row.1),
            ));
        }
        return Some(write_spec(memory, args[1], entry.interval, remaining(&entry)));
    }
    // timer_settime
    let mut bytes = [0u8; 32];
    if memory.read_exact(args[2], &mut bytes).is_err() {
        return Some(negative_errno(libc::EFAULT));
    }
    let field = |at: usize| i64::from_ne_bytes(bytes[at..at + 8].try_into().unwrap());
    if [0, 8, 16, 24].iter().any(|&at| field(at) < 0)
        || field(8) >= 1_000_000_000
        || field(24) >= 1_000_000_000
        || args[1] & !1 != 0
    {
        return Some(negative_errno(libc::EINVAL));
    }
    let interval = std::time::Duration::new(field(0) as u64, field(8) as u32);
    let mut delay = std::time::Duration::new(field(16) as u64, field(24) as u32);
    let Some(entry) = timers.get(key) else {
        return Some(negative_errno(libc::EINVAL));
    };
    if args[1] & 1 != 0 && !delay.is_zero() {
        // The clock clock_gettime answers, whichever the run uses:
        // the logical one where there is one, and the host's where
        // the run reads real time. Never zero, which would put
        // every absolute timer years away.
        let now = match logical_nanos(state) {
            Some(nanos) => match entry.clock {
                Some(0) => nanos + LOGICAL_EPOCH_SECONDS * 1_000_000_000,
                Some(11) => nanos + 37_000_000_000 + LOGICAL_EPOCH_SECONDS * 1_000_000_000,
                _ => nanos,
            },
            None => {
                let clock = match entry.clock {
                    Some(0) => libc::CLOCK_REALTIME,
                    Some(11) => libc::CLOCK_TAI,
                    Some(7) => libc::CLOCK_BOOTTIME,
                    _ => libc::CLOCK_MONOTONIC,
                };
                nix::time::clock_gettime(nix::time::ClockId::from_raw(clock))
                    .map(|t| {
                        let t = *t.as_ref();
                        (t.tv_sec.max(0) as u64) * 1_000_000_000 + t.tv_nsec.max(0) as u64
                    })
                    .unwrap_or(0)
            }
        };
        delay = std::time::Duration::from_nanos(
            u64::try_from(delay.as_nanos()).unwrap_or(u64::MAX).saturating_sub(now).max(1),
        );
    }
    if !delay.is_zero() {
        let Some(registry) = state.children.registry() else {
            return Some(negative_errno(libc::EAGAIN));
        };
        if timers.ensure_thread(registry.control()).is_err() {
            return Some(negative_errno(libc::EAGAIN));
        }
    }
    let old = timers.with(|entries| {
        let old = entries.get(key)?;
        let mut entry = old.clone();
        entry.interval = if delay.is_zero() { std::time::Duration::ZERO } else { interval.min(std::time::Duration::from_secs(9_000_000_000)) };
        entry.deadline = (!delay.is_zero()).then(|| timer_deadline(delay));
        drop_timer_signal(state, entry.signal, args[0] as i32);
        state.process_signals.lock().unwrap_or_else(|p| p.into_inner())
            .timer_overruns.insert(args[0] as i32, (0, 0));
        entries.put(key, entry);
        Some(old)
    });
    let Some(old) = old else {
        return Some(negative_errno(libc::EINVAL));
    };
    // The new timer runs even where the old value couldn't be stored.
    if args[3] != 0 {
        let written = write_spec(memory, args[3], old.interval, remaining(&old));
        if written != 0 {
            return Some(written);
        }
    }
    Some(0)
}

/// Linux drops a timer's queued signal when the timer is deleted or
/// set again, matched by timer id rather than signal number.
fn drop_timer_signal<S: reverie::provider::AddressSpaceOwner>(state: &LoadedStaticElf<S>, signal: i32, id: i32) {
    let mut process = state.process_signals.lock().unwrap_or_else(|p| p.into_inner());
    if process.shared_pending.event(signal).is_some_and(|event| {
        let info = event.siginfo();
        i32::from_ne_bytes(info[8..12].try_into().unwrap()) == libc::SI_TIMER
            && i32::from_ne_bytes(info[16..20].try_into().unwrap()) == id
    }) {
        process.shared_pending.remove(signal);
    }
}
