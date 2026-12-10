/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The in-guest retired-conditional-branch (RCB) clock: a per-thread
//! performance counter read in-process, with the branches retired inside Tool
//! callbacks subtracted, so a Tool reads the guest's own progress. A forked or
//! cloned thread binds a fresh counter on first use.
//!
//! With the paused guest clock (`crate::trap::paused_clock`) nothing is
//! subtracted: the counter counts only while guest code runs, because every
//! runtime signal entry pauses it before any conditional branch and the
//! restorer resumes it only on the way back to guest code. The clock is then
//! the paused counter's own cumulative value, read with one trusted syscall,
//! less its origin, plus a restored offset; the handler accounting below keeps
//! only its depth. The clock is a counting event, which Linux never throttles.
//! The timer (`Guest::set_timer`) is a second event, the kick: a sampling
//! event outside the clock's group, paused and resumed at the same boundaries
//! while a timer is armed, whose overflow sends the timer kick. However often
//! the kick overflows, and whether Linux throttles it, the clock stays exact.

use core::cell::Cell;
use core::ptr;
use std::io;

use crate::trap::raw_syscall6;

// Preserve the existing one-byte availability TLS slot. Disabled is a
// deliberate no-RCB policy, distinct from a real optional PMU setup failure.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClockAvailability {
    Available,
    Unavailable,
    #[cfg(feature = "exec-private-init")]
    Disabled,
}

thread_local! {
    static RCB_CLOCK: Cell<*mut reverie::InGuestRcbCounter> =
        const { Cell::new(ptr::null_mut()) };
    static RCB_CLOCK_OWNER: Cell<libc::pid_t> = const { Cell::new(0) };
    static RCB_CLOCK_AVAILABILITY: Cell<ClockAvailability> =
        const { Cell::new(ClockAvailability::Available) };
    static RCB_HANDLER_ENTRY: Cell<u64> = const { Cell::new(0) };
    static RCB_HANDLER_DEDUCTION: Cell<u64> = const { Cell::new(0) };
    static RCB_HANDLER_DEPTH: Cell<u32> = const { Cell::new(0) };
    static RCB_COUNTER_ORIGIN: Cell<u64> = const { Cell::new(0) };
    static RCB_CLOCK_OFFSET: Cell<u64> = const { Cell::new(0) };
    static RCB_CLOCK_RESTORED: Cell<bool> = const { Cell::new(false) };
    /// The paused clock's armed timer: the guest clock value it expires at,
    /// or 0 for none (a target is always at least 1 past the clock).
    static TIMER_TARGET: Cell<u64> = const { Cell::new(0) };
    /// The paused clock's timer kick ([`bind_kick`]), or null when this
    /// thread has none whose overflow arrives as the kick.
    static TIMER_KICK: Cell<*mut reverie::InGuestRcbCounter> =
        const { Cell::new(ptr::null_mut()) };
    /// Why the last [`bind_kick`] on this thread left it with no kick: the
    /// step that failed and its error ([`KickFailure`]); `None` once a kick
    /// is bound.
    static TIMER_KICK_FAILURE: Cell<Option<KickFailure>> = const { Cell::new(None) };
}

/// The guest counter value at a saved accounting boundary.
///
/// This is only the runtime counter portion of a continuation. Its owner must
/// separately carry logical time and every other Tool state field. No runtime
/// exec path consumes this snapshot today.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RcbClockSnapshot {
    /// Count returned by the actual guest clock at the saved boundary.
    pub guest_count: u64,
}

/// Install the current thread's in-guest RCB clock before seccomp is active.
/// A host without a usable branch counter leaves the clock unavailable, which
/// is not an error; [`read_guest_rcb_clock`] then reports `Unsupported`.
///
/// With the paused guest clock (a fork child binding its own clock) the
/// counter is created paused, at zero: the restorer's resume on the child's
/// first return to guest code starts it. Its timer kick is created with it.
pub fn initialize_rcb_clock() -> io::Result<()> {
    initialize_rcb_clock_with(
        || unsafe {
            if paused() {
                reverie::InGuestRcbCounter::current_thread_disabled_with_syscall_gate(raw_syscall6)
            } else {
                reverie::InGuestRcbCounter::current_thread_with_syscall_gate(raw_syscall6)
            }
        },
        true,
    )
}

/// Whether this process runs the paused guest clock.
fn paused() -> bool {
    crate::trap::paused_clock()
}

/// Bounded retries of a paused read whose metadata page changed under it
/// (EAGAIN). Nothing counts while the counter is paused, so a retry reads
/// the same count.
const PAUSED_READ_ATTEMPTS: u32 = 8;

/// The paused counter's cumulative count, through its trusted gate; an error
/// for good once a read before a resume found the counter unable to count.
fn read_paused(clock: &reverie::InGuestRcbCounter) -> io::Result<u64> {
    if crate::trap::paused_clock_lost() {
        return Err(lost_clock());
    }
    let mut attempts = 0;
    loop {
        // SAFETY: the paused clock's counter is paused whenever runtime code
        // runs on this thread (every runtime entry pauses it first), and no
        // control of it can interleave with this read: the runtime's signals
        // are entered only from guest code or a callback's trapped syscall,
        // which do not read the clock while this read is in progress.
        match unsafe { clock.read_paused_once() } {
            Err(error) if error == reverie::Errno::EAGAIN && attempts < PAUSED_READ_ATTEMPTS => {
                attempts += 1;
            }
            result => {
                return result.map_err(|error| io::Error::from_raw_os_error(error.into_raw()));
            }
        }
    }
}

/// Switches the installing thread's clock to the paused guest clock: pauses
/// the bound counter (an ioctl on its own descriptor, which no guest event
/// shares), takes the count reached as the clock's origin, so the guest clock
/// starts at zero when installation resumes counting, records the descriptor
/// for the paused boundaries (`crate::trap::PAUSED_CLOCK_FD`), and creates
/// the timer kick ([`bind_kick`]).
///
/// The clock stays optional, as [`initialize_rcb_clock`] keeps it: a counter
/// that cannot be paused or read here (a pinned event the PMU could not
/// schedule reads as end of file; a busy or changing one) leaves the clock
/// unavailable, not the installation failed, so a Tool that never reads the
/// clock still runs. The counter is then left open and unbound, and the
/// boundaries control no descriptor.
///
/// # Safety
/// Once, on the installing thread, after [`initialize_rcb_clock`] and before
/// the paused clock is selected (`crate::trap::select_paused_clock`), with
/// no Tool callback active.
#[cfg(feature = "coordinator-rpc")]
pub(crate) unsafe fn pause_rcb_clock_for_installation() {
    crate::trap::set_paused_clock_descriptor(-1);
    crate::trap::set_paused_kick_descriptor(-1);
    TIMER_TARGET.set(0);
    TIMER_KICK.set(ptr::null_mut());
    let current = RCB_CLOCK.get();
    if current.is_null() {
        return;
    }
    // SAFETY: the installing thread's own bound counter.
    let clock = unsafe { &*current };
    let paused = unsafe {
        raw_syscall6(
            libc::SYS_ioctl,
            [
                clock.descriptor() as u64,
                u64::from(crate::trap::PERF_EVENT_IOC_DISABLE),
                0,
                0,
                0,
                0,
            ],
        )
    };
    let origin = if paused == 0 {
        read_paused(clock).ok()
    } else {
        None
    };
    let Some(origin) = origin else {
        // Unbound, not freed: its descriptor stays recorded as the runtime's.
        RCB_CLOCK.set(ptr::null_mut());
        RCB_CLOCK_AVAILABILITY.set(ClockAvailability::Unavailable);
        return;
    };
    RCB_COUNTER_ORIGIN.set(origin);
    RCB_HANDLER_ENTRY.set(0);
    RCB_HANDLER_DEDUCTION.set(0);
    crate::trap::set_paused_clock_descriptor(clock.descriptor());
    bind_kick();
}

/// Creates this thread's timer kick: an event of the clock's kind, created
/// disabled as a sampling event whose period is too long to overflow
/// (`reverie::InGuestRcbCounter::current_thread_disabled_sampling_with_syscall_gate`),
/// in a group of its own, whose overflow is sent to this thread as the timer
/// kick ([`deliver_overflows_as_kick`]). It moves to
/// the runtime's range and is recorded as the runtime's, as the clock is. It
/// stays disabled until a timer is armed, when its descriptor becomes the
/// boundaries' kick word (`crate::trap::PAUSED_KICK_FD`). Without it no timer
/// can be armed: the step that failed is kept by name, with its error
/// ([`TIMER_KICK_FAILURE`]), and [`arm_timer`]'s refusal reports both. A
/// kick created but unable to deliver its overflow stays recorded and
/// unbound, as an unusable clock does.
fn bind_kick() {
    TIMER_KICK.set(ptr::null_mut());
    match create_kick() {
        Ok(kick) => {
            TIMER_KICK_FAILURE.set(None);
            TIMER_KICK.set(Box::into_raw(Box::new(kick)));
        }
        Err(failure) => TIMER_KICK_FAILURE.set(Some(failure)),
    }
}

/// [`bind_kick`]'s steps, in order: create the kick, place its descriptor
/// ([`place_runtime_counter`]), and make its overflow the timer kick
/// ([`deliver_overflows_as_kick`]). The first that fails is returned by name.
fn create_kick() -> Result<reverie::InGuestRcbCounter, KickFailure> {
    // SAFETY: created on this thread for this thread, with the runtime's gate.
    let created = unsafe {
        reverie::InGuestRcbCounter::current_thread_disabled_sampling_with_syscall_gate(raw_syscall6)
    };
    let mut kick = match created {
        Ok(kick) => kick,
        Err(error) => return Err(KickFailure::errno("creating it", error.into_raw())),
    };
    if let Err(error) = place_runtime_counter(&mut kick) {
        return Err(KickFailure::of("placing its descriptor", &error));
    }
    if let Err(failure) = deliver_overflows_as_kick(kick.descriptor()) {
        std::mem::forget(kick);
        return Err(failure);
    }
    Ok(kick)
}

/// A step of [`bind_kick`] that failed: what it was, and its error, kept as
/// its errno, or as its kind when it carries none (a placement that finds
/// the record of runtime descriptors full, for example). Plain values only,
/// so the thread-local that holds it needs no destructor.
#[derive(Clone, Copy, Debug)]
struct KickFailure {
    step: &'static str,
    errno: Option<i32>,
    kind: io::ErrorKind,
}

impl KickFailure {
    /// `step` failed with `error`.
    fn of(step: &'static str, error: &io::Error) -> Self {
        Self {
            step,
            errno: error.raw_os_error(),
            kind: error.kind(),
        }
    }

    /// `step` failed with the errno `errno`.
    fn errno(step: &'static str, errno: i32) -> Self {
        Self::of(step, &io::Error::from_raw_os_error(errno))
    }

    /// `step`, a raw syscall, returned `result`, a failure: Linux's
    /// `-errno`, or any other value, which carries no errno.
    fn raw(step: &'static str, result: i64) -> Self {
        if result < 0 {
            Self::errno(step, -result as i32)
        } else {
            Self::of(step, &io::Error::from(io::ErrorKind::Other))
        }
    }

    /// The step's error, rebuilt from what was kept.
    fn error(self) -> io::Error {
        match self.errno {
            Some(errno) => io::Error::from_raw_os_error(errno),
            None => io::Error::from(self.kind),
        }
    }
}

/// [`arm_timer`]'s refusal when this thread has no timer kick: it names the
/// step of [`bind_kick`] that failed, and that step's error.
fn missing_kick() -> io::Error {
    let cause = match TIMER_KICK_FAILURE.get() {
        Some(failure) => format!("{} failed: {}", failure.step, failure.error()),
        None => "none was created".to_owned(),
    };
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!("this thread has no RCB timer kick ({cause}), so no timer can be armed"),
    )
}

/// Moves `counter`'s descriptor to the runtime's range where a number there
/// is free ([`crate::guest::protect::runtime_fd_minimums`]) and records it as
/// the runtime's ([`crate::guest::protect::record_runtime_fd`]), so the guest
/// cannot close, duplicate onto or otherwise reach it; all with signals
/// blocked, from the move's close of the first number to the check of that
/// number (`protect::record_if_open`).
fn place_runtime_counter(counter: &mut reverie::InGuestRcbCounter) -> io::Result<()> {
    let _blocked = crate::guest::protect::block_all_signals()?;
    let created = counter.descriptor();
    for minimum in crate::guest::protect::runtime_fd_minimums() {
        // SAFETY: the counter was just created on this thread and nothing
        // borrows its descriptor. Where no number is free in the runtime's
        // range it keeps the one perf_event_open gave it.
        let moved = unsafe { counter.move_descriptor_at_least(minimum) };
        if moved.is_ok() || counter.descriptor() != created {
            break;
        }
    }
    if counter.descriptor() != created {
        // The counter moved. Its first number is the same perf event, so if
        // it did not close (a seccomp filter the guest installed can fail
        // close, or report success without running it), the runtime keeps it
        // as its own too rather than leave it reachable.
        crate::guest::protect::record_if_open(created)?;
    }
    // Recorded before the guard restores the mask: a signal held during the
    // move is delivered then, and its handler must already find the counter
    // protected.
    crate::guest::protect::record_runtime_fd(counter.descriptor())
}

/// `fcntl` commands and the owner type for overflow signal delivery
/// (include/uapi/asm-generic/fcntl.h).
const F_SETSIG: libc::c_int = 10;
const F_SETOWN_EX: libc::c_int = 15;
const F_OWNER_TID: libc::c_int = 0;

/// `PERF_EVENT_IOC_PERIOD`: `_IOW('$', 4, __u64)` (include/uapi/linux/perf_event.h).
const PERF_EVENT_IOC_PERIOD: u64 = 0x4008_2404;

/// The `si_code` of an `F_SETSIG` signal for an error condition
/// (include/uapi/asm-generic/siginfo.h `POLL_ERR`): perf sends it when it puts
/// a pinned event it cannot schedule in the error state (kernel/events/core.c
/// sets `pending_kill = POLL_ERR` there).
const POLL_ERR: libc::c_int = 4;

/// Makes the counter on `fd` send its overflow to the calling thread as the
/// timer kick (`crate::trap::TIMER_KICK_SIGNAL`), through the trusted gate:
/// `F_SETOWN_EX` to this thread, `O_ASYNC`, `F_SETSIG`, in that order. The
/// first that fails (or the thread id's read, before them) is returned by
/// name with its errno, and none after it runs; without all three the clock
/// still counts but no timer can be armed.
fn deliver_overflows_as_kick(fd: libc::c_int) -> Result<(), KickFailure> {
    #[repr(C)]
    struct FOwnerEx {
        kind: libc::c_int,
        pid: libc::pid_t,
    }
    let tid = unsafe { raw_syscall6(libc::SYS_gettid, [0; 6]) };
    if tid <= 0 {
        return Err(KickFailure::raw("gettid", tid));
    }
    let owner = FOwnerEx {
        kind: F_OWNER_TID,
        pid: tid as libc::pid_t,
    };
    let fcntl = |step: &'static str, command: libc::c_int, argument: u64| {
        let result = unsafe {
            raw_syscall6(
                libc::SYS_fcntl,
                [fd as u64, command as u64, argument, 0, 0, 0],
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(KickFailure::raw(step, result))
        }
    };
    let signal = crate::trap::TIMER_KICK_SIGNAL as u64;
    fcntl("F_SETOWN_EX", F_SETOWN_EX, (&raw const owner) as u64)?;
    fcntl("F_SETFL O_ASYNC", libc::F_SETFL, libc::O_ASYNC as u64)?;
    fcntl("F_SETSIG", F_SETSIG, signal)
}

/// Gives the paused kick on `fd` the overflow period `period`
/// (`PERF_EVENT_IOC_PERIOD`). Linux restarts the countdown from the full
/// period at the event's next resume (kernel/events/core.c
/// `__perf_event_period` clears `period_left`), and keeps the count.
fn set_overflow_period(fd: libc::c_int, period: u64) -> io::Result<()> {
    let mut period = period;
    let result = unsafe {
        raw_syscall6(
            libc::SYS_ioctl,
            [
                fd as u64,
                PERF_EVENT_IOC_PERIOD,
                (&raw mut period) as u64,
                0,
                0,
                0,
            ],
        )
    };
    if result < 0 {
        Err(io::Error::from_raw_os_error(-result as i32))
    } else {
        Ok(())
    }
}

/// The overflow period the kick gets instead of a shorter one that Linux
/// refuses. Linux refuses (`EINVAL`) a sampling period that the CPU model's
/// own minimum would raise (arch/x86/events/core.c `x86_pmu_check_period`,
/// through the model's `limit_period`), and some Intel models raise every
/// period below 32 (arch/x86/events/intel/core.c `nhm_limit_period`).
const KICK_PERIOD_FLOOR: u64 = 32;

/// Gives the paused kick the overflow period `rcbs` through `program`
/// ([`set_overflow_period`] on its descriptor), and returns the period it
/// got: `rcbs`, or [`KICK_PERIOD_FLOOR`] when Linux refuses `rcbs` as shorter
/// than the CPU model allows. That refusal is `EINVAL` for a period below the
/// floor, which for a nonzero period of a fixed-period sampling event such as
/// the kick only the model's check returns (kernel/events/core.c
/// `perf_event_period`). Any other refusal is returned, and so is a refusal
/// of the floor itself.
fn program_kick_period(
    rcbs: u64,
    mut program: impl FnMut(u64) -> io::Result<()>,
) -> io::Result<u64> {
    match program(rcbs) {
        Err(error) if rcbs < KICK_PERIOD_FLOOR && error.raw_os_error() == Some(libc::EINVAL) => {
            program(KICK_PERIOD_FLOOR).map(|()| KICK_PERIOD_FLOOR)
        }
        programmed => programmed.map(|()| rcbs),
    }
}

/// Arms this thread's single imprecise timer (`Guest::set_timer`): the kick
/// arrives once the guest has retired at least `rcbs` more conditional
/// branches, at the guest instruction it interrupts, and the runtime then runs
/// `Tool::handle_timer_event` there. The kick gets the period `rcbs` while it
/// is paused, and its descriptor becomes the boundaries' kick word, so it
/// counts from the next return to guest code exactly the branches the clock
/// counts. Where Linux refuses a period that short, the kick gets
/// [`KICK_PERIOD_FLOOR`] instead ([`program_kick_period`]) and the target
/// stays `rcbs` branches on: the kick then comes later than the target and
/// finds the clock past it, which "at least" allows. Arming again replaces
/// the timer, and the next Tool callback of any kind cancels it. `EINVAL`
/// for 0; `ENOSYS` without the paused clock; an `Unsupported` error naming
/// the step that failed, and its error, when this thread has no kick
/// ([`missing_kick`]); the lost kick's error ([`lost_kick`]) once Linux could
/// not schedule it; the clock's own error when it is unavailable or lost;
/// and the errno of a period change Linux refuses, the floor's included.
pub fn arm_timer(rcbs: u64) -> io::Result<()> {
    if !paused() {
        return Err(io::Error::from_raw_os_error(libc::ENOSYS));
    }
    if rcbs == 0 {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    if rcb_clock()?.is_none() {
        return Err(unavailable_clock());
    }
    if crate::trap::paused_kick_lost() {
        return Err(lost_kick());
    }
    let kick = TIMER_KICK.get();
    if kick.is_null() {
        return Err(missing_kick());
    }
    // SAFETY: this thread's own bound kick, borrowed only here.
    let kick = unsafe { &*kick }.descriptor();
    // A kick Linux put in its error state at an earlier enable, without a
    // signal that reached its handler, reads as end of file here, paused.
    if !crate::trap::paused_counter_reads(kick) {
        crate::trap::mark_paused_kick_lost();
        return Err(lost_kick());
    }
    let now = read_guest_rcb_clock()?;
    let target = now
        .checked_add(rcbs)
        .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
    program_kick_period(rcbs, |period| set_overflow_period(kick, period))?;
    TIMER_TARGET.set(target);
    crate::trap::set_paused_kick_descriptor(kick);
    Ok(())
}

/// Cancels an armed timer: a Tool callback of any kind is a stop, and the
/// `Guest::set_timer` contract cancels the timer at every stop. The kick
/// word goes back to -1, so the boundaries no longer resume the kick, which
/// the entry that began this stop has already paused.
fn cancel_timer() {
    if TIMER_TARGET.get() != 0 {
        TIMER_TARGET.set(0);
        crate::trap::set_paused_kick_descriptor(-1);
    }
}

/// Forgets the timer a fork child inherited: its copy of the kick's
/// descriptor names its parent's event, which the child's boundaries must
/// never pause or resume, and its parent's armed target is not its own. The
/// child creates its own kick when it binds its clock ([`initialize_rcb_clock`]).
/// The inherited kick is unbound, not freed: its descriptor stays recorded.
pub(crate) fn forget_inherited_timer() {
    TIMER_TARGET.set(0);
    TIMER_KICK.set(ptr::null_mut());
    crate::trap::set_paused_kick_descriptor(-1);
}

static DUE_KICKS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static STALE_KICKS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The timer kicks this process has judged so far: (due, stale). A due kick
/// found the clock at or past the armed target and ran the timer callback; a
/// stale one found no timer armed, or one armed again since, and resumed the
/// guest. For diagnostics and tests.
pub fn timer_kick_counts() -> (u64, u64) {
    (
        DUE_KICKS.load(core::sync::atomic::Ordering::Relaxed),
        STALE_KICKS.load(core::sync::atomic::Ordering::Relaxed),
    )
}

/// The exit status when a timer kick interrupted runtime code. The runtime
/// holds the kick in every context of its own, so this means that hold was
/// broken; the clock and the Tool's state would no longer be the guest's.
pub const TIMER_KICK_IN_RUNTIME_STATUS: i32 = 114;

/// Ends the process with [`TIMER_KICK_IN_RUNTIME_STATUS`] after writing
/// `message`, which says where the kick landed.
fn timer_kick_in_runtime(message: &[u8]) -> ! {
    end_process(TIMER_KICK_IN_RUNTIME_STATUS, message)
}

/// Ends the process with `status` after writing `message`, which names why,
/// to standard error through the trusted gate: safe in the kick's signal
/// context.
fn end_process(status: i32, message: &[u8]) -> ! {
    unsafe {
        raw_syscall6(
            libc::SYS_write,
            [
                libc::STDERR_FILENO as u64,
                message.as_ptr() as u64,
                message.len() as u64,
                0,
                0,
                0,
            ],
        );
        crate::guest::support::exit_now(status)
    }
}

const KICK_AT_RUNTIME_ENTRY: &[u8] = b"reverie-inguest: a timer kick interrupted a runtime signal \
entry, whose action did not hold it; the process ends\n";
const KICK_IN_RUNTIME: &[u8] =
    b"reverie-inguest: a timer kick interrupted the runtime's own code, \
which holds it in every context; the process ends\n";
const KICK_IN_RUNTIME_ASM: &[u8] = b"reverie-inguest: a timer kick interrupted the runtime's \
assembly around guest code (the call around a guest SIGALRM handler, the restorer, or their \
syscall gate), where the runtime holds it; the process ends\n";
const KICK_MALFORMED: &[u8] = b"reverie-inguest: the timer kick's handler was entered without \
the kick's own frame; the process ends\n";
// A due kick that cannot reach the timer callback ends the process with
// status 126, as the runtime's other unusable signal frames do.
const KICK_FRAME_INVALID: &[u8] = b"reverie-inguest: a due timer kick's signal frame did not \
validate, so the timer callback cannot run; the process ends\n";
const KICK_CONTINUATION_BUSY: &[u8] = b"reverie-inguest: a due timer kick found the \
continuation not ready, or holding another pending event, so the timer callback cannot run; \
the process ends\n";
const KICK_FRAME_UNCAPTURED: &[u8] = b"reverie-inguest: a due timer kick's frame could not be \
captured for the timer callback, and may be partly changed; the process ends\n";

/// The handler of the paused clock's timer kick, entered through the
/// paused-clock prefix (`reverie_inguest_paused_timer_kick`), so the clock
/// and the kick are already paused. The runtime holds the kick in every
/// context of its own, so it can interrupt only guest code; anything else
/// ends the process ([`interrupted_runtime`]). A kick is due when a timer is
/// armed and the clock has reached its target: the frame then enters the
/// continuation, which runs `Tool::handle_timer_event` in ordinary context and
/// resumes the guest where it was. Any other kick is stale (the timer was
/// cancelled, or armed again after the overflow), and the guest resumes at
/// once. A kick Linux could not schedule sends this signal with `POLL_ERR`
/// at each enable, without counting, and stays in Linux's error state
/// ([`kick_in_error_state`]): the kick is then lost by name
/// (`crate::trap::paused_kick_lost`), and a timer armed now is due at once,
/// even before its target, rather than waiting for a kick that cannot come
/// (the in-guest `Guest::set_timer` states that early delivery). Only that
/// state makes a `POLL_ERR` signal the kick's: any other SIGSTKFLT with that
/// `si_code` (from a guest's `F_SETSIG` on a descriptor of its own, or its
/// `rt_sigqueueinfo` to itself, which Linux allows for an `si_code` of 0 or
/// more) is judged as an ordinary kick.
///
/// # Safety
/// Only the kernel calls this, on the kick it delivers to this thread.
pub(crate) unsafe extern "C" fn timer_kick_handler(
    signal: libc::c_int,
    info: *mut libc::siginfo_t,
    context: *mut libc::c_void,
) {
    if signal != crate::trap::TIMER_KICK_SIGNAL || info.is_null() || context.is_null() {
        timer_kick_in_runtime(KICK_MALFORMED);
    }
    // SAFETY: this invocation's own kernel frame.
    if let Some(message) = unsafe { interrupted_runtime(context) } {
        timer_kick_in_runtime(message);
    }
    // SAFETY: this invocation's own kernel siginfo.
    let errored = unsafe { (*info).si_code } == POLL_ERR && kick_in_error_state();
    if errored {
        crate::trap::mark_paused_kick_lost();
    }
    let target = TIMER_TARGET.get();
    // A clock that cannot be read counts as expired: the callback then sees
    // the clock's own error rather than a timer that never fires.
    let due = target != 0 && (errored || read_guest_rcb_clock().map_or(true, |now| now >= target));
    if !due {
        STALE_KICKS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        // SAFETY: this invocation's own frame, which resumes the guest.
        unsafe { crate::trap::resume_guest_counting(info) };
        return;
    }
    DUE_KICKS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    use crate::guest::isa::Isa;
    // SAFETY: this invocation's own kernel frame; runtime memory is open.
    let Ok(mut frame) =
        (unsafe { crate::trap::frame::SignalFrame::from_timer_kick(context, info) })
    else {
        end_process(126, KICK_FRAME_INVALID)
    };
    // SAFETY: the kick's own frame, which interrupted guest code.
    match unsafe { crate::guest::continuation::prepare_timer_signal(&mut frame) } {
        Ok(Some(entry)) => crate::guest::isa::NativeIsa::set_frame_resume(&mut frame, entry),
        Ok(None) => end_process(126, KICK_CONTINUATION_BUSY),
        Err(_) => end_process(126, KICK_FRAME_UNCAPTURED),
    }
}

/// Whether this thread's timer kick is in Linux's error state: a pinned
/// event the PMU could not schedule, whose read returns end of file rather
/// than its count (`crate::trap::paused_counter_reads`). The kick is paused
/// here, as in every runtime context. False when this thread has no kick.
fn kick_in_error_state() -> bool {
    let kick = TIMER_KICK.get();
    // SAFETY: this thread's own bound kick, borrowed only here.
    !kick.is_null() && !crate::trap::paused_counter_reads(unsafe { &*kick }.descriptor())
}

/// Where the kick whose kernel frame is `context` interrupted runtime code
/// rather than guest code, as the message that ends the process; `None` for
/// guest code. Runtime code is, in the order checked: the first instruction
/// of a runtime signal entry, where the kernel puts a kick it delivers on top
/// of a runtime signal whose action does not hold it
/// (`crate::trap::is_paused_runtime_entry`); anything while this thread is
/// inside the SIGSYS handler, a Tool callback or a captured call's
/// continuation; and any instruction of the runtime's assembly around guest
/// code, which runs with none of those flags set: the call around a guest
/// SIGALRM handler, the restorer, and the gate through which they pause and
/// resume the counters (`crate::trap::is_paused_runtime_asm`). The flags come
/// before the assembly because the gate's `syscall` and the jump after it are
/// the trusted gate's, which every runtime syscall runs, a flagged context's
/// too (a Tool callback's blocking wait, for one): a kick there under a flag
/// is a kick in the runtime's own code. The runtime may be linked into the
/// guest's own image, so a range of its whole image cannot tell the two
/// apart; only those named assembly symbols can be told apart by address.
/// The SIGALRM trampoline's Rust body runs with no flag set and at no named
/// address, so none of the three checks recognizes it: there only the
/// trampoline's action holds the kick. A nested SIGALRM handler's return
/// gives the guest its mask without the kick, so inside an outer activation
/// the kick is no longer held after it; a kick that then lands in the outer
/// call's assembly or the gate ends the process here, by name, rather than
/// being judged as guest code.
///
/// # Safety
/// `context` must be this invocation's kernel `ucontext_t`.
unsafe fn interrupted_runtime(context: *mut libc::c_void) -> Option<&'static [u8]> {
    #[cfg(target_arch = "x86_64")]
    let ip = {
        // `uc_mcontext.gregs[REG_RIP]`, after `uc_flags`, `uc_link` and
        // `uc_stack` (Linux's x86-64 `ucontext_t`).
        const UC_RIP_OFFSET: usize = 40 + 8 * libc::REG_RIP as usize;
        let ip = unsafe {
            context
                .cast::<u8>()
                .add(UC_RIP_OFFSET)
                .cast::<u64>()
                .read_unaligned()
        };
        if crate::trap::is_paused_runtime_entry(ip) {
            return Some(KICK_AT_RUNTIME_ENTRY);
        }
        ip
    };
    #[cfg(not(target_arch = "x86_64"))]
    let _ = context;
    if crate::trap::in_sigsys_handler()
        || crate::guest::support::tool_callback_active()
        || crate::guest::continuation::call_in_progress()
    {
        return Some(KICK_IN_RUNTIME);
    }
    // Only after the flags: the trusted gate's two instructions here are
    // every runtime syscall's, a flagged context's included.
    #[cfg(target_arch = "x86_64")]
    if crate::trap::is_paused_runtime_asm(ip) {
        return Some(KICK_IN_RUNTIME_ASM);
    }
    None
}

#[cfg(target_arch = "x86_64")]
crate::trap::paused_clock_entry!("reverie_inguest_paused_timer_kick", timer_kick_handler);

// Installed only where the paused clock can be selected
// (`tool_install::install_paused_timer`): never with fixed gates compiled.
#[cfg(all(
    target_arch = "x86_64",
    feature = "coordinator-rpc",
    not(feature = "fixed-syscall-gates")
))]
unsafe extern "C" {
    fn reverie_inguest_paused_timer_kick(
        signal: libc::c_int,
        info: *mut libc::siginfo_t,
        context: *mut libc::c_void,
    );
}

/// The timer kick's signal entry: the paused-clock prefix, then
/// [`timer_kick_handler`].
#[cfg(all(
    target_arch = "x86_64",
    feature = "coordinator-rpc",
    not(feature = "fixed-syscall-gates")
))]
pub(crate) fn timer_kick_entry()
-> unsafe extern "C" fn(libc::c_int, *mut libc::siginfo_t, *mut libc::c_void) {
    reverie_inguest_paused_timer_kick
}

/// The error every read of a paused clock returns once its counter was found
/// unable to count (`crate::trap::paused_clock_lost`).
fn lost_clock() -> io::Error {
    io::Error::other(
        "the paused RCB counter stopped counting while guest code ran (a pinned perf event \
         the PMU could not schedule), so guest branches are missing from the clock",
    )
}

/// The error every timer arm returns once the kick was found unable to count
/// (`crate::trap::paused_kick_lost`).
fn lost_kick() -> io::Error {
    io::Error::other(
        "the timer's RCB kick counter could not count while guest code ran (a pinned perf \
         event the PMU could not schedule), so no timer can be delivered",
    )
}

/// Bind an explicitly disabled clock for the authenticated no-RCB private image.
/// This does not probe hardware or pretend that a PMU setup attempt failed.
///
/// # Safety
/// The caller must qualify the actual image/config as requiring neither RCB
/// time nor preemption, on its exclusive initializing thread before Guest or
/// any callback runs. This is not a fallback for a requested RCB feature.
#[cfg(feature = "exec-private-init")]
pub unsafe fn disable_rcb_clock_for_current_thread() -> io::Result<()> {
    if !RCB_CLOCK.get().is_null() || RCB_HANDLER_DEPTH.get() != 0 {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "cannot disable an existing counter or active RCB handler",
        ));
    }
    let owner = unsafe { raw_syscall6(libc::SYS_gettid, [0; 6]) } as libc::pid_t;
    if owner <= 0 {
        return Err(io::Error::other(
            "cannot bind disabled RCB clock to current thread",
        ));
    }
    RCB_CLOCK_OWNER.set(owner);
    RCB_CLOCK_AVAILABILITY.set(ClockAvailability::Disabled);
    RCB_HANDLER_ENTRY.set(0);
    RCB_HANDLER_DEDUCTION.set(0);
    RCB_COUNTER_ORIGIN.set(0);
    RCB_CLOCK_OFFSET.set(0);
    RCB_CLOCK_RESTORED.set(false);
    Ok(())
}

/// Bind an already-created counter to the current thread's clock.
///
/// This narrow input seam lets a caller retain the counter's actual reader and
/// syscall gate; it does not install instrumentation or admit an exec mode.
/// There is no production caller. The usual initializer remains unchanged.
///
/// # Safety
///
/// The counter must belong to this calling thread and its syscall gate must
/// remain valid. The caller must exclude guest execution and reentrant clock
/// reads while replacing the binding.
pub unsafe fn initialize_rcb_clock_with_counter(
    counter: reverie::InGuestRcbCounter,
) -> io::Result<()> {
    // The caller may already hold the counter's number (its boundary
    // controls), so it keeps it; the runtime still records it as its own.
    initialize_rcb_clock_with(|| Ok(counter), false)
}

/// Binds the counter `create` returns to the calling thread. With `place`, the
/// counter's descriptor first moves to the runtime's range
/// ([`crate::guest::protect::runtime_fd_minimums`]) where a number there is free;
/// either way the runtime records it as its own
/// ([`crate::guest::protect::record_runtime_fd`]), so the guest cannot close,
/// duplicate onto or otherwise reach it.
fn initialize_rcb_clock_with(
    create: impl FnOnce() -> Result<reverie::InGuestRcbCounter, reverie::Errno>,
    place: bool,
) -> io::Result<()> {
    // Whatever binding allocates (the counter's box, and the PMU builder's
    // and environment overrides' own buffers) comes from the private Tool
    // heap, never the guest's malloc: a fork child binds its counter from the
    // syscall hook's exit path, outside any Tool callback, and whether binding
    // succeeds depends on the host's PMU, so an allocation through the guest's
    // malloc there would make the child's heap layout depend on the host.
    let _private_allocations = crate::guest::alloc::enter_dispatch();
    let owner = unsafe { raw_syscall6(libc::SYS_gettid, [0; 6]) } as libc::pid_t;
    if owner <= 0 {
        return Err(io::Error::last_os_error());
    }
    // A fork child can first discover that its inherited counter has the wrong
    // owner from inside the still-active fork callback. Preserve that callback
    // depth while replacing the counter; resetting it would make the outer
    // leave underflow after child reconstruction completes.
    let active_depth = RCB_HANDLER_DEPTH.get();
    // Publish an unavailable sentinel before creating the perf event. When a
    // fork child first initializes after seccomp is active, the builder's own
    // syscalls can re-enter an already-patched syscall hook; that nested hook
    // must observe this owner as initialized instead of recursively creating
    // another counter.
    RCB_CLOCK.set(ptr::null_mut());
    RCB_CLOCK_OWNER.set(owner);
    RCB_CLOCK_AVAILABILITY.set(ClockAvailability::Unavailable);
    RCB_HANDLER_ENTRY.set(0);
    RCB_HANDLER_DEDUCTION.set(0);
    RCB_HANDLER_DEPTH.set(active_depth);
    RCB_COUNTER_ORIGIN.set(0);
    RCB_CLOCK_OFFSET.set(0);
    RCB_CLOCK_RESTORED.set(false);
    if paused() {
        // A fork child binding its own counter: until it is bound the
        // boundaries control nothing (the fork already cleared the words),
        // and a loss its parent recorded is not this counter's or this kick's.
        // Its parent's timer is not its own either.
        crate::trap::set_paused_clock_descriptor(-1);
        crate::trap::set_paused_kick_descriptor(-1);
        crate::trap::clear_paused_clock_lost();
        crate::trap::clear_paused_kick_lost();
        TIMER_TARGET.set(0);
        TIMER_KICK.set(ptr::null_mut());
    }
    let mut clock = match create() {
        Ok(clock) => clock,
        // The in-guest clock is optional. CPU discovery, perf-event setup,
        // mmap, reset, and enable failures all mean unavailable, not a failed
        // Tool installation.
        Err(_) => return Ok(()),
    };
    if place {
        place_runtime_counter(&mut clock)?;
    } else {
        crate::guest::protect::record_runtime_fd(clock.descriptor())?;
    }
    // The paused clock subtracts nothing, so it records no entry sample.
    let active_entry = if active_depth == 0 || paused() {
        0
    } else {
        clock
            .read()
            .map_err(|error| io::Error::from_raw_os_error(error.into_raw()))?
    };
    if paused() {
        // Created paused: the restorer's resume on this thread's next return
        // to guest code starts it, through this descriptor. The kick is
        // created with it, disabled until a timer is armed.
        crate::trap::set_paused_clock_descriptor(clock.descriptor());
        bind_kick();
    }
    RCB_CLOCK.set(Box::into_raw(Box::new(clock)));
    RCB_CLOCK_OWNER.set(owner);
    RCB_CLOCK_AVAILABILITY.set(ClockAvailability::Available);
    RCB_HANDLER_ENTRY.set(active_entry);
    RCB_HANDLER_DEDUCTION.set(0);
    RCB_HANDLER_DEPTH.set(active_depth);
    Ok(())
}

/// Moves this thread's own performance-counter descriptor off `fd`, a number a
/// guest `dup2`, `dup3` or `F_DUPFD` is about to take
/// (protect::make_room_for_guest_descriptor), to a free number in the
/// runtime's range, closing `fd` and recording the new number in its place.
/// The counter is the clock or the paused clock's timer kick, and its
/// boundary word follows it. Returns the new number, or `None` when `fd` is
/// neither of this thread's bound counters (an inherited copy in a fork child
/// that has not re-bound yet is not). Fails, moving nothing, when no number is
/// free. The caller blocks every signal (protect::block_all_signals); every
/// syscall here goes through the counter's own syscall gate.
pub fn relocate_rcb_counter(fd: libc::c_int) -> io::Result<Option<libc::c_int>> {
    let owner = unsafe { raw_syscall6(libc::SYS_gettid, [0; 6]) } as libc::pid_t;
    let current = RCB_CLOCK.get();
    if current.is_null() || RCB_CLOCK_OWNER.get() != owner {
        return Ok(None);
    }
    let kick = TIMER_KICK.get();
    // SAFETY: the bound counter and kick belong to this thread (threads are
    // refused on these backends), and no borrow of either is live while the
    // runtime dispatches a guest syscall: their readers return before the
    // dispatch reaches the descriptor protections.
    let (counter, is_kick) = if unsafe { &*current }.descriptor() == fd {
        (unsafe { &mut *current }, false)
    } else if !kick.is_null() && unsafe { &*kick }.descriptor() == fd {
        (unsafe { &mut *kick }, true)
    } else {
        return Ok(None);
    };
    for minimum in crate::guest::protect::runtime_fd_minimums() {
        // SAFETY: as above; no boundary_fd borrow is held outside tests.
        let moved = unsafe { counter.move_descriptor_at_least(minimum) };
        if moved.is_ok() || counter.descriptor() != fd {
            break;
        }
    }
    let moved = counter.descriptor();
    if moved == fd {
        return Err(io::Error::from_raw_os_error(libc::EMFILE));
    }
    // Before the caller lets signals in again: the old number is about to be
    // the guest's, and the boundaries must control the counter and the kick,
    // never whatever the guest puts there.
    if is_kick {
        if crate::trap::paused_kick_descriptor() == fd {
            crate::trap::set_paused_kick_descriptor(moved);
        }
    } else if paused() {
        crate::trap::set_paused_clock_descriptor(moved);
    }
    crate::guest::protect::replace_recorded_fd(fd, moved)?;
    Ok(Some(moved))
}

/// Capture the actual guest-only counter value for an inactive continuation.
pub fn snapshot_rcb_clock() -> io::Result<RcbClockSnapshot> {
    Ok(RcbClockSnapshot {
        guest_count: read_guest_rcb_clock()?,
    })
}

/// Continue a saved count using the newly bound counter's current origin.
///
/// The caller must run this at its accounting boundary before resuming guest
/// work, after binding a fresh counter. Restoration is allowed once per binding
/// and neither resets nor reprograms the perf event. If a Tool callback is
/// active, its remaining branches are still excluded by the existing handler
/// accounting. Subsequent guest branches advance one tick at a time from the
/// saved count. Tool logical-time restoration remains the owner's obligation.
/// No production exec path calls this function.
pub fn restore_rcb_clock(snapshot: RcbClockSnapshot) -> io::Result<()> {
    let Some(clock) = rcb_clock()? else {
        return Err(unavailable_clock());
    };
    if RCB_CLOCK_RESTORED.get() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "LiteInst RCB clock was already restored for this binding",
        ));
    }
    let sample = if paused() {
        read_paused(clock)?
    } else {
        clock
            .read()
            .map_err(|error| io::Error::from_raw_os_error(error.into_raw()))?
    };
    RCB_COUNTER_ORIGIN.set(sample);
    RCB_CLOCK_OFFSET.set(snapshot.guest_count);
    RCB_HANDLER_ENTRY.set(if RCB_HANDLER_DEPTH.get() == 0 || paused() {
        0
    } else {
        sample
    });
    RCB_HANDLER_DEDUCTION.set(0);
    RCB_CLOCK_RESTORED.set(true);
    Ok(())
}

fn unavailable_clock() -> io::Error {
    #[cfg(feature = "exec-private-init")]
    if RCB_CLOCK_AVAILABILITY.get() == ClockAvailability::Disabled {
        return io::Error::new(
            io::ErrorKind::Unsupported,
            "RCB clock is explicitly disabled for this no-RCB image",
        );
    }
    io::Error::new(
        io::ErrorKind::Unsupported,
        "LiteInst in-guest RCB clock is unavailable on this host",
    )
}

fn rcb_clock() -> io::Result<Option<&'static reverie::InGuestRcbCounter>> {
    let owner = unsafe { raw_syscall6(libc::SYS_gettid, [0; 6]) } as libc::pid_t;
    #[cfg(feature = "exec-private-init")]
    if RCB_CLOCK_AVAILABILITY.get() == ClockAvailability::Disabled && RCB_CLOCK_OWNER.get() != owner
    {
        // A different birth/thread is outside this binding, never permission
        // to lazily allocate a PMU behind the authenticated no-RCB contract.
        return Err(unavailable_clock());
    }
    if RCB_CLOCK_OWNER.get() != owner {
        // A fork/clone child inherits the parent's TLS bytes, including an fd
        // that still measures the parent thread. Close a fork child's copy of
        // that descriptor (leaving the handle's memory leaked, as before) and
        // bind a fresh PMU event to this calling thread. Binding is the
        // runtime's own code, not the guest's: it reads CPUID (PMU discovery),
        // which must run natively, as inside a Tool callback, rather than be
        // emulated through the fallback continuation, which a fork child can
        // still be running when it first gets here.
        // In a fork child this first read comes after the child's Tool was
        // constructed, provided the Tool code that runs before construction
        // reads no clock and makes no guest libc call, and the forking
        // handler does not complete in the poll that forked (the ordering
        // contract on host.rs `finish_fork_child`). A Tool may have re-placed
        // its recorded descriptors there, under this pid, so the close below
        // leaves them.
        let _runtime_code = crate::guest::support::ToolCallbackGuard::enter();
        crate::guest::protect::close_inherited_runtime_fds()?;
        initialize_rcb_clock()?;
    }
    let current = RCB_CLOCK.get();
    if current.is_null() {
        debug_assert_ne!(RCB_CLOCK_AVAILABILITY.get(), ClockAvailability::Available);
        Ok(None)
    } else {
        Ok(Some(unsafe { &*current }))
    }
}

/// Mark entry into an ordinary-context tool callback: branches retired until
/// the matching [`leave_rcb_handler`] are the Tool's, not the guest's.
pub fn enter_rcb_handler() -> io::Result<()> {
    let Some(clock) = rcb_clock()? else {
        RCB_HANDLER_DEPTH.set(RCB_HANDLER_DEPTH.get().saturating_add(1));
        return Ok(());
    };
    if paused() {
        // The paused counter already excludes the callback. The outermost
        // callback is a stop, which cancels an armed timer.
        if RCB_HANDLER_DEPTH.get() == 0 {
            cancel_timer();
        }
        RCB_HANDLER_DEPTH.set(RCB_HANDLER_DEPTH.get().saturating_add(1));
        return Ok(());
    }
    let sample = clock
        .read()
        .map_err(|error| io::Error::from_raw_os_error(error.into_raw()))?;
    if RCB_HANDLER_DEPTH.get() == 0 {
        RCB_HANDLER_ENTRY.set(sample);
    }
    RCB_HANDLER_DEPTH.set(RCB_HANDLER_DEPTH.get().saturating_add(1));
    Ok(())
}

/// Deduct all RCBs retired while the outermost tool callback was active.
pub fn leave_rcb_handler() -> io::Result<()> {
    let depth = RCB_HANDLER_DEPTH.get();
    if depth == 0 {
        return Err(io::Error::other("LiteInst RCB handler depth underflow"));
    }
    RCB_HANDLER_DEPTH.set(depth - 1);
    if depth != 1 {
        return Ok(());
    }
    // Still looked up with the paused clock: in a fork child this is where
    // the child binds its own counter before it first runs guest code.
    let Some(clock) = rcb_clock()? else {
        return Ok(());
    };
    if paused() {
        return Ok(());
    }
    let sample = clock
        .read()
        .map_err(|error| io::Error::from_raw_os_error(error.into_raw()))?;
    RCB_HANDLER_DEDUCTION.set(
        RCB_HANDLER_DEDUCTION
            .get()
            .saturating_add(sample.saturating_sub(RCB_HANDLER_ENTRY.get())),
    );
    RCB_HANDLER_ENTRY.set(0);
    Ok(())
}

/// Return guest-only RCB time, excluding all completed and currently-active
/// LiteInst handler branches.
pub fn read_guest_rcb_clock() -> io::Result<u64> {
    let Some(clock) = rcb_clock()? else {
        return Err(unavailable_clock());
    };
    if paused() {
        return read_paused(clock)?
            .saturating_sub(RCB_COUNTER_ORIGIN.get())
            .checked_add(RCB_CLOCK_OFFSET.get())
            .ok_or_else(|| io::Error::other("LiteInst continued RCB clock overflow"));
    }
    let sample = clock
        .read()
        .map_err(|error| io::Error::from_raw_os_error(error.into_raw()))?;
    let active = if RCB_HANDLER_DEPTH.get() == 0 {
        0
    } else {
        sample.saturating_sub(RCB_HANDLER_ENTRY.get())
    };
    sample
        .saturating_sub(RCB_COUNTER_ORIGIN.get())
        .saturating_sub(RCB_HANDLER_DEDUCTION.get())
        .saturating_sub(active)
        .checked_add(RCB_CLOCK_OFFSET.get())
        .ok_or_else(|| io::Error::other("LiteInst continued RCB clock overflow"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_optional_rcb_setup_error_takes_the_real_unavailable_path() {
        let owner = unsafe { raw_syscall6(libc::SYS_gettid, [0; 6]) } as libc::pid_t;
        assert!(owner > 0);
        for error in [
            reverie::Errno::EACCES,
            reverie::Errno::EPERM,
            reverie::Errno::ENODEV,
            reverie::Errno::EOPNOTSUPP,
            reverie::Errno::EINVAL,
            reverie::Errno::EMFILE,
            reverie::Errno::ENFILE,
            reverie::Errno::EBUSY,
            reverie::Errno::EIO,
        ] {
            initialize_rcb_clock_with(|| Err(error), true).unwrap();
            assert!(RCB_CLOCK.get().is_null());
            assert_eq!(RCB_CLOCK_AVAILABILITY.get(), ClockAvailability::Unavailable);
            assert_eq!(RCB_CLOCK_OWNER.get(), owner);
            assert_eq!(RCB_COUNTER_ORIGIN.get(), 0);
            assert_eq!(RCB_CLOCK_OFFSET.get(), 0);
            assert!(!RCB_CLOCK_RESTORED.get());
            assert_eq!(
                snapshot_rcb_clock().unwrap_err().kind(),
                io::ErrorKind::Unsupported
            );
            assert_eq!(
                restore_rcb_clock(RcbClockSnapshot { guest_count: 73 })
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::Unsupported
            );
        }
    }

    /// A kick period Linux refuses as shorter than the CPU model allows is
    /// programmed at the floor instead, and nothing else changes: a period
    /// Linux accepts is programmed as asked, once; any other refusal, and an
    /// `EINVAL` at or above the floor, is returned as it came; and when Linux
    /// refuses the floor too, that refusal is returned.
    #[test]
    fn a_kick_period_refused_as_too_short_is_programmed_at_the_floor() {
        let einval = || io::Error::from_raw_os_error(libc::EINVAL);

        let mut asked = Vec::new();
        let programmed = program_kick_period(2, |period| {
            asked.push(period);
            Ok(())
        });
        assert_eq!(programmed.unwrap(), 2);
        assert_eq!(asked, [2]);

        let mut asked = Vec::new();
        let programmed = program_kick_period(2, |period| {
            asked.push(period);
            if period < KICK_PERIOD_FLOOR {
                Err(einval())
            } else {
                Ok(())
            }
        });
        assert_eq!(programmed.unwrap(), KICK_PERIOD_FLOOR);
        assert_eq!(asked, [2, KICK_PERIOD_FLOOR]);

        let mut asked = Vec::new();
        let refused = program_kick_period(2, |period| {
            asked.push(period);
            Err(io::Error::from_raw_os_error(libc::EBADF))
        });
        assert_eq!(refused.unwrap_err().raw_os_error(), Some(libc::EBADF));
        assert_eq!(asked, [2]);

        let mut asked = Vec::new();
        let refused = program_kick_period(KICK_PERIOD_FLOOR, |period| {
            asked.push(period);
            Err(einval())
        });
        assert_eq!(refused.unwrap_err().raw_os_error(), Some(libc::EINVAL));
        assert_eq!(asked, [KICK_PERIOD_FLOOR]);

        let mut asked = Vec::new();
        let refused = program_kick_period(2, |period| {
            asked.push(period);
            Err(einval())
        });
        assert_eq!(refused.unwrap_err().raw_os_error(), Some(libc::EINVAL));
        assert_eq!(asked, [2, KICK_PERIOD_FLOOR]);
    }

    /// A kick at the trusted gate's `syscall`, or at the address after it, is
    /// a kick in the runtime's own code while a flag says this thread runs
    /// that code (a Tool callback here), since every runtime syscall goes
    /// through that gate; only with no flag set is it one in the runtime's
    /// assembly around guest code. `interrupted_runtime` reads the flags
    /// first; were the address read first, the flagged case would be named a
    /// kick in that assembly. Without fixed gates, so that no publication of
    /// theirs can move the gate while the test runs.
    #[test]
    #[cfg(all(target_arch = "x86_64", not(feature = "fixed-syscall-gates")))]
    fn a_kick_at_the_trusted_gate_under_a_flag_is_in_the_runtimes_own_code() {
        const UC_RIP_OFFSET: usize = 40 + 8 * libc::REG_RIP as usize;
        let gate = crate::trap::trusted_gate();
        for ip in [gate.syscall_ip, gate.return_ip] {
            let mut frame = [0_u8; 256];
            frame[UC_RIP_OFFSET..UC_RIP_OFFSET + 8].copy_from_slice(&ip.to_ne_bytes());
            let context = frame.as_mut_ptr().cast::<libc::c_void>();
            // SAFETY: laid out as Linux's x86-64 `ucontext_t` as far as RIP,
            // the only field read.
            let unflagged = unsafe { interrupted_runtime(context) };
            assert_eq!(unflagged, Some(KICK_IN_RUNTIME_ASM), "{ip:#x}");
            let callback = crate::guest::support::ToolCallbackGuard::enter();
            // SAFETY: as above.
            let flagged = unsafe { interrupted_runtime(context) };
            drop(callback);
            assert_eq!(flagged, Some(KICK_IN_RUNTIME), "{ip:#x}");
        }
    }

    #[test]
    #[cfg(feature = "exec-private-init")]
    fn explicit_no_rcb_binding_survives_real_handler_accounting() {
        std::thread::spawn(|| {
            let owner = unsafe { raw_syscall6(libc::SYS_gettid, [0; 6]) } as libc::pid_t;
            // SAFETY: fresh isolated thread, no active handler or guest work.
            unsafe { disable_rcb_clock_for_current_thread() }.unwrap();
            assert_eq!(RCB_CLOCK_OWNER.get(), owner);
            assert_eq!(RCB_CLOCK_AVAILABILITY.get(), ClockAvailability::Disabled);
            assert_eq!(
                core::mem::size_of::<ClockAvailability>(),
                core::mem::size_of::<bool>()
            );
            assert!(RCB_CLOCK.get().is_null());
            enter_rcb_handler().unwrap();
            enter_rcb_handler().unwrap();
            assert_eq!(RCB_HANDLER_DEPTH.get(), 2);
            assert_eq!(
                unsafe { disable_rcb_clock_for_current_thread() }
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::AlreadyExists
            );
            assert_eq!(
                read_guest_rcb_clock().unwrap_err().kind(),
                io::ErrorKind::Unsupported
            );
            assert_eq!(
                snapshot_rcb_clock().unwrap_err().kind(),
                io::ErrorKind::Unsupported
            );
            assert_eq!(
                restore_rcb_clock(RcbClockSnapshot { guest_count: 1 })
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::Unsupported
            );
            leave_rcb_handler().unwrap();
            leave_rcb_handler().unwrap();
            assert_eq!(RCB_HANDLER_DEPTH.get(), 0);
            assert!(RCB_CLOCK.get().is_null());
            assert_eq!(RCB_CLOCK_OWNER.get(), owner);
            RCB_CLOCK_OWNER.set(0);
            assert_eq!(
                read_guest_rcb_clock().unwrap_err().kind(),
                io::ErrorKind::Unsupported
            );
            assert_eq!(
                RCB_CLOCK_OWNER.get(),
                0,
                "wrong-owner lookup rebound a counter"
            );
            // An explicit ordinary setup still calls its real creation seam;
            // disabled mode is not a permanent global change to the initializer.
            let mut attempts = 0;
            initialize_rcb_clock_with(
                || {
                    attempts += 1;
                    Err(reverie::Errno::EACCES)
                },
                true,
            )
            .unwrap();
            assert_eq!(attempts, 1);
            assert_eq!(RCB_CLOCK_AVAILABILITY.get(), ClockAvailability::Unavailable);
        })
        .join()
        .unwrap();
    }

    /// When a counter's first number survives its close after the move to the
    /// runtime's range (a guest seccomp filter can fake that close), the
    /// runtime records the first number too, so neither name for the perf
    /// event is reachable or unreported. Needs a usable branch counter: on a
    /// host without one there is no counter to move, and the test says so.
    #[test]
    fn a_counter_number_that_survives_its_close_is_recorded_too() {
        use crate::guest::protect::RUNTIME_FD_MIN;
        use crate::guest::protect::is_runtime_owned_fd;
        use crate::guest::protect::tests::in_child_with_soft_nofile;
        use crate::guest::protect::tests::is_open;
        use crate::guest::protect::tests::suppress_close_of;
        in_child_with_soft_nofile(2048, || {
            // SAFETY: a fresh forked child; this thread owns the counter.
            let counter = match unsafe {
                reverie::InGuestRcbCounter::current_thread_with_syscall_gate(raw_syscall6)
            } {
                Ok(counter) => counter,
                Err(error) => {
                    eprintln!("no usable branch counter on this host ({error:?}); nothing to move");
                    return;
                }
            };
            let created = counter.descriptor();
            assert!(created < RUNTIME_FD_MIN, "created at {created}");
            suppress_close_of(created);
            initialize_rcb_clock_with(|| Ok(counter), true).unwrap();
            let bound = unsafe { &*RCB_CLOCK.get() }.descriptor();
            assert!(bound >= RUNTIME_FD_MIN, "moved to {bound}");
            assert!(is_open(created), "the filter kept the first number open");
            assert!(is_runtime_owned_fd(created));
            assert!(is_runtime_owned_fd(bound));
        });
    }

    /// A guest `dup2` onto this thread's counter number goes ahead as on
    /// Linux: the runtime first moves the counter to another number, records
    /// that one instead, and keeps counting through it; so does a guest
    /// `F_DUPFD` whose answer is the counter's number. Needs a usable branch
    /// counter: on a host without one there is no counter to move, and the
    /// test says so.
    #[test]
    fn a_guest_dup2_onto_the_counter_moves_it_and_it_keeps_counting() {
        use crate::guest::protect::is_runtime_owned_fd;
        use crate::guest::protect::protect_runtime_descriptors;
        use crate::guest::protect::tests::event;
        use crate::guest::protect::tests::in_child_with_soft_nofile;
        use crate::guest::protect::tests::is_open;
        in_child_with_soft_nofile(2048, || {
            // SAFETY: a fresh forked child; this thread owns the counter.
            let counter = match unsafe {
                reverie::InGuestRcbCounter::current_thread_with_syscall_gate(raw_syscall6)
            } {
                Ok(counter) => counter,
                Err(error) => {
                    eprintln!("no usable branch counter on this host ({error:?}); nothing to move");
                    return;
                }
            };
            initialize_rcb_clock_with(|| Ok(counter), true).unwrap();
            let before = unsafe { &*RCB_CLOCK.get() }.descriptor();
            let first = read_guest_rcb_clock().unwrap();
            let mut dup = event(
                crate::arch::SYS_DUP2.unwrap_or(libc::SYS_dup3),
                [0, before as u64, 0, 0, 0, 0],
            );
            assert!(!unsafe { protect_runtime_descriptors(&mut dup, true) });
            let after = unsafe { &*RCB_CLOCK.get() }.descriptor();
            assert_ne!(after, before);
            assert!(is_runtime_owned_fd(after));
            assert!(!is_runtime_owned_fd(before));
            assert!(!is_open(before), "the old number is free for the guest");
            let mut spin = 0_u64;
            for step in 0..100_000_u64 {
                spin = std::hint::black_box(spin.wrapping_add(step ^ spin));
            }
            let second = read_guest_rcb_clock().unwrap();
            assert!(second > first, "the counter stopped: {first} -> {second}");

            let mut f_dupfd = event(
                libc::SYS_fcntl,
                [0, libc::F_DUPFD_CLOEXEC as u64, after as u64, 0, 0, 0],
            );
            assert!(!unsafe { protect_runtime_descriptors(&mut f_dupfd, true) });
            let last = unsafe { &*RCB_CLOCK.get() }.descriptor();
            assert_ne!(last, after);
            assert!(is_runtime_owned_fd(last));
            assert!(!is_runtime_owned_fd(after));
            let got = unsafe {
                raw_syscall6(
                    libc::SYS_fcntl,
                    [0, libc::F_DUPFD_CLOEXEC as u64, after as u64, 0, 0, 0],
                )
            };
            assert_eq!(
                got,
                i64::from(after),
                "the guest gets the counter's old number"
            );
            for step in 0..100_000_u64 {
                spin = std::hint::black_box(spin.wrapping_add(step ^ spin));
            }
            let third = read_guest_rcb_clock().unwrap();
            assert!(third > second, "the counter stopped: {second} -> {third}");
        });
    }
}
