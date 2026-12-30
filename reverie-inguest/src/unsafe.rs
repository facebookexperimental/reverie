/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The crate's new unsafe operations, each behind a safe API whose
//! soundness is argued here. Older sites still live beside the code that
//! uses them, and the unsafe census holds their count where it is.

#[cfg(feature = "coordinator-rpc")]
use reverie::syscalls::Errno;
#[cfg(feature = "coordinator-rpc")]
use reverie::syscalls::MADV_POPULATE_WRITE;

#[cfg(feature = "coordinator-rpc")]
use crate::guest::native_rpc::NativeInvocation;

/// `madvise(start, length, MADV_POPULATE_WRITE)` through this callback's
/// real invoker, with the kernel's count or errno unchanged.
///
/// This is the whole surface on purpose. Populating for write faults
/// pages in exactly as a store would and changes no byte, so the kernel
/// decides every address and length a caller can name, including the
/// empty range the caller probes with. The invoker rechecks the current
/// owner itself and answers `ESTALE` for a stale one, so this doesn't
/// depend on the caller having checked first.
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn madvise_populate_write(
    invocation: NativeInvocation<'_>,
    start: usize,
    length: usize,
) -> Result<usize, Errno> {
    // SAFETY: the number and advice are fixed here, and `madvise` takes
    // only numeric operands, so nothing pointed-to has to stay valid and
    // no caller value can make the native syscall touch Rust memory. The
    // invocation's own contract preserves the arguments, the purpose,
    // and the raw Linux result.
    let value = unsafe {
        invocation.invoke(
            libc::SYS_madvise,
            [
                start as u64,
                length as u64,
                MADV_POPULATE_WRITE as u64,
                0,
                0,
                0,
            ],
            reverie::InjectionPurpose::Application,
        )
    };
    Errno::from_ret(value as usize)
}

/// Force-release a registry lock in a fork child. The token carries the
/// proof: one thread, no guard held, and no other thread yet to hold or
/// later drop one.
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn force_unlock_after_fork<T>(
    _child: &crate::guest::host::ForkChild,
    lock: &crate::sync::SpinMutex<T>,
) {
    // SAFETY: above.
    unsafe { lock.force_unlock() }
}

/// This thread's tid, by raw syscall so a signal trampoline doesn't run
/// libc code to learn it.
pub(crate) fn current_tid() -> i32 {
    // SAFETY: gettid takes no operands and touches no memory.
    (unsafe { crate::trap::raw_syscall6(libc::SYS_gettid, [0; 6]) }) as i32
}

/// Whether a descriptor number is open, through a raw syscall because the
/// guest checks this before its runtime exists.
pub(crate) fn descriptor_is_open(fd: i32) -> bool {
    // SAFETY: fcntl F_GETFD takes only numbers and touches no Rust memory.
    unsafe {
        crate::trap::raw_syscall6(
            libc::SYS_fcntl,
            [fd as u64, libc::F_GETFD as u64, 0, 0, 0, 0],
        ) >= 0
    }
}

/// Reads eight bytes of a performance counter through the raw gate, or the
/// kernel's short count or errno. The descriptor is the runtime's own bound
/// counter; the buffer is this function's, so no caller value can make the
/// read touch other memory.
#[cfg(target_arch = "x86_64")]
pub(crate) fn read_counter(fd: libc::c_int) -> i64 {
    let mut count = 0_u64;
    // SAFETY: the number and length are fixed here and the buffer is a live
    // local of exactly that length.
    unsafe {
        crate::trap::raw_syscall6(
            libc::SYS_read,
            [fd as u64, (&raw mut count) as u64, 8, 0, 0, 0],
        )
    }
}

/// A runtime signal handler, as the kernel calls it.
pub(crate) type SignalHandler =
    unsafe extern "C" fn(libc::c_int, *mut libc::siginfo_t, *mut libc::c_void);

/// Pauses one performance counter through the raw gate. The descriptor is
/// the runtime's own; the request acts on that event alone.
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn pause_counter(fd: libc::c_int) -> i64 {
    // SAFETY: fixed number and request, numeric operands only.
    unsafe {
        crate::trap::raw_syscall6(
            libc::SYS_ioctl,
            [
                fd as u64,
                u64::from(crate::trap::PERF_EVENT_IOC_DISABLE),
                0,
                0,
                0,
                0,
            ],
        )
    }
}

/// One read of a paused counter. The runtime pauses its counter before any
/// runtime code runs on the thread, and no control of it can interleave, so
/// the counter's own contract holds here.
#[cfg(feature = "rcb-clock")]
pub(crate) fn read_paused_once(clock: &reverie::InGuestRcbCounter) -> Result<u64, reverie::Errno> {
    // SAFETY: as above; the counter is this thread's bound one.
    unsafe { clock.read_paused_once() }
}

/// Marks a validated kernel frame as returning to guest code, so the paused
/// restorer resumes counting just before `rt_sigreturn`. First reads the
/// bound counter once, still paused: a read that doesn't return its count
/// marks the clock lost. Without the paused clock it changes nothing. The
/// frame type is the proof: `SignalFrame` only exists for this invocation's
/// kernel-created frame, and the word goes at the one offset the static
/// assertion in `trap` keeps inside the siginfo tail Linux zeroes.
#[cfg(target_arch = "x86_64")]
pub(crate) fn resume_guest_counting(frame: &crate::trap::frame::SignalFrame<'_>) {
    if crate::trap::paused_clock() {
        let fd = crate::trap::paused_clock_descriptor();
        if fd >= 0 && read_counter(fd) != 8 {
            crate::trap::mark_paused_clock_lost();
        }
        let fd = crate::trap::paused_clock_descriptor();
        // SAFETY: the frame type establishes the kernel frame above.
        unsafe {
            frame
                .info()
                .cast::<u8>()
                .add(crate::trap::RESUME_COUNTING_OFFSET)
                .cast::<u64>()
                .write_unaligned(crate::trap::resume_counting_word(fd))
        }
    }
}

/// The same marking for the SIGALRM trampoline, whose frame isn't a
/// `SignalFrame` because the trampoline builds the guest's handler call
/// itself.
///
/// # Safety
/// `info` must be this invocation's kernel-created `SA_SIGINFO` frame, as
/// the handler's last change to it.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn resume_guest_counting_info(info: *mut libc::siginfo_t) {
    if crate::trap::paused_clock() {
        let fd = crate::trap::paused_clock_descriptor();
        if fd >= 0 && read_counter(fd) != 8 {
            crate::trap::mark_paused_clock_lost();
        }
        let fd = crate::trap::paused_clock_descriptor();
        // SAFETY: the caller establishes the kernel frame above.
        unsafe {
            info.cast::<u8>()
                .add(crate::trap::RESUME_COUNTING_OFFSET)
                .cast::<u64>()
                .write_unaligned(crate::trap::resume_counting_word(fd))
        }
    }
}

#[cfg(all(
    target_arch = "x86_64",
    feature = "coordinator-rpc",
    feature = "rcb-clock"
))]
unsafe extern "C" {
    fn reverie_inguest_paused_clock_start();
}

/// Starts the guest clock at the end of installation. The stub ioctls a word
/// that's -1 or the runtime's own descriptor and touches only its own stack
/// slot, so calling it early makes the clock wrong rather than unsound; the
/// ordering lives in the installer's docs.
#[cfg(all(
    target_arch = "x86_64",
    feature = "coordinator-rpc",
    feature = "rcb-clock"
))]
pub(crate) fn start_paused_clock() {
    // SAFETY: as above.
    unsafe { reverie_inguest_paused_clock_start() }
}

#[cfg(target_arch = "x86_64")]
unsafe extern "C" {
    fn reverie_inguest_paused_sigsys(
        signal_number: libc::c_int,
        info: *mut libc::siginfo_t,
        context: *mut libc::c_void,
    );
    fn reverie_inguest_paused_sigsys_pkru(
        signal_number: libc::c_int,
        info: *mut libc::siginfo_t,
        context: *mut libc::c_void,
    );
    fn reverie_inguest_paused_sigsegv(
        signal_number: libc::c_int,
        info: *mut libc::siginfo_t,
        context: *mut libc::c_void,
    );
    fn reverie_inguest_paused_signal_restorer();
    fn reverie_inguest_paused_signal_restorer_return_ip();
}

/// The paused signal entries and restorer, as addresses and handler values.
/// Nothing here calls them; the kernel does, through the actions the runtime
/// installs.
#[cfg(target_arch = "x86_64")]
pub(crate) fn paused_sigsys() -> SignalHandler {
    reverie_inguest_paused_sigsys
}
#[cfg(target_arch = "x86_64")]
pub(crate) fn paused_sigsys_pkru() -> SignalHandler {
    reverie_inguest_paused_sigsys_pkru
}
#[cfg(target_arch = "x86_64")]
pub(crate) fn paused_sigsegv() -> SignalHandler {
    reverie_inguest_paused_sigsegv
}
#[cfg(target_arch = "x86_64")]
pub(crate) fn paused_signal_restorer() -> u64 {
    reverie_inguest_paused_signal_restorer as *const () as u64
}
#[cfg(target_arch = "x86_64")]
pub(crate) fn paused_signal_restorer_return_ip() -> u64 {
    reverie_inguest_paused_signal_restorer_return_ip as *const () as u64
}

/// This process's seccomp filter count, if it can be read.
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn seccomp_filter_count() -> Option<u64> {
    // SAFETY: the scan issues raw syscalls through the trusted gate and
    // touches only its own buffers.
    unsafe { crate::guest::sigalrm::seccomp_filter_count() }
}
