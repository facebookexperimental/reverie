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
#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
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
pub(crate) fn seccomp_filter_count() -> Option<u64> {
    // SAFETY: the scan issues raw syscalls through the trusted gate and
    // touches only its own buffers.
    unsafe { crate::guest::sigalrm::seccomp_filter_count() }
}

// ---------------------------------------------------------------------------
// Inherited seccomp filters and the terminal report
// (`trap::inherited_filter`).
//
// Every operation below is one fixed syscall through the trusted gate, one
// read of a kernel siginfo, or the installation reporter's own signal
// action. No caller chooses a syscall number, a handler or a pointer the
// kernel writes through: buffers live here, byte slices are lent for exactly
// their length, and descriptor numbers are numbers the kernel validates
// itself, so no safe call can make the kernel touch Rust memory beyond what
// the slice already names. The logical hazards stay with the caller and are
// said in each doc comment, because blocking signals or replacing the
// SIGSYS action at the wrong moment ends or deafens the process without
// ever being unsound.

#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
use std::io;

#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
use crate::guest::support::KernelSigaction;
use crate::trap::inherited_filter::SeccompTrap;
use crate::trap::raw_syscall6;

/// Blocks every signal of the calling thread, for good.
///
/// The terminal report wants this so a SIGPIPE from a reader that is gone
/// cannot end the process before its caller does. Nothing here restores the
/// mask, so calling it outside the way to ending the process leaves the
/// thread deaf.
pub(crate) fn block_every_signal() {
    let every = u64::MAX;
    // SAFETY: rt_sigprocmask reads the 8-byte set named here, which lives
    // across the call, and writes nothing (no old mask is asked for). The
    // call returns through its original stack, as raw_syscall6 requires.
    let _ = unsafe {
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
        )
    };
}

/// One plain `write` of `bytes` to descriptor `fd`, with the kernel's result.
///
/// A regular file or block device waits for storage here, never for a
/// reader; choosing which descriptors may get this form is
/// `trap::inherited_filter::write_without_waiting`'s job.
pub(crate) fn terminal_write(fd: libc::c_int, bytes: &[u8]) -> i64 {
    // SAFETY: the kernel reads at most bytes.len() bytes from the slice,
    // which stays live and unaliased across the call, and it validates the
    // descriptor number itself.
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
    }
}

/// One `pwritev2(RWF_NOWAIT)` of `bytes` on `fd` at its current position,
/// with the kernel's result.
///
/// Behind `terminal_write`'s contract, plus the one-element vector, which
/// lives here. The offset -1 writes at the current position, as write(2)
/// does (fs/read_write.c, pwritev2 with pos -1).
pub(crate) fn terminal_write_nowait(fd: libc::c_int, bytes: &[u8]) -> i64 {
    let vector = libc::iovec {
        iov_base: bytes.as_ptr() as *mut libc::c_void,
        iov_len: bytes.len(),
    };
    // SAFETY: the vector names exactly the slice and both stay live across
    // the call; the kernel validates the descriptor number itself.
    unsafe {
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
    }
}

/// The 256-byte `struct statx` Linux wrote for `fd`, when
/// `statx(AT_EMPTY_PATH | AT_STATX_DONT_SYNC, STATX_TYPE)` answered 0.
///
/// The buffer is this function's own, aligned as the kernel struct is
/// (include/uapi/linux/stat.h), and a failure returns nothing rather than a
/// buffer the kernel may have left half written. What the mask and mode in
/// it may be trusted to say is the caller's reading, in
/// `trap::inherited_filter::file_kind`.
pub(crate) fn terminal_statx(fd: libc::c_int) -> Option<[u8; 256]> {
    #[repr(C, align(8))]
    struct Statx([u8; 256]);
    let mut statx = Statx([0; 256]);
    // SAFETY: the kernel writes the whole 256-byte statx into the buffer
    // named here and nothing else; the empty path is a static
    // NUL-terminated string, and the descriptor number is the kernel's to
    // validate.
    let answered = unsafe {
        raw_syscall6(
            libc::SYS_statx,
            [
                fd as u64,
                c"".as_ptr() as u64,
                (libc::AT_EMPTY_PATH | libc::AT_STATX_DONT_SYNC) as u64,
                u64::from(libc::STATX_TYPE),
                (&raw mut statx) as u64,
                0,
            ],
        )
    } == 0;
    answered.then_some(statx.0)
}

/// `fcntl(fd, F_GETPIPE_SZ)`, with the kernel's result: only a pipe or FIFO
/// answers it with a size, from memory.
pub(crate) fn terminal_pipe_size(fd: libc::c_int) -> i64 {
    // SAFETY: numeric operands only, so the kernel touches no Rust memory,
    // and it validates the descriptor number itself.
    unsafe {
        raw_syscall6(
            libc::SYS_fcntl,
            [fd as u64, libc::F_GETPIPE_SZ as u64, 0, 0, 0, 0],
        )
    }
}

/// The `SO_TYPE` of `fd`, when `getsockopt` answered 0: only a socket
/// answers it, from memory. A zero type comes back as written, because a
/// policy that answers with errno 0 fills in nothing and the caller is the
/// one that knows zero isn't an answer.
pub(crate) fn terminal_socket_type(fd: libc::c_int) -> Option<libc::c_int> {
    let mut socket_type: libc::c_int = 0;
    let mut length = core::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: the kernel writes at most the length named here into
    // socket_type and the length itself into length, both this function's
    // own, and it validates the descriptor number itself.
    let answered = unsafe {
        raw_syscall6(
            libc::SYS_getsockopt,
            [
                fd as u64,
                libc::SOL_SOCKET as u64,
                libc::SO_TYPE as u64,
                (&raw mut socket_type) as u64,
                (&raw mut length) as u64,
                0,
            ],
        )
    } == 0;
    answered.then_some(socket_type)
}

/// Opens `path` write-only and non-blocking, with the kernel's result.
///
/// `path` must end in a NUL and hold no earlier one, which this checks
/// rather than trusting, so the kernel's read of the name can't run past
/// the slice: a path that doesn't qualify gets -EINVAL and no call is made.
pub(crate) fn terminal_open_nonblocking(path: &[u8]) -> i64 {
    let Some((&0, name)) = path.split_last() else {
        return -i64::from(libc::EINVAL);
    };
    if name.contains(&0) {
        return -i64::from(libc::EINVAL);
    }
    // SAFETY: the check above puts the name's only NUL at the slice's last
    // byte, so the kernel reads the name inside the slice, and openat
    // writes no Rust memory.
    unsafe {
        raw_syscall6(
            libc::SYS_openat,
            [
                libc::AT_FDCWD as u64,
                path.as_ptr() as u64,
                (libc::O_WRONLY | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC) as u64,
                0,
                0,
                0,
            ],
        )
    }
}

/// Closes descriptor `fd`, ignoring the result.
///
/// Closing a number the process still needs is the caller's logical hazard;
/// the terminal report closes only the description it just opened.
pub(crate) fn terminal_close(fd: libc::c_int) {
    // SAFETY: a numeric operand only, and the kernel validates the number.
    let _ = unsafe { raw_syscall6(libc::SYS_close, [fd as u64, 0, 0, 0, 0, 0]) };
}

/// One `sendto(MSG_DONTWAIT | MSG_NOSIGNAL)` of `bytes` on `socket`, with
/// the kernel's result: a full socket answers EAGAIN, and one whose reader
/// is gone EPIPE, without SIGPIPE.
pub(crate) fn terminal_send_nowait(socket: libc::c_int, bytes: &[u8]) -> i64 {
    // SAFETY: the kernel reads at most bytes.len() bytes from the slice,
    // which stays live across the call, and it validates the descriptor
    // number itself.
    unsafe {
        raw_syscall6(
            libc::SYS_sendto,
            [
                socket as u64,
                bytes.as_ptr() as u64,
                bytes.len() as u64,
                (libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) as u64,
                0,
                0,
            ],
        )
    }
}

/// Ends the process at once with `code`, through the trusted gate. No
/// destructor runs, and signal context is fine.
pub(crate) fn exit_process(code: i32) -> ! {
    // SAFETY: exit_group takes a numeric status and doesn't return; the
    // helper spins rather than falling through if the kernel ever answered.
    unsafe { crate::trap::exit_now(code) }
}

/// Ends the process by SIGSYS, from inside the runtime's SIGSYS handler: the
/// default action goes back through the trusted gate, then one `getpid` made
/// outside the gates, which the runtime's filter traps. Linux forces that
/// signal, and with SIGSYS blocked in the handler and its action the default
/// one, the process dies by it. The undefined instruction after the call is
/// there so that nothing runs past it if no filter trapped it. Called
/// anywhere else it still ends the process, by one signal or the other.
pub(crate) fn end_by_sigsys() -> ! {
    let default = crate::signal::KernelSigaction::default();
    // SAFETY: the action is this function's own and names no handler, getpid
    // reads and writes no memory, and control never leaves the last
    // instruction.
    unsafe {
        let _ = crate::signal::raw_sigaction(libc::SIGSYS, Some(&default), None);
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!(
            "syscall",
            "ud2",
            in("rax") libc::SYS_getpid,
            options(noreturn, nostack),
        );
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!(
            "svc 0",
            "udf #0",
            in("x8") libc::SYS_getpid,
            options(noreturn, nostack),
        );
    }
}

// Offsets of the SIGSYS fields of a 64-bit Linux `siginfo_t`
// (include/uapi/asm-generic/siginfo.h): `si_errno` at 4, then the union at
// 16, whose `_sigsys` member is `_call_addr`, `_syscall` and `_arch`. For a
// seccomp trap Linux sets `si_errno` to the filter's SECCOMP_RET_DATA and
// `_call_addr` to the address after the syscall instruction
// (kernel/signal.c `force_sig_seccomp`).
const SIGINFO_ERRNO: usize = 4;
const SIGINFO_CALL_ADDR: usize = 16;
const SIGINFO_SYSCALL: usize = 24;

/// The SIGSYS fields of `info`, read as a seccomp trap's.
///
/// This stays unsafe where the operations above didn't, because no check
/// here can tell a kernel siginfo from any other address. Its production
/// callers are the runtime's own SIGSYS handlers, in the unsafe block that
/// already reads `si_code` from the same frame.
///
/// # Safety
/// `info` must point to a readable kernel `siginfo_t` that stays live and
/// unmutated for the call. The fields are only meaningful for a seccomp
/// SIGSYS (`si_code` `SYS_SECCOMP`); reading them from another siginfo is
/// sound and says nothing.
pub(crate) unsafe fn seccomp_trap(info: *const libc::siginfo_t) -> SeccompTrap {
    let base = info.cast::<u8>();
    // SAFETY: the caller guarantees a readable siginfo_t, every offset is
    // inside its 128 bytes, and the reads are unaligned, so the frame's
    // alignment isn't assumed either.
    unsafe {
        SeccompTrap {
            call_address: base.add(SIGINFO_CALL_ADDR).cast::<u64>().read_unaligned(),
            number: i64::from(base.add(SIGINFO_SYSCALL).cast::<i32>().read_unaligned()),
            data: base.add(SIGINFO_ERRNO).cast::<u32>().read_unaligned(),
        }
    }
}

/// The SIGSYS action the kernel reported when the installation reporter
/// replaced it. Opaque on purpose: only
/// [`install_installation_reporter`] can fill one in, and its default is
/// the zeroed action, so safe code can't hand
/// [`restore_sigsys_action`] a handler or restorer of its choosing.
#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
#[derive(Default)]
pub(crate) struct RecordedSigsysAction(KernelSigaction);

/// Installs the installation reporter as the SIGSYS action, every signal
/// blocked while it runs, and hands back the action it replaced when
/// `previous` asks for one.
///
/// The handler is fixed here rather than chosen by the caller, which is
/// what makes this safe to call: it reads only the frame the kernel gives
/// it, writes through the terminal report and ends the process, so no
/// signal it takes can reach Rust state it doesn't own. Replacing a SIGSYS
/// action the runtime still needs would end the process at the next trap
/// instead of serving it, and the shared installer's ordering is what
/// keeps that from happening.
#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
pub(crate) fn install_installation_reporter(
    previous: Option<&mut RecordedSigsysAction>,
) -> io::Result<()> {
    let action = KernelSigaction {
        handler: report_installation_trap as *const () as u64,
        flags: (libc::SA_SIGINFO | crate::signal::SA_RESTORER) as u64,
        // The handler never returns, so its restorer is never reached; the
        // runtime's private one is named because Linux requires a restorer
        // with SA_RESTORER, not because anything returns through it.
        restorer: crate::signal::signal_restorer(),
        mask: u64::MAX,
    };
    // SAFETY: the action and the previous-action buffer are this call's own
    // or the caller's exclusive reference, and the handler it names is the
    // one argued above.
    unsafe {
        crate::signal::raw_sigaction(
            libc::SIGSYS,
            Some(&action),
            previous.map(|recorded| &mut recorded.0),
        )
    }
    .map_err(io::Error::from_raw_os_error)
}

/// Lets SIGSYS through to the calling thread again.
#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
pub(crate) fn unblock_sigsys() -> io::Result<()> {
    let sigsys = 1_u64 << (libc::SIGSYS - 1);
    // SAFETY: the 8-byte set lives across the call and no old mask is
    // asked for, so the kernel writes no Rust memory.
    unsafe { crate::signal::raw_sigprocmask(libc::SIG_UNBLOCK, Some(&sigsys), None) }
        .map_err(io::Error::from_raw_os_error)
}

/// Puts `previous` back as the SIGSYS action, but only while the
/// installation reporter is still the action in place. Once the runtime's
/// own handler has replaced it, this does nothing.
#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
pub(crate) fn restore_sigsys_action(previous: &RecordedSigsysAction) {
    let mut current = KernelSigaction::default();
    // SAFETY: a query into this function's own buffer, then at most the
    // caller's recorded earlier action, which the kernel itself wrote when
    // the reporter replaced it.
    unsafe {
        if crate::signal::raw_sigaction(libc::SIGSYS, None, Some(&mut current)).is_ok()
            && current.handler == report_installation_trap as *const () as u64
        {
            let _ = crate::signal::raw_sigaction(libc::SIGSYS, Some(&previous.0), None);
        }
    }
}

/// The installation reporter's SIGSYS handler.
///
/// # Safety
/// Only the kernel calls this, on a real SIGSYS, with the frame it made.
#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
unsafe extern "C" fn report_installation_trap(
    signal_number: libc::c_int,
    info: *mut libc::siginfo_t,
    _context: *mut libc::c_void,
) {
    if signal_number != libc::SIGSYS || info.is_null() {
        exit_process(126);
    }
    // SAFETY: the kernel made this frame for this signal and keeps it live
    // while the handler runs, and the null case ended above.
    let (code, trap) = unsafe { ((*info).si_code, seccomp_trap(info)) };
    if code != crate::trap::SYS_SECCOMP_CODE {
        // A SIGSYS another process sent: ended as the runtime's own handler
        // ends it.
        exit_process(126);
    }
    crate::trap::inherited_filter::refuse_trapped_runtime_call(
        &trap,
        crate::trap::inherited_filter::TrapPhase::Installing,
    )
}

/// Initializes a lifecycle table in a shared mapping.
///
/// # Safety
/// `base` must hold one table, be writable by every process in the run,
/// and outlive them all.
#[cfg(any(
    all(test, feature = "coordinator-rpc"),
    all(
        feature = "exec-stop",
        feature = "loader-private-runtime",
        feature = "coordinator-rpc"
    )
))]
pub(crate) unsafe fn lifecycle_table_at(
    base: *mut crate::fork::lifecycle_table::LifecycleTable,
) -> &'static crate::fork::lifecycle_table::LifecycleTable {
    // SAFETY: as the caller promises.
    unsafe {
        std::ptr::write(
            base,
            crate::fork::lifecycle_table::LifecycleTable::new(256, 1024),
        );
        &*base
    }
}

/// A fresh table in a shared file mapping, behind a safe API. The file
/// must be empty, so a second call can't overwrite a live table; this
/// sizes it, initializes the table, and leaks the mapping for the run.
#[cfg(any(
    all(test, feature = "coordinator-rpc"),
    all(
        feature = "exec-stop",
        feature = "loader-private-runtime",
        feature = "coordinator-rpc"
    )
))]
pub(crate) fn lifecycle_table_file(
    file: &std::fs::File,
) -> std::io::Result<&'static crate::fork::lifecycle_table::LifecycleTable> {
    use std::os::fd::AsRawFd;
    if file.metadata()?.len() != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "lifecycle table file already holds a table",
        ));
    }
    file.set_len(std::mem::size_of::<crate::fork::lifecycle_table::LifecycleTable>() as u64)?;
    // SAFETY: the file now holds one table.
    let base = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            std::mem::size_of::<crate::fork::lifecycle_table::LifecycleTable>(),
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            file.as_raw_fd(),
            0,
        )
    };
    if base == libc::MAP_FAILED {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the mapping outlives the run.
    Ok(unsafe { lifecycle_table_at(base.cast()) })
}

#[cfg(all(test, feature = "coordinator-rpc"))]
/// Forks a child that claims `slot` and exits, answering its pid.
pub(crate) fn fork_claiming(
    table: &'static crate::fork::lifecycle_table::LifecycleTable,
    slot: u64,
) -> i32 {
    // SAFETY: the child only claims its slot and calls _exit.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        table.claim_task(slot, unsafe { libc::getpid() });
        unsafe { libc::_exit(0) };
    }
    let mut status = 0;
    unsafe { libc::waitpid(pid, &mut status, 0) };
    pid
}

/// This process's ID, which takes no pointers and can't fail.
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn own_pid() -> i32 {
    // SAFETY: getpid takes no pointers and can't fail.
    let pid = unsafe { crate::trap::raw_syscall6(libc::SYS_getpid, [0; 6]) };
    pid as i32
}

/// The table a run installed, as an address only this module can set.
#[cfg(feature = "coordinator-rpc")]
static INSTALLED_TABLE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Records the run's table. It outlives the run by its type, so no caller
/// can name an address that isn't one.
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn install_table(table: &'static crate::fork::lifecycle_table::LifecycleTable) {
    INSTALLED_TABLE.store(
        std::ptr::from_ref(table) as usize,
        std::sync::atomic::Ordering::Release,
    );
}

/// The installed table, where a run made one.
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn installed_table() -> Option<&'static crate::fork::lifecycle_table::LifecycleTable> {
    let base = INSTALLED_TABLE.load(std::sync::atomic::Ordering::Acquire);
    // SAFETY: only install_table writes this, and only from a table that
    // outlives the run.
    (base != 0).then(|| unsafe { &*(base as *const crate::fork::lifecycle_table::LifecycleTable) })
}

/// A sealed executable memfd holding each of `parts` at its offset. The
/// descriptor never escapes before it is sealed.
pub(crate) fn sealed_memfd(parts: &[(usize, &[u8])]) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd as _;
    // MFD_EXEC (include/uapi/linux/memfd.h): executable even where
    // vm.memfd_noexec makes memfds non-executable by default.
    const MFD_EXEC: libc::c_uint = 0x0010;
    // SAFETY: each pointer is a live slice's or the static name's, with that
    // slice's own length; the descriptor is new and owned here only.
    unsafe {
        let raw = crate::trap::raw_syscall6(
            libc::SYS_memfd_create,
            [
                c"reverie-liteinst-successor".as_ptr() as u64,
                (libc::MFD_ALLOW_SEALING | MFD_EXEC) as u64,
                0,
                0,
                0,
                0,
            ],
        );
        if raw < 0 {
            return Err(std::io::Error::from_raw_os_error(-raw as i32));
        }
        // Failure closes through the gate: dropping the OwnedFd would call
        // libc's close, which traps while SIGSYS is blocked in the handler.
        let fail = |error: std::io::Error| {
            crate::trap::raw_syscall6(libc::SYS_close, [raw as u64, 0, 0, 0, 0, 0]);
            error
        };
        for (offset, bytes) in parts {
            let mut done = 0;
            while done < bytes.len() {
                let wrote = crate::trap::raw_syscall6(
                    libc::SYS_pwrite64,
                    [
                        raw as u64,
                        bytes[done..].as_ptr() as u64,
                        (bytes.len() - done) as u64,
                        (offset + done) as u64,
                        0,
                        0,
                    ],
                );
                if wrote <= 0 {
                    return Err(fail(if wrote < 0 {
                        std::io::Error::from_raw_os_error(-wrote as i32)
                    } else {
                        std::io::Error::new(
                            std::io::ErrorKind::WriteZero,
                            "LiteInst successor bootstrap: short write",
                        )
                    }));
                }
                done += wrote as usize;
            }
        }
        let seals =
            libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
        let sealed = crate::trap::raw_syscall6(
            libc::SYS_fcntl,
            [raw as u64, libc::F_ADD_SEALS as u64, seals as u64, 0, 0, 0],
        );
        if sealed < 0 {
            return Err(fail(std::io::Error::from_raw_os_error(-sealed as i32)));
        }
        Ok(std::os::fd::OwnedFd::from_raw_fd(raw as libc::c_int))
    }
}

/// The first step of a process that a test started from this test binary.
///
/// It closes every descriptor but the standard three. Another test of the same
/// binary can have a bootstrap open at the moment this process is started, and
/// a bootstrap is inherited on purpose, so the runtime would find two.
///
/// It waits for the process's first thread, which started this one and has
/// every signal blocked until that call returns. A seccomp filter put on both
/// threads before then would end the process at that thread's next call. (A new
/// image, which these processes stand for, has one thread.)
///
/// It also keeps the process from dumping its core when a signal ends it: a
/// core limit of 1 aborts even a piped core_pattern. Only the soft limit moves,
/// and never above the hard one, which an unprivileged process can't raise. (A
/// process made undumpable instead could not read its own /proc files.)
#[cfg(all(
    test,
    any(
        feature = "launcher",
        all(
            feature = "coordinator-rpc",
            feature = "rcb-clock",
            feature = "fixed-syscall-gates",
            target_arch = "x86_64"
        )
    )
))]
pub(crate) fn start_test_process() {
    // SAFETY: nothing in this process uses a descriptor it inherited, except
    // the standard three.
    let closed = unsafe { libc::syscall(libc::SYS_close_range, 3, u32::MAX, 0) };
    assert_eq!(closed, 0, "{}", std::io::Error::last_os_error());
    let first = format!("/proc/self/task/{}/status", std::process::id());
    let give_up = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let status = std::fs::read_to_string(&first).unwrap();
        let blocked = status
            .lines()
            .find_map(|line| line.strip_prefix("SigBlk:"))
            .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
            .unwrap();
        if blocked & (1 << (libc::SIGSYS - 1)) == 0 {
            break;
        }
        assert!(std::time::Instant::now() < give_up, "SigBlk {blocked:x}");
        std::thread::yield_now();
    }
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: the kernel fills this live local.
    let read = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &raw mut limit) };
    limit.rlim_cur = limit.rlim_max.min(1);
    // SAFETY: the kernel reads this live local.
    let set = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const limit) };
    assert_eq!((read, set), (0, 0), "{}", std::io::Error::last_os_error());
}

pub(crate) fn duplicate_descriptor_above(fd: i32, minimum: i32) -> i64 {
    // SAFETY: F_DUPFD reads the descriptor table and adds an entry to it,
    // or answers an errno for a number that isn't open; no memory crosses
    // the call.
    unsafe {
        crate::trap::raw_syscall6(
            libc::SYS_fcntl,
            [fd as u64, libc::F_DUPFD as u64, minimum as u64, 0, 0, 0],
        )
    }
}
/// Closes `fd`. The caller must own the number.
pub(crate) fn close_descriptor(fd: i32) {
    // SAFETY: close takes only a number and touches no Rust memory; the
    // caller owns it, as the doc line requires.
    unsafe { crate::trap::raw_syscall6(libc::SYS_close, [fd as u64, 0, 0, 0, 0, 0]) };
}

/// An anonymous shared-memory file for one run's table.
#[cfg(all(
    feature = "exec-stop",
    feature = "loader-private-runtime",
    feature = "coordinator-rpc"
))]
pub(crate) fn lifecycle_memfd() -> std::io::Result<std::fs::File> {
    // SAFETY: a static name and no pointers the kernel keeps.
    let fd = unsafe { libc::memfd_create(c"lifecycle".as_ptr(), 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: memfd_create just made this descriptor, and nothing
    // else owns it.
    Ok(unsafe { std::os::fd::FromRawFd::from_raw_fd(fd) })
}

/// Maps a named table memfd shared and closes its descriptor, since the
/// program has no business seeing it and recording ends at an exec. A
/// descriptor that isn't open, or one too small to hold the table, refuses
/// by name rather than crashing on first access.
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn map_lifecycle_table(
    fd: i32,
) -> std::io::Result<&'static crate::fork::lifecycle_table::LifecycleTable> {
    use std::io;
    if fd < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "lifecycle table descriptor isn't open",
        ));
    }
    // SAFETY: the packet named this descriptor, and the clone right
    // after it fails by name if it isn't open.
    let file = unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) }
        .try_clone_to_owned()
        .map(std::fs::File::from)
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "lifecycle table descriptor isn't open",
            )
        })?;
    if (file.metadata()?.len() as usize)
        < std::mem::size_of::<crate::fork::lifecycle_table::LifecycleTable>()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "lifecycle table is too small",
        ));
    }
    // SAFETY: the size check above passed, and the mapping is exactly
    // the table, shared with the launcher that made the memfd.
    let base = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            std::mem::size_of::<crate::fork::lifecycle_table::LifecycleTable>(),
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fd,
            0,
        )
    };
    if base == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    close_descriptor(fd);
    // SAFETY: the mapping lives for the process and holds the launcher's
    // initialized table, whose fields are atomics.
    Ok(unsafe { &*(base as *const crate::fork::lifecycle_table::LifecycleTable) })
}

#[cfg(all(test, feature = "coordinator-rpc"))]
mod lifecycle_table_fd_tests {
    #[test]
    fn a_negative_table_descriptor_refuses_by_name() {
        let error = match super::map_lifecycle_table(-1) {
            Ok(_) => panic!("negative"),
            Err(e) => e,
        };
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("isn't open"), "{error}");
    }
}
