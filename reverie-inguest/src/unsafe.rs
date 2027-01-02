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
    descriptor_flags(fd) >= 0
}

/// The flags of a descriptor number (`FD_CLOEXEC`), or the kernel's error,
/// negated.
pub(crate) fn descriptor_flags(fd: i32) -> i64 {
    // SAFETY: fcntl F_GETFD takes only numbers and touches no Rust memory.
    unsafe {
        crate::trap::raw_syscall6(
            libc::SYS_fcntl,
            [fd as u64, libc::F_GETFD as u64, 0, 0, 0, 0],
        )
    }
}

/// A close-on-exec Unix stream socket pair through the gate, or the
/// kernel's negated errno. Disposing of either end is the caller's
/// logical hazard, as with any descriptor it owns.
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn unix_socket_pair() -> Result<[libc::c_int; 2], i64> {
    let mut ends = [-1 as libc::c_int; 2];
    // SAFETY: the fixed request writes two descriptors into this live
    // local array, and every other operand is numeric.
    let result = unsafe {
        crate::trap::raw_syscall6(
            libc::SYS_socketpair,
            [
                libc::AF_UNIX as u64,
                (libc::SOCK_STREAM | libc::SOCK_CLOEXEC) as u64,
                0,
                (&raw mut ends) as u64,
                0,
                0,
            ],
        )
    };
    if result == 0 && ends.iter().all(|&fd| fd >= 0) {
        Ok(ends)
    } else {
        Err(if result < 0 {
            result
        } else {
            -i64::from(libc::EIO)
        })
    }
}

/// The device and inode number of the file open at `fd`, from one
/// `fstat` through the gate, or the kernel's negated errno. The pair
/// names one open file for as long as it lives, across every duplicate
/// of it, which is what lets a caller tell its own descriptor from a
/// new one a sibling thread opened at the same number. A success with
/// no inode number is `EIO`: no live file has one, so a filter that
/// answered without running the call doesn't name a file either.
pub(crate) fn descriptor_identity(fd: libc::c_int) -> Result<(u64, u64), i64> {
    // SAFETY: the kernel writes the whole `struct stat` into this live
    // local and nothing else, and it validates the descriptor number
    // itself.
    unsafe {
        let mut metadata: libc::stat = core::mem::zeroed();
        let result = crate::trap::raw_syscall6(
            libc::SYS_fstat,
            [fd as u64, (&raw mut metadata) as u64, 0, 0, 0, 0],
        );
        if result == 0 && metadata.st_ino != 0 {
            Ok((metadata.st_dev, metadata.st_ino))
        } else {
            Err(if result < 0 {
                result
            } else {
                -i64::from(libc::EIO)
            })
        }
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

/// Resets every signal action `skip` doesn't name the way the kernel
/// resets a `CLONE_CLEAR_SIGHAND` child's: an ignored signal stays
/// ignored, everything else takes the default, and the flags, restorer
/// and mask of each action are cleared with it. `skip` carries the
/// signals the runtime keeps for itself and the two Linux won't let
/// anyone change, and a signal whose kernel action is still the
/// runtime's router is left alone beside them: the guest action
/// behind a router is already `SIG_DFL` or `SIG_IGN`
/// (`guest::signal::guest_action`), so an ignored SIGTRAP stays
/// ignored and the guard router a later patch needs stays installed,
/// where reading the router as a caught handler would replace both
/// with `SIG_DFL`. A guest that replaced the router with an action of
/// its own gets that action cleared like any other. Each action is
/// read back after it's installed, so a
/// filter that reports success without running the call is an error
/// rather than a handler the child quietly kept. The caller is a fork
/// child with one thread and no guest code running yet.
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn clear_guest_signal_handlers(skip: u64) -> Result<(), i32> {
    for signal in 1..=64 {
        if skip & (1_u64 << (signal - 1)) != 0 {
            continue;
        }
        let mut old = crate::signal::KernelSigaction::default();
        // SAFETY: the actions are this function's own live locals, the
        // signal is in the kernel's range, and one thread runs here.
        unsafe { crate::signal::raw_sigaction(signal, None, Some(&mut old)) }?;
        if crate::guest::signal::guest_action(signal, old.handler) != old.handler {
            continue;
        }
        let cleared = crate::signal::KernelSigaction {
            handler: if old.handler == libc::SIG_IGN as u64 {
                libc::SIG_IGN as u64
            } else {
                libc::SIG_DFL as u64
            },
            ..Default::default()
        };
        // SAFETY: as above.
        unsafe { crate::signal::raw_sigaction(signal, Some(&cleared), None) }?;
        let mut installed = crate::signal::KernelSigaction {
            handler: !cleared.handler,
            flags: !0,
            restorer: !0,
            mask: !0,
        };
        // SAFETY: as above.
        unsafe { crate::signal::raw_sigaction(signal, None, Some(&mut installed)) }?;
        if installed != cleared {
            return Err(libc::EIO);
        }
    }
    Ok(())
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

// ---------------------------------------------------------------------------
// Pidfds of the launcher's exec service (`launcher::exec_attach`). These run in
// the launcher, never in a guest, so they are libc's calls.

/// The launcher's requests on a thread it seized (`launcher::exec_attach`).
///
/// Each one names its request, and every pointer it gives the kernel is to a
/// live local of the size that request reads or writes, so no caller can make
/// the kernel touch other memory of this process. What a request does to the
/// other process is that process's business: a thread this one doesn't trace,
/// or has not stopped, answers ESRCH.
#[cfg(all(feature = "launcher", target_arch = "x86_64"))]
pub(crate) mod tracee {
    use std::io;

    /// A request that carries only a number.
    #[derive(Clone, Copy, Debug)]
    pub(crate) enum Command {
        /// PTRACE_SEIZE with these options.
        Seize(libc::c_int),
        /// PTRACE_INTERRUPT.
        Interrupt,
        /// PTRACE_LISTEN.
        Listen,
        /// PTRACE_SYSCALL, delivering this signal, or none for 0.
        ToSyscall(libc::c_int),
        /// PTRACE_DETACH, delivering this signal, or none for 0.
        Detach(libc::c_int),
    }

    pub(crate) fn command(command: Command, pid: libc::pid_t) -> io::Result<()> {
        let (request, data) = match command {
            Command::Seize(options) => (libc::PTRACE_SEIZE, options),
            Command::Interrupt => (libc::PTRACE_INTERRUPT, 0),
            Command::Listen => (libc::PTRACE_LISTEN, 0),
            Command::ToSyscall(signal) => (libc::PTRACE_SYSCALL, signal),
            Command::Detach(signal) => (libc::PTRACE_DETACH, signal),
        };
        // SAFETY: none of these requests reads or writes this process's memory.
        let result = unsafe { libc::ptrace(request, pid, 0_usize, data as usize) };
        if result == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// The word at `address` of the stopped thread.
    pub(crate) fn peek(pid: libc::pid_t, address: u64) -> io::Result<libc::c_long> {
        // SAFETY: the address is the other process's. glibc returns the word
        // itself, which can be -1, and clears errno when the read succeeded.
        let word = unsafe { libc::ptrace(libc::PTRACE_PEEKDATA, pid, address as usize, 0_usize) };
        if word == -1 {
            let error = io::Error::last_os_error();
            if error.raw_os_error().is_some_and(|errno| errno != 0) {
                return Err(error);
            }
        }
        Ok(word)
    }

    pub(crate) fn registers(pid: libc::pid_t) -> io::Result<libc::user_regs_struct> {
        let mut registers = core::mem::MaybeUninit::<libc::user_regs_struct>::zeroed();
        // SAFETY: PTRACE_GETREGS fills one user_regs_struct, plain integers
        // that are valid as the zeroes they start as.
        unsafe {
            if libc::ptrace(libc::PTRACE_GETREGS, pid, 0_usize, registers.as_mut_ptr()) == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(registers.assume_init())
        }
    }

    pub(crate) fn set_registers(
        pid: libc::pid_t,
        registers: &libc::user_regs_struct,
    ) -> io::Result<()> {
        // SAFETY: PTRACE_SETREGS reads one user_regs_struct from the borrow.
        let result =
            unsafe { libc::ptrace(libc::PTRACE_SETREGS, pid, 0_usize, &raw const *registers) };
        if result == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(crate) fn set_signal_mask(pid: libc::pid_t, mask: u64) -> io::Result<()> {
        // SAFETY: PTRACE_SETSIGMASK reads the 8 bytes it is told of from this
        // live local.
        let result = unsafe {
            libc::ptrace(
                libc::PTRACE_SETSIGMASK,
                pid,
                size_of::<u64>(),
                &raw const mask,
            )
        };
        if result == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// The stop's `struct ptrace_syscall_info`, as bytes.
    pub(crate) fn syscall_info(pid: libc::pid_t) -> io::Result<[u8; 88]> {
        const PTRACE_GET_SYSCALL_INFO: libc::c_uint = 0x420e;
        let mut info = [0_u8; 88];
        // SAFETY: the kernel writes no more than the length it is told, which
        // is the live local's.
        let result =
            unsafe { libc::ptrace(PTRACE_GET_SYSCALL_INFO, pid, info.len(), info.as_mut_ptr()) };
        if result == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(info)
    }

    /// The `si_code` of the signal the stopped thread is about to get.
    pub(crate) fn signal_code(pid: libc::pid_t) -> io::Result<libc::c_int> {
        let mut info = core::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
        // SAFETY: PTRACE_GETSIGINFO fills one siginfo_t, plain integers that
        // are valid as the zeroes they start as.
        unsafe {
            if libc::ptrace(libc::PTRACE_GETSIGINFO, pid, 0_usize, info.as_mut_ptr()) == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(info.assume_init().si_code)
        }
    }

    /// The next wait status of the traced thread `pid`, if there is one yet.
    pub(crate) fn poll_status(pid: libc::pid_t) -> io::Result<Option<libc::c_int>> {
        let mut status = 0;
        // SAFETY: the kernel writes one int into this live local.
        let waited = unsafe { libc::waitpid(pid, &mut status, libc::__WALL | libc::WNOHANG) };
        match waited {
            -1 => Err(io::Error::last_os_error()),
            0 => Ok(None),
            _ => Ok(Some(status)),
        }
    }
}

/// The seals of `file`, none where it can't have any.
#[cfg(all(feature = "launcher", target_arch = "x86_64"))]
pub(crate) fn file_seals(file: &std::fs::File) -> libc::c_int {
    use std::os::fd::AsRawFd as _;
    // SAFETY: F_GET_SEALS takes no argument and touches no memory.
    let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
    seals.max(0)
}

/// Whether the process of `pidfd` still holds its ID: it lives, or it is a
/// zombie nobody has reaped.
#[cfg(all(feature = "launcher", target_arch = "x86_64"))]
pub(crate) fn pidfd_unreaped(pidfd: &std::os::fd::OwnedFd) -> bool {
    // Signal 0 is only a check. Another error than this one is about a process
    // that is there, such as one this process may not signal.
    signal_process(pidfd, 0) || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

/// Sends `signal` to the process of `pidfd`; false when it could not be sent.
#[cfg(all(feature = "launcher", target_arch = "x86_64"))]
pub(crate) fn signal_process(pidfd: &std::os::fd::OwnedFd, signal: libc::c_int) -> bool {
    use std::os::fd::AsRawFd as _;
    // SAFETY: numbers only, and there is no siginfo to read.
    unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            signal,
            core::ptr::null::<libc::siginfo_t>(),
            0,
        ) == 0
    }
}

/// The wait status of the reaped process of `pidfd`, where Linux keeps it
/// (`PIDFD_GET_INFO` with `PIDFD_INFO_EXIT`, include/uapi/linux/pidfd.h, from
/// Linux 6.15). `None` on an older kernel, or before the reaping.
#[cfg(all(feature = "launcher", target_arch = "x86_64"))]
pub(crate) fn pidfd_exit_status(pidfd: &std::os::fd::OwnedFd) -> Option<libc::c_int> {
    use std::os::fd::AsRawFd as _;
    const PIDFD_INFO_EXIT: u64 = 1 << 3;
    // struct pidfd_info's first published size: the u64 mask first, and
    // the i32 exit code last.
    #[repr(C)]
    struct Info {
        mask: u64,
        cgroup: u64,
        ids: [u32; 11],
        exit_code: i32,
    }
    const _: () = assert!(size_of::<Info>() == 64);
    // _IOWR(0xFF, 11, struct pidfd_info)
    const PIDFD_GET_INFO: libc::c_ulong = (3 << 30) | (64 << 16) | (0xff << 8) | 11;
    let mut info = Info {
        mask: PIDFD_INFO_EXIT,
        cgroup: 0,
        ids: [0; 11],
        exit_code: 0,
    };
    // SAFETY: the request number carries the structure's size, which is the
    // live local's, so the kernel writes no further.
    let read = unsafe { libc::ioctl(pidfd.as_raw_fd(), PIDFD_GET_INFO, &raw mut info) };
    (read == 0 && info.mask & PIDFD_INFO_EXIT != 0).then_some(info.exit_code)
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

/// A live table a launcher already initialized.
#[cfg(all(test, feature = "coordinator-rpc"))]
pub(crate) unsafe fn live_lifecycle_table_at(
    base: *mut crate::fork::lifecycle_table::LifecycleTable,
) -> &'static crate::fork::lifecycle_table::LifecycleTable {
    // SAFETY: caller maps the launcher's live shared table.
    unsafe { &*base }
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

/// Copy bytes at a guest-named address in this process without faulting.
/// `process_vm_readv` on ourselves is the argument: the kernel decides
/// every address a caller can name, an unreadable one simply reads short,
/// and the only Rust memory written is `out` itself.
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn read_own_memory(address: u64, out: &mut [u8]) -> usize {
    let local = libc::iovec {
        iov_base: out.as_mut_ptr().cast(),
        iov_len: out.len(),
    };
    let remote = libc::iovec {
        iov_base: address as usize as *mut libc::c_void,
        iov_len: out.len(),
    };
    // SAFETY: getpid takes no operands; the iovecs are live locals, the
    // local one names `out` exactly, and the remote one is only an address
    // the kernel validates.
    let read = unsafe {
        let pid = crate::trap::raw_syscall6(libc::SYS_getpid, [0; 6]);
        crate::trap::raw_syscall6(
            libc::SYS_process_vm_readv,
            [
                pid as u64,
                (&raw const local) as u64,
                1,
                (&raw const remote) as u64,
                1,
                0,
            ],
        )
    };
    if read > 0 { read as usize } else { 0 }
}

/// A descriptor the runtime opened and nothing else owns. Dropping it closes it
/// through the gate: the drop of an `OwnedFd` calls libc's `close`, which ends
/// a thread whose SIGSYS is blocked.
#[cfg(feature = "coordinator-rpc")]
#[derive(Debug)]
pub(crate) struct GateFd(i32);

#[cfg(feature = "coordinator-rpc")]
impl GateFd {
    /// Takes the result of a call that makes a descriptor.
    fn made(result: i64) -> Result<Self, i32> {
        if result < 0 {
            Err(-result as i32)
        } else {
            Ok(Self(result as i32))
        }
    }

    pub(crate) fn number(&self) -> i32 {
        self.0
    }
}

#[cfg(feature = "coordinator-rpc")]
impl From<std::os::fd::OwnedFd> for GateFd {
    fn from(fd: std::os::fd::OwnedFd) -> Self {
        Self(std::os::fd::IntoRawFd::into_raw_fd(fd))
    }
}

#[cfg(feature = "coordinator-rpc")]
impl Drop for GateFd {
    fn drop(&mut self) {
        // SAFETY: close takes only a number, and this value owned it.
        unsafe { crate::trap::raw_syscall6(libc::SYS_close, [self.0 as u64, 0, 0, 0, 0, 0]) };
    }
}

/// Which exec a guest asked for.
#[cfg(feature = "coordinator-rpc")]
#[derive(Clone, Copy, Debug)]
pub(crate) enum ExecCall {
    Execve,
    Execveat,
}

/// Executes a new image with the guest's own operands, through the gate.
/// Returns the kernel's error, negated, when it did not.
///
/// The kernel reads the path and the two arrays itself, and a bad address
/// fails the call. It writes nothing here: success replaces this whole image,
/// so no Rust value outlives it, and a failure leaves everything as it was.
/// Doing it at the wrong moment loses the process's work, not its soundness.
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn execute_image(call: ExecCall, args: [u64; 6]) -> i64 {
    let number = match call {
        ExecCall::Execve => libc::SYS_execve,
        ExecCall::Execveat => libc::SYS_execveat,
    };
    // SAFETY: argued above, for these two calls and no other.
    unsafe { raw_syscall6(number, args) }
}

/// This thread's signal mask.
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn signal_mask() -> u64 {
    let mut current = 0_u64;
    // SAFETY: a query into this live local, which the kernel can't refuse.
    let _ = unsafe { crate::signal::raw_sigprocmask(libc::SIG_BLOCK, None, Some(&mut current)) };
    current
}

/// Every signal is blocked in the thread that made this. Dropping it puts the
/// thread's own mask back. No caller names a mask, so none can unblock a signal
/// that other code keeps blocked.
#[cfg(feature = "coordinator-rpc")]
pub(crate) struct BlockedSignals {
    previous: u64,
    /// The mask is this thread's alone.
    _thread: core::marker::PhantomData<*const ()>,
}

#[cfg(feature = "coordinator-rpc")]
pub(crate) fn block_signals() -> Result<BlockedSignals, i32> {
    let mut previous = 0_u64;
    let all = u64::MAX;
    // SAFETY: both masks are live locals of the 8 bytes the kernel uses.
    unsafe { crate::signal::raw_sigprocmask(libc::SIG_SETMASK, Some(&all), Some(&mut previous)) }?;
    Ok(BlockedSignals {
        previous,
        _thread: core::marker::PhantomData,
    })
}

#[cfg(feature = "coordinator-rpc")]
impl Drop for BlockedSignals {
    fn drop(&mut self) {
        // SAFETY: a live mask; the kernel can't refuse one it handed out.
        let _ = unsafe {
            crate::signal::raw_sigprocmask(libc::SIG_SETMASK, Some(&self.previous), None)
        };
    }
}

/// Whether a call outside both gates reaches the exec window, which only the
/// run's own filter sends there; an error says what became of it instead.
///
/// The call blocks SIGSYS. The window carries it out and leaves SIGSYS out.
/// Linux carries it out as it is. Any other filter's answer, whatever its
/// errno, changes nothing. So the call must succeed, hand back the old mask,
/// and not have blocked SIGSYS. Whatever it says, SIGSYS isn't blocked when this
/// returns, so the caller's next call can still trap.
#[cfg(all(
    feature = "fixed-syscall-gates",
    target_arch = "x86_64",
    feature = "coordinator-rpc",
    feature = "rcb-clock"
))]
pub(crate) fn probe_run_filter() -> Result<(), &'static str> {
    let sigsys = 1_u64 << (libc::SIGSYS - 1);
    let mask = || {
        let mut mask = 0;
        // SAFETY: only reads the mask, into a live word.
        unsafe { crate::signal::raw_sigprocmask(libc::SIG_BLOCK, None, Some(&mut mask)) }
            .map_err(|_| "the signal mask can't be read through the gate")?;
        Ok(mask)
    };
    let before = mask()?;
    if before & sigsys != 0 {
        return Err("SIGSYS is blocked, so a trap would end the process");
    }
    let mut old = !before;
    let result: i64;
    // SAFETY: the kernel reads one live word and writes the other. It clobbers
    // only rcx and r11, and the window restores every register but rax.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") libc::SYS_rt_sigprocmask => result,
            in("rdi") libc::SIG_BLOCK as i64,
            in("rsi") &raw const sigsys,
            in("rdx") &raw mut old,
            in("r10") size_of::<u64>(),
            lateout("rcx") _,
            lateout("r11") _,
        );
    }
    if mask()? != before {
        // SAFETY: puts this thread's own mask back, from a live word.
        unsafe { crate::signal::raw_sigprocmask(libc::SIG_SETMASK, Some(&before), None) }
            .map_err(|_| "Linux carried it out, and SIGSYS can't be unblocked again")?;
        return Err("Linux carried it out");
    }
    if result != 0 || old != before {
        return Err("another filter answered it");
    }
    Ok(())
}

/// Puts the exec window's action back for SIGSYS, from the page that holds it.
///
/// Only an image whose launcher mapped that page has one. Anywhere else the
/// kernel can't read the address and answers EFAULT.
#[cfg(all(
    feature = "fixed-syscall-gates",
    target_arch = "x86_64",
    feature = "coordinator-rpc",
    feature = "rcb-clock"
))]
pub(crate) fn install_window_action() -> i64 {
    // SAFETY: the kernel reads one sigaction at a fixed address, and asks for
    // no old one. The action it holds runs only the gate page's own code.
    unsafe {
        raw_syscall6(
            libc::SYS_rt_sigaction,
            [
                libc::SIGSYS as u64,
                crate::trap::FIXED_WINDOW_PASS_ACTION,
                0,
                8,
                0,
                0,
            ],
        )
    }
}

/// Whether the whole page at `page` lies in one mapping with `permissions`, as
/// `/proc/self/maps` shows them.
#[cfg(all(
    feature = "fixed-syscall-gates",
    target_arch = "x86_64",
    any(
        feature = "exec-private-init",
        all(feature = "coordinator-rpc", feature = "rcb-clock")
    )
))]
pub(crate) fn page_is_mapped_as(page: u64, permissions: &str) -> bool {
    // SAFETY: the scan reads the file into its own stack buffers, through the
    // gate, and the closure neither allocates nor takes a lock.
    let found = unsafe {
        crate::guest::support::scan_own_maps(|line| {
            let line = core::str::from_utf8(line).ok()?;
            let mut fields = line.split_ascii_whitespace();
            let (first, end) = fields.next()?.split_once('-')?;
            let first = u64::from_str_radix(first, 16).ok()?;
            let end = u64::from_str_radix(end, 16).ok()?;
            let shown = fields.next()?;
            (first <= page && page < end)
                .then_some(end >= page + crate::trap::FIXED_GATE_BYTES && shown == permissions)
        })
    };
    found == Some(true)
}

/// Why the exec window's answer page isn't this process's own.
#[cfg(all(
    feature = "fixed-syscall-gates",
    target_arch = "x86_64",
    feature = "coordinator-rpc",
    feature = "rcb-clock"
))]
pub(crate) enum NotOwn {
    /// No page is mapped there, or there is nothing behind it.
    Unmapped,
    /// Others map the same page.
    Shared,
    /// The kernel's answer to a change of its protection.
    Protection(i64),
}

/// Makes the exec window's answer page this process's own and read-only.
///
/// A private mapping of a file shows what others write to the file until this
/// process writes to the page, so this writes its first byte back to itself.
///
/// # Safety
/// The page after the gate page is the exec window's answer page, as the
/// launcher mapped it for this image, or nothing. No Rust reference points into
/// it, and no other thread writes to it or changes its mapping: a new image
/// calls this in its exec window, where it has one thread.
#[cfg(all(
    feature = "fixed-syscall-gates",
    target_arch = "x86_64",
    feature = "coordinator-rpc",
    feature = "rcb-clock"
))]
pub(crate) unsafe fn own_answer_page() -> Result<(), NotOwn> {
    let page = crate::trap::FIXED_GATE_BASE + crate::trap::FIXED_GATE_BYTES;
    let protect = |protection: libc::c_int| {
        let args = [
            page,
            crate::trap::FIXED_GATE_BYTES,
            protection as u64,
            0,
            0,
            0,
        ];
        // SAFETY: the protection of one page that no Rust reference points to.
        match unsafe { raw_syscall6(libc::SYS_mprotect, args) } {
            0 => Ok(()),
            rc if rc == -i64::from(libc::ENOMEM) => Err(NotOwn::Unmapped),
            rc => Err(NotOwn::Protection(rc)),
        }
    };
    protect(libc::PROT_READ | libc::PROT_WRITE)?;
    if !page_is_mapped_as(page, "rw-p") {
        return Err(NotOwn::Shared);
    }
    // The kernel reads it first: past the end of a file a page is mapped, but
    // an access of this process's own would be a fault.
    if read_own_memory(page, &mut [0]) != 1 {
        return Err(NotOwn::Unmapped);
    }
    let byte = page as *mut u8;
    // SAFETY: mapped and writable, it could be read, and nothing else in this
    // process writes it.
    unsafe { byte.write_volatile(byte.read_volatile()) };
    protect(libc::PROT_READ)
}

/// Unmaps the exec window's answer page, which lies right after the gate page.
///
/// # Safety
/// The page there is the answer page this image adopted, and nothing reads it
/// any more. No Rust reference to it exists: adoption copies it through the
/// kernel, and otherwise only the window's own code reads it.
#[cfg(all(
    feature = "fixed-syscall-gates",
    target_arch = "x86_64",
    feature = "coordinator-rpc",
    feature = "rcb-clock"
))]
pub(crate) unsafe fn unmap_answer_page() {
    // SAFETY: the caller's contract, for this one page.
    let _ = unsafe {
        raw_syscall6(
            libc::SYS_munmap,
            [
                crate::trap::FIXED_GATE_BASE + crate::trap::FIXED_GATE_BYTES,
                crate::trap::FIXED_GATE_BYTES,
                0,
                0,
                0,
                0,
            ],
        )
    };
}

/// A close-on-exec Unix stream socket, or the kernel's errno.
/// Fixed number and numeric operands only.
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn unix_stream_socket() -> Result<GateFd, i32> {
    // SAFETY: as above.
    GateFd::made(unsafe {
        crate::trap::raw_syscall6(
            libc::SYS_socket,
            [
                libc::AF_UNIX as u64,
                (libc::SOCK_STREAM | libc::SOCK_CLOEXEC) as u64,
                0,
                0,
                0,
                0,
            ],
        )
    })
}

/// Connect a runtime-owned socket to a Unix path. The address is built
/// here from the checked path, so no caller pointer reaches the kernel.
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn connect_unix(socket: i32, path: &[u8]) -> Option<i64> {
    // SAFETY: sockaddr_un is plain bytes.
    let mut address: libc::sockaddr_un = unsafe { core::mem::zeroed() };
    if path.len() >= address.sun_path.len() {
        return None;
    }
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (slot, byte) in address.sun_path.iter_mut().zip(path) {
        *slot = *byte as libc::c_char;
    }
    // SAFETY: the address is a live local of exactly the named size.
    Some(unsafe {
        crate::trap::raw_syscall6(
            libc::SYS_connect,
            [
                socket as u64,
                (&raw const address) as u64,
                core::mem::size_of::<libc::sockaddr_un>() as u64,
                0,
                0,
                0,
            ],
        )
    })
}

/// Write or read one runtime-owned descriptor buffer exactly as named.
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn write_descriptor(fd: i32, bytes: &[u8]) -> i64 {
    // SAFETY: the slice is live and its length is the count named.
    unsafe {
        crate::trap::raw_syscall6(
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
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn read_descriptor(fd: i32, bytes: &mut [u8]) -> i64 {
    // SAFETY: as above, for the mutable slice.
    unsafe {
        crate::trap::raw_syscall6(
            libc::SYS_read,
            [
                fd as u64,
                bytes.as_mut_ptr() as u64,
                bytes.len() as u64,
                0,
                0,
                0,
            ],
        )
    }
}
/// Reads a runtime-owned descriptor at `offset`, without moving its position.
/// Returns how many bytes it read, 0 at the end, or the kernel's error, negated.
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn read_descriptor_at(fd: &GateFd, bytes: &mut [u8], offset: u64) -> i64 {
    let (buffer, length) = (bytes.as_mut_ptr() as u64, bytes.len() as u64);
    // SAFETY: as above, for the mutable slice; the offset is a number.
    unsafe {
        crate::trap::raw_syscall6(
            libc::SYS_pread64,
            [fd.number() as u64, buffer, length, offset, 0, 0],
        )
    }
}
/// Opens the program at `path`, an address in this process, for reading, where
/// an exec of it would find a regular file that this thread may execute; or the
/// kernel's errno. `flags` is 0 or AT_SYMLINK_NOFOLLOW.
///
/// Linux checks a program the same way (`do_open_execat`), on the file it
/// found: so a FIFO or a device is never opened for reading, and the file
/// checked is the file read.
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn open_program(directory: i32, path: u64, flags: i32) -> Result<GateFd, i32> {
    // SAFETY: only the four calls below. The kernel validates `path` itself and
    // only reads it; every other address is a live local's: a NUL-terminated
    // string, or the one `stat` that fstat writes.
    let call = |number: i64, args: [u64; 6]| unsafe { crate::trap::raw_syscall6(number, args) };
    let link = if flags & libc::AT_SYMLINK_NOFOLLOW != 0 {
        libc::O_NOFOLLOW
    } else {
        0
    };
    let find = (libc::O_PATH | libc::O_CLOEXEC | link) as u64;
    let found = GateFd::made(call(
        libc::SYS_openat,
        [directory as u64, path, find, 0, 0, 0],
    ))?;
    let number = found.number() as u64;
    // SAFETY: stat is plain integers.
    let mut stat: libc::stat = unsafe { core::mem::zeroed() };
    let asked = call(
        libc::SYS_fstat,
        [number, (&raw mut stat) as u64, 0, 0, 0, 0],
    );
    if asked < 0 {
        return Err(-asked as i32);
    }
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(libc::EACCES);
    }
    let own = (libc::AT_EMPTY_PATH | libc::AT_EACCESS) as u64;
    let empty = c"".as_ptr() as u64;
    let allowed = call(
        libc::SYS_faccessat2,
        [number, empty, libc::X_OK as u64, own, 0, 0],
    );
    if allowed < 0 {
        return Err(-allowed as i32);
    }
    let found = format!("/proc/thread-self/fd/{number}\0");
    let read = (libc::O_RDONLY | libc::O_CLOEXEC) as u64;
    let directory = libc::AT_FDCWD as u64;
    GateFd::made(call(
        libc::SYS_openat,
        [directory, found.as_ptr() as u64, read, 0, 0, 0],
    ))
}
/// Whether timestamp-counter reads fault in this thread.
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn tsc_faulting() -> bool {
    let mut tsc = 0_i32;
    // SAFETY: PR_GET_TSC writes one int into this local.
    unsafe {
        crate::trap::raw_syscall6(
            libc::SYS_prctl,
            [libc::PR_GET_TSC as u64, (&raw mut tsc) as u64, 0, 0, 0, 0],
        ) == 0
            && tsc == libc::PR_TSC_SIGSEGV
    }
}

/// This process's soft `RLIMIT_STACK`, or `None` where it can't be read.
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn stack_limit() -> Option<u64> {
    let mut limit = libc::rlimit64 {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let args = [
        0,
        libc::RLIMIT_STACK as u64,
        0,
        (&raw mut limit) as u64,
        0,
        0,
    ];
    // SAFETY: the kernel writes only `limit`, which outlives the call.
    let result = unsafe { crate::trap::raw_syscall6(libc::SYS_prlimit64, args) };
    (result == 0).then_some(limit.rlim_cur)
}

/// The address of a copy of `bytes` whose end is the end of what can be read
/// there. It stays for the rest of the test process.
#[cfg(all(test, feature = "coordinator-rpc"))]
pub(crate) fn copy_before_a_hole(bytes: &[u8]) -> u64 {
    const PAGE: usize = 4096;
    let length = bytes.len().next_multiple_of(PAGE);
    // SAFETY: a new mapping at an address the kernel chooses; the copy goes to
    // its readable part, and the page after that is closed before it is used.
    unsafe {
        let start = libc::mmap(
            core::ptr::null_mut(),
            length + PAGE,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_ne!(start, libc::MAP_FAILED);
        let hole = start.cast::<u8>().add(length);
        assert_eq!(libc::mprotect(hole.cast(), PAGE, libc::PROT_NONE), 0);
        let copy = hole.sub(bytes.len());
        copy.copy_from_nonoverlapping(bytes.as_ptr(), bytes.len());
        copy as u64
    }
}

/// Duplicate a runtime descriptor without close-on-exec, at or above 3, or the
/// kernel's errno.
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn duplicate_descriptor(fd: i32) -> Result<GateFd, i32> {
    // SAFETY: fixed request, numeric operands only.
    GateFd::made(unsafe {
        crate::trap::raw_syscall6(
            libc::SYS_fcntl,
            [fd as u64, libc::F_DUPFD as u64, 3, 0, 0, 0],
        )
    })
}
/// Whether a path exists. The buffer is built and terminated here.
#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
pub(crate) fn path_exists(path: &std::path::Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    let mut bytes = path.as_os_str().as_bytes().to_vec();
    bytes.push(0);
    // SAFETY: a live NUL-terminated buffer, fixed request.
    unsafe {
        crate::trap::raw_syscall6(
            libc::SYS_faccessat,
            [
                libc::AT_FDCWD as u64,
                bytes.as_ptr() as u64,
                libc::F_OK as u64,
                0,
                0,
                0,
            ],
        ) == 0
    }
}

/// Open a pidfd for the live process `pid`.
#[cfg(all(feature = "launcher", target_arch = "x86_64"))]
pub(crate) fn open_pidfd(pid: libc::pid_t) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd as _;
    // SAFETY: pidfd_open takes no pointers, and a nonnegative result is a
    // descriptor this call created and nobody else owns.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(raw as libc::c_int) })
}
/// Poll live descriptors until one is ready or `timeout` milliseconds pass,
/// without a limit when it is negative.
#[cfg(all(feature = "launcher", target_arch = "x86_64"))]
pub(crate) fn poll_descriptors(fds: &mut [libc::pollfd], timeout: libc::c_int) -> i32 {
    // SAFETY: the slice is live and its length is the count named.
    unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) }
}

/// The process at the other end of a Unix stream, from its credentials.
#[cfg(all(feature = "launcher", target_arch = "x86_64"))]
pub(crate) fn peer_process(
    stream: &std::os::unix::net::UnixStream,
) -> std::io::Result<libc::pid_t> {
    use std::os::fd::AsRawFd as _;
    // SAFETY: ucred is plain integers, and SO_PEERCRED writes one into
    // this live local with its exact size named.
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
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
        return Err(std::io::Error::last_os_error());
    }
    Ok(credentials.pid)
}

/// The file this library was loaded from, as its loader named it. The library
/// can't be unloaded while its own code runs, so the name outlives the copy.
#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
pub(crate) fn own_library_path() -> Option<std::path::PathBuf> {
    use std::os::unix::ffi::OsStrExt as _;
    let address = own_library_path as *const libc::c_void;
    // SAFETY: Dl_info is plain pointers, and dladdr fills this live local for
    // an address in this library.
    let mut info: libc::Dl_info = unsafe { core::mem::zeroed() };
    if unsafe { libc::dladdr(address, &mut info) } == 0 || info.dli_fname.is_null() {
        return None;
    }
    // SAFETY: the loader's own NUL-terminated name of this loaded library.
    let name = unsafe { core::ffi::CStr::from_ptr(info.dli_fname) };
    (!name.to_bytes().is_empty())
        .then(|| std::path::PathBuf::from(std::ffi::OsStr::from_bytes(name.to_bytes())))
}

/// A sealed executable memfd holding each of `parts` at its offset. The
/// descriptor never escapes before it is sealed. EFBIG where the process's
/// RLIMIT_FSIZE is too small for it.
pub(crate) fn sealed_memfd(parts: &[(usize, &[u8])]) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd as _;
    // MFD_EXEC (include/uapi/linux/memfd.h): executable even where
    // vm.memfd_noexec makes memfds non-executable by default.
    const MFD_EXEC: libc::c_uint = 0x0010;
    let ends = parts.iter().map(|(offset, bytes)| offset + bytes.len());
    let size = ends.max().unwrap_or(0) as u64;
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: each pointer is a live slice's or the static name's, with that
    // slice's own length, or the live limit's; the descriptor is new and owned
    // here only.
    unsafe {
        // The limit holds for a memfd too. A write past it raises SIGXFSZ, and
        // the process would die of a write that isn't its own.
        let read = crate::trap::raw_syscall6(
            libc::SYS_prlimit64,
            [
                0,
                libc::RLIMIT_FSIZE as u64,
                0,
                (&raw mut limit) as u64,
                0,
                0,
            ],
        );
        if read < 0 {
            return Err(std::io::Error::from_raw_os_error(-read as i32));
        }
        if limit.rlim_cur < size {
            return Err(std::io::Error::from_raw_os_error(libc::EFBIG));
        }
        let mut raw = crate::trap::raw_syscall6(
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
        if raw == -i64::from(libc::EINVAL) {
            // A kernel before 6.3 doesn't know MFD_EXEC, and has no
            // vm.memfd_noexec knob for it to override either.
            raw = crate::trap::raw_syscall6(
                libc::SYS_memfd_create,
                [
                    c"reverie-liteinst-successor".as_ptr() as u64,
                    libc::MFD_ALLOW_SEALING as u64,
                    0,
                    0,
                    0,
                    0,
                ],
            );
        }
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
/// image, which these processes stand for, has one thread.) Once that thread
/// sleeps it waits for the test's end, and holds no lock that a fork would copy.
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
        let sleeps = status.contains("State:\tS");
        if blocked & (1 << (libc::SIGSYS - 1)) == 0 && sleeps {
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
