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
//! LOG, ALLOW). So a guest syscall traps to the runtime first, and a call the
//! runtime forwards unchanged through a gate, which its own filter allows,
//! meets the inherited filter's own verdict, as the guest's call would without
//! the runtime (an errno is the guest's errno, a kill kills), provided that
//! filter does not read the instruction pointer: a rule keyed on it decides at
//! the gate's address, not the call's (a named gap). A call a Tool answers
//! itself is decided by no filter, and a forward with rewritten argument words
//! is decided on those words.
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
//! Two more deaths stay unnamed:
//! - An inherited filter that kills (`SECCOMP_RET_KILL_THREAD` or
//!   `_KILL_PROCESS`) a syscall the runtime makes ends the process by SIGSYS
//!   before any code of the process runs. Naming it needs the embedder to
//!   learn the inherited filter count at installation and to name a later
//!   SIGSYS death itself (design r2 section 2.1); that is not built.
//! - The reporter guards installation only from its start
//!   (`guest::tool_install`). A trap of a syscall that an embedder's
//!   constructor makes before it calls the installer (for example, a
//!   constructor that lists its descriptors first) meets the process's own
//!   SIGSYS action, by default death by SIGSYS, unnamed.
//!
//! A filter can also answer instead of deciding: `SECCOMP_RET_ERRNO` with
//! errno 0, or a `USER_NOTIF` supervisor replying with a value, makes a
//! syscall look as though it ran. Installation doesn't take its own filter
//! on trust against that ([`prove_runtime_filter`]): the process's filter
//! count has to rise by one around the install, in every ordinary in-guest
//! installation, which needs a readable `/proc/self/status`. A filter that's
//! there needs no probe, since the runtime's trap ranks above an inherited
//! errno and a supervisor's reply. Answers still trusted, by name:
//! `prctl(PR_SET_NO_NEW_PRIVS)` and the signal actions, `sigaltstack` among
//! them, whose faking leaves a handler that can't take a trap; and every
//! call the runtime forwards, where an inherited verdict is the one the
//! guest would get without the runtime, a faked success included.
//!
//! A filter that also traps the reporter's own calls (`rt_sigprocmask`,
//! `statx`, `pwritev2`, `write`) still ends the process unnamed, since the
//! report can't get out; a default-deny trap filter is the likely case.
//!
//! A terminal reason goes out without the process ever waiting for a reader
//! ([`report_terminal_reason`]): a full pipe must not keep an ending process
//! alive. It goes to standard error, written by the file's kind, and, when
//! standard error cannot take it, to the Tool output socket if the embedder
//! reserved one.

#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
use std::io;

use crate::guest::support::StackLine;

/// The status with which the runtime ends a process it cannot serve, during
/// installation or after it: the status of a failed installation.
pub const TERMINAL_STATUS: i32 = 127;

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
/// process inherited traps, after naming the call
/// ([`report_terminal_reason`]).
///
/// No destructor runs, which is the point:
/// signal context is fine, and nothing a caller passes can make it do
/// anything but name the call and end.
pub(crate) fn refuse_trapped_runtime_call(trap: &SeccompTrap, phase: TrapPhase) -> ! {
    let mut line = StackLine::new();
    line.push_bytes(if trapped_by_runs_own_filter(trap, phase) {
        b"reverie-inguest: the run's own seccomp filter traps syscall ".as_slice()
    } else {
        b"reverie-inguest: a seccomp filter other than the runtime's traps syscall "
    });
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
    report_terminal_reason(line.as_bytes());
    crate::r#unsafe::exit_process(TERMINAL_STATUS)
}

/// The start of the line [`end_by_foreign_trap`] writes, before the syscall
/// number.
const FOREIGN_TRAP_LINE_START: &[u8] =
    b"reverie-inguest: a seccomp filter other than the run's own traps syscall ";

/// The end of that line, after the call's address: the failure the death
/// prevents, in the guest's terms.
const FOREIGN_TRAP_LINE_END: &[u8] =
    b", a call the guest made; Linux ends a process that holds no SIGSYS handler by SIGSYS \
      when a filter traps its syscall, and the runtime admits no guest SIGSYS handler, so it \
      ends the process the same way (a vDSO stub call makes no syscall natively; the reference \
      there is the ptrace backend)\n";

/// Ends the process by SIGSYS for `trap`, a seccomp trap whose data is not the
/// run's own (`seccomp::RUN_TRAP_TAG`) of a call the guest made (not the
/// runtime's own, [`trapped_runtime_call`]), after one line naming the call,
/// its data and its address ([`report_terminal_reason`]). Never dispatched.
/// The call is the guest's own syscall, or the syscall a vDSO entry made for
/// the guest where the runtime patched that entry into a trapping stub (site
/// patching off: reverie's `vdso::patch_current_vdso_trapping`). For such a
/// vDSO call Linux itself makes no syscall, so no filter decides it and the
/// process goes on; the reference there is the ptrace backend, which writes
/// the same stubs, and under which such a filter's TRAP outranks the tracer's
/// own `SECCOMP_RET_TRACE` and ends the process by SIGSYS too.
///
/// The SIGSYS handler calls it for a guest call only: after the runtime's own
/// calls are set apart, those through its gates and restorer
/// ([`trapped_runtime_call`]) and its completion of a continued call (a getpid
/// outside the gates, which a newer filter can trap with its own data), and
/// never for the Tool's own call (`guest::trap_dispatch::trap_is_tool_call`:
/// a Tool callback runs, or a mapped one made the call), which the dispatcher
/// forwards as the Tool's. Some of those the runtime answers itself (process
/// creation, exec, signal state, its own descriptors): they never reach Linux,
/// so no filter may decide them. Any other is forwarded at the gate, where that
/// filter judges it again; a TRAP there arrives while SIGSYS is blocked in the
/// handler and ends the process by SIGSYS, unnamed (see the module's text). A
/// trapped guest `rt_sigreturn` keeps its own stop, whatever its data.
///
/// Why: a Tool that answered such a call would return success where Linux
/// (for a vDSO call, the ptrace backend) kills, and a Tool that forwarded it
/// would meet the same trap again at its gate, which
/// [`refuse_trapped_runtime_call`] would misname as an inherited filter's
/// trap of the runtime's own call, status 127. Off the gates the
/// run's filter traps every call except an `rt_sigreturn` it admits, and on a
/// TRAP tie Linux delivers the newest trapping filter's data
/// (kernel/seccomp.c `seccomp_run_filters`): so other data means another
/// filter's TRAP won, a newer one, or an older one on a call the run's filter
/// allows.
///
/// A seccomp SIGSYS is forced (kernel/signal.c `force_sig_seccomp`, through
/// `force_sig_info_to_task`): an ignored or blocked SIGSYS is reset to its
/// default and unblocked, and the process dies; only an installed, unblocked
/// handler would run. The runtime refuses every guest SIGSYS action
/// (`guest::signal`), so death by SIGSYS is Linux's outcome here (for a vDSO
/// call, the ptrace backend's), and this gives it: SIGSYS back to its default
/// through the trusted gate, then one
/// call outside the gates, which the run's filter traps while SIGSYS is
/// blocked in this handler and by [`report_terminal_reason`]. Where the guest
/// may hold a SIGSYS handler of its own, Linux would run that handler instead,
/// and a stop by name for a SIGSYS the runtime does not own takes this path's
/// place. A SIGSYS another process sent (not `SYS_SECCOMP`) never comes here.
///
/// Never inlined: it runs only on the way to ending the process, and it stays
/// one symbol in every profile.
///
/// Ends the process at once, and no destructor runs.
#[inline(never)]
pub(crate) fn end_by_foreign_trap(trap: &SeccompTrap) -> ! {
    let mut line = StackLine::new();
    line.push_bytes(FOREIGN_TRAP_LINE_START);
    line.push_signed(trap.number);
    line.push_bytes(b" (filter data ");
    line.push_unsigned(u64::from(trap.data));
    line.push_bytes(b") at 0x");
    line.push_hex(trap.call_address);
    line.push_bytes(FOREIGN_TRAP_LINE_END);
    report_terminal_reason(line.as_bytes());
    crate::r#unsafe::end_by_sigsys()
}

/// Whether the run's own filter trapped `trap`, met in `phase`. The run's own
/// filters trap with the run's data (`seccomp::RUN_TRAP_TAG`). While the
/// runtime installs, that data names the run's own filter, which a successor
/// image inherits from its predecessor; any other data names another filter.
/// A call through the runtime's own gate is never trapped by the run's own
/// filter, which admits its gates, so there every data names another filter.
/// Never inlined: it runs only on the way to ending the process, and it stays
/// one symbol in every profile.
#[inline(never)]
fn trapped_by_runs_own_filter(trap: &SeccompTrap, phase: TrapPhase) -> bool {
    trap.data == crate::seccomp::RUN_TRAP_TAG && phase != TrapPhase::Running
}

/// The longest terminal line [`report_terminal_reason`] writes, its newline
/// included.
const TERMINAL_LINE_BYTES: usize = 512;

/// Reports `message`, one terminal line, without ever waiting for a reader,
/// after blocking every signal of the calling thread (a SIGPIPE from a
/// reader that is gone must not end the process before its caller does):
/// - standard error gets the line, written by the file's kind
///   ([`write_without_waiting`]). The runtime's other refusals and an
///   embedder's own constructor refusals go there too.
/// - When standard error did not take the whole line (a full pipe or
///   socket, a closed or unwritable descriptor) and the embedder reserved a
///   Tool output socket (`guest::protect::reserve_tool_output_fd`, for an
///   embedder that reads its Tool's records from that socket), the same line
///   goes there in one send that does not wait ([`send_without_waiting`]).
///
/// Nothing else can take the line without waiting, so with neither it is
/// lost; the exit status still says that the process ended this way.
///
/// The line always ends in one newline ([`terminal_line`]).
///
/// This blocks every signal for good, so it belongs only on the way to
/// ending the process. It isn't unsafe to call, though: the line is a
/// slice, the descriptors are the runtime's own, and the writes live behind
/// the unsafe module's wrappers.
pub fn report_terminal_reason(message: &[u8]) {
    crate::r#unsafe::block_every_signal();
    let (line, length) = terminal_line(message);
    report_line(
        libc::STDERR_FILENO,
        crate::guest::protect::tool_output_fd(),
        &line[..length],
    );
}

/// `message` as one terminal line and its length: as it is when it ends in
/// a newline and fits, otherwise cut to `TERMINAL_LINE_BYTES - 1` bytes and
/// given a newline. A reason that filled its [`StackLine`] has lost its own,
/// and whatever the process's reader prints next must start a line of its
/// own.
fn terminal_line(message: &[u8]) -> ([u8; TERMINAL_LINE_BYTES], usize) {
    let body = message.strip_suffix(b"\n").unwrap_or(message);
    let body = &body[..body.len().min(TERMINAL_LINE_BYTES - 1)];
    let mut line = [0_u8; TERMINAL_LINE_BYTES];
    line[..body.len()].copy_from_slice(body);
    line[body.len()] = b'\n';
    (line, body.len() + 1)
}

/// Writes `line` to `stderr` without waiting ([`write_without_waiting`]) and,
/// when that did not take the whole line, sends it on `tool_output`, if there
/// is one, without waiting ([`send_without_waiting`]).
fn report_line(stderr: libc::c_int, tool_output: Option<libc::c_int>, line: &[u8]) {
    let delivered = write_without_waiting(stderr, line);
    if !delivered && let Some(socket) = tool_output {
        send_without_waiting(socket, line);
    }
}

/// One write of `bytes` to `fd` that cannot wait for a reader, chosen by
/// the file's kind ([`file_kind`]), and whether it wrote all of `bytes`:
/// - a regular file or block device: one plain `write`, which waits for
///   storage, never for a reader. Not the non-waiting form: btrfs answers
///   `RWF_NOWAIT` on a copy-on-write file with EAGAIN (fs/btrfs/file.c
///   `btrfs_write_check`), which would lose the line where no reader exists.
/// - a socket: one send that does not wait ([`send_without_waiting`]).
/// - a pipe, FIFO or character device (a terminal, `/dev/null`): one
///   `pwritev2(RWF_NOWAIT)` at the current position; a full pipe answers
///   EAGAIN and is left unwritten. Where the file takes no non-waiting write
///   (EOPNOTSUPP: a terminal, a named FIFO), one write through a
///   non-blocking description of its own, `/proc/self/fd/N` opened
///   `O_NONBLOCK`, which leaves the guest's description as it is.
/// - anything else, or a kind that could not be learned (a closed number, a
///   directory, an `O_PATH` descriptor): nothing.
///
/// A short write is not resumed. No reader can hold the write. Storage still
/// can: a regular file on a network or FUSE file system whose server has
/// stopped answering can hold the plain write, and the reopening of a FIFO
/// there, until the server answers.
///
/// `fd` may be any descriptor number, since the wrappers under this let
/// the kernel validate it and a closed one simply has no kind.
pub(crate) fn write_without_waiting(fd: libc::c_int, bytes: &[u8]) -> bool {
    let Some(kind) = file_kind(fd) else {
        return false;
    };
    let written = match kind {
        libc::S_IFREG | libc::S_IFBLK => crate::r#unsafe::terminal_write(fd, bytes),
        libc::S_IFSOCK => return send_without_waiting(fd, bytes),
        libc::S_IFIFO | libc::S_IFCHR => {
            let written = crate::r#unsafe::terminal_write_nowait(fd, bytes);
            if written == -i64::from(libc::EOPNOTSUPP) {
                write_through_own_description(fd, bytes)
            } else {
                written
            }
        }
        _ => return false,
    };
    written == bytes.len() as i64
}

/// The kind of the file behind `fd`, its nonzero `S_IFMT` bits, or `None`
/// when it cannot be learned without waiting.
///
/// `statx(AT_STATX_DONT_SYNC)` first: it answers from cached attributes
/// instead of asking a network or FUSE file system. When `statx` fails (a
/// seccomp policy may deny it) or names no type, two questions the open file
/// answers from memory: `fcntl(F_GETPIPE_SZ)`, which only a pipe or FIFO
/// answers, and `getsockopt(SO_TYPE)`, which only a socket answers. Any other
/// file then has no kind here, and nothing is written to it.
///
/// No `fstat`: once its cached attributes have expired it asks a network or
/// FUSE file system, and waits for a server that may have stopped answering.
///
/// A call that returns 0 but names nothing has failed: a seccomp policy that
/// answers with errno 0 makes a call return 0 and fill in nothing. So a
/// `statx` result without `STATX_TYPE` in its mask or with a zero type, a pipe
/// size of 0 and a socket type of 0 are not answers.
fn file_kind(fd: libc::c_int) -> Option<libc::mode_t> {
    // `struct statx` as Linux defines it (include/uapi/linux/stat.h):
    // `stx_mask` at offset 0 and `stx_mode` at offset 28.
    const STX_MASK: usize = 0;
    const STX_MODE: usize = 28;
    if let Some(bytes) = crate::r#unsafe::terminal_statx(fd) {
        let mask = u32::from_ne_bytes([
            bytes[STX_MASK],
            bytes[STX_MASK + 1],
            bytes[STX_MASK + 2],
            bytes[STX_MASK + 3],
        ]);
        let mode = u16::from_ne_bytes([bytes[STX_MODE], bytes[STX_MODE + 1]]);
        let kind = libc::mode_t::from(mode) & libc::S_IFMT;
        if mask & libc::STATX_TYPE != 0 && kind != 0 {
            return Some(kind);
        }
    }
    if crate::r#unsafe::terminal_pipe_size(fd) > 0 {
        return Some(libc::S_IFIFO);
    }
    crate::r#unsafe::terminal_socket_type(fd)
        .filter(|&socket_type| socket_type != 0)
        .map(|_| libc::S_IFSOCK)
}

/// One write of `bytes` to the pipe, FIFO or character device `fd` names,
/// through a description of its own opened `O_NONBLOCK`
/// (`/proc/self/fd/N`), so the guest's description keeps its flags. The
/// write's result, or the open's error.
fn write_through_own_description(fd: libc::c_int, bytes: &[u8]) -> i64 {
    let mut path = StackLine::new();
    path.push_bytes(b"/proc/self/fd/");
    path.push_unsigned(fd as u64);
    path.push_bytes(b"\0");
    let own = crate::r#unsafe::terminal_open_nonblocking(path.as_bytes());
    if own < 0 {
        return own;
    }
    let written = crate::r#unsafe::terminal_write(own as libc::c_int, bytes);
    crate::r#unsafe::terminal_close(own as libc::c_int);
    written
}

/// One `sendto(MSG_DONTWAIT | MSG_NOSIGNAL)` of `bytes` on `socket`, and
/// whether it sent all of them: a full socket answers EAGAIN, and one whose
/// reader is gone EPIPE, without SIGPIPE.
pub(crate) fn send_without_waiting(socket: libc::c_int, bytes: &[u8]) -> bool {
    crate::r#unsafe::terminal_send_nowait(socket, bytes) == bytes.len() as i64
}

/// The SIGSYS action the runtime holds while it installs, until its own
/// handler replaces it. No filter of the runtime's exists yet, so a seccomp
/// SIGSYS here is a filter the process inherited trapping a syscall the
/// installation made, which [`refuse_trapped_runtime_call`] names. Dropped,
/// it puts back the action it replaced unless the runtime's handler has
/// replaced it. The shared installer (`guest::tool_install`) uses it.
#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
pub(crate) struct InstallReporter {
    previous: crate::r#unsafe::RecordedSigsysAction,
}

#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
impl InstallReporter {
    /// Installs the reporter as the SIGSYS action.
    ///
    /// The shared installer calls it on the installing thread, before any
    /// runtime signal action or filter exists. That ordering is what makes
    /// it useful rather than what makes it sound, since the handler is
    /// fixed in the unsafe module and only ever ends the process.
    pub(crate) fn arm() -> io::Result<Self> {
        let mut previous = crate::r#unsafe::RecordedSigsysAction::default();
        crate::r#unsafe::install_installation_reporter(Some(&mut previous))?;
        Ok(Self { previous })
    }

    /// Installs the reporter again and lets SIGSYS through. Preparing the
    /// guest's signal state resets every inherited handler, this one too, and
    /// blocks every signal until installation ends, where the restored mask
    /// lets SIGSYS through anyway.
    pub(crate) fn rearm(&self) -> io::Result<()> {
        crate::r#unsafe::install_installation_reporter(None)?;
        crate::r#unsafe::unblock_sigsys()
    }
}

#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
impl Drop for InstallReporter {
    fn drop(&mut self) {
        crate::r#unsafe::restore_sigsys_action(&self.previous);
    }
}

/// Proves the runtime's filter is installed, around an install that has
/// just run with `before` filters present: the count has to rise by exactly
/// one. A filter answering `seccomp` with errno 0 leaves it where it was,
/// and an unreadable count proves nothing either way, so both refuse by
/// name rather than serve an uninstrumented guest. Nothing needs to probe
/// the filter afterwards, because Linux ranks the runtime's trap above an
/// inherited errno and a supervisor's reply alike, so a filter that's there
/// traps the guest's calls whatever the filters beneath it would answer.
/// Both reads run before guest code, through the runtime's gate. The limit
/// is worth naming: a hostile launcher that controls the process's view of
/// procfs, or a USER_NOTIF supervisor answering the reads itself, can fake
/// the count — a bound status reporting one more filter beside an errno-0
/// seccomp call would do — and nothing
/// inside the process can tell. This catches a filter that lies, not a
/// launcher that does.
pub(crate) fn prove_runtime_filter(before: Option<u64>) -> Result<(), String> {
    check_filter_count(before, crate::r#unsafe::seccomp_filter_count())
}

/// The same proof for a successor image, which keeps the runtime filter its
/// predecessor installed and proved: `now`, read once the runtime's own SIGSYS
/// handler is in place, has to equal the count adoption recorded
/// (`seccomp::runtime_filter_inherited`). Linux removes no filter, so an
/// unchanged count means the same filters. One more was installed while this
/// image's runtime was installing, through the exec window, which keeps no
/// copy of it: nothing could say whether it reads the instruction pointer, so
/// this refuses it by name.
pub(crate) fn prove_inherited_runtime_filter(
    recorded: Option<core::num::NonZeroU64>,
    now: Option<u64>,
) -> Result<(), String> {
    match (recorded, now) {
        (Some(recorded), Some(now)) if now == recorded.get() => Ok(()),
        (Some(recorded), Some(now)) => Err(format!(
            "this successor image had {recorded} seccomp filter(s) when the runtime adopted it \
             and has {now} now, so a filter was installed while the runtime was installing, and \
             the runtime can't tell whether it reads the instruction pointer"
        )),
        _ => Err(
            "the runtime can't read this successor image's seccomp filter count, so it can't \
             prove its own filter is among those the image inherited"
                .to_owned(),
        ),
    }
}

/// [`prove_runtime_filter`]'s decision, apart from the reads.
fn check_filter_count(before: Option<u64>, after: Option<u64>) -> Result<(), String> {
    match (before, after) {
        (Some(before), Some(after)) if after == before + 1 => {}
        (Some(before), Some(after)) => {
            return Err(format!(
                "the runtime's seccomp filter isn't installed: the process had {before} \
                 filter(s) before installation and {after} after it, so a filter this \
                 process inherited answered the seccomp call itself"
            ));
        }
        _ => {
            return Err(
                "the runtime can't read this process's seccomp filter count, so it \
                 can't prove its own filter is installed"
                    .to_owned(),
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_exactly_one_more_filter_proves_the_install() {
        assert!(super::check_filter_count(Some(1), Some(2)).is_ok());
        assert!(super::check_filter_count(Some(0), Some(1)).is_ok());
        for (before, after) in [
            (None, Some(1)),
            (Some(1), None),
            (None, None),
            (Some(1), Some(1)),
            (Some(1), Some(3)),
            (Some(2), Some(1)),
        ] {
            let refused = super::check_filter_count(before, after).unwrap_err();
            assert!(
                refused.contains("seccomp filter"),
                "{before:?} to {after:?}: {refused}"
            );
        }
    }

    #[test]
    fn only_an_unchanged_count_proves_an_inherited_filter() {
        let two = core::num::NonZeroU64::new(2);
        assert!(super::prove_inherited_runtime_filter(two, Some(2)).is_ok());
        for (recorded, now) in [(two, Some(3)), (two, Some(1)), (two, None), (None, Some(2))] {
            let refused = super::prove_inherited_runtime_filter(recorded, now).unwrap_err();
            assert!(
                refused.contains("seccomp filter"),
                "{recorded:?} to {now:?}: {refused}"
            );
        }
    }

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
            let trap = unsafe { crate::r#unsafe::seccomp_trap(info) };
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

    /// Removes a file a test made, when the test ends.
    struct Unlink(std::path::PathBuf);

    impl Drop for Unlink {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    /// On a pipe with room the line arrives whole; on a full pipe whose
    /// writing end blocks, the write returns at once, says it wrote nothing,
    /// and leaves the pipe as it was. In a forked child with an alarm of its
    /// own, so a write that waited would end the child by SIGALRM instead of
    /// hanging the harness.
    #[test]
    fn a_full_blocking_pipe_does_not_hold_the_write() {
        let (reader, writer) = pipe(libc::O_CLOEXEC);
        assert!(
            write_without_waiting(writer.as_raw_fd(), b"reason\n"),
            "a pipe with room did not take the whole line"
        );
        assert_eq!(read_all(&reader), b"reason\n");

        fill(&writer);
        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            unsafe {
                libc::alarm(20);
                let wrote = write_without_waiting(writer.as_raw_fd(), b"reason\n");
                libc::_exit(if wrote { 4 } else { 0 });
            }
        }
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "the write waited on a full pipe, or said it wrote to one: {status:#x}"
        );
        let held = read_all(&reader);
        assert!(!held.is_empty() && held.iter().all(|&byte| byte == b'x'));
    }

    /// Whether a non-waiting write to `file` is refused with EAGAIN, as on a
    /// copy-on-write btrfs file. Only then can a test tell the plain write a
    /// regular file gets from the non-waiting form. A write the probe makes
    /// lands at offset 0, before the line the test then writes there.
    fn nonwaiting_write_refused_with_eagain(file: &std::fs::File, test: &str) -> bool {
        let vector = libc::iovec {
            iov_base: b"x".as_ptr() as *mut libc::c_void,
            iov_len: 1,
        };
        let written = unsafe { libc::pwritev2(file.as_raw_fd(), &vector, 1, 0, libc::RWF_NOWAIT) };
        let error = std::io::Error::last_os_error().raw_os_error();
        if written == -1 && error == Some(libc::EAGAIN) {
            return true;
        }
        eprintln!(
            "{test}: unmeasured: this file system answers an RWF_NOWAIT write with {written} \
             (errno {error:?}), not EAGAIN, so this run cannot tell a plain write from a \
             non-waiting one"
        );
        false
    }

    /// A regular file gets the whole line through a plain write, whatever its
    /// file system. The temporary directory on this project's hosts is btrfs,
    /// which answers an `RWF_NOWAIT` write to a copy-on-write file with EAGAIN
    /// (fs/btrfs/file.c `btrfs_write_check`): a non-waiting write would leave
    /// the file empty. Elsewhere (tmpfs, ext4) the run reports "unmeasured",
    /// since both forms would write the line there.
    #[test]
    fn a_regular_file_gets_the_whole_line() {
        let path = std::env::temp_dir().join(format!(
            "reverie-inguest-terminal-file-{}",
            std::process::id()
        ));
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        let _unlink = Unlink(path.clone());
        nonwaiting_write_refused_with_eagain(&file, "a_regular_file_gets_the_whole_line");
        assert!(
            write_without_waiting(file.as_raw_fd(), b"reason\n"),
            "a regular file did not take the whole line"
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"reason\n");
    }

    /// A socket gets the whole line in one send that does not wait.
    #[test]
    fn a_socket_gets_the_whole_line() {
        let mut pair = [-1; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                    0,
                    pair.as_mut_ptr(),
                )
            },
            0
        );
        let (sender, receiver) =
            unsafe { (OwnedFd::from_raw_fd(pair[0]), OwnedFd::from_raw_fd(pair[1])) };
        assert!(
            write_without_waiting(sender.as_raw_fd(), b"reason\n"),
            "a socket did not take the whole line"
        );
        assert_eq!(received(&receiver), b"reason\n");
    }

    /// What a Tool output socket holds, without waiting: its one queued
    /// message, or nothing.
    fn received(socket: &OwnedFd) -> Vec<u8> {
        let mut message = [0_u8; TERMINAL_LINE_BYTES];
        let count = unsafe {
            libc::recv(
                socket.as_raw_fd(),
                message.as_mut_ptr().cast(),
                message.len(),
                libc::MSG_DONTWAIT,
            )
        };
        message[..count.max(0) as usize].to_vec()
    }

    /// Aborts the whole test binary if the test that holds it has not ended
    /// within 20 seconds, so that a write that waits on a full pipe kills the
    /// run visibly instead of hanging it. The test ending, or failing, drops
    /// it in time.
    struct Watchdog(std::sync::Arc<std::sync::atomic::AtomicBool>);

    impl Watchdog {
        fn new(test: &'static str) -> Self {
            let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let seen = done.clone();
            std::thread::spawn(move || {
                for _ in 0..200 {
                    if seen.load(Ordering::Acquire) {
                        return;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                eprintln!("{test}: still running after 20 s (a write waited); aborting");
                std::process::abort();
            });
            Self(done)
        }
    }

    impl Drop for Watchdog {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    /// With standard error a full pipe, the line goes whole to the Tool
    /// output socket, and the pipe is left as it was; with room on standard
    /// error, the line goes there and the socket gets nothing. In this
    /// process, on descriptors of the test's own, so that no fork can hold a
    /// copy of another test's descriptors; the writing end of the full pipe
    /// blocks, so a [`Watchdog`] bounds the test.
    #[test]
    fn a_full_standard_error_sends_the_line_to_the_tool_output_socket() {
        let _watchdog =
            Watchdog::new("a_full_standard_error_sends_the_line_to_the_tool_output_socket");
        let mut pair = [-1; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                    0,
                    pair.as_mut_ptr(),
                )
            },
            0
        );
        let (sender, receiver) =
            unsafe { (OwnedFd::from_raw_fd(pair[0]), OwnedFd::from_raw_fd(pair[1])) };

        let (reader, writer) = pipe(libc::O_CLOEXEC);
        fill(&writer);
        report_line(writer.as_raw_fd(), Some(sender.as_raw_fd()), b"reason\n");
        assert_eq!(
            received(&receiver),
            b"reason\n",
            "the Tool output socket did not get the line"
        );
        let held = read_all(&reader);
        assert!(!held.is_empty() && held.iter().all(|&byte| byte == b'x'));

        let (reader, writer) = pipe(libc::O_CLOEXEC);
        report_line(writer.as_raw_fd(), Some(sender.as_raw_fd()), b"reason\n");
        assert_eq!(read_all(&reader), b"reason\n");
        assert_eq!(
            received(&receiver),
            b"",
            "the line went to the socket although standard error took it"
        );
    }

    /// A terminal line always ends in one newline: a reason that filled its
    /// line (no newline left) is cut to one byte short of the bound and given
    /// one, a reason without a newline gets one, and a line that has its
    /// newline stays as it is.
    #[test]
    fn a_terminal_line_always_ends_in_one_newline() {
        let mut cut = vec![b'r'; TERMINAL_LINE_BYTES - 1];
        cut.push(b'\n');
        for (message, expected) in [
            (vec![b'r'; TERMINAL_LINE_BYTES], cut.clone()),
            (vec![b'r'; TERMINAL_LINE_BYTES + 88], cut),
            (b"reason".to_vec(), b"reason\n".to_vec()),
            (b"reason\n".to_vec(), b"reason\n".to_vec()),
        ] {
            let (line, length) = terminal_line(&message);
            assert_eq!(&line[..length], expected.as_slice(), "{message:?}");
        }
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
        assert!(
            write_without_waiting(writer.as_raw_fd(), b"reason\n"),
            "a named FIFO with room did not take the whole line"
        );
        assert_eq!(read_all(&reader), b"reason\n");
        let flags = unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_GETFL) };
        assert_eq!(flags & libc::O_NONBLOCK, 0);
    }
}
