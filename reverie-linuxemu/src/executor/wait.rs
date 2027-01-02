/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! wait4 and waitid (gVisor: pkg/sentry/syscalls/linux/sys_thread.go).

use super::*;

pub(super) fn wait4_options_supported(raw: u64) -> bool {
    // Linux decodes options as int. WUNTRACED adds stopped-child eligibility;
    // it does not exclude the terminal statuses already represented here.
    // Terminal-only admission relies on stops remaining unsupported:
    // kill_signal/send_thread_signal refuse Stop, validate_deferred_signal_event
    // refuses SIGSTOP, and validate_child_exit_signal_event refuses CLD_STOPPED.
    // vm::deliver_selected_signal_at_boundary and parked_signal_runtime's
    // observe_parked_signal_impl also refuse a remaining Stop disposition.
    // Adding stopped children requires extending wait4 before changing the
    // wait4_wuntraced_requires_unsupported_stopped_children contract test.
    // WCONTINUED adds continued-child eligibility on the same terms: no
    // child can stop here, so none can continue either.
    let options = raw as libc::c_int;
    options & !(libc::WNOHANG | libc::WUNTRACED | libc::WCONTINUED) == 0
}

pub(super) fn wait_group_exit_status<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
) -> Option<ExitStatus> {
    let identity = state.children.task_identity().ok()?;
    if identity.tid.as_raw() != state.tid || identity.process.tgid.as_raw() != state.pid {
        return None;
    }
    state
        .task_lifecycle
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .live_task_group_exit_status(identity)
}

fn parent_terminated_wait<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
) -> crate::Result<i64> {
    Err(match wait_group_exit_status(state) {
        Some(status) => crate::Error::ChildWaitGroupExit { status },
        None => crate::Error::RunAborted,
    })
}

/// A scalar copyout whose backing has no fault-contained atomic store
/// refuses that capability before consuming a child. Ordinary permission faults
/// retain Linux's existing consume-then-copyout behavior: they are NOT moved
/// ahead of selection, and earlier faulting fields still win over later ones.
pub(super) fn preflight_wait_scalar_outputs<M: GuestMemoryAccess<Error: crate::RunMemoryError>>(
    memory: &M,
    args: &[u64; 6],
    waitid_call: bool,
) -> crate::Result<()> {
    let address = if waitid_call { args[2] } else { args[1] };
    if address == 0 || (waitid_call && address >= X86_64_GUEST_USER_LIMIT) {
        return Ok(());
    }
    let offsets: &[u64] = if waitid_call {
        &[0, 4, 8, 16, 20, 24]
    } else {
        &[0]
    };
    if !offsets.iter().any(|offset| {
        address
            .checked_add(*offset)
            .is_some_and(|address| memory.atomic_store_may_refuse(address, 4))
    }) {
        return Ok(());
    }
    for offset in offsets {
        let Some(field) = address.checked_add(*offset) else {
            return Ok(());
        };
        if waitid_call && field + 4 > X86_64_GUEST_USER_LIMIT {
            return Ok(());
        }
        match memory.preflight_atomic_store(field, 4) {
            Ok(()) => {}
            Err(error) if reverie::provider::MemoryError::is_guest_fault(&error) => {
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn rusage_bytes(total: (u64, u64)) -> [u8; std::mem::size_of::<libc::rusage>()] {
    let mut bytes = [0; std::mem::size_of::<libc::rusage>()];
    for (i, nanos) in [total.0, total.1].into_iter().enumerate() {
        let sec = (nanos / 1_000_000_000) as i64;
        let usec = (nanos % 1_000_000_000 / 1000) as i64;
        bytes[i * 16..i * 16 + 8].copy_from_slice(&sec.to_ne_bytes());
        bytes[i * 16 + 8..i * 16 + 16].copy_from_slice(&usec.to_ne_bytes());
    }
    bytes
}

fn child_total<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    selected: &crate::executor::process_signal_publication::child_wait::SelectedChildWait,
) -> (u64, u64) {
    state
        .task_lifecycle
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .exited_total((selected.child.tgid.as_raw(), selected.child.generation))
}

fn release_reaped_capabilities<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    selected: &crate::executor::process_signal_publication::child_wait::SelectedChildWait,
) {
    if selected.receipt.is_some() {
        state
            .task_lifecycle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .release_zombie_capabilities(selected.child.tgid.as_raw(), selected.child.generation);
        state
            .task_lifecycle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .reap_cpu_for(
                state.tid,
                (selected.child.tgid.as_raw(), selected.child.generation),
            );
    }
}

pub(super) fn wait4_result<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &M,
    state: &mut LoadedStaticElf<S>,
    args: &[u64; 6],
) -> crate::Result<i64> {
    // Linux pid_t is signed low32. Retain the existing raw backend's single
    // group selector approximation; this change does not add PGID support.
    let requested = args[0] as i32;
    if !wait4_options_supported(args[2]) {
        return Ok(negative_errno(libc::EINVAL));
    }
    let nonblocking = args[2] as libc::c_int & libc::WNOHANG != 0;
    if args[1] != 0 && memory.atomic_store_may_refuse(args[1], 4) {
        // This observation never consumes a ready child. A no-result return
        // does not attempt a status store, so its native ECHILD/zero result
        // precedes the scalar capability check. A ready or potentially
        // blocking result still refuses before any consuming selection.
        match state
            .children
            .select((requested > 0).then_some(requested), false, true)?
        {
            ChildWaitSelection::NoChild => return Ok(negative_errno(libc::ECHILD)),
            ChildWaitSelection::Pending if nonblocking => return Ok(0),
            ChildWaitSelection::ParentTerminated => return parent_terminated_wait(state),
            ChildWaitSelection::Interrupted => return Ok(negative_errno(libc::EINTR)),
            ChildWaitSelection::Pending | ChildWaitSelection::Ready(_) => {}
        }
    }
    preflight_wait_scalar_outputs(memory, args, false)?;
    let selected =
        match state
            .children
            .select((requested > 0).then_some(requested), true, nonblocking)?
        {
            ChildWaitSelection::Ready(selected) => selected,
            ChildWaitSelection::ParentTerminated => return parent_terminated_wait(state),
            ChildWaitSelection::Pending => return Ok(0),
            ChildWaitSelection::NoChild => return Ok(negative_errno(libc::ECHILD)),
            ChildWaitSelection::Interrupted => return Ok(negative_errno(libc::EINTR)),
        };
    let child_pid = selected.child.tgid.as_raw();
    let status = selected.status.into_raw();
    // Selection already consumed the exact family edge. Preserve that receipt
    // through either output fault: status is nonpartial and precedes bulk usage.
    let usage = rusage_bytes(child_total(state, &selected));
    release_reaped_capabilities(state, &selected);
    state.consumed_child_wait = selected.receipt;
    if args[1] != 0 && memory.put_user_i32(args[1], status).is_err() {
        return Ok(negative_errno(libc::EFAULT));
    }
    if args[3] != 0 && memory.copy_to_user(args[3], &usage).is_err() {
        return Ok(negative_errno(libc::EFAULT));
    }
    Ok(i64::from(child_pid))
}

#[cfg(test)]
pub(super) fn wait4<S: reverie::provider::AddressSpaceOwner>(
    memory: &mut GuestMemory,
    state: &mut LoadedStaticElf<S>,
    args: &[u64; 6],
) -> i64 {
    wait4_result(&ProviderMemory(memory), state, args)
        .expect("raw wait4 fixture has a coherent family ledger")
}

#[repr(C)]
pub(super) struct GuestWaitidSiginfo {
    pub(super) si_signo: libc::c_int,
    pub(super) si_errno: libc::c_int,
    pub(super) si_code: libc::c_int,
    pub(super) _union_alignment: libc::c_int,
    pub(super) si_pid: libc::pid_t,
    pub(super) si_uid: libc::uid_t,
    pub(super) si_status: libc::c_int,
    pub(super) _clock_alignment: libc::c_int,
    pub(super) _si_utime: libc::c_long,
    pub(super) _si_stime: libc::c_long,
    pub(super) _padding: [u8; std::mem::size_of::<libc::siginfo_t>() - 48],
}

pub(super) fn waitid_options_supported(raw: u64) -> bool {
    // Linux decodes options as int. Retain the existing terminal-only subset;
    // accepting stopped/continued events needs separate backend support.
    let options = raw as libc::c_int;
    let allowed = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
    options & libc::WEXITED != 0 && options & !allowed == 0
}

pub(super) fn finish_waitid<M: GuestMemoryAccess<Error: crate::RunMemoryError>>(
    memory: &M,
    args: &[u64; 6],
    event: Option<&GuestWaitidSiginfo>,
    result: i64,
) -> i64 {
    finish_waitid_with_usage(memory, args, event, result, (0, 0))
}

pub(super) fn finish_waitid_with_usage<M: GuestMemoryAccess<Error: crate::RunMemoryError>>(
    memory: &M,
    args: &[u64; 6],
    event: Option<&GuestWaitidSiginfo>,
    result: i64,
    usage: (u64, u64),
) -> i64 {
    // Only a positive event writes rusage, before any siginfo field. Preserve
    // the writable-prefix copy; the usage is the child's own total.
    if event.is_some() && args[4] != 0 {
        let size = std::mem::size_of::<libc::rusage>();
        if validate_guest_iovec_address(args[4], size).is_err()
            || memory.copy_to_user(args[4], &rusage_bytes(usage)).is_err()
        {
            return negative_errno(libc::EFAULT);
        }
    }
    if args[2] == 0 {
        return result;
    }
    // x86-64 Linux's constant-size access_ok does not validate a full siginfo
    // span. Only the six scalar fields are accessed. The architectural guard
    // page still faults even if a synthetic guest memory maps beyond it.
    if args[2] >= X86_64_GUEST_USER_LIMIT {
        return negative_errno(libc::EFAULT);
    }
    let fields = event.map_or([0; 6], |info| {
        [
            info.si_signo,
            info.si_errno,
            info.si_code,
            info.si_pid,
            info.si_uid as libc::c_int,
            info.si_status,
        ]
    });
    for (offset, value) in [0_u64, 4, 8, 16, 20, 24].into_iter().zip(fields) {
        // The bounded starting address makes this addition nonoverflowing.
        // Stop before a scalar crosses the architectural guard: earlier fields
        // remain, and the failing scalar, padding and tail stay untouched.
        let address = args[2] + offset;
        if address + 4 > X86_64_GUEST_USER_LIMIT || memory.put_user_i32(address, value).is_err() {
            return negative_errno(libc::EFAULT);
        }
    }
    result
}

/// The child a `waitid(P_PIDFD, raw, ...)` waits for, and whether its pidfd
/// is nonblocking, as Linux resolves the descriptor (`kernel_waitid_prepare`
/// and `pidfd_get_pid`, kernel/exit.c and kernel/pid.c): EINVAL for a
/// negative descriptor, EBADF for one that is not open or not a pidfd. A
/// pidfd for a guest process names its process ([`GuestPidfd`]), which is
/// no child to wait for once it has been reaped (ECHILD), nor when it is the
/// caller's own (the wait finds no such child: ECHILD). Any other pidfd
/// names a process outside the run, which is no child of the caller either
/// (ECHILD); so does the stand-in alone that a task outside any process
/// family gets for its own process.
// TODO-HUMAN-REVIEW(https://github.com/rrnewton/reverie/pull/1410): Review waitid(P_PIDFD).
pub(super) fn pidfd_wait_target<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    raw: u64,
) -> Result<(i32, bool), libc::c_int> {
    // The descriptor is the syscall's pid_t argument: Linux reads the
    // register's low 32 bits.
    let fd = raw as libc::c_int;
    if fd < 0 {
        return Err(libc::EINVAL);
    }
    let Some(host_fd) = host_fd(state, crate::elf::GuestFd(fd)).map(crate::elf::HostFd::raw) else {
        return Err(libc::EBADF);
    };
    let Some(pidfd) = guest_pidfd(state, fd) else {
        return Err(if fd_link_target_is(host_fd, b"anon_inode:[pidfd]") {
            libc::ECHILD
        } else {
            libc::EBADF
        });
    };
    let target = pidfd.target();
    if state.children.registry().is_none_or(|registry| {
        registry.pidfd_target_state(target) == process_signal_publication::PidfdTargetState::Reaped
    }) {
        return Err(libc::ECHILD);
    }
    let flags = fd_status_flags(host_fd).map_err(|error| -error as libc::c_int)?;
    Ok((target.tgid.as_raw(), flags & libc::O_NONBLOCK != 0))
}

// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW(PR-227): Review serialized-child waitid ABI emulation.
pub(super) fn waitid_result<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &M,
    state: &mut LoadedStaticElf<S>,
    args: &[u64; 6],
) -> crate::Result<i64> {
    if !waitid_options_supported(args[3]) {
        return Ok(finish_waitid(
            memory,
            args,
            None,
            negative_errno(libc::EINVAL),
        ));
    }
    let mut pidfd_nonblocking = false;
    let requested = match args[0] as libc::idtype_t {
        libc::P_PID => match i32::try_from(args[1]) {
            Ok(pid) => Some(pid),
            Err(_) => {
                return Ok(finish_waitid(
                    memory,
                    args,
                    None,
                    negative_errno(libc::ECHILD),
                ));
            }
        },
        libc::P_ALL | libc::P_PGID => None,
        // AUTONOMOUS-BOT-IMPLEMENTED
        libc::P_PIDFD => match pidfd_wait_target(state, args[1]) {
            Ok((pid, nonblocking)) => {
                pidfd_nonblocking = nonblocking;
                Some(pid)
            }
            Err(errno) => {
                return Ok(finish_waitid(memory, args, None, negative_errno(errno)));
            }
        },
        _ => {
            return Ok(finish_waitid(
                memory,
                args,
                None,
                negative_errno(libc::EINVAL),
            ));
        }
    };
    preflight_wait_scalar_outputs(memory, args, true)?;
    let wnohang = args[3] as libc::c_int & libc::WNOHANG != 0;
    let selected = match state.children.select(
        requested,
        args[3] as libc::c_int & libc::WNOWAIT == 0,
        wnohang || pidfd_nonblocking,
    )? {
        ChildWaitSelection::Ready(selected) => selected,
        ChildWaitSelection::ParentTerminated => return parent_terminated_wait(state),
        // A nonblocking pidfd makes the wait WNOHANG, and a wait that only
        // that made return early answers EAGAIN (`kernel_waitid`,
        // kernel/exit.c).
        ChildWaitSelection::Pending if pidfd_nonblocking && !wnohang => {
            return Ok(finish_waitid(
                memory,
                args,
                None,
                negative_errno(libc::EAGAIN),
            ));
        }
        ChildWaitSelection::Pending => {
            return Ok(finish_waitid(memory, args, None, 0));
        }
        ChildWaitSelection::Interrupted => {
            return Ok(finish_waitid(
                memory,
                args,
                None,
                negative_errno(libc::EINTR),
            ));
        }
        ChildWaitSelection::NoChild => {
            return Ok(finish_waitid(
                memory,
                args,
                None,
                negative_errno(libc::ECHILD),
            ));
        }
    };
    let child_pid = selected.child.tgid.as_raw();
    let status = selected.status;
    let usage = child_total(state, &selected);
    release_reaped_capabilities(state, &selected);
    state.consumed_child_wait = selected.receipt;
    let (si_code, si_status) = match status {
        ExitStatus::Exited(code) => (libc::CLD_EXITED, code),
        ExitStatus::Signaled(signal, true) => (libc::CLD_DUMPED, signal as libc::c_int),
        ExitStatus::Signaled(signal, false) => (libc::CLD_KILLED, signal as libc::c_int),
        ExitStatus::SignaledRaw(signal, true) => (libc::CLD_DUMPED, signal),
        ExitStatus::SignaledRaw(signal, false) => (libc::CLD_KILLED, signal),
    };
    let info = GuestWaitidSiginfo {
        si_signo: libc::SIGCHLD,
        si_errno: 0,
        si_code,
        _union_alignment: 0,
        si_pid: child_pid,
        si_uid: state.identity_ids().0,
        si_status,
        _clock_alignment: 0,
        _si_utime: 0,
        _si_stime: 0,
        _padding: [0; std::mem::size_of::<libc::siginfo_t>() - 48],
    };
    Ok(finish_waitid_with_usage(
        memory,
        args,
        Some(&info),
        0,
        usage,
    ))
}

#[cfg(test)]
pub(super) fn waitid<S: reverie::provider::AddressSpaceOwner>(
    memory: &mut GuestMemory,
    state: &mut LoadedStaticElf<S>,
    args: &[u64; 6],
) -> i64 {
    waitid_result(&ProviderMemory(memory), state, args)
        .expect("raw waitid fixture has a coherent family ledger")
}
