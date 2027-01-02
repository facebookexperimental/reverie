/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Syscall dispatch (gVisor: pkg/sentry/syscalls/linux, linux64.go).

use super::*;

// Retain the audited process-syscall classification even though the root
// dispatcher no longer excludes these syscalls from Reverie tools.
#[allow(dead_code)]
pub(crate) fn is_process_syscall(number: u64) -> bool {
    number == libc::SYS_fork as u64
        || number == libc::SYS_vfork as u64
        || number == libc::SYS_clone as u64
        || number == libc::SYS_clone3 as u64
        || number == libc::SYS_execve as u64
        || number == libc::SYS_execveat as u64
        // AUTONOMOUS-BOT-IMPLEMENTED
        // TODO-HUMAN-REVIEW(PR-92): Review wait4 process-action classification.
        || number == libc::SYS_wait4 as u64
        // AUTONOMOUS-BOT-IMPLEMENTED
        // TODO-HUMAN-REVIEW(PR-227): Review waitid process-action classification.
        || number == libc::SYS_waitid as u64
}

/// Why a vfork child may not move its program break before it execs
/// ([`vfork_child_moves_break`]).
pub(super) const VFORK_CHILD_BREAK_REASON: &str = concat!(
    "a vfork child shares its parent's address space until it execs or exits, and runs on ",
    "a copy here whose changes to private memory go back to the parent, but whose program ",
    "break cannot: on Linux this call would move the parent's break too"
);

/// Whether this call is a `brk` by which a vfork child's copy of its parent's
/// address space ([`GuestMemory::shares_parent_address_space`]) would move
/// the program break before the child execs. The break is the address
/// space's, so on Linux the parent's moves too, even by less than a page,
/// which changes no mapping; the copy cannot carry it back. `brk(0)`, and a
/// request below the minimum break, which Linux answers with the old break,
/// go on. The copy's other mapping changes are checked when its window ends
/// (`GuestMemory::return_vfork_changes`), so a mapping the child creates and
/// removes in between, as a tool's scratch page is, goes on.
pub(super) fn vfork_child_moves_break<
    S: reverie::provider::AddressSpaceOwner<Error: crate::RunMemoryError>,
>(
    owner: &S,
    state: &LoadedStaticElf<S>,
    number: u64,
    args: &[u64; 6],
) -> bool {
    owner.is_borrowed()
        && !S::VFORK.may_move_break
        && number == libc::SYS_brk as u64
        && args[0] >= state.mm.min_break
        && args[0] != user_cursors(&owner.view()).program_break.get()
}

/// Why a vfork child may not create a thread before it execs
/// ([`vfork_child_creates_thread`]).
pub(super) const VFORK_CHILD_THREAD_REASON: &str = concat!(
    "a vfork child shares its parent's address space until it execs or exits, and runs on ",
    "a copy here whose changes go back to the parent when its window ends; Linux ends that ",
    "window when the creating task execs or exits, whatever threads of the child still run, ",
    "and a copy cannot go back while another thread still changes it"
);

/// Whether a space refuses thread creation: only a borrowed one whose backend
/// forbids it ([`reverie::provider::VforkLimits::may_create_threads`]).
pub(super) fn borrowed_thread_refused(borrowed: bool, may_create_threads: bool) -> bool {
    borrowed && !may_create_threads
}

/// Whether this call creates a thread (`CLONE_THREAD`) in a vfork child's
/// copy of its parent's address space
/// ([`GuestMemory::shares_parent_address_space`]) before the child execs.
/// The window ends, on Linux, at the creating task's exec or exit
/// (`mm_release()` completes the vfork whatever other users of the mm
/// remain), while here the copy's changes can go back only once nothing
/// else runs in it, so the thread is refused before task-ID allocation,
/// child copyout or any process action. A multithreaded parent is not
/// affected, and a nested vfork-style child (`CLONE_VM|CLONE_VFORK`) goes on.
/// `clone3`'s flags are read here and again by the call itself: nothing else
/// runs in the copy, whose only thread is this caller, so the two reads agree.
pub(super) fn vfork_child_creates_thread<
    S: reverie::provider::AddressSpaceOwner<Error: crate::RunMemoryError>,
>(
    memory: &S,
    number: u64,
    args: &[u64; 6],
) -> bool {
    if !borrowed_thread_refused(memory.is_borrowed(), S::VFORK.may_create_threads) {
        return false;
    }
    let flags = if number == libc::SYS_clone as u64 {
        args[0]
    } else if number == libc::SYS_clone3 as u64 {
        match read_clone3(&memory.view(), args[0], args[1]) {
            Ok(clone) => clone.flags,
            // The call itself answers a bad argument.
            Err(_) => return false,
        }
    } else {
        return false;
    };
    flags & libc::CLONE_THREAD as u64 != 0
}

// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW(PR-216): Review direct-worker classification for CLONE_THREAD.
// CLONE_THREAD is no longer treated as backend-owned (workers now run through
// the Tool loop; see runtime.rs), so this classifier is retained only for the
// clone-flag decoding regression tests below.
#[cfg(test)]
pub(crate) fn is_thread_clone_request<
    S: reverie::provider::AddressSpaceOwner<Error: crate::RunMemoryError>,
>(
    request: &SyscallRequest,
    memory: &S,
) -> bool {
    if request.number() == libc::SYS_clone as u64 {
        return request.args()[0] & libc::CLONE_THREAD as u64 != 0;
    }
    if request.number() == libc::SYS_clone3 as u64 {
        let args = request.args();
        return read_clone3(&memory.view(), args[0], args[1])
            .is_ok_and(|clone| clone.flags & libc::CLONE_THREAD as u64 != 0);
    }
    false
}

#[cfg(test)]
pub(crate) fn execute_basic_syscall<
    S: reverie::provider::AddressSpaceOwner<Error: crate::RunMemoryError>,
>(
    memory: &mut S,
    state: &mut LoadedStaticElf<S>,
    request: &SyscallRequest,
) -> SyscallAction {
    execute_basic_syscall_with_output(memory, state, request, None, None)
}

#[cfg(test)]
pub(super) fn execute_basic_syscall_with_output<
    S: reverie::provider::AddressSpaceOwner<Error: crate::RunMemoryError>,
>(
    memory: &mut S,
    state: &mut LoadedStaticElf<S>,
    request: &SyscallRequest,
    current_user_stack_pointer: Option<u64>,
    output: Option<&mut CapturedOutput>,
) -> SyscallAction {
    execute_basic_syscall_with_read_context(
        memory,
        state,
        request,
        current_user_stack_pointer,
        output,
        None,
    )
}

pub(super) fn execute_basic_syscall_with_read_context<
    S: reverie::provider::AddressSpaceOwner<Error: crate::RunMemoryError>,
>(
    memory: &mut S,
    state: &mut LoadedStaticElf<S>,
    request: &SyscallRequest,
    current_user_stack_pointer: Option<u64>,
    output: Option<&mut CapturedOutput>,
    terminal_read: Option<(
        &mut crate::terminal_read::ReadContext,
        reverie::SignalTaskIdentity,
    )>,
) -> SyscallAction {
    let action = execute_basic_syscall_dispatch(
        memory,
        state,
        request,
        current_user_stack_pointer,
        output,
        terminal_read,
    );
    // A call where no guest result can stand for what it did ends the run in
    // place of its result (`end_run`).
    let action = match take_run_failure() {
        Some(error) => SyscallAction::Failure(error),
        None => action,
    };
    let action = match action {
        SyscallAction::Failure(error) => SyscallAction::Failure(
            reverie::provider::AddressSpaceOwner::capture_failure(memory, error.into()).into(),
        ),
        action => action,
    };
    // Direct dispatch has released its allocation and copy guards. Checked
    // dispatch separately defers notifications only while its actual shared
    // descriptor-table guard remains held.
    if let Some(failure) = reverie::provider::AddressSpaceOwner::pending_failure(memory) {
        return SyscallAction::Failure(failure.into());
    }
    action
}

/// The syscalls that change the address space's layout, which dispatch
/// serializes under the memory's allocation transaction
/// ([`execute_basic_syscall_dispatch`]), and before which it keeps the guard
/// flag on every page of each line a split may cut
/// (`mapping_list::spread_guard_marks`, at the addresses
/// [`layout_edit_boundaries`] names). madvise counts: MADV_DONTNEED
/// classifies pages and then zeroes them, and a mapping replaced between the
/// two (by a host-owned worker's executor) must not have its new contents
/// erased; and its flag changes split lines.
/// munlock and munlockall count: they take `FLAG_LOCKED` from the mappings
/// they unlock, which splits a line munlock covers part of.
pub(super) const LAYOUT_SYSCALLS: [libc::c_long; 9] = [
    libc::SYS_brk,
    libc::SYS_mmap,
    libc::SYS_mremap,
    libc::SYS_munmap,
    libc::SYS_mprotect,
    libc::SYS_madvise,
    libc::SYS_pkey_mprotect,
    libc::SYS_munlock,
    libc::SYS_munlockall,
];

/// Whether syscall `number` is one of [`LAYOUT_SYSCALLS`].
pub(super) fn mutates_layout(number: u64) -> bool {
    LAYOUT_SYSCALLS
        .iter()
        .any(|layout| *layout as u64 == number)
}

/// The user addresses at which layout syscall `number` with `args` may split
/// a line (a mapping as Linux lists it): the ends of each range it may
/// change, maps over, unmaps or moves, rounded to pages; `None` for a
/// syscall not in [`LAYOUT_SYSCALLS`]. Generous: an address that splits
/// nothing costs a lookup. `program_break` is the current break.
pub(super) fn layout_edit_boundaries(
    number: u64,
    args: &[u64; 6],
    program_break: u64,
) -> Option<Vec<u64>> {
    let page_down = |address: u64| address & !(PAGE_SIZE - 1);
    let page_up = |address: u64| address.saturating_add(PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
    let range =
        |start: u64, length: u64| vec![page_down(start), page_up(start.saturating_add(length))];
    let number = number as libc::c_long;
    Some(match number {
        libc::SYS_mmap => {
            // Only a fixed mapping can replace part of a line;
            // MAP_FIXED_NOREPLACE maps nothing over one.
            if args[3] & libc::MAP_FIXED as u64 != 0 {
                range(args[0], args[1])
            } else {
                Vec::new()
            }
        }
        libc::SYS_munmap
        | libc::SYS_mprotect
        | libc::SYS_pkey_mprotect
        | libc::SYS_madvise
        | libc::SYS_munlock => range(args[0], args[1]),
        // Unlocking every mapping whole splits none.
        libc::SYS_munlockall => Vec::new(),
        libc::SYS_mremap => {
            // The source's ends, where a shrink cuts it, and a fixed
            // destination's ends.
            let mut boundaries = range(args[0], args[1]);
            boundaries.push(page_up(args[0].saturating_add(args[2])));
            if args[3] & libc::MREMAP_FIXED as u64 != 0 {
                boundaries.extend(range(args[4], args[2]));
            }
            boundaries
        }
        // A break that shrinks unmaps from the new break's page up to the
        // old break's page end.
        libc::SYS_brk => vec![page_up(args[0]), page_up(program_break)],
        _ => return None,
    })
}

fn execute_basic_syscall_dispatch<
    S: reverie::provider::AddressSpaceOwner<Error: crate::RunMemoryError>,
>(
    memory: &mut S,
    state: &mut LoadedStaticElf<S>,
    request: &SyscallRequest,
    current_user_stack_pointer: Option<u64>,
    output: Option<&mut CapturedOutput>,
    terminal_read: Option<(
        &mut crate::terminal_read::ReadContext,
        reverie::SignalTaskIdentity,
    )>,
) -> SyscallAction {
    let view = memory.view();
    if !mutates_layout(request.number()) {
        return execute_basic_syscall_inner(
            (memory, &view),
            None,
            state,
            request,
            current_user_stack_pointer,
            output,
            terminal_read,
        );
    }
    let owner = memory.clone();
    super::mm::execute_layout_syscall(
        &view,
        state,
        request.number(),
        request.args(),
        output.is_some(),
        |state| vfork_child_moves_break(&owner, state, request.number(), request.args()),
        |state, edit| {
            execute_basic_syscall_inner(
                (memory, &view),
                Some(edit),
                state,
                request,
                current_user_stack_pointer,
                output,
                terminal_read,
            )
        },
    )
}

fn execute_basic_syscall_inner<
    'a,
    M: reverie::provider::Arena<Error: crate::RunMemoryError>
        + GuestMemoryAccess<Error: crate::RunMemoryError>
        + AddressSpace
        + Clone,
    S: reverie::provider::AddressSpaceOwner<Error: crate::RunMemoryError>,
>(
    (owner, memory): (&S, &'a M),
    edit: Option<&M::Edit<'a>>,
    state: &mut LoadedStaticElf<S>,
    request: &SyscallRequest,
    current_user_stack_pointer: Option<u64>,
    mut output: Option<&mut CapturedOutput>,
    terminal_read: Option<(
        &mut crate::terminal_read::ReadContext,
        reverie::SignalTaskIdentity,
    )>,
) -> SyscallAction {
    let mut view = memory.clone();
    let args = request.args();
    let number = request.number();
    let capture_output = output.is_some();
    let capture_metadata = output.as_ref().map(|output| output.metadata());

    if number == libc::SYS_exit as u64 || number == libc::SYS_exit_group as u64 {
        return SyscallAction::Exit(
            ExitStatus::Exited((args[0] as i32) & 0xff),
            PendingExitCause::Call,
        );
    }
    if let Some(error) = fdinfo_private_carrier_error(state, number, args) {
        return continue_with(error);
    }
    if let Some(error) = virtual_signalfd_write_error(state, number, args) {
        return continue_with(error);
    }
    if let Some(error) = captured_output_socket_error(state, number, args, capture_output) {
        return continue_with(error);
    }

    let result = match number {
        _ if number == libc::SYS_write as u64 => write(&view, state, args, output),
        _ if number == libc::SYS_read as u64 => {
            match read(&mut view, state, request, terminal_read) {
                Ok(result) => result,
                Err(error) => return SyscallAction::Failure(error),
            }
        }
        _ if number == libc::SYS_writev as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            vectored_io(&mut view, state, args, libc::SYS_writev, output)
        }
        _ if number == libc::SYS_readv as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            // A blocking inotify instance is refused before any host call: its
            // read would wait in the host (inotify.rs).
            if let Some(error) = blocking_inotify_vectored_read(state, number, args) {
                return SyscallAction::Failure(error);
            }
            vectored_io(&mut view, state, args, libc::SYS_readv, output)
        }
        _ if number == libc::SYS_preadv as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            vectored_io(&mut view, state, args, libc::SYS_preadv, output)
        }
        _ if number == libc::SYS_preadv2 as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            if let Some(error) = blocking_inotify_vectored_read(state, number, args) {
                return SyscallAction::Failure(error);
            }
            vectored_io(&mut view, state, args, libc::SYS_preadv2, output)
        }
        _ if number == libc::SYS_pwritev as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            vectored_io(&mut view, state, args, libc::SYS_pwritev, output)
        }
        _ if number == libc::SYS_pwritev2 as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            vectored_io(&mut view, state, args, libc::SYS_pwritev2, output)
        }
        _ if number == libc::SYS_pread64 as u64 => pread64(&mut view, state, args),
        _ if number == libc::SYS_pwrite64 as u64 => pwrite64(&view, state, args),
        _ if number == libc::SYS_sendfile as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            sendfile(&mut view, state, args, output)
        }
        _ if number == libc::SYS_splice as u64 => splice(&mut view, state, args, output),
        _ if number == libc::SYS_copy_file_range as u64 => copy_file_range(&mut view, state, args),
        _ if number == libc::SYS_tee as u64 => tee(state, args, output),
        _ if number == libc::SYS_vmsplice as u64 => {
            vmsplice(&mut view, state, args, output.as_deref_mut())
        }
        _ if number == libc::SYS_lseek as u64 => lseek(state, args, capture_output),
        _ if number == libc::SYS_ftruncate as u64 => ftruncate(state, args),
        _ if number == libc::SYS_truncate as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            truncate(&view, state, args)
        }
        _ if number == libc::SYS_fallocate as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            fallocate(state, args)
        }
        _ if number == libc::SYS_fsync as u64 => sync_file(state, args[0], false),
        _ if number == libc::SYS_fdatasync as u64 => sync_file(state, args[0], true),
        _ if number == libc::SYS_syncfs as u64 => sync_filesystem(state, args[0], capture_output),
        _ if number == libc::SYS_readahead as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            // TODO-HUMAN-REVIEW(PR-227): Review translated host readahead semantics.
            readahead(state, args)
        }
        _ if number == libc::SYS_fadvise64 as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            // TODO-HUMAN-REVIEW(reverie-linuxemu): Review translated host fadvise64 semantics.
            fadvise64(state, args, capture_output)
        }
        _ if number == libc::SYS_sync_file_range as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            // TODO-HUMAN-REVIEW(PR-227): Review translated host range-sync semantics.
            sync_file_range(state, args)
        }
        _ if number == libc::SYS_pipe as u64 => pipe2(&mut view, state, args[0], 0),
        _ if number == libc::SYS_pipe2 as u64 => pipe2(&mut view, state, args[0], args[1]),
        _ if number == libc::SYS_select as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            let would_wait = args[4] == 0
                || read_guest_struct::<libc::timeval>(&view, args[4])
                    .is_ok_and(|t| t.tv_sec != 0 || t.tv_usec != 0);
            let result = select(&mut view, state, args);
            if result == 0 && would_wait {
                state.wait_refusal = Some("select returned nothing ready without waiting");
            }
            result
        }
        _ if number == libc::SYS_pselect6 as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            let requested = (args[4] != 0).then(|| {
                read_guest_struct::<libc::timespec>(&view, args[4]).ok()
                    .filter(|t| t.tv_sec >= 0 && (0..1_000_000_000).contains(&t.tv_nsec))
                    .map(|t| (t.tv_sec as u64).saturating_mul(1_000_000_000).saturating_add(t.tv_nsec as u64))
            }).flatten();
            let requested = requested.map(|n| logical_nanos(state).unwrap_or(0).saturating_add(n));
            let result = pselect6(&view, state, args, capture_output);
            if result == 0 && let Some(nanos) = requested {
                logical_wait_timed_out(state, nanos);
            }
            result
        }
        _ if number == libc::SYS_poll as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            let timeout = args[2] as i32;
            let started = logical_nanos(state);
            let result = poll(&mut view, state, args);
            // A standalone poll really waited, so a timeout reached its
            // deadline. A tool-hosted run has no logical clock to move.
            if result == 0
                && timeout > 0
                && let Some(started) = started
            {
                logical_wait_timed_out(state, started.saturating_add(timeout as u64 * 1_000_000));
            }
            result
        }
        _ if number == libc::SYS_ppoll as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            let requested = if args[2] == 0 {
                None
            } else {
                read_guest_struct::<libc::timespec>(&view, args[2])
                    .ok()
                    .filter(|t| t.tv_sec >= 0 && (0..1_000_000_000).contains(&t.tv_nsec))
                    .map(|t| {
                        (t.tv_sec as u64)
                            .saturating_mul(1_000_000_000)
                            .saturating_add(t.tv_nsec as u64)
                    })
            };
            let requested = requested.map(|n| logical_nanos(state).unwrap_or(0).saturating_add(n));
            let result = ppoll(&mut view, state, args);
            if result == 0
                && let Some(nanos) = requested
            {
                logical_wait_timed_out(state, nanos);
            }
            result
        }
        _ if number == libc::SYS_epoll_create1 as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            epoll_create1(state, args[0])
        }
        _ if number == libc::SYS_epoll_ctl as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            epoll_ctl(&view, state, args)
        }
        _ if number == libc::SYS_epoll_wait as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            let result = epoll_wait(&mut view, state, args, false);
            if result == 0 && args[3] as i32 != 0 {
                state.wait_refusal = Some("epoll_wait returned nothing ready without waiting");
            }
            result
        }
        _ if number == libc::SYS_epoll_pwait as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            let result = epoll_wait(&mut view, state, args, true);
            if result == 0 && args[3] as i32 != 0 {
                state.wait_refusal = Some("epoll_wait returned nothing ready without waiting");
            }
            result
        }
        _ if number == libc::SYS_epoll_pwait2 as u64 => {
            let result = epoll_pwait2(&view, state, args);
            // Alias infrastructure failure is terminal, even after successful
            // kernel I/O. Forward the already-published cause without poisoning a
            // second time or presenting its transport errno as a guest result.
            if let Some(failure) = reverie::provider::AddressSpaceOwner::pending_failure(owner) {
                return SyscallAction::Failure(failure.into());
            }
            result
        }
        _ if number == libc::SYS_eventfd as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            eventfd2(state, args[0], 0)
        }
        _ if number == libc::SYS_eventfd2 as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            eventfd2(state, args[0], args[1])
        }
        _ if number == libc::SYS_signalfd as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            signalfd(&view, state, args, 0)
        }
        _ if number == libc::SYS_signalfd4 as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            signalfd(&view, state, args, args[3])
        }
        _ if number == libc::SYS_timerfd_create as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            timerfd_create(state, args[0], args[1])
        }
        _ if number == libc::SYS_timerfd_settime as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            timerfd_settime(&mut view, state, args)
        }
        _ if number == libc::SYS_timerfd_gettime as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            timerfd_gettime(&mut view, state, args)
        }
        _ if number == libc::SYS_inotify_init as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            inotify_init1(state, 0)
        }
        _ if number == libc::SYS_inotify_init1 as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            inotify_init1(state, args[0])
        }
        _ if number == libc::SYS_inotify_add_watch as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            inotify_add_watch(&view, state, args)
        }
        _ if number == libc::SYS_inotify_rm_watch as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            inotify_rm_watch(state, args)
        }
        _ if number == libc::SYS_pidfd_open as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            // TODO-HUMAN-REVIEW(PR-235): Review self-only virtual pidfd translation.
            pidfd_open(state, args)
        }
        _ if number == libc::SYS_pidfd_getfd as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            // TODO-HUMAN-REVIEW(reverie-linuxemu): Review cross-process descriptor duplication.
            pidfd_getfd(state, args)
        }
        _ if number == libc::SYS_socket as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            socket(state, args)
        }
        _ if number == libc::SYS_setsockopt as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            setsockopt(&view, state, args)
        }
        _ if number == libc::SYS_getsockopt as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            // TODO-HUMAN-REVIEW(PR-230): Review bounded SO_TYPE copy-out semantics.
            getsockopt(&mut view, state, args)
        }
        _ if number == libc::SYS_bind as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            bind(&view, state, args)
        }
        _ if number == libc::SYS_listen as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            listen(state, args)
        }
        _ if number == libc::SYS_getsockname as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            getsockname(&mut view, state, args)
        }
        _ if number == libc::SYS_getpeername as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            // TODO-HUMAN-REVIEW(kvm-socket-parity): Review bounded socket-name copyout.
            getpeername(&mut view, state, args)
        }
        _ if number == libc::SYS_socketpair as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            socketpair(&mut view, state, args)
        }
        _ if number == libc::SYS_connect as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            connect(&view, state, args)
        }
        _ if number == libc::SYS_shutdown as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            shutdown(state, args)
        }
        _ if number == libc::SYS_sendto as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            sendto(&view, state, args)
        }
        _ if number == libc::SYS_recvfrom as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            recvfrom(&mut view, state, args)
        }
        _ if number == libc::SYS_sendmsg as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            sendmsg(&view, state, args)
        }
        _ if number == libc::SYS_recvmsg as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            recvmsg(&mut view, state, args)
        }
        _ if number == libc::SYS_recvmmsg as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            recvmmsg(&mut view, state, args)
        }
        _ if number == libc::SYS_ioctl as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            ioctl(&mut view, state, args, output.as_deref())
        }
        _ if number == libc::SYS_dup as u64 => duplicate_fd(state, args[0], None, 0, false),
        _ if number == libc::SYS_dup2 as u64 => {
            duplicate_fd(state, args[0], Some(args[1]), 0, false)
        }
        _ if number == libc::SYS_dup3 as u64 => {
            duplicate_fd(state, args[0], Some(args[1]), args[2], true)
        }
        _ if number == libc::SYS_fcntl as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            fcntl(&view, state, args, output.as_deref())
        }
        _ if number == libc::SYS_open as u64 => open(&view, state, args),
        _ if number == libc::SYS_openat as u64 => openat(&view, state, args),
        _ if number == libc::SYS_openat2 as u64 => openat2(&view, state, args),
        _ if number == libc::SYS_creat as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            creat(&view, state, args)
        }
        _ if number == libc::SYS_memfd_create as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            memfd_create(&view, state, args)
        }
        _ if number == libc::SYS_fstat as u64 => fstat(&mut view, state, args, capture_metadata),
        _ if number == libc::SYS_stat as u64 => {
            path_stat(&mut view, state, args, 0, capture_metadata)
        }
        _ if number == libc::SYS_lstat as u64 => path_stat(
            &mut view,
            state,
            args,
            libc::AT_SYMLINK_NOFOLLOW,
            capture_metadata,
        ),
        _ if number == libc::SYS_newfstatat as u64 => {
            newfstatat(&mut view, state, args, capture_metadata)
        }
        _ if number == libc::SYS_statx as u64 => statx(&mut view, state, args, capture_metadata),
        _ if number == libc::SYS_statfs as u64 => statfs(&mut view, state, args),
        _ if number == libc::SYS_fstatfs as u64 => fstatfs(&mut view, state, args),
        _ if number == libc::SYS_access as u64 => access(&view, state, args),
        _ if number == libc::SYS_faccessat as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            faccessat(&view, state, args)
        }
        _ if number == libc::SYS_faccessat2 as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            faccessat2(&view, state, args)
        }
        _ if number == libc::SYS_mkdir as u64 => {
            mkdir_at(&view, state, libc::AT_FDCWD, args[0], args[1])
        }
        _ if number == libc::SYS_mkdirat as u64 => {
            mkdir_at(&view, state, args[0] as libc::c_int, args[1], args[2])
        }
        _ if number == libc::SYS_unlink as u64 => {
            unlink_at(&view, state, libc::AT_FDCWD, args[0], 0)
        }
        _ if number == libc::SYS_rmdir as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            // TODO-HUMAN-REVIEW(PR-111): Review rmdir->unlinkat(AT_REMOVEDIR) mapping.
            // rmdir(path) is unlinkat(AT_FDCWD, path, AT_REMOVEDIR). Without this
            // arm the guest's bare rmdir(2) fell through to ENOSYS, so coreutils
            // `rmdir` (and `mktemp -d` cleanup) failed under the KVM backend even
            // though `rm -rf`, which uses unlinkat(AT_REMOVEDIR), worked.
            unlink_at(
                &view,
                state,
                libc::AT_FDCWD,
                args[0],
                libc::AT_REMOVEDIR as u64,
            )
        }
        _ if number == libc::SYS_unlinkat as u64 => {
            unlink_at(&view, state, args[0] as libc::c_int, args[1], args[2])
        }
        _ if number == libc::SYS_rename as u64 => rename_at(
            &view,
            state,
            libc::AT_FDCWD,
            args[0],
            libc::AT_FDCWD,
            args[1],
            0,
        ),
        _ if number == libc::SYS_renameat as u64 => rename_at(
            &view,
            state,
            args[0] as libc::c_int,
            args[1],
            args[2] as libc::c_int,
            args[3],
            0,
        ),
        _ if number == libc::SYS_renameat2 as u64 => rename_at(
            &view,
            state,
            args[0] as libc::c_int,
            args[1],
            args[2] as libc::c_int,
            args[3],
            args[4],
        ),
        _ if number == libc::SYS_link as u64 => link_at(
            &view,
            state,
            libc::AT_FDCWD,
            args[0],
            libc::AT_FDCWD,
            args[1],
            0,
        ),
        _ if number == libc::SYS_linkat as u64 => link_at(
            &view,
            state,
            args[0] as libc::c_int,
            args[1],
            args[2] as libc::c_int,
            args[3],
            args[4],
        ),
        _ if number == libc::SYS_symlink as u64 => {
            symlink_at(&view, state, args[0], libc::AT_FDCWD, args[1])
        }
        _ if number == libc::SYS_symlinkat as u64 => {
            symlink_at(&view, state, args[0], args[1] as libc::c_int, args[2])
        }
        _ if number == libc::SYS_getcwd as u64 => getcwd(&mut view, state, args),
        _ if number == libc::SYS_chdir as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            chdir(&view, state, args)
        }
        _ if number == libc::SYS_fchdir as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            fchdir(state, args)
        }
        _ if number == libc::SYS_getdents64 as u64 => getdents64(&mut view, state, args),
        _ if number == libc::SYS_getdents as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            // TODO-HUMAN-REVIEW(D134878982): Review legacy getdents (host linux_dirent records).
            getdents(&mut view, state, args)
        }
        _ if number == libc::SYS_getpid as u64 => i64::from(state.pid),
        _ if number == libc::SYS_gettid as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            // TODO-HUMAN-REVIEW(PR-132): Review distinct KVM thread IDs.
            i64::from(state.tid)
        }
        _ if number == libc::SYS_getppid as u64 => i64::from(state.guest_parent_pid()),
        _ if number == libc::SYS_wait4 as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            return match wait4_result(&view, state, args) {
                Ok(result) => continue_with(result),
                Err(error) => SyscallAction::Failure(error),
            };
        }
        _ if number == libc::SYS_waitid as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            // TODO-HUMAN-REVIEW(PR-227): Review serialized-child waitid emulation.
            return match waitid_result(&view, state, args) {
                Ok(result) => continue_with(result),
                Err(error) => SyscallAction::Failure(error),
            };
        }
        _ if number == libc::SYS_getgroups as u64 => getgroups(state, &mut view, args),
        _ if number == libc::SYS_capget as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            capget(&mut view, state, args)
        }
        _ if number == libc::SYS_capset as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            capset(&view, state, args)
        }
        _ if number == libc::SYS_flock as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            flock(state, args)
        }
        _ if number == libc::SYS_fchown as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            fchown(state, args, capture_output)
        }
        _ if number == libc::SYS_chown as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            fchownat(
                &view,
                state,
                ChownAt {
                    dirfd: libc::AT_FDCWD,
                    path: args[0],
                    uid: args[1] as u32,
                    gid: args[2] as u32,
                    flags: 0,
                },
                capture_output,
            )
        }
        _ if number == libc::SYS_lchown as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            fchownat(
                &view,
                state,
                ChownAt {
                    dirfd: libc::AT_FDCWD,
                    path: args[0],
                    uid: args[1] as u32,
                    gid: args[2] as u32,
                    flags: libc::AT_SYMLINK_NOFOLLOW,
                },
                capture_output,
            )
        }
        _ if number == libc::SYS_fchownat as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            fchownat(
                &view,
                state,
                ChownAt {
                    dirfd: args[0] as libc::c_int,
                    path: args[1],
                    uid: args[2] as u32,
                    gid: args[3] as u32,
                    flags: args[4] as libc::c_int,
                },
                capture_output,
            )
        }
        _ if number == libc::SYS_listxattr as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            path_xattr_list(state, &mut view, args, false)
        }
        _ if number == libc::SYS_llistxattr as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            path_xattr_list(state, &mut view, args, true)
        }
        _ if number == libc::SYS_flistxattr as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            fd_xattr_list(&mut view, state, args)
        }
        _ if number == libc::SYS_umask as u64 => {
            i64::from(state.fs_context.exchange_umask(args[0] as libc::mode_t))
        }
        _ if number == libc::SYS_fchmod as u64 => fchmod(state, args),
        _ if number == libc::SYS_chmod as u64 => {
            fchmodat(&view, state, libc::AT_FDCWD, args[0], args[1], 0)
        }
        _ if number == libc::SYS_fchmodat as u64 => {
            // SYS_fchmodat has three arguments; r10 is unspecified guest state.
            fchmodat(&view, state, args[0] as libc::c_int, args[1], args[2], 0)
        }
        _ if number == libc::SYS_fchmodat2 as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            fchmodat(
                &view,
                state,
                args[0] as libc::c_int,
                args[1],
                args[2],
                args[3],
            )
        }
        _ if number == libc::SYS_mknod as u64 => {
            mknod_at(&view, state, libc::AT_FDCWD, args[0], args[1], args[2])
        }
        _ if number == libc::SYS_mknodat as u64 => mknod_at(
            &view,
            state,
            args[0] as libc::c_int,
            args[1],
            args[2],
            args[3],
        ),
        _ if number == libc::SYS_utimensat as u64 => utimensat(&view, state, args),
        _ if number == libc::SYS_arch_prctl as u64 => {
            let low_address_end = view.backing_end();
            return arch_prctl(&mut view, state, args, low_address_end);
        }
        _ if number == libc::SYS_prctl as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            prctl(&mut view, state, args)
        }
        _ if number == libc::SYS_getxattr as u64
            || number == libc::SYS_lgetxattr as u64
            || number == libc::SYS_fgetxattr as u64 =>
        {
            // AUTONOMOUS-BOT-IMPLEMENTED
            getxattr(&mut view, state, number, args)
        }
        _ if number == libc::SYS_setxattr as u64
            || number == libc::SYS_lsetxattr as u64
            || number == libc::SYS_fsetxattr as u64 =>
        {
            // AUTONOMOUS-BOT-IMPLEMENTED
            // TODO-HUMAN-REVIEW(PR-227): Review deterministic xattr mutation refusal.
            setxattr(&view, state, number, args)
        }
        _ if number == libc::SYS_removexattr as u64
            || number == libc::SYS_lremovexattr as u64
            || number == libc::SYS_fremovexattr as u64 =>
        {
            // AUTONOMOUS-BOT-IMPLEMENTED
            // TODO-HUMAN-REVIEW(PR-227): Review deterministic xattr removal result.
            removexattr(&view, state, number, args)
        }
        _ if number == libc::SYS_brk as u64 => {
            brk(memory, edit.expect("layout transaction"), state, args[0])
        }
        _ if number == libc::SYS_mmap as u64 => {
            mmap(memory, edit.expect("layout transaction"), state, args)
        }
        _ if number == libc::SYS_munmap as u64 => munmap(&mut view, args[0], args[1]),
        _ if number == libc::SYS_msync as u64 => match msync(&view, args) {
            Ok(result) => result,
            Err(error) => return SyscallAction::Failure(error),
        },
        _ if number == libc::SYS_mremap as u64 => {
            mremap(memory, edit.expect("layout transaction"), state, args)
        }
        _ if number == libc::SYS_mprotect as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            let outcome = mprotect(&view, args);
            account_protection_change(&view, outcome.applied, args);
            outcome.result
        }
        _ if number == libc::SYS_pkey_mprotect as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            let outcome = pkey_mprotect(&view, args);
            account_protection_change(&view, outcome.applied, args);
            outcome.result
        }
        _ if number == libc::SYS_pkey_alloc as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            pkey_alloc(state, args)
        }
        _ if number == libc::SYS_pkey_free as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            pkey_free(args)
        }
        _ if number == libc::SYS_madvise as u64 => {
            // Advice answered as a hint that changes the flags Linux keeps on the
            // mappings it covers: the pages keep them (`DeclaredMapping::flags`).
            if let Some((start, length, set, clear)) = madvise_flag_change(args) {
                view.flag_range(start, length, set, clear);
                view.edit_declared(start, length, |declared, shared| {
                    crate::memory::DeclaredMapping {
                        flags: declared.flags & !clear | advised_flags(set, shared),
                        ..declared
                    }
                });
            }
            let result = madvise(&view, args);
            // A guard installed, over a range with holes too: Linux marks
            // each mapping the range touches, whole (`VM_MAYBE_GUARD`).
            if args[2] as libc::c_int == MADV_GUARD_INSTALL
                && (result == 0 || result == negative_errno(libc::ENOMEM))
            {
                super::mapping_list::mark_guarded_lines(
                    &view,
                    &super::mapping_list::ImageMapFacts::of(state),
                    args[0],
                    args[1].saturating_add(PAGE_SIZE - 1) & !(PAGE_SIZE - 1),
                );
            }
            result
        }
        _ if number == libc::SYS_munlock as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            let result = munlock_guest_range(&view, args[0], args[1]);
            // Linux checks the arguments (EINVAL) before it changes anything,
            // but unlocks the mappings before a hole and only then fails
            // there (ENOMEM): its unlocked prefix stays unlocked.
            if result != negative_errno(libc::EINVAL) {
                unlock_mappings(&view, args[0], args[1]);
            }
            result
        }
        _ if number == libc::SYS_munlockall as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            // TODO-HUMAN-REVIEW(PR-145): Review the deterministic no-op unlock-all model.
            unlock_all_mappings(&view);
            0
        }
        _ if number == libc::SYS_mincore as u64 => mincore(&mut view, args),
        _ if number == libc::SYS_sched_get_priority_min as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            sched_priority_bound(libc::SYS_sched_get_priority_min, args[0])
        }
        _ if number == libc::SYS_sched_get_priority_max as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            sched_priority_bound(libc::SYS_sched_get_priority_max, args[0])
        }
        _ if number == libc::SYS_getrandom as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            getrandom(&mut view, args[0], args[1], args[2])
        }
        _ if number == libc::SYS_clock_gettime as u64 => clock_gettime(&mut view, state, args),
        _ if number == libc::SYS_clock_getres as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            clock_getres(&mut view, state, args)
        }
        _ if number == libc::SYS_nanosleep as u64 => nanosleep(&mut view, state, args),
        _ if number == libc::SYS_clock_nanosleep as u64 => clock_nanosleep(&mut view, state, args),
        _ if number == libc::SYS_gettimeofday as u64 => gettimeofday(&mut view, state, args),
        _ if number == libc::SYS_time as u64 => time(&mut view, state, args),
        _ if number == libc::SYS_readlink as u64 => readlink(&mut view, state, args),
        _ if number == libc::SYS_readlinkat as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            readlinkat(&mut view, state, args)
        }
        _ if number == libc::SYS_personality as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            personality(state, args[0])
        }
        // AUTONOMOUS-BOT-IMPLEMENTED
        // TODO-HUMAN-REVIEW: Review standalone setpgid.
        _ if number == libc::SYS_setpgid as u64
            && state.extension_table.mode() == crate::extension::CompositionMode::Standalone =>
        {
            let pid = if args[0] == 0 { state.pid } else { args[0] as i32 };
            let pgid = if args[1] == 0 { pid } else { args[1] as i32 };
            if pid < 0 || pgid < 0 {
                negative_errno(libc::EINVAL)
            } else {
                match state
                    .task_lifecycle
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .set_pgid(state.pid, pid, pgid)
                {
                    Ok(()) => {
                        if pid == state.pid {
                            state.pgid = pgid;
                        }
                        0
                    }
                    Err(errno) => negative_errno(errno),
                }
            }
        }
        _ if (number == libc::SYS_getpgid as u64 || number == libc::SYS_getsid as u64)
            && state.extension_table.mode() == crate::extension::CompositionMode::Standalone =>
        {
            let pid = if args[0] == 0 { state.pid } else { args[0] as i32 };
            match state.task_lifecycle.lock().unwrap_or_else(|p| p.into_inner()).session_of(pid) {
                Some((pgid, sid)) => if number == libc::SYS_getsid as u64 { sid as i64 } else { pgid as i64 },
                None => negative_errno(libc::ESRCH),
            }
        }
        // A process group leader can't start a session; anyone else
        // gets a new session and group named for itself.
        _ if number == libc::SYS_setsid as u64
            && state.extension_table.mode() == crate::extension::CompositionMode::Standalone =>
        {
            if state
                .task_lifecycle
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .make_session(state.pid)
            {
                state.pgid = state.pid;
                state.pid as i64
            } else {
                negative_errno(libc::EPERM)
            }
        }
        _ if number == libc::SYS_getpgrp as u64
            && state.extension_table.mode() == crate::extension::CompositionMode::Standalone =>
        {
            state.pgid as i64
        }
        _ if number == libc::SYS_uname as u64 => uname(&mut view, state, args[0]),
        _ if number == libc::SYS_rt_sigaction as u64 => rt_sigaction(&mut view, state, args),
        _ if number == libc::SYS_rt_sigprocmask as u64 => rt_sigprocmask(&mut view, state, args),
        _ if number == libc::SYS_rt_sigpending as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            rt_sigpending(&mut view, state, args)
        }
        _ if number == libc::SYS_sigaltstack as u64 => {
            sigaltstack(&mut view, state, current_user_stack_pointer, args)
        }
        _ if number == libc::SYS_rt_sigtimedwait as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            rt_sigtimedwait(&mut view, state, args)
        }
        _ if number == libc::SYS_rt_sigsuspend as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            rt_sigsuspend(&view, state, args)
        }
        _ if number == libc::SYS_kill as u64
            || number == libc::SYS_tkill as u64
            || number == libc::SYS_tgkill as u64 =>
        {
            // AUTONOMOUS-BOT-IMPLEMENTED
            return kill_signal(state, number, args);
        }
        _ if number == libc::SYS_rt_sigqueueinfo as u64
            || number == libc::SYS_rt_tgsigqueueinfo as u64 =>
        {
            // AUTONOMOUS-BOT-IMPLEMENTED
            return sigqueueinfo(&view, state, number, args);
        }
        _ if number == libc::SYS_pidfd_send_signal as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            return pidfd_send_signal(&view, state, args);
        }
        _ if number == libc::SYS_close as u64 => close(state, args[0]),
        _ if number == libc::SYS_close_range as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            close_range(state, args)
        }
        _ if number == libc::SYS_futex as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            futex_in_run(&view, Some(state), args)
        }
        _ if number == libc::SYS_rseq as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            // TODO-HUMAN-REVIEW(PR-172): Review deterministic rseq feature refusal.
            negative_errno(libc::ENOSYS)
        }
        _ if number == libc::SYS_get_robust_list as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            // TODO-HUMAN-REVIEW(PR-232): Review task-local robust-list queries.
            get_robust_list(&mut view, state, args)
        }
        _ if number == libc::SYS_set_robust_list as u64 => {
            // AUTONOMOUS-BOT-IMPLEMENTED
            // TODO-HUMAN-REVIEW(PR-232): Review task-local robust-list registration.
            set_robust_list(state, args)
        }
        _ if number == libc::SYS_alarm as u64
            || number == libc::SYS_setitimer as u64
            || number == libc::SYS_getitimer as u64
            || number == libc::SYS_timer_create as u64
            || number == libc::SYS_timer_settime as u64
            || number == libc::SYS_timer_gettime as u64
            || number == libc::SYS_timer_getoverrun as u64
            || number == libc::SYS_timer_delete as u64 =>
        {
            // AUTONOMOUS-BOT-IMPLEMENTED
            match if number == libc::SYS_alarm as u64
                || number == libc::SYS_setitimer as u64
                || number == libc::SYS_getitimer as u64
            {
                standalone_interval_timer(&mut view, state, number, args)
            } else {
                standalone_posix_timer(&mut view, state, number, args)
            } {
                Some(result) => result,
                None => {
                    use crate::extension::ExtensionOutcome;
                    use crate::extension::SyscallFallback;
                    match crate::extension::execute_extension_syscall(owner, state, number, args)
                    {
                        Some(ExtensionOutcome::Handled(result)) => result,
                        Some(outcome @ ExtensionOutcome::Refused(refusal)) => {
                            state.syscall_fallback = Some(SyscallFallback::Refused(refusal));
                            outcome.result()
                        }
                        None => {
                            state.syscall_fallback = Some(SyscallFallback::Unanswered);
                            negative_errno(libc::ENOSYS)
                        }
                    }
                }
            }
        }
        _ => {
            // Every call no core route answered, the ones in
            // `TOOL_DECIDED_SYSCALLS` and `ALWAYS_REFUSED_SYSCALLS`
            // included. An extension answers only here, after every
            // core arm, which is what makes precedence the rule, and
            // the empty table leaves this default exactly ENOSYS.
            // What this arm found is recorded for the checked
            // dispatch's refusal chain, since this arm alone knows
            // the core had no handler for the number.
            use crate::extension::ExtensionOutcome;
            use crate::extension::SyscallFallback;
            match crate::extension::execute_extension_syscall(owner, state, number, args) {
                Some(ExtensionOutcome::Handled(result)) => result,
                Some(outcome @ ExtensionOutcome::Refused(refusal)) => {
                    state.syscall_fallback = Some(SyscallFallback::Refused(refusal));
                    outcome.result()
                }
                None => {
                    state.syscall_fallback = Some(SyscallFallback::Unanswered);
                    negative_errno(libc::ENOSYS)
                }
            }
        }
    };

    continue_with(result)
}

impl<S: reverie::provider::AddressSpaceOwner<Error: crate::RunMemoryError>> ElfExecutor<S> {
    /// Every refusal this run has recorded so far, folded by call
    /// ([`crate::extension::RefusalLog`]). A tool-hosted run's is
    /// always empty.
    pub fn recorded_refusals(&self) -> Vec<crate::extension::RecordedRefusal> {
        self.state.refusal_log.snapshot()
    }

    /// Execute one static-ELF guest syscall. Backend invariants are typed run
    /// failures: callers must terminate the run rather than encode them as a
    /// Linux syscall errno.
    pub fn execute_checked(&mut self, request: &SyscallRequest, memory: &S) -> crate::Result<i64> {
        self.execute_checked_inner(request, memory, None)
    }

    pub fn execute_checked_with_read_context(
        &mut self,
        request: &SyscallRequest,
        memory: &S,
        terminal_read: &mut crate::terminal_read::ReadContext,
    ) -> crate::Result<i64> {
        self.execute_checked_inner(request, memory, Some(terminal_read))
    }

    /// The lifecycle kind this call attempts, or `None` for an ordinary
    /// call. A clone's flags decide thread, vfork or fork.
    fn lifecycle_kind(
        &self,
        request: &SyscallRequest,
        memory: &S,
    ) -> Option<reverie::provider::lifecycle::CallKind> {
        use reverie::provider::lifecycle::CallKind;
        let number = request.number();
        if number == libc::SYS_fork as u64 {
            Some(CallKind::Fork)
        } else if number == libc::SYS_vfork as u64 {
            Some(CallKind::Vfork)
        } else if number == libc::SYS_clone as u64 || number == libc::SYS_clone3 as u64 {
            let flags = if number == libc::SYS_clone as u64 {
                request.args()[0]
            } else {
                // The flags are read on their own, not through the whole
                // request: a thread with a bad stack pair or an unsupported
                // field is still a thread, and a size dispatch refuses still
                // names what the guest asked for. Unreadable memory is the
                // only guess, and it records a fork. Dispatch reads the
                // struct again, so a sibling that rewrites the flags between
                // the two reads can still make the kind disagree with the
                // action; deciding once and passing it through belongs with
                // the rows, where a guest can show it.
                let mut bytes = [0; 8];
                match memory.view().read_exact(request.args()[0], &mut bytes) {
                    Ok(()) => u64::from_le_bytes(bytes),
                    Err(_) => 0,
                }
            };
            if flags & libc::CLONE_THREAD as u64 != 0 {
                Some(CallKind::Thread)
            } else if flags & libc::CLONE_VFORK as u64 != 0 {
                Some(CallKind::Vfork)
            } else {
                Some(CallKind::Fork)
            }
        } else if number == libc::SYS_execve as u64 || number == libc::SYS_execveat as u64 {
            Some(CallKind::Exec)
        } else if number == libc::SYS_exit as u64 || number == libc::SYS_exit_group as u64 {
            Some(CallKind::Exit)
        } else {
            None
        }
    }

    /// Opens a callback's record for this call, before admission, so a
    /// refusal is recorded too. An ordinary call gets a place with no
    /// record, so it still shields the calls underneath it.
    pub fn begin_lifecycle_call(
        &mut self,
        request: &SyscallRequest,
        memory: &S,
    ) -> Option<LifecycleGuard> {
        let cell = self.lifecycle_kind(request, memory).map(|kind| {
            let key = reverie::provider::lifecycle::CallKey {
                task: self.lifecycle_task_key(),
                call: reverie::provider::lifecycle::CallNumber::new(self.lifecycle_calls),
            };
            self.lifecycle_calls += 1;
            // Open first, so the observer never runs under the cell lock.
            let record = CallRecord::open(key, kind, self.lifecycle_observer.clone());
            let cell = LifecycleCell::default();
            *cell.0.lock().unwrap() = Some((record, None));
            cell
        });
        Some(self.push_lifecycle(cell))
    }

    fn push_lifecycle(&mut self, cell: Option<LifecycleCell>) -> LifecycleGuard {
        let id = self.lifecycle_stack_ids;
        self.lifecycle_stack_ids += 1;
        self.lifecycle_stack.push(id, cell.clone());
        LifecycleGuard {
            stack: self.lifecycle_stack.clone(),
            id,
            cell,
        }
    }

    /// A place with no record, for a call that gets none of its own.
    /// The synthetic first exec is that call: a hook injecting it mustn't
    /// name endings on whatever sits underneath.
    pub fn begin_unrecorded_call(&mut self) -> Option<LifecycleGuard> {
        Some(self.push_lifecycle(None))
    }

    /// Names how the current callback's call ends if it never runs.
    pub fn set_lifecycle_ending(&self, ending: reverie::provider::lifecycle::CallClose) {
        if let Some(Some(cell)) = self.lifecycle_stack.current() {
            cell.set_ending(ending);
        }
    }

    /// Installs the observer tests read lifecycle records through.
    pub fn set_lifecycle_observer(
        &mut self,
        observer: reverie::provider::lifecycle::LifecycleObserver,
    ) {
        assert!(
            self.lifecycle_observer.is_none(),
            "a lifecycle observer is installed once, at the start of a run"
        );
        self.lifecycle_observer = Some(observer);
        self.open_task_record(reverie::provider::lifecycle::TaskOrigin::StartOfRun);
    }

    fn execute_checked_inner(
        &mut self,
        request: &SyscallRequest,
        memory: &S,
        terminal_read: Option<&mut crate::terminal_read::ReadContext>,
    ) -> crate::Result<i64> {
        // A refusal describes the syscall that produced it. A caller that
        // executes without reading it (the unsubscribed direct path) must not
        // leave it for the next caller's injection to report.
        self.unsupported_refusal = None;
        self.state.signal_refusal = None;
        self.state.wait_refusal = None;
        self.state.pidfd_refusal = None;
        self.state.capability_refusal = None;
        self.state.terminal_refusal = false;
        self.state.syscall_fallback = None;
        // A `pidfd_getfd` capture belongs to the call that made it; the
        // dispatch installs it in that same call (`execute_checked`).
        debug_assert!(self.state.captured_getfd_install.is_none());
        self.state.captured_getfd_install = None;
        take_receive_refused_for_descriptors();
        take_receive_refused_for_unwritable_buffer();
        take_run_failure();
        // The copies this call reaches stay its own until it returns, and
        // any whose entries another thread retired meanwhile are replaced
        // then, before the guest continues (`PrivateCopies`); a replacement
        // that fails there ends the run by name (`CallScope::end`).
        // One site charges every call this wrapper serves, including
        // the waits, accepts and process actions that never reach
        // basic dispatch. It runs first, so a clock reading includes
        // its own call.
        charge_logical_call(&self.state);
        let call = self.state.private_copy_gate.call_scope();
        // This function owns the call record from issue until a staged
        // action or the pending exit takes it. A run error drops the local
        // record, which closes it as backend failure on every route.
        // A callback's record comes out of its cell here, which is what
        // issuing means. Routes with no callback open their own, so an
        // unsubscribed call and a run with no Tool record the same way.
        // Only the innermost call's record can be this call's, and an
        // ordinary innermost call proves there isn't one. Opening our
        // own happens solely with no callback on the stack.
        let mut lifecycle = match self.lifecycle_stack.current() {
            Some(Some(cell)) => cell.take(),
            Some(None) => None,
            None => self.lifecycle_kind(request, memory).map(|kind| {
                let key = reverie::provider::lifecycle::CallKey {
                    task: self.lifecycle_task_key(),
                    call: reverie::provider::lifecycle::CallNumber::new(self.lifecycle_calls),
                };
                self.lifecycle_calls += 1;
                CallRecord::open(key, kind, self.lifecycle_observer.clone())
            }),
        };
        if let Some(record) = &mut lifecycle {
            record.issue();
        }
        if let Some(task) = self.state.task_lifecycle.lock().unwrap_or_else(|p| p.into_inner()).get(self.state.tid) {
            self.state.pgid = task.pgid;
        }
        let staged_before = self.process_action.is_some();
        // AUTONOMOUS-BOT-IMPLEMENTED
        // TODO-HUMAN-REVIEW: Review the marked host call and its wake.
        // A standalone thread marks the call it enters, so a signal
        // another guest sends can end the host call inside it. The
        // counter keeps a later call from looking like this one, and
        // the mark goes when the call returns, whatever it answered.
        // Only a call that can sleep in the host needs a mark, plus
        // the sends (whose sender is the first taker for its own
        // process) and the exits (which settle the last mark). An
        // ordinary call like getpid or stat pays one match.
        // rt_sigsuspend and rt_sigtimedwait aren't here: they wait on
        // the registry condvar, which sends and publications notify.
        // pause isn't dispatched at all.
        let can_sleep = matches!(
            request.number() as libc::c_long,
            libc::SYS_read | libc::SYS_write | libc::SYS_readv | libc::SYS_writev
                | libc::SYS_preadv | libc::SYS_pwritev | libc::SYS_preadv2 | libc::SYS_pwritev2
                | libc::SYS_open | libc::SYS_openat | libc::SYS_openat2
                | libc::SYS_poll | libc::SYS_ppoll | libc::SYS_select | libc::SYS_pselect6
                | libc::SYS_epoll_wait | libc::SYS_epoll_pwait | libc::SYS_epoll_pwait2
                | libc::SYS_futex | libc::SYS_futex_waitv | libc::SYS_nanosleep
                | libc::SYS_clock_nanosleep | libc::SYS_wait4 | libc::SYS_waitid
                | libc::SYS_accept | libc::SYS_accept4 | libc::SYS_connect
                | libc::SYS_recvfrom | libc::SYS_recvmsg | libc::SYS_recvmmsg
                | libc::SYS_sendto | libc::SYS_sendmsg | libc::SYS_sendmmsg
                | libc::SYS_flock | libc::SYS_fcntl | libc::SYS_msgrcv | libc::SYS_msgsnd
                | libc::SYS_semop | libc::SYS_semtimedop | libc::SYS_io_getevents
                | libc::SYS_splice | libc::SYS_tee | libc::SYS_vmsplice | libc::SYS_sendfile | libc::SYS_copy_file_range
                | libc::SYS_getrandom | libc::SYS_ioctl | libc::SYS_fsync | libc::SYS_fdatasync
                | libc::SYS_syncfs | libc::SYS_creat | libc::SYS_pread64 | libc::SYS_pwrite64
                | libc::SYS_kill | libc::SYS_tkill | libc::SYS_tgkill
                | libc::SYS_rt_tgsigqueueinfo | libc::SYS_rt_sigqueueinfo
                | libc::SYS_pidfd_send_signal | libc::SYS_exit | libc::SYS_exit_group
        );
        let host_wait = (can_sleep
            && self.state.extension_table.mode()
            == crate::extension::CompositionMode::Standalone)
            .then(|| self.state.children.registry())
            .flatten()
            .map(|registry| {
                let process = self.state.process_signals.clone();
                let thread = self.state.thread_signals.clone();
                let own = (process.clone(), thread.clone());
                let mark = Arc::new(process_signal_publication::HostWaitMark {
                    host_tid: crate::r#unsafe::arm_host_wait_wake(),
                    pid: self.state.pid,
                    counter: registry
                        .host_wait_counter
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst),
                    process_eligible: Arc::new(move || {
                        let process = process.lock().unwrap_or_else(|p| p.into_inner());
                        let blocked = thread.lock().blocked;
                        let mut pending =
                            process.shared_pending.pending_mask(&process.pending_generations);
                        pending.remove_all(blocked);
                        // Unfiltered: sigtimedwait must wake for an
                        // ignored signal in its set.
                        (1..=64).any(|signal| pending.contains(signal))
                    }),
                    own_eligible: Arc::new(move || {
                        let process = own.0.lock().unwrap_or_else(|p| p.into_inner());
                        let thread = own.1.lock();
                        let mut pending = thread.pending.pending_mask(&process.pending_generations);
                        pending.remove_all(thread.blocked);
                        // Unfiltered: sigtimedwait must wake for an
                        // ignored signal in its set.
                        (1..=64).any(|signal| pending.contains(signal))
                    }),
                    interrupted: std::sync::atomic::AtomicBool::new(false),
                    settled: std::sync::atomic::AtomicBool::new(false),
                });
                // The call before this one is over for good.
                self.host_wait_settles =
                    Some(process_signal_publication::HostWaitSettles(mark.clone()));
                registry
                    .host_waits
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .insert(self.state.tid, mark.clone());
                // A signal queued before the mark was there woke nobody. The
                // sender queues first and then looks for marks, and this
                // thread marks first and then looks at its queues, so one of
                // the two sees the other.
                if (mark.own_eligible)() {
                    registry.keep_waking(vec![(self.state.tid, mark.clone())]);
                }
                if (mark.process_eligible)() {
                    registry.wake_process(self.state.pid, None);
                }
                #[cfg(test)]
                {
                    let delay = registry
                        .host_wait_delay_ms
                        .swap(0, std::sync::atomic::Ordering::SeqCst);
                    if delay > 0 {
                        std::thread::sleep(std::time::Duration::from_millis(delay));
                    }
                }
                (registry, mark)
            });
        let result = self
            .execute_checked_dispatch(request, memory, terminal_read)
            .map_err(|error| {
                reverie::provider::AddressSpaceOwner::capture_failure(memory, error.into()).into()
            });
        // After the call, so a mapping it made counts even where the
        // guest exits next. Only a standalone run pays for it, since
        // a tool answers its own accounting. Mapped bytes aren't
        // resident bytes, strictly; LinuxEmu has no page-in
        // accounting, so mapped is the honest number it has.
        if self.state.extension_table.identity().is_some() {
            self.state
                .peak_rss
                .fetch_max(memory.mapped_bytes(), std::sync::atomic::Ordering::SeqCst);
        }
        if let Some((registry, mark)) = &host_wait {
            let mut waits = registry
                .host_waits
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if waits
                .get(&self.state.tid)
                .is_some_and(|known| known.counter == mark.counter)
            {
                waits.remove(&self.state.tid);
            }
            drop(waits);
            if matches!(
                request.number() as libc::c_long,
                libc::SYS_exit | libc::SYS_exit_group
            ) {
                // The thread ended, whatever its executor does next.
                self.host_wait_settles = None;
            }
            crate::r#unsafe::disarm_host_wait_wake();
            // A signal this call queued may belong to a thread that's
            // waiting in a host call. Wake every marked thread whose
            // own queues now hold a signal it doesn't block, and keep
            // at it from another thread until its mark changes or the
            // signal is taken, since the first wake can land between
            // the mark and the host call itself.
            if result.as_ref().is_ok_and(|value| *value >= 0)
                && matches!(
                    request.number() as libc::c_long,
                    libc::SYS_kill
                        | libc::SYS_tkill
                        | libc::SYS_tgkill
                        | libc::SYS_rt_tgsigqueueinfo
                        | libc::SYS_rt_sigqueueinfo
                        | libc::SYS_pidfd_send_signal
                )
            {
                let targets: Vec<_> = registry
                    .host_waits
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .iter()
                    .filter(|(tid, _)| **tid != self.state.tid)
                    .map(|(tid, mark)| (*tid, mark.clone()))
                    .collect();
                // One thread is enough for a signal to the process, but nobody
                // else can take one from a thread's own queue.
                let processes: std::collections::BTreeSet<_> = targets
                    .iter()
                    .filter(|(_, mark)| (mark.process_eligible)())
                    .map(|(_, mark)| mark.pid)
                    .collect();
                for pid in processes {
                    let first = (pid == self.state.pid).then(|| (self.state.tid, mark.clone()));
                    registry.wake_process(pid, first);
                }
                let targets: Vec<_> = targets
                    .into_iter()
                    .filter(|(_, mark)| (mark.own_eligible)())
                    .collect();
                if !targets.is_empty() {
                    registry.keep_waking(targets);
                }
            }
        }
        let ended = call.end(self.state.tid);
        // The call has published any pidfd it opened: its table holds the
        // record from here (`LoadedStaticElf::pidfd_holds`).
        self.state.pidfd_holds.clear();
        // Its publication has left each copy of an epoll entry it retired
        // that another thread's call reached to that call, with a hold of
        // its own, so the entries' ownership goes now, with no lock held
        // (`LoadedStaticElf::retired_epolls`).
        self.state.retired_epolls.clear();
        if let Some(failure) = reverie::provider::AddressSpaceOwner::pending_failure(memory) {
            // The local record drops here, so a run error found after
            // dispatch can't leave a staged record open.
            return Err(failure.into());
        }
        let value = result?;
        ended?;
        // One place ends a standalone run on these refusals, and it's
        // the wrapper every route returns through. Where refusals are
        // assembled won't do: accepts, waits, forks and every exec
        // return before that, so a refused exec would carry on. Each
        // of these comes before the call changed anything, so there's
        // nothing to undo.
        // The same wrapper collects the run's refusals, for the same
        // reason it ends one here: every route returns through it, so
        // a refused exec or wait can't slip past the evidence. The
        // refusal stays in its slot too, for a caller that reads it.
        if self.state.extension_table.mode() == crate::extension::CompositionMode::Standalone
            && let Some(refusal) = self.unsupported_refusal
        {
            self.state.refusal_log.record(request.number(), refusal);
        }
        if self.state.extension_table.mode() == crate::extension::CompositionMode::Standalone
            && let Some(refusal) = self.unsupported_refusal
            && matches!(
                refusal.operation,
                reverie::UnsupportedOperation::Credentials
                    | reverie::UnsupportedOperation::CapabilitySets
            )
        {
            self.unsupported_refusal = None;
            return Err(crate::Error::GuestCallRefused(refusal));
        }
        if let Some(record) = lifecycle.take() {
            use reverie::provider::lifecycle::CallClose;
            if !staged_before && self.process_action.is_some() {
                self.staged_record = Some(record);
                self.staged_result = Some(value);
            } else if self.exit_status.is_some()
                && self.exit_cause == Some(PendingExitCause::Call)
                && value >= 0
            {
                // A second exit before the first is finished replaces
                // its status today, so its record replaces the old one,
                // which drops as backend failure. Finishing leftovers
                // in `inject` removes that route.
                drop(self.exit_record.replace(record));
            } else if value < 0 {
                record.close(CallClose::Failed(value));
            } else {
                // A lifecycle call that succeeded without staging an
                // action or an exit made nothing this backend can name.
                record.close(CallClose::BackendFailure);
            }
        }
        Ok(value)
    }

    fn execute_checked_dispatch(
        &mut self,
        request: &SyscallRequest,
        memory: &S,
        terminal_read: Option<&mut crate::terminal_read::ReadContext>,
    ) -> crate::Result<i64> {
        #[cfg(any(test, feature = "test-support"))]
        memory.observe_dispatch(request.number(), request.args());
        if let Some(receipt) = self.state.consumed_child_wait.as_ref() {
            return Err(crate::Error::ChildWaitLedgerEffectPending {
                parent: self.admitted_signal_identity().process,
                child_pid: receipt.child_pid(),
            });
        }
        self.check_parent_death_failure()?;
        self.bind_address_space(memory);
        self.parent_death_injection_preflight(request)?;
        // A vfork child's copy may not create a thread (see
        // `vfork_child_creates_thread`).
        if vfork_child_creates_thread(memory, request.number(), request.args()) {
            return Err(crate::Error::VforkChildCapability {
                operation: "thread creation in a vfork child",
                reason: VFORK_CHILD_THREAD_REASON,
            });
        }
        // AUTONOMOUS-BOT-IMPLEMENTED
        // TODO-HUMAN-REVIEW(PR-919): Review shared-file fork admission.
        // Ordinary shared-file views restrict no clone here. A thread runs in
        // this arena beside the caller, and a later publication closes
        // admission for every vCPU of the arena before it changes a view
        // (`EntryGate::close_blocking`). A fork gets a separate arena and gate
        // and inherits the real shared VMAs, which its snapshot refuses by
        // name while another vCPU of this arena runs. So does a vfork-style
        // child (vfork, or a process clone with CLONE_VM|CLONE_VFORK): it runs
        // on a copy of this arena with a gate of its own
        // (`GuestMemory::snapshot_sharing_address_space`), which refuses
        // changes to the inherited views until the child execs. A CLONE_VM
        // process without CLONE_VFORK is refused like any other process clone
        // (`validate_process_clone_flags`).
        if request.number() == libc::SYS_prctl as u64
            && request.args()[0] as i32 == libc::PR_SET_PDEATHSIG
            && (1..=64).contains(&request.args()[1])
            && self.terminal_cleanup.is_none()
        {
            self.unsupported_refusal = Some(parent_death_signal_refusal(request.args()[1]));
            return Ok(negative_errno(libc::ENOSYS));
        }
        let _retirement = self.state.file_retirement.hold();
        if let Some(result) = self.execute_accept(request, memory) {
            return result;
        }
        // TODO-HUMAN-REVIEW(PR-172): Review CLONE_FILES descriptor-table sharing.
        // Thread children retain private executor state, but synchronize their
        // descriptor mappings through this shared table before every syscall.
        // Descriptor-creating and descriptor-closing operations hold the lock
        // through the update; potentially blocking I/O releases it after the
        // snapshot so QEMU AIO workers can continue to make progress.
        let file_table = self.file_table.clone();
        // Tie notification deferral to the lock that requires it, rather than
        // to the whole syscall. Register before taking the table lock so even
        // a concurrently published first shared-file view is covered. Copies
        // after the snapshot unlock keep their ordinary notification order.
        let mut notifications = Some(reverie::provider::AddressSpaceOwner::defer_notifications(
            memory,
        ));
        let mut shared_files = Some(file_table.lock().expect("KVM file-table lock poisoned"));
        if let Err(error) = shared_files
            .as_mut()
            .expect("file-table guard disappeared")
            .install(&mut self.state)
        {
            return Ok(io_error(error));
        }
        // install cloned every fdinfo description Arc while holding the
        // current table. Scalar dispatch below therefore retains its entry
        // description even if another thread closes/reuses that guest fd after
        // the release. It may then lock seq and its ONE original target table.
        // Only fcntl commands that make a descriptor or change its
        // close-on-exec mutate the table. A waiting lock (F_SETLKW) must
        // run with the lock released, as a read does, or it stops every
        // sibling for as long as the holder keeps it.
        let mutating_file_table = mutates_file_table(request.number())
            && !(request.number() == libc::SYS_fcntl as u64
                && !matches!(
                    request.args()[1] as libc::c_int,
                    libc::F_DUPFD | libc::F_DUPFD_CLOEXEC | libc::F_SETFD
                ));
        // `pidfd_getfd` of another process locks that process's table:
        // its capture runs with the caller's own table lock released, as
        // the cross-process readers in `facts.rs` release theirs first,
        // so two processes duplicating from each other cannot each hold
        // their own table while waiting for the other's. The capture
        // installs nothing: below, the dispatch takes the caller's lock
        // again, installs the table as it is then, and only there
        // allocates, inserts and publishes, so a sibling thread's
        // change in the unlocked window is never overwritten by this
        // task's older snapshot, on a failed call least of all.
        let getfd_cross_process = request.number() == libc::SYS_pidfd_getfd as u64;
        if !mutating_file_table || getfd_cross_process {
            shared_files.take();
            // A getfd handler re-takes the caller's table for its
            // self capture and the dispatch takes it again to
            // install; keep this call's notification fence armed
            // across the handler so both installs and their retirements
            // stay inside it. Other released calls drop theirs here.
            if !getfd_cross_process {
                drop(notifications.take());
            }
            self.state.file_retirement.drain_unlocked();
            #[cfg(test)]
            run_one_shot_test_hook(&TABLE_RELEASED_TEST_HOOK);
        }
        // TODO-HUMAN-REVIEW(https://github.com/rrnewton/reverie/pull/1410): Review waits' table.
        // A wait, which may block, runs with the table installed, as every
        // call does, and its lock released: waitid(P_PIDFD) finds the
        // descriptor as the shared table has it now, though another thread
        // opened or replaced it since this task's last call, and keeps what
        // it found until the call ends (`guest_pidfd`).
        if let Some(result) = self.execute_child_wait(request, memory) {
            debug_assert!(shared_files.is_none(), "a wait holds no table lock");
            return result;
        }
        if self.parent_death_enrolled()
            && matches!(
                request.number() as libc::c_long,
                libc::SYS_execve | libc::SYS_execveat
            )
        {
            return Ok(match self.take_parent_death_exec(request)? {
                Ok(retained) => self.prepare_exec(memory, request, Some(retained)),
                Err(refusal) => {
                    self.unsupported_refusal = Some(refusal);
                    negative_errno(libc::ENOMEM)
                }
            });
        }
        if let Some(result) = self.execute_process_action(request, memory) {
            return Ok(result);
        }
        // Clones share the underlying MAP_SHARED mapping, so writes through this
        // handle reach the guest; `execute_basic_syscall` needs `&mut` access.
        let mut memory = memory.clone();
        let sigchld_action_before = (request.number() == libc::SYS_rt_sigaction as u64
            && request.args()[0] as libc::c_int == libc::SIGCHLD
            && request.args()[1] != 0)
            .then(|| installed_signal_action(&self.state, libc::SIGCHLD));
        let identity = self.admitted_signal_identity();
        // An open's host half runs with the table lock released, as
        // pidfd_getfd's capture does: a fifo with no writer would
        // otherwise stop every sibling, whichever open spelling the
        // guest used. It installs only under the lock again, in the
        // table as it is then, so a sibling's change is never
        // overwritten.
        let mut preset = None;
        // Only a table another task shares takes this way. A program
        // with one thread opens exactly as before, at the old cost.
        if shared_files.is_some()
            && self
                .file_table_task_owner
                .as_ref()
                .is_some_and(|owner| Arc::strong_count(owner) > 1)
            && let Some(prepared) = prepare_open_request(&memory.view(), &mut self.state, request)
        {
            preset = Some(match prepared {
                PreparedOpen::Done(result) => result,
                PreparedOpen::Locked(open) => match run_host_open(&mut self.state, &open) {
                    Ok((file, created)) => finish_host_open(&mut self.state, &open, file, created),
                    Err(error) => error,
                },
                PreparedOpen::Host(open) => {
                    shared_files.take();
                    self.state.file_retirement.drain_unlocked();
                    #[cfg(test)]
                    run_one_shot_test_hook(&TABLE_RELEASED_TEST_HOOK);
                    let opened = run_host_open(&mut self.state, &open);
                    let mut guard = file_table.lock().expect("KVM file-table lock poisoned");
                    let result = match guard.install(&mut self.state) {
                        Ok(()) => match opened {
                            Ok((file, created)) => {
                                finish_host_open(&mut self.state, &open, file, created)
                            }
                            Err(error) => error,
                        },
                        Err(error) => io_error(error),
                    };
                    shared_files = Some(guard);
                    result
                }
            });
        }
        let mut terminal_read = terminal_read;
        let mut receive_deadline: Option<Option<std::time::Instant>> = None;
        let mut receive_settled = false;
        let mut action = loop {
            let action = match preset.take() {
                Some(result) => SyscallAction::Continue {
                    result,
                    segment: None,
                },
                None => execute_basic_syscall_with_read_context(
                    &mut memory,
                    &mut self.state,
                    request,
                    self.current_user_stack_pointer,
                    self.output.as_mut(),
                    terminal_read.take().map(|context| (context, identity)),
                ),
            };
            // A blocking standalone receive runs nonblocking under the
            // lock, where its rights allocate. EAGAIN there only means
            // another reader won, so the wait runs unlocked and the
            // call tries again; no wait ever holds the table.
            // recvfrom makes no descriptor, so it never held the
            // table. These two can install rights, and both wait here.
            let receive_flags = if request.number() == libc::SYS_recvmmsg as u64 {
                request.args()[3]
            } else {
                request.args()[2]
            };
            let waiting = !receive_settled
                && matches!(
                    request.number(),
                    n if n == libc::SYS_recvmsg as u64 || n == libc::SYS_recvmmsg as u64
                )
                && self.state.extension_table.identity().is_some()
                && receive_flags as libc::c_int & (libc::MSG_DONTWAIT | libc::MSG_ERRQUEUE) == 0
                && matches!(&action, SyscallAction::Continue { result, .. } if *result == negative_errno(libc::EAGAIN));
            if !waiting || shared_files.is_none() {
                break action;
            }
            let Some(socket) = self
                .state
                .guest_file(request.args()[0] as libc::c_int)
                .and_then(|f| f.try_clone().ok())
                .filter(|f| {
                    fd_status_flags(f.as_raw_fd()).is_ok_and(|f| f & libc::O_NONBLOCK == 0)
                })
            else {
                break action;
            };
            shared_files.take();
            self.state.file_retirement.drain_unlocked();
            #[cfg(test)]
            run_one_shot_test_hook(&TABLE_RELEASED_TEST_HOOK);
            let deadline = *receive_deadline.get_or_insert_with(|| {
                crate::r#unsafe::host_receive_timeout(socket.as_raw_fd())
                    .map(|timeout| std::time::Instant::now() + timeout)
            });
            let waited = crate::r#unsafe::host_wait_readable(socket.as_raw_fd(), deadline);
            let mut guard = file_table.lock().expect("KVM file-table lock poisoned");
            if let Err(error) = guard.install(&mut self.state) {
                preset = Some(io_error(error));
            } else {
                receive_settled = !matches!(waited, Ok(true));
                preset = match waited {
                    Ok(true) => None,
                    // The socket's own deadline: Linux answers EAGAIN.
                    Ok(false) => Some(negative_errno(libc::EAGAIN)),
                    // A signal interrupted the wait. Its EINTR goes
                    // back through the ordinary signal handling.
                    Err(error) => Some(io_error(error)),
                };
            }
            self.state.waiting_receive_socket = preset.is_none().then_some(socket);
            shared_files = Some(guard);
        };
        self.state.waiting_receive_socket = None;
        if let Some(before) = sigchld_action_before {
            let after = installed_signal_action(&self.state, libc::SIGCHLD);
            if after != before {
                self.sigchld_auto_reap
                    .store(sigchld_auto_reaps(&self.state), Ordering::SeqCst);
            }
        }
        if let Some(error) = self.state.pending_terminal_error.take() {
            return Err(error);
        }
        if getfd_cross_process {
            // Install the capture the unlocked call made, if it made
            // one, in the caller's table as it is now: take the lock
            // again (with its notification deferral, as at the first
            // install), install the current table, allocate and insert
            // the duplicate there, and publish, all in this one hold.
            // A call that captured nothing (every error and refusal)
            // publishes nothing: its snapshot is stale by construction
            // and the next call's install replaces it.
            if let Some(captured) = self.state.captured_getfd_install.take() {
                #[cfg(test)]
                run_one_shot_test_hook(&GETFD_CAPTURED_TEST_HOOK);
                let mut notifications = Some(
                    reverie::provider::AddressSpaceOwner::defer_notifications(&memory),
                );
                let mut shared_files = file_table.lock().expect("KVM file-table lock poisoned");
                let installed = match shared_files.install(&mut self.state) {
                    Ok(()) => {
                        let pidfd_hold = captured.source.guest_pidfd.clone();
                        let installed = duplicate_fd_at_or_above(
                            &mut self.state,
                            captured.file.as_raw_fd(),
                            0,
                            true,
                            captured.source,
                        );
                        drop(captured.file);
                        if installed >= 0 {
                            // Hold a captured pidfd record until the
                            // call has published it, as `pidfd_open`
                            // holds its own: the table holds it from
                            // this publication on.
                            if let Some(pidfd) = pidfd_hold {
                                self.state.pidfd_holds.push(pidfd);
                            }
                            shared_files.update_from_elf(&self.state)?;
                            // The export happens here, and only here:
                            // the duplicate is installed and published,
                            // so a writer outside the source process
                            // now controls the eventfd's readiness.
                            // The caller's table lock is still held, so
                            // no sibling can install the published
                            // table and write through the duplicate
                            // before this store, and the caller itself
                            // has not returned from the call. A source
                            // poll ordered before the store therefore
                            // saw readiness only the source controlled,
                            // and every later one rechecks the bit.
                            // Every failure above --- no guest
                            // descriptor, a failed table install, a
                            // run-ending publication refusal --- leaves
                            // the source's provenance untouched.
                            if let Some(eventfd) = &captured.exported_eventfd {
                                eventfd.escaped.store(true, Ordering::SeqCst);
                            }
                        }
                        installed
                    }
                    Err(error) => io_error(error),
                };
                drop(shared_files);
                drop(notifications.take());
                if let SyscallAction::Continue { result, .. } = &mut action {
                    *result = installed;
                }
            }
        } else if let Some(mut shared_files) = shared_files {
            shared_files.update_from_elf(&self.state)?;
        }
        // The mutating path has now updated and released its table guard.
        // Accounting retired at each copy; callbacks may run only now.
        drop(notifications);
        match action {
            SyscallAction::Failure(error) => Err(error),
            SyscallAction::Continue { result, segment } => {
                if segment.is_some() {
                    self.pending_segment = segment;
                }
                let consumed_child = self.state.consumed_child_wait.take();
                if let Some(child) = consumed_child {
                    self.state.children.acknowledge(child)?;
                }
                // One chain, most specific first. An extension's own
                // refusal needs no inference, the named refusals of
                // calls with no core arm require the default arm to
                // have found nobody to answer them, and the general
                // unimplemented name stands last so it can never
                // overwrite `ProcessGroups` or any other specific
                // name. The records taken below come from core arms,
                // which never reach the default arm, so they cannot
                // describe the same call as a fallback.
                let fallback = self.state.syscall_fallback.take();
                let mode = self.state.extension_table.mode();
                if let Some(refusal) = extension_refusal_record(fallback)
                    .or_else(|| {
                        waiting_refusal(request, result, mode, self.state.wait_refusal.take())
                    })
                    .or_else(|| process_state_refusal(request, result, mode))
                    .or_else(|| flock_refusal(request, result))
                    .or_else(|| process_group_refusal(request, result, fallback))
                    .or_else(|| always_refused_refusal(request, result, fallback))
                    .or_else(|| tool_decided_refusal(request, result, fallback, mode))
                    .or_else(|| madvise_refusal(request, result))
                    .or_else(|| signalfd_refusal(&self.state, request, result))
                    .or_else(|| pidfd_epoll_refusal(&self.state, request, result))
                    .or_else(|| receive_descriptors_refusal(result))
                    .or_else(|| unwritable_record_buffer_refusal(result))
                    .or_else(|| terminal_refusal(request, result))
                    .or_else(|| userfaultfd_refusal(request, result, fallback))
                    .or_else(|| unimplemented_syscall_refusal(request, result, fallback, mode))
                {
                    self.unsupported_refusal = Some(refusal);
                }
                if let Some(refusal) =
                    signal_refusal_record(self.state.signal_refusal.take(), result)
                {
                    self.unsupported_refusal = Some(refusal);
                }
                if let Some(refusal) = pidfd_refusal_record(self.state.pidfd_refusal.take(), result)
                {
                    self.unsupported_refusal = Some(refusal);
                }
                if let Some(refusal) =
                    capability_refusal_record(self.state.capability_refusal.take(), result)
                {
                    self.unsupported_refusal = Some(refusal);
                }
                if let Some(refusal) =
                    terminal_open_refusal(std::mem::take(&mut self.state.terminal_refusal), result)
                {
                    self.unsupported_refusal = Some(refusal);
                }
                Ok(result)
            }
            SyscallAction::Exit(..) if self.committed_exit.is_some() => Ok(0),
            SyscallAction::Exit(code, cause) => {
                // A self-sent fatal signal makes this same action, and it
                // killed the caller first, so a pending exit call doesn't
                // claim the signal's status.
                if matches!(cause, PendingExitCause::Signal(_))
                    && let Some(record) = self.exit_record.take()
                {
                    record.close(reverie::provider::lifecycle::CallClose::CallerGone);
                }
                self.exit_status = Some(code);
                self.exit_cause = Some(cause);
                self.forced_exit = false;
                self.exit_group = request.number() != libc::SYS_exit as u64;
                Ok(0)
            }
        }
    }
}

/// After a `munlock(2)` of `[address, address + length)` whose arguments
/// Linux accepts (no EINVAL), whether it then succeeded or failed with
/// ENOMEM: takes `FLAG_LOCKED` from the mappings it unlocked, as
/// `apply_vma_lock_flags` clears `VM_LOCKED_MASK` (`mm/mlock.c`), mapping
/// by mapping, in address order: the pages of the range, rounded to whole
/// pages as Linux rounds it, from its start up to the first page no mapping
/// holds, where Linux stops and fails with ENOMEM. (This backend's
/// validation reports that ENOMEM for a range that leaves the user address
/// space, not for a hole inside it, see `munlock_guest_range`; either way
/// the prefix is unlocked.) A mapping it covers part of is split there, and
/// a part left with the flags of its neighbour merges with it, as
/// `mlock_fixup` merges them; the list of mappings finds both from the
/// pages.
fn unlock_mappings(memory: &impl reverie::provider::MappingRecords, address: u64, length: u64) {
    if memory.flagged_pages(FLAG_LOCKED) == 0 {
        return;
    }
    let Some((start, length)) = munlock_range(address, length) else {
        return;
    };
    let mut end = start;
    for run in memory.user_mapping_runs_in(start, length).runs {
        if run.start != end {
            break;
        }
        end = run.end;
    }
    clear_locked(memory, start, end - start);
}

/// After `munlockall(2)`: takes `FLAG_LOCKED` from every mapping, as
/// `apply_mlockall_flags` clears `VM_LOCKED_MASK` from each (`mm/mlock.c`).
fn unlock_all_mappings(memory: &impl reverie::provider::MappingRecords) {
    if memory.flagged_pages(FLAG_LOCKED) != 0 {
        clear_locked(memory, 0, memory.user_address_end());
    }
}

/// Clears `FLAG_LOCKED` on the declared pages of the user range
/// `[start, start + length)`. No page of the stack window has it.
fn clear_locked(memory: &impl reverie::provider::MappingRecords, start: u64, length: u64) {
    memory.edit_declared(start, length, |declared, _| {
        crate::memory::DeclaredMapping {
            flags: declared.flags & !FLAG_LOCKED,
            ..declared
        }
    });
}

/// The provider flags advice that sets `set` sets on a page that is shared
/// or not: all of them, but `FLAG_MERGEABLE` on a shared page. Linux accepts
/// `MADV_MERGEABLE` there and leaves the mapping as it was: `ksm_madvise`
/// returns without `VM_MERGEABLE` for a mapping that `ksm_compatible`
/// rejects, as it does every `VM_SHARED` or `VM_MAYSHARE` one
/// (`mm/ksm.c`). Every other flag the advice this backend accepts sets is
/// set on any mapping. (The stack window, which the window's own editor
/// flags, is private.)
fn advised_flags(set: u16, shared: bool) -> u16 {
    if shared { set & !FLAG_MERGEABLE } else { set }
}

/// After an `mprotect(2)` or `pkey_mprotect(2)` (of `args`), the
/// charge of each private page of the prefix it applied (`applied`,
/// the whole aligned range on success and the part before the page
/// that stopped it on failure), for the list of
/// mappings (`mapping_list`), as `mprotect_fixup` (`mm/mprotect.c`) changes
/// `VM_ACCOUNT`:
/// - made writable: charged (`FLAG_ACCOUNT`), unless it is `MAP_NORESERVE`
///   or `MAP_HUGETLB` memory, and known to be (`FLAG_ACCOUNT_UNKNOWN`
///   cleared);
/// - otherwise, a charged page may have lost its charge: Linux takes it back
///   from an anonymous mapping with no `anon_vma`, which depends on whether
///   the mapping was written, which the pages do not say, so it gets
///   `FLAG_ACCOUNT_UNKNOWN` and keeps `FLAG_ACCOUNT`. Not a guarded page:
///   installing a guard prepared its mapping's `anon_vma`
///   (`madvise_guard_install`), so the charge stays. A file mapping never
///   loses it, which the list of mappings reads from the line's backing.
///
/// Shared pages are never charged. Linux moves the charge with each
/// mapping it changes and keeps both where it then fails, so exactly
/// the applied prefix is charged here, never the range the guest
/// asked for.
fn account_protection_change(
    memory: &impl reverie::provider::MappingRecords,
    applied: u64,
    args: &[u64; 6],
) {
    if applied == 0 {
        return;
    }
    let writable = args[2] & libc::PROT_WRITE as u64 != 0;
    memory.edit_declared(args[0], applied, |declared, shared| {
        let flags = declared.flags;
        let flags = if shared {
            flags
        } else if writable {
            if flags & (FLAG_NORESERVE | FLAG_HUGETLB) != 0 {
                flags
            } else {
                flags & !FLAG_ACCOUNT_UNKNOWN | FLAG_ACCOUNT
            }
        } else if flags & FLAG_ACCOUNT != 0 && flags & FLAG_MAYBE_GUARD == 0 {
            flags | FLAG_ACCOUNT_UNKNOWN
        } else {
            flags
        };
        crate::memory::DeclaredMapping { flags, ..declared }
    });
}

// Unit tests historically exercise the concrete executor as a raw Linux
// syscall function. Keep that concise surface while production dispatch uses
// the fallible trait method and cannot turn a backend invariant into an errno.
#[cfg(any(test, feature = "test-support"))]
impl<S: reverie::provider::AddressSpaceOwner<Error: crate::RunMemoryError>> ElfExecutor<S> {
    pub fn execute(&mut self, request: &SyscallRequest, memory: &S) -> i64 {
        self.execute_checked(request, memory)
            .expect("unit-test syscall dispatch returned a backend failure")
    }
}

#[cfg(test)]
mod routing_tests {
    #[test]
    fn only_a_borrowed_space_that_forbids_threads_refuses_them() {
        assert!(super::borrowed_thread_refused(true, false));
        assert!(!super::borrowed_thread_refused(true, true));
        assert!(!super::borrowed_thread_refused(false, false));
        assert!(!super::borrowed_thread_refused(false, true));
    }
    use super::*;

    fn probe(number: u64, args: [u64; 6]) -> SyscallAction {
        let dir = std::env::temp_dir().join(format!("r3-routing-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
        let mut state = test_state(&dir);
        execute_basic_syscall(&mut memory, &mut state, &SyscallRequest::new(number, args))
    }

    fn continued(action: SyscallAction) -> i64 {
        match action {
            SyscallAction::Continue { result, .. } => result,
            _other => panic!("expected Continue, got a different action"),
        }
    }

    // Routing semantics, not membership: each probe distinguishes its arm
    // from the ENOSYS fallback and from neighbouring arms.
    #[test]
    fn exit_arms_return_exit_action_before_fallback() {
        assert!(matches!(
            probe(libc::SYS_exit as u64, [7, 0, 0, 0, 0, 0]),
            SyscallAction::Exit(ExitStatus::Exited(7), PendingExitCause::Call)
        ));
        assert!(matches!(
            probe(libc::SYS_exit_group as u64, [3, 0, 0, 0, 0, 0]),
            SyscallAction::Exit(ExitStatus::Exited(3), PendingExitCause::Call)
        ));
    }

    #[test]
    fn fallback_and_refusal_arms_keep_existing_pairs() {
        // Unknown number: fallback ENOSYS.
        assert_eq!(continued(probe(9999, [0; 6])), negative_errno(libc::ENOSYS));
        // rseq: explicit arm, still ENOSYS (refusal pair preserved, R7 separate).
        assert_eq!(
            continued(probe(libc::SYS_rseq as u64, [0; 6])),
            negative_errno(libc::ENOSYS)
        );
        // ToolDecided sample: no arm, ENOSYS via fallback.
        assert_eq!(
            continued(probe(libc::SYS_getuid as u64, [0; 6])),
            negative_errno(libc::ENOSYS)
        );
    }

    #[test]
    fn handler_arms_route_to_their_handlers() {
        // getpid answers from task state, never ENOSYS.
        assert!(continued(probe(libc::SYS_getpid as u64, [0; 6])) > 0);
        // close of an unopened fd: EBADF from the close handler.
        assert_eq!(
            continued(probe(libc::SYS_close as u64, [99, 0, 0, 0, 0, 0])),
            negative_errno(libc::EBADF)
        );
        // kill of a nonexistent pid: ESRCH from the signal handler arm.
        assert_eq!(
            continued(probe(libc::SYS_kill as u64, [999_999, 0, 0, 0, 0, 0])),
            negative_errno(libc::ESRCH)
        );
        // futex at an unmapped address: EFAULT, not the fallback ENOSYS.
        assert_eq!(
            continued(probe(libc::SYS_futex as u64, [0x1_0000, 0, 0, 0, 0, 0])),
            negative_errno(libc::EFAULT)
        );
    }

    // Frozen dispatch inventory (from the pre-R3 chain at the R3 baseline):
    // every guarded syscall name must still guard an arm. Catches a dropped
    // or renamed arm that the 9 routing probes above cannot sample.
    const FROZEN_DISPATCHED: &[&str] = &[
        "SYS_access",
        "SYS_arch_prctl",
        "SYS_bind",
        "SYS_brk",
        "SYS_capget",
        "SYS_capset",
        "SYS_chdir",
        "SYS_chmod",
        "SYS_chown",
        "SYS_clock_gettime",
        "SYS_clock_nanosleep",
        "SYS_close",
        "SYS_close_range",
        "SYS_connect",
        "SYS_copy_file_range",
        "SYS_creat",
        "SYS_dup",
        "SYS_dup2",
        "SYS_dup3",
        "SYS_epoll_create1",
        "SYS_epoll_ctl",
        "SYS_epoll_pwait",
        "SYS_epoll_pwait2",
        "SYS_epoll_wait",
        "SYS_eventfd",
        "SYS_eventfd2",
        "SYS_exit",
        "SYS_exit_group",
        "SYS_faccessat",
        "SYS_faccessat2",
        "SYS_fadvise64",
        "SYS_fallocate",
        "SYS_fchdir",
        "SYS_fchmod",
        "SYS_fchmodat",
        "SYS_fchmodat2",
        "SYS_fchown",
        "SYS_fchownat",
        "SYS_fcntl",
        "SYS_fdatasync",
        "SYS_fgetxattr",
        "SYS_flistxattr",
        "SYS_flock",
        "SYS_fremovexattr",
        "SYS_fsetxattr",
        "SYS_fstat",
        "SYS_fstatfs",
        "SYS_fsync",
        "SYS_ftruncate",
        "SYS_futex",
        "SYS_getcwd",
        "SYS_getdents64",
        "SYS_getgroups",
        "SYS_getpeername",
        "SYS_getpid",
        "SYS_getppid",
        "SYS_getrandom",
        "SYS_get_robust_list",
        "SYS_getsockname",
        "SYS_getsockopt",
        "SYS_gettid",
        "SYS_gettimeofday",
        "SYS_getxattr",
        "SYS_inotify_add_watch",
        "SYS_inotify_init",
        "SYS_inotify_init1",
        "SYS_inotify_rm_watch",
        "SYS_ioctl",
        "SYS_kill",
        "SYS_lchown",
        "SYS_lgetxattr",
        "SYS_link",
        "SYS_linkat",
        "SYS_listen",
        "SYS_listxattr",
        "SYS_llistxattr",
        "SYS_lremovexattr",
        "SYS_lseek",
        "SYS_lsetxattr",
        "SYS_lstat",
        "SYS_madvise",
        "SYS_memfd_create",
        "SYS_mincore",
        "SYS_mkdir",
        "SYS_mkdirat",
        "SYS_mknod",
        "SYS_mknodat",
        "SYS_mmap",
        "SYS_mprotect",
        "SYS_mremap",
        "SYS_msync",
        "SYS_munlock",
        "SYS_munlockall",
        "SYS_munmap",
        "SYS_nanosleep",
        "SYS_newfstatat",
        "SYS_open",
        "SYS_openat",
        "SYS_openat2",
        "SYS_personality",
        "SYS_pidfd_open",
        "SYS_pipe",
        "SYS_pipe2",
        "SYS_pkey_alloc",
        "SYS_pkey_free",
        "SYS_pkey_mprotect",
        "SYS_poll",
        "SYS_ppoll",
        "SYS_prctl",
        "SYS_pread64",
        "SYS_preadv",
        "SYS_preadv2",
        "SYS_pselect6",
        "SYS_pwrite64",
        "SYS_pwritev",
        "SYS_pwritev2",
        "SYS_read",
        "SYS_readahead",
        "SYS_readlink",
        "SYS_readlinkat",
        "SYS_readv",
        "SYS_recvfrom",
        "SYS_recvmmsg",
        "SYS_recvmsg",
        "SYS_removexattr",
        "SYS_rename",
        "SYS_renameat",
        "SYS_renameat2",
        "SYS_rmdir",
        "SYS_rseq",
        "SYS_rt_sigaction",
        "SYS_rt_sigpending",
        "SYS_rt_sigprocmask",
        "SYS_rt_sigqueueinfo",
        "SYS_rt_sigsuspend",
        "SYS_rt_sigtimedwait",
        "SYS_rt_tgsigqueueinfo",
        "SYS_sched_get_priority_max",
        "SYS_sched_get_priority_min",
        "SYS_select",
        "SYS_sendfile",
        "SYS_sendmsg",
        "SYS_sendto",
        "SYS_set_robust_list",
        "SYS_setsockopt",
        "SYS_setxattr",
        "SYS_shutdown",
        "SYS_sigaltstack",
        "SYS_signalfd",
        "SYS_signalfd4",
        "SYS_socket",
        "SYS_socketpair",
        "SYS_splice",
        "SYS_stat",
        "SYS_statfs",
        "SYS_statx",
        "SYS_symlink",
        "SYS_symlinkat",
        "SYS_sync_file_range",
        "SYS_syncfs",
        "SYS_tee",
        "SYS_tgkill",
        "SYS_time",
        "SYS_timerfd_create",
        "SYS_timerfd_gettime",
        "SYS_timerfd_settime",
        "SYS_tkill",
        "SYS_truncate",
        "SYS_umask",
        "SYS_uname",
        "SYS_unlink",
        "SYS_unlinkat",
        "SYS_utimensat",
        "SYS_vmsplice",
        "SYS_wait4",
        "SYS_waitid",
        "SYS_write",
        "SYS_writev",
    ];

    #[test]
    fn frozen_inventory_still_dispatches_every_name() {
        let src = include_str!("dispatch.rs");
        let inner = src
            .split("fn execute_basic_syscall_inner")
            .nth(1)
            .expect("dispatch function present")
            .split("mod routing_tests")
            .next()
            .expect("dispatch function precedes the tests");
        for name in FROZEN_DISPATCHED {
            let guard = format!("number == libc::{name} as u64");
            let found = inner.contains(&format!("{guard} =>"))
                || inner.contains(&format!("{guard} ||"))
                || inner.contains(&format!("{guard} {{"))
                || inner.contains(&format!("{guard}\n"));
            assert!(found, "dispatch guard lost for {name}");
        }
    }
}
