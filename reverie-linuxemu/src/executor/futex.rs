/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Futexes and robust lists (gVisor: pkg/sentry/kernel/futex, kernel/task_futex.go).

use super::*;

// TODO-HUMAN-REVIEW(PR-172): Review host-backed futex address and timeout translation.
pub(super) fn futex<M: GuestMemoryAccess<Error: crate::RunMemoryError>>(
    memory: &M,
    args: &[u64; 6],
) -> i64 {
    futex_in_run::<_, crate::GuestMemory>(memory, None, args)
}

pub(super) fn futex_in_run<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &M,
    state: Option<&LoadedStaticElf<S>>,
    args: &[u64; 6],
) -> i64 {
    let operation = args[1] as libc::c_int;
    let command = operation & libc::FUTEX_CMD_MASK;
    // sys_futex imports and validates timeout-bearing commands before
    // do_futex observes either futex word. Own that copied value instead of
    // retaining a guest mapping for the duration of a blocking host wait.
    let mut timeout = if args[3] != 0
        && matches!(
            command,
            libc::FUTEX_WAIT
                | libc::FUTEX_LOCK_PI
                | libc::FUTEX_WAIT_BITSET
                | libc::FUTEX_WAIT_REQUEUE_PI
                | libc::FUTEX_LOCK_PI2
        ) {
        let timeout = match read_guest_struct::<libc::timespec>(memory, args[3]) {
            Ok(timeout) => timeout,
            Err(error) => return error,
        };
        if timeout.tv_sec < 0 || !(0..1_000_000_000).contains(&timeout.tv_nsec) {
            return negative_errno(libc::EINVAL);
        }
        Some(timeout)
    } else {
        None
    };

    // do_futex rejects unsupported commands and clock-flag combinations
    // before get_futex_key inspects either word.
    if operation & libc::FUTEX_CLOCK_REALTIME != 0
        && !matches!(
            command,
            libc::FUTEX_WAIT_BITSET | libc::FUTEX_WAIT_REQUEUE_PI | libc::FUTEX_LOCK_PI2
        )
    {
        return negative_errno(libc::ENOSYS);
    }
    if !matches!(
        command,
        libc::FUTEX_WAIT
            | libc::FUTEX_WAKE
            | libc::FUTEX_REQUEUE
            | libc::FUTEX_CMP_REQUEUE
            | libc::FUTEX_WAKE_OP
            | libc::FUTEX_LOCK_PI
            | libc::FUTEX_UNLOCK_PI
            | libc::FUTEX_TRYLOCK_PI
            | libc::FUTEX_WAIT_BITSET
            | libc::FUTEX_WAKE_BITSET
            | libc::FUTEX_WAIT_REQUEUE_PI
            | libc::FUTEX_CMP_REQUEUE_PI
            | libc::FUTEX_LOCK_PI2
    ) {
        return negative_errno(libc::ENOSYS);
    }

    // A standalone guest computes its deadlines from the logical
    // clock, so an absolute one sits near zero or at the fixed epoch
    // and the host would expire it at once. Translate it to the same
    // distance ahead of the host's clock. FUTEX_WAIT is the relative
    // command; every other timeout here is absolute.
    let mut logical_spent = None;
    if let Some(request) = timeout {
        if command == libc::FUTEX_WAIT {
            logical_spent = state.and_then(logical_nanos).map(|now| {
                now.saturating_add(
                    (request.tv_sec as u64)
                        .saturating_mul(1_000_000_000)
                        .saturating_add(request.tv_nsec as u64),
                )
            });
        } else {
            // LOCK_PI's deadline is always realtime, and Linux
            // rejects the flag on it.
            let realtime =
                command == libc::FUTEX_LOCK_PI || operation & libc::FUTEX_CLOCK_REALTIME != 0;
            if let Some(remaining) = state.and_then(|s| logical_remaining(s, request, realtime)) {
                logical_spent = state.and_then(|s| logical_target(s, request, realtime));
                timeout = Some(host_deadline(
                    if realtime {
                        libc::CLOCK_REALTIME
                    } else {
                        libc::CLOCK_MONOTONIC
                    },
                    remaining,
                ));
            }
        }
    }

    // These non-PI handlers enter get_futex_key before any error with a
    // different errno, and key lookup rejects natural-alignment violations
    // before inspecting the word. PI handlers have earlier configuration,
    // allocation, ownership, or second-word work, so retain their existing
    // adapter ordering. Host placement must not decide the covered cases.
    if matches!(
        command,
        libc::FUTEX_WAIT
            | libc::FUTEX_WAKE
            | libc::FUTEX_REQUEUE
            | libc::FUTEX_CMP_REQUEUE
            | libc::FUTEX_WAKE_OP
            | libc::FUTEX_WAIT_BITSET
            | libc::FUTEX_WAKE_BITSET
    ) && !args[0].is_multiple_of(std::mem::size_of::<u32>() as u64)
    {
        return negative_errno(libc::EINVAL);
    }
    // Which words the kernel stores to, by command. "Private" is the
    // command's flag, not the mapping's kind: a requeue-PI's second word
    // may store with it and stores without it.
    use reverie::provider::FutexWord;
    let first = if matches!(
        command,
        libc::FUTEX_LOCK_PI | libc::FUTEX_UNLOCK_PI | libc::FUTEX_TRYLOCK_PI | libc::FUTEX_LOCK_PI2
    ) {
        FutexWord::Stores
    } else {
        FutexWord::Reads
    };
    let Ok(uaddr) = memory.lend_futex_word(args[0], first) else {
        return negative_errno(libc::EFAULT);
    };

    let mut second_operand = None;
    let fourth = timeout
        .as_ref()
        .map_or(args[3] as usize, |value| std::ptr::from_ref(value) as usize);
    let uaddr2 = if matches!(
        command,
        libc::FUTEX_REQUEUE
            | libc::FUTEX_CMP_REQUEUE
            | libc::FUTEX_WAKE_OP
            | libc::FUTEX_WAIT_REQUEUE_PI
            | libc::FUTEX_CMP_REQUEUE_PI
    ) {
        if matches!(
            command,
            libc::FUTEX_REQUEUE | libc::FUTEX_CMP_REQUEUE | libc::FUTEX_WAKE_OP
        ) && !args[4].is_multiple_of(std::mem::size_of::<u32>() as u64)
        {
            return negative_errno(libc::EINVAL);
        }
        let second = match command {
            libc::FUTEX_WAKE_OP => FutexWord::Stores,
            libc::FUTEX_WAIT_REQUEUE_PI | libc::FUTEX_CMP_REQUEUE_PI
                if operation & libc::FUTEX_PRIVATE_FLAG == 0 =>
            {
                FutexWord::Stores
            }
            libc::FUTEX_WAIT_REQUEUE_PI | libc::FUTEX_CMP_REQUEUE_PI => FutexWord::MayStore,
            _ => FutexWord::Reads,
        };
        match memory.lend_futex_word(args[4], second) {
            Ok(operand) => {
                let address = operand.host_address();
                second_operand = Some(operand);
                address
            }
            Err(_) => return negative_errno(libc::EFAULT),
        }
    } else {
        0
    };

    // SAFETY: uaddr and an optional uaddr2 remain retained in the shared guest
    // mapping for the whole syscall. For timeout-bearing commands, fourth
    // points to the host-owned `timeout` storage kept alive below; otherwise it
    // is the scalar fourth argument. The kernel does not retain these pointers
    // after the synchronous syscall returns.
    let result = unsafe {
        libc::syscall(
            libc::SYS_futex,
            uaddr.host_address(),
            operation,
            args[2] as u32,
            fourth,
            uaddr2,
            args[5] as u32,
        )
    };
    let result = if result < 0 {
        io_error(std::io::Error::last_os_error())
    } else {
        result as i64
    };
    if result == negative_errno(libc::ETIMEDOUT)
        && let Some(spent) = logical_spent
        && let Some(state) = state
    {
        logical_wait_timed_out(state, spent);
    }
    drop((uaddr, second_operand, timeout));
    result
}

// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW(PR-232): Review task-local robust-list registration.
pub(super) fn set_robust_list<S: reverie::provider::AddressSpaceOwner>(
    state: &mut LoadedStaticElf<S>,
    args: &[u64; 6],
) -> i64 {
    if args[1] != ROBUST_LIST_HEAD_SIZE {
        return negative_errno(libc::EINVAL);
    }
    let updated = state
        .task_lifecycle
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .set_robust_list(state.tid, args[0]);
    debug_assert!(
        updated,
        "current KVM task is absent from its lifecycle table"
    );
    if !updated {
        return negative_errno(libc::ESRCH);
    }
    0
}

// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW(PR-232): Review process-tree robust-list queries.
pub(super) fn get_robust_list<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &mut M,
    state: &LoadedStaticElf<S>,
    args: &[u64; 6],
) -> i64 {
    let requested = match args[0] as libc::pid_t {
        0 => state.tid,
        tid => tid,
    };
    let Some(target) = state
        .task_lifecycle
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(requested)
    else {
        return negative_errno(libc::ESRCH);
    };

    // The one ptrace-access predicate (`pidfd_ptrace_access_allowed`),
    // not a copy of it. Every task holds the launcher's ids, so the id
    // check matches.
    if !pidfd_ptrace_access_allowed(
        target.tgid == state.pid,
        target.dumpable,
        true,
        state.credentials.capability_effective,
        state.credentials.capability_permitted,
        target.capability_permitted,
    ) {
        return negative_errno(libc::EPERM);
    }

    // Linux resolves and authorizes the target first, then writes the fixed
    // header size before the head pointer. Preserve that partial-copy ordering.
    if args[2] == 0 || write_u64(memory, args[2], ROBUST_LIST_HEAD_SIZE) != 0 {
        return negative_errno(libc::EFAULT);
    }
    if args[1] == 0 || write_u64(memory, args[1], target.robust_list_head) != 0 {
        return negative_errno(libc::EFAULT);
    }
    0
}
