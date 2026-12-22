/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

// A blocking ppoll on signalfds whose masks other threads change through
// aliases while it waits. Linux keeps the mask in the shared signalfd_ctx,
// so the poll's readiness follows the description's current mask, not the
// one it started with: adding a signal, whether that signal is already
// pending for the polling thread or arrives afterwards, ends the wait, and
// removing one keeps the poll waiting for what is left.
//
// A lost wake doesn't change the poll's result by itself, because the call
// resamples its queues when the guest timeout expires and then reports the
// signal ready. Only when it returns tells a wake from that timeout, so
// each wait must end well inside its generous guest timeout; the bound is
// half the timeout and measures no cost. The polling thread's registration is
// observed directly before any change, so a case never races the poll's
// entry, and the short settles below only give a wrongly finished poll the
// chance to show itself: a correct poll has not finished whatever the host
// load, because nothing it waits for is ready.

/// The signals these cases block in every thread and move in and out of
/// signalfd masks.
const SIGFD_SIGNALS: [i32; 3] = [libc::SIGUSR1, libc::SIGUSR2, libc::SIGHUP];

fn sigfd_mask_bytes(signals: &[i32]) -> [u8; KERNEL_SIGSET_SIZE] {
    let mut mask = KernelSigset::default();
    for &signal in signals {
        mask.insert(signal);
    }
    mask.to_bytes()
}

/// One `signalfd4` call: `fd` of -1 creates a nonblocking signalfd for
/// `signals`, any other `fd` replaces that description's mask.
fn sigfd_call(executor: &mut ElfExecutor, fd: i64, signals: &[i32]) -> i64 {
    const MASK: u64 = 0x100;
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    memory.write(MASK, &sigfd_mask_bytes(signals)).unwrap();
    let flags = if fd == -1 {
        libc::SFD_NONBLOCK as u64
    } else {
        0
    };
    executor.execute(
        &SyscallRequest::new(
            libc::SYS_signalfd4 as u64,
            [fd as u64, MASK, KERNEL_SIGSET_SIZE as u64, flags, 0, 0],
        ),
        &memory,
    )
}

fn sigfd_dup(executor: &mut ElfExecutor, fd: i64) -> i64 {
    let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    executor.execute(
        &SyscallRequest::new(libc::SYS_dup as u64, [fd as u64, 0, 0, 0, 0, 0]),
        &memory,
    )
}

/// Sends `signal` to the one thread `tid`, where Linux queues it privately.
fn sigfd_tkill(executor: &mut ElfExecutor, tid: i32, signal: i32) {
    let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    assert_eq!(
        executor.execute(
            &SyscallRequest::new(
                libc::SYS_tkill as u64,
                [tid as u64, signal as u64, 0, 0, 0, 0]
            ),
            &memory,
        ),
        0,
        "tkill({tid}, {signal})"
    );
}

/// A leader whose threads block [`SIGFD_SIGNALS`], and its worker thread 7.
fn sigfd_leader_and_worker(root: &TestDir) -> (ElfExecutor, ElfExecutor) {
    let mut leader = ElfExecutor::new(test_state(&root.0), false);
    for signal in SIGFD_SIGNALS {
        test_block_signal(&mut leader.state, signal);
    }
    let worker = leader.thread_child(7).unwrap();
    (leader, worker)
}

/// The worker's blocking ppoll for POLLIN on `fds`, and the revents it
/// reports for each.
fn sigfd_ppoll(worker: &mut ElfExecutor, fds: &[i64]) -> (i64, Vec<i16>) {
    const POLL_FDS: u64 = 0x180;
    const TIMEOUT: u64 = 0x400;
    let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    for (index, &fd) in fds.iter().enumerate() {
        let poll_fd = libc::pollfd {
            fd: fd as libc::c_int,
            events: libc::POLLIN,
            revents: 0,
        };
        let address = POLL_FDS + (index * std::mem::size_of::<libc::pollfd>()) as u64;
        assert_eq!(
            write_struct(&mut ProviderMemory(&memory), address, &poll_fd),
            0
        );
    }
    let long = libc::timespec {
        tv_sec: 30,
        tv_nsec: 0,
    };
    assert_eq!(
        write_struct(&mut ProviderMemory(&memory), TIMEOUT, &long),
        0
    );
    let started = std::time::Instant::now();
    let ready = worker.execute(
        &SyscallRequest::new(
            libc::SYS_ppoll as u64,
            [POLL_FDS, fds.len() as u64, TIMEOUT, 0, 0, 0],
        ),
        &memory,
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(15),
        "the ppoll slept to its guest timeout instead of waking: {:?}",
        started.elapsed()
    );
    let revents = (0..fds.len())
        .map(|index| {
            let address = POLL_FDS + (index * std::mem::size_of::<libc::pollfd>()) as u64;
            read_struct::<libc::pollfd>(&memory, address).revents
        })
        .collect();
    (ready, revents)
}

/// Waits until the polling thread has registered its signalfd wait, so the
/// change that follows lands on a live registration rather than on the
/// poll's entry check.
fn sigfd_await_registration(thread: &crate::signal::SharedThreadSignalState) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while thread.lock().signalfd_waiter.is_none() {
        assert!(
            std::time::Instant::now() < deadline,
            "the ppoll never registered a signalfd wait"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

fn sigfd_settle() {
    std::thread::sleep(std::time::Duration::from_millis(200));
}

/// Reads one signalfd record and returns its signal number.
fn sigfd_read_signal(executor: &mut ElfExecutor, fd: i64) -> u32 {
    let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    assert_eq!(
        executor.execute(
            &SyscallRequest::new(libc::SYS_read as u64, [fd as u64, 0x400, 128, 0, 0, 0]),
            &memory,
        ),
        128
    );
    let mut signo = [0u8; 4];
    memory.read(0x400, &mut signo).unwrap();
    u32::from_ne_bytes(signo)
}

/// The reported lost wake: an alias adds a blocked signal to a description
/// a ppoll already waits on, and the signal then goes privately to the
/// polling thread. The keeper shows only the shared queue, so only the
/// waiter's own registration can end the wait, and it must speak for the
/// description rather than for the mask the poll started with. A second
/// signalfd in the same poll stays quiet throughout.
#[test]
fn ppoll_signalfd_alias_add_then_private_send_wakes() {
    let root = TestDir::new();
    let (mut leader, mut worker) = sigfd_leader_and_worker(&root);
    let quiet = sigfd_call(&mut leader, -1, &[libc::SIGHUP]);
    let signal_fd = sigfd_call(&mut leader, -1, &[libc::SIGUSR1]);
    let alias = sigfd_dup(&mut leader, signal_fd);
    assert!(quiet >= 0 && signal_fd >= 0 && alias > signal_fd);
    let polling = worker.state.thread_signals.clone();

    std::thread::scope(|scope| {
        let waiter = scope.spawn(|| sigfd_ppoll(&mut worker, &[quiet, signal_fd]));
        sigfd_await_registration(&polling);
        assert_eq!(
            sigfd_call(&mut leader, alias, &[libc::SIGUSR1, libc::SIGUSR2]),
            alias
        );
        sigfd_tkill(&mut leader, 7, libc::SIGUSR2);
        let (ready, revents) = waiter.join().unwrap();
        assert_eq!((ready, revents), (1, vec![0, libc::POLLIN]));
    });
    assert_eq!(
        sigfd_read_signal(&mut worker, signal_fd),
        libc::SIGUSR2 as u32
    );
    assert_eq!(worker.state.thread_signals.lock().signalfd_waiter, None);
}

/// The signal is already pending for the polling thread alone when the
/// alias adds it, so no send follows the change to wake anyone: the mask
/// change itself has to reach the waiters of that description.
#[test]
fn ppoll_signalfd_alias_add_of_preexisting_private_pending_wakes() {
    let root = TestDir::new();
    let (mut leader, mut worker) = sigfd_leader_and_worker(&root);
    let signal_fd = sigfd_call(&mut leader, -1, &[libc::SIGUSR1]);
    let alias = sigfd_dup(&mut leader, signal_fd);
    sigfd_tkill(&mut leader, 7, libc::SIGUSR2);
    let polling = worker.state.thread_signals.clone();

    std::thread::scope(|scope| {
        let waiter = scope.spawn(|| sigfd_ppoll(&mut worker, &[signal_fd]));
        sigfd_await_registration(&polling);
        // The pending signal is in no mask yet, which is why the poll waits.
        assert!(!waiter.is_finished());
        assert_eq!(
            sigfd_call(&mut leader, alias, &[libc::SIGUSR1, libc::SIGUSR2]),
            alias
        );
        let (ready, revents) = waiter.join().unwrap();
        assert_eq!((ready, revents), (1, vec![libc::POLLIN]));
    });
    assert_eq!(
        sigfd_read_signal(&mut worker, signal_fd),
        libc::SIGUSR2 as u32
    );
}

/// Removing a signal through an alias takes it out of the waiting poll:
/// the removed signal arriving privately neither ends the wait nor ends
/// the call with nothing ready, and the poll goes on to report a signal
/// the mask kept. Changing a description the poll does not wait on leaves
/// its registration itself untouched, so mask changes wake the waiters of
/// the changed description, not every poll in the process.
#[test]
fn ppoll_signalfd_alias_remove_keeps_waiting_for_what_is_left() {
    let root = TestDir::new();
    let (mut leader, mut worker) = sigfd_leader_and_worker(&root);
    let other = sigfd_call(&mut leader, -1, &[libc::SIGHUP]);
    let signal_fd = sigfd_call(&mut leader, -1, &[libc::SIGUSR1, libc::SIGUSR2]);
    let alias = sigfd_dup(&mut leader, signal_fd);
    let polling = worker.state.thread_signals.clone();

    std::thread::scope(|scope| {
        let waiter = scope.spawn(|| sigfd_ppoll(&mut worker, &[signal_fd]));
        sigfd_await_registration(&polling);
        let registered = polling.lock().signalfd_waiter.clone();
        assert!(registered.is_some());
        assert_eq!(sigfd_call(&mut leader, other, &[libc::SIGUSR2]), other);
        sigfd_settle();
        assert_eq!(
            polling.lock().signalfd_waiter,
            registered,
            "a description the poll does not wait on woke it"
        );
        assert!(!waiter.is_finished());

        assert_eq!(sigfd_call(&mut leader, alias, &[libc::SIGUSR1]), alias);
        sigfd_tkill(&mut leader, 7, libc::SIGUSR2);
        sigfd_settle();
        assert!(
            !waiter.is_finished(),
            "the removed signal ended the poll instead of leaving it waiting"
        );
        sigfd_tkill(&mut leader, 7, libc::SIGUSR1);
        let (ready, revents) = waiter.join().unwrap();
        assert_eq!((ready, revents), (1, vec![libc::POLLIN]));
    });
    // The kept signal is the one the signalfd hands out; the removed one
    // stays pending for the thread, outside this description.
    assert_eq!(
        sigfd_read_signal(&mut worker, signal_fd),
        libc::SIGUSR1 as u32
    );
    let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    assert_eq!(
        worker.execute(
            &SyscallRequest::new(
                libc::SYS_read as u64,
                [signal_fd as u64, 0x400, 128, 0, 0, 0]
            ),
            &memory,
        ),
        negative_errno(libc::EAGAIN)
    );
}

/// The alias change and the private send race each other, round after
/// round. Whichever order the two land in, the poll has to report the
/// signal: a send that goes first leaves it pending for the change to
/// publish, and a change that goes first leaves the sender a registration
/// that covers it.
#[test]
fn ppoll_signalfd_concurrent_alias_add_and_private_send_always_wakes() {
    let root = TestDir::new();
    let (mut leader, mut worker) = sigfd_leader_and_worker(&root);
    let mut peer = leader.thread_child(8).unwrap();
    let signal_fd = sigfd_call(&mut leader, -1, &[libc::SIGUSR1]);
    let aliases = [
        sigfd_dup(&mut leader, signal_fd),
        sigfd_dup(&mut leader, signal_fd),
    ];
    let polling = worker.state.thread_signals.clone();

    for round in 0..20 {
        let alias = aliases[round % aliases.len()];
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let waiter = scope.spawn(|| sigfd_ppoll(&mut worker, &[signal_fd]));
            sigfd_await_registration(&polling);
            let changer = scope.spawn(|| {
                barrier.wait();
                sigfd_call(&mut leader, alias, &[libc::SIGUSR1, libc::SIGUSR2])
            });
            let sender = scope.spawn(|| {
                barrier.wait();
                sigfd_tkill(&mut peer, 7, libc::SIGUSR2);
            });
            assert_eq!(changer.join().unwrap(), alias, "round {round}");
            sender.join().unwrap();
            let (ready, revents) = waiter.join().unwrap();
            assert_eq!((ready, revents), (1, vec![libc::POLLIN]), "round {round}");
        });
        assert_eq!(
            sigfd_read_signal(&mut worker, signal_fd),
            libc::SIGUSR2 as u32,
            "round {round}"
        );
        assert_eq!(sigfd_call(&mut leader, alias, &[libc::SIGUSR1]), alias);
    }
}
