/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

// pidfds for guest processes (`executor/pidfd.rs`) and the shadow sockets that
// show their readiness (`pidfd_shadow.rs`): Linux's answers from kernel/pid.c,
// kernel/fork.c, kernel/exit.c, fs/pidfs.c and fs/eventpoll.c; the shadow's
// privacy: it is never a guest descriptor, and every alias of the pidfd shares
// it; and its lifetime, the pidfd's open file description's: it closes with
// the pidfd's last descriptor, whatever another thread of the process is
// doing, and a call that found the pidfd keeps it until the call ends.

const PIDFD_TEST_MEMORY: usize = 4 * PAGE_SIZE as usize;
const PIDFD_TEST_POLL: u64 = 0x100;
const PIDFD_TEST_INFO: u64 = 0x200;
const PIDFD_TEST_STAT: u64 = 0x400;
const PIDFD_TEST_EVENT: u64 = 0x600;
const PIDFD_TEST_EVENTS: u64 = 0x700;
const PIDFD_TEST_PAIR: u64 = 0x800;
const PIDFD_TEST_MESSAGE: u64 = 0x900;
const PIDFD_TEST_IOV: u64 = 0xa00;
const PIDFD_TEST_CONTROL: u64 = 0xb00;
const PIDFD_TEST_BYTE: u64 = 0xc00;
const PIDFD_TEST_STATX: u64 = 0xd00;
const PIDFD_TEST_EMPTY_PATH: u64 = 0xf00;
/// Every event a pidfd reports, and every other event poll can be asked for,
/// which a pidfd never reports; its shadow socket would report `POLLOUT`,
/// `POLLWRNORM` and, once hung up, `POLLRDHUP`.
const PIDFD_TEST_EVENTS_ASKED: libc::c_short = libc::POLLIN
    | libc::POLLRDNORM
    | libc::POLLRDBAND
    | libc::POLLPRI
    | libc::POLLOUT
    | libc::POLLWRNORM
    | libc::POLLWRBAND
    | libc::POLLRDHUP;
const PIDFD_TEST_EXITED: libc::c_short = libc::POLLIN | libc::POLLRDNORM;
const PIDFD_TEST_REAPED: libc::c_short = libc::POLLIN | libc::POLLRDNORM | libc::POLLHUP;

fn pidfd_test_memory() -> GuestMemory {
    let memory = GuestMemory::new(0, PIDFD_TEST_MEMORY).unwrap();
    memory
        .map_user_permissions(0, PIDFD_TEST_MEMORY as u64, true, true)
        .unwrap();
    memory.enable_user_access();
    memory
}

/// A process with a live child process `child_pid`.
fn pidfd_test_family(root: &TestDir, child_pid: i32) -> (ElfExecutor, ElfExecutor) {
    let parent = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
    let child = parent.fork_child(child_pid, false, false).unwrap();
    (parent, child)
}

fn pidfd_test_call(
    executor: &mut ElfExecutor,
    memory: &GuestMemory,
    number: libc::c_long,
    args: [u64; 6],
) -> i64 {
    executor.execute(&SyscallRequest::new(number as u64, args), memory)
}

fn pidfd_test_open(executor: &mut ElfExecutor, memory: &GuestMemory, pid: i64, flags: u64) -> i64 {
    pidfd_test_call(
        executor,
        memory,
        libc::SYS_pidfd_open,
        [pid as u64, flags, 0, 0, 0, 0],
    )
}

/// The events a zero-timeout poll of `fd` reports, asked for
/// `PIDFD_TEST_EVENTS_ASKED`.
fn pidfd_test_poll(executor: &mut ElfExecutor, memory: &GuestMemory, fd: i64) -> libc::c_short {
    let poll_fd = libc::pollfd {
        fd: fd as libc::c_int,
        events: PIDFD_TEST_EVENTS_ASKED,
        revents: 0,
    };
    assert_eq!(
        write_struct(&ProviderMemory(memory), PIDFD_TEST_POLL, &poll_fd),
        0
    );
    let ready = pidfd_test_call(
        executor,
        memory,
        libc::SYS_poll,
        [PIDFD_TEST_POLL, 1, 0, 0, 0, 0],
    );
    let polled: libc::pollfd = read_struct(memory, PIDFD_TEST_POLL);
    assert_eq!(ready, i64::from(polled.revents != 0), "poll of {fd}");
    polled.revents
}

/// Ends `child`, its process's only task, with status 7, and publishes the
/// exit to its parent, which can then wait for it.
fn pidfd_test_exit(parent: &mut ElfExecutor, child: &mut ElfExecutor) {
    let identity = child.signal_task_identity().unwrap().process;
    child.retire_current_thread(reverie::ExitStatus::Exited(7), false);
    parent
        .record_child_completion(
            identity,
            ChildCompletion::Waitable(reverie::ExitStatus::Exited(7)),
        )
        .unwrap();
}

fn pidfd_test_set_sigchld(
    parent: &mut ElfExecutor,
    memory: &GuestMemory,
    handler: u64,
    flags: u64,
) {
    memory
        .write_raw(PIDFD_TEST_INFO, &custom_action_with_flags(handler, flags))
        .unwrap();
    assert_eq!(
        pidfd_test_call(
            parent,
            memory,
            libc::SYS_rt_sigaction,
            [
                libc::SIGCHLD as u64,
                PIDFD_TEST_INFO,
                0,
                KERNEL_SIGSET_SIZE as u64,
                0,
                0,
            ],
        ),
        0,
        "the parent installs its SIGCHLD disposition"
    );
}

/// Ends `child` with status 7 and publishes the nonwaitable completion
/// its parent's installed SIGCHLD disposition chose (an autoreap).
fn pidfd_test_exit_autoreaped(parent: &mut ElfExecutor, child: &mut ElfExecutor) {
    let identity = child.signal_task_identity().unwrap().process;
    child.retire_current_thread(reverie::ExitStatus::Exited(7), false);
    parent
        .record_child_completion(
            identity,
            ChildCompletion::AutoReaped(reverie::ExitStatus::Exited(7)),
        )
        .unwrap();
}

/// Reaps the exited child `child_pid`.
fn pidfd_test_reap(parent: &mut ElfExecutor, memory: &GuestMemory, child_pid: i32) {
    assert_eq!(
        pidfd_test_call(
            parent,
            memory,
            libc::SYS_waitid,
            [
                libc::P_PID as u64,
                child_pid as u64,
                PIDFD_TEST_INFO,
                libc::WEXITED as u64,
                0,
                0
            ],
        ),
        0
    );
}

/// clock_getres, with a NULL res, of the CPU clock that Linux's
/// MAKE_PROCESS_CPUCLOCK or MAKE_THREAD_CPUCLOCK makes of `pid` and the
/// scheduler clock (include/linux/posix-timers_types.h): 0 when the id names a
/// task, -EINVAL when it names none.
fn cpu_clock_getres(
    executor: &mut ElfExecutor,
    memory: &GuestMemory,
    pid: i32,
    thread: bool,
) -> i64 {
    let id = ((!pid) << 3) | 2 | if thread { 4 } else { 0 };
    pidfd_test_call(
        executor,
        memory,
        libc::SYS_clock_getres,
        [i64::from(id) as u64, 0, 0, 0, 0, 0],
    )
}

/// A CPU clock's id names a task as Linux's pid_for_clock finds it
/// (kernel/time/posix-cpu-timers.c): a process until it is reaped, a group's
/// leader while its group lives, and a thread of the caller's own group while
/// it lives. The same rule pidfd_open uses to find a process.
#[test]
fn clock_getres_cpu_clocks_name_tasks_until_reaped() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    let einval = negative_errno(libc::EINVAL);
    // A live child: its process clock is valid, but its thread clock names a
    // task outside the caller's group.
    assert_eq!(cpu_clock_getres(&mut parent, &memory, 2, false), 0);
    assert_eq!(cpu_clock_getres(&mut parent, &memory, 2, true), einval);
    // Exited and not yet reaped: still valid. Reaped: no longer.
    pidfd_test_exit(&mut parent, &mut child);
    assert_eq!(cpu_clock_getres(&mut parent, &memory, 2, false), 0);
    pidfd_test_reap(&mut parent, &memory, 2);
    assert_eq!(cpu_clock_getres(&mut parent, &memory, 2, false), einval);
    // A leader that exited while a second thread lives: from that thread, the
    // leader's tid as a thread clock and its pid as a process clock are valid.
    let mut thread = parent.thread_child(9).unwrap();
    let _ = parent.retire_current_thread(reverie::ExitStatus::Exited(0), false);
    assert_eq!(cpu_clock_getres(&mut thread, &memory, 1, true), 0);
    assert_eq!(cpu_clock_getres(&mut thread, &memory, 1, false), 0);
    assert_eq!(cpu_clock_getres(&mut thread, &memory, 9, true), 0);
    // A thread's tid that leads no group is not a process.
    assert_eq!(cpu_clock_getres(&mut thread, &memory, 9, false), einval);
}

/// When the root guest is not PID 1, the namespace init it is parented to is
/// synthesized, and pid 1's process clock is valid, as kill(1, 0) finds it.
#[test]
fn clock_getres_process_clock_of_a_synthesized_init_is_valid() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let mut state = test_state(&root.0);
    state.pid = 3;
    state.pgid = 3;
    state.tid = 3;
    state.ppid = 1;
    state.task_lifecycle = Arc::new(std::sync::Mutex::new(
        crate::elf::TaskLifecycleTable::with_root(3, 3, 3, true),
    ));
    let mut executor = ElfExecutor::<GuestMemory>::new(state, false);
    assert_eq!(cpu_clock_getres(&mut executor, &memory, 1, false), 0);
    assert_eq!(cpu_clock_getres(&mut executor, &memory, 3, false), 0);
    assert_eq!(
        cpu_clock_getres(&mut executor, &memory, 2, false),
        negative_errno(libc::EINVAL)
    );
    // A non-NULL res: pid 1's process clock stores the host's resolution for
    // the same clock of pid 0, as every valid CPU clock does.
    const RES: u64 = 0x100;
    memory.write_raw(RES, &[0xa5; 16]).unwrap();
    let result = pidfd_test_call(
        &mut executor,
        &memory,
        libc::SYS_clock_getres,
        [cpu_clock_id(1, 2, false) as u64, RES, 0, 0, 0, 0],
    );
    let mut stored = [0; 16];
    memory.read_raw(RES, &mut stored).unwrap();
    let resolution = (
        i64::from_ne_bytes(stored[..8].try_into().unwrap()),
        i64::from_ne_bytes(stored[8..].try_into().unwrap()),
    );
    assert_eq!(
        (result, Some(resolution)),
        host_clock_getres(cpu_clock_id(0, 2, false))
    );
}

/// The guest descriptors of `executor`'s table.
fn pidfd_test_guest_fds(executor: &ElfExecutor) -> BTreeMap<i32, RawFd> {
    executor
        .state
        .files
        .copies()
        .iter()
        .map(|(&fd, file)| (fd, file.as_raw_fd()))
        .collect()
}

/// The record of `executor`'s guest descriptor `fd`, a pidfd for a guest
/// process, which its table holds.
fn pidfd_test_record(executor: &ElfExecutor, fd: i64) -> Arc<GuestPidfd> {
    executor
        .state
        .guest_pidfd(fd as i32)
        .unwrap()
        .upgrade()
        .expect("the table holds the pidfd's record")
}

/// The (file type, inode) of host descriptor `fd`.
fn pidfd_test_host_identity(fd: RawFd) -> (libc::mode_t, u64) {
    // SAFETY: stat is plain data and fstat fills it.
    let mut stat = unsafe { std::mem::zeroed::<libc::stat>() };
    // SAFETY: fstat of a live descriptor into a stat of this frame.
    assert_eq!(unsafe { libc::fstat(fd, &mut stat) }, 0, "fstat of {fd}");
    (stat.st_mode & libc::S_IFMT, stat.st_ino)
}

/// The shadow socket of a pidfd for another process is the supervisor's
/// alone. Opening the pidfd adds exactly one guest descriptor, the stand-in,
/// which takes the lowest free guest number, as Linux's pidfd_open does,
/// whatever host numbers the shadow took; the next descriptor the guest opens
/// takes the next one. The shadow, which the pidfd holds, and its write end,
/// which the registry holds, are sockets above the standard descriptors and
/// close-on-exec; neither is any guest descriptor's host descriptor or the
/// same socket as one, and a guest call that names the host number of either
/// names the guest's own descriptor of that number or none.
#[test]
fn a_pidfd_shadow_socket_never_enters_the_guest_descriptor_table() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    // The two lowest free guest numbers, found by a pipe that is then closed.
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_pipe2,
            [PIDFD_TEST_PAIR, 0, 0, 0, 0, 0]
        ),
        0
    );
    let mut ends = [0_u8; 8];
    memory.read_raw(PIDFD_TEST_PAIR, &mut ends).unwrap();
    let lowest = [
        i32::from_ne_bytes(ends[..4].try_into().unwrap()),
        i32::from_ne_bytes(ends[4..].try_into().unwrap()),
    ];
    for fd in lowest {
        assert_eq!(
            pidfd_test_call(
                &mut parent,
                &memory,
                libc::SYS_close,
                [fd as u64, 0, 0, 0, 0, 0]
            ),
            0
        );
    }
    let before = pidfd_test_guest_fds(&parent);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    assert_eq!(
        fd,
        i64::from(lowest[0]),
        "pidfd_open takes the lowest free number"
    );
    let after = pidfd_test_guest_fds(&parent);
    let added: Vec<_> = after.keys().filter(|fd| !before.contains_key(fd)).collect();
    assert_eq!(added, [&(fd as i32)], "pidfd_open adds the stand-in alone");
    assert!(before.keys().all(|existing| after.contains_key(existing)));
    let shared: BTreeMap<i32, RawFd> = parent
        .file_table
        .lock()
        .unwrap()
        .files
        .iter()
        .map(|(&fd, file)| (fd, file.as_raw_fd()))
        .collect();
    assert_eq!(
        shared.keys().collect::<Vec<_>>(),
        after.keys().collect::<Vec<_>>(),
        "the shared table holds the guest descriptors and no others"
    );
    // The stand-in reads as Linux names every pidfd.
    assert!(fd_link_target_is(
        after[&(fd as i32)],
        b"anon_inode:[pidfd]"
    ));

    let pidfd = pidfd_test_record(&parent, fd);
    let writers = parent.signal_registry.pidfd_shadow_writers(pidfd.target());
    assert_eq!(writers.len(), 1, "the registry holds the one write end");
    let shadow_fds = [pidfd.readiness_fd(), writers[0].as_raw_fd()];
    let shadows = shadow_fds.map(pidfd_test_host_identity);
    for (&end, identity) in shadow_fds.iter().zip(shadows) {
        assert_eq!(identity.0, libc::S_IFSOCK, "shadow descriptor {end}");
        assert!(end > libc::STDERR_FILENO, "shadow descriptor {end}");
        // SAFETY: F_GETFD of a live descriptor.
        let flags = unsafe { libc::fcntl(end, libc::F_GETFD) };
        assert_eq!(
            flags & libc::FD_CLOEXEC,
            libc::FD_CLOEXEC,
            "shadow descriptor {end}"
        );
    }
    for (&guest, &host) in after.iter().chain(&shared) {
        assert!(
            !shadow_fds.contains(&host),
            "guest descriptor {guest} is a shadow descriptor"
        );
        assert!(
            !shadows.contains(&pidfd_test_host_identity(host)),
            "guest descriptor {guest} is a shadow socket"
        );
    }

    let next = pidfd_test_call(
        &mut parent,
        &memory,
        libc::SYS_dup,
        [fd as u64, 0, 0, 0, 0, 0],
    );
    assert_eq!(
        next,
        i64::from(lowest[1]),
        "the next descriptor takes the next number"
    );
    for end in shadow_fds {
        let named = pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_fstat,
            [end as u64, PIDFD_TEST_STAT, 0, 0, 0, 0],
        );
        if named == 0 {
            let stat: libc::stat = read_struct(&memory, PIDFD_TEST_STAT);
            assert!(
                !shadows.contains(&(stat.st_mode & libc::S_IFMT, stat.st_ino)),
                "guest descriptor {end} reached a shadow socket"
            );
        } else {
            assert_eq!(named, negative_errno(libc::EBADF), "guest fstat of {end}");
        }
    }
}

/// Every alias of a pidfd, from dup, dup2, dup3, F_DUPFD and fork, shares one
/// record and one shadow socket, so every alias in every process reports the
/// process's exit and its reaping, and closing one leaves the others
/// reporting. Two aliases go into one epoll set, as on Linux, where each
/// descriptor number is a registration of its own.
#[test]
fn dup_and_fork_of_a_pidfd_keep_one_shadow_socket() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    assert!(fd >= 0);
    let dup = pidfd_test_call(
        &mut parent,
        &memory,
        libc::SYS_dup,
        [fd as u64, 0, 0, 0, 0, 0],
    );
    let dup2 = pidfd_test_call(
        &mut parent,
        &memory,
        libc::SYS_dup2,
        [fd as u64, 20, 0, 0, 0, 0],
    );
    let dup3 = pidfd_test_call(
        &mut parent,
        &memory,
        libc::SYS_dup3,
        [fd as u64, 21, libc::O_CLOEXEC as u64, 0, 0, 0],
    );
    let dupfd = pidfd_test_call(
        &mut parent,
        &memory,
        libc::SYS_fcntl,
        [fd as u64, libc::F_DUPFD as u64, 30, 0, 0, 0],
    );
    assert_eq!((dup2, dup3), (20, 21));
    assert!(dup >= 0 && dupfd >= 30);
    let aliases = [fd, dup, dup2, dup3, dupfd];
    let record = pidfd_test_record(&parent, fd);
    for alias in aliases {
        assert!(
            Arc::ptr_eq(&pidfd_test_record(&parent, alias), &record),
            "alias {alias}"
        );
    }
    // A second child, forked after the pidfd was opened, holds it too.
    let mut sibling = parent.fork_child(3, false, false).unwrap();
    for alias in aliases {
        assert!(
            Arc::ptr_eq(&pidfd_test_record(&sibling, alias), &record),
            "forked alias {alias}"
        );
    }

    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert!(epoll >= 0);
    for (data, alias) in [(11_u64, fd), (12, dup)] {
        let event = libc::epoll_event {
            events: libc::EPOLLIN as u32,
            u64: data,
        };
        assert_eq!(
            write_struct(&ProviderMemory(&memory), PIDFD_TEST_EVENT, &event),
            0
        );
        assert_eq!(
            pidfd_test_call(
                &mut parent,
                &memory,
                libc::SYS_epoll_ctl,
                [
                    epoll as u64,
                    libc::EPOLL_CTL_ADD as u64,
                    alias as u64,
                    PIDFD_TEST_EVENT,
                    0,
                    0
                ],
            ),
            0,
            "epoll_ctl ADD of alias {alias}"
        );
    }
    let epoll_wait = |parent: &mut ElfExecutor| {
        let ready = pidfd_test_call(
            parent,
            &memory,
            libc::SYS_epoll_wait,
            [epoll as u64, PIDFD_TEST_EVENTS, 4, 0, 0, 0],
        );
        (0..ready.max(0) as u64)
            .map(|index| {
                let event: libc::epoll_event = read_struct(
                    &memory,
                    PIDFD_TEST_EVENTS + index * std::mem::size_of::<libc::epoll_event>() as u64,
                );
                (event.u64, event.events)
            })
            .collect::<BTreeMap<_, _>>()
    };

    for alias in aliases {
        assert_eq!(
            pidfd_test_poll(&mut parent, &memory, alias),
            0,
            "alias {alias}"
        );
        assert_eq!(pidfd_test_poll(&mut sibling, &memory, alias), 0);
    }
    assert!(epoll_wait(&mut parent).is_empty());

    pidfd_test_exit(&mut parent, &mut child);
    for alias in aliases {
        assert_eq!(
            pidfd_test_poll(&mut parent, &memory, alias),
            PIDFD_TEST_EXITED,
            "alias {alias} after the exit"
        );
        assert_eq!(
            pidfd_test_poll(&mut sibling, &memory, alias),
            PIDFD_TEST_EXITED,
            "forked alias {alias} after the exit"
        );
    }
    let exited = libc::EPOLLIN as u32;
    assert_eq!(
        epoll_wait(&mut parent),
        BTreeMap::from([(11, exited), (12, exited)])
    );

    // Closing one alias leaves every other one reporting.
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_close,
            [dup as u64, 0, 0, 0, 0, 0]
        ),
        0
    );
    pidfd_test_reap(&mut parent, &memory, 2);
    for alias in [fd, dup2, dup3, dupfd] {
        assert_eq!(
            pidfd_test_poll(&mut parent, &memory, alias),
            PIDFD_TEST_REAPED,
            "alias {alias} after the reap"
        );
    }
    assert_eq!(
        pidfd_test_poll(&mut sibling, &memory, dup),
        PIDFD_TEST_REAPED
    );
    // The closed alias's registration stays as long as the pidfd does, as
    // Linux keeps it until the open file description is released.
    let reaped = (libc::EPOLLIN | libc::EPOLLHUP) as u32;
    assert_eq!(
        epoll_wait(&mut parent),
        BTreeMap::from([(11, reaped), (12, reaped)])
    );
}

/// The shadow socket closes with the pidfd's last descriptor, in whichever
/// process that is, and only then; so do the descriptors that stand for the
/// pidfd in an epoll set. The registry then drops the write end.
#[test]
fn closing_the_last_descriptor_of_a_pidfd_closes_its_shadow_socket() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    assert!(fd >= 0);
    let record = pidfd_test_record(&parent, fd);
    let target = record.target();
    let shadow = record.shadow();
    drop(record);
    let dup = pidfd_test_call(
        &mut parent,
        &memory,
        libc::SYS_dup,
        [fd as u64, 0, 0, 0, 0, 0],
    );
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    let event = libc::epoll_event {
        events: libc::EPOLLIN as u32,
        u64: 1,
    };
    assert_eq!(
        write_struct(&ProviderMemory(&memory), PIDFD_TEST_EVENT, &event),
        0
    );
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_epoll_ctl,
            [
                epoll as u64,
                libc::EPOLL_CTL_ADD as u64,
                dup as u64,
                PIDFD_TEST_EVENT,
                0,
                0
            ],
        ),
        0
    );
    let mut sibling = parent.fork_child(3, false, false).unwrap();
    let close = |executor: &mut ElfExecutor, fd: i64| {
        assert_eq!(
            pidfd_test_call(
                executor,
                &memory,
                libc::SYS_close,
                [fd as u64, 0, 0, 0, 0, 0]
            ),
            0
        );
    };

    close(&mut parent, fd);
    assert!(shadow.upgrade().is_some(), "the dup still holds the shadow");
    close(&mut parent, dup);
    assert!(
        shadow.upgrade().is_some(),
        "the forked child still holds the shadow"
    );
    close(&mut sibling, fd);
    assert!(
        shadow.upgrade().is_some(),
        "the forked child's dup still holds the shadow"
    );
    close(&mut sibling, dup);
    assert!(
        shadow.upgrade().is_none(),
        "the pidfd's last descriptor closed its shadow socket"
    );
    // The epoll set no longer reports the pidfd.
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_epoll_wait,
            [epoll as u64, PIDFD_TEST_EVENTS, 4, 0, 0, 0],
        ),
        0
    );
    parent.signal_registry.sync_pidfd_shadows();
    assert_eq!(parent.signal_registry.pidfd_shadow_writers(target).len(), 0);
}

/// `pidfd_open` names processes as Linux's does (kernel/pid.c and
/// kernel/fork.c in v6.17): EINVAL for a pid of 0 or less, ENOENT for a
/// thread that leads no thread group, ESRCH for a pid no process has,
/// including a reaped child's. An exited child that has not been reaped gets
/// a pidfd, readable at once.
#[test]
fn pidfd_open_names_another_process_as_linux_does() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    let _thread = parent.thread_child(9).unwrap();
    for (pid, flags, expected) in [
        (0, 0, negative_errno(libc::EINVAL)),
        (-1, 0, negative_errno(libc::EINVAL)),
        (2, 0x100, negative_errno(libc::EINVAL)),
        (9, 0, negative_errno(libc::ENOENT)),
        (99, 0, negative_errno(libc::ESRCH)),
    ] {
        assert_eq!(
            pidfd_test_open(&mut parent, &memory, pid, flags),
            expected,
            "pidfd_open({pid}, {flags:#x})"
        );
    }
    pidfd_test_exit(&mut parent, &mut child);
    let zombie = pidfd_test_open(&mut parent, &memory, 2, libc::O_NONBLOCK as u64);
    assert!(zombie >= 0, "pidfd_open of an unreaped child: {zombie}");
    assert_eq!(
        pidfd_test_poll(&mut parent, &memory, zombie),
        PIDFD_TEST_EXITED
    );
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_fcntl,
            [zombie as u64, libc::F_GETFL as u64, 0, 0, 0, 0],
        ),
        i64::from(libc::O_RDWR | libc::O_NONBLOCK)
    );
    pidfd_test_reap(&mut parent, &memory, 2);
    assert_eq!(
        pidfd_test_poll(&mut parent, &memory, zombie),
        PIDFD_TEST_REAPED
    );
    assert_eq!(
        pidfd_test_open(&mut parent, &memory, 2, 0),
        negative_errno(libc::ESRCH)
    );
}

/// `pidfd_getfd` duplicates a descriptor from the pidfd's process into the
/// caller, sharing the open file description, with `FD_CLOEXEC` set (kernel
/// `pidfd_getfd`, kernel/pid.c): flags are refused first, then a descriptor
/// that is not a pidfd, then a target descriptor the target does not hold.
#[test]
fn pidfd_getfd_duplicates_a_child_descriptor() {
    use std::os::fd::FromRawFd as _;
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let mut parent = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
    let mut ends = [0; 2];
    // SAFETY: pipe writes two owned descriptors into `ends`.
    assert_eq!(unsafe { libc::pipe(ends.as_mut_ptr()) }, 0);
    // SAFETY: both descriptors were just created by pipe and are unowned.
    let (read_end, mut write_end) = unsafe {
        (
            std::fs::File::from_raw_fd(ends[0]),
            std::fs::File::from_raw_fd(ends[1]),
        )
    };
    use std::io::Write as _;
    write_end.write_all(b"x").unwrap();
    parent
        .file_table
        .lock()
        .unwrap()
        .files
        .insert(20, read_end.try_clone().unwrap());
    assert!(parent.state.insert_file(20, read_end).is_empty());
    let _child = parent.fork_child(2, false, false).unwrap();
    // The parent closes its own descriptor 20: what `pidfd_getfd` then
    // duplicates can only come from the child's table, not the caller's.
    assert_eq!(
        pidfd_test_call(&mut parent, &memory, libc::SYS_close, [20, 0, 0, 0, 0, 0]),
        0
    );
    let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
    assert!(pidfd >= 0, "pidfd_open of the child: {pidfd}");
    let getfd = |parent: &mut ElfExecutor, pidfd: i64, target: i64, flags: u64| {
        pidfd_test_call(
            parent,
            &memory,
            libc::SYS_pidfd_getfd,
            [pidfd as u64, target as u64, flags, 0, 0, 0],
        )
    };
    assert_eq!(
        getfd(&mut parent, pidfd, 20, 1),
        negative_errno(libc::EINVAL)
    );
    assert_eq!(getfd(&mut parent, 999, 20, 0), negative_errno(libc::EBADF));
    assert_eq!(
        getfd(&mut parent, pidfd, 666, 0),
        negative_errno(libc::EBADF)
    );
    let stolen = getfd(&mut parent, pidfd, 20, 0);
    assert!(stolen >= 0, "pidfd_getfd of the child's pipe: {stolen}");
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_fcntl,
            [stolen as u64, libc::F_GETFD as u64, 0, 0, 0, 0],
        ),
        i64::from(libc::FD_CLOEXEC)
    );
    let host = pidfd_test_guest_fds(&parent)[&(stolen as i32)];
    let mut byte = [0; 1];
    // SAFETY: `host` is the parent's open duplicate of the child's pipe.
    assert_eq!(unsafe { libc::read(host, byte.as_mut_ptr().cast(), 1) }, 1);
    assert_eq!(byte, *b"x");
}

fn pidfd_test_getfd(
    parent: &mut ElfExecutor,
    memory: &GuestMemory,
    pidfd: i64,
    target: i64,
) -> i64 {
    pidfd_test_call(
        parent,
        memory,
        libc::SYS_pidfd_getfd,
        [pidfd as u64, target as u64, 0, 0, 0, 0],
    )
}

/// The descriptor duplicated is the target's, even where the caller
/// holds a different description at the same number: a descriptor only
/// in the child's table, at a number the parent uses for another pipe.
#[test]
fn pidfd_getfd_reads_the_target_table_not_the_callers() {
    use std::io::Write as _;
    use std::os::fd::FromRawFd as _;
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, child) = pidfd_test_family(&root, 2);
    let mut ends = [0; 2];
    // SAFETY: pipe writes two owned descriptors into `ends`.
    assert_eq!(unsafe { libc::pipe(ends.as_mut_ptr()) }, 0);
    // SAFETY: both descriptors were just created by pipe and are unowned.
    let (child_read, mut child_write) = unsafe {
        (
            std::fs::File::from_raw_fd(ends[0]),
            std::fs::File::from_raw_fd(ends[1]),
        )
    };
    child_write.write_all(b"c").unwrap();
    drop(child_write);
    let mut child = child;
    assert!(child.state.insert_file(42, child_read).is_empty());
    child
        .file_table
        .lock()
        .unwrap()
        .update_from_elf(&child.state)
        .unwrap();
    // The parent's own 42 is a different pipe, holding "p".
    let mut parent_ends = [0; 2];
    // SAFETY: pipe writes two owned descriptors into `parent_ends`.
    assert_eq!(unsafe { libc::pipe(parent_ends.as_mut_ptr()) }, 0);
    // SAFETY: both descriptors were just created by pipe and are unowned.
    let (parent_read, mut parent_write) = unsafe {
        (
            std::fs::File::from_raw_fd(parent_ends[0]),
            std::fs::File::from_raw_fd(parent_ends[1]),
        )
    };
    parent_write.write_all(b"p").unwrap();
    drop(parent_write);
    assert!(parent.state.insert_file(42, parent_read).is_empty());

    let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let stolen = pidfd_test_getfd(&mut parent, &memory, pidfd, 42);
    assert!(stolen >= 0, "pidfd_getfd of the child's 42: {stolen}");
    let host = pidfd_test_guest_fds(&parent)[&(stolen as i32)];
    let mut byte = [0; 1];
    // SAFETY: `host` is the parent's duplicate of the child's pipe.
    assert_eq!(unsafe { libc::read(host, byte.as_mut_ptr().cast(), 1) }, 1);
    assert_eq!(byte, *b"c", "the target's description, not the caller's");
}

/// `pidfd_getfd` access: a nondumpable child is `EPERM` once the caller
/// drops effective `CAP_SYS_PTRACE`, and is served again with it
/// (executor.rs's robust-list pattern, through the shared predicate).
#[test]
fn pidfd_getfd_refuses_a_nondumpable_child_without_cap_sys_ptrace() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    assert_eq!(
        prctl(
            &mut child.state,
            &[libc::PR_SET_DUMPABLE as u64, 0, 0, 0, 0, 0],
        ),
        0
    );
    let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
    parent.state.credentials.capability_effective &= !(1_u64 << CAP_SYS_PTRACE);
    assert_eq!(
        pidfd_test_getfd(&mut parent, &memory, pidfd, 42),
        negative_errno(libc::EPERM)
    );
    parent.state.credentials.capability_effective |= 1_u64 << CAP_SYS_PTRACE;
    // With the capability the access check passes; the child holds no
    // 42, so the answer is the descriptor check's `EBADF`.
    assert_eq!(
        pidfd_test_getfd(&mut parent, &memory, pidfd, 42),
        negative_errno(libc::EBADF)
    );
    // REALCREDS subset: a dumpable child whose permitted set the
    // caller no longer covers is `EPERM` without effective
    // `CAP_SYS_PTRACE`, even with matching ids.
    assert_eq!(
        prctl(
            &mut child.state,
            &[libc::PR_SET_DUMPABLE as u64, 1, 0, 0, 0, 0],
        ),
        0
    );
    parent.state.credentials.capability_effective &= !(1_u64 << CAP_SYS_PTRACE);
    parent.state.credentials.capability_permitted &= !(1_u64 << CAP_SYS_PTRACE);
    assert_eq!(
        pidfd_test_getfd(&mut parent, &memory, pidfd, 42),
        negative_errno(libc::EPERM)
    );
}

/// The REALCREDS permitted-subset half of the shared predicate
/// (security/commoncap.c v6.17:173-182): with ids that do not match, a
/// target whose permitted set is not covered by the caller's is refused
/// even when it is dumpable.
#[test]
fn pidfd_ptrace_access_requires_the_permitted_subset() {
    let full = crate::credentials::capability_mask();
    // Same process always.
    assert!(pidfd_ptrace_access_allowed(true, false, false, 0, 0, full));
    // Dumpable alone never grants access.
    assert!(!pidfd_ptrace_access_allowed(false, true, false, 0, 0, 0));
    // Ids match + dumpable, with the target's permitted set covered.
    assert!(pidfd_ptrace_access_allowed(
        false, true, true, 0, full, full
    ));
    // Ids match and dumpable, but the caller dropped a permitted
    // capability the target retains: the subset gate refuses.
    assert!(!pidfd_ptrace_access_allowed(
        false,
        true,
        true,
        0,
        full & !(1_u64 << CAP_SYS_PTRACE),
        full
    ));
    // No id match and no capability: refused whatever the subsets are.
    assert!(!pidfd_ptrace_access_allowed(
        false, true, false, 0, full, full
    ));
    // Effective CAP_SYS_PTRACE substitutes for both halves.
    assert!(pidfd_ptrace_access_allowed(
        false,
        false,
        false,
        1_u64 << CAP_SYS_PTRACE,
        0,
        full
    ));
}

/// An exited child is `ESRCH`, before and after it is reaped (kernel
/// `pidfd_getfd`, kernel/pid.c v6.17:857-858, 872-874), never `EBADF`.
#[test]
fn pidfd_getfd_of_an_exited_child_is_esrch() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
    pidfd_test_exit(&mut parent, &mut child);
    assert_eq!(
        pidfd_test_getfd(&mut parent, &memory, pidfd, 3),
        negative_errno(libc::ESRCH)
    );
    pidfd_test_reap(&mut parent, &memory, 2);
    assert_eq!(
        pidfd_test_getfd(&mut parent, &memory, pidfd, 3),
        negative_errno(libc::ESRCH)
    );
}

/// The self branch is the dup path: a pidfd for the caller's own
/// process duplicates, and an inherited standard descriptor outside the
/// files map (fd 1) duplicates too.
#[test]
fn pidfd_getfd_of_the_callers_own_process_and_standard_descriptor() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let mut parent = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
    let own_pid = parent.state.pid;
    let pidfd = pidfd_test_open(&mut parent, &memory, i64::from(own_pid), 0);
    assert!(pidfd >= 0, "pidfd_open of the caller itself: {pidfd}");
    let duplicate = pidfd_test_getfd(&mut parent, &memory, pidfd, 1);
    assert!(
        duplicate >= 0,
        "pidfd_getfd of the caller's inherited stdout: {duplicate}"
    );
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_fcntl,
            [duplicate as u64, libc::F_GETFD as u64, 0, 0, 0, 0],
        ),
        i64::from(libc::FD_CLOEXEC)
    );
}

/// A duplicated guest pidfd keeps its record: polling the duplicate
/// reports the target's exit, as polling the original does.
#[test]
fn pidfd_getfd_duplicate_of_a_pidfd_keeps_its_record() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let own_pid = parent.state.pid;
    let self_pidfd = pidfd_test_open(&mut parent, &memory, i64::from(own_pid), 0);
    let duplicate = pidfd_test_getfd(&mut parent, &memory, self_pidfd, pidfd);
    assert!(duplicate >= 0, "pidfd_getfd of a guest pidfd: {duplicate}");
    assert_eq!(
        pidfd_test_poll(&mut parent, &memory, duplicate),
        0,
        "the duplicate is not ready before the target exits"
    );
    pidfd_test_exit(&mut parent, &mut child);
    assert_eq!(
        pidfd_test_poll(&mut parent, &memory, duplicate),
        PIDFD_TEST_EXITED,
        "the duplicate's record reports the target's exit"
    );
}

/// A duplicated synthetic `/proc` descriptor keeps its description:
/// a read of the duplicate renders the seq content and reports the
/// stable synthetic inode, not the empty backing memfd's.
#[test]
fn pidfd_getfd_duplicate_of_a_synthetic_proc_file_renders_its_content() {
    const PATH: u64 = 0xe80;
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    memory.write_raw(PATH, b"/proc/self/status\0").unwrap();
    let status = pidfd_test_call(
        &mut child,
        &memory,
        libc::SYS_openat,
        [libc::AT_FDCWD as u64, PATH, libc::O_RDONLY as u64, 0, 0, 0],
    );
    assert!(status >= 0, "child opens /proc/self/status: {status}");
    let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let duplicate = pidfd_test_getfd(&mut parent, &memory, pidfd, status);
    assert!(duplicate >= 0, "pidfd_getfd of the proc file: {duplicate}");
    let read = pidfd_test_call(
        &mut parent,
        &memory,
        libc::SYS_read,
        [duplicate as u64, PIDFD_TEST_BYTE, 64, 0, 0, 0],
    );
    assert!(read > 0, "the duplicate renders content, not EOF: {read}");
    // The stable synthetic inode survives: the duplicate carries the
    // child's synthetic proc inode, not the backing memfd's.
    assert_eq!(
        parent.state.proc_inode(duplicate as i32),
        child.state.proc_inode(status as i32),
        "the duplicate carries the source's synthetic proc inode"
    );
    assert!(
        child.state.proc_inode(status as i32).is_some(),
        "the child's descriptor has a synthetic proc inode to carry"
    );
}

/// A virtual signalfd in another process is refused by name: its
/// duplicate would be the private backing eventfd, writable as a plain
/// eventfd, which no guest may get.
#[test]
fn pidfd_getfd_of_a_virtual_signalfd_is_refused_by_name() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    memory
        .write_raw(PIDFD_TEST_BYTE, &0_u64.to_ne_bytes())
        .unwrap();
    let signalfd = pidfd_test_call(
        &mut child,
        &memory,
        libc::SYS_signalfd4,
        [u64::MAX, PIDFD_TEST_BYTE, 8, 0, 0, 0],
    );
    assert!(signalfd >= 0, "child creates a signalfd: {signalfd}");
    let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
    assert_eq!(
        pidfd_test_getfd(&mut parent, &memory, pidfd, signalfd),
        negative_errno(libc::ENOSYS)
    );
    assert!(
        parent.take_unsupported_refusal().is_some(),
        "the refusal is named, not a bare errno"
    );
}

/// An ordinary eventfd in another process duplicates like any other
/// descriptor, sharing its counter, though it carries a native poll
/// binding; only an epoll is refused by name.
#[test]
fn pidfd_getfd_duplicates_a_child_eventfd_and_refuses_an_epoll() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    let eventfd = pidfd_test_call(&mut child, &memory, libc::SYS_eventfd2, [7, 0, 0, 0, 0, 0]);
    assert!(eventfd >= 0, "child creates an eventfd: {eventfd}");
    let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let duplicate = pidfd_test_getfd(&mut parent, &memory, pidfd, eventfd);
    assert!(
        duplicate >= 0,
        "pidfd_getfd of the child's eventfd: {duplicate}"
    );
    let host = pidfd_test_guest_fds(&parent)[&(duplicate as i32)];
    let mut count = [0; 8];
    // SAFETY: `host` is the parent's duplicate of the child's eventfd.
    assert_eq!(unsafe { libc::read(host, count.as_mut_ptr().cast(), 8) }, 8);
    assert_eq!(u64::from_ne_bytes(count), 7, "the counter is shared");
    let epoll = pidfd_test_call(&mut child, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert!(epoll >= 0, "child creates an epoll: {epoll}");
    assert_eq!(
        pidfd_test_getfd(&mut parent, &memory, pidfd, epoll),
        negative_errno(libc::ENOSYS)
    );
    assert!(
        parent.take_unsupported_refusal().is_some(),
        "the epoll refusal is named"
    );
}

/// A `pidfd_getfd` that captures a child's eventfd and then finds no
/// guest descriptor for it exported nothing, so the source keeps its
/// native poll admission. The captured hook lowers this process's
/// soft `RLIMIT_NOFILE` to the lowest free guest number between the
/// capture and the installation, which makes the installation itself
/// answer EMFILE after the host duplicate already exists --- exactly
/// the window where marking provenance at capture stripped the
/// source. Restoring the limit and repeating the call proves the
/// successful half in the same fixture: the source is still unescaped
/// in the captured window, and escaped once the duplicate is
/// published, before the caller can return and write through it.
/// The limit is process-wide, so the case runs in its own process.
#[test]
fn pidfd_getfd_emfile_after_capture_keeps_the_source_eventfd_admitted() {
    const CHILD_ENV: &str = "REVERIE_GETFD_EMFILE_TEST";
    let name =
        "executor::tests::pidfd_getfd_emfile_after_capture_keeps_the_source_eventfd_admitted";
    if std::env::var(CHILD_ENV).as_deref() != Ok(name) {
        let output = std::process::Command::new("timeout")
            .args(["--kill-after=2s", "10s"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(CHILD_ENV, name)
            .output()
            .expect("failed to run isolated getfd EMFILE test");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("test result: ok. 1 passed; 0 failed;"),
            "isolated getfd EMFILE test failed with {}\nstdout:\n{stdout}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    let eventfd = pidfd_test_call(&mut child, &memory, libc::SYS_eventfd2, [7, 0, 0, 0, 0, 0]);
    assert!(eventfd >= 0, "child creates an eventfd: {eventfd}");
    let identity = match native_poll_description(&child.state, eventfd as i32) {
        Some(NativePollDescription::EventFd(identity)) => identity,
        other => panic!("the child's eventfd has a native binding: {other:?}"),
    };
    assert!(!identity.escaped.load(Ordering::SeqCst));
    let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
    assert!(pidfd >= 0, "pidfd_open of the child: {pidfd}");
    let lowest_free = (0..guest_nofile_limit())
        .find(|fd| {
            !is_open_standard(&parent.state, *fd) && !parent.state.files.copies().contains_key(fd)
        })
        .expect("the caller has a free guest descriptor");
    let mut saved = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut saved) },
        0
    );
    let escaped_at_capture = std::rc::Rc::new(std::cell::Cell::new(true));
    {
        let identity = identity.clone();
        let escaped_at_capture = escaped_at_capture.clone();
        GETFD_CAPTURED_TEST_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                escaped_at_capture.set(identity.escaped.load(Ordering::SeqCst));
                let limit = libc::rlimit {
                    rlim_cur: lowest_free as libc::rlim_t,
                    rlim_max: saved.rlim_max,
                };
                assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
            }))
        });
    }
    let failed = pidfd_test_getfd(&mut parent, &memory, pidfd, eventfd);
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &saved) }, 0);
    assert_eq!(
        failed,
        negative_errno(libc::EMFILE),
        "the installation finds no guest descriptor"
    );
    assert!(
        GETFD_CAPTURED_TEST_HOOK.with(|hook| hook.borrow().is_none()),
        "the limit fell between capture and installation"
    );
    assert!(
        !escaped_at_capture.get(),
        "the capture alone marked the source escaped"
    );
    assert!(
        !identity.escaped.load(Ordering::SeqCst),
        "a failed EMFILE installation stripped the source's admission"
    );
    // The same call with room again publishes the duplicate, and only
    // that success exports the eventfd.
    let duplicate = pidfd_test_getfd(&mut parent, &memory, pidfd, eventfd);
    assert!(duplicate >= 0, "the retry installs: {duplicate}");
    assert!(
        identity.escaped.load(Ordering::SeqCst),
        "the published duplicate did not export the source eventfd"
    );
    let host = pidfd_test_guest_fds(&parent)[&(duplicate as i32)];
    let mut count = [0; 8];
    assert_eq!(unsafe { libc::read(host, count.as_mut_ptr().cast(), 8) }, 8);
    assert_eq!(u64::from_ne_bytes(count), 7, "the counter is shared");
}

/// A pidfd duplicated from another process keeps its record after the
/// source process closes its own copy: the duplicate still names its
/// target in the caller's table.
#[test]
fn pidfd_getfd_duplicate_of_a_foreign_pidfd_keeps_its_record() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    let own_pid = parent.state.pid;
    let childs_pidfd = pidfd_test_open(&mut child, &memory, i64::from(own_pid), 0);
    assert!(childs_pidfd >= 0, "child opens a pidfd: {childs_pidfd}");
    let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let duplicate = pidfd_test_getfd(&mut parent, &memory, pidfd, childs_pidfd);
    assert!(
        duplicate >= 0,
        "pidfd_getfd of the child's pidfd: {duplicate}"
    );
    assert_eq!(
        pidfd_test_call(
            &mut child,
            &memory,
            libc::SYS_close,
            [childs_pidfd as u64, 0, 0, 0, 0, 0]
        ),
        0
    );
    let record = pidfd_test_record(&parent, duplicate);
    assert_eq!(record.target().tgid.as_raw(), own_pid);
    assert_eq!(
        pidfd_test_poll(&mut parent, &memory, duplicate),
        0,
        "the duplicate's target still lives"
    );
}

/// A child forked after its parent dropped its permitted set is born
/// with that reduced set in its lifecycle record, so the parent's
/// equally reduced set covers it and the answer for a missing
/// descriptor is `EBADF`, not the `EPERM` a full-set record would give.
#[test]
fn pidfd_getfd_child_born_with_its_creators_permitted_set() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let mut parent = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
    parent.state.credentials.capability_effective = 0;
    parent.state.credentials.capability_permitted = 0;
    let child = parent.fork_child(2, false, false).unwrap();
    assert_eq!(
        child
            .state
            .task_lifecycle
            .lock()
            .unwrap()
            .get(child.state.tid)
            .map(|task| task.capability_permitted),
        Some(0),
        "the child's record is its born set, not the full set"
    );
    let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
    assert_eq!(
        pidfd_test_getfd(&mut parent, &memory, pidfd, 42),
        negative_errno(libc::EBADF)
    );
}

/// `capset` publishes only the calling task's permitted set: a worker
/// thread dropping its capabilities leaves its leader's lifecycle
/// record (the one another process's access check reads) unchanged.
#[test]
fn capset_publishes_only_the_calling_tasks_permitted_set() {
    const HEADER: u64 = 0x100;
    const DATA: u64 = 0x200;
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let parent = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
    let mut worker = parent.thread_child(9).unwrap();
    let mut header = [0; 8];
    header[..4].copy_from_slice(&LINUX_CAPABILITY_VERSION_3.to_ne_bytes());
    memory.write_raw(HEADER, &header).unwrap();
    memory
        .write_raw(DATA, &capability_data_bytes(0, 0, 0))
        .unwrap();
    assert_eq!(
        capset(
            &ProviderMemory(&memory),
            &mut worker.state,
            &[HEADER, DATA, 0, 0, 0, 0]
        ),
        0
    );
    let lifecycle = parent.state.task_lifecycle.lock().unwrap();
    assert_eq!(
        lifecycle
            .get(worker.state.tid)
            .map(|t| t.capability_permitted),
        Some(0),
        "the calling task's record follows its capset"
    );
    assert_eq!(
        lifecycle
            .get(parent.state.tid)
            .map(|t| t.capability_permitted),
        Some(parent.state.credentials.capability_permitted),
        "the leader's record is not the worker's to rewrite"
    );
}

/// An exec publishes the new image's computed permitted set in the
/// lifecycle record: a task that dropped its set and then execs as
/// root regains the bounding set, and the record says so.
#[test]
fn exec_publishes_the_new_images_permitted_set() {
    let root = TestDir::new();
    let mut previous = test_state(&root.0);
    previous.credentials.capability_effective = 0;
    previous.credentials.capability_permitted = 0;
    previous
        .task_lifecycle
        .lock()
        .unwrap()
        .set_capabilities(previous.tid, 0, 0, 0);
    let mut after_exec = test_state(&root.0);
    after_exec.inherit_process_state(previous);
    let full = crate::credentials::capability_mask();
    assert_eq!(after_exec.credentials.capability_permitted, full);
    assert_eq!(
        after_exec
            .task_lifecycle
            .lock()
            .unwrap()
            .get(after_exec.tid)
            .map(|t| t.capability_permitted),
        Some(full),
        "the record is the new image's set, not the dropped one"
    );
}

/// The capture re-checks the target under its table lock: credentials
/// the target gains (and a descriptor it opens) between the first
/// check and the capture — its exec's window — are what the capture
/// answers for, never the old authorization over the new descriptor.
#[test]
fn pidfd_getfd_rechecks_the_target_under_its_table() {
    use std::io::Write as _;
    use std::os::fd::FromRawFd as _;
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, child) = pidfd_test_family(&root, 2);
    parent.state.credentials.capability_effective = 0;
    parent.state.credentials.capability_permitted = 0;
    let child = std::rc::Rc::new(std::cell::RefCell::new(child));
    child
        .borrow()
        .state
        .task_lifecycle
        .lock()
        .unwrap()
        .set_capabilities(child.borrow().state.tid, 0, 0, 0);
    let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let execing = child.clone();
    GETFD_CHECKED_TEST_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            let child = execing.borrow();
            child.state.task_lifecycle.lock().unwrap().set_capabilities(
                child.state.tid,
                crate::credentials::capability_mask(),
                crate::credentials::capability_mask(),
                0,
            );
            let mut ends = [0; 2];
            // SAFETY: pipe writes two owned descriptors into `ends`.
            assert_eq!(unsafe { libc::pipe(ends.as_mut_ptr()) }, 0);
            // SAFETY: both were just created by pipe and are unowned.
            let (read_end, mut write_end) = unsafe {
                (
                    std::fs::File::from_raw_fd(ends[0]),
                    std::fs::File::from_raw_fd(ends[1]),
                )
            };
            write_end.write_all(b"x").unwrap();
            drop(write_end);
            child
                .file_table
                .lock()
                .unwrap()
                .insert_fixture(&child.state, 42, read_end);
        }))
    });
    assert_eq!(
        pidfd_test_getfd(&mut parent, &memory, pidfd, 42),
        negative_errno(libc::EPERM),
        "the capture answers for the credentials at capture"
    );
    assert!(
        GETFD_CHECKED_TEST_HOOK.with(|hook| hook.borrow().is_none()),
        "the exec ran between the check and the capture"
    );
}

/// A descriptor a sibling thread opens while a `pidfd_getfd` runs its
/// unlocked capture survives the call — a failed call, which
/// publishes nothing, and a successful one, whose allocation happens
/// only under the table lock in the table as it is then.
#[test]
fn pidfd_getfd_keeps_a_siblings_change_in_the_unlocked_window() {
    use std::io::Write as _;
    use std::os::fd::FromRawFd as _;
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (parent, child) = pidfd_test_family(&root, 2);
    let mut ends = [0; 2];
    // SAFETY: pipe writes two owned descriptors into `ends`.
    assert_eq!(unsafe { libc::pipe(ends.as_mut_ptr()) }, 0);
    // SAFETY: both were just created by pipe and are unowned.
    let (read_end, mut write_end) = unsafe {
        (
            std::fs::File::from_raw_fd(ends[0]),
            std::fs::File::from_raw_fd(ends[1]),
        )
    };
    write_end.write_all(b"x").unwrap();
    drop(write_end);
    let mut child = child;
    assert!(child.state.insert_file(20, read_end).is_empty());
    child
        .file_table
        .lock()
        .unwrap()
        .update_from_elf(&child.state)
        .unwrap();
    let parent = std::rc::Rc::new(std::cell::RefCell::new(parent));
    let pidfd = pidfd_test_open(&mut parent.borrow_mut(), &memory, 2, 0);
    let mut thread = parent.borrow().thread_child(9).unwrap();
    let sibling_fd = std::rc::Rc::new(std::cell::RefCell::new(-1_i64));
    {
        let sibling = parent.clone();
        let opened = sibling_fd.clone();
        TABLE_RELEASED_TEST_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                let memory = pidfd_test_memory();
                *opened.borrow_mut() = pidfd_test_call(
                    &mut sibling.borrow_mut(),
                    &memory,
                    libc::SYS_eventfd2,
                    [0; 6],
                );
            }))
        });
    }
    // A failed call (reserved flags) publishes nothing.
    assert_eq!(
        pidfd_test_call(
            &mut thread,
            &memory,
            libc::SYS_pidfd_getfd,
            [pidfd as u64, 20, 1, 0, 0, 0]
        ),
        negative_errno(libc::EINVAL)
    );
    let opened = *sibling_fd.borrow();
    assert!(opened >= 0, "the sibling opened its eventfd: {opened}");
    assert!(
        pidfd_test_call(
            &mut parent.borrow_mut(),
            &memory,
            libc::SYS_fcntl,
            [opened as u64, libc::F_GETFD as u64, 0, 0, 0, 0]
        ) >= 0,
        "the failed getfd kept the sibling's descriptor"
    );
    {
        let sibling = parent.clone();
        let opened = sibling_fd.clone();
        TABLE_RELEASED_TEST_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                let memory = pidfd_test_memory();
                *opened.borrow_mut() = pidfd_test_call(
                    &mut sibling.borrow_mut(),
                    &memory,
                    libc::SYS_eventfd2,
                    [0; 6],
                );
            }))
        });
    }
    let stolen = pidfd_test_getfd(&mut thread, &memory, pidfd, 20);
    assert!(stolen >= 0, "the thread's getfd succeeds: {stolen}");
    let opened = *sibling_fd.borrow();
    assert_ne!(stolen, opened, "no two threads share a number");
    assert!(
        pidfd_test_call(
            &mut parent.borrow_mut(),
            &memory,
            libc::SYS_fcntl,
            [opened as u64, libc::F_GETFD as u64, 0, 0, 0, 0]
        ) >= 0,
        "the successful getfd kept the sibling's descriptor"
    );
    let host = pidfd_test_guest_fds(&thread)[&(stolen as i32)];
    let mut byte = [0; 1];
    // SAFETY: `host` is the thread's duplicate of the child's pipe.
    assert_eq!(unsafe { libc::read(host, byte.as_mut_ptr().cast(), 1) }, 1);
    assert_eq!(byte, *b"x");
}

/// A thread whose own leader has exited gets `ESRCH` for a pidfd of
/// its own process, as any other caller does for that leader
/// (kernel/pid.c v6.17:844-874): the group living on is not the
/// pidfd's task living on.
#[test]
fn pidfd_getfd_of_own_process_after_its_leader_exits_is_esrch() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let mut parent = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
    let own_pid = parent.state.pid;
    let self_pidfd = pidfd_test_open(&mut parent, &memory, i64::from(own_pid), 0);
    assert!(self_pidfd >= 0, "pidfd_open of itself: {self_pidfd}");
    let mut thread = parent.thread_child(9).unwrap();
    parent.retire_current_thread(reverie::ExitStatus::Exited(0), false);
    assert_eq!(
        pidfd_test_getfd(&mut thread, &memory, self_pidfd, 1),
        negative_errno(libc::ESRCH)
    );
}

/// Another process's inherited standard descriptor duplicates too:
/// the foreign lookup resolves descriptors outside its files map.
#[test]
fn pidfd_getfd_duplicates_a_child_standard_descriptor() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let duplicate = pidfd_test_getfd(&mut parent, &memory, pidfd, 1);
    assert!(
        duplicate >= 0,
        "pidfd_getfd of the child's inherited stdout: {duplicate}"
    );
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_fcntl,
            [duplicate as u64, libc::F_GETFD as u64, 0, 0, 0, 0],
        ),
        i64::from(libc::FD_CLOEXEC)
    );
}

/// A self `pidfd_getfd` of a signalfd whose last other alias a
/// sibling thread closes between the capture and its installation
/// still installs, with its mask and keeper: the capture owns both,
/// and the installation never has to resolve the keeper from the
/// closed source.
#[test]
fn pidfd_getfd_self_signalfd_survives_a_sibling_close_after_capture() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let mut parent = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
    memory
        .write_raw(PIDFD_TEST_BYTE, &0_u64.to_ne_bytes())
        .unwrap();
    let signalfd = pidfd_test_call(
        &mut parent,
        &memory,
        libc::SYS_signalfd4,
        [u64::MAX, PIDFD_TEST_BYTE, 8, 0, 0, 0],
    );
    assert!(signalfd >= 0, "creates a signalfd: {signalfd}");
    let own_pid = parent.state.pid;
    let self_pidfd = pidfd_test_open(&mut parent, &memory, i64::from(own_pid), 0);
    assert!(self_pidfd >= 0, "pidfd_open of itself: {self_pidfd}");
    let parent = std::rc::Rc::new(std::cell::RefCell::new(parent));
    let mut thread = parent.borrow().thread_child(9).unwrap();
    {
        let closer = parent.clone();
        GETFD_CAPTURED_TEST_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                let memory = pidfd_test_memory();
                assert_eq!(
                    pidfd_test_call(
                        &mut closer.borrow_mut(),
                        &memory,
                        libc::SYS_close,
                        [signalfd as u64, 0, 0, 0, 0, 0]
                    ),
                    0,
                    "the sibling closes the capture's source"
                );
            }))
        });
    }
    let duplicate = pidfd_test_getfd(&mut thread, &memory, self_pidfd, signalfd);
    assert!(
        duplicate >= 0,
        "pidfd_getfd of its own signalfd installs: {duplicate}"
    );
    assert!(
        GETFD_CAPTURED_TEST_HOOK.with(|hook| hook.borrow().is_none()),
        "the close ran between capture and installation"
    );
    assert!(
        signalfd_mask(&thread.state, duplicate as i32).is_some(),
        "the duplicate keeps its signalfd mask"
    );
    assert!(
        signalfd_carrier(&thread.state, duplicate as i32).is_some(),
        "the duplicate owns the captured keeper"
    );
}

/// A self signalfd a sibling closes before the capture runs — after
/// the dispatch released the table, before the capture re-takes it —
/// is not captured at all: the capture installs the current table
/// under its lock first, finds no such descriptor, and answers
/// EBADF, never a mask-less duplicate of the backing eventfd and
/// never a panic over the removed keeper.
#[test]
fn pidfd_getfd_self_signalfd_closed_before_capture_is_ebadf() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let mut parent = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
    memory
        .write_raw(PIDFD_TEST_BYTE, &0_u64.to_ne_bytes())
        .unwrap();
    let signalfd = pidfd_test_call(
        &mut parent,
        &memory,
        libc::SYS_signalfd4,
        [u64::MAX, PIDFD_TEST_BYTE, 8, 0, 0, 0],
    );
    assert!(signalfd >= 0, "creates a signalfd: {signalfd}");
    let own_pid = parent.state.pid;
    let self_pidfd = pidfd_test_open(&mut parent, &memory, i64::from(own_pid), 0);
    let parent = std::rc::Rc::new(std::cell::RefCell::new(parent));
    let mut thread = parent.borrow().thread_child(9).unwrap();
    {
        let closer = parent.clone();
        TABLE_RELEASED_TEST_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                let memory = pidfd_test_memory();
                assert_eq!(
                    pidfd_test_call(
                        &mut closer.borrow_mut(),
                        &memory,
                        libc::SYS_close,
                        [signalfd as u64, 0, 0, 0, 0, 0]
                    ),
                    0,
                    "the sibling closes the source before the capture"
                );
            }))
        });
    }
    assert_eq!(
        pidfd_test_getfd(&mut thread, &memory, self_pidfd, signalfd),
        negative_errno(libc::EBADF)
    );
    assert!(
        TABLE_RELEASED_TEST_HOOK.with(|hook| hook.borrow().is_none()),
        "the close ran in the released window"
    );
    assert!(
        thread.state.captured_getfd_install.is_none(),
        "nothing was captured from the closed source"
    );
}

/// A sibling's signalfd mask update after a self capture but before
/// its installation applies to the duplicate as well: its mask is the
/// one mutable mask of the open file description. Updating the
/// duplicate then changes the source's selection in the same object.
#[test]
fn pidfd_getfd_self_signalfd_keeps_a_siblings_mask_update_after_capture() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let mut parent = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
    test_block_signal(&mut parent.state, libc::SIGUSR1);
    test_block_signal(&mut parent.state, libc::SIGUSR2);
    let mut usr1 = KernelSigset::default();
    usr1.insert(libc::SIGUSR1);
    memory.write_raw(PIDFD_TEST_BYTE, &usr1.to_bytes()).unwrap();
    let signalfd = pidfd_test_call(
        &mut parent,
        &memory,
        libc::SYS_signalfd4,
        [u64::MAX, PIDFD_TEST_BYTE, 8, 0, 0, 0],
    );
    assert!(signalfd >= 0, "creates a signalfd: {signalfd}");
    let own_pid = parent.state.pid;
    let self_pidfd = pidfd_test_open(&mut parent, &memory, i64::from(own_pid), 0);
    let table_probe = parent.file_table.clone();
    let parent = std::rc::Rc::new(std::cell::RefCell::new(parent));
    let mut thread = parent.borrow().thread_child(9).unwrap();
    test_block_signal(&mut thread.state, libc::SIGUSR1);
    test_block_signal(&mut thread.state, libc::SIGUSR2);
    let capture_locked = std::rc::Rc::new(std::cell::Cell::new(false));
    {
        let locked = capture_locked.clone();
        GETFD_SELF_CAPTURE_TEST_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                locked.set(matches!(
                    table_probe.try_lock(),
                    Err(std::sync::TryLockError::WouldBlock)
                ));
            }))
        });
    }
    {
        let updater = parent.clone();
        GETFD_CAPTURED_TEST_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                let memory = pidfd_test_memory();
                let mut usr2 = KernelSigset::default();
                usr2.insert(libc::SIGUSR2);
                memory.write_raw(PIDFD_TEST_BYTE, &usr2.to_bytes()).unwrap();
                assert_eq!(
                    pidfd_test_call(
                        &mut updater.borrow_mut(),
                        &memory,
                        libc::SYS_signalfd4,
                        [signalfd as u64, PIDFD_TEST_BYTE, 8, 0, 0, 0]
                    ),
                    signalfd,
                    "the sibling updates the source mask after capture"
                );
            }))
        });
    }
    let duplicate = pidfd_test_getfd(&mut thread, &memory, self_pidfd, signalfd);
    assert!(duplicate >= 0, "the duplicate installs: {duplicate}");
    assert!(
        capture_locked.get(),
        "the capture held the caller's table lock"
    );
    assert!(
        GETFD_SELF_CAPTURE_TEST_HOOK.with(|hook| hook.borrow().is_none()),
        "the in-capture hook ran"
    );
    assert!(
        GETFD_CAPTURED_TEST_HOOK.with(|hook| hook.borrow().is_none()),
        "the update ran between capture and installation"
    );
    {
        let process_signals = thread.state.process_signals.lock().unwrap();
        let source = &process_signals.signalfd_masks[&(signalfd as i32)];
        let copied = &process_signals.signalfd_masks[&(duplicate as i32)];
        assert!(source.ptr_eq(copied), "aliases share one mask object");
        assert!(copied.contains(libc::SIGUSR2));
        assert!(!copied.contains(libc::SIGUSR1));
    }
    let thread_tid = thread.state.tid;
    assert_eq!(
        result_of(kill_signal(
            &mut thread.state,
            libc::SYS_tkill as u64,
            &[thread_tid as u64, libc::SIGUSR2 as u64, 0, 0, 0, 0],
        )),
        0
    );
    assert_eq!(
        pidfd_test_call(
            &mut thread,
            &memory,
            libc::SYS_read,
            [duplicate as u64, PIDFD_TEST_INFO, 128, 0, 0, 0]
        ),
        128,
        "the duplicate reads the newly selected signal"
    );
    let info: libc::signalfd_siginfo = read_struct(&memory, PIDFD_TEST_INFO);
    assert_eq!(info.ssi_signo, libc::SIGUSR2 as u32);

    memory.write_raw(PIDFD_TEST_BYTE, &usr1.to_bytes()).unwrap();
    assert_eq!(
        pidfd_test_call(
            &mut thread,
            &memory,
            libc::SYS_signalfd4,
            [duplicate as u64, PIDFD_TEST_BYTE, 8, 0, 0, 0]
        ),
        duplicate,
        "updating the duplicate succeeds"
    );
    {
        let process_signals = thread.state.process_signals.lock().unwrap();
        let source = &process_signals.signalfd_masks[&(signalfd as i32)];
        let copied = &process_signals.signalfd_masks[&(duplicate as i32)];
        assert!(source.ptr_eq(copied), "updates retain one mask object");
        assert!(source.contains(libc::SIGUSR1));
        assert!(!source.contains(libc::SIGUSR2));
    }
}

/// A foreign `capget` reads the target task's published capability
/// sets, as Linux reads the target's cred: a child that dropped its
/// sets by `capset` reads back dropped to its parent, and a pid with
/// no live task answers ESRCH.
#[test]
fn capget_of_a_foreign_task_reads_its_published_capability_sets() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (parent, mut child) = pidfd_test_family(&root, 2);
    let kept = 1_u64 << CAP_SYS_PTRACE;
    let mut header = [0; 8];
    header[..4].copy_from_slice(&LINUX_CAPABILITY_VERSION_3.to_ne_bytes());
    header[4..].copy_from_slice(&child.state.pid.to_ne_bytes());
    memory.write_raw(PIDFD_TEST_INFO, &header).unwrap();
    memory
        .write_raw(
            PIDFD_TEST_INFO + 0x40,
            &capability_data_bytes(kept, kept, 0),
        )
        .unwrap();
    assert_eq!(
        capset(
            &ProviderMemory(&memory),
            &mut child.state,
            &[PIDFD_TEST_INFO, PIDFD_TEST_INFO + 0x40, 0, 0, 0, 0]
        ),
        0,
        "the child drops its own sets"
    );
    memory
        .write_raw(
            PIDFD_TEST_INFO + 0x40,
            &capability_data_bytes(u64::MAX, u64::MAX, u64::MAX),
        )
        .unwrap();
    assert_eq!(
        capget(
            &mut ProviderMemory(&memory),
            &parent.state,
            &[PIDFD_TEST_INFO, PIDFD_TEST_INFO + 0x40, 0, 0, 0, 0]
        ),
        0,
        "the parent's foreign capget succeeds"
    );
    let mut bytes = [0; 24];
    memory.read_raw(PIDFD_TEST_INFO + 0x40, &mut bytes).unwrap();
    assert_eq!(bytes, capability_data_bytes(kept, kept, 0));
    header[4..].copy_from_slice(&999_999_i32.to_ne_bytes());
    memory.write_raw(PIDFD_TEST_INFO, &header).unwrap();
    assert_eq!(
        capget(
            &mut ProviderMemory(&memory),
            &parent.state,
            &[PIDFD_TEST_INFO, PIDFD_TEST_INFO + 0x40, 0, 0, 0, 0]
        ),
        negative_errno(libc::ESRCH),
        "a pid with no live task answers ESRCH"
    );
}

/// A foreign `capget` of an exited but unreaped task still reads its
/// sets, as Linux finds the zombie's cred until the reap
/// (kernel/capability.c v6.17:105-126). This storage-level test
/// separates executor-drop cleanup from the lifecycle release
/// operation; the production wait path is covered end to end by
/// `capget_of_a_zombie_task_is_released_by_the_wait_that_reaps_it`.
#[test]
fn capget_of_a_zombie_task_reads_its_sets_until_the_reap() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (parent, child) = pidfd_test_family(&root, 2);
    let kept = 1_u64 << CAP_SYS_PTRACE;
    let (generation, process_generation) = {
        let lifecycle = child.state.task_lifecycle.lock().unwrap();
        let task = lifecycle.get(child.state.tid).unwrap();
        (task.generation, task.process_generation)
    };
    {
        let mut lifecycle = child.state.task_lifecycle.lock().unwrap();
        lifecycle.set_capabilities(child.state.tid, kept, kept, 0);
        lifecycle.exit(
            child.state.tid,
            generation,
            reverie::ExitStatus::SUCCESS,
            false,
        );
    }
    let mut header = [0; 8];
    header[..4].copy_from_slice(&LINUX_CAPABILITY_VERSION_3.to_ne_bytes());
    header[4..].copy_from_slice(&child.state.pid.to_ne_bytes());
    memory.write_raw(PIDFD_TEST_INFO, &header).unwrap();
    assert_eq!(
        capget(
            &mut ProviderMemory(&memory),
            &parent.state,
            &[PIDFD_TEST_INFO, PIDFD_TEST_INFO + 0x40, 0, 0, 0, 0]
        ),
        0,
        "the parent's capget of the zombie child succeeds"
    );
    let mut bytes = [0; 24];
    memory.read_raw(PIDFD_TEST_INFO + 0x40, &mut bytes).unwrap();
    assert_eq!(bytes, capability_data_bytes(kept, kept, 0));
    // The child's executor dropping at task end unregisters its task,
    // but the unreaped zombie's sets are kept until the waiter's reap.
    // Run the exit cleanup exactly as ElfExecutor's Drop does:
    {
        let mut lifecycle = child.state.task_lifecycle.lock().unwrap();
        lifecycle.remove(child.state.tid, generation);
        lifecycle.forget_process_exit(child.state.pid, process_generation);
    }
    assert_eq!(
        capget(
            &mut ProviderMemory(&memory),
            &parent.state,
            &[PIDFD_TEST_INFO, PIDFD_TEST_INFO + 0x40, 0, 0, 0, 0]
        ),
        0,
        "a zombie's sets survive its executor drop while unreaped"
    );
    let mut bytes = [0; 24];
    memory.read_raw(PIDFD_TEST_INFO + 0x40, &mut bytes).unwrap();
    assert_eq!(bytes, capability_data_bytes(kept, kept, 0));
    parent
        .state
        .task_lifecycle
        .lock()
        .unwrap()
        .release_zombie_capabilities(child.state.pid, process_generation);
    assert_eq!(
        capget(
            &mut ProviderMemory(&memory),
            &parent.state,
            &[PIDFD_TEST_INFO, PIDFD_TEST_INFO + 0x40, 0, 0, 0, 0]
        ),
        negative_errno(libc::ESRCH),
        "after the direct lifecycle release the same capget answers ESRCH"
    );
}

/// A foreign `pidfd_getfd` of an unreaped process whose leader has
/// exited checks access before it answers `ESRCH`, as Linux does
/// (kernel/pid.c v6.17:837-874): a caller that may not trace gets
/// `EPERM`, while an authorized caller reaches the exit check and
/// gets `ESRCH`.
#[test]
fn pidfd_getfd_of_an_exited_leader_denies_access_before_answering_gone() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
    assert!(pidfd >= 0, "pidfd_open of the child: {pidfd}");
    pidfd_test_exit(&mut parent, &mut child);
    assert_eq!(
        pidfd_test_getfd(&mut parent, &memory, pidfd, 3),
        negative_errno(libc::ESRCH),
        "an authorized caller reaches the exit check and gets ESRCH"
    );

    let root = TestDir::new();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
    assert!(pidfd >= 0, "pidfd_open of the child: {pidfd}");
    parent.state.credentials.capability_effective = 0;
    parent.state.credentials.capability_permitted = 0;
    pidfd_test_exit(&mut parent, &mut child);
    assert_eq!(
        pidfd_test_getfd(&mut parent, &memory, pidfd, 3),
        negative_errno(libc::EPERM),
        "a caller that may not trace the unreaped zombie gets EPERM first"
    );
}

/// End to end through the production wait path: the parent's
/// `waitid` reap releases its child's zombie capability sets, so a
/// foreign `capget` that read them while the child was a zombie
/// answers `ESRCH` after the reap.
#[test]
fn capget_of_a_zombie_task_is_released_by_the_wait_that_reaps_it() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    let kept = 1_u64 << CAP_SYS_PTRACE;
    child
        .state
        .task_lifecycle
        .lock()
        .unwrap()
        .set_capabilities(child.state.tid, kept, kept, 0);
    pidfd_test_exit(&mut parent, &mut child);
    let mut header = [0; 8];
    header[..4].copy_from_slice(&LINUX_CAPABILITY_VERSION_3.to_ne_bytes());
    header[4..].copy_from_slice(&child.state.pid.to_ne_bytes());
    memory.write_raw(PIDFD_TEST_INFO, &header).unwrap();
    assert_eq!(
        capget(
            &mut ProviderMemory(&memory),
            &parent.state,
            &[PIDFD_TEST_INFO, PIDFD_TEST_INFO + 0x40, 0, 0, 0, 0]
        ),
        0,
        "the parent's capget of the unreaped zombie reads its sets"
    );
    let mut bytes = [0; 24];
    memory.read_raw(PIDFD_TEST_INFO + 0x40, &mut bytes).unwrap();
    assert_eq!(bytes, capability_data_bytes(kept, kept, 0));
    // WNOWAIT observes the zombie without consuming it: its sets stay
    // readable until the consuming wait below.
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_waitid,
            [
                libc::P_PID as u64,
                2,
                PIDFD_TEST_INFO,
                (libc::WEXITED | libc::WNOWAIT) as u64,
                0,
                0,
            ],
        ),
        0,
        "WNOWAIT observes the zombie without reaping it"
    );
    memory.write_raw(PIDFD_TEST_INFO, &header).unwrap();
    assert_eq!(
        capget(
            &mut ProviderMemory(&memory),
            &parent.state,
            &[PIDFD_TEST_INFO, PIDFD_TEST_INFO + 0x40, 0, 0, 0, 0]
        ),
        0,
        "WNOWAIT leaves the zombie's sets readable"
    );
    pidfd_test_reap(&mut parent, &memory, 2);
    // waitid wrote its siginfo where the capget header was; restamp it.
    memory.write_raw(PIDFD_TEST_INFO, &header).unwrap();
    assert_eq!(
        capget(
            &mut ProviderMemory(&memory),
            &parent.state,
            &[PIDFD_TEST_INFO, PIDFD_TEST_INFO + 0x40, 0, 0, 0, 0]
        ),
        negative_errno(libc::ESRCH),
        "the waitid reap released the zombie's sets"
    );
}

/// An autoreaped child's credentials are released at its exit, not
/// left for a later wait that Linux never performs for a nonwaitable
/// completion (kernel/exit.c `exit_notify`/`release_task`, and
/// kernel/signal.c `do_notify_parent`): with either SIG_IGN or
/// SA_NOCLDWAIT installed, a foreign `capget` answers ESRCH, and a
/// caller that may not trace gets ESRCH rather than the zombie EPERM.
#[test]
fn capget_and_getfd_of_an_autoreaped_task_answer_esrch() {
    for (handler, flags) in [(libc::SIG_IGN as u64, 0), (0, libc::SA_NOCLDWAIT as u64)] {
        let root = TestDir::new();
        let memory = pidfd_test_memory();
        let (mut parent, mut child) = pidfd_test_family(&root, 2);
        let kept = 1_u64 << CAP_SYS_PTRACE;
        let process_generation = child
            .state
            .task_lifecycle
            .lock()
            .unwrap()
            .get(child.state.tid)
            .unwrap()
            .process_generation;
        child
            .state
            .task_lifecycle
            .lock()
            .unwrap()
            .set_capabilities(child.state.tid, kept, kept, 0);
        let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
        assert!(pidfd >= 0, "pidfd_open of the child: {pidfd}");
        parent.state.credentials.capability_effective = 0;
        parent.state.credentials.capability_permitted = 0;
        pidfd_test_set_sigchld(&mut parent, &memory, handler, flags);
        pidfd_test_exit_autoreaped(&mut parent, &mut child);
        assert_eq!(
            parent
                .state
                .task_lifecycle
                .lock()
                .unwrap()
                .zombie_capabilities(child.state.pid, process_generation),
            None,
            "the autoreap released the retained capability sets"
        );
        let mut header = [0; 8];
        header[..4].copy_from_slice(&LINUX_CAPABILITY_VERSION_3.to_ne_bytes());
        header[4..].copy_from_slice(&child.state.pid.to_ne_bytes());
        memory.write_raw(PIDFD_TEST_INFO, &header).unwrap();
        assert_eq!(
            capget(
                &mut ProviderMemory(&memory),
                &parent.state,
                &[PIDFD_TEST_INFO, PIDFD_TEST_INFO + 0x40, 0, 0, 0, 0]
            ),
            negative_errno(libc::ESRCH),
            "an autoreaped task has no cred for a foreign capget"
        );
        assert_eq!(
            pidfd_test_getfd(&mut parent, &memory, pidfd, 3),
            negative_errno(libc::ESRCH),
            "a denied caller gets ESRCH once the task is released, not EPERM"
        );
    }
}

/// The table-locked recheck makes the same live/zombie/gone access
/// decision as the first check (kernel/pid.c v6.17:833-874): with a
/// descriptor that already existed, a target that gains untraceable
/// credentials and exits in `GETFD_CHECKED_TEST_HOOK`'s window gets
/// EPERM as an unreaped zombie, while the same transition under an
/// autoreaping parent is released and gets ESRCH.
#[test]
fn pidfd_getfd_recheck_denies_a_zombie_whose_credentials_changed_in_the_hook() {
    use std::io::Write as _;
    use std::os::fd::FromRawFd as _;
    for autoreap in [false, true] {
        let root = TestDir::new();
        let memory = pidfd_test_memory();
        let (mut parent, child) = pidfd_test_family(&root, 2);
        parent.state.credentials.capability_effective = 0;
        parent.state.credentials.capability_permitted = 0;
        child
            .state
            .task_lifecycle
            .lock()
            .unwrap()
            .set_capabilities(child.state.tid, 0, 0, 0);
        let mut ends = [0; 2];
        // SAFETY: pipe writes two owned descriptors into `ends`.
        assert_eq!(unsafe { libc::pipe(ends.as_mut_ptr()) }, 0);
        // SAFETY: both descriptors were just created by pipe and are unowned.
        let (read_end, mut write_end) = unsafe {
            (
                std::fs::File::from_raw_fd(ends[0]),
                std::fs::File::from_raw_fd(ends[1]),
            )
        };
        write_end.write_all(b"x").unwrap();
        drop(write_end);
        child
            .file_table
            .lock()
            .unwrap()
            .insert_fixture(&child.state, 42, read_end);
        let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
        assert!(pidfd >= 0, "pidfd_open of the child: {pidfd}");
        if autoreap {
            pidfd_test_set_sigchld(&mut parent, &memory, libc::SIG_IGN as u64, 0);
        }
        let child = std::rc::Rc::new(std::cell::RefCell::new(child));
        let execing = child.clone();
        GETFD_CHECKED_TEST_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                let mut child = execing.borrow_mut();
                child.state.task_lifecycle.lock().unwrap().set_capabilities(
                    child.state.tid,
                    crate::credentials::capability_mask(),
                    crate::credentials::capability_mask(),
                    0,
                );
                child.retire_current_thread(reverie::ExitStatus::Exited(7), false);
            }))
        });
        assert_eq!(
            pidfd_test_getfd(&mut parent, &memory, pidfd, 42),
            negative_errno(if autoreap { libc::ESRCH } else { libc::EPERM }),
            "the recheck answers for the hook-window zombie transition"
        );
        assert!(
            GETFD_CHECKED_TEST_HOOK.with(|hook| hook.borrow().is_none()),
            "the credential transition and exit ran in the checked window"
        );
    }
}

/// A pidfd for another process is readable to select and pselect6 exactly
/// when its process has exited, and never writable or exceptional.
#[test]
fn select_reports_a_pidfd_for_another_process_as_readable_once_it_exits() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    assert!((0..64).contains(&fd));
    let sets = |parent: &mut ElfExecutor, number: libc::c_long| {
        let bit = 1_u64 << fd;
        for set in 0..3 {
            memory
                .write_raw(PIDFD_TEST_INFO + set * 8, &bit.to_ne_bytes())
                .unwrap();
        }
        let ready = pidfd_test_call(
            parent,
            &memory,
            number,
            [
                fd as u64 + 1,
                PIDFD_TEST_INFO,
                PIDFD_TEST_INFO + 8,
                PIDFD_TEST_INFO + 16,
                // A zero timeout.
                PIDFD_TEST_STAT,
                0,
            ],
        );
        let read = |set: u64| {
            let mut word = [0; 8];
            memory
                .read_raw(PIDFD_TEST_INFO + set * 8, &mut word)
                .unwrap();
            u64::from_ne_bytes(word) == bit
        };
        (ready, [read(0), read(1), read(2)])
    };
    memory.write_raw(PIDFD_TEST_STAT, &[0; 16]).unwrap();
    for number in [libc::SYS_select, libc::SYS_pselect6] {
        assert_eq!(
            sets(&mut parent, number),
            (0, [false; 3]),
            "syscall {number}"
        );
    }
    pidfd_test_exit(&mut parent, &mut child);
    for number in [libc::SYS_select, libc::SYS_pselect6] {
        assert_eq!(
            sets(&mut parent, number),
            (1, [true, false, false]),
            "syscall {number}"
        );
    }
}

/// Pidfds for one process report one inode number, as Linux's pidfs gives
/// each process one inode (fs/pidfs.c); a pidfd for the caller itself, or for
/// another process, reports another.
#[test]
fn pidfds_report_one_inode_for_each_process() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    let _sibling = parent.fork_child(3, false, false).unwrap();
    let inode = |parent: &mut ElfExecutor, fd: i64| {
        assert_eq!(
            pidfd_test_call(
                parent,
                &memory,
                libc::SYS_fstat,
                [fd as u64, PIDFD_TEST_STAT, 0, 0, 0, 0],
            ),
            0
        );
        read_struct::<libc::stat>(&memory, PIDFD_TEST_STAT).st_ino
    };
    let first = pidfd_test_open(&mut parent, &memory, 2, 0);
    let second = pidfd_test_open(&mut parent, &memory, 2, 0);
    let other = pidfd_test_open(&mut parent, &memory, 3, 0);
    let own_pid = i64::from(parent.state.pid);
    let own = pidfd_test_open(&mut parent, &memory, own_pid, 0);
    let [first, second, other, own] = [first, second, other, own].map(|fd| inode(&mut parent, fd));
    assert_eq!(first, second);
    assert_ne!(first, other);
    assert_ne!(first, own);
    assert_ne!(other, own);
}

/// Sending a pidfd for another process in an `SCM_RIGHTS` message is refused
/// by name before anything is sent: the receiver would get only the stand-in.
#[test]
fn a_pidfd_for_another_process_is_refused_in_scm_rights() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_socketpair,
            [
                libc::AF_UNIX as u64,
                libc::SOCK_STREAM as u64,
                0,
                PIDFD_TEST_PAIR,
                0,
                0
            ],
        ),
        0
    );
    let mut pair = [0_u8; 8];
    memory.read_raw(PIDFD_TEST_PAIR, &mut pair).unwrap();
    let sender = i32::from_ne_bytes(pair[..4].try_into().unwrap());
    let receiver = i32::from_ne_bytes(pair[4..].try_into().unwrap());
    memory.write_raw(PIDFD_TEST_BYTE, b"x").unwrap();
    let iov = libc::iovec {
        iov_base: PIDFD_TEST_BYTE as *mut libc::c_void,
        iov_len: 1,
    };
    assert_eq!(
        write_struct(&ProviderMemory(&memory), PIDFD_TEST_IOV, &iov),
        0
    );
    // SAFETY: CMSG_SPACE and CMSG_LEN compute sizes from an integer.
    let (space, length) = unsafe {
        (
            libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) as usize,
            libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as usize,
        )
    };
    let mut control = vec![0_u8; space];
    let header = libc::cmsghdr {
        cmsg_len: length,
        cmsg_level: libc::SOL_SOCKET,
        cmsg_type: libc::SCM_RIGHTS,
    };
    // SAFETY: control holds a cmsghdr followed by one int.
    unsafe {
        std::ptr::write_unaligned(control.as_mut_ptr().cast(), header);
        std::ptr::write_unaligned(
            control
                .as_mut_ptr()
                .add(std::mem::size_of::<libc::cmsghdr>())
                .cast(),
            fd as libc::c_int,
        );
    }
    memory.write_raw(PIDFD_TEST_CONTROL, &control).unwrap();
    // SAFETY: msghdr is plain data; a zeroed one names nothing.
    let mut message = unsafe { std::mem::zeroed::<libc::msghdr>() };
    message.msg_iov = PIDFD_TEST_IOV as *mut libc::iovec;
    message.msg_iovlen = 1;
    message.msg_control = PIDFD_TEST_CONTROL as *mut libc::c_void;
    message.msg_controllen = space;
    assert_eq!(
        write_struct(
            &ProviderMemory(&memory),
            PIDFD_TEST_MESSAGE,
            &GuestMsghdr::from(&message)
        ),
        0
    );
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_sendmsg,
            [sender as u64, PIDFD_TEST_MESSAGE, 0, 0, 0, 0],
        ),
        negative_errno(libc::ENOSYS)
    );
    assert_eq!(
        parent.take_unsupported_refusal(),
        Some(reverie::UnsupportedRefusal::new(
            reverie::UnsupportedOperation::Pidfd,
            reverie::Errno::ENOSYS,
            PIDFD_RIGHTS_REFUSAL,
        ))
    );
    // Nothing reached the receiver.
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_recvfrom,
            [
                receiver as u64,
                PIDFD_TEST_BYTE,
                1,
                libc::MSG_DONTWAIT as u64,
                0,
                0
            ],
        ),
        negative_errno(libc::EAGAIN)
    );
}

/// So is sending a pidfd for the caller itself, whose stand-in names the
/// supervisor too.
#[test]
fn a_pidfd_for_the_caller_itself_is_refused_in_scm_rights() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    let own_pid = i64::from(parent.state.pid);
    let own = pidfd_test_open(&mut parent, &memory, own_pid, 0);
    assert!(own >= 0);
    let mut control = rights_control(&[own as i32]);
    assert_eq!(
        translate_outgoing_control(&mut control, &mut parent.state, -1),
        Err(negative_errno(libc::ENOSYS))
    );
    assert_eq!(parent.state.pidfd_refusal, Some(PIDFD_RIGHTS_REFUSAL));
}

/// The executor's own `waitid(P_PIDFD)` resolves the descriptor as Linux does
/// (kernel/exit.c): EINVAL for a negative descriptor, EBADF for one that is
/// not a pidfd, ECHILD for a pidfd for no child of the caller; a nonblocking
/// pidfd for a live child answers EAGAIN where WNOHANG answers 0, and the
/// pidfd's child is reaped once it has exited.
#[test]
fn waitid_waits_for_the_child_a_pidfd_names() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    let mut sibling = parent.fork_child(3, false, false).unwrap();
    let blocking = pidfd_test_open(&mut parent, &memory, 2, 0);
    let nonblocking = pidfd_test_open(&mut parent, &memory, 2, libc::O_NONBLOCK as u64);
    let own_pid = i64::from(parent.state.pid);
    let own = pidfd_test_open(&mut parent, &memory, own_pid, 0);
    // The sibling's pidfd for its sibling names no child of the sibling.
    let not_a_child = pidfd_test_open(&mut sibling, &memory, 2, 0);
    let pipe = pidfd_test_call(
        &mut parent,
        &memory,
        libc::SYS_pipe2,
        [PIDFD_TEST_PAIR, 0, 0, 0, 0, 0],
    );
    assert_eq!(pipe, 0);
    let mut ends = [0_u8; 4];
    memory.read_raw(PIDFD_TEST_PAIR, &mut ends).unwrap();
    let pipe_fd = i32::from_ne_bytes(ends);
    let waitid = |executor: &mut ElfExecutor, fd: i64, options: libc::c_int| {
        pidfd_test_call(
            executor,
            &memory,
            libc::SYS_waitid,
            [
                libc::P_PIDFD as u64,
                fd as u64,
                PIDFD_TEST_INFO,
                options as u64,
                0,
                0,
            ],
        )
    };
    assert_eq!(
        waitid(&mut parent, -1, libc::WEXITED),
        negative_errno(libc::EINVAL)
    );
    assert_eq!(
        waitid(&mut parent, i64::from(pipe_fd), libc::WEXITED),
        negative_errno(libc::EBADF)
    );
    assert_eq!(
        waitid(&mut parent, 1000, libc::WEXITED),
        negative_errno(libc::EBADF)
    );
    assert_eq!(
        waitid(&mut parent, own, libc::WEXITED),
        negative_errno(libc::ECHILD)
    );
    assert_eq!(
        waitid(&mut sibling, not_a_child, libc::WEXITED),
        negative_errno(libc::ECHILD)
    );
    assert_eq!(
        waitid(&mut parent, nonblocking, libc::WEXITED),
        negative_errno(libc::EAGAIN)
    );
    assert_eq!(
        waitid(&mut parent, blocking, libc::WEXITED | libc::WNOHANG),
        0
    );
    assert_eq!(
        waitid(&mut parent, nonblocking, libc::WEXITED | libc::WNOHANG),
        0
    );

    pidfd_test_exit(&mut parent, &mut child);
    assert_eq!(waitid(&mut parent, nonblocking, libc::WEXITED), 0);
    let info: GuestWaitidSiginfo = read_struct(&memory, PIDFD_TEST_INFO);
    assert_eq!(
        (info.si_signo, info.si_code, info.si_pid, info.si_status),
        (libc::SIGCHLD, libc::CLD_EXITED, 2, 7)
    );
    // Reaped: no child is left to wait for.
    assert_eq!(
        waitid(&mut parent, blocking, libc::WEXITED),
        negative_errno(libc::ECHILD)
    );
}

/// A thread's waitid(P_PIDFD) finds a pidfd that another thread of its
/// process opened since the waiter's last call, in their shared table: a
/// nonblocking pidfd for a live child gives EAGAIN, not EBADF. Reviewer
/// regression from https://github.com/rrnewton/reverie/pull/1410.
#[test]
fn waitid_of_a_pidfd_another_thread_opened_finds_it() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    let mut sibling = parent.thread_child(9).unwrap();
    let fd = pidfd_test_open(&mut parent, &memory, 2, libc::O_NONBLOCK as u64);
    assert!(fd >= 0);
    assert_eq!(
        pidfd_test_call(
            &mut sibling,
            &memory,
            libc::SYS_waitid,
            [
                libc::P_PIDFD as u64,
                fd as u64,
                PIDFD_TEST_INFO,
                libc::WEXITED as u64,
                0,
                0
            ]
        ),
        -(libc::EAGAIN as i64),
        "the sibling shares the newly opened pidfd"
    );
}

/// A thread's waitid(P_PIDFD) waits for the process that its descriptor
/// names in the shared table now, though another thread replaced the
/// descriptor with a pidfd for another child after the waiter's last call.
#[test]
fn waitid_of_a_pidfd_another_thread_replaced_waits_for_the_new_process() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _living) = pidfd_test_family(&root, 2);
    let mut exiting = parent.fork_child(3, false, false).unwrap();
    let mut sibling = parent.thread_child(9).unwrap();
    let fd = pidfd_test_open(&mut parent, &memory, 2, libc::O_NONBLOCK as u64);
    // The sibling's last call before its wait: its table has `fd`, naming
    // the live child 2.
    let flags = pidfd_test_call(
        &mut sibling,
        &memory,
        libc::SYS_fcntl,
        [fd as u64, libc::F_GETFL as u64, 0, 0, 0, 0],
    );
    assert_ne!(flags & i64::from(libc::O_NONBLOCK), 0);
    let replacement = pidfd_test_open(&mut parent, &memory, 3, libc::O_NONBLOCK as u64);
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_dup2,
            [replacement as u64, fd as u64, 0, 0, 0, 0]
        ),
        fd
    );
    pidfd_test_exit(&mut parent, &mut exiting);
    assert_eq!(
        pidfd_test_call(
            &mut sibling,
            &memory,
            libc::SYS_waitid,
            [
                libc::P_PIDFD as u64,
                fd as u64,
                PIDFD_TEST_INFO,
                libc::WEXITED as u64,
                0,
                0
            ]
        ),
        0
    );
    let info: GuestWaitidSiginfo = read_struct(&memory, PIDFD_TEST_INFO);
    assert_eq!(
        (info.si_signo, info.si_code, info.si_pid, info.si_status),
        (libc::SIGCHLD, libc::CLD_EXITED, 3, 7)
    );
}

/// The events that `epoll_wait` with a zero timeout reports for `epoll`, by
/// registration data.
fn pidfd_test_epoll_wait(
    executor: &mut ElfExecutor,
    memory: &GuestMemory,
    epoll: i64,
) -> BTreeMap<u64, u32> {
    let ready = pidfd_test_call(
        executor,
        memory,
        libc::SYS_epoll_wait,
        [epoll as u64, PIDFD_TEST_EVENTS, 4, 0, 0, 0],
    );
    assert!(ready >= 0, "epoll_wait: {ready}");
    (0..ready as u64)
        .map(|index| {
            let event: libc::epoll_event = read_struct(
                memory,
                PIDFD_TEST_EVENTS + index * std::mem::size_of::<libc::epoll_event>() as u64,
            );
            (event.u64, event.events)
        })
        .collect()
}

/// `epoll_ctl(epoll, operation, fd)` with `events` and data `data`.
fn pidfd_test_epoll_ctl(
    executor: &mut ElfExecutor,
    memory: &GuestMemory,
    epoll: i64,
    operation: libc::c_int,
    fd: i64,
    events: u32,
    data: u64,
) -> i64 {
    let event = libc::epoll_event { events, u64: data };
    assert_eq!(
        write_struct(&ProviderMemory(memory), PIDFD_TEST_EVENT, &event),
        0
    );
    pidfd_test_call(
        executor,
        memory,
        libc::SYS_epoll_ctl,
        [
            epoll as u64,
            operation as u64,
            fd as u64,
            PIDFD_TEST_EVENT,
            0,
            0,
        ],
    )
}

/// The reap hangs a pidfd up even while another copy of its shadow's write
/// end is open, as a fork of the supervisor's process leaves one in the child
/// until the child's exec closes it: a pipe's hangup would wait for that
/// copy, a socket's shutdown does not. Poll and epoll both see the hangup at
/// once.
#[test]
fn a_reap_hangs_a_pidfd_up_while_a_copy_of_its_write_end_is_open() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    assert!(fd >= 0);
    let target = pidfd_test_record(&parent, fd).target();
    let writers = parent.signal_registry.pidfd_shadow_writers(target);
    assert_eq!(writers.len(), 1);
    // SAFETY: F_DUPFD_CLOEXEC of a live descriptor returns a new one, which
    // the OwnedFd then owns.
    let copy = unsafe {
        std::os::fd::OwnedFd::from_raw_fd(libc::fcntl(
            writers[0].as_raw_fd(),
            libc::F_DUPFD_CLOEXEC,
            0,
        ))
    };
    assert!(copy.as_raw_fd() >= 0);
    drop(writers);
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            epoll,
            libc::EPOLL_CTL_ADD,
            fd,
            libc::EPOLLIN as u32,
            5
        ),
        0
    );

    pidfd_test_exit(&mut parent, &mut child);
    pidfd_test_reap(&mut parent, &memory, 2);
    assert_eq!(pidfd_test_poll(&mut parent, &memory, fd), PIDFD_TEST_REAPED);
    assert_eq!(
        pidfd_test_epoll_wait(&mut parent, &memory, epoll),
        BTreeMap::from([(5, (libc::EPOLLIN | libc::EPOLLHUP) as u32)])
    );
    assert_eq!(parent.signal_registry.pidfd_shadow_writers(target).len(), 0);
    drop(copy);
}

/// A pidfd reports only what Linux's `pidfd_poll` reports, never the
/// writability, priority data or `POLLRDHUP` its shadow socket would show:
/// poll asked for every event, select's write and exception sets, and epoll
/// registrations asking for `EPOLLOUT` or `EPOLLRDHUP` see `POLLIN`-type
/// readiness and the hangup alone, alive, exited and reaped. Linux refuses
/// `EPOLLEXCLUSIVE` with `EPOLLRDHUP` and accepts it with `EPOLLOUT`.
#[test]
fn a_pidfd_reports_only_what_pidfd_poll_reports() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    assert!((0..64).contains(&fd));
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    let alias = pidfd_test_call(
        &mut parent,
        &memory,
        libc::SYS_dup,
        [fd as u64, 0, 0, 0, 0, 0],
    );
    let exclusive = pidfd_test_call(
        &mut parent,
        &memory,
        libc::SYS_dup,
        [fd as u64, 0, 0, 0, 0, 0],
    );
    for (registered, events, data) in [
        (
            fd,
            (libc::EPOLLIN | libc::EPOLLOUT | libc::EPOLLRDHUP | libc::EPOLLPRI) as u32,
            1,
        ),
        (alias, (libc::EPOLLOUT | libc::EPOLLWRNORM) as u32, 2),
    ] {
        assert_eq!(
            pidfd_test_epoll_ctl(
                &mut parent,
                &memory,
                epoll,
                libc::EPOLL_CTL_ADD,
                registered,
                events,
                data
            ),
            0
        );
    }
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            epoll,
            libc::EPOLL_CTL_ADD,
            exclusive,
            (libc::EPOLLIN | libc::EPOLLRDHUP | libc::EPOLLEXCLUSIVE) as u32,
            3
        ),
        negative_errno(libc::EINVAL)
    );
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            epoll,
            libc::EPOLL_CTL_ADD,
            exclusive,
            (libc::EPOLLIN | libc::EPOLLOUT | libc::EPOLLEXCLUSIVE) as u32,
            3
        ),
        0
    );
    let select_sets = |parent: &mut ElfExecutor| {
        let bit = 1_u64 << fd;
        for set in 0..3 {
            memory
                .write_raw(PIDFD_TEST_INFO + set * 8, &bit.to_ne_bytes())
                .unwrap();
        }
        memory.write_raw(PIDFD_TEST_STAT, &[0; 16]).unwrap();
        let ready = pidfd_test_call(
            parent,
            &memory,
            libc::SYS_select,
            [
                fd as u64 + 1,
                PIDFD_TEST_INFO,
                PIDFD_TEST_INFO + 8,
                PIDFD_TEST_INFO + 16,
                PIDFD_TEST_STAT,
                0,
            ],
        );
        let set = |index: u64| {
            let mut word = [0; 8];
            memory
                .read_raw(PIDFD_TEST_INFO + index * 8, &mut word)
                .unwrap();
            u64::from_ne_bytes(word) == bit
        };
        (ready, [set(0), set(1), set(2)])
    };

    assert_eq!(pidfd_test_poll(&mut parent, &memory, fd), 0);
    assert_eq!(select_sets(&mut parent), (0, [false; 3]));
    assert!(pidfd_test_epoll_wait(&mut parent, &memory, epoll).is_empty());

    pidfd_test_exit(&mut parent, &mut child);
    assert_eq!(pidfd_test_poll(&mut parent, &memory, fd), PIDFD_TEST_EXITED);
    assert_eq!(select_sets(&mut parent), (1, [true, false, false]));
    let exited = libc::EPOLLIN as u32;
    assert_eq!(
        pidfd_test_epoll_wait(&mut parent, &memory, epoll),
        BTreeMap::from([(1, exited), (3, exited)])
    );

    pidfd_test_reap(&mut parent, &memory, 2);
    assert_eq!(pidfd_test_poll(&mut parent, &memory, fd), PIDFD_TEST_REAPED);
    assert_eq!(select_sets(&mut parent), (1, [true, false, false]));
    let reaped = (libc::EPOLLIN | libc::EPOLLHUP) as u32;
    assert_eq!(
        pidfd_test_epoll_wait(&mut parent, &memory, epoll),
        BTreeMap::from([(1, reaped), (2, libc::EPOLLHUP as u32), (3, reaped)])
    );
}

/// How many of this process's descriptors are of the socket whose
/// `/proc/self/fd` link is `link`: a shadow and its epoll keys.
fn pidfd_test_socket_descriptors(link: &std::path::Path) -> usize {
    std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| std::fs::read_link(entry.path()).ok().as_deref() == Some(link))
        .count()
}

/// The `/proc/self/fd` link of the shadow of `executor`'s pidfd `fd`.
fn pidfd_test_shadow_link(executor: &ElfExecutor, fd: i64) -> std::path::PathBuf {
    let raw = pidfd_test_record(executor, fd).readiness_fd();
    std::fs::read_link(format!("/proc/self/fd/{raw}")).unwrap()
}

/// Every pidfd for one process reports one inode, whoever opened it: a
/// child's pidfd for itself and its parent's pidfd for it alike, as Linux
/// gives each process one pidfs inode (`pidfs_add_pid`, fs/pidfs.c), and
/// another process's pidfd for itself reports another; statx agrees with
/// fstat. Reviewer regression from
/// https://github.com/rrnewton/reverie/pull/1410.
#[test]
fn a_pidfd_reports_its_process_inode_whoever_opened_it() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    let mut sibling = parent.fork_child(3, false, false).unwrap();
    let foreign = pidfd_test_open(&mut parent, &memory, 2, 0);
    let own = pidfd_test_open(&mut child, &memory, 2, 0);
    let sibling_own = pidfd_test_open(&mut sibling, &memory, 3, 0);
    assert!(foreign >= 0 && own >= 0 && sibling_own >= 0);
    let inode = |task: &mut ElfExecutor, fd: i64| {
        assert_eq!(
            pidfd_test_call(
                task,
                &memory,
                libc::SYS_fstat,
                [fd as u64, PIDFD_TEST_STAT, 0, 0, 0, 0]
            ),
            0
        );
        read_struct::<libc::stat>(&memory, PIDFD_TEST_STAT).st_ino
    };
    assert_eq!(
        inode(&mut parent, foreign),
        inode(&mut child, own),
        "same guest process must have one pidfs inode irrespective of opener"
    );
    assert_ne!(
        inode(&mut child, own),
        inode(&mut sibling, sibling_own),
        "two processes' own pidfds must have different inodes"
    );
    let statx_inode = |task: &mut ElfExecutor, fd: i64| {
        memory.write_raw(PIDFD_TEST_EMPTY_PATH, &[0]).unwrap();
        assert_eq!(
            pidfd_test_call(
                task,
                &memory,
                libc::SYS_statx,
                [
                    fd as u64,
                    PIDFD_TEST_EMPTY_PATH,
                    libc::AT_EMPTY_PATH as u64,
                    libc::STATX_INO as u64,
                    PIDFD_TEST_STATX,
                    0
                ]
            ),
            0
        );
        read_struct::<libc::statx>(&memory, PIDFD_TEST_STATX).stx_ino
    };
    assert_eq!(statx_inode(&mut child, own), inode(&mut child, own));
    assert_eq!(statx_inode(&mut parent, foreign), inode(&mut child, own));
}

/// The last close of a pidfd ends its epoll registration and closes its
/// shadow even while another thread of the process, which shares the
/// table, makes no call: that thread names the pidfd and holds nothing.
/// Reviewer regression from https://github.com/rrnewton/reverie/pull/1410.
#[test]
fn the_last_close_of_a_pidfd_ends_it_beside_an_idle_thread() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            epoll,
            libc::EPOLL_CTL_ADD,
            fd,
            libc::EPOLLIN as u32,
            91
        ),
        0
    );
    let shadow = pidfd_test_record(&parent, fd).shadow();
    let link = pidfd_test_shadow_link(&parent, fd);
    let _idle_thread = parent.thread_child(9).unwrap();
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_close,
            [fd as u64, 0, 0, 0, 0, 0]
        ),
        0
    );
    assert_eq!(
        pidfd_test_socket_descriptors(&link),
        0,
        "the closed pidfd's shadow and epoll key are closed"
    );
    pidfd_test_exit(&mut parent, &mut child);
    pidfd_test_reap(&mut parent, &memory, 2);
    let events = pidfd_test_epoll_wait(&mut parent, &memory, epoll);
    assert!(
        events.is_empty(),
        "last closed pidfd still reports {:?}; shadow_alive={}",
        events,
        shadow.upgrade().is_some()
    );
    assert!(shadow.upgrade().is_none());
}

/// So do a dup2 over a pidfd's last descriptor and a close_range of it,
/// beside an idle thread.
#[test]
fn replacing_or_closing_a_range_over_a_pidfd_ends_it_beside_an_idle_thread() {
    for operation in [libc::SYS_dup2, libc::SYS_close_range] {
        let root = TestDir::new();
        let memory = pidfd_test_memory();
        let (mut parent, mut child) = pidfd_test_family(&root, 2);
        let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
        let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
        assert_eq!(
            pidfd_test_epoll_ctl(
                &mut parent,
                &memory,
                epoll,
                libc::EPOLL_CTL_ADD,
                fd,
                libc::EPOLLIN as u32,
                92
            ),
            0
        );
        let shadow = pidfd_test_record(&parent, fd).shadow();
        let link = pidfd_test_shadow_link(&parent, fd);
        let _idle_thread = parent.thread_child(9).unwrap();
        let args = if operation == libc::SYS_dup2 {
            [epoll as u64, fd as u64, 0, 0, 0, 0]
        } else {
            [fd as u64, fd as u64, 0, 0, 0, 0]
        };
        let expected = if operation == libc::SYS_dup2 { fd } else { 0 };
        assert_eq!(
            pidfd_test_call(&mut parent, &memory, operation, args),
            expected,
            "syscall {operation}"
        );
        assert!(
            !parent.state.guest_pidfd(fd as i32).is_some(),
            "syscall {operation}"
        );
        assert_eq!(
            pidfd_test_socket_descriptors(&link),
            0,
            "syscall {operation}"
        );
        assert!(shadow.upgrade().is_none(), "syscall {operation}");
        pidfd_test_exit(&mut parent, &mut child);
        pidfd_test_reap(&mut parent, &memory, 2);
        assert!(
            pidfd_test_epoll_wait(&mut parent, &memory, epoll).is_empty(),
            "syscall {operation}"
        );
    }
}

/// A call that found a pidfd keeps it until the call ends, even when another
/// thread closes it meanwhile, as Linux's `fdget` keeps the file: its poll
/// shows the pidfd's readiness, never a stand-in's or a closed descriptor's.
/// The pidfd's shadow goes when the call ends.
#[test]
fn a_call_that_found_a_pidfd_keeps_it_when_another_thread_closes_it() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (parent, mut child) = pidfd_test_family(&root, 2);
    let parent = std::rc::Rc::new(std::cell::RefCell::new(parent));
    let fd = pidfd_test_open(&mut parent.borrow_mut(), &memory, 2, 0);
    let mut thread = parent.borrow().thread_child(9).unwrap();
    pidfd_test_exit(&mut parent.borrow_mut(), &mut child);
    let shadow = pidfd_test_record(&parent.borrow(), fd).shadow();
    let closer = parent.clone();
    COPY_REACHED_TEST_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            let memory = pidfd_test_memory();
            assert_eq!(
                pidfd_test_call(
                    &mut closer.borrow_mut(),
                    &memory,
                    libc::SYS_close,
                    [fd as u64, 0, 0, 0, 0, 0]
                ),
                0
            );
        }))
    });
    assert_eq!(
        pidfd_test_poll(&mut thread, &memory, fd),
        PIDFD_TEST_EXITED,
        "the poll found the pidfd before the close"
    );
    assert!(
        COPY_REACHED_TEST_HOOK.with(|hook| hook.borrow().is_none()),
        "the close ran inside the poll"
    );
    assert!(shadow.upgrade().is_none(), "the shadow goes with the call");
    assert_eq!(pidfd_test_poll(&mut thread, &memory, fd), libc::POLLNVAL);
}

/// A call that had not found a pidfd when another thread closed it finds it
/// closed, and the pidfd is gone at once.
#[test]
fn a_call_that_had_not_found_a_pidfd_finds_it_closed() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (parent, mut child) = pidfd_test_family(&root, 2);
    let parent = std::rc::Rc::new(std::cell::RefCell::new(parent));
    let fd = pidfd_test_open(&mut parent.borrow_mut(), &memory, 2, 0);
    let mut thread = parent.borrow().thread_child(9).unwrap();
    pidfd_test_exit(&mut parent.borrow_mut(), &mut child);
    let shadow = pidfd_test_record(&parent.borrow(), fd).shadow();
    let closer = parent.clone();
    let closed_shadow = shadow.clone();
    TABLE_RELEASED_TEST_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            let memory = pidfd_test_memory();
            assert_eq!(
                pidfd_test_call(
                    &mut closer.borrow_mut(),
                    &memory,
                    libc::SYS_close,
                    [fd as u64, 0, 0, 0, 0, 0]
                ),
                0
            );
            assert!(
                closed_shadow.upgrade().is_none(),
                "a call that has not found the pidfd holds nothing of it"
            );
        }))
    });
    assert_eq!(pidfd_test_poll(&mut thread, &memory, fd), libc::POLLNVAL);
    assert!(
        TABLE_RELEASED_TEST_HOOK.with(|hook| hook.borrow().is_none()),
        "the close ran inside the poll"
    );
    assert!(shadow.upgrade().is_none());
}

/// A dup2 of a pidfd onto itself, and duplications that fail, leave the
/// pidfd as it was.
#[test]
fn dup2_onto_itself_and_failed_duplications_keep_a_pidfd() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let record = pidfd_test_record(&parent, fd);
    let fd_arg = fd as u64;
    for (number, args, expected) in [
        (libc::SYS_dup2, [fd_arg, fd_arg, 0, 0, 0, 0], fd),
        (
            libc::SYS_dup3,
            [fd_arg, fd_arg, 0, 0, 0, 0],
            negative_errno(libc::EINVAL),
        ),
        (
            libc::SYS_dup2,
            [fd_arg, 1 << 20, 0, 0, 0, 0],
            negative_errno(libc::EBADF),
        ),
        (
            libc::SYS_fcntl,
            [fd_arg, libc::F_DUPFD as u64, u64::MAX, 0, 0, 0],
            negative_errno(libc::EINVAL),
        ),
    ] {
        assert_eq!(
            pidfd_test_call(&mut parent, &memory, number, args),
            expected,
            "syscall {number} {args:?}"
        );
        assert!(
            Arc::ptr_eq(&pidfd_test_record(&parent, fd), &record),
            "syscall {number} {args:?}"
        );
    }
    drop(record);
    pidfd_test_exit(&mut parent, &mut child);
    assert_eq!(pidfd_test_poll(&mut parent, &memory, fd), PIDFD_TEST_EXITED);
}

/// A descriptor number reused after a pidfd's close reports its new file,
/// in every thread of the process, never the closed pidfd's readiness.
#[test]
fn a_number_reused_after_a_pidfd_closes_reports_its_new_file() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let mut thread = parent.thread_child(9).unwrap();
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_close,
            [fd as u64, 0, 0, 0, 0, 0]
        ),
        0
    );
    assert_eq!(
        pidfd_test_call(&mut parent, &memory, libc::SYS_eventfd2, [0; 6]),
        fd,
        "the eventfd takes the pidfd's number"
    );
    pidfd_test_exit(&mut parent, &mut child);
    // An eventfd with a zero count is writable and not readable
    // (`eventfd_poll`, fs/eventfd.c).
    assert_eq!(pidfd_test_poll(&mut parent, &memory, fd), libc::POLLOUT);
    assert_eq!(pidfd_test_poll(&mut thread, &memory, fd), libc::POLLOUT);
}

/// The last task's exit ends its table's pidfds, as Linux's `exit_files`
/// closes them, even while something else holds the table.
#[test]
fn the_last_tasks_exit_ends_its_pidfds_while_an_observer_holds_its_table() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let shadow = pidfd_test_record(&parent, fd).shadow();
    let link = pidfd_test_shadow_link(&parent, fd);
    let _observer = parent.file_table.clone();
    parent.release_files_on_exit();
    assert!(shadow.upgrade().is_none());
    assert_eq!(pidfd_test_socket_descriptors(&link), 0);
}

/// An epoll registration of a pidfd lasts as Linux's does: one epoll's DEL
/// leaves the pidfd's registration in another, a registration by a closed
/// descriptor number lasts while another descriptor of the pidfd is open,
/// and the host descriptor that stands for a number in epoll closes with the
/// number's last registration.
#[test]
fn epoll_registrations_of_a_pidfd_last_as_linux_registrations_do() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let alias = pidfd_test_call(
        &mut parent,
        &memory,
        libc::SYS_dup,
        [fd as u64, 0, 0, 0, 0, 0],
    );
    let link = pidfd_test_shadow_link(&parent, fd);
    let first = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    let second = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    for (epoll, target, data) in [(first, fd, 1), (second, fd, 2), (second, alias, 3)] {
        assert_eq!(
            pidfd_test_epoll_ctl(
                &mut parent,
                &memory,
                epoll,
                libc::EPOLL_CTL_ADD,
                target,
                libc::EPOLLIN as u32,
                data
            ),
            0
        );
    }
    // The shadow, and a key for each of the two numbers.
    assert_eq!(pidfd_test_socket_descriptors(&link), 3);
    assert_eq!(
        pidfd_test_epoll_ctl(&mut parent, &memory, first, libc::EPOLL_CTL_DEL, fd, 0, 0),
        0
    );
    // The second epoll still names `fd`'s number.
    assert_eq!(pidfd_test_socket_descriptors(&link), 3);
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_close,
            [alias as u64, 0, 0, 0, 0, 0]
        ),
        0
    );
    pidfd_test_exit(&mut parent, &mut child);
    assert!(pidfd_test_epoll_wait(&mut parent, &memory, first).is_empty());
    let exited = libc::EPOLLIN as u32;
    assert_eq!(
        pidfd_test_epoll_wait(&mut parent, &memory, second),
        BTreeMap::from([(2, exited), (3, exited)]),
        "the closed number's registration lasts while the pidfd is open"
    );
    assert_eq!(
        pidfd_test_epoll_ctl(&mut parent, &memory, second, libc::EPOLL_CTL_DEL, fd, 0, 0),
        0
    );
    assert_eq!(pidfd_test_socket_descriptors(&link), 2);
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_dup2,
            [fd as u64, alias as u64, 0, 0, 0, 0]
        ),
        alias
    );
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            second,
            libc::EPOLL_CTL_DEL,
            alias,
            0,
            0
        ),
        0
    );
    assert_eq!(pidfd_test_socket_descriptors(&link), 1);
    assert!(pidfd_test_epoll_wait(&mut parent, &memory, second).is_empty());
}

/// The end of a pidfd removes its epoll registrations, as Linux's
/// `eventpoll_release` does when it releases the pidfd's open file
/// description, though a copy of its shadow is still open, as a fork of the
/// supervisor's process holds one until it execs: the host alone would keep
/// the registrations while the copy keeps the shadow's description, and
/// show the reap through them.
#[test]
fn a_closed_pidfd_leaves_no_epoll_registration_while_a_copy_of_its_shadow_is_open() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            epoll,
            libc::EPOLL_CTL_ADD,
            fd,
            libc::EPOLLIN as u32,
            5
        ),
        0
    );
    let shadow = pidfd_test_record(&parent, fd).readiness_fd();
    // SAFETY: the shadow is live; F_DUPFD_CLOEXEC returns a new descriptor.
    let copy = unsafe { libc::fcntl(shadow, libc::F_DUPFD_CLOEXEC, libc::STDERR_FILENO + 1) };
    assert!(copy >= 0);
    // SAFETY: fcntl returned a new descriptor that nothing else owns.
    let copy = unsafe { std::fs::File::from_raw_fd(copy) };
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_close,
            [fd as u64, 0, 0, 0, 0, 0]
        ),
        0
    );
    pidfd_test_exit(&mut parent, &mut child);
    pidfd_test_reap(&mut parent, &memory, 2);
    assert!(
        pidfd_test_epoll_wait(&mut parent, &memory, epoll).is_empty(),
        "the closed pidfd's registration is gone"
    );
    drop(copy);
}

/// The close of an epoll's last descriptor ends its registrations of a
/// pidfd beside an idle thread, whose snapshot still names the epoll: they
/// go with the epoll's open file description, not with the last reference
/// to it, and so do their host descriptors of the epoll.
#[test]
fn closing_an_epoll_ends_its_pidfd_registrations_beside_an_idle_thread() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let link = pidfd_test_shadow_link(&parent, fd);
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            epoll,
            libc::EPOLL_CTL_ADD,
            fd,
            libc::EPOLLIN as u32,
            3
        ),
        0
    );
    let _idle_thread = parent.thread_child(9).unwrap();
    assert_eq!(pidfd_test_socket_descriptors(&link), 2);
    assert_eq!(pidfd_test_record(&parent, fd).epoll_registrations(), 1);
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_close,
            [epoll as u64, 0, 0, 0, 0, 0]
        ),
        0
    );
    assert_eq!(pidfd_test_socket_descriptors(&link), 1);
    assert_eq!(pidfd_test_record(&parent, fd).epoll_registrations(), 0);
}

/// So does the exit of a fork whose table held the epoll's last
/// descriptor, beside the parent's idle thread, whose snapshot still names
/// the epoll.
#[test]
fn a_forks_exit_with_an_epolls_last_descriptor_ends_its_pidfd_registrations() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let link = pidfd_test_shadow_link(&parent, fd);
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            epoll,
            libc::EPOLL_CTL_ADD,
            fd,
            libc::EPOLLIN as u32,
            2
        ),
        0
    );
    let _idle_thread = parent.thread_child(9).unwrap();
    let mut forked = parent.fork_child(3, false, false).unwrap();
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_close,
            [epoll as u64, 0, 0, 0, 0, 0]
        ),
        0
    );
    assert_eq!(
        pidfd_test_socket_descriptors(&link),
        2,
        "the fork's descriptor keeps the epoll"
    );
    forked.release_files_on_exit();
    assert_eq!(pidfd_test_socket_descriptors(&link), 1);
}

/// A call that found an epoll before another thread closed its last
/// descriptor still makes its ADD of a pidfd, as Linux's `fdget` keeps the
/// epoll for the call, but the registration ends with the epoll's open file
/// description: no host descriptor of the shadow or the epoll stays behind.
#[test]
fn an_add_of_a_pidfd_to_an_epoll_another_thread_closed_meanwhile_leaves_nothing() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (parent, _child) = pidfd_test_family(&root, 2);
    let parent = std::rc::Rc::new(std::cell::RefCell::new(parent));
    let fd = pidfd_test_open(&mut parent.borrow_mut(), &memory, 2, 0);
    let link = pidfd_test_shadow_link(&parent.borrow(), fd);
    let epoll = pidfd_test_call(
        &mut parent.borrow_mut(),
        &memory,
        libc::SYS_epoll_create1,
        [0; 6],
    );
    let mut thread = parent.borrow().thread_child(9).unwrap();
    let closer = parent.clone();
    COPY_REACHED_TEST_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            let memory = pidfd_test_memory();
            assert_eq!(
                pidfd_test_call(
                    &mut closer.borrow_mut(),
                    &memory,
                    libc::SYS_close,
                    [epoll as u64, 0, 0, 0, 0, 0]
                ),
                0
            );
        }))
    });
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut thread,
            &memory,
            epoll,
            libc::EPOLL_CTL_ADD,
            fd,
            libc::EPOLLIN as u32,
            1
        ),
        0
    );
    assert!(
        COPY_REACHED_TEST_HOOK.with(|hook| hook.borrow().is_none()),
        "the close ran during the ADD"
    );
    assert_eq!(pidfd_test_socket_descriptors(&link), 1);
    assert_eq!(
        pidfd_test_record(&parent.borrow(), fd).epoll_registrations(),
        0
    );
}

/// Sends `fd` in an `SCM_RIGHTS` message through a new socket pair, and
/// returns the descriptor that receiving it gives.
fn pidfd_test_pass_right(executor: &mut ElfExecutor, memory: &GuestMemory, fd: i64) -> i64 {
    assert_eq!(
        pidfd_test_call(
            executor,
            memory,
            libc::SYS_socketpair,
            [
                libc::AF_UNIX as u64,
                libc::SOCK_STREAM as u64,
                0,
                PIDFD_TEST_PAIR,
                0,
                0
            ],
        ),
        0
    );
    let mut pair = [0_u8; 8];
    memory.read_raw(PIDFD_TEST_PAIR, &mut pair).unwrap();
    let sender = i32::from_ne_bytes(pair[..4].try_into().unwrap());
    let receiver = i32::from_ne_bytes(pair[4..].try_into().unwrap());
    memory.write_raw(PIDFD_TEST_BYTE, b"x").unwrap();
    let iov = libc::iovec {
        iov_base: PIDFD_TEST_BYTE as *mut libc::c_void,
        iov_len: 1,
    };
    assert_eq!(
        write_struct(&ProviderMemory(memory), PIDFD_TEST_IOV, &iov),
        0
    );
    let control = rights_control(&[fd as libc::c_int]);
    // SAFETY: msghdr is plain data; a zeroed one names nothing.
    let mut message = unsafe { std::mem::zeroed::<libc::msghdr>() };
    message.msg_iov = PIDFD_TEST_IOV as *mut libc::iovec;
    message.msg_iovlen = 1;
    message.msg_control = PIDFD_TEST_CONTROL as *mut libc::c_void;
    message.msg_controllen = control.len();
    for (socket, number, contents) in [
        (sender, libc::SYS_sendmsg, control.clone()),
        (receiver, libc::SYS_recvmsg, vec![0; control.len()]),
    ] {
        memory.write_raw(PIDFD_TEST_CONTROL, &contents).unwrap();
        assert_eq!(
            write_struct(
                &ProviderMemory(memory),
                PIDFD_TEST_MESSAGE,
                &GuestMsghdr::from(&message)
            ),
            0
        );
        assert_eq!(
            pidfd_test_call(
                executor,
                memory,
                number,
                [socket as u64, PIDFD_TEST_MESSAGE, 0, 0, 0, 0]
            ),
            1,
            "syscall {number}"
        );
    }
    let mut received = [0_u8; 4];
    memory
        .read_raw(
            PIDFD_TEST_CONTROL + std::mem::size_of::<libc::cmsghdr>() as u64,
            &mut received,
        )
        .unwrap();
    for socket in [sender, receiver] {
        assert_eq!(
            pidfd_test_call(
                executor,
                memory,
                libc::SYS_close,
                [socket as u64, 0, 0, 0, 0, 0]
            ),
            0
        );
    }
    i64::from(i32::from_ne_bytes(received))
}

/// An epoll that an `SCM_RIGHTS` message carried outlives every descriptor
/// of it in the sender's table while the receiver holds it, and so does its
/// registration of a pidfd, as Linux's does: the received descriptor's ADD
/// finds it (EEXIST), its DEL removes it, a new ADD makes one registration,
/// not two, and the receiver's last close ends the epoll and its
/// registration.
#[test]
fn a_pidfd_registration_in_an_epoll_passed_in_scm_rights_lasts_until_the_receivers_last_close() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let link = pidfd_test_shadow_link(&parent, fd);
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    let control = |parent: &mut ElfExecutor, epoll: i64, operation: libc::c_int, data: u64| {
        pidfd_test_epoll_ctl(
            parent,
            &memory,
            epoll,
            operation,
            fd,
            libc::EPOLLIN as u32,
            data,
        )
    };
    assert_eq!(control(&mut parent, epoll, libc::EPOLL_CTL_ADD, 4), 0);
    let received = pidfd_test_pass_right(&mut parent, &memory, epoll);
    assert!(received >= 0);
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_close,
            [epoll as u64, 0, 0, 0, 0, 0]
        ),
        0
    );
    assert_eq!(
        pidfd_test_socket_descriptors(&link),
        2,
        "the received epoll keeps the registration"
    );
    assert_eq!(
        control(&mut parent, received, libc::EPOLL_CTL_ADD, 5),
        negative_errno(libc::EEXIST)
    );
    assert_eq!(control(&mut parent, received, libc::EPOLL_CTL_DEL, 0), 0);
    assert_eq!(control(&mut parent, received, libc::EPOLL_CTL_ADD, 5), 0);
    pidfd_test_exit(&mut parent, &mut child);
    assert_eq!(
        pidfd_test_epoll_wait(&mut parent, &memory, received),
        BTreeMap::from([(5, libc::EPOLLIN as u32)])
    );
    pidfd_test_close(&mut parent, &memory, received);
    assert_eq!(
        (
            pidfd_test_record(&parent, fd).epoll_registrations(),
            pidfd_test_socket_descriptors(&link),
        ),
        (0, 1),
        "the receiver's last close ends the epoll and its registration"
    );
}

/// An `SCM_RIGHTS` message makes another descriptor of the same epoll open
/// file description, so closing the epoll's original descriptor leaves the
/// pidfd's registration, and its ADD/DEL identity, to the received one: its
/// DEL removes it, a new ADD replaces it, and the exit and the reap show
/// through the replacement alone. Reviewer regression from
/// https://github.com/rrnewton/reverie/pull/1410.
#[test]
fn an_epoll_passed_in_scm_rights_keeps_its_pidfd_registration_after_its_original_closes() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
    assert!(pidfd >= 0);
    let original = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert!(original >= 0);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            original,
            libc::EPOLL_CTL_ADD,
            pidfd,
            libc::EPOLLIN as u32,
            141,
        ),
        0
    );
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_socketpair,
            [
                libc::AF_UNIX as u64,
                libc::SOCK_DGRAM as u64,
                0,
                PIDFD_TEST_PAIR,
                0,
                0,
            ],
        ),
        0
    );
    let [sender, receiver]: [libc::c_int; 2] = read_struct(&memory, PIDFD_TEST_PAIR);
    memory.write_raw(PIDFD_TEST_BYTE, b"x").unwrap();
    let iov = libc::iovec {
        iov_base: PIDFD_TEST_BYTE as usize as *mut libc::c_void,
        iov_len: 1,
    };
    assert_eq!(
        write_struct(&ProviderMemory(&memory), PIDFD_TEST_IOV, &iov),
        0
    );
    let control = rights_control(&[original as libc::c_int]);
    assert!(control.len() <= RIGHTS_CONTROL_CAPACITY);
    memory.write_raw(PIDFD_TEST_CONTROL, &control).unwrap();
    // SAFETY: msghdr is plain data, and its pointer fields below name guest
    // addresses which the executor copies before calling the host.
    let mut message = unsafe { std::mem::zeroed::<libc::msghdr>() };
    message.msg_iov = PIDFD_TEST_IOV as usize as *mut libc::iovec;
    message.msg_iovlen = 1;
    message.msg_control = PIDFD_TEST_CONTROL as usize as *mut libc::c_void;
    message.msg_controllen = control.len();
    assert_eq!(
        write_struct(
            &ProviderMemory(&memory),
            PIDFD_TEST_MESSAGE,
            &GuestMsghdr::from(&message)
        ),
        0
    );
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_sendmsg,
            [sender as u64, PIDFD_TEST_MESSAGE, 0, 0, 0, 0],
        ),
        1,
        "sending the epoll transfers its open file description"
    );

    memory
        .write_raw(PIDFD_TEST_CONTROL, &[0_u8; RIGHTS_CONTROL_CAPACITY])
        .unwrap();
    message.msg_controllen = RIGHTS_CONTROL_CAPACITY;
    assert_eq!(
        write_struct(
            &ProviderMemory(&memory),
            PIDFD_TEST_MESSAGE,
            &GuestMsghdr::from(&message)
        ),
        0
    );
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_recvmsg,
            [
                receiver as u64,
                PIDFD_TEST_MESSAGE,
                libc::MSG_DONTWAIT as u64,
                0,
                0,
                0,
            ],
        ),
        1
    );
    let received: libc::msghdr = read_struct(&memory, PIDFD_TEST_MESSAGE);
    assert_eq!(received.msg_flags & libc::MSG_CTRUNC, 0);
    let mut control = vec![0_u8; received.msg_controllen];
    memory.read_raw(PIDFD_TEST_CONTROL, &mut control).unwrap();
    let rights = control_rights(&control);
    assert_eq!(rights.len(), 1);
    let imported = i64::from(rights[0]);
    assert_ne!(imported, original);
    assert!(pidfd_test_epoll_wait(&mut parent, &memory, imported).is_empty());

    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_close,
            [original as u64, 0, 0, 0, 0, 0],
        ),
        0
    );
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            imported,
            libc::EPOLL_CTL_DEL,
            pidfd,
            0,
            0,
        ),
        0,
        "the received epoll must still find the original pidfd registration"
    );
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            imported,
            libc::EPOLL_CTL_ADD,
            pidfd,
            libc::EPOLLIN as u32,
            142,
        ),
        0
    );
    pidfd_test_exit(&mut parent, &mut child);
    assert_eq!(
        pidfd_test_epoll_wait(&mut parent, &memory, imported),
        BTreeMap::from([(142, libc::EPOLLIN as u32)]),
        "the replacement registration reports the exit, without the deleted one"
    );
    pidfd_test_reap(&mut parent, &memory, 2);
    assert_eq!(
        pidfd_test_epoll_wait(&mut parent, &memory, imported),
        BTreeMap::from([(142, (libc::EPOLLIN | libc::EPOLLHUP) as u32)])
    );
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            imported,
            libc::EPOLL_CTL_DEL,
            pidfd,
            0,
            0,
        ),
        0
    );
    assert!(pidfd_test_epoll_wait(&mut parent, &memory, imported).is_empty());
}

/// An ADD of a pidfd that cannot keep its host descriptor of the epoll, for
/// the pidfd's end to remove the registration through, fails as Linux's
/// `epoll_ctl` fails an allocation, ENOMEM, and leaves nothing behind.
#[test]
fn an_epoll_add_of_a_pidfd_that_cannot_keep_its_epoll_fails_with_enomem() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let link = pidfd_test_shadow_link(&parent, fd);
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    let add = |parent: &mut ElfExecutor| {
        pidfd_test_epoll_ctl(
            parent,
            &memory,
            epoll,
            libc::EPOLL_CTL_ADD,
            fd,
            libc::EPOLLIN as u32,
            6,
        )
    };
    EPOLL_COPY_FAILS_TEST_HOOK.with(|fails| fails.set(true));
    assert_eq!(add(&mut parent), negative_errno(libc::ENOMEM));
    assert_eq!(pidfd_test_socket_descriptors(&link), 1);
    assert_eq!(pidfd_test_record(&parent, fd).epoll_registrations(), 0);
    pidfd_test_exit(&mut parent, &mut child);
    assert!(
        pidfd_test_epoll_wait(&mut parent, &memory, epoll).is_empty(),
        "the failed ADD registered nothing"
    );
    assert_eq!(add(&mut parent), 0);
    assert_eq!(pidfd_test_socket_descriptors(&link), 2);
    assert_eq!(
        pidfd_test_epoll_wait(&mut parent, &memory, epoll),
        BTreeMap::from([(6, libc::EPOLLIN as u32)])
    );
}

/// Epoll controls of a pidfd that fail leave no host descriptor of its
/// shadow behind, as Linux's leave nothing: here 32 DELs of numbers the
/// epoll does not name. Reviewer regression from
/// https://github.com/rrnewton/reverie/pull/1410.
#[test]
fn failed_epoll_controls_of_a_pidfd_leave_no_shadow_descriptor() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    let raw = pidfd_test_record(&parent, fd).readiness_fd();
    let link = std::fs::read_link(format!("/proc/self/fd/{raw}")).unwrap();
    let count = || {
        std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| std::fs::read_link(entry.path()).ok().as_ref() == Some(&link))
            .count()
    };
    let before = count();
    for alias in 100..132 {
        assert_eq!(
            pidfd_test_call(
                &mut parent,
                &memory,
                libc::SYS_dup2,
                [fd as u64, alias as u64, 0, 0, 0, 0]
            ),
            alias
        );
        assert_eq!(
            pidfd_test_epoll_ctl(
                &mut parent,
                &memory,
                epoll,
                libc::EPOLL_CTL_DEL,
                alias,
                0,
                0
            ),
            negative_errno(libc::ENOENT)
        );
        assert_eq!(
            pidfd_test_call(
                &mut parent,
                &memory,
                libc::SYS_close,
                [alias as u64, 0, 0, 0, 0, 0]
            ),
            0
        );
    }
    assert_eq!(
        count(),
        before,
        "failed DELs must not retain shadow duplicates"
    );
    // Nor do a MOD of a number the epoll does not name, or an ADD that fails.
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            epoll,
            libc::EPOLL_CTL_MOD,
            fd,
            libc::EPOLLIN as u32,
            0
        ),
        negative_errno(libc::ENOENT)
    );
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            epoll,
            libc::EPOLL_CTL_ADD,
            fd,
            (libc::EPOLLIN | libc::EPOLLEXCLUSIVE | libc::EPOLLRDHUP) as u32,
            0
        ),
        negative_errno(libc::EINVAL)
    );
    assert_eq!(count(), before);
}

/// An epoll that closes without a DEL ends its registrations of a pidfd, as
/// Linux frees an eventpoll's registrations with it, and with them the host
/// descriptors that stood for the registrations' numbers: here 32 epolls,
/// each closed before its registration's number. Reviewer regression from
/// https://github.com/rrnewton/reverie/pull/1410.
#[test]
fn closed_epolls_leave_no_shadow_descriptor_of_a_pidfd() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    assert!(fd >= 0);
    let link = pidfd_test_shadow_link(&parent, fd);
    assert_eq!(pidfd_test_socket_descriptors(&link), 1);
    for alias in 100..132 {
        assert_eq!(
            pidfd_test_call(
                &mut parent,
                &memory,
                libc::SYS_dup2,
                [fd as u64, alias, 0, 0, 0, 0]
            ),
            alias as i64
        );
        let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
        assert!(epoll >= 0);
        assert_eq!(
            pidfd_test_epoll_ctl(
                &mut parent,
                &memory,
                epoll,
                libc::EPOLL_CTL_ADD,
                alias as i64,
                libc::EPOLLIN as u32,
                alias
            ),
            0
        );
        for closing in [epoll as u64, alias] {
            assert_eq!(
                pidfd_test_call(
                    &mut parent,
                    &memory,
                    libc::SYS_close,
                    [closing, 0, 0, 0, 0, 0]
                ),
                0
            );
        }
    }
    assert_eq!(
        pidfd_test_socket_descriptors(&link),
        1,
        "closed epolls must not leave shadow keys behind"
    );
}

/// A registration of a pidfd lasts while any descriptor of its epoll does,
/// a dup's or a fork's, as Linux's eventpoll lives while its file does, and
/// ends with the last of them, though the registration's own number closed
/// first; the end of one epoll leaves the number's registration in another.
#[test]
fn an_epoll_registration_of_a_pidfd_lasts_while_an_alias_of_the_epoll_does() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let link = pidfd_test_shadow_link(&parent, fd);
    let alias = pidfd_test_call(
        &mut parent,
        &memory,
        libc::SYS_dup,
        [fd as u64, 0, 0, 0, 0, 0],
    );
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    let other = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    let add = |parent: &mut ElfExecutor, target: i64, data: u64| {
        assert_eq!(
            pidfd_test_epoll_ctl(
                parent,
                &memory,
                target,
                libc::EPOLL_CTL_ADD,
                alias,
                libc::EPOLLIN as u32,
                data
            ),
            0
        );
    };
    let close = |parent: &mut ElfExecutor, closing: i64| {
        assert_eq!(
            pidfd_test_call(
                parent,
                &memory,
                libc::SYS_close,
                [closing as u64, 0, 0, 0, 0, 0]
            ),
            0
        );
    };
    add(&mut parent, epoll, 7);
    let epoll_dup = pidfd_test_call(
        &mut parent,
        &memory,
        libc::SYS_dup,
        [epoll as u64, 0, 0, 0, 0, 0],
    );
    close(&mut parent, alias);
    close(&mut parent, epoll);
    // The shadow, and the key of the closed number, which only the epoll's
    // dup still names.
    assert_eq!(
        pidfd_test_socket_descriptors(&link),
        2,
        "the epoll's dup keeps the registration"
    );
    // The number again, now also in the other epoll.
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_dup2,
            [fd as u64, alias as u64, 0, 0, 0, 0]
        ),
        alias
    );
    add(&mut parent, other, 8);
    let mut forked = parent.fork_child(3, false, false).unwrap();
    pidfd_test_exit(&mut parent, &mut child);
    let exited = libc::EPOLLIN as u32;
    assert_eq!(
        pidfd_test_epoll_wait(&mut parent, &memory, epoll_dup),
        BTreeMap::from([(7, exited)])
    );
    close(&mut parent, epoll_dup);
    // The fork's descriptor of the first epoll ends with its files, and the
    // first epoll with it; the other epoll's registration remains.
    forked.release_files_on_exit();
    assert_eq!(pidfd_test_socket_descriptors(&link), 2);
    assert_eq!(
        pidfd_test_epoll_wait(&mut parent, &memory, other),
        BTreeMap::from([(8, exited)])
    );
    close(&mut parent, other);
    assert_eq!(pidfd_test_socket_descriptors(&link), 1);
}

/// The last task's exit ends its epolls' registrations of a pidfd, as
/// Linux's `exit_files` frees the epolls, even while something else holds
/// its table and another process holds the pidfd.
#[test]
fn the_last_tasks_exit_ends_its_epolls_pidfd_registrations_while_an_observer_holds_its_table() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let link = pidfd_test_shadow_link(&parent, fd);
    let mut forked = parent.fork_child(3, false, false).unwrap();
    let epoll = pidfd_test_call(&mut forked, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut forked,
            &memory,
            epoll,
            libc::EPOLL_CTL_ADD,
            fd,
            libc::EPOLLIN as u32,
            0
        ),
        0
    );
    assert_eq!(pidfd_test_socket_descriptors(&link), 2);
    let _observer = forked.file_table.clone();
    forked.release_files_on_exit();
    assert_eq!(pidfd_test_socket_descriptors(&link), 1);
}

/// Exec keeps a pidfd's descriptors that are not close-on-exec, and the
/// pidfd with them. Reviewer test from
/// https://github.com/rrnewton/reverie/pull/1410.
#[test]
fn exec_keeps_the_pidfds_that_are_not_close_on_exec() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let keep = pidfd_test_call(
        &mut parent,
        &memory,
        libc::SYS_dup,
        [fd as u64, 0, 0, 0, 0, 0],
    );
    let clo = pidfd_test_call(
        &mut parent,
        &memory,
        libc::SYS_fcntl,
        [fd as u64, libc::F_DUPFD_CLOEXEC as u64, 30, 0, 0, 0],
    );
    let shadow = pidfd_test_record(&parent, fd).shadow();
    parent.replace_after_exec(test_state(&root.0)).unwrap();
    assert!(!parent.state.guest_pidfd(fd as i32).is_some());
    assert!(!parent.state.guest_pidfd(clo as i32).is_some());
    assert!(parent.state.guest_pidfd(keep as i32).is_some());
    assert!(shadow.upgrade().is_some());
    assert_eq!(pidfd_test_poll(&mut parent, &memory, keep), 0);
    pidfd_test_exit(&mut parent, &mut child);
    assert_eq!(
        pidfd_test_poll(&mut parent, &memory, keep),
        PIDFD_TEST_EXITED
    );
    pidfd_test_reap(&mut parent, &memory, 2);
    assert_eq!(
        pidfd_test_poll(&mut parent, &memory, keep),
        PIDFD_TEST_REAPED
    );
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_close,
            [keep as u64, 0, 0, 0, 0, 0]
        ),
        0
    );
    assert!(shadow.upgrade().is_none());
}

/// Edge-triggered and one-shot epoll registrations of a pidfd report the
/// exit once and the reap once, and a MOD rearms a one-shot registration;
/// none reports what a pidfd never does. Reviewer test from
/// https://github.com/rrnewton/reverie/pull/1410.
#[test]
fn epoll_edge_and_one_shot_registrations_of_a_pidfd_report_as_linux_does() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let alias = pidfd_test_call(
        &mut parent,
        &memory,
        libc::SYS_dup,
        [fd as u64, 0, 0, 0, 0, 0],
    );
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    let mask = (libc::EPOLLIN | libc::EPOLLOUT | libc::EPOLLRDHUP | libc::EPOLLPRI) as u32;
    for (target, modifier, data) in [(fd, libc::EPOLLET, 1), (alias, libc::EPOLLONESHOT, 2)] {
        assert_eq!(
            pidfd_test_epoll_ctl(
                &mut parent,
                &memory,
                epoll,
                libc::EPOLL_CTL_ADD,
                target,
                mask | modifier as u32,
                data
            ),
            0
        );
    }
    assert!(pidfd_test_epoll_wait(&mut parent, &memory, epoll).is_empty());
    pidfd_test_exit(&mut parent, &mut child);
    assert_eq!(
        pidfd_test_epoll_wait(&mut parent, &memory, epoll),
        BTreeMap::from([(1, libc::EPOLLIN as u32), (2, libc::EPOLLIN as u32)])
    );
    assert!(pidfd_test_epoll_wait(&mut parent, &memory, epoll).is_empty());
    pidfd_test_reap(&mut parent, &memory, 2);
    let reaped = (libc::EPOLLIN | libc::EPOLLHUP) as u32;
    assert_eq!(
        pidfd_test_epoll_wait(&mut parent, &memory, epoll),
        BTreeMap::from([(1, reaped)])
    );
    assert!(pidfd_test_epoll_wait(&mut parent, &memory, epoll).is_empty());
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            epoll,
            libc::EPOLL_CTL_MOD,
            alias,
            mask | libc::EPOLLONESHOT as u32,
            2
        ),
        0
    );
    assert_eq!(
        pidfd_test_epoll_wait(&mut parent, &memory, epoll),
        BTreeMap::from([(2, reaped)])
    );
    assert!(pidfd_test_epoll_wait(&mut parent, &memory, epoll).is_empty());
}

/// The refusal of a pidfd in an `SCM_RIGHTS` message changes nothing, as
/// the typed refusal promises: a pipe right earlier in the same message is
/// not marked as exported, so its owner can still be set. Reviewer
/// regression from https://github.com/rrnewton/reverie/pull/1410.
#[test]
fn a_refused_pidfd_right_leaves_the_rights_before_it_unexported() {
    let root = TestDir::new();
    let mut memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let [pipe, _] = owner_test_pipe(&mut parent.state);
    let mut control = rights_control(&[pipe, fd as i32]);
    assert_eq!(
        translate_outgoing_control(&mut control, &mut parent.state, -1),
        Err(negative_errno(libc::ENOSYS))
    );
    assert_eq!(parent.state.pidfd_refusal, Some(PIDFD_RIGHTS_REFUSAL));
    assert_eq!(
        owner_test_call(&mut memory, &mut parent.state, pipe, libc::F_SETOWN, 0),
        0,
        "typed pidfd refusal promises changed nothing"
    );
}

/// `pidfd_open` of a live thread that leads no thread group is ENOENT, as
/// Linux's `pidfd_prepare` answers when the pid has no thread group leader
/// link (kernel/fork.c:1844 in v6.17,
/// https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/kernel/fork.c?h=v6.17#n1844);
/// a native probe of a live thread measures errno 2. Reviewer regression
/// from https://github.com/rrnewton/reverie/pull/1410.
#[test]
fn pidfd_open_of_a_thread_that_leads_no_group_is_enoent() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    let _thread = parent.thread_child(9).unwrap();
    assert_eq!(
        pidfd_test_open(&mut parent, &memory, 9, 0),
        negative_errno(libc::ENOENT)
    );
}
#[test]
fn astra_aa_transferred_epoll_close_releases_private_descriptors() {
    if pidfd_test_run_isolated("astra_aa_transferred_epoll_close_releases_private_descriptors") {
        return;
    }
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    assert!(fd >= 0);
    let link = pidfd_test_shadow_link(&parent, fd);
    let epoll_link = std::path::Path::new("anon_inode:[eventpoll]");
    let before = pidfd_test_socket_descriptors(epoll_link);
    for _ in 0..32 {
        let original = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
        assert!(original >= 0);
        assert_eq!(
            pidfd_test_epoll_ctl(
                &mut parent,
                &memory,
                original,
                libc::EPOLL_CTL_ADD,
                fd,
                libc::EPOLLIN as u32,
                1
            ),
            0
        );
        let received = pidfd_test_pass_right(&mut parent, &memory, original);
        for closing in [original, received] {
            assert_eq!(
                pidfd_test_call(
                    &mut parent,
                    &memory,
                    libc::SYS_close,
                    [closing as u64, 0, 0, 0, 0, 0]
                ),
                0
            );
        }
    }
    assert_eq!(
        (
            pidfd_test_record(&parent, fd).epoll_registrations(),
            pidfd_test_socket_descriptors(epoll_link) - before,
            pidfd_test_socket_descriptors(&link)
        ),
        (0, 0, 1),
        "no transferred epoll survives, so no private registration or epoll descriptor may remain"
    );
}

#[test]
fn astra_aa_del_through_imported_epoll_releases_its_record() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let link = pidfd_test_shadow_link(&parent, fd);
    let original = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            original,
            libc::EPOLL_CTL_ADD,
            fd,
            libc::EPOLLIN as u32,
            1
        ),
        0
    );
    let received = pidfd_test_pass_right(&mut parent, &memory, original);
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_close,
            [original as u64, 0, 0, 0, 0, 0]
        ),
        0
    );
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            received,
            libc::EPOLL_CTL_DEL,
            fd,
            0,
            0
        ),
        0
    );
    assert_eq!(
        (
            pidfd_test_record(&parent, fd).epoll_registrations(),
            pidfd_test_socket_descriptors(&link)
        ),
        (0, 1),
        "successful imported DEL must release the original registration and key"
    );
}

#[test]
fn astra_aa_distinct_imported_epolls_keep_the_correct_cleanup_record() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let mut imported = Vec::new();
    for _ in 0..2 {
        let original = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
        let received = pidfd_test_pass_right(&mut parent, &memory, original);
        assert_eq!(
            pidfd_test_call(
                &mut parent,
                &memory,
                libc::SYS_close,
                [original as u64, 0, 0, 0, 0, 0]
            ),
            0
        );
        imported.push(received);
    }
    for (index, epoll) in imported.iter().enumerate() {
        assert_eq!(
            pidfd_test_epoll_ctl(
                &mut parent,
                &memory,
                *epoll,
                libc::EPOLL_CTL_ADD,
                fd,
                libc::EPOLLIN as u32,
                101 + index as u64
            ),
            0
        );
    }
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            imported[1],
            libc::EPOLL_CTL_DEL,
            fd,
            0,
            0
        ),
        0
    );
    let shadow = pidfd_test_record(&parent, fd).readiness_fd();
    // SAFETY: duplicate the live shadow, as a fork of the supervisor would.
    let raw_copy = unsafe { libc::fcntl(shadow, libc::F_DUPFD_CLOEXEC, 3) };
    assert!(raw_copy >= 0);
    // SAFETY: the duplicate is new and owned by this frame.
    let _copy = unsafe { std::fs::File::from_raw_fd(raw_copy) };
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_close,
            [fd as u64, 0, 0, 0, 0, 0]
        ),
        0
    );
    pidfd_test_exit(&mut parent, &mut child);
    pidfd_test_reap(&mut parent, &memory, 2);
    assert!(pidfd_test_epoll_wait(&mut parent, &memory, imported[1]).is_empty());
    let events = pidfd_test_epoll_wait(&mut parent, &memory, imported[0]);
    assert!(
        events.is_empty(),
        "last-closed pidfd still registered in first imported epoll: {events:?}"
    );
}
// Reviewer regressions for https://github.com/rrnewton/reverie/pull/1410.
// Include in the existing executor tests module beside pidfd_tests.rs.
// Linux's fdget keeps an epoll and its existing registrations alive for a
// control operation that acquired it before another thread's last close.
fn reviewer_inflight_epoll_control_survives_last_close(operation: libc::c_int) {
    assert!(matches!(
        operation,
        libc::EPOLL_CTL_MOD | libc::EPOLL_CTL_DEL
    ));
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (parent, _child) = pidfd_test_family(&root, 2);
    let parent = std::rc::Rc::new(std::cell::RefCell::new(parent));
    let fd = pidfd_test_open(&mut parent.borrow_mut(), &memory, 2, 0);
    assert!(fd >= 0);
    let link = pidfd_test_shadow_link(&parent.borrow(), fd);
    let epoll = pidfd_test_call(
        &mut parent.borrow_mut(),
        &memory,
        libc::SYS_epoll_create1,
        [0; 6],
    );
    assert!(epoll >= 0);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent.borrow_mut(),
            &memory,
            epoll,
            libc::EPOLL_CTL_ADD,
            fd,
            libc::EPOLLIN as u32,
            1,
        ),
        0,
        "the registration exists before the control call starts"
    );
    assert_eq!(
        pidfd_test_record(&parent.borrow(), fd).epoll_registrations(),
        1
    );
    // The thread shares the table and sees the already-registered epoll.
    let mut thread = parent.borrow().thread_child(9).unwrap();
    let closer = parent.clone();
    let closed = std::rc::Rc::new(std::cell::Cell::new(false));
    let hook_closed = closed.clone();
    COPY_REACHED_TEST_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            let memory = pidfd_test_memory();
            assert_eq!(
                pidfd_test_call(
                    &mut closer.borrow_mut(),
                    &memory,
                    libc::SYS_close,
                    [epoll as u64, 0, 0, 0, 0, 0],
                ),
                0
            );
            hook_closed.set(true);
        }));
    });
    // epoll_ctl first reaches epoll_fd. The hook closes its last table
    // entry at that point, while the caller still owns its fdget copy.
    let result = pidfd_test_epoll_ctl(
        &mut thread,
        &memory,
        epoll,
        operation,
        fd,
        libc::EPOLLIN as u32,
        2,
    );
    assert!(
        closed.get(),
        "the last close ran inside operation {operation}"
    );
    assert!(COPY_REACHED_TEST_HOOK.with(|hook| hook.borrow().is_none()));
    assert_eq!(
        result, 0,
        "operation {operation} must find the registration in its fdget-kept epoll"
    );
    assert_eq!(
        pidfd_test_record(&parent.borrow(), fd).epoll_registrations(),
        0,
        "the epoll and its registrations end after the in-flight call returns"
    );
    assert_eq!(pidfd_test_socket_descriptors(&link), 1);
}

#[test]
fn reviewer_inflight_epoll_mod_survives_last_logical_close() {
    reviewer_inflight_epoll_control_survives_last_close(libc::EPOLL_CTL_MOD);
}

#[test]
fn reviewer_inflight_epoll_del_survives_last_logical_close() {
    reviewer_inflight_epoll_control_survives_last_close(libc::EPOLL_CTL_DEL);
}
/// An epoll_wait that has reached the epoll holds its open file description
/// for the call. Closing the last guest epoll descriptor must not discard the
/// pidfd's cleanup registration while that call can still observe the epoll.
/// The subsequent final pidfd close removes its interest, including when a
/// supervisor fork would keep a native copy of the private shadow alive.
/// Reviewer regression for https://github.com/rrnewton/reverie/pull/1410 at
/// aa559a3ab9baf8c672d7643862b4de4d5d310691.
#[test]
fn reviewer_inflight_epoll_wait_has_no_pidfd_ghost_after_both_logical_closes() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (parent, mut child) = pidfd_test_family(&root, 2);
    let parent = std::rc::Rc::new(std::cell::RefCell::new(parent));
    let fd = pidfd_test_open(&mut parent.borrow_mut(), &memory, 2, 0);
    assert!(fd >= 0);
    let epoll = pidfd_test_call(
        &mut parent.borrow_mut(),
        &memory,
        libc::SYS_epoll_create1,
        [0; 6],
    );
    assert!(epoll >= 0);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent.borrow_mut(),
            &memory,
            epoll,
            libc::EPOLL_CTL_ADD,
            fd,
            libc::EPOLLIN as u32,
            0x1410,
        ),
        0
    );

    // A native File duplicate keeps the socket OFD, not the Rust pidfd
    // record. Holding an Arc<GuestPidfd> here would delay the logical close
    // legitimately and would fail to exercise the defect.
    let record = pidfd_test_record(&parent.borrow(), fd);
    let shadow = record.shadow();
    // SAFETY: the record owns a live shadow descriptor; fcntl returns a new
    // descriptor owned by this test alone.
    let copied = unsafe {
        libc::fcntl(
            record.readiness_fd(),
            libc::F_DUPFD_CLOEXEC,
            libc::STDERR_FILENO + 1,
        )
    };
    assert!(copied >= 0);
    // SAFETY: fcntl returned a new descriptor that nothing else owns.
    let shadow_copy = unsafe { std::fs::File::from_raw_fd(copied) };
    drop(record);

    let mut thread = parent.borrow().thread_child(9).unwrap();
    pidfd_test_exit(&mut parent.borrow_mut(), &mut child);
    assert_eq!(
        pidfd_test_epoll_wait(&mut parent.borrow_mut(), &memory, epoll),
        BTreeMap::from([(0x1410, libc::EPOLLIN as u32)]),
        "positive control: the existing interest reports the exited child"
    );

    let closer = parent.clone();
    COPY_REACHED_TEST_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            let close_memory = pidfd_test_memory();
            // epoll_wait reaches E before it calls native epoll_wait. The
            // shared table's retirement must leave that reached copy to the
            // active call, as Linux fdget does.
            for closing in [epoll, fd] {
                assert_eq!(
                    pidfd_test_call(
                        &mut closer.borrow_mut(),
                        &close_memory,
                        libc::SYS_close,
                        [closing as u64, 0, 0, 0, 0, 0],
                    ),
                    0,
                    "close of {closing} during the epoll wait"
                );
            }
            assert!(
                shadow.upgrade().is_none(),
                "the pidfd really reached its final logical release"
            );
        }));
    });
    let observed = pidfd_test_epoll_wait(&mut thread, &memory, epoll);
    assert!(
        COPY_REACHED_TEST_HOOK.with(|hook| hook.borrow().is_none()),
        "the two closes ran after this wait reached its epoll"
    );

    // The socket remains readable: an empty result must come from removing
    // the closed pidfd's interest, not from draining/closing the shadow.
    let mut pollfd = libc::pollfd {
        fd: shadow_copy.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: pollfd is initialized and writable, and its fd remains live.
    assert_eq!(unsafe { libc::poll(&mut pollfd, 1, 0) }, 1);
    assert_ne!(pollfd.revents & libc::POLLIN, 0);
    assert_eq!(
        observed,
        BTreeMap::new(),
        "a wait holding the epoll after its last guest close must not observe \
         the pidfd after that pidfd's final close, even while a native shadow \
         copy keeps its socket OFD alive"
    );
}

/// The guest descriptor of the host socket through which a test sends from
/// outside the run.
const PIDFD_TEST_OUTSIDE: i32 = 40;

/// The typed refusal of an epoll in an SCM_RIGHTS message that may leave the
/// run.
fn pidfd_test_epoll_export_refusal() -> Option<reverie::UnsupportedRefusal> {
    Some(reverie::UnsupportedRefusal::new(
        reverie::UnsupportedOperation::Pidfd,
        reverie::Errno::ENOSYS,
        EPOLL_EXPORT_REFUSAL,
    ))
}

/// The typed refusal of a connect of a socket pair's end while a send from it
/// relies on the pair's route.
fn pidfd_test_connect_refusal() -> Option<reverie::UnsupportedRefusal> {
    Some(reverie::UnsupportedRefusal::new(
        reverie::UnsupportedOperation::Pidfd,
        reverie::Errno::ENOSYS,
        CONNECT_REFUSAL,
    ))
}

/// The typed refusal of a consuming receive from a Unix datagram or seqpacket
/// socket into a buffer that is not all writable while a right this backend
/// tracks is in flight.
fn pidfd_test_unwritable_record_buffer_refusal() -> Option<reverie::UnsupportedRefusal> {
    Some(reverie::UnsupportedRefusal::new(
        reverie::UnsupportedOperation::UnwritableRecordBuffer,
        reverie::Errno::ENOSYS,
        UNWRITABLE_RECORD_BUFFER_REFUSAL,
    ))
}

/// The typed refusal of a Unix socket in an SCM_RIGHTS message that may leave
/// the run while an epoll right sent in the run is in flight.
fn pidfd_test_socket_export_refusal() -> Option<reverie::UnsupportedRefusal> {
    Some(reverie::UnsupportedRefusal::new(
        reverie::UnsupportedOperation::Pidfd,
        reverie::Errno::ENOSYS,
        SOCKET_EXPORT_REFUSAL,
    ))
}

/// The typed refusal of an EPOLL_CTL_ADD of a pidfd for a guest process to
/// an epoll set that came from outside the run.
fn pidfd_test_imported_epoll_refusal() -> Option<reverie::UnsupportedRefusal> {
    Some(reverie::UnsupportedRefusal::new(
        reverie::UnsupportedOperation::Pidfd,
        reverie::Errno::ENOSYS,
        PIDFD_IMPORTED_EPOLL_REFUSAL,
    ))
}

/// A connected pair of guest Unix sockets of `kind`: the sender, then the
/// receiver.
fn pidfd_test_socket_pair(
    executor: &mut ElfExecutor,
    memory: &GuestMemory,
    kind: libc::c_int,
) -> (i64, i64) {
    assert_eq!(
        pidfd_test_call(
            executor,
            memory,
            libc::SYS_socketpair,
            [libc::AF_UNIX as u64, kind as u64, 0, PIDFD_TEST_PAIR, 0, 0],
        ),
        0
    );
    let [sender, receiver]: [libc::c_int; 2] = read_struct(memory, PIDFD_TEST_PAIR);
    (i64::from(sender), i64::from(receiver))
}

/// Points the test message at its one-byte buffer, with room for
/// `control_length` bytes of control data.
fn pidfd_test_message(memory: &GuestMemory, control_length: usize) {
    let iov = libc::iovec {
        iov_base: PIDFD_TEST_BYTE as usize as *mut libc::c_void,
        iov_len: 1,
    };
    assert_eq!(
        write_struct(&ProviderMemory(memory), PIDFD_TEST_IOV, &iov),
        0
    );
    // SAFETY: msghdr is plain data; a zeroed one names nothing.
    let mut message = unsafe { std::mem::zeroed::<libc::msghdr>() };
    message.msg_iov = PIDFD_TEST_IOV as usize as *mut libc::iovec;
    message.msg_iovlen = 1;
    if control_length != 0 {
        message.msg_control = PIDFD_TEST_CONTROL as usize as *mut libc::c_void;
    }
    message.msg_controllen = control_length;
    assert_eq!(
        write_struct(
            &ProviderMemory(memory),
            PIDFD_TEST_MESSAGE,
            &GuestMsghdr::from(&message)
        ),
        0
    );
}

/// What a sendmsg of one byte with `fds` in `SCM_RIGHTS` on guest socket
/// `socket` returns.
fn pidfd_test_send_rights(
    executor: &mut ElfExecutor,
    memory: &GuestMemory,
    socket: i64,
    fds: &[libc::c_int],
) -> i64 {
    memory.write_raw(PIDFD_TEST_BYTE, b"x").unwrap();
    let control = rights_control(fds);
    memory.write_raw(PIDFD_TEST_CONTROL, &control).unwrap();
    pidfd_test_message(memory, control.len());
    pidfd_test_call(
        executor,
        memory,
        libc::SYS_sendmsg,
        [socket as u64, PIDFD_TEST_MESSAGE, 0, 0, 0, 0],
    )
}

/// A recvmsg of one byte on guest socket `socket` with `flags` and room for
/// `capacity` bytes of control data: its result, the rights it got and its
/// message flags.
fn pidfd_test_receive_rights(
    executor: &mut ElfExecutor,
    memory: &GuestMemory,
    socket: i64,
    flags: libc::c_int,
    capacity: usize,
) -> (i64, Vec<libc::c_int>, libc::c_int) {
    assert!(capacity <= RIGHTS_CONTROL_CAPACITY);
    memory
        .write_raw(PIDFD_TEST_CONTROL, &[0_u8; RIGHTS_CONTROL_CAPACITY])
        .unwrap();
    pidfd_test_message(memory, capacity);
    let result = pidfd_test_call(
        executor,
        memory,
        libc::SYS_recvmsg,
        [
            socket as u64,
            PIDFD_TEST_MESSAGE,
            (flags | libc::MSG_DONTWAIT) as u64,
            0,
            0,
            0,
        ],
    );
    let received: libc::msghdr = read_struct(memory, PIDFD_TEST_MESSAGE);
    let mut control = vec![0_u8; received.msg_controllen.min(capacity)];
    memory.read_raw(PIDFD_TEST_CONTROL, &mut control).unwrap();
    (result, control_rights(&control), received.msg_flags)
}

/// A recvmmsg of one message of one byte on guest socket `socket` with
/// `flags` and room for `capacity` bytes of control data, as
/// [`pidfd_test_receive_rights`] makes a recvmsg: its result, the rights it
/// got, its message flags and the length it wrote.
fn pidfd_test_receive_rights_batch(
    executor: &mut ElfExecutor,
    memory: &GuestMemory,
    socket: i64,
    flags: libc::c_int,
    capacity: usize,
) -> (i64, Vec<libc::c_int>, libc::c_int, u32) {
    assert!(capacity <= RIGHTS_CONTROL_CAPACITY);
    memory
        .write_raw(PIDFD_TEST_CONTROL, &[0_u8; RIGHTS_CONTROL_CAPACITY])
        .unwrap();
    // The message's header is the first field of the batch's one entry.
    pidfd_test_message(memory, capacity);
    let length = PIDFD_TEST_MESSAGE + std::mem::size_of::<libc::msghdr>() as u64;
    memory.write_raw(length, &u32::MAX.to_ne_bytes()).unwrap();
    let result = pidfd_test_call(
        executor,
        memory,
        libc::SYS_recvmmsg,
        [
            socket as u64,
            PIDFD_TEST_MESSAGE,
            1,
            (flags | libc::MSG_DONTWAIT) as u64,
            0,
            0,
        ],
    );
    if result < 0 {
        // A batch that delivered nothing writes nothing back.
        return (result, Vec::new(), 0, 0);
    }
    let received: libc::mmsghdr = read_struct(memory, PIDFD_TEST_MESSAGE);
    let mut control = vec![0_u8; received.msg_hdr.msg_controllen.min(capacity)];
    memory.read_raw(PIDFD_TEST_CONTROL, &mut control).unwrap();
    (
        result,
        control_rights(&control),
        received.msg_hdr.msg_flags,
        received.msg_len,
    )
}

fn pidfd_test_close(executor: &mut ElfExecutor, memory: &GuestMemory, fd: i64) {
    assert_eq!(
        pidfd_test_call(
            executor,
            memory,
            libc::SYS_close,
            [fd as u64, 0, 0, 0, 0, 0]
        ),
        0,
        "close of {fd}"
    );
}

/// The identity of `executor`'s epoll `fd`.
fn pidfd_test_epoll_identity(executor: &ElfExecutor, fd: i64) -> Arc<EpollIdentity> {
    match native_poll_description(&executor.state, fd as i32) {
        Some(NativePollDescription::Epoll(identity)) => identity,
        _ => panic!("descriptor {fd} is no epoll with an identity"),
    }
}

/// Cycles of a registration of one pidfd made through one descriptor of an
/// epoll and removed through another, which an `SCM_RIGHTS` message made:
/// both name one open file description, so each DEL removes the
/// registration and its key, and nothing grows from cycle to cycle.
fn pidfd_test_cross_descriptor_cycles(add_through_received: bool) {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    assert!(fd >= 0);
    let link = pidfd_test_shadow_link(&parent, fd);
    for cycle in 0..8 {
        let original = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
        assert!(original >= 0);
        let received = pidfd_test_pass_right(&mut parent, &memory, original);
        assert!(received >= 0);
        let (adding, deleting) = if add_through_received {
            (received, original)
        } else {
            (original, received)
        };
        assert_eq!(
            pidfd_test_epoll_ctl(
                &mut parent,
                &memory,
                adding,
                libc::EPOLL_CTL_ADD,
                fd,
                libc::EPOLLIN as u32,
                cycle,
            ),
            0
        );
        if !add_through_received {
            pidfd_test_close(&mut parent, &memory, original);
        }
        assert_eq!(
            pidfd_test_epoll_ctl(
                &mut parent,
                &memory,
                deleting,
                libc::EPOLL_CTL_DEL,
                fd,
                0,
                0
            ),
            0
        );
        assert_eq!(
            (
                pidfd_test_record(&parent, fd).epoll_registrations(),
                pidfd_test_socket_descriptors(&link),
            ),
            (0, 1),
            "cycle {cycle}: the DEL removed the registration and its key"
        );
        if add_through_received {
            pidfd_test_close(&mut parent, &memory, original);
        }
        pidfd_test_close(&mut parent, &memory, received);
    }
    assert_eq!(epoll_rights_in_flight(&parent.state), 0);
}

/// ADD through the original, pass, close the original, DEL through the
/// received descriptor. Reviewer regression from
/// https://github.com/rrnewton/reverie/pull/1410.
#[test]
fn a_del_through_a_received_epoll_removes_the_pidfd_registration_its_original_added() {
    pidfd_test_cross_descriptor_cycles(false);
}

/// ADD through the received descriptor, DEL through the original. Reviewer
/// regression from https://github.com/rrnewton/reverie/pull/1410.
#[test]
fn a_del_through_an_epoll_removes_the_pidfd_registration_its_received_descriptor_added() {
    pidfd_test_cross_descriptor_cycles(true);
}

/// An `SCM_RIGHTS` message in flight owns the epoll it carries, as Linux's
/// message holds the files it carries, so closing the sender's last
/// descriptor before the receive leaves the epoll, its pidfd registration
/// and the registration's ADD/DEL identity to the receiver
/// (`EpollTransfer`): the received descriptor finds the registration, and
/// the epoll ends with the receiver's last close.
#[test]
fn an_epoll_closed_while_its_message_is_in_flight_keeps_its_pidfd_registration_for_the_receiver() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let link = pidfd_test_shadow_link(&parent, fd);
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    let control = |parent: &mut ElfExecutor, epoll: i64, operation: libc::c_int, data: u64| {
        pidfd_test_epoll_ctl(
            parent,
            &memory,
            epoll,
            operation,
            fd,
            libc::EPOLLIN as u32,
            data,
        )
    };
    assert_eq!(control(&mut parent, epoll, libc::EPOLL_CTL_ADD, 7), 0);
    let (sender, receiver) = pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_STREAM);
    assert_eq!(
        pidfd_test_send_rights(&mut parent, &memory, sender, &[epoll as libc::c_int]),
        1
    );
    assert_eq!(epoll_rights_in_flight(&parent.state), 1);
    pidfd_test_close(&mut parent, &memory, epoll);
    assert_eq!(
        (
            pidfd_test_record(&parent, fd).epoll_registrations(),
            pidfd_test_socket_descriptors(&link),
        ),
        (1, 2),
        "the message in flight keeps the epoll and its registration"
    );
    let (result, rights, flags) =
        pidfd_test_receive_rights(&mut parent, &memory, receiver, 0, RIGHTS_CONTROL_CAPACITY);
    assert_eq!((result, rights.len(), flags & libc::MSG_CTRUNC), (1, 1, 0));
    let received = i64::from(rights[0]);
    assert_eq!(epoll_rights_in_flight(&parent.state), 0);
    assert_eq!(
        control(&mut parent, received, libc::EPOLL_CTL_ADD, 8),
        negative_errno(libc::EEXIST)
    );
    assert_eq!(control(&mut parent, received, libc::EPOLL_CTL_DEL, 0), 0);
    assert_eq!(
        (
            pidfd_test_record(&parent, fd).epoll_registrations(),
            pidfd_test_socket_descriptors(&link),
        ),
        (0, 1)
    );
    assert_eq!(control(&mut parent, received, libc::EPOLL_CTL_ADD, 9), 0);
    pidfd_test_exit(&mut parent, &mut child);
    assert_eq!(
        pidfd_test_epoll_wait(&mut parent, &memory, received),
        BTreeMap::from([(9, libc::EPOLLIN as u32)])
    );
    pidfd_test_close(&mut parent, &memory, received);
    assert_eq!(
        (
            pidfd_test_record(&parent, fd).epoll_registrations(),
            pidfd_test_socket_descriptors(&link),
        ),
        (0, 1),
        "the epoll ends with the receiver's last close"
    );
    for socket in [sender, receiver] {
        pidfd_test_close(&mut parent, &memory, socket);
    }
}

/// A send that the host refuses queues no right, so it leaves nothing in
/// flight: the epoll ends with its last close, as an epoll never sent does.
/// The case runs alone in a child, because closing the receiver is only a
/// last close where no fork beside the case holds the host descriptor.
#[test]
fn a_failed_send_of_an_epoll_leaves_no_right_in_flight() {
    if pidfd_test_run_isolated("a_failed_send_of_an_epoll_leaves_no_right_in_flight") {
        return;
    }
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let link = pidfd_test_shadow_link(&parent, fd);
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            epoll,
            libc::EPOLL_CTL_ADD,
            fd,
            libc::EPOLLIN as u32,
            1,
        ),
        0
    );
    let (sender, receiver) = pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_STREAM);
    pidfd_test_close(&mut parent, &memory, receiver);
    assert_eq!(
        pidfd_test_send_rights(&mut parent, &memory, sender, &[epoll as libc::c_int]),
        negative_errno(libc::EPIPE)
    );
    assert_eq!(epoll_rights_in_flight(&parent.state), 0);
    pidfd_test_close(&mut parent, &memory, epoll);
    assert_eq!(
        (
            pidfd_test_record(&parent, fd).epoll_registrations(),
            pidfd_test_socket_descriptors(&link),
        ),
        (0, 1)
    );
    pidfd_test_close(&mut parent, &memory, sender);
}

/// A peek leaves its message queued, so its rights stay in flight: the
/// peeked descriptor and the received one are both descriptors of the
/// sender's epoll, whose registration lasts until the last of them goes.
#[test]
fn a_peek_of_an_epoll_right_leaves_it_in_flight_for_the_receive() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let link = pidfd_test_shadow_link(&parent, fd);
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            epoll,
            libc::EPOLL_CTL_ADD,
            fd,
            libc::EPOLLIN as u32,
            1,
        ),
        0
    );
    let (sender, receiver) = pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_STREAM);
    assert_eq!(
        pidfd_test_send_rights(&mut parent, &memory, sender, &[epoll as libc::c_int]),
        1
    );
    let (result, peeked, _) = pidfd_test_receive_rights(
        &mut parent,
        &memory,
        receiver,
        libc::MSG_PEEK,
        RIGHTS_CONTROL_CAPACITY,
    );
    assert_eq!((result, peeked.len()), (1, 1));
    assert_eq!(
        epoll_rights_in_flight(&parent.state),
        1,
        "a peek leaves the right in flight"
    );
    let (result, rights, _) =
        pidfd_test_receive_rights(&mut parent, &memory, receiver, 0, RIGHTS_CONTROL_CAPACITY);
    assert_eq!((result, rights.len()), (1, 1));
    assert_eq!(epoll_rights_in_flight(&parent.state), 0);
    for closing in [epoll, i64::from(peeked[0])] {
        pidfd_test_close(&mut parent, &memory, closing);
    }
    assert_eq!(
        (
            pidfd_test_record(&parent, fd).epoll_registrations(),
            pidfd_test_socket_descriptors(&link),
        ),
        (1, 2),
        "the received descriptor keeps the epoll"
    );
    let received = i64::from(rights[0]);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            received,
            libc::EPOLL_CTL_DEL,
            fd,
            0,
            0
        ),
        0
    );
    assert_eq!(
        (
            pidfd_test_record(&parent, fd).epoll_registrations(),
            pidfd_test_socket_descriptors(&link),
        ),
        (0, 1)
    );
    for closing in [received, sender, receiver] {
        pidfd_test_close(&mut parent, &memory, closing);
    }
}

/// A right that a receive takes from the host but drops, as one that faults
/// copying out or finds no descriptor free does, leaves flight
/// (`release_dropped_rights`): its epoll ends with the sender's last close.
#[test]
fn an_epoll_right_that_a_receive_drops_leaves_flight() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let link = pidfd_test_shadow_link(&parent, fd);
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            epoll,
            libc::EPOLL_CTL_ADD,
            fd,
            libc::EPOLLIN as u32,
            1,
        ),
        0
    );
    let (sender, receiver) = pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_STREAM);
    assert_eq!(
        pidfd_test_send_rights(&mut parent, &memory, sender, &[epoll as libc::c_int]),
        1
    );
    // The host descriptor such a receive gets: another of the same epoll.
    let raw = host_fd(&parent.state, crate::elf::GuestFd(epoll as libc::c_int))
        .map(crate::elf::HostFd::raw)
        .unwrap();
    // SAFETY: raw is the parent's live host descriptor of the epoll;
    // F_DUPFD_CLOEXEC returns a new one, which this frame owns.
    let dropped = unsafe { std::fs::File::from_raw_fd(libc::fcntl(raw, libc::F_DUPFD_CLOEXEC, 3)) };
    let receiving = host_object(
        host_fd(&parent.state, crate::elf::GuestFd(receiver as libc::c_int))
            .map(crate::elf::HostFd::raw)
            .unwrap(),
    );
    release_dropped_rights(&parent.state, [&dropped], true, receiving);
    assert_eq!(
        epoll_rights_in_flight(&parent.state),
        1,
        "a peek's drop leaves the right queued"
    );
    release_dropped_rights(&parent.state, [&dropped], false, receiving);
    assert_eq!(epoll_rights_in_flight(&parent.state), 0);
    drop(dropped);
    pidfd_test_close(&mut parent, &memory, epoll);
    assert_eq!(
        (
            pidfd_test_record(&parent, fd).epoll_registrations(),
            pidfd_test_socket_descriptors(&link),
        ),
        (0, 1)
    );
    for socket in [sender, receiver] {
        pidfd_test_close(&mut parent, &memory, socket);
    }
}

/// The bound of epoll rights in flight (`EpollTransfer`): a right the host
/// discards unreceived never leaves flight. Here the receiving socket closes
/// with the message unread, and the registry still counts the right, whose
/// record keeps the epoll and its pidfd registration past the sender's last
/// close, as procfs rights are kept. Releasing such rights with the
/// receiving socket's queue will change this test.
#[test]
fn an_epoll_right_sent_to_a_socket_closed_unread_stays_in_flight() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let link = pidfd_test_shadow_link(&parent, fd);
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            epoll,
            libc::EPOLL_CTL_ADD,
            fd,
            libc::EPOLLIN as u32,
            1,
        ),
        0
    );
    let (sender, receiver) = pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_STREAM);
    assert_eq!(
        pidfd_test_send_rights(&mut parent, &memory, sender, &[epoll as libc::c_int]),
        1
    );
    for closing in [receiver, sender, epoll] {
        pidfd_test_close(&mut parent, &memory, closing);
    }
    assert_eq!(
        (
            epoll_rights_in_flight(&parent.state),
            pidfd_test_record(&parent, fd).epoll_registrations(),
            pidfd_test_socket_descriptors(&link),
        ),
        (1, 1, 2),
        "a right discarded unreceived stays in flight, with its epoll"
    );
}

/// The bound itself (`EpollTransfer`): each right that the host discards
/// unreceived stays in flight, so after `8` of them every
/// later send of an epoll fails with ETOOMANYREFS, where Linux's succeeds. A
/// right this backend does not track still goes.
#[test]
fn after_the_bound_of_epoll_rights_discarded_unreceived_a_send_of_an_epoll_fails() {
    with_tracked_rights_bound(8, epoll_bound_case);
}
fn epoll_bound_case() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let mut parent = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert!(epoll >= 0);
    for _ in 0..8 {
        let (sender, receiver) = pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_STREAM);
        assert_eq!(
            pidfd_test_send_rights(&mut parent, &memory, sender, &[epoll as libc::c_int]),
            1
        );
        for closing in [receiver, sender] {
            pidfd_test_close(&mut parent, &memory, closing);
        }
    }
    assert_eq!(epoll_rights_in_flight(&parent.state), 8);
    let (sender, receiver) = pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_STREAM);
    assert_eq!(
        pidfd_test_send_rights(&mut parent, &memory, sender, &[epoll as libc::c_int]),
        negative_errno(libc::ETOOMANYREFS)
    );
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_pipe2,
            [PIDFD_TEST_PAIR, 0, 0, 0, 0, 0]
        ),
        0
    );
    let [read_end, write_end]: [libc::c_int; 2] = read_struct(&memory, PIDFD_TEST_PAIR);
    // The bound is the tracked kinds' alone: a right this backend
    // doesn't track still goes.
    assert_eq!(
        pidfd_test_send_rights(&mut parent, &memory, sender, &[read_end]),
        1
    );
    for closing in [
        i64::from(read_end),
        i64::from(write_end),
        sender,
        receiver,
        epoll,
    ] {
        pidfd_test_close(&mut parent, &memory, closing);
    }
}

/// A receive whose control buffer has no room for the right gets the
/// message without it, with MSG_CTRUNC, as Linux's does, and the right leaves
/// flight: the host receives with room for every right, so this backend
/// sees the one the guest's room drops (`truncate_received_control`).
#[test]
fn an_epoll_right_that_a_truncated_receive_drops_leaves_flight() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let link = pidfd_test_shadow_link(&parent, fd);
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            epoll,
            libc::EPOLL_CTL_ADD,
            fd,
            libc::EPOLLIN as u32,
            1,
        ),
        0
    );
    let (sender, receiver) = pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_STREAM);
    assert_eq!(
        pidfd_test_send_rights(&mut parent, &memory, sender, &[epoll as libc::c_int]),
        1
    );
    pidfd_test_close(&mut parent, &memory, epoll);
    let (result, rights, flags) = pidfd_test_receive_rights(&mut parent, &memory, receiver, 0, 0);
    assert_eq!(
        (result, rights.len(), flags & libc::MSG_CTRUNC),
        (1, 0, libc::MSG_CTRUNC)
    );
    assert_eq!(
        (
            epoll_rights_in_flight(&parent.state),
            pidfd_test_record(&parent, fd).epoll_registrations(),
            pidfd_test_socket_descriptors(&link),
        ),
        (0, 0, 1),
        "the dropped right was the epoll's last owner"
    );
    for socket in [sender, receiver] {
        pidfd_test_close(&mut parent, &memory, socket);
    }
}

/// An epoll received from outside the run matches no right in flight, so it
/// gets an identity of its own (`received_epoll`), and neither of two such
/// epolls takes a registration of a pidfd for a guest process: each ADD is
/// refused by name (`PIDFD_IMPORTED_EPOLL_REFUSAL`), a DEL finds none, and
/// after the pidfd's last close, with a copy of the shadow open as a fork of
/// the supervisor holds, neither epoll reports the pidfd's process's exit.
#[test]
fn epolls_received_from_outside_the_run_have_identities_of_their_own_and_take_no_pidfd() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let mut state = test_state(&root.0);
    let (outside, inside) = std::os::unix::net::UnixStream::pair().unwrap();
    assert!(
        state
            .insert_file(
                PIDFD_TEST_OUTSIDE,
                std::fs::File::from(std::os::fd::OwnedFd::from(inside))
            )
            .is_empty()
    );
    let mut parent = ElfExecutor::<GuestMemory>::new(state, false);
    let mut child = parent.fork_child(2, false, false).unwrap();
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    assert!(fd >= 0);
    let mut imported = Vec::new();
    for _ in 0..2 {
        // SAFETY: epoll_create1 has no memory arguments.
        let raw = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        assert!(raw >= 0);
        // SAFETY: epoll_create1 returned a new descriptor that this frame owns.
        let epoll = unsafe { std::fs::File::from_raw_fd(raw) };
        let mut control = rights_control(&[epoll.as_raw_fd()]);
        let mut byte = *b"x";
        let mut iov = libc::iovec {
            iov_base: byte.as_mut_ptr().cast(),
            iov_len: 1,
        };
        // SAFETY: msghdr is plain data; a zeroed one names nothing.
        let mut message = unsafe { std::mem::zeroed::<libc::msghdr>() };
        message.msg_iov = &mut iov;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = control.len();
        // SAFETY: the header names live buffers of the lengths it gives.
        assert_eq!(
            unsafe { libc::sendmsg(outside.as_raw_fd(), &message, 0) },
            1
        );
        drop(epoll);
        let (result, rights, _) = pidfd_test_receive_rights(
            &mut parent,
            &memory,
            i64::from(PIDFD_TEST_OUTSIDE),
            0,
            RIGHTS_CONTROL_CAPACITY,
        );
        assert_eq!((result, rights.len()), (1, 1));
        imported.push(i64::from(rights[0]));
    }
    assert!(!Arc::ptr_eq(
        &pidfd_test_epoll_identity(&parent, imported[0]),
        &pidfd_test_epoll_identity(&parent, imported[1])
    ));
    for (index, epoll) in imported.iter().enumerate() {
        assert_eq!(
            pidfd_test_epoll_ctl(
                &mut parent,
                &memory,
                *epoll,
                libc::EPOLL_CTL_ADD,
                fd,
                libc::EPOLLIN as u32,
                101 + index as u64,
            ),
            negative_errno(libc::ENOSYS)
        );
        assert_eq!(
            parent.take_unsupported_refusal(),
            pidfd_test_imported_epoll_refusal()
        );
    }
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            imported[1],
            libc::EPOLL_CTL_DEL,
            fd,
            0,
            0
        ),
        negative_errno(libc::ENOENT)
    );
    assert_eq!(pidfd_test_record(&parent, fd).epoll_registrations(), 0);
    let shadow = pidfd_test_record(&parent, fd).readiness_fd();
    // SAFETY: duplicate the live shadow, as a fork of the supervisor would.
    let raw_copy = unsafe { libc::fcntl(shadow, libc::F_DUPFD_CLOEXEC, 3) };
    assert!(raw_copy >= 0);
    // SAFETY: the duplicate is new and owned by this frame.
    let _copy = unsafe { std::fs::File::from_raw_fd(raw_copy) };
    pidfd_test_close(&mut parent, &memory, fd);
    pidfd_test_exit(&mut parent, &mut child);
    pidfd_test_reap(&mut parent, &memory, 2);
    for epoll in imported {
        assert!(pidfd_test_epoll_wait(&mut parent, &memory, epoll).is_empty());
    }
}

/// Runs the calling test, `executor::tests::{test}`, alone in a child process
/// of the test binary: true in the parent, once the child has passed, and
/// false in the child, which runs the test's body. For a test whose census
/// counts this process's descriptors, that changes its descriptor limit,
/// or whose last close a fork beside it would defeat by holding the host
/// descriptor, which tests running beside it in the same process would
/// disturb.
fn pidfd_test_run_isolated(test: &str) -> bool {
    const CHILD_ENV: &str = "REVERIE_PIDFD_ISOLATED_TEST";
    let test = format!("executor::tests::{test}");
    if std::env::var(CHILD_ENV).as_deref() == Ok(test.as_str()) {
        return false;
    }
    let output = std::process::Command::new("timeout")
        .args(["--kill-after=2s", "60s"])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", &test, "--nocapture", "--test-threads=1"])
        .env(CHILD_ENV, &test)
        .output()
        .expect("failed to run an isolated pidfd test");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("test result: ok. 1 passed; 0 failed;"),
        "isolated {test} failed with {}\nstdout:\n{stdout}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    true
}

/// How many descriptors this process has open.
fn pidfd_test_open_descriptors() -> libc::rlim_t {
    // The listing's own descriptor is among the entries.
    (std::fs::read_dir("/proc/self/fd").unwrap().count() - 1) as libc::rlim_t
}

/// Sets this process's `RLIMIT_NOFILE` to `soft` and `hard`.
fn pidfd_test_set_nofile(soft: libc::rlim_t, hard: libc::rlim_t) {
    let limit = libc::rlimit {
        rlim_cur: soft,
        rlim_max: hard,
    };
    // SAFETY: setrlimit reads only `limit`.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
}

/// This process's `RLIMIT_NOFILE`.
fn pidfd_test_nofile() -> libc::rlimit {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes only `limit`.
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
        0
    );
    limit
}

/// Which of the two ways of comparing open file descriptions a test fails
/// (`mapping_list::compare_descriptions`).
#[derive(Clone, Copy, Debug)]
enum PidfdTestComparisonFailure {
    KcmpAtSend,
    KcmpAtReceive,
    DupfdQuery,
}

/// A received epoll keeps the sender's identity when one way of comparing
/// open file descriptions fails: `kcmp` once, set before the send, which
/// compares nothing, or before the receive, or `F_DUPFD_QUERY` throughout.
/// After the sender's close, a MOD through the received descriptor finds the
/// registration and the receiver's last close ends it, while another epoll's
/// right in flight keeps that epoll and its registration, which a DEL through
/// its own received descriptor then removes.
#[test]
fn a_received_epoll_keeps_the_senders_identity_when_one_comparison_fails() {
    for failure in [
        PidfdTestComparisonFailure::KcmpAtSend,
        PidfdTestComparisonFailure::KcmpAtReceive,
        PidfdTestComparisonFailure::DupfdQuery,
    ] {
        let root = TestDir::new();
        let memory = pidfd_test_memory();
        let (mut parent, _child) = pidfd_test_family(&root, 2);
        let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
        let link = pidfd_test_shadow_link(&parent, fd);
        let mut epolls = Vec::new();
        for data in [1, 2] {
            let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
            assert_eq!(
                pidfd_test_epoll_ctl(
                    &mut parent,
                    &memory,
                    epoll,
                    libc::EPOLL_CTL_ADD,
                    fd,
                    libc::EPOLLIN as u32,
                    data,
                ),
                0
            );
            epolls.push(epoll);
        }
        let identity = pidfd_test_epoll_identity(&parent, epolls[0]);
        let (sender, receiver) = pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_DGRAM);
        let fail_kcmp = || mapping_list::KCMP_FAILS_TEST_HOOK.with(|fails| fails.set(true));
        match failure {
            PidfdTestComparisonFailure::KcmpAtSend => fail_kcmp(),
            PidfdTestComparisonFailure::DupfdQuery => {
                mapping_list::DUPFD_QUERY_FAILS_TEST_HOOK.with(|fails| fails.set(true));
            }
            PidfdTestComparisonFailure::KcmpAtReceive => {}
        }
        for epoll in &epolls {
            assert_eq!(
                pidfd_test_send_rights(&mut parent, &memory, sender, &[*epoll as libc::c_int]),
                1
            );
        }
        assert_eq!(
            epoll_rights_in_flight(&parent.state),
            2,
            "{failure:?}: a send records its right whatever comparisons do"
        );
        if matches!(failure, PidfdTestComparisonFailure::KcmpAtReceive) {
            fail_kcmp();
        }
        let (result, rights, _) =
            pidfd_test_receive_rights(&mut parent, &memory, receiver, 0, RIGHTS_CONTROL_CAPACITY);
        assert!(
            !mapping_list::KCMP_FAILS_TEST_HOOK.with(std::cell::Cell::get),
            "{failure:?}: no kcmp failure is left for a later comparison"
        );
        assert_eq!((result, rights.len()), (1, 1));
        let received = i64::from(rights[0]);
        assert!(
            Arc::ptr_eq(&pidfd_test_epoll_identity(&parent, received), &identity),
            "{failure:?}: the received descriptor joins the sender's epoll"
        );
        drop(identity);
        for epoll in &epolls {
            pidfd_test_close(&mut parent, &memory, *epoll);
        }
        assert_eq!(
            (
                epoll_rights_in_flight(&parent.state),
                pidfd_test_record(&parent, fd).epoll_registrations(),
            ),
            (1, 2),
            "{failure:?}: the other epoll's right in flight keeps it"
        );
        assert_eq!(
            pidfd_test_epoll_ctl(
                &mut parent,
                &memory,
                received,
                libc::EPOLL_CTL_MOD,
                fd,
                libc::EPOLLIN as u32,
                3,
            ),
            0,
            "{failure:?}: a MOD through the received descriptor finds the registration"
        );
        pidfd_test_close(&mut parent, &memory, received);
        assert_eq!(
            pidfd_test_record(&parent, fd).epoll_registrations(),
            1,
            "{failure:?}: the receiver's last close ends the epoll"
        );
        let (result, rights, _) =
            pidfd_test_receive_rights(&mut parent, &memory, receiver, 0, RIGHTS_CONTROL_CAPACITY);
        assert_eq!((result, rights.len()), (1, 1));
        let second = i64::from(rights[0]);
        assert_eq!(
            pidfd_test_epoll_ctl(&mut parent, &memory, second, libc::EPOLL_CTL_DEL, fd, 0, 0),
            0,
            "{failure:?}: a DEL through the other epoll's received descriptor"
        );
        mapping_list::DUPFD_QUERY_FAILS_TEST_HOOK.with(|fails| fails.set(false));
        assert_eq!(
            (
                epoll_rights_in_flight(&parent.state),
                pidfd_test_record(&parent, fd).epoll_registrations(),
                pidfd_test_socket_descriptors(&link),
            ),
            (0, 0, 1),
            "{failure:?}"
        );
        for closing in [second, sender, receiver] {
            pidfd_test_close(&mut parent, &memory, closing);
        }
    }
}

/// A comparison that fails both ways, where the probe found a way that
/// works, breaks this backend's invariant: the receive panics, naming both
/// host descriptors and what the probe found, rather than give the epoll a
/// second identity.
#[test]
fn a_comparison_that_fails_both_ways_panics_naming_both_descriptors() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    let (sender, receiver) = pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_STREAM);
    assert_eq!(
        pidfd_test_send_rights(&mut parent, &memory, sender, &[epoll as libc::c_int]),
        1
    );
    mapping_list::KCMP_FAILS_TEST_HOOK.with(|fails| fails.set(true));
    mapping_list::DUPFD_QUERY_FAILS_TEST_HOOK.with(|fails| fails.set(true));
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        pidfd_test_receive_rights(&mut parent, &memory, receiver, 0, RIGHTS_CONTROL_CAPACITY)
    }));
    mapping_list::DUPFD_QUERY_FAILS_TEST_HOOK.with(|fails| fails.set(false));
    parent.file_table.clear_poison();
    parent.state.file_identity_table.clear_poison();
    let payload = panicked.expect_err("the receive panics");
    let message = payload
        .downcast_ref::<String>()
        .expect("a formatted panic message");
    let probe = format!("{:?}", mapping_list::comparison_probe());
    let parts: Vec<_> = message
        .strip_prefix("neither kcmp nor F_DUPFD_QUERY compared host descriptor ")
        .and_then(|rest| {
            rest.strip_suffix(&format!(
                " (a received epoll), though the probe found {probe}"
            ))
        })
        .expect(message)
        .split(" (an epoll's pin) with host descriptor ")
        .collect();
    assert_eq!(parts.len(), 2, "{message}");
    assert!(
        parts
            .iter()
            .all(|fd| fd.parse::<RawFd>().is_ok_and(|fd| fd > 2)),
        "{message}"
    );
}

/// On a host that can compare no open file descriptions (neither `kcmp` nor
/// `F_DUPFD_QUERY` works), an `EPOLL_CTL_ADD` of a pidfd for a guest process
/// is refused with the typed `UnsupportedOperation::Pidfd`, and changes
/// nothing: no registration and no key, so a MOD finds none. Epolls still
/// pass in `SCM_RIGHTS`, untracked: no right is recorded, and the received
/// descriptor gets an identity of its own, which no registration tells apart.
#[test]
fn a_host_that_cannot_compare_descriptions_refuses_a_pidfd_in_an_epoll() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let link = pidfd_test_shadow_link(&parent, fd);
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    mapping_list::DESCRIPTIONS_INCOMPARABLE_TEST_HOOK.with(|incomparable| incomparable.set(true));
    assert_eq!(parent.take_unsupported_refusal(), None);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            epoll,
            libc::EPOLL_CTL_ADD,
            fd,
            libc::EPOLLIN as u32,
            1,
        ),
        negative_errno(libc::ENOSYS)
    );
    assert_eq!(
        parent.take_unsupported_refusal(),
        Some(reverie::UnsupportedRefusal::new(
            reverie::UnsupportedOperation::Pidfd,
            reverie::Errno::ENOSYS,
            PIDFD_EPOLL_REFUSAL,
        ))
    );
    assert_eq!(
        (
            pidfd_test_record(&parent, fd).epoll_registrations(),
            pidfd_test_socket_descriptors(&link),
        ),
        (0, 1),
        "the refused ADD changed nothing"
    );
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            epoll,
            libc::EPOLL_CTL_MOD,
            fd,
            libc::EPOLLIN as u32,
            1,
        ),
        negative_errno(libc::ENOENT)
    );
    assert_eq!(parent.take_unsupported_refusal(), None);
    let identity = pidfd_test_epoll_identity(&parent, epoll);
    let (sender, receiver) = pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_STREAM);
    assert_eq!(
        pidfd_test_send_rights(&mut parent, &memory, sender, &[epoll as libc::c_int]),
        1
    );
    assert_eq!(epoll_rights_in_flight(&parent.state), 0);
    let (result, rights, _) =
        pidfd_test_receive_rights(&mut parent, &memory, receiver, 0, RIGHTS_CONTROL_CAPACITY);
    assert_eq!((result, rights.len()), (1, 1));
    let received = i64::from(rights[0]);
    assert!(!Arc::ptr_eq(
        &pidfd_test_epoll_identity(&parent, received),
        &identity
    ));
    assert_eq!(epoll_transfer_census(&parent.state), (0, 0, 0));
    mapping_list::DESCRIPTIONS_INCOMPARABLE_TEST_HOOK.with(|incomparable| incomparable.set(false));
    for closing in [received, epoll, sender, receiver] {
        pidfd_test_close(&mut parent, &memory, closing);
    }
}

/// An epoll from outside the run, received in two messages, has one
/// identity: the first receive records its pin (`received_epoll`), which the
/// second matches. A registration of a pidfd for a guest process through
/// either is refused by name (`PIDFD_IMPORTED_EPOLL_REFUSAL`), so after the
/// first closes, a DEL through the other finds none.
#[test]
fn an_epoll_from_outside_received_in_two_messages_has_one_identity() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let mut state = test_state(&root.0);
    let (outside, inside) = std::os::unix::net::UnixStream::pair().unwrap();
    assert!(
        state
            .insert_file(
                PIDFD_TEST_OUTSIDE,
                std::fs::File::from(std::os::fd::OwnedFd::from(inside)),
            )
            .is_empty()
    );
    let mut parent = ElfExecutor::<GuestMemory>::new(state, false);
    let _child = parent.fork_child(2, false, false).unwrap();
    let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let link = pidfd_test_shadow_link(&parent, pidfd);
    // SAFETY: epoll_create1 has no memory arguments.
    let raw = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
    assert!(raw >= 0);
    // SAFETY: epoll_create1 returned a new descriptor that this frame owns.
    let native = unsafe { std::fs::File::from_raw_fd(raw) };
    for _ in 0..2 {
        pidfd_test_native_send_rights(outside.as_raw_fd(), &[native.as_raw_fd()]);
    }
    drop(native);
    let mut received = Vec::new();
    for _ in 0..2 {
        let (result, rights, _) = pidfd_test_receive_rights(
            &mut parent,
            &memory,
            i64::from(PIDFD_TEST_OUTSIDE),
            0,
            RIGHTS_CONTROL_CAPACITY,
        );
        assert_eq!((result, rights.len()), (1, 1));
        received.push(i64::from(rights[0]));
    }
    assert!(Arc::ptr_eq(
        &pidfd_test_epoll_identity(&parent, received[0]),
        &pidfd_test_epoll_identity(&parent, received[1]),
    ));
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            received[0],
            libc::EPOLL_CTL_ADD,
            pidfd,
            libc::EPOLLIN as u32,
            1,
        ),
        negative_errno(libc::ENOSYS)
    );
    assert_eq!(
        parent.take_unsupported_refusal(),
        pidfd_test_imported_epoll_refusal()
    );
    pidfd_test_close(&mut parent, &memory, received[0]);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            received[1],
            libc::EPOLL_CTL_DEL,
            pidfd,
            0,
            0,
        ),
        negative_errno(libc::ENOENT),
        "the second message's descriptor finds no registration"
    );
    assert_eq!(
        (
            pidfd_test_record(&parent, pidfd).epoll_registrations(),
            pidfd_test_socket_descriptors(&link),
        ),
        (0, 1)
    );
    for closing in [received[1], i64::from(PIDFD_TEST_OUTSIDE)] {
        pidfd_test_close(&mut parent, &memory, closing);
    }
}

/// A peek whose epoll another process sends after the peek began, and a third
/// process consumes and closes before the peek looks it up: the window that
/// the peek opened before its host receive keeps the epoll (`PeekWindow`),
/// so the peeked descriptor joins it, with its pidfd registration. Through the
/// real recvmsg, and recvmmsg: the send runs where the receive has opened its
/// window and has yet to ask the host (`RECEIVE_BEGUN_TEST_HOOK`), the consume
/// where it has got the epoll and has yet to look it up
/// (`EPOLL_RECEIVED_TEST_HOOK`).
#[test]
fn a_peek_keeps_an_epoll_sent_after_it_began_through_another_processs_consume() {
    for batch in [false, true] {
        let root = TestDir::new();
        let memory = pidfd_test_memory();
        let (mut peeker, _target) = pidfd_test_family(&root, 2);
        let pidfd = pidfd_test_open(&mut peeker, &memory, 2, 0);
        let link = pidfd_test_shadow_link(&peeker, pidfd);
        let (sender, receiver) =
            pidfd_test_socket_pair(&mut peeker, &memory, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK);
        let producer = std::rc::Rc::new(std::cell::RefCell::new(
            peeker.fork_child(3, false, false).unwrap(),
        ));
        let consumer = std::rc::Rc::new(std::cell::RefCell::new(
            peeker.fork_child(4, false, false).unwrap(),
        ));
        let epoll = {
            let mut producer = producer.borrow_mut();
            let memory = pidfd_test_memory();
            let epoll = pidfd_test_call(&mut producer, &memory, libc::SYS_epoll_create1, [0; 6]);
            assert_eq!(
                pidfd_test_epoll_ctl(
                    &mut producer,
                    &memory,
                    epoll,
                    libc::EPOLL_CTL_ADD,
                    pidfd,
                    libc::EPOLLIN as u32,
                    1,
                ),
                0
            );
            epoll
        };
        let sent = std::rc::Rc::new(std::cell::Cell::new(false));
        let hook_sent = sent.clone();
        let hook_producer = producer.clone();
        RECEIVE_BEGUN_TEST_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                let memory = pidfd_test_memory();
                let mut producer = hook_producer.borrow_mut();
                assert_eq!(
                    pidfd_test_send_rights(&mut producer, &memory, sender, &[epoll as libc::c_int]),
                    1
                );
                pidfd_test_close(&mut producer, &memory, epoll);
                hook_sent.set(true);
            }));
        });
        let pending = std::rc::Rc::new(std::cell::Cell::new(None));
        let hook_pending = pending.clone();
        let hook_consumer = consumer.clone();
        let hook_link = link.clone();
        poll::EPOLL_RECEIVED_TEST_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                let memory = pidfd_test_memory();
                let mut consumer = hook_consumer.borrow_mut();
                let (result, rights, _) = pidfd_test_receive_rights(
                    &mut consumer,
                    &memory,
                    receiver,
                    0,
                    RIGHTS_CONTROL_CAPACITY,
                );
                assert_eq!((result, rights.len()), (1, 1));
                pidfd_test_close(&mut consumer, &memory, i64::from(rights[0]));
                hook_pending.set(Some((
                    epoll_rights_in_flight(&consumer.state),
                    pidfd_test_record(&consumer, pidfd).epoll_registrations(),
                    pidfd_test_socket_descriptors(&hook_link),
                )));
            }));
        });
        let (result, peeked) = if batch {
            let (result, rights, _, _) = pidfd_test_receive_rights_batch(
                &mut peeker,
                &memory,
                receiver,
                libc::MSG_PEEK,
                RIGHTS_CONTROL_CAPACITY,
            );
            (result, rights)
        } else {
            let (result, rights, _) = pidfd_test_receive_rights(
                &mut peeker,
                &memory,
                receiver,
                libc::MSG_PEEK,
                RIGHTS_CONTROL_CAPACITY,
            );
            (result, rights)
        };
        assert!(
            sent.get(),
            "the send ran inside the peek (recvmmsg {batch})"
        );
        assert_eq!((result, peeked.len()), (1, 1), "recvmmsg {batch}");
        let peeked = i64::from(peeked[0]);
        assert_eq!(
            (
                pending.get(),
                pidfd_test_epoll_ctl(
                    &mut peeker,
                    &memory,
                    peeked,
                    libc::EPOLL_CTL_DEL,
                    pidfd,
                    0,
                    0
                ),
            ),
            (Some((0, 1, 2)), 0),
            "recvmmsg {batch}: the peek's window keeps the epoll through the other process's \
             consume and close"
        );
        assert_eq!(
            (
                epoll_transfer_census(&peeker.state),
                pidfd_test_record(&peeker, pidfd).epoll_registrations(),
                pidfd_test_socket_descriptors(&link),
            ),
            ((1, 0, 0), 0, 1),
            "recvmmsg {batch}"
        );
        pidfd_test_close(&mut peeker, &memory, peeked);
        for socket in [sender, receiver] {
            pidfd_test_close(&mut peeker, &memory, socket);
            pidfd_test_close(&mut producer.borrow_mut(), &pidfd_test_memory(), socket);
            pidfd_test_close(&mut consumer.borrow_mut(), &pidfd_test_memory(), socket);
        }
    }
}

/// The two ends of a new native pipe.
fn pidfd_test_native_pipe() -> (std::fs::File, std::fs::File) {
    let mut ends = [0; 2];
    // SAFETY: ends is writable for two descriptors.
    assert_eq!(
        unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) },
        0
    );
    // SAFETY: pipe2 returned two new descriptors that this frame owns.
    unsafe {
        (
            std::fs::File::from_raw_fd(ends[0]),
            std::fs::File::from_raw_fd(ends[1]),
        )
    }
}

/// A native sendmsg of one byte with `fds` in `SCM_RIGHTS` on `socket`.
fn pidfd_test_native_send_rights(socket: RawFd, fds: &[libc::c_int]) {
    let mut control = rights_control(fds);
    let mut byte = *b"x";
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    // SAFETY: msghdr is plain data; a zeroed one names nothing.
    let mut message = unsafe { std::mem::zeroed::<libc::msghdr>() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = control.len();
    // SAFETY: the header names live buffers of the lengths it gives.
    assert_eq!(unsafe { libc::sendmsg(socket, &message, 0) }, 1);
}

/// A native recvmsg of one byte on `socket` with room for `capacity` bytes of
/// control data: its result, how many rights it got, which it closes, its
/// control length and its message flags.
fn pidfd_test_native_receive(socket: RawFd, capacity: usize) -> (isize, usize, usize, libc::c_int) {
    let mut byte = [0_u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    let mut control = vec![0_u8; capacity];
    // SAFETY: msghdr is plain data; a zeroed one names nothing.
    let mut message = unsafe { std::mem::zeroed::<libc::msghdr>() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = capacity;
    // SAFETY: the header names live buffers of the lengths it gives.
    let result = unsafe {
        libc::recvmsg(
            socket,
            &mut message,
            libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC,
        )
    };
    let received = if result < 0 {
        0
    } else {
        message.msg_controllen.min(capacity)
    };
    let rights = control_rights(&control[..received]);
    for fd in &rights {
        // SAFETY: the receive installed each right once, for this frame.
        drop(unsafe { std::fs::File::from_raw_fd(*fd) });
    }
    (
        result,
        rights.len(),
        message.msg_controllen,
        message.msg_flags,
    )
}

/// A receive with room for one of a message's two rights gets the first,
/// with the record's length and MSG_CTRUNC, as Linux's does
/// (`scm_detach_fds`), and the other leaves flight: it was its epoll's last
/// owner, so that epoll ends with its pidfd registration, while the received
/// descriptor keeps the first epoll and its registration.
#[test]
fn a_receive_with_room_for_one_of_two_epoll_rights_drops_the_second() {
    // SAFETY: CMSG_LEN is arithmetic on its argument.
    let room = unsafe { libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) } as usize;
    let (native_sender, native_receiver) = std::os::unix::net::UnixStream::pair().unwrap();
    let (first, second) = pidfd_test_native_pipe();
    pidfd_test_native_send_rights(
        native_sender.as_raw_fd(),
        &[first.as_raw_fd(), second.as_raw_fd()],
    );
    let (result, rights, length, flags) =
        pidfd_test_native_receive(native_receiver.as_raw_fd(), room);
    assert_eq!(
        (result, rights, length, flags & libc::MSG_CTRUNC),
        (1, 1, room, libc::MSG_CTRUNC),
        "Linux's receive"
    );
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let link = pidfd_test_shadow_link(&parent, fd);
    let mut epolls = Vec::new();
    for data in [1, 2] {
        let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
        assert_eq!(
            pidfd_test_epoll_ctl(
                &mut parent,
                &memory,
                epoll,
                libc::EPOLL_CTL_ADD,
                fd,
                libc::EPOLLIN as u32,
                data,
            ),
            0
        );
        epolls.push(epoll);
    }
    let first = pidfd_test_epoll_identity(&parent, epolls[0]);
    let (sender, receiver) = pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_STREAM);
    assert_eq!(
        pidfd_test_send_rights(
            &mut parent,
            &memory,
            sender,
            &[epolls[0] as libc::c_int, epolls[1] as libc::c_int],
        ),
        1
    );
    for epoll in &epolls {
        pidfd_test_close(&mut parent, &memory, *epoll);
    }
    let census = |parent: &ElfExecutor| {
        (
            epoll_rights_in_flight(&parent.state),
            pidfd_test_record(parent, fd).epoll_registrations(),
            pidfd_test_socket_descriptors(&link),
        )
    };
    assert_eq!(census(&parent), (2, 2, 2));
    let (result, rights, flags) =
        pidfd_test_receive_rights(&mut parent, &memory, receiver, 0, room);
    let received: libc::msghdr = read_struct(&memory, PIDFD_TEST_MESSAGE);
    assert_eq!(
        (
            result,
            rights.len(),
            received.msg_controllen,
            flags & libc::MSG_CTRUNC
        ),
        (1, 1, room, libc::MSG_CTRUNC),
        "as Linux's receive"
    );
    assert_eq!(
        census(&parent),
        (0, 1, 2),
        "the dropped right was its epoll's last owner"
    );
    let received = i64::from(rights[0]);
    assert!(Arc::ptr_eq(
        &pidfd_test_epoll_identity(&parent, received),
        &first
    ));
    drop(first);
    pidfd_test_close(&mut parent, &memory, received);
    assert_eq!(census(&parent), (0, 0, 1));
    for socket in [sender, receiver] {
        pidfd_test_close(&mut parent, &memory, socket);
    }
}

/// What a call of syscall `number` (read, readv, preadv2 at the current
/// position, or recvfrom with no flags and no address) for `length` bytes
/// from guest socket `socket` into the test byte returns.
fn pidfd_test_read_socket(
    executor: &mut ElfExecutor,
    memory: &GuestMemory,
    number: libc::c_long,
    socket: i64,
    length: usize,
) -> i64 {
    let iov = libc::iovec {
        iov_base: PIDFD_TEST_BYTE as usize as *mut libc::c_void,
        iov_len: length,
    };
    assert_eq!(
        write_struct(&ProviderMemory(memory), PIDFD_TEST_IOV, &iov),
        0
    );
    let args = match number {
        libc::SYS_readv => [socket as u64, PIDFD_TEST_IOV, 1, 0, 0, 0],
        libc::SYS_preadv2 => [socket as u64, PIDFD_TEST_IOV, 1, -1_i64 as u64, 0, 0],
        _ => [socket as u64, PIDFD_TEST_BYTE, length as u64, 0, 0, 0],
    };
    pidfd_test_call(executor, memory, number, args)
}

/// Whether the call `pidfd_test_read_socket` makes, on a native Unix stream
/// socket, discards the rights of the message it reaches.
fn pidfd_test_native_read_discards_rights(number: libc::c_long, length: usize) -> bool {
    let (sender, receiver) = std::os::unix::net::UnixStream::pair().unwrap();
    let (right, _write) = pidfd_test_native_pipe();
    pidfd_test_native_send_rights(sender.as_raw_fd(), &[right.as_raw_fd()]);
    let socket = receiver.as_raw_fd();
    let mut byte = [0_u8; 1];
    let iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: length,
    };
    // SAFETY: the byte and its iovec are live for `length` bytes.
    let result = unsafe {
        match number {
            libc::SYS_readv => libc::readv(socket, &iov, 1),
            libc::SYS_preadv2 => libc::syscall(
                libc::SYS_preadv2,
                libc::c_long::from(socket),
                &iov as *const libc::iovec,
                1 as libc::c_long,
                -1 as libc::c_long,
                0 as libc::c_long,
                0 as libc::c_long,
            ) as isize,
            libc::SYS_recvfrom => libc::recv(socket, byte.as_mut_ptr().cast(), length, 0),
            _ => libc::read(socket, byte.as_mut_ptr().cast(), length),
        }
    };
    assert_eq!(result, length as isize);
    let (_, rights, _, _) = pidfd_test_native_receive(socket, RIGHTS_CONTROL_CAPACITY);
    rights == 0
}

/// A read, readv, preadv2 at the current position or recvfrom of a socket
/// asks for no control data, so Linux discards the rights of the message it
/// consumes, and this backend, which receives them with room for all,
/// releases them (`receive_discarding_rights`). A read, readv or preadv2 of
/// no byte never reaches the socket (`sock_read_iter`), so its right stays
/// in flight for the next receive; a recvfrom of no byte takes a stream
/// message's rights (`unix_stream_read_generic`). Each case is Linux's own.
#[test]
fn a_read_of_a_socket_releases_the_epoll_rights_linux_discards() {
    for number in [
        libc::SYS_read,
        libc::SYS_readv,
        libc::SYS_preadv2,
        libc::SYS_recvfrom,
    ] {
        for length in [1, 0] {
            let case = format!("syscall {number} of {length} bytes");
            let discards = pidfd_test_native_read_discards_rights(number, length);
            assert_eq!(
                discards,
                length != 0 || number == libc::SYS_recvfrom,
                "{case}, natively"
            );
            let root = TestDir::new();
            let memory = pidfd_test_memory();
            let (mut parent, _child) = pidfd_test_family(&root, 2);
            let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
            let link = pidfd_test_shadow_link(&parent, fd);
            let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
            assert_eq!(
                pidfd_test_epoll_ctl(
                    &mut parent,
                    &memory,
                    epoll,
                    libc::EPOLL_CTL_ADD,
                    fd,
                    libc::EPOLLIN as u32,
                    1,
                ),
                0
            );
            let (sender, receiver) =
                pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_STREAM);
            assert_eq!(
                pidfd_test_send_rights(&mut parent, &memory, sender, &[epoll as libc::c_int]),
                1
            );
            pidfd_test_close(&mut parent, &memory, epoll);
            assert_eq!(
                pidfd_test_read_socket(&mut parent, &memory, number, receiver, length),
                length as i64,
                "{case}"
            );
            let census = |parent: &ElfExecutor| {
                (
                    epoll_rights_in_flight(&parent.state),
                    pidfd_test_record(parent, fd).epoll_registrations(),
                    pidfd_test_socket_descriptors(&link),
                )
            };
            if discards {
                assert_eq!(census(&parent), (0, 0, 1), "{case}");
            } else {
                assert_eq!(census(&parent), (1, 1, 2), "{case}");
                let (result, rights, _) = pidfd_test_receive_rights(
                    &mut parent,
                    &memory,
                    receiver,
                    0,
                    RIGHTS_CONTROL_CAPACITY,
                );
                assert_eq!((result, rights.len()), (1, 1), "{case}");
                pidfd_test_close(&mut parent, &memory, i64::from(rights[0]));
                assert_eq!(
                    census(&parent),
                    (0, 0, 1),
                    "{case}: the received descriptor was the epoll's"
                );
            }
            for socket in [sender, receiver] {
                pidfd_test_close(&mut parent, &memory, socket);
            }
        }
    }
}

/// A peek that another process's receive races: the other receive takes the
/// message, and with it the right, and closes what it got, after the peek's
/// host receive and before the peek looks its epoll up
/// (`EPOLL_RECEIVED_TEST_HOOK`). The peek's window, open from before its host
/// receive, keeps the hold of the right the other receive takes
/// (`PeekWindow`), so the epoll, its record and its pin outlive that close,
/// and the peeked descriptor joins the sender's epoll, with its pidfd
/// registration.
#[test]
fn a_peek_raced_by_another_processs_receive_keeps_the_senders_epoll() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let link = pidfd_test_shadow_link(&parent, fd);
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            epoll,
            libc::EPOLL_CTL_ADD,
            fd,
            libc::EPOLLIN as u32,
            1,
        ),
        0
    );
    let identity = pidfd_test_epoll_identity(&parent, epoll);
    let (sender, receiver) = pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_STREAM);
    assert_eq!(
        pidfd_test_send_rights(&mut parent, &memory, sender, &[epoll as libc::c_int]),
        1
    );
    let racer = std::rc::Rc::new(std::cell::RefCell::new(
        parent.fork_child(3, false, false).unwrap(),
    ));
    pidfd_test_close(&mut parent, &memory, epoll);
    pidfd_test_close(&mut racer.borrow_mut(), &pidfd_test_memory(), epoll);
    let census = |parent: &ElfExecutor| {
        (
            epoll_rights_in_flight(&parent.state),
            pidfd_test_record(parent, fd).epoll_registrations(),
            pidfd_test_socket_descriptors(&link),
        )
    };
    assert_eq!(census(&parent), (1, 1, 2), "the message owns the epoll");
    let hook_racer = racer.clone();
    let raced = std::rc::Rc::new(std::cell::Cell::new(false));
    let hook_raced = raced.clone();
    poll::EPOLL_RECEIVED_TEST_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            let memory = pidfd_test_memory();
            let mut racer = hook_racer.borrow_mut();
            let (result, rights, _) = pidfd_test_receive_rights(
                &mut racer,
                &memory,
                receiver,
                0,
                RIGHTS_CONTROL_CAPACITY,
            );
            assert_eq!((result, rights.len()), (1, 1));
            pidfd_test_close(&mut racer, &memory, i64::from(rights[0]));
            hook_raced.set(true);
        }));
    });
    let (result, peeked, _) = pidfd_test_receive_rights(
        &mut parent,
        &memory,
        receiver,
        libc::MSG_PEEK,
        RIGHTS_CONTROL_CAPACITY,
    );
    assert!(raced.get(), "the other receive ran inside the peek");
    assert_eq!((result, peeked.len()), (1, 1));
    let peeked = i64::from(peeked[0]);
    assert!(Arc::ptr_eq(
        &pidfd_test_epoll_identity(&parent, peeked),
        &identity
    ));
    drop(identity);
    assert_eq!(
        census(&parent),
        (0, 1, 2),
        "the peeked descriptor keeps the sender's epoll"
    );
    assert_eq!(
        pidfd_test_epoll_ctl(&mut parent, &memory, peeked, libc::EPOLL_CTL_DEL, fd, 0, 0),
        0
    );
    assert_eq!(census(&parent), (0, 0, 1));
    for closing in [peeked, sender, receiver] {
        pidfd_test_close(&mut parent, &memory, closing);
    }
    for socket in [sender, receiver] {
        pidfd_test_close(&mut racer.borrow_mut(), &pidfd_test_memory(), socket);
    }
}

/// Exec closes an epoll's close-on-exec descriptors: an epoll whose last
/// descriptor that was ends with its pidfd registration by the time the exec
/// is done (`replace_after_exec`), and one whose descriptor is not
/// close-on-exec keeps its registration, which reports the exit.
#[test]
fn exec_ends_the_pidfd_registration_of_an_epoll_it_closes_and_keeps_the_others() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    let opened = pidfd_test_open(&mut parent, &memory, 2, 0);
    // pidfd_open's descriptor is close-on-exec; dup's is not.
    let fd = pidfd_test_call(
        &mut parent,
        &memory,
        libc::SYS_dup,
        [opened as u64, 0, 0, 0, 0, 0],
    );
    let link = pidfd_test_shadow_link(&parent, fd);
    let mut epolls = Vec::new();
    for (flags, data) in [(libc::EPOLL_CLOEXEC, 1), (0, 2)] {
        let epoll = pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_epoll_create1,
            [flags as u64, 0, 0, 0, 0, 0],
        );
        assert_eq!(
            pidfd_test_epoll_ctl(
                &mut parent,
                &memory,
                epoll,
                libc::EPOLL_CTL_ADD,
                fd,
                libc::EPOLLIN as u32,
                data,
            ),
            0
        );
        epolls.push(epoll);
    }
    assert_eq!(
        (
            pidfd_test_record(&parent, fd).epoll_registrations(),
            pidfd_test_socket_descriptors(&link),
        ),
        (2, 2)
    );
    parent.replace_after_exec(test_state(&root.0)).unwrap();
    assert_eq!(
        (
            pidfd_test_record(&parent, fd).epoll_registrations(),
            pidfd_test_socket_descriptors(&link),
        ),
        (1, 2),
        "the close-on-exec epoll ended with the exec"
    );
    pidfd_test_exit(&mut parent, &mut child);
    assert_eq!(
        pidfd_test_epoll_wait(&mut parent, &memory, epolls[1]),
        BTreeMap::from([(2, libc::EPOLLIN as u32)])
    );
    pidfd_test_close(&mut parent, &memory, epolls[1]);
    assert_eq!(
        (
            pidfd_test_record(&parent, fd).epoll_registrations(),
            pidfd_test_socket_descriptors(&link),
        ),
        (0, 1)
    );
    pidfd_test_close(&mut parent, &memory, fd);
}

/// A call that has reached an epoll owns it until the call ends, so the epoll
/// outlives a sibling thread's close of its last descriptor. If the thread
/// exits before its call ends, as a thread that an exit_group takes in a
/// wait does, its exit releases the epoll (`PrivateCopyGate::close`), which
/// then ends with its pidfd registration.
#[test]
fn a_threads_exit_releases_the_epoll_that_its_unfinished_call_reached() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let link = pidfd_test_shadow_link(&parent, fd);
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            epoll,
            libc::EPOLL_CTL_ADD,
            fd,
            libc::EPOLLIN as u32,
            1,
        ),
        0
    );
    let mut thread = parent.thread_child(9).unwrap();
    // The thread's call reaches its copy of the epoll, as epoll_wait's fdget
    // does, and has not ended when the thread exits.
    let scope = thread.state.private_copy_gate.call_scope();
    assert!(
        host_fd(&thread.state, crate::elf::GuestFd(epoll as libc::c_int))
            .map(crate::elf::HostFd::raw)
            .is_some()
    );
    pidfd_test_close(&mut parent, &memory, epoll);
    let census = |parent: &ElfExecutor| {
        (
            pidfd_test_record(parent, fd).epoll_registrations(),
            pidfd_test_socket_descriptors(&link),
        )
    };
    assert_eq!(census(&parent), (1, 2), "the call owns the epoll");
    thread.release_files_on_exit();
    assert_eq!(census(&parent), (0, 1), "the exit released it");
    assert!(scope.end(9).is_ok());
    assert_eq!(census(&parent), (0, 1));
}

/// A control call that fails owned the epoll it reached all the same: when
/// a sibling closes the epoll's last descriptor during an ADD that Linux
/// refuses with EEXIST, or a MOD with EPOLLEXCLUSIVE that it refuses with
/// EINVAL, the epoll and its pidfd registration last until the call returns
/// its error, and end then.
#[test]
fn a_failed_control_call_releases_the_epoll_it_reached_when_it_returns() {
    for (operation, events, error) in [
        (libc::EPOLL_CTL_ADD, libc::EPOLLIN, libc::EEXIST),
        (
            libc::EPOLL_CTL_MOD,
            libc::EPOLLIN | libc::EPOLLEXCLUSIVE,
            libc::EINVAL,
        ),
    ] {
        let root = TestDir::new();
        let memory = pidfd_test_memory();
        let (parent, _child) = pidfd_test_family(&root, 2);
        let parent = std::rc::Rc::new(std::cell::RefCell::new(parent));
        let fd = pidfd_test_open(&mut parent.borrow_mut(), &memory, 2, 0);
        let link = pidfd_test_shadow_link(&parent.borrow(), fd);
        let epoll = pidfd_test_call(
            &mut parent.borrow_mut(),
            &memory,
            libc::SYS_epoll_create1,
            [0; 6],
        );
        assert_eq!(
            pidfd_test_epoll_ctl(
                &mut parent.borrow_mut(),
                &memory,
                epoll,
                libc::EPOLL_CTL_ADD,
                fd,
                libc::EPOLLIN as u32,
                1,
            ),
            0
        );
        let mut thread = parent.borrow().thread_child(9).unwrap();
        let closer = parent.clone();
        let hook_link = link.clone();
        let closed = std::rc::Rc::new(std::cell::Cell::new(false));
        let hook_closed = closed.clone();
        COPY_REACHED_TEST_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                let memory = pidfd_test_memory();
                let mut closer = closer.borrow_mut();
                pidfd_test_close(&mut closer, &memory, epoll);
                assert_eq!(
                    (
                        pidfd_test_record(&closer, fd).epoll_registrations(),
                        pidfd_test_socket_descriptors(&hook_link),
                    ),
                    (1, 2),
                    "the call owns the epoll"
                );
                hook_closed.set(true);
            }));
        });
        assert_eq!(
            pidfd_test_epoll_ctl(&mut thread, &memory, epoll, operation, fd, events as u32, 2),
            negative_errno(error),
            "operation {operation}"
        );
        assert!(closed.get(), "the close ran inside operation {operation}");
        assert_eq!(
            (
                pidfd_test_record(&parent.borrow(), fd).epoll_registrations(),
                pidfd_test_socket_descriptors(&link),
            ),
            (0, 1),
            "operation {operation}: the epoll ended when the call returned"
        );
    }
}
// Reviewer regressions for https://github.com/rrnewton/reverie/pull/1410.
// Include beside pidfd_tests.rs in the existing executor tests module.
// Run serially: the eventpoll descriptor count observes /proc/self/fd.

struct ReviewerDiscardedEpoll {
    pidfd: i64,
    epoll: i64,
    sender: libc::c_int,
    receiver: libc::c_int,
    shadow: std::path::PathBuf,
    eventpolls_before: usize,
}

fn reviewer_discarded_epoll_setup(
    executor: &mut ElfExecutor,
    memory: &GuestMemory,
    socket_kind: libc::c_int,
) -> ReviewerDiscardedEpoll {
    let pidfd = pidfd_test_open(executor, memory, 2, 0);
    assert!(pidfd >= 0);
    let shadow = pidfd_test_shadow_link(executor, pidfd);
    assert_eq!(pidfd_test_socket_descriptors(&shadow), 1);
    let eventpolls_before =
        pidfd_test_socket_descriptors(std::path::Path::new("anon_inode:[eventpoll]"));
    let epoll = pidfd_test_call(executor, memory, libc::SYS_epoll_create1, [0; 6]);
    assert!(epoll >= 0);
    assert_eq!(
        pidfd_test_epoll_ctl(
            executor,
            memory,
            epoll,
            libc::EPOLL_CTL_ADD,
            pidfd,
            libc::EPOLLIN as u32,
            0x1410,
        ),
        0
    );
    assert_eq!(pidfd_test_record(executor, pidfd).epoll_registrations(), 1);
    assert_eq!(
        pidfd_test_call(
            executor,
            memory,
            libc::SYS_socketpair,
            [
                libc::AF_UNIX as u64,
                (socket_kind | libc::SOCK_NONBLOCK) as u64,
                0,
                PIDFD_TEST_PAIR,
                0,
                0,
            ],
        ),
        0
    );
    let [sender, receiver]: [libc::c_int; 2] = read_struct(memory, PIDFD_TEST_PAIR);
    assert!(sender >= 0 && receiver >= 0);
    assert_ne!(sender, receiver);
    ReviewerDiscardedEpoll {
        pidfd,
        epoll,
        sender,
        receiver,
        shadow,
        eventpolls_before,
    }
}

fn reviewer_discarded_epoll_close(executor: &mut ElfExecutor, memory: &GuestMemory, fd: i64) {
    assert_eq!(
        pidfd_test_call(
            executor,
            memory,
            libc::SYS_close,
            [fd as u64, 0, 0, 0, 0, 0]
        ),
        0,
        "close of guest descriptor {fd}"
    );
}

fn reviewer_discarded_epoll_send(
    executor: &mut ElfExecutor,
    memory: &GuestMemory,
    case: &ReviewerDiscardedEpoll,
    payload_length: usize,
) -> i64 {
    assert!(payload_length <= 1);
    memory.write_raw(PIDFD_TEST_BYTE, b"x").unwrap();
    let iov = libc::iovec {
        iov_base: PIDFD_TEST_BYTE as usize as *mut libc::c_void,
        iov_len: payload_length,
    };
    assert_eq!(
        write_struct(&ProviderMemory(memory), PIDFD_TEST_IOV, &iov),
        0
    );
    let control = rights_control(&[case.epoll as libc::c_int]);
    assert!(control.len() <= RIGHTS_CONTROL_CAPACITY);
    memory.write_raw(PIDFD_TEST_CONTROL, &control).unwrap();
    // SAFETY: msghdr is plain data; its pointers below name guest memory.
    let mut message = unsafe { std::mem::zeroed::<libc::msghdr>() };
    message.msg_iov = PIDFD_TEST_IOV as usize as *mut libc::iovec;
    message.msg_iovlen = 1;
    message.msg_control = PIDFD_TEST_CONTROL as usize as *mut libc::c_void;
    message.msg_controllen = control.len();
    assert_eq!(
        write_struct(
            &ProviderMemory(memory),
            PIDFD_TEST_MESSAGE,
            &GuestMsghdr::from(&message)
        ),
        0
    );
    pidfd_test_call(
        executor,
        memory,
        libc::SYS_sendmsg,
        [
            case.sender as u64,
            PIDFD_TEST_MESSAGE,
            libc::MSG_DONTWAIT as u64,
            0,
            0,
            0,
        ],
    )
}

fn reviewer_discarded_epoll_prepare_receive(memory: &GuestMemory, control_capacity: usize) {
    assert!(control_capacity <= RIGHTS_CONTROL_CAPACITY);
    memory.write_raw(PIDFD_TEST_BYTE, b"?").unwrap();
    let iov = libc::iovec {
        iov_base: PIDFD_TEST_BYTE as usize as *mut libc::c_void,
        iov_len: 1,
    };
    assert_eq!(
        write_struct(&ProviderMemory(memory), PIDFD_TEST_IOV, &iov),
        0
    );
    memory
        .write_raw(PIDFD_TEST_CONTROL, &[0_u8; RIGHTS_CONTROL_CAPACITY])
        .unwrap();
    // SAFETY: msghdr is plain data; its pointers below name guest memory.
    let mut message = unsafe { std::mem::zeroed::<libc::msghdr>() };
    message.msg_iov = PIDFD_TEST_IOV as usize as *mut libc::iovec;
    message.msg_iovlen = 1;
    if control_capacity != 0 {
        message.msg_control = PIDFD_TEST_CONTROL as usize as *mut libc::c_void;
    }
    message.msg_controllen = control_capacity;
    assert_eq!(
        write_struct(
            &ProviderMemory(memory),
            PIDFD_TEST_MESSAGE,
            &GuestMsghdr::from(&message)
        ),
        0
    );
}

fn reviewer_discarded_epoll_assert_released(executor: &ElfExecutor, case: &ReviewerDiscardedEpoll) {
    assert_eq!(
        (
            pidfd_test_record(executor, case.pidfd).epoll_registrations(),
            pidfd_test_socket_descriptors(&case.shadow),
            pidfd_test_socket_descriptors(std::path::Path::new("anon_inode:[eventpoll]")),
        ),
        (0, 1, case.eventpolls_before),
        "after every guest epoll/socket alias and queued right is gone, no \
         registration, private shadow key, or host eventpoll descriptor may remain"
    );
}

#[test]
#[ignore = "dh-dk4cg1: in-flight rights are not released when the receiving socket's queue is destroyed"]
fn reviewer_closing_socket_with_unread_epoll_right_releases_pidfd_registration() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    let case = reviewer_discarded_epoll_setup(&mut parent, &memory, libc::SOCK_DGRAM);
    assert_eq!(
        reviewer_discarded_epoll_send(&mut parent, &memory, &case, 1),
        1
    );
    assert_ne!(
        pidfd_test_poll(&mut parent, &memory, i64::from(case.receiver)) & libc::POLLIN,
        0,
        "the receiving socket has the unread message"
    );
    reviewer_discarded_epoll_close(&mut parent, &memory, case.epoll);
    reviewer_discarded_epoll_close(&mut parent, &memory, i64::from(case.sender));
    assert_eq!(
        pidfd_test_record(&parent, case.pidfd).epoll_registrations(),
        1,
        "the queued right still owns the epoll before the receiver closes"
    );
    reviewer_discarded_epoll_close(&mut parent, &memory, i64::from(case.receiver));
    reviewer_discarded_epoll_assert_released(&parent, &case);
}

#[test]
fn reviewer_recvmsg_without_control_discards_epoll_right_and_releases_registration() {
    if pidfd_test_run_isolated(
        "reviewer_recvmsg_without_control_discards_epoll_right_and_releases_registration",
    ) {
        return;
    }
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    let case = reviewer_discarded_epoll_setup(&mut parent, &memory, libc::SOCK_DGRAM);
    assert_eq!(
        reviewer_discarded_epoll_send(&mut parent, &memory, &case, 1),
        1
    );
    reviewer_discarded_epoll_close(&mut parent, &memory, case.epoll);
    reviewer_discarded_epoll_prepare_receive(&memory, 0);
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_recvmsg,
            [
                case.receiver as u64,
                PIDFD_TEST_MESSAGE,
                libc::MSG_DONTWAIT as u64,
                0,
                0,
                0
            ],
        ),
        1,
        "the datagram is consumed even though its right cannot be returned"
    );
    let received: libc::msghdr = read_struct(&memory, PIDFD_TEST_MESSAGE);
    assert_eq!(received.msg_controllen, 0);
    assert_eq!(received.msg_flags & libc::MSG_CTRUNC, libc::MSG_CTRUNC);
    let mut payload = [0_u8; 1];
    memory.read_raw(PIDFD_TEST_BYTE, &mut payload).unwrap();
    assert_eq!(payload, *b"x");
    for socket in [case.sender, case.receiver] {
        reviewer_discarded_epoll_close(&mut parent, &memory, i64::from(socket));
    }
    reviewer_discarded_epoll_assert_released(&parent, &case);
}

#[test]
fn reviewer_zero_byte_stream_send_queues_no_epoll_right_and_releases_registration() {
    if pidfd_test_run_isolated(
        "reviewer_zero_byte_stream_send_queues_no_epoll_right_and_releases_registration",
    ) {
        return;
    }
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    let case = reviewer_discarded_epoll_setup(&mut parent, &memory, libc::SOCK_STREAM);
    assert_eq!(
        reviewer_discarded_epoll_send(&mut parent, &memory, &case, 0),
        0,
        "Linux accepts a zero-byte stream send but does not queue its rights"
    );
    reviewer_discarded_epoll_prepare_receive(&memory, RIGHTS_CONTROL_CAPACITY);
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_recvmsg,
            [
                case.receiver as u64,
                PIDFD_TEST_MESSAGE,
                libc::MSG_DONTWAIT as u64,
                0,
                0,
                0
            ],
        ),
        negative_errno(libc::EAGAIN),
        "with the sender still open, no payload or epoll right was queued"
    );
    for fd in [case.epoll, i64::from(case.sender), i64::from(case.receiver)] {
        reviewer_discarded_epoll_close(&mut parent, &memory, fd);
    }
    reviewer_discarded_epoll_assert_released(&parent, &case);
}
fn astra_ec_kcmp_failure_preserves_received_alias(fail_at_receive: bool) {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            epoll,
            libc::EPOLL_CTL_ADD,
            fd,
            libc::EPOLLIN as u32,
            17
        ),
        0
    );
    let (sender, receiver) = pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_STREAM);
    if !fail_at_receive {
        mapping_list::KCMP_FAILS_TEST_HOOK.with(|fails| fails.set(true));
    }
    assert_eq!(
        pidfd_test_send_rights(&mut parent, &memory, sender, &[epoll as libc::c_int]),
        1
    );
    if fail_at_receive {
        mapping_list::KCMP_FAILS_TEST_HOOK.with(|fails| fails.set(true));
    }
    let (received, rights, _) =
        pidfd_test_receive_rights(&mut parent, &memory, receiver, 0, RIGHTS_CONTROL_CAPACITY);
    assert_eq!((received, rights.len()), (1, 1));
    assert!(!mapping_list::KCMP_FAILS_TEST_HOOK.with(std::cell::Cell::get));
    let alias = i64::from(rights[0]);
    pidfd_test_close(&mut parent, &memory, epoll);
    assert_eq!(
        pidfd_test_epoll_ctl(&mut parent, &memory, alias, libc::EPOLL_CTL_DEL, fd, 0, 0),
        0,
        "a successful transfer preserves its epoll registration despite failed host kcmp; receive={fail_at_receive}"
    );
    assert_eq!(pidfd_test_record(&parent, fd).epoll_registrations(), 0);
    for closing in [alias, sender, receiver] {
        pidfd_test_close(&mut parent, &memory, closing);
    }
}

#[test]
fn astra_ec_kcmp_send_failure_keeps_received_epoll_alias() {
    astra_ec_kcmp_failure_preserves_received_alias(false);
}

#[test]
fn astra_ec_kcmp_receive_failure_keeps_received_epoll_alias() {
    astra_ec_kcmp_failure_preserves_received_alias(true);
}
// Reviewer regression for https://github.com/rrnewton/reverie/pull/1410.
// Include beside pidfd_tests.rs in the existing executor tests module.
// An external sender can pass the same epoll twice in one SCM_RIGHTS record.
// The two received descriptor numbers name one open file description, so
// closing one must preserve an existing pidfd registration through the other.
#[test]
fn reviewer_external_epoll_alias_keeps_registration_after_first_alias_closes() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let mut state = test_state(&root.0);
    let (outside, inside) = std::os::unix::net::UnixStream::pair().unwrap();
    outside.set_nonblocking(true).unwrap();
    assert!(
        state
            .insert_file(
                PIDFD_TEST_OUTSIDE,
                std::fs::File::from(std::os::fd::OwnedFd::from(inside)),
            )
            .is_empty()
    );
    let mut parent = ElfExecutor::<GuestMemory>::new(state, false);
    let _child = parent.fork_child(2, false, false).unwrap();
    let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
    assert!(pidfd >= 0);
    let shadow = pidfd_test_shadow_link(&parent, pidfd);

    // SAFETY: epoll_create1 has no memory arguments.
    let raw = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
    assert!(raw >= 0);
    // SAFETY: epoll_create1 returned a new descriptor owned by this frame.
    let native_epoll = unsafe { std::fs::File::from_raw_fd(raw) };
    pidfd_test_native_send_rights(
        outside.as_raw_fd(),
        &[native_epoll.as_raw_fd(), native_epoll.as_raw_fd()],
    );
    drop(native_epoll);
    let (result, rights, flags) = pidfd_test_receive_rights(
        &mut parent,
        &memory,
        i64::from(PIDFD_TEST_OUTSIDE),
        0,
        RIGHTS_CONTROL_CAPACITY,
    );
    assert_eq!((result, rights.len(), flags & libc::MSG_CTRUNC), (1, 2, 0));
    assert_ne!(
        rights[0], rights[1],
        "the receive installs two descriptor numbers"
    );
    let first = i64::from(rights[0]);
    let second = i64::from(rights[1]);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            first,
            libc::EPOLL_CTL_ADD,
            pidfd,
            libc::EPOLLIN as u32,
            0x1410,
        ),
        negative_errno(libc::ENOSYS)
    );
    assert_eq!(
        parent.take_unsupported_refusal(),
        pidfd_test_imported_epoll_refusal()
    );
    pidfd_test_close(&mut parent, &memory, first);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            second,
            libc::EPOLL_CTL_DEL,
            pidfd,
            0,
            0,
        ),
        negative_errno(libc::ENOENT),
        "the refused registration left none for the surviving external alias to find"
    );
    assert_eq!(pidfd_test_record(&parent, pidfd).epoll_registrations(), 0);
    assert_eq!(pidfd_test_socket_descriptors(&shadow), 1);
    for closing in [second, i64::from(PIDFD_TEST_OUTSIDE)] {
        pidfd_test_close(&mut parent, &memory, closing);
    }
}
/// A datagram whose payload copy faults is consumed by Linux. Its discarded
/// SCM_RIGHTS epoll must therefore release its last ownership, including the
/// private pidfd registration. This is not the accepted unread-socket-close
/// limitation: the subsequent valid receive proves that the queue is empty
/// before either socket closes.
/// Reviewer regression for https://github.com/rrnewton/reverie/pull/1410 at
/// ec54a6c4be9de21636a26320ccb23e4d6c60da82.
#[test]
fn reviewer_faulted_datagram_receive_releases_consumed_epoll_right() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    assert!(fd >= 0);
    let shadow = pidfd_test_shadow_link(&parent, fd);
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert!(epoll >= 0);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            epoll,
            libc::EPOLL_CTL_ADD,
            fd,
            libc::EPOLLIN as u32,
            0x1410,
        ),
        0
    );
    let (sender, receiver) =
        pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK);
    assert_eq!(
        pidfd_test_send_rights(&mut parent, &memory, sender, &[epoll as libc::c_int]),
        1
    );
    pidfd_test_close(&mut parent, &memory, epoll);
    assert_eq!(
        (
            epoll_rights_in_flight(&parent.state),
            pidfd_test_record(&parent, fd).epoll_registrations(),
        ),
        (1, 1),
        "the queued right is the epoll's remaining owner"
    );

    // The msghdr, iovec array and control buffer themselves remain valid.
    // Only the payload destination is inaccessible. It is a canonical user
    // address beyond the fixture's guest memory, so import_iovec's address
    // range check succeeds and the actual payload copy faults.
    memory
        .write_raw(PIDFD_TEST_CONTROL, &[0_u8; RIGHTS_CONTROL_CAPACITY])
        .unwrap();
    pidfd_test_message(&memory, RIGHTS_CONTROL_CAPACITY);
    let faulting_iov = libc::iovec {
        iov_base: (PIDFD_TEST_MEMORY + PAGE_SIZE as usize) as *mut libc::c_void,
        iov_len: 1,
    };
    assert_eq!(
        write_struct(&ProviderMemory(&memory), PIDFD_TEST_IOV, &faulting_iov),
        0
    );
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_recvmsg,
            [
                receiver as u64,
                PIDFD_TEST_MESSAGE,
                libc::MSG_DONTWAIT as u64,
                0,
                0,
                0,
            ],
        ),
        // Adapted (opuskvm): a consuming receive into a buffer that is not
        // all writable, while its epoll right is in flight, is refused by
        // name before any effect (`refuse_unwritable_record_buffer`).
        // Original: `negative_errno(libc::EFAULT)`.
        negative_errno(libc::ENOSYS),
        "the datagram's receive is refused"
    );
    assert_eq!(
        parent.take_unsupported_refusal(),
        pidfd_test_unwritable_record_buffer_refusal()
    );

    // Adapted (opuskvm): the refused receive left the datagram queued, so the
    // receive with a valid destination takes it, with its right, which the
    // guest then closes. Original: a recvmsg here answered EAGAIN, "the
    // faulting receive consumed the sole datagram".
    let (next_result, rights, _) =
        pidfd_test_receive_rights(&mut parent, &memory, receiver, 0, RIGHTS_CONTROL_CAPACITY);
    assert_eq!(
        (next_result, rights.len()),
        (1, 1),
        "the refused receive left the sole datagram queued"
    );
    for socket in [i64::from(rights[0]), sender, receiver] {
        pidfd_test_close(&mut parent, &memory, socket);
    }
    assert_eq!(
        (
            epoll_rights_in_flight(&parent.state),
            pidfd_test_record(&parent, fd).epoll_registrations(),
            pidfd_test_socket_descriptors(&shadow),
        ),
        (0, 0, 1),
        "a consumed datagram leaves no in-flight epoll, private registration, \
         or shadow key after its payload copy faults"
    );
}

// Reviewer regression for https://github.com/rrnewton/reverie/pull/1410.
// Include beside pidfd_tests.rs in the existing executor tests module.
// No production instrumentation is needed. At ec54a6c4, the receiving
// executor blocks in SYS_read after classifying the empty transfer registry.
// Only after /proc proves that wait do we send a tracked epoll right.
// Run serially because the final census counts host eventpoll descriptors.
#[test]
fn reviewer_epoll_right_sent_after_socket_read_started_is_released() {
    if pidfd_test_run_isolated("reviewer_epoll_right_sent_after_socket_read_started_is_released") {
        return;
    }
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _target) = pidfd_test_family(&root, 2);
    let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
    assert!(pidfd >= 0);
    let shadow = pidfd_test_shadow_link(&parent, pidfd);
    let eventpolls_before =
        pidfd_test_socket_descriptors(std::path::Path::new("anon_inode:[eventpoll]"));
    let (sender, receiver) = pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_STREAM);
    let mut reader = parent.fork_child(3, false, false).unwrap();
    assert!(!Arc::ptr_eq(&parent.file_table, &reader.file_table));
    pidfd_test_close(&mut reader, &memory, sender);
    let receiver_host = pidfd_test_guest_fds(&reader)[&(receiver as libc::c_int)];
    let receiver_link = std::fs::read_link(format!("/proc/self/fd/{receiver_host}")).unwrap();
    pidfd_test_close(&mut parent, &memory, receiver);

    // This timeout bounds cleanup even if the observation or send fails.
    // It changes no successful read result: the one byte arrives only after
    // the test has observed this socket's blocking native read.
    let timeout = libc::timeval {
        tv_sec: 5,
        tv_usec: 0,
    };
    // SAFETY: receiver_host is the reader's live socket; timeout and its
    // length describe initialized storage of this frame.
    assert_eq!(
        unsafe {
            libc::setsockopt(
                receiver_host,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                std::ptr::from_ref(&timeout).cast(),
                std::mem::size_of_val(&timeout) as libc::socklen_t,
            )
        },
        0
    );

    // Created after the fork, so the reader has no original epoll alias.
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert!(epoll >= 0);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            epoll,
            libc::EPOLL_CTL_ADD,
            pidfd,
            libc::EPOLLIN as u32,
            0x1410,
        ),
        0
    );
    assert_eq!(epoll_rights_in_flight(&parent.state), 0);

    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (observed, sent, shutdown, result, payload) = std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            let memory = pidfd_test_memory();
            // SAFETY: gettid has no pointer arguments.
            let tid = unsafe { libc::syscall(libc::SYS_gettid) } as libc::pid_t;
            started_tx.send(tid).unwrap();
            let result = pidfd_test_call(
                &mut reader,
                &memory,
                libc::SYS_read,
                [receiver as u64, PIDFD_TEST_BYTE, 1, 0, 0, 0],
            );
            let mut payload = [0_u8; 1];
            memory.read_raw(PIDFD_TEST_BYTE, &mut payload).unwrap();
            (result, payload)
        });
        let tid = started_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("the reader starts within the bounded observation window");
        let syscall_path = format!("/proc/self/task/{tid}/syscall");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        let mut observed = None;
        while std::time::Instant::now() < deadline {
            if let Ok(line) = std::fs::read_to_string(&syscall_path) {
                let words: Vec<_> = line.split_whitespace().collect();
                let number = words.first().and_then(|word| word.parse::<i64>().ok());
                let hex_arg = |index: usize| {
                    words.get(index).and_then(|word| {
                        u64::from_str_radix(word.trim_start_matches("0x"), 16).ok()
                    })
                };
                // SYS_read is the vulnerable ec54 path. Accept a blocking
                // recvmsg too so a corrected implementation can receive and
                // discard rights without changing this semantic oracle.
                let receives = match number {
                    Some(number) if number == libc::SYS_read => hex_arg(3) == Some(1),
                    Some(number) if number == libc::SYS_recvmsg => true,
                    _ => false,
                };
                if receives
                    && let Some(host_fd) = hex_arg(1)
                    && std::fs::read_link(format!("/proc/self/fd/{host_fd}"))
                        .ok()
                        .as_ref()
                        == Some(&receiver_link)
                {
                    observed = Some(line);
                    break;
                }
            }
            if worker.is_finished() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        // Even a failed observation sends/shuts down before asserting, so
        // the worker is joined and cannot remain blocked after a test panic.
        let sent = pidfd_test_send_rights(&mut parent, &memory, sender, &[epoll as libc::c_int]);
        let shutdown = pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_shutdown,
            [sender as u64, libc::SHUT_WR as u64, 0, 0, 0, 0],
        );
        let (result, payload) = worker.join().unwrap();
        (observed, sent, shutdown, result, payload)
    });
    assert!(
        observed.is_some(),
        "the receiver must enter its native socket read before the epoll right is sent"
    );
    eprintln!(
        "receiver blocked before tracked send: {}",
        observed.unwrap().trim()
    );
    assert_eq!(sent, 1, "the tracked epoll right accompanies one byte");
    assert_eq!(shutdown, 0);
    assert_eq!(
        (result, payload),
        (1, *b"x"),
        "the same blocked guest read consumes the send"
    );

    pidfd_test_close(&mut parent, &memory, epoll);
    pidfd_test_close(&mut parent, &memory, sender);
    pidfd_test_close(&mut reader, &memory, receiver);
    pidfd_test_close(&mut reader, &memory, pidfd);
    assert_eq!(
        (
            epoll_rights_in_flight(&parent.state),
            pidfd_test_record(&parent, pidfd).epoll_registrations(),
            pidfd_test_socket_descriptors(&shadow),
            pidfd_test_socket_descriptors(std::path::Path::new("anon_inode:[eventpoll]")),
        ),
        (0, 0, 1, eventpolls_before),
        "a right discarded by the already-running read must release its epoll \
         and registration after the original epoll and all socket aliases close"
    );
}

/// Two consuming receives of rights naming the same epoll must each own
/// the epoll between receiving its native File and installing its guest
/// binding. This deterministically splits the first receive immediately
/// after received_epoll returns (socket.rs:1523 at ec54a6c4): its identity
/// table lock has been released, but install_native_poll_description has
/// not run. A second process has its own descriptor-table lock and can
/// legally receive and close the other queued right in that interval.
///
/// Both receives consume real SCM_RIGHTS messages. The first native File is
/// obtained with recvmsg, never synthesized with fcntl. Only the scheduling
/// seam and the remainder of the first receive's installation are explicit.
/// Reviewer regression for https://github.com/rrnewton/reverie/pull/1410 at
/// ec54a6c4be9de21636a26320ccb23e4d6c60da82.
#[test]
fn reviewer_two_consuming_receives_keep_each_epoll_until_its_binding_is_installed() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let racer_memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
    assert!(fd >= 0);
    let shadow = pidfd_test_shadow_link(&parent, fd);
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert!(epoll >= 0);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            epoll,
            libc::EPOLL_CTL_ADD,
            fd,
            libc::EPOLLIN as u32,
            0x1410,
        ),
        0
    );
    let (sender, receiver) =
        pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK);
    // Distinct datagrams permit the two processes to consume one apiece.
    for _ in 0..2 {
        assert_eq!(
            pidfd_test_send_rights(&mut parent, &memory, sender, &[epoll as libc::c_int]),
            1
        );
    }
    let mut racer = parent.fork_child(3, false, false).unwrap();
    assert!(!Arc::ptr_eq(&parent.file_table, &racer.file_table));
    pidfd_test_close(&mut parent, &memory, epoll);
    pidfd_test_close(&mut racer, &racer_memory, epoll);
    assert_eq!(
        (
            epoll_rights_in_flight(&parent.state),
            pidfd_test_record(&parent, fd).epoll_registrations(),
            pidfd_test_socket_descriptors(&shadow),
        ),
        (2, 1, 2),
        "both original epoll aliases are closed; only queued rights own it"
    );

    // Match recvmsg's authoritative-table scope for the first receiver.
    // The racer has a separate table, so this guard does not serialize its
    // receive with the installation below.
    let first_call = parent.state.private_copy_gate.call_scope();
    let first_table = parent.file_table.clone();
    let mut first_table = first_table.lock().unwrap();
    first_table.install(&mut parent.state).unwrap();
    let receiver_raw = host_fd(&parent.state, crate::elf::GuestFd(receiver as libc::c_int))
        .map(crate::elf::HostFd::raw)
        .unwrap();
    let mut byte = [0_u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: byte.len(),
    };
    let mut control = vec![0_u8; RIGHTS_CONTROL_CAPACITY];
    // SAFETY: msghdr is plain data; all its buffer fields below point to
    // initialized storage for the specified lengths.
    let mut message = unsafe { std::mem::zeroed::<libc::msghdr>() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = control.len();
    // SAFETY: receiver_raw is live and the header names the buffers above.
    assert_eq!(
        unsafe {
            libc::recvmsg(
                receiver_raw,
                &mut message,
                libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC,
            )
        },
        1,
        "the first receive actually consumes its queued datagram"
    );
    assert_eq!(byte, *b"x");
    assert_eq!(message.msg_flags & libc::MSG_CTRUNC, 0);
    assert!(message.msg_controllen <= control.len());
    let native_rights = control_rights(&control[..message.msg_controllen]);
    assert_eq!(native_rights.len(), 1);
    assert!(native_rights[0] >= 0);
    // SAFETY: recvmsg installed this descriptor once; this frame now owns it.
    let first_file = unsafe { std::fs::File::from_raw_fd(native_rights[0]) };
    let (first_identity, first_holds) = received_epoll(&parent.state, &first_file, false)
        .unwrap()
        .expect("the native receive returned the tracked epoll");
    assert_eq!(epoll_rights_in_flight(&parent.state), 1);

    // Legal scheduling seam: first_file, first_identity and first_holds are
    // exactly the pending result that install_received_rights owns after
    // received_epoll returns. No identity-table, pin, or epoll-domain lock
    // crosses this seam. Do not mint an extra EpollHold in the test.
    let (result, second_rights, _) = pidfd_test_receive_rights(
        &mut racer,
        &racer_memory,
        receiver,
        0,
        RIGHTS_CONTROL_CAPACITY,
    );
    assert_eq!((result, second_rights.len()), (1, 1));
    let second = i64::from(second_rights[0]);
    assert!(Arc::ptr_eq(
        &pidfd_test_epoll_identity(&racer, second),
        &first_identity,
    ));
    pidfd_test_close(&mut racer, &racer_memory, second);
    let pending_census = (
        epoll_rights_in_flight(&parent.state),
        pidfd_test_record(&parent, fd).epoll_registrations(),
        pidfd_test_socket_descriptors(&shadow),
    );

    // Finish the first receive with the File it really received, then
    // publish its descriptor before using the ordinary executor again.
    // The generic insertion helper supplies the normal guest descriptor
    // identity and CLOEXEC metadata for this otherwise ordinary epoll.
    let first = insert_file_with_flags(&mut parent.state, first_file, true, None);
    assert!(first >= 0);
    install_native_poll_description(
        &mut parent.state,
        first as libc::c_int,
        NativePollDescription::Epoll(first_identity),
    );
    // As in install_received_rights, the pending receive holds are released
    // only after the installed descriptor has acquired its ownership.
    drop(first_holds);
    first_table.update_from_elf(&parent.state).unwrap();
    drop(first_table);
    first_call.end(parent.state.tid).unwrap();

    let deleted = pidfd_test_epoll_ctl(&mut parent, &memory, first, libc::EPOLL_CTL_DEL, fd, 0, 0);
    assert_eq!(
        (pending_census, deleted),
        ((0, 1, 2), 0),
        "the first consumed File must keep the epoll's registration through \
         the second receiver's close and find it after installation"
    );
    assert_eq!(pidfd_test_record(&parent, fd).epoll_registrations(), 0);
    assert_eq!(pidfd_test_socket_descriptors(&shadow), 1);
    for closing in [first, sender, receiver] {
        pidfd_test_close(&mut parent, &memory, closing);
    }
    for socket in [sender, receiver] {
        pidfd_test_close(&mut racer, &racer_memory, socket);
    }
}

/// A new tracked send can arrive after a peek has sampled the transfer
/// registry. The peek's native File must then own the epoll while another
/// process consumes and closes the queued right, before the peek installs
/// its descriptor. The existing prequeued-PEEK test samples that epoll;
/// this test deliberately queues it after the sampling point.
///
/// This is an explicit scheduling seam in the normal recvmsg sequence at
/// ec54a6c4: socket.rs:1812/1880 sample tracking/holds, native MSG_PEEK really
/// obtains its File, then install_received_rights performs normal identity
/// lookup and installation. No production instrumentation, synthetic fcntl
/// receive, or additional EpollHold is used. All three executors have
/// separate file-table locks, as independent guest processes do.
/// Reviewer regression for https://github.com/rrnewton/reverie/pull/1410.
#[test]
fn reviewer_peek_keeps_an_epoll_sent_after_its_transfer_snapshot() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let sender_memory = pidfd_test_memory();
    let consumer_memory = pidfd_test_memory();
    let (mut peeker, _target) = pidfd_test_family(&root, 2);
    let pidfd = pidfd_test_open(&mut peeker, &memory, 2, 0);
    assert!(pidfd >= 0);
    let shadow = pidfd_test_shadow_link(&peeker, pidfd);
    let (sender, receiver) =
        pidfd_test_socket_pair(&mut peeker, &memory, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK);
    let mut producer = peeker.fork_child(3, false, false).unwrap();
    let mut consumer = peeker.fork_child(4, false, false).unwrap();
    assert!(!Arc::ptr_eq(&peeker.file_table, &producer.file_table));
    assert!(!Arc::ptr_eq(&peeker.file_table, &consumer.file_table));
    assert!(!Arc::ptr_eq(&producer.file_table, &consumer.file_table));
    // Only the producer opens E; neither receiver inherits an original
    // descriptor that could accidentally keep its logical identity alive.
    let epoll = pidfd_test_call(
        &mut producer,
        &sender_memory,
        libc::SYS_epoll_create1,
        [0; 6],
    );
    assert!(epoll >= 0);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut producer,
            &sender_memory,
            epoll,
            libc::EPOLL_CTL_ADD,
            pidfd,
            libc::EPOLLIN as u32,
            0x1410,
        ),
        0
    );

    // Begin A's real call scope and authoritative-table scope, then take
    // exactly the normal receive's tracking/ownership snapshots. These
    // helpers release the identity-table lock before the scheduling seam.
    let peek_call = peeker.state.private_copy_gate.call_scope();
    let peek_table = peeker.file_table.clone();
    let mut peek_table = peek_table.lock().unwrap();
    peek_table.install(&mut peeker.state).unwrap();
    let receiver_raw = host_fd(&peeker.state, crate::elf::GuestFd(receiver as libc::c_int))
        .map(crate::elf::HostFd::raw)
        .unwrap();
    let flags = libc::MSG_PEEK | libc::MSG_DONTWAIT;
    // Adapted from ec54a6c4's selection, which sampled tracked rights and
    // held the epolls already in flight: recvmsg now asks a Unix socket for
    // full control whatever is in flight, and a peek opens its window here,
    // before its host receive (`PeekWindow`).
    let full_control = is_unix_socket(receiver_raw);
    let peek_holds =
        (full_control && flags & libc::MSG_PEEK != 0).then(|| PeekWindow::open(&peeker.state));
    assert_eq!(
        epoll_rights_in_flight(&peeker.state),
        0,
        "no tracked message exists at A's snapshot"
    );
    assert!(peek_holds.is_some());

    // B runs after the snapshot and before A enters the native receive.
    assert_eq!(
        pidfd_test_send_rights(
            &mut producer,
            &sender_memory,
            sender,
            &[epoll as libc::c_int]
        ),
        1
    );
    pidfd_test_close(&mut producer, &sender_memory, epoll);
    assert_eq!(
        (
            epoll_rights_in_flight(&peeker.state),
            pidfd_test_record(&peeker, pidfd).epoll_registrations(),
        ),
        (1, 1),
        "only the queued right owns E before A's native peek"
    );

    let mut byte = [0_u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: byte.len(),
    };
    // With full_control=false, this is exactly the guest's advertised room.
    // It is sufficient for the one right, so truncation is not involved.
    let mut control = vec![0_u8; RIGHTS_CONTROL_CAPACITY];
    // SAFETY: msghdr is plain data and every buffer below is initialized
    // storage of this frame for the length supplied to the native receive.
    let mut message = unsafe { std::mem::zeroed::<libc::msghdr>() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = control.len();
    // SAFETY: receiver_raw is the live socket reached by A's call scope.
    assert_eq!(
        unsafe { libc::recvmsg(receiver_raw, &mut message, flags | libc::MSG_CMSG_CLOEXEC,) },
        1
    );
    assert_eq!(byte, *b"x");
    assert_eq!(message.msg_flags & libc::MSG_CTRUNC, 0);
    assert!(message.msg_controllen <= control.len());
    let SanitizedReceivedControl {
        bytes: mut control_bytes,
        rights,
        stripped_unsupported,
    } = sanitize_received_control(&control[..message.msg_controllen]).unwrap();
    assert!(!stripped_unsupported);
    assert_eq!(
        rights.len(),
        1,
        "A owns the File returned by native MSG_PEEK"
    );
    memory.write_raw(PIDFD_TEST_BYTE, &byte).unwrap();

    // C really consumes the still-queued datagram and closes the descriptor
    // it received. A retains the native File above, but has not looked up
    // its identity or installed a binding yet. No extra owner is added.
    let (consumed, consumed_rights, consumed_flags) = pidfd_test_receive_rights(
        &mut consumer,
        &consumer_memory,
        receiver,
        0,
        RIGHTS_CONTROL_CAPACITY,
    );
    assert_eq!(
        (
            consumed,
            consumed_rights.len(),
            consumed_flags & libc::MSG_CTRUNC
        ),
        (1, 1, 0)
    );
    pidfd_test_close(
        &mut consumer,
        &consumer_memory,
        i64::from(consumed_rights[0]),
    );
    let pending_census = (
        epoll_rights_in_flight(&peeker.state),
        pidfd_test_record(&peeker, pidfd).epoll_registrations(),
        pidfd_test_socket_descriptors(&shadow),
    );

    // Resume A using the actual normal receive installation helper. It
    // performs received_epoll(peek=true) and owns any holds that lookup
    // returns until after the binding is installed. Keep A's normal peek
    // holds until this point as recvmsg does, even though this sample was
    // empty; never manufacture another hold to hide the missing ownership.
    let receiving = host_object(receiver_raw);
    let installed = install_received_rights(
        &mut peeker.state,
        &mut control_bytes,
        rights,
        false,
        true,
        receiving,
    )
    .unwrap();
    assert_eq!(installed.len(), 1);
    let peeked = i64::from(installed[0]);
    assert_eq!(control_rights(&control_bytes), installed);
    memory
        .write_raw(PIDFD_TEST_CONTROL, &control_bytes)
        .unwrap();
    drop(peek_holds);
    peek_table.update_from_elf(&peeker.state).unwrap();
    drop(peek_table);
    peek_call.end(peeker.state.tid).unwrap();

    let deleted = pidfd_test_epoll_ctl(
        &mut peeker,
        &memory,
        peeked,
        libc::EPOLL_CTL_DEL,
        pidfd,
        0,
        0,
    );
    assert_eq!(
        (pending_census, deleted),
        ((0, 1, 2), 0),
        "A's real peeked File must preserve the registration while C closes \
         its consumed alias, even though B sent after A's transfer snapshot"
    );
    assert_eq!(pidfd_test_record(&peeker, pidfd).epoll_registrations(), 0);
    assert_eq!(pidfd_test_socket_descriptors(&shadow), 1);
    pidfd_test_close(&mut peeker, &memory, peeked);
    for socket in [sender, receiver] {
        pidfd_test_close(&mut peeker, &memory, socket);
        pidfd_test_close(&mut producer, &sender_memory, socket);
        pidfd_test_close(&mut consumer, &consumer_memory, socket);
    }
}

/// Whether this thread's `/proc/self/task/<tid>/syscall` says that it waits
/// in a native recvmsg of the socket whose `/proc/self/fd` link is `link`.
fn pidfd_test_waits_in_recvmsg(tid: libc::pid_t, link: &std::path::Path) -> bool {
    let Ok(line) = std::fs::read_to_string(format!("/proc/self/task/{tid}/syscall")) else {
        return false;
    };
    let words: Vec<_> = line.split_whitespace().collect();
    words.first().and_then(|word| word.parse::<i64>().ok()) == Some(libc::SYS_recvmsg)
        && words
            .get(1)
            .and_then(|word| u64::from_str_radix(word.trim_start_matches("0x"), 16).ok())
            .and_then(|fd| std::fs::read_link(format!("/proc/self/fd/{fd}")).ok())
            .is_some_and(|target| target == link)
}

/// A peek that waits on one socket holds no window (`PeekWindow`): recvfrom,
/// which waits in its host receive, opens none, and recvmsg's window spans
/// only its host receive, which never waits. So epolls that cycle through
/// another socket meanwhile, each created, registered, sent, received and
/// closed, each end with their cycle: while the peek still waits, no window,
/// window hold or record is left, and the pidfd's keys and this process's
/// eventpoll descriptors are back where they started.
#[test]
fn a_waiting_peek_holds_no_window_while_epolls_cycle_through_another_socket() {
    if pidfd_test_run_isolated(
        "a_waiting_peek_holds_no_window_while_epolls_cycle_through_another_socket",
    ) {
        return;
    }
    const CYCLES: usize = 32;
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _target) = pidfd_test_family(&root, 2);
    let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let link = pidfd_test_shadow_link(&parent, pidfd);
    let eventpolls = std::path::Path::new("anon_inode:[eventpoll]");
    let eventpolls_before = pidfd_test_socket_descriptors(eventpolls);
    let (waiting_sender, waiting) = pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_STREAM);
    let (sender, receiver) =
        pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK);
    let mut peeker = parent.fork_child(3, false, false).unwrap();
    let waiting_host = pidfd_test_guest_fds(&peeker)[&(waiting as libc::c_int)];
    let waiting_link = std::fs::read_link(format!("/proc/self/fd/{waiting_host}")).unwrap();
    // Bounds the wait if the test fails before it sends the byte that ends it.
    let timeout = libc::timeval {
        tv_sec: 20,
        tv_usec: 0,
    };
    // SAFETY: waiting_host is the peeker's live socket; timeout and its
    // length describe initialized storage of this frame.
    assert_eq!(
        unsafe {
            libc::setsockopt(
                waiting_host,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                std::ptr::from_ref(&timeout).cast(),
                std::mem::size_of_val(&timeout) as libc::socklen_t,
            )
        },
        0
    );
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (waited, censuses, peeked) = std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            let memory = pidfd_test_memory();
            // SAFETY: gettid has no pointer arguments.
            let tid = unsafe { libc::syscall(libc::SYS_gettid) } as libc::pid_t;
            started_tx.send(tid).unwrap();
            pidfd_test_call(
                &mut peeker,
                &memory,
                libc::SYS_recvfrom,
                [
                    waiting as u64,
                    PIDFD_TEST_BYTE,
                    1,
                    libc::MSG_PEEK as u64,
                    0,
                    0,
                ],
            )
        });
        let tid = started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !pidfd_test_waits_in_recvmsg(tid, &waiting_link)
            && std::time::Instant::now() < deadline
            && !worker.is_finished()
        {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let waited = pidfd_test_waits_in_recvmsg(tid, &waiting_link);
        let mut censuses = Vec::new();
        for cycle in 0..CYCLES {
            let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
            assert_eq!(
                pidfd_test_epoll_ctl(
                    &mut parent,
                    &memory,
                    epoll,
                    libc::EPOLL_CTL_ADD,
                    pidfd,
                    libc::EPOLLIN as u32,
                    cycle as u64,
                ),
                0
            );
            assert_eq!(
                pidfd_test_send_rights(&mut parent, &memory, sender, &[epoll as libc::c_int]),
                1
            );
            pidfd_test_close(&mut parent, &memory, epoll);
            let (result, rights, _) = pidfd_test_receive_rights(
                &mut parent,
                &memory,
                receiver,
                0,
                RIGHTS_CONTROL_CAPACITY,
            );
            assert_eq!((result, rights.len()), (1, 1));
            pidfd_test_close(&mut parent, &memory, i64::from(rights[0]));
            censuses.push((
                epoll_transfer_census(&parent.state),
                epoll_rights_in_flight(&parent.state),
                pidfd_test_record(&parent, pidfd).epoll_registrations(),
                pidfd_test_socket_descriptors(&link),
                pidfd_test_socket_descriptors(eventpolls),
            ));
        }
        // The peek still waits: the census above was taken meanwhile.
        let still_waiting = pidfd_test_waits_in_recvmsg(tid, &waiting_link);
        memory.write_raw(PIDFD_TEST_BYTE, b"y").unwrap();
        assert_eq!(
            pidfd_test_call(
                &mut parent,
                &memory,
                libc::SYS_write,
                [waiting_sender as u64, PIDFD_TEST_BYTE, 1, 0, 0, 0],
            ),
            1
        );
        (waited && still_waiting, censuses, worker.join().unwrap())
    });
    assert!(waited, "the peek waited in its native receive throughout");
    assert_eq!(peeked, 1, "the peek ends with the byte that ends its wait");
    for (cycle, census) in censuses.into_iter().enumerate() {
        assert_eq!(
            census,
            ((0, 0, 0), 0, 0, 1, eventpolls_before),
            "cycle {cycle}: no window, hold, record, right, registration, key or pin is left"
        );
    }
    for socket in [waiting_sender, waiting, sender, receiver] {
        pidfd_test_close(&mut parent, &memory, socket);
    }
}

/// A right that another process sends after a receive from a Unix socket
/// began, and before the receive's host call, is one the receive gets and,
/// with no room for it, drops and releases: the receive asks the host for
/// room for every right, whatever was in flight when it began
/// (`is_unix_socket`). recvmsg with no control room, recvfrom, read and
/// readv each find the right that the other process sends where the receive
/// is about to ask the host (`RECEIVE_BEGUN_TEST_HOOK`), and the epoll ends
/// with it; recvmsg reports MSG_CTRUNC.
#[test]
fn a_right_sent_after_a_receive_began_is_released_with_the_receive() {
    for number in [
        libc::SYS_recvmsg,
        libc::SYS_recvfrom,
        libc::SYS_read,
        libc::SYS_readv,
    ] {
        let root = TestDir::new();
        let memory = pidfd_test_memory();
        let (mut parent, _child) = pidfd_test_family(&root, 2);
        let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
        let link = pidfd_test_shadow_link(&parent, fd);
        let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
        assert_eq!(
            pidfd_test_epoll_ctl(
                &mut parent,
                &memory,
                epoll,
                libc::EPOLL_CTL_ADD,
                fd,
                libc::EPOLLIN as u32,
                1,
            ),
            0
        );
        let (sender, receiver) = pidfd_test_socket_pair(
            &mut parent,
            &memory,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK,
        );
        let racer = std::rc::Rc::new(std::cell::RefCell::new(
            parent.fork_child(3, false, false).unwrap(),
        ));
        pidfd_test_close(&mut parent, &memory, epoll);
        let census = |parent: &ElfExecutor| {
            (
                epoll_rights_in_flight(&parent.state),
                pidfd_test_record(parent, fd).epoll_registrations(),
                pidfd_test_socket_descriptors(&link),
            )
        };
        assert_eq!(census(&parent), (0, 1, 2), "syscall {number}");
        let raced = std::rc::Rc::new(std::cell::Cell::new(false));
        let hook_raced = raced.clone();
        let hook_racer = racer.clone();
        RECEIVE_BEGUN_TEST_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                let memory = pidfd_test_memory();
                let mut racer = hook_racer.borrow_mut();
                assert_eq!(
                    pidfd_test_send_rights(&mut racer, &memory, sender, &[epoll as libc::c_int]),
                    1
                );
                pidfd_test_close(&mut racer, &memory, epoll);
                hook_raced.set(true);
            }));
        });
        if number == libc::SYS_recvmsg {
            let (result, rights, flags) =
                pidfd_test_receive_rights(&mut parent, &memory, receiver, 0, 0);
            assert_eq!(
                (result, rights.len(), flags & libc::MSG_CTRUNC),
                (1, 0, libc::MSG_CTRUNC)
            );
        } else {
            assert_eq!(
                pidfd_test_read_socket(&mut parent, &memory, number, receiver, 1),
                1,
                "syscall {number}"
            );
        }
        assert!(
            raced.get(),
            "syscall {number}: the send ran inside the receive"
        );
        assert_eq!(
            census(&parent),
            (0, 0, 1),
            "syscall {number}: the dropped right was the epoll's last owner"
        );
        for socket in [sender, receiver] {
            pidfd_test_close(&mut parent, &memory, socket);
            pidfd_test_close(&mut racer.borrow_mut(), &pidfd_test_memory(), socket);
        }
    }
}

/// The census of an epoll with one pidfd registration whose descriptor
/// `fd` has its shadow at `link`: rights in flight, registrations, and host
/// descriptors of the shadow.
fn pidfd_test_epoll_census(
    executor: &ElfExecutor,
    fd: i64,
    link: &std::path::Path,
) -> (usize, usize, usize) {
    (
        epoll_rights_in_flight(&executor.state),
        pidfd_test_record(executor, fd).epoll_registrations(),
        pidfd_test_socket_descriptors(link),
    )
}

/// An epoll with a pidfd registration whose only owner is a right queued on
/// a new Unix socket pair of `kind`: the executor, the pidfd and its shadow's
/// link, and the sender and receiver.
fn pidfd_test_queued_epoll(
    root: &TestDir,
    memory: &GuestMemory,
    kind: libc::c_int,
) -> (ElfExecutor, ElfExecutor, i64, std::path::PathBuf, i64, i64) {
    let (mut parent, child) = pidfd_test_family(root, 2);
    let fd = pidfd_test_open(&mut parent, memory, 2, 0);
    let link = pidfd_test_shadow_link(&parent, fd);
    let epoll = pidfd_test_call(&mut parent, memory, libc::SYS_epoll_create1, [0; 6]);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            memory,
            epoll,
            libc::EPOLL_CTL_ADD,
            fd,
            libc::EPOLLIN as u32,
            1,
        ),
        0
    );
    let (sender, receiver) = pidfd_test_socket_pair(&mut parent, memory, kind);
    assert_eq!(
        pidfd_test_send_rights(&mut parent, memory, sender, &[epoll as libc::c_int]),
        1
    );
    pidfd_test_close(&mut parent, memory, epoll);
    assert_eq!(pidfd_test_epoll_census(&parent, fd, &link), (1, 1, 2));
    (parent, child, fd, link, sender, receiver)
}

/// A guest address past the test memory: canonical, so that recvmsg's
/// address checks pass, and unmapped, so that a copy to it faults.
const PIDFD_TEST_FAULTING: u64 = (PIDFD_TEST_MEMORY + PAGE_SIZE as usize) as u64;

/// The test memory's last page, made inaccessible to the guest: within the
/// memory, so that every call's range checks pass, and a copy to it faults.
fn pidfd_test_inaccessible_page(memory: &GuestMemory) -> u64 {
    let page = (PIDFD_TEST_MEMORY - PAGE_SIZE as usize) as u64;
    memory
        .map_user_permissions(page, PAGE_SIZE, false, false)
        .unwrap();
    page
}

/// A receive whose copy into the guest faults and that Linux leaves queued
/// keeps its right in flight: a stream's receive, which takes nothing when
/// its first copy faults (`unix_stream_read_generic`), by recvmsg or by a
/// readv that asks for no control data, and a datagram's peek. The next
/// receive with a buffer gets the message and the right.
#[test]
fn a_faulting_receive_that_linux_leaves_queued_keeps_its_right_in_flight() {
    for (kind, peek, number) in [
        (libc::SOCK_STREAM, false, libc::SYS_recvmsg),
        (libc::SOCK_STREAM, false, libc::SYS_readv),
        (libc::SOCK_DGRAM, true, libc::SYS_recvmsg),
    ] {
        let root = TestDir::new();
        let memory = pidfd_test_memory();
        let (mut parent, _child, fd, link, sender, receiver) =
            pidfd_test_queued_epoll(&root, &memory, kind | libc::SOCK_NONBLOCK);
        pidfd_test_message(&memory, RIGHTS_CONTROL_CAPACITY);
        let faulting = if number == libc::SYS_readv {
            pidfd_test_inaccessible_page(&memory)
        } else {
            PIDFD_TEST_FAULTING
        };
        let iov = libc::iovec {
            iov_base: faulting as usize as *mut libc::c_void,
            iov_len: 1,
        };
        assert_eq!(
            write_struct(&ProviderMemory(&memory), PIDFD_TEST_IOV, &iov),
            0
        );
        let flags = libc::MSG_DONTWAIT | if peek { libc::MSG_PEEK } else { 0 };
        let args = if number == libc::SYS_readv {
            [receiver as u64, PIDFD_TEST_IOV, 1, 0, 0, 0]
        } else {
            [receiver as u64, PIDFD_TEST_MESSAGE, flags as u64, 0, 0, 0]
        };
        assert_eq!(
            pidfd_test_call(&mut parent, &memory, number, args),
            negative_errno(libc::EFAULT),
            "kind {kind}, syscall {number}"
        );
        assert_eq!(
            pidfd_test_epoll_census(&parent, fd, &link),
            (1, 1, 2),
            "kind {kind}: the message and its right stay queued"
        );
        let (result, rights, _) =
            pidfd_test_receive_rights(&mut parent, &memory, receiver, 0, RIGHTS_CONTROL_CAPACITY);
        assert_eq!((result, rights.len()), (1, 1), "kind {kind}");
        let received = i64::from(rights[0]);
        assert_eq!(
            pidfd_test_epoll_ctl(
                &mut parent,
                &memory,
                received,
                libc::EPOLL_CTL_DEL,
                fd,
                0,
                0
            ),
            0
        );
        assert_eq!(pidfd_test_epoll_census(&parent, fd, &link), (0, 0, 1));
        for closing in [received, sender, receiver] {
            pidfd_test_close(&mut parent, &memory, closing);
        }
    }
}

/// Files kept open to take `count` descriptors of this process.
fn pidfd_test_spare_descriptors(count: usize) -> Vec<std::fs::File> {
    (0..count)
        .map(|_| std::fs::File::open("/dev/null").unwrap())
        .collect()
}

/// A receive from a Unix socket with fewer than `SCM_MAX_FD` descriptors free
/// under the limit it receives with is refused before the host sees it, with
/// ENOMEM and the typed `UnsupportedOperation::HostResources`, and the message
/// and its right stay queued: recvmsg and recvmmsg may receive under the hard
/// limit (`host_receive_room`), recvfrom only under the soft one. With
/// descriptors free again, the same receive gets the message. One case, by
/// syscall `number`.
fn pidfd_test_receive_refused_for_descriptors(number: libc::c_long) {
    let refusal = Some(reverie::UnsupportedRefusal::new(
        reverie::UnsupportedOperation::HostResources,
        reverie::Errno::ENOMEM,
        RECEIVE_DESCRIPTORS_REFUSAL,
    ));
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child, fd, link, sender, receiver) =
        pidfd_test_queued_epoll(&root, &memory, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK);
    let original = pidfd_test_nofile();
    let spare = pidfd_test_spare_descriptors(200);
    let crowded = pidfd_test_open_descriptors() + 100;
    if number == libc::SYS_recvfrom {
        pidfd_test_set_nofile(crowded, original.rlim_max);
    } else {
        // Irreversible, so the last case of its process: Linux refuses a send
        // of rights by a user with more in flight than the sender's
        // RLIMIT_NOFILE (`too_many_unix_fds`), counting every process of the
        // user.
        pidfd_test_set_nofile(crowded, crowded);
    }
    // The receive's result, and the descriptors of the rights it got: a
    // refused recvmsg writes nothing back.
    let receive = |parent: &mut ElfExecutor| {
        if number == libc::SYS_recvfrom {
            let result = pidfd_test_read_socket(parent, &memory, number, receiver, 1);
            return (result, Vec::new());
        }
        if number == libc::SYS_recvmmsg {
            let (result, rights, _, _) = pidfd_test_receive_rights_batch(
                parent,
                &memory,
                receiver,
                0,
                RIGHTS_CONTROL_CAPACITY,
            );
            return (result, rights);
        }
        memory
            .write_raw(PIDFD_TEST_CONTROL, &[0_u8; RIGHTS_CONTROL_CAPACITY])
            .unwrap();
        pidfd_test_message(&memory, RIGHTS_CONTROL_CAPACITY);
        let result = pidfd_test_call(
            parent,
            &memory,
            libc::SYS_recvmsg,
            [
                receiver as u64,
                PIDFD_TEST_MESSAGE,
                libc::MSG_DONTWAIT as u64,
                0,
                0,
                0,
            ],
        );
        if result < 0 {
            return (result, Vec::new());
        }
        let received: libc::msghdr = read_struct(&memory, PIDFD_TEST_MESSAGE);
        let mut control = vec![0_u8; received.msg_controllen];
        memory.read_raw(PIDFD_TEST_CONTROL, &mut control).unwrap();
        (result, control_rights(&control))
    };
    assert_eq!(
        receive(&mut parent),
        (negative_errno(libc::ENOMEM), Vec::new()),
        "syscall {number}"
    );
    assert_eq!(
        parent.take_unsupported_refusal(),
        refusal,
        "syscall {number}"
    );
    assert_eq!(
        pidfd_test_epoll_census(&parent, fd, &link),
        (1, 1, 2),
        "syscall {number}: the refused receive took nothing"
    );
    drop(spare);
    let (result, rights) = receive(&mut parent);
    assert_eq!(result, 1, "syscall {number}");
    assert_eq!(parent.take_unsupported_refusal(), None);
    for right in rights {
        pidfd_test_close(&mut parent, &memory, i64::from(right));
    }
    assert_eq!(
        pidfd_test_epoll_census(&parent, fd, &link),
        (0, 0, 1),
        "syscall {number}: the receive released the right it dropped or the epoll it got"
    );
    if number == libc::SYS_recvfrom {
        pidfd_test_set_nofile(original.rlim_cur, original.rlim_max);
    }
    for socket in [sender, receiver] {
        pidfd_test_close(&mut parent, &memory, socket);
    }
}

/// [`pidfd_test_receive_refused_for_descriptors`] for recvfrom, then recvmsg,
/// which lowers the hard limit for good.
#[test]
fn a_receive_with_too_few_descriptors_left_is_refused_and_takes_nothing() {
    if pidfd_test_run_isolated(
        "a_receive_with_too_few_descriptors_left_is_refused_and_takes_nothing",
    ) {
        return;
    }
    for number in [libc::SYS_recvfrom, libc::SYS_recvmsg] {
        pidfd_test_receive_refused_for_descriptors(number);
    }
}

/// [`pidfd_test_receive_refused_for_descriptors`] for recvmmsg, in a process
/// of its own, as it lowers the hard limit for good.
#[test]
fn a_recvmmsg_with_too_few_descriptors_left_is_refused_and_takes_nothing() {
    if pidfd_test_run_isolated(
        "a_recvmmsg_with_too_few_descriptors_left_is_refused_and_takes_nothing",
    ) {
        return;
    }
    pidfd_test_receive_refused_for_descriptors(libc::SYS_recvmmsg);
}

/// A guest syscall `number` with `args` through the checked execution the
/// backend's runtime makes, whose failure ends the run.
fn pidfd_test_checked_call(
    executor: &mut ElfExecutor,
    memory: &GuestMemory,
    number: libc::c_long,
    args: [u64; 6],
) -> crate::Result<i64> {
    executor.execute_checked(&SyscallRequest::new(number as u64, args), memory)
}

/// Asserts that `result` is the failure that ends a run for want of host
/// descriptors (`end_run_for_descriptors`), which leaves the guest no result.
fn pidfd_test_assert_run_ended_for_descriptors(result: crate::Result<i64>, case: &str) {
    match result {
        Err(crate::Error::HostResources {
            resource: reverie_kvm_core::host_limits::HostResource::Descriptors,
            ..
        }) => {}
        other => panic!("{case}: the run goes on: {other:?}"),
    }
}

/// Arms `RECEIVE_BEGUN_TEST_HOOK` to lower this process's soft descriptor
/// limit, under `hard`, to its lowest free descriptor, where none can be
/// installed, at the receive after the first `skip` that reach the host: past
/// the count that found room under the limit (`host_receive_room`), so no
/// receive raises it. Returns whether it has.
fn pidfd_test_lower_nofile_at_receive(
    skip: usize,
    hard: libc::rlim_t,
) -> std::rc::Rc<std::cell::Cell<bool>> {
    fn arm(skip: usize, hard: libc::rlim_t, lowered: std::rc::Rc<std::cell::Cell<bool>>) {
        RECEIVE_BEGUN_TEST_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                if skip != 0 {
                    arm(skip - 1, hard, lowered);
                    return;
                }
                let lowest = std::fs::File::open("/dev/null").unwrap().as_raw_fd() as libc::rlim_t;
                pidfd_test_set_nofile(lowest, hard);
                lowered.set(true);
            }));
        });
    }
    let lowered = std::rc::Rc::new(std::cell::Cell::new(false));
    arm(skip, hard, lowered.clone());
    lowered
}

/// A host receive that cannot install the rights it got, at the limit it
/// receives with, returns MSG_CTRUNC with room for every record
/// (`scm_detach_fds`). A receive that consumed the message lost rights, which
/// ones unknown, and a peek through recvmsg or recvmmsg would give its guest
/// fewer than Linux gives, so the call ends the run: its checked execution
/// returns `Error::HostResources` for descriptors, with no result for the
/// guest, and installs nothing (`end_run_for_lost_rights`). So for read,
/// readv, preadv2, recvfrom, recvmsg and recvmmsg, and for a peek through
/// recvmsg and recvmmsg. A read or recvfrom peek, whose guest gets no right,
/// lost none: it gets the byte, and the record stays queued with its right.
/// The soft limit is lowered where the receive is about to ask the host
/// (`pidfd_test_lower_nofile_at_receive`).
#[test]
fn a_receive_that_loses_rights_at_the_limit_ends_the_run() {
    if pidfd_test_run_isolated("a_receive_that_loses_rights_at_the_limit_ends_the_run") {
        return;
    }
    for (number, peek) in [
        (libc::SYS_read, false),
        (libc::SYS_readv, false),
        (libc::SYS_preadv2, false),
        (libc::SYS_recvfrom, false),
        (libc::SYS_recvfrom, true),
        (libc::SYS_recvmsg, false),
        (libc::SYS_recvmsg, true),
        (libc::SYS_recvmmsg, false),
        (libc::SYS_recvmmsg, true),
    ] {
        let case = format!("syscall {number}, peek {peek}");
        let root = TestDir::new();
        let memory = pidfd_test_memory();
        let (mut parent, _child, fd, link, sender, receiver) =
            pidfd_test_queued_epoll(&root, &memory, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK);
        let original = pidfd_test_nofile();
        let lowest_free = available_guest_fds_up_to(&parent.state, 1, libc::c_int::MAX)[0];
        memory
            .write_raw(PIDFD_TEST_CONTROL, &[0_u8; RIGHTS_CONTROL_CAPACITY])
            .unwrap();
        pidfd_test_message(&memory, RIGHTS_CONTROL_CAPACITY);
        let flags = (libc::MSG_DONTWAIT | if peek { libc::MSG_PEEK } else { 0 }) as u64;
        let args = match number {
            libc::SYS_read => [receiver as u64, PIDFD_TEST_BYTE, 1, 0, 0, 0],
            libc::SYS_readv => [receiver as u64, PIDFD_TEST_IOV, 1, 0, 0, 0],
            libc::SYS_preadv2 => [receiver as u64, PIDFD_TEST_IOV, 1, -1_i64 as u64, 0, 0],
            libc::SYS_recvfrom => [receiver as u64, PIDFD_TEST_BYTE, 1, flags, 0, 0],
            libc::SYS_recvmsg => [receiver as u64, PIDFD_TEST_MESSAGE, flags, 0, 0, 0],
            _ => [receiver as u64, PIDFD_TEST_MESSAGE, 1, flags, 0, 0],
        };
        let lowered = pidfd_test_lower_nofile_at_receive(0, original.rlim_max);
        let result = pidfd_test_checked_call(&mut parent, &memory, number, args);
        pidfd_test_set_nofile(original.rlim_cur, original.rlim_max);
        RECEIVE_BEGUN_TEST_HOOK.with(|hook| hook.borrow_mut().take());
        assert!(lowered.get(), "{case}: the receive reached the host");
        if number == libc::SYS_recvfrom && peek {
            assert_eq!(result.unwrap(), 1, "{case}");
            assert_eq!(
                pidfd_test_epoll_census(&parent, fd, &link),
                (1, 1, 2),
                "{case}: the peek left the record and its right queued"
            );
            let (result, rights, _) = pidfd_test_receive_rights(
                &mut parent,
                &memory,
                receiver,
                0,
                RIGHTS_CONTROL_CAPACITY,
            );
            assert_eq!((result, rights.len()), (1, 1), "{case}");
            pidfd_test_close(&mut parent, &memory, i64::from(rights[0]));
            assert_eq!(
                pidfd_test_epoll_census(&parent, fd, &link),
                (0, 0, 1),
                "{case}"
            );
        } else {
            pidfd_test_assert_run_ended_for_descriptors(result, &case);
            assert_eq!(
                available_guest_fds_up_to(&parent.state, 1, libc::c_int::MAX)[0],
                lowest_free,
                "{case}: the receive installed nothing"
            );
        }
        for socket in [sender, receiver] {
            pidfd_test_close(&mut parent, &memory, socket);
        }
    }
}

/// A recvmmsg whose second message loses rights at the limit ends the run
/// (`end_run_for_lost_rights`) though it delivered its first, whose result a
/// batch otherwise returns: its checked execution returns
/// `Error::HostResources` for descriptors. The first message's entry has its
/// length and its right, installed before the second message's receive asked
/// the host (`pidfd_test_lower_nofile_at_receive`).
#[test]
fn a_batch_that_loses_rights_after_delivering_a_message_ends_the_run() {
    if pidfd_test_run_isolated("a_batch_that_loses_rights_after_delivering_a_message_ends_the_run")
    {
        return;
    }
    const SECOND_IOV: u64 = 0x2000;
    const SECOND_BYTE: u64 = 0x2010;
    const SECOND_CONTROL: u64 = 0x2100;
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child, fd, link, sender, receiver) =
        pidfd_test_queued_epoll(&root, &memory, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK);
    // A second message, with a second epoll registered with the pidfd.
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            epoll,
            libc::EPOLL_CTL_ADD,
            fd,
            libc::EPOLLIN as u32,
            2,
        ),
        0
    );
    assert_eq!(
        pidfd_test_send_rights(&mut parent, &memory, sender, &[epoll as libc::c_int]),
        1
    );
    pidfd_test_close(&mut parent, &memory, epoll);
    assert_eq!(epoll_rights_in_flight(&parent.state), 2);
    // The batch's two entries: the test message, and one of its own.
    memory
        .write_raw(PIDFD_TEST_CONTROL, &[0_u8; RIGHTS_CONTROL_CAPACITY])
        .unwrap();
    pidfd_test_message(&memory, RIGHTS_CONTROL_CAPACITY);
    let iov = libc::iovec {
        iov_base: SECOND_BYTE as usize as *mut libc::c_void,
        iov_len: 1,
    };
    assert_eq!(write_struct(&ProviderMemory(&memory), SECOND_IOV, &iov), 0);
    // SAFETY: mmsghdr is plain data; a zeroed one names nothing.
    let mut second = unsafe { std::mem::zeroed::<libc::mmsghdr>() };
    second.msg_hdr.msg_iov = SECOND_IOV as usize as *mut libc::iovec;
    second.msg_hdr.msg_iovlen = 1;
    second.msg_hdr.msg_control = SECOND_CONTROL as usize as *mut libc::c_void;
    second.msg_hdr.msg_controllen = RIGHTS_CONTROL_CAPACITY;
    let entry = std::mem::size_of::<libc::mmsghdr>() as u64;
    assert_eq!(
        write_struct(
            &ProviderMemory(&memory),
            PIDFD_TEST_MESSAGE + entry,
            &GuestMmsghdr::from(&second)
        ),
        0
    );
    let original = pidfd_test_nofile();
    let lowered = pidfd_test_lower_nofile_at_receive(1, original.rlim_max);
    let result = pidfd_test_checked_call(
        &mut parent,
        &memory,
        libc::SYS_recvmmsg,
        [
            receiver as u64,
            PIDFD_TEST_MESSAGE,
            2,
            libc::MSG_DONTWAIT as u64,
            0,
            0,
        ],
    );
    pidfd_test_set_nofile(original.rlim_cur, original.rlim_max);
    RECEIVE_BEGUN_TEST_HOOK.with(|hook| hook.borrow_mut().take());
    assert!(
        lowered.get(),
        "the second message's receive reached the host"
    );
    pidfd_test_assert_run_ended_for_descriptors(result, "recvmmsg's second message");
    let first: libc::mmsghdr = read_struct(&memory, PIDFD_TEST_MESSAGE);
    let mut control = vec![0_u8; first.msg_hdr.msg_controllen.min(RIGHTS_CONTROL_CAPACITY)];
    memory.read_raw(PIDFD_TEST_CONTROL, &mut control).unwrap();
    assert_eq!(
        (first.msg_len, control_rights(&control).len()),
        (1, 1),
        "the first message was delivered, with its right"
    );
    assert_eq!(
        pidfd_test_epoll_census(&parent, fd, &link).0,
        1,
        "the second message's lost right is the one still in flight"
    );
    for socket in [sender, receiver] {
        pidfd_test_close(&mut parent, &memory, socket);
    }
}

/// A guest at its own descriptor limit gets as many of a message's rights as
/// its limit leaves room for, as Linux's receive stops at the first it cannot
/// install (`scm_detach_fds`): of three epolls, each with a pidfd registration
/// and owned by its right alone, the first is installed, the other two are
/// released and end with their registrations, and the record is cut to the
/// one installed, with MSG_CTRUNC, by recvmsg and by recvmmsg. The soft limit
/// leaves the host too little room for one message's rights, so its receive
/// runs under the hard limit (`with_hard_nofile_limit`) and gets all three.
#[test]
fn a_guest_at_its_descriptor_limit_gets_the_rights_that_fit_and_the_rest_are_released() {
    if pidfd_test_run_isolated(
        "a_guest_at_its_descriptor_limit_gets_the_rights_that_fit_and_the_rest_are_released",
    ) {
        return;
    }
    for batch in [false, true] {
        let root = TestDir::new();
        let memory = pidfd_test_memory();
        let (mut parent, _child) = pidfd_test_family(&root, 2);
        let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
        let link = pidfd_test_shadow_link(&parent, fd);
        let mut epolls = Vec::new();
        for data in 1..=3 {
            let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
            assert_eq!(
                pidfd_test_epoll_ctl(
                    &mut parent,
                    &memory,
                    epoll,
                    libc::EPOLL_CTL_ADD,
                    fd,
                    libc::EPOLLIN as u32,
                    data,
                ),
                0
            );
            epolls.push(epoll);
        }
        let first = pidfd_test_epoll_identity(&parent, epolls[0]);
        let (sender, receiver) = pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_STREAM);
        let rights: Vec<_> = epolls.iter().map(|epoll| *epoll as libc::c_int).collect();
        assert_eq!(
            pidfd_test_send_rights(&mut parent, &memory, sender, &rights),
            1
        );
        for epoll in &epolls {
            pidfd_test_close(&mut parent, &memory, *epoll);
        }
        assert_eq!(pidfd_test_epoll_census(&parent, fd, &link), (3, 3, 2));
        // Room for one more guest descriptor: the lowest free number is the last
        // under the soft limit. The guest's limit is this process's, which the
        // executor's own descriptors need too, so it is lowered only from the
        // receive's start to where it looks up the first right it installs
        // (`EPOLL_RECEIVED_TEST_HOOK`), past the count of the guest's room.
        let lowest_free = available_guest_fds_up_to(&parent.state, 1, libc::c_int::MAX)[0];
        let original = pidfd_test_nofile();
        pidfd_test_set_nofile(lowest_free as libc::rlim_t + 1, original.rlim_max);
        poll::EPOLL_RECEIVED_TEST_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                pidfd_test_set_nofile(original.rlim_cur, original.rlim_max);
            }));
        });
        let (result, received, flags) = if batch {
            let (result, rights, flags, _) = pidfd_test_receive_rights_batch(
                &mut parent,
                &memory,
                receiver,
                0,
                RIGHTS_CONTROL_CAPACITY,
            );
            (result, rights, flags)
        } else {
            pidfd_test_receive_rights(&mut parent, &memory, receiver, 0, RIGHTS_CONTROL_CAPACITY)
        };
        assert_eq!(pidfd_test_nofile().rlim_cur, original.rlim_cur);
        assert_eq!(
            (result, received.clone(), flags & libc::MSG_CTRUNC),
            (1, vec![lowest_free], libc::MSG_CTRUNC),
            "recvmmsg {batch}"
        );
        let received = i64::from(received[0]);
        assert!(Arc::ptr_eq(
            &pidfd_test_epoll_identity(&parent, received),
            &first
        ));
        drop(first);
        assert_eq!(
            pidfd_test_epoll_census(&parent, fd, &link),
            (0, 1, 2),
            "recvmmsg {batch}: the two rights that did not fit were released, and their \
             epolls ended"
        );
        assert_eq!(
            pidfd_test_epoll_ctl(
                &mut parent,
                &memory,
                received,
                libc::EPOLL_CTL_DEL,
                fd,
                0,
                0
            ),
            0
        );
        assert_eq!(pidfd_test_epoll_census(&parent, fd, &link), (0, 0, 1));
        for closing in [received, sender, receiver] {
            pidfd_test_close(&mut parent, &memory, closing);
        }
    }
}

/// A receive from a Unix socket raises the soft descriptor limit only where
/// that limit leaves too little room for one message's rights
/// (`host_receive_room`), as every process this one creates while it is
/// raised inherits it. With room under the soft limit, the receive gets its
/// right and the limit never moves; with fewer than `SCM_MAX_FD` descriptors
/// free under it, the receive gets its right with the limit raised to the
/// hard one, and the limit is put back.
#[test]
fn a_receive_raises_the_soft_limit_only_without_room_under_it() {
    if pidfd_test_run_isolated("a_receive_raises_the_soft_limit_only_without_room_under_it") {
        return;
    }
    let original = pidfd_test_nofile();
    for crowded in [false, true] {
        let root = TestDir::new();
        let memory = pidfd_test_memory();
        let (mut parent, _child, fd, link, sender, receiver) =
            pidfd_test_queued_epoll(&root, &memory, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK);
        let free = if crowded { 100 } else { 1000 };
        let soft = pidfd_test_open_descriptors() + free;
        assert!(
            soft < original.rlim_max,
            "this test needs room under the hard limit"
        );
        pidfd_test_set_nofile(soft, original.rlim_max);
        // The soft limit where the receive first raised it, if it did.
        let raised = std::rc::Rc::new(std::cell::Cell::new(None));
        let seen = raised.clone();
        SOFT_LIMIT_RAISED_TEST_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                seen.set(Some(pidfd_test_nofile().rlim_cur))
            }));
        });
        let (result, rights, flags) =
            pidfd_test_receive_rights(&mut parent, &memory, receiver, 0, RIGHTS_CONTROL_CAPACITY);
        SOFT_LIMIT_RAISED_TEST_HOOK.with(|hook| hook.borrow_mut().take());
        let after = pidfd_test_nofile().rlim_cur;
        pidfd_test_set_nofile(original.rlim_cur, original.rlim_max);
        assert_eq!(
            (result, rights.len(), flags & libc::MSG_CTRUNC),
            (1, 1, 0),
            "{free} free: the receive got its right"
        );
        assert_eq!(
            (raised.get(), after),
            (crowded.then_some(original.rlim_max), soft),
            "{free} free: the soft limit while the receive ran, and after it"
        );
        for right in rights {
            pidfd_test_close(&mut parent, &memory, i64::from(right));
        }
        assert_eq!(pidfd_test_epoll_census(&parent, fd, &link), (0, 0, 1));
        for socket in [sender, receiver] {
            pidfd_test_close(&mut parent, &memory, socket);
        }
    }
}

/// recvmmsg sees the rights of each message it takes, as recvmsg does
/// (`is_unix_socket`): with no room for control data, Linux discards the
/// message's epoll right, with MSG_CTRUNC, and this backend releases it, so
/// the epoll, which that right alone owned, ends with its registration; with
/// room, the guest gets the right as a descriptor of the same epoll, through
/// which a DEL removes the registration.
#[test]
fn a_recvmmsg_releases_the_epoll_right_it_drops_and_installs_the_one_it_keeps() {
    for capacity in [0, RIGHTS_CONTROL_CAPACITY] {
        let root = TestDir::new();
        let memory = pidfd_test_memory();
        let (mut parent, _child, fd, link, sender, receiver) =
            pidfd_test_queued_epoll(&root, &memory, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK);
        let (result, rights, flags, length) =
            pidfd_test_receive_rights_batch(&mut parent, &memory, receiver, 0, capacity);
        assert_eq!((result, length), (1, 1), "room for {capacity} bytes");
        if capacity == 0 {
            assert_eq!(
                (rights, flags & libc::MSG_CTRUNC),
                (Vec::new(), libc::MSG_CTRUNC)
            );
            assert_eq!(
                pidfd_test_epoll_census(&parent, fd, &link),
                (0, 0, 1),
                "the dropped right was released, and its epoll ended"
            );
        } else {
            assert_eq!((rights.len(), flags & libc::MSG_CTRUNC), (1, 0));
            let received = i64::from(rights[0]);
            assert_eq!(pidfd_test_epoll_census(&parent, fd, &link), (0, 1, 2));
            assert_eq!(
                pidfd_test_epoll_ctl(
                    &mut parent,
                    &memory,
                    received,
                    libc::EPOLL_CTL_DEL,
                    fd,
                    0,
                    0
                ),
                0
            );
            assert_eq!(pidfd_test_epoll_census(&parent, fd, &link), (0, 0, 1));
            pidfd_test_close(&mut parent, &memory, received);
        }
        for socket in [sender, receiver] {
            pidfd_test_close(&mut parent, &memory, socket);
        }
    }
}

/// A peek that asks for no control data, recvfrom's, leaves its message and
/// its rights queued, as recvmsg's peek does (`receive_discarding_rights`): the
/// right stays in flight, and the receive after it gets the sender's epoll,
/// through which a DEL removes the registration.
#[test]
fn a_recvfrom_peek_leaves_the_epoll_right_in_flight() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child, fd, link, sender, receiver) =
        pidfd_test_queued_epoll(&root, &memory, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK);
    let flags = libc::MSG_PEEK | libc::MSG_DONTWAIT;
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_recvfrom,
            [receiver as u64, PIDFD_TEST_BYTE, 1, flags as u64, 0, 0],
        ),
        1
    );
    assert_eq!(
        pidfd_test_epoll_census(&parent, fd, &link),
        (1, 1, 2),
        "the peek left the right in flight"
    );
    let (result, rights, _) =
        pidfd_test_receive_rights(&mut parent, &memory, receiver, 0, RIGHTS_CONTROL_CAPACITY);
    assert_eq!((result, rights.len()), (1, 1));
    let received = i64::from(rights[0]);
    assert_eq!(pidfd_test_epoll_census(&parent, fd, &link), (0, 1, 2));
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            received,
            libc::EPOLL_CTL_DEL,
            fd,
            0,
            0
        ),
        0
    );
    assert_eq!(pidfd_test_epoll_census(&parent, fd, &link), (0, 0, 1));
    for closing in [received, sender, receiver] {
        pidfd_test_close(&mut parent, &memory, closing);
    }
}

/// The probe of how this host compares open file descriptions runs when a
/// guest is loaded (`comparison_probe`), with descriptors of its own, so a
/// process with no descriptor left later finds what a probe with room finds:
/// a first probe made then could not make its pipe, and would refuse every
/// pidfd in an epoll for the rest of the run.
#[test]
fn the_description_comparison_probe_runs_before_the_guest_can_use_up_descriptors() {
    if pidfd_test_run_isolated(
        "the_description_comparison_probe_runs_before_the_guest_can_use_up_descriptors",
    ) {
        return;
    }
    let root = TestDir::new();
    let state = test_state(&root.0);
    // What a probe with room finds, made apart from the cached one.
    let mut ends = [-1; 2];
    // SAFETY: ends has room for the two descriptors pipe2 returns.
    assert_eq!(
        unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) },
        0
    );
    // SAFETY: pipe2 returned two new descriptors that nothing else owns.
    let (read, write) = unsafe {
        (
            std::fs::File::from_raw_fd(ends[0]),
            std::fs::File::from_raw_fd(ends[1]),
        )
    };
    let expected = mapping_list::compare_descriptions(read.as_raw_fd(), read.as_raw_fd())
        == Some(true)
        && mapping_list::compare_descriptions(read.as_raw_fd(), write.as_raw_fd()) == Some(false);
    let original = pidfd_test_nofile();
    // The lowest free descriptor: under a limit there, none can be made.
    let lowest = std::fs::File::open("/dev/null").unwrap().as_raw_fd() as libc::rlim_t;
    pidfd_test_set_nofile(lowest, original.rlim_max);
    let full = std::fs::File::open("/dev/null").map_err(|error| error.raw_os_error());
    let comparable = mapping_list::descriptions_comparable();
    pidfd_test_set_nofile(original.rlim_cur, original.rlim_max);
    assert_eq!(full.map(drop), Err(Some(libc::EMFILE)));
    assert_eq!(
        comparable,
        expected,
        "{:?}",
        mapping_list::comparison_probe()
    );
    drop(state);
}

/// A second real external SCM_RIGHTS message owns the epoll while the
/// guest closes its first received descriptor. Linux keeps the epoll's
/// interest set for that queued reference, so the second receive must
/// still find the registration. Unlike the existing two-message test,
/// this receives the second message only after the first descriptor closes.
#[test]
fn reviewer_external_queued_alias_keeps_registration_between_receives() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let mut state = test_state(&root.0);
    let (outside, inside) = std::os::unix::net::UnixStream::pair().unwrap();
    assert!(
        state
            .insert_file(
                PIDFD_TEST_OUTSIDE,
                std::fs::File::from(std::os::fd::OwnedFd::from(inside)),
            )
            .is_empty()
    );
    let mut parent = ElfExecutor::<GuestMemory>::new(state, false);
    let _child = parent.fork_child(2, false, false).unwrap();
    let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let shadow = pidfd_test_shadow_link(&parent, pidfd);
    // SAFETY: epoll_create1 takes no memory arguments.
    let raw = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
    assert!(raw >= 0);
    // SAFETY: epoll_create1 returned this new descriptor once.
    let native = unsafe { std::fs::File::from_raw_fd(raw) };
    for _ in 0..2 {
        pidfd_test_native_send_rights(outside.as_raw_fd(), &[native.as_raw_fd()]);
    }
    drop(native);

    let (result, first, _) = pidfd_test_receive_rights(
        &mut parent,
        &memory,
        i64::from(PIDFD_TEST_OUTSIDE),
        0,
        RIGHTS_CONTROL_CAPACITY,
    );
    assert_eq!((result, first.len()), (1, 1));
    let first = i64::from(first[0]);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            first,
            libc::EPOLL_CTL_ADD,
            pidfd,
            libc::EPOLLIN as u32,
            0x1410,
        ),
        negative_errno(libc::ENOSYS)
    );
    assert_eq!(
        parent.take_unsupported_refusal(),
        pidfd_test_imported_epoll_refusal()
    );
    pidfd_test_close(&mut parent, &memory, first);
    let between = (
        pidfd_test_record(&parent, pidfd).epoll_registrations(),
        pidfd_test_socket_descriptors(&shadow),
    );

    let (result, second, _) = pidfd_test_receive_rights(
        &mut parent,
        &memory,
        i64::from(PIDFD_TEST_OUTSIDE),
        0,
        RIGHTS_CONTROL_CAPACITY,
    );
    assert_eq!((result, second.len()), (1, 1));
    let second = i64::from(second[0]);
    let deleted = pidfd_test_epoll_ctl(
        &mut parent,
        &memory,
        second,
        libc::EPOLL_CTL_DEL,
        pidfd,
        0,
        0,
    );
    assert_eq!(
        (between, deleted),
        ((0, 1), negative_errno(libc::ENOENT)),
        "the refused registration leaves none to keep between the native queued messages"
    );
    assert_eq!(pidfd_test_record(&parent, pidfd).epoll_registrations(), 0);
    assert_eq!(pidfd_test_socket_descriptors(&shadow), 1);
    pidfd_test_close(&mut parent, &memory, second);
    pidfd_test_close(&mut parent, &memory, i64::from(PIDFD_TEST_OUTSIDE));
}

/// Losing the extra identity pin under transient supervisor descriptor
/// exhaustion must not turn one externally received epoll into two
/// identities. Both native descriptors below come from one real recvmsg.
/// The existing lookup hook changes only this isolated process's soft
/// limit after native receive; a second hook restores it before the next
/// lookup and before file-table publication or any final assertion.
#[test]
fn reviewer_external_epoll_alias_survives_identity_pin_allocation_failure() {
    if pidfd_test_run_isolated(
        "reviewer_external_epoll_alias_survives_identity_pin_allocation_failure",
    ) {
        return;
    }
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let mut state = test_state(&root.0);
    let (outside, inside) = std::os::unix::net::UnixStream::pair().unwrap();
    assert!(
        state
            .insert_file(
                PIDFD_TEST_OUTSIDE,
                std::fs::File::from(std::os::fd::OwnedFd::from(inside)),
            )
            .is_empty()
    );
    let mut parent = ElfExecutor::<GuestMemory>::new(state, false);
    let _child = parent.fork_child(2, false, false).unwrap();
    let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
    // SAFETY: epoll_create1 has no pointer arguments.
    let raw = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
    assert!(raw >= 0);
    // SAFETY: this frame owns epoll_create1's new descriptor.
    let native = unsafe { std::fs::File::from_raw_fd(raw) };
    pidfd_test_native_send_rights(
        outside.as_raw_fd(),
        &[native.as_raw_fd(), native.as_raw_fd()],
    );
    drop(native);

    let original = pidfd_test_nofile();
    struct RestoreNofile(libc::rlimit);
    impl Drop for RestoreNofile {
        fn drop(&mut self) {
            // SAFETY: restoring the original soft limit under the unchanged
            // hard limit requires no privilege. This also runs on unwind.
            unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &self.0) };
        }
    }
    let restore = RestoreNofile(original);
    let soft = original.rlim_cur;
    let hard = original.rlim_max;
    let hook_count = std::rc::Rc::new(std::cell::Cell::new(0));
    let hook_exhausted = std::rc::Rc::new(std::cell::Cell::new(false));
    let first_count = hook_count.clone();
    let first_exhausted = hook_exhausted.clone();
    poll::EPOLL_RECEIVED_TEST_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            // Temporary File drops at this statement's end. Its number is
            // the lowest free native descriptor at the lookup boundary.
            let lowest = std::fs::File::open("/dev/null").unwrap().as_raw_fd() as libc::rlim_t;
            assert!(lowest > 2);
            pidfd_test_set_nofile(lowest, hard);
            first_exhausted.set(
                std::fs::File::open("/dev/null")
                    .is_err_and(|error| error.raw_os_error() == Some(libc::EMFILE)),
            );
            first_count.set(1);
            poll::EPOLL_RECEIVED_TEST_HOOK.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    pidfd_test_set_nofile(soft, hard);
                    first_count.set(2);
                }));
            });
        }));
    });
    let received = pidfd_test_receive_rights(
        &mut parent,
        &memory,
        i64::from(PIDFD_TEST_OUTSIDE),
        0,
        RIGHTS_CONTROL_CAPACITY,
    );
    // Restore even if a future implementation refuses the first lookup
    // before reaching the second; assertions never run under the low limit.
    drop(restore);
    poll::EPOLL_RECEIVED_TEST_HOOK.with(|hook| hook.borrow_mut().take());
    let (result, rights, flags) = received;
    assert_eq!(
        hook_count.get(),
        2,
        "both actual received Files reached lookup"
    );
    assert!(
        hook_exhausted.get(),
        "first lookup had no spare native descriptor"
    );
    assert_eq!((result, rights.len(), flags & libc::MSG_CTRUNC), (1, 2, 0));
    let first = i64::from(rights[0]);
    let second = i64::from(rights[1]);
    let same = Arc::ptr_eq(
        &pidfd_test_epoll_identity(&parent, first),
        &pidfd_test_epoll_identity(&parent, second),
    );
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            first,
            libc::EPOLL_CTL_ADD,
            pidfd,
            libc::EPOLLIN as u32,
            0x1410,
        ),
        negative_errno(libc::ENOSYS)
    );
    assert_eq!(
        parent.take_unsupported_refusal(),
        pidfd_test_imported_epoll_refusal()
    );
    pidfd_test_close(&mut parent, &memory, first);
    let deleted = pidfd_test_epoll_ctl(
        &mut parent,
        &memory,
        second,
        libc::EPOLL_CTL_DEL,
        pidfd,
        0,
        0,
    );
    assert_eq!(
        (same, deleted),
        (true, negative_errno(libc::ENOENT)),
        "a successful receive cannot lose alias identity when its optional pin allocation fails"
    );
    pidfd_test_close(&mut parent, &memory, second);
    pidfd_test_close(&mut parent, &memory, i64::from(PIDFD_TEST_OUTSIDE));
}

/// Linux v6.17 __unix_dgram_recvmsg skips both sk_peek_offset_fwd and
/// sk_peek_offset_bwd when skb_copy_datagram_msg faults. A fully writable
/// staging buffer must not commit either update before emulating that fault.
#[test]
fn reviewer_faulting_datagram_receive_preserves_so_peek_off() {
    const SO_PEEK_OFF: u64 = 42;
    const OPTION: u64 = 0xe00;
    let mut observations = Vec::new();
    for kind in [libc::SOCK_DGRAM, libc::SOCK_SEQPACKET] {
        for number in [libc::SYS_recvfrom, libc::SYS_recvmsg] {
            for peek in [true, false] {
                let root = TestDir::new();
                let memory = pidfd_test_memory();
                let (mut parent, _child, fd, link, sender, receiver) =
                    pidfd_test_queued_epoll(&root, &memory, kind | libc::SOCK_NONBLOCK);
                let starting: libc::c_int = if peek { 0 } else { 1 };
                assert_eq!(write_struct(&ProviderMemory(&memory), OPTION, &starting), 0);
                assert_eq!(
                    pidfd_test_call(
                        &mut parent,
                        &memory,
                        libc::SYS_setsockopt,
                        [
                            receiver as u64,
                            libc::SOL_SOCKET as u64,
                            SO_PEEK_OFF,
                            OPTION,
                            4,
                            0
                        ]
                    ),
                    0
                );
                let faulting = pidfd_test_inaccessible_page(&memory);
                let flags = libc::MSG_DONTWAIT | if peek { libc::MSG_PEEK } else { 0 };
                let args = if number == libc::SYS_recvmsg {
                    pidfd_test_message(&memory, RIGHTS_CONTROL_CAPACITY);
                    let iov = libc::iovec {
                        iov_base: faulting as usize as *mut libc::c_void,
                        iov_len: 1,
                    };
                    assert_eq!(
                        write_struct(&ProviderMemory(&memory), PIDFD_TEST_IOV, &iov),
                        0
                    );
                    [receiver as u64, PIDFD_TEST_MESSAGE, flags as u64, 0, 0, 0]
                } else {
                    [receiver as u64, faulting, 1, flags as u64, 0, 0]
                };
                let result = pidfd_test_call(&mut parent, &memory, number, args);
                // This backend does not expose SO_PEEK_OFF through guest
                // getsockopt. Inspect the native value only as a diagnostic;
                // the following guest PEEK is the observable oracle.
                let receiver_raw =
                    host_fd(&parent.state, crate::elf::GuestFd(receiver as libc::c_int))
                        .map(crate::elf::HostFd::raw)
                        .unwrap();
                let mut offset: libc::c_int = -2;
                let mut option_length: libc::socklen_t = 4;
                // SAFETY: the socket remains live and both output buffers
                // belong to this frame with exactly the supplied sizes.
                assert_eq!(
                    unsafe {
                        libc::getsockopt(
                            receiver_raw,
                            libc::SOL_SOCKET,
                            SO_PEEK_OFF as libc::c_int,
                            std::ptr::from_mut(&mut offset).cast(),
                            &mut option_length,
                        )
                    },
                    0
                );
                assert_eq!(option_length, 4);
                if !peek {
                    // Linux leaves the offset at 1 after consuming the
                    // faulting record. A fresh one-byte message is therefore
                    // skipped by PEEK; an incorrect rewind to 0 reveals it.
                    memory.write_raw(PIDFD_TEST_BYTE, b"y").unwrap();
                    assert_eq!(
                        pidfd_test_call(
                            &mut parent,
                            &memory,
                            libc::SYS_write,
                            [sender as u64, PIDFD_TEST_BYTE, 1, 0, 0, 0]
                        ),
                        1
                    );
                }
                let next_peek = pidfd_test_call(
                    &mut parent,
                    &memory,
                    libc::SYS_recvfrom,
                    [
                        receiver as u64,
                        PIDFD_TEST_BYTE,
                        1,
                        (libc::MSG_PEEK | libc::MSG_DONTWAIT) as u64,
                        0,
                        0,
                    ],
                );
                // Consume the original tracked record after a faulting peek,
                // or the new plain byte after a consuming fault. No tracked
                // rights are abandoned on an unread receiving socket.
                assert_eq!(
                    pidfd_test_read_socket(&mut parent, &memory, libc::SYS_recvfrom, receiver, 1),
                    1
                );
                assert_eq!(pidfd_test_epoll_census(&parent, fd, &link), (0, 0, 1));
                for closing in [sender, receiver] {
                    pidfd_test_close(&mut parent, &memory, closing);
                }
                observations.push((kind, number, peek, result, starting, offset, next_peek));
            }
        }
    }
    eprintln!("SO_PEEK_OFF observations: {observations:?}");
    for (kind, number, peek, result, starting, offset, next_peek) in observations {
        // Adapted (opuskvm): a consuming receive into a buffer that is not
        // all writable, while the record's epoll right is in flight, is
        // refused before any effect (`refuse_unwritable_record_buffer`), so
        // its record stays queued, and the next peek, at offset 1, skips it
        // to the fresh byte behind it. A peek runs as Linux's does. Original:
        // `assert_eq!(result, negative_errno(libc::EFAULT), ...)` and
        // `assert_eq!(next_peek, if peek { 1 } else { negative_errno(libc::EAGAIN) }, ...)`.
        assert_eq!(
            result,
            negative_errno(if peek { libc::EFAULT } else { libc::ENOSYS }),
            "kind {kind}, syscall {number}, peek {peek}"
        );
        assert_eq!(
            next_peek, 1,
            "kind {kind}, syscall {number}, peek {peek}: following guest peek sees Linux's queue position; native offset {offset}, expected {starting}"
        );
        assert_eq!(
            offset, starting,
            "kind {kind}, syscall {number}, peek {peek}: a failed payload copy does not advance or rewind SO_PEEK_OFF"
        );
    }
}

/// Finished native nonblocking peek attempts can overlap at the legal
/// boundary before their error returns drop PeekWindow. A later attempt,
/// begun after an epoll right was consumed, cannot have received that right
/// and must not extend the earlier attempt's retention. Alternating two
/// guest processes makes every earlier attempt finish while keeping one
/// newer attempt open. All sends and consuming receives use the executor.
#[test]
fn reviewer_later_peek_windows_do_not_retain_completed_attempts_epolls() {
    const CYCLES: usize = 32;
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _target) = pidfd_test_family(&root, 2);
    let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let shadow = pidfd_test_shadow_link(&parent, pidfd);
    let (sender, receiver) =
        pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK);
    // Separate descriptor tables; the peeks never block a mutating table.
    let peekers = [
        parent.fork_child(3, false, false).unwrap(),
        parent.fork_child(4, false, false).unwrap(),
    ];

    fn native_empty_peek(executor: &ElfExecutor, receiver: i64) {
        let raw = host_fd(
            &executor.state,
            crate::elf::GuestFd(receiver as libc::c_int),
        )
        .map(crate::elf::HostFd::raw)
        .unwrap();
        let mut byte = [0_u8; 1];
        let mut control = [0_u8; RIGHTS_CONTROL_CAPACITY];
        let mut iov = libc::iovec {
            iov_base: byte.as_mut_ptr().cast(),
            iov_len: byte.len(),
        };
        // SAFETY: msghdr is plain data; the fields below name live storage.
        let mut message = unsafe { std::mem::zeroed::<libc::msghdr>() };
        message.msg_iov = &mut iov;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = control.len();
        // SAFETY: raw is this executor's live socket, and message names
        // initialized buffers. DONTWAIT makes this a bounded host attempt.
        let result = unsafe {
            libc::recvmsg(
                raw,
                &mut message,
                libc::MSG_PEEK | libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC,
            )
        };
        let error = std::io::Error::last_os_error().raw_os_error();
        assert_eq!((result, error), (-1, Some(libc::EAGAIN)));
    }

    let mut current = 0;
    let mut call = peekers[current].state.private_copy_gate.call_scope();
    let mut window = PeekWindow::open(&peekers[current].state);
    native_empty_peek(&peekers[current], receiver);
    // Scheduling seam: recvmsg has returned EAGAIN; its frame has not yet
    // executed the return that drops its window. No native call is blocked,
    // and these stable socket descriptors are never closed during the loop.
    let mut censuses = Vec::new();
    for cycle in 0..CYCLES {
        let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
        assert!(epoll >= 0);
        assert_eq!(
            pidfd_test_epoll_ctl(
                &mut parent,
                &memory,
                epoll,
                libc::EPOLL_CTL_ADD,
                pidfd,
                libc::EPOLLIN as u32,
                cycle as u64,
            ),
            0
        );
        assert_eq!(
            pidfd_test_send_rights(&mut parent, &memory, sender, &[epoll as libc::c_int]),
            1
        );
        pidfd_test_close(&mut parent, &memory, epoll);
        let (result, rights, _) =
            pidfd_test_receive_rights(&mut parent, &memory, receiver, 0, RIGHTS_CONTROL_CAPACITY);
        assert_eq!((result, rights.len()), (1, 1));
        pidfd_test_close(&mut parent, &memory, i64::from(rights[0]));
        assert_eq!(epoll_rights_in_flight(&parent.state), 0);

        // This newer window starts strictly after the epoll's message was
        // consumed and its only guest descriptor closed. Its real native
        // peek sees an empty queue, so it cannot own that epoll.
        let next = 1 - current;
        let next_call = peekers[next].state.private_copy_gate.call_scope();
        let next_window = PeekWindow::open(&peekers[next].state);
        native_empty_peek(&peekers[next], receiver);
        drop(window);
        call.end(peekers[current].state.tid).unwrap();
        censuses.push((
            epoll_transfer_census(&parent.state),
            epoll_rights_in_flight(&parent.state),
            pidfd_test_record(&parent, pidfd).epoll_registrations(),
            pidfd_test_socket_descriptors(&shadow),
        ));
        current = next;
        window = next_window;
        call = next_call;
    }
    // Complete the final attempt before assertions, ensuring normal cleanup
    // even for the candidate that accumulates all 32 old epoll holds.
    drop(window);
    call.end(peekers[current].state.tid).unwrap();
    let final_census = (
        epoll_transfer_census(&parent.state),
        epoll_rights_in_flight(&parent.state),
        pidfd_test_record(&parent, pidfd).epoll_registrations(),
        pidfd_test_socket_descriptors(&shadow),
    );
    assert_eq!(final_census, ((0, 0, 0), 0, 0, 1));
    assert_eq!(
        censuses,
        vec![((0, 1, 0), 0, 0, 1); CYCLES],
        "once all earlier windows finish, a later empty peek must not keep \
         their epolls, registrations, pins or keys; every native attempt completed"
    );
    for socket in [sender, receiver] {
        pidfd_test_close(&mut parent, &memory, socket);
    }
}

/// Exporting an epoll to a native peer succeeds without a refusal. Once
/// that peer consumes the real SCM_RIGHTS message and closes its received
/// descriptor, no queued message or guest descriptor owns the epoll. Its
/// transfer, private pin and pidfd registration must therefore be gone.
/// This is a consumed-and-closed right, not the accepted unread-socket-close
/// retention case.
///
/// Adopted with the export refused, as the export ruling for
/// https://github.com/rrnewton/reverie/pull/1410 requires: the send is refused
/// by name before any effect (`EPOLL_EXPORT_REFUSAL`), so the native peer
/// finds nothing to receive. The original lines are kept beside the new ones;
/// the final cleanup oracle is unchanged.
#[test]
fn reviewer_native_receiver_close_releases_exported_epoll_ownership() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let mut state = test_state(&root.0);
    let (outside, inside) = std::os::unix::net::UnixStream::pair().unwrap();
    assert!(
        state
            .insert_file(
                PIDFD_TEST_OUTSIDE,
                std::fs::File::from(std::os::fd::OwnedFd::from(inside)),
            )
            .is_empty()
    );
    let mut parent = ElfExecutor::<GuestMemory>::new(state, false);
    let mut child = parent.fork_child(2, false, false).unwrap();
    // The target child need not retain the sender's socket. The epoll is
    // created only afterward, so no forked guest alias of it exists.
    pidfd_test_close(
        &mut child,
        &pidfd_test_memory(),
        i64::from(PIDFD_TEST_OUTSIDE),
    );
    let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let shadow = pidfd_test_shadow_link(&parent, pidfd);
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert!(epoll >= 0);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            epoll,
            libc::EPOLL_CTL_ADD,
            pidfd,
            libc::EPOLLIN as u32,
            0x1410,
        ),
        0
    );
    // Original: `1`, "the existing send guard permits the registered epoll's
    // export"; then `take_unsupported_refusal() == None` and
    // `epoll_rights_in_flight == 1`.
    assert_eq!(
        pidfd_test_send_rights(
            &mut parent,
            &memory,
            i64::from(PIDFD_TEST_OUTSIDE),
            &[epoll as libc::c_int],
        ),
        negative_errno(libc::ENOSYS),
        "a send that may leave the run refuses the epoll before any effect"
    );
    assert_eq!(
        parent.take_unsupported_refusal(),
        pidfd_test_epoll_export_refusal()
    );
    assert_eq!(epoll_rights_in_flight(&parent.state), 0);
    pidfd_test_close(&mut parent, &memory, epoll);

    // This helper issues an actual native recvmsg, constructs a File for
    // each returned descriptor, and drops each File before returning.
    // Original: `(result, rights, flags & MSG_CTRUNC) == (1, 1, 0)`; the
    // refused send queued nothing, so the native receive finds nothing.
    let (result, rights, _, _) =
        pidfd_test_native_receive(outside.as_raw_fd(), RIGHTS_CONTROL_CAPACITY);
    let nothing_sent = std::io::Error::last_os_error().raw_os_error();
    assert_eq!((result, rights, nothing_sent), (-1, 0, Some(libc::EAGAIN)));
    // Prove the message was consumed before closing either socket endpoint.
    let (result, rights, _, _) =
        pidfd_test_native_receive(outside.as_raw_fd(), RIGHTS_CONTROL_CAPACITY);
    let empty_errno = std::io::Error::last_os_error().raw_os_error();
    assert_eq!((result, rights, empty_errno), (-1, 0, Some(libc::EAGAIN)));
    pidfd_test_close(&mut parent, &memory, i64::from(PIDFD_TEST_OUTSIDE));
    drop(outside);
    assert_eq!(
        (
            epoll_transfer_census(&parent.state),
            epoll_rights_in_flight(&parent.state),
            pidfd_test_record(&parent, pidfd).epoll_registrations(),
            pidfd_test_socket_descriptors(&shadow),
        ),
        ((0, 0, 0), 0, 0, 1),
        "the native peer received and closed the final external epoll owner; \
         no unread message remains to justify retention"
    );
}

/// An epoll's final real close removes it from another epoll's interest
/// set. Retaining its native pin after the external peer closes it must
/// not keep a ghost nested registration visible to the guest. This checks
/// ordinary epoll_wait, not the restricted epoll_pwait2 admission path.
///
/// Adopted with the export refused, as the export ruling for
/// https://github.com/rrnewton/reverie/pull/1410 requires: the send is refused
/// by name before any effect (`EPOLL_EXPORT_REFUSAL`), so the native peer
/// finds nothing to receive. The original lines are kept beside the new ones;
/// the final oracle, a quiet outer epoll, is unchanged.
#[test]
fn reviewer_closed_external_inner_epoll_leaves_no_outer_readiness() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let mut state = test_state(&root.0);
    let (outside, inside) = std::os::unix::net::UnixStream::pair().unwrap();
    assert!(
        state
            .insert_file(
                PIDFD_TEST_OUTSIDE,
                std::fs::File::from(std::os::fd::OwnedFd::from(inside)),
            )
            .is_empty()
    );
    let mut parent = ElfExecutor::<GuestMemory>::new(state, false);
    let mut child = parent.fork_child(2, false, false).unwrap();
    pidfd_test_close(
        &mut child,
        &pidfd_test_memory(),
        i64::from(PIDFD_TEST_OUTSIDE),
    );
    let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let inner = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    let outer = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert!(inner >= 0 && outer >= 0);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            inner,
            libc::EPOLL_CTL_ADD,
            pidfd,
            libc::EPOLLIN as u32,
            0x1110,
        ),
        0
    );
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            outer,
            libc::EPOLL_CTL_ADD,
            inner,
            libc::EPOLLIN as u32,
            0x1410,
        ),
        0
    );
    assert!(pidfd_test_epoll_wait(&mut parent, &memory, outer).is_empty());
    // Original: `1`, then `take_unsupported_refusal() == None`.
    assert_eq!(
        pidfd_test_send_rights(
            &mut parent,
            &memory,
            i64::from(PIDFD_TEST_OUTSIDE),
            &[inner as libc::c_int],
        ),
        negative_errno(libc::ENOSYS)
    );
    assert_eq!(
        parent.take_unsupported_refusal(),
        pidfd_test_epoll_export_refusal()
    );
    pidfd_test_close(&mut parent, &memory, inner);
    // Actual native recvmsg installs and closes the final external inner
    // epoll descriptor. The next receive proves no message remains unread.
    // Original: `(result, rights, flags & MSG_CTRUNC) == (1, 1, 0)`; the
    // refused send queued nothing, so the native receive finds nothing.
    let (result, rights, _, _) =
        pidfd_test_native_receive(outside.as_raw_fd(), RIGHTS_CONTROL_CAPACITY);
    let nothing_sent = std::io::Error::last_os_error().raw_os_error();
    assert_eq!((result, rights, nothing_sent), (-1, 0, Some(libc::EAGAIN)));
    let (result, rights, _, _) =
        pidfd_test_native_receive(outside.as_raw_fd(), RIGHTS_CONTROL_CAPACITY);
    let empty_errno = std::io::Error::last_os_error().raw_os_error();
    assert_eq!((result, rights, empty_errno), (-1, 0, Some(libc::EAGAIN)));
    pidfd_test_close(&mut parent, &memory, i64::from(PIDFD_TEST_OUTSIDE));
    drop(outside);

    pidfd_test_exit(&mut parent, &mut child);
    let events = pidfd_test_epoll_wait(&mut parent, &memory, outer);
    pidfd_test_reap(&mut parent, &memory, 2);
    pidfd_test_close(&mut parent, &memory, outer);
    pidfd_test_close(&mut parent, &memory, pidfd);
    assert!(
        events.is_empty(),
        "an inner epoll with no real owner must be absent from the outer interest set: {events:?}"
    );
}

/// An epoll from outside the run takes no pidfd for a guest process through
/// any descriptor of it (`PIDFD_IMPORTED_EPOLL_REFUSAL`): the one received, a
/// dup, a descriptor a message in the run carried, and a forked process's
/// copy all share its identity, which came from outside the run
/// (`EpollIdentity::from_outside`). Interests in it that are not pidfds for a
/// guest process are the host's: an eventfd's ADD succeeds.
#[test]
fn an_epoll_from_outside_the_run_takes_no_pidfd_through_any_alias() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let mut state = test_state(&root.0);
    let (outside, inside) = std::os::unix::net::UnixStream::pair().unwrap();
    assert!(
        state
            .insert_file(
                PIDFD_TEST_OUTSIDE,
                std::fs::File::from(std::os::fd::OwnedFd::from(inside)),
            )
            .is_empty()
    );
    let mut parent = ElfExecutor::<GuestMemory>::new(state, false);
    let _child = parent.fork_child(2, false, false).unwrap();
    let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let link = pidfd_test_shadow_link(&parent, pidfd);
    // SAFETY: epoll_create1 has no memory arguments.
    let raw = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
    assert!(raw >= 0);
    // SAFETY: epoll_create1 returned a new descriptor that this frame owns.
    let native = unsafe { std::fs::File::from_raw_fd(raw) };
    pidfd_test_native_send_rights(outside.as_raw_fd(), &[native.as_raw_fd()]);
    drop(native);
    let (result, rights, _) = pidfd_test_receive_rights(
        &mut parent,
        &memory,
        i64::from(PIDFD_TEST_OUTSIDE),
        0,
        RIGHTS_CONTROL_CAPACITY,
    );
    assert_eq!((result, rights.len()), (1, 1));
    let received = i64::from(rights[0]);
    let duplicate = pidfd_test_call(
        &mut parent,
        &memory,
        libc::SYS_dup,
        [received as u64, 0, 0, 0, 0, 0],
    );
    assert!(duplicate >= 0);
    let (sender, receiver) =
        pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK);
    assert_eq!(
        pidfd_test_send_rights(&mut parent, &memory, sender, &[received as libc::c_int]),
        1
    );
    let (result, rights, _) =
        pidfd_test_receive_rights(&mut parent, &memory, receiver, 0, RIGHTS_CONTROL_CAPACITY);
    assert_eq!((result, rights.len()), (1, 1));
    let carried = i64::from(rights[0]);
    let identity = pidfd_test_epoll_identity(&parent, received);
    for alias in [duplicate, carried] {
        assert!(Arc::ptr_eq(
            &pidfd_test_epoll_identity(&parent, alias),
            &identity
        ));
    }
    drop(identity);
    for alias in [received, duplicate, carried] {
        assert_eq!(
            pidfd_test_epoll_ctl(
                &mut parent,
                &memory,
                alias,
                libc::EPOLL_CTL_ADD,
                pidfd,
                libc::EPOLLIN as u32,
                1,
            ),
            negative_errno(libc::ENOSYS),
            "alias {alias}"
        );
        assert_eq!(
            parent.take_unsupported_refusal(),
            pidfd_test_imported_epoll_refusal()
        );
    }
    let forked_memory = pidfd_test_memory();
    let mut forked = parent.fork_child(3, false, false).unwrap();
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut forked,
            &forked_memory,
            received,
            libc::EPOLL_CTL_ADD,
            pidfd,
            libc::EPOLLIN as u32,
            1,
        ),
        negative_errno(libc::ENOSYS),
        "a forked process's copy"
    );
    assert_eq!(
        forked.take_unsupported_refusal(),
        pidfd_test_imported_epoll_refusal()
    );
    let event = pidfd_test_call(&mut parent, &memory, libc::SYS_eventfd2, [0; 6]);
    assert!(event >= 0);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            received,
            libc::EPOLL_CTL_ADD,
            event,
            libc::EPOLLIN as u32,
            2,
        ),
        0
    );
    assert_eq!(
        (
            pidfd_test_record(&parent, pidfd).epoll_registrations(),
            pidfd_test_socket_descriptors(&link),
        ),
        (0, 1)
    );
    for closing in [received, duplicate, carried] {
        pidfd_test_close(&mut forked, &forked_memory, closing);
    }
    for closing in [
        received,
        duplicate,
        carried,
        event,
        sender,
        receiver,
        i64::from(PIDFD_TEST_OUTSIDE),
    ] {
        pidfd_test_close(&mut parent, &memory, closing);
    }
}

/// The supported twin of
/// `reviewer_closed_external_inner_epoll_leaves_no_outer_readiness`: an inner
/// epoll that an outer one watches, and that watches a live pidfd, goes to
/// another guest process over a socket pair the run made, and its last close
/// in the run, the receiver's, ends it, so the outer epoll stays quiet when
/// the pidfd's process exits, as Linux's final close removes the inner epoll
/// from every epoll watching it.
#[test]
fn an_inner_epoll_passed_in_the_run_leaves_no_outer_readiness_after_its_last_close() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    let (sender, receiver) =
        pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK);
    let peer_memory = pidfd_test_memory();
    let mut peer = parent.fork_child(3, false, false).unwrap();
    pidfd_test_close(&mut parent, &memory, receiver);
    pidfd_test_close(&mut peer, &peer_memory, sender);
    let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let inner = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    let outer = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert!(inner >= 0 && outer >= 0);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            inner,
            libc::EPOLL_CTL_ADD,
            pidfd,
            libc::EPOLLIN as u32,
            0x1110,
        ),
        0
    );
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            outer,
            libc::EPOLL_CTL_ADD,
            inner,
            libc::EPOLLIN as u32,
            0x1410,
        ),
        0
    );
    assert!(pidfd_test_epoll_wait(&mut parent, &memory, outer).is_empty());
    assert_eq!(
        pidfd_test_send_rights(&mut parent, &memory, sender, &[inner as libc::c_int]),
        1
    );
    assert_eq!(parent.take_unsupported_refusal(), None);
    pidfd_test_close(&mut parent, &memory, inner);
    let (result, rights, _) = pidfd_test_receive_rights(
        &mut peer,
        &peer_memory,
        receiver,
        0,
        RIGHTS_CONTROL_CAPACITY,
    );
    assert_eq!((result, rights.len()), (1, 1));
    pidfd_test_close(&mut peer, &peer_memory, i64::from(rights[0]));
    pidfd_test_exit(&mut parent, &mut child);
    let events = pidfd_test_epoll_wait(&mut parent, &memory, outer);
    pidfd_test_reap(&mut parent, &memory, 2);
    pidfd_test_close(&mut peer, &peer_memory, receiver);
    for closing in [outer, pidfd, sender] {
        pidfd_test_close(&mut parent, &memory, closing);
    }
    assert!(
        events.is_empty(),
        "an inner epoll whose last descriptor closed must be absent from the outer interest set: \
         {events:?}"
    );
}

/// An epoll in an `SCM_RIGHTS` message that may leave the run is refused by
/// name before any effect (`EPOLL_EXPORT_REFUSAL`): the host sends nothing,
/// the epoll gets no right in flight and no record, and a pipe right before
/// it in the same message is not marked as exported, so its owner can still
/// be set, as the typed refusal promises. The epoll keeps its registration
/// until its own last close.
#[test]
fn an_epoll_in_a_message_that_may_leave_the_run_is_refused_before_any_effect() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let mut state = test_state(&root.0);
    let (outside, inside) = std::os::unix::net::UnixStream::pair().unwrap();
    outside.set_nonblocking(true).unwrap();
    assert!(
        state
            .insert_file(
                PIDFD_TEST_OUTSIDE,
                std::fs::File::from(std::os::fd::OwnedFd::from(inside)),
            )
            .is_empty()
    );
    let mut parent = ElfExecutor::<GuestMemory>::new(state, false);
    let _child = parent.fork_child(2, false, false).unwrap();
    let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let link = pidfd_test_shadow_link(&parent, pidfd);
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            epoll,
            libc::EPOLL_CTL_ADD,
            pidfd,
            libc::EPOLLIN as u32,
            1,
        ),
        0
    );
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_pipe2,
            [PIDFD_TEST_PAIR, libc::O_NONBLOCK as u64, 0, 0, 0, 0],
        ),
        0
    );
    let [pipe, pipe_writer]: [libc::c_int; 2] = read_struct(&memory, PIDFD_TEST_PAIR);
    assert_eq!(
        pidfd_test_send_rights(
            &mut parent,
            &memory,
            i64::from(PIDFD_TEST_OUTSIDE),
            &[pipe, epoll as libc::c_int],
        ),
        negative_errno(libc::ENOSYS)
    );
    assert_eq!(
        parent.take_unsupported_refusal(),
        pidfd_test_epoll_export_refusal()
    );
    assert_eq!(
        (
            epoll_transfer_census(&parent.state),
            pidfd_test_epoll_census(&parent, pidfd, &link)
        ),
        ((0, 0, 0), (0, 1, 2)),
        "no record, no right in flight; the registration stays"
    );
    let (result, rights, _, _) =
        pidfd_test_native_receive(outside.as_raw_fd(), RIGHTS_CONTROL_CAPACITY);
    let nothing_sent = std::io::Error::last_os_error().raw_os_error();
    assert_eq!((result, rights, nothing_sent), (-1, 0, Some(libc::EAGAIN)));
    assert_eq!(
        pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_fcntl,
            [pipe as u64, libc::F_SETOWN as u64, 0, 0, 0, 0],
        ),
        0,
        "the typed refusal marked nothing as exported"
    );
    pidfd_test_close(&mut parent, &memory, epoll);
    assert_eq!(pidfd_test_epoll_census(&parent, pidfd, &link), (0, 0, 1));
    for closing in [
        i64::from(pipe),
        i64::from(pipe_writer),
        i64::from(PIDFD_TEST_OUTSIDE),
    ] {
        pidfd_test_close(&mut parent, &memory, closing);
    }
}

/// A socket pair the run made keeps its messages in the run only while no end
/// of it has left the run (`sends_into_the_run`): an epoll goes over it, but
/// once a message on a socket that may leave the run has carried one end, a
/// send of an epoll over the pair is refused by name before any effect
/// (`EPOLL_EXPORT_REFUSAL`), though a guest still holds both ends.
#[test]
fn a_socket_pair_whose_end_left_the_run_carries_no_epoll() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let mut state = test_state(&root.0);
    let (outside, inside) = std::os::unix::net::UnixStream::pair().unwrap();
    outside.set_nonblocking(true).unwrap();
    assert!(
        state
            .insert_file(
                PIDFD_TEST_OUTSIDE,
                std::fs::File::from(std::os::fd::OwnedFd::from(inside)),
            )
            .is_empty()
    );
    let mut parent = ElfExecutor::<GuestMemory>::new(state, false);
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert!(epoll >= 0);
    let (sender, receiver) =
        pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK);
    assert_eq!(
        pidfd_test_send_rights(&mut parent, &memory, sender, &[epoll as libc::c_int]),
        1
    );
    let (result, rights, _) =
        pidfd_test_receive_rights(&mut parent, &memory, receiver, 0, RIGHTS_CONTROL_CAPACITY);
    assert_eq!((result, rights.len()), (1, 1));
    pidfd_test_close(&mut parent, &memory, i64::from(rights[0]));
    assert_eq!(
        pidfd_test_send_rights(
            &mut parent,
            &memory,
            i64::from(PIDFD_TEST_OUTSIDE),
            &[receiver as libc::c_int],
        ),
        1
    );
    assert_eq!(parent.take_unsupported_refusal(), None);
    let (result, rights, _, _) =
        pidfd_test_native_receive(outside.as_raw_fd(), RIGHTS_CONTROL_CAPACITY);
    assert_eq!((result, rights), (1, 1));
    assert_eq!(
        pidfd_test_send_rights(&mut parent, &memory, sender, &[epoll as libc::c_int]),
        negative_errno(libc::ENOSYS)
    );
    assert_eq!(
        parent.take_unsupported_refusal(),
        pidfd_test_epoll_export_refusal()
    );
    for closing in [epoll, sender, receiver, i64::from(PIDFD_TEST_OUTSIDE)] {
        pidfd_test_close(&mut parent, &memory, closing);
    }
}

/// An epoll received from outside the run whose pin cannot be made, under the
/// hard descriptor limit either, ends the run (`received_epoll`): its later
/// descriptors would get identities of their own. The receive's checked
/// execution returns `Error::HostResources` for descriptors and installs
/// nothing. Both limits are lowered to the lowest free descriptor where the
/// receive looks the epoll up (`EPOLL_RECEIVED_TEST_HOOK`), so neither leaves
/// room: irreversible, so in a process of its own.
#[test]
fn an_epoll_from_outside_whose_pin_cannot_be_made_ends_the_run() {
    if pidfd_test_run_isolated("an_epoll_from_outside_whose_pin_cannot_be_made_ends_the_run") {
        return;
    }
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let mut state = test_state(&root.0);
    let (outside, inside) = std::os::unix::net::UnixStream::pair().unwrap();
    assert!(
        state
            .insert_file(
                PIDFD_TEST_OUTSIDE,
                std::fs::File::from(std::os::fd::OwnedFd::from(inside)),
            )
            .is_empty()
    );
    let mut parent = ElfExecutor::<GuestMemory>::new(state, false);
    // SAFETY: epoll_create1 has no memory arguments.
    let raw = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
    assert!(raw >= 0);
    // SAFETY: epoll_create1 returned a new descriptor that this frame owns.
    let native = unsafe { std::fs::File::from_raw_fd(raw) };
    pidfd_test_native_send_rights(outside.as_raw_fd(), &[native.as_raw_fd()]);
    drop(native);
    let lowest_free = available_guest_fds_up_to(&parent.state, 1, libc::c_int::MAX)[0];
    let lowered = std::rc::Rc::new(std::cell::Cell::new(false));
    let hook_lowered = lowered.clone();
    poll::EPOLL_RECEIVED_TEST_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            let lowest = std::fs::File::open("/dev/null").unwrap().as_raw_fd() as libc::rlim_t;
            // Irreversible, but this test runs in a process of its own.
            pidfd_test_set_nofile(lowest, lowest);
            hook_lowered.set(true);
        }));
    });
    memory
        .write_raw(PIDFD_TEST_CONTROL, &[0_u8; RIGHTS_CONTROL_CAPACITY])
        .unwrap();
    pidfd_test_message(&memory, RIGHTS_CONTROL_CAPACITY);
    let result = pidfd_test_checked_call(
        &mut parent,
        &memory,
        libc::SYS_recvmsg,
        [
            PIDFD_TEST_OUTSIDE as u64,
            PIDFD_TEST_MESSAGE,
            libc::MSG_DONTWAIT as u64,
            0,
            0,
            0,
        ],
    );
    poll::EPOLL_RECEIVED_TEST_HOOK.with(|hook| hook.borrow_mut().take());
    assert!(lowered.get(), "the receive looked the epoll up");
    pidfd_test_assert_run_ended_for_descriptors(result, "a receive of an epoll from outside");
    assert_eq!(
        available_guest_fds_up_to(&parent.state, 1, libc::c_int::MAX)[0],
        lowest_free,
        "the receive installed nothing"
    );
}

/// A send of an epoll whose pin cannot be made, under the hard descriptor
/// limit either, ends the run (`register_epoll_transfer`): no receive could
/// find its identity. The send's checked execution returns
/// `Error::HostResources` for descriptors, and the host sends nothing. Both
/// limits are lowered to the lowest free descriptor before the send:
/// irreversible, so in a process of its own.
#[test]
fn a_send_of_an_epoll_whose_pin_cannot_be_made_ends_the_run() {
    if pidfd_test_run_isolated("a_send_of_an_epoll_whose_pin_cannot_be_made_ends_the_run") {
        return;
    }
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _child) = pidfd_test_family(&root, 2);
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert!(epoll >= 0);
    let (sender, receiver) =
        pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK);
    memory.write_raw(PIDFD_TEST_BYTE, b"x").unwrap();
    let control = rights_control(&[epoll as libc::c_int]);
    memory.write_raw(PIDFD_TEST_CONTROL, &control).unwrap();
    pidfd_test_message(&memory, control.len());
    let lowest = std::fs::File::open("/dev/null").unwrap().as_raw_fd() as libc::rlim_t;
    // Irreversible, but this test runs in a process of its own.
    pidfd_test_set_nofile(lowest, lowest);
    let result = pidfd_test_checked_call(
        &mut parent,
        &memory,
        libc::SYS_sendmsg,
        [sender as u64, PIDFD_TEST_MESSAGE, 0, 0, 0, 0],
    );
    pidfd_test_assert_run_ended_for_descriptors(result, "a send of an epoll");
    assert_eq!(epoll_rights_in_flight(&parent.state), 0);
    let raw = host_fd(&parent.state, crate::elf::GuestFd(receiver as libc::c_int))
        .map(crate::elf::HostFd::raw)
        .unwrap();
    let mut byte = [0_u8; 1];
    // SAFETY: byte is writable for its one byte, and raw is a live socket.
    let peeked = unsafe {
        libc::recv(
            raw,
            byte.as_mut_ptr().cast(),
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        )
    };
    let nothing_sent = std::io::Error::last_os_error().raw_os_error();
    assert_eq!((peeked, nothing_sent), (-1, Some(libc::EAGAIN)));
}

/// What a receive by syscall `number` from guest socket `socket` into the
/// `length` bytes at guest `buffer`, peeking if `peek`, returns through the
/// checked execution, whose failure ends the run: read; readv, or preadv2 at
/// the current position, of one vector; recvfrom with no address; recvmsg or
/// recvmmsg of one message of one vector, with room for every right.
fn pidfd_test_receive_into(
    executor: &mut ElfExecutor,
    memory: &GuestMemory,
    number: libc::c_long,
    socket: i64,
    buffer: u64,
    length: usize,
    peek: bool,
) -> crate::Result<i64> {
    let flags = (libc::MSG_DONTWAIT | if peek { libc::MSG_PEEK } else { 0 }) as u64;
    let args = match number {
        libc::SYS_read => [socket as u64, buffer, length as u64, 0, 0, 0],
        libc::SYS_readv => [socket as u64, PIDFD_TEST_IOV, 1, 0, 0, 0],
        libc::SYS_preadv2 => [socket as u64, PIDFD_TEST_IOV, 1, -1_i64 as u64, 0, 0],
        libc::SYS_recvfrom => [socket as u64, buffer, length as u64, flags, 0, 0],
        libc::SYS_recvmmsg => {
            pidfd_test_message(memory, RIGHTS_CONTROL_CAPACITY);
            let message: libc::msghdr = read_struct(memory, PIDFD_TEST_MESSAGE);
            let message = libc::mmsghdr {
                msg_hdr: message,
                msg_len: 0,
            };
            assert_eq!(
                write_struct(
                    &ProviderMemory(memory),
                    PIDFD_TEST_MESSAGE,
                    &GuestMmsghdr::from(&message)
                ),
                0
            );
            [socket as u64, PIDFD_TEST_MESSAGE, 1, flags, 0, 0]
        }
        _ => {
            pidfd_test_message(memory, RIGHTS_CONTROL_CAPACITY);
            [socket as u64, PIDFD_TEST_MESSAGE, flags, 0, 0, 0]
        }
    };
    // After the message, which points its vector at the test byte.
    let iov = libc::iovec {
        iov_base: buffer as usize as *mut libc::c_void,
        iov_len: length,
    };
    assert_eq!(
        write_struct(&ProviderMemory(memory), PIDFD_TEST_IOV, &iov),
        0
    );
    pidfd_test_checked_call(executor, memory, number, args)
}

/// Sets guest socket `socket`'s peek offset (`SO_PEEK_OFF`) to `offset`.
fn pidfd_test_set_peek_offset(
    executor: &mut ElfExecutor,
    memory: &GuestMemory,
    socket: i64,
    offset: libc::c_int,
) {
    const OPTION: u64 = 0xe00;
    assert_eq!(write_struct(&ProviderMemory(memory), OPTION, &offset), 0);
    assert_eq!(
        pidfd_test_call(
            executor,
            memory,
            libc::SYS_setsockopt,
            [
                socket as u64,
                libc::SOL_SOCKET as u64,
                libc::SO_PEEK_OFF as u64,
                OPTION,
                4,
                0
            ],
        ),
        0
    );
}

/// Guest socket `socket`'s peek offset (`SO_PEEK_OFF`), read from the host
/// socket, since this backend does not answer a guest's getsockopt of it.
fn pidfd_test_peek_offset(executor: &ElfExecutor, socket: i64) -> libc::c_int {
    let raw = host_fd(&executor.state, crate::elf::GuestFd(socket as libc::c_int))
        .map(crate::elf::HostFd::raw)
        .unwrap();
    let mut offset: libc::c_int = -2;
    let mut length = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: the socket is live, and offset and length are this frame's, of
    // the sizes given.
    assert_eq!(
        unsafe {
            libc::getsockopt(
                raw,
                libc::SOL_SOCKET,
                libc::SO_PEEK_OFF,
                std::ptr::from_mut(&mut offset).cast(),
                &mut length,
            )
        },
        0
    );
    offset
}

/// A consuming receive from a Unix datagram or seqpacket socket into a buffer
/// that is not all writable is refused by name before any effect while a
/// right this backend tracks is in flight (`refuse_unwritable_record_buffer`):
/// here the epoll right that the record itself carries. Through readv and
/// preadv2 at the current position, recvfrom and recvmsg, with no peek offset
/// and with one set, into an inaccessible page and into a buffer whose first
/// byte alone is writable, which Linux fills with the one-byte record: the
/// call answers ENOSYS with `UnsupportedOperation::UnwritableRecordBuffer`,
/// the offset stays as it was, and the record stays queued with its right,
/// for a receive with a writable buffer to take. A peek into the inaccessible
/// page, which takes nothing, runs as Linux's does: its copy faults (EFAULT),
/// and leaves the record and the offset.
#[test]
fn a_consuming_record_receive_into_a_buffer_not_all_writable_is_refused_while_a_right_is_in_flight()
{
    for kind in [libc::SOCK_DGRAM, libc::SOCK_SEQPACKET] {
        for (number, peek) in [
            (libc::SYS_readv, false),
            (libc::SYS_preadv2, false),
            (libc::SYS_recvfrom, false),
            (libc::SYS_recvfrom, true),
            (libc::SYS_recvmsg, false),
            (libc::SYS_recvmsg, true),
        ] {
            for offset in [None, Some(0)] {
                // A peek of a record that fits the writable byte succeeds.
                for writable in if peek { &[0][..] } else { &[0, 1][..] } {
                    let case = format!(
                        "kind {kind}, syscall {number}, peek {peek}, offset {offset:?}, \
                         writable {writable}"
                    );
                    let root = TestDir::new();
                    let memory = pidfd_test_memory();
                    let (mut parent, _child, fd, link, sender, receiver) =
                        pidfd_test_queued_epoll(&root, &memory, kind | libc::SOCK_NONBLOCK);
                    if let Some(offset) = offset {
                        pidfd_test_set_peek_offset(&mut parent, &memory, receiver, offset);
                    }
                    let buffer = pidfd_test_inaccessible_page(&memory) - *writable as u64;
                    let result = pidfd_test_receive_into(
                        &mut parent,
                        &memory,
                        number,
                        receiver,
                        buffer,
                        writable + 1,
                        peek,
                    );
                    assert_eq!(
                        format!("{result:?}"),
                        format!(
                            "{:?}",
                            crate::Result::Ok(negative_errno(if peek {
                                libc::EFAULT
                            } else {
                                libc::ENOSYS
                            }))
                        ),
                        "{case}"
                    );
                    assert_eq!(
                        parent.take_unsupported_refusal(),
                        if peek {
                            None
                        } else {
                            pidfd_test_unwritable_record_buffer_refusal()
                        },
                        "{case}"
                    );
                    assert_eq!(
                        pidfd_test_peek_offset(&parent, receiver),
                        offset.unwrap_or(-1),
                        "{case}: the offset did not move"
                    );
                    assert_eq!(
                        pidfd_test_epoll_census(&parent, fd, &link),
                        (1, 1, 2),
                        "{case}: the record and its right stay queued"
                    );
                    let (result, rights, _) = pidfd_test_receive_rights(
                        &mut parent,
                        &memory,
                        receiver,
                        0,
                        RIGHTS_CONTROL_CAPACITY,
                    );
                    assert_eq!((result, rights.len()), (1, 1), "{case}");
                    pidfd_test_close(&mut parent, &memory, i64::from(rights[0]));
                    assert_eq!(
                        pidfd_test_epoll_census(&parent, fd, &link),
                        (0, 0, 1),
                        "{case}"
                    );
                    for closing in [sender, receiver] {
                        pidfd_test_close(&mut parent, &memory, closing);
                    }
                }
            }
        }
    }
}

/// The refusal of a receive into a buffer that is not all writable is
/// conservative (`refuse_unwritable_record_buffer`): while a right this
/// backend tracks is in flight, here a process proc description, it also
/// refuses such receives that Linux completes, from an empty queue (EAGAIN
/// there) and of an empty record (0), as it refuses one of a record that
/// fits the writable part. A buffer of no bytes is received into as Linux
/// does, as is one that is all writable: the receive takes the record.
#[test]
fn the_unwritable_record_buffer_refusal_also_covers_receives_linux_completes() {
    const PATH: u64 = 0xe80;
    let proc_rights_in_flight = |executor: &ElfExecutor| {
        proc_rights_in_flight_in(&executor.state.file_identity_table.lock().unwrap())
    };
    for kind in [libc::SOCK_DGRAM, libc::SOCK_SEQPACKET] {
        let case = format!("kind {kind}");
        let root = TestDir::new();
        let memory = pidfd_test_memory();
        let (mut parent, _child) = pidfd_test_family(&root, 2);
        let (sender, receiver) =
            pidfd_test_socket_pair(&mut parent, &memory, kind | libc::SOCK_NONBLOCK);
        memory.write_raw(PATH, b"/proc/self/status\0").unwrap();
        let status = pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_openat,
            [libc::AT_FDCWD as u64, PATH, libc::O_RDONLY as u64, 0, 0, 0],
        );
        assert!(status >= 0, "{case}: {status}");
        assert_eq!(
            pidfd_test_send_rights(&mut parent, &memory, sender, &[status as libc::c_int]),
            1,
            "{case}"
        );
        pidfd_test_close(&mut parent, &memory, status);
        assert_eq!(proc_rights_in_flight(&parent), 1, "{case}");
        let page = pidfd_test_inaccessible_page(&memory);
        let refused = |parent: &mut ElfExecutor, socket: i64, case: &str| {
            assert_eq!(
                pidfd_test_receive_into(
                    parent,
                    &memory,
                    libc::SYS_recvfrom,
                    socket,
                    page,
                    1,
                    false
                )
                .unwrap(),
                negative_errno(libc::ENOSYS),
                "{case}"
            );
            assert_eq!(
                parent.take_unsupported_refusal(),
                pidfd_test_unwritable_record_buffer_refusal(),
                "{case}"
            );
        };
        // The sender's queue is empty.
        refused(&mut parent, sender, &format!("{case}: an empty queue"));
        assert_eq!(
            pidfd_test_call(
                &mut parent,
                &memory,
                libc::SYS_sendto,
                [receiver as u64, PIDFD_TEST_BYTE, 0, 0, 0, 0],
            ),
            0,
            "{case}"
        );
        refused(&mut parent, sender, &format!("{case}: an empty record"));
        // A buffer of no bytes takes the empty record.
        assert_eq!(
            pidfd_test_receive_into(
                &mut parent,
                &memory,
                libc::SYS_recvfrom,
                sender,
                page,
                0,
                false
            )
            .unwrap(),
            0,
            "{case}"
        );
        assert_eq!(
            pidfd_test_receive_into(
                &mut parent,
                &memory,
                libc::SYS_recvfrom,
                sender,
                page,
                0,
                false
            )
            .unwrap(),
            negative_errno(libc::EAGAIN),
            "{case}: the empty record was taken"
        );
        // The receiver's one-byte record with the right.
        refused(
            &mut parent,
            receiver,
            &format!("{case}: a record in a writable byte"),
        );
        assert_eq!(proc_rights_in_flight(&parent), 1, "{case}");
        let (result, rights, _) =
            pidfd_test_receive_rights(&mut parent, &memory, receiver, 0, RIGHTS_CONTROL_CAPACITY);
        assert_eq!((result, rights.len()), (1, 1), "{case}");
        assert_eq!(proc_rights_in_flight(&parent), 0, "{case}");
        for closing in [i64::from(rights[0]), sender, receiver] {
            pidfd_test_close(&mut parent, &memory, closing);
        }
    }
}

/// With no right this backend tracks in flight, a consuming receive from a
/// Unix datagram or seqpacket socket into an inaccessible buffer runs as
/// Linux's does (`refuse_unwritable_record_buffer`): the host's receive into
/// staging that faults where the guest's buffer does takes and frees the
/// record, and answers EFAULT, and it leaves the socket's peek offset where
/// it was (`__unix_dgram_recvmsg`), so a later one-byte record is skipped by
/// a peek at offset 1. Through readv, preadv2 at the current position,
/// recvfrom and recvmsg.
#[test]
fn a_faulting_record_receive_with_no_right_in_flight_runs_as_linux_does() {
    for kind in [libc::SOCK_DGRAM, libc::SOCK_SEQPACKET] {
        for number in [
            libc::SYS_readv,
            libc::SYS_preadv2,
            libc::SYS_recvfrom,
            libc::SYS_recvmsg,
        ] {
            let case = format!("kind {kind}, syscall {number}");
            let root = TestDir::new();
            let memory = pidfd_test_memory();
            let (mut parent, _child) = pidfd_test_family(&root, 2);
            let (sender, receiver) =
                pidfd_test_socket_pair(&mut parent, &memory, kind | libc::SOCK_NONBLOCK);
            memory.write_raw(PIDFD_TEST_BYTE, b"x").unwrap();
            assert_eq!(
                pidfd_test_call(
                    &mut parent,
                    &memory,
                    libc::SYS_write,
                    [sender as u64, PIDFD_TEST_BYTE, 1, 0, 0, 0],
                ),
                1
            );
            pidfd_test_set_peek_offset(&mut parent, &memory, receiver, 1);
            let page = pidfd_test_inaccessible_page(&memory);
            assert_eq!(
                pidfd_test_receive_into(&mut parent, &memory, number, receiver, page, 1, false)
                    .unwrap(),
                negative_errno(libc::EFAULT),
                "{case}"
            );
            assert_eq!(parent.take_unsupported_refusal(), None, "{case}");
            assert_eq!(pidfd_test_peek_offset(&parent, receiver), 1, "{case}");
            memory.write_raw(PIDFD_TEST_BYTE, b"y").unwrap();
            assert_eq!(
                pidfd_test_call(
                    &mut parent,
                    &memory,
                    libc::SYS_write,
                    [sender as u64, PIDFD_TEST_BYTE, 1, 0, 0, 0],
                ),
                1
            );
            assert_eq!(
                pidfd_test_receive_into(
                    &mut parent,
                    &memory,
                    libc::SYS_recvfrom,
                    receiver,
                    PIDFD_TEST_BYTE,
                    1,
                    true
                )
                .unwrap(),
                negative_errno(libc::EAGAIN),
                "{case}: the faulting receive freed the first record and moved no offset"
            );
            assert_eq!(
                pidfd_test_read_socket(&mut parent, &memory, libc::SYS_recvfrom, receiver, 1),
                1,
                "{case}"
            );
            for closing in [sender, receiver] {
                pidfd_test_close(&mut parent, &memory, closing);
            }
        }
    }
}

/// A right this backend tracks sent after a consuming receive into a buffer
/// that is not all writable found none in flight, and before its host
/// receive, ends the run if that receive faults
/// (`end_run_for_unseen_right_discard`): the host freed the record it took,
/// with its rights, unseen, and the record of the epoll right sent may be
/// among them, never to be released. Another process sends the epoll at the
/// receive's seam, into the empty queue the receive then faults on, and,
/// conservatively, behind a plain record that the receive frees instead. A
/// receive that faults nothing, here one that finds its queue empty while the
/// epoll goes to another socket, answers as Linux does. Through readv,
/// preadv2 at the current position, recvfrom and recvmsg.
#[test]
fn a_tracked_right_sent_into_a_faulting_record_receive_ends_the_run() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Sent {
        IntoTheEmptyQueue,
        BehindAPlainRecord,
        Elsewhere,
    }
    for kind in [libc::SOCK_DGRAM, libc::SOCK_SEQPACKET] {
        for number in [
            libc::SYS_readv,
            libc::SYS_preadv2,
            libc::SYS_recvfrom,
            libc::SYS_recvmsg,
        ] {
            for sent_where in [
                Sent::IntoTheEmptyQueue,
                Sent::BehindAPlainRecord,
                Sent::Elsewhere,
            ] {
                let case = format!("kind {kind}, syscall {number}, sent {sent_where:?}");
                let root = TestDir::new();
                let memory = pidfd_test_memory();
                let (mut parent, _child) = pidfd_test_family(&root, 2);
                let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
                let link = pidfd_test_shadow_link(&parent, fd);
                let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
                assert_eq!(
                    pidfd_test_epoll_ctl(
                        &mut parent,
                        &memory,
                        epoll,
                        libc::EPOLL_CTL_ADD,
                        fd,
                        libc::EPOLLIN as u32,
                        1,
                    ),
                    0
                );
                let (sender, receiver) =
                    pidfd_test_socket_pair(&mut parent, &memory, kind | libc::SOCK_NONBLOCK);
                let (elsewhere, elsewhere_peer) =
                    pidfd_test_socket_pair(&mut parent, &memory, kind | libc::SOCK_NONBLOCK);
                let into = if sent_where == Sent::Elsewhere {
                    elsewhere
                } else {
                    sender
                };
                if sent_where == Sent::BehindAPlainRecord {
                    memory.write_raw(PIDFD_TEST_BYTE, b"p").unwrap();
                    assert_eq!(
                        pidfd_test_call(
                            &mut parent,
                            &memory,
                            libc::SYS_write,
                            [sender as u64, PIDFD_TEST_BYTE, 1, 0, 0, 0],
                        ),
                        1
                    );
                }
                let racer = std::rc::Rc::new(std::cell::RefCell::new(
                    parent.fork_child(3, false, false).unwrap(),
                ));
                let sent = std::rc::Rc::new(std::cell::Cell::new(None));
                let hook_racer = racer.clone();
                let hook_sent = sent.clone();
                RECEIVE_BEGUN_TEST_HOOK.with(|hook| {
                    *hook.borrow_mut() = Some(Box::new(move || {
                        let other_memory = pidfd_test_memory();
                        hook_sent.set(Some(pidfd_test_send_rights(
                            &mut hook_racer.borrow_mut(),
                            &other_memory,
                            into,
                            &[epoll as libc::c_int],
                        )));
                    }));
                });
                assert_eq!(epoll_rights_in_flight(&parent.state), 0, "{case}");
                let page = pidfd_test_inaccessible_page(&memory);
                let result =
                    pidfd_test_receive_into(&mut parent, &memory, number, receiver, page, 1, false);
                assert!(
                    RECEIVE_BEGUN_TEST_HOOK.with(|hook| hook.borrow_mut().take().is_none()),
                    "{case}: the receive reached its seam"
                );
                assert_eq!(
                    sent.get(),
                    Some(1),
                    "{case}: the other process sent the epoll"
                );
                // The record of the right sent stays in flight whether or not
                // the receive freed it: why a faulting one ends the run.
                assert_eq!(epoll_rights_in_flight(&parent.state), 1, "{case}");
                if sent_where == Sent::Elsewhere {
                    assert_eq!(
                        format!("{result:?}"),
                        format!("{:?}", crate::Result::Ok(negative_errno(libc::EAGAIN))),
                        "{case}"
                    );
                    let (result, rights, _) = pidfd_test_receive_rights(
                        &mut parent,
                        &memory,
                        elsewhere_peer,
                        0,
                        RIGHTS_CONTROL_CAPACITY,
                    );
                    assert_eq!((result, rights.len()), (1, 1), "{case}");
                    for closing in [i64::from(rights[0]), epoll] {
                        pidfd_test_close(&mut parent, &memory, closing);
                    }
                    assert_eq!(
                        pidfd_test_epoll_census(&parent, fd, &link),
                        (0, 1, 2),
                        "{case}"
                    );
                } else {
                    assert!(
                        matches!(result, Err(crate::Error::UnseenRightDiscard)),
                        "{case}: {result:?}"
                    );
                    assert!(
                        crate::Error::UnseenRightDiscard.is_named_refusal(),
                        "{case}: the run ends with a refusal by name"
                    );
                }
            }
        }
    }
}

/// A receive from a Unix socket whose buffer was accessible when it began,
/// and loses its access to another task's mprotect before the host's
/// receive, ends the run by name when its copy into the guest faults
/// (`end_run_for_late_receive_fault`): the host has taken the data, or moved
/// the peek offset, which Linux's faulting copy would not have, and which
/// cannot be undone, so not even EFAULT stands for the call. Through read,
/// readv, preadv2 at the current position and recvfrom, with a thread of the
/// same process changing the buffer; through recvmsg and recvmmsg, which
/// hold the descriptor table that the process's threads share until they
/// return, with a vfork-style child, which shares the memory but not the
/// table. On stream, datagram and seqpacket sockets.
#[test]
fn a_late_copy_fault_after_a_unix_receive_ends_the_run() {
    let buffer = (PIDFD_TEST_MEMORY - PAGE_SIZE as usize) as u64;
    for kind in [libc::SOCK_STREAM, libc::SOCK_DGRAM, libc::SOCK_SEQPACKET] {
        for (number, operation) in [
            (libc::SYS_read, "read"),
            (libc::SYS_readv, "readv"),
            (libc::SYS_preadv2, "preadv2"),
            (libc::SYS_recvfrom, "recvfrom"),
            (libc::SYS_recvmsg, "recvmsg"),
            (libc::SYS_recvmmsg, "recvmmsg"),
        ] {
            let case = format!("kind {kind}, syscall {operation}");
            let root = TestDir::new();
            let memory = std::rc::Rc::new(pidfd_test_memory());
            let (mut parent, _child) = pidfd_test_family(&root, 2);
            let (sender, receiver) =
                pidfd_test_socket_pair(&mut parent, &memory, kind | libc::SOCK_NONBLOCK);
            memory.write_raw(PIDFD_TEST_BYTE, b"x").unwrap();
            assert_eq!(
                pidfd_test_call(
                    &mut parent,
                    &memory,
                    libc::SYS_write,
                    [sender as u64, PIDFD_TEST_BYTE, 1, 0, 0, 0],
                ),
                1
            );
            assert_eq!(memory.user().user_writable_prefix(buffer, 1).unwrap(), 1);
            let racer = std::rc::Rc::new(std::cell::RefCell::new(
                if matches!(number, libc::SYS_recvmsg | libc::SYS_recvmmsg) {
                    parent.fork_child(3, false, true).unwrap()
                } else {
                    parent.thread_child(3).unwrap()
                },
            ));
            let protected = std::rc::Rc::new(std::cell::Cell::new(None));
            let hook_memory = memory.clone();
            let hook_racer = racer.clone();
            let hook_protected = protected.clone();
            RECEIVE_BEGUN_TEST_HOOK.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    hook_protected.set(Some(pidfd_test_call(
                        &mut hook_racer.borrow_mut(),
                        &hook_memory,
                        libc::SYS_mprotect,
                        [buffer, PAGE_SIZE, libc::PROT_NONE as u64, 0, 0, 0],
                    )));
                }));
            });
            let result =
                pidfd_test_receive_into(&mut parent, &memory, number, receiver, buffer, 1, false);
            assert!(
                RECEIVE_BEGUN_TEST_HOOK.with(|hook| hook.borrow_mut().take().is_none()),
                "{case}: the receive reached its seam"
            );
            assert_eq!(
                protected.get(),
                Some(0),
                "{case}: the other thread's mprotect"
            );
            assert_eq!(
                format!("{result:?}"),
                format!(
                    "{:?}",
                    Err::<i64, _>(crate::Error::LateReceiveFault {
                        operation,
                        address: buffer,
                    })
                ),
                "{case}"
            );
        }
    }
}

/// An initially internal epoll right can escape inside its receiving
/// socket's queue. The first send is an ordinary internal socketpair send;
/// only afterward is the receiving socket itself sent to a native peer.
/// Both messages are actually received before either queue is destroyed.
/// If the socket export succeeds, final-close semantics must still hold.
#[test]
fn reviewer_queued_epoll_cannot_escape_in_its_receiving_socket_and_leave_a_ghost() {
    // Adapted (opuskvm): Astra's helper below serves only her original
    // native receipt of R, which the refusal leaves commented out further on.
    // fn take_one_native_right(socket: RawFd) -> std::fs::File {
    //     let mut byte = [0_u8; 1];
    //     let mut control = [0_u8; RIGHTS_CONTROL_CAPACITY];
    //     let mut iov = libc::iovec {
    //         iov_base: byte.as_mut_ptr().cast(),
    //         iov_len: byte.len(),
    //     };
    //     // SAFETY: msghdr is plain data; fields below name initialized storage.
    //     let mut message = unsafe { std::mem::zeroed::<libc::msghdr>() };
    //     message.msg_iov = &mut iov;
    //     message.msg_iovlen = 1;
    //     message.msg_control = control.as_mut_ptr().cast();
    //     message.msg_controllen = control.len();
    //     // SAFETY: socket is live, and all header buffers are valid.
    //     assert_eq!(
    //         unsafe {
    //             libc::recvmsg(
    //                 socket,
    //                 &mut message,
    //                 libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC,
    //             )
    //         },
    //         1
    //     );
    //     assert_eq!(byte, *b"x");
    //     assert_eq!(message.msg_flags & libc::MSG_CTRUNC, 0);
    //     assert!(message.msg_controllen <= control.len());
    //     let rights = control_rights(&control[..message.msg_controllen]);
    //     assert_eq!(rights.len(), 1);
    //     assert!(rights[0] >= 0);
    //     // SAFETY: recvmsg installed this new descriptor exactly once.
    //     unsafe { std::fs::File::from_raw_fd(rights[0]) }
    // }

    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let mut state = test_state(&root.0);
    let (outside, inside) = std::os::unix::net::UnixStream::pair().unwrap();
    assert!(
        state
            .insert_file(
                PIDFD_TEST_OUTSIDE,
                std::fs::File::from(std::os::fd::OwnedFd::from(inside)),
            )
            .is_empty()
    );
    let mut parent = ElfExecutor::<GuestMemory>::new(state, false);
    let mut child = parent.fork_child(2, false, false).unwrap();
    pidfd_test_close(
        &mut child,
        &pidfd_test_memory(),
        i64::from(PIDFD_TEST_OUTSIDE),
    );
    let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
    // Created after the target fork: parent holds the pair's only guest
    // descriptors, and neither endpoint has escaped when E is sent.
    let (sender, receiver) =
        pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK);
    let inner = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    let outer = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert!(inner >= 0 && outer >= 0);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            inner,
            libc::EPOLL_CTL_ADD,
            pidfd,
            libc::EPOLLIN as u32,
            0x1110,
        ),
        0
    );
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            outer,
            libc::EPOLL_CTL_ADD,
            inner,
            libc::EPOLLIN as u32,
            0x1410,
        ),
        0
    );
    assert_eq!(
        pidfd_test_send_rights(&mut parent, &memory, sender, &[inner as libc::c_int]),
        1,
        "the initial internal E send remains supported"
    );
    assert_eq!(parent.take_unsupported_refusal(), None);
    pidfd_test_close(&mut parent, &memory, inner);
    // R is a socket right, not an epoll right. Exporting it also makes the
    // queued message carrying E accessible to the external receiver.
    // Adapted (opuskvm): this design refuses the export by name before any
    // effect while E is in flight (`SOCKET_EXPORT_REFUSAL`). Astra's original
    // lines for the export and for the native receipt stay in comments. E's
    // receive moves into the run, still before R's final close, so E is
    // consumed before its queue is destroyed, as in the original.
    // assert_eq!(
    //     pidfd_test_send_rights(
    //         &mut parent, &memory, i64::from(PIDFD_TEST_OUTSIDE),
    //         &[receiver as libc::c_int],
    //     ),
    //     1,
    //     "a design permitting this socket export must account for its queued E"
    // );
    // assert_eq!(parent.take_unsupported_refusal(), None);
    assert_eq!(
        pidfd_test_send_rights(
            &mut parent,
            &memory,
            i64::from(PIDFD_TEST_OUTSIDE),
            &[receiver as libc::c_int],
        ),
        negative_errno(libc::ENOSYS),
        "the export of a socket with E queued in it is refused before any effect"
    );
    assert_eq!(
        parent.take_unsupported_refusal(),
        pidfd_test_socket_export_refusal()
    );
    let (result, rights, _, _) =
        pidfd_test_native_receive(outside.as_raw_fd(), RIGHTS_CONTROL_CAPACITY);
    let empty_errno = std::io::Error::last_os_error().raw_os_error();
    assert_eq!(
        (result, rights, empty_errno),
        (-1, 0, Some(libc::EAGAIN)),
        "nothing reached the native peer"
    );
    let (result, rights, _) =
        pidfd_test_receive_rights(&mut parent, &memory, receiver, 0, RIGHTS_CONTROL_CAPACITY);
    assert_eq!((result, rights.len()), (1, 1));
    pidfd_test_close(&mut parent, &memory, i64::from(rights[0]));
    pidfd_test_close(&mut parent, &memory, receiver);
    pidfd_test_close(&mut parent, &memory, sender);
    // let native_receiver = take_one_native_right(outside.as_raw_fd());
    // let (result, rights, _, flags) =
    //     pidfd_test_native_receive(native_receiver.as_raw_fd(), RIGHTS_CONTROL_CAPACITY);
    // assert_eq!((result, rights, flags & libc::MSG_CTRUNC), (1, 1, 0));
    // // The actual E descriptor has already closed in the helper, and its
    // // message was consumed before the receiving socket's final close.
    // let (result, rights, _, _) =
    //     pidfd_test_native_receive(native_receiver.as_raw_fd(), RIGHTS_CONTROL_CAPACITY);
    // let empty_errno = std::io::Error::last_os_error().raw_os_error();
    // assert_eq!((result, rights, empty_errno), (-1, 0, Some(libc::EAGAIN)));
    // drop(native_receiver);
    pidfd_test_close(&mut parent, &memory, i64::from(PIDFD_TEST_OUTSIDE));
    drop(outside);

    pidfd_test_exit(&mut parent, &mut child);
    let events = pidfd_test_epoll_wait(&mut parent, &memory, outer);
    pidfd_test_reap(&mut parent, &memory, 2);
    pidfd_test_close(&mut parent, &memory, outer);
    pidfd_test_close(&mut parent, &memory, pidfd);
    assert!(
        events.is_empty(),
        "all E and socket owners closed after real receipt; no outer ghost may remain: {events:?}"
    );
}

/// The right a native receive from `socket` with `flags` gets, kept open: a
/// receiver outside the run holds it, or a peek's frame has yet to look it up.
fn pidfd_test_native_take_right(socket: RawFd, flags: libc::c_int) -> std::fs::File {
    let mut byte = [0_u8; 1];
    let mut control = [0_u8; RIGHTS_CONTROL_CAPACITY];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: byte.len(),
    };
    // SAFETY: msghdr is plain data; a zeroed one names nothing.
    let mut message = unsafe { std::mem::zeroed::<libc::msghdr>() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = control.len();
    // SAFETY: the header names live buffers of the lengths it gives.
    let result = unsafe {
        libc::recvmsg(
            socket,
            &mut message,
            flags | libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC,
        )
    };
    assert_eq!(result, 1);
    let rights = control_rights(&control[..message.msg_controllen.min(control.len())]);
    assert_eq!(rights.len(), 1);
    // SAFETY: the receive installed this descriptor once, for this frame.
    unsafe { std::fs::File::from_raw_fd(rights[0]) }
}

/// An epoll right queued in a socket that is itself queued in another socket
/// keeps the outer socket in the run too: the export of the outer socket, by a
/// message that may leave the run, is refused by name before any effect
/// (`SOCKET_EXPORT_REFUSAL`), while the epoll is in flight. No record says
/// which queue holds the epoll, so every Unix socket waits. Received in the
/// run, through both queues, and closed, the epoll ends with its last owner:
/// the outer epoll that watched it reports nothing at the exit.
#[test]
fn an_epoll_queued_two_sockets_deep_keeps_the_outer_socket_in_the_run() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let mut state = test_state(&root.0);
    let (outside, inside) = std::os::unix::net::UnixStream::pair().unwrap();
    assert!(
        state
            .insert_file(
                PIDFD_TEST_OUTSIDE,
                std::fs::File::from(std::os::fd::OwnedFd::from(inside)),
            )
            .is_empty()
    );
    let mut parent = ElfExecutor::<GuestMemory>::new(state, false);
    let mut child = parent.fork_child(2, false, false).unwrap();
    pidfd_test_close(
        &mut child,
        &pidfd_test_memory(),
        i64::from(PIDFD_TEST_OUTSIDE),
    );
    let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let (inner_sender, inner_receiver) =
        pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK);
    let (outer_sender, outer_receiver) =
        pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK);
    let inner = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    let outer = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert!(inner >= 0 && outer >= 0);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            inner,
            libc::EPOLL_CTL_ADD,
            pidfd,
            libc::EPOLLIN as u32,
            0x1110,
        ),
        0
    );
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            outer,
            libc::EPOLL_CTL_ADD,
            inner,
            libc::EPOLLIN as u32,
            0x1410,
        ),
        0
    );
    assert_eq!(
        pidfd_test_send_rights(&mut parent, &memory, inner_sender, &[inner as libc::c_int]),
        1
    );
    pidfd_test_close(&mut parent, &memory, inner);
    assert_eq!(
        pidfd_test_send_rights(
            &mut parent,
            &memory,
            outer_sender,
            &[inner_receiver as libc::c_int],
        ),
        1,
        "a socket sent in the run is admitted while the epoll is in flight"
    );
    assert_eq!(parent.take_unsupported_refusal(), None);
    pidfd_test_close(&mut parent, &memory, inner_receiver);
    assert_eq!(
        pidfd_test_send_rights(
            &mut parent,
            &memory,
            i64::from(PIDFD_TEST_OUTSIDE),
            &[outer_receiver as libc::c_int],
        ),
        negative_errno(libc::ENOSYS),
        "the outer socket, with the epoll two queues deep, stays in the run"
    );
    assert_eq!(
        parent.take_unsupported_refusal(),
        pidfd_test_socket_export_refusal()
    );
    let (result, rights, _, _) =
        pidfd_test_native_receive(outside.as_raw_fd(), RIGHTS_CONTROL_CAPACITY);
    let empty_errno = std::io::Error::last_os_error().raw_os_error();
    assert_eq!(
        (result, rights, empty_errno),
        (-1, 0, Some(libc::EAGAIN)),
        "nothing reached the receiver outside the run"
    );
    assert_eq!(epoll_rights_in_flight(&parent.state), 1);
    let (result, sockets, _) = pidfd_test_receive_rights(
        &mut parent,
        &memory,
        outer_receiver,
        0,
        RIGHTS_CONTROL_CAPACITY,
    );
    assert_eq!((result, sockets.len()), (1, 1));
    let (result, epolls, _) = pidfd_test_receive_rights(
        &mut parent,
        &memory,
        i64::from(sockets[0]),
        0,
        RIGHTS_CONTROL_CAPACITY,
    );
    assert_eq!((result, epolls.len()), (1, 1));
    assert_eq!(epoll_rights_in_flight(&parent.state), 0);
    for closing in [
        i64::from(epolls[0]),
        i64::from(sockets[0]),
        outer_receiver,
        outer_sender,
        inner_sender,
        i64::from(PIDFD_TEST_OUTSIDE),
    ] {
        pidfd_test_close(&mut parent, &memory, closing);
    }
    drop(outside);

    pidfd_test_exit(&mut parent, &mut child);
    let events = pidfd_test_epoll_wait(&mut parent, &memory, outer);
    pidfd_test_reap(&mut parent, &memory, 2);
    pidfd_test_close(&mut parent, &memory, outer);
    pidfd_test_close(&mut parent, &memory, pidfd);
    assert!(
        events.is_empty(),
        "the epoll's last owner closed in the run; the outer epoll stays quiet: {events:?}"
    );
}

/// An end of a socket pair the run made that leaves the run in the queue of
/// another socket, which a message that may leave the run carries, takes its
/// pair out of the run: every pair recorded before the export is forgotten
/// (`admit_socket_export`). So a send of an epoll over the pair's other end
/// is refused by name before any effect (`EPOLL_EXPORT_REFUSAL`), though no
/// message carried that end alone, and the receiver outside the run, which
/// holds it, gets nothing.
#[test]
fn a_socket_pair_whose_end_left_inside_another_socket_carries_no_epoll() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let mut state = test_state(&root.0);
    let (outside, inside) = std::os::unix::net::UnixStream::pair().unwrap();
    assert!(
        state
            .insert_file(
                PIDFD_TEST_OUTSIDE,
                std::fs::File::from(std::os::fd::OwnedFd::from(inside)),
            )
            .is_empty()
    );
    let mut parent = ElfExecutor::<GuestMemory>::new(state, false);
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert!(epoll >= 0);
    let (sender, receiver) =
        pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK);
    let (carrier_sender, carrier) =
        pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK);
    assert_eq!(
        pidfd_test_send_rights(
            &mut parent,
            &memory,
            carrier_sender,
            &[receiver as libc::c_int],
        ),
        1
    );
    pidfd_test_close(&mut parent, &memory, receiver);
    assert_eq!(
        pidfd_test_send_rights(
            &mut parent,
            &memory,
            i64::from(PIDFD_TEST_OUTSIDE),
            &[carrier as libc::c_int],
        ),
        1,
        "with no epoll right in flight, a socket may leave the run"
    );
    assert_eq!(parent.take_unsupported_refusal(), None);
    let native_carrier = pidfd_test_native_take_right(outside.as_raw_fd(), 0);
    let native_receiver = pidfd_test_native_take_right(native_carrier.as_raw_fd(), 0);
    assert_eq!(
        pidfd_test_send_rights(&mut parent, &memory, sender, &[epoll as libc::c_int]),
        negative_errno(libc::ENOSYS),
        "the pair's other end is held outside the run"
    );
    assert_eq!(
        parent.take_unsupported_refusal(),
        pidfd_test_epoll_export_refusal()
    );
    assert_eq!(epoll_rights_in_flight(&parent.state), 0);
    let (result, rights, _, _) =
        pidfd_test_native_receive(native_receiver.as_raw_fd(), RIGHTS_CONTROL_CAPACITY);
    let empty_errno = std::io::Error::last_os_error().raw_os_error();
    assert_eq!(
        (result, rights, empty_errno),
        (-1, 0, Some(libc::EAGAIN)),
        "nothing reached the receiver outside the run"
    );
    drop(native_receiver);
    drop(native_carrier);
    for closing in [
        epoll,
        sender,
        carrier_sender,
        carrier,
        i64::from(PIDFD_TEST_OUTSIDE),
    ] {
        pidfd_test_close(&mut parent, &memory, closing);
    }
}

/// An end of a socket pair the run made that crosses the run in a message
/// while no guest holds it gets a new identity when a guest receives it, as
/// every description that no guest holds does. Its pair's record names the
/// old identity, and a socket that a host reusing the inode number put at
/// the same host object would not match it either, so the record no longer
/// proves the pair (`sends_into_the_run`): a send of an epoll over the
/// received end is refused by name before any effect
/// (`EPOLL_EXPORT_REFUSAL`). The other end, which a guest held throughout,
/// still sends one into the run.
#[test]
fn a_socket_pair_end_received_after_no_guest_held_it_carries_no_epoll() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let mut parent = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert!(epoll >= 0);
    let (kept, crossing) =
        pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK);
    let (carrier_sender, carrier) =
        pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK);
    assert_eq!(
        pidfd_test_send_rights(
            &mut parent,
            &memory,
            carrier_sender,
            &[crossing as libc::c_int],
        ),
        1
    );
    pidfd_test_close(&mut parent, &memory, crossing);
    let (result, rights, _) =
        pidfd_test_receive_rights(&mut parent, &memory, carrier, 0, RIGHTS_CONTROL_CAPACITY);
    assert_eq!((result, rights.len()), (1, 1));
    let crossed = i64::from(rights[0]);
    assert_eq!(
        pidfd_test_send_rights(&mut parent, &memory, crossed, &[epoll as libc::c_int]),
        negative_errno(libc::ENOSYS),
        "the received end's identity is not the one its pair's record names"
    );
    assert_eq!(
        parent.take_unsupported_refusal(),
        pidfd_test_epoll_export_refusal()
    );
    assert_eq!(epoll_rights_in_flight(&parent.state), 0);
    assert_eq!(
        pidfd_test_send_rights(&mut parent, &memory, kept, &[epoll as libc::c_int]),
        1,
        "the end a guest held throughout still sends into the run"
    );
    assert_eq!(parent.take_unsupported_refusal(), None);
    let (result, rights, _) =
        pidfd_test_receive_rights(&mut parent, &memory, crossed, 0, RIGHTS_CONTROL_CAPACITY);
    assert_eq!((result, rights.len()), (1, 1));
    assert_eq!(epoll_rights_in_flight(&parent.state), 0);
    for closing in [
        i64::from(rights[0]),
        epoll,
        kept,
        crossed,
        carrier_sender,
        carrier,
    ] {
        pidfd_test_close(&mut parent, &memory, closing);
    }
}

/// A hold deferred while two peek windows are open waits for the newer one
/// as well (`PeekWindow`): opened before the epoll's last right was taken,
/// it may have got the epoll, and here its native peek did. The older
/// window's close releases nothing. The newer window's lookup then joins
/// the epoll's identity, pidfd registration and all, and the epoll ends once
/// that window and its frame are done.
#[test]
fn an_older_peek_window_closing_first_keeps_the_hold_a_newer_one_may_need() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, _target) = pidfd_test_family(&root, 2);
    let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let shadow = pidfd_test_shadow_link(&parent, pidfd);
    let (sender, receiver) =
        pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK);
    // Separate descriptor tables for the two peeks.
    let peekers = [
        parent.fork_child(3, false, false).unwrap(),
        parent.fork_child(4, false, false).unwrap(),
    ];
    let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert!(epoll >= 0);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            epoll,
            libc::EPOLL_CTL_ADD,
            pidfd,
            libc::EPOLLIN as u32,
            1,
        ),
        0
    );
    assert_eq!(
        pidfd_test_send_rights(&mut parent, &memory, sender, &[epoll as libc::c_int]),
        1
    );
    pidfd_test_close(&mut parent, &memory, epoll);
    // Two peeks begin while the epoll is in flight, the older first.
    let older_call = peekers[0].state.private_copy_gate.call_scope();
    let older = PeekWindow::open(&peekers[0].state);
    let newer_call = peekers[1].state.private_copy_gate.call_scope();
    let newer = PeekWindow::open(&peekers[1].state);
    // The newer peek's native receive gets the epoll. Scheduling seam: its
    // frame has not looked the epoll up yet.
    let peeked = pidfd_test_native_take_right(
        host_fd(
            &peekers[1].state,
            crate::elf::GuestFd(receiver as libc::c_int),
        )
        .map(crate::elf::HostFd::raw)
        .unwrap(),
        libc::MSG_PEEK,
    );
    // The parent's receive takes the last right, and its descriptor closes.
    let (result, rights, _) =
        pidfd_test_receive_rights(&mut parent, &memory, receiver, 0, RIGHTS_CONTROL_CAPACITY);
    assert_eq!((result, rights.len()), (1, 1));
    pidfd_test_close(&mut parent, &memory, i64::from(rights[0]));
    assert_eq!(epoll_rights_in_flight(&parent.state), 0);
    assert_eq!(epoll_transfer_census(&parent.state), (1, 2, 1));
    drop(older);
    older_call.end(peekers[0].state.tid).unwrap();
    assert_eq!(
        (
            epoll_transfer_census(&parent.state),
            pidfd_test_record(&parent, pidfd).epoll_registrations(),
        ),
        ((1, 1, 1), 1),
        "the older window's close keeps the hold the newer window may need"
    );
    let (identity, holds) = received_epoll(&peekers[1].state, &peeked, true)
        .unwrap()
        .unwrap();
    assert!(
        !identity.came_from_outside(),
        "the newer window's lookup joins the epoll's identity"
    );
    assert_eq!(pidfd_test_record(&parent, pidfd).epoll_registrations(), 1);
    drop((identity, holds, peeked, newer));
    newer_call.end(peekers[1].state.tid).unwrap();
    assert_eq!(
        (
            epoll_transfer_census(&parent.state),
            epoll_rights_in_flight(&parent.state),
            pidfd_test_record(&parent, pidfd).epoll_registrations(),
            pidfd_test_socket_descriptors(&shadow),
        ),
        ((0, 0, 0), 0, 0, 1)
    );
    for socket in [sender, receiver] {
        pidfd_test_close(&mut parent, &memory, socket);
    }
}

/// A socketpair sender's origin does not establish the destination of a
/// Unix datagram: sendmsg can name another socket, and connect can replace
/// its peer. In either case the possibly external epoll right must be
/// refused before reaching the native receiver. All routing uses ordinary
/// guest calls; the peer performs real native recvmsg and closes its right.
fn reviewer_dgram_pair_external_epoll_route(named_send: bool) {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let (sender, receiver) =
        pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK);
    // Abstract namespace avoids filesystem translation. TestDir's unique
    // basename keeps concurrent test instances' native addresses distinct.
    let name = format!(
        "r1410-route-{}",
        root.0.file_name().unwrap().to_string_lossy(),
    );
    // SAFETY: sockaddr_un is plain data; zero initializes the abstract prefix.
    let mut address = unsafe { std::mem::zeroed::<libc::sockaddr_un>() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    assert!(name.len() < address.sun_path.len());
    for (slot, byte) in address.sun_path[1..].iter_mut().zip(name.as_bytes()) {
        *slot = *byte as libc::c_char;
    }
    let address_len = std::mem::offset_of!(libc::sockaddr_un, sun_path) + 1 + name.len();
    // SAFETY: socket takes no pointer arguments.
    let raw = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    assert!(raw >= 0);
    // SAFETY: socket returned this new descriptor exactly once.
    let outside = unsafe { std::fs::File::from_raw_fd(raw) };
    // SAFETY: address is initialized for address_len bytes.
    assert_eq!(
        unsafe {
            libc::bind(
                outside.as_raw_fd(),
                std::ptr::from_ref(&address).cast(),
                address_len as libc::socklen_t,
            )
        },
        0
    );
    assert_eq!(
        write_struct(&ProviderMemory(&memory), PIDFD_TEST_INFO, &address),
        0
    );
    if !named_send {
        assert_eq!(
            pidfd_test_call(
                &mut parent,
                &memory,
                libc::SYS_connect,
                [sender as u64, PIDFD_TEST_INFO, address_len as u64, 0, 0, 0],
            ),
            0,
            "Linux permits replacing a datagram socketpair endpoint's peer"
        );
    }
    let inner = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    let outer = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert!(inner >= 0 && outer >= 0);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            inner,
            libc::EPOLL_CTL_ADD,
            pidfd,
            libc::EPOLLIN as u32,
            0x1110,
        ),
        0
    );
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            outer,
            libc::EPOLL_CTL_ADD,
            inner,
            libc::EPOLLIN as u32,
            0x1410,
        ),
        0
    );
    memory.write_raw(PIDFD_TEST_BYTE, b"x").unwrap();
    let control = rights_control(&[inner as libc::c_int]);
    memory.write_raw(PIDFD_TEST_CONTROL, &control).unwrap();
    pidfd_test_message(&memory, control.len());
    if named_send {
        let mut message: libc::msghdr = read_struct(&memory, PIDFD_TEST_MESSAGE);
        message.msg_name = PIDFD_TEST_INFO as usize as *mut libc::c_void;
        message.msg_namelen = address_len as libc::socklen_t;
        assert_eq!(
            write_struct(
                &ProviderMemory(&memory),
                PIDFD_TEST_MESSAGE,
                &GuestMsghdr::from(&message)
            ),
            0
        );
    }
    let sent = pidfd_test_call(
        &mut parent,
        &memory,
        libc::SYS_sendmsg,
        [
            sender as u64,
            PIDFD_TEST_MESSAGE,
            libc::MSG_DONTWAIT as u64,
            0,
            0,
            0,
        ],
    );
    let refusal = parent.take_unsupported_refusal();
    pidfd_test_close(&mut parent, &memory, inner);
    let (native_result, native_rights, _, native_flags) =
        pidfd_test_native_receive(outside.as_raw_fd(), RIGHTS_CONTROL_CAPACITY);
    let native_errno = if native_result < 0 {
        std::io::Error::last_os_error().raw_os_error()
    } else {
        None
    };
    // A violating implementation's real external File has now closed too.
    for socket in [sender, receiver] {
        pidfd_test_close(&mut parent, &memory, socket);
    }
    drop(outside);
    pidfd_test_exit(&mut parent, &mut child);
    let events = pidfd_test_epoll_wait(&mut parent, &memory, outer);
    pidfd_test_reap(&mut parent, &memory, 2);
    pidfd_test_close(&mut parent, &memory, outer);
    pidfd_test_close(&mut parent, &memory, pidfd);
    assert_eq!(
        (
            sent,
            refusal,
            native_result,
            native_rights,
            native_errno,
            native_flags & libc::MSG_CTRUNC,
            events,
        ),
        (
            negative_errno(libc::ENOSYS),
            pidfd_test_epoll_export_refusal(),
            -1,
            0,
            Some(libc::EAGAIN),
            0,
            BTreeMap::new(),
        ),
        "named_send={named_send}: the actual destination is outside the run, \
         despite the sender's socketpair origin; no export or ghost is allowed"
    );
}

#[test]
fn reviewer_dgram_pair_named_send_refuses_external_epoll() {
    reviewer_dgram_pair_external_epoll_route(true);
}

#[test]
fn reviewer_reconnected_dgram_pair_refuses_external_epoll() {
    reviewer_dgram_pair_external_epoll_route(false);
}

/// A faulting receive may overlap a successful peek of the same socket.
/// Linux applies no SO_PEEK_OFF change for the fault; it must preserve the
/// successful call's movement. The hook is a legal scheduling seam after A
/// sampled the offset and before A's native receive, not a fake consume.
#[test]
fn reviewer_faulting_receive_does_not_undo_another_processes_peek() {
    const OPTION: u64 = 0xe00;
    let mut observations = Vec::new();
    for kind in [libc::SOCK_DGRAM, libc::SOCK_SEQPACKET] {
        for number in [libc::SYS_recvfrom, libc::SYS_recvmsg] {
            let root = TestDir::new();
            let memory = pidfd_test_memory();
            let (mut parent, _child) = pidfd_test_family(&root, 2);
            let (sender, receiver) =
                pidfd_test_socket_pair(&mut parent, &memory, kind | libc::SOCK_NONBLOCK);
            for payload in [b"a", b"b"] {
                memory.write_raw(PIDFD_TEST_BYTE, payload).unwrap();
                assert_eq!(
                    pidfd_test_call(
                        &mut parent,
                        &memory,
                        libc::SYS_write,
                        [sender as u64, PIDFD_TEST_BYTE, 1, 0, 0, 0]
                    ),
                    1
                );
            }
            let zero: libc::c_int = 0;
            assert_eq!(write_struct(&ProviderMemory(&memory), OPTION, &zero), 0);
            assert_eq!(
                pidfd_test_call(
                    &mut parent,
                    &memory,
                    libc::SYS_setsockopt,
                    [
                        receiver as u64,
                        libc::SOL_SOCKET as u64,
                        libc::SO_PEEK_OFF as u64,
                        OPTION,
                        4,
                        0
                    ]
                ),
                0
            );
            let racer = std::rc::Rc::new(std::cell::RefCell::new(
                parent.fork_child(3, false, false).unwrap(),
            ));
            assert!(!Arc::ptr_eq(&parent.file_table, &racer.borrow().file_table));
            let raced = std::rc::Rc::new(std::cell::Cell::new(None));
            let hook_racer = racer.clone();
            let hook_raced = raced.clone();
            RECEIVE_BEGUN_TEST_HOOK.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    let other_memory = pidfd_test_memory();
                    let result = pidfd_test_call(
                        &mut hook_racer.borrow_mut(),
                        &other_memory,
                        libc::SYS_recvfrom,
                        [
                            receiver as u64,
                            PIDFD_TEST_BYTE,
                            1,
                            (libc::MSG_PEEK | libc::MSG_DONTWAIT) as u64,
                            0,
                            0,
                        ],
                    );
                    let mut byte = [0u8; 1];
                    other_memory.read_raw(PIDFD_TEST_BYTE, &mut byte).unwrap();
                    hook_raced.set(Some((result, byte[0])));
                }));
            });
            let faulting = pidfd_test_inaccessible_page(&memory);
            let flags = (libc::MSG_PEEK | libc::MSG_DONTWAIT) as u64;
            let args = if number == libc::SYS_recvmsg {
                pidfd_test_message(&memory, RIGHTS_CONTROL_CAPACITY);
                let iov = libc::iovec {
                    iov_base: faulting as usize as *mut libc::c_void,
                    iov_len: 1,
                };
                assert_eq!(
                    write_struct(&ProviderMemory(&memory), PIDFD_TEST_IOV, &iov),
                    0
                );
                [receiver as u64, PIDFD_TEST_MESSAGE, flags, 0, 0, 0]
            } else {
                [receiver as u64, faulting, 1, flags, 0, 0]
            };
            let faulted = pidfd_test_call(&mut parent, &memory, number, args);
            let next = pidfd_test_call(
                &mut parent,
                &memory,
                libc::SYS_recvfrom,
                [receiver as u64, PIDFD_TEST_BYTE, 1, flags, 0, 0],
            );
            let mut next_byte = [0u8; 1];
            memory.read_raw(PIDFD_TEST_BYTE, &mut next_byte).unwrap();
            // Drain both actual messages and close both processes' aliases.
            for _ in 0..2 {
                assert_eq!(
                    pidfd_test_read_socket(&mut parent, &memory, libc::SYS_recvfrom, receiver, 1),
                    1
                );
            }
            for socket in [sender, receiver] {
                pidfd_test_close(&mut parent, &memory, socket);
                pidfd_test_close(&mut racer.borrow_mut(), &pidfd_test_memory(), socket);
            }
            observations.push((kind, number, faulted, raced.get(), next, next_byte[0]));
        }
    }
    eprintln!("peek interleaving observations: {observations:?}");
    for (kind, number, faulted, raced, next, next_byte) in observations {
        assert_eq!(
            faulted,
            negative_errno(libc::EFAULT),
            "kind {kind}, syscall {number}"
        );
        assert_eq!(
            raced,
            Some((1, b'a')),
            "the other process really peeked the first byte"
        );
        assert_eq!(
            (next, next_byte),
            (1, b'b'),
            "kind {kind}, syscall {number}: A's fault must not undo B's successful peek"
        );
    }
}

/// The raw copy represents an implementation-only native reference, such as
/// an inherited descriptor, not an additional guest epoll owner. Logical E
/// closure must remove its guest-pidfd interest even while this copy survives.
#[test]
fn reviewer_last_epoll_close_removes_pidfd_interest_despite_native_epoll_copy() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let inner = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    let outer = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert!(inner >= 0 && outer >= 0);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            inner,
            libc::EPOLL_CTL_ADD,
            pidfd,
            libc::EPOLLIN as u32,
            0x1110,
        ),
        0
    );
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            outer,
            libc::EPOLL_CTL_ADD,
            inner,
            libc::EPOLLIN as u32,
            0x1410,
        ),
        0
    );
    let native_copy = parent
        .state
        .guest_file(inner as i32)
        .unwrap()
        .try_clone()
        .unwrap();
    pidfd_test_close(&mut parent, &memory, inner);
    let registrations_after_close = pidfd_test_record(&parent, pidfd).epoll_registrations();
    pidfd_test_exit(&mut parent, &mut child);
    let events = pidfd_test_epoll_wait(&mut parent, &memory, outer);
    pidfd_test_reap(&mut parent, &memory, 2);
    drop(native_copy);
    pidfd_test_close(&mut parent, &memory, outer);
    pidfd_test_close(&mut parent, &memory, pidfd);
    assert_eq!(
        (registrations_after_close, events),
        (0, BTreeMap::new()),
        "the final logical epoll close must remove its native pidfd interest, not only forget its bookkeeping"
    );
}

/// A table observer is explicitly not a guest descriptor owner. The existing
/// last-task-exit regression checks only shadow descriptor counts; this one
/// also checks kernel effects through a surviving outer epoll. FileTableState
/// slots can retain FileDescription host duplicates after exit takes files and
/// native poll bindings, so this needs no native fork or manufactured raw dup.
#[test]
fn reviewer_last_task_exit_removes_pidfd_interest_despite_table_observer() {
    let root = TestDir::new();
    let memory = pidfd_test_memory();
    let (mut parent, mut child) = pidfd_test_family(&root, 2);
    let pidfd = pidfd_test_open(&mut parent, &memory, 2, 0);
    let inner = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    let outer = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
    assert!(inner >= 0 && outer >= 0);
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            inner,
            libc::EPOLL_CTL_ADD,
            pidfd,
            libc::EPOLLIN as u32,
            0x1110,
        ),
        0
    );
    assert_eq!(
        pidfd_test_epoll_ctl(
            &mut parent,
            &memory,
            outer,
            libc::EPOLL_CTL_ADD,
            inner,
            libc::EPOLLIN as u32,
            0x1410,
        ),
        0
    );
    let mut holder = parent.fork_child(3, false, false).unwrap();
    pidfd_test_close(&mut holder, &pidfd_test_memory(), outer);
    pidfd_test_close(&mut parent, &memory, inner);
    let observer = holder.file_table.clone();
    holder.release_files_on_exit();
    let registrations_after_exit = pidfd_test_record(&parent, pidfd).epoll_registrations();
    pidfd_test_exit(&mut parent, &mut child);
    let events = pidfd_test_epoll_wait(&mut parent, &memory, outer);
    pidfd_test_reap(&mut parent, &memory, 2);
    drop(observer);
    pidfd_test_close(&mut parent, &memory, outer);
    pidfd_test_close(&mut parent, &memory, pidfd);
    assert_eq!(
        (registrations_after_exit, events),
        (0, BTreeMap::new()),
        "an observer of an exited task's table must not preserve the epoll's native pidfd interest"
    );
}

/// The writable-prefix probe is not a permission lease. A sibling can revoke
/// access after that probe and before the native receive. Linux's failed copy
/// leaves SO_PEEK_OFF unchanged; staging must not turn it into a successful
/// native peek followed by a guest EFAULT with the offset already advanced.
///
/// Adopted with two oracle changes for the terminal late-fault design
/// (`end_run_for_late_receive_fault`): the faulting call ends the run with
/// `crate::Error::LateReceiveFault` instead of answering EFAULT, and the peek
/// after it is gone, since no guest call follows a run's end to observe the
/// offset that the host's receive moved. A future implementation that holds
/// a real permission lease through the copy instead needs a real-thread
/// regression for the serialization that lease allows, not one that requires
/// the thread changing the permission to finish while the lease is held.
#[test]
fn reviewer_late_permission_loss_does_not_advance_peek_offset() {
    const OPTION: u64 = 0xe00;
    let buffer = (PIDFD_TEST_MEMORY - PAGE_SIZE as usize) as u64;
    let mut observations = Vec::new();
    for kind in [libc::SOCK_DGRAM, libc::SOCK_SEQPACKET] {
        let root = TestDir::new();
        let memory = std::rc::Rc::new(pidfd_test_memory());
        let (mut parent, _child) = pidfd_test_family(&root, 2);
        let (sender, receiver) =
            pidfd_test_socket_pair(&mut parent, &memory, kind | libc::SOCK_NONBLOCK);
        memory.write_raw(PIDFD_TEST_BYTE, b"x").unwrap();
        assert_eq!(
            pidfd_test_call(
                &mut parent,
                &memory,
                libc::SYS_write,
                [sender as u64, PIDFD_TEST_BYTE, 1, 0, 0, 0]
            ),
            1
        );
        let zero: libc::c_int = 0;
        assert_eq!(write_struct(&ProviderMemory(&memory), OPTION, &zero), 0);
        assert_eq!(
            pidfd_test_call(
                &mut parent,
                &memory,
                libc::SYS_setsockopt,
                [
                    receiver as u64,
                    libc::SOL_SOCKET as u64,
                    libc::SO_PEEK_OFF as u64,
                    OPTION,
                    4,
                    0
                ]
            ),
            0
        );
        assert_eq!(
            memory.user().user_writable_prefix(buffer, 1).unwrap(),
            1,
            "the receive starts with its entire buffer writable"
        );

        // This is a real CLONE_THREAD executor and the same GuestMemory, not
        // a fork with fabricated shared memory or direct page-state editing.
        let racer = std::rc::Rc::new(std::cell::RefCell::new(parent.thread_child(3).unwrap()));
        assert!(Arc::ptr_eq(&parent.file_table, &racer.borrow().file_table));
        let hook_count = std::rc::Rc::new(std::cell::Cell::new(0usize));
        let raced = std::rc::Rc::new(std::cell::Cell::new(None));
        let hook_memory = memory.clone();
        let hook_racer = racer.clone();
        let hook_counted = hook_count.clone();
        let hook_raced = raced.clone();
        RECEIVE_BEGUN_TEST_HOOK.with(|hook| {
            let mut hook = hook.borrow_mut();
            assert!(hook.is_none());
            *hook = Some(Box::new(move || {
                // receive_discarding_rights runs this after recvfrom has
                // probed/copied its guest buffer and immediately before the
                // native recvmsg. No other receive runs in this hook.
                hook_counted.set(hook_counted.get() + 1);
                let before = hook_memory.user().user_writable_prefix(buffer, 1).unwrap();
                let changed = pidfd_test_call(
                    &mut hook_racer.borrow_mut(),
                    &hook_memory,
                    libc::SYS_mprotect,
                    [buffer, PAGE_SIZE, libc::PROT_NONE as u64, 0, 0, 0],
                );
                let after = hook_memory
                    .user()
                    .user_accessible_prefix(buffer, 1)
                    .unwrap();
                hook_raced.set(Some((before, changed, after)));
            }));
        });
        let flags = (libc::MSG_PEEK | libc::MSG_DONTWAIT) as u64;
        // Oracle change 1: the checked call, whose failure ends the run.
        let faulted = format!(
            "{:?}",
            pidfd_test_checked_call(
                &mut parent,
                &memory,
                libc::SYS_recvfrom,
                [receiver as u64, buffer, 1, flags, 0, 0]
            )
        );
        let hook_left = RECEIVE_BEGUN_TEST_HOOK.with(|hook| hook.borrow_mut().take().is_some());
        let restored = pidfd_test_call(
            &mut racer.borrow_mut(),
            &memory,
            libc::SYS_mprotect,
            [
                buffer,
                PAGE_SIZE,
                (libc::PROT_READ | libc::PROT_WRITE) as u64,
                0,
                0,
                0,
            ],
        );
        let writable_again = memory.user().user_writable_prefix(buffer, 1).unwrap();
        // Oracle change 2: no peek follows the run's end.
        memory.write_raw(PIDFD_TEST_BYTE, b"?").unwrap();

        // Drain the actual record, without PEEK, and close the shared table's
        // two entries before checking the semantic oracle for either kind.
        let drained = pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_recvfrom,
            [
                receiver as u64,
                PIDFD_TEST_BYTE,
                1,
                libc::MSG_DONTWAIT as u64,
                0,
                0,
            ],
        );
        let mut drained_byte = [0u8; 1];
        memory.read_raw(PIDFD_TEST_BYTE, &mut drained_byte).unwrap();
        let empty = pidfd_test_call(
            &mut parent,
            &memory,
            libc::SYS_recvfrom,
            [
                receiver as u64,
                PIDFD_TEST_BYTE,
                1,
                libc::MSG_DONTWAIT as u64,
                0,
                0,
            ],
        );
        pidfd_test_close(&mut parent, &memory, sender);
        pidfd_test_close(&mut parent, &memory, receiver);
        observations.push((
            kind,
            hook_count.get(),
            hook_left,
            raced.get(),
            faulted,
            restored,
            writable_again,
            drained,
            drained_byte[0],
            empty,
        ));
    }
    eprintln!("late permission peek observations: {observations:?}");
    let ended = format!(
        "{:?}",
        Err::<i64, _>(crate::Error::LateReceiveFault {
            operation: "recvfrom",
            address: buffer,
        })
    );
    for (
        kind,
        hook_count,
        hook_left,
        raced,
        faulted,
        restored,
        writable_again,
        drained,
        drained_byte,
        empty,
    ) in observations
    {
        assert_eq!(
            hook_count, 1,
            "kind {kind}: the receive hook ran exactly once"
        );
        assert!(!hook_left, "kind {kind}: A consumed the armed receive hook");
        assert_eq!(
            raced,
            Some((1, 0, 0)),
            "kind {kind}: B changed the initially writable page via successful guest mprotect"
        );
        assert_eq!(
            faulted, ended,
            "kind {kind}: a late copy fault ends the run by name, never as EFAULT"
        );
        assert_eq!((restored, writable_again), (0, 1), "kind {kind}");
        assert_eq!(
            (drained, drained_byte),
            (1, b'x'),
            "kind {kind}: PEEK retained the record"
        );
        assert_eq!(
            empty,
            negative_errno(libc::EAGAIN),
            "kind {kind}: queue drained"
        );
    }
}

/// What a connect of guest socket `socket` to the abstract Unix address
/// `name` returns, and the typed refusal it left.
fn pidfd_test_connect(
    executor: &mut ElfExecutor,
    memory: &GuestMemory,
    socket: i64,
    name: &str,
) -> (i64, Option<reverie::UnsupportedRefusal>) {
    // SAFETY: sockaddr_un is plain data; zero starts the abstract name.
    let mut address = unsafe { std::mem::zeroed::<libc::sockaddr_un>() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    assert!(name.len() < address.sun_path.len());
    for (slot, byte) in address.sun_path[1..].iter_mut().zip(name.as_bytes()) {
        *slot = *byte as libc::c_char;
    }
    let length = std::mem::offset_of!(libc::sockaddr_un, sun_path) + 1 + name.len();
    assert_eq!(
        write_struct(&ProviderMemory(memory), PIDFD_TEST_INFO, &address),
        0
    );
    let result = pidfd_test_call(
        executor,
        memory,
        libc::SYS_connect,
        [socket as u64, PIDFD_TEST_INFO, length as u64, 0, 0, 0],
    );
    (result, executor.take_unsupported_refusal())
}

/// A connect of an end of a datagram socket pair, by any alias of it, while a
/// send from it that relies on the pair's route is in progress, is refused by
/// name before any effect (`forget_pair_before_connect`, `CONNECT_REFUSAL`):
/// the send was admitted as one into the run, and a new peer could take its
/// message out of the run. The send relies on the route from its check until
/// its host send ends (`RouteReliance`), whether its message carries an epoll
/// set or only a Unix socket. Here another process connects the end at the
/// send's seam, to an address that names nothing. Once the send has ended,
/// its message is the peer's, and the same connect runs, fails, and still
/// forgets the pair: a later send of an epoll from that end may leave the run,
/// and is refused.
#[test]
fn a_connect_while_a_send_relies_on_its_pair_is_refused_before_any_effect() {
    for carries_epoll in [true, false] {
        let case = format!("carries an epoll {carries_epoll}");
        let root = TestDir::new();
        let memory = pidfd_test_memory();
        let (mut parent, _child) = pidfd_test_family(&root, 2);
        let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
        let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
        assert_eq!(
            pidfd_test_epoll_ctl(
                &mut parent,
                &memory,
                epoll,
                libc::EPOLL_CTL_ADD,
                fd,
                libc::EPOLLIN as u32,
                1,
            ),
            0
        );
        let (sender, receiver) =
            pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK);
        let (carried, carried_peer) =
            pidfd_test_socket_pair(&mut parent, &memory, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK);
        let racer = std::rc::Rc::new(std::cell::RefCell::new(
            parent.fork_child(3, false, false).unwrap(),
        ));
        let name = format!(
            "r1410-connect-{}",
            root.0.file_name().unwrap().to_string_lossy()
        );
        let connected = std::rc::Rc::new(std::cell::RefCell::new(None));
        let hook_racer = racer.clone();
        let hook_connected = connected.clone();
        let hook_name = name.clone();
        SEND_BEGUN_TEST_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                let other_memory = pidfd_test_memory();
                *hook_connected.borrow_mut() = Some(pidfd_test_connect(
                    &mut hook_racer.borrow_mut(),
                    &other_memory,
                    sender,
                    &hook_name,
                ));
            }));
        });
        let right = if carries_epoll { epoll } else { carried };
        assert_eq!(
            pidfd_test_send_rights(&mut parent, &memory, sender, &[right as libc::c_int]),
            1,
            "{case}: the send runs"
        );
        assert!(
            SEND_BEGUN_TEST_HOOK.with(|hook| hook.borrow_mut().take().is_none()),
            "{case}: the send reached its seam"
        );
        assert_eq!(
            connected.borrow_mut().take(),
            Some((negative_errno(libc::ENOSYS), pidfd_test_connect_refusal())),
            "{case}: the connect meanwhile was refused by name"
        );
        // The message reached the pair's other end, in the run.
        let (result, rights, _) =
            pidfd_test_receive_rights(&mut parent, &memory, receiver, 0, RIGHTS_CONTROL_CAPACITY);
        assert_eq!((result, rights.len()), (1, 1), "{case}");
        pidfd_test_close(&mut parent, &memory, i64::from(rights[0]));
        // With the send over, the connect runs, and fails: nothing has the
        // name.
        let other_memory = pidfd_test_memory();
        assert_eq!(
            pidfd_test_connect(&mut racer.borrow_mut(), &other_memory, sender, &name),
            (negative_errno(libc::ECONNREFUSED), None),
            "{case}"
        );
        assert_eq!(
            pidfd_test_send_rights(&mut parent, &memory, sender, &[epoll as libc::c_int]),
            negative_errno(libc::ENOSYS),
            "{case}: the failed connect forgot the pair"
        );
        assert_eq!(
            parent.take_unsupported_refusal(),
            pidfd_test_epoll_export_refusal(),
            "{case}"
        );
        for closing in [epoll, sender, receiver, carried, carried_peer] {
            pidfd_test_close(&mut parent, &memory, closing);
            pidfd_test_close(&mut racer.borrow_mut(), &other_memory, closing);
        }
    }
}

/// A connect of an end of a stream or seqpacket socket pair, which cannot give
/// it a new peer (`unix_stream_connect`: the ends stay connected to each
/// other; here it fails for a name that names nothing, before it would find
/// the socket connected), leaves the pair recorded
/// (`forget_pair_before_connect`): an epoll set sent from that end still goes
/// into the run.
#[test]
fn a_refused_connect_of_a_stream_or_seqpacket_pair_end_keeps_its_pair() {
    for kind in [libc::SOCK_STREAM, libc::SOCK_SEQPACKET] {
        let case = format!("kind {kind}");
        let root = TestDir::new();
        let memory = pidfd_test_memory();
        let (mut parent, _child) = pidfd_test_family(&root, 2);
        let fd = pidfd_test_open(&mut parent, &memory, 2, 0);
        let epoll = pidfd_test_call(&mut parent, &memory, libc::SYS_epoll_create1, [0; 6]);
        assert_eq!(
            pidfd_test_epoll_ctl(
                &mut parent,
                &memory,
                epoll,
                libc::EPOLL_CTL_ADD,
                fd,
                libc::EPOLLIN as u32,
                1,
            ),
            0
        );
        let (sender, receiver) =
            pidfd_test_socket_pair(&mut parent, &memory, kind | libc::SOCK_NONBLOCK);
        let name = format!(
            "r1410-connected-{}",
            root.0.file_name().unwrap().to_string_lossy()
        );
        assert_eq!(
            pidfd_test_connect(&mut parent, &memory, sender, &name),
            (negative_errno(libc::ECONNREFUSED), None),
            "{case}"
        );
        assert_eq!(
            pidfd_test_send_rights(&mut parent, &memory, sender, &[epoll as libc::c_int]),
            1,
            "{case}: the pair is still recorded"
        );
        let (result, rights, _) =
            pidfd_test_receive_rights(&mut parent, &memory, receiver, 0, RIGHTS_CONTROL_CAPACITY);
        assert_eq!((result, rights.len()), (1, 1), "{case}");
        for closing in [i64::from(rights[0]), epoll, sender, receiver] {
            pidfd_test_close(&mut parent, &memory, closing);
        }
    }
}
