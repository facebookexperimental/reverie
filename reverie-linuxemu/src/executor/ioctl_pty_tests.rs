/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

// Included in executor::tests. A guest pty is a real host pty behind the
// guest descriptor, so these tests open one on the host and then make every
// guest-visible step through the checked dispatcher. The fork test comes
// first deliberately: forwarding the ioctls is easy, and the question that
// could have sunk the design was whether a fork child shares the same open
// file description or gets a lookalike with its own queue.

fn pty_call(
    executor: &mut ElfExecutor,
    memory: &mut GuestMemory,
    number: libc::c_long,
    args: [u64; 6],
) -> i64 {
    executor.execute(&SyscallRequest::new(number as u64, args), memory)
}

fn pty_ioctl(
    executor: &mut ElfExecutor,
    memory: &mut GuestMemory,
    fd: i64,
    cmd: u64,
    arg: u64,
) -> i64 {
    pty_call(
        executor,
        memory,
        libc::SYS_ioctl,
        [fd as u64, cmd, arg, 0, 0, 0],
    )
}

/// A state holding a fresh, still-locked pty master at guest fd 3, as a
/// guest O_RDWR open of `/dev/ptmx` leaves it. Add other descriptors to it
/// before building the executor, whose table then owns the list.
fn pty_master_state(root: &TestDir) -> LoadedStaticElf {
    let mut state = test_state(&root.0);
    let (pty, file) = crate::r#unsafe::HostPty::open_ptmx(libc::O_RDWR as u64).unwrap();
    state.insert_file(3, file);
    state

        .set_host_pty(3, Some(std::sync::Arc::new(pty)))

        .expect("a pty is set on a descriptor the call just installed");
    state
}

fn pty_master_executor(root: &TestDir) -> ElfExecutor {
    ElfExecutor::<GuestMemory>::new(pty_master_state(root), false)
}

/// Unlock the master and take its peer through the dispatcher.
fn pty_peer(executor: &mut ElfExecutor, memory: &mut GuestMemory) -> i64 {
    memory.write(0x100, &0i32.to_ne_bytes()).unwrap();
    assert_eq!(pty_ioctl(executor, memory, 3, TIOCSPTLCK, 0x100), 0);
    let peer = pty_ioctl(
        executor,
        memory,
        3,
        libc::TIOCGPTPEER,
        (libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) as u64,
    );
    assert_eq!(peer, 4, "the lowest free guest descriptor");
    peer
}

fn pty_write(executor: &mut ElfExecutor, memory: &mut GuestMemory, fd: i64, bytes: &[u8]) -> i64 {
    memory.write(0x200, bytes).unwrap();
    pty_call(
        executor,
        memory,
        libc::SYS_write,
        [fd as u64, 0x200, bytes.len() as u64, 0, 0, 0],
    )
}

fn pty_read(executor: &mut ElfExecutor, memory: &mut GuestMemory, fd: i64) -> (i64, [u8; 16]) {
    memory.write(0x300, &[0; 16]).unwrap();
    let got = pty_call(
        executor,
        memory,
        libc::SYS_read,
        [fd as u64, 0x300, 16, 0, 0, 0],
    );
    let mut bytes = [0; 16];
    memory.read(0x300, &mut bytes).unwrap();
    (got, bytes)
}

/// Linux's fork copies descriptors, not descriptions. One queue serves both
/// processes, so a byte the child reads is gone for the parent; status flags
/// and termios are the description's and the terminal's, so each side sees
/// the other's change; and closing the parent's master doesn't hang the pair
/// up while the child still holds it. A modelled or reopened description
/// fails at least one of those.
#[test]
fn a_fork_child_shares_the_pty_description_and_queue() {
    let root = TestDir::new();
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut child_memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut parent = pty_master_executor(&root);
    let peer = pty_peer(&mut parent, &mut memory);
    // Nonblocking before the fork, so no read here can wait on the host.
    for fd in [3, peer] {
        let flags = pty_call(
            &mut parent,
            &mut memory,
            libc::SYS_fcntl,
            [fd as u64, libc::F_GETFL as u64, 0, 0, 0, 0],
        );
        assert_eq!(
            pty_call(
                &mut parent,
                &mut memory,
                libc::SYS_fcntl,
                [
                    fd as u64,
                    libc::F_SETFL as u64,
                    (flags | i64::from(libc::O_NONBLOCK)) as u64,
                    0,
                    0,
                    0
                ]
            ),
            0
        );
    }
    let mut child = parent.fork_child(3, false, false).unwrap();

    // One queue: the child takes the line, so the parent finds nothing.
    assert_eq!(pty_write(&mut parent, &mut memory, 3, b"x\n"), 2);
    let (got, bytes) = pty_read(&mut child, &mut child_memory, peer);
    assert_eq!((got, &bytes[..2]), (2, b"x\n".as_slice()));
    assert_eq!(
        pty_read(&mut parent, &mut memory, peer).0,
        negative_errno(libc::EAGAIN)
    );

    // Description flags: the parent clears O_NONBLOCK on the master and the
    // child reads the change back, then the parent restores it.
    let flags = pty_call(
        &mut parent,
        &mut memory,
        libc::SYS_fcntl,
        [3, libc::F_GETFL as u64, 0, 0, 0, 0],
    );
    assert_eq!(
        pty_call(
            &mut parent,
            &mut memory,
            libc::SYS_fcntl,
            [
                3,
                libc::F_SETFL as u64,
                (flags & !i64::from(libc::O_NONBLOCK)) as u64,
                0,
                0,
                0
            ]
        ),
        0
    );
    let seen = pty_call(
        &mut child,
        &mut child_memory,
        libc::SYS_fcntl,
        [3, libc::F_GETFL as u64, 0, 0, 0, 0],
    );
    assert_eq!(
        seen & i64::from(libc::O_NONBLOCK),
        0,
        "child flags {seen:#x}"
    );
    assert_eq!(
        pty_call(
            &mut parent,
            &mut memory,
            libc::SYS_fcntl,
            [3, libc::F_SETFL as u64, flags as u64, 0, 0, 0]
        ),
        0
    );

    // Cloexec stays per descriptor even though the description is shared.
    assert_eq!(
        pty_call(
            &mut child,
            &mut child_memory,
            libc::SYS_fcntl,
            [peer as u64, libc::F_GETFD as u64, 0, 0, 0, 0]
        ),
        i64::from(libc::FD_CLOEXEC)
    );

    // Toggling one side doesn't move the other, which inherited state can't prove.
    assert_eq!(
        pty_call(
            &mut child,
            &mut child_memory,
            libc::SYS_fcntl,
            [peer as u64, libc::F_SETFD as u64, 0, 0, 0, 0]
        ),
        0
    );
    assert_eq!(
        pty_call(
            &mut child,
            &mut child_memory,
            libc::SYS_fcntl,
            [peer as u64, libc::F_GETFD as u64, 0, 0, 0, 0]
        ),
        0
    );
    assert_eq!(
        pty_call(
            &mut parent,
            &mut memory,
            libc::SYS_fcntl,
            [peer as u64, libc::F_GETFD as u64, 0, 0, 0, 0]
        ),
        i64::from(libc::FD_CLOEXEC)
    );

    // Termios belongs to the terminal: the child makes it raw and the parent sees it.
    assert_eq!(
        pty_ioctl(&mut child, &mut child_memory, peer, libc::TCGETS, 0x100),
        0
    );
    let mut termios = [0u8; KERNEL_TERMIOS_SIZE];
    child_memory.read(0x100, &mut termios).unwrap();
    termios[12..16].copy_from_slice(&0u32.to_ne_bytes());
    child_memory.write(0x100, &termios).unwrap();
    assert_eq!(
        pty_ioctl(&mut child, &mut child_memory, peer, libc::TCSETS, 0x100),
        0
    );
    assert_eq!(
        pty_ioctl(&mut parent, &mut memory, peer, libc::TCGETS, 0x100),
        0
    );
    let mut seen = [0u8; KERNEL_TERMIOS_SIZE];
    memory.read(0x100, &mut seen).unwrap();
    assert_eq!(
        u32::from_ne_bytes(seen[12..16].try_into().unwrap()) & libc::ICANON,
        0
    );

    // The last master drives hangup, not the first close.
    assert_eq!(
        pty_call(
            &mut parent,
            &mut memory,
            libc::SYS_close,
            [3, 0, 0, 0, 0, 0]
        ),
        0
    );
    assert_eq!(pty_write(&mut child, &mut child_memory, 3, b"y\n"), 2);
    let (got, bytes) = pty_read(&mut child, &mut child_memory, peer);
    assert_eq!((got, &bytes[..2]), (2, b"y\n".as_slice()));
}

#[test]
fn pty_ioctls_form_and_serve_the_pair() {
    let root = TestDir::new();
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut executor = pty_master_executor(&root);

    // The number is the kernel's, read back from a second query rather than
    // assumed: a unit test runs in whatever devpts the host gives it.
    assert_eq!(
        pty_ioctl(&mut executor, &mut memory, 3, libc::TIOCGPTN, 0x100),
        0
    );
    let first: u32 = read_struct(&memory, 0x100);
    assert_eq!(
        pty_ioctl(&mut executor, &mut memory, 3, libc::TIOCGPTN, 0x104),
        0
    );
    assert_eq!(read_struct::<u32>(&memory, 0x104), first);

    let peer = pty_peer(&mut executor, &mut memory);
    // The peer is the slave Linux names, and its flags are the ones asked for.
    assert_eq!(
        pty_call(
            &mut executor,
            &mut memory,
            libc::SYS_fstat,
            [peer as u64, 0x400, 0, 0, 0, 0]
        ),
        0
    );
    let stat: libc::stat = read_struct(&memory, 0x400);
    assert_eq!(
        (libc::major(stat.st_rdev), libc::minor(stat.st_rdev)),
        (136, first)
    );
    assert_eq!(
        pty_call(
            &mut executor,
            &mut memory,
            libc::SYS_fcntl,
            [peer as u64, libc::F_GETFD as u64, 0, 0, 0, 0]
        ),
        i64::from(libc::FD_CLOEXEC)
    );
    let status = pty_call(
        &mut executor,
        &mut memory,
        libc::SYS_fcntl,
        [peer as u64, libc::F_GETFL as u64, 0, 0, 0, 0],
    );
    assert_eq!(status & i64::from(libc::O_ACCMODE), i64::from(libc::O_RDWR));

    // Raw termios through TCSETS, read back through TCGETS.
    assert_eq!(
        pty_ioctl(&mut executor, &mut memory, peer, libc::TCGETS, 0x100),
        0
    );
    let mut termios = [0u8; KERNEL_TERMIOS_SIZE];
    memory.read(0x100, &mut termios).unwrap();
    termios[12..16].copy_from_slice(&0u32.to_ne_bytes()); // c_lflag: no ICANON/ECHO
    termios[17 + libc::VMIN] = 1;
    termios[17 + libc::VTIME] = 0;
    memory.write(0x100, &termios).unwrap();
    assert_eq!(
        pty_ioctl(&mut executor, &mut memory, peer, libc::TCSETS, 0x100),
        0
    );
    assert_eq!(
        pty_ioctl(&mut executor, &mut memory, peer, libc::TCGETS, 0x140),
        0
    );
    let mut back = [0u8; KERNEL_TERMIOS_SIZE];
    memory.read(0x140, &mut back).unwrap();
    assert_eq!(
        u32::from_ne_bytes(back[12..16].try_into().unwrap()) & libc::ICANON,
        0
    );

    // Packet mode and its query land together: Detcore reads a failed packet
    // query as not-packet, so serving one without the other would lie.
    assert_eq!(pty_ioctl(&mut executor, &mut memory, 3, TIOCGPKT, 0x100), 0);
    assert_eq!(read_struct::<i32>(&memory, 0x100), 0);
    memory.write(0x100, &1i32.to_ne_bytes()).unwrap();
    assert_eq!(
        pty_ioctl(&mut executor, &mut memory, 3, libc::TIOCPKT, 0x100),
        0
    );
    assert_eq!(pty_ioctl(&mut executor, &mut memory, 3, TIOCGPKT, 0x104), 0);
    assert_eq!(read_struct::<i32>(&memory, 0x104), 1);
    memory.write(0x100, &0i32.to_ne_bytes()).unwrap();
    assert_eq!(
        pty_ioctl(&mut executor, &mut memory, 3, libc::TIOCPKT, 0x100),
        0
    );

    // A peer spelled with high command bits is the same peer, and the slave
    // itself isn't a master.
    let high = pty_ioctl(
        &mut executor,
        &mut memory,
        3,
        (1u64 << 32) | libc::TIOCGPTPEER,
        (libc::O_RDWR | libc::O_NOCTTY) as u64,
    );
    assert!(high > peer, "high-bit peer {high}");
    assert_eq!(
        pty_ioctl(
            &mut executor,
            &mut memory,
            peer,
            libc::TIOCGPTPEER,
            (libc::O_RDWR | libc::O_NOCTTY) as u64
        ),
        negative_errno(libc::EIO)
    );

    // Window size round-trips, and FIONREAD counts what's queued.
    let mut winsize = [0u8; 8];
    winsize[..2].copy_from_slice(&24u16.to_ne_bytes());
    winsize[2..4].copy_from_slice(&80u16.to_ne_bytes());
    memory.write(0x100, &winsize).unwrap();
    assert_eq!(
        pty_ioctl(&mut executor, &mut memory, peer, libc::TIOCSWINSZ, 0x100),
        0
    );
    assert_eq!(
        pty_ioctl(&mut executor, &mut memory, peer, libc::TIOCGWINSZ, 0x120),
        0
    );
    assert_eq!(read_struct::<[u16; 4]>(&memory, 0x120)[1], 80);

    // FIONREAD counts what's queued for the slave, then a read takes it.
    assert_eq!(pty_write(&mut executor, &mut memory, 3, b"abc"), 3);
    // The host line discipline may queue asynchronously. Poll through the
    // guest interface with a bounded timeout before asking how much is ready.
    let mut pollfd = [0u8; 8];
    pollfd[..4].copy_from_slice(&(peer as i32).to_ne_bytes());
    pollfd[4..6].copy_from_slice(&libc::POLLIN.to_ne_bytes());
    memory.write(0x180, &pollfd).unwrap();
    assert_eq!(pty_call(&mut executor, &mut memory, libc::SYS_poll, [0x180, 1, 5000, 0, 0, 0]), 1);
    assert_eq!(
        pty_ioctl(&mut executor, &mut memory, peer, libc::FIONREAD, 0x100),
        0
    );
    assert_eq!(read_struct::<i32>(&memory, 0x100), 3);
    let (got, bytes) = pty_read(&mut executor, &mut memory, peer);
    assert_eq!((got, &bytes[..3]), (3, b"abc".as_slice()));

    // TCSETS2 round-trips the whole termios2 the query wrote.
    assert_eq!(
        pty_ioctl(&mut executor, &mut memory, peer, TCGETS2, 0x100),
        0
    );
    let mut termios2 = [0u8; 44];
    memory.read(0x100, &mut termios2).unwrap();
    // Turn canonical mode back on, so a no-op success can't pass.
    let lflag = u32::from_ne_bytes(termios2[12..16].try_into().unwrap()) | libc::ICANON;
    termios2[12..16].copy_from_slice(&lflag.to_ne_bytes());
    memory.write(0x100, &termios2).unwrap();
    assert_eq!(
        pty_ioctl(&mut executor, &mut memory, peer, TCSETS2, 0x100),
        0
    );
    assert_eq!(
        pty_ioctl(&mut executor, &mut memory, peer, TCGETS2, 0x140),
        0
    );
    let mut back2 = [0u8; 44];
    memory.read(0x140, &mut back2).unwrap();
    assert_eq!(back2, termios2);

    // Closing a peer frees its number, and the next peer reuses exactly it,
    // with the nonblocking mode it asked for on the description.
    assert_eq!(
        pty_call(
            &mut executor,
            &mut memory,
            libc::SYS_close,
            [high as u64, 0, 0, 0, 0, 0]
        ),
        0
    );
    let again = pty_ioctl(
        &mut executor,
        &mut memory,
        3,
        libc::TIOCGPTPEER,
        (libc::O_RDWR | libc::O_NOCTTY | libc::O_NONBLOCK) as u64,
    );
    assert_eq!(again, high);
    let status = pty_call(
        &mut executor,
        &mut memory,
        libc::SYS_fcntl,
        [again as u64, libc::F_GETFL as u64, 0, 0, 0, 0],
    );
    assert_ne!(status & i64::from(libc::O_NONBLOCK), 0);

    // A slave with a bad lock buffer hears the master check, not the fault.
    assert_eq!(
        pty_ioctl(&mut executor, &mut memory, peer, TIOCSPTLCK, 0x7fff_0000),
        negative_errno(libc::EIO)
    );
}

#[test]
fn controlling_terminal_forms_are_refused_by_name() {
    let root = TestDir::new();
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut executor = pty_master_executor(&root);
    let peer = pty_peer(&mut executor, &mut memory);

    // Each of these would make a host terminal controlling for the
    // supervisor, or name its foreground group. ENOSYS plus the typed
    // refusal, and nothing forwarded.
    for (fd, cmd, arg) in [
        (peer, libc::TIOCSCTTY, 0),
        (peer, libc::TIOCNOTTY, 0),
        (3, libc::TIOCGPTPEER, libc::O_RDWR as u64),
    ] {
        assert_eq!(
            pty_ioctl(&mut executor, &mut memory, fd, cmd, arg),
            negative_errno(libc::ENOSYS),
            "{cmd:#x}"
        );
        let refusal = executor.take_unsupported_refusal().expect("typed refusal");
        assert_eq!(refusal.operation, reverie::UnsupportedOperation::Terminal);
    }
    memory.write(0x100, &1i32.to_ne_bytes()).unwrap();
    assert_eq!(
        pty_ioctl(&mut executor, &mut memory, peer, libc::TIOCSPGRP, 0x100),
        negative_errno(libc::ENOSYS)
    );
    assert!(executor.take_unsupported_refusal().is_some());

    // The refused peer opened nothing: the next descriptor is still free.
    let next = pty_ioctl(
        &mut executor,
        &mut memory,
        3,
        libc::TIOCGPTPEER,
        (libc::O_RDWR | libc::O_NOCTTY) as u64,
    );
    assert_eq!(next, peer + 1);

    // A descriptor that isn't a terminal keeps the kernel's own errno and
    // carries no refusal, so the name doesn't cover Linux's answers.
    let state_root = TestDir::new();
    let mut plain_state = test_state(&state_root.0);
    plain_state
        .files
        .insert(3, std::fs::File::open("/dev/null").unwrap());
    let mut plain = ElfExecutor::<GuestMemory>::new(plain_state, false);
    assert_eq!(
        pty_ioctl(&mut plain, &mut memory, 3, libc::TIOCSCTTY, 0),
        negative_errno(libc::ENOTTY)
    );
    assert_eq!(
        pty_ioctl(&mut plain, &mut memory, 3, libc::TCSETSW, 0x100),
        negative_errno(libc::ENOTTY)
    );
    assert_eq!(plain.take_unsupported_refusal(), None);
}

#[test]
fn opening_a_terminal_without_noctty_is_refused_by_path_and_link() {
    let root = TestDir::new();
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut executor = pty_master_executor(&root);
    let peer = pty_peer(&mut executor, &mut memory);
    assert_eq!(
        pty_ioctl(&mut executor, &mut memory, 3, libc::TIOCGPTN, 0x100),
        0
    );
    let number: u32 = read_struct(&memory, 0x100);
    for path in [
        format!("/dev/pts/{number}\0"),
        format!("/proc/self/fd/{peer}\0"),
    ] {
        memory.write(0x500, &[0; 64]).unwrap();
        memory.write(0x500, path.as_bytes()).unwrap();
        let refused = pty_call(
            &mut executor,
            &mut memory,
            libc::SYS_openat,
            [libc::AT_FDCWD as u64, 0x500, libc::O_RDWR as u64, 0, 0, 0],
        );
        assert_eq!(refused, negative_errno(libc::ENOSYS), "{path}");
        assert_eq!(
            executor
                .take_unsupported_refusal()
                .expect("typed")
                .operation,
            reverie::UnsupportedOperation::Terminal
        );
        // With O_NOCTTY the same spelling opens, and O_PATH was never refused.
        let opened = pty_call(
            &mut executor,
            &mut memory,
            libc::SYS_openat,
            [
                libc::AT_FDCWD as u64,
                0x500,
                (libc::O_RDWR | libc::O_NOCTTY) as u64,
                0,
                0,
                0,
            ],
        );
        assert!(opened > peer, "{path}: {opened}");
        assert_eq!(
            pty_call(
                &mut executor,
                &mut memory,
                libc::SYS_close,
                [opened as u64, 0, 0, 0, 0, 0]
            ),
            0
        );
        let path_only = pty_call(
            &mut executor,
            &mut memory,
            libc::SYS_openat,
            [libc::AT_FDCWD as u64, 0x500, libc::O_PATH as u64, 0, 0, 0],
        );
        assert!(path_only > peer, "{path} O_PATH: {path_only}");
        assert_eq!(
            pty_call(
                &mut executor,
                &mut memory,
                libc::SYS_close,
                [path_only as u64, 0, 0, 0, 0, 0]
            ),
            0
        );
    }
}

/// The case runs alone in a child through `pidfd_test_run_isolated`, the
/// helper the descriptor cases already share, because closing the master is
/// only a last close where no fork beside the case holds the host
/// descriptor.
#[test]
fn drain_forms_are_named_and_a_hung_up_pty_keeps_its_errno() {
    if pidfd_test_run_isolated("drain_forms_are_named_and_a_hung_up_pty_keeps_its_errno") {
        return;
    }
    let root = TestDir::new();
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut executor = pty_master_executor(&root);
    let peer = pty_peer(&mut executor, &mut memory);
    for cmd in [
        libc::TCSETSW,
        libc::TCSETSF,
        TCSETSW2,
        TCSETSF2,
        libc::TCSBRK,
        libc::TCSBRKP,
    ] {
        assert_eq!(
            pty_ioctl(&mut executor, &mut memory, peer, cmd, 0x100),
            negative_errno(libc::ENOSYS),
            "{cmd:#x}"
        );
        assert_eq!(
            executor
                .take_unsupported_refusal()
                .expect("typed")
                .operation,
            reverie::UnsupportedOperation::Terminal
        );
    }
    // Close the last master: Linux hangs up the slave, whose TCGETS then
    // fails EIO, and FIONREAD must carry that answer rather than claim the
    // terminal isn't one.
    assert_eq!(
        pty_call(
            &mut executor,
            &mut memory,
            libc::SYS_close,
            [3, 0, 0, 0, 0, 0]
        ),
        0
    );
    assert_eq!(
        pty_ioctl(&mut executor, &mut memory, peer, libc::TCGETS, 0x100),
        negative_errno(libc::EIO)
    );
    assert_eq!(
        pty_ioctl(&mut executor, &mut memory, peer, libc::FIONREAD, 0x100),
        negative_errno(libc::EIO)
    );
}

fn assert_host_fd_absent_after_exec(executor: &ElfExecutor, guest: i64) {
    let host = executor
        .state
        .files
        .get(&(guest as libc::c_int))
        .unwrap()
        .as_raw_fd();
    let status = std::process::Command::new("/bin/sh")
        .args(["-c", &format!("test ! -e /proc/self/fd/{host}")])
        .status()
        .unwrap();
    assert!(status.success(), "host pty {host} survived exec");
}

/// Without host O_CLOEXEC in host_pty_peer, this peer survives the exec.
#[test]
fn a_pty_peer_does_not_survive_a_supervisor_exec() {
    let root = TestDir::new();
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut executor = pty_master_executor(&root);
    memory.write(0x100, &0i32.to_ne_bytes()).unwrap();
    assert_eq!(
        pty_ioctl(&mut executor, &mut memory, 3, TIOCSPTLCK, 0x100),
        0
    );
    let peer = pty_ioctl(
        &mut executor,
        &mut memory,
        3,
        libc::TIOCGPTPEER,
        (libc::O_RDWR | libc::O_NOCTTY) as u64,
    );
    assert_eq!(
        pty_call(
            &mut executor,
            &mut memory,
            libc::SYS_fcntl,
            [peer as u64, libc::F_GETFD as u64, 0, 0, 0, 0]
        ),
        0
    );
    assert_host_fd_absent_after_exec(&executor, peer);
}

/// Without host O_CLOEXEC in the path open, this slave survives the exec.
#[test]
fn a_path_opened_pty_does_not_survive_a_supervisor_exec() {
    let root = TestDir::new();
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut executor = pty_master_executor(&root);
    assert_eq!(
        pty_ioctl(&mut executor, &mut memory, 3, libc::TIOCGPTN, 0x100),
        0
    );
    let number: u32 = read_struct(&memory, 0x100);
    memory
        .write(0x500, format!("/dev/pts/{number}\0").as_bytes())
        .unwrap();
    // Unlock first, as a guest would before naming the slave.
    memory.write(0x100, &0i32.to_ne_bytes()).unwrap();
    assert_eq!(
        pty_ioctl(&mut executor, &mut memory, 3, TIOCSPTLCK, 0x100),
        0
    );
    let opened = pty_call(
        &mut executor,
        &mut memory,
        libc::SYS_openat,
        [
            libc::AT_FDCWD as u64,
            0x500,
            (libc::O_RDWR | libc::O_NOCTTY) as u64,
            0,
            0,
            0,
        ],
    );
    assert!(opened > 3);
    assert_eq!(
        pty_call(
            &mut executor,
            &mut memory,
            libc::SYS_fcntl,
            [opened as u64, libc::F_GETFD as u64, 0, 0, 0, 0]
        ),
        0
    );
    assert_host_fd_absent_after_exec(&executor, opened);
}

/// Opens `/dev/tty` by path, with and without O_NOCTTY, and through a
/// `/proc/self/fd` link, in a session that has a controlling terminal or has
/// none. Runs only as the one test of an isolated child, since `setsid`
/// changes the whole process.
fn assert_dev_tty_opens(controlling: bool, standalone: bool) {
    // SAFETY: setsid takes no arguments.
    let session = unsafe { libc::setsid() };
    assert!(session >= 0, "setsid: {}", std::io::Error::last_os_error());
    let (pty, master) = crate::r#unsafe::HostPty::open_ptmx(libc::O_RDWR as u64).unwrap();
    assert_eq!(
        pty.set(&master, crate::r#unsafe::TIOCSPTLCK, &mut [0u8; 4]),
        Some(0)
    );
    let (_, slave) = pty
        .peer(&master, (libc::O_RDWR | libc::O_NOCTTY) as u64)
        .unwrap();
    // Closing the master would hang up the terminal and send this session
    // leader SIGHUP, so it stays open until the process exits.
    std::mem::forget(master);
    if controlling {
        // SAFETY: slave is live, and TIOCSCTTY takes an integer.
        let taken = unsafe { libc::ioctl(slave.as_raw_fd(), libc::TIOCSCTTY, 0) };
        assert_eq!(taken, 0, "TIOCSCTTY: {}", std::io::Error::last_os_error());
    }

    let root = TestDir::new();
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut executor = if standalone {
        ElfExecutor::new(standalone_status(&root).0, false)
    } else {
        pty_master_executor(&root)
    };
    let mut open = |path: &str, flags: libc::c_int| {
        memory.write(0x500, &[0; 64]).unwrap();
        memory.write(0x500, path.as_bytes()).unwrap();
        let result = pty_call(
            &mut executor,
            &mut memory,
            libc::SYS_openat,
            [libc::AT_FDCWD as u64, 0x500, flags as u64, 0, 0, 0],
        );
        let refused = executor.take_unsupported_refusal().map(|r| r.operation);
        (result, refused)
    };
    let (path_only, refused) = open("/dev/tty", libc::O_PATH);
    assert!(path_only >= 0, "O_PATH open: {path_only}");
    assert_eq!(refused, None);
    // A standalone guest never inherits the supervisor's terminal, so
    // it gets ENXIO even where this session really has one. Without a
    // controlling terminal the host would answer ENXIO by itself, and
    // the case wouldn't test the standalone rule at all.
    let expected = if controlling && !standalone {
        (
            negative_errno(libc::ENOSYS),
            Some(reverie::UnsupportedOperation::Terminal),
        )
    } else {
        (negative_errno(libc::ENXIO), None)
    };
    let link = format!("/proc/self/fd/{path_only}");
    for (path, flags) in [
        ("/dev/tty", libc::O_RDWR),
        ("/dev/tty", libc::O_RDWR | libc::O_NOCTTY),
        (link.as_str(), libc::O_RDWR),
    ] {
        assert_eq!(open(path, flags), expected, "{path} {flags:#x}");
    }
}

/// With no controlling terminal the kernel's ENXIO reaches the guest, and no
/// refusal is recorded.
#[test]
fn dev_tty_without_a_controlling_terminal_is_enxio() {
    const TEST: &str = "dev_tty_without_a_controlling_terminal_is_enxio";
    if host_resources_is_child(TEST) {
        assert_dev_tty_opens(false, false);
    } else {
        host_resources_run_isolated(TEST);
    }
}

/// A controlling terminal the run inherited is still refused by name.
#[test]
fn dev_tty_with_an_inherited_controlling_terminal_is_refused_by_name() {
    const TEST: &str = "dev_tty_with_an_inherited_controlling_terminal_is_refused_by_name";
    if host_resources_is_child(TEST) {
        assert_dev_tty_opens(true, false);
    } else {
        host_resources_run_isolated(TEST);
    }
}

/// A standalone guest gets ENXIO even where its supervisor really has a
/// controlling terminal, and no refusal reaches the run's evidence.
#[test]
fn standalone_dev_tty_is_enxio_with_a_controlling_terminal() {
    const TEST: &str = "standalone_dev_tty_is_enxio_with_a_controlling_terminal";
    if host_resources_is_child(TEST) {
        assert_dev_tty_opens(true, true);
    } else {
        host_resources_run_isolated(TEST);
    }
}

/// Native answers decide the table: Linux's ENOTTY stays ENOTTY, and every
/// other unimplemented request gets the named refusal with its number.
#[test]
fn unimplemented_terminal_ioctls_follow_the_native_table() {
    let root = TestDir::new();
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut executor = pty_master_executor(&root);
    let peer = pty_peer(&mut executor, &mut memory);
    let host = executor
        .state
        .files
        .get(&(peer as libc::c_int))
        .unwrap()
        .as_raw_fd();
    for cmd in [
        libc::TCXONC,
        libc::TCFLSH,
        libc::TIOCSTI,
        libc::TIOCCONS,
        libc::TIOCEXCL,
        libc::TIOCNXCL,
        libc::TIOCOUTQ,
        libc::TIOCLINUX,
        libc::TIOCGICOUNT,
        libc::TIOCMGET,
        libc::TIOCMSET,
        libc::TIOCMBIC,
        libc::TIOCMBIS,
        libc::TIOCSSERIAL,
        libc::TIOCGSERIAL,
    ] {
        let mut buffer = [0u8; 256];
        // The probe really performs TCFLSH, TIOCEXCL and TIOCSTI on this
        // test's own pty; nothing else uses the pair, so their effects
        // can't disturb another case.
        // SAFETY: buffer is live storage for the probe; value forms may
        // reject the address, which still distinguishes them from ENOTTY.
        let native = unsafe { libc::ioctl(host, cmd, buffer.as_mut_ptr()) };
        let native_errno = if native < 0 {
            std::io::Error::last_os_error().raw_os_error().unwrap()
        } else {
            0
        };
        let got = pty_ioctl(&mut executor, &mut memory, peer, cmd, 0x100);
        if native_errno == libc::ENOTTY {
            assert_eq!(got, negative_errno(libc::ENOTTY), "{cmd:#x}");
            assert_eq!(executor.take_unsupported_refusal(), None);
        } else {
            assert_eq!(
                got,
                negative_errno(libc::ENOSYS),
                "{cmd:#x} native {native_errno}"
            );
            let refusal = executor.take_unsupported_refusal().expect("typed");
            assert_eq!(refusal.operation, reverie::UnsupportedOperation::Terminal);
            assert_eq!(refusal.request, Some(cmd));
        }
    }
}

/// A capture alias is a pipe even when its carrier is a terminal, so the
/// default arm must not turn its unimplemented ioctl into Terminal ENOSYS.
#[test]
fn a_terminal_backed_capture_alias_stays_enotty() {
    let root = TestDir::new();
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut state = test_state(&root.0);
    let master = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY) };
    assert!(master >= 0);
    state
        .files
        .insert(1, unsafe { std::fs::File::from_raw_fd(master) });
    state.entry_description(1); set_output_alias(&mut state, 1, Some(OutputAlias::Stdout));
    let mut executor = ElfExecutor::<GuestMemory>::new(state, true);
    assert_eq!(
        pty_ioctl(&mut executor, &mut memory, 1, libc::TCFLSH, 0),
        negative_errno(libc::ENOTTY)
    );
    assert_eq!(executor.take_unsupported_refusal(), None);
}

/// Wrong descriptors keep Linux's errno and never reach a terminal request
/// in another driver.
#[test]
fn wrong_descriptors_do_not_reach_terminal_wrappers() {
    let root = TestDir::new();
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut state = test_state(&root.0);
    state
        .files
        .insert(3, std::fs::File::open("/dev/null").unwrap());
    let mut executor = ElfExecutor::<GuestMemory>::new(state, false);
    for cmd in [libc::TIOCGPTPEER, libc::TCSETS, libc::TCFLSH] {
        assert_eq!(
            pty_ioctl(&mut executor, &mut memory, 3, cmd, 0x100),
            negative_errno(libc::ENOTTY),
            "{cmd:#x}"
        );
        assert_eq!(executor.take_unsupported_refusal(), None);
    }
}

#[test]
fn an_inherited_terminal_keeps_base_queries() {
    let root = TestDir::new();
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let (_pty, file) = crate::r#unsafe::HostPty::open_ptmx(0).unwrap();
    let mut state = test_state(&root.0);
    state.insert_file(3, file); // no recorded handle
    let mut executor = ElfExecutor::<GuestMemory>::new(state, false);
    // Master/base and head agree: real pty stdin queries succeed, while
    // driving it through a setter refuses by name.
    for cmd in [libc::TCGETS, TCGETS2, libc::TIOCGWINSZ, libc::TIOCGPGRP] {
        assert_eq!(
            pty_ioctl(&mut executor, &mut memory, 3, cmd, 0x100),
            0,
            "{cmd:#x}"
        );
    }
    assert_eq!(
        pty_ioctl(&mut executor, &mut memory, 3, libc::TCSETS, 0x100),
        negative_errno(libc::ENOSYS)
    );
    assert_eq!(
        executor
            .take_unsupported_refusal()
            .expect("typed")
            .operation,
        reverie::UnsupportedOperation::Terminal
    );
}

#[test]
fn own_errors_master_link_and_random_keep_kernel_answers() {
    let root = TestDir::new();
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut state = pty_master_state(&root);
    state
        .files
        .insert(9, std::fs::File::open("/dev/urandom").unwrap());
    let mut executor = ElfExecutor::<GuestMemory>::new(state, false);
    let peer = pty_peer(&mut executor, &mut memory);
    assert_eq!(
        pty_ioctl(
            &mut executor,
            &mut memory,
            peer,
            libc::TIOCGPTPEER,
            (libc::O_RDWR | libc::O_NOCTTY) as u64
        ),
        negative_errno(libc::EIO)
    );
    memory.write(0x500, b"/proc/self/fd/3\0").unwrap();
    let linked = pty_call(
        &mut executor,
        &mut memory,
        libc::SYS_openat,
        [
            libc::AT_FDCWD as u64,
            0x500,
            (libc::O_RDWR | libc::O_NOCTTY) as u64,
            0,
            0,
            0,
        ],
    );
    assert!(linked > 3);
    assert_ne!(
        executor.state.host_pty(linked as i32).unwrap().number(),
        executor.state.host_pty(3).unwrap().number()
    );
    assert_eq!(
        pty_ioctl(&mut executor, &mut memory, 9, libc::TCGETS, 0x100),
        negative_errno(libc::EINVAL)
    );
}

#[test]
fn a_swapped_terminal_gets_no_guest_descriptor() {
    let root = TestDir::new();
    let mut state = test_state(&root.0);
    let (_pty, master) = crate::r#unsafe::HostPty::open_ptmx(libc::O_RDWR as u64).unwrap();
    assert_eq!(
        _pty.set(&master, crate::r#unsafe::TIOCSPTLCK, &mut [0u8; 4]),
        Some(0)
    );
    let (_, file) = _pty
        .peer(&master, (libc::O_RDWR | libc::O_NOCTTY) as u64)
        .unwrap();
    let before = state.files.len();
    assert_eq!(
        finish_open_file(
            &mut state,
            file,
            false,
            0,
            false,
            false,
            (libc::O_RDWR | libc::O_NOCTTY) as u64
        ),
        negative_errno(libc::ENOSYS)
    );
    assert!(state.terminal_refusal);
    assert_eq!(state.files.len(), before);
}

#[test]
fn cross_master_and_unknown_inherited_are_typed() {
    let root = TestDir::new();
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut state = pty_master_state(&root);
    let (_p, file) = crate::r#unsafe::HostPty::open_ptmx(0).unwrap();
    state.files.insert(8, file);
    let mut executor = ElfExecutor::<GuestMemory>::new(state, false);
    assert_eq!(
        pty_ioctl(&mut executor, &mut memory, 8, libc::TCFLSH, 0),
        negative_errno(libc::ENOSYS)
    );
    assert!(executor.take_unsupported_refusal().is_some());
}

#[test]
fn a_read_only_master_refuses_writes() {
    let root = TestDir::new();
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut state = test_state(&root.0);
    let (pty, file) = crate::r#unsafe::HostPty::open_ptmx(libc::O_RDONLY as u64).unwrap();
    state.insert_file(3, file);
    state

        .set_host_pty(3, Some(std::sync::Arc::new(pty)))

        .expect("a pty is set on a descriptor the call just installed");
    let mut executor = ElfExecutor::<GuestMemory>::new(state, false);
    // A missing descriptor is EBADF too, so show that this one is there.
    assert_eq!(
        pty_ioctl(&mut executor, &mut memory, 3, libc::TIOCGPTN, 0x100),
        0
    );
    assert_eq!(
        pty_write(&mut executor, &mut memory, 3, b"x"),
        negative_errno(libc::EBADF)
    );
}

/// Flags that make Linux refuse the open must not get a pty instead. A
/// descriptor link is a symlink, not a directory, and it exists.
#[test]
fn own_terminal_opens_keep_linux_flag_errors() {
    let root = TestDir::new();
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut executor = pty_master_executor(&root);
    let peer = pty_peer(&mut executor, &mut memory);
    assert_eq!(
        pty_ioctl(&mut executor, &mut memory, 3, libc::TIOCGPTN, 0x100),
        0
    );
    let number: u32 = read_struct(&memory, 0x100);
    let exclusive = libc::O_CREAT | libc::O_EXCL;
    for (path, extra, errno) in [
        (
            "/proc/self/fd/3\0".to_string(),
            libc::O_NOFOLLOW,
            libc::ELOOP,
        ),
        (
            "/proc/self/fd/3\0".to_string(),
            libc::O_DIRECTORY,
            libc::ENOTDIR,
        ),
        ("/proc/self/fd/3\0".to_string(), exclusive, libc::EEXIST),
        (
            format!("/proc/self/fd/{peer}\0"),
            libc::O_NOFOLLOW,
            libc::ELOOP,
        ),
        (
            format!("/proc/self/fd/{peer}\0"),
            libc::O_DIRECTORY,
            libc::ENOTDIR,
        ),
        (format!("/proc/self/fd/{peer}\0"), exclusive, libc::EEXIST),
        (
            format!("/dev/pts/{number}\0"),
            libc::O_DIRECTORY,
            libc::ENOTDIR,
        ),
        (format!("/dev/pts/{number}\0"), exclusive, libc::EEXIST),
    ] {
        memory.write(0x500, path.as_bytes()).unwrap();
        let flags = (libc::O_RDWR | libc::O_NOCTTY | extra) as u64;
        let got = pty_call(
            &mut executor,
            &mut memory,
            libc::SYS_openat,
            [libc::AT_FDCWD as u64, 0x500, flags, 0o600, 0, 0],
        );
        assert_eq!(got, negative_errno(errno), "{path} {extra:#o}");
    }
}

#[test]
fn ordinary_open_flags_and_fifo() {
    let root = TestDir::new();
    let fifo = root.0.join("fifo");
    assert_eq!(
        unsafe {
            libc::mkfifo(
                std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes())
                    .unwrap()
                    .as_ptr(),
                0o600,
            )
        },
        0
    );
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut executor = pty_master_executor(&root);
    let peer = pty_peer(&mut executor, &mut memory);
    for (path, flags) in [
        (
            format!("/proc/self/fd/{peer}\0"),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_TRUNC,
        ),
        (format!("/proc/self/fd/{peer}\0"), libc::O_PATH),
        (
            format!("{}\0", fifo.display()),
            libc::O_RDONLY | libc::O_NONBLOCK,
        ),
        (format!("{}\0", fifo.display()), libc::O_PATH),
    ] {
        memory.write(0x500, path.as_bytes()).unwrap();
        let fd = pty_call(
            &mut executor,
            &mut memory,
            libc::SYS_openat,
            [libc::AT_FDCWD as u64, 0x500, flags as u64, 0, 0, 0],
        );
        assert!(fd >= 0, "{path} {flags:#o} {fd}");
        if flags == libc::O_RDWR | libc::O_NOCTTY | libc::O_TRUNC {
            assert!(executor.state.host_pty(fd as i32).is_some());
        }
        if flags == libc::O_PATH {
            assert!(!executor.state.host_pty(fd as i32).is_some());
        }
    }
}

#[test]
fn a_foreign_slave_refuses_without_touching_its_driver() {
    let root = TestDir::new();
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let (pty, master) =
        crate::r#unsafe::HostPty::open_ptmx((libc::O_RDWR | libc::O_NONBLOCK) as u64).unwrap();
    assert_eq!(
        pty.set(&master, crate::r#unsafe::TIOCSPTLCK, &mut [0u8; 4]),
        Some(0)
    );
    let mut executor = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
    memory
        .write(0x500, format!("/dev/pts/{}\0", pty.number()).as_bytes())
        .unwrap();
    assert_eq!(
        pty_call(
            &mut executor,
            &mut memory,
            libc::SYS_openat,
            [
                libc::AT_FDCWD as u64,
                0x500,
                (libc::O_RDWR | libc::O_NOCTTY) as u64,
                0,
                0,
                0
            ]
        ),
        negative_errno(libc::ENOSYS)
    );
    assert!(executor.take_unsupported_refusal().is_some());
    use std::io::Read;
    assert_eq!(
        (&master).read(&mut [0u8; 1]).unwrap_err().raw_os_error(),
        Some(libc::EAGAIN)
    );
}

#[test]
fn a_swapped_own_slave_without_noctty_refuses() {
    let root = TestDir::new();
    let mut state = pty_master_state(&root);
    let pty = state.host_pty(3).unwrap();
    assert_eq!(
        pty.set(&state.files[&3], crate::r#unsafe::TIOCSPTLCK, &mut [0u8; 4]),
        Some(0)
    );
    let (_, file) = pty
        .peer(&state.files[&3], (libc::O_RDWR | libc::O_NOCTTY) as u64)
        .unwrap();
    assert_eq!(
        finish_open_file(
            &mut state,
            file,
            false,
            0,
            false,
            false,
            libc::O_RDWR as u64
        ),
        negative_errno(libc::ENOSYS)
    );
}
