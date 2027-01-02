/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! ioctl and terminal control (gVisor: pkg/sentry/syscalls/linux/sys_ioctl.go, pkg/sentry/kernel/tty.go).

use super::*;

// TODO-HUMAN-REVIEW(PR-92): Review this KVM compatibility implementation.
pub(super) fn ioctl<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &mut M,
    state: &mut LoadedStaticElf<S>,
    args: &[u64; 6],
    output: Option<&CapturedOutput>,
) -> i64 {
    let capture_output = output.is_some();
    let guest_fd = args[0] as libc::c_int;
    let Some(host_fd) = host_fd(state, crate::elf::GuestFd(guest_fd)).map(crate::elf::HostFd::raw)
    else {
        return negative_errno(libc::EBADF);
    };
    // ioctl looks its descriptor up with fdget, which refuses an O_PATH
    // descriptor, so every command (FIOCLEX and FIONCLEX included) fails with
    // EBADF there before any descriptor flag changes.
    match fd_status_flags(host_fd) {
        Ok(flags) if flags & libc::O_PATH != 0 => return negative_errno(libc::EBADF),
        Ok(_) => {}
        Err(error) => return error,
    }
    // Linux ioctl takes an unsigned-int command even on the 64-bit syscall ABI.
    // Keep this limited support independent of the other ioctl dispatch arms.
    if args[1] as u32 == libc::FIONREAD as u32 {
        // AUTONOMOUS-BOT-IMPLEMENTED
        // A guest inotify instance is a host inotify instance, so its count is
        // the host's own; every other descriptor keeps the FIFO-only support.
        match host_fd_is_inotify(host_fd) {
            Ok(true) => return inotify_fionread(memory, host_fd, args[2]),
            Ok(false) => {}
            Err(error) => return error,
        }
        // A terminal's queued count is its line discipline's, so only the
        // host terminal can answer it. Capture aliases keep the pipe path,
        // which refuses them as the pipes they model.
        if !(capture_output && output_alias(state, guest_fd).is_some())
            && state.host_pty(guest_fd).is_some()
        {
            return forward_terminal_ioctl(
                memory,
                state,
                guest_fd,
                libc::FIONREAD,
                args[2],
                std::mem::size_of::<libc::c_int>(),
            );
        }
        return pipe_fionread(memory, state, guest_fd, host_fd, args[2], capture_output);
    }
    if args[1] as u32 == libc::FIONBIO as u32 {
        return fionbio(memory, state, guest_fd, host_fd, args[2], output);
    }
    // Linux declares ioctl's command as unsigned int (fs/ioctl.c:583 at
    // v7.1.3), so high register bits don't make it a different command.
    let command = u64::from(args[1] as u32) as libc::c_ulong;
    // A capture pipe isn't a terminal, whatever the supervisor's descriptor
    // behind the alias is, so the terminal queries don't reach it.
    if capture_output
        && output_alias(state, guest_fd).is_some()
        && matches!(
            command,
            libc::TCGETS
                | TCGETS2
                | libc::TIOCGWINSZ
                | libc::TIOCGPGRP
                | libc::TIOCGPTN
                | TIOCSPTLCK
                | libc::TIOCGPTPEER
                | libc::TCSETS
                | TCSETS2
                | libc::TIOCPKT
                | TIOCGPKT
                | libc::TIOCSWINSZ
                | libc::TIOCSCTTY
                | libc::TIOCNOTTY
                | libc::TIOCSPGRP
                | libc::TCSETSW
                | libc::TCSETSF
                | TCSETSW2
                | TCSETSF2
                | libc::TCSBRK
                | libc::TCSBRKP
        )
    {
        return negative_errno(libc::ENOTTY);
    }
    match command {
        // AUTONOMOUS-BOT-IMPLEMENTED
        // TODO-HUMAN-REVIEW(PR-229): Review virtual FIOCLEX/FIONCLEX descriptor flags.
        libc::FIOCLEX => match state.set_cloexec(guest_fd, true) {
            Ok(()) => 0,
            Err(_) => negative_errno(libc::EBADF),
        },
        // AUTONOMOUS-BOT-IMPLEMENTED
        // TODO-HUMAN-REVIEW(PR-229): Review virtual FIOCLEX/FIONCLEX descriptor flags.
        libc::FIONCLEX => match state.set_cloexec(guest_fd, false) {
            Ok(()) => 0,
            Err(_) => negative_errno(libc::EBADF),
        },
        // AUTONOMOUS-BOT-IMPLEMENTED
        // TODO-HUMAN-REVIEW(PR-230): Review the no-guest-NIC ioctl model.
        SIOCETHTOOL => negative_errno(libc::ENODEV),
        // AUTONOMOUS-BOT-IMPLEMENTED
        // TODO-HUMAN-REVIEW(PR-332): Report real terminal state to the guest.
        // The executor's inherited standard descriptors are the real host fds, so
        // forward the terminal-query ioctls to them (matching what the ptrace
        // backend's syscall injection does against the real tty). This makes
        // `isatty()` (a TCGETS probe) return the true answer: success on a
        // terminal, ENOTTY on a pipe/file. Nothing canonicalizes a real
        // terminal's settings before the guest sees them, so that
        // determinism gap stays open above this forwarding.
        libc::TCGETS => forward_terminal_ioctl(
            memory,
            state,
            guest_fd,
            libc::TCGETS,
            args[2],
            KERNEL_TERMIOS_SIZE,
        ),
        // TCGETS2 is the probe glibc actually makes, and it fell through to
        // the ENOTTY fallback. The errno belongs to the device rather than
        // the request: the random device answers EINVAL to a request it
        // doesn't know, where a file, a pipe or /dev/null answers ENOTTY, so
        // only forwarding gets both right. A real terminal writes the whole
        // termios2, speeds included.
        TCGETS2 => forward_terminal_ioctl(
            memory,
            state,
            guest_fd,
            TCGETS2,
            args[2],
            KERNEL_TERMIOS2_SIZE,
        ),
        libc::TIOCGWINSZ => forward_terminal_ioctl(
            memory,
            state,
            guest_fd,
            libc::TIOCGWINSZ,
            args[2],
            std::mem::size_of::<libc::winsize>(),
        ),
        libc::TIOCGPGRP => forward_terminal_ioctl(
            memory,
            state,
            guest_fd,
            libc::TIOCGPGRP,
            args[2],
            std::mem::size_of::<libc::pid_t>(),
        ),
        // AUTONOMOUS-BOT-IMPLEMENTED
        // TODO-HUMAN-REVIEW(linuxemu-pty): Review forwarding a real pty pair.
        // A guest open of /dev/ptmx already holds a real host pty master, in
        // whatever devpts the supervisor's namespace gives it, so the named
        // calls below go to that terminal exactly as the queries above do.
        // The kernel keeps every errno that belongs to the device: a slave
        // asked for its peer answers EIO, and a file answers ENOTTY.
        libc::TIOCGPTN | TIOCGPKT => forward_terminal_ioctl(
            memory,
            state,
            guest_fd,
            command,
            args[2],
            std::mem::size_of::<libc::c_int>(),
        ),
        TIOCSPTLCK | libc::TIOCPKT => forward_terminal_input(
            memory,
            state,
            guest_fd,
            command,
            args[2],
            std::mem::size_of::<libc::c_int>(),
        ),
        libc::TCSETS => forward_terminal_input(
            memory,
            state,
            guest_fd,
            command,
            args[2],
            KERNEL_TERMIOS_SIZE,
        ),
        TCSETS2 => forward_terminal_input(
            memory,
            state,
            guest_fd,
            command,
            args[2],
            KERNEL_TERMIOS2_SIZE,
        ),
        libc::TIOCSWINSZ => forward_terminal_input(
            memory,
            state,
            guest_fd,
            command,
            args[2],
            std::mem::size_of::<libc::winsize>(),
        ),
        libc::TIOCGPTPEER => open_pty_peer(state, guest_fd, args[2]),
        // TCSETSW/TCSETSF wait for output to drain and TCSBRK waits out a
        // break, so forwarding one could wait on the host in the caller's
        // turn. They refuse by name on a terminal rather than claim it isn't
        // one, until a design says where that wait belongs.
        libc::TCSETSW | libc::TCSETSF | TCSETSW2 | TCSETSF2 | libc::TCSBRK | libc::TCSBRKP => {
            match own_pty(state, guest_fd) {
                Ok(()) => negative_errno(libc::ENOSYS),
                Err(error) => error,
            }
        }
        //
        // The supervisor holding the pair isn't the guest session. Making a
        // host terminal controlling for it, or naming the terminal's
        // foreground group from guest numbers, would let host timing signal
        // the supervisor and still not give the guest a controlling
        // terminal. Those forms are refused by name (terminal_refusal); a
        // descriptor that isn't a terminal keeps the kernel's own errno.
        libc::TIOCSPGRP => match own_pty(state, guest_fd) {
            // The kernel copies the group before it judges the call, so a
            // bad buffer keeps its EFAULT ahead of the refusal.
            Ok(()) => match read_guest_struct::<libc::c_int>(memory, args[2]) {
                Ok(_) => negative_errno(libc::ENOSYS),
                Err(error) => error,
            },
            Err(error) => error,
        },
        libc::TIOCSCTTY | libc::TIOCNOTTY => match own_pty(state, guest_fd) {
            Ok(()) => negative_errno(libc::ENOSYS),
            Err(error) => error,
        },
        // Linux itself gives ENOTTY for these on a pty. Everything else
        // unimplemented on a terminal gets one named refusal carrying its
        // request number, rather than a claim that it isn't a terminal.
        libc::TIOCLINUX
        | libc::TIOCGICOUNT
        | libc::TIOCMGET
        | libc::TIOCMSET
        | libc::TIOCMBIC
        | libc::TIOCMBIS
        | libc::TIOCSSERIAL
        | libc::TIOCGSERIAL => negative_errno(libc::ENOTTY),
        // FICLONE on real descriptors belongs to the kernel, so the
        // host descriptors answer it: a reflink where the filesystem
        // has one, its EOPNOTSUPP or EXDEV where it hasn't, and the
        // errno each non-regular type gets. Synthetic /proc files and
        // capture pipes get EXDEV, as files on another filesystem would.
        libc::FICLONE => ficlone(state, guest_fd, host_fd, args[2], capture_output),
        _ if capture_output && output_alias(state, guest_fd).is_some() => {
            negative_errno(libc::ENOTTY)
        }
        _ => match own_pty(state, guest_fd) {
            Ok(()) => negative_errno(libc::ENOSYS),
            Err(error) => error,
        },
    }
}

fn ficlone<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    guest_fd: libc::c_int,
    dest_host: RawFd,
    argument: u64,
    capture_output: bool,
) -> i64 {
    // The kernel looks the source up before it judges either file, so a
    // descriptor the guest hasn't got is EBADF whatever the destination
    // is. The argument is an int, taken by value.
    let source = argument as libc::c_int;
    let Some(source_host) =
        host_fd(state, crate::elf::GuestFd(source)).map(crate::elf::HostFd::raw)
    else {
        return negative_errno(libc::EBADF);
    };
    let synthetic = |fd: libc::c_int| {
        state.proc_inode(fd).is_some() || (capture_output && output_alias(state, fd).is_some())
    };
    if synthetic(guest_fd) || synthetic(source) {
        return negative_errno(libc::EXDEV);
    }
    zero_or_errno(crate::r#unsafe::host_ficlone(dest_host, source_host))
}

fn fionbio<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &M,
    state: &LoadedStaticElf<S>,
    guest_fd: libc::c_int,
    host_fd: RawFd,
    address: u64,
    output: Option<&CapturedOutput>,
) -> i64 {
    // Linux rejects O_PATH before copying the one input int.
    let flags = match fd_status_flags(host_fd) {
        Ok(flags) => flags,
        Err(error) => return error,
    };
    if flags & libc::O_PATH != 0 {
        return negative_errno(libc::EBADF);
    }
    let value = match read_guest_struct::<libc::c_int>(memory, address) {
        Ok(value) => value,
        Err(error) => return error,
    };
    if let Some((output, alias)) = output.zip(output_alias(state, guest_fd)) {
        // The capture pipe's own flags, as F_SETFL keeps them. The
        // supervisor's descriptor behind the alias isn't the guest's pipe,
        // and making it nonblocking would change the supervisor's own I/O.
        output.set_nonblocking(alias, value != 0);
        return 0;
    }
    if let Some(carrier) = signalfd_carrier(state, guest_fd) {
        // As F_SETFL: the mode is the guest description's, and the host
        // keeper stays nonblocking.
        carrier.set_guest_blocking(value == 0);
        return 0;
    }
    if value == 0 {
        // As for F_SETFL: an inotify instance's host description stays
        // nonblocking (inotify.rs), and the blocking mode the guest asks for
        // is the Tool's to keep.
        match host_fd_is_inotify(host_fd) {
            Ok(true) => return 0,
            Ok(false) => {}
            Err(error) => return error,
        }
    }
    if let Some(owner) = state.pipe_owner(guest_fd) {
        owner.set_nonblocking(host_fd, value)
    } else {
        set_fd_nonblocking(host_fd, value)
    }
}

pub(super) fn set_fd_nonblocking(host_fd: RawFd, value: libc::c_int) -> i64 {
    // SAFETY: host_fd is pinned by the caller's file-table transaction, and
    // value is readable supervisor storage for one int. Native FIONBIO changes
    // only O_NONBLOCK atomically, preserving other shared-description flags.
    zero_or_errno(unsafe { libc::ioctl(host_fd, libc::FIONBIO, &value) })
}

/// Size of the kernel `struct termios` returned by `TCGETS`: four 4-byte mode
/// flags, the one-byte line discipline, and `c_cc[NCCS]` with `NCCS == 19`.
/// This is the kernel ABI layout, which differs from the larger libc `termios`.
pub(super) const KERNEL_TERMIOS_SIZE: usize = 4 * 4 + 1 + 19;

/// `_IOR('T', 0x2A, struct termios2)` (include/uapi/asm-generic/ioctls.h:61
/// at v7.1.3), which libc doesn't name.
pub(super) const TCGETS2: libc::c_ulong = 0x802c_542a;

/// Size of the kernel `struct termios2` TCGETS2 writes: four 4-byte mode
/// flags, the one-byte line discipline and 19 control characters padded to
/// 36, then two 4-byte speeds, for 44 bytes. The fields are
/// include/uapi/asm-generic/termbits.h:19-28 at v7.1.3, with `tcflag_t` as
/// unsigned int at line 7 and NCCS as 19 at line 9; `cc_t` (unsigned char)
/// and `speed_t` (unsigned int) come from the termbits-common.h that line 5
/// includes, so termbits.h:19-28 alone doesn't give the size. The request
/// number encodes the same 44 bytes (0x2c), and the pseudoterminal test
/// reads the whole termios2 back byte for byte.
const KERNEL_TERMIOS2_SIZE: usize = 44;

// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW(PR-332): Review forwarding fixed-size terminal-query
// ioctls to the real host descriptor.
fn forward_terminal_ioctl<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &mut M,
    state: &LoadedStaticElf<S>,
    guest_fd: i32,
    request: libc::c_ulong,
    out_addr: u64,
    out_len: usize,
) -> i64 {
    let mut buf = vec![0u8; out_len];
    let result = match state.host_pty(guest_fd).as_ref() {
        Some(pty) => pty.query(&state.files[&guest_fd], request, &mut buf),
        None if matches!(
            request,
            libc::TCGETS | TCGETS2 | libc::TIOCGWINSZ | libc::TIOCGPGRP
        ) =>
        {
            crate::r#unsafe::InheritedTty::query_fd(
                host_fd(state, crate::elf::GuestFd(guest_fd))
                    .map(crate::elf::HostFd::raw)
                    .unwrap_or(-1),
                request,
                &mut buf,
            )
        }
        None => return own_pty(state, guest_fd).unwrap_err(),
    };
    if let Err(error) = result {
        return io_error(error);
    }
    write_bytes(memory, out_addr, &buf)
}

/// `_IOW('T', 0x31, int)` and `_IOR('T', 0x38, int)`
/// (include/uapi/asm-generic/ioctls.h), which libc doesn't name here.
pub(super) const TIOCGPKT: libc::c_ulong = 0x8004_5438;
pub(super) use crate::r#unsafe::TCSETS2;
pub(super) use crate::r#unsafe::TIOCSPTLCK;
pub(super) use crate::r#unsafe::host_stat;
pub(super) const TCSETSW2: libc::c_ulong = 0x402c_542c;
pub(super) const TCSETSF2: libc::c_ulong = 0x402c_542d;

/// The host's terminal drivers, read once from `/proc/tty/drivers`: one line
/// per range of device numbers, ending in the major, the minor range and the
/// type. The supervisor's own procfs serves it, so it names the drivers that
/// can actually answer for a descriptor here, hypervisor consoles and serial
/// majors included.
fn tty_drivers() -> Option<&'static str> {
    static DRIVERS: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    DRIVERS
        .get_or_init(|| std::fs::read_to_string("/proc/tty/drivers").ok())
        .as_deref()
}

/// Whether `table` names this device, and with what type.
fn tty_driver(table: &str, major: u32, minor: u32) -> Option<&str> {
    table.lines().find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [.., line_major, minors, kind] = fields[..] else {
            return None;
        };
        let (first, last) = minors.split_once('-').unwrap_or((minors, minors));
        (line_major.parse::<u32>().ok()? == major
            && (first.parse::<u32>().ok()?..=last.parse::<u32>().ok()?).contains(&minor))
        .then_some(kind)
    })
}

/// Whether a device number names a terminal, by the host's driver table. A
/// probe alone can't say this, as a hung-up terminal fails TCGETS with EIO.
/// Where the table can't be read, the devices this executor expects to meet
/// stand in — consoles, the pty majors and the USB terminals — and an exotic
/// terminal is then a residual rather than a claim.
pub(super) fn terminal_device(mode: libc::mode_t, rdev: libc::dev_t) -> bool {
    if mode & libc::S_IFMT != libc::S_IFCHR {
        return false;
    }
    let (major, minor) = (libc::major(rdev), libc::minor(rdev));
    if let Some(table) = tty_drivers() {
        return tty_driver(table, major, minor).is_some();
    }
    major == 4
        || (major == 5 && minor <= 2)
        || (128..=143).contains(&major)
        || matches!(major, 166 | 188)
}

/// Whether the guest descriptor is one of our own ptys. An inherited
/// terminal gets the named refusal, and anything else gets ENOTTY.
fn own_pty<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    guest_fd: i32,
) -> Result<(), i64> {
    if state.host_pty(guest_fd).is_some() {
        return Ok(());
    }
    // An inherited terminal isn't a pipe and isn't ours to drive.
    let inherited = host_fd(state, crate::elf::GuestFd(guest_fd))
        .map(crate::elf::HostFd::raw)
        .and_then(host_stat)
        .is_some_and(|s| terminal_device(s.st_mode, s.st_rdev));
    Err(negative_errno(if inherited {
        libc::ENOSYS
    } else {
        libc::ENOTTY
    }))
}

/// Forward a fixed-size terminal ioctl whose argument the guest supplies.
/// The terminal is asked first, so a descriptor that isn't one keeps the
/// kernel's errno ahead of any fault in the guest's buffer. Within
/// terminals only the master check is kept ahead of the copy, as the pty
/// ioctl itself does it; other command-specific orders aren't claimed.
fn forward_terminal_input<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &M,
    state: &LoadedStaticElf<S>,
    guest_fd: i32,
    request: libc::c_ulong,
    in_addr: u64,
    in_len: usize,
) -> i64 {
    if let Err(error) = own_pty(state, guest_fd) {
        return error;
    }
    // The pty ioctl checks for a master before it copies the lock word, so a
    // slave with a bad buffer hears EIO rather than EFAULT.
    if request == TIOCSPTLCK
        && !state
            .host_pty(guest_fd)
            .expect("own_pty found it")
            .is_master()
    {
        return negative_errno(libc::EIO);
    }
    let mut buf = vec![0u8; in_len];
    if memory.read_exact(in_addr, &mut buf).is_err() {
        return negative_errno(libc::EFAULT);
    }
    let Some(ret) = state.host_pty(guest_fd).expect("own_pty found it").set(
        &state.files[&guest_fd],
        request,
        &mut buf,
    ) else {
        return negative_errno(libc::ENOTTY);
    };
    if ret < 0 {
        return io_error(std::io::Error::last_os_error());
    }
    0
}

/// `TIOCGPTPEER`: the kernel opens the slave end and the executor installs
/// it as the guest's lowest free descriptor, with the close-on-exec the
/// guest asked for also recorded in the guest table.
///
/// A peer opened without `O_NOCTTY` could make the host terminal controlling
/// for the supervisor, which isn't the guest session, so that form is
/// refused by name before the kernel is asked. Silently adding the flag
/// would instead lie to a guest that can observe the difference. A slave
/// answers EIO, as the kernel does.
fn open_pty_peer<S: reverie::provider::AddressSpaceOwner>(
    state: &mut LoadedStaticElf<S>,
    guest_fd: i32,
    flags: u64,
) -> i64 {
    if let Err(error) = own_pty(state, guest_fd) {
        return error;
    }
    if flags as libc::c_int & libc::O_NOCTTY == 0
        && state
            .host_pty(guest_fd)
            .expect("own_pty found it")
            .is_master()
    {
        return negative_errno(libc::ENOSYS);
    }
    let (pty, file) = match state
        .host_pty(guest_fd)
        .expect("own_pty found it")
        .peer(&state.files[&guest_fd], flags)
    {
        Ok(p) => p,
        Err(e) => return io_error(e),
    };
    let fd = insert_file_with_flags(
        state,
        file,
        flags as libc::c_int & libc::O_CLOEXEC != 0,
        None,
    );
    if fd >= 0 {
        state
            .set_host_pty(fd as i32, Some(std::sync::Arc::new(pty)))
            .expect("a pty is set on a descriptor the call just installed");
    }
    fd
}
