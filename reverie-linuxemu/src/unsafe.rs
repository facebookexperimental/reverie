/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Unsafe operations the executor needs, each behind a safe API whose
//! soundness is argued here. The rest of the crate still carries unsafe of
//! its own, and it's counted where it stands; new unsafe belongs here.

use std::fs::File;
use std::os::fd::FromRawFd;
use std::os::fd::RawFd;

/// `fadvise64(2)` on a host descriptor, as the kernel's own result: 0, or
/// -1 with `errno` set. Sound for every caller and every argument, because
/// the call takes no pointers and the kernel validates the descriptor, the
/// range and the advice itself. A descriptor that isn't open is EBADF, and
/// nothing here reads or writes this process's memory.
pub(crate) fn host_fadvise64(
    host_fd: RawFd,
    offset: libc::off64_t,
    length: libc::off64_t,
    advice: libc::c_int,
) -> i64 {
    // SAFETY: fadvise64 has no pointer arguments, so no argument value can
    // make the kernel touch this process's memory.
    unsafe { libc::syscall(libc::SYS_fadvise64, host_fd, offset, length, advice) }
}

/// Clone `source` over `dest` as the kernel's own result: 0, or -1 with
/// `errno` set. Sound for every descriptor pair, because FICLONE takes the
/// source by value and the kernel validates both descriptors itself. It
/// reads no memory of this process, and the filesystem either reflinks or
/// refuses.
pub(crate) fn host_ficlone(dest: RawFd, source: RawFd) -> libc::c_int {
    // SAFETY: FICLONE has no pointer arguments, so no argument value can
    // make the kernel touch this process's memory.
    unsafe { libc::ioctl(dest, libc::FICLONE, source) }
}

/// The stat of `host_fd`, or `None` where the kernel refuses it. Sound for
/// every descriptor value, since the buffer is this function's own and a
/// descriptor that isn't open is simply EBADF.
pub(crate) fn host_stat(host_fd: RawFd) -> Option<libc::stat> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: stat is writable supervisor storage for one libc::stat.
    if unsafe { libc::fstat(host_fd, stat.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: a successful fstat initialized the whole structure.
    Some(unsafe { stat.assume_init() })
}

/// `_IOW('T', 0x31, int)` (include/uapi/asm-generic/ioctls.h), which libc
/// doesn't name here.
pub(crate) const TIOCSPTLCK: libc::c_ulong = 0x4004_5431;
/// `_IOW('T', 0x2B, struct termios2)`, the setter beside `TCGETS2`.
pub(crate) const TCSETS2: libc::c_ulong = 0x402c_542b;

/// One fixed-size terminal setter, as the kernel's own result, or `None`
/// where `request` and `buf` aren't a pair this executor forwards.
///
/// The named pairs are the soundness argument. An ioctl request says how
/// much of its argument the kernel reads, so a general "ioctl with a slice"
/// would let a caller hand over a request that reads past its buffer. Here
/// each request travels only with the exact size its number encodes: an int
/// for the pty lock and packet mode, one kernel termios or termios2 for the
/// setters, and one winsize. Nothing else reaches the kernel.
fn host_terminal_set(
    host_fd: RawFd,
    request: libc::c_ulong,
    buf: &mut [u8],
) -> Option<libc::c_int> {
    let int = std::mem::size_of::<libc::c_int>();
    let named = matches!(
        (request, buf.len()),
        (TIOCSPTLCK, len) | (libc::TIOCPKT, len) if len == int
    ) || (request == libc::TCSETS && buf.len() == 36)
        || (request == TCSETS2 && buf.len() == 44)
        || (request == libc::TIOCSWINSZ && buf.len() == std::mem::size_of::<libc::winsize>());
    // A non-character device never gets to reinterpret a terminal request.
    let character = host_stat(host_fd).is_some_and(|s| s.st_mode & libc::S_IFMT == libc::S_IFCHR);
    (named && character).then(|| {
        // SAFETY: the only caller, HostPty::set, has just verified that
        // host_fd is this executor's own pty, so the tty layer interprets
        // the request, and the named pair gives buf its exact encoded size.
        unsafe { libc::ioctl(host_fd, request, buf.as_mut_ptr()) }
    })
}

/// A 5:2 file the caller just opened, or a slave matching a recorded master.
#[derive(Debug)]
pub(crate) struct HostPty {
    master: bool,
    number: u32,
    identity: (libc::dev_t, libc::ino_t, libc::dev_t),
    slave_identity: (libc::dev_t, libc::ino_t, libc::dev_t),
}

impl HostPty {
    #[cfg(test)]
    pub(crate) fn open_ptmx(flags: u64) -> std::io::Result<(Self, File)> {
        use std::os::unix::fs::OpenOptionsExt;
        let file = std::fs::OpenOptions::new()
            .read(flags & libc::O_ACCMODE as u64 != libc::O_WRONLY as u64)
            .write(flags & libc::O_ACCMODE as u64 != libc::O_RDONLY as u64)
            // The caller already resolved the guest's path to the multiplexer.
            // O_NOFOLLOW applied to that spelling, not to this one, which is
            // a symlink to pts/ptmx in many containers.
            .custom_flags(
                (flags as libc::c_int & !(libc::O_ACCMODE | libc::O_NOFOLLOW))
                    | libc::O_CLOEXEC
                    | libc::O_NOCTTY,
            )
            .open("/dev/ptmx")?;
        let s = {
            use std::os::fd::AsRawFd;
            host_stat(file.as_raw_fd()).unwrap()
        };
        if s.st_mode & libc::S_IFMT != libc::S_IFCHR
            || (libc::major(s.st_rdev), libc::minor(s.st_rdev)) != (5, 2)
        {
            return Err(std::io::Error::from_raw_os_error(libc::ENOSYS));
        }
        let identity = (s.st_dev, s.st_ino, s.st_rdev);
        let mut pty = Self {
            master: true,
            number: 0,
            identity,
            slave_identity: identity,
        };
        let mut buf = [0u8; 4];
        checked_terminal_query(&file, libc::TIOCGPTN, &mut buf)?;
        pty.number = u32::from_ne_bytes(buf);
        let (_, slave) = pty.peer(&file, (libc::O_PATH | libc::O_NOCTTY) as u64)?;
        {
            use std::os::fd::AsRawFd;
            let s = host_stat(slave.as_raw_fd()).unwrap();
            pty.slave_identity = (s.st_dev, s.st_ino, s.st_rdev);
        }
        Ok((pty, file))
    }
    pub(crate) fn adopt_ptmx(file: &File) -> std::io::Result<Self> {
        use std::os::fd::AsRawFd;
        let s = host_stat(file.as_raw_fd()).unwrap();
        if s.st_mode & libc::S_IFMT != libc::S_IFCHR
            || (libc::major(s.st_rdev), libc::minor(s.st_rdev)) != (5, 2)
        {
            return Err(std::io::Error::from_raw_os_error(libc::ENOTTY));
        }
        let identity = (s.st_dev, s.st_ino, s.st_rdev);
        let mut pty = Self {
            master: true,
            number: 0,
            identity,
            slave_identity: identity,
        };
        let mut b = [0u8; 4];
        checked_terminal_query(file, libc::TIOCGPTN, &mut b)?;
        pty.number = u32::from_ne_bytes(b);
        let (_, slave) = pty.peer(file, (libc::O_PATH | libc::O_NOCTTY) as u64)?;
        let s = host_stat(slave.as_raw_fd()).unwrap();
        pty.slave_identity = (s.st_dev, s.st_ino, s.st_rdev);
        Ok(pty)
    }
    pub(crate) fn adopt_slave(&self, file: &File) -> Option<Self> {
        use std::os::fd::AsRawFd;
        let s = host_stat(file.as_raw_fd())?;
        if (s.st_dev, s.st_ino, s.st_rdev) != self.slave_identity {
            return None;
        }
        Some(Self {
            master: false,
            number: self.number,
            identity: self.slave_identity,
            slave_identity: self.slave_identity,
        })
    }
    pub(crate) fn peer(&self, file: &File, flags: u64) -> std::io::Result<(Self, File)> {
        if !self.master {
            return Err(std::io::Error::from_raw_os_error(libc::EIO));
        }
        if flags & libc::O_NOCTTY as u64 == 0 {
            return Err(std::io::Error::from_raw_os_error(libc::ENOSYS));
        }
        use std::os::fd::AsRawFd;
        // SAFETY: Self can only be an own pty, and master was checked, so
        // the tty layer interprets TIOCGPTPEER and success owns one slave.
        let peer = unsafe {
            libc::ioctl(
                self.verified(file)?.as_raw_fd(),
                libc::TIOCGPTPEER,
                flags | libc::O_CLOEXEC as u64,
            )
        };
        if peer < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: a successful TIOCGPTPEER returns one new descriptor, and
        // nothing else in this process holds it.
        let file = unsafe { File::from_raw_fd(peer) };
        let identity = {
            use std::os::fd::AsRawFd;
            let s = host_stat(file.as_raw_fd()).unwrap();
            (s.st_dev, s.st_ino, s.st_rdev)
        };
        Ok((
            Self {
                master: false,
                number: self.number,
                identity,
                slave_identity: identity,
            },
            file,
        ))
    }
    pub(crate) fn query(
        &self,
        file: &File,
        request: libc::c_ulong,
        buf: &mut [u8],
    ) -> std::io::Result<()> {
        checked_terminal_query(self.verified(file)?, request, buf)
    }
    pub(crate) fn set(
        &self,
        file: &File,
        request: libc::c_ulong,
        buf: &mut [u8],
    ) -> Option<libc::c_int> {
        use std::os::fd::AsRawFd;
        self.verified(file)
            .ok()
            .and_then(|f| host_terminal_set(f.as_raw_fd(), request, buf))
    }
    pub(crate) fn is_master(&self) -> bool {
        self.master
    }
    #[cfg(test)]
    pub(crate) fn number(&self) -> u32 {
        self.number
    }
    pub(crate) fn slave_identity(&self) -> (libc::dev_t, libc::ino_t, libc::dev_t) {
        self.slave_identity
    }
    fn verified<'a>(&self, file: &'a File) -> std::io::Result<&'a File> {
        use std::os::fd::AsRawFd;
        let s = host_stat(file.as_raw_fd())
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EBADF))?;
        if (s.st_dev, s.st_ino, s.st_rdev) != self.identity {
            return Err(std::io::Error::from_raw_os_error(libc::ENOTTY));
        }
        if self.master {
            let mut b = [0u8; 4];
            checked_terminal_query(file, libc::TIOCGPTN, &mut b)?;
            if u32::from_ne_bytes(b) != self.number {
                return Err(std::io::Error::from_raw_os_error(libc::ENOTTY));
            }
        }
        Ok(file)
    }
}

/// The query-only route for an inherited descriptor. It can't become a
/// `HostPty`. Pipes and files keep ENOTTY without a call; a character device
/// keeps the kernel's own answer.
pub(crate) struct InheritedTty;
impl InheritedTty {
    pub(crate) fn query_fd(
        fd: RawFd,
        request: libc::c_ulong,
        buf: &mut [u8],
    ) -> std::io::Result<()> {
        if !host_stat(fd).is_some_and(|s| s.st_mode & libc::S_IFMT == libc::S_IFCHR) {
            return Err(std::io::Error::from_raw_os_error(libc::ENOTTY));
        }
        if !matches!(
            request,
            libc::TCGETS | 0x802c_542a | libc::TIOCGWINSZ | libc::TIOCGPGRP
        ) {
            return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
        }
        checked_terminal_query_fd(fd, request, buf)
    }
}

fn checked_terminal_query(
    file: &File,
    request: libc::c_ulong,
    buf: &mut [u8],
) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    checked_terminal_query_fd(file.as_raw_fd(), request, buf)
}

fn checked_terminal_query_fd(
    fd: RawFd,
    request: libc::c_ulong,
    buf: &mut [u8],
) -> std::io::Result<()> {
    let named = matches!(
        (request, buf.len()),
        (libc::TCGETS, 36)
            | (0x802c_542a, 44)
            | (libc::TIOCGWINSZ, 8)
            | (libc::TIOCGPGRP, 4)
            | (libc::TIOCGPTN, 4)
            | (0x8004_5438, 4)
            | (libc::FIONREAD, 4)
    );
    if !named {
        return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
    }
    // SAFETY: buf has the named request's size. A HostPty caller verified
    // that this is our pty. For an inherited character device, which needn't
    // be a terminal, only the requests isatty, tcgetpgrp and a window-size
    // query send to any descriptor get here, with the same sizes.
    if unsafe { libc::ioctl(fd, request, buf.as_mut_ptr()) } < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod host_pty_tests {
    use super::*;
    #[test]
    fn own_ptmx_peer_and_wrong_end() {
        let (master, master_file) = HostPty::open_ptmx(0).unwrap();
        let mut lock = [0u8; 4];
        assert_eq!(master.set(&master_file, TIOCSPTLCK, &mut lock), Some(0));
        let (slave, slave_file) = master
            .peer(&master_file, (libc::O_RDWR | libc::O_NOCTTY) as u64)
            .unwrap();
        assert_eq!(slave.number(), master.number());
        use std::io::Read;
        use std::io::Write;
        use std::os::fd::AsRawFd;
        for f in [&master_file, &slave_file] {
            assert_ne!(
                unsafe { libc::fcntl(f.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
                0
            );
        }
        assert_eq!(
            libc::minor(host_stat(slave_file.as_raw_fd()).unwrap().st_rdev),
            master.number()
        );
        (&slave_file).write_all(b"x").unwrap();
        let mut byte = [0u8; 1];
        (&master_file).read_exact(&mut byte).unwrap();
        assert_eq!(&byte, b"x");
        assert!(
            slave
                .query(&slave_file, libc::TCGETS, &mut [0u8; 3])
                .is_err()
        );
        assert_eq!(
            slave.peer(&slave_file, 0).unwrap_err().raw_os_error(),
            Some(libc::EIO)
        );
        let mut termios = [0u8; 36];
        slave
            .query(&slave_file, libc::TCGETS, &mut termios)
            .unwrap();
        let (_other, other_file) = HostPty::open_ptmx(0).unwrap();
        assert!(
            master
                .query(&other_file, libc::TCGETS, &mut termios)
                .is_err()
        );
    }
}
