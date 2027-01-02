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

// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW: Review the host identity reads admission uses.

/// This thread's real, effective and saved user IDs, then its group
/// IDs in the same order.
pub(crate) fn host_res_ids() -> std::io::Result<([u32; 3], [u32; 3])> {
    let (mut uid, mut gid) = ([0; 3], [0; 3]);
    // SAFETY: both calls write three u32s through the pointers given.
    let (users, groups) = unsafe {
        (
            libc::getresuid(&mut uid[0], &mut uid[1], &mut uid[2]),
            libc::getresgid(&mut gid[0], &mut gid[1], &mut gid[2]),
        )
    };
    if users != 0 || groups != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((uid, gid))
}

/// This thread's filesystem user and group IDs. Asking with -1 changes
/// nothing, which is how Linux lets a program find out.
pub(crate) fn host_fs_ids() -> (u32, u32) {
    // SAFETY: neither call takes a pointer, and -1 changes nothing.
    unsafe {
        (
            libc::setfsuid(u32::MAX) as u32,
            libc::setfsgid(u32::MAX) as u32,
        )
    }
}

/// This thread's supplementary groups, exactly as the host returns
/// them.
pub(crate) fn host_groups() -> std::io::Result<Vec<u32>> {
    let mut groups = vec![0; 65_536];
    // SAFETY: groups is writable for its length, which bounds the count.
    let count = unsafe { libc::getgroups(groups.len() as libc::c_int, groups.as_mut_ptr()) };
    if count < 0 {
        return Err(std::io::Error::last_os_error());
    }
    groups.truncate(count as usize);
    Ok(groups)
}

/// What an opened executable would do to credentials: its mode and
/// owner, whether its mount ignores set-ID bits, and whether it
/// carries file capabilities.
pub(crate) fn host_executable_credentials(
    file: &std::fs::File,
) -> std::io::Result<(u32, u32, u32, bool, bool)> {
    use std::os::unix::io::AsRawFd;
    let fd = file.as_raw_fd();
    let mut stat = std::mem::MaybeUninit::<libc::stat>::zeroed();
    let mut vfs = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
    // SAFETY: fd is live, and both structures are writable.
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } != 0
        || unsafe { libc::fstatvfs(fd, vfs.as_mut_ptr()) } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: both calls initialized their structure on success.
    let (stat, vfs) = unsafe { (stat.assume_init(), vfs.assume_init()) };
    let name = c"security.capability";
    // SAFETY: name is NUL-terminated, and a null buffer with size 0
    // only asks whether the attribute exists.
    let attribute = unsafe { libc::fgetxattr(fd, name.as_ptr(), std::ptr::null_mut(), 0) };
    let capabilities = if attribute >= 0 {
        true
    } else {
        match std::io::Error::last_os_error().raw_os_error() {
            Some(libc::ENODATA | libc::EOPNOTSUPP) => false,
            _ => return Err(std::io::Error::last_os_error()),
        }
    };
    Ok((
        stat.st_mode,
        stat.st_uid,
        stat.st_gid,
        vfs.f_flag & libc::ST_NOSUID != 0,
        capabilities,
    ))
}

/// `fchownat` on a held file with an empty path, so nothing is looked
/// up twice.
pub(crate) fn host_fchown(fd: std::os::unix::io::RawFd, uid: u32, gid: u32) -> std::io::Result<()> {
    // SAFETY: the empty path is NUL-terminated and fd is live.
    if unsafe { libc::fchownat(fd, c"".as_ptr(), uid, gid, libc::AT_EMPTY_PATH) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// This process's limit for one resource, as the launcher had it.
pub(crate) fn host_limit(resource: libc::__rlimit_resource_t) -> (u64, u64) {
    // SAFETY: limit is writable for the call.
    let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrlimit(resource, &mut limit) } != 0 {
        return (u64::MAX, u64::MAX);
    }
    (limit.rlim_cur, limit.rlim_max)
}

/// Raise this process's soft descriptor limit to `soft`, keeping its
/// hard limit. Guest descriptors are host descriptors here, so a
/// guest raise the host didn't follow would hit the host's EMFILE.
pub(crate) fn raise_host_nofile(soft: u64) -> u64 {
    let (current, maximum) = host_limit(libc::RLIMIT_NOFILE);
    let wanted = soft.min(maximum);
    if wanted <= current {
        return current;
    }
    let limit = libc::rlimit {
        rlim_cur: wanted,
        rlim_max: maximum,
    };
    // SAFETY: limit is live for the call and names only this process.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) } != 0 {
        return current;
    }
    wanted
}

/// An offset a guest named: none, a writable value, or deliberately
/// unreadable so the kernel gives EFAULT in Linux's own order.
pub(crate) enum HostOffset<'a> {
    None,
    Value(&'a mut libc::loff_t),
    Unreadable,
}

fn offset_pointer(offset: HostOffset<'_>) -> *mut libc::loff_t {
    match offset {
        HostOffset::None => std::ptr::null_mut(),
        HostOffset::Value(value) => value,
        HostOffset::Unreadable => std::ptr::dangling_mut(),
    }
}

/// `splice(2)` as the kernel's result. The kernel validates both
/// descriptors and each offset itself, and an unreadable offset is
/// exactly the fault it should report.
pub(crate) fn host_splice(
    in_fd: RawFd,
    in_offset: HostOffset<'_>,
    out_fd: RawFd,
    out_offset: HostOffset<'_>,
    length: usize,
    flags: libc::c_uint,
) -> i64 {
    // SAFETY: offsets are null, writable, or deliberately unreadable.
    unsafe {
        libc::splice(
            in_fd,
            offset_pointer(in_offset),
            out_fd,
            offset_pointer(out_offset),
            length,
            flags,
        ) as i64
    }
}

pub(crate) fn host_offset(offset: &mut Option<libc::loff_t>, unreadable: bool) -> HostOffset<'_> {
    if unreadable {
        HostOffset::Unreadable
    } else if let Some(value) = offset {
        HostOffset::Value(value)
    } else {
        HostOffset::None
    }
}

pub(crate) fn host_pipe_capacity(fd: RawFd) -> usize {
    // SAFETY: F_GETPIPE_SZ takes no argument.
    unsafe { libc::fcntl(fd, libc::F_GETPIPE_SZ) }.max(0) as usize
}

pub(crate) fn host_pipe_size(fd: RawFd) -> libc::c_int {
    // SAFETY: F_GETPIPE_SZ takes no argument.
    unsafe { libc::fcntl(fd, libc::F_GETPIPE_SZ) }
}

pub(crate) fn host_set_pipe_size(fd: RawFd, size: libc::c_int) -> bool {
    // SAFETY: F_SETPIPE_SZ consumes one int size and touches no memory.
    (unsafe { libc::fcntl(fd, libc::F_SETPIPE_SZ, size) }) >= 0
}

pub(crate) fn host_copy_file_range(
    in_fd: RawFd,
    in_offset: HostOffset<'_>,
    out_fd: RawFd,
    out_offset: HostOffset<'_>,
    length: usize,
    flags: libc::c_uint,
) -> i64 {
    // SAFETY: as host_splice.
    unsafe {
        libc::syscall(
            libc::SYS_copy_file_range,
            in_fd,
            offset_pointer(in_offset),
            out_fd,
            offset_pointer(out_offset),
            length,
            flags,
        )
    }
}

pub(crate) fn host_tee(in_fd: RawFd, out_fd: RawFd, length: usize, flags: libc::c_uint) -> i64 {
    // SAFETY: the call takes no pointers.
    unsafe { libc::syscall(libc::SYS_tee, in_fd, out_fd, length, flags) }
}

pub(crate) fn host_memfd() -> std::io::Result<File> {
    // SAFETY: the name is a live C string.
    let fd = unsafe { libc::memfd_create(c"vmsplice".as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: success owns one new descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub(crate) fn host_vmsplice_read(fd: RawFd, buffers: &mut [Vec<u8>], flags: libc::c_uint) -> i64 {
    // Only a pipe's read end, without GIFT: a write end could keep
    // these pages after they drop.
    let mut stat = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: stat is writable.
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } != 0 {
        return -1;
    }
    // SAFETY: fstat initialized it.
    let mode = unsafe { stat.assume_init() }.st_mode;
    // SAFETY: F_GETFL takes no argument.
    let status = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if mode & libc::S_IFMT != libc::S_IFIFO || status & libc::O_ACCMODE != libc::O_RDONLY {
        return -1;
    }
    let flags = flags & !(libc::SPLICE_F_GIFT as libc::c_uint);
    let iovecs: Vec<libc::iovec> = buffers
        .iter_mut()
        .map(|buffer| libc::iovec {
            iov_base: buffer.as_mut_ptr().cast(),
            iov_len: buffer.len(),
        })
        .collect();
    // SAFETY: every iovec names its buffer for the call.
    unsafe { libc::syscall(libc::SYS_vmsplice, fd, iovecs.as_ptr(), iovecs.len(), flags) }
}

/// A close-on-exec clone of a live descriptor, owned by the caller.
pub(crate) fn host_clone_descriptor(fd: RawFd, minimum: RawFd) -> std::io::Result<std::fs::File> {
    // SAFETY: fd is live; F_DUPFD_CLOEXEC returns a clone this call owns.
    let cloned = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, minimum) };
    if cloned < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { std::fs::File::from_raw_fd(cloned) })
}

/// This socket's receive timeout, where it has one.
pub(crate) fn host_receive_timeout(fd: RawFd) -> Option<std::time::Duration> {
    let mut value = libc::timeval {
        tv_sec: 0,
        tv_usec: 0,
    };
    let mut length = std::mem::size_of::<libc::timeval>() as libc::socklen_t;
    // SAFETY: value and length are live and sized for SO_RCVTIMEO.
    if unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            std::ptr::from_mut(&mut value).cast(),
            &mut length,
        )
    } != 0
        || (value.tv_sec == 0 && value.tv_usec == 0)
    {
        return None;
    }
    Some(
        std::time::Duration::from_secs(value.tv_sec.max(0) as u64)
            + std::time::Duration::from_micros(value.tv_usec.max(0) as u64),
    )
}

/// Waits until `fd` is readable or `deadline` passes. A signal ends
/// the wait with EINTR, as Linux's receive does; the caller decides
/// what that signal means. The caller keeps the descriptor alive.
pub(crate) fn host_wait_readable(
    fd: RawFd,
    deadline: Option<std::time::Instant>,
) -> std::io::Result<bool> {
    let timeout = deadline.map_or(-1, |deadline| {
        deadline
            .saturating_duration_since(std::time::Instant::now())
            .as_micros()
            .div_ceil(1000)
            .min(libc::c_int::MAX as u128) as libc::c_int
    });
    let mut pollfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one live pollfd.
    let ready = unsafe { libc::poll(&mut pollfd, 1, timeout) };
    if ready < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(ready > 0)
    }
}

/// The signal that ends a marked host call. Its own number: SIGURG stops the KVM
/// backend's workers, 64 and SIGSTKFLT are its entry and timer signals.
const HOST_WAIT_WAKE: libc::c_int = 63;

extern "C" fn wake_guest_waiter(_signal: libc::c_int) {}

/// Installs the empty handler for [`HOST_WAIT_WAKE`], which ends another guest
/// thread's host call, and unblocks the signal here. No SA_RESTART, since
/// ending the call is the whole point.
pub(crate) fn arm_host_wait_wake() -> i32 {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        // SAFETY: action is initialized before sigaction reads it, and
        // the handler does nothing.
        unsafe {
            let mut action = std::mem::zeroed::<libc::sigaction>();
            action.sa_sigaction = wake_guest_waiter as *const () as usize;
            libc::sigemptyset(&mut action.sa_mask);
            libc::sigaction(HOST_WAIT_WAKE, &action, std::ptr::null_mut());
        }
    });
    // SAFETY: set is initialized before pthread_sigmask reads it.
    unsafe {
        let mut set = std::mem::zeroed::<libc::sigset_t>();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, HOST_WAIT_WAKE);
        libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
        libc::syscall(libc::SYS_gettid) as i32
    }
}

/// Sends the wake signal to one host thread of this process.
pub(crate) fn wake_host_thread(tid: i32) {
    // SAFETY: tgkill takes no pointers, and a thread that's gone is ESRCH.
    unsafe { libc::syscall(libc::SYS_tgkill, libc::getpid(), tid, HOST_WAIT_WAKE) };
}

/// Blocks the wake signal again, once a marked call has returned.
pub(crate) fn disarm_host_wait_wake() {
    // SAFETY: set is initialized before pthread_sigmask reads it.
    unsafe {
        let mut set = std::mem::zeroed::<libc::sigset_t>();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, HOST_WAIT_WAKE);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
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
