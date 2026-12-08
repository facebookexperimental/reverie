/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The one rule for the descriptors a backend keeps for itself, shared by
//! every backend that runs inside the guest process (the in-guest runtime and
//! LiteInst, SaBRe and e9patch's tool host): which syscalls name a descriptor,
//! how the kernel reads a descriptor argument, what a guest `epoll_wait` on a
//! descriptor it does not have returns, how a guest `close_range` closes
//! everything in its range except the reserved descriptors, and how a private
//! copy of a message's control data is kept from carrying a reserved
//! descriptor in `SCM_RIGHTS` data ([`scm_rights_hide_reserved`]).
//!
//! To the guest a reserved descriptor is not open. Each backend decides which
//! numbers it reserves and keeps its own registry of them; this module only
//! answers questions about a syscall and a number, and runs `close_range`
//! through the caller's raw syscall entry, so it allocates nothing and is safe
//! to call while dispatching a guest syscall.

// Numbers with no entry in the aarch64 generic table (`getdents`,
// `signalfd`, and `epoll_wait` exist there only as `getdents64`,
// `signalfd4`, and `epoll_pwait`) are `None` off x86-64. Callers compare
// with `Some(number) == SYS_...`, so absence can never equal a real
// (even invalid, e.g. -1) input number. `fchmodat2` does exist on
// aarch64 (452); libc's musl table has no constant for it yet, so the
// number is named directly there.
#[cfg(target_arch = "x86_64")]
const SYS_GETDENTS: Option<i64> = Some(libc::SYS_getdents);
#[cfg(not(target_arch = "x86_64"))]
const SYS_GETDENTS: Option<i64> = None;
#[cfg(target_arch = "x86_64")]
const SYS_SIGNALFD: Option<i64> = Some(libc::SYS_signalfd);
#[cfg(not(target_arch = "x86_64"))]
const SYS_SIGNALFD: Option<i64> = None;
#[cfg(target_arch = "x86_64")]
const SYS_EPOLL_WAIT: Option<i64> = Some(libc::SYS_epoll_wait);
#[cfg(not(target_arch = "x86_64"))]
const SYS_EPOLL_WAIT: Option<i64> = None;
#[cfg(target_arch = "x86_64")]
const SYS_FCHMODAT2: i64 = libc::SYS_fchmodat2;
#[cfg(not(target_arch = "x86_64"))]
const SYS_FCHMODAT2: i64 = 452;

/// Syscall argument `index` as the kernel reads a descriptor, a `close_range`
/// bound or its flags: the low 32 bits of the register. Comparing the full
/// register would let `fd | 1 << 32` reach a reserved descriptor.
pub fn descriptor_arg(args: &[u64; 6], index: usize) -> u64 {
    u64::from(args[index] as u32)
}

/// An errno a caller must answer BEFORE any descriptor matching, or
/// `None` to go on to match descriptors. Linux answers some shapes before
/// it looks any descriptor up; answering a descriptor error instead would
/// reveal whether a number the guest does not own is open. Today:
/// `perf_event_open` with a flag outside the pinned Linux 7.1.3 set
/// fails with EINVAL before the group or cgroup lookups
/// (kernel/events/core.c), so that is the answer whenever descriptor
/// protection is active, whether or not any argument names a reserved
/// descriptor, and whether or not its pid argument (a process id without
/// PERF_FLAG_PID_CGROUP, never a descriptor) happens to equal one. Scope,
/// stated plainly: this rejects every flag outside the pinned 7.1.3 set,
/// including a flag a newer kernel supports, whenever protection is
/// active; supporting such a flag needs an explicit ABI/protection
/// review first. Two edges of answering it ourselves: a guest seccomp
/// filter that would have answered these calls, and a kernel built
/// without CONFIG_PERF_EVENTS (which answers ENOSYS), no longer see
/// them while protection is active; and Tool-side (non-guest) calls go
/// through the same refusal. The descriptor refusal's own differences
/// from Linux are named on [`names_descriptor`].
pub fn refusal_errno_before_descriptor_match(number: i64, args: &[u64; 6]) -> Option<i64> {
    if number == libc::SYS_perf_event_open && args[4] & !PERF_FLAGS_DEFINED_AT_LINUX_7_1_3 != 0 {
        Some(i64::from(libc::EINVAL))
    } else {
        None
    }
}

/// Whether syscall `number` with `args` operates on descriptor `fd` through
/// one of its descriptor arguments: reads and writes, fcntl, ioctl, dup, mmap
/// of a file, splice, sendfile, epoll_ctl, perf_event_open's group leader and
/// cgroup, and the other descriptor calls listed below. It does not cover the
/// socket calls ([`socket_call_names_descriptor`]), `close`, `close_range` or
/// epoll readiness ([`epoll_wait_result`]). Callers answer
/// [`refusal_errno_before_descriptor_match`] FIRST: an errno Linux gives
/// before any descriptor lookup (today, an undefined perf_event_open flag)
/// is the answer even where this predicate also matches, and this
/// predicate stays fail-closed by itself for callers that do not.
/// Differences from Linux that the descriptor refusal itself keeps, named:
/// for a reserved group_fd it answers EBADF where Linux would first have
/// answered for the attribute or the caller (perf_copy_attr's EFAULT,
/// E2BIG or EINVAL; exclude_kernel == 0 under a perf_event_paranoid that
/// prohibits kernel profiling, without CAP_PERFMON, EACCES;
/// attr.namespaces without CAP_PERFMON, EACCES; an invalid period or
/// frequency, EINVAL; a full descriptor table, EMFILE).
pub fn names_descriptor(number: i64, args: &[u64; 6], fd: u64) -> bool {
    let is = |index| descriptor_arg(args, index) == fd;
    match number {
        // Numbers absent from this architecture's table (see the Option
        // constants above) name the descriptor only where they exist.
        n if Some(n) == SYS_GETDENTS || Some(n) == SYS_SIGNALFD => is(0),
        libc::SYS_read
        | libc::SYS_readv
        | libc::SYS_pread64
        | libc::SYS_preadv
        | libc::SYS_preadv2
        | libc::SYS_write
        | libc::SYS_writev
        | libc::SYS_pwrite64
        | libc::SYS_pwritev
        | libc::SYS_pwritev2
        | libc::SYS_vmsplice
        | libc::SYS_fcntl
        | libc::SYS_dup
        // Operations that change, lock or describe the open file itself.
        | libc::SYS_ftruncate
        | libc::SYS_fallocate
        | libc::SYS_fchmod
        | libc::SYS_fchown
        | libc::SYS_fsetxattr
        | libc::SYS_fremovexattr
        | libc::SYS_fgetxattr
        | libc::SYS_flistxattr
        | libc::SYS_flock
        | libc::SYS_fsync
        | libc::SYS_fdatasync
        | libc::SYS_sync_file_range
        | libc::SYS_lseek
        | libc::SYS_fstat
        | libc::SYS_fstatfs
        | libc::SYS_fadvise64
        | libc::SYS_readahead
        | libc::SYS_getdents64
        | libc::SYS_syncfs
        | libc::SYS_fchdir
        // Descriptors of special kinds: a reserved number is not one, and to
        // the guest it is not open at all.
        | libc::SYS_signalfd4
        | libc::SYS_timerfd_settime
        | libc::SYS_timerfd_gettime
        | libc::SYS_inotify_add_watch
        | libc::SYS_inotify_rm_watch
        | libc::SYS_fanotify_mark
        | libc::SYS_setns
        | libc::SYS_pidfd_send_signal
        | libc::SYS_process_madvise
        | libc::SYS_process_mrelease
        | libc::SYS_finit_module
        | libc::SYS_fsmount
        | libc::SYS_quotactl_fd
        | libc::SYS_landlock_add_rule
        | libc::SYS_landlock_restrict_self => is(0),
        // ioctl acts on its descriptor, and two perf event commands name a
        // second one by value in argument 2: PERF_EVENT_IOC_SET_OUTPUT, the
        // event whose buffer takes this one's output (-1 for none, which no
        // descriptor is), and PERF_EVENT_IOC_SET_BPF, a BPF program. Linux
        // reads the command as 32 bits and the descriptor as an int. Limit
        // (documented): Linux reads that argument as a descriptor only in
        // perf_ioctl, when argument 0 is a perf event; on any other file
        // the '$' command numbers go to that file's own handler, which
        // typically answers ENOTTY without reading the argument, so this
        // arm can answer EBADF where Linux would answer ENOTTY. A narrower
        // check limited to these two request numbers with a protected
        // argument could use known file-type information; this arm does
        // not, and the difference stands until one is written.
        libc::SYS_ioctl => {
            is(0)
                || (matches!(
                    args[1] as u32,
                    PERF_EVENT_IOC_SET_OUTPUT | PERF_EVENT_IOC_SET_BPF
                ) && is(2))
        }
        // perf_event_open(attr, pid, cpu, group_fd, flags) looks up its group
        // leader unless group_fd is -1, and under PERF_FLAG_PID_CGROUP its pid
        // argument is a cgroup directory's descriptor. With only the flags
        // Linux 7.1.3 defines, a cgroup event with no pid or no cpu fails with
        // EINVAL before either lookup (kernel/events/core.c:13914-13915), so
        // Linux answers that call, whatever group_fd names. A flag 7.1.3 does
        // not define fails there with EINVAL FIRST (:13863-13864), before any
        // descriptor lookup: callers answer that EINVAL first through
        // `refusal_errno_before_descriptor_match`; this predicate still
        // matches a reserved group or cgroup number (never a pid without
        // PID_CGROUP), fail-closed for callers that do not.
        libc::SYS_perf_event_open => {
            let flags = args[4];
            let cgroup = flags & PERF_FLAG_PID_CGROUP != 0;
            let minus_one = |index: usize| args[index] as u32 == u32::MAX;
            if flags & !PERF_FLAGS_DEFINED_AT_LINUX_7_1_3 != 0 {
                // Fail-closed by itself as well: callers answer
                // `refusal_errno_before_descriptor_match` first (EINVAL,
                // Linux's answer), but a caller that only matches
                // descriptors still refuses a reserved group or cgroup
                // number here, never a pid without PID_CGROUP.
                (!minus_one(3) && is(3)) || (cgroup && is(1))
            } else if cgroup && (minus_one(1) || minus_one(2)) {
                false
            } else {
                (!minus_one(3) && is(3)) || (cgroup && is(1))
            }
        }
        libc::SYS_sendfile => is(0) || is(1),
        libc::SYS_epoll_ctl => is(0) || is(2),
        // waitid(P_PIDFD, fd, ...).
        libc::SYS_waitid => args[0] as u32 == 3 && is(1),
        // A file mapping of the descriptor.
        libc::SYS_mmap => args[3] & libc::MAP_ANONYMOUS as u64 == 0 && is(4),
        // dup2 has no aarch64 number (dup3 only there).
        #[cfg(target_arch = "x86_64")]
        libc::SYS_dup2 | libc::SYS_dup3 => is(0) || is(1),
        #[cfg(not(target_arch = "x86_64"))]
        libc::SYS_dup3 => is(0) || is(1),
        libc::SYS_splice | libc::SYS_copy_file_range => is(0) || is(2),
        libc::SYS_tee => is(0) || is(1),
        // The pidfd, and the number it copies from the target's table, which
        // aliases a reserved descriptor when the target is this process or a
        // fork of it.
        libc::SYS_pidfd_getfd => is(0) || is(1),
        // Calls whose descriptor argument is always one.
        libc::SYS_io_uring_enter | libc::SYS_io_uring_register | libc::SYS_fsconfig => is(0),
        // `*at` calls that act on the directory descriptor itself when given
        // `AT_EMPTY_PATH` (glibc's `fstat` is `newfstatat(fd, "", ...,
        // AT_EMPTY_PATH)`), or `utimensat` with a null path. Without either
        // the descriptor is used only for a relative path, which would take a
        // guest-memory read to tell from an absolute one, so those calls are
        // not checked and run as Linux runs them.
        libc::SYS_newfstatat | SYS_FCHMODAT2 => empty_path(args[3]) && is(0),
        libc::SYS_statx | libc::SYS_open_tree => empty_path(args[2]) && is(0),
        libc::SYS_execveat
        | libc::SYS_fchownat
        | libc::SYS_linkat
        | libc::SYS_name_to_handle_at => empty_path(args[4]) && is(0),
        libc::SYS_faccessat2 => empty_path(args[3]) && is(0),
        libc::SYS_utimensat => args[1] == 0 && is(0),
        // fspick(FSPICK_EMPTY_PATH); move_mount(MOVE_MOUNT_F_EMPTY_PATH) for
        // its source and MOVE_MOUNT_T_EMPTY_PATH for its target.
        libc::SYS_fspick => args[2] & FSPICK_EMPTY_PATH != 0 && is(0),
        libc::SYS_move_mount => {
            (args[4] & MOVE_MOUNT_F_EMPTY_PATH != 0 && is(0))
                || (args[4] & MOVE_MOUNT_T_EMPTY_PATH != 0 && is(2))
        }
        _ => false,
    }
}

const FSPICK_EMPTY_PATH: u64 = 0x8;
const MOVE_MOUNT_F_EMPTY_PATH: u64 = 0x4;
const MOVE_MOUNT_T_EMPTY_PATH: u64 = 0x40;
/// `PERF_EVENT_IOC_SET_OUTPUT`, `_IO('$', 5)`.
const PERF_EVENT_IOC_SET_OUTPUT: u32 = 0x2405;
/// `PERF_EVENT_IOC_SET_BPF`, `_IOW('$', 8, __u32)`.
const PERF_EVENT_IOC_SET_BPF: u32 = 0x4004_2408;
/// `PERF_FLAG_PID_CGROUP`.
const PERF_FLAG_PID_CGROUP: u64 = 1 << 2;
/// The `perf_event_open` flags Linux 7.1.3 defines, its `PERF_FLAG_ALL`
/// (kernel/events/core.c:427; include/uapi/linux/perf_event.h:1314-1317):
/// `FD_NO_GROUP`, `FD_OUTPUT`, `PID_CGROUP` and `FD_CLOEXEC`. A later kernel
/// that defines another flag, or that drops the cgroup precondition the rule
/// leaves to Linux (kernel/events/core.c:13914-13915), needs this list, and
/// the rule, reviewed.
const PERF_FLAGS_DEFINED_AT_LINUX_7_1_3: u64 = 0xf;

/// Whether `*at` flags `flags` hold `AT_EMPTY_PATH`.
fn empty_path(flags: u64) -> bool {
    flags & libc::AT_EMPTY_PATH as u64 != 0
}

/// Whether syscall `number` shuts down, configures, connects, or sends or
/// receives on socket `fd`. Backends check these for guest syscalls only, when
/// their own client uses the reserved socket through the same calls.
pub fn socket_call_names_descriptor(number: i64, args: &[u64; 6], fd: u64) -> bool {
    match number {
        libc::SYS_shutdown
        | libc::SYS_getsockopt
        | libc::SYS_setsockopt
        | libc::SYS_sendto
        | libc::SYS_recvfrom
        | libc::SYS_sendmsg
        | libc::SYS_recvmsg
        | libc::SYS_sendmmsg
        | libc::SYS_recvmmsg
        | libc::SYS_connect
        | libc::SYS_bind
        | libc::SYS_listen
        | libc::SYS_accept
        | libc::SYS_accept4
        | libc::SYS_getsockname
        | libc::SYS_getpeername => descriptor_arg(args, 0) == fd,
        _ => false,
    }
}

/// The result Linux gives `epoll_wait`, `epoll_pwait` or `epoll_pwait2` on
/// `fd`, a number the caller does not have open: `EBADF`, after Linux's own
/// `EINVAL` check of the event count. `None` for any other call. (`poll`,
/// `ppoll`, `select` and `pselect6` name descriptors inside guest memory, and
/// `*at` calls use their directory argument only for some paths; checking them
/// would cost correct programs' calls a guest-memory read, so a buggy program
/// that passes a reserved number there is a known limit.)
pub fn epoll_wait_result(number: i64, args: &[u64; 6], fd: u64) -> Option<i64> {
    let is_epoll_wait = number == libc::SYS_epoll_pwait
        || number == libc::SYS_epoll_pwait2
        || Some(number) == SYS_EPOLL_WAIT;
    if is_epoll_wait && descriptor_arg(args, 0) == fd {
        let events = args[2] as i32;
        let most = i32::MAX / core::mem::size_of::<libc::epoll_event>() as i32;
        Some(-i64::from(if events <= 0 || events > most {
            libc::EINVAL
        } else {
            libc::EBADF
        }))
    } else {
        None
    }
}

/// The size of a `cmsghdr` on the 64-bit ABIs: `cmsg_len` (a `size_t`), then
/// `cmsg_level` and `cmsg_type`.
const CMSGHDR_SIZE: usize = 16;

/// In `control`, a private copy of one message's control data that the kernel
/// will read in place of the caller's, replaces with -1 every descriptor an
/// `SCM_RIGHTS` message names that is in `reserved`, and returns how many it
/// replaced. Linux then fails the whole call with EBADF when its walk reaches
/// that descriptor, as for any number the caller does not have open
/// (`scm_fp_copy`), after every check it makes first and before anything of
/// the message is queued.
///
/// The walk is Linux's (`for_each_cmsghdr` and `CMSG_OK` in `__scm_send`): the
/// first header when the data holds a whole one, then each next header
/// `CMSG_ALIGN(cmsg_len)` further on while a whole header fits, stopping at a
/// header that fails `CMSG_OK`, where Linux refuses the message with EINVAL
/// before it reads any later descriptor. Headers of another level or type are
/// left alone: Linux refuses an unknown `SOL_SOCKET` type itself, and other
/// levels belong to the protocol. A negative number is left alone too; Linux
/// answers it with EBADF. Allocates nothing.
pub fn scm_rights_hide_reserved(control: &mut [u8], reserved: &[u64]) -> usize {
    let length = control.len();
    let mut offset = 0;
    let mut hidden = 0;
    while length - offset >= CMSGHDR_SIZE {
        let header = &control[offset..offset + CMSGHDR_SIZE];
        let cmsg_len = u64::from_ne_bytes(header[..8].try_into().unwrap());
        let level = i32::from_ne_bytes(header[8..12].try_into().unwrap());
        let kind = i32::from_ne_bytes(header[12..16].try_into().unwrap());
        // CMSG_OK: at least a header, and no more than the data left.
        if cmsg_len < CMSGHDR_SIZE as u64 || cmsg_len > (length - offset) as u64 {
            break;
        }
        let cmsg_len = cmsg_len as usize;
        if level == libc::SOL_SOCKET && kind == libc::SCM_RIGHTS {
            for index in 0..(cmsg_len - CMSGHDR_SIZE) / 4 {
                let at = offset + CMSGHDR_SIZE + 4 * index;
                let fd = i32::from_ne_bytes(control[at..at + 4].try_into().unwrap());
                if fd >= 0 && reserved.contains(&(fd as u64)) {
                    control[at..at + 4].copy_from_slice(&(-1_i32).to_ne_bytes());
                    hidden += 1;
                }
            }
        }
        // CMSG_ALIGN rounds to the size of a long. The next header must fit
        // whole, which the loop condition checks once offset is in range.
        offset += (cmsg_len + 7) & !7;
        if offset > length {
            break;
        }
    }
    hidden
}

/// Whether a `close_range` with `args` covers one of `reserved`.
pub fn close_range_covers(args: &[u64; 6], reserved: &[u64]) -> bool {
    let (first, last) = (descriptor_arg(args, 0), descriptor_arg(args, 1));
    reserved.iter().any(|&fd| first <= fd && fd <= last)
}

/// The ranges of `[first, last]` that lie between the descriptors of
/// `reserved`, which must be sorted ascending (duplicates are allowed), in
/// order. Empty when `first > last`.
pub fn close_range_gaps(first: u32, last: u32, reserved: &[u64]) -> CloseRangeGaps<'_> {
    CloseRangeGaps {
        next: Some(u64::from(first)),
        last: u64::from(last),
        reserved,
    }
}

/// The iterator [`close_range_gaps`] returns.
pub struct CloseRangeGaps<'a> {
    /// The lowest descriptor not yet covered, or `None` past `u32::MAX`.
    next: Option<u64>,
    last: u64,
    reserved: &'a [u64],
}

impl Iterator for CloseRangeGaps<'_> {
    type Item = (u32, u32);

    fn next(&mut self) -> Option<(u32, u32)> {
        loop {
            let start = self.next?;
            if start > self.last {
                return None;
            }
            match self.reserved.split_first() {
                Some((&fd, rest)) if fd <= self.last => {
                    self.reserved = rest;
                    if fd < start {
                        continue;
                    }
                    self.next = (fd < u64::from(u32::MAX)).then_some(fd + 1);
                    if start < fd {
                        return Some((start as u32, (fd - 1) as u32));
                    }
                }
                _ => {
                    self.next = None;
                    return Some((start as u32, self.last as u32));
                }
            }
        }
    }
}

/// Runs a `close_range` with `args` without closing any of `reserved` (sorted
/// ascending), through `syscall`, the caller's raw syscall entry, which takes a
/// syscall number and its six arguments and returns the kernel's result. The
/// checks come first, in the kernel's order: flags other than
/// `CLOSE_RANGE_UNSHARE` and `CLOSE_RANGE_CLOEXEC`, then `first > last`, both
/// `EINVAL`. `CLOSE_RANGE_UNSHARE` unshares the descriptor table once, and then
/// each gap between the reserved descriptors is closed with the remaining
/// flags. Returns 0, or the first error.
///
/// # Safety
///
/// `args` must be a `close_range` the guest asked for, run in the guest's own
/// descriptor table: every descriptor in its range other than `reserved` is
/// closed. The caller must hold no live owner or borrow (`OwnedFd`, `File`,
/// `BorrowedFd` and the like) of a descriptor the call closes.
pub unsafe fn close_range_sparing(
    args: &[u64; 6],
    reserved: &[u64],
    mut syscall: impl FnMut(i64, [u64; 6]) -> i64,
) -> i64 {
    const CLOSE_RANGE_UNSHARE: u64 = 1 << 1;
    const CLOSE_RANGE_CLOEXEC: u64 = 1 << 2;

    let first = descriptor_arg(args, 0);
    let last = descriptor_arg(args, 1);
    let mut flags = descriptor_arg(args, 2);
    if flags & !(CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC) != 0 || first > last {
        return -i64::from(libc::EINVAL);
    }
    if flags & CLOSE_RANGE_UNSHARE != 0 {
        let result = syscall(libc::SYS_unshare, [libc::CLONE_FILES as u64, 0, 0, 0, 0, 0]);
        if result < 0 {
            return result;
        }
        flags &= !CLOSE_RANGE_UNSHARE;
    }
    for (gap_first, gap_last) in close_range_gaps(first as u32, last as u32, reserved) {
        let result = syscall(
            libc::SYS_close_range,
            [u64::from(gap_first), u64::from(gap_last), flags, 0, 0, 0],
        );
        if result < 0 {
            return result;
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gaps(first: u32, last: u32, reserved: &[u64]) -> Vec<(u32, u32)> {
        close_range_gaps(first, last, reserved).collect()
    }

    #[test]
    fn close_range_gaps_skip_every_reserved_descriptor() {
        assert_eq!(
            gaps(10, 20, &[12, 15, 20]),
            vec![(10, 11), (13, 14), (16, 19)]
        );
        assert_eq!(gaps(10, 12, &[9, 13]), vec![(10, 12)]);
        assert_eq!(gaps(10, 12, &[10, 10, 11]), vec![(12, 12)]);
        assert_eq!(
            gaps(0, u32::MAX, &[1024]),
            vec![(0, 1023), (1025, u32::MAX)]
        );
        assert!(gaps(u32::MAX, u32::MAX, &[u64::from(u32::MAX)]).is_empty());
        assert!(gaps(5, 4, &[]).is_empty());
        assert_eq!(gaps(3, 3, &[]), vec![(3, 3)]);
    }

    #[test]
    fn a_descriptor_argument_is_its_low_32_bits() {
        let args = [1024 | (1 << 32), 0, 0, 0, 0, 0];
        assert_eq!(descriptor_arg(&args, 0), 1024);
        assert!(names_descriptor(libc::SYS_read, &args, 1024));
        assert!(socket_call_names_descriptor(libc::SYS_sendto, &args, 1024));
    }

    /// Control data built from (level, type, payload words) entries, each
    /// header's `cmsg_len` covering its payload and each entry starting
    /// `CMSG_ALIGN`ed, as a caller lays it out.
    fn control_data(entries: &[(i32, i32, &[i32])]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for &(level, kind, words) in entries {
            let start = bytes.len();
            bytes.extend_from_slice(&((CMSGHDR_SIZE + 4 * words.len()) as u64).to_ne_bytes());
            bytes.extend_from_slice(&level.to_ne_bytes());
            bytes.extend_from_slice(&kind.to_ne_bytes());
            for word in words {
                bytes.extend_from_slice(&word.to_ne_bytes());
            }
            bytes.resize(start + ((bytes.len() - start + 7) & !7), 0);
        }
        bytes
    }

    fn words_at(control: &[u8], offset: usize, count: usize) -> Vec<i32> {
        (0..count)
            .map(|index| {
                let at = offset + 4 * index;
                i32::from_ne_bytes(control[at..at + 4].try_into().unwrap())
            })
            .collect()
    }

    #[test]
    fn scm_rights_hides_only_reserved_descriptors() {
        let (sol, rights) = (libc::SOL_SOCKET, libc::SCM_RIGHTS);
        let mut control = control_data(&[(sol, rights, &[3, 1025, 4, 1026])]);
        assert_eq!(scm_rights_hide_reserved(&mut control, &[1025, 1026]), 2);
        assert_eq!(words_at(&control, CMSGHDR_SIZE, 4), [3, -1, 4, -1]);
        // Nothing reserved named: unchanged.
        let mut clean = control_data(&[(sol, rights, &[3, 4])]);
        let before = clean.clone();
        assert_eq!(scm_rights_hide_reserved(&mut clean, &[1025]), 0);
        assert_eq!(clean, before);
        // A negative number is Linux's to refuse.
        let mut negative = control_data(&[(sol, rights, &[-5])]);
        assert_eq!(scm_rights_hide_reserved(&mut negative, &[u64::MAX]), 0);
        assert_eq!(words_at(&negative, CMSGHDR_SIZE, 1), [-5]);
    }

    #[test]
    fn other_levels_and_types_are_left_alone() {
        // SCM_CREDENTIALS (2) whose words equal a reserved number, and a
        // protocol level's option: neither is SCM_RIGHTS data.
        let mut control = control_data(&[
            (libc::SOL_SOCKET, libc::SCM_CREDENTIALS, &[1025, 1025, 1025]),
            (libc::IPPROTO_IP, libc::SCM_RIGHTS, &[1025]),
            (libc::SOL_SOCKET, libc::SCM_RIGHTS, &[1025]),
        ]);
        assert_eq!(scm_rights_hide_reserved(&mut control, &[1025]), 1);
        assert_eq!(words_at(&control, CMSGHDR_SIZE, 3), [1025, 1025, 1025]);
        assert_eq!(words_at(&control, 32 + CMSGHDR_SIZE, 1), [1025]);
        assert_eq!(words_at(&control, 56 + CMSGHDR_SIZE, 1), [-1]);
    }

    #[test]
    fn the_walk_steps_by_cmsg_align() {
        // One descriptor makes cmsg_len 20; the next header starts at 24.
        let mut control = control_data(&[
            (libc::SOL_SOCKET, libc::SCM_RIGHTS, &[7]),
            (libc::SOL_SOCKET, libc::SCM_RIGHTS, &[1025, 8]),
        ]);
        assert_eq!(control.len(), 24 + 24);
        assert_eq!(scm_rights_hide_reserved(&mut control, &[1025]), 1);
        assert_eq!(words_at(&control, 24 + CMSGHDR_SIZE, 2), [-1, 8]);
    }

    #[test]
    fn the_walk_stops_where_linux_refuses_a_header() {
        let mut control = control_data(&[
            (libc::SOL_SOCKET, libc::SCM_RIGHTS, &[1025]),
            (libc::SOL_SOCKET, libc::SCM_RIGHTS, &[1025]),
        ]);
        // The second header claims more than the data holds (CMSG_OK fails):
        // Linux refuses there with EINVAL, so its descriptor is never read.
        let second = 24;
        control[second..second + 8].copy_from_slice(&64_u64.to_ne_bytes());
        assert_eq!(scm_rights_hide_reserved(&mut control, &[1025]), 1);
        assert_eq!(words_at(&control, second + CMSGHDR_SIZE, 1), [1025]);
        // A cmsg_len shorter than a header fails CMSG_OK too.
        let mut short = control_data(&[(libc::SOL_SOCKET, libc::SCM_RIGHTS, &[1025])]);
        short[..8].copy_from_slice(&8_u64.to_ne_bytes());
        assert_eq!(scm_rights_hide_reserved(&mut short, &[1025]), 0);
        // Data shorter than one header holds no header.
        let mut tiny = vec![0_u8; CMSGHDR_SIZE - 1];
        assert_eq!(scm_rights_hide_reserved(&mut tiny, &[0]), 0);
        // A huge cmsg_len never wraps the offset.
        let mut huge = control_data(&[(libc::SOL_SOCKET, libc::SCM_RIGHTS, &[1025])]);
        huge[..8].copy_from_slice(&u64::MAX.to_ne_bytes());
        assert_eq!(scm_rights_hide_reserved(&mut huge, &[1025]), 0);
    }

    #[test]
    fn a_perf_event_names_its_group_leader_and_cgroup() {
        let open = libc::SYS_perf_event_open;
        let none = u64::from(u32::MAX);
        let cgroup = PERF_FLAG_PID_CGROUP;
        let defined = PERF_FLAGS_DEFINED_AT_LINUX_7_1_3;
        // perf_event_open(attr, pid 0, cpu -1, group_fd 7, flags).
        assert!(names_descriptor(open, &[0, 0, none, 7, 0, 0], 7));
        // Every defined flag but PID_CGROUP keeps the leader named;
        // PERF_FLAG_FD_OUTPUT sends the new event's output to the leader's
        // buffer. All four, in a cgroup shape Linux accepts (pid a cgroup
        // directory's descriptor, cpu 0), name it too.
        assert!(names_descriptor(
            open,
            &[0, 0, none, 7, defined & !cgroup, 0],
            7
        ));
        assert!(names_descriptor(open, &[0, 5, 0, 7, defined, 0], 7));
        // Linux reads group_fd as an int.
        assert!(names_descriptor(open, &[0, 0, none, 7 | 1 << 32, 0, 0], 7));
        // No group: not named.
        assert!(!names_descriptor(open, &[0, 0, none, none, 0, 0], 7));
        assert!(!names_descriptor(open, &[0, 0, none, u64::MAX, 0, 0], 7));
        // Under PERF_FLAG_PID_CGROUP the pid argument is a cgroup directory.
        assert!(names_descriptor(open, &[0, 7, 0, none, cgroup, 0], 7));
        assert!(names_descriptor(
            open,
            &[0, 7 | 1 << 32, 0, none, cgroup, 0],
            7
        ));
        // Without the flag it is a pid.
        assert!(!names_descriptor(open, &[0, 7, 0, none, 0, 0], 7));
        // The attr pointer and the cpu are never descriptors.
        assert!(!names_descriptor(open, &[7, 0, 7, none, 0, 0], 7));
    }

    /// A cgroup event with no pid or no cpu fails with EINVAL before Linux
    /// looks up either descriptor (kernel/events/core.c:13914-13915), so it is
    /// left to Linux even when group_fd or the cgroup names a reserved number.
    #[test]
    fn a_cgroup_event_linux_refuses_first_is_left_to_linux() {
        let open = libc::SYS_perf_event_open;
        let none = u64::from(u32::MAX);
        let cgroup = PERF_FLAG_PID_CGROUP;
        // Both register spellings of int -1.
        for minus_one in [none, u64::MAX] {
            // No cpu, with a reserved group leader (pid 0 or a cgroup).
            assert!(!names_descriptor(open, &[0, 0, minus_one, 7, cgroup, 0], 7));
            assert!(!names_descriptor(open, &[0, 5, minus_one, 7, cgroup, 0], 7));
            // No pid, with a reserved group leader.
            assert!(!names_descriptor(open, &[0, minus_one, 0, 7, cgroup, 0], 7));
            // No cpu, with the cgroup itself reserved, with and without a leader.
            assert!(!names_descriptor(
                open,
                &[0, 7, minus_one, none, cgroup, 0],
                7
            ));
            assert!(!names_descriptor(open, &[0, 7, minus_one, 7, cgroup, 0], 7));
            // Every other defined flag too.
            let all = PERF_FLAGS_DEFINED_AT_LINUX_7_1_3;
            assert!(!names_descriptor(open, &[0, 0, minus_one, 7, all, 0], 7));
        }
        // cpu is -1 here, so the carve-out above answers before group_fd
        // is read; this asserts only that shape. (High register bits on
        // group_fd itself are witnessed in the group-leader cases above.)
        assert!(!names_descriptor(
            open,
            &[0, 0, none, 7 | 1 << 32, cgroup, 0],
            7
        ));
    }

    /// A flag Linux 7.1.3 does not define fails there with EINVAL before
    /// either lookup. So with one, the wired answer is EINVAL whether or
    /// not a number is reserved, and pid without PID_CGROUP (a process
    /// id, never a descriptor) refuses nothing. The predicate also stays
    /// fail-closed by itself for a reserved group or cgroup number, for
    /// any caller that does not take the early errno first.
    /// This is a UNIT regression for that ordering (it calls only the
    /// helper and the predicate, with no attribute object and no kernel
    /// call); it is not a native Linux comparison. The native comparison
    /// lives in protect.rs's
    /// an_undefined_perf_flag_is_answered_einval_before_matching, which
    /// issues the same argument sets natively with a valid attribute.
    #[test]
    fn an_undefined_perf_flag_answers_einval_before_any_descriptor() {
        let open = libc::SYS_perf_event_open;
        let none = u64::from(u32::MAX);
        let cgroup = PERF_FLAG_PID_CGROUP;
        for flag in [1_u64 << 4, 1 << 31, 1 << 32, 1 << 63] {
            assert_eq!(flag & PERF_FLAGS_DEFINED_AT_LINUX_7_1_3, 0);
            // (args, names the reserved descriptor 7 through group/cgroup)
            for (args, names_reserved) in [
                ([0, 0, none, 7, flag, 0], true),
                ([0, 0, none, 7 | 1 << 32, flag | 0xb, 0], true),
                ([0, 0, none, 7, flag | cgroup, 0], true),
                ([0, 7, none, none, flag | cgroup, 0], true),
                ([0, 7, 0, none, flag | cgroup, 0], true),
                // The pid argument without PID_CGROUP: a process id.
                ([0, 7, 0, none, flag, 0], false),
                // Nothing reserved named.
                ([0, 0, none, none, flag, 0], false),
                ([0, 8, 0, 9, flag | cgroup, 0], false),
            ] {
                assert_eq!(
                    refusal_errno_before_descriptor_match(open, &args),
                    Some(i64::from(libc::EINVAL))
                );
                assert_eq!(names_descriptor(open, &args, 7), names_reserved);
            }
        }
        // With only defined flags there is no early errno, and matching
        // proceeds exactly as before.
        assert_eq!(
            refusal_errno_before_descriptor_match(open, &[0, 0, none, 7, 0xb, 0]),
            None
        );
        assert!(names_descriptor(open, &[0, 0, none, 7, 0xb, 0], 7));
    }

    #[test]
    fn perf_set_output_and_set_bpf_name_their_argument() {
        let ioctl = libc::SYS_ioctl;
        let set_output = u64::from(PERF_EVENT_IOC_SET_OUTPUT);
        let set_bpf = u64::from(PERF_EVENT_IOC_SET_BPF);
        // The event itself, under any command.
        assert!(names_descriptor(ioctl, &[7, 0x2401, 0, 0, 0, 0], 7));
        // SET_OUTPUT and SET_BPF name their argument; Linux reads the command
        // as 32 bits and the descriptor as an int.
        assert!(names_descriptor(ioctl, &[3, set_output, 7, 0, 0, 0], 7));
        assert!(names_descriptor(ioctl, &[3, set_bpf, 7, 0, 0, 0], 7));
        assert!(names_descriptor(
            ioctl,
            &[3, set_output | 1 << 32, 7 | 1 << 32, 0, 0, 0],
            7
        ));
        // SET_OUTPUT with -1 clears the redirect and names nothing.
        assert!(!names_descriptor(
            ioctl,
            &[3, set_output, u64::MAX, 0, 0, 0],
            7
        ));
        // Other perf commands' argument is a flag, a value or a pointer:
        // ENABLE, DISABLE, RESET, PERIOD, ID and PAUSE_OUTPUT.
        for command in [
            0x2400u64,
            0x2401,
            0x2403,
            0x4008_2404,
            0x8008_2407,
            0x4004_2409,
        ] {
            assert!(
                !names_descriptor(ioctl, &[3, command, 7, 0, 0, 0], 7),
                "{command:#x}"
            );
        }
    }

    #[test]
    fn only_a_file_mapping_names_its_descriptor() {
        let file = [0, 4096, 1, libc::MAP_PRIVATE as u64, 7, 0];
        let anonymous = [
            0,
            4096,
            1,
            (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64,
            7,
            0,
        ];
        assert!(names_descriptor(libc::SYS_mmap, &file, 7));
        assert!(!names_descriptor(libc::SYS_mmap, &anonymous, 7));
    }

    #[test]
    fn an_at_call_names_its_descriptor_only_when_it_acts_on_it() {
        let empty = libc::AT_EMPTY_PATH as u64;
        // glibc's fstat.
        assert!(names_descriptor(
            libc::SYS_newfstatat,
            &[9, 0, 0, empty, 0, 0],
            9
        ));
        // A path relative to, or ignoring, the descriptor: run as Linux runs it.
        assert!(!names_descriptor(
            libc::SYS_newfstatat,
            &[9, 0, 0, 0, 0, 0],
            9
        ));
        assert!(!names_descriptor(libc::SYS_openat, &[9, 0, 0, 0, 0, 0], 9));
        assert!(names_descriptor(
            libc::SYS_statx,
            &[9, 0, empty, 0, 0, 0],
            9
        ));
        assert!(names_descriptor(
            libc::SYS_execveat,
            &[9, 0, 0, 0, empty, 0],
            9
        ));
        assert!(names_descriptor(
            libc::SYS_utimensat,
            &[9, 0, 0, 0, 0, 0],
            9
        ));
        assert!(!names_descriptor(
            libc::SYS_utimensat,
            &[9, 0x1000, 0, 0, 0, 0],
            9
        ));
        assert!(names_descriptor(
            libc::SYS_move_mount,
            &[0, 0, 9, 0, 0x40, 0],
            9
        ));
        assert!(!names_descriptor(
            libc::SYS_move_mount,
            &[0, 0, 9, 0, 0x4, 0],
            9
        ));
        assert!(names_descriptor(
            libc::SYS_io_uring_enter,
            &[9, 0, 0, 0, 0, 0],
            9
        ));
        // pidfd_getfd's copied number.
        assert!(names_descriptor(
            libc::SYS_pidfd_getfd,
            &[3, 9, 0, 0, 0, 0],
            9
        ));
    }

    #[test]
    fn epoll_wait_on_a_reserved_descriptor_fails_as_linux_does() {
        // epoll_pwait exists on every architecture; epoll_wait itself is
        // x86-only, so its positives run only there. The pwait positives
        // must hold everywhere the family is recognized.
        for wait in [libc::SYS_epoll_pwait, libc::SYS_epoll_pwait2] {
            assert_eq!(
                epoll_wait_result(wait, &[9, 0, 8, 0, 0, 0], 9),
                Some(-i64::from(libc::EBADF)),
                "{wait}"
            );
            assert_eq!(
                epoll_wait_result(wait, &[9, 0, 0, 0, 0, 0], 9),
                Some(-i64::from(libc::EINVAL)),
                "{wait}"
            );
        }
        #[cfg(target_arch = "x86_64")]
        {
            assert_eq!(
                epoll_wait_result(libc::SYS_epoll_wait, &[9, 0, 8, 0, 0, 0], 9),
                Some(-i64::from(libc::EBADF))
            );
            assert_eq!(
                epoll_wait_result(libc::SYS_epoll_wait, &[9, 0, 0, 0, 0, 0], 9),
                Some(-i64::from(libc::EINVAL))
            );
            assert_eq!(
                epoll_wait_result(libc::SYS_epoll_wait, &[8, 0, 8, 0, 0, 0], 9),
                None
            );
        }
        assert_eq!(
            epoll_wait_result(libc::SYS_epoll_pwait, &[8, 0, 8, 0, 0, 0], 9),
            None
        );
        // An invalid or unknown number is not an epoll wait anywhere:
        // absence must never be encoded as a matchable sentinel value.
        for unknown in [-1, i64::MAX] {
            assert_eq!(epoll_wait_result(unknown, &[9, 0, 8, 0, 0, 0], 9), None);
            assert!(!names_descriptor(unknown, &[9, 0, 8, 0, 0, 0], 9));
        }
    }

    #[test]
    fn close_range_sparing_checks_then_closes_each_gap() {
        let mut calls = Vec::new();
        let result = unsafe {
            close_range_sparing(
                &[10, 20, (1 << 1) | (1 << 2), 0, 0, 0],
                &[12, 15],
                |n, a| {
                    calls.push((n, a[0], a[1], a[2]));
                    0
                },
            )
        };
        assert_eq!(result, 0);
        assert_eq!(
            calls,
            vec![
                (libc::SYS_unshare, libc::CLONE_FILES as u64, 0, 0),
                (libc::SYS_close_range, 10, 11, 1 << 2),
                (libc::SYS_close_range, 13, 14, 1 << 2),
                (libc::SYS_close_range, 16, 20, 1 << 2),
            ]
        );
        let refuse = |args: [u64; 6]| unsafe {
            close_range_sparing(&args, &[12], |_, _| panic!("no syscall may run"))
        };
        assert_eq!(refuse([10, 20, 1, 0, 0, 0]), -i64::from(libc::EINVAL));
        assert_eq!(refuse([20, 10, 0, 0, 0, 0]), -i64::from(libc::EINVAL));
    }

    #[test]
    fn close_range_sparing_stops_at_the_first_error() {
        let mut calls = 0;
        let result = unsafe {
            close_range_sparing(&[10, 20, 0, 0, 0, 0], &[12], |_, _| {
                calls += 1;
                -i64::from(libc::EPERM)
            })
        };
        assert_eq!((result, calls), (-i64::from(libc::EPERM), 1));
    }
}
