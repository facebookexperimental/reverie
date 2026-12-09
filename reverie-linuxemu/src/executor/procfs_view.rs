/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The run's procfs as a task whose root `chroot` changed reaches it.
//!
//! The executor answers the guest's `/proc` by its spellings in the
//! executor's own root: its synthetic files (`proc`), and a task's
//! descriptor and executable links (`crate::proc_mechanics`). A task whose
//! root `chroot` changed reaches the same procfs through the mount its root
//! holds: after `mount --rbind / R` and `chroot R`, its `/proc` is `R/proc`,
//! a copy of the executor's `/proc` mount, and Linux shows the same files
//! there (one procfs superblock per PID namespace and mount options,
//! fs/proc/root.c `proc_get_tree`).
//!
//! [`executor_spelling`] finds, for an absolute name of such a task, where
//! its lookup in that root enters the run's procfs, and spells the name as
//! the executor's root does: `/proc`, then the root within procfs of the
//! mount it entered, then the rest of the name. The lookup is made
//! component by component from the root's handle, with Linux's rules for a
//! chrooted task (`RESOLVE_IN_ROOT`): `..` at the root stays there, and a
//! symbolic link met on the way is followed, an absolute one from the root.
//! It stops where it enters the run's procfs, before any name inside it is
//! looked up: procfs's own links (`self`, a task's descriptors) name the
//! executor's host process, not the guest's task, so the rest is taken as
//! the spelling's tail.
//!
//! A name whose lookup enters no mount of the run's procfs has no such
//! spelling, and is looked up in the root as any name is, where the procfs
//! backstop answers for any procfs it reaches (`ensure_path_object_allowed`):
//! another procfs (a `mount -t proc` instance), and a tail that climbs out of
//! procfs again with `..`, whose meaning a lexical tail cannot keep.

use std::collections::VecDeque;
use std::os::fd::AsRawFd;
use std::os::fd::FromRawFd;
use std::os::fd::OwnedFd;
use std::os::fd::RawFd;
use std::sync::OnceLock;

use super::root::RESOLVE_IN_ROOT;

/// openat2's `RESOLVE_NO_MAGICLINKS` (include/uapi/linux/openat2.h).
const RESOLVE_NO_MAGICLINKS: u64 = 0x02;

/// Linux's limit on the symbolic links one lookup follows (`MAXSYMLINKS`,
/// include/linux/namei.h).
const MAX_SYMLINKS: usize = 40;

/// The device and root inode of the run's procfs: the executor's own `/proc`
/// (`crate::host_proc::handle`), read once. `None` where it cannot be
/// opened, and no name is then viewed through procfs.
fn run_procfs() -> Option<(u64, u64)> {
    static RUN_PROCFS: OnceLock<Option<(u64, u64)>> = OnceLock::new();
    *RUN_PROCFS.get_or_init(|| {
        let handle = crate::host_proc::handle()?;
        let stat = fstat(handle)?;
        Some((stat.st_dev, stat.st_ino))
    })
}

/// `fstat` of host descriptor `fd`.
fn fstat(fd: RawFd) -> Option<libc::stat> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: stat is writable for one stat; fd is the caller's.
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: fstat initialized stat on success.
    Some(unsafe { stat.assume_init() })
}

/// Whether the file host descriptor `fd` is open on is on a procfs.
fn on_procfs(fd: RawFd) -> bool {
    let mut fs = std::mem::MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: fs is writable for one statfs; fd is the caller's.
    if unsafe { libc::fstatfs(fd, fs.as_mut_ptr()) } != 0 {
        return false;
    }
    // SAFETY: fstatfs initialized fs on success.
    unsafe { fs.assume_init() }.f_type == libc::PROC_SUPER_MAGIC
}

/// An `O_PATH` handle on `name`, looked up below the root `root` with
/// Linux's rules for a chrooted task and no magic link followed; the final
/// component is not followed where `nofollow`.
fn open_in_root(root: RawFd, name: &[u8], nofollow: bool) -> Option<OwnedFd> {
    let name = std::ffi::CString::new(if name.is_empty() { b"." } else { name }).ok()?;
    let mut flags = (libc::O_PATH | libc::O_CLOEXEC) as u64;
    if nofollow {
        flags |= libc::O_NOFOLLOW as u64;
    }
    let how = super::OpenHow {
        flags,
        mode: 0,
        resolve: RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS,
    };
    // SAFETY: name and how are live for the call; Linux validates the rest.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root,
            name.as_ptr(),
            &how,
            std::mem::size_of::<super::OpenHow>(),
        )
    };
    // SAFETY: openat2 returned a new descriptor this owns.
    (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// The target of the symbolic link host descriptor `link` is open on
/// (`O_PATH|O_NOFOLLOW`).
fn read_link(link: RawFd) -> Option<Vec<u8>> {
    let mut buffer = vec![0u8; libc::PATH_MAX as usize];
    // SAFETY: the empty name reads the link the descriptor is open on; the
    // buffer is writable for its length.
    let count =
        unsafe { libc::readlinkat(link, c"".as_ptr(), buffer.as_mut_ptr().cast(), buffer.len()) };
    if count < 0 {
        return None;
    }
    buffer.truncate(count as usize);
    Some(buffer)
}

/// The root within procfs of the mount host descriptor `entry` is open on,
/// the root of a mount of the run's procfs (`stat` is its `fstat`): empty for
/// procfs's own root, as `/proc` and a bind or copy of it have; otherwise the
/// root the calling thread's mount table lists for that mount (a bind of a
/// directory below `/proc`). The calling host thread is the task's, in its
/// mount namespace.
fn mount_root_within_procfs(entry: RawFd, stat: &libc::stat, root_inode: u64) -> Option<Vec<u8>> {
    if stat.st_ino == root_inode {
        return Some(Vec::new());
    }
    let mut status = std::mem::MaybeUninit::<libc::statx>::zeroed();
    // SAFETY: statx of the descriptor itself writes at most one statx, read
    // only on success.
    if unsafe {
        libc::statx(
            entry,
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_MNT_ID,
            status.as_mut_ptr(),
        )
    } != 0
    {
        return None;
    }
    // SAFETY: statx succeeded.
    let status = unsafe { status.assume_init() };
    if status.stx_mask & libc::STATX_MNT_ID == 0 {
        return None;
    }
    let contents = crate::host_proc::read("thread-self/mountinfo").ok()?;
    let rows = reverie_proc_grammar::parse_mountinfo(&contents).ok()?;
    let row = rows
        .into_iter()
        .find(|row| row.mount_id == status.stx_mnt_id)?;
    (row.root.first() == Some(&b'/')).then(|| {
        let mut root = row.root;
        while root.last() == Some(&b'/') {
            root.pop();
        }
        root
    })
}

/// The components of `name`, in order, without the empty ones and `.`.
fn components(name: &[u8]) -> impl DoubleEndedIterator<Item = &[u8]> {
    name.split(|byte| *byte == b'/')
        .filter(|component| !component.is_empty() && *component != b".")
}

/// The spelling in the executor's root of the absolute name `path`, of a
/// task whose root is the host directory `root`, where its lookup enters a
/// mount of the run's procfs (see the module documentation). `None` for a
/// relative name, and where the lookup enters no mount of the run's procfs,
/// fails before it does, or enters it where its tail would climb out again
/// (`..`).
pub(super) fn procfs_spelling_in_root(root: RawFd, path: &[u8]) -> Option<Vec<u8>> {
    if !path.starts_with(b"/") {
        return None;
    }
    let (device, root_inode) = run_procfs()?;
    // Most names reach no procfs: one lookup of the whole name, which ends on
    // another file system, says so. A lookup that fails, or ends on a procfs,
    // is walked.
    if let Some(whole) = open_in_root(root, &path[1..], false)
        && !on_procfs(whole.as_raw_fd())
    {
        return None;
    }
    // A root that is itself on procfs (`chroot /proc`) has no spelling here.
    if fstat(root)?.st_dev == device {
        return None;
    }
    let mut walked: Vec<Vec<u8>> = Vec::new();
    let mut pending: VecDeque<Vec<u8>> = components(path).map(<[u8]>::to_vec).collect();
    let mut links = 0;
    while let Some(component) = pending.pop_front() {
        if component == b".." {
            walked.pop();
            continue;
        }
        walked.push(component);
        let name = walked.join(&b'/');
        let entry = open_in_root(root, &name, true)?;
        let stat = fstat(entry.as_raw_fd())?;
        if stat.st_dev == device {
            // The lookup enters the run's procfs here, at the root of a mount
            // of it: its parent is on another file system.
            if pending.iter().any(|component| component == b"..") {
                return None;
            }
            let mut spelling = b"/proc".to_vec();
            spelling.extend(mount_root_within_procfs(
                entry.as_raw_fd(),
                &stat,
                root_inode,
            )?);
            for component in pending {
                spelling.push(b'/');
                spelling.extend(component);
            }
            return Some(spelling);
        }
        match stat.st_mode & libc::S_IFMT {
            libc::S_IFDIR => {}
            libc::S_IFLNK => {
                // Another procfs's links name the executor's host process.
                links += 1;
                if links > MAX_SYMLINKS || on_procfs(entry.as_raw_fd()) {
                    return None;
                }
                let target = read_link(entry.as_raw_fd())?;
                walked.pop();
                if target.starts_with(b"/") {
                    walked.clear();
                }
                for component in components(&target).rev() {
                    pending.push_front(component.to_vec());
                }
            }
            // A file that is no directory ends the lookup outside procfs.
            _ => return None,
        }
    }
    None
}

/// The spelling of the absolute guest name `path` in the executor's root:
/// the name itself while the task's root is the executor's, and under a root
/// `chroot` changed, its spelling through the run's procfs mount it enters
/// ([`procfs_spelling_in_root`]), if it enters one.
pub(super) fn executor_spelling<'a>(
    state: &super::LoadedStaticElf,
    path: &'a [u8],
) -> Option<std::borrow::Cow<'a, [u8]>> {
    match super::root::guest_root_fd(state) {
        None => Some(std::borrow::Cow::Borrowed(path)),
        Some(root) => procfs_spelling_in_root(root, path).map(std::borrow::Cow::Owned),
    }
}

/// The procfs magic link that stopped a lookup of `path` from `host_dirfd`,
/// made with `resolve` (which holds `RESOLVE_NO_MAGICLINKS`), where that
/// lookup failed with ELOOP: an `O_PATH` handle on the link itself, the
/// first component of `path` that is a symbolic link on a procfs and cannot
/// be followed with `resolve` (a task's descriptor, `cwd`, `root` or `exe`
/// link, a namespace link). The final component counts only where the lookup
/// follows it (`follows_final`), as `O_NOFOLLOW` answers ELOOP for any final
/// link on Linux too. `None` where no such link stopped it: a loop of
/// symbolic links, whose ELOOP is Linux's.
pub(super) fn unfollowed_procfs_link(
    host_dirfd: RawFd,
    path: &std::ffi::CStr,
    resolve: u64,
    follows_final: bool,
) -> Option<OwnedFd> {
    let bytes = path.to_bytes();
    let open = |prefix: &[u8], nofollow: bool| -> Result<OwnedFd, i32> {
        let prefix = std::ffi::CString::new(prefix).map_err(|_| libc::EINVAL)?;
        let mut flags = (libc::O_PATH | libc::O_CLOEXEC) as u64;
        if nofollow {
            flags |= libc::O_NOFOLLOW as u64;
        }
        let how = super::OpenHow {
            flags,
            mode: 0,
            resolve,
        };
        // SAFETY: prefix and how are live for the call; Linux validates the
        // descriptor and flags.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                host_dirfd,
                prefix.as_ptr(),
                &how,
                std::mem::size_of::<super::OpenHow>(),
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO));
        }
        // SAFETY: openat2 returned a new descriptor this owns.
        Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
    };
    let ends = bytes
        .iter()
        .enumerate()
        .filter(|(index, byte)| **byte == b'/' && *index > 0 && bytes[index - 1] != b'/')
        .map(|(index, _)| index)
        .chain((!bytes.ends_with(b"/")).then_some(bytes.len()));
    for end in ends {
        if end == bytes.len() && !follows_final {
            return None;
        }
        let prefix = &bytes[..end];
        let link = open(prefix, true).ok()?;
        let stat = fstat(link.as_raw_fd())?;
        if stat.st_mode & libc::S_IFMT == libc::S_IFLNK
            && on_procfs(link.as_raw_fd())
            && open(prefix, false).err() == Some(libc::ELOOP)
        {
            return Some(link);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd;

    use super::procfs_spelling_in_root;

    /// The host's own root as a changed root (`chroot("/")`): a name whose
    /// lookup enters `/proc` is spelled there with its tail kept, `self`
    /// included, which is not looked up; one through the symbolic link
    /// `/dev/fd` is spelled through the link's target; one whose tail climbs
    /// out of procfs again, or that reaches no procfs, has no spelling.
    #[test]
    fn a_name_is_spelled_through_the_procfs_mount_its_lookup_enters() {
        let root = std::fs::File::open("/").unwrap();
        let root = root.as_raw_fd();
        let spelled = |path: &[u8]| procfs_spelling_in_root(root, path);
        assert_eq!(spelled(b"/proc").as_deref(), Some(&b"/proc"[..]));
        assert_eq!(
            spelled(b"//proc/./self/status").as_deref(),
            Some(&b"/proc/self/status"[..])
        );
        assert_eq!(
            spelled(b"/proc/999999999/status").as_deref(),
            Some(&b"/proc/999999999/status"[..])
        );
        if std::fs::read_link("/dev/fd")
            .is_ok_and(|target| target == std::path::Path::new("/proc/self/fd"))
        {
            assert_eq!(
                spelled(b"/dev/fd/0").as_deref(),
                Some(&b"/proc/self/fd/0"[..])
            );
        }
        assert_eq!(spelled(b"/proc/self/fd/0/.."), None);
        assert_eq!(spelled(b"/proc/../etc"), None);
        assert_eq!(spelled(b"/etc"), None);
        assert_eq!(spelled(b"proc/self"), None);
    }

    /// A changed root without `/proc`: an absolute symbolic link to `/proc`
    /// is followed from that root, as Linux follows it for a chrooted task,
    /// and so reaches no procfs; from the host's root the same link does.
    #[test]
    fn an_absolute_link_is_followed_from_the_changed_root() {
        let directory = std::env::temp_dir().join(format!(
            "reverie-procfs-view-absolute-link-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let link = directory.join("hostproc");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink("/proc", &link).unwrap();
        let changed = std::fs::File::open(&directory).unwrap();
        assert_eq!(
            procfs_spelling_in_root(changed.as_raw_fd(), b"/hostproc/self/status"),
            None
        );
        let host = std::fs::File::open("/").unwrap();
        let through_host = [
            directory.as_os_str().as_encoded_bytes(),
            b"/hostproc/self/status",
        ]
        .concat();
        let spelled = procfs_spelling_in_root(host.as_raw_fd(), &through_host);
        std::fs::remove_file(&link).unwrap();
        std::fs::remove_dir(&directory).unwrap();
        assert_eq!(spelled.as_deref(), Some(&b"/proc/self/status"[..]));
    }
}
