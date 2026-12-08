/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The links of a task's `/proc/<pid>/ns` directory (fs/proc/namespaces.c),
//! followed: the nsfs file of the namespace each names (fs/nsfs.c), which a
//! `stat` that follows the link reports as Linux's nsfs inode does
//! (`S_IFREG | 0444`, one link, no size, the namespace's inode number on
//! nsfs's device).
//!
//! A task's calls run on a host thread of its own, which carries the task's
//! mount, IPC and cgroup namespaces (`mount_ns`), and the run's network, time,
//! user and UTS namespaces, which no task here leaves: a clone or unshare of
//! the first three is refused, and Detcore keeps the UTS namespace itself. A
//! link of those kinds leads to the host thread's own namespace, which this
//! follows through the supervisor's `/proc` (`crate::host_proc`). A PID
//! namespace below the run's outermost one is this provider's (`pid_ns`),
//! with no host namespace behind it: its links lead to the nsfs file of the
//! outermost one, the host thread's, shown under the inode number this
//! provider gave the namespace (`pid_ns::PidNamespace`).

use super::*;

/// The links of a task's `ns` directory (fs/proc/namespaces.c `ns_entries`).
const NAMESPACE_LINKS: [&[u8]; 10] = [
    b"net",
    b"uts",
    b"ipc",
    b"pid",
    b"pid_for_children",
    b"user",
    b"mnt",
    b"cgroup",
    b"time",
    b"time_for_children",
];

/// The diagnostic of this provider's refusal of another process's
/// namespace link.
pub(crate) const OTHER_PROCESS_NAMESPACE_LINK_REFUSAL: &str = "KVM: a stat that follows \
     another process's namespace link (/proc/<pid>/ns/<name>) is refused: this provider \
     presents the caller's own process's links only";

/// The diagnostic of this provider's refusal of another thread's namespace
/// link once the threads of the caller's process may be in different
/// namespaces.
pub(crate) const SPLIT_THREAD_NAMESPACE_LINK_REFUSAL: &str = "KVM: a stat that follows \
     another thread's namespace link is refused once a thread of the process changed its \
     namespaces alone (unshare): this provider presents the calling thread's own links then";

/// Whose `ns` directory a spelling names, as the caller's procfs shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinkSubject {
    /// The calling task itself.
    Caller,
    /// Another live thread of the caller's process.
    OtherThread,
    /// A task of another process.
    OtherProcess,
    /// No live task: a thread the caller's process does not have, or its
    /// exited leader, whose links Linux answers with ENOENT.
    Missing,
}

/// A decimal id as procfs's lookup accepts it (`name_to_int`): digits only,
/// no leading zero.
fn procfs_id(component: &[u8]) -> Option<i32> {
    if component.len() > 1 && component[0] == b'0' {
        return None;
    }
    crate::proc_mechanics::parse_id(component)
}

/// The subject and the link name of a namespace link spelled `path`, an
/// absolute path (`/proc/<pid|self|thread-self>/ns/<name>` or
/// `/proc/<pid|self>/task/<tid>/ns/<name>`), for a caller with pid `own_pid`
/// and tid `own_tid`, whose process's live threads `live` tells; and whether
/// anything follows the name (a trailing slash, which asks for a directory).
/// `None` for any other spelling, one with a `..` component included.
fn parse_namespace_link<'a>(
    path: &'a [u8],
    own_pid: i32,
    own_tid: i32,
    live: &impl Fn(i32) -> bool,
) -> Option<(LinkSubject, &'a [u8], bool)> {
    if !path.starts_with(b"/") {
        return None;
    }
    let mut parts = Vec::new();
    for component in path.split(|byte| *byte == b'/') {
        match component {
            b"" | b"." => {}
            b".." => return None,
            part => parts.push(part),
        }
    }
    let name = *parts.last()?;
    let trailing = !path.ends_with(name);
    // A task of the caller's process, by number: the caller, another live
    // thread, or, for its leader's number, the exited leader.
    let own_process_task = |tid: i32| {
        if tid == own_tid {
            LinkSubject::Caller
        } else if live(tid) {
            LinkSubject::OtherThread
        } else {
            LinkSubject::Missing
        }
    };
    let subject = match parts.as_slice() {
        [b"proc", b"thread-self", b"ns", _] => LinkSubject::Caller,
        [b"proc", b"self", b"ns", _] => own_process_task(own_pid),
        [b"proc", task, b"ns", _] => {
            let task = procfs_id(task)?;
            if task == own_tid || task == own_pid || live(task) {
                own_process_task(task)
            } else {
                LinkSubject::OtherProcess
            }
        }
        [b"proc", process, b"task", thread, b"ns", _] => {
            let thread = procfs_id(thread)?;
            let own = match *process {
                b"self" => true,
                b"thread-self" => return None,
                process => {
                    let process = procfs_id(process)?;
                    process == own_pid || process == own_tid || live(process)
                }
            };
            if own {
                own_process_task(thread)
            } else {
                LinkSubject::OtherProcess
            }
        }
        _ => return None,
    };
    Some((subject, name, trailing))
}

/// The nsfs file a namespace link leads to, as this provider presents it.
pub(super) struct NamespaceFile {
    /// An `O_PATH` descriptor on the host's nsfs file.
    file: std::fs::File,
    /// The inode number a PID namespace of this provider's shows in place of
    /// the host file's (`pid_ns::PidNamespace`).
    inode: Option<u64>,
}

impl NamespaceFile {
    /// `fstat` of the file.
    pub(super) fn stat(&self) -> Result<libc::stat, i64> {
        let mut stat = std::mem::MaybeUninit::<libc::stat>::zeroed();
        // SAFETY: stat is writable and the descriptor is live.
        if unsafe { libc::fstat(self.file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
            return Err(io_error(std::io::Error::last_os_error()));
        }
        // SAFETY: fstat initialized stat on success.
        let mut stat = unsafe { stat.assume_init() };
        if let Some(inode) = self.inode {
            stat.st_ino = inode;
        }
        Ok(stat)
    }

    /// `statx` of the file, for `mask` and the synchronization type of
    /// `flags`.
    pub(super) fn statx(&self, flags: libc::c_int, mask: libc::c_uint) -> Result<libc::statx, i64> {
        let mut stat = std::mem::MaybeUninit::<libc::statx>::zeroed();
        // SAFETY: the empty path is NUL-terminated, stat is writable and the
        // descriptor is live.
        let result = unsafe {
            libc::syscall(
                libc::SYS_statx,
                self.file.as_raw_fd(),
                c"".as_ptr(),
                libc::AT_EMPTY_PATH | (flags & libc::AT_STATX_SYNC_TYPE),
                mask,
                stat.as_mut_ptr(),
            )
        };
        if result != 0 {
            return Err(io_error(std::io::Error::last_os_error()));
        }
        // SAFETY: statx initialized stat on success.
        let mut stat = unsafe { stat.assume_init() };
        if let Some(inode) = self.inode {
            stat.stx_ino = inode;
        }
        Ok(stat)
    }
}

/// The nsfs file the namespace link spelled `path` leads to (module
/// documentation), for a call that follows the link: `None` where `path`
/// spells no namespace link below a procfs at the caller's `/proc`, which the
/// call then looks up as before.
// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW(nested-containers-kvm): Review namespace links on KVM.
pub(super) fn namespace_link_file(
    state: &LoadedStaticElf,
    path: &[u8],
) -> Option<Result<NamespaceFile, i64>> {
    let (subject, name, trailing) = parse_namespace_link(path, state.pid, state.tid, &|tid| {
        live_thread_in_process(state, tid)
    })?;
    // A namespace link only where the caller's `/proc` is a procfs.
    let proc_directory =
        open_metadata_path_unchecked(state, libc::AT_FDCWD, b"/proc", false).ok()?;
    if !fd_is_procfs(proc_directory.as_raw_fd()).unwrap_or(false) {
        return None;
    }
    if subject == LinkSubject::Missing || !NAMESPACE_LINKS.contains(&name) {
        return Some(Err(negative_errno(libc::ENOENT)));
    }
    if subject == LinkSubject::OtherProcess {
        return Some(Err(refuse_mount_namespace(
            OTHER_PROCESS_NAMESPACE_LINK_REFUSAL,
        )));
    }
    if subject == LinkSubject::OtherThread
        && !state
            .task_lifecycle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .threads_share_namespaces(state.pid)
    {
        return Some(Err(refuse_mount_namespace(
            SPLIT_THREAD_NAMESPACE_LINK_REFUSAL,
        )));
    }
    if trailing {
        return Some(Err(negative_errno(libc::ENOTDIR)));
    }
    let (host_name, inode) = match name {
        b"pid" => ("pid", state.pid_namespaces.own_namespace_inode()),
        b"pid_for_children" => match state.pid_namespaces.children_namespace_inode() {
            Ok(inode) => ("pid", inode),
            Err(errno) => return Some(Err(negative_errno(errno))),
        },
        other => (std::str::from_utf8(other).ok()?, None),
    };
    let file = match crate::host_proc::open(&format!("thread-self/ns/{host_name}"), libc::O_PATH) {
        Ok(file) => file,
        Err(error) => return Some(Err(io_error(error))),
    };
    Some(Ok(NamespaceFile { file, inode }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A caller with pid 10 and tid 12, whose process also has thread 11.
    fn parse(path: &str) -> Option<(LinkSubject, &str, bool)> {
        parse_namespace_link(path.as_bytes(), 10, 12, &|tid| matches!(tid, 10..=12)).map(
            |(subject, name, trailing)| (subject, std::str::from_utf8(name).unwrap(), trailing),
        )
    }

    #[test]
    fn every_spelling_of_a_namespace_link_names_its_task() {
        use LinkSubject::*;
        assert_eq!(
            parse("/proc/thread-self/ns/mnt"),
            Some((Caller, "mnt", false))
        );
        assert_eq!(parse("/proc/12/ns/user"), Some((Caller, "user", false)));
        assert_eq!(
            parse("/proc/self/task/12/ns/ipc"),
            Some((Caller, "ipc", false))
        );
        assert_eq!(
            parse("/proc/10/task/12/ns/pid"),
            Some((Caller, "pid", false))
        );
        // `/proc/self` is the process's leader, which is not the caller.
        assert_eq!(
            parse("/proc/self/ns/uts"),
            Some((OtherThread, "uts", false))
        );
        assert_eq!(parse("/proc/10/ns/uts"), Some((OtherThread, "uts", false)));
        assert_eq!(parse("/proc/11/ns/net"), Some((OtherThread, "net", false)));
        assert_eq!(
            parse("/proc/12/task/11/ns/net"),
            Some((OtherThread, "net", false))
        );
        assert_eq!(parse("/proc/20/ns/net"), Some((OtherProcess, "net", false)));
        assert_eq!(
            parse("/proc/20/task/21/ns/net"),
            Some((OtherProcess, "net", false))
        );
        // A thread the caller's process does not have.
        assert_eq!(
            parse("/proc/self/task/13/ns/net"),
            Some((Missing, "net", false))
        );
        // Repeated slashes and `.` fold; a trailing slash asks for a directory.
        assert_eq!(
            parse("/proc//thread-self/./ns/mnt"),
            Some((Caller, "mnt", false))
        );
        assert_eq!(
            parse("/proc/thread-self/ns/mnt/"),
            Some((Caller, "mnt", true))
        );
        // The name is checked by the caller, not here.
        assert_eq!(
            parse("/proc/thread-self/ns/bogus"),
            Some((Caller, "bogus", false))
        );
    }

    #[test]
    fn other_paths_are_not_namespace_links() {
        for path in [
            "proc/self/ns/mnt",
            "/proc/self/ns",
            "/proc/self/ns/",
            "/proc/self/status",
            "/proc/self/ns/mnt/x",
            "/proc/self/../self/ns/mnt",
            "/proc/thread-self/task/12/ns/mnt",
            "/proc/012/ns/mnt",
            "/sys/self/ns/mnt",
        ] {
            assert_eq!(parse(path), None, "{path}");
        }
    }

    /// The leader of a caller's process that has exited: its links lead
    /// nowhere (ENOENT), as Linux's do once its `nsproxy` is gone.
    #[test]
    fn an_exited_leader_s_links_are_missing() {
        let parsed =
            parse_namespace_link(b"/proc/self/ns/mnt", 10, 12, &|tid| tid == 12).map(|p| p.0);
        assert_eq!(parsed, Some(LinkSubject::Missing));
    }
}

#[cfg(test)]
mod executor_tests {
    use super::*;

    const PATH: u64 = 0x100;
    const STAT: u64 = 0x400;

    /// `call` with `path` at [`PATH`] and its result buffer at [`STAT`]: the
    /// result, or the errno, as the guest sees it.
    fn stat_call<T>(
        memory: &mut GuestMemory,
        state: &mut LoadedStaticElf,
        path: &str,
        number: libc::c_long,
        args: [u64; 6],
    ) -> Result<T, i64> {
        let mut bytes = path.as_bytes().to_vec();
        bytes.push(0);
        memory.write(PATH, &bytes).unwrap();
        let request = SyscallRequest::new(number as u64, args);
        match execute_basic_syscall(memory, state, &request) {
            SyscallAction::Continue { result: 0, .. } => {
                let mut value = std::mem::MaybeUninit::<T>::zeroed();
                // SAFETY: value is writable for exactly size_of::<T>() bytes.
                let bytes = unsafe {
                    std::slice::from_raw_parts_mut(
                        value.as_mut_ptr().cast::<u8>(),
                        std::mem::size_of::<T>(),
                    )
                };
                memory.read(STAT, bytes).unwrap();
                // SAFETY: the zeroed storage holds a plain-data value the call wrote.
                Ok(unsafe { value.assume_init() })
            }
            SyscallAction::Continue { result, .. } => Err(result),
            SyscallAction::Exit(_) | SyscallAction::Failure(_) => panic!("{path}: no result"),
        }
    }

    fn stat(
        memory: &mut GuestMemory,
        state: &mut LoadedStaticElf,
        path: &str,
    ) -> Result<libc::stat, i64> {
        let args = [libc::AT_FDCWD as u64, PATH, STAT, 0, 0, 0];
        stat_call(memory, state, path, libc::SYS_newfstatat, args)
    }

    /// The host's own answer for this thread's link `name`.
    fn host(name: &str) -> libc::stat {
        crate::host_proc::stat(&format!("thread-self/ns/{name}")).unwrap()
    }

    #[test]
    fn a_followed_namespace_link_reports_its_nsfs_file() {
        let cwd = std::env::current_dir().unwrap();
        let mut state = crate::executor::test_state(&cwd);
        let mut memory = GuestMemory::new(0, 0x2000).unwrap();
        for name in NAMESPACE_LINKS {
            let name = std::str::from_utf8(name).unwrap();
            let host_name = if name == "pid_for_children" {
                "pid"
            } else {
                name
            };
            for path in [
                format!("/proc/self/ns/{name}"),
                format!("/proc/thread-self/ns/{name}"),
                format!("/proc/{}/ns/{name}", state.tid),
            ] {
                let answer = stat(&mut memory, &mut state, &path).unwrap();
                let native = host(host_name);
                assert_eq!(answer.st_mode, libc::S_IFREG | 0o444, "{path}");
                assert_eq!((answer.st_nlink, answer.st_size), (1, 0), "{path}");
                assert_eq!(
                    (answer.st_dev, answer.st_ino),
                    (native.st_dev, native.st_ino),
                    "{path}"
                );
            }
            // statx reports the same file.
            let args = [
                libc::AT_FDCWD as u64,
                PATH,
                0,
                libc::STATX_BASIC_STATS as u64,
                STAT,
                0,
            ];
            let path = format!("/proc/self/ns/{name}");
            let extended: libc::statx =
                stat_call(&mut memory, &mut state, &path, libc::SYS_statx, args).unwrap();
            assert_eq!(extended.stx_ino, host(host_name).st_ino, "statx {path}");
            assert_eq!(
                u32::from(extended.stx_mode),
                libc::S_IFREG | 0o444,
                "statx {path}"
            );
        }
        let errno = |result: Result<libc::stat, i64>| result.map(|_| ()).unwrap_err();
        assert_eq!(
            errno(stat(&mut memory, &mut state, "/proc/self/ns/nonesuch")),
            negative_errno(libc::ENOENT)
        );
        assert_eq!(
            errno(stat(&mut memory, &mut state, "/proc/self/ns/mnt/")),
            negative_errno(libc::ENOTDIR)
        );
        let other = format!("/proc/{}/ns/mnt", state.pid + 1000);
        assert_eq!(
            errno(stat(&mut memory, &mut state, &other)),
            negative_errno(libc::ENOSYS),
            "another process's link is refused by name"
        );
        assert!(mount_namespace_refusal(negative_errno(libc::ENOSYS)).is_some());
    }

    /// A PID namespace of this provider's shows its own inode number on nsfs's
    /// device; `pid_for_children` leads nowhere until its init exists.
    #[test]
    fn a_nested_pid_namespace_shows_an_inode_of_its_own() {
        let cwd = std::env::current_dir().unwrap();
        let mut state = crate::executor::test_state(&cwd);
        let mut memory = GuestMemory::new(0, 0x2000).unwrap();
        let native = host("pid");
        state.pid_namespaces.unshare_for_children();
        assert_eq!(
            stat(&mut memory, &mut state, "/proc/self/ns/pid_for_children").map(|_| ()),
            Err(negative_errno(libc::ENOENT))
        );
        let own = stat(&mut memory, &mut state, "/proc/self/ns/pid").unwrap();
        assert_eq!((own.st_dev, own.st_ino), (native.st_dev, native.st_ino));
        let child = state.pid + 1000;
        let init = state.pid_namespaces.for_new_process(child, false).unwrap();
        let children = stat(&mut memory, &mut state, "/proc/self/ns/pid_for_children").unwrap();
        assert_eq!(children.st_dev, native.st_dev);
        assert_ne!(children.st_ino, native.st_ino);
        assert_eq!(Some(children.st_ino), init.own_namespace_inode());
        assert_eq!(children.st_mode, libc::S_IFREG | 0o444);
    }
}
