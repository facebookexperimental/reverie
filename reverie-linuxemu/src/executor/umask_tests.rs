/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

// Drive the syscall path on real child executors. Only the guest mask changes.
mod umask_tests {
    use super::*;
    use crate::extension::ProcFacts;

    fn exchange(state: &mut LoadedStaticElf, mode: u64) -> i64 {
        let mut memory = GuestMemory::new(0, 0x4000).unwrap();
        syscall_result(&mut memory, state, libc::SYS_umask, [mode, 0, 0, 0, 0, 0])
    }

    #[test]
    fn sharing_threads_exchange_the_previous_nine_bits() {
        let root = TestDir::new();
        let (mut worker, mut leader, _) = worker_state(&root, 7);
        assert_eq!(exchange(&mut worker.state, 0o17761), 0o022);
        assert_eq!(exchange(&mut leader.state, 0o027), 0o761);
        assert_eq!(exchange(&mut worker.state, 0), 0o027);
        assert_eq!(ProcFacts::of_state(&leader.state).umask, 0);
    }

    fn sibling_create(number: libc::c_long, mode: u32, expected: u32) {
        use std::os::unix::fs::MetadataExt;
        let root = TestDir::new();
        let (mut worker, mut leader, _) = worker_state(&root, 7);
        assert_eq!(exchange(&mut worker.state, 0o027), 0o022);
        let mut memory = GuestMemory::new(0, 0x4000).unwrap();
        write_c_string(&mut memory, 0x200, "created");
        let dir = libc::AT_FDCWD as u64;
        let args = if number == libc::SYS_openat {
            let flags = libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY;
            [dir, 0x200, flags as u64, u64::from(mode), 0, 0]
        } else {
            [dir, 0x200, u64::from(mode), 0, 0, 0]
        };
        let rc = syscall_result(&mut memory, &mut leader.state, number, args);
        if number == libc::SYS_openat {
            assert!(rc >= 0, "openat returned {rc}");
            assert_eq!(close(&mut leader.state, rc as u64), 0);
        } else {
            assert_eq!(rc, 0);
        }
        let created = std::fs::metadata(root.0.join("created")).unwrap();
        assert_eq!(created.mode(), expected);
    }

    #[test]
    fn open_uses_the_siblings_mask() {
        sibling_create(libc::SYS_openat, 0o666, libc::S_IFREG | 0o640);
    }

    #[test]
    fn mkdir_uses_the_siblings_mask() {
        sibling_create(libc::SYS_mkdirat, 0o777, libc::S_IFDIR | 0o750);
    }

    #[test]
    fn fifo_uses_the_siblings_mask() {
        sibling_create(
            libc::SYS_mknodat,
            libc::S_IFIFO | 0o666,
            libc::S_IFIFO | 0o640,
        );
    }

    fn fork_snapshot(change_first: bool) {
        let root = TestDir::new();
        let (mut worker, mut leader, _) = worker_state(&root, 7);
        // Choose the order on one host thread. A panic in either operation
        // must reach the test runner without leaving a partner waiting.
        let mut change = || exchange(&mut worker.state, 0o077);
        let fork = || leader.fork_child(9, false, false).unwrap();
        let (changed, child) = if change_first {
            (change(), fork())
        } else {
            let child = fork();
            (change(), child)
        };
        assert_eq!(changed, 0o022);
        let mut child = child;
        let expected = if change_first { 0o077 } else { 0o022 };
        assert_eq!(ProcFacts::of_state(&child.state).umask, expected);
        assert_eq!(exchange(&mut leader.state, 0o031), 0o077);
        assert_eq!(exchange(&mut child.state, 0o004), i64::from(expected));
        assert_eq!(ProcFacts::of_state(&worker.state).umask, 0o031);
    }

    #[test]
    fn sibling_change_before_fork_is_copied() {
        fork_snapshot(true);
    }

    #[test]
    fn sibling_change_after_fork_is_private() {
        fork_snapshot(false);
    }

    #[test]
    fn vfork_shares_memory_but_copies_the_mask() {
        let root = TestDir::new();
        let mut parent = ElfExecutor::new(test_state(&root.0), false);
        let mut child = parent.fork_child(9, false, true).unwrap();
        assert_eq!(exchange(&mut child.state, 0o077), 0o022);
        assert_eq!(exchange(&mut parent.state, 0), 0o022);
        assert_eq!(ProcFacts::of_state(&child.state).umask, 0o077);
    }

    fn check_status(bytes: Vec<u8>, value: &str) {
        let text = String::from_utf8(bytes).unwrap();
        let masks: Vec<_> = text
            .lines()
            .filter_map(|line| line.strip_prefix("Umask:\t"))
            .collect();
        assert_eq!(masks, [value]);
    }

    #[test]
    fn held_status_samples_each_render_and_keeps_a_partial_read() {
        let root = TestDir::new();
        let mut state = test_state(&root.0);
        let mut memory = GuestMemory::new(0, 0x4000).unwrap();
        let fd = open_readonly(&mut memory, &mut state, "/proc/self/status");
        assert!(fd >= 0);
        assert_eq!(exchange(&mut state, 0o077), 0o022);
        assert_eq!(
            syscall_result(
                &mut memory,
                &mut state,
                libc::SYS_read,
                [fd as u64, 0x1000, 1, 0, 0, 0]
            ),
            1
        );
        let mut first = vec![0];
        memory.read(0x1000, &mut first).unwrap();
        assert_eq!(exchange(&mut state, 0o027), 0o077);
        first.extend(read_fd_to_end(&mut memory, &mut state, fd));
        check_status(first, "0077");
        assert_eq!(
            syscall_result(
                &mut memory,
                &mut state,
                libc::SYS_lseek,
                [fd as u64, 0, libc::SEEK_SET as u64, 0, 0, 0]
            ),
            0
        );
        check_status(read_fd_to_end(&mut memory, &mut state, fd), "0027");
    }

    #[test]
    fn successful_exec_keeps_the_context_seen_by_an_open_description() {
        let root = TestDir::new();
        let mut before = test_state(&root.0);
        let mut memory = GuestMemory::new(0, 0x4000).unwrap();
        assert_eq!(exchange(&mut before, 0o077), 0o022);
        let fd = open_readonly(&mut memory, &mut before, "/proc/self/status");
        assert!(fd >= 0);
        let mut after = test_state(&root.0);
        after.inherit_process_state(before);
        assert_eq!(exchange(&mut after, 0o031), 0o077);
        check_status(read_fd_to_end(&mut memory, &mut after, fd), "0031");
    }

    #[test]
    fn failed_exec_preserves_the_callers_context() {
        let root = TestDir::new();
        let mut leader = ElfExecutor::new(test_state(&root.0), false);
        let mut memory = GuestMemory::new(0, 0x4000).unwrap();
        assert_eq!(exchange(&mut leader.state, 0o077), 0o022);
        write_c_string(&mut memory, 0x200, root.0.join("missing").to_str().unwrap());
        memory.write(0x400, &0x200u64.to_le_bytes()).unwrap();
        memory.write(0x408, &[0; 8]).unwrap();
        memory.write(0x500, &[0; 8]).unwrap();
        let request = SyscallRequest::new(libc::SYS_execve as u64, [0x200, 0x400, 0x500, 0, 0, 0]);
        assert_eq!(
            leader.execute_process_action(&request, &memory),
            Some(negative_errno(libc::ENOENT))
        );
        assert!(leader.take_process_action().is_none());
        assert_eq!(exchange(&mut leader.state, 0), 0o077);
    }

    #[test]
    fn cancelled_child_registration_keeps_the_parents_mask() {
        let root = TestDir::new();
        let mut parent = ElfExecutor::new(test_state(&root.0), false);
        assert_eq!(exchange(&mut parent.state, 0o027), 0o022);
        let child = parent.fork_child(9, false, false).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = ChildThread::spawn(move || {
            assert_eq!(rx.recv().unwrap(), ChildStartCommand::Cancel);
            drop(child);
            Ok(())
        });
        parent.register_child_process(9, tx, Arc::new(ChildCompletionSlot::default()), handle);
        assert!(parent.discard_unstarted_child_process(9).unwrap());
        assert!(!parent.pending_processes.contains_key(&9));
        assert_eq!(exchange(&mut parent.state, 0), 0o027);
    }

    fn refused_clone(flags: u64, error: i32, diagnostic: &'static str) {
        let root = TestDir::new();
        let mut leader = ElfExecutor::new(test_state(&root.0), false);
        let memory = GuestMemory::new(0, 0x4000).unwrap();
        assert_eq!(exchange(&mut leader.state, 0o027), 0o022);
        let request = SyscallRequest::new(libc::SYS_clone as u64, [flags, 0x4000, 0, 0, 0, 0]);
        assert_eq!(
            leader.execute_process_action(&request, &memory),
            Some(negative_errno(error))
        );
        assert_eq!(
            leader.take_unsupported_refusal(),
            Some(reverie::UnsupportedRefusal::new(
                reverie::UnsupportedOperation::Clone,
                reverie::Errno::new(error),
                diagnostic
            ))
        );
        assert!(leader.take_process_action().is_none());
        assert_eq!(exchange(&mut leader.state, 0), 0o027);
    }

    #[test]
    fn process_with_shared_fs_is_still_a_typed_refusal() {
        refused_clone(
            (libc::CLONE_FS | libc::SIGCHLD) as u64,
            libc::ENOTSUP,
            CLONE_FLAGS_REFUSAL,
        );
    }

    #[test]
    fn thread_without_shared_fs_is_still_a_typed_refusal() {
        refused_clone(
            THREAD_CLONE_REQUIRED_FLAGS & !(libc::CLONE_FS as u64),
            libc::EINVAL,
            UNSHARED_THREAD_REFUSAL,
        );
    }

    #[test]
    fn unsupported_context_transitions_do_not_split_the_group() {
        let root = TestDir::new();
        let (mut worker, mut leader, _) = worker_state(&root, 7);
        let mut memory = GuestMemory::new(0, 0x4000).unwrap();
        for flag in [libc::CLONE_FS, libc::CLONE_NEWNS, libc::CLONE_NEWUSER] {
            assert_eq!(
                syscall_result(
                    &mut memory,
                    &mut worker.state,
                    libc::SYS_unshare,
                    [flag as u64, 0, 0, 0, 0, 0]
                ),
                negative_errno(libc::ENOSYS)
            );
        }
        assert_eq!(
            syscall_result(
                &mut memory,
                &mut worker.state,
                libc::SYS_setns,
                [0, libc::CLONE_NEWNS as u64, 0, 0, 0, 0]
            ),
            negative_errno(libc::ENOSYS)
        );
        assert_eq!(exchange(&mut worker.state, 0o077), 0o022);
        assert_eq!(exchange(&mut leader.state, 0o027), 0o077);
    }
}
