/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

// Descriptor authority: one identity for an open file description,
// created where a file is opened and carried by every route that
// aliases it. The table's description for a descriptor is the proxy
// these cases read, through `description_of` alone.
mod fd_authority_tests {
    use super::*;

    fn call(
        executor: &mut ElfExecutor,
        memory: &GuestMemory,
        number: libc::c_long,
        args: [u64; 6],
    ) -> i64 {
        executor.execute(&SyscallRequest::new(number as u64, args), memory)
    }

    fn state_with_file(root: &TestDir, name: &str) -> (LoadedStaticElf, i32) {
        let path = root.0.join(name);
        if !path.exists() {
            std::fs::write(&path, b"0123456789").unwrap();
        }
        let mut state = test_state(&root.0);
        let fd =
            insert_file_with_flags(&mut state, std::fs::File::open(&path).unwrap(), false, None);
        assert!(fd >= 0, "inserting {name}: {fd}");
        (state, fd as i32)
    }

    /// Dup aliases are one open file description under several numbers.
    /// The per-slot close-on-exec bit stays per slot, the entry identity
    /// still splits, and the table has to be able to say the aliases are
    /// one description. Publication minting a description per entry
    /// can't say that.
    #[test]
    fn dup_aliases_share_one_description_identity() {
        let root = TestDir::new();
        let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
        let (state, fd) = state_with_file(&root, "shared");
        let mut executor = ElfExecutor::new(state, false);
        let dup = call(
            &mut executor,
            &memory,
            libc::SYS_dup,
            [fd as u64, 0, 0, 0, 0, 0],
        );
        assert!(dup > i64::from(fd), "dup: {dup}");
        assert_eq!(
            call(
                &mut executor,
                &memory,
                libc::SYS_dup3,
                [fd as u64, 9, libc::O_CLOEXEC as u64, 0, 0, 0]
            ),
            9
        );
        let fcntl = call(
            &mut executor,
            &memory,
            libc::SYS_fcntl,
            [fd as u64, libc::F_DUPFD as u64, 10, 0, 0, 0],
        );
        assert_eq!(fcntl, 10, "F_DUPFD: {fcntl}");
        let fcntl_cloexec = call(
            &mut executor,
            &memory,
            libc::SYS_fcntl,
            [fd as u64, libc::F_DUPFD_CLOEXEC as u64, 11, 0, 0, 0],
        );
        assert_eq!(fcntl_cloexec, 11, "F_DUPFD_CLOEXEC: {fcntl_cloexec}");
        assert_eq!(
            call(
                &mut executor,
                &memory,
                libc::SYS_lseek,
                [dup as u64, 4, libc::SEEK_SET as u64, 0, 0, 0]
            ),
            4
        );
        assert_eq!(
            call(
                &mut executor,
                &memory,
                libc::SYS_lseek,
                [fd as u64, 0, libc::SEEK_CUR as u64, 0, 0, 0]
            ),
            4,
            "the offset is the description's"
        );

        let table = executor.file_table.lock().unwrap();
        let descriptions = [fd, dup as i32, 9, 10, 11].map(|fd| {
            table
                .description(fd)
                .unwrap_or_else(|| panic!("descriptor {fd} has no description"))
        });
        assert!(
            table.cloexec_fds.contains(&9) && !table.cloexec_fds.contains(&fd),
            "close-on-exec is the slot's, not the description's"
        );
        assert!(
            !Arc::ptr_eq(
                table.entry_id(fd).expect("entry identity"),
                table.entry_id(dup as i32).expect("entry identity")
            ),
            "an entry id names a slot's insertion, so dup splits it"
        );
        assert!(
            descriptions[1..]
                .iter()
                .all(|other| Arc::ptr_eq(&descriptions[0], other)),
            "dup, dup3 and both F_DUPFD aliases don't share one description"
        );
        assert!(
            descriptions[1..]
                .iter()
                .all(|other| other.id == descriptions[0].id),
            "an alias's OfdId isn't its source's"
        );
    }

    /// A fork child and a vfork child each get their own table over the
    /// parent's descriptions. Closing a child's descriptor leaves the
    /// parent's alone.
    #[test]
    fn fork_and_vfork_children_share_the_parents_descriptions() {
        let root = TestDir::new();
        let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
        let (state, fd) = state_with_file(&root, "inherited");
        let parent = ElfExecutor::new(state, false);
        let mut child = parent.fork_child(2, false, false).unwrap();
        let vfork_child = parent.fork_child(3, false, true).unwrap();
        let description = |executor: &ElfExecutor| {
            executor
                .file_table
                .lock()
                .unwrap()
                .description(fd)
                .expect("a description")
        };
        let parent_description = description(&parent);
        assert!(
            Arc::ptr_eq(&parent_description, &description(&child)),
            "a fork child's entry doesn't name the parent's description"
        );
        assert!(
            Arc::ptr_eq(&parent_description, &description(&vfork_child)),
            "a vfork child's entry doesn't name the parent's description"
        );
        assert_eq!(
            call(
                &mut child,
                &memory,
                libc::SYS_close,
                [fd as u64, 0, 0, 0, 0, 0]
            ),
            0
        );
        assert!(child.file_table.lock().unwrap().slot(fd).is_none());
        assert!(Arc::ptr_eq(&parent_description, &description(&parent)));
    }

    /// `pidfd_getfd` captures a description's records by hand and holds
    /// them strongly until the duplicate is published. The description
    /// itself belongs among them, or the duplicate gets a fresh
    /// identity for an alias that shares the child's offset.
    #[test]
    fn pidfd_getfd_keeps_the_targets_description() {
        let root = TestDir::new();
        let memory = super::pidfd_test_memory();
        let (state, fd) = state_with_file(&root, "stolen");
        let mut parent = ElfExecutor::new(state, false);
        let child = parent.fork_child(2, false, false).unwrap();
        let child_description = child
            .file_table
            .lock()
            .unwrap()
            .description(fd)
            .expect("the child's description");
        assert_eq!(
            call(
                &mut parent,
                &memory,
                libc::SYS_close,
                [fd as u64, 0, 0, 0, 0, 0]
            ),
            0,
            "only the child holds the file now"
        );
        let pidfd = super::pidfd_test_open(&mut parent, &memory, 2, 0);
        assert!(pidfd >= 0, "pidfd_open of the child: {pidfd}");
        let stolen = call(
            &mut parent,
            &memory,
            libc::SYS_pidfd_getfd,
            [pidfd as u64, fd as u64, 0, 0, 0, 0],
        ) as i32;
        assert!(stolen >= 0, "pidfd_getfd: {stolen}");
        assert!(
            Arc::ptr_eq(
                &child_description,
                &parent
                    .file_table
                    .lock()
                    .unwrap()
                    .description(stolen)
                    .expect("the duplicate's description")
            ),
            "the duplicate doesn't name the child's description"
        );
    }

    /// The control the identity must not over-merge: two opens of one
    /// file share a filesystem object and nothing else.
    #[test]
    fn two_opens_of_one_file_are_distinct_descriptions() {
        let root = TestDir::new();
        let (mut state, first) = state_with_file(&root, "twice");
        let second = insert_file_with_flags(
            &mut state,
            std::fs::File::open(root.0.join("twice")).unwrap(),
            false,
            None,
        ) as i32;
        assert_ne!(first, second);
        let executor = ElfExecutor::new(state, false);
        let table = executor.file_table.lock().unwrap();
        assert!(!Arc::ptr_eq(
            &table.description(first).unwrap(),
            &table.description(second).unwrap()
        ));
        assert_ne!(
            table.description(first).unwrap().id,
            table.description(second).unwrap().id,
            "two opens got one OfdId"
        );
        assert!(
            Arc::ptr_eq(
                table.slot(first).unwrap().object_inode.as_ref().unwrap(),
                table.slot(second).unwrap().object_inode.as_ref().unwrap()
            ),
            "the object identity is the file's, so both opens share it"
        );
    }

    /// The probes Linux fixes at open belong to the description, so a
    /// dup doesn't re-probe facts its source already knew.
    #[test]
    fn dup_aliases_share_the_descriptions_probes() {
        let root = TestDir::new();
        let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
        let (state, fd) = state_with_file(&root, "probed");
        let mut executor = ElfExecutor::new(state, false);
        let dup = call(
            &mut executor,
            &memory,
            libc::SYS_dup,
            [fd as u64, 0, 0, 0, 0, 0],
        ) as i32;
        assert!(dup > fd);
        let probes = std::cell::Cell::new(0);
        let probe = || {
            probes.set(probes.get() + 1);
            Ok(libc::O_RDONLY | libc::O_NONBLOCK)
        };
        let table = executor.file_table.lock().unwrap();
        assert_eq!(
            table.entry_id(fd).unwrap().access(probe),
            Ok(libc::O_RDONLY)
        );
        assert_eq!(
            table.entry_id(dup).unwrap().access(probe),
            Ok(libc::O_RDONLY)
        );
        assert_eq!(probes.get(), 1, "a dup re-probed its description");
    }

    /// Every entry has a description, including after a publication
    /// that couldn't clone what it needed. The identity is made at
    /// insertion, so exhaustion refuses the publication by name and
    /// leaves the table intact, rather than leaving an entry
    /// undescribed or carrying a replaced entry's description.
    #[test]
    fn every_entry_always_has_a_description() {
        let root = TestDir::new();
        let (mut state, fd) = state_with_file(&root, "described");
        let mut table = FileTableState::try_from_elf(&state).unwrap();
        let kept = table.description(fd).unwrap();
        for name in ["a", "b"] {
            std::fs::write(root.0.join(name), name).unwrap();
            assert!(
                insert_file_with_flags(
                    &mut state,
                    std::fs::File::open(root.0.join(name)).unwrap(),
                    false,
                    None
                ) >= 0
            );
        }
        // Two entries need clones; the second one fails.
        state.file_retirement.fail_clone_after(Some(1));
        assert!(table.update_from_elf(&state).is_err());
        state.file_retirement.fail_clone_after(None);
        assert_eq!(
            table.files.len(),
            1,
            "a refused publication changes nothing"
        );
        assert!(Arc::ptr_eq(&kept, &table.description(fd).unwrap()));
        table.update_from_elf(&state).unwrap();
        assert_eq!(table.files.len(), 3);
        for fd in table.files.keys().copied().collect::<Vec<_>>() {
            let state_description = &state.fd_entry_ids[&fd].description;
            assert!(
                Arc::ptr_eq(state_description, &table.description(fd).unwrap()),
                "descriptor {fd} doesn't carry the state's description"
            );
        }
    }

    /// An `OfdId` isn't reused. A descriptor number that comes back
    /// after a close names a new description, and a stale id can't
    /// come to mean it.
    #[test]
    fn a_reused_number_doesnt_get_the_old_ofd_id() {
        let root = TestDir::new();
        let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
        let (state, fd) = state_with_file(&root, "first");
        let mut executor = ElfExecutor::new(state, false);
        let first = executor
            .file_table
            .lock()
            .unwrap()
            .description(fd)
            .unwrap()
            .id;
        assert_eq!(
            call(
                &mut executor,
                &memory,
                libc::SYS_close,
                [fd as u64, 0, 0, 0, 0, 0]
            ),
            0
        );
        std::fs::write(root.0.join("second"), "second").unwrap();
        let reused = insert_file_with_flags(
            &mut executor.state,
            std::fs::File::open(root.0.join("second")).unwrap(),
            false,
            None,
        );
        assert_eq!(reused, i64::from(fd), "the number should come back");
        assert_ne!(executor.state.fd_entry_ids[&fd].description.id, first);
    }
}
