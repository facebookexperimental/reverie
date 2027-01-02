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
    /// Standard descriptors are descriptors. Each one the guest hasn't
    /// closed or replaced has a slot and a description, and the three
    /// are distinct opens.
    #[test]
    fn standard_descriptors_have_slots_and_descriptions() {
        let root = TestDir::new();
        let executor = ElfExecutor::new(test_state(&root.0), false);
        let table = executor.file_table.lock().unwrap();
        let descriptions = [0, 1, 2].map(|fd| {
            assert!(
                table.slot(fd).is_some(),
                "standard descriptor {fd} has no slot"
            );
            let description = table
                .description(fd)
                .unwrap_or_else(|| panic!("standard descriptor {fd} has no description"));
            assert!(
                Arc::ptr_eq(&description, &executor.state.fd_entry_ids[&fd].description),
                "the task's entry for {fd} isn't the table's"
            );
            description
        });
        assert!(!Arc::ptr_eq(&descriptions[0], &descriptions[1]));
        assert!(!Arc::ptr_eq(&descriptions[1], &descriptions[2]));
        assert_ne!(descriptions[0].id, descriptions[1].id);
        assert_ne!(descriptions[1].id, descriptions[2].id);
    }

    /// The hole D2.1's reviewer named: duping a standard descriptor
    /// twice gave two descriptions for one open, and a child's dup
    /// shared with neither. A slot-presence case wouldn't catch that,
    /// so this one checks identity across dup, dup again and fork.
    #[test]
    fn standard_dup_aliases_share_one_description_across_fork() {
        let root = TestDir::new();
        let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
        let mut executor = ElfExecutor::new(test_state(&root.0), false);
        let mut aliases = Vec::new();
        for fd in [0u64, 1, 2] {
            let first = call(&mut executor, &memory, libc::SYS_dup, [fd, 0, 0, 0, 0, 0]);
            let second = call(&mut executor, &memory, libc::SYS_dup, [fd, 0, 0, 0, 0, 0]);
            assert!(first > 2 && second > first, "dup {fd}: {first} {second}");
            aliases.push((fd as i32, first as i32, second as i32));
        }
        let mut child = executor.fork_child(2, false, false).unwrap();
        let child_dup = call(&mut child, &memory, libc::SYS_dup, [1, 0, 0, 0, 0, 0]) as i32;
        let table = executor.file_table.lock().unwrap();
        for (fd, first, second) in &aliases {
            let description = table.description(*fd).unwrap();
            for alias in [first, second] {
                assert!(
                    Arc::ptr_eq(&description, &table.description(*alias).unwrap()),
                    "dup of {fd} split its description"
                );
            }
        }
        assert!(
            Arc::ptr_eq(
                &table.description(1).unwrap(),
                &child
                    .file_table
                    .lock()
                    .unwrap()
                    .description(child_dup)
                    .unwrap()
            ),
            "a child's dup of stdout doesn't name the parent's description"
        );
    }

    /// Captured output isn't a file, so the slot's carrier routes a
    /// dup's writes into the sink.
    #[test]
    fn a_dup_of_captured_stdout_still_writes_to_the_sink() {
        let root = TestDir::new();
        let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
        memory.write(0x100, b"sink").unwrap();
        let mut executor = ElfExecutor::new(test_state(&root.0), true);
        let dup = call(&mut executor, &memory, libc::SYS_dup, [1, 0, 0, 0, 0, 0]);
        assert!(dup > 2, "dup captured stdout: {dup}");
        assert_eq!(
            call(
                &mut executor,
                &memory,
                libc::SYS_write,
                [dup as u64, 0x100, 4, 0, 0, 0]
            ),
            4
        );
        assert_eq!(executor.take_output(), (b"sink".to_vec(), Vec::new()));
        let table = executor.file_table.lock().unwrap();
        assert!(
            Arc::ptr_eq(
                &table.description(1).unwrap(),
                &table.description(dup as i32).unwrap()
            ),
            "the sink's dup split its description"
        );
    }


    /// A descriptor taken from another process keeps the stream its
    /// slot names: `pidfd_getfd` of a captured stdout still writes to
    /// the sink, not to the supervisor's own stdout.
    #[test]
    fn pidfd_getfd_of_captured_stdout_still_writes_to_the_sink() {
        let root = TestDir::new();
        let memory = super::pidfd_test_memory();
        let mut parent = ElfExecutor::new(test_state(&root.0), true);
        let _child = parent.fork_child(2, false, false).unwrap();
        let pidfd = super::pidfd_test_open(&mut parent, &memory, 2, 0);
        assert!(pidfd >= 0, "pidfd_open of the child: {pidfd}");
        let taken = super::pidfd_test_getfd(&mut parent, &memory, pidfd, 1);
        assert!(taken > 2, "pidfd_getfd of captured stdout: {taken}");
        memory.write_raw(super::PIDFD_TEST_BYTE, b"x").unwrap();
        assert_eq!(
            call(
                &mut parent,
                &memory,
                libc::SYS_write,
                [taken as u64, super::PIDFD_TEST_BYTE, 1, 0, 0, 0]
            ),
            1
        );
        assert_eq!(parent.take_output(), (b"x".to_vec(), Vec::new()));
    }

    /// Closing a standard descriptor ends its slot, and the number
    /// coming back doesn't revive the supervisor stream or its id.
    #[test]
    fn closing_stdout_ends_its_slot_without_reviving_it() {
        let root = TestDir::new();
        let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
        let mut executor = ElfExecutor::new(test_state(&root.0), false);
        let stdout = executor.file_table.lock().unwrap().description(1).unwrap();
        assert_eq!(
            call(&mut executor, &memory, libc::SYS_close, [1, 0, 0, 0, 0, 0]),
            0
        );
        assert!(executor.file_table.lock().unwrap().slot(1).is_none());
        std::fs::write(root.0.join("reused"), "x").unwrap();
        let reused = insert_file_with_flags(
            &mut executor.state,
            std::fs::File::open(root.0.join("reused")).unwrap(),
            false,
            None,
        );
        assert_eq!(reused, 1);
        assert_ne!(executor.state.fd_entry_ids[&1].description.id, stdout.id);
        assert!(
            executor.state.closed_standard_fds.contains(&1),
            "a reused number must not revive the supervisor stream"
        );
    }
    /// A fixture that puts a file straight in the map has no entry.
    /// The first capture makes one and stores it, so later aliases
    /// share a description instead of minting per dup.
    #[test]
    fn aliases_of_a_missing_entry_share_one_description() {
        let root = TestDir::new();
        let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
        let mut state = test_state(&root.0);
        std::fs::write(root.0.join("direct"), "x").unwrap();
        state
            .files
            .insert(7, std::fs::File::open(root.0.join("direct")).unwrap());
        assert!(!state.fd_entry_ids.contains_key(&7));
        let mut executor = ElfExecutor::new(state, false);
        let first = call(&mut executor, &memory, libc::SYS_dup, [7, 0, 0, 0, 0, 0]) as i32;
        let second = call(&mut executor, &memory, libc::SYS_dup, [7, 0, 0, 0, 0, 0]) as i32;
        assert!(first > 2 && second > first);
        let table = executor.file_table.lock().unwrap();
        assert!(Arc::ptr_eq(
            &table.description(7).unwrap(),
            &table.description(first).unwrap()
        ));
        assert!(Arc::ptr_eq(
            &table.description(first).unwrap(),
            &table.description(second).unwrap()
        ));
    }

    /// The resolvers trust the carrier, so these assertions pin its
    /// meaning. It names where a slot's bytes sit, not a property of
    /// the description.
    #[test]
    fn slots_record_what_carries_their_bytes() {
        let root = TestDir::new();
        let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
        let mut executor = ElfExecutor::new(test_state(&root.0), true);
        let carrier = |executor: &ElfExecutor, fd: i32| {
            executor
                .file_table
                .lock()
                .unwrap()
                .slot(fd)
                .unwrap()
                .carrier
        };
        assert_eq!(carrier(&executor, 0), Carrier::StandardInput);
        assert_eq!(carrier(&executor, 1), Carrier::Output(OutputAlias::Stdout));
        assert_eq!(carrier(&executor, 2), Carrier::Output(OutputAlias::Stderr));
        let captured = call(&mut executor, &memory, libc::SYS_dup, [1, 0, 0, 0, 0, 0]) as i32;
        assert_eq!(
            carrier(&executor, captured),
            Carrier::Output(OutputAlias::Stdout)
        );
        let stdin_dup = call(&mut executor, &memory, libc::SYS_dup, [0, 0, 0, 0, 0, 0]) as i32;
        assert_eq!(
            carrier(&executor, stdin_dup),
            Carrier::Host,
            "a stdin dup is a host file"
        );
        assert_eq!(
            call(&mut executor, &memory, libc::SYS_dup2, [1, 2, 0, 0, 0, 0]),
            2
        );
        assert_eq!(
            carrier(&executor, 2),
            Carrier::Output(OutputAlias::Stdout),
            "dup2 across standard numbers carries the source stream"
        );
        assert_eq!(
            call(&mut executor, &memory, libc::SYS_close, [1, 0, 0, 0, 0, 0]),
            0
        );
        assert!(executor.file_table.lock().unwrap().slot(1).is_none());
        std::fs::write(root.0.join("reused"), "x").unwrap();
        assert_eq!(
            insert_file_with_flags(
                &mut executor.state,
                std::fs::File::open(root.0.join("reused")).unwrap(),
                false,
                None
            ),
            1
        );
        executor
            .file_table
            .lock()
            .unwrap()
            .update_from_elf(&executor.state)
            .unwrap();
        assert_eq!(
            carrier(&executor, 1),
            Carrier::Host,
            "a reused number is a file"
        );
    }

    /// Construction-time identity, in the ordering that proves it:
    /// fork before any descriptor syscall, then dup in each process.
    /// A first-dup fallback can't pass this, because each process would
    /// materialize its own.
    #[test]
    fn fork_before_any_dup_shares_standard_descriptions() {
        let root = TestDir::new();
        let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
        let mut parent = ElfExecutor::new(test_state(&root.0), false);
        let mut child = parent.fork_child(2, false, false).unwrap();
        for fd in 0..=2 {
            assert!(
                Arc::ptr_eq(
                    &parent.file_table.lock().unwrap().description(fd).unwrap(),
                    &child.file_table.lock().unwrap().description(fd).unwrap()
                ),
                "the child's slot for {fd} isn't the parent's"
            );
        }
        let parent_dup = call(&mut parent, &memory, libc::SYS_dup, [1, 0, 0, 0, 0, 0]) as i32;
        let child_dup = call(&mut child, &memory, libc::SYS_dup, [1, 0, 0, 0, 0, 0]) as i32;
        assert!(Arc::ptr_eq(
            &parent
                .file_table
                .lock()
                .unwrap()
                .description(parent_dup)
                .unwrap(),
            &child
                .file_table
                .lock()
                .unwrap()
                .description(child_dup)
                .unwrap()
        ));
    }

    /// Exec keeps a surviving standard description, ends a
    /// close-on-exec one without reviving it, and keeps an output alias
    /// that outlives its standard number.
    #[test]
    fn exec_keeps_surviving_standard_descriptions() {
        let root = TestDir::new();
        let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
        let mut executor = ElfExecutor::new(test_state(&root.0), true);
        let stdout = executor.file_table.lock().unwrap().description(1).unwrap();
        let alias = call(&mut executor, &memory, libc::SYS_dup, [1, 0, 0, 0, 0, 0]) as i32;
        // stdout itself goes at exec; its alias survives.
        assert_eq!(
            call(
                &mut executor,
                &memory,
                libc::SYS_fcntl,
                [1, libc::F_SETFD as u64, libc::FD_CLOEXEC as u64, 0, 0, 0]
            ),
            0
        );
        executor.replace_after_exec(test_state(&root.0)).unwrap();
        let table = executor.file_table.lock().unwrap();
        assert!(table.slot(1).is_none(), "a close-on-exec stdout revived");
        assert!(
            Arc::ptr_eq(&stdout, &table.description(alias).unwrap()),
            "the surviving alias lost its description"
        );
        assert_eq!(
            table.slot(alias).unwrap().carrier,
            Carrier::Output(OutputAlias::Stdout)
        );
        assert!(table.description(0).is_some() && table.description(2).is_some());
    }
    /// A slot can't lack an entry, whoever put the file there. The
    /// table makes one when it builds the slot, and install carries it
    /// back into the task, so a fixture and a guest agree.
    #[test]
    fn a_directly_inserted_file_still_gets_an_entry() {
        let root = TestDir::new();
        let mut state = test_state(&root.0);
        std::fs::write(root.0.join("direct"), "x").unwrap();
        state
            .files
            .insert(7, std::fs::File::open(root.0.join("direct")).unwrap());
        let mut table = FileTableState::try_from_elf(&state).unwrap();
        let description = table
            .description(7)
            .expect("a slot without an entry shouldn't exist");
        table.install(&mut state).unwrap();
        assert!(Arc::ptr_eq(
            &description,
            &state.fd_entry_ids[&7].description
        ));
        table.update_from_elf(&state).unwrap();
        assert!(Arc::ptr_eq(&description, &table.description(7).unwrap()));
    }

    /// Two captures of one foreign fixture file name one description,
    /// because the slot carried its entry from the start.
    #[test]
    fn two_foreign_captures_share_one_description() {
        let root = TestDir::new();
        let memory = super::pidfd_test_memory();
        let mut parent = ElfExecutor::new(test_state(&root.0), false);
        let mut child = parent.fork_child(2, false, false).unwrap();
        std::fs::write(root.0.join("foreign"), "x").unwrap();
        child
            .state
            .files
            .insert(7, std::fs::File::open(root.0.join("foreign")).unwrap());
        child
            .file_table
            .lock()
            .unwrap()
            .update_from_elf(&child.state)
            .unwrap();
        let pidfd = super::pidfd_test_open(&mut parent, &memory, 2, 0);
        assert!(pidfd >= 0, "pidfd_open: {pidfd}");
        let capture = |parent: &mut ElfExecutor| {
            call(
                parent,
                &memory,
                libc::SYS_pidfd_getfd,
                [pidfd as u64, 7, 0, 0, 0, 0],
            ) as i32
        };
        let first = capture(&mut parent);
        let second = capture(&mut parent);
        assert!(first >= 0 && second > first, "getfd: {first} {second}");
        let table = parent.file_table.lock().unwrap();
        assert!(
            Arc::ptr_eq(
                &table.description(first).unwrap(),
                &table.description(second).unwrap()
            ),
            "two captures of one foreign file split its description"
        );
    }

    /// A minted entry survives the next publication even though no
    /// install carried it back into the task, and a sibling that
    /// installed it keeps a usable copy. Publication used to build a
    /// fresh table it couldn't see the published one from, so the
    /// second update minted again and revoked the sibling's copy for
    /// a descriptor the guest never closed.
    #[test]
    fn an_entry_the_table_minted_survives_a_second_publication() {
        use std::os::unix::fs::FileExt as _;
        let root = TestDir::new();
        let mut state = test_state(&root.0);
        std::fs::write(root.0.join("direct"), "x").unwrap();
        state
            .files
            .insert(7, std::fs::File::open(root.0.join("direct")).unwrap());
        let mut table = FileTableState::try_from_elf(&state).unwrap();
        let description = table.description(7).unwrap();
        let mut sibling = test_state(&root.0);
        sibling.tid = 99;
        table.install(&mut sibling).unwrap();
        // No install into `state`: it still lacks the entry.
        assert!(!state.fd_entry_ids.contains_key(&7));
        table.update_from_elf(&state).unwrap();
        table.update_from_elf(&state).unwrap();
        assert!(
            Arc::ptr_eq(&description, &table.description(7).unwrap()),
            "the second publication re-minted the description"
        );
        let copy = sibling
            .files
            .get(&7)
            .expect("the sibling's copy was revoked for an open descriptor");
        let mut byte = [0_u8; 1];
        assert_eq!(copy.read_at(&mut byte, 0).unwrap(), 1);
        assert_eq!(&byte, b"x");
        // A directly replaced file isn't the same description, so it
        // doesn't inherit the entry the table minted for the first.
        std::fs::write(root.0.join("other"), "y").unwrap();
        state
            .files
            .insert(7, std::fs::File::open(root.0.join("other")).unwrap());
        table.update_from_elf(&state).unwrap();
        assert!(
            !Arc::ptr_eq(&description, &table.description(7).unwrap()),
            "a replaced file kept the replaced description"
        );
    }

    /// Captures on either side of a second publication, with no
    /// install in between, still name one description.
    #[test]
    fn foreign_captures_agree_across_a_second_publication() {
        let root = TestDir::new();
        let memory = super::pidfd_test_memory();
        let mut parent = ElfExecutor::new(test_state(&root.0), false);
        let mut child = parent.fork_child(2, false, false).unwrap();
        std::fs::write(root.0.join("foreign"), "x").unwrap();
        child
            .state
            .files
            .insert(7, std::fs::File::open(root.0.join("foreign")).unwrap());
        child
            .file_table
            .lock()
            .unwrap()
            .update_from_elf(&child.state)
            .unwrap();
        let pidfd = super::pidfd_test_open(&mut parent, &memory, 2, 0);
        assert!(pidfd >= 0, "pidfd_open: {pidfd}");
        let capture = |parent: &mut ElfExecutor| {
            call(parent, &memory, libc::SYS_pidfd_getfd, [pidfd as u64, 7, 0, 0, 0, 0]) as i32
        };
        let first = capture(&mut parent);
        child
            .file_table
            .lock()
            .unwrap()
            .update_from_elf(&child.state)
            .unwrap();
        let second = capture(&mut parent);
        assert!(first >= 0 && second > first, "getfd: {first} {second}");
        let table = parent.file_table.lock().unwrap();
        assert!(
            Arc::ptr_eq(&table.description(first).unwrap(), &table.description(second).unwrap()),
            "a publication between captures split the description"
        );
    }

    /// A bare table gives its open standard descriptors slots, with
    /// no executor having made their entries first.
    #[test]
    fn a_bare_table_slots_its_standard_descriptors() {
        let root = TestDir::new();
        let state = test_state(&root.0);
        assert!(state.fd_entry_ids.is_empty());
        let table = FileTableState::try_from_elf(&state).unwrap();
        for fd in 0..=2 {
            assert!(
                table.description(fd).is_some(),
                "open standard descriptor {fd} has no slot"
            );
        }
    }

    /// A descriptor received as rights and duped back onto its
    /// original number is one open file description, but it isn't
    /// unchanged. The receive dropped its native-poll binding and
    /// the dup retired the original, so publication mustn't
    /// resurrect a record by resemblance.
    #[test]
    fn a_received_alias_does_not_resurrect_retired_records() {
        let root = TestDir::new();
        let memory = super::pidfd_test_memory();
        let mut executor = ElfExecutor::new(test_state(&root.0), false);
        let eventfd = call(&mut executor, &memory, libc::SYS_eventfd2, [0; 6]);
        assert!(eventfd >= 0, "eventfd2: {eventfd}");
        assert!(
            executor
                .file_table
                .lock()
                .unwrap()
                .slot(eventfd as i32)
                .unwrap()
                .native_poll
                .is_some(),
            "the premise needs a binding to lose"
        );
        let (sender, receiver) =
            super::pidfd_test_socket_pair(&mut executor, &memory, libc::SOCK_STREAM);
        assert_eq!(
            super::pidfd_test_send_rights(&mut executor, &memory, sender, &[eventfd as i32]),
            1
        );
        let (result, rights, _) = super::pidfd_test_receive_rights(
            &mut executor, &memory, receiver, 0, super::RIGHTS_CONTROL_CAPACITY,
        );
        assert_eq!((result, rights.len()), (1, 1), "receive: {result} {rights:?}");
        assert_eq!(
            call(&mut executor, &memory, libc::SYS_dup2, [rights[0] as u64, eventfd as u64, 0, 0, 0, 0]),
            eventfd
        );
        let table = executor.file_table.lock().unwrap();
        assert!(
            table.slot(eventfd as i32).unwrap().native_poll.is_none(),
            "publication resurrected the retired binding"
        );
    }
}
