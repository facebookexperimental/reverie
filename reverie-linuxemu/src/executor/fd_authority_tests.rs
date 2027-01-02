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

    #[test]
    fn openat2_publishes_its_descriptor_through_checked_dispatch() {
        let root = TestDir::new();
        std::fs::write(root.0.join("in"), b"hello").unwrap();
        let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
        memory.write(0x500, b"in\0").unwrap();
        write_struct(
            &ProviderMemory(&memory),
            0x510,
            &[libc::O_RDONLY as u64, 0, 0],
        );
        let mut executor = ElfExecutor::new(test_state(&root.0), false);
        let fd = call(
            &mut executor,
            &memory,
            libc::SYS_openat2,
            [libc::AT_FDCWD as u64, 0x500, 0x510, 24, 0, 0],
        );
        assert!(fd >= 0, "openat2: {fd}");
        assert_eq!(
            call(
                &mut executor,
                &memory,
                libc::SYS_read,
                [fd as u64, 0x600, 5, 0, 0, 0]
            ),
            5
        );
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
        let mut executor = ElfExecutor::<crate::GuestMemory>::new(state, false);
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
            table.cloexec_fds().contains(&9) && !table.cloexec_fds().contains(&fd),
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
        let parent = ElfExecutor::<crate::GuestMemory>::new(state, false);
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
        let mut parent = ElfExecutor::<crate::GuestMemory>::new(state, false);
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
        let executor = ElfExecutor::<crate::GuestMemory>::new(state, false);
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
        let mut executor = ElfExecutor::<crate::GuestMemory>::new(state, false);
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
            let state_description = &state.slots[&fd].entry.description;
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
        let mut executor = ElfExecutor::<crate::GuestMemory>::new(state, false);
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
        assert_ne!(executor.state.slots[&fd].entry.description.id, first);
    }
    /// Standard descriptors are descriptors. Each one the guest hasn't
    /// closed or replaced has a slot and a description, and the three
    /// are distinct opens.
    #[test]
    fn standard_descriptors_have_slots_and_descriptions() {
        let root = TestDir::new();
        let executor = ElfExecutor::<crate::GuestMemory>::new(test_state(&root.0), false);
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
                Arc::ptr_eq(&description, &executor.state.slots[&fd].entry.description),
                "the task's entry for {fd} isn't the table's"
            );
            description
        });
        assert!(!Arc::ptr_eq(&descriptions[0], &descriptions[1]));
        assert!(!Arc::ptr_eq(&descriptions[1], &descriptions[2]));
        assert_ne!(descriptions[0].id, descriptions[1].id);
        assert_ne!(descriptions[1].id, descriptions[2].id);
        assert_eq!(
            executor.state.slots[&1].carrier,
            Carrier::Output(OutputAlias::Stdout)
        );
        assert_eq!(
            executor.state.carriers().len(),
            3,
            "equality sees standard carriers"
        );
        assert_eq!(table.carriers(), executor.state.carriers());
    }

    #[test]
    fn untouched_captured_standard_survives_fork_and_thread() {
        let root = TestDir::new();
        let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
        let parent = ElfExecutor::new(test_state(&root.0), true);
        let mut child = parent.fork_child(2, false, false).unwrap();
        let mut thread = parent.thread_child(3).unwrap();
        for executor in [&mut child, &mut thread] {
            for fd in [1u64, 2] {
                assert!(call(executor, &memory, libc::SYS_fstat, [fd, 0x100, 0, 0, 0, 0]) >= 0);
                let dup = call(executor, &memory, libc::SYS_dup, [fd, 0, 0, 0, 0, 0]);
                assert!(dup > 2);
                assert_eq!(
                    executor.state.slots[&(dup as i32)].carrier,
                    Carrier::Output(if fd == 1 {
                        OutputAlias::Stdout
                    } else {
                        OutputAlias::Stderr
                    })
                );
            }
        }
    }

    /// The hole D2.1's reviewer named: duping a standard descriptor
    /// twice gave two descriptions for one open, and a child's dup
    /// shared with neither. A slot-presence case wouldn't catch that,
    /// so this one checks identity across dup, dup again and fork.
    #[test]
    fn standard_dup_aliases_share_one_description_across_fork() {
        let root = TestDir::new();
        let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
        let mut executor = ElfExecutor::<crate::GuestMemory>::new(test_state(&root.0), false);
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
        let mut executor = ElfExecutor::<crate::GuestMemory>::new(test_state(&root.0), false);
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
        assert_ne!(executor.state.slots[&1].entry.description.id, stdout.id);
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
        assert!(!state.slots.contains_key(&7));
        let mut executor = ElfExecutor::<crate::GuestMemory>::new(state, false);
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
        let mut parent = ElfExecutor::<crate::GuestMemory>::new(test_state(&root.0), false);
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
            &state.slots[&7].entry.description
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
        let mut parent = ElfExecutor::<crate::GuestMemory>::new(test_state(&root.0), false);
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
        assert!(!state.slots.contains_key(&7));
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
        let mut parent = ElfExecutor::<crate::GuestMemory>::new(test_state(&root.0), false);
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
            Arc::ptr_eq(
                &table.description(first).unwrap(),
                &table.description(second).unwrap()
            ),
            "a publication between captures split the description"
        );
    }

    /// A bare table gives its open standard descriptors slots, with
    /// no executor having made their entries first.
    #[test]
    fn a_bare_table_slots_its_standard_descriptors() {
        let root = TestDir::new();
        let state = test_state(&root.0);
        assert!(state.slots.is_empty());
        let table = FileTableState::try_from_elf(&state).unwrap();
        for fd in 0..=2 {
            assert!(
                table.description(fd).is_some(),
                "open standard descriptor {fd} has no slot"
            );
        }
    }

    #[test]
    fn closing_untouched_standard_descriptors_succeeds_once() {
        for fd in [0u64, 1, 2] {
            let root = TestDir::new();
            let memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
            let mut e = ElfExecutor::new(native_loaded_state(&root.0), true);
            assert!(e.state.closed_standard_fds.is_empty());
            assert_eq!(
                call(&mut e, &memory, libc::SYS_close, [fd, 0, 0, 0, 0, 0]),
                0,
                "close {fd}"
            );
            assert_eq!(
                call(&mut e, &memory, libc::SYS_close, [fd, 0, 0, 0, 0, 0]),
                negative_errno(libc::EBADF)
            );
            assert!(e.state.closed_standard_fds.contains(&(fd as i32)));
        }
    }

    #[test]
    fn publication_refuses_a_signalfd_record_without_a_slot() {
        let root = TestDir::new();
        let state = test_state(&root.0);
        state
            .process_signals
            .lock()
            .unwrap()
            .signalfd_masks
            .insert(99, SharedSignalFdMask::new(KernelSigset::default()));
        assert!(
            FileTableState::try_from_elf(&state)
                .unwrap_err()
                .to_string()
                .contains("signalfd 99")
        );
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
        let mut executor = ElfExecutor::<crate::GuestMemory>::new(test_state(&root.0), false);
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
            &mut executor,
            &memory,
            receiver,
            0,
            super::RIGHTS_CONTROL_CAPACITY,
        );
        assert_eq!(
            (result, rights.len()),
            (1, 1),
            "receive: {result} {rights:?}"
        );
        assert_eq!(
            call(
                &mut executor,
                &memory,
                libc::SYS_dup2,
                [rights[0] as u64, eventfd as u64, 0, 0, 0, 0]
            ),
            eventfd
        );
        let table = executor.file_table.lock().unwrap();
        assert!(
            table.slot(eventfd as i32).unwrap().native_poll.is_none(),
            "publication resurrected the retired binding"
        );
    }

    /// Aliases in one message group into one description, as the sender
    /// had them, even though no table holds it while the message is
    /// queued: the sender closes both aliases before the receive.
    #[test]
    fn rights_in_flight_carry_one_description_past_the_senders_close() {
        let root = TestDir::new();
        let memory = super::pidfd_test_memory();
        let (state, fd) = state_with_file(&root, "sent");
        let mut executor = ElfExecutor::<crate::GuestMemory>::new(state, false);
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
                libc::SYS_lseek,
                [fd as u64, 4, libc::SEEK_SET as u64, 0, 0, 0]
            ),
            4
        );
        let description = executor.file_table.lock().unwrap().description(fd).unwrap();
        let (sender, receiver) =
            super::pidfd_test_socket_pair(&mut executor, &memory, libc::SOCK_STREAM);
        assert_eq!(
            super::pidfd_test_send_rights(&mut executor, &memory, sender, &[fd, dup as i32]),
            1,
            "send of two aliases"
        );
        for closing in [i64::from(fd), dup] {
            super::pidfd_test_close(&mut executor, &memory, closing);
        }
        let (result, rights, _) = super::pidfd_test_receive_rights(
            &mut executor,
            &memory,
            receiver,
            0,
            super::RIGHTS_CONTROL_CAPACITY,
        );
        assert_eq!(
            (result, rights.len()),
            (1, 2),
            "receive: {result} {rights:?}"
        );
        assert_eq!(
            call(
                &mut executor,
                &memory,
                libc::SYS_lseek,
                [rights[0] as u64, 0, libc::SEEK_CUR as u64, 0, 0, 0]
            ),
            4,
            "the offset is still the description's"
        );
        let table = executor.file_table.lock().unwrap();
        assert!(
            Arc::ptr_eq(
                &table.description(rights[0]).unwrap(),
                &table.description(rights[1]).unwrap()
            ),
            "one message's aliases should group"
        );
        assert!(
            !Arc::ptr_eq(&description, &table.description(rights[0]).unwrap()),
            "an ordinary right goes unrecorded, so it gets a fresh identity"
        );
    }

    /// A peek leaves an ordinary right queued for the consuming receive.
    #[test]
    fn a_peek_of_an_ordinary_right_leaves_its_description_in_flight() {
        let root = TestDir::new();
        let memory = super::pidfd_test_memory();
        let (state, fd) = state_with_file(&root, "peeked");
        let mut executor = ElfExecutor::<crate::GuestMemory>::new(state, false);
        let (sender, receiver) =
            super::pidfd_test_socket_pair(&mut executor, &memory, libc::SOCK_STREAM);
        assert_eq!(
            super::pidfd_test_send_rights(&mut executor, &memory, sender, &[fd]),
            1
        );
        let (result, peeked, _) = super::pidfd_test_receive_rights(
            &mut executor,
            &memory,
            receiver,
            libc::MSG_PEEK,
            super::RIGHTS_CONTROL_CAPACITY,
        );
        assert_eq!((result, peeked.len()), (1, 1), "peek: {result} {peeked:?}");
        let (result, rights, _) = super::pidfd_test_receive_rights(
            &mut executor,
            &memory,
            receiver,
            0,
            super::RIGHTS_CONTROL_CAPACITY,
        );
        assert_eq!(
            (result, rights.len()),
            (1, 1),
            "receive: {result} {rights:?}"
        );
        assert_ne!(peeked[0], rights[0], "the peek left the right queued");
    }

    /// Linux drops a descriptor whose receiver closes without
    /// reading it, so a pipe reader gets end of file. Native Linux
    /// answers 0 for stream, seqpacket and datagram pairs alike.
    /// The case runs alone in a child, because that read only sees the end of
    /// the pipe where no fork beside the case holds a copy of the writer.
    #[test]
    fn an_unseen_discard_gives_a_pipe_reader_end_of_file() {
        if super::pidfd_test_run_isolated(
            "fd_authority_tests::an_unseen_discard_gives_a_pipe_reader_end_of_file",
        ) {
            return;
        }
        let root = TestDir::new();
        let memory = super::pidfd_test_memory();
        let mut executor = ElfExecutor::<crate::GuestMemory>::new(test_state(&root.0), false);
        assert_eq!(
            call(
                &mut executor,
                &memory,
                libc::SYS_pipe2,
                [super::PIDFD_TEST_PAIR, libc::O_NONBLOCK as u64, 0, 0, 0, 0]
            ),
            0
        );
        let mut ends = [0_u8; 8];
        memory.read_raw(super::PIDFD_TEST_PAIR, &mut ends).unwrap();
        let reader = i32::from_ne_bytes(ends[..4].try_into().unwrap());
        let writer = i32::from_ne_bytes(ends[4..].try_into().unwrap());
        let (sender, receiver) =
            super::pidfd_test_socket_pair(&mut executor, &memory, libc::SOCK_STREAM);
        assert_eq!(
            super::pidfd_test_send_rights(&mut executor, &memory, sender, &[writer]),
            1
        );
        for closing in [i64::from(writer), receiver, sender] {
            super::pidfd_test_close(&mut executor, &memory, closing);
        }
        assert_eq!(
            call(
                &mut executor,
                &memory,
                libc::SYS_read,
                [reader as u64, super::PIDFD_TEST_BYTE, 1, 0, 0, 0]
            ),
            0,
            "every writer is gone, so the reader should see end of file"
        );
    }

    /// The same discard releases a lock and shows a hangup, as
    /// native Linux does: nothing here may keep the descriptor open
    /// once its queue is gone. The guest's own flock stays refused,
    /// so the lock is a host one on its file. The case runs alone in
    /// a child, because its closes are only last closes where no
    /// fork beside the case holds the host descriptors.
    #[test]
    fn an_unseen_discard_releases_a_lock_and_shows_a_hangup() {
        if super::pidfd_test_run_isolated(
            "fd_authority_tests::an_unseen_discard_releases_a_lock_and_shows_a_hangup",
        ) {
            return;
        }
        use std::os::unix::io::AsRawFd as _;
        let root = TestDir::new();
        let memory = super::pidfd_test_memory();
        let (state, fd) = state_with_file(&root, "locked");
        let mut executor = ElfExecutor::<crate::GuestMemory>::new(state, false);
        let host = host_fd(&executor.state, crate::elf::GuestFd(fd))
            .map(crate::elf::HostFd::raw)
            .unwrap();
        assert_eq!(
            unsafe { libc::flock(host, libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        let (sender, receiver) =
            super::pidfd_test_socket_pair(&mut executor, &memory, libc::SOCK_STREAM);
        assert_eq!(
            super::pidfd_test_send_rights(&mut executor, &memory, sender, &[fd]),
            1
        );
        for closing in [i64::from(fd), receiver, sender] {
            super::pidfd_test_close(&mut executor, &memory, closing);
        }
        let probe = std::fs::File::open(root.0.join("locked")).unwrap();
        assert_eq!(
            unsafe { libc::flock(probe.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0,
            "an unseen discard kept the lock held"
        );
        // A socket end sent unseen leaves its peer hung up.
        let (kept, sent) = super::pidfd_test_socket_pair(
            &mut executor,
            &memory,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK,
        );
        let (sender, receiver) =
            super::pidfd_test_socket_pair(&mut executor, &memory, libc::SOCK_STREAM);
        assert_eq!(
            super::pidfd_test_send_rights(&mut executor, &memory, sender, &[sent as i32]),
            1
        );
        for closing in [sent, receiver, sender] {
            super::pidfd_test_close(&mut executor, &memory, closing);
        }
        assert_eq!(
            call(
                &mut executor,
                &memory,
                libc::SYS_read,
                [kept as u64, super::PIDFD_TEST_BYTE, 1, 0, 0, 0]
            ),
            0,
            "the peer should see the hangup as end of file"
        );
    }

    /// Ordinary sends have no bound here, as they didn't on main:
    /// even with the tracked bound exhausted by an epoll right, an
    /// ordinary send still goes through.
    #[test]
    fn ordinary_rights_have_no_bound() {
        with_tracked_rights_bound(1, || {
            let root = TestDir::new();
            let memory = super::pidfd_test_memory();
            let (state, fd) = state_with_file(&root, "unbounded");
            let mut executor = ElfExecutor::<crate::GuestMemory>::new(state, false);
            let epoll = call(&mut executor, &memory, libc::SYS_epoll_create1, [0; 6]);
            let (sender, _receiver) =
                super::pidfd_test_socket_pair(&mut executor, &memory, libc::SOCK_STREAM);
            assert_eq!(
                super::pidfd_test_send_rights(&mut executor, &memory, sender, &[epoll as i32]),
                1
            );
            for _ in 0..4 {
                assert_eq!(
                    super::pidfd_test_send_rights(&mut executor, &memory, sender, &[fd, fd]),
                    1,
                    "an ordinary send hit a bound Linux doesn't give it"
                );
            }
        });
    }

    /// An unrelated export forgets every recorded pair, but a right
    /// already queued on one still comes back inside the run, so its
    /// pin has to go with it: Linux gives the pipe's reader end of
    /// file once the received writer closes.
    /// The case runs alone in a child, because that read only sees the end of
    /// the pipe where no fork beside the case holds a copy of the writer.
    #[test]
    fn a_right_received_after_an_unrelated_export_releases_its_pin() {
        if super::pidfd_test_run_isolated(
            "fd_authority_tests::a_right_received_after_an_unrelated_export_releases_its_pin",
        ) {
            return;
        }
        let root = TestDir::new();
        let memory = super::pidfd_test_memory();
        let mut state = test_state(&root.0);
        let (_outside, inside) = std::os::unix::net::UnixStream::pair().unwrap();
        state.insert_file(40, std::fs::File::from(std::os::fd::OwnedFd::from(inside)));
        let mut executor = ElfExecutor::<crate::GuestMemory>::new(state, false);
        assert_eq!(
            call(
                &mut executor,
                &memory,
                libc::SYS_pipe2,
                [super::PIDFD_TEST_PAIR, libc::O_NONBLOCK as u64, 0, 0, 0, 0]
            ),
            0
        );
        let mut ends = [0_u8; 8];
        memory.read_raw(super::PIDFD_TEST_PAIR, &mut ends).unwrap();
        let reader = i32::from_ne_bytes(ends[..4].try_into().unwrap());
        let writer = i32::from_ne_bytes(ends[4..].try_into().unwrap());
        let (sender, receiver) =
            super::pidfd_test_socket_pair(&mut executor, &memory, libc::SOCK_STREAM);
        let (unrelated, _peer) =
            super::pidfd_test_socket_pair(&mut executor, &memory, libc::SOCK_STREAM);
        assert_eq!(
            super::pidfd_test_send_rights(&mut executor, &memory, sender, &[writer]),
            1
        );
        super::pidfd_test_close(&mut executor, &memory, i64::from(writer));
        assert_eq!(
            super::pidfd_test_send_rights(&mut executor, &memory, 40, &[unrelated as i32]),
            1,
            "an unrelated socket leaves the run"
        );
        let (result, rights, _) = super::pidfd_test_receive_rights(
            &mut executor,
            &memory,
            receiver,
            0,
            super::RIGHTS_CONTROL_CAPACITY,
        );
        assert_eq!((result, rights.len()), (1, 1));
        super::pidfd_test_close(&mut executor, &memory, i64::from(rights[0]));
        assert_eq!(
            call(
                &mut executor,
                &memory,
                libc::SYS_read,
                [reader as u64, super::PIDFD_TEST_BYTE, 1, 0, 0, 0]
            ),
            0,
            "every writer is closed, so the reader should see end of file"
        );
    }

    /// An end of a pair that crosses the run while no guest holds it comes
    /// back with a new identity and the same queue, so a right sent to it
    /// before or after it moved still releases its pin: Linux gives the
    /// pipe's reader end of file once the received writer closes. The
    /// case runs alone in a child, because that read only sees the end
    /// of the pipe where no fork beside the case holds a copy of the
    /// writer.
    #[test]
    fn a_right_sent_to_an_end_that_moved_unheld_releases_its_pin() {
        if super::pidfd_test_run_isolated(
            "fd_authority_tests::a_right_sent_to_an_end_that_moved_unheld_releases_its_pin",
        ) {
            return;
        }
        for sent_before in [true, false] {
            let root = TestDir::new();
            let memory = super::pidfd_test_memory();
            let mut executor = ElfExecutor::<crate::GuestMemory>::new(test_state(&root.0), false);
            assert_eq!(
                call(
                    &mut executor,
                    &memory,
                    libc::SYS_pipe2,
                    [super::PIDFD_TEST_PAIR, libc::O_NONBLOCK as u64, 0, 0, 0, 0]
                ),
                0
            );
            let mut ends = [0_u8; 8];
            memory.read_raw(super::PIDFD_TEST_PAIR, &mut ends).unwrap();
            let reader = i32::from_ne_bytes(ends[..4].try_into().unwrap());
            let writer = i32::from_ne_bytes(ends[4..].try_into().unwrap());
            let (kept, crossing) =
                super::pidfd_test_socket_pair(&mut executor, &memory, libc::SOCK_STREAM);
            let (carrier_sender, carrier) =
                super::pidfd_test_socket_pair(&mut executor, &memory, libc::SOCK_STREAM);
            let send_writer = |executor: &mut ElfExecutor| {
                assert_eq!(
                    super::pidfd_test_send_rights(executor, &memory, kept, &[writer]),
                    1
                );
                super::pidfd_test_close(executor, &memory, i64::from(writer));
            };
            if sent_before {
                send_writer(&mut executor);
            }
            assert_eq!(
                super::pidfd_test_send_rights(
                    &mut executor,
                    &memory,
                    carrier_sender,
                    &[crossing as i32],
                ),
                1
            );
            super::pidfd_test_close(&mut executor, &memory, crossing);
            let (result, rights, _) = super::pidfd_test_receive_rights(
                &mut executor,
                &memory,
                carrier,
                0,
                super::RIGHTS_CONTROL_CAPACITY,
            );
            assert_eq!((result, rights.len()), (1, 1));
            let crossed = i64::from(rights[0]);
            if !sent_before {
                send_writer(&mut executor);
            }
            let (result, rights, _) = super::pidfd_test_receive_rights(
                &mut executor,
                &memory,
                crossed,
                0,
                super::RIGHTS_CONTROL_CAPACITY,
            );
            assert_eq!((result, rights.len()), (1, 1));
            super::pidfd_test_close(&mut executor, &memory, i64::from(rights[0]));
            assert_eq!(
                call(
                    &mut executor,
                    &memory,
                    libc::SYS_read,
                    [reader as u64, super::PIDFD_TEST_BYTE, 1, 0, 0, 0]
                ),
                0,
                "every writer is closed (sent before the move: {sent_before})"
            );
        }
    }

    /// A send that may leave the run pins nothing, since no receive
    /// here could ever release the pin.
    #[test]
    fn a_right_that_may_leave_the_run_is_not_pinned() {
        let root = TestDir::new();
        let (state, fd) = state_with_file(&root, "exported");
        let executor = ElfExecutor::<crate::GuestMemory>::new(state, false);
        let (outside, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let host = host_fd(&executor.state, crate::elf::GuestFd(fd))
            .map(crate::elf::HostFd::raw)
            .unwrap();
        let mut route = None;
        assert!(matches!(
            register_description_transfer(
                &executor.state,
                fd,
                host,
                std::os::unix::io::AsRawFd::as_raw_fd(&outside),
                &mut route,
            ),
            Ok(DescriptionRight::Unrecorded)
        ));
        assert_eq!(
            description_rights_in_flight_in(&executor.state.file_identity_table.lock().unwrap()),
            0
        );
    }

    /// The tracked bound still covers the kinds with facts: a
    /// second epoll right past it fails, while ordinary rights in
    /// the same messages don't count.
    #[test]
    fn fact_rights_still_share_one_bound() {
        with_tracked_rights_bound(1, || {
            let root = TestDir::new();
            let memory = super::pidfd_test_memory();
            let (state, fd) = state_with_file(&root, "mixed");
            let mut executor = ElfExecutor::<crate::GuestMemory>::new(state, false);
            let epoll = call(&mut executor, &memory, libc::SYS_epoll_create1, [0; 6]);
            let (sender, _receiver) =
                super::pidfd_test_socket_pair(&mut executor, &memory, libc::SOCK_STREAM);
            assert_eq!(
                super::pidfd_test_send_rights(&mut executor, &memory, sender, &[epoll as i32, fd]),
                1
            );
            assert_eq!(
                super::pidfd_test_send_rights(&mut executor, &memory, sender, &[epoll as i32]),
                negative_errno(libc::ETOOMANYREFS)
            );
        });
    }

    /// Two aliases of one epoll come back with one description, not
    /// one epoll identity and two ids.
    #[test]
    fn epoll_aliases_in_flight_keep_one_description() {
        let root = TestDir::new();
        let memory = super::pidfd_test_memory();
        let mut executor = ElfExecutor::<crate::GuestMemory>::new(test_state(&root.0), false);
        let epoll = call(&mut executor, &memory, libc::SYS_epoll_create1, [0; 6]) as i32;
        let dup = call(
            &mut executor,
            &memory,
            libc::SYS_dup,
            [epoll as u64, 0, 0, 0, 0, 0],
        ) as i32;
        let description = executor
            .file_table
            .lock()
            .unwrap()
            .description(epoll)
            .unwrap();
        let (sender, receiver) =
            super::pidfd_test_socket_pair(&mut executor, &memory, libc::SOCK_STREAM);
        assert_eq!(
            super::pidfd_test_send_rights(&mut executor, &memory, sender, &[epoll, dup]),
            1
        );
        let (result, rights, _) = super::pidfd_test_receive_rights(
            &mut executor,
            &memory,
            receiver,
            0,
            super::RIGHTS_CONTROL_CAPACITY,
        );
        assert_eq!((result, rights.len()), (1, 2));
        let table = executor.file_table.lock().unwrap();
        for right in rights {
            assert!(Arc::ptr_eq(
                &description,
                &table.description(right).unwrap()
            ));
        }
    }

    /// A pin whose last right went under an open peek window goes
    /// when the window closes, so a pipe reaches end of file. The
    /// case runs alone in a child, because that read only sees the
    /// end of the pipe where no fork beside the case holds a copy
    /// of the writer.
    #[test]
    fn a_peek_window_releases_the_pin_it_kept() {
        if super::pidfd_test_run_isolated(
            "fd_authority_tests::a_peek_window_releases_the_pin_it_kept",
        ) {
            return;
        }
        let root = TestDir::new();
        let memory = super::pidfd_test_memory();
        let mut executor = ElfExecutor::<crate::GuestMemory>::new(test_state(&root.0), false);
        assert_eq!(
            call(
                &mut executor,
                &memory,
                libc::SYS_pipe2,
                [super::PIDFD_TEST_PAIR, libc::O_NONBLOCK as u64, 0, 0, 0, 0]
            ),
            0
        );
        let mut ends = [0_u8; 8];
        memory.read_raw(super::PIDFD_TEST_PAIR, &mut ends).unwrap();
        let reader = i32::from_ne_bytes(ends[..4].try_into().unwrap());
        let writer = i32::from_ne_bytes(ends[4..].try_into().unwrap());
        let (sender, receiver) =
            super::pidfd_test_socket_pair(&mut executor, &memory, libc::SOCK_STREAM);
        assert_eq!(
            super::pidfd_test_send_rights(&mut executor, &memory, sender, &[writer]),
            1
        );
        let window = PeekWindow::open(&executor.state);
        let (_, rights, _) = super::pidfd_test_receive_rights(
            &mut executor,
            &memory,
            receiver,
            0,
            super::RIGHTS_CONTROL_CAPACITY,
        );
        for closing in [i64::from(writer), i64::from(rights[0]), receiver, sender] {
            super::pidfd_test_close(&mut executor, &memory, closing);
        }
        drop(window);
        assert_eq!(
            call(
                &mut executor,
                &memory,
                libc::SYS_read,
                [reader as u64, super::PIDFD_TEST_BYTE, 1, 0, 0, 0]
            ),
            0,
            "every right was accounted, so the pipe ends"
        );
    }

    /// A truncated ordinary right leaves nothing behind, and a host
    /// that can't compare descriptions still sends one.
    #[test]
    fn truncated_and_incomparable_rights_answer_honestly() {
        let root = TestDir::new();
        let memory = super::pidfd_test_memory();
        let (state, fd) = state_with_file(&root, "truncated");
        let mut executor = ElfExecutor::<crate::GuestMemory>::new(state, false);
        let (sender, receiver) =
            super::pidfd_test_socket_pair(&mut executor, &memory, libc::SOCK_STREAM);
        assert_eq!(
            super::pidfd_test_send_rights(&mut executor, &memory, sender, &[fd]),
            1
        );
        let (result, rights, flags) =
            super::pidfd_test_receive_rights(&mut executor, &memory, receiver, 0, 0);
        assert_eq!((result, rights.len()), (1, 0));
        assert_ne!(flags & libc::MSG_CTRUNC, 0);
        assert!(
            executor
                .state
                .file_identity_table
                .lock()
                .unwrap()
                .description_transfers
                .is_empty()
        );
        mapping_list::DESCRIPTIONS_INCOMPARABLE_TEST_HOOK.with(|h| h.set(true));
        let sent = super::pidfd_test_send_rights(&mut executor, &memory, sender, &[fd]);
        mapping_list::DESCRIPTIONS_INCOMPARABLE_TEST_HOOK.with(|h| h.set(false));
        assert_eq!(sent, 1, "an ordinary send needs no comparison");
        assert_eq!(executor.take_unsupported_refusal(), None);
    }

    /// An outside copy has no credit to take,
    /// and two outside aliases in one message are one description.
    #[test]
    fn outside_copies_group_without_stealing_credit() {
        use std::os::unix::io::AsRawFd as _;
        let root = TestDir::new();
        let memory = super::pidfd_test_memory();
        let (mut state, fd) = state_with_file(&root, "outside");
        let (outside, inside) = std::os::unix::net::UnixStream::pair().unwrap();
        state.insert_file(40, std::fs::File::from(std::os::fd::OwnedFd::from(inside)));
        let mut executor = ElfExecutor::<crate::GuestMemory>::new(state, false);
        let description = executor.file_table.lock().unwrap().description(fd).unwrap();
        let (sender, receiver) =
            super::pidfd_test_socket_pair(&mut executor, &memory, libc::SOCK_STREAM);
        assert_eq!(
            super::pidfd_test_send_rights(&mut executor, &memory, sender, &[fd]),
            1
        );
        // The same description arrives from outside first, twice.
        let host = host_fd(&executor.state, crate::elf::GuestFd(fd))
            .map(crate::elf::HostFd::raw)
            .unwrap();
        super::pidfd_test_native_send_rights(outside.as_raw_fd(), &[host, host]);
        let (_, imported, _) = super::pidfd_test_receive_rights(
            &mut executor,
            &memory,
            40,
            0,
            super::RIGHTS_CONTROL_CAPACITY,
        );
        assert_eq!(imported.len(), 2);
        {
            let table = executor.file_table.lock().unwrap();
            assert!(
                Arc::ptr_eq(
                    &table.description(imported[0]).unwrap(),
                    &table.description(imported[1]).unwrap()
                ),
                "one message's aliases group"
            );
            assert!(!Arc::ptr_eq(
                &description,
                &table.description(imported[0]).unwrap()
            ));
        }
        let (_, rights, _) = super::pidfd_test_receive_rights(
            &mut executor,
            &memory,
            receiver,
            0,
            super::RIGHTS_CONTROL_CAPACITY,
        );
        assert!(
            !Arc::ptr_eq(
                &description,
                &executor
                    .file_table
                    .lock()
                    .unwrap()
                    .description(rights[0])
                    .unwrap()
            ),
            "an ordinary in-run right is unrecorded too"
        );
    }

    /// Proc aliases keep one description beside their facts.
    #[test]
    fn proc_aliases_in_flight_keep_one_description() {
        let root = TestDir::new();
        let memory = super::pidfd_test_memory();
        let mut executor = ElfExecutor::<crate::GuestMemory>::new(test_state(&root.0), false);
        memory.write_raw(0x800, b"/proc/self/status\0").unwrap();
        let fd = call(
            &mut executor,
            &memory,
            libc::SYS_openat,
            [libc::AT_FDCWD as u64, 0x800, libc::O_RDONLY as u64, 0, 0, 0],
        ) as i32;
        assert!(fd >= 0, "open status: {fd}");
        let dup = call(
            &mut executor,
            &memory,
            libc::SYS_dup,
            [fd as u64, 0, 0, 0, 0, 0],
        ) as i32;
        let description = executor.file_table.lock().unwrap().description(fd).unwrap();
        let (sender, receiver) =
            super::pidfd_test_socket_pair(&mut executor, &memory, libc::SOCK_STREAM);
        assert_eq!(
            super::pidfd_test_send_rights(&mut executor, &memory, sender, &[fd, dup]),
            1
        );
        let (_, rights, _) = super::pidfd_test_receive_rights(
            &mut executor,
            &memory,
            receiver,
            0,
            super::RIGHTS_CONTROL_CAPACITY,
        );
        assert_eq!(rights.len(), 2);
        let table = executor.file_table.lock().unwrap();
        for right in rights {
            assert!(Arc::ptr_eq(
                &description,
                &table.description(right).unwrap()
            ));
        }
    }

    /// A descriptor closed through the real path holds no
    /// close-on-exec fact, and the file that reuses its number
    /// doesn't inherit one.
    #[test]
    fn a_closed_descriptor_holds_no_cloexec_fact() {
        let root = TestDir::new();
        let memory = super::pidfd_test_memory();
        let (state, fd) = state_with_file(&root, "closed");
        let mut executor = ElfExecutor::<crate::GuestMemory>::new(state, false);
        assert_eq!(
            call(
                &mut executor,
                &memory,
                libc::SYS_fcntl,
                [
                    fd as u64,
                    libc::F_SETFD as u64,
                    libc::FD_CLOEXEC as u64,
                    0,
                    0,
                    0
                ]
            ),
            0
        );
        assert!(
            executor
                .file_table
                .lock()
                .unwrap()
                .cloexec_fds()
                .contains(&fd)
        );
        super::pidfd_test_close(&mut executor, &memory, i64::from(fd));
        assert!(
            !executor
                .file_table
                .lock()
                .unwrap()
                .cloexec_fds()
                .contains(&fd)
        );
        let reused = call(&mut executor, &memory, libc::SYS_dup, [0, 0, 0, 0, 0, 0]) as i32;
        assert_eq!(reused, fd, "the dup reuses the closed number");
        assert!(
            !executor
                .file_table
                .lock()
                .unwrap()
                .cloexec_fds()
                .contains(&fd)
        );
    }

    /// A missing stdin enters the snapshot as closed, and the guest
    /// can still open descriptor zero.
    #[test]
    fn a_missing_stdin_still_lets_the_guest_open_zero() {
        let root = TestDir::new();
        let memory = super::pidfd_test_memory();
        let mut state = test_state(&root.0);
        state.stdin = None;
        state.slots.remove(&0);
        let mut executor = ElfExecutor::<crate::GuestMemory>::new(state, false);
        assert!(
            executor
                .file_table
                .lock()
                .unwrap()
                .closed_standard_fds()
                .contains(&0)
        );
        std::fs::write(root.0.join("zero"), "x").unwrap();
        memory.write_raw(0x800, b"zero\0").unwrap();
        let fd = call(
            &mut executor,
            &memory,
            libc::SYS_openat,
            [libc::AT_FDCWD as u64, 0x800, libc::O_RDONLY as u64, 0, 0, 0],
        );
        assert_eq!(fd, 0, "open should take descriptor zero");
        assert_eq!(
            call(
                &mut executor,
                &memory,
                libc::SYS_read,
                [0, super::PIDFD_TEST_BYTE, 1, 0, 0, 0]
            ),
            1
        );
    }
}
