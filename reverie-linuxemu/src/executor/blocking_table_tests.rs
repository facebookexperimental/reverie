/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

// A call that waits in the host must not hold the descriptor table's lock
// while it does: a sibling thread's quick calls would stop for as long as
// the wait lasted, and one that only the sibling can end would never end.
// Each case ends its wait from the table-released hook, which also opens a
// descriptor there, so the call has to keep the sibling's change too.

fn blocking_standalone(root: &TestDir) -> ElfExecutor {
    let table = Arc::new(
        crate::extension::ExtensionTableBuilder::standalone(
            crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111]),
        )
        .build(),
    );
    ElfExecutor::<GuestMemory>::new(test_state_with_table(&root.0, table), false)
}

/// Arms the hook that runs `end` once the table lock is released, after a
/// sibling has opened an eventfd there. Returns that descriptor's cell.
fn blocking_hook(
    sibling: std::rc::Rc<std::cell::RefCell<ElfExecutor>>,
    end: impl FnOnce() + 'static,
) -> std::rc::Rc<std::cell::RefCell<i64>> {
    let opened = std::rc::Rc::new(std::cell::RefCell::new(-1_i64));
    let cell = opened.clone();
    TABLE_RELEASED_TEST_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            let memory = pidfd_test_memory();
            *cell.borrow_mut() = pidfd_test_call(
                &mut sibling.borrow_mut(),
                &memory,
                libc::SYS_eventfd2,
                [0; 6],
            );
            end();
        }))
    });
    opened
}

#[test]
fn a_waiting_fcntl_lock_does_not_hold_the_table_lock() {
    let root = TestDir::new();
    let mut memory = pidfd_test_memory();
    std::fs::write(root.0.join("file"), b"x").unwrap();
    let executor = std::rc::Rc::new(std::cell::RefCell::new(blocking_standalone(&root)));
    memory.write(0x100, b"file\0").unwrap();
    let fd = pidfd_test_call(
        &mut executor.borrow_mut(),
        &memory,
        libc::SYS_openat,
        [libc::AT_FDCWD as u64, 0x100, libc::O_RDWR as u64, 0, 0, 0],
    );
    assert!(fd >= 0);
    let mut thread = executor.borrow().thread_child(9).unwrap();
    // Another description holds the OFD lock until the hook drops it.
    let holder = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(root.0.join("file"))
        .unwrap();
    let mut lock: libc::flock = unsafe { std::mem::zeroed() };
    lock.l_type = libc::F_WRLCK as i16;
    assert_eq!(
        unsafe { libc::fcntl(holder.as_raw_fd(), libc::F_OFD_SETLK, &lock) },
        0
    );
    let holder = std::rc::Rc::new(std::cell::RefCell::new(Some(holder)));
    let held = holder.clone();
    let opened = blocking_hook(executor.clone(), move || {
        held.borrow_mut().take();
    });
    assert_eq!(write_struct(&ProviderMemory(&memory), 0x200, &GuestFlock::from(&lock)), 0);
    assert_eq!(
        pidfd_test_call(
            &mut thread,
            &memory,
            libc::SYS_fcntl,
            [fd as u64, libc::F_SETLKW as u64, 0x200, 0, 0, 0]
        ),
        0
    );
    assert!(*opened.borrow() >= 0, "the sibling ran during the wait: {}", *opened.borrow());
}

#[test]
fn a_blocking_fifo_open_does_not_hold_the_table_lock() {
    if pidfd_test_run_isolated("a_blocking_fifo_open_does_not_hold_the_table_lock") {
        return;
    }
    let root = TestDir::new();
    let mut memory = pidfd_test_memory();
    let executor = std::rc::Rc::new(std::cell::RefCell::new(blocking_standalone(&root)));
    let mut thread = executor.borrow().thread_child(9).unwrap();
    // Room above the soft limit is what lets a directory copy exist.
    let original = pidfd_test_nofile();
    pidfd_test_set_nofile(8192, original.rlim_max);
    let fifo = root.0.join("fifo");
    let c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    memory.write(0x100, b"fifo\0").unwrap();
    let writer = std::rc::Rc::new(std::cell::RefCell::new(None));
    let held = writer.clone();
    let opened = blocking_hook(executor.clone(), move || {
        // The writer nonblocking: it would fail if no reader were on its
        // way, and holding it keeps the reader from seeing EOF.
        *held.borrow_mut() = Some(
            std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&fifo)
                .ok(),
        );
    });
    // The hook runs before the host open, so the writer above can't be
    // there yet; a host thread opens it while the call waits instead.
    let fifo2 = root.0.join("fifo");
    let waiter = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(200));
        std::fs::OpenOptions::new().write(true).open(fifo2)
    });
    let fd = pidfd_test_call(
        &mut thread,
        &memory,
        libc::SYS_openat,
        [libc::AT_FDCWD as u64, 0x100, libc::O_RDONLY as u64, 0, 0, 0],
    );
    let _writer = waiter.join().unwrap().unwrap();
    assert!(fd >= 0, "the fifo opened: {fd}");
    assert!(*opened.borrow() >= 0, "the sibling ran during the wait");
    assert_ne!(fd, *opened.borrow(), "no two threads share a number");
}


/// The directory copy is this backend's own, so it must not spend the
/// last descriptor under the limit and leave the guest's fifo open
/// with EMFILE for a call Linux would serve.
#[test]
fn a_fifo_open_at_the_descriptor_limit_does_not_pay_for_the_directory_copy() {
    if pidfd_test_run_isolated(
        "a_fifo_open_at_the_descriptor_limit_does_not_pay_for_the_directory_copy",
    ) {
        return;
    }
    let root = TestDir::new();
    let mut memory = pidfd_test_memory();
    let mut executor = blocking_standalone(&root);
    let fifo = root.0.join("fifo");
    let c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    // A reader-writer keeps the fifo from waiting; the limit is the case.
    let _holder = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&fifo)
        .unwrap();
    memory.write(0x100, b".\0").unwrap();
    let dirfd = pidfd_test_call(
        &mut executor,
        &memory,
        libc::SYS_openat,
        [
            libc::AT_FDCWD as u64,
            0x100,
            (libc::O_RDONLY | libc::O_DIRECTORY) as u64,
            0,
            0,
            0,
        ],
    );
    assert!(dirfd >= 0, "directory: {dirfd}");
    let original = pidfd_test_nofile();
    let soft = 128 as libc::rlim_t;
    assert!(original.rlim_max > soft);
    let mut fillers = Vec::new();
    while pidfd_test_open_descriptors() < soft - 1 {
        fillers.push(std::fs::File::open("/dev/null").unwrap());
    }
    assert!(fillers.iter().all(|file| (file.as_raw_fd() as libc::rlim_t) < soft));
    pidfd_test_set_nofile(soft, original.rlim_max);
    memory.write(0x100, b"fifo\0").unwrap();
    let fd = pidfd_test_call(
        &mut executor,
        &memory,
        libc::SYS_openat,
        [dirfd as u64, 0x100, libc::O_RDONLY as u64, 0, 0, 0],
    );
    pidfd_test_set_nofile(original.rlim_cur, original.rlim_max);
    assert!(fd >= 0, "the fifo opened at the limit: {fd}");
}

#[test]
fn a_blocking_openat2_fifo_open_does_not_hold_the_table_lock() {
    if pidfd_test_run_isolated("a_blocking_openat2_fifo_open_does_not_hold_the_table_lock") {
        return;
    }
    let root = TestDir::new();
    let mut memory = pidfd_test_memory();
    let executor = std::rc::Rc::new(std::cell::RefCell::new(blocking_standalone(&root)));
    let mut thread = executor.borrow().thread_child(9).unwrap();
    let original = pidfd_test_nofile();
    pidfd_test_set_nofile(8192, original.rlim_max);
    let fifo = root.0.join("fifo2");
    let c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    memory.write(0x100, b"fifo2\0").unwrap();
    memory.write(0x200, &[0u8; 24]).unwrap();
    let opened = blocking_hook(executor.clone(), || {});
    let fifo2 = fifo.clone();
    let waiter = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(200));
        std::fs::OpenOptions::new().write(true).open(fifo2)
    });
    let fd = pidfd_test_call(
        &mut thread,
        &memory,
        libc::SYS_openat2,
        [libc::AT_FDCWD as u64, 0x100, 0x200, 24, 0, 0],
    );
    let _writer = waiter.join().unwrap().unwrap();
    assert!(fd >= 0, "the fifo opened: {fd}");
    assert!(*opened.borrow() >= 0, "the sibling ran during the wait");
    assert!(
        thread.state.guest_file(*opened.borrow() as i32).is_some(),
        "the sibling's descriptor survives the install"
    );
}

#[test]
fn a_full_shared_table_answers_emfile_before_creating() {
    let root = TestDir::new();
    let mut memory = pidfd_test_memory();
    let executor = std::rc::Rc::new(std::cell::RefCell::new(blocking_standalone(&root)));
    executor.borrow().state.resource_limits.lock().unwrap().nofile.current = 3;
    let mut thread = executor.borrow().thread_child(9).unwrap();
    memory.write(0x100, b"new\0").unwrap();
    assert_eq!(
        pidfd_test_call(
            &mut thread,
            &memory,
            libc::SYS_openat,
            [libc::AT_FDCWD as u64, 0x100, (libc::O_CREAT | libc::O_RDWR) as u64, 0o600, 0, 0]
        ),
        negative_errno(libc::EMFILE)
    );
    assert!(!root.0.join("new").exists(), "nothing was created");
    // Linux reserves first, so a missing path also gets EMFILE.
    memory.write(0x100, b"missing/x\0").unwrap();
    assert_eq!(
        pidfd_test_call(
            &mut thread,
            &memory,
            libc::SYS_openat,
            [libc::AT_FDCWD as u64, 0x100, libc::O_RDONLY as u64, 0, 0, 0]
        ),
        negative_errno(libc::EMFILE)
    );
}

#[test]
fn equal_host_limits_still_open_through_a_directory() {
    if pidfd_test_run_isolated("equal_host_limits_still_open_through_a_directory") {
        return;
    }
    let root = TestDir::new();
    let mut memory = pidfd_test_memory();
    std::fs::write(root.0.join("file"), b"x").unwrap();
    let executor = std::rc::Rc::new(std::cell::RefCell::new(blocking_standalone(&root)));
    let mut thread = executor.borrow().thread_child(9).unwrap();
    memory.write(0x100, b".\0").unwrap();
    let dirfd = pidfd_test_call(
        &mut thread,
        &memory,
        libc::SYS_openat,
        [libc::AT_FDCWD as u64, 0x100, (libc::O_RDONLY | libc::O_DIRECTORY) as u64, 0, 0, 0],
    );
    assert!(dirfd >= 0);
    let original = pidfd_test_nofile();
    pidfd_test_set_nofile(original.rlim_cur, original.rlim_cur);
    memory.write(0x100, b"file\0").unwrap();
    let fd = pidfd_test_call(
        &mut thread,
        &memory,
        libc::SYS_openat,
        [dirfd as u64, 0x100, libc::O_RDONLY as u64, 0, 0, 0],
    );
    pidfd_test_set_nofile(original.rlim_cur, original.rlim_max);
    assert!(fd >= 0, "equal limits opened: {fd}");
}

#[test]
fn bad_arguments_win_over_a_full_table() {
    let root = TestDir::new();
    let mut memory = pidfd_test_memory();
    let executor = std::rc::Rc::new(std::cell::RefCell::new(blocking_standalone(&root)));
    executor.borrow().state.resource_limits.lock().unwrap().nofile.current = 3;
    let mut thread = executor.borrow().thread_child(9).unwrap();
    memory.write(0x100, b"\0").unwrap();
    assert_eq!(
        pidfd_test_call(&mut thread, &memory, libc::SYS_openat, [libc::AT_FDCWD as u64, 0x100, 0, 0, 0, 0]),
        negative_errno(libc::ENOENT)
    );
    memory.write(0x100, b"x\0").unwrap();
    assert_eq!(
        pidfd_test_call(
            &mut thread,
            &memory,
            libc::SYS_openat,
            [libc::AT_FDCWD as u64, 0x100, libc::O_TMPFILE as u64, 0, 0, 0]
        ),
        negative_errno(libc::EINVAL)
    );
    assert_eq!(
        pidfd_test_call(&mut thread, &memory, libc::SYS_openat, [libc::AT_FDCWD as u64, 0x7fff_0000, 0, 0, 0, 0]),
        negative_errno(libc::EFAULT)
    );
}

#[test]
fn a_single_thread_open_takes_the_old_way() {
    if pidfd_test_run_isolated("a_single_thread_open_takes_the_old_way") {
        return;
    }
    let root = TestDir::new();
    let mut memory = pidfd_test_memory();
    std::fs::write(root.0.join("file"), b"x").unwrap();
    let mut executor = blocking_standalone(&root);
    memory.write(0x100, b".\0").unwrap();
    let dirfd = pidfd_test_call(
        &mut executor,
        &memory,
        libc::SYS_openat,
        [libc::AT_FDCWD as u64, 0x100, (libc::O_RDONLY | libc::O_DIRECTORY) as u64, 0, 0, 0],
    );
    // One host slot remains. A directory copy would take it and the
    // open itself would get EMFILE, so this boundary sees the clone.
    let soft = 128 as libc::rlim_t;
    let mut fillers = Vec::new();
    while pidfd_test_open_descriptors() < soft - 2 {
        fillers.push(std::fs::File::open("/dev/null").unwrap());
    }
    pidfd_test_set_nofile(soft, soft);
    memory.write(0x100, b"file\0").unwrap();
    let fd = pidfd_test_call(
        &mut executor,
        &memory,
        libc::SYS_openat,
        [dirfd as u64, 0x100, 0, 0, 0, 0],
    );
    assert!(fd >= 0, "the only slot served the open: {fd}");
}
#[test]
fn equal_limits_keep_the_last_host_slot_for_the_open() {
    if pidfd_test_run_isolated("equal_limits_keep_the_last_host_slot_for_the_open") {
        return;
    }
    let root = TestDir::new();
    let mut memory = pidfd_test_memory();
    std::fs::write(root.0.join("file"), b"x").unwrap();
    let executor = std::rc::Rc::new(std::cell::RefCell::new(blocking_standalone(&root)));
    let mut thread = executor.borrow().thread_child(9).unwrap();
    memory.write(0x100, b".\0").unwrap();
    let dirfd = pidfd_test_call(
        &mut thread,
        &memory,
        libc::SYS_openat,
        [libc::AT_FDCWD as u64, 0x100, (libc::O_RDONLY | libc::O_DIRECTORY) as u64, 0, 0, 0],
    );
    let original = pidfd_test_nofile();
    let soft = 128 as libc::rlim_t;
    let mut fillers = Vec::new();
    // Two slots: the open and its publication copy. A directory
    // copy beside them would leave one of those without a slot.
    while pidfd_test_open_descriptors() < soft - 2 {
        fillers.push(std::fs::File::open("/dev/null").unwrap());
    }
    pidfd_test_set_nofile(soft, soft);
    memory.write(0x100, b"file\0").unwrap();
    let fd = pidfd_test_call(
        &mut thread,
        &memory,
        libc::SYS_openat,
        [dirfd as u64, 0x100, 0, 0, 0, 0],
    );
    let _ = original;
    assert!(fd >= 0, "the last slot served the open: {fd}");
}
