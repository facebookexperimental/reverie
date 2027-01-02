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
    assert!(*opened.borrow() >= 0, "the sibling ran during the wait");
}

