/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The standalone composition this crate exists for, exercised
//! through checked dispatch: one table carries the standalone
//! handlers and the procfs claims, `getpgrp` names the same group
//! `kill(-pgid)` finds, and the calls nobody answered keep their
//! typed names.

#![cfg(target_arch = "x86_64")]

use std::sync::Arc;
use std::sync::Mutex;

use reverie_linuxemu::GuestMemory;
use reverie_linuxemu::SyscallRequest;
use reverie_linuxemu::credentials::LauncherIdentity;
use reverie_linuxemu::elf::TaskLifecycleTable;
use reverie_linuxemu::executor::ElfExecutor;
use reverie_linuxemu::executor::test_state_with_table;
use reverie_linuxemu::extension::CompositionMode;
use reverie_linuxemu::extension::ExtensionRegistrationError;
use reverie_linuxemu::extension::ExtensionTableBuilder;
use reverie_linuxemu::extension::UnsupportedOperation;
use reverie_linuxemu::extension::UnsupportedRefusal;

const PATH_ADDR: u64 = 0x100;
const BUF_ADDR: u64 = 0x400;
/// The one guest stack line the procfs extension renders from the
/// core's facts snapshot.
const MAPS_CONTENT: &[u8] = b"7fffff800000-7ffffffff000 rw-p 00000000 00:00 0 [stack]\n";

fn guest_memory() -> GuestMemory {
    let memory = GuestMemory::new(0, 0x4000).expect("guest memory");
    memory
        .map_user_permissions(0, 0x4000, true, true)
        .expect("map the test window");
    memory.enable_user_access();
    memory
}

fn call(
    executor: &mut ElfExecutor,
    memory: &GuestMemory,
    number: libc::c_long,
    args: [u64; 6],
) -> (i64, Option<UnsupportedRefusal>) {
    let result = executor
        .execute_checked(&SyscallRequest::new(number as u64, args), memory)
        .expect("checked dispatch answers");
    (result, executor.take_unsupported_refusal())
}

fn operation(refusal: Option<UnsupportedRefusal>) -> Option<UnsupportedOperation> {
    refusal.map(|refusal| refusal.operation)
}

/// A process whose pid, tid, and pgid are all 2, registered as the
/// lifecycle table's root, so a group kill can tell its group (2)
/// from the group a fork child would have if fork invented one (7).
fn executor_for_pid_2() -> ElfExecutor {
    executor_with_capabilities(0)
}

/// The fixture run with exactly `effective` in the calling task's
/// effective set. The identity calls check that set, never the
/// launcher's, so a test has to be able to choose it.
fn executor_with_capabilities(effective: u64) -> ElfExecutor {
    let mut builder =
        ExtensionTableBuilder::standalone(LauncherIdentity::for_test(4321, 8765, &[1111, 2222]));
    reverie_linuxemu_ext_standalone::register(&mut builder).expect("standalone handlers register");
    reverie_linuxemu_ext_procfs::register(&mut builder)
        .expect("procfs claims compose in the same table");
    let table = Arc::new(builder.build());
    assert_eq!(table.mode(), CompositionMode::Standalone);
    assert_eq!(table.names().collect::<Vec<_>>(), ["standalone", "procfs"]);

    let mut state = test_state_with_table(&std::env::temp_dir(), table);
    state.pid = 2;
    state.pgid = 2;
    state.tid = 2;
    state.ppid = 1;
    state.task_lifecycle = Arc::new(Mutex::new(TaskLifecycleTable::with_root(2, 2, 2, true)));
    state.credentials.capability_effective = effective;
    state.credentials.capability_permitted = effective;
    ElfExecutor::new(state, false)
}

#[test]
fn getpgrp_names_the_group_kill_finds_and_procfs_serves_maps() {
    let memory = guest_memory();
    let mut executor = executor_for_pid_2();

    let (pgid, refusal) = call(&mut executor, &memory, libc::SYS_getpgrp, [0; 6]);
    assert_eq!((pgid, refusal), (2, None), "the core's pgid, answered");
    let pgid = i32::try_from(pgid).expect("pgid fits pid_t");
    assert_eq!(
        call(
            &mut executor,
            &memory,
            libc::SYS_kill,
            [(-pgid) as u64, 0, 0, 0, 0, 0]
        ),
        (0, None),
        "kill(-getpgrp(), 0) finds the group"
    );
    assert_eq!(
        call(
            &mut executor,
            &memory,
            libc::SYS_kill,
            [(-7_i32) as u64, 0, 0, 0, 0, 0]
        )
        .0,
        -i64::from(libc::ESRCH),
        "no group is named for a process that does not exist"
    );

    // The same table's proc claim serves maps through the core.
    let mut path = b"/proc/self/maps".to_vec();
    path.push(0);
    memory.write_raw(PATH_ADDR, &path).expect("write path");
    let (fd, refusal) = call(
        &mut executor,
        &memory,
        libc::SYS_openat,
        [
            libc::AT_FDCWD as u64,
            PATH_ADDR,
            libc::O_RDONLY as u64,
            0,
            0,
            0,
        ],
    );
    assert!(fd >= 0, "maps open: {fd}");
    assert_eq!(refusal, None);
    let mut content = Vec::new();
    loop {
        let (read, _) = call(
            &mut executor,
            &memory,
            libc::SYS_read,
            [fd as u64, BUF_ADDR, 64, 0, 0, 0],
        );
        assert!(read >= 0, "maps read: {read}");
        if read == 0 {
            break;
        }
        let mut chunk = vec![0; read as usize];
        memory.read_raw(BUF_ADDR, &mut chunk).expect("read chunk");
        content.extend_from_slice(&chunk);
    }
    assert_eq!(content, MAPS_CONTENT);
    assert_eq!(
        call(
            &mut executor,
            &memory,
            libc::SYS_close,
            [fd as u64, 0, 0, 0, 0, 0]
        )
        .0,
        0
    );

    // A fork child keeps the group, so getpgrp and the group kill
    // still agree where the child's own pid would not.
    let mut child = executor.fork_child(7, false, false).expect("fork child");
    let memory = guest_memory();
    let (child_pgid, refusal) = call(&mut child, &memory, libc::SYS_getpgrp, [0; 6]);
    assert_eq!(
        (child_pgid, refusal),
        (2, None),
        "fork inherits the process group"
    );
    assert_eq!(
        call(
            &mut child,
            &memory,
            libc::SYS_kill,
            [(-2_i32) as u64, 0, 0, 0, 0, 0]
        )
        .0,
        0,
        "kill(-getpgrp(), 0) finds the inherited group"
    );
    assert_eq!(
        call(
            &mut child,
            &memory,
            libc::SYS_kill,
            [(-7_i32) as u64, 0, 0, 0, 0, 0]
        )
        .0,
        -i64::from(libc::ESRCH),
        "fork creates no group named for the child"
    );
}

#[test]
fn unanswered_standalone_calls_keep_their_typed_names() {
    let memory = guest_memory();
    let mut executor = executor_for_pid_2();
    for (number, expected) in [
        (libc::SYS_seccomp, Some(UnsupportedOperation::Seccomp)),
        (libc::SYS_setsid, Some(UnsupportedOperation::ProcessGroups)),
        (libc::SYS_setpgid, Some(UnsupportedOperation::ProcessGroups)),
        (
            libc::SYS_getrusage,
            Some(UnsupportedOperation::UnimplementedSyscall),
        ),
        (libc::SYS_rseq, None),
    ] {
        let (result, refusal) = call(&mut executor, &memory, number, [0; 6]);
        assert_eq!(result, -i64::from(libc::ENOSYS), "syscall {number}");
        assert_eq!(operation(refusal), expected, "syscall {number}");
    }
}

#[test]
fn a_tool_hosted_builder_refuses_the_standalone_handlers() {
    let mut builder = ExtensionTableBuilder::default();
    assert!(matches!(
        reverie_linuxemu_ext_standalone::register(&mut builder),
        Err(ExtensionRegistrationError::ToolDecidedSyscall { number })
            if number == libc::SYS_getpgrp as u64
    ));
}

const CAP_SETGID: u64 = 1 << 6;
const CAP_SETUID: u64 = 1 << 7;
const MINUS_ONE: u64 = 0xffff_ffff;

fn errno(error: libc::c_int) -> i64 {
    -i64::from(error)
}

fn read_u32(memory: &GuestMemory, address: u64) -> u32 {
    let mut bytes = [0; 4];
    memory
        .read_raw(address, &mut bytes)
        .expect("read guest word");
    u32::from_ne_bytes(bytes)
}

/// Every identity call an ordinary task can make, against the native
/// run in the design's evidence. The fixture's IDs aren't this host's,
/// so an answer borrowed from the host can't pass.
#[test]
fn identity_calls_without_capabilities_match_linux() {
    let memory = guest_memory();
    let mut executor = executor_for_pid_2();
    for (number, expected) in [
        (libc::SYS_getuid, 4321),
        (libc::SYS_geteuid, 4321),
        (libc::SYS_getgid, 8765),
        (libc::SYS_getegid, 8765),
    ] {
        assert_eq!(
            call(&mut executor, &memory, number, [0; 6]),
            (expected, None),
            "syscall {number}"
        );
    }
    // Three stores in order: a bad second pointer leaves the first.
    memory.write_raw(0x800, &[0xaa; 12]).unwrap();
    assert_eq!(
        call(
            &mut executor,
            &memory,
            libc::SYS_getresuid,
            [0x800, 0x804, 0x808, 0, 0, 0]
        )
        .0,
        0
    );
    assert_eq!(
        [
            read_u32(&memory, 0x800),
            read_u32(&memory, 0x804),
            read_u32(&memory, 0x808)
        ],
        [4321; 3]
    );
    memory.write_raw(0x800, &[0xaa; 12]).unwrap();
    assert_eq!(
        call(
            &mut executor,
            &memory,
            libc::SYS_getresgid,
            [0x800, u64::MAX, 0x808, 0, 0, 0]
        )
        .0,
        errno(libc::EFAULT)
    );
    assert_eq!(read_u32(&memory, 0x800), 8765, "the earlier store stays");
    assert_eq!(
        read_u32(&memory, 0x808),
        0xaaaa_aaaa,
        "the later one never ran"
    );

    for (number, args, expected) in [
        (libc::SYS_setuid, [4321, 0, 0, 0, 0, 0], 0),
        (libc::SYS_setuid, [4322, 0, 0, 0, 0, 0], errno(libc::EPERM)),
        (
            libc::SYS_setuid,
            [MINUS_ONE, 0, 0, 0, 0, 0],
            errno(libc::EINVAL),
        ),
        (libc::SYS_setgid, [8765, 0, 0, 0, 0, 0], 0),
        (libc::SYS_setgid, [1111, 0, 0, 0, 0, 0], errno(libc::EPERM)),
        (
            libc::SYS_setgid,
            [MINUS_ONE, 0, 0, 0, 0, 0],
            errno(libc::EINVAL),
        ),
        (libc::SYS_setreuid, [MINUS_ONE, MINUS_ONE, 0, 0, 0, 0], 0),
        (
            libc::SYS_setreuid,
            [MINUS_ONE, 4322, 0, 0, 0, 0],
            errno(libc::EPERM),
        ),
        (libc::SYS_setregid, [MINUS_ONE, 8765, 0, 0, 0, 0], 0),
        (
            libc::SYS_setregid,
            [8766, MINUS_ONE, 0, 0, 0, 0],
            errno(libc::EPERM),
        ),
        // Make's exact calls, plus high register bits Linux ignores.
        (
            libc::SYS_setresuid,
            [MINUS_ONE, 4321, MINUS_ONE, 0, 0, 0],
            0,
        ),
        (
            libc::SYS_setresgid,
            [MINUS_ONE, 8765, MINUS_ONE, 0, 0, 0],
            0,
        ),
        (
            libc::SYS_setresuid,
            [MINUS_ONE, 0xdead_0000_0000 | 4321, MINUS_ONE, 0, 0, 0],
            0,
        ),
        (
            libc::SYS_setresuid,
            [MINUS_ONE, 4322, MINUS_ONE, 0, 0, 0],
            errno(libc::EPERM),
        ),
        (
            libc::SYS_setresgid,
            [MINUS_ONE, 8766, MINUS_ONE, 0, 0, 0],
            errno(libc::EPERM),
        ),
        (libc::SYS_setfsuid, [MINUS_ONE, 0, 0, 0, 0, 0], 4321),
        (libc::SYS_setfsuid, [4322, 0, 0, 0, 0, 0], 4321),
        (libc::SYS_setfsgid, [MINUS_ONE, 0, 0, 0, 0, 0], 8765),
        (libc::SYS_setfsgid, [8766, 0, 0, 0, 0, 0], 8765),
        // setgroups refuses before it looks at size or pointer.
        (
            libc::SYS_setgroups,
            [MINUS_ONE, 0, 0, 0, 0, 0],
            errno(libc::EPERM),
        ),
        (
            libc::SYS_setgroups,
            [1, u64::MAX, 0, 0, 0, 0],
            errno(libc::EPERM),
        ),
    ] {
        assert_eq!(
            call(&mut executor, &memory, number, args).0,
            expected,
            "syscall {number} {args:?}"
        );
    }
}

/// A capable task's no-ops keep Linux's answers, and `setgroups`
/// validates in Linux's order before anything is refused by name.
#[test]
fn capable_noops_and_setgroups_validation_match_linux() {
    let memory = guest_memory();
    let mut executor = executor_with_capabilities(CAP_SETUID | CAP_SETGID);
    for (number, args, expected) in [
        (
            libc::SYS_setuid,
            [MINUS_ONE, 0, 0, 0, 0, 0],
            errno(libc::EINVAL),
        ),
        (
            libc::SYS_setgid,
            [MINUS_ONE, 0, 0, 0, 0, 0],
            errno(libc::EINVAL),
        ),
        (libc::SYS_setuid, [4321, 0, 0, 0, 0, 0], 0),
        (
            libc::SYS_setresuid,
            [MINUS_ONE, 4321, MINUS_ONE, 0, 0, 0],
            0,
        ),
        (libc::SYS_setfsuid, [MINUS_ONE, 0, 0, 0, 0, 0], 4321),
        (libc::SYS_setfsgid, [8765, 0, 0, 0, 0, 0], 8765),
        (
            libc::SYS_setgroups,
            [65_537, u64::MAX, 0, 0, 0, 0],
            errno(libc::EINVAL),
        ),
        (
            libc::SYS_setgroups,
            [MINUS_ONE, u64::MAX, 0, 0, 0, 0],
            errno(libc::EINVAL),
        ),
        (
            libc::SYS_setgroups,
            [1, u64::MAX, 0, 0, 0, 0],
            errno(libc::EFAULT),
        ),
    ] {
        assert_eq!(
            call(&mut executor, &memory, number, args).0,
            expected,
            "syscall {number} {args:?}"
        );
    }
    // The same groups in another order change nothing; -1 in the list
    // is EINVAL, and it wins over a later unreadable entry only by
    // coming first.
    let groups: Vec<u8> = [2222_u32, 1111]
        .iter()
        .flat_map(|g| g.to_ne_bytes())
        .collect();
    memory.write_raw(0x800, &groups).unwrap();
    assert_eq!(
        call(
            &mut executor,
            &memory,
            libc::SYS_setgroups,
            [2, 0x800, 0, 0, 0, 0]
        )
        .0,
        0
    );
    let bad: Vec<u8> = [1111_u32, u32::MAX]
        .iter()
        .flat_map(|g| g.to_ne_bytes())
        .collect();
    memory.write_raw(0x800, &bad).unwrap();
    assert_eq!(
        call(
            &mut executor,
            &memory,
            libc::SYS_setgroups,
            [2, 0x800, 0, 0, 0, 0]
        )
        .0,
        errno(libc::EINVAL)
    );
}

/// A change Linux would really make ends the run by name, because a
/// guest that read ENOSYS as an old kernel would carry on wrong.
#[test]
fn a_capable_identity_change_ends_the_run_by_name() {
    let memory = guest_memory();
    let changed: Vec<u8> = [1111_u32, 1111, 2222]
        .iter()
        .flat_map(|g| g.to_ne_bytes())
        .collect();
    memory.write_raw(0x800, &changed).unwrap();
    for (caps, number, args) in [
        (CAP_SETUID, libc::SYS_setuid, [4322, 0, 0, 0, 0, 0]),
        (CAP_SETUID, libc::SYS_setfsuid, [4322, 0, 0, 0, 0, 0]),
        (
            CAP_SETUID,
            libc::SYS_setresuid,
            [MINUS_ONE, 4322, MINUS_ONE, 0, 0, 0],
        ),
        (CAP_SETGID, libc::SYS_setgid, [8766, 0, 0, 0, 0, 0]),
        (CAP_SETGID, libc::SYS_setfsgid, [8766, 0, 0, 0, 0, 0]),
        // A duplicated group is a change: Linux keeps both copies.
        (CAP_SETGID, libc::SYS_setgroups, [3, 0x800, 0, 0, 0, 0]),
        (CAP_SETGID, libc::SYS_setgroups, [0, 0, 0, 0, 0, 0]),
    ] {
        let mut executor = executor_with_capabilities(caps);
        let error = executor
            .execute_checked(&SyscallRequest::new(number as u64, args), &memory)
            .expect_err("a real identity change must end the run");
        assert!(
            matches!(&error, reverie_linuxemu::Error::GuestCallRefused(r) if r.operation == UnsupportedOperation::Credentials),
            "syscall {number}: {error:?}"
        );
    }
    // A forked child ends the run the same way, because the check
    // sits in the wrapper every route returns through.
    let parent = executor_with_capabilities(CAP_SETUID);
    let mut child = parent.fork_child(7, false, false).expect("fork child");
    assert!(matches!(
        child.execute_checked(&SyscallRequest::new(libc::SYS_setuid as u64, [4322, 0, 0, 0, 0, 0]), &memory),
        Err(reverie_linuxemu::Error::GuestCallRefused(r)) if r.operation == UnsupportedOperation::Credentials
    ));
    let mut thread = parent.thread_child(3).expect("thread child");
    assert!(
        matches!(
            thread.execute_checked(&SyscallRequest::new(libc::SYS_setuid as u64, [4322, 0, 0, 0, 0, 0]), &memory),
            Err(reverie_linuxemu::Error::GuestCallRefused(r)) if r.operation == UnsupportedOperation::Credentials
        ),
        "a second thread ends the run too"
    );
    // The other capability doesn't cover it.
    let mut executor = executor_with_capabilities(CAP_SETGID);
    assert_eq!(
        call(
            &mut executor,
            &memory,
            libc::SYS_setuid,
            [4322, 0, 0, 0, 0, 0]
        )
        .0,
        errno(libc::EPERM)
    );
}
