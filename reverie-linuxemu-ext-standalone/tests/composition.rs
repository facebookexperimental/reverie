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
        (
            libc::SYS_getuid,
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
