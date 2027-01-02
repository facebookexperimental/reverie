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
use reverie_linuxemu::executor::ChildCompletion;
use reverie_linuxemu::executor::ChildCompletionSlot;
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
    executor_configured(
        effective,
        reverie_linuxemu::machine::FixedMachine::standalone(),
    )
}

fn executor_configured(
    effective: u64,
    machine: reverie_linuxemu::machine::FixedMachine,
) -> ElfExecutor {
    let builder = standalone_builder()
        .with_machine(machine)
        .expect("a machine a guest can name");
    executor_composed(effective, builder)
}

fn standalone_builder() -> ExtensionTableBuilder {
    ExtensionTableBuilder::standalone(LauncherIdentity::for_test(4321, 8765, &[1111, 2222]))
}

fn executor_composed(effective: u64, mut builder: ExtensionTableBuilder) -> ElfExecutor {
    host_nofile_at_start();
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
        // A known call nobody answers, now that getrusage has a handler.
        (
            libc::SYS_acct,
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

fn write_limit(memory: &GuestMemory, address: u64, current: u64, maximum: u64) {
    let mut bytes = current.to_ne_bytes().to_vec();
    bytes.extend_from_slice(&maximum.to_ne_bytes());
    memory.write_raw(address, &bytes).unwrap();
}

fn read_limit(memory: &GuestMemory, address: u64) -> (u64, u64) {
    let mut bytes = [0; 16];
    memory.read_raw(address, &mut bytes).unwrap();
    (
        u64::from_ne_bytes(bytes[..8].try_into().unwrap()),
        u64::from_ne_bytes(bytes[8..].try_into().unwrap()),
    )
}

/// The host's descriptor limit before any standalone load raises it.
/// Every executor in this process captures it first, so a case that
/// runs later can't compare a guest against a limit another case moved.
fn host_nofile_at_start() -> (u64, u64) {
    static LIMIT: std::sync::OnceLock<(u64, u64)> = std::sync::OnceLock::new();
    *LIMIT.get_or_init(|| host_limit(libc::RLIMIT_NOFILE))
}

fn host_limit(resource: libc::__rlimit_resource_t) -> (u64, u64) {
    // SAFETY: limit is writable for the call.
    let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::getrlimit(resource, &mut limit) }, 0);
    (limit.rlim_cur, limit.rlim_max)
}

/// The limits builds read. NOFILE and CORE are the launcher's, because
/// state enforces those; the stack is the layout's 8 MiB, whatever the
/// launcher had, since that's what's mapped.
#[test]
fn standalone_limits_start_from_the_launcher_and_the_layout() {
    let memory = guest_memory();
    // Before the executor exists: a standalone load raises the host
    // soft limit, so reading afterwards would compare against itself.
    let host_nofile = host_nofile_at_start();
    let mut executor = executor_for_pid_2();
    for (resource, expected) in [
        (libc::RLIMIT_NOFILE, {
            let h = host_nofile;
            (h.0.min(1 << 20), h.1.min(1 << 20))
        }),
        (libc::RLIMIT_CORE, host_limit(libc::RLIMIT_CORE)),
        (libc::RLIMIT_STACK, (8 * 1024 * 1024, u64::MAX)),
        // Finite on a real host, and unlimited would be invented.
        (libc::RLIMIT_NICE, host_limit(libc::RLIMIT_NICE)),
        (libc::RLIMIT_MEMLOCK, host_limit(libc::RLIMIT_MEMLOCK)),
        (libc::RLIMIT_NPROC, host_limit(libc::RLIMIT_NPROC)),
        (libc::RLIMIT_AS, host_limit(libc::RLIMIT_AS)),
    ] {
        assert_eq!(
            call(
                &mut executor,
                &memory,
                libc::SYS_prlimit64,
                [0, resource as u64, 0, 0x800, 0, 0]
            )
            .0,
            0,
            "resource {resource}"
        );
        assert_eq!(read_limit(&memory, 0x800), expected, "resource {resource}");
    }
    // The legacy calls answer the same state.
    assert_eq!(
        call(
            &mut executor,
            &memory,
            libc::SYS_getrlimit,
            [libc::RLIMIT_STACK as u64, 0x800, 0, 0, 0, 0]
        )
        .0,
        0
    );
    assert_eq!(read_limit(&memory, 0x800).0, 8 * 1024 * 1024);
}

/// Linux's validation, and a lowered NOFILE that really bounds the
/// descriptor table rather than decorating it.
#[test]
fn a_lowered_nofile_bounds_allocations_and_core_keeps_its_state() {
    let memory = guest_memory();
    let mut executor = executor_for_pid_2();
    let host = host_nofile_at_start();
    let nofile = (host.0.min(1 << 20), host.1.min(1 << 20));
    for (args, expected) in [
        ([0, 999, 0, 0x800, 0, 0], errno(libc::EINVAL)),
        (
            [999, libc::RLIMIT_NOFILE as u64, 0, 0x800, 0, 0],
            errno(libc::ESRCH),
        ),
        (
            [0, libc::RLIMIT_NOFILE as u64, 0, u64::MAX, 0, 0],
            errno(libc::EFAULT),
        ),
    ] {
        assert_eq!(
            call(&mut executor, &memory, libc::SYS_prlimit64, args).0,
            expected,
            "{args:?}"
        );
    }
    // A thread naming itself gets its process's limits, since Linux
    // looks the ID up as a task.
    let mut thread = executor.thread_child(3).unwrap();
    assert_eq!(
        call(
            &mut thread,
            &memory,
            libc::SYS_prlimit64,
            [3, libc::RLIMIT_NOFILE as u64, 0, 0x800, 0, 0]
        )
        .0,
        0
    );
    // The leader naming that sibling gets the same limits, because
    // Linux accepts any thread ID here.
    assert_eq!(
        call(
            &mut executor,
            &memory,
            libc::SYS_prlimit64,
            [3, libc::RLIMIT_NOFILE as u64, 0, 0x800, 0, 0]
        )
        .0,
        0,
        "a sibling thread's ID"
    );
    // A soft limit above the hard one is EINVAL; raising the hard one
    // without CAP_SYS_RESOURCE is EPERM.
    write_limit(&memory, 0x800, nofile.1.saturating_add(1), nofile.1);
    assert_eq!(
        call(
            &mut executor,
            &memory,
            libc::SYS_prlimit64,
            [0, libc::RLIMIT_NOFILE as u64, 0x800, 0, 0, 0]
        )
        .0,
        errno(libc::EINVAL)
    );
    if nofile.1 != u64::MAX {
        write_limit(&memory, 0x800, nofile.0, nofile.1 + 1);
        assert_eq!(
            call(
                &mut executor,
                &memory,
                libc::SYS_prlimit64,
                [0, libc::RLIMIT_NOFILE as u64, 0x800, 0, 0, 0]
            )
            .0,
            errno(libc::EPERM)
        );
    }
    // Lower it to 8. The old limit comes back, descriptors already
    // open stay, and new allocations stop at the bound.
    write_limit(&memory, 0x800, 8, nofile.1);
    assert_eq!(
        call(
            &mut executor,
            &memory,
            libc::SYS_prlimit64,
            [0, libc::RLIMIT_NOFILE as u64, 0x800, 0x900, 0, 0]
        )
        .0,
        0
    );
    assert_eq!(read_limit(&memory, 0x900), nofile);
    memory.write_raw(0x100, b"/dev/null\0").unwrap();
    let mut opened = Vec::new();
    loop {
        let fd = call(
            &mut executor,
            &memory,
            libc::SYS_openat,
            [libc::AT_FDCWD as u64, 0x100, libc::O_RDONLY as u64, 0, 0, 0],
        )
        .0;
        if fd < 0 {
            assert_eq!(
                fd,
                errno(libc::EMFILE),
                "the lowered limit bounds allocations"
            );
            break;
        }
        assert!(fd < 8, "descriptor {fd} is at or above the lowered limit");
        opened.push(fd);
        assert!(opened.len() < 16, "allocations didn't stop");
    }
    // CORE is state too, so a value the host doesn't have reads
    // back. A CI host's hard CORE limit is often zero, so this half
    // runs with CAP_SYS_RESOURCE and raises the hard limit itself,
    // which is the only way Linux would allow it either.
    let mut executor = executor_with_capabilities(1 << 24);
    write_limit(&memory, 0x800, 4096, u64::MAX);
    assert_eq!(
        call(
            &mut executor,
            &memory,
            libc::SYS_setrlimit,
            [libc::RLIMIT_CORE as u64, 0x800, 0, 0, 0, 0]
        )
        .0,
        0
    );
    assert_eq!(
        call(
            &mut executor,
            &memory,
            libc::SYS_prlimit64,
            [0, libc::RLIMIT_CORE as u64, 0, 0x900, 0, 0]
        )
        .0,
        0
    );
    assert_eq!(
        read_limit(&memory, 0x900).0,
        4096,
        "a value the host doesn't have"
    );
    // A thread shares limits and a fork keeps its own.
    let mut thread = executor.thread_child(3).unwrap();
    write_limit(&memory, 0x800, 6, nofile.1);
    assert_eq!(
        call(
            &mut thread,
            &memory,
            libc::SYS_prlimit64,
            [0, libc::RLIMIT_NOFILE as u64, 0x800, 0, 0, 0]
        )
        .0,
        0
    );
    assert_eq!(
        call(
            &mut executor,
            &memory,
            libc::SYS_prlimit64,
            [0, libc::RLIMIT_NOFILE as u64, 0, 0x900, 0, 0]
        )
        .0,
        0
    );
    assert_eq!(
        read_limit(&memory, 0x900).0,
        6,
        "thread lowered it for its sibling"
    );
    let mut child = executor.fork_child(7, false, false).unwrap();
    write_limit(&memory, 0x800, 5, nofile.1);
    assert_eq!(
        call(
            &mut child,
            &memory,
            libc::SYS_prlimit64,
            [0, libc::RLIMIT_NOFILE as u64, 0x800, 0, 0, 0]
        )
        .0,
        0
    );
    assert_eq!(
        call(
            &mut executor,
            &memory,
            libc::SYS_prlimit64,
            [0, libc::RLIMIT_NOFILE as u64, 0, 0x900, 0, 0]
        )
        .0,
        0
    );
    assert_eq!(read_limit(&memory, 0x900).0, 6, "fork kept its own copy");
    // A limit nothing enforces yet isn't stored as decoration, and
    // the refusal is typed: Linux would really make both changes, so
    // a bare errno would hide them from the run's refusal list.
    for resource in [libc::RLIMIT_AS, libc::RLIMIT_STACK] {
        write_limit(&memory, 0x800, 1024 * 1024, 1024 * 1024);
        let (result, refusal) = call(
            &mut executor,
            &memory,
            libc::SYS_prlimit64,
            [0, resource as u64, 0x800, 0, 0, 0],
        );
        assert_eq!(result, errno(libc::ENOSYS), "resource {resource}");
        assert_eq!(
            operation(refusal),
            Some(UnsupportedOperation::ResourceLimits),
            "resource {resource} refused by name"
        );
    }
    // The stack still reads as the layout's, so nothing was stored.
    assert_eq!(
        call(
            &mut executor,
            &memory,
            libc::SYS_prlimit64,
            [0, libc::RLIMIT_STACK as u64, 0, 0x900, 0, 0]
        )
        .0,
        0
    );
    assert_eq!(read_limit(&memory, 0x900).0, 8 * 1024 * 1024);
    // A negative pid names nobody, as Linux has it.
    assert_eq!(
        call(
            &mut executor,
            &memory,
            libc::SYS_prlimit64,
            [u64::MAX, libc::RLIMIT_NOFILE as u64, 0, 0x900, 0, 0]
        )
        .0,
        errno(libc::ESRCH)
    );
}

/// The configured CPU count, as a mask. A build counts these bits to
/// size its job pool. The procfs tables aren't claims yet, so the
/// agreement asserted here is with their renderer, not with a file a
/// guest opened.
#[test]
fn affinity_reports_the_configured_cpus() {
    let memory = guest_memory();
    // Four, because one can't tell a configured count from a
    // hardcoded one or from the default machine's.
    let machine = reverie_linuxemu::machine::FixedMachine {
        cpus: 4,
        ..reverie_linuxemu::machine::FixedMachine::standalone()
    };
    let mut executor = executor_configured(0, machine);
    let written = call(
        &mut executor,
        &memory,
        libc::SYS_sched_getaffinity,
        [0, 128, 0x800, 0, 0, 0],
    )
    .0;
    assert!(written > 0, "the return is bytes written: {written}");
    let mut bytes = [0; 128];
    memory.read_raw(0x800, &mut bytes).unwrap();
    let cpus: u32 = bytes.iter().map(|b| b.count_ones()).sum();
    assert_eq!(cpus, 4, "the configured count, not the host's");
    assert_eq!(bytes[0] & 0xf, 0xf);
    let schedstat = reverie_linuxemu_ext_procfs::FixedFile::Schedstat.contents(
        &reverie_linuxemu::machine::FixedMachine {
            cpus: 4,
            ..reverie_linuxemu::machine::FixedMachine::standalone()
        },
    );
    assert_eq!(
        String::from_utf8(schedstat)
            .unwrap()
            .lines()
            .filter(|l| l.starts_with("cpu"))
            .count(),
        4,
        "the per-CPU renderer reads the same description"
    );
    // Both ends of the count refuse where the caller can be told.
    for cpus in [0, 1025, u32::MAX] {
        let machine = reverie_linuxemu::machine::FixedMachine {
            cpus,
            ..reverie_linuxemu::machine::FixedMachine::standalone()
        };
        assert!(
            ExtensionTableBuilder::standalone(LauncherIdentity::for_test(1, 1, &[]))
                .with_machine(machine)
                .is_err(),
            "{cpus}"
        );
    }
    // The default machine is still one, so the count really came
    // from the description.
    let mut plain = executor_for_pid_2();
    assert!(
        call(
            &mut plain,
            &memory,
            libc::SYS_sched_getaffinity,
            [0, 128, 0x900, 0, 0, 0]
        )
        .0 > 0
    );
    let mut bytes = [0; 128];
    memory.read_raw(0x900, &mut bytes).unwrap();
    assert_eq!(bytes.iter().map(|b| b.count_ones()).sum::<u32>(), 1);
    // A sibling shares the mask; a number nobody holds doesn't exist.
    let _child = executor.fork_child(7, false, false).unwrap();
    assert!(
        call(
            &mut executor,
            &memory,
            libc::SYS_sched_getaffinity,
            [7, 128, 0x800, 0, 0, 0]
        )
        .0 > 0,
        "a known sibling"
    );
    for (args, expected) in [
        ([0, 0, 0x800, 0, 0, 0], errno(libc::EINVAL)),
        ([999, 128, 0x800, 0, 0, 0], errno(libc::ESRCH)),
        ([u64::MAX, 128, 0x800, 0, 0, 0], errno(libc::ESRCH)),
        ([0, 1028, 0x800, 0, 0, 0], errno(libc::EINVAL)),
        ([0, 4, 0x800, 0, 0, 0], errno(libc::EINVAL)),
        ([u64::MAX, 0, 0x800, 0, 0, 0], errno(libc::EINVAL)),
        ([0, 128, u64::MAX, 0, 0, 0], errno(libc::EFAULT)),
    ] {
        assert_eq!(
            call(&mut executor, &memory, libc::SYS_sched_getaffinity, args).0,
            expected,
            "{args:?}"
        );
    }
    // The length is an unsigned int, so high bits don't widen it.
    assert_eq!(
        call(
            &mut executor,
            &memory,
            libc::SYS_sched_getaffinity,
            [0, (1_u64 << 32) | 128, 0x800, 0, 0, 0]
        )
        .0,
        8
    );
    // getcpu answers the same machine.
    assert_eq!(
        call(
            &mut executor,
            &memory,
            libc::SYS_getcpu,
            [0x800, 0x804, 0, 0, 0, 0]
        )
        .0,
        0
    );
    assert_eq!([read_u32(&memory, 0x800), read_u32(&memory, 0x804)], [0, 0]);
}

/// Every traced tool-decided call answers in one guest, which is what
/// A5 has to prove now that A2 and A3 took the handlers.
#[test]
fn no_traced_call_still_refuses() {
    let memory = guest_memory();
    let mut executor = executor_for_pid_2();
    for (number, args) in [
        (libc::SYS_getpgrp, [0; 6]),
        (libc::SYS_getuid, [0; 6]),
        (libc::SYS_geteuid, [0; 6]),
        (libc::SYS_getgid, [0; 6]),
        (libc::SYS_getegid, [0; 6]),
        (libc::SYS_setresuid, [MINUS_ONE, 4321, MINUS_ONE, 0, 0, 0]),
        (libc::SYS_setresgid, [MINUS_ONE, 8765, MINUS_ONE, 0, 0, 0]),
        (
            libc::SYS_prlimit64,
            [0, libc::RLIMIT_STACK as u64, 0, 0x800, 0, 0],
        ),
        (libc::SYS_sched_getaffinity, [0, 128, 0x800, 0, 0, 0]),
    ] {
        let (result, refusal) = call(&mut executor, &memory, number, args);
        assert!(
            result >= 0 && refusal.is_none(),
            "syscall {number}: {result} {refusal:?}"
        );
    }
}

/// CPU accounting's three readings agree, and none of them is the
/// host's. Uptime near zero is the case a host-reading plant fails.
#[test]
fn cpu_accounting_readings_agree_and_uptime_is_the_runs() {
    let memory = guest_memory();
    let mut executor = executor_for_pid_2();
    // Enough charged work that a times writing zeros can't pass, and
    // every reading below accounts for the call that asked.
    for _ in 0..1000 {
        call(&mut executor, &memory, libc::SYS_getpid, [0; 6]);
    }
    assert_eq!(
        call(
            &mut executor,
            &memory,
            libc::SYS_getrusage,
            [libc::RUSAGE_SELF as u64, 0x800, 0, 0, 0, 0]
        )
        .0,
        0
    );
    let mut bytes = [0; 32];
    memory.read_raw(0x800, &mut bytes).unwrap();
    let word = |i: usize| i64::from_ne_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap());
    let (user, system) = (word(0) * 1_000_000 + word(1), word(2) * 1_000_000 + word(3));
    assert_eq!(
        (user, system),
        (1_001_000, 1_001_000),
        "one millisecond each per call"
    );
    let ticks = call(
        &mut executor,
        &memory,
        libc::SYS_times,
        [0x800, 0, 0, 0, 0, 0],
    )
    .0;
    let mut tms = [0; 32];
    memory.read_raw(0x800, &mut tms).unwrap();
    let t = |i: usize| i64::from_ne_bytes(tms[i * 8..i * 8 + 8].try_into().unwrap());
    assert_eq!(
        [t(0), t(1), t(2), t(3)],
        [100, 100, 0, 0],
        "times exactly, in 10 ms ticks"
    );
    assert_eq!(ticks, 200, "the run's clock in the same ticks");
    for clock in [
        libc::CLOCK_PROCESS_CPUTIME_ID,
        libc::CLOCK_THREAD_CPUTIME_ID,
    ] {
        assert_eq!(
            call(
                &mut executor,
                &memory,
                libc::SYS_clock_gettime,
                [clock as u64, 0x800, 0, 0, 0, 0]
            )
            .0,
            0
        );
        let mut b = [0; 16];
        memory.read_raw(0x800, &mut b).unwrap();
        let sec = i64::from_ne_bytes(b[..8].try_into().unwrap());
        let nsec = i64::from_ne_bytes(b[8..].try_into().unwrap());
        assert!(
            sec * 1_000_000_000 + nsec >= 2_000_000_000,
            "the CPU clock carries both halves"
        );
    }
    assert_eq!(
        call(
            &mut executor,
            &memory,
            libc::SYS_sysinfo,
            [0x800, 0, 0, 0, 0, 0]
        )
        .0,
        0
    );
    let mut info = [0; 112];
    memory.read_raw(0x800, &mut info).unwrap();
    let uptime = i64::from_ne_bytes(info[..8].try_into().unwrap());
    assert!(
        (0..60).contains(&uptime),
        "uptime {uptime} isn't the host's"
    );
    let totalram = u64::from_ne_bytes(info[32..40].try_into().unwrap());
    assert_eq!(
        totalram,
        2 * 1024 * 1024 * 1024,
        "the fixed machine's memory"
    );
    assert_eq!(
        u16::from_ne_bytes(info[80..82].try_into().unwrap()),
        1,
        "one process"
    );
    assert_eq!(
        u32::from_ne_bytes(info[104..108].try_into().unwrap()),
        1,
        "bytes, so mem_unit is one"
    );
    assert_eq!(&info[82..88], &[0; 6], "Linux zeroes the padding");
    // A thread's total is its own, and the process carries both.
    let mut thread = executor.thread_child(3).unwrap();
    for _ in 0..100 {
        call(&mut thread, &memory, libc::SYS_getpid, [0; 6]);
    }
    let total = |executor: &mut ElfExecutor, who: i32| {
        assert_eq!(
            call(
                executor,
                &memory,
                libc::SYS_getrusage,
                [who as u64, 0x800, 0, 0, 0, 0]
            )
            .0,
            0
        );
        let mut b = [0; 32];
        memory.read_raw(0x800, &mut b).unwrap();
        let w = |i: usize| i64::from_ne_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
        w(0) * 1_000_000 + w(1) + w(2) * 1_000_000 + w(3)
    };
    let mine = total(&mut executor, libc::RUSAGE_THREAD);
    let ours = total(&mut executor, libc::RUSAGE_SELF);
    assert!(
        ours >= mine + 150_000,
        "the worker's work is the process's, not the caller's: {mine} {ours}"
    );
    for (number, args, expected) in [
        (
            libc::SYS_getrusage,
            [999, 0x800, 0, 0, 0, 0],
            errno(libc::EINVAL),
        ),
        (
            libc::SYS_getrusage,
            [0, u64::MAX, 0, 0, 0, 0],
            errno(libc::EFAULT),
        ),
        (
            libc::SYS_sysinfo,
            [u64::MAX, 0, 0, 0, 0, 0],
            errno(libc::EFAULT),
        ),
    ] {
        assert_eq!(
            call(&mut executor, &memory, number, args).0,
            expected,
            "syscall {number}"
        );
    }
}

/// A run with the host's clock reads it and really sleeps, and what its calls
/// cost stays the guest's own account.
#[test]
fn a_run_with_the_hosts_clock_reads_it_and_sleeps() {
    let memory = guest_memory();
    let mut executor = executor_composed(0, standalone_builder().with_host_clock());
    let mut answer = |number: libc::c_long, args: [u64; 6]| {
        let (result, refusal) = call(&mut executor, &memory, number, args);
        assert!(
            result >= 0 && refusal.is_none(),
            "{number}: {result} {refusal:?}"
        );
        result as u64
    };
    let nanos = |seconds: i64, nanos: i64| seconds as u64 * 1_000_000_000 + nanos as u64;
    let host = |clock: libc::clockid_t| {
        // SAFETY: the time is writable for the call.
        let mut time: libc::timespec = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::clock_gettime(clock, &mut time) }, 0);
        nanos(time.tv_sec, time.tv_nsec)
    };
    let word = |address: u64| {
        let mut bytes = [0; 8];
        memory.read_raw(address, &mut bytes).unwrap();
        i64::from_ne_bytes(bytes)
    };
    for clock in [
        libc::CLOCK_REALTIME,
        libc::CLOCK_MONOTONIC,
        libc::CLOCK_BOOTTIME,
    ] {
        let before = host(clock);
        answer(libc::SYS_clock_gettime, [clock as u64, 0x800, 0, 0, 0, 0]);
        let guest = nanos(word(0x800), word(0x808));
        assert!((before..=host(clock)).contains(&guest), "clock {clock}");
    }
    let before = host(libc::CLOCK_MONOTONIC) / 10_000_000;
    let ticks = answer(libc::SYS_times, [0x800, 0, 0, 0, 0, 0]);
    let after = host(libc::CLOCK_MONOTONIC) / 10_000_000;
    assert!(
        (before..=after).contains(&ticks),
        "{before} {ticks} {after}"
    );

    // Every call costs the guest a millisecond of each kind, and a sleep
    // costs no more than another call.
    let mut cpu_time = || {
        let clock = libc::CLOCK_PROCESS_CPUTIME_ID as u64;
        answer(libc::SYS_clock_gettime, [clock, 0x800, 0, 0, 0, 0]);
        let used = nanos(word(0x800), word(0x808));
        let request = [0_i64, 20_000_000].map(i64::to_ne_bytes).concat();
        memory.write_raw(0x900, &request).unwrap();
        let start = std::time::Instant::now();
        answer(libc::SYS_nanosleep, [0x900, 0, 0, 0, 0, 0]);
        assert!(start.elapsed() >= std::time::Duration::from_millis(20));
        used
    };
    let first = cpu_time();
    assert_eq!(cpu_time() - first, 4_000_000);

    // That account stands still while the guest sleeps, so nobody can sleep
    // until it reaches a time. The host's CPU clock is another one. It would
    // say at once that it's past zero.
    memory.write_raw(0x900, &[0; 16]).unwrap();
    for clock in [
        libc::CLOCK_PROCESS_CPUTIME_ID,
        libc::CLOCK_THREAD_CPUTIME_ID,
    ] {
        for flags in [libc::TIMER_ABSTIME, 0] {
            let args = [clock as u64, flags as u64, 0x900, 0, 0, 0];
            let (result, refusal) = call(&mut executor, &memory, libc::SYS_clock_nanosleep, args);
            assert_eq!(result, -i64::from(libc::EOPNOTSUPP), "{clock} {flags}");
            assert!(refusal.is_none(), "{clock} {flags}: {refusal:?}");
        }
    }
}

/// No reap, no children time, and a child this fixture forked,
/// worked and published the way the runtime does gives its total to
/// wait4, RUSAGE_CHILDREN and times alike.
#[test]
fn children_cpu_time_is_zero_without_a_reap() {
    let memory = guest_memory();
    let mut executor = executor_for_pid_2();
    assert_eq!(
        call(
            &mut executor,
            &memory,
            libc::SYS_getrusage,
            [libc::RUSAGE_CHILDREN as u64, 0x800, 0, 0, 0, 0]
        )
        .0,
        0
    );
    let mut bytes = [0; 16];
    memory.read_raw(0x800, &mut bytes).unwrap();
    assert_eq!(bytes, [0; 16], "no reaped children yet");
    // A child that really worked, reaped through wait4: its rusage,
    // RUSAGE_CHILDREN and times all carry the same total.
    let mut child = executor.fork_child(7, false, false).unwrap();
    for _ in 0..300 {
        call(&mut child, &memory, libc::SYS_getpid, [0; 6]);
    }
    let id = child.signal_task_identity().unwrap().process;
    child.retire_current_thread(reverie_linuxemu::ExitStatus::Exited(3), false);
    drop(child);
    executor
        .publish_child_wait(
            id,
            ChildCompletion::Waitable(reverie_linuxemu::ExitStatus::Exited(3)),
            &ChildCompletionSlot::default(),
            false,
        )
        .unwrap();
    let waited = call(
        &mut executor,
        &memory,
        libc::SYS_wait4,
        [7, 0x900, libc::WNOHANG as u64, 0x800, 0, 0],
    )
    .0;
    assert_eq!(waited, 7, "the reap itself");
    let mut usage = [0; 32];
    memory.read_raw(0x800, &mut usage).unwrap();
    let w = |b: &[u8; 32], i: usize| i64::from_ne_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
    assert_eq!(
        (
            w(&usage, 0) * 1_000_000 + w(&usage, 1),
            w(&usage, 2) * 1_000_000 + w(&usage, 3)
        ),
        (300_000, 300_000),
        "wait4 reports the child, not zeros"
    );
    assert_eq!(
        call(
            &mut executor,
            &memory,
            libc::SYS_getrusage,
            [libc::RUSAGE_CHILDREN as u64, 0x800, 0, 0, 0, 0]
        )
        .0,
        0
    );
    memory.read_raw(0x800, &mut usage).unwrap();
    assert_eq!(
        w(&usage, 1) + w(&usage, 3),
        600_000,
        "children after the reap"
    );
    call(
        &mut executor,
        &memory,
        libc::SYS_times,
        [0x800, 0, 0, 0, 0, 0],
    );
    memory.read_raw(0x800, &mut usage).unwrap();
    assert_eq!(
        [w(&usage, 2), w(&usage, 3)],
        [30, 30],
        "times carries children too"
    );
}

/// The resident peak comes from the guest's own mappings, so a large
/// mapping grows it and unmapping doesn't shrink it.
#[test]
fn maxrss_grows_with_a_mapping_and_stays() {
    let memory = GuestMemory::new(0, 64 * 1024 * 1024).expect("guest memory");
    memory
        .map_user_permissions(0, 0x4000, true, true)
        .expect("map the test window");
    memory.enable_user_access();
    // Allocation cursors live on the memory now, and this memory never
    // went through a load, so the test gives it a window a real mapping
    // fits in. It starts at 2 MiB, where images load, because mmap
    // refuses the boot-reserved addresses below that.
    let window = 2 * 1024 * 1024;
    memory.set_allocation_cursors(reverie_linuxemu::AllocationCursors {
        program_break: window,
        mmap_base: window,
        mmap_next: window,
        mmap_limit: window + 32 * 1024 * 1024,
    });
    let mut executor = executor_for_pid_2();
    let peak = |executor: &mut ElfExecutor| {
        assert_eq!(
            call(
                executor,
                &memory,
                libc::SYS_getrusage,
                [0, 0x800, 0, 0, 0, 0]
            )
            .0,
            0
        );
        let mut bytes = [0; 8];
        memory.read_raw(0x800 + 32, &mut bytes).unwrap();
        i64::from_ne_bytes(bytes)
    };
    let before = peak(&mut executor);
    let size = 16 * 1024 * 1024;
    let address = call(
        &mut executor,
        &memory,
        libc::SYS_mmap,
        [
            0,
            size,
            (libc::PROT_READ | libc::PROT_WRITE) as u64,
            (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64,
            u64::MAX,
            0,
        ],
    )
    .0;
    assert!(address > 0, "mmap {address}");
    let during = peak(&mut executor);
    assert!(
        during >= before + (size as i64 / 1024) / 2,
        "{before} -> {during}"
    );
    assert_eq!(
        call(
            &mut executor,
            &memory,
            libc::SYS_munmap,
            [address as u64, size, 0, 0, 0, 0]
        )
        .0,
        0
    );
    assert_eq!(peak(&mut executor), during, "a peak doesn't shrink");
    // A fork child doesn't inherit the old peak.
    let mut child = executor.fork_child(7, false, false).unwrap();
    assert!(
        peak(&mut child) < during,
        "a child starts from its own usage, not the parent's old peak"
    );
}

/// Refusals gather across a fork, folded by call, and an answered
/// call leaves no row. This is what lets a shell's evidence fail on a
/// child that carried on past ENOSYS.
#[test]
fn refusals_gather_across_a_fork_and_fold_by_call() {
    let memory = guest_memory();
    let mut executor = executor_for_pid_2();
    assert!(executor.recorded_refusals().is_empty());
    call(&mut executor, &memory, libc::SYS_getuid, [0; 6]);
    call(&mut executor, &memory, libc::SYS_seccomp, [0; 6]);
    call(&mut executor, &memory, libc::SYS_acct, [0; 6]);
    let mut child = executor.fork_child(7, false, false).expect("fork child");
    call(&mut child, &memory, libc::SYS_seccomp, [0; 6]);
    call(&mut child, &memory, libc::SYS_setsid, [0; 6]);
    let rows = executor.recorded_refusals();
    assert_eq!(
        rows.iter()
            .map(|row| (row.syscall, row.refusal.operation, row.count))
            .collect::<Vec<_>>(),
        [
            (libc::SYS_seccomp as u64, UnsupportedOperation::Seccomp, 2),
            (
                libc::SYS_acct as u64,
                UnsupportedOperation::UnimplementedSyscall,
                1
            ),
            (
                libc::SYS_setsid as u64,
                UnsupportedOperation::ProcessGroups,
                1
            ),
        ],
        "{rows:?}"
    );
    assert_eq!(child.recorded_refusals(), rows, "one log for the run");
    // A thread records into the same log, and its caller sees it.
    let mut thread = executor.thread_child(3).unwrap();
    call(&mut thread, &memory, libc::SYS_seccomp, [0; 6]);
    let rows = executor.recorded_refusals();
    assert_eq!(
        rows[0].count, 3,
        "the thread's refusal joined the run's: {rows:?}"
    );
    assert_eq!(thread.recorded_refusals(), rows);
    // A retired call Linux itself answers with ENOSYS isn't a
    // refusal, so probing one can't fail a run's evidence.
    assert_eq!(
        call(&mut executor, &memory, 236, [0; 6]),
        (errno(libc::ENOSYS), None)
    );
    assert_eq!(executor.recorded_refusals(), rows);
}

/// One table answers identity, limits, affinity and accounting
/// without a refusal. It runs no shell; that evidence is a guest run.
#[test]
fn one_table_answers_the_standalone_calls() {
    let memory = guest_memory();
    let mut executor = executor_with_capabilities(0);
    for (number, args) in [
        (libc::SYS_getuid, [0; 6]),
        (
            libc::SYS_prlimit64,
            [0, libc::RLIMIT_STACK as u64, 0, 0x800, 0, 0],
        ),
        (libc::SYS_sched_getaffinity, [0, 128, 0x800, 0, 0, 0]),
        (libc::SYS_sysinfo, [0x800, 0, 0, 0, 0, 0]),
        (libc::SYS_getrusage, [0, 0x800, 0, 0, 0, 0]),
    ] {
        let (result, refusal) = call(&mut executor, &memory, number, args);
        assert!(
            result >= 0 && refusal.is_none(),
            "syscall {number}: {result} {refusal:?}"
        );
    }
}

/// A wait the backend doesn't implement records a typed refusal, so
/// an empty file means the run finished with none recorded. make -j2
/// calls pselect6 with no timeout, which is exactly this case; a
/// zero timeout is a readiness probe and stays clean, and a select
/// that returned nothing ready without waiting records one too.
#[test]
fn a_skipped_wait_records_a_typed_refusal() {
    let memory = guest_memory();
    let mut executor = executor_for_pid_2();
    let (result, refusal) = call(
        &mut executor,
        &memory,
        libc::SYS_pselect6,
        [0, 0, 0, 0, 0, 0],
    );
    assert_eq!(result, errno(libc::ENOSYS));
    assert_eq!(
        operation(refusal),
        Some(UnsupportedOperation::Waiting),
        "pselect6 by name"
    );
    memory.write_raw(0x800, &[0; 16]).unwrap();
    let (result, refusal) = call(
        &mut executor,
        &memory,
        libc::SYS_pselect6,
        [0, 0, 0, 0, 0x800, 0],
    );
    assert_eq!(
        (result, operation(refusal)),
        (0, None),
        "a zero timeout probes"
    );
    let (result, refusal) = call(&mut executor, &memory, libc::SYS_select, [0, 0, 0, 0, 0, 0]);
    assert_eq!(result, 0);
    assert_eq!(
        operation(refusal),
        Some(UnsupportedOperation::Waiting),
        "select didn't wait"
    );
    // A suspend with nothing pending, an unknown prctl option and a
    // personality change are declined the same way.
    memory.write_raw(0x800, &[0; 8]).unwrap();
    let (result, refusal) = call(
        &mut executor,
        &memory,
        libc::SYS_rt_sigsuspend,
        [0x800, 8, 0, 0, 0, 0],
    );
    assert_eq!(
        (result, operation(refusal)),
        (errno(libc::ENOSYS), Some(UnsupportedOperation::Waiting))
    );
    for (number, args) in [
        (libc::SYS_prctl, [9999, 0, 0, 0, 0, 0]),
        (libc::SYS_personality, [0x0040_0000, 0, 0, 0, 0, 0]),
    ] {
        let (result, refusal) = call(&mut executor, &memory, number, args);
        assert_eq!(
            (result, operation(refusal)),
            (
                errno(libc::ENOSYS),
                Some(UnsupportedOperation::ProcessState)
            ),
            "syscall {number}"
        );
    }
    let recorded = executor.recorded_refusals();
    assert_eq!(
        recorded.len(),
        5,
        "all reach the run's evidence: {recorded:?}"
    );
}

/// A shell probes `/dev/tty` and polls a child, so neither may record
/// a refusal: Linux gives ENXIO with no controlling terminal, and a
/// standalone poll really waits.
#[test]
fn a_shells_terminal_probe_and_poll_are_ordinary() {
    let memory = guest_memory();
    let mut executor = executor_for_pid_2();
    memory.write_raw(0x100, b"/dev/tty\0").unwrap();
    let (result, refusal) = call(
        &mut executor,
        &memory,
        libc::SYS_openat,
        [libc::AT_FDCWD as u64, 0x100, 0, 0, 0, 0],
    );
    assert_eq!((result, operation(refusal)), (errno(libc::ENXIO), None));
    // An empty pipe with a short timeout times out for real, and the
    // run's clock reaches the deadline.
    assert_eq!(
        call(
            &mut executor,
            &memory,
            libc::SYS_pipe2,
            [0x800, 0, 0, 0, 0, 0]
        )
        .0,
        0
    );
    let mut fds = [0u8; 8];
    memory.read_raw(0x800, &mut fds).unwrap();
    let read = i32::from_ne_bytes(fds[..4].try_into().unwrap());
    let mut pollfd = [0u8; 8];
    pollfd[..4].copy_from_slice(&read.to_ne_bytes());
    pollfd[4..6].copy_from_slice(&libc::POLLIN.to_ne_bytes());
    memory.write_raw(0x900, &pollfd).unwrap();
    let clock = |executor: &mut ElfExecutor| {
        let args = [libc::CLOCK_MONOTONIC as u64, 0xa00, 0, 0, 0, 0];
        assert_eq!(call(executor, &memory, libc::SYS_clock_gettime, args).0, 0);
        let mut time = [0u8; 16];
        memory.read_raw(0xa00, &mut time).unwrap();
        i64::from_ne_bytes(time[..8].try_into().unwrap()) * 1_000_000_000
            + i64::from_ne_bytes(time[8..].try_into().unwrap())
    };
    let before = clock(&mut executor);
    let started = std::time::Instant::now();
    let (result, refusal) = call(
        &mut executor,
        &memory,
        libc::SYS_poll,
        [0x900, 1, 50, 0, 0, 0],
    );
    assert_eq!((result, operation(refusal)), (0, None));
    assert!(
        started.elapsed() >= std::time::Duration::from_millis(50),
        "poll didn't wait: {:?}",
        started.elapsed()
    );
    let moved = clock(&mut executor) - before;
    assert!(moved >= 50_000_000, "the clock moved only {moved} ns");
}
