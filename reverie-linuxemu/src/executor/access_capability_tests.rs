/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

// Included in executor::tests: access(2) and faccessat2(2) after the guest
// drops capabilities with capset(2). Linux checks with the caller's own
// capability sets: for a real-uid root, access(2) uses the permitted set, and
// AT_EACCESS the effective one (`access_override_creds` in fs/open.c). So a
// guest that dropped CAP_DAC_OVERRIDE and CAP_DAC_READ_SEARCH is denied what
// the mode bits deny, even while this process still holds both. A guest that
// holds a capability this process does not is refused by name, since no
// thread of this process can check with its sets, before the host is asked
// anything, path walk included. Each test runs its body as root in a user
// namespace of its own, where the guest starts with every capability, as a
// guest of a container does (`in_read_only_reservation`; of its mounts, only
// the writable tmpfs `elsewhere` is used, for the walk tests' directory).

const ACCESS_CAPABILITY_PATH: u64 = 0x100;
const ACCESS_CAPABILITY_HEADER: u64 = 0x800;
const ACCESS_CAPABILITY_DATA: u64 = 0x900;
/// CAP_DAC_OVERRIDE (1) and CAP_DAC_READ_SEARCH (2), linux/capability.h.
const ACCESS_CAPABILITY_DAC: u64 = (1 << 1) | (1 << 2);
/// CAP_DAC_OVERRIDE alone.
const ACCESS_CAPABILITY_DAC_OVERRIDE: u64 = 1 << 1;

/// Lowers this thread's own effective and permitted sets by `dropped`, with
/// capget(2) and capset(2) for pid 0, which change this thread only. The
/// version 3 ABI: a header, then two {effective, permitted, inheritable}
/// triples, the low 32 bits of each set and then the high 32 bits.
fn access_capability_lower_this_thread(dropped: u64) {
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    let mut header = [LINUX_CAPABILITY_VERSION_3, 0];
    let mut data = [0_u32; 6];
    // SAFETY: header and data are the version 3 ABI's header (version, pid)
    // and two-triple data array, writable for the call.
    let got = unsafe { libc::syscall(libc::SYS_capget, header.as_mut_ptr(), data.as_mut_ptr()) };
    assert_eq!(got, 0);
    for (triple, half) in [(0, dropped as u32), (3, (dropped >> 32) as u32)] {
        data[triple] &= !half;
        data[triple + 1] &= !half;
    }
    // SAFETY: as above, readable for the call.
    let set = unsafe { libc::syscall(libc::SYS_capset, header.as_ptr(), data.as_ptr()) };
    assert_eq!(set, 0);
}

/// This thread's effective and permitted sets, as /proc/thread-self/status
/// reports them.
fn access_capability_thread_sets() -> (u64, u64) {
    let status = std::fs::read_to_string("/proc/thread-self/status").unwrap();
    let set = |name: &str| {
        let value = status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .unwrap();
        u64::from_str_radix(value.trim(), 16).unwrap()
    };
    (set("CapEff:"), set("CapPrm:"))
}

/// `state` with its guest holding this thread's own effective and permitted
/// capability sets, so the host checks a path for it on this thread
/// (`crate::credentials::CapabilityPlan`). For tests of path access
/// that do not test capabilities: the test state's full mask is more than an
/// unprivileged test process holds, and an access check for a guest holding a
/// capability this process does not is refused by name.
fn with_own_capabilities(mut state: LoadedStaticElf) -> LoadedStaticElf {
    let (effective, permitted) = access_capability_thread_sets();
    state.credentials.capability_effective = effective;
    state.credentials.capability_permitted = permitted;
    state
}

/// The calling thread's id, which shows the thread a check ran on.
fn access_capability_thread() -> i64 {
    // SAFETY: gettid takes no argument and cannot fail.
    unsafe { libc::syscall(libc::SYS_gettid) }
}

/// In `root`: files `ro` (0400), `rx` (0500) and `rw` (0600), and an empty
/// directory `dir_ro` (0555), as gVisor's AccessTest creates them.
fn access_capability_files(root: &Path) {
    for (name, mode) in [("ro", 0o400), ("rx", 0o500), ("rw", 0o600)] {
        std::fs::write(root.join(name), b"x").unwrap();
        std::fs::set_permissions(root.join(name), std::fs::Permissions::from_mode(mode)).unwrap();
    }
    std::fs::create_dir(root.join("dir_ro")).unwrap();
    std::fs::set_permissions(root.join("dir_ro"), std::fs::Permissions::from_mode(0o555)).unwrap();
}

/// The guest's access(2) of `path` with `mode`, or its faccessat2(2) with
/// `flags` when they are given.
fn access_capability_check(
    memory: &mut GuestMemory,
    state: &mut LoadedStaticElf,
    path: &str,
    mode: libc::c_int,
    flags: Option<libc::c_int>,
) -> i64 {
    write_c_string(memory, ACCESS_CAPABILITY_PATH, path);
    match flags {
        None => syscall_result(
            memory,
            state,
            libc::SYS_access,
            [ACCESS_CAPABILITY_PATH, mode as u64, 0, 0, 0, 0],
        ),
        Some(flags) => syscall_result(
            memory,
            state,
            libc::SYS_faccessat2,
            [
                libc::AT_FDCWD as u64,
                ACCESS_CAPABILITY_PATH,
                mode as u64,
                flags as u64,
                0,
                0,
            ],
        ),
    }
}

/// The guest's capset(2) with the version 3 ABI: its effective and permitted
/// sets become `effective` and `permitted`, and its inheritable set stays
/// empty, as the test state starts it.
fn access_capability_set(
    memory: &mut GuestMemory,
    state: &mut LoadedStaticElf,
    effective: u64,
    permitted: u64,
) -> i64 {
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    let header: Vec<u8> = [
        LINUX_CAPABILITY_VERSION_3.to_ne_bytes(),
        0_i32.to_ne_bytes(),
    ]
    .concat();
    memory.write(ACCESS_CAPABILITY_HEADER, &header).unwrap();
    // Two {effective, permitted, inheritable} triples: the low 32 bits of each
    // set, then the high 32 bits.
    let words = [
        effective as u32,
        permitted as u32,
        0,
        (effective >> 32) as u32,
        (permitted >> 32) as u32,
        0,
    ];
    let data: Vec<u8> = words.iter().flat_map(|word| word.to_ne_bytes()).collect();
    memory.write(ACCESS_CAPABILITY_DATA, &data).unwrap();
    syscall_result(
        memory,
        state,
        libc::SYS_capset,
        [ACCESS_CAPABILITY_HEADER, ACCESS_CAPABILITY_DATA, 0, 0, 0, 0],
    )
}

#[test]
fn access_capability_drop_denies_what_the_mode_denies() {
    let Some(root) = in_read_only_reservation("access_capability_drop_denies_what_the_mode_denies")
    else {
        return;
    };
    access_capability_files(&root);
    let mut state = test_state(&root);
    let mut memory = GuestMemory::new(0, 4 * PAGE_SIZE as usize).unwrap();
    let full = crate::credentials::capability_mask();

    // The guest starts with CAP_DAC_OVERRIDE, so writing a 0400 file is
    // allowed: the denials below are the capability drop's doing.
    assert_eq!(
        access_capability_check(&mut memory, &mut state, "ro", libc::W_OK, None),
        0
    );

    // gVisor's AccessTest drops both DAC capabilities from the permitted set,
    // and so from the effective one.
    let kept = full & !ACCESS_CAPABILITY_DAC;
    assert_eq!(
        access_capability_set(&mut memory, &mut state, kept, kept),
        0
    );

    // AccessTest.NoPerms: a directory with no write bits.
    assert_eq!(
        access_capability_check(&mut memory, &mut state, "dir_ro", libc::W_OK, None),
        negative_errno(libc::EACCES)
    );
    // AccessTest.UsrReadOnly: 0400.
    assert_eq!(
        access_capability_check(&mut memory, &mut state, "ro", libc::R_OK, None),
        0
    );
    assert_eq!(
        access_capability_check(&mut memory, &mut state, "ro", libc::W_OK, None),
        negative_errno(libc::EACCES)
    );
    assert_eq!(
        access_capability_check(&mut memory, &mut state, "ro", libc::X_OK, None),
        negative_errno(libc::EACCES)
    );
    // AccessTest.UsrReadExec: 0500.
    assert_eq!(
        access_capability_check(&mut memory, &mut state, "rx", libc::R_OK | libc::X_OK, None),
        0
    );
    assert_eq!(
        access_capability_check(&mut memory, &mut state, "rx", libc::W_OK, None),
        negative_errno(libc::EACCES)
    );
    // The owner's bits still grant what they grant.
    assert_eq!(
        access_capability_check(&mut memory, &mut state, "rw", libc::R_OK | libc::W_OK, None),
        0
    );
}

#[test]
fn access_capability_uses_the_permitted_set_and_at_eaccess_the_effective_one() {
    let Some(root) = in_read_only_reservation(
        "access_capability_uses_the_permitted_set_and_at_eaccess_the_effective_one",
    ) else {
        return;
    };
    access_capability_files(&root);
    let mut state = test_state(&root);
    let mut memory = GuestMemory::new(0, 4 * PAGE_SIZE as usize).unwrap();
    let full = crate::credentials::capability_mask();

    // Drop the DAC capabilities from the effective set only.
    assert_eq!(
        access_capability_set(&mut memory, &mut state, full & !ACCESS_CAPABILITY_DAC, full),
        0
    );
    // access(2) by a real-uid root checks with the permitted set, which still
    // holds CAP_DAC_OVERRIDE ...
    assert_eq!(
        access_capability_check(&mut memory, &mut state, "ro", libc::W_OK, None),
        0
    );
    // ... and AT_EACCESS checks with the effective set, which does not.
    assert_eq!(
        access_capability_check(
            &mut memory,
            &mut state,
            "ro",
            libc::W_OK,
            Some(libc::AT_EACCESS)
        ),
        negative_errno(libc::EACCES)
    );
}

#[test]
fn access_capability_check_runs_here_on_a_helper_or_not_at_all() {
    use crate::credentials::CapabilityPlan;
    use crate::credentials::GuestCapabilitiesError;
    let Some(_root) =
        in_read_only_reservation("access_capability_check_runs_here_on_a_helper_or_not_at_all")
    else {
        return;
    };
    let here = access_capability_thread();
    let (effective, permitted) = access_capability_thread_sets();

    // The thread's own sets: the check runs on this thread.
    let plan = CapabilityPlan::new(effective, permitted).unwrap();
    assert_eq!(plan.run(access_capability_thread).unwrap(), here);

    // Lower sets: the check runs on a helper thread, which holds exactly
    // them, and this thread's own sets do not change.
    let lower = permitted & !ACCESS_CAPABILITY_DAC;
    let plan = CapabilityPlan::new(lower, lower).unwrap();
    assert_ne!(plan.run(access_capability_thread).unwrap(), here);
    let plan = CapabilityPlan::new(lower, lower).unwrap();
    assert!(
        plan.run(move || access_capability_thread_sets() == (lower, lower))
            .unwrap()
    );
    assert_eq!(access_capability_thread_sets(), (effective, permitted));

    // A capability this thread gives up and the guest keeps: no thread of
    // this process can take the guest's sets, so there is no plan to run.
    access_capability_lower_this_thread(ACCESS_CAPABILITY_DAC);
    assert!(matches!(
        CapabilityPlan::new(effective, permitted),
        Err(GuestCapabilitiesError::Unheld)
    ));
}

#[test]
fn access_capability_held_only_by_the_guest_is_refused_by_name() {
    let Some(root) =
        in_read_only_reservation("access_capability_held_only_by_the_guest_is_refused_by_name")
    else {
        return;
    };
    access_capability_files(&root);
    let mut state = test_state(&root);
    let mut memory = GuestMemory::new(0, 4 * PAGE_SIZE as usize).unwrap();

    // This thread gives up CAP_DAC_OVERRIDE, which the guest keeps. Linux
    // lets the guest write a 0400 file and this thread may not, so the host
    // cannot answer for the guest: the check is refused by name.
    access_capability_lower_this_thread(ACCESS_CAPABILITY_DAC_OVERRIDE);
    assert_eq!(
        access_capability_check(&mut memory, &mut state, "ro", libc::W_OK, None),
        negative_errno(libc::ENOSYS)
    );
    assert_eq!(state.capability_refusal, Some(UNHELD_CAPABILITY_REFUSAL));
    assert_eq!(
        capability_refusal_record(
            state.capability_refusal.take(),
            negative_errno(libc::ENOSYS)
        ),
        Some(reverie::UnsupportedRefusal::new(
            reverie::UnsupportedOperation::CapabilitySets,
            reverie::Errno::ENOSYS,
            UNHELD_CAPABILITY_REFUSAL,
        ))
    );

    // Once the guest gives up both DAC capabilities, the host checks with its
    // sets again: a 0400 file is not writable.
    let kept = crate::credentials::capability_mask() & !ACCESS_CAPABILITY_DAC;
    assert_eq!(
        access_capability_set(&mut memory, &mut state, kept, kept),
        0
    );
    assert_eq!(
        access_capability_check(&mut memory, &mut state, "ro", libc::W_OK, None),
        negative_errno(libc::EACCES)
    );
    assert_eq!(state.capability_refusal, None);
}

/// In `root`'s writable tmpfs `elsewhere`: a directory `d` (0600, with no
/// search bit) holding `f` (0644), so reaching `f` needs a DAC capability,
/// though `f` itself is readable. That tmpfs is mounted in the test's own
/// mount namespace only, so `d` goes with it whether or not the test passes:
/// the parent, which holds no DAC capability, never has to remove a directory
/// it cannot search (its `TestDir` would panic as it drops).
fn access_capability_unsearchable_directory(root: &Path) {
    let directory = root.join("elsewhere/d");
    std::fs::create_dir(&directory).unwrap();
    std::fs::write(directory.join("f"), b"x").unwrap();
    std::fs::set_permissions(directory.join("f"), std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// AccessTest's shape with a directory in the path. This thread gives up both
/// DAC capabilities, which grant search, and the guest keeps them. Linux lets
/// the guest read `d/f`, while this thread cannot even walk to it: the check
/// is refused by name before the walk, never answered with the walk's EACCES.
#[test]
fn access_capability_held_only_by_the_guest_is_refused_before_the_path_walk() {
    let Some(root) = in_read_only_reservation(
        "access_capability_held_only_by_the_guest_is_refused_before_the_path_walk",
    ) else {
        return;
    };
    access_capability_unsearchable_directory(&root);
    let mut state = test_state(&root);
    let mut memory = GuestMemory::new(0, 4 * PAGE_SIZE as usize).unwrap();

    access_capability_lower_this_thread(ACCESS_CAPABILITY_DAC);
    assert_eq!(
        access_capability_check(&mut memory, &mut state, "elsewhere/d/f", libc::R_OK, None),
        negative_errno(libc::ENOSYS)
    );
    assert_eq!(state.capability_refusal, Some(UNHELD_CAPABILITY_REFUSAL));
}

/// What the guest's descriptor table and the path's spelling decide answers
/// before the refusal, since no capability set changes it. This thread gives
/// up CAP_DAC_OVERRIDE, which the guest keeps, so a check the host would
/// answer is refused by name. Yet faccessat(2) with a directory descriptor the
/// guest has not open is EBADF, and access(2) of a path below the descriptor
/// link of one it has not open is ENOENT, as Linux answers them for any
/// caller, and neither is refused.
#[test]
fn access_capability_held_only_by_the_guest_gets_ebadf_and_enoent_before_the_refusal() {
    let Some(root) = in_read_only_reservation(
        "access_capability_held_only_by_the_guest_gets_ebadf_and_enoent_before_the_refusal",
    ) else {
        return;
    };
    access_capability_files(&root);
    let mut state = test_state(&root);
    let mut memory = GuestMemory::new(0, 4 * PAGE_SIZE as usize).unwrap();
    access_capability_lower_this_thread(ACCESS_CAPABILITY_DAC_OVERRIDE);

    // faccessat(999, "ro", F_OK): the guest has no descriptor 999.
    write_c_string(&mut memory, ACCESS_CAPABILITY_PATH, "ro");
    let unopened_directory = syscall_result(
        &mut memory,
        &mut state,
        libc::SYS_faccessat,
        [999, ACCESS_CAPABILITY_PATH, libc::F_OK as u64, 0, 0, 0],
    );
    let unopened_directory_refusal = state.capability_refusal.take();
    // access("/proc/self/fd/999/ro", F_OK): below the link of descriptor 999,
    // which the guest has not open.
    let below_unopened_link = access_capability_check(
        &mut memory,
        &mut state,
        "/proc/self/fd/999/ro",
        libc::F_OK,
        None,
    );
    let below_unopened_link_refusal = state.capability_refusal.take();
    // Both answers and both refusal records in one comparison, so a failure
    // shows all four.
    assert_eq!(
        (
            unopened_directory,
            unopened_directory_refusal,
            below_unopened_link,
            below_unopened_link_refusal,
        ),
        (
            negative_errno(libc::EBADF),
            None,
            negative_errno(libc::ENOENT),
            None,
        )
    );

    // A path the resolution accepts needs the host's walk, which must run with
    // the guest's sets: it is still refused by name.
    assert_eq!(
        access_capability_check(&mut memory, &mut state, "ro", libc::F_OK, None),
        negative_errno(libc::ENOSYS)
    );
    assert_eq!(state.capability_refusal, Some(UNHELD_CAPABILITY_REFUSAL));
}

/// The path walk is the guest's too. The guest gives up both DAC
/// capabilities, as gVisor's AccessTest does, while this thread keeps them.
/// Linux denies the guest the walk through `d`, so the check is EACCES, though
/// this thread could walk it and `f` itself is readable.
#[test]
fn access_capability_dropped_by_the_guest_denies_the_path_walk() {
    let Some(root) =
        in_read_only_reservation("access_capability_dropped_by_the_guest_denies_the_path_walk")
    else {
        return;
    };
    access_capability_unsearchable_directory(&root);
    let mut state = test_state(&root);
    let mut memory = GuestMemory::new(0, 4 * PAGE_SIZE as usize).unwrap();
    let kept = crate::credentials::capability_mask() & !ACCESS_CAPABILITY_DAC;
    assert_eq!(
        access_capability_set(&mut memory, &mut state, kept, kept),
        0
    );
    assert_eq!(
        access_capability_check(&mut memory, &mut state, "elsewhere/d/f", libc::R_OK, None),
        negative_errno(libc::EACCES)
    );
    assert_eq!(state.capability_refusal, None);
}

/// The walk takes the sets the check takes. `do_faccessat` installs
/// `access_override_creds` before it walks the path and reverts it after the
/// check (fs/open.c), so for a real-uid root access(2) walks with the
/// permitted set, and AT_EACCESS with the effective one. The guest gives up
/// both DAC capabilities from its effective set only: access(2) walks through
/// `d` and may read and write `f`, while AT_EACCESS is denied the walk.
#[test]
fn access_capability_the_walk_uses_the_permitted_set_and_at_eaccess_the_effective_one() {
    let Some(root) = in_read_only_reservation(
        "access_capability_the_walk_uses_the_permitted_set_and_at_eaccess_the_effective_one",
    ) else {
        return;
    };
    access_capability_unsearchable_directory(&root);
    let mut state = test_state(&root);
    let mut memory = GuestMemory::new(0, 4 * PAGE_SIZE as usize).unwrap();
    let full = crate::credentials::capability_mask();
    assert_eq!(
        access_capability_set(&mut memory, &mut state, full & !ACCESS_CAPABILITY_DAC, full),
        0
    );
    for mode in [libc::R_OK, libc::W_OK] {
        assert_eq!(
            access_capability_check(&mut memory, &mut state, "elsewhere/d/f", mode, None),
            0,
            "mode {mode}"
        );
    }
    assert_eq!(
        access_capability_check(
            &mut memory,
            &mut state,
            "elsewhere/d/f",
            libc::R_OK,
            Some(libc::AT_EACCESS)
        ),
        negative_errno(libc::EACCES)
    );
    assert_eq!(state.capability_refusal, None);
}

/// The refusal reaches the Tool. Through the executor's syscall boundary
/// (`ElfExecutor::execute_checked`), a refused check answers ENOSYS and
/// `take_unsupported_refusal` gives the typed refusal; the next check, which
/// the host answers, leaves none.
#[test]
fn access_capability_refusal_reaches_the_tool() {
    let Some(root) = in_read_only_reservation("access_capability_refusal_reaches_the_tool") else {
        return;
    };
    access_capability_files(&root);
    let mut executor = ElfExecutor::<GuestMemory>::new(test_state(&root), false);
    let mut memory = GuestMemory::new(0, 4 * PAGE_SIZE as usize).unwrap();
    write_c_string(&mut memory, ACCESS_CAPABILITY_PATH, "ro");
    let access = |mode: libc::c_int| {
        SyscallRequest::new(
            libc::SYS_access as u64,
            [ACCESS_CAPABILITY_PATH, mode as u64, 0, 0, 0, 0],
        )
    };

    // This thread gives up CAP_DAC_OVERRIDE, which the guest keeps.
    access_capability_lower_this_thread(ACCESS_CAPABILITY_DAC_OVERRIDE);
    assert_eq!(
        executor
            .execute_checked(&access(libc::W_OK), &memory)
            .unwrap(),
        negative_errno(libc::ENOSYS)
    );
    assert_eq!(
        executor.take_unsupported_refusal(),
        Some(reverie::UnsupportedRefusal::new(
            reverie::UnsupportedOperation::CapabilitySets,
            reverie::Errno::ENOSYS,
            UNHELD_CAPABILITY_REFUSAL,
        ))
    );

    // Once the guest gives up both DAC capabilities, the host answers its
    // next check, and no refusal remains for the Tool to take.
    let kept = crate::credentials::capability_mask() & !ACCESS_CAPABILITY_DAC;
    assert_eq!(
        access_capability_set(&mut memory, &mut executor.state, kept, kept),
        0
    );
    assert_eq!(
        executor
            .execute_checked(&access(libc::R_OK), &memory)
            .unwrap(),
        0
    );
    assert_eq!(executor.take_unsupported_refusal(), None);
}

/// Makes this thread's capset(2), and that of every thread it starts from now
/// on, fail with EPERM: a seccomp filter after PR_SET_NO_NEW_PRIVS.
fn access_capability_refuse_capset_from_now_on() {
    let filter = [
        // SAFETY: BPF_STMT and BPF_JUMP only build instructions.
        unsafe {
            libc::BPF_STMT(
                (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
                std::mem::offset_of!(libc::seccomp_data, nr) as u32,
            )
        },
        unsafe {
            libc::BPF_JUMP(
                (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
                libc::SYS_capset as u32,
                0,
                1,
            )
        },
        unsafe {
            libc::BPF_STMT(
                (libc::BPF_RET | libc::BPF_K) as u16,
                libc::SECCOMP_RET_ERRNO | libc::EPERM as u32,
            )
        },
        unsafe {
            libc::BPF_STMT(
                (libc::BPF_RET | libc::BPF_K) as u16,
                libc::SECCOMP_RET_ALLOW,
            )
        },
    ];
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_ptr().cast_mut(),
    };
    // SAFETY: plain prctl and seccomp calls; `program` outlives them.
    unsafe {
        assert_eq!(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
        assert_eq!(
            libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_SET_MODE_FILTER,
                0,
                &program as *const libc::sock_fprog,
            ),
            0
        );
    }
}

/// A capset(2) the host refuses gives the named refusal, with no ENOMEM, no
/// panic and no answer for this thread's sets. The guest lowers its sets, so
/// the check needs a helper thread, and a seccomp filter on this thread,
/// which the helper inherits, answers its capset with EPERM.
#[test]
fn access_capability_capset_the_host_refuses_is_refused_by_name() {
    let Some(root) =
        in_read_only_reservation("access_capability_capset_the_host_refuses_is_refused_by_name")
    else {
        return;
    };
    access_capability_files(&root);
    let mut state = test_state(&root);
    let mut memory = GuestMemory::new(0, 4 * PAGE_SIZE as usize).unwrap();
    let kept = crate::credentials::capability_mask() & !ACCESS_CAPABILITY_DAC;
    assert_eq!(
        access_capability_set(&mut memory, &mut state, kept, kept),
        0
    );

    access_capability_refuse_capset_from_now_on();
    assert_eq!(
        access_capability_check(&mut memory, &mut state, "ro", libc::R_OK, None),
        negative_errno(libc::ENOSYS)
    );
    assert_eq!(state.capability_refusal, Some(CAPSET_CAPABILITY_REFUSAL));
}

/// A standalone guest holding a capability this process doesn't ends
/// the run by name when access needs it, rather than reading ENOSYS.
#[test]
fn a_standalone_capability_sets_refusal_ends_the_run() {
    let root = TestDir::new();
    std::fs::write(root.0.join("ro"), b"x").unwrap();
    let table = Arc::new(
        crate::extension::ExtensionTableBuilder::standalone(
            crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111]),
        )
        .build(),
    );
    let mut state = test_state_with_table(&root.0, table);
    state.credentials.capability_effective = u64::MAX;
    state.credentials.capability_permitted = u64::MAX;
    let mut executor = ElfExecutor::new(state, false);
    let mut memory = GuestMemory::new(0, 0x4000).unwrap();
    write_c_string(&mut memory, ACCESS_CAPABILITY_PATH, "ro");
    let result = executor.execute_checked(
        &SyscallRequest::new(
            libc::SYS_access as u64,
            [ACCESS_CAPABILITY_PATH, libc::W_OK as u64, 0, 0, 0, 0],
        ),
        &memory,
    );
    assert!(
        matches!(&result, Err(crate::Error::GuestCallRefused(r)) if r.operation == crate::extension::UnsupportedOperation::CapabilitySets),
        "{result:?}"
    );
}
