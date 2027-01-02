// Run the same controls through the existing syscall and lifecycle APIs on
// both source variants. No control calls the supervisor's personality syscall.
const TEST_BASE_PERSONALITY: u64 = 0x0004_0000;
const TEST_UNAME26_PERSONALITY: u64 = 0x0006_0000;
const TEST_PERSONALITY_QUERY: u64 = u32::MAX as u64;

fn test_personality_call(memory: &mut GuestMemory, state: &mut LoadedStaticElf, value: u64) -> i64 {
    syscall_result(memory, state, libc::SYS_personality, [value, 0, 0, 0, 0, 0])
}

fn test_personality_uname(memory: &mut GuestMemory, state: &mut LoadedStaticElf) -> [u8; 65 * 6] {
    assert_eq!(
        syscall_result(memory, state, libc::SYS_uname, [0x100, 0, 0, 0, 0, 0]),
        0,
    );
    let mut bytes = [0; 65 * 6];
    memory.read(0x100, &mut bytes).unwrap();
    bytes
}

/// The 390 bytes of a `utsname` holding `fields`, in kernel order:
/// sysname, nodename, release, version, machine, domainname.
fn utsname_bytes(fields: [&[u8]; 6]) -> [u8; 65 * 6] {
    let mut bytes = [0; 65 * 6];
    for (index, field) in fields.iter().enumerate() {
        assert!(field.len() <= 64, "field {index} doesn't fit");
        bytes[index * 65..index * 65 + field.len()].copy_from_slice(field);
    }
    bytes
}

/// What a guest nobody configured is told it runs on. LinuxEmu's own tests
/// hold it to v7.1 behaviour, so that's the release it claims.
fn default_utsname() -> [u8; 65 * 6] {
    utsname_bytes([
        b"Linux",
        b"localhost",
        b"6.0.0",
        b"#1 SMP",
        b"x86_64",
        b"(none)",
    ])
}

#[test]
fn personality_profile_round_trip_uses_low_word_and_refuses_unmodeled_flags() {
    const HIGH_WORD: u64 = 0xcafe_babe_0000_0000;
    let root = TestDir::new();
    let mut state = test_state(&root.0);
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    for query in [
        TEST_PERSONALITY_QUERY,
        u64::MAX,
        HIGH_WORD | TEST_PERSONALITY_QUERY,
    ] {
        assert_eq!(
            test_personality_call(&mut memory, &mut state, query),
            TEST_BASE_PERSONALITY as i64,
        );
    }
    assert_eq!(
        test_personality_call(&mut memory, &mut state, TEST_UNAME26_PERSONALITY),
        TEST_BASE_PERSONALITY as i64,
    );
    assert_eq!(
        test_personality_call(&mut memory, &mut state, TEST_PERSONALITY_QUERY),
        TEST_UNAME26_PERSONALITY as i64,
    );
    assert_eq!(
        test_personality_call(&mut memory, &mut state, TEST_UNAME26_PERSONALITY),
        TEST_UNAME26_PERSONALITY as i64,
    );
    assert_eq!(
        test_personality_call(&mut memory, &mut state, HIGH_WORD | TEST_BASE_PERSONALITY),
        TEST_UNAME26_PERSONALITY as i64,
    );
    // Explicit unsupported KVM profiles; these are not Linux-invalid flags.
    for request in [
        0,
        0x0002_0000,
        TEST_BASE_PERSONALITY | 1,
        TEST_BASE_PERSONALITY | 0x0040_0000,
        TEST_BASE_PERSONALITY | 0x0020_0000,
        TEST_BASE_PERSONALITY | 0x8000_0000,
    ] {
        assert_eq!(
            test_personality_call(&mut memory, &mut state, request),
            negative_errno(libc::ENOSYS),
        );
        assert_eq!(
            test_personality_call(&mut memory, &mut state, TEST_PERSONALITY_QUERY),
            TEST_BASE_PERSONALITY as i64,
        );
    }
}

// The executor answers uname from the run's configured identity and makes
// no host call, whatever the personality. A UNAME26 guest therefore sees
// the configured release where Linux would report its 2.6 form, which stays
// a documented gap.
#[test]
fn uname_answers_the_configured_identity_under_every_personality() {
    let root = TestDir::new();
    let mut state = test_state(&root.0);
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    assert_eq!(
        test_personality_call(&mut memory, &mut state, TEST_PERSONALITY_QUERY),
        TEST_BASE_PERSONALITY as i64,
    );
    let expected = default_utsname();
    assert_eq!(test_personality_uname(&mut memory, &mut state), expected);
    assert_eq!(
        test_personality_call(&mut memory, &mut state, TEST_UNAME26_PERSONALITY),
        TEST_BASE_PERSONALITY as i64,
    );
    assert_eq!(test_personality_uname(&mut memory, &mut state), expected);
    // A buffer crossing out of mapped memory faults before any byte is
    // stored, so the canary it would have overwritten stays whole. Only a
    // backing that fails during the store leaves a prefix, and the shared
    // file tests cover that case.
    memory
        .write(PAGE_SIZE - (65 * 6 - 1), &[0xa5; 65 * 6 - 1])
        .unwrap();
    for address in [u64::MAX, PAGE_SIZE - (65 * 6 - 1)] {
        assert_eq!(
            syscall_result(
                &mut memory,
                &mut state,
                libc::SYS_uname,
                [address, 0, 0, 0, 0, 0],
            ),
            negative_errno(libc::EFAULT),
        );
        assert_eq!(
            test_personality_call(&mut memory, &mut state, TEST_PERSONALITY_QUERY),
            TEST_UNAME26_PERSONALITY as i64,
        );
    }
    let mut canary = [0; 65 * 6 - 1];
    memory.read(PAGE_SIZE - (65 * 6 - 1), &mut canary).unwrap();
    assert_eq!(canary, [0xa5; 65 * 6 - 1], "a faulting uname stored bytes");
    assert_eq!(
        test_personality_call(&mut memory, &mut state, TEST_BASE_PERSONALITY),
        TEST_UNAME26_PERSONALITY as i64,
    );
    assert_eq!(test_personality_uname(&mut memory, &mut state), expected);
}

/// The identity belongs to the run, not to an image: a fork keeps it, and
/// so does the image that fork execs into.
#[test]
fn uname_identity_survives_fork_and_exec() {
    let root = TestDir::new();
    let mut state = test_state(&root.0);
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    assert_eq!(
        test_personality_uname(&mut memory, &mut state),
        default_utsname()
    );
    let mut forked = state.try_clone_for_fork(2).unwrap();
    assert_eq!(
        test_personality_uname(&mut memory, &mut forked),
        default_utsname()
    );
    let mut replacement = test_state(&root.0);
    replacement.inherit_process_state(forked);
    assert_eq!(
        test_personality_uname(&mut memory, &mut replacement),
        default_utsname()
    );
}

#[test]
fn personality_inherited_base_allows_only_uname26_toggling() {
    // A starting value inherited from a launcher that itself ran with
    // UNAME26 and STICKY_TIMEOUTS set: only the UNAME26 bit may move.
    const STICKY: u64 = 0x0400_0000;
    let root = TestDir::new();
    let mut state = test_state(&root.0);
    state.linux_personality = (TEST_BASE_PERSONALITY | TEST_UNAME26_PERSONALITY | STICKY) as u32;
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    assert_eq!(
        test_personality_call(&mut memory, &mut state, TEST_PERSONALITY_QUERY),
        (TEST_BASE_PERSONALITY | TEST_UNAME26_PERSONALITY | STICKY) as i64,
    );
    assert_eq!(
        test_personality_call(&mut memory, &mut state, TEST_BASE_PERSONALITY | STICKY),
        (TEST_BASE_PERSONALITY | TEST_UNAME26_PERSONALITY | STICKY) as i64,
    );
    assert_eq!(
        test_personality_call(&mut memory, &mut state, TEST_BASE_PERSONALITY),
        negative_errno(libc::ENOSYS),
    );
    assert_eq!(
        test_personality_call(&mut memory, &mut state, TEST_PERSONALITY_QUERY),
        (TEST_BASE_PERSONALITY | STICKY) as i64,
    );
}

#[test]
fn personality_profile_is_task_local_and_survives_fork_thread_exec() {
    let root = TestDir::new();
    let mut state = test_state(&root.0);
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    assert_eq!(
        test_personality_call(&mut memory, &mut state, TEST_UNAME26_PERSONALITY),
        TEST_BASE_PERSONALITY as i64,
    );
    let mut forked = state.try_clone_for_fork(2).unwrap();
    assert_eq!(
        test_personality_call(&mut memory, &mut forked, TEST_PERSONALITY_QUERY),
        TEST_UNAME26_PERSONALITY as i64,
    );
    assert_eq!(
        test_personality_call(&mut memory, &mut state, TEST_BASE_PERSONALITY),
        TEST_UNAME26_PERSONALITY as i64,
    );
    let mut replacement = test_state(&root.0);
    replacement.inherit_process_state(forked);
    assert_eq!(
        test_personality_call(&mut memory, &mut replacement, TEST_PERSONALITY_QUERY),
        TEST_UNAME26_PERSONALITY as i64,
    );
    assert_eq!(
        test_personality_call(&mut memory, &mut state, TEST_UNAME26_PERSONALITY),
        TEST_BASE_PERSONALITY as i64,
    );
    let mut leader = ElfExecutor::<GuestMemory>::new(state, false);
    let mut sibling = leader.thread_child(3).unwrap();
    assert_eq!(
        test_personality_call(&mut memory, &mut sibling.state, TEST_BASE_PERSONALITY),
        TEST_UNAME26_PERSONALITY as i64,
    );
    assert_eq!(
        test_personality_call(&mut memory, &mut leader.state, TEST_PERSONALITY_QUERY),
        TEST_UNAME26_PERSONALITY as i64,
    );
    let mut worker_fork = sibling.state.try_clone_for_fork(4).unwrap();
    assert_eq!(
        test_personality_call(&mut memory, &mut worker_fork, TEST_PERSONALITY_QUERY),
        TEST_BASE_PERSONALITY as i64,
    );
    let mut worker_replacement = test_state(&root.0);
    worker_replacement.inherit_process_state(worker_fork);
    assert_eq!(
        test_personality_call(&mut memory, &mut worker_replacement, TEST_PERSONALITY_QUERY),
        TEST_BASE_PERSONALITY as i64,
    );
}

/// Six values no host would answer, machine included: on an x86-64 runner
/// a leak of the host's machine into the default would be invisible, so the
/// configured case has to claim another one.
fn distinctive_identity() -> crate::elf::SystemIdentity {
    crate::elf::SystemIdentity::new(
        b"ConfiguredOS",
        b"configured-node.example",
        b"9.9.9-configured",
        b"#42 SMP configured",
        b"configured-machine",
        b"example",
    )
    .unwrap()
}

fn distinctive_utsname() -> [u8; 65 * 6] {
    utsname_bytes([
        b"ConfiguredOS",
        b"configured-node.example",
        b"9.9.9-configured",
        b"#42 SMP configured",
        b"configured-machine",
        b"example",
    ])
}

#[test]
fn uname_answers_every_configured_field_and_keeps_them_across_fork_and_exec() {
    let root = TestDir::new();
    let mut state = test_state(&root.0);
    state.system_identity = distinctive_identity();
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    memory.write(0x100, &[0xa5; 65 * 6]).unwrap();
    assert_eq!(
        test_personality_uname(&mut memory, &mut state),
        distinctive_utsname(),
        "all 390 bytes, padding included"
    );
    let mut forked = state.try_clone_for_fork(2).unwrap();
    assert_eq!(
        test_personality_uname(&mut memory, &mut forked),
        distinctive_utsname()
    );
    let mut replacement = test_state(&root.0);
    replacement.inherit_process_state(forked);
    assert_eq!(
        test_personality_uname(&mut memory, &mut replacement),
        distinctive_utsname(),
        "an exec builds a new image, and it must not reset the run's identity"
    );
    // A thread of the same run sees the same machine.
    let mut leader = ElfExecutor::<GuestMemory>::new(state, false);
    let mut sibling = leader.thread_child(3).unwrap();
    assert_eq!(
        test_personality_uname(&mut memory, &mut sibling.state),
        distinctive_utsname()
    );
    assert_eq!(
        test_personality_uname(&mut memory, &mut leader.state),
        distinctive_utsname()
    );
}

#[test]
fn system_identity_refuses_a_field_that_doesnt_fit() {
    let fits = [b'x'; 64];
    assert!(
        crate::elf::SystemIdentity::new(&fits, b"n", b"r", b"v", b"m", b"d").is_ok(),
        "64 bytes plus its NUL is exactly the kernel's field"
    );
    let long = [b'x'; 65];
    for (label, identity) in [
        (
            "sysname",
            crate::elf::SystemIdentity::new(&long, b"n", b"r", b"v", b"m", b"d"),
        ),
        (
            "nodename",
            crate::elf::SystemIdentity::new(b"s", &long, b"r", b"v", b"m", b"d"),
        ),
        (
            "release",
            crate::elf::SystemIdentity::new(b"s", b"n", &long, b"v", b"m", b"d"),
        ),
        (
            "version",
            crate::elf::SystemIdentity::new(b"s", b"n", b"r", &long, b"m", b"d"),
        ),
        (
            "machine",
            crate::elf::SystemIdentity::new(b"s", b"n", b"r", b"v", &long, b"d"),
        ),
        (
            "domainname",
            crate::elf::SystemIdentity::new(b"s", b"n", b"r", b"v", b"m", &long),
        ),
        (
            "machine",
            crate::elf::SystemIdentity::new(b"s", b"n", b"r", b"v", b"a\0b", b"d"),
        ),
    ] {
        let error = identity.expect_err("a field that doesn't fit was stored");
        assert!(
            error.to_string().contains(label),
            "the refusal must name {label}: {error}"
        );
    }
}
