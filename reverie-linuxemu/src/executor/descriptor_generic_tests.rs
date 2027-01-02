// Descriptor operations whose Linux answers do not depend on what the
// descriptor names, exercised through the production syscall dispatcher on
// the random devices and on an ordinary file (and, for mmap, on /dev/null,
// which has no mmap operation either). The guest fixtures in
// tests/descriptor_access.rs and tests/descriptor_identity.rs compare the
// same operations with native runs.

const DESCRIPTOR_DEVICES: [&str; 4] = [
    "/dev/random",
    "/dev/urandom",
    "/dev//random",
    "/dev/./urandom",
];

/// Creates an ordinary file named `name` in `root` holding 8192 known bytes.
fn descriptor_regular_file(root: &TestDir, name: &str) -> String {
    let bytes: Vec<u8> = (0..8192u32).map(|index| (index * 7 + 3) as u8).collect();
    std::fs::write(root.0.join(name), bytes).unwrap();
    name.to_owned()
}

/// A native call's result, or the negative errno of its failure.
fn descriptor_native_outcome(result: i64) -> i64 {
    if result < 0 {
        io_error(std::io::Error::last_os_error())
    } else {
        result
    }
}

#[test]
fn descriptor_access_modes_reject_io_before_bad_guest_memory() {
    let root = TestDir::new();
    let mut state = test_state(&root.0);
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let regular = descriptor_regular_file(&root, "regular");
    for path in DESCRIPTOR_DEVICES.into_iter().chain([regular.as_str()]) {
        for mode in [libc::O_WRONLY, libc::O_PATH, libc::O_ACCMODE] {
            let fd = open_with_flags(&mut memory, &mut state, path, mode);
            assert!(fd >= 0, "{path} mode {mode:#x}: {fd}");
            for (number, args) in [
                (libc::SYS_read, [fd as u64, u64::MAX, 0, 0, 0, 0]),
                (libc::SYS_readv, [fd as u64, u64::MAX, 1025, 0, 0, 0]),
                (libc::SYS_pread64, [fd as u64, u64::MAX, 0, 0, 0, 0]),
                (libc::SYS_preadv, [fd as u64, u64::MAX, 1025, 0, 0, 0]),
            ] {
                assert_eq!(
                    syscall_result(&mut memory, &mut state, number, args),
                    negative_errno(libc::EBADF),
                    "{path} mode {mode:#x} syscall {number}"
                );
            }
            assert_eq!(close(&mut state, fd as u64), 0);
        }
    }
}

/// Linux's import_iovec takes the vector count as an unsigned int, so the
/// register's upper 32 bits are ignored; the vector-write validation that
/// follows is the same for any writable object.
#[test]
fn descriptor_vector_writes_take_the_low_32_bit_count() {
    let root = TestDir::new();
    let mut state = test_state(&root.0);
    let mut memory = GuestMemory::new(0, 2 * PAGE_SIZE as usize).unwrap();
    let regular = descriptor_regular_file(&root, "regular");
    for path in ["/dev/urandom", "/dev/random", regular.as_str()] {
        let fd = open_with_flags(&mut memory, &mut state, path, libc::O_RDWR);
        assert!(fd >= 0, "{path}: {fd}");
        write_guest_iovecs(&mut memory, 0x100, &[(0x300, 7), (0x400, 11)]);
        for number in [libc::SYS_writev, libc::SYS_pwritev, libc::SYS_pwritev2] {
            assert_eq!(
                syscall_result(
                    &mut memory,
                    &mut state,
                    number,
                    [fd as u64, 0x100, (1 << 32) + 2, 0, 0, 0]
                ),
                18,
                "{path} syscall {number}"
            );
            assert_eq!(
                syscall_result(
                    &mut memory,
                    &mut state,
                    number,
                    [fd as u64, u64::MAX, 1 << 32, 0, 0, u32::MAX as u64]
                ),
                0,
                "{path} syscall {number}"
            );
            assert_eq!(
                syscall_result(
                    &mut memory,
                    &mut state,
                    number,
                    [fd as u64, u64::MAX, 1025, 0, 0, 0]
                ),
                negative_errno(libc::EINVAL),
                "{path} syscall {number}"
            );
        }
        assert_eq!(
            syscall_result(
                &mut memory,
                &mut state,
                libc::SYS_write,
                [fd as u64, 0x300, 7, 0, 0, 0]
            ),
            7
        );
        assert_eq!(
            syscall_result(
                &mut memory,
                &mut state,
                libc::SYS_pwritev2,
                [fd as u64, 0x100, 1, i64::MAX as u64, 0, 0x8000]
            ),
            negative_errno(libc::EINVAL),
            "{path}"
        );
        assert_eq!(
            syscall_result(
                &mut memory,
                &mut state,
                libc::SYS_pwritev2,
                [fd as u64, 0x100, 1, 0, 0, 0x8000]
            ),
            negative_errno(libc::EOPNOTSUPP),
            "{path}"
        );
        assert_eq!(close(&mut state, fd as u64), 0);
    }
}

/// `count` bytes written natively from a buffer whose last
/// `count - readable` bytes are on a PROT_NONE page, with `number`
/// (write, pwrite64 at offset 101, or writev of three vectors with the
/// middle one unreadable), to a fresh descriptor for `path`.
fn descriptor_native_prefix_write(
    path: &std::path::Path,
    number: libc::c_long,
    readable: usize,
    count: usize,
) -> i64 {
    let page = PAGE_SIZE as usize;
    // SAFETY: an anonymous private mapping owned until the munmap below.
    let mapping = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            3 * page,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(mapping, libc::MAP_FAILED);
    let base = mapping.cast::<u8>();
    // SAFETY: the first two pages are writable and the third is ours.
    unsafe {
        std::ptr::write_bytes(base, 0x61, 2 * page);
        assert_eq!(
            libc::mprotect(base.add(2 * page).cast(), page, libc::PROT_NONE),
            0
        );
    }
    let path = CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: path is NUL-terminated; the descriptor is closed below.
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    assert!(fd >= 0);
    // SAFETY: every buffer lies in the mapping above; reads past its readable
    // part fault in the kernel and are reported, never touched here.
    let result = unsafe {
        match number {
            libc::SYS_write => libc::write(fd, base.add(2 * page - readable).cast(), count) as i64,
            libc::SYS_pwrite64 => {
                libc::pwrite(fd, base.add(2 * page - readable).cast(), count, 101) as i64
            }
            _ => {
                let vectors = [
                    libc::iovec {
                        iov_base: base.add(0x400).cast(),
                        iov_len: 7,
                    },
                    libc::iovec {
                        iov_base: base.add(2 * page).cast(),
                        iov_len: 8,
                    },
                    libc::iovec {
                        iov_base: base.add(0x500).cast(),
                        iov_len: 9,
                    },
                ];
                libc::writev(fd, vectors.as_ptr(), 3) as i64
            }
        }
    };
    let result = descriptor_native_outcome(result);
    // SAFETY: fd and the mapping are owned here.
    unsafe {
        libc::close(fd);
        libc::munmap(mapping, 3 * page);
    }
    result
}

/// Write admission: the access mode (access mode 3 grants no write), the
/// buffer's address range for the whole count (even zero), and a buffer that
/// becomes unreadable part way, whose readable prefix reaches the host kernel
/// with the same shape, so the object's own answer (a short count for a
/// random device, its filesystem's answer for an ordinary file) is returned.
/// pwrite64 leaves the shared offset where it was.
#[test]
fn descriptor_write_admission_and_partially_readable_buffers() {
    let root = TestDir::new();
    let mut state = test_state(&root.0);
    let mut memory = GuestMemory::new(0, 3 * PAGE_SIZE as usize).unwrap();
    memory
        .map_user_permissions(0, 2 * PAGE_SIZE, true, true)
        .unwrap();
    memory
        .map_user_permissions(2 * PAGE_SIZE, PAGE_SIZE, false, false)
        .unwrap();
    memory.enable_user_access();
    memory.write(0, &[0x61; 2 * PAGE_SIZE as usize]).unwrap();
    let regular = descriptor_regular_file(&root, "regular");
    descriptor_regular_file(&root, "native-regular");
    for (path, native_path) in [
        ("/dev/random", "/dev/random".to_owned()),
        ("/dev/urandom", "/dev/urandom".to_owned()),
        (
            regular.as_str(),
            root.0.join("native-regular").to_str().unwrap().to_owned(),
        ),
    ] {
        let native_path = std::path::Path::new(&native_path);
        let device = path.starts_with("/dev/");
        let fd = open_with_flags(&mut memory, &mut state, path, libc::O_RDWR);
        assert!(fd >= 0, "{path}: {fd}");
        assert_eq!(
            syscall_result(
                &mut memory,
                &mut state,
                libc::SYS_write,
                [fd as u64, u64::MAX, 0, 0, 0, 0]
            ),
            negative_errno(libc::EFAULT),
            "{path}: a buffer beyond the user address range"
        );
        let offset = syscall_result(
            &mut memory,
            &mut state,
            libc::SYS_lseek,
            [fd as u64, 0, libc::SEEK_CUR as u64, 0, 0, 0],
        );
        for number in [libc::SYS_write, libc::SYS_pwrite64] {
            let partial = syscall_result(
                &mut memory,
                &mut state,
                number,
                [fd as u64, 2 * PAGE_SIZE - 7, 15, 101, 0, 0],
            );
            assert_eq!(
                partial,
                descriptor_native_prefix_write(native_path, number, 7, 15),
                "{path} syscall {number}: 7 readable bytes of 15"
            );
            if device {
                assert_eq!(partial, 7, "{path} syscall {number}");
            }
            assert_eq!(
                syscall_result(
                    &mut memory,
                    &mut state,
                    number,
                    [fd as u64, 2 * PAGE_SIZE, 1, 101, 0, 0]
                ),
                negative_errno(libc::EFAULT),
                "{path} syscall {number}: no readable byte"
            );
        }
        if !device {
            // Only the scalar write moved the offset, by what it wrote.
            let written =
                descriptor_native_prefix_write(native_path, libc::SYS_write, 7, 15).max(0);
            assert_eq!(
                syscall_result(
                    &mut memory,
                    &mut state,
                    libc::SYS_lseek,
                    [fd as u64, 0, libc::SEEK_CUR as u64, 0, 0, 0],
                ),
                offset + written,
                "{path}"
            );
        }
        write_guest_iovecs(
            &mut memory,
            0x100,
            &[(0x400, 7), (2 * PAGE_SIZE, 8), (0x500, 9)],
        );
        let vector = syscall_result(
            &mut memory,
            &mut state,
            libc::SYS_writev,
            [fd as u64, 0x100, 3, 0, 0, 0],
        );
        assert_eq!(
            vector,
            descriptor_native_prefix_write(native_path, libc::SYS_writev, 0, 0),
            "{path}"
        );
        if device {
            assert_eq!(vector, 7, "{path}");
        }
        assert_eq!(close(&mut state, fd as u64), 0);
        let fd = open_with_flags(&mut memory, &mut state, path, libc::O_ACCMODE);
        assert!(fd >= 0, "{path}: {fd}");
        for number in [libc::SYS_write, libc::SYS_pwrite64] {
            assert_eq!(
                syscall_result(
                    &mut memory,
                    &mut state,
                    number,
                    [fd as u64, 0x400, 0, 0, 0, 0]
                ),
                negative_errno(libc::EBADF),
                "{path} syscall {number}: access mode 3"
            );
        }
        assert_eq!(close(&mut state, fd as u64), 0);
    }
}

/// ioctl's fdget refuses an O_PATH descriptor, so every command fails with
/// EBADF before FIOCLEX or FIONCLEX could change the guest's close-on-exec
/// flag; Detcore adopts a successful change, so the refusal must come first.
#[test]
fn descriptor_o_path_ioctls_refuse_before_any_flag_change() {
    let root = TestDir::new();
    let mut state = test_state(&root.0);
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let regular = descriptor_regular_file(&root, "regular");
    let native_regular = root.0.join("regular");
    for (path, native_path) in [
        ("/dev/urandom", std::path::PathBuf::from("/dev/urandom")),
        ("/dev/random", std::path::PathBuf::from("/dev/random")),
        (regular.as_str(), native_regular),
        ("/", std::path::PathBuf::from("/")),
    ] {
        for opened in [libc::O_PATH, libc::O_PATH | libc::O_CLOEXEC] {
            let fd = open_with_flags(&mut memory, &mut state, path, opened);
            assert!(fd >= 0, "{path}: {fd}");
            let cloexec = state.cloexec(fd as i32);
            let native_path = CString::new(native_path.as_os_str().as_bytes()).unwrap();
            // SAFETY: path is NUL-terminated; the descriptor is closed below.
            let native = unsafe { libc::open(native_path.as_ptr(), opened | libc::O_CLOEXEC) };
            assert!(native >= 0);
            for request in [libc::FIOCLEX, libc::FIONCLEX, libc::TCGETS, 0x7fff] {
                // SAFETY: an O_PATH descriptor is refused before the argument
                // is read; it names a live local in any case.
                let mut scratch = [0_u8; 64];
                let expected = descriptor_native_outcome(unsafe {
                    libc::ioctl(native, request, scratch.as_mut_ptr())
                } as i64);
                assert_eq!(expected, negative_errno(libc::EBADF));
                assert_eq!(
                    syscall_result(
                        &mut memory,
                        &mut state,
                        libc::SYS_ioctl,
                        [fd as u64, request, 0x200, 0, 0, 0]
                    ),
                    expected,
                    "{path} request {request:#x}"
                );
                assert_eq!(state.cloexec(fd as i32), cloexec, "{path}");
            }
            // SAFETY: native is owned here.
            unsafe { libc::close(native) };
            assert_eq!(close(&mut state, fd as u64), 0);
        }
    }
}

/// Every valid flock operation takes the common refusal (ENOSYS), and
/// malformed operations and LOCK_MAND get the kernel's own answers, for any
/// descriptor, O_PATH ones and dup aliases included.
#[test]
fn descriptor_flock_takes_the_common_refusal_and_validation() {
    const LOCK_MAND: libc::c_int = 32;
    let root = TestDir::new();
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let regular = descriptor_regular_file(&root, "regular");
    for path in ["/dev/urandom", regular.as_str()] {
        for mode in [libc::O_RDONLY, libc::O_WRONLY, libc::O_PATH] {
            let mut state = test_state(&root.0);
            let fd = open_with_flags(&mut memory, &mut state, path, mode);
            assert!(fd >= 0, "{path} mode {mode:#x}: {fd}");
            let alias = syscall_result(
                &mut memory,
                &mut state,
                libc::SYS_dup,
                [fd as u64, 0, 0, 0, 0, 0],
            );
            assert!(alias >= 0);
            for guest_fd in [fd, alias] {
                for operation in [
                    libc::LOCK_SH,
                    libc::LOCK_EX,
                    libc::LOCK_UN,
                    libc::LOCK_SH | libc::LOCK_NB,
                    libc::LOCK_EX | libc::LOCK_NB,
                    libc::LOCK_UN | libc::LOCK_NB,
                ] {
                    assert_eq!(
                        syscall_result(
                            &mut memory,
                            &mut state,
                            libc::SYS_flock,
                            [guest_fd as u64, operation as u64, 0, 0, 0, 0],
                        ),
                        negative_errno(libc::ENOSYS),
                        "{path} mode {mode:#x} fd {guest_fd} operation {operation:#x}"
                    );
                }
                for operation in [
                    0,
                    libc::LOCK_SH | libc::LOCK_EX,
                    LOCK_MAND,
                    LOCK_MAND | libc::LOCK_EX,
                ] {
                    // SAFETY: fd -1 names no description.
                    let expected = zero_or_errno(unsafe { libc::flock(-1, operation) });
                    assert_eq!(
                        syscall_result(
                            &mut memory,
                            &mut state,
                            libc::SYS_flock,
                            [guest_fd as u64, operation as u64, 0, 0, 0, 0],
                        ),
                        expected,
                        "{path} mode {mode:#x} fd {guest_fd} operation {operation:#x}"
                    );
                }
            }
        }
    }
}

/// Runs `cases` (address, length, flags, offset, Linux's errno for a readable
/// descriptor of an object without an mmap operation) as mmap of
/// /dev/random, /dev/urandom and /dev/null opened in every access mode, and
/// checks that each refusal leaves guest memory, the mmap cursor and the
/// descriptor's status flags unchanged. The errno is adjusted as Linux
/// adjusts it: an unaligned offset is EINVAL before anything else, an O_PATH
/// descriptor is EBADF, and the object's ENODEV becomes EACCES for a
/// descriptor without read access.
fn descriptor_mmap_cases(cases: &[(u64, u64, u64, u64, i32)]) {
    let root = TestDir::new();
    let mut state = test_state(&root.0);
    let mut memory = GuestMemory::new(0, (BOOT_RESERVED_END + 4 * PAGE_SIZE) as usize).unwrap();
    edit_cursors(&memory, |values| values.mmap_base = BOOT_RESERVED_END);
    edit_cursors(&memory, |values| values.mmap_next = BOOT_RESERVED_END);
    edit_cursors(&memory, |values| {
        values.mmap_limit = BOOT_RESERVED_END + 4 * PAGE_SIZE
    });
    memory
        .map_user_permissions(BOOT_RESERVED_END, PAGE_SIZE, true, true)
        .unwrap();
    memory
        .write(BOOT_RESERVED_END, &[0xa5; PAGE_SIZE as usize])
        .unwrap();
    for path in ["/dev/random", "/dev/urandom", "/dev/null"] {
        for mode in [
            libc::O_RDONLY,
            libc::O_WRONLY,
            libc::O_RDWR,
            3,
            libc::O_PATH,
        ] {
            let fd = open_with_flags(&mut memory, &mut state, path, mode);
            assert!(fd >= 0);
            let flags_before = syscall_result(
                &mut memory,
                &mut state,
                libc::SYS_fcntl,
                [fd as u64, libc::F_GETFL as u64, 0, 0, 0, 0],
            );
            for &(address, length, flags, offset, error) in cases {
                let error = if !offset.is_multiple_of(PAGE_SIZE) {
                    libc::EINVAL
                } else if mode == libc::O_PATH {
                    libc::EBADF
                } else if error == libc::ENODEV && (mode == libc::O_WRONLY || mode == 3) {
                    libc::EACCES
                } else {
                    error
                };
                assert_eq!(
                    syscall_result(
                        &mut memory,
                        &mut state,
                        libc::SYS_mmap,
                        [
                            address,
                            length,
                            libc::PROT_READ as u64,
                            flags,
                            fd as u64,
                            offset
                        ]
                    ),
                    negative_errno(error),
                    "{path} mode={mode:#x} address={address:#x} length={length:#x} flags={flags:#x} offset={offset:#x}"
                );
                assert_eq!(cursors(&memory).mmap_next, BOOT_RESERVED_END);
                let mut page = vec![0; PAGE_SIZE as usize];
                memory.read(BOOT_RESERVED_END, &mut page).unwrap();
                assert_eq!(page, [0xa5; PAGE_SIZE as usize]);
                assert!(memory.user_range_is_mapped(BOOT_RESERVED_END, PAGE_SIZE));
                for page in 1..4 {
                    assert!(
                        !memory
                            .user_range_is_mapped(BOOT_RESERVED_END + page * PAGE_SIZE, PAGE_SIZE)
                    );
                }
                assert_eq!(
                    syscall_result(
                        &mut memory,
                        &mut state,
                        libc::SYS_fcntl,
                        [fd as u64, libc::F_GETFL as u64, 0, 0, 0, 0],
                    ),
                    flags_before
                );
            }
            assert_eq!(close(&mut state, fd as u64), 0);
        }
    }
}

fn descriptor_low_word_mmap_cases(cases: &[(u64, u64, i32, u64, i32)]) {
    // Preserve the low-word cases' raw sign extension, as full-width operands.
    let cases: Vec<_> = cases
        .iter()
        .map(|&(a, n, f, o, e)| (a, n, f as u64, o, e))
        .collect();
    descriptor_mmap_cases(&cases);
}

#[test]
fn descriptor_mmap_refusals_keep_memory_and_cursor_unchanged() {
    descriptor_low_word_mmap_cases(&[
        (BOOT_RESERVED_END, 0, libc::MAP_PRIVATE, 0, libc::EINVAL),
        (
            BOOT_RESERVED_END,
            PAGE_SIZE,
            libc::MAP_PRIVATE | libc::MAP_FIXED,
            0,
            libc::ENODEV,
        ),
        (
            BOOT_RESERVED_END,
            PAGE_SIZE,
            libc::MAP_PRIVATE | libc::MAP_FIXED_NOREPLACE,
            0,
            libc::EEXIST,
        ),
    ]);
}

#[test]
fn descriptor_mmap_hugetlb_precedes_mapping_errors() {
    let flags = libc::MAP_PRIVATE | libc::MAP_HUGETLB;
    descriptor_low_word_mmap_cases(&[
        (
            BOOT_RESERVED_END,
            PAGE_SIZE,
            flags | libc::MAP_FIXED,
            0,
            libc::EINVAL,
        ),
        (
            BOOT_RESERVED_END,
            PAGE_SIZE,
            flags | libc::MAP_FIXED_NOREPLACE,
            0,
            libc::EINVAL,
        ),
        (
            u64::MAX - PAGE_SIZE + 1,
            PAGE_SIZE,
            flags | libc::MAP_FIXED,
            0,
            libc::EINVAL,
        ),
        (
            BOOT_RESERVED_END,
            PAGE_SIZE,
            flags | libc::MAP_FIXED,
            u64::MAX - PAGE_SIZE + 1,
            libc::EINVAL,
        ),
        (
            BOOT_RESERVED_END,
            u64::MAX,
            flags | libc::MAP_FIXED,
            0,
            libc::EINVAL,
        ),
        (
            BOOT_RESERVED_END,
            PAGE_SIZE,
            flags | libc::MAP_FIXED,
            1,
            libc::EINVAL,
        ),
    ]);
}

#[test]
fn descriptor_mmap_invalid_type_follows_address_and_overflow() {
    descriptor_low_word_mmap_cases(&[
        (
            BOOT_RESERVED_END,
            PAGE_SIZE,
            libc::MAP_TYPE | libc::MAP_FIXED_NOREPLACE,
            0,
            libc::EEXIST,
        ),
        (
            u64::MAX - PAGE_SIZE + 1,
            PAGE_SIZE,
            libc::MAP_TYPE | libc::MAP_FIXED,
            0,
            libc::ENOMEM,
        ),
        (
            BOOT_RESERVED_END + PAGE_SIZE,
            PAGE_SIZE,
            libc::MAP_TYPE | libc::MAP_FIXED,
            u64::MAX - PAGE_SIZE + 1,
            libc::EOVERFLOW,
        ),
        (
            BOOT_RESERVED_END + PAGE_SIZE,
            PAGE_SIZE,
            libc::MAP_TYPE | libc::MAP_FIXED,
            0,
            libc::EINVAL,
        ),
        // Mapping type 0 (neither type bit): placement refusals still come
        // first, and the type is refused only at a free placement.
        (
            BOOT_RESERVED_END,
            PAGE_SIZE,
            libc::MAP_FIXED_NOREPLACE,
            0,
            libc::EEXIST,
        ),
        (
            u64::MAX - PAGE_SIZE + 1,
            PAGE_SIZE,
            libc::MAP_FIXED,
            0,
            libc::ENOMEM,
        ),
        (
            BOOT_RESERVED_END + PAGE_SIZE,
            PAGE_SIZE,
            libc::MAP_FIXED,
            0,
            libc::EINVAL,
        ),
    ]);
}

/// A high offset that does not overflow with the length is the object's to
/// judge, after placement: a placement refusal wins, and at a free placement a
/// device without an mmap operation answers ENODEV (an ordinary file would
/// answer EOVERFLOW from its extent limit, which a device does not have).
#[test]
fn descriptor_mmap_high_offset_follows_placement() {
    let high = 1_u64 << 63;
    descriptor_low_word_mmap_cases(&[
        (
            BOOT_RESERVED_END + PAGE_SIZE,
            PAGE_SIZE,
            libc::MAP_PRIVATE | libc::MAP_FIXED,
            high,
            libc::ENODEV,
        ),
        (
            BOOT_RESERVED_END,
            PAGE_SIZE,
            libc::MAP_PRIVATE | libc::MAP_FIXED_NOREPLACE,
            high,
            libc::EEXIST,
        ),
        (
            u64::MAX - PAGE_SIZE + 1,
            PAGE_SIZE,
            libc::MAP_PRIVATE | libc::MAP_FIXED,
            high,
            libc::ENOMEM,
        ),
        (
            0x1001,
            PAGE_SIZE,
            libc::MAP_PRIVATE | libc::MAP_FIXED,
            high,
            libc::EINVAL,
        ),
    ]);
}

#[test]
fn descriptor_mmap_legacy_mask_matches_x86_linux() {
    let mut cases = Vec::new();
    // v6.18 x86 LEGACY_MAP_MASK includes these exact bits, even without
    // MAP_HUGETLB. This is a bitmask, not a list of permitted hugepage sizes.
    for legacy in [libc::MAP_GROWSDOWN, 0x04000000, 0x80, 21 << 26, 30 << 26] {
        cases.push((
            BOOT_RESERVED_END,
            PAGE_SIZE,
            libc::MAP_SHARED_VALIDATE | libc::MAP_FIXED | legacy,
            0,
            libc::ENODEV,
        ));
    }
    for extension in [libc::MAP_SYNC, i32::MIN, 0x02000000] {
        cases.push((
            BOOT_RESERVED_END,
            PAGE_SIZE,
            libc::MAP_SHARED_VALIDATE | libc::MAP_FIXED | extension,
            0,
            libc::EOPNOTSUPP,
        ));
    }
    cases.push((
        BOOT_RESERVED_END + PAGE_SIZE,
        PAGE_SIZE,
        libc::MAP_SHARED_VALIDATE | libc::MAP_FIXED_NOREPLACE,
        0,
        libc::EOPNOTSUPP,
    ));
    cases.push((
        BOOT_RESERVED_END,
        PAGE_SIZE,
        libc::MAP_SHARED_VALIDATE | libc::MAP_FIXED_NOREPLACE,
        0,
        libc::EEXIST,
    ));
    descriptor_low_word_mmap_cases(&cases);
}

#[test]
fn descriptor_mmap_high_word_flags_keep_linux_error_order() {
    let mut cases = Vec::new();
    let fixed = libc::MAP_FIXED as u64;
    let validate = libc::MAP_SHARED_VALIDATE as u64;
    // Raw x86-64 SYS_mmap takes unsigned long flags. Ordinary SHARED/PRIVATE
    // ignore unknown bits; only SHARED_VALIDATE rejects them.
    for extra in [0, 1_u64 << 32, 1_u64 << 63] {
        for kind in [
            libc::MAP_SHARED,
            libc::MAP_PRIVATE,
            libc::MAP_SHARED_VALIDATE,
        ] {
            cases.push((
                BOOT_RESERVED_END,
                PAGE_SIZE,
                kind as u64 | fixed | extra,
                0,
                if kind == libc::MAP_SHARED_VALIDATE && extra != 0 {
                    libc::EOPNOTSUPP
                } else {
                    libc::ENODEV
                },
            ));
        }
        if extra == 0 {
            continue;
        }
        let flags = validate | extra;
        cases.extend([
            (BOOT_RESERVED_END, PAGE_SIZE, flags | fixed, 1, libc::EINVAL),
            (
                BOOT_RESERVED_END,
                PAGE_SIZE,
                flags | fixed | libc::MAP_HUGETLB as u64,
                0,
                libc::EINVAL,
            ),
            (BOOT_RESERVED_END, 0, flags | fixed, 0, libc::EINVAL),
            (BOOT_RESERVED_END, u64::MAX, flags | fixed, 0, libc::ENOMEM),
            (
                u64::MAX - PAGE_SIZE + 1,
                PAGE_SIZE,
                flags | fixed,
                0,
                libc::ENOMEM,
            ),
            (
                BOOT_RESERVED_END,
                PAGE_SIZE,
                flags | libc::MAP_FIXED_NOREPLACE as u64,
                0,
                libc::EEXIST,
            ),
            (
                BOOT_RESERVED_END,
                PAGE_SIZE,
                flags | fixed,
                u64::MAX - PAGE_SIZE + 1,
                libc::EOVERFLOW,
            ),
            (
                BOOT_RESERVED_END,
                PAGE_SIZE,
                libc::MAP_TYPE as u64 | fixed | extra,
                0,
                libc::EINVAL,
            ),
        ]);
    }
    descriptor_mmap_cases(&cases);
}

#[test]
fn descriptor_mmap_fixed_range_errors_precede_alignment() {
    descriptor_mmap_cases(&[
        // An upper address below Linux's encoded-error interval and a length
        // beyond both 4-level and 5-level x86 user address spaces.
        (
            u64::MAX - 2 * PAGE_SIZE + 2,
            PAGE_SIZE,
            (libc::MAP_PRIVATE | libc::MAP_FIXED) as u64,
            0,
            libc::ENOMEM,
        ),
        (
            0x1001,
            1_u64 << 63,
            (libc::MAP_PRIVATE | libc::MAP_FIXED) as u64,
            0,
            libc::ENOMEM,
        ),
        (
            BOOT_RESERVED_END + 1,
            PAGE_SIZE,
            (libc::MAP_PRIVATE | libc::MAP_FIXED) as u64,
            0,
            libc::EINVAL,
        ),
        // A Linux-valid high address outside the finite guest backing: that
        // backing limit, like the lower reservation, follows alignment.
        (
            0x7f0000001001,
            PAGE_SIZE,
            (libc::MAP_PRIVATE | libc::MAP_FIXED) as u64,
            0,
            libc::EINVAL,
        ),
        (
            0x1001,
            PAGE_SIZE,
            (libc::MAP_PRIVATE | libc::MAP_FIXED) as u64,
            0,
            libc::EINVAL,
        ),
    ]);
}

/// A zero-byte read of an object other than a regular file or directory: a
/// descriptor without read access fails with EBADF before anything could
/// wait, whatever the device; a readable random device returns zero (the
/// host's pool is initialized long before a test runs).
#[test]
fn descriptor_zero_byte_reads_follow_access_before_blocking_admission() {
    let root = TestDir::new();
    let mut state = test_state(&root.0);
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    for path in ["/dev/full", "/dev/urandom", "/dev/random"] {
        for mode in [libc::O_WRONLY, libc::O_ACCMODE] {
            let fd = open_with_flags(&mut memory, &mut state, path, mode);
            assert!(fd >= 0, "{path} mode {mode:#x}: {fd}");
            assert_eq!(
                syscall_result(
                    &mut memory,
                    &mut state,
                    libc::SYS_read,
                    [fd as u64, 0x200, 0, 0, 0, 0]
                ),
                negative_errno(libc::EBADF),
                "{path} mode {mode:#x}"
            );
            assert_eq!(close(&mut state, fd as u64), 0);
        }
    }
    for path in ["/dev/urandom", "/dev/random"] {
        let fd = open_readonly(&mut memory, &mut state, path);
        assert!(fd >= 0, "{path}: {fd}");
        assert_eq!(
            syscall_result(
                &mut memory,
                &mut state,
                libc::SYS_read,
                [fd as u64, 0x200, 0, 0, 0, 0]
            ),
            0,
            "{path}"
        );
        assert_eq!(close(&mut state, fd as u64), 0);
    }
}

/// Linux looks up the descriptor before rejecting an unknown command, and
/// uses only the low 32 bits of the command register.
#[test]
fn descriptor_fcntl_unknown_commands_follow_linux_lookup() {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;

    let root = TestDir::new();
    let mut state = test_state(&root.0);
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let path = descriptor_regular_file(&root, "regular");
    for (flags, error) in [(libc::O_RDONLY, libc::EINVAL), (libc::O_PATH, libc::EBADF)] {
        let fd = open_with_flags(&mut memory, &mut state, &path, flags);
        assert!(fd >= 0, "{fd}");
        let native = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(flags)
            .open(root.0.join(&path))
            .unwrap();
        for command in [99_999, 1 << 32 | 99_999, 1023, u64::MAX] {
            // SAFETY: unknown commands take no pointer argument.
            let result = descriptor_native_outcome(unsafe {
                libc::syscall(libc::SYS_fcntl, native.as_raw_fd(), command, 0)
            });
            assert_eq!(result, negative_errno(error), "native {flags:#x} {command}");
            assert_eq!(
                syscall_result(
                    &mut memory,
                    &mut state,
                    libc::SYS_fcntl,
                    [fd as u64, command, 0, 0, 0, 0],
                ),
                result,
                "{flags:#x} {command}"
            );
        }
        assert_eq!(close(&mut state, fd as u64), 0);
        assert_eq!(
            syscall_result(
                &mut memory,
                &mut state,
                libc::SYS_fcntl,
                [fd as u64, 99_999, 0, 0, 0, 0],
            ),
            negative_errno(libc::EBADF)
        );
    }
}

/// Keep unsupported operations distinct from invalid command numbers.
/// F_DUPFD_QUERY and F_CREATED_QUERY also pass the O_PATH command filter.
#[test]
fn descriptor_fcntl_known_commands_keep_their_own_results() {
    let root = TestDir::new();
    let mut state = test_state(&root.0);
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let path = descriptor_regular_file(&root, "regular");
    for (flags, error) in [(libc::O_RDONLY, libc::ENOSYS), (libc::O_PATH, libc::EBADF)] {
        let fd = open_with_flags(&mut memory, &mut state, &path, flags);
        assert!(fd >= 0, "{fd}");
        for (command, expected) in [
            (1 << 32 | libc::F_GETFD as u64, 0),
            (1027, negative_errno(libc::ENOSYS)),
            (1028, negative_errno(libc::ENOSYS)),
            (libc::F_GETLEASE as u64, negative_errno(error)),
            (libc::F_GET_SEALS as u64, negative_errno(error)),
            (17, negative_errno(error)), // F_GETOWNER_UIDS
            (libc::F_SETLEASE as u64, negative_errno(error)),
            (libc::F_NOTIFY as u64, negative_errno(error)),
            (libc::F_ADD_SEALS as u64, negative_errno(error)),
            (1035, negative_errno(error)), // F_GET_RW_HINT
            (1036, negative_errno(error)), // F_SET_RW_HINT
            (1039, negative_errno(error)), // F_GETDELEG
            (1040, negative_errno(error)), // F_SETDELEG
        ] {
            assert_eq!(
                syscall_result(
                    &mut memory,
                    &mut state,
                    libc::SYS_fcntl,
                    [fd as u64, command, 0, 0, 0, 0],
                ),
                expected,
                "{flags:#x} {command}"
            );
        }
        assert_eq!(close(&mut state, fd as u64), 0);
    }
}

/// On an O_PATH descriptor a lock command fails with EBADF before copying
/// the flock structure. A descriptor open for I/O copies the structure
/// first and returns EFAULT for an unreadable address.
#[test]
fn descriptor_o_path_lock_commands_refuse_before_copying_the_lock() {
    let root = TestDir::new();
    let mut state = test_state(&root.0);
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let regular = descriptor_regular_file(&root, "regular");
    let native_regular = root.0.join("regular");
    for (path, native_path) in [
        ("/dev/urandom", std::path::PathBuf::from("/dev/urandom")),
        (regular.as_str(), native_regular),
    ] {
        for (opened, expected) in [(libc::O_PATH, libc::EBADF), (libc::O_RDWR, libc::EFAULT)] {
            let fd = open_with_flags(&mut memory, &mut state, path, opened);
            assert!(fd >= 0, "{path}: {fd}");
            let native_name = CString::new(native_path.as_os_str().as_bytes()).unwrap();
            // SAFETY: the name is NUL-terminated; the descriptor is closed below.
            let native = unsafe { libc::open(native_name.as_ptr(), opened | libc::O_CLOEXEC) };
            assert!(native >= 0);
            for command in [
                libc::F_SETLK,
                libc::F_SETLKW,
                libc::F_OFD_SETLK,
                libc::F_GETLK,
                libc::F_OFD_GETLK,
            ] {
                // SAFETY: an address the kernel refuses to read (it fails with
                // EFAULT or, for O_PATH, before reading it).
                let native_result = descriptor_native_outcome(unsafe {
                    libc::fcntl(native, command, usize::MAX as *mut libc::flock)
                } as i64);
                assert_eq!(native_result, negative_errno(expected), "{path} {command}");
                assert_eq!(
                    syscall_result(
                        &mut memory,
                        &mut state,
                        libc::SYS_fcntl,
                        [fd as u64, command as u64, u64::MAX, 0, 0, 0]
                    ),
                    native_result,
                    "{path} opened={opened:#x} command={command}"
                );
            }
            // SAFETY: native is owned here.
            unsafe { libc::close(native) };
            assert_eq!(close(&mut state, fd as u64), 0);
        }
    }
}

/// mmap ignores protection bits other than read, write and execute (PROT_SEM
/// and unknown bits included): a random device still answers ENODEV, an
/// ordinary file maps, each as natively.
#[test]
fn descriptor_mmap_ignores_unknown_protection_bits() {
    let root = TestDir::new();
    let mut state = test_state(&root.0);
    let mut memory = GuestMemory::new(0, (BOOT_RESERVED_END + 8 * PAGE_SIZE) as usize).unwrap();
    edit_cursors(&memory, |values| {
        values.mmap_base = BOOT_RESERVED_END + PAGE_SIZE
    });
    edit_cursors(&memory, |values| {
        values.mmap_next = cursors(&memory).mmap_base
    });
    edit_cursors(&memory, |values| {
        values.mmap_limit = BOOT_RESERVED_END + 8 * PAGE_SIZE
    });
    let regular = descriptor_regular_file(&root, "regular");
    for (path, native_path) in [
        ("/dev/urandom", std::path::PathBuf::from("/dev/urandom")),
        (regular.as_str(), root.0.join("regular")),
    ] {
        let fd = open_with_flags(&mut memory, &mut state, path, libc::O_RDONLY);
        assert!(fd >= 0, "{path}: {fd}");
        let native_name = CString::new(native_path.as_os_str().as_bytes()).unwrap();
        // SAFETY: the name is NUL-terminated; the descriptor is closed below.
        let native = unsafe { libc::open(native_name.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        assert!(native >= 0);
        for prot in [
            libc::PROT_READ | 0x8,
            libc::PROT_READ | 0x10,
            libc::PROT_READ | libc::PROT_GROWSDOWN,
            libc::PROT_READ | i32::MIN,
        ] {
            // SAFETY: a kernel-placed mapping of a live descriptor, unmapped below.
            let mapped = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    PAGE_SIZE as usize,
                    prot,
                    libc::MAP_PRIVATE,
                    native,
                    0,
                )
            };
            let expected = if mapped == libc::MAP_FAILED {
                io_error(std::io::Error::last_os_error())
            } else {
                // SAFETY: the mapping above is one page and is not used again.
                assert_eq!(unsafe { libc::munmap(mapped, PAGE_SIZE as usize) }, 0);
                0
            };
            let result = syscall_result(
                &mut memory,
                &mut state,
                libc::SYS_mmap,
                [
                    0,
                    PAGE_SIZE,
                    prot as u32 as u64,
                    libc::MAP_PRIVATE as u64,
                    fd as u64,
                    0,
                ],
            );
            if expected < 0 {
                assert_eq!(result, expected, "{path} prot={prot:#x}");
            } else {
                assert!(result > 0, "{path} prot={prot:#x}: {result}");
                assert_eq!(
                    syscall_result(
                        &mut memory,
                        &mut state,
                        libc::SYS_munmap,
                        [result as u64, PAGE_SIZE, 0, 0, 0, 0]
                    ),
                    0
                );
            }
        }
        // SAFETY: native is owned here.
        unsafe { libc::close(native) };
        assert_eq!(close(&mut state, fd as u64), 0);
    }
}

/// pwrite64 refuses an object without positioned writes (ESPIPE) before it
/// checks the access mode and the buffer, as natively: a pipe's write end and
/// a socket, with a readable buffer and an absurd count, and with an
/// unreadable buffer and a zero count.
#[test]
fn descriptor_pwrite64_seekability_precedes_buffer_checks() {
    let root = TestDir::new();
    let mut state = test_state(&root.0);
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    assert_eq!(
        syscall_result(
            &mut memory,
            &mut state,
            libc::SYS_pipe2,
            [0x300, 0, 0, 0, 0, 0]
        ),
        0
    );
    let mut pipe = [0_u8; 8];
    memory.read(0x300, &mut pipe).unwrap();
    let pipe_write = i32::from_ne_bytes(pipe[4..8].try_into().unwrap());
    assert_eq!(
        syscall_result(
            &mut memory,
            &mut state,
            libc::SYS_socketpair,
            [
                libc::AF_UNIX as u64,
                libc::SOCK_STREAM as u64,
                0,
                0x310,
                0,
                0
            ]
        ),
        0
    );
    let mut sockets = [0_u8; 8];
    memory.read(0x310, &mut sockets).unwrap();
    let socket = i32::from_ne_bytes(sockets[0..4].try_into().unwrap());
    let mut native_pipe = [0; 2];
    let mut native_sockets = [0; 2];
    // SAFETY: both arrays have room for two descriptors, closed below.
    unsafe {
        assert_eq!(libc::pipe2(native_pipe.as_mut_ptr(), libc::O_CLOEXEC), 0);
        assert_eq!(
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                0,
                native_sockets.as_mut_ptr()
            ),
            0
        );
    }
    let buffer = [0x5a_u8; 64];
    for (label, guest, native) in [
        ("pipe", pipe_write, native_pipe[1]),
        ("socket", socket, native_sockets[0]),
    ] {
        for (address, native_address, count) in [
            (0x200_u64, buffer.as_ptr() as usize, u64::MAX),
            (u64::MAX, usize::MAX, 0),
        ] {
            // SAFETY: the kernel refuses the call before reading the buffer.
            let expected = descriptor_native_outcome(unsafe {
                libc::syscall(libc::SYS_pwrite64, native, native_address, count, 0_i64)
            });
            assert_eq!(expected, negative_errno(libc::ESPIPE), "{label}");
            assert_eq!(
                syscall_result(
                    &mut memory,
                    &mut state,
                    libc::SYS_pwrite64,
                    [guest as u64, address, count, 0, 0, 0]
                ),
                expected,
                "{label} address={address:#x} count={count:#x}"
            );
        }
    }
    // SAFETY: the native descriptors are owned here.
    unsafe {
        for fd in native_pipe.into_iter().chain(native_sockets) {
            libc::close(fd);
        }
    }
}

/// An O_PATH descriptor is refused (EBADF) by the filtered descriptor lookup
/// of fallocate, readahead and sync_file_range before their ranges are
/// checked, and by the xattr calls after they import their name (and, for
/// fsetxattr, validate their flags and import their value) but before the
/// attribute's namespace is resolved, as natively.
#[test]
fn descriptor_o_path_admission_precedes_range_and_namespace_checks() {
    let root = TestDir::new();
    let mut state = test_state(&root.0);
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let regular = descriptor_regular_file(&root, "regular");
    let names: [(&str, &[u8]); 4] = [
        ("trusted", b"trusted.x\0"),
        ("user", b"user.x\0"),
        ("security", b"security.x\0"),
        ("acl", b"system.posix_acl_access\0"),
    ];
    for (path, native_path) in [
        ("/dev/urandom", std::path::PathBuf::from("/dev/urandom")),
        (regular.as_str(), root.0.join("regular")),
    ] {
        let fd = open_with_flags(&mut memory, &mut state, path, libc::O_PATH);
        assert!(fd >= 0, "{path}: {fd}");
        let native_name = CString::new(native_path.as_os_str().as_bytes()).unwrap();
        // SAFETY: the name is NUL-terminated; the descriptor is closed below.
        let native = unsafe { libc::open(native_name.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        assert!(native >= 0);
        let mut cases: Vec<(String, libc::c_long, [u64; 6], [usize; 6])> = vec![
            (
                "fallocate".into(),
                libc::SYS_fallocate,
                [fd as u64, 0, u64::MAX, 1, 0, 0],
                [native as usize, 0, usize::MAX, 1, 0, 0],
            ),
            (
                "readahead".into(),
                libc::SYS_readahead,
                [fd as u64, u64::MAX, 0, 0, 0, 0],
                [native as usize, usize::MAX, 0, 0, 0, 0],
            ),
            (
                "sync_file_range".into(),
                libc::SYS_sync_file_range,
                [fd as u64, u64::MAX, 0, 0, 0, 0],
                [native as usize, usize::MAX, 0, 0, 0, 0],
            ),
        ];
        let value = [0x76_u8; 1];
        for (label, name) in names {
            memory.write(0x100, name).unwrap();
            let native_name = name.as_ptr() as usize;
            cases.push((
                format!("fgetxattr {label}"),
                libc::SYS_fgetxattr,
                [fd as u64, 0x100, 0, 0, 0, 0],
                [native as usize, native_name, 0, 0, 0, 0],
            ));
            cases.push((
                format!("fremovexattr {label}"),
                libc::SYS_fremovexattr,
                [fd as u64, 0x100, 0, 0, 0, 0],
                [native as usize, native_name, 0, 0, 0, 0],
            ));
            cases.push((
                format!("fsetxattr {label}"),
                libc::SYS_fsetxattr,
                [fd as u64, 0x100, 0x180, 1, 0, 0],
                [
                    native as usize,
                    native_name,
                    value.as_ptr() as usize,
                    1,
                    0,
                    0,
                ],
            ));
            cases.push((
                format!("fsetxattr {label} bad flags"),
                libc::SYS_fsetxattr,
                [fd as u64, 0x100, 0x180, 1, 0x10, 0],
                [
                    native as usize,
                    native_name,
                    value.as_ptr() as usize,
                    1,
                    0x10,
                    0,
                ],
            ));
            cases.push((
                format!("fsetxattr {label} bad value"),
                libc::SYS_fsetxattr,
                [fd as u64, 0x100, u64::MAX, 1, 0, 0],
                [native as usize, native_name, usize::MAX, 1, 0, 0],
            ));
            // Every case is run here, after its name is in guest memory.
            for (label, number, guest, native_args) in cases.drain(..) {
                // SAFETY: every pointer is a live local or an address the
                // kernel refuses to read.
                let expected = descriptor_native_outcome(unsafe {
                    libc::syscall(
                        number,
                        native_args[0],
                        native_args[1],
                        native_args[2],
                        native_args[3],
                        native_args[4],
                    )
                });
                assert_eq!(
                    syscall_result(&mut memory, &mut state, number, guest),
                    expected,
                    "{path} {label}"
                );
            }
        }
        // SAFETY: a fault reading the name is reported before the lookup.
        let expected = descriptor_native_outcome(unsafe {
            libc::syscall(libc::SYS_fgetxattr, native, usize::MAX, 0_usize, 0_usize)
        });
        assert_eq!(expected, negative_errno(libc::EFAULT));
        assert_eq!(
            syscall_result(
                &mut memory,
                &mut state,
                libc::SYS_fgetxattr,
                [fd as u64, u64::MAX, 0, 0, 0, 0]
            ),
            expected,
            "{path} fgetxattr bad name"
        );
        // SAFETY: native is owned here.
        unsafe { libc::close(native) };
        assert_eq!(close(&mut state, fd as u64), 0);
    }
}

/// Every object-probe refusal is the guest's answer for its original request,
/// ENOMEM included, and the copy never runs without a successful probe: with
/// the probe's answer forced to ENOMEM, a MAP_FIXED mapping of /dev/zero
/// (which the host otherwise maps) fails with ENOMEM, privately and shared,
/// leaving the bytes it would have replaced, the mmap cursor and the
/// descriptor's status and position unchanged. The same request without the
/// injection maps, as a control.
#[test]
fn descriptor_mmap_object_probe_errors_are_final() {
    let root = TestDir::new();
    let mut state = test_state(&root.0);
    let mut memory = GuestMemory::new(0, (BOOT_RESERVED_END + 4 * PAGE_SIZE) as usize).unwrap();
    edit_cursors(&memory, |values| values.mmap_base = BOOT_RESERVED_END);
    edit_cursors(&memory, |values| values.mmap_next = BOOT_RESERVED_END);
    edit_cursors(&memory, |values| {
        values.mmap_limit = BOOT_RESERVED_END + 4 * PAGE_SIZE
    });
    memory
        .map_user_permissions(BOOT_RESERVED_END, PAGE_SIZE, true, true)
        .unwrap();
    memory
        .write(BOOT_RESERVED_END, &[0xa5; PAGE_SIZE as usize])
        .unwrap();
    let fd = open_with_flags(&mut memory, &mut state, "/dev/zero", libc::O_RDWR);
    assert!(fd >= 0);
    let status = |memory: &mut GuestMemory, state: &mut LoadedStaticElf| {
        (
            syscall_result(
                memory,
                state,
                libc::SYS_fcntl,
                [fd as u64, libc::F_GETFL as u64, 0, 0, 0, 0],
            ),
            syscall_result(
                memory,
                state,
                libc::SYS_lseek,
                [fd as u64, 0, libc::SEEK_CUR as u64, 0, 0, 0],
            ),
        )
    };
    let before = status(&mut memory, &mut state);
    for kind in [libc::MAP_PRIVATE, libc::MAP_SHARED] {
        let args = [
            BOOT_RESERVED_END,
            PAGE_SIZE,
            libc::PROT_READ as u64,
            (kind | libc::MAP_FIXED) as u64,
            fd as u64,
            0,
        ];
        let guard = inject_host_mmap_probe_answer(negative_errno(libc::ENOMEM));
        assert_eq!(
            syscall_result(&mut memory, &mut state, libc::SYS_mmap, args),
            negative_errno(libc::ENOMEM),
            "kind={kind:#x}"
        );
        drop(guard);
        let mut page = vec![0; PAGE_SIZE as usize];
        memory.read(BOOT_RESERVED_END, &mut page).unwrap();
        assert_eq!(page, [0xa5; PAGE_SIZE as usize], "kind={kind:#x}");
        assert_eq!(cursors(&memory).mmap_next, BOOT_RESERVED_END);
        assert_eq!(status(&mut memory, &mut state), before);
    }
    // Control: the host maps /dev/zero privately, and the copy runs.
    assert_eq!(
        syscall_result(
            &mut memory,
            &mut state,
            libc::SYS_mmap,
            [
                BOOT_RESERVED_END,
                PAGE_SIZE,
                libc::PROT_READ as u64,
                (libc::MAP_PRIVATE | libc::MAP_FIXED) as u64,
                fd as u64,
                0,
            ]
        ),
        BOOT_RESERVED_END as i64
    );
    let mut page = vec![0xff; PAGE_SIZE as usize];
    memory.read(BOOT_RESERVED_END, &mut page).unwrap();
    assert_eq!(page, [0; PAGE_SIZE as usize]);
}

/// x86-64's sys_mmap refuses an unaligned offset before anything else, for an
/// anonymous mapping too, and mmap ignores PROT_SEM: an aligned anonymous
/// PROT_READ|PROT_SEM mapping maps, an offset of 1 is EINVAL and leaves the
/// fixed range's bytes, privately and shared, as natively.
#[test]
fn descriptor_anonymous_mmap_checks_the_offset_first() {
    let root = TestDir::new();
    let mut state = test_state(&root.0);
    let mut memory = GuestMemory::new(0, (BOOT_RESERVED_END + 4 * PAGE_SIZE) as usize).unwrap();
    edit_cursors(&memory, |values| {
        values.mmap_base = BOOT_RESERVED_END + PAGE_SIZE
    });
    edit_cursors(&memory, |values| {
        values.mmap_next = cursors(&memory).mmap_base
    });
    edit_cursors(&memory, |values| {
        values.mmap_limit = BOOT_RESERVED_END + 4 * PAGE_SIZE
    });
    memory
        .map_user_permissions(BOOT_RESERVED_END, PAGE_SIZE, true, true)
        .unwrap();
    memory
        .write(BOOT_RESERVED_END, &[0xa5; PAGE_SIZE as usize])
        .unwrap();
    let prot = (libc::PROT_READ | 0x8) as u64;
    for kind in [libc::MAP_PRIVATE, libc::MAP_SHARED] {
        let flags = kind | libc::MAP_ANONYMOUS;
        // SAFETY: kernel-placed anonymous mappings, unmapped below.
        let (native_unaligned, native_aligned) = unsafe {
            let unaligned = libc::syscall(
                libc::SYS_mmap,
                0_usize,
                PAGE_SIZE,
                prot,
                flags,
                -1_i64,
                1_u64,
            );
            let unaligned = descriptor_native_outcome(unaligned);
            let aligned = libc::syscall(
                libc::SYS_mmap,
                0_usize,
                PAGE_SIZE,
                prot,
                flags,
                -1_i64,
                0_u64,
            );
            assert!(aligned > 0);
            libc::munmap(aligned as *mut libc::c_void, PAGE_SIZE as usize);
            (unaligned, aligned)
        };
        assert_eq!(native_unaligned, negative_errno(libc::EINVAL));
        assert!(native_aligned > 0);
        assert_eq!(
            syscall_result(
                &mut memory,
                &mut state,
                libc::SYS_mmap,
                [
                    BOOT_RESERVED_END,
                    PAGE_SIZE,
                    prot,
                    (flags | libc::MAP_FIXED) as u64,
                    u64::MAX,
                    1
                ]
            ),
            native_unaligned,
            "kind={kind:#x}"
        );
        let mut page = vec![0; PAGE_SIZE as usize];
        memory.read(BOOT_RESERVED_END, &mut page).unwrap();
        assert_eq!(page, [0xa5; PAGE_SIZE as usize], "kind={kind:#x}");
        let mapped = syscall_result(
            &mut memory,
            &mut state,
            libc::SYS_mmap,
            [0, PAGE_SIZE, prot, flags as u64, u64::MAX, 0],
        );
        assert!(mapped > 0, "kind={kind:#x}: {mapped}");
        assert_eq!(
            syscall_result(
                &mut memory,
                &mut state,
                libc::SYS_munmap,
                [mapped as u64, PAGE_SIZE, 0, 0, 0, 0]
            ),
            0
        );
    }
}

/// pwrite64's admission runs no write callback of the object: on /dev/full an
/// unreadable buffer is EFAULT (vfs_write's access_ok comes before the
/// device's write), and a readable one is the device's ENOSPC, as natively.
#[test]
fn descriptor_pwrite64_admission_runs_no_write_callback() {
    let root = TestDir::new();
    let mut state = test_state(&root.0);
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let fd = open_with_flags(&mut memory, &mut state, "/dev/full", libc::O_WRONLY);
    assert!(fd >= 0);
    let native = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let byte = [0x5a_u8];
    for (address, native_address, label) in [
        (u64::MAX, usize::MAX, "unreadable buffer"),
        (0x200, byte.as_ptr() as usize, "readable buffer"),
    ] {
        // SAFETY: the kernel reads at most one byte from a live local, or
        // refuses the unreadable address.
        let expected = descriptor_native_outcome(unsafe {
            libc::syscall(
                libc::SYS_pwrite64,
                native.as_raw_fd(),
                native_address,
                1_usize,
                0_i64,
            )
        });
        assert_eq!(
            syscall_result(
                &mut memory,
                &mut state,
                libc::SYS_pwrite64,
                [fd as u64, address, 1, 0, 0, 0]
            ),
            expected,
            "{label}"
        );
    }
    assert_eq!(
        descriptor_native_outcome(unsafe {
            libc::syscall(
                libc::SYS_pwrite64,
                native.as_raw_fd(),
                usize::MAX,
                1_usize,
                0_i64,
            )
        }),
        negative_errno(libc::EFAULT)
    );
}

/// Under host-owned threads, read and readv are backend-owned unless the read
/// is Tool-visible. A random device's reads stay Tool-visible through every
/// alias (the Tool answers them), as regular files' do; another character
/// device's do not.
#[test]
fn random_device_reads_are_tool_visible_after_duplication() {
    let root = TestDir::new();
    let mut state = test_state(&root.0);
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    for path in ["/dev/urandom", "/dev/random", "/dev//urandom"] {
        let fd = open_readonly(&mut memory, &mut state, path);
        assert!(fd >= 0, "{path}: {fd}");
        assert_eq!(
            syscall_result(
                &mut memory,
                &mut state,
                libc::SYS_dup3,
                [fd as u64, 0, 0, 0, 0, 0],
            ),
            0
        );
        assert_eq!(close(&mut state, fd as u64), 0);
    }
    let null = open_readonly(&mut memory, &mut state, "/dev/null");
    assert!(null >= 0);
    let executor = ElfExecutor::<GuestMemory>::new(state, false);
    for number in [libc::SYS_read, libc::SYS_readv] {
        assert!(
            executor
                .is_tool_visible_read(&SyscallRequest::new(number as u64, [0, 0x200, 1, 0, 0, 0],))
        );
        assert!(!executor.is_tool_visible_read(&SyscallRequest::new(
            number as u64,
            [null as u64, 0x200, 1, 0, 0, 0],
        )));
    }
}

/// One native `fadvise64`, with every argument at its full register width.
fn fadvise_native(fd: u64, offset: u64, length: u64, advice: u64) -> i64 {
    // SAFETY: fadvise64 has no pointers; the kernel validates every scalar.
    let answer = descriptor_native_outcome(unsafe {
        libc::syscall(libc::SYS_fadvise64, fd, offset, length, advice)
    });
    // Older kernels accept a negative offset and today's refuses it, and
    // the executor normalizes that row, so the expectation does too. Every
    // other row still has to match the host exactly.
    if (offset as i64) < 0 && answer == 0 {
        -(libc::EINVAL as i64)
    } else {
        answer
    }
}

fn fadvise_guest(
    memory: &mut GuestMemory,
    state: &mut LoadedStaticElf,
    fd: u64,
    offset: u64,
    length: u64,
    advice: u64,
) -> i64 {
    syscall_result(
        memory,
        state,
        libc::SYS_fadvise64,
        [fd, offset, length, advice, 0, 0],
    )
}

/// The argument rows every descriptor kind is compared on. The order Linux
/// checks them in is the point: a descriptor the lookup refuses, then a
/// pipe, then the arguments, so a pipe with bad advice is ESPIPE and a
/// closed descriptor with bad advice is EBADF.
fn fadvise_argument_rows() -> Vec<(&'static str, u64, u64, u64)> {
    let mut rows: Vec<_> = (0..=5)
        .map(|advice| ("valid advice", 0, 0, advice))
        .collect();
    rows.extend([
        ("advice 6", 0, 0, 6),
        ("advice 7", 0, 0, 7),
        ("advice 99", 0, 0, 99),
        ("advice -1", 0, 0, u64::MAX),
        // Only the low int word of the advice counts.
        ("advice 2^32", 0, 0, 1 << 32),
        ("advice 2^32+6", 0, 0, (1 << 32) + 6),
        ("negative offset", (-5_i64) as u64, 10, 0),
        ("negative length", 0, u64::MAX, 0),
        ("negative length, bad advice", 0, u64::MAX, 99),
        ("offset+length overflow", i64::MAX as u64, 10, 0),
        ("ordinary range", 4096, 4096, 3),
    ]);
    rows
}

/// `fadvise64` answers as the host kernel does for the descriptor kinds a
/// guest can hold that a host file backs, on every argument row, because
/// the executor forwards the translated descriptor after its own lookup.
/// The native twin is a duplicate of the very file the guest holds, so the
/// comparison cannot drift with the runner's kernel or filesystem.
#[test]
fn fadvise64_matches_native_for_host_backed_descriptors() {
    let root = TestDir::new();
    let mut state = test_state(&root.0);
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let regular = descriptor_regular_file(&root, "regular");
    let regular_path = root.0.join(&regular);
    let opened = |path: &std::path::Path, flags: libc::c_int| {
        let name = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: the name is NUL-terminated; success returns a new fd.
        let fd = unsafe { libc::open(name.as_ptr(), flags | libc::O_CLOEXEC) };
        assert!(fd >= 0, "open {path:?} flags {flags:#x}");
        // SAFETY: the descriptor was just opened and is owned here.
        unsafe { std::fs::File::from_raw_fd(fd) }
    };
    let created = |fd: libc::c_int, label: &str| {
        assert!(fd >= 0, "{label}: {}", std::io::Error::last_os_error());
        // SAFETY: the call just created this descriptor, which is owned here.
        unsafe { std::fs::File::from_raw_fd(fd) }
    };
    let [pipe_reader, _pipe_writer] = pipe_fionread_host_pipe();
    let (socket, _socket_peer) = UnixStream::pair().unwrap();
    let mut mask = unsafe { std::mem::zeroed::<libc::sigset_t>() };
    // SAFETY: mask is live storage of the right type.
    unsafe {
        assert_eq!(libc::sigemptyset(&mut mask), 0);
        assert_eq!(libc::sigaddset(&mut mask, libc::SIGUSR1), 0);
    }
    let fixtures: Vec<(&str, std::fs::File)> = vec![
        ("regular file", opened(&regular_path, libc::O_RDWR)),
        ("write-only file", opened(&regular_path, libc::O_WRONLY)),
        (
            "directory",
            opened(&root.0, libc::O_RDONLY | libc::O_DIRECTORY),
        ),
        ("O_PATH", opened(&regular_path, libc::O_PATH)),
        ("pipe read end", pipe_reader),
        (
            "socket",
            std::fs::File::from(std::os::fd::OwnedFd::from(socket)),
        ),
        // SAFETY: each creation call below takes only scalar flags (and, for
        // signalfd, the live mask above) and returns a new descriptor.
        (
            "eventfd",
            created(unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) }, "eventfd"),
        ),
        (
            "epoll",
            created(unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) }, "epoll"),
        ),
        (
            "signalfd",
            created(
                unsafe { libc::signalfd(-1, &mask, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK) },
                "signalfd",
            ),
        ),
        (
            "timerfd",
            created(
                unsafe { libc::timerfd_create(libc::CLOCK_MONOTONIC, libc::TFD_CLOEXEC) },
                "timerfd",
            ),
        ),
        (
            "pidfd",
            created(
                unsafe { libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0) } as libc::c_int,
                "pidfd",
            ),
        ),
        ("memfd", syncfs_memfd("fadvise-ordinary")),
        (
            "inotify",
            created(unsafe { libc::inotify_init1(libc::IN_CLOEXEC) }, "inotify"),
        ),
        (
            "/dev/zero",
            opened(std::path::Path::new("/dev/zero"), libc::O_RDONLY),
        ),
        (
            "/dev/null",
            opened(std::path::Path::new("/dev/null"), libc::O_RDWR),
        ),
        (
            "/dev/urandom",
            opened(std::path::Path::new("/dev/urandom"), libc::O_RDONLY),
        ),
        (
            "native /proc/self/status",
            opened(std::path::Path::new("/proc/self/status"), libc::O_RDONLY),
        ),
    ];
    for (label, file) in fixtures {
        let native = file.try_clone().unwrap();
        let guest = insert_file_with_flags(&mut state, file, false, None);
        assert!(guest >= 0, "{label}: {guest}");
        for (row, offset, length, advice) in fadvise_argument_rows() {
            assert_eq!(
                fadvise_guest(
                    &mut memory,
                    &mut state,
                    guest as u64,
                    offset,
                    length,
                    advice
                ),
                fadvise_native(native.as_raw_fd() as u64, offset, length, advice),
                "{label}, {row} (offset {offset:#x}, length {length:#x}, advice {advice:#x})"
            );
        }
        // Only the low int word of the descriptor counts, on both sides.
        assert_eq!(
            fadvise_guest(
                &mut memory,
                &mut state,
                (1_u64 << 32) | guest as u64,
                0,
                0,
                0
            ),
            fadvise_native((1_u64 << 32) | native.as_raw_fd() as u64, 0, 0, 0),
            "{label}, descriptor with high bits"
        );
        assert_eq!(close(&mut state, guest as u64), 0);
        // The closed guest number is EBADF even with bad advice, exactly as
        // a descriptor number the native process cannot hold.
        assert_eq!(
            fadvise_guest(&mut memory, &mut state, guest as u64, 0, 0, 99),
            fadvise_native(i32::MAX as u64, 0, 0, 99),
            "{label}, closed descriptor with bad advice"
        );
    }
    for bad in [i32::MAX as u64, u64::MAX, i32::MIN as u32 as u64] {
        for (row, offset, length, advice) in fadvise_argument_rows() {
            assert_eq!(
                fadvise_guest(&mut memory, &mut state, bad, offset, length, advice),
                fadvise_native(bad, offset, length, advice),
                "bad descriptor {bad:#x}, {row}"
            );
        }
    }
}

/// The descriptors LinuxEmu creates itself, rather than ones a test inserts:
/// a guest pipe, a synthetic `/proc/self/status` (a memfd behind a proc
/// identity) and a signalfd (an eventfd carrier). Forwarding has to give
/// the native answer for the object the guest thinks it holds, not for the
/// carrier, and these rows are where the two could differ.
#[test]
fn fadvise64_matches_native_for_guest_created_descriptors() {
    let root = TestDir::new();
    let mut state = test_state(&root.0);
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    assert_eq!(
        syscall_result(
            &mut memory,
            &mut state,
            libc::SYS_pipe2,
            [0x300, 0, 0, 0, 0, 0]
        ),
        0
    );
    let mut pipe = [0_u8; 8];
    memory.read(0x300, &mut pipe).unwrap();
    let guest_pipe = i32::from_ne_bytes(pipe[0..4].try_into().unwrap());
    let guest_proc = open_readonly(&mut memory, &mut state, "/proc/self/status");
    assert!(guest_proc >= 0, "guest /proc/self/status: {guest_proc}");
    assert!(
        state.proc_inode(guest_proc as i32).is_some(),
        "the fixture must be the synthetic proc file, not the host's"
    );
    let [native_pipe, _writer] = pipe_fionread_host_pipe();
    let native_proc = std::fs::File::open("/proc/self/status").unwrap();
    for (label, guest, native) in [
        (
            "guest pipe",
            guest_pipe as u64,
            native_pipe.as_raw_fd() as u64,
        ),
        (
            "guest /proc/self/status",
            guest_proc as u64,
            native_proc.as_raw_fd() as u64,
        ),
    ] {
        for (row, offset, length, advice) in fadvise_argument_rows() {
            assert_eq!(
                fadvise_guest(&mut memory, &mut state, guest, offset, length, advice),
                fadvise_native(native, offset, length, advice),
                "{label}, {row}"
            );
        }
    }

    let mut executor = ElfExecutor::<GuestMemory>::new(test_state(&root.0), false);
    let guest_signalfd = sigfd_call(&mut executor, -1, &[libc::SIGUSR1]);
    assert!(guest_signalfd >= 0, "guest signalfd: {guest_signalfd}");
    let mut mask = unsafe { std::mem::zeroed::<libc::sigset_t>() };
    // SAFETY: mask is live storage of the right type.
    let native_signalfd = unsafe {
        assert_eq!(libc::sigemptyset(&mut mask), 0);
        assert_eq!(libc::sigaddset(&mut mask, libc::SIGUSR1), 0);
        let fd = libc::signalfd(-1, &mask, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK);
        assert!(fd >= 0);
        std::fs::File::from_raw_fd(fd)
    };
    for (row, offset, length, advice) in fadvise_argument_rows() {
        assert_eq!(
            executor.execute(
                &SyscallRequest::new(
                    libc::SYS_fadvise64 as u64,
                    [guest_signalfd as u64, offset, length, advice, 0, 0],
                ),
                &memory,
            ),
            fadvise_native(native_signalfd.as_raw_fd() as u64, offset, length, advice),
            "guest signalfd, {row}"
        );
    }
}

/// Captured stdout and stderr are pipes to the guest, so `fadvise64` on them
/// is ESPIPE however the supervisor itself was started, including with its
/// own stdout closed or open `O_PATH`. Forwarding would answer for the
/// supervisor's own stdout, which succeeds when that is a regular file and
/// gives EBADF when there isn't one, so each backing runs in its own
/// exact-test child with both standard descriptors redirected to it. Output
/// received back through SCM_RIGHTS has lost its alias by then and answers
/// for the supervisor's file, as it does everywhere else today, so no case
/// here enshrines that host-dependent answer.
#[test]
fn fadvise64_captured_output_is_espipe_whatever_backs_the_supervisor() {
    fadvise_capture_case("regular");
}

#[test]
fn fadvise64_captured_output_pipe_backing() {
    fadvise_capture_case("pipe");
}

#[test]
fn fadvise64_captured_output_missing_backing() {
    fadvise_capture_case("missing");
}

#[test]
fn fadvise64_captured_output_opath_backing() {
    fadvise_capture_case("opath");
}

fn fadvise_capture_case(wanted: &str) {
    let test = match wanted {
        "pipe" => "executor::tests::fadvise64_captured_output_pipe_backing",
        "missing" => "executor::tests::fadvise64_captured_output_missing_backing",
        "opath" => "executor::tests::fadvise64_captured_output_opath_backing",
        _ => "executor::tests::fadvise64_captured_output_is_espipe_whatever_backs_the_supervisor",
    };
    let Ok(mode) = std::env::var("REVERIE_FADVISE_CAPTURE_CHILD") else {
        let mode = wanted;
        {
            let record = TestDir::new();
            let log = record.0.join("libtest.log");
            let output = std::process::Command::new("timeout")
                .args(["--kill-after=2s", "10s"])
                .arg(std::env::current_exe().unwrap())
                .args(["--exact", test, "--nocapture", "--logfile"])
                .arg(&log)
                .env("REVERIE_FADVISE_CAPTURE_CHILD", mode)
                .env("REVERIE_FADVISE_DIAGNOSTICS", record.0.join("diagnostics"))
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "mode={mode}, diagnostics={}: {output:?}",
                std::fs::read_to_string(record.0.join("diagnostics")).unwrap_or_default()
            );
            assert_eq!(
                std::fs::read_to_string(log).unwrap(),
                format!("ok {test}\n"),
                "mode={mode}"
            );
        }
        return;
    };
    // A panic while 1 and 2 are closed or O_PATH would otherwise say
    // nothing, so the child keeps a diagnostics file open from the start.
    if let Ok(path) = std::env::var("REVERIE_FADVISE_DIAGNOSTICS") {
        let diagnostics = std::fs::File::create(path).unwrap();
        std::panic::set_hook(Box::new(move |info| {
            use std::io::Write as _;
            let _ = writeln!(&diagnostics, "{info}");
        }));
    }
    let root = TestDir::new();
    let backing = root.0.join("captured-backing");
    std::fs::write(&backing, b"supervisor output").unwrap();
    let [pipe_reader, pipe_writer] = pipe_fionread_host_pipe();
    let endpoint = match mode.as_str() {
        "pipe" => pipe_writer,
        "opath" => {
            use std::os::unix::fs::OpenOptionsExt as _;
            std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_PATH)
                .open(&backing)
                .unwrap()
        }
        _ => std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&backing)
            .unwrap(),
    };
    let stdout_restore = RedirectedStandardFd::new(1, &endpoint);
    let stderr_restore = RedirectedStandardFd::new(2, &endpoint);
    // Everything that opens a host descriptor happens before the missing
    // case closes 1 and 2, or the next open would reuse one of them.
    let mut state = test_state(&root.0);
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut output = CapturedOutput::default();
    let alias = duplicate_fd(&mut state, 1, None, 0, false);
    let replacement = root.0.join("ordinary-replacement");
    std::fs::write(&replacement, b"ordinary").unwrap();
    let replacement_file = std::fs::File::open(&replacement).unwrap();
    // The control: natively, the supervisor's own stdout answers 0 for a
    // regular file and ESPIPE for a pipe. The guest must see neither.
    if mode == "missing" {
        // SAFETY: closing this child's own redirected standard descriptors;
        // the restore guards put the saved ones back at the end.
        unsafe {
            assert_eq!(libc::close(1), 0);
            assert_eq!(libc::close(2), 0);
        }
    }
    assert_eq!(
        fadvise_native(1, 0, 0, 0),
        match mode.as_str() {
            "pipe" => negative_errno(libc::ESPIPE),
            "missing" | "opath" => negative_errno(libc::EBADF),
            _ => 0,
        },
        "mode={mode}, native supervisor stdout"
    );
    // Only the implicit numbers are missing or O_PATH here. A duplicate is
    // a table entry, and duplicating an O_PATH supervisor stdout would make
    // an O_PATH entry rather than the modeled pipe.
    let captured: Vec<u64> = if alias >= 3 && matches!(mode.as_str(), "regular" | "pipe") {
        vec![1, 2, alias as u64]
    } else {
        vec![1, 2]
    };
    for fd in captured.iter().copied() {
        for (row, offset, length, advice) in fadvise_argument_rows() {
            assert_eq!(
                syscall_result_with_output(
                    &mut memory,
                    &mut state,
                    &mut output,
                    libc::SYS_fadvise64,
                    [fd, offset, length, advice, 0, 0],
                ),
                negative_errno(libc::ESPIPE),
                "mode={mode}, captured fd {fd}, {row}"
            );
        }
    }
    // A regular file the guest puts on a standard number is an ordinary
    // file again: capture decides by description, never by number.
    assert_eq!(close(&mut state, 1), 0);
    assert_eq!(
        insert_file_with_flags(&mut state, replacement_file, false, None),
        1
    );
    assert_eq!(
        syscall_result_with_output(
            &mut memory,
            &mut state,
            &mut output,
            libc::SYS_fadvise64,
            [1, 0, 0, 0, 0, 0],
        ),
        0,
        "mode={mode}, ordinary replacement on stdout"
    );
    assert_eq!(
        syscall_result_with_output(
            &mut memory,
            &mut state,
            &mut output,
            libc::SYS_fadvise64,
            [1, 0, 0, 99, 0, 0],
        ),
        negative_errno(libc::EINVAL),
        "mode={mode}, ordinary replacement with bad advice"
    );
    drop(stderr_restore);
    drop(stdout_restore);
    drop(pipe_reader);
}

/// A proc-fd O_PATH reopen is a table entry that keeps its captured alias,
/// and Linux's filtered lookup refuses it before the file type matters, so
/// it stays EBADF where implicit captured output is ESPIPE.
#[test]
fn fadvise64_opath_reopen_keeps_ebadf() {
    let root = TestDir::new();
    let mut state = test_state(&root.0);
    let mut memory = GuestMemory::new(0, PAGE_SIZE as usize).unwrap();
    let mut output = CapturedOutput::default();
    let backing = root.0.join("reopened");
    std::fs::write(&backing, b"output").unwrap();
    let file = {
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH)
            .open(&backing)
            .unwrap()
    };
    let reopened = insert_file_with_flags(&mut state, file, false, Some(OutputAlias::Stdout));
    assert!(reopened >= 3, "O_PATH reopen: {reopened}");
    for (row, offset, length, advice) in fadvise_argument_rows() {
        assert_eq!(
            syscall_result_with_output(
                &mut memory,
                &mut state,
                &mut output,
                libc::SYS_fadvise64,
                [reopened as u64, offset, length, advice, 0, 0],
            ),
            negative_errno(libc::EBADF),
            "O_PATH reopen, {row}"
        );
    }
}
