/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The exec window and seccomp filter installs. Each body runs in a forked
//! child left as a launcher leaves a new image ([`in_answer_window`]), with an
//! answer page (page 1 of the image's bootstrap) mapped right after the gate
//! page: undeclared (all zero), declared ([`declared_answer_page`]), or
//! declared with one errno outside 1..=4095 ([`declared_page_with_errno`]),
//! which the window does not read as declared. The page's offsets and
//! errnos, and every expected value, are literals here, independent of the
//! runtime's own definitions. Filter counts are relative to the count read
//! right after the harness's own install.
//!
//! Exit codes of a child: 0 every check passed; 33-36 a forwarding check
//! (`window_forwards_seccomp_queries`, `window_forwards_another_prctl_option`);
//! 40-81 the call named by its body; 89 the filter count changed; 90-96 the
//! harness.

use core::sync::atomic::AtomicU64;
use core::sync::atomic::Ordering;

use super::ALLOW_EVERYTHING;
use super::window_exit;
use super::window_forwards_another_prctl_option;
use super::window_forwards_seccomp_queries;
use crate::seccomp::SeccompFilter;
use crate::seccomp::TrustedGate;
use crate::trap::FIXED_GATE_BASE;
use crate::trap::FIXED_GATE_BYTES;
use crate::trap::FIXED_SIGNAL_RESTORER_RETURN_IP;
use crate::trap::raw_syscall6;

// Seccomp filter flags (include/uapi/linux/seccomp.h).
const FLAG_TSYNC: u64 = 1;
const FLAG_NEW_LISTENER: u64 = 1 << 3;
const FLAG_WAIT_KILLABLE_RECV: u64 = 1 << 5;
/// A flag Linux does not know.
const FLAG_UNKNOWN: u64 = 1 << 6;
// Classic BPF and seccomp words (linux/filter.h, linux/seccomp.h).
const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_RET_K: u16 = 0x06;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

/// The exit status of a child whose filter count is not the one it expects.
const COUNT_CHANGED: i64 = 89;

/// The child's filter count right after the harness's own install.
static BASE_COUNT: AtomicU64 = AtomicU64::new(u64::MAX);

/// A declared answer page (mode 1), written at the page's literal offsets:
/// admitted flags TSYNC (1) at 68; errnos 22 (EINVAL) for other flags at 72,
/// 14 (EFAULT) for a NULL program at 74, 95 (EOPNOTSUPP) for any other
/// seccomp install at 76 and 38 (ENOSYS) for prctl at 78; every other byte
/// zero.
fn declared_answer_page() -> [u8; 4096] {
    let mut page = [0_u8; 4096];
    page[64] = 1;
    page[68..72].copy_from_slice(&1_u32.to_le_bytes());
    page[72..74].copy_from_slice(&22_u16.to_le_bytes());
    page[74..76].copy_from_slice(&14_u16.to_le_bytes());
    page[76..78].copy_from_slice(&95_u16.to_le_bytes());
    page[78..80].copy_from_slice(&38_u16.to_le_bytes());
    crate::bootstrap::stamp_answer_pass_action(&mut page);
    page
}

/// The declared answer page with `errno` written at `offset`, one of its four
/// errnos (72, 74, 76, 78): with an errno outside 1..=4095 the window does not
/// read the page as declared.
fn declared_page_with_errno(offset: usize, errno: u16) -> [u8; 4096] {
    let mut page = declared_answer_page();
    page[offset..offset + 2].copy_from_slice(&errno.to_le_bytes());
    page
}

/// This process's `Seccomp_filters` count, read without allocating (the
/// child of a forked test thread must not allocate): a line scan of
/// /proc/self/status with a digit parser on the stack.
fn filter_count() -> Option<u64> {
    // SAFETY: raw reads of this process's status through the published gate.
    unsafe {
        crate::guest::support::scan_proc_lines(c"/proc/self/status", |line| {
            let digits = line.strip_prefix(b"Seccomp_filters:")?;
            let mut count = None::<u64>;
            for byte in digits.iter().copied() {
                match byte {
                    b' ' | b'\t' if count.is_none() => {}
                    b'0'..=b'9' => {
                        let digit = u64::from(byte - b'0');
                        count = Some(count.unwrap_or(0).checked_mul(10)?.checked_add(digit)?);
                    }
                    _ => break,
                }
            }
            count
        })
    }
}

/// Whether the filter count is the base count plus `added`.
fn count_is(added: u64) -> bool {
    filter_count() == BASE_COUNT.load(Ordering::Relaxed).checked_add(added)
}

/// One call through libc's own syscall site, outside the gates, so it traps
/// and the window forwards or answers it; every argument is a full 64-bit
/// word. Its libc result.
fn call(number: libc::c_long, args: [u64; 6]) -> libc::c_long {
    unsafe { libc::syscall(number, args[0], args[1], args[2], args[3], args[4], args[5]) }
}

/// Ends the child with `code` unless the call's libc result is -1 with
/// `errno`, and with [`COUNT_CHANGED`] unless the filter count is unchanged.
fn expect_errno(result: libc::c_long, errno: i32, code: i64) {
    if result != -1 || unsafe { *libc::__errno_location() } != errno {
        window_exit(code);
    }
    if !count_is(0) {
        window_exit(COUNT_CHANGED);
    }
}

/// Ends the child with `code` unless the call returned 0 and the filter count
/// is the base count plus `added`.
fn expect_installed(result: libc::c_long, added: u64, code: i64) {
    if result != 0 || !count_is(added) {
        window_exit(code);
    }
}

/// `program` as the `struct sock_fprog` a filter install names.
fn fprog(program: &mut [libc::sock_filter]) -> libc::sock_fprog {
    libc::sock_fprog {
        len: program.len() as u16,
        filter: program.as_mut_ptr(),
    }
}

/// The address of `value`, as a syscall argument.
fn address<T>(value: &T) -> u64 {
    (value as *const T) as u64
}

/// Runs `body` in a forked child left as a launcher leaves a new image in the
/// exec window: the gate page published, `page` mapped read-only right after
/// it as the bootstrap's page 1, SIGSYS unblocked, the window action for
/// SIGSYS, then `older` installed if given (`PR_SET_NO_NEW_PRIVS`, then the
/// filter; nothing traps yet), then the lineage filter over the fixed gates and
/// restorer, so `older` is the older filter. The child's base filter count is
/// read after that, and the child exits 0 when `body` returns. Returns the
/// child's wait status. Both filters and the page are made before the fork,
/// so the child allocates nothing.
fn in_answer_window(page: &[u8; 4096], older: Option<&[libc::sock_filter]>, body: fn()) -> i32 {
    let mut filter = SeccompFilter::for_trusted_gates_with_signal_return(
        TrustedGate {
            syscall_ip: FIXED_GATE_BASE + 0x80,
            return_ip: FIXED_GATE_BASE + 0x82,
        },
        TrustedGate {
            syscall_ip: FIXED_GATE_BASE + 0x200,
            return_ip: FIXED_GATE_BASE + 0x202,
        },
        Some(FIXED_SIGNAL_RESTORER_RETURN_IP),
    )
    .unwrap();
    let older = older.map(|program| libc::sock_fprog {
        len: program.len() as u16,
        filter: program.as_ptr().cast_mut(),
    });
    let child = unsafe { libc::fork() };
    assert!(child >= 0);
    if child == 0 {
        unsafe {
            // The deliberate SIGSYS deaths must not invoke a core-dump helper.
            libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
            if super::super::prepare().is_err() {
                libc::_exit(90);
            }
            let answer = FIXED_GATE_BASE + FIXED_GATE_BYTES;
            let mapped = raw_syscall6(
                libc::SYS_mmap,
                [
                    answer,
                    FIXED_GATE_BYTES,
                    (libc::PROT_READ | libc::PROT_WRITE) as u64,
                    (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE) as u64,
                    u64::MAX,
                    0,
                ],
            );
            if mapped != answer as i64 {
                libc::_exit(94);
            }
            for (offset, byte) in page.iter().enumerate() {
                core::ptr::write_volatile((answer as *mut u8).add(offset), *byte);
            }
            if raw_syscall6(
                libc::SYS_mprotect,
                [answer, FIXED_GATE_BYTES, libc::PROT_READ as u64, 0, 0, 0],
            ) != 0
            {
                libc::_exit(94);
            }
            let unblock: u64 = 1 << (libc::SIGSYS - 1);
            if raw_syscall6(
                libc::SYS_rt_sigprocmask,
                [
                    libc::SIG_UNBLOCK as u64,
                    (&raw const unblock) as u64,
                    0,
                    8,
                    0,
                    0,
                ],
            ) != 0
            {
                libc::_exit(91);
            }
            let pass = crate::trap::window_pass_sigaction();
            if raw_syscall6(
                libc::SYS_rt_sigaction,
                [libc::SIGSYS as u64, (&raw const pass) as u64, 0, 8, 0, 0],
            ) != 0
            {
                libc::_exit(92);
            }
            if let Some(older) = &older {
                let no_new_privs = [libc::PR_SET_NO_NEW_PRIVS as u64, 1, 0, 0, 0, 0];
                let install = [
                    u64::from(libc::SECCOMP_SET_MODE_FILTER),
                    0,
                    address(older),
                    0,
                    0,
                    0,
                ];
                if raw_syscall6(libc::SYS_prctl, no_new_privs) != 0
                    || raw_syscall6(libc::SYS_seccomp, install) != 0
                {
                    libc::_exit(95);
                }
            }
            if filter.install().is_err() {
                libc::_exit(93);
            }
            match filter_count() {
                Some(count) => BASE_COUNT.store(count, Ordering::Relaxed),
                None => libc::_exit(96),
            }
        }
        body();
        window_exit(0);
    }
    let mut status = 0;
    assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
    status
}

/// seccomp(SECCOMP_SET_MODE_STRICT, 0, a program): Linux refuses STRICT with
/// a pointer.
fn strict_op_with_a_program() {
    let mut program = [ALLOW_EVERYTHING];
    let allow = fprog(&mut program);
    let result = call(libc::SYS_seccomp, [0, 0, address(&allow), 0, 0, 0]);
    expect_errno(result, libc::EINVAL, 40);
}

/// prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT, a program): Linux refuses STRICT
/// in FILTER mode (it ignores the pointer).
fn prctl_strict_with_a_program() {
    let mut program = [ALLOW_EVERYTHING];
    let allow = fprog(&mut program);
    let result = call(libc::SYS_prctl, [22, 1, address(&allow), 0, 0, 0]);
    expect_errno(result, libc::EINVAL, 41);
}

/// prctl(PR_SET_SECCOMP, 7): a mode Linux does not know.
fn prctl_unknown_mode() {
    expect_errno(call(libc::SYS_prctl, [22, 7, 0, 0, 0, 0]), libc::EINVAL, 42);
}

/// seccomp(SECCOMP_SET_MODE_STRICT, 0, NULL): Linux refuses STRICT in FILTER
/// mode.
fn strict_op_in_filter_mode() {
    expect_errno(
        call(libc::SYS_seccomp, [0, 0, 0, 0, 0, 0]),
        libc::EINVAL,
        43,
    );
}

/// prctl(PR_SET_SECCOMP, (1 << 32) | 2, a program): Linux reads the mode
/// over the full unsigned long, so this is no mode it knows.
fn prctl_mode_with_a_high_word() {
    let mut program = [ALLOW_EVERYTHING];
    let allow = fprog(&mut program);
    let mode = (1_u64 << 32) | 2;
    let result = call(libc::SYS_prctl, [22, mode, address(&allow), 0, 0, 0]);
    expect_errno(result, libc::EINVAL, 44);
}

/// seccomp(SECCOMP_SET_MODE_FILTER, a flag Linux does not know, a program).
fn filter_with_an_unknown_flag() {
    let mut program = [ALLOW_EVERYTHING];
    let allow = fprog(&mut program);
    let result = call(
        libc::SYS_seccomp,
        [1, FLAG_UNKNOWN, address(&allow), 0, 0, 0],
    );
    expect_errno(result, libc::EINVAL, 45);
}

/// seccomp(SECCOMP_SET_MODE_FILTER, TSYNC | NEW_LISTENER, a program): Linux
/// refuses the pair without TSYNC_ESRCH.
fn filter_with_tsync_and_a_listener() {
    let mut program = [ALLOW_EVERYTHING];
    let allow = fprog(&mut program);
    let flags = FLAG_TSYNC | FLAG_NEW_LISTENER;
    let result = call(libc::SYS_seccomp, [1, flags, address(&allow), 0, 0, 0]);
    expect_errno(result, libc::EINVAL, 46);
}

/// seccomp(SECCOMP_SET_MODE_FILTER, WAIT_KILLABLE_RECV, a program): Linux
/// refuses it without NEW_LISTENER.
fn filter_waiting_killable_without_a_listener() {
    let mut program = [ALLOW_EVERYTHING];
    let allow = fprog(&mut program);
    let flags = FLAG_WAIT_KILLABLE_RECV;
    let result = call(libc::SYS_seccomp, [1, flags, address(&allow), 0, 0, 0]);
    expect_errno(result, libc::EINVAL, 47);
}

/// The calls Linux refuses with EINVAL without installing anything, each in
/// its own child.
const EINVAL_CALLS: [(&str, fn()); 8] = [
    ("seccomp STRICT with a program", strict_op_with_a_program),
    ("prctl STRICT with a program", prctl_strict_with_a_program),
    ("prctl mode 7", prctl_unknown_mode),
    ("seccomp STRICT in FILTER mode", strict_op_in_filter_mode),
    ("prctl mode with a high word", prctl_mode_with_a_high_word),
    (
        "seccomp FILTER with an unknown flag",
        filter_with_an_unknown_flag,
    ),
    (
        "seccomp FILTER with TSYNC and NEW_LISTENER",
        filter_with_tsync_and_a_listener,
    ),
    (
        "seccomp FILTER with WAIT_KILLABLE_RECV alone",
        filter_waiting_killable_without_a_listener,
    ),
];

/// Under the declared answer page, every would-be install gets the declared
/// errno, in the page's order, and nothing is installed.
fn declared_page_answers() {
    let mut program = [ALLOW_EVERYTHING];
    let allow = fprog(&mut program);
    let allow = address(&allow);
    let high_op = (1_u64 << 32) | 1;
    let high_option = (1_u64 << 32) | 22;
    for (number, args, errno, code) in [
        (
            libc::SYS_seccomp,
            [1, 0, allow, 0, 0, 0],
            libc::EOPNOTSUPP,
            50,
        ),
        (
            libc::SYS_seccomp,
            [high_op, 0, allow, 0, 0, 0],
            libc::EOPNOTSUPP,
            51,
        ),
        (
            libc::SYS_seccomp,
            [1, FLAG_TSYNC, allow, 0, 0, 0],
            libc::EOPNOTSUPP,
            52,
        ),
        (
            libc::SYS_seccomp,
            [1, FLAG_NEW_LISTENER, allow, 0, 0, 0],
            libc::EINVAL,
            53,
        ),
        (libc::SYS_seccomp, [1, 0, 0, 0, 0, 0], libc::EFAULT, 54),
        (
            libc::SYS_seccomp,
            [1, 0, 0x10, 0, 0, 0],
            libc::EOPNOTSUPP,
            55,
        ),
        (libc::SYS_prctl, [22, 2, 0, 0, 0, 0], libc::ENOSYS, 56),
        (
            libc::SYS_prctl,
            [high_option, 2, 0, 0, 0, 0],
            libc::ENOSYS,
            57,
        ),
    ] {
        expect_errno(call(number, args), errno, code);
    }
}

/// Under an answer page the window does not read as declared, Linux answers
/// each call: the program's length, an invalid instruction and an unreadable
/// `struct sock_fprog` with its errno; a valid program through seccomp and
/// through prctl it installs.
fn linux_answers_each_call() {
    let mut program = [ALLOW_EVERYTHING];
    let empty = libc::sock_fprog {
        len: 0,
        filter: program.as_mut_ptr(),
    };
    let result = call(libc::SYS_seccomp, [1, 0, address(&empty), 0, 0, 0]);
    expect_errno(result, libc::EINVAL, 60);
    let too_long = libc::sock_fprog {
        len: 4097,
        filter: program.as_mut_ptr(),
    };
    let result = call(libc::SYS_seccomp, [1, 0, address(&too_long), 0, 0, 0]);
    expect_errno(result, libc::EINVAL, 61);
    let mut invalid = [libc::sock_filter {
        code: 0xffff,
        jt: 0,
        jf: 0,
        k: 0,
    }];
    let invalid = fprog(&mut invalid);
    let result = call(libc::SYS_seccomp, [1, 0, address(&invalid), 0, 0, 0]);
    expect_errno(result, libc::EINVAL, 62);
    // Two pages, the second one unreadable: a `struct sock_fprog` that starts
    // there, and one that ends there.
    let pages = unsafe {
        raw_syscall6(
            libc::SYS_mmap,
            [
                0,
                2 * 4096,
                (libc::PROT_READ | libc::PROT_WRITE) as u64,
                (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64,
                u64::MAX,
                0,
            ],
        )
    };
    let unreadable = (pages as u64).wrapping_add(4096);
    if pages <= 0
        || unsafe { raw_syscall6(libc::SYS_mprotect, [unreadable, 4096, 0, 0, 0, 0]) } != 0
    {
        window_exit(67);
    }
    let result = call(libc::SYS_seccomp, [1, 0, unreadable, 0, 0, 0]);
    expect_errno(result, libc::EFAULT, 63);
    // Its length (a u16) is readable; its program pointer is not.
    let straddling = unreadable - 8;
    unsafe { core::ptr::write_volatile(straddling as *mut u16, 1) };
    let result = call(libc::SYS_seccomp, [1, 0, straddling, 0, 0, 0]);
    expect_errno(result, libc::EFAULT, 64);
    let allow = fprog(&mut program);
    let result = call(libc::SYS_seccomp, [1, 0, address(&allow), 0, 0, 0]);
    expect_installed(result, 1, 65);
    let result = call(libc::SYS_prctl, [22, 2, address(&allow), 0, 0, 0]);
    expect_installed(result, 2, 66);
}

/// An older filter that does not read the instruction pointer: ERRNO|EPERM for
/// seccomp with flags (the low word of args[1]) 0 and for prctl with option
/// (the low word of args[0]) PR_SET_SECCOMP; everything else is allowed, the
/// harness's own install (flags TSYNC) and PR_SET_NO_NEW_PRIVS included.
const OLDER_EPERM: [libc::sock_filter; 10] = [
    libc::sock_filter {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: 0,
    },
    libc::sock_filter {
        code: BPF_JMP_JEQ_K,
        jt: 0,
        jf: 3,
        k: libc::SYS_seccomp as u32,
    },
    libc::sock_filter {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: 24,
    },
    libc::sock_filter {
        code: BPF_JMP_JEQ_K,
        jt: 0,
        jf: 5,
        k: 0,
    },
    libc::sock_filter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO | libc::EPERM as u32,
    },
    libc::sock_filter {
        code: BPF_JMP_JEQ_K,
        jt: 0,
        jf: 3,
        k: libc::SYS_prctl as u32,
    },
    libc::sock_filter {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: 16,
    },
    libc::sock_filter {
        code: BPF_JMP_JEQ_K,
        jt: 0,
        jf: 1,
        k: libc::PR_SET_SECCOMP as u32,
    },
    libc::sock_filter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO | libc::EPERM as u32,
    },
    libc::sock_filter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    },
];

/// Under an older filter's ERRNO|EPERM for both install calls, each install
/// gets EPERM: the window's forward (undeclared) and its decoy (declared) meet
/// that filter at the native gate.
fn decoy_keeps_an_older_filters_errno() {
    let mut program = [ALLOW_EVERYTHING];
    let allow = fprog(&mut program);
    let result = call(libc::SYS_seccomp, [1, 0, address(&allow), 0, 0, 0]);
    expect_errno(result, libc::EPERM, 70);
    let result = call(libc::SYS_prctl, [22, 2, address(&allow), 0, 0, 0]);
    expect_errno(result, libc::EPERM, 71);
}

/// Under the declared answer page, prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT)
/// gets Linux's EINVAL and leaves the task in FILTER mode.
fn strict_decoy_keeps_filter_mode() {
    let mut program = [ALLOW_EVERYTHING];
    let allow = fprog(&mut program);
    let result = call(libc::SYS_prctl, [22, 1, address(&allow), 0, 0, 0]);
    expect_errno(result, libc::EINVAL, 80);
    if call(libc::SYS_prctl, [21, 0, 0, 0, 0, 0]) != 2 {
        window_exit(81);
    }
    if !count_is(0) {
        window_exit(COUNT_CHANGED);
    }
}

/// Asserts that every child exited 0, naming each case in one message.
fn assert_every_child_exited_zero(outcomes: &[(&str, &str, i32)]) {
    for &(page, name, status) in outcomes {
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "{page} answer page, {name}: status {status:#x}; every case: {outcomes:x?}"
        );
    }
}

/// The calls Linux refuses without installing anything get Linux's EINVAL
/// under an undeclared and a declared answer page, leave the filter count
/// unchanged, and the image continues; seccomp's queries and another prctl
/// option are still forwarded with their answers.
#[test]
fn window_filter_calls_linux_refuses_get_einval_and_continue() {
    let undeclared = [0_u8; 4096];
    let declared = declared_answer_page();
    let forwarded: [(&str, fn()); 2] = [
        ("seccomp queries", window_forwards_seccomp_queries),
        ("another prctl option", window_forwards_another_prctl_option),
    ];
    let mut outcomes = Vec::new();
    for (page_name, page) in [("undeclared", &undeclared), ("declared", &declared)] {
        for (name, body) in forwarded.into_iter().chain(EINVAL_CALLS) {
            outcomes.push((page_name, name, in_answer_window(page, None, body)));
        }
    }
    assert_every_child_exited_zero(&outcomes);
}

/// A declared answer page answers each would-be install: EOPNOTSUPP for a
/// program (with the operation's high word and with an admitted flag too),
/// EINVAL for a flag it does not admit, EFAULT for a NULL program,
/// EOPNOTSUPP for another pointer, ENOSYS for prctl (with the option's high
/// word too); nothing is installed and the image continues.
#[test]
fn window_filter_declared_page_answers_would_installs() {
    let status = in_answer_window(&declared_answer_page(), None, declared_page_answers);
    assert_every_child_exited_zero(&[("declared", "every would-be install", status)]);
}

/// An undeclared answer page lets Linux answer, and so does a declared one
/// with an errno outside 1..=4095 (0 for other flags, 4096 for prctl), which
/// the window does not read as declared: EINVAL for a program of length 0
/// and of length 4097 and for an invalid instruction, EFAULT for a
/// `struct sock_fprog` in an unreadable page and for one that ends in one,
/// and an install with the filter count one higher, through seccomp and
/// through prctl; the image continues.
#[test]
fn window_filter_undeclared_page_lets_linux_answer() {
    let pages = [
        ("undeclared", [0_u8; 4096]),
        ("declared, errno 0", declared_page_with_errno(72, 0)),
        ("declared, errno 4096", declared_page_with_errno(78, 4096)),
    ];
    let mut outcomes = Vec::new();
    for (page_name, page) in &pages {
        let status = in_answer_window(page, None, linux_answers_each_call);
        outcomes.push((*page_name, "Linux's answers", status));
    }
    assert_every_child_exited_zero(&outcomes);
}

/// An older filter's ERRNO|EPERM for both install calls holds under an
/// undeclared answer page (the forward) and a declared one (the decoy): each
/// install gets EPERM, the filter count is unchanged, the image continues.
#[test]
fn window_filter_decoy_keeps_an_older_filters_errno() {
    let undeclared = [0_u8; 4096];
    let declared = declared_answer_page();
    let mut outcomes = Vec::new();
    for (page_name, page) in [("undeclared", &undeclared), ("declared", &declared)] {
        let status = in_answer_window(page, Some(&OLDER_EPERM), decoy_keeps_an_older_filters_errno);
        outcomes.push((page_name, "an older filter's EPERM", status));
    }
    assert_every_child_exited_zero(&outcomes);
}

/// prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT) under a declared answer page,
/// whose decoy is the real call: EINVAL, the task stays in FILTER mode
/// (PR_GET_SECCOMP answers 2), the filter count is unchanged, and the image
/// continues.
#[test]
fn window_filter_strict_decoy_keeps_filter_mode() {
    let status = in_answer_window(
        &declared_answer_page(),
        None,
        strict_decoy_keeps_filter_mode,
    );
    assert_every_child_exited_zero(&[("declared", "prctl STRICT", status)]);
}

/// An older filter that errnos mprotect wherever it runs, the native gate
/// included, so adoption's read-only step is the one call that can't succeed.
#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
const OLDER_MPROTECT_EPERM: [libc::sock_filter; 4] = [
    libc::sock_filter {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: 0,
    },
    libc::sock_filter {
        code: BPF_JMP_JEQ_K,
        jt: 0,
        jf: 1,
        k: libc::SYS_mprotect as u32,
    },
    libc::sock_filter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO | libc::EPERM as u32,
    },
    libc::sock_filter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    },
];

#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
fn adoption_cannot_protect_its_page() {
    // Not the page that is mapped there, which adoption doesn't compare before
    // it has made it read-only.
    let page = [0; crate::bootstrap::SUCCESSOR_ANSWER_PAGE_BYTES];
    // SAFETY: the forked child is the installing thread of its own image,
    // with the gate and answer pages published by the harness.
    match unsafe { super::super::adopt_successor_answer_page(&page) } {
        Err(error) if error.to_string().contains("could not be made read-only") => {}
        _ => window_exit(41),
    }
}

/// Adoption refuses by name when it can't make the answer page read-only, which
/// it does first: what it compared could change after that otherwise.
#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
#[test]
fn adoption_refuses_a_page_it_cannot_make_read_only() {
    let status = in_answer_window(
        &declared_answer_page(),
        Some(&OLDER_MPROTECT_EPERM),
        adoption_cannot_protect_its_page,
    );
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "status {status:#x}"
    );
}

/// Maps a file with `bytes` in it over the answer page, private, and returns the
/// file, which stays writable.
#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
fn map_answer_file(bytes: &[u8]) -> u64 {
    let name = c"answers".as_ptr() as u64;
    let answer = FIXED_GATE_BASE + FIXED_GATE_BYTES;
    let flags = (libc::MAP_PRIVATE | libc::MAP_FIXED) as u64;
    // SAFETY: live operands. The new mapping replaces the harness's page, which
    // no Rust reference points to.
    unsafe {
        let file = raw_syscall6(libc::SYS_memfd_create, [name, 0, 0, 0, 0, 0]) as u64;
        let source = bytes.as_ptr() as u64;
        let length = bytes.len() as u64;
        if raw_syscall6(libc::SYS_write, [file, source, length, 0, 0, 0]) != length as i64 {
            window_exit(42);
        }
        let map = [
            answer,
            FIXED_GATE_BYTES,
            libc::PROT_READ as u64,
            flags,
            file,
            0,
        ];
        if raw_syscall6(libc::SYS_mmap, map) != answer as i64 {
            window_exit(43);
        }
        file
    }
}

#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
fn adoption_takes_its_page_from_a_writable_file() {
    let page = declared_answer_page();
    let file = map_answer_file(&page);
    // SAFETY: the forked child is the installing thread of its own image, with
    // the gate and answer pages mapped.
    if unsafe { super::super::adopt_successor_answer_page(&page) }.is_err() {
        window_exit(44);
    }
    // What is written to the file now would show in a page that is still the
    // file's.
    let other = [0x5a_u8; 4096];
    let write = [file, other.as_ptr() as u64, 4096, 0, 0, 0];
    // SAFETY: live operands.
    if unsafe { raw_syscall6(libc::SYS_pwrite64, write) } != 4096 {
        window_exit(45);
    }
    let mut now = [0; 4096];
    let read = crate::r#unsafe::read_own_memory(FIXED_GATE_BASE + FIXED_GATE_BYTES, &mut now);
    if read != now.len() || now != page {
        window_exit(46);
    }
}

#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
fn adoption_finds_no_page_past_the_end_of_a_file() {
    map_answer_file(&[]);
    // SAFETY: as in the case before.
    match unsafe { super::super::adopt_successor_answer_page(&declared_answer_page()) } {
        Err(error) if error.to_string().contains("not mapped readable") => {}
        _ => window_exit(47),
    }
}

/// The adopted answer page doesn't change with the file that it was mapped
/// from, and a mapping without a page behind it is refused, not touched.
#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
#[test]
fn an_adopted_page_is_this_process_s_own() {
    for body in [
        adoption_takes_its_page_from_a_writable_file,
        adoption_finds_no_page_past_the_end_of_a_file,
    ] {
        let status = in_answer_window(&declared_answer_page(), None, body);
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "status {status:#x}"
        );
    }
}

/// Where no filter traps the probe of the run's filter, Linux blocks SIGSYS. The
/// probe says so and unblocks it again, so that the calls that end the image by
/// name can still trap.
#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
#[test]
fn a_probe_that_linux_carries_out_leaves_sigsys_unblocked() {
    // SAFETY: the child makes only raw calls and ends at once; the parent waits
    // for its own child.
    let status = unsafe {
        let child = libc::fork();
        assert!(child >= 0);
        if child == 0 {
            libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
            if super::super::prepare().is_err() {
                libc::_exit(90);
            }
            if crate::r#unsafe::probe_run_filter() != Err("Linux carried it out") {
                libc::_exit(91);
            }
            let mut mask = !0_u64;
            let read = libc::syscall(libc::SYS_rt_sigprocmask, 0, 0, &raw mut mask, 8);
            let blocked = read != 0 || mask & (1 << (libc::SIGSYS - 1)) != 0;
            libc::_exit(if blocked { 92 } else { 0 });
        }
        let mut status = 0;
        assert_eq!(libc::waitpid(child, &mut status, 0), child);
        status
    };
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "status {status:#x}"
    );
}

/// A newer filter that traps getppid but allows the native gate's address,
/// so only the run's trap tag can tell its trap from the lineage filter's.
/// Without the tag check the window would forward the call through the gate
/// and it would succeed.
fn foreign_filter_traps_getppid() {
    const TRAP: u32 = 0x0003_0000; // SECCOMP_RET_TRAP, no data.
    let mut program = [
        libc::sock_filter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: 0,
        },
        libc::sock_filter {
            code: BPF_JMP_JEQ_K,
            jt: 0,
            jf: 3,
            k: libc::SYS_getppid as u32,
        },
        // seccomp_data.instruction_pointer, low word: the address after the
        // native gate's syscall instruction.
        libc::sock_filter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: 8,
        },
        libc::sock_filter {
            code: BPF_JMP_JEQ_K,
            jt: 1,
            jf: 0,
            k: 0x82,
        },
        libc::sock_filter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: TRAP,
        },
        libc::sock_filter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        },
    ];
    let fprog = fprog(&mut program);
    if call(libc::SYS_seccomp, [1, 0, address(&fprog), 0, 0, 0]) != 0 {
        window_exit(42);
    }
    unsafe { libc::syscall(libc::SYS_getppid) };
    window_exit(43);
}

#[test]
fn the_window_ends_on_a_foreign_trap_that_allows_the_gate() {
    let mut undeclared = [0_u8; 4096];
    crate::bootstrap::stamp_answer_pass_action(&mut undeclared);
    let status = in_answer_window(&undeclared, None, foreign_filter_traps_getppid);
    assert!(
        libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGSYS,
        "status {status:#x}"
    );
}

/// A forwarded read that blocks dies by SIGALRM, as it would on Linux,
/// because the pass action blocks only SIGSYS.
fn window_read_sticks() {
    let mut fds = [0; 2];
    unsafe {
        libc::pipe(fds.as_mut_ptr());
        libc::alarm(1);
        let mut byte = 0_u8;
        libc::syscall(libc::SYS_read, fds[0], &raw mut byte, 1);
    }
    window_exit(44);
}

#[test]
fn a_blocking_forwarded_call_still_dies_by_sigalrm() {
    let mut undeclared = [0_u8; 4096];
    crate::bootstrap::stamp_answer_pass_action(&mut undeclared);
    let status = in_answer_window(&undeclared, None, window_read_sticks);
    assert!(
        libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGALRM,
        "status {status:#x}"
    );
}
