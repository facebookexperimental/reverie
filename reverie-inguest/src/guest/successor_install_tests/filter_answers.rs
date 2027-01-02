/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! A successor image's seccomp filter installs and its answer page (page 1 of
//! its bootstrap), before and after its runtime adopts the image, with the
//! successor fixture of the parent module. The answer page's offsets and
//! errnos, and every expected value, are literals here. Witness bytes on fd 0,
//! beside the parent's (N, I, E): P the image's own install got the expected
//! answer before installation, K the guest's signal to itself got its
//! filter's errno after it. Exit codes: 61, 62, 63 an install's answer, 65
//! the signal's answer, 90 an installation error, 93-97 the fixture, 127 an
//! image that ended itself before its caller got control back.

use super::*;

/// `SECCOMP_RET_ERRNO` (linux/seccomp.h).
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;

const DECLARED_BEFORE: &str = "successor_filter_declared_install_before_adoption_is_answered";
const UNDECLARED: &str = "successor_filter_undeclared_install_ends_at_adoption_by_name";
const DECLARED_AFTER: &str = "successor_filter_declared_install_after_adoption_is_answered";
const GUEST_FILTER: &str = "successor_filter_guest_filter_errno_holds_after_exec";
/// What an image that couldn't adopt says on standard error, before its reason.
const ADOPTION_FAILED: &str = "couldn't adopt the syscall gates its launcher mapped, so the \
                               process ends: ";
const BAD_PAGE: &str = "successor_filter_adoption_refuses_a_bad_answer_page_by_name";

/// The name libtest gives this module's test `name`.
fn libtest_name(name: &str) -> String {
    let module = module_path!();
    let module = module.split_once("::").map_or(module, |(_, inner)| inner);
    format!("{module}::{name}")
}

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

/// A filter that reads the instruction pointer: socket called away from the
/// native gate's return address (`FIXED_GATE_BASE + 0x82`) and the guest
/// gate's (`+ 0x202`) gets ERRNO|EACCES; everything else is allowed.
fn socket_away_from_the_gates() -> [libc::sock_filter; 9] {
    let socket = libc::SYS_socket as u32;
    let high = (FIXED_GATE_BASE >> 32) as u32;
    let native = (FIXED_GATE_BASE + 0x82) as u32;
    let guest = (FIXED_GATE_BASE + 0x202) as u32;
    [
        sock_filter(BPF_LD_W_ABS, 0, 0, 0),
        sock_filter(BPF_JMP_JEQ_K, 0, 6, socket),
        sock_filter(BPF_LD_W_ABS, 0, 0, 12),
        sock_filter(BPF_JMP_JEQ_K, 0, 3, high),
        sock_filter(BPF_LD_W_ABS, 0, 0, 8),
        sock_filter(BPF_JMP_JEQ_K, 2, 0, native),
        sock_filter(BPF_JMP_JEQ_K, 1, 0, guest),
        sock_filter(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO | libc::EACCES as u32),
        sock_filter(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW),
    ]
}

/// seccomp(SECCOMP_SET_MODE_FILTER, 0, `program`) through libc, as the image's
/// own call outside the gates: its libc result, and errno right after it.
fn install_filter(program: &mut [libc::sock_filter]) -> (libc::c_long, i32) {
    install_filter_with(program, 0)
}

/// [`install_filter`] with seccomp's `flags` argument in place of 0.
fn install_filter_with(program: &mut [libc::sock_filter], flags: u64) -> (libc::c_long, i32) {
    let fprog = libc::sock_fprog {
        len: program.len() as u16,
        filter: program.as_mut_ptr(),
    };
    let fprog = (&raw const fprog) as u64;
    let mode = u64::from(libc::SECCOMP_SET_MODE_FILTER);
    // SAFETY: a live program; unused arguments are zero.
    let result =
        unsafe { libc::syscall(libc::SYS_seccomp, mode, flags, fprog, 0_u64, 0_u64, 0_u64) };
    // SAFETY: this thread's errno.
    (result, unsafe { *libc::__errno_location() })
}

/// An anonymous all-zero page, read-only, where a launcher maps the
/// bootstrap's page 1 (right after the gate page). Exits 97 if it is not
/// mapped there.
fn map_zero_page() {
    let address = (FIXED_GATE_BASE + FIXED_GATE_BYTES) as *mut libc::c_void;
    let bytes = FIXED_GATE_BYTES as usize;
    let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE;
    // SAFETY: a new anonymous mapping at an address nothing else uses.
    let mapped = unsafe { libc::mmap(address, bytes, libc::PROT_READ, flags, -1, 0) };
    if mapped != address {
        exit(97);
    }
}

/// `page`, shared with whoever else maps its file, where a launcher maps the
/// bootstrap's page 1. Exits 97 if it is not mapped there.
fn map_shared_page(page: &[u8; 4096]) {
    let address = (FIXED_GATE_BASE + FIXED_GATE_BYTES) as *mut libc::c_void;
    let flags = libc::MAP_SHARED | libc::MAP_FIXED_NOREPLACE;
    // SAFETY: a live name and page, and a new mapping at an address nothing else
    // uses.
    let mapped = unsafe {
        let file = libc::memfd_create(c"shared".as_ptr(), 0);
        if libc::write(file, page.as_ptr().cast(), page.len()) != page.len() as isize {
            exit(97);
        }
        libc::mmap(address, page.len(), libc::PROT_READ, flags, file, 0)
    };
    if mapped != address {
        exit(97);
    }
}

/// A probe whose constructor runs after adoption and the exec window's rearm,
/// before the runtime's own SIGSYS action: there it makes the same install as
/// the image's own call, which the window answers from the adopted answer
/// page. N on EOPNOTSUPP, else exit 63.
#[derive(Default)]
struct AdoptedProbe;
#[reverie::tool]
impl Tool for AdoptedProbe {
    type GlobalState = Remote;
    type ThreadState = ();
    fn subscriptions(config: &u64) -> Subscription {
        if *config != CONFIG {
            exit(96);
        }
        Subscription::none()
    }
    fn new(_pid: Pid, config: &u64) -> Self {
        if *config != CONFIG {
            exit(96);
        }
        let (result, errno) = install_filter(&mut socket_away_from_the_gates());
        if result != -1 || errno != libc::EOPNOTSUPP {
            exit(63);
        }
        witness(b'N');
        Self
    }
    fn init_thread_state(&self, _: Pid, _: Option<(Pid, &Self::ThreadState)>) {}
}

/// This module's child, in `case`: the successor fixture with the answer page
/// `case` names, its own calls around installation, then its exit.
fn answer_child(case: &str) -> ! {
    let path = inherited_window_image();
    if case == "kill" {
        // A filter the guest stacked before its exec that does not read the
        // instruction pointer: kill gets ERRNO|EPERM, everything else is
        // allowed.
        let kill = libc::SYS_kill as u32;
        let mut program = [
            sock_filter(BPF_LD_W_ABS, 0, 0, 0),
            sock_filter(BPF_JMP_JEQ_K, 0, 1, kill),
            sock_filter(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO | libc::EPERM as u32),
            sock_filter(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW),
        ];
        stack_guest_filter(&mut program);
    }
    let page = match case {
        "declared" | "adopted" | "other-page" | "shared-page" => declared_answer_page(),
        "zero-errno" => {
            // A declared page whose errno for other flags is 0.
            let mut page = declared_answer_page();
            page[72..74].copy_from_slice(&0_u16.to_le_bytes());
            page
        }
        "undeclared" | "kill" => [0_u8; 4096],
        _ => exit(97),
    };
    let filters = filter_count().and_then(|count| u32::try_from(count).ok());
    let filters = filters.unwrap_or_else(|| exit(97));
    let guest_filter = case == "kill";
    let created =
        super::super::test_successor_bootstrap(&path, filters, guest_filter, template(), &page);
    let inherited = created.unwrap_or_else(|_| exit(97)).into_raw_fd();
    match case {
        "other-page" => map_zero_page(),
        "shared-page" => map_shared_page(&page),
        _ => map_answer_page(inherited),
    }
    // SAFETY: as a preload constructor takes it, before installation.
    let taken = unsafe { take_preload_bootstrap() };
    if !matches!(&taken, Ok(Some(bootstrap)) if bootstrap.successor.is_some()) {
        exit(97);
    }
    // The image's own install before installation, which the exec window
    // forwards (undeclared) or answers (declared).
    if case == "declared" {
        let (result, errno) = install_filter(&mut socket_away_from_the_gates());
        if result != -1 || errno != libc::EOPNOTSUPP {
            exit(61);
        }
        witness(b'P');
    }
    if case == "undeclared" {
        // With TSYNC, so the filter is on every thread of this child: a new
        // image makes this install on its only thread, the thread group leader
        // whose filter count adoption reads (/proc/self/status), but libtest
        // runs this child's test on another thread.
        let tsync = libc::SECCOMP_FILTER_FLAG_TSYNC;
        let (result, _) = install_filter_with(&mut socket_away_from_the_gates(), tsync);
        if result != 0 {
            exit(62);
        }
        witness(b'P');
    }
    let host = TrapHost::new(TrapOptions::default());
    // SAFETY: this child, on its test thread, before any thread of its own;
    // TrapHost never patches.
    let installed = unsafe {
        if case == "adopted" {
            install_tool_with::<AdoptedProbe, _>(&path, false, host)
        } else {
            install_tool_with::<SuccessorProbe, _>(&path, false, host)
        }
    };
    if let Err(error) = installed {
        witness(b'E');
        witness_text(&error.to_string());
        exit(90);
    }
    witness(b'I');
    if case == "kill" {
        // The guest's signal to itself, which the filter it stacked before its
        // exec refuses.
        // SAFETY: plain calls; the signal is the process's own.
        let killed = unsafe { libc::kill(libc::getpid(), libc::SIGTERM) };
        // SAFETY: this thread's errno.
        if killed != -1 || unsafe { *libc::__errno_location() } != libc::EPERM {
            exit(65);
        }
        witness(b'K');
    }
    exit(0)
}

/// Under a declared answer page, the image's own install of a filter that
/// reads the instruction pointer, made before installation, gets EOPNOTSUPP,
/// and nothing is installed: adoption's page checks and filter count pass,
/// the coordinator connects, and the installation completes.
#[test]
fn successor_filter_declared_install_before_adoption_is_answered() {
    if let Some(case) = std::env::var_os(CHILD) {
        answer_child(&case.to_string_lossy());
    }
    let outcome = run_child(&libtest_name(DECLARED_BEFORE), "declared");
    let report = outcome.report();
    assert_eq!(outcome.status.code(), Some(0), "{report}");
    assert_eq!(outcome.witnessed, "PNI", "{report}");
    assert!(outcome.connected, "no coordinator connection: {report}");
}

/// Under an undeclared answer page, the same install with TSYNC is Linux's:
/// it installs the filter, and adoption's filter count check ends the
/// image by name (the window keeps no copy of the filter, which reads the
/// instruction pointer), before the coordinator connection and before its
/// caller gets control back.
#[test]
fn successor_filter_undeclared_install_ends_at_adoption_by_name() {
    if let Some(case) = std::env::var_os(CHILD) {
        answer_child(&case.to_string_lossy());
    }
    let outcome = run_child(&libtest_name(UNDECLARED), "undeclared");
    let report = outcome.report();
    assert_eq!(outcome.status.code(), Some(127), "{report}");
    assert_eq!(outcome.witnessed, "P", "the caller went on: {report}");
    assert!(outcome.stderr.contains(ADOPTION_FAILED), "{report}");
    assert!(outcome.stderr.contains("keeps no copy"), "{report}");
    assert!(!outcome.connected, "the coordinator accepted: {report}");
    // The launcher hears the whole reason.
    assert!(
        outcome.only_failure().is_some_and(|reason| {
            reason.contains("keeps no copy") && reason.contains("instruction pointer")
        }),
        "{report}"
    );
}

/// After adoption, until the runtime's own SIGSYS action, the exec window
/// still answers from the adopted answer page: the install a Tool's
/// constructor makes then gets EOPNOTSUPP, and the installation completes.
#[test]
fn successor_filter_declared_install_after_adoption_is_answered() {
    if let Some(case) = std::env::var_os(CHILD) {
        answer_child(&case.to_string_lossy());
    }
    let outcome = run_child(&libtest_name(DECLARED_AFTER), "adopted");
    let report = outcome.report();
    assert_eq!(outcome.status.code(), Some(0), "{report}");
    assert_eq!(outcome.witnessed, "NI", "{report}");
    assert!(outcome.connected, "no coordinator connection: {report}");
}

/// A filter the guest stacked before its exec (kill gets EPERM), recorded by
/// its predecessor as the guest's own, stays the guest's own filter after
/// adoption: the guest's signal to itself runs as its own call, under that
/// filter, and gets EPERM instead of being delivered.
#[test]
fn successor_filter_guest_filter_errno_holds_after_exec() {
    if let Some(case) = std::env::var_os(CHILD) {
        answer_child(&case.to_string_lossy());
    }
    let outcome = run_child(&libtest_name(GUEST_FILTER), "kill");
    let report = outcome.report();
    assert_eq!(outcome.status.code(), Some(0), "{report}");
    assert_eq!(outcome.witnessed, "NIK", "{report}");
    assert!(outcome.connected, "no coordinator connection: {report}");
}

/// Adoption ends the image, by name and before the coordinator connection, on an
/// answer page outside its format (a declared errno of 0), a page that is
/// not page 1 of the image's bootstrap (an anonymous zero page where the
/// bootstrap's page declares answers) and a page with the right bytes in a file
/// that others can write. No case makes a call of its own before installation,
/// and all run before any check, so a failure reports each case.
#[test]
fn successor_filter_adoption_refuses_a_bad_answer_page_by_name() {
    if let Some(case) = std::env::var_os(CHILD) {
        answer_child(&case.to_string_lossy());
    }
    let outcomes = [
        ("zero-errno", &["not in its format"][..]),
        // The first substring is common to Unmapped and OtherBytes;
        // "its bytes differ" is OtherBytes's alone, the byte-equality
        // refusal this case exists to prove.
        (
            "other-page",
            &["not page 1 of this image's bootstrap", "its bytes differ"][..],
        ),
        ("shared-page", &["not a private mapping"][..]),
    ]
    .map(|(case, refusals)| (case, refusals, run_child(&libtest_name(BAD_PAGE), case)));
    let every = outcomes
        .iter()
        .map(|(case, _, outcome)| format!("{case}: {}", outcome.report()))
        .collect::<Vec<_>>()
        .join("; ");
    for (case, refusals, outcome) in &outcomes {
        assert_eq!(
            outcome.status.code(),
            Some(127),
            "{case}; every case: {every}"
        );
        assert_eq!(
            outcome.witnessed, "",
            "{case}: the caller went on; every case: {every}"
        );
        assert!(
            outcome.stderr.contains(ADOPTION_FAILED),
            "{case}; every case: {every}"
        );
        for refusal in refusals.iter() {
            assert!(
                outcome.stderr.contains(*refusal),
                "{case}: no {refusal:?}; every case: {every}"
            );
            // The launcher hears the same reason.
            assert!(
                outcome
                    .only_failure()
                    .is_some_and(|reason| reason.contains(*refusal)),
                "{case}: the launcher wasn't told {refusal:?}; every case: {every}"
            );
        }
        assert!(
            !outcome.connected,
            "{case}: the coordinator accepted; every case: {every}"
        );
    }
}
