/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 * Licensed under the BSD-style license in the repository root LICENSE.
 */

//! A real installed FullTool probe. Also built in the ordinary artifact so
//! its literal fixed-address assertion can demonstrate the failing baseline.

use std::path::Path;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

use reverie::Error;
use reverie::Guest;
use reverie::Pid;
use reverie::Subscription;
use reverie::Tool;
use reverie::syscalls::Syscall;
use reverie::syscalls::SyscallInfo;
use reverie::syscalls::Sysno;
use reverie_inguest::trap::raw_syscall6;

const BASE: u64 = 0x5000_0000_0000;
static CALLS: AtomicU64 = AtomicU64::new(0);

#[derive(Default)]
struct FixedGateTool;

#[reverie::tool]
impl Tool for FixedGateTool {
    type GlobalState = super::CounterGlobal;
    type ThreadState = ();

    fn subscriptions(_: &()) -> Subscription {
        [Sysno::getpid].into_iter().collect()
    }

    async fn handle_syscall_event<G: Guest<Self>>(
        &self,
        guest: &mut G,
        syscall: Syscall,
    ) -> Result<i64, Error> {
        assert_eq!(syscall.number(), Sysno::getpid);
        CALLS.fetch_add(1, Ordering::Relaxed);
        let private = unsafe { raw_syscall6(libc::SYS_getpid, [0; 6]) };
        let forwarded = guest.inject(syscall).await?;
        assert_eq!(forwarded, private);
        Ok(forwarded)
    }
}

unsafe extern "C" {
    fn reverie_inguest_trusted_syscall(
        number: u64,
        a: u64,
        b: u64,
        c: u64,
        d: u64,
        e: u64,
        f: u64,
    ) -> i64;
}

fn fixed_addresses() {
    let scalar = reverie_inguest::trap::trusted_gate();
    let guest = reverie_inguest::trap::guest_syscall_gate();
    assert_eq!(scalar.syscall_ip, BASE + 0x80);
    assert_eq!(scalar.return_ip, BASE + 0x82);
    assert_eq!(guest.syscall_ip, BASE + 0x200);
    assert_eq!(guest.return_ip, BASE + 0x202);
    // This Tool never opts into the exact clock, so the plain restorer
    // stands; accepting the paused one would hide a broken default-off.
    assert!(!reverie_inguest::trap::paused_clock());
    assert_eq!(reverie_inguest::signal::signal_restorer(), BASE + 0x300);
    assert_eq!(
        reverie_inguest::signal::signal_restorer_return_ip(),
        BASE + 0x30b
    );
}

/// Installs a filter of the process's own before the runtime installs, as a
/// parent's sandbox would have: each listed syscall gets its action, every
/// other syscall is allowed.
fn install_foreign_filter(rules: &[(libc::c_long, u32)]) {
    let mut program = vec![libc::sock_filter {
        code: (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
        jt: 0,
        jf: 0,
        k: 0,
    }];
    for &(number, action) in rules {
        program.push(libc::sock_filter {
            code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
            jt: 0,
            jf: 1,
            k: number as u32,
        });
        program.push(libc::sock_filter {
            code: (libc::BPF_RET | libc::BPF_K) as u16,
            jt: 0,
            jf: 0,
            k: action,
        });
    }
    program.push(libc::sock_filter {
        code: (libc::BPF_RET | libc::BPF_K) as u16,
        jt: 0,
        jf: 0,
        k: libc::SECCOMP_RET_ALLOW,
    });
    reverie_liteinst::r#unsafe::guest_fixed_gates::load_filter(&mut program);
}

fn guest_getpid() -> i64 {
    let result;
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") libc::SYS_getpid => result,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    result
}

fn reserve_page() {
    assert_eq!(
        unsafe {
            raw_syscall6(
                libc::SYS_mmap,
                [
                    BASE,
                    4096,
                    (libc::PROT_READ | libc::PROT_WRITE) as u64,
                    (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE) as u64,
                    u64::MAX,
                    0,
                ],
            )
        },
        BASE as i64
    );
}

fn release_page() {
    assert_eq!(
        unsafe { raw_syscall6(libc::SYS_munmap, [BASE, 4096, 0, 0, 0, 0]) },
        0
    );
}

pub fn collision(path: &Path) {
    reserve_page();
    unsafe {
        (BASE as *mut u64).write_volatile(0x1234_5678_9abc_def0);
    }
    let error = unsafe { reverie_liteinst::install_tool::<FixedGateTool>(path) }.unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EEXIST));
    assert!(!reverie_inguest::trap::fixed_gates_published());
    assert!(!reverie_inguest::trap::has_dispatcher());
    assert_eq!(
        unsafe { (BASE as *const u64).read_volatile() },
        0x1234_5678_9abc_def0
    );
    release_page();
    println!("fixed gate collision: EEXIST original-page=preserved dispatcher=absent");
}

/// The caller supplies a live coordinator. A filter the process inherited
/// that traps none of the runtime's own calls is stacked beneath the
/// runtime's: the guest's subscribed call still reaches the Tool, and a call
/// the runtime forwards meets the inherited filter's verdict, as it would
/// without the runtime.
pub fn inherited_filter(path: &Path, patching: bool) {
    // A parent's sandbox: mkdir and mkdirat fail with EPERM, every other call
    // is allowed.
    let eperm = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;
    install_foreign_filter(&[(libc::SYS_mkdir, eperm), (libc::SYS_mkdirat, eperm)]);
    unsafe {
        std::env::set_var(
            reverie_liteinst::SITE_PATCHING_ENV,
            if patching { "1" } else { "0" },
        );
        reverie_liteinst::install_tool::<FixedGateTool>(path).unwrap();
    }
    fixed_addresses();
    assert_eq!(
        reverie_liteinst::r#unsafe::guest_fixed_gates::seccomp_filter_count(),
        Some(2)
    );
    let private = reverie_liteinst::r#unsafe::guest_fixed_gates::runtime_getpid();
    assert_eq!(CALLS.load(Ordering::Relaxed), 0);
    assert_eq!(guest_getpid(), private);
    assert_eq!(CALLS.load(Ordering::Relaxed), 1);
    // Twice, so the patching case also runs through a site that's already
    // been patched rather than only trapping the first call.
    assert_eq!(guest_getpid(), private);
    assert_eq!(CALLS.load(Ordering::Relaxed), 2);
    let directory =
        std::env::temp_dir().join(format!("fixed-gate-inherited-{}", std::process::id()));
    let name = std::ffi::CString::new(directory.as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(
        reverie_liteinst::r#unsafe::guest_fixed_gates::mkdir(&name),
        -1
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM)
    );
    assert!(!directory.exists());
    if patching {
        println!(
            "fixed gate inherited filter: stacked patching=on filters=2 guest=trapped mkdir=EPERM"
        );
    } else {
        println!(
            "fixed gate inherited filter: stacked page=fixed filters=2 guest=trapped mkdir=EPERM"
        );
    }
}

/// The caller supplies a live coordinator. An inherited filter that traps
/// getpid, which installation makes itself: the installation's reporter names
/// the call and ends the process with status 127.
pub fn inherited_trap_filter(path: &Path) {
    inherited_lying_filter(path, libc::SYS_getpid, libc::SECCOMP_RET_TRAP | 0x2a)
}

/// One number of the trap sweep: an inherited filter that traps `number`.
pub fn inherited_trap_number(path: &Path, number: libc::c_long) {
    inherited_lying_filter(path, number, libc::SECCOMP_RET_TRAP | 0x2a)
}

/// The caller supplies a live coordinator. An inherited filter that traps
/// `sigaltstack` (filter data 0x2c), which installation makes once, when it
/// registers the SIGSYS handler's alternate stack. That call runs after
/// preparing the guest's signal state, which resets the reporter's action
/// with every other one and blocks every signal, and before the runtime's
/// own handler exists: the reporter, armed again after that preparation,
/// names the call and ends the process with status 127.
///
/// December trapped the counter pause here instead. That call no longer
/// happens in this window, because the exact clock is opt-in now and a Tool
/// that asks for it under an inherited filter is refused by name before
/// publication, so nothing pauses a counter under one.
pub fn inherited_rearm_trap_filter(path: &Path) {
    reverie_liteinst::r#unsafe::guest_fixed_gates::refuse_core_dumps();
    install_foreign_filter(&[(libc::SYS_sigaltstack, libc::SECCOMP_RET_TRAP | 0x2c)]);
    unsafe {
        std::env::set_var(reverie_liteinst::SITE_PATCHING_ENV, "0");
        std::env::set_var(reverie_liteinst::ALT_STACK_ENV, "1");
        let _ = reverie_liteinst::install_tool::<FixedGateTool>(path);
    }
    panic!("installation under a filter that traps its alternate stack returned");
}

/// A Tool that forwards the guest's getppid.
#[derive(Default)]
struct ForwardingTool;

#[reverie::tool]
impl Tool for ForwardingTool {
    type GlobalState = super::CounterGlobal;
    type ThreadState = ();

    fn subscriptions(_: &()) -> Subscription {
        [Sysno::getppid].into_iter().collect()
    }

    async fn handle_syscall_event<G: Guest<Self>>(
        &self,
        guest: &mut G,
        syscall: Syscall,
    ) -> Result<i64, Error> {
        Ok(guest.inject(syscall).await?)
    }
}

/// The caller supplies a live coordinator. An inherited filter that traps
/// getppid, which installation does not make: the guest's getppid reaches
/// the Tool, whose forward through the runtime's gate the filter traps; the
/// runtime's SIGSYS handler names the call and ends the process with status
/// 127.
pub fn inherited_late_trap_filter(path: &Path) {
    reverie_liteinst::r#unsafe::guest_fixed_gates::refuse_core_dumps();
    install_foreign_filter(&[(libc::SYS_getppid, libc::SECCOMP_RET_TRAP | 0x2b)]);
    install_unpatched::<ForwardingTool>(path).unwrap();
    let _ = reverie_liteinst::r#unsafe::guest_fixed_gates::guest_getppid();
    panic!("a forwarded getppid that an inherited filter traps returned");
}

/// Installs `T` with site patching off. Every case here runs in a process of
/// its own, before it creates a thread, and ends the process if this fails.
fn install_unpatched<T: Tool + 'static>(path: &Path) -> std::io::Result<()> {
    // SAFETY: no other thread exists to read the environment, and that is also
    // what the installer asks for.
    unsafe {
        std::env::set_var(reverie_liteinst::SITE_PATCHING_ENV, "0");
        reverie_liteinst::install_tool::<T>(path)
    }
}

/// One installation a filter tries to lie about. `action` answers `number`;
/// everything else runs, so installation reaches the point under test and
/// the runtime has to refuse by name rather than serve this guest.
fn inherited_lying_filter(path: &Path, number: libc::c_long, action: u32) {
    reverie_liteinst::r#unsafe::guest_fixed_gates::refuse_core_dumps();
    install_foreign_filter(&[(number, action)]);
    unsafe {
        std::env::set_var(reverie_liteinst::SITE_PATCHING_ENV, "0");
        let _ = reverie_liteinst::install_tool::<FixedGateTool>(path);
    }
    panic!("installation under a filter that lies about it returned");
}

/// `SECCOMP_RET_ERRNO | 0` for `seccomp`: Linux returns 0 and installs
/// nothing, which the filter count catches.
pub fn inherited_faked_seccomp_filter(path: &Path) {
    inherited_lying_filter(path, libc::SYS_seccomp, libc::SECCOMP_RET_ERRNO)
}

/// A real error for `seccomp`, which the install itself reports.
pub fn inherited_refused_seccomp_filter(path: &Path) {
    inherited_lying_filter(
        path,
        libc::SYS_seccomp,
        libc::SECCOMP_RET_ERRNO | libc::EPERM as u32,
    )
}

/// The same Tool, asking for the exact guest clock.
#[derive(Default)]
struct ExactClockTool;

#[reverie::tool]
impl Tool for ExactClockTool {
    type GlobalState = super::CounterGlobal;
    type ThreadState = ();

    fn subscriptions(_: &()) -> Subscription {
        [Sysno::getpid].into_iter().collect()
    }

    fn exact_guest_clock(_config: &()) -> bool {
        true
    }

    async fn handle_syscall_event<G: Guest<Self>>(
        &self,
        guest: &mut G,
        syscall: Syscall,
    ) -> Result<i64, Error> {
        Ok(guest.inject(syscall).await?)
    }
}

/// A Tool asking for exact deltas under a filter the process inherited.
/// Admission doesn't make that filter's ioctl answers trustworthy, so the
/// refusal returns to the caller by name and no page was published.
pub fn inherited_exact_clock(path: &Path) {
    let eperm = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;
    install_foreign_filter(&[(libc::SYS_mkdir, eperm)]);
    let error = unsafe {
        std::env::set_var(reverie_liteinst::SITE_PATCHING_ENV, "0");
        reverie_liteinst::install_tool::<ExactClockTool>(path)
    }
    .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::Unsupported, "{error}");
    assert_eq!(
        error.to_string(),
        "the exact guest clock couldn't bind a paused counter (no usable PMU, or an \
         inherited seccomp filter whose ioctl answers can't be trusted)"
    );
    assert!(!reverie_inguest::trap::fixed_gates_published());
    println!("fixed gate inherited exact clock: refused before publication page=absent");
}

/// A Tool that counts the guest's getppid: per call it writes one line to
/// standard output through the runtime's gate, then forwards the call.
#[derive(Default)]
struct CountingForwardTool;

#[reverie::tool]
impl Tool for CountingForwardTool {
    type GlobalState = super::CounterGlobal;
    type ThreadState = ();

    fn subscriptions(_: &()) -> Subscription {
        [Sysno::getppid].into_iter().collect()
    }

    async fn handle_syscall_event<G: Guest<Self>>(
        &self,
        guest: &mut G,
        syscall: Syscall,
    ) -> Result<i64, Error> {
        const SEEN: &[u8] = b"getppid seen\n";
        reverie_liteinst::r#unsafe::guest_fixed_gates::gate_write(1, SEEN);
        Ok(guest.inject(syscall).await?)
    }
}

/// The caller supplies a live coordinator. Once the runtime runs, the guest
/// installs a filter of its own, a call the runtime forwards, that traps
/// getppid with data 0x1234: newer than the run's filter, so its data arrives
/// with the trap of the guest's getppid, at the guest's own call. Linux would
/// end the process by SIGSYS there; the runtime ends it the same way, after
/// one line on standard error, and the Tool never sees the call.
pub fn newer_guest_trap_filter(path: &Path) {
    reverie_liteinst::r#unsafe::guest_fixed_gates::refuse_core_dumps();
    install_unpatched::<CountingForwardTool>(path).unwrap();
    install_foreign_filter(&[(libc::SYS_getppid, libc::SECCOMP_RET_TRAP | 0x1234)]);
    let _ = reverie_liteinst::r#unsafe::guest_fixed_gates::guest_getppid();
    panic!("a getppid that a newer guest filter traps returned");
}

pub fn invalid_site_patching(path: &Path) {
    // Selector syntax is refused before the gate page is published, so the
    // parse error returns to the caller instead of terminating through it.
    let error = unsafe {
        std::env::set_var(reverie_liteinst::SITE_PATCHING_ENV, "2");
        reverie_liteinst::install_tool::<FixedGateTool>(path)
    }
    .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert!(
        error
            .to_string()
            .contains("unsupported REVERIE_LITEINST_SITE_PATCHING value"),
        "{error}"
    );
    assert!(!reverie_inguest::trap::fixed_gates_published());
    assert!(!reverie_inguest::trap::has_dispatcher());
    println!(
        "fixed gate invalid site patching: refused before publication page=absent dispatcher=absent"
    );
}

pub fn invalid_straddler_ticks(path: &Path) {
    // The straddler selector is validated with the other selectors before
    // the gate page is published, at the same boundary and with the same
    // no-publication outcome as site patching above.
    unsafe {
        std::env::set_var(reverie_liteinst::STRADDLER_STALENESS_TICKS_ENV, "banana");
    }
    let error = unsafe { reverie_liteinst::install_tool::<FixedGateTool>(path) }.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert!(
        error
            .to_string()
            .contains("REVERIE_LITEINST_STRADDLER_STALENESS_TICKS must be a nonzero"),
        "{error}"
    );
    assert!(!reverie_inguest::trap::fixed_gates_published());
    assert!(!reverie_inguest::trap::has_dispatcher());
    println!(
        "fixed gate invalid straddler ticks: refused before publication page=absent dispatcher=absent"
    );
}

/// A Tool that asks for in-guest signal delivery: with site patching on,
/// installation refuses it after fixed-gate publication and Tool
/// construction, so the guard must terminate the process, reporting the
/// reason without waiting on standard error.
#[derive(Default)]
struct FixedGateDeliversTool;

#[reverie::tool]
impl Tool for FixedGateDeliversTool {
    type GlobalState = super::CounterGlobal;
    type ThreadState = ();

    fn subscriptions(_: &()) -> Subscription {
        // No unpublished witness here: a panic at selection would unwind
        // into the guard and end silent 127, masking the regression. The
        // unit plant and the connect-failure case prove pre-publication
        // ordering; construction below witnesses publication.
        [Sysno::getpid].into_iter().collect()
    }

    fn in_guest_signal_delivery(_: &()) -> bool {
        true
    }

    fn new(_pid: Pid, _: &()) -> Self {
        assert!(reverie_inguest::trap::fixed_gates_published());
        Self
    }

    async fn handle_syscall_event<G: Guest<Self>>(
        &self,
        guest: &mut G,
        syscall: Syscall,
    ) -> Result<i64, Error> {
        Ok(guest.inject(syscall).await?)
    }
}

pub fn install_failure(path: &Path) {
    // The caller supplies a live coordinator. With site patching on, the
    // signal-delivery Tool is refused only after irreversible publication
    // and construction, so the failed installation must terminate through
    // the fixed gate without resuming the caller, its reason written to
    // standard error without waiting.
    unsafe {
        std::env::set_var(reverie_liteinst::SITE_PATCHING_ENV, "1");
    }
    let _ = unsafe { reverie_liteinst::install_tool::<FixedGateDeliversTool>(path) };
    panic!("a failed published installation resumed the caller");
}

/// [`install_failure`] in a process whose embedder reserved a Tool output
/// socket for its Tool's records: the caller passes the socket at
/// descriptor number `socket`.
pub fn install_failure_with_tool_output(path: &Path, socket: libc::c_int) {
    unsafe { reverie_liteinst::reserve_tool_output_fd(socket, b"retired\n") }
        .expect("reserve the Tool output socket");
    install_failure(path);
}

pub fn connect_failure(path: &Path) {
    // No server listens at the path: the coordinator connection refuses
    // before any publication, so the failure returns by name with no page
    // and no dispatcher, like the selector refusals above.
    let error = unsafe { reverie_liteinst::install_tool::<FixedGateTool>(path) }.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::Other, "{error}");
    assert!(!reverie_inguest::trap::fixed_gates_published());
    assert!(!reverie_inguest::trap::has_dispatcher());
    println!(
        "fixed gate connect failure: refused before publication page=absent dispatcher=absent"
    );
}

pub fn run(path: &Path) {
    unsafe {
        std::env::set_var(reverie_liteinst::SITE_PATCHING_ENV, "0");
        reverie_liteinst::install_tool::<FixedGateTool>(path).unwrap();
    }
    fixed_addresses();
    let private = unsafe { raw_syscall6(libc::SYS_getpid, [0; 6]) };
    assert_eq!(CALLS.load(Ordering::Relaxed), 0);
    assert_eq!(guest_getpid(), private);
    assert_eq!(CALLS.load(Ordering::Relaxed), 1);
    // The old DSO gate is now an ordinary trapped site. Calling its original
    // public ABI must reach the Tool instead of escaping the fixed filter.
    assert_eq!(
        unsafe { reverie_inguest_trusted_syscall(libc::SYS_getpid as u64, 0, 0, 0, 0, 0, 0) },
        private
    );
    assert_eq!(CALLS.load(Ordering::Relaxed), 2);
    assert_eq!(
        unsafe { raw_syscall6(libc::SYS_close, [u64::MAX, 0, 0, 0, 0, 0]) },
        -i64::from(libc::EBADF)
    );

    let before: [u8; 4096] = unsafe { *(BASE as *const [u8; 4096]) };
    let spare = unsafe {
        raw_syscall6(
            libc::SYS_mmap,
            [
                0,
                4096,
                (libc::PROT_READ | libc::PROT_WRITE) as u64,
                (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64,
                u64::MAX,
                0,
            ],
        )
    };
    assert!(spare > 0);
    // A disjoint mapping remains usable through the same physical guest route.
    assert_eq!(
        unsafe { libc::syscall(libc::SYS_mprotect, spare, 4096, libc::PROT_READ) },
        0
    );
    assert_eq!(
        unsafe {
            libc::syscall(
                libc::SYS_mprotect,
                spare,
                4096,
                libc::PROT_READ | libc::PROT_WRITE,
            )
        },
        0
    );
    for (number, args) in [
        (
            libc::SYS_mprotect,
            [BASE, 1, libc::PROT_WRITE as u64, 0, 0, 0],
        ),
        (libc::SYS_munmap, [BASE, 1, 0, 0, 0, 0]),
        (
            libc::SYS_madvise,
            [BASE, 1, libc::MADV_DONTNEED as u64, 0, 0, 0],
        ),
        (
            libc::SYS_mmap,
            [
                BASE,
                4096,
                libc::PROT_READ as u64,
                (libc::MAP_FIXED | libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64,
                u64::MAX,
                0,
            ],
        ),
        (
            libc::SYS_pkey_mprotect,
            [BASE, 1, libc::PROT_READ as u64, 0, 0, 0],
        ),
        (
            libc::SYS_mmap,
            [
                BASE,
                4096,
                libc::PROT_READ as u64,
                (libc::MAP_FIXED_NOREPLACE | libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64,
                u64::MAX,
                0,
            ],
        ),
        (
            libc::SYS_mremap,
            [BASE, 4096, 8192, libc::MREMAP_MAYMOVE as u64, 0, 0],
        ),
        (
            libc::SYS_mremap,
            [
                spare as u64,
                4096,
                4096,
                (libc::MREMAP_MAYMOVE | libc::MREMAP_FIXED) as u64,
                BASE,
                0,
            ],
        ),
    ] {
        let result =
            unsafe { libc::syscall(number, args[0], args[1], args[2], args[3], args[4], args[5]) };
        assert_eq!(result, -1, "mapping call {number}");
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );
        assert_eq!(unsafe { &*(BASE as *const [u8; 4096]) }, &before);
    }
    let current_break = unsafe { libc::syscall(libc::SYS_brk, 0) };
    assert!(current_break > 0);
    assert_eq!(unsafe { libc::syscall(libc::SYS_brk, BASE) }, current_break);
    assert_eq!(unsafe { libc::syscall(libc::SYS_brk, 0) }, current_break);
    assert_eq!(unsafe { &*(BASE as *const [u8; 4096]) }, &before);
    assert_eq!(unsafe { libc::syscall(libc::SYS_munmap, spare, 4096) }, 0);
    let child = unsafe { libc::fork() };
    assert!(child >= 0);
    if child == 0 {
        fixed_addresses();
        assert_eq!(guest_getpid(), unsafe {
            raw_syscall6(libc::SYS_getpid, [0; 6])
        });
        assert_eq!(CALLS.load(Ordering::Relaxed), 3);
        unsafe { libc::_exit(0) };
    }
    let mut status = -1;
    assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
    assert_eq!(status, 0);
    assert_eq!(CALLS.load(Ordering::Relaxed), 2);
    println!(
        "fixed FullTool: private=untrapped guest=trapped legacy=trapped errno=EBADF mappings=8-refused outside=usable brk=unchanged fork=inherited restorer=fixed"
    );
}
