/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Isolated native mechanism controls, not actual Detcore constructor credit.

use core::mem::offset_of;
use core::sync::atomic::AtomicUsize;

use super::super::constructor::*;
use super::*;

static BODY_RSP: AtomicUsize = AtomicUsize::new(0);
static HANDLER_ERRNO: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" fn body() {
    let rsp: usize;
    unsafe { core::arch::asm!("mov {}, rsp", out(reg) rsp, options(nostack, preserves_flags)) };
    BODY_RSP.store(rsp, Ordering::Release);
    // Ordinary body setup must reuse the adopted owner, without waiting.
    if ToolRegion::reserve().is_err() {
        raw_exit(92);
    }
}

unsafe extern "C" fn recursive_body() {
    unsafe { constructor_entry(body) };
    raw_exit(93);
}

fn native() -> ConstructorStack {
    unsafe { constructor_entry(body) };
    let stack = constructor_stack().expect("actual native adoption must publish");
    assert!(stack.returned);
    assert_eq!(stack.bottom, STACK_BOTTOM);
    assert_eq!(stack.top, STACK_TOP);
    assert_eq!(stack.extent_start, BASE + DATA_FIRST * PAGE);
    assert_eq!(stack.extent_end, STACK_EXTENT_END);
    assert_eq!(stack.owner_tid as i64, raw(libc::SYS_gettid, [0; 6]));
    assert_eq!(stack.body_entry, body as *const () as usize);
    assert_eq!(stack.body_call_sample_rsp, STACK_TOP - 16);
    for rsp in [
        stack.first_rust_sample_rsp,
        stack.body_call_sample_rsp,
        BODY_RSP.load(Ordering::Acquire),
    ] {
        assert!((stack.bottom..stack.top).contains(&rsp), "RSP {rsp:#x}");
    }
    stack
}

// Observe the actual owner after a genuine native prefix. Literal page
// boundaries are independent of the production reservation constants.
// This scalar observer is also safe in the existing quiescent raw-fork child.
fn native_permanent_bitmap(region: &ToolRegion) -> bool {
    let Ok(mut guard) = region.lock() else {
        return false;
    };
    let bitmap = guard.bitmap();
    for page in DATA_FIRST..DATA_END {
        let expected = (DATA_FIRST..DATA_FIRST + STACK_PAGES).contains(&page)
            || (65535..73729).contains(&page)
            || (81919..90113).contains(&page)
            || (917503..1044481).contains(&page);
        if (bitmap[page / 64] & (1_u64 << (page % 64)) != 0) != expected {
            return false;
        }
    }
    true
}

#[cfg(feature = "allocator-fixture")]
#[test]
fn generic_owned_stack_occupancy_guards_and_later_leases() {
    crate::run_isolated(
        crate::isolated_name!(generic_owned_stack_occupancy_guards_and_later_leases),
        generic_owned_stack_occupancy_guards_and_later_leases_isolated,
    );
}

#[cfg(feature = "allocator-fixture")]
fn generic_owned_stack_occupancy_guards_and_later_leases_isolated() {
    isolated(
        "constructor::generic_owned_stack_occupancy_guards_and_later_leases",
        || {
            assert!(constructor_stack().is_none());
            let mut record = core::mem::MaybeUninit::<ConstructorStackRecord>::uninit();
            assert_eq!(
                unsafe { reverie_inguest_generic_stack_query(record.as_mut_ptr()) },
                -1
            );
            // Execute the real native generic prefix; no synthetic ticket,
            // publication cell write or ordinary-reserve substitute.
            unsafe { generic_entry(body) };
            assert_eq!(
                unsafe { reverie_inguest_generic_stack_query(record.as_mut_ptr()) },
                0
            );
            // SAFETY: successful scalar query initialized the entire record.
            let record = unsafe { record.assume_init() };
            assert_eq!(record.layout_version, 1);
            assert_eq!(record.phase, RETURNED as u64);
            assert_eq!(record.record_address, GENERIC_RECORD_ADDRESS as u64);
            assert_eq!(record.owner_tid as i64, raw(libc::SYS_gettid, [0; 6]));
            assert_eq!(record.extent_start as usize, BASE + DATA_FIRST * PAGE);
            assert_eq!(record.extent_end as usize, STACK_EXTENT_END);
            assert_eq!(record.bottom as usize, STACK_BOTTOM);
            assert_eq!(record.top as usize, STACK_TOP);
            assert_eq!(record.body_entry as usize, body as *const () as usize);
            assert_eq!(record.body_call_sample_rsp as usize, STACK_TOP - 16);
            for rsp in [
                record.first_rust_sample_rsp as usize,
                record.body_call_sample_rsp as usize,
                BODY_RSP.load(Ordering::Acquire),
            ] {
                assert!((STACK_BOTTOM..STACK_TOP).contains(&rsp));
            }
            assert!(
                constructor_stack().is_none(),
                "generic origin must remain distinct"
            );
            let region = ToolRegion::reserve().unwrap();
            assert!(native_permanent_bitmap(region));
            let later = region.stack(64 * 1024).unwrap();
            assert!(BASE + later.start * PAGE >= STACK_EXTENT_END);
            assert_eq!(permissions_at(STACK_BOTTOM), "rw-p");
            assert_eq!(permissions_at(STACK_TOP - 1), "rw-p");
            assert_eq!(permissions_at(BASE + DATA_FIRST * PAGE), "---p");
            assert_eq!(permissions_at(STACK_TOP), "---p");
            guard(BASE + DATA_FIRST * PAGE);
            guard(STACK_TOP);
            drop(later);
            assert!(native_permanent_bitmap(region));
        },
    );
}

#[test]
fn native_owned_stack_occupancy_guards_and_later_leases() {
    crate::run_isolated(
        crate::isolated_name!(native_owned_stack_occupancy_guards_and_later_leases),
        native_owned_stack_occupancy_guards_and_later_leases_isolated,
    );
}

fn native_owned_stack_occupancy_guards_and_later_leases_isolated() {
    isolated(
        "constructor::native_owned_stack_occupancy_guards_and_later_leases",
        || {
            assert!(constructor_stack().is_none());
            let stack = native();
            let region = ToolRegion::reserve().unwrap();
            assert!(owns(region, DATA_FIRST, STACK_PAGES));
            assert!(native_permanent_bitmap(region));
            let later = region.stack(64 * 1024).unwrap();
            assert!(BASE + later.start * PAGE >= stack.extent_end);
            assert_eq!(permissions_at(stack.bottom), "rw-p");
            assert_eq!(permissions_at(stack.top - 1), "rw-p");
            assert_eq!(permissions_at(stack.extent_start), "---p");
            assert_eq!(permissions_at(stack.top), "---p");
            guard(stack.extent_start);
            guard(stack.top);
            drop(later);
            assert!(owns(region, DATA_FIRST, STACK_PAGES));
            assert!(native_permanent_bitmap(region));
        },
    );
}

#[cfg(feature = "allocator-fixture")]
#[test]
fn scalar_query_reports_samples_without_initializing_absent_owner() {
    crate::run_isolated(
        crate::isolated_name!(scalar_query_reports_samples_without_initializing_absent_owner),
        scalar_query_reports_samples_without_initializing_absent_owner_isolated,
    );
}

#[cfg(feature = "allocator-fixture")]
fn scalar_query_reports_samples_without_initializing_absent_owner_isolated() {
    isolated(
        "constructor::scalar_query_reports_samples_without_initializing_absent_owner",
        || {
            let mut bytes = [u64::MAX; 16];
            assert_eq!(
                size_of::<ConstructorStackRecord>(),
                core::mem::size_of_val(&bytes)
            );
            assert_eq!(
                unsafe { reverie_inguest_constructor_stack_query(bytes.as_mut_ptr().cast()) },
                -1
            );
            assert_eq!(bytes, [u64::MAX; 16]);
            assert!(REGION.get().is_none());
            assert_eq!(
                unsafe { reverie_inguest_constructor_stack_query(core::ptr::null_mut()) },
                -1
            );
            let stack = native();
            assert_eq!(
                unsafe { reverie_inguest_constructor_stack_query(bytes.as_mut_ptr().cast()) },
                0
            );
            assert_eq!(
                bytes[0..8],
                [
                    1,
                    RETURNED as u64,
                    u64::from(stack.owner_tid),
                    stack.extent_start as u64,
                    stack.extent_end as u64,
                    stack.bottom as u64,
                    stack.top as u64,
                    stack.caller_rsp as u64
                ]
            );
            assert_eq!(bytes[8], stack.adoption_entry as u64);
            assert_eq!(bytes[9], body as *const () as u64);
            assert_eq!(bytes[10], stack.first_rust_sample_rsp as u64);
            assert_eq!(bytes[11], stack.body_call_sample_rsp as u64);
            assert_eq!(
                bytes[12..],
                [
                    (BASE + PAGE) as u64,
                    RECORD_ADDRESS as u64,
                    BASE as u64,
                    END as u64
                ]
            );
        },
    );
}

extern "C" fn interrupt_initializer(_: i32) {
    let errno = ToolRegion::reserve()
        .err()
        .and_then(|error| error.raw_os_error())
        .unwrap_or(0);
    HANDLER_ERRNO.store(errno as usize, Ordering::Release);
}

#[test]
fn genuine_handler_observes_nonwaiting_initialization_gate() {
    crate::run_isolated(
        crate::isolated_name!(genuine_handler_observes_nonwaiting_initialization_gate),
        genuine_handler_observes_nonwaiting_initialization_gate_isolated,
    );
}

fn genuine_handler_observes_nonwaiting_initialization_gate_isolated() {
    isolated(
        "constructor::genuine_handler_observes_nonwaiting_initialization_gate",
        || {
            let guard = InitializationGuard::acquire().unwrap();
            assert_eq!(
                ToolRegion::reserve().unwrap_err().raw_os_error(),
                Some(libc::EAGAIN)
            );
            let mut action = unsafe { core::mem::zeroed::<libc::sigaction>() };
            action.sa_sigaction = interrupt_initializer as *const () as usize;
            unsafe { libc::sigemptyset(&mut action.sa_mask) };
            assert_eq!(
                unsafe { libc::sigaction(libc::SIGUSR1, &action, core::ptr::null_mut()) },
                0
            );
            assert_eq!(
                raw(
                    libc::SYS_tgkill,
                    [
                        raw(libc::SYS_getpid, [0; 6]) as u64,
                        raw(libc::SYS_gettid, [0; 6]) as u64,
                        libc::SIGUSR1 as u64,
                        0,
                        0,
                        0
                    ]
                ),
                0
            );
            assert_eq!(HANDLER_ERRNO.load(Ordering::Acquire), libc::EAGAIN as usize);
            assert!(REGION.get().is_none());
            drop(guard);
            let region = ToolRegion::reserve().unwrap();
            assert!(core::ptr::eq(region, ToolRegion::reserve().unwrap()));
            assert!(constructor_stack().is_none());
        },
    );
}

fn exited(status: i32, code: i32) {
    assert!(libc::WIFEXITED(status), "status {status:#x}");
    assert_eq!(libc::WEXITSTATUS(status), code);
}

#[test]
fn repeated_recursive_and_existing_owner_entries_are_terminal() {
    crate::run_isolated(
        crate::isolated_name!(repeated_recursive_and_existing_owner_entries_are_terminal),
        repeated_recursive_and_existing_owner_entries_are_terminal_isolated,
    );
}

fn repeated_recursive_and_existing_owner_entries_are_terminal_isolated() {
    isolated(
        "constructor::repeated_recursive_and_existing_owner_entries_are_terminal",
        || {
            let first = raw(libc::SYS_fork, [0; 6]);
            assert!(first >= 0);
            if first == 0 {
                unsafe { constructor_entry(recursive_body) };
                raw_exit(94);
            }
            exited(wait_raw(first), 127);
            let stack = native();
            let child = raw(libc::SYS_fork, [0; 6]);
            assert!(child >= 0);
            if child == 0 {
                unsafe { constructor_entry(body) };
                raw_exit(95);
            }
            exited(wait_raw(child), 127);
            assert!(owns(
                ToolRegion::reserve().unwrap(),
                DATA_FIRST,
                STACK_PAGES
            ));
            assert_eq!(constructor_stack().unwrap().caller_rsp, stack.caller_rsp);
            assert!(!INITIALIZING.load(Ordering::Acquire));
        },
    );
}

#[test]
fn plain_fork_retains_bootstrap_occupancy_and_cow_contents() {
    crate::run_isolated(
        crate::isolated_name!(plain_fork_retains_bootstrap_occupancy_and_cow_contents),
        plain_fork_retains_bootstrap_occupancy_and_cow_contents_isolated,
    );
}

fn plain_fork_retains_bootstrap_occupancy_and_cow_contents_isolated() {
    isolated(
        "constructor::plain_fork_retains_bootstrap_occupancy_and_cow_contents",
        || {
            let stack = native();
            unsafe { (stack.bottom as *mut u8).write_volatile(0x37) };
            let child = raw(libc::SYS_fork, [0; 6]);
            assert!(child >= 0);
            if child == 0 {
                let region = ToolRegion::reserve().unwrap();
                if !native_permanent_bitmap(region)
                    || !owns(region, DATA_FIRST, STACK_PAGES)
                    || unsafe { (stack.bottom as *const u8).read_volatile() } != 0x37
                {
                    raw_exit(96);
                }
                unsafe { (stack.bottom as *mut u8).write_volatile(0xa9) };
                let Ok(later) = region.stack(PAGE) else {
                    raw_exit(97)
                };
                if BASE + later.start * PAGE < stack.extent_end {
                    raw_exit(98);
                }
                drop(later);
                if !native_permanent_bitmap(region) {
                    raw_exit(99);
                }
                raw_exit(0);
            }
            exited(wait_raw(child), 0);
            assert_eq!(unsafe { (stack.bottom as *const u8).read_volatile() }, 0x37);
            assert!(native_permanent_bitmap(ToolRegion::reserve().unwrap()));
            assert!(owns(
                ToolRegion::reserve().unwrap(),
                DATA_FIRST,
                STACK_PAGES
            ));
        },
    );
}

fn deny(number: i64) {
    filter(number, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32);
}

fn filter(number: i64, action: u32) {
    let mut filters = [
        libc::sock_filter {
            code: (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
            jt: 0,
            jf: 0,
            k: 0,
        },
        libc::sock_filter {
            code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
            jt: 0,
            jf: 1,
            k: number as u32,
        },
        libc::sock_filter {
            code: (libc::BPF_RET | libc::BPF_K) as u16,
            jt: 0,
            jf: 0,
            k: action,
        },
        libc::sock_filter {
            code: (libc::BPF_RET | libc::BPF_K) as u16,
            jt: 0,
            jf: 0,
            k: libc::SECCOMP_RET_ALLOW,
        },
    ];
    let program = libc::sock_fprog {
        len: filters.len() as u16,
        filter: filters.as_mut_ptr(),
    };
    if raw(
        libc::SYS_prctl,
        [libc::PR_SET_NO_NEW_PRIVS as u64, 1, 0, 0, 0, 0],
    ) != 0
        || raw(
            libc::SYS_seccomp,
            [
                libc::SECCOMP_SET_MODE_FILTER as u64,
                0,
                &program as *const _ as u64,
                0,
                0,
                0,
            ],
        ) != 0
    {
        raw_exit(99);
    }
}

extern "C" fn inspect_colliding_occupant(_: i32) {
    // Observe the actual colliding child's mapping, before its fatal exit.
    // A writable in-range control prevents EFAULT from being credited when
    // the syscall itself is unavailable or denied. No allocation or unwind.
    let mut source = 0x62_u8;
    let mut control = 0x11_u8;
    let local = libc::iovec {
        iov_base: (&raw mut source).cast(),
        iov_len: 1,
    };
    let remote = libc::iovec {
        iov_base: BASE as *mut libc::c_void,
        iov_len: 1,
    };
    let writable = libc::iovec {
        iov_base: (&raw mut control).cast(),
        iov_len: 1,
    };
    let pid = raw(libc::SYS_getpid, [0; 6]) as u64;
    let write = |target: &libc::iovec| {
        raw(
            libc::SYS_process_vm_writev,
            [
                pid,
                (&raw const local) as u64,
                1,
                target as *const _ as u64,
                1,
                0,
            ],
        )
    };
    let refused = write(&remote);
    let accepted = write(&writable);
    let correct = refused == -i64::from(libc::EFAULT)
        && accepted == 1
        && control == source
        && unsafe { (BASE as *const u8).read_volatile() } == 0x49
        && REGION.get().is_none();
    // The test filter traps exit_group; terminate this single-threaded raw
    // fork child through exit instead of recursively entering that filter.
    raw(
        libc::SYS_exit,
        [if correct { 0 } else { 103 }, 0, 0, 0, 0, 0],
    );
    crate::arch::trap_unreachable()
}

#[test]
fn raw_kernel_errors_exit_and_denied_exit_reaches_ud2() {
    crate::run_isolated(
        crate::isolated_name!(raw_kernel_errors_exit_and_denied_exit_reaches_ud2),
        raw_kernel_errors_exit_and_denied_exit_reaches_ud2_isolated,
    );
}

fn raw_kernel_errors_exit_and_denied_exit_reaches_ud2_isolated() {
    isolated(
        "constructor::raw_kernel_errors_exit_and_denied_exit_reaches_ud2",
        || {
            for number in [libc::SYS_mmap, libc::SYS_mprotect] {
                let child = raw(libc::SYS_fork, [0; 6]);
                assert!(child >= 0);
                if child == 0 {
                    deny(number);
                    unsafe { constructor_entry(body) };
                    raw_exit(100);
                }
                exited(wait_raw(child), 127);
            }
            let occupant = map(
                BASE,
                PAGE,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_FIXED_NOREPLACE,
            );
            unsafe { (occupant as *mut u8).write_volatile(0x49) };
            assert_eq!(protection(occupant, PAGE, libc::PROT_READ), 0);
            let observed = raw(libc::SYS_fork, [0; 6]);
            assert!(observed >= 0);
            if observed == 0 {
                let mut action = unsafe { core::mem::zeroed::<libc::sigaction>() };
                action.sa_sigaction = inspect_colliding_occupant as *const () as usize;
                unsafe { libc::sigemptyset(&mut action.sa_mask) };
                if unsafe { libc::sigaction(libc::SIGSYS, &action, core::ptr::null_mut()) } != 0 {
                    raw_exit(104);
                }
                filter(libc::SYS_exit_group, libc::SECCOMP_RET_TRAP);
                unsafe { constructor_entry(body) };
                raw_exit(105);
            }
            exited(wait_raw(observed), 0);
            let child = raw(libc::SYS_fork, [0; 6]);
            assert!(child >= 0);
            if child == 0 {
                prepare_fault_child();
                deny(libc::SYS_exit_group);
                unsafe { constructor_entry(body) };
                raw_exit(101);
            }
            let status = wait_raw(child);
            assert!(libc::WIFSIGNALED(status), "status {status:#x}");
            assert_eq!(libc::WTERMSIG(status), libc::SIGILL);
            assert_eq!(unsafe { (occupant as *const u8).read_volatile() }, 0x49);
            assert_eq!(permissions_at(occupant), "r--p");
        },
    );
}

#[repr(C)]
struct AbiObservation {
    registers: [usize; 6],
    entry_rsp: usize,
    expected_return: usize,
    actual_return: usize,
    before: [u8; 264],
    after: [u8; 264],
}

const _: () = {
    assert!(offset_of!(AbiObservation, entry_rsp) == 48);
    assert!(offset_of!(AbiObservation, before) == 72);
    assert!(offset_of!(AbiObservation, after) == 336);
};

core::arch::global_asm!(
    r#"
    .text
    .hidden constructor_abi_observe
    .global constructor_abi_observe
    .type constructor_abi_observe,@function
constructor_abi_observe:
    endbr64
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 312
    mov r13, rsi
    mov r14, rdi
    mov [rsp + 280], rdx
    mov rdi, rsp
    mov ecx, 33
    movabs rax, 0xa5a5a5a5a5a5a5a5
    rep stosq
    mov rsi, rsp
    lea rdi, [r13 + 72]
    mov ecx, 264
    rep movsb
    lea rax, [rsp + 264]
    mov [r13 + 48], rax
    lea rax, [rip + .Lconstructor_abi_return]
    mov [r13 + 56], rax
    // The genuine CALL slot is separate from every watched red-zone byte.
    mov [rsp + 264], rax
    cmp qword ptr [rsp + 280], 0
    je .Lconstructor_abi_clean
    mov byte ptr [rsp + 100], 0x33
.Lconstructor_abi_clean:
    movabs rbx, 0x123456789abcdef0
    movabs rbp, 0x23456789abcdef01
    movabs r12, 0x3456789abcdef012
    movabs r15, 0x456789abcdef0123
    add rsp, 272
    mov rdi, r14
    call {entry}
.Lconstructor_abi_return:
    endbr64
    mov [r13], rbx
    mov [r13 + 8], rbp
    mov [r13 + 16], r12
    mov [r13 + 24], r13
    mov [r13 + 32], r14
    mov [r13 + 40], r15
    mov rax, [rsp - 8]
    mov [r13 + 64], rax
    sub rsp, 272
    mov rsi, rsp
    lea rdi, [r13 + 336]
    mov ecx, 264
    rep movsb
    add rsp, 312
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
    .size constructor_abi_observe, .-constructor_abi_observe
"#,
    entry = sym constructor_entry,
);

unsafe extern "C" {
    fn constructor_abi_observe(
        body: unsafe extern "C" fn(),
        output: *mut AbiObservation,
        corrupt: usize,
    );
}

#[test]
fn scalar_abi_genuine_return_and_full_red_zone_are_preserved() {
    crate::run_isolated(
        crate::isolated_name!(scalar_abi_genuine_return_and_full_red_zone_are_preserved),
        scalar_abi_genuine_return_and_full_red_zone_are_preserved_isolated,
    );
}

fn scalar_abi_genuine_return_and_full_red_zone_are_preserved_isolated() {
    isolated(
        "constructor::scalar_abi_genuine_return_and_full_red_zone_are_preserved",
        || {
            // Each invocation needs a fresh process. The control writer must be
            // detected by the same literal comparator used by the clean case.
            for corrupt in [0, 1] {
                let child = raw(libc::SYS_fork, [0; 6]);
                assert!(child >= 0);
                if child == 0 {
                    let mut result = AbiObservation {
                        registers: [0; 6],
                        entry_rsp: 0,
                        expected_return: 0,
                        actual_return: 0,
                        before: [0; 264],
                        after: [0; 264],
                    };
                    let output = (&raw mut result) as usize;
                    unsafe { constructor_abi_observe(body, &raw mut result, corrupt) };
                    let correct = result.registers
                        == [
                            0x1234_5678_9abc_def0,
                            0x2345_6789_abcd_ef01,
                            0x3456_789a_bcde_f012,
                            output,
                            body as *const () as usize,
                            0x4567_89ab_cdef_0123,
                        ]
                        && result.entry_rsp % 16 == 8
                        && result.expected_return == result.actual_return
                        && constructor_stack().unwrap().caller_rsp == result.entry_rsp
                        && result.before == [0xa5; 264];
                    let changes = result
                        .before
                        .iter()
                        .zip(&result.after)
                        .filter(|(a, b)| a != b)
                        .count();
                    if !correct || changes != corrupt || (corrupt == 1 && result.after[100] != 0x33)
                    {
                        raw_exit(102);
                    }
                    raw_exit(0);
                }
                exited(wait_raw(child), 0);
            }
        },
    );
}

#[test]
fn malformed_native_tickets_refuse_before_publication() {
    crate::run_isolated(
        crate::isolated_name!(malformed_native_tickets_refuse_before_publication),
        malformed_native_tickets_refuse_before_publication_isolated,
    );
}

fn malformed_native_tickets_refuse_before_publication_isolated() {
    isolated(
        "constructor::malformed_native_tickets_refuse_before_publication",
        || {
            malformed_ticket_control();
        },
    );
}
