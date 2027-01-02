/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */
//! Default-off, immutable fixed gate page. This does not enable exec.
//! This new source dependency needs an explicit fixed-artifact source binding;
//! it is not covered by or an excuse to relax the existing 15-source inventory.
use core::sync::atomic::AtomicBool;
use core::sync::atomic::AtomicUsize;
use core::sync::atomic::Ordering;
use std::io;
use std::ptr;

use super::FIXED_GATE_BASE;
use super::FIXED_GATE_BYTES;
use super::FIXED_GUEST_ENTRY;
use super::GuestSyscallResult;

/// Native assembly phase ABI: aligned x86-64 usize, zero before publication,
/// one after the entire page is validated and RX. Never reset after publication.
/// Native selectors read it before entering a memory-free syscall interval.
#[unsafe(no_mangle)]
pub static reverie_inguest_fixed_gates_published: AtomicUsize = AtomicUsize::new(0);
const _: () = {
    assert!(std::mem::size_of::<AtomicUsize>() == 8);
    assert!(std::mem::align_of::<AtomicUsize>() == 8);
};
static PREPARING: AtomicBool = AtomicBool::new(false);

// The exec window: from a successful exec until the new image's runtime
// installs, a launcher leaves the image with this page mapped, the answer page
// (page 1 of the image's bootstrap) mapped right after it, the lineage filter
// inherited, and the window handler (`FIXED_WINDOW_HANDLER`) as its SIGSYS
// action. The handler forwards every trapped call through the native gate
// unchanged, except:
// - a seccomp filter install (`WINDOW_REASON_FILTER_INSTALL`): forwarded, so
//   Linux answers it, unless the answer page declares an answer (mode 1,
//   `bootstrap::ANSWER_MODE_DECLARED`); then the handler first makes the
//   call with its program pointer NULL, at the native gate, and answers with
//   the declared errno only where Linux answered that EFAULT;
// - every x32 number, answered with ENOSYS, the steady state's answer to
//   every number without a name;
// - rt_sigprocmask, run against the frame's mask so sigreturn keeps it;
// - a memory call touching the gate or answer page, answered EPERM, and
//   shmat with SHM_REMAP, whose length the handler can't know; pkey_alloc
//   still loses the access rights it was asked for, a named gap;
// - the calls below, which take the terminal path: SIGSYS back to its
//   default, then death by SIGSYS.
// A trap whose data is not the run's own (`WINDOW_REASON_FOREIGN_TRAP`) takes
// the terminal path too, whatever the call: only the run's own filter's traps
// are forwarded. Where the runtime or its embedder would answer in steady
// state, that answer is not available before the runtime installs, so the
// call ends the process instead; the answer page is the one answer an
// embedder states ahead of the exec (`Guest::set_exec_filter_install_answer`).
// A death on the terminal path is not attributed by reason in the process's
// output; these constants are the reason, in code, and the number is what a
// later reporting path writes.
//
// Supported boundary for a filter other than the run's: for a guest call the
// runtime forwards unchanged, a filter that does not read the instruction
// pointer decides at the gate as at the call (KILL at the call, ERRNO
// exactly, TRAP as death by SIGSYS; USER_NOTIF, TRACE and LOG see the gate's
// address and the handler's context). Enforced: a forwarded install whose
// program reads the instruction pointer is refused in steady state
// (`guest::host`); a declared window answers instead of installing; an
// undeclared window install made before adoption ends at adoption's filter
// count check, and one made after it, until the runtime's own SIGSYS action,
// at the second count (`lifecycle`); a newer filter's trap is never
// forwarded here (`WINDOW_REASON_FOREIGN_TRAP`), nor dispatched in steady state
// when it traps a guest call (`trap::inherited_filter`).

/// `execve`, `execveat`: the runtime that carries an exec across is not
/// installed yet, so the next image would start without one.
pub(crate) const WINDOW_REASON_EXEC: u8 = 1;
/// `fork`, `vfork`, `clone`, `clone3`: a process or thread made here would run
/// without a runtime, outside the Tool's view.
pub(crate) const WINDOW_REASON_PROCESS: u8 = 2;
// The window classifies clone, fork, vfork and execve by one range.
const _: () = assert!(
    libc::SYS_fork == libc::SYS_clone + 1
        && libc::SYS_vfork == libc::SYS_clone + 2
        && libc::SYS_execve == libc::SYS_clone + 3
);
/// `pause`, `rt_sigsuspend`: a sleep until a signal arrives would happen, and
/// end, before any Tool sees signals.
pub(crate) const WINDOW_REASON_SIGNAL_WAIT: u8 = 3;
/// `rt_sigreturn` trapped: a handler installed in the window returns through a
/// restorer the inherited filter does not admit, and this page cannot restore
/// that frame.
pub(crate) const WINDOW_REASON_FOREIGN_SIGRETURN: u8 = 4;
/// `ptrace`, `kcmp`: the answer the runtime's embedder gives these calls in
/// steady state is not available before the runtime installs.
pub(crate) const WINDOW_REASON_EMBEDDER_ANSWER: u8 = 5;
/// `sigaltstack` with a new stack (`ss != NULL`): the runtime refuses an
/// alternate stack in steady state, and the window does not give that answer.
/// A query (`ss == NULL`) is forwarded.
pub(crate) const WINDOW_REASON_ALTERNATE_STACK: u8 = 6;
/// `rt_sigaction` installing an action the runtime refuses in steady state
/// (`guest::signal::signal_action_supported`): any new action for SIGSYS or
/// SIGSEGV, or a handler other than `SIG_DFL` or `SIG_IGN`. Such a handler
/// would be reset to `SIG_DFL` when the runtime prepares the guest's signal
/// state, so it would silently never run. A query, `SIG_DFL` or `SIG_IGN` for
/// another signal, and SIGKILL, SIGSTOP or a number that is not a signal
/// (which Linux refuses itself) are forwarded. An unreadable action pointer
/// faults in the handler (a named gap: steady state answers EPERM).
pub(crate) const WINDOW_REASON_SIGNAL_ACTION: u8 = 7;
/// `seccomp` and `prctl`: the filter-install class. It never selects the
/// terminal path by classification: the handler forwards or answers the call. It ends the
/// process in three ways: by the stop of
/// `WINDOW_REASON_DECOY_OUTSIDE_FILTER_MODE`, which no ordinary run reaches;
/// when a filter kills or traps a call it makes: the forward, as Linux would
/// end the process (within the supported boundary above: a filter that does
/// not read the instruction pointer, since the forward runs at the native
/// gate's address), and the mode probe, which is the runtime's own call, and a
/// decoy that only a rule keyed on the program pointer catches, where Linux
/// would not end it (named gaps); and by a forced SIGSEGV when the handler's
/// read of the answer page faults, which it makes while it blocks SIGSYS
/// (adoption refuses an unmapped page: `AnswerPageRefusal::Unmapped`). Linux
/// reads the `seccomp` operation and the `prctl` option as 32-bit values, and
/// so does the handler. Every operation
/// other than `SECCOMP_SET_MODE_FILTER` (a query, or
/// `SECCOMP_SET_MODE_STRICT`, which Linux refuses in the window's FILTER mode)
/// and every option other than `PR_SET_SECCOMP` is the guest's own call,
/// forwarded unchanged. So is a would-be install (`SECCOMP_SET_MODE_FILTER`,
/// or `PR_SET_SECCOMP` in any mode) under an answer page the handler does not
/// read as declared (its mode byte is not 1, or one of its four errnos is
/// outside 1..=4095): Linux answers it; a filter it installs before adoption
/// ends at adoption's filter count check, since the window keeps no copy of
/// it, and one it installs after adoption at the second count, taken with the
/// runtime's own action in place (`lifecycle`). The handler decides declared-or-not on the mode byte and the four
/// errnos, and under a declared page also reads the admitted flags
/// (`flags_admitted`, bytes 68-71) to answer, so a page that has the decided
/// bytes right and a stray byte elsewhere, which its predecessor's runtime
/// never writes, is read as declared; adoption refuses such a page by its format
/// (`bootstrap::answer_page_format_error`). Under a declared answer page the
/// handler answers instead of installing: it first makes the call with its
/// program pointer NULL at the native gate (the decoy, which every filter
/// judges and which Linux answers EFAULT, installing nothing, only after it
/// accepted the call's operation, flags or mode), stores any other result as
/// the call's, and after EFAULT answers with the declared errno
/// (`bootstrap::ANSWER_*_ERRNO_OFFSET`). Not kept, named gaps: a rule keyed on
/// the program pointer (the decoy passes 0), a foreign ERRNO|EFAULT, and a
/// supervisor's CONTINUE on the decoy.
pub(crate) const WINDOW_REASON_FILTER_INSTALL: u8 = 8;
/// A seccomp trap whose data (`si_errno`) is not the run's own
/// (`seccomp::RUN_TRAP_TAG`), whatever the call: another filter trapped it.
/// Off the gates, where the run's filter traps every call, that is a filter
/// newer than the run's, since Linux delivers the newest trapping filter's
/// data (see `RUN_TRAP_TAG`); at a gate or the restorer, which the run's
/// filter admits, an older filter's data can arrive too. Forwarding it would
/// run the call at the native gate, where a filter keyed on the instruction
/// pointer can allow what it trapped at the call's own address. Not a classified
/// number: the handler checks the data before it classifies the call.
pub(crate) const WINDOW_REASON_FOREIGN_TRAP: u8 = 9;
/// Before the decoy of `prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT)`, the
/// task's seccomp mode reads 0 (`SECCOMP_MODE_DISABLED`). That call takes no
/// program pointer, so its decoy is the real call, and from mode 0 it would
/// really put the task in STRICT mode; from any other mode it changes no mode
/// (kernel/seccomp.c `seccomp_may_assign_mode`, `seccomp_set_mode_strict`),
/// and in FILTER mode Linux answers it EINVAL. A seccomp trap that carries the
/// run's data implies FILTER mode, so no ordinary run reaches this stop. Only
/// an answer of 0 takes it: Linux answers 2 in FILTER mode, and never 1 (in
/// STRICT mode the probe itself is killed, kernel/seccomp.c
/// `__secure_computing_strict`) or more than 2, so another non-negative
/// answer is a supervisor's or a tracer's, which could as well answer 2; a
/// refused probe (a negative answer) names no mode. A filter can make the
/// probe return 0 in FILTER mode too (an ERRNO action with data 0): other
/// filters judge the runtime's own probe (a named gap), and then that stop
/// ends a process Linux would not end. Not a classified number: the handler reads the
/// mode (`PR_GET_SECCOMP` at the native gate) only before that decoy. On the
/// terminal path of a task in mode 0 nothing traps the call made outside the
/// gates, so the final `ud2` ends the process, by a forced SIGILL.
pub(crate) const WINDOW_REASON_DECOY_OUTSIDE_FILTER_MODE: u8 = 10;

/// `__X32_SYSCALL_BIT` (arch/x86/include/uapi/asm/unistd.h): an x32 call's
/// number carries it, and so does the trap's `si_syscall` (its `orig_ax`).
const WINDOW_X32_SYSCALL_BIT: i64 = 0x4000_0000;

/// Offsets the window handler reads in the kernel's `siginfo_t` for a seccomp
/// SIGSYS (include/uapi/asm-generic/siginfo.h, `_sigsys`): `si_errno` (the
/// trapping filter's SECCOMP_RET_DATA, kernel/signal.c `force_sig_seccomp`),
/// `si_code` and `_syscall`; `trap::frame` and `trap::inherited_filter` read
/// the same fields.
const SIGINFO_ERRNO_OFFSET: usize = 4;
const SIGINFO_CODE_OFFSET: usize = 8;
const SIGINFO_SYSCALL_OFFSET: usize = 24;
const _: () = {
    assert!(core::mem::offset_of!(libc::siginfo_t, si_errno) == SIGINFO_ERRNO_OFFSET);
    assert!(core::mem::offset_of!(libc::siginfo_t, si_code) == SIGINFO_CODE_OFFSET);
};
/// The kernel's x86-64 `ucontext`: general registers start at 40.
const UCONTEXT_GREGS_OFFSET: usize = 40;
const _: () = {
    assert!(core::mem::offset_of!(libc::ucontext_t, uc_mcontext) == UCONTEXT_GREGS_OFFSET);
    assert!(core::mem::offset_of!(libc::mcontext_t, gregs) == 0);
};
/// `uc_sigmask`, after the 40-byte head and the 256-byte `mcontext`.
const UCONTEXT_SIGMASK_OFFSET: usize = 296;
const _: () = {
    assert!(core::mem::offset_of!(libc::ucontext_t, uc_sigmask) == UCONTEXT_SIGMASK_OFFSET);
};
const fn ucontext_greg(index: libc::c_int) -> usize {
    UCONTEXT_GREGS_OFFSET + index as usize * 8
}

// Keep the actual fixed-feature raw wrapper private to its qualified image.
core::arch::global_asm!(
    ".hidden {raw6}",
    raw6 = sym super::raw_syscall6,
);

// One instruction source emits both pages. GNU/default invokes only its
// original read-only template; the explicit musl cohort also emits an actual
// executed AX page. Relative branches and .org bands stay page-local.
macro_rules! emit_fixed_gate_pages {
    ($executed:literal) => {
        core::arch::global_asm!(
            r#"
    .hidden reverie_inguest_fixed_gates_published
    .macro reverie_emit_fixed_gate_page begin, end
    .global \begin
    .hidden \begin
    .type \begin,@object
\begin:
    // .org fixes every ABI label and fails assembly if a preceding body grows
    // beyond its band. Every indirectly reached entry starts with ENDBR64.
    .org \begin + 0x7c, 0xcc
.Lfixed_native_entry\@:
    endbr64
    .org \begin + 0x80, 0xcc
.Lfixed_native_syscall\@:
    syscall
    .org \begin + 0x82, 0xcc
.Lfixed_native_return\@:
    jmp r12
    .org \begin + 0x100, 0xcc
.Lfixed_guest_entry\@:
    endbr64
    push r12
    push r13
    push r14
    push r15
    mov r12d, edx
    mov r13, rdi
    mov r14, [rsi + 16]
    mov rdi, [rsi]
    mov rdx, [rsi + 8]
    mov r10, [rsi + 24]
    mov r8, [rsi + 32]
    mov r9, [rsi + 40]
    mov rsi, rdx
    xor ecx, ecx
    rdpkru
    mov r15d, eax
    mov eax, r12d
    xor edx, edx
    wrpkru
    lfence
    mov rax, r13
    mov rdx, r14
    jmp .Lfixed_guest_syscall\@
    .org \begin + 0x200, 0xcc
.Lfixed_guest_syscall\@:
    syscall
    .org \begin + 0x202, 0xcc
.Lfixed_guest_return\@:
    mov r12, rax
    // Actual post-syscall PKRU, including negative returns; caller access is
    // reopened entirely in registers before the first stack access.
    xor ecx, ecx
    rdpkru
    mov r14d, eax
    mov eax, r15d
    xor ecx, ecx
    xor edx, edx
    wrpkru
    lfence
    mov rax, r12
    mov edx, r14d
    pop r15
    pop r14
    pop r13
    pop r12
    ret
    .org \begin + 0x300, 0xcc
.Lfixed_signal_restorer\@:
    endbr64
    mov eax, 15
    .org \begin + 0x309, 0xcc
.Lfixed_signal_syscall\@:
    syscall
    .org \begin + 0x30b, 0xcc
.Lfixed_signal_return\@:
    ud2
    // The paused guest clock's restorer, shaped to follow the zone-B
    // rule that checks the native copy of this page, so the checker
    // needs no exception for it. A frame the runtime marked as
    // returning to guest code holds (marker << 32) | counter descriptor
    // in its siginfo tail; any other word leaves the counter paused.
    // That marker test branches directly, like the ordinary restorer
    // in signal.rs, because the counter isn't counting yet. The resume
    // is ioctl(descriptor, PERF_EVENT_IOC_ENABLE, 0) at the native
    // syscall, and after it the counter runs: CMOVNE picks the
    // continuation in r12 and a direct jump takes it through the
    // gate's own `jmp r12` at 0x82, so no conditional branch runs
    // between the resume and the rt_sigreturn at 0x309, and the page's
    // only indirect jump stays the gate's. The checker is lenient about
    // r12 inside the page, since its rule against a return address in
    // the page applies only to jumps to 0x7c while the page jumps to
    // 0x80 and 0x82 itself; the addresses here are constants, but
    // passing the checker isn't proof of that part. A branch-count test
    // below proves the part a checker can't see, that no conditional
    // branch runs after the resume.
    .org \begin + 0x320, 0xcc
.Lfixed_paused_restorer\@:
    endbr64
    mov rdi, qword ptr [rsp + {resume_word}]
    mov rax, rdi
    shr rax, 32
    cmp eax, {resume_marker}
    jne .Lfixed_paused_return\@
    lea r12, [rip + .Lfixed_paused_resumed\@]
    mov edi, edi
    mov esi, {perf_enable}
    xor edx, edx
    mov eax, {sys_ioctl}
    jmp .Lfixed_native_syscall\@
    .org \begin + 0x380, 0xcc
.Lfixed_paused_resumed\@:
    endbr64
    lea r12, [rip + .Lfixed_paused_return\@]
    lea r11, [rip + .Lfixed_paused_failed\@]
    test rax, rax
    cmovne r12, r11
    jmp .Lfixed_native_return\@
    .org \begin + 0x3a0, 0xcc
.Lfixed_paused_return\@:
    endbr64
    mov eax, 15
    jmp .Lfixed_signal_syscall\@
    // A resume that failed ends the run by name, exactly as the image's own
    // stubs do. This page can't address the image, and text inside the
    // page would be bytes the zone-B checker decodes as code, so the
    // failure path pushes the message from instruction constants
    // instead: thirteen words, last first, for "reverie-inguest: a
    // paused guest clock boundary ioctl failed, so the exact clock is
    // lost; ending the run" and a newline, 104 bytes on the stack
    // below the signal frame. That push hasn't been tested on a
    // write-protected signal stack, where the failure would fault
    // instead of naming itself.
    .org \begin + 0x3c0, 0xcc
.Lfixed_paused_failed\@:
    endbr64
    movabs rax, 0xa6e757220656874
    push rax
    movabs rax, 0x20676e69646e6520
    push rax
    movabs rax, 0x3b74736f6c207369
    push rax
    movabs rax, 0x206b636f6c632074
    push rax
    movabs rax, 0x6361786520656874
    push rax
    movabs rax, 0x206f73202c64656c
    push rax
    movabs rax, 0x696166206c74636f
    push rax
    movabs rax, 0x6920797261646e75
    push rax
    movabs rax, 0x6f62206b636f6c63
    push rax
    movabs rax, 0x2074736575672064
    push rax
    movabs rax, 0x6573756170206120
    push rax
    movabs rax, 0x3a74736575676e69
    push rax
    movabs rax, 0x2d65697265766572
    push rax
    mov edi, 2
    mov rsi, rsp
    mov edx, 104
    mov eax, {sys_write}
    lea r12, [rip + .Lfixed_paused_failed_exit\@]
    jmp .Lfixed_native_syscall\@
    .org \begin + 0x480, 0xcc
.Lfixed_paused_failed_exit\@:
    endbr64
    mov edi, {boundary_status}
    mov eax, {sys_exit_group}
    lea r12, [rip + .Lfixed_paused_failed_exit\@]
    jmp .Lfixed_native_syscall\@
    // The exec window's SIGSYS handler (see WINDOW_REASON_*): rdi signo,
    // rsi siginfo, rdx ucontext. Every register it changes is restored from
    // the frame at sigreturn, so it keeps only rsp balanced for its ret into
    // the restorer at 0x300. Only a seccomp trap is dispatched.
    .org \begin + 0x500, 0xcc
.Lfixed_window_handler\@:
    endbr64
    mov r13, rdx
    cmp dword ptr [rsi + {si_code}], {sys_seccomp}
    jne .Lfixed_window_native_default\@
    // A trap without the run's own data comes from another filter, off the
    // gates a newer one (WINDOW_REASON_FOREIGN_TRAP, {reason_foreign_trap}),
    // whatever the call.
    cmp dword ptr [rsi + {si_errno}], {run_trap_tag}
    jne .Lfixed_window_terminal\@
    mov r14d, dword ptr [rsi + {si_syscall}]
    // The whole x32 ABI (bit 30 set) is ENOSYS, the steady state's answer
    // to every number without a name. Testing the bit once closes the class:
    // x32 renumbers some calls and reuses 64-bit numbers for others, so a
    // list would always be one call behind, and x32 rt_sigaction could
    // otherwise replace SIGSYS itself.
    test r14d, {x32_bit}
    jne .Lfixed_window_enosys\@
    // The classification is code, not a table: the zone-B checker decodes
    // the native copy of this page whole, so data here would be bytes it
    // reads as instructions (as the paused clock's failure text already
    // is). The dispatched classes first, then the terminal set; every
    // other number, huge ones included, is the guest's own call.
    cmp r14d, {nr_rt_sigprocmask}
    je .Lfixed_window_signal_mask\@
    cmp r14d, {nr_mmap}
    je .Lfixed_window_memory\@
    cmp r14d, {nr_mprotect}
    je .Lfixed_window_memory\@
    cmp r14d, {nr_munmap}
    je .Lfixed_window_memory\@
    cmp r14d, {nr_mremap}
    je .Lfixed_window_memory\@
    cmp r14d, {nr_pkey_mprotect}
    je .Lfixed_window_memory\@
    cmp r14d, {nr_shmat}
    je .Lfixed_window_shmat\@
    cmp r14d, {nr_rt_sigaction}
    je .Lfixed_window_signal_action\@ // WINDOW_REASON_SIGNAL_ACTION ({reason_signal_action})
    cmp r14d, {nr_sigaltstack}
    je .Lfixed_window_alternate_stack\@ // WINDOW_REASON_ALTERNATE_STACK ({reason_alternate_stack})
    cmp r14d, {nr_prctl}
    je .Lfixed_window_filter_install\@ // WINDOW_REASON_FILTER_INSTALL ({reason_filter_install})
    cmp r14d, {nr_seccomp}
    je .Lfixed_window_filter_install\@
    // clone, fork, vfork, execve are contiguous: WINDOW_REASON_PROCESS
    // ({reason_process}) and WINDOW_REASON_EXEC ({reason_exec}).
    lea ecx, [r14 - {nr_clone}]
    cmp ecx, {nr_execve} - {nr_clone}
    jbe .Lfixed_window_terminal\@
    cmp r14d, {nr_rt_sigreturn}
    je .Lfixed_window_terminal\@ // WINDOW_REASON_FOREIGN_SIGRETURN ({reason_foreign_sigreturn})
    cmp r14d, {nr_pause}
    je .Lfixed_window_terminal\@ // WINDOW_REASON_SIGNAL_WAIT ({reason_signal_wait})
    cmp r14d, {nr_ptrace}
    je .Lfixed_window_terminal\@ // WINDOW_REASON_EMBEDDER_ANSWER ({reason_embedder_answer})
    cmp r14d, {nr_rt_sigsuspend}
    je .Lfixed_window_terminal\@
    cmp r14d, {nr_kcmp}
    je .Lfixed_window_terminal\@
    cmp r14d, {nr_execveat}
    je .Lfixed_window_terminal\@
    cmp r14d, {nr_clone3}
    je .Lfixed_window_terminal\@
    jmp .Lfixed_window_forward\@
.Lfixed_window_filter_install\@:
    // The filter-install class (WINDOW_REASON_FILTER_INSTALL), which never
    // selects the terminal path: only reason 10's stop below reaches
    // it. A filter that kills or traps a call made here ends the process
    // too: the forward as Linux would, within the supported boundary (a
    // filter that does not read the instruction pointer; the forward runs at
    // the native gate's address); the mode probe and a decoy that only a
    // rule keyed on the program pointer catches where Linux would not (named
    // gaps). seccomp(op, flags, program): only
    // SECCOMP_SET_MODE_FILTER can install. prctl(option, mode, program): only
    // PR_SET_SECCOMP can, in any mode. Linux reads both first arguments as 32
    // bits, and so does the handler. Every other op or option, a query or
    // seccomp's STRICT op included, is the guest's own call, forwarded.
    mov edx, dword ptr [r13 + {uc_rdi}]
    cmp r14d, {nr_prctl}
    je .Lfixed_window_prctl\@
    cmp edx, {seccomp_set_mode_filter}
    jne .Lfixed_window_forward\@
    jmp .Lfixed_window_would_install\@
.Lfixed_window_prctl\@:
    cmp edx, {pr_set_seccomp}
    jne .Lfixed_window_forward\@
.Lfixed_window_would_install\@:
    // A would-be install. The answer page (page 1 of the image's bootstrap,
    // mapped right after this page) chooses: mode 1 (declared) with each of
    // its four errnos in 1..=4095 answers below; mode 0 (undeclared), or any
    // other mode byte or errno, forwards the call, so Linux answers it. Only
    // this path reads the page. It decides declared-or-not on the mode byte
    // and the four errnos, and under a declared page also reads the admitted
    // flags to answer: adoption checks the rest of the page's format.
    cmp byte ptr [rip + .Lfixed_answer_page\@ + {answer_mode}], {answer_declared}
    jne .Lfixed_window_forward\@
    movzx eax, word ptr [rip + .Lfixed_answer_page\@ + {answer_flags_errno}]
    dec eax
    cmp eax, {answer_errno_max} - 1
    ja .Lfixed_window_forward\@
    movzx eax, word ptr [rip + .Lfixed_answer_page\@ + {answer_null_errno}]
    dec eax
    cmp eax, {answer_errno_max} - 1
    ja .Lfixed_window_forward\@
    movzx eax, word ptr [rip + .Lfixed_answer_page\@ + {answer_seccomp_errno}]
    dec eax
    cmp eax, {answer_errno_max} - 1
    ja .Lfixed_window_forward\@
    movzx eax, word ptr [rip + .Lfixed_answer_page\@ + {answer_prctl_errno}]
    dec eax
    cmp eax, {answer_errno_max} - 1
    ja .Lfixed_window_forward\@
    // prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT) takes no program pointer, so
    // its decoy is the real call, which enters STRICT mode only from mode 0:
    // the mode is read first, and an answer of 0 stops the image
    // (WINDOW_REASON_DECOY_OUTSIDE_FILTER_MODE,
    // {reason_decoy_outside_filter_mode}). From every other mode the decoy
    // changes no mode; a refused probe (a negative answer) names no mode, and
    // the trap's own data already shows FILTER mode.
    cmp r14d, {nr_prctl}
    jne .Lfixed_window_decoy\@
    cmp qword ptr [r13 + {uc_rsi}], {seccomp_mode_strict}
    jne .Lfixed_window_decoy\@
    mov eax, {nr_prctl}
    mov edi, {pr_get_seccomp}
    xor esi, esi
    xor edx, edx
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d
    lea r12, [rip + .Lfixed_window_mode_probed\@]
    jmp .Lfixed_native_syscall\@
.Lfixed_window_mode_probed\@:
    endbr64
    test rax, rax
    jz .Lfixed_window_terminal\@
.Lfixed_window_decoy\@:
    // The decoy: the same call with its program pointer (rdx) NULL, at the
    // native gate, where every filter judges it. Linux answers it EFAULT,
    // installing nothing, only once it accepted the call's op, flags or mode
    // and reached the copy of the program: only -EFAULT goes on to the
    // declared answer. Any other result is the call's result; a trap or kill
    // ends the process, as Linux would within the supported boundary (a
    // filter that does not read the instruction pointer; the decoy runs at the
    // native gate's address), not where only a rule keyed on the program
    // pointer catches the decoy (a named gap).
    mov eax, r14d
    mov rdi, qword ptr [r13 + {uc_rdi}]
    mov rsi, qword ptr [r13 + {uc_rsi}]
    xor edx, edx
    mov r10, qword ptr [r13 + {uc_r10}]
    mov r8, qword ptr [r13 + {uc_r8}]
    mov r9, qword ptr [r13 + {uc_r9}]
    lea r12, [rip + .Lfixed_window_decoyed\@]
    jmp .Lfixed_native_syscall\@
.Lfixed_window_decoyed\@:
    endbr64
    cmp rax, -{efault}
    jne .Lfixed_window_forwarded\@
    // The declared answer: prctl gets prctl_errno; seccomp gets flags_errno
    // for flags (32 bits) outside flags_admitted, else null_errno for a NULL
    // program (64 bits), else seccomp_errno. movzx changes no flag, so each
    // jump tests the compare or test before it.
    movzx eax, word ptr [rip + .Lfixed_answer_page\@ + {answer_prctl_errno}]
    cmp r14d, {nr_prctl}
    je .Lfixed_window_answer\@
    mov ecx, dword ptr [rip + .Lfixed_answer_page\@ + {answer_flags_admitted}]
    not ecx
    test dword ptr [r13 + {uc_rsi}], ecx
    movzx eax, word ptr [rip + .Lfixed_answer_page\@ + {answer_flags_errno}]
    jnz .Lfixed_window_answer\@
    movzx eax, word ptr [rip + .Lfixed_answer_page\@ + {answer_null_errno}]
    cmp qword ptr [r13 + {uc_rdx}], 0
    je .Lfixed_window_answer\@
    movzx eax, word ptr [rip + .Lfixed_answer_page\@ + {answer_seccomp_errno}]
.Lfixed_window_answer\@:
    // -errno as the call's 64-bit result: the zero-extended u16, negated in
    // 64 bits.
    neg rax
    mov qword ptr [r13 + {uc_rax}], rax
    ret
.Lfixed_window_enosys\@:
    mov qword ptr [r13 + {uc_rax}], -{enosys}
    ret
.Lfixed_window_alternate_stack\@:
    // sigaltstack(ss, old): a new stack takes the terminal path.
    cmp qword ptr [r13 + {uc_rdi}], 0
    jne .Lfixed_window_terminal\@
    jmp .Lfixed_window_forward\@
.Lfixed_window_signal_action\@:
    // rt_sigaction(sig, act, old, size): a query is forwarded.
    mov rcx, qword ptr [r13 + {uc_rsi}]
    test rcx, rcx
    jz .Lfixed_window_forward\@
    // Linux itself refuses SIGKILL, SIGSTOP and numbers outside 1..=64.
    mov edx, dword ptr [r13 + {uc_rdi}]
    cmp edx, {sigkill}
    je .Lfixed_window_forward\@
    cmp edx, {sigstop}
    je .Lfixed_window_forward\@
    lea r8d, [rdx - 1]
    cmp r8d, 63
    ja .Lfixed_window_forward\@
    cmp edx, {sigsys}
    je .Lfixed_window_terminal\@
    cmp edx, {sigsegv}
    je .Lfixed_window_terminal\@
    // A handler other than SIG_DFL (0) or SIG_IGN (1).
    cmp qword ptr [rcx], 1
    ja .Lfixed_window_terminal\@
    jmp .Lfixed_window_forward\@
    // rt_sigprocmask against the frame's mask, not the handler's. The pass
    // action blocks only SIGSYS, but rt_sigreturn would still restore the
    // frame over an unchanged forward, so the handler installs the frame's
    // mask, lets the kernel run the guest's own call so it validates the
    // pointers, and copies the result back into the frame. An error still
    // queries, because Linux changes the mask before a bad old-mask pointer
    // answers EFAULT.
.Lfixed_window_signal_mask\@:
    mov rax, qword ptr [r13 + {uc_sigmask}]
    or rax, {sigsys_mask}
    push rax
    mov eax, {nr_rt_sigprocmask}
    mov edi, {sig_setmask}
    mov rsi, rsp
    xor edx, edx
    mov r10d, 8
    lea r12, [rip + .Lfixed_window_mask_guest\@]
    jmp .Lfixed_native_syscall\@
.Lfixed_window_mask_guest\@:
    endbr64
    add rsp, 8
    mov eax, {nr_rt_sigprocmask}
    mov rdi, qword ptr [r13 + {uc_rdi}]
    mov rsi, qword ptr [r13 + {uc_rsi}]
    mov rdx, qword ptr [r13 + {uc_rdx}]
    mov r10, qword ptr [r13 + {uc_r10}]
    lea r12, [rip + .Lfixed_window_mask_back\@]
    jmp .Lfixed_native_syscall\@
.Lfixed_window_mask_back\@:
    endbr64
    mov qword ptr [r13 + {uc_rax}], rax
    test rax, rax
    jne .Lfixed_window_mask_query\@
    // The guest's old mask shouldn't show the SIGSYS bit this handler added
    // unless the frame already had it. The kernel just validated the
    // pointer, and no other thread runs in the window.
    mov rax, qword ptr [r13 + {uc_sigmask}]
    test rax, {sigsys_mask}
    jne .Lfixed_window_mask_query\@
    mov rcx, qword ptr [r13 + {uc_rdx}]
    test rcx, rcx
    je .Lfixed_window_mask_query\@
    and qword ptr [rcx], {not_sigsys_mask}
.Lfixed_window_mask_query\@:
    mov eax, {nr_rt_sigprocmask}
    mov edi, {sig_block}
    xor esi, esi
    lea rdx, [r13 + {uc_sigmask}]
    mov r10d, 8
    lea r12, [rip + .Lfixed_window_mask_clear\@]
    jmp .Lfixed_native_syscall\@
.Lfixed_window_mask_clear\@:
    endbr64
    // SIGSYS stays unblocked for the interrupted code: with it blocked, the
    // next trapped call would end the image.
    and qword ptr [r13 + {uc_sigmask}], {not_sigsys_mask}
.Lfixed_window_mask_done\@:
    ret
    // The gate and answer pages aren't the guest's to remap. A memory call
    // whose range touches either page answers EPERM here, because the
    // alternative is worse in both directions: adoption would refuse a
    // changed page by name, but unmapping the gate page from inside its own
    // handler ends the image by a fault nothing names. An ordinary mmap
    // hint isn't a placement, so only MAP_FIXED counts, pkey_mprotect counts like mprotect, and mremap counts
    // its fixed destination too.
    // SHM_REMAP wherever it points: the segment's length isn't in the call,
    // so the handler can't tell whether it covers these pages.
.Lfixed_window_shmat\@:
    test dword ptr [r13 + {uc_rdx}], {shm_remap}
    jne .Lfixed_window_eperm\@
    jmp .Lfixed_window_forward\@
.Lfixed_window_memory\@:
    mov rax, qword ptr [r13 + {uc_rdi}]
    mov rdx, qword ptr [r13 + {uc_rsi}]
    cmp r14d, {nr_mmap}
    jne .Lfixed_window_memory_old\@
    test dword ptr [r13 + {uc_r10}], {map_fixed}
    je .Lfixed_window_forward\@
.Lfixed_window_memory_old\@:
    call .Lfixed_window_touches_pages\@
    test eax, eax
    jne .Lfixed_window_eperm\@
    cmp r14d, {nr_mremap}
    jne .Lfixed_window_forward\@
    test dword ptr [r13 + {uc_r10}], {mremap_fixed}
    je .Lfixed_window_forward\@
    mov rax, qword ptr [r13 + {uc_r8}]
    mov rdx, qword ptr [r13 + {uc_rdx}]
    call .Lfixed_window_touches_pages\@
    test eax, eax
    jne .Lfixed_window_eperm\@
    jmp .Lfixed_window_forward\@
    // eax=1 when [rax, rax+rdx) touches this page or the answer page.
.Lfixed_window_touches_pages\@:
    lea rcx, [rip + .Lfixed_window_handler\@]
    sub rcx, 0x500
    lea r8, [rcx + 8192]
    cmp rax, r8
    jae .Lfixed_window_clear\@
    add rax, rdx
    jc .Lfixed_window_touches\@
    cmp rax, rcx
    jbe .Lfixed_window_clear\@
.Lfixed_window_touches\@:
    mov eax, 1
    ret
.Lfixed_window_clear\@:
    xor eax, eax
    ret
.Lfixed_window_eperm\@:
    mov qword ptr [r13 + {uc_rax}], {eperm}
    ret
.Lfixed_window_forward\@:
    // The trapped call, unchanged, through the native gate; its result is the
    // call's result at sigreturn.
    mov eax, r14d
    mov rdi, qword ptr [r13 + {uc_rdi}]
    mov rsi, qword ptr [r13 + {uc_rsi}]
    mov rdx, qword ptr [r13 + {uc_rdx}]
    mov r10, qword ptr [r13 + {uc_r10}]
    mov r8, qword ptr [r13 + {uc_r8}]
    mov r9, qword ptr [r13 + {uc_r9}]
    lea r12, [rip + .Lfixed_window_forwarded\@]
    jmp .Lfixed_native_syscall\@
.Lfixed_window_forwarded\@:
    endbr64
    mov qword ptr [r13 + {uc_rax}], rax
    ret
.Lfixed_window_native_default\@:
    // A SIGSYS that is not a seccomp trap gets its native default: SIG_DFL,
    // then the same signal again, pending until sigreturn unblocks it.
    mov eax, {sys_rt_sigaction}
    mov edi, {sigsys}
    // The all-zero SIG_DFL action, built on this stack: the page holds
    // code only, because the checker decodes it whole.
    push 0
    push 0
    push 0
    push 0
    mov rsi, rsp
    xor edx, edx
    mov r10d, 8
    lea r12, [rip + .Lfixed_window_reraise\@]
    jmp .Lfixed_native_syscall\@
.Lfixed_window_reraise\@:
    endbr64
    add rsp, 32
    mov eax, {sys_getpid}
    lea r12, [rip + .Lfixed_window_reraise_tid\@]
    jmp .Lfixed_native_syscall\@
.Lfixed_window_reraise_tid\@:
    endbr64
    mov r14, rax
    mov eax, {sys_gettid}
    lea r12, [rip + .Lfixed_window_reraise_send\@]
    jmp .Lfixed_native_syscall\@
.Lfixed_window_reraise_send\@:
    endbr64
    mov rdi, r14
    mov rsi, rax
    mov edx, {sigsys}
    mov eax, {sys_tgkill}
    lea r12, [rip + .Lfixed_window_reraise_done\@]
    jmp .Lfixed_native_syscall\@
.Lfixed_window_reraise_done\@:
    endbr64
    ret
    // The terminal path: SIGSYS back to SIG_DFL through the gate, then a
    // syscall outside the gates. The inherited filter traps it while SIGSYS is
    // blocked in this handler, so Linux resets SIGSYS to its default, unblocks
    // it and ends the process (kernel/signal.c force_sig_info_to_task).
    .org \begin + 0xa00, 0xcc
.Lfixed_window_terminal\@:
    mov eax, {sys_rt_sigaction}
    mov edi, {sigsys}
    // The all-zero SIG_DFL action, built on this stack: the page holds
    // code only, because the checker decodes it whole.
    push 0
    push 0
    push 0
    push 0
    mov rsi, rsp
    xor edx, edx
    mov r10d, 8
    lea r12, [rip + .Lfixed_window_terminal_trap\@]
    jmp .Lfixed_native_syscall\@
.Lfixed_window_terminal_trap\@:
    endbr64
    add rsp, 32
    mov eax, {sys_getpid}
    syscall
    ud2
    .org \begin + 4096, 0xcc
    // The answer page: the page after this one, page 1 of the image's
    // bootstrap, which the window reads at fixed offsets
    // (bootstrap::ANSWER_*_OFFSET) by a page-relative displacement.
.Lfixed_answer_page\@:
    .global \end
    .hidden \end
\end:
    .size \begin, .-\begin
    .endm
    // Keep unrelated string/retention flags out of the reference page.
    .section .reverie_inguest_fixed_gate_template,"a",@progbits
    .balign 4096
    reverie_emit_fixed_gate_page reverie_inguest_fixed_gate_template, reverie_inguest_fixed_gate_template_end
"#,
            $executed,
            r#"
    .purgem reverie_emit_fixed_gate_page
    .text
    .p2align 4
    .global reverie_inguest_fixed_trusted_syscall
    .hidden reverie_inguest_fixed_trusted_syscall
    .type reverie_inguest_fixed_trusted_syscall,@function
reverie_inguest_fixed_trusted_syscall:
    endbr64
    push r12
    lea r12, [rip + .Lfixed_trusted_continuation]
    mov rax, rdi
    mov rdi, rsi
    mov rsi, rdx
    mov rdx, rcx
    mov r10, r8
    mov r8, r9
    mov r9, [rsp + 16]
    movabs r11, {native_gate}
    jmp r11
.Lfixed_trusted_continuation:
    endbr64
    pop r12
    ret
    .size reverie_inguest_fixed_trusted_syscall, .-reverie_inguest_fixed_trusted_syscall
"#,
            native_gate = const super::FIXED_NATIVE_ENTRY,
            resume_word = const super::SIGFRAME_UCONTEXT_BYTES + super::RESUME_COUNTING_OFFSET,
            resume_marker = const super::RESUME_COUNTING_MARKER,
            perf_enable = const super::PERF_EVENT_IOC_ENABLE,
            sys_ioctl = const libc::SYS_ioctl,
            sys_write = const libc::SYS_write,
            sys_exit_group = const libc::SYS_exit_group,
            boundary_status = const super::PAUSED_CLOCK_BOUNDARY_STATUS,
            si_errno = const SIGINFO_ERRNO_OFFSET,
            si_code = const SIGINFO_CODE_OFFSET,
            si_syscall = const SIGINFO_SYSCALL_OFFSET,
            sys_seccomp = const super::SYS_SECCOMP_CODE,
            run_trap_tag = const crate::seccomp::RUN_TRAP_TAG,
            reason_exec = const WINDOW_REASON_EXEC,
            reason_process = const WINDOW_REASON_PROCESS,
            reason_signal_wait = const WINDOW_REASON_SIGNAL_WAIT,
            reason_foreign_sigreturn = const WINDOW_REASON_FOREIGN_SIGRETURN,
            reason_embedder_answer = const WINDOW_REASON_EMBEDDER_ANSWER,
            reason_alternate_stack = const WINDOW_REASON_ALTERNATE_STACK,
            reason_signal_action = const WINDOW_REASON_SIGNAL_ACTION,
            reason_filter_install = const WINDOW_REASON_FILTER_INSTALL,
            reason_foreign_trap = const WINDOW_REASON_FOREIGN_TRAP,
            reason_decoy_outside_filter_mode = const WINDOW_REASON_DECOY_OUTSIDE_FILTER_MODE,
            seccomp_set_mode_filter = const libc::SECCOMP_SET_MODE_FILTER,
            pr_set_seccomp = const libc::PR_SET_SECCOMP,
            pr_get_seccomp = const libc::PR_GET_SECCOMP,
            seccomp_mode_strict = const libc::SECCOMP_MODE_STRICT,
            x32_bit = const WINDOW_X32_SYSCALL_BIT,
            enosys = const libc::ENOSYS,
            efault = const libc::EFAULT,
            answer_mode = const crate::bootstrap::ANSWER_MODE_OFFSET,
            answer_declared = const crate::bootstrap::ANSWER_MODE_DECLARED,
            answer_flags_admitted = const crate::bootstrap::ANSWER_FLAGS_ADMITTED_OFFSET,
            answer_flags_errno = const crate::bootstrap::ANSWER_FLAGS_ERRNO_OFFSET,
            answer_null_errno = const crate::bootstrap::ANSWER_NULL_ERRNO_OFFSET,
            answer_seccomp_errno = const crate::bootstrap::ANSWER_SECCOMP_ERRNO_OFFSET,
            answer_prctl_errno = const crate::bootstrap::ANSWER_PRCTL_ERRNO_OFFSET,
            answer_errno_max = const crate::bootstrap::ANSWER_ERRNO_MAX,
            uc_rdi = const ucontext_greg(libc::REG_RDI),
            uc_rsi = const ucontext_greg(libc::REG_RSI),
            uc_rdx = const ucontext_greg(libc::REG_RDX),
            uc_r10 = const ucontext_greg(libc::REG_R10),
            uc_r8 = const ucontext_greg(libc::REG_R8),
            uc_r9 = const ucontext_greg(libc::REG_R9),
            uc_rax = const ucontext_greg(libc::REG_RAX),
            sigkill = const libc::SIGKILL,
            sigstop = const libc::SIGSTOP,
            sigsys = const libc::SIGSYS,
            sigsegv = const libc::SIGSEGV,
            sys_rt_sigaction = const libc::SYS_rt_sigaction,
            sys_getpid = const libc::SYS_getpid,
            sys_gettid = const libc::SYS_gettid,
            sys_tgkill = const libc::SYS_tgkill,
            nr_rt_sigaction = const libc::SYS_rt_sigaction,
            nr_rt_sigprocmask = const libc::SYS_rt_sigprocmask,
            nr_mmap = const libc::SYS_mmap,
            nr_mprotect = const libc::SYS_mprotect,
            nr_munmap = const libc::SYS_munmap,
            nr_mremap = const libc::SYS_mremap,
            nr_pkey_mprotect = const libc::SYS_pkey_mprotect,
            nr_shmat = const libc::SYS_shmat,
            shm_remap = const libc::SHM_REMAP,
            uc_sigmask = const UCONTEXT_SIGMASK_OFFSET,
            sigsys_mask = const 1_u64 << (libc::SIGSYS - 1),
            not_sigsys_mask = const !(1_i64 << (libc::SIGSYS - 1)),
            sig_block = const libc::SIG_BLOCK,
            sig_setmask = const libc::SIG_SETMASK,
            map_fixed = const libc::MAP_FIXED,
            mremap_fixed = const libc::MREMAP_FIXED,
            eperm = const -(libc::EPERM as i64),
            nr_rt_sigreturn = const libc::SYS_rt_sigreturn,
            nr_pause = const libc::SYS_pause,
            nr_clone = const libc::SYS_clone,
            nr_execve = const libc::SYS_execve,
            nr_ptrace = const libc::SYS_ptrace,
            nr_rt_sigsuspend = const libc::SYS_rt_sigsuspend,
            nr_sigaltstack = const libc::SYS_sigaltstack,
            nr_prctl = const libc::SYS_prctl,
            nr_kcmp = const libc::SYS_kcmp,
            nr_seccomp = const libc::SYS_seccomp,
            nr_execveat = const libc::SYS_execveat,
            nr_clone3 = const libc::SYS_clone3,
        );
    };
}

#[cfg(not(all(feature = "loader-private-runtime", target_env = "musl")))]
emit_fixed_gate_pages!("");

#[cfg(all(feature = "loader-private-runtime", target_env = "musl"))]
emit_fixed_gate_pages!(
    r#"
    .section .reverie_inguest_mapped_gate_page,"ax",@progbits
    .balign 4096
    reverie_emit_fixed_gate_page reverie_inguest_mapped_gate_page, reverie_inguest_mapped_gate_page_end
"#
);

unsafe extern "C" {
    static reverie_inguest_fixed_gate_template: u8;
    static reverie_inguest_fixed_gate_template_end: u8;
    fn reverie_inguest_fixed_trusted_syscall(
        number: u64,
        arg0: u64,
        arg1: u64,
        arg2: u64,
        arg3: u64,
        arg4: u64,
        arg5: u64,
    ) -> i64;
}

#[cfg(all(feature = "loader-private-runtime", target_env = "musl"))]
unsafe extern "C" {
    static reverie_inguest_mapped_gate_page: u8;
    static reverie_inguest_mapped_gate_page_end: u8;
}

/// Borrow the independent assembler-emitted complete read-only expected page.
///
/// Performs no allocation, libc/TLS access, syscall or publication. This checks
/// symbol geometry only, not mapping ownership or permissions. The final image
/// qualifier and trusted producer must prove independent immutable R-only backing
/// for this reference, the distinct actual RX gate and its full-page identity.
/// This is never a snapshot/readback of the executed mapping.
#[cfg(all(feature = "loader-private-runtime", target_env = "musl"))]
pub fn mapped_initial_gate_reference() -> Result<&'static [u8; 4096], i32> {
    let reference = ptr::addr_of!(reverie_inguest_fixed_gate_template) as usize;
    let reference_end = ptr::addr_of!(reverie_inguest_fixed_gate_template_end) as usize;
    let executed = ptr::addr_of!(reverie_inguest_mapped_gate_page) as usize;
    let executed_end = ptr::addr_of!(reverie_inguest_mapped_gate_page_end) as usize;
    if FIXED_GATE_BYTES != 4096
        || reference_end.checked_sub(reference) != Some(4096)
        || executed_end.checked_sub(executed) != Some(4096)
        || !reference.is_multiple_of(4096)
        || executed != FIXED_GATE_BASE as usize
        || !(reference_end <= executed || executed_end <= reference)
    {
        return Err(libc::EFAULT);
    }
    // SAFETY: the single assembly source defines an immutable, complete aligned
    // 4096-byte object. Its final retained mapping must satisfy the documented
    // qualifier/producer contract; no executed-page bytes are read here.
    Ok(unsafe { &*ptr::addr_of!(reverie_inguest_fixed_gate_template).cast::<[u8; 4096]>() })
}

pub(super) fn published() -> bool {
    reverie_inguest_fixed_gates_published.load(Ordering::Acquire) != 0
}

// Scalar errors let the physical mapped-entry path refuse before the Tool
// allocator exists. Legacy wrappers retain their exact existing io diagnostics.
#[derive(Clone, Copy)]
enum GateError {
    TemplateExtent,
    Entry,
    SyscallOffset,
    ReturnBytes,
    // Adoption of a mapped page: the InitialImage's, or a successor image's.
    #[cfg(any(
        feature = "exec-private-init",
        all(feature = "coordinator-rpc", feature = "rcb-clock")
    ))]
    MappedBytes,
}
impl GateError {
    fn message(self) -> &'static str {
        match self {
            Self::TemplateExtent => "fixed gate template has an invalid extent",
            Self::Entry => "fixed gate entry lacks ENDBR64",
            Self::SyscallOffset => "fixed gate syscall has an invalid offset",
            Self::ReturnBytes => "fixed gate return/restorer has invalid bytes",
            #[cfg(any(
                feature = "exec-private-init",
                all(feature = "coordinator-rpc", feature = "rcb-clock")
            ))]
            Self::MappedBytes => "adopted fixed gate bytes differ",
        }
    }
}

fn template_scalar() -> Result<&'static [u8], GateError> {
    let start = ptr::addr_of!(reverie_inguest_fixed_gate_template) as usize;
    let end = ptr::addr_of!(reverie_inguest_fixed_gate_template_end) as usize;
    if end.checked_sub(start) != Some(FIXED_GATE_BYTES as usize) {
        return Err(GateError::TemplateExtent);
    }
    let base = start as *const u8;
    // SAFETY: exact assembler-owned permanent template; every constant offset
    // below lies inside its checked 4096-byte extent. Volatile scalar reads
    // avoid an aggregate comparison/copy or an interposable libc dependency.
    let byte = |offset| unsafe { base.add(offset).read_volatile() };
    let mut index = 0_usize;
    while index < 3 {
        let entry = match index {
            0 => 0x7c,
            1 => 0x100,
            _ => 0x300,
        };
        if byte(entry) != 0xf3
            || byte(entry + 1) != 0x0f
            || byte(entry + 2) != 0x1e
            || byte(entry + 3) != 0xfa
        {
            return Err(GateError::Entry);
        }
        let syscall = match index {
            0 => 0x80,
            1 => 0x200,
            _ => 0x309,
        };
        if byte(syscall) != 0x0f || byte(syscall + 1) != 0x05 {
            return Err(GateError::SyscallOffset);
        }
        index = index.wrapping_add(1);
    }
    if byte(0x82) != 0x41
        || byte(0x83) != 0xff
        || byte(0x84) != 0xe4
        || byte(0x304) != 0xb8
        || byte(0x305) != 15
        || byte(0x306) != 0
        || byte(0x307) != 0
        || byte(0x308) != 0
        || byte(0x30b) != 0x0f
        || byte(0x30c) != 0x0b
    {
        return Err(GateError::ReturnBytes);
    }
    // The paused restorer's entry and the resumed tail the gate returns to.
    // Nothing jumps indirectly to the resume itself any more.
    let mut index = 0_usize;
    while index < 2 {
        let entry = if index == 0 { 0x320 } else { 0x380 };
        if byte(entry) != 0xf3
            || byte(entry + 1) != 0x0f
            || byte(entry + 2) != 0x1e
            || byte(entry + 3) != 0xfa
        {
            return Err(GateError::Entry);
        }
        index = index.wrapping_add(1);
    }
    // The exec window handler's entry, reached by signal delivery.
    if byte(0x500) != 0xf3 || byte(0x501) != 0x0f || byte(0x502) != 0x1e || byte(0x503) != 0xfa {
        return Err(GateError::Entry);
    }
    // SAFETY: same exact permanent checked extent, no allocation or copy.
    Ok(unsafe { core::slice::from_raw_parts(base, FIXED_GATE_BYTES as usize) })
}

fn template() -> io::Result<&'static [u8]> {
    template_scalar().map_err(|error| io::Error::other(error.message()))
}

// SAFETY: caller retains readable immutable actual gate backing at the exact
// compiled address for this whole comparison. Bytes alone do not prove RX,
// ownership, filter authority or permission to publish a gate.
#[cfg(any(
    feature = "exec-private-init",
    all(feature = "coordinator-rpc", feature = "rcb-clock")
))]
unsafe fn verify_initial_bytes_scalar(bytes: &[u8]) -> Result<(), GateError> {
    let mut offset = 0_usize;
    while offset < FIXED_GATE_BYTES as usize {
        // SAFETY: callers supply the checked permanent template and physical
        // gate extent. Scalar reads cover ALL bytes, including trap padding.
        let actual = unsafe { (FIXED_GATE_BASE as *const u8).add(offset).read_volatile() };
        let expected = unsafe { bytes.as_ptr().add(offset).read_volatile() };
        if actual != expected {
            return Err(GateError::MappedBytes);
        }
        offset = offset.wrapping_add(1);
    }
    Ok(())
}

// Explicit legacy bootstrap: no selected helper is involved before publication.
unsafe fn bootstrap_call(number: i64, args: [u64; 6]) -> i64 {
    unsafe {
        super::reverie_inguest_trusted_syscall(
            number as u64,
            args[0],
            args[1],
            args[2],
            args[3],
            args[4],
            args[5],
        )
    }
}
unsafe fn seal(address: u64) -> i64 {
    unsafe {
        bootstrap_call(
            libc::SYS_mprotect,
            [
                address,
                FIXED_GATE_BYTES,
                (libc::PROT_READ | libc::PROT_EXEC) as u64,
                0,
                0,
                0,
            ],
        )
    }
}
struct Preparing;
impl Drop for Preparing {
    fn drop(&mut self) {
        PREPARING.store(false, Ordering::Release);
    }
}

/// Caller supplies the single pre-handler/filter installation boundary.
pub(super) unsafe fn prepare() -> io::Result<()> {
    unsafe { prepare_with_sealer(seal) }
}
unsafe fn prepare_with_sealer(sealer: unsafe fn(u64) -> i64) -> io::Result<()> {
    if published() {
        return Ok(());
    }
    if PREPARING
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "fixed gates are being prepared",
        ));
    }
    let _preparing = Preparing;
    let bytes = template()?;
    let mapped = unsafe {
        bootstrap_call(
            libc::SYS_mmap,
            [
                FIXED_GATE_BASE,
                FIXED_GATE_BYTES,
                (libc::PROT_READ | libc::PROT_WRITE) as u64,
                (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE) as u64,
                u64::MAX,
                0,
            ],
        )
    };
    if (-4095..0).contains(&mapped) {
        return Err(io::Error::from_raw_os_error(-mapped as i32));
    }
    let address = mapped as u64;
    if address != FIXED_GATE_BASE {
        // Old kernels may ignore NOREPLACE. We own only the mapping returned.
        unsafe {
            bootstrap_call(libc::SYS_munmap, [address, FIXED_GATE_BYTES, 0, 0, 0, 0]);
        }
        return Err(io::Error::other(
            "kernel did not honor fixed gate NOREPLACE address",
        ));
    }
    for (offset, byte) in bytes.iter().enumerate() {
        // No libc memcpy dependency during unpublished bootstrap.
        unsafe { ptr::write_volatile((address as *mut u8).add(offset), *byte) };
    }
    let sealed = unsafe { sealer(address) };
    if sealed != 0 {
        // Still unpublished: release exactly this attempt's owned mapping.
        unsafe {
            bootstrap_call(libc::SYS_munmap, [address, FIXED_GATE_BYTES, 0, 0, 0, 0]);
        }
        return Err(if sealed < 0 {
            io::Error::from_raw_os_error(-sealed as i32)
        } else {
            io::Error::other("fixed gate seal returned a nonzero result")
        });
    }
    reverie_inguest_fixed_gates_published.store(1, Ordering::Release);
    Ok(())
}

// The image's trusted launcher owns the existing filter/page. This function
// verifies physical bytes/protection, not launcher authority.
/// Publish the gate page an image's launcher mapped before its first
/// instruction: the InitialImage route's, or a successor image's.
///
/// A successor image (attach-around-exec) finds the gate page of the process
/// that executed it there, and the lineage filter it inherited admits only that
/// page's gates. Until the page is published here this
/// runtime's calls trap, and the exec window's handler on that page forwards
/// them.
#[cfg(any(
    feature = "exec-private-init",
    all(feature = "coordinator-rpc", feature = "rcb-clock")
))]
pub(super) unsafe fn adopt_mapped_page() -> io::Result<()> {
    if published()
        || PREPARING
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
    {
        return Err(io::Error::other("fixed gate adoption is not a fresh image"));
    }
    let _preparing = Preparing;
    unsafe { verify_initial_page()? };
    reverie_inguest_fixed_gates_published.store(1, Ordering::Release);
    Ok(())
}

/// Where a successor image's answer page lies: page 1 of its bootstrap, which
/// its launcher maps right after the gate page, and which the exec window
/// reads (`.Lfixed_answer_page`).
#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
const ANSWER_PAGE_ADDRESS: u64 = FIXED_GATE_BASE + FIXED_GATE_BYTES;

/// Why adoption refuses a successor image's answer page, each variant with
/// the failure the page causes, stated by what the exec window does with it:
/// the window reads the page for a seccomp filter install until the runtime's
/// own SIGSYS action replaces it (it is rearmed after adoption).
#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
#[derive(Clone, Copy, Debug)]
enum AnswerPageRefusal {
    /// Nothing readable is mapped at [`ANSWER_PAGE_ADDRESS`], so no page 1 of
    /// this image's bootstrap is there: the window's read of the page would
    /// fault while it blocks every signal, and Linux would end the process by
    /// SIGSEGV.
    Unmapped,
    /// The page there is readable, but its bytes are not the ones the
    /// predecessor wrote: the window answers or forwards an install by bytes
    /// its predecessor did not write.
    OtherBytes,
    /// Page 1 is not in its format (`bootstrap::answer_page_format_error`),
    /// which its predecessor's runtime never writes: the window answers or
    /// forwards an install by that page (it decides declared-or-not on the
    /// mode byte and the four errnos, and under a declared page also reads the
    /// admitted flags to answer), so the answer need not be the one its
    /// predecessor declared.
    BadFormat(&'static str),
    /// The page couldn't be made read-only after the comparison, so a page
    /// a constructor made writable would stay writable.
    StillWritable(i64),
}

#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
impl AnswerPageRefusal {
    fn into_error(self) -> io::Error {
        io::Error::other(match self {
            Self::Unmapped => format!(
                "the page at {ANSWER_PAGE_ADDRESS:#x} is not page 1 of this image's bootstrap \
                 (it is not mapped readable there): the exec window reads that page for a \
                 seccomp filter install, so until the runtime's own SIGSYS action such an \
                 install would fault there, and Linux would end the process by SIGSEGV"
            ),
            Self::OtherBytes => format!(
                "the page at {ANSWER_PAGE_ADDRESS:#x} is not page 1 of this image's bootstrap \
                 (its bytes differ from the page its predecessor wrote): the exec window answers \
                 or forwards a seccomp filter install by bytes its predecessor did not write, \
                 until the runtime's own SIGSYS action"
            ),
            Self::BadFormat(what) => format!(
                "the exec window's answer page (page 1 of this image's bootstrap) is not in its \
                 format ({what}), which its predecessor's runtime never writes: the window \
                 answers or forwards a seccomp filter install by that page, so the answer need \
                 not be the one its predecessor declared, until the runtime's own SIGSYS action"
            ),
            Self::StillWritable(rc) => format!(
                "the exec window's answer page could not be made read-only after adoption \
                 compared it ({rc}): a writable page could change its answers later"
            ),
        })
    }
}

/// A successor image's answer page, after [`adopt_mapped_page`]: mapped
/// readable at [`ANSWER_PAGE_ADDRESS`], byte for byte `expected` (the copy its record read from the bootstrap memfd), and in its
/// format, else [`AnswerPageRefusal`]; then made read-only, and a failure
/// there refuses too, since a writable page could change its answers later.
///
/// # Safety
/// The installing thread of a successor image, first in installation, with
/// the gate page published.
#[cfg(all(feature = "coordinator-rpc", feature = "rcb-clock"))]
pub(super) unsafe fn adopt_successor_answer_page(
    expected: &[u8; crate::bootstrap::SUCCESSOR_ANSWER_PAGE_BYTES],
) -> io::Result<()> {
    let mut actual = [0_u8; crate::bootstrap::SUCCESSOR_ANSWER_PAGE_BYTES];
    // The kernel copies the page, and stops short at one that isn't mapped
    // readable.
    if crate::r#unsafe::read_own_memory(ANSWER_PAGE_ADDRESS, &mut actual) != actual.len() {
        return Err(AnswerPageRefusal::Unmapped.into_error());
    }
    if actual != *expected {
        return Err(AnswerPageRefusal::OtherBytes.into_error());
    }
    if let Some(what) = crate::bootstrap::answer_page_format_error(expected) {
        return Err(AnswerPageRefusal::BadFormat(what).into_error());
    }
    // SAFETY: protection of the launcher's mapping of page 1 only.
    let rc = unsafe {
        super::raw_syscall6(
            libc::SYS_mprotect,
            [
                ANSWER_PAGE_ADDRESS,
                FIXED_GATE_BYTES,
                libc::PROT_READ as u64,
                0,
                0,
                0,
            ],
        )
    };
    if rc != 0 {
        return Err(AnswerPageRefusal::StillWritable(rc).into_error());
    }
    Ok(())
}

// Physical mechanism only. The controlled bootstrap owns this mapping and
// filter before admission; checking it does not publish either runtime owner.
#[cfg(any(
    feature = "exec-private-init",
    all(feature = "coordinator-rpc", feature = "rcb-clock")
))]
pub(super) unsafe fn verify_initial_page() -> io::Result<()> {
    let rx = unsafe {
        crate::guest::support::scan_own_maps(|line| {
            let line = core::str::from_utf8(line).ok()?;
            let mut fields = line.split_ascii_whitespace();
            let (first, end) = fields.next()?.split_once('-')?;
            let first = u64::from_str_radix(first, 16).ok()?;
            let end = u64::from_str_radix(end, 16).ok()?;
            let permissions = fields.next()?;
            (first <= FIXED_GATE_BASE && FIXED_GATE_BASE < end)
                .then_some(end >= FIXED_GATE_BASE + FIXED_GATE_BYTES && permissions == "r-xp")
        })
    };
    if rx != Some(true) {
        return Err(io::Error::other("adopted fixed gate is not private RX"));
    }
    let bytes = template()?;
    // SAFETY: unchanged legacy caller/map-protection contract above.
    unsafe { verify_initial_bytes_scalar(bytes) }.map_err(|error| io::Error::other(error.message()))
}

/// Publish the existing compiled gate at the authenticated mapped-entry cut.
///
/// No mapping, procfs, libc, allocation, syscall or Tool publication occurs.
/// This uses the SAME one-use gate selector and preparation exclusion as the
/// ordinary and GNU InitialImage routes. It does not authenticate scalar input.
///
/// # Safety
/// Only the actual mapped first-image producer may call, on its sole original
/// leader before any guest/callback/thread or asynchronous allocator entry.
/// It retains the real stopped generation, ChildOwner, sealed image backing,
/// successful exact no-replace mapping/protection ledger and host kill/wait
/// authority. The expected compiled layout/source/filter contract is joined to
/// that same physical owner, not inferred from a hash, address or this verifier.
/// FIXED_GATE_BASE names its actual complete immutable readable private RX
/// page, with no concurrent writer, remapper or alias that can mutate backing.
/// `expected` is a separately retained read-only 4096-byte reference emitted
/// from the same assembly source and independently joined to the sealed image.
/// It must not alias writable backing or the executed gate; no caller-written
/// snapshot of the executed page is admissible as an independent reference.
/// Candidate bytes may mismatch and are refused before any gate instruction is
/// executed. The inherited filter already admits only the actual qualified
/// gate/restorer coordinates and its lineage is genuinely retained. The entry
/// is spent before this call; every error is terminal without retry/reset,
/// fallback, allocation, unwind or releasing any live image/stack/TLS mapping.
/// Actual private TLS/libc and kernel state must independently be established
/// before the caller invokes ToolRegion adoption or an allocating initializer.
#[cfg(all(
    feature = "exec-private-init",
    feature = "loader-private-runtime",
    target_env = "musl"
))]
pub(super) unsafe fn adopt_mapped_initial_page(expected: &'static [u8; 4096]) -> Result<(), i32> {
    if published()
        || PREPARING
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
    {
        return Err(libc::EAGAIN);
    }
    let _preparing = Preparing;
    // Executed template may itself occupy FIXED_GATE_BASE. Do not compare it
    // with itself and call that independent verification. Producer supplies a
    // separately qualified immutable reference from the SAME assembly source.
    // This local check excludes aliases by virtual overlap; physical alias
    // immutability and source identity remain the unsafe producer's obligation.
    let first = expected.as_ptr() as usize;
    let end = first.checked_add(4096).ok_or(libc::EINVAL)?;
    if first < FIXED_GATE_BASE as usize + 4096 && (FIXED_GATE_BASE as usize) < end {
        return Err(libc::EINVAL);
    }
    let _ = template_scalar().map_err(|_| libc::EINVAL)?;
    // SAFETY: complete independent reference and retained physical contract.
    unsafe { verify_initial_bytes_scalar(expected) }.map_err(|_| libc::EINVAL)?;
    reverie_inguest_fixed_gates_published.store(1, Ordering::Release);
    Ok(())
}

pub(super) unsafe fn scalar(number: i64, args: [u64; 6]) -> i64 {
    unsafe { scalar3_or6(number, args[0], args[1], args[2], args[3], args[4], args[5]) }
}
pub(super) unsafe fn scalar3_or6(
    number: i64,
    a: u64,
    b: u64,
    c: u64,
    d: u64,
    e: u64,
    f: u64,
) -> i64 {
    unsafe { reverie_inguest_fixed_trusted_syscall(number as u64, a, b, c, d, e, f) }
}
pub(super) unsafe fn guest(number: i64, args: &[u64; 6], pkru: u32) -> GuestSyscallResult {
    // Selected before entering the guest body, which denies caller memory.
    let entry: unsafe extern "C" fn(i64, *const u64, u32) -> GuestSyscallResult =
        unsafe { std::mem::transmute(FIXED_GUEST_ENTRY as usize) };
    unsafe { entry(number, args.as_ptr(), pkru) }
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::AtomicU64;
    use std::os::unix::process::ExitStatusExt;

    use super::*;

    mod filter_install;

    // Test-only bridge into a copy whose syscall has identical low32 bits but
    // a different upper32 word. Its native interval matches the real ABI.
    core::arch::global_asm!(
        r#"
        .text
        .global reverie_inguest_fixed_gate_core_alternate
        .hidden reverie_inguest_fixed_gate_core_alternate
        .type reverie_inguest_fixed_gate_core_alternate,@function
reverie_inguest_fixed_gate_core_alternate:
        endbr64
        push r12
        mov r11, rdi
        lea r12, [rip + .Lfixed_gate_core_alternate_return]
        mov eax, 39
        jmp r11
.Lfixed_gate_core_alternate_return:
        endbr64
        pop r12
        ret
        .size reverie_inguest_fixed_gate_core_alternate, .-reverie_inguest_fixed_gate_core_alternate
"#
    );
    unsafe extern "C" {
        fn reverie_inguest_fixed_gate_core_alternate(entry: u64) -> i64;
    }

    // The branch-count harness. Its handler pauses the counter before
    // anything else and writes the resume word, with no conditional
    // branch of its own; its loop enables the counter, raises the signal
    // a given number of times with exactly one conditional branch per
    // round, then disables the counter.
    #[cfg(feature = "rcb-clock")]
    static BRANCH_FD: AtomicU64 = AtomicU64::new(0);
    #[cfg(feature = "rcb-clock")]
    static BRANCH_WORD: AtomicU64 = AtomicU64::new(0);
    #[cfg(feature = "rcb-clock")]
    static BRANCH_PID: AtomicU64 = AtomicU64::new(0);
    #[cfg(feature = "rcb-clock")]
    static BRANCH_TID: AtomicU64 = AtomicU64::new(0);
    #[cfg(feature = "rcb-clock")]
    core::arch::global_asm!(
        r#"
        .text
        .global reverie_inguest_branch_count_handler
        .hidden reverie_inguest_branch_count_handler
        .type reverie_inguest_branch_count_handler,@function
reverie_inguest_branch_count_handler:
        endbr64
        mov r8, rsi
        mov edi, dword ptr [rip + {fd}]
        mov esi, {disable}
        xor edx, edx
        mov eax, {ioctl}
        syscall
        mov rax, qword ptr [rip + {word}]
        mov qword ptr [r8 + {resume_offset}], rax
        ret
        .size reverie_inguest_branch_count_handler, .-reverie_inguest_branch_count_handler
        .global reverie_inguest_branch_count_loop
        .hidden reverie_inguest_branch_count_loop
        .type reverie_inguest_branch_count_loop,@function
reverie_inguest_branch_count_loop:
        endbr64
        push rbx
        mov rbx, rdi
        mov edi, dword ptr [rip + {fd}]
        mov esi, {enable}
        xor edx, edx
        mov eax, {ioctl}
        syscall
.Lbranch_count_round:
        mov edi, dword ptr [rip + {pid}]
        mov esi, dword ptr [rip + {tid}]
        mov edx, {signal}
        mov eax, {tgkill}
        syscall
        dec rbx
        jnz .Lbranch_count_round
        mov edi, dword ptr [rip + {fd}]
        mov esi, {disable}
        xor edx, edx
        mov eax, {ioctl}
        syscall
        pop rbx
        ret
        .size reverie_inguest_branch_count_loop, .-reverie_inguest_branch_count_loop
        "#,
        fd = sym BRANCH_FD,
        word = sym BRANCH_WORD,
        pid = sym BRANCH_PID,
        tid = sym BRANCH_TID,
        ioctl = const libc::SYS_ioctl,
        tgkill = const libc::SYS_tgkill,
        signal = const libc::SIGURG,
        enable = const super::super::PERF_EVENT_IOC_ENABLE,
        disable = const super::super::PERF_EVENT_IOC_DISABLE,
        resume_offset = const super::super::RESUME_COUNTING_OFFSET,
    );
    #[cfg(feature = "rcb-clock")]
    unsafe extern "C" {
        fn reverie_inguest_branch_count_handler();
        fn reverie_inguest_branch_count_loop(rounds: u64);
    }

    static TRAPS: AtomicU64 = AtomicU64::new(0);
    static HANDLED: AtomicBool = AtomicBool::new(false);
    struct CountAndForward;
    impl crate::dispatch::SyscallDispatcher for CountAndForward {
        fn dispatch(&self, event: &mut crate::dispatch::SyscallEvent) {
            TRAPS.fetch_add(1, Ordering::Relaxed);
            crate::dispatch::PassthroughDispatcher::new().dispatch(event);
        }
    }
    unsafe extern "C" fn note_signal(_: i32, _: *mut libc::siginfo_t, _: *mut libc::c_void) {
        HANDLED.store(true, Ordering::Release);
    }
    unsafe fn invalid_seal(address: u64) -> i64 {
        // Real kernel mprotect rejects an unsupported protection bit. This
        // reaches the actual owned-mapping rollback path, not a mocked errno.
        unsafe {
            bootstrap_call(
                libc::SYS_mprotect,
                [address, FIXED_GATE_BYTES, 0x8000_0000, 0, 0, 0],
            )
        }
    }
    unsafe fn occupy() -> i64 {
        unsafe {
            bootstrap_call(
                libc::SYS_mmap,
                [
                    FIXED_GATE_BASE,
                    FIXED_GATE_BYTES,
                    (libc::PROT_READ | libc::PROT_WRITE) as u64,
                    (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE) as u64,
                    u64::MAX,
                    0,
                ],
            )
        }
    }

    /// The native bootstrap carries a handwritten copy of this page, and
    /// adoption compares the two whole. Assemble that copy and compare every
    /// byte, so the next band added here can't leave it behind. Zone B
    /// (`tests/zone_b_no_tls.rs`) checks the native object instruction by
    /// instruction, which is the only relocatable object carrying these
    /// bytes, since this template sits in a non-executable section and the
    /// executed copy isn't read either. Because this test proves the
    /// runtime page equals that checked page, the zone-B result covers
    /// the runtime copy too.
    #[test]
    fn the_native_bootstrap_page_matches_the_template() {
        struct Removed(std::path::PathBuf);
        impl Drop for Removed {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let directory = Removed(std::env::temp_dir().join(format!(
            "reverie-gate-page-{}-{:p}",
            std::process::id(),
            &()
        )));
        std::fs::create_dir_all(&directory.0).unwrap();
        let directory = &directory.0;
        let object = directory.join("entry.o");
        // Included rather than found through a manifest directory, which
        // Buck doesn't define.
        let source = directory.join("private-entry.S");
        std::fs::write(&source, include_bytes!("../../native_exec/private-entry.S")).unwrap();
        let status = std::process::Command::new("cc")
            .arg("-c")
            .arg(&source)
            .arg("-o")
            .arg(&object)
            .status()
            .unwrap();
        assert!(status.success(), "assembling the native entry");
        let section = directory.join("gate.bin");
        let status = std::process::Command::new("objcopy")
            .args(["-O", "binary", "--only-section=.gate"])
            .arg(&object)
            .arg(&section)
            .status()
            .unwrap();
        assert!(status.success(), "extracting .gate");
        let native = std::fs::read(&section).unwrap();
        let expected = template().unwrap();
        assert_eq!(native.len(), expected.len(), "native gate page extent");
        if let Some(offset) = expected
            .iter()
            .zip(&native)
            .position(|(expected, found)| expected != found)
        {
            panic!(
                "native bootstrap gate page differs from the template at {offset:#x}: \
                 expected {:02x?}, found {:02x?}",
                &expected[offset..(offset + 16).min(expected.len())],
                &native[offset..(offset + 16).min(native.len())]
            );
        }
    }

    #[test]
    fn fixed_gate_core_template_layout() {
        let bytes = template().unwrap();
        assert_eq!(bytes.len(), 4096);
        assert_eq!(
            &bytes[0x7c..0x85],
            &[0xf3, 0x0f, 0x1e, 0xfa, 0x0f, 0x05, 0x41, 0xff, 0xe4]
        );
        assert_eq!(
            &bytes[0x300..0x30d],
            &[
                0xf3, 0x0f, 0x1e, 0xfa, 0xb8, 15, 0, 0, 0, 0x0f, 0x05, 0x0f, 0x0b
            ]
        );
        // The paused restorer: an entry at each indirect target (the
        // resume falls through, so 0x360 holds no entry), and no
        // syscall instruction of its own (it resumes through 0x80 and returns
        // through the rt_sigreturn at 0x309).
        for entry in [0x320, 0x380, 0x3a0, 0x3c0, 0x480] {
            assert_eq!(
                &bytes[entry..entry + 4],
                &[0xf3, 0x0f, 0x1e, 0xfa],
                "{entry:#x}"
            );
        }
        assert!(
            !bytes[0x30d..0x500]
                .windows(2)
                .any(|pair| pair == [0x0f, 0x05])
        );
    }

    /// The exec window's bands. The handler sits after the paused clock,
    /// whose failure exit ends before 0x500, and the page holds code only:
    /// the classification is a compare chain, the default action is built
    /// on the handler's stack, and the pass action lives in the answer
    /// page, because the zone-B checker decodes the native copy of this
    /// page whole and refuses bytes that aren't instructions.
    #[test]
    fn fixed_window_bands_layout() {
        let bytes = template().unwrap();
        assert_eq!(&bytes[0x500..0x504], &[0xf3, 0x0f, 0x1e, 0xfa]);
        assert_eq!(super::super::FIXED_WINDOW_HANDLER, FIXED_GATE_BASE + 0x500);
        assert_eq!(super::super::FIXED_WINDOW_TERMINAL, FIXED_GATE_BASE + 0xa00);
        assert_eq!(
            super::super::FIXED_WINDOW_PASS_ACTION,
            FIXED_GATE_BASE + FIXED_GATE_BYTES + crate::bootstrap::ANSWER_PASS_ACTION_OFFSET as u64
        );
        // The handler issues syscalls only through the native gate; the
        // terminal path holds the one deliberate trap, and nothing but
        // trap padding follows it.
        let syscalls = |range: core::ops::Range<usize>| {
            bytes[range]
                .windows(2)
                .filter(|pair| *pair == [0x0f, 0x05])
                .count()
        };
        assert_eq!(syscalls(0x500..0xa00), 0);
        assert_eq!(syscalls(0xa00..0xa80), 1);
        assert!(bytes[0xa80..].iter().all(|byte| *byte == 0xcc));
    }

    /// A kernel `struct sigaction` with an 8-byte mask, as `rt_sigaction` reads it.
    #[repr(C)]
    #[derive(Default)]
    struct KernelSigaction {
        handler: u64,
        flags: u64,
        restorer: u64,
        mask: u64,
    }

    extern "C" fn window_test_handler(_: i32) {}

    /// Ends this process with `code` through a trapped, forwarded exit_group:
    /// a call the test expected to end the process returned.
    fn window_exit(code: i64) -> ! {
        unsafe { libc::syscall(libc::SYS_exit_group, code) };
        std::process::abort()
    }

    /// Runs `body` in a forked child left as a launcher leaves a new image in
    /// the exec window: the page published, the window action for SIGSYS, and
    /// the lineage filter over the fixed gates and restorer. Returns the
    /// child's wait status. The filter is built before the fork, so the child
    /// allocates nothing.
    fn in_exec_window(body: fn()) -> i32 {
        let mut filter = crate::seccomp::SeccompFilter::for_trusted_gates_with_signal_return(
            crate::seccomp::TrustedGate {
                syscall_ip: FIXED_GATE_BASE + 0x80,
                return_ip: FIXED_GATE_BASE + 0x82,
            },
            crate::seccomp::TrustedGate {
                syscall_ip: FIXED_GATE_BASE + 0x200,
                return_ip: FIXED_GATE_BASE + 0x202,
            },
            Some(super::super::FIXED_SIGNAL_RESTORER_RETURN_IP),
        )
        .unwrap();
        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            unsafe {
                // The deliberate SIGSYS deaths must not invoke a core-dump helper.
                libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
                if prepare().is_err() {
                    libc::_exit(90);
                }
                let unblock: u64 = 1 << (libc::SIGSYS - 1);
                if super::super::raw_syscall6(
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
                let pass = super::super::window_pass_sigaction();
                if super::super::raw_syscall6(
                    libc::SYS_rt_sigaction,
                    [libc::SIGSYS as u64, (&raw const pass) as u64, 0, 8, 0, 0],
                ) != 0
                {
                    libc::_exit(92);
                }
                if filter.install().is_err() {
                    libc::_exit(93);
                }
            }
            body();
            window_exit(0);
        }
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        status
    }

    /// libc's own call sites are outside the gates, so every call below traps
    /// and the window handler forwards it with its arguments and result.
    fn window_forwards() {
        unsafe {
            let pid = libc::getpid();
            if i64::from(pid) != super::super::raw_syscall6(libc::SYS_getpid, [0; 6]) {
                window_exit(10);
            }
            let fd = libc::syscall(libc::SYS_memfd_create, c"fixed-window".as_ptr(), 0);
            if fd < 0 {
                window_exit(11);
            }
            // Arguments four and five (pwrite64/pread64 at a nonzero offset).
            let marker = 0x5eed_1234_abcd_0042_u64;
            if libc::syscall(libc::SYS_pwrite64, fd, (&raw const marker), 8, 4096) != 8 {
                window_exit(12);
            }
            let mut back = 0_u64;
            if libc::syscall(libc::SYS_pread64, fd, (&raw mut back), 8, 4096) != 8 || back != marker
            {
                window_exit(13);
            }
            // An error is the call's own, as Linux gives it.
            if libc::syscall(libc::SYS_close, -1) != -1 || *libc::__errno_location() != libc::EBADF
            {
                window_exit(14);
            }
            // SIG_IGN for another signal is forwarded.
            let ignore = KernelSigaction {
                handler: libc::SIG_IGN as u64,
                ..Default::default()
            };
            if libc::syscall(
                libc::SYS_rt_sigaction,
                libc::SIGUSR1,
                (&raw const ignore),
                0,
                8,
            ) != 0
            {
                window_exit(15);
            }
            // A query is forwarded, also for SIGSYS: its action is the window's.
            let mut current = KernelSigaction::default();
            if libc::syscall(
                libc::SYS_rt_sigaction,
                libc::SIGSYS,
                0,
                (&raw mut current),
                8,
            ) != 0
                || current.handler != super::super::FIXED_WINDOW_HANDLER
            {
                window_exit(16);
            }
            let mut old: libc::stack_t = core::mem::zeroed();
            if libc::syscall(libc::SYS_sigaltstack, 0, (&raw mut old)) != 0 {
                window_exit(17);
            }
            // A handler for SIGKILL is Linux's own refusal (EINVAL), forwarded.
            let handler = KernelSigaction {
                handler: window_test_handler as *const () as u64,
                ..Default::default()
            };
            if libc::syscall(
                libc::SYS_rt_sigaction,
                libc::SIGKILL,
                (&raw const handler),
                0,
                8,
            ) != -1
                || *libc::__errno_location() != libc::EINVAL
            {
                window_exit(18);
            }
        }
    }

    fn window_sets_an_alternate_stack() {
        let mut area = [0_u8; 4096];
        let stack = libc::stack_t {
            ss_sp: area.as_mut_ptr().cast(),
            ss_flags: 0,
            ss_size: area.len(),
        };
        unsafe { libc::syscall(libc::SYS_sigaltstack, (&raw const stack), 0) };
        window_exit(20);
    }

    fn window_installs_a_handler() {
        let handler = KernelSigaction {
            handler: window_test_handler as *const () as u64,
            ..Default::default()
        };
        unsafe {
            libc::syscall(
                libc::SYS_rt_sigaction,
                libc::SIGUSR1,
                (&raw const handler),
                0,
                8,
            )
        };
        window_exit(21);
    }

    fn window_sets_a_sigsys_action() {
        let ignore = KernelSigaction {
            handler: libc::SIG_IGN as u64,
            ..Default::default()
        };
        unsafe {
            libc::syscall(
                libc::SYS_rt_sigaction,
                libc::SIGSYS,
                (&raw const ignore),
                0,
                8,
            )
        };
        window_exit(22);
    }

    fn window_traces() {
        unsafe { libc::syscall(libc::SYS_ptrace, libc::PTRACE_TRACEME, 0, 0, 0) };
        window_exit(23);
    }

    fn window_forks() {
        unsafe { libc::syscall(libc::SYS_fork) };
        window_exit(24);
    }

    fn window_pauses() {
        unsafe { libc::syscall(libc::SYS_pause, 0, 0, 0, 0, 0, 0) };
        window_exit(26);
    }

    fn window_suspends() {
        unsafe { libc::syscall(libc::SYS_rt_sigsuspend, 0, 0, 0, 0, 0, 0) };
        window_exit(26);
    }

    fn window_clones() {
        unsafe { libc::syscall(libc::SYS_clone, 0, 0, 0, 0, 0, 0) };
        window_exit(26);
    }

    fn window_vforks() {
        unsafe { libc::syscall(libc::SYS_vfork, 0, 0, 0, 0, 0, 0) };
        window_exit(26);
    }

    fn window_execs() {
        unsafe { libc::syscall(libc::SYS_execve, 0, 0, 0, 0, 0, 0) };
        window_exit(26);
    }

    fn window_execs_at() {
        unsafe { libc::syscall(libc::SYS_execveat, 0, 0, 0, 0, 0, 0) };
        window_exit(26);
    }

    fn window_clones3() {
        unsafe { libc::syscall(libc::SYS_clone3, 0, 0, 0, 0, 0, 0) };
        window_exit(26);
    }

    fn window_compares() {
        unsafe { libc::syscall(libc::SYS_kcmp, 0, 0, 0, 0, 0, 0) };
        window_exit(26);
    }

    fn window_sigreturns() {
        unsafe { libc::syscall(libc::SYS_rt_sigreturn, 0, 0, 0, 0, 0, 0) };
        window_exit(26);
    }

    fn window_changes_its_mask() {
        // Block SIGUSR1, then read the mask back: the change must survive
        // sigreturn, and the query must show the guest's mask rather than
        // the handler's.
        let bit = 1_u64 << (libc::SIGUSR1 - 1);
        let mut old = u64::MAX;
        let rc = unsafe {
            libc::syscall(
                libc::SYS_rt_sigprocmask,
                libc::SIG_BLOCK,
                &raw const bit,
                &raw mut old,
                8,
            )
        };
        if rc != 0 || old & bit != 0 || old == u64::MAX {
            window_exit(31);
        }
        let mut now = 0_u64;
        let rc = unsafe {
            libc::syscall(
                libc::SYS_rt_sigprocmask,
                libc::SIG_BLOCK,
                0,
                &raw mut now,
                8,
            )
        };
        window_exit(i64::from(rc != 0 || now & bit == 0) * 32);
    }

    fn window_tries_x32() {
        // x32 rt_sigaction (512) must answer ENOSYS, not replace SIGSYS;
        // the same for an x32 number that reuses its 64-bit number.
        for nr in [0x4000_0000_i64 | 512, 0x4000_0000 | libc::SYS_fork] {
            let rc = unsafe { libc::syscall(nr, libc::SIGSYS, 0, 0, 8) };
            if rc != -1 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOSYS) {
                window_exit(33);
            }
        }
        window_exit(0);
    }

    fn window_unmaps_its_pages() {
        // Neither page is the guest's to remap, in any of the four ways.
        let gate = FIXED_GATE_BASE;
        let cases: [(i64, [u64; 6]); 7] = [
            (libc::SYS_munmap, [gate, 4096, 0, 0, 0, 0]),
            (libc::SYS_munmap, [gate - 4096, 8192, 0, 0, 0, 0]),
            (libc::SYS_mprotect, [gate + 4096, 4096, 3, 0, 0, 0]),
            (
                libc::SYS_mmap,
                [gate, 4096, 3, 0x22 | libc::MAP_FIXED as u64, u64::MAX, 0],
            ),
            (libc::SYS_mremap, [gate, 4096, 4096, 0, 0, 0]),
            (libc::SYS_pkey_mprotect, [gate, 4096, 3, 0, 0, 0]),
            (
                libc::SYS_shmat,
                [0, gate + 4096, libc::SHM_REMAP as u64, 0, 0, 0],
            ),
        ];
        for (nr, a) in cases {
            let rc = unsafe { libc::syscall(nr, a[0], a[1], a[2], a[3], a[4], a[5]) };
            if rc != -1 || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
                window_exit(34);
            }
        }
        // An ordinary mapping elsewhere still works.
        let rc = unsafe { libc::syscall(libc::SYS_mmap, 0, 4096, 3, 0x22, -1, 0) };
        window_exit(i64::from(rc <= 0) * 35);
    }

    fn window_receives_a_user_sigsys() {
        unsafe { libc::syscall(libc::SYS_kill, libc::getpid(), libc::SIGSYS) };
        window_exit(25);
    }

    /// The exec window handler forwards an ordinary call unchanged and ends
    /// the process by SIGSYS on the terminal path for each call it must not
    /// forward; a SIGSYS that is not a seccomp trap gets its native default.
    #[test]
    fn fixed_window_handler_forwards_and_ends_on_the_terminal_path() {
        for (name, body) in [
            ("a signal-mask change", window_changes_its_mask as fn()),
            ("x32 calls", window_tries_x32),
            ("remapping the window's pages", window_unmaps_its_pages),
        ] {
            let status = in_exec_window(body);
            assert!(
                libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
                "{name}: status {status:#x}"
            );
        }
        let status = in_exec_window(window_forwards);
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "forwarding child: status {status:#x}"
        );
        for (name, body) in [
            (
                "a new alternate stack",
                window_sets_an_alternate_stack as fn(),
            ),
            ("a handler install", window_installs_a_handler),
            ("an action for SIGSYS", window_sets_a_sigsys_action),
            ("ptrace", window_traces),
            ("fork", window_forks),
            ("pause", window_pauses),
            ("rt_sigsuspend", window_suspends),
            ("clone", window_clones),
            ("vfork", window_vforks),
            ("execve", window_execs),
            ("execveat", window_execs_at),
            ("clone3", window_clones3),
            ("kcmp", window_compares),
            ("rt_sigreturn", window_sigreturns),
            (
                "a SIGSYS that is not a seccomp trap",
                window_receives_a_user_sigsys,
            ),
        ] {
            let status = in_exec_window(body);
            assert!(
                libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGSYS,
                "{name}: status {status:#x}"
            );
        }
    }

    /// An allow-everything program for the filter installs in the window
    /// (`filter_install`).
    const ALLOW_EVERYTHING: libc::sock_filter = libc::sock_filter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: libc::SECCOMP_RET_ALLOW,
    };

    /// Queries are forwarded with their answers: SECCOMP_GET_ACTION_AVAIL,
    /// SECCOMP_GET_NOTIF_SIZES, and an operation Linux does not know (EINVAL).
    fn window_forwards_seccomp_queries() {
        unsafe {
            let trap = libc::SECCOMP_RET_TRAP;
            let avail = libc::SECCOMP_GET_ACTION_AVAIL;
            if libc::syscall(libc::SYS_seccomp, avail, 0, (&raw const trap)) != 0 {
                window_exit(33);
            }
            let mut sizes = [0_u16; 3];
            let notif = libc::SECCOMP_GET_NOTIF_SIZES;
            if libc::syscall(libc::SYS_seccomp, notif, 0, sizes.as_mut_ptr()) != 0 || sizes[0] == 0
            {
                window_exit(34);
            }
            if libc::syscall(libc::SYS_seccomp, 4, 0, 0) != -1
                || *libc::__errno_location() != libc::EINVAL
            {
                window_exit(35);
            }
        }
    }

    /// Another prctl option is forwarded: PR_GET_SECCOMP answers 2, the filter
    /// mode the window's filter put the process in.
    fn window_forwards_another_prctl_option() {
        if unsafe { libc::syscall(libc::SYS_prctl, libc::PR_GET_SECCOMP, 0, 0, 0, 0) } != 2 {
            window_exit(36);
        }
    }

    /// The paused clock's fixed restorer resumes the counter a frame names,
    /// and only for a frame that carries the resume marker: on a disabled
    /// software counter of the test's own thread (task clock), in a forked
    /// child, whose SIGURG handler writes one word into each frame's siginfo
    /// tail before it returns through the restorer.
    #[test]
    fn fixed_paused_restorer_resumes_only_a_marked_frame() {
        static WORD: AtomicU64 = AtomicU64::new(0);
        unsafe extern "C" fn mark(_: i32, info: *mut libc::siginfo_t, _: *mut libc::c_void) {
            unsafe {
                info.cast::<u8>()
                    .add(super::super::RESUME_COUNTING_OFFSET)
                    .cast::<u64>()
                    .write_unaligned(WORD.load(Ordering::SeqCst))
            };
        }
        // The counter's count after the restorer returned and some work ran:
        // 0 while it stays paused; u64::MAX if it cannot be read.
        unsafe fn count_after_work(fd: i64) -> u64 {
            let mut spin = 0_u64;
            for step in 0..2_000_000_u64 {
                spin = std::hint::black_box(spin.wrapping_add(step));
            }
            let mut value = 0_u64;
            let read = unsafe {
                super::super::raw_syscall6(
                    libc::SYS_read,
                    [fd as u64, (&raw mut value) as u64, 8, 0, 0, 0],
                )
            };
            if read == 8 { value } else { u64::MAX }
        }
        // Raises SIGURG with `word` in its frame; the count afterwards.
        unsafe fn raise_with(word: u64, fd: i64) -> u64 {
            WORD.store(word, Ordering::SeqCst);
            if unsafe { crate::signal::raw_raise(libc::SIGURG) }.is_err() {
                return u64::MAX;
            }
            unsafe { count_after_work(fd) }
        }
        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            // No panic or allocation in the child: report by exit status.
            let status = unsafe {
                // perf_event_attr, version 0 (64 bytes): PERF_TYPE_SOFTWARE,
                // PERF_COUNT_SW_TASK_CLOCK, created disabled, user time only.
                let mut attr = [0_u64; 8];
                attr[0] = 1 | (64 << 32);
                attr[1] = 1;
                attr[5] = 1 | (1 << 5) | (1 << 6);
                let fd = super::super::raw_syscall6(
                    libc::SYS_perf_event_open,
                    [attr.as_ptr() as u64, 0, u64::MAX, u64::MAX, 8, 0],
                );
                let action = crate::signal::KernelSigaction {
                    handler: mark as *const () as u64,
                    flags: (libc::SA_SIGINFO | crate::signal::SA_RESTORER) as u64,
                    restorer: super::super::FIXED_PAUSED_SIGNAL_RESTORER_ENTRY,
                    mask: 0,
                };
                if prepare().is_err()
                    || fd < 0
                    || crate::signal::raw_sigaction(libc::SIGURG, Some(&action), None).is_err()
                {
                    2
                } else if raise_with(0, fd) != 0 {
                    3
                } else if raise_with(fd as u64, fd) != 0 {
                    4
                } else if !(1..u64::MAX).contains(&raise_with(
                    super::super::resume_counting_word(fd as i32),
                    fd,
                )) {
                    5
                } else {
                    0
                }
            };
            unsafe { libc::_exit(status) };
        }
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        assert!(libc::WIFEXITED(status), "{status:#x}");
        assert_eq!(
            libc::WEXITSTATUS(status),
            0,
            "2 setup, 3 an unmarked frame resumed, 4 a word without the marker resumed, \
             5 a marked frame left the counter paused"
        );
    }

    /// No conditional branch runs between the resume and `rt_sigreturn`.
    /// A static checker can't see that mistake, since a plain conditional
    /// there follows every zone-B rule, so this counts real retired
    /// conditional branches over many marked returns. The harness loop
    /// retires exactly one per round; the page as shipped must add none,
    /// an unmarked frame must stay paused, and the planted page, whose
    /// resumed tail branches directly instead of selecting in r12, must
    /// count twice as much. The failure mode also proves the message the
    /// page pushes from constants, byte for byte.
    #[cfg(feature = "rcb-clock")]
    #[cfg_attr(
        fbcode_build,
        ignore = "fbsource-disabled: sandcastle-env: needs exact PMU branch counts"
    )]
    #[test]
    fn the_paused_restorer_retires_no_conditional_branch_after_the_resume() {
        const CHILD: &str = "REVERIE_FIXED_GATE_BRANCH_COUNT_CHILD";
        const ROUNDS: u64 = 20_000;
        if let Some(mode) = std::env::var_os(CHILD) {
            let mode = mode.to_str().unwrap().to_owned();
            // A private copy of the template, so the planted tail doesn't
            // touch the published page.
            let mut bytes = template().unwrap().to_vec();
            if mode == "conditional" {
                // test rax,rax; jne failed (0x3c0); jmp return (0x3a0).
                bytes[0x380..0x3a0].fill(0xcc);
                bytes[0x380..0x38b].copy_from_slice(&[
                    0xf3, 0x0f, 0x1e, 0xfa, 0x48, 0x85, 0xc0, 0x75, 0x37, 0xeb, 0x15,
                ]);
            }
            let page = unsafe {
                let page = super::super::raw_syscall6(
                    libc::SYS_mmap,
                    [
                        0,
                        4096,
                        (libc::PROT_READ | libc::PROT_WRITE) as u64,
                        (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64,
                        u64::MAX,
                        0,
                    ],
                );
                assert!(page > 0, "mmap the page copy: {page}");
                ptr::copy_nonoverlapping(bytes.as_ptr(), page as *mut u8, bytes.len());
                assert_eq!(
                    super::super::raw_syscall6(
                        libc::SYS_mprotect,
                        [
                            page as u64,
                            4096,
                            (libc::PROT_READ | libc::PROT_EXEC) as u64,
                            0,
                            0,
                            0,
                        ],
                    ),
                    0
                );
                page as u64
            };
            let clock = unsafe {
                reverie::InGuestRcbCounter::current_thread_disabled_with_syscall_gate(
                    super::super::raw_syscall6,
                )
            }
            .unwrap_or_else(|errno| {
                // The gated CI row probes for an exact counter first, so
                // this is the Cargo path on a host that hasn't got one.
                eprintln!("NO-COUNTER {errno:?}");
                std::process::exit(77)
            });
            let fd = clock.descriptor();
            BRANCH_FD.store(fd as u64, Ordering::SeqCst);
            BRANCH_PID.store(
                unsafe { super::super::raw_syscall6(libc::SYS_getpid, [0; 6]) } as u64,
                Ordering::SeqCst,
            );
            BRANCH_TID.store(
                unsafe { super::super::raw_syscall6(libc::SYS_gettid, [0; 6]) } as u64,
                Ordering::SeqCst,
            );
            BRANCH_WORD.store(
                match mode.as_str() {
                    "unmarked" => 0,
                    "bad-descriptor" => {
                        // A number this process just closed, under the marker.
                        let closed = unsafe { libc::dup(fd) };
                        assert!(closed >= 0);
                        assert_eq!(unsafe { libc::close(closed) }, 0);
                        super::super::resume_counting_word(closed)
                    }
                    _ => super::super::resume_counting_word(fd),
                },
                Ordering::SeqCst,
            );
            let action = crate::signal::KernelSigaction {
                handler: reverie_inguest_branch_count_handler as *const () as u64,
                flags: (libc::SA_SIGINFO | crate::signal::SA_RESTORER) as u64,
                restorer: page + 0x320,
                mask: 0,
            };
            unsafe { crate::signal::raw_sigaction(libc::SIGURG, Some(&action), None) }.unwrap();
            unsafe {
                reverie_inguest_branch_count_loop(if mode == "bad-descriptor" { 1 } else { ROUNDS })
            };
            assert_ne!(mode, "bad-descriptor", "the failure path returned");
            let branches = unsafe { clock.read_paused_once() }.unwrap();
            println!("BRANCHES {branches}");
            std::process::exit(0);
        }
        let run = |mode: &str| {
            std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "trap::fixed_gates::tests::the_paused_restorer_retires_no_conditional_branch_after_the_resume",
                    "--include-ignored",
                    "--nocapture",
                ])
                .env(CHILD, mode)
                .output()
                .unwrap()
        };
        let branches = |mode: &str| {
            let output = run(mode);
            assert!(output.status.success(), "{mode} {output:?}");
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .find_map(|line| line.split_once("BRANCHES ")?.1.trim().parse::<u64>().ok())
                .unwrap_or_else(|| panic!("{mode} printed no count: {output:?}"))
        };
        let exact = run("exact");
        if exact.status.code() == Some(77) {
            // A named skip past libtest's capture, so counted runners
            // report it skipped rather than passed. The PMU-gated CI
            // target probes first and runs this case on its own, one
            // test thread, wherever the probe measures a counter.
            let reason = String::from_utf8_lossy(&exact.stderr);
            let reason = reason.trim();
            assert!(
                std::env::var_os("REVERIE_FORBID_SKIPS").is_none_or(|value| value != "1"),
                "the branch-count test cannot run and REVERIE_FORBID_SKIPS forbids skips: {reason}"
            );
            let line = format!(
                "\nREVERIE_SKIP: trap::fixed_gates::tests::the_paused_restorer_retires_no_conditional_branch_after_the_resume: no exact retired-branch counter on this host ({reason})\n"
            );
            let mut rest = line.as_bytes();
            while !rest.is_empty() {
                let written =
                    unsafe { libc::write(libc::STDERR_FILENO, rest.as_ptr().cast(), rest.len()) };
                assert!(written > 0, "write the named skip");
                rest = &rest[written as usize..];
            }
            return;
        }
        assert!(exact.status.success(), "exact {exact:?}");
        assert_eq!(
            String::from_utf8_lossy(&exact.stdout)
                .lines()
                .find_map(|line| line.split_once("BRANCHES ")?.1.trim().parse::<u64>().ok()),
            Some(ROUNDS),
            "one loop branch per round: {exact:?}"
        );
        assert_eq!(branches("unmarked"), 0, "an unmarked frame stays paused");
        assert_eq!(
            branches("conditional"),
            2 * ROUNDS,
            "the planted conditional after the resume must count"
        );
        let failed = run("bad-descriptor");
        assert_eq!(failed.status.code(), Some(113), "{failed:?}");
        assert_eq!(
            failed.stderr,
            b"reverie-inguest: a paused guest clock boundary ioctl failed, so the exact clock is lost; ending the run\n",
            "the message pushed from constants"
        );
    }

    #[test]
    fn fixed_gate_core_physical_subprocesses() {
        const CHILD: &str = "REVERIE_FIXED_GATE_CORE_CHILD";
        if let Some(mode) = std::env::var_os(CHILD) {
            // Deliberate RX fault must not invoke a host core-dump helper.
            assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) }, 0);
            assert!(!published());
            assert_eq!(super::super::fixed_gate_region(), None);
            let legacy = super::super::trusted_gate();
            assert_ne!(legacy.syscall_ip, FIXED_GATE_BASE + 0x80);
            match mode.to_str().unwrap() {
                "collision" => unsafe {
                    assert_eq!(occupy(), FIXED_GATE_BASE as i64);
                    ptr::write_volatile(FIXED_GATE_BASE as *mut u64, 0x1234_5678_9abc_def0);
                    assert_eq!(prepare().unwrap_err().raw_os_error(), Some(libc::EEXIST));
                    assert!(!published());
                    assert_eq!(
                        ptr::read_volatile(FIXED_GATE_BASE as *const u64),
                        0x1234_5678_9abc_def0
                    );
                    assert_eq!(super::super::trusted_gate(), legacy);
                    assert_eq!(
                        bootstrap_call(
                            libc::SYS_munmap,
                            [FIXED_GATE_BASE, FIXED_GATE_BYTES, 0, 0, 0, 0]
                        ),
                        0
                    );
                },
                "seal-failure" => unsafe {
                    assert_eq!(
                        prepare_with_sealer(invalid_seal)
                            .unwrap_err()
                            .raw_os_error(),
                        Some(libc::EINVAL)
                    );
                    assert!(!published());
                    assert_eq!(super::super::trusted_gate(), legacy);
                    // Exact re-reservation proves rollback released our page.
                    assert_eq!(occupy(), FIXED_GATE_BASE as i64);
                    assert_eq!(
                        bootstrap_call(
                            libc::SYS_munmap,
                            [FIXED_GATE_BASE, FIXED_GATE_BYTES, 0, 0, 0, 0]
                        ),
                        0
                    );
                },
                "rx-write" => unsafe {
                    prepare().unwrap();
                    ptr::write_volatile(FIXED_GATE_BASE as *mut u8, 0);
                    panic!("fixed RX page accepted a CPU write");
                },
                "forward" => unsafe {
                    prepare().unwrap();
                    let mapped = std::slice::from_raw_parts(
                        FIXED_GATE_BASE as *const u8,
                        FIXED_GATE_BYTES as usize,
                    );
                    assert_eq!(mapped, template().unwrap());
                    assert!(published());
                    assert_eq!(
                        super::super::fixed_gate_region(),
                        Some((FIXED_GATE_BASE, FIXED_GATE_BASE + FIXED_GATE_BYTES))
                    );
                    assert_eq!(
                        super::super::trusted_gate(),
                        crate::seccomp::TrustedGate {
                            syscall_ip: FIXED_GATE_BASE + 0x80,
                            return_ip: FIXED_GATE_BASE + 0x82,
                        }
                    );
                    assert_eq!(
                        super::super::guest_syscall_gate(),
                        crate::seccomp::TrustedGate {
                            syscall_ip: FIXED_GATE_BASE + 0x200,
                            return_ip: FIXED_GATE_BASE + 0x202,
                        }
                    );
                    assert_eq!(crate::signal::signal_restorer(), FIXED_GATE_BASE + 0x300);
                    assert_eq!(
                        crate::signal::signal_restorer_return_ip(),
                        FIXED_GATE_BASE + 0x30b
                    );
                    // Publication is idempotent, never an attempt to replace/adopt.
                    prepare().unwrap();
                    let pid = super::super::raw_syscall6(libc::SYS_getpid, [0; 6]);
                    assert!(pid > 0);
                    assert_eq!(super::super::raw_syscall3(libc::SYS_getpid, 0, 0, 0), pid);
                    let scalar = super::super::raw_syscall6_with_result(
                        libc::SYS_close,
                        [u64::MAX, 0, 0, 0, 0, 0],
                        None,
                    );
                    assert_eq!(scalar.result, -i64::from(libc::EBADF));
                    assert_eq!(scalar.pkru, None);
                    // Nonzero fd and offset exercise arguments five and six.
                    let fd = super::super::raw_syscall6(
                        libc::SYS_memfd_create,
                        [c"fixed-gate-core".as_ptr() as u64, 0, 0, 0, 0, 0],
                    );
                    assert!(fd >= 0);
                    assert_eq!(
                        super::super::raw_syscall3(libc::SYS_ftruncate, fd as u64, 8192, 0),
                        0
                    );
                    let marker = 0xabc0_1234_5678_def9_u64;
                    assert_eq!(
                        super::super::raw_syscall6(
                            libc::SYS_pwrite64,
                            [fd as u64, (&raw const marker) as u64, 8, 4096, 0, 0]
                        ),
                        8
                    );
                    let args = [
                        0,
                        4096,
                        (libc::PROT_READ | libc::PROT_WRITE) as u64,
                        libc::MAP_PRIVATE as u64,
                        fd as u64,
                        4096,
                    ];
                    let address = super::super::raw_syscall6(libc::SYS_mmap, args);
                    assert!(address > 0);
                    assert_eq!(ptr::read_volatile(address as *const u64), marker);
                    assert_eq!(
                        super::super::raw_syscall3(libc::SYS_munmap, address as u64, 4096, 0),
                        0
                    );
                    let caps = std::arch::x86_64::__cpuid_count(7, 0);
                    if caps.ecx & (1 << 4) != 0 {
                        let caller: u32;
                        core::arch::asm!("xor ecx,ecx", "rdpkru", out("eax") caller, out("ecx") _, out("edx") _, options(nostack));
                        // Deny the unused highest key; caller rights must reopen.
                        let guest = caller | (3 << 30);
                        let returned = super::super::raw_syscall6_with_result(
                            libc::SYS_close,
                            [u64::MAX, 0, 0, 0, 0, 0],
                            Some(guest),
                        );
                        assert_eq!(returned.result, -i64::from(libc::EBADF));
                        assert_eq!(returned.pkru, Some(guest));
                        assert_eq!(
                            super::super::raw_syscall6_with_pkru(libc::SYS_getpid, [0; 6], guest),
                            pid
                        );
                        let address = super::super::raw_syscall6_with_result(
                            libc::SYS_mmap,
                            args,
                            Some(guest),
                        );
                        assert!(address.result > 0);
                        assert_eq!(address.pkru, Some(guest));
                        assert_eq!(ptr::read_volatile(address.result as *const u64), marker);
                        assert_eq!(
                            super::super::raw_syscall3(
                                libc::SYS_munmap,
                                address.result as u64,
                                4096,
                                0
                            ),
                            0
                        );
                        let restored: u32;
                        core::arch::asm!("xor ecx,ecx", "rdpkru", out("eax") restored, out("ecx") _, out("edx") _, options(nostack));
                        assert_eq!(restored, caller);
                    }
                    assert_eq!(
                        super::super::raw_syscall3(libc::SYS_close, fd as u64, 0, 0),
                        0
                    );
                    // Prepare the physical high-word negative before TSYNC.
                    let alternate = FIXED_GATE_BASE + (1_u64 << 32);
                    assert_eq!(
                        super::super::raw_syscall6(
                            libc::SYS_mmap,
                            [
                                alternate,
                                FIXED_GATE_BYTES,
                                (libc::PROT_READ | libc::PROT_WRITE) as u64,
                                (libc::MAP_PRIVATE
                                    | libc::MAP_ANONYMOUS
                                    | libc::MAP_FIXED_NOREPLACE)
                                    as u64,
                                u64::MAX,
                                0
                            ]
                        ),
                        alternate as i64
                    );
                    for (offset, byte) in template().unwrap().iter().enumerate() {
                        ptr::write_volatile((alternate as *mut u8).add(offset), *byte);
                    }
                    assert_eq!(
                        super::super::raw_syscall3(
                            libc::SYS_mprotect,
                            alternate,
                            FIXED_GATE_BYTES,
                            (libc::PROT_READ | libc::PROT_EXEC) as u64
                        ),
                        0
                    );
                    let config = crate::lifecycle::RuntimeConfig {
                        use_alt_stack: true,
                        restrict_signal_return: true,
                    };
                    crate::install(
                        Box::new(CountAndForward),
                        &crate::lifecycle::InProcessSeccomp,
                        &config,
                    )
                    .unwrap();
                    assert_eq!(super::super::raw_syscall6(libc::SYS_getpid, [0; 6]), pid);
                    let before = TRAPS.load(Ordering::Relaxed);
                    // Deliberate OLD DSO gate: it must now trap exactly once.
                    assert_eq!(bootstrap_call(libc::SYS_getpid, [0; 6]), pid);
                    assert_eq!(TRAPS.load(Ordering::Relaxed), before + 1);
                    let before = TRAPS.load(Ordering::Relaxed);
                    assert_eq!(
                        reverie_inguest_fixed_gate_core_alternate(alternate + 0x7c),
                        pid
                    );
                    assert_eq!(
                        TRAPS.load(Ordering::Relaxed),
                        before + 1,
                        "matching low32 bits must not admit a different high32 word"
                    );
                    assert_eq!(
                        super::super::raw_syscall3(
                            libc::SYS_munmap,
                            alternate,
                            FIXED_GATE_BYTES,
                            0
                        ),
                        0
                    );
                    crate::signal::install_runtime_handler(libc::SIGURG, note_signal, 0).unwrap();
                    crate::signal::raw_raise(libc::SIGURG).unwrap();
                    assert!(HANDLED.load(Ordering::Acquire));
                    let child = super::super::raw_syscall6(libc::SYS_fork, [0; 6]);
                    assert!(child >= 0);
                    if child == 0 {
                        assert!(published());
                        assert_eq!(
                            super::super::trusted_gate().syscall_ip,
                            FIXED_GATE_BASE + 0x80
                        );
                        super::super::raw_syscall3(libc::SYS_exit_group, 42, 0, 0);
                        panic!("fixed child exit_group returned");
                    }
                    let mut status = 0;
                    assert_eq!(libc::waitpid(child as i32, &mut status, 0), child as i32);
                    assert!(libc::WIFEXITED(status));
                    assert_eq!(libc::WEXITSTATUS(status), 42);
                    // TSYNC affects libtest's other threads too. The fixture's
                    // installed handlers have permanent lifetime; do not return
                    // into unrelated harness/TLS teardown after these assertions.
                    // FullTool's normal-exit regression is separate and unchanged.
                    super::super::raw_syscall3(libc::SYS_exit_group, 0, 0, 0);
                    panic!("fixed fixture exit_group returned");
                },
                other => panic!("unknown fixed gate core child {other}"),
            }
            return;
        }
        for mode in ["collision", "seal-failure", "rx-write", "forward"] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "trap::fixed_gates::tests::fixed_gate_core_physical_subprocesses",
                    "--nocapture",
                ])
                .env(CHILD, mode)
                .output()
                .unwrap();
            if mode == "rx-write" {
                assert_eq!(
                    output.status.signal(),
                    Some(libc::SIGSEGV),
                    "{mode} {output:?}"
                );
            } else {
                assert!(output.status.success(), "{mode} {output:?}");
            }
        }
    }
}
