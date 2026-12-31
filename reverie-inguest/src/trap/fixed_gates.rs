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
    .org \begin + 4096, 0xcc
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
    #[cfg(feature = "exec-private-init")]
    MappedBytes,
}
impl GateError {
    fn message(self) -> &'static str {
        match self {
            Self::TemplateExtent => "fixed gate template has an invalid extent",
            Self::Entry => "fixed gate entry lacks ENDBR64",
            Self::SyscallOffset => "fixed gate syscall has an invalid offset",
            Self::ReturnBytes => "fixed gate return/restorer has invalid bytes",
            #[cfg(feature = "exec-private-init")]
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
    // SAFETY: same exact permanent checked extent, no allocation or copy.
    Ok(unsafe { core::slice::from_raw_parts(base, FIXED_GATE_BYTES as usize) })
}

fn template() -> io::Result<&'static [u8]> {
    template_scalar().map_err(|error| io::Error::other(error.message()))
}

// SAFETY: caller retains readable immutable actual gate backing at the exact
// compiled address for this whole comparison. Bytes alone do not prove RX,
// ownership, filter authority or permission to publish a gate.
#[cfg(feature = "exec-private-init")]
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

// InitialImage alone: its trusted launcher owns the existing filter/page.
// This function verifies physical bytes/protection, not launcher authority.
#[cfg(feature = "exec-private-init")]
pub(super) unsafe fn adopt_authenticated_initial_page() -> io::Result<()> {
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

// Physical mechanism only. The controlled bootstrap owns this mapping and
// filter before admission; checking it does not publish either runtime owner.
#[cfg(feature = "exec-private-init")]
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
