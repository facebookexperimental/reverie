/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! reverie-kvm's run loop on both of its processors: KVM's, and this crate's.
//!
//! Each guest here is a small static program that runs once on each, at the
//! same addresses, under a Tool that writes down every event with all of the
//! guest's registers. The two lists have to be equal, for every process.

#![cfg(all(target_arch = "x86_64", target_os = "linux"))]

use std::collections::BTreeMap;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;
use std::sync::Arc;
use std::sync::LazyLock;
use std::sync::Mutex;
use std::sync::PoisonError;
use std::sync::RwLock;
use std::time::Duration;

use reverie::CpuIdResult;
use reverie::Errno;
use reverie::ExitStatus;
use reverie::GlobalRPC;
use reverie::GlobalTool;
use reverie::Guest;
use reverie::Pid;
use reverie::Rdtsc;
use reverie::RdtscResult;
use reverie::Signal;
use reverie::Subscription;
use reverie::Tid;
use reverie::TimerSchedule;
use reverie::Tool;
use reverie::syscalls::Syscall;
use reverie::syscalls::SyscallInfo;
use reverie_kvm::KvmBackend;
use reverie_kvm_core::GuestMemory;
use reverie_kvm_core::hosted::Reach;
use reverie_kvm_core::hosted::Stop;
use reverie_kvm_core::hosted::Traps;
use reverie_kvm_core::hosted::UserCpus;
use reverie_kvm_core::hosted::UserState;
use reverie_kvm_core::supervisor_thread::KVM_SUPERVISOR_THREAD_STACK_BYTES;
use reverie_window_core::processor::Processors;
use reverie_window_core::window::PLACEMENT;

/// How much memory each guest process has.
const MEMORY_BYTES: usize = 256 << 20;

// Each guest's code starts at its first instruction and needs nothing but the
// stack that Linux gives a program.
std::arch::global_asm!(
    ".section .rodata.guests, \"a\", @progbits",
    // Writes a line and exits.
    "guest_write:",
    "lea rsi, [rip + 2f]",
    "mov edx, 6",
    "mov edi, 1",
    "mov eax, 1",
    "syscall",
    "mov edi, 7",
    "mov eax, 231",
    "syscall",
    "2: .ascii \"hello\\n\"",
    "guest_write_end:",
    // Runs exactly 1000 conditional branches, then exits.
    "guest_branches:",
    "mov ecx, 1000",
    "1: dec ecx",
    "jnz 1b",
    "xor edi, edi",
    "mov eax, 231",
    "syscall",
    "guest_branches_end:",
    // Counts down, and pushes its flags.
    "guest_steps:",
    "mov ecx, 2",
    "1: dec ecx",
    "jnz 1b",
    "pushfq",
    "pop rax",
    "ud2",
    "guest_steps_end:",
    // Runs everything that single steps treat in a way of its own: pushed and
    // popped flags, repeated string instructions, the branches that count in
    // RCX, a system call and a fault. Then it writes the flags that it
    // pushed, that the system call left in R11, and that its handler found in
    // the signal's frame.
    "guest_flags:",
    "sub rsp, 160",
    "lea rax, [rip + 7f]",
    "mov [rsp], rax",
    "mov qword ptr [rsp + 8], 0x04000004",
    "lea rax, [rip + 9f]",
    "mov [rsp + 16], rax",
    "mov qword ptr [rsp + 24], 0",
    "mov edi, 11",
    "mov rsi, rsp",
    "xor edx, edx",
    "mov r10d, 8",
    "mov eax, 13",
    "syscall",
    "lea r12, [rsp + 32]",
    "mov ecx, 5",
    "1: dec ecx",
    "jnz 1b",
    "stc",
    "pushfq",
    "pop qword ptr [r12]",
    "pushfq",
    "or qword ptr [rsp], 0x400",
    "popfq",
    "cld",
    "mov al, 1",
    "lea rdi, [r12 + 24]",
    "mov ecx, 64",
    "rep stosb",
    "xor eax, eax",
    "lea rdi, [r12 + 24]",
    "mov ecx, 64",
    "repne scasb",
    "lea rsi, [r12 + 24]",
    "lea rdi, [r12 + 40]",
    "mov ecx, 32",
    "repe cmpsb",
    "mov ecx, 6",
    "2: loop 2b",
    "mov ecx, 6",
    "xor eax, eax",
    "3: loope 3b",
    "mov ecx, 6",
    "or eax, 1",
    "4: loopne 4b",
    "jrcxz 5f",
    "ud2",
    "5: mov eax, 39",
    "syscall",
    "mov [r12 + 8], r11",
    "xor eax, eax",
    "mov al, [rax]",
    "mov ecx, 3",
    "6: dec ecx",
    "jnz 6b",
    "mov rsi, r12",
    "mov edx, 24",
    "mov edi, 1",
    "mov eax, 1",
    "syscall",
    "xor edi, edi",
    "mov eax, 231",
    "syscall",
    "7: mov rax, [rdx + 176]",
    "mov [r12 + 16], rax",
    "add qword ptr [rdx + 168], 2",
    "ret",
    "9: mov eax, 15",
    "syscall",
    "guest_flags_end:",
    // Sets the flag that says whether there is a CPUID instruction, reads two
    // of its leaves and the timestamp counter both ways, and writes all it
    // read and its flags.
    "guest_processor:",
    "sub rsp, 64",
    "pushfq",
    "or qword ptr [rsp], 0x200000",
    "popfq",
    "xor eax, eax",
    "xor ecx, ecx",
    "cpuid",
    "mov [rsp], eax",
    "mov [rsp + 4], ebx",
    "mov [rsp + 8], ecx",
    "mov [rsp + 12], edx",
    "mov eax, 7",
    "mov ecx, 1",
    "cpuid",
    "mov [rsp + 16], eax",
    "mov [rsp + 20], ebx",
    "mov [rsp + 24], ecx",
    "mov [rsp + 28], edx",
    "rdtsc",
    "mov [rsp + 32], eax",
    "mov [rsp + 36], edx",
    "rdtscp",
    "mov [rsp + 40], eax",
    "mov [rsp + 44], edx",
    "mov [rsp + 48], ecx",
    "pushfq",
    "pop rax",
    "and eax, 0x200000",
    "mov [rsp + 52], eax",
    "mov rsi, rsp",
    "mov edx, 56",
    "mov edi, 1",
    "mov eax, 1",
    "syscall",
    "xor edi, edi",
    "mov eax, 231",
    "syscall",
    "guest_processor_end:",
    // Forks a child that runs the program named by this one's argument, waits
    // for it, and writes the child's status and id.
    "guest_fork:",
    "mov eax, 57",
    "syscall",
    "test eax, eax",
    "jnz 2f",
    "mov rdi, [rsp + 16]",
    "lea rsi, [rsp + 16]",
    "xor edx, edx",
    "mov eax, 59",
    "syscall",
    "mov edi, 127",
    "mov eax, 231",
    "syscall",
    "2: sub rsp, 16",
    "mov qword ptr [rsp], 0",
    "mov rdi, -1",
    "mov rsi, rsp",
    "xor edx, edx",
    "xor r10d, r10d",
    "mov eax, 61",
    "syscall",
    "mov [rsp + 4], eax",
    "mov rsi, rsp",
    "mov edx, 8",
    "mov edi, 1",
    "mov eax, 1",
    "syscall",
    "xor edi, edi",
    "mov eax, 231",
    "syscall",
    "guest_fork_end:",
    // Sends itself a signal whose handler changes registers that the kernel
    // has to restore, and writes what they hold afterwards.
    "guest_signal:",
    "sub rsp, 64",
    "lea rax, [rip + 3f]",
    "mov [rsp], rax",
    "mov qword ptr [rsp + 8], 0x04000004",
    "lea rax, [rip + 4f]",
    "mov [rsp + 16], rax",
    "mov qword ptr [rsp + 24], 0",
    "mov edi, 10",
    "mov rsi, rsp",
    "xor edx, edx",
    "mov r10d, 8",
    "mov eax, 13",
    "syscall",
    "movabs rbx, 0x1122334455667788",
    "movabs r12, 0x99aabbccddeeff00",
    "vmovq xmm7, rbx",
    "vmovq xmm6, r12",
    "vinserti128 ymm7, ymm7, xmm6, 1",
    "mov eax, 39",
    "syscall",
    "mov edi, eax",
    "mov esi, 10",
    "mov eax, 62",
    "syscall",
    "mov [rsp + 32], rbx",
    "mov [rsp + 40], r12",
    "vmovq [rsp + 48], xmm7",
    "vextracti128 xmm6, ymm7, 1",
    "vmovq [rsp + 56], xmm6",
    "lea rsi, [rsp + 32]",
    "mov edx, 32",
    "mov edi, 1",
    "mov eax, 1",
    "syscall",
    "xor edi, edi",
    "mov eax, 231",
    "syscall",
    "3: xor ebx, ebx",
    "xor r12d, r12d",
    "vpxor ymm7, ymm7, ymm7",
    "lea rsi, [rip + 5f]",
    "mov edx, 7",
    "mov edi, 1",
    "mov eax, 1",
    "syscall",
    "ret",
    "4: mov eax, 15",
    "syscall",
    "5: .ascii \"caught\\n\"",
    "guest_signal_end:",
    // Two threads in one memory, whose first page (at R12) they share. The
    // second one fills registers of every kind and then computes until the
    // first one has mapped a page and sent it a signal. The run loop delivers
    // signals at system calls, so it makes one then, and the handler changes
    // the same registers. With an argument, the first one also reads a page
    // it has no access to, and that signal's handler moves it past the read.
    // Both write down what they have left. Neither makes a system call to
    // wait for the other, so each always makes the same ones.
    "guest_threads:",
    "mov rbp, [rsp]",
    "xor edi, edi",
    "mov esi, 0x10000",
    "mov edx, 3",
    "mov r10d, 0x21",
    "mov r8, -1",
    "xor r9d, r9d",
    "mov eax, 9",
    "syscall",
    "mov r12, rax",
    "mov qword ptr [r12 + 0x100], 0x1111",
    "mov qword ptr [r12 + 0x200], 0x2222",
    "mov dword ptr [r12 + 0x10], 1",
    // Each thread has an FS base of its own, and a word there.
    "mov edi, 0x1002",
    "lea rsi, [r12 + 0x100]",
    "mov eax, 158",
    "syscall",
    "sub rsp, 32",
    "lea rax, [rip + 7f]",
    "mov [rsp], rax",
    "mov qword ptr [rsp + 8], 0x04000004",
    "lea rax, [rip + 9f]",
    "mov [rsp + 16], rax",
    "mov qword ptr [rsp + 24], 0",
    "mov edi, 10",
    "mov rsi, rsp",
    "xor edx, edx",
    "mov r10d, 8",
    "mov eax, 13",
    "syscall",
    "mov edi, 11",
    "mov eax, 13",
    "syscall",
    "mov edi, 0x3d0f00",
    "lea rsi, [r12 + 0x10000]",
    "lea rdx, [r12 + 0x14]",
    "lea r10, [r12 + 0x10]",
    "lea r8, [r12 + 0x200]",
    "mov eax, 56",
    "syscall",
    "test eax, eax",
    "jz 5f",
    "2: cmp dword ptr [r12], 1",
    "jne 2b",
    "xor edi, edi",
    "mov esi, 0x1000",
    "mov edx, 3",
    "mov r10d, 0x21",
    "mov r8, -1",
    "mov eax, 9",
    "syscall",
    "mov qword ptr [rax], 0x3333",
    "mov rbx, [rax]",
    "mov [r12 + 0x40], rbx",
    "mov eax, 39",
    "syscall",
    "mov edi, eax",
    "mov esi, [r12 + 0x14]",
    "mov edx, 10",
    "mov eax, 234",
    "syscall",
    "mov dword ptr [r12], 2",
    "3: cmp dword ptr [r12 + 0x10], 0",
    "jne 3b",
    "cmp rbp, 1",
    "je 4f",
    "xor edi, edi",
    "mov esi, 0x1000",
    "xor edx, edx",
    "mov r10d, 0x22",
    "mov r8, -1",
    "mov eax, 9",
    "syscall",
    "mov r13, rax",
    "cmp rbp, 2",
    "je 23f",
    // Or it opens that page and puts a guard there.
    "mov rdi, r13",
    "mov edx, 3",
    "mov eax, 10",
    "syscall",
    "mov edx, 102",
    "mov eax, 28",
    "syscall",
    "23: mov r14, [r13]",
    "4: mov rax, qword ptr fs:[0]",
    "mov [r12 + 0x48], rax",
    "lea rsi, [r12 + 0x40]",
    "mov edx, 0x60",
    "mov edi, 1",
    "mov eax, 1",
    "syscall",
    "xor edi, edi",
    "mov eax, 231",
    "syscall",
    // The second thread.
    "5: movabs rbx, 0x1122334455667788",
    "movabs r14, 0x99aabbccddeeff00",
    "vmovq xmm7, rbx",
    "vmovq xmm15, r14",
    "vinserti128 ymm7, ymm7, xmm15, 1",
    "vinserti128 ymm15, ymm15, xmm7, 1",
    "mov dword ptr [rsp - 8], 0x5f80",
    "ldmxcsr [rsp - 8]",
    "mov dword ptr [r12], 1",
    "6: cmp dword ptr [r12], 2",
    "jne 6b",
    "mov eax, 186",
    "syscall",
    "mov [r12 + 0x50], rbx",
    "vmovq [r12 + 0x58], xmm7",
    "vextracti128 xmm6, ymm7, 1",
    "vmovq [r12 + 0x60], xmm6",
    "vmovq [r12 + 0x68], xmm15",
    "vextracti128 xmm6, ymm15, 1",
    "vmovq [r12 + 0x70], xmm6",
    "mov rax, qword ptr fs:[0]",
    "mov [r12 + 0x78], rax",
    "stmxcsr [r12 + 0x80]",
    "xor edi, edi",
    "mov eax, 60",
    "syscall",
    // Both signals' handler. The read is four bytes long.
    "7: cmp edi, 11",
    "je 8f",
    "xor ebx, ebx",
    "vpxor ymm7, ymm7, ymm7",
    "vpxor ymm15, ymm15, ymm15",
    "mov dword ptr [rsp - 8], 0x1f80",
    "ldmxcsr [rsp - 8]",
    "ret",
    "8: add qword ptr [rdx + 168], 4",
    "mov eax, [rsi + 8]",
    "mov [r12 + 0x88], rax",
    "mov rax, [rsi + 16]",
    "sub rax, r13",
    "add rax, 1",
    "mov [r12 + 0x90], rax",
    "ret",
    "9: mov eax, 15",
    "syscall",
    "guest_threads_end:",
    // Uses more of its stack than Linux maps when a program starts, in the
    // three ways that make a stack grow: it writes far below its stack
    // pointer, a system call writes at a stack pointer that has moved far
    // down, and so does a signal's frame. For that last one the stack pointer
    // is 192 bytes above a multiple of 128 KiB, the step by which the stack
    // grew for the call before, so only the frame needs the next step. Then a
    // system call writes below such a multiple, where a function that calls no
    // other keeps its variables. Last it raises its stack limit, as gcc does,
    // and writes further down than the old one. Writes what all of them left.
    "guest_stack:",
    "lea rbx, [rsp - 0x100000]",
    "mov qword ptr [rbx], 0x1111",
    "sub rsp, 0x200000",
    "mov rdi, rsp",
    "mov eax, 63",
    "syscall",
    "mov r12, rax",
    "mov r13, [rsp]",
    "sub rsp, 64",
    "lea rax, [rip + 2f]",
    "mov [rsp], rax",
    "mov qword ptr [rsp + 8], 0x04000000",
    "lea rax, [rip + 3f]",
    "mov [rsp + 16], rax",
    "mov qword ptr [rsp + 24], 0",
    "mov edi, 10",
    "mov rsi, rsp",
    "xor edx, edx",
    "mov r10d, 8",
    "mov eax, 13",
    "syscall",
    "mov r14, rsp",
    "sub rsp, 0x100000",
    "and rsp, -0x20000",
    "add rsp, 192",
    "mov eax, 39",
    "syscall",
    "mov edi, eax",
    "mov esi, 10",
    "mov eax, 62",
    "syscall",
    "lea rsp, [r14 - 0x200000]",
    "and rsp, -0x20000",
    "xor edi, edi",
    "xor esi, esi",
    "lea rdx, [rsp - 8]",
    "mov r10d, 8",
    "mov eax, 14",
    "syscall",
    "mov rsp, r14",
    "mov [rsp + 32], rax",
    "mov qword ptr [rsp], 0x4000000",
    "mov qword ptr [rsp + 8], -1",
    "xor edi, edi",
    "mov esi, 3",
    "mov rdx, rsp",
    "xor r10d, r10d",
    "mov eax, 302",
    "syscall",
    "lea rdx, [rsp - 0xc00000]",
    "mov qword ptr [rdx], 0x3333",
    "mov rax, [rdx]",
    "mov [rsp + 40], rax",
    "mov rax, [rbx]",
    "mov [rsp], rax",
    "mov [rsp + 8], r12",
    "mov [rsp + 16], r13",
    "mov rsi, rsp",
    "mov edx, 48",
    "mov edi, 1",
    "mov eax, 1",
    "syscall",
    "xor edi, edi",
    "mov eax, 231",
    "syscall",
    "2: mov qword ptr [r14 + 24], 0x2222",
    "ret",
    "3: mov eax, 15",
    "syscall",
    "guest_stack_end:",
    // Starts four threads that compute for good, and exits once all do.
    "guest_crowd:",
    "xor edi, edi",
    "mov esi, 0x1000",
    "mov edx, 3",
    "mov r10d, 0x21",
    "mov r8, -1",
    "xor r9d, r9d",
    "mov eax, 9",
    "syscall",
    "mov r12, rax",
    "mov r13d, 4",
    "2: mov edi, 0x10f00",
    "lea rsi, [r12 + 0x1000]",
    "mov eax, 56",
    "syscall",
    "test eax, eax",
    "jz 4f",
    "dec r13d",
    "jnz 2b",
    "3: cmp dword ptr [r12], 4",
    "jne 3b",
    "mov edi, 7",
    "mov eax, 231",
    "syscall",
    "4: lock inc dword ptr [r12]",
    "5: jmp 5b",
    "guest_crowd_end:",
    // Writes past the end of its stack, where Linux has nothing.
    "guest_stray:",
    "movabs rax, 0x7d0000008000",
    "mov qword ptr [rax], 1",
    "xor edi, edi",
    "mov eax, 231",
    "syscall",
    "guest_stray_end:",
    // Maps the two-byte file its argument names, shared, then reads and
    // writes its second page. The handler writes down what Linux gave it
    // for each and moves past the access; without its second argument it
    // only dies of the read.
    "guest_bus:",
    "cmp qword ptr [rsp], 3",
    "je 2f",
    "mov rdi, [rsp + 16]",
    "xor esi, esi",
    "mov eax, 2",
    "syscall",
    "mov r8, rax",
    "xor edi, edi",
    "mov esi, 8192",
    "mov edx, 1",
    "mov r10d, 1",
    "xor r9d, r9d",
    "mov eax, 9",
    "syscall",
    "movzx eax, byte ptr [rax + 4096]",
    "xor edi, edi",
    "mov eax, 231",
    "syscall",
    "2: xor edi, edi",
    "mov esi, 0x1000",
    "mov edx, 3",
    "mov r10d, 0x21",
    "mov r8, -1",
    "xor r9d, r9d",
    "mov eax, 9",
    "syscall",
    "mov r12, rax",
    "sub rsp, 32",
    "lea rax, [rip + 7f]",
    "mov [rsp], rax",
    "mov qword ptr [rsp + 8], 0x04000004",
    "lea rax, [rip + 9f]",
    "mov [rsp + 16], rax",
    "mov qword ptr [rsp + 24], 0",
    "mov edi, 7",
    "mov rsi, rsp",
    "xor edx, edx",
    "mov r10d, 8",
    "mov eax, 13",
    "syscall",
    "mov rdi, [rsp + 48]",
    "mov esi, 2",
    "mov eax, 2",
    "syscall",
    "mov r8, rax",
    "xor edi, edi",
    "mov esi, 8192",
    "mov edx, 3",
    "mov r10d, 1",
    "xor r9d, r9d",
    "mov eax, 9",
    "syscall",
    "mov r13, rax",
    "movzx eax, byte ptr [r13 + 4096]",
    "mov byte ptr [r13 + 4096], 1",
    "mov rsi, r12",
    "mov edx, 80",
    "mov edi, 1",
    "mov eax, 1",
    "syscall",
    "xor edi, edi",
    "mov eax, 231",
    "syscall",
    // Both accesses are eight bytes, so the handler moves the frame past
    // the faulting one.
    "7: mov rax, [r12 + 80]",
    "lea rbx, [r12 + rax*8]",
    "mov eax, [rsi + 8]",
    "mov [rbx], rax",
    "mov rax, [rsi + 16]",
    "sub rax, r13",
    "mov [rbx + 8], rax",
    "mov rax, [rdx + 200]",
    "mov [rbx + 16], rax",
    "mov rax, [rdx + 192]",
    "mov [rbx + 24], rax",
    "mov rax, [rdx + 216]",
    "sub rax, r13",
    "mov [rbx + 32], rax",
    "add qword ptr [r12 + 80], 5",
    "add qword ptr [rdx + 168], 8",
    "ret",
    "9: mov eax, 15",
    "syscall",
    "guest_bus_end:",
    ".text",
);

macro_rules! guests {
    ($($name:ident: $start:ident..$end:ident;)*) => {
        unsafe extern "C" {
            $(static $start: u8; static $end: u8;)*
        }
        $(
            fn $name() -> Vec<u8> {
                // SAFETY: both labels are in the block above, and everything
                // between them is that guest's code.
                let code = unsafe {
                    let start = &raw const $start;
                    let length = (&raw const $end).offset_from_unsigned(start);
                    std::slice::from_raw_parts(start, length)
                };
                program(code)
            }
        )*
    };
}

guests! {
    writes_and_exits: guest_write..guest_write_end;
    counts_branches: guest_branches..guest_branches_end;
    counts_down: guest_steps..guest_steps_end;
    uses_its_flags: guest_flags..guest_flags_end;
    reads_its_processor: guest_processor..guest_processor_end;
    forks_and_waits: guest_fork..guest_fork_end;
    takes_a_signal: guest_signal..guest_signal_end;
    has_a_thread_that_computes: guest_threads..guest_threads_end;
    uses_much_stack: guest_stack..guest_stack_end;
    exits_while_threads_compute: guest_crowd..guest_crowd_end;
    writes_past_its_stack: guest_stray..guest_stray_end;
    reads_past_a_file: guest_bus..guest_bus_end;
}

/// A static program whose only segment is `code`, which also is where it
/// starts.
fn program(code: &[u8]) -> Vec<u8> {
    const BASE: u64 = 0x40_0000;
    const HEADERS: u64 = 64 + 56;
    let size = HEADERS + code.len() as u64;
    let mut image = Vec::new();
    // A 64-bit little-endian executable for x86-64.
    image.extend([0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    image.extend([0; 8]);
    image.extend([2_u16, 62].map(u16::to_le_bytes).concat());
    image.extend(1_u32.to_le_bytes());
    image.extend([BASE + HEADERS, 64, 0].map(u64::to_le_bytes).concat());
    image.extend(0_u32.to_le_bytes());
    image.extend([64_u16, 56, 1, 0, 0, 0].map(u16::to_le_bytes).concat());
    // One segment to read and run, with the headers in it.
    image.extend([1_u32, 5].map(u32::to_le_bytes).concat());
    image.extend(
        [0, BASE, BASE, size, size, 4096]
            .map(u64::to_le_bytes)
            .concat(),
    );
    image.extend(code);
    image
}

/// Every event of a run, each with the id of the guest thread it came from.
#[derive(Default)]
struct Events(Mutex<Vec<(i32, String)>>);

#[reverie::global_tool]
impl GlobalTool for Events {
    type Request = String;
    type Response = ();
    /// Whether the guest's clock runs. Then the Tool writes it down, and has
    /// the guest stopped after every so many of its branches, or never if this
    /// is 0.
    type Config = Option<u64>;

    async fn receive_rpc(&self, from: Tid, event: String) {
        self.0.lock().unwrap().push((from.as_raw(), event));
    }
}

/// Writes down everything a Tool can see of a guest. It answers CPUID and the
/// timestamp counter itself, with values that no processor gives.
#[derive(Clone, Copy, Debug, Default)]
struct Recorder;

async fn record<G: Guest<Recorder>>(guest: &mut G, event: String) {
    let registers = guest.regs().await;
    guest.send_rpc(format!("{event} {registers:x?}")).await;
}

/// Asks for the guest's next stop, if the Tool is to make one. Every event that
/// the Tool sees takes back the one before.
fn stop_again<G: Guest<Recorder>>(guest: &mut G) -> Result<(), reverie::Error> {
    match *guest.config() {
        None | Some(0) => Ok(()),
        Some(branches) => guest.set_timer_precise(TimerSchedule::Rcbs(branches)),
    }
}

#[reverie::tool]
impl Tool for Recorder {
    type GlobalState = Events;
    type ThreadState = ();

    fn subscriptions(_: &Option<u64>) -> Subscription {
        let mut events = Subscription::all();
        events.cpuid().rdtsc();
        events
    }

    async fn handle_thread_start<G: Guest<Self>>(
        &self,
        guest: &mut G,
    ) -> Result<(), reverie::Error> {
        record(guest, "start".to_owned()).await;
        stop_again(guest)
    }

    async fn handle_post_exec<G: Guest<Self>>(&self, guest: &mut G) -> Result<(), Errno> {
        record(guest, "exec".to_owned()).await;
        stop_again(guest).expect("the next stop");
        Ok(())
    }

    async fn handle_syscall_event<G: Guest<Self>>(
        &self,
        guest: &mut G,
        syscall: Syscall,
    ) -> Result<i64, reverie::Error> {
        let clock = guest.config().is_some().then(|| guest.read_clock());
        record(guest, format!("call {syscall:?} clock={clock:?}")).await;
        if matches!(syscall, Syscall::Exit(_) | Syscall::ExitGroup(_)) {
            guest.tail_inject(syscall).await
        }
        // LinuxEmu doesn't learn of a limit that a Tool keeps itself.
        if matches!(syscall, Syscall::Prlimit64(_)) {
            stop_again(guest)?;
            return Ok(0);
        }
        let result = guest.inject(syscall).await;
        record(guest, format!("{} = {result:?}", syscall.name())).await;
        stop_again(guest)?;
        Ok(result?)
    }

    async fn handle_cpuid_event<G: Guest<Self>>(
        &self,
        guest: &mut G,
        eax: u32,
        ecx: u32,
    ) -> Result<CpuIdResult, Errno> {
        record(guest, format!("cpuid {eax:#x} {ecx:#x}")).await;
        stop_again(guest).expect("the next stop");
        Ok(CpuIdResult {
            eax: 0xa0 + eax,
            ebx: 0xb0 + ecx,
            ecx: 0xc0,
            edx: 0xd0,
        })
    }

    async fn handle_rdtsc_event<G: Guest<Self>>(
        &self,
        guest: &mut G,
        request: Rdtsc,
    ) -> Result<RdtscResult, Errno> {
        record(guest, format!("{request:?}")).await;
        stop_again(guest).expect("the next stop");
        Ok(RdtscResult {
            tsc: 0x1_0000_0002,
            aux: matches!(request, Rdtsc::Tscp).then_some(3),
        })
    }

    async fn handle_signal_event<G: Guest<Self>>(
        &self,
        guest: &mut G,
        signal: Signal,
    ) -> Result<Option<Signal>, Errno> {
        record(guest, format!("signal {signal}")).await;
        stop_again(guest).expect("the next stop");
        Ok(Some(signal))
    }

    async fn handle_timer_event<G: Guest<Self>>(&self, guest: &mut G) {
        let clock = guest.read_clock().expect("the guest's clock");
        record(guest, format!("stop at {clock}")).await;
        stop_again(guest).expect("the next stop");
    }

    async fn on_exit_thread<G: GlobalRPC<Events>>(
        &self,
        _: Tid,
        global: &G,
        _: (),
        status: ExitStatus,
    ) -> Result<(), reverie::Error> {
        global.send_rpc(format!("thread ends: {status:?}")).await;
        Ok(())
    }

    async fn on_exit_process<G: GlobalRPC<Events>>(
        self,
        _: Pid,
        global: &G,
        status: ExitStatus,
    ) -> Result<(), reverie::Error> {
        global.send_rpc(format!("process ends: {status:?}")).await;
        Ok(())
    }
}

/// All that a run shows: each guest thread's events, and how the run ended.
#[derive(Debug, Eq, PartialEq)]
struct Shown {
    events: BTreeMap<i32, Vec<String>>,
    code: i32,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// How the guest with two threads runs natively, its read of a closed page
/// included. A process that this one starts inherits the window's filter of
/// system calls, and can't make any then. So this comes before the window.
static NATIVE: LazyLock<Output> = LazyLock::new(|| {
    let installed = Installed::new("closed-page", &has_a_thread_that_computes());
    Command::new(&installed.0)
        .arg("closed")
        .output()
        .expect("run a guest natively")
});

/// How the guest that touches a page behind the end of a file runs natively:
/// without its handler, then with it. Before the window, as [`NATIVE`].
static NATIVE_PAST_A_FILE: LazyLock<[Output; 2]> = LazyLock::new(|| {
    let guest = Installed::new("bus-native", &reads_past_a_file());
    let file = Installed::new("bus-native-data", b"ho");
    [1, 2].map(|arguments| {
        Command::new(&guest.0)
            .args(std::iter::repeat_n(&file.0, arguments))
            .output()
            .expect("run a guest natively")
    })
});

/// This process's one window.
static PROCESSORS: LazyLock<Arc<Processors>> = LazyLock::new(|| {
    LazyLock::force(&NATIVE);
    LazyLock::force(&NATIVE_PAST_A_FILE);
    Arc::new(Processors::new().expect("reserve the window"))
});

/// Does `work` on a thread with the stack that a guest's run needs.
fn on_a_guests_thread<T: Send>(work: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(KVM_SUPERVISOR_THREAD_STACK_BYTES)
            .spawn_scoped(scope, work)
            .expect("start the guest's thread")
            .join()
            .expect("the guest's thread")
    })
}

/// Runs `program` on the processor that `backend` has, with `arguments`.
fn run(backend: KvmBackend, program: &[u8], arguments: &[&str], directory: &Path) -> Shown {
    try_to_run(backend, program, arguments, directory, None).expect("run the guest")
}

/// As [`run`], for a run that may fail.
fn try_to_run(
    mut backend: KvmBackend,
    program: &[u8],
    arguments: &[&str],
    directory: &Path,
    clock: Option<u64>,
) -> reverie_kvm::Result<Shown> {
    backend
        .install_static_elf_with_context(program, arguments, &[], directory)
        .expect("load the guest");
    on_a_guests_thread(|| {
        let run = backend.run_static_elf_with_tool::<Recorder>(clock, true);
        let (events, code, stdout, stderr) = futures::executor::block_on(run)?;
        let mut threads = BTreeMap::<i32, Vec<String>>::new();
        for (thread, event) in events.0.into_inner().unwrap() {
            threads.entry(thread).or_default().push(event);
        }
        Ok(Shown {
            events: threads,
            code,
            stdout,
            stderr,
        })
    })
}

/// A backend whose guests run in the window, on `processors`.
fn in_the_window(processors: Arc<Processors>) -> KvmBackend {
    KvmBackend::new_hosted(MEMORY_BYTES, PLACEMENT, None, processors)
        .expect("make a backend without a virtual machine")
}

/// Held for writing by the test whose guests must not meet another test's in
/// the window.
static WINDOW: RwLock<()> = RwLock::new(());

/// Runs `program` in the window.
fn run_in_the_window(program: &[u8], arguments: &[&str]) -> Shown {
    let _others = WINDOW.read().unwrap_or_else(PoisonError::into_inner);
    run(
        in_the_window(PROCESSORS.clone()),
        program,
        arguments,
        &std::env::temp_dir(),
    )
}

/// Runs `program` in the window and on KVM, compares all that both show, and
/// returns it.
#[track_caller]
fn compare(program: &[u8], arguments: &[&str]) -> Shown {
    compare_clock(program, arguments, None)
}

/// As [`compare`], with the Tool's configuration ([`Events`]).
#[track_caller]
fn compare_clock(program: &[u8], arguments: &[&str], clock: Option<u64>) -> Shown {
    let window = {
        let _others = WINDOW.read().unwrap_or_else(PoisonError::into_inner);
        try_to_run(
            in_the_window(PROCESSORS.clone()),
            program,
            arguments,
            &std::env::temp_dir(),
            clock,
        )
        .expect("run the guest in the window")
    };
    if let Err(error) = std::fs::File::open("/dev/kvm") {
        assert!(
            std::env::var_os("REVERIE_REQUIRE_KVM").is_none(),
            "no KVM to compare with: {error}"
        );
        reverie::cargo_layout::report_skip(&format!("the comparison with KVM: {error}"));
        return window;
    }
    let kvm = try_to_run(
        KvmBackend::new_placed(MEMORY_BYTES, PLACEMENT, None).expect("make a KVM backend"),
        program,
        arguments,
        &std::env::temp_dir(),
        clock,
    )
    .expect("run");
    for (thread, events) in &kvm.events {
        let other = window.events.get(thread).map_or(&[][..], Vec::as_slice);
        for (index, event) in events.iter().enumerate() {
            assert_eq!(
                other.get(index),
                Some(event),
                "event {index} of thread {thread}: the window's, then KVM's"
            );
        }
    }
    assert_eq!(window, kvm);
    window
}

/// A file that is gone again after the test.
struct Installed(PathBuf);

impl Installed {
    fn new(name: &str, program: &[u8]) -> Self {
        use std::os::unix::fs::OpenOptionsExt;
        let name = format!("reverie-window-core-{}-{name}", std::process::id());
        let path = std::env::temp_dir().join(name);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o755)
            .open(&path)
            .expect("create a guest's file");
        std::io::Write::write_all(&mut file, program).expect("write a guest's file");
        Self(path)
    }
}

impl Drop for Installed {
    fn drop(&mut self) {
        std::fs::remove_file(&self.0).expect("remove a guest's file");
    }
}

/// How many of a run's events start with `start`.
fn count(shown: &Shown, start: &str) -> usize {
    let events = shown.events.values().flatten();
    events.filter(|event| event.starts_with(start)).count()
}

#[test]
#[cfg_attr(
    reverie_asan,
    ignore = "AddressSanitizer's shadow memory is where the guests run"
)]
fn a_guest_that_writes_and_exits() {
    let shown = compare(&writes_and_exits(), &["writes"]);
    assert_eq!((shown.code, shown.stdout.as_slice()), (7, &b"hello\n"[..]));
    // The loop reports the program's own start as an exec.
    assert_eq!(count(&shown, "call "), 3);
}

#[test]
#[cfg_attr(
    reverie_asan,
    ignore = "AddressSanitizer's shadow memory is where the guests run"
)]
fn a_guest_that_reads_cpuid_and_the_timestamp_counter() {
    let shown = compare(&reads_its_processor(), &["reads"]);
    let said: Vec<u32> = shown
        .stdout
        .as_chunks::<4>()
        .0
        .iter()
        .map(|word| u32::from_le_bytes(*word))
        .collect();
    let answers = [
        0xa0, 0xb0, 0xc0, 0xd0, 0xa7, 0xb1, 0xc0, 0xd0, 2, 1, 2, 1, 3,
    ];
    assert_eq!(said[..13], answers, "the Tool's answers");
    assert_eq!(said[13..], [0x20_0000], "the flag the guest set");
    assert_eq!(count(&shown, "cpuid "), 2);
}

#[test]
#[cfg_attr(
    reverie_asan,
    ignore = "AddressSanitizer's shadow memory is where the guests run"
)]
fn a_guest_that_forks_execs_and_waits() {
    let child = Installed::new("child", &writes_and_exits());
    let shown = compare(
        &forks_and_waits(),
        &["forks", child.0.to_str().expect("a path in UTF-8")],
    );
    assert_eq!(shown.events.len(), 2, "two processes");
    assert_eq!(count(&shown, "exec "), 2);
    // The child's line, then its status (exit code 7) and its id.
    let (line, status) = shown.stdout.split_at(6);
    assert_eq!(line, b"hello\n");
    assert_eq!(status[..4], [0, 7, 0, 0]);
}

#[test]
#[cfg_attr(
    reverie_asan,
    ignore = "AddressSanitizer's shadow memory is where the guests run"
)]
fn a_guest_that_takes_a_signal_and_returns() {
    let shown = compare(&takes_a_signal(), &["signals"]);
    let (line, registers) = shown.stdout.split_at(7);
    assert_eq!(line, b"caught\n");
    // RBX and R12, then the lower and the upper half of YMM7.
    let (low, high) = (0x1122_3344_5566_7788_u64, 0x99aa_bbcc_ddee_ff00);
    assert_eq!(
        registers,
        [low, high, low, high].map(u64::to_le_bytes).concat()
    );
    assert_eq!(count(&shown, "signal "), 1);
}

/// What the guest with two threads writes, as its 64-bit words: the page that
/// the first one mapped, its FS word, then the second one's RBX, two YMM
/// registers, FS word and MXCSR, and the closed page's signal.
fn said_by_both_threads(closed_page: [u64; 2]) -> Vec<u8> {
    let (low, high) = (0x1122_3344_5566_7788, 0x99aa_bbcc_ddee_ff00);
    let second = [low, low, high, high, low, 0x2222, 0x5f80];
    [&[0x3333, 0x1111], &second[..], &closed_page, &[0]]
        .concat()
        .into_iter()
        .flat_map(u64::to_le_bytes)
        .collect()
}

#[test]
#[cfg_attr(
    reverie_asan,
    ignore = "AddressSanitizer's shadow memory is where the guests run"
)]
fn a_guest_whose_thread_computes_while_another_sends_it_a_signal() {
    let shown = compare(&has_a_thread_that_computes(), &["threads"]);
    assert_eq!(shown.events.len(), 2, "two threads");
    assert_eq!(count(&shown, "signal "), 1);
    assert_eq!(shown.stdout, said_by_both_threads([0, 0]));
}

#[test]
#[cfg_attr(
    reverie_asan,
    ignore = "AddressSanitizer's shadow memory is where the guests run"
)]
fn a_guest_whose_stack_grows_far() {
    let shown = compare(&uses_much_stack(), &["stack"]);
    let (words, _) = shown.stdout.as_chunks::<8>();
    // The word it wrote, uname's result and the start of what that wrote, the
    // word its signal handler wrote, the result of the call that writes below
    // its stack pointer, and the word furthest down.
    let system = u64::from_le_bytes(*b"Linux\0\0\0");
    let left = [0x1111, 0, system, 0x2222, 0, 0x3333];
    assert_eq!(words, left.map(u64::to_le_bytes));
    assert_eq!(count(&shown, "signal "), 1);
    // A guest without a Tool has a run loop of its own.
    let _others = WINDOW.read().unwrap_or_else(PoisonError::into_inner);
    let mut backend = in_the_window(PROCESSORS.clone());
    backend
        .install_static_elf_with_context(&uses_much_stack(), &["stack"], &[], &std::env::temp_dir())
        .expect("load the guest");
    let (code, stdout, _) =
        on_a_guests_thread(|| backend.run_static_elf_captured()).expect("run the guest");
    assert_eq!((code, stdout), (0, shown.stdout));
}

/// The threads that compute take turns in the window, so most of them wait for
/// theirs when the process ends.
#[test]
#[cfg_attr(
    reverie_asan,
    ignore = "AddressSanitizer's shadow memory is where the guests run"
)]
fn a_guest_that_exits_while_its_threads_compute() {
    let (done, shown) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let shown = compare(&exits_while_threads_compute(), &["crowd"]);
        done.send(shown).expect("report the run");
    });
    let shown = shown
        .recv_timeout(Duration::from_secs(60))
        .expect("every thread ends with its process");
    assert_eq!((shown.code, shown.events.len()), (7, 5));
}

/// Linux has nothing above a program's stack, and neither has the window. KVM's
/// loop ends such a run with an error.
#[test]
#[cfg_attr(
    reverie_asan,
    ignore = "AddressSanitizer's shadow memory is where the guests run"
)]
fn a_guest_that_writes_past_its_stack() {
    let shown = run_in_the_window(&writes_past_its_stack(), &["stray"]);
    assert_eq!(count(&shown, "signal SIGSEGV"), 1, "{shown:?}");
    assert_eq!(shown.code, 128 + Signal::SIGSEGV as i32);
}

/// A caller that lets one guest run at a time learns from an error that it let
/// in a second one. This Tool lets every thread run when it likes.
#[test]
#[cfg_attr(
    reverie_asan,
    ignore = "AddressSanitizer's shadow memory is where the guests run"
)]
fn a_second_guest_where_only_one_may_run() {
    let _nobody_else = WINDOW.write().unwrap_or_else(PoisonError::into_inner);
    let run = |program: &[u8]| {
        let one_at_a_time = Arc::new(PROCESSORS.one_at_a_time());
        let directory = std::env::temp_dir();
        try_to_run(
            in_the_window(one_at_a_time),
            program,
            &["guest"],
            &directory,
            None,
        )
    };
    let alone = run(&writes_and_exits()).expect("run a guest on its own");
    assert_eq!(alone.stdout, b"hello\n");
    let error = run(&has_a_thread_that_computes()).expect_err("two guests at once");
    assert!(error.to_string().contains("one at a time"), "{error}");
}

/// This is how a run loop takes a guest to an exact instruction. It asks for it
/// at the processor itself.
#[test]
#[cfg_attr(
    reverie_asan,
    ignore = "AddressSanitizer's shadow memory is where the guests run"
)]
fn a_guest_that_runs_no_further_than_it_may() {
    const PAGE: u64 = 0x40_0000;
    const READ_WRITE_RUN: u8 = 7;
    const INVALID_INSTRUCTION: u8 = 6;
    const TRAP_AND_RESUME_FLAG: u64 = 1 << 8 | 1 << 16;
    let _others = WINDOW.read().unwrap_or_else(PoisonError::into_inner);
    let memory = GuestMemory::placed(0, MEMORY_BYTES, PLACEMENT).expect("make a memory");
    memory.enable_user_access();
    memory
        .map_user_protection(PAGE, 0x1000, READ_WRITE_RUN)
        .expect("map a page");
    let program = counts_down();
    memory.write_raw(PAGE, &program).expect("write the guest");
    let end = PAGE + program.len() as u64;
    // How far from the end of the code its instructions are.
    let [dec, jnz, pushfq, pop, ud2] = [8, 6, 4, 3, 2];
    let mut state = UserState::default();
    state.registers.rip = end - 13;
    state.registers.rsp = PAGE + 0x1000;
    state.registers.rflags = 2;
    on_a_guests_thread(|| {
        let mut cpu = PROCESSORS
            .user_cpu(&memory, Arc::default())
            .expect("a processor");
        for (reach, next) in [
            (Reach::Step, dec),
            (Reach::Step, jnz),
            (Reach::Step, dec),
            (Reach::To(end - pushfq), pushfq),
            (Reach::To(end - pop), pop),
            (Reach::Free, ud2),
        ] {
            let traps = Traps {
                reach,
                ..Traps::default()
            };
            let stop = cpu.run(&mut state, traps).expect("run the guest");
            let expected = match reach {
                Reach::Free => Stop::Exception {
                    vector: INVALID_INSTRUCTION,
                    error_code: 0,
                    address: 0,
                },
                Reach::Step | Reach::To(_) => Stop::Reached,
            };
            assert_eq!((stop, state.registers.rip), (expected, end - next));
        }
    });
    // It pushed its flags after all of that.
    assert_ne!(state.registers.rax, 0);
    assert_eq!(state.registers.rax & TRAP_AND_RESUME_FLAG, 0);
}

/// A Tool can have its guest stopped right behind any branch, and finds it
/// there in the same state on both processors. Single steps take the guest to
/// each of these stops.
#[test]
#[cfg_attr(
    reverie_asan,
    ignore = "AddressSanitizer's shadow memory is where the guests run"
)]
fn a_guest_that_is_stopped_after_every_few_branches() {
    let child = Installed::new("stopped-child", &writes_and_exits());
    let child = child.0.to_str().expect("a path in UTF-8");
    let mut stops = 0;
    for (guest, arguments) in [
        (uses_its_flags(), &["flags"][..]),
        (reads_its_processor(), &["reads"]),
        (takes_a_signal(), &["signals"]),
        (forks_and_waits(), &["forks", child]),
        (counts_branches(), &["branches"]),
    ] {
        // Single steps reach 100 branches ahead on every processor that Reverie
        // knows.
        for branches in [1, 2, 3, 7, 100] {
            let shown = compare_clock(&guest, arguments, Some(branches));
            stops += count(&shown, "stop ");
        }
    }
    // The last guest alone is stopped this often.
    assert!(stops > 1000 + 500 + 333 + 142 + 10, "{stops}");
}

/// Each of the guest's thousand branches ends one round of its loop, which
/// counts down in RCX.
#[test]
#[cfg_attr(
    reverie_asan,
    ignore = "AddressSanitizer's shadow memory is where the guests run"
)]
fn a_guest_that_is_stopped_after_each_of_its_branches() {
    let shown = compare_clock(&counts_branches(), &["branches"], Some(1));
    let stops: Vec<&String> = shown
        .events
        .values()
        .flatten()
        .filter(|event| event.starts_with("stop "))
        .collect();
    assert_eq!(stops.len(), 1000);
    for (stop, branch) in stops.into_iter().zip(1..) {
        assert!(stop.starts_with(&format!("stop at {branch} ")), "{stop}");
        assert!(
            stop.contains(&format!(" rcx: {:x},", 1000 - branch)),
            "{stop}"
        );
    }
}

/// The flag that makes the processor take single steps is this crate's own. No
/// guest finds it, wherever it looks.
#[test]
#[cfg_attr(
    reverie_asan,
    ignore = "AddressSanitizer's shadow memory is where the guests run"
)]
fn a_guest_that_looks_at_its_flags_on_the_way_to_a_stop() {
    const TRAP_FLAG: u64 = 1 << 8;
    let shown = compare_clock(&uses_its_flags(), &["flags"], Some(1));
    let (flags, rest) = shown.stdout.as_chunks::<8>();
    let flags: Vec<u64> = flags
        .iter()
        .map(|flags| u64::from_le_bytes(*flags))
        .collect();
    assert_eq!((flags.len(), rest.len()), (3, 0));
    for (flags, place) in flags
        .into_iter()
        .zip(["pushed", "in R11", "in a signal's frame"])
    {
        assert_ne!(flags, 0, "{place}");
        assert_eq!(flags & TRAP_FLAG, 0, "{place}: {flags:#x}");
    }
}

/// Nothing takes a guest of this crate back on its way to a stop that is out of
/// single steps' reach.
#[test]
#[cfg_attr(
    reverie_asan,
    ignore = "AddressSanitizer's shadow memory is where the guests run"
)]
fn a_stop_far_ahead_is_refused() {
    let _others = WINDOW.read().unwrap_or_else(PoisonError::into_inner);
    let error = try_to_run(
        in_the_window(PROCESSORS.clone()),
        &counts_branches(),
        &["branches"],
        &std::env::temp_dir(),
        Some(1_000_000),
    )
    .expect_err("a stop that nothing makes");
    assert!(
        error.to_string().contains("nothing stops a hosted guest"),
        "{error}"
    );
}

/// This part of the guest with two threads is compared with a native run,
/// because KVM's loop gives its guests every page they map for reading and
/// writing, so the read of a page without access doesn't fault there.
#[test]
#[cfg_attr(
    reverie_asan,
    ignore = "AddressSanitizer's shadow memory is where the guests run"
)]
fn a_guest_that_reads_a_page_it_has_no_access_to() {
    // SEGV_ACCERR, and one more than the distance from the page to the address
    // that the signal names.
    assert_eq!(NATIVE.stdout, said_by_both_threads([2, 1]), "{NATIVE:?}");
    let shown = run_in_the_window(&has_a_thread_that_computes(), &["threads", "closed"]);
    assert_eq!((shown.code, &shown.stdout), (0, &NATIVE.stdout));
}

/// A page under `MADV_GUARD_INSTALL` faults like one that isn't mapped:
/// SEGV_MAPERR. This kernel may be older than 6.13, which has the first guards,
/// so there is no native run to compare with.
#[test]
#[cfg_attr(
    reverie_asan,
    ignore = "AddressSanitizer's shadow memory is where the guests run"
)]
fn a_guest_that_reads_a_guard_page() {
    let arguments = ["threads", "closed", "guarded"];
    let shown = run_in_the_window(&has_a_thread_that_computes(), &arguments);
    assert_eq!(shown.code, 0, "{shown:?}");
    assert_eq!(shown.stdout, said_by_both_threads([1, 1]), "{shown:?}");
}

/// A file with nothing behind its second page isn't KVM's to compare,
/// since its loop backs every mapped page, so Linux itself is the
/// reference: the same program dies of SIGBUS natively and in the window.
#[test]
#[cfg_attr(
    reverie_asan,
    ignore = "AddressSanitizer's shadow memory is where the guests run"
)]
fn a_guest_that_reads_past_the_end_of_a_mapped_file() {
    let file = Installed::new("bus-data", b"ho");
    let path = file.0.to_str().unwrap();
    let shown = run_in_the_window(&reads_past_a_file(), &["bus", path]);
    assert_eq!(count(&shown, "signal SIGBUS"), 1, "{shown:?}");
    assert_eq!(shown.code, 128 + Signal::SIGBUS as i32);
    let [dies, handles] = &*NATIVE_PAST_A_FILE;
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&dies.status),
        Some(Signal::SIGBUS as i32),
        "Linux: {dies:?}"
    );
    assert!(handles.status.success(), "Linux: {handles:?}");
    // A handler sees the code and the frame, for a read and then a write.
    let shown = run_in_the_window(&reads_past_a_file(), &["bus", path, path]);
    let words: Vec<u64> = shown
        .stdout
        .as_chunks()
        .0
        .iter()
        .map(|word| u64::from_le_bytes(*word))
        .collect();
    assert_eq!(words, [2, 4096, 14, 4, 4096, 2, 4096, 14, 6, 4096]);
    assert_eq!((shown.code, &shown.stdout), (0, &handles.stdout));
}

#[test]
#[cfg_attr(
    reverie_asan,
    ignore = "AddressSanitizer's shadow memory is where the guests run"
)]
fn a_known_number_of_branches_counts_the_same() {
    let shown = compare_clock(&counts_branches(), &["branches"], Some(0));
    assert_eq!(shown.code, 0);
    assert!(
        shown
            .events
            .values()
            .flatten()
            .any(|e| e.contains("clock=Some(Ok(1000))")),
        "the loop's thousand branches, counted exactly: {:?}",
        shown.events
    );
}

#[test]
#[cfg_attr(
    reverie_asan,
    ignore = "AddressSanitizer's shadow memory is where the guests run"
)]
fn a_signal_during_an_entry_counts_the_same_branches() {
    let shown = compare_clock(&takes_a_signal(), &["signals"], Some(0));
    assert_eq!(count(&shown, "signal "), 1);
    assert!(
        shown
            .events
            .values()
            .flatten()
            .any(|e| e.contains("clock=Some(Ok(")),
        "clock at every call: {:?}",
        shown.events
    );
}

#[test]
#[cfg_attr(
    reverie_asan,
    ignore = "AddressSanitizer's shadow memory is where the guests run"
)]
fn a_guest_on_another_host_thread_counts_exactly() {
    // The whole guest runs from a fresh host thread, so its clock opens
    // there; the clock unit test covers moving one clock between threads.
    let shown = std::thread::spawn(|| compare_clock(&counts_branches(), &["branches"], Some(0)))
        .join()
        .expect("host thread");
    assert!(
        shown
            .events
            .values()
            .flatten()
            .any(|e| e.contains("clock=Some(Ok(1000))"))
    );
}
