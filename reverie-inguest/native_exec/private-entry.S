/* Exact fixed-gate template plus kernel interpreter and bootstrap signal entry.
 * Only the frozen six syscall/return IPs belong in the launcher's filter.
 */
.intel_syntax noprefix
.section .gate,"ax",@progbits
.balign 4096
.global fixed_gate_template
.hidden fixed_gate_template
fixed_gate_template:
    .org 0x7c, 0xcc
.global fixed_native_entry
.hidden fixed_native_entry
fixed_native_entry:
    endbr64
    .org 0x80, 0xcc
.Lfixed_native_syscall:
    syscall
    .org 0x82, 0xcc
.Lfixed_native_return:
    jmp r12
    .org 0x100, 0xcc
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
    jmp .Lguest_syscall
    .org 0x200, 0xcc
.Lguest_syscall:
    syscall
    .org 0x202, 0xcc
    mov r12, rax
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
    .org 0x300, 0xcc
.global fixed_signal_restorer
.hidden fixed_signal_restorer
fixed_signal_restorer:
    endbr64
    mov eax, 15
    .org 0x309, 0xcc
.Lfixed_signal_syscall:
    syscall
    .org 0x30b, 0xcc
    ud2
    /* The paused guest clock's restorer, byte for byte with the template in
     * src/trap/fixed_gates.rs. Resume word 304+120, marker 0x5245534d,
     * PERF_EVENT_IOC_ENABLE 0x2400, boundary status 113. */
    .org 0x320, 0xcc
.Lfixed_paused_restorer:
    endbr64
    mov rdi, qword ptr [rsp + 424]
    mov rax, rdi
    shr rax, 32
    cmp eax, 0x5245534d
    /* The counter is still paused here, so this branch isn't counted. */
    jne .Lfixed_paused_return
    lea r12, [rip + .Lfixed_paused_resumed]
    mov edi, edi
    mov esi, 0x2400
    xor edx, edx
    mov eax, 16
    jmp .Lfixed_native_syscall
    .org 0x380, 0xcc
.Lfixed_paused_resumed:
    endbr64
    /* The counter runs again, so no conditional branch may run from
     * here to rt_sigreturn. CMOVNE picks the continuation in r12 and a
     * direct jump takes it through the gate's own jmp r12. */
    lea r12, [rip + .Lfixed_paused_return]
    lea r11, [rip + .Lfixed_paused_failed]
    test rax, rax
    cmovne r12, r11
    jmp .Lfixed_native_return
    .org 0x3a0, 0xcc
.Lfixed_paused_return:
    endbr64
    mov eax, 15
    jmp .Lfixed_signal_syscall
    .org 0x3c0, 0xcc
.Lfixed_paused_failed:
    endbr64
    /* The 104-byte failure message, pushed from constants last word
     * first, so every byte of the page stays code. */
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
    mov eax, 1
    lea r12, [rip + .Lfixed_paused_failed_exit]
    jmp .Lfixed_native_syscall
    .org 0x480, 0xcc
.Lfixed_paused_failed_exit:
    endbr64
    mov edi, 113
    mov eax, 231
    lea r12, [rip + .Lfixed_paused_failed_exit]
    jmp .Lfixed_native_syscall
    .org 4096, 0xcc
.global fixed_gate_template_end
.hidden fixed_gate_template_end
fixed_gate_template_end:
.att_syntax prefix

.text
.p2align 4
.globl _start
.type _start,@function
_start:
    endbr64
    mov %rsp, %r13
    xor %ecx, %ecx
    rdpkru
    mov %eax, %r14d
    xor %eax, %eax
    xor %ecx, %ecx
    xor %edx, %edx
    wrpkru
    lfence
    lea private_boot_stack_end(%rip), %rsp
    and $-16, %rsp
    mov %r13, %rdi
    mov %r14, %rsi
    call private_bootstrap_prepare
    mov %rax, %rdi
    jmp private_enter_tool_loader
.size _start, .-_start

.p2align 4
.globl private_bootstrap_sigsys_entry
.hidden private_bootstrap_sigsys_entry
.type private_bootstrap_sigsys_entry,@function
private_bootstrap_sigsys_entry:
    endbr64
    /* Preserve all three signal arguments without a stack or control access. */
    mov %rdx, %r8
    xor %eax, %eax
    xor %ecx, %ecx
    xor %edx, %edx
    wrpkru
    lfence
    mov %r8, %rdx
    jmp private_bootstrap_sigsys
.size private_bootstrap_sigsys_entry, .-private_bootstrap_sigsys_entry

.section .locator,"aw",@nobits
.balign 8
.globl exec_private_control
.hidden exec_private_control
.type exec_private_control,@object
exec_private_control:
    .zero 8
.size exec_private_control, 8

.bss
.balign 16
private_boot_stack:
    .skip 65536
private_boot_stack_end:
.section .note.GNU-stack,"",@progbits
