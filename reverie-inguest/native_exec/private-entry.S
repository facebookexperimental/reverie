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
    /* The exec window, byte for byte the Rust template in
     * trap/fixed_gates.rs: handler at 0x500, after the paused clock,
     * terminal path at 0x880, code only. The window reads the answer
     * page right after this page by page-relative displacement. */
    .org 0x500, 0xcc
.Lfixed_window_handler:
    endbr64
    mov r13, rdx
    cmp dword ptr [rsi + 8], 1
    jne .Lfixed_window_native_default
    cmp dword ptr [rsi + 4], 21093
    jne .Lfixed_window_terminal
    mov r14d, dword ptr [rsi + 24]
    test r14d, 1073741824
    jne .Lfixed_window_enosys
    cmp r14d, 14
    je .Lfixed_window_signal_mask
    cmp r14d, 9
    je .Lfixed_window_memory
    cmp r14d, 10
    je .Lfixed_window_memory
    cmp r14d, 11
    je .Lfixed_window_memory
    cmp r14d, 25
    je .Lfixed_window_memory
    cmp r14d, 329
    je .Lfixed_window_memory
    cmp r14d, 30
    je .Lfixed_window_shmat
    cmp r14d, 13
    je .Lfixed_window_signal_action
    cmp r14d, 131
    je .Lfixed_window_alternate_stack
    cmp r14d, 157
    je .Lfixed_window_filter_install
    cmp r14d, 317
    je .Lfixed_window_filter_install
    lea ecx, [r14 - 56]
    cmp ecx, 59 - 56
    jbe .Lfixed_window_terminal
    cmp r14d, 15
    je .Lfixed_window_terminal
    cmp r14d, 34
    je .Lfixed_window_terminal
    cmp r14d, 101
    je .Lfixed_window_terminal
    cmp r14d, 130
    je .Lfixed_window_terminal
    cmp r14d, 312
    je .Lfixed_window_terminal
    cmp r14d, 322
    je .Lfixed_window_terminal
    cmp r14d, 435
    je .Lfixed_window_terminal
    jmp .Lfixed_window_forward
.Lfixed_window_filter_install:
    mov edx, dword ptr [r13 + 104]
    cmp r14d, 157
    je .Lfixed_window_prctl
    cmp edx, 1
    jne .Lfixed_window_forward
    jmp .Lfixed_window_would_install
.Lfixed_window_prctl:
    cmp edx, 22
    jne .Lfixed_window_forward
.Lfixed_window_would_install:
    cmp byte ptr [rip + .Lfixed_answer_page + 64], 1
    jne .Lfixed_window_forward
    movzx eax, word ptr [rip + .Lfixed_answer_page + 72]
    dec eax
    cmp eax, 4095 - 1
    ja .Lfixed_window_forward
    movzx eax, word ptr [rip + .Lfixed_answer_page + 74]
    dec eax
    cmp eax, 4095 - 1
    ja .Lfixed_window_forward
    movzx eax, word ptr [rip + .Lfixed_answer_page + 76]
    dec eax
    cmp eax, 4095 - 1
    ja .Lfixed_window_forward
    movzx eax, word ptr [rip + .Lfixed_answer_page + 78]
    dec eax
    cmp eax, 4095 - 1
    ja .Lfixed_window_forward
    cmp r14d, 157
    jne .Lfixed_window_decoy
    cmp qword ptr [r13 + 112], 1
    jne .Lfixed_window_decoy
    mov eax, 157
    mov edi, 21
    xor esi, esi
    xor edx, edx
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d
    lea r12, [rip + .Lfixed_window_mode_probed]
    jmp .Lfixed_native_syscall
.Lfixed_window_mode_probed:
    endbr64
    test rax, rax
    jz .Lfixed_window_terminal
.Lfixed_window_decoy:
    mov eax, r14d
    mov rdi, qword ptr [r13 + 104]
    mov rsi, qword ptr [r13 + 112]
    xor edx, edx
    mov r10, qword ptr [r13 + 56]
    mov r8, qword ptr [r13 + 40]
    mov r9, qword ptr [r13 + 48]
    lea r12, [rip + .Lfixed_window_decoyed]
    jmp .Lfixed_native_syscall
.Lfixed_window_decoyed:
    endbr64
    cmp rax, -14
    jne .Lfixed_window_forwarded
    movzx eax, word ptr [rip + .Lfixed_answer_page + 78]
    cmp r14d, 157
    je .Lfixed_window_answer
    mov ecx, dword ptr [rip + .Lfixed_answer_page + 68]
    not ecx
    test dword ptr [r13 + 112], ecx
    movzx eax, word ptr [rip + .Lfixed_answer_page + 72]
    jnz .Lfixed_window_answer
    movzx eax, word ptr [rip + .Lfixed_answer_page + 74]
    cmp qword ptr [r13 + 136], 0
    je .Lfixed_window_answer
    movzx eax, word ptr [rip + .Lfixed_answer_page + 76]
.Lfixed_window_answer:
    neg rax
    mov qword ptr [r13 + 144], rax
    ret
.Lfixed_window_enosys:
    mov qword ptr [r13 + 144], -38
    ret
.Lfixed_window_alternate_stack:
    cmp qword ptr [r13 + 104], 0
    jne .Lfixed_window_terminal
    jmp .Lfixed_window_forward
.Lfixed_window_signal_action:
    mov rcx, qword ptr [r13 + 112]
    test rcx, rcx
    jz .Lfixed_window_forward
    mov edx, dword ptr [r13 + 104]
    cmp edx, 9
    je .Lfixed_window_forward
    cmp edx, 19
    je .Lfixed_window_forward
    lea r8d, [rdx - 1]
    cmp r8d, 63
    ja .Lfixed_window_forward
    cmp edx, 31
    je .Lfixed_window_terminal
    cmp edx, 11
    je .Lfixed_window_terminal
    cmp qword ptr [rcx], 1
    ja .Lfixed_window_terminal
    jmp .Lfixed_window_forward
.Lfixed_window_signal_mask:
    mov rax, qword ptr [r13 + 296]
    or rax, 1073741824
    push rax
    mov eax, 14
    mov edi, 2
    mov rsi, rsp
    xor edx, edx
    mov r10d, 8
    lea r12, [rip + .Lfixed_window_mask_guest]
    jmp .Lfixed_native_syscall
.Lfixed_window_mask_guest:
    endbr64
    add rsp, 8
    mov eax, 14
    mov rdi, qword ptr [r13 + 104]
    mov rsi, qword ptr [r13 + 112]
    mov rdx, qword ptr [r13 + 136]
    mov r10, qword ptr [r13 + 56]
    lea r12, [rip + .Lfixed_window_mask_back]
    jmp .Lfixed_native_syscall
.Lfixed_window_mask_back:
    endbr64
    mov qword ptr [r13 + 144], rax
    test rax, rax
    jne .Lfixed_window_mask_query
    mov rax, qword ptr [r13 + 296]
    test rax, 1073741824
    jne .Lfixed_window_mask_query
    mov rcx, qword ptr [r13 + 136]
    test rcx, rcx
    je .Lfixed_window_mask_query
    and qword ptr [rcx], -1073741825
.Lfixed_window_mask_query:
    mov eax, 14
    mov edi, 0
    xor esi, esi
    lea rdx, [r13 + 296]
    mov r10d, 8
    lea r12, [rip + .Lfixed_window_mask_clear]
    jmp .Lfixed_native_syscall
.Lfixed_window_mask_clear:
    endbr64
    and qword ptr [r13 + 296], -1073741825
.Lfixed_window_mask_done:
    ret
.Lfixed_window_shmat:
    test dword ptr [r13 + 136], 16384
    jne .Lfixed_window_eperm
    jmp .Lfixed_window_forward
.Lfixed_window_memory:
    mov rax, qword ptr [r13 + 104]
    mov rdx, qword ptr [r13 + 112]
    cmp r14d, 9
    jne .Lfixed_window_memory_old
    test dword ptr [r13 + 56], 16
    je .Lfixed_window_forward
.Lfixed_window_memory_old:
    call .Lfixed_window_touches_pages
    test eax, eax
    jne .Lfixed_window_eperm
    cmp r14d, 25
    jne .Lfixed_window_forward
    test dword ptr [r13 + 56], 2
    je .Lfixed_window_forward
    mov rax, qword ptr [r13 + 40]
    mov rdx, qword ptr [r13 + 136]
    call .Lfixed_window_touches_pages
    test eax, eax
    jne .Lfixed_window_eperm
    jmp .Lfixed_window_forward
.Lfixed_window_touches_pages:
    lea rcx, [rip + .Lfixed_window_handler]
    sub rcx, 0x500
    lea r8, [rcx + 8192]
    cmp rax, r8
    jae .Lfixed_window_clear
    add rax, rdx
    jc .Lfixed_window_touches
    cmp rax, rcx
    jbe .Lfixed_window_clear
.Lfixed_window_touches:
    mov eax, 1
    ret
.Lfixed_window_clear:
    xor eax, eax
    ret
.Lfixed_window_eperm:
    mov qword ptr [r13 + 144], -1
    ret
.Lfixed_window_forward:
    mov eax, r14d
    mov rdi, qword ptr [r13 + 104]
    mov rsi, qword ptr [r13 + 112]
    mov rdx, qword ptr [r13 + 136]
    mov r10, qword ptr [r13 + 56]
    mov r8, qword ptr [r13 + 40]
    mov r9, qword ptr [r13 + 48]
    lea r12, [rip + .Lfixed_window_forwarded]
    jmp .Lfixed_native_syscall
.Lfixed_window_forwarded:
    endbr64
    mov qword ptr [r13 + 144], rax
    ret
.Lfixed_window_native_default:
    mov eax, 13
    mov edi, 31
    push 0
    push 0
    push 0
    push 0
    mov rsi, rsp
    xor edx, edx
    mov r10d, 8
    lea r12, [rip + .Lfixed_window_reraise]
    jmp .Lfixed_native_syscall
.Lfixed_window_reraise:
    endbr64
    add rsp, 32
    mov eax, 39
    lea r12, [rip + .Lfixed_window_reraise_tid]
    jmp .Lfixed_native_syscall
.Lfixed_window_reraise_tid:
    endbr64
    mov r14, rax
    mov eax, 186
    lea r12, [rip + .Lfixed_window_reraise_send]
    jmp .Lfixed_native_syscall
.Lfixed_window_reraise_send:
    endbr64
    mov rdi, r14
    mov rsi, rax
    mov edx, 31
    mov eax, 234
    lea r12, [rip + .Lfixed_window_reraise_done]
    jmp .Lfixed_native_syscall
.Lfixed_window_reraise_done:
    endbr64
    ret
    .org 0xa00, 0xcc
.Lfixed_window_terminal:
    mov eax, 13
    mov edi, 31
    push 0
    push 0
    push 0
    push 0
    mov rsi, rsp
    xor edx, edx
    mov r10d, 8
    lea r12, [rip + .Lfixed_window_terminal_trap]
    jmp .Lfixed_native_syscall
.Lfixed_window_terminal_trap:
    endbr64
    add rsp, 32
    mov eax, 39
    syscall
    ud2
    .org 4096, 0xcc
.Lfixed_answer_page:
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
