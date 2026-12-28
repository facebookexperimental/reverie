.text
.globl _start

my_strlen:
    xor %eax, %eax
.Llen_loop:
    cmpb $0, (%rdi,%rax,1)
    je .Llen_done
    inc %rax
    jmp .Llen_loop
.Llen_done:
    ret

do_write:
    mov $1, %eax
    mov $1, %edi
    syscall
    ret

_start:
    lea msg(%rip), %rdi
    call my_strlen
    mov %rax, %rdx
    lea msg(%rip), %rsi
    lea do_write(%rip), %r10
    call *%r10
    xor %edi, %edi
    mov $231, %eax
    syscall
.Lexit_spin:
    jmp .Lexit_spin

.section .rodata
msg:
    .asciz "hello from minijit (asm static)\n"
