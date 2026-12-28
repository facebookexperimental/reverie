/*
 * Retires a known number of taken and not-taken branches of one class, chosen
 * by argv[1] ("0".."6"), then exits with a class-specific status that depends
 * on every branch going the right way. The class body is reached only through
 * an indirect call, so a class the translator refuses leaves the others alone.
 */
.text
.globl _start

_start:
    cmpq $2, (%rsp)
    jb .Lusage
    mov 16(%rsp), %rsi
    movzbl (%rsi), %eax
    sub $48, %eax
    cmp $6, %eax
    ja .Lusage
    xor %ebx, %ebx
    call *classes(,%rax,8)
    call do_write
    mov %ebx, %edi
.Lexit:
    mov $231, %eax
    syscall
.Lexit_spin:
    jmp .Lexit_spin
.Lusage:
    mov $99, %edi
    jmp .Lexit

do_write:
    mov $1, %eax
    mov $1, %edi
    lea msg(%rip), %rsi
    mov $msg_len, %edx
    syscall
    ret

/* Control: Jcc only, no loop-like branch. */
class_jcc:
    mov $7, %edx
1:  mov $6, %ecx
2:  add $1, %ebx
    dec %ecx
    jnz 2b
    dec %edx
    jnz 1b
    ret

/*
 * LOOP: 7 x (5 taken + 1 not taken). ZF is 0 on odd passes and 1 on even ones,
 * and the body leaves flags alone, so the exit status changes if LOOP depends
 * on ZF or if ZF doesn't survive the loop.
 */
class_loop:
    mov $7, %edx
1:  mov $6, %ecx
    test $1, %dl
2:  lea 1(%rbx), %ebx
    loop 2b
    jne 3f
    add $2, %ebx
3:
    dec %edx
    jnz 1b
    ret

/*
 * LOOPE: 7 x (5 taken + 1 not taken on RCX == 0 + 1 not taken on ZF == 0). The
 * exit status changes if ZF == 1 doesn't survive the first loop.
 */
class_loope:
    mov $7, %edx
1:  mov $6, %ecx
2:  add $1, %ebx
    cmp %eax, %eax
    loope 2b
    je 4f
    add $2, %ebx
4:
    mov $6, %ecx
    or $1, %esi
    loope 3f
    add $2, %ebx
3:  dec %edx
    jnz 1b
    ret

/* LOOPNE: 7 x (5 taken + 1 not taken on RCX == 0 + 1 not taken on ZF == 1). */
class_loopne:
    mov $7, %edx
1:  mov $6, %ecx
2:  add $1, %ebx
    or $1, %esi
    loopne 2b
    mov $6, %ecx
    cmp %eax, %eax
    loopne 3f
    add $2, %ebx
3:  dec %edx
    jnz 1b
    ret

/* JRCXZ: taken for the 10 multiples of 4 in 40..1, not taken for the other 30. */
class_jrcxz:
    mov $40, %edx
1:  mov %edx, %ecx
    and $3, %ecx
    jrcxz 2f
    add $1, %ebx
2:  dec %edx
    jnz 1b
    ret

/* JECXZ (67h): as JRCXZ. */
class_jecxz:
    mov $40, %edx
1:  mov %edx, %ecx
    and $3, %ecx
    jecxz 2f
    add $1, %ebx
2:  dec %edx
    jnz 1b
    ret

/* LOOP over ECX (67h): as LOOP. */
class_loop_ecx:
    mov $7, %edx
1:  mov $6, %ecx
2:  add $1, %ebx
    .byte 0x67
    loop 2b
    dec %edx
    jnz 1b
    ret

.section .rodata
.balign 8
classes:
    .quad class_jcc
    .quad class_loop
    .quad class_loope
    .quad class_loopne
    .quad class_jrcxz
    .quad class_jecxz
    .quad class_loop_ecx
msg:
    .ascii "loop class done\n"
.set msg_len, . - msg
