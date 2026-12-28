.text
.globl _start
_start:
    pushfq
    popfq
    xor %edi, %edi
    mov $231, %eax
    syscall
1:  jmp 1b
