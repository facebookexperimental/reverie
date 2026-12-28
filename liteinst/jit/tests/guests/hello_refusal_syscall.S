.text
.globl _start
_start:
    mov $102, %eax
    syscall
    xor %edi, %edi
    mov $231, %eax
    syscall
1:  jmp 1b
