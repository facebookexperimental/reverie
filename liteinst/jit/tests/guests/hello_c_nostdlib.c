/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

static long sys_write(long fd, const char *buf, long len) {
    long ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(1L), "D"(fd), "S"(buf), "d"(len)
                     : "rcx", "r11", "memory");
    return ret;
}

static void __attribute__((noreturn)) sys_exit_group(long code) {
    __asm__ volatile("syscall\n\t1: jmp 1b\n"
                     :
                     : "a"(231L), "D"(code)
                     : "rcx", "r11", "memory");
    __builtin_unreachable();
}

static long __attribute__((noinline)) my_strlen(const char *s) {
    const volatile char *p = s;
    long n = 0;
    while (p[n] != '\0') {
        n++;
    }
    return n;
}

static long __attribute__((noinline)) parse_u8(const char *s) {
    long v = 0;
    while (*s >= '0' && *s <= '9') {
        v = v * 10 + (*s - '0');
        s++;
    }
    return v;
}

static long __attribute__((noinline)) emit_fd1(const char *msg, long len) {
    return sys_write(1, msg, len);
}

static const char HELLO[] = "hello from minijit (c nostdlib)\n";

void __attribute__((noreturn, noinline, used)) c_main(long argc, char **argv) {
    long (*volatile emitter)(const char *, long) = emit_fd1;
    long len = my_strlen(HELLO);
    long n = emitter(HELLO, len);
    long code = 0;
    if (n != len) {
        code = 99;
    } else if (argc >= 2) {
        code = parse_u8(argv[1]);
    }
    sys_exit_group(code);
}

void __attribute__((naked, noreturn)) _start(void) {
    __asm__ volatile(
        "mov (%rsp), %rdi\n\t"
        "lea 8(%rsp), %rsi\n\t"
        "and $-16, %rsp\n\t"
        "call c_main\n\t"
        "1: jmp 1b\n");
}
