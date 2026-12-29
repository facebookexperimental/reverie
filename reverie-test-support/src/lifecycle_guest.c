/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

/*
 * The lifecycle contract guest, shared by every backend test.
 *
 * Built static with -nostdlib so no libc startup, wrapper or cached pid can
 * stand between this program and the calls under test: each lifecycle call
 * goes out by raw syscall number, exactly as named. The guest is also the
 * test's independent witness. It writes one short line to stdout for every
 * outcome it can see -- a child announcing itself, a parent reporting a
 * wait status, a new image announcing the token it was execed with, an
 * errno it was handed -- and nothing tells it what any backend recorded or
 * which gaps the test expects. A refusal is reported, never asserted here,
 * because the refusals are rows the test exists to record.
 *
 * One scenario runs per invocation, named in argv[2], with this program's
 * own path in argv[1] for the exec scenarios. Separate runs keep a refused
 * or replaced image from destroying later rows, and they let a backend arm
 * exec watching only where its contract allows it. The scenarios are the
 * lifecycle calls, one at a time: fork, vfork, fork-exec, exec-failed,
 * exec-root and exit.
 *
 * Exit codes: children exit 11 (fork), 12 (vfork) or 13 (execed child);
 * a forked child whose exec is refused exits 23 with the errno on its line.
 * The first process exits 10 when it finishes a scenario itself, 14 when
 * the exec-root or exit scenario ends it, and 24 when its own exec is
 * refused.
 *
 * x86-64 only, like the backend unit tests that run it.
 */

typedef long i64;
typedef unsigned long u64;

#define SYS_write 1
#define SYS_fork 57
#define SYS_execve 59
#define SYS_exit 60
#define SYS_wait4 61
#define SYS_vfork 58
#define SYS_getpid 39

static i64 raw6(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f) {
    i64 r;
    register i64 r10 __asm__("r10") = d;
    register i64 r8 __asm__("r8") = e;
    register i64 r9 __asm__("r9") = f;
    __asm__ volatile("syscall"
                     : "=a"(r)
                     : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8),
                       "r"(r9)
                     : "rcx", "r11", "memory");
    return r;
}

static i64 raw1(i64 n, i64 a) { return raw6(n, a, 0, 0, 0, 0, 0); }
static i64 raw0(i64 n) { return raw6(n, 0, 0, 0, 0, 0, 0); }

static int eq(const char *a, const char *b) {
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

/*
 * One witness line: "W <event> pid=<pid> result=<result> status=<status>\n"
 * Assembled in a static buffer and written with a single write, so a parent
 * and child can't interleave halves of a line. A vfork child shares the
 * parent's memory, and a static buffer is still safe there: the parent is
 * suspended until the child exits, and it rewrites the buffer afterwards.
 */
static char line[160];
static int at;

static void put(const char *s) {
    while (*s)
        line[at++] = *s++;
}

static void put_num(i64 v) {
    char digits[24];
    int n = 0;
    unsigned long u;
    if (v < 0) {
        line[at++] = '-';
        u = (unsigned long)(-(v + 1)) + 1;
    } else {
        u = (unsigned long)v;
    }
    if (u == 0)
        digits[n++] = '0';
    while (u) {
        digits[n++] = (char)('0' + u % 10);
        u /= 10;
    }
    while (n)
        line[at++] = digits[--n];
}

static void witness(const char *event, i64 result, i64 status) {
    at = 0;
    put("W ");
    put(event);
    put(" pid=");
    put_num(raw0(SYS_getpid));
    put(" result=");
    put_num(result);
    put(" status=");
    put_num(status);
    line[at++] = '\n';
    raw6(SYS_write, 1, (i64)line, at, 0, 0, 0);
}

static void die(i64 code) {
    raw1(SYS_exit, code);
    __builtin_unreachable();
}

/* Waits for one child and reports the raw wait status the kernel gave. */
static void wait_for(const char *event, i64 child) {
    int status = 0;
    i64 r = raw6(SYS_wait4, child, (i64)&status, 0, 0, 0, 0);
    witness(event, r < 0 ? r : child, status);
}

static i64 exec_self(char *path, char *token) {
    char *argv[4];
    char *envp[1];
    argv[0] = path;
    argv[1] = path;
    argv[2] = token;
    argv[3] = 0;
    envp[0] = 0;
    return raw6(SYS_execve, (i64)path, (i64)argv, (i64)envp, 0, 0, 0);
}

void entry(long *stack) {
    long argc = stack[0];
    char **argv = (char **)(stack + 1);
    char *path = argc > 1 ? argv[1] : (char *)"";
    char *scenario = argc > 2 ? argv[2] : (char *)"";

    if (eq(scenario, "execed-child")) {
        witness("exec-child", 0, 0);
        die(13);
    }
    if (eq(scenario, "execed-root")) {
        witness("exec-root", 0, 0);
        die(14);
    }

    witness("root", 0, 0);

    if (eq(scenario, "fork")) {
        i64 child = raw0(SYS_fork);
        if (child == 0) {
            witness("fork-child", 0, 0);
            die(11);
        }
        if (child < 0) {
            witness("fork", child, 0);
            die(10);
        }
        wait_for("fork", child);
        die(10);
    }
    if (eq(scenario, "vfork")) {
        i64 child = raw0(SYS_vfork);
        if (child == 0) {
            /* Shared memory until exit: witness, then die. Nothing here
             * returns through the parent's frame. */
            witness("vfork-child", 0, 0);
            die(12);
        }
        if (child < 0) {
            witness("vfork", child, 0);
            die(10);
        }
        wait_for("vfork", child);
        die(10);
    }
    if (eq(scenario, "fork-exec")) {
        i64 child = raw0(SYS_fork);
        if (child == 0) {
            i64 r = exec_self(path, (char *)"execed-child");
            witness("exec-child-refused", r, 0);
            die(23);
        }
        if (child < 0) {
            witness("fork-exec", child, 0);
            die(10);
        }
        wait_for("fork-exec", child);
        die(10);
    }
    if (eq(scenario, "exec-failed")) {
        char *missing = (char *)"/nonexistent/reverie-lifecycle-guest";
        char *args[2];
        char *envp[1];
        args[0] = missing;
        args[1] = 0;
        envp[0] = 0;
        i64 r = raw6(SYS_execve, (i64)missing, (i64)args, (i64)envp, 0, 0, 0);
        witness("exec-failed", r, 0);
        die(10);
    }
    if (eq(scenario, "exec-root")) {
        i64 r = exec_self(path, (char *)"execed-root");
        witness("exec-root-refused", r, 0);
        die(24);
    }
    if (eq(scenario, "exit")) {
        die(14);
    }
    witness("unknown-scenario", -1, 0);
    die(25);
}

__asm__(".globl _start\n"
        "_start:\n"
        "  xor %rbp, %rbp\n"
        "  mov %rsp, %rdi\n"
        "  and $-16, %rsp\n"
        "  call entry\n"
        "  mov $60, %rax\n"
        "  mov $26, %rdi\n"
        "  syscall\n");
