/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

/*
 * The guest of the exec rules test, for every backend (exec_rules.rs).
 *
 * It sets up state of each kind that an exec keeps or drops, and a second
 * thread. Then it makes execs that fail, each for its own reason, and after
 * each one reports the errno and the state that changed. Then it executes
 * itself, and the new image reports the same state. Last, a second thread of
 * that image executes it again. The guest judges nothing: the test compares
 * its lines with those of a native run.
 *
 * argv[1] is this program's path, argv[2] the directory of the files that the
 * failing execs name. Static and without libc, so that only the calls below
 * reach the backend. x86-64 only.
 */

typedef long i64;
typedef unsigned long u64;

#define SYS_write 1
#define SYS_open 2
#define SYS_close 3
#define SYS_lseek 8
#define SYS_mmap 9
#define SYS_mprotect 10
#define SYS_rt_sigaction 13
#define SYS_rt_sigprocmask 14
#define SYS_dup2 33
#define SYS_pause 34
#define SYS_getitimer 36
#define SYS_setitimer 38
#define SYS_getpid 39
#define SYS_execve 59
#define SYS_kill 62
#define SYS_fcntl 72
#define SYS_getcwd 79
#define SYS_chdir 80
#define SYS_umask 95
#define SYS_rt_sigpending 127
#define SYS_sigaltstack 131
#define SYS_prctl 157
#define SYS_gettid 186
#define SYS_timer_create 222
#define SYS_timer_gettime 224
#define SYS_exit_group 231
#define SYS_tgkill 234
#define SYS_prlimit64 302

static i64 raw(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f) {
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
#define CALL(n, a, b, c, d) raw(n, (i64)(a), (i64)(b), (i64)(c), (i64)(d), 0, 0)

static char line[512];
static int at;

static void put(const char *s) {
    while (*s)
        line[at++] = *s++;
}

static void put_num(i64 v) {
    char digits[24];
    int n = 0;
    u64 u = v < 0 ? -(u64)v : (u64)v;
    if (v < 0)
        line[at++] = '-';
    do {
        digits[n++] = (char)('0' + u % 10);
        u /= 10;
    } while (u);
    while (n)
        line[at++] = digits[--n];
}

static void send(void) {
    line[at++] = '\n';
    CALL(SYS_write, 1, line, at, 0);
    at = 0;
}

static u64 number(const char *s) {
    u64 v = 0;
    while (*s >= '0' && *s <= '9')
        v = v * 10 + (u64)(*s++ - '0');
    return v;
}

static i64 length_of(const char *s) {
    i64 n = 0;
    while (s[n])
        n++;
    return n;
}

static int same(const char *a, const char *b) {
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

struct action {
    u64 handler, flags, restorer, mask;
};
struct stack {
    void *base;
    int flags;
    u64 size;
};

/* What the state was set up with, where the new image must be told. */
static u64 mapped, pid, sibling, timer;
static char *directory;
static char altstack[4096] __attribute__((aligned(16)));

enum {
    PID,
    SIBLING,
    FD_KEPT,
    FD_OFFSET,
    FD_CLOSE_ON_EXEC,
    HANDLED,
    IGNORED,
    MASK,
    PENDING,
    ALTSTACK,
    MAPPING,
    NAME,
    CWD,
    UMASK,
    KEEPCAPS,
    DEATH_SIGNAL,
    INTERVAL_TIMER,
    POSIX_TIMER,
    FIELDS
};
static const char *const names[FIELDS] = {
    "pid",          "sibling", "fd-kept",  "fd-offset", "fd-close-on-exec",
    "handled",      "ignored", "mask",     "pending",   "altstack",
    "mapping",      "name",    "cwd",      "umask",     "keepcaps",
    "death-signal", "itimer",  "posix-timer"};

static i64 disposition(int signal) {
    struct action now = {0, 0, 0, 0};
    i64 r = CALL(SYS_rt_sigaction, signal, 0, &now, 8);
    /* Default, ignored, or a handler, whose address says nothing here. */
    return r < 0 ? r : now.handler > 1 ? 2 : (i64)now.handler;
}

static void observe(i64 *state) {
    u64 set = 0;
    struct stack stack = {0, 0, 0};
    char text[256];
    i64 r, value;
    int small = 0;
    u64 times[4] = {0, 0, 0, 0};

    state[PID] = CALL(SYS_getpid, 0, 0, 0, 0) == (i64)pid;
    state[SIBLING] = CALL(SYS_tgkill, pid, sibling, 0, 0);
    state[FD_KEPT] = CALL(SYS_fcntl, 20, 1, 0, 0);
    state[FD_OFFSET] = CALL(SYS_lseek, 20, 0, 1, 0);
    state[FD_CLOSE_ON_EXEC] = CALL(SYS_fcntl, 21, 1, 0, 0);
    state[HANDLED] = disposition(10);
    state[IGNORED] = disposition(12);
    r = CALL(SYS_rt_sigprocmask, 0, 0, &set, 8);
    state[MASK] = r < 0 ? r : (i64)set;
    set = 0;
    r = CALL(SYS_rt_sigpending, &set, 8, 0, 0);
    state[PENDING] = r < 0 ? r : (i64)set;
    r = CALL(SYS_sigaltstack, 0, &stack, 0, 0);
    state[ALTSTACK] = r < 0 ? r : stack.flags;
    /* The kernel reads the word for us, or says it can't. */
    state[MAPPING] = CALL(SYS_rt_sigprocmask, 0, mapped, 0, 8);
    for (r = 0; r < 16; r++)
        text[r] = 0;
    r = CALL(SYS_prctl, 16, text, 0, 0);
    state[NAME] = r < 0 ? r : same(text, "before") ? 1 : same(text, "exec_rules_gues") ? 2 : 3;
    r = CALL(SYS_getcwd, text, sizeof text, 0, 0);
    state[CWD] = r < 0 ? r : same(text, directory);
    value = CALL(SYS_umask, 0, 0, 0, 0);
    CALL(SYS_umask, value, 0, 0, 0);
    state[UMASK] = value;
    state[KEEPCAPS] = CALL(SYS_prctl, 7, 0, 0, 0);
    r = CALL(SYS_prctl, 2, &small, 0, 0);
    state[DEATH_SIGNAL] = r < 0 ? r : small;
    r = CALL(SYS_getitimer, 0, times, 0, 0);
    state[INTERVAL_TIMER] = r < 0 ? r : times[2] != 0 || times[3] != 0;
    state[POSIX_TIMER] = CALL(SYS_timer_gettime, timer, times, 0, 0);
}

static void handler(int signal) { (void)signal; }

__asm__(".globl restore\n"
        "restore:\n"
        "  mov $15, %eax\n"
        "  syscall\n"
        /* clone(flags, stack), and the child calls the third argument. */
        ".globl clone_thread\n"
        "clone_thread:\n"
        "  mov %rdx, %r9\n"
        "  mov $56, %eax\n"
        "  xor %edx, %edx\n"
        "  xor %r10d, %r10d\n"
        "  xor %r8d, %r8d\n"
        "  syscall\n"
        "  test %eax, %eax\n"
        "  jz 1f\n"
        "  ret\n"
        "1:\n"
        "  call *%r9\n"
        "  hlt\n");
extern void restore(void);
extern i64 clone_thread(i64 flags, void *stack, void (*run)(void));

static i64 start_thread(void (*run)(void)) {
    static char stack[4096] __attribute__((aligned(16)));
    /* CLONE_VM, FS, FILES, SIGHAND, THREAD and SYSVSEM. */
    return clone_thread(0x50f00, stack + sizeof stack, run);
}

static void wait_forever(void) {
    for (;;)
        CALL(SYS_pause, 0, 0, 0, 0);
}

/* One byte too long for an argument; from its second byte on, the longest. */
static char long_argument[131073];
static char long_preload[100000] = "LD_PRELOAD=";
static char *many[100001];

/* `many`, as `count` arguments of which the first `longest` are the longest. */
static char **arguments(int count, int longest) {
    int i;
    for (i = 0; i < count; i++)
        many[i] = i < longest ? long_argument + 1 : (char *)"a";
    many[count] = 0;
    return many;
}

/* `many`, as `count` times the same string. */
static char **repeated(char *string, int count) {
    int i;
    for (i = 0; i < count; i++)
        many[i] = string;
    many[count] = 0;
    return many;
}

/* `many`, as 6000 strings that take `room` bytes with their NULs. */
static char **filling(i64 room) {
    i64 longest = (room - 6000 * 2) / (131072 - 2);
    i64 last = room - longest * 131072 - (5999 - longest) * 2;
    arguments(6000, (int)longest);
    many[5999] = long_argument + 131072 - (last - 1);
    return many;
}

/* The same strings, with a short one first. */
static char **small_first(char **strings) {
    char *first = strings[0];
    strings[0] = strings[5998];
    strings[5998] = first;
    return strings;
}

/* Reports how a step of the set-up went. */
static void step(const char *name, i64 result) {
    put("W set-up-");
    put(name);
    put(" ");
    put_num(result);
    send();
}

static void set_up(void) {
    struct action caught = {(u64)handler, 0x04000000, (u64)restore, 0};
    struct action ignored = {1, 0x04000000, (u64)restore, 0};
    struct stack stack = {altstack, 0, sizeof altstack};
    u64 mask = (1ul << 0) | (1ul << 14);
    /* An hour: the run is long over before it. */
    u64 hour[4] = {0, 0, 3600, 0};
    int id = 0;
    i64 r;

    pid = (u64)CALL(SYS_getpid, 0, 0, 0, 0);
    r = CALL(SYS_open, "data", 0, 0, 0);
    step("fd-kept", CALL(SYS_dup2, r, 20, 0, 0) - 20);
    step("fd-offset", CALL(SYS_lseek, 20, 3, 0, 0) - 3);
    step("fd-close-on-exec", CALL(SYS_dup2, r, 21, 0, 0) - 21 + CALL(SYS_fcntl, 21, 2, 1, 0));
    CALL(SYS_close, r, 0, 0, 0);
    step("handled", CALL(SYS_rt_sigaction, 10, &caught, 0, 8));
    step("ignored", CALL(SYS_rt_sigaction, 12, &ignored, 0, 8));
    step("mask", CALL(SYS_rt_sigprocmask, 2, &mask, 0, 8));
    /* Before the signals: KVM creates no thread while one is pending for the
     * process. The thread inherits the mask, so neither signal is delivered. */
    r = start_thread(wait_forever);
    sibling = (u64)r;
    step("sibling", r < 0 ? r : 0);
    step("pending-process", CALL(SYS_kill, pid, 1, 0, 0));
    step("pending-thread", CALL(SYS_tgkill, pid, pid, 15, 0));
    step("altstack", CALL(SYS_sigaltstack, &stack, 0, 0, 0));
    /* At an address that nothing else gets in the new image. */
    r = raw(SYS_mmap, 0x8000000, 4096, 3, 0x32, -1, 0);
    mapped = (u64)r;
    step("mapping", r < 0 ? r : 0);
    step("name", CALL(SYS_prctl, 15, "before", 0, 0));
    CALL(SYS_umask, 027, 0, 0, 0);
    step("keepcaps", CALL(SYS_prctl, 8, 1, 0, 0));
    step("death-signal", CALL(SYS_prctl, 1, 10, 0, 0));
    step("itimer", CALL(SYS_setitimer, 0, hour, 0, 0));
    step("posix-timer", CALL(SYS_timer_create, 1, 0, &id, 0));
    timer = (u64)id;
}

static void line_of(const char *name, i64 value) {
    put("W ");
    put(name);
    put(" ");
    put_num(value);
    send();
}

static void failing(const char *name, const char *path, char **argv, char **envp) {
    char *none[1] = {0};
    char *own[2] = {(char *)path, 0};
    i64 before[FIELDS], after[FIELDS];
    i64 r;
    int field, changed = 0;
    observe(before);
    r = CALL(SYS_execve, path, argv ? argv : own, envp ? envp : none, 0);
    observe(after);
    put("W failed-");
    put(name);
    put(" errno=");
    put_num(r);
    put(" changed=");
    for (field = 0; field < FIELDS; field++) {
        if (before[field] != after[field]) {
            if (changed++)
                put(",");
            put(names[field]);
        }
    }
    if (!changed)
        put("none");
    send();
}

static void report(const char *when) {
    i64 state[FIELDS];
    int field;
    observe(state);
    for (field = 0; field < FIELDS; field++) {
        put("W ");
        put(when);
        put("-");
        put(names[field]);
        put(" ");
        put_num(state[field]);
        send();
    }
}

static char *decimal(u64 v, char *end) {
    *--end = 0;
    do {
        *--end = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    return end;
}

static char *worker_argv[4];

/* What the thread that made the last exec is, and the exec's result: 0 in the
 * new image. Linux gives that thread the process ID. */
static void report_worker(i64 result) {
    line_of("worker-exec", result);
    line_of("worker-pid", CALL(SYS_getpid, 0, 0, 0, 0) == (i64)pid);
    line_of("worker-tid", CALL(SYS_gettid, 0, 0, 0, 0) == (i64)pid);
    line_of("worker-ignored", disposition(12));
    CALL(SYS_exit_group, 14, 0, 0, 0);
}

static void exec_from_worker(void) {
    char *none[1] = {0};
    report_worker(CALL(SYS_execve, worker_argv[0], worker_argv, none, 0));
}

void entry(long *stack) {
    long argc = stack[0];
    char **argv = (char **)(stack + 1);
    char texts[4][24];
    char **next;
    char *none[1] = {0};
    char *long_argv[3], *long_envp[2] = {long_argument, 0};
    i64 r, length, room;
    u64 stack_limit[2] = {8 << 20, 8 << 20};

    if (argc > 7 && same(argv[1], "after")) {
        directory = argv[2];
        pid = number(argv[3]);
        sibling = number(argv[4]);
        mapped = number(argv[5]);
        timer = number(argv[6]);
        report("after");
        line_of("after-argument-count", argc);
        for (r = 7, length = 0; r < argc; r++)
            length += length_of(argv[r]);
        line_of("after-argument-bytes", length);
        /* Ignoring the pending signals drops them: see set_up. */
        {
            struct action ignore = {1, 0x04000000, (u64)restore, 0};
            CALL(SYS_rt_sigaction, 1, &ignore, 0, 8);
            CALL(SYS_rt_sigaction, 15, &ignore, 0, 8);
        }
        worker_argv[0] = argv[0];
        worker_argv[1] = (char *)"worker";
        worker_argv[2] = argv[3];
        worker_argv[3] = 0;
        r = start_thread(exec_from_worker);
        if (r > 0)
            wait_forever();
        /* No thread, so no exec either. */
        report_worker(r);
    }
    if (argc == 3 && same(argv[1], "worker")) {
        pid = number(argv[2]);
        report_worker(0);
    }
    if (argc != 3)
        CALL(SYS_exit_group, 20, 0, 0, 0);
    directory = argv[2];
    if (CALL(SYS_chdir, directory, 0, 0, 0) != 0)
        CALL(SYS_exit_group, 21, 0, 0, 0);
    set_up();
    report("before");

    failing("missing", "missing", 0, 0);
    failing("forbidden", "forbidden", 0, 0);
    failing("directory", ".", 0, 0);
    failing("below-a-file", "data/x", 0, 0);
    failing("empty-path", "", 0, 0);
    failing("text", "text", 0, 0);
    failing("cut", "cut", 0, 0);
    failing("no-machine", "no-machine", 0, 0);
    failing("lost-loader", "lost-loader", 0, 0);
    failing("orphan-script", "orphan-script", 0, 0);
    failing("script-loop", "script-loop", 0, 0);
    failing("forbidden-loader", "forbidden-loader", 0, 0);
    failing("forbidden-script", "forbidden-script", 0, 0);
    failing("directory-script", "directory-script", 0, 0);
    failing("pipe", "pipe", 0, 0);
    failing("bad-path", (char *)8, 0, 0);
    failing("bad-argv", argv[1], (char **)8, 0);
    for (r = 0; r + 1 < (i64)sizeof long_argument; r++)
        long_argument[r] = 'a';
    long_argv[0] = argv[1];
    long_argv[1] = long_argument;
    long_argv[2] = 0;
    failing("long-argument", argv[1], long_argv, 0);
    /* A file whose loader is missing: Linux reads the arguments first. */
    failing("many-arguments", "lost-loader", arguments(6000, 0), 0);
    failing("much-argument-text", "lost-loader", arguments(6000, 12), 0);
    failing("too-much-argument-text", "lost-loader", arguments(6000, 50), 0);
    failing("many-environment-strings", "lost-loader", 0, arguments(70000, 0));
    /* The exact limit: with a stack of 8 MiB, 2 MiB for the file name, the
     * pointers and the strings. KVM's stack is always 8 MiB, and it refuses
     * the call that says so. */
    CALL(SYS_prlimit64, 0, 3, stack_limit, 0);
    /* One string named again and again: Linux counts it each time. An in-guest
     * runtime adds its own name to each such entry, and must neither run out
     * of memory for that nor start the program without itself. */
    for (r = 11; r + 1 < (i64)sizeof long_preload; r++)
        long_preload[r] = 'a';
    failing("much-preload-text", "lost-loader", 0, repeated(long_preload, 200));
    failing("many-preloads", "lost-loader", 0, repeated((char *)"LD_PRELOAD=", 100000));
    room = (2 << 20) - 12 - 6000 * 8;
    failing("fullest-arguments", "lost-loader", filling(room), 0);
    failing("one-byte-over", "lost-loader", filling(room + 1), 0);
    /* Without arguments there is an empty one: a pointer and a NUL. */
    failing("fullest-environment", "lost-loader", none, filling(room - 9));
    failing("environment-over", "lost-loader", none, filling(room - 8));
    /* A script's name and its interpreter take the place of the first
     * argument, here "a". */
    room = (2 << 20) - 14 - 6000 * 8 + 2 - 14 - (length_of(directory) + 9);
    failing("fullest-script", "orphan-script", small_first(filling(room)), 0);
    failing("script-over", "orphan-script", small_first(filling(room + 1)), 0);
    /* Where two things are wrong, the first that Linux looks at counts: the
     * file, the environment from its end, the arguments from theirs. */
    failing("missing-and-long", "missing", long_argv, 0);
    long_argv[0] = (char *)8;
    failing("bad-then-long", argv[1], long_argv, 0);
    long_argv[0] = long_argument;
    long_argv[1] = (char *)8;
    failing("long-then-bad", argv[1], long_argv, 0);
    failing("bad-and-long-environment", argv[1], long_argv, long_envp);
    /* More pointers than there is room for, up to a page that can't be read.
     * Linux counts both lists to their ends before it says that they are too
     * long. */
    next = (char **)raw(SYS_mmap, 0, 514 * 4096, 3, 0x22, -1, 0);
    step("crowd", (i64)next < 0 ? (i64)next
                                : CALL(SYS_mprotect, next + 513 * 512, 4096, 0, 0));
    for (r = 0; r < 513 * 512; r++)
        next[r] = (char *)"a";
    failing("endless-arguments", "lost-loader", next, 0);
    next[513 * 512 - 1] = 0;
    failing("crowd", "lost-loader", next, 0);
    failing("crowd-and-bad-environment", "lost-loader", next, (char **)8);

    /* The first seven are replaced, so eight of the longest stay. */
    next = arguments(6000, 15);
    next[0] = argv[1];
    next[1] = (char *)"after";
    next[2] = directory;
    next[3] = decimal(pid, texts[0] + sizeof texts[0]);
    next[4] = decimal(sibling, texts[1] + sizeof texts[1]);
    next[5] = decimal(mapped, texts[2] + sizeof texts[2]);
    next[6] = decimal(timer, texts[3] + sizeof texts[3]);
    r = CALL(SYS_execve, argv[1], next, none, 0);
    line_of("exec-returned", r);
    CALL(SYS_exit_group, 24, 0, 0, 0);
}

__asm__(".globl _start\n"
        "_start:\n"
        "  xor %rbp, %rbp\n"
        "  mov %rsp, %rdi\n"
        "  and $-16, %rsp\n"
        "  call entry\n"
        "  hlt\n");
