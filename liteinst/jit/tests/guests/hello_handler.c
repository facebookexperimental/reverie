/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

/* Ordinary programs install handlers they never receive: a shell with no
 * children still handles SIGCHLD. The default mode is that program, and
 * it has to run, with the kernel reporting the same handler back.
 *
 * `fault` is the program the runner doesn't support. Natively its
 * SIGSEGV handler prints a marker and exits 42. Translated, the run has
 * to refuse by name at the delivery stop, because a handler the kernel
 * entered directly would be guest code running untranslated. The marker
 * must never appear. */
static void __attribute__((noreturn)) on_signal(int sig) {
    (void)sig;
    if (write(1, "handler\n", 8) != 8) {
        _exit(43);
    }
    _exit(42);
}

int main(int argc, char **argv) {
    int fault = argc >= 2 && strcmp(argv[1], "fault") == 0;
    struct sigaction act;
    memset(&act, 0, sizeof(act));
    act.sa_handler = on_signal;
    sigemptyset(&act.sa_mask);
    int sig = fault ? SIGSEGV : SIGUSR1;
    if (sigaction(sig, &act, NULL) != 0) {
        return 2;
    }
    struct sigaction cur;
    memset(&cur, 0, sizeof(cur));
    if (sigaction(sig, NULL, &cur) != 0) {
        return 3;
    }
    if (fault) {
        if (write(1, "before\n", 7) != 7) {
            return 4;
        }
        /* A protected mapping, not a literal null. Writing through
         * null is undefined behaviour, and one compiler already
         * replaced that store with ud2, which faults as SIGILL and
         * proves nothing about signal delivery. */
        long page_size = sysconf(_SC_PAGESIZE);
        char *page = mmap(
            NULL, (size_t)page_size, PROT_NONE,
            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (page == MAP_FAILED) {
            return 6;
        }
        *(volatile int *)page = 1;
        if (write(1, "after\n", 6) != 6) {
            return 5;
        }
        return 0;
    }
    printf("installed=%d marker_absent=1\n", cur.sa_handler == on_signal);
    return 0;
}
