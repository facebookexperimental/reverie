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
#include <sys/syscall.h>
#include <unistd.h>

/* `kill` stays off the program runner's allowlist, because sending a
 * signal is delivery the runner doesn't own. Natively `kill(pid, 0)`
 * succeeds and the second line prints; translated, the run must refuse
 * by syscall number with only the first line out. */
int main(void) {
    if (write(1, "before\n", 7) != 7) {
        return 2;
    }
    if (syscall(SYS_kill, getpid(), 0) != 0) {
        return 3;
    }
    if (write(1, "after\n", 6) != 6) {
        return 4;
    }
    return 0;
}
