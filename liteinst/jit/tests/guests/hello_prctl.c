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
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

/* `capbset` is what a directory listing asks: whether a capability is in
 * the bounding set. That's a read, and it works translated. `dumpable`
 * would change who may read this process, which is the tracer's
 * business, so it refuses by name even though it succeeds natively. */
int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "dumpable") == 0) {
        if (write(1, "before\n", 7) != 7) {
            return 2;
        }
        long rc = syscall(SYS_prctl, PR_SET_DUMPABLE, 0, 0, 0, 0);
        printf("dumpable=%ld\n", rc);
        return 0;
    }
    long rc = syscall(SYS_prctl, PR_CAPBSET_READ, 33 /* CAP_MAC_OVERRIDE */, 0, 0, 0);
    printf("capbset=%ld\n", rc);
    return rc < 0 ? 3 : 0;
}
