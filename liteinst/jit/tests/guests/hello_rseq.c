/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc, char **argv) {
    errno = 0;
    long rc = syscall(SYS_rseq, NULL, 32, 0, 0);
    int err = errno;
    int expect_enosys = (argc >= 2 && strcmp(argv[1], "--expect-enosys") == 0);
    if (expect_enosys) {
        if (rc != -1 || err != ENOSYS) {
            fprintf(stderr, "expected rseq -ENOSYS, got rc=%ld errno=%d\n", rc, err);
            return 1;
        }
        puts("hello from minijit (glibc rseq ENOSYS)");
        return 0;
    }
    puts("hello from minijit (glibc rseq ENOSYS)");
    return 0;
}
