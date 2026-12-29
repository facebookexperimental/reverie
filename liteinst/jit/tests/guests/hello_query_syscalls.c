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
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

/* The read-only queries ordinary programs make before they do anything
 * interesting: the shell asks who its parent and process group are,
 * Python duplicates stdin, and a directory listing asks about the
 * filesystem and its extended attributes. Raw syscalls throughout, so
 * the guest can't pass by way of a wrapper that took another route.
 * Pids differ between runs, so the guest prints relations and errnos,
 * which a native run and a translated run must agree on exactly. */
int main(void) {
    long ppid = syscall(SYS_getppid);
    long pgrp = syscall(SYS_getpgrp);
    long duped = syscall(SYS_dup, 1);
    int dup_write = -1;
    if (duped >= 0) {
        dup_write = (int)write((int)duped, "dup\n", 4);
        close((int)duped);
    }
    char statfs_buf[128];
    memset(statfs_buf, 0, sizeof(statfs_buf));
    long statfs_rc = syscall(SYS_statfs, "/", statfs_buf);
    long statfs_type = 0;
    memcpy(&statfs_type, statfs_buf, sizeof(statfs_type));
    errno = 0;
    long getx_rc = syscall(SYS_getxattr, "/", "user.minijit_absent", NULL, 0);
    int getx_errno = errno;
    errno = 0;
    long lgetx_rc = syscall(SYS_lgetxattr, "/", "user.minijit_absent", NULL, 0);
    int lgetx_errno = errno;
    printf(
        "ppid=%d pgrp=%d dup=%d dup_write=%d statfs=%ld type=%d "
        "getx=%ld/%d lgetx=%ld/%d\n",
        ppid > 0,
        pgrp > 0,
        duped >= 3,
        dup_write,
        statfs_rc,
        statfs_type != 0,
        getx_rc,
        getx_errno,
        lgetx_rc,
        lgetx_errno);
    return 0;
}
