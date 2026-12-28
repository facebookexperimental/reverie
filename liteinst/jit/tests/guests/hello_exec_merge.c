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
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

enum { PAGE = 4096, ENTRY = 0x100 };

/* Whether one executable mapping covers exactly [start, end). */
static int mapped_as_one(uintptr_t start, uintptr_t end) {
    char line[512];
    int found = 0;
    FILE *maps = fopen("/proc/self/maps", "r");
    if (maps == NULL) {
        return 0;
    }
    while (fgets(line, sizeof(line), maps) != NULL) {
        unsigned long lo, hi;
        char perms[5];
        if (sscanf(line, "%lx-%lx %4s", &lo, &hi, perms) == 3 && lo == start && hi == end &&
            strcmp(perms, "r-xp") == 0) {
            found = 1;
        }
    }
    fclose(maps);
    return found;
}

/* Calls the code at `at`. The copy makes the function pointer without a cast. */
static int call(const unsigned char *at) {
    int (*code)(void);
    memcpy(&code, &at, sizeof(code));
    return code();
}

/*
 * Makes three adjacent pages executable one at a time: middle, low, high. The
 * middle page runs first, so its mapping is known before the kernel merges the
 * other two around it.
 */
int main(void) {
    unsigned char *p =
        mmap(NULL, 3 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        return 90;
    }
    for (int i = 0; i < 3; i++) {
        /* mov eax, 10 + i; ret */
        const unsigned char code[] = {0xb8, (unsigned char)(10 + i), 0, 0, 0, 0xc3};
        memcpy(p + i * PAGE + ENTRY, code, sizeof(code));
    }
    if (mprotect(p + PAGE, PAGE, PROT_READ | PROT_EXEC) != 0) {
        return 91;
    }
    int mid = call(p + PAGE + ENTRY);
    if (mprotect(p, PAGE, PROT_READ | PROT_EXEC) != 0 ||
        mprotect(p + 2 * PAGE, PAGE, PROT_READ | PROT_EXEC) != 0) {
        return 92;
    }
    int merged = mapped_as_one((uintptr_t)p, (uintptr_t)(p + 3 * PAGE));
    int high = call(p + 2 * PAGE + ENTRY);
    printf("merged=%d mid=%d high=%d\n", merged, mid, high);
    return mid + high;
}
