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
#include <stdint.h>
#include <stdio.h>

/* A cyclic working set for code-cache eviction. Each stage calls its
 * own chain of distinct functions directly, so returns and direct
 * edges carry the run inside a stage, and the stage table is a
 * function-pointer array, so getting between stages is an indirect
 * transfer. The cycle repeats, which is the point: by the time a
 * stage runs again, a small cache has evicted it, and its blocks have
 * to come back through every one of those paths. */

#define STEP(name, seed)                                                       \
    static __attribute__((noinline)) uint64_t name(uint64_t x) {               \
        x ^= (uint64_t)(seed) * 0x9e3779b97f4a7c15ULL;                        \
        for (int i = 0; i < 7; i++) {                                          \
            x = x * 33 + (uint64_t)(seed + i);                                 \
            if (x & 0x40) {                                                    \
                x ^= x >> 13;                                                  \
            } else if (x & 0x10) {                                             \
                x += 0x2545f4914f6cdd1dULL;                                    \
            } else {                                                           \
                x = (x << 7) | (x >> 57);                                      \
            }                                                                  \
        }                                                                      \
        return x;                                                              \
    }

#define STAGE(n)                                                               \
    STEP(s##n##_0, n * 16 + 0)                                                 \
    STEP(s##n##_1, n * 16 + 1)                                                 \
    STEP(s##n##_2, n * 16 + 2)                                                 \
    STEP(s##n##_3, n * 16 + 3)                                                 \
    STEP(s##n##_4, n * 16 + 4)                                                 \
    STEP(s##n##_5, n * 16 + 5)                                                 \
    STEP(s##n##_6, n * 16 + 6)                                                 \
    STEP(s##n##_7, n * 16 + 7)                                                 \
    STEP(s##n##_8, n * 16 + 8)                                                 \
    STEP(s##n##_9, n * 16 + 9)                                                 \
    STEP(s##n##_10, n * 16 + 10)                                               \
    STEP(s##n##_11, n * 16 + 11)                                               \
    STEP(s##n##_12, n * 16 + 12)                                               \
    STEP(s##n##_13, n * 16 + 13)                                               \
    STEP(s##n##_14, n * 16 + 14)                                               \
    STEP(s##n##_15, n * 16 + 15)                                               \
    static __attribute__((noinline)) uint64_t stage##n(uint64_t x) {           \
        x = s##n##_0(x);                                                       \
        x = s##n##_1(x);                                                       \
        x = s##n##_2(x);                                                       \
        x = s##n##_3(x);                                                       \
        x = s##n##_4(x);                                                       \
        x = s##n##_5(x);                                                       \
        x = s##n##_6(x);                                                       \
        x = s##n##_7(x);                                                       \
        x = s##n##_8(x);                                                       \
        x = s##n##_9(x);                                                       \
        x = s##n##_10(x);                                                      \
        x = s##n##_11(x);                                                      \
        x = s##n##_12(x);                                                      \
        x = s##n##_13(x);                                                      \
        x = s##n##_14(x);                                                      \
        return s##n##_15(x);                                                   \
    }

STAGE(0)
STAGE(1)
STAGE(2)
STAGE(3)
STAGE(4)
STAGE(5)
STAGE(6)
STAGE(7)

typedef uint64_t (*stage_fn)(uint64_t);

int main(void) {
    static stage_fn stages[] = {
        stage0, stage1, stage2, stage3, stage4, stage5, stage6, stage7,
    };
    uint64_t x = 0x0123456789abcdefULL;
    for (int cycle = 0; cycle < 24; cycle++) {
        for (int i = 0; i < 8; i++) {
            x = stages[(i + cycle) % 8](x + (uint64_t)cycle);
        }
    }
    printf("cache-cycle=%016llx\n", (unsigned long long)x);
    return 0;
}
