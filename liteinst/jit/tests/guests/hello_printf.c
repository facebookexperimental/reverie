/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include <stdio.h>

int main(void) {
    int sum = 0;
    for (int i = 1; i <= 10; i++) {
        if ((i & 1) == 0) {
            sum += i;
        }
    }
    printf("hello sum=%d from minijit (glibc printf)\n", sum);
    return 0;
}
