/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    puts("hello from minijit (ordinary glibc)");
    if (argc >= 2) {
        return atoi(argv[1]);
    }
    return 0;
}
