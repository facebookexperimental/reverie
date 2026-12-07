/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

/* Dynamic recorder guest for the in-guest preload backends. */

static int same_text(const char* left, const char* right) {
  long index = 0;
  while (left[index] != '\0' && left[index] == right[index])
    index++;
  return left[index] == right[index];
}

int main(int argc, char** argv) {
  if (argc != 2)
    return 2;
  if (same_text(argv[1], "exit0"))
    return 0;
  if (same_text(argv[1], "exit1"))
    return 1;
  return 2;
}
