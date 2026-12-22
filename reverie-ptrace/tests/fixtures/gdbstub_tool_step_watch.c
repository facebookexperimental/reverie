/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include <stdint.h>
#include <sys/syscall.h>
volatile uint64_t reverie_watched;
int main(void) {
  long ret;
  __asm__ volatile(
      "syscall\n"
      ".globl reverie_store\n"
      "reverie_store:\n"
      "  movq $1, reverie_watched(%%rip)\n"
      ".globl reverie_after_store\n"
      "reverie_after_store:\n"
      "  nop\n"
      : "=a"(ret)
      : "a"((long)SYS_clock_getres), "D"((long)0x7e57), "S"((long)0)
      : "rcx", "r11", "memory");
  return ret == 0 ? 0 : 2;
}
