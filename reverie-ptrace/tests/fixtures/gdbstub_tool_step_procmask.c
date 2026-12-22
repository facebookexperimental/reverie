/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include <stdint.h>
#include <sys/syscall.h>
volatile uint64_t reverie_marker;
static uint64_t oldmask;
int main(void) {
  long ret;
  register long r10 __asm__("r10") = 8;
  /* Tool answers getppid with 14 (rt_sigprocmask) and arms TF, so the
     stepped instruction is the second syscall: procmask(0,NULL,&old,8). */
  __asm__ volatile(
      "syscall\n"
      "syscall\n"
      ".globl reverie_after_procmask\n"
      "reverie_after_procmask:\n"
      "  movq $1, reverie_marker(%%rip)\n"
      "  nop\n"
      : "=a"(ret)
      : "a"((long)SYS_getppid), "D"((long)0), "S"((long)0),
        "d"((long)&oldmask), "r"(r10)
      : "rcx", "r11", "memory");
  return ret == 0 ? 0 : 2;
}
