/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * Licensed under the BSD-style license in the root LICENSE file.
 */

/* A labelled read from a pipe controlled by the host test. */
#include <sys/syscall.h>

int main(void) {
  char byte = 0;
  long result;
  __asm__ volatile(
      ".globl reverie_before_read\n"
      "reverie_before_read:\n"
      "  nop\n"
      ".globl reverie_read\n"
      "reverie_read:\n"
      "  syscall\n"
      ".globl reverie_after_read\n"
      "reverie_after_read:\n"
      "  nop\n"
      : "=a"(result)
      : "a"((long)SYS_read), "D"((long)0), "S"(&byte), "d"((long)1)
      : "rcx", "r11", "memory");
  return result == 1 && byte == 'x' ? 0 : 1;
}
