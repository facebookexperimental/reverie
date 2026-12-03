/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

/* Static raw-entry echo foil for counter2. It never reads envp. */
#include <asm/unistd.h>

#define STRINGIFY_INNER(x) #x
#define STRINGIFY(x) STRINGIFY_INNER(x)

static __attribute__((always_inline)) inline long
raw3(long number, long a, long b, long c) {
  long result;
  __asm__ volatile("syscall"
                   : "=a"(result)
                   : "a"(number), "D"(a), "S"(b), "d"(c)
                   : "rcx", "r11", "memory");
  return result;
}

static long text_length(const char* text) {
  long length = 0;
  while (text[length] != '\0')
    length++;
  return length;
}

static int write_all(const char* bytes, long length) {
  while (length != 0) {
    long count = raw3(__NR_write, 1, (long)bytes, length);
    if (count == -4) /* EINTR */
      continue;
    if (count <= 0 || count > length)
      return 0;
    bytes += count;
    length -= count;
  }
  return 1;
}

int counter2_echo_main(long* initial_stack) {
  long argc = initial_stack[0];
  char** argv = (char**)(initial_stack + 1);
  if (argc < 1)
    return 2;
  for (long index = 1; index < argc; index++) {
    if (index > 1 && !write_all(" ", 1))
      return 2;
    if (!write_all(argv[index], text_length(argv[index])))
      return 2;
  }
  if (!write_all("\n", 1))
    return 2;
  return 0;
}

__asm__(
    ".text\n"
    ".globl _start\n"
    ".type _start,@function\n"
    "_start:\n"
    "mov %rsp,%rdi\n"
    "and $-16,%rsp\n"
    "call counter2_echo_main\n"
    "mov %eax,%edi\n"
    "mov $" STRINGIFY(__NR_exit_group) ",%eax\n"
    "syscall\n"
    "ud2\n"
    ".size _start,.-_start\n"
    ".section .note.GNU-stack,\"\",@progbits\n"
    ".previous\n");
