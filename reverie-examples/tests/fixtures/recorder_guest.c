/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

/* Static raw-entry recorder guest: fixed syscalls by mode, no libc. */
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

static int same_text(const char* left, const char* right) {
  long index = 0;
  while (left[index] != '\0' && left[index] == right[index])
    index++;
  return left[index] == right[index];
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

int recorder_guest_main(long* initial_stack) {
  char** argv = (char**)(initial_stack + 1);
  if (initial_stack[0] != 2)
    return 2;
  if (same_text(argv[1], "exit0"))
    return 0;
  if (same_text(argv[1], "exit1"))
    return 1;
  if (same_text(argv[1], "hello"))
    return write_all("hello\n", 6) ? 0 : 2;
  if (same_text(argv[1], "echo3"))
    return write_all("a\n", 2) ? 3 : 2;
  return 2;
}

__asm__(
    ".text\n"
    ".globl _start\n"
    ".type _start,@function\n"
    "_start:\n"
    "mov %rsp,%rdi\n"
    "and $-16,%rsp\n"
    "call recorder_guest_main\n"
    "mov %eax,%edi\n"
    "mov $" STRINGIFY(__NR_exit_group) ",%eax\n"
    "syscall\n"
    "ud2\n"
    ".size _start,.-_start\n"
    ".section .note.GNU-stack,\"\",@progbits\n");
