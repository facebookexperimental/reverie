/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

/*
 * SIGTRAP stops just past a breakpoint site that execution never ran.
 *
 * The test sets a breakpoint at reverie_notice_site, a nop followed by
 * a jump to the finish code. Neither mode executes that nop:
 *
 * - "notice": the guest blocks SIGTRAP, kills a child cloned
 *   with SIGTRAP as its exit signal, and then takes SIGUSR1. Its
 *   handler rewrites the signal frame so the return lands just past
 *   the site with SIGTRAP unblocked, which is where Linux delivers
 *   the genuine child notice.
 * - "step": the guest sets the trap flag and jumps just past the
 *   site, so the kernel's single-step trap stops there.
 *
 * The finish code exits 0 only when the notice mode's handler saw the
 * child's death once, or when the step mode saw no SIGTRAP handler at
 * all. Other outcomes exit with a distinct status.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

static volatile int handled, code, status_seen;
static volatile pid_t pid_seen, child_pid;
static int notice_mode;

extern char reverie_notice_site[], reverie_after_notice_site[];

static void trap_handler(int sig, siginfo_t* si, void* uc) {
  (void)sig;
  (void)uc;
  handled++;
  code = si->si_code;
  pid_seen = si->si_pid;
  status_seen = si->si_status;
}

static void usr1_handler(int sig, siginfo_t* si, void* raw) {
  (void)sig;
  (void)si;
  ucontext_t* uc = raw;
  uc->uc_mcontext.gregs[REG_RIP] = (greg_t)reverie_after_notice_site;
  sigdelset(&uc->uc_sigmask, SIGTRAP);
}

void reverie_notice_finish(void) {
  __asm__ volatile("pushfq\n andl $~0x100, (%%rsp)\n popfq\n" : : : "cc", "memory");
  if (notice_mode) {
    _exit(handled == 1 && code == CLD_KILLED && pid_seen == child_pid &&
                  status_seen == SIGKILL
              ? 0
              : 42);
  }
  _exit(handled == 0 ? 0 : 43);
}

__asm__(
    ".pushsection .text\n"
    ".globl reverie_notice_site\n"
    "reverie_notice_site:\n"
    "  nop\n"
    ".globl reverie_after_notice_site\n"
    "reverie_after_notice_site:\n"
    "  jmp reverie_notice_finish\n"
    ".popsection\n");

static int install(int sig, void (*handler)(int, siginfo_t*, void*)) {
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_sigaction = handler;
  sa.sa_flags = SA_SIGINFO | SA_RESTART;
  sigemptyset(&sa.sa_mask);
  return sigaction(sig, &sa, NULL);
}

int main(int argc, char** argv) {
  notice_mode = argc > 1 && strcmp(argv[1], "notice") == 0;
  if (install(SIGTRAP, trap_handler) != 0 || install(SIGUSR1, usr1_handler) != 0)
    return 2;
  sigset_t trap;
  sigemptyset(&trap);
  sigaddset(&trap, SIGTRAP);
  if (sigprocmask(SIG_BLOCK, &trap, NULL) != 0)
    return 3;
  if (!notice_mode) {
    if (sigprocmask(SIG_UNBLOCK, &trap, NULL) != 0)
      return 44;
    /* TF set by the popfq traps after the jump that follows it, at
     * the jump's target just past the site. */
    __asm__ volatile(
        "pushfq\n"
        "orl $0x100, (%%rsp)\n"
        "popfq\n"
        "jmp reverie_after_notice_site\n"
        :
        :
        : "cc", "memory");
    return 45;
  }
  pid_t child = (pid_t)syscall(SYS_clone, (unsigned long)(SIGTRAP | 0x00800000 /* CLONE_UNTRACED */), NULL, NULL, NULL, NULL);
  if (child < 0)
    return 4;
  if (child == 0) {
    for (;;)
      pause();
  }
  child_pid = child;
  if (kill(child, SIGKILL) != 0)
    return 5;
  siginfo_t wi;
  memset(&wi, 0, sizeof(wi));
  while (waitid(P_PID, child, &wi, WEXITED | WNOWAIT | __WALL) < 0 && errno == EINTR)
    ;
  raise(SIGUSR1);

  return 45;
}
