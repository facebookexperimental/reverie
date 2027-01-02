/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

/*
 * One process calling the real posix_spawnp twice, which is the case a
 * Rust dispatch test can't make: glibc chooses the clone shape itself,
 * and newer glibc adds CLONE_CLEAR_SIGHAND to it (2.42 sends
 * 0x100004100, 2.34 sends 0x4100). The first program exists and exits
 * 7. The second doesn't, and glibc has to return ENOENT with no pid,
 * because its child writes that errno into memory it believes it
 * shares with this parent. A backend whose child runs on a copy passes
 * the first and, until it copies the child's pages back, can't pass
 * the second honestly: it ends the run by name rather than reporting
 * success. The vfork case at the end is the same fact without glibc in
 * the way.
 *
 * Signal actions are installed before the spawns on purpose. A child
 * that kept a caught handler, or lost an ignored one, would show it in
 * the shell it execs only by accident, so the dispatch tests check the
 * actions in the child itself; here they make sure the spawn works
 * with handlers live in the parent, and that the parent still has them
 * afterwards. An in-guest Tool may refuse a guest handler with EPERM,
 * and that refusal is its own named policy rather than a spawn
 * failure, so the program says which it got and carries on with the
 * ignored signal, which every backend admits.
 *
 * Build with the image's own compiler and run it under each in-guest
 * backend:  cc -O1 -o posix_spawn_twice posix_spawn_twice.c
 * Native, it prints every line and exits 0.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
static volatile int shared_word;

static void handler(int signal) { (void)signal; }

int main(void) {
    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_handler = handler;
    action.sa_flags = SA_RESTART;
    sigemptyset(&action.sa_mask);
    sigaddset(&action.sa_mask, SIGINT);
    int caught = sigaction(SIGUSR1, &action, NULL) == 0;
    if (!caught && errno != EPERM)
        return 10;
    printf("caught handler %s\n", caught ? "installed" : "refused");
    fflush(stdout);
    action.sa_handler = SIG_IGN;
    if (sigaction(SIGUSR2, &action, NULL) != 0)
        return 11;

    pid_t pid = -1;
    char *existing[] = {"sh", "-c", "exit 7", NULL};
    int result = posix_spawnp(&pid, "sh", NULL, NULL, existing, environ);
    printf("existing result=%d pid=%d\n", result, (int)pid);
    fflush(stdout);
    if (result != 0 || pid <= 0)
        return 20;
    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 7)
        return 21;
    printf("existing exited 7\n");
    fflush(stdout);

    pid = -1;
    char *missing[] = {"no-such-program-xyz", NULL};
    result = posix_spawnp(&pid, "no-such-program-xyz", NULL, NULL, missing,
                          environ);
    printf("missing result=%d pid=%d\n", result, (int)pid);
    fflush(stdout);
    if (result != ENOENT || pid != -1)
        return 22;

    struct sigaction after;
    if (sigaction(SIGUSR1, NULL, &after) != 0 ||
        after.sa_handler != (caught ? handler : SIG_DFL))
        return 23;
    if (sigaction(SIGUSR2, NULL, &after) != 0 || after.sa_handler != SIG_IGN)
        return 24;
    printf("parent handlers kept\n");
    fflush(stdout);

    shared_word = 1;
    pid_t child = vfork();
    if (child == 0) {
        shared_word = 2;
        _exit(0);
    }
    if (child < 0 || waitpid(child, &status, 0) != child)
        return 25;
    printf("vfork shared_word=%d\n", shared_word);
    return shared_word == 2 ? 0 : 26;
}
