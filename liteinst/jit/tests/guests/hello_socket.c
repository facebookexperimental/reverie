/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

/* The name-lookup shape, against a peer the test itself provides, so
 * nothing here depends on a system daemon running: connect to a Unix
 * socket, send a request, wait with `poll`, and receive the reply with
 * `recvmsg`, including a descriptor passed through `SCM_RIGHTS`. Raw
 * syscalls throughout, because the public `poll` wrapper may reach the
 * kernel as `ppoll`, which isn't the call the lookup path makes. */
int main(int argc, char **argv) {
    if (argc < 2) {
        return 2;
    }
    int fd = (int)syscall(SYS_socket, AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return 3;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(argv[1]) >= sizeof(addr.sun_path)) {
        return 4;
    }
    strcpy(addr.sun_path, argv[1]);
    if (syscall(SYS_connect, fd, &addr, sizeof(addr)) != 0) {
        return 5;
    }
    if (syscall(SYS_sendto, fd, "ping", 4, MSG_NOSIGNAL, NULL, 0) != 4) {
        return 6;
    }
    struct pollfd pfd = {.fd = fd, .events = POLLIN};
    if (syscall(SYS_poll, &pfd, 1, 5000) != 1 || !(pfd.revents & POLLIN)) {
        return 7;
    }
    char buf[16] = {0};
    char control[CMSG_SPACE(sizeof(int))] = {0};
    struct iovec iov = {.iov_base = buf, .iov_len = sizeof(buf)};
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof(control);
    ssize_t n = (ssize_t)syscall(SYS_recvmsg, fd, &msg, MSG_CMSG_CLOEXEC);
    int received = -1;
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (cmsg != NULL && cmsg->cmsg_level == SOL_SOCKET &&
        cmsg->cmsg_type == SCM_RIGHTS) {
        memcpy(&received, CMSG_DATA(cmsg), sizeof(received));
    }
    printf("reply=%.*s n=%zd got_fd=%d\n", (int)(n > 0 ? n : 0), buf, n, received >= 0);
    if (received >= 0) {
        close(received);
    }
    close(fd);
    return 0;
}
