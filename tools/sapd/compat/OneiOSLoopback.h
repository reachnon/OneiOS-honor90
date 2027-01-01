// SPDX-License-Identifier: BSD-2-Clause-Patent
// Shared by the Apple ID shim and its offline transport tests. Socket handling
// extracted from OneiOSAppleID.mm, adapted from UniXNU/AppleAuthStore@ceacc01 (MIT).
#pragma once

#include "oneios_anisette_http.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

/* Keep durations out of the request API. A new operation gets a deadline
 * relative to its start, including when the device has been up for days.
 * A pre-send retry, send and receive all use the same limits. */
typedef int64_t (*oneios_loopback_clock_t)(void);
typedef struct {
    oneios_loopback_clock_t clock_ms;
    int64_t deadline_ms;
    int connect_ms;
    size_t max_body;
} oneios_loopback_limits_t;

static inline oneios_loopback_limits_t oneios_loopback_begin(oneios_loopback_clock_t clock_ms, int64_t total_ms,
                                                             int connect_ms, size_t max_body)
{
    oneios_loopback_limits_t limits = {clock_ms, clock_ms() + total_ms, connect_ms, max_body};
    return limits;
}

static inline oneios_loopback_limits_t oneios_provider_limits(oneios_loopback_clock_t clock_ms, bool main_thread)
{
    return oneios_loopback_begin(clock_ms, rw_sync_http_loopback_timeout_ms(12, main_thread),
                                 main_thread ? 80 : 1000, 65536u);
}

static inline oneios_loopback_limits_t oneios_nac_limits(oneios_loopback_clock_t clock_ms)
{
    return oneios_loopback_begin(clock_ms, 20000, 250, 16384u);
}

static inline oneios_loopback_limits_t oneios_identity_limits(oneios_loopback_clock_t clock_ms)
{
    return oneios_loopback_begin(clock_ms, 250, 100, 1024u);
}

static inline oneios_loopback_limits_t oneios_note_limits(oneios_loopback_clock_t clock_ms)
{
    return oneios_loopback_begin(clock_ms, 2000, 250, 256u);
}

static inline int64_t oneios_loopback_remaining_ms(oneios_loopback_limits_t limits)
{
    return limits.deadline_ms - limits.clock_ms();
}

static inline void oneios_set_sock_timeout_ms(int fd, int optname, int64_t ms)
{
    struct timeval tv;
    long sec = 0;
    int usec = 0;
    rw_sock_timeval_from_ms(ms, &sec, &usec);
    tv.tv_sec = sec;
    tv.tv_usec = usec;
    (void)setsockopt(fd, SOL_SOCKET, optname, &tv, sizeof(tv));
}

/* No poll/select in sandboxed account processes. Report only connect failures
 * as retryable. An expired request must not even open a socket. */
static inline int oneios_loopback_connect(uint16_t port, oneios_loopback_limits_t limits, int *connect_err_out)
{
    if (connect_err_out)
        *connect_err_out = 0;
    int64_t remaining_ms = oneios_loopback_remaining_ms(limits);
    if (!port || remaining_ms <= 0)
        return -1;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
#ifdef SO_NOSIGPIPE
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    int64_t connect_ms = remaining_ms < limits.connect_ms ? remaining_ms : limits.connect_ms;
#ifdef TCP_CONNECTIONTIMEOUT
    int conn_sec = rw_loopback_connect_timeout_sec(connect_ms);
    (void)setsockopt(fd, IPPROTO_TCP, TCP_CONNECTIONTIMEOUT, &conn_sec, sizeof(conn_sec));
#endif
    oneios_set_sock_timeout_ms(fd, SO_SNDTIMEO, connect_ms);
    oneios_set_sock_timeout_ms(fd, SO_RCVTIMEO, remaining_ms);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
#ifdef __APPLE__
    sa.sin_len = sizeof(sa);
#endif
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int rc;
    do {
        rc = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
    } while (rc < 0 && errno == EINTR && oneios_loopback_remaining_ms(limits) > 0);
    if (rc != 0) {
        if (connect_err_out)
            *connect_err_out = errno;
        close(fd);
        return -1;
    }
    return fd;
}

static inline bool oneios_loopback_send(int fd, oneios_loopback_limits_t limits, const void *data, size_t len)
{
    const uint8_t *buf = (const uint8_t *)data;
    size_t sent = 0u;
    while (sent < len) {
        int64_t remaining_ms = oneios_loopback_remaining_ms(limits);
        if (remaining_ms <= 0)
            return false;
        oneios_set_sock_timeout_ms(fd, SO_SNDTIMEO, remaining_ms);
        ssize_t n = send(fd, buf + sent, len - sent, 0);
        if (n > 0) {
            sent += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        return false;
    }
    return true;
}

static inline ssize_t oneios_loopback_recv(int fd, oneios_loopback_limits_t limits, void *buf, size_t len)
{
    ssize_t n;
    do {
        int64_t remaining_ms = oneios_loopback_remaining_ms(limits);
        if (remaining_ms <= 0)
            return -1;
        oneios_set_sock_timeout_ms(fd, SO_RCVTIMEO, remaining_ms);
        n = recv(fd, buf, len, 0);
    } while (n < 0 && errno == EINTR);
    return n;
}
