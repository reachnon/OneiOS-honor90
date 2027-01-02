// SPDX-License-Identifier: MIT
// A modem service that reads nothing must not hold a sender: the callers keep locks that other services need.
#include <errno.h>
#include <stdbool.h>
#include <sys/socket.h>
#include <sys/types.h>
static unsigned waits, polls;
static bool stuck;
static ssize_t fake_sendto(int fd, const void *data, size_t n, int flags, const struct sockaddr *to, socklen_t len) {
    (void)fd; (void)data; (void)to; (void)len;
    if (flags & MSG_DONTWAIT) polls++; else waits++;
    if (!stuck) return (ssize_t)n;
    errno = EAGAIN;
    return -1;
}
#define sendto fake_sendto
#include "../qmi/qmi_core.c"
#undef sendto
#undef NDEBUG
#include <assert.h>

int main(void) {
    qrtr_sock s = {.fd = -1};
    assert(q_send(&s.t, 0, 9, "x", 1) == 1 && polls == 1 && !waits);
    stuck = true;
    for (unsigned i = 0; i < 20; i++) assert(q_send(&s.t, 0, 9, "x", 1) == -EAGAIN);
    assert(waits == 1 && polls == 21);          // one bounded wait, then every send fails at once
    stuck = false;
    assert(q_send(&s.t, 0, 9, "x", 1) == 1 && !s.full && waits == 1);
    stuck = true;
    assert(q_send(&s.t, 0, 9, "x", 1) == -EAGAIN && waits == 2);
    puts("QRTR send tests passed");
    return 0;
}
