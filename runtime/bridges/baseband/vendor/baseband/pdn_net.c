// SPDX-License-Identifier: MIT
// Session-owned native cellular networking. Leave Android's addresses and
// connected routes installed. Only an exclusive, acknowledged add owns a delete.
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "pdn_net.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/fib_rules.h>
#include <net/if.h>
#include <poll.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define PDN_RULE_PREF 30500u   // after Android's marked rules, before unreachable

struct link_state {
    unsigned index;
    bool up;
    uint32_t ip, mask;
    int mtu;
};

struct br_pdn_state {
    struct link_state original;
    uint32_t ip, mask;
    uint8_t prefix;
    int changed_mtu;
    bool raised, address_added, route_added, rule_added;
    // A held fd pins the published inode until release. A stale generation
    // must not remove a replacement, even if its IPv4/DNS text is identical.
    int dns_fd;
    struct stat dns_written;
    char *scratch;
};

static void failure(const char *what) {
    fprintf(stderr, "pdn: %s failed (errno %d)\n", what, errno);
}

// Use the same kernel ABI on Linux and the Android NDK. One unicast socket
// per request, kernel-assigned port. Never infer ownership from EEXIST.
static int transact(struct nlmsghdr *h, size_t len, unsigned type, bool add, bool *owned) {
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) return -1;
    struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
    *h = (struct nlmsghdr){
        .nlmsg_len = len, .nlmsg_type = type, .nlmsg_seq = 1,
        .nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | (add ? NLM_F_CREATE | NLM_F_EXCL : 0),
    };
    int err = 0;
    if (sendto(fd, h, len, 0, (struct sockaddr *)&kernel, sizeof kernel) < 0) {
        err = errno;
    } else {
        struct pollfd wait = { .fd = fd, .events = POLLIN };
        int n = poll(&wait, 1, 3000);
        if (n <= 0) err = n < 0 ? errno : ETIMEDOUT;
        else {
            struct { struct nlmsghdr h; struct nlmsgerr e; } ack;
            struct sockaddr_nl peer = { 0 };
            socklen_t size = sizeof peer;
            ssize_t got = recvfrom(fd, &ack, sizeof ack, MSG_DONTWAIT, (struct sockaddr *)&peer, &size);
            if (got < 0) err = errno;
            else if (got < (ssize_t)sizeof ack || ack.h.nlmsg_len < sizeof ack ||
                     size < sizeof peer || peer.nl_pid != 0 ||
                     ack.h.nlmsg_type != NLMSG_ERROR || ack.h.nlmsg_seq != h->nlmsg_seq ||
                     ack.e.msg.nlmsg_type != type) err = EPROTO;
            else err = -ack.e.error;
        }
    }
    close(fd);
    if (!err) {
        *owned = add;
        return 0;
    }
    if (add && err == EEXIST) return 0;
    if (!add && (err == ESRCH || err == ENOENT || err == EADDRNOTAVAIL)) return 0;
    errno = err;
    return -1;
}

struct attr32 { struct rtattr attr; uint32_t value; };

static int address(struct br_pdn_state *p, bool add) {
    struct {
        struct nlmsghdr h;
        struct ifaddrmsg a;
        struct attr32 local, flags;
    } msg = {
        .a = { .ifa_family = AF_INET, .ifa_index = p->original.index, .ifa_prefixlen = p->prefix },
        .local = { { RTA_LENGTH(4), IFA_LOCAL }, p->ip },
        .flags = { { RTA_LENGTH(4), IFA_FLAGS }, IFA_F_NOPREFIXROUTE },
    };
    return transact(&msg.h, sizeof msg, add ? RTM_NEWADDR : RTM_DELADDR, add, &p->address_added);
}

static int route(struct br_pdn_state *p, bool add) {
    struct {
        struct nlmsghdr h;
        struct rtmsg r;
        struct attr32 oif, src;
    } msg = {
        .r = { .rtm_family = AF_INET, .rtm_table = RT_TABLE_MAIN, .rtm_protocol = RTPROT_STATIC,
               .rtm_scope = RT_SCOPE_UNIVERSE, .rtm_type = RTN_UNICAST },
        .oif = { { RTA_LENGTH(4), RTA_OIF }, p->original.index },
        .src = { { RTA_LENGTH(4), RTA_PREFSRC }, p->ip },
    };
    return transact(&msg.h, sizeof msg, add ? RTM_NEWROUTE : RTM_DELROUTE, add, &p->route_added);
}

static int rule(struct br_pdn_state *p, bool add) {
    const char *dev = qmux_pdn_netdev();
    size_t dev_sz = strlen(dev) + 1;
    struct rule_msg {
        struct nlmsghdr h;
        struct fib_rule_hdr r;
        struct attr32 priority;
        struct { struct rtattr attr; uint8_t protocol, pad[3]; } proto;
        struct { struct rtattr attr; char name[RTA_ALIGN(IFNAMSIZ)]; } oif;
    } msg = {
        .r = { .family = AF_INET, .table = RT_TABLE_MAIN, .action = FR_ACT_TO_TBL },
        .priority = { { RTA_LENGTH(4), FRA_PRIORITY }, PDN_RULE_PREF },
        .proto = { { RTA_LENGTH(1), FRA_PROTOCOL }, RTPROT_STATIC, { 0 } },
        .oif = { { (unsigned short)RTA_LENGTH(dev_sz), FRA_OIFNAME }, { 0 } },
    };
    if (dev_sz > sizeof msg.oif.name) { errno = ENAMETOOLONG; return -1; }
    memcpy(msg.oif.name, dev, dev_sz);
    size_t len = offsetof(struct rule_msg, oif) + RTA_SPACE(dev_sz);
    // This native fallback serves PDN-bound sockets only. Unbound traffic is
    // owned by NetUplink's table 208, independent of Wi-Fi state at PDN start.
    return transact(&msg.h, len, add ? RTM_NEWRULE : RTM_DELRULE, add, &p->rule_added);
}

static int snapshot(int fd, struct link_state *link) {
    struct ifreq req;
    memset(&req, 0, sizeof req);
    snprintf(req.ifr_name, sizeof req.ifr_name, "%s", qmux_pdn_netdev());
    if (ioctl(fd, SIOCGIFINDEX, &req)) return -1;
    link->index = req.ifr_ifindex;
    if (ioctl(fd, SIOCGIFFLAGS, &req)) return -1;
    link->up = (req.ifr_flags & IFF_UP) != 0;
    if (ioctl(fd, SIOCGIFMTU, &req)) return -1;
    link->mtu = req.ifr_mtu;
    link->ip = link->mask = 0;
    if (ioctl(fd, SIOCGIFADDR, &req)) return errno == EADDRNOTAVAIL ? 0 : -1;
    link->ip = ((struct sockaddr_in *)&req.ifr_addr)->sin_addr.s_addr;
    if (ioctl(fd, SIOCGIFNETMASK, &req)) return -1;
    link->mask = ((struct sockaddr_in *)&req.ifr_netmask)->sin_addr.s_addr;
    return 0;
}

// Preserve all flags except the one bit this session changed.
static int set_up(int fd, bool up) {
    struct ifreq req;
    memset(&req, 0, sizeof req);
    snprintf(req.ifr_name, sizeof req.ifr_name, "%s", qmux_pdn_netdev());
    if (ioctl(fd, SIOCGIFFLAGS, &req)) return -1;
    if (up) req.ifr_flags |= IFF_UP;
    else req.ifr_flags &= (short)~IFF_UP;
    return ioctl(fd, SIOCSIFFLAGS, &req);
}

static int set_mtu(int fd, int mtu) {
    struct ifreq req;
    memset(&req, 0, sizeof req);
    snprintf(req.ifr_name, sizeof req.ifr_name, "%s", qmux_pdn_netdev());
    req.ifr_mtu = mtu;
    return ioctl(fd, SIOCSIFMTU, &req);
}

static int configure_link(int fd, struct br_pdn_state *p, const qmi_wds_settings *s) {
    struct link_state *old = &p->original;
    if (snapshot(fd, old)) return -1;
    // An existing address on a down link can be a dormant Android bearer.
    // Never adopt it or repurpose an active link with a different address.
    if (old->ip && (!old->up || (s && (old->ip != p->ip || old->mask != p->mask)))) {
        errno = EADDRINUSE;
        return -1;
    }
    if (s && !old->ip) {
        if (address(p, true)) return -1;
        // Another networking client won the race since the snapshot.
        if (!p->address_added) { errno = EADDRINUSE; return -1; }
        if (s->mtu >= 576 && s->mtu <= 9000 && (int)s->mtu != old->mtu) {
            if (set_mtu(fd, s->mtu)) return -1;
            p->changed_mtu = s->mtu;
        }
    }
    if (!old->up) {
        if (set_up(fd, true)) return -1;
        p->raised = true;
    }
    return 0;
}

static void restore_link(int fd, struct br_pdn_state *p) {
    struct link_state now;
    if (snapshot(fd, &now)) { failure("read link for restore"); return; }
    if (now.index != p->original.index) return;
    if (p->route_added && route(p, false)) failure("remove route");
    // A newly assigned address, MTU or flags belong to the new link owner.
    if (now.ip && (now.ip != p->ip || now.mask != p->mask)) return;
    if (p->address_added && address(p, false)) failure("remove address");
    if (p->changed_mtu && now.mtu == p->changed_mtu && set_mtu(fd, p->original.mtu))
        failure("restore MTU");
    if (p->raised && now.up && set_up(fd, false)) failure("restore link flags");
}

// Reject exactly the DNS classes the planner cannot use. A bad secondary
// should not cause Rust to reject the valid primary (or vice versa).
static bool usable_ipv4(const char *ip) {
    struct in_addr addr;
    if (inet_pton(AF_INET, ip, &addr) != 1) return false;
    uint32_t u = ntohl(addr.s_addr);
    return u && u != INADDR_BROADCAST && (u >> 24) != 127 && !IN_MULTICAST(u);
}

static int write_all(int fd, const char *bytes, size_t len) {
    while (len) {
        ssize_t n = write(fd, bytes, len);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return -1;
        if (!n) { errno = EIO; return -1; }
        bytes += n;
        len -= (size_t)n;
    }
    return 0;
}

// Publish QMI's actual bearer DNS independently of whichever uplink is primary.
// The sidecar is replaced atomically and cleanup is limited to this exact inode.
static int publish_pdn_dns(struct br_pdn_state *p, const qmi_wds_settings *s) {
    char path[PATH_MAX], tmp[PATH_MAX], text[256];
    int n = snprintf(path, sizeof path, "%s/pdn-dns.state", p->scratch);
    if (n < 0 || (size_t)n >= sizeof path) { errno = ENAMETOOLONG; return -1; }
    n = snprintf(text, sizeof text, "ifname=%s\nipv4=%s\n", qmux_pdn_netdev(), s->ipv4);
    if (n < 0 || (size_t)n >= sizeof text) { errno = EOVERFLOW; return -1; }
    const char *dns[] = { s->dns1, s->dns2 };
    unsigned count = 0;
    for (unsigned i = 0; i < 2; ++i) {
        if (!usable_ipv4(dns[i]) || (i && !strcmp(dns[0], dns[1]))) continue;
        size_t used = strlen(text);
        n = snprintf(text + used, sizeof text - used, "dns%u=%s\n", ++count, dns[i]);
        if (n < 0 || (size_t)n >= sizeof text - used) { errno = EOVERFLOW; return -1; }
    }
    n = snprintf(tmp, sizeof tmp, "%s.pdn.XXXXXX", path);
    if (n < 0 || (size_t)n >= sizeof tmp) { errno = ENAMETOOLONG; return -1; }
    // The only scratch file written by the bearer. Do not shadow the
    // planner's resolver or uplink.state, even when there is no Wi-Fi.
    int fd = mkostemp(tmp, O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat written;
    if (write_all(fd, text, strlen(text)) || fstat(fd, &written) || rename(tmp, path)) {
        int err = errno;
        close(fd);
        unlink(tmp);
        errno = err;
        return -1;
    }
    p->dns_written = written;
    p->dns_fd = fd;
    return 0;
}

static void restore_pdn_dns(struct br_pdn_state *p) {
    if (p->dns_fd < 0) return;
    char path[PATH_MAX];
    snprintf(path, sizeof path, "%s/pdn-dns.state", p->scratch);
    struct stat st;
    const struct stat *own = &p->dns_written;
    // The PDN has a single serialized publishing worker. Never restore a
    // previous session's sidecar and never remove one replaced by a new owner.
    if (lstat(path, &st)) {
        if (errno != ENOENT) failure("stat PDN DNS state for release");
    } else if (st.st_dev == own->st_dev && st.st_ino == own->st_ino && st.st_size == own->st_size &&
               st.st_mtim.tv_sec == own->st_mtim.tv_sec && st.st_mtim.tv_nsec == own->st_mtim.tv_nsec) {
        if (unlink(path) && errno != ENOENT) failure("remove PDN DNS state");
    }
    close(p->dns_fd);
    p->dns_fd = -1;
}

void br_pdn_net_restore(struct br_pdn_net *net) {
    struct br_pdn_state *p = net->state;
    if (!p) return;
    net->state = NULL;
    restore_pdn_dns(p);
    free(p->scratch);
    // The policy rule outlives a removed rmnet interface, so undo it even
    // when the original device is gone.
    if (p->rule_added && rule(p, false)) failure("remove policy rule");
    if (p->raised || p->changed_mtu || p->address_added || p->route_added) {
        int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (fd < 0) failure("open link for restore");
        else { restore_link(fd, p); close(fd); }
    }
    free(p);
}

static int apply(struct br_pdn_net *net, const qmi_wds_settings *s, const char *scratch) {
    if (net->state) { errno = EALREADY; return -1; }
    struct br_pdn_state *p = calloc(1, sizeof *p);
    if (!p) return -1;
    p->dns_fd = -1;
    net->state = p;
    const char *mask = s && s->mask[0] ? s->mask : "255.255.255.255";
    if (s) {
        struct in_addr addr;
        if (!s->have_ipv4 || !usable_ipv4(s->ipv4) || inet_pton(AF_INET, mask, &addr) != 1 ||
            !scratch || !*scratch || strlen(scratch) + 32 >= PATH_MAX) {
            errno = EINVAL;
            goto failed;
        }
        uint32_t bits = ntohl(addr.s_addr);
        if (!bits || (~bits & (~bits + 1))) { errno = EINVAL; goto failed; }
        p->mask = addr.s_addr;
        p->prefix = __builtin_popcount(bits);
        inet_pton(AF_INET, s->ipv4, &p->ip);
        p->scratch = strdup(scratch);
        if (!p->scratch) goto failed;
    }
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) goto failed;
    int rc = configure_link(fd, p, s);
    close(fd);
    if (rc) goto failed;
    if (s) {
        if (route(p, true) || rule(p, true) || publish_pdn_dns(p, s)) goto failed;
    }
    return 0;
failed:
    {
        int err = errno;
        br_pdn_net_restore(net);
        errno = err;
        return -1;
    }
}

int br_pdn_net_apply(struct br_pdn_net *net, const qmi_wds_settings *s, const char *scratch) {
    if (!s) { errno = EINVAL; return -1; }
    return apply(net, s, scratch);
}

int br_pdn_net_guest_up(struct br_pdn_net *net) {
    return apply(net, NULL, NULL);
}
