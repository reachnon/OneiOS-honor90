// SPDX-License-Identifier: MIT
// Exercise the production ioctl, rtnetlink and scratch-file transactions without
// a modem, privileges or any network access. Scratch files are real and private.
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <assert.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/fib_rules.h>
#include <net/if.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

static ssize_t fake_write(int fd, const void *data, size_t n);
static int fake_socket(int family, int type, int protocol);
static int fake_ioctl(int fd, unsigned long op, struct ifreq *req);
static ssize_t fake_send(int fd, const void *data, size_t n);
static ssize_t fake_reply(int fd, void *reply, size_t n, struct sockaddr *peer);
#define write fake_write
#define socket fake_socket
#define ioctl fake_ioctl
#define sendto(fd, data, n, flags, dest, len) ((void)(dest), fake_send(fd, data, n))
#define recvfrom(fd, data, n, flags, peer, len) fake_reply(fd, data, n, peer)
#define poll(fds, n, ms) ((void)(fds), 1)
#include "../baseband/pdn_net.c"
#undef write
#undef socket
#undef ioctl
#undef sendto
#undef recvfrom
#undef poll

enum { WRITE_NORMAL, WRITE_SHORT_EINTR, WRITE_PARTIAL_ENOSPC };
static struct {
    unsigned write_mode, write_calls;
    int index, flags, mtu;
    uint32_t ip, mask;
    bool route, rule, rule_oif, race_address;
    unsigned adds, deletes, changes;
    unsigned fail;
    struct nlmsghdr sent;
    int err;
} sim;

// Only the PDN sidecar write is intercepted. Everything after that is a
// real file operation in the fixture's private directory.
static ssize_t fake_write(int fd, const void *data, size_t n) {
    unsigned call = sim.write_calls++;
    if (sim.write_mode == WRITE_SHORT_EINTR && !call) { errno = EINTR; return -1; }
    if (sim.write_mode == WRITE_PARTIAL_ENOSPC && call) { errno = ENOSPC; return -1; }
    if (sim.write_mode != WRITE_NORMAL && n > 3) n = 3;
    return write(fd, data, n);
}

static int fake_socket(int family, int type, int protocol) {
    assert(type & SOCK_CLOEXEC);
    assert((family == AF_INET && !protocol) || (family == AF_NETLINK && protocol == NETLINK_ROUTE));
    return open("/dev/null", O_RDONLY);
}

static int fake_ioctl(int fd, unsigned long op, struct ifreq *req) {
    assert(fd >= 0 && !strcmp(req->ifr_name, PDN_NETDEV));
    if (sim.fail == op) { errno = EIO; return -1; }
    switch (op) {
    case SIOCGIFINDEX: req->ifr_ifindex = sim.index; break;
    case SIOCGIFFLAGS: req->ifr_flags = sim.flags; break;
    case SIOCGIFMTU: req->ifr_mtu = sim.mtu; break;
    case SIOCGIFADDR:
    case SIOCGIFNETMASK:
        if (!sim.ip) { errno = EADDRNOTAVAIL; return -1; }
        ((struct sockaddr_in *)&req->ifr_addr)->sin_addr.s_addr = op == SIOCGIFADDR ? sim.ip : sim.mask;
        break;
    case SIOCSIFFLAGS: sim.flags = req->ifr_flags; sim.changes++; break;
    case SIOCSIFMTU: sim.mtu = req->ifr_mtu; sim.changes++; break;
    default: assert(0 && "unexpected link mutation");
    }
    return 0;
}

static uint32_t attr(const struct rtattr *a, int type) {
    assert(a->rta_type == type && a->rta_len == RTA_LENGTH(4));
    uint32_t value;
    memcpy(&value, RTA_DATA(a), sizeof value);
    return value;
}

static ssize_t fake_send(int fd, const void *data, size_t n) {
    const struct nlmsghdr *h = data;
    assert(fd >= 0 && n == h->nlmsg_len && h->nlmsg_pid == 0);
    unsigned op = h->nlmsg_type;
    bool add = op == RTM_NEWADDR || op == RTM_NEWROUTE || op == RTM_NEWRULE;
    assert(h->nlmsg_flags == (NLM_F_REQUEST | NLM_F_ACK | (add ? NLM_F_CREATE | NLM_F_EXCL : 0)));
    sim.sent = *h;
    sim.err = 0;
    if (sim.fail == op) { sim.err = EIO; return n; }
    switch (op) {
    case RTM_NEWADDR:
    case RTM_DELADDR: {
        struct ifaddrmsg *a = NLMSG_DATA(h);
        assert(a->ifa_index == (unsigned)sim.index && a->ifa_family == AF_INET && a->ifa_prefixlen == 30);
        struct rtattr *local = IFA_RTA(a);
        uint32_t ip = attr(local, IFA_LOCAL);
        assert(ip == inet_addr("192.0.2.2"));
        assert(attr((struct rtattr *)((char *)local + RTA_SPACE(4)), IFA_FLAGS) == IFA_F_NOPREFIXROUTE);
        if (add && sim.race_address) {
            sim.ip = ip;
            sim.mask = inet_addr("255.255.255.252");
        }
        if (add && sim.ip) { sim.err = EEXIST; break; }
        if (!add && ip != sim.ip) { sim.err = EADDRNOTAVAIL; break; }
        sim.ip = add ? ip : 0;
        sim.mask = add ? inet_addr("255.255.255.252") : 0;
        break;
    }
    case RTM_NEWROUTE:
    case RTM_DELROUTE: {
        struct rtmsg *r = NLMSG_DATA(h);
        assert(r->rtm_family == AF_INET && r->rtm_table == RT_TABLE_MAIN && r->rtm_dst_len == 0);
        assert(attr(RTM_RTA(r), RTA_OIF) == (unsigned)sim.index);
        if (add && sim.route) { sim.err = EEXIST; break; }
        sim.route = add;
        break;
    }
    case RTM_NEWRULE:
    case RTM_DELRULE: {
        struct fib_rule_hdr *r = NLMSG_DATA(h);
        assert(r->family == AF_INET && r->table == RT_TABLE_MAIN && r->action == FR_ACT_TO_TBL);
        assert(attr((struct rtattr *)(r + 1), FRA_PRIORITY) == PDN_RULE_PREF);
        // An optional output interface selector follows the protocol.
        size_t base = NLMSG_LENGTH(sizeof *r) + RTA_SPACE(4) + RTA_SPACE(1);
        bool oif = h->nlmsg_len > base;
        if (oif) {
            const struct rtattr *a = (const void *)((const char *)h + base);
            assert(a->rta_type == FRA_OIFNAME && h->nlmsg_len == base + RTA_ALIGN(a->rta_len));
            assert(!strcmp(RTA_DATA(a), PDN_NETDEV));
        }
        if (!add) assert(oif == sim.rule_oif);
        if (add && sim.rule) { sim.err = EEXIST; break; }
        sim.rule = add;
        sim.rule_oif = add && oif;
        break;
    }
    default: assert(0 && "unexpected netlink request");
    }
    if (add) sim.adds++; else sim.deletes++;
    return n;
}

static ssize_t fake_reply(int fd, void *reply, size_t n, struct sockaddr *peer) {
    struct nlmsghdr *h = reply;
    assert(fd >= 0 && n >= NLMSG_LENGTH(sizeof(struct nlmsgerr)));
    ((struct sockaddr_nl *)peer)->nl_pid = 0;
    *h = (struct nlmsghdr){ .nlmsg_len = n, .nlmsg_type = NLMSG_ERROR, .nlmsg_seq = sim.sent.nlmsg_seq };
    struct nlmsgerr *err = NLMSG_DATA(h);
    *err = (struct nlmsgerr){ .error = -sim.err, .msg = sim.sent };
    return n;
}

static const qmi_wds_settings cell = {
    .have_ipv4 = true, .ipv4 = "192.0.2.2", .mask = "255.255.255.252", .gateway = "192.0.2.1",
    .mtu = 1400, .dns1 = "192.0.2.53",
};

static void reset(void) {
    memset(&sim, 0, sizeof sim);
    sim.index = 47;
    sim.flags = IFF_POINTOPOINT;
    sim.mtu = 1500;
}

static void replace(const char *path, const char *text) {
    FILE *f = fopen("staged", "w");
    assert(f && fputs(text, f) >= 0 && !fclose(f) && !rename("staged", path));
}

static void contains(const char *path, const char *text) {
    char buf[512] = {0};
    FILE *f = fopen(path, "r");
    assert(f && fread(buf, 1, sizeof buf - 1, f) > 0 && !fclose(f));
    assert(strstr(buf, text));
}

static void existing_network(void) {
    struct br_pdn_net net = {0};
    for (unsigned flags = 0; flags < 4; flags++) {
        reset();
        sim.route = flags & 1;
        sim.rule = flags & 2;
        sim.flags |= IFF_UP;
        sim.ip = inet_addr(cell.ipv4);
        sim.mask = inet_addr(cell.mask);
        assert(!br_pdn_net_apply(&net, &cell, "."));
        assert(sim.route && sim.rule);
        assert(br_pdn_net_apply(&net, &cell, ".") == -1 && errno == EALREADY);
        br_pdn_net_restore(&net);
        br_pdn_net_restore(&net);
        assert(sim.changes == 0 && sim.mtu == 1500 && (sim.flags & IFF_UP));
        assert(sim.ip == inet_addr(cell.ipv4) && sim.mask == inet_addr(cell.mask));
        assert(sim.route == !!(flags & 1) && sim.rule == !!(flags & 2));
        assert(sim.deletes == 2u - __builtin_popcount(flags));
        assert(access("uplink.state", F_OK) && access("resolv.conf", F_OK));
    }
    sim.ip = inet_addr("198.51.100.1");
    assert(br_pdn_net_apply(&net, &cell, ".") == -1 && errno == EADDRINUSE);
    assert(sim.ip == inet_addr("198.51.100.1") && !sim.changes);
    sim.ip = inet_addr(cell.ipv4);
    sim.mask = inet_addr("255.255.255.0");
    assert(br_pdn_net_apply(&net, &cell, ".") == -1 && errno == EADDRINUSE);
    assert(sim.mask == inet_addr("255.255.255.0") && !sim.changes);
    reset();
    sim.race_address = true;
    assert(br_pdn_net_apply(&net, &cell, ".") == -1 && errno == EADDRINUSE);
    assert(sim.ip == inet_addr(cell.ipv4) && !sim.changes && !sim.deletes);
}

static void rollback(void) {
    struct br_pdn_net net = {0};
    const unsigned failures[] = {SIOCGIFMTU, RTM_NEWADDR, SIOCSIFMTU, SIOCSIFFLAGS, RTM_NEWROUTE, RTM_NEWRULE};
    for (unsigned i = 0; i < sizeof failures / sizeof *failures; i++) {
        reset();
        sim.fail = failures[i];
        assert(br_pdn_net_apply(&net, &cell, ".") == -1);
        assert(!net.state && !sim.route && !sim.rule && !sim.ip && !sim.mask);
        assert(sim.mtu == 1500 && sim.flags == IFF_POINTOPOINT && sim.adds == sim.deletes);
    }
    reset();
    // A failed atomic sidecar rename must roll back the completed network
    // setup without touching the planner's files or leaving a partial record.
    replace("uplink.state", "primary=wlan0\n");
    assert(!symlink("uplink.state", "resolv.conf"));
    assert(!mkdir("pdn-dns.state", 0700));
    assert(br_pdn_net_apply(&net, &cell, ".") == -1);
    assert(!net.state && !sim.route && !sim.rule && !sim.ip && sim.adds == sim.deletes);
    assert(!(sim.flags & IFF_UP) && sim.mtu == 1500);
    contains("uplink.state", "primary=wlan0\n");
    assert(!rmdir("pdn-dns.state") && !unlink("resolv.conf") && !unlink("uplink.state"));

    reset();
    // A short write followed by ENOSPC cannot replace an existing record.
    replace("pdn-dns.state", "previous-owner\n");
    sim.write_mode = WRITE_PARTIAL_ENOSPC;
    assert(br_pdn_net_apply(&net, &cell, ".") == -1 && errno == ENOSPC);
    assert(!net.state && !sim.route && !sim.rule && !sim.ip && sim.adds == sim.deletes);
    contains("pdn-dns.state", "previous-owner\n");
    assert(!unlink("pdn-dns.state"));
}

static struct stat file_stat(const char *path) {
    struct stat st;
    assert(!stat(path, &st));
    return st;
}

static void same_file(const char *path, struct stat expected, const char *text) {
    struct stat st = file_stat(path);
    assert(st.st_dev == expected.st_dev && st.st_ino == expected.st_ino && st.st_size == expected.st_size);
    contains(path, text);
}

static void planner_owns_files(void) {
    reset();
    struct br_pdn_net net = {0};
    // Wi-Fi is primary when the PDN activates. NetUplink is the only
    // publisher, not just the last writer: no transient replacement either.
    const char *wifi = "primary=wlan0\ndns1=203.0.113.53\n";
    const char *wifi_resolver = "nameserver 203.0.113.53\n";
    replace("uplink.state", wifi);
    replace("resolv.conf", wifi_resolver);
    struct stat before = file_stat("uplink.state"), before_dns = file_stat("resolv.conf");
    assert(!br_pdn_net_apply(&net, &cell, "."));
    same_file("uplink.state", before, wifi);
    same_file("resolv.conf", before_dns, wifi_resolver);
    assert(sim.ip == inet_addr(cell.ipv4) && sim.mtu == 1400 && (sim.flags & IFF_UP));
    // Simulate NetUplink publishing the live cellular plan on a Wi-Fi leave.
    const char *mobile = "primary=rmnet_data7\n";
    const char *mobile_resolver = "nameserver 192.0.2.53\n";
    replace("uplink.state", mobile);
    replace("resolv.conf", mobile_resolver);
    before = file_stat("uplink.state");
    before_dns = file_stat("resolv.conf");
    sim.flags |= IFF_MULTICAST;
    br_pdn_net_restore(&net);
    same_file("uplink.state", before, mobile);
    same_file("resolv.conf", before_dns, mobile_resolver);
    assert(sim.flags == (IFF_POINTOPOINT | IFF_MULTICAST) && !sim.ip && sim.mtu == 1500);
    assert(!br_pdn_net_apply(&net, &cell, "."));
    same_file("uplink.state", before, mobile);
    same_file("resolv.conf", before_dns, mobile_resolver);
    br_pdn_net_restore(&net);
    assert(!unlink("uplink.state") && !unlink("resolv.conf"));

    // No manager state published yet: C must not create surrogate plan files.
    assert(!br_pdn_net_apply(&net, &cell, "."));
    assert(access("uplink.state", F_OK) == -1 && errno == ENOENT);
    assert(access("resolv.conf", F_OK) == -1 && errno == ENOENT);
    br_pdn_net_restore(&net);
}

static void bound_only_rule(void) {
    struct br_pdn_net net = {0};
    const char *states[] = {"primary=wlan0\n", "primary=rmnet_data7\n", "keep=1\n", NULL};
    for (unsigned i = 0; i < sizeof states / sizeof *states; i++) {
        reset();
        if (states[i]) replace("uplink.state", states[i]);
        assert(!br_pdn_net_apply(&net, &cell, "."));
        assert(sim.rule && sim.route && sim.rule_oif);
        br_pdn_net_restore(&net);
        assert(!sim.rule && !sim.route && sim.adds == sim.deletes);
        if (states[i]) {
            contains("uplink.state", states[i]);
            assert(!unlink("uplink.state"));
        }
    }
}

static void replace_link(void) {
    reset();
    struct br_pdn_net net = {0};
    assert(!br_pdn_net_apply(&net, &cell, "."));
    sim.index++;
    sim.ip = inet_addr("198.51.100.1");
    br_pdn_net_restore(&net);
    assert(!sim.rule && sim.deletes == 1 && sim.ip == inet_addr("198.51.100.1"));
    assert(sim.mtu == 1400 && (sim.flags & IFF_UP));
    reset();
    assert(!br_pdn_net_apply(&net, &cell, "."));
    sim.mtu = 1350;
    br_pdn_net_restore(&net);
    assert(sim.mtu == 1350 && !sim.rule && !sim.route && !sim.ip);
    reset();
    assert(!br_pdn_net_apply(&net, &cell, "."));
    sim.ip = inet_addr("198.51.100.3");
    br_pdn_net_restore(&net);
    assert(sim.ip == inet_addr("198.51.100.3") && !sim.rule && !sim.route);
    assert(sim.deletes == 2 && sim.flags & IFF_UP);
}

static void pdn_dns_owner(void) {
    struct br_pdn_net net = {0};
    reset();
    replace("uplink.state", "primary=wlan0\ndns1=203.0.113.53\n");
    replace("pdn-dns.state", "stale=previous-session\n");
    // EINTR and partial writes are retried before one atomic replacement.
    sim.write_mode = WRITE_SHORT_EINTR;
    assert(!br_pdn_net_apply(&net, &cell, "."));
    assert(sim.write_calls > 2);
    int fdflags = fcntl(net.state->dns_fd, F_GETFD);
    assert(fdflags >= 0 && (fdflags & FD_CLOEXEC));
    assert((file_stat("pdn-dns.state").st_mode & 0777) == 0600);
    const char *record = "ifname=rmnet_data7\nipv4=192.0.2.2\ndns1=192.0.2.53\n";
    contains("pdn-dns.state", record);
    contains("uplink.state", "primary=wlan0\n");
    br_pdn_net_restore(&net);
    assert(access("pdn-dns.state", F_OK) == -1 && errno == ENOENT);

    reset();
    qmi_wds_settings dns = cell;
    dns.dns1[0] = dns.dns2[0] = 0;
    assert(!br_pdn_net_apply(&net, &dns, "."));
    const char *empty_dns = "ifname=rmnet_data7\nipv4=192.0.2.2\n";
    assert((size_t)file_stat("pdn-dns.state").st_size == strlen(empty_dns));
    contains("pdn-dns.state", empty_dns);
    br_pdn_net_restore(&net);
    assert(access("pdn-dns.state", F_OK) == -1 && errno == ENOENT);

    // Unsupported DNS addresses cannot invalidate the rest of the record;
    // a valid secondary is compacted into dns1, a duplicate is omitted.
    const char *bad[] = {"0.0.0.0", "127.0.0.1", "224.0.0.1", "255.255.255.255", "bad", "192.0.2.53"};
    for (unsigned i = 0; i < sizeof bad / sizeof *bad; i++) {
        strcpy(dns.dns1, bad[i]);
        strcpy(dns.dns2, "192.0.2.53");
        assert(!br_pdn_net_apply(&net, &dns, "."));
        assert((size_t)file_stat("pdn-dns.state").st_size == strlen(record));
        contains("pdn-dns.state", record);
        br_pdn_net_restore(&net);
    }

    // Even identical content at the same pathname must not confer ownership:
    // the new generation can reconnect to the exact same bearer.
    assert(!br_pdn_net_apply(&net, &cell, "."));
    replace("pdn-dns.state", record);
    struct stat next = file_stat("pdn-dns.state");
    br_pdn_net_restore(&net);
    same_file("pdn-dns.state", next, record);
    assert(!unlink("pdn-dns.state"));
    assert(!unlink("uplink.state") || errno == ENOENT);
}

static void guest_link(void) {
    reset();
    struct br_pdn_net net = {0};
    assert(!br_pdn_net_guest_up(&net));
    assert(!sim.adds && sim.changes == 1 && (sim.flags & IFF_UP));
    br_pdn_net_restore(&net);
    assert(!sim.deletes && sim.changes == 2 && !(sim.flags & IFF_UP));
    reset();
    sim.flags |= IFF_UP;
    assert(!br_pdn_net_guest_up(&net));
    br_pdn_net_restore(&net);
    assert(!sim.changes && sim.flags & IFF_UP);
    reset();
    sim.ip = inet_addr("198.51.100.1");
    assert(br_pdn_net_guest_up(&net) == -1 && errno == EADDRINUSE);
    assert(!sim.changes && !(sim.flags & IFF_UP));
}

int main(void) {
    char dir[] = "/tmp/oneios-pdn.XXXXXX";
    assert(mkdtemp(dir) && !chdir(dir));
    existing_network();
    rollback();
    planner_owns_files();
    bound_only_rule();
    replace_link();
    guest_link();
    pdn_dns_owner();
    assert(!chdir("/") && !rmdir(dir));
    puts("PDN network ownership tests passed");
    return 0;
}
