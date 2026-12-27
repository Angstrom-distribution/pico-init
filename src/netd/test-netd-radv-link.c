/* SPDX-FileCopyrightText: 2026 Koen Kooi */
/* SPDX-License-Identifier: GPL-2.0-or-later */

/*
 * The router advertisement sender on a real veth pair in a fresh network
 * namespace (the mechanism of test-netd-ndisc-link.c). The test plays a host
 * on the peer with its own raw ICMPv6 sockets: one reads the advertisements
 * with their hop limit and source, one sends solicitations from a link-local
 * address added without duplicate address detection.
 *
 * Covered: the first advertisement at once with hop limit 255 from the
 * engine's link-local address, its header, SLLAO, prefix and RDNSS options
 * (a DNS= of :: carrying the link-local address); a solicitation answered
 * within 600 ms when nothing went out in the last 3 s, a second one not
 * sooner than 3 s after the previous advertisement, a burst of 100 costing
 * at most two advertisements; malformed and foreign solicitations dropped
 * without moving the schedule; a removed prefix sent with zero lifetimes in
 * exactly three advertisements; the same configuration again changing
 * nothing; carrier loss stopping the advertisements and its return starting
 * them again; router lifetime 0; the final advertisement on stop.
 */

/* unshare()/CLONE_NEWUSER/CLONE_NEWNET and struct in6_pktinfo need __USE_GNU; must be first. */
#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/icmp6.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

#include "../test-util.h"
#include "ndisc/radv-link.h"
#include "netd-loop.h"
#include "netd.h"

static void die(const char *what) {
        fprintf(stderr, "test-netd-radv-link: %s: %s\n", what, strerror(errno));
        exit(1);
}

static void write_proc_file(const char *path, const char *content) {
        FILE *f = fopen(path, "we");

        if (!f)
                die(path);
        fputs(content, f);
        if (fclose(f) != 0)
                die(path);
}

/* The same isolation as test-netd-ndisc-link.c; a test that cannot prove it must fail, not skip. */
static void enter_test_netns(void) {
        uid_t uid = getuid();
        gid_t gid = getgid();
        char buf[64];

        if (unshare(CLONE_NEWUSER | CLONE_NEWNET) < 0)
                die("unshare(CLONE_NEWUSER|CLONE_NEWNET)");
        write_proc_file("/proc/self/setgroups", "deny");
        snprintf(buf, sizeof(buf), "0 %u 1\n", (unsigned) uid);
        write_proc_file("/proc/self/uid_map", buf);
        snprintf(buf, sizeof(buf), "0 %u 1\n", (unsigned) gid);
        write_proc_file("/proc/self/gid_map", buf);
}

static void run_ip(const char *args) {
        char cmd[256];

        snprintf(cmd, sizeof(cmd), "ip %s >/dev/null 2>&1", args);
        if (system(cmd) != 0) {
                fprintf(stderr, "test-netd-radv-link: `%s` failed\n", cmd);
                exit(1);
        }
}

/* Best effort: where /proc/sys is read-only the kernels' own solicitations
 * only make the engine answer sooner, which no check below depends on. */
static void quiet_kernel_solicitations(const char *ifname) {
        char path[128];
        FILE *f;

        snprintf(path, sizeof(path), "/proc/sys/net/ipv6/conf/%s/router_solicitations", ifname);
        f = fopen(path, "we");
        if (!f)
                return;
        fputs("0\n", f);
        (void) fclose(f);
}

static const uint8_t engine_hw[6] = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee };
static struct in6_addr engine_ll, host_ll;
static Netd *netd;
static RadvLink *engine;

static void pump_once(int timeout_ms) {
        struct epoll_event events[16];
        int k = epoll_wait(netd->epoll_fd, events, 16, timeout_ms);

        for (int i = 0; i < k; i++) {
                struct netd_epoll_tag *tag = events[i].data.ptr;

                if (tag && tag->callback && tag->registered)
                        (void) tag->callback(netd, tag, events[i].events);
        }
}

/* --- the host side --- */

static int host_ra_socket(void) {
        struct icmp6_filter filter;
        int fd = socket(AF_INET6, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_ICMPV6), one = 1;

        if (fd < 0)
                die("socket");

        ICMP6_FILTER_SETBLOCKALL(&filter);
        ICMP6_FILTER_SETPASS(ND_ROUTER_ADVERT, &filter);
        if (setsockopt(fd, IPPROTO_ICMPV6, ICMP6_FILTER, &filter, sizeof(filter)) < 0 ||
            setsockopt(fd, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &one, sizeof(one)) < 0 ||
            setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, "rv1", 3) < 0)
                die("setsockopt");

        return fd;
}

static int host_rs_socket(const struct in6_addr *src) {
        struct sockaddr_in6 sa = { .sin6_family = AF_INET6, .sin6_addr = *src };
        struct icmp6_filter filter;
        int fd = socket(AF_INET6, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_ICMPV6), hops = 255,
            ifindex = (int) if_nametoindex("rv1");

        if (fd < 0)
                die("socket");

        ICMP6_FILTER_SETBLOCKALL(&filter);
        if (setsockopt(fd, IPPROTO_ICMPV6, ICMP6_FILTER, &filter, sizeof(filter)) < 0 ||
            setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, sizeof(hops)) < 0 ||
            setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_IF, &ifindex, sizeof(ifindex)) < 0)
                die("setsockopt");

        sa.sin6_scope_id = (uint32_t) ifindex;
        if (bind(fd, (struct sockaddr *) &sa, sizeof(sa)) < 0)
                die("bind");

        return fd;
}

static void send_rs(int fd) {
        static const uint8_t rs[16] = { ND_ROUTER_SOLICIT, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 0, 0, 0, 0, 0x99 };
        struct sockaddr_in6 dst = { .sin6_family = AF_INET6 };

        ASSERT_EQ_INT(inet_pton(AF_INET6, "ff02::2", &dst.sin6_addr), 1);
        dst.sin6_scope_id = if_nametoindex("rv1");
        if (sendto(fd, rs, sizeof(rs), 0, (struct sockaddr *) &dst, sizeof(dst)) != (ssize_t) sizeof(rs))
                die("sendto");
}

typedef struct Ra {
        uint8_t buf[1500];
        size_t len;
        int hop_limit;
        usec_t at;
} Ra;

/* The next advertisement from the engine within `ms`, pumping the engine meanwhile. */
static bool recv_ra(int fd, int ms, Ra *ra) {
        usec_t end = now_monotonic() + (usec_t) ms * USEC_PER_MSEC;

        do {
                for (;;) {
                        union {
                                struct cmsghdr align;
                                uint8_t buf[CMSG_SPACE(sizeof(int))];
                        } control;
                        struct sockaddr_in6 from;
                        struct iovec iov = { .iov_base = ra->buf, .iov_len = sizeof(ra->buf) };
                        struct msghdr msg = {
                                .msg_name = &from,
                                .msg_namelen = sizeof(from),
                                .msg_iov = &iov,
                                .msg_iovlen = 1,
                                .msg_control = &control,
                                .msg_controllen = sizeof(control),
                        };
                        ssize_t len = recvmsg(fd, &msg, MSG_DONTWAIT);

                        if (len < 0)
                                break;
                        if (memcmp(&from.sin6_addr, &engine_ll, sizeof(engine_ll)) != 0)
                                continue;

                        ra->len = (size_t) len;
                        ra->hop_limit = -1;
                        ra->at = now_monotonic();
                        for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c))
                                if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_HOPLIMIT)
                                        memcpy(&ra->hop_limit, CMSG_DATA(c), sizeof(int));
                        return true;
                }
                pump_once(10);
        } while (now_monotonic() < end);

        return false;
}

static int count_ras(int fd, int ms) {
        usec_t end = now_monotonic() + (usec_t) ms * USEC_PER_MSEC;
        int n = 0;
        Ra ra;

        while (now_monotonic() < end)
                if (recv_ra(fd, (int) ((end - now_monotonic()) / USEC_PER_MSEC) + 1, &ra))
                        n++;

        return n;
}

/* Prefix `b5` of 2001:db8:b5::/64 in `ra`: 1 with *ret set, 0 when absent. */
static int ra_find_prefix(const Ra *ra, unsigned b5, NdiscPrefixInfo *ret) {
        NdiscOptIter it;
        NdiscOpt opt;

        ndisc_opt_iter_init(&it, ra->buf, ra->len);
        while (ndisc_opt_iter_next(&it, &opt) > 0)
                if (opt.type == NDISC_OPT_PREFIX && ndisc_opt_prefix(&opt, ret) == 0 &&
                    ret->prefix.s6_addr[5] == b5)
                        return 1;

        return 0;
}

static int ra_count_options(const Ra *ra, uint8_t type) {
        NdiscOptIter it;
        NdiscOpt opt;
        int n = 0;

        ndisc_opt_iter_init(&it, ra->buf, ra->len);
        while (ndisc_opt_iter_next(&it, &opt) > 0)
                if (opt.type == type)
                        n++;

        return n;
}

static void prefix_info(NdiscPrefixInfo *p, unsigned b5, bool onlink) {
        memset(p, 0, sizeof(*p));
        ASSERT_EQ_INT(inet_pton(AF_INET6, "2001:db8::", &p->prefix), 1);
        p->prefix.s6_addr[5] = (uint8_t) b5;
        p->prefixlen = 64;
        p->onlink = onlink;
        p->autonomous = true;
        p->valid_sec = 3600;
        p->preferred_sec = 1800;
}

static void base_config(RadvConfig *cfg) {
        memset(cfg, 0, sizeof(*cfg));
        cfg->router_lifetime_sec = 1800;
        prefix_info(&cfg->prefixes[0], 1, false);
        prefix_info(&cfg->prefixes[1], 2, true);
        cfg->n_prefixes = 2;
        ASSERT_EQ_INT(inet_pton(AF_INET6, "2001:db8::53", &cfg->dns[0]), 1);
        cfg->n_dns = 2; /* dns[1] is ::, the engine's own address */
        cfg->dns_lifetime_sec = 3600;
}

static void check_first_ra(const Ra *ra) {
        NdiscRaHeader h;
        NdiscPrefixInfo p;
        NdiscOptIter it;
        NdiscOpt opt;
        bool sllao = false, rdnss = false;

        ASSERT_EQ_INT(ra->hop_limit, 255);
        ASSERT_EQ_INT(ndisc_ra_parse_header(ra->buf, ra->len, &h), 0);
        ASSERT_EQ_INT(ndisc_ra_check_options(ra->buf, ra->len), 0);
        ASSERT_EQ_INT(h.router_lifetime, 1800);
        ASSERT_EQ_INT(h.hop_limit, 0);
        ASSERT_TRUE(!h.managed && !h.other && h.pref == NDISC_PREF_MEDIUM);
        ASSERT_TRUE(h.reachable_ms == 0 && h.retrans_ms == 0);

        ASSERT_EQ_INT(ra_find_prefix(ra, 1, &p), 1);
        ASSERT_TRUE(!p.onlink && p.autonomous && p.valid_sec == 3600 && p.preferred_sec == 1800);
        ASSERT_EQ_INT(ra_find_prefix(ra, 2, &p), 1);
        ASSERT_TRUE(p.onlink && p.autonomous);

        ndisc_opt_iter_init(&it, ra->buf, ra->len);
        while (ndisc_opt_iter_next(&it, &opt) > 0) {
                if (opt.type == NDISC_OPT_SLLAO)
                        sllao = opt.len == 8 && memcmp(opt.data + 2, engine_hw, 6) == 0;
                if (opt.type == NDISC_OPT_RDNSS) {
                        struct in6_addr a, want;
                        uint32_t lifetime;
                        size_t n;

                        ASSERT_EQ_INT(ndisc_opt_rdnss(&opt, &lifetime, &n), 0);
                        ASSERT_EQ_INT((int) lifetime, 3600);
                        ASSERT_EQ_INT((int) n, 2);
                        ndisc_opt_rdnss_addr(&opt, 0, &a);
                        ASSERT_EQ_INT(inet_pton(AF_INET6, "2001:db8::53", &want), 1);
                        ASSERT_TRUE(memcmp(&a, &want, sizeof(a)) == 0);
                        ndisc_opt_rdnss_addr(&opt, 1, &a);
                        ASSERT_TRUE(memcmp(&a, &engine_ll, sizeof(a)) == 0);
                        rdnss = true;
                }
        }
        ASSERT_TRUE(sllao && rdnss);
}

/* Through radv_link_receive() directly: each is dropped and the schedule stays. */
static void check_drops(void) {
        static const uint8_t rs[8] = { ND_ROUTER_SOLICIT };
        static const uint8_t rs_code1[8] = { ND_ROUTER_SOLICIT, 1 };
        static const uint8_t rs_sllao[16] = { ND_ROUTER_SOLICIT, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 0, 0, 0, 0, 1 };
        static const uint8_t rs_zero_opt[16] = { ND_ROUTER_SOLICIT, 0, 0, 0, 0, 0, 0, 0, 14, 0 };
        struct in6_addr global, any = IN6ADDR_ANY_INIT;
        int ifindex = engine->ifindex;
        usec_t deadline = engine->deadline, now = now_monotonic();
        unsigned long dropped = engine->n_rs_dropped, answered = engine->n_rs_answered;

        ASSERT_EQ_INT(inet_pton(AF_INET6, "2001:db8::99", &global), 1);
        radv_link_receive(engine, rs, sizeof(rs), &host_ll, 64, ifindex, now);
        radv_link_receive(engine, rs, sizeof(rs), &host_ll, 255, ifindex + 100, now);
        radv_link_receive(engine, rs, sizeof(rs), &global, 255, ifindex, now);
        radv_link_receive(engine, rs, sizeof(rs), &engine_ll, 255, ifindex, now);
        radv_link_receive(engine, rs_code1, sizeof(rs_code1), &host_ll, 255, ifindex, now);
        radv_link_receive(engine, rs_sllao, sizeof(rs_sllao), &any, 255, ifindex, now);
        radv_link_receive(engine, rs_zero_opt, sizeof(rs_zero_opt), &host_ll, 255, ifindex, now);
        radv_link_receive(engine, rs, 7, &host_ll, 255, ifindex, now);

        ASSERT_TRUE(engine->n_rs_dropped == dropped + 8);
        ASSERT_TRUE(engine->n_rs_answered == answered);
        ASSERT_TRUE(engine->deadline == deadline);

        /* From :: without an SLLAO it is a valid solicitation. */
        radv_link_receive(engine, rs, sizeof(rs), &any, 255, ifindex, now);
        ASSERT_TRUE(engine->n_rs_answered == answered + 1);
}

/* Waits until no advertisement has gone out for `ms`. */
static void wait_quiet(int ra_fd, int ms) {
        Ra ra;

        while (recv_ra(ra_fd, ms, &ra))
                ;
}

static void test_sender(void) {
        RadvConfig cfg;
        NdiscPrefixInfo p;
        NdiscRaHeader h;
        Ra ra, prev;
        int ra_fd, rs_fd, ifindex, n;
        usec_t t;

        enter_test_netns();
        run_ip("link add name rv0 type veth peer name rv1");
        quiet_kernel_solicitations("rv0");
        quiet_kernel_solicitations("rv1");
        run_ip("link set rv0 up");
        run_ip("link set rv1 up");
        run_ip("-6 addr add fe80::1/64 dev rv0 nodad");
        run_ip("-6 addr add fe80::99/64 dev rv1 nodad");
        ifindex = (int) if_nametoindex("rv0");
        ASSERT_EQ_INT(inet_pton(AF_INET6, "fe80::1", &engine_ll), 1);
        ASSERT_EQ_INT(inet_pton(AF_INET6, "fe80::99", &host_ll), 1);

        ra_fd = host_ra_socket();
        rs_fd = host_rs_socket(&host_ll);

        ASSERT_EQ_INT(netd_new(&netd), 0);
        ASSERT_EQ_INT(radv_link_new(netd, ifindex, "rv0", &engine), 0);
        ASSERT_EQ_INT(radv_link_start(engine, engine_hw, 6), 0);
        ASSERT_TRUE(radv_link_is_running(engine));

        /* Nothing goes out before both carrier and the address are there. */
        base_config(&cfg);
        radv_link_set_config(engine, &cfg);
        radv_link_set_state(engine, true, NULL);
        ASSERT_TRUE(!engine->advertising && engine->timer == NULL);

        /* The first advertisement at once. */
        radv_link_set_state(engine, true, &engine_ll);
        ASSERT_TRUE(engine->advertising);
        ASSERT_TRUE(recv_ra(ra_fd, 1000, &ra));
        check_first_ra(&ra);
        ASSERT_EQ_INT((int) engine->initial_left, RADV_INITIAL_COUNT - 1);
        printf("test-netd-radv-link: first advertisement ok\n");

        /* A solicitation 3 s after the last advertisement: answered within 600 ms. */
        wait_quiet(ra_fd, 3100);
        t = now_monotonic();
        send_rs(rs_fd);
        ASSERT_TRUE(recv_ra(ra_fd, 700, &prev));
        ASSERT_TRUE(prev.at - t <= 700 * USEC_PER_MSEC);

        /* Another 1 s later: not sooner than 3 s after that one. */
        recv_ra(ra_fd, 1000, &ra);
        send_rs(rs_fd);
        ASSERT_TRUE(recv_ra(ra_fd, 3500, &ra));
        ASSERT_TRUE(ra.at - prev.at >= 2900 * USEC_PER_MSEC);

        /* 100 at once: at most two advertisements in the next 4 s. */
        for (int i = 0; i < 100; i++)
                send_rs(rs_fd);
        n = count_ras(ra_fd, 4000);
        ASSERT_TRUE(n >= 1 && n <= 2);
        printf("test-netd-radv-link: solicitations ok (%d advertisements after the burst)\n", n);

        check_drops();

        /* Prefix 1 removed: three advertisements carry it with zero
         * lifetimes, the fourth does not. Solicitations every 3 s force them. */
        wait_quiet(ra_fd, 3100);
        cfg.prefixes[0] = cfg.prefixes[1];
        cfg.n_prefixes = 1;
        radv_link_set_config(engine, &cfg);
        ASSERT_EQ_INT((int) engine->n_withdrawn, 1);
        for (int i = 0; i < 4; i++) {
                ASSERT_TRUE(recv_ra(ra_fd, 3500, &ra));
                ASSERT_EQ_INT(ra_find_prefix(&ra, 2, &p), 1);
                if (i < 3) {
                        ASSERT_EQ_INT(ra_find_prefix(&ra, 1, &p), 1);
                        ASSERT_TRUE(p.valid_sec == 0 && p.preferred_sec == 0 && !p.onlink && p.autonomous);
                } else
                        ASSERT_EQ_INT(ra_find_prefix(&ra, 1, &p), 0);
                wait_quiet(ra_fd, 3000 - (int) ((now_monotonic() - ra.at) / USEC_PER_MSEC));
                send_rs(rs_fd);
        }
        ASSERT_EQ_INT((int) engine->n_withdrawn, 0);

        /* The same configuration again changes nothing. */
        t = engine->deadline;
        radv_link_set_config(engine, &cfg);
        ASSERT_TRUE(engine->deadline == t);
        printf("test-netd-radv-link: withdrawal ok\n");

        /* Carrier loss: no advertisement, solicitations dropped. Back: one at once. */
        recv_ra(ra_fd, 1000, &ra);
        radv_link_set_state(engine, false, &engine_ll);
        ASSERT_TRUE(!engine->advertising && engine->timer == NULL);
        send_rs(rs_fd);
        ASSERT_EQ_INT(count_ras(ra_fd, 3200), 0);
        radv_link_set_state(engine, true, &engine_ll);
        ASSERT_TRUE(recv_ra(ra_fd, 1000, &ra));
        printf("test-netd-radv-link: carrier ok\n");

        /* Router lifetime 0: still advertised, with the prefixes. */
        cfg.router_lifetime_sec = 0;
        radv_link_set_config(engine, &cfg);
        ASSERT_TRUE(recv_ra(ra_fd, 3500, &ra));
        ASSERT_EQ_INT(ndisc_ra_parse_header(ra.buf, ra.len, &h), 0);
        ASSERT_EQ_INT(h.router_lifetime, 0);
        ASSERT_EQ_INT(ra.buf[5], 0);
        ASSERT_EQ_INT(ra_find_prefix(&ra, 2, &p), 1);

        /* Stop: one advertisement with router lifetime 0 and only the SLLAO. */
        cfg.router_lifetime_sec = 1800;
        radv_link_set_config(engine, &cfg);
        wait_quiet(ra_fd, 500);
        radv_link_stop(engine);
        ASSERT_TRUE(!radv_link_is_running(engine) && engine->timer == NULL);
        ASSERT_TRUE(recv_ra(ra_fd, 1000, &ra));
        ASSERT_EQ_INT(ndisc_ra_parse_header(ra.buf, ra.len, &h), 0);
        ASSERT_EQ_INT(h.router_lifetime, 0);
        ASSERT_EQ_INT(ra.buf[5], 0);
        ASSERT_EQ_INT((int) ra.len, 24);
        ASSERT_EQ_INT(ra_count_options(&ra, NDISC_OPT_SLLAO), 1);
        ASSERT_EQ_INT(count_ras(ra_fd, 500), 0);
        printf("test-netd-radv-link: final advertisement ok\n");

        close(ra_fd);
        close(rs_fd);
        radv_link_free(engine);
        netd_free(netd);
        run_ip("link del rv0");
}

int main(void) {
        if (access("/proc/net/if_inet6", F_OK) < 0) {
                fprintf(stderr, "test-netd-radv-link: kernel without IPv6, skipping\n");
                return 77;
        }

        test_sender();

        printf("test-netd-radv-link: all checks passed\n");
        return 0;
}
