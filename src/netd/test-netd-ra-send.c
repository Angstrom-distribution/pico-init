/* SPDX-FileCopyrightText: 2026 Koen Kooi */
/* SPDX-License-Identifier: GPL-2.0-or-later */

/*
 * Sending router advertisements end to end: netd started in-process with
 * IPv6SendRA= on one end of a veth pair in a fresh network namespace, the
 * other end moved into a second namespace whose kernel acts as an ordinary
 * host (accept_ra=1, forwarding=0), and the result read back with `ip`
 * (through nsenter for the host), from /proc/sys and with a raw socket on
 * the host end.
 *
 * Covered: the host forms a SLAAC address in an OnLink=no prefix and a
 * default route through netd, with no on-link route for the prefix;
 * forwarding=1 and accept_ra=0 on the advertising link; no receive engine
 * with IPv6AcceptRA= unset, and with IPv6AcceptRA=yes advertisements from
 * another router taken while netd's own are not; a reload that changes the
 * prefix deprecating the old address and adding the new one; IPv6SendRA=no
 * and a lost match sending router lifetime 0, which removes the host's
 * default route, and restoring forwarding; the advertised default route of a
 * second link surviving the kernel's purge when forwarding goes from 0 to 1;
 * netd exiting with a final advertisement and forwarding left as it is; and
 * a link that cannot advertise (no multicast) said once and left alone.
 *
 * The forwarding and accept_ra checks need a writable /proc/sys. Without
 * one the test runs the rest and exits 77, as test-netd-ra does.
 */

/* unshare()/CLONE_NEWUSER/CLONE_NEWNET need __USE_GNU; must be first. */
#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <net/if.h>
#include <netinet/icmp6.h>
#include <netinet/in.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../test-util.h"
#include "ndisc/ndisc-msg.h"
#include "ndisc/radv-link.h"
#include "netd-link.h"
#include "netd-loop.h"
#include "netd.h"

static void die(const char *what) {
        fprintf(stderr, "test-netd-ra-send: %s: %s\n", what, strerror(errno));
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

/* As test-netd-ra.c: a namespace that cannot be made is a failure, not a skip. */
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

/*
 * The host: a child process in a network namespace of its own, entered with
 * setns() to open sockets and read sysctls, and with nsenter from the shell.
 * Its routes must not share a table with netd's.
 */
static pid_t host_pid = -1;
static int host_ns_fd = -1, netd_ns_fd = -1;
static char hostns[96];

static void host_netns_create(void) {
        char path[64], c;
        int p[2];

        if (pipe(p) < 0)
                die("pipe");
        host_pid = fork();
        if (host_pid < 0)
                die("fork");
        if (host_pid == 0) {
                close(p[0]);
                /* A failing check exits the parent; meson waits for whoever holds its stdout. */
                if (prctl(PR_SET_PDEATHSIG, SIGKILL) < 0 || unshare(CLONE_NEWNET) < 0 ||
                    write(p[1], "x", 1) != 1)
                        _exit(1);
                for (;;)
                        pause();
        }
        close(p[1]);
        if (read(p[0], &c, 1) != 1)
                die("host namespace");
        close(p[0]);

        snprintf(path, sizeof(path), "/proc/%d/ns/net", (int) host_pid);
        host_ns_fd = open(path, O_RDONLY | O_CLOEXEC);
        netd_ns_fd = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
        if (host_ns_fd < 0 || netd_ns_fd < 0)
                die("open namespace");
        snprintf(hostns, sizeof(hostns), "nsenter --net=%s", path);
}

static void host_enter(void) {
        if (setns(host_ns_fd, CLONE_NEWNET) < 0)
                die("setns host");
}

static void host_leave(void) {
        if (setns(netd_ns_fd, CLONE_NEWNET) < 0)
                die("setns netd");
}

static void host_netns_destroy(void) {
        (void) kill(host_pid, SIGKILL);
        (void) waitpid(host_pid, NULL, 0);
        close(host_ns_fd);
        close(netd_ns_fd);
        host_pid = -1;
}

static int shellf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

static int shellf(const char *fmt, ...) {
        char cmd[512];
        va_list ap;

        va_start(ap, fmt);
        vsnprintf(cmd, sizeof(cmd), fmt, ap);
        va_end(ap);
        return system(cmd);
}

static void run_ip(const char *args) {
        if (shellf("ip %s >/dev/null 2>&1", args) != 0) {
                fprintf(stderr, "test-netd-ra-send: `ip %s` failed\n", args);
                exit(1);
        }
}

static void run_host_ip(const char *args) {
        if (shellf("%s ip %s >/dev/null 2>&1", hostns, args) != 0) {
                fprintf(stderr, "test-netd-ra-send: `ip %s` in the host namespace failed\n", args);
                exit(1);
        }
}

/* The first character of a per-link IPv6 sysctl, or 0 when unreadable. */
static char sysctl_char(const char *ifname, const char *key) {
        char path[128], c = 0;
        FILE *f;

        snprintf(path, sizeof(path), "/proc/sys/net/ipv6/conf/%s/%s", ifname, key);
        f = fopen(path, "re");
        if (!f)
                return 0;
        if (fread(&c, 1, 1, f) != 1)
                c = 0;
        fclose(f);
        return c;
}

/* --- netd in a temporary tree --- */

static char tmp_dir[128], net_dir[160];
static Netd *netd;

static void write_network(const char *name, const char *content) {
        if (test_write_file(net_dir, name, content) < 0)
                die("write .network");
}

static void netd_go(void) {
        char run[160], state[160], resolv[160];
        const char *path[2] = { net_dir, NULL };
        char *t = test_tmpdir_new();

        ASSERT_TRUE(t != NULL && strlen(t) < sizeof(tmp_dir));
        snprintf(tmp_dir, sizeof(tmp_dir), "%s", t);
        free(t);
        ASSERT_EQ_INT(test_mkdir(tmp_dir, "network"), 0);
        ASSERT_EQ_INT(test_mkdir(tmp_dir, "run"), 0);
        ASSERT_EQ_INT(test_mkdir(tmp_dir, "state"), 0);
        snprintf(net_dir, sizeof(net_dir), "%s/network", tmp_dir);
        snprintf(run, sizeof(run), "%s/run", tmp_dir);
        snprintf(state, sizeof(state), "%s/state", tmp_dir);
        snprintf(resolv, sizeof(resolv), "%s/resolv.conf", tmp_dir);
        ASSERT_EQ_INT(netd_new(&netd), 0);
        ASSERT_EQ_INT(netd_set_network_path(netd, path), 0);
        ASSERT_EQ_INT(netd_set_runtime_dir(netd, run), 0);
        ASSERT_EQ_INT(netd_set_state_dir(netd, state), 0);
        ASSERT_EQ_INT(netd_set_resolv_conf(netd, resolv), 0);
}

static void netd_up(void) {
        ASSERT_EQ_INT(netd_startup(netd), 0);
}

static void reload(const char *name, const char *content) {
        write_network(name, content);
        ASSERT_EQ_INT(netd->reload_handler(netd), 0);
}

static void netd_done(void) {
        netd_free(netd);
        netd = NULL;
        test_rm_rf(tmp_dir);
}

/* The test's own router on a host end, re-advertising every 500 ms like a
 * real one, so netd's receive side keeps seeing it. -1 for none. */
static int router_fd = -1, router_ifindex;
static usec_t router_next;

static int router_socket(const char *ifname, const char *src) {
        struct sockaddr_in6 sa = { .sin6_family = AF_INET6 };
        struct icmp6_filter filter;
        int fd = socket(AF_INET6, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_ICMPV6), hops = 255, loop = 0,
            ifindex = (int) if_nametoindex(ifname);

        if (fd < 0)
                die("socket");

        ICMP6_FILTER_SETBLOCKALL(&filter);
        if (setsockopt(fd, IPPROTO_ICMPV6, ICMP6_FILTER, &filter, sizeof(filter)) < 0 ||
            setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, sizeof(hops)) < 0 ||
            setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, &loop, sizeof(loop)) < 0 ||
            setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_IF, &ifindex, sizeof(ifindex)) < 0)
                die("setsockopt");

        ASSERT_EQ_INT(inet_pton(AF_INET6, src, &sa.sin6_addr), 1);
        sa.sin6_scope_id = (uint32_t) ifindex;
        if (bind(fd, (struct sockaddr *) &sa, sizeof(sa)) < 0)
                die("bind");

        return fd;
}

static void router_send(void) {
        uint8_t ra[16] = { ND_ROUTER_ADVERT, 0, 0, 0, 64, 0, 0x07, 0x08 };
        struct sockaddr_in6 dst = { .sin6_family = AF_INET6 };

        ASSERT_EQ_INT(inet_pton(AF_INET6, "ff02::1", &dst.sin6_addr), 1);
        dst.sin6_scope_id = (uint32_t) router_ifindex;
        (void) sendto(router_fd, ra, sizeof(ra), 0, (struct sockaddr *) &dst, sizeof(dst));
}

static void pump_once(int timeout_ms) {
        struct epoll_event events[16];
        int k = epoll_wait(netd->epoll_fd, events, 16, timeout_ms);

        for (int i = 0; i < k; i++) {
                struct netd_epoll_tag *tag = events[i].data.ptr;

                if (tag && tag->callback && tag->registered)
                        (void) tag->callback(netd, tag, events[i].events);
        }
        netd_loop_drain_pending_frees(netd);
}

static void pump_for(int ms) {
        usec_t end = now_monotonic() + (usec_t) ms * USEC_PER_MSEC, now;

        while ((now = now_monotonic()) < end) {
                if (router_fd >= 0 && now >= router_next) {
                        router_send();
                        router_next = now + 500 * USEC_PER_MSEC;
                }
                pump_once((int) ((end - now) / USEC_PER_MSEC) + 1);
        }
}

static bool pump_until_shell(int ms, const char *cond) {
        usec_t end = now_monotonic() + (usec_t) ms * USEC_PER_MSEC;

        for (;;) {
                if (shellf("%s", cond) == 0)
                        return true;
                if (now_monotonic() >= end)
                        return false;
                pump_for(50);
        }
}

static void dump_state(void) {
        if (shellf("ip -6 addr >&2; ip -6 route >&2; %s ip -6 addr >&2; %s ip -6 route >&2; "
                   "grep . /proc/sys/net/ipv6/conf/*/forwarding >&2",
                   hostns,
                   hostns) != 0)
                fprintf(stderr, "test-netd-ra-send: no state to show\n");
}

#define EXPECT(ms, ...)                                                                             \
        do {                                                                                        \
                char cond_[1024];                                                                   \
                snprintf(cond_, sizeof(cond_), __VA_ARGS__);                                        \
                if (!pump_until_shell((ms), cond_)) {                                               \
                        fprintf(stderr, "test-netd-ra-send:%d: never true: %s\n", __LINE__, cond_); \
                        dump_state();                                                               \
                        exit(1);                                                                    \
                }                                                                                   \
        } while (0)

/* Advertisements as the host end sees them. */
static int host_ra_socket(const char *ifname) {
        struct icmp6_filter filter;
        int fd = socket(AF_INET6, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, IPPROTO_ICMPV6);

        if (fd < 0)
                die("socket");

        ICMP6_FILTER_SETBLOCKALL(&filter);
        ICMP6_FILTER_SETPASS(ND_ROUTER_ADVERT, &filter);
        if (setsockopt(fd, IPPROTO_ICMPV6, ICMP6_FILTER, &filter, sizeof(filter)) < 0 ||
            setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, ifname, (socklen_t) strlen(ifname)) < 0)
                die("setsockopt");

        return fd;
}

typedef struct Ra {
        uint8_t buf[1500];
        size_t len;
} Ra;

/* The next advertisement on `fd` not sent by the test's own router on sa1. */
static bool host_recv_ra(int fd, int ms, Ra *ra) {
        usec_t end = now_monotonic() + (usec_t) ms * USEC_PER_MSEC;
        struct in6_addr skip;

        ASSERT_EQ_INT(inet_pton(AF_INET6, "fe80::98", &skip), 1);
        do {
                struct sockaddr_in6 from;
                socklen_t flen = sizeof(from);
                ssize_t len;

                while ((len = recvfrom(fd, ra->buf, sizeof(ra->buf), 0, (struct sockaddr *) &from, &flen)) >
                       0) {
                        flen = sizeof(from);
                        if (memcmp(&from.sin6_addr, &skip, sizeof(skip)) == 0)
                                continue;
                        ra->len = (size_t) len;
                        return true;
                }
                pump_for(20);
        } while (now_monotonic() < end);

        return false;
}

static void drain(int fd) {
        uint8_t buf[1500];

        while (recv(fd, buf, sizeof(buf), 0) > 0)
                ;
}

/* Prefix information option 2001:db8:<b5>::/64 in `ra`: 1 with *ret set, 0 when absent. */
static int ra_prefix(const Ra *ra, unsigned b5, NdiscPrefixInfo *ret) {
        NdiscOptIter it;
        NdiscOpt opt;

        ndisc_opt_iter_init(&it, ra->buf, ra->len);
        while (ndisc_opt_iter_next(&it, &opt) > 0)
                if (opt.type == NDISC_OPT_PREFIX && ndisc_opt_prefix(&opt, ret) == 0 &&
                    ret->prefix.s6_addr[5] == b5 && ret->prefix.s6_addr[4] == 0)
                        return 1;

        return 0;
}

#define SA_FILE "10-sa.network"
#define SC_FILE "20-sc.network"
#define SEND_RA(prefix) \
        "[Match]\nName=sa0\n\n[Network]\nIPv6SendRA=yes\n\n[IPv6Prefix]\nPrefix=" prefix "\nOnLink=no\n"
#define SEND_RA_ACCEPT(prefix)                                                 \
        "[Match]\nName=sa0\n\n[Network]\nIPv6SendRA=yes\nIPv6AcceptRA=yes\n\n" \
        "[IPv6Prefix]\nPrefix=" prefix "\nOnLink=no\n"

/* Used with hostns as the argument. */
#define HOST_DEFAULT "%s ip -6 route show default dev sa1 | grep -q 'proto ra'"
#define SC_DEFAULT "ip -6 -o route show default proto ra | grep -q 'via fe80::99 dev sc0 '"

static Link *link_by_name(const char *name) {
        Link *l = netd_find_link_by_name(netd, name);

        ASSERT_TRUE(l != NULL);
        return l;
}

static bool test_send_end_to_end(void) {
        NdiscPrefixInfo p;
        NdiscRaHeader h;
        Ra ra;
        bool writable;
        int host_fd, sa1_router_fd, sa1_ifindex, r;
        char cmd[64];

        enter_test_netns();
        host_netns_create();
        run_ip("link add name sa0 type veth peer name sa1");
        run_ip("link add name sc0 type veth peer name sc1");
        snprintf(cmd, sizeof(cmd), "link set sa1 netns %d", (int) host_pid);
        run_ip(cmd);
        run_host_ip("link set sa1 up");
        run_host_ip("-6 addr add fe80::98/64 dev sa1 nodad");
        run_ip("link set sc1 up");
        run_ip("-6 addr add fe80::99/64 dev sc1 nodad");
        host_enter();
        ASSERT_TRUE(sysctl_char("sa1", "accept_ra") == '1' && sysctl_char("sa1", "forwarding") == '0');
        host_fd = host_ra_socket("sa1");
        sa1_router_fd = router_socket("sa1", "fe80::98");
        sa1_ifindex = (int) if_nametoindex("sa1");
        host_leave();

        /* sc0 takes advertisements from the test's router on sc1; sa0 does
         * nothing yet. */
        netd_go();
        write_network(SA_FILE, "[Match]\nName=sa0\n");
        write_network(SC_FILE, "[Match]\nName=sc0\n\n[Network]\nIPv6AcceptRA=yes\n");
        netd_up();
        router_fd = router_socket("sc1", "fe80::99");
        router_ifindex = (int) if_nametoindex("sc1");
        EXPECT(6000, SC_DEFAULT);

        /* (a) IPv6SendRA=yes: the kernel on sa1 forms an address in the
         * OnLink=no prefix and a default route through sa0, and no on-link
         * route. Forwarding goes 0 to 1 on sa0, and the purge it causes does
         * not cost sc0 its advertised default route. */
        ASSERT_TRUE(sysctl_char("sa0", "forwarding") == '0');
        reload(SA_FILE, SEND_RA("2001:db8:5::/64"));
        writable = sysctl_char("sa0", "forwarding") == '1';
        if (!writable)
                fprintf(stderr,
                        "test-netd-ra-send: forwarding could not be written here (read-only /proc/sys)\n");
        ASSERT_TRUE(link_by_name("sa0")->radv != NULL);
        ASSERT_TRUE(host_recv_ra(host_fd, 5000, &ra));
        ASSERT_EQ_INT(ndisc_ra_parse_header(ra.buf, ra.len, &h), 0);
        ASSERT_EQ_INT(h.router_lifetime, 1800);
        ASSERT_EQ_INT(ra_prefix(&ra, 5, &p), 1);
        ASSERT_TRUE(!p.onlink && p.autonomous && p.valid_sec == 3600 && p.preferred_sec == 1800);
        EXPECT(6000, "%s ip -6 addr show dev sa1 | grep -q 'inet6 2001:db8:5:0:'", hostns);
        EXPECT(3000, HOST_DEFAULT, hostns);
        EXPECT(100, "! %s ip -6 route show dev sa1 | grep -q '^2001:db8:5::/64'", hostns);
        if (writable) {
                EXPECT(100, "grep -q '^1$' /proc/sys/net/ipv6/conf/sa0/forwarding");
                EXPECT(100, "grep -q '^0$' /proc/sys/net/ipv6/conf/sa0/accept_ra");
                EXPECT(100, "grep -q '^0$' /proc/sys/net/ipv6/conf/sc0/forwarding");
        }
        pump_for(1000);
        EXPECT(100, SC_DEFAULT);
        printf("test-netd-ra-send: (a) host configured, purge survived\n");

        /* (b) IPv6AcceptRA= unset on the advertising link: no receive engine. */
        ASSERT_TRUE(link_by_name("sa0")->ndisc == NULL);

        /* (c) IPv6AcceptRA=yes: another router's advertisement is taken,
         * netd's own are not. The content is the same, so the sender carries
         * on without an extra advertisement. */
        {
                usec_t deadline = link_by_name("sa0")->radv->deadline;

                reload(SA_FILE, SEND_RA_ACCEPT("2001:db8:5::/64"));
                ASSERT_TRUE(link_by_name("sa0")->ndisc != NULL);
                ASSERT_TRUE(link_by_name("sa0")->radv->deadline == deadline);
                close(router_fd);
                router_fd = sa1_router_fd;
                router_ifindex = sa1_ifindex;
                EXPECT(6000, "ip -6 -o route show default proto ra | grep -q 'via fe80::98 dev sa0 '");
                pump_for(1000);
                EXPECT(100,
                       "test -z \"$(ip -6 -o route show proto ra | grep -o '[^ ]* dev sa0' | "
                       "grep -v '^fe80::98 dev sa0$')\"");
                close(router_fd);
                router_fd = -1;
        }
        printf("test-netd-ra-send: (b) (c) IPv6AcceptRA= ok\n");

        /* (d) A new prefix: the old address deprecated at once, the new one
         * added, the default route kept. */
        drain(host_fd);
        reload(SA_FILE, SEND_RA_ACCEPT("2001:db8:6::/64"));
        ASSERT_TRUE(host_recv_ra(host_fd, 4000, &ra));
        ASSERT_EQ_INT(ra_prefix(&ra, 6, &p), 1);
        ASSERT_EQ_INT(ra_prefix(&ra, 5, &p), 1);
        ASSERT_TRUE(p.valid_sec == 0 && p.preferred_sec == 0);
        EXPECT(3000, "%s ip -6 addr show dev sa1 | grep 'inet6 2001:db8:5:0:' | grep -q deprecated", hostns);
        EXPECT(6000, "%s ip -6 addr show dev sa1 | grep 'inet6 2001:db8:6:0:' | grep -vq deprecated", hostns);
        EXPECT(100, HOST_DEFAULT, hostns);
        printf("test-netd-ra-send: (d) prefix change ok\n");

        /* (e) IPv6SendRA=no: router lifetime 0, the host's default route
         * goes, forwarding is restored. Then the same for a lost match. */
        drain(host_fd);
        reload(SA_FILE, "[Match]\nName=sa0\n\n[Network]\nIPv6AcceptRA=yes\n");
        ASSERT_TRUE(link_by_name("sa0")->radv == NULL);
        ASSERT_TRUE(host_recv_ra(host_fd, 1000, &ra));
        ASSERT_EQ_INT(ndisc_ra_parse_header(ra.buf, ra.len, &h), 0);
        ASSERT_EQ_INT(h.router_lifetime, 0);
        EXPECT(3000, "! " HOST_DEFAULT, hostns);
        if (writable)
                EXPECT(100, "grep -q '^0$' /proc/sys/net/ipv6/conf/sa0/forwarding");

        reload(SA_FILE, SEND_RA("2001:db8:6::/64"));
        EXPECT(6000, HOST_DEFAULT, hostns);
        if (writable)
                EXPECT(100, "grep -q '^1$' /proc/sys/net/ipv6/conf/sa0/forwarding");
        reload(SA_FILE, "[Match]\nName=other\n");
        EXPECT(3000, "! " HOST_DEFAULT, hostns);
        if (writable)
                EXPECT(100, "grep -q '^0$' /proc/sys/net/ipv6/conf/sa0/forwarding");
        printf("test-netd-ra-send: (e) withdrawal ok\n");

        /* (f) netd exits: router lifetime 0, forwarding left on. */
        reload(SA_FILE, SEND_RA("2001:db8:6::/64"));
        EXPECT(6000, HOST_DEFAULT, hostns);
        drain(host_fd);
        run_ip("link del sc0");
        netd_done();
        r = 0;
        {
                uint8_t buf[1500];
                ssize_t len;

                while ((len = recv(host_fd, buf, sizeof(buf), 0)) > 0)
                        if (ndisc_ra_parse_header(buf, (size_t) len, &h) == 0 && h.router_lifetime == 0)
                                r++;
        }
        ASSERT_EQ_INT(r, 1);
        if (shellf(HOST_DEFAULT, hostns) == 0) {
                fprintf(stderr, "test-netd-ra-send: the host kept its default route after netd exited\n");
                exit(1);
        }
        if (writable && sysctl_char("sa0", "forwarding") != '1') {
                fprintf(stderr, "test-netd-ra-send: forwarding was restored at exit\n");
                exit(1);
        }
        printf("test-netd-ra-send: (f) exit ok\n");

        close(host_fd);
        run_ip("link del sa0");
        host_netns_destroy();
        return writable;
}

/* (g) A link without multicast cannot advertise: said once, nothing opened. */
static void test_send_ineligible(void) {
        char log[PATH_MAX], line[1024];
        int saved, fd, hits = 0;
        FILE *f;

        enter_test_netns();
        run_ip("link add name sd0 type veth peer name sd1");
        run_ip("link set sd0 multicast off");
        netd_go();
        write_network(SA_FILE, "[Match]\nName=sd0\n\n[Network]\nIPv6SendRA=yes\n");

        snprintf(log, sizeof(log), "%s/stderr.log", tmp_dir);
        fflush(stderr);
        saved = dup(2);
        fd = open(log, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        ASSERT_TRUE(saved >= 0 && fd >= 0);
        ASSERT_TRUE(dup2(fd, 2) == 2);
        close(fd);

        netd_up();
        pump_for(500);
        ASSERT_EQ_INT(netd->reload_handler(netd), 0);
        pump_for(500);

        fflush(stderr);
        ASSERT_TRUE(dup2(saved, 2) == 2);
        close(saved);
        f = fopen(log, "re");
        ASSERT_TRUE(f != NULL);
        while (fgets(line, sizeof(line), f))
                if (strstr(line, "sd0: IPv6SendRA= needs a multicast link"))
                        hits++;
        fclose(f);

        ASSERT_EQ_INT(hits, 1);
        ASSERT_TRUE(link_by_name("sd0")->radv == NULL);
        ASSERT_TRUE(link_by_name("sd0")->fwd_saved == -1);

        run_ip("link del sd0");
        (void) netd_rtnl_process(netd->rtnl);
        netd_done();
        printf("test-netd-ra-send: (g) link without multicast ok\n");
}

int main(void) {
        bool full;

        if (access("/proc/net/if_inet6", F_OK) < 0) {
                fprintf(stderr, "test-netd-ra-send: kernel without IPv6, skipping\n");
                return 77;
        }

        full = test_send_end_to_end();
        test_send_ineligible();

        if (!full) {
                fprintf(stderr,
                        "test-netd-ra-send: /proc/sys is not writable here, the forwarding checks did not run; skipping\n");
                return 77;
        }

        printf("test-netd-ra-send: all checks passed\n");
        return 0;
}
