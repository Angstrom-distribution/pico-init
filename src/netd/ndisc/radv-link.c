/* SPDX-FileCopyrightText: 2026 Koen Kooi */
/* SPDX-License-Identifier: GPL-2.0-or-later */

/* See radv-link.h. */

/* struct in6_pktinfo (RFC 3542) is behind __USE_GNU in glibc's <netinet/in.h>. */
#define _GNU_SOURCE

#include "radv-link.h"

#include <errno.h>
#include <netinet/icmp6.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <unistd.h>

#include "netd.h"

/* An Ethernet-sized datagram; a solicitation is 8 bytes plus a few options. */
#define RADV_RX_BUFFER 1500

static void radv_debug(const RadvLink *l, const char *what) {
        pico_log(PICO_LOG_DEBUG, "netd: %s: router solicitation: %s", l->ifname, what);
}

static bool prefix_same(const NdiscPrefixInfo *a, const NdiscPrefixInfo *b) {
        return a->prefixlen == b->prefixlen && memcmp(&a->prefix, &b->prefix, sizeof(a->prefix)) == 0;
}

/* Uniform in [0, range], or the midpoint without randomness. */
static usec_t random_upto(usec_t range) {
        uint64_t r = 0;

        if (range == 0)
                return 0;
        if (getrandom(&r, sizeof(r), GRND_NONBLOCK) != (ssize_t) sizeof(r))
                return range / 2;

        return r % (range + 1);
}

/* --- the advertisement --- */

static int radv_send(RadvLink *l, bool final) {
        static const struct in6_addr all_nodes = {
                { { 0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01 } }
        };
        NdiscPrefixInfo prefixes[RADV_PREFIXES_MAX * 2];
        struct in6_addr dns[RADV_DNS_MAX];
        uint8_t buf[NDISC_RA_BUILD_MAX];
        union {
                struct cmsghdr align;
                uint8_t buf[CMSG_SPACE(sizeof(struct in6_pktinfo))];
        } control;
        struct sockaddr_in6 dst = { .sin6_family = AF_INET6, .sin6_addr = all_nodes };
        struct in6_pktinfo pi = { .ipi6_addr = l->ll, .ipi6_ifindex = (unsigned) l->ifindex };
        struct iovec iov;
        struct msghdr msg = { 0 };
        struct cmsghdr *c;
        NdiscRaBuild ra = {
                .pref = NDISC_PREF_MEDIUM,
                .sllao = l->hw_len == 6 ? l->hw : NULL,
        };
        size_t len, n_prefixes = 0, n_dns = 0;

        if (!final) {
                ra.router_lifetime = l->cfg.router_lifetime_sec;

                for (size_t i = 0; i < l->cfg.n_prefixes; i++)
                        prefixes[n_prefixes++] = l->cfg.prefixes[i];
                for (size_t i = 0; i < l->n_withdrawn; i++) {
                        prefixes[n_prefixes] = l->withdrawn[i].info;
                        prefixes[n_prefixes].valid_sec = prefixes[n_prefixes].preferred_sec = 0;
                        n_prefixes++;
                }

                for (size_t i = 0; i < l->cfg.n_dns; i++)
                        dns[n_dns++] = IN6_IS_ADDR_UNSPECIFIED(&l->cfg.dns[i]) ? l->ll : l->cfg.dns[i];

                ra.prefixes = prefixes;
                ra.n_prefixes = n_prefixes;
                ra.rdnss = dns;
                ra.n_rdnss = n_dns;
                ra.rdnss_lifetime = l->cfg.dns_lifetime_sec;
        }

        len = ndisc_ra_build(buf, sizeof(buf), &ra);
        if (len == 0) {
                pico_log(PICO_LOG_ERR, "netd: %s: router advertisement does not fit its buffer", l->ifname);
                return -ENOBUFS;
        }

        dst.sin6_scope_id = (uint32_t) l->ifindex;
        iov = (struct iovec){ .iov_base = buf, .iov_len = len };
        msg.msg_name = &dst;
        msg.msg_namelen = sizeof(dst);
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = &control;
        msg.msg_controllen = sizeof(control.buf);

        /* RFC 4861 6.1.2: hosts drop an advertisement whose source is not
         * link-local, so it is pinned rather than left to source selection. */
        c = CMSG_FIRSTHDR(&msg);
        c->cmsg_level = IPPROTO_IPV6;
        c->cmsg_type = IPV6_PKTINFO;
        c->cmsg_len = CMSG_LEN(sizeof(pi));
        memcpy(CMSG_DATA(c), &pi, sizeof(pi));

        if (sendmsg(l->fd, &msg, MSG_DONTWAIT) < 0)
                return -errno;

        return 0;
}

/* --- the timer --- */

static void timer_cb(void *userdata, usec_t now);

static void timer_cancel(RadvLink *l) {
        if (l->timer)
                (void) pico_timer_cancel(l->netd->timer, l->timer);
        l->timer = NULL;
        l->deadline = 0;
}

static void timer_arm(RadvLink *l, usec_t when) {
        timer_cancel(l);
        if (pico_timer_add(l->netd->timer, when, timer_cb, l, &l->timer) == 0)
                l->deadline = when;
}

/* Brings the next advertisement forward to `when` unless one is due sooner. */
static void timer_pull_in(RadvLink *l, usec_t when) {
        if (!l->timer || when < l->deadline)
                timer_arm(l, when);
}

/* The earliest an advertisement may go, RFC 4861 6.2.4/6.2.6. */
static usec_t earliest(const RadvLink *l, usec_t now) {
        usec_t min = l->last_sent ? usec_add(l->last_sent, RADV_MIN_DELAY_USEC) : 0;

        return now > min ? now : min;
}

static usec_t next_interval(RadvLink *l) {
        usec_t max = RADV_MAX_INTERVAL_USEC, min;

        if (l->cfg.router_lifetime_sec > 0 && (usec_t) l->cfg.router_lifetime_sec * USEC_PER_SEC < max)
                max = (usec_t) l->cfg.router_lifetime_sec * USEC_PER_SEC;
        if (max < RADV_MIN_MAX_INTERVAL_USEC)
                max = RADV_MIN_MAX_INTERVAL_USEC;

        if (l->initial_left > 0) {
                if (max > RADV_INITIAL_INTERVAL_USEC)
                        max = RADV_INITIAL_INTERVAL_USEC;
                l->initial_left--;
        }

        min = max >= 9 * USEC_PER_SEC ? max / 3 : max * 3 / 4;
        return min + random_upto(max - min);
}

static void timer_cb(void *userdata, usec_t now) {
        RadvLink *l = userdata;
        int r;

        l->deadline = 0;
        if (!l->advertising)
                return;

        r = radv_send(l, false);
        if (r < 0)
                pico_log(PICO_LOG_DEBUG, "netd: %s: router advertisement: %s", l->ifname, strerror(-r));
        else {
                l->n_sent++;
                for (size_t i = l->n_withdrawn; i > 0; i--)
                        if (--l->withdrawn[i - 1].left == 0) {
                                memmove(&l->withdrawn[i - 1],
                                        &l->withdrawn[i],
                                        (l->n_withdrawn - i) * sizeof(l->withdrawn[0]));
                                l->n_withdrawn--;
                        }
        }

        l->last_sent = now;
        timer_arm(l, usec_add(now, next_interval(l)));
}

/* Follows the advertising condition; `changed` restarts the initial
 * intervals of an engine already advertising. */
static void radv_sync(RadvLink *l, bool changed) {
        bool advertising = l->fd >= 0 && l->carrier && l->ll_ready && l->have_cfg;

        if (!advertising) {
                if (l->advertising)
                        timer_cancel(l);
                l->advertising = false;
                return;
        }

        if (l->advertising && !changed)
                return;

        l->advertising = true;
        l->initial_left = RADV_INITIAL_COUNT;
        timer_pull_in(l, earliest(l, now_monotonic()));
}

/* --- configuration --- */

static void withdrawn_remove(RadvLink *l, const NdiscPrefixInfo *p) {
        for (size_t i = 0; i < l->n_withdrawn; i++)
                if (prefix_same(&l->withdrawn[i].info, p)) {
                        memmove(&l->withdrawn[i],
                                &l->withdrawn[i + 1],
                                (l->n_withdrawn - i - 1) * sizeof(l->withdrawn[0]));
                        l->n_withdrawn--;
                        return;
                }
}

static void withdrawn_add(RadvLink *l, const NdiscPrefixInfo *p) {
        size_t slot = 0;

        withdrawn_remove(l, p);
        if (l->n_withdrawn < RADV_PREFIXES_MAX)
                slot = l->n_withdrawn++;
        else
                for (size_t i = 1; i < l->n_withdrawn; i++)
                        if (l->withdrawn[i].left < l->withdrawn[slot].left)
                                slot = i;

        l->withdrawn[slot] = (RadvWithdrawn){ .info = *p, .left = RADV_FINAL_COUNT };
}

void radv_link_set_config(RadvLink *l, const RadvConfig *cfg) {
        RadvConfig c;

        if (!l || !cfg)
                return;

        c = *cfg;
        if (c.n_prefixes > RADV_PREFIXES_MAX)
                c.n_prefixes = RADV_PREFIXES_MAX;
        if (c.n_dns > RADV_DNS_MAX)
                c.n_dns = RADV_DNS_MAX;

        if (l->have_cfg && memcmp(&c, &l->cfg, sizeof(c)) == 0)
                return;

        for (size_t i = 0; l->have_cfg && i < l->cfg.n_prefixes; i++) {
                bool kept = false;

                for (size_t k = 0; k < c.n_prefixes && !kept; k++)
                        kept = prefix_same(&l->cfg.prefixes[i], &c.prefixes[k]);
                if (!kept)
                        withdrawn_add(l, &l->cfg.prefixes[i]);
        }
        for (size_t k = 0; k < c.n_prefixes; k++)
                withdrawn_remove(l, &c.prefixes[k]);

        l->cfg = c;
        l->have_cfg = true;
        radv_sync(l, true);
}

void radv_link_set_state(RadvLink *l, bool carrier, const struct in6_addr *ll) {
        if (!l || l->fd < 0)
                return;

        l->carrier = carrier;
        l->ll_ready = ll != NULL;
        if (ll)
                l->ll = *ll;

        radv_sync(l, false);
}

/* --- solicitations --- */

void radv_link_receive(
                RadvLink *l,
                const uint8_t *buf,
                size_t len,
                const struct in6_addr *src,
                int hop_limit,
                int ifindex,
                usec_t now) {
        bool unspecified = IN6_IS_ADDR_UNSPECIFIED(src);

        if (!l->advertising) {
                radv_debug(l, "dropped: not advertising");
                goto drop;
        }
        if (hop_limit != 255 || ifindex != l->ifindex) {
                radv_debug(l, "dropped: not from this link (hop limit or interface)");
                goto drop;
        }
        if (!unspecified && !IN6_IS_ADDR_LINKLOCAL(src)) {
                radv_debug(l, "dropped: source is not link-local");
                goto drop;
        }
        if (memcmp(src, &l->ll, sizeof(*src)) == 0) {
                radv_debug(l, "dropped: sent from this link's own address");
                goto drop;
        }
        if (ndisc_rs_check(buf, len, unspecified) < 0) {
                radv_debug(l, "dropped: malformed");
                goto drop;
        }

        l->n_rs_answered++;
        timer_pull_in(l, earliest(l, usec_add(now, random_upto(RADV_MAX_RA_DELAY_USEC))));
        return;

drop:
        l->n_rs_dropped++;
}

static int io_cb(Netd *n, struct netd_epoll_tag *tag, uint32_t revents) {
        RadvLink *l = tag->userdata;

        (void) n;
        (void) revents;

        for (unsigned i = 0; i < RADV_RX_BATCH && l->fd >= 0; i++) {
                uint8_t buf[RADV_RX_BUFFER];
                union {
                        struct cmsghdr align;
                        uint8_t buf[CMSG_SPACE(sizeof(int)) + CMSG_SPACE(sizeof(struct in6_pktinfo))];
                } control;
                struct sockaddr_in6 from;
                struct iovec iov = { .iov_base = buf, .iov_len = sizeof(buf) };
                struct msghdr msg = {
                        .msg_name = &from,
                        .msg_namelen = sizeof(from),
                        .msg_iov = &iov,
                        .msg_iovlen = 1,
                        .msg_control = &control,
                        .msg_controllen = sizeof(control),
                };
                int hop_limit = -1, ifindex = 0;
                ssize_t len;

                len = recvmsg(l->fd, &msg, MSG_DONTWAIT | MSG_TRUNC);
                if (len < 0) {
                        if (errno == EINTR)
                                continue;
                        if (errno != EAGAIN)
                                pico_log(PICO_LOG_DEBUG,
                                         "netd: %s: router solicitation receive: %s",
                                         l->ifname,
                                         strerror(errno));
                        break;
                }

                if ((size_t) len > sizeof(buf) || (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) ||
                    msg.msg_namelen < sizeof(from) || from.sin6_family != AF_INET6) {
                        l->n_rs_dropped++;
                        continue;
                }

                for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
                        if (c->cmsg_level != IPPROTO_IPV6)
                                continue;

                        if (c->cmsg_type == IPV6_HOPLIMIT && c->cmsg_len == CMSG_LEN(sizeof(int)))
                                memcpy(&hop_limit, CMSG_DATA(c), sizeof(int));
                        else if (c->cmsg_type == IPV6_PKTINFO &&
                                 c->cmsg_len == CMSG_LEN(sizeof(struct in6_pktinfo))) {
                                struct in6_pktinfo pi;

                                memcpy(&pi, CMSG_DATA(c), sizeof(pi));
                                ifindex = (int) pi.ipi6_ifindex;
                        }
                }

                radv_link_receive(l, buf, (size_t) len, &from.sin6_addr, hop_limit, ifindex, now_monotonic());
        }

        return 0;
}

/* --- socket and lifecycle --- */

static int open_socket(RadvLink *l) {
        static const struct ipv6_mreq all_routers_template = {
                .ipv6mr_multiaddr = { { { 0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02 } } },
        };
        struct ipv6_mreq all_routers = all_routers_template;
        struct icmp6_filter filter;
        int fd, one = 1, zero = 0, hops = 255, ifindex = l->ifindex, r;

        fd = socket(AF_INET6, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_ICMPV6);
        if (fd < 0)
                return -errno;

        ICMP6_FILTER_SETBLOCKALL(&filter);
        ICMP6_FILTER_SETPASS(ND_ROUTER_SOLICIT, &filter);
        all_routers.ipv6mr_interface = (unsigned) l->ifindex;

        /* The kernel joins ff02::2 itself once forwarding is on, but that
         * write may fail. Loop off: netd's own receive side on this link must
         * not take these advertisements. */
        if (setsockopt(fd, IPPROTO_ICMPV6, ICMP6_FILTER, &filter, sizeof(filter)) < 0 ||
            setsockopt(fd, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &one, sizeof(one)) < 0 ||
            setsockopt(fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &one, sizeof(one)) < 0 ||
            setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_IF, &ifindex, sizeof(ifindex)) < 0 ||
            setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, sizeof(hops)) < 0 ||
            setsockopt(fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &hops, sizeof(hops)) < 0 ||
            setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, &zero, sizeof(zero)) < 0 ||
            setsockopt(fd, IPPROTO_IPV6, IPV6_ADD_MEMBERSHIP, &all_routers, sizeof(all_routers)) < 0)
                goto fail;

        /* SO_BINDTOIFINDEX needs Linux 5.0; the name works on older kernels. */
        if (setsockopt(fd, SOL_SOCKET, SO_BINDTOIFINDEX, &ifindex, sizeof(ifindex)) < 0 &&
            setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, l->ifname, (socklen_t) strlen(l->ifname)) < 0)
                goto fail;

        return fd;

fail:
        r = -errno;
        (void) close(fd);
        return r;
}

int radv_link_new(Netd *n, int ifindex, const char *ifname, RadvLink **ret) {
        RadvLink *l;

        if (!n || !ifname || !ret || ifindex <= 0)
                return -EINVAL;

        l = calloc(1, sizeof(*l));
        if (!l)
                return -ENOMEM;

        l->netd = n;
        l->ifindex = ifindex;
        l->fd = -1;
        snprintf(l->ifname, sizeof(l->ifname), "%s", ifname);
        *ret = l;
        return 0;
}

bool radv_link_is_running(const RadvLink *l) {
        return l && l->fd >= 0;
}

int radv_link_start(RadvLink *l, const uint8_t *hw, size_t hw_len) {
        int fd, r;

        if (!l)
                return -EINVAL;

        l->hw_len = hw && hw_len == sizeof(l->hw) ? hw_len : 0;
        if (l->hw_len)
                memcpy(l->hw, hw, sizeof(l->hw));

        if (l->fd >= 0)
                return 0;

        fd = open_socket(l);
        if (fd < 0)
                return fd;

        r = netd_loop_add_io(l->netd, &l->io_tag, fd, EPOLLIN, NETD_EPOLL_RADV, io_cb, l);
        if (r < 0) {
                (void) close(fd);
                return r;
        }

        l->fd = fd;
        l->carrier = l->ll_ready = l->advertising = false;
        pico_log(PICO_LOG_INFO, "netd: %s: sending IPv6 router advertisements", l->ifname);
        return 0;
}

void radv_link_stop(RadvLink *l) {
        int r;

        if (!l)
                return;

        /* RFC 4861 6.2.5 asks for up to three; netd is about to close the
         * socket and cannot wait 3 s between them. */
        if (l->advertising) {
                r = radv_send(l, true);
                if (r < 0)
                        pico_log(PICO_LOG_DEBUG,
                                 "netd: %s: final router advertisement: %s",
                                 l->ifname,
                                 strerror(-r));
                else
                        l->n_sent++;
        }

        timer_cancel(l);
        (void) netd_loop_remove_io(l->netd, &l->io_tag);
        if (l->fd >= 0)
                (void) close(l->fd);
        l->fd = -1;
        l->carrier = l->ll_ready = l->advertising = false;
        l->n_withdrawn = 0;
}

void radv_link_free(RadvLink *l) {
        if (!l)
                return;

        radv_link_stop(l);
        free(l);
}

void radv_link_free_void(void *l) {
        radv_link_free(l);
}
