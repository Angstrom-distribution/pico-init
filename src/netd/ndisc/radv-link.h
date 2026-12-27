/* SPDX-FileCopyrightText: 2026 Koen Kooi */
/* SPDX-License-Identifier: GPL-2.0-or-later */

/*
 * Router advertisements sent on one link: the IPv6SendRA= side of netd.
 *
 * One raw ICMPv6 socket per advertising link, bound to the interface,
 * filtered to router solicitations and joined to ff02::2. Advertisements go
 * to ff02::1 from the link's link-local address, with hop limit 255, once
 * the link has carrier and a link-local address past duplicate address
 * detection: one at once, three more at intervals of at most 16 s, then at
 * random intervals between a third of and the full MaxRtrAdvInterval of
 * 600 s, lowered to the router lifetime when that is shorter (RFC 4861
 * 6.2.4, the timing of systemd's sd-radv.c).
 *
 * A valid solicitation is answered with a multicast advertisement after a
 * random delay of up to 500 ms, and never sooner than 3 s after the previous
 * one (RFC 4861 6.2.6), so a flood of solicitations costs at most one
 * advertisement every 3 s. At most RADV_RX_BATCH datagrams are read per
 * wakeup.
 *
 * A prefix taken out of the configuration is sent with zero lifetimes in the
 * next RADV_FINAL_COUNT advertisements, so hosts drop its on-link route and
 * deprecate their address at once instead of waiting out its lifetime.
 * Stopping the engine sends one advertisement with router lifetime 0, so
 * hosts drop their default route through it.
 *
 * Fixed-size tables, no allocation per packet; a link costs under 1 KiB.
 */

#pragma once

#include <net/if.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../timer.h"
#include "ndisc-msg.h"
#include "netd-loop.h"

typedef struct Netd Netd;
typedef struct RadvLink RadvLink;

#define RADV_PREFIXES_MAX 8
#define RADV_DNS_MAX 8
#define RADV_RX_BATCH 16
#define RADV_MAX_INTERVAL_USEC (600 * USEC_PER_SEC)    /* MaxRtrAdvInterval default, RFC 4861 6.2.1 */
#define RADV_MIN_MAX_INTERVAL_USEC (4 * USEC_PER_SEC)  /* its lower bound */
#define RADV_INITIAL_INTERVAL_USEC (16 * USEC_PER_SEC) /* MAX_INITIAL_RTR_ADVERT_INTERVAL, RFC 4861 10 */
#define RADV_INITIAL_COUNT 3                           /* MAX_INITIAL_RTR_ADVERTISEMENTS */
#define RADV_FINAL_COUNT 3                             /* MAX_FINAL_RTR_ADVERTISEMENTS */
#define RADV_MIN_DELAY_USEC (3 * USEC_PER_SEC)         /* MIN_DELAY_BETWEEN_RAS */
#define RADV_MAX_RA_DELAY_USEC (500 * USEC_PER_MSEC)   /* MAX_RA_DELAY_TIME */

/* What is advertised. Compared whole on every change, so a caller zeroes it
 * before filling it in. */
typedef struct RadvConfig {
        uint16_t router_lifetime_sec; /* 0: not a default router */
        size_t n_prefixes;
        NdiscPrefixInfo prefixes[RADV_PREFIXES_MAX];
        size_t n_dns;                      /* 0: no RDNSS option */
        struct in6_addr dns[RADV_DNS_MAX]; /* :: is the link's own link-local address */
        uint32_t dns_lifetime_sec;
} RadvConfig;

/* A prefix taken out of the configuration, still to be sent with zero
 * lifetimes in `left` advertisements. */
typedef struct RadvWithdrawn {
        NdiscPrefixInfo info;
        uint8_t left;
} RadvWithdrawn;

struct RadvLink {
        Netd *netd;
        int ifindex;
        char ifname[IFNAMSIZ];

        int fd; /* -1 while stopped */
        struct netd_epoll_tag io_tag;
        PicoTimerEvent *timer; /* the next multicast advertisement */
        usec_t deadline;       /* of `timer`; 0 for none */

        RadvConfig cfg;
        bool have_cfg;
        RadvWithdrawn withdrawn[RADV_PREFIXES_MAX];
        size_t n_withdrawn;

        uint8_t hw[6];
        size_t hw_len; /* 6, or 0: no SLLAO */
        struct in6_addr ll;
        bool ll_ready;
        bool carrier;
        bool advertising; /* fd open, carrier, link-local address and a configuration */

        unsigned initial_left; /* intervals still capped at RADV_INITIAL_INTERVAL_USEC */
        usec_t last_sent;      /* of the last multicast advertisement; 0 for none */

        unsigned long n_sent;
        unsigned long n_rs_answered;
        unsigned long n_rs_dropped;
};

int radv_link_new(Netd *n, int ifindex, const char *ifname, RadvLink **ret);

/* Opens and registers the socket unless it is open already; `hw` is the
 * source link-layer address advertised. 0 or -errno, stopped on error. */
int radv_link_start(RadvLink *l, const uint8_t *hw, size_t hw_len);

/* Replaces what is advertised. The same content changes nothing. Otherwise
 * removed prefixes are queued for withdrawal, the initial intervals start
 * again and an advertisement goes out as soon as the 3 s minimum allows. */
void radv_link_set_config(RadvLink *l, const RadvConfig *cfg);

/* The link's carrier and its link-local address once past duplicate address
 * detection (NULL while there is none). Losing either stops the
 * advertisements without a final one; regaining both starts them again. */
void radv_link_set_state(RadvLink *l, bool carrier, const struct in6_addr *ll);

/* One advertisement with router lifetime 0 when advertising, then the socket
 * is closed and the timer cancelled. The object stays usable. */
void radv_link_stop(RadvLink *l);

bool radv_link_is_running(const RadvLink *l);

/* One received datagram, as the socket callback hands it over: the ICMPv6
 * message, its IPv6 source, hop limit and arrival interface. Exposed for
 * tests. */
void radv_link_receive(
                RadvLink *l,
                const uint8_t *buf,
                size_t len,
                const struct in6_addr *src,
                int hop_limit,
                int ifindex,
                usec_t now);

/* Frees the object; free through netd_loop_defer_free() with radv_link_free_void(). */
void radv_link_free(RadvLink *l);
void radv_link_free_void(void *l);
