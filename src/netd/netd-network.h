/* SPDX-FileCopyrightText: 2026 Koen Kooi */
/* SPDX-License-Identifier: GPL-2.0-or-later */

/*
 * .network files: discovery, parsing and matching.
 *
 * The syntax is systemd.network(5)'s, and the subset below is small but not a
 * dialect: every directive netd implements means what networkd means by it,
 * and every directive it does not implement is accepted as valid INI and
 * dropped at debug level rather than failing the file. unit-parse.c applies
 * the same drop-in tolerance rule to unit files.
 *
 * Implemented in netd-network.c, whose line-level scanner follows
 * unit-parse.c's conventions: [Section] headers, '#'/';' comments, backslash
 * continuations, a leading UTF-8 BOM, and a malformed line skipping just that
 * line.
 */

#pragma once

#include <net/if.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../util.h"
#include "netd-addr.h"

typedef struct Netd Netd;
typedef struct Network Network;

/*
 * The search path, highest priority first. /run allows runtime
 * reconfiguration when the rootfs or /etc is read-only. These are networkd's
 * own directories: netd is a drop-in for the files, not a new location.
 */
#define NETD_NETWORK_DIR "/etc/systemd/network"
#define NETD_RUNTIME_NETWORK_DIR "/run/systemd/network"
#define NETD_PACKAGED_NETWORK_DIR "/usr/lib/systemd/network"

#define NETWORK_FILE_SUFFIX ".network"

/*
 * DHCP=. Upstream's value is an address-family selector, not a boolean, and
 * netd parses the whole set so a file written for networkd keeps its meaning
 * -- but only the v4 half does anything (IPv6 is not implemented).
 * A file saying DHCP=ipv6 parses cleanly, logs at debug, and configures
 * nothing, which is a better answer than refusing to load.
 */
typedef enum NetworkDHCP {
        NETWORK_DHCP_NO,
        NETWORK_DHCP_IPV4,
        NETWORK_DHCP_IPV6, /* parsed, then ignored */
        NETWORK_DHCP_YES,  /* both; in practice v4 only */
        _NETWORK_DHCP_MAX,
        _NETWORK_DHCP_INVALID = -1,
} NetworkDHCP;

/* LLDP=: receive neighbour announcements; routers-only keeps just infrastructure neighbours. */
typedef enum NetworkLldp {
        NETWORK_LLDP_NO,
        NETWORK_LLDP_YES,
        NETWORK_LLDP_ROUTERS_ONLY,
} NetworkLldp;

/* EmitLLDP=: which group address announcements go to. "yes" is the nearest bridge. */
typedef enum NetworkEmitLldp {
        NETWORK_EMIT_LLDP_NO,
        NETWORK_EMIT_LLDP_NEAREST_BRIDGE,
        NETWORK_EMIT_LLDP_NON_TPMR_BRIDGE,
        NETWORK_EMIT_LLDP_CUSTOMER_BRIDGE,
} NetworkEmitLldp;

/* [IPv6AcceptRA] Token=: how a SLAAC address's interface identifier is made
 * (ndisc-iid.h). DEFAULT is EUI-64 on Ethernet and prefixstable elsewhere, as
 * in networkd. */
typedef enum NetworkRaToken {
        NETWORK_RA_TOKEN_DEFAULT,
        NETWORK_RA_TOKEN_EUI64,
        NETWORK_RA_TOKEN_STATIC,
        NETWORK_RA_TOKEN_PREFIXSTABLE,
} NetworkRaToken;

/*
 * The root qdisc kind a .network file asks for with a [FairQueueingControlledDelay],
 * [FairQueueing] or [CAKE] section whose Parent= is root. NONE leaves the choice
 * to the multi-queue rule in netd-link.h.
 */
typedef enum NetworkQdisc {
        NETWORK_QDISC_NONE,
        NETWORK_QDISC_FQ_CODEL,
        NETWORK_QDISC_FQ,
        NETWORK_QDISC_CAKE,
        _NETWORK_QDISC_MAX,
} NetworkQdisc;

/* networkd's [IPv6AcceptRA] RouteMetric= defaults, high:medium:low. */
#define NETWORK_RA_METRIC_HIGH 512
#define NETWORK_RA_METRIC_MEDIUM 1024
#define NETWORK_RA_METRIC_LOW 2048

/*
 * One address, from an [Address] section or an Address= line in [Network].
 * What an entry means is decided when the file is parsed: network_parse_file()
 * drops the entries networkd drops and fills in the scope and DAD defaults, so
 * a Network holds only entries that can be applied. The IPv6 check is not made
 * there: whether the kernel has IPv6 is for the link code, so a parse is the
 * same on every host.
 */
typedef struct NetworkAddress {
        uint8_t family; /* AF_INET or AF_INET6; 0 until Address= is seen */
        uint8_t peer_family;
        unsigned char prefixlen;
        uint8_t scope; /* RT_SCOPE_* */
        bool scope_set;
        bool peer_set;
        bool deprecated; /* PreferredLifetime=0 */
        bool dad;        /* IPv6 duplicate address detection; off sends IFA_F_NODAD */
        bool dad_set;
        bool no_prefix_route; /* AddPrefixRoute=no */
        NetdInAddr address;
        NetdInAddr peer;
        uint32_t route_metric; /* of the prefix route, IFA_RT_PRIORITY */
        char label[IFNAMSIZ];  /* IPv4 only; empty for none */
        const char *file;      /* where it was set: the Network's filename or one of its dropins */
        unsigned line;
} NetworkAddress;

/* At most this many address entries per file: each costs one netlink write per
 * change and some memory on every link; more is a mistake on these boards. */
#define NETWORK_ADDRESS_MAX 16

/*
 * One route, from a [Route] section. Like NetworkAddress it holds only what
 * can be applied: network_parse_file() drops the sections networkd drops, and
 * the ones whose keys netd cannot honour, and fills in the scope, the IPv6
 * metric and the on-link flag. Each key keeps the family of the address it
 * was given until verification checks that they agree.
 */
typedef struct NetworkRoute {
        uint8_t family;         /* AF_INET or AF_INET6 */
        uint8_t dst_family;     /* of Destination=; 0 when unset */
        uint8_t gw_family;      /* of Gateway=; 0 when unset */
        uint8_t prefsrc_family; /* of PreferredSource=; 0 when unset */
        unsigned char dst_len;  /* 0 without Destination=: the default route */
        uint8_t scope;          /* RT_SCOPE_*; IPv4 only */
        bool scope_set;
        bool onlink;
        bool onlink_set;
        bool drop; /* a key whose meaning netd cannot keep: the whole section goes */
        NetdInAddr dst;
        NetdInAddr gw;
        NetdInAddr prefsrc;
        uint32_t metric;
        const char *file; /* as NetworkAddress.file */
        unsigned line;
} NetworkRoute;

/* At most this many route entries per file, for the reason NETWORK_ADDRESS_MAX
 * is bounded. */
#define NETWORK_ROUTE_MAX 16

/*
 * One [IPv6Prefix] section: a prefix the router advertisements of the link
 * carry. A Network holds only entries that can be sent: verification drops
 * the sections networkd drops, and link-local and multicast prefixes.
 */
typedef struct NetworkRaPrefix {
        struct in6_addr prefix; /* masked to prefixlen */
        uint8_t prefixlen;
        bool prefix_set;        /* Prefix= seen with a valid value */
        bool onlink;            /* OnLink=, default yes */
        bool autonomous;        /* AddressAutoconfiguration=, default yes */
        bool invalid;           /* a value failed to parse: the section goes, as in networkd */
        uint32_t valid_sec;     /* ValidLifetimeSec=; UINT32_MAX for infinity */
        uint32_t preferred_sec; /* PreferredLifetimeSec= */
        const char *file;       /* as NetworkAddress.file */
        unsigned line;          /* of the section header */
} NetworkRaPrefix;

/* Each costs 32 bytes in every advertisement; the receive side of netd keeps 8. */
#define NETWORK_RA_PREFIX_MAX 8
/* RDNSS addresses per advertisement. */
#define NETWORK_RADV_DNS_MAX 8

/* networkd's defaults and bounds (networkd-radv.c, sd-radv.c). */
#define NETWORK_RADV_ROUTER_LIFETIME_DEFAULT 1800
#define NETWORK_RADV_ROUTER_LIFETIME_MIN 4
#define NETWORK_RADV_ROUTER_LIFETIME_MAX 9000
#define NETWORK_RADV_VALID_LIFETIME_DEFAULT 3600
#define NETWORK_RADV_PREFERRED_LIFETIME_DEFAULT 1800
/* DNSLifetimeSec='s default; the key itself is not read. */
#define NETWORK_RADV_DNS_LIFETIME 3600

/* One DNS= server, IPv4 or IPv6, in the order the file lists it. */
typedef struct NetworkDns {
        uint8_t family; /* AF_INET or AF_INET6 */
        NetdInAddr address;
} NetworkDns;

/* One NTP= server. A link-local IPv6 server is reached through `zone` when
 * the value named one, otherwise through each link this file is applied
 * to. */
typedef struct NetworkNtp {
        uint8_t family; /* AF_INET or AF_INET6 */
        NetdInAddr address;
        char zone[IFNAMSIZ]; /* the %ifname of a link-local server, or empty */
        int zone_ifindex;    /* `zone` as an interface index when it is a number, else 0 */
} NetworkNtp;

struct Network {
        /*
         * Where it came from. `filename` is the full path of the file that
         * actually won; `basename` is what shadowing and ordering are decided
         * on. Both owned.
         */
        char *filename;
        char *basename;

        /*
         * The drop-in files applied after it, in the order applied. NULL when
         * there are none. Owned.
         */
        char **dropins;

        /*
         * [Match] Name= -- a space-separated list of fnmatch(3) globs, the
         * only match key supported. NULL means the file has no
         * [Match] Name= at all, which matches *nothing*: an unconditional
         * catch-all that silently claimed every interface would be a far
         * worse failure mode than a file that does nothing.
         */
        char **match_name;

        /* --- [Network] --- */
        NetworkDHCP dhcp;

        /*
         * [Address] sections and Address= lines in [Network], in file order,
         * both families, at most NETWORK_ADDRESS_MAX. A later duplicate
         * replaces the earlier entry, and an empty Address= in [Network]
         * clears every entry collected so far, as in networkd.
         */
        NetworkAddress *addresses;
        size_t n_addresses;

        /*
         * [Route] sections, in file order, at most NETWORK_ROUTE_MAX. A later
         * section for the same route replaces the earlier one. [Network]
         * Gateway= is not one of them: it keeps its own slot below.
         */
        NetworkRoute *routes;
        size_t n_routes;

        struct in_addr gateway;
        bool gateway_set;

        /* Address literals only -- netd has no resolver, so a hostname in
         * DNS= or NTP= is a parse error, not a lookup. Both take either
         * family; NTP= also takes a %ifname on a link-local address. */
        NetworkDns *dns;
        size_t n_dns;
        NetworkNtp *ntp;
        size_t n_ntp;

        bool dhcp_server; /* DHCPServer= */

        NetworkLldp lldp;          /* LLDP= */
        NetworkEmitLldp emit_lldp; /* EmitLLDP= */

        /* The first kind section with Parent=root; a later one is dropped, as
         * networkd drops a second root qdisc section. */
        NetworkQdisc qdisc;

        /* --- [DHCPv4] --- */
        bool dhcp_use_dns; /* UseDNS=, default yes */
        bool dhcp_use_ntp; /* UseNTP=, default yes */

        /*
         * UseTimezone=, default *yes*. This deliberately diverges from
         * networkd, whose default is no: applying the DHCP-supplied timezone is
         * a core netd feature. An explicit UseTimezone=no is honoured.
         */
        bool dhcp_use_timezone;

        /*
         * RouteMetric=, from [DHCPv4] or the legacy [DHCP]. Unset means
         * networkd's default, 1024. _v4 records that [DHCPv4] set it,
         * so a [DHCP] line, earlier or later, cannot override it, as in
         * networkd.
         */
        uint32_t dhcp_route_metric;
        bool dhcp_route_metric_set;
        bool dhcp_route_metric_v4;

        /* --- [IPv6AcceptRA] and [Network] IPv6AcceptRA= --- */

        /* -1 when unset: on unless the link forwards IPv6, as in networkd. */
        int ipv6_accept_ra;
        bool ra_use_gateway;           /* UseGateway=, default yes */
        bool ra_use_onlink_prefix;     /* UseOnLinkPrefix=, default yes */
        bool ra_use_autonomous_prefix; /* UseAutonomousPrefix=, default yes */
        bool ra_use_dns;               /* UseDNS=, default yes */
        bool ra_use_domains;           /* UseDomains=, default no */
        bool ra_use_mtu;               /* UseMTU=, default yes */
        /* RouteMetric=, indexed high, medium, low like NdiscPref. */
        uint32_t ra_route_metric[3];
        NetworkRaToken ra_token;       /* Token=, or IPv6Token= in [Network] */
        struct in6_addr ra_token_addr; /* NETWORK_RA_TOKEN_STATIC: the low 64 bits */

        /* --- [Network] IPv6SendRA=, IPv6Forwarding=, [IPv6SendRA], [IPv6Prefix] --- */
        bool ipv6_send_ra;
        int ipv6_forwarding;               /* -1 unset, 0, 1 */
        uint16_t radv_router_lifetime_sec; /* 0, or 4..9000 */
        bool radv_emit_dns;                /* EmitDNS=, default yes */
        /* DNS=, in order, at most NETWORK_RADV_DNS_MAX; :: stands for
         * _link_local. Owned; cleared when IPv6SendRA= is off. */
        struct in6_addr *radv_dns;
        size_t n_radv_dns;
        /* In file order, at most NETWORK_RA_PREFIX_MAX. Owned; empty when
         * IPv6SendRA= is off. */
        NetworkRaPrefix *ra_prefixes;
        size_t n_ra_prefixes;
};

/* --- netd-network.c --- */

/* Parse one file. The Network is fully defaulted first, so a file that sets
 * nothing still comes back with UseDNS/UseNTP/UseTimezone at yes and no
 * RouteMetric=. 0 or -errno; -EINVAL only for a file that cannot be made
 * sense of at all, since an unknown section or directive is a debug message,
 * not an error. */
int network_parse_file(const char *path, Network **ret);

/* As network_parse_file(), then each of the NULL-terminated `dropins` (may be
 * NULL) through the same parser, so a later assignment replaces an earlier one
 * and an empty one resets a list. A drop-in that cannot be read is a warning
 * and costs that file only. */
int network_parse_files(const char *path, char * const *dropins, Network **ret);

/* Allocate a Network with every default applied and nothing set. 0 or -errno. */
int network_new(Network **ret);

Network *network_free(Network *nw); /* returns NULL */

/*
 * Walk every entry of n->network_path and build n->networks:
 *
 *   - files ending in .network are collected from all three directories;
 *   - a basename found in a higher-priority directory shadows the same
 *     basename in a lower one (the lower file is never even opened);
 *   - the surviving union is sorted lexicographically by basename;
 *   - the files of foo.network.d in every directory are applied after each
 *     foo.network, see network_parse_files(); an empty file or a link to
 *     /dev/null is skipped with its drop-ins, and each directory is listed
 *     once per call.
 *
 * The old set is replaced only once the new one is complete, so a reload that
 * fails leaves the running configuration alone. Number of files loaded, or
 * -errno.
 */
int network_load_all(Netd *n);

/* Drop every parsed Network. */
void network_free_all(Netd *n);

/* True when any [Match] Name= glob matches `ifname`. */
bool network_matches(const Network *nw, const char *ifname);

/* The first Network in n->networks whose [Match] matches, or NULL. First
 * match wins, which is why the lexicographic sort above is part of the
 * contract and not an implementation detail. */
Network *network_find(Netd *n, const char *ifname);

/* The first IPv4 entry of nw->addresses, or NULL: the address the DHCP server
 * serves from. */
const NetworkAddress *network_first_address_v4(const Network *nw);

/* True when this file should arm the DHCPv4 client. Folded into one helper
 * so no caller has to remember that YES and IPV4 both count and IPV6 does
 * not. */
bool network_dhcp4_enabled(const Network *nw);

/*
 * A time span as networkd's [IPv6SendRA] and [IPv6Prefix] keys take it, in
 * the subset where netd and systemd's parse_sec() agree: "infinity", a bare
 * number of seconds, or one or more <number><unit> groups, with optional
 * spaces between a number and its unit and between groups, and the units us,
 * usec, ms, msec, s, sec, second(s), m, min, minute(s), h, hr, hour(s), d,
 * day(s). Fractions, signs and other units are refused. 0 with *ret set
 * (USEC_INFINITY for "infinity"), or -EINVAL.
 */
int netd_parse_sec(const char *s, usec_t *ret);

/* The TCA_KIND name ("fq_codel", "fq", "cake"), NULL for NONE. */
const char *network_qdisc_to_string(NetworkQdisc q);

const char *network_dhcp_to_string(NetworkDHCP d);
NetworkDHCP network_dhcp_from_string(const char *s);
