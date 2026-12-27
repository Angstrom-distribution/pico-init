/* SPDX-FileCopyrightText: 2026 Koen Kooi */
/* SPDX-License-Identifier: GPL-2.0-or-later */

/*
 * The .network parser.
 *
 * Covers: the [DHCPv4] defaults (in particular UseTimezone=yes, netd's
 * divergence from networkd); RouteMetric= in [DHCPv4] and the legacy [DHCP]
 * section; usb0.network and usb0-server.network fixtures for a USB gadget
 * link; fixtures using sections outside netd's subset ([IPv6AcceptRA]) and a
 * [Route] section that holds only Metric=; [Address] and [Route] sections;
 * the three-directory search path
 * with basename shadowing and lexicographic union ordering; [Match] Name=
 * glob matching, including the "no [Match] Name= matches nothing" rule; and
 * unknown-section/directive tolerance. It also holds a regression for the
 * stack-overflow-class bug a VLA sized by an unbounded, attacker-controlled
 * line length used to cause (see conf-scan.c and unit-parse.c).
 */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/rtnetlink.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../test-util.h"
#include "../util.h"
#include "netd-link.h"
#include "netd-network.h"
#include "netd.h"

static char *join_path(const char *dir, const char *name) {
        size_t len = strlen(dir) + 1 + strlen(name) + 1;
        char *p = malloc(len);

        ASSERT_TRUE(p != NULL);
        snprintf(p, len, "%s/%s", dir, name);
        return p;
}

/* A .network that sets nothing must still come back with netd's defaults --
 * in particular UseTimezone=yes, which is where netd parts company with
 * networkd. */
static void test_defaults(void) {
        Network *nw = NULL;

        ASSERT_EQ_INT(network_new(&nw), 0);
        ASSERT_TRUE(nw != NULL);

        ASSERT_EQ_INT(nw->dhcp, NETWORK_DHCP_NO);
        ASSERT_TRUE(!nw->dhcp_server);
        ASSERT_EQ_INT(nw->n_addresses, 0);

        ASSERT_TRUE(nw->dhcp_use_dns);
        ASSERT_TRUE(nw->dhcp_use_ntp);
        ASSERT_TRUE(nw->dhcp_use_timezone);
        ASSERT_TRUE(!nw->dhcp_route_metric_set);

        ASSERT_EQ_INT(nw->ipv6_accept_ra, -1);
        ASSERT_TRUE(nw->ra_use_gateway && nw->ra_use_onlink_prefix && nw->ra_use_autonomous_prefix);
        ASSERT_TRUE(nw->ra_use_dns && nw->ra_use_mtu && !nw->ra_use_domains);
        ASSERT_EQ_INT(nw->ra_route_metric[0], 512);
        ASSERT_EQ_INT(nw->ra_route_metric[1], 1024);
        ASSERT_EQ_INT(nw->ra_route_metric[2], 2048);
        ASSERT_EQ_INT(nw->ra_token, NETWORK_RA_TOKEN_DEFAULT);

        ASSERT_TRUE(network_free(nw) == NULL);
}

/* DHCP= is an address-family selector upstream, not a boolean, and netd
 * parses the whole set so a file written for networkd keeps its meaning. */
static void test_dhcp_spellings(void) {
        ASSERT_EQ_INT(network_dhcp_from_string("yes"), NETWORK_DHCP_YES);
        ASSERT_EQ_INT(network_dhcp_from_string("true"), NETWORK_DHCP_YES);
        ASSERT_EQ_INT(network_dhcp_from_string("1"), NETWORK_DHCP_YES);
        ASSERT_EQ_INT(network_dhcp_from_string("ipv4"), NETWORK_DHCP_IPV4);
        ASSERT_EQ_INT(network_dhcp_from_string("ipv6"), NETWORK_DHCP_IPV6);
        ASSERT_EQ_INT(network_dhcp_from_string("no"), NETWORK_DHCP_NO);
        ASSERT_EQ_INT(network_dhcp_from_string("off"), NETWORK_DHCP_NO);
        ASSERT_EQ_INT(network_dhcp_from_string("maybe"), _NETWORK_DHCP_INVALID);

        /* networkd reads DHCP= with parse_boolean(): case-insensitive, with
         * the one-letter forms. */
        ASSERT_EQ_INT(network_dhcp_from_string("Yes"), NETWORK_DHCP_YES);
        ASSERT_EQ_INT(network_dhcp_from_string("y"), NETWORK_DHCP_YES);
        ASSERT_EQ_INT(network_dhcp_from_string("T"), NETWORK_DHCP_YES);
        ASSERT_EQ_INT(network_dhcp_from_string("n"), NETWORK_DHCP_NO);
        ASSERT_EQ_INT(network_dhcp_from_string("OFF"), NETWORK_DHCP_NO);
        ASSERT_EQ_INT(network_dhcp_from_string("IPv4"), NETWORK_DHCP_IPV4);

        ASSERT_STREQ(network_dhcp_to_string(NETWORK_DHCP_IPV4), "ipv4");
}

/* Only YES and IPV4 arm the v4 client. An IPv6-only file parses and does
 * nothing, rather than being rejected (IPv6 is not implemented). */
static void test_dhcp4_enabled(void) {
        Network *nw = NULL;

        ASSERT_EQ_INT(network_new(&nw), 0);

        nw->dhcp = NETWORK_DHCP_NO;
        ASSERT_TRUE(!network_dhcp4_enabled(nw));
        nw->dhcp = NETWORK_DHCP_IPV6;
        ASSERT_TRUE(!network_dhcp4_enabled(nw));
        nw->dhcp = NETWORK_DHCP_IPV4;
        ASSERT_TRUE(network_dhcp4_enabled(nw));
        nw->dhcp = NETWORK_DHCP_YES;
        ASSERT_TRUE(network_dhcp4_enabled(nw));

        ASSERT_TRUE(!network_dhcp4_enabled(NULL));

        network_free(nw);
}

/* [Match] Name= is a space-separated list of fnmatch(3) globs; a file with
 * none at all matches *nothing* -- an unconditional catch-all would be a far
 * worse failure mode than a file that silently does nothing. */
static void test_match_glob_and_no_match_matches_nothing(void) {
        Network *nw = NULL;
        Network *bare = NULL;

        ASSERT_EQ_INT(network_new(&nw), 0);
        ASSERT_EQ_INT(pico_strv_extend(&nw->match_name, "usb*"), 0);
        ASSERT_EQ_INT(pico_strv_extend(&nw->match_name, "eth0"), 0);

        ASSERT_TRUE(network_matches(nw, "usb0"));
        ASSERT_TRUE(network_matches(nw, "usb1"));
        ASSERT_TRUE(network_matches(nw, "eth0"));
        ASSERT_TRUE(!network_matches(nw, "eth1"));
        ASSERT_TRUE(!network_matches(nw, "wlan0"));
        network_free(nw);

        ASSERT_EQ_INT(network_new(&bare), 0);
        ASSERT_TRUE(!network_matches(bare, "usb0"));
        ASSERT_TRUE(!network_matches(bare, "anything"));
        network_free(bare);
}

/* A leading '!' excludes; a list of only exclusions matches everything else. */
static void test_match_negation(void) {
        Network *nw = NULL;

        ASSERT_EQ_INT(network_new(&nw), 0);
        ASSERT_EQ_INT(pico_strv_extend(&nw->match_name, "!lo"), 0);
        ASSERT_EQ_INT(pico_strv_extend(&nw->match_name, "!veth*"), 0);

        ASSERT_TRUE(network_matches(nw, "eth0"));
        ASSERT_TRUE(!network_matches(nw, "lo"));
        ASSERT_TRUE(!network_matches(nw, "veth3"));
        network_free(nw);

        ASSERT_EQ_INT(network_new(&nw), 0);
        ASSERT_EQ_INT(pico_strv_extend(&nw->match_name, "eth*"), 0);
        ASSERT_EQ_INT(pico_strv_extend(&nw->match_name, "!eth1"), 0);

        ASSERT_TRUE(network_matches(nw, "eth0"));
        ASSERT_TRUE(!network_matches(nw, "eth1"));
        ASSERT_TRUE(!network_matches(nw, "usb0"));
        network_free(nw);
}

/* An empty Name=/DNS=/NTP= assignment resets what earlier lines gave. */
static void test_empty_assignment_resets(void) {
        char *dir, *path;
        Network *nw = NULL;

        dir = test_tmpdir_new();
        ASSERT_TRUE(dir != NULL);
        ASSERT_EQ_INT(test_write_file(dir,
                                      "reset.network",
                                      "[Match]\nName=eth0\nName=\nName=usb0\n\n"
                                      "[Network]\nDNS=10.0.0.1\nDNS=\nDNS=10.0.0.2\n"
                                      "NTP=10.0.0.3\nNTP=\n"),
                      0);
        path = join_path(dir, "reset.network");

        ASSERT_EQ_INT(network_parse_file(path, &nw), 0);
        ASSERT_TRUE(!network_matches(nw, "eth0"));
        ASSERT_TRUE(network_matches(nw, "usb0"));
        ASSERT_EQ_INT(nw->n_dns, 1);
        ASSERT_EQ_INT(nw->dns[0].family, AF_INET);
        ASSERT_EQ_INT(nw->dns[0].address.in.s_addr, htonl(0x0a000002));
        ASSERT_EQ_INT(nw->n_ntp, 0);

        network_free(nw);
        free(path);
        test_rm_rf(dir);
        free(dir);
}

/* A runaway NTP= list is cut off at 128 servers. */
static void test_addr_list_is_bounded(void) {
        char *dir, *path;
        char content[4096];
        size_t len;
        Network *nw = NULL;

        len = (size_t) snprintf(content, sizeof(content), "[Network]\nNTP=");
        for (int i = 0; i < 200; i++)
                len += (size_t) snprintf(
                                content + len, sizeof(content) - len, "10.1.%d.%d ", i / 250, i % 250 + 1);

        dir = test_tmpdir_new();
        ASSERT_TRUE(dir != NULL);
        ASSERT_EQ_INT(test_write_file(dir, "many.network", content), 0);
        path = join_path(dir, "many.network");

        ASSERT_EQ_INT(network_parse_file(path, &nw), 0);
        ASSERT_EQ_INT(nw->n_ntp, 128);

        network_free(nw);
        free(path);
        test_rm_rf(dir);
        free(dir);
}

/* A USB gadget link configured as a DHCP client. */
static const char *usb0_network_fixture =
                "[Match]\n"
                "Name=usb0\n"
                "\n"
                "[Network]\n"
                "DHCP=yes\n";

static void test_real_usb0_network_parses(void) {
        char *dir, *path;
        Network *nw = NULL;

        dir = test_tmpdir_new();
        ASSERT_TRUE(dir != NULL);
        ASSERT_EQ_INT(test_write_file(dir, "usb0.network", usb0_network_fixture), 0);
        path = join_path(dir, "usb0.network");

        ASSERT_EQ_INT(network_parse_file(path, &nw), 0);
        ASSERT_TRUE(nw != NULL);
        ASSERT_STREQ(nw->basename, "usb0.network");

        ASSERT_TRUE(network_matches(nw, "usb0"));
        ASSERT_TRUE(!network_matches(nw, "usb1"));
        ASSERT_EQ_INT(nw->dhcp, NETWORK_DHCP_YES);
        ASSERT_TRUE(network_dhcp4_enabled(nw));
        ASSERT_EQ_INT(nw->n_addresses, 0);
        ASSERT_TRUE(!nw->dhcp_server);
        /* untouched [DHCPv4] defaults still apply */
        ASSERT_TRUE(nw->dhcp_use_timezone);

        network_free(nw);
        free(path);
        test_rm_rf(dir);
        free(dir);
}

/* A USB gadget link serving DHCP. */
static const char *usb0_server_network_fixture =
                "[Match]\n"
                "Name=usb0\n"
                "\n"
                "[Network]\n"
                "Address=192.168.7.2/24\n"
                "DHCPServer=yes\n";

static void test_real_usb0_server_network_parses(void) {
        char *dir, *path;
        Network *nw = NULL;
        char buf[INET_ADDRSTRLEN];

        dir = test_tmpdir_new();
        ASSERT_TRUE(dir != NULL);
        ASSERT_EQ_INT(test_write_file(dir, "usb0-server.network", usb0_server_network_fixture), 0);
        path = join_path(dir, "usb0-server.network");

        ASSERT_EQ_INT(network_parse_file(path, &nw), 0);
        ASSERT_TRUE(nw != NULL);

        ASSERT_TRUE(network_matches(nw, "usb0"));
        ASSERT_EQ_INT(nw->dhcp, NETWORK_DHCP_NO);
        ASSERT_TRUE(nw->dhcp_server);
        ASSERT_EQ_INT(nw->n_addresses, 1);
        ASSERT_EQ_INT(nw->addresses[0].prefixlen, 24);
        ASSERT_TRUE(inet_ntop(AF_INET, &nw->addresses[0].address, buf, sizeof(buf)) != NULL);
        ASSERT_STREQ(buf, "192.168.7.2");

        network_free(nw);
        free(path);
        test_rm_rf(dir);
        free(dir);
}

/*
 * Typical console-image .network files: [DHCPv4] RouteMetric=, an
 * [IPv6AcceptRA] RouteMetric= that sets the three router advertisement metrics
 * and nothing else, and a [Route] section with only Metric=, which networkd
 * drops. Neither may leak into the DHCPv4 value. A parse failure would
 * otherwise only be found at boot.
 */
static const char *console_10_en_network =
                "[Match]\n"
                "Name=en*\n"
                "\n"
                "[Network]\n"
                "DHCP=yes\n"
                "LLDP=yes\n"
                "EmitLLDP=yes\n"
                "\n"
                "[DHCPv4]\n"
                "UseTimezone=yes\n"
                "RouteMetric=10\n"
                "\n"
                "[IPv6AcceptRA]\n"
                "RouteMetric=10\n"
                "\n"
                "[Route]\n"
                "Metric=10\n";

static const char *console_11_eth_network =
                "[Match]\n"
                "Name=eth*\n"
                "\n"
                "[Network]\n"
                "DHCP=yes\n"
                "LLDP=yes\n"
                "EmitLLDP=yes\n"
                "\n"
                "[DHCPv4]\n"
                "UseTimezone=yes\n"
                "RouteMetric=10\n"
                "\n"
                "[IPv6AcceptRA]\n"
                "RouteMetric=10\n"
                "\n"
                "[Route]\n"
                "Metric=10\n";

static const char *console_12_wlan_network =
                "[Match]\n"
                "Name=wlan*\n"
                "\n"
                "[Network]\n"
                "DHCP=yes\n"
                "LLDP=yes\n"
                "EmitLLDP=yes\n"
                "\n"
                "[DHCPv4]\n"
                "UseTimezone=yes\n"
                "RouteMetric=100\n"
                "\n"
                "[IPv6AcceptRA]\n"
                "RouteMetric=100\n"
                "\n"
                "[Route]\n"
                "Metric=100\n";

static void assert_console_fixture_parses(
                const char *name,
                const char *content,
                const char *glob_hit,
                const char *glob_miss,
                uint32_t metric) {
        char *dir, *path;
        Network *nw = NULL;

        dir = test_tmpdir_new();
        ASSERT_TRUE(dir != NULL);
        ASSERT_EQ_INT(test_write_file(dir, name, content), 0);
        path = join_path(dir, name);

        ASSERT_EQ_INT(network_parse_file(path, &nw), 0);
        ASSERT_TRUE(nw != NULL);

        ASSERT_TRUE(network_matches(nw, glob_hit));
        ASSERT_TRUE(!network_matches(nw, glob_miss));
        ASSERT_EQ_INT(nw->dhcp, NETWORK_DHCP_YES);
        ASSERT_TRUE(network_dhcp4_enabled(nw));
        ASSERT_TRUE(nw->dhcp_use_timezone); /* the file says so explicitly */
        ASSERT_TRUE(nw->dhcp_use_dns);      /* untouched, still defaults yes */
        ASSERT_EQ_INT(nw->n_addresses, 0);
        ASSERT_EQ_INT(nw->n_routes, 0); /* the [Route] section holds only Metric= */
        ASSERT_TRUE(!nw->gateway_set);
        ASSERT_EQ_INT(nw->n_dns, 0);
        ASSERT_EQ_INT(nw->n_ntp, 0);
        ASSERT_TRUE(nw->dhcp_route_metric_set);
        ASSERT_EQ_INT(nw->dhcp_route_metric, metric);
        for (int i = 0; i < 3; i++)
                ASSERT_EQ_INT(nw->ra_route_metric[i], metric);
        ASSERT_EQ_INT(nw->ipv6_accept_ra, -1);

        network_free(nw);
        free(path);
        test_rm_rf(dir);
        free(dir);
}

static void test_console_base_image_fixtures_parse(void) {
        assert_console_fixture_parses("10-en.network", console_10_en_network, "en0", "eth0", 10);
        assert_console_fixture_parses("11-eth.network", console_11_eth_network, "eth0", "wlan0", 10);
        assert_console_fixture_parses("12-wlan.network", console_12_wlan_network, "wlan0", "en0", 100);
}

/* An unrecognized section and unrecognized directives inside a recognized
 * one are valid syntax, dropped at debug level -- the same drop-in tolerance
 * rule unit-parse.c applies to unit files. */
static const char *tolerant_fixture =
                "[Match]\n"
                "Name=usb0\n"
                "MACAddress=00:11:22:33:44:55\n" /* [Match] beyond Name= is not supported */
                "\n"
                "[Network]\n"
                "DHCP=yes\n"
                "LLDP=yes\n"
                "\n"
                "[SomeFutureSection]\n"
                "Whatever=goes-here\n"
                "\n"
                "[DHCPv4]\n"
                "UseDNS=no\n"
                "RouteMetric=10\n";

static void test_lldp_directives(void) {
        static const struct {
                const char *rx, *tx;
                NetworkLldp want_rx;
                NetworkEmitLldp want_tx;
        } cases[] = {
                {          "yes",             "yes",          NETWORK_LLDP_YES,  NETWORK_EMIT_LLDP_NEAREST_BRIDGE },
                {           "no",              "no",           NETWORK_LLDP_NO,              NETWORK_EMIT_LLDP_NO },
                { "routers-only",  "nearest-bridge", NETWORK_LLDP_ROUTERS_ONLY,  NETWORK_EMIT_LLDP_NEAREST_BRIDGE },
                {         "true", "non-tpmr-bridge",          NETWORK_LLDP_YES, NETWORK_EMIT_LLDP_NON_TPMR_BRIDGE },
                {            "0", "customer-bridge",           NETWORK_LLDP_NO, NETWORK_EMIT_LLDP_CUSTOMER_BRIDGE },
                {        "bogus",           "bogus",           NETWORK_LLDP_NO,              NETWORK_EMIT_LLDP_NO }, /* ignored: the default stays */
        };
        char *dir = test_tmpdir_new();
        size_t i;

        ASSERT_TRUE(dir != NULL);
        for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
                char body[160], *path;
                Network *nw = NULL;

                snprintf(body,
                         sizeof(body),
                         "[Match]\nName=x\n\n[Network]\nLLDP=%s\nEmitLLDP=%s\n",
                         cases[i].rx,
                         cases[i].tx);
                ASSERT_EQ_INT(test_write_file(dir, "lldp.network", body), 0);
                path = join_path(dir, "lldp.network");
                ASSERT_EQ_INT(network_parse_file(path, &nw), 0);
                ASSERT_EQ_INT(nw->lldp, cases[i].want_rx);
                ASSERT_EQ_INT(nw->emit_lldp, cases[i].want_tx);
                network_free(nw);
                free(path);
        }

        /* Absent: both off. */
        {
                Network *nw = NULL;
                char *path;

                ASSERT_EQ_INT(test_write_file(dir, "none.network", "[Match]\nName=x\n"), 0);
                path = join_path(dir, "none.network");
                ASSERT_EQ_INT(network_parse_file(path, &nw), 0);
                ASSERT_EQ_INT(nw->lldp, NETWORK_LLDP_NO);
                ASSERT_EQ_INT(nw->emit_lldp, NETWORK_EMIT_LLDP_NO);
                network_free(nw);
                free(path);
        }
        test_rm_rf(dir);
        free(dir);
}

static void test_unknown_directive_tolerance(void) {
        char *dir, *path;
        Network *nw = NULL;

        dir = test_tmpdir_new();
        ASSERT_TRUE(dir != NULL);
        ASSERT_EQ_INT(test_write_file(dir, "tolerant.network", tolerant_fixture), 0);
        path = join_path(dir, "tolerant.network");

        ASSERT_EQ_INT(network_parse_file(path, &nw), 0);
        ASSERT_TRUE(nw != NULL);

        ASSERT_TRUE(network_matches(nw, "usb0"));
        ASSERT_EQ_INT(nw->dhcp, NETWORK_DHCP_YES);
        ASSERT_TRUE(!nw->dhcp_use_dns); /* explicit UseDNS=no honoured */
        ASSERT_TRUE(nw->dhcp_use_ntp);  /* untouched directive keeps its default */
        ASSERT_TRUE(nw->dhcp_use_timezone);
        ASSERT_TRUE(nw->dhcp_route_metric_set);
        ASSERT_EQ_INT(nw->dhcp_route_metric, 10);

        network_free(nw);
        free(path);
        test_rm_rf(dir);
        free(dir);
}

/* Parses `body` as a whole file; the caller frees the result. */
static Network *parse_body(const char *dir, const char *body) {
        Network *nw = NULL;
        char *path;

        ASSERT_EQ_INT(test_write_file(dir, "metric.network", body), 0);
        path = join_path(dir, "metric.network");
        ASSERT_EQ_INT(network_parse_file(path, &nw), 0);
        ASSERT_TRUE(nw != NULL);
        free(path);
        return nw;
}

/*
 * Only plain decimal in uint32 range is accepted. networkd's safe_atou32()
 * reads "010" as 8 and "0x10" as 16, so every spelling the two could read
 * differently is rejected and the default stays.
 */
static void test_route_metric_values(void) {
        static const struct {
                const char *value;
                uint32_t want;
        } accepted[] = {
                {          "0",           0 },
                {         "10",          10 },
                {        "300",         300 },
                { "4294967295", 4294967295u },
        };
        static const char * const rejected[] = {
                "",
                "-1",
                "-0",
                "+5",
                "0x10",
                "010",
                "0b1",
                "0o7",
                "abc",
                "10abc",
                "1 2",
                "4294967296",
                "99999999999999999999",
        };
        char *dir = test_tmpdir_new();
        char body[160];
        size_t i;

        ASSERT_TRUE(dir != NULL);

        for (i = 0; i < sizeof(accepted) / sizeof(accepted[0]); i++) {
                Network *nw;

                snprintf(body, sizeof(body), "[Match]\nName=x\n\n[DHCPv4]\nRouteMetric=%s\n", accepted[i].value);
                nw = parse_body(dir, body);
                ASSERT_TRUE(nw->dhcp_route_metric_set);
                ASSERT_EQ_INT(nw->dhcp_route_metric, accepted[i].want);
                network_free(nw);
        }

        for (i = 0; i < sizeof(rejected) / sizeof(rejected[0]); i++) {
                Network *nw;

                snprintf(body, sizeof(body), "[Match]\nName=x\n\n[DHCPv4]\nRouteMetric=%s\n", rejected[i]);
                nw = parse_body(dir, body);
                if (nw->dhcp_route_metric_set) {
                        fprintf(stderr, "RouteMetric=%s was accepted\n", rejected[i]);
                        exit(1);
                }
                network_free(nw);
        }

        test_rm_rf(dir);
        free(dir);
}

/* The last valid line wins; a rejected or empty one keeps the earlier value. */
static void test_route_metric_repeat_and_keep(void) {
        static const struct {
                const char *body;
                uint32_t want;
        } cases[] = {
                {    "[DHCPv4]\nRouteMetric=10\nRouteMetric=20\n", 20 },
                { "[DHCPv4]\nRouteMetric=10\nRouteMetric=bogus\n", 10 },
                {      "[DHCPv4]\nRouteMetric=10\nRouteMetric=\n", 10 },
        };
        char *dir = test_tmpdir_new();
        size_t i;

        ASSERT_TRUE(dir != NULL);
        for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
                Network *nw = parse_body(dir, cases[i].body);

                ASSERT_TRUE(nw->dhcp_route_metric_set);
                ASSERT_EQ_INT(nw->dhcp_route_metric, cases[i].want);
                network_free(nw);
        }

        test_rm_rf(dir);
        free(dir);
}

/* meta-angstrom's wireless.network shape, with Name= so netd can match it. */
static const char *legacy_dhcp_wlan_fixture =
                "[Match]\n"
                "Name=wlan*\n"
                "\n"
                "[Network]\n"
                "DHCP=yes\n"
                "\n"
                "[DHCP]\n"
                "UseMTU=yes\n"
                "RouteMetric=200\n"
                "ClientIdentifier=mac\n";

/*
 * [DHCP] is networkd's legacy spelling: it applies only while no [DHCPv4]
 * value has been seen, so [DHCPv4] wins in either order. [IPv6AcceptRA]
 * RouteMetric= is a different route and never sets it.
 */
static void test_route_metric_dhcp_legacy_section(void) {
        static const struct {
                const char *body;
                bool set;
                uint32_t want;
        } cases[] = {
                {                           "[DHCP]\nRouteMetric=200\n",  true, 200 },
                { "[DHCP]\nRouteMetric=200\n[DHCPv4]\nRouteMetric=10\n",  true,  10 },
                { "[DHCPv4]\nRouteMetric=10\n[DHCP]\nRouteMetric=200\n",  true,  10 },
                {  "[DHCP]\nRouteMetric=200\n[DHCP]\nRouteMetric=300\n",  true, 300 },
                {                     "[IPv6AcceptRA]\nRouteMetric=5\n", false,   0 },
        };
        char *dir = test_tmpdir_new();
        Network *nw;
        size_t i;

        ASSERT_TRUE(dir != NULL);
        for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
                nw = parse_body(dir, cases[i].body);
                ASSERT_EQ_INT(nw->dhcp_route_metric_set, cases[i].set);
                if (cases[i].set)
                        ASSERT_EQ_INT(nw->dhcp_route_metric, cases[i].want);
                network_free(nw);
        }

        nw = parse_body(dir, legacy_dhcp_wlan_fixture);
        ASSERT_TRUE(network_matches(nw, "wlan0"));
        ASSERT_TRUE(network_dhcp4_enabled(nw));
        ASSERT_TRUE(nw->dhcp_route_metric_set);
        ASSERT_EQ_INT(nw->dhcp_route_metric, 200);
        network_free(nw);

        test_rm_rf(dir);
        free(dir);
}

/*
 * The full search-path contract in one test: three directories, a basename
 * shadowed by the highest-priority one (its DHCP=yes wins over the other
 * two's DHCP=no, and those two files' bodies are never even consulted), and
 * a distinct basename that only the lowest-priority directory has, proving
 * the union collection reaches every directory and the ordering is the
 * lexicographic basename sort, not directory-scan order.
 */
static void test_search_path_shadowing_and_order(void) {
        char *etc_dir, *run_dir, *usr_dir;
        char **path = NULL;
        Netd n;
        Network *found;
        int loaded;

        etc_dir = test_tmpdir_new();
        run_dir = test_tmpdir_new();
        usr_dir = test_tmpdir_new();
        ASSERT_TRUE(etc_dir && run_dir && usr_dir);

        ASSERT_EQ_INT(test_write_file(etc_dir, "10-usb0.network", "[Match]\nName=usb0\n[Network]\nDHCP=yes\n"),
                      0);
        ASSERT_EQ_INT(test_write_file(run_dir, "10-usb0.network", "[Match]\nName=usb0\n[Network]\nDHCP=no\n"),
                      0);
        ASSERT_EQ_INT(test_write_file(usr_dir, "10-usb0.network", "[Match]\nName=usb0\n[Network]\nDHCP=no\n"),
                      0);
        ASSERT_EQ_INT(test_write_file(usr_dir, "05-eth0.network", "[Match]\nName=eth0\n"), 0);

        ASSERT_EQ_INT(pico_strv_extend(&path, etc_dir), 0);
        ASSERT_EQ_INT(pico_strv_extend(&path, run_dir), 0);
        ASSERT_EQ_INT(pico_strv_extend(&path, usr_dir), 0);

        memset(&n, 0, sizeof(n));
        n.network_path = path;

        loaded = network_load_all(&n);
        ASSERT_EQ_INT(loaded, 2);
        ASSERT_EQ_INT(n.n_networks, 2);

        ASSERT_STREQ(n.networks[0]->basename, "05-eth0.network");
        ASSERT_STREQ(n.networks[1]->basename, "10-usb0.network");

        found = network_find(&n, "usb0");
        ASSERT_TRUE(found != NULL);
        ASSERT_TRUE(network_dhcp4_enabled(found)); /* etc/'s DHCP=yes, not run/'s or usr/'s no */

        found = network_find(&n, "eth0");
        ASSERT_TRUE(found != NULL);
        ASSERT_STREQ(found->basename, "05-eth0.network");

        ASSERT_TRUE(network_find(&n, "wlan0") == NULL);

        network_free_all(&n);
        pico_strv_free(n.network_path);
        test_rm_rf(etc_dir);
        test_rm_rf(run_dir);
        test_rm_rf(usr_dir);
        free(etc_dir);
        free(run_dir);
        free(usr_dir);
}

/* A missing search-path directory (e.g. no /run/systemd/network on a fresh
 * image) is normal, not an error. */
static void test_missing_search_dir_is_not_an_error(void) {
        char *etc_dir, *missing_dir;
        char **path = NULL;
        Netd n;
        int loaded;

        etc_dir = test_tmpdir_new();
        ASSERT_TRUE(etc_dir != NULL);
        missing_dir = join_path(etc_dir, "does-not-exist");

        ASSERT_EQ_INT(test_write_file(etc_dir, "usb0.network", usb0_network_fixture), 0);

        ASSERT_EQ_INT(pico_strv_extend(&path, etc_dir), 0);
        ASSERT_EQ_INT(pico_strv_extend(&path, missing_dir), 0);

        memset(&n, 0, sizeof(n));
        n.network_path = path;

        loaded = network_load_all(&n);
        ASSERT_EQ_INT(loaded, 1);
        ASSERT_EQ_INT(n.n_networks, 1);

        network_free_all(&n);
        pico_strv_free(n.network_path);
        test_rm_rf(etc_dir);
        free(etc_dir);
        free(missing_dir);
}

/*
 * Regression for a stack-overflow-class bug: a VLA sized by an unbounded,
 * attacker-controlled line length, originally reproduced with a 30MB
 * Requires= line in a unit file and fixed by switching to a heap buffer
 * (unit-parse.c's config_parse_unit_deps()). conf-scan.c's getline()/
 * realloc()-based line handling never used a VLA either, and neither does
 * this file's config_parse_match_name(); both are exercised here by a 30MB
 * single-token Name= line.
 */
static void test_huge_line_does_not_crash(void) {
        char *dir;
        char path[PATH_MAX];
        FILE *f;
        char chunk[65536];
        size_t huge_len = 30 * 1024 * 1024;
        size_t remaining;
        Network *nw = NULL;

        dir = test_tmpdir_new();
        ASSERT_TRUE(dir != NULL);
        snprintf(path, sizeof(path), "%s/huge.network", dir);

        f = fopen(path, "we");
        ASSERT_TRUE(f != NULL);
        ASSERT_TRUE(fputs("[Match]\nName=", f) >= 0);

        memset(chunk, 'a', sizeof(chunk));
        remaining = huge_len;
        while (remaining > 0) {
                size_t n = remaining < sizeof(chunk) ? remaining : sizeof(chunk);
                ASSERT_TRUE(fwrite(chunk, 1, n, f) == n);
                remaining -= n;
        }
        ASSERT_TRUE(fputs("\n", f) >= 0);
        ASSERT_TRUE(fclose(f) == 0);

        ASSERT_EQ_INT(network_parse_file(path, &nw), 0);
        ASSERT_TRUE(nw != NULL);
        ASSERT_TRUE(nw->match_name != NULL);
        ASSERT_EQ_INT(strlen(nw->match_name[0]), huge_len);

        network_free(nw);
        test_rm_rf(dir);
        free(dir);
}

/* --- [Address] and Address= --- */

/* Warnings go to fd 2 (util.c); capture it to a file so a test can check what
 * a parse said, then restore it. */
typedef struct Capture {
        int saved;
        char path[PATH_MAX];
} Capture;

static void capture_begin(Capture *c, const char *dir) {
        int fd;

        snprintf(c->path, sizeof(c->path), "%s/stderr.log", dir);
        fflush(stderr);
        c->saved = dup(2);
        ASSERT_TRUE(c->saved >= 0);
        fd = open(c->path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        ASSERT_TRUE(fd >= 0);
        ASSERT_TRUE(dup2(fd, 2) == 2);
        close(fd);
}

/* Restores fd 2 and returns the number of lines containing `needle`. */
static int capture_end(Capture *c, const char *needle) {
        char line[1024];
        int hits = 0;
        FILE *f;

        fflush(stderr);
        ASSERT_TRUE(dup2(c->saved, 2) == 2);
        close(c->saved);

        f = fopen(c->path, "re");
        ASSERT_TRUE(f != NULL);
        while (fgets(line, sizeof(line), f))
                if (strstr(line, needle))
                        hits++;
        fclose(f);
        return hits;
}

static const char *addr_str(const NetworkAddress *a, char buf[INET6_ADDRSTRLEN]) {
        return netd_addr_to_string(a->family, &a->address, buf);
}

/* Sections and [Network] lines interleave in file order, both families, and
 * every key lands on its own entry. */
static void test_address_sections(void) {
        char *dir = test_tmpdir_new();
        char buf[INET6_ADDRSTRLEN];
        Network *nw;
        const NetworkAddress *a;

        ASSERT_TRUE(dir != NULL);
        nw = parse_body(dir,
                        "[Match]\n"
                        "Name=net0\n"
                        "[Network]\n"
                        "Address=10.0.0.1/24\n"
                        "[Address]\n"
                        "Address=192.168.1.2/24\n"
                        "RouteMetric=50\n"
                        "Label=net0:lab\n"
                        "PreferredLifetime=0\n"
                        "Scope=link\n"
                        "AddPrefixRoute=no\n"
                        "[Address]\n"
                        "Address=fd00::2/64\n"
                        "DuplicateAddressDetection=none\n"
                        "[Network]\n"
                        "Address=10.0.0.9/16\n");

        ASSERT_EQ_INT(nw->n_addresses, 4);

        a = &nw->addresses[0];
        ASSERT_EQ_INT(a->family, AF_INET);
        ASSERT_STREQ(addr_str(a, buf), "10.0.0.1");
        ASSERT_EQ_INT(a->prefixlen, 24);
        ASSERT_EQ_INT(a->line, 4);
        ASSERT_EQ_INT(a->route_metric, 0);
        ASSERT_EQ_INT(a->scope, 0);
        ASSERT_TRUE(!a->deprecated);
        ASSERT_TRUE(!a->no_prefix_route);
        ASSERT_STREQ(a->label, "");

        a = &nw->addresses[1];
        ASSERT_STREQ(addr_str(a, buf), "192.168.1.2");
        ASSERT_EQ_INT(a->prefixlen, 24);
        ASSERT_EQ_INT(a->line, 5);
        ASSERT_EQ_INT(a->route_metric, 50);
        ASSERT_STREQ(a->label, "net0:lab");
        ASSERT_TRUE(a->deprecated);
        ASSERT_EQ_INT(a->scope, 253);
        ASSERT_TRUE(a->scope_set);
        ASSERT_TRUE(a->no_prefix_route);

        a = &nw->addresses[2];
        ASSERT_EQ_INT(a->family, AF_INET6);
        ASSERT_STREQ(addr_str(a, buf), "fd00::2");
        ASSERT_EQ_INT(a->prefixlen, 64);
        ASSERT_TRUE(a->dad_set);
        ASSERT_TRUE(!a->dad);

        a = &nw->addresses[3];
        ASSERT_STREQ(addr_str(a, buf), "10.0.0.9");
        ASSERT_EQ_INT(a->prefixlen, 16);
        ASSERT_EQ_INT(a->line, 16);

        ASSERT_TRUE(network_first_address_v4(nw) == &nw->addresses[0]);

        network_free(nw);
        test_rm_rf(dir);
        free(dir);
}

static void test_address_scope_and_dad_defaults(void) {
        char *dir = test_tmpdir_new();
        Network *nw;

        ASSERT_TRUE(dir != NULL);
        nw = parse_body(dir,
                        "[Match]\n"
                        "Name=net0\n"
                        "[Network]\n"
                        "Address=10.1.1.1/24\n"
                        "Address=169.254.3.4/16\n"
                        "Address=127.0.0.2/8\n"
                        "Address=fe80::5/64\n"
                        "Address=::1/128\n"
                        "Address=fd00::7/64\n"
                        "[Address]\n"
                        "Address=fd00::8/64\n"
                        "Scope=0\n"
                        "[Address]\n"
                        "Address=fd00::9/64\n"
                        "DuplicateAddressDetection=ipv4\n"
                        "[Address]\n"
                        "Address=fd00::a/64\n"
                        "DuplicateAddressDetection=both\n");

        ASSERT_EQ_INT(nw->n_addresses, 9);
        ASSERT_EQ_INT(nw->addresses[0].scope, 0);
        ASSERT_EQ_INT(nw->addresses[1].scope, 253);
        ASSERT_EQ_INT(nw->addresses[2].scope, 254);
        ASSERT_EQ_INT(nw->addresses[3].scope, 253);
        ASSERT_EQ_INT(nw->addresses[4].scope, 254);
        ASSERT_EQ_INT(nw->addresses[5].scope, 0);
        ASSERT_TRUE(nw->addresses[5].dad);
        ASSERT_TRUE(!nw->addresses[5].dad_set);

        /* an explicit scope beats the address-derived one */
        ASSERT_EQ_INT(nw->addresses[6].scope, 0);
        ASSERT_TRUE(nw->addresses[6].scope_set);

        ASSERT_TRUE(!nw->addresses[7].dad);
        ASSERT_TRUE(nw->addresses[8].dad);

        network_free(nw);
        test_rm_rf(dir);
        free(dir);
}

/* What networkd drops is dropped here, each with a warning naming its line. */
static void test_address_entries_dropped(void) {
        char *dir = test_tmpdir_new();
        char buf[INET6_ADDRSTRLEN];
        Capture cap;
        Network *nw;
        int hits;

        ASSERT_TRUE(dir != NULL);
        capture_begin(&cap, dir);
        nw = parse_body(dir,
                        "[Match]\n"
                        "Name=net0\n"
                        "[Address]\n"
                        "RouteMetric=5\n"
                        "[Address]\n"
                        "Address=10.0.0.1/24\n"
                        "Peer=fd00::1\n"
                        "[Address]\n"
                        "Address=0.0.0.0/8\n"
                        "[Address]\n"
                        "Address=::/64\n"
                        "[Address]\n"
                        "Address=10.0.0.5\n"
                        "[Address]\n"
                        "Address=not-an-address/24\n"
                        "[Address]\n"
                        "Address=fd00::5/64\n"
                        "Label=lab0\n"
                        "[Address]\n"
                        "Address=10.0.0.7/24\n"
                        "Peer=10.0.0.6/32\n");
        hits = capture_end(&cap, "without Address=");
        ASSERT_EQ_INT(hits, 3);

        ASSERT_EQ_INT(nw->n_addresses, 2);
        ASSERT_STREQ(addr_str(&nw->addresses[0], buf), "fd00::5");
        ASSERT_STREQ(nw->addresses[0].label, "");
        ASSERT_STREQ(addr_str(&nw->addresses[1], buf), "10.0.0.7");
        ASSERT_TRUE(nw->addresses[1].peer_set);
        ASSERT_EQ_INT(nw->addresses[1].peer.bytes[3], 6);

        network_free(nw);
        test_rm_rf(dir);
        free(dir);
}

static void test_address_duplicates_later_wins(void) {
        char *dir = test_tmpdir_new();
        char buf[INET6_ADDRSTRLEN];
        Capture cap;
        Network *nw;

        ASSERT_TRUE(dir != NULL);
        capture_begin(&cap, dir);
        nw = parse_body(dir,
                        "[Match]\n"
                        "Name=net0\n"
                        "[Network]\n"
                        "Address=10.0.0.1/24\n"
                        "Address=10.0.0.2/24\n"
                        "Address=fd00::1/64\n"
                        "[Address]\n"
                        "Address=10.0.0.1/24\n"
                        "RouteMetric=7\n"
                        "[Address]\n"
                        "Address=10.0.0.2/16\n"
                        "[Address]\n"
                        "Address=fd00::1/80\n");
        ASSERT_EQ_INT(capture_end(&cap, "using the later one"), 2);

        /* the earlier duplicate goes; the survivors keep file order */
        ASSERT_EQ_INT(nw->n_addresses, 4);
        ASSERT_STREQ(addr_str(&nw->addresses[0], buf), "10.0.0.2");
        ASSERT_EQ_INT(nw->addresses[0].prefixlen, 24);
        ASSERT_STREQ(addr_str(&nw->addresses[1], buf), "10.0.0.1");
        ASSERT_EQ_INT(nw->addresses[1].route_metric, 7);
        ASSERT_EQ_INT(nw->addresses[1].line, 7);
        ASSERT_STREQ(addr_str(&nw->addresses[2], buf), "10.0.0.2");
        ASSERT_EQ_INT(nw->addresses[2].prefixlen, 16);
        ASSERT_STREQ(addr_str(&nw->addresses[3], buf), "fd00::1");
        ASSERT_EQ_INT(nw->addresses[3].prefixlen, 80);

        network_free(nw);
        test_rm_rf(dir);
        free(dir);
}

static void test_address_empty_assignment_clears(void) {
        char *dir = test_tmpdir_new();
        char buf[INET6_ADDRSTRLEN];
        Network *nw;

        ASSERT_TRUE(dir != NULL);
        nw = parse_body(dir,
                        "[Match]\n"
                        "Name=net0\n"
                        "[Network]\n"
                        "Address=10.0.0.1/24\n"
                        "[Address]\n"
                        "Address=10.0.0.2/24\n"
                        "[Network]\n"
                        "Address=\n"
                        "Address=10.0.0.3/24\n"
                        "[Address]\n"
                        "Address=10.0.0.4/24\n"
                        "Peer=10.0.0.5\n"
                        "Address=\n"
                        "[Address]\n"
                        "Address=10.0.0.6/24\n"
                        "Address=10.0.0.7/24\n");

        /* the section whose Address= was emptied has none left and is dropped;
         * Address= twice in one section keeps the second */
        ASSERT_EQ_INT(nw->n_addresses, 2);
        ASSERT_STREQ(addr_str(&nw->addresses[0], buf), "10.0.0.3");
        ASSERT_STREQ(addr_str(&nw->addresses[1], buf), "10.0.0.7");
        ASSERT_TRUE(!nw->addresses[1].peer_set);

        network_free(nw);
        test_rm_rf(dir);
        free(dir);
}

static void test_address_value_errors_keep_earlier_value(void) {
        char *dir = test_tmpdir_new();
        Network *nw;
        const NetworkAddress *a;

        ASSERT_TRUE(dir != NULL);
        nw = parse_body(dir,
                        "[Match]\n"
                        "Name=net0\n"
                        "[Address]\n"
                        "Address=10.0.0.1/24\n"
                        "RouteMetric=10\n"
                        "RouteMetric=abc\n"
                        "PreferredLifetime=0\n"
                        "PreferredLifetime=5\n"
                        "Scope=host\n"
                        "Scope=bogus\n"
                        "Scope=256\n"
                        "Label=abcdefghijklmnop\n"
                        "Label=ok0\n"
                        "AddPrefixRoute=maybe\n"
                        "Peer=banana\n"
                        "Broadcast=10.0.0.255\n"
                        "HomeAddress=yes\n"
                        "ManageTemporaryAddress=yes\n"
                        "[Address]\n"
                        "Address=10.0.1.1/24\n"
                        "Scope=7\n"
                        "PreferredLifetime=forever\n"
                        "RouteMetric=\n"
                        "DuplicateAddressDetection=yes\n");

        ASSERT_EQ_INT(nw->n_addresses, 2);
        a = &nw->addresses[0];
        ASSERT_EQ_INT(a->route_metric, 10);
        ASSERT_TRUE(a->deprecated);
        ASSERT_EQ_INT(a->scope, 254);
        ASSERT_STREQ(a->label, "ok0");
        ASSERT_TRUE(!a->no_prefix_route);
        ASSERT_TRUE(!a->peer_set);

        a = &nw->addresses[1];
        ASSERT_EQ_INT(a->scope, 7);
        ASSERT_TRUE(!a->deprecated);
        ASSERT_EQ_INT(a->route_metric, 0);
        /* networkd's historical meaning: yes turns detection off */
        ASSERT_TRUE(a->dad_set);
        ASSERT_TRUE(!a->dad);

        network_free(nw);
        test_rm_rf(dir);
        free(dir);
}

/* Over the cap one warning is logged for the file; the entries up to it stay,
 * and the keys of a section past it are skipped without effect. */
static void test_address_cap(void) {
        char *dir = test_tmpdir_new();
        char body[4096], buf[INET6_ADDRSTRLEN];
        size_t off;
        Capture cap;
        Network *nw;

        ASSERT_TRUE(dir != NULL);
        off = (size_t) snprintf(body, sizeof(body), "[Match]\nName=net0\n[Network]\n");
        for (int i = 0; i < 12; i++)
                off += (size_t) snprintf(body + off, sizeof(body) - off, "Address=10.0.%d.1/24\n", i);
        for (int i = 12; i < 24; i++)
                off += (size_t) snprintf(
                                body + off,
                                sizeof(body) - off,
                                "[Address]\nAddress=10.0.%d.1/24\nRouteMetric=9\n",
                                i);

        capture_begin(&cap, dir);
        nw = parse_body(dir, body);
        ASSERT_EQ_INT(capture_end(&cap, "more than 16 addresses"), 1);

        ASSERT_EQ_INT(nw->n_addresses, NETWORK_ADDRESS_MAX);
        ASSERT_STREQ(addr_str(&nw->addresses[0], buf), "10.0.0.1");
        ASSERT_STREQ(addr_str(&nw->addresses[15], buf), "10.0.15.1");
        ASSERT_EQ_INT(nw->addresses[11].route_metric, 0);
        ASSERT_EQ_INT(nw->addresses[12].route_metric, 9);

        network_free(nw);
        test_rm_rf(dir);
        free(dir);
}

/* --- [Route] --- */

static const char *route_str(int family, const NetdInAddr *a, char buf[INET6_ADDRSTRLEN]) {
        return netd_addr_to_string(family, a, buf);
}

/* Every key lands on its own section, in file order, both families. */
static void test_route_sections(void) {
        char *dir = test_tmpdir_new();
        char buf[INET6_ADDRSTRLEN];
        Capture cap;
        Network *nw;
        const NetworkRoute *r;

        ASSERT_TRUE(dir != NULL);
        capture_begin(&cap, dir);
        nw = parse_body(dir,
                        "[Match]\n"
                        "Name=net0\n"
                        "[Network]\n"
                        "Address=10.0.0.2/24\n"
                        "[Route]\n"
                        "Destination=10.1.0.0/16\n"
                        "Gateway=10.0.0.1\n"
                        "Metric=50\n"
                        "PreferredSource=10.0.0.2\n"
                        "[Route]\n"
                        "Destination=fd01::/64\n"
                        "Gateway=fe80::1\n"
                        "[Route]\n"
                        "Gateway=10.0.0.254\n"
                        "Metric=200\n"
                        "GatewayOnLink=yes\n"
                        "[Route]\n"
                        "Destination=10.5.0.7\n"
                        "Scope=site\n");
        ASSERT_EQ_INT(capture_end(&cap, "ignoring"), 0);
        ASSERT_EQ_INT(nw->n_routes, 4);

        r = &nw->routes[0];
        ASSERT_EQ_INT(r->family, AF_INET);
        ASSERT_STREQ(route_str(r->family, &r->dst, buf), "10.1.0.0");
        ASSERT_EQ_INT(r->dst_len, 16);
        ASSERT_STREQ(route_str(r->family, &r->gw, buf), "10.0.0.1");
        ASSERT_EQ_INT(r->metric, 50);
        ASSERT_STREQ(route_str(r->family, &r->prefsrc, buf), "10.0.0.2");
        ASSERT_EQ_INT(r->prefsrc_family, AF_INET);
        ASSERT_EQ_INT(r->scope, RT_SCOPE_UNIVERSE);
        ASSERT_TRUE(!r->onlink);
        ASSERT_EQ_INT(r->line, 5);

        r = &nw->routes[1];
        ASSERT_EQ_INT(r->family, AF_INET6);
        ASSERT_STREQ(route_str(r->family, &r->dst, buf), "fd01::");
        ASSERT_EQ_INT(r->dst_len, 64);
        ASSERT_STREQ(route_str(r->family, &r->gw, buf), "fe80::1");
        ASSERT_EQ_INT(r->metric, 1024);
        ASSERT_EQ_INT(r->prefsrc_family, 0);

        /* a Gateway= alone is a default route */
        r = &nw->routes[2];
        ASSERT_EQ_INT(r->family, AF_INET);
        ASSERT_EQ_INT(r->dst_family, 0);
        ASSERT_EQ_INT(r->dst_len, 0);
        ASSERT_STREQ(route_str(r->family, &r->gw, buf), "10.0.0.254");
        ASSERT_EQ_INT(r->metric, 200);
        ASSERT_TRUE(r->onlink);

        /* a bare address is a host route; no gateway makes the scope link unless Scope= says */
        r = &nw->routes[3];
        ASSERT_EQ_INT(r->dst_len, 32);
        ASSERT_EQ_INT(r->gw_family, 0);
        ASSERT_EQ_INT(r->scope, 200);

        network_free(nw);
        test_rm_rf(dir);
        free(dir);
}

static void test_route_defaults_and_masking(void) {
        char *dir = test_tmpdir_new();
        char buf[INET6_ADDRSTRLEN];
        Capture cap;
        Network *nw;

        ASSERT_TRUE(dir != NULL);
        capture_begin(&cap, dir);
        nw = parse_body(dir,
                        "[Match]\n"
                        "Name=net0\n"
                        "[Network]\n"
                        "Address=10.0.0.2/24\n"
                        "[Route]\n"
                        "Destination=10.1.2.3/16\n"
                        "[Route]\n"
                        "Destination=fd00:1:2:3::5/64\n"
                        "Scope=global\n"
                        "[Route]\n"
                        "Destination=fd00:2::/64\n"
                        "Metric=7\n"
                        "Scope=host\n"
                        "[Route]\n"
                        "Destination=10.2.0.0/16\n"
                        "Gateway=10.0.0.1\n"
                        "Scope=link\n");
        /* Scope=global on IPv6 is the default and says nothing; host is ignored with a warning */
        ASSERT_EQ_INT(capture_end(&cap, "Scope= is specified for an IPv6 route"), 1);
        ASSERT_EQ_INT(nw->n_routes, 4);

        /* masked to the prefix; no Gateway= means the connected scope */
        ASSERT_STREQ(route_str(AF_INET, &nw->routes[0].dst, buf), "10.1.0.0");
        ASSERT_EQ_INT(nw->routes[0].scope, RT_SCOPE_LINK);
        ASSERT_EQ_INT(nw->routes[0].metric, 0);

        /* IPv6: masked, universe scope, the kernel's metric 1024 for 0 */
        ASSERT_STREQ(route_str(AF_INET6, &nw->routes[1].dst, buf), "fd00:1:2:3::");
        ASSERT_EQ_INT(nw->routes[1].scope, RT_SCOPE_UNIVERSE);
        ASSERT_EQ_INT(nw->routes[1].metric, 1024);
        ASSERT_EQ_INT(nw->routes[2].scope, RT_SCOPE_UNIVERSE);
        ASSERT_EQ_INT(nw->routes[2].metric, 7);

        /* an explicit Scope= on IPv4 wins over the default */
        ASSERT_EQ_INT(nw->routes[3].scope, RT_SCOPE_LINK);

        network_free(nw);
        test_rm_rf(dir);
        free(dir);
}

/* A key that changes what the route is drops the whole section; the main
 * table and the unicast type are what every route has and are accepted. */
static void test_route_unsupported_keys_drop_the_section(void) {
        static const struct {
                const char *key;
                bool kept;
        } cases[] = {
                {                   "Table=main",  true },
                {                    "Table=254",  true },
                {                    "Table=100", false },
                {                    "Table=vrf", false },
                {                 "Type=unicast",  true },
                {               "Type=blackhole", false },
                {                   "Type=local", false },
                {           "Source=10.9.0.0/24", false },
                { "MultiPathRoute=10.0.0.1@eth0", false },
                {                    "NextHop=3", false },
                {               "Gateway=_dhcp4", false },
                {              "Gateway=_ipv6ra", false },
                {                "Gateway=_dhcp", false },
                {                       "Table=",  true },
        };
        char *dir = test_tmpdir_new();

        ASSERT_TRUE(dir != NULL);
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
                char body[256];
                Capture cap;
                Network *nw;
                int hits;

                snprintf(body,
                         sizeof(body),
                         "[Match]\nName=net0\n[Network]\nAddress=10.0.0.2/24\n[Route]\nDestination=10.7.0.0/16\n%s\n",
                         cases[i].key);
                capture_begin(&cap, dir);
                nw = parse_body(dir, body);
                hits = capture_end(&cap, "ignoring the [Route] section");

                if (cases[i].kept != (nw->n_routes == 1))
                        fprintf(stderr, "[Route] %s: n_routes=%zu\n", cases[i].key, nw->n_routes);
                ASSERT_TRUE(cases[i].kept == (nw->n_routes == 1));
                ASSERT_EQ_INT(hits, cases[i].kept ? 0 : 1);
                network_free(nw);
        }

        test_rm_rf(dir);
        free(dir);
}

/* A section that names no family has nothing to install: the Metric= of a
 * console image's [Route] must stay a warned no-op. A mixed family goes too. */
static void test_route_sections_dropped(void) {
        char *dir = test_tmpdir_new();
        Capture cap;
        Network *nw;

        ASSERT_TRUE(dir != NULL);
        capture_begin(&cap, dir);
        nw = parse_body(dir,
                        "[Match]\n"
                        "Name=net0\n"
                        "[Network]\n"
                        "Address=10.0.0.2/24\n"
                        "[Route]\n"
                        "Metric=10\n"
                        "[Route]\n"
                        "Scope=link\n"
                        "[Route]\n"
                        "Destination=10.1.0.0/16\n"
                        "Gateway=fe80::1\n"
                        "[Route]\n"
                        "Gateway=10.0.0.1\n"
                        "PreferredSource=fd00::1\n"
                        "[Route]\n"
                        "Destination=10.3.0.0/16\n"
                        "Gateway=10.0.0.1\n");
        ASSERT_EQ_INT(capture_end(&cap, "section without Gateway=, Destination="), 2);
        ASSERT_EQ_INT(nw->n_routes, 1);
        ASSERT_EQ_INT(nw->routes[0].line, 15);
        network_free(nw);

        /* the same file read again says the same about the mixed families */
        capture_begin(&cap, dir);
        nw = parse_body(dir,
                        "[Match]\n"
                        "Name=net0\n"
                        "[Route]\n"
                        "Destination=10.1.0.0/16\n"
                        "Gateway=fe80::1\n");
        ASSERT_EQ_INT(capture_end(&cap, "not all IPv4 or all IPv6"), 1);
        ASSERT_EQ_INT(nw->n_routes, 0);
        network_free(nw);

        test_rm_rf(dir);
        free(dir);
}

/* A Gateway= with no static address in the file cannot be reached through a
 * connected route, so networkd puts it on-link and says so. */
static void test_route_implicit_onlink(void) {
        static const struct {
                const char *network;
                const char *route;
                bool onlink;
                int warnings;
        } cases[] = {
                {            "[Network]\nDHCP=yes\n","[Route]\nDestination=10.1.0.0/16\nGateway=10.0.0.1\n",  true,1                                                                                                                    },
                {            "[Network]\nDHCP=yes\n",
                 "[Route]\nDestination=10.1.0.0/16\nGateway=10.0.0.1\nGatewayOnLink=no\n", false,
                 0                                                                                                    },
                { "[Network]\nAddress=10.0.0.2/24\n",
                 "[Route]\nDestination=10.1.0.0/16\nGateway=10.0.0.1\n", false,
                 0                                                                                                    },
                { "[Network]\nAddress=10.0.0.2/24\n",
                 "[Route]\nDestination=10.1.0.0/16\nGateway=10.0.0.1\nGatewayOnLink=yes\n",  true,
                 0                                                                                                    },
                {            "[Network]\nDHCP=yes\n",                   "[Route]\nDestination=10.1.0.0/16\n", false, 0 },
                {            "[Network]\nDHCP=yes\n",    "[Route]\nDestination=fd01::/64\nGateway=fe80::1\n",  true, 1 },
        };
        char *dir = test_tmpdir_new();

        ASSERT_TRUE(dir != NULL);
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
                char body[512];
                Capture cap;
                Network *nw;

                snprintf(body, sizeof(body), "[Match]\nName=net0\n%s%s", cases[i].network, cases[i].route);
                capture_begin(&cap, dir);
                nw = parse_body(dir, body);
                ASSERT_EQ_INT(capture_end(&cap, "enabling GatewayOnLink="), cases[i].warnings);
                ASSERT_EQ_INT(nw->n_routes, 1);
                ASSERT_TRUE(nw->routes[0].onlink == cases[i].onlink);
                network_free(nw);
        }

        test_rm_rf(dir);
        free(dir);
}

/* The later of two sections for one route wins; a different metric is a
 * different route. */
static void test_route_duplicates_later_wins(void) {
        char *dir = test_tmpdir_new();
        Capture cap;
        Network *nw;

        ASSERT_TRUE(dir != NULL);
        capture_begin(&cap, dir);
        nw = parse_body(dir,
                        "[Match]\n"
                        "Name=net0\n"
                        "[Network]\n"
                        "Address=10.0.0.2/24\n"
                        "[Route]\n"
                        "Destination=10.1.0.0/16\n"
                        "Gateway=10.0.0.1\n"
                        "[Route]\n"
                        "Destination=10.1.0.0/16\n"
                        "Gateway=10.0.0.1\n"
                        "Metric=5\n"
                        "[Route]\n"
                        "Destination=10.1.5.5/16\n"
                        "Gateway=10.0.0.1\n");
        ASSERT_EQ_INT(capture_end(&cap, "the same route is set at line 12"), 1);
        ASSERT_EQ_INT(nw->n_routes, 2);
        ASSERT_EQ_INT(nw->routes[0].metric, 5);
        ASSERT_EQ_INT(nw->routes[0].line, 8);
        ASSERT_EQ_INT(nw->routes[1].metric, 0);
        ASSERT_EQ_INT(nw->routes[1].line, 12);

        network_free(nw);
        test_rm_rf(dir);
        free(dir);
}

/* Values that fail to parse keep the earlier one; an empty Gateway= or
 * PreferredSource= unsets it; the tuning keys are read and dropped. */
static void test_route_value_errors(void) {
        char *dir = test_tmpdir_new();
        Capture cap;
        Network *nw;

        ASSERT_TRUE(dir != NULL);
        capture_begin(&cap, dir);
        nw = parse_body(dir,
                        "[Match]\n"
                        "Name=net0\n"
                        "[Network]\n"
                        "Address=10.0.0.2/24\n"
                        "[Route]\n"
                        "Destination=10.1.0.0/16\n"
                        "Destination=10.1.0.0/40\n"
                        "Destination=\n"
                        "Gateway=10.0.0.1\n"
                        "Gateway=0.0.0.0\n"
                        "Gateway=host.example\n"
                        "Metric=10\n"
                        "Metric=abc\n"
                        "Metric=\n"
                        "Metric=0x10\n"
                        "Scope=never\n"
                        "GatewayOnLink=maybe\n"
                        "PreferredSource=10.0.0.2\n"
                        "PreferredSource=nonsense\n"
                        "MTUBytes=1400\n"
                        "Protocol=boot\n"
                        "IPv6Preference=high\n"
                        "InitialCongestionWindow=20\n"
                        "[Route]\n"
                        "Destination=10.2.0.0/16\n"
                        "Gateway=10.0.0.1\n"
                        "Gateway=\n"
                        "PreferredSource=10.0.0.2\n"
                        "PreferredSource=no\n");
        ASSERT_EQ_INT(capture_end(&cap, "invalid"), 10);
        ASSERT_EQ_INT(nw->n_routes, 2);

        ASSERT_EQ_INT(nw->routes[0].dst_len, 16);
        ASSERT_EQ_INT(nw->routes[0].gw_family, AF_INET);
        ASSERT_EQ_INT(nw->routes[0].gw.bytes[3], 1);
        ASSERT_EQ_INT(nw->routes[0].metric, 10);
        ASSERT_EQ_INT(nw->routes[0].prefsrc.bytes[3], 2);
        ASSERT_TRUE(!nw->routes[0].onlink);

        ASSERT_EQ_INT(nw->routes[1].gw_family, 0);
        ASSERT_EQ_INT(nw->routes[1].prefsrc_family, 0);
        ASSERT_EQ_INT(nw->routes[1].scope, RT_SCOPE_LINK);

        network_free(nw);
        test_rm_rf(dir);
        free(dir);
}

/* [Network] Gateway= is not a [Route]: it keeps its own slot. */
static void test_route_leaves_network_gateway(void) {
        char *dir = test_tmpdir_new();
        Network *nw;

        ASSERT_TRUE(dir != NULL);
        nw = parse_body(dir,
                        "[Match]\n"
                        "Name=net0\n"
                        "[Network]\n"
                        "Address=10.0.0.2/24\n"
                        "Gateway=10.0.0.1\n"
                        "[Route]\n"
                        "Gateway=10.0.0.1\n");
        ASSERT_TRUE(nw->gateway_set);
        ASSERT_EQ_INT(nw->n_routes, 1);

        network_free(nw);
        test_rm_rf(dir);
        free(dir);
}

/* Over the cap one warning is logged for the file; the keys of a section past
 * it are skipped without effect. */
static void test_route_cap(void) {
        char *dir = test_tmpdir_new();
        char body[4096];
        size_t off;
        Capture cap;
        Network *nw;

        ASSERT_TRUE(dir != NULL);
        off = (size_t) snprintf(body, sizeof(body), "[Match]\nName=net0\n[Network]\nAddress=10.0.0.2/24\n");
        for (int i = 0; i < 24; i++)
                off += (size_t) snprintf(
                                body + off,
                                sizeof(body) - off,
                                "[Route]\nDestination=10.%d.0.0/16\nGateway=10.0.0.1\nMetric=%d\n",
                                i,
                                i + 1);

        capture_begin(&cap, dir);
        nw = parse_body(dir, body);
        ASSERT_EQ_INT(capture_end(&cap, "more than 16 routes"), 1);

        ASSERT_EQ_INT(nw->n_routes, NETWORK_ROUTE_MAX);
        ASSERT_EQ_INT(nw->routes[0].metric, 1);
        ASSERT_EQ_INT(nw->routes[15].metric, 16);

        network_free(nw);
        test_rm_rf(dir);
        free(dir);
}

/* DNS= and NTP= take both families in file order. */
static void test_dns_and_ntp_ipv6(void) {
        char *dir = test_tmpdir_new();
        char buf[INET6_ADDRSTRLEN];
        Capture c;
        Network *nw;

        ASSERT_TRUE(dir != NULL);
        capture_begin(&c, dir);
        nw = parse_body(dir,
                        "[Network]\nDNS=2001:db8::53 10.0.0.53\nDNS=fe80::1 ::\n"
                        "NTP=2001:db8::123 10.0.0.123\nNTP=fd00::7b fe80::1 fe80::2%eth1\n");
        ASSERT_EQ_INT(capture_end(&c, "NTP= value"), 0);

        ASSERT_EQ_INT(nw->n_dns, 3);
        ASSERT_EQ_INT(nw->dns[0].family, AF_INET6);
        ASSERT_STREQ(netd_addr_to_string(AF_INET6, &nw->dns[0].address, buf), "2001:db8::53");
        ASSERT_EQ_INT(nw->dns[1].family, AF_INET);
        ASSERT_STREQ(netd_addr_to_string(AF_INET, &nw->dns[1].address, buf), "10.0.0.53");
        ASSERT_EQ_INT(nw->dns[2].family, AF_INET6);
        ASSERT_STREQ(netd_addr_to_string(AF_INET6, &nw->dns[2].address, buf), "fe80::1");
        ASSERT_EQ_INT(nw->n_ntp, 5);
        ASSERT_EQ_INT(nw->ntp[0].family, AF_INET6);
        ASSERT_STREQ(netd_addr_to_string(AF_INET6, &nw->ntp[0].address, buf), "2001:db8::123");
        ASSERT_STREQ(nw->ntp[0].zone, "");
        ASSERT_EQ_INT(nw->ntp[1].family, AF_INET);
        ASSERT_EQ_INT(nw->ntp[1].address.in.s_addr, htonl(0x0a00007b));
        ASSERT_EQ_INT(nw->ntp[2].family, AF_INET6);
        ASSERT_STREQ(netd_addr_to_string(AF_INET6, &nw->ntp[2].address, buf), "fd00::7b");
        ASSERT_STREQ(netd_addr_to_string(AF_INET6, &nw->ntp[3].address, buf), "fe80::1");
        ASSERT_STREQ(nw->ntp[3].zone, "");
        ASSERT_STREQ(netd_addr_to_string(AF_INET6, &nw->ntp[4].address, buf), "fe80::2");
        ASSERT_STREQ(nw->ntp[4].zone, "eth1");
        network_free(nw);

        test_rm_rf(dir);
        free(dir);
}

/* What NTP= refuses, one warning per token, the rest of the line kept. */
static void test_ntp_ipv6_refused(void) {
        char *dir = test_tmpdir_new();
        char buf[INET6_ADDRSTRLEN];
        Capture c;
        Network *nw;

        ASSERT_TRUE(dir != NULL);

        capture_begin(&c, dir);
        nw = parse_body(dir, "[Network]\nNTP=:: ff02::101 ::ffff:10.0.0.1 2001:db8::7\n");
        ASSERT_EQ_INT(capture_end(&c, "cannot be a server address"), 3);
        ASSERT_EQ_INT(nw->n_ntp, 1);
        ASSERT_STREQ(netd_addr_to_string(AF_INET6, &nw->ntp[0].address, buf), "2001:db8::7");
        network_free(nw);

        capture_begin(&c, dir);
        nw = parse_body(dir, "[Network]\nNTP=2001:db8::1%eth0 fd00::1%eth0 fe80::6%eth0\n");
        ASSERT_EQ_INT(capture_end(&c, "takes an interface name only on a link-local address"), 2);
        ASSERT_EQ_INT(nw->n_ntp, 1);
        ASSERT_STREQ(netd_addr_to_string(AF_INET6, &nw->ntp[0].address, buf), "fe80::6");
        ASSERT_STREQ(nw->ntp[0].zone, "eth0");
        network_free(nw);

        capture_begin(&c, dir);
        nw = parse_body(dir,
                        "[Network]\nNTP=fe80::3% fe80::4%interfacename167 fe80::5%a/b fe80::7%interfacename1\n");
        ASSERT_EQ_INT(capture_end(&c, "has an invalid interface name"), 3);
        ASSERT_EQ_INT(nw->n_ntp, 1);
        ASSERT_STREQ(nw->ntp[0].zone, "interfacename1");
        ASSERT_EQ_INT(nw->ntp[0].zone_ifindex, 0);
        network_free(nw);

        /* A number is an interface index; 0 and one past INT_MAX are not. */
        capture_begin(&c, dir);
        nw = parse_body(dir, "[Network]\nNTP=fe80::8%0 fe80::9%2147483648 fe80::a%2147483647 fe80::b%7\n");
        ASSERT_EQ_INT(capture_end(&c, "has an invalid interface index"), 2);
        ASSERT_EQ_INT(nw->n_ntp, 2);
        ASSERT_EQ_INT(nw->ntp[0].zone_ifindex, 2147483647);
        ASSERT_STREQ(nw->ntp[1].zone, "7");
        ASSERT_EQ_INT(nw->ntp[1].zone_ifindex, 7);
        network_free(nw);

        capture_begin(&c, dir);
        nw = parse_body(dir, "[Network]\nNTP=ntp.example.org fe80::zz%eth0 10.0.0.1%eth0 10.0.0.2\n");
        ASSERT_EQ_INT(capture_end(&c, "is not an address literal"), 3);
        ASSERT_EQ_INT(nw->n_ntp, 1);
        ASSERT_EQ_INT(nw->ntp[0].family, AF_INET);
        network_free(nw);

        test_rm_rf(dir);
        free(dir);
}

/* [IPv6AcceptRA] keys and IPv6AcceptRA=, with networkd's spellings. */
static void test_ipv6_accept_ra_keys(void) {
        char *dir = test_tmpdir_new();
        Network *nw;

        ASSERT_TRUE(dir != NULL);

        nw = parse_body(dir,
                        "[Network]\nIPv6AcceptRA=no\n\n[IPv6AcceptRA]\nUseGateway=no\nUseOnLinkPrefix=no\n"
                        "UseAutonomousPrefix=no\nUseDNS=no\nUseDomains=yes\nUseMTU=no\n"
                        "RouteMetric=100:200:300\nUseHopLimit=no\nDHCPv6Client=no\n");
        ASSERT_EQ_INT(nw->ipv6_accept_ra, 0);
        ASSERT_TRUE(!nw->ra_use_gateway && !nw->ra_use_onlink_prefix && !nw->ra_use_autonomous_prefix);
        ASSERT_TRUE(!nw->ra_use_dns && nw->ra_use_domains && !nw->ra_use_mtu);
        ASSERT_EQ_INT(nw->ra_route_metric[0], 100);
        ASSERT_EQ_INT(nw->ra_route_metric[1], 200);
        ASSERT_EQ_INT(nw->ra_route_metric[2], 300);
        ASSERT_TRUE(nw->dhcp_use_dns); /* [DHCPv4] UseDNS= is its own key */
        network_free(nw);

        nw = parse_body(dir, "[Network]\nIPv6AcceptRA=yes\n[IPv6AcceptRA]\nUseDomains=route\n");
        ASSERT_EQ_INT(nw->ipv6_accept_ra, 1);
        ASSERT_TRUE(!nw->ra_use_domains);
        network_free(nw);

        nw = parse_body(dir, "[Network]\nIPv6AcceptRA=yes\nIPv6AcceptRA=\n");
        ASSERT_EQ_INT(nw->ipv6_accept_ra, -1);
        network_free(nw);

        test_rm_rf(dir);
        free(dir);
}

/* RouteMetric= is one number or three strictly increasing ones; anything
 * else keeps what was there. */
static void test_ipv6_accept_ra_route_metric(void) {
        static const struct {
                const char *value;
                uint32_t want[3];
        } cases[] = {
                {                      "10",                  { 10, 10, 10 } },
                {           "512:1024:2048",             { 512, 1024, 2048 } },
                {                   "3:2:1",                     { 7, 8, 9 } },
                {                   "1:1:2",                     { 7, 8, 9 } },
                {                     "1:2",                     { 7, 8, 9 } },
                {                 "1:2:3:4",                     { 7, 8, 9 } },
                {                    "1::3",                     { 7, 8, 9 } },
                {                 "010:2:3",                     { 7, 8, 9 } },
                { "0:4294967294:4294967295", { 0, 4294967294u, 4294967295u } },
                {          "1:2:4294967296",                     { 7, 8, 9 } },
                {                        "",                     { 7, 8, 9 } },
        };
        char *dir = test_tmpdir_new();
        char body[256];

        ASSERT_TRUE(dir != NULL);
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
                Network *nw;

                snprintf(body,
                         sizeof(body),
                         "[IPv6AcceptRA]\nRouteMetric=7:8:9\nRouteMetric=%s\n",
                         cases[i].value);
                nw = parse_body(dir, body);
                for (int k = 0; k < 3; k++)
                        ASSERT_EQ_INT(nw->ra_route_metric[k], cases[i].want[k]);
                ASSERT_TRUE(!nw->dhcp_route_metric_set);
                network_free(nw);
        }

        test_rm_rf(dir);
        free(dir);
}

static void test_ipv6_accept_ra_token(void) {
        static const struct {
                const char *body;
                NetworkRaToken want;
                const char *addr;
        } cases[] = {
                {                                   "[IPv6AcceptRA]\nToken=eui64\n",NETWORK_RA_TOKEN_EUI64,        NULL                                                                                    },
                {                            "[IPv6AcceptRA]\nToken=prefixstable\n", NETWORK_RA_TOKEN_PREFIXSTABLE,        NULL },
                {                        "[IPv6AcceptRA]\nToken=static:::1:2:3:4\n",       NETWORK_RA_TOKEN_STATIC, "::1:2:3:4" },
                {                "[IPv6AcceptRA]\nToken=static:2001:db8::1:2:3:4\n",       NETWORK_RA_TOKEN_STATIC, "::1:2:3:4" },
                {                                   "[Network]\nIPv6Token=::abcd\n",       NETWORK_RA_TOKEN_STATIC,    "::abcd" },
                {               "[IPv6AcceptRA]\nToken=eui64\nToken=prefixstable\n", NETWORK_RA_TOKEN_PREFIXSTABLE,        NULL },
                {                           "[IPv6AcceptRA]\nToken=eui64\nToken=\n",      NETWORK_RA_TOKEN_DEFAULT,        NULL },
                { "[IPv6AcceptRA]\nToken=eui64\nToken=prefixstable:2001:db8::/64\n",
                 NETWORK_RA_TOKEN_EUI64,        NULL                                                                           },
                {          "[IPv6AcceptRA]\nToken=eui64\nToken=static:2001:db8::\n",        NETWORK_RA_TOKEN_EUI64,        NULL },
                {                     "[IPv6AcceptRA]\nToken=eui64\nToken=random\n",        NETWORK_RA_TOKEN_EUI64,        NULL },
        };
        char *dir = test_tmpdir_new();
        char buf[INET6_ADDRSTRLEN];

        ASSERT_TRUE(dir != NULL);
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
                Network *nw = parse_body(dir, cases[i].body);

                ASSERT_EQ_INT(nw->ra_token, cases[i].want);
                if (cases[i].addr)
                        ASSERT_STREQ(inet_ntop(AF_INET6, &nw->ra_token_addr, buf, sizeof(buf)), cases[i].addr);
                network_free(nw);
        }

        test_rm_rf(dir);
        free(dir);
}

/* --- drop-ins: the .conf files of foo.network.d --- */

typedef struct DropinFixture {
        char *dir[3];  /* the search path: etc, run, usr */
        char *scratch; /* for captured warnings, outside the search path */
        Netd n;
} DropinFixture;

static void fixture_new(DropinFixture *f) {
        memset(f, 0, sizeof(*f));
        f->scratch = test_tmpdir_new();
        ASSERT_TRUE(f->scratch != NULL);

        for (int i = 0; i < 3; i++) {
                char *d = test_tmpdir_new();

                ASSERT_TRUE(d != NULL);
                f->dir[i] = d;
                ASSERT_EQ_INT(pico_strv_extend(&f->n.network_path, d), 0);
        }
}

static void fixture_free(DropinFixture *f) {
        network_free_all(&f->n);
        pico_strv_free(f->n.network_path);
        for (int i = 0; i < 3; i++) {
                test_rm_rf(f->dir[i]);
                free(f->dir[i]);
        }
        test_rm_rf(f->scratch);
        free(f->scratch);
}

enum { ETC, RUN, USR };

/* Write `dir`/`sub`/`name`, making `sub` first. */
static void put(const DropinFixture *f, int dir, const char *sub, const char *name, const char *content) {
        char *d;

        ASSERT_EQ_INT(test_mkdir(f->dir[dir], sub), 0);
        d = join_path(f->dir[dir], sub);
        ASSERT_EQ_INT(test_write_file(d, name, content), 0);
        free(d);
}

static void expect_dns(const Network *nw, size_t i, const char *want) {
        char buf[INET6_ADDRSTRLEN];

        ASSERT_TRUE(i < nw->n_dns);
        ASSERT_STREQ(netd_addr_to_string(nw->dns[i].family, &nw->dns[i].address, buf), want);
}

static void expect_dropin(const DropinFixture *f, const Network *nw, size_t i, int dir, const char *rel) {
        char *want = join_path(f->dir[dir], rel);

        ASSERT_TRUE(nw->dropins != NULL);
        ASSERT_TRUE(i < pico_strv_length(nw->dropins));
        ASSERT_STREQ(nw->dropins[i], want);
        free(want);
}

/* The .network file is in the lowest-priority directory and its drop-ins are
 * in all three. The applied files are sorted by name, not by directory; a name
 * in an earlier directory hides the same name in a later one; hidden files and
 * names not ending in .conf are not read. */
static void test_dropin_precedence_and_order(void) {
        DropinFixture f;
        Network *nw;

        fixture_new(&f);
        ASSERT_EQ_INT(test_write_file(f.dir[USR],
                                      "10-a.network",
                                      "[Match]\nName=net0\n[Network]\nDNS=10.0.0.1\n"),
                      0);

        put(&f, RUN, "10-a.network.d", "40-late.conf", "[Network]\nDNS=10.40.0.1\n");
        put(&f, RUN, "10-a.network.d", "05-first.conf", "[Network]\nDNS=10.5.0.1\n");
        put(&f, ETC, "10-a.network.d", "20-b.conf", "[Network]\nDNS=10.20.0.1\n");
        put(&f, USR, "10-a.network.d", "20-b.conf", "[Network]\nDNS=10.99.0.1\n");
        put(&f, USR, "10-a.network.d", "30-c.conf", "[Network]\nDNS=10.30.0.1\n");
        put(&f, ETC, "10-a.network.d", ".hidden.conf", "[Network]\nDNS=10.66.0.1\n");
        put(&f, ETC, "10-a.network.d", "50-x.conf.bak", "[Network]\nDNS=10.66.0.2\n");
        put(&f, ETC, "10-a.network.d", "60-y.txt", "[Network]\nDNS=10.66.0.3\n");

        ASSERT_EQ_INT(network_load_all(&f.n), 1);
        nw = network_find(&f.n, "net0");
        ASSERT_TRUE(nw != NULL);

        ASSERT_EQ_INT(pico_strv_length(nw->dropins), 4);
        expect_dropin(&f, nw, 0, RUN, "10-a.network.d/05-first.conf");
        expect_dropin(&f, nw, 1, ETC, "10-a.network.d/20-b.conf");
        expect_dropin(&f, nw, 2, USR, "10-a.network.d/30-c.conf");
        expect_dropin(&f, nw, 3, RUN, "10-a.network.d/40-late.conf");

        ASSERT_EQ_INT(nw->n_dns, 5);
        expect_dns(nw, 0, "10.0.0.1");
        expect_dns(nw, 1, "10.5.0.1");
        expect_dns(nw, 2, "10.20.0.1");
        expect_dns(nw, 3, "10.30.0.1");
        expect_dns(nw, 4, "10.40.0.1");

        fixture_free(&f);
}

/* Only the file's own foo.network.d is read: not network.d, not the
 * dash-truncated "10-.network.d", and a directory with no .network file
 * behind it does nothing. */
static void test_dropin_only_own_directory(void) {
        DropinFixture f;
        Network *nw;

        fixture_new(&f);
        ASSERT_EQ_INT(test_write_file(f.dir[ETC], "10-a.network", "[Match]\nName=net0\n"), 0);
        put(&f, ETC, "network.d", "10.conf", "[Network]\nDNS=10.1.0.1\n");
        put(&f, ETC, "10-.network.d", "10.conf", "[Network]\nDNS=10.2.0.1\n");
        put(&f, ETC, "10-a.network.d", "10.conf", "[Network]\nDNS=10.3.0.1\n");
        put(&f, ETC, "20-orphan.network.d", "10.conf", "[Match]\nName=net1\n");

        ASSERT_EQ_INT(network_load_all(&f.n), 1);
        ASSERT_EQ_INT(f.n.n_networks, 1);
        ASSERT_TRUE(network_find(&f.n, "net1") == NULL);
        nw = network_find(&f.n, "net0");
        ASSERT_TRUE(nw != NULL);
        ASSERT_EQ_INT(nw->n_dns, 1);
        expect_dns(nw, 0, "10.3.0.1");

        fixture_free(&f);
}

/* An empty assignment in a drop-in resets a list the .network file built, and
 * what follows it starts the list again. */
static void test_dropin_list_reset(void) {
        DropinFixture f;
        char buf[INET6_ADDRSTRLEN];
        Network *nw;

        fixture_new(&f);
        ASSERT_EQ_INT(test_write_file(f.dir[ETC],
                                      "10-a.network",
                                      "[Match]\nName=net0\n"
                                      "[Network]\nDNS=10.0.0.1\nDNS=10.0.0.2\nNTP=10.1.1.1\n"
                                      "Address=10.0.0.5/24\nAddress=10.0.0.6/24\n"),
                      0);
        put(&f,
            ETC,
            "10-a.network.d",
            "10.conf",
            "[Match]\nName=\nName=eth7\n"
            "[Network]\nDNS=\nDNS=10.9.0.1\nNTP=\nAddress=\nAddress=10.9.0.9/24\n");

        ASSERT_EQ_INT(network_load_all(&f.n), 1);
        ASSERT_TRUE(network_find(&f.n, "net0") == NULL);
        nw = network_find(&f.n, "eth7");
        ASSERT_TRUE(nw != NULL);
        ASSERT_EQ_INT(nw->n_dns, 1);
        expect_dns(nw, 0, "10.9.0.1");
        ASSERT_EQ_INT(nw->n_ntp, 0);
        ASSERT_EQ_INT(nw->n_addresses, 1);
        ASSERT_STREQ(netd_addr_to_string(AF_INET, &nw->addresses[0].address, buf), "10.9.0.9");

        fixture_free(&f);
}

/* A bad line in a drop-in is reported with the drop-in's path and line and
 * costs that line only; a duplicate across the two files names both. */
static void test_dropin_bad_line_reports_file_and_line(void) {
        DropinFixture f;
        char want[PATH_MAX + 128];
        Capture cap;
        Network *nw;

        fixture_new(&f);
        ASSERT_EQ_INT(test_write_file(f.dir[ETC],
                                      "10-a.network",
                                      "[Match]\nName=net0\n[Network]\nAddress=10.0.0.5/24\n"),
                      0);
        put(&f,
            ETC,
            "10-a.network.d",
            "50-bad.conf",
            "[Network]\nAddress=10.0.0.5/24\nnot an assignment\nDHCP=yes\nDNS=bogus\n");

        capture_begin(&cap, f.scratch);
        ASSERT_EQ_INT(network_load_all(&f.n), 1);
        ASSERT_EQ_INT(capture_end(&cap, "10-a.network.d/50-bad.conf:3: no '=' found"), 1);

        capture_begin(&cap, f.scratch);
        ASSERT_EQ_INT(network_load_all(&f.n), 1);
        ASSERT_EQ_INT(capture_end(&cap, "10-a.network.d/50-bad.conf:5:"), 1);

        snprintf(want,
                 sizeof(want),
                 "10-a.network:4: address 10.0.0.5 is also set at %s/10-a.network.d/50-bad.conf:2",
                 f.dir[ETC]);
        capture_begin(&cap, f.scratch);
        ASSERT_EQ_INT(network_load_all(&f.n), 1);
        ASSERT_EQ_INT(capture_end(&cap, want), 1);

        nw = network_find(&f.n, "net0");
        ASSERT_TRUE(nw != NULL);
        ASSERT_TRUE(network_dhcp4_enabled(nw));
        ASSERT_EQ_INT(nw->n_addresses, 1);
        ASSERT_TRUE(strstr(nw->addresses[0].file, "50-bad.conf") != NULL);
        ASSERT_EQ_INT(nw->addresses[0].line, 2);

        fixture_free(&f);
}

/* A section left open at the end of one file does not carry into the next: a
 * key at the top of a drop-in is refused as outside any section. */
static void test_dropin_sections_do_not_continue(void) {
        DropinFixture f;
        Capture cap;
        Network *nw;

        fixture_new(&f);
        ASSERT_EQ_INT(test_write_file(f.dir[ETC],
                                      "10-a.network",
                                      "[Match]\nName=net0\n[Address]\nAddress=10.0.0.7/24\n"),
                      0);
        put(&f, ETC, "10-a.network.d", "10.conf", "Label=lab0\n");
        put(&f, ETC, "10-a.network.d", "20.conf", "[Address]\nLabel=lab1\n");

        capture_begin(&cap, f.scratch);
        ASSERT_EQ_INT(network_load_all(&f.n), 1);
        ASSERT_EQ_INT(capture_end(&cap, "10-a.network.d/20.conf:1: [Address] section without Address="), 1);

        capture_begin(&cap, f.scratch);
        ASSERT_EQ_INT(network_load_all(&f.n), 1);
        ASSERT_EQ_INT(capture_end(&cap, "10.conf:1: assignment outside any section"), 1);

        nw = network_find(&f.n, "net0");
        ASSERT_TRUE(nw != NULL);
        ASSERT_EQ_INT(nw->n_addresses, 1);
        ASSERT_STREQ(nw->addresses[0].label, "");

        fixture_free(&f);
}

/* A drop-in that cannot be read is a warning naming it, and the .network file
 * and the other drop-ins still apply. */
static void test_dropin_unreadable(void) {
        DropinFixture f;
        Capture cap;
        Network *nw;
        char *d;

        fixture_new(&f);
        ASSERT_EQ_INT(test_write_file(f.dir[ETC],
                                      "10-a.network",
                                      "[Match]\nName=net0\n[Network]\nDNS=10.0.0.1\n"),
                      0);
        put(&f, ETC, "10-a.network.d", "20.conf", "[Network]\nDNS=10.2.0.1\n");
        d = join_path(f.dir[ETC], "10-a.network.d");
        ASSERT_EQ_INT(test_symlink(d, "10.conf", "10.conf"), 0); /* ELOOP */
        ASSERT_EQ_INT(test_symlink(d, "15.conf", "missing.conf"), 0);
        free(d);

        capture_begin(&cap, f.scratch);
        ASSERT_EQ_INT(network_load_all(&f.n), 1);
        ASSERT_EQ_INT(capture_end(&cap, "failed to read drop-in"), 2);

        nw = network_find(&f.n, "net0");
        ASSERT_TRUE(nw != NULL);
        ASSERT_EQ_INT(nw->n_dns, 2);
        expect_dns(nw, 1, "10.2.0.1");

        fixture_free(&f);
}

/* A link to /dev/null or an empty file in an earlier directory hides the
 * same name below it, and a masked .network file loads no drop-ins. */
static void test_dropin_masking(void) {
        DropinFixture f;
        Network *nw;

        fixture_new(&f);
        ASSERT_EQ_INT(test_write_file(f.dir[USR], "10-a.network", "[Match]\nName=net0\n"), 0);
        put(&f, USR, "10-a.network.d", "10.conf", "[Network]\nDNS=10.1.0.1\n");
        put(&f, USR, "10-a.network.d", "20.conf", "[Network]\nDNS=10.2.0.1\n");
        put(&f, USR, "10-a.network.d", "30.conf", "[Network]\nDNS=10.3.0.1\n");
        ASSERT_EQ_INT(test_mkdir(f.dir[ETC], "10-a.network.d"), 0);
        {
                char *d = join_path(f.dir[ETC], "10-a.network.d");

                ASSERT_EQ_INT(test_symlink(d, "10.conf", "/dev/null"), 0);
                ASSERT_EQ_INT(test_write_file(d, "20.conf", ""), 0);
                free(d);
        }

        ASSERT_EQ_INT(network_load_all(&f.n), 1);
        nw = network_find(&f.n, "net0");
        ASSERT_TRUE(nw != NULL);
        ASSERT_EQ_INT(pico_strv_length(nw->dropins), 3);
        ASSERT_EQ_INT(nw->n_dns, 1);
        expect_dns(nw, 0, "10.3.0.1");

        /* An empty file in /etc masks the whole network, drop-ins included. */
        ASSERT_EQ_INT(test_write_file(f.dir[ETC], "10-a.network", ""), 0);
        ASSERT_EQ_INT(network_load_all(&f.n), 0);
        ASSERT_TRUE(network_find(&f.n, "net0") == NULL);

        fixture_free(&f);
}

/* Each load reads the directories again: added, edited and removed drop-ins
 * and a drop-in directory appearing in a higher-priority directory. */
static void test_dropin_reload(void) {
        DropinFixture f;
        char *path;
        Network *nw;

        fixture_new(&f);
        ASSERT_EQ_INT(test_write_file(f.dir[USR],
                                      "10-a.network",
                                      "[Match]\nName=net0\n[Network]\nDNS=10.0.0.1\n"),
                      0);

        ASSERT_EQ_INT(network_load_all(&f.n), 1);
        nw = network_find(&f.n, "net0");
        ASSERT_TRUE(nw != NULL);
        ASSERT_TRUE(nw->dropins == NULL);
        ASSERT_EQ_INT(nw->n_dns, 1);

        put(&f, RUN, "10-a.network.d", "10.conf", "[Network]\nDNS=10.1.0.1\n");
        ASSERT_EQ_INT(network_load_all(&f.n), 1);
        nw = network_find(&f.n, "net0");
        ASSERT_EQ_INT(nw->n_dns, 2);
        expect_dns(nw, 1, "10.1.0.1");

        put(&f, RUN, "10-a.network.d", "10.conf", "[Network]\nDNS=10.2.0.1\n");
        ASSERT_EQ_INT(network_load_all(&f.n), 1);
        nw = network_find(&f.n, "net0");
        ASSERT_EQ_INT(nw->n_dns, 2);
        expect_dns(nw, 1, "10.2.0.1");

        put(&f, ETC, "10-a.network.d", "10.conf", "[Network]\nDNS=10.3.0.1\n");
        ASSERT_EQ_INT(network_load_all(&f.n), 1);
        nw = network_find(&f.n, "net0");
        ASSERT_EQ_INT(pico_strv_length(nw->dropins), 1);
        expect_dropin(&f, nw, 0, ETC, "10-a.network.d/10.conf");
        expect_dns(nw, 1, "10.3.0.1");

        path = join_path(f.dir[ETC], "10-a.network.d/10.conf");
        ASSERT_EQ_INT(unlink(path), 0);
        free(path);
        path = join_path(f.dir[RUN], "10-a.network.d/10.conf");
        ASSERT_EQ_INT(unlink(path), 0);
        free(path);
        ASSERT_EQ_INT(network_load_all(&f.n), 1);
        nw = network_find(&f.n, "net0");
        ASSERT_TRUE(nw->dropins == NULL);
        ASSERT_EQ_INT(nw->n_dns, 1);

        fixture_free(&f);
}

/* The link state file lists the applied drop-ins, one NETWORK_DROPIN= line
 * each, for netctl status. */
static void test_dropin_link_state_file(void) {
        DropinFixture f;
        Link l;
        char *run, *path;
        char text[1024];
        FILE *fp;
        size_t len;

        fixture_new(&f);
        ASSERT_EQ_INT(test_write_file(f.dir[ETC], "10-a.network", "[Match]\nName=net0\n"), 0);
        put(&f, ETC, "10-a.network.d", "10.conf", "[Network]\n");
        put(&f, USR, "10-a.network.d", "20.conf", "[Network]\n");
        ASSERT_EQ_INT(network_load_all(&f.n), 1);

        run = test_tmpdir_new();
        ASSERT_TRUE(run != NULL);
        f.n.runtime_dir = run;
        memset(&l, 0, sizeof(l));
        l.netd = &f.n;
        l.ifindex = 7;
        snprintf(l.ifname, sizeof(l.ifname), "net0");
        l.state = LINK_CONFIGURED;
        l.network = network_find(&f.n, "net0");
        ASSERT_TRUE(l.network != NULL);

        ASSERT_EQ_INT(link_write_state_file(&l), 0);
        path = join_path(run, "links/7");
        fp = fopen(path, "re");
        ASSERT_TRUE(fp != NULL);
        len = fread(text, 1, sizeof(text) - 1, fp);
        text[len] = '\0';
        fclose(fp);
        free(path);

        {
                char want[1024];

                snprintf(want,
                         sizeof(want),
                         "IFNAME=net0\nSTATE=configured\nNETWORK=%s/10-a.network\n"
                         "NETWORK_DROPIN=%s/10-a.network.d/10.conf\n"
                         "NETWORK_DROPIN=%s/10-a.network.d/20.conf\n",
                         f.dir[ETC],
                         f.dir[ETC],
                         f.dir[USR]);
                ASSERT_STREQ(text, want);
        }

        f.n.runtime_dir = NULL;
        test_rm_rf(run);
        free(run);
        fixture_free(&f);
}

/* --- [IPv6SendRA], [IPv6Prefix] and IPv6SendRA= --- */

/* After capture_end(): lines with both `level` ("warning", "debug") and `needle`. */
static int capture_hits(const Capture *c, const char *level, const char *needle) {
        char line[1024], tag[32];
        int hits = 0;
        FILE *f = fopen(c->path, "re");

        ASSERT_TRUE(f != NULL);
        snprintf(tag, sizeof(tag), "[%s]", level);
        while (fgets(line, sizeof(line), f))
                if (strstr(line, tag) && strstr(line, needle))
                        hits++;
        fclose(f);
        return hits;
}

static void test_parse_sec(void) {
        static const struct {
                const char *in;
                usec_t want;
        } good[] = {
                {        "0",                        0 },
                {     "1800",   1800ULL * USEC_PER_SEC },
                {    "30min",   1800ULL * USEC_PER_SEC },
                { "1h 30min",   5400ULL * USEC_PER_SEC },
                {  "1h30min",   5400ULL * USEC_PER_SEC },
                {       "2d", 172800ULL * USEC_PER_SEC },
                {    "500ms",   500ULL * USEC_PER_MSEC },
                {      "7us",                        7 },
                { "3seconds",      3ULL * USEC_PER_SEC },
                { "infinity",            USEC_INFINITY },
                {      "010",     10ULL * USEC_PER_SEC },
                {      "2 h",   7200ULL * USEC_PER_SEC },
                {   "30 min",   1800ULL * USEC_PER_SEC },
                { "1 h\t30m",   5400ULL * USEC_PER_SEC },
        };
        static const char * const bad[] = {
                "",
                "1.5h",
                "-5",
                "0x10",
                "1M",
                "1y",
                "1w",
                "h",
                "5 ",
                "1h 30",
                "infinityx",
                "18446744073709551615",
                "99999999999999999999d",
                "1h  x",
                "+5",
                "2 hx",
                "5 h 30",
        };
        usec_t v;

        for (size_t i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
                ASSERT_EQ_INT(netd_parse_sec(good[i].in, &v), 0);
                ASSERT_TRUE(v == good[i].want);
        }
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
                ASSERT_EQ_INT(netd_parse_sec(bad[i], &v), -EINVAL);

        /* The largest whole number of days still fits; one more does not. */
        ASSERT_EQ_INT(netd_parse_sec("213503982d", &v), 0);
        ASSERT_EQ_INT(netd_parse_sec("213503982d 1d", &v), -EINVAL);
}

static void test_radv_network_keys(void) {
        char *dir = test_tmpdir_new();
        Network *nw;

        ASSERT_TRUE(dir != NULL);

        nw = parse_body(dir, "[Match]\nName=usb0\n");
        ASSERT_TRUE(!nw->ipv6_send_ra);
        ASSERT_EQ_INT(nw->ipv6_forwarding, -1);
        ASSERT_EQ_INT(nw->radv_router_lifetime_sec, 1800);
        ASSERT_TRUE(nw->radv_emit_dns);
        ASSERT_EQ_INT(nw->n_ra_prefixes, 0);
        network_free(nw);

        /* An invalid or empty value keeps the earlier one. */
        nw = parse_body(dir, "[Match]\nName=usb0\n[Network]\nIPv6SendRA=on\nIPv6SendRA=maybe\nIPv6SendRA=\n");
        ASSERT_TRUE(nw->ipv6_send_ra);
        network_free(nw);
        nw = parse_body(dir, "[Match]\nName=usb0\n[Network]\nIPv6SendRA=1\nIPv6SendRA=no\n");
        ASSERT_TRUE(!nw->ipv6_send_ra);
        network_free(nw);

        nw = parse_body(dir, "[Match]\nName=usb0\n[Network]\nIPv6Forwarding=yes\n");
        ASSERT_EQ_INT(nw->ipv6_forwarding, 1);
        network_free(nw);
        nw = parse_body(dir, "[Match]\nName=usb0\n[Network]\nIPv6Forwarding=no\nIPv6Forwarding=bogus\n");
        ASSERT_EQ_INT(nw->ipv6_forwarding, 0);
        network_free(nw);
        nw = parse_body(dir, "[Match]\nName=usb0\n[Network]\nIPv6Forwarding=no\nIPv6Forwarding=\n");
        ASSERT_EQ_INT(nw->ipv6_forwarding, -1);
        network_free(nw);

        nw = parse_body(dir, "[Match]\nName=usb0\n[Network]\nIPv6SendRA=yes\n[IPv6SendRA]\nEmitDNS=no\n");
        ASSERT_TRUE(!nw->radv_emit_dns);
        network_free(nw);

        test_rm_rf(dir);
        free(dir);
}

static void test_radv_router_lifetime(void) {
        static const struct {
                const char *value;
                unsigned want;
                bool warns;
        } cases[] = {
                {         "", 1800, false },
                {        "0",    0, false },
                {        "2",    4,  true },
                {    "10000", 9000,  true },
                { "infinity", 9000,  true },
                {    "30min", 1800, false },
                { "1h 30min", 5400, false },
                {   "4500ms",    5, false },
                {     "1.5h",  600,  true },
                {       "-5",  600,  true },
                {     "0x10",  600,  true },
                {       "1M",  600,  true },
        };
        char *dir = test_tmpdir_new();

        ASSERT_TRUE(dir != NULL);

        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
                char body[256];
                Capture cap;
                Network *nw;

                snprintf(body,
                         sizeof(body),
                         "[Match]\nName=usb0\n[Network]\nIPv6SendRA=yes\n[IPv6SendRA]\n"
                         "RouterLifetimeSec=600\nRouterLifetimeSec=%s\n",
                         cases[i].value);
                capture_begin(&cap, dir);
                nw = parse_body(dir, body);
                (void) capture_end(&cap, "");
                ASSERT_EQ_INT(nw->radv_router_lifetime_sec, cases[i].want);
                ASSERT_EQ_INT(capture_hits(&cap, "warning", "RouterLifetimeSec") +
                                              capture_hits(&cap, "warning", "router lifetime"),
                              cases[i].warns ? 1 : 0);
                network_free(nw);
        }

        test_rm_rf(dir);
        free(dir);
}

static void test_radv_dns(void) {
        char *dir = test_tmpdir_new();
        char buf[INET6_ADDRSTRLEN];
        Capture cap;
        Network *nw;

        ASSERT_TRUE(dir != NULL);

        capture_begin(&cap, dir);
        nw = parse_body(dir,
                        "[Match]\nName=usb0\n[Network]\nIPv6SendRA=yes\n[IPv6SendRA]\n"
                        "DNS=2001:db8::53 _link_local bogus :: 192.0.2.1 fe80::1%usb0\n");
        ASSERT_EQ_INT(capture_end(&cap, "is not an IPv6 server address"), 4);
        ASSERT_EQ_INT(nw->n_radv_dns, 2);
        ASSERT_STREQ(inet_ntop(AF_INET6, &nw->radv_dns[0], buf, sizeof(buf)), "2001:db8::53");
        ASSERT_TRUE(IN6_IS_ADDR_UNSPECIFIED(&nw->radv_dns[1]));
        network_free(nw);

        /* Lines accumulate; an empty one clears. */
        nw = parse_body(dir,
                        "[Match]\nName=usb0\n[Network]\nIPv6SendRA=yes\n[IPv6SendRA]\n"
                        "DNS=2001:db8::1\nDNS=\nDNS=2001:db8::2\nDNS=2001:db8::3\n");
        ASSERT_EQ_INT(nw->n_radv_dns, 2);
        ASSERT_STREQ(inet_ntop(AF_INET6, &nw->radv_dns[1], buf, sizeof(buf)), "2001:db8::3");
        network_free(nw);

        capture_begin(&cap, dir);
        nw = parse_body(dir,
                        "[Match]\nName=usb0\n[Network]\nIPv6SendRA=yes\n[IPv6SendRA]\n"
                        "DNS=2001:db8::1 2001:db8::2 2001:db8::3 2001:db8::4 2001:db8::5\n"
                        "DNS=2001:db8::6 2001:db8::7 2001:db8::8 2001:db8::9 2001:db8::a\n");
        ASSERT_EQ_INT(capture_end(&cap, "more than 8 servers"), 1);
        ASSERT_EQ_INT(nw->n_radv_dns, 8);
        network_free(nw);

        /* Without IPv6SendRA= the list goes. */
        nw = parse_body(dir, "[Match]\nName=usb0\n[IPv6SendRA]\nDNS=2001:db8::1\n");
        ASSERT_EQ_INT(nw->n_radv_dns, 0);
        network_free(nw);

        test_rm_rf(dir);
        free(dir);
}

#define SEND_RA_HEAD "[Match]\nName=usb0\n[Network]\nIPv6SendRA=yes\n"

static void test_radv_prefix_sections(void) {
        char *dir = test_tmpdir_new();
        char buf[INET6_ADDRSTRLEN];
        Capture cap;
        Network *nw;

        ASSERT_TRUE(dir != NULL);

        /* Defaults, masking, and a bare address as a /128. */
        nw = parse_body(dir,
                        SEND_RA_HEAD
                        "[IPv6Prefix]\nPrefix=2001:db8::1/64\n"
                        "[IPv6Prefix]\nPrefix=2001:db8:1::1\nOnLink=no\nAddressAutoconfiguration=no\n"
                        "ValidLifetimeSec=infinity\nPreferredLifetimeSec=infinity\n");
        ASSERT_EQ_INT(nw->n_ra_prefixes, 2);
        ASSERT_STREQ(inet_ntop(AF_INET6, &nw->ra_prefixes[0].prefix, buf, sizeof(buf)), "2001:db8::");
        ASSERT_EQ_INT(nw->ra_prefixes[0].prefixlen, 64);
        ASSERT_TRUE(nw->ra_prefixes[0].onlink && nw->ra_prefixes[0].autonomous);
        ASSERT_TRUE(nw->ra_prefixes[0].valid_sec == 3600 && nw->ra_prefixes[0].preferred_sec == 1800);
        ASSERT_EQ_INT(nw->ra_prefixes[0].line, 5);
        ASSERT_STREQ(inet_ntop(AF_INET6, &nw->ra_prefixes[1].prefix, buf, sizeof(buf)), "2001:db8:1::1");
        ASSERT_EQ_INT(nw->ra_prefixes[1].prefixlen, 128);
        ASSERT_TRUE(!nw->ra_prefixes[1].onlink && !nw->ra_prefixes[1].autonomous);
        ASSERT_TRUE(nw->ra_prefixes[1].valid_sec == UINT32_MAX &&
                    nw->ra_prefixes[1].preferred_sec == UINT32_MAX);
        network_free(nw);

        /* The sections networkd drops, and the link-local and multicast ones netd drops. */
        capture_begin(&cap, dir);
        nw = parse_body(dir,
                        SEND_RA_HEAD
                        "[IPv6Prefix]\nPrefix=c000::/2\n"
                        "[IPv6Prefix]\nPrefix=::/0\n"
                        "[IPv6Prefix]\nPrefix=fe80::/64\n"
                        "[IPv6Prefix]\nPrefix=ff02::/16\n"
                        "[IPv6Prefix]\nOnLink=no\n"
                        "[IPv6Prefix]\nPrefix=::/64\n"
                        "[IPv6Prefix]\nPrefix=192.0.2.0/24\n");
        (void) capture_end(&cap, "");
        ASSERT_EQ_INT(capture_hits(&cap, "warning", "valid range is 3...128"), 1);
        ASSERT_EQ_INT(capture_hits(&cap, "warning", "without Prefix="), 3);
        ASSERT_EQ_INT(capture_hits(&cap, "warning", "link-local or multicast"), 2);
        ASSERT_EQ_INT(capture_hits(&cap, "warning", "invalid Prefix="), 1);
        ASSERT_EQ_INT(nw->n_ra_prefixes, 0);
        network_free(nw);

        /* A value that does not parse drops the whole section, valid Prefix= or not. */
        capture_begin(&cap, dir);
        nw = parse_body(dir,
                        SEND_RA_HEAD
                        "[IPv6Prefix]\nPrefix=2001:db8:2::/64\nOnLink=maybe\n"
                        "[IPv6Prefix]\nPrefix=2001:db8:3::/64\nValidLifetimeSec=abc\n"
                        "[IPv6Prefix]\nPrefix=2001:db8:4::/64\nValidLifetimeSec=4294967295\n"
                        "[IPv6Prefix]\nPrefix=2001:db8:5::/64\nPreferredLifetimeSec=7200\n"
                        "[IPv6Prefix]\nPrefix=2001:db8:6::/64\nPreferredLifetimeSec=infinity\n");
        (void) capture_end(&cap, "");
        ASSERT_EQ_INT(capture_hits(&cap, "warning", "invalid OnLink="), 1);
        ASSERT_EQ_INT(capture_hits(&cap, "warning", "invalid ValidLifetimeSec="), 1);
        ASSERT_EQ_INT(capture_hits(&cap, "warning", "is too long"), 1);
        ASSERT_EQ_INT(capture_hits(&cap, "warning", "larger than ValidLifetimeSec="), 2);
        ASSERT_EQ_INT(nw->n_ra_prefixes, 0);
        network_free(nw);

        /* The same prefix twice: the later one. A /64 inside an earlier /48: the /48. */
        capture_begin(&cap, dir);
        nw = parse_body(dir,
                        SEND_RA_HEAD
                        "[IPv6Prefix]\nPrefix=2001:db8:7::/64\nOnLink=no\n"
                        "[IPv6Prefix]\nPrefix=2001:db8:8::/48\n"
                        "[IPv6Prefix]\nPrefix=2001:db8:7::/64\n"
                        "[IPv6Prefix]\nPrefix=2001:db8:8:1::/64\n");
        ASSERT_EQ_INT(capture_end(&cap, "also set at line 10, using the later one"), 1);
        ASSERT_EQ_INT(capture_hits(&cap, "warning", "conflicts with"), 1);
        ASSERT_EQ_INT(nw->n_ra_prefixes, 2);
        ASSERT_EQ_INT(nw->ra_prefixes[0].prefixlen, 48);
        ASSERT_EQ_INT(nw->ra_prefixes[1].prefixlen, 64);
        ASSERT_TRUE(nw->ra_prefixes[1].onlink);
        network_free(nw);

        /* Without IPv6SendRA= nothing is kept, and nothing is a warning. */
        capture_begin(&cap, dir);
        nw = parse_body(dir,
                        "[Match]\nName=usb0\n[IPv6Prefix]\nPrefix=fe80::/64\n[IPv6Prefix]\nPrefix=2001:db8::/64\n");
        (void) capture_end(&cap, "");
        ASSERT_EQ_INT(capture_hits(&cap, "warning", ""), 0);
        ASSERT_EQ_INT(nw->n_ra_prefixes, 0);
        network_free(nw);

        test_rm_rf(dir);
        free(dir);
}

static void test_radv_prefix_cap_and_dropins(void) {
        char *dir = test_tmpdir_new();
        char body[2048], *path, *dropin, *dropins[2];
        size_t len;
        Capture cap;
        Network *nw = NULL;

        ASSERT_TRUE(dir != NULL);

        len = (size_t) snprintf(body, sizeof(body), SEND_RA_HEAD);
        for (int i = 1; i <= 9; i++)
                len += (size_t) snprintf(
                                body + len, sizeof(body) - len, "[IPv6Prefix]\nPrefix=2001:db8:%d::/64\n", i);
        capture_begin(&cap, dir);
        nw = parse_body(dir, body);
        ASSERT_EQ_INT(capture_end(&cap, "more than 8 [IPv6Prefix] sections"), 1);
        ASSERT_EQ_INT(nw->n_ra_prefixes, 8);
        network_free(nw);

        /* A drop-in turns IPv6SendRA= on and adds a section of its own; its
         * keys do not continue the main file's last section. */
        ASSERT_EQ_INT(test_write_file(dir,
                                      "main.network",
                                      "[Match]\nName=usb0\n[IPv6Prefix]\nPrefix=2001:db8:1::/64\n"),
                      0);
        ASSERT_EQ_INT(test_write_file(dir,
                                      "50-ra.conf",
                                      "OnLink=no\n[Network]\nIPv6SendRA=yes\n[IPv6Prefix]\nPrefix=2001:db8:2::/64\n"
                                      "AddressAutoconfiguration=no\n"),
                      0);
        path = join_path(dir, "main.network");
        dropin = join_path(dir, "50-ra.conf");
        dropins[0] = dropin;
        dropins[1] = NULL;
        ASSERT_EQ_INT(network_parse_files(path, dropins, &nw), 0);
        ASSERT_TRUE(nw->ipv6_send_ra);
        ASSERT_EQ_INT(nw->n_ra_prefixes, 2);
        ASSERT_TRUE(nw->ra_prefixes[0].onlink && nw->ra_prefixes[0].autonomous);
        ASSERT_TRUE(nw->ra_prefixes[1].onlink && !nw->ra_prefixes[1].autonomous);
        ASSERT_TRUE(strstr(nw->ra_prefixes[1].file, "50-ra.conf") != NULL);
        network_free(nw);
        free(path);
        free(dropin);

        test_rm_rf(dir);
        free(dir);
}

static void test_radv_unsupported_keys(void) {
        char *dir = test_tmpdir_new();
        char *path, *dropin, *dropins[2];
        Capture cap;
        Network *nw = NULL;

        ASSERT_TRUE(dir != NULL);

        capture_begin(&cap, dir);
        nw = parse_body(dir,
                        SEND_RA_HEAD
                        "[IPv6SendRA]\nManaged=yes\nOtherInformation=no\nEmitDomains=yes\n"
                        "RouterPreference=medium\nRouterPreference=high\nHopLimit=0\nDomains=example.com\n"
                        "UplinkInterface=:auto\n"
                        "[IPv6RoutePrefix]\nRoute=2001:db8:9::/64\nLifetimeSec=60\n"
                        "[IPv6Prefix]\nPrefix=2001:db8::/64\nAssign=yes\nToken=eui64\n");
        (void) capture_end(&cap, "");
        ASSERT_EQ_INT(capture_hits(&cap, "warning", "Managed= in [IPv6SendRA] is not implemented"), 1);
        ASSERT_EQ_INT(capture_hits(&cap, "warning", "RouterPreference= in [IPv6SendRA] is not implemented"),
                      1);
        ASSERT_EQ_INT(capture_hits(&cap, "warning", "Domains= in [IPv6SendRA] is not implemented"), 1);
        ASSERT_EQ_INT(capture_hits(&cap, "warning", "[IPv6RoutePrefix] is not implemented"), 1);
        ASSERT_EQ_INT(capture_hits(&cap, "warning", "Assign= in [IPv6Prefix] is not implemented"), 1);
        ASSERT_EQ_INT(capture_hits(&cap, "warning", "is not implemented"), 5);
        ASSERT_EQ_INT(capture_hits(&cap, "debug", "OtherInformation= in [IPv6SendRA]"), 1);
        ASSERT_EQ_INT(capture_hits(&cap, "debug", "EmitDomains= in [IPv6SendRA]"), 1);
        ASSERT_EQ_INT(capture_hits(&cap, "debug", "Token= in [IPv6Prefix]"), 1);
        ASSERT_EQ_INT(nw->n_ra_prefixes, 1);
        network_free(nw);

        /* The same without IPv6SendRA=: debug only. */
        capture_begin(&cap, dir);
        nw = parse_body(dir,
                        "[Match]\nName=usb0\n[IPv6SendRA]\nManaged=yes\n"
                        "[IPv6RoutePrefix]\nRoute=2001:db8:9::/64\n");
        (void) capture_end(&cap, "");
        ASSERT_EQ_INT(capture_hits(&cap, "warning", ""), 0);
        ASSERT_EQ_INT(capture_hits(&cap, "debug", "is not implemented"), 2);
        network_free(nw);

        /* IPv6SendRA=yes in a drop-in still makes the main file's keys warnings. */
        ASSERT_EQ_INT(test_write_file(dir,
                                      "main.network",
                                      "[Match]\nName=usb0\n[IPv6SendRA]\nManaged=yes\nHopLimit=64\n"
                                      "[Network]\nDHCPPrefixDelegation=yes\n"),
                      0);
        ASSERT_EQ_INT(test_write_file(dir, "50-ra.conf", "[Network]\nIPv6SendRA=yes\n"), 0);
        path = join_path(dir, "main.network");
        dropin = join_path(dir, "50-ra.conf");
        dropins[0] = dropin;
        dropins[1] = NULL;
        capture_begin(&cap, dir);
        ASSERT_EQ_INT(network_parse_files(path, dropins, &nw), 0);
        (void) capture_end(&cap, "");
        ASSERT_EQ_INT(capture_hits(&cap, "warning", "is not implemented"), 3);
        network_free(nw);
        free(path);
        free(dropin);

        test_rm_rf(dir);
        free(dir);
}

int main(void) {
        test_defaults();
        test_dhcp_spellings();
        test_dhcp4_enabled();
        test_match_glob_and_no_match_matches_nothing();
        test_match_negation();
        test_empty_assignment_resets();
        test_addr_list_is_bounded();
        test_real_usb0_network_parses();
        test_real_usb0_server_network_parses();
        test_console_base_image_fixtures_parse();
        test_lldp_directives();
        test_unknown_directive_tolerance();
        test_route_metric_values();
        test_route_metric_repeat_and_keep();
        test_route_metric_dhcp_legacy_section();
        test_search_path_shadowing_and_order();
        test_missing_search_dir_is_not_an_error();
        test_huge_line_does_not_crash();
        test_address_sections();
        test_address_scope_and_dad_defaults();
        test_address_entries_dropped();
        test_address_duplicates_later_wins();
        test_address_empty_assignment_clears();
        test_address_value_errors_keep_earlier_value();
        test_address_cap();
        test_route_sections();
        test_route_defaults_and_masking();
        test_route_unsupported_keys_drop_the_section();
        test_route_sections_dropped();
        test_route_implicit_onlink();
        test_route_duplicates_later_wins();
        test_route_value_errors();
        test_route_leaves_network_gateway();
        test_route_cap();
        test_dns_and_ntp_ipv6();
        test_ntp_ipv6_refused();
        test_ipv6_accept_ra_keys();
        test_ipv6_accept_ra_route_metric();
        test_ipv6_accept_ra_token();
        test_dropin_precedence_and_order();
        test_dropin_only_own_directory();
        test_dropin_list_reset();
        test_dropin_bad_line_reports_file_and_line();
        test_dropin_sections_do_not_continue();
        test_dropin_unreadable();
        test_dropin_masking();
        test_dropin_reload();
        test_dropin_link_state_file();
        test_parse_sec();
        test_radv_network_keys();
        test_radv_router_lifetime();
        test_radv_dns();
        test_radv_prefix_sections();
        test_radv_prefix_cap_and_dropins();
        test_radv_unsupported_keys();

        printf("test-netd-network: ok\n");
        return EXIT_SUCCESS;
}
