# netd and netctl

netd is pico-init's network daemon. It reads `systemd.network(5)` files from
the directories `systemd-networkd` uses, configures static IPv4 and IPv6 addresses and
routes, takes IPv6 addresses and routes from router advertisements, runs a
DHCPv4 client and server, writes `/etc/resolv.conf`,
sets the clock over SNTP, applies the time zone a DHCP server hands out, and
speaks LLDP. It is an ordinary service supervised by pico-init, not part of
PID 1. netctl is its `networkctl`-style client. This document is the
reference for both: which `.network` keys are implemented, which are not, what
netd writes to `/run/netd`, and what the netctl verbs print. For how the
daemons fit together see [ARCHITECTURE.md](ARCHITECTURE.md).

## Service

netd ships `netd.service` (`Restart=on-failure`, `RestartSec=2`,
`Before=network.target`, `WantedBy=default.target`) and a
passive `network.target`. There is no `After=` on a device manager: netd
subscribes to rtnetlink link events before it enumerates existing links, so an
interface that appears at any time is configured when it appears. The
shipped unit is enabled or not by the distribution's preset file (see
[PRESET.md](PRESET.md)). `network-online.target` is not provided.

netd takes `--help` and `--version`, which print and exit 0, and no other
argument, as systemd-networkd. `--bus-introspect=` is refused with exit 1:
there is no bus to describe. Any other option or argument exits 1.

Startup order:

1. Write `net.core.default_qdisc` (the first of `fq_codel`, `fq`, `cake` the
   kernel accepts) and `net.ipv4.tcp_congestion_control` (`bbr`). A kernel
   without them is not an error. The qdisc that was accepted is the one netd
   puts on links that got mq, see [Root qdisc](#root-qdisc).
2. Move `CLOCK_REALTIME` forward if it is earlier than the clock floor (see
   [Clock floor](#clock-floor)).
3. Load every `.network` file.
4. Open the rtnetlink socket and subscribe to link and IPv6 address events.
5. Bring `lo` up. It does not go through `.network` matching.
6. Enumerate existing links and their IPv6 addresses, and configure the links.
7. Start SNTP if `[Network] NTP=` named any server.

A link that matches a `.network` file is brought up before anything else is
applied. If its hardware address is random (`addr_assign_type` 1), the link
is down, it is Ethernet, and `/etc/machine-id` holds a real ID, netd first
sets a stable address derived from the machine ID and the interface name, the
way `systemd-networkd` does for `MACAddressPolicy=persistent`. Once the link
is up, netd sets its root qdisc where the rules in
[Root qdisc](#root-qdisc) ask for one.

| Signal | Effect |
| --- | --- |
| `SIGHUP` | Re-read all `.network` files, re-match and reconfigure every link. Ignored once a shutdown has been requested. |
| `SIGTERM`, `SIGINT` | Leave the event loop and exit 0. |

A reload replaces the running configuration only after the new set has been
built. A file that fails to parse is skipped with a warning; the other files
still load. A link whose match and configuration did not change is not
touched, so a reload does not drop a working lease.

## .network files

### Locations

Searched in this order, highest priority first:

| Directory | Purpose |
| --- | --- |
| `/etc/systemd/network` | Administrator configuration. |
| `/run/systemd/network` | Runtime configuration. |
| `/usr/lib/systemd/network` | Packaged defaults. |

Only files whose name ends in `.network` are read. A file name found in a
higher-priority directory shadows the same name in a lower one; the shadowed
file is never opened. The surviving files are sorted lexicographically by
file name, and the first file whose `[Match]` matches an interface is the one
used for it. Hence the usual `10-`, `15-` numeric prefixes keep their meaning.

### Drop-ins

The `.conf` files of `foo.network.d` are applied after `foo.network`, through
the same parser, so they take the sections and keys the file takes. For
example, this changes the DNS servers of a packaged file without copying it:

```
# /etc/systemd/network/10-eth0.network.d/10-dns.conf
[Network]
DNS=
DNS=192.0.2.53
```

- The directory is `foo.network.d` in each of the three directories above,
  whichever of them holds `foo.network`. networkd reads no other directory
  for a `.network` file, so neither does netd: `network.d` and
  dash-truncated names such as `10-.network.d` are not read.
- Only names ending in `.conf` are read; names starting with a dot are
  skipped. A name found in a higher-priority directory hides the same name
  in a lower one, so an empty file or a link to `/dev/null` in
  `/etc/systemd/network/foo.network.d` cancels a packaged drop-in.
- The remaining files are applied sorted by file name, whichever directory
  they are in. A key set by several files takes the last value, and an empty
  assignment resets a list key (`Address=`, `DNS=`, `NTP=`, `Name=` in
  `[Match]`) before the lines that follow it.
- A section does not continue from one file into the next: the first
  assignment of a drop-in needs its own section header, and an `[Address]` or
  `[Route]` in a drop-in is a new entry.
- A warning names the file and line it comes from, drop-in or not. A drop-in
  that cannot be read is skipped with a warning and the rest still apply.
- Without a `foo.network` there is nothing to apply the drop-ins to, so a
  `foo.network.d` alone does nothing. An empty `foo.network` or a link to
  `/dev/null` is a mask: the file and its drop-ins are skipped.

`SIGHUP` and `netctl reload` read the directories again, so added, edited and
removed drop-ins take effect. Each search directory is listed once per load,
and only drop-in directories that exist are opened. `netctl status` lists the
drop-ins of a link under `Network File`.

### Syntax

Section headers, `#` and `;` comments, backslash continuation and a leading
UTF-8 BOM are handled by the same scanner pico-init uses for unit files. A
malformed line skips that line, not the file. A key in a known section that
netd does not implement, and any unknown section, is accepted and dropped with
a debug-level log message; the file still loads. An assignment before the
first section header is dropped with a warning. A value that is invalid for an
implemented key is dropped with a warning and the key keeps its default.

Booleans accept `1`, `yes`, `y`, `true`, `t`, `on` and `0`, `no`, `n`,
`false`, `f`, `off`, case-insensitively.

### [Match]

| Key | Meaning |
| --- | --- |
| `Name=` | Space-separated list of `fnmatch(3)` globs matched against the interface name. A leading `!` excludes. An empty `Name=` clears the list. |

`Name=` is the only match key. A file without `Name=` matches nothing; there
is no unconditional catch-all. A glob starting with `!` vetoes any interface
it matches, and a list of only `!` globs matches every other interface. Other `[Match]` keys (`MACAddress=`, `Driver=`,
`Type=`, `Host=` and so on) are not implemented, and a file using them
matches on `Name=` alone, or not at all if it has none.

### [Network]

| Key | Values | Behaviour |
| --- | --- | --- |
| `DHCP=` | `no`, `ipv4`, `ipv6`, `yes` (also any other boolean spelling, case-insensitive) | `yes` and `ipv4` start the DHCPv4 client. `ipv6` parses and does nothing. `yes` is IPv4 only in practice. Default `no`. |
| `Address=` | `a.b.c.d/nn` or an IPv6 address with `/nn` | Static address, shorthand for an [`[Address]`](#address) section. Each line is its own address, and an empty assignment clears the addresses collected so far. A value without a prefix length is rejected. |
| `Gateway=` | IPv4 address | Static default route, at the kernel's metric 0. A default route with another metric, or through an IPv6 gateway, is a [`[Route]`](#route). |
| `DNS=` | IPv4 and IPv6 address literals, space-separated | Written to `/etc/resolv.conf` in file order; a link-local IPv6 server is written with the link's interface. A host name or a `%scope` is rejected: netd has no resolver. |
| `NTP=` | IPv4 and IPv6 address literals, space-separated | SNTP servers. A link-local IPv6 server takes its interface by name or index, as `fe80::1%eth0` or `fe80::1%2`; without one it is asked on each link the file is applied to. A host name, `::`, a multicast or an IPv4-mapped address, and a `%ifname` on any other address are rejected. |
| `IPv6AcceptRA=` | boolean | Take addresses and routes from IPv6 router advertisements; see [IPv6 router advertisements](#ipv6-router-advertisements). Unset, it is on unless the link forwards IPv6. |
| `IPv6Token=` | as `[IPv6AcceptRA] Token=` | Legacy spelling of `Token=`. |
| `IPv6SendRA=` | boolean | Send IPv6 router advertisements on the link, with the prefixes of the [`[IPv6Prefix]`](#ipv6prefix) sections; see [Sending IPv6 router advertisements](#sending-ipv6-router-advertisements). Default no. |
| `IPv6Forwarding=` | boolean | Value of `/proc/sys/net/ipv6/conf/<link>/forwarding`. Unset, netd writes 1 on a link that sends router advertisements and leaves it alone otherwise. |
| `DHCPServer=` | boolean | Run a DHCPv4 server on the link. Default no. |
| `LLDP=` | boolean, `routers-only` | Receive LLDP neighbour announcements. Default no. |
| `EmitLLDP=` | boolean, `nearest-bridge`, `non-tpmr-bridge`, `customer-bridge` | Transmit LLDP to the given group address. `yes` means `nearest-bridge`. Default no. |

For `DNS=` and `NTP=` an invalid token is dropped and the remaining tokens
on the line are kept, and values accumulate across lines. An empty
assignment clears the list. A list holds at most 128 entries; the rest are
ignored with a warning.

A lease's router is the first non-zero entry of option 3. When it lies
outside the leased address and netmask, netd first adds a link-scope host
route to it, and removes that route together with the default route. A
renewed lease without a router removes the default route a lease installed.

On a link with both `Gateway=` and DHCP, a lease's router replaces the
`Gateway=` route, and a reload keeps it. A router at the `Gateway=` address
leaves that route as it is, at metric 0, and a renewed lease without a
router, or a lost lease, puts the `Gateway=` route back. A `Gateway=` that
cannot be added yet, such as one with no `Address=` in its subnet, is logged
and does not stop the DHCP client; a lease adds it once the leased address
puts it in reach, unless the lease names a different router.

A new address in the same subnet as the old one, from a lease or a changed
`Address=`, is put in after the old one is deleted. Deleting a link's last
address makes the kernel drop its routes, so netd removes the default route
first and adds it again for the new address. Deleting the primary address of
a subnet also deletes the other addresses of that subnet, so after any IPv4
delete netd sends the remaining addresses of the subnet and the default route
again; whatever is still there is left as it is.

Each link has one default route, whether from `Gateway=` or from a lease,
besides any default routes from [`[Route]`](#route), and the kernel prefers
the lowest metric. Metrics follow `systemd-networkd`.
A lease's default route uses `[DHCPv4] RouteMetric=`, 1024 when it is unset,
the same on every link. `Gateway=` ignores `RouteMetric=` and has no metric
of its own, so its route gets the kernel's 0, as a `systemd-networkd`
`Gateway=` without `Metric=` does.

Routes at the same metric on different links coexist, and each is removed on
its own; no preference between them is documented. A host route to an
off-subnet router uses the same metric as its default route. The kernel's
prefix route for the leased address gets the lease's metric too: netd sends
it with the address as `IFA_RT_PRIORITY`, as `systemd-networkd` does. The
prefix route of an address from `Address=` or `[Address]` uses that
section's `RouteMetric=`; without one the kernel uses 0 for an IPv4 address
and 256 for an IPv6 address, as with `systemd-networkd`.

Two differences from `systemd-networkd` remain. It adds the host route to a
lease's router even when the router is inside the leased subnet, where netd
adds it only for a router outside. It also keeps a `Gateway=` route at 0
beside a lease's default route at `RouteMetric=`, where netd lets a lease's
router replace `Gateway=` as described above. A `[Route]` default route is
kept beside a lease's, as in `systemd-networkd`.

A route is added next to existing ones, never over them, and netd removes
only the routes it recorded adding. A netd that exits without its teardown,
killed by `SIGKILL` or the OOM killer, leaves its default and host routes in
the kernel, and the next netd does not know about them. A stale route at the
same router and metric is taken over as the new netd's own. One at another
router or metric stays beside the new route, and is preferred to it when its
metric is lower, until it is deleted by hand or the link goes away.

### [Address]

An `[Address]` section describes one address; a file can have several, and
`Address=` lines in `[Network]` are the same thing in short form. Entries are
kept in file order, IPv4 and IPv6, at most 16 per file; over that one warning
is logged and the rest are ignored.

| Key | Values | Behaviour |
| --- | --- | --- |
| `Address=` | `a.b.c.d/nn` or an IPv6 address with `/nn` | The address. A section without it is dropped with a warning. An empty assignment clears `Address=` and `Peer=` of the section. |
| `Peer=` | address of the same family | Point-to-point peer. Only the address is read; the prefix length is that of `Address=`. A peer of the other family drops the entry. |
| `Label=` | up to 15 characters | IPv4 address label. Ignored with a warning on an IPv6 address. |
| `RouteMetric=` | unsigned decimal | Metric of the prefix route the kernel adds for the address. Default 0 for IPv4, 256 for IPv6. |
| `PreferredLifetime=` | `forever`, `infinity`, `0` | `0` marks the address deprecated. The valid lifetime is always forever. |
| `Scope=` | `global`, `site`, `link`, `host`, `nowhere`, 0 to 255 | Default `host` for 127.0.0.0/8 and `::1`, `link` for 169.254.0.0/16 and `fe80::/10`, otherwise `global`. |
| `DuplicateAddressDetection=` | `ipv4`, `ipv6`, `both`, `none` | Only IPv6 detection has an effect: without it an IPv6 address is added with `nodad`. Default on for IPv6. The boolean spellings keep their `systemd-networkd` meaning, where `yes` turns detection off. |
| `AddPrefixRoute=` | boolean | `no` adds the address without its prefix route. Default yes. |

A null address, which `systemd-networkd` replaces with one from an address
pool, is dropped with a warning. When two entries name the same address (an
IPv4 address with its prefix length, an IPv6 address on its own) the later
one wins. Values that fail to parse keep the earlier value, as for
`RouteMetric=` in `[DHCPv4]`.

A reload sends only what changed. An entry that is unchanged makes no netlink
write; a changed lifetime or prefix route metric is sent in place (for IPv6
also the peer and the flags); any other change deletes the address and adds it
again. An IPv4 address that leaves a subnet where a new address arrives is
deleted before the new one is added, and every other delete comes after the
adds. netd removes only addresses it added: an address put on the link by
something else stays through a reload and when netd stops, where
`systemd-networkd` removes it unless `KeepConfiguration=` says otherwise.

Static addresses and a lease's address coexist. A lease adds its address
beside the static ones, and losing the lease or turning `DHCP=` off removes
only the lease's address. An address that is both static and leased is kept as the
static entry set it and is removed when neither names it any more.

IPv6 addresses are skipped, with one warning per link, on a kernel without
IPv6. An IPv6 address that the kernel refuses because IPv6 is disabled on the
link is a warning, repeated only after an IPv6 address was accepted on the
link in between, and does not fail the link. A link taken down loses its IPv6
addresses in the kernel; the next event for the link adds them again. The
DHCP server serves from the first IPv4 entry, and LLDP advertises the lease
address, or the first static IPv4 address without a lease.

### [Route]

A `[Route]` section describes one route in the main table; a file can have
several, IPv4 and IPv6, at most 16 per file. Over that one warning is logged
and the rest are ignored. `Gateway=` in `[Network]` is not one of them: it
keeps the single default-route slot described above.

| Key | Values | Behaviour |
| --- | --- | --- |
| `Destination=` | `a.b.c.d/nn`, an IPv6 prefix, or a bare address for a host route | Masked to its prefix. Without it the route is a default route. |
| `Gateway=` | IPv4 or IPv6 address | Next hop. An empty assignment clears it. A section with only `Gateway=` is a default route. |
| `Metric=` | unsigned decimal | Metric of the route; the kernel prefers the lowest. Default 0 for IPv4 and 1024 for IPv6, which is what the kernel gives an IPv6 route at 0. Plain decimal only, as `RouteMetric=`. |
| `GatewayOnLink=` | boolean | `yes` adds the route with `onlink`, so the gateway need not lie in a subnet of the link. Without the key it is `yes` when there is a gateway and the file has no static address, with a warning, and `no` otherwise. |
| `PreferredSource=` | address | Source address for traffic on the route. An empty value or `no` unsets it. |
| `Scope=` | `global`, `site`, `link`, `host`, `nowhere`, 0 to 255 | IPv4 only. Default `link` without a gateway, `global` with one. Ignored with a warning on an IPv6 route. |

The family comes from `Destination=`, `Gateway=` and `PreferredSource=`, which
must agree; a section that mixes IPv4 and IPv6 is dropped with a warning. A
section with none of the three is dropped too, with the `systemd-networkd`
warning "[Route] section without Gateway=, Destination=, Source=, or
PreferredSource= field configured". That is what happens to the `Metric=` of a
`[Route]` section that holds nothing else: it is a no-op and never a metric on
some other route.

A section that has a key which changes what the route is, because netd cannot
keep that meaning, is dropped whole with a warning, since installing a
different route than asked is worse than installing none. Those keys are
`Table=` other than `main` or 254, `Type=` other than `unicast`, `Source=`,
`MultiPathRoute=`, `NextHop=`, and `Gateway=` set to `_dhcp4`, `_ipv6ra` or
`_dhcp`. The other keys, `Protocol=`, `IPv6Preference=`, `MTUBytes=`,
`HopLimit=`, `InitialCongestionWindow=` and the rest of the tuning keys, are
dropped at debug level and the route is installed. When two sections give the
same route the later one wins. Values that fail to parse keep the earlier
value; unlike `[Address]`, an empty `Metric=` or `Scope=` is such a value.

A `[Route]` default route is an ordinary entry. It stays beside a lease's
default route and is never replaced by it, and a lost lease takes only the
lease's route. A `[Route]` and `Gateway=` that name the same gateway at the
same metric are one kernel route with two owners, which is deleted when both
have let go, as long as both are added the same way. In a file with no static
address a `[Route]` gateway is added `onlink` and `Gateway=` is not, which
makes two kernel routes that a delete does not tell apart; set
`GatewayOnLink=no` on the `[Route]`, or name the gateway once.

A reload sends only what changed. A route that is unchanged makes no netlink
write; for a changed route the new one is added before the old one is
deleted, except for an IPv4 route at metric 0, which goes first because a
delete at metric 0 matches any metric. netd removes only routes it added: one
put on the link by something else stays through a reload and when netd stops.
Removing a section, or losing the link's match, deletes the routes netd
added.

The kernel refuses a route whose gateway no address of the link reaches. netd
keeps the entry, logs one warning, and tries again after every address or
lease change, so a gateway that a lease's address, or an address added by a
reload, puts in reach is installed then. A link with `DHCP=` off and such a
route is `failed`, as it is for an unreachable `Gateway=`. Deleting an IPv4
address makes the kernel drop routes that went through it, so after any IPv4
delete netd sends the installed IPv4 routes again, with the rest of the
subnet and the default route. A link taken down loses its routes in the
kernel, and the next event for the link adds them again. IPv6 routes are
skipped, with one warning per link, on a kernel without IPv6.

### [DHCPv4]

| Key | Default | Behaviour |
| --- | --- | --- |
| `UseDNS=` | yes | Use option 6 for `/etc/resolv.conf`. |
| `UseNTP=` | yes | Use option 42 as SNTP servers. |
| `UseTimezone=` | yes | Apply option 101 as the system time zone. |
| `RouteMetric=` | 1024 | Metric of the lease's default route, of its router's host route and of the leased address's prefix route. Unsigned decimal, 0 to 4294967295. |

`UseTimezone=` defaults to yes, where `systemd-networkd` defaults to no. An
explicit `UseTimezone=no` is honoured. See
[INCOMPATIBILITIES.md](INCOMPATIBILITIES.md) for the other differences.

`RouteMetric=` accepts plain decimal only. A sign, a `0x`, `0b` or `0o`
prefix, a leading zero, trailing text, an empty value or a value above
4294967295 is rejected with a warning and the earlier value, if any, stays;
`systemd-networkd` would read some of these in another base. A changed
`RouteMetric=` moves the lease's routes, the prefix route included, on the
next reload; the address is sent again with what is left of the lease.

`[DHCP] RouteMetric=` is read as the legacy spelling of the same key. A
`[DHCPv4]` value wins over it in whichever order the two appear. `[DHCP]` is
read for this key only; its other keys are dropped. `RouteMetric=` in
`[IPv6AcceptRA]` is a different key and never sets it.

### [IPv6AcceptRA]

| Key | Default | Behaviour |
| --- | --- | --- |
| `UseGateway=` | yes | A default route through each router that announces a router lifetime. |
| `UseOnLinkPrefix=` | yes | An on-link route for each prefix with the L flag. |
| `UseAutonomousPrefix=` | yes | A SLAAC address for each /64 prefix with the A flag. |
| `UseDNS=` | yes | RDNSS servers into `/etc/resolv.conf`. Independent of `[DHCPv4] UseDNS=`. |
| `UseDomains=` | no | `yes` puts DNSSL domains on the `search` line. `route` is treated as `no`: `resolv.conf` has no routing-only domains. |
| `UseMTU=` | yes | The advertised MTU as the link's IPv6 MTU, when it is between 1280 and the link MTU. |
| `RouteMetric=` | 512:1024:2048 | Metric of the routes from a router of high, medium and low preference. One number sets all three; three, separated by colons, must be strictly increasing. Plain decimal only. A rejected value keeps the earlier one. |
| `Token=` | EUI-64 on Ethernet, `prefixstable` otherwise | How the interface identifier of a SLAAC address is made: `eui64`, `static:ADDRESS` (or a bare address; its low 64 bits are used and must not be zero) or `prefixstable` (RFC 7217). A later line replaces an earlier one and an empty value restores the default. |

`systemd-networkd` keeps several tokens per link; netd keeps one. The
`prefixstable` forms with a prefix filter or a secret key are ignored with a
warning. The `prefixstable` identifier is the one `systemd-networkd` makes for
the same machine ID, interface name and hardware address, so a board keeps its
addresses when it moves from `systemd-networkd` to netd, except on a wireless
link, where `systemd-networkd` also hashes the SSID. Without a machine ID,
`prefixstable` falls back to EUI-64 where the link has a 6 byte hardware
address and makes no address otherwise.

### [IPv6SendRA]

Read only with `IPv6SendRA=yes`. Repeated sections are one set of keys.

| Key | Default | Behaviour |
| --- | --- | --- |
| `RouterLifetimeSec=` | 1800 | Router lifetime of the advertisements, a time span. 0 announces no default route; a non-zero value below 4 s is raised to 4 s and one above 9000 s, `infinity` included, is lowered to 9000 s, each with a warning. A fraction of a second is rounded up. An empty value restores the default. |
| `DNS=` | empty | IPv6 servers to announce (RDNSS, RFC 8106), space-separated, accumulating across lines; an empty value clears the list. `_link_local` stands for the link's own link-local address. `::` and other tokens that are not an IPv6 server address are skipped with a warning. At most 8; the rest are ignored with a warning. |
| `EmitDNS=` | yes | `no` sends no RDNSS option. |

Without `DNS=`, the IPv6 servers of `[Network] DNS=` are announced, except
null, link-local and loopback addresses. Servers are announced with a
lifetime of 3600 s.

Time spans are a bare number of seconds, `infinity`, or numbers with units
`us`, `ms`, `s`, `m`/`min`, `h`/`hr` and `d` (with the long spellings
`usec`, `msec`, `sec`, `second`, `minute`, `hour`, `day` and their plurals),
summed, as `1h 30min` or `1 h 30 min`.

### [IPv6Prefix]

One section per advertised prefix, read only with `IPv6SendRA=yes`. Each
section, in the file or in a drop-in, is its own prefix.

| Key | Default | Behaviour |
| --- | --- | --- |
| `Prefix=` | none | `address/length`; without a length it is a /128. Bits past the length are cleared. |
| `OnLink=` | yes | The L flag: hosts add an on-link route for the prefix. |
| `AddressAutoconfiguration=` | yes | The A flag: hosts form SLAAC addresses in the prefix, which needs a /64. |
| `ValidLifetimeSec=` | 3600 | Valid lifetime, a time span; `infinity` is sent as all ones. |
| `PreferredLifetimeSec=` | 1800 | Preferred lifetime, a time span; `infinity` is sent as all ones. |

A value that cannot be parsed, or a finite lifetime of 2^32 - 1 s or more,
drops the whole section with a warning naming the file and line. So does a
section without `Prefix=`, with a null, link-local or multicast prefix, with a
prefix length below 3, or with a preferred lifetime above its valid lifetime.
The same prefix in a later section replaces the earlier one; a prefix that
overlaps an earlier one with a different length is dropped. At most 8
prefixes are kept, the rest ignored with a warning.

`OnLink=no` with `AddressAutoconfiguration=yes` gives hosts addresses in the
prefix and sends all their traffic, also to other hosts in the prefix,
through the router. With `RouterLifetimeSec=0` as well, hosts have no route
for those addresses at all. netd adds no address or route for an advertised
prefix on its own side.

### Root qdisc

The kernel applies `net.core.default_qdisc` as the root qdisc of a link with
one tx queue only. A link with several tx queues gets `mq` as its root, with
the default on the per-queue children below it, unless the device is flagged
`IFF_NO_QUEUE` (veth, bonds, mac80211 Wi-Fi, bridges and similar): its root is
`noqueue` whatever the queue count. When a link comes up, netd
replaces the root with `RTM_NEWQDISC` (replace, `TCA_KIND` and an empty
`TCA_OPTIONS`) in one of two cases:

- The matching `.network` file has a `[FairQueueingControlledDelay]`,
  `[FairQueueing]` or `[CAKE]` section. The kind is `fq_codel`, `fq` or
  `cake`, on a link with any number of queues.
- Otherwise, if the link has more than one tx queue and its root is the
  kernel's `mq` (handle 0), the kind netd wrote to `net.core.default_qdisc`
  at startup. Without such a kind nothing is done.

A link without such a section keeps the root the kernel chose when it has one
tx queue or a root other than `mq`, such as the `noqueue` of a Wi-Fi interface
or a bond. A link that no `.network` file matches is never touched.

| Section | Kind |
| --- | --- |
| `[FairQueueingControlledDelay]` | `fq_codel` |
| `[FairQueueing]` | `fq` |
| `[CAKE]` | `cake` |

| Key | Default | Behaviour |
| --- | --- | --- |
| `Parent=` | `root` | Only `root` is installed. An empty value, `clsact`, `ingress` and a class or qdisc identifier drop the section with a warning. A later `Parent=` replaces an earlier one. |

As in `systemd-networkd`, a section with no key installs nothing; any key
of the section, such as `Parent=root`, makes it count. The kernel's defaults
apply to the qdisc; no tuning key is read. A second section with
`Parent=root` is dropped with a warning and the first in the file stays. A
`[QDisc]` section is not read: in `systemd-networkd` it holds `clsact` and
`ingress`.

The kernel's own default root has handle 0 and a qdisc made through
`RTM_NEWQDISC` gets a non-zero handle. netd replaces a root only when its
handle is 0 or is the handle of the qdisc netd installed, which it reads back
after installing. A root that something else set, with a different handle even
when it has the same kind, stays, whether it was there before netd started or
was set later. A reload and a link that stops matching remove only a qdisc netd
installed, with `RTM_DELQDISC`, which gives the link the kernel's default
again; on a link with several tx queues that default is `mq`, and the
multi-queue rule is applied to it at once. What netd installed is remembered
in memory, so after a restart of netd a root it installed earlier counts as
set by something else and is left as it is.

A kernel without the qdisc, or any other refusal, is logged as a warning and
does not fail the link. The refused kind is not sent again for that link
until a reload, so a link event such as a carrier change does not repeat the
warning.

`systemd-networkd` drops a section for good when a `Parent=` or a tuning
value in it is invalid, and one with only unknown keys installs nothing.
netd drops a section only for the `Parent=` value in force at the end of it;
a tuning key is never read, so its value is never checked.

### Example

```ini
# /etc/systemd/network/10-eth0.network
[Match]
Name=eth0

[Network]
DHCP=ipv4
LLDP=yes
EmitLLDP=nearest-bridge

# /etc/systemd/network/15-usb0.network
[Match]
Name=usb0

[Network]
Address=192.168.7.2/24
DHCPServer=yes
```

### Not implemented

Everything not listed above. Notably:

- DHCPv6 and prefix delegation: `DHCP=ipv6` parses and does nothing, and the
  M and O flags of a router advertisement are logged once at debug level.
- Of router advertisements: route information options (`UseRoutePrefix=`),
  redirects, PREF64, DNR, captive portals, `UseHopLimit=`,
  `UseReachableTime=`, `UseRetransmissionTime=`, the router, prefix and route
  allow and deny lists, `RouteTable=`, `QuickAck=`, `NetLabel=`, `NFTSet=`,
  temporary (privacy) addresses and `IPv6PrivacyExtensions=`, more than one
  token per link, and `DHCPv6Client=`.
- Of sending router advertisements: `[IPv6SendRA]` `RouterPreference=`,
  `HopLimit=`, `ReachableTimeSec=`, `RetransmitSec=`, `Managed=`,
  `OtherInformation=`, `Domains=`, `EmitDomains=`, `DNSLifetimeSec=`,
  `UplinkInterface=` and the home agent keys; `[IPv6Prefix]` `Assign=`,
  `Token=` and `RouteMetric=`; the `[IPv6RoutePrefix]`, `[IPv6PREF64Prefix]`
  and `[IPv6PrefixDelegation]` sections, `DHCPPrefixDelegation=` and
  `IPv6PrefixDelegation=`; the MTU option. With `IPv6SendRA=yes`, one of
  these set to anything but `systemd-networkd`'s default is a warning saying
  the advertisements do not carry it; otherwise it is dropped at debug level.
- `[Address]` keys `Broadcast=` (it is derived from the prefix), `HomeAddress=`,
  `ManageTemporaryAddress=`, `AutoJoin=`, `NetLabel=` and `NFTSet=`, null
  addresses taken from an address pool, and IPv4 address conflict detection.
- `[Match]` keys other than `Name=`; `.link` and `.netdev` files; virtual
  devices (bridges, VLANs, bonds).
- `[Route]` keys other than those above: policy routing tables, non-unicast
  types, source and multipath routes, `Protocol=`, route metrics such as
  `MTUBytes=`, and gateways taken from a lease or an advertisement.
- The `[DHCPServer]` section and its keys, so the
  DHCP server's pool, lease times and options cannot be configured, and
  `Domains=`, `Hostname=`, `MTUBytes=`, `Bridge=` and `RequiredForOnline=`
  have no effect.
- DHCPv4 client keys such as `UseRoutes=`, `UseHostname=` and
  `ClientIdentifier=`.
- DHCP server static leases, lease persistence across a netd restart, relay
  and DHCPINFORM.
- Queueing disciplines other than the root `fq_codel`, `fq` and `cake`: the
  other kind sections, `Handle=`, the tuning keys (`PacketLimit=`,
  `Bandwidth=` and the rest), `clsact` and `ingress`, classes and filters.
- `LinkLocalAddressing=` (the kernel makes the IPv6 link-local address),
  `IPv6DuplicateAddressDetection=`, `ConfigureWithoutCarrier=`,
  `ActivationPolicy=`.
- Host names in `DNS=` and `NTP=`.

Of what a DHCP lease carries, netd applies the address, the first router
(option 3) as the default route, DNS, the domain name as a `search` line, NTP
servers and the time zone. The host name, static and classless routes and the
MTU are not applied.

## DHCPv4 client

The client requests options 1 (subnet mask), 3 (router), 6 (DNS), 12 (host
name), 15 (domain name), 42 (NTP) and 101 (time zone). Option 100 (POSIX
time zone) is not used. A lease is applied by a direct function call, in this
order:

- Address, with the lease time as the kernel address lifetime, beside any
  static addresses. A renewal of the same address refreshes the lifetime in
  place. A changed address in the same subnet is replaced delete-first; a
  changed subnet is replaced add-first.
- A default route through the first router.
- `/run/netd/leases/<ifindex>`.
- `/etc/resolv.conf`, when `UseDNS=` allows.
- SNTP servers from option 42, when `UseNTP=` allows.
- The time zone from option 101, when `UseTimezone=` allows.

When a lease expires, is NAKed or is declined, netd removes the lease's address
and default route, puts back a static `Gateway=` if the file has one, and the
client starts a new DISCOVER cycle by itself. Static addresses stay. A reload that
turns `DHCP=` off stops the client and forgets the lease, removing
`/run/netd/leases/<ifindex>`; turning it back on starts without a lease. When
netd starts and finds `/run/netd/leases/<ifindex>`, the client first asks for
that address by name (INIT-REBOOT).

The client identifier uses an IAID hashed from the MAC address. A board moved
from `systemd-networkd` therefore presents a different client identifier on
the same interface, and a DHCP server keyed on it may hand out a different
address.

## DHCPv4 server

`DHCPServer=yes` starts a server on the link. It needs an IPv4 `Address=`; the
first one is the server address and the advertised router, and the pool is the
rest of that subnet, excluding the network and broadcast addresses and the
server address. The default lease time is one hour and the maximum is twelve
hours. The IPv4 entries of `DNS=` and `NTP=` of the same file are offered to
clients as options 6 and 42.

Leases live in memory and are forgotten when netd restarts; a client
asks again. A request with a non-zero `giaddr` is rejected. Offering the same
address to a client that DISCOVERs twice is done by hashing the client
identifier into the pool, without remembering anything.

If `DHCPServer=yes` is set without an IPv4 `Address=`, the link goes to `failed`.

## IPv6 router advertisements

On a link where `IPv6AcceptRA=` is in effect, netd solicits and receives
router advertisements itself and installs what they announce. The kernel's
own handling is switched off with `accept_ra=0` on every link a `.network`
file matches, also where netd does not take advertisements, as
`systemd-networkd` does, so the kernel and netd never install the same routes
at different metrics. The setting is not restored when netd stops. A kernel
that refuses the write (a read-only `/proc/sys`) is reported once per link.

`IPv6AcceptRA=` unset means on, unless
`/proc/sys/net/ipv6/conf/<link>/forwarding` is set. It is never on for
loopback, for a link without multicast, or on a kernel without IPv6.

Router solicitations start once the link has carrier and its link-local
address has passed duplicate address detection: one after a random delay of
up to 1 s (RFC 4861 6.3.7), then after 4 s, doubling up to an hour with 10%
jitter (RFC 7559), until an advertisement with a router lifetime arrives. An
advertisement is used only when its hop limit is 255, it arrived on the link
and its source is link-local (RFC 4861 6.1.2); one with a zero-length or
overrunning option is dropped whole, and a malformed option is skipped on its
own. At most 16 advertisements are read per wakeup.

What is installed, each with protocol `ra` and the metric of
`[IPv6AcceptRA] RouteMetric=` for the router's preference (a reserved
preference counts as medium):

- a default route through each router with a non-zero router lifetime
  (`UseGateway=`), with the router's preference as `pref`;
- an on-link route for each prefix with the L flag (`UseOnLinkPrefix=`), at
  the metric of the router that last announced it;
- a SLAAC address for each /64 prefix with the A flag (`UseAutonomousPrefix=`),
  with `noprefixroute`;
- the MTU (`UseMTU=`), and the RDNSS servers and DNSSL domains in
  `/etc/resolv.conf`.

Routes carry what is left of their lifetime as their expiry and addresses as
their valid and preferred lifetimes, so the kernel removes them by itself if
netd is no longer running when they run out. An advertisement that changes
nothing writes nothing to the kernel; a route's expiry and an address's valid
and preferred lifetimes are each sent again only when the kernel's copy has
less than half of what was last sent left. An address therefore stays
preferred while advertisements arrive more often than every half of its
preferred lifetime. Options with a lifetime of zero are applied before the
others. A prefix lifetime of zero removes its on-link route at once, while
its address follows the two-hour rule of RFC 4862 5.5.3 e. Two routers of the
same preference get routes at the same metric, which the kernel joins into
one route with two next hops, as it does for `systemd-networkd`; a router
that leaves takes only its own next hop.

A [`[Route]`](#route) with the destination, gateway and metric of an
advertised route is the same kernel route, whatever its `onlink` and
preferred source. It stays while either of the two holds it and is deleted
when the last one lets go, whichever of them added it. Once a `[Route]` has
held it the kernel keeps it without an expiry, so it outlives netd if netd
stops while only the advertisement holds it.

A SLAAC address that fails duplicate address detection is made again with
the next RFC 7217 counter, up to three, when its token is `prefixstable`; with
any other token netd gives up on that prefix with a warning, until the prefix
goes away. A static IPv6 address that fails detection is reported once.

netd keeps at most 4 routers, 8 prefixes, 4 DNS servers and 4 search domains
per link, about 2 KiB; a new entry beyond that is ignored, with one warning,
until an entry expires. `systemd-networkd` keeps up to 64 of each.

Carrier loss forgets everything learnt on the link and removes what it
installed, as `systemd-networkd` does. So do `IPv6AcceptRA=no` on a reload,
the link losing its `.network` match, and the link going away. A reload that
changes only `[IPv6AcceptRA]` keys keeps what was learnt and applies the new
settings at once.

## Sending IPv6 router advertisements

With `IPv6SendRA=yes`, netd advertises itself as a router on the link: a
default router with the lifetime of `RouterLifetimeSec=`, the prefixes of the
`[IPv6Prefix]` sections, DNS servers, and the link's hardware address. Hosts
with SLAAC form addresses in the prefixes and route through netd's link-local
address. The link needs multicast and a non-zero 6-byte hardware address;
`IPv6SendRA=yes` on any other link is said once at info level and sends
nothing. Hop limit, reachable time and retransmit timer are 0 (unspecified),
the M and O flags are off, and the router preference is medium.

Advertisements go to `ff02::1` from the link-local address, once the link has
carrier and that address has passed duplicate address detection. The first
is sent at once, the next ones at random intervals of up to 16 s for the first
three, then between 200 s and 600 s, or up to the router lifetime when that is
shorter (RFC 4861 6.2.4). A router solicitation from the link (hop limit 255,
link-local or unspecified source, well-formed options) is answered with a
multicast advertisement within 0.5 s; two advertisements are always at
least 3 s apart, so a burst of solicitations gets one answer. Solicitations
from netd's own address are ignored.

A reload that changes the advertised content updates the running sender and
starts the fast first intervals again. A prefix that is no longer configured
is sent with zero lifetimes in the next three advertisements, so hosts
deprecate their addresses in it at once and drop its on-link route
(RFC 9096). A reload with the same content changes nothing on the wire.

When `IPv6SendRA=` goes off on a reload, the link loses its `.network`
match, or netd exits, one last advertisement with router lifetime 0 tells
hosts to stop using netd as a default router. Carrier loss stops the
advertisements without one.

`IPv6AcceptRA=` unset means off on an advertising link, as in
`systemd-networkd`; `IPv6AcceptRA=yes` takes advertisements from other
routers on the link while netd sends its own.

The kernel answers neighbour solicitations with the router flag only while
the link forwards, and a host stops using a default router whose neighbour
advertisement lacks that flag (RFC 4861 7.2.5). So netd writes 1 to
`/proc/sys/net/ipv6/conf/<link>/forwarding` on an advertising link, unless
`IPv6Forwarding=` says otherwise, and only when the value differs. Each 0 to
1 change makes the kernel remove the default routes it learnt from
advertisements in the whole namespace; netd installs the ones it took itself
again right after. When nothing asks for a value any more (a reload, a lost
match), netd writes back the value it found; at exit and when the link goes
away the value is left. `all/forwarding` and `default/forwarding` are never
written, so whether packets are forwarded between links stays a
system setting. A write the kernel refuses is a warning, once per link, and
the advertisements still go out.

The sender keeps at most 8 prefixes and 8 DNS servers per link.

## DNS: /etc/resolv.conf

netd writes `/etc/resolv.conf` directly, replacing it atomically with
a temporary file and `rename(2)`. The file is rebuilt from scratch whenever
any link's DNS state changes:

- Per link, in link order: the static `DNS=` addresses, then the lease's
  option 6 addresses unless `[DHCPv4] UseDNS=no`, then the RDNSS servers of
  the link's routers unless `[IPv6AcceptRA] UseDNS=no`. IPv4 and IPv6
  servers are listed together.
- Duplicates are removed and the list is capped at three `nameserver` lines.
- A link-local IPv6 server is written with its interface, as
  `nameserver fe80::1%eth0`; glibc reads the suffix as the interface.
- The `search` line holds the first lease's domain name (option 15), then
  the DNSSL domains of links with `[IPv6AcceptRA] UseDomains=yes`, without
  duplicates, at most six.
- When there is no nameserver and no search domain, the existing file is
  left alone. netd never replaces a working file with an empty one.

The first line is `# generated by netd -- do not edit`.

## Time

### SNTP

netd has one SNTP client. Its servers are the union of `[Network] NTP=` over
all loaded files (at startup and on reload) or, when a DHCP lease supplies
option 42 and `UseNTP=` allows, the servers from that lease; each source
replaces the list, so stale entries do not accumulate. At most eight servers
are kept. The client asks one server at a time, round-robin.

A server is an IPv4 or an IPv6 address. Each family has its own UDP socket;
the IPv6 one is opened when the first IPv6 server is asked, and a failure to
open it is reported once. A link-local server in `NTP=` is reached through
the interface its `%ifname` or index names or, without one, through each
link the file is applied to; each of those links is one of the eight
servers. A server whose interface is not there is left out. When a link
appears, is renamed, comes to match another file or goes away, and that
changes the servers `NTP=` gives, the list is rebuilt from `NTP=`; like a
reload, that replaces servers a DHCP lease put there until the lease is
applied again.

With `systemd-networkd`, `NTP=` and the lease servers of every link are
handed together to `systemd-timesyncd`, which resolves each one, so host
names work. netd takes address literals only, lets the last source replace
the list instead of joining them, and asks a link-local server without an
interface on each link of its file. It also checks the port of an IPv6 reply
and the interface of a link-local one, where `systemd-timesyncd` compares
the address only, as netd does for IPv4.

| Parameter | Value |
| --- | --- |
| Resync interval | 2048 s, fixed |
| Retry while unanswered | 10 s |
| Maximum root distance | 5 s |

A reply is discarded when any of these hold: shorter than the NTP header; no
request outstanding; not from the address asked (for an IPv6 server, also
port 123 and, for a link-local one, the interface); origin timestamp not
equal to the transmitted nonce; zero transmit timestamp; receive or transmit
time before 2026-01-01T00:00:00Z; leap indicator 3; stratum 0 or 16 and
above; version other than 3 or 4; mode other than server; root distance
above the maximum.

An accepted reply gives an offset by RFC 5905. An offset of 0.4 s or more
steps the clock with `clock_adjtime(ADJ_SETOFFSET)`; a smaller one is slewed.
netd does not write the RTC itself; with `STA_UNSYNC` clear, the kernel's
periodic RTC update does it. There is no poll-interval backoff, no
statistical filtering and no D-Bus interface.

### Clock floor

netd keeps `/var/lib/netd/clock`, an empty file whose modification time is
the time of the last accepted sync. At startup, if `CLOCK_REALTIME` is earlier
than the later of that time and 2026-01-01T00:00:00Z, netd sets it to that
time plus one second, so a board without a working RTC does not start in 1970.

### Time zone from DHCP

Option 101 is validated as a TZDB name (no leading `/`, no `..`) that exists
under `/usr/share/zoneinfo`, then installed by atomically replacing the
`/etc/localtime` symlink. An empty value or `UTC` removes the symlink. netd
then calls `tzset()` and passes the offset to the kernel with
`settimeofday()`; a failure of the kernel call is logged and ignored.
Processes that are already running pick the change up the next time glibc
re-stats `/etc/localtime`.

## LLDP

`LLDP=` receives and `EmitLLDP=` transmits, on one `AF_PACKET` socket per
link that is open only while at least one is enabled.

Receive follows a strict parser: ethertype 0x88cc, one of the three reserved
group addresses, a unicast non-zero source, and Chassis ID, Port ID and TTL as
the first three TLVs. A frame is accepted or rejected whole. `routers-only`
keeps neighbours with at least one enabled repeater, bridge, WLAN access
point, router, DOCSIS, C-VLAN, S-VLAN or TPMR capability, and neighbours that
send no capabilities TLV. At most 8 neighbours are held per link. When
the table is full, frames from unknown neighbours are dropped and the existing
ones stay until they expire. At most 16 frames are read per wakeup. Carrier
loss forgets all neighbours.

Transmit sends a frame every 30 s with a TTL of 120 s, and four frames one
second apart after carrier comes up or a new neighbour appears. Nothing is
sent while there is no carrier. A TTL 0 frame is sent when LLDP is turned off
on a link, when the link is deconfigured, and when netd stops. Frames carry:

- Chassis ID: a 32-character hash of the machine ID as a local identifier, or
  the MAC address when there is no machine ID.
- Port ID: the interface name.
- System name: the host name, when one is set.
- System description: the OS pretty name.
- Capabilities: station and router; router is marked enabled when IPv4
  forwarding is on.
- Management address: the lease's IPv4 address, else the first static IPv4 address, when the link has one.

## Files netd writes

The files under `/run/netd`, `/etc/resolv.conf` and `/etc/localtime` are
replaced atomically (temporary file or symlink and `rename(2)`). `/run/netd`
is tmpfs.

| Path | Content |
| --- | --- |
| `/run/netd/links/<ifindex>` | Link state, one `KEY=VALUE` per line. Written for every link. |
| `/run/netd/leases/<ifindex>` | The applied DHCP lease. Present while a lease is held. |
| `/run/netd/lldp/<ifindex>` | LLDP neighbours. Removed when the table is empty. |
| `/etc/resolv.conf` | See [DNS](#dns-etcresolvconf). |
| `/etc/localtime` | Symlink to the DHCP-supplied zone. |
| `/proc/sys/net/ipv6/conf/<link>/accept_ra` | `0` on every matched link; see [IPv6 router advertisements](#ipv6-router-advertisements). |
| `/proc/sys/net/ipv6/conf/<link>/mtu` | The advertised MTU, with `UseMTU=`. |
| `/proc/sys/net/ipv6/conf/<link>/forwarding` | `1` on a link with `IPv6SendRA=yes`, or the value of `IPv6Forwarding=`; see [Sending IPv6 router advertisements](#sending-ipv6-router-advertisements). |
| `/var/lib/netd/clock` | Mtime marks the last accepted SNTP sync. |

The formats are netd's own and stable; they are not `systemd-networkd`'s
state files.

### links/&lt;ifindex&gt;

```
IFNAME=usb0
STATE=configured
NETWORK=/etc/systemd/network/15-usb0.network
NETWORK_DROPIN=/etc/systemd/network/15-usb0.network.d/10-dns.conf
```

`STATE` is one of the following. `NETWORK` is omitted when no file matched;
`NETWORK_DROPIN` appears once for each drop-in applied, in the order applied.

| STATE | Meaning |
| --- | --- |
| `pending` | Seen on netlink, not yet matched. |
| `unmanaged` | No `.network` matched; netd leaves the link alone. |
| `configuring` | Matched; the link is up and static configuration applied, DHCP has no lease yet. |
| `configured` | Everything the file asked for is in the kernel. |
| `failed` | A step failed. Retried on `SIGHUP` or the next link event. |

### leases/&lt;ifindex&gt;

```
ADDRESS=192.168.1.23
PREFIXLEN=24
ROUTER=192.168.1.1
DNS=192.168.1.1 9.9.9.9
NTP=192.168.1.1
TIMEZONE=Europe/Amsterdam
LIFETIME=86400
T1=43200
T2=75600
```

An option the lease did not carry is an absent line, never an empty value.
`LIFETIME`, `T1` and `T2` are in seconds. `DNS` and `NTP` are space-separated.

### lldp/&lt;ifindex&gt;

The first line is `IFNAME=<name>`. Each following line is one neighbour,
`N` followed by space-separated `key=value` fields:

```
N expires=123456 src=00:11:22:33:44:55 scope=nearest-bridge chassis=4:00:11:22:33:44:55 port=5:ge-0/0/1 name=sw1 caps=0014 enabled=0004 mgmt=192.168.1.2
```

| Field | Content |
| --- | --- |
| `expires` | Expiry in seconds on the monotonic clock. |
| `src`, `scope` | Source MAC and the group address the frame arrived on. |
| `chassis`, `port` | `<subtype>:<id>`. |
| `descr`, `name`, `sysdescr` | Port description, system name, system description; present when set. |
| `caps`, `enabled` | Capability bit masks in hex, present when the frame has them. |
| `mgmt` | Management IPv4 address. |
| `vlan` | Port VLAN ID. |
| `mud` | MUD URL. |

Any byte outside printable ASCII, and `%` and `=`, is written as `%XX`.

## netctl

netctl reads kernel state (sysfs, `getifaddrs(3)`, `/proc/net/route`, an
rtnetlink query, `/etc/resolv.conf`) and the files above. It does not talk to
netd, so `list`, `status`, `lldp` and the other read-only verbs work when netd
is not running; `reload` and `reconfigure` need it. It is installed in
`bindir`. Colours follow `networkctl`'s rules: on for a terminal, off for
`NO_COLOR` or `TERM=dumb`, and forced by `SYSTEMD_COLORS`. Without a verb,
`list` runs. The verbs and options follow networkctl v262. Options may appear
before, between or after the verb and its arguments.

| Verb | Description |
| --- | --- |
| `list [PATTERN...]` | One line per interface. |
| `status [PATTERN...]` | System status, or detail for each matching interface. |
| `lldp [PATTERN...]` | Neighbours heard, optionally filtered by interface. |
| `label` | The kernel's IPv6 address label table. |
| `up DEVICE...`, `down DEVICE...` | Set or clear `IFF_UP`. |
| `delete DEVICE...` | `RTM_DELLINK`; the kernel refuses for anything that is not virtual. |
| `reload` | Send `SIGHUP` to netd. |
| `reconfigure DEVICE...` | Same signal; a reload re-applies every link, not just the named ones. |
| `cat FILE...`, `cat @DEVICE` | Print `.network` files, each after a `# path` line. |
| `mask FILE...`, `unmask FILE...` | Create or remove a `/dev/null` symlink, then reload netd. |
| `persistent-storage BOOL` | Parses the argument and does nothing; netd keeps no persistent state. |
| `dhcp-lease`, `renew`, `forcerenew`, `edit` | Refused. |

`PATTERN` is a shell glob matched against the interface name, its index and
its alternative names. A pattern without glob characters that matches no
interface is an error (`Interface "x" not found.`, exit 1); a glob may match
nothing. `DEVICE` is a name or an index. Devices are resolved before anything
is changed.

### Options

| Option | Behaviour |
| --- | --- |
| `-h`, `--help`, `--version` | As usual. |
| `--no-legend` | Drops the header and footer lines of `list`, `lldp` and `label`. |
| `-a`, `--all` | `status` shows every interface; with `--json`, `list` dumps all of them; `lldp` lists every capability in the legend. |
| `-s`, `--stats` | `status LINK` ends with the sysfs packet, byte, error, drop, multicast and collision counters. |
| `--json=pretty\|short\|off` | JSON output for `list`, `status` and `lldp`, see below. `--json=help` lists the formats. |
| `--no-reload` | `mask` and `unmask` do not signal netd. |
| `--runtime` | `mask` and `unmask` use `/run/systemd/network` instead of `/etc/systemd/network`. |
| `--no-pager`, `--no-ask-password`, `-l`, `--full`, `-n`, `--lines=N`, `--stdin`, `--drop-in=NAME` | Accepted and ignored: there is no pager, authentication, ellipsizing, journal or `edit`. `--lines` still rejects a non-number and `--drop-in` an empty name. |
| `--no-reconfigure` | Refused by `reload` (exit 1): netd cannot reload files without re-applying the links. Ignored by other verbs, as in networkctl. |

Errors are prefixed `networkctl:`. An unknown verb prints
`networkctl: Unknown command verb '<verb>'.`; that, a wrong argument count, an
unknown option, an unknown interface and every refused verb exit 1.

`dhcp-lease`, `renew`, `forcerenew` and `edit` print
`networkctl: '<verb>' is not supported: <reason>.` and exit 1. netd keeps no
DHCP message and cannot renew or force a renewal on demand, and a success
status would tell a script that a lease was renewed or a file edited. Edit the
file and run `reload` instead.

`cat` with no argument fails: netd has no `networkd.conf`. `cat` searches
`/etc/systemd/network`, `/run/systemd/network` and `/usr/lib/systemd/network`
in that order and skips a masked file. It prints the file only, not its
drop-ins. `@DEVICE` prints the `.network` file netd matched (`NETWORK` in
`links/<ifindex>`); `@DEVICE:link` and `@DEVICE:netdev` are errors because netd
reads neither. `mask` and `unmask` accept `.network`, `.netdev` and `.link`
names, refuse to mask over a real file in `/etc` (or in `/run` with
`--runtime`), and signal netd only for `.network` and `.netdev` files and only
when netd is running.

### list

```
IDX LINK TYPE     OPERATIONAL SETUP
  2 eth0 ether    routable    configured
  3 usb0 ether    no-carrier  configuring

2 links listed.
```

Column widths follow the content. `TYPE` is `bridge`, `loopback`, `ether` or
`other`. `OPERATIONAL` comes from `/sys/class/net/<if>/operstate`: `up` is
shown as `routable` when the link has an IPv4 or IPv6 address that is not
loopback or link-local, and as `carrier` otherwise; `down` is shown as
`no-carrier`; other kernel states are shown as they are. `SETUP` is `STATE`
from `links/<ifindex>`, or `unmanaged` when that file does not exist. The
trailer is always `N links listed.`, including for N = 1.

### status

Without an argument, the system view: the interface indices, the aggregate
`State` (`routable`, `carrier` or `no-carrier`), `Online state` (always
`unknown`), then `Address` (as `<addr> on <iface>`), `Gateway` (default routes
from `/proc/net/route`), `DNS` and `Search Domains` from `/etc/resolv.conf`,
and `NTP` collected from the `NTP=` lines of all lease files.

With patterns, or `-a`, the detail view of each matching interface, separated
by a blank line. Rows are omitted when netd or the kernel has no value for
them:

| Row | Source |
| --- | --- |
| `Network File` | `NETWORK` from `links/<ifindex>`, then one line per drop-in (`NETWORK_DROPIN`, in the order applied) drawn as a tree below it, as `networkctl status` does. |
| `State` | Operational state and, in parentheses, the setup state. |
| `Online state` | Always `unknown`. |
| `Type` | `bridge` (sysfs), otherwise from the ARPHRD value. |
| `Path` | A `ID_PATH`-style identifier derived from sysfs. |
| `Driver` | Basename of `device/driver`. |
| `Vendor`, `Model` | USB `manufacturer` and `product` descriptors. |
| `Alternative Names` | rtnetlink. |
| `Hardware Address` | sysfs. |
| `MTU` | rtnetlink, with `min` and `max` when reported. |
| `QDisc` | rtnetlink; the root qdisc as it is when `netctl` asks, which netd may have replaced, see [Root qdisc](#root-qdisc). |
| `IPv6 Address Generation Mode` | rtnetlink. |
| `Number of Queues (Tx/Rx)` | rtnetlink. |
| `Address` | `getifaddrs(3)`, without prefix length. |
| `Gateway` | Default routes on that interface. |
| `Connected To` | One line per LLDP neighbour in `lldp/<ifindex>`, see below. |
| `Rx Packets` ... `Collisions` | With `-s`: ten counters from `statistics/` in sysfs. |

Not shown, because netd computes none of it: `.link` and `.netdev` files,
activation policy, required-for-online, route domains and offered DHCP
leases.

### lldp

The columns are `LINK`, `SYSTEM-NAME`, `SYSTEM-DESCRIPTION`, `CHASSIS-ID`,
`PORT-ID`, `PORT-DESCRIPTION` and `CAPS`; an empty value is shown as `-`.
Below the table a legend names the capabilities some neighbour has (all of
them with `-a`), wrapped to `$COLUMNS` or the terminal width. The last line is
`N neighbor(s) listed.`, also for 0. `CAPS` has eleven positions, one letter
per capability or `.` when absent: `o` other, `p` repeater, `b` bridge, `w`
WLAN access point, `r` router, `t` telephone, `d` DOCSIS, `a` station, `c`
customer VLAN, `s` service VLAN, `m` TPMR. Rows are sorted by link index,
then system name. At most 256 neighbours are listed. Columns are never
ellipsized. Entries whose expiry has passed, such as those left by a netd
that is no longer running, are skipped, and so is a file whose `IFNAME` is not
what its ifindex is called now. Every string comes from the network and is
reduced to printable ASCII before it is shown.

`status` shows the neighbours of a link as `Connected To`, after `Gateway`
and only for a link that has any, read from that link's `lldp/<ifindex>` alone:
one line per neighbour, sorted like `lldp`, as `<system name> (<system description>) on port <port id> (<port
description>)`. The parenthesised parts are left out when empty, and a
neighbour without a system name is shown as `n/a`. The first line carries the
label, the others are indented under it. Strings are reduced as above, and runs
of spaces in them are squeezed to one, which the `lldp` columns do not do. A
missing `/run/netd/lldp` or an unreadable file is not an error. At most 256
neighbours are read.

### reload

Finds netd by scanning `/proc/<pid>/comm` for `netd` (there is no pid file)
and sends `SIGHUP`. It exits 1 with `networkctl: netd is not running` when no
such process exists, and 0 once the signal is sent. It does not wait for the
reload to finish. Copying a file into `/etc/systemd/network` and running
`netctl reload` is the whole reconfiguration interface; netd has no D-Bus or
Varlink API. `reconfigure` sends the same signal after checking that the named
devices exist.

### label

`LABEL` and `PREFIX/PREFIXLEN`, both right-aligned and sorted by label, from
an `RTM_GETADDRLABEL` dump. It fails with the kernel's error when the kernel
has no IPv6.

### JSON

`--json=short` prints one line, `--json=pretty` the indented form with
`"Key" : value` members, as networkctl does.

- `list` and `status` print `{"Interfaces": [...]}` for all interfaces, or
  when no pattern is given. With patterns, one object per matching interface
  is printed instead. `-a` selects all of them. An interface has `Index`,
  `Name`, `AlternativeNames`, `Type`, `Driver`, `Flags`,
  `KernelOperationalState` and its `...String`, `MTU`, `MinimumMTU`,
  `MaximumMTU`, `HardwareAddress` (an array of bytes), `AdministrativeState`
  (the setup state), `OperationalState` and `NetworkFile`. Members netd has no
  data for, such as addresses, DNS and DHCP details, are not emitted.
  An interface with LLDP neighbours also has `LLDPNeighbors`, an array of the
  same objects as the `Neighbors` array of `lldp`. networkctl has no such
  member: its `Neighbors` is the static neighbour table and its JSON output
  carries no received neighbours, only the text `status` shows them.
- `lldp` prints `{"Neighbors": [...]}`: one object per interface with
  `InterfaceIndex`, `InterfaceName` and a `Neighbors` array holding
  `ChassisID`, `PortID`, `PortDescription`, `SystemName`, `SystemDescription`,
  `EnabledCapabilities` and `VlanID` where present.
