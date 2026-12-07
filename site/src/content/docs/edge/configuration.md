---
title: Configuring an edge
description: Every option of an edge's UCI file, dry run, IPv6, the saved state, and routers without a clock.
sidebar:
  order: 2
---

Both edges read a file in UCI syntax: `/etc/config/barbican` for `barbican-edge` on OpenWrt (edited in LuCI too, see [LuCI pages](/edge/luci/)), `/etc/barbican/edge.conf` on a [Linux host](/edge/linux/) (`systemctl restart barbican-edge` after a change), `/jffs/barbican/barbican.conf` for `barbican-edge-ipset` on Asuswrt-Merlin, or any file with `--config <path>`. It has one `barbican` section and one `upstream` section per hub to follow. After a change, restart the edge (`/etc/init.d/barbican-edge restart`; on OpenWrt a change made in LuCI restarts it).

```text title="/etc/config/barbican"
config barbican 'main'
	option enabled '1'
	option dry_run '0'
	option lists '1'
	option ipv6 '1'
	option state '/etc/barbican/state'
	option persist_interval '0'

config upstream 'server'
	option url 'https://192.0.2.10:7380'
	option fingerprint '3F:A1:...'
	option token_file '/etc/barbican/server.token'

config upstream 'office'
	option url 'https://198.51.100.20:7380'
	option fingerprint 'SHA256:9C0E...'
	option token 'a-token-of-at-least-16-characters'
```

## The `barbican` section

| Option | Default | |
| --- | --- | --- |
| `enabled` | `1` | `0`: on OpenWrt the service doesn't start; when run anyway, the same as `dry_run '1'` |
| `dry_run` | `0` | `1`: follow the hubs and save their state, but change nothing in the firewall. See [Dry run](#dry-run) |
| `lists` | `1` | Also apply the hubs' blocked countries and blocking feeds, not only their bans and deny lists |
| `ipv6` | `1` with nftables, `0` with ipset | Block IPv6 too. See [IPv6](#ipv6) |
| `state` | `/etc/barbican/state` (`/jffs/barbican/state` for ipset) | Where the state is saved; the lists go next to it, as `<state>.lists` |
| `persist_interval` | `0` | Also save the state every this many seconds; `0`: only when the edge stops cleanly |
| `check_interval` | `60` | Seconds between checks whether another program changed the firewall, and writes of the status (with the drop counters) |
| `apply_interval_ms` | `300` | The least time between two updates of the firewall, in milliseconds. A change after a quiet moment is applied at once; the changes that follow within this time are applied together once it has passed, so a burst of bans costs the router a few updates rather than one per ban. Raise it on slow hardware (each update compares everything the hubs send with the kernel's sets); `0` on a fast one |
| `exempt` | | `list exempt '<net>'`, repeated: addresses and prefixes this edge never blocks, whatever its hubs send (they go into its allow set). Loopback, link-local and multicast addresses are never blocked anyway, nor a prefix that holds one |
| `max_blocks` | `500000` | The most bans and deny-list entries one hub may have this edge hold (and, apart, allows). See [Limits](#limits) |
| `max_listed` | `1000000` | The most country and blocklist prefixes one hub may have this edge load |
| `status` | `/var/run/barbican-edge.json` (`/tmp/barbican-edge.json` for ipset) | The status file, which `status` and the LuCI pages read |

With nftables (`barbican-edge`):

| Option | Default | |
| --- | --- | --- |
| `table` | `barbican` | The `inet` table it owns: up to 24 letters, digits, `_` and `-` |
| `priority` | `-190` | Of its prerouting chain: after connection tracking (-200), before NAT (-100) |
| `nft` | `nft` | The nft program (it needs JSON support, `nftables-json`) |

With iptables and ipset (`barbican-edge-ipset`):

| Option | Default | |
| --- | --- | --- |
| `prefix` | `barbican` | Of its sets' names |
| `chain` | `BARBICAN` | Its chain in the mangle table |
| `iptables`, `ipset` | `iptables`, `ipset` | The programs |
| `ip6tables` | `ip6tables` | With `ipv6 '1'` only |

## `upstream` sections

One per hub to follow; the section's name (`server` above) is how the edge calls the hub in its status.

| Option | |
| --- | --- |
| `url` | The hub's edge API: `https://<address>:<port>` (its `edge.listen`), or `unix:<path>` for a hub on the same host (its `edge.socket`) |
| `fingerprint` | With `https://`: SHA-256 of the hub's certificate, as `barbican edge-fingerprint` prints it: 64 hex digits, colons and a `SHA256:` prefix optional. Only that certificate is accepted |
| `uid` | With `unix:`: the user id the hub runs as. The kernel says which user made the socket; the edge speaks only to a socket made by this one, so a socket another program put in its place never gets the token |
| `token` or `token_file` | The token of an `[[edge.client]]` of the hub, or a file holding it |
| `enabled` | `0` leaves the hub out |

A hub on the same host, through its socket (TLS would add nothing there; see [On a Linux host](/edge/linux/)):

```text
config upstream 'local'
	option url 'unix:/run/barbican/edge.sock'
	option uid '65534'
	option token '...'
```

## Limits

An edge takes what its hubs send, but within limits of its own, so that a hub that goes wrong (or someone who controls it) can't do more than block and allow addresses: never this edge's `exempt` networks, never loopback, link-local or multicast addresses (a prefix that holds one is left out whole, as `0.0.0.0/0` is), and never more than `max_blocks` and `max_listed` allow. When a hub sends more, the edge keeps what that hub sent before, ignores its changes until it connects again, and says why: in its status, its log, LuCI, and the hub's **Settings → Edges**. Raise the limit and restart the edge if the hub really holds that much.

## Dry run

With `option dry_run '1'` the edge follows its hubs, keeps and saves their state, and reports what it would block, but changes nothing in the firewall: no table, no sets. Its status (and LuCI's status page, and the hub's **Settings → Edges**) says **dry run** and counts what would be blocked. To try an edge first, and to see what holding the lists costs the router in memory before they go into the kernel.

## IPv6

With `option ipv6 '0'` the edge tells its hubs that it doesn't load IPv6, and they send it none: neither bans of IPv6 addresses nor IPv6 list prefixes. On a router without IPv6, the country and blocklist ranges of IPv6 would take about as much kernel memory as IPv4's (about 250 bytes each on a 32-bit router; roughly 14 MB for Africa, Asia and South America), for nothing. See [Resource use](/reference/resources/).

A hub computes IPv6 list prefixes only once an edge that loads IPv6 connects: that edge gets its lists a moment later than the others after the hub starts, and from then on the hub keeps them up to date.

`barbican-edge` blocks IPv6 unless told not to; `barbican-edge-ipset` only with `option ipv6 '1'` (and `ip6tables`).

## Saved state

The edge saves what its hubs sent when it stops cleanly (a reboot, an upgrade, `stop`), in two compact binary files:

- `state`: each hub's bans and allows, 13 bytes a ban for IPv4 (about 320 KB for 25 000 bans);
- `state.lists`: each hub's country and blocklist prefixes (merged where they overlap or touch) and how many it sent, 5 bytes per prefix for IPv4 and 17 for IPv6, only the families it loads (about 500 KB for 100 000 IPv4 prefixes). Rewritten only when a list changed.

At boot the init script runs `barbican-edge restore` before the firewall and the network start: the saved blocks are in place while no hub is reachable yet. Once one is, it sends whatever changed since.

Nothing else is written to flash, which wears with every write. After a power cut the router starts from the last clean stop; `option persist_interval` (seconds) also saves that often, at the cost of writes.

## Routers without a clock

A router without a battery-backed clock boots in the past, until NTP sets the time. The edge counts the remaining time of bans from the hubs' clocks (each change says what the hub's clock was when it was sent), and the saved state from when it was saved: bans don't end early or late because the router's clock is wrong.

## Commands

```text
barbican-edge [--config <path>]   run
barbican-edge restore             put the saved blocks in place, then exit (at boot, before the network)
barbican-edge status              print the running edge's status (JSON)
barbican-edge remove              remove its firewall rules and sets, and with them every block
barbican-edge --version
```

The same for `barbican-edge-ipset`. On SIGTERM or SIGINT the edge saves its state and exits. Its log goes to standard error: the system log on OpenWrt (`logread -e barbican`), syslog as `barbican-edge` on Asuswrt-Merlin.
