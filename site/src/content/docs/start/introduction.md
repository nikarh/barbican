---
title: Introduction
description: What Barbican does, what it is made of, what it works with today, and what it doesn't do.
sidebar:
  order: 1
---

Barbican watches the logs of the services you expose to the internet and blocks the addresses that abuse them. Someone scanning for `.env` files, guessing SSH passwords or hammering your login portal gets banned in the firewall within a second, on the server and, if you want, on your router for the whole network. You see what every address tried and why it was banned in a web UI, which is also where you change the rules.

Reading logs, deciding, country and blocklist filtering and the UI are one program, the hub, with one configuration; a small edge applies its blocks on the server and on routers, so there are no jails, bouncers, dashboards or cron scripts to wire up yourself.

## How it fits together

```text
 log sources ──► parsers ──► rules ──► decisions ──► edge ──► firewall on this host
                                          │
                                          └──► edges ──► firewall on routers
```

The **hub** (`barbican`) reads logs, keeps the database, makes every decision and serves the UI. It needs no privileges and never changes the firewall: it runs in a container, or as the systemd service of the Debian and Arch packages. You run one hub: it is the single place where rules, lists, trust and counters live. If services run on several machines, ship their logs to the hub (see [Planning a deployment](/guides/deployment/)).

**Edges** (`barbican-edge`) apply the hub's blocks. One runs on the hub's own host and follows it through a unix socket the hub creates; others run where packets enter your network, typically a router or the box that terminates TLS for your sites, and follow it over TLS. They hold a copy of what the hub blocks and drop those packets in their own kernel. They read no logs and make no decisions.

The **UI** is served by the hub, which answers only your reverse proxy, after it authenticated the user: requests that didn't come through it are refused.

## Pluggable parts and what exists today

Each stage has a small interface, and the pieces below are the implementations that exist today. Adding a new log format, log store or firewall means adding one more of them; the rest of Barbican doesn't change.

| Part | What it does | Available today |
| --- | --- | --- |
| Log sources | Read lines and remember where they stopped | Docker containers (through the Docker API), files (followed across rotation), the systemd journal, VictoriaLogs, Loki and Quickwit queries, and what other machines send: syslog over TCP or TLS, the journal from `systemd-journal-upload` |
| Parsers | Turn a line into an event: an HTTP request, a login, an unknown user, a protocol probe | Traefik access logs, OpenSSH (and SFTP servers built on it), Authelia, Keycloak, authentik, SuperTokens, and a regular expression for any other log |
| Feeds | Lists fetched on a schedule, used to block, to allow, or as data for rules | Any URL with addresses or prefixes (one per line, CSV, JSON lines or a JSON document), networks by AS number, or user agents. A catalog of public lists: Spamhaus DROP, FireHOL, AbuseIPDB, IPnoise, ShadowWhisperer, blocklist.de, AI crawlers and AI user agents, search engines, uptime monitors, Cloudflare, Tor, hosting networks |
| Geolocation | Country and network of each address, for display, rules and country blocking | DB-IP Lite (downloaded monthly) or MaxMind GeoLite2 |
| Firewall backends | Keep the kernel's sets equal to what should be blocked | nftables (servers and OpenWrt), iptables with ipset (routers whose kernel has no nftables) |
| Edge platforms | Packaging and service integration on routers and hosts | Debian and Arch packages with a systemd service for Linux hosts, OpenWrt packages with LuCI pages, a tarball with an init script for Asuswrt-Merlin and similar firmware |
| History import | Run old logs through the rules as if read live | Timestamped log files, and the history of a source's log store |

Packages exist for Debian and Ubuntu (`.deb`, plus an apt repository), Arch Linux (`.pkg.tar.zst`, plus a pacman repository) and OpenWrt (`.apk` and `.ipk`), with `.tar.gz` archives of binaries linked against glibc and of static ones for any other Linux. Architectures are x86-64 and aarch64 for the hub, and x86-64, aarch64 and 32-bit ARM for edges. The hub's container image is published for amd64 and arm64.

## From a log line to a block

1. A source reads a line, and its parser turns it into an event, or skips it.
2. Rules match the event: by path, method, status, host, user agent, user name, whether a blocklist lists the address, and so on. A rule bans when an address reaches its threshold within its time window.
3. The hub records the event, keeps addresses people logged in from trusted, and picks a ban length from the rule and the policy (by country, network or blocklist, longer for repeat offenders).
4. The ban becomes an element of a kernel set with a timeout, on every edge, the one on the hub's host among them. The kernel lifts it when it expires, whether Barbican is running or not.

Allowed addresses (your allow list, allowing feeds, your LAN and container networks) are never banned, and logins keep their address trusted for a while, so you don't lock yourself out.

[How a log line becomes a ban](/internals/how-it-works/) goes through this in detail.

## What it doesn't do

- It doesn't inspect traffic. It only sees what services log, so an attack that leaves no log line goes unnoticed. A [regular expression source](/guides/sources/#a-log-without-a-parser) covers logs it has no parser for.
- It isn't a general firewall. Each edge owns one table that drops packets from what it blocks and leaves the rest of your rules alone.
- It doesn't protect your bandwidth from floods. Packets are dropped when they reach the host or router, after they crossed your uplink.
- It has no user accounts. Whoever reaches the UI controls it, which is why the UI is only reachable through your reverse proxy's authentication.
- It runs on Linux only, and it is a young project with one maintainer and no shared threat intelligence of its own. [Compared with other tools](/start/comparison/) covers where other tools are a better fit.

Next: the [quick start](/start/quick-start/).
