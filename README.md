# Barbican

[![CI](https://github.com/nikarh/barbican/actions/workflows/ci.yml/badge.svg)](https://github.com/nikarh/barbican/actions/workflows/ci.yml)
[![Docs](https://img.shields.io/badge/docs-barbican.arhipov.net-b5832a)](https://barbican.arhipov.net/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE-MIT)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE-APACHE)

Barbican reads your servers' logs, decides with rules which addresses are abusing your services, and blocks them in
the kernel, on the server and on your router. Countries and public blocklists can be blocked as a whole. A web UI shows
what every address tried and why it was banned, and is where rules, ban lengths, countries and lists are edited. The
hub decides, with one configuration file and a SQLite database; a small edge, `barbican-edge`, applies its blocks on
each machine that should block.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="site/src/assets/screenshots/overview-dark.webp">
  <img alt="Barbican's overview: bans and events of the last 30 days, recent bans, blocking, geolocation and feeds." src="site/src/assets/screenshots/overview-light.webp">
</picture>

```text
 server logs ─► hub: parse ─► rules ─► bans, trust ─► SQLite
 (local, or shipped       │      (no privilege, on the host or in a container)
  from other servers)     ├─► unix socket ─► barbican-edge ─► kernel firewall on this server
                          └─► TLS ─► barbican-edge ─► kernel firewall on routers
```

Each part is an interface with a few implementations today:

| Part | Today |
| --- | --- |
| Log inputs | Docker API, files (followed across rotation), the systemd journal, VictoriaLogs, Loki and Quickwit queries, syslog over TCP/TLS, systemd-journal-upload |
| Parsers | Traefik, nginx, Caddy, HAProxy, OpenSSH, Authelia, Keycloak, authentik, SuperTokens, regular expressions |
| Lists | Countries and continents (DB-IP), Spamhaus DROP, FireHOL level 1, blocklist.de, Tor exits, Cloudflare's ranges (to allow), any URL |
| Firewalls | nftables on Linux servers and OpenWrt; iptables with ipset on firmware without nftables (Asuswrt-Merlin) |
| Packages | Debian, Arch, archives of binaries linked against glibc and of static ones (x86_64, aarch64); OpenWrt with LuCI pages (armv7, aarch64, x86_64); the hub as a container image |

The hub decides and never changes a firewall; `barbican-edge` applies its blocks, on the hub's host through a unix
socket, and on routers over TLS with a pinned certificate, with a token each. The hub serves its UI only to your
authenticating reverse proxy. [Compared with other tools](https://barbican.arhipov.net/start/comparison/) explains how it relates with fail2ban, CrowdSec
and others.

## Install

Packages for Debian, Ubuntu and Arch Linux, `.tar.gz` archives of the hub and the edge linked against glibc 2.28 or
later and of static builds for any Linux (x86_64 and aarch64; the static hub uses
[mimalloc](https://github.com/microsoft/mimalloc) in place of musl's allocator, tunable with its
[environment variables](https://microsoft.github.io/mimalloc/environment.html)), and edges
for OpenWrt and Asuswrt-Merlin are in each [release](https://github.com/nikarh/barbican/releases), with signed checksums
(key [`docs/signing-key.asc`](docs/signing-key.asc), `2DED94B14E12F49939656D6611E3B0A85A53607A`), SBOMs and signed
build attestations ([Verifying downloads](https://barbican.arhipov.net/install/verifying/)). See
[Installation](https://barbican.arhipov.net/install/overview/), then the
[Quick start](https://barbican.arhipov.net/start/quick-start/).

Try it first without touching the firewall: an edge with `option dry_run '1'` follows the hub and reports what it would
block, and changes nothing.

## Documentation

The [documentation site](https://barbican.arhipov.net/) has a version for each release. Good places to start:

- [Introduction](https://barbican.arhipov.net/start/introduction/), [Compared with other tools](https://barbican.arhipov.net/start/comparison/) and [Quick start](https://barbican.arhipov.net/start/quick-start/)
- [Planning a deployment](https://barbican.arhipov.net/guides/deployment/): where each part runs so that blocks work
- [Sources and parsers](https://barbican.arhipov.net/guides/sources/), [Rules and policy](https://barbican.arhipov.net/guides/rules/), and [Countries, blocklists and allow lists](https://barbican.arhipov.net/guides/feeds/)
- [The web UI](https://barbican.arhipov.net/guides/ui/), [Behind a reverse proxy](https://barbican.arhipov.net/guides/reverse-proxy/), and [Importing old logs](https://barbican.arhipov.net/guides/import/)
- [Edges](https://barbican.arhipov.net/edge/overview/)
- [Configuration](https://barbican.arhipov.net/reference/configuration/), [command line](https://barbican.arhipov.net/reference/cli/) and [resource use](https://barbican.arhipov.net/reference/resources/)
- How it works: [the engine](https://barbican.arhipov.net/internals/how-it-works/), [the firewall](https://barbican.arhipov.net/internals/firewall/), [hubs and edges](https://barbican.arhipov.net/internals/edge-link/), [the UI's protection](https://barbican.arhipov.net/internals/control-surface/) and [Security](https://barbican.arhipov.net/internals/security/)

## Contributing

See [Development](https://barbican.arhipov.net/project/development/) for building, testing and the end-to-end suites.

## Attribution and license

IP geolocation by [DB-IP](https://db-ip.com), under the
[Creative Commons Attribution 4.0 International License](https://creativecommons.org/licenses/by/4.0/), when
Barbican downloads its databases.

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
