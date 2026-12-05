---
title: Configuration
description: Every setting of /etc/barbican/config.toml, with its default.
sidebar:
  order: 1
---

`/etc/barbican/config.toml` (or `--config <path>`, or `$BARBICAN_CONFIG`) says where logs come from, and where the UI and the edge API listen. Rules, ban lengths, countries, the allow and deny lists and feeds are not here: they are edited in the UI and kept in the database.

Every table is optional, and unknown settings are an error. A change takes effect when the hub restarts (`systemctl restart barbican`). The packages install an example, [`dist/config.toml`](https://github.com/nikarh/barbican/blob/main/dist/config.toml), and keep your edits on upgrades.

```toml title="/etc/barbican/config.toml"
[database]
path = "/var/lib/barbican/barbican.db"

[ui]
listen = "0.0.0.0:8080"
trusted_proxies = ["172.30.0.2"]
user_header = "Remote-User"

[edge]
listen = "0.0.0.0:7380"
socket = "/run/barbican/edge.sock"
[[edge.client]]
name = "host"
token = "a token of at least 16 characters"
[[edge.client]]
name = "router"
token_file = "/etc/barbican/edge-router.token"

[geoip]
download = true

[[source]]
name = "traefik"
parser = "traefik"
docker = { container = "traefik" }
```

## database

| Setting | Default | |
| --- | --- | --- |
| `path` | `/var/lib/barbican/barbican.db` | The SQLite database. The edge API's self-signed certificate goes next to it |

## ui

Without `[ui]` there is no UI. The UI is full control over the hub and has no login of its own: it answers only your reverse proxy, which authenticates users. See [Behind a reverse proxy](/guides/reverse-proxy/).

| Setting | Default | |
| --- | --- | --- |
| `listen` | `0.0.0.0:8080` | The address the UI and its API are served on. The image's healthcheck asks port 8080 |
| `trusted_proxies` | | The reverse proxy's addresses or prefixes, such as `["172.30.0.2"]`: only requests from them are answered (`/healthz` answers anyone). Required |
| `user_header` | | A header the reverse proxy names the authenticated user in, such as `Remote-User`: requests without it, or with it empty, are refused |

`socket` and `socket_group`, a unix socket for `barbican ui-proxy`, are gone with it: a configuration that still has them is refused at start, with where to go instead.

## edge

The hub never changes a firewall: the edges that follow it apply its blocks, the one on its own host too. Without `[edge]` no edge can follow it, and nothing is blocked. See [Edges](/edge/overview/).

| Setting | Default | |
| --- | --- | --- |
| `listen` | | The address of the edge API for edges on other machines, TLS only, such as `0.0.0.0:7380` |
| `socket` | | A unix socket the edge API is served on too, without TLS, for an edge on the same host, such as `/run/barbican/edge.sock`. Anyone who can reach the socket may connect (mode 0666): its directory decides who can, a client's token who may follow. The edge checks that the socket belongs to the hub's user. At least one of `listen` and `socket` |
| `cert`, `key` | made on the first start | With `listen`: its TLS certificate and key (PEM), both or neither. Without them, a self-signed Ed25519 pair is made next to the database (`edge-cert.pem`, `edge-key.pem`); edges pin it by its fingerprint (`barbican edge-fingerprint`). A pair made earlier is kept: hubs made ECDSA P-256 ones before. To get an Ed25519 one, stop the hub, delete both files, start it, and give the edges the new fingerprint |
| `batch_interval_ms` | `200` | Milliseconds. A change after a quiet moment (a ban, a lift, an edit of a list) goes to the edges at once; the changes that follow within this time wait until it has passed and go together, so a burst costs a few updates rather than one per change. `0`: each at once |
| `client` | | `[[edge.client]]` tables, one per edge |

Each `[[edge.client]]`:

| Setting | |
| --- | --- |
| `name` | What the UI calls the edge |
| `token` or `token_file` | Its token, at least 16 characters, or a file holding it (trimmed) |

## firewall

Gone: the hub no longer changes the firewall, and refuses to start with `[firewall]` in its configuration. `barbican-edge` applies its blocks, with its own [table, priority and IPv6 options](/edge/configuration/); `batch_interval_ms` is under [`[edge]`](#edge) now. See [Upgrading from the hub's own firewall](/install/upgrading/).

## geoip

| Setting | Default | |
| --- | --- | --- |
| `country` | `/var/lib/barbican/dbip-country-lite.mmdb` | A country database in the MaxMind DB format: DB-IP's IP to Country Lite, or MaxMind's GeoLite2 Country |
| `asn` | `/var/lib/barbican/dbip-asn-lite.mmdb` | A network (ASN) database: DB-IP's IP to ASN Lite, or GeoLite2 ASN |
| `download` | `true` | Download DB-IP's free databases to these paths when missing, and again once a month. `false`: use the files as they are |

DB-IP's databases are licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/); the UI credits them.

## docker

| Setting | Default | |
| --- | --- | --- |
| `socket` | `/run/docker.sock` | The Docker API's unix socket, for docker sources, or a read-only proxy of it (see [Permissions](/guides/sources/#permissions)) |

## exempt

| Setting | Default | |
| --- | --- | --- |
| `nets` | `["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"]` | Addresses and prefixes no rule acts on and that are never blocked. The UI's allow list adds to these |

Setting `nets` replaces the default list: keep the private ranges in it.

## lines

| Setting | Default | |
| --- | --- | --- |
| `max_kib` | `64` | The longest line parsed, in KiB, from 1 to 64. Longer lines are skipped, and counted and warned about; see [Reading and parsing lines](/internals/parsing/#lines) |

A lower limit takes less memory per source and less time for the longest lines, at the cost of skipping more of the requests a client makes long on purpose: probes padded to several KiB are common. `import` uses it too; `parse` and `replay`, which read no configuration, use 64.

## syslog, journal_remote

Listeners that other machines send their logs to: `[syslog]` takes syslog over TCP (RFC 6587; RFC 5424 or RFC 3164 messages), in TLS with `cert` and `key` (RFC 5425); `[journal_remote]` takes what `systemd-journal-upload` sends, over HTTP, or HTTPS with `cert` and `key`. Sources read them with `syslog` and `journal_remote` inputs; a listener without such sources isn't started. See [Receivers](/guides/sources/#receivers).

```toml
[syslog]
listen = "0.0.0.0:6514"
cert = "/etc/barbican/receiver.pem"
key = "/etc/barbican/receiver.key"
client_ca = "/etc/barbican/senders-ca.pem"

[[syslog.sender]]
certificate = "web1.example.com"
hosts = ["web1"]

[[syslog.sender]]
certificate = "relay.example.com"
addresses = ["192.0.2.10"]
hosts = ["*"]
```

| Setting | Default | |
| --- | --- | --- |
| `listen` | | The TCP address. 6514 is syslog over TLS's port, 19532 journal-remote's |
| `cert`, `key` | none | The TLS certificate (PEM, with its chain) and key. Without them the listener is plain TCP, and anyone on the way can read and change what is sent: leave them out only for senders on the same host |
| `client_ca` | none | Senders must present a certificate signed by one of these authorities (PEM). Needs `cert` and `key` |
| `sender` | | `[[syslog.sender]]` tables, at least one: who may send, and for which hosts |

Each sender:

| Setting | Default | |
| --- | --- | --- |
| `hosts` | | The host names its messages may give (syslog's hostname, the journal's `_HOSTNAME`), in any case. `*` for any, and for messages that give none: a relay's |
| `addresses` | none | The addresses it connects from |
| `certificate` | none | A DNS name its certificate (signed by `client_ca`) is for, among its subject alternative names |

Whoever can send lines can have addresses banned (not exempt or allow-listed ones), so a sender is known by `addresses`, `certificate` or both (then it needs both), and only its own hosts' messages are taken. A connection that is no sender is hung up on, before anything is read when its address is none of the senders'. A message of a host its sender doesn't send for is dropped, with a warning once per connection. A connection that is more than one sender sends for all their hosts.

## source

`[[source]]` tables, one per log. See [Sources and parsers](/guides/sources/).

| Setting | |
| --- | --- |
| `name` | Shown in the UI; rules can be limited to sources. Unique |
| `parser` | `traefik`, `nginx`, `caddy`, `haproxy`, `sshd`, `authelia`, `keycloak`, `authentik`, `supertokens` or `regex` (see [Sources and parsers](/guides/sources/#parsers)) |
| `pattern` | With `parser = "regex"` only: the regular expression, with the named group `ip` and others |
| `kind` | With `parser = "regex"` only: `http`, `auth_failure`, `auth_success`, `invalid_user` or `probe` |
| one input | `docker = { container = "..." }`, `file = { path = "..." }`, `journald = { unit = "..." }` (or `identifier = "..."`), `victorialogs = { url = "...", query = "..." }`, `loki = { url = "...", query = "..." }`, `quickwit = { url = "...", index = "...", query = "..." }`, `syslog = { host = "...", app = "..." }` or `journal_remote = { host = "...", unit = "..." }` (or `identifier = "..."`); the log stores' other settings (`headers`, `delay_secs`, `timestamp`, `message`) are in [Log stores](/guides/sources/#log-stores), the receivers' filters in [Receivers](/guides/sources/#receivers) |
