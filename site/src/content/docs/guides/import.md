---
title: Importing old logs
description: Checking what a parser makes of a log, trying the rules on old logs, and importing history into the hub's database, from files or from log stores.
sidebar:
  order: 6
---

Three commands work on logs you already have: `barbican parse` shows what a parser makes of each line, `barbican replay` runs logs through the default rules and says what would have been banned, and `barbican import` puts them into the hub's database as though they had been read live.

`replay` and `import` take lines that each start with an RFC 3339 time, as `docker logs --timestamps` writes them:

```text
2026-02-12T08:15:02.123456789Z 203.0.113.7 - - [12/Feb/2026:08:15:02 +0000] "GET /.env HTTP/1.1" 404 19 "-" "-" 1 "-" "-" 0ms
```

```bash
docker logs --timestamps traefik > traefik.log 2>&1
```

Lines without a time, and lines longer than 64 KiB (or [`lines.max_kib`](/reference/configuration/#lines) for `import`), are counted and skipped; bytes that aren't UTF-8 are replaced (with U+FFFD).

## Checking a parser

```bash
barbican parse traefik access.log     # or: ... | barbican parse sshd
```

prints, for each line the parser understood, the address, the kind of event and what happened (tab-separated), and at the end how many lines it understood. Parsers: `traefik`, `sshd`, `authelia`, `keycloak`, `authentik`, `supertokens`.

## Trying the rules on old logs

```bash
barbican replay --list --geoip /var/lib/barbican \
  traefik:access.log sshd:sftp.log authelia:authelia.log
```

runs the logs, each `<parser>:<file>`, through the [default rules](/guides/rules/#the-default-rules) in an in-memory database, in the order of their times, and says how many lines it read, how many matched a rule, and how many bans each rule would have made (`--list`: every ban too, with its country and reason). `--geoip <dir>` is a directory with the country and network databases (`dbip-country-lite.mmdb`, `dbip-asn-lite.mmdb`), for countries. Nothing is written anywhere.

## Importing history

`barbican import` puts old logs into the hub's database, through its rules, as though they had been read live at their times: events count in their hours, and bans start when their lines happened and end as they would have (most are long over; a year-long one from a month ago is still on). The database's own rules and policy are used, with the trust and bans as they were at each line's time.

Each file is `<source>:<file>`, where `<source>` is a source of the configuration: its parser reads the file and its events are counted under it. Stop the hub first: a running hub wouldn't see the new bans until it restarts. A docker or log store source the hub hasn't read yet then goes on from the end of the import, not an hour back.

The unit runs the hub as a dynamic user with a private state directory: run `import` as that user, so that the database stays its own.

```bash
docker logs --timestamps traefik > /tmp/traefik.log 2>&1
sudo systemctl stop barbican
sudo systemd-run --wait --pipe -p DynamicUser=yes -p User=barbican -p StateDirectory=barbican \
  barbican import traefik:/dev/stdin < /tmp/traefik.log
sudo systemctl start barbican
```

It prints how many lines it read, how many matched, how many bans it made and how many of them are still on.

## From a log store

A source that reads a [log store](/guides/sources/#log-stores) (VictoriaLogs, Loki or Quickwit) imports its history from there: give the source alone, without a file. Its query is asked for the time range in windows, four at a time, each parsed as it arrives; a window that fails is tried again, five times at most.

```bash
sudo systemctl stop barbican
sudo systemd-run --wait --pipe -p DynamicUser=yes -p User=barbican -p StateDirectory=barbican \
  barbican import --since 2026-02-12 traefik sftp
sudo systemctl start barbican
```

| Option | Default | |
| --- | --- | --- |
| `--since <time>` | `365d` | From: an RFC 3339 time, a date (`2026-02-12`) or an age (`30d`, `12h`) |
| `--until <time>` | now | To, the same way |

A source the hub hasn't read yet goes on, once the hub starts, from where the import ended: nothing is read twice, and nothing in between is missed. A source the hub reads already would import again what it has read, so `import` refuses it without `--until`: give the time the hub started reading it (the error says up to when it has read), and the import fills in what came before.

`barbican history` prints what `import` would read of a source, as timestamped lines, for `replay` or a look:

```bash
barbican history --since 30d traefik > traefik.log
barbican replay --list traefik:traefik.log
```
