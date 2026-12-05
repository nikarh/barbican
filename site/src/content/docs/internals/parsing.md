---
title: Reading and parsing lines
description: How inputs split lines and what they hold in memory, how each parser reads its log, how long parsing takes, and what to watch for in a pattern of your own.
sidebar:
  order: 2
---

Part of every line the hub reads is written by whoever it is about: a user name tried at a login, a request's path and headers. So a line can be made long, odd, or to look like another; reading it must stay bounded in memory and time, and what the client wrote must not be taken for the fields around it.

## Lines

Every input, live or in `import`, `replay` and `parse`, splits what it reads into lines the same way:

- **At most 64 KiB of a line is held**, or less with [`lines.max_kib`](/reference/configuration/#lines). A longer line's bytes are dropped as they arrive, before its end is known, and the line is counted and skipped; the hub warns about it at most once a minute per source. Real log lines are a few hundred bytes; the longest in practice are web requests with long URLs or headers, some KiB, and probes padded on purpose to several KiB.
- **Bytes that aren't UTF-8 are replaced** (with U+FFFD), and the rest of the line is parsed. A NUL byte is a character like any other.
- A line ends at a newline; a `\r` before it is dropped.

What an input holds beyond that line, for the default limit (what is counted in lines here shrinks with a lower one):

| Input | Held |
| --- | --- |
| File | the line, and an 8 KiB read buffer |
| Docker | the line, and the lines of the piece of the stream that just arrived; its multiplexed frames are passed on as they come, not held whole |
| journald | a line of `journalctl`'s JSON, up to 512 KiB (a 64 KiB message, escaped) |
| VictoriaLogs | a row of its answer, up to 512 KiB |
| Loki, Quickwit | an answer, up to 128 MiB: a window of at most 30 seconds live |
| `[syslog]` | per connection, a message: one held, one being read |
| `[journal_remote]` | per upload, a field (64 KiB) and a line of field name and text (64 KiB and 256 bytes); longer fields, such as core dumps, are read past as they arrive |
| Both receivers | up to 1 024 received lines waiting for each source |

Two commands hold more, in proportion to the logs they are given rather than to any line: `replay` reads its files whole to sort their lines by time, and `import` from a log store holds the lines of the few windows it fetches at a time. Neither runs in the hub.

## Parsers

| Parser | Reads | A line it makes an event of | A line it passes over | Worst 64 KiB line |
| --- | --- | --- | --- | --- |
| Traefik | the common log format by hand; JSON with `serde_json` | 0.16 µs (223 B) | 0.02 µs | 127 µs |
| nginx | by hand | 0.14 µs (185 B) | 0.01 µs | 2.9 µs |
| Caddy | `serde_json` | 0.69 µs (717 B) | 0.01 µs | 155 µs |
| HAProxy | by hand | 0.18 µs (219 B) | 0.03 µs | 6.7 µs |
| sshd | by hand | 0.17 µs (112 B) | 0.10 µs | 32 µs |
| Authelia | logfmt by hand; JSON with `serde_json` | 0.16 µs (171 B) | 0.02 µs | 3.7 µs |
| Keycloak | its `key="value"` fields by hand, from the JSON `message` when it logs JSON | 0.22 µs (415 B) | 0.04 µs | 50 µs |
| authentik | `serde_json` | 0.57 µs (709 B) | 0.04 µs | 123 µs |
| SuperTokens | `serde_json` | 0.13 µs (141 B) | 0.01 µs | 104 µs |

Measured on one core of an Intel Core Ultra 9 185H, in a release build, the best of five runs. The middle columns are typical lines of the program's log: one the parser makes an event of, and one it doesn't, such as a request that isn't a login or a message about something else, which is what most of a log is. "Worst 64 KiB line" is the slowest of 30 lines at the length limit made to be hard: each parser's own fields repeated over and over, lines of quotes, brackets and spaces, JSON nested as deep as it goes or dense with escaped quotes, a 64 KiB path, a 64 KiB user name. The slowest are JSON lines of escaped quotes, which `serde_json` reads at about 0.5 GB/s. Rules matched against what was parsed add little: the default rules on a 64 KiB path, where the probe pattern scans all of it, bring Traefik's line to 83 µs, parsing included.

No built-in parser uses a regular expression. Each reads its fields in one pass, in the order the program writes them, and the parts a client writes are read around rather than through:

- **Traefik**: the fields before the request (client, user, time, method, path) are read from the start of the line, and those Traefik writes after the headers (request count, router, backend, duration) from its end. The user agent is what is left between them. A quote in a path, referer or user agent changes neither the address, the status nor the router; a client can't move its request out of the parser's sight with one either. A client can make the line longer than the hub reads, with a long path: Traefik takes up to 1 MiB unless [told otherwise](/guides/sources/#traefik).
- **sshd**: the address and port are read from the end of the message, the user name is everything before them. sshd writes at most 100 characters of a user name (about 180 in the messages that end a connection), escapes control characters, and cuts any message at 1 KiB, always after the address: its lines are never long, but 100 characters is room enough for a user name that reads like the rest of a line. A syslog prefix is taken off only when it has the shape of one (a timestamp and host, or neither, then the `sshd` tag), so a user name that reads like a log line is still a user name.
- **Authelia**: a line that mentions no login nor authorization, most of its log, is passed over after a search for those words, much faster than reading it (15 ns for a typical one). The others are read a field at a time, a quoted value whole with its escapes, so a value can't pass for a field after it, and only up to the message and its `remote_ip`. A line of thousands of fields, which Authelia doesn't write, takes up to 0.1 ms.
- **Keycloak**: fields are read in turn, a quoted value whole with its escapes, so a value can't pass for a field after it, and in one pass: an event that isn't a login is passed over at its `type`, its first field.
- **nginx**: every field is read from the start of the line. nginx escapes the quotes a client writes (`\x22`), so each quoted field ends at the first quote; the user name, the only field before the request that may hold spaces, ends at the time, found by the `] "` that ends it. Fields after the user agent (`main`'s X-Forwarded-For, or any other a format adds) aren't read.
- **HAProxy**: the fields HAProxy writes itself (address, time, frontend, backend, timers, status, state, counters) are read from the start of the line; captured headers and the request, where HAProxy encodes the quotes a client writes (`#22`), come after them, and the request is the first quoted field. A syslog prefix is taken off only when it ends before the line's ` [`, the time.
- **Caddy**: a line that doesn't name the access logger (`"http.log.access`) is passed over after a search for it; the others are JSON.
- **JSON** (Traefik, Caddy, Authelia, authentik, SuperTokens, Keycloak's JSON): `serde_json` reads it, with its limit of 128 levels of nesting.

Time is in proportion to a line's length at worst (a limit of 32 KiB about halves the worst cases above), and often less: Traefik doesn't read through a user agent, nor sshd through a user name, nor nginx and HAProxy through anything after the request, so a 64 KiB one costs them what a short one does.

## Custom patterns

A [`regex` source](/guides/sources/#a-log-without-a-parser) is parsed by the `regex` crate. It never backtracks: matching takes time in proportion to the line's length whatever the pattern, so no pattern can hang the hub or make it run out of memory. But the constant varies a lot with the pattern, and the line:

| Pattern | A short line | Worst 64 KiB line |
| --- | --- | --- |
| `^Failed login for (?P<user>\S+) from (?P<ip>[0-9a-f.:]+)` | 0.17 µs | 0.13 ms |
| `(?P<ip>\d+\.\d+\.\d+\.\d+).*user (?P<user>\w+).*(?:failed\|denied)` | 0.69 µs | 0.19 ms |
| An access log with six groups: `^(?P<ip>\S+) \S+ (?P<user>\S+) \[[^\]]*\] "(?P<method>\S+) (?P<path>\S+)[^"]*" (?P<status>\d{3}) \S+ "[^"]*" "(?P<agent>[^"]*)"` | 1.5 µs | 2.7 ms |
| `(?P<ip>[\d.]+) (?:\w+ ){1,100}failed` | 2.1 µs | 3.1 ms |

On the same machine as above. The two slow ones are slow in ways worth knowing:

- **Groups around a long span.** Finding where a pattern matches is fast; finding its groups uses a slower engine, and on a long line with many groups the slowest. The access log pattern takes 2.7 ms on a line with a 64 KiB path; with only `ip` and `status` as groups (`^(?P<ip>\S+) \S+ \S+ \[[^\]]*\] "[^"]*" (?P<status>\d{3})`) it takes 0.13 ms. Give a group only to what the kind uses.
- **Counted repetitions of Unicode classes.** `\w`, `\d` and `\s` match any script's letters, digits and spaces, and a repetition of `{1,100}` copies that class a hundred times. With `[A-Za-z0-9_]` in place of `\w`, or with `+` in place of `{1,100}`, the line above takes 0.08 ms.

Milliseconds a line is far more than a built-in parser costs, and a source parses its lines one after another: a sender that writes long lines on purpose can keep such a source busy, and delay the lines behind them. Check a pattern on long lines of the log it reads before relying on it, and prefer a built-in parser where there is one.
