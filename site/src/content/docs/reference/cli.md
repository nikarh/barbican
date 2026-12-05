---
title: Command line
description: The commands and options of barbican, barbican-edge and barbican-edge-ipset.
sidebar:
  order: 2
---

## barbican

```text
barbican [--config <path>]                 run the hub
barbican parse <parser> [<file>]           print what a parser makes of each line (of stdin without a file)
barbican healthcheck [--address <address>] exit 0 when the UI answers [default: 127.0.0.1:8080]
barbican edge-fingerprint [--config <path>]
                                           print the edge API certificate's fingerprint, for edges' configuration
barbican import [--config <path>] [--since <time>] [--until <time>] <source>[:<file>]...
                                           old logs of configured sources into the database, judged at their
                                           times (stop the hub first): from a file of timestamped lines, or
                                           (without a file) from the log store the source reads
barbican history [--config <path>] [--since <time>] [--until <time>] <source>
                                           print a log store source's lines, as replay and import read them
barbican replay [--list] [--geoip <dir>] <parser>:<file>...
                                           run logs through the default rules and say what would be banned;
                                           each line starts with an RFC 3339 time (docker logs --timestamps)
barbican --version
```

| Option | |
| --- | --- |
| `-c`, `--config <path>` | The [configuration file](/reference/configuration/); by default `$BARBICAN_CONFIG`, or `/etc/barbican/config.toml` |
| `--since <time>` | `import` and `history` from: an RFC 3339 time, a date (`2026-02-12`) or an age (`30d`, `12h`); by default `365d` |
| `--until <time>` | To, the same way; by default now |
| `-h`, `--help` | The help |

- **Running**: the hub logs to standard error, at the `info` level unless `RUST_LOG` says otherwise (`RUST_LOG=debug`, or per module). Under systemd (`journalctl -u barbican`) it tells systemd it is ready once its state is loaded and handed to the edges' journal. It never changes the firewall; `--dry-run`, from when it did, is refused.
- **`parse`**: parsers `traefik`, `nginx`, `caddy`, `haproxy`, `sshd`, `authelia`, `keycloak`, `authentik`, `supertokens`. Prints the address, the kind of event and what happened for each line understood, and how many were. See [Checking a parser](/guides/import/#checking-a-parser).
- **`replay`**, **`import`** and **`history`**: see [Importing old logs](/guides/import/) and [From a log store](/guides/import/#from-a-log-store).
- **`edge-fingerprint`**: reads the certificate the hub made on its first start with `[edge]`; it doesn't make one.
- **`healthcheck`**: the image's healthcheck: asks the UI's `/healthz`, which answers anyone, over plain HTTP (the image has no curl). See [In a container](/install/container/).

## barbican-edge, barbican-edge-ipset

```text
barbican-edge [--config <path>]   run (configuration: a UCI file, by default /etc/config/barbican)
barbican-edge restore             put the saved blocks in place, then exit (at boot, before the network)
barbican-edge status              print the running edge's status (JSON)
barbican-edge remove              remove its firewall rules and sets, and with them every block
barbican-edge --version
```

`barbican-edge-ipset` takes the same commands; its configuration is `/jffs/barbican/barbican.conf` by default. The options of the configuration file are in [Configuring an edge](/edge/configuration/).
