---
title: Any other Linux
description: Installing the static binary, its systemd unit and configuration by hand.
sidebar:
  order: 5
---

The agent is a static binary: any Linux on x86_64 or aarch64 with nftables runs it. The archive has the agent, `barbican-vlogs`, the systemd unit, an example configuration, the README and the licenses.

```bash
curl -fL "https://github.com/nikarh/barbican/releases/latest/download/barbican-$(uname -m)-linux-musl.tar.gz" | tar -xz
sudo install -m 0755 barbican/barbican /usr/bin/barbican
sudo install -m 0644 barbican/barbican.service /etc/systemd/system/barbican.service
sudo install -D -m 0644 barbican/config.toml /etc/barbican/config.toml
sudo systemctl daemon-reload
```

Edit `/etc/barbican/config.toml` (at least its `[[source]]` tables, see [Sources and parsers](/guides/sources/)), then `sudo systemctl enable --now barbican`.

The unit runs Barbican as a user of its own (`DynamicUser`) with `CAP_NET_ADMIN` only, before the network is up and before Docker: it reports itself ready once its blocks are in place. See [Security](/internals/security/#the-service) for the rest of its sandbox.

Without systemd, run `barbican` as root, early in boot; it needs `nft` in its `PATH` (or `firewall.nft` set to its path).
