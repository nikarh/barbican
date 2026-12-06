---
title: Any other Linux
description: Installing the static binaries of the hub and the edge, their systemd units and configurations by hand.
sidebar:
  order: 5
---

The archive's hub and `barbican-edge` are static binaries (musl): any Linux on x86_64 or aarch64 runs them. The hub has [mimalloc](https://github.com/microsoft/mimalloc) in place of musl's allocator, which is slow and keeps the memory it frees; its [environment variables](https://microsoft.github.io/mimalloc/environment.html) tune it. On Debian, Ubuntu and Arch, prefer the packages. With glibc 2.31 or later, the hub linked against glibc, `barbican-$(uname -m)-linux-gnu` from the [release files](/install/verifying/#release-files), can take the archive's hub's place. The archive has the hub and `barbican-edge`, their systemd units and example configurations, the README and the licenses.

```bash
curl -fL "https://github.com/nikarh/barbican/releases/latest/download/barbican-$(uname -m)-linux-musl.tar.gz" | tar -xz
sudo install -m 0755 barbican/barbican barbican/barbican-edge /usr/bin/
sudo install -m 0644 barbican/barbican.service barbican/barbican-edge.service /etc/systemd/system/
sudo install -D -m 0644 barbican/config.toml /etc/barbican/config.toml
sudo install -D -m 0600 barbican/edge.conf /etc/barbican/edge.conf
sudo systemctl daemon-reload
```

Edit `/etc/barbican/config.toml` (at least its `[[source]]` tables, see [Sources and parsers](/guides/sources/), and `[edge]` for the edge on this host), then `sudo systemctl enable --now barbican`, and set the edge up as [On a Linux host](/edge/linux/#configuring) says.

The hub's unit runs it as a user of its own (`DynamicUser`), without any capability, once the network is up. The edge's starts before the network and before Docker, and puts its saved blocks back first. See [Security](/internals/security/#the-service) for the rest of their sandboxes.

Without systemd, run the hub as any user that can read its logs and write its data directory, and `barbican-edge --config /etc/barbican/edge.conf` as root, early in boot, after the same with `restore`.
