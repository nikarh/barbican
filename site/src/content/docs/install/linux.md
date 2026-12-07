---
title: Any other Linux
description: Installing the hub and the edge from an archive, with their systemd units and configurations, by hand.
sidebar:
  order: 5
---

On Debian, Ubuntu and Arch, prefer the packages. Elsewhere, each release has two archives per architecture (x86_64, aarch64), with the hub and `barbican-edge`, their systemd units and example configurations, the README, the changelog and the licenses, side by side (no directory):

- `barbican-$(uname -m)-linux-gnu.tar.gz`: linked against glibc 2.28 or later (RHEL/Alma/Rocky 8, Debian 10, Ubuntu 18.10 and newer). glibc's allocator is the faster one; use this one where glibc is new enough. The systemd units set `GLIBC_TUNABLES=glibc.malloc.mmap_threshold=131072`, so that glibc hands back the large buffers freed after a list change instead of keeping them; set it too when running the binaries some other way.
- `barbican-$(uname -m)-linux-musl.tar.gz`: static binaries (musl), for any Linux. The hub has [mimalloc](https://github.com/microsoft/mimalloc) in place of musl's allocator, which is slow and keeps the memory it frees; its [environment variables](https://microsoft.github.io/mimalloc/environment.html) tune it.

```bash
mkdir barbican
curl -fL "https://github.com/nikarh/barbican/releases/latest/download/barbican-$(uname -m)-linux-gnu.tar.gz" \
  | tar -xz -C barbican
sudo install -m 0755 barbican/barbican barbican/barbican-edge /usr/bin/
sudo install -m 0644 barbican/barbican.service barbican/barbican-edge.service /etc/systemd/system/
sudo install -D -m 0644 barbican/config.toml /etc/barbican/config.toml
sudo install -D -m 0600 barbican/edge.conf /etc/barbican/edge.conf
sudo systemctl daemon-reload
```

To take a single file, name it: `curl -fL <url> | tar -xz barbican` extracts only the hub.

Edit `/etc/barbican/config.toml` (at least its `[[source]]` tables, see [Sources and parsers](/guides/sources/), and `[edge]` for the edge on this host), then `sudo systemctl enable --now barbican`, and set the edge up as [On a Linux host](/edge/linux/#configuring) says.

The hub's unit runs it as a user of its own (`DynamicUser`), without any capability, once the network is up. The edge's starts before the network and before Docker, and puts its saved blocks back first. See [Security](/internals/security/#the-service) for the rest of their sandboxes.

Without systemd, run the hub as any user that can read its logs and write its data directory, and `barbican-edge --config /etc/barbican/edge.conf` as root, early in boot, after the same with `restore`.
