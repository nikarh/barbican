---
title: Arch Linux
description: Installing the agent's package on Arch Linux.
sidebar:
  order: 4
---

From the signed pacman repository, set up once: pacman then installs and upgrades Barbican with the rest of the
system, checking its signature.

```bash
# The signing key (fingerprint 2DED94B14E12F49939656D6611E3B0A85A53607A, see Verifying downloads), trusted once.
curl -fsSLo barbican.asc https://raw.githubusercontent.com/nikarh/barbican/main/docs/signing-key.asc
sudo pacman-key --add barbican.asc
sudo pacman-key --lsign-key 2DED94B14E12F49939656D6611E3B0A85A53607A
# The repository: releases (pacman-latest-$arch instead follows the builds of main).
printf '[barbican]\nServer = https://github.com/nikarh/barbican/releases/download/pacman-$arch\n' \
  | sudo tee -a /etc/pacman.conf
sudo pacman -Sy barbican barbican-edge
```

Or a single package, without the repository:

```bash
curl -fLO "https://github.com/nikarh/barbican/releases/latest/download/barbican-$(uname -m).pkg.tar.zst"
curl -fLO "https://github.com/nikarh/barbican/releases/latest/download/barbican-edge-$(uname -m).pkg.tar.zst"
sudo pacman -U "barbican-$(uname -m).pkg.tar.zst" "barbican-edge-$(uname -m).pkg.tar.zst"
```

The packages are built for x86_64 and aarch64. The hub's installs `/usr/bin/barbican`, `/usr/bin/barbican-vlogs`, the systemd unit and `/etc/barbican/config.toml` (kept on upgrades), and starts nothing. The hub never changes the firewall: `barbican-edge` applies its blocks ([On a Linux host](/edge/linux/)). First say where your logs are (the `[[source]]` tables, see [Sources and parsers](/guides/sources/)) and give the edge on this host the hub's socket (`[edge] socket` and a client, as in the [quick start](/start/quick-start/#2-say-where-the-logs-are)), then

```bash
sudo systemctl enable --now barbican
```

and set the edge up as [On a Linux host](/edge/linux/#configuring) says. Without an edge, everything is decided and recorded, and nothing blocked. Removing the package stops the hub; the database in `/var/lib/barbican` stays. Coming from a version whose hub changed the firewall itself: [Upgrading from the hub's own firewall](/install/upgrading/).
