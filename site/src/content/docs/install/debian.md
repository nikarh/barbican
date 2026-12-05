---
title: Debian and Ubuntu
description: Installing the agent's .deb package on Debian, Ubuntu and their derivatives.
sidebar:
  order: 3
---

The hub's package is a binary linked against glibc 2.31 or later (Debian 11, Ubuntu 20.04 and later), with its systemd unit, and depends on nothing else. The hub never changes the firewall: `barbican-edge`, from the same repository, applies its blocks ([On a Linux host](/edge/linux/)). Install both on a server that blocks for itself.

From the signed apt repository, set up once: apt then installs and upgrades Barbican with the rest of the system.

```bash
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://raw.githubusercontent.com/nikarh/barbican/main/docs/signing-key.asc \
  | sudo tee /etc/apt/keyrings/barbican.asc >/dev/null
# Releases (apt-latest instead follows the builds of main).
echo "deb [signed-by=/etc/apt/keyrings/barbican.asc] https://github.com/nikarh/barbican/releases/download/apt/ ./" \
  | sudo tee /etc/apt/sources.list.d/barbican.list
sudo apt update && sudo apt install barbican barbican-edge
```

Or a single package, without the repository:

```bash
arch=$(dpkg --print-architecture)    # amd64 or arm64
curl -fLO "https://github.com/nikarh/barbican/releases/latest/download/barbican_${arch}.deb"
curl -fLO "https://github.com/nikarh/barbican/releases/latest/download/barbican-edge_${arch}.deb"
sudo apt install "./barbican_${arch}.deb" "./barbican-edge_${arch}.deb"
```

The hub's package installs `/usr/bin/barbican`, `/usr/bin/barbican-vlogs`, `/usr/lib/systemd/system/barbican.service` and `/etc/barbican/config.toml`, and starts nothing. First say where your logs are (the `[[source]]` tables, see [Sources and parsers](/guides/sources/)) and give the edge on this host the hub's socket (`[edge] socket` and a client, as in the [quick start](/start/quick-start/#2-say-where-the-logs-are)), then

```bash
sudo systemctl enable --now barbican
```

and set the edge up as [On a Linux host](/edge/linux/#configuring) says. Without an edge, everything is decided and recorded, and nothing blocked.

An upgrade (`apt install` of a newer package) restarts a running hub; the edges keep their blocks meanwhile. Removing the package stops it; the database in `/var/lib/barbican` stays. Coming from a version whose hub changed the firewall itself: [Upgrading from the hub's own firewall](/install/upgrading/).

**Logs it reads**: journald sources work as they are (the unit puts the hub in the `systemd-journal` group). Docker sources need the Docker API: see [Permissions](/guides/sources/#permissions).
