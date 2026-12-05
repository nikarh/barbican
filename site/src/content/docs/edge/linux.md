---
title: On a Linux host
description: barbican-edge as a systemd service on a Linux server, applying the blocks of agents to the server's own firewall.
sidebar:
  order: 3
---

`barbican-edge` runs on a Linux server too, as a systemd service, and applies the blocks of the agents it follows to that server's own firewall, as it does on a router. The process that can change the firewall then reads nothing but its configuration and what its agents send, within [limits of its own](/edge/configuration/#limits): the logs, the UI and the downloads of feeds stay with the agent.

## Installing

The package is built for x86_64 and aarch64, from the same repositories as the agent's:

- Debian and Ubuntu: with the apt repository set up as in [Debian and Ubuntu](/install/debian/), `sudo apt install barbican-edge`; or a single package, `barbican-edge_${arch}.deb` (`amd64` or `arm64`).
- Arch Linux: with the pacman repository set up as in [Arch Linux](/install/arch/), `sudo pacman -S barbican-edge`; or a single package, `barbican-edge-$(uname -m).pkg.tar.zst`.

It installs `/usr/bin/barbican-edge`, `/usr/lib/systemd/system/barbican-edge.service` and `/etc/barbican/edge.conf` (readable by root only, kept on upgrades), and starts nothing. It doesn't need the agent's package, nor the `nft` program: it changes the firewall over netlink, and runs `nft` only if that fails.

## Configuring

`/etc/barbican/edge.conf` has the options of [Configuring an edge](/edge/configuration/), with the state in `/var/lib/barbican-edge/state` and the status in `/run/barbican-edge/status.json`. Add the agents to follow; for an agent on the same host, through the socket it makes (`edge.socket` in its configuration, see [Edge API](/reference/configuration/#edge)), with a client of its own there:

```text title="/etc/barbican/edge.conf"
config upstream 'local'
	option url 'unix:/run/barbican/edge.sock'
	option uid '65534'
	option token '...'
```

`uid` is the user the agent runs as, which owns the socket: `stat -c %u /run/barbican/edge.sock` prints it. The edge runs as a user of its own (see [The service](#the-service)), so the directories on the way to the socket must let any user through (mode `0711` or `0755`), or the edge must get their group, with a drop-in (`sudo systemctl edit barbican-edge`):

```ini
[Service]
SupplementaryGroups=barbican-ui
```

(`barbican-ui` is the group of `/run/barbican-ui`, where the agent's package lets it make sockets.) Put the tokens in this file rather than in a `token_file`: the service gets a copy of `edge.conf` from systemd (a credential), and runs as a user of its own that can't read root's other files. Then

```bash
sudo systemctl enable --now barbican-edge
sudo barbican-edge --config /etc/barbican/edge.conf status
journalctl -u barbican-edge
```

The agent's **Settings → Edges** shows it once it connects.

An agent and an edge on one host must not share a table: while the agent's own firewall is on (`[firewall] enabled`), both would keep `inet barbican` their own way. Turn the agent's off (`enabled = false` under `[firewall]`), so that the edge alone applies its blocks, or give the edge another `table`.

## The service

- At boot it starts before the network is configured (`network-pre.target`) and before Docker, and puts its [saved state](/edge/configuration/#saved-state) back (`barbican-edge restore`) before it counts as started: the blocks hold while no agent is reachable yet, and before an agent in a container is running.
- It saves the state when it stops and every `persist_interval` seconds (60 in the packaged file).
- It runs as a user made up by systemd, with one capability, `CAP_NET_ADMIN`, and the file system read-only but for its state and status directories. It restarts after a failure for as long as it takes; the blocks stay in place meanwhile.
- An upgrade restarts a running edge. Removing the package stops it and, if it ever ran, removes its table (`barbican-edge remove`); its state in `/var/lib/barbican-edge` stays.
