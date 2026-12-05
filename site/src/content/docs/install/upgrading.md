---
title: Upgrading from the hub's own firewall
description: Moving a hub that changed nftables itself to barbican-edge, with the hub on the host or in a container, keeping its bans, settings and certificate, and blocking throughout.
sidebar:
  order: 9
---

Earlier versions of the hub changed nftables themselves, configured by the `[firewall]` section. The hub no longer touches the firewall: `barbican-edge` applies its blocks, on the hub's own host ([On a Linux host](/edge/linux/)) as on routers, and the hub runs without any privilege. A hub whose configuration still has `[firewall]` refuses to start, and points here.

Everything the hub knows is in its data directory: `/var/lib/barbican`, or `/var/lib/private/barbican` with the packages (systemd's `DynamicUser`). That covers bans, rules, the policy, the allow and deny lists, feeds, where each source got to in its log, the edges' drop totals, and the edge API's certificate (`edge-cert.pem`, `edge-key.pem`), which routers pin. The steps below keep all of it. The drop counters of the hub's own table don't carry over: the edge on the host counts from 0 under its client name.

The hub's table can't be handed to the edge in place: an edge empties a table it finds as it starts, until its first update. So the hub first moves its blocks to a table of another name, which holds them until the edge's own table is filled, and is deleted last. Nothing gets through meanwhile; the [end-to-end tests](/project/development/#end-to-end-tests) check exactly that.

## First, either way

1. Install `barbican-edge` ([On a Linux host](/edge/linux/#installing)) and don't start it yet.
2. Move the hub's blocks to another table: in `/etc/barbican/config.toml`, under `[firewall]`, set

   ```toml
   [firewall]
   table = "barbican_old"
   ```

   and restart the hub, still the old version, then delete the table it used:

   ```bash
   sudo systemctl restart barbican
   sudo nft list table inet barbican_old | head    # its blocks are in place
   sudo nft delete table inet barbican
   ```

   The restart returns once the new table holds every block.

3. Stop the hub and upgrade its package. A stopped hub isn't restarted by the upgrade:

   ```bash
   sudo systemctl stop barbican
   sudo apt install barbican          # or: sudo pacman -Syu
   ```

   Upgrade the package before you ever remove it: an older package deletes the `inet barbican` table when removed, and by then that table is the edge's.

Then either keep the hub on the host, or move it into a container.

## The hub stays on the host

4. In `/etc/barbican/config.toml`, remove `[firewall]` (its `batch_interval_ms`, if you set it, is [`[edge] batch_interval_ms`](/reference/configuration/#edge) now), and give the edge on this host the hub's socket and a client of its own:

   ```toml
   [edge]
   socket = "/run/barbican/edge.sock"
   # listen, cert and key as they were, for the routers
   [[edge.client]]
   name = "host"
   token = "a token of at least 16 characters"
   # the routers' clients as they were
   ```

5. Start the hub, and see which user it runs as (the edge checks that the socket is that user's):

   ```bash
   sudo systemctl start barbican
   stat -c %u /run/barbican/edge.sock
   ```

6. Follow it from the edge, in `/etc/barbican/edge.conf`:

   ```text title="/etc/barbican/edge.conf"
   config upstream 'hub'
   	option url 'unix:/run/barbican/edge.sock'
   	option uid '<the user id stat printed>'
   	option token 'a token of at least 16 characters'
   ```

   ```bash
   sudo systemctl enable --now barbican-edge
   sudo barbican-edge --config /etc/barbican/edge.conf status
   ```

7. Once the status shows it connected and holding the hub's blocks (the UI's **Settings → Edges** shows it too), delete the old table:

   ```bash
   sudo nft delete table inet barbican_old
   ```

## The hub moves into a container

4. Keep the host's hub from starting again, and copy its data where the container will have it, owned by the container's user:

   ```bash
   sudo systemctl disable barbican
   sudo mkdir -p /srv/barbican
   sudo cp -a /var/lib/private/barbican /srv/barbican/data
   sudo chown -R 65534:65534 /srv/barbican/data
   ```

   Mount `/srv/barbican/data` at `/var/lib/barbican` in place of the named volume of [In a container](/install/container/#the-hub). If `[database] path` pointed elsewhere, copy from there, and remove `[database]` from the configuration.

5. Write the container's configuration from the host's, as [In a container](/install/container/#the-hub) shows: without `[firewall]`, with `[ui]` for your reverse proxy, and `edge.socket` with a client for the edge on the host. Keep `edge.listen` and the routers' clients with their tokens (mount a `token_file` into the container), and publish the edge API's port for the routers: with the same certificate, they connect as before.

   Mount each log at the path the configuration names: where a source got to stays valid, and no line is read twice. journald sources don't work from the image: see [Logs in a container](/install/container/#logs-in-a-container).

6. Make `/run/barbican` the container's user's (with `/etc/tmpfiles.d/barbican.conf`, see [In a container](/install/container/#the-hub)), and start the container.
7. Follow it from the edge, with `uid` `65534`, the container's user:

   ```text title="/etc/barbican/edge.conf"
   config upstream 'hub'
   	option url 'unix:/run/barbican/edge.sock'
   	option uid '65534'
   	option token 'a token of at least 16 characters'
   ```

   ```bash
   sudo systemctl enable --now barbican-edge
   sudo barbican-edge --config /etc/barbican/edge.conf status
   ```

8. Once the status shows it connected and holding the hub's blocks, delete the old table, and remove the hub's package if you like (its data in `/var/lib/private/barbican` stays):

   ```bash
   sudo nft delete table inet barbican_old
   sudo apt remove barbican           # or: sudo pacman -R barbican
   ```

## Without the packages

Where you ran `barbican --dry-run`: the option is gone, and the hub never changes the firewall anyway. Without an edge it only decides and records, as a dry run did. To see what an edge would block first, run it with [`option dry_run '1'`](/edge/configuration/#dry-run).
