---
title: In a container
description: The hub in a container without privileges, and barbican-edge on the host applying its blocks to the host's firewall.
sidebar:
  order: 2
---

The image `ghcr.io/nikarh/barbican` (amd64, arm64) runs the hub: it reads the logs, decides, keeps the database and serves the UI, without any privilege: read-only, without capabilities, as `nobody`. It doesn't touch the host's firewall. `barbican-edge` on the host does, as a systemd service: it follows the hub through a unix socket the hub makes in a directory both share, and applies its bans, lists and allows. A compromised hub can do no more to the host than what an edge takes from it, within [limits of the edge's own](/edge/configuration/#limits).

Releases are tagged `X.Y.Z`, `X.Y` and `latest`; the newest build of `main` is `main`, and each build of `main` is also tagged `sha-<commit>` and with its version, such as `0.1.1-dev.205-abc1234` (205 commits up to it, then the commit; `barbican --version` says `0.1.1-dev.205+abc1234`). The image comes in two variants, each for amd64 and arm64, and neither has a shell or anything else of a distribution:

| Tags | |
| --- | --- |
| `latest`, `X.Y.Z`, `X.Y`, `main` | The hub linked against glibc, with glibc's loader and the four libraries it needs (from Debian), and Debian's record of the `libc6` package they are from, so scanners match them against Debian's advisories; about 20 MB. The one to use |
| `latest-musl`, `X.Y.Z-musl`, `X.Y-musl`, `main-musl` | The static musl binary alone, with mimalloc for its memory allocator, about 16 MB |

The musl build links [mimalloc](https://github.com/microsoft/mimalloc) in place of musl's allocator, which is slow and keeps the memory the hub frees; the hub, SQLite and the TLS library all allocate with it. It runs with mimalloc's defaults, which can be changed with its [environment variables](https://microsoft.github.io/mimalloc/environment.html) (for example `MIMALLOC_PURGE_DELAY=0` hands freed memory back at once). The glibc build uses glibc's allocator, with `GLIBC_TUNABLES=glibc.malloc.mmap_threshold=131072` set in the image: by default glibc keeps the large buffers the hub frees after a list or country change (tens of MB), and with a fixed threshold it hands them back. Setting `GLIBC_TUNABLES` on the container replaces it.

## The hub

```yaml title="compose.yaml"
services:
  barbican:
    image: ghcr.io/nikarh/barbican:latest
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    user: "65534:65534"
    restart: unless-stopped
    volumes:
      - ./config.toml:/etc/barbican/config.toml:ro
      # The database, the downloaded geolocation databases and blocklists.
      - barbican:/var/lib/barbican
      # Where the hub makes the socket the edge on the host connects to.
      - /run/barbican:/run/barbican
      # Logs it reads, read-only.
      - /var/log/traefik:/var/log/traefik:ro

volumes:
  barbican:
```

```toml title="config.toml"
# The UI: see Behind a reverse proxy.
[ui]
trusted_proxies = ["172.30.0.2"]
user_header = "Remote-User"

# The edge on the host follows through this socket.
[edge]
socket = "/run/barbican/edge.sock"
[[edge.client]]
name = "host"
token = "a token of at least 16 characters"

[[source]]
name = "traefik"
parser = "traefik"
file = { path = "/var/log/traefik/access.log" }
```

- `/run/barbican` on the host has to belong to the container's user before the container starts, after every boot too (`/run` is emptied): `d /run/barbican 0755 65534 65534 -` in `/etc/tmpfiles.d/barbican.conf` makes it so.
- The image's healthcheck asks `/healthz` on `127.0.0.1:8080`: keep `ui.listen` on port 8080.
- Its UI is for your reverse proxy only: see [Behind a reverse proxy](/guides/reverse-proxy/) for the network, `trusted_proxies` and `user_header`.
- The edge API for edges on other machines, such as routers, is `[edge] listen` (TLS): publish that port if they connect from elsewhere.
- The image has CA certificates for its downloads (geolocation databases, blocklists), and nothing else: no shell.

### Logs in a container

- **Files**: mount their directories read-only, at the paths the `[[source]]` tables name.
- **Docker containers**: mount a read-only Docker API socket proxy and point `docker.socket` at it; see [Permissions](/guides/sources/#permissions). Never the Docker socket itself, which is root on the host.
- **VictoriaLogs**: reached over the network, as anywhere.
- **The journal**: not from the image, which has no `journalctl`. Run the hub from the packages on the host for journald sources.

Moving a hub from the host into a container, with its bans and settings: [Upgrading from the hub's own firewall](/install/upgrading/#the-hub-moves-into-a-container).

## The edge on the host

Install the `barbican-edge` package ([On a Linux host](/edge/linux/)), and follow the hub through its socket, as the container's user (`65534`), with the token of its `[[edge.client]]`:

```text title="/etc/barbican/edge.conf"
config upstream 'hub'
	option url 'unix:/run/barbican/edge.sock'
	option uid '65534'
	option token 'a token of at least 16 characters'
```

```bash
sudo systemctl enable --now barbican-edge
```

The edge starts before the network and before Docker, and puts its saved blocks back first: they hold at boot while the hub's container isn't running yet, and once it is, the edge follows it. The hub's **Settings → Edges** shows it.
