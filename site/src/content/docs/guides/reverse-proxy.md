---
title: Behind a reverse proxy
description: Serving the UI behind a reverse proxy that authenticates users, and the check that answers only that proxy.
sidebar:
  order: 5
---

The UI is full control over the hub: whoever can use it bans, lifts, allows, and changes every rule. It has no login of its own: your reverse proxy authenticates users (forward auth such as Authelia, basic auth), and the hub answers only what that proxy forwarded.

```toml title="/etc/barbican/config.toml"
[ui]
listen = "0.0.0.0:8080"
trusted_proxies = ["172.30.0.2"]
user_header = "Remote-User"
```

The hub serves the UI and its API on `listen` (by default `0.0.0.0:8080`), and checks every request before it answers:

- **`trusted_proxies`**: only requests from these addresses or prefixes, your reverse proxy's, are answered; everything else gets a 403, and the hub logs the address it came from. Required: without it the hub refuses to start.
- **`user_header`**: only requests carrying this header with a value, the user your reverse proxy authenticated. Authelia's forward auth sets `Remote-User`. Without it, any request from the trusted addresses passes, authenticated or not, and the hub warns at start; set it whenever your proxy names the user.
- `/healthz` answers anyone: a container's healthcheck (`barbican healthcheck`) asks it.

The hub also refuses a WebSocket whose `Origin` doesn't match `Host` (or `X-Forwarded-Host`): another site can't use a signed-in browser's cookies to reach it. Pass the browser's `Host` through unchanged.

Run the hub in a container, on a network only the reverse proxy reaches: on the host, anything that can connect from the trusted address, any local program when it is a loopback address, would have the UI. The hub warns at start when `trusted_proxies` has a loopback address. See [How the UI is protected](/internals/control-surface/).

## In a container, with Traefik and Authelia

The image `ghcr.io/nikarh/barbican` runs the hub: see [In a container](/install/container/) for its volumes, its logs and the edge that applies its blocks to the host's firewall. Its UI, behind Traefik with Authelia's forward auth:

```yaml title="compose.yaml"
services:
  barbican:
    image: ghcr.io/nikarh/barbican:latest
    # ... volumes and the rest: see In a container
    networks:
      barbican:
        ipv4_address: 172.30.0.3
    labels:
      traefik.enable: "true"
      traefik.docker.network: barbican
      traefik.http.routers.barbican.rule: Host(`barbican.example.com`)
      traefik.http.routers.barbican.middlewares: authelia@docker
      traefik.http.services.barbican.loadbalancer.server.port: "8080"

  traefik:
    # ...
    networks:
      barbican:
        ipv4_address: 172.30.0.2

networks:
  # Only Traefik and the hub: no other container reaches the UI.
  barbican:
    ipam:
      config: [{ subnet: 172.30.0.0/29 }]
```

with `trusted_proxies = ["172.30.0.2"]` in its configuration.

- **No published port for the UI, no host network.** The hub is on a network of its own with the reverse proxy alone; nothing on the host or in other containers reaches port 8080.
- Give the reverse proxy a fixed address on that network and trust that address alone: **never the network's whole subnet**, whose gateway address is the host itself, so that anything on the host could reach the UI through it with a header of its choosing. Fixing the hub's own address too keeps it from ever taking the reverse proxy's.

The UI is a single page and one WebSocket (`/api/ws`), and works under a path prefix. While the hub can't be reached (stopped, restarting) the UI says so and why, and reconnects on its own: when the WebSocket fails it asks the same path over plain HTTP, and tells apart the hub refusing the request (a 403 that says `forbidden`), the hub accepting it, a sign-in page and an error of the proxy.

## Through SSH, without a reverse proxy

To try the UI without a reverse proxy, the hub can listen on the server's loopback address and trust it, and you reach it through an SSH tunnel:

```toml
[ui]
listen = "127.0.0.1:7381"
trusted_proxies = ["127.0.0.1"]
```

```sh
ssh -L 7381:127.0.0.1:7381 you@server.example.com
# then http://localhost:7381/
```

Any program on the server can then use the UI as well: do it only on a server where nothing else runs that you don't trust.
