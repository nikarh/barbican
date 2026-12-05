---
title: How the UI is protected
description: Why the UI answers only an authenticating reverse proxy, why the hub runs in a container on a network of its own, and what local processes, LAN hosts and internet attackers can and cannot do.
sidebar:
  order: 4
---

The UI is full control over Barbican: whoever can use it can ban anyone, lift any ban, allow any address and rewrite every rule. It has no login of its own, because your reverse proxy already authenticates users better than a second password prompt would. So the work goes into making sure nothing but an authenticated user, through your reverse proxy, can reach it.

## Which requests are answered

The hub serves the UI and its API on a TCP address (`ui.listen`), and answers a request only when:

- It comes from one of the reverse proxy's addresses (`ui.trusted_proxies`). Without any the hub refuses to start.
- With `ui.user_header`, it carries the user name the reverse proxy authenticated.

Everything else gets a 403, and the hub logs where it came from. Only `/healthz`, which says nothing but `ok`, answers anyone.

## The hub runs in a container

A TCP port is open to every program that can connect from a trusted address. On the host, with the reverse proxy on the same host, that would be any local program; so the hub runs in a container:

- with no capabilities, a read-only file system, and no host network;
- on a network of its own that only your reverse proxy joins, without a published port for the UI.

Trust the reverse proxy's own address, never the whole container network: that network's gateway is the host, so anything on the host could otherwise reach the UI through it and send any header it likes. The hub warns at start when `trusted_proxies` has a loopback address, and when there is no `user_header`.

The firewall isn't the hub's: `barbican-edge` on the host applies its blocks, within limits of its own (see [Limits](/edge/configuration/#limits)). Whoever takes over the hub, through the UI or otherwise, can make the edge block and allow addresses, never its exempt networks, and nothing else on the host.

## Cross-site requests

A reverse proxy that authenticates with a cookie would let any website the user visits open a WebSocket to the UI with that cookie. The hub refuses WebSockets whose `Origin` doesn't match the UI's own host, so only the UI's own page can connect.

## What an attacker can and can't do

| Who | Can | Can't |
| --- | --- | --- |
| Anyone on the internet | Get their own address banned. Use a CDN or open proxy to send requests from addresses you don't ban | Reach the UI or the hub. Get an allowed or exempt address banned. Talk to an edge |
| A host on your LAN | Reach the reverse proxy's login page. Connect to the edge API port | Use the edge API without a token, or impersonate the hub to an edge (pinned certificate). Reach the UI directly |
| A process on the hub's host, not root | Write to logs it may write to, and so get addresses banned (never allowed ones) | Reach the UI, which sits on a network of its own and answers only the reverse proxy's address. Change the firewall |
| Another container on the same host | Nothing through Barbican | Reach the UI |
| Someone who takes over the hub's container | Ban and lift addresses, through the edge on the host | Block the edge's exempt networks, or do anything else on the host: the container has no privileges |
| Root on the hub's host | Everything | |

Everything an attacker can achieve through logs is limited to banning addresses that aren't allowed, and every ban can be lifted in the UI. See [Security](/internals/security/) for logs, the service's sandbox and reporting vulnerabilities.
