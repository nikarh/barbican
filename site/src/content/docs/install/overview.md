---
title: Overview
description: The parts of Barbican, where each one runs, and the files of a release.
sidebar:
  order: 1
---

Barbican has two parts. The **hub** (`barbican`) reads the logs, decides, keeps the database and serves the UI; it runs on the server whose logs it reads, on the host or in a container, without any privilege, and never changes a firewall. **Edges** (`barbican-edge`) follow one or more hubs and apply their blocks: on the hub's own host, for its services, and on routers, for the whole network.

| Where | Guide |
| --- | --- |
| A container (Docker, Podman), with the edge applying its blocks on the host | [In a container](/install/container/) |
| Debian, Ubuntu and their derivatives | [Debian and Ubuntu](/install/debian/) |
| Arch Linux | [Arch Linux](/install/arch/) |
| Any other Linux with systemd and nftables | [Any other Linux](/install/linux/) |
| A router with OpenWrt | [OpenWrt](/install/openwrt/) |
| A router without nftables (Asuswrt-Merlin, other firmware on older kernels) | [Routers without nftables](/install/iptables/) |
| Coming from a hub that changed the firewall itself | [Upgrading from the hub's own firewall](/install/upgrading/) |

On a server, the packages and the archives have both the hub and the edge; for the edge on the server see [On a Linux host](/edge/linux/). For a router, once both run, [connect the edge to the hub](/edge/overview/#connecting-an-edge-to-a-hub).

## Requirements

- The hub: Linux on x86_64 or aarch64, as any user that can read its logs; or a container runtime. The packages are linked against glibc 2.28 or later (Debian 10, Ubuntu 18.10 and newer, Arch) and run it as a systemd service; the archives have the binaries linked against glibc 2.28 or later (RHEL/Alma/Rocky 8 and newer too), or static ones (musl, the hub with mimalloc as its allocator) that run on any Linux; the image has glibc's few libraries and nothing else.
- The edge on a server: Linux with nftables, as root or with `CAP_NET_ADMIN`; the package runs it as a systemd service.
- The UI: any current browser. The hub answers only your reverse proxy, which authenticates users: [Behind a reverse proxy](/guides/reverse-proxy/).
- An edge on a router: OpenWrt with nftables (x86_64, aarch64, or 32-bit ARM with an FPU), a router with iptables and ipset (32-bit ARM, x86_64), or a Linux server with systemd (x86_64, aarch64; [On a Linux host](/edge/linux/)).

## Release files

Every file is on the [releases page](https://github.com/nikarh/barbican/releases). Asset names never change between releases, so `https://github.com/nikarh/barbican/releases/latest/download/<name>` always points at the newest one. The full list is in [Verifying downloads](/install/verifying/#release-files), with how to check them against the signed checksums.

The `latest` pre-release is built from `main` on every push, with the same files signed the same way and a version such as `0.1.1-dev.205+abc1234` (205 commits up to it, then the commit). It is never marked as GitHub's latest release, so `releases/latest/download/` keeps pointing at the newest `vX.Y.Z`. To try a build of main, download from `https://github.com/nikarh/barbican/releases/download/latest/<name>` instead.

Hubs and edges don't have to be updated together: they work across [edge protocol revisions](/internals/edge-link/#versions), and say which to update when they differ.
