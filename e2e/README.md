# End-to-end tests

Two suites check what barbican does to real traffic, in throwaway VMs under QEMU: the host's firewall and network
are never touched.

```sh
e2e/run.sh                # both suites
e2e/run.sh server         # one of them
KEEP_VM=1 e2e/run.sh      # leave the VMs running afterwards
```

The host needs `qemu-system-x86_64`, `qemu-img`, `genisoimage` (or `mkisofs`), `ssh`, `curl` and read/write access to
`/dev/kvm`, and mise's tools (zig and cargo-zigbuild build static binaries). The first run downloads a Debian cloud
image, OpenWrt's x86-64 image and DB-IP's country database, into `~/.cache/barbican-e2e`, and provisions the server's
image there (cloud-init installs the packages and Docker, a minute or two): `server-<hash>.qcow2`, made again when the
provisioning in `vm.sh` changes. Each run boots both VMs from their images on throwaway disks, while the binaries
build (the `e2e` cargo profile: release settings with the workspace's own crates unoptimised, twice as quick to
compile). OpenWrt's image is used without its boot waits (GRUB's menu, preinit's failsafe key), so the router boots
in a few seconds. CI runs the same on a GitHub runner with KVM, with the images, QEMU's packages and the toolchain
cached, and starts the VMs before it sets up Rust. Each section of a suite prints how long it took.

`e2e/vm.sh <server|router> <up|start|ssh|put|forward|forget|down|destroy>` manages one VM. The two are joined by a UDP tunnel between their
QEMUs: the server is 10.99.0.1, the router's WAN 10.99.0.2. Each is reached over SSH through user-mode networking.

The suites wait for what they check, not for a fixed time: a dropped connection is one that isn't answered within
150 ms on the server (over a veth, an answer takes well under a millisecond) or 300 ms over the link to the router,
and a check that something did *not* happen
waits until the agent has handled what came after it.

## The server suite (`server.sh`)

Runs in the Debian VM as root. Attackers live in network namespaces: `att` with 203.0.113.10 and 1.0.1.10 (an
address the country database puts in China), `by` (a bystander) with 198.51.100.10. barbican runs as the systemd
service, as packaged (its own user, `CAP_NET_ADMIN`), reading a Traefik access log (a file), the journal and a
container's log. It checks that:

- the table is in place when the service reports ready, and the agent doesn't run as root;
- a probe bans its address within seconds, bystanders get through, and replies to the host's own connections to a
  banned address still pass;
- lifting works, and the allow list beats the rules;
- thresholds count (one unknown user from the journal isn't enough, two are), and a container's log is read;
- a blocked country is dropped (thousands of prefixes, loaded merged into ranges) and unblocking works;
- with a list of 300 000 prefixes loaded, a ban and a lift are in place within half a second, a ban removed by hand
  and a deleted table are put right on their own (the agent checks the ruleset's generation, every second here),
  and nothing falls back to the `nft` program;
- bans run out in the kernel with the agent stopped;
- after a reboot (the table deleted), the blocks are back by the time the agent reports ready;
- the edge API is TLS only, serves the certificate `edge-fingerprint` names, refuses an edge with an unknown token,
  gives an edge the whole state, and the agent sees that edge (connected, in dry run, with its blocks) through the
  RPC, and sees it go; an edge on the same host follows through the agent's unix socket, and one configured with
  another user than the socket's owner doesn't send it its token;
- the edge's systemd unit, as packaged, follows the agent through its socket and applies its blocks (in a table of its
  own), `status` reads it, stopping saves the state and leaves the blocks in place, starting with no agent to reach
  puts the saved blocks back first, and `remove` takes its table away;
- the hub in a container from the image (read-only, without capabilities, as nobody) serves the UI, and barbican-edge
  on the host, following it through the socket the container makes, applies what it decides: a probe in a log it
  reads is blocked, a lift and a ban through its UI too; after the container restarts the UI and the edge are back and
  the block held meanwhile; the hub refuses another site's WebSocket; its gate refuses a request without a user, and
  one from an address that isn't the trusted proxy, but answers the healthcheck; a plain GET of the WebSocket's path
  tells the gate's refusal from the hub past it; without a trusted proxy the hub refuses to start.

## The router suite (`router.sh`)

Runs from the host after the server suite: barbican-edge and its LuCI pages are installed in the OpenWrt VM and
follow the server's agent. The attacker is 203.0.113.77 on the server's link to the router; probes are pings to the
router's WAN address. It checks that a ban reaches the router and is dropped there for that address only, that the
agent sees the edge through the RPC (connected, enforcing, its backend, blocks and drop counters, the agents it
follows), that the edge connects again when the agent restarts and keeps its blocks, that a block removed by hand and a
deleted table are put back, that a lift and a ban reach it pushed (in well under 2.5 seconds, SSH round trips
included), that after a reboot with the agent down the blocks are back, and that it follows the agent again once it
returns. It checks that the LuCI views are served too.
