---
title: How agents and edges talk
description: The connection between the agent and edge agents, why it is safe on an untrusted network, what an edge can and cannot learn or do, resync after restarts, offline behaviour, and the cost on a router.
sidebar:
  order: 3
---

An edge agent keeps one connection open to the agent it follows. The agent pushes every change down it the moment it happens, and the edge reports back what it applied and what its firewall dropped.

## Who connects to whom

Edges connect out to the agent's edge API. Nothing ever connects to an edge, so a router running one opens no port. The agent listens on the address you give it (`edge.listen`), usually on the LAN, and for an edge on its own host on a unix socket (`edge.socket`).

## Why the connection is safe

- **TLS with a pinned certificate.** The agent makes a self-signed certificate on its first start (or uses one you give it). Each edge is configured with that certificate's SHA-256 fingerprint and accepts that certificate and no other. No certificate authority is involved, so it works with bare LAN addresses, and nobody between the edge and the agent can impersonate the agent, read the traffic or inject bans or allows. Both ends use rustls with aws-lc-rs and agree on TLS 1.3 with a hybrid post-quantum key exchange (X25519MLKEM768), so traffic recorded today can't be decrypted later with a quantum computer.
- **On the same host, a unix socket.** An edge on the agent's own host connects to its socket instead, without TLS: nothing crosses a network. Before it sends its token, the edge asks the kernel which user made the socket (`SO_PEERCRED`) and goes on only if it is the agent's (`uid`), so a socket another program put in its place, or a link to another service's socket, never gets the token.
- **A token per edge.** Each edge has its own client entry on the agent with a token of at least 16 characters. A wrong token is refused before anything else is sent. Removing an edge's client entry (and restarting the agent) cuts that edge off without touching the others.
- **Narrow content.** The agent sends an edge only what it blocks and allows: addresses, prefixes, end times and a list version. No logs, events, rules, user names or configuration ever cross the link. An edge reports counters and its own state, which only appear in the agent's UI.

So the worst a compromised edge can do is lie about its own counters, or stop blocking at the place it runs. It can't change the agent's decisions or see anything beyond the block list. Someone who steals an edge's token can read the block list, and you revoke it by removing that client.

The other way round, an edge takes from its agents only what to block and allow in its own table, within [limits of its own](/edge/configuration/#limits): never its exempt networks or loopback, link-local and multicast addresses, and never more entries than it allows. An allow in its table accepts packets only there: the host's other firewall rules still apply. So the worst a compromised agent can do to an edge is block or unblock addresses that aren't exempt; it can't open the rest of the edge's firewall or run anything on it.

## The conversation

1. The edge sends a hello: its token, the protocol revisions it speaks (see [Versions](#versions)), where its copy of the agent's state is (an epoch and a sequence number), the version of the lists it holds, whether it enforces or runs dry, and whether it wants the lists and IPv6.
2. The agent checks the revisions and the token, or refuses with the reason.
3. It then sends what the edge is missing: only the changes since the edge's sequence number, or the whole state when that's not possible (the agent restarted, or the edge was away too long). If the edge's lists are outdated, the merged country and blocklist list follows, in chunks the edge applies only once all of them arrived.
4. After that, each ban, lift and allow is pushed as it happens, and the lists whenever their version changes.
5. The edge sends status reports when it connects, when something changes, and at least once a minute: what it holds, its drop counters, whether it enforces, errors, memory and uptime, and the other agents it follows.
6. Each side pings after 20 seconds of silence and drops the connection after 60. The edge reconnects with a growing pause (2 to 60 seconds) and resumes from where it was.

An edge that doesn't load IPv6, or doesn't want the lists, gets none of them, which saves both bandwidth and the router's memory. An agent that doesn't load IPv6 itself computes the IPv6 lists only once an edge that wants them connects.

## Offline behaviour

An edge that can't reach its agent keeps what it has. Its blocks stay in the kernel, and the kernel lifts bans as they expire. When the agent comes back, the edge receives only what changed.

At boot, the edge restores its saved state before the network comes up, so a router that restarts while the agent is down still blocks. The state is written to flash only on a clean stop (reboot or upgrade), as two compact files: about 320 KB for 25 000 bans and 500 KB for 100 000 list prefixes. Nothing else is written during normal operation, which matters for a router's flash.

Routers without a battery-backed clock boot with the wrong time until NTP fixes it. Every change carries the agent's clock, and the saved state carries the time it was saved, so ban lengths come out right either way.

## The format and its cost

The link uses a compact binary format of length-prefixed messages with fixed-size records: 18 bytes for an address or prefix, 26 for a ban with its end time. A full state of 25 000 bans and 100 000 list prefixes is 2.4 MB and takes under a millisecond to decode. A ban after a quiet moment reaches a router's firewall as soon as the agent decides it: neither side waits for more changes first. Bursts are batched on both sides. The agent sends the changes that follow within `firewall.batch_interval_ms` (200 ms by default, see [the configuration](/reference/configuration/#firewall)) together, and each edge updates its firewall at most every `apply_interval_ms` (300 ms by default, [its configuration](/edge/configuration/)), so a slow router takes a burst in a few updates rather than one per ban. Between updates an edge only takes changes into its copy of the agents' state, which costs next to nothing.

| Message | Direction | Carries |
| --- | --- | --- |
| hello | edge → agent | protocol revisions, token, epoch and sequence, list version, edge version and firewall backend, flags |
| welcome | agent → edge | protocol revisions, the client's name, the agent's version |
| refuse | agent → edge | the reason, and the protocol revisions the agent speaks |
| ping | both | nothing |
| changes | agent → edge | bans, lifts, allows and their removal, the sequence and the agent's time; full state or a difference |
| list | agent → edge | a chunk of the merged list with its version |
| status | edge → agent | the report, with room for additions older agents skip |

Messages are at most 4 MiB, so a large state spans several.

## Versions

Agents and edges don't have to be updated together. Each side speaks a protocol revision, and works with the other side's revisions from an oldest one on:

- The revision goes up with every change to the protocol. A change that only adds (a field, a message, a flag) leaves the oldest revision alone: each side skips what it doesn't know, and a side sends something whose absence would matter (a new kind of block) only to a peer whose revision has it.
- A change that removes something or changes its meaning raises the oldest revision past the revisions it breaks. A side keeps the older way for a while when it can, so that a release or two still work with it.

Both sides say what they speak when they connect: the edge in its hello, the agent in its welcome. When their revisions differ but each is within what the other works with, they work together, at the older one's revision, and both show a warning: in the agent's **Settings → Edges** and overview, and in the edge's status, its log and its LuCI page. The warning says which side to update (the older) and what it goes without until then. When one is too old for the other, the agent refuses the edge and the edge reports why; again the message says which side to update.

Revision 2 was the last version without this: agents and edges of it work only with their own version. An agent of revision 3 or later still works with edges of revision 2; an edge of revision 3 or later is refused by an agent of revision 2, so update agents first.
