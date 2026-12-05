#!/usr/bin/env bash
# The server suite: runs inside the server VM as root (e2e/run.sh copies it there with the binaries).
#
# Attackers live in network namespaces routed from the VM: `att` has 203.0.113.10 and 1.0.1.10 (an address the
# geolocation database puts in China), `by` (a bystander) has 198.51.100.10. The VM serves HTTP on 203.0.113.1:8080
# and 198.51.100.1:8080; `att` serves HTTP on 203.0.113.10:9000. The hub runs as the systemd service, reading a
# Traefik access log (a file), the journal and a container's log; it serves its UI on 127.0.0.1:7381, which trusts
# 127.0.0.1 as its proxy (rpc.py's default). barbican-edge's unit follows it through its socket and applies its
# blocks to this host's firewall. At the end the hub runs in a container from the image, and a hub of before the
# edges applied its blocks is upgraded to that.
set -euo pipefail

DIR=/opt/barbican
RPC="python3 ${DIR}/rpc.py"
LOG=/var/log/e2e/access.log
# The log stores of their section, pulled as the VM is provisioned (e2e/vm.sh).
VLOGS_IMAGE=victoriametrics/victoria-logs:v1.55.0
LOKI_IMAGE=grafana/loki:3.6.2
QUICKWIT_IMAGE=quickwit/quickwit:0.9.0
failures=0

# Each section says how long it took, so that the slow ones stand out.
section_start=
say() {
  local now
  now=$(date +%s%3N)
  [[ -z "${section_start}" ]] || printf '  (%d ms)\n' $((now - section_start))
  section_start=${now}
  printf '\n== %s\n' "$*"
}
pass() { printf '  ok   %s\n' "$*"; }
fail() {
  printf '  FAIL %s\n' "$*"
  failures=$((failures + 1))
}

# wait_until <seconds> <command...>: until the command succeeds, or the time is up.
wait_until() {
  local deadline=$((SECONDS + $1))
  shift
  until "$@"; do
    ((SECONDS < deadline)) || return 1
    sleep 0.1
  done
}

# Dropped packets show as a connection that doesn't happen. Over a veth the kernel answers a SYN in well under a
# millisecond, busy or not, so 150 ms without an answer means dropped (each check that finds a block waits that long).
reach() { # <netns> <source address> <target>
  ip netns exec "$1" curl -s -o /dev/null --connect-timeout 0.15 -m 3 --interface "$2" "http://$3:8080/"
}
blocked() { ! reach "$@"; }
att() { reach att 203.0.113.10 203.0.113.1; }
att_blocked() { blocked att 203.0.113.10 203.0.113.1; }
cn() { reach att 1.0.1.10 203.0.113.1; }
cn_blocked() { blocked att 1.0.1.10 203.0.113.1; }
by() { reach by 198.51.100.10 198.51.100.1; }

probe() { # <address>: a Traefik access log line of an exploit probe
  printf '%s - - [10/Nov/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 19 "-" "-" 1 "-" "-" 0ms\n' "$1" >>"${LOG}"
}

active_ban_id() { # <net>
  ${RPC} bans.list '{"active": true}' | python3 -c "
import json, sys
rows = [b for b in json.load(sys.stdin)['rows'] if b['net'] == sys.argv[1]]
print(rows[0]['id'] if rows else '')" "$1"
}
banned() { [[ -n $(active_ban_id "$1") ]]; }
# What blocks an address, for a failure's message: its active bans, whether a list set or the host set holds it,
# and what the hub logged about it.
why_blocked() { # <address>
  local bans
  bans=$(${RPC} bans.list '{"active": true}' | python3 -c "
import json, sys
print('; '.join(f\"{b['net']} ({b['reason']}, since {b['created']})\" for b in json.load(sys.stdin)['rows']
               if b['net'] == sys.argv[1] or b['net'].startswith(sys.argv[1].rsplit('.', 1)[0] + '.')) or 'none')" "$1")
  printf 'bans: %s; in list4: %s; in host4: %s; hub: %s' "${bans}" \
    "$(nft get element inet barbican list4 "{ $1 }" >/dev/null 2>&1 && echo yes || echo no)" \
    "$(nft get element inet barbican host4 "{ $1 }" >/dev/null 2>&1 && echo yes || echo no)" \
    "$(journalctl -u barbican --since "${started_at}" --no-pager -o cat | grep -F "$1" | tail -n 5 | tr '\n' '|')"
}
# Whether the hub has handled an event of this address: what it did about it is in the database by then.
seen() { # <ip>
  ${RPC} events.list "{\"ip\": \"$1\", \"offset\": 0}" | python3 -c "import json, sys; sys.exit(not json.load(sys.stdin)['rows'])"
}
# Whether an edge the hub knows (by its client name) is connected, or not.
edge_connected() { # <name> [the hub's rpc.py]
  ${2:-${RPC}} edges.list | python3 -c 'import json,sys
sys.exit(not {x["name"]: x for x in json.load(sys.stdin)}[sys.argv[1]]["connected"])' "$1" 2>/dev/null
}
edge_disconnected() { ! edge_connected "$@"; }
# The edge's configuration on this host: the packaged one, checking for changes by other programs every second,
# following a hub through its socket.
host_edge_conf() { # <socket> <the hub's uid>
  sed "s/^config barbican 'main'$/&\n\toption check_interval '1'/" "${DIR}/edge.conf"
  printf "\nconfig upstream 'hub'\n\toption url 'unix:%s'\n\toption uid '%s'\n\toption token 'e2e-host-token-0123456789'\n" \
    "$1" "$2"
}
lift() { # <net>
  local id
  id=$(active_ban_id "$1")
  [[ -n ${id} ]] && ${RPC} ban.lift "{\"id\": ${id}}" >/dev/null
}

setup_network() {
  for ns in att by; do ip netns del "${ns}" 2>/dev/null || true; done
  ip link del veth-att 2>/dev/null || true
  ip link del veth-by 2>/dev/null || true
  ip netns add att
  ip link add veth-att type veth peer name eth0 netns att
  ip addr add 203.0.113.1/24 dev veth-att
  ip link set veth-att up
  ip route replace 1.0.1.10/32 dev veth-att
  ip -n att addr add 203.0.113.10/24 dev eth0
  ip -n att addr add 1.0.1.10/32 dev eth0
  ip -n att link set eth0 up
  ip -n att link set lo up
  ip -n att route add default via 203.0.113.1
  ip netns add by
  ip link add veth-by type veth peer name eth0 netns by
  ip addr add 198.51.100.1/24 dev veth-by
  ip link set veth-by up
  ip -n by addr add 198.51.100.10/24 dev eth0
  ip -n by link set eth0 up
  ip -n by route add default via 198.51.100.1
  pkill -f 'http.server 8080' || true
  pkill -f 'http.server 9000' || true
  # Detached, with no descriptor of this script's: its SSH session ends when it does.
  setsid -f sh -c 'cd /tmp && exec python3 -m http.server 8080' </dev/null >/dev/null 2>&1
  setsid -f sh -c 'cd /tmp && exec ip netns exec att python3 -m http.server 9000 --bind 203.0.113.10' \
    </dev/null >/dev/null 2>&1
  wait_until 10 att
}

setup_barbican() {
  systemctl stop barbican barbican-edge 2>/dev/null || true
  nft delete table inet barbican 2>/dev/null || true
  rm -rf /var/lib/barbican /var/lib/private/barbican /var/lib/barbican-edge /var/lib/private/barbican-edge /var/log/e2e
  mkdir -p /var/log/e2e /etc/barbican
  touch "${LOG}"
  chmod 0755 /var/log/e2e
  chmod 0644 "${LOG}"
  cat >/etc/barbican/config.toml <<'EOF'
[ui]
listen = "127.0.0.1:7381"
trusted_proxies = ["127.0.0.1"]

[edge]
listen = "0.0.0.0:7380"
# For an edge on this host, in the service's RuntimeDirectory.
socket = "/run/barbican/edge.sock"
[[edge.client]]
name = "router"
token = "e2e-router-token-0123456789"
[[edge.client]]
name = "host"
token = "e2e-host-token-0123456789"

[geoip]
country = "/opt/barbican/dbip-country-lite.mmdb"
download = false

[[source]]
name = "web"
parser = "traefik"
file = { path = "/var/log/e2e/access.log" }

[[source]]
name = "ssh"
parser = "sshd"
journald = { identifier = "e2e-sshd" }

[[source]]
name = "container"
parser = "sshd"
docker = { container = "e2e-logger" }
EOF
  sed "s#^ExecStart=.*#ExecStart=${DIR}/barbican#" "${DIR}/barbican.service" >/etc/systemd/system/barbican.service
  # The edge's unit, as packaged.
  sed "s#/usr/bin/barbican-edge#${DIR}/barbican-edge#" "${DIR}/barbican-edge.service" >/etc/systemd/system/barbican-edge.service
  mkdir -p /etc/systemd/system/barbican.service.d
  printf '[Service]\nSupplementaryGroups=systemd-journal docker\nEnvironment=RUST_LOG=barbican=debug\n' \
    >/etc/systemd/system/barbican.service.d/e2e.conf
  docker rm -f e2e-logger >/dev/null 2>&1 || true
  docker run -d --name e2e-logger alpine:3 sh -c 'while true; do sleep 1; done' >/dev/null
  systemctl daemon-reload
}

started_at=$(date '+%Y-%m-%d %H:%M:%S')
on_exit() {
  if ((failures > 0)); then
    say "barbican's log"
    journalctl -u barbican --since "${started_at}" --no-pager | tail -n 80
    say "barbican-edge's log"
    journalctl -u barbican-edge --since "${started_at}" --no-pager | tail -n 40
  fi
}
trap on_exit EXIT

say "setup"
setup_network
setup_barbican

say "start"
if systemctl start barbican; then pass "the hub starts"; else fail "start"; fi
id_user=$(systemctl show -p User --value barbican)
pid=$(systemctl show -p MainPID --value barbican)
if [[ $(stat -c %U "/proc/${pid}") != root ]]; then pass "runs as its own user (${id_user:-dynamic})"; else fail "runs as root"; fi
if grep -q '^CapEff:\s*0*$' "/proc/${pid}/status"; then pass "without any capability"; else fail "capabilities: $(grep ^Cap "/proc/${pid}/status")"; fi
if ! nft list table inet barbican >/dev/null 2>&1; then pass "the hub leaves the firewall alone"; else fail "the hub made a table"; fi
hub_uid=$(stat -c %u /run/barbican/edge.sock)
host_edge_conf /run/barbican/edge.sock "${hub_uid}" >/etc/barbican/edge.conf
chmod 0600 /etc/barbican/edge.conf
systemctl daemon-reload
if systemctl start barbican-edge && nft list table inet barbican >/dev/null && wait_until 10 edge_connected host; then
  pass "the edge on this host follows it, its table in place"
else
  fail "the edge: $(journalctl -u barbican-edge -n 20 --no-pager)"
fi
if att && by; then pass "everyone reaches the service"; else fail "the service isn't reachable"; fi

say "a probe bans its address"
probe 203.0.113.10
if wait_until 5 att_blocked; then pass "the prober is blocked"; else fail "the prober still gets through"; fi
if by; then pass "others still get through"; else fail "a bystander is blocked"; fi
if [[ -n $(active_ban_id 203.0.113.10) ]]; then pass "the ban is listed"; else fail "the ban isn't listed"; fi
if curl -s -o /dev/null -m 2 http://203.0.113.10:9000/; then pass "replies to the host's own connections pass"; else fail "outbound to a banned address broke"; fi

say "lifting a ban"
lift 203.0.113.10
if wait_until 5 att; then pass "lifted"; else fail "still blocked after lifting"; fi

say "the allow list wins"
entry=$(${RPC} entry.save '{"net": "203.0.113.0/24", "allow": true, "note": "e2e", "secs": null}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
probe 203.0.113.10
# An allowed address leaves no trace; a probe after it, from elsewhere, is handled after it.
probe 192.0.2.10
wait_until 5 banned 192.0.2.10 || true
if att && ! banned 203.0.113.10; then pass "an allowed address isn't banned"; else fail "an allowed address was banned"; fi
${RPC} entry.delete "{\"id\": ${entry}}" >/dev/null
lift 192.0.2.10

say "thresholds, from the journal"
systemd-cat -t e2e-sshd echo "Invalid user admin from 198.51.100.10 port 4242"
wait_until 5 seen 198.51.100.10 || true
if by && ! banned 198.51.100.10; then pass "one unknown user isn't enough"; else fail "banned on the first unknown user"; fi
systemd-cat -t e2e-sshd echo "Invalid user oracle from 198.51.100.10 port 4243"
if wait_until 5 blocked by 198.51.100.10 198.51.100.1; then pass "the second one bans"; else fail "not banned after two unknown users"; fi
lift 198.51.100.10

say "a container's log"
docker exec e2e-logger sh -c 'echo "banner exchange: Connection from 203.0.113.10 port 5: invalid format" > /proc/1/fd/1'
if wait_until 15 att_blocked; then pass "a probe in a container's log bans"; else fail "the container's log isn't read"; fi
lift 203.0.113.10
wait_until 5 att || true

say "countries"
policy=$(${RPC} policy.get | python3 -c 'import json,sys; p=json.load(sys.stdin); p["blockedCountries"]=["CN"]; print(json.dumps(p))')
${RPC} policy.update "${policy}" >/dev/null
if wait_until 30 cn_blocked; then pass "a blocked country's address is dropped"; else fail "a blocked country gets through"; fi
if att; then pass "other countries get through"; else fail "an address of another country is blocked"; fi
# Its prefixes merged into ranges: runs of adjacent prefixes that are no prefix together are one element each.
read -r count ranges < <(nft -j list set inet barbican list4 | python3 -c '
import json, sys
elems = [e for i in json.load(sys.stdin)["nftables"] if "set" in i for e in i["set"].get("elem", [])]
print(len(elems), sum(1 for e in elems if isinstance(e, dict) and "range" in e))')
if ((count > 1000 && ranges > 0)); then pass "the country is in the set as ${count} elements, ${ranges} of them ranges"; else fail "${count} elements, ${ranges} ranges"; fi
policy=$(${RPC} policy.get | python3 -c 'import json,sys; p=json.load(sys.stdin); p["blockedCountries"]=[]; print(json.dumps(p))')
${RPC} policy.update "${policy}" >/dev/null
if wait_until 30 cn; then pass "unblocked"; else fail "still blocked after unblocking the country"; fi

say "a large list loaded"
# 300 000 prefixes, 1.0.1.0/24 among them: changing a set must not cost more for it (nft alone reads every set's
# elements before any change, seconds with a list this size).
mkdir -p /tmp/biglist
python3 -c '
print("1.0.1.0/24")
for i in range(299999):
    n = (11 << 16) + 2 * i
    print(f"{n >> 16}.{(n >> 8) & 255}.{n & 255}.0/24")' >/tmp/biglist/list.txt
setsid -f sh -c 'cd /tmp/biglist && exec python3 -m http.server 8098 --bind 127.0.0.1' </dev/null >/dev/null 2>&1
wait_until 5 curl -fs -o /dev/null http://127.0.0.1:8098/list.txt
big=$(${RPC} feed.save '{"id": 0, "name": "e2e large", "url": "http://127.0.0.1:8098/list.txt", "enabled": true, "block": true, "refreshSecs": 86400, "username": null, "password": null}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["def"]["id"])')
if wait_until 60 cn_blocked; then pass "a list of 300000 prefixes is loaded"; else fail "the large list isn't loaded"; fi
# How long from asking until packets are dropped (or pass again): each probe that gets through takes a moment, the
# first one dropped is when the change was in place.
time_until() { # <check>
  local start now
  start=$(date +%s%N)
  while :; do
    now=$(date +%s%N)
    "$@" && break
    ((now - start < 10000000000)) || break
  done
  echo $(((now - start) / 1000000))
}
${RPC} ban.create '{"net": "203.0.113.10", "secs": 600, "reason": "e2e"}' >/dev/null &
ms=$(time_until att_blocked)
wait
if ((ms < 500)); then pass "a ban is in place within ${ms} ms"; else fail "a ban took ${ms} ms with the large list loaded"; fi
# Whether it passes, at once: over a veth an answer takes well under a millisecond.
att_now() { ip netns exec att curl -s -o /dev/null --connect-timeout 0.05 -m 1 --interface 203.0.113.10 http://203.0.113.1:8080/; }
id=$(active_ban_id 203.0.113.10)
${RPC} ban.lift "{\"id\": ${id}}" >/dev/null &
ms=$(time_until att_now)
wait
if ((ms < 500)); then pass "lifted within ${ms} ms"; else fail "lifting took ${ms} ms with the large list loaded"; fi
# Another program changing the table while the edge runs: its next check of the ruleset's generation (every second
# here) notices, and it is put right.
${RPC} ban.create '{"net": "203.0.113.10", "secs": 600, "reason": "e2e"}' >/dev/null
wait_until 5 att_blocked || true
nft delete element inet barbican host4 '{ 203.0.113.10 }'
if wait_until 5 att_blocked; then pass "a ban removed by hand is put back"; else fail "a ban removed by hand stays removed"; fi
nft delete table inet barbican
if wait_until 10 att_blocked && cn_blocked; then pass "a deleted table comes back, bans and lists in it"; else fail "not repaired after deleting the table"; fi
lift 203.0.113.10
${RPC} feed.delete "{\"id\": ${big}}" >/dev/null
if wait_until 30 cn; then pass "removing the list unblocks"; else fail "still blocked after removing the large list"; fi
pkill -f 'http.server 8098' || true
if journalctl -u barbican-edge --since "${started_at}" | grep -q "using nft instead"; then
  fail "netlink failed: $(journalctl -u barbican-edge --since "${started_at}" | grep "using nft instead" | head -1)"
else
  pass "elements changed over netlink throughout"
fi

say "bans run out in the kernel"
${RPC} ban.create '{"net": "203.0.113.10", "secs": 5, "reason": "e2e"}' >/dev/null
if wait_until 5 att_blocked; then pass "a ban by hand blocks"; else fail "a ban by hand doesn't block"; fi
systemctl stop barbican
if att_blocked; then pass "the hub stopping leaves the edge's blocks in place"; else fail "the hub stopping removed the blocks"; fi
if wait_until 8 att; then pass "the kernel lifted the ban on time, without the hub"; else fail "the ban outlived its time"; fi

say "a reboot"
systemctl start barbican
wait_until 10 edge_connected host || true
${RPC} ban.create '{"net": "203.0.113.10", "secs": null, "reason": "e2e forever"}' >/dev/null
wait_until 5 att_blocked || true
# What was dropped: the kernel's counter of the ban rules, and the hub's total of what the edge reported (it reads
# its counters every second here: check_interval).
kernel_dropped() { nft -j list chain inet barbican prerouting | python3 -c 'import json,sys; print(sum(e["counter"]["packets"] for i in json.load(sys.stdin)["nftables"] if "rule" in i and i["rule"].get("comment") == "blocked" for e in i["rule"]["expr"] if "counter" in e))'; }
total_dropped() { ${RPC} edges.list | python3 -c 'import json,sys; r = {x["name"]: x for x in json.load(sys.stdin)}["host"]["report"]; print(r["droppedBlocked"] if r else 0)'; }
att_blocked || true
before=$(kernel_dropped)
total_seen() { (($(total_dropped) >= before)); }
wait_until 5 total_seen || true
total_before=$(total_dropped)
systemctl restart barbican-edge
if ((before > 0)) && (($(kernel_dropped) >= before)); then
  pass "the edge restarting keeps the kernel's drop counters (${before} packets)"
else
  fail "the drop counters started again after a restart: ${before}, then $(kernel_dropped)"
fi
systemctl restart barbican
# Shown again once the edge reports after reconnecting: from the database, its reading added.
total_back() { (($(total_dropped) >= total_before)); }
if wait_until 10 total_back; then pass "the hub restarting keeps the total"; else fail "the total dropped: ${total_before}, then $(total_dropped)"; fi
systemctl stop barbican barbican-edge
# A reboot loses the table.
nft delete table inet barbican
if att; then pass "without the table, traffic passes"; else fail "blocked without the table"; fi
# The edge starts before the hub, as at boot (before the network, and Docker): its saved state is all it has.
systemctl start barbican-edge
if att_blocked; then pass "blocks are back by the time the edge's unit has started, without the hub"; else fail "blocks came back late"; fi
systemctl start barbican
wait_until 10 edge_connected host || true
# The table is new and its counters start from 0; the total goes on from where it was.
att_blocked || true
total_kept() { (($(total_dropped) > total_before)); }
if wait_until 5 total_kept; then
  pass "the drop total survives the table being made anew ($(total_dropped) packets, kernel $(kernel_dropped))"
else
  fail "the total after the table was made anew: $(total_dropped), before ${total_before}"
fi

say "the edge API"
if ! curl -s -m 3 -o /dev/null http://127.0.0.1:7380/; then
  pass "plain HTTP is refused (TLS only)"
else
  fail "answers plain HTTP"
fi
command -v openssl >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssl >/dev/null
FINGERPRINT=$(${DIR}/barbican edge-fingerprint --config /etc/barbican/config.toml)
served=$(openssl s_client -connect 127.0.0.1:7380 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 | cut -d= -f2)
if [[ ${served} == "${FINGERPRINT}" ]]; then pass "edge-fingerprint prints the served certificate's fingerprint"; else fail "fingerprint ${FINGERPRINT} != ${served}"; fi
# Edges that only follow (dry run): one with a token the hub doesn't know, one with the right one.
edge_conf() { # <name> <token>
  cat <<EOF2
config barbican 'main'
	option dry_run '1'
	option state '/tmp/edge-$1-state.json'
	option status '/tmp/edge-$1-status.json'

config upstream 'server'
	option url 'https://127.0.0.1:7380'
	option fingerprint '${FINGERPRINT}'
	option token '$2'
EOF2
}
edge_conf stranger 'not-a-known-token-0123456789' >/tmp/edge-stranger.conf
edge_conf follower 'e2e-router-token-0123456789' >/tmp/edge-follower.conf
rm -f /tmp/edge-stranger-* /tmp/edge-follower-*
for name in stranger follower; do
  setsid -f sh -c "exec ${DIR}/barbican-edge-ipset --config /tmp/edge-${name}.conf >/tmp/edge-${name}.log 2>&1" </dev/null
done
refused() { grep -q "refused this edge: unknown token" /tmp/edge-stranger.log 2>/dev/null; }
if wait_until 10 refused; then pass "refuses an edge without a known token"; else fail "the stranger: $(cat /tmp/edge-stranger.log)"; fi
followed() { grep -q '"203.0.113.10"' /tmp/edge-follower-status.json 2>/dev/null; }
if wait_until 10 followed; then pass "gives an edge the whole state"; else fail "the follower: $(cat /tmp/edge-follower.log)"; fi
edge_seen() {
  ${RPC} edges.list | python3 -c 'import json,sys
e = {x["name"]: x for x in json.load(sys.stdin)}["router"]
assert e["connected"] and e["enforcing"] is False and e["report"]["blocks"] >= 1, e'
}
if wait_until 10 edge_seen; then pass "the hub sees the edge connected, in dry run, with its blocks"; else fail "edges: $(${RPC} edges.list)"; fi
pkill -f "edge-stranger.conf" || true
pkill -f "edge-follower.conf" || true
if wait_until 10 edge_disconnected router; then pass "and sees it go"; else fail "the edge still shows as connected"; fi
# An edge on this host, through the hub's unix socket: only one made by the hub's user is spoken to.
local_conf() { # <name> <uid>
  cat <<EOF2
config barbican 'main'
	option dry_run '1'
	option state '/tmp/edge-$1-state.json'
	option status '/tmp/edge-$1-status.json'

config upstream 'local'
	option url 'unix:/run/barbican/edge.sock'
	option uid '$2'
	option token 'e2e-router-token-0123456789'
EOF2
}
local_conf local "${hub_uid}" >/tmp/edge-local.conf
local_conf impostor 0 >/tmp/edge-impostor.conf
rm -f /tmp/edge-local-* /tmp/edge-impostor-*
for name in local impostor; do
  setsid -f sh -c "exec ${DIR}/barbican-edge-ipset --config /tmp/edge-${name}.conf >/tmp/edge-${name}.log 2>&1" </dev/null
done
local_follows() { grep -q '"203.0.113.10"' /tmp/edge-local-status.json 2>/dev/null; }
if wait_until 10 local_follows && wait_until 10 edge_seen; then
  pass "an edge on this host follows through the unix socket"
else
  fail "the local edge: $(cat /tmp/edge-local.log)"
fi
mistrusted() { grep -q "not the hub's (0): not speaking to it" /tmp/edge-impostor.log 2>/dev/null; }
if wait_until 10 mistrusted; then pass "a socket of another user than the configured one isn't spoken to"; else fail "the impostor check: $(cat /tmp/edge-impostor.log)"; fi
pkill -f "edge-local.conf" || true
pkill -f "edge-impostor.conf" || true
wait_until 10 edge_disconnected router || true

say "the edge's unit (barbican-edge.service)"
host_blocks() { nft get element inet barbican host4 '{ 203.0.113.10 }' >/dev/null 2>&1; }
host_status() {
  "${DIR}/barbican-edge" --config /etc/barbican/edge.conf status | python3 -c 'import json,sys
u = json.load(sys.stdin)["upstreams"][0]
sys.exit(not u["connected"])'
}
if wait_until 10 host_status; then pass "status reads the running edge's status"; else fail "status: $("${DIR}/barbican-edge" --config /etc/barbican/edge.conf status 2>&1)"; fi
systemctl stop barbican-edge
if host_blocks && test -s /var/lib/barbican-edge/state; then
  pass "stopping saves the state and leaves the blocks in place"
else
  fail "after stopping: $(ls -la /var/lib/barbican-edge/ 2>&1)"
fi
# No hub to reach: the blocks come back from the saved state as the unit starts, before it is up.
nft delete table inet barbican
host_edge_conf /run/barbican/missing.sock "${hub_uid}" >/etc/barbican/edge.conf
if systemctl start barbican-edge && host_blocks; then pass "starting puts the saved blocks back first"; else fail "not restored: $(journalctl -u barbican-edge -n 20 --no-pager)"; fi
systemctl stop barbican-edge
if "${DIR}/barbican-edge" --config /etc/barbican/edge.conf remove && ! nft list table inet barbican >/dev/null 2>&1; then
  pass "remove takes its table away"
else
  fail "the table is still there"
fi
host_edge_conf /run/barbican/edge.sock "${hub_uid}" >/etc/barbican/edge.conf
systemctl start barbican-edge
wait_until 10 edge_connected host || true
lift 203.0.113.10

say "downloads and blocklists (internet)"
# The ASN database is downloaded from DB-IP when missing.
sed -i 's#^download = false#asn = "/var/lib/barbican/dbip-asn-lite.mmdb"\ndownload = true#' /etc/barbican/config.toml
systemctl restart barbican
asn_known() { ${RPC} ip.get '{"ip": "1.1.1.1"}' | python3 -c 'import json,sys; sys.exit(json.load(sys.stdin)["asn"] != 13335)'; }
if wait_until 180 asn_known; then pass "the ASN database is downloaded (1.1.1.1 is AS13335)"; else fail "no ASN database after downloading"; fi
# A real public list.
${RPC} feed.save '{"id": 0, "name": "Spamhaus DROP", "url": "https://www.spamhaus.org/drop/drop_v4.json", "enabled": true, "block": false, "refreshSecs": 43200, "username": null, "password": null}' >/dev/null
drop_fetched() { ${RPC} feeds.list | python3 -c 'import json,sys; f=[x for x in json.load(sys.stdin) if x["def"]["name"]=="Spamhaus DROP"][0]; sys.exit(not (f["count"] > 100 and f["error"] is None))'; }
if wait_until 120 drop_fetched; then pass "Spamhaus DROP is fetched"; else fail "Spamhaus DROP: $(${RPC} feeds.list)"; fi
# A list served here, blocking: its prefix is dropped as a whole.
mkdir -p /tmp/feed && printf '# e2e\n198.51.100.0/24 ; bystanders\n' >/tmp/feed/list.txt
setsid -f sh -c 'cd /tmp/feed && exec python3 -m http.server 8099 --bind 127.0.0.1' </dev/null >/dev/null 2>&1
wait_until 5 curl -fs -o /dev/null http://127.0.0.1:8099/list.txt
# The bystander first gets through: otherwise the list's block can't be told from what blocked it before.
if wait_until 10 by; then pass "the bystander gets through before the list"; else fail "the bystander is blocked before the list: $(why_blocked 198.51.100.10)"; fi
feed=$(${RPC} feed.save '{"id": 0, "name": "e2e", "url": "http://127.0.0.1:8099/list.txt", "enabled": true, "block": true, "refreshSecs": 3600, "username": null, "password": null}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["def"]["id"])')
if wait_until 30 blocked by 198.51.100.10 198.51.100.1; then pass "a blocking list drops what it lists"; else fail "the blocking list doesn't block"; fi
if att; then pass "others still get through"; else fail "a blocking list blocked more than it lists"; fi
${RPC} feed.delete "{\"id\": ${feed}}" >/dev/null
if wait_until 10 by; then pass "removing the list unblocks"; else fail "still blocked after removing the list: $(why_blocked 198.51.100.10)"; fi
# Lists of one JSON document (fetched together), of networks and of user agents, added at once as the catalog does.
cat >/tmp/feed/bots.json <<'EOF2'
{"services": {"A": {"ipv4": ["198.51.100.0/25"], "ipv6": []}, "B (b)": {"ipv4": ["203.0.113.7"], "ipv6": ["2001:db8::/48"]}}}
EOF2
printf 'ASN,Entity\n13335,"Cloudflare, Inc."\n' >/tmp/feed/asns.csv
printf 'User-agent: GPTBot\nUser-agent: CCBot\nDisallow: /\n' >/tmp/feed/robots.txt
feed_def() { # <name> <file> <content> <select or null>
  printf '{"id": 0, "name": "%s", "url": "http://127.0.0.1:8099/%s", "enabled": true, "block": false, "refreshSecs": 3600, "username": null, "password": null, "content": "%s", "select": %s, "catalog": null}' "$@"
}
${RPC} feeds.apply "{\"delete\": [], \"save\": [$(feed_def bots-a bots.json addresses '"/services/A"'), $(feed_def bots-b bots.json addresses '"/services/B (b)"'), $(feed_def asns asns.csv networks null), $(feed_def agents robots.txt agents null)]}" >/dev/null
feeds_are() { # <python condition on f, the feeds by name>
  ${RPC} feeds.list | python3 -c 'import json,sys; f={x["def"]["name"]: x for x in json.load(sys.stdin)}; sys.exit(not eval(sys.argv[1]))' "$1"
}
if wait_until 60 feeds_are 'f["bots-a"]["count"] == 1 and f["bots-b"]["count"] == 2 and f["agents"]["count"] == 2'; then
  pass "services of one JSON document and a list of user agents are read"
else
  fail "lists: $(${RPC} feeds.list)"
fi
listed_in() { ${RPC} ip.get "{\"ip\": \"$1\"}" | python3 -c 'import json,sys; sys.exit(sys.argv[1] not in json.load(sys.stdin)["listed"])' "$2"; }
if listed_in 203.0.113.7 bots-b && ! listed_in 203.0.113.7 bots-a; then pass "an address is listed in its service's list only"; else fail "listed: $(${RPC} ip.get '{"ip": "203.0.113.7"}')"; fi
if wait_until 30 feeds_are 'f["asns"]["count"] == 1 and f["asns"]["extent"]["prefixes"] > 10' && listed_in 1.1.1.1 asns; then
  pass "a list of networks stands for their prefixes in the ASN database"
else
  fail "networks: $(${RPC} ip.get '{"ip": "1.1.1.1"}')"
fi
for id in $(${RPC} feeds.list | python3 -c 'import json,sys; print(" ".join(str(f["def"]["id"]) for f in json.load(sys.stdin) if f["def"]["url"].startswith("http://127.0.0.1:8099/")))'); do
  ${RPC} feed.delete "{\"id\": ${id}}" >/dev/null
done
pkill -f 'http.server 8099' || true

say "log stores (VictoriaLogs, Loki, Quickwit)"
# The stores in containers, as provisioned (e2e/vm.sh), each with a failed root login from an address of its own.
docker rm -f e2e-vlogs e2e-loki e2e-quickwit >/dev/null 2>&1 || true
for image in "${VLOGS_IMAGE}" "${LOKI_IMAGE}" "${QUICKWIT_IMAGE}"; do
  docker image inspect "${image}" >/dev/null 2>&1 || docker pull -q "${image}" >/dev/null
done
docker run -d --name e2e-vlogs -p 127.0.0.1:9428:9428 "${VLOGS_IMAGE}" >/dev/null
docker run -d --name e2e-loki -p 127.0.0.1:3100:3100 "${LOKI_IMAGE}" >/dev/null
docker run -d --name e2e-quickwit -p 127.0.0.1:7280:7280 "${QUICKWIT_IMAGE}" run >/dev/null
stores_up() {
  curl -fs -o /dev/null http://127.0.0.1:9428/health && curl -fs -o /dev/null http://127.0.0.1:3100/ready &&
    curl -fs -o /dev/null http://127.0.0.1:7280/health/readyz
}
wait_until 90 stores_up || fail "the log stores didn't start: $(docker logs e2e-loki 2>&1 | tail -3)"
# An index as Quickwit's OpenTelemetry one has it: times kept to the millisecond, returned in nanoseconds, the line
# in a field of an object; committed every second.
curl -fs -o /dev/null -X POST http://127.0.0.1:7280/api/v1/indexes -H 'Content-Type: application/yaml' --data-binary @- <<'EOF2'
version: 0.9
index_id: e2e
doc_mapping:
  mode: dynamic
  field_mappings:
    - {name: timestamp_nanos, type: datetime, input_formats: [unix_timestamp], output_format: unix_timestamp_nanos, indexed: false, fast: true, fast_precision: milliseconds}
    - {name: service_name, type: text, tokenizer: raw}
    - {name: body, type: json}
  timestamp_field: timestamp_nanos
indexing_settings:
  commit_timeout_secs: 1
EOF2
# A new index's first commit takes longer than the next ones (its indexing pipeline starts): wait for one, so that the
# test's lines are searchable within the source's delay.
curl -fs -o /dev/null -X POST http://127.0.0.1:7280/api/v1/e2e/ingest --data-binary @- <<EOF2
{"timestamp_nanos": $(date +%s), "service_name": "warmup", "body": {"message": "warmup"}}
EOF2
qw_warm() { curl -fs 'http://127.0.0.1:7280/api/v1/e2e/search?query=service_name:warmup' | grep -Eq '"num_hits": ?1\b'; }
wait_until 60 qw_warm || fail "Quickwit doesn't index: $(docker logs e2e-quickwit 2>&1 | tail -3)"
failed_root() { echo "Failed password for root from $1 port 4242 ssh2"; }
log_to_stores_at() { # <unix nanoseconds> <VictoriaLogs' address> <Loki's> <Quickwit's>: a failed root login in each,
  # at that time (VictoriaLogs answers 200 to lines sent as a form, and drops them; Loki takes lines older than a
  # stream's last only within an hour of it, so each address has a stream of its own)
  local ns=$1 time
  time=$(date -u -d "@$((ns / 1000000000)).$(printf %09d $((ns % 1000000000)))" +%Y-%m-%dT%H:%M:%S.%NZ)
  printf '{"_time": "%s", "_msg": "%s", "app": "sshd"}\n' "${time}" "$(failed_root "$2")" |
    curl -fs -X POST 'http://127.0.0.1:9428/insert/jsonline?_stream_fields=app' -H 'Content-Type: application/stream+json' \
      --data-binary @-
  printf '{"streams": [{"stream": {"job": "sshd", "from": "%s"}, "values": [["%s", "%s"]]}]}' "$3" "${ns}" "$(failed_root "$3")" |
    curl -fs -X POST http://127.0.0.1:3100/loki/api/v1/push -H 'Content-Type: application/json' --data-binary @-
  printf '{"timestamp_nanos": %s, "service_name": "sshd", "body": {"message": "%s"}}\n' "$((ns / 1000000000))" "$(failed_root "$4")" |
    curl -fs -o /dev/null -X POST http://127.0.0.1:7280/api/v1/e2e/ingest --data-binary @-
}
log_to_stores() { log_to_stores_at "$(date +%s%N)" "$@"; }
cp /etc/barbican/config.toml /tmp/config-before-stores.toml
cat >>/etc/barbican/config.toml <<'EOF2'

[[source]]
name = "vlogs"
parser = "sshd"
victorialogs = { url = "http://127.0.0.1:9428", query = "app:sshd" }

[[source]]
name = "loki"
parser = "sshd"
loki = { url = "http://127.0.0.1:3100", query = '{job="sshd"}', delay_secs = 2 }

[[source]]
name = "quickwit"
parser = "sshd"
quickwit = { url = "http://127.0.0.1:7280", index = "e2e", query = "service_name:sshd", timestamp = "timestamp_nanos", message = "body.message", delay_secs = 4 }
EOF2
systemctl restart barbican
stores_read() { # <python condition on s, the sources by name>
  ${RPC} overview.get | python3 -c 'import json,sys; s={x["name"]: x for x in json.load(sys.stdin)["sources"]}; sys.exit(not eval(sys.argv[1]))' "$1"
}
wait_until 20 stores_read 'all(s[n]["connected"] for n in ("vlogs", "loki", "quickwit"))' || true
log_to_stores 192.0.2.31 192.0.2.32 192.0.2.33
for store in "VictoriaLogs 192.0.2.31" "Loki 192.0.2.32" "Quickwit 192.0.2.33"; do
  if wait_until 30 banned "${store#* }"; then pass "a line in ${store% *} bans its address"; else fail "${store% *}: $(${RPC} overview.get)"; fi
done
# Logged while the hub is stopped: read after it starts again, once (each source counts its lines since the start).
systemctl stop barbican
log_to_stores 192.0.2.34 192.0.2.35 192.0.2.36
systemctl start barbican
if wait_until 30 stores_read 's["loki"]["lines"] == 1 and s["quickwit"]["lines"] == 1'; then
  pass "lines logged to Loki and Quickwit while the hub was stopped are read when it starts, and nothing twice"
else
  fail "after the restart: $(${RPC} overview.get)"
fi
if wait_until 30 banned 192.0.2.35 && banned 192.0.2.36; then pass "and ban their addresses"; else fail "not banned after the restart"; fi
if wait_until 30 stores_read 's["vlogs"]["lines"] == 1'; then
  pass "VictoriaLogs too"
else
  fail "VictoriaLogs after the restart: $(${RPC} overview.get)"
fi
# History from before the hub read the stores (it starts an hour back), imported from them while it is stopped, as
# its user.
systemctl stop barbican
past=$(($(date +%s) - 7200))
log_to_stores_at "${past}000000000" 192.0.2.41 192.0.2.42 192.0.2.43
as_hub() { systemd-run --wait --pipe --quiet -p DynamicUser=yes -p User=barbican -p StateDirectory=barbican "$@"; }
sleep 3 # Quickwit's commit
if ! as_hub "${DIR}/barbican" import --config /etc/barbican/config.toml --since 3h loki >/tmp/import.log 2>&1 &&
  grep -q 'give --until' /tmp/import.log; then
  pass "import refuses to read again what a store source has read, without --until"
else
  fail "import without --until: $(cat /tmp/import.log)"
fi
until=$(date -u -d "@$((past + 600))" +%Y-%m-%dT%H:%M:%SZ)
if "${DIR}/barbican" history --config /etc/barbican/config.toml --since 3h --until "${until}" quickwit |
  grep -q ' Failed password for root from 192.0.2.43 port'; then
  pass "history prints a store's lines with their times"
else
  fail "history: $("${DIR}/barbican" history --config /etc/barbican/config.toml --since 3h --until "${until}" quickwit 2>&1)"
fi
if as_hub "${DIR}/barbican" import --config /etc/barbican/config.toml --since 3h --until "${until}" vlogs loki quickwit \
  >/tmp/import.log 2>&1; then
  pass "import reads the stores' history"
else
  fail "import: $(cat /tmp/import.log)"
fi
systemctl start barbican
if wait_until 15 banned 192.0.2.41 && banned 192.0.2.42 && banned 192.0.2.43; then
  pass "and bans what it finds"
else
  fail "not banned after the import: $(cat /tmp/import.log)"
fi
wait_until 20 stores_read 'all(s[n]["connected"] for n in ("vlogs", "loki", "quickwit"))' || true
log_to_stores 192.0.2.44 192.0.2.45 192.0.2.46
if wait_until 30 banned 192.0.2.44 && wait_until 30 banned 192.0.2.45 && wait_until 30 banned 192.0.2.46; then
  pass "the hub goes on reading the stores after an import"
else
  fail "after the import: $(${RPC} overview.get)"
fi
cp /tmp/config-before-stores.toml /etc/barbican/config.toml
systemctl restart barbican
docker rm -f e2e-vlogs e2e-loki e2e-quickwit >/dev/null

say "receivers (syslog over TLS, systemd-journal-upload)"
# An authority, the hub's certificate for localhost, and a sender's.
pki=/etc/barbican/receivers
rm -rf "${pki}" && mkdir -p "${pki}"
(
  cd "${pki}"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -days 2 \
    -subj /CN=e2e-ca -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign 2>/dev/null
  for name in hub sender; do
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "${name}.key" -out "${name}.csr" \
      -subj "/CN=${name}" 2>/dev/null
  done
  openssl x509 -req -in hub.csr -CA ca.pem -CAkey ca.key -out hub.pem -days 2 \
    -extfile <(printf 'subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n') 2>/dev/null
  openssl x509 -req -in sender.csr -CA ca.pem -CAkey ca.key -out sender.pem -days 2 \
    -extfile <(printf 'subjectAltName=DNS:sender.example.com\nextendedKeyUsage=clientAuth\n') 2>/dev/null
  chmod 0644 ./*
)
cp /etc/barbican/config.toml /tmp/config-before-receivers.toml
cat >>/etc/barbican/config.toml <<EOF2

[syslog]
listen = "127.0.0.1:6514"
cert = "${pki}/hub.pem"
key = "${pki}/hub.key"
client_ca = "${pki}/ca.pem"

[[syslog.sender]]
hosts = ["e2e-host", "$(hostname)"]
certificate = "sender.example.com"

[journal_remote]
listen = "127.0.0.1:19532"

[[journal_remote.sender]]
hosts = ["$(hostname)"]
addresses = ["127.0.0.1/32"]

[[source]]
name = "syslog"
parser = "sshd"
syslog = { app = "e2e-sys" }

[[source]]
name = "uploaded"
parser = "sshd"
journal_remote = { identifier = "e2e-remote" }
EOF2
# The package's own receiver would take the port.
systemctl disable --now systemd-journal-remote.socket systemd-journal-remote.service >/dev/null 2>&1 || true
systemctl restart barbican
wait_until 20 stores_read 's["syslog"]["connected"] and s["uploaded"]["connected"]' || true
send_syslog() { # <address> <host> [with a certificate]: a failed root login over TLS, as RFC 5424 framed by its length
  python3 - "$@" <<'EOF2' || true
import socket, ssl, sys
ctx = ssl.create_default_context(cafile="/etc/barbican/receivers/ca.pem")
if len(sys.argv) > 3:
    ctx.load_cert_chain("/etc/barbican/receivers/sender.pem", "/etc/barbican/receivers/sender.key")
msg = f"<38>1 - {sys.argv[2]} e2e-sys - - - Failed password for root from {sys.argv[1]} port 4242 ssh2".encode()
with socket.create_connection(("127.0.0.1", 6514)) as s, ctx.wrap_socket(s, server_hostname="localhost") as t:
    t.sendall(str(len(msg)).encode() + b" " + msg)
EOF2
}
send_syslog 192.0.2.51 e2e-host
send_syslog 192.0.2.57 another-host certificate
send_syslog 192.0.2.52 e2e-host certificate
if wait_until 15 banned 192.0.2.52; then pass "syslog over TLS from a sender with a certificate bans"; else fail "syslog: $(${RPC} overview.get)"; fi
if ! banned 192.0.2.51; then pass "a sender without a certificate isn't heard"; else fail "a sender without a certificate got through"; fi
if ! banned 192.0.2.57; then pass "nor a sender's message of a host it doesn't send for"; else fail "a message of another host got through"; fi
# A container's log through Docker's syslog driver.
docker run --rm --log-driver syslog --log-opt syslog-address=tcp+tls://localhost:6514 \
  --log-opt syslog-format=rfc5424micro --log-opt tag=e2e-sys \
  --log-opt syslog-tls-ca-cert="${pki}/ca.pem" --log-opt syslog-tls-cert="${pki}/sender.pem" \
  --log-opt syslog-tls-key="${pki}/sender.key" \
  alpine:3 echo "Failed password for root from 192.0.2.53 port 4242 ssh2" >/dev/null 2>&1 || true
if wait_until 15 banned 192.0.2.53; then pass "and so does Docker's syslog driver"; else fail "Docker's syslog driver: $(${RPC} overview.get)"; fi
# systemd-journal-upload following this host's journal.
printf '[Upload]\nURL=http://127.0.0.1:19532\n' >/etc/systemd/journal-upload.conf
systemctl restart systemd-journal-upload
logger -t e2e-remote "Failed password for root from 192.0.2.54 port 4242 ssh2"
if wait_until 30 banned 192.0.2.54; then pass "a journal entry systemd-journal-upload sends bans"; else fail "journal upload: $(journalctl -u systemd-journal-upload -n 5 --no-pager)"; fi
logger -t e2e-other "Failed password for root from 192.0.2.55 port 4242 ssh2"
logger -t e2e-remote "Failed password for root from 192.0.2.56 port 4242 ssh2"
if wait_until 30 banned 192.0.2.56 && ! banned 192.0.2.55; then
  pass "as it follows the journal, of the identifier the source takes only"
else
  fail "journal upload, following: $(${RPC} overview.get)"
fi
systemctl stop systemd-journal-upload
cp /tmp/config-before-receivers.toml /etc/barbican/config.toml
systemctl restart barbican

say "an ipset edge (iptables, as on Asuswrt-Merlin)"
# The edge on this host steps aside: what blocks now is barbican-edge-ipset, through iptables-legacy and ipset.
command -v ipset >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ipset >/dev/null
systemctl stop barbican-edge
"${DIR}/barbican-edge" --config /etc/barbican/edge.conf remove
cat >/tmp/edge-ipset.conf <<'EOF2'
config barbican 'main'
	option iptables 'iptables-legacy'
	option state '/tmp/edge-ipset-state.json'
	option status '/tmp/edge-ipset-status.json'
	option persist_interval '1'

config upstream 'server'
	option url 'https://127.0.0.1:7380'
	option fingerprint 'FINGERPRINT'
	option token 'e2e-router-token-0123456789'
EOF2
sed -i "s/FINGERPRINT/${FINGERPRINT}/" /tmp/edge-ipset.conf
rm -f /tmp/edge-ipset-state.json /tmp/edge-ipset-state.lists
EDGE="${DIR}/barbican-edge-ipset --config /tmp/edge-ipset.conf"
setsid -f sh -c "exec ${EDGE} >/tmp/edge-ipset.log 2>&1" </dev/null
in_ipset() { ipset list barbican-host4 2>/dev/null | grep -q '^203.0.113.10'; }
# An edge configured with another fingerprint refuses the hub.
sed "s/option fingerprint .*/option fingerprint '$(printf '00%.0s' $(seq 32))'/; s#/tmp/edge-ipset-#/tmp/edge-wrong-#;
  s/^config barbican 'main'$/config barbican 'main'\n\toption enabled '0'/" /tmp/edge-ipset.conf >/tmp/edge-wrong.conf
setsid -f sh -c "exec ${DIR}/barbican-edge-ipset --config /tmp/edge-wrong.conf >/tmp/edge-wrong.log 2>&1" </dev/null
wrong() { grep -q "not the configured fingerprint" /tmp/edge-wrong.log 2>/dev/null; }
if wait_until 10 wrong; then pass "an edge refuses a hub whose certificate isn't the pinned one"; else fail "the wrong fingerprint: $(cat /tmp/edge-wrong.log)"; fi
pkill -f "edge-wrong.conf" || true
if wait_until 10 att; then pass "nothing blocked yet"; else fail "blocked before anything was banned"; fi
${RPC} ban.create '{"net": "203.0.113.10", "secs": 3600, "reason": "e2e ipset"}' >/dev/null
if wait_until 10 in_ipset && wait_until 5 att_blocked; then pass "a ban reaches the ipset and iptables drop it"; else fail "the ipset edge doesn't block"; fi
if by; then pass "others still get through"; else fail "a bystander is blocked by the ipset edge: $(why_blocked 198.51.100.10)"; fi
if curl -s -o /dev/null -m 2 http://203.0.113.10:9000/; then pass "replies to the host's own connections pass"; else fail "outbound to a banned address broke"; fi
timeout=$(ipset list barbican-host4 | awk '/^203.0.113.10/ {print $3}')
if ((timeout > 3000 && timeout <= 3600)); then pass "the element times out in the kernel (${timeout} s left)"; else fail "timeout ${timeout}"; fi
lift 203.0.113.10
if wait_until 10 att; then pass "a lift reaches it"; else fail "still blocked by the ipset edge"; fi
${RPC} ban.create '{"net": "203.0.113.10", "secs": null, "reason": "e2e ipset"}' >/dev/null
wait_until 10 att_blocked || true
# It saves its state as it stops.
pkill -TERM -f "barbican-edge-ipset --config /tmp/edge-ipset.conf" || true
edge_gone() { ! pgrep -f "barbican-edge-ipset --config /tmp/edge-ipset.conf" >/dev/null; }
wait_until 5 edge_gone || true
# A router's firewall restart drops the rules; restore puts them back from the saved state.
iptables-legacy -t mangle -D PREROUTING -j BARBICAN
if att; then pass "without the jump, traffic passes"; else fail "blocked without the jump"; fi
${DIR}/barbican-edge-ipset --config /tmp/edge-ipset.conf restore
if att_blocked; then pass "restore puts the blocks back"; else fail "restore didn't block"; fi
${DIR}/barbican-edge-ipset --config /tmp/edge-ipset.conf remove
if att && ! ipset list -n | grep -q barbican && ! iptables-legacy -t mangle -S | grep -q BARBICAN; then
  pass "remove takes its rules and sets away"
else
  fail "remove left something"
fi
lift 203.0.113.10
systemctl start barbican-edge

say "the hub in a container, an edge on the host"
# The host's hub stops: the one in the container decides, without any privilege, and barbican-edge applies.
systemctl stop barbican barbican-edge
"${DIR}/barbican-edge" --config /etc/barbican/edge.conf remove
rm -rf /var/lib/barbican-edge /var/lib/private/barbican-edge
image=/tmp/hub-image
rm -rf "${image}"
# Both images: glibc (the hub here), and musl (the hubs below that check who a request comes from).
mkdir -p "${image}/ci-rootfs/state/var/lib/barbican" "${image}/ci-rootfs/state/run/barbican"
for variant in gnu:barbican musl:barbican-musl; do
  install -D -m 0755 "${DIR}/${variant#*:}" "${image}/ci-rootfs/amd64-${variant%:*}/barbican"
  install -D -m 0644 /etc/ssl/certs/ca-certificates.crt "${image}/ci-rootfs/amd64-${variant%:*}/etc/ssl/certs/ca-certificates.crt"
done
docker build -q -f "${DIR}/Dockerfile.ci" -t barbican-e2e "${image}" >/dev/null
docker build -q -f "${DIR}/Dockerfile.ci" --build-arg VARIANT=musl -t barbican-e2e-musl "${image}" >/dev/null
if docker run --rm barbican-e2e --version >/dev/null && ! docker run --rm --entrypoint /lib64/ld-linux-x86-64.so.2 barbican-e2e-musl --version >/dev/null 2>&1 \
  && docker run --rm --entrypoint /lib64/ld-linux-x86-64.so.2 barbican-e2e --list /barbican >/dev/null; then
  pass "the glibc image has glibc's loader and what the hub needs of it, the musl image no libc at all"
else
  fail "images: $(docker run --rm --entrypoint /lib64/ld-linux-x86-64.so.2 barbican-e2e --list /barbican 2>&1)"
fi
hub=/srv/e2e-hub
rm -rf "${hub}"
mkdir -p "${hub}/data" "${hub}/run"
chown 65534:65534 "${hub}/data" "${hub}/run"
# A trusted proxy is required; here every address is one (the checks reach the container through a published port).
cat >"${hub}/config.toml" <<'EOF'
[ui]
trusted_proxies = ["0.0.0.0/0", "::/0"]

[edge]
socket = "/run/barbican/edge.sock"
[[edge.client]]
name = "host"
token = "e2e-host-token-0123456789"

[geoip]
country = "/opt/barbican/dbip-country-lite.mmdb"
download = false

[[source]]
name = "web"
parser = "traefik"
file = { path = "/var/log/e2e/access.log" }
EOF
hub_container() { # <name> <port> <config> <data dir> [docker run options]; HUB_IMAGE: the image
  local name=$1 port=$2 config=$3 data=$4
  shift 4
  docker rm -f "${name}" >/dev/null 2>&1 || true
  docker run -d --name "${name}" --read-only --cap-drop=ALL --security-opt no-new-privileges \
    -v "${config}:/etc/barbican/config.toml:ro" -v "${data}:/var/lib/barbican" \
    -v /var/log/e2e:/var/log/e2e:ro -v "${DIR}/dbip-country-lite.mmdb:/opt/barbican/dbip-country-lite.mmdb:ro" \
    -p "127.0.0.1:${port}:8080" "$@" "${HUB_IMAGE:-barbican-e2e}" >/dev/null
}
hub_container e2e-hub 7382 "${hub}/config.toml" "${hub}/data" -v "${hub}/run:/run/barbican" \
  --add-host feeds.example:host-gateway
HUB="python3 ${DIR}/rpc.py --url ws://127.0.0.1:7382/api/ws"
healthy() { docker exec e2e-hub /barbican healthcheck; }
if wait_until 15 healthy; then pass "the container is healthy (read-only, no capabilities, nobody)"; else fail "unhealthy: $(docker logs e2e-hub 2>&1 | tail -5)"; fi
if [[ $(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:7382/) == 200 ]]; then pass "it serves the UI"; else fail "no UI page"; fi

# The edge's unit follows the hub through the socket the container makes.
host_edge_conf "${hub}/run/edge.sock" 65534 >/etc/barbican/edge.conf
systemctl start barbican-edge
hub_edge() { edge_connected host "${HUB}"; }
if wait_until 15 hub_edge; then pass "the edge on the host follows the hub in the container"; else fail "the edge: $(journalctl -u barbican-edge -n 10 --no-pager)"; fi
probe 203.0.113.10
if wait_until 5 att_blocked; then pass "a probe the hub reads in the log is blocked by the edge"; else fail "the prober still gets through"; fi
if by; then pass "others still get through"; else fail "a bystander is blocked"; fi
hub_ban_id() {
  ${HUB} bans.list '{"active": true}' | python3 -c 'import json,sys
print(next(b["id"] for b in json.load(sys.stdin)["rows"] if b["net"] == "203.0.113.10"))'
}
${HUB} ban.lift "{\"id\": $(hub_ban_id)}" >/dev/null
if wait_until 5 att; then pass "a lift through the hub's UI reaches the host's firewall"; else fail "still blocked after the lift"; fi
${HUB} ban.create '{"net": "203.0.113.10", "secs": 3600, "reason": "e2e hub container"}' >/dev/null
if wait_until 5 att_blocked; then pass "and so does a ban"; else fail "a ban through the hub's UI doesn't block"; fi
# A name only the container's /etc/hosts knows (extra_hosts) resolves: glibc asks the file before DNS.
mkdir -p /tmp/hosts-feed && printf '198.51.100.0/24\n' >/tmp/hosts-feed/list.txt
setsid -f sh -c 'cd /tmp/hosts-feed && exec python3 -m http.server 8097' </dev/null >/dev/null 2>&1
hosts_served() { curl -sf -o /dev/null http://127.0.0.1:8097/list.txt; }
wait_until 10 hosts_served || true
${HUB} feed.save '{"id": 0, "name": "hosts", "url": "http://feeds.example:8097/list.txt", "enabled": true, "block": false, "refreshSecs": 3600, "username": null, "password": null}' >/dev/null
hosts_feed() { ${HUB} feeds.list | python3 -c 'import json,sys; f=[x for x in json.load(sys.stdin) if x["def"]["name"]=="hosts"][0]; sys.exit(not (f["count"] == 1 and f["error"] is None))'; }
if wait_until 20 hosts_feed; then pass "the hub in the container resolves a name from its /etc/hosts"; else fail "a feed from an extra host: $(${HUB} feeds.list)"; fi
for id in $(${HUB} feeds.list | python3 -c 'import json,sys; print(" ".join(str(f["def"]["id"]) for f in json.load(sys.stdin) if f["def"]["name"] == "hosts"))'); do
  ${HUB} feed.delete "{\"id\": ${id}}" >/dev/null
done
pkill -f 'http.server 8097' || true
ws() { # <port> [curl options]: the status of a WebSocket handshake
  local port=$1
  shift
  curl -s -o /dev/null -w '%{http_code}' -m 3 "$@" -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
    -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' "http://127.0.0.1:${port}/api/ws" || true
}
if [[ $(ws 7382 -H 'Origin: https://elsewhere.example') == 403 ]]; then pass "the hub refuses another site's WebSocket"; else fail "a cross-site WebSocket got through"; fi
docker restart e2e-hub >/dev/null
reconnects() { ${HUB} bans.list '{"active": true}' >/dev/null 2>&1 && hub_edge; }
if wait_until 20 reconnects && att_blocked; then
  pass "after the hub restarts, the UI and the edge are back, and the block held meanwhile"
else
  fail "after the restart: $(journalctl -u barbican-edge -n 5 --no-pager)"
fi

# Who may use the UI, on hubs of their own: only what an authenticating proxy forwarded, from its address, naming
# its user.
mkdir -p "${hub}/proxied" "${hub}/elsewhere"
chown 65534:65534 "${hub}/proxied" "${hub}/elsewhere"
proxied_config() { # <trusted proxy>
  printf '[ui]\ntrusted_proxies = [%s]\nuser_header = "Remote-User"\n[geoip]\ndownload = false\n' "$1"
}
proxied_config '"0.0.0.0/0", "::/0"' >"${hub}/proxied.toml"
proxied_config '"192.0.2.1"' >"${hub}/elsewhere.toml"
HUB_IMAGE=barbican-e2e-musl hub_container e2e-hub-proxied 7384 "${hub}/proxied.toml" "${hub}/proxied"
HUB_IMAGE=barbican-e2e-musl hub_container e2e-hub-elsewhere 7385 "${hub}/elsewhere.toml" "${hub}/elsewhere"
code() { curl -s -o /dev/null -w '%{http_code}' -m 3 "$@" || true; }
proxied_up() { [[ $(code http://127.0.0.1:7384/healthz) == 200 && $(code http://127.0.0.1:7385/healthz) == 200 ]]; }
wait_until 15 proxied_up || true
if [[ $(code http://127.0.0.1:7384/) == 403 && $(ws 7384) == 403 ]]; then
  pass "a request without a user is refused (page, WebSocket)"
else
  fail "a request without a user got through"
fi
if [[ $(code -H 'Remote-User: alice' http://127.0.0.1:7384/) == 200 ]] \
  && python3 "${DIR}/rpc.py" --url ws://127.0.0.1:7384/api/ws -H 'Remote-User: alice' meta.get >/dev/null; then
  pass "a request a trusted proxy forwarded with its user passes, the WebSocket too"
else
  fail "a forwarded request was refused"
fi
if [[ $(code -H 'Remote-User: alice' http://127.0.0.1:7385/) == 403 && $(code http://127.0.0.1:7385/healthz) == 200 ]]; then
  pass "from an address that isn't the trusted proxy: refused, but the healthcheck answers"
else
  fail "an untrusted address got through"
fi
# What the UI asks when its WebSocket fails, to say why: the hub refused the request, or accepted it.
refusal=$(curl -s -m 3 -H 'Remote-User: alice' http://127.0.0.1:7385/api/ws || true)
if [[ ${refusal} == forbidden && $(code -H 'Remote-User: alice' http://127.0.0.1:7384/api/ws) == 400 ]]; then
  pass "a plain GET of the WebSocket's path tells a refused request from an accepted one"
else
  fail "api/ws answers ${refusal:-nothing} and $(code -H 'Remote-User: alice' http://127.0.0.1:7384/api/ws)"
fi
printf '[ui]\n' >"${hub}/unguarded.toml"
unguarded=$(timeout 10 docker run --rm --read-only --cap-drop=ALL \
  -v "${hub}/unguarded.toml:/etc/barbican/config.toml:ro" barbican-e2e 2>&1 || true)
if grep -q 'ui.trusted_proxies is required' <<<"${unguarded}"; then
  pass "without a trusted proxy the hub refuses to start, and says why"
else
  fail "the hub started without a trusted proxy: ${unguarded}"
fi
start=${SECONDS}
docker stop e2e-hub >/dev/null
if ((SECONDS - start < 5)); then pass "it stops at once"; else fail "docker stop took $((SECONDS - start)) s"; fi
systemctl stop barbican-edge
"${DIR}/barbican-edge" --config /etc/barbican/edge.conf remove || true
rm -rf /var/lib/barbican-edge /var/lib/private/barbican-edge
docker rm -f e2e-hub e2e-hub-proxied e2e-hub-elsewhere >/dev/null

say "upgrading a hub that changed the firewall itself"
# A hub of before the edges applied its blocks, with its own nftables table, bans, settings and an edge on a router
# that pins its certificate, moved into a container with an edge on the host, as install/upgrading.md says: nothing
# of it is lost, and nothing gets through meanwhile.
if [[ ! -x "${DIR}/barbican-old" ]]; then
  fail "no hub of before to upgrade from (e2e/run.sh builds it)"
else
  OLD="python3 ${DIR}/rpc.py --url ws://127.0.0.1:7386/api/ws"
  rm -rf /var/lib/barbican-old /var/lib/private/barbican-old
  cat >/etc/barbican/old.toml <<'EOF'
[database]
path = "/var/lib/barbican-old/barbican.db"

[ui]
listen = "127.0.0.1:7386"
trusted_proxies = ["127.0.0.1"]

[edge]
listen = "0.0.0.0:7387"
[[edge.client]]
name = "router"
token = "e2e-router-token-0123456789"

[firewall]

[geoip]
country = "/opt/barbican/dbip-country-lite.mmdb"
download = false

[[source]]
name = "web"
parser = "traefik"
file = { path = "/var/log/e2e/access.log" }
EOF
  # Its own unit, as it was packaged, under another name.
  sed -e "s#^ExecStart=.*#ExecStart=${DIR}/barbican-old --config /etc/barbican/old.toml#" \
    -e 's/^StateDirectory=barbican$/StateDirectory=barbican-old/' -e 's/^RuntimeDirectory=barbican$/RuntimeDirectory=barbican-old/' \
    "${DIR}/barbican-old.service" >/etc/systemd/system/barbican-old.service
  systemctl daemon-reload
  if systemctl start barbican-old && nft list table inet barbican >/dev/null; then pass "the hub of before starts, with its table"; else fail "the old hub: $(journalctl -u barbican-old -n 20 --no-pager)"; fi
  # A probe once it reads its log (from its end, the first time).
  old_reads() { ${OLD} overview.get 2>/dev/null | python3 -c 'import json,sys; s = json.load(sys.stdin)["sources"]; sys.exit(not (s and all(x["connected"] for x in s)))'; }
  wait_until 20 old_reads || true
  probe 203.0.113.10
  wait_until 5 att_blocked || true
  policy=$(${OLD} policy.get | python3 -c 'import json,sys; p=json.load(sys.stdin); p["blockedCountries"]=["CN"]; print(json.dumps(p))')
  ${OLD} policy.update "${policy}" >/dev/null
  ${OLD} entry.save '{"net": "192.0.2.0/24", "allow": true, "note": "kept", "secs": null}' >/dev/null
  if wait_until 30 cn_blocked && att_blocked; then pass "it blocks a probe and a country, in its own table"; else fail "the old hub doesn't block"; fi
  ban_before=$(${OLD} bans.list '{"active": true}' | python3 -c 'import json,sys; print(json.dumps(sorted((b["id"], b["net"]) for b in json.load(sys.stdin)["rows"])))')
  fingerprint_before=$("${DIR}/barbican-old" edge-fingerprint --config /etc/barbican/old.toml)

  # From here on, nothing may get through: what does is written down.
  gaps=/tmp/upgrade-gaps
  rm -f "${gaps}" "${gaps}.stop"
  watch_gaps() {
    until [[ -e "${gaps}.stop" ]]; do
      att 2>/dev/null && echo "the prober at $(date +%T.%N)" >>"${gaps}"
      cn 2>/dev/null && echo "the country at $(date +%T.%N)" >>"${gaps}"
    done
  }
  watch_gaps &
  watcher=$!

  # 1. Its blocks go to a table of another name: the edge takes "barbican" over, while these still hold.
  sed -i 's/^\[firewall\]$/[firewall]\ntable = "barbican_old"/' /etc/barbican/old.toml
  systemctl restart barbican-old
  nft delete table inet barbican
  # 2. It stops for good; its table stays, as it does when it stops.
  systemctl disable --now barbican-old 2>/dev/null
  # 3. Its data goes to the container's volume, owned by the container's user.
  up=/srv/e2e-upgrade
  rm -rf "${up}"
  mkdir -p "${up}/data" "${up}/run"
  cp -a /var/lib/private/barbican-old/. "${up}/data/"
  chown -R 65534:65534 "${up}/data" "${up}/run"
  # 4. Its configuration: [firewall] goes, the edge on the host comes.
  sed '/^\[firewall\]$/,/^$/d; /^\[database\]$/,/^$/d' /etc/barbican/old.toml >"${up}/config.toml"
  sed -i 's#^listen = "127.0.0.1:7386"$#listen = "0.0.0.0:8080"#; s#^trusted_proxies = .*#trusted_proxies = ["0.0.0.0/0", "::/0"]#;
    s#^listen = "0.0.0.0:7387"$#listen = "0.0.0.0:7380"\nsocket = "/run/barbican/edge.sock"\n[[edge.client]]\nname = "host"\ntoken = "e2e-host-token-0123456789"#' \
    "${up}/config.toml"
  # An old configuration as it was is refused, and says where to go.
  refused=$(timeout 10 docker run --rm --read-only --cap-drop=ALL -v /etc/barbican/old.toml:/etc/barbican/config.toml:ro \
    barbican-e2e 2>&1 || true)
  if grep -q '/install/upgrading/' <<<"${refused}"; then pass "a configuration with [firewall] is refused, saying where to go"; else fail "the old configuration: ${refused}"; fi
  # 5. The hub in its container, then the edge on the host.
  hub_container e2e-upgraded 7388 "${up}/config.toml" "${up}/data" -v "${up}/run:/run/barbican"
  NEW="python3 ${DIR}/rpc.py --url ws://127.0.0.1:7388/api/ws"
  upgraded_up() { ${NEW} meta.get >/dev/null 2>&1; }
  wait_until 20 upgraded_up || true
  host_edge_conf "${up}/run/edge.sock" 65534 >/etc/barbican/edge.conf
  systemctl start barbican-edge
  in_place() { edge_connected host "${NEW}" && att_blocked && nft get element inet barbican list4 '{ 1.0.1.10 }' >/dev/null 2>&1; }
  if wait_until 30 in_place; then pass "the edge follows the hub in the container, its bans and countries in its table"; else fail "the edge: $(journalctl -u barbican-edge -n 10 --no-pager)"; fi
  # 6. The table of before goes.
  nft delete table inet barbican_old
  sleep 1
  touch "${gaps}.stop"
  wait "${watcher}" || true
  if [[ ! -s "${gaps}" ]]; then pass "nothing got through meanwhile"; else fail "got through: $(head -3 "${gaps}")"; fi

  ban_after=$(${NEW} bans.list '{"active": true}' | python3 -c 'import json,sys; print(json.dumps(sorted((b["id"], b["net"]) for b in json.load(sys.stdin)["rows"])))')
  if [[ ${ban_after} == "${ban_before}" && ${ban_after} == *203.0.113.10* ]]; then pass "the bans are kept"; else fail "bans before ${ban_before}, after ${ban_after}"; fi
  if ${NEW} policy.get | python3 -c 'import json,sys; sys.exit(json.load(sys.stdin)["blockedCountries"] != ["CN"])' &&
    ${NEW} entries.list | python3 -c 'import json,sys; sys.exit(not any(e["net"] == "192.0.2.0/24" and e["note"] == "kept" for e in json.load(sys.stdin)))'; then
    pass "and the settings, the allow list"
  else
    fail "settings: $(${NEW} policy.get)"
  fi
  if [[ $(docker exec e2e-upgraded /barbican edge-fingerprint) == "${fingerprint_before}" ]]; then pass "and the edge API's certificate, which routers pin"; else fail "a new certificate"; fi
  # The log goes on from where the hub of before stopped: a lift isn't undone by its lines read again.
  ${NEW} ban.lift "{\"id\": $(${NEW} bans.list '{"active": true}' | python3 -c 'import json,sys; print(next(b["id"] for b in json.load(sys.stdin)["rows"] if b["net"] == "203.0.113.10"))')}" >/dev/null
  stays_lifted() { att && sleep 2 && att; }
  if wait_until 5 stays_lifted; then pass "its log goes on from where it was"; else fail "lifted, then blocked again: $(why_blocked 203.0.113.10)"; fi
  probe 203.0.113.10
  if wait_until 5 att_blocked; then pass "and a new probe in it is blocked"; else fail "a probe after the upgrade gets through"; fi

  systemctl stop barbican-edge
  "${DIR}/barbican-edge" --config /etc/barbican/edge.conf remove || true
  docker rm -f e2e-upgraded >/dev/null
  rm -f /etc/systemd/system/barbican-old.service /etc/barbican/old.toml
fi
rm -f /etc/systemd/system/barbican-edge.service /etc/barbican/edge.conf
systemctl daemon-reload
docker rmi barbican-e2e barbican-e2e-musl >/dev/null
# The router suite follows the host's hub next.
systemctl start barbican

say "done"
if ((failures > 0)); then
  echo "${failures} check(s) failed"
  exit 1
fi
echo "all checks passed"
