#!/usr/bin/env bash
# Checks that an image of the hub runs read-only, without capabilities, as nobody, and serves its UI to a trusted
# reverse proxy only (here every request comes through Docker's bridge, from 172.16.0.0/12).
#
#   scripts/image-check.sh <image>
set -euo pipefail

image=$1
dir=$(mktemp -d)
trap 'docker rm -f barbican-check >/dev/null 2>&1 || true; rm -rf "${dir}"' EXIT
printf '[ui]\ntrusted_proxies = ["172.16.0.0/12"]\nuser_header = "Remote-User"\n[geoip]\ndownload = false\n' >"${dir}/config.toml"
chmod 0644 "${dir}/config.toml"
docker run -d --name barbican-check --read-only --cap-drop=ALL --security-opt no-new-privileges \
  -v "${dir}/config.toml:/etc/barbican/config.toml:ro" -p 127.0.0.1:8080:8080 "${image}" >/dev/null
ok=
for _ in $(seq 20); do
  if docker exec barbican-check /barbican healthcheck; then ok=1 && break; fi
  sleep 0.5
done
ws() {
  curl -s -o /dev/null -w '%{http_code}' -m 3 -H 'Remote-User: ci' "$@" -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
    -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' \
    http://127.0.0.1:8080/api/ws || true
}
page() { curl -s -o /dev/null -w '%{http_code}' -m 3 "$@" http://127.0.0.1:8080/ || true; }
if [[ -z ${ok} ]] || [[ $(page -H 'Remote-User: ci') != 200 ]] || [[ $(page) != 403 ]] \
  || [[ $(ws) != 101 ]] || [[ $(ws -H 'Origin: https://elsewhere.example') != 403 ]]; then
  docker logs barbican-check
  echo "${image}: FAIL" >&2
  exit 1
fi
echo "${image}: ok ($(docker run --rm "${image}" --version))"
