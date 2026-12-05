#!/usr/bin/env bash
# Runs the hub (with dev/config.toml, in dry run: the firewall is never changed) and the Vite dev server at
# http://localhost:5173, which proxies /api to the hub's UI (http://127.0.0.1:8080, or $BARBICAN_UI). Rust changes
# need a restart.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

config=${BARBICAN_CONFIG:-dev/config.toml}
if [[ ! -f $config ]]; then
  echo "Create $config first (see dist/config.toml): database.path = \"dev/barbican.db\"; [ui] with" >&2
  echo "listen = \"127.0.0.1:8080\" and trusted_proxies = [\"127.0.0.1\"];" >&2
  echo "and file sources pointing at logs you can read." >&2
  exit 1
fi

trap 'kill 0' EXIT
cargo run -p barbican -- --dry-run --config "$config" &
(cd web && npm run dev) &
wait -n
