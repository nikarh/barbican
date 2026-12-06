#!/usr/bin/env bash
# Builds the archive of an edge (barbican-edge or barbican-edge-ipset) for a router.
#
#   scripts/package-edge.sh nft <name> <binary> <output dir>     barbican-edge-<name>.tar.gz, for OpenWrt: the binary,
#                                                                 its init script and UCI configuration, the LuCI pages
#                                                                 and install.sh
#   scripts/package-edge.sh ipset <name> <binary> <output dir>   barbican-edge-ipset-<name>.tar.gz, for
#                                                                 Asuswrt-Merlin: the binary, its supervisor, a
#                                                                 configuration, install.sh and uninstall.sh
#
# Next to it, its SBOM, <archive>.spdx.json (SPDX 2.3 JSON, by Syft, from the list of crates cargo-auditable embeds in
# the binary).
set -euo pipefail

if [[ $# -ne 4 ]]; then
  echo "usage: $0 <nft|ipset> <name> <binary> <output dir>" >&2
  exit 2
fi
flavor=$1 name=$2 binary=$3 out=$4
cd "$(dirname "$0")/.."
mkdir -p "${out}"
case "${flavor}" in
  nft)
    stage="target/package-edge/barbican-edge"
    rm -rf "${stage}"
    mkdir -p "${stage}/luci"
    install -m 0755 "${binary}" "${stage}/barbican-edge"
    install -m 0755 dist/openwrt/barbican-edge.init "${stage}/barbican-edge.init"
    install -m 0644 dist/openwrt/barbican.config "${stage}/barbican.config"
    install -m 0755 dist/openwrt/install.sh "${stage}/install.sh"
    cp -r luci/luci-app-barbican/htdocs luci/luci-app-barbican/root "${stage}/luci/"
    archive="${out}/barbican-edge-${name}.tar.gz"
    ;;
  ipset)
    stage="target/package-edge/barbican-edge-ipset"
    rm -rf "${stage}"
    mkdir -p "${stage}"
    install -m 0755 "${binary}" "${stage}/barbican-edge-ipset"
    install -m 0755 dist/merlin/barbican.sh dist/merlin/install.sh dist/merlin/uninstall.sh "${stage}/"
    install -m 0644 dist/merlin/barbican.conf "${stage}/barbican.conf"
    archive="${out}/barbican-edge-ipset-${name}.tar.gz"
    ;;
  *)
    echo "unknown flavor ${flavor} (nft, ipset)" >&2
    exit 2
    ;;
esac
cp README.md LICENSE-MIT LICENSE-APACHE "${stage}/"
# A directory of its own, which install.sh runs from. The same bytes for the same commit: owners, order, times and
# gzip's header are fixed.
mtime=$(git log -1 --format=%ct 2>/dev/null || echo 0)
tar --owner=0 --group=0 --numeric-owner --sort=name --mtime="@${mtime}" -C "$(dirname "${stage}")" -cf - \
  "$(basename "${stage}")" | gzip -9n >"${archive}"
sbom="${archive}.spdx.json"
SYFT_CHECK_FOR_APP_UPDATE=false syft scan -q "${archive}" -o "spdx-json=${sbom}"
jq -e '[.packages[] | select(.name == "barbican-edge")] | length == 1' "${sbom}" >/dev/null \
  || { echo "${sbom} doesn't list the barbican-edge crate" >&2; exit 1; }
echo "${archive}"
