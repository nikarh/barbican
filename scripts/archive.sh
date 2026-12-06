#!/usr/bin/env bash
# Builds the release archive of the hub and the edge for a Linux host: barbican-<arch>-linux-<gnu|musl>.tar.gz, flat
# (no directory), with barbican and barbican-edge (mode 0755), their systemd units and example configurations, the
# README, the changelog and the licenses. The same bytes for the same commit: owners, order, times and gzip's header
# are fixed.
#
#   scripts/archive.sh <x86_64|aarch64> <gnu|musl> <binary> <output dir>
#
# barbican-edge is taken from next to <binary>.
set -euo pipefail

if [[ $# -ne 4 ]]; then
  echo "usage: $0 <x86_64|aarch64> <gnu|musl> <binary> <output dir>" >&2
  exit 2
fi
arch=$1 libc=$2 binary=$3 out=$4
case "${arch}" in x86_64 | aarch64) ;; *) echo "unknown architecture: ${arch}" >&2 && exit 2 ;; esac
case "${libc}" in gnu | musl) ;; *) echo "unknown C library: ${libc}" >&2 && exit 2 ;; esac

cd "$(dirname "$0")/.."
name="barbican-${arch}-linux-${libc}"
dir="target/archive/${name}"
rm -rf "${dir}"
mkdir -p "${dir}" "${out}"
install -m 0755 "${binary}" "${dir}/barbican"
install -m 0755 "${binary}-edge" "${dir}/barbican-edge"
install -m 0644 dist/barbican.service dist/barbican-edge.service dist/config.toml dist/edge.conf \
  README.md CHANGELOG.md LICENSE-MIT LICENSE-APACHE "${dir}/"
mtime=$(git log -1 --format=%ct 2>/dev/null || echo 0)
files=()
mapfile -t files < <(cd "${dir}" && ls)
tar --owner=0 --group=0 --numeric-owner --sort=name --mtime="@${mtime}" -C "${dir}" -cf - "${files[@]}" \
  | gzip -9n >"${out}/${name}.tar.gz"
echo "${out}/${name}.tar.gz"
