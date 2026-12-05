#!/usr/bin/env bash
# Adds Arch Linux packages of barbican (the agent, the edge agent) to a pacman repository kept in a GitHub release,
# whose assets pacman reads as Server = https://github.com/<repo>/releases/download/<tag>.
#
#   scripts/pacman-repo.sh <release tag> <builds to keep, 0 for all> <package.pkg.tar.zst>...
#
# The release holds the repository database (barbican.db, barbican.files) and the
# packages under the names pacman expects (barbican-0.1.0-1-x86_64.pkg.tar.zst), all
# signed. Older packages stay in the release, so they can be installed with pacman -U,
# unless <builds to keep> is set: then the newest that many of each package are kept. A version that is in the
# release already is left as it is: a package must not change under a name pacman may have cached.
#
# With BUILT_FROM (the tag or commit the package was built from), the release's tag is moved there.
#
# Needs gh (GH_REPO, GH_TOKEN), repo-add and bsdtar from pacman, and the signing key in
# gpg's keyring, with its passphrase in GPG_PASSPHRASE.
set -euo pipefail

if [[ $# -lt 3 ]]; then
  echo "usage: $0 <release tag> <builds to keep, 0 for all> <package.pkg.tar.zst>..." >&2
  exit 2
fi
tag=$1 keep=$2
shift 2
repo=barbican

sign() {
  gpg --batch --yes --pinentry-mode loopback --passphrase-fd 0 \
    --detach-sign --no-armor --output "$1.sig" "$1" <<<"${GPG_PASSPHRASE}"
}

if ! gh release view "${tag}" >/dev/null 2>&1; then
  # A pre-release, so that releases/latest stays the newest vX.Y.Z.
  gh release create "${tag}" --prerelease --latest=false --title "pacman repository (${tag})" \
    --notes "The \`${repo}\` pacman repository, see https://barbican.arhipov.net/install/overview/. Updated by the Publish workflow."
fi
assets=$(gh release view "${tag}" --json assets --jq '.assets | sort_by(.createdAt) | .[].name')

work=$(mktemp -d)
trap 'rm -rf "${work}"' EXIT
mkdir "${work}/repo" "${work}/upload"
added=() names=()
for pkg in "$@"; do
  info=$(bsdtar -xOf "${pkg}" .PKGINFO)
  field() { sed -n "s/^$1 = //p" <<<"${info}"; }
  name=$(field pkgname)
  file="${name}-$(field pkgver)-$(field arch).pkg.tar.zst"
  if grep -qxF "${file}" <<<"${assets}"; then
    echo "${file} is in ${tag} already, leaving it as it is"
    continue
  fi
  cp "${pkg}" "${work}/repo/${file}"
  sign "${work}/repo/${file}"
  added+=("${work}/repo/${file}") names+=("${name}")
done
if ((${#added[@]} == 0)); then
  exit 0
fi
if grep -qxF "${repo}.db" <<<"${assets}"; then
  gh release download "${tag}" --dir "${work}" --pattern "${repo}.db" --pattern "${repo}.files"
  mv "${work}/${repo}.db" "${work}/repo/${repo}.db.tar.gz"
  mv "${work}/${repo}.files" "${work}/repo/${repo}.files.tar.gz"
fi
# Picks up the signatures next to the packages. A republished older release isn't put back.
repo-add --prevent-downgrade "${work}/repo/${repo}.db.tar.gz" "${added[@]}"

for name in "${repo}.db" "${repo}.files"; do
  cp "${work}/repo/${name}.tar.gz" "${work}/upload/${name}"
  sign "${work}/upload/${name}"
done
# The packages first, so the database never lists a file that isn't there.
for file in "${added[@]}"; do
  gh release upload "${tag}" "${file}" "${file}.sig"
done
gh release upload "${tag}" --clobber "${work}/upload/"*

if ((keep > 0)); then
  for name in $(printf '%s\n' "${names[@]}" | sort -u); do
    # <name>-<pkgver>-<pkgrel>-<arch>: no other package's (barbican-edge-… isn't barbican's).
    pattern="^${name//./\\.}-[^-]+-[^-]+-[^-]+\\.pkg\\.tar\\.zst\$"
    mapfile -t old < <(grep -E "${pattern}" <<<"${assets}" | head -n "-$((keep - 1))")
    for file in "${old[@]}"; do
      echo "removing ${file}, more than ${keep} builds old"
      gh release delete-asset "${tag}" "${file}" --yes
      if grep -qxF "${file}.sig" <<<"${assets}"; then
        gh release delete-asset "${tag}" "${file}.sig" --yes
      fi
    done
  done
fi

# The release's tag points at the build the repository got last: `gh release create` puts it where main was when the
# repository was first made, and it would stay there.
if [[ -n "${BUILT_FROM:-}" ]]; then
  commit=$(gh api "repos/${GH_REPO}/commits/${BUILT_FROM}" --jq .sha)
  gh api -X PATCH "repos/${GH_REPO}/git/refs/tags/${tag}" -f sha="${commit}" -F force=true >/dev/null
  echo "${tag} now points at ${commit} (${BUILT_FROM})"
fi
