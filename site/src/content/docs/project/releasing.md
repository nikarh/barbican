---
title: Releasing
description: How a release is made, what it publishes, and the one-time setup of the signing key.
sidebar:
  order: 3
---

## How a release happens

1. Run the **Create a release PR** workflow (Actions → Create a release PR → patch / minor / major). It bumps the workspace version in `Cargo.toml`, regenerates `CHANGELOG.md` with git-cliff from the conventional commits, and opens a pull request titled `Release vX.Y.Z` with the release notes as its body.
2. Review and merge it. The **Release** workflow tags the merge commit, creates the GitHub release with the notes, and starts Publish and Docs.
3. The **Publish** workflow builds everything (the hub, with the UI embedded, and the edge linked against glibc and static with musl, as archives and packages; the edges for routers; the hub's container images), with cargo-auditable, which embeds the list of crates in each binary, makes an SBOM of each archive with Syft, signs GitHub attestations of the provenance of every archive, package and image and of the SBOM of each archive and image (the images' are pushed to the registry too), writes `SHA256SUMS` and its GPG signature, and uploads them to the release. Publish run by hand (Actions → Publish, with a tag) can't publish a release made before the SBOMs again: that tag's scripts make none, and its glibc image has no `libc6` record for the image check to find. The files are listed in [Verifying downloads](/install/verifying/#release-files).
4. The **Docs** workflow publishes the release's documentation as `/vX.Y.Z/`, and the site's root then leads to it. The [changelog](/reference/changelog/) is built from `CHANGELOG.md`.

Every push to `main` also updates the `latest` pre-release (the **Latest** workflow): the tag moves to the new commit, the notes list the unreleased changes, and Publish uploads the same files, signed the same way, with the version marked as a build of main (`0.1.1-dev.205+abc1234`: the number of commits up to it, then the commit, from `BARBICAN_VERSION_SUFFIX`). Its packages are numbered by it, so each build of main is newer than the one before, and its images are also tagged with it (`0.1.1-dev.205-abc1234`, `-` for the `+` tags can't have). The pre-release is never marked as GitHub's latest release, so `releases/latest` keeps pointing at the newest `vX.Y.Z`.

The hub's container image, `ghcr.io/nikarh/barbican` (linux/amd64 and linux/arm64), is tagged `X.Y.Z`, `X.Y` and `latest` for releases, and `main` and `sha-<commit>` for builds of main. It is pushed with BuildKit's SBOM and provenance attestations of each platform; Publish then signs GitHub attestations of the provenance of each variant and of the SBOM of each platform (see [Verifying downloads](/install/verifying/#build-attestations)). Before it is pushed, Publish runs it read-only, without capabilities, as nobody, and checks that it serves the page and the WebSocket to a trusted proxy with a user, and refuses requests without one and WebSockets from another origin.

Dependabot proposes an update only once it is a week old, and its pull requests are merged by the **Auto-merge** workflow once every required check is green, except updates of GitHub Actions, which are merged by hand.

### No release bot

Everything is done with the workflows' own `GITHUB_TOKEN`, which is good for one repository and one run: no credential exists that outlives a run or reaches another repository. Its events start no workflows, so each workflow starts the next itself: Release calls Publish and starts Docs, Latest calls Publish, and Create a release PR approves the checks of the pull request it opens (GitHub holds them for approval, as an outside contributor's).

Publish keeps the tools apart from the credentials, one per job: the builds (cargo, npm, zig, syft, pacman's packages) run with a read-only token and no secrets; the attestations, the image push (skopeo), the signing (gpg, with no token at all) and the upload (gh) each get only what they need, and run nothing else. It publishes only a tag whose commit is on `main`.

## One-time setup

### The `release` environment

The `release` environment (Settings → Environments) only allows the `main` branch and `v*` tags, and holds the signing key, used by Publish's sign job alone:

| Secret | Value |
| --- | --- |
| `GPG_PRIVATE_KEY` | ASCII armored private key that signs `SHA256SUMS` and the apt and pacman repositories |
| `GPG_PASSPHRASE` | Its passphrase |

### GPG signing key

"barbican releases" (`2DED94B14E12F49939656D6611E3B0A85A53607A`, ed25519, until 2029-11-09) is in the maintainer's GPG keyring, its passphrase in the desktop keyring (`secret-tool lookup service barbican-release-gpg`). The public key is [`docs/signing-key.asc`](https://github.com/nikarh/barbican/blob/main/docs/signing-key.asc). To set the secrets again:

```bash
secret-tool lookup service barbican-release-gpg | gh secret set GPG_PASSPHRASE --env release --repo nikarh/barbican
secret-tool lookup service barbican-release-gpg \
  | gpg --batch --pinentry-mode loopback --passphrase-fd 0 --armor \
    --export-secret-keys 2DED94B14E12F49939656D6611E3B0A85A53607A \
  | gh secret set GPG_PRIVATE_KEY --env release --repo nikarh/barbican
```

### The documentation site

GitHub Pages (Settings → Pages) deploys the `gh-pages` branch, from its root, which the Docs workflow creates on its first run; the custom domain is `barbican.arhipov.net` (the branch's `CNAME` file), with a DNS `CNAME` record pointing it at `nikarh.github.io`. See [Writing the docs](/project/docs/#versions).
