When adding dependencies don't edit manifests by hand - use the package managers (`cargo add`, `npm install <pkg>@latest`)
so the latest versions are used.
Commit your changes. Use conventional commits. Split logical changes into individual commits.
Before committing run `mise run check` (formatting, clippy, oxlint, type check, tests, cargo-deny, and that the
generated files are up to date).

Commit messages, code, tests and docs describe bugs and their fixes in general terms: what goes wrong, under which
conditions, and what changed. Never frame them around a particular deployment, server, run or data set, and don't
carry over its details: its addresses, domains, host names, user names or what runs where. Test data uses
documentation addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) and example domains.

## Firewall changes run in VMs only

Never run anything that changes nftables (`barbican-edge` without `dry_run`, `nft`, the e2e suite's scripts) on the
development machine. `mise run e2e` boots throwaway VMs and runs everything there; see `e2e/README.md`.

## Layout

- `crates/barbican-common` - what the hub and the edge share: addresses (`net`), the edge protocol (`edge`) and nftables
  (`nft`: the table, its sets, reconciling them). No async, few dependencies: it is built for routers too.
- `crates/barbican` - the hub: log sources (`source/`), parsers (`parse/`), the rule engine (`engine`), storage
  (`db`), geolocation (`geo`), blocklists (`feeds`), handing the state to the edges (`publish`), the edge API
  (`edge_api`), the WebSocket RPC for the UI (`api.rs` holds every type of it, `rpc.rs` runs it), the embedded UI
  (`web.rs`) and the access check in front of it (`access.rs`). It never changes the firewall.
- `crates/barbican-edge` - the edge: follows hubs' edge APIs and applies the result. Plain threads and
  blocking I/O, no tokio, configured from a UCI file.
- `web/` - the React UI. `web/src/api/generated/` is generated from `crates/barbican/src/api.rs` by
  `mise run bindings` (`cargo test` does it too); never edit it by hand.
- `luci/luci-app-barbican` - the LuCI pages of the edge (JavaScript views, menu, ACL).
- `crates/barbican/migrations/` - SQLite migrations. After changing a migration or a `query!`, run
  `mise run db:prepare` and commit `.sqlx/`.
- `dist/` - the systemd units, example configurations, the OpenWrt init script and UCI config.
- `site/` - the documentation site (Astro Starlight), published to https://barbican.arhipov.net/.

## Rules

- A change to the protocol changes `api.rs`, then the bindings, then the frontend, in the same commit.
- A change to the edge protocol bumps `edge::REVISION` and adds to `edge::ADDED` what older peers go without. Only
  add to frames (fields at the end, new frame types, new flags): receivers skip what they don't know. Send what an
  older peer must not ignore only when `Speaks::common` has it. A change that removes something or changes its
  meaning also raises `edge::OLDEST` past the revisions it breaks. Keep the frames of every revision from `OLDEST` on
  as fixtures (`crates/barbican-common/src/edge/fixtures/`) and test that they still decode.
- A change to the configuration updates `site/src/content/docs/reference/configuration.md` and `dist/config.toml` in
  the same commit.
- Never ban what can't be unbanned from the UI, and never let a rule ban an allow-listed address.
- `web/package.json` and `site/package.json` `overrides` force fixed versions of vulnerable transitive dev
  dependencies whose dependents haven't caught up yet (in `site/`: css-select and css-what under svgo). Drop an
  override once the dependent requires a fixed version itself.

## Documentation

The documentation is the Starlight site in `site/` (pages in `site/src/content/docs/`), published to GitHub Pages
with a version per release and one for `main`. The README is only an overview that links to it.

- Every change to behaviour updates the docs in the same commit: settings in `reference/configuration.md` (and
  `dist/config.toml`), sources and parsers in `guides/sources.md`, rules and the policy in `guides/rules.mdx`, feeds
  in `guides/feeds.mdx`, edge options in `edge/configuration.md` (and `dist/openwrt/barbican.config`,
  `dist/merlin/barbican.conf`, `dist/edge.conf`), the edge protocol in `edge/protocol.md`, commands in `reference/cli.md`, the UI in
  `guides/ui.mdx`. `project/docs.md` lists what goes where.
- Internal links are site-absolute without the version, with a trailing slash: `[sources](/guides/sources/)`.
- Write like the existing pages: plain, precise, engineer to engineer; no marketing. Don't document behaviour the code
  doesn't have.
- Before committing docs changes run `mise run docs:build`: it fails on broken links and anchors.
- `mise run docs` serves the site locally with live reload.
- Screenshots of the UI are generated, never taken by hand: `mise run docs:screenshots` makes them in a VM from
  synthetic data (`scripts/screenshots.sh`). Run it after a visible change to the UI and commit the result.
- Released docs are frozen when a release is published (`.github/workflows/docs.yml`, `scripts/docs-publish.sh`);
  don't edit the `gh-pages` branch by hand.
