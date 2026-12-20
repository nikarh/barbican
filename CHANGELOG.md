# Changelog

All notable changes to this project are documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), versions follow [Semantic Versioning](https://semver.org).

## [0.1.1] - 2026-12-20

### Features

- The nftables table and its sets, reconciled with what should be blocked by @nikarh
- The edge protocol: a journal of changes for edges, and their mirror of it by @nikarh
- Parsers for Traefik, sshd and Authelia logs, and for any log with a regular expression by @nikarh
- Rules, the ban policy and geolocation, with defaults for common attacks by @nikarh
- Storage, blocklists and the rule set, with parsers that borrow from the line instead of allocating by @nikarh
- The engine: records what rules matched, trusts addresses people log in from, and bans on thresholds by @nikarh
- Run the agent: log sources, the firewall, the edge API and the UI's RPC, with a systemd unit by @nikarh
- Barbican-edge: applies the agents' blocks on an OpenWrt router by @nikarh
- LuCI pages for barbican-edge: its status, and its settings in UCI by @nikarh
- The web UI: overview, addresses and what they did, events, bans, rules, lengths, countries, lists and blocklists by @nikarh
- Ban lengths per network (ASN) and per blocklist, for addresses many people share; an iCloud Private Relay preset by @nikarh
- Barbican-edge-ipset: the edge agent with iptables and ipset, for routers without nftables (Asuswrt-Merlin) by @nikarh
- The edge API over TLS only, with the agent's certificate pinned by the edges by @nikarh
- The UI's API on a unix socket, and barbican ui-proxy to serve the UI from a container by @nikarh
- Barbican import, for the history of logs by @nikarh
- Events of routed requests say which route they went to by @nikarh
- The UI proxy says why the agent can't be reached by @nikarh
- The UI shows that it can't reach the agent, and why by @nikarh
- The settings' lists are edited in place, one way for all of them by @nikarh
- The settings say how much blocking countries and continents takes by @nikarh
- Barbican-vlogs, a VictoriaLogs query's history as timestamped lines by @nikarh
- An address's activity and bans in sortable grids, a page at a time by @nikarh
- Show which geolocation databases are in use, how old, and when they update by @nikarh
- Blocklists show their list's age, the last check, the next fetch and why one fails by @nikarh
- Nftables set elements over netlink, reconciled only when something changed by @nikarh
- **web:** Grids show every column on phones, and scroll sideways to them by @nikarh
- **web:** An address's page leaves the phone's screen to its grid by @nikarh
- IPv6 can be left out of the firewall (`firewall.ipv6`, the edge's `ipv6`) by @nikarh
- **edge:** Dry_run follows the agents and saves their state, but leaves the firewall alone by @nikarh
- **edge:** Agents push to edges over one persistent binary connection by @nikarh
- **web:** An Edges view, and every edge's drops beside this host's by @nikarh
- Feeds that allow what they list (never banned, let through first, here and on the edges), and Cloudflare's ranges as presets by @nikarh
- **edge:** State saved compactly and only on a clean stop; edges without IPv6 get none by @nikarh
- **nft:** The list sets hold merged address ranges instead of prefixes by @nikarh
- **e2e:** Vm.sh forwards a port of this machine into a VM by @nikarh
- The UI only on the agent's unix socket, checked by its peers' credentials; ui-proxy answers only a trusted proxy by @nikarh
- Signed pacman and apt repositories (releases, and the builds of main), as portcullis has by @nikarh
- Drop totals survive restarts and reboots, this host's and each edge's, kept by the agent by @nikarh
- The live feed opens with the latest items instead of empty by @nikarh
- A catalog of public blocklists and bot lists, lists of networks and user agents, list overlap (#11) by @nikarh
- Central America and the Caribbean can be blocked as a whole (#20) by @nikarh
- Allow and trust rules; trust after a login is a rule (#21) by @nikarh
- Keycloak, authentik and SuperTokens parsers (#22) by @nikarh
- Trust rules of HTTP requests trust basic authentication users (#29) by @nikarh
- Use aws-lc-rs for TLS and hashing instead of ring by @nikarh
- **web:** The header shows the connection as a dot that pulses on each update (#40) by @nikarh in #40
- The header shows the version, and warns when the UI proxy runs another one (#41) by @nikarh in #41
- **edge:** Protocol revisions that let agents and edges of different releases work together (#42) by @nikarh in #42
- Apply a change after a quiet moment at once, and throttle only bursts (#43) by @nikarh in #43
- **edge:** Follow an agent on the same host through a unix socket (#44) by @nikarh in #44
- **edge:** Exempt networks and limits of the edge's own, whatever its agents send (#45) by @nikarh in #45
- **edge:** Package barbican-edge for Linux hosts, as a systemd service (#46) by @nikarh in #46
- The hub serves its UI behind a gate, and the image runs the hub (#47) by @nikarh in #47
- The hub never changes the firewall; barbican-edge applies its blocks, on its own host too (#48) by @nikarh in #48
- The hub's image and packages link against glibc; the static musl image moves to -musl tags (#49) by @nikarh in #49
- Read Loki and Quickwit, and send headers to log stores (#56) by @nikarh in #56
- Import a source's history from its log store, replacing barbican-vlogs (#57) by @nikarh in #57
- Receive syslog over TCP and TLS, and systemd-journal-upload's uploads (#59) by @nikarh in #59
- Let the configuration lower the longest line parsed, and describe how lines are read and parsed (#60) by @nikarh in #60
- Parse the access logs of nginx, Caddy and HAProxy (#62) by @nikarh in #62
- Bind each receiver sender to the hosts it sends for (#64) by @nikarh in #64
- Read a container log's framing from its Content-Type, inspecting only on older Docker (#73) by @nikarh in #73
- **web:** Phone layout of rules and settings; ban durations (#78) by @nikarh in #78
- One list style for the settings, a page per list, shared-address caps (#79) by @nikarh in #79
- **web:** Settings and feeds made for a desktop (#82) by @nikarh in #82
- **web:** Settings with headings, fields and boxes on every screen (#83) by @nikarh in #83

### Fixes

- Save the edge agent's state when a save comes due, and when it is stopped by @nikarh
- Index events by what, so pruning doesn't hold the database for hours by @nikarh
- UI calls made while not connected wait for the connection by @nikarh
- Save where each source got to as the agent stops by @nikarh
- Grids fill the page down to its bottom by @nikarh
- Grids are dark in the dark scheme by @nikarh
- Grids show that they load, that nothing matches, or why they failed by @nikarh
- Country pickers offer only countries of today by @nikarh
- The block picker shows continents with their code and a globe, as their rows do by @nikarh
- The image's first healthchecks run every second by @nikarh
- **web:** The browser tab names the screen or the address, and Barbican capitalized by @nikarh
- **web:** Grids keep their layout from the first paint to the rows by @nikarh
- **web:** Switching screens shows their grids' rows in the first frame by @nikarh
- **web:** The phone's tab bar no longer jumps in Firefox for Android by @nikarh
- **web:** Less above the grids on a phone by @nikarh
- **web:** Rule and blocklist cards give their text the full width by @nikarh
- **web:** Inputs take the full width on a phone by @nikarh
- **web:** Time columns are as wide as their longest text, measured in the grid's font by @nikarh
- **packaging:** The Arch package's scripts run, and an upgrade restarts the agent by @nikarh
- **web:** No pinned column on a phone, where the address alone took most of the width by @nikarh
- **web:** Compact columns on a phone, measured from their content, and the address filter's labels in full by @nikarh
- **web:** Event times show the hour they were counted in, as a range by @nikarh
- **web:** Geolocation and blocklists are panels of their own, each with a Details link like the others by @nikarh
- **web:** Panel links (Details, All bans) as small and quiet as the panel's title by @nikarh
- **openwrt:** An upgrade of the .apk restarts barbican-edge (apk runs post-upgrade, not post-install) by @nikarh
- **luci:** The status page says when it may not read the status (log in again) instead of that the agent isn't running by @nikarh
- **luci:** The status page may read the status file where /var/run really is (rpcd checks the resolved path, /tmp/run) by @nikarh
- **luci:** The status page says when the edge runs dry, and the settings have dry run and IPv6 by @nikarh
- **edge:** Its count of listed prefixes leaves IPv6 out when it doesn't load IPv6, as the agent's does by @nikarh
- **traefik:** A client written as a forwarded chain (visitor, proxy) is parsed, and the last hop is blamed by @nikarh
- **nft:** Setup keeps a chain whose rules are already right, and with it what their counters counted by @nikarh
- **web:** Barbican, capitalized, in the header, the About tab and the connection messages by @nikarh
- **ui:** Reconnect only once plain HTTP reaches the agent by @nikarh
- **ui:** The overview's feeds are laid out like its sources by @nikarh
- **ui:** Dark Reader leaves the UI and the website alone, both have their own dark theme (#5) by @nikarh
- **ui:** Select dropdowns in modals and brief disconnects on Firefox for Android (#6) by @nikarh
- **feeds:** A failed fetch says why, not only "error sending request" (#9) by @nikarh
- List and rule changes made at the same moment can't leave the older one in force (#12) by @nikarh
- **ui:** The overview sums the feeds up instead of listing every one (#14) by @nikarh
- Examples and test data are generic, not taken from a deployment (#23) by @nikarh
- **web:** A rule's statuses can be typed as a list (#28) by @nikarh
- **deps:** Update the Rust dependencies by @nikarh
- Bound log lines, and read sshd and Traefik without regexes (#58) by @nikarh in #58
- **web:** The app manifest loads behind an authenticating proxy (#66) by @nikarh in #66
- **packaging:** The hub and edge packages depend on glibc 2.28 (#70) by @nikarh in #70
- **edge:** Keep a hub's list count across restarts; follow-ups to #75 (#76) by @nikarh in #76
- **image:** Set glibc's mmap threshold in the published image too (#77) by @nikarh in #77
- **deps:** Css-what 8.1.0 in the docs site, forced under svgo (#84) by @nikarh in #84

### Performance

- Barbican import streams its files, merged by time by @nikarh
- Events list from an index in its order, overview sums from the index alone by @nikarh
- **edge:** The ipset backend writes only changes and checks only its jump every minute by @nikarh
- **nft:** Tell drift by the ruleset's generation, checked every minute, instead of notifications by @nikarh
- **web:** Serve the UI's files compressed (brotli or gzip, made at build time) by @nikarh
- **ui:** The overview's queries run at once instead of one after another by @nikarh
- **web:** The overview shows as soon as the agent answers by @nikarh
- **ui:** Screens show their data in the first frame when switching by @nikarh
- The agent's memory and the UI's heaviest queries (#7) by @nikarh
- Prune only the addresses and texts the deleted events referred to (#39) by @nikarh
- Read Keycloak's events in one pass, and sshd's messages once (#61) by @nikarh in #61
- Hold the lists in less memory and apply them with less work; refuse prefixes that hold never-blocked addresses (#74) by @nikarh in #74
- Faster log reading and leaner edge lists (#75) by @nikarh in #75

### Documentation

- The README: how it works, installing, configuring, rules, the firewall, the edge agent; and the e2e suites by @nikarh
- Changelog by @nikarh
- Installing the OpenWrt packages, and the ipset edge agent on Asuswrt-Merlin by @nikarh
- Releasing, the signing key, and checking downloads by @nikarh
- Installation guides per platform: Debian, Arch, other Linux, OpenWrt, and routers without nftables by @nikarh
- Running the UI in a container next to an agent on the host by @nikarh
- **api:** The listed counts are the lists' prefixes, which the list sets hold merged into fewer ranges by @nikarh
- The edge's dry run, IPv6, saved state and LuCI pages, the edge protocol, and what everything uses by @nikarh
- A documentation site, with screenshots of the UI made from synthetic data in a VM by @nikarh
- The README is an overview that links to the site, which has the install and release guides by @nikarh
- The UI's socket and who may use it, the UI container behind a trusted reverse proxy, and development over the socket by @nikarh
- Trust the reverse proxy's own address, never the network's subnet, whose gateway is the host by @nikarh
- Barbican as a tool of parts with today's implementations, a comparison with other tools, and a deployment guide by @nikarh
- How it works without code references, with pages on the agent-edge link and on how the UI is protected by @nikarh
- The front page and README say why barbican, what it is made of and how the pieces fit by @nikarh
- The front page lists recent versions, not every change of each by @nikarh
- The README leaves how the docs and the code are built to the site by @nikarh
- README wording by @nikarh
- The README links the docs site once by name, besides its badge by @nikarh
- Barbican, capitalized, wherever it names the project (commands, packages and paths stay lowercase) by @nikarh
- Screenshots with Barbican capitalized in the UI's header by @nikarh
- Call barbican the hub and barbican-edge the edge, and describe the access check plainly (#55) by @nikarh in #55


<!-- generated by git-cliff -->
