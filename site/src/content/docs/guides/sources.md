---
title: Sources and parsers
description: Where Barbican reads logs from (Docker, files, the journal, VictoriaLogs, Loki, Quickwit, syslog and journal uploads from other machines), the parsers for Traefik, nginx, Caddy, HAProxy, sshd, Authelia, Keycloak, authentik and SuperTokens, and a regular expression for any other log.
sidebar:
  order: 1
---

A source is one log: a name, a parser, and one input. Inputs and parsers are independent of each other, so any parser works with any input, and new ones can be added without touching the rest. Sources are the `[[source]]` tables of `/etc/barbican/config.toml`; each has a name, shown in the UI and used by rules that only look at some sources.

```toml title="/etc/barbican/config.toml"
[[source]]
name = "traefik"          # shown in the UI; rules can be limited to sources
parser = "traefik"        # traefik, nginx, caddy, haproxy, sshd, authelia, keycloak, authentik, supertokens, or regex
docker = { container = "traefik" }
# or: file = { path = "/var/log/nginx/access.log" }
# or: journald = { unit = "sshd.service" }        (or identifier = "sshd")
# or: victorialogs = { url = "http://127.0.0.1:9428", query = "container_name:traefik" }
# or: loki = { url = "http://127.0.0.1:3100", query = '{container="traefik"}' }
# or: quickwit = { url = "http://127.0.0.1:7280", index = "otel-logs-v0_7", query = "service_name:traefik", timestamp = "timestamp_nanos", message = "body.message" }
# or: syslog = { host = "web1", app = "traefik" }    (with [syslog])
# or: journal_remote = { host = "web1", unit = "ssh" }    (with [journal_remote])
```

Two sources can't have the same name. After a change to the sources, restart the hub.

## Inputs

| Input | Reads | After a restart | On the first start |
| --- | --- | --- | --- |
| `docker = { container = "..." }` | The container's log through the Docker API (`docker.socket`), with timestamps. A stopped, restarted or recreated container is found again by name. | From the time of the last line read | The last hour |
| `file = { path = "..." }` | A file, followed across rotation (renamed or truncated) | From where it stopped, if it is the same file; otherwise from its end | From its end |
| `journald = { unit = "..." }` or `{ identifier = "..." }` | The systemd journal, through `journalctl --follow`, for one unit or syslog identifier | From the journal's cursor | The last hour |
| `victorialogs = { url = "...", query = "..." }` | A VictoriaLogs query, followed live | The last 15 minutes, skipping lines up to the last one read (a longer gap is lost) | The last hour |
| `loki = { url = "...", query = "..." }` | A Loki query ([LogQL](https://grafana.com/docs/loki/latest/query/), a log query: no metrics), `delay_secs` behind now | From where it stopped, at most a day back | The last hour |
| `quickwit = { url = "...", index = "...", query = "..." }` | A Quickwit index searched with a [query](https://quickwit.io/docs/reference/query-language), `delay_secs` behind now | From where it stopped, at most a day back | The last hour |
| `syslog = { host = "...", app = "..." }` | Syslog messages other machines send to `[syslog]`, of a host and an app | What senders send from then on (they keep what they couldn't send in their queues) | The same |
| `journal_remote = { host = "...", unit = "..." }` | Journal entries `systemd-journal-upload` sends to `[journal_remote]`, of a host and a unit or syslog identifier | What uploaders send from then on (they go on from their own cursor) | The same |

Each source runs on its own and reconnects, with a growing pause, when its input goes away. The overview's **Sources** panel shows each one's input, how many lines it read and matched, when the last came, and its error if it has one.

A line longer than 64 KiB (or [`lines.max_kib`](/reference/configuration/#lines)) is skipped, not parsed, and a line is never held whole before its length is known, so a log can't make the hub take more memory than that per source. The logs the parsers read write lines of a few hundred bytes; the longest are web requests with long URLs or headers, some KiB. A client can still make its request's line longer than that on purpose (a padded URL or user agent), and that request isn't seen. The hub warns about skipped lines, at most once a minute for each source. Bytes that aren't UTF-8 are replaced (with U+FFFD), and the rest of the line is parsed. [Reading and parsing lines](/internals/parsing/) has what each input holds in memory and how long parsing takes.

To read history from before the hub's first start, [import it](/guides/import/).

### Log stores

VictoriaLogs, Loki and Quickwit hold the logs of other machines, shipped there by a collector (Vector, Alloy, Fluent Bit, an OpenTelemetry collector). The hub reads them over HTTP; `url` is where the store's API is (a path after the host is kept, for a store behind a reverse proxy).

VictoriaLogs streams new lines as they arrive. Loki and Quickwit are asked for a window of time at a time: the hub reads every line up to `delay_secs` ago, and asks again every two seconds. The delay is for lines that reach the store late: shippers send in batches, and Quickwit makes lines searchable only when it commits them. A line older than the delay when it arrives is missed, and a ban comes at most the delay after the line was logged.

| Setting | Of | Default | |
| --- | --- | --- | --- |
| `headers` | all three | none | Headers sent with each request: `{ Authorization = "Basic ...", X-Scope-OrgID = "..." }` for a store behind authentication, or a tenant (Loki's `X-Scope-OrgID`, VictoriaLogs' `AccountID` and `ProjectID`) |
| `delay_secs` | Loki | `5` | How far behind now reading stays |
| `delay_secs` | Quickwit | `65` | The same; Quickwit commits a minute after lines arrive unless the index's `commit_timeout_secs` says otherwise: set it a few seconds above that |
| `index` | Quickwit | | The index's ID |
| `timestamp` | Quickwit | `timestamp` | The index's timestamp field: `timestamp_nanos` in the OpenTelemetry index |
| `message` | Quickwit | `message` | The field with the line; `body.message` for a field of an object (as in the OpenTelemetry index). A value that isn't text is passed on as JSON. An empty `message` passes the whole document, as JSON: for a parser of JSON lines, such as Traefik's |

Loki and Quickwit go on after a restart from the end of the last window read, so nothing is read twice or skipped, as long as the store still has it.

### Receivers

Instead of reading logs from a store, the hub can take them as other machines send them: syslog over TCP or TLS on `[syslog]`, and the journal as `systemd-journal-upload` sends it on `[journal_remote]` (both in the [configuration](/reference/configuration/#syslog-journal_remote)).

Whoever can send lines can have addresses banned, so each listener names its senders, and each sender the hosts it sends for. A sender is known by the addresses it connects from, by the DNS name its certificate is for (signed by `client_ca`), or by both. A message whose host (syslog's hostname, the journal's `_HOSTNAME`) isn't one of its sender's is dropped: a machine that is let in can't feed the sources of another host. `hosts = ["*"]` is for a relay that forwards other machines' logs; it can send for any host.

```toml
[syslog]
listen = "0.0.0.0:6514"
cert = "/etc/barbican/receiver.pem"
key = "/etc/barbican/receiver.key"
client_ca = "/etc/barbican/senders-ca.pem"

[[syslog.sender]]
certificate = "web1.example.com"
hosts = ["web1"]

[[syslog.sender]]
certificate = "db1.example.com"
hosts = ["db1"]
```

Use TLS, with a certificate for each sender, for anything that doesn't run on the hub's own host. Plain TCP sends the lines as they are: anyone on the way can read them, and change them or add lines of their own, and an address is only as good as the network it comes over. Leave `cert` and `key` out only for a sender on the same host, such as the host of the hub's container:

```toml
[journal_remote]
listen = "0.0.0.0:19532"

[[journal_remote.sender]]
addresses = ["172.17.0.1"]  # the host, as Docker's default bridge shows it to the container
hosts = ["web2"]
```

A sender's certificate has its name among its subject alternative names (the subject's common name isn't looked at), and is for client authentication. With OpenSSL, signed by the authority in `client_ca`:

```bash
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout sender.key -out sender.csr -subj /CN=web1
openssl x509 -req -in sender.csr -CA senders-ca.pem -CAkey senders-ca.key -out sender.pem -days 825 \
  -extfile <(printf 'subjectAltName=DNS:web1.example.com\nextendedKeyUsage=clientAuth\n')
```

Sources pick what is theirs. A message goes to every source it matches; a filter left out matches anything.

| Input | Filter | Matches |
| --- | --- | --- |
| `syslog` | `host` | The message's hostname, in any case |
| `syslog` | `app` | RFC 5424's `APP-NAME`, or RFC 3164's tag (`sshd` of `sshd[42]:`) |
| `journal_remote` | `host` | The entry's `_HOSTNAME`, in any case |
| `journal_remote` | `unit` | `_SYSTEMD_UNIT`: `ssh` matches `ssh.service` |
| `journal_remote` | `identifier` | `SYSLOG_IDENTIFIER` |

The parser gets the message: syslog's without its header, the journal's `MESSAGE` (a line at a time). A syslog message is dated with its own time when it has a full one (RFC 5424, or RFC 3339 in RFC 3164's place); RFC 3164's own has neither year nor zone, so such a message is dated when it arrives. A journal entry is dated with `__REALTIME_TIMESTAMP`. Syslog messages are framed by their length (`<length> <message>`) or end at a newline, both on one connection. As with any source, a message longer than 64 KiB is read past and skipped, not held; the sender stays connected. Its app is in the part that isn't kept, so every source of the receiver counts and warns about it. A journal field longer than 64 KiB (a core dump, say) is read past the same way, and an entry whose `MESSAGE` was skipped is counted for the sources that take the entry.

The hub keeps no cursor for these: what a sender sends while the hub is stopped is up to its queue. `systemd-journal-upload` keeps its own cursor and sends what it hasn't yet when it can again; rsyslog keeps messages for as long as its action queue holds them.

rsyslog, over TLS with a certificate of its own (with the `rsyslog-gnutls` package):

```text title="/etc/rsyslog.d/barbican.conf"
global(DefaultNetstreamDriverCAFile="/etc/rsyslog.d/hub-ca.pem"
       DefaultNetstreamDriverCertFile="/etc/rsyslog.d/sender.pem"
       DefaultNetstreamDriverKeyFile="/etc/rsyslog.d/sender.key")
if $programname == "sshd" then
  action(type="omfwd" target="hub.example.com" port="6514" protocol="tcp" TCP_Framing="octet-counted"
         StreamDriver="gtls" StreamDriverMode="1" StreamDriverAuthMode="x509/name"
         StreamDriverPermittedPeers="hub.example.com" template="RSYSLOG_SyslogProtocol23Format"
         queue.type="LinkedList" queue.filename="barbican" action.resumeRetryCount="-1")
```

A container's log, with Docker's syslog driver (the app is the tag):

```bash
docker run --log-driver syslog --log-opt syslog-address=tcp+tls://hub.example.com:6514 \
  --log-opt syslog-format=rfc5424micro --log-opt tag=traefik \
  --log-opt syslog-tls-ca-cert=/etc/docker/hub-ca.pem \
  --log-opt syslog-tls-cert=/etc/docker/sender.pem --log-opt syslog-tls-key=/etc/docker/sender.key ...
```

The journal, with `systemd-journal-upload` (Debian's `systemd-journal-remote` package), then `systemctl enable --now systemd-journal-upload`:

```ini title="/etc/systemd/journal-upload.conf"
[Upload]
URL=https://hub.example.com:19532
ServerKeyFile=/etc/systemd/sender.key
ServerCertificateFile=/etc/systemd/sender.pem
TrustedCertificateFile=/etc/systemd/hub-ca.pem
```

## Parsers

A parser turns a line into an event, or skips it. The kinds of events are:

| Kind | From | Rules can match |
| --- | --- | --- |
| HTTP request | Traefik, nginx, Caddy, HAProxy, regex | method, path, status, host, user agent, whether the proxy had a route, the user name the proxy logged |
| Failed login | sshd, Authelia, Keycloak, authentik, SuperTokens, regex | user name |
| Successful login | sshd, Authelia, Keycloak, authentik, SuperTokens, regex | user name; a trust rule makes the address [trusted](/guides/rules/#trust) |
| Unknown user | sshd, Keycloak, authentik, regex | user name |
| Protocol probe | sshd, regex | what it was (`invalid banner`, `no matching algorithms`, ...) |

`barbican parse <parser> [<file>]` prints what a parser makes of each line of a file (or of standard input): a quick way to check that a log is understood.

```bash
docker logs traefik 2>&1 | tail -n 100 | barbican parse traefik
```

### Traefik

Traefik's access log, in the common log format or as JSON. The default (common) format has no request host and no user agent; with JSON rules can use both:

```yaml title="traefik.yml"
accessLog:
  format: json
  fields:
    headers:
      names:
        User-Agent: keep
```

Requests without a route (`RouterName` empty, or `-` in the common log format) were for the server's bare address or for hosts it doesn't serve: only scanners of the whole internet send them. The default rule **No known host** bans them.

Both formats have the user name of basic authentication (`ClientUsername`, the third field of the common format): the one the client sent, which Traefik logs before it checks the password. A request answered 401 had none, or a wrong password. Many clients ask without credentials first and send them only after the 401, for every request: those 401s count towards **Many errors** like any other. A [trust rule of HTTP requests](/guides/rules/#trusting-basic-authentication) trusts the address of a request that passed. On a route without authentication the name is whatever the request's URL says (`GET http://name@host/`), so only a rule that names the host vouches for it.

Traefik takes requests with up to 1 MiB of request line and headers, and logs them whole: a client can pad its request (a long path) past the [longest line the hub reads](/internals/parsing/#lines), and that request is skipped. Have Traefik refuse such requests instead (431, before any service sees them), a little under the hub's limit, since Go allows a few KiB over it:

```yaml title="traefik.yml"
entryPoints:
  https:
    http:
      maxHeaderBytes: 49152   # with the hub's default lines.max_kib = 64
```

### nginx

nginx's access log in the `combined` format, or in one that adds fields after it, as the `main` format of nginx's own configuration and of its container image does (`"$http_x_forwarded_for"`, which isn't read). A format that changes or reorders the first fields isn't read: give such a log a [regex](#a-log-without-a-parser).

```nginx title="nginx.conf"
http {
    access_log /var/log/nginx/access.log combined;
}
```

The log has neither the request's host nor a route, so rules can't tell services apart, the default rule **No known host** has nothing to go on, and [trust rules of HTTP requests](/guides/rules/#trusting-basic-authentication), which must name a host, never match. The user name is the one the client sent for basic authentication, logged whether or not it was right, as with Traefik. nginx escapes quotes and the bytes it doesn't print (`\x22`); text is kept as nginx wrote it. A request line that isn't HTTP (a TLS handshake sent to a plain port, garbage) is its method, which the default rule **Unusual methods** bans; an empty one, a client that sent nothing before the timeout, is skipped.

The address is `$remote_addr`: behind another proxy or a CDN, set it from that proxy's header with the [realip module](https://nginx.org/en/docs/http/ngx_http_realip_module.html) (`set_real_ip_from` the proxy's addresses, `real_ip_header X-Forwarded-For`).

nginx takes a request line and each header up to `large_client_header_buffers` (8 KiB by default) and writes a byte it escapes as four, so a padded request makes a line of up to about 150 KiB, which the hub skips. `large_client_header_buffers 4 3k;` keeps lines of the `main` format under 64 KiB, but refuses (400 or 414) a request whose line, or any one header, cookies included, is longer than 3 KiB.

### Caddy

Caddy's access log, as JSON (its default format): the lines of the `http.log.access` logger, which the `log` directive of a site turns on.

```text title="Caddyfile"
app.example.com {
    log
    reverse_proxy app:8080
}
```

The address is `client_ip`: the peer, or, from a proxy in the server's [`trusted_proxies`](https://caddyserver.com/docs/caddyfile/options#trusted-proxies), the client it forwarded for (Caddy before 2.7 logs only the peer, `remote_ip`). Rules have the host (without its port) and the user agent. The user name is the one Caddy's `basic_auth` (or another authentication handler) accepted: a request answered 401 has none. A request no handler answered (`NOP`, an empty 200 to the client) counts as a 200. Caddy has no notion of an unknown host in its log: a request for a host it doesn't serve isn't logged by any site.

Caddy takes 1 MiB of headers by default and logs them all (cookies and credentials redacted), JSON writing a byte that isn't UTF-8 as six (`\ufffd`): a padded request makes a line of several MiB, which the hub skips. The global option `servers { max_header_size 6KiB }` keeps lines under 64 KiB (Go takes 4 KiB more than it says), but refuses a request whose headers, cookies included, are longer.

### HAProxy

HAProxy's HTTP log (`option httplog`, or `option httpslog`), with or without a syslog prefix:

```text title="haproxy.cfg"
global
    log stdout format raw local0    # or a syslog server

defaults
    mode http
    log global
    option httplog
```

The log has no host, no user agent and no user name: the headers HAProxy captures (`capture request header`) are only told apart by the configuration, so they are passed over. Rules see the backend in the host's place, as Traefik's router (`^app$`); a request the frontend answered itself (`http-request deny`, a redirect) has none. A request HAProxy couldn't read is logged as `<BADREQ>`, without what it was: garbage, headers over its buffer (431), and clients that left or were too slow (`CR--`) look the same, so these are skipped. With `option dontlognull`, connections that sent nothing aren't logged at all.

The address is the connection's: behind another proxy or a CDN, take it from that proxy's header, only for connections from the proxy: `http-request set-src hdr(x-forwarded-for) if { src 192.0.2.0/24 }`.

HAProxy holds a request's line and headers in one buffer, `tune.bufsize` (16 KiB), and encodes a quote in the request as three bytes (`#22`): with the default buffer and short captures, its lines stay under 64 KiB.

### sshd

OpenSSH's messages, as sshd (or `sshd-session`) logs them to the journal or a file, with or without a syslog prefix: failed passwords and keyboard-interactive logins, `Invalid user`, disconnects of authenticating users, too many authentication attempts, PAM failures, accepted logins, and protocol probes (an invalid banner, a bad protocol version, no identification string, no matching algorithms, protocol errors). SFTP servers built on OpenSSH log the same.

### Authelia

Authelia's log, as text (logfmt) or JSON: failed first and second factor logins, and successful ones. Failed and successful logins are logged at the `info` level. At the `debug` level Authelia also logs every request of a signed-in user (its authorization checks): Barbican reads those as sessions, which keep the user's address trusted while they use your services (with a [trust rule](/guides/rules/#trust)).

### Keycloak

Keycloak's login events, as its `jboss-logging` event listener (on by default in every realm) logs them, in the plain console format or as JSON (`--log-console-output=json`, both the default and the ECS format). Releases before 23.0.5 write the values without quotes; they are read too:

| Event | Becomes |
| --- | --- |
| `LOGIN_ERROR` with `error="user_not_found"` | an unknown user |
| `LOGIN_ERROR` with `error="invalid_user_credentials"` (a wrong password or one-time code) or `user_temporarily_disabled` (locked out by brute force detection) | a failed login |
| `CLIENT_LOGIN_ERROR` with `error="invalid_client_credentials"` | a failed login, as the client |
| `LOGIN` | a successful login |

The address is the event's `ipAddress`: behind a reverse proxy, Keycloak must be told to read it from the proxy's headers (`--proxy-headers xforwarded`, or `forwarded`), or every event has the proxy's address. Keycloak logs failed logins at the `WARN` level, but successful ones at `DEBUG`: to trust addresses after a Keycloak login, raise them to `INFO`:

```bash
kc.sh start --proxy-headers xforwarded --spi-events-listener--jboss-logging--success-level=info
```

(`--spi-events-listener-jboss-logging-success-level=info` before Keycloak 26.)

### authentik

authentik's server log (JSON, as the `server` container writes it): the events it creates for logins (`login`, `login_failed`) and the user names identification stages don't know (`invalid_login`). A failed login names what was typed. An unknown user name is an unknown user: logged by the identification stage, or, when a separate password stage pretends unknown users exist, a failed login of a user that has no id.

The address is the event's `client_ip`: authentik takes it from `X-Forwarded-For` only from the proxies it trusts (`AUTHENTIK_LISTEN__TRUSTED_PROXY_CIDRS`, private ranges by default).

### SuperTokens

SuperTokens logs nothing about sign-ins with the client's address: its core is called by your backend, not by browsers, and the backend SDKs log neither outcomes nor addresses. The app logs them itself, one JSON line per sign-in, with an override of the sign-in API. With the Node SDK and email and password sign-in:

```ts
EmailPassword.init({
  override: {
    apis: (original) => ({
      ...original,
      signInPOST: async (input) => {
        const response = await original.signInPOST!(input);
        const user = input.formFields.find((f) => f.id === 'email')?.value;
        // The client's address as the reverse proxy in front saw it (Traefik sets X-Real-IP; nginx with
        // `proxy_set_header X-Real-IP $remote_addr`), never the first X-Forwarded-For entry, which the client
        // chooses.
        const ip = input.options.req.getHeaderValue('x-real-ip');
        console.log(JSON.stringify({ event: 'supertokens.signin', status: response.status, user, ip }));
        return response;
      },
    }),
  },
});
```

Each attempt logs:

```json
{"event":"supertokens.signin","status":"WRONG_CREDENTIALS_ERROR","user":"alice@example.com","ip":"203.0.113.5"}
```

The `supertokens` parser reads these lines from the app's log, after any prefix the app's logger writes: `OK` is a successful login, `WRONG_CREDENTIALS_ERROR` a failed one (SuperTokens doesn't say whether the user exists, so there are no unknown users), and other statuses are skipped. The SDKs for other languages have the same override; any of them that writes this line works.

Without changing the app, the reverse proxy's log is all there is: the sign-in API answers `200` whether the password was right or not, so a rule can only count requests, for example 20 `POST` requests to `^/auth/signin$` within 10 minutes.

## A log without a parser

Any other log takes a regular expression. The group `ip` is the address, and the others depend on `kind`:

| `kind` | Groups |
| --- | --- |
| `http` | `method`, `path`, `status`, `host`, `agent`, `user` |
| `auth_failure`, `auth_success`, `invalid_user` | `user` |
| `probe` | `what` |

```toml
[[source]]
name = "app"
parser = "regex"
kind = "auth_failure"
pattern = 'Failed login for (?P<user>\S+) from (?P<ip>[0-9a-f.:]+)'
file = { path = "/var/log/app/app.log" }
```

`pattern` and `kind` go with `parser = "regex"`, and only with it. The syntax is the common one without look-around or backreferences ([full reference](https://docs.rs/regex/latest/regex/#syntax)), and matching takes time proportional to the line's length whatever the pattern. That time can still be much longer than a built-in parser's: see [custom patterns](/internals/parsing/#custom-patterns).

## Permissions

The hub's unit runs it as its own user (`DynamicUser`), without any capability:

- **journald** sources work as they are: the unit puts the hub in the `systemd-journal` group.
- **file** sources need the file to be readable by others, or a group the hub is in (`SupplementaryGroups=` in a drop-in for the unit).
- **docker** sources need the Docker API. Membership of the `docker` group is root on the host; rather give Barbican a read-only socket proxy and point `docker.socket` at it (a unix socket the hub may read). With Docker 23 or later it needs only `GET /containers/<name>/logs`, for the containers its sources name: the response says whether the log is a raw stream (a container with a TTY) or multiplexed. An older Docker doesn't, so the hub then also inspects the container for its TTY setting (`GET /containers/<name>/json`), which shows all of the container's configuration, its environment included.
- **victorialogs**, **loki** and **quickwit** sources need the store's HTTP API to be reachable from the host.
- **syslog** and **journal_remote** sources need the senders to reach the listener, and the hub to read `cert`, `key` and `client_ca`. A port below 1024 would need a capability the hub hasn't got: 6514 and 19532 don't.
