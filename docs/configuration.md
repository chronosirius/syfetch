# Server Configuration Reference

Every setting the syfetch proxy accepts, where it comes from, and what it does.

- [Precedence](#precedence)
- [Command-line flags](#command-line-flags)
- [`[server]`](#server)
- [`[security]`](#security)
- [`[auth]`](#auth)
- [`[cors]`](#cors)
- [`[rate_limit]`](#rate_limit)
- [`[websocket]`](#websocket)
- [`[privacy]`](#privacy)
- [Validation](#validation)
- [Complete examples](#complete-examples)

---

## Precedence

Three layers, later ones winning:

1. **Built-in defaults.** Always the starting point.
2. **TOML file**, when `-config` is given. Only the keys present in the file are applied;
   absent keys keep their default.
3. **Command-line flags**, but only those explicitly passed.

The third point is the subtle one. The server distinguishes a flag you typed from a flag
sitting at its zero value, so `-config prod.toml` does not have its port silently
overwritten by the `-port` flag's default of 8080. A flag only overrides the file when you
actually pass it.

```bash
# File sets port 9000; the flag wins and it listens on 9443
./syfetch-proxy -config syfetch.toml -port 9443
```

---

## Command-line flags

| Flag | Type | Default | Sets |
| --- | --- | --- | --- |
| `-config` | path | none | TOML file to load |
| `-host` | string | `0.0.0.0` | `server.host` |
| `-port` | int | `8080` | `server.port` |
| `-dial-timeout` | int (s) | `10` | `server.dial_timeout_sec` |
| `-idle-timeout` | int (s) | `60` | `server.idle_timeout_sec` |
| `-max-connections` | int | `0` | `server.max_connections` |
| `-max-connections-per-ip` | int | `0` | `server.max_connections_per_ip` |
| `-allow-private-network` | bool | `false` | `server.allow_private_network` |
| `-allow-private-ips` | bool | `false` | `security.allow_private_ips` |
| `-allowed-ports` | string | none | `security.allowed_ports`; empty or `*` sets `allow_all_ports` |
| `-auth-token` | string | none | Enables auth with this single token |
| `-rate-limit-rpm` | float | `0` | Enables the limiter and sets the rate; `0` disables |
| `-rate-limit-burst` | int | `0` | `rate_limit.burst`, when greater than zero |

Not every TOML key has a flag. `trust_forwarded_headers`, the CORS block, custom
`blocked_cidrs`, the WebSocket limits, and the privacy block are file-only.

```bash
./syfetch-proxy \
  -host 127.0.0.1 \
  -port 8080 \
  -allowed-ports "443,8443" \
  -auth-token "$SYFETCH_TOKEN" \
  -rate-limit-rpm 60 \
  -rate-limit-burst 10 \
  -max-connections-per-ip 20
```

---

## `[server]`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `host` | string | `"0.0.0.0"` | Bind address. Use `"127.0.0.1"` behind a reverse proxy. |
| `port` | int | `8080` | Listen port, 1 to 65535. |
| `dial_timeout_sec` | int | `10` | Timeout establishing the upstream TCP connection. Must be positive. |
| `idle_timeout_sec` | int | `60` | Read deadline on both relay directions, refreshed on activity. Must be positive. |
| `max_connections` | int | `1000` | Global concurrent tunnel cap. `0` for unlimited. |
| `max_connections_per_ip` | int | `50` | Per-IP concurrent tunnel cap. `0` for unlimited. |
| `shutdown_grace_period_sec` | int | `5` | Drain deadline on `SIGINT`/`SIGTERM`. `0` closes immediately. |
| `allow_private_network` | bool | `false` | Send `Access-Control-Allow-Private-Network: true`. |
| `trust_forwarded_headers` | bool | `false` | Derive the client IP from `X-Forwarded-For` or `X-Real-IP`. |

Notes:

- `idle_timeout_sec` bounds silence, not total duration. A tunnel transferring data
  continuously stays open indefinitely. Raise it for long-poll or server-sent-event
  targets, which can be quiet for minutes.
- `max_connections_per_ip` should exceed the concurrency of a single page. The client uses
  one tunnel per in-flight request.
- `trust_forwarded_headers` is a security control, not a convenience toggle. Enable it
  only when a trusted reverse proxy overwrites those headers on every request. See
  [authentication.md](authentication.md#client-ip-identification).

---

## `[security]`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `allow_private_ips` | bool | `false` | Disable **all** SSRF address filtering. |
| `allowed_ports` | int array | `[80, 443, 8080, 8443]` | Permitted upstream ports. |
| `allow_all_ports` | bool | `false` | Permit every port, ignoring `allowed_ports`. |
| `blocked_cidrs` | string array | empty | Extra CIDR prefixes to block, on top of the defaults. |

```toml
[security]
allow_private_ips = false
allowed_ports = [443, 8443]
allow_all_ports = false
blocked_cidrs = ["192.30.252.0/22", "2620:112:3000::/44"]
```

`allow_private_ips = true` turns off the built-in IANA blocklists *and* your custom
`blocked_cidrs`. It is a development switch. On a host an untrusted caller can reach, it
turns the proxy into an internal-network access tool — see
[security-model.md](security-model.md#ssrf-protection).

An invalid CIDR fails startup rather than being skipped.

---

## `[auth]`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | bool | `false` | Require a token on tunnel endpoints. |
| `allowed_tokens` | string array | empty | Accepted tokens, compared in constant time. |

```toml
[auth]
enabled = true
allowed_tokens = ["3f8a1c9e5b7d2f4a6c8e0b1d3f5a7c9e"]
```

`enabled = true` with an empty or whitespace-only list fails validation, so the server
cannot start in a state that looks authenticated but is not. `/health` and `/privacy`
remain open. Full details in [authentication.md](authentication.md).

---

## `[cors]`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `allowed_origins` | string array | `["*"]` | Permitted browser origins. |
| `allow_credentials` | bool | `true` | Send `Access-Control-Allow-Credentials`, unless the origin list is wildcard. |
| `max_age_sec` | int | `86400` | Preflight cache duration. `0` or negative falls back to 86400. |

```toml
[cors]
allowed_origins = ["https://app.example.com", "https://*.staging.example.com"]
allow_credentials = true
max_age_sec = 3600
```

With `allowed_origins = ["*"]` the credentials header is omitted regardless of
`allow_credentials`, per the Fetch standard. Pattern syntax is documented in
[authentication.md](authentication.md#origin-pattern-matching).

---

## `[rate_limit]`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | bool | `false` | Enable per-IP token bucket limiting. |
| `requests_per_minute` | float | `120.0` | Refill rate. Must be positive when enabled. |
| `burst` | int | `30` | Bucket capacity, and the largest instantaneous spike. Must be positive when enabled. |
| `cleanup_interval_sec` | int | `300` | Eviction interval, and the idle TTL, for per-IP buckets. |

```toml
[rate_limit]
enabled = true
requests_per_minute = 60.0
burst = 10
cleanup_interval_sec = 300
```

The limit applies to requests, meaning tunnel establishment, not to bytes relayed. A
single tunnel moving a gigabyte counts once. Rejections return `429` with `Retry-After`.

---

## `[websocket]`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `read_limit_bytes` | int | `10485760` (10 MiB) | Maximum size of one incoming WebSocket message. Must be positive. |
| `buffer_size_bytes` | int | `32768` (32 KiB) | WebSocket read and write buffer size. Must be positive. |

TLS records cap out around 16 KiB, so `read_limit_bytes` is a safety valve against a
hostile client rather than a tuning knob. Lowering it to 1 MiB is safe for TLS traffic and
tightens the memory bound.

Relay buffers are drawn from a pool sized at the compile-time default of 32 KiB. Setting
`buffer_size_bytes` to another value changes the WebSocket upgrader's buffers, and buffers
of a non-default size are not returned to the pool. Leave it at the default unless you
have measured a reason not to.

---

## `[privacy]`

Metadata returned by `GET /privacy`. Purely declarative: changing these values changes what
the server *says*, never what it does.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `description` | string | see below | Human-readable summary of the privacy posture. |
| `zero_knowledge` | bool | `true` | Declares that the operator cannot read traffic. |
| `logs_requests` | bool | `false` | Declares whether request metadata is retained. |
| `tls_termination` | string | `"client"` | Where TLS terminates. |
| `require_consent` | bool | `true` | Asks clients to show a consent control before connecting. |
| `consent_text` | string | see below | The text such a control should display. |

```toml
[privacy]
description = "Operated by Example Org. Blind L4 relay; no payload visibility."
zero_knowledge = true
logs_requests = true
tls_termination = "client"
require_consent = true
consent_text = "Traffic through this proxy is encrypted on your device. The operator retains connection metadata for 7 days."
```

Set these honestly. If you retain connection logs, say so — the block exists to give users
an accurate picture, and a false declaration is worse than none. The cryptographic
guarantee does not depend on this endpoint being truthful, which is exactly why the
endpoint should be.

---

## Validation

Checked at startup, after merging all three layers. Any failure aborts the launch with a
message naming the offending key.

| Rule |
| --- |
| `server.port` is between 1 and 65535 |
| `server.dial_timeout_sec` is positive |
| `server.idle_timeout_sec` is positive |
| `server.shutdown_grace_period_sec` is not negative |
| Every entry in `security.allowed_ports` is a valid port, when `allow_all_ports` is false |
| Every entry in `security.blocked_cidrs` parses as a CIDR prefix |
| `auth.allowed_tokens` is non-empty and contains no blank entries, when `auth.enabled` |
| `rate_limit.requests_per_minute` and `rate_limit.burst` are positive, when enabled |
| `websocket.read_limit_bytes` and `websocket.buffer_size_bytes` are positive |

Failing at startup rather than at request time is deliberate: a misconfigured security
control that only manifests under traffic is worse than one that refuses to boot.

---

## Complete examples

### Local development

```toml
[server]
host = "127.0.0.1"
port = 8080

[security]
allow_private_ips = true      # reach services on localhost
allow_all_ports = true

[auth]
enabled = false

[cors]
allowed_origins = ["*"]
```

Safe only because it binds to loopback. Do not copy this to a server.

### Production, single application

```toml
[server]
host = "127.0.0.1"
port = 8080
dial_timeout_sec = 10
idle_timeout_sec = 120
max_connections = 2000
max_connections_per_ip = 25
shutdown_grace_period_sec = 15
allow_private_network = false
trust_forwarded_headers = true

[security]
allow_private_ips = false
allowed_ports = [443]
allow_all_ports = false

[auth]
enabled = true
allowed_tokens = ["<openssl rand -hex 16>"]

[cors]
allowed_origins = ["https://app.example.com"]
allow_credentials = true
max_age_sec = 86400

[rate_limit]
enabled = true
requests_per_minute = 120.0
burst = 20
cleanup_interval_sec = 300

[websocket]
read_limit_bytes = 1048576
buffer_size_bytes = 32768

[privacy]
description = "Operated by Example Org for app.example.com. Blind L4 relay."
zero_knowledge = true
logs_requests = true
tls_termination = "client"
require_consent = true
consent_text = "Requests are encrypted on your device. Example Org can see which hosts you contact, but not what you send or receive."
```

`allowed_ports = [443]` is the tightest useful setting: HTTPS only, which is the only mode
where the privacy guarantee holds.

### Public instance

Start from the production example and additionally:

- Issue one token per consumer, so you can revoke individually.
- Lower `max_connections_per_ip` to roughly 10.
- Lower `requests_per_minute` to roughly 30 with a burst of 5.
- List every consuming origin explicitly; do not leave `["*"]`.
- Declare log retention accurately in `[privacy]`.
- Add rate limiting at the reverse proxy as well, since IP-based limiting alone is weak
  against a client with an address pool.

An annotated template lives at [`server/syfetch.toml.example`](../server/syfetch.toml.example).
