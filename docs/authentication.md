# Authentication and Access Control

The proxy has three independent gates in front of the tunnel endpoints: token
authentication, CORS origin validation, and the abuse controls described in
[security-model.md](security-model.md). This document covers the first two, plus Private
Network Access.

- [What authentication is for](#what-authentication-is-for)
- [Token authentication](#token-authentication)
- [Where the token can go](#where-the-token-can-go)
- [Token handling properties](#token-handling-properties)
- [CORS and origin validation](#cors-and-origin-validation)
- [Origin pattern matching](#origin-pattern-matching)
- [Credentials and the wildcard rule](#credentials-and-the-wildcard-rule)
- [Private Network Access](#private-network-access)
- [Client IP identification](#client-ip-identification)
- [Recommended configurations](#recommended-configurations)

---

## What authentication is for

A syfetch proxy authenticates callers so it can control *who may open tunnels through it*.
It has nothing to do with the credentials your application sends to the target: those are
inside the end-to-end TLS session and the proxy never sees them, valid token or not.

The distinction matters when you reason about what a leaked proxy token costs you. It lets
someone use your proxy's bandwidth and IP address to reach hosts your port and SSRF policy
permits. It does not let them read anyone's traffic, past or present.

Without authentication, a publicly reachable proxy is an open relay. Anyone who finds it
can source traffic from your server's IP. Enable authentication on any instance that is
not bound to `127.0.0.1`.

---

## Token authentication

Disabled by default. Enable it with a token list:

```toml
[auth]
enabled = true
allowed_tokens = [
  "3f8a1c9e5b7d2f4a6c8e0b1d3f5a7c9e",
  "second-token-for-rotation",
]
```

Or with a single token on the command line:

```bash
./syfetch-proxy -auth-token "3f8a1c9e5b7d2f4a6c8e0b1d3f5a7c9e"
```

The flag sets `auth.enabled = true` implicitly and replaces the token list.

Configuration validation rejects `enabled = true` with an empty or whitespace-only token
list, so the server will not start in a state where authentication looks enabled but
admits everyone.

Multiple tokens are supported specifically to make rotation possible without downtime: add
the new token, deploy, migrate clients, remove the old one, deploy again.

### What is and is not protected

| Endpoint | Requires a token |
| --- | --- |
| `GET /ws`, `/tunnel/ws` | Yes |
| `GET /raw`, `/tunnel/raw` | Yes |
| `CONNECT host:port` | Yes |
| Any other path routed to a tunnel handler | Yes |
| `GET /health`, `GET /` | No |
| `GET /privacy` | No |
| `OPTIONS` preflight | No |

`/health` and `/privacy` are intentionally open so that a client can check liveness and
read the operator's stated policy before it has a token, and so that load balancer health
checks do not need credentials. Neither endpoint reflects request data or reveals
configuration beyond the privacy block.

`OPTIONS` returns `204` before the auth check, because a browser preflight cannot carry an
`Authorization` header and failing it would break CORS entirely.

### Failure responses

| Transport | Status | Headers |
| --- | --- | --- |
| WebSocket, raw | `401 Unauthorized` | `WWW-Authenticate: Bearer realm="syfetch"` |
| CONNECT | `407 Proxy Authentication Required` | `Proxy-Authenticate: Bearer realm="syfetch"` and `WWW-Authenticate` |

The body distinguishes a missing token from an invalid one. That distinction is not a
meaningful oracle — an attacker already knows whether they sent a token — and it saves
real debugging time.

---

## Where the token can go

Checked in this order; the first non-empty source wins.

| # | Source | Format | Notes |
| --- | --- | --- | --- |
| 1 | `Authorization` header | `Bearer <token>` | Scheme match is case-insensitive |
| 2 | `X-API-Key` header | `<token>` | Bare value, no scheme |
| 3 | `Proxy-Authorization` header | `Bearer <token>` | Conventional for `CONNECT` |
| 4 | `?token=` query parameter | `<token>` | URL-encoded |
| 5 | `?api_key=` query parameter | `<token>` | URL-encoded |

Values are trimmed of surrounding whitespace.

Four and five exist because the browser `WebSocket` constructor cannot set request
headers. There is no way for a browser client to authenticate other than through the query
string, so the proxy accepts it.

That has a cost, and you should account for it: query strings appear in server access
logs, in reverse proxy logs, and in `Referer` headers on some navigations. If you
terminate `wss://` at nginx or a load balancer, the token reaches its log files even
though it never reaches a network observer. Either exclude the query string from those
logs, or treat proxy tokens as low-value, rotatable, per-deployment secrets — which is the
right posture for them anyway, given that a stolen token cannot decrypt anything.

Non-browser clients should use header form.

---

## Token handling properties

- **Constant-time comparison.** Candidates are compared with
  `crypto/subtle.ConstantTimeCompare` against each allowed token, after a length check.
  The length check is itself observable, so a token's *length* is not secret; its contents
  are.
- **Exact match only.** No prefixes, no namespaces, no HMAC or signature scheme, no
  expiry. A token is an opaque bearer string.
- **No per-token identity.** The server does not record which token was used, and there is
  no per-token rate limit or scope. Rate limiting and connection caps are per IP.
- **No hashing at rest.** Tokens live in the configuration file in plaintext. Restrict its
  permissions (`chmod 600`) and keep it out of version control.

Generate tokens with a CSPRNG and at least 128 bits of entropy:

```bash
openssl rand -hex 16
```

---

## CORS and origin validation

CORS serves a different purpose here than token authentication. The token controls *who*
may use the proxy; the origin allowlist controls *which web pages* a browser will permit
to use it. Because the browser enforces the `Origin` header's accuracy, an allowlist
meaningfully restricts which sites can drive your proxy from a victim's browser — but it
is worthless against a non-browser client, which can send any `Origin` it likes or none at
all. Treat it as a browser-side control, not as authentication.

```toml
[cors]
allowed_origins = ["https://app.example.com", "https://*.example.com"]
allow_credentials = true
max_age_sec = 86400
```

The default is `["*"]`, which allows every origin. That is convenient for local
development and wrong for production.

### Behaviour

- A request with **no `Origin` header** is always allowed. Command-line tools and
  server-side clients do not send one, and rejecting them would make the raw and CONNECT
  transports unusable.
- A request with an `Origin` that fails the allowlist gets `403 Forbidden` before any
  target parsing or dialing.
- The WebSocket upgrader applies the same check, so an origin rejection cannot be bypassed
  by upgrading.
- CORS headers are written before the routing switch, so they appear on error responses
  too, and a browser can read the status rather than reporting an opaque failure.

Headers set on every response:

```
Access-Control-Allow-Origin: <origin or *>
Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS, CONNECT, HEAD, PATCH
Access-Control-Allow-Headers: *
Access-Control-Expose-Headers: *
Access-Control-Max-Age: <max_age_sec>
Vary: Origin                              (when not wildcard)
Access-Control-Allow-Credentials: true    (when not wildcard and enabled)
Access-Control-Allow-Private-Network: true (when enabled)
```

---

## Origin pattern matching

Each configured pattern is tried against the request origin until one matches.

| Pattern form | Example | Matches |
| --- | --- | --- |
| Wildcard | `*` | Everything |
| Exact origin | `https://app.example.com` | That scheme, host, and port |
| Origin with port | `http://localhost:3000` | Only that port |
| Wildcard subdomain | `https://*.example.com` | Any host ending in `.example.com` |
| Bare host | `app.example.com` | That host on any scheme or port |
| Bare wildcard host | `*.example.com` | Any subdomain, any scheme or port |
| Glob | `app-*.example.com` | Shell-style glob against the host |

Rules that are easy to get wrong:

- Scheme is compared only when the pattern includes one. `app.example.com` matches both
  `http://` and `https://` origins.
- Port is compared only when the pattern includes one. `https://app.example.com` matches
  the origin on port 443 *and* on port 8443, because an origin with an explicit non-default
  port has a non-empty port while the pattern has none, and an absent pattern port is
  treated as "any". Specify the port explicitly when you need to distinguish.
- `https://*.example.com` matches subdomains via suffix comparison on `.example.com`. It
  does **not** match the apex `https://example.com`. List the apex separately if you need
  it.
- Host comparison is case-insensitive.

Prefer exact origins. Reach for wildcards only when you genuinely serve an open set of
subdomains, and remember that a wildcard covers every subdomain including any an attacker
manages to take over.

---

## Credentials and the wildcard rule

When `allowed_origins` is `["*"]`, the server responds with
`Access-Control-Allow-Origin: *` and **omits** `Access-Control-Allow-Credentials`, even
if `allow_credentials = true`. This follows the Fetch standard, which forbids the
combination; a browser rejects a response that sends both.

The practical consequence: **to use credentialed requests you must list explicit
origins.** With an explicit allowlist the server echoes the matched origin, adds
`Vary: Origin`, and sets `Access-Control-Allow-Credentials: true`.

This only concerns credentials the browser would attach to the request *to the proxy*.
Credentials your application sends to the target travel inside the TLS session and are
unaffected.

---

## Private Network Access

Chromium blocks requests from a public origin to a private or loopback address unless the
target opts in. The relevant case here is a page on `https://app.example.com` opening a
WebSocket to a proxy on `localhost` or a LAN address.

Enable the opt-in header:

```toml
[server]
allow_private_network = true
```

or

```bash
./syfetch-proxy -allow-private-network
```

This adds `Access-Control-Allow-Private-Network: true` to responses, including preflights.

Turn it on only for a proxy that is genuinely meant to be reached from a public web page
at a private address — a local desktop companion, a LAN appliance. Leaving it on for a
public internet-facing proxy is harmless but pointless, since the header only has meaning
for private-address targets.

Enabling PNA does **not** allow tunnels *to* private addresses. That is a separate control
(`security.allow_private_ips`, off by default) covered in
[security-model.md](security-model.md).

---

## Client IP identification

Rate limits and per-IP connection caps key on a client IP derived as follows.

Default (`trust_forwarded_headers = false`): the address is taken from the TCP peer,
`r.RemoteAddr`.

With `trust_forwarded_headers = true`, the server prefers, in order:

1. The first entry of `X-Forwarded-For`, if it parses as an IP.
2. `X-Real-IP`, if it parses as an IP.
3. The TCP peer address.

Enable this **only** when the proxy sits behind a reverse proxy or load balancer that
overwrites those headers on every request. If clients can reach the server directly, a
forged `X-Forwarded-For` lets an attacker present a fresh identity per request and evade
both the rate limiter and the per-IP connection cap entirely.

Correct deployments bind the server to a loopback or private interface and let only the
reverse proxy reach it. See [deployment.md](deployment.md).

---

## Recommended configurations

**Local development**

```toml
[auth]
enabled = false

[cors]
allowed_origins = ["*"]
```

Bind to `127.0.0.1`.

**Single-application production proxy**

```toml
[server]
host = "127.0.0.1"          # reverse proxy terminates TLS in front
trust_forwarded_headers = true

[auth]
enabled = true
allowed_tokens = ["<32 hex characters from openssl rand -hex 16>"]

[cors]
allowed_origins = ["https://app.example.com"]
allow_credentials = true

[rate_limit]
enabled = true
requests_per_minute = 60.0
burst = 10
```

**Shared multi-tenant proxy**

Same as above, with one token per tenant in `allowed_tokens`, every consuming origin
listed explicitly, and tighter connection caps. Note that the server does not attribute
usage per token — if you need per-tenant accounting or revocation with an audit trail, put
an authenticating gateway in front rather than extending the token list.
