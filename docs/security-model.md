# Security Model

What syfetch defends against, what it does not, and how the server's defences are
implemented.

- [Threat model](#threat-model)
- [What a malicious operator can do](#what-a-malicious-operator-can-do)
- [Protecting the proxy itself](#protecting-the-proxy-itself)
- [SSRF protection](#ssrf-protection)
- [Port policy](#port-policy)
- [Abuse and resource controls](#abuse-and-resource-controls)
- [Graceful shutdown](#graceful-shutdown)
- [What the server logs](#what-the-server-logs)
- [Residual risks](#residual-risks)
- [Reporting a vulnerability](#reporting-a-vulnerability)

---

## Threat model

Two distinct sets of assets, with different adversaries.

**Asset A: the user's traffic.** Credentials, tokens, request bodies, response contents.
The adversary is the proxy operator, anyone who compromises the proxy, and any network
observer. Defence: end-to-end TLS terminated in the browser. Covered in
[encryption.md](encryption.md).

**Asset B: the proxy operator's infrastructure.** The server host, its network position,
its bandwidth, and anything reachable from it. The adversary is a caller of the proxy.
Defence: SSRF blocklists, port policy, authentication, and resource limits. Covered here.

The two rarely trade off against each other, but they do once: the proxy cannot inspect
traffic for abuse, because inspection is exactly the capability the design removes.
Everything in Asset B's defence therefore operates on connection metadata — destination,
rate, count — never on content.

### In scope

| Threat | Defence |
| --- | --- |
| Operator reads credentials or bodies | TLS terminated in the browser; operator holds no keys |
| Operator substitutes a certificate to intercept | Chain verified in the browser against Mozilla roots |
| Operator tampers with response contents | AEAD authentication on every record |
| Operator truncates a response | Length or chunked framing; `close_notify` for EOF-delimited bodies |
| Network observer between browser and proxy | Inner TLS, plus `wss://` for the outer hop |
| Caller reaches internal services through the proxy | Single-resolve IP validation against IANA blocklists |
| DNS rebinding between check and dial | Dial by validated IP literal, never re-resolve |
| Caller reaches non-web services (SSH, SMTP, Redis) | Port allowlist |
| Open relay abuse | Token authentication, origin allowlist |
| Resource exhaustion | Rate limiting, connection caps, frame size limit, deadlines |
| Memory exhaustion from oversized frames | `SetReadLimit`, pooled fixed-size buffers |

### Out of scope

| Threat | Why |
| --- | --- |
| Malicious or compromised client code | Nothing at the transport layer can help; verify your bundle |
| Compromise of the target server | Not the proxy's concern |
| Traffic analysis by size and timing | Inherent to a relay; no padding or cover traffic |
| Hiding which host you contact | Destination is in `?target=` and in SNI, by necessity |
| Anonymity from the operator | The operator sees your IP. This is not Tor |
| Certificate revocation after issuance | No CRL or OCSP checking; see encryption.md |
| Denial of service by the operator | An operator can always refuse to relay |
| Browser or OS compromise | Outside the design boundary |

---

## What a malicious operator can do

Worth enumerating precisely, because "zero-knowledge" invites over-reading.

**Can:**

- Log your IP, the destination host and port, timing, and byte counts.
- Correlate that metadata across your connections over time.
- Refuse, delay, throttle, or drop connections, selectively or in general.
- Terminate a connection at a chosen moment, mid-response. The client detects this and
  fails the request rather than returning a partial body — but only for `https://`
  targets, and only because the response framing or the missing `close_notify` gives it
  away. Over `http://` a truncated response is indistinguishable from a complete one.
- Serve a malicious client bundle, **if** they are also the origin serving your JavaScript.
  This is the one path to full compromise, and it is why the client's provenance is a
  separate trust decision from the proxy's.

**Cannot:**

- Read any part of an HTTPS request or response: method, path, headers, cookies,
  `Authorization`, body.
- Modify a byte of a session without the AEAD check failing and the session aborting.
- Impersonate the target, without a certificate that chains to a Mozilla root for that
  hostname.
- Recover past traffic from a later key compromise; the key exchange is ephemeral.
- Learn the target's certificate on a TLS 1.3 connection.

The correct posture toward a proxy operator is roughly the one you take toward an ISP:
they see where you go, not what you say.

---

## Protecting the proxy itself

The rest of this document is about Asset B. The single most important sentence in it: **a
proxy that will connect anywhere, for anyone, is a weapon pointed at its own network.**
Every control below exists to narrow that.

---

## SSRF protection

Server-Side Request Forgery is the primary risk in any proxy. A caller supplies the
destination, so without validation they can reach anything the server can reach — cloud
metadata endpoints, internal admin panels, databases on the private network, other
services on loopback.

### The single-resolve dial

The sequence in `ValidateAndResolveTarget`:

1. Parse the target into a host and port. Reject malformed input.
2. If a port allowlist is active and the port is not in it, reject.
3. If the host is an IP literal, use it directly. Otherwise resolve it **once** with
   `LookupNetIP`, collecting all A and AAAA records.
4. Reject if the resolution returned no addresses.
5. Check **every** returned address against the blocklists. If any is blocked, reject the
   whole request.
6. Build a dial address from the first address as an IP literal, and dial that.

Two properties make this sound:

**All addresses are checked, not just the one used.** A hostname resolving to both a public
and a private address is rejected outright. Accepting it because the first record happened
to be public would let an attacker win by racing record order.

**The dial target is an IP literal.** Nothing re-resolves the name between validation and
connection, so a DNS record with a one-second TTL that flips from a public address to
`169.254.169.254` after the check cannot redirect the connection. This is the classic DNS
rebinding time-of-check/time-of-use bug, and dialing the literal is the only reliable fix.

The hostname is not lost by this: the client's own `ClientHello` carries SNI and the
client's own request carries `Host`, both encrypted end to end. The server does not need
the name and never sends it.

### Blocked IPv4 ranges

| Range | RFC | What it is |
| --- | --- | --- |
| `0.0.0.0/8` | 1122 | "This host on this network" |
| `10.0.0.0/8` | 1918 | Private use |
| `100.64.0.0/10` | 6598 | Carrier-grade NAT |
| `127.0.0.0/8` | 1122 | Loopback |
| `169.254.0.0/16` | 3927 | Link-local, including cloud metadata at `169.254.169.254` |
| `172.16.0.0/12` | 1918 | Private use |
| `192.0.0.0/24` | 6890 | IETF protocol assignments |
| `192.0.2.0/24` | 5737 | TEST-NET-1 |
| `192.88.99.0/24` | 7526 | 6to4 relay anycast |
| `192.168.0.0/16` | 1918 | Private use |
| `198.18.0.0/15` | 2544, 6815 | Benchmarking |
| `198.51.100.0/24` | 5737 | TEST-NET-2 |
| `203.0.113.0/24` | 5737 | TEST-NET-3 |
| `224.0.0.0/4` | 5771 | Multicast |
| `240.0.0.0/4` | 1112 | Reserved, class E |
| `255.255.255.255/32` | 919, 8190 | Limited broadcast |

### Blocked IPv6 ranges

| Range | RFC | What it is |
| --- | --- | --- |
| `::/128` | 4291 | Unspecified |
| `::1/128` | 4291 | Loopback |
| `::ffff:0:0/96` | 4291 | IPv4-mapped, which would otherwise smuggle a v4 private address |
| `64:ff9b::/96` | 6052 | NAT64 well-known prefix |
| `64:ff9b:1::/48` | 8215 | Local-use NAT64 |
| `100::/64` | 6666 | Discard-only |
| `2001::/23` | 2928 | IETF protocol assignments, including Teredo |
| `2001:db8::/32` | 3849 | Documentation |
| `2002::/16` | 3056 | 6to4 transition |
| `fc00::/7` | 4193 | Unique local addresses |
| `fe80::/10` | 4291 | Link-local unicast |
| `ff00::/8` | 4291 | Multicast |

Addresses are unmapped before checking, so `::ffff:127.0.0.1` is evaluated as `127.0.0.1`
and blocked. Go's own `IsLoopback`, `IsLinkLocalUnicast`, `IsMulticast`, and
`IsUnspecified` predicates run alongside the prefix tables as a second layer.

### Adding your own ranges

```toml
[security]
blocked_cidrs = [
  "192.30.252.0/22",   # a partner network you do not want reachable
  "2620:112:3000::/44",
]
```

Custom prefixes are checked in addition to the defaults and are validated at startup, so a
malformed CIDR fails the server's launch rather than silently disabling itself.

### Disabling SSRF protection

```toml
[security]
allow_private_ips = true
```

This turns off **all** address filtering, defaults and custom ranges alike. It exists for
local development against a service on `localhost`. On any host reachable by an untrusted
caller it converts the proxy into a full internal-network scanning and access tool. If you
need it, also enable authentication and bind to loopback.

---

## Port policy

```toml
[security]
allowed_ports = [80, 443, 8080, 8443]
allow_all_ports = false
```

The allowlist keeps the proxy pointed at web services. Without it, an authenticated caller
can reach SSH on 22, SMTP on 25, Redis on 6379, PostgreSQL on 5432, or anything else on a
public host — including hosts whose operators would consider that abuse originating from
your IP.

Setting `allow_all_ports = true` empties the allowlist and permits every port. Combined
with `allow_private_ips = true` and no authentication, that is an unrestricted TCP relay.

The port is checked before DNS resolution, so a disallowed port costs no lookup.

---

## Abuse and resource controls

### Rate limiting

A token bucket per client IP, applied to every request that reaches the server, including
health checks.

```toml
[rate_limit]
enabled = true
requests_per_minute = 120.0
burst = 30
cleanup_interval_sec = 300
```

`requests_per_minute` is converted to a per-second refill rate; `burst` is the bucket
capacity and therefore the largest instantaneous spike allowed. A rejected request gets
`429` with a `Retry-After` header computed from the deficit, floored at one second.

Buckets idle for longer than `cleanup_interval_sec` are evicted by a background sweeper,
so the map does not grow without bound under a distributed source of traffic.

The limiter is per IP with no per-token dimension. Behind a reverse proxy, set
`trust_forwarded_headers = true` or every request will appear to come from the proxy's own
address and the limit will apply to all clients collectively. Do not enable that flag if
clients can reach the server directly — see
[authentication.md](authentication.md#client-ip-identification).

### Connection caps

```toml
[server]
max_connections = 1000
max_connections_per_ip = 50
```

Both are enforced twice: once early in request handling to reject cheaply, and again at
registration time inside the connection tracker, which is the authoritative check under
concurrency. Reaching the global cap returns `503`; reaching the per-IP cap returns `429`.
Set either to `0` for unlimited.

The per-IP cap is what stops one caller from consuming the whole global budget. Size it
against the largest number of concurrent tunnels a legitimate page opens — the client uses
one tunnel per in-flight request, so a page issuing ten parallel calls needs ten.

### Frame and buffer limits

```toml
[websocket]
read_limit_bytes = 10485760   # 10 MiB
buffer_size_bytes = 32768     # 32 KiB
```

`read_limit_bytes` caps a single incoming WebSocket message, which is the defence against a
client announcing a multi-gigabyte frame to force an allocation. TLS records top out around
16 KiB, so a conforming client stays far below it.

Relay buffers are fixed-size and drawn from a `sync.Pool`, so steady-state relaying does
not allocate per read. Note that the pool's buffers are the compile-time
`DefaultBufferSize` (32 KiB); a `buffer_size_bytes` set to something else affects the
WebSocket upgrader's own read and write buffers, and buffers of a non-default size are not
returned to the pool.

### Deadlines

Every read in the relay sets a read deadline of `idle_timeout_sec`, refreshed on each
successful read and on ping or pong. Every write sets a fixed 10-second write deadline. A
peer that opens a connection and stalls is closed rather than pinned open, and a slow
reader cannot block a relay goroutine indefinitely.

---

## Graceful shutdown

On `SIGINT` or `SIGTERM`:

1. The tracker is marked as draining, and new requests get `503`.
2. Every tracked connection is closed concurrently. WebSocket connections receive a
   `1001 Going Away` close frame with the reason `Server shutting down`; raw and CONNECT
   connections have their deadlines set to the current instant to unblock any pending
   read or write, then are closed.
3. The server waits for the tracker to drain, bounded by
   `server.shutdown_grace_period_sec` (5 s by default).
4. `http.Server.Shutdown` runs with the same deadline for connections that were never
   hijacked.

The deadline-forcing step matters: a hijacked connection blocked in `Read` does not notice
a `Close` from another goroutine on every platform, and without it the drain would hang
until the grace period expired on every shutdown.

---

## What the server logs

Per connection, at open and close:

```
[WS OPEN] Blind tunnel established to api.example.com (93.184.216.34:443) [Client: 203.0.113.5]
[WS CLOSE] Target: api.example.com (93.184.216.34:443) | Upload: 1284 B | Download: 45210 B | Duration: 412ms
```

Plus rejections, with the reason. That is the complete list of what is recorded: client
IP, target host and resolved address, byte counts, duration, and errors.

There is no payload logging, and there is nowhere in the data path where payload logging
could be added without changing the relay loop. The relay copies from one socket to
another; it never parses.

Operators who want to reduce even this should note that the destination host is
unavoidably present — the server has to resolve and dial it — and that byte counts and
timing are inherent to relaying. Log verbosity is not currently configurable; sending
output to a sink that discards or rotates aggressively is the available lever.

---

## Residual risks

Stated plainly, so nobody is surprised.

1. **Client code provenance is a separate trust decision.** A tampered bundle defeats
   everything. Pin versions, use Subresource Integrity, or vendor the bundle.
2. **Metadata is exposed to the operator.** Destination, timing, size, and your IP.
3. **`http://` targets carry no protection at all.**
4. **No revocation checking** in the TLS client.
5. **Tunnel endpoints answer on every path.** The routing fallthrough means an unknown
   path still reaches a tunnel handler. Restrict paths at a reverse proxy if that matters
   for your deployment.
6. **Query-string tokens land in upstream logs** when TLS is terminated in front of the
   proxy.
7. **Rate limiting is per IP.** IPv6 clients with a large prefix, and any attacker with a
   pool of addresses, can multiply their budget. Consider prefix-based limiting upstream.
8. **No per-token accounting.** A shared instance cannot attribute usage or revoke with an
   audit trail from the token list alone.
9. **`trust_forwarded_headers` is dangerous if misapplied.** Directly reachable server plus
   trusted headers equals no rate limiting. The headers are now honoured only when the
   immediate peer falls inside `server.trusted_proxy_cidrs`, which defaults to loopback
   and the RFC 1918 / RFC 4193 ranges, so misapplying the flag requires the reverse
   proxy's own address range to be reachable by attackers rather than merely being
   enabled.
10. **The `/privacy` binary hash is self-reported, not attested.** The server hashes its
    own executable and returns the result over a channel the same operator controls, and
    the client checks only that the field is a non-empty string — it is never compared
    against a known-good value. A malicious operator returns the hash of an honest build
    and passes. Treat it as a disclosure, like the rest of the `/privacy` block, not as
    an integrity check.
11. **`/privacy` is a hard dependency for every call.** The client refuses to open a
    tunnel until that endpoint answers, so an unreachable or CORS-restricted `/privacy`
    takes the whole client down, and each new proxy URL costs an extra round trip.

---

## Reporting a vulnerability

Do not open a public issue. Report privately through GitHub Security Advisories on the
repository, or to the maintainer listed in `client/package.json`.

Useful reports include a description of the issue, the affected component and version, a
reproduction, and an assessment of impact. Expect an acknowledgement within a few days and
coordination on disclosure timing from there.
