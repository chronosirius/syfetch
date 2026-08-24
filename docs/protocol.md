# syfetch Tunnel Protocol

This document specifies the wire protocol between a syfetch client and a syfetch proxy
server. It is complete enough to write an interoperable client in any language.

The protocol has one job: give the caller a bidirectional, uninterpreted byte pipe to a
TCP endpoint of their choosing. Everything above that pipe — TLS, HTTP, or anything else —
is the client's business and is invisible to the server.

- [Design principles](#design-principles)
- [Transport selection](#transport-selection)
- [Specifying the target](#specifying-the-target)
- [Request routing](#request-routing)
- [WebSocket tunnel](#websocket-tunnel)
- [Raw stream tunnel](#raw-stream-tunnel)
- [HTTP CONNECT tunnel](#http-connect-tunnel)
- [Informational endpoints](#informational-endpoints)
- [Status codes](#status-codes)
- [WebSocket close codes](#websocket-close-codes)
- [Timeouts and keepalive](#timeouts-and-keepalive)
- [Implementing a client](#implementing-a-client)
- [Versioning](#versioning)

---

## Design principles

1. **No framing of its own.** Once a tunnel is established, the server adds, removes, and
   rewrites nothing. Bytes written by the client arrive at the target in order; bytes from
   the target arrive at the client in order. WebSocket message boundaries are an artifact
   of transport chunking and carry no meaning.
2. **Setup is out-of-band.** The destination, the auth token, and the CORS negotiation all
   happen in the HTTP request that establishes the tunnel. After that, the channel is
   opaque.
3. **Fail before the upgrade.** The server resolves and validates the target, and dials the
   upstream, *before* completing the WebSocket handshake or hijacking the connection. That
   way failures surface as ordinary HTTP status codes rather than as an immediate close on
   an already-upgraded socket.
4. **Half-open is honoured on socket transports.** The raw and CONNECT relays call
   `CloseWrite()` on the peer when one direction reaches EOF, so a target that waits for
   the client's half-close sees it.

---

## Transport selection

Three transports expose the same tunnel semantics. Pick based on what the caller can do.

| Transport | Endpoint | Use when |
| --- | --- | --- |
| WebSocket | `GET /ws`, `GET /tunnel/ws` | The caller is a browser, or anything without raw TCP |
| Raw stream | `GET /raw`, `GET /tunnel/raw` | The caller has a socket and wants no frame overhead |
| HTTP CONNECT | `CONNECT host:port` | The caller is an existing HTTP proxy client |

Browsers can only use the WebSocket transport. The other two exist for CLI tools,
server-side callers, and standard proxy-aware software.

---

## Specifying the target

The target is a `host:port` pair. The server accepts it from the following sources, in
this order, and uses the first non-empty one:

1. `?target=<host>:<port>` query parameter
2. `?destination=<host>:<port>` query parameter
3. `X-Target-Host: <host>:<port>` request header
4. The request-URI authority, for `CONNECT` requests only

If the port is omitted, it defaults to **443**. IPv6 literals may be bracketed
(`[2606:4700::1111]:443`) or bare (`2606:4700::1111`, which takes the default port).

Percent-encode the value when placing it in a query string. Browsers cannot set arbitrary
request headers on a WebSocket handshake, so the query parameter is the only option there.

Examples:

```
/ws?target=api.example.com:443
/ws?target=api.example.com                     # port defaults to 443
/ws?target=%5B2606%3A4700%3A%3A1111%5D%3A443   # bracketed IPv6, encoded
/raw?target=example.org:80
```

### Server-side validation

Before any tunnel is established the server:

1. Parses the target into a host and a port, rejecting anything malformed.
2. Rejects the port if a port allowlist is configured and the port is not in it.
3. Resolves the host **exactly once**, collecting every A and AAAA record.
4. Rejects the request if **any** resolved address falls inside a blocked range.
5. Dials the first resolved address directly by IP.

Step 5 is what makes step 4 meaningful: because the connection is made to an already
validated IP literal rather than by re-resolving the name, a DNS entry that changes
between the check and the dial cannot redirect the connection (a DNS rebinding, or
time-of-check/time-of-use, attack). The original hostname is never sent anywhere by the
server — the client's own `ClientHello` carries SNI, and the client's own HTTP request
carries the `Host` header, both end-to-end encrypted.

Blocked ranges and the reasoning behind them are listed in
[security-model.md](security-model.md#ssrf-protection).

---

## Request routing

Every request passes through this sequence in `ProxyServer.ServeHTTP`. An earlier step
that rejects prevents all later ones from running.

| Step | Check | Failure response |
| --- | --- | --- |
| 1 | Server is draining for shutdown | `503 Service Unavailable` |
| 2 | Per-IP rate limit | `429 Too Many Requests` with `Retry-After` |
| 3 | Global connection cap | `503 Service Unavailable` |
| 4 | Per-IP connection cap | `429 Too Many Requests` |
| 5 | CORS origin allowlist | `403 Forbidden` |
| 6 | `OPTIONS` preflight | `204 No Content`, request ends here |
| 7 | `/privacy` and `/health` routes | `200 OK` with JSON, request ends here |
| 8 | Token authentication | `401 Unauthorized`, or `407` for `CONNECT` |
| 9 | Dispatch to a tunnel handler | — |

CORS response headers are set at step 5, so they are present on error responses too and a
browser can read the failure rather than seeing an opaque network error.

`/privacy` and `/health` are deliberately resolved before authentication: a client should
be able to discover a proxy's stated policy and liveness without holding a token.

Path dispatch at step 9:

| Condition | Handler |
| --- | --- |
| Method is `CONNECT` | CONNECT tunnel |
| Path is `/ws` or `/tunnel/ws` | WebSocket tunnel |
| Path is `/raw` or `/tunnel/raw` | Raw stream tunnel |
| Any other path with `Upgrade: websocket` | WebSocket tunnel |
| Any other path | Raw stream tunnel |

The two fallthrough rules mean the tunnel endpoints are effectively mounted at every path.
Deploy behind a reverse proxy that only exposes the paths you intend to serve; see
[deployment.md](deployment.md).

---

## WebSocket tunnel

### Handshake

```
GET /ws?target=api.example.com:443&token=<optional> HTTP/1.1
Host: proxy.example.com
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Key: <base64>
Sec-WebSocket-Version: 13
Origin: https://app.example.com
```

No WebSocket subprotocol is negotiated; do not send `Sec-WebSocket-Protocol`.

The server dials the upstream target before responding to the upgrade. A dial failure is
therefore reported as `502 Bad Gateway` on the HTTP handshake, not as a WebSocket close.

### Data frames

- Client to server: **binary** frames. Text frames are also relayed, encoded as-is, but
  binary is the only sensible choice for TLS records.
- Server to client: **binary** frames only.
- Frame boundaries carry no meaning. The server writes each received payload to the TCP
  socket with a single `Write`, and emits one frame per successful socket `Read`, sized by
  the server's relay buffer (32 KiB by default). A client must treat the sequence of
  frames as a byte stream and reassemble across boundaries.
- Incoming messages larger than `websocket.read_limit_bytes` (10 MiB by default) cause the
  connection to be closed. TLS records are capped at about 16 KiB, so a conforming client
  never approaches this.

### Control frames

- The server answers **ping** with **pong** and refreshes the idle deadline.
- The server refreshes the idle deadline on receiving a **pong**.
- The server does not originate pings. A client that wants to hold an idle tunnel open
  longer than `server.idle_timeout_sec` must ping periodically.

### Close

| Event | Close code | Reason |
| --- | --- | --- |
| Target closed the TCP connection cleanly | `1000` Normal Closure | `upstream closed` |
| Server is shutting down | `1001` Going Away | `Server shutting down` |
| Connection cap reached at registration time | `1013` Try Again Later | The limit error text |

When the client closes the WebSocket, the server closes the upstream TCP connection, and
vice versa. There is no half-close on this transport: WebSocket has no half-close, so a
client that needs to signal end-of-stream to the target should use the raw or CONNECT
transport instead.

---

## Raw stream tunnel

An HTTP request that the server answers by hijacking the underlying TCP connection and
relaying it verbatim. Lower overhead than WebSocket, but usable only where the caller
controls the socket.

### Request

```
GET /raw?target=example.com:443 HTTP/1.1
Host: proxy.example.com
Connection: Upgrade
Upgrade: raw
```

The `Upgrade` header is not required and is not inspected; any request that routes to the
raw handler is hijacked.

### Response

```
HTTP/1.1 200 Connection Established\r\n\r\n
```

Every byte after that CRLF CRLF is tunnel payload in both directions. Validation and dial
failures are returned as ordinary HTTP responses before the hijack, so a client should
read and check the status line before writing payload.

If the connection tracker rejects the registration after the hijack has already happened,
the server writes `HTTP/1.1 503 Service Unavailable\r\n\r\n` and closes.

### Half-close

When one direction reaches EOF, the relay calls `CloseWrite()` on the other socket if it
supports half-close, then continues relaying the remaining direction until it also ends.

---

## HTTP CONNECT tunnel

The standard proxy method, for software that already speaks it.

### Request

```
CONNECT example.com:443 HTTP/1.1
Host: example.com:443
Proxy-Authorization: Bearer <optional-token>
```

The target comes from the request-URI authority. `?target=` and `X-Target-Host` are still
honoured and take precedence if present.

### Response

```
HTTP/1.1 200 Connection Established\r\n\r\n
```

Authentication failures on `CONNECT` return `407 Proxy Authentication Required` with a
`Proxy-Authenticate: Bearer realm="syfetch"` header, rather than the `401` used on the
other transports.

Half-close behaves as in the raw transport.

---

## Informational endpoints

### `GET /health`

Also served for `GET /` when the request is not a WebSocket upgrade. No authentication.

```json
{
  "status": "ok",
  "name": "syfetch-blind-cors-proxy",
  "privacy": "zero-knowledge-e2ee"
}
```

### `GET /privacy`

No authentication. Returns the operator's declared privacy posture, which a client can
display to the user before opening a tunnel.

```json
{
  "status": "ok",
  "name": "syfetch",
  "version": "1.0.0",
  "privacy": {
    "type": "blind-proxy",
    "description": "syfetch operates as a blind Layer 4 byte relay...",
    "zeroKnowledge": true,
    "logsRequests": false,
    "tlsTermination": "client",
    "requiresConsentCheckmark": true,
    "consentCheckmarkText": "I understand that traffic through this blind proxy is..."
  }
}
```

Every field is operator-declared configuration, not an attested property. Treat it as a
disclosure, in the way you would treat a privacy policy — informative, and not a substitute
for the guarantee that end-to-end TLS provides on its own.

---

## Status codes

| Code | Meaning | Typical cause |
| --- | --- | --- |
| `200` | Tunnel established | Raw and CONNECT transports |
| `101` | Switching Protocols | WebSocket transport |
| `204` | No Content | `OPTIONS` preflight |
| `400` | Bad Request | Missing, malformed, or policy-rejected target; blocked IP; blocked port |
| `401` | Unauthorized | Missing or invalid token on a non-CONNECT tunnel |
| `403` | Forbidden | `Origin` not in the CORS allowlist |
| `407` | Proxy Authentication Required | Missing or invalid token on `CONNECT` |
| `429` | Too Many Requests | Rate limit, or per-IP connection cap |
| `500` | Internal Server Error | Connection hijacking unsupported by the HTTP server |
| `502` | Bad Gateway | Upstream TCP dial failed |
| `503` | Service Unavailable | Shutting down, or global connection cap reached |

The response body carries a human-readable explanation. SSRF and port rejections are
reported as `400` with a message naming the offending address or port, which is
deliberately explicit: an operator debugging a blocked target needs to know why, and the
information is not sensitive to the caller who supplied the target in the first place.

---

## WebSocket close codes

| Code | Name | Emitted when |
| --- | --- | --- |
| `1000` | Normal Closure | Upstream sent EOF |
| `1001` | Going Away | Server received `SIGINT` or `SIGTERM` and is draining |
| `1013` | Try Again Later | Connection cap hit during registration |

A close with no code, or an abrupt TCP reset, means an upstream error or an idle timeout.
The reference client surfaces any non-`1000` close as `ProxyConnectionError`.

---

## Timeouts and keepalive

| Setting | Default | Applies to |
| --- | --- | --- |
| `server.dial_timeout_sec` | 10 s | Establishing the upstream TCP connection |
| `server.idle_timeout_sec` | 60 s | Read deadline on both sides of the relay, refreshed on every read and on ping or pong |
| Write deadline | 10 s, fixed | Each individual write in the relay |
| `websocket.read_limit_bytes` | 10 MiB | Maximum size of a single incoming WebSocket message |

Exceeding a read deadline closes the tunnel. The write deadline is not configurable.

On the client side, `BlindSocketTunnel` applies its own connect timeout (15 s by default,
set via the `timeout` option) and a 30 s read timeout per chunk.

---

## Implementing a client

A minimal client needs to do four things.

**1. Open the tunnel.** Connect to `<proxy>/ws?target=<host>:<port>`, adding
`&token=<token>` if the proxy requires authentication. Set the WebSocket binary type to
array buffer so payloads arrive as bytes rather than blobs.

**2. Drive a TLS state machine over it.** Any TLS library that can be fed from and drained
into memory buffers works. What you need from it:

- a way to get bytes it wants to send (the `ClientHello`, then handshake responses, then
  encrypted application data),
- a way to feed it bytes received from the tunnel,
- a signal for when the handshake completes,
- a way to write plaintext in and read plaintext out.

Loop: send whatever the engine has outgoing, read a frame, feed it in, repeat until the
handshake reports complete. `client/src/tls.ts` is a compact reference implementation of
exactly this loop, and `examples/go/syfetch.go` shows the same thing with a `net.Conn`
adapter so Go's `crypto/tls` can drive it directly.

**3. Speak HTTP/1.1.** Serialize a request, write it as plaintext into the TLS engine,
and parse the response. Send `Connection: close` unless you intend to manage reuse
yourself. Handle all three response framings: `Transfer-Encoding: chunked`,
`Content-Length`, and read-until-EOF.

**4. Verify the certificate, without exception.** This is the entire security model. A
client that skips verification, or that trusts a certificate the proxy could obtain, gives
the proxy operator full plaintext access and loses everything the architecture provides.
Verify the chain against a real root store, check the validity window, and check that the
hostname matches a SAN entry.

Language-specific notes:

- **Go.** Wrap the tunnel in a type implementing `net.Conn`, then hand it to
  `tls.Client(conn, &tls.Config{ServerName: host})`. Do not set `InsecureSkipVerify`.
- **Python.** Use the raw transport with a plain socket, then
  `ssl.create_default_context().wrap_socket(sock, server_hostname=host)`. The default
  context verifies chains and hostnames; leave it that way.
- **Browser.** Use this repository's client library. Browsers do not expose a TLS API to
  page scripts, which is precisely why the WASM engine exists.

---

## Versioning

The protocol is not versioned by a header or a subprotocol. It is defined by the endpoint
paths and query parameters above, and existing endpoints will not change meaning within a
major release of the server. New capabilities will arrive as new paths or new optional
query parameters that older clients can ignore.

The `version` field in the `/privacy` response reports the server build, not a protocol
version.
