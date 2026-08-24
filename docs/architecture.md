# Architecture

How the pieces fit together, where each responsibility lives, and how data moves through
the system.

- [Component overview](#component-overview)
- [Request lifecycle](#request-lifecycle)
- [Server internals](#server-internals)
- [Client internals](#client-internals)
- [Streaming and buffering](#streaming-and-buffering)
- [Concurrency model](#concurrency-model)
- [Error propagation](#error-propagation)
- [Design decisions](#design-decisions)

---

## Component overview

```
+-------------------------------------------------------------+
|  browser page                                               |
|                                                             |
|  application code                                           |
|      |                                                      |
|      v                                                      |
|  fetch.ts        request serialization, response framing     |
|      |                                                      |
|      +--> http.ts       HTTP/1.1 encode and decode           |
|      +--> headers.ts    header collection                    |
|      +--> request.ts    request normalization                |
|      +--> response.ts   streaming Response                   |
|      |                                                      |
|      v                                                      |
|  tls.ts          drives the TLS state machine                |
|      |                                                      |
|      v                                                      |
|  wasm-loader.ts  instantiates the embedded module            |
|      |                                                      |
|      v                                                      |
|  syfetch-wasm-tls (Rust)   rustls + webpki-roots             |
|      |                                                      |
|      v                                                      |
|  tunnel.ts       WebSocket transport                         |
+------|------------------------------------------------------+
       |  TLS records in binary frames
+------v------------------------------------------------------+
|  proxy server (Go)                                          |
|                                                             |
|  tunnel.go        routing and the three relay handlers       |
|      +--> auth.go          token check, origin validation    |
|      +--> rate_limiter.go  token bucket, client IP           |
|      +--> tracker.go       connection accounting, draining   |
|      +--> security.go      target parsing, resolve, blocklist|
|      +--> config.go        TOML load, validate, construct    |
+------|------------------------------------------------------+
       |  TCP
+------v------------------------------------------------------+
|  target server                                              |
+-------------------------------------------------------------+
```

The dividing line that defines the project: everything above the proxy box handles
plaintext; the proxy box and everything between it and the target handle ciphertext only.

---

## Request lifecycle

A single `syfetch('https://api.example.com/v1/thing')` call, end to end.

**1. Normalize.** `SyRequest` resolves the input to a URL, uppercases the method,
normalizes headers into `SyHeaders`, and converts the body to `Uint8Array`. The URL scheme
must be `https:` or `http:`.

**2. Resolve the proxy.** In order: the `proxy` option, `setDefaultProxyUrl()`,
`globalThis.SYFETCH_URL`, `process.env.SYFETCH_URL`. If none is set, throw
`SyfetchConfigurationError`. There is no default proxy and no fallback host — a library
that silently routes your traffic through someone else's server would be a
privacy failure in itself.

**3. Open the tunnel.** `BlindSocketTunnel` rewrites an `http(s)://` proxy URL to
`ws(s)://`, appends `?target=host:port` and optionally `&token=`, opens the WebSocket, and
sets `binaryType = 'arraybuffer'`. Failure to connect within the timeout raises
`ProxyConnectionError`.

**4. Handshake.** For `https:` targets, `TlsRunner` instantiates the WASM module if
needed, constructs a `TlsClientSession`, and pumps the handshake as described in
[encryption.md](encryption.md#handshake-walkthrough). For `http:` targets this step is
skipped and plaintext goes straight down the tunnel.

**5. Send.** `serializeHttpRequest` builds the request line and headers, adding `Host`,
`User-Agent`, `Accept`, `Connection: close`, and `Content-Length` where absent, then
appends the body. The result is written to `writePlaintext()`, which encrypts it into
records and sends them.

**6. Read headers.** Chunks are read and appended to a `ChunkBufferReader` until it finds
the `\r\n\r\n` terminator, then that prefix is consumed and parsed into a status line and
headers. A closed connection before the terminator raises `HttpProtocolError`.

**7. Stream the body.** A `ReadableStream` is constructed whose `start` handler decodes
whichever framing the response uses:

| Response indicates | Behaviour |
| --- | --- |
| `Transfer-Encoding: chunked` | Parse each size line, emit the chunk, consume the trailing CRLF, stop at size 0 |
| `Content-Length: n` | Emit until `n` bytes have been delivered; a short read raises `HttpProtocolError` |
| Neither | Emit until EOF |

Each emitted chunk updates a running total checked against `maxResponseSize`, raising
`SyfetchResponseSizeLimitError` when exceeded. The `finally` and `cancel` handlers close
the TLS session and tunnel, so an abandoned stream does not leak a socket.

**8. Return.** `SyResponse` wraps the stream with the status, headers, URL, and the
negotiated TLS version, cipher suite, and ALPN.

---

## Server internals

### `tunnel.go`

Owns `ProxyServer`, the `http.Handler` for everything. `ServeHTTP` runs the ordered gate
sequence in [protocol.md](protocol.md#request-routing) and dispatches to one of three
handlers.

All three follow the same shape: validate and resolve the target, dial the upstream, take
ownership of the client connection (upgrade or hijack), register with the tracker, relay,
log, unregister. Validating and dialing *before* taking ownership is what lets failures be
reported as HTTP status codes.

`relayDuplex` is the shared byte pump for socket-based transports: two goroutines, one per
direction, each with a pooled buffer and per-operation deadlines, calling `CloseWrite()`
on the peer at EOF where the connection supports half-close. The WebSocket handler has its
own pump because frames are not sockets, and because WebSocket has no half-close.

### `security.go`

Target parsing and the SSRF blocklists. `parseHostPort` handles bracketed IPv6, bare IPv6,
host with port, and bare host with a default of 443. `ValidateAndResolveTarget` performs
the single-resolve validated dial described in
[security-model.md](security-model.md#ssrf-protection).

### `auth.go`

Two independent pieces: `AuthPolicy` for constant-time token checking across four header
and query sources, and `OriginValidator` for CORS allowlist matching and response header
construction.

### `rate_limiter.go`

Per-IP token buckets with lazy refill, a background eviction sweep, and `ExtractClientIP`
for the forwarded-header logic.

### `tracker.go`

The connection registry. Assigns IDs, enforces global and per-IP caps at registration,
holds a per-type close implementation (`wsTrackedConn` sends a close frame,
`rawTrackedConn` forces deadlines then closes), and coordinates draining. When the last
connection unregisters during shutdown, a `sync.Once` closes the drain channel and the
shutdown path returns.

### `config.go`

Defaults, TOML loading, validation, and construction of every subsystem. Validation
rejects impossible values at startup rather than letting them fail at request time —
`auth.enabled` with an empty token list, a malformed CIDR, a non-positive timeout.

### `cmd/syfetch-proxy/main.go`

Flag parsing, the defaults/file/flag precedence merge, subsystem wiring, and signal
handling. It uses `flag.Visit` to distinguish flags that were explicitly passed from those
sitting at their zero value, which is what allows a flag to override a file value without
an unset flag clobbering it.

---

## Client internals

### `tunnel.ts`

`BlindSocketTunnel` adapts an event-driven WebSocket to an async pull interface. Incoming
messages either satisfy a waiting `readNext()` promise or queue in an inbox. Close and
error both drain the waiter list — resolving `null` on a clean close, rejecting with
`ProxyConnectionError` otherwise. Every waiter carries its own timer so a stalled tunnel
surfaces as a timeout rather than hanging.

### `tls.ts`

`TlsRunner` owns the pump loop over the WASM session: send outgoing, read a frame, feed it
in a loop advancing by bytes consumed, send outgoing again. `readPlaintextChunk()` first
drains any plaintext already decrypted in the session, then reads more ciphertext until
plaintext becomes available or the tunnel ends.

Handshake errors are classified here. The rustls error string is matched against
certificate-related substrings to decide between `SyfetchCertValidationError` and the
generic `SyfetchTlsError`. This is string matching against another library's error text —
it works, but it is the most fragile line in the client, and a rustls upgrade that
rewords an error can silently reclassify it. Treat the error *class* as a convenience;
`err.message` always carries the underlying reason.

### `http.ts`

`ChunkBufferReader` plus request serialization and response header parsing. See below.

### `headers.ts`, `request.ts`, `response.ts`

Minimal implementations of `Headers`, `Request`, and `Response` that avoid depending on
the DOM versions, so the library works identically in a browser, in Node, and in a worker.
`SyResponse` implements the `Response` interface including `clone()` via `tee()`.

### `wasm-loader.ts`

Idempotent instantiation from the embedded base64 blob, decoding via `Buffer` in Node and
`atob` in the browser. `ensureWasmInitialized()` caches the in-flight promise so
concurrent first calls do not instantiate twice.

---

## Streaming and buffering

The naive way to accumulate a stream is to concatenate each arriving chunk onto a growing
buffer. That copies the entire accumulated buffer per chunk, which is quadratic in the
number of chunks — noticeable on a large response arriving in many small TLS records.

`ChunkBufferReader` keeps an array of chunk references plus an offset into the head chunk.

- `append` pushes a reference. No copy.
- `findHeaderEnd` and `findLineEnd` scan across chunk boundaries with a small state
  machine. No copy, no concatenation.
- `consumeBytes(n)` allocates exactly `n` bytes, copies from as many chunks as it spans,
  advances the head offset, and drops fully consumed chunks.

So each byte is copied at most once, on its way out. `client/test/stream_perf.test.ts`
covers the boundary-spanning cases and includes a 10,000-fragment case that would be
visibly slow under the naive approach.

On the server side the equivalent concern is allocation rate rather than copy cost. Relay
buffers come from a `sync.Pool`, so a long-lived tunnel moving gigabytes allocates no
per-read buffers.

---

## Concurrency model

**Server.** Go's `net/http` runs one goroutine per request. Each active tunnel adds two
more, one per direction, joined by a `WaitGroup` before the handler returns. So a tunnel
costs three goroutines and two 32 KiB pooled buffers. Shared state is a `ConnectionTracker`
guarded by a mutex with atomics for the shutdown flag and ID counter, and a
`TokenBucketLimiter` with a two-level lock (map lock, then per-bucket lock) so contention
stays proportional to distinct client IPs rather than to request volume.

**Client.** Single-threaded. The WASM engine is synchronous; all concurrency is JavaScript
promise scheduling around it. Each `syfetch()` call owns its own tunnel and session, so
parallel calls are genuinely independent — and each consumes one connection against the
proxy's per-IP cap.

---

## Error propagation

| Layer | Raises | Meaning |
| --- | --- | --- |
| Configuration | `SyfetchConfigurationError` | No proxy URL supplied |
| Transport | `ProxyConnectionError` | Connect timeout, unexpected close, send on a closed tunnel |
| TLS | `SyfetchTlsError` | Handshake failure, decryption error, protocol error |
| TLS | `SyfetchCertValidationError` | Certificate rejected; carries `hostname` and `reason` |
| HTTP | `HttpProtocolError` | Malformed status line, truncated body, bad chunk framing |
| Policy | `SyfetchResponseSizeLimitError` | `maxResponseSize` exceeded; carries `bytesRead` and `limit` |

All extend `SyfetchError`. Errors raised while the body stream is being read surface
through the stream, so they reach the caller at `await response.text()` rather than at the
original `await syfetch(...)`.

Server-side failures reach the client as HTTP status codes during the handshake, or as
WebSocket close codes afterwards. See [protocol.md](protocol.md#status-codes).

---

## Design decisions

**Why WebSocket rather than raw TCP?** Browsers do not expose TCP to page scripts.
WebSocket is the only bidirectional binary transport available, and it survives HTTP
proxies and corporate middleboxes better than the alternatives.

**Why compile a TLS stack to WASM?** The browser's TLS is bound to `fetch()` and
`XMLHttpRequest`, which are exactly the APIs CORS restricts. To carry TLS over a channel
of our own choosing, a TLS implementation must exist in the page. rustls is a mature
memory-safe implementation with a buffer-oriented API that suits an external transport.

**Why embed the WASM as base64?** A separately fetched `.wasm` file can be swapped by a
CDN, blocked by CSP, or fail on a path mismatch. Embedding makes the module tamper-evident
with the bundle and dependency-free at load time. The cost is roughly a third more bundle
size than the raw binary.

**Why three transports?** WebSocket is required for browsers. CONNECT makes the proxy
usable by existing proxy-aware tooling for free. Raw is the lowest-overhead option for a
caller that controls its socket, and it is what the Python example uses because it needs
nothing beyond the standard library.

**Why no connection reuse?** Keeping a tunnel open for reuse means tracking idle sessions,
handling half-broken ones, and holding a proxy connection slot per idle session. The
current design sends `Connection: close` and starts fresh. The cost is a full handshake per
request; the benefit is that no state survives a call.

**Why dial upstream before upgrading?** So a failure is an HTTP status code the client can
read, rather than an immediate close on a socket that has already been upgraded. The cost
is a wasted dial when the upgrade then fails, which is rare.

**Why does routing fall through to a tunnel handler on unknown paths?** It makes the proxy
tolerant of being mounted under an arbitrary path prefix by a reverse proxy. The trade-off
is that the server has no true 404, so a deployment that wants strict paths must enforce
them upstream. See [deployment.md](deployment.md).
