# syfetch

A blind CORS proxy. syfetch lets a browser application talk to HTTPS services that do not
send CORS headers, without granting the proxy operator the ability to read the traffic.
The TLS session is negotiated inside the browser by a Rust TLS stack compiled to
WebAssembly; the proxy moves opaque TLS records between the browser and the target and
never holds a session key.

The project has two halves:

| Component | Path | Language | Role |
| --- | --- | --- | --- |
| Proxy server | [`server/`](server) | Go | Layer 4 byte relay over WebSocket, raw stream, or HTTP CONNECT |
| Client library | [`client/`](client) | TypeScript + Rust/WASM | `fetch()`-compatible API that terminates TLS in the browser |

Reference clients in Go and Python, plus two browser demos, are in [`examples/`](examples).

---

## Table of contents

- [Why this exists](#why-this-exists)
- [How privacy is protected](#how-privacy-is-protected)
- [What the operator can still observe](#what-the-operator-can-still-observe)
- [Comparison with a CORS proxy and a VPN](#comparison-with-a-cors-proxy-and-a-vpn)
- [Quick start](#quick-start)
- [Repository layout](#repository-layout)
- [Documentation](#documentation)
- [Requirements](#requirements)
- [Limitations](#limitations)
- [Contributing](#contributing)
- [Security](#security)
- [License](#license)

---

## Why this exists

Browsers refuse to hand a page the response from a cross-origin request unless the target
server opts in with CORS headers. Many APIs — school portals, student information systems,
municipal services, older enterprise endpoints — never send those headers and never will.
The usual workaround is a CORS proxy: the page sends the request to a server you control,
that server makes the request, and it replies with permissive CORS headers.

That workaround has a cost that is rarely stated plainly. A conventional CORS proxy
terminates TLS. It holds the session keys for the connection to the target, so every
credential, cookie, bearer token, and response body passes through it in plaintext. The
proxy operator is fully trusted, whether or not they want to be.

syfetch removes that trust requirement. The proxy still bypasses CORS, but it is
structurally unable to read what passes through it.

---

## How privacy is protected

The core idea: **move the TLS endpoint from the proxy into the browser tab.**

### The trust boundary

In a conventional proxy there are two independent TLS connections — browser to proxy, and
proxy to target — and the proxy sits between them in plaintext. In syfetch there is one
TLS connection, and its two endpoints are the browser and the target server. The proxy
carries that single connection's bytes.

```
Conventional CORS proxy

  Browser  --TLS #1-->  Proxy  --TLS #2-->  Target
                          |
                    plaintext here:
                    passwords, cookies,
                    tokens, response bodies

syfetch

  Browser  ==================== TLS ====================>  Target
                |                          |
                +---- opaque records ----> Proxy ----+
                      ciphertext only, no key material
```

### What actually happens on the wire

1. The client library opens a WebSocket to the proxy with the destination encoded in the
   query string: `wss://proxy.example/ws?target=api.example.com:443`.
2. The proxy resolves that hostname once, checks every resolved address against an SSRF
   blocklist, and opens a plain TCP socket to the validated IP. It performs no TLS of its
   own on that socket.
3. The WASM TLS engine in the browser produces a `ClientHello` and hands it to the client
   library, which sends it as a binary WebSocket frame. The proxy writes those bytes to
   the TCP socket unmodified. Bytes read back from the socket return as binary frames.
4. The TLS 1.3 (or 1.2) handshake completes between the browser and the target through
   that pipe. The key exchange is ephemeral Diffie-Hellman; the resulting traffic secrets
   exist only inside the WASM linear memory of that browser tab and inside the target
   server.
5. The certificate chain presented by the target is verified in the browser by
   [`rustls`](https://github.com/rustls/rustls) against the Mozilla root program
   ([`webpki-roots`](https://github.com/rustls/webpki-roots)): signature chain to a trusted
   root, validity window, and SAN/hostname match. A failure aborts the connection before
   any request bytes are written.
6. The HTTP request is serialized, encrypted into TLS `application_data` records, and
   sent. The response is decrypted in the browser and surfaced as a standard streaming
   `Response`.

### Why the operator cannot decrypt this

The proxy never participates in the handshake. It sees TLS records — a five-byte header
followed by an AEAD-sealed ciphertext — and has no path to the keys that seal them:

- **No key material.** The client's ephemeral private key is generated inside WASM and
  never leaves it. Under TLS 1.3 everything after `ServerHello` is encrypted, so a passive
  relay does not even observe the server's certificate.
- **No substitution attack.** A proxy that tried to insert its own certificate would have
  to present a chain that validates against the Mozilla roots for the requested hostname.
  It cannot, for the same reason an ISP cannot silently intercept your bank: it does not
  control a trusted CA key. The client rejects the handshake and raises
  `SyfetchCertValidationError`.
- **No undetected tampering.** Every record is authenticated. Flipping, reordering,
  truncating a record, or replaying one fails AEAD verification or the TLS
  sequence-number check, and the session aborts. Cutting the *stream* short is a
  different matter: ending a connection forges nothing, so it is caught by the framing
  rather than by the cipher. A `Content-Length` or chunked body that stops early is
  rejected, and a body delimited only by end-of-stream is accepted only when the peer
  sent `close_notify`. Plain `http://` targets have no such signal and can be silently
  truncated — one more reason not to use them.
- **Nothing to log.** The relay loop copies a byte slice from one socket to the other.
  There is no parser, no header inspection, and no payload logging anywhere in the data
  path. Connection-level metadata (target, byte counts, duration) is logged; content is
  not.

This is the same property that makes an HTTP `CONNECT` proxy safe to use for HTTPS. The
contribution here is packaging it for the browser, where raw TCP is unavailable, by
tunnelling over WebSocket and supplying a TLS stack that runs inside the page.

### The same shape as IP routing

None of this is a new idea. It is the internet's own layering, applied one level up.

An IP router forwards a packet by reading only its header — destination address, length,
TTL — and treats everything after that header as an opaque payload. It does not parse
HTTP, does not hold TLS keys, and does not need to know whether the bytes are video, mail,
or a protocol invented after the router shipped. Forwarding is decoupled from
interpretation, and that decoupling is precisely why a single network can carry protocols
its intermediate nodes have never heard of.

syfetch gives the proxy that same role, one layer higher:

| An IP router | The syfetch proxy |
| --- | --- |
| Reads the IP header: destination, length | Reads the envelope: `?target=`, the WebSocket frame header |
| Payload is opaque and never parsed | The TLS record is opaque and never parsed |
| Forwards toward the next hop | Copies the byte slice to the dialled socket |
| Correctness and confidentiality are the endpoints' job | Correctness and confidentiality are the endpoints' job |
| Adding function to the middle box buys nothing | Adding function to the proxy would only remove the guarantee |

The encapsulation is literal rather than metaphorical. On the wire a request is an HTTP
message inside TLS records, inside WebSocket frames, inside the outer `wss` TLS session,
inside TCP, inside IP — each layer carrying the one above it without understanding it.
syfetch adds one turn to that stack: WebSocket becomes the link layer for a TLS connection
whose endpoints are a browser tab and the target server.

The underlying rule is the end-to-end principle. A function like encryption can only be
implemented completely at the communicating endpoints; placing it in the middle of the
network is at best an optimisation and at worst a guarantee that is not one. A
conventional CORS proxy breaks that rule by making the middle a mandatory endpoint.
syfetch puts the endpoint back where the data is.

Where the analogy stops is worth saying too, because it does not stop in syfetch's favour:

- **The hop is named, chosen, and constant.** An IP packet's route is chosen for it, and no
  single router is guaranteed to see an entire flow. Your proxy sees every connection you
  send it, for its whole duration. That concentrates metadata rather than dispersing it.
- **It is connection-oriented, not best-effort.** A router forwards independent datagrams;
  the proxy holds one TCP socket and one WebSocket per call, and state lives for the
  session.
- **The header it reads is attacker-supplied.** A router's destination field is set by the
  network stack; `?target=` is set by the caller. That is why the server must resolve and
  validate it against SSRF blocklists before dialling — a check a router never has to make.
  See [docs/security-model.md](docs/security-model.md).

---

## What the operator can still observe

A blind relay is not an anonymity network. Being precise about the residual exposure
matters more than the guarantee itself.

| Visible to the proxy operator | Not visible |
| --- | --- |
| Your IP address | Request and response bodies |
| The destination hostname and port, both from `?target=` and from the SNI field of the `ClientHello` | Request method, path, query string, and headers |
| Byte counts in each direction, and packet timing | Cookies, `Authorization` headers, API keys |
| Connection start and end time | HTTP status codes and response headers |
| The `Origin` header of the page that opened the tunnel | The target's certificate (TLS 1.3 encrypts it) |

Further caveats worth stating explicitly:

- **`http://` targets are not encrypted.** The client supports plain HTTP targets, and in
  that mode the proxy sees everything, exactly like any other proxy. Use `https://` for
  any request carrying data you care about.
- **You must trust wherever the client code came from.** The guarantee is about the proxy,
  not about the page. If an attacker controls the JavaScript bundle served to the browser,
  no transport property saves you. Pin a version, use Subresource Integrity for CDN loads,
  or vendor the bundle.
- **Traffic analysis is possible.** Sizes and timings can identify which endpoint you hit
  even when contents are sealed.
- **The operator can deny service.** They can drop, delay, or refuse connections. They
  cannot read or forge them.

The server publishes its own claims in machine-readable form at `GET /privacy`, which is
useful for a client that wants to show the user what it is connecting through. Those are
claims by the operator, not proof — the cryptographic guarantee stands on its own and does
not depend on that endpoint being truthful.

---

## Comparison with a CORS proxy and a VPN

A VPN is included because it is the most common thing syfetch gets mistaken for. The two
share the property that matters most — a relay that carries traffic it cannot read — but
they solve different problems. A VPN changes where your packets enter the network; it
changes nothing about what the browser will let your page read. The same-origin policy is
enforced inside the browser, so an API that sends no CORS headers is just as unreadable
over a VPN as without one.

| | Conventional CORS proxy | VPN or SOCKS tunnel | syfetch |
| --- | --- | --- | --- |
| Bypasses CORS | Yes | No — the browser still enforces the same-origin policy | Yes |
| TLS termination | At the proxy | In the browser, native stack | In the browser (WASM) |
| Operator sees plaintext | Yes, all of it | No | No |
| Certificate verified by | The proxy | The browser, against the OS trust store | The client, against Mozilla roots |
| Effect of a malicious operator | Credential theft, silent response tampering | Denial of service, plus metadata for every connection on the device | Denial of service, and metadata for every call routed through it |
| Effect of a proxy breach | Historical traffic exposed if it was logged | No plaintext existed to expose | No plaintext existed to expose |
| Relay layer | HTTP request forwarding (L7) | IP packet forwarding (L3) | Byte relay (L4) |
| Scope | One request at a time | Every connection on the device | One call, inside one page |
| Setup cost | None in the browser | Client software and OS-level configuration | An npm package or a script tag |
| IP address the target sees | The proxy's | The exit node's | The proxy's |
| HTTP versions to target | Whatever the proxy speaks | Whatever the browser speaks, including HTTP/2 and HTTP/3 | HTTP/1.1 from the bundled client; the relay itself is version-agnostic |
| Works with `http://` targets | Yes, and it is the worst case in this table: plaintext to the operator *and* to every hop past the proxy | Yes, plaintext to every hop past the exit node | Yes, but the guarantee does not apply; exposure matches the CORS proxy column |

Read the VPN column as the reason syfetch is scoped the way it is: same blindness
guarantee, but narrowed to a single `fetch()` call, with no install and no device-wide
metadata trail — and, unlike a VPN, it actually gets the response into the page.

Two rows deserve their footnotes:

**`http://` targets are where the table collapses.** syfetch's guarantee is a property of
the TLS session, so when there is no TLS there is nothing to hold. A plain-HTTP request is
relayed as plaintext and is readable by the operator and by every hop between the proxy and
the target — the same exposure the conventional-proxy column carries. It is worth being
blunt about that column, too: a conventional CORS proxy is *more* exposed on an `http://`
target than on an `https://` one, because the operator was already reading the plaintext
and now every observer on the proxy-to-target hop reads it as well.

**HTTP/1.1 is a client limitation, not a proxy one.** The proxy is a byte relay with no
notion of HTTP at all, so nothing in it precludes HTTP/2 or HTTP/3 — see the row above and
[Limitations](#limitations).

---

## Quick start

### Run the proxy

Requires Go 1.24 or newer.

```bash
cd server
go build -trimpath -ldflags="-s -w" -o dist/syfetch-proxy ./cmd/syfetch-proxy

# Defaults: bind 0.0.0.0:8080, SSRF protection on, ports 80/443/8080/8443, no auth
./dist/syfetch-proxy

# Or with a configuration file
cp syfetch.toml.example syfetch.toml
./dist/syfetch-proxy -config syfetch.toml
```

Confirm it is up:

```bash
curl http://localhost:8080/health
```

Full option reference: [docs/configuration.md](docs/configuration.md).

### Use the client

```bash
npm install syfetch
```

```typescript
import { syfetch } from 'syfetch';

const response = await syfetch('https://api.github.com/zen', {
  proxy: 'ws://localhost:8080/ws',
});

console.log(response.status);       // 200
console.log(response.tlsVersion);   // TLSv1_3
console.log(response.cipherSuite);  // TLS13_AES_128_GCM_SHA256
console.log(await response.text());
```

`response.tlsVersion` and `response.cipherSuite` are reported by the TLS engine running in
your page, so they describe the connection your browser actually negotiated with the
target.

As a script tag, with no build step:

```html
<script src="https://unpkg.com/syfetch/dist/syfetch.browser.js"></script>
<script>
  window.SYFETCH_URL = 'ws://localhost:8080/ws';

  syfetch('https://cloudflare.com/cdn-cgi/trace')
    .then((res) => res.text())
    .then(console.log);
</script>
```

To route existing code through the tunnel without editing call sites, use
`patchGlobalFetch()`. See [docs/client-api.md](docs/client-api.md).

### Talk to the proxy from another language

The tunnel is a plain byte pipe, so any language with a TLS library and a socket can use
it — there is no syfetch-specific framing to implement, and no HTTP version to agree on,
because the relay does not know what protocol it is carrying. Working examples:

```bash
# Go, using crypto/tls over the WebSocket tunnel
go run ./examples/go/syfetch.go -url https://cloudflare.com/cdn-cgi/trace

# Python, using the standard library ssl module over the raw tunnel
python examples/python/syfetch.py https://cloudflare.com/cdn-cgi/trace
```

The wire format is specified in [docs/protocol.md](docs/protocol.md).

---

## Repository layout

```
syfetch/
├── server/                       Go proxy server
│   ├── cmd/syfetch-proxy/        Entry point, flag parsing, signal handling
│   ├── pkg/proxy/
│   │   ├── tunnel.go             Routing, WebSocket/raw/CONNECT relays
│   │   ├── security.go           Target parsing, DNS resolution, SSRF blocklists
│   │   ├── auth.go               Token authentication, CORS origin validation
│   │   ├── rate_limiter.go       Per-IP token bucket, client IP extraction
│   │   ├── tracker.go            Connection accounting and graceful draining
│   │   └── config.go             TOML loading, validation, subsystem construction
│   └── syfetch.toml.example      Annotated configuration template
├── client/                       TypeScript + Rust/WASM client library
│   ├── crates/syfetch-wasm-tls/  rustls engine compiled to wasm32-unknown-unknown
│   ├── src/
│   │   ├── fetch.ts              Public syfetch() entry point and response framing
│   │   ├── tunnel.ts             WebSocket transport to the proxy
│   │   ├── tls.ts                Drives the WASM session over the tunnel
│   │   ├── http.ts               Request serialization, response parsing, chunk buffer
│   │   └── headers.ts request.ts response.ts errors.ts wasm-loader.ts
│   └── test/                     Vitest suites, including a live BadSSL matrix
├── examples/                     Browser demos, Go client, Python client
├── docs/                         Protocol and design documentation
└── .github/workflows/            CI and release automation
```

---

## Documentation

| Document | Contents |
| --- | --- |
| [docs/architecture.md](docs/architecture.md) | Component boundaries, data flow, concurrency model |
| [docs/protocol.md](docs/protocol.md) | Wire protocol: endpoints, framing, status codes, close codes |
| [docs/encryption.md](docs/encryption.md) | TLS engine, trust store, verification, WASM bridge contract |
| [docs/authentication.md](docs/authentication.md) | Token authentication, CORS origins, Private Network Access |
| [docs/security-model.md](docs/security-model.md) | Threat model, SSRF defenses, abuse controls, residual risks |
| [docs/configuration.md](docs/configuration.md) | Complete TOML and CLI reference with precedence rules |
| [docs/client-api.md](docs/client-api.md) | TypeScript API surface, options, errors, streaming |
| [docs/deployment.md](docs/deployment.md) | Production deployment, TLS termination, reverse proxies |
| [docs/testing.md](docs/testing.md) | Test suites and how to run them |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Development setup, conventions, review expectations |

---

## Requirements

| | Version |
| --- | --- |
| Go (server) | 1.24 or newer |
| Node.js (client build and tests) | 20 or newer |
| Rust (client build) | Stable, with the `wasm32-unknown-unknown` target |
| `wasm-pack` | 0.12 or newer |
| Browser | Any with `WebAssembly`, `WebSocket`, and `ReadableStream` support |

The published npm package embeds the compiled WASM module as base64, so consumers of the
library need neither Rust nor `wasm-pack`.

---

## Limitations

Known and intentional gaps in the current implementation:

- **HTTP/1.1 only, in the bundled client.** The TypeScript client advertises `http/1.1`
  via ALPN, and its request encoder and response parser implement HTTP/1.1 only. This is a
  limitation of that client, not of the transport: the proxy relays bytes and has no notion
  of HTTP version, so a caller bringing its own TLS and HTTP stack over the raw or `CONNECT`
  transport can negotiate whatever the target supports.
- **No redirect following.** A 3xx response is returned as-is; the caller decides what to
  do with `Location`.
- **No automatic decompression.** The client does not send `Accept-Encoding` and does not
  decode a compressed body if one arrives.
- **`AbortSignal` is accepted but not honoured.** Use the `timeout` option instead.
- **No connection reuse.** Each call opens a tunnel, sends `Connection: close`, and closes.
- **Duplicate response headers are joined.** `SyHeaders` merges repeated headers with
  `", "`, so `getSetCookie()` returns a single joined entry rather than a list.
- **`formData()` is unimplemented** on `SyResponse`.
- **Cookies are not managed.** There is no cookie jar; set `Cookie` yourself if you need it.

---

## Contributing

Bug reports, protocol clarifications, and pull requests are welcome. Start with
[CONTRIBUTING.md](CONTRIBUTING.md) for the development setup, coding conventions, and what
a reviewable change looks like.

---

## Security

This is a security tool, and mistakes in it have real consequences. Please do not open a
public issue for a vulnerability. Report it privately through GitHub Security Advisories
on the repository, or to the maintainer listed in `client/package.json`.

Anyone running a public instance should read [docs/security-model.md](docs/security-model.md)
and [docs/deployment.md](docs/deployment.md) first. An unauthenticated proxy with a
permissive port policy is an open relay, and the SSRF blocklist is the only thing standing
between it and your internal network.

---

## License

MIT. See [LICENSE](LICENSE).
