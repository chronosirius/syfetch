# Encryption and the TLS Engine

This document describes how syfetch establishes and secures the end-to-end TLS session,
what is verified and by whom, and the interface between the WebAssembly TLS engine and the
TypeScript client.

- [Where TLS lives](#where-tls-lives)
- [The engine](#the-engine)
- [Protocol versions and cipher suites](#protocol-versions-and-cipher-suites)
- [Certificate verification](#certificate-verification)
- [The trust store](#the-trust-store)
- [Handshake walkthrough](#handshake-walkthrough)
- [The WASM bridge](#the-wasm-bridge)
- [Key material lifetime](#key-material-lifetime)
- [Known gaps](#known-gaps)
- [Verification and testing](#verification-and-testing)

---

## Where TLS lives

There is exactly one TLS session per `syfetch()` call, and it runs between the browser and
the target server. The proxy is not a TLS peer, does not hold keys, and cannot produce or
verify records.

```
+-------------------------- browser tab ---------------------------+
|                                                                  |
|   application code                                               |
|        |  plaintext HTTP/1.1                                     |
|   syfetch client (TypeScript)                                    |
|        |  plaintext in / plaintext out                           |
|   syfetch-wasm-tls (Rust, wasm32-unknown-unknown)  <-- TLS ends  |
|        |  TLS records                                       here |
|   WebSocket                                                      |
+--------|---------------------------------------------------------+
         |  TLS records inside binary frames
      +--v--------+
      |   proxy   |   relays bytes, holds no keys
      +--|--------+
         |  TLS records over TCP
+--------v---------------------------------------------------------+
|   target server                                    <-- TLS ends  |
+------------------------------------------------------------------+
```

The proxy's transport to the browser may itself be TLS-wrapped (`wss://`, terminated at
the proxy or a load balancer in front of it). That is a second, independent layer that
protects the tunnel from network observers between the browser and the proxy. It does not
give the proxy access to the inner session. Running the proxy behind `wss://` is
recommended and is covered in [deployment.md](deployment.md).

---

## The engine

`client/crates/syfetch-wasm-tls` is a small Rust crate compiled to
`wasm32-unknown-unknown` and loaded through `wasm-bindgen`.

| Dependency | Version | Role |
| --- | --- | --- |
| [`rustls`](https://github.com/rustls/rustls) | 0.23 | TLS state machine, record layer, handshake |
| [`rustls-rustcrypto`](https://github.com/RustCrypto) | 0.0.2-alpha | Cryptographic provider (AEAD, hashes, signatures, key exchange) |
| [`webpki-roots`](https://github.com/rustls/webpki-roots) | 0.26 | Mozilla root CA trust store, compiled in |
| [`rustls-pki-types`](https://github.com/rustls/pki-types) | 1.11 | Certificate and time types |
| [`getrandom`](https://docs.rs/getrandom) | 0.2, `js` feature | CSPRNG, backed by `crypto.getRandomValues` |

The `js` feature on `getrandom` is what routes randomness to the Web Crypto API. Without
it there is no entropy source on this target, and key generation would fail rather than
silently weaken — a good failure mode, but one to be aware of if you change the feature
set.

The crate is built by `npm run build:wasm`, which runs `wasm-pack` and then inlines the
resulting `.wasm` binary into `src/wasm-binary.ts` as base64. Embedding rather than
fetching means the module cannot be swapped at load time by a network attacker or a
misconfigured CDN path, and it works under a strict Content Security Policy that forbids
additional network fetches.

> Note on the provider: `rustls-rustcrypto` is a pre-1.0 crate. It is used here because it
> builds cleanly for `wasm32-unknown-unknown`, which the default `aws-lc-rs` provider does
> not. Track its release status if you are deploying this in a high-assurance setting.

---

## Protocol versions and cipher suites

The client offers **TLS 1.3 and TLS 1.2**, in that order of preference. TLS 1.0 and 1.1
are not compiled in and cannot be negotiated at any configuration setting.

Suites available are those the `rustls-rustcrypto` provider supplies for those versions.
In practice a modern target negotiates TLS 1.3 with an AEAD suite such as
`TLS13_AES_128_GCM_SHA256` or `TLS13_CHACHA20_POLY1305_SHA256`. Every negotiable suite
provides forward secrecy through ephemeral key exchange; static-RSA key transport is not
offered.

After the handshake the negotiated parameters are readable from the response:

```typescript
const res = await syfetch('https://example.com', { proxy: PROXY });
res.tlsVersion;   // "TLSv1_3"
res.cipherSuite;  // "TLS13_AES_128_GCM_SHA256"
res.alpn;         // "http/1.1"
```

These values come from the engine in your page, not from the proxy, so they cannot be
misreported by the operator.

ALPN advertises `http/1.1` by default. A different protocol can be requested through the
`TlsRunner` options, but the client's HTTP layer only implements HTTP/1.1, so changing it
is only useful if you drive the tunnel yourself.

---

## Certificate verification

Verification runs entirely in the browser using
`rustls::client::WebPkiServerVerifier`. For every connection the client checks:

1. **Chain construction and signature validity.** Each certificate must be signed by the
   next, terminating at a certificate in the compiled-in Mozilla root store. Signature
   algorithms are restricted to those the provider accepts, which excludes MD5 and SHA-1.
2. **Validity window.** `notBefore` and `notAfter` must bracket the current time.
3. **Hostname match.** The requested SNI hostname must match a `subjectAltName` DNS entry.
   The legacy Common Name field is not consulted.
4. **Basic constraints and key usage.** Intermediates must be CA certificates with the
   path length and key usage bits that permit the chain as constructed.
5. **`CertificateVerify` signature.** The server must prove possession of the private key
   for the leaf certificate over the handshake transcript.

There is no configuration switch that disables any of this. There is no
`insecureSkipVerify`, no custom-root option, and no certificate-error callback for the
caller to override. That is deliberate: a client that can be persuaded to accept an
unverified certificate hands the proxy operator full plaintext access, which is the exact
attack the project exists to prevent.

The code path uses `ClientConfig::dangerous().with_custom_certificate_verifier(...)`. That
API name is about the *shape* of the call — it is the hook for supplying any verifier —
not about the verifier being weak. What is supplied is the standard WebPKI verifier built
from the Mozilla root store. No verification is skipped.

A verification failure raises `SyfetchCertValidationError` (a subclass of
`SyfetchTlsError`) with the hostname and the underlying rustls reason:

```typescript
import { SyfetchCertValidationError } from 'syfetch';

try {
  await syfetch('https://expired.badssl.com/', { proxy: PROXY });
} catch (err) {
  if (err instanceof SyfetchCertValidationError) {
    console.error(err.hostname); // "expired.badssl.com"
    console.error(err.reason);   // rustls error text, e.g. "CertExpired"
  }
}
```

Certificate revocation is **not** checked. There is no CRL fetch, no OCSP query, and no
OCSP stapling validation. This matches what most TLS clients do in practice, but it is a
real gap: a certificate revoked after issuance is still accepted until it expires.

---

## The trust store

The root store is `webpki_roots::TLS_SERVER_ROOTS`, a compiled-in copy of the Mozilla CA
program's trust list. Consequences worth understanding:

- **The trust store ships with the package.** Updating trusted roots means updating the
  `webpki-roots` dependency and republishing. Pin dependency updates into your release
  cadence rather than letting the store drift years out of date.
- **The operating system store is ignored.** A corporate MITM root installed on the
  machine is *not* trusted by syfetch. Behind a TLS-inspecting corporate proxy, syfetch
  connections will fail verification rather than being silently intercepted. That is the
  intended behaviour, and it is worth telling your users, because it looks like a bug.
- **Private CAs are not supported.** Reaching an internal service with a private root
  requires forking the crate to add the root. Do not add a "trust this certificate"
  runtime option — see the reasoning above.

---

## Handshake walkthrough

What `TlsRunner.handshake()` does, step by step:

1. `ensureWasmInitialized()` instantiates the WASM module from the embedded base64 blob if
   it has not already been instantiated. This is idempotent and cheap after the first
   call.
2. `new TlsClientSession(hostname, alpn)` builds the rustls `ClientConfig` and connection.
   The constructor immediately drives the state machine far enough to produce the
   `ClientHello`, which lands in the session's outgoing buffer. An invalid SNI hostname
   fails here, before any bytes are sent.
3. `take_outgoing()` drains that buffer; the client sends it as one binary frame.
4. Loop until `handshake_done()`:
   - read a frame from the tunnel;
   - feed it to `feed_incoming()` in a loop, advancing by the number of bytes consumed,
     because one frame may hold several records or a partial record;
   - `take_outgoing()` and send anything the engine produced in response.
5. A closed tunnel mid-loop raises `SyfetchTlsError`. Exceeding
   `handshakeTimeoutMs` (15 s by default) raises `SyfetchTlsError`.
6. On success, `protocol_version()`, `cipher_suite()`, and `negotiated_alpn()` become
   readable.

`feed_incoming` returning `0` means the engine wants more bytes before it can make
progress; the client breaks out of the inner loop and reads another frame. This is the
mechanism that makes the client correct across arbitrary WebSocket fragmentation — a
record split across three frames, or six records in one frame, both work.

Application data follows the same pattern: `write_plaintext()` encrypts and buffers,
`take_outgoing()` produces records to send, `feed_incoming()` plus `read_plaintext()`
decrypts what arrives.

---

## The WASM bridge

The complete surface exported to JavaScript. Any alternative client driving this crate
directly relies on exactly these methods.

| Method | Signature | Behaviour |
| --- | --- | --- |
| constructor | `new TlsClientSession(hostname: string, alpn?: string)` | Builds the session and generates the `ClientHello`. Throws on an invalid SNI hostname or configuration failure. |
| `feed_incoming` | `(bytes: Uint8Array) => number` | Consumes ciphertext from the network. Returns bytes consumed; `0` means more input is needed. Throws on protocol or certificate verification failure. |
| `take_outgoing` | `() => Uint8Array` | Drains and returns pending ciphertext to write to the network. Returns empty when there is nothing to send. |
| `write_plaintext` | `(bytes: Uint8Array) => number` | Encrypts application data into pending records. Returns bytes accepted. |
| `read_plaintext` | `() => Uint8Array` | Returns all decrypted application data available so far, possibly empty. |
| `handshake_done` | `() => boolean` | True once application traffic may flow. |
| `is_closed` | `() => boolean` | True when the session has nothing pending in either direction and is not handshaking. |
| `hostname` | `() => string` | The SNI hostname the session was created for. |
| `negotiated_alpn` | `() => string \| undefined` | Negotiated ALPN protocol, if any. |
| `protocol_version` | `() => string \| undefined` | e.g. `"TLSv1_3"`. |
| `cipher_suite` | `() => string \| undefined` | e.g. `"TLS13_AES_128_GCM_SHA256"`. |
| `free` | `() => void` | Releases the WASM-side allocation. |

Buffers are owned by the session and copied across the boundary on each call. The engine
is synchronous and single-threaded; all asynchrony lives in the TypeScript layer.

`free()` must be called when a session is finished. `TlsRunner.close()` does it, and
`syfetch()` calls `close()` in the response stream's `finally` and `cancel` handlers, so
ordinary use does not leak. Code that drives `TlsClientSession` directly is responsible
for its own cleanup.

---

## Key material lifetime

- The ephemeral private key is generated inside WASM linear memory during construction of
  the session and never crosses the boundary to JavaScript.
- Derived traffic secrets live in the same memory for the life of the session.
- `free()` drops the rustls connection, releasing that memory back to the WASM allocator.
- Nothing is written to `localStorage`, `sessionStorage`, IndexedDB, or cookies. There is
  no session resumption cache, so every call performs a full handshake — slower, but it
  means no key material outlives the call.

The realistic residual exposure is the browser process itself. Another script in the same
page can read decrypted responses through the JavaScript API surface, and a memory
disclosure vulnerability in the browser could reach WASM memory. The architecture protects
against the proxy operator and network observers; it cannot protect against code running
inside the same origin.

---

## Known gaps

Documented honestly, in rough order of practical significance.

1. **No revocation checking.** No CRL, no OCSP, no stapled-response validation.
2. **`JsTimeProvider` is not installed.** `crates/syfetch-wasm-tls/src/time.rs` defines a
   `TimeProvider` backed by `js_sys::Date::now()`, intended to supply wall-clock time for
   certificate validity checks on a target where `std::time` is unavailable. It is not
   currently passed to the `ClientConfig` builder, so the session uses rustls's default
   time source. Anyone auditing or modifying the crypto configuration should confirm what
   the validity window is actually being checked against on their target platform before
   relying on expiry enforcement.
3. **No certificate pinning.** There is no way to pin a leaf or intermediate, which would
   otherwise be a strong additional defence for a client that always talks to one known
   service.
4. **No session resumption.** Every request pays a full handshake. This is a performance
   cost, and a modest privacy benefit, since resumption tickets are linkable across
   connections.
5. **No client certificates.** Configured with `with_no_client_auth()`. A target requiring
   mutual TLS cannot be reached.
6. **Pre-1.0 crypto provider.** See the note under [The engine](#the-engine).

---

## Verification and testing

`client/test/adversarial_challenge.test.ts` and `client/test/cert_validation.test.ts`
exercise verification against live [badssl.com](https://badssl.com) endpoints through a
locally spawned proxy. The matrix covers expired certificates, hostname and SAN mismatch,
self-signed certificates, untrusted roots, incomplete chains, 1024-bit RSA keys, SHA-1
intermediates, and negotiation attempts against TLS 1.0 and 1.1 endpoints. Each case must
fail closed.

Engine-level tests additionally cover byte-at-a-time fragmented input, 64 KiB of random
garbage, empty input, repeated `take_outgoing` calls, writing plaintext before the
handshake completes, malformed SNI hostnames, and multiple concurrent sessions without
cross-talk.

These suites require outbound network access. Running them is described in
[testing.md](testing.md).
