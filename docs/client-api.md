# Client API Reference

The TypeScript API exported by the `syfetch` package.

- [Installation](#installation)
- [`syfetch()`](#syfetch)
- [Request options](#request-options)
- [`SyResponse`](#syresponse)
- [`SyHeaders`](#syheaders)
- [`SyRequest`](#syrequest)
- [Global configuration](#global-configuration)
- [Patching global fetch](#patching-global-fetch)
- [Errors](#errors)
- [Streaming](#streaming)
- [Lower-level building blocks](#lower-level-building-blocks)
- [WASM initialization](#wasm-initialization)
- [Environments](#environments)
- [Differences from standard fetch](#differences-from-standard-fetch)

---

## Installation

```bash
npm install syfetch
```

```typescript
import { syfetch } from 'syfetch';
```

The package ships ESM (`dist/index.mjs`), CommonJS (`dist/index.cjs`), type declarations,
and a standalone browser bundle (`dist/syfetch.browser.js`) that assigns `window.syfetch`.
The compiled WASM module is embedded in all of them, so there is nothing extra to serve.

Via CDN:

```html
<script src="https://unpkg.com/syfetch/dist/syfetch.browser.js"></script>
```

Pin the version and add Subresource Integrity for anything that matters. The transport
guarantee assumes the bundle running in the page is the one you intended to ship.

---

## `syfetch()`

```typescript
function syfetch(
  input: string | URL | SyRequest | Request,
  init?: SyRequestInit
): Promise<SyResponse>;
```

Behaves like `fetch()` with two differences: it requires a proxy URL, and it returns a
`SyResponse` carrying TLS metadata.

```typescript
const res = await syfetch('https://api.example.com/v1/items', {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ name: 'thing' }),
  proxy: 'wss://proxy.example.com/ws',
  token: process.env.PROXY_TOKEN,
  timeout: 30_000,
});

if (!res.ok) throw new Error(`HTTP ${res.status}`);
const data = await res.json();
```

Only `https:` and `http:` URLs are accepted; anything else raises `TypeError`. `http:`
targets skip TLS entirely and are visible to the proxy in full.

The proxy URL is resolved in this order, and a missing one raises
`SyfetchConfigurationError`:

1. `init.proxy`
2. `setDefaultProxyUrl(...)`
3. `globalThis.SYFETCH_URL`
4. `process.env.SYFETCH_URL`

There is no built-in default proxy and no fallback host. A library that silently routed
your traffic through a server you did not choose would defeat its own purpose.

An `http://` or `https://` proxy URL is rewritten to `ws://` or `wss://` automatically, so
both forms work.

---

## Request options

`SyRequestInit` extends the standard `RequestInit` fields the client uses, plus
syfetch-specific ones.

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `method` | `string` | `'GET'` | HTTP method, uppercased. |
| `headers` | `HeadersInit` | none | Object, array of pairs, or a `Headers`/`SyHeaders`. |
| `body` | `string \| Uint8Array \| ArrayBuffer \| ArrayBufferView` | none | Request body. Other types are stringified. |
| `proxy` | `string` | see above | Proxy URL for this call. |
| `token` | `string` | default token | Proxy authentication token for this call. |
| `timeout` | `number` (ms) | `15000` | Applies to both tunnel connect and TLS handshake. |
| `maxResponseSize` | `number` (bytes) | unlimited | Raises `SyfetchResponseSizeLimitError` past this total. |
| `signal` | `AbortSignal` | none | **Accepted but not honoured.** Use `timeout`. |
| `keepAlive` | `boolean` | none | **Accepted but not honoured.** Every call sends `Connection: close`. |

Headers added automatically unless you supply them: `Host`, `User-Agent: syfetch/1.0.0`,
`Accept: */*`, `Connection: close`, and `Content-Length` when there is a body or the method
is `POST`, `PUT`, or `PATCH`.

`Accept-Encoding` is deliberately not sent, because the client cannot decompress. If you
set it yourself you will receive a compressed body and must decode it.

---

## `SyResponse`

Implements the standard `Response` interface, with additions.

| Property | Type | Description |
| --- | --- | --- |
| `status` | `number` | HTTP status code. |
| `statusText` | `string` | Reason phrase. |
| `ok` | `boolean` | True for 200 through 299. |
| `headers` | `SyHeaders` | Response headers. |
| `url` | `string` | The requested URL. |
| `body` | `ReadableStream<Uint8Array> \| null` | Response body stream. |
| `bodyUsed` | `boolean` | True once consumed or locked. |
| `redirected` | `boolean` | Always `false`; redirects are not followed. |
| `type` | `ResponseType` | Always `'basic'`. |
| `tlsVersion` | `string \| undefined` | e.g. `"TLSv1_3"`. Undefined for `http:`. |
| `cipherSuite` | `string \| undefined` | e.g. `"TLS13_AES_128_GCM_SHA256"`. |
| `alpn` | `string \| undefined` | Negotiated ALPN, normally `"http/1.1"`. |

| Method | Returns | Notes |
| --- | --- | --- |
| `text()` | `Promise<string>` | UTF-8 decoded. |
| `json()` | `Promise<any>` | |
| `bytes()` | `Promise<Uint8Array>` | |
| `arrayBuffer()` | `Promise<ArrayBuffer>` | |
| `blob()` | `Promise<Blob>` | Uses the `content-type` header. |
| `formData()` | — | Throws; not implemented. |
| `clone()` | `SyResponse` | Uses `tee()`; throws if consumed or locked. |

The TLS fields are reported by the engine in your page, so they describe the connection
your browser actually negotiated. Use them to assert on connection quality:

```typescript
const res = await syfetch(url, { proxy: PROXY });
if (res.tlsVersion !== 'TLSv1_3') {
  console.warn('Negotiated', res.tlsVersion, 'rather than TLS 1.3');
}
```

Bodies are consume-once. Call `clone()` before reading if two consumers need it.

---

## `SyHeaders`

A `Headers` implementation that does not depend on the DOM, so it behaves identically in a
browser, in Node, and in a worker. Names are lowercased and trimmed; values are trimmed.

```typescript
import { SyHeaders } from 'syfetch';

const h = new SyHeaders({ 'Content-Type': 'application/json' });
h.append('x-trace', 'abc');
h.get('content-type');  // "application/json"
h.has('X-Trace');       // true
[...h.entries()];       // [["content-type", "application/json"], ["x-trace", "abc"]]
```

Standard methods: `append`, `delete`, `get`, `has`, `set`, `forEach`, `entries`, `keys`,
`values`, `getSetCookie`, and iteration.

Repeated headers are joined with `", "` into a single value. That is correct for most
headers and wrong for `Set-Cookie`, which is not comma-safe, so `getSetCookie()` returns a
single joined entry rather than one entry per cookie. Parse `Set-Cookie` yourself if you
need individual cookies.

---

## `SyRequest`

Normalizes a request before it is sent, and can be passed to `syfetch()` in place of a
URL.

```typescript
import { SyRequest, syfetch } from 'syfetch';

const base = new SyRequest('https://api.example.com/v1/items', {
  headers: { authorization: `Bearer ${apiToken}` },
  proxy: 'wss://proxy.example.com/ws',
});

await syfetch(new SyRequest(base, { method: 'POST', body: '{}' }));
```

Constructing from an existing `SyRequest` copies its URL, headers, body, and syfetch
options, with `init` overriding field by field. `clone()` is shorthand for that. Body
accessors (`text`, `json`, `bytes`, `arrayBuffer`) are consume-once.

---

## Global configuration

```typescript
import { setDefaultProxyUrl, getDefaultProxyUrl, setDefaultToken } from 'syfetch';

setDefaultProxyUrl('wss://proxy.example.com/ws');
setDefaultToken('my-proxy-token');

getDefaultProxyUrl();          // "wss://proxy.example.com/ws"
setDefaultProxyUrl(null);      // clear
```

Module-level state. Per-call `proxy` and `token` options take precedence.

---

## Patching global fetch

```typescript
import { patchGlobalFetch, unpatchGlobalFetch, setDefaultProxyUrl } from 'syfetch';

setDefaultProxyUrl('wss://proxy.example.com/ws');
patchGlobalFetch();

const res = await fetch('https://api.example.com/data');  // routed through the tunnel

unpatchGlobalFetch();
```

This replaces `globalThis.fetch` with `syfetch`. It is the pragmatic way to route an
existing library through the tunnel when you cannot change its call sites.

Be aware of what it costs you, because these can be surprising in an existing codebase:

- **Every** `fetch()` call in the process goes through the proxy, including same-origin
  ones that never needed it.
- Unsupported features silently change behaviour: redirects stop being followed, `signal`
  stops aborting, `credentials` and `mode` are ignored, and compressed responses are not
  decoded.
- `Request` and `Response` become the syfetch implementations, so code doing
  `instanceof Response` against the DOM class will fail.

Prefer explicit `syfetch()` calls where you control the code. Patch only at an application
boundary, and restore promptly.

---

## Errors

```
Error
└── SyfetchError
    ├── SyfetchConfigurationError      no proxy URL
    ├── ProxyConnectionError           transport failure
    ├── HttpProtocolError              malformed HTTP response
    ├── SyfetchResponseSizeLimitError  maxResponseSize exceeded
    └── SyfetchTlsError                TLS failure
        └── SyfetchCertValidationError certificate rejected
```

`TlsHandshakeError` and `CertValidationError` are aliases kept for compatibility.

```typescript
import {
  syfetch,
  SyfetchCertValidationError,
  ProxyConnectionError,
  SyfetchResponseSizeLimitError,
} from 'syfetch';

try {
  const res = await syfetch(url, { proxy: PROXY, maxResponseSize: 5_000_000 });
  console.log(await res.text());
} catch (err) {
  if (err instanceof SyfetchCertValidationError) {
    console.error(`Certificate rejected for ${err.hostname}: ${err.reason}`);
  } else if (err instanceof ProxyConnectionError) {
    console.error('Proxy unreachable or refused the tunnel:', err.message);
  } else if (err instanceof SyfetchResponseSizeLimitError) {
    console.error(`Too large: ${err.bytesRead} bytes, limit ${err.limit}`);
  } else {
    throw err;
  }
}
```

`SyfetchCertValidationError` carries `hostname` and `reason`;
`SyfetchResponseSizeLimitError` carries `bytesRead` and `limit`.

A note on classification: the distinction between `SyfetchCertValidationError` and plain
`SyfetchTlsError` is made by matching substrings in the underlying rustls error text. It is
reliable in practice but not guaranteed across rustls versions. Use the class for control
flow if it helps, and read `err.message` when you need the authoritative reason.

Errors raised while the body is being read surface at the consumption point, not at the
original `await`:

```typescript
const res = await syfetch(url, { proxy: PROXY, maxResponseSize: 1000 });
// resolves fine — headers arrived
await res.text();  // throws SyfetchResponseSizeLimitError here
```

---

## Streaming

`response.body` is a real `ReadableStream`, so a large response never needs to be fully
buffered.

```typescript
const res = await syfetch('https://example.com/large.bin', { proxy: PROXY });
const reader = res.body!.getReader();

let total = 0;
while (true) {
  const { done, value } = await reader.read();
  if (done) break;
  total += value.byteLength;
  process(value);
}
```

Cancelling the stream closes the TLS session and the tunnel:

```typescript
await res.body!.cancel();
```

`maxResponseSize` is enforced as chunks are emitted, so an oversized response is cut off
during streaming rather than after it has all arrived.

---

## Lower-level building blocks

Exported for callers who want to drive the tunnel directly rather than through
`syfetch()` — a non-HTTP protocol over TLS, a custom framing layer, or a test harness.

```typescript
import { BlindSocketTunnel, TlsRunner } from 'syfetch';

const tunnel = new BlindSocketTunnel({
  proxyUrl: 'wss://proxy.example.com/ws',
  targetHost: 'example.com',
  targetPort: 443,
  token: 'optional',
  connectTimeoutMs: 15_000,
  readTimeoutMs: 30_000,
});
await tunnel.connect();

const tls = new TlsRunner(tunnel, { hostname: 'example.com' });
await tls.handshake();

await tls.writePlaintext(new TextEncoder().encode('GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n'));

let chunk: Uint8Array | null;
while ((chunk = await tls.readPlaintextChunk()) !== null) {
  process.stdout.write(new TextDecoder().decode(chunk));
}

tls.close();  // frees the WASM session and closes the tunnel
```

`ChunkBufferReader`, `parseHttpResponseHeaders`, and `serializeHttpRequest` are exported
too, for building an HTTP layer on top. `TlsRunner.close()` is required — it calls `free()`
on the WASM session. `syfetch()` handles that for you; direct callers must not skip it.

---

## WASM initialization

The module is instantiated lazily on the first HTTPS request. To pay that cost up front —
at app startup rather than on a user's first click — initialize explicitly:

```typescript
import { initWasm, initWasmSync, isWasmInitialized } from 'syfetch';

await initWasm();          // async, idempotent
initWasmSync();            // synchronous alternative
isWasmInitialized();       // true
```

`initWasm()` optionally accepts a `WebAssembly.Module` or byte buffer to use instead of the
embedded binary. Only pass one if you are deliberately supplying a build you control.

---

## Environments

**Browsers.** The primary target. Requires `WebAssembly`, `WebSocket`, `ReadableStream`,
and `TextEncoder`/`TextDecoder` — universally available in current browsers.

**Node.js 22 and newer.** Works out of the box; `globalThis.WebSocket` is built in.

**Node.js 20 and 21.** Provide a WebSocket implementation:

```typescript
import WebSocket from 'ws';
globalThis.WebSocket = WebSocket as any;
```

**Deno and Bun.** Work without configuration.

**Web Workers and Service Workers.** Work. The library touches no DOM API.

In Node the tunnel is still useful — for reaching a host only the proxy can route to, or
for exercising the proxy in tests — but the CORS problem it solves does not exist there.

---

## Differences from standard fetch

| Feature | Standard `fetch` | `syfetch` |
| --- | --- | --- |
| CORS enforcement | Enforced | Bypassed via the tunnel |
| Redirects | Followed | Returned as-is |
| `AbortSignal` | Honoured | Accepted, ignored; use `timeout` |
| `credentials` / `mode` / `cache` | Honoured | Ignored |
| Automatic decompression | Yes | No |
| Cookie jar | Browser-managed | None |
| Connection reuse | Yes | No; `Connection: close` |
| HTTP/2 and HTTP/3 | Yes | No; HTTP/1.1 only |
| `Set-Cookie` list | `getSetCookie()` returns entries | Joined into one string |
| `formData()` | Supported | Throws |
| TLS metadata | Not exposed | `tlsVersion`, `cipherSuite`, `alpn` |
| Proxy required | No | Yes |
