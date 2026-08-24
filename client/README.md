# syfetch Client Library (`client/`)

Privacy-preserving drop-in fetch client with WASM-powered TLS 1.3/1.2 encryption and Mozilla root trust validation for blind CORS proxy tunnels.

## Overview

`syfetch` provides a drop-in replacement for the browser `fetch()` API that performs full client-side TLS encryption directly on your device before sending traffic through a blind Layer 4 byte relay proxy. The proxy relay cannot inspect, decrypt, or tamper with headers, cookies, auth tokens, or payload data.

- **Zero Visibility / Zero Knowledge**: The proxy is a blind byte relay; TLS termination occurs strictly inside the client sandbox.
- **Pure-Rust TLS Engine**: Powered by `rustls` 0.23 compiled to WebAssembly (`wasm32-unknown-unknown`) using Mozilla root certificates (`webpki-roots`) and strict X.509 certificate path validation.
- **Streaming & High Performance**: Chunk-buffered zero-copy streaming response parsing (`ReadableStream`) eliminating quadratic buffer allocations.
- **Dual-Target Distribution**: Packaged as ESM/CJS library modules for modern bundlers and standalone browser bundles exposing `window.syfetch`.

---

## Installation

### NPM / Yarn / PNPM
```bash
npm install syfetch
```

### CDN / Standalone Browser Script
```html
<!-- Unpkg CDN -->
<script src="https://unpkg.com/syfetch/dist/syfetch.browser.js"></script>

<!-- jsDelivr CDN -->
<script src="https://cdn.jsdelivr.net/npm/syfetch/dist/syfetch.browser.js"></script>
```

---

## Usage

### 1. Drop-in `syfetch()` API
```typescript
import { syfetch } from 'syfetch';

// Set your proxy URL (or set window.SYFETCH_URL / process.env.SYFETCH_URL)
const response = await syfetch('https://api.github.com/zen', {
  method: 'GET',
  headers: {
    'User-Agent': 'my-syfetch-app',
  },
  proxy: 'ws://localhost:8080/ws',
  token: 'optional-auth-token', // optional proxy authentication
});

console.log('Status:', response.status);
console.log('TLS Version:', response.tlsVersion);
console.log('Cipher Suite:', response.cipherSuite);

const data = await response.text();
console.log('Response body:', data);
```

### 2. Global Fetch Monkey-Patching
```typescript
import { patchGlobalFetch, unpatchGlobalFetch, setDefaultProxyUrl } from 'syfetch';

// Configure default proxy
setDefaultProxyUrl('ws://localhost:8080/ws');

// Patch window.fetch or globalThis.fetch
patchGlobalFetch();

// Standard fetch() now automatically routes securely via syfetch E2EE tunnel
const res = await fetch('https://httpbin.org/get');
console.log(await res.json());

// Restore native fetch when done
unpatchGlobalFetch();
```

### 3. Browser Standalone Bundle
```html
<script src="dist/syfetch.browser.js"></script>
<script>
  window.SYFETCH_URL = "ws://localhost:8080/ws";

  syfetch("https://cloudflare.com/cdn-cgi/trace")
    .then(res => res.text())
    .then(text => console.log(text));
</script>
```

---

## Distribution Artifacts

The package exports dual build targets located in `dist/`:

| Artifact | Target / Format | Description |
| :--- | :--- | :--- |
| `dist/index.mjs` | ESM (`import`) | For modern bundlers (Webpack, Vite, Rollup, Next.js) |
| `dist/index.cjs` | CommonJS (`require`) | For Node.js CommonJS environments |
| `dist/index.d.ts` | TypeScript Definitions | Full TypeScript type definitions and interfaces |
| `dist/syfetch.browser.js` | Browser IIFE | Standalone browser script exposing `window.syfetch` |
| `dist/syfetch.standalone.js` | Browser IIFE (alias) | Standalone browser bundle alias |

---

## Development & Build

```bash
# Compile Rust WASM TLS Engine
npm run build:wasm

# Build ESM, CJS, DTS, and browser bundles via tsup
npm run build:js

# Full build (WASM + JS bundles)
npm run build

# Run TypeScript type check
npm run typecheck

# Run test suite
npm test
```
