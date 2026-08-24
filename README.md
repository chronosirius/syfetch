# 🛡️ syfetch: Privacy-Preserving Blind CORS Proxy (Zero-Knowledge / E2EE)

A high-performance, privacy-preserving proxy server and client library designed to **bypass browser CORS restrictions** while **strictly preserving zero-knowledge privacy and end-to-end encryption**.

---

## 🔒 Plain-English Privacy Guarantee (Non-Technical)

### What is syfetch?
Web browsers prevent web apps from directly fetching data from external services unless those services enable "CORS" headers. Many school portals, student information systems, and third-party APIs do not include CORS headers.

**syfetch solves this without ever seeing your data.**

### How is your privacy protected?
Unlike traditional web proxies that read your logins, passwords, and data in plaintext:
- **Zero Visibility**: syfetch operates as a **blind pipe** (a Layer 4 byte relay).
- **Direct Encryption**: Your web browser negotiates encryption (TLS 1.3 / 1.2) **directly** with the destination server through the tunnel using a pure-Rust TLS engine compiled to WebAssembly (`wasm32-unknown-unknown`).
- **No Password Exposure**: The proxy only carries encrypted binary packets (ciphertext). The proxy operator, server host, and network observers **cannot view your password, token, student records, or API contents**.
- **No Data Logging**: syfetch never inspects, parses, or logs payload contents.

---

## ⚖️ Threat Model: Traditional CORS Proxies vs. syfetch

| Security & Privacy Feature | Standard CORS Proxy (e.g. `cors-anywhere`) | **syfetch Blind CORS Proxy** |
| :--- | :--- | :--- |
| **TLS / HTTPS Termination** | Decrypted at the proxy server | **Encrypted directly on your device via WASM TLS** |
| **Proxy Visibility** | Plaintext passwords, tokens, cookies, & data | **Zero visibility** (opaque binary ciphertext only) |
| **Man-in-the-Middle (MITM) Risk** | **High** (Proxy operator can read or modify data) | **Cryptographically impossible** |
| **Certificate Verification** | Done by proxy (client must trust proxy) | **Done directly by client** with Mozilla root store (`webpki-roots`) |
| **CORS Bypassing** | Yes | **Yes** (Permissive CORS headers on tunnel endpoints) |

---

## 🏛️ Repository Architecture

The repository is cleanly structured into modular directories:

```
syfetch/
├── .github/
│   └── workflows/
│       ├── ci.yml                          # Continuous Integration (Server tests + cross-compilation, Client WASM + tests)
│       └── release.yml                     # Multi-Platform Go Releases (Win/Linux/ARM64) & NPM Provenance Publishing
├── server/                                 # Go Blind Layer 4 Relay Proxy Backend
│   ├── cmd/syfetch-proxy/main.go           # Server entrypoint with TOML & CLI flag support
│   ├── pkg/proxy/                          # Core proxy package (SSRF zero-TOCTOU, auth, rate limiting, sync.Pool)
│   ├── syfetch.toml.example                # Documented configuration template
│   ├── go.mod / go.sum
│   └── README.md
├── client/                                 # TypeScript / Rust WebAssembly Client Package
│   ├── crates/syfetch-wasm-tls/            # Rustls 0.23 WASM TLS engine with Mozilla root certificates
│   ├── src/                                # Modular TypeScript fetch engine & stream reader
│   ├── test/                               # Adversarial & certificate validation test suites
│   ├── dist/                               # Dual-target distribution bundles (ESM, CJS, DTS, Browser IIFE)
│   ├── package.json / tsup.config.ts
│   └── README.md
└── examples/                               # Standalone Demos and Multi-Language Clients
    ├── browser/
    │   ├── index.html                      # Interactive drop-in fetch tester UI
    │   └── browser_demo.html               # Visual E2EE architecture demo UI
    ├── go/syfetch.go                       # Standalone Go CLI client
    └── python/syfetch.py                   # Standalone Python CLI client
```

---

## 🚀 Server Quickstart & Configuration

### 1. Build and Run
```bash
# Navigate to server directory
cd server

# Build the proxy server binary
go build -trimpath -ldflags="-s -w" -o dist/syfetch-proxy ./cmd/syfetch-proxy

# Run with structured TOML configuration
./dist/syfetch-proxy -config syfetch.toml.example

# Or run with CLI flags
./dist/syfetch-proxy -port 8080 -host 0.0.0.0
```

### 2. Structured TOML Configuration (`syfetch.toml`)
```toml
[server]
host = "0.0.0.0"
port = 8080
dial_timeout_seconds = 10
idle_timeout_seconds = 60
shutdown_timeout_seconds = 15
allow_private_network = true
max_connections = 1000
max_connections_per_ip = 50

[security]
allow_private_ips = false
allow_all_ports = true
allowed_ports = [80, 443, 8443, 8080]

[auth]
enabled = false
allowed_tokens = ["secret-token-1"]

[rate_limit]
enabled = true
requests_per_minute = 120.0
burst = 30
```

---

## 💻 Client Integration & Usage

### 1. Install via NPM
```bash
npm install syfetch
```

### 2. Drop-in `syfetch()` Usage
```typescript
import { syfetch } from 'syfetch';

const response = await syfetch('https://api.github.com/zen', {
  method: 'GET',
  headers: { 'User-Agent': 'my-app' },
  proxy: 'ws://localhost:8080/ws',
});

console.log('Status:', response.status);
console.log('Decrypted TLS Version:', response.tlsVersion);
const text = await response.text();
console.log('Body:', text);
```

### 3. Standalone Browser Distribution
```html
<!-- Load compiled browser bundle -->
<script src="https://unpkg.com/syfetch/dist/syfetch.browser.js"></script>
<script>
  window.SYFETCH_URL = "ws://localhost:8080/ws";

  syfetch("https://cloudflare.com/cdn-cgi/trace")
    .then(res => res.text())
    .then(data => console.log(data));
</script>
```

---

## 🔄 Multi-Platform CI/CD & Release Automation

`syfetch` includes automated GitHub Actions workflows:

- **CI (`.github/workflows/ci.yml`)**:
  - Validates Go 1.24/1.26 server tests (`go test -v -race ./...`) and cross-compilation.
  - Builds Rust WASM TLS crate, compiles dual client bundles, runs TypeScript typecheck, and executes vitest test matrix.
- **Release (`.github/workflows/release.yml`)**:
  - Automatically cross-compiles Go server binaries:
    - `syfetch-proxy-windows-amd64.exe`
    - `syfetch-proxy-linux-amd64`
    - `syfetch-proxy-linux-arm64`
  - Generates `checksums.sha256` SHA-256 digest manifest.
  - Uploads compiled binaries and checksums to GitHub Release assets.
  - Verifies SemVer tag match and publishes `syfetch` package to npm with cryptographic provenance attestation (`--provenance`).

---

## 🧪 Testing

### Server Test Suite
```bash
cd server
go test -v -race ./...
```

### Client Test Suite
```bash
cd client
npm run typecheck
npm test
```

---

## 📄 License

MIT License. Copyright (c) 2026 chronosirius.
