# Project: syfetch Repository Restructuring & Security Hardening

## Architecture
- **Server Module (`server/`)**: High-performance Go proxy server operating as a blind Layer 4 byte relay for CORS-bypassing E2EE traffic. Includes zero-TOCTOU single-resolve IP dialing, strict IANA/RFC blocklists, token authentication, origin allowlisting, token-bucket rate limiting, buffer pooling (`sync.Pool`), connection tracking for graceful draining, and structured TOML configuration.
- **Client Module (`client/`)**: TypeScript / Rust WebAssembly client library providing drop-in `syfetch()` API. Powered by a pure-Rust TLS engine (`client/crates/syfetch-wasm-tls`) using `rustls` 0.23, Mozilla root certificates (`webpki-roots`), and `ring` crypto with `JsTimeProvider` for certificate validity validation. Features zero-copy stream processing (`ChunkBufferReader`) eliminating quadratic copying, true `ReadableStream` streaming `SyResponse`, and dual distribution (ESM + browser standalone script).
- **Examples (`examples/`)**: Standalone browser demos, Go CLI client, and Python CLI client.
- **CI/CD (`.github/workflows/`)**: Continuous integration and release automation compiling multi-platform Go binaries (Windows amd64, Linux amd64, Linux arm64) with SHA256 checksums and publishing client package to npm with provenance attestation.

## Feature Inventory
| # | Feature | Description | Milestone | Source |
|---|---------|-------------|-----------|--------|
| 1 | Repo Restructuring | Clean separation of Go server (`server/`), JS/WASM client (`client/`), demos (`examples/`), cleanup root clutter | M1 | R1 |
| 2 | Clean Root & Manifests | Remove stale binaries (`syfetch-proxy.exe~`), duplicate root `syfetch.js`, configure manifests (`go.mod`, `package.json`, `Cargo.toml`) | M1 | R1 |
| 3 | SSRF Zero-TOCTOU Dialing | Single DNS resolution, validate all resolved IPs, dial validated IP directly while preserving client TLS SNI & Host header | M2 | R2 |
| 4 | Expanded IANA Blocklist | Block all reserved ranges: CGNAT (`100.64.0.0/10`), documentation, benchmarking, broadcast, IPv4-mapped IPv6 | M2 | R2 |
| 5 | Origin & Auth Validation | CORS origin allowlists, token auth (Bearer header & `?token=` query param) across `/ws`, `/raw`, and CONNECT | M2 | R2 |
| 6 | Abuse & Resource Controls | Per-client token bucket rate limiting, max active connections, WebSocket frame read limit (`SetReadLimit`) | M2 | R2 |
| 7 | Relay Deadlines & Pooling | Consistent `SetReadDeadline`/`SetWriteDeadline` on all relay paths, `sync.Pool` byte buffer pooling | M2 | R2 |
| 8 | Graceful Shutdown | Track hijacked raw/CONNECT and active WebSocket connections and drain on SIGINT/SIGTERM | M2 | R2 |
| 9 | TOML Configuration | Structured TOML configuration (`syfetch.toml`) with `-config` flag, sane defaults, and example config (`syfetch.toml.example`) | M2 | R2 |
| 10 | Rust WASM TLS Engine | `client/crates/syfetch-wasm-tls` compiled to `wasm32-unknown-unknown` with `rustls` 0.23 and `webpki-roots` | M3 | R3 |
| 11 | Strict X.509 Cert Validation | Full TLS 1.3/1.2 handshake, Mozilla trust store verification, SAN/hostname matching, `JsTimeProvider` validity checks | M3 | R3 |
| 12 | Clean WASM Bridge | In-memory buffer bindings (`feed_incoming`, `take_outgoing`, `write_plaintext`, `read_plaintext`, `handshake_done`) | M3 | R3 |
| 13 | Elimination of Quadratic Copying | Zero-copy `ChunkBufferReader` and streaming `SyResponse` with true `ReadableStream` | M3 | R3 |
| 14 | Removal of Fallback Proxy Domains | Remove hardcoded third-party domain fallbacks; throw descriptive `SyfetchConfigurationError` if proxy URL omitted | M3 | R3 |
| 15 | Dual-Target Distribution | ESM bundle for bundlers and standalone browser script (`window.syfetch`) | M4 | R4 |
| 16 | Multi-Platform Release CI/CD | GitHub Actions workflow for Windows amd64, Linux amd64, Linux arm64 server binaries + SHA256 checksums | M4 | R4 |
| 17 | NPM Publishing with Provenance | Automated WASM build, SemVer verification, and npm publish with `--provenance` | M4 | R4 |
| 18 | Comprehensive Automated Testing | Unit and integration tests for SSRF prevention, TOML parsing, rate limiting, and WASM TLS handshakes | M5 | R5 |
| 19 | Git Repository Publishing | Git commit and push to `origin main` on `https://github.com/chronosirius/syfetch` without touching `gradecompass` | M5 | R5 |

## Milestones
| # | Name | Scope | Dependencies | Status |
|---|------|-------|-------------|--------|
| 1 | M1: Directory Restructuring & Layout | Reorganize into `server/`, `client/`, `examples/`, clean root clutter, update `.gitignore` | None | DONE |
| 2 | M2: Go Server Security & Architecture | SSRF zero-TOCTOU, IANA blocklists, auth/origin, rate limiting, buffer pool, graceful shutdown, TOML | M1 | DONE |
| 3 | M3: Client Rustls WASM TLS Engine | Rust WASM crate, `rustls` + `webpki-roots`, WASM bridge, TypeScript client, zero-copy buffer | M1 | DONE |
| 4 | M4: Dual Distribution & Release CI/CD | Dual build ESM/browser, GitHub Actions release & CI workflows for multi-platform binaries & npm publish | M2, M3 | DONE |
| 5 | M5: E2E Verification & Git Publishing | Full test pass (Go + WASM/JS), adversarial security checks, commit & push to origin main | M4 | PLANNED |

## Interface Contracts

### 1. Server ↔ Client Protocol Contract
- **WebSocket Protocol**: `/ws?target=<host>:<port>&token=<optional_token>` (or `/tunnel/ws`)
  - Server validates origin and optional auth token.
  - Server resolves target once, verifies target IP against IANA blocklist, dials IP:port.
  - Server establishes duplex byte relay between WebSocket frames and upstream TCP connection.
  - Client sends raw TLS `ClientHello` over WebSocket; server blindly forwards without TLS termination.
- **Raw Stream Protocol**: `/raw?target=<host>:<port>&token=<optional_token>` (or `/tunnel/raw`)
  - HTTP hijacked raw TCP byte relay.
- **CONNECT Protocol**: `CONNECT <host>:<port> HTTP/1.1`
  - Standard HTTP proxy CONNECT tunnel.

### 2. Rust WASM ↔ TypeScript Client Bridge Contract
- `TlsClientSession::new(hostname: &str, alpn: Option<String>) -> Result<TlsClientSession, JsValue>`
- `feed_incoming(&mut self, bytes: &[u8]) -> Result<usize, JsValue>`: Ingests raw TLS ciphertext from WebSocket.
- `take_outgoing(&mut self) -> Vec<u8>`: Returns TLS ciphertext to be sent to WebSocket.
- `write_plaintext(&mut self, bytes: &[u8]) -> Result<usize, JsValue>`: Encrypts application request data (HTTP request).
- `read_plaintext(&mut self) -> Result<Vec<u8>, JsValue>`: Reads decrypted application response data (HTTP response).
- `handshake_done(&self) -> bool`: Returns true when TLS handshake is complete.
- `is_closed(&self) -> bool`: Returns true when connection is terminated.
- `negotiated_alpn(&self) -> Option<String>`
- `protocol_version(&self) -> Option<String>`
- `cipher_suite(&self) -> Option<String>`

## Code Layout
```
syfetch/
├── .agents/
├── .github/
│   └── workflows/
│       ├── ci.yml
│       └── release.yml
├── .gitignore
├── PROJECT.md
├── README.md
├── server/
│   ├── cmd/
│   │   └── syfetch-proxy/
│   │       └── main.go
│   ├── pkg/
│   │   └── proxy/
│   │       ├── config.go
│   │       ├── rate_limiter.go
│   │       ├── security.go
│   │       ├── tunnel.go
│   │       └── tunnel_test.go
│   ├── syfetch.toml.example
│   ├── go.mod
│   ├── go.sum
│   └── README.md
├── client/
│   ├── crates/
│   │   └── syfetch-wasm-tls/
│   │       ├── Cargo.toml
│   │       └── src/
│   │           ├── lib.rs
│   │           └── time.rs
│   ├── src/
│   │   ├── index.ts
│   │   ├── fetch.ts
│   │   ├── tunnel.ts
│   │   ├── tls.ts
│   │   ├── http.ts
│   │   ├── headers.ts
│   │   ├── response.ts
│   │   ├── request.ts
│   │   ├── errors.ts
│   │   └── wasm-loader.ts
│   ├── test/
│   │   ├── fetch.test.ts
│   │   └── cert_validation.test.ts
│   ├── package.json
│   ├── tsconfig.json
│   ├── tsup.config.ts
│   └── README.md
└── examples/
    ├── browser/
    │   ├── index.html
    │   └── browser_demo.html
    ├── go/
    │   └── syfetch.go
    └── python/
        └── syfetch.py
```
