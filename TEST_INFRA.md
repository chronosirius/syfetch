# E2E Test Infra: syfetch

## Test Philosophy
- Opaque-box, requirement-driven. No dependency on implementation design.
- Methodology: Category-Partition + Boundary Value Analysis + Pairwise Combinatorial + Real-World Workload Testing.

## Feature Inventory
| # | Feature | Source (requirement) | Tier 1 | Tier 2 | Tier 3 |
|---|---------|---------------------|:------:|:------:|:------:|
| 1 | Directory Layout & Manifests | ORIGINAL_REQUEST §R1 | 5 | 5 | ✓ |
| 2 | SSRF & DNS Rebinding Defense | ORIGINAL_REQUEST §R2 | 5 | 5 | ✓ |
| 3 | Expanded IP Blocklists | ORIGINAL_REQUEST §R2 | 5 | 5 | ✓ |
| 4 | Auth & CORS Origin Policy | ORIGINAL_REQUEST §R2 | 5 | 5 | ✓ |
| 5 | Abuse & Resource Controls | ORIGINAL_REQUEST §R2 | 5 | 5 | ✓ |
| 6 | Relay Pooling & Deadlines | ORIGINAL_REQUEST §R2 | 5 | 5 | ✓ |
| 7 | Graceful Shutdown | ORIGINAL_REQUEST §R2 | 5 | 5 | ✓ |
| 8 | TOML Config Parsing | ORIGINAL_REQUEST §R2 | 5 | 5 | ✓ |
| 9 | Rust WASM TLS Engine | ORIGINAL_REQUEST §R3 | 5 | 5 | ✓ |
| 10 | X.509 Cert & SAN Validation | ORIGINAL_REQUEST §R3 | 5 | 5 | ✓ |
| 11 | Fallback Domain Removal | ORIGINAL_REQUEST §R3 | 5 | 5 | ✓ |
| 12 | Zero-Copy Streaming Buffer | ORIGINAL_REQUEST §R3 | 5 | 5 | ✓ |
| 13 | Dual Distribution Packaging | ORIGINAL_REQUEST §R4 | 5 | 5 | ✓ |
| 14 | Multi-Platform CI/CD | ORIGINAL_REQUEST §R4 | 5 | 5 | ✓ |
| 15 | NPM Provenance Release | ORIGINAL_REQUEST §R4 | 5 | 5 | ✓ |
| 16 | Git Remote Publishing | ORIGINAL_REQUEST §R5 | 5 | 5 | ✓ |

## Test Architecture
- Server test suite: Go standard `testing` framework inside `server/` running `go test -v -race ./...`.
- Client test suite: Node.js test runner / Vitest running in `client/` testing WASM TLS handshakes, BadSSL validation, and zero-copy streams.
- E2E Integration runner: Live Go proxy server spawned on dynamic port with client `syfetch()` making authenticated HTTPS requests and bad target attempts.

## Real-World Application Scenarios (Tier 4)
| # | Scenario | Features Exercised | Complexity |
|---|----------|--------------------|------------|
| 1 | High-concurrency authenticated E2EE fetch through WebSocket proxy | SSRF, Auth, Rate Limiter, WASM TLS, Stream Buffer | High |
| 2 | Live BadSSL suite verification (expired, wrong.host, self-signed, untrusted) | Rustls WebPKI validation, X.509 verification, Error typing | High |
| 3 | DNS rebinding / SSRF attempt against IMDS & CGNAT targets | Single resolve dialer, IANA blocklist, logging | Medium |
| 4 | Multi-megabyte binary payload transfer without memory explosion | Zero-copy `ChunkBufferReader`, sync.Pool, stream response | High |
| 5 | Server graceful shutdown while active WebSocket tunnels are streaming | Connection tracking, drain grace period, close frames | High |

## Coverage Thresholds
- Tier 1: ≥5 per feature (Total ≥80)
- Tier 2: ≥5 per feature (Total ≥80)
- Tier 3: Pairwise coverage of major feature interactions
- Tier 4: ≥5 realistic application scenarios
