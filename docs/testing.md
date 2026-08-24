# Testing

What the test suites cover and how to run them.

- [Running everything](#running-everything)
- [Server tests](#server-tests)
- [Client tests](#client-tests)
- [Tests that require network access](#tests-that-require-network-access)
- [Load and stress scripts](#load-and-stress-scripts)
- [Continuous integration](#continuous-integration)
- [Writing new tests](#writing-new-tests)

---

## Running everything

```bash
# Server
cd server
go test -race ./...

# Client
cd client
npm install
npm run build          # compiles the WASM engine, then the bundles
npm run typecheck
npm test
```

The client build is not optional before testing. The suites import from `src/wasm-pkg`,
which `npm run build:wasm` generates via `wasm-pack`; without it the imports fail to
resolve.

Always run the server suite with `-race`. A byte relay is concurrency-heavy by nature, and
several past bugs in this code were data races that only the detector caught.

---

## Server tests

All under `server/pkg/proxy`.

| File | Covers |
| --- | --- |
| `security_test.go` | Target parsing, blocklist matrix, port policy, single-resolve dialing |
| `security_adversarial_test.go` | SSRF evasion attempts: rebinding, encoding tricks, IPv4-mapped IPv6, redirect-style targets |
| `auth_test.go` | Token extraction from all four sources, constant-time comparison, enable and disable paths |
| `cors_test.go` | Origin pattern matching, preflight handling, wildcard and credentials interaction |
| `config_test.go` | TOML parsing, defaults merging, validation rejections |
| `rate_limiter_test.go` | Token bucket refill and burst, eviction, client IP extraction with and without forwarded headers |
| `tunnel_test.go` | End-to-end tunnels across all three transports, including a real TLS session through the relay |
| `relay_rechallenge_test.go` | Relay correctness under fragmentation, half-close, and error conditions |
| `shutdown_test.go` | Graceful drain, close frames, forced closure of hijacked connections |
| `operational_stress_test.go` | Concurrency, connection caps, buffer pooling, sustained load |

Useful invocations:

```bash
go test -race ./...                              # everything
go test -race -run TestSSRF ./pkg/proxy          # one area
go test -race -v -run TestGracefulShutdown ./pkg/proxy
go test -race -count=5 -run TestConcurrent ./pkg/proxy   # shake out flakiness
go test -coverprofile=coverage.out ./... && go tool cover -html=coverage.out
```

The relay and shutdown tests bind listeners on ephemeral local ports. They do not need
outbound internet access, but they do need loopback networking, which some restricted CI
sandboxes disallow.

---

## Client tests

Vitest, under `client/test`.

| File | Covers | Network |
| --- | --- | --- |
| `stream_perf.test.ts` | `ChunkBufferReader` across chunk boundaries, request serialization, response parsing, streaming `SyResponse` | No |
| `fetch.test.ts` | Proxy URL resolution and errors, global fetch patching, end-to-end relay against a local mock proxy, chunked decoding, `maxResponseSize` | No |
| `cert_validation.test.ts` | `TlsClientSession` construction, malformed SNI, corrupted ciphertext, certificate rejection against badssl.com | Yes |
| `adversarial_challenge.test.ts` | Full BadSSL matrix, live TLS 1.3 handshakes, WASM engine edge cases | Yes |

```bash
npm test                                  # all
npx vitest run test/stream_perf.test.ts   # one file
npx vitest                                # watch mode
npx vitest run -t "chunked"               # by name
```

`stream_perf.test.ts` includes a 10,000-fragment case that exists specifically to catch a
regression back to quadratic buffer copying. If it becomes noticeably slow, something in
`ChunkBufferReader` has started concatenating.

---

## Tests that require network access

`cert_validation.test.ts` and `adversarial_challenge.test.ts` spawn a local proxy and make
real TLS connections to [badssl.com](https://badssl.com) and a few live hosts.

Cases in the matrix, each of which must fail closed:

| Endpoint | Expected rejection |
| --- | --- |
| `expired.badssl.com` | Certificate outside its validity window |
| `wrong.host.badssl.com` | Hostname not in the SAN list |
| `self-signed.badssl.com` | No chain to a trusted root |
| `untrusted-root.badssl.com` | Root not in the Mozilla store |
| `incomplete-chain.badssl.com` | Missing intermediate |
| `rsa1024.badssl.com` | Key below the minimum size |
| `sha1-intermediate.badssl.com` | Deprecated signature algorithm |
| `tls-v1-0.badssl.com:1010` | TLS 1.0 not offered |
| `tls-v1-1.badssl.com:1011` | TLS 1.1 not offered |

Plus successful TLS 1.3 handshakes against `cloudflare.com` and `api.github.com` to
confirm the engine is not simply rejecting everything — a suite that only tests failures
passes trivially if the engine is broken.

These tests depend on third-party infrastructure, so they fail when badssl.com is down or
unreachable. That is a known trade-off: the alternative is a local CA fixture, which tests
your fixture rather than the real trust store. If you are working offline, run the
non-network suites and note in your pull request that the network ones were skipped.

---

## Load and stress scripts

Two scripts under `client/test`, run manually rather than as part of `npm test`:

```bash
node client/test/run_badssl_matrix.mjs      # walks the BadSSL matrix and reports
node client/test/stress_empirical_m5.mjs    # sustained concurrent load
```

Use the stress script when changing the relay loop, the buffer pool, or the connection
tracker. Watch for memory growth over time, goroutine counts that do not return to
baseline, and open and close log lines that fail to balance.

---

## Continuous integration

`.github/workflows/ci.yml` runs on every push and pull request to `main`.

**Server job.** Sets up Go 1.24, runs `go test -v -race ./...`, and verifies
cross-compilation for Linux amd64, Linux arm64, and Windows amd64.

**Client job.** Sets up Rust with the `wasm32-unknown-unknown` target and `wasm-pack`,
installs Node dependencies, builds the WASM engine and the bundles, runs `tsc --noEmit`,
and runs the Vitest suites.

`.github/workflows/release.yml` runs on a published release: it cross-compiles the three
server binaries with a version stamp, generates `checksums.sha256`, uploads them as release
assets, verifies that `client/package.json`'s version matches the tag, and publishes to npm
with `--provenance`.

The tag check is a guard against publishing a version whose contents do not match its
number. If it fails, fix `package.json` and re-tag rather than overriding it.

---

## Writing new tests

**Server.** Standard library `testing`, table-driven where the cases vary only in data.
Use `httptest` for handler-level tests and real listeners on ephemeral ports for relay
behaviour. Any test touching concurrency must pass under `-race`.

**Client.** Vitest. Keep unit tests network-free; put anything requiring live TLS in the
two network suites so the fast path stays fast.

Guidelines that apply to both:

- **Test the requirement, not the implementation.** A test that breaks when you rename an
  unexported function was testing the wrong thing.
- **Every security control needs a negative test.** An SSRF blocklist entry with no test
  proving it rejects is an untested claim.
- **Security fixes come with a regression test** that fails before the fix.
- **Cover boundaries.** Empty input, a single byte, exactly the limit, one over the limit.
- **No sleeps for synchronization.** Use channels, `WaitGroup`, or polling with a deadline.

If you add a blocked CIDR range, add a case asserting that an address inside it is
rejected. If you change relay framing, add a fragmentation case. These suites are the only
thing standing between a refactor and a silent hole in the security model.
