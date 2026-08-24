# Contributing to syfetch

Thanks for your interest in the project. This document covers how to set up a development
environment, what the code conventions are, and what makes a change easy to review.

- [Ground rules](#ground-rules)
- [Development setup](#development-setup)
- [Project layout](#project-layout)
- [Making a change](#making-a-change)
- [Go conventions](#go-conventions)
- [TypeScript conventions](#typescript-conventions)
- [Rust conventions](#rust-conventions)
- [Testing requirements](#testing-requirements)
- [Documentation](#documentation)
- [Commit messages](#commit-messages)
- [Pull requests](#pull-requests)
- [Security-sensitive changes](#security-sensitive-changes)
- [Reporting bugs](#reporting-bugs)
- [Releases](#releases)

---

## Ground rules

One rule matters more than the rest: **the proxy must never be able to read tunnelled
traffic, and the client must never accept an unverified certificate.**

Any change that weakens either property — a plaintext inspection hook, a "just for
debugging" logging path in the relay, a configurable certificate verifier, a
`skipVerify` option — will be declined regardless of how it is guarded or how useful it
would be. These are not defaults to be overridden; they are the reason the project exists.
If you have a use case that seems to need one of them, open an issue and describe the
underlying problem. There is usually another way.

Beyond that: be accurate about what your change does, include tests, and keep the
documentation truthful.

---

## Development setup

### Prerequisites

| Tool | Version | Needed for |
| --- | --- | --- |
| Go | 1.24+ | Server |
| Node.js | 20+ | Client build and tests |
| Rust | Stable | WASM TLS engine |
| `wasm-pack` | 0.12+ | Compiling the engine |

```bash
rustup target add wasm32-unknown-unknown
cargo install wasm-pack
```

### Clone and build

```bash
git clone https://github.com/a-riceeater/syfetch.git
cd syfetch

# Server
cd server
go mod download
go build ./cmd/syfetch-proxy
go test -race ./...
cd ..

# Client
cd client
npm install
npm run build        # WASM engine, then the JS bundles
npm run typecheck
npm test
```

`npm run build` must run before the client tests: the suites import from `src/wasm-pkg`,
which `wasm-pack` generates.

### A working loop

Run a permissive proxy locally:

```bash
cd server
go run ./cmd/syfetch-proxy -host 127.0.0.1 -allow-private-ips -allowed-ports "*"
```

Then serve the browser demo against it:

```bash
python -m http.server 3000 --directory examples/browser
```

Open `http://localhost:3000/index.html`. The demo page lets you issue requests through the
tunnel and shows the negotiated TLS parameters.

That proxy configuration is deliberately unsafe and is for loopback only. Never copy it to
a server.

---

## Project layout

```
server/
  cmd/syfetch-proxy/main.go   Entry point, flags, precedence merge, signals
  pkg/proxy/
    tunnel.go                 Routing and the three relay handlers
    security.go               Target parsing, resolution, SSRF blocklists
    auth.go                   Token auth, CORS origin validation
    rate_limiter.go           Token bucket, client IP extraction
    tracker.go                Connection accounting, graceful drain
    config.go                 TOML load, validate, construct subsystems

client/
  crates/syfetch-wasm-tls/    Rust TLS engine, compiled to wasm32-unknown-unknown
  src/
    fetch.ts                  Public entry point, response framing
    tunnel.ts                 WebSocket transport
    tls.ts                    TLS pump loop over the WASM session
    http.ts                   HTTP/1.1 encode and decode, ChunkBufferReader
    headers.ts request.ts response.ts errors.ts wasm-loader.ts
  test/                       Vitest suites

docs/                         Protocol and design documentation
examples/                     Browser demos, Go client, Python client
```

[docs/architecture.md](docs/architecture.md) explains how these fit together. Read it
before a first substantial change.

---

## Making a change

1. **Open an issue first** for anything beyond a bug fix or a typo. A short discussion
   about approach saves rework, especially for protocol or security changes.
2. **Branch from `main`.** Name it for the work: `fix/websocket-close-race`,
   `docs/protocol-ipv6`.
3. **Keep it focused.** One concern per pull request. Unrelated formatting churn makes a
   diff hard to review; if a file needs reformatting, do it in its own commit.
4. **Add tests.** See [testing requirements](#testing-requirements).
5. **Update the documentation** in the same pull request. Documentation that lags the code
   is worse than none.
6. **Run everything** before pushing:

```bash
cd server && gofmt -l . && go vet ./... && go test -race ./... && cd ..
cd client && npm run typecheck && npm test && cd ..
```

---

## Go conventions

- `gofmt` is mandatory. `gofmt -l .` must print nothing.
- `go vet ./...` must be clean.
- Standard library only where practical. The server has exactly two dependencies,
  `gorilla/websocket` and `pelletier/go-toml/v2`, and adding a third needs a good reason.
- Wrap errors with context: `fmt.Errorf("failed to resolve %q: %w", host, err)`.
- Sentinel errors for conditions callers branch on, in the style of `ErrDisallowedTarget`.
- Exported identifiers get doc comments beginning with the identifier name.
- Comments explain why, not what. `// Dial the pre-resolved IP directly to eliminate the
  TOCTOU window` earns its place; `// increment i` does not.
- Every code path that opens a resource closes it. Use `defer` next to the acquisition.
- Any goroutine must have a clear termination condition. The relay goroutines end on read
  error, write error, or deadline.
- Set deadlines on every socket operation in a relay path. An operation without one can
  block forever.

---

## TypeScript conventions

- Strict mode, no implicit `any`. `npm run typecheck` must pass.
- Explicit return types on exported functions.
- Import with the `.js` extension (`from './headers.js'`), which ESM resolution requires
  even in TypeScript source.
- Throw the typed errors from `errors.ts`, never a bare `Error`. Callers branch on class.
- Include actionable context in messages: the hostname, the limit, the timeout that
  elapsed.
- No dependencies on DOM globals beyond `WebSocket`, `TextEncoder`/`TextDecoder`, and
  `ReadableStream`, so the library keeps working in Node and in workers.
- The client has no runtime dependencies. Keep it that way; a supply chain in a privacy
  library is a liability.
- Public API changes need matching updates in [docs/client-api.md](docs/client-api.md).

---

## Rust conventions

- `cargo fmt` and `cargo clippy` clean.
- No `unsafe`.
- Errors returned as `JsValue` with a message a TypeScript caller can act on.
- Keep the WASM surface small. Every exported method is a compatibility commitment and a
  place where a mistake becomes a security bug.
- Changing a dependency in `Cargo.toml` means the trust store or the cryptographic
  provider may have changed. Say so explicitly in the pull request, and run the badssl
  matrix.

Rebuild after any Rust change, since the compiled binary is embedded in the bundle:

```bash
cd client && npm run build:wasm
```

---

## Testing requirements

Every change needs tests proportionate to its risk.

| Change | Required |
| --- | --- |
| Bug fix | A regression test that fails before the fix |
| New feature | Unit tests for the happy path and the error paths |
| Security control | Positive **and** negative tests; a blocklist entry needs a test proving it rejects |
| Protocol change | An end-to-end test through a real tunnel |
| Performance work | A benchmark or a test that would catch the regression returning |

Rules:

- Server tests must pass under `-race`. No exceptions.
- Do not synchronize with `time.Sleep`. Use channels, `WaitGroup`, or poll with a deadline.
- Test the requirement, not the implementation. A test that breaks on an internal rename
  was testing the wrong thing.
- Cover boundaries: empty, one byte, exactly the limit, one over.
- Keep unit tests network-free. Anything needing live TLS belongs in
  `cert_validation.test.ts` or `adversarial_challenge.test.ts`.

[docs/testing.md](docs/testing.md) describes the suites in detail.

---

## Documentation

Update the docs in the same pull request as the code.

| Change | Update |
| --- | --- |
| Configuration key | [docs/configuration.md](docs/configuration.md) and `server/syfetch.toml.example` |
| Endpoint, framing, or status code | [docs/protocol.md](docs/protocol.md) |
| TLS or certificate behaviour | [docs/encryption.md](docs/encryption.md) |
| Auth or CORS behaviour | [docs/authentication.md](docs/authentication.md) |
| Public client API | [docs/client-api.md](docs/client-api.md) |
| Security control | [docs/security-model.md](docs/security-model.md) |
| New limitation | The root README's limitations section |

Style for these documents:

- Plain prose. No emoji, no decorative headers, no marketing language.
- Say what the code does, not what it aspires to. If a feature is partial, say which part.
- Explain the reasoning for anything non-obvious. A reader who understands why a control
  exists will not remove it by accident.
- Document known gaps rather than omitting them. A reader who discovers an undocumented
  limitation stops trusting everything else in the document.

---

## Commit messages

Conventional Commits, matching the existing history:

```
<type>(<scope>): <summary in the imperative mood>

<body: what changed and why, wrapped at 72 columns>
```

Types: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `chore`, `ci`.
Scopes: `server`, `client`, `wasm`, `docs`, `ci`, or a specific file.

```
fix(server): eliminate data race on mockTrackedConn.closed during shutdown test

The shutdown test read the closed flag from the test goroutine while the
tracker's drain goroutine wrote it, which the race detector flagged
intermittently. Guard both accesses with the existing mutex.
```

Explain the reasoning in the body, not just the mechanics. Six months from now the why is
the part nobody can reconstruct.

---

## Pull requests

Include:

- **What changed and why.** Link the issue if there is one.
- **How you tested it.** Commands run, and what passed. If you could not run the network
  suites, say so.
- **Security impact**, if any. State it plainly even when the answer is "none".
- **Breaking changes**, called out explicitly.

Before requesting review:

- [ ] `gofmt -l server/` prints nothing
- [ ] `go vet ./...` clean
- [ ] `go test -race ./...` passes
- [ ] `npm run typecheck` passes
- [ ] `npm test` passes, or the skipped network suites are noted
- [ ] Documentation updated
- [ ] Commits follow the message convention

Review looks at correctness, security impact, test coverage, and documentation accuracy,
roughly in that order. Expect questions about edge cases in anything touching the relay
loop, the blocklists, or certificate verification — that scrutiny is proportionate to the
consequences of a mistake there, not a comment on the contribution.

---

## Security-sensitive changes

Files where a subtle mistake becomes a vulnerability:

| File | Risk |
| --- | --- |
| `server/pkg/proxy/security.go` | SSRF blocklists and the single-resolve dial |
| `server/pkg/proxy/auth.go` | Token comparison and origin validation |
| `client/crates/syfetch-wasm-tls/src/lib.rs` | Certificate verification and TLS configuration |
| `client/src/tls.ts` | Handshake driving and error classification |

Changes to these need extra care in the pull request description: what property you are
preserving, what could go wrong, and which tests demonstrate it still holds.

Two specific traps:

- **The single-resolve dial.** `ValidateAndResolveTarget` resolves once and dials the
  resulting IP literal. Reintroducing a hostname anywhere in the dial path re-opens the DNS
  rebinding window that the design closes. If you touch this, explain why the property is
  preserved.
- **Certificate verification.** There is no configuration path that weakens it, and there
  should never be one. Adding a custom root, a pinning override, or an error callback is a
  design change, not an implementation detail; discuss it in an issue first.

---

## Reporting bugs

For ordinary bugs, open an issue with:

- What you expected and what happened.
- Minimal reproduction steps.
- Versions: server build or commit, client package version, Go, Node, browser.
- Relevant server log lines and any client error, including its class.

**Do not open a public issue for a security vulnerability.** Report it privately through
GitHub Security Advisories on the repository, or to the maintainer listed in
`client/package.json`. Include the affected component, a reproduction, and your assessment
of impact. Expect an acknowledgement within a few days and coordination on disclosure from
there.

---

## Releases

Maintainers only.

1. Update `client/package.json` and `client/crates/syfetch-wasm-tls/Cargo.toml` to the new
   version.
2. Verify CI is green on `main`.
3. Tag `vX.Y.Z` and publish a GitHub release.
4. `release.yml` cross-compiles the server binaries for Linux amd64, Linux arm64, and
   Windows amd64, generates `checksums.sha256`, uploads them, verifies that the tag matches
   `package.json`, and publishes to npm with `--provenance`.

The tag check exists to prevent shipping a package whose version does not match its
contents. If it fails, fix the version and re-tag rather than working around it.

Semantic versioning: a breaking change to the client API or the wire protocol is a major
bump. Note that a token, endpoint, or default that becomes stricter is a breaking change
for deployments even though it improves security — call it out in the release notes.

---

## License

Contributions are accepted under the [MIT License](LICENSE), the project's license. By
submitting a pull request you agree that your contribution is licensed under it.
