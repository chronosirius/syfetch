# syfetch Documentation

Reference documentation for the syfetch blind CORS proxy. The project overview and quick
start live in the [root README](../README.md).

## Start here

| If you want to | Read |
| --- | --- |
| Understand what the proxy can and cannot see | [security-model.md](security-model.md) |
| Use the client library in an application | [client-api.md](client-api.md) |
| Run a proxy in production | [deployment.md](deployment.md), then [configuration.md](configuration.md) |
| Write a client in another language | [protocol.md](protocol.md) |
| Audit or modify the cryptography | [encryption.md](encryption.md) |
| See what an external review found | [audit-2026-08.md](audit-2026-08.md) |
| Contribute code | [../CONTRIBUTING.md](../CONTRIBUTING.md), then [architecture.md](architecture.md) |

## All documents

**[architecture.md](architecture.md)** — Component boundaries, the full request lifecycle,
server and client internals, the zero-copy buffering strategy, the concurrency model, and
the reasoning behind the major design decisions.

**[protocol.md](protocol.md)** — The wire protocol. Endpoints, target syntax, the request
routing sequence, framing for each of the three transports, status and close codes,
timeouts, and a guide to implementing an interoperable client.

**[encryption.md](encryption.md)** — Where TLS terminates and why, the WASM engine and its
dependencies, protocol versions and cipher suites, exactly what certificate verification
checks, the trust store and its consequences, the WASM bridge contract, key material
lifetime, and known gaps.

**[authentication.md](authentication.md)** — Token authentication and its five accepted
sources, token handling properties, CORS origin validation and pattern matching, the
wildcard and credentials interaction, Private Network Access, client IP identification, and
recommended configurations.

**[security-model.md](security-model.md)** — The threat model split by asset, a precise
account of what a malicious operator can and cannot do, SSRF protection with the full
blocklist tables, port policy, abuse controls, graceful shutdown, what is logged, and the
residual risks.

**[configuration.md](configuration.md)** — Every configuration key, its type, default, and
effect. Command-line flags, precedence rules, startup validation, and complete example
configurations for development, production, and public instances.

**[client-api.md](client-api.md)** — The TypeScript API: `syfetch()`, request options,
`SyResponse`, `SyHeaders`, `SyRequest`, global configuration, fetch patching, the error
hierarchy, streaming, lower-level building blocks, supported environments, and a table of
differences from standard `fetch`.

**[deployment.md](deployment.md)** — Building, reverse proxy configuration for nginx and
Caddy, systemd and Docker units, health checks and monitoring, capacity planning, restart
behaviour, and a pre-launch checklist.

**[testing.md](testing.md)** — What each suite covers, how to run them, which require
network access, the load scripts, CI workflows, and conventions for new tests.

## Component documentation

- [`server/README.md`](../server/README.md) — Server package layout and build instructions
- [`client/README.md`](../client/README.md) — Client package layout and build instructions
- [`examples/README.md`](../examples/README.md) — Running the browser, Go, and Python examples

## A note on scope

These documents describe the system as it is, including the parts that are incomplete.
Known gaps are listed in [encryption.md](encryption.md#known-gaps),
[security-model.md](security-model.md#residual-risks), and the root README's limitations
section rather than being left for a reader to discover. If you find a claim here that the
code does not support, that is a documentation bug worth reporting.
