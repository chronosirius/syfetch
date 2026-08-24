# syfetch Server (Go Blind Proxy)

The `syfetch` Go server is a high-performance, zero-knowledge Layer 4 blind byte relay designed for CORS-bypassing end-to-end encrypted (E2EE) HTTP/HTTPS traffic.

## Key Features

- **Zero-Inspection Blind Relay**: Forwards raw encrypted TLS byte streams between web browsers (via WebSocket / HTTP hijacked raw streams) and upstream target servers. The server never terminates TLS or inspects plaintext traffic.
- **SSRF Zero-TOCTOU Protection**: Single-resolution DNS dialing validates all resolved IP addresses against an extensive IANA restricted blocklist (including loopback, RFC 1918 private, link-local / cloud metadata `169.254.169.254`, CGNAT `100.64.0.0/10`, documentation, benchmarking, and IPv4-mapped IPv6) before dialing the validated IP directly while preserving the SNI hostname.
- **Caller Authentication & Origin Filtering**: Optional Bearer token / query parameter authentication and configurable CORS origin allowlists.
- **Abuse & Resource Controls**: Per-client IP token-bucket rate limiting, maximum concurrent active connections, and bounded WebSocket message read limits (`SetReadLimit`).
- **Buffer Pooling & Deadlines**: Zero-allocation byte relay using `sync.Pool` buffer pooling and strict idle read/write deadlines.
- **Graceful Shutdown**: Tracks active WebSocket and raw/CONNECT hijacked connections and drains cleanly on SIGINT/SIGTERM.
- **Structured TOML Configuration**: Full configuration via `syfetch.toml` loaded with `-config` flag.

## Directory Layout

```
server/
├── cmd/
│   └── syfetch-proxy/
│       └── main.go              # Entry point and CLI flag/config loader
├── pkg/
│   └── proxy/
│       ├── auth.go              # Token auth & CORS origin validation
│       ├── auth_test.go         # Authentication unit tests
│       ├── config.go            # TOML configuration loader & validator
│       ├── config_test.go       # Config parsing & validation unit tests
│       ├── cors_test.go         # CORS origin allowlist & preflight tests
│       ├── rate_limiter.go      # Per-IP token-bucket rate limiter & eviction
│       ├── rate_limiter_test.go # Rate limiting & client IP unit tests
│       ├── security.go          # Single-resolve DNS dialer & IANA blocklist
│       ├── security_test.go     # SSRF matrix & zero-TOCTOU unit tests
│       ├── shutdown_test.go     # Graceful shutdown & connection drain tests
│       ├── tracker.go           # Active connection tracking & graceful shutdown
│       ├── tunnel.go            # WebSocket, raw stream, and CONNECT relays
│       └── tunnel_test.go       # E2EE TLS tunnels & integration tests
├── syfetch.toml.example         # Documented configuration template
├── go.mod                       # Go module definition
├── go.sum                       # Dependency checksums
└── README.md                    # This file
```

## Getting Started

### Prerequisites

- Go 1.24 or later

### Building the Server

From within the `server/` directory:

```bash
# Build the binary
go build -o syfetch-proxy.exe ./cmd/syfetch-proxy     # Windows
go build -o syfetch-proxy ./cmd/syfetch-proxy         # Linux/macOS
```

Or from the repository root:

```bash
go build -C server -o ../bin/syfetch-proxy ./cmd/syfetch-proxy
```

### Running the Server

#### Quick Start (Default Settings)
```bash
# From server/ directory
go run ./cmd/syfetch-proxy
```

#### Running with TOML Configuration
```bash
# Copy example configuration
cp syfetch.toml.example syfetch.toml

# Run with -config flag
./syfetch-proxy -config syfetch.toml
```

#### Running with CLI Flags
```bash
./syfetch-proxy -port 8080 -host 0.0.0.0 -allowed-ports "80,443,8443" -dial-timeout 10 -idle-timeout 60
```

### Running Tests

Run unit and integration tests:

```bash
# From server/ directory
go test -v ./...

# Run with race detector
go test -v -race ./...

# Run specific test suites
go test -v ./pkg/proxy -run TestSSRFProtection
go test -v ./pkg/proxy -run TestEndToEndEncryptedWebSocketTunnel
```

## Endpoints

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/ws?target=<host>:<port>&token=<token>` | Duplex WebSocket blind byte relay |
| `GET` | `/tunnel/ws?target=<host>:<port>` | Alias for `/ws` |
| `GET` | `/raw?target=<host>:<port>&token=<token>` | HTTP hijacked raw TCP duplex byte relay |
| `GET` | `/tunnel/raw?target=<host>:<port>` | Alias for `/raw` |
| `CONNECT` | `<host>:<port>` | Standard HTTP proxy CONNECT tunnel |
| `GET` | `/privacy` | Returns JSON metadata on zero-knowledge guarantees |
| `GET` | `/health` | Health check endpoint returning HTTP 200 OK |

## License

MIT License. See repository root for details.
