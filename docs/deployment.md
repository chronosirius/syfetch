# Deployment

Running a syfetch proxy in production.

- [Before you start](#before-you-start)
- [Building](#building)
- [Reverse proxy and TLS](#reverse-proxy-and-tls)
- [nginx](#nginx)
- [Caddy](#caddy)
- [systemd](#systemd)
- [Docker](#docker)
- [Health checks and monitoring](#health-checks-and-monitoring)
- [Capacity planning](#capacity-planning)
- [Upgrades and restarts](#upgrades-and-restarts)
- [Operational checklist](#operational-checklist)

---

## Before you start

Three decisions determine whether your deployment is safe.

**Will `wss://` be used?** Yes, always, for anything on the public internet. The inner TLS
session protects payloads from the operator, but the outer hop still leaks the `?target=`
parameter, the auth token in the query string, and the WebSocket framing to any network
observer. Terminate TLS in front of the proxy.

**Who may open tunnels?** If the answer is not "anyone on the internet", enable token
authentication. An unauthenticated public proxy is an open relay, and someone will find
it.

**Where may tunnels go?** Keep `allow_private_ips = false` and restrict `allowed_ports` to
the minimum — `[443]` if you only need HTTPS, which is also the only mode where the
privacy guarantee applies.

---

## Building

```bash
cd server
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o syfetch-proxy ./cmd/syfetch-proxy
```

`CGO_ENABLED=0` produces a static binary that runs on a minimal base image and uses Go's
pure-Go DNS resolver, which behaves consistently across hosts. `-trimpath` removes local
build paths from the binary.

Cross-compiling:

```bash
CGO_ENABLED=0 GOOS=linux  GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/syfetch-proxy-linux-amd64  ./cmd/syfetch-proxy
CGO_ENABLED=0 GOOS=linux  GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/syfetch-proxy-linux-arm64  ./cmd/syfetch-proxy
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/syfetch-proxy-windows-amd64.exe ./cmd/syfetch-proxy
```

Tagged releases publish these three binaries plus a `checksums.sha256` manifest. Verify
before installing:

```bash
sha256sum -c checksums.sha256
```

---

## Reverse proxy and TLS

The recommended topology:

```
internet --https/wss--> nginx or Caddy --http/ws--> syfetch-proxy on 127.0.0.1:8080
```

Bind the proxy to loopback so nothing can reach it directly:

```toml
[server]
host = "127.0.0.1"
port = 8080
trust_forwarded_headers = true
```

`trust_forwarded_headers = true` is correct **only** in this topology, where the reverse
proxy sets `X-Forwarded-For` itself on every request. If the server is directly reachable,
leave it false — otherwise any client can forge the header and evade both the rate limiter
and the per-IP connection cap.

Two things your reverse proxy configuration must get right:

- **Long-lived upgrades.** Tunnels stay open for the life of a request. Default proxy read
  timeouts are usually 60 seconds and will cut them off.
- **Query-string logging.** Browser clients pass the auth token as `?token=`. Exclude the
  query string from access logs, or accept that tokens land there and rotate accordingly.

If you want strict paths, restrict them at this layer. The server's routing falls through
to a tunnel handler on unknown paths (see
[protocol.md](protocol.md#request-routing)), so path restriction has to happen upstream.

---

## nginx

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

# Log without the query string, so tokens are not written to disk.
log_format syfetch '$remote_addr - [$time_local] "$request_method $uri" '
                   '$status $body_bytes_sent "$http_referer"';

server {
    listen 443 ssl http2;
    server_name proxy.example.com;

    ssl_certificate     /etc/letsencrypt/live/proxy.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/proxy.example.com/privkey.pem;
    ssl_protocols       TLSv1.2 TLSv1.3;

    access_log /var/log/nginx/syfetch.log syfetch;

    # Only expose the endpoints you intend to serve.
    location ~ ^/(ws|raw|health|privacy)$ {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;

        proxy_set_header Upgrade    $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        # Tunnels are long-lived; do not let nginx cut them off.
        proxy_read_timeout  3600s;
        proxy_send_timeout  3600s;
        proxy_buffering     off;
    }

    location / {
        return 404;
    }
}
```

`proxy_buffering off` matters: buffering adds latency to a streaming relay and serves no
purpose for opaque bytes.

---

## Caddy

```caddyfile
proxy.example.com {
    @tunnel path /ws /raw /health /privacy
    reverse_proxy @tunnel 127.0.0.1:8080 {
        flush_interval -1
        transport http {
            read_timeout  1h
            write_timeout 1h
        }
    }

    respond 404
}
```

Caddy obtains and renews certificates automatically and handles WebSocket upgrades without
extra configuration. `flush_interval -1` disables response buffering.

---

## systemd

```ini
[Unit]
Description=syfetch blind CORS proxy
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=syfetch
Group=syfetch
ExecStart=/usr/local/bin/syfetch-proxy -config /etc/syfetch/syfetch.toml
Restart=on-failure
RestartSec=5s

# Graceful drain: must exceed shutdown_grace_period_sec.
KillSignal=SIGTERM
TimeoutStopSec=30

# Hardening
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadOnlyPaths=/etc/syfetch
PrivateDevices=true
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6
RestrictNamespaces=true
LockPersonality=true
MemoryDenyWriteExecute=true

LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin syfetch
sudo install -d -o root -g syfetch -m 750 /etc/syfetch
sudo install -o root -g syfetch -m 640 syfetch.toml /etc/syfetch/syfetch.toml
sudo systemctl enable --now syfetch-proxy
```

The configuration file contains authentication tokens in plaintext, hence mode `640` and a
group-readable, not world-readable, directory.

`LimitNOFILE` needs headroom: each tunnel holds two file descriptors, so 1000 concurrent
tunnels need at least 2000 plus overhead.

`TimeoutStopSec` must exceed `shutdown_grace_period_sec`, or systemd will `SIGKILL` the
process mid-drain and cut active tunnels.

---

## Docker

```dockerfile
FROM golang:1.24-alpine AS build
WORKDIR /src
COPY server/go.mod server/go.sum ./
RUN go mod download
COPY server/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/syfetch-proxy ./cmd/syfetch-proxy

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/syfetch-proxy /usr/local/bin/syfetch-proxy
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/syfetch-proxy"]
CMD ["-config", "/etc/syfetch/syfetch.toml"]
```

```yaml
services:
  syfetch:
    build: .
    restart: unless-stopped
    ports:
      - "127.0.0.1:8080:8080"
    volumes:
      - ./syfetch.toml:/etc/syfetch/syfetch.toml:ro
    stop_grace_period: 30s
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
```

Binding to `127.0.0.1:8080` on the host keeps the container off the public interface;
route to it through a reverse proxy.

`stop_grace_period` must exceed `shutdown_grace_period_sec` for the same reason as
`TimeoutStopSec` above.

Note that a container gets its own view of the network. `allow_private_ips = false` blocks
RFC 1918 addresses, which includes other containers on the same bridge network — usually
what you want, and occasionally surprising if you meant to proxy to a sibling service.

---

## Health checks and monitoring

`GET /health` requires no authentication and returns `200` with a small JSON body. It is
suitable for a load balancer probe.

```bash
curl -fsS http://127.0.0.1:8080/health
```

It reports process liveness, not upstream reachability. The server does not currently
expose metrics — no Prometheus endpoint, no connection gauge, no counters. What you have
is the log stream:

```
[WS OPEN]  Blind tunnel established to api.example.com (93.184.216.34:443) [Client: 203.0.113.5]
[WS CLOSE] Target: api.example.com (93.184.216.34:443) | Upload: 1284 B | Download: 45210 B | Duration: 412ms
[WS REJECT] Validation error: target host is forbidden ...
```

Worth alerting on:

| Signal | Why |
| --- | --- |
| A rise in `REJECT` lines | Probing for SSRF, or a client misconfiguration |
| A rise in `429` and `503` responses | Capacity limits being hit, or abuse |
| Open minus close counts diverging | Tunnels not being cleaned up |
| Unfamiliar target hostnames | Token leak, or unexpected usage |
| Failed health checks | Process trouble |

Because destinations are logged and payloads are not, log retention is a privacy decision
with real consequences. Decide a retention period, declare it accurately in the
`[privacy]` block, and enforce it with log rotation.

---

## Capacity planning

Per active tunnel: three goroutines, two pooled 32 KiB relay buffers, two file
descriptors, and two TCP sockets. Roughly 100 KiB of memory each in steady state, so 1000
concurrent tunnels is on the order of 100 MiB plus the Go runtime.

The relay is I/O bound and does no per-byte processing, so throughput is generally limited
by network bandwidth rather than CPU.

Sizing guidance:

- `max_connections` a little under what your file descriptor limit allows, so the cap
  produces a clean `503` rather than descriptor exhaustion.
- `max_connections_per_ip` at roughly the peak concurrency of one legitimate page. The
  client uses one tunnel per in-flight request.
- `idle_timeout_sec` above the longest legitimate quiet period. Long-polling and
  server-sent-event targets can be silent for minutes.

To scale horizontally, run several instances behind a load balancer. There is no shared
state between them, so no coordination is needed — but note that rate limits and
connection caps are then per instance, so divide your intended global limits by the
instance count.

---

## Upgrades and restarts

`SIGTERM` starts a graceful drain: new requests get `503`, existing tunnels are closed with
`1001 Going Away` (WebSocket) or forced closed (raw and CONNECT), and the process exits
once drained or once `shutdown_grace_period_sec` elapses.

Active tunnels do **not** survive a restart. A client sees a closed connection and must
retry, which for the reference client means a full new handshake. For zero-visible-downtime
upgrades, run at least two instances behind a load balancer and restart them one at a time,
draining each out of rotation first.

---

## Operational checklist

Before exposing an instance:

- [ ] `wss://` termination in front of the proxy, with a valid certificate
- [ ] Proxy bound to `127.0.0.1`, not `0.0.0.0`
- [ ] `auth.enabled = true` with a CSPRNG-generated token
- [ ] `cors.allowed_origins` listing real origins, not `["*"]`
- [ ] `security.allow_private_ips = false`
- [ ] `security.allowed_ports` restricted, ideally `[443]`
- [ ] `security.allow_all_ports = false`
- [ ] `rate_limit.enabled = true` with limits sized to your traffic
- [ ] `max_connections` and `max_connections_per_ip` set
- [ ] `trust_forwarded_headers` true only because a reverse proxy sets them
- [ ] Configuration file mode `640`, owned appropriately, out of version control
- [ ] Reverse proxy timeouts raised for long-lived upgrades
- [ ] Query strings excluded from access logs, or token rotation planned
- [ ] `TimeoutStopSec` or `stop_grace_period` above `shutdown_grace_period_sec`
- [ ] `[privacy]` block reflecting what you actually do, including log retention
- [ ] Log rotation configured with a stated retention period
- [ ] Health check wired into your supervisor or load balancer
