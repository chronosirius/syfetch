# 🛡️ syfetch: Privacy-Preserving Blind CORS Proxy (Zero-Knowledge / E2EE)

A high-performance, privacy-preserving proxy server designed to **bypass browser CORS restrictions** while **strictly preserving zero-knowledge privacy and end-to-end encryption**.

---

## 🔒 Plain-English Privacy Guarantee (Non-Technical)

### What is syfetch?
Web browsers prevent web apps from directly fetching data from external services unless those services enable "CORS" headers. Many school portals, student information systems, and third-party APIs do not include CORS headers.

**syfetch solves this without ever seeing your data.**

### How is your privacy protected?
Unlike traditional web proxies that read your logins, passwords, and data in plaintext:
- **Zero Visibility**: syfetch operates as a **blind pipe** (a Layer 4 byte relay).
- **Direct Encryption**: Your web browser negotiates encryption (TLS/HTTPS) **directly** with the destination server through the tunnel.
- **No Password Exposure**: The proxy only carries encrypted binary packets (ciphertext). The proxy operator, server host, and network observers **cannot view your password, token, student records, or API contents**.
- **No Data Logging**: syfetch never inspects, parses, or logs payload contents.

---

## ⚖️ Threat Model: Traditional CORS Proxies vs. syfetch

| Security & Privacy Feature | Standard CORS Proxy (e.g. `cors-anywhere`) | **syfetch Blind CORS Proxy** |
| :--- | :--- | :--- |
| **TLS / HTTPS Termination** | Decrypted at the proxy server | **Encrypted directly on your device** |
| **Proxy Visibility** | Plaintext passwords, tokens, cookies, & data | **Zero visibility** (opaque binary ciphertext only) |
| **Man-in-the-Middle (MITM) Risk** | **High** (Proxy operator can read or modify data) | **Cryptographically impossible** |
| **Certificate Verification** | Done by proxy (client must trust proxy) | **Done directly by client** against destination CA |
| **CORS Bypassing** | Yes | **Yes** (Permissive CORS headers on tunnel endpoints) |

---

## 📋 Privacy & Consent Checkmark API (`/privacy`)

Every `syfetch` server provides a `/privacy` endpoint returning structured JSON metadata about its privacy guarantees and whether connecting applications should display a consent checkmark.

### Endpoint: `GET /privacy`
```json
{
  "status": "ok",
  "name": "syfetch",
  "version": "1.0.0",
  "privacy": {
    "type": "blind-proxy",
    "description": "syfetch operates as a blind Layer 4 byte relay. The TLS handshake and encryption are performed directly on your device, ensuring zero visibility into passwords, headers, or request contents.",
    "zeroKnowledge": true,
    "logsRequests": false,
    "tlsTermination": "client",
    "requiresConsentCheckmark": true,
    "consentCheckmarkText": "I understand that traffic through this blind proxy is encrypted directly on my device and the proxy operator has zero visibility into my credentials or data."
  }
}
```

### Self-Hosters & Custom Deployments
When self-hosting `syfetch` for private usage, operators can disable the consent checkmark requirement with `-require-consent=false`. Connecting applications (such as GradeCompass) will query `/privacy` and dynamically omit the second checkmark.

---

## 🚀 Quickstart & Server Configuration

### 1. Build and Run
```bash
# Build the binary
go build -o syfetch-proxy main.go

# Start with default settings (port 8080)
./syfetch-proxy -port 8080
```

### 2. Command-Line Options
```text
  -port int
        Port for the blind proxy server to listen on (default 8080)
  -host string
        Host address to bind to (default "0.0.0.0")
  -require-consent
        Require connecting applications to display a privacy consent checkmark (default true)
  -consent-text string
        Consent text for integrating applications to display
  -privacy-description string
        Privacy description returned by /privacy
  -allow-private-ips
        Allow connections to private / loopback IPs (useful for local dev; default false)
  -allow-private-network
        Send Access-Control-Allow-Private-Network: true to allow public web apps to connect to localhost / private network proxies (Private Network Access / PNA; default false)
  -allowed-ports string
        Comma-separated list of allowed upstream ports (default "443,8443,80,8080")
  -dial-timeout int
        Upstream connection timeout in seconds (default 10)
  -idle-timeout int
        Connection idle timeout in seconds (default 60)
```

---

## 🏗️ Technical Architecture & Protocol Flow (For Developers)

```mermaid
sequenceDiagram
    autonumber
    actor Client as Client / Browser (E2EE Engine)
    participant Proxy as syfetch Blind Proxy (L4 Relay)
    participant Target as Upstream Target (e.g. api.example.com:443)

    Note over Client,Proxy: 1. Tunnel Establishment (CORS Bypassed)
    Client->>Proxy: WebSocket / HTTP Stream Connect (?target=api.example.com:443)
    Proxy->>Target: Raw TCP Dial (api.example.com:443)
    Proxy-->>Client: Tunnel Ready (200 OK / 101 Switching Protocols)

    Note over Client,Target: 2. End-to-End TLS Handshake (Proxy Cannot MITM)
    Client->>Proxy: TLS ClientHello (Binary: 0x16 0x03 0x03...)
    Proxy->>Target: Blind Byte Relay
    Target->>Proxy: TLS ServerHello + Certificate + Key Exchange
    Proxy->>Client: Blind Byte Relay
    Client->>Target: TLS Key Exchange & Verification (Direct E2EE Session)

    Note over Client,Target: 3. Encrypted Application Data
    Client->>Target: Encrypted HTTP/1.1 or HTTP/2 Request
    Target-->>Client: Encrypted Response Payload
    Note over Proxy: Proxy only saw encrypted bytes (0x17 0x03 0x03...)
```

### Protocol Details:
- **WebSocket Tunnel (`/ws?target=host:port`)**: Full-duplex binary WebSocket stream.
- **Raw Stream Tunnel (`/raw?target=host:port`)**: Upgraded HTTP bidirectional chunked stream.
- **CONNECT Method**: Standard HTTP forward proxy `CONNECT` method.
- **SSRF Defense Engine**: Automatically validates target hostnames and blocks loopback (`127.0.0.1`, `::1`), private subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), and cloud metadata (`169.254.169.254`) unless `-allow-private-ips` is explicitly set.

---

## 💻 Client Integration

### JavaScript / Browser Client (`syfetch.js`)
`syfetch` acts as a drop-in replacement for standard `fetch()`:

```javascript
import { syfetch } from './syfetch.js';

// Perform an end-to-end encrypted request through the blind proxy
const response = await syfetch('https://ca-pleas-psv.edupoint.com/PXP2_Login_Student.aspx', {
    method: 'GET'
}, 'ws://localhost:8080/ws');

const html = await response.text();
```

### Python E2EE Client (`client/syfetch.py`)
```bash
python3 client/syfetch.py https://cloudflare.com/cdn-cgi/trace --proxy-port 8080
```

### Go E2EE Client (`client/syfetch.go`)
```bash
go run client/syfetch.go -url https://cloudflare.com/cdn-cgi/trace -proxy ws://127.0.0.1:8080/ws
```

---

## 🧪 Running Automated Tests

```bash
go test -v ./...
```
All unit and integration tests verify CORS headers, SSRF protections, `/privacy` endpoint metadata, and end-to-end encrypted tunnels.
