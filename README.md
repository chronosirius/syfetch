# 🛡️ syfetch: Privacy-Preserving Blind CORS Proxy (Zero-Knowledge / E2EE)

A high-performance, privacy-preserving proxy server designed to **bypass CORS restrictions** while **completely eliminating MITM risk**.

Unlike traditional CORS proxies that decrypt traffic and inspect plaintext headers and bodies, **syfetch** operates as a **blind L4 byte relay**. The client performs the TLS handshake directly with the upstream destination server through the proxy tunnel, ensuring end-to-end encryption (E2EE) where the proxy only sees opaque binary ciphertext.

---

## 🔒 Threat Model: Why Traditional CORS Proxies Fail Privacy

| Feature | Standard CORS Proxy (e.g. cors-anywhere) | **syfetch Blind CORS Proxy** |
| :--- | :--- | :--- |
| **TLS Termination** | Terminated at Proxy Server | **Terminated strictly at Client** |
| **Proxy Visibility** | Plaintext HTTP Headers, Auth Tokens, API Keys, Cookies, Response Payloads | **Zero visibility** (Opaque binary TLS records only) |
| **MITM Risk** | High (Malicious/Compromised proxy can read or tamper with requests) | **Impossible** (Cryptographically protected by end-to-end TLS) |
| **Certificate Verification** | Done by proxy (client trusts proxy) | **Done directly by client** against destination CA |
| **CORS Bypassing** | Yes | **Yes** (Permissive CORS headers on tunnel endpoints) |

---

## 🏗️ Architecture & Protocol Flow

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

---

## 🚀 Features

- **Zero-Inspection Blind Tunneling**: Implements bidirectional binary streaming over WebSockets (`/ws`), HTTP raw upgraded stream (`/raw`), and standard `CONNECT` tunneling.
- **Full CORS Permissiveness**: Serves `Access-Control-Allow-Origin: *`, `Access-Control-Allow-Headers: *`, `Access-Control-Allow-Methods: *`, and handles `OPTIONS` preflight instantly.
- **SSRF Defense Engine**: Validates target hostnames and blocks connections to loopback (`127.0.0.1`, `::1`), private LANs (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), and Cloud Metadata endpoints (`169.254.169.254`).
- **Port Whitelisting**: Restricts proxying to safe web/TLS ports (443, 8443, 80, 8080) by default.
- **Zero Logging of Data**: Only records connection metrics (bytes transferred, duration, destination host:port) without retaining or inspecting payloads.

---

## 🛠️ Installation & Quickstart

### 1. Build and Start the Proxy Server

```bash
# Build the proxy server
go build -o syfetch-proxy main.go

# Start the proxy server (default port 8080)
./syfetch-proxy -port 8080
```

#### Server Command-Line Options:
```bash
./syfetch-proxy -h
  -port int
        Port for the blind proxy server to listen on (default 8080)
  -host string
        Host address to bind to (default "0.0.0.0")
  -allow-private-ips
        Allow connections to private/loopback IPs (useful for local dev/testing; default false)
  -allowed-ports string
        Comma-separated list of allowed upstream ports (default "443,8443,80,8080")
  -dial-timeout int
        Upstream connection timeout in seconds (default 10)
  -idle-timeout int
        Connection idle timeout in seconds (default 60)
```

---

## 💻 Client Usage Examples

### JavaScript Browser Library ([`syfetch.js`](file:///home/chronos/syfetch/syfetch.js))
`syfetch` is a 100% standard `fetch()` drop-in replacement. Include `syfetch.js` in your frontend application or import it:

```html
<script src="syfetch.js"></script>
<script>
  // 1. Configure the proxy URL (defaults to ws://localhost:8080/ws)
  window.SYFETCH_URL = "ws://localhost:8080/ws";

  // 2. Direct drop-in usage
  async function loadData() {
    const res = await syfetch("https://cloudflare.com/cdn-cgi/trace", {
      headers: { "Authorization": "Bearer secret-token" }
    });

    console.log("Status:", res.status);
    console.log("Headers:", res.headers.get("content-type"));
    const data = await res.text();
    console.log("Data:", data);
  }

  // 3. Or globally patch window.fetch across your entire application
  syfetch.patchGlobalFetch();
  // Now standard fetch() calls bypass CORS and are E2EE protected!
  fetch("https://api.github.com/zen").then(r => r.text()).then(console.log);
</script>
```

### Python E2EE Client ([`client/syfetch.py`](file:///home/chronos/syfetch/client/syfetch.py))
Fetch any HTTPS target through the blind proxy with native SSL verification:

```bash
python3 client/syfetch.py https://cloudflare.com/cdn-cgi/trace --proxy-port 8080
```

### Go E2EE Client ([`client/syfetch.go`](file:///home/chronos/syfetch/client/syfetch.go))
```bash
go run client/syfetch.go -url https://cloudflare.com/cdn-cgi/trace -proxy ws://127.0.0.1:8080/ws
```

### Browser / Web Frontend Usage
In web browsers, raw TCP sockets are restricted by the browser sandbox. Web applications achieve end-to-end encryption through **syfetch** by using:
1. A WebSocket connection to the proxy: `ws://proxy.example.com/ws?target=api.target.com:443`
2. A client-side TLS engine (such as WebAssembly `rustls-wasm` or pure-JS TLS engine using WebCrypto).
3. Sending raw TLS records over the WebSocket. The browser sandbox verifies the certificate, decrypts responses locally, and completely hides all API tokens and headers from the proxy.

---

## 🧪 Running Automated Tests

```bash
go test -v ./...
```
All unit tests and integration tests verify CORS headers, SSRF protections, and end-to-end TLS payload encryption.
