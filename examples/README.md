# syfetch Examples and Demonstrations

This directory contains reference implementations and standalone client examples for the `syfetch` blind CORS proxy architecture.

## Directory Layout

- **`browser/`**: Interactive web browser demonstrations.
  - `index.html`: Live interactive tester UI for making end-to-end encrypted CORS-free requests.
  - `browser_demo.html`: Visual architectural walkthrough explaining the zero-knowledge Layer 4 byte relay model.
- **`go/`**: Standalone Go CLI client.
  - `syfetch.go`: Demonstrates performing a direct client-side TLS 1.3 handshake through the proxy using Go's `crypto/tls`.
- **`python/`**: Standalone Python CLI client.
  - `syfetch.py`: Demonstrates performing a direct client-side TLS handshake through the proxy using Python's standard library `ssl` and `socket`.

## Running the Examples

### 1. Browser Demos
Start the proxy server first:
```bash
cd server
go run ./cmd/syfetch-proxy
```
Then serve the `examples/browser/` directory with any static file server:
```bash
npx serve examples/browser
# or
python -m http.server 3000 --directory examples/browser
```
Open `http://localhost:3000/index.html` or `http://localhost:3000/browser_demo.html` in your browser.

### 2. Go Client Example
Ensure the proxy server is running, then execute:
```bash
cd examples/go
go run syfetch.go -url https://cloudflare.com/cdn-cgi/trace -proxy ws://127.0.0.1:8080/ws
```

### 3. Python Client Example
Ensure the proxy server is running, then execute:
```bash
python examples/python/syfetch.py https://cloudflare.com/cdn-cgi/trace --proxy-host 127.0.0.1 --proxy-port 8080
```
