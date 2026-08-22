#!/usr/bin/env python3
"""
syfetch.py - End-to-End Encrypted (E2EE) Client using Blind CORS Proxy

This client demonstrates how to make HTTPS requests through the blind CORS proxy
without allowing the proxy to inspect, decrypt, or MITM any headers, tokens, or body.

Architecture:
1. Client -> Proxy: Establishes a raw L4 binary tunnel (via WebSocket or HTTP CONNECT/Raw stream).
2. Client <-> Target Server: Completes TLS Handshake directly through the tunnel.
3. Client <-> Target Server: Transmits encrypted HTTP/1.1 or HTTP/2 frames.
4. Proxy only relays binary ciphertext frames (0x16 0x03 0x03 ...).
"""

import argparse
import socket
import ssl
import sys
from urllib.parse import urlparse

def blind_fetch(target_url: str, proxy_host: str = "127.0.0.1", proxy_port: int = 8080):
    parsed = urlparse(target_url)
    if parsed.scheme != "https":
        raise ValueError("Only HTTPS URLs can be end-to-end encrypted through the blind proxy")

    target_host = parsed.hostname
    target_port = parsed.port or 443
    path = parsed.path if parsed.path else "/"
    if parsed.query:
        path += f"?{parsed.query}"

    print(f"[*] Target: {target_host}:{target_port} (Path: {path})")
    print(f"[*] Connecting to Blind Proxy at {proxy_host}:{proxy_port}...")

    # Step 1: Connect to the Blind Proxy Server over TCP
    sock = socket.create_connection((proxy_host, proxy_port), timeout=10)

    # Step 2: Request raw blind tunnel to target host:port
    tunnel_req = (
        f"GET /raw?target={target_host}:{target_port} HTTP/1.1\r\n"
        f"Host: {proxy_host}:{proxy_port}\r\n"
        f"Connection: Upgrade\r\n"
        f"Upgrade: raw\r\n\r\n"
    )
    sock.sendall(tunnel_req.encode("utf-8"))

    # Read proxy response header (HTTP/1.1 200 Connection Established)
    resp_header = b""
    while b"\r\n\r\n" not in resp_header:
        chunk = sock.recv(1024)
        if not chunk:
            raise ConnectionError("Proxy closed connection unexpectedly")
        resp_header += chunk

    print(f"[+] Tunnel Established: {resp_header.split(b'\\r\\n')[0].decode('utf-8')}")
    print("[*] Performing TLS Handshake with Upstream Host through the Blind Proxy...")

    # Step 3: Wrap the socket with TLS directly to the target server
    # Note: The proxy is blind to this TLS handshake and cannot decrypt it!
    context = ssl.create_default_context()
    tls_sock = context.wrap_socket(sock, server_hostname=target_host)

    cipher_name, tls_version, secret_bits = tls_sock.cipher()
    print(f"[+] TLS Established: {tls_version} with cipher {cipher_name} ({secret_bits} bits)")
    print(f"[+] Peer Certificate Verified for: {target_host}")

    # Step 4: Send the HTTP Request over the Encrypted TLS Stream
    http_req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {target_host}\r\n"
        f"User-Agent: syfetch-e2ee-client/1.0\r\n"
        f"Accept: */*\r\n"
        f"Connection: close\r\n\r\n"
    )
    tls_sock.sendall(http_req.encode("utf-8"))

    # Step 5: Read and decrypt the response
    raw_response = b""
    while True:
        chunk = tls_sock.recv(4096)
        if not chunk:
            break
        raw_response += chunk

    tls_sock.close()
    return raw_response

def main():
    parser = argparse.ArgumentParser(description="syfetch: Blind CORS Proxy E2EE Client")
    parser.add_argument("url", nargs="?", default="https://cloudflare.com/cdn-cgi/trace", help="HTTPS URL to fetch")
    parser.add_argument("--proxy-host", default="127.0.0.1", help="Blind proxy host")
    parser.add_argument("--proxy-port", type=int, default=8080, help="Blind proxy port")
    args = parser.parse_args()

    try:
        response = blind_fetch(args.url, args.proxy_host, args.proxy_port)
        print("\n" + "="*50 + " DECRYPTED RESPONSE " + "="*50)
        # Separate headers and body
        if b"\r\n\r\n" in response:
            headers, body = response.split(b"\r\n\r\n", 1)
            print(headers.decode("utf-8", errors="replace"))
            print("\n--- BODY ---")
            print(body.decode("utf-8", errors="replace")[:1000])
        else:
            print(response.decode("utf-8", errors="replace")[:1000])
    except Exception as e:
        print(f"[-] Error: {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
