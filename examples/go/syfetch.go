package main

import (
	"bufio"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

func main() {
	targetURLStr := flag.String("url", "https://cloudflare.com/cdn-cgi/trace", "HTTPS URL to fetch end-to-end encrypted")
	proxyURLStr := flag.String("proxy", "ws://127.0.0.1:8080/ws", "WebSocket URL of the blind CORS proxy")
	mode := flag.String("mode", "ws", "Tunnel transport mode: 'ws' (WebSocket) or 'raw' (HTTP Hijacked stream)")
	flag.Parse()

	targetURL, err := url.Parse(*targetURLStr)
	if err != nil || targetURL.Scheme != "https" {
		log.Fatalf("Target URL must be a valid HTTPS URL (e.g. https://example.com/api)")
	}

	targetHost := targetURL.Hostname()
	targetPort := targetURL.Port()
	if targetPort == "" {
		targetPort = "443"
	}
	targetHostPort := net.JoinHostPort(targetHost, targetPort)

	path := targetURL.RequestURI()
	if path == "" {
		path = "/"
	}

	log.Printf("[*] Connecting via blind proxy to: %s", targetHostPort)

	var rawConn net.Conn
	if *mode == "ws" {
		wsTunnelURL := fmt.Sprintf("%s?target=%s", *proxyURLStr, url.QueryEscape(targetHostPort))
		log.Printf("[*] Dialing WebSocket tunnel at %s", wsTunnelURL)
		wsConn, _, err := websocket.DefaultDialer.Dial(wsTunnelURL, nil)
		if err != nil {
			log.Fatalf("WebSocket tunnel dial failed: %v", err)
		}
		defer wsConn.Close()
		rawConn = &wsConnAdapter{ws: wsConn}
	} else {
		// Raw HTTP stream mode
		parsedProxy, _ := url.Parse(*proxyURLStr)
		proxyHost := parsedProxy.Host
		if proxyHost == "" {
			proxyHost = "127.0.0.1:8080"
		}
		c, err := net.DialTimeout("tcp", proxyHost, 5*time.Second)
		if err != nil {
			log.Fatalf("Raw TCP dial failed: %v", err)
		}
		defer c.Close()

		reqStr := fmt.Sprintf("GET /raw?target=%s HTTP/1.1\r\nHost: %s\r\nUpgrade: raw\r\nConnection: Upgrade\r\n\r\n",
			targetHostPort, proxyHost)
		_, _ = c.Write([]byte(reqStr))

		// Read response
		reader := bufio.NewReader(c)
		statusLine, err := reader.ReadString('\n')
		if err != nil || !strings.Contains(statusLine, "200") {
			log.Fatalf("Raw tunnel failed: %s, err: %v", statusLine, err)
		}
		// Read headers until \r\n\r\n
		for {
			line, err := reader.ReadString('\n')
			if err != nil || strings.TrimSpace(line) == "" {
				break
			}
		}
		rawConn = c
	}

	log.Println("[+] Blind byte tunnel established. Starting Client-Side TLS Handshake...")

	// Perform TLS client handshake through the blind proxy
	tlsConfig := &tls.Config{
		ServerName: targetHost,
	}
	tlsConn := tls.Client(rawConn, tlsConfig)
	if err := tlsConn.Handshake(); err != nil {
		log.Fatalf("[-] TLS Handshake through blind proxy failed: %v", err)
	}
	defer tlsConn.Close()

	state := tlsConn.ConnectionState()
	log.Printf("[+] TLS Handshake Successful!")
	log.Printf("    - TLS Version: 0x%04x", state.Version)
	log.Printf("    - Cipher Suite: 0x%04x", state.CipherSuite)
	log.Printf("    - Server Name (SNI): %s", state.ServerName)
	log.Printf("    - Negotiated Protocol (ALPN): %s", state.NegotiatedProtocol)
	log.Printf("[+] Privacy Guaranteed: Proxy relayed only opaque TLS ciphertext and could not inspect plaintext.")

	// Send HTTP Request over the Encrypted TLS Connection
	httpReq := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: syfetch-go-client/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
		path, targetHost)
	_, err = tlsConn.Write([]byte(httpReq))
	if err != nil {
		log.Fatalf("Failed to send HTTP request: %v", err)
	}

	// Read decrypted HTTP response
	respReader := bufio.NewReader(tlsConn)
	httpResp, err := http.ReadResponse(respReader, nil)
	if err != nil {
		log.Fatalf("Failed to read HTTP response: %v", err)
	}
	defer httpResp.Body.Close()

	body, err := io.ReadAll(httpResp.Body)
	if err != nil {
		log.Fatalf("Failed to read response body: %v", err)
	}

	fmt.Println("\n" + strings.Repeat("=", 60))
	fmt.Printf("HTTP Status: %s\n", httpResp.Status)
	fmt.Println("Headers:")
	for k, v := range httpResp.Header {
		fmt.Printf("  %s: %s\n", k, strings.Join(v, ", "))
	}
	fmt.Println("\nBody Preview:")
	if len(body) > 1000 {
		fmt.Println(string(body[:1000]) + "\n... [truncated]")
	} else {
		fmt.Println(string(body))
	}
	fmt.Println(strings.Repeat("=", 60))
	os.Exit(0)
}

type wsConnAdapter struct {
	ws     *websocket.Conn
	reader io.Reader
}

func (c *wsConnAdapter) Read(b []byte) (n int, err error) {
	for {
		if c.reader != nil {
			n, err = c.reader.Read(b)
			if err == io.EOF {
				c.reader = nil
				if n > 0 {
					return n, nil
				}
				continue
			}
			return n, err
		}
		msgType, r, err := c.ws.NextReader()
		if err != nil {
			return 0, err
		}
		if msgType == websocket.BinaryMessage || msgType == websocket.TextMessage {
			c.reader = r
		}
	}
}

func (c *wsConnAdapter) Write(b []byte) (n int, err error) {
	err = c.ws.WriteMessage(websocket.BinaryMessage, b)
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *wsConnAdapter) Close() error                       { return c.ws.Close() }
func (c *wsConnAdapter) LocalAddr() net.Addr                { return c.ws.LocalAddr() }
func (c *wsConnAdapter) RemoteAddr() net.Addr               { return c.ws.RemoteAddr() }
func (c *wsConnAdapter) SetDeadline(t time.Time) error      { return nil }
func (c *wsConnAdapter) SetReadDeadline(t time.Time) error  { return nil }
func (c *wsConnAdapter) SetWriteDeadline(t time.Time) error { return nil }
