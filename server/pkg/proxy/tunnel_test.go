package proxy

import (
	"bufio"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// generateTestTLSCert creates a self-signed TLS cert for in-memory HTTPS test servers.
func generateTestTLSCert() (tls.Certificate, *x509.CertPool, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return tls.Certificate{}, nil, err
	}

	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization: []string{"Syfetch Test Corp"},
			CommonName:   "127.0.0.1",
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, nil, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})

	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, nil, err
	}

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)

	return tlsCert, pool, nil
}

func TestE2EETLSTunnelWebSocket(t *testing.T) {
	tlsCert, rootCAs, err := generateTestTLSCert()
	if err != nil {
		t.Fatalf("failed to generate TLS cert: %v", err)
	}

	secretPayload := "SECRET_PLAINTEXT_E2EE_WEBSOCKET_12345"
	targetServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(secretPayload))
	}))
	targetServer.TLS = &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
	}
	targetServer.StartTLS()
	defer targetServer.Close()

	targetURL, _ := url.Parse(targetServer.URL)
	targetHostPort := targetURL.Host

	// Start Proxy Server with AllowPrivateIPs=true for local loopback testing
	proxySrv := NewProxyServer(ProxyServerConfig{
		Policy: &SecurityPolicy{
			AllowPrivateIPs: true,
			AllowAllPorts:   true, // ephemeral test ports
		},
		Tracker: NewConnectionTracker(100, 10),
	})
	proxyHttpServer := httptest.NewServer(proxySrv)
	defer proxyHttpServer.Close()

	proxyURL, _ := url.Parse(proxyHttpServer.URL)
	wsURL := fmt.Sprintf("ws://%s/ws?target=%s", proxyURL.Host, targetHostPort)

	// Connect to Proxy via WebSocket
	wsConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("failed to connect ws to proxy: %v", err)
	}
	defer wsConn.Close()

	// Wrap WebSocket connection as net.Conn
	clientConn := &wsNetConn{ws: wsConn}

	// Perform TLS Client Handshake through the blind proxy stream
	tlsClientConfig := &tls.Config{
		ServerName: "127.0.0.1",
		RootCAs:    rootCAs,
	}
	tlsClientConn := tls.Client(clientConn, tlsClientConfig)
	err = tlsClientConn.Handshake()
	if err != nil {
		t.Fatalf("TLS Handshake through blind proxy failed: %v", err)
	}
	defer tlsClientConn.Close()

	// Send HTTP GET over the encrypted TLS stream
	reqStr := "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
	if _, err := tlsClientConn.Write([]byte(reqStr)); err != nil {
		t.Fatalf("failed to write HTTP request over TLS: %v", err)
	}

	// Read decrypted response from TLS stream
	respReader := bufio.NewReader(tlsClientConn)
	httpResp, err := http.ReadResponse(respReader, nil)
	if err != nil {
		t.Fatalf("failed to read HTTP response from TLS: %v", err)
	}
	defer httpResp.Body.Close()

	bodyBytes, err := io.ReadAll(httpResp.Body)
	if err != nil {
		t.Fatalf("failed to read response body: %v", err)
	}

	if string(bodyBytes) != secretPayload {
		t.Fatalf("expected payload %q, got %q", secretPayload, string(bodyBytes))
	}
}

func TestE2EETLSTunnelRawStream(t *testing.T) {
	tlsCert, rootCAs, err := generateTestTLSCert()
	if err != nil {
		t.Fatalf("failed to generate TLS cert: %v", err)
	}

	secretPayload := "SECRET_PLAINTEXT_E2EE_RAW_STREAM_67890"
	targetServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(secretPayload))
	}))
	targetServer.TLS = &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
	}
	targetServer.StartTLS()
	defer targetServer.Close()

	targetURL, _ := url.Parse(targetServer.URL)
	targetHostPort := targetURL.Host

	proxySrv := NewProxyServer(ProxyServerConfig{
		Policy: &SecurityPolicy{
			AllowPrivateIPs: true,
			AllowAllPorts:   true, // ephemeral test ports
		},
		Tracker: NewConnectionTracker(100, 10),
	})
	proxyHttpServer := httptest.NewServer(proxySrv)
	defer proxyHttpServer.Close()

	// Connect TCP socket directly to proxy server
	rawConn, err := net.Dial("tcp", proxyHttpServer.Listener.Addr().String())
	if err != nil {
		t.Fatalf("failed to dial proxy server: %v", err)
	}
	defer rawConn.Close()

	// Send Raw Tunnel request: GET /raw?target=...
	reqStr := fmt.Sprintf("GET /raw?target=%s HTTP/1.1\r\nHost: %s\r\n\r\n", targetHostPort, targetHostPort)
	if _, err := rawConn.Write([]byte(reqStr)); err != nil {
		t.Fatalf("failed to send raw tunnel request: %v", err)
	}

	// Read HTTP 200 Connection Established response
	reader := bufio.NewReader(rawConn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatalf("failed to read proxy response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected status 200, got %d", resp.StatusCode)
	}

	// Now run TLS Client over the established raw connection
	tlsClientConfig := &tls.Config{
		ServerName: "127.0.0.1",
		RootCAs:    rootCAs,
	}
	tlsConn := tls.Client(rawConn, tlsClientConfig)
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("TLS Handshake over raw stream failed: %v", err)
	}
	defer tlsConn.Close()

	// Send HTTP GET over TLS
	httpReq := "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
	if _, err := tlsConn.Write([]byte(httpReq)); err != nil {
		t.Fatalf("failed to write over TLS: %v", err)
	}

	tlsReader := bufio.NewReader(tlsConn)
	httpResp, err := http.ReadResponse(tlsReader, nil)
	if err != nil {
		t.Fatalf("failed to read response: %v", err)
	}
	defer httpResp.Body.Close()

	body, err := io.ReadAll(httpResp.Body)
	if err != nil {
		t.Fatalf("failed to read body: %v", err)
	}

	if string(body) != secretPayload {
		t.Fatalf("expected payload %q, got %q", secretPayload, string(body))
	}
}

func TestE2EETLSTunnelCONNECT(t *testing.T) {
	tlsCert, rootCAs, err := generateTestTLSCert()
	if err != nil {
		t.Fatalf("failed to generate TLS cert: %v", err)
	}

	secretPayload := "SECRET_PLAINTEXT_E2EE_CONNECT_54321"
	targetServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(secretPayload))
	}))
	targetServer.TLS = &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
	}
	targetServer.StartTLS()
	defer targetServer.Close()

	targetURL, _ := url.Parse(targetServer.URL)
	targetHostPort := targetURL.Host

	proxySrv := NewProxyServer(ProxyServerConfig{
		Policy: &SecurityPolicy{
			AllowPrivateIPs: true,
			AllowAllPorts:   true, // ephemeral test ports
		},
		Tracker: NewConnectionTracker(100, 10),
	})
	proxyHttpServer := httptest.NewServer(proxySrv)
	defer proxyHttpServer.Close()

	rawConn, err := net.Dial("tcp", proxyHttpServer.Listener.Addr().String())
	if err != nil {
		t.Fatalf("failed to dial proxy server: %v", err)
	}
	defer rawConn.Close()

	// Send HTTP CONNECT request
	connectReq := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetHostPort, targetHostPort)
	if _, err := rawConn.Write([]byte(connectReq)); err != nil {
		t.Fatalf("failed to write CONNECT request: %v", err)
	}

	reader := bufio.NewReader(rawConn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatalf("failed to read CONNECT response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected status 200, got %d", resp.StatusCode)
	}

	// TLS handshake over CONNECT tunnel
	tlsClientConfig := &tls.Config{
		ServerName: "127.0.0.1",
		RootCAs:    rootCAs,
	}
	tlsConn := tls.Client(rawConn, tlsClientConfig)
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("TLS Handshake over CONNECT tunnel failed: %v", err)
	}
	defer tlsConn.Close()

	httpReq := "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
	if _, err := tlsConn.Write([]byte(httpReq)); err != nil {
		t.Fatalf("failed to write over TLS: %v", err)
	}

	tlsReader := bufio.NewReader(tlsConn)
	httpResp, err := http.ReadResponse(tlsReader, nil)
	if err != nil {
		t.Fatalf("failed to read response: %v", err)
	}
	defer httpResp.Body.Close()

	body, err := io.ReadAll(httpResp.Body)
	if err != nil {
		t.Fatalf("failed to read body: %v", err)
	}

	if string(body) != secretPayload {
		t.Fatalf("expected payload %q, got %q", secretPayload, string(body))
	}
}

func TestWebSocketReadLimitEnforced(t *testing.T) {
	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	defer targetListener.Close()

	go func() {
		for {
			conn, err := targetListener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()

	proxySrv := NewProxyServer(ProxyServerConfig{
		Policy: &SecurityPolicy{
			AllowPrivateIPs: true,
			AllowAllPorts:   true, // ephemeral test ports
		},
		ReadLimitBytes: 4096, // 4KB limit
	})
	ts := httptest.NewServer(proxySrv)
	defer ts.Close()

	proxyURL, _ := url.Parse(ts.URL)
	wsURL := fmt.Sprintf("ws://%s/ws?target=%s", proxyURL.Host, targetListener.Addr().String())

	wsConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("failed to connect ws to proxy: %v", err)
	}
	defer wsConn.Close()

	// Send oversized payload (8KB > 4KB limit)
	oversizedPayload := make([]byte, 8192)
	err = wsConn.WriteMessage(websocket.BinaryMessage, oversizedPayload)
	if err != nil {
		t.Fatalf("write message failed: %v", err)
	}

	// Server should close connection due to frame read limit exceeded
	_, _, err = wsConn.ReadMessage()
	if err == nil {
		t.Fatalf("expected read error due to read limit exceeded, got nil")
	}
}

func TestBufferPoolRaceSafety(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				bufPtr := acquireBuffer()
				buf := *bufPtr
				if len(buf) != DefaultBufferSize {
					t.Errorf("buffer size mismatch: %d", len(buf))
				}
				buf[0] = byte(j % 255)
				releaseBuffer(bufPtr)
			}
		}()
	}
	wg.Wait()
}

func TestPrivacyEndpoint(t *testing.T) {
	srv := NewProxyServer(ProxyServerConfig{
		Privacy: &PrivacyInfo{
			Type:                     "blind-proxy",
			Description:              "Custom privacy description",
			ZeroKnowledge:            true,
			LogsRequests:             false,
			TLSTermination:           "client",
			RequiresConsentCheckmark: true,
			ConsentCheckmarkText:     "I accept custom privacy terms.",
		},
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	res, err := http.Get(ts.URL + "/privacy")
	if err != nil {
		t.Fatalf("Failed to GET /privacy: %v", err)
	}
	defer res.Body.Close()

	if res.StatusCode != http.StatusOK {
		t.Fatalf("Expected 200 OK, got %d", res.StatusCode)
	}

	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("Failed to read body: %v", err)
	}

	if !strings.Contains(string(body), "Custom privacy description") {
		t.Fatalf("Expected body to contain description, got: %s", string(body))
	}
	if !strings.Contains(string(body), "requiresConsentCheckmark") {
		t.Fatalf("Expected body to contain requiresConsentCheckmark, got: %s", string(body))
	}
	if !strings.Contains(string(body), "binary_sha256") {
		t.Fatalf("Expected body to contain binary_sha256, got: %s", string(body))
	}
	if !strings.Contains(string(body), "source_code_url") {
		t.Fatalf("Expected body to contain source_code_url, got: %s", string(body))
	}
	if !strings.Contains(string(body), "https://github.com/chronosirius/syfetch") {
		t.Fatalf("Expected body to contain source code repo URL, got: %s", string(body))
	}
}

func TestHealthEndpoint(t *testing.T) {
	srv := NewProxyServer(ProxyServerConfig{})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	res, err := http.Get(ts.URL + "/health")
	if err != nil {
		t.Fatalf("Failed to GET /health: %v", err)
	}
	defer res.Body.Close()

	if res.StatusCode != http.StatusOK {
		t.Fatalf("Expected 200 OK, got %d", res.StatusCode)
	}
}

func TestProxyServerAuthEnforcement(t *testing.T) {
	// A local upstream, so this test exercises authentication rather than the
	// availability of a third-party host. Dialling a real internet address here made the
	// test depend on DNS and on a 10s dial timeout, for no gain: authentication is
	// enforced before the target is ever resolved.
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		for {
			c, err := upstream.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	target := upstream.Addr().String()

	srv := NewProxyServer(ProxyServerConfig{
		AuthPolicy: AuthPolicy{
			Enabled:       true,
			AllowedTokens: []string{"test-token-123"},
		},
		Policy: &SecurityPolicy{AllowPrivateIPs: true, AllowAllPorts: true},
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	client := &http.Client{Timeout: 10 * time.Second}

	// 1. Missing auth -> 401
	req, _ := http.NewRequest("GET", ts.URL+"/ws?target="+target, nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized, got %d", resp.StatusCode)
	}

	// 2. Valid Bearer auth -> passes the auth check
	req2, _ := http.NewRequest("GET", ts.URL+"/raw?target="+target, nil)
	req2.Header.Set("Authorization", "Bearer test-token-123")
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode == http.StatusUnauthorized {
		t.Fatalf("expected request to pass auth check, got 401")
	}
}

func TestProxyServerRateLimitingEnforcement(t *testing.T) {
	rateLimiter := NewTokenBucketLimiter(1.0, 1, 1*time.Minute)
	defer rateLimiter.Close()

	srv := NewProxyServer(ProxyServerConfig{
		RateLimiter: rateLimiter,
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// 1st request succeeds or reaches handler
	resp1, err := http.Get(ts.URL + "/health")
	if err != nil {
		t.Fatalf("request 1 failed: %v", err)
	}
	defer resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", resp1.StatusCode)
	}

	// 2nd request immediately throttled -> 429
	resp2, err := http.Get(ts.URL + "/health")
	if err != nil {
		t.Fatalf("request 2 failed: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 Too Many Requests, got %d", resp2.StatusCode)
	}
	if resp2.Header.Get("Retry-After") == "" {
		t.Errorf("expected Retry-After header on 429 response")
	}
}

// wsNetConn wraps a *websocket.Conn to satisfy the standard net.Conn interface
type wsNetConn struct {
	ws     *websocket.Conn
	reader io.Reader
}

func (c *wsNetConn) Read(b []byte) (n int, err error) {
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

func (c *wsNetConn) Write(b []byte) (n int, err error) {
	err = c.ws.WriteMessage(websocket.BinaryMessage, b)
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *wsNetConn) Close() error                       { return c.ws.Close() }
func (c *wsNetConn) LocalAddr() net.Addr                { return c.ws.LocalAddr() }
func (c *wsNetConn) RemoteAddr() net.Addr               { return c.ws.RemoteAddr() }
func (c *wsNetConn) SetDeadline(t time.Time) error      { return nil }
func (c *wsNetConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *wsNetConn) SetWriteDeadline(t time.Time) error { return nil }

func TestRelayDuplex_HalfClose(t *testing.T) {
	// Start upstream server that reads client request until EOF, then responds with 64KB payload.
	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen target: %v", err)
	}
	defer targetListener.Close()

	expectedResponse := make([]byte, 64*1024)
	for i := range expectedResponse {
		expectedResponse[i] = byte(i % 251)
	}

	go func() {
		conn, err := targetListener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		// Read client request until EOF
		reqBuf := make([]byte, 512)
		for {
			_, err := conn.Read(reqBuf)
			if err != nil {
				break
			}
		}

		// Small delay to ensure client half-close has processed
		time.Sleep(30 * time.Millisecond)

		// Send full response payload
		_, _ = conn.Write(expectedResponse)
	}()

	// Start proxy listener
	proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen proxy: %v", err)
	}
	defer proxyListener.Close()

	go func() {
		clientConn, err := proxyListener.Accept()
		if err != nil {
			return
		}
		defer clientConn.Close()

		targetConn, err := net.Dial("tcp", targetListener.Addr().String())
		if err != nil {
			return
		}
		defer targetConn.Close()

		relayDuplex(clientConn, targetConn, 5*time.Second, 5*time.Second)
	}()

	// Connect client to proxy
	c, err := net.Dial("tcp", proxyListener.Addr().String())
	if err != nil {
		t.Fatalf("failed to dial proxy: %v", err)
	}
	defer c.Close()

	// Client sends request and performs TCP half-close
	if _, err := c.Write([]byte("POST /upload HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello")); err != nil {
		t.Fatalf("failed to write client request: %v", err)
	}

	tcpConn, ok := c.(*net.TCPConn)
	if !ok {
		t.Fatalf("client connection is not *net.TCPConn")
	}
	if err := tcpConn.CloseWrite(); err != nil {
		t.Fatalf("failed to CloseWrite: %v", err)
	}

	// Read full response back
	received, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("failed to read response: %v", err)
	}

	if len(received) != len(expectedResponse) {
		t.Fatalf("response truncated: got %d bytes, expected %d bytes", len(received), len(expectedResponse))
	}

	for i := range received {
		if received[i] != expectedResponse[i] {
			t.Fatalf("byte mismatch at index %d: got %d, expected %d", i, received[i], expectedResponse[i])
		}
	}
}
