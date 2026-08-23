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
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// generateTestTLSCert creates a self-signed TLS cert for in-memory HTTPS test server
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

func TestCORSPreflightAndHeaders(t *testing.T) {
	// 1. Default (AllowPrivateNetwork: false)
	proxySrv := NewProxyServer(Config{})

	req := httptest.NewRequest(http.MethodOptions, "/ws", nil)
	req.Header.Set("Origin", "https://app.example.com")
	req.Header.Set("Access-Control-Request-Method", "GET")
	rec := httptest.NewRecorder()

	proxySrv.ServeHTTP(rec, req)

	res := rec.Result()
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("expected status 204, got %d", res.StatusCode)
	}

	if res.Header.Get("Access-Control-Allow-Origin") != "https://app.example.com" {
		t.Errorf("incorrect CORS allow origin: %s", res.Header.Get("Access-Control-Allow-Origin"))
	}
	if res.Header.Get("Access-Control-Allow-Methods") == "" {
		t.Errorf("missing CORS allow methods")
	}
	if res.Header.Get("Access-Control-Allow-Private-Network") != "" {
		t.Errorf("expected no Access-Control-Allow-Private-Network header by default")
	}

	// 2. Enabled (AllowPrivateNetwork: true)
	pnaSrv := NewProxyServer(Config{AllowPrivateNetwork: true})
	rec2 := httptest.NewRecorder()
	pnaSrv.ServeHTTP(rec2, req)
	res2 := rec2.Result()
	if res2.Header.Get("Access-Control-Allow-Private-Network") != "true" {
		t.Errorf("expected Access-Control-Allow-Private-Network: true, got %s", res2.Header.Get("Access-Control-Allow-Private-Network"))
	}
}

func TestSSRFProtection(t *testing.T) {
	policy := DefaultSecurityPolicy() // Blocks private/loopback IPs

	// 1. Loopback IP
	_, err := policy.ValidateTarget("127.0.0.1:443")
	if err == nil || !strings.Contains(err.Error(), "restricted IP") {
		t.Errorf("expected SSRF block for 127.0.0.1, got %v", err)
	}

	// 2. Private IP 10.0.0.1
	_, err = policy.ValidateTarget("10.0.0.1:443")
	if err == nil || !strings.Contains(err.Error(), "restricted IP") {
		t.Errorf("expected SSRF block for 10.0.0.1, got %v", err)
	}

	// 3. Cloud Metadata IP 169.254.169.254
	_, err = policy.ValidateTarget("169.254.169.254:443")
	if err == nil || !strings.Contains(err.Error(), "restricted IP") {
		t.Errorf("expected SSRF block for 169.254.169.254, got %v", err)
	}

	// 4. Disallowed port
	_, err = policy.ValidateTarget("example.com:22")
	if err == nil || !strings.Contains(err.Error(), "port 22 is not allowed") {
		t.Errorf("expected disallowed port error for port 22, got %v", err)
	}
}

func TestEndToEndEncryptedWebSocketTunnel(t *testing.T) {
	// 1. Setup mock HTTPS target server with private payload
	tlsCert, rootCAs, err := generateTestTLSCert()
	if err != nil {
		t.Fatalf("failed to generate TLS cert: %v", err)
	}

	secretPayload := "SECRET_PLAINTEXT_DATA_ZERO_MITM_CONFIRMED_12345"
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

	// 2. Setup Blind Proxy Server (allowing loopback for this test)
	proxySrv := NewProxyServer(Config{
		Policy: &SecurityPolicy{
			AllowPrivateIPs: true,
			AllowedPorts:    map[int]bool{},
		},
	})
	proxyHttpServer := httptest.NewServer(proxySrv)
	defer proxyHttpServer.Close()

	proxyURL, _ := url.Parse(proxyHttpServer.URL)
	wsURL := fmt.Sprintf("ws://%s/ws?target=%s", proxyURL.Host, targetHostPort)

	// 3. Client connects to Proxy via WebSocket
	wsConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("failed to connect ws to proxy: %v", err)
	}
	defer wsConn.Close()

	// 4. Wrap WebSocket connection as a net.Conn
	clientConn := &wsNetConn{ws: wsConn}

	// 5. Perform TLS Client Handshake directly through the blind proxy stream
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

	// 6. Send HTTP GET over the encrypted TLS stream
	reqStr := "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
	_, err = tlsClientConn.Write([]byte(reqStr))
	if err != nil {
		t.Fatalf("failed to write HTTP request over TLS: %v", err)
	}

	// 7. Read decrypted response from TLS stream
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
		t.Fatalf("expected payload '%s', got '%s'", secretPayload, string(bodyBytes))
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

func TestPrivacyEndpoint(t *testing.T) {
	srv := NewProxyServer(Config{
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
}
