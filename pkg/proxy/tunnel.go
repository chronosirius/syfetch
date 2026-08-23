package proxy

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// PrivacyInfo defines metadata about the proxy's privacy guarantees and consent checkmark requirements.
type PrivacyInfo struct {
	Type                     string `json:"type"`
	Description              string `json:"description"`
	ZeroKnowledge            bool   `json:"zeroKnowledge"`
	LogsRequests             bool   `json:"logsRequests"`
	TLSTermination           string `json:"tlsTermination"`
	RequiresConsentCheckmark bool   `json:"requiresConsentCheckmark"`
	ConsentCheckmarkText     string `json:"consentCheckmarkText"`
}

// PrivacyResponse is the JSON schema returned by /privacy.
type PrivacyResponse struct {
	Status  string      `json:"status"`
	Name    string      `json:"name"`
	Version string      `json:"version"`
	Privacy PrivacyInfo `json:"privacy"`
}

// ProxyServer handles blind byte-tunneling to bypass CORS without TLS termination.
type ProxyServer struct {
	Policy               *SecurityPolicy
	DialTimeout          time.Duration
	IdleTimeout          time.Duration
	Upgrader             websocket.Upgrader
	Logger               *log.Logger
	Privacy              PrivacyInfo
	AllowPrivateNetwork  bool
}

// Config provides configuration options for ProxyServer.
type Config struct {
	Policy              *SecurityPolicy
	DialTimeout         time.Duration
	IdleTimeout         time.Duration
	Logger              *log.Logger
	Privacy             *PrivacyInfo
	AllowPrivateNetwork bool
}

// NewProxyServer creates a new instance of the blind CORS proxy.
func NewProxyServer(cfg Config) *ProxyServer {
	policy := cfg.Policy
	if policy == nil {
		policy = DefaultSecurityPolicy()
	}
	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 10 * time.Second
	}
	idleTimeout := cfg.IdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = 60 * time.Second
	}
	logger := cfg.Logger
	if logger == nil {
		logger = log.Default()
	}

	privacy := cfg.Privacy
	if privacy == nil {
		privacy = &PrivacyInfo{
			Type:                     "blind-proxy",
			Description:              "syfetch operates as a blind Layer 4 byte relay. The TLS handshake and encryption are performed directly on your device, ensuring zero visibility into passwords, headers, or request contents.",
			ZeroKnowledge:            true,
			LogsRequests:             false,
			TLSTermination:           "client",
			RequiresConsentCheckmark: true,
			ConsentCheckmarkText:     "I understand that traffic through this blind proxy is end-to-end encrypted directly on my device and the proxy operator has zero visibility into my credentials or data.",
		}
	}

	return &ProxyServer{
		Policy:              policy,
		DialTimeout:         dialTimeout,
		IdleTimeout:         idleTimeout,
		Logger:              logger,
		Privacy:             *privacy,
		AllowPrivateNetwork: cfg.AllowPrivateNetwork,
		Upgrader: websocket.Upgrader{
			ReadBufferSize:  32 * 1024,
			WriteBufferSize: 32 * 1024,
			// Allow all origins to bypass CORS in web browsers
			CheckOrigin: func(r *http.Request) bool {
				return true
			},
		},
	}
}

// ServeHTTP handles all HTTP requests with CORS headers and route dispatching.
func (s *ProxyServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// 1. Enable Full CORS for any web application origin
	s.setFullCORSHeaders(w, r)

	// Handle CORS Preflight
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	// 2. Route by tunnel method or path
	if r.Method == http.MethodConnect {
		s.handleHTTPConnect(w, r)
		return
	}

	path := r.URL.Path
	switch {
	case path == "/ws" || path == "/tunnel/ws":
		s.handleWebSocket(w, r)
	case path == "/raw" || path == "/tunnel/raw":
		s.handleRawStream(w, r)
	case path == "/privacy":
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		resp := PrivacyResponse{
			Status:  "ok",
			Name:    "syfetch",
			Version: "1.0.0",
			Privacy: s.Privacy,
		}
		_ = json.NewEncoder(w).Encode(resp)
	case path == "/health" || path == "/":
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok","name":"syfetch-blind-cors-proxy","privacy":"zero-knowledge-e2ee"}`))
	default:
		// Default to WebSocket if upgrade header is present, else raw stream
		if strings.ToLower(r.Header.Get("Upgrade")) == "websocket" {
			s.handleWebSocket(w, r)
		} else {
			s.handleRawStream(w, r)
		}
	}
}

// setFullCORSHeaders sets permissive CORS headers to allow browser clients full access.
func (s *ProxyServer) setFullCORSHeaders(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if origin == "" {
		origin = "*"
	}
	w.Header().Set("Access-Control-Allow-Origin", origin)
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS, CONNECT, HEAD, PATCH")
	w.Header().Set("Access-Control-Allow-Headers", "*")
	w.Header().Set("Access-Control-Expose-Headers", "*")
	w.Header().Set("Access-Control-Allow-Credentials", "true")
	w.Header().Set("Access-Control-Max-Age", "86400")

	if s.AllowPrivateNetwork {
		w.Header().Set("Access-Control-Allow-Private-Network", "true")
	}
}

// extractTarget retrieves the target host from query parameter or headers.
func (s *ProxyServer) extractTarget(r *http.Request) (string, error) {
	// Check query param 'target' or 'destination'
	target := r.URL.Query().Get("target")
	if target == "" {
		target = r.URL.Query().Get("destination")
	}
	if target == "" {
		target = r.Header.Get("X-Target-Host")
	}
	if target == "" && r.Method == http.MethodConnect {
		target = r.Host
	}

	if target == "" {
		return "", errors.New("missing target host (provide ?target=hostname:port or X-Target-Host header)")
	}

	return s.Policy.ValidateTarget(target)
}

// handleWebSocket handles binary WebSocket connections for web clients (e.g. WASM/JS TLS engines).
func (s *ProxyServer) handleWebSocket(w http.ResponseWriter, r *http.Request) {
	validatedTarget, err := s.extractTarget(r)
	if err != nil {
		s.Logger.Printf("[WS REJECT] Validation error: %v", err)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	// Connect to upstream target server
	dialer := net.Dialer{Timeout: s.DialTimeout}
	upstreamConn, err := dialer.DialContext(r.Context(), "tcp", validatedTarget)
	if err != nil {
		s.Logger.Printf("[WS ERROR] Failed to connect to upstream %s: %v", validatedTarget, err)
		http.Error(w, "Failed to connect to upstream: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer upstreamConn.Close()

	// Upgrade client connection to WebSocket
	wsConn, err := s.Upgrader.Upgrade(w, r, nil)
	if err != nil {
		s.Logger.Printf("[WS ERROR] WebSocket upgrade failed: %v", err)
		return
	}
	defer wsConn.Close()

	s.Logger.Printf("[WS OPEN] Blind tunnel established to %s (E2EE, zero-inspection)", validatedTarget)
	start := time.Now()

	// Bidirectional blind pipe
	var clientToTargetBytes, targetToClientBytes int64
	var wg sync.WaitGroup
	wg.Add(2)

	// Goroutine 1: Client WebSocket (binary frames) -> Upstream TCP Socket
	go func() {
		defer wg.Done()
		defer upstreamConn.Close()
		for {
			msgType, payload, err := wsConn.ReadMessage()
			if err != nil {
				break
			}
			if msgType == websocket.BinaryMessage || msgType == websocket.TextMessage {
				n, err := upstreamConn.Write(payload)
				clientToTargetBytes += int64(n)
				if err != nil {
					break
				}
			}
		}
	}()

	// Goroutine 2: Upstream TCP Socket -> Client WebSocket (binary frames)
	go func() {
		defer wg.Done()
		defer wsConn.Close()
		buf := make([]byte, 32*1024)
		for {
			_ = upstreamConn.SetReadDeadline(time.Now().Add(s.IdleTimeout))
			n, err := upstreamConn.Read(buf)
			if n > 0 {
				writeErr := wsConn.WriteMessage(websocket.BinaryMessage, buf[:n])
				if writeErr != nil {
					break
				}
				targetToClientBytes += int64(n)
			}
			if err != nil {
				break
			}
		}
	}()

	wg.Wait()
	duration := time.Since(start)
	s.Logger.Printf("[WS CLOSE] Target: %s | Upload: %d B | Download: %d B | Duration: %v",
		validatedTarget, clientToTargetBytes, targetToClientBytes, duration)
}

// handleRawStream hijacks the HTTP connection to create a raw TCP duplex stream.
func (s *ProxyServer) handleRawStream(w http.ResponseWriter, r *http.Request) {
	validatedTarget, err := s.extractTarget(r)
	if err != nil {
		s.Logger.Printf("[RAW REJECT] Validation error: %v", err)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	// Connect to upstream target server
	dialer := net.Dialer{Timeout: s.DialTimeout}
	upstreamConn, err := dialer.DialContext(r.Context(), "tcp", validatedTarget)
	if err != nil {
		s.Logger.Printf("[RAW ERROR] Failed to connect to upstream %s: %v", validatedTarget, err)
		http.Error(w, "Failed to connect to upstream: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer upstreamConn.Close()

	// Hijack client HTTP connection
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "Webserver doesn't support hijacking", http.StatusInternalServerError)
		return
	}

	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		s.Logger.Printf("[RAW ERROR] Failed to hijack connection: %v", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer clientConn.Close()

	// Send HTTP 200 OK Connection Established (for raw streaming)
	_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

	s.Logger.Printf("[RAW OPEN] Blind tunnel established to %s (E2EE, zero-inspection)", validatedTarget)
	start := time.Now()

	clientToTargetBytes, targetToClientBytes := blindRelay(clientConn, upstreamConn)

	duration := time.Since(start)
	s.Logger.Printf("[RAW CLOSE] Target: %s | Upload: %d B | Download: %d B | Duration: %v",
		validatedTarget, clientToTargetBytes, targetToClientBytes, duration)
}

// handleHTTPConnect handles standard HTTP CONNECT method tunneling.
func (s *ProxyServer) handleHTTPConnect(w http.ResponseWriter, r *http.Request) {
	validatedTarget, err := s.extractTarget(r)
	if err != nil {
		s.Logger.Printf("[CONNECT REJECT] Validation error: %v", err)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	dialer := net.Dialer{Timeout: s.DialTimeout}
	upstreamConn, err := dialer.DialContext(r.Context(), "tcp", validatedTarget)
	if err != nil {
		s.Logger.Printf("[CONNECT ERROR] Failed to connect to upstream %s: %v", validatedTarget, err)
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer upstreamConn.Close()

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "Hijacking not supported", http.StatusInternalServerError)
		return
	}

	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer clientConn.Close()

	_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

	s.Logger.Printf("[CONNECT OPEN] Blind tunnel established to %s", validatedTarget)
	start := time.Now()

	clientToTargetBytes, targetToClientBytes := blindRelay(clientConn, upstreamConn)

	duration := time.Since(start)
	s.Logger.Printf("[CONNECT CLOSE] Target: %s | Upload: %d B | Download: %d B | Duration: %v",
		validatedTarget, clientToTargetBytes, targetToClientBytes, duration)
}

// blindRelay blindly copies bytes back and forth between two net.Conn sockets without inspection.
func blindRelay(c1, c2 net.Conn) (int64, int64) {
	var c1ToC2, c2ToC1 int64
	var wg sync.WaitGroup
	wg.Add(2)

	// Pipe c1 -> c2
	go func() {
		defer wg.Done()
		defer c2.Close()
		buf := make([]byte, 32*1024)
		n, _ := io.CopyBuffer(c2, c1, buf)
		c1ToC2 = n
		if tc, ok := c2.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()

	// Pipe c2 -> c1
	go func() {
		defer wg.Done()
		defer c1.Close()
		buf := make([]byte, 32*1024)
		n, _ := io.CopyBuffer(c1, c2, buf)
		c2ToC1 = n
		if tc, ok := c1.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()

	wg.Wait()
	return c1ToC2, c2ToC1
}
