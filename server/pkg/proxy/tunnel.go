package proxy

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const DefaultBufferSize = 32 * 1024

var byteBufferPool = sync.Pool{
	New: func() any {
		b := make([]byte, DefaultBufferSize)
		return &b
	},
}

func acquireBuffer() *[]byte {
	return byteBufferPool.Get().(*[]byte)
}

func releaseBuffer(b *[]byte) {
	if b != nil && len(*b) == DefaultBufferSize {
		byteBufferPool.Put(b)
	}
}

// PrivacyInfo defines metadata about the proxy's privacy guarantees and consent checkmark requirements.
type PrivacyInfo struct {
	Type                     string `json:"type"`
	Description              string `json:"description"`
	ZeroKnowledge            bool   `json:"zeroKnowledge"`
	LogsRequests             bool   `json:"logsRequests"`
	TLSTermination           string `json:"tlsTermination"`
	RequiresConsentCheckmark bool   `json:"requiresConsentCheckmark"`
	ConsentCheckmarkText     string `json:"consentCheckmarkText"`
	BinarySHA256             string `json:"binary_sha256"`
	BinarySha256             string `json:"binarySha256,omitempty"`
	SourceCodeURL            string `json:"source_code_url"`
	SourceCodeUrl            string `json:"sourceCodeUrl,omitempty"`
}

// PrivacyResponse is the JSON schema returned by /privacy.
type PrivacyResponse struct {
	Status        string      `json:"status"`
	Name          string      `json:"name"`
	Version       string      `json:"version"`
	BinarySHA256  string      `json:"binary_sha256"`
	BinarySha256  string      `json:"binarySha256,omitempty"`
	SourceCodeURL string      `json:"source_code_url"`
	SourceCodeUrl string      `json:"sourceCodeUrl,omitempty"`
	Privacy       PrivacyInfo `json:"privacy"`
}

// ProxyServer handles blind byte-tunneling to bypass CORS without TLS termination.
type ProxyServer struct {
	Policy                *SecurityPolicy
	AuthPolicy            AuthPolicy
	OriginValidator       *OriginValidator
	RateLimiter           *TokenBucketLimiter
	Tracker               *ConnectionTracker
	DialTimeout           time.Duration
	IdleTimeout           time.Duration
	ReadLimitBytes        int64
	BufferSizeBytes       int
	Upgrader              websocket.Upgrader
	Logger                *log.Logger
	Privacy               PrivacyInfo
	AllowPrivateNetwork   bool
	TrustForwardedHeaders bool
	// TrustedProxies restricts which peers may set forwarded headers. When nil and
	// TrustForwardedHeaders is set, the legacy trust-everyone behaviour applies.
	TrustedProxies []netip.Prefix
}

// ProxyServerConfig provides configuration options for ProxyServer.
type ProxyServerConfig struct {
	Policy                *SecurityPolicy
	AuthPolicy            AuthPolicy
	OriginValidator       *OriginValidator
	RateLimiter           *TokenBucketLimiter
	Tracker               *ConnectionTracker
	DialTimeout           time.Duration
	IdleTimeout           time.Duration
	ReadLimitBytes        int64
	BufferSizeBytes       int
	AllowPrivateNetwork   bool
	TrustForwardedHeaders bool
	TrustedProxies        []netip.Prefix
	Privacy               *PrivacyInfo
	Logger                *log.Logger
}

// NewProxyServer creates a new instance of the blind CORS proxy.
func NewProxyServer(cfg ProxyServerConfig) *ProxyServer {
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
	readLimit := cfg.ReadLimitBytes
	if readLimit <= 0 {
		readLimit = 10 * 1024 * 1024 // 10 MB
	}
	bufSize := cfg.BufferSizeBytes
	if bufSize <= 0 {
		bufSize = DefaultBufferSize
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
			BinarySHA256:             ComputeBinarySHA256(),
			SourceCodeURL:            "https://github.com/chronosirius/syfetch",
		}
	}
	if privacy.BinarySHA256 == "" {
		privacy.BinarySHA256 = ComputeBinarySHA256()
	}
	if privacy.BinarySha256 == "" {
		privacy.BinarySha256 = privacy.BinarySHA256
	}
	if privacy.SourceCodeURL == "" {
		privacy.SourceCodeURL = "https://github.com/chronosirius/syfetch"
	}
	if privacy.SourceCodeUrl == "" {
		privacy.SourceCodeUrl = privacy.SourceCodeURL
	}

	originVal := cfg.OriginValidator
	if originVal == nil {
		originVal = NewOriginValidator([]string{"*"}, true, 86400)
	}

	srv := &ProxyServer{
		Policy:                policy,
		AuthPolicy:            cfg.AuthPolicy,
		OriginValidator:       originVal,
		RateLimiter:           cfg.RateLimiter,
		Tracker:               cfg.Tracker,
		DialTimeout:           dialTimeout,
		IdleTimeout:           idleTimeout,
		ReadLimitBytes:        readLimit,
		BufferSizeBytes:       bufSize,
		Logger:                logger,
		Privacy:               *privacy,
		AllowPrivateNetwork:   cfg.AllowPrivateNetwork,
		TrustForwardedHeaders: cfg.TrustForwardedHeaders,
		TrustedProxies:        cfg.TrustedProxies,
	}

	srv.Upgrader = websocket.Upgrader{
		ReadBufferSize:  bufSize,
		WriteBufferSize: bufSize,
		CheckOrigin: func(r *http.Request) bool {
			return srv.OriginValidator.IsOriginAllowed(r.Header.Get("Origin"))
		},
	}

	return srv
}

// ServeHTTP handles all HTTP requests with CORS headers and route dispatching.
func (s *ProxyServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// 1. Check Server Shutdown State
	if s.Tracker != nil && s.Tracker.isShuttingDown.Load() {
		http.Error(w, "Server is shutting down", http.StatusServiceUnavailable)
		return
	}

	clientIP := s.clientIP(r)

	// 2. Rate Limiting Check
	if s.RateLimiter != nil {
		allowed, retryAfter := s.RateLimiter.Allow(clientIP)
		if !allowed {
			w.Header().Set("Retry-After", fmt.Sprintf("%d", int(retryAfter.Seconds())))
			w.Header().Set("X-RateLimit-Remaining", "0")
			http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
			return
		}
	}

	// 3. Concurrency Limits Check
	if s.Tracker != nil {
		if s.Tracker.maxConnections > 0 && s.Tracker.TotalCount() >= s.Tracker.maxConnections {
			http.Error(w, ErrMaxConnectionsReached.Error(), http.StatusServiceUnavailable)
			return
		}
		if s.Tracker.maxPerIP > 0 && s.Tracker.CountByIP(clientIP) >= s.Tracker.maxPerIP {
			http.Error(w, ErrMaxConnectionsPerIPReached.Error(), http.StatusTooManyRequests)
			return
		}
	}

	// 4. CORS & Origin Validation
	if s.OriginValidator != nil {
		if !s.OriginValidator.SetCORSHeaders(w, r, s.AllowPrivateNetwork) {
			http.Error(w, "Forbidden origin", http.StatusForbidden)
			return
		}
	} else {
		s.setFullCORSHeaders(w, r)
	}

	// Handle CORS Preflight
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	// 5. Route by path or method
	path := r.URL.Path
	if path == "/privacy" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		resp := PrivacyResponse{
			Status:        "ok",
			Name:          "syfetch",
			Version:       "1.0.0",
			BinarySHA256:  s.Privacy.BinarySHA256,
			BinarySha256:  s.Privacy.BinarySHA256,
			SourceCodeURL: s.Privacy.SourceCodeURL,
			SourceCodeUrl: s.Privacy.SourceCodeURL,
			Privacy:       s.Privacy,
		}
		_ = json.NewEncoder(w).Encode(resp)
		return
	}

	if path == "/health" || (path == "/" && r.Method == http.MethodGet && strings.ToLower(r.Header.Get("Upgrade")) != "websocket") {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok","name":"syfetch-blind-cors-proxy","privacy":"zero-knowledge-e2ee"}`))
		return
	}

	// 6. Caller Authentication Check for Tunnel Endpoints
	if err := s.AuthPolicy.AuthenticateRequest(r); err != nil {
		w.Header().Set("WWW-Authenticate", `Bearer realm="syfetch"`)
		if r.Method == http.MethodConnect {
			w.Header().Set("Proxy-Authenticate", `Bearer realm="syfetch"`)
			http.Error(w, "Proxy Authentication Required: "+err.Error(), http.StatusProxyAuthRequired)
		} else {
			http.Error(w, "Unauthorized: "+err.Error(), http.StatusUnauthorized)
		}
		return
	}

	// 7. Route to appropriate tunnel handler
	if r.Method == http.MethodConnect {
		s.handleHTTPConnect(w, r, clientIP)
		return
	}

	switch {
	case path == "/ws" || path == "/tunnel/ws":
		s.handleWebSocket(w, r, clientIP)
	case path == "/raw" || path == "/tunnel/raw":
		s.handleRawStream(w, r, clientIP)
	default:
		if strings.ToLower(r.Header.Get("Upgrade")) == "websocket" {
			s.handleWebSocket(w, r, clientIP)
		} else {
			s.handleRawStream(w, r, clientIP)
		}
	}
}

// clientIP resolves the address used for rate limiting and per-IP connection caps,
// honouring forwarded headers only from a trusted peer.
func (s *ProxyServer) clientIP(r *http.Request) string {
	if !s.TrustForwardedHeaders {
		return ExtractClientIPTrusted(r, nil)
	}
	trusted := s.TrustedProxies
	if trusted == nil {
		// No list configured: preserve the historical trust-everyone behaviour rather
		// than silently changing the identity of clients on an existing deployment.
		trusted = TrustAllProxies
	}
	return ExtractClientIPTrusted(r, trusted)
}

// setFullCORSHeaders sets fallback CORS headers if no OriginValidator is set.
func (s *ProxyServer) setFullCORSHeaders(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if origin == "" {
		origin = "*"
	}
	w.Header().Set("Access-Control-Allow-Origin", origin)
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS, CONNECT, HEAD, PATCH")
	w.Header().Set("Access-Control-Allow-Headers", "*")
	w.Header().Set("Access-Control-Expose-Headers", "*")
	if origin != "*" {
		w.Header().Set("Access-Control-Allow-Credentials", "true")
	}
	w.Header().Set("Access-Control-Max-Age", "86400")

	if s.AllowPrivateNetwork {
		w.Header().Set("Access-Control-Allow-Private-Network", "true")
	}
}

// extractTarget retrieves the target host and performs zero-TOCTOU validation.
func (s *ProxyServer) extractTarget(r *http.Request) (*ResolvedTarget, error) {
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
		return nil, errors.New("missing target host (provide ?target=hostname:port or X-Target-Host header)")
	}

	return s.Policy.ValidateAndResolveTarget(r.Context(), target)
}

// handleWebSocket handles binary WebSocket connections for web clients (e.g. WASM/JS TLS engines).
func (s *ProxyServer) handleWebSocket(w http.ResponseWriter, r *http.Request, clientIP string) {
	resolvedTarget, err := s.extractTarget(r)
	if err != nil {
		s.Logger.Printf("[WS REJECT] Validation error: %v", err)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	// Reject anything that is not a well-formed upgrade before spending an outbound
	// socket on it. Dialling first would make the relay an unauthenticated
	// outbound-connection primitive and a port-scan oracle for callers that never
	// intend to complete the handshake.
	if !websocket.IsWebSocketUpgrade(r) {
		s.Logger.Printf("[WS REJECT] Not a WebSocket upgrade request")
		http.Error(w, "Expected a WebSocket upgrade request", http.StatusBadRequest)
		return
	}

	// Dial the pre-resolved IP directly (ZERO second DNS lookup, eliminating TOCTOU)
	dialer := net.Dialer{Timeout: s.DialTimeout}
	upstreamConn, err := dialer.DialContext(r.Context(), "tcp", resolvedTarget.DialAddress)
	if err != nil {
		s.Logger.Printf("[WS ERROR] Failed to connect to upstream %s (%s): %v", resolvedTarget.OriginalHost, resolvedTarget.DialAddress, err)
		http.Error(w, "Failed to connect to upstream", http.StatusBadGateway)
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

	// Enforce maximum WebSocket frame read limit
	wsConn.SetReadLimit(s.ReadLimitBytes)

	// Configure Heartbeat and Idle Read/Write Deadlines
	writeWait := 10 * time.Second
	_ = wsConn.SetReadDeadline(time.Now().Add(s.IdleTimeout))
	wsConn.SetPongHandler(func(string) error {
		_ = wsConn.SetReadDeadline(time.Now().Add(s.IdleTimeout))
		return nil
	})
	wsConn.SetPingHandler(func(appData string) error {
		_ = wsConn.SetReadDeadline(time.Now().Add(s.IdleTimeout))
		return wsConn.WriteControl(websocket.PongMessage, []byte(appData), time.Now().Add(writeWait))
	})

	// Register with ConnectionTracker
	var tracked *wsTrackedConn
	if s.Tracker != nil {
		tracked = NewWSTrackedConn(s.Tracker.NextID(), clientIP, resolvedTarget.DialAddress, wsConn)
		if err := s.Tracker.Register(tracked); err != nil {
			s.Logger.Printf("[WS REJECT] Connection tracking registration failed: %v", err)
			_ = wsConn.WriteControl(
				websocket.CloseMessage,
				websocket.FormatCloseMessage(websocket.CloseTryAgainLater, err.Error()),
				time.Now().Add(2*time.Second),
			)
			return
		}
		defer s.Tracker.Unregister(tracked.ID())
	}

	s.Logger.Printf("[WS OPEN] Blind tunnel established to %s (%s) [Client: %s]", resolvedTarget.OriginalHost, resolvedTarget.DialAddress, clientIP)
	start := time.Now()

	var clientToTargetBytes, targetToClientBytes int64
	var wg sync.WaitGroup
	wg.Add(2)

	// Goroutine 1: Client WebSocket -> Upstream TCP Socket
	go func() {
		defer wg.Done()
		defer upstreamConn.Close()
		for {
			_ = wsConn.SetReadDeadline(time.Now().Add(s.IdleTimeout))
			msgType, payload, err := wsConn.ReadMessage()
			if err != nil {
				break
			}
			if msgType == websocket.BinaryMessage || msgType == websocket.TextMessage {
				_ = upstreamConn.SetWriteDeadline(time.Now().Add(writeWait))
				n, err := upstreamConn.Write(payload)
				clientToTargetBytes += int64(n)
				if err != nil {
					break
				}
			}
		}
	}()

	// Goroutine 2: Upstream TCP Socket -> Client WebSocket (using buffer pool)
	go func() {
		defer wg.Done()
		defer wsConn.Close()

		bufPtr := acquireBuffer()
		defer releaseBuffer(bufPtr)
		buf := *bufPtr

		for {
			_ = upstreamConn.SetReadDeadline(time.Now().Add(s.IdleTimeout))
			n, err := upstreamConn.Read(buf)
			if n > 0 {
				_ = wsConn.SetWriteDeadline(time.Now().Add(writeWait))
				writeErr := wsConn.WriteMessage(websocket.BinaryMessage, buf[:n])
				if writeErr != nil {
					break
				}
				targetToClientBytes += int64(n)
			}
			if err != nil {
				if err == io.EOF {
					_ = wsConn.WriteControl(
						websocket.CloseMessage,
						websocket.FormatCloseMessage(websocket.CloseNormalClosure, "upstream closed"),
						time.Now().Add(writeWait),
					)
				}
				break
			}
		}
	}()

	wg.Wait()
	duration := time.Since(start)
	s.Logger.Printf("[WS CLOSE] Target: %s (%s) | Upload: %d B | Download: %d B | Duration: %v",
		resolvedTarget.OriginalHost, resolvedTarget.DialAddress, clientToTargetBytes, targetToClientBytes, duration)
}

// handleRawStream hijacks the HTTP connection to create a raw TCP duplex stream.
func (s *ProxyServer) handleRawStream(w http.ResponseWriter, r *http.Request, clientIP string) {
	resolvedTarget, err := s.extractTarget(r)
	if err != nil {
		s.Logger.Printf("[RAW REJECT] Validation error: %v", err)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	dialer := net.Dialer{Timeout: s.DialTimeout}
	upstreamConn, err := dialer.DialContext(r.Context(), "tcp", resolvedTarget.DialAddress)
	if err != nil {
		s.Logger.Printf("[RAW ERROR] Failed to connect to upstream %s (%s): %v", resolvedTarget.OriginalHost, resolvedTarget.DialAddress, err)
		http.Error(w, "Failed to connect to upstream: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer upstreamConn.Close()

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "Webserver doesn't support hijacking", http.StatusInternalServerError)
		return
	}

	clientConn, buffered, err := hijacker.Hijack()
	if err != nil {
		s.Logger.Printf("[RAW ERROR] Failed to hijack connection: %v", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer clientConn.Close()

	// Register with ConnectionTracker
	var tracked *rawTrackedConn
	if s.Tracker != nil {
		tracked = NewRawTrackedConn(s.Tracker.NextID(), clientIP, resolvedTarget.DialAddress, ConnTypeRaw, clientConn, upstreamConn)
		if err := s.Tracker.Register(tracked); err != nil {
			s.Logger.Printf("[RAW REJECT] Connection tracking registration failed: %v", err)
			_, _ = clientConn.Write([]byte("HTTP/1.1 503 Service Unavailable\r\n\r\n"))
			return
		}
		defer s.Tracker.Unregister(tracked.ID())
	}

	// Send HTTP 200 OK Connection Established
	_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

	// Forward anything the client pipelined behind its request headers. A client that
	// writes its request and its first TLS record in one segment leaves those bytes in
	// the hijacked reader's buffer, and dropping them desynchronises the tunnel.
	if err := flushBufferedClientBytes(buffered, upstreamConn, s.Logger, "RAW"); err != nil {
		return
	}

	s.Logger.Printf("[RAW OPEN] Blind tunnel established to %s (%s) [Client: %s]", resolvedTarget.OriginalHost, resolvedTarget.DialAddress, clientIP)
	start := time.Now()

	clientToTargetBytes, targetToClientBytes := relayDuplex(clientConn, upstreamConn, s.IdleTimeout, 10*time.Second)

	duration := time.Since(start)
	s.Logger.Printf("[RAW CLOSE] Target: %s (%s) | Upload: %d B | Download: %d B | Duration: %v",
		resolvedTarget.OriginalHost, resolvedTarget.DialAddress, clientToTargetBytes, targetToClientBytes, duration)
}

// handleHTTPConnect handles standard HTTP CONNECT method tunneling.
func (s *ProxyServer) handleHTTPConnect(w http.ResponseWriter, r *http.Request, clientIP string) {
	resolvedTarget, err := s.extractTarget(r)
	if err != nil {
		s.Logger.Printf("[CONNECT REJECT] Validation error: %v", err)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	dialer := net.Dialer{Timeout: s.DialTimeout}
	upstreamConn, err := dialer.DialContext(r.Context(), "tcp", resolvedTarget.DialAddress)
	if err != nil {
		s.Logger.Printf("[CONNECT ERROR] Failed to connect to upstream %s (%s): %v", resolvedTarget.OriginalHost, resolvedTarget.DialAddress, err)
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer upstreamConn.Close()

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "Hijacking not supported", http.StatusInternalServerError)
		return
	}

	clientConn, buffered, err := hijacker.Hijack()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer clientConn.Close()

	// Register with ConnectionTracker
	var tracked *rawTrackedConn
	if s.Tracker != nil {
		tracked = NewRawTrackedConn(s.Tracker.NextID(), clientIP, resolvedTarget.DialAddress, ConnTypeConnect, clientConn, upstreamConn)
		if err := s.Tracker.Register(tracked); err != nil {
			s.Logger.Printf("[CONNECT REJECT] Connection tracking registration failed: %v", err)
			_, _ = clientConn.Write([]byte("HTTP/1.1 503 Service Unavailable\r\n\r\n"))
			return
		}
		defer s.Tracker.Unregister(tracked.ID())
	}

	_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

	if err := flushBufferedClientBytes(buffered, upstreamConn, s.Logger, "CONNECT"); err != nil {
		return
	}

	s.Logger.Printf("[CONNECT OPEN] Blind tunnel established to %s (%s) [Client: %s]", resolvedTarget.OriginalHost, resolvedTarget.DialAddress, clientIP)
	start := time.Now()

	clientToTargetBytes, targetToClientBytes := relayDuplex(clientConn, upstreamConn, s.IdleTimeout, 10*time.Second)

	duration := time.Since(start)
	s.Logger.Printf("[CONNECT CLOSE] Target: %s (%s) | Upload: %d B | Download: %d B | Duration: %v",
		resolvedTarget.OriginalHost, resolvedTarget.DialAddress, clientToTargetBytes, targetToClientBytes, duration)
}

// flushBufferedClientBytes drains any payload the HTTP server had already read into the
// hijacked connection's buffer and writes it upstream before the relay loop starts.
func flushBufferedClientBytes(buffered *bufio.ReadWriter, upstream net.Conn, logger *log.Logger, tag string) error {
	if buffered == nil {
		return nil
	}
	n := buffered.Reader.Buffered()
	if n <= 0 {
		return nil
	}
	pending, err := buffered.Reader.Peek(n)
	if err != nil {
		logger.Printf("[%s ERROR] Failed to read pipelined client bytes: %v", tag, err)
		return err
	}
	if _, err := upstream.Write(pending); err != nil {
		logger.Printf("[%s ERROR] Failed to forward pipelined client bytes: %v", tag, err)
		return err
	}
	_, _ = buffered.Reader.Discard(n)
	return nil
}

// closeWriter is an interface for connections supporting half-close (e.g. *net.TCPConn).
type closeWriter interface {
	CloseWrite() error
}

// relayDuplex relays bidirectional byte traffic between two net.Conn sockets with deadlines and buffer pooling.
func relayDuplex(c1, c2 net.Conn, idleTimeout, writeWait time.Duration) (int64, int64) {
	var c1ToC2, c2ToC1 int64
	var wg sync.WaitGroup
	wg.Add(2)

	defer c1.Close()
	defer c2.Close()

	// teardown ends both directions at once. It is used for genuine failures, never for
	// a graceful half-close.
	//
	// Waking the peer by expiring its read deadline is not reliable: the peer re-arms its
	// own deadline to now+idleTimeout at the top of every iteration, so a poke that lands
	// between iterations is simply overwritten and the peer then blocks for the full idle
	// timeout. Closing cannot be undone that way.
	var teardownOnce sync.Once
	teardown := func() {
		teardownOnce.Do(func() {
			_ = c1.Close()
			_ = c2.Close()
		})
	}

	pipe := func(src, dst net.Conn, bytesWritten *int64) {
		defer wg.Done()

		bufPtr := acquireBuffer()
		defer releaseBuffer(bufPtr)
		buf := *bufPtr

		for {
			_ = src.SetReadDeadline(time.Now().Add(idleTimeout))
			n, readErr := src.Read(buf)
			if n > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(writeWait))
				nw, writeErr := dst.Write(buf[:n])
				*bytesWritten += int64(nw)
				if writeErr != nil {
					// The destination is unusable, so the opposite direction cannot make
					// progress either.
					teardown()
					break
				}
			}
			if readErr != nil {
				// io.EOF is a graceful half-close: signal it downstream with CloseWrite
				// below and let the other direction keep draining. Anything else means
				// this socket is broken, so end both directions.
				if readErr != io.EOF {
					teardown()
				}
				break
			}
		}

		if cw, ok := dst.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
	}

	go pipe(c1, c2, &c1ToC2)
	go pipe(c2, c1, &c2ToC1)

	wg.Wait()
	return c1ToC2, c2ToC1
}

// blindRelay blindly copies bytes back and forth between two net.Conn sockets without inspection.
func blindRelay(c1, c2 net.Conn) (int64, int64) {
	return relayDuplex(c1, c2, 60*time.Second, 10*time.Second)
}
