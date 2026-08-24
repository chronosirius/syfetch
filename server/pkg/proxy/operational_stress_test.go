package proxy

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// ============================================================================
// 1. RATE LIMITING STRESS & ADVERSARIAL HARNESS
// ============================================================================

func TestRateLimitingStressBurstAndSustained(t *testing.T) {
	// Rate: 10 RPS, Burst: 5
	limiter := NewTokenBucketLimiter(10.0, 5, 500*time.Millisecond)
	defer limiter.Close()

	clientIP := "192.0.2.100"

	// Step 1: Burst exhaustion
	for i := 0; i < 5; i++ {
		allowed, _ := limiter.Allow(clientIP)
		if !allowed {
			t.Fatalf("request %d within burst was unexpectedly rejected", i+1)
		}
	}

	// Step 2: Immediate 6th request must be rejected with positive retryAfter
	allowed, retryAfter := limiter.Allow(clientIP)
	if allowed {
		t.Fatalf("6th request exceeded burst but was allowed")
	}
	if retryAfter < 1*time.Second {
		t.Fatalf("expected retryAfter >= 1s, got %v", retryAfter)
	}

	// Step 3: Concurrency flood from the same IP (50 goroutines)
	var allowedCount, rejectedCount atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, _ := limiter.Allow(clientIP)
			if ok {
				allowedCount.Add(1)
			} else {
				rejectedCount.Add(1)
			}
		}()
	}
	wg.Wait()

	if allowedCount.Load() > 1 { // At most 1 might sneak in if elapsed a fraction of a millisecond
		t.Fatalf("concurrent flood had %d allowed requests (expected near 0)", allowedCount.Load())
	}
	if rejectedCount.Load() < 49 {
		t.Fatalf("expected at least 49 rejections, got %d", rejectedCount.Load())
	}

	// Step 4: Multi-IP isolation - distinct IP is NOT blocked
	otherIP := "192.0.2.200"
	otherAllowed, _ := limiter.Allow(otherIP)
	if !otherAllowed {
		t.Fatalf("distinct IP %s was throttled by activity on %s", otherIP, clientIP)
	}

	// Step 5: Token Refill after wait
	time.Sleep(350 * time.Millisecond) // 10 RPS -> ~3.5 tokens refilled
	refillAllowed, _ := limiter.Allow(clientIP)
	if !refillAllowed {
		t.Fatalf("expected token refill after 350ms, but was rejected")
	}
}

func TestProxyServerRateLimitingHTTPResponses(t *testing.T) {
	// Proxy with 5 RPS, burst 2
	limiter := NewTokenBucketLimiter(5.0, 2, 1*time.Minute)
	defer limiter.Close()

	srv := NewProxyServer(ProxyServerConfig{
		RateLimiter: limiter,
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	client := &http.Client{Timeout: 2 * time.Second}

	// 1st request -> 200
	resp1, err := client.Get(ts.URL + "/health")
	if err != nil {
		t.Fatalf("req 1 failed: %v", err)
	}
	resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp1.StatusCode)
	}

	// 2nd request -> 200
	resp2, err := client.Get(ts.URL + "/health")
	if err != nil {
		t.Fatalf("req 2 failed: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp2.StatusCode)
	}

	// 3rd request -> 429 Too Many Requests
	resp3, err := client.Get(ts.URL + "/health")
	if err != nil {
		t.Fatalf("req 3 failed: %v", err)
	}
	defer resp3.Body.Close()

	if resp3.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 Too Many Requests, got %d", resp3.StatusCode)
	}

	retryAfterHdr := resp3.Header.Get("Retry-After")
	if retryAfterHdr == "" {
		t.Fatalf("missing Retry-After header on 429 response")
	}
	retryVal, err := strconv.Atoi(retryAfterHdr)
	if err != nil || retryVal <= 0 {
		t.Fatalf("invalid Retry-After value: %s", retryAfterHdr)
	}

	remHdr := resp3.Header.Get("X-RateLimit-Remaining")
	if remHdr != "0" {
		t.Fatalf("expected X-RateLimit-Remaining: 0, got %q", remHdr)
	}
}

// ============================================================================
// 2. CONCURRENCY LIMITING & SLOT RELEASE STRESS
// ============================================================================

func TestConnectionTrackerConcurrencyStress(t *testing.T) {
	// Total: 20, Per-IP: 5
	tracker := NewConnectionTracker(20, 5)

	var registeredConns sync.Map
	var wg sync.WaitGroup

	// Concurrently attempt 100 registrations across 10 client IPs (10 per IP)
	var successfulRegistrations atomic.Int32
	var perIPLimitHits atomic.Int32
	var globalLimitHits atomic.Int32

	for ipIdx := 0; ipIdx < 10; ipIdx++ {
		ip := fmt.Sprintf("10.0.0.%d", ipIdx+1)
		for connIdx := 0; connIdx < 10; connIdx++ {
			wg.Add(1)
			go func(clientIP string) {
				defer wg.Done()
				connID := tracker.NextID()
				conn := &mockTrackedConn{
					id:        connID,
					ip:        clientIP,
					target:    "example.com:443",
					connType:  ConnTypeWebSocket,
					startTime: time.Now(),
				}
				err := tracker.Register(conn)
				if err == nil {
					successfulRegistrations.Add(1)
					registeredConns.Store(connID, conn)
				} else if errors.Is(err, ErrMaxConnectionsPerIPReached) {
					perIPLimitHits.Add(1)
				} else if errors.Is(err, ErrMaxConnectionsReached) {
					globalLimitHits.Add(1)
				}
			}(ip)
		}
	}
	wg.Wait()

	totalActive := tracker.TotalCount()
	if totalActive > 20 {
		t.Fatalf("tracker total count %d exceeded maxConnections 20", totalActive)
	}

	// Verify per-IP counts never exceeded 5
	for ipIdx := 0; ipIdx < 10; ipIdx++ {
		ip := fmt.Sprintf("10.0.0.%d", ipIdx+1)
		cnt := tracker.CountByIP(ip)
		if cnt > 5 {
			t.Fatalf("tracker count for %s is %d (exceeded maxPerIP 5)", ip, cnt)
		}
	}

	// Step 2: Slot release stress - unregister all active connections and verify capacity resets
	registeredConns.Range(func(key, value any) bool {
		conn := value.(*mockTrackedConn)
		tracker.Unregister(conn.ID())
		return true
	})

	if tracker.TotalCount() != 0 {
		t.Fatalf("expected 0 active connections after unregistering all, got %d", tracker.TotalCount())
	}

	// Verify we can now register a fresh connection on any IP
	freshConn := &mockTrackedConn{
		id:        tracker.NextID(),
		ip:        "10.0.0.1",
		target:    "example.com:443",
		connType:  ConnTypeRaw,
		startTime: time.Now(),
	}
	if err := tracker.Register(freshConn); err != nil {
		t.Fatalf("failed to register fresh connection after draining: %v", err)
	}
	if tracker.TotalCount() != 1 {
		t.Fatalf("expected 1 active connection, got %d", tracker.TotalCount())
	}
}

func TestProxyServerConcurrencyEnforcementHTTP(t *testing.T) {
	// Total: 2, Per-IP: 1
	tracker := NewConnectionTracker(2, 1)
	srv := NewProxyServer(ProxyServerConfig{
		Tracker: tracker,
		Policy: &SecurityPolicy{
			AllowPrivateIPs: true,
			AllowAllPorts:   true,
		},
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// Register 1 dummy active connection on 127.0.0.1
	c1 := &mockTrackedConn{id: tracker.NextID(), ip: "127.0.0.1"}
	if err := tracker.Register(c1); err != nil {
		t.Fatalf("register c1 failed: %v", err)
	}

	client := &http.Client{Timeout: 2 * time.Second}

	// HTTP request from 127.0.0.1 should hit per-IP limit (429)
	req, _ := http.NewRequest("GET", ts.URL+"/health", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 for per-IP limit reached, got %d", resp.StatusCode)
	}

	// Register 2nd dummy active connection from different IP (203.0.113.10) to fill global limit (2/2)
	c2 := &mockTrackedConn{id: tracker.NextID(), ip: "203.0.113.10"}
	if err := tracker.Register(c2); err != nil {
		t.Fatalf("register c2 failed: %v", err)
	}

	// Unregister c1 so 127.0.0.1 is no longer per-IP limited, but global limit is reached (c2 + c3 = 2)
	tracker.Unregister(c1.ID())
	c3 := &mockTrackedConn{id: tracker.NextID(), ip: "203.0.113.20"}
	if err := tracker.Register(c3); err != nil {
		t.Fatalf("register c3 failed: %v", err)
	}

	// Now global limit is 2/2 -> request from 127.0.0.1 should hit global max connections (503)
	resp2, err := client.Do(req)
	if err != nil {
		t.Fatalf("request 2 failed: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for global max connections reached, got %d", resp2.StatusCode)
	}
}

// ============================================================================
// 3. TOML CONFIGURATION PRECEDENCE & DEFAULTS
// ============================================================================

func TestTOMLConfiguration3TierPrecedence(t *testing.T) {
	// Scenario:
	// Tier 3 (Defaults): Port=8080, DialTimeout=10, MaxConnections=1000, Burst=30
	// Tier 2 (TOML File): Port=9090, MaxConnections=500 (DialTimeout and Burst omitted)
	// Tier 1 (CLI Flags): Port=7777 (overrides TOML), DialTimeout=25 (overrides Default)
	// Expected Result:
	// Port = 7777 (CLI overrides TOML & Default)
	// MaxConnections = 500 (TOML overrides Default)
	// DialTimeout = 25 (CLI overrides Default)
	// Burst = 30 (Default applies)

	tmpDir := t.TempDir()
	tomlPath := filepath.Join(tmpDir, "precedence.toml")
	tomlData := `
[server]
port = 9090
max_connections = 500

[rate_limit]
enabled = true
requests_per_minute = 60.0
`
	if err := os.WriteFile(tomlPath, []byte(tomlData), 0644); err != nil {
		t.Fatalf("failed to write toml: %v", err)
	}

	// 1. Load config from TOML (merges with DefaultConfig)
	cfg, err := LoadConfigFile(tomlPath)
	if err != nil {
		t.Fatalf("failed to load toml: %v", err)
	}

	// Verify TOML overridden values + Defaults preserved
	if cfg.Server.Port != 9090 {
		t.Fatalf("expected TOML port 9090, got %d", cfg.Server.Port)
	}
	if cfg.Server.MaxConnections != 500 {
		t.Fatalf("expected TOML max_connections 500, got %d", cfg.Server.MaxConnections)
	}
	if cfg.Server.DialTimeoutSec != 10 {
		t.Fatalf("expected default dial_timeout_sec 10, got %d", cfg.Server.DialTimeoutSec)
	}
	if cfg.RateLimit.Burst != 30 {
		t.Fatalf("expected default burst 30, got %d", cfg.RateLimit.Burst)
	}

	// 2. Simulate CLI flag overrides (Tier 1)
	cliPort := 7777
	cliDialTimeout := 25

	passedFlags := map[string]bool{
		"port":         true,
		"dial-timeout": true,
	}

	if passedFlags["port"] {
		cfg.Server.Port = cliPort
	}
	if passedFlags["dial-timeout"] {
		cfg.Server.DialTimeoutSec = cliDialTimeout
	}

	// Verify merged final configuration
	if cfg.Server.Port != 7777 {
		t.Fatalf("expected CLI port 7777, got %d", cfg.Server.Port)
	}
	if cfg.Server.MaxConnections != 500 {
		t.Fatalf("expected TOML max_connections 500, got %d", cfg.Server.MaxConnections)
	}
	if cfg.Server.DialTimeoutSec != 25 {
		t.Fatalf("expected CLI dial_timeout_sec 25, got %d", cfg.Server.DialTimeoutSec)
	}
	if cfg.RateLimit.Burst != 30 {
		t.Fatalf("expected default burst 30, got %d", cfg.RateLimit.Burst)
	}

	if err := cfg.Validate(); err != nil {
		t.Fatalf("validated configuration failed: %v", err)
	}
}

// ============================================================================
// 4. GRACEFUL SHUTDOWN OF ACTIVE WEBSOCKET & RAW CONNECTIONS
// ============================================================================

func TestGracefulShutdownActiveWebSocketDrain(t *testing.T) {
	// Set up an upstream echo TCP server
	echoListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start echo listener: %v", err)
	}
	defer echoListener.Close()

	go func() {
		for {
			conn, err := echoListener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()

	tracker := NewConnectionTracker(100, 10)
	srv := NewProxyServer(ProxyServerConfig{
		Policy: &SecurityPolicy{
			AllowPrivateIPs: true,
			AllowAllPorts:   true,
		},
		Tracker: tracker,
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// Connect WebSocket to proxy
	proxyURL, _ := url.Parse(ts.URL)
	wsURL := fmt.Sprintf("ws://%s/ws?target=%s", proxyURL.Host, echoListener.Addr().String())

	wsConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("failed to dial ws: %v", err)
	}
	defer wsConn.Close()

	// Verify WebSocket is tracked
	time.Sleep(50 * time.Millisecond)
	if tracker.TotalCount() != 1 {
		t.Fatalf("expected 1 tracked connection, got %d", tracker.TotalCount())
	}

	// Verify data transmission works before shutdown
	testPayload := []byte("ping-before-shutdown")
	if err := wsConn.WriteMessage(websocket.BinaryMessage, testPayload); err != nil {
		t.Fatalf("failed to write ws message: %v", err)
	}
	msgType, respBytes, err := wsConn.ReadMessage()
	if err != nil || string(respBytes) != string(testPayload) {
		t.Fatalf("ws echo failed before shutdown: type=%d, resp=%s, err=%v", msgType, string(respBytes), err)
	}

	// Trigger Tracker Shutdown in background
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	shutdownErrCh := make(chan error, 1)
	go func() {
		shutdownErrCh <- tracker.Shutdown(ctx)
	}()

	// Read on WebSocket connection should receive Close control frame / error
	_ = wsConn.SetReadDeadline(time.Now().Add(1 * time.Second))
	_, _, readErr := wsConn.ReadMessage()
	if readErr == nil {
		t.Fatalf("expected WebSocket read to fail with close frame during shutdown, got nil")
	}

	// Shutdown should complete cleanly
	select {
	case err := <-shutdownErrCh:
		if err != nil {
			t.Fatalf("tracker shutdown failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("tracker shutdown timed out")
	}

	if tracker.TotalCount() != 0 {
		t.Fatalf("expected 0 active connections after shutdown drain, got %d", tracker.TotalCount())
	}

	// Verify new HTTP / WS requests are rejected during shutdown
	req, _ := http.NewRequest("GET", ts.URL+"/health", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("req during shutdown failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 during shutdown, got %d", resp.StatusCode)
	}
}

func TestGracefulShutdownActiveRawStreamDrain(t *testing.T) {
	// Set up an upstream echo TCP server
	echoListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start echo listener: %v", err)
	}
	defer echoListener.Close()

	go func() {
		for {
			conn, err := echoListener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()

	tracker := NewConnectionTracker(100, 10)
	srv := NewProxyServer(ProxyServerConfig{
		Policy: &SecurityPolicy{
			AllowPrivateIPs: true,
			AllowAllPorts:   true,
		},
		Tracker: tracker,
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// Connect Raw TCP to proxy
	rawConn, err := net.Dial("tcp", ts.Listener.Addr().String())
	if err != nil {
		t.Fatalf("failed to dial proxy: %v", err)
	}
	defer rawConn.Close()

	// Send Raw Tunnel request: GET /raw?target=...
	reqStr := fmt.Sprintf("GET /raw?target=%s HTTP/1.1\r\nHost: %s\r\n\r\n", echoListener.Addr().String(), echoListener.Addr().String())
	if _, err := rawConn.Write([]byte(reqStr)); err != nil {
		t.Fatalf("failed to write raw request: %v", err)
	}

	// Read 200 OK
	reader := bufio.NewReader(rawConn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("failed to establish raw tunnel: resp=%v, err=%v", resp, err)
	}

	time.Sleep(50 * time.Millisecond)
	if tracker.TotalCount() != 1 {
		t.Fatalf("expected 1 tracked connection, got %d", tracker.TotalCount())
	}

	// Trigger Tracker Shutdown
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	shutdownErrCh := make(chan error, 1)
	go func() {
		shutdownErrCh <- tracker.Shutdown(ctx)
	}()

	// The raw stream should unblock and return EOF / deadline error
	buf := make([]byte, 64)
	_ = rawConn.SetReadDeadline(time.Now().Add(1 * time.Second))
	_, readErr := rawConn.Read(buf)
	if readErr == nil {
		t.Fatalf("expected raw stream to close during shutdown, got nil")
	}

	select {
	case err := <-shutdownErrCh:
		if err != nil {
			t.Fatalf("tracker shutdown failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("tracker shutdown timed out")
	}

	if tracker.TotalCount() != 0 {
		t.Fatalf("expected 0 active connections after shutdown drain, got %d", tracker.TotalCount())
	}
}

// ============================================================================
// 5. BUFFER POOLING & HIGH-THROUGHPUT RELAY STRESS
// ============================================================================

func TestBufferPoolHighThroughputRelayDataIntegrity(t *testing.T) {
	// Stress test relayDuplex with high-volume concurrent byte transfers across real TCP connections
	// Each connection pair transfers 512 KB of pseudo-random data in both directions simultaneously.
	const numPairs = 10
	const dataSize = 512 * 1024 // 512 KB

	var wg sync.WaitGroup

	for p := 0; p < numPairs; p++ {
		wg.Add(1)
		go func(pairIdx int) {
			defer wg.Done()

			// Start echo/sink target TCP listener
			targetListener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Errorf("failed to listen target: %v", err)
				return
			}
			defer targetListener.Close()

			targetPayload := make([]byte, dataSize)
			clientPayload := make([]byte, dataSize)
			_, _ = rand.Read(targetPayload)
			_, _ = rand.Read(clientPayload)

			var targetReadBuf, clientReadBuf []byte
			var targetReadErr, clientReadErr error
			var targetDone, clientDone sync.WaitGroup
			targetDone.Add(1)
			clientDone.Add(1)

			// Target server accepts connection, writes targetPayload, reads until EOF
			go func() {
				defer targetDone.Done()
				conn, err := targetListener.Accept()
				if err != nil {
					targetReadErr = err
					return
				}
				defer conn.Close()

				var subWg sync.WaitGroup
				subWg.Add(2)
				go func() {
					defer subWg.Done()
					_, _ = conn.Write(targetPayload)
					if tc, ok := conn.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
				}()
				go func() {
					defer subWg.Done()
					targetReadBuf, targetReadErr = io.ReadAll(conn)
				}()
				subWg.Wait()
			}()

			// Start proxy listener for this relay
			proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Errorf("failed to listen proxy: %v", err)
				return
			}
			defer proxyListener.Close()

			// Proxy accepts client connection, dials target, starts relayDuplex
			go func() {
				cConn, err := proxyListener.Accept()
				if err != nil {
					return
				}
				defer cConn.Close()

				tConn, err := net.Dial("tcp", targetListener.Addr().String())
				if err != nil {
					return
				}
				defer tConn.Close()

				relayDuplex(cConn, tConn, 10*time.Second, 10*time.Second)
			}()

			// Client dials proxy, writes clientPayload, reads target response
			go func() {
				defer clientDone.Done()
				cConn, err := net.Dial("tcp", proxyListener.Addr().String())
				if err != nil {
					clientReadErr = err
					return
				}
				defer cConn.Close()

				var subWg sync.WaitGroup
				subWg.Add(2)
				go func() {
					defer subWg.Done()
					_, _ = cConn.Write(clientPayload)
					if tc, ok := cConn.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
				}()
				go func() {
					defer subWg.Done()
					clientReadBuf, clientReadErr = io.ReadAll(cConn)
				}()
				subWg.Wait()
			}()

			targetDone.Wait()
			clientDone.Wait()

			if targetReadErr != nil {
				t.Errorf("pair %d target read error: %v", pairIdx, targetReadErr)
			}
			if clientReadErr != nil {
				t.Errorf("pair %d client read error: %v", pairIdx, clientReadErr)
			}

			// Verify exact data lengths and byte-by-byte equality
			if len(targetReadBuf) != dataSize {
				t.Errorf("pair %d target received %d bytes, expected %d", pairIdx, len(targetReadBuf), dataSize)
			} else if string(targetReadBuf) != string(clientPayload) {
				t.Errorf("pair %d target payload corrupted during relay", pairIdx)
			}

			if len(clientReadBuf) != dataSize {
				t.Errorf("pair %d client received %d bytes, expected %d", pairIdx, len(clientReadBuf), dataSize)
			} else if string(clientReadBuf) != string(targetPayload) {
				t.Errorf("pair %d client payload corrupted during relay", pairIdx)
			}
		}(p)
	}

	wg.Wait()
}

func TestRelayDuplexHalfCloseRace(t *testing.T) {
	// Reproduction test for half-close behavior:
	// A client sends a request and immediately half-closes (CloseWrite).
	// The upstream server sends a 64KB response after a short delay.
	// If relayDuplex immediately calls dst.Close() when client finishes uploading,
	// the upstream response will be prematurely aborted.

	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen target: %v", err)
	}
	defer targetListener.Close()

	responseSize := 64 * 1024 // 64 KB
	responseData := make([]byte, responseSize)
	_, _ = rand.Read(responseData)

	go func() {
		conn, err := targetListener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		// Read client request until EOF
		reqBuf := make([]byte, 1024)
		for {
			_, err := conn.Read(reqBuf)
			if err != nil {
				break
			}
		}

		// Small delay to simulate server processing
		time.Sleep(50 * time.Millisecond)

		// Send full response back to client
		_, _ = conn.Write(responseData)
	}()

	proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen proxy: %v", err)
	}
	defer proxyListener.Close()

	go func() {
		cConn, err := proxyListener.Accept()
		if err != nil {
			return
		}
		defer cConn.Close()

		tConn, err := net.Dial("tcp", targetListener.Addr().String())
		if err != nil {
			return
		}
		defer tConn.Close()

		relayDuplex(cConn, tConn, 5*time.Second, 5*time.Second)
	}()

	clientConn, err := net.Dial("tcp", proxyListener.Addr().String())
	if err != nil {
		t.Fatalf("failed to dial proxy: %v", err)
	}
	defer clientConn.Close()

	// 1. Client writes request and half-closes write side
	_, err = clientConn.Write([]byte("GET /data HTTP/1.1\r\n\r\n"))
	if err != nil {
		t.Fatalf("failed to write request: %v", err)
	}
	if tc, ok := clientConn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}

	// 2. Client reads response
	receivedResponse, err := io.ReadAll(clientConn)
	if err != nil {
		t.Logf("Observed error reading response: %v", err)
	}

	t.Logf("Received response length: %d bytes (expected %d)", len(receivedResponse), responseSize)
	if len(receivedResponse) != responseSize {
		t.Errorf("BUG CONFIRMED: relayDuplex dropped response on client half-close! Got %d bytes, expected %d", len(receivedResponse), responseSize)
	}
}

func TestBufferPoolAcquireReleaseBounds(t *testing.T) {
	// Test edge cases: nil release, wrong size buffer release
	releaseBuffer(nil)

	wrongSize := make([]byte, 1024)
	releaseBuffer(&wrongSize) // should be safely ignored and not corrupt pool

	// Verify standard acquire still returns 32KB
	bufPtr := acquireBuffer()
	if bufPtr == nil || len(*bufPtr) != DefaultBufferSize {
		t.Fatalf("expected %d buffer size, got %v", DefaultBufferSize, bufPtr)
	}
	releaseBuffer(bufPtr)
}
