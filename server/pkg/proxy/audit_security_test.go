package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

func quietLogger() *log.Logger { return log.New(io.Discard, "", 0) }

// ---------------------------------------------------------------------------
// SSRF blocklist completeness
// ---------------------------------------------------------------------------

// TestAuditBlocklistGaps covers address forms the existing battery does not reach.
// Each entry MUST be blocked; a failure is an SSRF blocklist gap.
func TestAuditBlocklistGaps(t *testing.T) {
	cases := []struct {
		name string
		addr string
		why  string
	}{
		{
			name: "IPv4-compatible IPv6 loopback",
			addr: "::127.0.0.1",
			why:  "RFC 4291 s2.5.5.1 ::a.b.c.d embeds an IPv4 address; Unmap() only strips ::ffff:",
		},
		{
			name: "IPv4-compatible IPv6 RFC1918",
			addr: "::10.0.0.1",
			why:  "same class as above, embedding a private address",
		},
		{
			name: "IPv4-compatible IPv6 cloud metadata",
			addr: "::169.254.169.254",
			why:  "same class as above, embedding the IMDS address",
		},
		{
			name: "IPv6 site-local (deprecated)",
			addr: "fec0::1",
			why:  "RFC 3879 deprecated fec0::/10 but stacks still route it on some networks",
		},
		{
			name: "IPv6 documentation range 3fff::/20",
			addr: "3fff::1",
			why:  "RFC 9637 (2024) added 3fff::/20 for documentation; the table predates it",
		},
		{
			name: "IPv4 AS112 redirection 192.31.196.0/24",
			addr: "192.31.196.1",
			why:  "RFC 7535 special-purpose; not covered by 192.0.0.0/24",
		},
		{
			name: "IPv4 AMT 192.52.193.0/24",
			addr: "192.52.193.1",
			why:  "RFC 7450 special-purpose",
		},
		{
			name: "IPv4 direct delegation AS112 192.175.48.0/24",
			addr: "192.175.48.1",
			why:  "RFC 7534 special-purpose",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr, err := netip.ParseAddr(tc.addr)
			if err != nil {
				t.Fatalf("test setup: %v", err)
			}
			if !IsBlockedIP(addr) {
				t.Errorf("%s (%s) is NOT blocked; %s", tc.addr, addr.String(), tc.why)
			}
		})
	}
}

// TestAuditPortParsingLeniency documents that strconv.Atoi accepts a signed port, so a
// port allowlist can be satisfied by a spelling a strict parser would reject.
func TestAuditPortParsingLeniency(t *testing.T) {
	const target = "example.com:+443"
	host, port, err := parseHostPort(target)
	if err == nil {
		t.Errorf("parseHostPort(%q) accepted a signed port: host=%q port=%d; RFC 3986 "+
			"port is *DIGIT, so a leading sign must be rejected", target, host, port)
	}
}

// ---------------------------------------------------------------------------
// Fail-open configuration
// ---------------------------------------------------------------------------

// TestAuditEmptyPortListFailsOpen shows that an explicitly empty allowed_ports list
// permits every port instead of permitting none.
func TestAuditEmptyPortListFailsOpen(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Security.AllowedPorts = []int{} // e.g. `allowed_ports = []` in TOML
	cfg.Security.AllowAllPorts = false  // the operator did NOT ask for all ports
	cfg.Security.AllowPrivateIPs = true // isolate the port check from the IP check

	policy, err := cfg.BuildSecurityPolicy()
	if err != nil {
		t.Fatalf("BuildSecurityPolicy: %v", err)
	}

	_, err = policy.ValidateAndResolveTarget(context.Background(), "93.184.216.34:22")
	if !errors.Is(err, ErrDisallowedPort) {
		t.Errorf("an empty allowed_ports list with allow_all_ports=false permitted port 22 "+
			"(err=%v); an empty allowlist must deny everything, not everything", err)
	}
}

// TestAuditAllowPrivateIPsDisablesCustomBlocklist shows that allow_private_ips silently
// discards operator-supplied blocked_cidrs.
func TestAuditAllowPrivateIPsDisablesCustomBlocklist(t *testing.T) {
	policy := &SecurityPolicy{
		AllowPrivateIPs: true,
		CustomBlocked:   []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
	}

	if !policy.IsIPBlocked(netip.MustParseAddr("198.51.100.7")) {
		t.Errorf("allow_private_ips=true silently ignores an explicit blocked_cidrs entry " +
			"(198.51.100.0/24); an operator-declared denylist should remain in force")
	}
}

// ---------------------------------------------------------------------------
// Origin validation
// ---------------------------------------------------------------------------

func TestAuditOriginSchemeAndPortBinding(t *testing.T) {
	t.Run("bare host pattern ignores the scheme", func(t *testing.T) {
		v := NewOriginValidator([]string{"app.example.com"}, false, 0)
		if v.IsOriginAllowed("http://app.example.com") {
			t.Errorf("a bare-host allowlist entry matched an insecure http:// origin; " +
				"a downgraded origin should not inherit an https deployment's trust")
		}
	})

	t.Run("origin pattern with default port matches any port", func(t *testing.T) {
		v := NewOriginValidator([]string{"https://app.example.com"}, false, 0)
		if v.IsOriginAllowed("https://app.example.com:8443") {
			t.Errorf("https://app.example.com matched an origin on port 8443; a pattern " +
				"with no explicit port should bind to the scheme's default port")
		}
	})

	t.Run("suffix matching does not admit a lookalike", func(t *testing.T) {
		v := NewOriginValidator([]string{"https://*.example.com"}, false, 0)
		for _, bad := range []string{
			"https://evil-example.com",
			"https://example.com.evil.test",
			"https://notexample.com",
		} {
			if v.IsOriginAllowed(bad) {
				t.Errorf("wildcard pattern admitted %q", bad)
			}
		}
	})

	t.Run("null origin is rejected under an explicit allowlist", func(t *testing.T) {
		v := NewOriginValidator([]string{"https://app.example.com"}, false, 0)
		if v.IsOriginAllowed("null") {
			t.Errorf("the literal origin \"null\" (sandboxed iframe, data: URL) was admitted")
		}
	})
}

// ---------------------------------------------------------------------------
// Rate limiting
// ---------------------------------------------------------------------------

// TestAuditIPv6RateLimitBypass shows that keying on a full IPv6 address lets a single
// client with an ordinary /64 allocation obtain an unlimited number of fresh buckets.
func TestAuditIPv6RateLimitBypass(t *testing.T) {
	limiter := NewTokenBucketLimiter(1.0/60.0, 1, time.Minute) // 1 request per minute
	defer limiter.Close()

	if ok, _ := limiter.Allow("2001:db8:abcd:1234::1"); !ok {
		t.Fatal("first request should be allowed")
	}
	if ok, _ := limiter.Allow("2001:db8:abcd:1234::1"); ok {
		t.Fatal("second request from the same address should be limited")
	}

	// The same host, the same /64, a different interface identifier.
	allowed := 0
	for i := 2; i < 1000; i++ {
		if ok, _ := limiter.Allow(fmt.Sprintf("2001:db8:abcd:1234::%x", i)); ok {
			allowed++
		}
	}
	if allowed > 0 {
		t.Errorf("%d further requests were allowed from the same /64 by varying only the "+
			"interface identifier; IPv6 keys should be normalised to a prefix (/64 or /56)",
			allowed)
	}
}

// TestAuditRateLimiterUnboundedGrowth shows the bucket map has no cap, so attacker-chosen
// keys grow it without bound between cleanup sweeps.
func TestAuditRateLimiterUnboundedGrowth(t *testing.T) {
	maxReasonableBuckets := DefaultMaxBuckets

	limiter := NewTokenBucketLimiter(10, 10, time.Hour) // sweep far in the future
	defer limiter.Close()

	// Vary the /64, so prefix normalisation does not collapse these onto one key.
	for i := 0; i < 5*DefaultMaxBuckets; i++ {
		limiter.Allow(fmt.Sprintf("2001:db8:%x:%x::1", i>>16, i&0xffff))
	}

	limiter.mu.RLock()
	n := len(limiter.buckets)
	limiter.mu.RUnlock()

	if n > maxReasonableBuckets {
		t.Errorf("bucket map grew to %d entries with no cap; a client that can vary its key "+
			"(any IPv6 client, or any client at all when trust_forwarded_headers is on) can "+
			"drive unbounded memory growth between cleanup sweeps", n)
	}
}

// TestAuditForwardedHeaderSpoofing checks that forwarded headers are honoured only when
// the immediate peer is itself a trusted proxy.
func TestAuditForwardedHeaderSpoofing(t *testing.T) {
	t.Run("untrusted peer cannot forge its identity", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "/ws?target=example.com:443", nil)
		r.RemoteAddr = "203.0.113.9:51000" // a public peer, not a reverse proxy
		r.Header.Set("X-Forwarded-For", "198.51.100.1")

		if got := ExtractClientIPTrusted(r, DefaultTrustedProxies); got != "203.0.113.9" {
			t.Errorf("X-Forwarded-For was trusted from an unverified peer (got %q, peer "+
				"is 203.0.113.9); a directly reachable client could mint a fresh identity "+
				"per request and evade both the rate limiter and the per-IP cap", got)
		}
	})

	t.Run("trusted peer is honoured", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "/ws?target=example.com:443", nil)
		r.RemoteAddr = "10.0.0.2:51000" // the reverse proxy
		r.Header.Set("X-Forwarded-For", "198.51.100.1, 10.0.0.2")

		if got := ExtractClientIPTrusted(r, DefaultTrustedProxies); got != "198.51.100.1" {
			t.Errorf("got %q, want the left-most X-Forwarded-For entry", got)
		}
	})

	t.Run("no trusted proxies means the peer address always wins", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "/ws", nil)
		r.RemoteAddr = "10.0.0.2:51000"
		r.Header.Set("X-Forwarded-For", "198.51.100.1")

		if got := ExtractClientIPTrusted(r, nil); got != "10.0.0.2" {
			t.Errorf("got %q, want the TCP peer address", got)
		}
	})
}

// TestAuditForwardedHeaderRFC7239 shows the RFC 7239 `Forwarded` header is not parsed,
// so a deployment behind a proxy that emits only that header collapses every client onto
// the proxy's own address and rate-limits them collectively.
func TestAuditForwardedHeaderRFC7239(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/ws", nil)
	r.RemoteAddr = "10.0.0.2:51000" // the reverse proxy
	r.Header.Set("Forwarded", `for=198.51.100.17;proto=https;host=proxy.example`)

	if got := ExtractClientIP(r, true); got != "198.51.100.17" {
		t.Errorf("ExtractClientIP ignored the RFC 7239 Forwarded header (got %q); every "+
			"client behind such a proxy shares one rate-limit bucket", got)
	}
}

// ---------------------------------------------------------------------------
// Information disclosure
// ---------------------------------------------------------------------------

// TestAuditSSRFErrorLeaksResolvedAddress shows that the rejection message names the
// address an internal hostname resolved to, turning the proxy into a DNS oracle for its
// own resolver's view of the operator's network.
func TestAuditSSRFErrorLeaksResolvedAddress(t *testing.T) {
	const internalIP = "10.42.7.19"

	dnsAddr, stop := startStubDNS(t, map[string]string{
		"db-primary.internal.corp.": internalIP,
	})
	defer stop()

	policy := DefaultSecurityPolicy()
	policy.Resolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "udp", dnsAddr)
		},
	}

	_, err := policy.ValidateAndResolveTarget(
		context.Background(), "db-primary.internal.corp:443")
	if err == nil {
		t.Fatal("expected the target to be rejected as a private address")
	}
	if !errors.Is(err, ErrDisallowedTarget) {
		t.Fatalf("expected ErrDisallowedTarget, got %v", err)
	}
	if strings.Contains(err.Error(), internalIP) {
		t.Errorf("the rejection message discloses the internal address the operator's "+
			"resolver returned: %q. An unauthenticated caller can enumerate internal "+
			"hostnames and map the operator's private address space through the proxy's "+
			"400 responses. The reason should not include the resolved address.",
			err.Error())
	}
}

// startStubDNS answers A queries from a fixed table over UDP on localhost.
func startStubDNS(t *testing.T, table map[string]string) (addr string, stop func()) {
	t.Helper()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("stub DNS listen: %v", err)
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			resp := buildDNSResponse(buf[:n], table)
			if resp != nil {
				_, _ = pc.WriteTo(resp, from)
			}
		}
	}()

	return pc.LocalAddr().String(), func() {
		_ = pc.Close()
		wg.Wait()
	}
}

// buildDNSResponse parses a single-question query and emits an A answer, or NXDOMAIN.
func buildDNSResponse(q []byte, table map[string]string) []byte {
	if len(q) < 12 {
		return nil
	}
	qdCount := binary.BigEndian.Uint16(q[4:6])
	if qdCount != 1 {
		return nil
	}

	// Walk the QNAME.
	name := make([]byte, 0, 64)
	i := 12
	for i < len(q) {
		l := int(q[i])
		if l == 0 {
			i++
			break
		}
		if l&0xc0 != 0 || i+1+l > len(q) {
			return nil
		}
		name = append(name, q[i+1:i+1+l]...)
		name = append(name, '.')
		i += 1 + l
	}
	if i+4 > len(q) {
		return nil
	}
	qtype := binary.BigEndian.Uint16(q[i : i+2])
	questionEnd := i + 4

	out := make([]byte, 0, 128)
	out = append(out, q[:2]...)               // transaction ID
	out = append(out, 0x81, 0x80)             // QR, RD, RA, NOERROR
	out = append(out, 0x00, 0x01)             // QDCOUNT
	ancount := len(out)                       //
	out = append(out, 0x00, 0x00)             // ANCOUNT, patched below
	out = append(out, 0x00, 0x00, 0x00, 0x00) // NSCOUNT, ARCOUNT
	out = append(out, q[12:questionEnd]...)   // echo the question

	ip, ok := table[string(name)]
	if !ok || qtype != 1 { // only A records in the table
		return out
	}
	v4 := net.ParseIP(ip).To4()
	if v4 == nil {
		return out
	}

	binary.BigEndian.PutUint16(out[ancount:ancount+2], 1)
	out = append(out, 0xc0, 0x0c)             // name pointer to offset 12
	out = append(out, 0x00, 0x01)             // TYPE A
	out = append(out, 0x00, 0x01)             // CLASS IN
	out = append(out, 0x00, 0x00, 0x00, 0x3c) // TTL 60
	out = append(out, 0x00, 0x04)             // RDLENGTH
	out = append(out, v4...)
	return out
}

// ---------------------------------------------------------------------------
// Transport-level resource controls
// ---------------------------------------------------------------------------

// TestAuditSlowlorisHeaderTimeout shows that an http.Server configured the way
// cmd/syfetch-proxy configures it holds a connection open indefinitely while a peer
// dribbles request headers. Neither the rate limiter nor the connection tracker has run
// at that point, so max_connections does not bound this.
func TestAuditSlowlorisHeaderTimeout(t *testing.T) {
	srv := NewProxyServer(ProxyServerConfig{
		Policy:  DefaultSecurityPolicy(),
		Tracker: NewConnectionTracker(2, 2),
		Logger:  quietLogger(),
	})

	// Exactly the server cmd/syfetch-proxy builds, including its header timeout.
	cfg := DefaultConfig()
	cfg.Server.ReadHeaderTimeoutSec = 1
	httpSrv := &http.Server{
		Handler:           srv,
		ReadHeaderTimeout: cfg.ReadHeaderTimeout(),
		ReadTimeout:       0,
		WriteTimeout:      0,
		IdleTimeout:       60 * time.Second,
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go httpSrv.Serve(ln)
	defer httpSrv.Close()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// Send a request line and then stall, never completing the header block.
	if _, err := conn.Write([]byte("GET /ws?target=example.com:443 HTTP/1.1\r\n")); err != nil {
		t.Fatal(err)
	}

	const budget = 3 * time.Second
	_ = conn.SetReadDeadline(time.Now().Add(budget))
	_, readErr := conn.Read(make([]byte, 1))

	var nerr net.Error
	if errors.As(readErr, &nerr) && nerr.Timeout() {
		t.Errorf("the server held a half-sent request open for %v without closing it. "+
			"http.Server is configured with no ReadHeaderTimeout and ReadTimeout=0, so an "+
			"unauthenticated peer can pin file descriptors indefinitely (slowloris) below "+
			"the layer where the rate limiter and connection tracker apply.", budget)
	}
}

// TestAuditRawTunnelDropsPipelinedBytes shows that hijacking the connection without
// draining the bufio.Reader silently discards any payload the client sent in the same
// TCP segment as its request headers -- which is what a client does when it writes its
// request and its first TLS ClientHello together.
func TestAuditRawTunnelDropsPipelinedBytes(t *testing.T) {
	const payload = "CLIENT-HELLO-BYTES"

	got := make(chan string, 1)
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		c, err := upstream.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, len(payload))
		n, _ := io.ReadFull(c, buf)
		got <- string(buf[:n])
	}()

	_, upPort, _ := net.SplitHostPort(upstream.Addr().String())

	policy := DefaultSecurityPolicy()
	policy.AllowPrivateIPs = true
	policy.AllowAllPorts = true

	srv := NewProxyServer(ProxyServerConfig{
		Policy:  policy,
		Tracker: NewConnectionTracker(0, 0),
		Logger:  quietLogger(),
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	httpSrv := &http.Server{Handler: srv}
	go httpSrv.Serve(ln)
	defer httpSrv.Close()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// Request headers and first payload bytes in a single write, as a real client does.
	req := fmt.Sprintf(
		"GET /raw?target=127.0.0.1:%s HTTP/1.1\r\nHost: proxy\r\n\r\n%s", upPort, payload)
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}

	select {
	case s := <-got:
		if s != payload {
			t.Errorf("upstream received %q, want %q", s, payload)
		}
	case <-time.After(3 * time.Second):
		t.Errorf("upstream never received the %d payload bytes that arrived in the same "+
			"segment as the request headers. Hijack() returns a *bufio.ReadWriter whose "+
			"buffer holds them, and handleRawStream discards it with `_`.", len(payload))
	}
}

// blockingConn is a net.Conn whose Read blocks until its deadline and whose Write always
// fails. It isolates the relay's wake-up behaviour from any real socket semantics.
type blockingConn struct {
	mu       sync.Mutex
	deadline time.Time
	wake     chan struct{}
	closed   bool
	writeErr error
}

func newBlockingConn(writeErr error) *blockingConn {
	return &blockingConn{wake: make(chan struct{}, 1), writeErr: writeErr}
}

func (c *blockingConn) Read(b []byte) (int, error) {
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return 0, io.EOF
		}
		d := c.deadline
		c.mu.Unlock()

		if !d.IsZero() && !time.Now().Before(d) {
			return 0, timeoutError{}
		}

		var timer <-chan time.Time
		if !d.IsZero() {
			t := time.NewTimer(time.Until(d))
			defer t.Stop()
			timer = t.C
		}
		select {
		case <-c.wake:
		case <-timer:
			return 0, timeoutError{}
		}
	}
}

func (c *blockingConn) Write(b []byte) (int, error) { return 0, c.writeErr }

func (c *blockingConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	c.signal()
	return nil
}

func (c *blockingConn) signal() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

func (c *blockingConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return nil
}

func (c *blockingConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	c.signal()
	return nil
}

func (c *blockingConn) SetWriteDeadline(time.Time) error { return nil }
func (c *blockingConn) LocalAddr() net.Addr              { return dummyAddr{} }
func (c *blockingConn) RemoteAddr() net.Addr             { return dummyAddr{} }

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

type dummyAddr struct{}

func (dummyAddr) Network() string { return "test" }
func (dummyAddr) String() string  { return "test" }

// oneShotConn yields a single byte on the first Read, then blocks like blockingConn.
type oneShotConn struct {
	*blockingConn
	once sync.Once
}

func (c *oneShotConn) Read(b []byte) (int, error) {
	first := false
	c.once.Do(func() { first = true })
	if first && len(b) > 0 {
		b[0] = 'x'
		return 1, nil
	}
	return c.blockingConn.Read(b)
}

// TestAuditRelayDuplexUnblocksPeerOnWriteError shows that when one direction fails to
// write, the opposite direction is not woken and the pair lingers until the idle timeout
// expires rather than tearing down promptly.
func TestAuditRelayDuplexUnblocksPeerOnWriteError(t *testing.T) {
	const idle = 6 * time.Second

	client := &oneShotConn{blockingConn: newBlockingConn(nil)}
	upstream := newBlockingConn(errors.New("upstream write failed"))

	done := make(chan struct{})
	go func() {
		relayDuplex(client, upstream, idle, 200*time.Millisecond)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(idle / 3):
		t.Errorf("relayDuplex did not tear down after a write error; it is waiting out the "+
			"%v idle timeout. On write failure the code calls src.SetReadDeadline(now), "+
			"which only unblocks the goroutine that is already exiting; it should call "+
			"dst.SetReadDeadline(now) to wake the peer goroutine.", idle)
		<-done
	}
}

// TestAuditWebSocketDialsBeforeUpgrade shows the server opens the upstream TCP
// connection before the WebSocket handshake completes, so a caller that never intends to
// upgrade can still drive outbound connections -- and can distinguish an open port from a
// closed one by the status code and error text.
func TestAuditWebSocketDialsBeforeUpgrade(t *testing.T) {
	dialed := make(chan struct{}, 1)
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
			select {
			case dialed <- struct{}{}:
			default:
			}
			c.Close()
		}
	}()

	_, upPort, _ := net.SplitHostPort(upstream.Addr().String())

	policy := DefaultSecurityPolicy()
	policy.AllowPrivateIPs = true
	policy.AllowAllPorts = true

	srv := NewProxyServer(ProxyServerConfig{
		Policy:  policy,
		Tracker: NewConnectionTracker(0, 0),
		Logger:  quietLogger(),
	})

	// A plain GET to /ws with no Upgrade header: the handshake cannot succeed.
	r := httptest.NewRequest(http.MethodGet,
		fmt.Sprintf("/ws?target=127.0.0.1:%s", upPort), nil)
	r.Header.Set("Upgrade", "websocket") // route to the WS handler without a valid key
	r.RemoteAddr = "203.0.113.5:40000"
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, r)

	select {
	case <-dialed:
		t.Errorf("the server dialled the upstream for a request that could never be "+
			"upgraded (response %d). Validation and dialling should happen after the "+
			"request is confirmed to be a valid WebSocket upgrade; otherwise the relay is "+
			"an unauthenticated outbound-connection primitive and a port-scan oracle.",
			w.Code)
	case <-time.After(500 * time.Millisecond):
	}
}
