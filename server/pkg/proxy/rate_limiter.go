package proxy

import (
	"math"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// DefaultMaxBuckets caps the size of the per-key bucket map. Without a cap a client
// that can vary its key -- any IPv6 client, or any client at all when forwarded headers
// are trusted -- can grow the map without bound between cleanup sweeps.
const DefaultMaxBuckets = 200_000

// TokenBucketLimiter manages per-client IP token bucket rate limiters.
type TokenBucketLimiter struct {
	mu         sync.RWMutex
	buckets    map[string]*clientBucket
	rate       float64       // Tokens per second
	burst      int           // Max token capacity
	ttl        time.Duration // Idle bucket TTL
	maxBuckets int           // Hard cap on tracked keys
	stopCh     chan struct{}
	once       sync.Once
}

type clientBucket struct {
	mu         sync.Mutex
	tokens     float64
	lastRefill time.Time
	lastAccess time.Time
}

// NewTokenBucketLimiter creates a new rate limiter with background cleanup.
func NewTokenBucketLimiter(rateRPS float64, burst int, cleanupInterval time.Duration) *TokenBucketLimiter {
	if rateRPS <= 0 {
		rateRPS = 10.0
	}
	if burst <= 0 {
		burst = 30
	}
	if cleanupInterval <= 0 {
		cleanupInterval = 5 * time.Minute
	}

	tbl := &TokenBucketLimiter{
		buckets:    make(map[string]*clientBucket),
		rate:       rateRPS,
		burst:      burst,
		ttl:        cleanupInterval,
		maxBuckets: DefaultMaxBuckets,
		stopCh:     make(chan struct{}),
	}

	go tbl.cleanupLoop(cleanupInterval)
	return tbl
}

// RateLimitKey normalises a client address into the key the limiter buckets on.
//
// IPv6 is reduced to its /64 prefix. A residential IPv6 allocation is a /64 or larger,
// so keying on the full 128-bit address lets one host mint an effectively unlimited
// number of fresh buckets by varying the interface identifier.
func RateLimitKey(clientIP string) string {
	addr, err := netip.ParseAddr(clientIP)
	if err != nil {
		return clientIP
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String()
	}
	prefix, err := addr.Prefix(64)
	if err != nil {
		return addr.String()
	}
	return prefix.String()
}

// Close gracefully stops the cleanup background worker.
func (l *TokenBucketLimiter) Close() {
	l.once.Do(func() {
		close(l.stopCh)
	})
}

// Allow checks if the client IP has enough tokens. Returns allowed flag and wait duration.
func (l *TokenBucketLimiter) Allow(clientIP string) (bool, time.Duration) {
	bucket := l.getOrCreateBucket(RateLimitKey(clientIP))
	if bucket == nil {
		// The bucket table is full. Fail closed rather than admitting unlimited
		// unaccounted traffic.
		return false, time.Second
	}

	bucket.mu.Lock()
	defer bucket.mu.Unlock()

	now := time.Now()
	elapsed := now.Sub(bucket.lastRefill).Seconds()
	bucket.tokens = math.Min(float64(l.burst), bucket.tokens+elapsed*l.rate)
	bucket.lastRefill = now
	bucket.lastAccess = now

	if bucket.tokens >= 1.0 {
		bucket.tokens -= 1.0
		return true, 0
	}

	missing := 1.0 - bucket.tokens
	retryAfter := time.Duration(math.Ceil(missing/l.rate)) * time.Second
	if retryAfter < time.Second {
		retryAfter = time.Second
	}
	return false, retryAfter
}

func (l *TokenBucketLimiter) getOrCreateBucket(ip string) *clientBucket {
	l.mu.RLock()
	bucket, exists := l.buckets[ip]
	l.mu.RUnlock()
	if exists {
		return bucket
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	if bucket, exists = l.buckets[ip]; exists {
		return bucket
	}

	if l.maxBuckets > 0 && len(l.buckets) >= l.maxBuckets {
		l.evictIdleLocked()
		if len(l.buckets) >= l.maxBuckets {
			return nil
		}
	}

	bucket = &clientBucket{
		tokens:     float64(l.burst),
		lastRefill: time.Now(),
		lastAccess: time.Now(),
	}
	l.buckets[ip] = bucket
	return bucket
}

func (l *TokenBucketLimiter) cleanupLoop(interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			l.cleanup()
		case <-l.stopCh:
			return
		}
	}
}

func (l *TokenBucketLimiter) cleanup() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.evictIdleLocked()
}

// evictIdleLocked removes buckets that carry no rate-limiting state worth keeping: those
// idle for longer than the TTL, and those that would have refilled to capacity by now,
// since re-creating such a bucket yields exactly the same decision. The caller must hold
// l.mu for writing.
func (l *TokenBucketLimiter) evictIdleLocked() {
	now := time.Now()
	cutoff := now.Add(-l.ttl)
	for ip, b := range l.buckets {
		b.mu.Lock()
		refilled := b.tokens + now.Sub(b.lastRefill).Seconds()*l.rate
		disposable := b.lastAccess.Before(cutoff) || refilled >= float64(l.burst)
		b.mu.Unlock()
		if disposable {
			delete(l.buckets, ip)
		}
	}
}

// ExtractClientIP retrieves the client IP address from RemoteAddr or forwarded headers.
//
// Deprecated: prefer ExtractClientIPTrusted, which will only honour forwarded headers
// from a peer inside a configured trusted-proxy range. This form trusts the headers from
// any peer whenever trustForwardedHeaders is set, which is a rate-limit and
// connection-cap bypass on a directly reachable server.
func ExtractClientIP(r *http.Request, trustForwardedHeaders bool) string {
	var trusted []netip.Prefix
	if trustForwardedHeaders {
		trusted = TrustAllProxies
	}
	return ExtractClientIPTrusted(r, trusted)
}

// TrustAllProxies accepts forwarded headers from any peer. It reproduces the legacy
// trust_forwarded_headers behaviour and is unsafe on a directly reachable server.
var TrustAllProxies = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/0"),
	netip.MustParsePrefix("::/0"),
}

// DefaultTrustedProxies is the conventional set for a reverse proxy on the same host or
// inside a private network: loopback and the RFC 1918 / RFC 4193 ranges.
var DefaultTrustedProxies = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
}

// ExtractClientIPTrusted determines the client address, honouring forwarded headers only
// when the immediate peer falls inside one of the trustedProxies prefixes. With an empty
// list the TCP peer address is always used.
//
// Headers are consulted in order: RFC 7239 Forwarded, X-Forwarded-For, X-Real-IP.
func ExtractClientIPTrusted(r *http.Request, trustedProxies []netip.Prefix) string {
	peer := peerAddr(r)

	if len(trustedProxies) == 0 || !addrInPrefixes(peer, trustedProxies) {
		return peer
	}

	if fwd := r.Header.Get("Forwarded"); fwd != "" {
		if ip := parseForwardedFor(fwd); ip != "" {
			return ip
		}
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		// The left-most entry is the originating client as recorded by the first proxy.
		clientIP := strings.TrimSpace(strings.Split(xff, ",")[0])
		if normalized := normalizeIP(clientIP); normalized != "" {
			return normalized
		}
	}
	if xrip := strings.TrimSpace(r.Header.Get("X-Real-IP")); xrip != "" {
		if normalized := normalizeIP(xrip); normalized != "" {
			return normalized
		}
	}

	return peer
}

// parseForwardedFor extracts the first `for=` value from an RFC 7239 Forwarded header.
func parseForwardedFor(header string) string {
	// Only the first forwarded-element matters; it is the hop closest to the client.
	element := strings.Split(header, ",")[0]
	for _, pair := range strings.Split(element, ";") {
		key, value, ok := strings.Cut(strings.TrimSpace(pair), "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "for") {
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), `"`)
		// RFC 7239 node identifiers may be bracketed IPv6, may carry a port, and may be
		// the obfuscated forms "unknown" or "_name", which carry no address.
		value = strings.TrimSuffix(strings.TrimPrefix(value, "["), "]")
		if host, _, err := net.SplitHostPort(value); err == nil {
			value = strings.Trim(host, "[]")
		}
		return normalizeIP(value)
	}
	return ""
}

// normalizeIP returns the canonical form of an IP literal, or "" if it is not one.
func normalizeIP(s string) string {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return ""
	}
	return addr.Unmap().String()
}

func peerAddr(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || host == "" {
		host = r.RemoteAddr
	}
	if normalized := normalizeIP(host); normalized != "" {
		return normalized
	}
	return host
}

func addrInPrefixes(ip string, prefixes []netip.Prefix) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
