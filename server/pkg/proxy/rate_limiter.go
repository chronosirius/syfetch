package proxy

import (
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// TokenBucketLimiter manages per-client IP token bucket rate limiters.
type TokenBucketLimiter struct {
	mu      sync.RWMutex
	buckets map[string]*clientBucket
	rate    float64       // Tokens per second
	burst   int           // Max token capacity
	ttl     time.Duration // Idle bucket TTL
	stopCh  chan struct{}
	once    sync.Once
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
		buckets: make(map[string]*clientBucket),
		rate:    rateRPS,
		burst:   burst,
		ttl:     cleanupInterval,
		stopCh:  make(chan struct{}),
	}

	go tbl.cleanupLoop(cleanupInterval)
	return tbl
}

// Close gracefully stops the cleanup background worker.
func (l *TokenBucketLimiter) Close() {
	l.once.Do(func() {
		close(l.stopCh)
	})
}

// Allow checks if the client IP has enough tokens. Returns allowed flag and wait duration.
func (l *TokenBucketLimiter) Allow(clientIP string) (bool, time.Duration) {
	bucket := l.getOrCreateBucket(clientIP)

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

	cutoff := time.Now().Add(-l.ttl)
	for ip, b := range l.buckets {
		b.mu.Lock()
		idle := b.lastAccess.Before(cutoff)
		b.mu.Unlock()
		if idle {
			delete(l.buckets, ip)
		}
	}
}

// ExtractClientIP retrieves the client IP address from RemoteAddr or forwarded headers.
func ExtractClientIP(r *http.Request, trustForwardedHeaders bool) string {
	if trustForwardedHeaders {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			clientIP := strings.TrimSpace(parts[0])
			if net.ParseIP(clientIP) != nil {
				return clientIP
			}
		}
		if xrip := r.Header.Get("X-Real-IP"); xrip != "" {
			clientIP := strings.TrimSpace(xrip)
			if net.ParseIP(clientIP) != nil {
				return clientIP
			}
		}
	}

	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}
