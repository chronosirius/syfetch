package proxy

import (
	"net/http/httptest"
	"testing"
	"time"
)

func TestTokenBucketRateLimiter(t *testing.T) {
	// Rate: 2 requests/sec, Burst: 3
	limiter := NewTokenBucketLimiter(2.0, 3, 100*time.Millisecond)
	defer limiter.Close()

	clientIP := "198.51.100.10"

	// 1. Initial burst capacity (3 tokens)
	for i := 0; i < 3; i++ {
		allowed, _ := limiter.Allow(clientIP)
		if !allowed {
			t.Fatalf("request %d in burst was unexpectedly throttled", i+1)
		}
	}

	// 2. 4th request immediately exhausted
	allowed, retryAfter := limiter.Allow(clientIP)
	if allowed {
		t.Fatalf("expected 4th request to be rate-limited")
	}
	if retryAfter <= 0 {
		t.Errorf("expected positive retry-after duration, got %v", retryAfter)
	}

	// 3. Different client IP has its own independent bucket
	otherIP := "198.51.100.20"
	otherAllowed, _ := limiter.Allow(otherIP)
	if !otherAllowed {
		t.Fatalf("distinct client IP was unexpectedly throttled")
	}

	// 4. Token refill after elapsed time
	time.Sleep(600 * time.Millisecond) // ~1 token refilled (at 2 RPS)
	refilledAllowed, _ := limiter.Allow(clientIP)
	if !refilledAllowed {
		t.Fatalf("expected token refill after sleep")
	}
}

func TestExtractClientIP(t *testing.T) {
	// 1. Direct RemoteAddr
	req1 := httptest.NewRequest("GET", "/", nil)
	req1.RemoteAddr = "203.0.113.50:54321"
	ip1 := ExtractClientIP(req1, false)
	if ip1 != "203.0.113.50" {
		t.Errorf("expected '203.0.113.50', got %s", ip1)
	}

	// 2. X-Forwarded-For ignored when trustForwardedHeaders is false
	req2 := httptest.NewRequest("GET", "/", nil)
	req2.RemoteAddr = "10.0.0.1:1234"
	req2.Header.Set("X-Forwarded-For", "203.0.113.99, 10.0.0.2")
	ip2 := ExtractClientIP(req2, false)
	if ip2 != "10.0.0.1" {
		t.Errorf("expected '10.0.0.1', got %s", ip2)
	}

	// 3. X-Forwarded-For respected when trustForwardedHeaders is true
	ip3 := ExtractClientIP(req2, true)
	if ip3 != "203.0.113.99" {
		t.Errorf("expected '203.0.113.99', got %s", ip3)
	}

	// 4. X-Real-IP respected when trustForwardedHeaders is true
	req4 := httptest.NewRequest("GET", "/", nil)
	req4.RemoteAddr = "10.0.0.1:1234"
	req4.Header.Set("X-Real-IP", "203.0.113.88")
	ip4 := ExtractClientIP(req4, true)
	if ip4 != "203.0.113.88" {
		t.Errorf("expected '203.0.113.88', got %s", ip4)
	}
}
