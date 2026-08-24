package proxy

import (
	"net/http/httptest"
	"testing"
)

func TestOriginValidationAndCredentials(t *testing.T) {
	// 1. Wildcard Origin ["*"]
	wildcardValidator := NewOriginValidator([]string{"*"}, true, 86400)

	req1 := httptest.NewRequest("GET", "/ws", nil)
	req1.Header.Set("Origin", "https://anything.com")
	rec1 := httptest.NewRecorder()

	allowed := wildcardValidator.SetCORSHeaders(rec1, req1, false)
	if !allowed {
		t.Fatalf("expected wildcard origin to be allowed")
	}
	// MDN/W3C: Wildcard MUST NOT send Access-Control-Allow-Credentials: true
	if rec1.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Errorf("expected '*', got %s", rec1.Header().Get("Access-Control-Allow-Origin"))
	}
	if rec1.Header().Get("Access-Control-Allow-Credentials") == "true" {
		t.Errorf("Access-Control-Allow-Credentials must NOT be true when origin is '*'")
	}

	// 2. Strict Origin Allowlist
	strictValidator := NewOriginValidator([]string{"https://app.example.com", "https://*.trusted.com"}, true, 86400)

	// Allowed exact origin
	req2 := httptest.NewRequest("GET", "/ws", nil)
	req2.Header.Set("Origin", "https://app.example.com")
	rec2 := httptest.NewRecorder()
	if !strictValidator.SetCORSHeaders(rec2, req2, false) {
		t.Fatalf("expected https://app.example.com to be allowed")
	}
	if rec2.Header().Get("Access-Control-Allow-Origin") != "https://app.example.com" {
		t.Errorf("expected echo of exact origin, got %s", rec2.Header().Get("Access-Control-Allow-Origin"))
	}
	if rec2.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Errorf("expected credentials: true for explicit origin")
	}

	// Disallowed origin
	req3 := httptest.NewRequest("GET", "/ws", nil)
	req3.Header.Set("Origin", "https://evil-attacker.com")
	rec3 := httptest.NewRecorder()
	if strictValidator.SetCORSHeaders(rec3, req3, false) {
		t.Fatalf("expected https://evil-attacker.com to be rejected")
	}

	// Subdomain wildcard match
	req4 := httptest.NewRequest("GET", "/ws", nil)
	req4.Header.Set("Origin", "https://sub.trusted.com")
	rec4 := httptest.NewRecorder()
	if !strictValidator.SetCORSHeaders(rec4, req4, false) {
		t.Fatalf("expected https://sub.trusted.com to match https://*.trusted.com")
	}
	if rec4.Header().Get("Access-Control-Allow-Origin") != "https://sub.trusted.com" {
		t.Errorf("expected echoed subdomain origin, got %s", rec4.Header().Get("Access-Control-Allow-Origin"))
	}

	// PNA Header
	req5 := httptest.NewRequest("GET", "/ws", nil)
	req5.Header.Set("Origin", "https://app.example.com")
	rec5 := httptest.NewRecorder()
	strictValidator.SetCORSHeaders(rec5, req5, true)
	if rec5.Header().Get("Access-Control-Allow-Private-Network") != "true" {
		t.Errorf("expected Access-Control-Allow-Private-Network: true when allowPNA=true")
	}
}

func TestNonBrowserRequestOriginAllowed(t *testing.T) {
	strictValidator := NewOriginValidator([]string{"https://app.example.com"}, true, 86400)

	req := httptest.NewRequest("GET", "/ws", nil) // No Origin header
	rec := httptest.NewRecorder()

	allowed := strictValidator.SetCORSHeaders(rec, req, false)
	if !allowed {
		t.Fatalf("expected non-browser request without Origin header to be allowed")
	}
}
