package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAuthPolicyChannels(t *testing.T) {
	policy := AuthPolicy{
		Enabled:       true,
		AllowedTokens: []string{"secret-key-123", "backup-key-456"},
	}

	tests := []struct {
		name       string
		reqFunc    func() *http.Request
		shouldPass bool
	}{
		{
			name: "No Auth Provided",
			reqFunc: func() *http.Request {
				return httptest.NewRequest("GET", "/ws?target=example.com:443", nil)
			},
			shouldPass: false,
		},
		{
			name: "Invalid Bearer Token",
			reqFunc: func() *http.Request {
				req := httptest.NewRequest("GET", "/ws?target=example.com:443", nil)
				req.Header.Set("Authorization", "Bearer wrong-token")
				return req
			},
			shouldPass: false,
		},
		{
			name: "Valid Authorization Bearer Header",
			reqFunc: func() *http.Request {
				req := httptest.NewRequest("GET", "/ws?target=example.com:443", nil)
				req.Header.Set("Authorization", "Bearer secret-key-123")
				return req
			},
			shouldPass: true,
		},
		{
			name: "Valid Case-Insensitive Bearer Header",
			reqFunc: func() *http.Request {
				req := httptest.NewRequest("GET", "/ws?target=example.com:443", nil)
				req.Header.Set("Authorization", "bearer backup-key-456")
				return req
			},
			shouldPass: true,
		},
		{
			name: "Valid X-API-Key Header",
			reqFunc: func() *http.Request {
				req := httptest.NewRequest("GET", "/ws?target=example.com:443", nil)
				req.Header.Set("X-API-Key", "secret-key-123")
				return req
			},
			shouldPass: true,
		},
		{
			name: "Valid ?token= Query Parameter (Browser WebSocket Support)",
			reqFunc: func() *http.Request {
				return httptest.NewRequest("GET", "/ws?target=example.com:443&token=secret-key-123", nil)
			},
			shouldPass: true,
		},
		{
			name: "Valid ?api_key= Query Parameter",
			reqFunc: func() *http.Request {
				return httptest.NewRequest("GET", "/ws?target=example.com:443&api_key=backup-key-456", nil)
			},
			shouldPass: true,
		},
		{
			name: "Valid Proxy-Authorization Header (CONNECT Support)",
			reqFunc: func() *http.Request {
				req := httptest.NewRequest("CONNECT", "example.com:443", nil)
				req.Header.Set("Proxy-Authorization", "Bearer backup-key-456")
				return req
			},
			shouldPass: true,
		},
		{
			name: "Wrong Length Token",
			reqFunc: func() *http.Request {
				req := httptest.NewRequest("GET", "/ws?target=example.com:443", nil)
				req.Header.Set("Authorization", "Bearer short")
				return req
			},
			shouldPass: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := policy.AuthenticateRequest(tt.reqFunc())
			if tt.shouldPass && err != nil {
				t.Fatalf("expected request to authenticate, got err: %v", err)
			}
			if !tt.shouldPass && err == nil {
				t.Fatalf("expected request to fail authentication, got nil")
			}
		})
	}
}

func TestAuthPolicyDisabled(t *testing.T) {
	disabledPolicy := AuthPolicy{
		Enabled: false,
	}

	req := httptest.NewRequest("GET", "/ws?target=example.com:443", nil)
	if err := disabledPolicy.AuthenticateRequest(req); err != nil {
		t.Fatalf("expected public access when auth disabled, got err: %v", err)
	}
}
