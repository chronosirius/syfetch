package proxy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultConfigValues(t *testing.T) {
	cfg := DefaultConfig()

	if cfg.Server.Host != "0.0.0.0" {
		t.Errorf("expected host '0.0.0.0', got %s", cfg.Server.Host)
	}
	if cfg.Server.Port != 8080 {
		t.Errorf("expected port 8080, got %d", cfg.Server.Port)
	}
	if cfg.Security.AllowPrivateIPs != false {
		t.Errorf("expected AllowPrivateIPs=false by default")
	}
	if len(cfg.Security.AllowedPorts) != 4 {
		t.Errorf("expected 4 default allowed ports, got %d", len(cfg.Security.AllowedPorts))
	}
	if cfg.Auth.Enabled != false {
		t.Errorf("expected Auth.Enabled=false by default")
	}
	if cfg.RateLimit.Enabled != false {
		t.Errorf("expected RateLimit.Enabled=false by default")
	}
	if cfg.WebSocket.ReadLimitBytes != 10485760 {
		t.Errorf("expected 10MB read limit, got %d", cfg.WebSocket.ReadLimitBytes)
	}
	if cfg.WebSocket.BufferSizeBytes != 32768 {
		t.Errorf("expected 32KB buffer size, got %d", cfg.WebSocket.BufferSizeBytes)
	}
}

func TestLoadConfigFileValid(t *testing.T) {
	tomlData := `
[server]
host = "127.0.0.1"
port = 9090
dial_timeout_sec = 15
idle_timeout_sec = 120
max_connections = 500
max_connections_per_ip = 25
shutdown_grace_period_sec = 10
allow_private_network = true
trust_forwarded_headers = true

[security]
allow_private_ips = true
allowed_ports = [443, 8443]
blocked_cidrs = ["100.64.0.0/10"]

[auth]
enabled = true
allowed_tokens = ["test-token-1", "test-token-2"]

[cors]
allowed_origins = ["https://app.example.com"]
allow_credentials = true
max_age_sec = 3600

[rate_limit]
enabled = true
requests_per_minute = 60.0
burst = 10
cleanup_interval_sec = 120

[websocket]
read_limit_bytes = 20971520
buffer_size_bytes = 65536
`
	tmpDir := t.TempDir()
	configFile := filepath.Join(tmpDir, "syfetch.toml")
	if err := os.WriteFile(configFile, []byte(tomlData), 0644); err != nil {
		t.Fatalf("failed to write temp config: %v", err)
	}

	cfg, err := LoadConfigFile(configFile)
	if err != nil {
		t.Fatalf("LoadConfigFile failed: %v", err)
	}

	if cfg.Server.Host != "127.0.0.1" || cfg.Server.Port != 9090 {
		t.Errorf("server host/port not parsed correctly: %s:%d", cfg.Server.Host, cfg.Server.Port)
	}
	if !cfg.Security.AllowPrivateIPs {
		t.Errorf("expected AllowPrivateIPs=true")
	}
	if !cfg.Auth.Enabled || len(cfg.Auth.AllowedTokens) != 2 {
		t.Errorf("auth settings not parsed correctly")
	}
	if !cfg.RateLimit.Enabled || cfg.RateLimit.Burst != 10 {
		t.Errorf("rate limit settings not parsed correctly")
	}
	if cfg.WebSocket.ReadLimitBytes != 20971520 || cfg.WebSocket.BufferSizeBytes != 65536 {
		t.Errorf("websocket settings not parsed correctly")
	}

	// Test factory methods
	secPolicy, err := cfg.BuildSecurityPolicy()
	if err != nil {
		t.Fatalf("BuildSecurityPolicy failed: %v", err)
	}
	if !secPolicy.AllowPrivateIPs || !secPolicy.AllowedPorts[443] {
		t.Errorf("built security policy mismatch: %+v", secPolicy)
	}

	authPolicy := cfg.BuildAuthPolicy()
	if !authPolicy.Enabled || len(authPolicy.AllowedTokens) != 2 {
		t.Errorf("built auth policy mismatch")
	}

	originVal := cfg.BuildOriginValidator()
	if !originVal.IsOriginAllowed("https://app.example.com") {
		t.Errorf("built origin validator rejected allowed origin")
	}

	rateLimiter := cfg.BuildRateLimiter()
	if rateLimiter == nil {
		t.Errorf("expected rate limiter to be created")
	} else {
		rateLimiter.Close()
	}

	tracker := cfg.BuildConnectionTracker()
	if tracker == nil || tracker.maxConnections != 500 {
		t.Errorf("tracker mismatch")
	}
}

func TestLoadConfigFileInvalidSyntax(t *testing.T) {
	badToml := `
[server
port = "not an int"
`
	tmpDir := t.TempDir()
	configFile := filepath.Join(tmpDir, "bad.toml")
	_ = os.WriteFile(configFile, []byte(badToml), 0644)

	_, err := LoadConfigFile(configFile)
	if err == nil {
		t.Fatalf("expected syntax error on invalid TOML, got nil")
	}
}

func TestLoadConfigFileNotFound(t *testing.T) {
	_, err := LoadConfigFile("non_existent_file_path_12345.toml")
	if err == nil {
		t.Fatalf("expected error for non-existent file, got nil")
	}
}

func TestConfigValidationErrors(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		{
			name: "Invalid Port",
			mutate: func(c *Config) {
				c.Server.Port = 70000
			},
			wantErr: "server.port must be between 1 and 65535",
		},
		{
			name: "Negative Dial Timeout",
			mutate: func(c *Config) {
				c.Server.DialTimeoutSec = 0
			},
			wantErr: "server.dial_timeout_sec must be positive",
		},
		{
			name: "Negative Idle Timeout",
			mutate: func(c *Config) {
				c.Server.IdleTimeoutSec = -1
			},
			wantErr: "server.idle_timeout_sec must be positive",
		},
		{
			name: "Negative Shutdown Grace Period",
			mutate: func(c *Config) {
				c.Server.ShutdownGracePeriodSec = -5
			},
			wantErr: "server.shutdown_grace_period_sec cannot be negative",
		},
		{
			name: "Invalid Blocked CIDR",
			mutate: func(c *Config) {
				c.Security.BlockedCIDRs = []string{"not-a-cidr"}
			},
			wantErr: "invalid CIDR",
		},
		{
			name: "Invalid Allowed Port",
			mutate: func(c *Config) {
				c.Security.AllowedPorts = []int{0}
			},
			wantErr: "security.allowed_ports contains invalid port 0",
		},
		{
			name: "Auth Enabled Without Tokens",
			mutate: func(c *Config) {
				c.Auth.Enabled = true
				c.Auth.AllowedTokens = []string{}
			},
			wantErr: "auth.allowed_tokens is empty",
		},
		{
			name: "Auth Enabled With Empty String Token",
			mutate: func(c *Config) {
				c.Auth.Enabled = true
				c.Auth.AllowedTokens = []string{""}
			},
			wantErr: "auth.allowed_tokens contains empty token",
		},
		{
			name: "Invalid Rate Limit Requests",
			mutate: func(c *Config) {
				c.RateLimit.Enabled = true
				c.RateLimit.RequestsPerMinute = -1
			},
			wantErr: "rate_limit.requests_per_minute must be positive",
		},
		{
			name: "Invalid Rate Limit Burst",
			mutate: func(c *Config) {
				c.RateLimit.Enabled = true
				c.RateLimit.Burst = 0
			},
			wantErr: "rate_limit.burst must be positive",
		},
		{
			name: "Invalid WebSocket Read Limit",
			mutate: func(c *Config) {
				c.WebSocket.ReadLimitBytes = 0
			},
			wantErr: "websocket.read_limit_bytes must be positive",
		},
		{
			name: "Invalid WebSocket Buffer Size",
			mutate: func(c *Config) {
				c.WebSocket.BufferSizeBytes = -10
			},
			wantErr: "websocket.buffer_size_bytes must be positive",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			tt.mutate(&cfg)
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("expected validation error, got nil")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("expected error containing %q, got %q", tt.wantErr, err.Error())
			}
		})
	}
}
