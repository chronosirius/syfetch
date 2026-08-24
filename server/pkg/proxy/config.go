package proxy

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"
)

// Config holds all configuration sections for the syfetch proxy server.
type Config struct {
	Server    ServerConfig    `toml:"server"`
	Security  SecurityConfig  `toml:"security"`
	Auth      AuthConfig      `toml:"auth"`
	CORS      CORSConfig      `toml:"cors"`
	RateLimit RateLimitConfig `toml:"rate_limit"`
	WebSocket WebSocketConfig `toml:"websocket"`
	Privacy   PrivacyConfig   `toml:"privacy"`
}

// ServerConfig defines network binding, timeouts, connection limits, and graceful shutdown.
type ServerConfig struct {
	Host                   string `toml:"host"`
	Port                   int    `toml:"port"`
	DialTimeoutSec         int    `toml:"dial_timeout_sec"`
	IdleTimeoutSec         int    `toml:"idle_timeout_sec"`
	MaxConnections         int    `toml:"max_connections"`
	MaxConnectionsPerIP    int    `toml:"max_connections_per_ip"`
	ShutdownGracePeriodSec int    `toml:"shutdown_grace_period_sec"`
	AllowPrivateNetwork    bool   `toml:"allow_private_network"`
	TrustForwardedHeaders  bool   `toml:"trust_forwarded_headers"`
	// TrustedProxyCIDRs restricts which immediate peers may set X-Forwarded-For,
	// X-Real-IP, or Forwarded. Empty means the conventional loopback and private ranges.
	// Set it to ["0.0.0.0/0", "::/0"] only if every path to this server passes through a
	// proxy that overwrites those headers.
	TrustedProxyCIDRs []string `toml:"trusted_proxy_cidrs"`
	// ReadHeaderTimeoutSec bounds how long a peer may take to send a complete request
	// header block. Without it a stalled peer pins a file descriptor indefinitely.
	ReadHeaderTimeoutSec int `toml:"read_header_timeout_sec"`
}

// SecurityConfig defines SSRF defenses, allowed ports, and custom blocked CIDR ranges.
type SecurityConfig struct {
	AllowPrivateIPs bool     `toml:"allow_private_ips"`
	AllowedPorts    []int    `toml:"allowed_ports"`
	AllowAllPorts   bool     `toml:"allow_all_ports"`
	BlockedCIDRs    []string `toml:"blocked_cidrs"`
}

// AuthConfig defines caller authentication requirements and token allowlists.
type AuthConfig struct {
	Enabled       bool     `toml:"enabled"`
	AllowedTokens []string `toml:"allowed_tokens"`
}

// CORSConfig defines allowed browser origins, credential handling, and preflight caching.
type CORSConfig struct {
	AllowedOrigins   []string `toml:"allowed_origins"`
	AllowCredentials bool     `toml:"allow_credentials"`
	MaxAgeSec        int      `toml:"max_age_sec"`
}

// RateLimitConfig defines per-client IP token bucket rate limiting.
type RateLimitConfig struct {
	Enabled            bool    `toml:"enabled"`
	RequestsPerMinute  float64 `toml:"requests_per_minute"`
	Burst              int     `toml:"burst"`
	CleanupIntervalSec int     `toml:"cleanup_interval_sec"`
}

// WebSocketConfig defines frame read limits and buffer pooling sizes.
type WebSocketConfig struct {
	ReadLimitBytes  int64 `toml:"read_limit_bytes"`
	BufferSizeBytes int   `toml:"buffer_size_bytes"`
}

// PrivacyConfig defines transparency metadata returned by the /privacy endpoint.
type PrivacyConfig struct {
	Description          string `toml:"description"`
	ZeroKnowledge        bool   `toml:"zero_knowledge"`
	LogsRequests         bool   `toml:"logs_requests"`
	TLSTermination       string `toml:"tls_termination"`
	RequireConsent       bool   `toml:"require_consent"`
	ConsentCheckmarkText string `toml:"consent_text"`
	SourceCodeURL        string `toml:"source_code_url"`
	BinarySHA256         string `toml:"binary_sha256"`
}

// ToPrivacyInfo converts PrivacyConfig to PrivacyInfo used by ProxyServer.
func (p PrivacyConfig) ToPrivacyInfo() PrivacyInfo {
	src := p.SourceCodeURL
	if src == "" {
		src = "https://github.com/chronosirius/syfetch"
	}
	binHash := p.BinarySHA256
	if binHash == "" {
		binHash = ComputeBinarySHA256()
	}
	return PrivacyInfo{
		Type:                     "blind-proxy",
		Description:              p.Description,
		ZeroKnowledge:            p.ZeroKnowledge,
		LogsRequests:             p.LogsRequests,
		TLSTermination:           p.TLSTermination,
		RequiresConsentCheckmark: p.RequireConsent,
		ConsentCheckmarkText:     p.ConsentCheckmarkText,
		BinarySHA256:             binHash,
		BinarySha256:             binHash,
		SourceCodeURL:            src,
		SourceCodeUrl:            src,
	}
}

// DefaultConfig returns a secure default configuration suitable for production.
func DefaultConfig() Config {
	return Config{
		Server: ServerConfig{
			Host:                   "0.0.0.0",
			Port:                   8080,
			DialTimeoutSec:         10,
			IdleTimeoutSec:         60,
			MaxConnections:         1000,
			MaxConnectionsPerIP:    50,
			ShutdownGracePeriodSec: 5,
			AllowPrivateNetwork:    false,
			TrustForwardedHeaders:  false,
			TrustedProxyCIDRs:      nil,
			ReadHeaderTimeoutSec:   10,
		},
		Security: SecurityConfig{
			AllowPrivateIPs: false,
			AllowedPorts:    []int{80, 443, 8080, 8443},
			AllowAllPorts:   false,
			BlockedCIDRs:    nil,
		},
		Auth: AuthConfig{
			Enabled:       false,
			AllowedTokens: nil,
		},
		CORS: CORSConfig{
			AllowedOrigins:   []string{"*"},
			AllowCredentials: true,
			MaxAgeSec:        86400,
		},
		RateLimit: RateLimitConfig{
			Enabled:            false,
			RequestsPerMinute:  120.0,
			Burst:              30,
			CleanupIntervalSec: 300,
		},
		WebSocket: WebSocketConfig{
			ReadLimitBytes:  10 * 1024 * 1024, // 10 MB
			BufferSizeBytes: 32 * 1024,        // 32 KB
		},
		Privacy: PrivacyConfig{
			Description:          "syfetch operates as a blind Layer 4 byte relay. The TLS handshake and encryption are performed directly on your device, ensuring zero visibility into passwords, headers, or request contents.",
			ZeroKnowledge:        true,
			LogsRequests:         false,
			TLSTermination:       "client",
			RequireConsent:       true,
			ConsentCheckmarkText: "I understand that traffic through this blind proxy is end-to-end encrypted directly on my device and the proxy operator has zero visibility into my credentials or data.",
			SourceCodeURL:        "https://github.com/chronosirius/syfetch",
		},
	}
}

// LoadConfigFile reads and parses a TOML file from path, merging over defaults.
func LoadConfigFile(path string) (Config, error) {
	cfg := DefaultConfig()
	if strings.TrimSpace(path) == "" {
		return cfg, nil
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("failed to read config file %q: %w", path, err)
	}

	if err := toml.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("failed to parse TOML config %q: %w", path, err)
	}

	if err := cfg.Validate(); err != nil {
		return cfg, fmt.Errorf("invalid configuration in %q: %w", path, err)
	}

	return cfg, nil
}

// Validate checks that all configuration fields contain legal and safe values.
func (c *Config) Validate() error {
	if c.Server.Port < 1 || c.Server.Port > 65535 {
		return fmt.Errorf("server.port must be between 1 and 65535, got %d", c.Server.Port)
	}
	if c.Server.DialTimeoutSec <= 0 {
		return fmt.Errorf("server.dial_timeout_sec must be positive, got %d", c.Server.DialTimeoutSec)
	}
	if c.Server.IdleTimeoutSec <= 0 {
		return fmt.Errorf("server.idle_timeout_sec must be positive, got %d", c.Server.IdleTimeoutSec)
	}
	if c.Server.ShutdownGracePeriodSec < 0 {
		return fmt.Errorf("server.shutdown_grace_period_sec cannot be negative, got %d", c.Server.ShutdownGracePeriodSec)
	}
	if c.Server.ReadHeaderTimeoutSec < 0 {
		return fmt.Errorf("server.read_header_timeout_sec cannot be negative, got %d", c.Server.ReadHeaderTimeoutSec)
	}
	for _, cidr := range c.Server.TrustedProxyCIDRs {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			return fmt.Errorf("server.trusted_proxy_cidrs contains invalid CIDR %q: %w", cidr, err)
		}
	}

	// Validate Security
	if !c.Security.AllowAllPorts {
		for _, port := range c.Security.AllowedPorts {
			if port < 1 || port > 65535 {
				return fmt.Errorf("security.allowed_ports contains invalid port %d", port)
			}
		}
	}
	for _, cidr := range c.Security.BlockedCIDRs {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			return fmt.Errorf("security.blocked_cidrs contains invalid CIDR %q: %w", cidr, err)
		}
	}

	// Validate Auth
	if c.Auth.Enabled {
		if len(c.Auth.AllowedTokens) == 0 {
			return errors.New("auth.enabled is true but auth.allowed_tokens is empty")
		}
		for i, tok := range c.Auth.AllowedTokens {
			if strings.TrimSpace(tok) == "" {
				return fmt.Errorf("auth.allowed_tokens contains empty token at index %d", i)
			}
		}
	}

	// Validate Rate Limiting
	if c.RateLimit.Enabled {
		if c.RateLimit.RequestsPerMinute <= 0 {
			return fmt.Errorf("rate_limit.requests_per_minute must be positive, got %f", c.RateLimit.RequestsPerMinute)
		}
		if c.RateLimit.Burst <= 0 {
			return fmt.Errorf("rate_limit.burst must be positive, got %d", c.RateLimit.Burst)
		}
	}

	// Validate WebSocket
	if c.WebSocket.ReadLimitBytes <= 0 {
		return fmt.Errorf("websocket.read_limit_bytes must be positive, got %d", c.WebSocket.ReadLimitBytes)
	}
	if c.WebSocket.BufferSizeBytes <= 0 {
		return fmt.Errorf("websocket.buffer_size_bytes must be positive, got %d", c.WebSocket.BufferSizeBytes)
	}

	return nil
}

// BuildSecurityPolicy creates a runtime SecurityPolicy from the configuration.
func (c *Config) BuildSecurityPolicy() (*SecurityPolicy, error) {
	allowedPorts := make(map[int]bool, len(c.Security.AllowedPorts))
	for _, p := range c.Security.AllowedPorts {
		allowedPorts[p] = true
	}

	var customBlocked []netip.Prefix
	for _, cidr := range c.Security.BlockedCIDRs {
		pfx, err := netip.ParsePrefix(cidr)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", cidr, err)
		}
		customBlocked = append(customBlocked, pfx)
	}

	return &SecurityPolicy{
		AllowPrivateIPs: c.Security.AllowPrivateIPs,
		AllowedPorts:    allowedPorts,
		AllowAllPorts:   c.Security.AllowAllPorts,
		CustomBlocked:   customBlocked,
	}, nil
}

// BuildAuthPolicy creates the AuthPolicy for caller authentication.
func (c *Config) BuildAuthPolicy() AuthPolicy {
	return AuthPolicy{
		Enabled:       c.Auth.Enabled,
		AllowedTokens: c.Auth.AllowedTokens,
	}
}

// BuildOriginValidator creates the OriginValidator for CORS validation.
func (c *Config) BuildOriginValidator() *OriginValidator {
	return NewOriginValidator(
		c.CORS.AllowedOrigins,
		c.CORS.AllowCredentials,
		c.CORS.MaxAgeSec,
	)
}

// BuildRateLimiter creates the token bucket rate limiter if enabled.
func (c *Config) BuildRateLimiter() *TokenBucketLimiter {
	if !c.RateLimit.Enabled {
		return nil
	}
	rps := c.RateLimit.RequestsPerMinute / 60.0
	cleanupInterval := time.Duration(c.RateLimit.CleanupIntervalSec) * time.Second
	return NewTokenBucketLimiter(rps, c.RateLimit.Burst, cleanupInterval)
}

// BuildConnectionTracker creates the connection tracker with configured limits.
func (c *Config) BuildConnectionTracker() *ConnectionTracker {
	return NewConnectionTracker(c.Server.MaxConnections, c.Server.MaxConnectionsPerIP)
}

// BuildTrustedProxies resolves the prefixes whose forwarded headers are honoured.
// Returns nil when forwarded headers are not trusted at all.
func (c *Config) BuildTrustedProxies() ([]netip.Prefix, error) {
	if !c.Server.TrustForwardedHeaders {
		return nil, nil
	}
	if len(c.Server.TrustedProxyCIDRs) == 0 {
		return DefaultTrustedProxies, nil
	}
	prefixes := make([]netip.Prefix, 0, len(c.Server.TrustedProxyCIDRs))
	for _, cidr := range c.Server.TrustedProxyCIDRs {
		pfx, err := netip.ParsePrefix(cidr)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted proxy CIDR %q: %w", cidr, err)
		}
		prefixes = append(prefixes, pfx)
	}
	return prefixes, nil
}

// ReadHeaderTimeout returns the bound on how long a peer may take to send request headers.
func (c *Config) ReadHeaderTimeout() time.Duration {
	if c.Server.ReadHeaderTimeoutSec <= 0 {
		return 10 * time.Second
	}
	return time.Duration(c.Server.ReadHeaderTimeoutSec) * time.Second
}

// DialTimeout returns the time.Duration for upstream dialing.
func (c *Config) DialTimeout() time.Duration {
	return time.Duration(c.Server.DialTimeoutSec) * time.Second
}

// IdleTimeout returns the time.Duration for idle connections.
func (c *Config) IdleTimeout() time.Duration {
	return time.Duration(c.Server.IdleTimeoutSec) * time.Second
}

// ShutdownTimeout returns the time.Duration for graceful shutdown.
func (c *Config) ShutdownTimeout() time.Duration {
	return time.Duration(c.Server.ShutdownGracePeriodSec) * time.Second
}
