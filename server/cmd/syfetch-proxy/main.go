package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"syfetch/pkg/proxy"
)

func main() {
	// 1. Declare CLI flags
	configPath := flag.String("config", "", "Path to TOML configuration file (e.g. syfetch.toml)")
	portFlag := flag.Int("port", 8080, "Port for the proxy server to listen on")
	hostFlag := flag.String("host", "0.0.0.0", "Host address to bind to")
	allowPrivateIPsFlag := flag.Bool("allow-private-ips", false, "Allow connections to private / loopback IPs (SSRF override for local dev)")
	allowedPortsFlag := flag.String("allowed-ports", "", "Comma-separated list of allowed upstream ports (e.g. 80,443,8443 or empty/asterisk for all)")
	authTokenFlag := flag.String("auth-token", "", "Authentication token to require on proxy requests")
	dialTimeoutFlag := flag.Int("dial-timeout", 10, "Upstream connection timeout in seconds")
	idleTimeoutFlag := flag.Int("idle-timeout", 60, "Connection idle timeout in seconds")
	allowPNAFlag := flag.Bool("allow-private-network", false, "Enable Access-Control-Allow-Private-Network header")
	maxConnectionsFlag := flag.Int("max-connections", 0, "Maximum concurrent active connections (0 for unlimited)")
	maxConnectionsPerIPFlag := flag.Int("max-connections-per-ip", 0, "Maximum concurrent active connections per client IP (0 for unlimited)")
	rateLimitRPMFlag := flag.Float64("rate-limit-rpm", 0, "Maximum requests per minute per IP (0 to disable)")
	rateLimitBurstFlag := flag.Int("rate-limit-burst", 0, "Rate limit token bucket burst capacity")

	flag.Parse()

	// Track explicitly passed flags
	passedFlags := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) {
		passedFlags[f.Name] = true
	})

	// 2. Load Configuration (Defaults + TOML file)
	cfg := proxy.DefaultConfig()
	if *configPath != "" {
		loadedCfg, err := proxy.LoadConfigFile(*configPath)
		if err != nil {
			log.Fatalf("[syfetch] Error loading config file: %v", err)
		}
		cfg = loadedCfg
	}

	// 3. Apply CLI Flag Overrides (Tier 1 Precedence)
	if passedFlags["port"] {
		cfg.Server.Port = *portFlag
	}
	if passedFlags["host"] {
		cfg.Server.Host = *hostFlag
	}
	if passedFlags["allow-private-ips"] {
		cfg.Security.AllowPrivateIPs = *allowPrivateIPsFlag
	}
	if passedFlags["allowed-ports"] {
		if *allowedPortsFlag == "" || *allowedPortsFlag == "*" {
			cfg.Security.AllowAllPorts = true
		} else {
			cfg.Security.AllowAllPorts = false
			var ports []int
			for _, pStr := range strings.Split(*allowedPortsFlag, ",") {
				p, err := strconv.Atoi(strings.TrimSpace(pStr))
				if err == nil && p > 0 && p <= 65535 {
					ports = append(ports, p)
				}
			}
			cfg.Security.AllowedPorts = ports
		}
	}
	if passedFlags["auth-token"] && *authTokenFlag != "" {
		cfg.Auth.Enabled = true
		cfg.Auth.AllowedTokens = []string{*authTokenFlag}
	}
	if passedFlags["dial-timeout"] {
		cfg.Server.DialTimeoutSec = *dialTimeoutFlag
	}
	if passedFlags["idle-timeout"] {
		cfg.Server.IdleTimeoutSec = *idleTimeoutFlag
	}
	if passedFlags["allow-private-network"] {
		cfg.Server.AllowPrivateNetwork = *allowPNAFlag
	}
	if passedFlags["max-connections"] {
		cfg.Server.MaxConnections = *maxConnectionsFlag
	}
	if passedFlags["max-connections-per-ip"] {
		cfg.Server.MaxConnectionsPerIP = *maxConnectionsPerIPFlag
	}
	if passedFlags["rate-limit-rpm"] {
		if *rateLimitRPMFlag > 0 {
			cfg.RateLimit.Enabled = true
			cfg.RateLimit.RequestsPerMinute = *rateLimitRPMFlag
		} else {
			cfg.RateLimit.Enabled = false
		}
	}
	if passedFlags["rate-limit-burst"] && *rateLimitBurstFlag > 0 {
		cfg.RateLimit.Burst = *rateLimitBurstFlag
	}

	// Validate merged configuration
	if err := cfg.Validate(); err != nil {
		log.Fatalf("[syfetch] Configuration error: %v", err)
	}

	// 4. Initialize Subsystems
	secPolicy, err := cfg.BuildSecurityPolicy()
	if err != nil {
		log.Fatalf("[syfetch] Security policy error: %v", err)
	}

	logger := log.New(os.Stdout, "[syfetch-proxy] ", log.LstdFlags|log.Lmicroseconds)
	authPolicy := cfg.BuildAuthPolicy()
	originValidator := cfg.BuildOriginValidator()
	rateLimiter := cfg.BuildRateLimiter()
	if rateLimiter != nil {
		defer rateLimiter.Close()
	}
	tracker := cfg.BuildConnectionTracker()
	privacyInfo := cfg.Privacy.ToPrivacyInfo()
	trustedProxies, err := cfg.BuildTrustedProxies()
	if err != nil {
		log.Fatalf("[syfetch] Trusted proxy configuration error: %v", err)
	}

	srv := proxy.NewProxyServer(proxy.ProxyServerConfig{
		Policy:                secPolicy,
		AuthPolicy:            authPolicy,
		OriginValidator:       originValidator,
		RateLimiter:           rateLimiter,
		Tracker:               tracker,
		DialTimeout:           cfg.DialTimeout(),
		IdleTimeout:           cfg.IdleTimeout(),
		ReadLimitBytes:        cfg.WebSocket.ReadLimitBytes,
		BufferSizeBytes:       cfg.WebSocket.BufferSizeBytes,
		AllowPrivateNetwork:   cfg.Server.AllowPrivateNetwork,
		TrustForwardedHeaders: cfg.Server.TrustForwardedHeaders,
		TrustedProxies:        trustedProxies,
		Privacy:               &privacyInfo,
		Logger:                logger,
	})

	bindAddr := fmt.Sprintf("%s:%d", cfg.Server.Host, cfg.Server.Port)
	httpServer := &http.Server{
		Addr:    bindAddr,
		Handler: srv,
		// ReadTimeout and WriteTimeout stay unset: a tunnel is long-lived and any bound
		// on the whole request would cut it off. ReadHeaderTimeout is what matters here,
		// because it bounds the pre-tunnel phase, where a stalled peer would otherwise
		// pin a file descriptor indefinitely (slowloris) below the layer where the rate
		// limiter and the connection tracker apply.
		ReadHeaderTimeout: cfg.ReadHeaderTimeout(),
		ReadTimeout:       0,
		WriteTimeout:      0,
		IdleTimeout:       cfg.IdleTimeout(),
		MaxHeaderBytes:    64 * 1024,
	}

	// 5. Signal handling & Graceful Shutdown
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)

	go func() {
		log.Printf("[syfetch] Blind CORS Proxy listening on http://%s", bindAddr)
		log.Printf("[syfetch] Endpoints:")
		log.Printf("  - WebSocket Tunnel:   ws://%s/ws?target=example.com:443", bindAddr)
		log.Printf("  - Raw Stream Tunnel:  http://%s/raw?target=example.com:443", bindAddr)
		log.Printf("  - CONNECT Tunnel:     CONNECT example.com:443 to %s", bindAddr)
		log.Printf("  - Health Check:       http://%s/health", bindAddr)
		log.Printf("  - Privacy Policy:     http://%s/privacy", bindAddr)
		log.Printf("[syfetch] Privacy Guarantee: Zero-Knowledge / Blind L4 byte relay (Proxy cannot inspect TLS payloads)")
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[syfetch] Server error: %v", err)
		}
	}()

	<-stop
	log.Println("[syfetch] Shutdown signal received. Draining connections...")

	ctx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout())
	defer cancel()

	// Drain active WebSocket/raw connections through ConnectionTracker
	if err := tracker.Shutdown(ctx); err != nil {
		log.Printf("[syfetch] Connection draining error: %v", err)
	}

	if err := httpServer.Shutdown(ctx); err != nil {
		log.Printf("[syfetch] HTTP shutdown error: %v", err)
	}

	log.Println("[syfetch] Server stopped cleanly.")
}
