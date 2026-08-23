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
	"time"

	"syfetch/pkg/proxy"
)

func main() {
	port := flag.Int("port", 8080, "Port for the blind proxy server to listen on")
	host := flag.String("host", "0.0.0.0", "Host address to bind to")
	allowPrivateIPs := flag.Bool("allow-private-ips", false, "Allow connections to private / loopback IPs (useful for local dev/testing; disable in production to prevent SSRF)")
	allowedPortsFlag := flag.String("allowed-ports", "443,8443,80,8080", "Comma-separated list of allowed upstream ports (empty for any port)")
	dialTimeoutSec := flag.Int("dial-timeout", 10, "Upstream connection timeout in seconds")
	idleTimeoutSec := flag.Int("idle-timeout", 60, "Connection idle timeout in seconds")
	requireConsent := flag.Bool("require-consent", true, "Require connecting applications to display a privacy consent checkmark")
	consentText := flag.String("consent-text", "I understand that traffic through this blind proxy is encrypted directly on my device and the proxy operator has zero visibility into my credentials or data.", "Consent text for integrating applications to display")
	privacyDescription := flag.String("privacy-description", "syfetch operates as a blind Layer 4 byte relay. The TLS handshake and encryption are performed directly on your device, ensuring zero visibility into passwords, headers, or request contents.", "Privacy description returned by /privacy")
	allowPrivateNetwork := flag.Bool("allow-private-network", false, "Send Access-Control-Allow-Private-Network: true header to allow public web apps to connect to localhost / private network proxies (Private Network Access / PNA)")

	flag.Parse()

	// Parse allowed ports
	allowedPorts := make(map[int]bool)
	if *allowedPortsFlag != "" {
		for _, pStr := range strings.Split(*allowedPortsFlag, ",") {
			p, err := strconv.Atoi(strings.TrimSpace(pStr))
			if err == nil && p > 0 && p <= 65535 {
				allowedPorts[p] = true
			}
		}
	}

	policy := &proxy.SecurityPolicy{
		AllowPrivateIPs: *allowPrivateIPs,
		AllowedPorts:    allowedPorts,
	}

	privacyInfo := &proxy.PrivacyInfo{
		Type:                     "blind-proxy",
		Description:              *privacyDescription,
		ZeroKnowledge:            true,
		LogsRequests:             false,
		TLSTermination:           "client",
		RequiresConsentCheckmark: *requireConsent,
		ConsentCheckmarkText:     *consentText,
	}

	srv := proxy.NewProxyServer(proxy.Config{
		Policy:              policy,
		DialTimeout:         time.Duration(*dialTimeoutSec) * time.Second,
		IdleTimeout:         time.Duration(*idleTimeoutSec) * time.Second,
		Logger:              log.New(os.Stdout, "[syfetch-proxy] ", log.LstdFlags|log.Lmicroseconds),
		Privacy:             privacyInfo,
		AllowPrivateNetwork: *allowPrivateNetwork,
	})

	bindAddr := fmt.Sprintf("%s:%d", *host, *port)
	httpServer := &http.Server{
		Addr:         bindAddr,
		Handler:      srv,
		ReadTimeout:  0, // Disabled for long-lived streams/websockets
		WriteTimeout: 0,
		IdleTimeout:  time.Duration(*idleTimeoutSec) * time.Second,
	}

	// Graceful shutdown handling
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)

	go func() {
		log.Printf("[syfetch] Blind CORS Proxy listening on http://%s", bindAddr)
		log.Printf("[syfetch] Endpoints:")
		log.Printf("  - WebSocket Tunnel:   ws://%s/ws?target=example.com:443", bindAddr)
		log.Printf("  - Raw Stream Tunnel:  http://%s/raw?target=example.com:443", bindAddr)
		log.Printf("  - CONNECT Tunnel:     CONNECT example.com:443 to %s", bindAddr)
		log.Printf("  - Health Check:       http://%s/health", bindAddr)
		log.Printf("[syfetch] Privacy Guarantee: Zero-Knowledge / Blind L4 byte relay (Proxy cannot MITM TLS sessions)")
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Server error: %v", err)
		}
	}()

	<-stop
	log.Println("[syfetch] Shutting down proxy server...")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(ctx); err != nil {
		log.Printf("Shutdown error: %v", err)
	}
	log.Println("[syfetch] Server stopped cleanly.")
}
