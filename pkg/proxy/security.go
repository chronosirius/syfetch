package proxy

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

var (
	ErrInvalidTarget     = errors.New("invalid target host or port")
	ErrDisallowedTarget  = errors.New("target host is forbidden (private or loopback IP / SSRF protection)")
	ErrDisallowedPort    = errors.New("target port is forbidden (only ports 80, 443, 8443, etc. allowed)")
)

// SecurityPolicy defines the SSRF and port restriction policy for the proxy.
type SecurityPolicy struct {
	AllowPrivateIPs bool
	AllowedPorts    map[int]bool
}

// DefaultSecurityPolicy returns a safe default policy preventing SSRF attacks.
func DefaultSecurityPolicy() *SecurityPolicy {
	return &SecurityPolicy{
		AllowPrivateIPs: false,
		AllowedPorts: map[int]bool{
			443:  true,
			8443: true,
			80:   true,
			8080: true,
		},
	}
}

// ValidateTarget resolves the target and verifies it is safe to connect.
func (p *SecurityPolicy) ValidateTarget(target string) (string, error) {
	if strings.TrimSpace(target) == "" {
		return "", ErrInvalidTarget
	}

	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		// If port is not specified, default to 443
		host = target
		portStr = "443"
	}

	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return "", ErrInvalidTarget
	}

	if len(p.AllowedPorts) > 0 && !p.AllowedPorts[port] {
		return "", fmt.Errorf("%w: port %d is not allowed", ErrDisallowedPort, port)
	}

	// Clean host (remove IPv6 brackets if any)
	cleanHost := strings.Trim(host, "[]")

	if !p.AllowPrivateIPs {
		ips, err := net.LookupIP(cleanHost)
		if err != nil {
			// If it's a direct IP
			ip := net.ParseIP(cleanHost)
			if ip == nil {
				return "", fmt.Errorf("failed to resolve host '%s': %w", cleanHost, err)
			}
			ips = []net.IP{ip}
		}

		for _, ip := range ips {
			if isPrivateOrReserved(ip) {
				return "", fmt.Errorf("%w: %s resolves to restricted IP %s", ErrDisallowedTarget, cleanHost, ip.String())
			}
		}
	}

	return net.JoinHostPort(cleanHost, portStr), nil
}

// isPrivateOrReserved checks if an IP is loopback, link-local, private, or multicast.
func isPrivateOrReserved(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() || ip.IsUnspecified() {
		return true
	}

	// IPv4 private ranges
	if ip4 := ip.To4(); ip4 != nil {
		// 10.0.0.0/8
		if ip4[0] == 10 {
			return true
		}
		// 172.16.0.0/12
		if ip4[0] == 172 && (ip4[1] >= 16 && ip4[1] <= 31) {
			return true
		}
		// 192.168.0.0/16
		if ip4[0] == 192 && ip4[1] == 168 {
			return true
		}
		// 169.254.0.0/16 (Link Local / Cloud Metadata: 169.254.169.254)
		if ip4[0] == 169 && ip4[1] == 254 {
			return true
		}
		// 0.0.0.0/8
		if ip4[0] == 0 {
			return true
		}
		// 224.0.0.0/4 (Multicast)
		if ip4[0] >= 224 && ip4[0] <= 239 {
			return true
		}
		// 240.0.0.0/4 (Reserved)
		if ip4[0] >= 240 {
			return true
		}
		// 127.0.0.0/8
		if ip4[0] == 127 {
			return true
		}
		return false
	}

	// IPv6 private ranges (fc00::/7 unique local, fe80::/10 link local)
	if len(ip) == 16 {
		if (ip[0] & 0xfe) == 0xfc { // fc00::/7
			return true
		}
		if ip[0] == 0xfe && (ip[1]&0xc0) == 0x80 { // fe80::/10
			return true
		}
	}

	return false
}
