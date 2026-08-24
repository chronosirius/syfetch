package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

var (
	ErrInvalidTarget    = errors.New("invalid target host or port")
	ErrDisallowedTarget = errors.New("target host is forbidden (private, loopback, or restricted IP / SSRF protection)")
	ErrDisallowedPort   = errors.New("target port is forbidden")
	ErrEmptyResolvedIPs = errors.New("target host resolved to no IP addresses")
)

// DefaultBlockedIPv4Prefixes contains all IANA reserved, private, loopback, link-local,
// documentation, benchmarking, and multicast IPv4 ranges.
var DefaultBlockedIPv4Prefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),          // "This host on this network" (RFC 1122)
	netip.MustParsePrefix("10.0.0.0/8"),         // Private-Use (RFC 1918)
	netip.MustParsePrefix("100.64.0.0/10"),      // Shared Address Space / CGNAT (RFC 6598)
	netip.MustParsePrefix("127.0.0.0/8"),        // Loopback (RFC 1122)
	netip.MustParsePrefix("169.254.0.0/16"),     // Link-Local / Cloud Metadata IMDS (RFC 3927)
	netip.MustParsePrefix("172.16.0.0/12"),      // Private-Use (RFC 1918)
	netip.MustParsePrefix("192.0.0.0/24"),       // IETF Protocol Assignments (RFC 6890)
	netip.MustParsePrefix("192.0.2.0/24"),       // TEST-NET-1 Documentation (RFC 5737)
	netip.MustParsePrefix("192.31.196.0/24"),    // AS112-v4 Redirection (RFC 7535)
	netip.MustParsePrefix("192.52.193.0/24"),    // AMT (RFC 7450)
	netip.MustParsePrefix("192.88.99.0/24"),     // 6to4 Relay Anycast (RFC 7526)
	netip.MustParsePrefix("192.168.0.0/16"),     // Private-Use (RFC 1918)
	netip.MustParsePrefix("192.175.48.0/24"),    // Direct Delegation AS112 (RFC 7534)
	netip.MustParsePrefix("198.18.0.0/15"),      // Benchmarking / Device Benchmark (RFC 2544, RFC 6815)
	netip.MustParsePrefix("198.51.100.0/24"),    // TEST-NET-2 Documentation (RFC 5737)
	netip.MustParsePrefix("203.0.113.0/24"),     // TEST-NET-3 Documentation (RFC 5737)
	netip.MustParsePrefix("224.0.0.0/4"),        // Multicast (RFC 5771)
	netip.MustParsePrefix("240.0.0.0/4"),        // Reserved for Future Use / Class E (RFC 1112)
	netip.MustParsePrefix("255.255.255.255/32"), // Limited Broadcast (RFC 919, RFC 8190)
}

// DefaultBlockedIPv6Prefixes contains all IANA reserved, private, loopback, link-local,
// documentation, benchmarking, transition, and multicast IPv6 ranges.
var DefaultBlockedIPv6Prefixes = []netip.Prefix{
	netip.MustParsePrefix("::/96"),          // Unspecified, loopback and IPv4-compatible (RFC 4291 s2.5.5.1)
	netip.MustParsePrefix("::ffff:0:0/96"),  // IPv4-mapped IPv6 (RFC 4291)
	netip.MustParsePrefix("64:ff9b::/96"),   // IPv4/IPv6 Translation Well-Known Prefix (RFC 6052)
	netip.MustParsePrefix("64:ff9b:1::/48"), // Local-Use IPv4/IPv6 Translation Prefix (RFC 8215)
	netip.MustParsePrefix("100::/64"),       // Discard-Only Prefix (RFC 6666)
	netip.MustParsePrefix("2001::/23"),      // IETF Protocol Assignments (RFC 2928)
	netip.MustParsePrefix("2001:db8::/32"),  // Documentation Prefix (RFC 3849)
	netip.MustParsePrefix("2002::/16"),      // 6to4 Transition (RFC 3056)
	netip.MustParsePrefix("3fff::/20"),      // Documentation Prefix (RFC 9637)
	netip.MustParsePrefix("5f00::/16"),      // Segment Routing SIDs (RFC 9602)
	netip.MustParsePrefix("fc00::/7"),       // Unique Local Address / ULA (RFC 4193)
	netip.MustParsePrefix("fe80::/10"),      // Link-Local Unicast (RFC 4291)
	netip.MustParsePrefix("fec0::/10"),      // Site-Local, deprecated but still routed (RFC 3879)
	netip.MustParsePrefix("ff00::/8"),       // Multicast (RFC 4291)
}

// ResolvedTarget holds the validated target metadata and pre-resolved IP dial address.
type ResolvedTarget struct {
	OriginalHost string       `json:"originalHost"`
	Port         int          `json:"port"`
	ResolvedIP   netip.Addr   `json:"resolvedIp"`
	AllIPs       []netip.Addr `json:"allIps"`
	DialAddress  string       `json:"dialAddress"`
}

// SecurityPolicy defines the SSRF and port restriction policy for the proxy.
type SecurityPolicy struct {
	AllowPrivateIPs bool
	// AllowedPorts is the port allowlist. An empty or nil list denies every port unless
	// AllowAllPorts is set. Waiving the allowlist must be stated explicitly so that an
	// accidental `allowed_ports = []` fails closed rather than open.
	AllowedPorts  map[int]bool
	AllowAllPorts bool
	CustomBlocked []netip.Prefix
	Resolver      *net.Resolver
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

// IsBlockedIP checks if an IP address falls into any restricted, loopback, private,
// link-local, multicast, or documentation prefixes.
func IsBlockedIP(addr netip.Addr) bool {
	if !addr.IsValid() || addr.IsUnspecified() {
		return true
	}

	unmapped := addr.Unmap()

	if unmapped.Is4() {
		if unmapped.IsLoopback() || unmapped.IsLinkLocalUnicast() || unmapped.IsMulticast() || unmapped.IsUnspecified() {
			return true
		}
		for _, prefix := range DefaultBlockedIPv4Prefixes {
			if prefix.Contains(unmapped) {
				return true
			}
		}
		return false
	}

	if unmapped.Is6() {
		if unmapped.IsLoopback() || unmapped.IsLinkLocalUnicast() || unmapped.IsLinkLocalMulticast() || unmapped.IsInterfaceLocalMulticast() || unmapped.IsMulticast() || unmapped.IsUnspecified() {
			return true
		}
		for _, prefix := range DefaultBlockedIPv6Prefixes {
			if prefix.Contains(unmapped) {
				return true
			}
		}
		return false
	}

	return true
}

// IsIPBlocked checks if addr is restricted under the specific security policy.
//
// An operator-supplied CustomBlocked list is always honoured. AllowPrivateIPs only
// waives the built-in default tables, because an explicit denylist entry is a deliberate
// statement that should not be cancelled by a convenience flag aimed at local
// development.
func (p *SecurityPolicy) IsIPBlocked(addr netip.Addr) bool {
	if p != nil && len(p.CustomBlocked) > 0 {
		unmapped := addr.Unmap()
		for _, prefix := range p.CustomBlocked {
			if prefix.Contains(unmapped) || prefix.Contains(addr) {
				return true
			}
		}
	}

	if p != nil && p.AllowPrivateIPs {
		return false
	}

	return IsBlockedIP(addr)
}

// parseHostPort splits and normalizes host and port from target string.
func parseHostPort(target string) (string, int, error) {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return "", 0, ErrInvalidTarget
	}

	var host, portStr string

	if strings.HasPrefix(trimmed, "[") {
		h, p, err := net.SplitHostPort(trimmed)
		if err == nil {
			host = h
			portStr = p
		} else {
			if strings.HasSuffix(trimmed, "]") {
				host = strings.Trim(trimmed, "[]")
				portStr = "443"
			} else {
				return "", 0, ErrInvalidTarget
			}
		}
	} else {
		h, p, err := net.SplitHostPort(trimmed)
		if err == nil {
			host = h
			portStr = p
		} else {
			if strings.Count(trimmed, ":") >= 2 {
				// Raw IPv6 address without brackets
				if _, parseErr := netip.ParseAddr(trimmed); parseErr == nil {
					host = trimmed
					portStr = "443"
				} else {
					return "", 0, ErrInvalidTarget
				}
			} else if !strings.Contains(trimmed, ":") {
				host = trimmed
				portStr = "443"
			} else {
				return "", 0, ErrInvalidTarget
			}
		}
	}

	cleanHost := strings.Trim(strings.TrimSpace(host), "[]")
	if cleanHost == "" {
		return "", 0, ErrInvalidTarget
	}

	port, err := parsePort(portStr)
	if err != nil {
		return "", 0, err
	}

	return cleanHost, port, nil
}

// parsePort accepts only RFC 3986 `port = *DIGIT`: no sign, no whitespace, no
// alternative bases. strconv.Atoi is too permissive for a value that gates an allowlist.
func parsePort(s string) (int, error) {
	if s == "" || len(s) > 5 {
		return 0, ErrInvalidTarget
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, ErrInvalidTarget
		}
	}
	port, err := strconv.Atoi(s)
	if err != nil || port <= 0 || port > 65535 {
		return 0, ErrInvalidTarget
	}
	return port, nil
}

// ValidateAndResolveTarget resolves the target hostname exactly once, validates all
// resolved IP addresses against the expanded blocklist, and returns a ResolvedTarget
// containing the pre-resolved IP DialAddress for zero-TOCTOU dialing.
func ValidateAndResolveTarget(ctx context.Context, target string, policy *SecurityPolicy) (*ResolvedTarget, error) {
	if policy == nil {
		policy = DefaultSecurityPolicy()
	}

	host, port, err := parseHostPort(target)
	if err != nil {
		return nil, err
	}

	if !policy.AllowAllPorts && !policy.AllowedPorts[port] {
		return nil, fmt.Errorf("%w: port %d is not allowed", ErrDisallowedPort, port)
	}

	var allIPs []netip.Addr
	literal := true

	if parsedIP, err := netip.ParseAddr(host); err == nil {
		allIPs = []netip.Addr{parsedIP}
	} else {
		resolver := policy.Resolver
		if resolver == nil {
			resolver = net.DefaultResolver
		}

		resolvedIPs, err := resolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, fmt.Errorf("failed to resolve host %q: %w", host, err)
		}
		if len(resolvedIPs) == 0 {
			return nil, fmt.Errorf("%w: host %q", ErrEmptyResolvedIPs, host)
		}
		allIPs = resolvedIPs
		literal = false
	}

	for _, ip := range allIPs {
		if !policy.IsIPBlocked(ip) {
			continue
		}
		// When the caller supplied a literal they already know the address, so naming it
		// costs nothing and helps debugging. When the address came from the operator's
		// own resolver, echoing it turns the proxy into a DNS oracle for the operator's
		// internal network, so the reason is withheld.
		if literal {
			return nil, fmt.Errorf("%w: %s", ErrDisallowedTarget, ip.String())
		}
		return nil, fmt.Errorf("%w: host %q", ErrDisallowedTarget, host)
	}

	selectedIP := allIPs[0].Unmap()
	dialAddr := net.JoinHostPort(selectedIP.String(), strconv.Itoa(port))

	return &ResolvedTarget{
		OriginalHost: host,
		Port:         port,
		ResolvedIP:   selectedIP,
		AllIPs:       allIPs,
		DialAddress:  dialAddr,
	}, nil
}

// ValidateAndResolveTarget is a convenience method on SecurityPolicy.
func (p *SecurityPolicy) ValidateAndResolveTarget(ctx context.Context, target string) (*ResolvedTarget, error) {
	return ValidateAndResolveTarget(ctx, target, p)
}

// ValidateTarget is maintained for backward compatibility; it resolves and returns DialAddress.
func (p *SecurityPolicy) ValidateTarget(target string) (string, error) {
	resolved, err := p.ValidateAndResolveTarget(context.Background(), target)
	if err != nil {
		return "", err
	}
	return resolved.DialAddress, nil
}
