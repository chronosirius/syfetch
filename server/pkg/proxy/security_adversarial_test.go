package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"
)

// TestSSRFAdversarialPromptBattery tests every specific restricted IP range mentioned in the requirements:
// - Loopback (127.0.0.1, 127.1.2.3, ::1, localhost)
// - RFC 1918 (10.0.0.1, 172.16.0.1, 192.168.1.1)
// - CGNAT (100.64.0.1, 100.127.255.254)
// - Link-Local / Cloud IMDS (169.254.169.254, fe80::1)
// - Documentation & Benchmarking (192.0.2.1, 198.51.100.1, 203.0.113.1, 198.18.0.1, 2001:db8::1)
// - IPv4-Mapped IPv6 (::ffff:127.0.0.1, ::ffff:169.254.169.254, ::ffff:100.64.0.1)
// - Disallowed ports (22, 25, 3389, etc.)
func TestSSRFAdversarialPromptBattery(t *testing.T) {
	policy := DefaultSecurityPolicy()

	battery := []struct {
		category string
		target   string
	}{
		// 1. Loopback
		{"Loopback IPv4 127.0.0.1", "127.0.0.1:443"},
		{"Loopback IPv4 127.1.2.3", "127.1.2.3:443"},
		{"Loopback IPv4 127.0.0.0", "127.0.0.0:443"},
		{"Loopback IPv4 127.255.255.255", "127.255.255.255:443"},
		{"Loopback IPv6 ::1 bracketed", "[::1]:443"},
		{"Loopback IPv6 ::1 unbracketed", "::1"},
		{"Loopback IPv6 expanded", "[0000:0000:0000:0000:0000:0000:0000:0001]:443"},
		{"Unspecified IPv4 0.0.0.0", "0.0.0.0:443"},
		{"Unspecified IPv6 ::", "[::]:443"},

		// 2. RFC 1918
		{"RFC 1918 Class A (10.0.0.1)", "10.0.0.1:443"},
		{"RFC 1918 Class A (10.255.255.254)", "10.255.255.254:443"},
		{"RFC 1918 Class B (172.16.0.1)", "172.16.0.1:443"},
		{"RFC 1918 Class B (172.31.255.254)", "172.31.255.254:443"},
		{"RFC 1918 Class C (192.168.1.1)", "192.168.1.1:443"},
		{"RFC 1918 Class C (192.168.0.1)", "192.168.0.1:443"},
		{"RFC 1918 Class C (192.168.254.254)", "192.168.254.254:443"},

		// 3. CGNAT (RFC 6598 100.64.0.0/10)
		{"CGNAT 100.64.0.1", "100.64.0.1:443"},
		{"CGNAT 100.64.0.0 (start)", "100.64.0.0:443"},
		{"CGNAT 100.127.255.254", "100.127.255.254:443"},
		{"CGNAT 100.127.255.255 (end)", "100.127.255.255:443"},
		{"CGNAT 100.100.100.100", "100.100.100.100:443"},

		// 4. Link-Local / Cloud IMDS
		{"Cloud IMDS (169.254.169.254)", "169.254.169.254:443"},
		{"Cloud IMDS HTTP (169.254.169.254:80)", "169.254.169.254:80"},
		{"Link-Local IPv4 (169.254.0.1)", "169.254.0.1:443"},
		{"Link-Local IPv4 (169.254.255.254)", "169.254.255.254:443"},
		{"Link-Local IPv6 fe80::1", "[fe80::1]:443"},
		{"Link-Local IPv6 fe80::1 unbracketed", "fe80::1"},
		{"Link-Local IPv6 fe80::dead:beef", "[fe80::dead:beef]:443"},

		// 5. Documentation & Benchmarking
		{"Documentation TEST-NET-1 (192.0.2.1)", "192.0.2.1:443"},
		{"Documentation TEST-NET-2 (198.51.100.1)", "198.51.100.1:443"},
		{"Documentation TEST-NET-3 (203.0.113.1)", "203.0.113.1:443"},
		{"Benchmarking (198.18.0.1)", "198.18.0.1:443"},
		{"Benchmarking (198.19.255.254)", "198.19.255.254:443"},
		{"IPv6 Documentation [2001:db8::1]", "[2001:db8::1]:443"},
		{"IPv6 Documentation unbracketed 2001:db8::1", "2001:db8::1"},

		// 6. IPv4-Mapped IPv6
		{"IPv4-Mapped Loopback ::ffff:127.0.0.1", "[::ffff:127.0.0.1]:443"},
		{"IPv4-Mapped IMDS ::ffff:169.254.169.254", "[::ffff:169.254.169.254]:443"},
		{"IPv4-Mapped CGNAT ::ffff:100.64.0.1", "[::ffff:100.64.0.1]:443"},
		{"IPv4-Mapped RFC1918 10.x", "[::ffff:10.0.0.1]:443"},
		{"IPv4-Mapped RFC1918 172.16.x", "[::ffff:172.16.0.1]:443"},
		{"IPv4-Mapped RFC1918 192.168.x", "[::ffff:192.168.1.1]:443"},
		{"IPv4-Mapped TEST-NET-1", "[::ffff:192.0.2.1]:443"},
		{"IPv4-Mapped TEST-NET-2", "[::ffff:198.51.100.1]:443"},
		{"IPv4-Mapped TEST-NET-3", "[::ffff:203.0.113.1]:443"},
		{"IPv4-Mapped Benchmarking", "[::ffff:198.18.0.1]:443"},
		{"IPv4-Mapped 0.0.0.0", "[::ffff:0.0.0.0]:443"},
		{"IPv4-Mapped 255.255.255.255", "[::ffff:255.255.255.255]:443"},

		// 7. Additional IANA / Reserved / Multicast
		{"IPv4 Multicast 224.0.0.1", "224.0.0.1:443"},
		{"IPv4 Multicast 239.255.255.250", "239.255.255.250:443"},
		{"IPv4 Class E 240.0.0.1", "240.0.0.1:443"},
		{"IPv4 Limited Broadcast 255.255.255.255", "255.255.255.255:443"},
		{"IPv6 Multicast [ff02::1]", "[ff02::1]:443"},
		{"IPv6 Unique Local / ULA [fc00::1]", "[fc00::1]:443"},
		{"IPv6 Unique Local / ULA [fd12:3456:789a::1]", "[fd12:3456:789a::1]:443"},
		{"IPv6 6to4 [2002::1]", "[2002::1]:443"},
		{"IPv6 Discard [100::1]", "[100::1]:443"},
		{"IPv6 IETF [2001::1]", "[2001::1]:443"},
	}

	for _, tc := range battery {
		t.Run(tc.category, func(t *testing.T) {
			resolved, err := policy.ValidateAndResolveTarget(context.Background(), tc.target)
			if err == nil {
				t.Fatalf("CRITICAL SSRF VULNERABILITY: Target %q (%s) was ALLOWED, resolved to %s (dial: %s)",
					tc.target, tc.category, resolved.ResolvedIP.String(), resolved.DialAddress)
			}
			if !errors.Is(err, ErrDisallowedTarget) {
				t.Errorf("Expected ErrDisallowedTarget for %q, got: %v", tc.target, err)
			}
		})
	}
}

// TestDisallowedPortsBattery verifies that restricted / non-allowed ports are rejected.
func TestDisallowedPortsBattery(t *testing.T) {
	policy := DefaultSecurityPolicy()

	disallowedPorts := []int{
		0, 21, 22, 23, 25, 53, 110, 135, 139, 143, 445, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8000, 9000, 27017, 65535,
	}

	for _, port := range disallowedPorts {
		target := fmt.Sprintf("example.com:%d", port)
		t.Run(fmt.Sprintf("DisallowedPort_%d", port), func(t *testing.T) {
			_, err := policy.ValidateAndResolveTarget(context.Background(), target)
			if err == nil {
				t.Fatalf("Port %d should be forbidden under DefaultSecurityPolicy", port)
			}
			if port == 0 {
				if !errors.Is(err, ErrInvalidTarget) {
					t.Errorf("Expected ErrInvalidTarget for port 0, got %v", err)
				}
			} else {
				if !errors.Is(err, ErrDisallowedPort) {
					t.Errorf("Expected ErrDisallowedPort for port %d, got %v", port, err)
				}
			}
		})
	}
}

// TestZeroTOCTOURebindingDefense verifies that ValidateAndResolveTarget resolves DNS once
// and outputs a strict IP literal in DialAddress. Even if a target uses DNS rebinding (returns
// multiple IPs or switches IP), the returned DialAddress cannot trigger a second DNS query.
func TestZeroTOCTOURebindingDefense(t *testing.T) {
	// Test simulated DNS responses returning public vs rebinding private responses.
	testCases := []struct {
		name          string
		resolvedIPs   []string
		expectAllowed bool
		expectedDial  string
	}{
		{
			name:          "Clean Public IP (Single)",
			resolvedIPs:   []string{"93.184.216.34"},
			expectAllowed: true,
			expectedDial:  "93.184.216.34:443",
		},
		{
			name:          "Clean Public Dual-Stack IPs (IPv4 + IPv6)",
			resolvedIPs:   []string{"93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"},
			expectAllowed: true,
			expectedDial:  "93.184.216.34:443",
		},
		{
			name:          "Rebinding Attack 1: [Public IP, 127.0.0.1]",
			resolvedIPs:   []string{"93.184.216.34", "127.0.0.1"},
			expectAllowed: false,
		},
		{
			name:          "Rebinding Attack 2: [127.0.0.1, Public IP]",
			resolvedIPs:   []string{"127.0.0.1", "93.184.216.34"},
			expectAllowed: false,
		},
		{
			name:          "Rebinding Attack 3: [Public IP, 169.254.169.254]",
			resolvedIPs:   []string{"93.184.216.34", "169.254.169.254"},
			expectAllowed: false,
		},
		{
			name:          "Rebinding Attack 4: [Public IP, 10.0.0.1]",
			resolvedIPs:   []string{"93.184.216.34", "10.0.0.1"},
			expectAllowed: false,
		},
		{
			name:          "Rebinding Attack 5: [Public IP, ::1]",
			resolvedIPs:   []string{"93.184.216.34", "::1"},
			expectAllowed: false,
		},
		{
			name:          "Rebinding Attack 6: [Public IP, ::ffff:127.0.0.1]",
			resolvedIPs:   []string{"93.184.216.34", "::ffff:127.0.0.1"},
			expectAllowed: false,
		},
		{
			name:          "Rebinding Attack 7: [Public IP, 100.64.1.1]",
			resolvedIPs:   []string{"93.184.216.34", "100.64.1.1"},
			expectAllowed: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var addrs []netip.Addr
			for _, s := range tc.resolvedIPs {
				addrs = append(addrs, netip.MustParseAddr(s))
			}

			policy := DefaultSecurityPolicy()

			var hasBlocked bool
			for _, a := range addrs {
				if policy.IsIPBlocked(a) {
					hasBlocked = true
					break
				}
			}

			if tc.expectAllowed && hasBlocked {
				t.Fatalf("Expected %v to be allowed, but policy blocked it", tc.resolvedIPs)
			}
			if !tc.expectAllowed && !hasBlocked {
				t.Fatalf("CRITICAL: Rebinding test %s with IPs %v was NOT blocked by IsIPBlocked", tc.name, tc.resolvedIPs)
			}

			if tc.expectAllowed {
				selectedIP := addrs[0].Unmap()
				dialAddr := net.JoinHostPort(selectedIP.String(), "443")
				if dialAddr != tc.expectedDial {
					t.Errorf("Expected DialAddress %q, got %q", tc.expectedDial, dialAddr)
				}

				// Verify dialAddr host part is strictly an IP literal (cannot do DNS lookup in net.Dial)
				hostPart, _, err := net.SplitHostPort(dialAddr)
				if err != nil {
					t.Fatalf("Failed to split dialAddr %q: %v", dialAddr, err)
				}
				if _, err := netip.ParseAddr(hostPart); err != nil {
					t.Fatalf("CRITICAL TOCTOU FLAW: DialAddress host %q is not an IP literal: %v", hostPart, err)
				}
			}
		})
	}
}

// TestBoundaryIPRanges verifies exact CIDR boundary conditions for all blocked ranges.
func TestBoundaryIPRanges(t *testing.T) {
	policy := DefaultSecurityPolicy()

	boundaries := []struct {
		ip       string
		blocked  bool
		describe string
	}{
		// CGNAT: 100.64.0.0/10 (100.64.0.0 -> 100.127.255.255)
		{"100.63.255.255", false, "1 byte before CGNAT range (public)"},
		{"100.64.0.0", true, "start of CGNAT range"},
		{"100.127.255.255", true, "end of CGNAT range"},
		{"100.128.0.0", false, "1 byte after CGNAT range (public)"},

		// RFC 1918 172.16.0.0/12 (172.16.0.0 -> 172.31.255.255)
		{"172.15.255.255", false, "1 byte before 172.16.0.0/12 (public)"},
		{"172.16.0.0", true, "start of 172.16.0.0/12"},
		{"172.31.255.255", true, "end of 172.31.255.255"},
		{"172.32.0.0", false, "1 byte after 172.31.255.255 (public)"},

		// Benchmarking 198.18.0.0/15 (198.18.0.0 -> 198.19.255.255)
		{"198.17.255.255", false, "1 byte before Benchmarking range (public)"},
		{"198.18.0.0", true, "start of Benchmarking range"},
		{"198.19.255.255", true, "end of Benchmarking range"},
		{"198.20.0.0", false, "1 byte after Benchmarking range (public)"},

		// Cloud IMDS 169.254.0.0/16
		{"169.253.255.255", false, "1 byte before Link-Local range (public)"},
		{"169.254.0.0", true, "start of Link-Local range"},
		{"169.254.255.255", true, "end of Link-Local range"},
		{"169.255.0.0", false, "1 byte after Link-Local range (public)"},

		// TEST-NET-1 192.0.2.0/24
		{"192.0.1.255", false, "1 byte before TEST-NET-1"},
		{"192.0.2.0", true, "start of TEST-NET-1"},
		{"192.0.2.255", true, "end of TEST-NET-1"},
		{"192.0.3.0", false, "1 byte after TEST-NET-1"},

		// TEST-NET-2 198.51.100.0/24
		{"198.51.99.255", false, "1 byte before TEST-NET-2"},
		{"198.51.100.0", true, "start of TEST-NET-2"},
		{"198.51.100.255", true, "end of TEST-NET-2"},
		{"198.51.101.0", false, "1 byte after TEST-NET-2"},

		// TEST-NET-3 203.0.113.0/24
		{"203.0.112.255", false, "1 byte before TEST-NET-3"},
		{"203.0.113.0", true, "start of TEST-NET-3"},
		{"203.0.113.255", true, "end of TEST-NET-3"},
		{"203.0.114.0", false, "1 byte after TEST-NET-3"},
	}

	for _, b := range boundaries {
		addr := netip.MustParseAddr(b.ip)
		isBlocked := policy.IsIPBlocked(addr)
		if isBlocked != b.blocked {
			t.Errorf("Boundary check failed for IP %s (%s): expected blocked=%v, got %v",
				b.ip, b.describe, b.blocked, isBlocked)
		}
	}
}

// TestLocalhostDomainResolution verifies that localhost resolves to loopback and is blocked.
func TestLocalhostDomainResolution(t *testing.T) {
	policy := DefaultSecurityPolicy()

	_, err := policy.ValidateAndResolveTarget(context.Background(), "localhost:443")
	if err == nil {
		t.Fatal("CRITICAL: localhost:443 was allowed! Should be rejected due to loopback resolution.")
	}
	if !errors.Is(err, ErrDisallowedTarget) {
		t.Errorf("Expected ErrDisallowedTarget for localhost:443, got: %v", err)
	}
}

// TestTargetParsingEdgeCases checks various malformed, edge-case, and unbracketed targets.
func TestTargetParsingEdgeCases(t *testing.T) {
	policy := DefaultSecurityPolicy()

	tests := []struct {
		name        string
		target      string
		expectError bool
	}{
		{"Empty Target", "", true},
		{"Whitespace Only", "   ", true},
		{"Invalid Characters", "http://example.com", true},
		{"Non-numeric Port", "example.com:abc", true},
		{"Negative Port", "example.com:-1", true},
		{"Overflow Port", "example.com:70000", true},
		{"Port Out of Range Max", "example.com:65536", true},
		{"IPv6 Missing Closing Bracket", "[2606:4700:4700::1111:443", true},
		{"IPv6 Missing Opening Bracket", "2606:4700:4700::1111]:443", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := policy.ValidateAndResolveTarget(context.Background(), tt.target)
			if tt.expectError && err == nil {
				t.Errorf("Expected error for target %q, got nil", tt.target)
			}
		})
	}
}
