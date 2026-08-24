package proxy

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
)

var (
	ErrMissingAuthToken = errors.New("missing authentication token")
	ErrInvalidAuthToken = errors.New("invalid authentication token")
)

// AuthPolicy controls token authentication across proxy endpoints.
type AuthPolicy struct {
	Enabled       bool
	AllowedTokens []string
}

// AuthenticateRequest verifies if the HTTP request contains a valid authentication token.
func (a *AuthPolicy) AuthenticateRequest(r *http.Request) error {
	if !a.Enabled || len(a.AllowedTokens) == 0 {
		return nil // Public access permitted
	}

	token := extractAuthToken(r)
	if token == "" {
		return ErrMissingAuthToken
	}

	tokenBytes := []byte(token)
	for _, allowed := range a.AllowedTokens {
		allowedBytes := []byte(allowed)
		if len(tokenBytes) == len(allowedBytes) &&
			subtle.ConstantTimeCompare(tokenBytes, allowedBytes) == 1 {
			return nil
		}
	}

	return ErrInvalidAuthToken
}

// extractAuthToken extracts token from Authorization header, X-API-Key, Proxy-Authorization, or query param.
func extractAuthToken(r *http.Request) string {
	// 1. Authorization header: "Bearer <token>"
	if auth := r.Header.Get("Authorization"); auth != "" {
		if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
			return strings.TrimSpace(auth[7:])
		}
	}

	// 2. X-API-Key header
	if apiKey := r.Header.Get("X-API-Key"); apiKey != "" {
		return strings.TrimSpace(apiKey)
	}

	// 3. Proxy-Authorization header (standard for HTTP CONNECT)
	if proxyAuth := r.Header.Get("Proxy-Authorization"); proxyAuth != "" {
		if strings.HasPrefix(strings.ToLower(proxyAuth), "bearer ") {
			return strings.TrimSpace(proxyAuth[7:])
		}
	}

	// 4. Query parameters: ?token= or ?api_key= (essential for browser WebSockets)
	if r.URL != nil {
		if qToken := r.URL.Query().Get("token"); qToken != "" {
			return strings.TrimSpace(qToken)
		}
		if qKey := r.URL.Query().Get("api_key"); qKey != "" {
			return strings.TrimSpace(qKey)
		}
	}

	return ""
}

// OriginValidator enforces CORS origin allowlists and configures response headers.
type OriginValidator struct {
	AllowedOrigins   []string
	AllowCredentials bool
	MaxAgeSec        int
	AllowWildcard    bool
}

// NewOriginValidator creates a new OriginValidator.
func NewOriginValidator(allowedOrigins []string, allowCredentials bool, maxAgeSec int) *OriginValidator {
	allowWildcard := false
	if len(allowedOrigins) == 0 {
		allowWildcard = true
	} else {
		for _, o := range allowedOrigins {
			if o == "*" {
				allowWildcard = true
				break
			}
		}
	}
	if maxAgeSec <= 0 {
		maxAgeSec = 86400
	}
	return &OriginValidator{
		AllowedOrigins:   allowedOrigins,
		AllowCredentials: allowCredentials,
		MaxAgeSec:        maxAgeSec,
		AllowWildcard:    allowWildcard,
	}
}

// IsOriginAllowed checks if the origin header satisfies configured allowlist rules.
func (v *OriginValidator) IsOriginAllowed(origin string) bool {
	if origin == "" {
		return true // Allow CLI / non-browser requests
	}
	if v.AllowWildcard {
		return true
	}

	reqURL, err := url.Parse(origin)
	if err != nil {
		return false
	}
	reqHost := reqURL.Hostname()
	reqScheme := strings.ToLower(reqURL.Scheme)
	reqPort := effectivePort(reqScheme, reqURL.Port())

	// An Origin is scheme://host[:port] and nothing else. Anything with a path, query,
	// fragment, or userinfo is not a serialised origin and must not match.
	if reqHost == "" || reqScheme == "" || reqURL.Path != "" ||
		reqURL.RawQuery != "" || reqURL.Fragment != "" || reqURL.User != nil {
		return false
	}

	for _, pattern := range v.AllowedOrigins {
		if pattern == "*" {
			return true
		}
		if strings.EqualFold(pattern, origin) {
			return true
		}

		patURL, err := url.Parse(pattern)
		if err != nil || patURL.Host == "" {
			// A bare host pattern such as "*.example.com" or "app.example.com". Only
			// https is inferred: a pattern with no scheme must not silently admit a
			// downgraded http origin.
			if reqScheme == "https" && matchHostPattern(pattern, reqHost) {
				return true
			}
			continue
		}

		if patURL.Scheme != "" && !strings.EqualFold(patURL.Scheme, reqScheme) {
			continue
		}

		patHost := patURL.Hostname()
		patPort := patURL.Port()

		// An absent pattern port binds to the scheme's default port, so
		// "https://app.example.com" does not match the same host on port 8443.
		if patPort != "*" && effectivePort(strings.ToLower(patURL.Scheme), patPort) != reqPort {
			continue
		}

		if matchHostPattern(patHost, reqHost) {
			return true
		}
	}

	return false
}

// effectivePort resolves an omitted port to the scheme's default.
func effectivePort(scheme, port string) string {
	if port != "" {
		return port
	}
	switch scheme {
	case "https", "wss":
		return "443"
	case "http", "ws":
		return "80"
	default:
		return ""
	}
}

func matchHostPattern(pattern, host string) bool {
	pattern = strings.ToLower(pattern)
	host = strings.ToLower(host)

	if pattern == host {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // ".example.com"
		return strings.HasSuffix(host, suffix)
	}
	matched, _ := path.Match(pattern, host)
	return matched
}

// SetCORSHeaders writes standard CORS headers. Returns false if origin was present but rejected.
func (v *OriginValidator) SetCORSHeaders(w http.ResponseWriter, r *http.Request, allowPNA bool) bool {
	origin := r.Header.Get("Origin")

	if origin == "" {
		if v.AllowWildcard {
			w.Header().Set("Access-Control-Allow-Origin", "*")
		}
	} else {
		if !v.IsOriginAllowed(origin) {
			return false
		}
		if v.AllowWildcard {
			// W3C/MDN: If wildcard origin "*", Access-Control-Allow-Credentials MUST NOT be true
			w.Header().Set("Access-Control-Allow-Origin", "*")
		} else {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			if v.AllowCredentials {
				w.Header().Set("Access-Control-Allow-Credentials", "true")
			}
		}
	}

	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS, CONNECT, HEAD, PATCH")
	w.Header().Set("Access-Control-Allow-Headers", "*")
	w.Header().Set("Access-Control-Expose-Headers", "*")
	w.Header().Set("Access-Control-Max-Age", strconv.Itoa(v.MaxAgeSec))

	if allowPNA {
		w.Header().Set("Access-Control-Allow-Private-Network", "true")
	}

	return true
}
