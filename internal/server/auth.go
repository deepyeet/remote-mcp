package server

import (
	"context"
	"net/http"
	"strings"

	"github.com/deepyeet/remote-mcp/internal/mcpserver"
	"github.com/deepyeet/remote-mcp/internal/protocol"
)

// Caller is the tailnet identity of a connecting node, from WhoIs. The
// type lives in protocol (Identity/Allowed there) so mcpserver can
// carry *Caller in the request context without an import cycle.
type Caller = protocol.Caller

// WhoIsChecker resolves a remote address to a tailnet Caller.
type WhoIsChecker interface {
	WhoIs(ctx context.Context, remoteAddr string) (*Caller, error)
}

// Auth wraps next with bearer-token and (when checker is non-nil) WhoIs
// allowlist checks. A nil checker is loopback test mode only; the caller
// in main must guarantee the listener is loopback in that case.
//
// On success the request context carries the *Caller, its principal
// string and the resolved document access, so session registration
// (getServer) and every tool Call enforce the same access decision.
func Auth(cfg *Config, checker WhoIsChecker, audit *Audit, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Duplicate Authorization headers are ambiguous — which
		// one a proxy or logger honors may differ from the one
		// checked here — so reject rather than picking the first.
		if len(r.Header.Values("Authorization")) > 1 {
			audit.Event("auth_reject", map[string]any{"remote": r.RemoteAddr, "reason": "duplicate authorization header"})
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		token, ok := bearerToken(r.Header.Get("Authorization"))
		if !ok || !cfg.CheckToken(token) {
			audit.Event("auth_reject", map[string]any{"remote": r.RemoteAddr, "reason": "bad bearer token"})
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		caller := &Caller{Loopback: true}
		if checker != nil {
			resolved, err := checker.WhoIs(r.Context(), r.RemoteAddr)
			if err != nil || resolved == nil {
				audit.Event("auth_reject", map[string]any{"remote": r.RemoteAddr, "reason": "whois failed"})
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			if resolved.Loopback || resolved.Identity() == "" ||
				!validCallerIdentity(resolved) {
				// A WhoIs answer with no node, user or tag has
				// no principal to bind sessions or access to;
				// never let it share an "unknown" identity. The
				// Loopback marker is reserved for --listen test
				// mode (nil checker) and is never valid WhoIs
				// output. Components carrying the identity
				// separators ("|", ",", whitespace, controls)
				// or exceeding length bounds are likewise
				// rejected: the principal string joins node,
				// user and tags with those separators, so an
				// embedded one could make two distinct
				// callers collide into one principal.
				audit.Event("auth_reject", map[string]any{"remote": r.RemoteAddr, "reason": "whois identity empty or invalid"})
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			if !resolved.Allowed(cfg.AllowedCallers) {
				audit.Event("auth_reject", map[string]any{"remote": r.RemoteAddr, "caller": resolved.Identity(), "reason": "caller not allowlisted"})
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			caller = resolved
		}
		ctx := mcpserver.WithCaller(r.Context(), caller)
		ctx = mcpserver.WithPrincipal(ctx, caller.Identity())
		ctx = mcpserver.WithDocumentAccess(ctx, cfg.DocumentAccessFor(caller))
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// bearerToken extracts the token from an Authorization header. The
// scheme is case-insensitive (RFC 9110 auth-scheme; clients in the
// wild send "bearer"), separated from the token by spaces or tabs.
// The token itself must be one whitespace-free run; CheckToken
// enforces its length and hash.
func bearerToken(header string) (string, bool) {
	// The separator is a run of spaces and/or tabs in any mix
	// ("Bearer\t token" included): cutting on one character
	// first would leave the other glued to the scheme.
	i := strings.IndexAny(header, " \t")
	if i < 0 || !strings.EqualFold(header[:i], "Bearer") {
		return "", false
	}
	token := strings.Trim(header[i:], " \t")
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return "", false
	}
	return token, true
}

// validCallerIdentity bounds and sanitizes WhoIs components before
// they are joined into a principal string or matched against
// allowed_callers: node is a DNS name, user a login, tags carry the
// "tag:" prefix, none may embed identity separators or controls,
// and the joined principal fits maxPrincipalBytes.
func validCallerIdentity(c *Caller) bool {
	node := strings.TrimSuffix(strings.TrimSpace(c.NodeName), ".")
	user := strings.TrimSpace(c.UserLogin)
	if len(node) > 253 || len(user) > 254 || len(c.Tags) > 64 {
		return false
	}
	if node != "" && !validNodeName(node) {
		return false
	}
	if user != "" && !validUserLogin(user) {
		return false
	}
	for _, tag := range c.Tags {
		tag = strings.TrimSpace(tag)
		if tag == "" {
			continue
		}
		name, ok := strings.CutPrefix(strings.ToLower(tag), "tag:")
		if !ok || !validTagName(name) {
			return false
		}
	}
	return len(c.Identity()) <= maxPrincipalBytes
}
