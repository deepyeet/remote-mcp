package server

import (
	"context"
	"net/http"
	"strings"

	"github.com/deepyeet/remote-mcp/internal/mcpserver"
)

// Caller is the tailnet identity of a connecting node, from WhoIs.
type Caller struct {
	NodeName  string   // MagicDNS name, e.g. muse-vm.tail1d4696.ts.net
	UserLogin string   // empty for tagged devices
	Tags      []string // e.g. tag:muse
}

// Identity is a stable principal string for audit and session ownership.
func (c *Caller) Identity() string {
	// Node-scoped: audit attribution and session ownership must not be
	// shared across every device a user owns.
	if c.NodeName != "" && c.UserLogin != "" {
		return "node:" + c.NodeName + "|user:" + c.UserLogin
	}
	if c.NodeName != "" {
		return "node:" + c.NodeName
	}
	if c.UserLogin != "" {
		return "user:" + c.UserLogin
	}
	return "unknown"
}

// Allowed reports whether any configured caller entry matches.
func (c *Caller) Allowed(allowed []string) bool {
	for _, entry := range allowed {
		kind, value, _ := strings.Cut(entry, ":")
		switch kind {
		case "node":
			if strings.EqualFold(c.NodeName, value) {
				return true
			}
		case "user":
			if c.UserLogin != "" && strings.EqualFold(c.UserLogin, value) {
				return true
			}
		case "tag":
			for _, t := range c.Tags {
				if strings.EqualFold(t, "tag:"+value) || strings.EqualFold(t, value) {
					return true
				}
			}
		}
	}
	return false
}

// WhoIsChecker resolves a remote address to a tailnet Caller.
type WhoIsChecker interface {
	WhoIs(ctx context.Context, remoteAddr string) (*Caller, error)
}

// Auth wraps next with bearer-token and (when checker is non-nil) WhoIs
// allowlist checks. A nil checker is loopback test mode only; the caller
// in main must guarantee the listener is loopback in that case.
func Auth(cfg *Config, checker WhoIsChecker, audit *Audit, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || !cfg.CheckToken(strings.TrimSpace(token)) {
			audit.Event("auth_reject", map[string]any{"remote": r.RemoteAddr, "reason": "bad bearer token"})
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		principal := "loopback"
		if checker != nil {
			caller, err := checker.WhoIs(r.Context(), r.RemoteAddr)
			if err != nil || caller == nil {
				audit.Event("auth_reject", map[string]any{"remote": r.RemoteAddr, "reason": "whois failed"})
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			if !caller.Allowed(cfg.AllowedCallers) {
				audit.Event("auth_reject", map[string]any{"remote": r.RemoteAddr, "caller": caller.Identity(), "reason": "caller not allowlisted"})
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			principal = caller.Identity()
		}
		next.ServeHTTP(w, r.WithContext(mcpserver.WithPrincipal(r.Context(), principal)))
	})
}
