package server

// /desktop/ route (R1, DESIGN467): forwards to the agent-owned
// desktop service on a unix socket without understanding the
// protocol. Go knows nothing about ops, shots or leases; the
// desktop-gateway engine on the other side of the socket owns all of that.
//
// Error semantics are the point: a dial failure means the service
// was never reached, so nothing was sent -> 503
// DESKTOP_UNAVAILABLE. Any failure after dialling may mean input
// landed, so the connection is dropped (panic ErrAbortHandler)
// and the helper polls the batch outcome. Never invent a status.

import (
	"context"
	"net"
	"net/http"
	"net/http/httputil"
	"regexp"
	"strings"
	"time"

	"github.com/deepyeet/remote-mcp/internal/mcpserver"
)

var desktopPathRe = regexp.MustCompile(
	`^(/v1/session/status|/v1/host/[a-z0-9/_]+)$`)

type dialState struct{ dialed bool }
type dialStateKey struct{}

type countingWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *countingWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *countingWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(p)
	w.bytes += int64(n)
	return n, err
}

// DesktopProxy returns the /desktop/ handler. The socket is looked
// up on each request, so start order does not matter.
func DesktopProxy(socketPath string, audit *Audit) http.Handler {
	transport := &http.Transport{
		DisableKeepAlives:     true,
		DisableCompression:    true,
		ResponseHeaderTimeout: 100 * time.Second,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			conn, err := d.DialContext(ctx, "unix", socketPath)
			if err == nil {
				if st, ok := ctx.Value(dialStateKey{}).(*dialState); ok {
					st.dialed = true
				}
			}
			return conn, err
		},
	}
	proxy := &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = "desktop"
			pr.Out.URL.Path = strings.TrimPrefix(pr.In.URL.Path, "/desktop")
			pr.Out.URL.RawPath = ""
			pr.Out.Host = "desktop"
			pr.Out.Header.Del("Authorization")
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			st, _ := r.Context().Value(dialStateKey{}).(*dialState)
			if st == nil || !st.dialed {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusServiceUnavailable)
				w.Write([]byte(`{"error":"DESKTOP_UNAVAILABLE"}`))
				return
			}
			panic(http.ErrAbortHandler)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		cw := &countingWriter{ResponseWriter: w}
		defer func() {
			audit.Event("desktop_request", map[string]any{
				"principal":   mcpserver.Principal(r.Context()),
				"method":      r.Method,
				"path":        r.URL.Path,
				"status":      cw.status,
				"duration_ms": time.Since(start).Milliseconds(),
				"bytes":       cw.bytes,
			})
		}()
		path := strings.TrimPrefix(r.URL.Path, "/desktop")
		if r.URL.RawQuery != "" || r.URL.RawPath != "" ||
			!desktopPathRe.MatchString(path) {
			http.Error(cw, "not found", http.StatusNotFound)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			http.Error(cw, "method not allowed",
				http.StatusMethodNotAllowed)
			return
		}
		if r.ContentLength > 1<<20 {
			http.Error(cw, "body too large",
				http.StatusRequestEntityTooLarge)
			return
		}
		r.Body = http.MaxBytesReader(cw, r.Body, 1<<20)
		ctx := context.WithValue(r.Context(), dialStateKey{},
			&dialState{})
		proxy.ServeHTTP(cw, r.WithContext(ctx))
	})
}
