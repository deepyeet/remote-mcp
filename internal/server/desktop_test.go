package server

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func unixUpstream(t *testing.T, handler http.Handler) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "desktop.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: handler}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return sock
}

func TestDesktopProxyPassThrough(t *testing.T) {
	var gotPath, gotAuth string
	sock := unixUpstream(t, http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			gotAuth = r.Header.Get("Authorization")
			body, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "image/jpeg")
			w.Header().Set("X-Desktop-Gateway-Result", `{"completed_ops":1}`)
			w.Write(append([]byte{0xff, 0xd8}, body...))
		}))
	audit, _ := OpenAudit("")
	h := DesktopProxy(sock, audit)
	req := httptest.NewRequest("POST", "/desktop/v1/host/batch",
		strings.NewReader(`{"ops":[]}`))
	req.Header.Set("Authorization", "Bearer secret")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("code %d body %s", rec.Code, rec.Body)
	}
	if gotPath != "/v1/host/batch" {
		t.Fatalf("upstream path %q", gotPath)
	}
	if gotAuth != "" {
		t.Fatal("Authorization forwarded upstream")
	}
	if rec.Header().Get("X-Desktop-Gateway-Result") != `{"completed_ops":1}` {
		t.Fatal("result header lost")
	}
	if !strings.HasSuffix(rec.Body.String(), `{"ops":[]}`) {
		t.Fatalf("body not byte-identical: %q", rec.Body)
	}
}

func TestDesktopProxyMissingSocket503(t *testing.T) {
	audit, _ := OpenAudit("")
	h := DesktopProxy(filepath.Join(t.TempDir(), "nope.sock"), audit)
	req := httptest.NewRequest("POST", "/desktop/v1/host/batch",
		strings.NewReader(`{}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable ||
		!strings.Contains(rec.Body.String(), "DESKTOP_UNAVAILABLE") {
		t.Fatalf("got %d %s", rec.Code, rec.Body)
	}
}

func TestDesktopProxyUpstreamDiesAborts(t *testing.T) {
	sock := unixUpstream(t, http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			io.ReadAll(r.Body)
			panic(http.ErrAbortHandler)
		}))
	audit, _ := OpenAudit("")
	h := DesktopProxy(sock, audit)
	req := httptest.NewRequest("POST", "/desktop/v1/host/batch",
		strings.NewReader(`{"ops":[]}`))
	rec := httptest.NewRecorder()
	defer func() {
		if recover() != http.ErrAbortHandler {
			t.Fatal("expected ErrAbortHandler panic, not a status")
		}
	}()
	h.ServeHTTP(rec, req)
	t.Fatal("expected panic")
}

func TestDesktopProxyPathAllowlist(t *testing.T) {
	touched := false
	sock := unixUpstream(t, http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) { touched = true }))
	audit, _ := OpenAudit("")
	h := DesktopProxy(sock, audit)
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{"POST", "/desktop/v1/lr/status", 404},
		{"POST", "/desktop/v1/owner/x", 404},
		{"GET", "/desktop/v1/host/status?x=1", 404},
		{"DELETE", "/desktop/v1/host/batch", 405},
		{"POST", "/desktop/v1/host/../lr/status", 404},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("%s %s: got %d want %d",
				tc.method, tc.path, rec.Code, tc.want)
		}
	}
	if touched {
		t.Fatal("refused request reached upstream")
	}
}

func TestDesktopProxyAuthAndAudit(t *testing.T) {
	cfg, err := LoadConfig(writeConfig(t, 0o600, func(c map[string]any) {
		c["desktop_socket"] = "/run/user/1000/desktop-gateway/desktop.sock"
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DesktopSocket == "" {
		t.Fatal("desktop_socket not loaded")
	}
	if _, err := LoadConfig(writeConfig(t, 0o600,
		func(c map[string]any) { c["desktop_socket"] = "relative.sock" })); err == nil {
		t.Fatal("relative desktop_socket accepted")
	}
	auditPath := filepath.Join(tempDir0700(t), "audit.jsonl")
	audit, err := OpenAudit(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	sock := unixUpstream(t, http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			io.ReadAll(r.Body)
			w.Write([]byte(`{"ok":true}`))
		}))
	h := Auth(cfg, nil, audit, DesktopProxy(sock, audit))
	// No bearer: 401, upstream untouched is covered by Auth tests.
	req := httptest.NewRequest("POST", "/desktop/v1/host/batch",
		strings.NewReader(`{"ops":[{"op":"type","text":"SECRET"}]}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Fatalf("no bearer: got %d", rec.Code)
	}
	req = httptest.NewRequest("POST", "/desktop/v1/host/batch",
		strings.NewReader(`{"ops":[{"op":"type","text":"SECRET"}]}`))
	req.Header.Set("Authorization", "Bearer "+testToken)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("good bearer: got %d %s", rec.Code, rec.Body)
	}
	audit.Close()
	data, _ := os.ReadFile(auditPath)
	if strings.Contains(string(data), "SECRET") {
		t.Fatal("audit log contains request body")
	}
	if !strings.Contains(string(data), "desktop_request") {
		t.Fatal("no desktop_request audit event")
	}
}
