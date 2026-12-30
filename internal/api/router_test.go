package api

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/HETSHI-PLAY/diptera/internal/auth"
	"github.com/HETSHI-PLAY/diptera/internal/config"
)

func TestHealthzAndSecurityHeaders(t *testing.T) {
	cfg := config.Load()
	cfg.StaticDir = ""
	cfg.CookieSecure = false
	router := NewRouter(Dependencies{Config: cfg, Auth: auth.NewStore(nil, 168)})

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if rec.Header().Get("X-Frame-Options") != "SAMEORIGIN" {
		t.Fatalf("missing X-Frame-Options SAMEORIGIN")
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing X-Content-Type-Options nosniff")
	}
	csp := rec.Header().Get("Content-Security-Policy")
	for _, directive := range []string{"default-src 'self'", "object-src 'none'", "base-uri 'none'", "form-action 'self'"} {
		if !strings.Contains(csp, directive) {
			t.Fatalf("missing CSP directive %q in %q", directive, csp)
		}
	}
	for _, forbidden := range []string{"fonts.googleapis.com", "fonts.gstatic.com"} {
		if strings.Contains(csp, forbidden) {
			t.Fatalf("CSP must not reference external font origin %q: %q", forbidden, csp)
		}
	}
	if rec.Header().Get("Permissions-Policy") != "camera=(), geolocation=(), microphone=()" {
		t.Fatalf("unexpected Permissions-Policy: %q", rec.Header().Get("Permissions-Policy"))
	}
	if rec.Header().Get("Cross-Origin-Opener-Policy") != "same-origin-allow-popups" {
		t.Fatalf("unexpected COOP header: %q", rec.Header().Get("Cross-Origin-Opener-Policy"))
	}
	if rec.Header().Get("Cross-Origin-Resource-Policy") != "same-origin" {
		t.Fatalf("unexpected CORP header: %q", rec.Header().Get("Cross-Origin-Resource-Policy"))
	}
	if rec.Header().Get("Strict-Transport-Security") != "" {
		t.Fatalf("did not expect HSTS when CookieSecure=false over plain HTTP")
	}

	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("invalid json response: %v", err)
	}
	if body["ok"] != true || body["service"] != "mecoptera" {
		t.Fatalf("unexpected healthz body: %v", body)
	}
	statsObj, ok := body["stats"].(map[string]any)
	if !ok {
		t.Fatalf("expected stats object in healthz body, got %T (%v)", body["stats"], body["stats"])
	}
	for _, key := range []string{"workspaces", "pipelineStages", "aiStages", "activeGpuHosts"} {
		if _, exists := statsObj[key]; !exists {
			t.Fatalf("missing stats.%s in healthz response: %v", key, statsObj)
		}
	}

	cfgTLS := config.Load()
	cfgTLS.StaticDir = ""
	cfgTLS.CookieSecure = true
	tlsRouter := NewRouter(Dependencies{Config: cfgTLS, Auth: auth.NewStore(nil, 168)})
	tlsRec := httptest.NewRecorder()
	tlsRouter.ServeHTTP(tlsRec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if hsts := tlsRec.Header().Get("Strict-Transport-Security"); !strings.Contains(hsts, "max-age=31536000") {
		t.Fatalf("expected HSTS when CookieSecure=true, got %q", hsts)
	}
}

func TestLogoutSetsClearSiteData(t *testing.T) {
	cfg := config.Load()
	cfg.StaticDir = ""
	router := NewRouter(Dependencies{Config: cfg, Auth: auth.NewStore(nil, 168)})

	req := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on logout, got %d", rec.Code)
	}
	if got := rec.Header().Get("Clear-Site-Data"); got != `"cookies", "storage", "cache"` {
		t.Fatalf("unexpected Clear-Site-Data header: %q", got)
	}
}

func TestProtectedEndpointsRequireAuth(t *testing.T) {
	cfg := config.Load()
	cfg.StaticDir = ""
	cfg.AuthEnabled = true
	router := NewRouter(Dependencies{Config: cfg, Auth: auth.NewStore(nil, 168)})

	for _, path := range []string{"/api/auth/me", "/api/queue", "/api/users", "/api/v3/meta"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 on unauthenticated %s, got %d", path, rec.Code)
		}
	}
}

func TestGzipAndSPAFallback(t *testing.T) {
	tmpDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(tmpDir, "assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "index.html"), []byte("<!doctype html><html><body>Mecoptera</body></html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "assets", "app.js"), []byte("console.log('ok');"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := config.Load()
	cfg.StaticDir = tmpDir
	router := NewRouter(Dependencies{Config: cfg, Auth: auth.NewStore(nil, 168)})

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected gzip Content-Encoding, got %q", rec.Header().Get("Content-Encoding"))
	}
	gr, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatalf("gzip reader failed: %v", err)
	}
	defer gr.Close()
	unzipped, err := io.ReadAll(gr)
	if err != nil {
		t.Fatalf("read gzip body failed: %v", err)
	}
	if !strings.Contains(string(unzipped), "Mecoptera") {
		t.Fatalf("unexpected HTML payload: %s", string(unzipped))
	}

	assetReq := httptest.NewRequest(http.MethodGet, "/assets/app.js", nil)
	assetRec := httptest.NewRecorder()
	router.ServeHTTP(assetRec, assetReq)
	if !strings.Contains(assetRec.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("expected immutable cache control on assets, got %q", assetRec.Header().Get("Cache-Control"))
	}

	for _, missing := range []string{"/assets/missing.js", "/mascot/missing.webp", "/missing.css"} {
		mReq := httptest.NewRequest(http.MethodGet, missing, nil)
		mRec := httptest.NewRecorder()
		router.ServeHTTP(mRec, mReq)
		if mRec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 for missing static asset %s, got %d", missing, mRec.Code)
		}
	}

	for _, spaRoute := range []string{"/antrian", "/approval/appr_123", "/deduplication", "/deduplication/web_attack", "/tentang", "/about"} {
		sReq := httptest.NewRequest(http.MethodGet, spaRoute, nil)
		sRec := httptest.NewRecorder()
		router.ServeHTTP(sRec, sReq)
		if sRec.Code != http.StatusOK || !strings.Contains(sRec.Body.String(), "Mecoptera") {
			t.Fatalf("expected 200 index.html for SPA route %s, got %d", spaRoute, sRec.Code)
		}
		if sRec.Header().Get("Cache-Control") != "no-cache" {
			t.Fatalf("expected Cache-Control: no-cache for SPA route %s, got %q", spaRoute, sRec.Header().Get("Cache-Control"))
		}
	}
}

func TestMergeWazuhConfigVerifyTLSOverride(t *testing.T) {
	deps := Dependencies{
		Config: config.Config{
			WazuhIndexerURL:   "https://wazuh.example.internal:9200",
			WazuhUsername:     "llm_reader_asoc",
			WazuhPassword:     "env-secret",
			WazuhIndexPattern: "wazuh-alerts-4.x-*",
			WazuhVerifyTLS:    true,
		},
	}

	falseVal := false
	merged := mergeWazuhConfig(t.Context(), deps, wazuhConfigOverride{
		VerifyTLS:     &falseVal,
		ClearPassword: true,
	})
	if merged.VerifyTLS {
		t.Fatalf("expected VerifyTLS=false override to take precedence over persisted/env true")
	}
	if merged.Password != "" {
		t.Fatalf("expected ClearPassword=true to clear password when no replacement passed")
	}

	kept := mergeWazuhConfig(t.Context(), deps, wazuhConfigOverride{})
	if !kept.VerifyTLS {
		t.Fatalf("expected nil VerifyTLS override to keep baseline VerifyTLS=true")
	}
	if kept.Password != "env-secret" {
		t.Fatalf("expected baseline password retained when ClearPassword=false")
	}
}

func TestClientIPRespectsTrustProxy(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/auth/login", nil)
	req.RemoteAddr = "198.51.100.42:51234"
	req.Header.Set("X-Forwarded-For", "203.0.113.99, 10.0.0.1")

	if got := clientIP(req, false); got != "198.51.100.42" {
		t.Fatalf("expected RemoteAddr when TrustProxy=false, got %q", got)
	}
	if got := clientIP(req, true); got != "203.0.113.99" {
		t.Fatalf("expected first X-Forwarded-For when TrustProxy=true, got %q", got)
	}
}

func TestGzipMiddlewareSkipsBinaryAndNoContentAndClearsContentLength(t *testing.T) {
	handler := Gzip(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/pdf":
			w.Header().Set("Content-Type", "application/pdf")
			w.Header().Set("Content-Length", "9")
			_, _ = w.Write([]byte("%PDF-1.7\n"))
		case "/nocontent":
			w.WriteHeader(http.StatusNoContent)
		default:
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Length", "16")
			_, _ = w.Write([]byte(`{"ok":true,"x":1}`))
		}
	}))

	// 1. JSON gets gzipped and Content-Length is removed (also verify pool reuse across sequential requests)
	for i := 0; i < 3; i++ {
		r1 := httptest.NewRequest(http.MethodGet, "/json", nil)
		r1.Header.Set("Accept-Encoding", "gzip")
		w1 := httptest.NewRecorder()
		handler.ServeHTTP(w1, r1)
		if w1.Header().Get("Content-Encoding") != "gzip" {
			t.Fatalf("expected gzip encoding on JSON (iter %d)", i)
		}
		if w1.Header().Get("Content-Length") != "" {
			t.Fatalf("expected Content-Length stripped when gzipped, got %q", w1.Header().Get("Content-Length"))
		}
		gr, err := gzip.NewReader(w1.Body)
		if err != nil {
			t.Fatalf("gzip reader failed on iter %d: %v", i, err)
		}
		bodyBytes, err := io.ReadAll(gr)
		_ = gr.Close()
		if err != nil || string(bodyBytes) != `{"ok":true,"x":1}` {
			t.Fatalf("unexpected decoded JSON on iter %d: %q err=%v", i, string(bodyBytes), err)
		}
	}

	// 2. PDF binary is NOT double-compressed and preserves Content-Length
	r2 := httptest.NewRequest(http.MethodGet, "/pdf", nil)
	r2.Header.Set("Accept-Encoding", "gzip")
	w2 := httptest.NewRecorder()
	handler.ServeHTTP(w2, r2)
	if w2.Header().Get("Content-Encoding") != "" {
		t.Fatalf("did not expect gzip on application/pdf, got %q", w2.Header().Get("Content-Encoding"))
	}
	if w2.Body.String() != "%PDF-1.7\n" {
		t.Fatalf("unexpected PDF bytes: %q", w2.Body.String())
	}

	// 3. 204 No Content gets no body / no gzip trailer
	r3 := httptest.NewRequest(http.MethodGet, "/nocontent", nil)
	r3.Header.Set("Accept-Encoding", "gzip")
	w3 := httptest.NewRecorder()
	handler.ServeHTTP(w3, r3)
	if w3.Code != http.StatusNoContent || w3.Body.Len() != 0 {
		t.Fatalf("expected empty 204 body, got status=%d len=%d", w3.Code, w3.Body.Len())
	}
}

func TestWriteErrorSanitizesInternalErrors(t *testing.T) {
	rec := httptest.NewRecorder()
	writeError(rec, errors.New("pq: password authentication failed for user secret_db_role"))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "secret_db_role") || strings.Contains(rec.Body.String(), "pq:") {
		t.Fatalf("writeError leaked internal DB details: %s", rec.Body.String())
	}
}

func TestForwardApprovalDecisionToDiptera(t *testing.T) {
	origReq := httptest.NewRequest(http.MethodPost, "/api/approvals/appr_1/decide", nil)
	origReq.Header.Set("Cookie", "diptera_session=abc123")
	origReq.Header.Set("Authorization", "Bearer tok_xyz")

	// Missing peer URL should return 502 APIError.
	_, err := forwardApprovalDecisionToDiptera(origReq.Context(), Dependencies{Config: config.Load()}, origReq, "appr_1", "approve", "ok")
	var apiErr *auth.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusBadGateway {
		t.Fatalf("expected 502 APIError when DipteraPeerURL is empty, got %v", err)
	}

	var gotPath, gotProxy, gotSecret, gotCookie, gotAuth string
	var gotPayload map[string]any
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotProxy = r.Header.Get("X-Peer-Proxy")
		gotSecret = r.Header.Get("X-Peer-Secret")
		gotCookie = r.Header.Get("Cookie")
		gotAuth = r.Header.Get("Authorization")
		bodyBytes, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(bodyBytes, &gotPayload)
		if r.URL.Path == "/api/approvals/missing_id/decide" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found in diptera"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer peer.Close()

	cfg := config.Load()
	cfg.DipteraPeerURL = peer.URL
	cfg.PeerInternalSecret = "shared_test_secret"
	deps := Dependencies{Config: cfg}

	if _, err := forwardApprovalDecisionToDiptera(origReq.Context(), deps, origReq, "appr_1", "approve", "  looks valid  "); err != nil {
		t.Fatalf("expected forward success, got %v", err)
	}
	if gotPath != "/api/approvals/appr_1/decide" || gotProxy != "mecoptera" || gotSecret != "shared_test_secret" {
		t.Fatalf("unexpected peer request headers/path: path=%s proxy=%s secret=%s", gotPath, gotProxy, gotSecret)
	}
	if gotCookie != "diptera_session=abc123" || gotAuth != "Bearer tok_xyz" {
		t.Fatalf("expected auth headers forwarded, got cookie=%q auth=%q", gotCookie, gotAuth)
	}
	if gotPayload["decision"] != "approve" || gotPayload["reason"] != "looks valid" {
		t.Fatalf("unexpected forwarded payload: %#v", gotPayload)
	}

	// Peer 404 propagation
	_, err = forwardApprovalDecisionToDiptera(origReq.Context(), deps, origReq, "missing_id", "reject", "bad")
	apiErr = nil
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusNotFound || !strings.Contains(apiErr.Message, "not found in diptera") {
		t.Fatalf("expected 404 propagated from peer, got %v", err)
	}
}
