package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/HETSHI-PLAY/diptera/internal/auth"
	"github.com/HETSHI-PLAY/diptera/internal/config"
)

func TestSocFeedEndpointsRequireAuth(t *testing.T) {
	cfg := config.Load()
	cfg.StaticDir = ""
	cfg.AuthEnabled = true
	router := NewRouter(Dependencies{Config: cfg, Auth: auth.NewStore(nil, 168)})

	cases := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/soc-feed/config"},
		{http.MethodPut, "/api/soc-feed/config"},
		{http.MethodPost, "/api/soc-feed/test"},
		{http.MethodPost, "/api/soc-feed/sync"},
		{http.MethodGet, "/api/soc-feed/overview"},
		{http.MethodGet, "/api/soc-feed/clusters"},
		{http.MethodGet, "/api/soc-feed/clusters/AGG-1/raw"},
		{http.MethodPost, "/api/soc-feed/promote"},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for unauthenticated %s %s, got %d", tc.method, tc.path, rec.Code)
		}
	}
}

func TestSocFeedSaveConfigRequiresAdmin(t *testing.T) {
	// RequireAdmin with nil user in context must reject with 403/401 (never allow).
	handler := auth.RequireAdmin(handleSocFeedSaveConfig(Dependencies{}))
	req := httptest.NewRequest(http.MethodPut, "/api/soc-feed/config", bytes.NewBufferString(`{"enabled":true}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden && rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401/403 when non-admin calls PUT /api/soc-feed/config, got %d", rec.Code)
	}
}

func TestSocFeedGetConfigMasksAPIKey(t *testing.T) {
	deps := Dependencies{
		Config: config.Config{
			SocFeedEnabled:        true,
			SocFeedBaseURL:        "http://upstream.example.invalid",
			SocFeedAPIKey:         "super-secret-key-value",
			SocFeedVerifyTLS:      true,
			SocFeedTimeoutSeconds: 30,
		},
	}

	req := httptest.NewRequest(http.MethodGet, "/api/soc-feed/config", nil)
	rec := httptest.NewRecorder()
	handleSocFeedGetConfig(deps).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if bytes.Contains(rec.Body.Bytes(), []byte("super-secret-key-value")) {
		t.Fatalf("GET /api/soc-feed/config leaked apiKey: %s", rec.Body.String())
	}
	var resp struct {
		OK     bool `json:"ok"`
		Config struct {
			APIKey    string `json:"apiKey"`
			HasAPIKey bool   `json:"hasApiKey"`
			BaseURL   string `json:"baseUrl"`
		} `json:"config"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if !resp.OK || !resp.Config.HasAPIKey || resp.Config.APIKey != "" || resp.Config.BaseURL != "http://upstream.example.invalid" {
		t.Fatalf("unexpected config response: %+v", resp)
	}
}

func TestSocFeedTestEndpoint(t *testing.T) {
	// 1. Unconfigured empty URL -> 400
	emptyDeps := Dependencies{Config: config.Config{}}
	reqEmpty := httptest.NewRequest(http.MethodPost, "/api/soc-feed/test", bytes.NewBufferString(`{}`))
	recEmpty := httptest.NewRecorder()
	handleSocFeedTest(emptyDeps).ServeHTTP(recEmpty, reqEmpty)
	if recEmpty.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when SOC_FEED_BASE_URL is empty, got %d (%s)", recEmpty.Code, recEmpty.Body.String())
	}

	// 2. Mock upstream returning 200 with valid X-Export-API-Key, 401 otherwise
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/export/summary" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("X-Export-API-Key") != "valid-key" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"detail":"invalid key"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"schema_version":"1.0","dedup_closed":7,"verified_threat":2,"groundtruth":1,"total_triage_exportable":3}`))
	}))
	defer srv.Close()

	// Valid override
	okBody, _ := json.Marshal(map[string]any{
		"config": map[string]any{
			"baseUrl": srv.URL,
			"apiKey":  "valid-key",
		},
	})
	recOK := httptest.NewRecorder()
	handleSocFeedTest(emptyDeps).ServeHTTP(recOK, httptest.NewRequest(http.MethodPost, "/api/soc-feed/test", bytes.NewReader(okBody)))
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 from mock upstream, got %d (%s)", recOK.Code, recOK.Body.String())
	}

	// Invalid key override -> 502
	badBody, _ := json.Marshal(map[string]any{
		"config": map[string]any{
			"baseUrl": srv.URL,
			"apiKey":  "wrong-key",
		},
	})
	recBad := httptest.NewRecorder()
	handleSocFeedTest(emptyDeps).ServeHTTP(recBad, httptest.NewRequest(http.MethodPost, "/api/soc-feed/test", bytes.NewReader(badBody)))
	if recBad.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on upstream 401, got %d (%s)", recBad.Code, recBad.Body.String())
	}
}

func TestSocFeedTestRequiresAdminAndBlocksCrossOriginSecretForward(t *testing.T) {
	// 1. RequireAdmin blocks non-admin on POST /api/soc-feed/test
	adminHandler := auth.RequireAdmin(handleSocFeedTest(Dependencies{}))
	req := httptest.NewRequest(http.MethodPost, "/api/soc-feed/test", bytes.NewBufferString(`{}`))
	rec := httptest.NewRecorder()
	adminHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden && rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401/403 when non-admin calls POST /api/soc-feed/test, got %d", rec.Code)
	}

	// 2. Stored API key must NOT be forwarded to a different origin override when apiKey is omitted
	var gotHeader string
	otherSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get("X-Export-API-Key")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"schema_version":"1.0"}`))
	}))
	defer otherSrv.Close()

	deps := Dependencies{
		Config: config.Config{
			SocFeedEnabled:        true,
			SocFeedBaseURL:        "http://trusted.example.invalid",
			SocFeedAPIKey:         "vault-secret-do-not-leak",
			SocFeedTimeoutSeconds: 10,
		},
	}
	overrideBody, _ := json.Marshal(map[string]any{
		"config": map[string]any{
			"baseUrl": otherSrv.URL,
		},
	})
	recCross := httptest.NewRecorder()
	handleSocFeedTest(deps).ServeHTTP(recCross, httptest.NewRequest(http.MethodPost, "/api/soc-feed/test", bytes.NewReader(overrideBody)))
	if gotHeader != "" {
		t.Fatalf("stored API key leaked to cross-origin override server: X-Export-API-Key=%q", gotHeader)
	}
}
