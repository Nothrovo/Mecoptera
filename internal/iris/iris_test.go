package iris

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIRISClientLiveAndSandbox(t *testing.T) {
	// 1. Sandbox mode never touches network
	sbx := NewClient("", "", true)
	id1, err := sbx.CreateCase(context.Background(), CreateCaseInput{CaseName: "Test"})
	if err != nil || !strings.HasPrefix(id1, "90000") {
		t.Fatalf("expected sandbox case ID 900001+, got %q err=%v", id1, err)
	}
	if err := sbx.UpdateCaseSummary(context.Background(), id1, "## Report"); err != nil {
		t.Fatalf("sandbox UpdateCaseSummary failed: %v", err)
	}

	// 2. Live HTTP contract check
	var sawAuth, sawCreate, sawSummary bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer test-iris-key" {
			sawAuth = true
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/manage/cases/add":
			sawCreate = true
			_, _ = w.Write([]byte(`{"data":{"case_id":1499}}`))
		case "/case/summary/update":
			sawSummary = true
			_, _ = w.Write([]byte(`{"status":"success"}`))
		}
	}))
	defer srv.Close()

	live := NewClient(srv.URL, "test-iris-key", false)
	cid, err := live.CreateCase(context.Background(), CreateCaseInput{CaseSocID: "TNA-1", CustomerID: 4, CaseName: "SQLi", SeverityID: 4})
	if err != nil || cid != "1499" {
		t.Fatalf("expected 1499, got %q err=%v", cid, err)
	}
	if err := live.UpdateCaseSummary(context.Background(), cid, "summary"); err != nil {
		t.Fatalf("UpdateCaseSummary failed: %v", err)
	}
	if !sawAuth || !sawCreate || !sawSummary {
		t.Fatalf("expected Bearer auth + create + summary calls, got auth=%v create=%v sum=%v", sawAuth, sawCreate, sawSummary)
	}

	// 3. Per-context WithDryRun skips network even on live client & missing API key fails cleanly
	dryCtx := WithDryRun(context.Background(), true)
	noKeyLive := NewClient(srv.URL, "", false)
	simID, err := noKeyLive.CreateCase(dryCtx, CreateCaseInput{CaseName: "Dry"})
	if err != nil || !strings.HasPrefix(simID, "90000") {
		t.Fatalf("expected dry context to simulate case, got %q err=%v", simID, err)
	}
	if _, err := noKeyLive.CreateCase(context.Background(), CreateCaseInput{CaseName: "LiveWithoutKey"}); err == nil {
		t.Fatalf("expected error when calling live IRIS without API key")
	}
}

func TestIRISClientWorkspaceRouting(t *testing.T) {
	var asocHits, socHits, pocHits int
	asocSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer key-asoc" {
			t.Errorf("asoc expected key-asoc, got %q", r.Header.Get("Authorization"))
		}
		asocHits++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"case_id":101}}`))
	}))
	defer asocSrv.Close()

	socSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer key-soc" {
			t.Errorf("soc expected key-soc, got %q", r.Header.Get("Authorization"))
		}
		socHits++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"case_id":202}}`))
	}))
	defer socSrv.Close()

	pocSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer key-poc" {
			t.Errorf("poc expected key-poc, got %q", r.Header.Get("Authorization"))
		}
		pocHits++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"case_id":303}}`))
	}))
	defer pocSrv.Close()

	c := NewClient(asocSrv.URL, "", false)
	c.SetBaseURLResolver(func(_ context.Context, ws string) string {
		switch ws {
		case "soc":
			return socSrv.URL
		case "poc":
			return pocSrv.URL
		default:
			return asocSrv.URL
		}
	})
	c.SetAPIKeyResolver(func(ctx context.Context) string {
		switch WorkspaceFromContext(ctx) {
		case "soc":
			return "key-soc"
		case "poc":
			return "key-poc"
		default:
			return "key-asoc"
		}
	})

	idA, err := c.CreateCase(WithWorkspace(context.Background(), "asoc"), CreateCaseInput{CaseName: "ASOC Case"})
	if err != nil || idA != "101" {
		t.Fatalf("expected ASOC case ID 101, got %q err=%v", idA, err)
	}
	idS, err := c.CreateCase(WithWorkspace(context.Background(), "soc"), CreateCaseInput{CaseName: "SOC Case"})
	if err != nil || idS != "202" {
		t.Fatalf("expected SOC case ID 202, got %q err=%v", idS, err)
	}
	idP, err := c.CreateCase(WithWorkspace(context.Background(), "poc"), CreateCaseInput{CaseName: "POC Case"})
	if err != nil || idP != "303" {
		t.Fatalf("expected POC case ID 303, got %q err=%v", idP, err)
	}
	if asocHits != 1 || socHits != 1 || pocHits != 1 {
		t.Fatalf("expected 1 hit each, got asoc=%d soc=%d poc=%d", asocHits, socHits, pocHits)
	}
}

func TestIRISNormalizeCaseIDAndHashPrefix(t *testing.T) {
	cases := map[string]string{
		"2955":                                   "2955",
		"#2955":                                  "2955",
		"  #2955  ":                              "2955",
		"IRIS #2955":                             "2955",
		"https://iris.example.com/case?cid=2955&x=1": "2955",
		"abc":                                    "",
	}
	for in, want := range cases {
		if got := NormalizeCaseID(in); got != want {
			t.Fatalf("NormalizeCaseID(%q) = %q, want %q", in, got, want)
		}
	}

	var seenCID string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenCID = r.URL.Query().Get("cid")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"success"}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "k", false)
	if err := c.UpdateCaseSummary(context.Background(), "#2955", "## md"); err != nil {
		t.Fatalf("UpdateCaseSummary with #2955 failed: %v", err)
	}
	if seenCID != "2955" {
		t.Fatalf("expected clean cid=2955 query param, got %q", seenCID)
	}
	if err := c.UpdateCaseSummary(context.Background(), "invalid", "## md"); err == nil {
		t.Fatalf("expected error on invalid case ID")
	}
}

func TestUpdateCaseSummarySanitizesNullBytes(t *testing.T) {
	var body map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode request body failed: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"success"}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "k", false)
	dirty := "## Summary\x00\xff\xfe test"
	if err := c.UpdateCaseSummary(context.Background(), "2955", dirty); err != nil {
		t.Fatalf("UpdateCaseSummary failed: %v", err)
	}
	if strings.Contains(body["case_description"], "\x00") {
		t.Fatalf("expected NUL bytes stripped, got %q", body["case_description"])
	}
	if body["case_description"] != "## Summary test" {
		t.Fatalf("unexpected sanitized description: %q", body["case_description"])
	}
}

func TestSanitizeAPIKeyAndNormalizeCaseIDv3(t *testing.T) {
	keyCases := map[string]string{
		"  Bearer abc123  ":          "abc123",
		"bearer Bearer  \"xyz-9\" ":  "xyz-9",
		"'tok_live\n'":               "tok_live",
		"   ":                        "",
	}
	for in, want := range keyCases {
		if got := SanitizeAPIKey(in); got != want {
			t.Fatalf("SanitizeAPIKey(%q) = %q, want %q", in, got, want)
		}
	}

	idCases := map[string]string{
		"https://iris.example.local/case/2955":          "2955",
		"https://iris.example.local/case/2955/timeline": "2955",
		"https://iris.example.local/case?cid=3100":      "3100",
		"#42":                                           "42",
	}
	for in, want := range idCases {
		if got := NormalizeCaseID(in); got != want {
			t.Fatalf("NormalizeCaseID(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIRISv3AutoDetectAllOperations(t *testing.T) {
	var hits []string
	var sawCustomerIDField bool
	var sawPutSummary, sawPutMeta bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer my-v3-secret" {
			t.Errorf("expected sanitized Bearer token, got %q", r.Header.Get("Authorization"))
		}
		hits = append(hits, r.Method+" "+r.URL.Path)

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/versions":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"iris_current":"3.0.1","api_min":"2.0.0","api_current":"2.0.5"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/ping":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`"pong"`))
		case r.Method == http.MethodPost && r.URL.Path == "/manage/cases/add":
			// Simulate SvelteKit 404 on cold cache
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`<!doctype html><html><body><h1>404</h1><p>Not found: /manage/cases/add</p><script>__sveltekit_1ox9pfb={}</script></body></html>`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v2/cases":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if _, ok := body["case_customer_id"]; ok {
				sawCustomerIDField = true
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"case_id":42,"case_name":"[HIGH] Web Shell"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/cases/42":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"case_id":42,"case_name":"#42 - [HIGH] Web Shell","case_customer_id":7,"state_id":1,"status_id":3,"state":{"state_id":1,"state_name":"Open"}}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v2/cases/42":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if _, ok := body["case_description"]; ok {
				sawPutSummary = true
			}
			if _, ok := body["case_name"]; ok {
				sawPutMeta = true
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"case_id":42}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v2/cases/42/close":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"case_id":42,"close_date":"2026-12-15"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v2/cases/42/reopen":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"case_id":42,"state":"Open"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v2/cases/42/events":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"event_id":99}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/manage/customers/7/contacts":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[{"contact_email":"sec@tenant-a.example.com"},{"contact_email":"SEC@tenant-a.example.com"}]`))
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v2/cases/42":
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Intentionally pass "Bearer ..." to validate sanitization
	c := NewClient(srv.URL, "  Bearer  my-v3-secret \n", false)
	ctx := context.Background()

	// Cold call hits SvelteKit 404 once -> auto-detects v3 -> retries POST /api/v2/cases cleanly
	cid, err := c.CreateCase(ctx, CreateCaseInput{CaseSocID: "ASOC-2026-1", CustomerID: 7, CaseName: "[HIGH] Web Shell", SeverityID: 4})
	if err != nil || cid != "42" || !sawCustomerIDField {
		t.Fatalf("v3 CreateCase failed: cid=%q sawCust=%v err=%v", cid, sawCustomerIDField, err)
	}

	// Warm calls must go straight to /api/v2/...
	det, err := c.GetCaseDetails(ctx, cid)
	if err != nil || det.CustomerID != 7 || det.StateName != "Open" {
		t.Fatalf("v3 GetCaseDetails failed: det=%+v err=%v", det, err)
	}
	if err := c.UpdateCaseSummary(ctx, cid, "## Report body"); err != nil || !sawPutSummary {
		t.Fatalf("v3 UpdateCaseSummary failed: err=%v putSummary=%v", err, sawPutSummary)
	}
	if err := c.UpdateCaseMetadata(ctx, cid, "[HIGH] Web Shell", 4, 3); err != nil || !sawPutMeta {
		t.Fatalf("v3 UpdateCaseMetadata failed: err=%v putMeta=%v", err, sawPutMeta)
	}
	if err := c.LogTimeline(ctx, cid, "Closed", "Done"); err != nil {
		t.Fatalf("v3 LogTimeline failed: %v", err)
	}
	contacts, err := c.GetCustomerContacts(ctx, 7)
	if err != nil || len(contacts) != 1 || contacts[0] != "sec@tenant-a.example.com" {
		t.Fatalf("v3 GetCustomerContacts failed: contacts=%+v err=%v", contacts, err)
	}
	if err := c.CloseCase(ctx, cid, 3); err != nil {
		t.Fatalf("v3 CloseCase failed: %v", err)
	}
	if err := c.ReopenCase(ctx, cid); err != nil {
		t.Fatalf("v3 ReopenCase failed: %v", err)
	}
	if err := c.DeleteCase(ctx, cid); err != nil {
		t.Fatalf("v3 DeleteCase failed: %v", err)
	}

	probe := c.ProbeConnection(ctx, "asoc")
	if !probe.OK || probe.APIVersion != APIVersionV3 || probe.IRISVersion != "3.0.1" {
		t.Fatalf("expected v3 ProbeConnection ok, got %+v", probe)
	}
}

func TestIRISv2LegacyProbeAnd401Handling(t *testing.T) {
	v2Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/versions":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`<!doctype html><html>404</html>`))
		case "/manage/cases/filter":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"success","data":{"cases":[]}}`))
		case "/manage/cases/reopen/42":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"success","message":"Case reopen successfully","data":{"case_id":42}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer v2Srv.Close()

	c2 := NewClient(v2Srv.URL, "legacy-key", false)
	probe2 := c2.ProbeConnection(context.Background(), "asoc")
	if !probe2.OK || probe2.APIVersion != APIVersionV2 {
		t.Fatalf("expected v2 ProbeConnection ok, got %+v", probe2)
	}
	if err := c2.ReopenCase(context.Background(), "42"); err != nil {
		t.Fatalf("v2 ReopenCase failed: %v", err)
	}

	authErrSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"status":"error","message":"Invalid API key"}`))
	}))
	defer authErrSrv.Close()

	cErr := NewClient(authErrSrv.URL, "bad-key", false)
	ver, _, err := cErr.DetectVersion(context.Background())
	if err == nil || !strings.Contains(err.Error(), "401") || ver != APIVersionV3 {
		t.Fatalf("expected HTTP 401 surfaced from DetectVersion without mis-caching v2, got ver=%s err=%v", ver, err)
	}
	probeErr := cErr.ProbeConnection(context.Background(), "asoc")
	if probeErr.OK || probeErr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected ProbeConnection 401 failure, got %+v", probeErr)
	}
}

func TestIRISTLSPerWorkspaceAndContextOverride(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v2/versions":
			_, _ = w.Write([]byte(`{"iris_current":"3.0.0-beta.1"}`))
		case "/api/v2/ping":
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer tlsSrv.Close()

	c := NewClient(tlsSrv.URL, "secret-key", false)

	// 1. Strict default (verifyTls=true) must reject self-signed cert
	if res := c.ProbeConnection(context.Background(), "asoc"); res.OK || res.Error == "" {
		t.Fatalf("expected TLS verification failure under strict default, got %+v", res)
	}

	// 2. Per-workspace resolver: asoc=false succeeds, soc=true fails strictly
	c.SetVerifyTLSResolver(func(_ context.Context, ws string) bool {
		return strings.EqualFold(ws, "soc")
	})
	asocRes := c.ProbeConnection(context.Background(), "asoc")
	if !asocRes.OK || asocRes.APIVersion != APIVersionV3 {
		t.Fatalf("expected ASOC probe with verifyTls=false to succeed, got %+v", asocRes)
	}
	socRes := c.ProbeConnection(context.Background(), "soc")
	if socRes.OK || socRes.Error == "" {
		t.Fatalf("expected SOC probe with verifyTls=true to fail TLS verification, got %+v", socRes)
	}

	// 3. Per-request WithVerifyTLS(ctx, false) overrides strict workspace during Test IRIS
	overrideRes := c.ProbeConnection(WithVerifyTLS(context.Background(), false), "soc")
	if !overrideRes.OK {
		t.Fatalf("expected WithVerifyTLS(false) override to succeed, got %+v", overrideRes)
	}
}
