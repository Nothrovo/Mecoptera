package socfeed

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/HETSHI-PLAY/diptera/internal/pipeline"
)

func TestTaxonomy20CategoriesTo6Blocks(t *testing.T) {
	expected := map[string]string{
		// 1. Malware, Ransomware & C2 (4)
		"Ransomware":             BlockMalwareC2,
		"Rootkit / Backdoor":     BlockMalwareC2,
		"Virus / Trojan (YARA)":  BlockMalwareC2,
		"Command & Control (C2)": BlockMalwareC2,
		// 2. Web Attack & Intrusion (4)
		"Web Attack":           BlockWebAttack,
		"Exploitation / RCE":   BlockWebAttack,
		"Lateral Movement":     BlockWebAttack,
		"Privilege Escalation": BlockWebAttack,
		// 3. Auth & Credential (3)
		"Auth Anomaly": BlockAuthCredential,
		"Auth Failure": BlockAuthCredential,
		"Auth Success": BlockAuthCredential,
		// 4. Recon & Discovery (1)
		"Recon / Scan": BlockReconDiscovery,
		// 5. CVE & Vulnerability (5)
		"CVE Detected":                      BlockCVEVuln,
		"Missing Patch / Outdated Software": BlockCVEVuln,
		"SCA / CIS Benchmark":               BlockCVEVuln,
		"File Integrity (FIM)":              BlockCVEVuln,
		"Policy Violation":                  BlockCVEVuln,
		// 6. System, Cloud & Ops (3)
		"Web Operational":        BlockSystemOps,
		"Service Health / Error": BlockSystemOps,
		"Container Event":        BlockSystemOps,
	}

	if len(expected) != 20 {
		t.Fatalf("expected 20 official taxonomy categories, got %d", len(expected))
	}

	counts := map[string]int{}
	for cat, wantBlock := range expected {
		got := ResolveBlockKey(cat, "", "", "")
		if got != wantBlock {
			t.Errorf("category %q: got block %q, want %q", cat, got, wantBlock)
		}
		counts[got]++
	}
	wantCounts := map[string]int{
		BlockMalwareC2:      4,
		BlockWebAttack:      4,
		BlockAuthCredential: 3,
		BlockReconDiscovery: 1,
		BlockCVEVuln:        5,
		BlockSystemOps:      3,
	}
	for k, want := range wantCounts {
		if counts[k] != want {
			t.Errorf("block %q count: got %d, want %d", k, counts[k], want)
		}
	}
}

func TestValidateAndNormalizeBaseURL(t *testing.T) {
	if _, err := ValidateBaseURL(""); err == nil {
		t.Fatal("expected error for empty URL")
	}
	if _, err := ValidateBaseURL("ftp://example.invalid"); err == nil {
		t.Fatal("expected error for non-http scheme")
	}
	if _, err := ValidateBaseURL("https://"); err == nil {
		t.Fatal("expected error for missing host")
	}

	root, exp, err := NormalizeBaseURL("http://asoc.example.invalid/")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if root != "http://asoc.example.invalid" || exp != "http://asoc.example.invalid/api/v1/export" {
		t.Fatalf("unexpected normalize result: root=%q exp=%q", root, exp)
	}

	root2, exp2, err := NormalizeBaseURL("https://asoc.example.invalid/api/v1/export/")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if root2 != "https://asoc.example.invalid" || exp2 != "https://asoc.example.invalid/api/v1/export" {
		t.Fatalf("unexpected normalize result for export URL: root=%q exp=%q", root2, exp2)
	}
}

func TestClientRequestsAndErrorHandling(t *testing.T) {
	var seenKey, seenRawQuery, seenPath string
	statusOverride := http.StatusOK

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenKey = r.Header.Get("X-Export-API-Key")
		seenRawQuery = r.URL.RawQuery
		seenPath = r.URL.Path
		if statusOverride != http.StatusOK {
			w.WriteHeader(statusOverride)
			_, _ = w.Write([]byte(`{"detail":"mock error"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/export/summary":
			_, _ = w.Write([]byte(`{"schema_version":"1.0","dedup_closed":12,"verified_threat":3,"groundtruth":1,"total_triage_exportable":4}`))
		case "/api/v1/export/dedup":
			_, _ = w.Write([]byte(`{"schema_version":"1.0","count":1,"has_more":false,"next_since":"2026-12-28T07:00:00+00:00","next_after_id":"AGG-1","items":[{"aggregation_id":"AGG-1","tenant_id":"TENANT-DEMO","status":"CLOSED","category":"Web Attack","event_count":42}]}`))
		case "/api/v1/export/clusters/AGG-1/raw":
			_, _ = w.Write([]byte(`{"schema_version":"1.0","aggregation_id":"AGG-1","total":42,"limit":50,"offset":0,"count":1,"has_more":false,"items":[{"event_id":"e1","timestamp":"2026-12-28T06:40:12+00:00","tenant_id":"TENANT-DEMO","raw_payload":"plain full_log line"}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := NewClient(Config{BaseURL: srv.URL, APIKey: "test-export-key", TimeoutSeconds: 10})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	ctx := context.Background()
	sum, err := client.Summary(ctx)
	if err != nil || sum.DedupClosed != 12 || seenKey != "test-export-key" || seenPath != "/api/v1/export/summary" {
		t.Fatalf("Summary mismatch: sum=%+v err=%v key=%q path=%q", sum, err, seenKey, seenPath)
	}

	// Ensure '+' in since cursor is URL-encoded as '%2B'
	dedup, err := client.Dedup(ctx, "2026-12-28T06:00:00+00:00", "AGG-0", "TENANT-DEMO", "Attack", 50)
	if err != nil || dedup.Count != 1 {
		t.Fatalf("Dedup mismatch: %+v err=%v", dedup, err)
	}
	if !strings.Contains(seenRawQuery, "since=2026-12-28T06%3A00%3A00%2B00%3A00") {
		t.Fatalf("expected URL-encoded '+' (%%2B) in query, got %q", seenRawQuery)
	}

	raw, err := client.ClusterRaw(ctx, "AGG-1", 50, 0)
	if err != nil || raw.Total != 42 || len(raw.Items) != 1 {
		t.Fatalf("ClusterRaw mismatch: %+v err=%v", raw, err)
	}

	for _, code := range []int{http.StatusUnauthorized, http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		statusOverride = code
		if _, err := client.Summary(ctx); err == nil {
			t.Fatalf("expected error for HTTP %d", code)
		}
	}
}

func TestBuildOpenSearchPayloadAndPipelineParse(t *testing.T) {
	now := time.Date(2026, 12, 28, 6, 45, 0, 0, time.UTC)
	cluster := ClusterRecord{
		AggregationID:   "AGG-20261228-000142",
		TenantID:        "TENANT-DEMO",
		Domain:          "Attack",
		PrimaryCategory: "Attack",
		Category:        "Web Attack",
		Subcategory:     "Web Attack",
		ActionTTP:       "SQL Injection",
		BlockKey:        BlockWebAttack,
		RuleID:          "31104",
		RuleDescription: "Common web attack (SQL injection attempt)",
		Actor:           "198.51.100.42",
		Target:          "srv-web-alpha-01",
		EventCount:      1842,
		OCSFSeverityID:  4,
		WindowEnd:       &now,
		Payload:         json.RawMessage(`{"mitre_tactics":["Initial Access"],"mitre_technique_id":"T1190"}`),
	}

	// Case 1: Plain-text raw_payload (as produced by upstream pipeline/ingest.py)
	plainRaw := ExportRawResponse{
		AggregationID: cluster.AggregationID,
		Total:         1842,
		Count:         1,
		Items: []ExportRawItem{
			{
				EventID:    "evt-plain-1",
				Timestamp:  "2026-12-28T06:40:12+00:00",
				RawPayload: `198.51.100.42 - - [28/Dec/2026:13:40:12 +0700] "GET /api/v1/login?id=1%20UNION%20SELECT HTTP/1.1" 403 512 "-" "sqlmap/1.8"`,
			},
		},
	}
	osMap, rawAlertStr, err := BuildOpenSearchPayload(cluster, plainRaw, 0)
	if err != nil {
		t.Fatalf("BuildOpenSearchPayload plain failed: %v", err)
	}
	parsed, err := pipeline.ParseRawAlerts(rawAlertStr)
	if err != nil {
		t.Fatalf("pipeline.ParseRawAlerts failed: %v", err)
	}
	if parsed.ReportedTotalHits != 1842 {
		t.Fatalf("expected ReportedTotalHits=1842, got %d", parsed.ReportedTotalHits)
	}
	cls := pipeline.ClassifyBatch("TENANT-DEMO", parsed, 0)
	if cls.Severity != "High" {
		t.Fatalf("expected Severity=High from OCSF 4 -> rule.level 12, got %q (maxLevel=%d)", cls.Severity, cls.MaxRuleLevel)
	}
	if len(parsed.AffectedAgents) == 0 || parsed.AffectedAgents[0] != "srv-web-alpha-01" {
		t.Fatalf("expected agent srv-web-alpha-01, got %v", parsed.AffectedAgents)
	}
	// Verify non-IP target hostname was NOT stuffed into data.dstip
	hits := osMap["hits"].(map[string]any)["hits"].([]map[string]any)
	dataMap := hits[0]["_source"].(map[string]any)["data"].(map[string]any)
	if _, hasDstIP := dataMap["dstip"]; hasDstIP {
		t.Fatalf("expected non-IP target omitted from data.dstip, got %v", dataMap["dstip"])
	}

	// Case 2: JSON raw_payload preserves original rule.level
	jsonRaw := ExportRawResponse{
		AggregationID: cluster.AggregationID,
		Total:         5,
		Count:         1,
		Items: []ExportRawItem{
			{
				EventID:    "evt-json-1",
				RawPayload: `{"timestamp":"2026-12-28T06:41:00+00:00","agent":{"name":"web-02"},"rule":{"id":"31106","level":15,"description":"Critical web exploit"},"data":{"srcip":"198.51.100.99"}}`,
			},
		},
	}
	_, rawJSONStr, err := BuildOpenSearchPayload(cluster, jsonRaw, 0)
	if err != nil {
		t.Fatalf("BuildOpenSearchPayload json failed: %v", err)
	}
	parsed2, err := pipeline.ParseRawAlerts(rawJSONStr)
	if err != nil {
		t.Fatalf("pipeline.ParseRawAlerts json failed: %v", err)
	}
	cls2 := pipeline.ClassifyBatch("TENANT-DEMO", parsed2, 0)
	if cls2.Severity != "Critical" {
		t.Fatalf("expected Severity=Critical from JSON rule.level 15, got %q", cls2.Severity)
	}

	// Case 3: Empty raw items synthesizes 1 fallback hit cleanly
	_, rawEmptyStr, err := BuildOpenSearchPayload(cluster, ExportRawResponse{Total: 0}, 10)
	if err != nil {
		t.Fatalf("BuildOpenSearchPayload empty failed: %v", err)
	}
	parsed3, err := pipeline.ParseRawAlerts(rawEmptyStr)
	if err != nil || parsed3.TotalInput != 1 {
		t.Fatalf("expected 1 synthesized hit, got %+v err=%v", parsed3, err)
	}
}

func TestMergeConfigAndResolveWorkspaceTenants(t *testing.T) {
	base := Config{
		Enabled:        false,
		BaseURL:        "http://old.example.invalid",
		APIKey:         "secret-old",
		HasAPIKey:      true,
		VerifyTLS:      true,
		TimeoutSeconds: 30,
		TenantMappings: []TenantMapping{
			{SourceTenantID: "ALPHA", MecopteraTenant: "TENANT-ALPHA", Workspace: "asoc"},
			{SourceTenantID: "POC-1", MecopteraTenant: "TENANT-POC", Workspace: "poc"},
		},
	}

	falseVal := false
	merged := MergeConfig(base, ConfigOverride{
		VerifyTLS:   &falseVal,
		ClearAPIKey: true,
	})
	if merged.VerifyTLS {
		t.Fatal("expected VerifyTLS=false override")
	}
	if merged.APIKey != "" || merged.HasAPIKey {
		t.Fatal("expected ClearAPIKey=true to clear secret")
	}

	srcTenants, toMeco, scoped := ResolveWorkspaceTenants(base, "asoc")
	if !scoped || len(srcTenants) != 1 || srcTenants[0] != "ALPHA" || toMeco["alpha"] != "TENANT-ALPHA" {
		t.Fatalf("unexpected asoc scope: tenants=%v map=%v scoped=%v", srcTenants, toMeco, scoped)
	}
	_, _, socScoped := ResolveWorkspaceTenants(base, "soc")
	if socScoped {
		t.Fatal("expected soc unscoped when no mappings exist for soc")
	}
}

func TestValidateSafeUpstreamIDAndNoRedirect(t *testing.T) {
	badIDs := []string{"", ".", "..", "../summary", "a/b", `a\b`, "%2e%2e", "id with space", "agg/raw?x=1"}
	for _, bad := range badIDs {
		if _, err := ValidateSafeUpstreamID(bad); err == nil {
			t.Errorf("expected ValidateSafeUpstreamID(%q) to fail", bad)
		}
	}
	for _, good := range []string{"AGG-123_abc:1", "cluster.2026.01", "inc_9f8e"} {
		if got, err := ValidateSafeUpstreamID(good); err != nil || got != good {
			t.Errorf("expected ValidateSafeUpstreamID(%q) to succeed, got %q err=%v", good, got, err)
		}
	}

	var targetHit bool
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL+"/steal", http.StatusFound)
	}))
	defer redirSrv.Close()

	client, err := NewClient(Config{BaseURL: redirSrv.URL, APIKey: "secret-key", TimeoutSeconds: 10})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	if _, err := client.Summary(context.Background()); err == nil {
		t.Fatal("expected redirect response to return error instead of following")
	}
	if targetHit {
		t.Fatal("client followed 302 redirect and risked leaking X-Export-API-Key")
	}
}
