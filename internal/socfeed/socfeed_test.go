package socfeed

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/HETSHI-PLAY/diptera/internal/config"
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

	// Export API v2.1 domain fallback with generic subcategory
	if got := ResolveBlockKey("Identity / Access", "General", "", "Identity / Access"); got != BlockAuthCredential {
		t.Errorf("expected Identity / Access + General -> %q, got %q", BlockAuthCredential, got)
	}
}

func TestPriorityForClusterRuleLevel(t *testing.T) {
	if got := PriorityForCluster(BlockSystemOps, 15, 1); got != "P0" {
		t.Errorf("expected rule_level 15 -> P0, got %s", got)
	}
	if got := PriorityForCluster(BlockWebAttack, 12, 1); got != "P0" {
		t.Errorf("expected web_attack rule_level 12 -> P0, got %s", got)
	}
	if got := PriorityForCluster(BlockAuthCredential, 12, 1); got != "P1" {
		t.Errorf("expected auth rule_level 12 -> P1, got %s", got)
	}
	if got := PriorityForCluster(BlockSystemOps, 8, 1); got != "P2" {
		t.Errorf("expected system rule_level 8 -> P2, got %s", got)
	}
	if got := PriorityForCluster(BlockWebAttack, 4, 5); got != "P3" {
		t.Errorf("expected rule_level 4 to take priority over OCSF 5 -> P3, got %s", got)
	}
	if got := PriorityForCluster(BlockWebAttack, 0, 4); got != "P0" {
		t.Errorf("expected fallback to OCSF 4 when rule_level=0 -> P0, got %s", got)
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
		seenKey = r.Header.Get("X-API-Key")
		seenRawQuery = r.URL.RawQuery
		seenPath = r.URL.Path
		if statusOverride != http.StatusOK {
			w.WriteHeader(statusOverride)
			_, _ = w.Write([]byte(`{"detail":"mock error"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/export/dedup":
			if r.URL.Query().Get("include_total") == "true" {
				_, _ = w.Write([]byte(`{"schema_version":"2.1","dedup_closed":1234,"count":1,"has_more":true,"next_since":"2026-12-30T00:00:00+00:00","next_after_id":"AGG-1","items":[{"aggregation_id":"AGG-1","tenant_id":"TENANT-DEMO","status":"CLOSED","category":"Web Attack","rule_level":12,"event_count":42}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"schema_version":"2.1","count":1,"has_more":false,"next_since":"2026-12-30T01:00:00+00:00","next_after_id":"AGG-1","items":[{"aggregation_id":"AGG-1","tenant_id":"TENANT-DEMO","status":"CLOSED","category":"Web Attack","rule_level":12,"event_count":42}]}`))
		case "/api/v1/export/clusters/AGG-1/alerts":
			_, _ = w.Write([]byte(`{"schema_version":"2.1","aggregation_id":"AGG-1","total":42,"limit":50,"offset":0,"count":1,"has_more":false,"include_raw":true,"include_normalized":true,"items":[{"event_id":"e1","timestamp":"2026-12-30T00:40:12+00:00","tenant_id":"TENANT-DEMO","normalized":{"rule_id":"31104","rule_level":12,"event_domain":"Attack"},"raw_payload":{"timestamp":"2026-12-30T00:40:12+00:00","rule":{"id":"31104","level":12,"description":"SQLi"},"agent":{"name":"web-01"},"full_log":"GET /login?id=1"}}]}`))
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
	sum, err := client.TestConnection(ctx)
	if err != nil || sum.SchemaVersion != "2.1" || sum.DedupClosed != 1234 || seenKey != "test-export-key" || seenPath != "/api/v1/export/dedup" {
		t.Fatalf("TestConnection mismatch: sum=%+v err=%v key=%q path=%q", sum, err, seenKey, seenPath)
	}
	if !strings.Contains(seenRawQuery, "include_total=true") || !strings.Contains(seenRawQuery, "limit=1") {
		t.Fatalf("expected include_total=true&limit=1 on TestConnection, got %q", seenRawQuery)
	}

	// Ensure '+' in since cursor is URL-encoded as '%2B' and include_total is omitted on polling loops.
	dedup, err := client.Dedup(ctx, "2026-12-30T00:00:00+00:00", "AGG-0", "TENANT-DEMO", "Attack", "Web Attack", 50, false)
	if err != nil || dedup.Count != 1 {
		t.Fatalf("Dedup mismatch: %+v err=%v", dedup, err)
	}
	if !strings.Contains(seenRawQuery, "since=2026-12-30T00%3A00%3A00%2B00%3A00") {
		t.Fatalf("expected URL-encoded '+' (%%2B) in query, got %q", seenRawQuery)
	}
	if strings.Contains(seenRawQuery, "include_total") {
		t.Fatalf("did not expect include_total during incremental polling, got %q", seenRawQuery)
	}

	alerts, err := client.ClusterAlerts(ctx, "AGG-1", 50, 0, true)
	if err != nil || alerts.Total != 42 || len(alerts.Items) != 1 || !alerts.IncludeRaw {
		t.Fatalf("ClusterAlerts mismatch: %+v err=%v", alerts, err)
	}
	if seenPath != "/api/v1/export/clusters/AGG-1/alerts" || !strings.Contains(seenRawQuery, "include_raw=true") {
		t.Fatalf("unexpected ClusterAlerts request: path=%q query=%q", seenPath, seenRawQuery)
	}

	for _, code := range []int{http.StatusUnauthorized, http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		statusOverride = code
		if _, err := client.TestConnection(ctx); err == nil {
			t.Fatalf("expected error for HTTP %d", code)
		}
	}
}

func TestExtractClusterRecordRuleLevelAndActivity(t *testing.T) {
	rec, ok := ExtractClusterRecord(map[string]any{
		"aggregation_id": "AGG-V21-1",
		"tenant_id":      "TENANT-DEMO",
		"category":       "Identity / Access",
		"subcategory":    "General",
		"activity":       "auth/login/failure",
		"rule_level":     10,
		"event_count":    7,
	})
	if !ok || rec.RuleLevel != 10 || rec.ActionTTP != "auth/login/failure" || rec.BlockKey != BlockAuthCredential {
		t.Fatalf("unexpected extracted record: %+v ok=%v", rec, ok)
	}

	recFallback, ok := ExtractClusterRecord(map[string]any{
		"aggregation_id": "AGG-V21-2",
		"cluster_metrics": map[string]any{
			"max_rule_level": 13,
		},
	})
	if !ok || recFallback.RuleLevel != 13 {
		t.Fatalf("expected max_rule_level fallback 13, got %+v ok=%v", recFallback, ok)
	}
}

func TestBuildOpenSearchPayloadAndPipelineParse(t *testing.T) {
	now := time.Date(2026, 12, 30, 6, 45, 0, 0, time.UTC)
	cluster := ClusterRecord{
		AggregationID:   "AGG-20261230-000142",
		TenantID:        "TENANT-DEMO",
		Domain:          "Attack",
		PrimaryCategory: "Attack",
		Category:        "Web Attack",
		Subcategory:     "Web Attack",
		ActionTTP:       "SQL Injection",
		BlockKey:        BlockWebAttack,
		RuleID:          "31104",
		RuleLevel:       12,
		RuleDescription: "Common web attack (SQL injection attempt)",
		Actor:           "198.51.100.42",
		Target:          "srv-web-alpha-01",
		EventCount:      1842,
		OCSFSeverityID:  4,
		WindowEnd:       &now,
		Payload:         json.RawMessage(`{"mitre_tactics":["Initial Access"],"mitre_technique_id":"T1190"}`),
	}

	// Case 1: DEDUP-02 include_raw=true with full Wazuh JSON raw_payload dict
	rawDictResp := ExportAlertsResponse{
		AggregationID: cluster.AggregationID,
		Total:         1842,
		Count:         1,
		IncludeRaw:    true,
		Items: []ExportAlertItem{
			{
				EventID:   "evt-raw-1",
				Timestamp: "2026-12-30T06:40:12+00:00",
				RawPayload: map[string]any{
					"timestamp": "2026-12-30T06:40:12+00:00",
					"agent":     map[string]any{"name": "srv-web-alpha-01"},
					"rule":      map[string]any{"id": "31106", "level": 15, "description": "Critical web exploit"},
					"data":      map[string]any{"srcip": "198.51.100.99"},
					"full_log":  `198.51.100.99 - - "GET /api/v1/login?id=1%20UNION%20SELECT HTTP/1.1" 403 512`,
				},
			},
		},
	}
	_, rawDictStr, err := BuildOpenSearchPayload(cluster, rawDictResp)
	if err != nil {
		t.Fatalf("BuildOpenSearchPayload raw dict failed: %v", err)
	}
	parsed1, err := pipeline.ParseRawAlerts(rawDictStr)
	if err != nil {
		t.Fatalf("pipeline.ParseRawAlerts raw dict failed: %v", err)
	}
	if parsed1.ReportedTotalHits != 1842 {
		t.Fatalf("expected ReportedTotalHits=1842, got %d", parsed1.ReportedTotalHits)
	}
	cls1 := pipeline.ClassifyBatch("TENANT-DEMO", parsed1, 0)
	if cls1.Severity != "Critical" {
		t.Fatalf("expected Severity=Critical from raw_payload rule.level 15, got %q", cls1.Severity)
	}

	// Case 2: DEDUP-02 include_raw=false using normalized + svo_data ECS fields
	normResp := ExportAlertsResponse{
		AggregationID:     cluster.AggregationID,
		Total:             1842,
		Count:             1,
		IncludeRaw:        false,
		IncludeNormalized: true,
		Items: []ExportAlertItem{
			{
				EventID:   "evt-norm-1",
				Timestamp: "2026-12-30T06:41:00+00:00",
				Normalized: map[string]any{
					"rule_id":               "31104",
					"rule_level":            12,
					"rule_description":      "SQLi attempt via ECS",
					"classification_groups": []any{"web", "attack"},
					"mitre_attack_ids":      []any{"T1190"},
					"mitre_tactics":         []any{"Initial Access"},
					"svo_data": map[string]any{
						"message": "GET /admin?id=1' OR 1=1--",
						"source":  map[string]any{"ip": "198.51.100.42"},
						"agent":   map[string]any{"name": "srv-web-ecs-02"},
						"url":     map[string]any{"path": "/admin"},
					},
				},
			},
		},
	}
	osMap, normStr, err := BuildOpenSearchPayload(cluster, normResp)
	if err != nil {
		t.Fatalf("BuildOpenSearchPayload normalized failed: %v", err)
	}
	parsed2, err := pipeline.ParseRawAlerts(normStr)
	if err != nil {
		t.Fatalf("pipeline.ParseRawAlerts normalized failed: %v", err)
	}
	cls2 := pipeline.ClassifyBatch("TENANT-DEMO", parsed2, 0)
	if cls2.Severity != "High" {
		t.Fatalf("expected Severity=High from normalized rule_level 12, got %q", cls2.Severity)
	}
	if len(parsed2.AffectedAgents) == 0 || parsed2.AffectedAgents[0] != "srv-web-ecs-02" {
		t.Fatalf("expected agent srv-web-ecs-02, got %v", parsed2.AffectedAgents)
	}
	// Verify non-IP target hostname was NOT stuffed into data.dstip
	hits := osMap["hits"].(map[string]any)["hits"].([]map[string]any)
	dataMap := hits[0]["_source"].(map[string]any)["data"].(map[string]any)
	if _, hasDstIP := dataMap["dstip"]; hasDstIP {
		t.Fatalf("expected non-IP target omitted from data.dstip, got %v", dataMap["dstip"])
	}

	// Case 3: Empty items synthesizes 1 fallback hit using cluster.RuleLevel
	_, rawEmptyStr, err := BuildOpenSearchPayload(cluster, ExportAlertsResponse{Total: 0})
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
		Enabled:              false,
		BaseURL:              "http://old.example.invalid",
		APIKey:               "secret-old",
		HasAPIKey:            true,
		VerifyTLS:            true,
		TimeoutSeconds:       30,
		InitialLookbackHours: 24,
		TenantMappings: []TenantMapping{
			{SourceTenantID: "ALPHA", MecopteraTenant: "TENANT-ALPHA", Workspace: "asoc"},
			{SourceTenantID: "POC-1", MecopteraTenant: "TENANT-POC", Workspace: "poc"},
		},
	}

	falseVal := false
	lookback := 48
	merged := MergeConfig(base, ConfigOverride{
		VerifyTLS:            &falseVal,
		InitialLookbackHours: &lookback,
		ClearAPIKey:          true,
	})
	if merged.VerifyTLS {
		t.Fatal("expected VerifyTLS=false override")
	}
	if merged.InitialLookbackHours != 48 {
		t.Fatalf("expected InitialLookbackHours=48, got %d", merged.InitialLookbackHours)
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
	if _, err := client.TestConnection(context.Background()); err == nil {
		t.Fatal("expected redirect response to return error instead of following")
	}
	if targetHit {
		t.Fatal("client followed 302 redirect and risked leaking X-API-Key")
	}
}

func TestSyncerStopCancelsInFlightPass(t *testing.T) {
	reqStarted := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case reqStarted <- struct{}{}:
		default:
		}
		<-r.Context().Done()
	}))
	defer srv.Close()

	envCfg := config.Config{
		SocFeedEnabled:        true,
		SocFeedBaseURL:        srv.URL,
		SocFeedAPIKey:         "test-key",
		SocFeedVerifyTLS:      true,
		SocFeedTimeoutSeconds: 10,
	}
	syncer := NewSyncer(nil, nil, envCfg, nil, nil)

	type syncRes struct {
		st  SyncStatus
		err error
	}
	done := make(chan syncRes, 1)
	go func() {
		st, err := syncer.SyncNow(context.Background())
		done <- syncRes{st: st, err: err}
	}()

	select {
	case <-reqStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("sync request never reached mock server")
	}

	stoppedStatus := syncer.StopSync()
	if !stoppedStatus.Stopped || stoppedStatus.HasMore || stoppedStatus.LastError != "" {
		t.Fatalf("unexpected stopped status: %+v", stoppedStatus)
	}

	select {
	case res := <-done:
		if res.err != nil {
			t.Fatalf("expected clean nil error on user stop, got %v", res.err)
		}
		if !res.st.Stopped || res.st.HasMore || res.st.LastError != "" {
			t.Fatalf("expected final status Stopped=true HasMore=false LastError='', got %+v", res.st)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SyncNow did not abort promptly after StopSync()")
	}
}

func TestBuildClusterWhereQualifyAndOrderBy(t *testing.T) {
	minLv := 7
	maxLv := 14
	minEvt := int64(50)
	where, args, _ := buildClusterWhere(Config{}, ClusterFilter{
		Workspace: "asoc",
		MinLevel:  &minLv,
		MaxLevel:  &maxLv,
		RuleID:    "311",
		RuleDesc:  "sql",
		Actor:     "198.51.100",
		Target:    "web-01",
		Activity:  "Attack",
		MinEvents: &minEvt,
	})
	if len(args) != 8 {
		t.Fatalf("expected 8 bound args, got %d (%v)", len(args), args)
	}
	qWhere := qualifyClusterWhere(where)
	for _, want := range []string{"c.rule_level", "c.rule_id", "c.rule_description", "c.actor", "c.target", "c.action_ttp", "c.category", "c.subcategory", "c.domain", "c.event_count"} {
		if !strings.Contains(qWhere, want) {
			t.Errorf("expected qualified column %q in %q", want, qWhere)
		}
	}
	if strings.Contains(qWhere, "c.c.") {
		t.Errorf("unexpected double alias c.c. in %q", qWhere)
	}
	if got := clusterOrderBySQL("level", "desc"); !strings.HasPrefix(got, "COALESCE(c.rule_level, 0) DESC") {
		t.Errorf("unexpected level order SQL: %q", got)
	}
	if got := clusterOrderBySQL("events", "asc"); !strings.HasPrefix(got, "c.event_count ASC") {
		t.Errorf("unexpected events order SQL: %q", got)
	}
	if got := clusterOrderBySQL("DROP TABLE x; --", "sideways"); !strings.HasPrefix(got, "COALESCE(c.window_end, c.synced_at) DESC") {
		t.Errorf("expected safe default order SQL for invalid input, got %q", got)
	}
}

func TestPriorityCaseSQLMatchesGoLogic(t *testing.T) {
	unqualified := PriorityCaseSQL("")
	qualified := PriorityCaseSQL("c")
	if strings.Contains(unqualified, "c.rule_level") {
		t.Fatalf("expected unqualified expression, got %q", unqualified)
	}
	if !strings.Contains(qualified, "c.rule_level") || !strings.Contains(qualified, "c.block_key") || !strings.Contains(qualified, "c.ocsf_severity_id") {
		t.Fatalf("expected qualified columns in %q", qualified)
	}

	evalPrioritySQL := func(blockKey string, ruleLevel, ocsfSev int) string {
		// Mirror exact branch order from PriorityCaseSQL to guard against drift.
		inMalwareWeb := blockKey == BlockMalwareC2 || blockKey == BlockWebAttack
		inReconVuln := blockKey == BlockReconDiscovery || blockKey == BlockCVEVuln
		switch {
		case ruleLevel >= 15:
			return "P0"
		case ruleLevel >= 12:
			if inMalwareWeb {
				return "P0"
			}
			return "P1"
		case ruleLevel >= 7:
			if blockKey == BlockMalwareC2 {
				return "P1"
			}
			return "P2"
		case ruleLevel > 0:
			return "P3"
		case ocsfSev >= 5:
			return "P0"
		case ocsfSev == 4:
			if inMalwareWeb {
				return "P0"
			}
			return "P1"
		case ocsfSev == 3:
			if blockKey == BlockMalwareC2 {
				return "P1"
			}
			return "P2"
		case ocsfSev > 0:
			return "P3"
		case inMalwareWeb:
			return "P0"
		case blockKey == BlockAuthCredential:
			return "P1"
		case inReconVuln:
			return "P2"
		default:
			return "P3"
		}
	}

	blocks := OrderedBlocks()
	for _, b := range blocks {
		for rl := 0; rl <= 16; rl++ {
			for ocsf := 0; ocsf <= 6; ocsf++ {
				want := PriorityForCluster(b.Key, rl, ocsf)
				got := evalPrioritySQL(b.Key, rl, ocsf)
				if got != want {
					t.Fatalf("mismatch for block=%s ruleLevel=%d ocsf=%d: sql=%s go=%s", b.Key, rl, ocsf, got, want)
				}
			}
		}
	}

	// Verify appendPriorityWhere handles empty/all/valid priority cleanly.
	w1, a1 := appendPriorityWhere("", nil, "all", "c")
	if w1 != "" || len(a1) != 0 {
		t.Fatalf("expected no-op for priority=all, got where=%q args=%v", w1, a1)
	}
	w2, a2 := appendPriorityWhere("WHERE c.is_suppressed = FALSE", []any{}, "p0", "c")
	if !strings.HasPrefix(w2, "WHERE c.is_suppressed = FALSE AND (") || len(a2) != 1 || a2[0] != "P0" {
		t.Fatalf("unexpected priority WHERE: %q args=%v", w2, a2)
	}
}
