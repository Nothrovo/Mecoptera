package socfeed

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestNeedsLiveHistoricalQuery(t *testing.T) {
	now := time.Now().UTC()
	recent := now.Add(-12 * time.Hour)
	old := now.Add(-72 * time.Hour)

	if NeedsLiveHistoricalQuery("24h", nil, nil) {
		t.Error("expected 24h range to use DB cache")
	}
	if NeedsLiveHistoricalQuery("", &recent, &now) {
		t.Error("expected 12h custom range to use DB cache")
	}
	if !NeedsLiveHistoricalQuery("7d", nil, nil) {
		t.Error("expected 7d range to trigger live upstream API query")
	}
	if !NeedsLiveHistoricalQuery("", &old, &now) {
		t.Error("expected 72h custom range to trigger live upstream API query")
	}
}

func TestLiveHistoricalOverviewAndExcludes(t *testing.T) {
	oldTS := time.Now().UTC().Add(-72 * time.Hour).Format(time.RFC3339)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/export/dedup" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"schema_version":"2.1",
			"count":2,
			"has_more":false,
			"next_since":"` + oldTS + `",
			"next_after_id":"agg-2",
			"items":[
				{"aggregation_id":"agg-1","tenant_id":"sgu","status":"CLOSED","category":"Web Attack","rule_id":"31101","rule_level":5,"rule_description":"Web server 400 error code.","actor":"198.51.100.1","target":"web-01","event_count":10,"window_end":"` + oldTS + `"},
				{"aggregation_id":"agg-2","tenant_id":"sgu","status":"CLOSED","category":"Web Attack","rule_id":"31104","rule_level":12,"rule_description":"SQL injection attempt.","actor":"198.51.100.2","target":"web-01","event_count":50,"window_end":"` + oldTS + `"}
			]
		}`))
	}))
	defer srv.Close()

	client, err := NewClient(Config{BaseURL: srv.URL, APIKey: "k", TimeoutSeconds: 10})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	cache := NewHistoricalCache()
	from := time.Now().UTC().Add(-96 * time.Hour)
	to := time.Now().UTC()
	rules := []ExcludeRule{
		{ID: "r1", Workspace: "asoc", TenantID: "sgu", Name: "Ignore 400", DQL: "rule.id: 31101", Enabled: true},
	}

	ov, err := QueryOverviewLive(context.Background(), client, cache, Config{}, OverviewFilter{
		Workspace: "asoc",
		From:      &from,
		To:        &to,
		Status:    "active_no_fp",
	}, rules, SyncStatus{})
	if err != nil {
		t.Fatalf("QueryOverviewLive: %v", err)
	}
	if ov.DataSource != "live_api" || ov.TotalClusters != 1 || ov.ExcludedCount != 1 || ov.TotalRawAlerts != 50 {
		t.Fatalf("unexpected live overview: %+v", ov)
	}

	cl, err := QueryClustersLive(context.Background(), nil, client, cache, Config{}, ClusterFilter{
		Workspace:       "asoc",
		From:            &from,
		To:              &to,
		Status:          "active_no_fp",
		IncludeExcluded: true,
		Limit:           10,
	}, rules)
	if err != nil {
		t.Fatalf("QueryClustersLive: %v", err)
	}
	if cl.Total != 2 || cl.ExcludedCount != 1 || cl.DataSource != "live_api" {
		t.Fatalf("unexpected live clusters: %+v", cl)
	}
	if cache.LookupCluster("agg-2") == nil {
		t.Fatal("expected agg-2 to be present in historical RAM cache for inspector/promote fallback")
	}
}
