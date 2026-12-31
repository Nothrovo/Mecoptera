package enrich

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestEnrichIPsViaPlecopteraChunkingHeadersAndScoring(t *testing.T) {
	var postCount int32
	var seenLookupModes []string
	var seenAPIKey, seenEmail string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/enrichment/query" {
			t.Errorf("unexpected path: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		atomic.AddInt32(&postCount, 1)
		seenAPIKey = r.Header.Get("X-API-Key")
		seenEmail = r.Header.Get("X-Analyst-Email")

		var body struct {
			QueryScope string   `json:"query_scope"`
			LookupMode string   `json:"lookup_mode"`
			Indicators []string `json:"indicators"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		seenLookupModes = append(seenLookupModes, body.LookupMode)
		if body.QueryScope != "cross_source" {
			t.Errorf("expected cross_source, got %s", body.QueryScope)
		}
		if len(body.Indicators) > plecopteraBatchChunkSize {
			t.Errorf("chunk exceeded max %d: got %d", plecopteraBatchChunkSize, len(body.Indicators))
		}

		results := make([]map[string]any, 0, len(body.Indicators))
		for _, ip := range body.Indicators {
			switch ip {
			case "185.220.101.1": // AbuseIPDB score parity + Tor + Shodan ports
				results = append(results, map[string]any{
					"input_value":           ip,
					"normalized_value":      ip,
					"overall_verdict":       "malicious",
					"aggregated_confidence": 0.92,
					"is_allowlisted":        false,
					"cache_hit":             true,
					"sources_used":          []string{"abuseipdb", "shodan_internetdb"},
					"details": map[string]any{
						"country_code": "DE",
						"asn":          205100,
						"as_name":      "F3 Netze e.V.",
						"is_tor":       true,
						"ports":        []int{443, 80},
						"tags":         []string{"tor", "scanner"},
					},
					"enrichment_feeds": map[string]any{
						"abuseipdb": map[string]any{
							"status":       "matched",
							"verdict_hint": "malicious",
							"summary":      "confidence=95%",
							"fields":       map[string]any{"abuse_confidence_score": 95, "country_code": "DE", "isp": "F3 Netze"},
						},
						"shodan_internetdb": map[string]any{
							"status":  "matched",
							"summary": "ports=80,443",
							"fields":  map[string]any{"ports": []int{443, 80}},
						},
					},
				})
			case "104.16.132.229": // CDN edge excluded from maxScore
				results = append(results, map[string]any{
					"input_value":      ip,
					"normalized_value": ip,
					"overall_verdict":  "suspicious",
					"details":          map[string]any{"country_code": "US", "isp": "Cloudflare, Inc.", "asn": 13335},
					"enrichment_feeds": map[string]any{
						"abuseipdb": map[string]any{"status": "matched", "fields": map[string]any{"abuse_confidence_score": 99}},
					},
				})
			case "198.51.100.5": // Allowlisted -> score must be 0
				results = append(results, map[string]any{
					"input_value":      ip,
					"normalized_value": ip,
					"overall_verdict":  "malicious",
					"is_allowlisted":   true,
					"details":          map[string]any{"country_code": "ID"},
					"enrichment_feeds": map[string]any{
						"abuseipdb": map[string]any{"status": "matched", "fields": map[string]any{"abuse_confidence_score": 100}},
					},
				})
			case "203.0.113.10": // VirusTotal fallback ratio
				results = append(results, map[string]any{
					"input_value":      ip,
					"normalized_value": ip,
					"overall_verdict":  "malicious",
					"details":          map[string]any{"country_code": "RU"},
					"enrichment_feeds": map[string]any{
						"virustotal": map[string]any{"status": "matched", "fields": map[string]any{"detections_malicious": 3, "detections_total": 90}},
					},
				})
			default: // unknown/benign -> score must remain 0
				results = append(results, map[string]any{
					"input_value":      ip,
					"normalized_value": ip,
					"overall_verdict":  "unknown",
					"details":          map[string]any{"country_code": "US"},
				})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "completed", "results": results})
	}))
	defer srv.Close()

	e := NewEnricher("", false)
	e.SetPlecopteraConfigResolver(func(context.Context) PlecopteraConfig {
		return PlecopteraConfig{
			APIURL:     srv.URL + "/api/v1/", // verify no double /api/v1
			APIKey:     "plec_analyst_test123",
			LookupMode: "auto",
		}
	})

	ips := []string{
		"192.168.1.10", // private
		"185.220.101.1",
		"104.16.132.229",
		"198.51.100.5",
		"203.0.113.10",
		"8.8.4.4", "1.1.1.2", "9.9.9.9", "4.2.2.1", "4.2.2.2", "208.67.222.222", "208.67.220.220", // 11 public -> 2 chunks
	}

	out, maxScore := e.EnrichIPs(context.Background(), ips)
	if atomic.LoadInt32(&postCount) != 2 {
		t.Fatalf("expected 2 chunked POST calls, got %d", postCount)
	}
	if seenAPIKey != "plec_analyst_test123" || seenEmail != "" {
		t.Fatalf("unexpected headers key=%q email=%q", seenAPIKey, seenEmail)
	}
	if maxScore != 95 {
		t.Fatalf("expected maxScore=95 (excluding CDN 99 and allowlisted 100), got %d", maxScore)
	}
	if !out["185.220.101.1"].IsTor || len(out["185.220.101.1"].OpenPorts) != 2 || len(out["185.220.101.1"].ProviderFeeds) != 2 {
		t.Fatalf("unexpected rich metadata: %+v", out["185.220.101.1"])
	}
	if out["104.16.132.229"].ReputationSource != "cdn_edge" {
		t.Fatalf("expected cdn_edge, got %s", out["104.16.132.229"].ReputationSource)
	}
	if out["198.51.100.5"].Score != 0 || out["198.51.100.5"].ReputationSource != "allowlisted" {
		t.Fatalf("expected allowlisted score=0, got %+v", out["198.51.100.5"])
	}
	if out["203.0.113.10"].Score != 45 {
		t.Fatalf("expected VT fallback score 45, got %d", out["203.0.113.10"].Score)
	}
	if out["8.8.4.4"].Score != 0 {
		t.Fatalf("expected unknown IP score=0, got %d", out["8.8.4.4"].Score)
	}

	// Verify dry-run uses cache_only and force refresh overrides to force_refresh
	seenLookupModes = nil
	_, _ = e.EnrichIPs(WithDryRun(context.Background(), true), []string{"8.8.4.4"})
	if len(seenLookupModes) != 1 || seenLookupModes[0] != "cache_only" {
		t.Fatalf("expected dry-run cache_only, got %v", seenLookupModes)
	}
	seenLookupModes = nil
	_, _ = e.EnrichIPs(WithForceRefresh(context.Background(), true), []string{"8.8.4.4"})
	if len(seenLookupModes) != 1 || seenLookupModes[0] != "force_refresh" {
		t.Fatalf("expected force_refresh, got %v", seenLookupModes)
	}
}

func TestPlecopteraViewer403FallbackAndAsync202(t *testing.T) {
	// Viewer 403 -> GET shortcut
	viewerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/enrichment/query":
			if r.Header.Get("X-Analyst-Email") != "viewer@cti.local" {
				t.Errorf("expected X-Analyst-Email header for global key")
			}
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"detail":"peran ini tidak memiliki izin tulis"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/enrichment/ip/8.8.8.8":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"results": []map[string]any{{
					"normalized_value": "8.8.8.8",
					"overall_verdict":  "benign",
					"details":          map[string]any{"country_code": "US", "asn": 15169, "as_name": "Google"},
				}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer viewerSrv.Close()

	e := NewEnricher("", false)
	e.SetPlecopteraConfigResolver(func(context.Context) PlecopteraConfig {
		return PlecopteraConfig{APIURL: viewerSrv.URL, APIKey: "cti_live_global", AnalystEmail: "viewer@cti.local"}
	})
	res, maxScore := e.EnrichIPs(context.Background(), []string{"8.8.8.8"})
	if maxScore != 0 || res["8.8.8.8"].Country != "US" || res["8.8.8.8"].Verdict != "benign" {
		t.Fatalf("viewer shortcut fallback failed: %+v max=%d", res, maxScore)
	}

	// Async 202 -> poll GET /api/v1/queries/{id}
	var polled int32
	asyncSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/enrichment/query":
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"query_id":"q-123","status":"queued"}`))
		case "/api/v1/queries/q-123":
			n := atomic.AddInt32(&polled, 1)
			if n < 2 {
				_, _ = w.Write([]byte(`{"query_id":"q-123","query_status":"running","results":[]}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"query_id":     "q-123",
				"query_status": "completed",
				"results": []map[string]any{{
					"payload": map[string]any{
						"normalized_value": "45.33.32.156",
						"overall_verdict":  "suspicious",
						"details":          map[string]any{"country_code": "US"},
					},
				}},
			})
		}
	}))
	defer asyncSrv.Close()

	e.SetPlecopteraConfigResolver(func(context.Context) PlecopteraConfig {
		return PlecopteraConfig{APIURL: asyncSrv.URL, APIKey: "plec_analyst_x"}
	})
	res2, max2 := e.EnrichIPs(context.Background(), []string{"45.33.32.156"})
	if max2 < 30 || res2["45.33.32.156"].Verdict != "suspicious" {
		t.Fatalf("async 202 polling failed: %+v max=%d", res2, max2)
	}
}

func TestPlecopteraHashesCVEsAndLegacyFallback(t *testing.T) {
	plecSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Indicators []string `json:"indicators"`
			CVEIDs     []string `json:"cve_ids"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if len(body.CVEIDs) > 0 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": "completed",
				"knowledge": map[string]any{
					"cves": []map[string]any{{
						"cve_id": "CVE-2021-44228",
						"nvd": map[string]any{
							"cvss_base_severity": "CRITICAL",
							"cvss_base_score":    10.0,
							"description":        "Log4Shell RCE",
						},
						"kev":  map[string]any{"due_status": "overdue"},
						"epss": map[string]any{"score": 0.999},
						"cwe":  []map[string]any{{"cwe_id": "CWE-502"}},
					}},
				},
			})
			return
		}
		results := make([]map[string]any, 0, len(body.Indicators))
		for _, h := range body.Indicators {
			if strings.HasPrefix(h, "d41d") {
				results = append(results, map[string]any{
					"normalized_value":   h,
					"overall_verdict":    "benign",
					"is_known_good_nsrl": true,
				})
			} else {
				results = append(results, map[string]any{
					"normalized_value": h,
					"overall_verdict":  "malicious",
					"details":          map[string]any{"malware_family": "Emotet"},
					"enrichment_feeds": map[string]any{
						"virustotal": map[string]any{
							"status": "matched",
							"fields": map[string]any{"detections_malicious": 45, "detections_total": 70, "file_names": []string{"dropper.exe"}},
						},
					},
				})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "completed", "results": results})
	}))
	defer plecSrv.Close()

	var legacySyncCalled int32
	legacySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			atomic.AddInt32(&legacySyncCalled, 1)
			w.WriteHeader(http.StatusOK)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"cached": map[string]any{
				"198.51.100.9": map[string]any{"ip": "198.51.100.9", "abuse_score": 77, "country_code": "NL", "reputation_source": "abuseipdb"},
			},
		})
	}))
	defer legacySrv.Close()

	e := NewEnricher(legacySrv.URL, false)
	e.SetPlecopteraConfigResolver(func(context.Context) PlecopteraConfig {
		return PlecopteraConfig{APIURL: plecSrv.URL, APIKey: "plec_admin_abc"}
	})

	hashes := e.EnrichHashes(context.Background(), []string{
		"d41d8cd98f00b204e9800998ecf8427e",
		"44d88612fea8a8f36de82e1278abb02f",
	})
	if !hashes["d41d8cd98f00b204e9800998ecf8427e"].IsKnownGoodNSRL || hashes["d41d8cd98f00b204e9800998ecf8427e"].Verdict != "benign" {
		t.Fatalf("expected NSRL benign hash: %+v", hashes["d41d8cd98f00b204e9800998ecf8427e"])
	}
	if hashes["44d88612fea8a8f36de82e1278abb02f"].Malicious != 45 || hashes["44d88612fea8a8f36de82e1278abb02f"].MalwareFamily != "Emotet" {
		t.Fatalf("unexpected malicious hash: %+v", hashes["44d88612fea8a8f36de82e1278abb02f"])
	}

	cves := e.EnrichCVEs(context.Background(), []string{"CVE-2021-44228"})
	ci := cves["CVE-2021-44228"]
	if !ci.InKEV || ci.Score != 10.0 || ci.EPSSScore < 0.99 || len(ci.CWEs) != 1 || ci.Source != "plecoptera" {
		t.Fatalf("unexpected CVE enrichment: %+v", ci)
	}

	// SyncIPTelemetry MUST be skipped when Plecoptera is configured
	if err := e.SyncIPTelemetry(context.Background(), IPTelemetryPayload{IP: "185.220.101.44"}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if atomic.LoadInt32(&legacySyncCalled) != 0 {
		t.Fatalf("expected SyncIPTelemetry to be skipped when Plecoptera is active")
	}

	// Fallback to legacy sidecar when Plecoptera returns 500
	downSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer downSrv.Close()
	e.SetPlecopteraConfigResolver(func(context.Context) PlecopteraConfig {
		return PlecopteraConfig{APIURL: downSrv.URL, APIKey: "plec_admin_abc"}
	})
	fbRes, fbMax := e.EnrichIPs(context.Background(), []string{"198.51.100.9"})
	if fbMax != 77 || fbRes["198.51.100.9"].Country != "NL" {
		t.Fatalf("expected legacy fallback when Plecoptera is down, got %+v max=%d", fbRes, fbMax)
	}
}

func TestProbePlecoptera(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/health":
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case "/api/v1/me/profile":
			if r.Header.Get("X-API-Key") != "good-key" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"detail":"API key tidak valid"}`))
				return
			}
			_, _ = w.Write([]byte(`{"email":"soc@lab.local","role":"analyst"}`))
		case "/api/v1/providers/health":
			_, _ = w.Write([]byte(`{"total":21,"active":19,"blocked":2}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	e := NewEnricher("", false)
	okRes := e.ProbePlecoptera(context.Background(), srv.URL, "good-key", "")
	if !okRes.OK || okRes.AnalystRole != "analyst" || okRes.ActiveProviders != 19 || okRes.TotalProviders != 21 {
		t.Fatalf("unexpected probe ok result: %+v", okRes)
	}
	badRes := e.ProbePlecoptera(context.Background(), srv.URL, "bad-key", "")
	if badRes.OK || !strings.Contains(badRes.Error, "401") {
		t.Fatalf("expected 401 probe error, got %+v", badRes)
	}
	noKeyRes := e.ProbePlecoptera(context.Background(), srv.URL, "", "")
	if noKeyRes.OK || !strings.Contains(noKeyRes.Error, "plecoptera_api_key") {
		t.Fatalf("expected missing key error, got %+v", noKeyRes)
	}
}

func TestIsCDNIdentityExcludesLinodeAndConnectedCloud(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"Akamai Connected Cloud", false},
		{"Linode AS63949", false},
		{"Cloudflare, Inc.", true},
		{"Akamai Technologies", true},
		{"Fastly Inc.", true},
	}
	for _, tc := range cases {
		if got := isCDNIdentity(tc.in); got != tc.want {
			t.Errorf("isCDNIdentity(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "completed",
			"results": []map[string]any{{
				"input_value":      "96.126.101.250",
				"normalized_value": "96.126.101.250",
				"overall_verdict":  "malicious",
				"details":          map[string]any{"country_code": "US", "isp": "Akamai Connected Cloud", "asn": 63949},
				"enrichment_feeds": map[string]any{
					"abuseipdb": map[string]any{"status": "matched", "fields": map[string]any{"abuse_confidence_score": 100}},
				},
			}},
		})
	}))
	defer srv.Close()

	e := NewEnricher("", false)
	e.SetPlecopteraConfigResolver(func(context.Context) PlecopteraConfig {
		return PlecopteraConfig{APIURL: srv.URL, APIKey: "plec_analyst_test"}
	})
	res, maxScore := e.EnrichIPs(context.Background(), []string{"96.126.101.250"})
	if maxScore != 100 || res["96.126.101.250"].ReputationSource != "plecoptera" {
		t.Fatalf("expected Linode/Akamai Connected Cloud score=100 plecoptera (not cdn_edge), got max=%d item=%+v", maxScore, res["96.126.101.250"])
	}
}
