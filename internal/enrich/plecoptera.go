package enrich

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Default curated Plecoptera sources (hemat kuota & cepat).
var (
	DefaultPlecopteraIPSources   = []string{"abuseipdb", "ipapi_is", "shodan_internetdb", "virustotal"}
	DefaultPlecopteraHashSources = []string{"circl_hashlookup", "malwarebazaar", "threatfox", "virustotal"}
	DefaultPlecopteraCVESources  = []string{"nvd_cve", "cisa_kev", "first_epss", "mitre_cwe"}
)

const plecopteraBatchChunkSize = 10

type forceRefreshCtxKey struct{}

// WithForceRefresh marks a context to bypass Plecoptera cache (lookup_mode="force_refresh").
func WithForceRefresh(ctx context.Context, force bool) context.Context {
	return context.WithValue(ctx, forceRefreshCtxKey{}, force)
}

// IsForceRefresh reports whether the context explicitly requests force-refresh enrichment.
func IsForceRefresh(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(forceRefreshCtxKey{}).(bool)
	return v
}

// PlecopteraConfig holds effective runtime settings for querying Plecoptera CTI API (:8000/api/v1).
type PlecopteraConfig struct {
	APIURL       string
	APIKey       string
	AnalystEmail string
	LookupMode   string   // auto | cache_only | force_refresh
	IPSources    []string // default: DefaultPlecopteraIPSources
	HashSources  []string // default: DefaultPlecopteraHashSources
	CVESources   []string // default: DefaultPlecopteraCVESources
}

// IsConfigured reports whether both Plecoptera API URL and API Key are set.
func (c PlecopteraConfig) IsConfigured() bool {
	return strings.TrimSpace(c.APIURL) != "" && strings.TrimSpace(c.APIKey) != ""
}

// apiBase returns the normalized base URL ending with "/api/v1" (never duplicated).
func (c PlecopteraConfig) apiBase() string {
	return normalizePlecopteraAPIBase(c.APIURL)
}

func normalizePlecopteraAPIBase(raw string) string {
	u := strings.TrimRight(strings.TrimSpace(raw), "/")
	if u == "" {
		return ""
	}
	if strings.HasSuffix(strings.ToLower(u), "/api/v1") {
		return u
	}
	return u + "/api/v1"
}

func (c PlecopteraConfig) effectiveLookupMode(ctx context.Context, dry bool) string {
	if IsForceRefresh(ctx) {
		return "force_refresh"
	}
	if dry {
		return "cache_only"
	}
	switch strings.ToLower(strings.TrimSpace(c.LookupMode)) {
	case "cache_only", "force_refresh", "auto":
		return strings.ToLower(strings.TrimSpace(c.LookupMode))
	default:
		return "auto"
	}
}

func (c PlecopteraConfig) ipSources() []string {
	if len(c.IPSources) > 0 {
		return c.IPSources
	}
	return DefaultPlecopteraIPSources
}

func (c PlecopteraConfig) hashSources() []string {
	if len(c.HashSources) > 0 {
		return c.HashSources
	}
	return DefaultPlecopteraHashSources
}

func (c PlecopteraConfig) cveSources() []string {
	if len(c.CVESources) > 0 {
		return c.CVESources
	}
	return DefaultPlecopteraCVESources
}

// ParseCSVList splits a comma-separated source list and falls back when empty.
func ParseCSVList(raw string, fallback []string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, p := range parts {
		v := strings.TrimSpace(strings.ToLower(p))
		if v == "" {
			continue
		}
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	if len(out) == 0 {
		res := make([]string, len(fallback))
		copy(res, fallback)
		return res
	}
	return out
}

// ProviderFeedSummary summarizes one external feed entry returned by Plecoptera.
type ProviderFeedSummary struct {
	Status      string         `json:"status"`
	VerdictHint string         `json:"verdictHint,omitempty"`
	Summary     string         `json:"summary,omitempty"`
	Fields      map[string]any `json:"fields,omitempty"`
}

// PlecopteraProbeResult reports live connectivity and auth verification against Plecoptera.
type PlecopteraProbeResult struct {
	OK              bool   `json:"ok"`
	LatencyMs       int64  `json:"latencyMs"`
	ServiceStatus   string `json:"serviceStatus,omitempty"`
	AnalystEmail    string `json:"analystEmail,omitempty"`
	AnalystRole     string `json:"analystRole,omitempty"`
	ActiveProviders int    `json:"activeProviders,omitempty"`
	TotalProviders  int    `json:"totalProviders,omitempty"`
	Error           string `json:"error,omitempty"`
}

func setPlecopteraHeaders(req *http.Request, apiKey, analystEmail string) {
	if k := strings.TrimSpace(apiKey); k != "" {
		req.Header.Set("X-API-Key", k)
	}
	if em := strings.TrimSpace(analystEmail); em != "" {
		req.Header.Set("X-Analyst-Email", em)
	}
}

func (e *Enricher) plecHTTPClient() *http.Client {
	if e != nil && e.plecopteraClient != nil {
		return e.plecopteraClient
	}
	return &http.Client{Timeout: 25 * time.Second}
}

func (e *Enricher) queryPlecopteraBatch(ctx context.Context, cfg PlecopteraConfig, indicators, cveIDs, sources []string, lookupMode string) ([]map[string]any, []map[string]any, bool) {
	base := cfg.apiBase()
	if base == "" || !cfg.IsConfigured() {
		return nil, nil, false
	}

	reqBody := map[string]any{
		"query_scope":    "cross_source",
		"sources":        sources,
		"lookup_mode":    lookupMode,
		"execution_mode": "sync",
		"include_raw":    false,
		"correlate":      false,
	}
	if len(indicators) > 0 {
		reqBody["indicators"] = indicators
	}
	if len(cveIDs) > 0 {
		reqBody["cve_ids"] = cveIDs
	}

	b, err := json.Marshal(reqBody)
	if err != nil {
		return nil, nil, false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/enrichment/query", bytes.NewReader(b))
	if err != nil {
		return nil, nil, false
	}
	req.Header.Set("Content-Type", "application/json")
	setPlecopteraHeaders(req, cfg.APIKey, cfg.AnalystEmail)

	resp, err := e.plecHTTPClient().Do(req)
	if err != nil {
		return nil, nil, false
	}
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	resp.Body.Close()
	if readErr != nil {
		return nil, nil, false
	}

	if resp.StatusCode == http.StatusForbidden {
		// Viewer role cannot POST /enrichment/query -> fallback to single-indicator GET shortcuts.
		return e.queryPlecopteraShortcuts(ctx, cfg, indicators, cveIDs, lookupMode)
	}
	if resp.StatusCode == http.StatusAccepted {
		var queued struct {
			QueryID string `json:"query_id"`
		}
		if json.Unmarshal(raw, &queued) != nil || strings.TrimSpace(queued.QueryID) == "" {
			return nil, nil, false
		}
		return e.pollPlecopteraQuery(ctx, cfg, queued.QueryID)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, nil, false
	}

	items, cves := extractPlecopteraPayload(raw)
	return items, cves, true
}

func (e *Enricher) pollPlecopteraQuery(ctx context.Context, cfg PlecopteraConfig, queryID string) ([]map[string]any, []map[string]any, bool) {
	base := cfg.apiBase()
	deadline := time.Now().Add(25 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}

	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	for {
		if time.Now().After(deadline) {
			return nil, nil, false
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/queries/"+url.PathEscape(queryID), nil)
		if err != nil {
			return nil, nil, false
		}
		setPlecopteraHeaders(req, cfg.APIKey, cfg.AnalystEmail)
		resp, err := e.plecHTTPClient().Do(req)
		if err != nil {
			return nil, nil, false
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
		resp.Body.Close()
		if readErr != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, nil, false
		}

		var statusEnv struct {
			Status      string `json:"status"`
			QueryStatus string `json:"query_status"`
		}
		_ = json.Unmarshal(raw, &statusEnv)
		st := firstStr(statusEnv.QueryStatus, statusEnv.Status)
		if st == "completed" || st == "partial" {
			items, cves := extractPlecopteraPayload(raw)
			return items, cves, true
		}
		if st == "failed" || st == "error" || st == "cancelled" {
			return nil, nil, false
		}

		select {
		case <-ctx.Done():
			return nil, nil, false
		case <-ticker.C:
		}
	}
}

func (e *Enricher) queryPlecopteraShortcuts(ctx context.Context, cfg PlecopteraConfig, indicators, cveIDs []string, lookupMode string) ([]map[string]any, []map[string]any, bool) {
	base := cfg.apiBase()
	var items []map[string]any
	var cves []map[string]any
	anyOK := false

	for _, ind := range indicators {
		var path string
		if classifyHashType(strings.ToLower(strings.TrimSpace(ind))) != "" {
			path = "/enrichment/hash/" + url.PathEscape(ind)
		} else {
			path = "/enrichment/ip/" + url.PathEscape(ind)
		}
		reqURL := base + path + "?lookup_mode=" + url.QueryEscape(lookupMode)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
		if err != nil {
			continue
		}
		setPlecopteraHeaders(req, cfg.APIKey, cfg.AnalystEmail)
		resp, err := e.plecHTTPClient().Do(req)
		if err != nil {
			continue
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
		resp.Body.Close()
		if readErr != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 {
			continue
		}
		anyOK = true
		subItems, subCVEs := extractPlecopteraPayload(raw)
		items = append(items, subItems...)
		cves = append(cves, subCVEs...)
	}

	for _, cid := range cveIDs {
		reqURL := base + "/enrichment/cve/" + url.PathEscape(cid)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
		if err != nil {
			continue
		}
		setPlecopteraHeaders(req, cfg.APIKey, cfg.AnalystEmail)
		resp, err := e.plecHTTPClient().Do(req)
		if err != nil {
			continue
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
		resp.Body.Close()
		if readErr != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 {
			continue
		}
		var doc struct {
			CVEID     string         `json:"cve_id"`
			Knowledge map[string]any `json:"knowledge"`
		}
		if json.Unmarshal(raw, &doc) == nil && doc.Knowledge != nil {
			anyOK = true
			if _, hasID := doc.Knowledge["cve_id"]; !hasID && doc.CVEID != "" {
				doc.Knowledge["cve_id"] = doc.CVEID
			}
			cves = append(cves, doc.Knowledge)
		}
	}

	return items, cves, anyOK
}

func extractPlecopteraPayload(raw []byte) ([]map[string]any, []map[string]any) {
	var env struct {
		Results   []map[string]any `json:"results"`
		Knowledge struct {
			CVEs []map[string]any `json:"cves"`
		} `json:"knowledge"`
	}
	if json.Unmarshal(raw, &env) != nil {
		return nil, nil
	}

	items := make([]map[string]any, 0, len(env.Results))
	cves := make([]map[string]any, 0, len(env.Knowledge.CVEs))
	cves = append(cves, env.Knowledge.CVEs...)

	for _, r := range env.Results {
		// GET /api/v1/queries/{id} wraps each item inside "payload"
		if p, ok := r["payload"].(map[string]any); ok && p != nil {
			items = append(items, p)
			if len(env.Knowledge.CVEs) == 0 {
				if kn, ok := p["knowledge"].(map[string]any); ok && kn != nil {
					if _, hasID := kn["cve_id"]; !hasID {
						if cid := asString(p["cve_id"]); cid != "" {
							kn["cve_id"] = cid
						}
					}
					cves = append(cves, kn)
				}
			}
		} else {
			items = append(items, r)
		}
	}
	return items, cves
}

// enrichIPsViaPlecoptera queries Plecoptera in chunks of max 10 indicators.
// Returns resolved map and slice of IPs that failed / were not returned (for safe legacy fallback).
func (e *Enricher) enrichIPsViaPlecoptera(ctx context.Context, cfg PlecopteraConfig, publicIPs []string) (map[string]IPIntel, []string) {
	out := make(map[string]IPIntel, len(publicIPs))
	lookupMode := cfg.effectiveLookupMode(ctx, e.isDry(ctx))
	sources := cfg.ipSources()

	var failed []string
	for start := 0; start < len(publicIPs); start += plecopteraBatchChunkSize {
		end := start + plecopteraBatchChunkSize
		if end > len(publicIPs) {
			end = len(publicIPs)
		}
		chunk := publicIPs[start:end]
		items, _, ok := e.queryPlecopteraBatch(ctx, cfg, chunk, nil, sources, lookupMode)
		if !ok {
			failed = append(failed, chunk...)
			continue
		}

		seen := make(map[string]bool, len(chunk))
		for _, item := range items {
			if errMsg := asString(item["error"]); errMsg != "" && asString(item["observable_id"]) == "" {
				continue
			}
			intel, keyIP := normalizePlecopteraIPItem(item)
			if keyIP == "" {
				continue
			}
			out[keyIP] = intel
			seen[keyIP] = true
		}
		for _, ip := range chunk {
			if !seen[ip] {
				failed = append(failed, ip)
			}
		}
	}
	return out, failed
}

func (e *Enricher) enrichHashesViaPlecoptera(ctx context.Context, cfg PlecopteraConfig, hashes []string) (map[string]HashIntel, []string) {
	out := make(map[string]HashIntel, len(hashes))
	lookupMode := cfg.effectiveLookupMode(ctx, e.isDry(ctx))
	sources := cfg.hashSources()

	var failed []string
	for start := 0; start < len(hashes); start += plecopteraBatchChunkSize {
		end := start + plecopteraBatchChunkSize
		if end > len(hashes) {
			end = len(hashes)
		}
		chunk := hashes[start:end]
		items, _, ok := e.queryPlecopteraBatch(ctx, cfg, chunk, nil, sources, lookupMode)
		if !ok {
			failed = append(failed, chunk...)
			continue
		}

		seen := make(map[string]bool, len(chunk))
		for _, item := range items {
			hi, keyHash := normalizePlecopteraHashItem(item)
			if keyHash == "" {
				continue
			}
			out[keyHash] = hi
			seen[keyHash] = true
		}
		for _, h := range chunk {
			if !seen[h] {
				failed = append(failed, h)
			}
		}
	}
	return out, failed
}

func (e *Enricher) enrichCVEsViaPlecoptera(ctx context.Context, cfg PlecopteraConfig, cves []string) (map[string]CVEIntel, []string) {
	out := make(map[string]CVEIntel, len(cves))
	lookupMode := cfg.effectiveLookupMode(ctx, e.isDry(ctx))
	sources := cfg.cveSources()

	var failed []string
	for start := 0; start < len(cves); start += plecopteraBatchChunkSize {
		end := start + plecopteraBatchChunkSize
		if end > len(cves) {
			end = len(cves)
		}
		chunk := cves[start:end]
		_, cveItems, ok := e.queryPlecopteraBatch(ctx, cfg, nil, chunk, sources, lookupMode)
		if !ok {
			failed = append(failed, chunk...)
			continue
		}

		seen := make(map[string]bool, len(chunk))
		for _, item := range cveItems {
			ci, id := normalizePlecopteraCVEItem(item)
			if id == "" {
				continue
			}
			out[id] = ci
			seen[id] = true
		}
		for _, cid := range chunk {
			if !seen[cid] {
				failed = append(failed, cid)
			}
		}
	}
	return out, failed
}

func normalizePlecopteraIPItem(item map[string]any) (IPIntel, string) {
	ip := firstStr(asString(item["normalized_value"]), asString(item["input_value"]))
	if ip == "" {
		return IPIntel{}, ""
	}
	details, _ := item["details"].(map[string]any)
	feeds := parseProviderFeeds(item["enrichment_feeds"])

	verdict := strings.ToLower(firstStr(asString(item["overall_verdict"]), "unknown"))
	conf := asFloat(item["aggregated_confidence"])
	isAllow := asBool(item["is_allowlisted"])
	cacheHit := asBool(item["cache_hit"])
	sourcesUsed := asStringSlice(item["sources_used"])

	country := firstStr(
		asString(details["country_code"]),
		asString(details["country"]),
		feedFieldStr(feeds, "abuseipdb", "country_code"),
		feedFieldStr(feeds, "ipapi_is", "country_code"),
		feedFieldStr(feeds, "ipinfo_lite", "country_code"),
		feedFieldStr(feeds, "virustotal", "country_code"),
		"Unknown",
	)
	isp := firstStr(
		asString(details["isp"]),
		feedFieldStr(feeds, "abuseipdb", "isp"),
		asString(details["org"]),
		asString(details["as_name"]),
		feedFieldStr(feeds, "ipapi_is", "org"),
		feedFieldStr(feeds, "ipinfo_lite", "as_name"),
		feedFieldStr(feeds, "virustotal", "as_name"),
	)
	asnNum := firstStr(
		asASNString(details["asn"]),
		asASNString(feedFieldAny(feeds, "ipapi_is", "asn")),
		asASNString(feedFieldAny(feeds, "ipinfo_lite", "asn")),
		asASNString(feedFieldAny(feeds, "virustotal", "asn")),
		asASNString(feedFieldAny(feeds, "ripestat", "asn")),
	)
	asName := firstStr(
		asString(details["as_name"]),
		feedFieldStr(feeds, "ipapi_is", "as_name"),
		feedFieldStr(feeds, "ipinfo_lite", "as_name"),
		feedFieldStr(feeds, "virustotal", "as_name"),
		isp,
	)
	asn := "N/A"
	if asnNum != "" && asName != "" && !strings.Contains(strings.ToLower(asName), strings.ToLower(asnNum)) {
		asn = asnNum + " " + asName
	} else if asnNum != "" {
		asn = asnNum
	} else if asName != "" {
		asn = asName
	}

	isTor := asBool(details["is_tor"]) || asBool(feedFieldAny(feeds, "abuseipdb", "is_tor")) || asBool(feedFieldAny(feeds, "ipapi_is", "is_tor"))
	isScanner := asBool(details["is_scanner"]) || asBool(feedFieldAny(feeds, "ipapi_is", "is_scanner"))
	openPorts := asIntSlice(details["ports"])
	if len(openPorts) == 0 {
		openPorts = asIntSlice(feedFieldAny(feeds, "shodan_internetdb", "ports"))
	}
	sort.Ints(openPorts)
	tags := asStringSlice(details["tags"])

	// Score mapping (0-100) preserving ClassifyBatch TP/FP accuracy.
	score := 0
	source := "plecoptera"
	if isAllow {
		score = 0
		source = "allowlisted"
	} else {
		if isCDNIdentity(isp + " " + asn) {
			source = "cdn_edge"
		}
		// 1) Direct AbuseIPDB confidence score (1:1 parity with Neuroptera)
		if abuseScore := asFloat(feedFieldAny(feeds, "abuseipdb", "abuse_confidence_score")); abuseScore > 0 {
			score = clampInt(int(math.Round(abuseScore)), 0, 100)
		} else if vtMal := asInt(feedFieldAny(feeds, "virustotal", "detections_malicious")); vtMal > 0 {
			// 2) VirusTotal detection ratio fallback
			vtTotal := max(1, asInt(feedFieldAny(feeds, "virustotal", "detections_total")))
			pct := (vtMal * 100) / vtTotal
			boosted := vtMal * 15
			score = clampInt(max(pct, boosted), 0, 100)
		} else {
			// 3) Verdict-based fallback — benign/unknown MUST remain 0
			switch verdict {
			case "malicious":
				score = clampInt(max(65, int(math.Round(conf*100))), 0, 100)
			case "suspicious":
				score = clampInt(max(30, min(60, int(math.Round(conf*60)))), 0, 100)
			default:
				score = 0
			}
		}
	}

	return IPIntel{
		IP:               ip,
		Score:            score,
		Country:          country,
		ASN:              asn,
		ISP:              isp,
		ReputationSource: source,
		CacheHit:         cacheHit,
		Verdict:          verdict,
		Confidence:       conf,
		IsAllowlisted:    isAllow,
		SourcesUsed:      sourcesUsed,
		Tags:             tags,
		OpenPorts:        openPorts,
		IsTor:            isTor,
		IsScanner:        isScanner,
		ProviderFeeds:    feeds,
	}, ip
}

func normalizePlecopteraHashItem(item map[string]any) (HashIntel, string) {
	h := strings.ToLower(firstStr(asString(item["normalized_value"]), asString(item["input_value"])))
	ht := classifyHashType(h)
	if ht == "" {
		return HashIntel{}, ""
	}
	details, _ := item["details"].(map[string]any)
	feeds := parseProviderFeeds(item["enrichment_feeds"])

	verdict := strings.ToLower(firstStr(asString(item["overall_verdict"]), "unknown"))
	isNSRL := asBool(item["is_known_good_nsrl"])
	mal := asInt(feedFieldAny(feeds, "virustotal", "detections_malicious"))
	total := asInt(feedFieldAny(feeds, "virustotal", "detections_total"))
	if mal == 0 {
		mal = asInt(details["detections_malicious"])
	}
	if total == 0 {
		total = asInt(details["detections_total"])
	}
	mwFamily := firstStr(
		asString(details["malware_family"]),
		feedFieldStr(feeds, "virustotal", "malware_family"),
		feedFieldStr(feeds, "malwarebazaar", "malware_family"),
		feedFieldStr(feeds, "threatfox", "malware_family"),
	)
	var fileName string
	if names := asStringSlice(feedFieldAny(feeds, "virustotal", "file_names")); len(names) > 0 {
		fileName = names[0]
	} else if names := asStringSlice(details["file_names"]); len(names) > 0 {
		fileName = names[0]
	}
	if fileName == "" && mwFamily != "" {
		fileName = mwFamily
	}

	if isNSRL {
		verdict = "benign"
		mal = 0
	} else if total == 0 && verdict == "malicious" && mal == 0 {
		mal = 1
	}

	return HashIntel{
		Hash:            h,
		HashType:        ht,
		Malicious:       mal,
		TotalEngines:    total,
		MeaningfulName:  fileName,
		Source:          "plecoptera",
		Verdict:         verdict,
		MalwareFamily:   mwFamily,
		IsKnownGoodNSRL: isNSRL,
		ProviderFeeds:   feeds,
	}, h
}

func normalizePlecopteraCVEItem(item map[string]any) (CVEIntel, string) {
	id := strings.ToUpper(strings.TrimSpace(asString(item["cve_id"])))
	if id == "" {
		return CVEIntel{}, ""
	}
	nvd, _ := item["nvd"].(map[string]any)
	kev, hasKEV := item["kev"].(map[string]any)
	epss, _ := item["epss"].(map[string]any)

	sev := strings.ToUpper(firstStr(asString(nvd["cvss_base_severity"]), "N/A"))
	score := asFloat(nvd["cvss_base_score"])
	desc := firstStr(asString(nvd["description"]), "Referensi KB lokal Plecoptera tersedia")
	inKEV := hasKEV && kev != nil
	epssScore := asFloat(epss["score"])

	var cwes []string
	if rawCWEs, ok := item["cwe"].([]any); ok {
		for _, entry := range rawCWEs {
			if m, ok := entry.(map[string]any); ok {
				if cid := asString(m["cwe_id"]); cid != "" {
					cwes = append(cwes, cid)
				}
			} else if s := asString(entry); s != "" {
				cwes = append(cwes, s)
			}
		}
	}

	return CVEIntel{
		CVE:         id,
		Severity:    sev,
		Score:       score,
		Description: desc,
		InKEV:       inKEV,
		EPSSScore:   epssScore,
		CWEs:        cwes,
		Source:      "plecoptera",
	}, id
}

// ProbePlecoptera checks /health, /me/profile (key & role validation), and /providers/health.
func (e *Enricher) ProbePlecoptera(ctx context.Context, overrideURL, overrideKey, overrideEmail string) PlecopteraProbeResult {
	start := time.Now()
	cfg := e.resolvePlecopteraConfig(ctx)
	if strings.TrimSpace(overrideURL) != "" {
		cfg.APIURL = strings.TrimSpace(overrideURL)
	}
	if strings.TrimSpace(overrideKey) != "" {
		cfg.APIKey = strings.TrimSpace(overrideKey)
	}
	if strings.TrimSpace(overrideEmail) != "" {
		cfg.AnalystEmail = strings.TrimSpace(overrideEmail)
	}

	base := cfg.apiBase()
	if base == "" {
		return PlecopteraProbeResult{OK: false, Error: "Enrichment Platform URL belum diisi"}
	}

	client := &http.Client{Timeout: 6 * time.Second}
	pCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	// 1. Health
	hReq, err := http.NewRequestWithContext(pCtx, http.MethodGet, base+"/health", nil)
	if err != nil {
		return PlecopteraProbeResult{OK: false, LatencyMs: time.Since(start).Milliseconds(), Error: err.Error()}
	}
	hResp, err := client.Do(hReq)
	if err != nil {
		return PlecopteraProbeResult{OK: false, LatencyMs: time.Since(start).Milliseconds(), Error: "Tidak dapat menghubungi Enrichment Platform: " + err.Error()}
	}
	hRaw, _ := io.ReadAll(io.LimitReader(hResp.Body, 256*1024))
	hResp.Body.Close()
	if hResp.StatusCode < 200 || hResp.StatusCode >= 300 {
		return PlecopteraProbeResult{OK: false, LatencyMs: time.Since(start).Milliseconds(), Error: fmt.Sprintf("Health check gagal (HTTP %d)", hResp.StatusCode)}
	}
	var hBody struct {
		Status string `json:"status"`
	}
	_ = json.Unmarshal(hRaw, &hBody)

	if strings.TrimSpace(cfg.APIKey) == "" {
		return PlecopteraProbeResult{
			OK:            false,
			LatencyMs:     time.Since(start).Milliseconds(),
			ServiceStatus: hBody.Status,
			Error:         "Service aktif, namun API Key (plecoptera_api_key) belum diisi di Encrypted Secrets",
		}
	}

	// 2. Profile (validates API key & returns role)
	profReq, err := http.NewRequestWithContext(pCtx, http.MethodGet, base+"/me/profile", nil)
	if err != nil {
		return PlecopteraProbeResult{OK: false, LatencyMs: time.Since(start).Milliseconds(), Error: err.Error()}
	}
	setPlecopteraHeaders(profReq, cfg.APIKey, cfg.AnalystEmail)
	profResp, err := client.Do(profReq)
	if err != nil {
		return PlecopteraProbeResult{OK: false, LatencyMs: time.Since(start).Milliseconds(), ServiceStatus: hBody.Status, Error: "Gagal memverifikasi API Key: " + err.Error()}
	}
	profRaw, _ := io.ReadAll(io.LimitReader(profResp.Body, 256*1024))
	profResp.Body.Close()
	if profResp.StatusCode == http.StatusUnauthorized || profResp.StatusCode == http.StatusForbidden {
		var errBody struct {
			Detail string `json:"detail"`
		}
		_ = json.Unmarshal(profRaw, &errBody)
		msg := fmt.Sprintf("Autentikasi API Key gagal (HTTP %d)", profResp.StatusCode)
		if errBody.Detail != "" {
			msg += ": " + errBody.Detail
		}
		return PlecopteraProbeResult{OK: false, LatencyMs: time.Since(start).Milliseconds(), ServiceStatus: hBody.Status, Error: msg}
	}
	if profResp.StatusCode < 200 || profResp.StatusCode >= 300 {
		return PlecopteraProbeResult{OK: false, LatencyMs: time.Since(start).Milliseconds(), ServiceStatus: hBody.Status, Error: fmt.Sprintf("Verifikasi profil gagal (HTTP %d)", profResp.StatusCode)}
	}
	var profBody struct {
		Email string `json:"email"`
		Role  string `json:"role"`
	}
	_ = json.Unmarshal(profRaw, &profBody)

	// 3. Provider health (best-effort)
	activeProv, totalProv := 0, 0
	if prReq, err := http.NewRequestWithContext(pCtx, http.MethodGet, base+"/providers/health", nil); err == nil {
		setPlecopteraHeaders(prReq, cfg.APIKey, cfg.AnalystEmail)
		if prResp, err := client.Do(prReq); err == nil {
			prRaw, _ := io.ReadAll(io.LimitReader(prResp.Body, 256*1024))
			prResp.Body.Close()
			if prResp.StatusCode >= 200 && prResp.StatusCode < 300 {
				var prBody struct {
					Active int `json:"active"`
					Total  int `json:"total"`
				}
				if json.Unmarshal(prRaw, &prBody) == nil {
					activeProv = prBody.Active
					totalProv = prBody.Total
				}
			}
		}
	}

	return PlecopteraProbeResult{
		OK:              true,
		LatencyMs:       time.Since(start).Milliseconds(),
		ServiceStatus:   firstStr(hBody.Status, "ok"),
		AnalystEmail:    profBody.Email,
		AnalystRole:     profBody.Role,
		ActiveProviders: activeProv,
		TotalProviders:  totalProv,
	}
}

func parseProviderFeeds(raw any) map[string]ProviderFeedSummary {
	m, ok := raw.(map[string]any)
	if !ok || len(m) == 0 {
		return nil
	}
	out := make(map[string]ProviderFeedSummary, len(m))
	for name, entry := range m {
		em, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		fields, _ := em["fields"].(map[string]any)
		out[name] = ProviderFeedSummary{
			Status:      asString(em["status"]),
			VerdictHint: asString(em["verdict_hint"]),
			Summary:     asString(em["summary"]),
			Fields:      fields,
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func feedFieldAny(feeds map[string]ProviderFeedSummary, provider, field string) any {
	if feeds == nil {
		return nil
	}
	f, ok := feeds[provider]
	if !ok || f.Fields == nil {
		return nil
	}
	return f.Fields[field]
}

func feedFieldStr(feeds map[string]ProviderFeedSummary, provider, field string) string {
	return asString(feedFieldAny(feeds, provider, field))
}

func asString(v any) string {
	switch tv := v.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(tv)
	default:
		return strings.TrimSpace(fmt.Sprintf("%v", tv))
	}
}

func asASNString(v any) string {
	switch tv := v.(type) {
	case nil:
		return ""
	case float64:
		if tv <= 0 {
			return ""
		}
		return fmt.Sprintf("AS%d", int64(tv))
	case int:
		if tv <= 0 {
			return ""
		}
		return fmt.Sprintf("AS%d", tv)
	case int64:
		if tv <= 0 {
			return ""
		}
		return fmt.Sprintf("AS%d", tv)
	case string:
		s := strings.TrimSpace(tv)
		if s == "" || s == "0" || strings.EqualFold(s, "<nil>") {
			return ""
		}
		if strings.HasPrefix(strings.ToUpper(s), "AS") {
			return strings.ToUpper(s)
		}
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			return fmt.Sprintf("AS%d", n)
		}
		return s
	default:
		return ""
	}
}

func asFloat(v any) float64 {
	switch tv := v.(type) {
	case float64:
		return tv
	case float32:
		return float64(tv)
	case int:
		return float64(tv)
	case int64:
		return float64(tv)
	case json.Number:
		f, _ := tv.Float64()
		return f
	case string:
		f, _ := strconv.ParseFloat(strings.TrimSpace(tv), 64)
		return f
	default:
		return 0
	}
}

func asInt(v any) int {
	return int(math.Round(asFloat(v)))
}

func asBool(v any) bool {
	b, _ := v.(bool)
	return b
}

func asStringSlice(v any) []string {
	switch tv := v.(type) {
	case []string:
		return tv
	case []any:
		out := make([]string, 0, len(tv))
		for _, el := range tv {
			if s := asString(el); s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func asIntSlice(v any) []int {
	arr, ok := v.([]any)
	if !ok {
		if ints, ok := v.([]int); ok {
			return ints
		}
		return nil
	}
	out := make([]int, 0, len(arr))
	seen := make(map[int]struct{}, len(arr))
	for _, el := range arr {
		n := asInt(el)
		if n <= 0 {
			continue
		}
		if _, dup := seen[n]; dup {
			continue
		}
		seen[n] = struct{}{}
		out = append(out, n)
	}
	return out
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
