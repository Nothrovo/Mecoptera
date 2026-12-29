package socfeed

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	exportAPIPathPrefix = "/api/v1/export"
	maxResponseBytes    = 32 * 1024 * 1024
	maxUpstreamIDLen    = 256
)

var safeUpstreamIDRe = regexp.MustCompile(`^[A-Za-z0-9._:@-]+$`)

// ValidateSafeUpstreamID rejects traversal segments and unsafe characters in upstream path IDs.
func ValidateSafeUpstreamID(raw string) (string, error) {
	id := strings.TrimSpace(raw)
	if id == "" {
		return "", errors.New("ID upstream wajib diisi")
	}
	if len(id) > maxUpstreamIDLen {
		return "", errors.New("ID upstream terlalu panjang")
	}
	if id == "." || id == ".." || strings.Contains(id, "..") {
		return "", errors.New("ID upstream tidak valid")
	}
	if strings.ContainsAny(id, `/\%`) || !safeUpstreamIDRe.MatchString(id) {
		return "", errors.New("ID upstream mengandung karakter tidak diizinkan")
	}
	return id, nil
}

// ValidateBaseURL validates that raw is an http or https URL with a non-empty host.
func ValidateBaseURL(raw string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return "", errors.New("SOC_FEED_BASE_URL belum dikonfigurasi")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("baseUrl tidak valid: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", errors.New("baseUrl harus menggunakan skema http atau https")
	}
	if strings.TrimSpace(u.Host) == "" {
		return "", errors.New("baseUrl wajib menyertakan host")
	}
	return trimmed, nil
}

// NormalizeBaseURL splits a configured base URL into root dashboard URL and /api/v1/export URL.
func NormalizeBaseURL(raw string) (rootURL string, exportBaseURL string, err error) {
	clean, err := ValidateBaseURL(raw)
	if err != nil {
		return "", "", err
	}
	u, err := url.Parse(clean)
	if err != nil {
		return "", "", err
	}
	p := strings.TrimRight(u.Path, "/")
	if strings.HasSuffix(p, exportAPIPathPrefix) {
		root := *u
		root.Path = strings.TrimRight(strings.TrimSuffix(p, exportAPIPathPrefix), "/")
		return strings.TrimRight(root.String(), "/"), clean, nil
	}
	exp := *u
	exp.Path = p + exportAPIPathPrefix
	return clean, strings.TrimRight(exp.String(), "/"), nil
}

// Client calls the upstream dashboard Export API v1 (/api/v1/export/*).
type Client struct {
	rootURL       string
	exportBaseURL string
	apiKey        string
	httpClient    *http.Client
}

// NewClient initializes a Client from Config. Zero hardcoded URLs or keys.
func NewClient(cfg Config) (*Client, error) {
	rootURL, exportBaseURL, err := NormalizeBaseURL(cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	timeoutSec := cfg.TimeoutSeconds
	if timeoutSec <= 0 {
		timeoutSec = 30
	} else if timeoutSec < 5 {
		timeoutSec = 5
	} else if timeoutSec > 120 {
		timeoutSec = 120
	}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: !cfg.VerifyTLS},
	}
	return &Client{
		rootURL:       rootURL,
		exportBaseURL: exportBaseURL,
		apiKey:        strings.TrimSpace(cfg.APIKey),
		httpClient: &http.Client{
			Timeout:   time.Duration(timeoutSec) * time.Second,
			Transport: tr,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (c *Client) doGetJSON(ctx context.Context, fullURL string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if c.apiKey != "" {
		req.Header.Set("X-Export-API-Key", c.apiKey)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("koneksi upstream export API gagal: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return err
	}

	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("autentikasi Export API ditolak (HTTP %d): periksa X-Export-API-Key", resp.StatusCode)
	case http.StatusNotFound:
		return fmt.Errorf("resource Export API tidak ditemukan (HTTP 404)")
	case http.StatusTooManyRequests:
		return errors.New("rate limit Export API tercapai (HTTP 429, batas 600 req/menit)")
	case http.StatusServiceUnavailable:
		return fmt.Errorf("upstream Export API tidak siap (HTTP 503): %s", extractAPIDetail(body))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		detail := extractAPIDetail(body)
		if detail != "" {
			return fmt.Errorf("upstream Export API HTTP %d: %s", resp.StatusCode, detail)
		}
		return fmt.Errorf("upstream Export API HTTP %d", resp.StatusCode)
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return fmt.Errorf("respons Export API bukan JSON valid: %w", err)
	}
	return nil
}

func extractAPIDetail(body []byte) string {
	var parsed struct {
		Detail string `json:"detail"`
		Error  string `json:"error"`
	}
	if json.Unmarshal(body, &parsed) == nil {
		if d := strings.TrimSpace(parsed.Detail); d != "" {
			return d
		}
		if e := strings.TrimSpace(parsed.Error); e != "" {
			return e
		}
	}
	return ""
}

// Summary calls GET /api/v1/export/summary.
func (c *Client) Summary(ctx context.Context) (ExportSummaryResponse, error) {
	var out ExportSummaryResponse
	err := c.doGetJSON(ctx, c.exportBaseURL+"/summary", &out)
	return out, err
}

// Dedup calls GET /api/v1/export/dedup using url.Values so '+' in since is encoded as '%2B'.
func (c *Client) Dedup(ctx context.Context, since, afterID, tenantID, category string, limit int) (ExportDedupResponse, error) {
	if limit <= 0 {
		limit = 50
	} else if limit > 200 {
		limit = 200
	}
	q := url.Values{}
	q.Set("limit", strconv.Itoa(limit))
	if s := strings.TrimSpace(since); s != "" {
		q.Set("since", s)
	}
	if a := strings.TrimSpace(afterID); a != "" {
		q.Set("after_id", a)
	}
	if t := strings.TrimSpace(tenantID); t != "" {
		q.Set("tenant_id", t)
	}
	if cat := strings.TrimSpace(category); cat != "" {
		q.Set("category", cat)
	}
	var out ExportDedupResponse
	err := c.doGetJSON(ctx, c.exportBaseURL+"/dedup?"+q.Encode(), &out)
	return out, err
}

// Triage calls GET /api/v1/export/triage using url.Values so '+' in since is encoded as '%2B'.
func (c *Client) Triage(ctx context.Context, status, since, afterID, tenantID string, limit int, includeFull bool) (ExportTriageResponse, error) {
	if limit <= 0 {
		limit = 50
	} else if limit > 100 {
		limit = 100
	}
	q := url.Values{}
	q.Set("limit", strconv.Itoa(limit))
	q.Set("include_full", strconv.FormatBool(includeFull))
	if st := strings.TrimSpace(status); st != "" {
		q.Set("status", st)
	}
	if s := strings.TrimSpace(since); s != "" {
		q.Set("since", s)
	}
	if a := strings.TrimSpace(afterID); a != "" {
		q.Set("after_id", a)
	}
	if t := strings.TrimSpace(tenantID); t != "" {
		q.Set("tenant_id", t)
	}
	var out ExportTriageResponse
	err := c.doGetJSON(ctx, c.exportBaseURL+"/triage?"+q.Encode(), &out)
	return out, err
}

// ClusterRaw calls GET /api/v1/export/clusters/{aggregation_id}/raw.
func (c *Client) ClusterRaw(ctx context.Context, aggregationID string, limit, offset int) (ExportRawResponse, error) {
	id, err := ValidateSafeUpstreamID(aggregationID)
	if err != nil {
		return ExportRawResponse{}, fmt.Errorf("aggregation_id tidak valid: %w", err)
	}
	if limit <= 0 {
		limit = 50
	} else if limit > 500 {
		limit = 500
	}
	if offset < 0 {
		offset = 0
	}
	q := url.Values{}
	q.Set("limit", strconv.Itoa(limit))
	q.Set("offset", strconv.Itoa(offset))
	endpoint := c.exportBaseURL + "/clusters/" + url.PathEscape(id) + "/raw?" + q.Encode()
	var out ExportRawResponse
	err = c.doGetJSON(ctx, endpoint, &out)
	return out, err
}

// IncidentFull calls GET /api/v1/export/incidents/{incident_id}/full.
func (c *Client) IncidentFull(ctx context.Context, incidentID string) (map[string]any, error) {
	id, err := ValidateSafeUpstreamID(incidentID)
	if err != nil {
		return nil, fmt.Errorf("incident_id tidak valid: %w", err)
	}
	endpoint := c.exportBaseURL + "/incidents/" + url.PathEscape(id) + "/full"
	var out map[string]any
	err = c.doGetJSON(ctx, endpoint, &out)
	return out, err
}

// FetchClusterRuleLevelFallback performs a best-effort lookup against internal
// GET <rootURL>/api/aggregates/{id}/logs?limit=5 to recover rule_level when raw_payload is plain text.
// Returns 0 if unavailable or not found.
func (c *Client) FetchClusterRuleLevelFallback(ctx context.Context, aggregationID string) int {
	id, err := ValidateSafeUpstreamID(aggregationID)
	if err != nil || c.rootURL == "" {
		return 0
	}
	callCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	endpoint := c.rootURL + "/api/aggregates/" + url.PathEscape(id) + "/logs?limit=5"
	var resp map[string]any
	if err := c.doGetJSON(callCtx, endpoint, &resp); err != nil {
		return 0
	}
	maxLv := 0
	for _, key := range []string{"logs", "items", "data"} {
		arr, ok := resp[key].([]any)
		if !ok {
			continue
		}
		for _, el := range arr {
			m, ok := el.(map[string]any)
			if !ok {
				continue
			}
			lv := asInt(m["rule_level"])
			if lv == 0 {
				if ruleObj, ok := m["rule"].(map[string]any); ok {
					lv = asInt(ruleObj["level"])
				}
			}
			if lv > maxLv {
				maxLv = lv
			}
		}
	}
	return maxLv
}
