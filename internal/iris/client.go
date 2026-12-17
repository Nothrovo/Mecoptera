package iris

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/HETSHI-PLAY/diptera/internal/stats"
)

type dryRunCtxKey struct{}
type workspaceCtxKey struct{}
type verifyTLSOverrideKey struct{}

// WithVerifyTLS overrides TLS certificate verification for a single DFIR-IRIS request context (e.g., Test IRIS).
func WithVerifyTLS(ctx context.Context, verify bool) context.Context {
	return context.WithValue(ctx, verifyTLSOverrideKey{}, verify)
}

func verifyTLSFromContext(ctx context.Context) (bool, bool) {
	if ctx == nil {
		return false, false
	}
	v, ok := ctx.Value(verifyTLSOverrideKey{}).(bool)
	return v, ok
}

// WithDryRun marks a context to execute DFIR-IRIS operations in dry-run simulation mode.
func WithDryRun(ctx context.Context, dry bool) context.Context {
	return context.WithValue(ctx, dryRunCtxKey{}, dry)
}

// IsDryRun reports whether the context explicitly requests dry-run simulation.
func IsDryRun(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(dryRunCtxKey{}).(bool)
	return v
}

// WithWorkspace tags a context with the target Diptera workspace ("asoc", "soc", or "poc").
func WithWorkspace(ctx context.Context, workspace string) context.Context {
	ws := "asoc"
	switch strings.ToLower(strings.TrimSpace(workspace)) {
	case "soc":
		ws = "soc"
	case "poc":
		ws = "poc"
	}
	return context.WithValue(ctx, workspaceCtxKey{}, ws)
}

// WorkspaceFromContext returns the normalized workspace ("asoc", "soc", or "poc") stored in ctx.
func WorkspaceFromContext(ctx context.Context) string {
	if ctx == nil {
		return "asoc"
	}
	if v, ok := ctx.Value(workspaceCtxKey{}).(string); ok {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "soc":
			return "soc"
		case "poc":
			return "poc"
		}
	}
	return "asoc"
}

// APIVersion identifies whether a DFIR-IRIS endpoint speaks legacy v2 or REST v3 (/api/v2).
type APIVersion string

const (
	APIVersionV2 APIVersion = "v2"
	APIVersionV3 APIVersion = "v3"

	versionCacheTTL = 5 * time.Minute
)

// ProbeResult summarizes an active connection and API-version check against DFIR-IRIS.
type ProbeResult struct {
	OK          bool       `json:"ok"`
	APIVersion  APIVersion `json:"apiVersion"`
	IRISVersion string     `json:"irisVersion,omitempty"`
	BaseURL     string     `json:"baseUrl"`
	StatusCode  int        `json:"statusCode,omitempty"`
	LatencyMs   int64      `json:"latencyMs"`
	Error       string     `json:"error,omitempty"`
}

type cachedIRISVersion struct {
	apiVersion  APIVersion
	irisVersion string
	expiresAt   time.Time
}

// Client calls DFIR-IRIS REST APIs or simulates responses cleanly in SandboxMode.
type Client struct {
	baseURL           string
	apiKey            string
	sandboxMode       bool
	sandboxFn         func() bool
	apiKeyFn          func(context.Context) string
	baseURLFn         func(context.Context, string) string
	verifyTLSDefault  bool
	verifyTLSFn       func(context.Context, string) bool
	httpClient        *http.Client
	insecureClient    *http.Client
	simSeq            atomic.Int64
	versionMu         sync.RWMutex
	versionCache      map[string]cachedIRISVersion
}

// CreateCaseInput matches POST /manage/cases/add payload.
type CreateCaseInput struct {
	CaseSocID   string `json:"case_soc_id"`
	CustomerID  int    `json:"case_customer"`
	CaseName    string `json:"case_name"`
	Description string `json:"case_description"`
	SeverityID  int    `json:"severity_id"`
}

// CaseDetails represents essential DFIR-IRIS case metadata returned by GET /manage/cases/{id}.
type CaseDetails struct {
	CaseID     int64  `json:"case_id"`
	CaseName   string `json:"case_name"`
	CustomerID int    `json:"customer_id"`
	StateName  string `json:"state_name"`
	StateID    int    `json:"state_id"`
	StatusID   int    `json:"status_id"`
	CloseDate  string `json:"close_date"`
	State      *struct {
		StateID   int    `json:"state_id"`
		StateName string `json:"state_name"`
	} `json:"state,omitempty"`
}

// NewClient initializes a DFIR-IRIS API client.
func NewClient(baseURL, apiKey string, sandboxMode bool) *Client {
	c := &Client{
		baseURL:          strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		apiKey:           SanitizeAPIKey(apiKey),
		sandboxMode:      sandboxMode,
		verifyTLSDefault: true,
		versionCache:     map[string]cachedIRISVersion{},
		httpClient: &http.Client{
			Timeout: 15 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: false},
			},
		},
		insecureClient: &http.Client{
			Timeout: 15 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			},
		},
	}
	c.simSeq.Store(900000)
	return c
}

// SetVerifyTLS configures the default TLS certificate verification behavior for DFIR-IRIS HTTPS requests.
func (c *Client) SetVerifyTLS(verify bool) {
	if c == nil {
		return
	}
	c.verifyTLSDefault = verify
	c.InvalidateVersionCache()
}

// SetVerifyTLSResolver wires a dynamic TLS verification lookup per workspace ("asoc" | "soc").
func (c *Client) SetVerifyTLSResolver(fn func(context.Context, string) bool) {
	if c != nil {
		c.verifyTLSFn = fn
	}
}

func (c *Client) resolveVerifyTLS(ctx context.Context) bool {
	if v, ok := verifyTLSFromContext(ctx); ok {
		return v
	}
	if c != nil && c.verifyTLSFn != nil {
		return c.verifyTLSFn(ctx, WorkspaceFromContext(ctx))
	}
	if c != nil {
		return c.verifyTLSDefault
	}
	return true
}

// SanitizeAPIKey strips accidental whitespace, quotes, and duplicate "Bearer " prefixes from an API key.
func SanitizeAPIKey(raw string) string {
	s := strings.TrimSpace(raw)
	for {
		trimmed := strings.Trim(s, `"'`+" \t\r\n")
		if len(trimmed) >= 7 && strings.EqualFold(trimmed[:7], "bearer ") {
			s = strings.TrimSpace(trimmed[7:])
			continue
		}
		if trimmed != s {
			s = trimmed
			continue
		}
		return trimmed
	}
}

// InvalidateVersionCache clears cached v2/v3 endpoint detection results (e.g., after URL or secret updates).
func (c *Client) InvalidateVersionCache() {
	if c == nil {
		return
	}
	c.versionMu.Lock()
	c.versionCache = map[string]cachedIRISVersion{}
	c.versionMu.Unlock()
}

// SetSandboxResolver wires a dynamic global sandbox state lookup.
func (c *Client) SetSandboxResolver(fn func() bool) {
	if c != nil {
		c.sandboxFn = fn
	}
}

// SetAPIKeyResolver wires a dynamic API key lookup (e.g. encrypted_secrets -> env fallback).
func (c *Client) SetAPIKeyResolver(fn func(context.Context) string) {
	if c != nil {
		c.apiKeyFn = fn
	}
}

// SetBaseURLResolver wires a dynamic DFIR-IRIS Base URL lookup per workspace ("asoc" | "soc").
func (c *Client) SetBaseURLResolver(fn func(context.Context, string) string) {
	if c != nil {
		c.baseURLFn = fn
	}
}

func (c *Client) isDry(ctx context.Context) bool {
	if IsDryRun(ctx) {
		return true
	}
	if c.sandboxFn != nil {
		return c.sandboxFn()
	}
	return c.sandboxMode
}

func (c *Client) resolveBaseURL(ctx context.Context) string {
	if c.baseURLFn != nil {
		if u := strings.TrimRight(strings.TrimSpace(c.baseURLFn(ctx, WorkspaceFromContext(ctx))), "/"); u != "" {
			return u
		}
	}
	return strings.TrimRight(strings.TrimSpace(c.baseURL), "/")
}

func (c *Client) resolveAPIKey(ctx context.Context) string {
	if c.apiKeyFn != nil {
		if k := SanitizeAPIKey(c.apiKeyFn(ctx)); k != "" {
			return k
		}
	}
	return SanitizeAPIKey(c.apiKey)
}

func (c *Client) getCachedVersion(baseURL string) (APIVersion, string, bool) {
	if c == nil || baseURL == "" {
		return "", "", false
	}
	c.versionMu.RLock()
	entry, ok := c.versionCache[baseURL]
	c.versionMu.RUnlock()
	if !ok || time.Now().After(entry.expiresAt) {
		return "", "", false
	}
	return entry.apiVersion, entry.irisVersion, true
}

func (c *Client) setCachedVersion(baseURL string, apiVer APIVersion, irisVer string) {
	if c == nil || baseURL == "" {
		return
	}
	c.versionMu.Lock()
	if c.versionCache == nil {
		c.versionCache = map[string]cachedIRISVersion{}
	}
	c.versionCache[baseURL] = cachedIRISVersion{
		apiVersion:  apiVer,
		irisVersion: irisVer,
		expiresAt:   time.Now().Add(versionCacheTTL),
	}
	c.versionMu.Unlock()
}

// DetectVersion actively detects whether the target DFIR-IRIS server uses legacy v2 or REST v3 (/api/v2).
func (c *Client) DetectVersion(ctx context.Context) (APIVersion, string, error) {
	if c == nil || c.isDry(ctx) {
		return APIVersionV2, "sandbox", nil
	}
	baseURL := c.resolveBaseURL(ctx)
	if baseURL == "" {
		return APIVersionV2, "", fmt.Errorf("iris base URL empty")
	}
	if ver, irisVer, ok := c.getCachedVersion(baseURL); ok {
		return ver, irisVer, nil
	}
	key := c.resolveAPIKey(ctx)
	ver, irisVer, _, _, err := c.probeVersionsEndpoint(ctx, baseURL, key, true)
	return ver, irisVer, err
}

// CachedAPIVersion returns the cached API version for workspace, or performs a fast 1.2s auto-detect when uncached.
func (c *Client) CachedAPIVersion(ctx context.Context, workspace string) APIVersion {
	if c == nil {
		return APIVersionV2
	}
	wsCtx := WithWorkspace(ctx, workspace)
	if c.isDry(wsCtx) {
		return APIVersionV2
	}
	baseURL := c.resolveBaseURL(wsCtx)
	if baseURL == "" {
		return APIVersionV2
	}
	if ver, _, ok := c.getCachedVersion(baseURL); ok {
		return ver
	}
	if c.resolveAPIKey(wsCtx) == "" {
		return APIVersionV2
	}
	fastCtx, cancel := context.WithTimeout(wsCtx, 1200*time.Millisecond)
	defer cancel()
	ver, _, err := c.DetectVersion(fastCtx)
	if err != nil {
		return APIVersionV2
	}
	return ver
}

func (c *Client) probeVersionsEndpoint(ctx context.Context, baseURL, key string, saveCache bool) (APIVersion, string, int, string, error) {
	status, ct, raw, err := c.doRawHTTP(ctx, http.MethodGet, baseURL+"/api/v2/versions", key, nil)
	if err != nil {
		return APIVersionV2, "", 0, "", err
	}
	bodyStr := strings.TrimSpace(string(raw))
	if status == http.StatusOK {
		var flat struct {
			IRISCurrent string `json:"iris_current"`
			APICurrent  string `json:"api_current"`
			Status      string `json:"status"`
			Data        *struct {
				IRISCurrent string `json:"iris_current"`
				APICurrent  string `json:"api_current"`
			} `json:"data"`
		}
		if json.Unmarshal(raw, &flat) == nil {
			irisCur := strings.TrimSpace(flat.IRISCurrent)
			apiCur := strings.TrimSpace(flat.APICurrent)
			if flat.Data != nil {
				if irisCur == "" {
					irisCur = strings.TrimSpace(flat.Data.IRISCurrent)
				}
				if apiCur == "" {
					apiCur = strings.TrimSpace(flat.Data.APICurrent)
				}
			}
			if strings.HasPrefix(irisCur, "3.") || (apiCur != "" && flat.Status == "") {
				if saveCache {
					c.setCachedVersion(baseURL, APIVersionV3, irisCur)
				}
				return APIVersionV3, irisCur, status, ct, nil
			}
			if irisCur != "" {
				if saveCache {
					c.setCachedVersion(baseURL, APIVersionV2, irisCur)
				}
				return APIVersionV2, irisCur, status, ct, nil
			}
		}
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		if isLikelyJSON(ct, bodyStr) {
			return APIVersionV3, "", status, ct, fmt.Errorf("iris HTTP %d: %s", status, bodyStr)
		}
	}
	if status == http.StatusNotFound || status == http.StatusMethodNotAllowed || isLikelyHTML(ct, bodyStr) {
		if saveCache {
			c.setCachedVersion(baseURL, APIVersionV2, "")
		}
		return APIVersionV2, "", status, ct, nil
	}
	return APIVersionV2, "", status, ct, fmt.Errorf("iris HTTP %d: %s", status, bodyStr)
}

// ProbeConnection tests reachability, API key authentication, and API version (v2 vs v3) for a workspace.
func (c *Client) ProbeConnection(ctx context.Context, workspace string, overrideBaseURL ...string) ProbeResult {
	started := time.Now()
	wsCtx := WithWorkspace(ctx, workspace)
	baseURL := ""
	useOverride := false
	if len(overrideBaseURL) > 0 && strings.TrimSpace(overrideBaseURL[0]) != "" {
		baseURL = strings.TrimRight(strings.TrimSpace(overrideBaseURL[0]), "/")
		useOverride = baseURL != c.resolveBaseURL(wsCtx)
	} else {
		baseURL = c.resolveBaseURL(wsCtx)
	}
	if c == nil || c.isDry(wsCtx) {
		return ProbeResult{
			OK:          true,
			APIVersion:  APIVersionV2,
			IRISVersion: "sandbox",
			BaseURL:     baseURL,
			LatencyMs:   time.Since(started).Milliseconds(),
		}
	}
	if baseURL == "" {
		return ProbeResult{
			OK:         false,
			APIVersion: APIVersionV2,
			LatencyMs:  time.Since(started).Milliseconds(),
			Error:      "Base URL DFIR-IRIS belum diatur (menu Pengaturan -> Runtime & Integrasi)",
		}
	}
	key := c.resolveAPIKey(wsCtx)
	if key == "" {
		secKey := "iris_api_key"
		switch WorkspaceFromContext(wsCtx) {
		case "soc":
			secKey = "soc_iris_api_key"
		case "poc":
			secKey = "poc_iris_api_key"
		}
		return ProbeResult{
			OK:         false,
			APIVersion: APIVersionV2,
			BaseURL:    baseURL,
			LatencyMs:  time.Since(started).Milliseconds(),
			Error:      secKey + " belum diisi (menu Pengaturan -> Integrasi & Vault)",
		}
	}

	probeCtx, cancel := context.WithTimeout(wsCtx, 6*time.Second)
	defer cancel()

	apiVer, irisVer, status, _, err := c.probeVersionsEndpoint(probeCtx, baseURL, key, !useOverride)
	if err != nil {
		res := ProbeResult{
			OK:          false,
			APIVersion:  apiVer,
			IRISVersion: irisVer,
			BaseURL:     baseURL,
			StatusCode:  status,
			LatencyMs:   time.Since(started).Milliseconds(),
			Error:       err.Error(),
		}
		if status == http.StatusUnauthorized || status == http.StatusForbidden {
			res.Error = fmt.Sprintf("HTTP %d — API Key ditolak DFIR-IRIS (periksa token di Vault tanpa prefix 'Bearer ')", status)
		}
		return res
	}

	if apiVer == APIVersionV3 {
		pingStatus, _, pingRaw, pingErr := c.doRawHTTP(probeCtx, http.MethodGet, baseURL+"/api/v2/ping", key, nil)
		if pingErr != nil {
			return ProbeResult{
				OK:          false,
				APIVersion:  APIVersionV3,
				IRISVersion: irisVer,
				BaseURL:     baseURL,
				LatencyMs:   time.Since(started).Milliseconds(),
				Error:       pingErr.Error(),
			}
		}
		if pingStatus >= 200 && pingStatus < 300 {
			return ProbeResult{
				OK:          true,
				APIVersion:  APIVersionV3,
				IRISVersion: nonEmptyIRISID(irisVer, "3.x"),
				BaseURL:     baseURL,
				StatusCode:  pingStatus,
				LatencyMs:   time.Since(started).Milliseconds(),
			}
		}
		errMsg := fmt.Sprintf("iris HTTP %d: %s", pingStatus, strings.TrimSpace(string(pingRaw)))
		if pingStatus == http.StatusUnauthorized || pingStatus == http.StatusForbidden {
			errMsg = fmt.Sprintf("HTTP %d — API Key ditolak DFIR-IRIS v3 (periksa token di Vault tanpa prefix 'Bearer ')", pingStatus)
		}
		return ProbeResult{
			OK:          false,
			APIVersion:  APIVersionV3,
			IRISVersion: irisVer,
			BaseURL:     baseURL,
			StatusCode:  pingStatus,
			LatencyMs:   time.Since(started).Milliseconds(),
			Error:       errMsg,
		}
	}

	// Verify legacy DFIR-IRIS v2 endpoint
	v2Status, _, v2Raw, v2Err := c.doRawHTTP(probeCtx, http.MethodGet, baseURL+"/manage/cases/filter", key, nil)
	if v2Err != nil {
		return ProbeResult{
			OK:          false,
			APIVersion:  APIVersionV2,
			IRISVersion: irisVer,
			BaseURL:     baseURL,
			LatencyMs:   time.Since(started).Milliseconds(),
			Error:       v2Err.Error(),
		}
	}
	if v2Status >= 200 && v2Status < 300 {
		return ProbeResult{
			OK:          true,
			APIVersion:  APIVersionV2,
			IRISVersion: nonEmptyIRISID(irisVer, "2.x"),
			BaseURL:     baseURL,
			StatusCode:  v2Status,
			LatencyMs:   time.Since(started).Milliseconds(),
		}
	}
	errMsg := fmt.Sprintf("iris HTTP %d: %s", v2Status, strings.TrimSpace(string(v2Raw)))
	if v2Status == http.StatusUnauthorized || v2Status == http.StatusForbidden {
		errMsg = fmt.Sprintf("HTTP %d — API Key ditolak DFIR-IRIS v2 (periksa token di Vault)", v2Status)
	}
	return ProbeResult{
		OK:          false,
		APIVersion:  APIVersionV2,
		IRISVersion: irisVer,
		BaseURL:     baseURL,
		StatusCode:  v2Status,
		LatencyMs:   time.Since(started).Milliseconds(),
		Error:       errMsg,
	}
}

// HasAPIKey reports whether an API key is currently available (from UI secrets or env).
func (c *Client) HasAPIKey(ctx context.Context) bool {
	if c == nil {
		return false
	}
	return c.resolveAPIKey(ctx) != ""
}

// HasAPIKeyForWorkspace reports whether an API key is configured for the specified workspace.
func (c *Client) HasAPIKeyForWorkspace(ctx context.Context, workspace string) bool {
	return c.HasAPIKey(WithWorkspace(ctx, workspace))
}

// CurrentAPIKey returns the resolved API key for health probe or diagnostics.
func (c *Client) CurrentAPIKey(ctx context.Context) string {
	if c == nil {
		return ""
	}
	return c.resolveAPIKey(ctx)
}

// CurrentAPIKeyForWorkspace returns the resolved API key for the given workspace.
func (c *Client) CurrentAPIKeyForWorkspace(ctx context.Context, workspace string) string {
	return c.CurrentAPIKey(WithWorkspace(ctx, workspace))
}

// NormalizeCaseID extracts pure numeric DFIR-IRIS case ID digits from inputs like
// "2955", "#2955", "IRIS #2955", "https://host/case?cid=2955", or v3 URLs like "https://host/case/2955".
func NormalizeCaseID(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	if idx := strings.Index(lower, "cid="); idx >= 0 {
		if parsed, err := url.Parse(s); err == nil {
			if cidQ := strings.TrimSpace(parsed.Query().Get("cid")); cidQ != "" {
				s = cidQ
			}
		} else {
			tail := s[idx+4:]
			if amp := strings.IndexAny(tail, "&#"); amp >= 0 {
				tail = tail[:amp]
			}
			s = tail
		}
	} else if cIdx := strings.Index(lower, "/case/"); cIdx >= 0 {
		tail := s[cIdx+len("/case/"):]
		if cut := strings.IndexAny(tail, "/?#&"); cut >= 0 {
			tail = tail[:cut]
		}
		if strings.TrimSpace(tail) != "" {
			s = tail
		}
	}
	s = strings.TrimLeft(s, "#")
	var digits strings.Builder
	inDigits := false
	for _, r := range s {
		if r >= '0' && r <= '9' {
			digits.WriteRune(r)
			inDigits = true
		} else if inDigits {
			break
		}
	}
	return digits.String()
}

func (c *Client) runWithAutoVersion(ctx context.Context, v2Fn func() error, v3Fn func() error) error {
	if ver, _, ok := c.getCachedVersion(c.resolveBaseURL(ctx)); ok && ver == APIVersionV3 {
		return v3Fn()
	}
	err := v2Fn()
	if err == nil || !shouldRetryAsV3(err) {
		return err
	}
	c.InvalidateVersionCache()
	detVer, _, detErr := c.DetectVersion(ctx)
	if detErr != nil {
		return detErr
	}
	if detVer == APIVersionV3 {
		return v3Fn()
	}
	return err
}

func shouldRetryAsV3(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	if !strings.Contains(s, "http 404:") && !strings.Contains(s, "http 405:") {
		return false
	}
	return strings.Contains(s, "__sveltekit") ||
		strings.Contains(s, "<!doctype html") ||
		strings.Contains(s, "<html") ||
		strings.Contains(s, "not found: /manage/") ||
		strings.Contains(s, "not found: /case/")
}

func isLikelyJSON(ct, body string) bool {
	if strings.Contains(strings.ToLower(ct), "application/json") {
		return true
	}
	trimmed := strings.TrimSpace(body)
	return strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")
}

func isLikelyHTML(ct, body string) bool {
	if strings.Contains(strings.ToLower(ct), "text/html") {
		return true
	}
	trimmed := strings.ToLower(strings.TrimSpace(body))
	return strings.HasPrefix(trimmed, "<!doctype") || strings.HasPrefix(trimmed, "<html") || strings.Contains(trimmed, "__sveltekit")
}

// CreateCase creates a case in DFIR-IRIS and returns its numeric string case ID.
func (c *Client) CreateCase(ctx context.Context, in CreateCaseInput) (string, error) {
	if c.isDry(ctx) {
		id := c.simSeq.Add(1)
		return fmt.Sprintf("%d", id), nil
	}
	var createdID int64
	err := c.runWithAutoVersion(ctx, func() error {
		var resp struct {
			Data struct {
				CaseID int64 `json:"case_id"`
			} `json:"data"`
			CaseID int64 `json:"case_id"`
		}
		if err := c.doJSON(ctx, http.MethodPost, "/manage/cases/add", in, &resp); err != nil {
			return err
		}
		createdID = resp.Data.CaseID
		if createdID <= 0 {
			createdID = resp.CaseID
		}
		return nil
	}, func() error {
		payload := map[string]any{
			"case_name":        nonEmptyIRISID(in.CaseName, "Mecoptera Case"),
			"case_description": nonEmptyIRISID(in.Description, "Diproses otomatis oleh Mecoptera Engine."),
			"case_soc_id":      nonEmptyIRISID(in.CaseSocID, "-"),
			"case_customer_id": in.CustomerID,
		}
		if in.SeverityID > 0 {
			payload["severity_id"] = in.SeverityID
		}
		var resp struct {
			CaseID int64 `json:"case_id"`
			Data   struct {
				CaseID int64 `json:"case_id"`
			} `json:"data"`
		}
		if err := c.doJSON(ctx, http.MethodPost, "/api/v2/cases", payload, &resp); err != nil {
			return err
		}
		createdID = resp.CaseID
		if createdID <= 0 {
			createdID = resp.Data.CaseID
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	if createdID <= 0 {
		return "", fmt.Errorf("iris create case returned empty case_id")
	}
	return fmt.Sprintf("%d", createdID), nil
}

// UpdateCaseSummary updates case summary markdown via IRIS v2 or v3 REST API.
func (c *Client) UpdateCaseSummary(ctx context.Context, caseID, markdown string) error {
	cid := NormalizeCaseID(caseID)
	if c.isDry(ctx) {
		return nil
	}
	if cid == "" {
		return fmt.Errorf("iris case_id tidak valid: %q", caseID)
	}
	cleanMD := strings.ToValidUTF8(strings.ReplaceAll(markdown, "\x00", ""), "")
	if len(strings.TrimSpace(cleanMD)) < 2 {
		cleanMD = nonEmptyIRISID(cleanMD, "--")
	}
	return c.runWithAutoVersion(ctx, func() error {
		return c.doJSON(ctx, http.MethodPost, "/case/summary/update?cid="+cid, map[string]string{
			"case_description": cleanMD,
		}, nil)
	}, func() error {
		return c.doJSON(ctx, http.MethodPut, "/api/v2/cases/"+cid, map[string]string{
			"case_description": cleanMD,
		}, nil)
	})
}

// UpdateCaseMetadata updates case name, severity_id, and optionally status_id (1=FP, 3=TP).
func (c *Client) UpdateCaseMetadata(ctx context.Context, caseID, caseName string, severityID int, statusID ...int) error {
	cid := NormalizeCaseID(caseID)
	if c.isDry(ctx) {
		return nil
	}
	if cid == "" {
		return fmt.Errorf("iris case_id tidak valid: %q", caseID)
	}
	payload := map[string]any{}
	if strings.TrimSpace(caseName) != "" {
		payload["case_name"] = strings.TrimSpace(caseName)
	}
	if severityID > 0 {
		payload["severity_id"] = severityID
	}
	if len(statusID) > 0 && statusID[0] > 0 {
		payload["status_id"] = statusID[0]
	}
	if len(payload) == 0 {
		return nil
	}
	return c.runWithAutoVersion(ctx, func() error {
		return c.doJSON(ctx, http.MethodPost, "/manage/cases/update/"+cid, payload, nil)
	}, func() error {
		return c.doJSON(ctx, http.MethodPut, "/api/v2/cases/"+cid, payload, nil)
	})
}

// GetCaseDetails retrieves current case state from DFIR-IRIS (auto-detecting v2 vs v3).
func (c *Client) GetCaseDetails(ctx context.Context, caseID string) (CaseDetails, error) {
	cid := NormalizeCaseID(caseID)
	if c.isDry(ctx) {
		return CaseDetails{CaseName: "[SANDBOX] Case " + nonEmptyIRISID(cid, caseID), StateName: "Open", CustomerID: 1}, nil
	}
	if cid == "" {
		return CaseDetails{}, fmt.Errorf("iris case_id tidak valid: %q", caseID)
	}
	var out CaseDetails
	err := c.runWithAutoVersion(ctx, func() error {
		var resp struct {
			Data CaseDetails `json:"data"`
		}
		if err := c.doJSON(ctx, http.MethodGet, "/manage/cases/"+cid, nil, &resp); err != nil {
			return err
		}
		out = resp.Data
		return nil
	}, func() error {
		var raw json.RawMessage
		if err := c.doJSON(ctx, http.MethodGet, "/api/v2/cases/"+cid, nil, &raw); err != nil {
			return err
		}
		type v3CasePayload struct {
			CaseID         int64  `json:"case_id"`
			CaseName       string `json:"case_name"`
			CustomerID     int    `json:"customer_id"`
			CaseCustomerID int    `json:"case_customer_id"`
			StateName      string `json:"state_name"`
			StateID        int    `json:"state_id"`
			StatusID       int    `json:"status_id"`
			CloseDate      string `json:"close_date"`
			CaseCustomer   *struct {
				CustomerID int `json:"customer_id"`
			} `json:"case_customer"`
			State *struct {
				StateID   int    `json:"state_id"`
				StateName string `json:"state_name"`
			} `json:"state"`
			Data *struct {
				CaseID         int64  `json:"case_id"`
				CaseName       string `json:"case_name"`
				CustomerID     int    `json:"customer_id"`
				CaseCustomerID int    `json:"case_customer_id"`
				StateName      string `json:"state_name"`
				StateID        int    `json:"state_id"`
				StatusID       int    `json:"status_id"`
				CloseDate      string `json:"close_date"`
				CaseCustomer   *struct {
					CustomerID int `json:"customer_id"`
				} `json:"case_customer"`
				State *struct {
					StateID   int    `json:"state_id"`
					StateName string `json:"state_name"`
				} `json:"state"`
			} `json:"data"`
		}
		var parsed v3CasePayload
		if err := json.Unmarshal(raw, &parsed); err != nil {
			return err
		}
		src := &parsed
		if parsed.CaseID == 0 && parsed.Data != nil {
			src.CaseID = parsed.Data.CaseID
			src.CaseName = parsed.Data.CaseName
			src.CustomerID = parsed.Data.CustomerID
			src.CaseCustomerID = parsed.Data.CaseCustomerID
			src.StateName = parsed.Data.StateName
			src.StateID = parsed.Data.StateID
			src.StatusID = parsed.Data.StatusID
			src.CloseDate = parsed.Data.CloseDate
			src.CaseCustomer = parsed.Data.CaseCustomer
			src.State = parsed.Data.State
		}
		custID := src.CustomerID
		if custID <= 0 {
			custID = src.CaseCustomerID
		}
		if custID <= 0 && src.CaseCustomer != nil {
			custID = src.CaseCustomer.CustomerID
		}
		stateName := strings.TrimSpace(src.StateName)
		stateID := src.StateID
		if src.State != nil {
			if stateName == "" {
				stateName = strings.TrimSpace(src.State.StateName)
			}
			if stateID == 0 {
				stateID = src.State.StateID
			}
		}
		out = CaseDetails{
			CaseID:     src.CaseID,
			CaseName:   src.CaseName,
			CustomerID: custID,
			StateName:  stateName,
			StateID:    stateID,
			StatusID:   src.StatusID,
			CloseDate:  src.CloseDate,
			State:      src.State,
		}
		return nil
	})
	return out, err
}

// CloseCase marks a DFIR-IRIS case classification status (if statusID > 0) and closes the case.
func (c *Client) CloseCase(ctx context.Context, caseID string, statusID int) error {
	cid := NormalizeCaseID(caseID)
	if c.isDry(ctx) {
		return nil
	}
	if cid == "" {
		return fmt.Errorf("iris case_id tidak valid: %q", caseID)
	}
	return c.runWithAutoVersion(ctx, func() error {
		if statusID > 0 {
			_ = c.doJSON(ctx, http.MethodPost, "/manage/cases/update/"+cid, map[string]any{
				"status_id": statusID,
			}, nil)
		}
		if err := c.doJSON(ctx, http.MethodPost, "/manage/cases/close/"+cid, map[string]any{}, nil); err != nil {
			if shouldRetryAsV3(err) {
				return err
			}
			if strings.Contains(err.Error(), "HTTP 404") || strings.Contains(err.Error(), "HTTP 405") {
				return c.doJSON(ctx, http.MethodPost, "/manage/cases/update/"+cid, map[string]any{
					"state_id": 9,
				}, nil)
			}
			return err
		}
		return nil
	}, func() error {
		if statusID > 0 {
			_ = c.doJSON(ctx, http.MethodPut, "/api/v2/cases/"+cid, map[string]any{
				"status_id": statusID,
			}, nil)
		}
		return c.doJSON(ctx, http.MethodPost, "/api/v2/cases/"+cid+"/close", map[string]any{}, nil)
	})
}

// ReopenCase reopens a previously closed DFIR-IRIS case via v2 or v3 REST API.
func (c *Client) ReopenCase(ctx context.Context, caseID string) error {
	cid := NormalizeCaseID(caseID)
	if c.isDry(ctx) {
		return nil
	}
	if cid == "" {
		return fmt.Errorf("iris case_id tidak valid: %q", caseID)
	}
	return c.runWithAutoVersion(ctx, func() error {
		if err := c.doJSON(ctx, http.MethodPost, "/manage/cases/reopen/"+cid, map[string]any{}, nil); err != nil {
			if shouldRetryAsV3(err) {
				return err
			}
			if strings.Contains(err.Error(), "HTTP 404") || strings.Contains(err.Error(), "HTTP 405") {
				return c.doJSON(ctx, http.MethodPost, "/manage/cases/update/"+cid, map[string]any{
					"state_id": 3,
				}, nil)
			}
			return err
		}
		return nil
	}, func() error {
		if err := c.doJSON(ctx, http.MethodPost, "/api/v2/cases/"+cid+"/reopen", map[string]any{}, nil); err != nil {
			if strings.Contains(err.Error(), "HTTP 404") || strings.Contains(err.Error(), "HTTP 405") {
				return c.doJSON(ctx, http.MethodPut, "/api/v2/cases/"+cid, map[string]any{
					"state_id": 3,
				}, nil)
			}
			return err
		}
		return nil
	})
}

// DeleteCase removes an expired DFIR-IRIS case.
func (c *Client) DeleteCase(ctx context.Context, caseID string) error {
	cid := NormalizeCaseID(caseID)
	if c.isDry(ctx) {
		return nil
	}
	if cid == "" {
		return fmt.Errorf("iris case_id tidak valid: %q", caseID)
	}
	return c.runWithAutoVersion(ctx, func() error {
		return c.doJSON(ctx, http.MethodPost, "/manage/cases/delete/"+cid, nil, nil)
	}, func() error {
		return c.doJSON(ctx, http.MethodDelete, "/api/v2/cases/"+cid, nil, nil)
	})
}

// LogTimeline appends an operational timeline event to the DFIR-IRIS case.
func (c *Client) LogTimeline(ctx context.Context, caseID, title, rawDesc string) error {
	cid := NormalizeCaseID(caseID)
	if c.isDry(ctx) {
		return nil
	}
	if cid == "" {
		return fmt.Errorf("iris case_id tidak valid: %q", caseID)
	}
	eventDate := time.Now().In(stats.WIBLocation()).Format("2006-01-02T15:04:05.000")
	return c.runWithAutoVersion(ctx, func() error {
		return c.doJSON(ctx, http.MethodPost, "/case/timeline/events/add?cid="+cid, map[string]any{
			"event_title":            title,
			"event_raw":              rawDesc,
			"event_content":          rawDesc,
			"event_source":           "Mecoptera",
			"event_assets":           []any{},
			"event_iocs":             []any{},
			"event_category_id":      "6",
			"event_in_summary":       true,
			"event_in_graph":         false,
			"event_sync_iocs_assets": false,
			"event_date":             eventDate,
			"event_tz":               "+07:00",
		}, nil)
	}, func() error {
		return c.doJSON(ctx, http.MethodPost, "/api/v2/cases/"+cid+"/events", map[string]any{
			"event_title":            nonEmptyIRISID(title, "Mecoptera Event"),
			"event_raw":              rawDesc,
			"event_content":          rawDesc,
			"event_source":           "Mecoptera",
			"event_assets":           []any{},
			"event_iocs":             []any{},
			"event_category_id":      6,
			"event_in_summary":       true,
			"event_in_graph":         false,
			"event_sync_iocs_assets": false,
			"event_date":             eventDate,
			"event_tz":               "+07:00",
		}, nil)
	})
}

// GetCustomerContacts fetches customer contact email addresses from DFIR-IRIS (auto-detecting v2 vs v3).
func (c *Client) GetCustomerContacts(ctx context.Context, customerID int) ([]string, error) {
	if c == nil || c.isDry(ctx) || customerID <= 0 {
		return nil, nil
	}
	type contactItem struct {
		ContactEmail string `json:"contact_email"`
	}
	var contacts []contactItem
	err := c.runWithAutoVersion(ctx, func() error {
		var resp struct {
			Data struct {
				Contacts []contactItem `json:"contacts"`
			} `json:"data"`
		}
		if err := c.doJSON(ctx, http.MethodGet, fmt.Sprintf("/manage/customers/%d", customerID), nil, &resp); err != nil {
			return err
		}
		contacts = resp.Data.Contacts
		return nil
	}, func() error {
		var raw json.RawMessage
		if err := c.doJSON(ctx, http.MethodGet, fmt.Sprintf("/api/v2/manage/customers/%d/contacts", customerID), nil, &raw); err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &contacts); err == nil {
			return nil
		}
		var wrapped struct {
			Data []contactItem `json:"data"`
		}
		if err := json.Unmarshal(raw, &wrapped); err != nil {
			return err
		}
		contacts = wrapped.Data
		return nil
	})
	if err != nil {
		return nil, err
	}
	seen := map[string]struct{}{}
	out := make([]string, 0, len(contacts))
	for _, ct := range contacts {
		email := strings.TrimSpace(ct.ContactEmail)
		if email == "" || !strings.Contains(email, "@") {
			continue
		}
		lower := strings.ToLower(email)
		if _, ok := seen[lower]; ok {
			continue
		}
		seen[lower] = struct{}{}
		out = append(out, email)
	}
	return out, nil
}

func (c *Client) doRawHTTP(ctx context.Context, method, fullURL, key string, body any) (int, string, []byte, error) {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, "", nil, err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, reader)
	if err != nil {
		return 0, "", nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	client := c.httpClient
	if !c.resolveVerifyTLS(ctx) && c.insecureClient != nil {
		client = c.insecureClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", nil, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return resp.StatusCode, resp.Header.Get("Content-Type"), nil, err
	}
	return resp.StatusCode, resp.Header.Get("Content-Type"), raw, nil
}

func (c *Client) doJSON(ctx context.Context, method, path string, body any, dst any) error {
	baseURL := c.resolveBaseURL(ctx)
	if baseURL == "" {
		return fmt.Errorf("iris base URL empty")
	}
	ws := WorkspaceFromContext(ctx)
	key := c.resolveAPIKey(ctx)
	if !c.isDry(ctx) && key == "" {
		switch ws {
		case "soc":
			return fmt.Errorf("SOC_IRIS_API_KEY belum dikonfigurasi (isi secret soc_iris_api_key di menu Pengaturan)")
		case "poc":
			return fmt.Errorf("POC_IRIS_API_KEY belum dikonfigurasi (isi secret poc_iris_api_key di menu Pengaturan)")
		default:
			return fmt.Errorf("IRIS_API_KEY belum dikonfigurasi (isi secret iris_api_key di menu Pengaturan)")
		}
	}
	status, _, raw, err := c.doRawHTTP(ctx, method, baseURL+path, key, body)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("iris HTTP %d: %s", status, strings.TrimSpace(string(raw)))
	}
	if dst != nil && len(raw) > 0 {
		return json.Unmarshal(raw, dst)
	}
	return nil
}

func nonEmptyIRISID(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
