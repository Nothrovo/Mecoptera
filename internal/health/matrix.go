package health

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/HETSHI-PLAY/diptera/internal/ai"
	"github.com/HETSHI-PLAY/diptera/internal/config"
	"github.com/HETSHI-PLAY/diptera/internal/db"
	"github.com/HETSHI-PLAY/diptera/internal/delivery"
	"github.com/HETSHI-PLAY/diptera/internal/enrich"
	"github.com/HETSHI-PLAY/diptera/internal/iris"
	"github.com/HETSHI-PLAY/diptera/internal/secrets"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ServiceHealth represents the live status and latency of one infrastructure dependency.
type ServiceHealth struct {
	Service   string `json:"service"`
	Label     string `json:"label"`
	Category  string `json:"category"` // core | gpu | integration | security
	Status    string `json:"status"`   // ok | degraded | unreachable | sandbox | unconfigured
	LatencyMS int64  `json:"latencyMs"`
	Target    string `json:"target,omitempty"`
	Details   string `json:"details,omitempty"`
}

// MatrixReport aggregates parallel connectivity checks across Diptera services.
type MatrixReport struct {
	CheckedAt time.Time       `json:"checkedAt"`
	Overall   string          `json:"overall"` // ok | degraded
	Services  []ServiceHealth `json:"services"`
}

// Checker executes concurrent health probes against configured services.
type Checker struct {
	pool       *pgxpool.Pool
	db         *db.Router
	cfg        config.Config
	sandboxFn  func() bool
	iris       *iris.Client
	enricher   *enrich.Enricher
	secrets    *secrets.Store
	ollama     *ai.OllamaClient
	oauth      *delivery.GoogleOAuthManager
	httpClient *http.Client
}

// SetDBRouter wires a multi-database router so PingAll checks Core, ASOC, SOC, and POC DBs.
func (c *Checker) SetDBRouter(r *db.Router) {
	if c != nil && r != nil {
		c.db = r
		if c.pool == nil {
			c.pool = r.Core()
		}
	}
}

// SetSandboxResolver wires a dynamic global sandbox lookup.
func (c *Checker) SetSandboxResolver(fn func() bool) {
	if c != nil {
		c.sandboxFn = fn
	}
}

// SetIRISClient wires the DFIR-IRIS client so health probes verify dynamic API keys.
func (c *Checker) SetIRISClient(ic *iris.Client) {
	if c != nil {
		c.iris = ic
	}
}

// SetEnricher wires the Enricher for Plecoptera CTI connectivity checks.
func (c *Checker) SetEnricher(e *enrich.Enricher) {
	if c != nil {
		c.enricher = e
	}
}

// SetSecrets wires the encrypted secret store for non-secret EXISTS readiness checks.
func (c *Checker) SetSecrets(s *secrets.Store) {
	if c != nil {
		c.secrets = s
	}
}

func (c *Checker) isSandbox() bool {
	if c != nil && c.sandboxFn != nil {
		return c.sandboxFn()
	}
	if c != nil {
		return c.cfg.SandboxMode
	}
	return true
}

// NewChecker initializes a Health Matrix Checker.
func NewChecker(
	pool *pgxpool.Pool,
	cfg config.Config,
	ollama *ai.OllamaClient,
	oauth *delivery.GoogleOAuthManager,
) *Checker {
	if ollama == nil {
		ollama = ai.NewOllamaClient(4 * time.Second)
	}
	return &Checker{
		pool:   pool,
		cfg:    cfg,
		ollama: ollama,
		oauth:  oauth,
		httpClient: &http.Client{
			Timeout: 3 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: !cfg.IRISVerifyTLS},
			},
		},
	}
}

// CheckAll runs all infrastructure probes concurrently with bounded 3s timeouts.
func (c *Checker) CheckAll(ctx context.Context) MatrixReport {
	type gpuSpec struct {
		id, name, baseURL string
	}
	gpus := []gpuSpec{}
	if c.pool != nil {
		rows, err := c.pool.Query(ctx, `SELECT id, name, base_url FROM gpu_hosts WHERE is_active = TRUE ORDER BY is_default DESC, id ASC`)
		if err == nil {
			for rows.Next() {
				var g gpuSpec
				if rows.Scan(&g.id, &g.name, &g.baseURL) == nil {
					gpus = append(gpus, g)
				}
			}
			rows.Close()
		}
	}
	if len(gpus) == 0 {
		if c.cfg.A30OllamaURL != "" {
			gpus = append(gpus, gpuSpec{id: "a30", name: "GPU A30", baseURL: c.cfg.A30OllamaURL})
		}
		if c.cfg.GTXOllamaURL != "" {
			gpus = append(gpus, gpuSpec{id: "gtx", name: "GPU GTX", baseURL: c.cfg.GTXOllamaURL})
		}
	}

	gotenbergURL := c.cfg.GotenbergURL
	ipIntelURL := c.cfg.IPIntelURL
	neuropteraURL := c.cfg.NeuropteraURL
	plecopteraURL := c.cfg.PlecopteraAPIURL
	irisBaseURL := c.cfg.IRISBaseURL
	socIrisBaseURL := c.cfg.SOCIRISBaseURL
	pocIrisBaseURL := c.cfg.POCIRISBaseURL
	wazuhURL := c.cfg.WazuhIndexerURL

	if c.pool != nil {
		var rtRaw []byte
		if err := c.pool.QueryRow(ctx, `SELECT value_json FROM pipeline_configs WHERE key = 'runtime'`).Scan(&rtRaw); err == nil && len(rtRaw) > 0 {
			var rt struct {
				GotenbergURL            string `json:"gotenbergUrl"`
				IPIntelURL              string `json:"ipIntelUrl"`
				NeuropteraBaseURL       string `json:"neuropteraBaseUrl"`
				LegacyNeuropetraBaseURL string `json:"neuropetraBaseUrl"`
				PlecopteraAPIURL        string `json:"plecopteraApiUrl"`
				IRISBaseURL             string `json:"irisBaseUrl"`
				SOCIRISBaseURL          string `json:"socIrisBaseUrl"`
				POCIRISBaseURL          string `json:"pocIrisBaseUrl"`
			}
			if json.Unmarshal(rtRaw, &rt) == nil {
				if v := strings.TrimRight(strings.TrimSpace(rt.GotenbergURL), "/"); v != "" {
					gotenbergURL = v
				}
				if v := strings.TrimRight(strings.TrimSpace(rt.IPIntelURL), "/"); v != "" {
					ipIntelURL = v
				}
				if v := strings.TrimRight(strings.TrimSpace(rt.NeuropteraBaseURL), "/"); v != "" {
					neuropteraURL = v
				} else if v := strings.TrimRight(strings.TrimSpace(rt.LegacyNeuropetraBaseURL), "/"); v != "" {
					neuropteraURL = v
				}
				if v := strings.TrimRight(strings.TrimSpace(rt.PlecopteraAPIURL), "/"); v != "" {
					plecopteraURL = v
				}
				if v := strings.TrimRight(strings.TrimSpace(rt.IRISBaseURL), "/"); v != "" {
					irisBaseURL = v
				}
				if v := strings.TrimRight(strings.TrimSpace(rt.SOCIRISBaseURL), "/"); v != "" {
					socIrisBaseURL = v
				}
				if v := strings.TrimRight(strings.TrimSpace(rt.POCIRISBaseURL), "/"); v != "" {
					pocIrisBaseURL = v
				}
			}
		}

		var wzRaw []byte
		if err := c.pool.QueryRow(ctx, `SELECT value_json FROM pipeline_configs WHERE key = 'wazuh_config'`).Scan(&wzRaw); err == nil && len(wzRaw) > 0 {
			var wz struct {
				IndexerURL string `json:"indexerUrl"`
			}
			if json.Unmarshal(wzRaw, &wz) == nil {
				if v := strings.TrimRight(strings.TrimSpace(wz.IndexerURL), "/"); v != "" {
					wazuhURL = v
				}
			}
		}
	}

	var mu sync.Mutex
	var results []ServiceHealth
	var wg sync.WaitGroup

	add := func(h ServiceHealth) {
		mu.Lock()
		results = append(results, h)
		mu.Unlock()
	}

	// 1. PostgreSQL
	wg.Add(1)
	go func() {
		defer wg.Done()
		start := time.Now()
		if c.pool == nil {
			add(ServiceHealth{Service: "postgres", Label: "PostgreSQL Database", Category: "core", Status: "unconfigured", Details: "Pool nil"})
			return
		}
		pCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		if c.db != nil {
			if err := c.db.PingAll(pCtx); err != nil {
				add(ServiceHealth{Service: "postgres", Label: "PostgreSQL Database", Category: "core", Status: "unreachable", LatencyMS: time.Since(start).Milliseconds(), Details: err.Error()})
				return
			}
			details := "Connected"
			if c.db.MultiDB {
				details = "Connected (core + asoc + soc + poc)"
			}
			add(ServiceHealth{Service: "postgres", Label: "PostgreSQL Database", Category: "core", Status: "ok", LatencyMS: time.Since(start).Milliseconds(), Details: details})
			return
		}
		if err := c.pool.Ping(pCtx); err != nil {
			add(ServiceHealth{Service: "postgres", Label: "PostgreSQL Database", Category: "core", Status: "unreachable", LatencyMS: time.Since(start).Milliseconds(), Details: err.Error()})
			return
		}
		add(ServiceHealth{Service: "postgres", Label: "PostgreSQL Database", Category: "core", Status: "ok", LatencyMS: time.Since(start).Milliseconds(), Details: "Connected"})
	}()

	// 2. GPU Ollama Nodes
	for _, g := range gpus {
		wg.Add(1)
		go func(spec gpuSpec) {
			defer wg.Done()
			start := time.Now()
			pCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			disc := c.ollama.DiscoverModels(pCtx, spec.id, spec.baseURL)
			if !disc.Reachable {
				add(ServiceHealth{
					Service:   "gpu_" + spec.id,
					Label:     spec.name,
					Category:  "gpu",
					Status:    "unreachable",
					LatencyMS: time.Since(start).Milliseconds(),
					Target:    spec.baseURL,
					Details:   disc.Error,
				})
				return
			}
			add(ServiceHealth{
				Service:   "gpu_" + spec.id,
				Label:     spec.name,
				Category:  "gpu",
				Status:    "ok",
				LatencyMS: time.Since(start).Milliseconds(),
				Target:    spec.baseURL,
				Details:   fmt.Sprintf("%d models installed, %d loaded", len(disc.Models), len(disc.LoadedVRAM)),
			})
		}(g)
	}

	// 3. Gotenberg Chromium
	wg.Add(1)
	go func() {
		defer wg.Done()
		add(c.probeHTTP(ctx, "gotenberg", "Gotenberg PDF Engine", "integration", gotenbergURL, "/health", false))
	}()

	// 4. Plecoptera CTI (primary threat intelligence)
	plecopteraReady := false
	if strings.TrimSpace(plecopteraURL) != "" {
		hasKey := strings.TrimSpace(c.cfg.PlecopteraAPIKey) != ""
		if !hasKey && c.pool != nil {
			var exists bool
			if err := c.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM encrypted_secrets WHERE key = 'plecoptera_api_key')`).Scan(&exists); err == nil && exists {
				hasKey = true
			}
		}
		plecopteraReady = hasKey
		wg.Add(1)
		go func(rawURL string, keyReady bool) {
			defer wg.Done()
			base := strings.TrimRight(strings.TrimSpace(rawURL), "/")
			apiBase := base
			if !strings.HasSuffix(strings.ToLower(apiBase), "/api/v1") {
				apiBase += "/api/v1"
			}
			h := c.probeHTTP(ctx, "plecoptera", "Plecoptera CTI (:8000)", "security", apiBase, "/health", false)
			if h.Status == "ok" && !keyReady {
				h.Status = "degraded"
				h.Details = "Service aktif; plecoptera_api_key belum diisi di Pengaturan -> Encrypted Secrets"
			}
			h.Target = base
			add(h)
		}(plecopteraURL, hasKey)
	} else {
		add(ServiceHealth{Service: "plecoptera", Label: "Plecoptera CTI (:8000)", Category: "security", Status: "unconfigured", Details: "Plecoptera API URL belum diatur"})
	}

	// 4b. Legacy IP-Intel Sidecar (only probed if URL is set or Plecoptera is not active)
	if strings.TrimSpace(ipIntelURL) != "" || !plecopteraReady {
		wg.Add(1)
		go func() {
			defer wg.Done()
			add(c.probeHTTP(ctx, "ip_intel", "IP-Intel Sidecar (:8899)", "security", ipIntelURL, "/health", true))
		}()
	}

	// 5. Legacy Neuroptera UI / API (only probed if URL is set or Plecoptera is not active)
	if strings.TrimSpace(neuropteraURL) != "" || !plecopteraReady {
		wg.Add(1)
		go func() {
			defer wg.Done()
			add(c.probeHTTP(ctx, "neuroptera", "Neuroptera Threat Intel", "security", neuropteraURL, "/", false))
		}()
	}

	// 6. DFIR-IRIS (ASOC, SOC & POC separate instances)
	for _, irisSpec := range []struct {
		ws, service, label, target, secretKey string
	}{
		{ws: "asoc", service: "dfir_iris_asoc", label: "DFIR-IRIS ASOC", target: irisBaseURL, secretKey: "iris_api_key"},
		{ws: "soc", service: "dfir_iris_soc", label: "DFIR-IRIS SOC", target: socIrisBaseURL, secretKey: "soc_iris_api_key"},
		{ws: "poc", service: "dfir_iris_poc", label: "DFIR-IRIS POC", target: pocIrisBaseURL, secretKey: "poc_iris_api_key"},
	} {
		wg.Add(1)
		go func(ws, svcID, lbl, base, secKey string) {
			defer wg.Done()
			if c.isSandbox() {
				add(ServiceHealth{
					Service:  svcID,
					Label:    lbl,
					Category: "security",
					Status:   "sandbox",
					Target:   base,
					Details:  "SANDBOX_MODE aktif (eksekusi write/delete disimulasikan)",
				})
				return
			}
			if strings.TrimSpace(base) == "" {
				add(ServiceHealth{
					Service:  svcID,
					Label:    lbl,
					Category: "security",
					Status:   "unconfigured",
					Details:  "Base URL belum diatur (menu Pengaturan -> Workspace & Runtime)",
				})
				return
			}
			if c.iris != nil && !c.iris.HasAPIKeyForWorkspace(ctx, ws) {
				add(ServiceHealth{
					Service:  svcID,
					Label:    lbl,
					Category: "security",
					Status:   "unconfigured",
					Target:   base,
					Details:  secKey + " belum diisi (menu Pengaturan -> Encrypted Secrets)",
				})
				return
			}
			if c.iris != nil {
				res := c.iris.ProbeConnection(ctx, ws, base)
				status := "unreachable"
				details := res.Error
				if res.OK {
					status = "ok"
					verLabel := strings.ToUpper(string(res.APIVersion))
					if strings.TrimSpace(res.IRISVersion) != "" {
						details = fmt.Sprintf("Terhubung — DFIR-IRIS %s (%s)", verLabel, res.IRISVersion)
					} else {
						details = fmt.Sprintf("Terhubung — DFIR-IRIS %s", verLabel)
					}
				} else if res.StatusCode > 0 {
					status = "degraded"
				}
				add(ServiceHealth{
					Service:   svcID,
					Label:     lbl,
					Category:  "security",
					Status:    status,
					LatencyMS: res.LatencyMs,
					Target:    base,
					Details:   details,
				})
				return
			}
			add(c.probeHTTPWithHeaders(ctx, svcID, lbl, "security", base, "/manage/cases/filter", false, nil))
		}(irisSpec.ws, irisSpec.service, irisSpec.label, irisSpec.target, irisSpec.secretKey)
	}

	// 7. Google OAuth2
	wg.Add(1)
	go func() {
		defer wg.Done()
		if c.oauth == nil {
			add(ServiceHealth{Service: "google_oauth", Label: "Google Workspace OAuth2", Category: "integration", Status: "unconfigured"})
			return
		}
		st := c.oauth.Status(ctx)
		if !st.Configured {
			add(ServiceHealth{Service: "google_oauth", Label: "Google Workspace OAuth2", Category: "integration", Status: "unconfigured", Details: "Client OAuth2 belum diatur"})
			return
		}
		if !st.Connected {
			add(ServiceHealth{Service: "google_oauth", Label: "Google Workspace OAuth2", Category: "integration", Status: "degraded", Details: "Client siap; akun belum terhubung"})
			return
		}
		add(ServiceHealth{Service: "google_oauth", Label: "Google Workspace OAuth2", Category: "integration", Status: "ok", Details: "Connected as " + st.AccountEmail})
	}()

	// 8. Wazuh Indexer
	wg.Add(1)
	go func() {
		defer wg.Done()
		if strings.TrimSpace(wazuhURL) == "" {
			add(ServiceHealth{Service: "wazuh_indexer", Label: "Wazuh OpenSearch Indexer", Category: "security", Status: "unconfigured", Details: "Wazuh Indexer URL belum diatur"})
			return
		}
		add(c.probeHTTP(ctx, "wazuh_indexer", "Wazuh OpenSearch Indexer", "security", wazuhURL, "/", true))
	}()

	// 9. Vault Secrets Readiness (SMTP ASOC/SOC & Telegram, non-secret EXISTS check)
	if c.pool != nil {
		for _, spec := range []struct {
			key, service, label string
		}{
			{key: "smtp_config", service: "smtp_vault", label: "SMTP Email ASOC"},
			{key: "soc_smtp_config", service: "soc_smtp_vault", label: "SMTP Email SOC"},
			{key: "telegram_config", service: "telegram_vault", label: "Telegram Bot Notifikasi"},
		} {
			wg.Add(1)
			go func(k, svcID, lbl string) {
				defer wg.Done()
				var exists bool
				if err := c.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM encrypted_secrets WHERE key = $1)`, k).Scan(&exists); err == nil && exists {
					add(ServiceHealth{Service: svcID, Label: lbl, Category: "integration", Status: "ok", Target: "Encrypted Vault", Details: "Konfigurasi tersimpan terenkripsi"})
					return
				}
				add(ServiceHealth{Service: svcID, Label: lbl, Category: "integration", Status: "unconfigured", Target: "Encrypted Vault", Details: k + " belum diisi di Pengaturan -> Encrypted Secrets"})
			}(spec.key, spec.service, spec.label)
		}
	}

	wg.Wait()

	sort.Slice(results, func(i, j int) bool {
		if results[i].Category != results[j].Category {
			return results[i].Category < results[j].Category
		}
		return results[i].Service < results[j].Service
	})

	overall := "ok"
	for _, r := range results {
		if r.Status == "unreachable" || r.Status == "degraded" {
			overall = "degraded"
			break
		}
	}

	return MatrixReport{
		CheckedAt: time.Now().UTC(),
		Overall:   overall,
		Services:  results,
	}
}

func (c *Checker) probeHTTP(ctx context.Context, key, label, category, baseURL, path string, accept4xx bool) ServiceHealth {
	return c.probeHTTPWithHeaders(ctx, key, label, category, baseURL, path, accept4xx, nil)
}

func (c *Checker) probeHTTPWithHeaders(ctx context.Context, key, label, category, baseURL, path string, accept4xx bool, headers map[string]string) ServiceHealth {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		return ServiceHealth{Service: key, Label: label, Category: category, Status: "unconfigured"}
	}
	start := time.Now()
	pCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(pCtx, http.MethodGet, base+path, nil)
	if err != nil {
		return ServiceHealth{Service: key, Label: label, Category: category, Status: "unreachable", Target: base, Details: err.Error()}
	}
	for hk, hv := range headers {
		req.Header.Set(hk, hv)
	}
	resp, err := c.httpClient.Do(req)
	lat := time.Since(start).Milliseconds()
	if err != nil {
		return ServiceHealth{Service: key, Label: label, Category: category, Status: "unreachable", LatencyMS: lat, Target: base, Details: err.Error()}
	}
	_ = resp.Body.Close()

	ok := resp.StatusCode < 500 && (accept4xx || resp.StatusCode < 400)
	if !ok {
		return ServiceHealth{
			Service:   key,
			Label:     label,
			Category:  category,
			Status:    "degraded",
			LatencyMS: lat,
			Target:    base,
			Details:   fmt.Sprintf("HTTP %d", resp.StatusCode),
		}
	}
	return ServiceHealth{
		Service:   key,
		Label:     label,
		Category:  category,
		Status:    "ok",
		LatencyMS: lat,
		Target:    base,
		Details:   fmt.Sprintf("HTTP %d", resp.StatusCode),
	}
}
