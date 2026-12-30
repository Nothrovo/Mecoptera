package api

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/HETSHI-PLAY/diptera/internal/audit"
	"github.com/HETSHI-PLAY/diptera/internal/auth"
	"github.com/HETSHI-PLAY/diptera/internal/db"
	"github.com/HETSHI-PLAY/diptera/internal/socfeed"
	"github.com/go-chi/chi/v5"
)

const maxPromoteBatchSize = 50

func currentSocFeedStatus(ctx context.Context, deps Dependencies) socfeed.SyncStatus {
	if deps.SocFeedSyncer != nil {
		return deps.SocFeedSyncer.Status()
	}
	cfg := socfeed.LoadConfig(ctx, deps.Pool, deps.Secrets, deps.Config, false)
	return socfeed.SyncStatus{
		Enabled:    cfg.Enabled,
		Configured: strings.TrimSpace(cfg.BaseURL) != "" && cfg.HasAPIKey,
	}
}

func handleSocFeedGetConfig(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cfg := socfeed.LoadConfig(r.Context(), deps.Pool, deps.Secrets, deps.Config, false)
		cfg.APIKey = ""
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":     true,
			"config": cfg,
			"sync":   currentSocFeedStatus(r.Context(), deps),
		})
	}
}

func handleSocFeedSaveConfig(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) || deps.Studio == nil {
			return
		}
		var rawIn struct {
			socfeed.Config
			ClearAPIKey bool `json:"clearApiKey"`
		}
		if err := decodeJSON(w, r, &rawIn, defaultMaxBodyBytes); err != nil {
			writeError(w, err)
			return
		}
		in := rawIn.Config
		if strings.TrimSpace(in.BaseURL) != "" {
			cleanURL, err := socfeed.ValidateBaseURL(in.BaseURL)
			if err != nil {
				writeError(w, &auth.APIError{Status: http.StatusBadRequest, Message: err.Error()})
				return
			}
			in.BaseURL = cleanURL
		} else if in.Enabled {
			writeError(w, &auth.APIError{Status: http.StatusBadRequest, Message: "baseUrl wajib diisi saat SOC Feed diaktifkan"})
			return
		}
		if in.TimeoutSeconds <= 0 {
			in.TimeoutSeconds = 30
		}
		if in.SyncIntervalSeconds <= 0 {
			in.SyncIntervalSeconds = 15
		}
		in.InitialLookbackHours = socfeed.ClampLookbackHours(in.InitialLookbackHours)
		if in.DefaultSampleLimit <= 0 {
			in.DefaultSampleLimit = 50
		} else if in.DefaultSampleLimit > 200 {
			in.DefaultSampleLimit = 200
		}
		if strings.TrimSpace(in.DefaultGPUProfile) == "" {
			in.DefaultGPUProfile = "a30"
		}
		if in.TenantMappings == nil {
			in.TenantMappings = []socfeed.TenantMapping{}
		}

		user := auth.UserFromContext(r.Context())
		prevCfg := socfeed.LoadConfig(r.Context(), deps.Pool, deps.Secrets, deps.Config, false)
		apiKey := strings.TrimSpace(in.APIKey)
		in.APIKey = ""
		in.HasAPIKey = false

		if apiKey != "" && deps.Secrets != nil {
			if err := deps.Secrets.Set(r.Context(), socfeed.SecretKeyAPIKey, apiKey, "Upstream SOC Feed Export API Key", user.DisplayName); err != nil {
				writeError(w, err)
				return
			}
		} else if rawIn.ClearAPIKey && deps.Secrets != nil {
			if err := deps.Secrets.Delete(r.Context(), socfeed.SecretKeyAPIKey); err != nil {
				writeError(w, err)
				return
			}
		}

		if _, err := deps.Studio.UpdatePipelineConfig(r.Context(), socfeed.ConfigKey, in, user.DisplayName); err != nil {
			writeError(w, err)
			return
		}
		if deps.Pool != nil && !strings.EqualFold(strings.TrimRight(strings.TrimSpace(prevCfg.BaseURL), "/"), strings.TrimRight(strings.TrimSpace(in.BaseURL), "/")) {
			_ = socfeed.ResetCursor(r.Context(), deps.Pool, "dedup")
		}
		if deps.Audit != nil {
			_ = deps.Audit.Record(r.Context(), audit.Entry{
				ActorID:      user.ID,
				ActorName:    user.DisplayName,
				Action:       "soc_feed.config_updated",
				ResourceType: "pipeline_config",
				ResourceID:   socfeed.ConfigKey,
				After: map[string]any{
					"enabled":              in.Enabled,
					"baseUrl":              in.BaseURL,
					"verifyTls":            in.VerifyTLS,
					"timeoutSeconds":       in.TimeoutSeconds,
					"syncIntervalSeconds":  in.SyncIntervalSeconds,
					"initialLookbackHours": in.InitialLookbackHours,
					"tenantMappings":       len(in.TenantMappings),
					"clearApiKey":          rawIn.ClearAPIKey,
				},
				IPAddress: clientIP(r, deps.Config.TrustProxy),
			})
		}
		if !rawIn.ClearAPIKey {
			in.HasAPIKey = apiKey != "" || socfeed.LoadAPIKey(r.Context(), deps.Secrets, deps.Config) != ""
		} else {
			in.HasAPIKey = apiKey != "" || strings.TrimSpace(deps.Config.SocFeedAPIKey) != ""
		}
		if deps.SocFeedSyncer != nil {
			deps.SocFeedSyncer.Resume()
			deps.SocFeedSyncer.RefreshConfigStatus(in)
			deps.SocFeedSyncer.Kick()
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":     true,
			"config": in,
			"sync":   currentSocFeedStatus(r.Context(), deps),
		})
	}
}

func sameURLOrigin(a, b string) bool {
	ca, errA := socfeed.ValidateBaseURL(a)
	cb, errB := socfeed.ValidateBaseURL(b)
	if errA != nil || errB != nil {
		return false
	}
	ua, errA := url.Parse(ca)
	ub, errB := url.Parse(cb)
	if errA != nil || errB != nil {
		return false
	}
	return strings.EqualFold(ua.Scheme, ub.Scheme) && strings.EqualFold(ua.Host, ub.Host)
}

func handleSocFeedTest(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Config socfeed.ConfigOverride `json:"config"`
		}
		_ = decodeJSON(w, r, &body, defaultMaxBodyBytes)
		base := socfeed.LoadConfig(r.Context(), deps.Pool, deps.Secrets, deps.Config, true)
		merged := socfeed.MergeConfig(base, body.Config)

		// Never forward the stored Vault API key to a different origin during override testing.
		if strings.TrimSpace(body.Config.BaseURL) != "" && strings.TrimSpace(body.Config.APIKey) == "" && !sameURLOrigin(base.BaseURL, merged.BaseURL) {
			merged.APIKey = ""
			merged.HasAPIKey = false
		}

		client, err := socfeed.NewClient(merged)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		summary, err := client.TestConnection(r.Context())
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if deps.SocFeedSyncer != nil && strings.TrimSpace(body.Config.BaseURL) == "" {
			deps.SocFeedSyncer.SetSummary(summary)
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "summary": summary})
	}
}

func handleSocFeedSync(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) {
			return
		}
		if deps.SocFeedSyncer == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "SOC Feed syncer belum aktif"})
			return
		}
		var req struct {
			ResetCursor bool `json:"resetCursor"`
		}
		_ = decodeJSON(w, r, &req, defaultMaxBodyBytes)
		cfg := socfeed.LoadConfig(r.Context(), deps.Pool, deps.Secrets, deps.Config, true)
		if strings.TrimSpace(cfg.BaseURL) == "" || strings.TrimSpace(cfg.APIKey) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "SOC_FEED_BASE_URL dan SOC_FEED_API_KEY wajib dikonfigurasi"})
			return
		}
		if req.ResetCursor && deps.Pool != nil {
			_ = socfeed.ResetCursor(r.Context(), deps.Pool, "dedup")
		}
		deps.SocFeedSyncer.Resume()
		st, err := deps.SocFeedSyncer.SyncNow(r.Context())
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error(), "sync": st})
			return
		}
		if st.HasMore && !st.Stopped {
			deps.SocFeedSyncer.TriggerCatchup()
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sync": st})
	}
}

func handleSocFeedStopSync(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if deps.SocFeedSyncer == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "SOC Feed syncer belum aktif"})
			return
		}
		st := deps.SocFeedSyncer.StopSync()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sync": st})
	}
}

func parseOptionalSocFeedTime(raw string, isEnd bool) *time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	t, ok := db.ParseFlexibleWIBTime(s)
	if !ok {
		return nil
	}
	if isEnd && len(s) == 16 && strings.HasSuffix(s, ":59") {
		t = t.Add(59*time.Second + 999999999*time.Nanosecond)
	}
	utc := t.UTC()
	return &utc
}

func parseOptionalInt(raw string) *int {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return nil
	}
	return &n
}

func parseOptionalInt64(raw string) *int64 {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return nil
	}
	return &n
}

func parseOptionalBool(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	return s == "1" || s == "true" || s == "yes"
}

func sharedHistoricalCache(deps Dependencies) *socfeed.HistoricalCache {
	if deps.SocFeedSyncer != nil {
		return deps.SocFeedSyncer.HistoricalCache()
	}
	return nil
}

func lookupClusterWithFallback(ctx context.Context, deps Dependencies, aggID string) (*socfeed.ClusterRecord, error) {
	cluster, err := socfeed.GetClusterByID(ctx, deps.Pool, aggID)
	if err != nil {
		return nil, err
	}
	if cluster != nil {
		return cluster, nil
	}
	if deps.SocFeedSyncer != nil {
		if hist := deps.SocFeedSyncer.LookupHistoricalCluster(aggID); hist != nil {
			return hist, nil
		}
	}
	return nil, nil
}

func handleSocFeedListExcludes(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) {
			return
		}
		rules, err := socfeed.LoadExcludeRules(r.Context(), deps.Pool)
		if err != nil {
			writeError(w, err)
			return
		}
		ws := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("workspace")))
		if ws != "" && ws != "all" {
			ws = db.NormalizeWorkspace(ws)
			filtered := make([]socfeed.ExcludeRule, 0, len(rules))
			for _, rule := range rules {
				rw := strings.ToLower(strings.TrimSpace(rule.Workspace))
				if rw == "" || rw == "all" || rw == ws {
					filtered = append(filtered, rule)
				}
			}
			rules = filtered
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":    true,
			"rules": rules,
		})
	}
}

func handleSocFeedSaveExcludes(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) {
			return
		}
		var req struct {
			Workspace string                `json:"workspace"`
			Rules     []socfeed.ExcludeRule `json:"rules"`
		}
		if err := decodeJSON(w, r, &req, defaultMaxBodyBytes); err != nil {
			writeError(w, err)
			return
		}
		// Validate every incoming rule DQL before merging & saving.
		for i, rule := range req.Rules {
			if _, err := socfeed.ParseDQL(rule.DQL); err != nil {
				label := strings.TrimSpace(rule.Name)
				if label == "" {
					label = "#" + strconv.Itoa(i+1)
				}
				writeError(w, &auth.APIError{
					Status:  http.StatusBadRequest,
					Message: "Sintaks DQL tidak valid pada rule " + label + ": " + err.Error(),
				})
				return
			}
		}

		user := auth.UserFromContext(r.Context())
		wsFilter := strings.ToLower(strings.TrimSpace(req.Workspace))
		var finalRules []socfeed.ExcludeRule
		if wsFilter != "" && wsFilter != "all" {
			wsFilter = db.NormalizeWorkspace(wsFilter)
			existing, err := socfeed.LoadExcludeRules(r.Context(), deps.Pool)
			if err != nil {
				writeError(w, err)
				return
			}
			for _, old := range existing {
				ow := strings.ToLower(strings.TrimSpace(old.Workspace))
				if ow != wsFilter && ow != "all" {
					finalRules = append(finalRules, old)
				}
			}
			for _, incoming := range req.Rules {
				if strings.ToLower(strings.TrimSpace(incoming.Workspace)) != "all" {
					incoming.Workspace = wsFilter
				}
				finalRules = append(finalRules, incoming)
			}
		} else {
			finalRules = req.Rules
		}

		if err := socfeed.SaveExcludeRules(r.Context(), deps.Pool, finalRules, user.DisplayName); err != nil {
			writeError(w, &auth.APIError{Status: http.StatusBadRequest, Message: err.Error()})
			return
		}
		if deps.Audit != nil {
			_ = deps.Audit.Record(r.Context(), audit.Entry{
				ActorID:      user.ID,
				ActorName:    user.DisplayName,
				Action:       "soc_feed.excludes_updated",
				ResourceType: "pipeline_config",
				ResourceID:   socfeed.ExcludeRulesConfigKey,
				After: map[string]any{
					"workspace": wsFilter,
					"count":     len(req.Rules),
				},
				IPAddress: clientIP(r, deps.Config.TrustProxy),
			})
		}
		if deps.SSE != nil {
			deps.SSE.Publish("soc_feed.updated", map[string]any{"excludesUpdated": true})
		}
		saved, err := socfeed.LoadExcludeRules(r.Context(), deps.Pool)
		if err != nil {
			writeError(w, err)
			return
		}
		if wsFilter != "" && wsFilter != "all" {
			filtered := make([]socfeed.ExcludeRule, 0, len(saved))
			for _, rule := range saved {
				rw := strings.ToLower(strings.TrimSpace(rule.Workspace))
				if rw == "" || rw == "all" || rw == wsFilter {
					filtered = append(filtered, rule)
				}
			}
			saved = filtered
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":    true,
			"rules": saved,
		})
	}
}

func handleSocFeedOverview(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) {
			return
		}
		q := r.URL.Query()
		fromTime := parseOptionalSocFeedTime(q.Get("from"), false)
		toTime := parseOptionalSocFeedTime(q.Get("to"), true)
		rng := q.Get("range")
		filter := socfeed.OverviewFilter{
			Workspace:       q.Get("workspace"),
			Tenant:          q.Get("tenant"),
			Priority:        q.Get("priority"),
			Status:          q.Get("status"),
			Range:           rng,
			From:            fromTime,
			To:              toTime,
			Search:          q.Get("search"),
			MinLevel:        parseOptionalInt(q.Get("minLevel")),
			MaxLevel:        parseOptionalInt(q.Get("maxLevel")),
			RuleID:          q.Get("ruleId"),
			RuleDesc:        q.Get("ruleDesc"),
			Actor:           q.Get("actor"),
			Target:          q.Get("target"),
			Activity:        q.Get("activity"),
			MinEvents:       parseOptionalInt64(q.Get("minEvents")),
			IncludeExcluded: parseOptionalBool(q.Get("includeExcluded")),
			SkipPreviews:    parseOptionalBool(q.Get("lite")),
		}
		excludeRules, _ := socfeed.LoadExcludeRules(r.Context(), deps.Pool)
		syncStatus := currentSocFeedStatus(r.Context(), deps)

		if socfeed.NeedsLiveHistoricalQuery(rng, fromTime, toTime) {
			cfgSecret := socfeed.LoadConfig(r.Context(), deps.Pool, deps.Secrets, deps.Config, true)
			if strings.TrimSpace(cfgSecret.BaseURL) != "" && strings.TrimSpace(cfgSecret.APIKey) != "" {
				if client, err := socfeed.NewClient(cfgSecret); err == nil {
					resp, err := socfeed.QueryOverviewLive(r.Context(), client, sharedHistoricalCache(deps), cfgSecret, filter, excludeRules, syncStatus)
					if err != nil {
						writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
						return
					}
					writeJSON(w, http.StatusOK, resp)
					return
				}
			}
		}

		cfg := socfeed.LoadConfig(r.Context(), deps.Pool, deps.Secrets, deps.Config, false)
		resp, err := socfeed.QueryOverview(r.Context(), deps.Pool, cfg, filter, syncStatus, excludeRules...)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, resp)
	}
}

func handleSocFeedClusters(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) {
			return
		}
		q := r.URL.Query()
		limit, _ := strconv.Atoi(q.Get("limit"))
		offset, _ := strconv.Atoi(q.Get("offset"))
		fromTime := parseOptionalSocFeedTime(q.Get("from"), false)
		toTime := parseOptionalSocFeedTime(q.Get("to"), true)
		rng := q.Get("range")
		filter := socfeed.ClusterFilter{
			Workspace:       q.Get("workspace"),
			Block:           q.Get("block"),
			Category:        q.Get("category"),
			Tenant:          q.Get("tenant"),
			Priority:        q.Get("priority"),
			Status:          q.Get("status"),
			Range:           rng,
			From:            fromTime,
			To:              toTime,
			Search:          q.Get("search"),
			MinLevel:        parseOptionalInt(q.Get("minLevel")),
			MaxLevel:        parseOptionalInt(q.Get("maxLevel")),
			RuleID:          q.Get("ruleId"),
			RuleDesc:        q.Get("ruleDesc"),
			Actor:           q.Get("actor"),
			Target:          q.Get("target"),
			Activity:        q.Get("activity"),
			MinEvents:       parseOptionalInt64(q.Get("minEvents")),
			IncludeExcluded: parseOptionalBool(q.Get("includeExcluded")),
			SortBy:          q.Get("sortBy"),
			SortDir:         q.Get("sortDir"),
			Limit:           limit,
			Offset:          offset,
		}
		excludeRules, _ := socfeed.LoadExcludeRules(r.Context(), deps.Pool)

		if socfeed.NeedsLiveHistoricalQuery(rng, fromTime, toTime) {
			cfgSecret := socfeed.LoadConfig(r.Context(), deps.Pool, deps.Secrets, deps.Config, true)
			if strings.TrimSpace(cfgSecret.BaseURL) != "" && strings.TrimSpace(cfgSecret.APIKey) != "" {
				if client, err := socfeed.NewClient(cfgSecret); err == nil {
					resp, err := socfeed.QueryClustersLive(r.Context(), deps.Pool, client, sharedHistoricalCache(deps), cfgSecret, filter, excludeRules)
					if err != nil {
						writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
						return
					}
					writeJSON(w, http.StatusOK, resp)
					return
				}
			}
		}

		cfg := socfeed.LoadConfig(r.Context(), deps.Pool, deps.Secrets, deps.Config, false)
		resp, err := socfeed.QueryClusters(r.Context(), deps.Pool, cfg, filter, excludeRules...)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, resp)
	}
}

func handleSocFeedClusterRaw(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) {
			return
		}
		aggID, err := socfeed.ValidateSafeUpstreamID(chi.URLParam(r, "id"))
		if err != nil {
			writeError(w, &auth.APIError{Status: http.StatusBadRequest, Message: err.Error()})
			return
		}
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if limit <= 0 {
			limit = 50
		} else if limit > 500 {
			limit = 500
		}
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))

		cfg := socfeed.LoadConfig(r.Context(), deps.Pool, deps.Secrets, deps.Config, true)
		client, err := socfeed.NewClient(cfg)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		cluster, err := lookupClusterWithFallback(r.Context(), deps, aggID)
		if err != nil {
			writeError(w, err)
			return
		}
		if deps.Pool != nil && cluster == nil {
			writeError(w, &auth.APIError{Status: http.StatusNotFound, Message: "Cluster tidak ditemukan di cache lokal maupun riwayat API"})
			return
		}
		if wsRaw := strings.TrimSpace(r.URL.Query().Get("workspace")); wsRaw != "" && cluster != nil {
			if scopedTenants, _, scoped := socfeed.ResolveWorkspaceTenants(cfg, db.NormalizeWorkspace(wsRaw)); scoped {
				allowed := false
				for _, t := range scopedTenants {
					if strings.EqualFold(t, cluster.TenantID) {
						allowed = true
						break
					}
				}
				if !allowed {
					writeError(w, &auth.APIError{Status: http.StatusForbidden, Message: "Cluster di luar cakupan workspace yang diminta"})
					return
				}
			}
		}
		includeRaw := true
		if rawFlag := strings.TrimSpace(r.URL.Query().Get("includeRaw")); strings.EqualFold(rawFlag, "false") || rawFlag == "0" {
			includeRaw = false
		}
		alertsResp, err := client.ClusterAlerts(r.Context(), aggID, limit, offset, includeRaw)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
			return
		}

		cRec := socfeed.ClusterRecord{AggregationID: aggID, EventCount: int64(alertsResp.Total), BlockKey: socfeed.BlockSystemOps}
		if cluster != nil {
			cRec = *cluster
		}
		osPayload, _, err := socfeed.BuildOpenSearchPayload(cRec, alertsResp)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":                true,
			"aggregationId":     aggID,
			"total":             alertsResp.Total,
			"count":             alertsResp.Count,
			"hasMore":           alertsResp.HasMore,
			"includeRaw":        alertsResp.IncludeRaw,
			"rawItems":          alertsResp.Items,
			"opensearchPayload": osPayload,
		})
	}
}

func handleSocFeedPromote(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) {
			return
		}
		var req socfeed.PromoteRequest
		if err := decodeJSON(w, r, &req, defaultMaxBodyBytes); err != nil {
			writeError(w, err)
			return
		}
		clusterIDs := dedupeTrimmedIDs(req.ClusterIDs)
		if len(clusterIDs) == 0 {
			writeError(w, &auth.APIError{Status: http.StatusBadRequest, Message: "Minimal satu clusterId harus dipilih"})
			return
		}
		if len(clusterIDs) > maxPromoteBatchSize {
			writeError(w, &auth.APIError{Status: http.StatusBadRequest, Message: "Maksimal 50 cluster per batch promosi"})
			return
		}

		cfg := socfeed.LoadConfig(r.Context(), deps.Pool, deps.Secrets, deps.Config, true)
		client, err := socfeed.NewClient(cfg)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}

		ws := db.NormalizeWorkspace(req.Workspace)
		sampleLimit := req.SampleLimit
		if sampleLimit <= 0 {
			sampleLimit = cfg.DefaultSampleLimit
		}
		if sampleLimit <= 0 {
			sampleLimit = 50
		} else if sampleLimit > 200 {
			sampleLimit = 200
		}
		gpuProfile := strings.TrimSpace(req.GPUProfile)
		if gpuProfile == "" {
			gpuProfile = cfg.DefaultGPUProfile
		}
		if gpuProfile == "" {
			gpuProfile = "a30"
		}

		_, toMeco, _ := socfeed.ResolveWorkspaceTenants(cfg, ws)
		existingPromos, err := socfeed.GetPromotions(r.Context(), deps.Pool, ws, clusterIDs)
		if err != nil {
			writeError(w, err)
			return
		}

		user := auth.UserFromContext(r.Context())
		out := socfeed.PromoteResponse{OK: true, Items: make([]socfeed.PromoteItemOutcome, 0, len(clusterIDs))}

		for _, cid := range clusterIDs {
			if !req.ForcePromote {
				if promo, exists := existingPromos[cid]; exists {
					out.AlreadyPromotedCount++
					out.Items = append(out.Items, socfeed.PromoteItemOutcome{
						ClusterID:    cid,
						Status:       "already_promoted",
						RunID:        promo.RunID,
						TicketNumber: promo.TicketNumber,
						IRISCaseID:   promo.IRISCaseID,
						Reason:       "Cluster sudah pernah dipromosikan di workspace ini",
					})
					continue
				}
			}

			cluster, err := lookupClusterWithFallback(r.Context(), deps, cid)
			if err != nil {
				out.FailedCount++
				out.Items = append(out.Items, socfeed.PromoteItemOutcome{ClusterID: cid, Status: "error", Error: "Gagal membaca cache cluster"})
				continue
			}
			if cluster == nil {
				out.FailedCount++
				out.Items = append(out.Items, socfeed.PromoteItemOutcome{ClusterID: cid, Status: "error", Error: "Cluster tidak ditemukan di cache lokal maupun riwayat API"})
				continue
			}

			alertsResp, err := client.ClusterAlerts(r.Context(), cid, sampleLimit, 0, true)
			if err != nil {
				out.FailedCount++
				out.Items = append(out.Items, socfeed.PromoteItemOutcome{ClusterID: cid, Status: "error", Error: err.Error()})
				continue
			}
			_, rawAlertStr, err := socfeed.BuildOpenSearchPayload(*cluster, alertsResp)
			if err != nil {
				out.FailedCount++
				out.Items = append(out.Items, socfeed.PromoteItemOutcome{ClusterID: cid, Status: "error", Error: "Gagal menyusun payload rawAlert"})
				continue
			}

			targetTenant := cluster.TenantID
			if mapped, ok := toMeco[strings.ToLower(cluster.TenantID)]; ok && mapped != "" {
				targetTenant = mapped
			}
			autoNum := true
			enqRes, err := db.EnqueueBatchRouted(r.Context(), deps.router(), db.EnqueueBatchInput{
				Workspace:  ws,
				GPUHostID:  gpuProfile,
				AutoNumber: &autoNum,
				IsDryRun:   req.IsDryRun,
				Jobs: []db.EnqueueJobInput{
					{
						ClientID:       cid,
						Workspace:      ws,
						GPUHostID:      gpuProfile,
						Tenant:         targetTenant,
						RawAlert:       rawAlertStr,
						AutoNumber:     &autoNum,
						IsDryRun:       req.IsDryRun,
						ForceDuplicate: req.ForcePromote,
					},
				},
			}, user.ID, user.DisplayName, deps.IsSandbox())
			if err != nil {
				out.FailedCount++
				out.Items = append(out.Items, socfeed.PromoteItemOutcome{ClusterID: cid, Status: "error", Error: err.Error()})
				continue
			}
			if len(enqRes.Items) == 0 {
				out.FailedCount++
				out.Items = append(out.Items, socfeed.PromoteItemOutcome{ClusterID: cid, Status: "error", Error: "Enqueue tidak mengembalikan hasil"})
				continue
			}
			item := enqRes.Items[0]
			switch item.Status {
			case "queued":
				out.EnqueuedCount++
				_ = socfeed.InsertPromotion(r.Context(), deps.Pool, socfeed.PromotionRecord{
					SourceItemID: cid,
					Workspace:    ws,
					RunID:        item.RunID,
					TicketNumber: item.TicketNumber,
					PromotedBy:   user.DisplayName,
				})
				out.Items = append(out.Items, socfeed.PromoteItemOutcome{
					ClusterID:    cid,
					Status:       "queued",
					RunID:        item.RunID,
					TicketNumber: item.TicketNumber,
					IsDryRun:     item.IsDryRun,
				})
			case "duplicate_warning":
				out.DuplicateCount++
				out.Items = append(out.Items, socfeed.PromoteItemOutcome{
					ClusterID: cid,
					Status:    "duplicate_warning",
					RunID:     item.DuplicateRunID,
					Reason:    item.Reason,
				})
			case "skipped":
				out.Items = append(out.Items, socfeed.PromoteItemOutcome{
					ClusterID: cid,
					Status:    "skipped",
					Reason:    item.Reason,
				})
			default:
				out.FailedCount++
				out.Items = append(out.Items, socfeed.PromoteItemOutcome{
					ClusterID: cid,
					Status:    "error",
					Error:     item.Error,
				})
			}
		}

		if out.EnqueuedCount > 0 {
			if deps.SSE != nil {
				deps.SSE.Publish("queue.updated", map[string]any{
					"enqueuedCount": out.EnqueuedCount,
					"actor":         user.DisplayName,
					"source":        "soc_feed",
				})
			}
			if deps.Worker != nil {
				deps.Worker.Kick()
			}
			if deps.Audit != nil {
				_ = deps.Audit.Record(r.Context(), audit.Entry{
					ActorID:      user.ID,
					ActorName:    user.DisplayName,
					Action:       "soc_feed.promoted",
					ResourceType: "pipeline_run",
					After: map[string]any{
						"workspace":            ws,
						"enqueuedCount":        out.EnqueuedCount,
						"alreadyPromotedCount": out.AlreadyPromotedCount,
						"duplicateCount":       out.DuplicateCount,
						"failedCount":          out.FailedCount,
					},
					IPAddress: clientIP(r, deps.Config.TrustProxy),
				})
			}
		}
		writeJSON(w, http.StatusCreated, out)
	}
}

func dedupeTrimmedIDs(ids []string) []string {
	out := make([]string, 0, len(ids))
	seen := make(map[string]struct{}, len(ids))
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}
