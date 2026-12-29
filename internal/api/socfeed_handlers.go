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
		if deps.Audit != nil {
			_ = deps.Audit.Record(r.Context(), audit.Entry{
				ActorID:      user.ID,
				ActorName:    user.DisplayName,
				Action:       "soc_feed.config_updated",
				ResourceType: "pipeline_config",
				ResourceID:   socfeed.ConfigKey,
				After: map[string]any{
					"enabled":             in.Enabled,
					"baseUrl":             in.BaseURL,
					"verifyTls":           in.VerifyTLS,
					"timeoutSeconds":      in.TimeoutSeconds,
					"syncIntervalSeconds": in.SyncIntervalSeconds,
					"tenantMappings":      len(in.TenantMappings),
					"clearApiKey":         rawIn.ClearAPIKey,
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
		summary, err := client.Summary(r.Context())
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
			return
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
		cfg := socfeed.LoadConfig(r.Context(), deps.Pool, deps.Secrets, deps.Config, true)
		if strings.TrimSpace(cfg.BaseURL) == "" || strings.TrimSpace(cfg.APIKey) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "SOC_FEED_BASE_URL dan SOC_FEED_API_KEY wajib dikonfigurasi"})
			return
		}
		st, err := deps.SocFeedSyncer.SyncNow(r.Context())
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error(), "sync": st})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sync": st})
	}
}

func parseOptionalRFC3339(raw string) *time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			utc := t.UTC()
			return &utc
		}
	}
	return nil
}

func handleSocFeedOverview(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) {
			return
		}
		q := r.URL.Query()
		cfg := socfeed.LoadConfig(r.Context(), deps.Pool, deps.Secrets, deps.Config, false)
		resp, err := socfeed.QueryOverview(r.Context(), deps.Pool, cfg, socfeed.OverviewFilter{
			Workspace: q.Get("workspace"),
			Tenant:    q.Get("tenant"),
			Priority:  q.Get("priority"),
			Status:    q.Get("status"),
			Range:     q.Get("range"),
			From:      parseOptionalRFC3339(q.Get("from")),
			To:        parseOptionalRFC3339(q.Get("to")),
			Search:    q.Get("search"),
		}, currentSocFeedStatus(r.Context(), deps))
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
		cfg := socfeed.LoadConfig(r.Context(), deps.Pool, deps.Secrets, deps.Config, false)
		resp, err := socfeed.QueryClusters(r.Context(), deps.Pool, cfg, socfeed.ClusterFilter{
			Workspace: q.Get("workspace"),
			Block:     q.Get("block"),
			Category:  q.Get("category"),
			Tenant:    q.Get("tenant"),
			Priority:  q.Get("priority"),
			Status:    q.Get("status"),
			Range:     q.Get("range"),
			From:      parseOptionalRFC3339(q.Get("from")),
			To:        parseOptionalRFC3339(q.Get("to")),
			Search:    q.Get("search"),
			Limit:     limit,
			Offset:    offset,
		})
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
		cluster, err := socfeed.GetClusterByID(r.Context(), deps.Pool, aggID)
		if err != nil {
			writeError(w, err)
			return
		}
		if deps.Pool != nil && cluster == nil {
			writeError(w, &auth.APIError{Status: http.StatusNotFound, Message: "Cluster tidak ditemukan di cache lokal"})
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
		rawResp, err := client.ClusterRaw(r.Context(), aggID, limit, offset)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
			return
		}

		cRec := socfeed.ClusterRecord{AggregationID: aggID, EventCount: int64(rawResp.Total), BlockKey: socfeed.BlockSystemOps}
		if cluster != nil {
			cRec = *cluster
		}
		fallbackLv := 0
		if cfg.EnableRuleLevelFallback {
			fallbackLv = client.FetchClusterRuleLevelFallback(r.Context(), aggID)
		}
		osPayload, _, err := socfeed.BuildOpenSearchPayload(cRec, rawResp, fallbackLv)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":                true,
			"aggregationId":     aggID,
			"total":             rawResp.Total,
			"count":             rawResp.Count,
			"hasMore":           rawResp.HasMore,
			"rawItems":          rawResp.Items,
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

			cluster, err := socfeed.GetClusterByID(r.Context(), deps.Pool, cid)
			if err != nil {
				out.FailedCount++
				out.Items = append(out.Items, socfeed.PromoteItemOutcome{ClusterID: cid, Status: "error", Error: "Gagal membaca cache cluster"})
				continue
			}
			if cluster == nil {
				out.FailedCount++
				out.Items = append(out.Items, socfeed.PromoteItemOutcome{ClusterID: cid, Status: "error", Error: "Cluster tidak ditemukan di cache lokal"})
				continue
			}

			rawResp, err := client.ClusterRaw(r.Context(), cid, sampleLimit, 0)
			if err != nil {
				out.FailedCount++
				out.Items = append(out.Items, socfeed.PromoteItemOutcome{ClusterID: cid, Status: "error", Error: err.Error()})
				continue
			}
			fallbackLv := 0
			if cfg.EnableRuleLevelFallback {
				fallbackLv = client.FetchClusterRuleLevelFallback(r.Context(), cid)
			}
			_, rawAlertStr, err := socfeed.BuildOpenSearchPayload(*cluster, rawResp, fallbackLv)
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
