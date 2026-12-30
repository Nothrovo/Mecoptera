package socfeed

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/HETSHI-PLAY/diptera/internal/config"
	"github.com/HETSHI-PLAY/diptera/internal/secrets"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func normalizeWS(ws string) string {
	switch strings.ToLower(strings.TrimSpace(ws)) {
	case "soc":
		return "soc"
	case "poc":
		return "poc"
	default:
		return "asoc"
	}
}

// ClampLookbackHours normalizes initial lookback hours into [MinInitialLookbackHours, MaxInitialLookbackHours].
func ClampLookbackHours(hours int) int {
	if hours <= 0 {
		return DefaultInitialLookbackHours
	}
	if hours < MinInitialLookbackHours {
		return MinInitialLookbackHours
	}
	if hours > MaxInitialLookbackHours {
		return MaxInitialLookbackHours
	}
	return hours
}

// DefaultConfigFromEnv builds the baseline Config from environment variables.
// BaseURL and APIKey remain empty when unset in env (never hardcoded).
func DefaultConfigFromEnv(envCfg config.Config) Config {
	timeoutSec := envCfg.SocFeedTimeoutSeconds
	if timeoutSec <= 0 {
		timeoutSec = 30
	}
	syncInterval := envCfg.SocFeedSyncIntervalSeconds
	if syncInterval <= 0 {
		syncInterval = 15
	}
	return Config{
		Enabled:              envCfg.SocFeedEnabled,
		BaseURL:              strings.TrimRight(strings.TrimSpace(envCfg.SocFeedBaseURL), "/"),
		VerifyTLS:            envCfg.SocFeedVerifyTLS,
		TimeoutSeconds:       timeoutSec,
		SyncIntervalSeconds:  syncInterval,
		InitialLookbackHours: DefaultInitialLookbackHours,
		DefaultSampleLimit:   50,
		DefaultGPUProfile:    "a30",
		TenantMappings:       []TenantMapping{},
	}
}

// LoadAPIKey loads the Export API key from encrypted_secrets, falling back to env.
func LoadAPIKey(ctx context.Context, secretStore *secrets.Store, envCfg config.Config) string {
	if secretStore != nil {
		if k, ok, err := secretStore.Get(ctx, SecretKeyAPIKey); err == nil && ok && strings.TrimSpace(k) != "" {
			return strings.TrimSpace(k)
		}
	}
	return strings.TrimSpace(envCfg.SocFeedAPIKey)
}

// LoadConfig loads persisted soc_feed_config from Core DB merged over env defaults.
func LoadConfig(ctx context.Context, pool *pgxpool.Pool, secretStore *secrets.Store, envCfg config.Config, includeSecret bool) Config {
	cfg := DefaultConfigFromEnv(envCfg)
	if pool != nil {
		qCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		var raw []byte
		if err := pool.QueryRow(qCtx, `SELECT value_json FROM pipeline_configs WHERE key = $1`, ConfigKey).Scan(&raw); err == nil && len(raw) > 0 {
			var saved Config
			if json.Unmarshal(raw, &saved) == nil {
				cfg.Enabled = saved.Enabled
				if strings.TrimSpace(saved.BaseURL) != "" {
					cfg.BaseURL = strings.TrimRight(strings.TrimSpace(saved.BaseURL), "/")
				}
				cfg.VerifyTLS = saved.VerifyTLS
				if saved.TimeoutSeconds > 0 {
					cfg.TimeoutSeconds = saved.TimeoutSeconds
				}
				if saved.SyncIntervalSeconds > 0 {
					cfg.SyncIntervalSeconds = saved.SyncIntervalSeconds
				}
				if saved.InitialLookbackHours > 0 {
					cfg.InitialLookbackHours = ClampLookbackHours(saved.InitialLookbackHours)
				}
				if saved.DefaultSampleLimit > 0 {
					cfg.DefaultSampleLimit = saved.DefaultSampleLimit
				}
				if strings.TrimSpace(saved.DefaultGPUProfile) != "" {
					cfg.DefaultGPUProfile = strings.TrimSpace(saved.DefaultGPUProfile)
				}
				if saved.TenantMappings != nil {
					cfg.TenantMappings = saved.TenantMappings
				}
			}
		}
	}
	if cfg.TenantMappings == nil {
		cfg.TenantMappings = []TenantMapping{}
	}
	cfg.InitialLookbackHours = ClampLookbackHours(cfg.InitialLookbackHours)
	secret := LoadAPIKey(ctx, secretStore, envCfg)
	cfg.HasAPIKey = secret != ""
	if includeSecret {
		cfg.APIKey = secret
	} else {
		cfg.APIKey = ""
	}
	return cfg
}

// MergeConfig applies optional overrides over a base Config.
func MergeConfig(base Config, ov ConfigOverride) Config {
	cfg := base
	if ov.Enabled != nil {
		cfg.Enabled = *ov.Enabled
	}
	if strings.TrimSpace(ov.BaseURL) != "" {
		cfg.BaseURL = strings.TrimRight(strings.TrimSpace(ov.BaseURL), "/")
	}
	if strings.TrimSpace(ov.APIKey) != "" {
		cfg.APIKey = strings.TrimSpace(ov.APIKey)
		cfg.HasAPIKey = true
	} else if ov.ClearAPIKey {
		cfg.APIKey = ""
		cfg.HasAPIKey = false
	}
	if ov.VerifyTLS != nil {
		cfg.VerifyTLS = *ov.VerifyTLS
	}
	if ov.TimeoutSeconds != nil && *ov.TimeoutSeconds > 0 {
		cfg.TimeoutSeconds = *ov.TimeoutSeconds
	}
	if ov.SyncIntervalSeconds != nil && *ov.SyncIntervalSeconds > 0 {
		cfg.SyncIntervalSeconds = *ov.SyncIntervalSeconds
	}
	if ov.InitialLookbackHours != nil && *ov.InitialLookbackHours > 0 {
		cfg.InitialLookbackHours = ClampLookbackHours(*ov.InitialLookbackHours)
	}
	if ov.DefaultSampleLimit != nil && *ov.DefaultSampleLimit > 0 {
		cfg.DefaultSampleLimit = *ov.DefaultSampleLimit
	}
	if strings.TrimSpace(ov.DefaultGPUProfile) != "" {
		cfg.DefaultGPUProfile = strings.TrimSpace(ov.DefaultGPUProfile)
	}
	if len(ov.TenantMappings) > 0 {
		cfg.TenantMappings = ov.TenantMappings
	}
	cfg.InitialLookbackHours = ClampLookbackHours(cfg.InitialLookbackHours)
	return cfg
}

// ResolveWorkspaceTenants resolves upstream tenant IDs scoped to the given workspace
// and returns a map of lowercase sourceTenantId -> mecopteraTenant.
func ResolveWorkspaceTenants(cfg Config, workspace string) (sourceTenants []string, toMecoptera map[string]string, scoped bool) {
	ws := normalizeWS(workspace)
	toMecoptera = make(map[string]string)
	seen := make(map[string]struct{})
	for _, m := range cfg.TenantMappings {
		src := strings.TrimSpace(m.SourceTenantID)
		if src == "" {
			continue
		}
		mWS := normalizeWS(m.Workspace)
		if mWS != ws {
			continue
		}
		if _, ok := seen[strings.ToLower(src)]; !ok {
			seen[strings.ToLower(src)] = struct{}{}
			sourceTenants = append(sourceTenants, src)
		}
		if dst := strings.TrimSpace(m.MecopteraTenant); dst != "" {
			toMecoptera[strings.ToLower(src)] = dst
		}
	}
	return sourceTenants, toMecoptera, len(sourceTenants) > 0
}

// GetCursor loads the saved sync cursor for streamName ('dedup').
func GetCursor(ctx context.Context, pool *pgxpool.Pool, streamName string) (*SyncCursor, error) {
	if pool == nil {
		return nil, nil
	}
	var c SyncCursor
	err := pool.QueryRow(ctx, `
		SELECT stream_name, last_since, COALESCE(last_after_id,''), last_summary, last_synced_at
		FROM soc_feed_sync_cursors
		WHERE stream_name = $1`, streamName).Scan(&c.StreamName, &c.LastSince, &c.LastAfterID, &c.LastSummary, &c.LastSyncedAt)
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// UpsertCursor atomically saves sync cursor progress.
func UpsertCursor(ctx context.Context, pool *pgxpool.Pool, c SyncCursor) error {
	if pool == nil {
		return nil
	}
	var summaryBytes any
	if len(c.LastSummary) > 0 {
		summaryBytes = []byte(c.LastSummary)
	}
	_, err := pool.Exec(ctx, `
		INSERT INTO soc_feed_sync_cursors (stream_name, last_since, last_after_id, last_summary, last_synced_at)
		VALUES ($1, $2, $3, $4, NOW())
		ON CONFLICT (stream_name) DO UPDATE SET
			last_since = EXCLUDED.last_since,
			last_after_id = EXCLUDED.last_after_id,
			last_summary = COALESCE(EXCLUDED.last_summary, soc_feed_sync_cursors.last_summary),
			last_synced_at = NOW()`,
		c.StreamName, c.LastSince, c.LastAfterID, summaryBytes,
	)
	return err
}

// ResetCursor clears the saved sync cursor so the next cycle restarts from InitialLookbackHours.
func ResetCursor(ctx context.Context, pool *pgxpool.Pool, streamName string) error {
	if pool == nil {
		return nil
	}
	_, err := pool.Exec(ctx, `DELETE FROM soc_feed_sync_cursors WHERE stream_name = $1`, streamName)
	return err
}

// UpsertClusters upserts a batch of ClusterRecords into soc_feed_clusters using pgx.Batch.
func UpsertClusters(ctx context.Context, pool *pgxpool.Pool, items []ClusterRecord) error {
	if pool == nil || len(items) == 0 {
		return nil
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	const upsertSQL = `
		INSERT INTO soc_feed_clusters (
			aggregation_id, tenant_id, status, domain, primary_category, category,
			subcategory, action_ttp, block_key, rule_id, rule_level, rule_description, actor, target,
			event_count, ocsf_severity_id, confidence_score, is_suppressed,
			window_start, window_end, payload, synced_at
		) VALUES (
			$1,$2,$3,$4,$5,$6,
			$7,$8,$9,$10,$11,$12,$13,$14,
			$15,$16,$17,$18,
			$19,$20,$21,NOW()
		)
		ON CONFLICT (aggregation_id) DO UPDATE SET
			tenant_id = EXCLUDED.tenant_id,
			status = EXCLUDED.status,
			domain = EXCLUDED.domain,
			primary_category = EXCLUDED.primary_category,
			category = EXCLUDED.category,
			subcategory = EXCLUDED.subcategory,
			action_ttp = EXCLUDED.action_ttp,
			block_key = EXCLUDED.block_key,
			rule_id = EXCLUDED.rule_id,
			rule_level = EXCLUDED.rule_level,
			rule_description = EXCLUDED.rule_description,
			actor = EXCLUDED.actor,
			target = EXCLUDED.target,
			event_count = EXCLUDED.event_count,
			ocsf_severity_id = EXCLUDED.ocsf_severity_id,
			confidence_score = EXCLUDED.confidence_score,
			is_suppressed = EXCLUDED.is_suppressed,
			window_start = EXCLUDED.window_start,
			window_end = EXCLUDED.window_end,
			payload = EXCLUDED.payload,
			synced_at = NOW()`

	batch := &pgx.Batch{}
	for _, it := range items {
		payload := it.Payload
		if len(payload) == 0 {
			payload = []byte("{}")
		}
		batch.Queue(upsertSQL,
			it.AggregationID, it.TenantID, it.Status, it.Domain, it.PrimaryCategory, it.Category,
			it.Subcategory, it.ActionTTP, it.BlockKey, it.RuleID, it.RuleLevel, it.RuleDescription, it.Actor, it.Target,
			it.EventCount, it.OCSFSeverityID, it.ConfidenceScore, it.IsSuppressed,
			it.WindowStart, it.WindowEnd, []byte(payload),
		)
	}
	br := tx.SendBatch(ctx, batch)
	for range items {
		if _, err := br.Exec(); err != nil {
			_ = br.Close()
			return err
		}
	}
	if err := br.Close(); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// GetClusterByID fetches a cached cluster record by aggregation_id.
func GetClusterByID(ctx context.Context, pool *pgxpool.Pool, aggregationID string) (*ClusterRecord, error) {
	if pool == nil {
		return nil, nil
	}
	var c ClusterRecord
	err := pool.QueryRow(ctx, `
		SELECT aggregation_id, tenant_id, status, COALESCE(domain,''), COALESCE(primary_category,''),
		       COALESCE(category,''), COALESCE(subcategory,''), COALESCE(action_ttp,''), block_key,
		       COALESCE(rule_id,''), COALESCE(rule_level,0), COALESCE(rule_description,''), COALESCE(actor,''), COALESCE(target,''),
		       event_count, COALESCE(ocsf_severity_id,0), COALESCE(confidence_score,0), is_suppressed,
		       window_start, window_end, payload, synced_at
		FROM soc_feed_clusters
		WHERE aggregation_id = $1`, aggregationID).Scan(
		&c.AggregationID, &c.TenantID, &c.Status, &c.Domain, &c.PrimaryCategory,
		&c.Category, &c.Subcategory, &c.ActionTTP, &c.BlockKey,
		&c.RuleID, &c.RuleLevel, &c.RuleDescription, &c.Actor, &c.Target,
		&c.EventCount, &c.OCSFSeverityID, &c.ConfidenceScore, &c.IsSuppressed,
		&c.WindowStart, &c.WindowEnd, &c.Payload, &c.SyncedAt,
	)
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// GetPromotions returns promotions keyed by source_item_id for a workspace.
func GetPromotions(ctx context.Context, pool *pgxpool.Pool, workspace string, itemIDs []string) (map[string]PromotionInfo, error) {
	out := make(map[string]PromotionInfo)
	if pool == nil || len(itemIDs) == 0 {
		return out, nil
	}
	rows, err := pool.Query(ctx, `
		SELECT source_item_id, run_id, COALESCE(ticket_number,''), COALESCE(iris_case_id,''), COALESCE(promoted_by,''), created_at
		FROM soc_feed_promotions
		WHERE workspace = $1 AND source_item_id = ANY($2)`, normalizeWS(workspace), itemIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var info PromotionInfo
		if err := rows.Scan(&id, &info.RunID, &info.TicketNumber, &info.IRISCaseID, &info.PromotedBy, &info.PromotedAt); err != nil {
			return nil, err
		}
		out[id] = info
	}
	return out, nil
}

// InsertPromotion records or updates a promotion entry for idempotency tracking.
func InsertPromotion(ctx context.Context, pool *pgxpool.Pool, p PromotionRecord) error {
	if pool == nil {
		return nil
	}
	_, err := pool.Exec(ctx, `
		INSERT INTO soc_feed_promotions (source_item_id, workspace, run_id, ticket_number, iris_case_id, promoted_by)
		VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (source_item_id, workspace) DO UPDATE SET
			run_id = EXCLUDED.run_id,
			ticket_number = EXCLUDED.ticket_number,
			iris_case_id = EXCLUDED.iris_case_id,
			promoted_by = EXCLUDED.promoted_by,
			created_at = NOW()`,
		p.SourceItemID, normalizeWS(p.Workspace), p.RunID, p.TicketNumber, p.IRISCaseID, p.PromotedBy,
	)
	return err
}

func buildClusterWhere(cfg Config, f ClusterFilter) (string, []any, map[string]string) {
	ws := normalizeWS(f.Workspace)
	scopedTenants, toMeco, scoped := ResolveWorkspaceTenants(cfg, ws)

	var conds []string
	var args []any
	add := func(expr string, val any) {
		args = append(args, val)
		conds = append(conds, fmt.Sprintf(expr, len(args)))
	}

	if scoped {
		add("tenant_id = ANY($%d)", scopedTenants)
	}
	if t := strings.TrimSpace(f.Tenant); t != "" && !strings.EqualFold(t, "all") {
		add("LOWER(tenant_id) = LOWER($%d)", t)
	}
	if b := strings.TrimSpace(f.Block); b != "" && !strings.EqualFold(b, "all") {
		add("block_key = $%d", strings.ToLower(b))
	}
	if cat := strings.TrimSpace(f.Category); cat != "" && !strings.EqualFold(cat, "all") {
		args = append(args, cat)
		n := len(args)
		conds = append(conds, fmt.Sprintf("(LOWER(COALESCE(category,'')) = LOWER($%d) OR LOWER(COALESCE(subcategory,'')) = LOWER($%d) OR LOWER(COALESCE(primary_category,'')) = LOWER($%d))", n, n, n))
	}
	if !strings.EqualFold(strings.TrimSpace(f.Status), "all") {
		conds = append(conds, "is_suppressed = FALSE")
	}

	fromTime, toTime := resolveTimeRange(f.Range, f.From, f.To)
	if fromTime != nil {
		add("COALESCE(window_end, window_start, synced_at) >= $%d", *fromTime)
	}
	if toTime != nil {
		add("COALESCE(window_end, window_start, synced_at) <= $%d", *toTime)
	}

	if s := strings.TrimSpace(f.Search); s != "" {
		like := "%" + s + "%"
		args = append(args, like)
		n := len(args)
		conds = append(conds, fmt.Sprintf("(COALESCE(rule_description,'') ILIKE $%d OR COALESCE(actor,'') ILIKE $%d OR COALESCE(target,'') ILIKE $%d OR COALESCE(rule_id,'') ILIKE $%d OR aggregation_id ILIKE $%d)", n, n, n, n, n))
	}
	if f.MinLevel != nil {
		add("COALESCE(rule_level, 0) >= $%d", *f.MinLevel)
	}
	if f.MaxLevel != nil {
		add("COALESCE(rule_level, 0) <= $%d", *f.MaxLevel)
	}
	if v := strings.TrimSpace(f.RuleID); v != "" {
		add("COALESCE(rule_id, '') ILIKE $%d", "%"+v+"%")
	}
	if v := strings.TrimSpace(f.RuleDesc); v != "" {
		add("COALESCE(rule_description, '') ILIKE $%d", "%"+v+"%")
	}
	if v := strings.TrimSpace(f.Actor); v != "" {
		add("COALESCE(actor, '') ILIKE $%d", "%"+v+"%")
	}
	if v := strings.TrimSpace(f.Target); v != "" {
		add("COALESCE(target, '') ILIKE $%d", "%"+v+"%")
	}
	if v := strings.TrimSpace(f.Activity); v != "" {
		args = append(args, "%"+v+"%")
		n := len(args)
		conds = append(conds, fmt.Sprintf("(COALESCE(action_ttp,'') ILIKE $%d OR COALESCE(category,'') ILIKE $%d OR COALESCE(subcategory,'') ILIKE $%d OR COALESCE(domain,'') ILIKE $%d)", n, n, n, n))
	}
	if f.MinEvents != nil && *f.MinEvents > 0 {
		add("event_count >= $%d", *f.MinEvents)
	}

	where := ""
	if len(conds) > 0 {
		where = "WHERE " + strings.Join(conds, " AND ")
	}
	return where, args, toMeco
}

func resolveTimeRange(rng string, from, to *time.Time) (*time.Time, *time.Time) {
	if from != nil || to != nil {
		return from, to
	}
	now := time.Now().UTC()
	switch strings.ToLower(strings.TrimSpace(rng)) {
	case "24h":
		t := now.Add(-24 * time.Hour)
		return &t, nil
	case "7d":
		t := now.Add(-7 * 24 * time.Hour)
		return &t, nil
	case "30d":
		t := now.Add(-30 * 24 * time.Hour)
		return &t, nil
	default:
		return nil, nil
	}
}

// QueryOverview aggregates the 6 Bento Blocks from the local soc_feed_clusters cache.
func QueryOverview(ctx context.Context, pool *pgxpool.Pool, cfg Config, f OverviewFilter, sync SyncStatus) (OverviewResponse, error) {
	ws := normalizeWS(f.Workspace)
	blocks := OrderedBlocks()
	blockMap := make(map[string]*BentoBlockSummary, len(blocks))
	for _, bm := range blocks {
		blockMap[bm.Key] = &BentoBlockSummary{
			BlockKey:       bm.Key,
			Title:          bm.Title,
			BasePriority:   bm.BasePriority,
			MaxPriority:    "P3",
			CategoryCounts: map[string]int64{},
		}
	}
	prioCounts := map[string]int64{"P0": 0, "P1": 0, "P2": 0, "P3": 0}
	resp := OverviewResponse{
		OK:             true,
		Workspace:      ws,
		PriorityCounts: prioCounts,
		Tenants:        []string{},
		Blocks:         make([]BentoBlockSummary, 0, len(blocks)),
		Sync:           sync,
	}
	if pool == nil {
		for _, bm := range blocks {
			resp.Blocks = append(resp.Blocks, *blockMap[bm.Key])
		}
		return resp, nil
	}

	cf := ClusterFilter{
		Workspace: ws,
		Tenant:    f.Tenant,
		Priority:  f.Priority,
		Status:    f.Status,
		Range:     f.Range,
		From:      f.From,
		To:        f.To,
		Search:    f.Search,
		MinLevel:  f.MinLevel,
		MaxLevel:  f.MaxLevel,
		RuleID:    f.RuleID,
		RuleDesc:  f.RuleDesc,
		Actor:     f.Actor,
		Target:    f.Target,
		Activity:  f.Activity,
		MinEvents: f.MinEvents,
	}
	where, args, _ := buildClusterWhere(cfg, cf)
	query := `
		SELECT aggregation_id, tenant_id, block_key, COALESCE(domain,''), COALESCE(category,''), COALESCE(subcategory,''),
		       COALESCE(primary_category,''), COALESCE(rule_description,''), COALESCE(action_ttp,''),
		       COALESCE(actor,''), COALESCE(target,''), event_count, COALESCE(rule_level,0), COALESCE(ocsf_severity_id,0)
		FROM soc_feed_clusters ` + where + `
		ORDER BY COALESCE(window_end, synced_at) DESC, event_count DESC`

	rows, err := pool.Query(ctx, query, args...)
	if err != nil {
		return resp, err
	}
	defer rows.Close()

	filterPrio := strings.ToUpper(strings.TrimSpace(f.Priority))
	tenantSet := map[string]struct{}{}
	var totalClusters, totalRaw int64

	for rows.Next() {
		var aggID, tenantID, blockKey, domain, cat, subcat, primCat, ruleDesc, actionTTP, actor, target string
		var eventCount int64
		var ruleLevel, ocsfSev int
		if err := rows.Scan(&aggID, &tenantID, &blockKey, &domain, &cat, &subcat, &primCat, &ruleDesc, &actionTTP, &actor, &target, &eventCount, &ruleLevel, &ocsfSev); err != nil {
			return resp, err
		}
		prio := PriorityForCluster(blockKey, ruleLevel, ocsfSev)
		if filterPrio != "" && filterPrio != "ALL" && prio != filterPrio {
			continue
		}
		b, ok := blockMap[blockKey]
		if !ok {
			b = blockMap[BlockSystemOps]
		}
		totalClusters++
		totalRaw += eventCount
		prioCounts[prio]++
		b.ClusterCount++
		b.RawCount += eventCount
		if b.ClusterCount == 1 || priorityRank(prio) > priorityRank(b.MaxPriority) {
			b.MaxPriority = prio
		}
		catLabel := "Other"
		if sub := strings.TrimSpace(subcat); sub != "" && !strings.EqualFold(sub, "general") {
			catLabel = sub
		} else {
			catLabel = firstNonEmpty(cat, primCat, domain, "Other")
		}
		b.CategoryCounts[catLabel]++
		if b.TopPreview == nil {
			b.TopPreview = &TopPreview{
				AggregationID: aggID,
				Title:         firstNonEmpty(ruleDesc, actionTTP, catLabel),
				Actor:         actor,
				Target:        target,
				TenantID:      tenantID,
			}
		}
		if tenantID != "" {
			tenantSet[tenantID] = struct{}{}
		}
	}

	resp.TotalClusters = totalClusters
	resp.TotalRawAlerts = totalRaw
	resp.NoiseReductionPct = computeNoiseReductionPct(totalRaw, totalClusters)
	for tenant := range tenantSet {
		resp.Tenants = append(resp.Tenants, tenant)
	}
	sort.Strings(resp.Tenants)

	for _, bm := range blocks {
		b := blockMap[bm.Key]
		b.NoisePct = computeNoiseReductionPct(b.RawCount, b.ClusterCount)
		if b.ClusterCount == 0 {
			b.MaxPriority = bm.BasePriority
		}
		resp.Blocks = append(resp.Blocks, *b)
	}
	return resp, nil
}

// QueryClusters returns filtered dedup clusters enriched with promotion status from soc_feed_promotions.
func QueryClusters(ctx context.Context, pool *pgxpool.Pool, cfg Config, f ClusterFilter) (ClusterListResponse, error) {
	ws := normalizeWS(f.Workspace)
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	} else if limit > 200 {
		limit = 200
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	resp := ClusterListResponse{
		OK:        true,
		Workspace: ws,
		Limit:     limit,
		Offset:    offset,
		Items:     []ClusterItem{},
	}
	if pool == nil {
		return resp, nil
	}

	where, args, toMeco := buildClusterWhere(cfg, f)
	filterPrio := strings.ToUpper(strings.TrimSpace(f.Priority))

	// When priority filter is specified, filter in Go to stay strictly consistent with PriorityForCluster.
	query := `
		SELECT c.aggregation_id, c.tenant_id, c.status, c.block_key, COALESCE(c.domain,''),
		       COALESCE(c.primary_category,''), COALESCE(c.category,''), COALESCE(c.subcategory,''),
		       COALESCE(c.action_ttp,''), COALESCE(c.rule_id,''), COALESCE(c.rule_level,0), COALESCE(c.rule_description,''),
		       COALESCE(c.actor,''), COALESCE(c.target,''), c.event_count, COALESCE(c.ocsf_severity_id,0),
		       COALESCE(c.confidence_score,0), c.is_suppressed, c.window_start, c.window_end,
		       p.run_id, COALESCE(p.ticket_number,''), COALESCE(p.iris_case_id,''), COALESCE(p.promoted_by,''), p.created_at
		FROM soc_feed_clusters c
		LEFT JOIN soc_feed_promotions p
		       ON p.source_item_id = c.aggregation_id AND p.workspace = $` + fmt.Sprintf("%d", len(args)+1) + ` ` +
		qualifyClusterWhere(where) + `
		ORDER BY ` + clusterOrderBySQL(f.SortBy, f.SortDir)

	qArgs := append(append([]any(nil), args...), ws)
	rows, err := pool.Query(ctx, query, qArgs...)
	if err != nil {
		return resp, err
	}
	defer rows.Close()

	var matched []ClusterItem
	for rows.Next() {
		var it ClusterItem
		var promoRunID *string
		var promoTicket, promoIRIS, promoBy string
		var promoAt *time.Time
		if err := rows.Scan(
			&it.AggregationID, &it.TenantID, &it.Status, &it.BlockKey, &it.Domain,
			&it.PrimaryCategory, &it.Category, &it.Subcategory,
			&it.ActionTTP, &it.RuleID, &it.RuleLevel, &it.RuleDescription,
			&it.Actor, &it.Target, &it.EventCount, &it.OCSFSeverityID,
			&it.ConfidenceScore, &it.IsSuppressed, &it.WindowStart, &it.WindowEnd,
			&promoRunID, &promoTicket, &promoIRIS, &promoBy, &promoAt,
		); err != nil {
			return resp, err
		}
		it.Priority = PriorityForCluster(it.BlockKey, it.RuleLevel, it.OCSFSeverityID)
		if filterPrio != "" && filterPrio != "ALL" && it.Priority != filterPrio {
			continue
		}
		if mapped, ok := toMeco[strings.ToLower(it.TenantID)]; ok {
			it.MecopteraTenant = mapped
		}
		if promoRunID != nil && *promoRunID != "" {
			it.AlreadyPromoted = true
			pInfo := &PromotionInfo{
				RunID:        *promoRunID,
				TicketNumber: promoTicket,
				IRISCaseID:   promoIRIS,
				PromotedBy:   promoBy,
			}
			if promoAt != nil {
				pInfo.PromotedAt = *promoAt
			}
			it.Promotion = pInfo
		}
		matched = append(matched, it)
	}

	resp.Total = int64(len(matched))
	if offset < len(matched) {
		end := offset + limit
		if end > len(matched) {
			end = len(matched)
		}
		resp.Items = matched[offset:end]
	}
	return resp, nil
}

func clusterOrderBySQL(sortBy, sortDir string) string {
	dir := "DESC"
	if strings.EqualFold(strings.TrimSpace(sortDir), "asc") {
		dir = "ASC"
	}
	switch strings.ToLower(strings.TrimSpace(sortBy)) {
	case "level":
		return fmt.Sprintf("COALESCE(c.rule_level, 0) %s, COALESCE(c.window_end, c.synced_at) DESC, c.aggregation_id DESC", dir)
	case "events":
		return fmt.Sprintf("c.event_count %s, COALESCE(c.window_end, c.synced_at) DESC, c.aggregation_id DESC", dir)
	case "tenant":
		return fmt.Sprintf("LOWER(c.tenant_id) %s, COALESCE(c.window_end, c.synced_at) DESC, c.aggregation_id DESC", dir)
	case "rule_id":
		return fmt.Sprintf("COALESCE(c.rule_id, '') %s, COALESCE(c.window_end, c.synced_at) DESC, c.aggregation_id DESC", dir)
	default:
		return fmt.Sprintf("COALESCE(c.window_end, c.synced_at) %s, c.aggregation_id %s", dir, dir)
	}
}

func qualifyClusterWhere(where string) string {
	if where == "" {
		return ""
	}
	replacer := strings.NewReplacer(
		"tenant_id", "c.tenant_id",
		"block_key", "c.block_key",
		"primary_category", "c.primary_category",
		"subcategory", "c.subcategory",
		"category", "c.category",
		"action_ttp", "c.action_ttp",
		"domain", "c.domain",
		"is_suppressed", "c.is_suppressed",
		"window_end", "c.window_end",
		"window_start", "c.window_start",
		"synced_at", "c.synced_at",
		"rule_description", "c.rule_description",
		"rule_level", "c.rule_level",
		"rule_id", "c.rule_id",
		"event_count", "c.event_count",
		"actor", "c.actor",
		"target", "c.target",
		"aggregation_id", "c.aggregation_id",
	)
	out := replacer.Replace(where)
	out = strings.ReplaceAll(out, "primary_c.category", "c.primary_category")
	out = strings.ReplaceAll(out, "subc.category", "c.subcategory")
	out = strings.ReplaceAll(out, "c.c.", "c.")
	return out
}

func computeNoiseReductionPct(raw, clusters int64) float64 {
	if raw <= 0 || clusters <= 0 || raw <= clusters {
		return 0
	}
	pct := (1.0 - float64(clusters)/float64(raw)) * 100.0
	return math.Round(pct*10) / 10
}
