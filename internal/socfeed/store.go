package socfeed

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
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

// PurgeExpiredClusters deletes cached dedup clusters older than maxAge (defaults to 24h).
func PurgeExpiredClusters(ctx context.Context, pool *pgxpool.Pool, maxAge time.Duration) (int64, error) {
	if pool == nil {
		return 0, nil
	}
	if maxAge <= 0 {
		maxAge = DefaultRetentionHours * time.Hour
	}
	secs := int64(maxAge.Seconds())
	if secs < 60 {
		secs = 60
	}
	tag, err := pool.Exec(ctx, `
		DELETE FROM soc_feed_clusters
		WHERE COALESCE(window_end, window_start, synced_at) < NOW() - ($1::bigint * INTERVAL '1 second')`, secs)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// LoadExcludeRules reads persisted modular per-tenant DQL exclude rules from pipeline_configs.
func LoadExcludeRules(ctx context.Context, pool *pgxpool.Pool) ([]ExcludeRule, error) {
	if pool == nil {
		return []ExcludeRule{}, nil
	}
	qCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var raw []byte
	err := pool.QueryRow(qCtx, `SELECT value_json FROM pipeline_configs WHERE key = $1`, ExcludeRulesConfigKey).Scan(&raw)
	if err == pgx.ErrNoRows {
		return []ExcludeRule{}, nil
	}
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return []ExcludeRule{}, nil
	}
	var rules []ExcludeRule
	if err := json.Unmarshal(raw, &rules); err != nil {
		return nil, err
	}
	if rules == nil {
		rules = []ExcludeRule{}
	}
	return rules, nil
}

// SaveExcludeRules validates DQL syntax and persists exclude rules into pipeline_configs.
func SaveExcludeRules(ctx context.Context, pool *pgxpool.Pool, rules []ExcludeRule, updatedBy string) error {
	if pool == nil {
		return fmt.Errorf("database belum tersedia")
	}
	now := time.Now().UTC()
	cleaned := make([]ExcludeRule, 0, len(rules))
	for i, r := range rules {
		dql := strings.TrimSpace(r.DQL)
		if _, err := ParseDQL(dql); err != nil {
			name := strings.TrimSpace(r.Name)
			if name == "" {
				name = fmt.Sprintf("#%d", i+1)
			}
			return fmt.Errorf("rule %s: %w", name, err)
		}
		ws := strings.ToLower(strings.TrimSpace(r.Workspace))
		if ws != "asoc" && ws != "soc" && ws != "poc" && ws != "all" {
			ws = "asoc"
		}
		tid := strings.TrimSpace(r.TenantID)
		if tid == "" || strings.EqualFold(tid, "all") {
			tid = "*"
		}
		id := strings.TrimSpace(r.ID)
		if id == "" {
			id = fmt.Sprintf("excl-%d-%d", now.UnixNano(), i)
		}
		createdBy := strings.TrimSpace(r.CreatedBy)
		if createdBy == "" {
			createdBy = strings.TrimSpace(updatedBy)
		}
		cleaned = append(cleaned, ExcludeRule{
			ID:        id,
			Workspace: ws,
			TenantID:  tid,
			Name:      strings.TrimSpace(r.Name),
			DQL:       dql,
			Enabled:   r.Enabled,
			CreatedBy: createdBy,
			UpdatedAt: now,
		})
	}
	payload, err := json.Marshal(cleaned)
	if err != nil {
		return err
	}
	_, err = pool.Exec(ctx, `
		INSERT INTO pipeline_configs (key, value_json, updated_by, updated_at)
		VALUES ($1, $2::jsonb, $3, NOW())
		ON CONFLICT (key) DO UPDATE SET
			value_json = EXCLUDED.value_json,
			updated_by = EXCLUDED.updated_by,
			updated_at = NOW()`,
		ExcludeRulesConfigKey, payload, strings.TrimSpace(updatedBy),
	)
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

func appendPriorityWhere(where string, args []any, priority string, alias string) (string, []any) {
	p := strings.ToUpper(strings.TrimSpace(priority))
	if p != "P0" && p != "P1" && p != "P2" && p != "P3" {
		return where, args
	}
	nextArgs := append(append([]any(nil), args...), p)
	cond := fmt.Sprintf("(%s) = $%d", PriorityCaseSQL(alias), len(nextArgs))
	if strings.TrimSpace(where) == "" {
		return "WHERE " + cond, nextArgs
	}
	return where + " AND " + cond, nextArgs
}

func appendAndExpr(where string, expr string) string {
	if strings.TrimSpace(expr) == "" {
		return where
	}
	if strings.TrimSpace(where) == "" {
		return "WHERE " + expr
	}
	return where + " AND " + expr
}

// QueryOverview aggregates the 6 Bento Blocks directly in PostgreSQL (24h cache) honoring modular DQL exclude rules.
func QueryOverview(ctx context.Context, pool *pgxpool.Pool, cfg Config, f OverviewFilter, sync SyncStatus, excludeRules ...ExcludeRule) (OverviewResponse, error) {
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
		DataSource:     "cache_24h",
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
		Workspace:       ws,
		Tenant:          f.Tenant,
		Priority:        f.Priority,
		Status:          f.Status,
		Range:           f.Range,
		From:            f.From,
		To:              f.To,
		Search:          f.Search,
		MinLevel:        f.MinLevel,
		MaxLevel:        f.MaxLevel,
		RuleID:          f.RuleID,
		RuleDesc:        f.RuleDesc,
		Actor:           f.Actor,
		Target:          f.Target,
		Activity:        f.Activity,
		MinEvents:       f.MinEvents,
		IncludeExcluded: f.IncludeExcluded,
	}
	baseWhere, baseArgs, toMeco := buildClusterWhere(cfg, cf)
	preExcludeWhere, preExcludeArgs := appendPriorityWhere(baseWhere, baseArgs, f.Priority, "")

	compiled := CompileExcludeRules(excludeRules, ws, toMeco)
	var excludedCount int64
	where := preExcludeWhere
	args := preExcludeArgs
	if len(compiled) > 0 {
		exclArgs := append([]any(nil), preExcludeArgs...)
		exclExpr := BuildExcludeSQL(compiled, "", &exclArgs)
		if exclExpr != "" {
			cntWhere := appendAndExpr(preExcludeWhere, exclExpr)
			if err := pool.QueryRow(ctx, `SELECT COUNT(*)::bigint FROM soc_feed_clusters `+cntWhere, exclArgs...).Scan(&excludedCount); err != nil {
				return resp, err
			}
			if !f.IncludeExcluded {
				where = appendAndExpr(preExcludeWhere, "NOT ("+exclExpr+")")
				args = exclArgs
			}
		}
	}
	resp.ExcludedCount = excludedCount

	// 1. SQL GROUP BY aggregation (transfers only distinct block/priority/category buckets).
	aggQuery := `
		SELECT block_key,
		       ` + PriorityCaseSQL("") + ` AS prio,
		       CASE
		         WHEN NULLIF(BTRIM(COALESCE(subcategory,'')), '') IS NOT NULL AND LOWER(BTRIM(subcategory)) <> 'general'
		           THEN BTRIM(subcategory)
		         ELSE COALESCE(NULLIF(BTRIM(category),''), NULLIF(BTRIM(primary_category),''), NULLIF(BTRIM(domain),''), 'Other')
		       END AS cat_label,
		       COUNT(*)::bigint AS cluster_cnt,
		       COALESCE(SUM(event_count), 0)::bigint AS raw_cnt
		FROM soc_feed_clusters ` + where + `
		GROUP BY 1, 2, 3`

	aggRows, err := pool.Query(ctx, aggQuery, args...)
	if err != nil {
		return resp, err
	}
	var totalClusters, totalRaw int64
	for aggRows.Next() {
		var blockKey, prio, catLabel string
		var clusterCnt, rawCnt int64
		if err := aggRows.Scan(&blockKey, &prio, &catLabel, &clusterCnt, &rawCnt); err != nil {
			aggRows.Close()
			return resp, err
		}
		b, ok := blockMap[blockKey]
		if !ok {
			b = blockMap[BlockSystemOps]
		}
		totalClusters += clusterCnt
		totalRaw += rawCnt
		prioCounts[prio] += clusterCnt
		if b.ClusterCount == 0 || priorityRank(prio) > priorityRank(b.MaxPriority) {
			b.MaxPriority = prio
		}
		b.ClusterCount += clusterCnt
		b.RawCount += rawCnt
		b.CategoryCounts[catLabel] += clusterCnt
	}
	if err := aggRows.Err(); err != nil {
		aggRows.Close()
		return resp, err
	}
	aggRows.Close()

	// 2. Top preview per block (at most 6 rows) — skipped when lite=1 (e.g. Split-View inside a category).
	if !f.SkipPreviews {
		previewQuery := `
		SELECT DISTINCT ON (block_key)
		       block_key, aggregation_id, tenant_id,
		       COALESCE(rule_description,''), COALESCE(action_ttp,''),
		       COALESCE(subcategory,''), COALESCE(category,''), COALESCE(primary_category,''), COALESCE(domain,''),
		       COALESCE(actor,''), COALESCE(target,'')
		FROM soc_feed_clusters ` + where + `
		ORDER BY block_key, COALESCE(window_end, synced_at) DESC, event_count DESC`

		pRows, err := pool.Query(ctx, previewQuery, args...)
		if err != nil {
			return resp, err
		}
		for pRows.Next() {
			var blockKey, aggID, tenantID, ruleDesc, actionTTP, subcat, cat, primCat, domain, actor, target string
			if err := pRows.Scan(&blockKey, &aggID, &tenantID, &ruleDesc, &actionTTP, &subcat, &cat, &primCat, &domain, &actor, &target); err != nil {
				pRows.Close()
				return resp, err
			}
			b, ok := blockMap[blockKey]
			if !ok {
				b = blockMap[BlockSystemOps]
			}
			if b.TopPreview != nil {
				continue
			}
			catLabel := "Other"
			if sub := strings.TrimSpace(subcat); sub != "" && !strings.EqualFold(sub, "general") {
				catLabel = sub
			} else {
				catLabel = firstNonEmpty(cat, primCat, domain, "Other")
			}
			b.TopPreview = &TopPreview{
				AggregationID: aggID,
				Title:         firstNonEmpty(ruleDesc, actionTTP, catLabel),
				Actor:         actor,
				Target:        target,
				TenantID:      tenantID,
			}
		}
		if err := pRows.Err(); err != nil {
			pRows.Close()
			return resp, err
		}
		pRows.Close()
	}

	// 3. Distinct tenant list sorted in SQL (keep all tenants visible so users can manage exclude rules per tenant).
	tenantCond := appendAndExpr(preExcludeWhere, "tenant_id <> ''")
	tRows, err := pool.Query(ctx, `SELECT DISTINCT tenant_id FROM soc_feed_clusters `+tenantCond+` ORDER BY tenant_id ASC`, preExcludeArgs...)
	if err != nil {
		return resp, err
	}
	for tRows.Next() {
		var tenant string
		if err := tRows.Scan(&tenant); err != nil {
			tRows.Close()
			return resp, err
		}
		if tenant != "" {
			resp.Tenants = append(resp.Tenants, tenant)
		}
	}
	if err := tRows.Err(); err != nil {
		tRows.Close()
		return resp, err
	}
	tRows.Close()

	resp.TotalClusters = totalClusters
	resp.TotalRawAlerts = totalRaw
	resp.NoiseReductionPct = computeNoiseReductionPct(totalRaw, totalClusters)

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

// QueryClusters returns a single SQL-paginated page of filtered dedup clusters enriched with promotion status & exclude metadata.
func QueryClusters(ctx context.Context, pool *pgxpool.Pool, cfg Config, f ClusterFilter, excludeRules ...ExcludeRule) (ClusterListResponse, error) {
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
		OK:         true,
		Workspace:  ws,
		DataSource: "cache_24h",
		Limit:      limit,
		Offset:     offset,
		Items:      []ClusterItem{},
	}
	if pool == nil {
		return resp, nil
	}

	baseWhere, baseArgs, toMeco := buildClusterWhere(cfg, f)
	qWhere := qualifyClusterWhere(baseWhere)
	preExcludeWhere, preExcludeArgs := appendPriorityWhere(qWhere, baseArgs, f.Priority, "c")

	compiled := CompileExcludeRules(excludeRules, ws, toMeco)
	var excludedCount int64
	whereSQL := preExcludeWhere
	whereArgs := preExcludeArgs
	if len(compiled) > 0 {
		exclArgs := append([]any(nil), preExcludeArgs...)
		exclExpr := BuildExcludeSQL(compiled, "c", &exclArgs)
		if exclExpr != "" {
			cntWhere := appendAndExpr(preExcludeWhere, exclExpr)
			if err := pool.QueryRow(ctx, `SELECT COUNT(*)::bigint FROM soc_feed_clusters c `+cntWhere, exclArgs...).Scan(&excludedCount); err != nil {
				return resp, err
			}
			if !f.IncludeExcluded {
				whereSQL = appendAndExpr(preExcludeWhere, "NOT ("+exclExpr+")")
				whereArgs = exclArgs
			}
		}
	}
	resp.ExcludedCount = excludedCount

	wsArgIdx := len(whereArgs) + 1
	limitArgIdx := len(whereArgs) + 2
	offsetArgIdx := len(whereArgs) + 3

	query := `
		SELECT c.aggregation_id, c.tenant_id, c.status, c.block_key, COALESCE(c.domain,''),
		       COALESCE(c.primary_category,''), COALESCE(c.category,''), COALESCE(c.subcategory,''),
		       COALESCE(c.action_ttp,''), COALESCE(c.rule_id,''), COALESCE(c.rule_level,0), COALESCE(c.rule_description,''),
		       COALESCE(c.actor,''), COALESCE(c.target,''), c.event_count, COALESCE(c.ocsf_severity_id,0),
		       COALESCE(c.confidence_score,0), c.is_suppressed, c.window_start, c.window_end, c.payload,
		       p.run_id, COALESCE(p.ticket_number,''), COALESCE(p.iris_case_id,''), COALESCE(p.promoted_by,''), p.created_at,
		       COUNT(*) OVER()::bigint AS total_matched
		FROM soc_feed_clusters c
		LEFT JOIN soc_feed_promotions p
		       ON p.source_item_id = c.aggregation_id AND p.workspace = $` + fmt.Sprintf("%d", wsArgIdx) + ` ` +
		whereSQL + `
		ORDER BY ` + clusterOrderBySQL(f.SortBy, f.SortDir) + `
		LIMIT $` + fmt.Sprintf("%d", limitArgIdx) + ` OFFSET $` + fmt.Sprintf("%d", offsetArgIdx)

	qArgs := append(append([]any(nil), whereArgs...), ws, limit, offset)
	rows, err := pool.Query(ctx, query, qArgs...)
	if err != nil {
		return resp, err
	}
	defer rows.Close()

	var totalMatched int64
	for rows.Next() {
		var it ClusterItem
		var payload []byte
		var promoRunID *string
		var promoTicket, promoIRIS, promoBy string
		var promoAt *time.Time
		if err := rows.Scan(
			&it.AggregationID, &it.TenantID, &it.Status, &it.BlockKey, &it.Domain,
			&it.PrimaryCategory, &it.Category, &it.Subcategory,
			&it.ActionTTP, &it.RuleID, &it.RuleLevel, &it.RuleDescription,
			&it.Actor, &it.Target, &it.EventCount, &it.OCSFSeverityID,
			&it.ConfidenceScore, &it.IsSuppressed, &it.WindowStart, &it.WindowEnd, &payload,
			&promoRunID, &promoTicket, &promoIRIS, &promoBy, &promoAt,
			&totalMatched,
		); err != nil {
			return resp, err
		}
		it.Priority = PriorityForCluster(it.BlockKey, it.RuleLevel, it.OCSFSeverityID)
		if mapped, ok := toMeco[strings.ToLower(it.TenantID)]; ok {
			it.MecopteraTenant = mapped
		}
		if f.IncludeExcluded && len(compiled) > 0 {
			rec := ClusterRecord{
				AggregationID:   it.AggregationID,
				TenantID:        it.TenantID,
				Status:          it.Status,
				BlockKey:        it.BlockKey,
				Domain:          it.Domain,
				PrimaryCategory: it.PrimaryCategory,
				Category:        it.Category,
				Subcategory:     it.Subcategory,
				ActionTTP:       it.ActionTTP,
				RuleID:          it.RuleID,
				RuleLevel:       it.RuleLevel,
				RuleDescription: it.RuleDescription,
				Actor:           it.Actor,
				Target:          it.Target,
				EventCount:      it.EventCount,
				OCSFSeverityID:  it.OCSFSeverityID,
				Payload:         payload,
			}
			if matched := MatchExcludeRules(compiled, rec, it.MecopteraTenant); len(matched) > 0 {
				it.Excluded = true
				it.ExcludedBy = matched
			}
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
		resp.Items = append(resp.Items, it)
	}
	if err := rows.Err(); err != nil {
		return resp, err
	}

	if len(resp.Items) == 0 && offset > 0 {
		if err := pool.QueryRow(ctx, `SELECT COUNT(*)::bigint FROM soc_feed_clusters c `+whereSQL, whereArgs...).Scan(&totalMatched); err != nil {
			return resp, err
		}
	}
	resp.Total = totalMatched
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
