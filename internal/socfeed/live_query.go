package socfeed

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	historicalWindowTTL   = 3 * time.Minute
	historicalClusterTTL  = 5 * time.Minute
	maxHistoricalWindows  = 12
	maxHistoricalClusters = 15000
	maxHistoricalPages    = 50
	maxHistoricalDuration = 25 * time.Second
)

type cachedWindow struct {
	records   []ClusterRecord
	truncated bool
	fetchedAt time.Time
}

type cachedCluster struct {
	rec       ClusterRecord
	expiresAt time.Time
}

// HistoricalCache stores short-lived RAM caches of on-demand >24h upstream Export API queries
// so historical ranges never bloat PostgreSQL and cluster inspection/promotion stays seamless.
type HistoricalCache struct {
	mu       sync.RWMutex
	windows  map[string]cachedWindow
	clusters map[string]cachedCluster
}

// NewHistoricalCache creates an empty bounded RAM cache.
func NewHistoricalCache() *HistoricalCache {
	return &HistoricalCache{
		windows:  make(map[string]cachedWindow),
		clusters: make(map[string]cachedCluster),
	}
}

func (c *HistoricalCache) windowKey(baseURL string, from, to *time.Time, tenant string) string {
	fStr := "none"
	if from != nil {
		// Bucket into 5-minute intervals so tweaking filters reuses fetched historical records.
		fStr = from.UTC().Truncate(5 * time.Minute).Format(time.RFC3339)
	}
	tStr := "now"
	if to != nil {
		tStr = to.UTC().Truncate(5 * time.Minute).Format(time.RFC3339)
	}
	return fmt.Sprintf("%s|%s|%s|%s", strings.TrimRight(strings.ToLower(strings.TrimSpace(baseURL)), "/"), fStr, tStr, strings.ToLower(strings.TrimSpace(tenant)))
}

func (c *HistoricalCache) getWindow(key string) (cachedWindow, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	w, ok := c.windows[key]
	if !ok || time.Since(w.fetchedAt) > historicalWindowTTL {
		return cachedWindow{}, false
	}
	return w, true
}

func (c *HistoricalCache) putWindow(key string, records []ClusterRecord, truncated bool) {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()

	if len(c.windows) >= maxHistoricalWindows {
		var oldestKey string
		var oldestAt time.Time
		for k, v := range c.windows {
			if oldestKey == "" || v.fetchedAt.Before(oldestAt) {
				oldestKey = k
				oldestAt = v.fetchedAt
			}
		}
		if oldestKey != "" {
			delete(c.windows, oldestKey)
		}
	}
	c.windows[key] = cachedWindow{
		records:   records,
		truncated: truncated,
		fetchedAt: now,
	}

	exp := now.Add(historicalClusterTTL)
	if len(c.clusters) > maxHistoricalClusters {
		for k, v := range c.clusters {
			if now.After(v.expiresAt) {
				delete(c.clusters, k)
			}
		}
	}
	for _, r := range records {
		if len(c.clusters) >= maxHistoricalClusters {
			break
		}
		c.clusters[r.AggregationID] = cachedCluster{rec: r, expiresAt: exp}
	}
}

// LookupCluster returns a cached historical cluster by aggregation_id if present and unexpired.
func (c *HistoricalCache) LookupCluster(aggID string) *ClusterRecord {
	if c == nil || strings.TrimSpace(aggID) == "" {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	entry, ok := c.clusters[aggID]
	if !ok || time.Now().After(entry.expiresAt) {
		return nil
	}
	cp := entry.rec
	return &cp
}

// NeedsLiveHistoricalQuery returns true when the requested time window starts older than the 24h DB retention cache
// (with a 5-minute grace margin so "24h" presets always stay on the local DB cache).
func NeedsLiveHistoricalQuery(rng string, from, to *time.Time) bool {
	if strings.EqualFold(strings.TrimSpace(rng), "24h") && from == nil && to == nil {
		return false
	}
	resolvedFrom, _ := resolveTimeRange(rng, from, to)
	if resolvedFrom == nil {
		return false
	}
	return resolvedFrom.Before(time.Now().UTC().Add(-DefaultRetentionHours*time.Hour - 5*time.Minute))
}

// FetchHistoricalWindow queries upstream DEDUP-01 on demand for [from, to] without persisting rows into PostgreSQL.
func FetchHistoricalWindow(
	ctx context.Context,
	client *Client,
	cache *HistoricalCache,
	from, to *time.Time,
	tenant string,
) ([]ClusterRecord, bool, error) {
	if client == nil {
		return nil, false, nil
	}
	reqTenant := strings.TrimSpace(tenant)
	if strings.EqualFold(reqTenant, "all") {
		reqTenant = ""
	}
	cacheKey := ""
	if cache != nil {
		cacheKey = cache.windowKey(client.rootURL, from, to, reqTenant)
		if hit, ok := cache.getWindow(cacheKey); ok {
			return hit.records, hit.truncated, nil
		}
	}

	since := ""
	if from != nil {
		// Subtract 1 minute to ensure boundary inclusivity across upstream cursor comparisons.
		since = from.UTC().Add(-1 * time.Minute).Format(time.RFC3339)
	}
	afterID := ""
	startedAt := time.Now()
	var records []ClusterRecord
	seen := make(map[string]struct{}, 512)
	truncated := false

	for page := 0; page < maxHistoricalPages; page++ {
		if ctx.Err() != nil {
			return records, true, ctx.Err()
		}
		if page > 0 && time.Since(startedAt) >= maxHistoricalDuration {
			truncated = true
			break
		}
		resp, err := client.Dedup(ctx, since, afterID, reqTenant, "", "", dedupPageSize, false)
		if err != nil {
			if len(records) > 0 {
				truncated = true
				break
			}
			return nil, false, err
		}
		if len(resp.Items) == 0 {
			break
		}
		for _, raw := range resp.Items {
			rec, ok := ExtractClusterRecord(raw)
			if !ok {
				continue
			}
			if _, dup := seen[rec.AggregationID]; dup {
				continue
			}
			seen[rec.AggregationID] = struct{}{}
			records = append(records, rec)
		}

		nextSince := strings.TrimSpace(resp.NextSince)
		nextAfterID := strings.TrimSpace(resp.NextAfterID)
		if nextSince != "" {
			since = nextSince
			afterID = nextAfterID
			if to != nil {
				if nsTime := parseTimePtr(nextSince); nsTime != nil && nsTime.After(to.UTC().Add(1*time.Hour)) {
					break
				}
			}
		}
		if !resp.HasMore {
			break
		}
		if page == maxHistoricalPages-1 {
			truncated = true
		}
	}

	if cache != nil {
		cache.putWindow(cacheKey, records, truncated)
	}
	return records, truncated, nil
}

func recordEffectiveTime(rec ClusterRecord) time.Time {
	if rec.WindowEnd != nil {
		return rec.WindowEnd.UTC()
	}
	if rec.WindowStart != nil {
		return rec.WindowStart.UTC()
	}
	return rec.SyncedAt.UTC()
}

func matchesBaseClusterFilter(
	rec ClusterRecord,
	scopedTenants map[string]struct{},
	scoped bool,
	f ClusterFilter,
	fromTime, toTime *time.Time,
) bool {
	if scoped {
		if _, ok := scopedTenants[strings.ToLower(rec.TenantID)]; !ok {
			return false
		}
	}
	if t := strings.TrimSpace(f.Tenant); t != "" && !strings.EqualFold(t, "all") && !strings.EqualFold(rec.TenantID, t) {
		return false
	}
	if b := strings.TrimSpace(f.Block); b != "" && !strings.EqualFold(b, "all") && !strings.EqualFold(rec.BlockKey, b) {
		return false
	}
	if cat := strings.TrimSpace(f.Category); cat != "" && !strings.EqualFold(cat, "all") {
		if !strings.EqualFold(rec.Category, cat) &&
			!strings.EqualFold(rec.Subcategory, cat) &&
			!strings.EqualFold(rec.PrimaryCategory, cat) {
			return false
		}
	}
	if !strings.EqualFold(strings.TrimSpace(f.Status), "all") && rec.IsSuppressed {
		return false
	}
	eff := recordEffectiveTime(rec)
	if fromTime != nil && eff.Before(*fromTime) {
		return false
	}
	if toTime != nil && eff.After(*toTime) {
		return false
	}
	if s := strings.ToLower(strings.TrimSpace(f.Search)); s != "" {
		found := strings.Contains(strings.ToLower(rec.RuleDescription), s) ||
			strings.Contains(strings.ToLower(rec.Actor), s) ||
			strings.Contains(strings.ToLower(rec.Target), s) ||
			strings.Contains(strings.ToLower(rec.RuleID), s) ||
			strings.Contains(strings.ToLower(rec.AggregationID), s)
		if !found {
			return false
		}
	}
	if f.MinLevel != nil && rec.RuleLevel < *f.MinLevel {
		return false
	}
	if f.MaxLevel != nil && rec.RuleLevel > *f.MaxLevel {
		return false
	}
	if v := strings.ToLower(strings.TrimSpace(f.RuleID)); v != "" && !strings.Contains(strings.ToLower(rec.RuleID), v) {
		return false
	}
	if v := strings.ToLower(strings.TrimSpace(f.RuleDesc)); v != "" && !strings.Contains(strings.ToLower(rec.RuleDescription), v) {
		return false
	}
	if v := strings.ToLower(strings.TrimSpace(f.Actor)); v != "" && !strings.Contains(strings.ToLower(rec.Actor), v) {
		return false
	}
	if v := strings.ToLower(strings.TrimSpace(f.Target)); v != "" && !strings.Contains(strings.ToLower(rec.Target), v) {
		return false
	}
	if v := strings.ToLower(strings.TrimSpace(f.Activity)); v != "" {
		found := strings.Contains(strings.ToLower(rec.ActionTTP), v) ||
			strings.Contains(strings.ToLower(rec.Category), v) ||
			strings.Contains(strings.ToLower(rec.Subcategory), v) ||
			strings.Contains(strings.ToLower(rec.Domain), v)
		if !found {
			return false
		}
	}
	if f.MinEvents != nil && *f.MinEvents > 0 && rec.EventCount < *f.MinEvents {
		return false
	}
	if p := strings.ToUpper(strings.TrimSpace(f.Priority)); p == "P0" || p == "P1" || p == "P2" || p == "P3" {
		if PriorityForCluster(rec.BlockKey, rec.RuleLevel, rec.OCSFSeverityID) != p {
			return false
		}
	}
	return true
}

func makeScopedTenantSet(sourceTenants []string) map[string]struct{} {
	s := make(map[string]struct{}, len(sourceTenants))
	for _, t := range sourceTenants {
		s[strings.ToLower(t)] = struct{}{}
	}
	return s
}

func clusterCategoryLabel(rec ClusterRecord) string {
	if sub := strings.TrimSpace(rec.Subcategory); sub != "" && !strings.EqualFold(sub, "general") {
		return sub
	}
	return firstNonEmpty(rec.Category, rec.PrimaryCategory, rec.Domain, "Other")
}

// QueryOverviewLive computes the 6-block Bento overview directly from live upstream Export API (>24h ranges).
func QueryOverviewLive(
	ctx context.Context,
	client *Client,
	cache *HistoricalCache,
	cfg Config,
	f OverviewFilter,
	excludeRules []ExcludeRule,
	sync SyncStatus,
) (OverviewResponse, error) {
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
		DataSource:     "live_api",
		PriorityCounts: prioCounts,
		Tenants:        []string{},
		Blocks:         make([]BentoBlockSummary, 0, len(blocks)),
		Sync:           sync,
	}

	fromTime, toTime := resolveTimeRange(f.Range, f.From, f.To)
	records, truncated, err := FetchHistoricalWindow(ctx, client, cache, fromTime, toTime, f.Tenant)
	if err != nil {
		return resp, err
	}
	resp.LiveTruncated = truncated

	sourceTenants, toMeco, scoped := ResolveWorkspaceTenants(cfg, ws)
	scopedSet := makeScopedTenantSet(sourceTenants)
	compiled := CompileExcludeRules(excludeRules, ws, toMeco)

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

	tenantSet := make(map[string]struct{})
	var totalClusters, totalRaw, excludedCount int64
	previewTime := make(map[string]time.Time)

	for _, rec := range records {
		if !matchesBaseClusterFilter(rec, scopedSet, scoped, cf, fromTime, toTime) {
			continue
		}
		mappedTenant := toMeco[strings.ToLower(rec.TenantID)]
		matchedRules := MatchExcludeRules(compiled, rec, mappedTenant)
		isExcluded := len(matchedRules) > 0
		if isExcluded {
			excludedCount++
			if !f.IncludeExcluded {
				continue
			}
		}

		b, ok := blockMap[rec.BlockKey]
		if !ok {
			b = blockMap[BlockSystemOps]
		}
		prio := PriorityForCluster(rec.BlockKey, rec.RuleLevel, rec.OCSFSeverityID)
		totalClusters++
		totalRaw += rec.EventCount
		prioCounts[prio]++
		if b.ClusterCount == 0 || priorityRank(prio) > priorityRank(b.MaxPriority) {
			b.MaxPriority = prio
		}
		b.ClusterCount++
		b.RawCount += rec.EventCount
		catLabel := clusterCategoryLabel(rec)
		b.CategoryCounts[catLabel]++

		if !f.SkipPreviews {
			eff := recordEffectiveTime(rec)
			if b.TopPreview == nil || eff.After(previewTime[b.BlockKey]) {
				previewTime[b.BlockKey] = eff
				b.TopPreview = &TopPreview{
					AggregationID: rec.AggregationID,
					Title:         firstNonEmpty(rec.RuleDescription, rec.ActionTTP, catLabel),
					Actor:         rec.Actor,
					Target:        rec.Target,
					TenantID:      rec.TenantID,
				}
			}
		}
		if rec.TenantID != "" {
			tenantSet[rec.TenantID] = struct{}{}
		}
	}

	tenants := make([]string, 0, len(tenantSet))
	for t := range tenantSet {
		tenants = append(tenants, t)
	}
	sort.Strings(tenants)
	resp.Tenants = tenants
	resp.TotalClusters = totalClusters
	resp.TotalRawAlerts = totalRaw
	resp.ExcludedCount = excludedCount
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

// QueryClustersLive filters, excludes, sorts, and paginates live upstream Export API (>24h) clusters in Go.
func QueryClustersLive(
	ctx context.Context,
	pool *pgxpool.Pool,
	client *Client,
	cache *HistoricalCache,
	cfg Config,
	f ClusterFilter,
	excludeRules []ExcludeRule,
) (ClusterListResponse, error) {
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
		DataSource: "live_api",
		Limit:      limit,
		Offset:     offset,
		Items:      []ClusterItem{},
	}

	fromTime, toTime := resolveTimeRange(f.Range, f.From, f.To)
	records, truncated, err := FetchHistoricalWindow(ctx, client, cache, fromTime, toTime, f.Tenant)
	if err != nil {
		return resp, err
	}
	resp.LiveTruncated = truncated

	sourceTenants, toMeco, scoped := ResolveWorkspaceTenants(cfg, ws)
	scopedSet := makeScopedTenantSet(sourceTenants)
	compiled := CompileExcludeRules(excludeRules, ws, toMeco)

	type candidate struct {
		rec        ClusterRecord
		excludedBy []string
	}
	var filtered []candidate
	var excludedCount int64

	for _, rec := range records {
		if !matchesBaseClusterFilter(rec, scopedSet, scoped, f, fromTime, toTime) {
			continue
		}
		mappedTenant := toMeco[strings.ToLower(rec.TenantID)]
		matchedRules := MatchExcludeRules(compiled, rec, mappedTenant)
		if len(matchedRules) > 0 {
			excludedCount++
			if !f.IncludeExcluded {
				continue
			}
		}
		filtered = append(filtered, candidate{rec: rec, excludedBy: matchedRules})
	}

	sortDesc := !strings.EqualFold(strings.TrimSpace(f.SortDir), "asc")
	sortBy := strings.ToLower(strings.TrimSpace(f.SortBy))
	sort.Slice(filtered, func(i, j int) bool {
		a, b := filtered[i].rec, filtered[j].rec
		var cmp int
		switch sortBy {
		case "level":
			cmp = a.RuleLevel - b.RuleLevel
		case "events":
			if a.EventCount < b.EventCount {
				cmp = -1
			} else if a.EventCount > b.EventCount {
				cmp = 1
			}
		case "tenant":
			cmp = strings.Compare(strings.ToLower(a.TenantID), strings.ToLower(b.TenantID))
		case "rule_id":
			cmp = strings.Compare(a.RuleID, b.RuleID)
		default:
			ta, tb := recordEffectiveTime(a), recordEffectiveTime(b)
			if ta.Before(tb) {
				cmp = -1
			} else if ta.After(tb) {
				cmp = 1
			}
		}
		if cmp == 0 {
			cmp = strings.Compare(a.AggregationID, b.AggregationID)
		}
		if sortDesc {
			return cmp > 0
		}
		return cmp < 0
	})

	resp.Total = int64(len(filtered))
	resp.ExcludedCount = excludedCount

	if offset >= len(filtered) {
		return resp, nil
	}
	end := offset + limit
	if end > len(filtered) {
		end = len(filtered)
	}
	slice := filtered[offset:end]

	ids := make([]string, len(slice))
	for i, c := range slice {
		ids[i] = c.rec.AggregationID
	}
	promos, _ := GetPromotions(ctx, pool, ws, ids)

	for _, c := range slice {
		r := c.rec
		it := ClusterItem{
			AggregationID:   r.AggregationID,
			TenantID:        r.TenantID,
			MecopteraTenant: toMeco[strings.ToLower(r.TenantID)],
			Status:          r.Status,
			BlockKey:        r.BlockKey,
			Domain:          r.Domain,
			PrimaryCategory: r.PrimaryCategory,
			Category:        r.Category,
			Subcategory:     r.Subcategory,
			ActionTTP:       r.ActionTTP,
			Priority:        PriorityForCluster(r.BlockKey, r.RuleLevel, r.OCSFSeverityID),
			RuleID:          r.RuleID,
			RuleLevel:       r.RuleLevel,
			RuleDescription: r.RuleDescription,
			Actor:           r.Actor,
			Target:          r.Target,
			EventCount:      r.EventCount,
			OCSFSeverityID:  r.OCSFSeverityID,
			ConfidenceScore: r.ConfidenceScore,
			IsSuppressed:    r.IsSuppressed,
			WindowStart:     r.WindowStart,
			WindowEnd:       r.WindowEnd,
		}
		if len(c.excludedBy) > 0 {
			it.Excluded = true
			it.ExcludedBy = c.excludedBy
		}
		if p, ok := promos[r.AggregationID]; ok {
			it.AlreadyPromoted = true
			cp := p
			it.Promotion = &cp
		}
		resp.Items = append(resp.Items, it)
	}
	return resp, nil
}
