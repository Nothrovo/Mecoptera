package socfeed

import (
	"encoding/json"
	"time"
)

// ConfigKey is the pipeline_configs key storing SOC Feed settings.
const ConfigKey = "soc_feed_config"

// ExcludeRulesConfigKey is the pipeline_configs key storing modular per-tenant DQL exclude rules.
const ExcludeRulesConfigKey = "soc_feed_exclude_rules"

// DefaultRetentionHours bounds how long dedup clusters are retained in Core DB.
const DefaultRetentionHours = 24

// SecretKeyAPIKey is the encrypted_secrets key storing the Export API key.
const SecretKeyAPIKey = "soc_feed_api_key"

// ExcludeRule defines a modular DQL exclude rule scoped to a workspace and tenant (or "*" for all).
type ExcludeRule struct {
	ID        string    `json:"id"`
	Workspace string    `json:"workspace"` // "asoc" | "soc" | "poc" | "all"
	TenantID  string    `json:"tenantId"`  // specific tenant ID or "*"
	Name      string    `json:"name"`
	DQL       string    `json:"dql"`
	Enabled   bool      `json:"enabled"`
	CreatedBy string    `json:"createdBy,omitempty"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// DefaultInitialLookbackHours bounds initial sync when no cursor exists yet.
const DefaultInitialLookbackHours = 24

// MinInitialLookbackHours and MaxInitialLookbackHours define allowed lookback bounds.
const (
	MinInitialLookbackHours = 1
	MaxInitialLookbackHours = 720
)

// TenantMapping maps an upstream dashboard tenant_id to a Mecoptera workspace & tenant.
type TenantMapping struct {
	SourceTenantID  string `json:"sourceTenantId"`
	MecopteraTenant string `json:"mecopteraTenant"`
	Workspace       string `json:"workspace"`
}

// Config holds runtime settings for pulling from the upstream Export API v2.1 (DEDUP-01 & DEDUP-02).
type Config struct {
	Enabled              bool            `json:"enabled"`
	BaseURL              string          `json:"baseUrl"`
	APIKey               string          `json:"apiKey,omitempty"`
	HasAPIKey            bool            `json:"hasApiKey,omitempty"`
	VerifyTLS            bool            `json:"verifyTls"`
	TimeoutSeconds       int             `json:"timeoutSeconds"`
	SyncIntervalSeconds  int             `json:"syncIntervalSeconds"`
	InitialLookbackHours int             `json:"initialLookbackHours"`
	DefaultSampleLimit   int             `json:"defaultSampleLimit"`
	DefaultGPUProfile    string          `json:"defaultGpuProfile"`
	TenantMappings       []TenantMapping `json:"tenantMappings"`
}

// ConfigOverride allows partial unsaved config overrides (e.g., for POST /api/soc-feed/test).
type ConfigOverride struct {
	Enabled              *bool           `json:"enabled,omitempty"`
	BaseURL              string          `json:"baseUrl,omitempty"`
	APIKey               string          `json:"apiKey,omitempty"`
	ClearAPIKey          bool            `json:"clearApiKey,omitempty"`
	VerifyTLS            *bool           `json:"verifyTls,omitempty"`
	TimeoutSeconds       *int            `json:"timeoutSeconds,omitempty"`
	SyncIntervalSeconds  *int            `json:"syncIntervalSeconds,omitempty"`
	InitialLookbackHours *int            `json:"initialLookbackHours,omitempty"`
	DefaultSampleLimit   *int            `json:"defaultSampleLimit,omitempty"`
	DefaultGPUProfile    string          `json:"defaultGpuProfile,omitempty"`
	TenantMappings       []TenantMapping `json:"tenantMappings,omitempty"`
}

// ExportSummaryResponse summarizes connectivity and parity returned by DEDUP-01 (?limit=1&include_total=true).
type ExportSummaryResponse struct {
	SchemaVersion string `json:"schema_version"`
	DedupClosed   int64  `json:"dedup_closed"`
	Count         int    `json:"count,omitempty"`
}

// ExportDedupResponse mirrors GET /api/v1/export/dedup (DEDUP-01).
type ExportDedupResponse struct {
	SchemaVersion string           `json:"schema_version"`
	DedupClosed   *int64           `json:"dedup_closed,omitempty"`
	Count         int              `json:"count"`
	HasMore       bool             `json:"has_more"`
	NextSince     string           `json:"next_since"`
	NextAfterID   string           `json:"next_after_id"`
	Items         []map[string]any `json:"items"`
}

// ExportAlertItem mirrors an item inside GET /api/v1/export/clusters/{id}/alerts (DEDUP-02).
type ExportAlertItem struct {
	EventID    string         `json:"event_id"`
	Timestamp  string         `json:"timestamp"`
	IngestedAt string         `json:"ingested_at"`
	TenantID   string         `json:"tenant_id"`
	Normalized map[string]any `json:"normalized,omitempty"`
	RawPayload any            `json:"raw_payload,omitempty"`
}

// ExportAlertsResponse mirrors GET /api/v1/export/clusters/{id}/alerts (DEDUP-02).
type ExportAlertsResponse struct {
	SchemaVersion     string            `json:"schema_version"`
	AggregationID     string            `json:"aggregation_id"`
	Total             int               `json:"total"`
	Limit             int               `json:"limit"`
	Offset            int               `json:"offset"`
	Count             int               `json:"count"`
	HasMore           bool              `json:"has_more"`
	IncludeRaw        bool              `json:"include_raw"`
	IncludeNormalized bool              `json:"include_normalized"`
	Items             []ExportAlertItem `json:"items"`
}

// SyncCursor represents a row in soc_feed_sync_cursors.
type SyncCursor struct {
	StreamName   string          `json:"streamName"`
	LastSince    *time.Time      `json:"lastSince,omitempty"`
	LastAfterID  string          `json:"lastAfterId,omitempty"`
	LastSummary  json.RawMessage `json:"lastSummary,omitempty"`
	LastSyncedAt time.Time       `json:"lastSyncedAt"`
}

// ClusterRecord represents a cached dedup cluster row in soc_feed_clusters.
type ClusterRecord struct {
	AggregationID   string          `json:"aggregationId"`
	TenantID        string          `json:"tenantId"`
	Status          string          `json:"status"`
	Domain          string          `json:"domain"`
	PrimaryCategory string          `json:"primaryCategory"`
	Category        string          `json:"category"`
	Subcategory     string          `json:"subcategory"`
	ActionTTP       string          `json:"actionTtp"`
	BlockKey        string          `json:"blockKey"`
	RuleID          string          `json:"ruleId"`
	RuleLevel       int             `json:"ruleLevel"`
	RuleDescription string          `json:"ruleDescription"`
	Actor           string          `json:"actor"`
	Target          string          `json:"target"`
	EventCount      int64           `json:"eventCount"`
	OCSFSeverityID  int             `json:"ocsfSeverityId"`
	ConfidenceScore float64         `json:"confidenceScore"`
	IsSuppressed    bool            `json:"isSuppressed"`
	WindowStart     *time.Time      `json:"windowStart,omitempty"`
	WindowEnd       *time.Time      `json:"windowEnd,omitempty"`
	Payload         json.RawMessage `json:"payload,omitempty"`
	SyncedAt        time.Time       `json:"syncedAt"`
}

// PromotionRecord represents a row in soc_feed_promotions.
type PromotionRecord struct {
	SourceItemID string    `json:"sourceItemId"`
	Workspace    string    `json:"workspace"`
	RunID        string    `json:"runId"`
	TicketNumber string    `json:"ticketNumber,omitempty"`
	IRISCaseID   string    `json:"irisCaseId,omitempty"`
	PromotedBy   string    `json:"promotedBy,omitempty"`
	CreatedAt    time.Time `json:"createdAt"`
}

// PromotionInfo holds promotion metadata enriched onto ClusterItem responses.
type PromotionInfo struct {
	RunID        string    `json:"runId"`
	TicketNumber string    `json:"ticketNumber,omitempty"`
	IRISCaseID   string    `json:"irisCaseId,omitempty"`
	PromotedBy   string    `json:"promotedBy,omitempty"`
	PromotedAt   time.Time `json:"promotedAt"`
}

// TopPreview summarizes the highest-signal cluster for a Bento block card.
type TopPreview struct {
	AggregationID string `json:"aggregationId"`
	Title         string `json:"title"`
	Actor         string `json:"actor"`
	Target        string `json:"target"`
	TenantID      string `json:"tenantId"`
}

// BentoBlockSummary summarizes one of the 6 Bento Blocks.
type BentoBlockSummary struct {
	BlockKey       string           `json:"blockKey"`
	Title          string           `json:"title"`
	BasePriority   string           `json:"basePriority"`
	ClusterCount   int64            `json:"clusterCount"`
	RawCount       int64            `json:"rawCount"`
	NoisePct       float64          `json:"noisePct"`
	MaxPriority    string           `json:"maxPriority"`
	CategoryCounts map[string]int64 `json:"categoryCounts"`
	TopPreview     *TopPreview      `json:"topPreview,omitempty"`
}

// SyncStatus reports live health/progress of the background incremental syncer.
type SyncStatus struct {
	Enabled         bool                   `json:"enabled"`
	Configured      bool                   `json:"configured"`
	Syncing         bool                   `json:"syncing"`
	Stopped         bool                   `json:"stopped,omitempty"`
	HasMore         bool                   `json:"hasMore,omitempty"`
	CursorSince     *time.Time             `json:"cursorSince,omitempty"`
	LastSyncAt      *time.Time             `json:"lastSyncAt,omitempty"`
	LastSuccessAt   *time.Time             `json:"lastSuccessAt,omitempty"`
	LastError       string                 `json:"lastError,omitempty"`
	LastDedupSynced int                    `json:"lastDedupSynced"`
	Summary         *ExportSummaryResponse `json:"summary,omitempty"`
}

// OverviewFilter specifies filters for GET /api/soc-feed/overview.
type OverviewFilter struct {
	Workspace       string
	Tenant          string
	Priority        string
	Status          string // active_no_fp | all
	Range           string // 24h | 7d | 30d | all
	From            *time.Time
	To              *time.Time
	Search          string
	MinLevel        *int
	MaxLevel        *int
	RuleID          string
	RuleDesc        string
	Actor           string
	Target          string
	Activity        string
	MinEvents       *int64
	IncludeExcluded bool
	SkipPreviews    bool
}

// OverviewResponse is returned by GET /api/soc-feed/overview.
type OverviewResponse struct {
	OK                bool                `json:"ok"`
	Workspace         string              `json:"workspace"`
	TotalRawAlerts    int64               `json:"totalRawAlerts"`
	TotalClusters     int64               `json:"totalClusters"`
	NoiseReductionPct float64             `json:"noiseReductionPct"`
	ExcludedCount     int64               `json:"excludedCount"`
	DataSource        string              `json:"dataSource,omitempty"`
	LiveTruncated     bool                `json:"liveTruncated,omitempty"`
	PriorityCounts    map[string]int64    `json:"priorityCounts"`
	Tenants           []string            `json:"tenants"`
	Blocks            []BentoBlockSummary `json:"blocks"`
	Sync              SyncStatus          `json:"sync"`
}

// ClusterFilter specifies filters for GET /api/soc-feed/clusters.
type ClusterFilter struct {
	Workspace       string
	Block           string
	Category        string
	Tenant          string
	Priority        string
	Status          string // active_no_fp | all
	Range           string // 24h | 7d | 30d | all
	From            *time.Time
	To              *time.Time
	Search          string
	MinLevel        *int
	MaxLevel        *int
	RuleID          string
	RuleDesc        string
	Actor           string
	Target          string
	Activity        string
	MinEvents       *int64
	IncludeExcluded bool
	SortBy          string // window | level | events | tenant | rule_id
	SortDir         string // asc | desc
	Limit           int
	Offset          int
}

// ClusterItem represents a single dedup cluster enriched with promotion state.
type ClusterItem struct {
	AggregationID   string         `json:"aggregationId"`
	TenantID        string         `json:"tenantId"`
	MecopteraTenant string         `json:"mecopteraTenant,omitempty"`
	Status          string         `json:"status"`
	BlockKey        string         `json:"blockKey"`
	Domain          string         `json:"domain"`
	PrimaryCategory string         `json:"primaryCategory"`
	Category        string         `json:"category"`
	Subcategory     string         `json:"subcategory"`
	ActionTTP       string         `json:"actionTtp"`
	Priority        string         `json:"priority"`
	RuleID          string         `json:"ruleId"`
	RuleLevel       int            `json:"ruleLevel"`
	RuleDescription string         `json:"ruleDescription"`
	Actor           string         `json:"actor"`
	Target          string         `json:"target"`
	EventCount      int64          `json:"eventCount"`
	OCSFSeverityID  int            `json:"ocsfSeverityId"`
	ConfidenceScore float64        `json:"confidenceScore"`
	IsSuppressed    bool           `json:"isSuppressed"`
	WindowStart     *time.Time     `json:"windowStart,omitempty"`
	WindowEnd       *time.Time     `json:"windowEnd,omitempty"`
	AlreadyPromoted bool           `json:"alreadyPromoted"`
	Promotion       *PromotionInfo `json:"promotion,omitempty"`
	Excluded        bool           `json:"excluded,omitempty"`
	ExcludedBy      []string       `json:"excludedBy,omitempty"`
}

// ClusterListResponse is returned by GET /api/soc-feed/clusters.
type ClusterListResponse struct {
	OK            bool          `json:"ok"`
	Workspace     string        `json:"workspace"`
	Total         int64         `json:"total"`
	ExcludedCount int64         `json:"excludedCount"`
	DataSource    string        `json:"dataSource,omitempty"`
	LiveTruncated bool          `json:"liveTruncated,omitempty"`
	Limit         int           `json:"limit"`
	Offset        int           `json:"offset"`
	Items         []ClusterItem `json:"items"`
}

// PromoteRequest is the JSON body for POST /api/soc-feed/promote.
type PromoteRequest struct {
	Workspace    string   `json:"workspace"`
	GPUProfile   string   `json:"gpuProfile"`
	IsDryRun     *bool    `json:"isDryRun"`
	ForcePromote bool     `json:"forcePromote"`
	SampleLimit  int      `json:"sampleLimit"`
	ClusterIDs   []string `json:"clusterIds"`
}

// PromoteItemOutcome captures per-cluster promotion result.
type PromoteItemOutcome struct {
	ClusterID    string `json:"clusterId"`
	Status       string `json:"status"` // queued | already_promoted | duplicate_warning | skipped | error
	RunID        string `json:"runId,omitempty"`
	TicketNumber string `json:"ticketNumber,omitempty"`
	IRISCaseID   string `json:"irisCaseId,omitempty"`
	IsDryRun     bool   `json:"isDryRun"`
	Reason       string `json:"reason,omitempty"`
	Error        string `json:"error,omitempty"`
}

// PromoteResponse is returned by POST /api/soc-feed/promote.
type PromoteResponse struct {
	OK                   bool                 `json:"ok"`
	EnqueuedCount        int                  `json:"enqueuedCount"`
	AlreadyPromotedCount int                  `json:"alreadyPromotedCount"`
	DuplicateCount       int                  `json:"duplicateCount"`
	FailedCount          int                  `json:"failedCount"`
	Items                []PromoteItemOutcome `json:"items"`
}
