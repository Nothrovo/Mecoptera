package retention

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/HETSHI-PLAY/diptera/internal/audit"
	"github.com/HETSHI-PLAY/diptera/internal/console"
	"github.com/HETSHI-PLAY/diptera/internal/db"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Policy configures automatic database payload pruning bounds and cadence.
type Policy struct {
	AutoEnabled              bool `json:"autoRetentionEnabled"`
	StepPayloadRetentionDays int  `json:"stepPayloadRetentionDays"`
	RawAlertRetentionDays    int  `json:"rawAlertRetentionDays"`
	SweepIntervalHours       int  `json:"retentionSweepHours"`
}

// PruneResult summarizes rows pruned/cleaned during a retention sweep.
type PruneResult struct {
	RetentionDays         int       `json:"retentionDays"`
	RawAlertRetentionDays int       `json:"rawAlertRetentionDays"`
	StepPayloadsPruned    int64     `json:"stepPayloadsPruned"`
	RunRawAlertsPruned    int64     `json:"runRawAlertsPruned"`
	ExpiredRawLogsClean   int64     `json:"expiredRawLogsCleaned"`
	ExpiredSessions       int64     `json:"expiredSessionsCleaned"`
	ExecutedAt            time.Time `json:"executedAt"`
}

// NormalizeRetentionDays bounds configured retention days between 1 and 3650 (default 30).
func NormalizeRetentionDays(days int) int {
	if days <= 0 {
		return 30
	}
	if days > 3650 {
		return 3650
	}
	return days
}

// NormalizeSweepHours bounds background sweep interval hours between 1 and 168 (default 6).
func NormalizeSweepHours(hours int) int {
	if hours <= 0 {
		return 6
	}
	if hours > 168 {
		return 168
	}
	return hours
}

// ParsePolicyFromRuntime extracts retention settings from runtime pipeline_configs JSON with safe defaults.
func ParsePolicyFromRuntime(raw []byte) Policy {
	pol := Policy{
		AutoEnabled:              true,
		StepPayloadRetentionDays: 30,
		RawAlertRetentionDays:    30,
		SweepIntervalHours:       6,
	}
	if len(raw) == 0 {
		return pol
	}
	var rt map[string]any
	if json.Unmarshal(raw, &rt) != nil || rt == nil {
		return pol
	}
	if b, ok := rt["autoRetentionEnabled"].(bool); ok {
		pol.AutoEnabled = b
	}
	if v, ok := rt["stepPayloadRetentionDays"].(float64); ok && v > 0 {
		pol.StepPayloadRetentionDays = NormalizeRetentionDays(int(v))
		pol.RawAlertRetentionDays = pol.StepPayloadRetentionDays
	}
	if v, ok := rt["rawAlertRetentionDays"].(float64); ok && v > 0 {
		pol.RawAlertRetentionDays = NormalizeRetentionDays(int(v))
	}
	if v, ok := rt["retentionSweepHours"].(float64); ok && v > 0 {
		pol.SweepIntervalHours = NormalizeSweepHours(int(v))
	}
	return pol
}

// Pruner periodically prunes heavy step log payloads and finalized run raw alerts while keeping audit_logs intact.
type Pruner struct {
	pool    *pgxpool.Pool
	db      *db.Router
	audit   *audit.Recorder
	console *console.RingBuffer
	wg      sync.WaitGroup
}

// SetDBRouter wires a multi-database router for split core/workspace pruning.
func (p *Pruner) SetDBRouter(r *db.Router) {
	if p != nil && r != nil {
		p.db = r
		if p.pool == nil {
			p.pool = r.Core()
		}
	}
}

// NewPruner initializes the background retention pruner.
func NewPruner(pool *pgxpool.Pool, aud *audit.Recorder, cons *console.RingBuffer) *Pruner {
	return &Pruner{pool: pool, db: db.NewSinglePoolRouter(pool), audit: aud, console: cons}
}

// Start launches the adaptive background retention loop with an initial sweep 2 minutes after startup.
func (p *Pruner) Start(ctx context.Context) {
	if p == nil || p.pool == nil {
		return
	}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		startupDelay := time.NewTimer(2 * time.Minute)
		ticker := time.NewTicker(15 * time.Minute)
		defer startupDelay.Stop()
		defer ticker.Stop()

		var lastSweepAt time.Time
		runIfEnabled := func() {
			pol := p.resolvePolicy(ctx)
			if !pol.AutoEnabled {
				return
			}
			_, _ = p.RunOnce(ctx, 0)
			lastSweepAt = time.Now().UTC()
		}

		for {
			select {
			case <-ctx.Done():
				return
			case <-startupDelay.C:
				runIfEnabled()
			case <-ticker.C:
				pol := p.resolvePolicy(ctx)
				if !pol.AutoEnabled {
					continue
				}
				if lastSweepAt.IsZero() || time.Since(lastSweepAt) >= time.Duration(pol.SweepIntervalHours)*time.Hour {
					_, _ = p.RunOnce(ctx, 0)
					lastSweepAt = time.Now().UTC()
				}
			}
		}
	}()
}

// Wait blocks until the pruner goroutine finishes.
func (p *Pruner) Wait() {
	if p != nil {
		p.wg.Wait()
	}
}

// RunOnce prunes large payloads in pipeline_step_logs, finalized pipeline_runs raw alerts,
// expired history_raw_logs, and expired sessions without touching history_entries, case_indicators, or audit_logs.
func (p *Pruner) RunOnce(ctx context.Context, overrideDays int) (PruneResult, error) {
	pol := p.resolvePolicy(ctx)
	if overrideDays > 0 {
		d := NormalizeRetentionDays(overrideDays)
		pol.StepPayloadRetentionDays = d
		pol.RawAlertRetentionDays = d
	}
	now := time.Now().UTC()
	res := PruneResult{
		RetentionDays:         pol.StepPayloadRetentionDays,
		RawAlertRetentionDays: pol.RawAlertRetentionDays,
		ExecutedAt:            now,
	}
	if p == nil || p.pool == nil {
		return res, nil
	}

	stepCutoff := now.AddDate(0, 0, -pol.StepPayloadRetentionDays)
	rawCutoff := now.AddDate(0, 0, -pol.RawAlertRetentionDays)
	var wsPools []db.WorkspacePool
	if p.db != nil {
		wsPools = p.db.AllWorkspaces()
	} else {
		wsPools = []db.WorkspacePool{{Name: "all", Pool: p.pool}}
	}
	for _, wp := range wsPools {
		if wp.Pool == nil {
			continue
		}
		tag1, err := wp.Pool.Exec(ctx, `
			UPDATE pipeline_step_logs
			SET input_redacted_json = NULL, prompt_sent = NULL, raw_output = NULL, payload_pruned_at = NOW()
			WHERE created_at < $1
			  AND payload_pruned_at IS NULL
			  AND (input_redacted_json IS NOT NULL OR prompt_sent IS NOT NULL OR raw_output IS NOT NULL)`, stepCutoff)
		if err != nil {
			return res, err
		}
		res.StepPayloadsPruned += tag1.RowsAffected()

		tagRaw, err := wp.Pool.Exec(ctx, `
			UPDATE pipeline_runs
			SET raw_alert = NULL, parsed_context_json = NULL
			WHERE status IN ('completed', 'failed', 'cancelled')
			  AND COALESCE(finished_at, updated_at, created_at) < $1
			  AND (raw_alert IS NOT NULL OR parsed_context_json IS NOT NULL)`, rawCutoff)
		if err != nil {
			return res, err
		}
		res.RunRawAlertsPruned += tagRaw.RowsAffected()

		tag2, err := wp.Pool.Exec(ctx, `DELETE FROM history_raw_logs WHERE expires_at < NOW()`)
		if err != nil {
			return res, err
		}
		res.ExpiredRawLogsClean += tag2.RowsAffected()
	}

	corePool := p.pool
	if p.db != nil && p.db.Core() != nil {
		corePool = p.db.Core()
	}
	tag3, err := corePool.Exec(ctx, `
		DELETE FROM sessions
		WHERE expires_at < NOW()
		   OR (COALESCE(keep_session, FALSE) = FALSE
		       AND last_seen_at + make_interval(secs => GREATEST(COALESCE(idle_timeout_sec, 1800), 60)) < NOW())`)
	if err != nil {
		return res, err
	}
	res.ExpiredSessions = tag3.RowsAffected()

	totalCleaned := res.StepPayloadsPruned + res.RunRawAlertsPruned + res.ExpiredRawLogsClean + res.ExpiredSessions
	if totalCleaned > 0 || overrideDays > 0 {
		if p.audit != nil {
			_ = p.audit.Record(ctx, audit.Entry{
				ActorID:      "system_pruner",
				ActorName:    "Auto-Retention Pruner",
				ActorType:    "system",
				Action:       "retention.pruned",
				ResourceType: "system",
				After: map[string]any{
					"retentionDays":         pol.StepPayloadRetentionDays,
					"rawAlertRetentionDays": pol.RawAlertRetentionDays,
					"stepPayloadsPruned":    res.StepPayloadsPruned,
					"runRawAlertsPruned":    res.RunRawAlertsPruned,
					"rawLogsCleaned":        res.ExpiredRawLogsClean,
					"sessionsCleaned":       res.ExpiredSessions,
				},
			})
		}
		if p.console != nil {
			p.console.Log("info", "retention", "Auto-retention pruning executed", map[string]any{
				"stepDays":     pol.StepPayloadRetentionDays,
				"rawDays":      pol.RawAlertRetentionDays,
				"stepPruned":   res.StepPayloadsPruned,
				"runRawPruned": res.RunRawAlertsPruned,
				"rawCleaned":   res.ExpiredRawLogsClean,
				"sessions":     res.ExpiredSessions,
			})
		}
	}
	return res, nil
}

func (p *Pruner) resolvePolicy(ctx context.Context) Policy {
	corePool := p.pool
	if p != nil && p.db != nil && p.db.Core() != nil {
		corePool = p.db.Core()
	}
	if p != nil && corePool != nil {
		var raw []byte
		if err := corePool.QueryRow(ctx, `SELECT value_json FROM pipeline_configs WHERE key = 'runtime'`).Scan(&raw); err == nil {
			return ParsePolicyFromRuntime(raw)
		}
	}
	return ParsePolicyFromRuntime(nil)
}
