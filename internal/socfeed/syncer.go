package socfeed

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/HETSHI-PLAY/diptera/internal/config"
	"github.com/HETSHI-PLAY/diptera/internal/console"
	"github.com/HETSHI-PLAY/diptera/internal/secrets"
	"github.com/HETSHI-PLAY/diptera/internal/sse"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	maxDedupPagesPerPass   = 10
	maxSyncPassDuration    = 12 * time.Second
	maxManualCatchupPasses = 40
	dedupPageSize          = 200
	purgeInterval          = 5 * time.Minute
)

// Syncer runs background incremental keyset polling against DEDUP-01 (/api/v1/export/dedup).
type Syncer struct {
	pool    *pgxpool.Pool
	secrets *secrets.Store
	envCfg  config.Config
	sse     *sse.Hub
	console *console.RingBuffer
	hist    *HistoricalCache

	kickCh    chan struct{}
	catchupCh chan struct{}
	stopCh    chan struct{}
	wg        sync.WaitGroup

	mu          sync.RWMutex
	status      SyncStatus
	lastPurgeAt time.Time
	cancelPass  context.CancelFunc
	syncMu      sync.Mutex
}

// NewSyncer creates a background SOC Feed syncer with a 24h rolling retention cache and RAM historical cache.
func NewSyncer(pool *pgxpool.Pool, secretStore *secrets.Store, envCfg config.Config, sseHub *sse.Hub, ring *console.RingBuffer) *Syncer {
	return &Syncer{
		pool:      pool,
		secrets:   secretStore,
		envCfg:    envCfg,
		sse:       sseHub,
		console:   ring,
		hist:      NewHistoricalCache(),
		kickCh:    make(chan struct{}, 1),
		catchupCh: make(chan struct{}, 1),
		stopCh:    make(chan struct{}, 1),
	}
}

// HistoricalCache returns the shared bounded RAM cache used for on-demand >24h upstream queries.
func (s *Syncer) HistoricalCache() *HistoricalCache {
	if s == nil {
		return nil
	}
	return s.hist
}

// LookupHistoricalCluster returns a cluster cached briefly in RAM from a >24h live query.
func (s *Syncer) LookupHistoricalCluster(aggID string) *ClusterRecord {
	if s == nil || s.hist == nil {
		return nil
	}
	return s.hist.LookupCluster(aggID)
}

func (s *Syncer) maybePurgeExpired(ctx context.Context, force bool) {
	if s.pool == nil {
		return
	}
	s.mu.RLock()
	last := s.lastPurgeAt
	s.mu.RUnlock()
	if !force && !last.IsZero() && time.Since(last) < purgeInterval {
		return
	}
	deleted, err := PurgeExpiredClusters(ctx, s.pool, DefaultRetentionHours*time.Hour)
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("[WARN] socfeed 24h retention purge failed: %v", err)
		}
		return
	}
	s.mu.Lock()
	s.lastPurgeAt = time.Now().UTC()
	s.mu.Unlock()
	if deleted > 0 {
		log.Printf("[INFO] socfeed purged %d expired dedup clusters (>%dh)", deleted, DefaultRetentionHours)
		if s.console != nil {
			s.console.Log("info", "socfeed", "Purged expired dedup clusters (>24h)", map[string]any{"deleted": deleted})
		}
	}
}

// Start launches the polling goroutine until ctx is canceled.
func (s *Syncer) Start(ctx context.Context) {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		select {
		case <-ctx.Done():
			return
		case <-time.After(3 * time.Second):
		}

		manualCatchupRemaining := 0
		s.maybePurgeExpired(ctx, true)
		for {
			s.maybePurgeExpired(ctx, false)
			cfg := LoadConfig(ctx, s.pool, s.secrets, s.envCfg, true)
			s.setConfigStatus(cfg)

			configured := strings.TrimSpace(cfg.BaseURL) != "" && strings.TrimSpace(cfg.APIKey) != ""
			shouldRun := configured && !s.isStopped() && (cfg.Enabled || manualCatchupRemaining > 0)
			fastCatchup := false

			if shouldRun {
				st, err := s.SyncNow(ctx)
				if err != nil {
					if ctx.Err() == nil {
						log.Printf("[WARN] socfeed sync failed: %v", err)
					}
					manualCatchupRemaining = 0
				} else if st.Stopped {
					manualCatchupRemaining = 0
				} else if st.HasMore {
					fastCatchup = true
					if manualCatchupRemaining > 0 {
						manualCatchupRemaining--
					}
				} else {
					manualCatchupRemaining = 0
				}
			}

			wait := time.Duration(cfg.SyncIntervalSeconds) * time.Second
			if wait < 5*time.Second {
				wait = 15 * time.Second
			}
			if fastCatchup {
				wait = 2 * time.Second
			}

			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-s.stopCh:
				timer.Stop()
				manualCatchupRemaining = 0
			case <-s.catchupCh:
				timer.Stop()
				manualCatchupRemaining = maxManualCatchupPasses
			case <-s.kickCh:
				timer.Stop()
			case <-timer.C:
			}
		}
	}()
}

// Wait blocks until the syncer goroutine exits.
func (s *Syncer) Wait() {
	s.wg.Wait()
}

// Kick wakes the background syncer loop immediately.
func (s *Syncer) Kick() {
	select {
	case s.kickCh <- struct{}{}:
	default:
	}
}

// TriggerCatchup asks the background loop to continue draining remaining DEDUP-01 pages
// even when continuous background polling is disabled.
func (s *Syncer) TriggerCatchup() {
	select {
	case s.catchupCh <- struct{}{}:
	default:
	}
}

// StopSync immediately cancels any in-flight sync pass, halts catch-up, and pauses background polling
// until Resume() is called (via manual Sync Sekarang or saving config).
func (s *Syncer) StopSync() SyncStatus {
	s.mu.Lock()
	s.status.Stopped = true
	s.status.HasMore = false
	s.status.Syncing = false
	s.status.LastError = ""
	cancel := s.cancelPass
	s.cancelPass = nil
	cp := s.snapshotLocked()
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	select {
	case s.stopCh <- struct{}{}:
	default:
	}
	if s.sse != nil {
		s.sse.Publish("soc_feed.updated", map[string]any{"stopped": true})
	}
	if s.console != nil {
		s.console.Log("info", "socfeed", "SOC Feed sync stopped by user", nil)
	}
	return cp
}

// Resume clears the user-initiated stop flag and previous error before a new sync or config save.
func (s *Syncer) Resume() {
	s.mu.Lock()
	s.status.Stopped = false
	s.status.LastError = ""
	s.mu.Unlock()
}

func (s *Syncer) isStopped() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.status.Stopped
}

func (s *Syncer) snapshotLocked() SyncStatus {
	cp := s.status
	if s.status.Summary != nil {
		sm := *s.status.Summary
		cp.Summary = &sm
	}
	if s.status.CursorSince != nil {
		ts := *s.status.CursorSince
		cp.CursorSince = &ts
	}
	return cp
}

// Status returns a snapshot of the syncer's latest state.
func (s *Syncer) Status() SyncStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.snapshotLocked()
}

// SyncNow executes one bounded incremental DEDUP-01 sync pass immediately (without include_total=true).
func (s *Syncer) SyncNow(ctx context.Context) (SyncStatus, error) {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()

	if s.isStopped() {
		return s.Status(), nil
	}

	cfg := LoadConfig(ctx, s.pool, s.secrets, s.envCfg, true)
	s.setConfigStatus(cfg)
	if strings.TrimSpace(cfg.BaseURL) == "" {
		err := errors.New("SOC_FEED_BASE_URL belum dikonfigurasi")
		s.recordError(err)
		return s.Status(), err
	}
	if strings.TrimSpace(cfg.APIKey) == "" {
		err := errors.New("SOC_FEED_API_KEY belum dikonfigurasi")
		s.recordError(err)
		return s.Status(), err
	}

	client, err := NewClient(cfg)
	if err != nil {
		s.recordError(err)
		return s.Status(), err
	}

	passCtx, cancel := context.WithCancel(ctx)
	now := time.Now().UTC()
	s.mu.Lock()
	if s.status.Stopped {
		cp := s.snapshotLocked()
		s.mu.Unlock()
		cancel()
		return cp, nil
	}
	s.cancelPass = cancel
	s.status.Syncing = true
	s.status.LastSyncAt = &now
	s.mu.Unlock()

	defer func() {
		cancel()
		s.mu.Lock()
		s.cancelPass = nil
		s.status.Syncing = false
		s.mu.Unlock()
	}()

	dedupCount, schemaVer, hasMore, cursorSince, dedupErr := s.syncDedup(passCtx, client, cfg)
	s.maybePurgeExpired(ctx, false)

	s.mu.Lock()
	if schemaVer != "" {
		var prevClosed int64
		if s.status.Summary != nil {
			prevClosed = s.status.Summary.DedupClosed
		}
		s.status.Summary = &ExportSummaryResponse{
			SchemaVersion: schemaVer,
			DedupClosed:   prevClosed,
		}
	}
	s.status.LastDedupSynced = dedupCount
	if cursorSince != nil {
		ts := *cursorSince
		s.status.CursorSince = &ts
	}
	userStopped := s.status.Stopped && dedupErr != nil && (errors.Is(dedupErr, context.Canceled) || passCtx.Err() != nil)
	if userStopped || s.status.Stopped {
		s.status.HasMore = false
		s.status.LastError = ""
		dedupErr = nil
	} else {
		s.status.HasMore = hasMore
		if dedupErr != nil {
			s.status.LastError = dedupErr.Error()
			log.Printf("[WARN] socfeed sync failed: %v", dedupErr)
		} else {
			okAt := time.Now().UTC()
			s.status.LastSuccessAt = &okAt
			s.status.LastError = ""
		}
	}
	st := s.snapshotLocked()
	s.mu.Unlock()

	if dedupCount > 0 && s.sse != nil {
		s.sse.Publish("soc_feed.updated", map[string]any{
			"dedupSynced": dedupCount,
			"hasMore":     st.HasMore,
			"stopped":     st.Stopped,
		})
	}
	if dedupErr == nil && dedupCount > 0 && s.console != nil {
		s.console.Log("info", "socfeed", "SOC Feed incremental sync completed", map[string]any{
			"dedupSynced": dedupCount,
			"hasMore":     st.HasMore,
			"stopped":     st.Stopped,
		})
	}
	return st, dedupErr
}

// SetSummary updates cached parity metadata (e.g., after a manual TestConnection check).
func (s *Syncer) SetSummary(summary ExportSummaryResponse) {
	s.mu.Lock()
	sm := summary
	s.status.Summary = &sm
	s.mu.Unlock()
}

// RefreshConfigStatus updates cached Enabled/Configured flags immediately after saving config.
func (s *Syncer) RefreshConfigStatus(cfg Config) {
	s.setConfigStatus(cfg)
}

func (s *Syncer) syncDedup(ctx context.Context, client *Client, cfg Config) (int, string, bool, *time.Time, error) {
	cur, err := GetCursor(ctx, s.pool, "dedup")
	if err != nil {
		return 0, "", false, nil, err
	}
	cutoff := time.Now().UTC().Add(-DefaultRetentionHours * time.Hour)
	since := ""
	afterID := ""
	if cur != nil && cur.LastSince != nil {
		if cur.LastSince.Before(cutoff) {
			since = cutoff.Format(time.RFC3339)
			afterID = ""
		} else {
			since = cur.LastSince.UTC().Format(time.RFC3339Nano)
			afterID = cur.LastAfterID
		}
	} else {
		lookback := ClampLookbackHours(cfg.InitialLookbackHours)
		if lookback > DefaultRetentionHours {
			lookback = DefaultRetentionHours
		}
		since = time.Now().UTC().Add(-time.Duration(lookback) * time.Hour).Format(time.RFC3339)
	}

	startedAt := time.Now()
	totalSynced := 0
	schemaVersion := ""
	hasMore := false
	cursorSince := parseTimePtr(since)

	for page := 0; page < maxDedupPagesPerPass; page++ {
		if ctx.Err() != nil {
			return totalSynced, schemaVersion, false, cursorSince, ctx.Err()
		}
		if page > 0 && time.Since(startedAt) >= maxSyncPassDuration {
			hasMore = true
			break
		}
		resp, err := client.Dedup(ctx, since, afterID, "", "", "", dedupPageSize, false)
		if err != nil {
			return totalSynced, schemaVersion, true, cursorSince, err
		}
		if strings.TrimSpace(resp.SchemaVersion) != "" {
			schemaVersion = strings.TrimSpace(resp.SchemaVersion)
		}
		if len(resp.Items) == 0 {
			hasMore = false
			if totalSynced == 0 && schemaVersion != "" {
				sumBytes, _ := json.Marshal(ExportSummaryResponse{SchemaVersion: schemaVersion})
				_ = UpsertCursor(ctx, s.pool, SyncCursor{
					StreamName:  "dedup",
					LastSince:   cursorSince,
					LastAfterID: afterID,
					LastSummary: sumBytes,
				})
			}
			break
		}

		records := make([]ClusterRecord, 0, len(resp.Items))
		for _, raw := range resp.Items {
			if rec, ok := ExtractClusterRecord(raw); ok {
				if recordEffectiveTime(rec).Before(cutoff) {
					continue
				}
				records = append(records, rec)
			}
		}
		if err := UpsertClusters(ctx, s.pool, records); err != nil {
			return totalSynced, schemaVersion, true, cursorSince, err
		}
		totalSynced += len(records)

		nextSince := strings.TrimSpace(resp.NextSince)
		nextAfterID := strings.TrimSpace(resp.NextAfterID)
		if nextSince != "" {
			since = nextSince
			afterID = nextAfterID
			cursorSince = parseTimePtr(nextSince)
			var sumBytes []byte
			if schemaVersion != "" {
				sumBytes, _ = json.Marshal(ExportSummaryResponse{SchemaVersion: schemaVersion})
			}
			_ = UpsertCursor(ctx, s.pool, SyncCursor{
				StreamName:  "dedup",
				LastSince:   cursorSince,
				LastAfterID: nextAfterID,
				LastSummary: sumBytes,
			})
		}
		hasMore = resp.HasMore
		if !resp.HasMore {
			break
		}
	}
	return totalSynced, schemaVersion, hasMore, cursorSince, nil
}

func (s *Syncer) setConfigStatus(cfg Config) {
	s.mu.Lock()
	s.status.Enabled = cfg.Enabled
	s.status.Configured = strings.TrimSpace(cfg.BaseURL) != "" && cfg.HasAPIKey
	s.mu.Unlock()
}

func (s *Syncer) recordError(err error) {
	if err == nil {
		return
	}
	s.mu.Lock()
	s.status.LastError = err.Error()
	s.mu.Unlock()
}
