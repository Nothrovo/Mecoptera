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
	maxDedupPagesPerCycle  = 25
	maxTriagePagesPerCycle = 10
	dedupPageSize          = 200
	triagePageSize         = 100
)

// Syncer runs background incremental keyset polling against Export API v1.
type Syncer struct {
	pool    *pgxpool.Pool
	secrets *secrets.Store
	envCfg  config.Config
	sse     *sse.Hub
	console *console.RingBuffer

	kickCh chan struct{}
	wg     sync.WaitGroup

	mu     sync.RWMutex
	status SyncStatus
	syncMu sync.Mutex
}

// NewSyncer creates a background SOC Feed syncer.
func NewSyncer(pool *pgxpool.Pool, secretStore *secrets.Store, envCfg config.Config, sseHub *sse.Hub, ring *console.RingBuffer) *Syncer {
	return &Syncer{
		pool:    pool,
		secrets: secretStore,
		envCfg:  envCfg,
		sse:     sseHub,
		console: ring,
		kickCh:  make(chan struct{}, 1),
	}
}

// Start launches the polling goroutine until ctx is canceled.
func (s *Syncer) Start(ctx context.Context) {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		// Brief startup jitter so DB migrations & listeners finish first.
		select {
		case <-ctx.Done():
			return
		case <-time.After(3 * time.Second):
		}

		for {
			cfg := LoadConfig(ctx, s.pool, s.secrets, s.envCfg, true)
			s.setConfigStatus(cfg)

			if cfg.Enabled && strings.TrimSpace(cfg.BaseURL) != "" && strings.TrimSpace(cfg.APIKey) != "" {
				if _, err := s.SyncNow(ctx); err != nil && ctx.Err() == nil {
					log.Printf("[WARN] socfeed sync failed: %v", err)
				}
			}

			interval := time.Duration(cfg.SyncIntervalSeconds) * time.Second
			if interval < 5*time.Second {
				interval = 15 * time.Second
			}
			timer := time.NewTimer(interval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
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

// Status returns a snapshot of the syncer's latest state.
func (s *Syncer) Status() SyncStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.status
	if s.status.Summary != nil {
		sm := *s.status.Summary
		cp.Summary = &sm
	}
	return cp
}

// SyncNow executes one incremental sync cycle immediately.
func (s *Syncer) SyncNow(ctx context.Context) (SyncStatus, error) {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()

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

	now := time.Now().UTC()
	s.mu.Lock()
	s.status.Syncing = true
	s.status.LastSyncAt = &now
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		s.status.Syncing = false
		s.mu.Unlock()
	}()

	summary, err := client.Summary(ctx)
	if err != nil {
		s.recordError(err)
		return s.Status(), err
	}
	sumBytes, _ := json.Marshal(summary)

	dedupCount, dedupErr := s.syncDedup(ctx, client, sumBytes)
	triageCount, triageErr := s.syncTriage(ctx, client, sumBytes)

	var combinedErr error
	if dedupErr != nil {
		combinedErr = dedupErr
	} else if triageErr != nil {
		combinedErr = triageErr
	}

	s.mu.Lock()
	sm := summary
	s.status.Summary = &sm
	s.status.LastDedupSynced = dedupCount
	s.status.LastTriageSync = triageCount
	if combinedErr != nil {
		s.status.LastError = combinedErr.Error()
	} else {
		okAt := time.Now().UTC()
		s.status.LastSuccessAt = &okAt
		s.status.LastError = ""
	}
	st := s.status
	s.mu.Unlock()

	if (dedupCount > 0 || triageCount > 0) && s.sse != nil {
		s.sse.Publish("soc_feed.updated", map[string]any{
			"dedupSynced":  dedupCount,
			"triageSynced": triageCount,
			"dedupClosed":  summary.DedupClosed,
		})
	}
	if combinedErr == nil && (dedupCount > 0 || triageCount > 0) && s.console != nil {
		s.console.Log("info", "socfeed", "SOC Feed incremental sync completed", map[string]any{
			"dedupSynced":  dedupCount,
			"triageSynced": triageCount,
		})
	}
	return st, combinedErr
}

func (s *Syncer) syncDedup(ctx context.Context, client *Client, summaryJSON []byte) (int, error) {
	cur, err := GetCursor(ctx, s.pool, "dedup")
	if err != nil {
		return 0, err
	}
	since := ""
	afterID := ""
	if cur != nil && cur.LastSince != nil {
		since = cur.LastSince.UTC().Format(time.RFC3339Nano)
		afterID = cur.LastAfterID
	}

	totalSynced := 0
	for page := 0; page < maxDedupPagesPerCycle; page++ {
		resp, err := client.Dedup(ctx, since, afterID, "", "", dedupPageSize)
		if err != nil {
			return totalSynced, err
		}
		if len(resp.Items) == 0 {
			if len(summaryJSON) > 0 {
				_ = UpsertCursor(ctx, s.pool, SyncCursor{
					StreamName:  "dedup",
					LastSince:   parseTimePtr(since),
					LastAfterID: afterID,
					LastSummary: summaryJSON,
				})
			}
			break
		}

		records := make([]ClusterRecord, 0, len(resp.Items))
		for _, raw := range resp.Items {
			if rec, ok := ExtractClusterRecord(raw); ok {
				records = append(records, rec)
			}
		}
		if err := UpsertClusters(ctx, s.pool, records); err != nil {
			return totalSynced, err
		}
		totalSynced += len(records)

		nextSince := strings.TrimSpace(resp.NextSince)
		nextAfterID := strings.TrimSpace(resp.NextAfterID)
		if nextSince != "" {
			since = nextSince
			afterID = nextAfterID
			_ = UpsertCursor(ctx, s.pool, SyncCursor{
				StreamName:  "dedup",
				LastSince:   parseTimePtr(nextSince),
				LastAfterID: nextAfterID,
				LastSummary: summaryJSON,
			})
		}
		if !resp.HasMore {
			break
		}
	}
	return totalSynced, nil
}

func (s *Syncer) syncTriage(ctx context.Context, client *Client, summaryJSON []byte) (int, error) {
	cur, err := GetCursor(ctx, s.pool, "triage")
	if err != nil {
		return 0, err
	}
	since := ""
	afterID := ""
	if cur != nil && cur.LastSince != nil {
		since = cur.LastSince.UTC().Format(time.RFC3339Nano)
		afterID = cur.LastAfterID
	}

	totalSynced := 0
	for page := 0; page < maxTriagePagesPerCycle; page++ {
		resp, err := client.Triage(ctx, "THREAT,GROUNDTRUTH", since, afterID, "", triagePageSize, true)
		if err != nil {
			return totalSynced, err
		}
		if len(resp.Items) == 0 {
			if len(summaryJSON) > 0 {
				_ = UpsertCursor(ctx, s.pool, SyncCursor{
					StreamName:  "triage",
					LastSince:   parseTimePtr(since),
					LastAfterID: afterID,
					LastSummary: summaryJSON,
				})
			}
			break
		}

		records := make([]TriageRecord, 0, len(resp.Items))
		for _, raw := range resp.Items {
			if rec, ok := ExtractTriageRecord(raw); ok {
				records = append(records, rec)
			}
		}
		if err := UpsertTriage(ctx, s.pool, records); err != nil {
			return totalSynced, err
		}
		totalSynced += len(records)

		nextSince := strings.TrimSpace(resp.NextSince)
		nextAfterID := strings.TrimSpace(resp.NextAfterID)
		if nextSince != "" {
			since = nextSince
			afterID = nextAfterID
			_ = UpsertCursor(ctx, s.pool, SyncCursor{
				StreamName:  "triage",
				LastSince:   parseTimePtr(nextSince),
				LastAfterID: nextAfterID,
				LastSummary: summaryJSON,
			})
		}
		if !resp.HasMore {
			break
		}
	}
	return totalSynced, nil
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
