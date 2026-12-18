package db

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/HETSHI-PLAY/diptera/internal/config"
	"github.com/jackc/pgx/v5/pgxpool"
)

// WorkspacePool pairs a canonical workspace identifier with its PostgreSQL connection pool.
type WorkspacePool struct {
	Name string
	Pool *pgxpool.Pool
}

// Router routes global/core queries to CorePool and workspace-scoped queries to per-workspace pools
// (diptera_asoc, diptera_soc, diptera_poc) when split DBs are configured, or seamlessly to a single pool.
type Router struct {
	CorePool   *pgxpool.Pool
	Workspaces map[string]*pgxpool.Pool
	MultiDB    bool
}

var workspaceOrder = []string{"asoc", "soc", "poc"}

var allowedLookupTargets = map[string]string{
	"history_entries":         "id",
	"approvals":               "id",
	"rejections":              "id",
	"pipeline_runs":           "id",
	"case_queue_jobs":         "id",
	"manual_email_dispatches": "id",
	"history_raw_logs":        "history_id",
	"pipeline_step_logs":      "run_id",
	"delivery_channel_states": "run_id",
}

func connectPoolWithRetry(ctx context.Context, dsn string, maxConns int32) (*pgxpool.Pool, error) {
	poolCfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse postgres dsn: %w", err)
	}
	if maxConns > 0 {
		poolCfg.MaxConns = maxConns
	}
	poolCfg.MaxConnIdleTime = 30 * time.Second

	var lastErr error
	delay := 500 * time.Millisecond
	for attempt := 1; attempt <= 10; attempt++ {
		attemptCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		pool, err := pgxpool.NewWithConfig(attemptCtx, poolCfg)
		if err == nil {
			err = pool.Ping(attemptCtx)
			if err == nil {
				cancel()
				return pool, nil
			}
			pool.Close()
		}
		cancel()
		lastErr = err
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
		if delay < 4*time.Second {
			delay *= 2
		}
	}
	return nil, fmt.Errorf("connect postgres after retries: %w", lastErr)
}

// ConnectRouterWithRetry opens CorePool plus per-workspace pools when split DB env vars are configured.
func ConnectRouterWithRetry(ctx context.Context, cfg config.Config) (*Router, error) {
	if !cfg.HasDatabase() {
		return nil, nil
	}

	coreConns := int32(12)
	if cfg.HasSplitWorkspaceDBs() {
		coreConns = 8
	}
	corePool, err := connectPoolWithRetry(ctx, cfg.PostgresDSNForDB(cfg.PGDatabaseCore), coreConns)
	if err != nil {
		return nil, fmt.Errorf("connect core db (%s): %w", cfg.PGDatabaseCore, err)
	}

	if !cfg.HasSplitWorkspaceDBs() {
		return NewSinglePoolRouter(corePool), nil
	}

	r := &Router{
		CorePool:   corePool,
		Workspaces: make(map[string]*pgxpool.Pool, 3),
		MultiDB:    true,
	}

	cleanup := func() {
		r.Close()
	}

	wsDBNames := map[string]string{
		"asoc": strings.TrimSpace(cfg.PGDatabaseASOC),
		"soc":  strings.TrimSpace(cfg.PGDatabaseSOC),
		"poc":  strings.TrimSpace(cfg.PGDatabasePOC),
	}
	for _, ws := range workspaceOrder {
		dbName := wsDBNames[ws]
		if dbName == "" {
			r.Workspaces[ws] = corePool
			continue
		}
		if strings.EqualFold(dbName, cfg.PGDatabaseCore) {
			r.Workspaces[ws] = corePool
			continue
		}
		p, pErr := connectPoolWithRetry(ctx, cfg.PostgresDSNForDB(dbName), 8)
		if pErr != nil {
			cleanup()
			return nil, fmt.Errorf("connect %s db (%s): %w", ws, dbName, pErr)
		}
		r.Workspaces[ws] = p
	}
	return r, nil
}

// NewSinglePoolRouter wraps an existing single pgxpool.Pool into a compatible Router (useful in unit tests and single-DB mode).
func NewSinglePoolRouter(pool *pgxpool.Pool) *Router {
	if pool == nil {
		return nil
	}
	return &Router{
		CorePool: pool,
		Workspaces: map[string]*pgxpool.Pool{
			"asoc": pool,
			"soc":  pool,
			"poc":  pool,
		},
		MultiDB: false,
	}
}

// Core returns the global/core PostgreSQL pool (users, sessions, GPUs, presets, prompts, secrets, audit).
func (r *Router) Core() *pgxpool.Pool {
	if r == nil {
		return nil
	}
	return r.CorePool
}

// Workspace returns the pool assigned to a specific workspace (asoc, soc, or poc).
func (r *Router) Workspace(ws string) *pgxpool.Pool {
	if r == nil {
		return nil
	}
	norm := NormalizeWorkspace(ws)
	if p := r.Workspaces[norm]; p != nil {
		return p
	}
	return r.CorePool
}

// AllWorkspaces returns distinct workspace pools: 3 entries in MultiDB mode or 1 deduplicated entry in single-DB mode.
func (r *Router) AllWorkspaces() []WorkspacePool {
	if r == nil || r.CorePool == nil {
		return nil
	}
	if !r.MultiDB {
		return []WorkspacePool{{Name: "all", Pool: r.CorePool}}
	}
	out := make([]WorkspacePool, 0, len(workspaceOrder))
	seen := make(map[*pgxpool.Pool]bool, len(workspaceOrder))
	for _, ws := range workspaceOrder {
		p := r.Workspaces[ws]
		if p == nil || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, WorkspacePool{Name: ws, Pool: p})
	}
	if len(out) == 0 {
		return []WorkspacePool{{Name: "all", Pool: r.CorePool}}
	}
	return out
}

// PoolsForWorkspaceParam returns either a single workspace pool or all distinct pools when ws is empty/"all".
func (r *Router) PoolsForWorkspaceParam(ws string) []WorkspacePool {
	if r == nil {
		return nil
	}
	clean := strings.ToLower(strings.TrimSpace(ws))
	if clean == "" || clean == "all" {
		return r.AllWorkspaces()
	}
	norm := NormalizeWorkspace(clean)
	return []WorkspacePool{{Name: norm, Pool: r.Workspace(norm)}}
}

// FindWorkspaceForID probes workspace databases for a matching record ID, checking hintWS first if provided.
func (r *Router) FindWorkspaceForID(ctx context.Context, table, idCol, id, hintWS string) (string, *pgxpool.Pool, bool) {
	if r == nil {
		return "", nil, false
	}
	cleanID := strings.TrimSpace(id)
	if cleanID == "" {
		return "", nil, false
	}
	expectedCol, ok := allowedLookupTargets[table]
	if !ok || expectedCol != idCol {
		return "", nil, false
	}

	if !r.MultiDB {
		var wsFound string
		var q string
		if table == "pipeline_step_logs" || table == "delivery_channel_states" {
			q = fmt.Sprintf(`SELECT pr.workspace FROM %s t JOIN pipeline_runs pr ON pr.id = t.%s WHERE t.%s = $1 LIMIT 1`, table, idCol, idCol)
		} else {
			q = fmt.Sprintf(`SELECT COALESCE(workspace, 'asoc') FROM %s WHERE %s = $1 LIMIT 1`, table, idCol)
		}
		if err := r.CorePool.QueryRow(ctx, q, cleanID).Scan(&wsFound); err == nil {
			return NormalizeWorkspace(wsFound), r.CorePool, true
		}
		return "", nil, false
	}

	candidates := make([]string, 0, len(workspaceOrder))
	hint := strings.ToLower(strings.TrimSpace(hintWS))
	if hint == "asoc" || hint == "soc" || hint == "poc" {
		candidates = append(candidates, hint)
	}
	for _, ws := range workspaceOrder {
		if ws != hint {
			candidates = append(candidates, ws)
		}
	}

	query := fmt.Sprintf(`SELECT 1 FROM %s WHERE %s = $1 LIMIT 1`, table, idCol)
	for _, ws := range candidates {
		p := r.Workspaces[ws]
		if p == nil {
			continue
		}
		var one int
		if err := p.QueryRow(ctx, query, cleanID).Scan(&one); err == nil {
			return ws, p, true
		}
	}
	return "", nil, false
}

// PingAll verifies health of CorePool and all workspace pools.
func (r *Router) PingAll(ctx context.Context) error {
	if r == nil || r.CorePool == nil {
		return fmt.Errorf("database router not initialized")
	}
	if err := r.CorePool.Ping(ctx); err != nil {
		return fmt.Errorf("core db ping: %w", err)
	}
	seen := map[*pgxpool.Pool]bool{r.CorePool: true}
	for _, ws := range workspaceOrder {
		p := r.Workspaces[ws]
		if p == nil || seen[p] {
			continue
		}
		seen[p] = true
		if err := p.Ping(ctx); err != nil {
			return fmt.Errorf("%s db ping: %w", ws, err)
		}
	}
	return nil
}

// Close closes every unique connection pool held by the router.
func (r *Router) Close() {
	if r == nil {
		return
	}
	seen := map[*pgxpool.Pool]bool{}
	if r.CorePool != nil {
		seen[r.CorePool] = true
		r.CorePool.Close()
	}
	for _, p := range r.Workspaces {
		if p == nil || seen[p] {
			continue
		}
		seen[p] = true
		p.Close()
	}
}
