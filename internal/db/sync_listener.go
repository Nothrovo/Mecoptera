package db

import (
	"context"
	"encoding/json"
	"log"
	"strings"
	"sync"
	"time"
)

type syncPayload struct {
	Table     string `json:"table"`
	Op        string `json:"op"`
	Workspace string `json:"workspace"`
	ID        string `json:"id"`
}

// StartSyncListener launches background PostgreSQL LISTEN soc_sync loops for every distinct workspace pool
// so writes from Diptera (or another Mecoptera instance) trigger debounced real-time SSE invalidations.
func StartSyncListener(ctx context.Context, router *Router, onNotify func(workspace, table, op, id string)) {
	if router == nil || onNotify == nil {
		return
	}
	pools := router.AllWorkspaces()
	if len(pools) == 0 {
		return
	}

	var mu sync.Mutex
	timers := make(map[string]*time.Timer)

	dispatch := func(p WorkspacePool, pl syncPayload) {
		ws := strings.TrimSpace(strings.ToLower(pl.Workspace))
		if ws == "" && p.Name != "all" {
			ws = p.Name
		}
		tbl := strings.TrimSpace(strings.ToLower(pl.Table))
		if tbl == "" {
			return
		}
		key := ws + "|" + tbl
		mu.Lock()
		if existing := timers[key]; existing != nil {
			existing.Stop()
		}
		timers[key] = time.AfterFunc(250*time.Millisecond, func() {
			mu.Lock()
			delete(timers, key)
			mu.Unlock()
			if ctx.Err() == nil {
				onNotify(ws, tbl, pl.Op, pl.ID)
			}
		})
		mu.Unlock()
	}

	for _, wp := range pools {
		if wp.Pool == nil {
			continue
		}
		go func(entry WorkspacePool) {
			backoff := 1 * time.Second
			for {
				if ctx.Err() != nil {
					return
				}
				conn, err := entry.Pool.Acquire(ctx)
				if err != nil {
					if ctx.Err() != nil {
						return
					}
					log.Printf("[WARN] sync listener acquire (%s): %v", entry.Name, err)
					select {
					case <-ctx.Done():
						return
					case <-time.After(backoff):
					}
					if backoff < 15*time.Second {
						backoff *= 2
					}
					continue
				}

				if _, err := conn.Exec(ctx, "LISTEN soc_sync"); err != nil {
					conn.Release()
					if ctx.Err() != nil {
						return
					}
					log.Printf("[WARN] sync listener LISTEN (%s): %v", entry.Name, err)
					select {
					case <-ctx.Done():
						return
					case <-time.After(backoff):
					}
					continue
				}

				backoff = 1 * time.Second
				for {
					notif, waitErr := conn.Conn().WaitForNotification(ctx)
					if waitErr != nil {
						conn.Release()
						if ctx.Err() != nil {
							return
						}
						log.Printf("[WARN] sync listener wait (%s): %v", entry.Name, waitErr)
						break
					}
					var pl syncPayload
					if err := json.Unmarshal([]byte(notif.Payload), &pl); err == nil {
						dispatch(entry, pl)
					}
				}
			}
		}(wp)
	}
}
