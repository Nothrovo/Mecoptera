package db

import (
	"context"
	"testing"

	"github.com/HETSHI-PLAY/diptera/internal/config"
)

func TestPostgresDSNForDB(t *testing.T) {
	cfg := config.Config{
		PGHost:         "diptera-shared-postgres",
		PGPort:         5432,
		PGUser:         "diptera",
		PGPassword:     "secret",
		PGDatabaseCore: "diptera_core",
		PGDatabaseASOC: "diptera_asoc",
		PGDatabaseSOC:  "diptera_soc",
		PGDatabasePOC:  "diptera_poc",
	}
	if !cfg.HasSplitWorkspaceDBs() {
		t.Fatal("expected HasSplitWorkspaceDBs() = true")
	}
	if got := cfg.PostgresDSNForDB(cfg.PGDatabasePOC); got != "postgres://diptera:secret@diptera-shared-postgres:5432/diptera_poc?sslmode=disable" {
		t.Fatalf("unexpected DSN for poc: %q", got)
	}
	urlCfg := config.Config{
		DatabaseURL:    "postgres://u:p@db.internal:5432/diptera_core?sslmode=require",
		PGDatabaseCore: "diptera_core",
	}
	if got := urlCfg.PostgresDSNForDB("diptera_soc"); got != "postgres://u:p@db.internal:5432/diptera_soc?sslmode=require" {
		t.Fatalf("unexpected URL DSN override: %q", got)
	}
}

func TestRouterSingleAndMultiDBSemantics(t *testing.T) {
	// NewSinglePoolRouter(nil) -> nil
	if r := NewSinglePoolRouter(nil); r != nil {
		t.Fatal("expected nil router for nil pool")
	}

	// Verify FindWorkspaceForID rejects unallowlisted table/column names cleanly
	r := &Router{MultiDB: true}
	if _, _, ok := r.FindWorkspaceForID(context.Background(), "users; DROP TABLE users;--", "id", "1", "asoc"); ok {
		t.Fatal("expected disallowed table lookup to return false")
	}
	if _, _, ok := r.FindWorkspaceForID(context.Background(), "history_entries", "wrong_col", "1", "asoc"); ok {
		t.Fatal("expected mismatched id column lookup to return false")
	}
}
