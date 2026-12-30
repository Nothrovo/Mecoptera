package db

import (
	"context"
	"fmt"
	"io/fs"
	"sort"

	"github.com/HETSHI-PLAY/diptera/migrations"
	"github.com/jackc/pgx/v5/pgxpool"
)

// RunMigrations applies all embedded SQL migration files idempotently in lexical order.
func RunMigrations(ctx context.Context, pool *pgxpool.Pool) error {
	if pool == nil {
		return nil
	}

	const ddlTracking = `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			filename TEXT PRIMARY KEY,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)`
	if _, err := pool.Exec(ctx, ddlTracking); err != nil {
		return fmt.Errorf("ensure schema_migrations: %w", err)
	}

	entries, err := fs.Glob(migrations.FS, "*.sql")
	if err != nil {
		return fmt.Errorf("list embedded migrations: %w", err)
	}
	sort.Strings(entries)

	for _, name := range entries {
		var exists bool
		err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE filename = $1)`, name).Scan(&exists)
		if err != nil {
			return fmt.Errorf("check migration %s: %w", name, err)
		}
		if exists {
			continue
		}

		sqlBytes, err := fs.ReadFile(migrations.FS, name)
		if err != nil {
			return fmt.Errorf("read migration %s: %w", name, err)
		}

		tx, err := pool.Begin(ctx)
		if err != nil {
			return fmt.Errorf("begin migration %s: %w", name, err)
		}
		if _, err := tx.Exec(ctx, string(sqlBytes)); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("execute migration %s: %w", name, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (filename) VALUES ($1)`, name); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("record migration %s: %w", name, err)
		}
		if err := tx.Commit(ctx); err != nil {
			return fmt.Errorf("commit migration %s: %w", name, err)
		}
	}
	return nil
}

// RunRouterMigrations applies migrations cleanly across CorePool and per-workspace pools.
func RunRouterMigrations(ctx context.Context, r *Router) error {
	if r == nil {
		return nil
	}
	if !r.MultiDB {
		return RunMigrations(ctx, r.Core())
	}
	if err := runCoreMigrations(ctx, r.Core()); err != nil {
		return fmt.Errorf("core migrations: %w", err)
	}
	for _, wp := range r.AllWorkspaces() {
		if wp.Pool == nil || wp.Pool == r.Core() {
			continue
		}
		if err := runWorkspaceMigrations(ctx, wp.Pool, wp.Name); err != nil {
			return fmt.Errorf("workspace %s migrations: %w", wp.Name, err)
		}
	}
	return nil
}

func runCoreMigrations(ctx context.Context, pool *pgxpool.Pool) error {
	if pool == nil {
		return nil
	}
	const coreDDL = `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			filename TEXT PRIMARY KEY,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
		CREATE TABLE IF NOT EXISTS users (
			id TEXT PRIMARY KEY,
			username TEXT NOT NULL,
			display_name TEXT NOT NULL,
			role TEXT NOT NULL DEFAULT 'analyst' CHECK (role IN ('admin', 'analyst')),
			password_hash TEXT NOT NULL,
			is_active BOOLEAN NOT NULL DEFAULT TRUE,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			avatar_data BYTEA,
			avatar_mime TEXT,
			avatar_updated_at TIMESTAMPTZ,
			ui_preferences_json JSONB NOT NULL DEFAULT '{}'::jsonb
		);
		ALTER TABLE users ADD COLUMN IF NOT EXISTS ui_preferences_json JSONB NOT NULL DEFAULT '{}'::jsonb;
		CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_lower ON users (LOWER(username));
		CREATE TABLE IF NOT EXISTS sessions (
			token_hash TEXT PRIMARY KEY,
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			expires_at TIMESTAMPTZ NOT NULL,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			user_agent TEXT,
			keep_session BOOLEAN NOT NULL DEFAULT FALSE,
			idle_timeout_sec INTEGER NOT NULL DEFAULT 1800
		);
		ALTER TABLE sessions ADD COLUMN IF NOT EXISTS keep_session BOOLEAN NOT NULL DEFAULT FALSE;
		ALTER TABLE sessions ADD COLUMN IF NOT EXISTS idle_timeout_sec INTEGER NOT NULL DEFAULT 1800;
		CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions (user_id);
		CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions (expires_at);
		CREATE TABLE IF NOT EXISTS user_streak_stats (
			user_id TEXT PRIMARY KEY,
			best_streak INTEGER NOT NULL DEFAULT 0,
			best_streak_start TEXT,
			best_streak_end TEXT,
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
		CREATE TABLE IF NOT EXISTS gpu_hosts (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			base_url TEXT NOT NULL,
			concurrency_limit INT NOT NULL DEFAULT 1,
			is_active BOOLEAN NOT NULL DEFAULT TRUE,
			is_default BOOLEAN NOT NULL DEFAULT FALSE,
			auto_failover BOOLEAN NOT NULL DEFAULT FALSE,
			fallback_gpu_id TEXT,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
		CREATE TABLE IF NOT EXISTS ai_presets (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			gpu_host_id TEXT NOT NULL REFERENCES gpu_hosts(id),
			description TEXT,
			stages_json JSONB NOT NULL,
			is_default BOOLEAN NOT NULL DEFAULT FALSE,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
		CREATE TABLE IF NOT EXISTS workspace_profiles (
			workspace TEXT PRIMARY KEY,
			display_name TEXT NOT NULL,
			case_id_mode TEXT NOT NULL DEFAULT 'auto_iris',
			has_repeating BOOLEAN NOT NULL DEFAULT FALSE,
			header_template_key TEXT NOT NULL,
			tenants_json JSONB NOT NULL DEFAULT '[]'::jsonb,
			delivery_defaults_json JSONB NOT NULL DEFAULT '{}'::jsonb,
			sheet_config_json JSONB NOT NULL DEFAULT '{}'::jsonb,
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
		CREATE TABLE IF NOT EXISTS pipeline_configs (
			key TEXT PRIMARY KEY,
			value_json JSONB NOT NULL,
			updated_by TEXT,
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
		CREATE TABLE IF NOT EXISTS prompt_templates (
			key TEXT PRIMARY KEY,
			title TEXT NOT NULL,
			category TEXT NOT NULL,
			current_version INT NOT NULL DEFAULT 1,
			content TEXT NOT NULL,
			variables_json JSONB NOT NULL DEFAULT '[]'::jsonb,
			updated_by TEXT,
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
		CREATE TABLE IF NOT EXISTS prompt_template_versions (
			id BIGSERIAL PRIMARY KEY,
			template_key TEXT NOT NULL REFERENCES prompt_templates(key) ON DELETE CASCADE,
			version_num INT NOT NULL,
			content TEXT NOT NULL,
			change_note TEXT,
			updated_by TEXT,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE (template_key, version_num)
		);
		CREATE TABLE IF NOT EXISTS encrypted_secrets (
			key TEXT PRIMARY KEY,
			ciphertext TEXT NOT NULL,
			description TEXT,
			updated_by TEXT,
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
		CREATE TABLE IF NOT EXISTS audit_logs (
			id BIGSERIAL PRIMARY KEY,
			actor_id TEXT,
			actor_name TEXT,
			actor_type TEXT NOT NULL DEFAULT 'user',
			action TEXT NOT NULL,
			resource_type TEXT NOT NULL,
			resource_id TEXT,
			before_json JSONB,
			after_json JSONB,
			reason TEXT,
			ip_address TEXT,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
		CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs (created_at DESC);
		CREATE INDEX IF NOT EXISTS idx_audit_logs_resource ON audit_logs (resource_type, resource_id);
		CREATE TABLE IF NOT EXISTS recommendation_library (
			id TEXT PRIMARY KEY,
			title TEXT NOT NULL,
			category TEXT NOT NULL DEFAULT 'General',
			content TEXT NOT NULL,
			tags_json JSONB NOT NULL DEFAULT '[]'::jsonb,
			alert_types_json JSONB NOT NULL DEFAULT '[]'::jsonb,
			severity_hint TEXT NOT NULL DEFAULT 'all',
			usage_count INTEGER NOT NULL DEFAULT 0,
			created_by TEXT NOT NULL DEFAULT 'system',
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
		CREATE INDEX IF NOT EXISTS idx_rec_lib_category ON recommendation_library (category);
		CREATE INDEX IF NOT EXISTS idx_rec_lib_usage ON recommendation_library (usage_count DESC, updated_at DESC);
		CREATE TABLE IF NOT EXISTS soc_feed_sync_cursors (
			stream_name TEXT PRIMARY KEY,
			last_since TIMESTAMPTZ,
			last_after_id TEXT,
			last_summary JSONB,
			last_synced_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
		CREATE TABLE IF NOT EXISTS soc_feed_clusters (
			aggregation_id TEXT PRIMARY KEY,
			tenant_id TEXT NOT NULL,
			status TEXT NOT NULL,
			domain TEXT,
			primary_category TEXT,
			category TEXT,
			subcategory TEXT,
			action_ttp TEXT,
			block_key TEXT NOT NULL,
			rule_id TEXT,
			rule_description TEXT,
			actor TEXT,
			target TEXT,
			event_count BIGINT NOT NULL DEFAULT 0,
			ocsf_severity_id INT,
			confidence_score DOUBLE PRECISION,
			is_suppressed BOOLEAN NOT NULL DEFAULT FALSE,
			window_start TIMESTAMPTZ,
			window_end TIMESTAMPTZ,
			payload JSONB NOT NULL,
			synced_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
		ALTER TABLE soc_feed_clusters ADD COLUMN IF NOT EXISTS rule_level INT NOT NULL DEFAULT 0;
		CREATE INDEX IF NOT EXISTS idx_soc_feed_clusters_block_window ON soc_feed_clusters (block_key, window_end DESC);
		CREATE INDEX IF NOT EXISTS idx_soc_feed_clusters_tenant_window ON soc_feed_clusters (tenant_id, window_end DESC);
		CREATE INDEX IF NOT EXISTS idx_soc_feed_clusters_window ON soc_feed_clusters (window_end DESC);
		CREATE INDEX IF NOT EXISTS idx_soc_feed_clusters_active_level ON soc_feed_clusters (rule_level DESC, window_end DESC) WHERE is_suppressed = FALSE;
		CREATE INDEX IF NOT EXISTS idx_soc_feed_clusters_active_events ON soc_feed_clusters (event_count DESC, window_end DESC) WHERE is_suppressed = FALSE;
		CREATE INDEX IF NOT EXISTS idx_soc_feed_clusters_block_active ON soc_feed_clusters (block_key, window_end DESC) WHERE is_suppressed = FALSE;
		CREATE TABLE IF NOT EXISTS soc_feed_triage (
			triage_id TEXT PRIMARY KEY,
			incident_id TEXT,
			tenant_id TEXT NOT NULL,
			event_type TEXT NOT NULL,
			triage_status TEXT,
			payload JSONB NOT NULL,
			updated_at TIMESTAMPTZ,
			synced_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
		CREATE TABLE IF NOT EXISTS soc_feed_promotions (
			id BIGSERIAL PRIMARY KEY,
			source_item_id TEXT NOT NULL,
			workspace TEXT NOT NULL,
			run_id TEXT NOT NULL,
			ticket_number TEXT,
			iris_case_id TEXT,
			promoted_by TEXT,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE (source_item_id, workspace)
		);
		CREATE INDEX IF NOT EXISTS idx_soc_feed_promotions_ws_item ON soc_feed_promotions (workspace, source_item_id);
	`
	if _, err := pool.Exec(ctx, coreDDL); err != nil {
		return err
	}
	return nil
}

func runWorkspaceMigrations(ctx context.Context, pool *pgxpool.Pool, ws string) error {
	if pool == nil {
		return nil
	}
	const wsDDL = `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			filename TEXT PRIMARY KEY,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
		CREATE TABLE IF NOT EXISTS workspace_counters (
			workspace TEXT PRIMARY KEY,
			last_iris_case_id TEXT,
			tickets_by_tenant JSONB NOT NULL DEFAULT '{}'::jsonb,
			tenants JSONB NOT NULL DEFAULT '[]'::jsonb,
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			updated_by TEXT
		);
		CREATE TABLE IF NOT EXISTS history_entries (
			id TEXT PRIMARY KEY,
			workspace TEXT NOT NULL DEFAULT 'asoc',
			mode TEXT NOT NULL DEFAULT 'reporting',
			tenant TEXT,
			ticket_number TEXT,
			iris_case_id TEXT,
			case_name TEXT,
			severity TEXT,
			status TEXT,
			created_by_user_id TEXT,
			created_by_name TEXT,
			reviewed_by_user_id TEXT,
			reviewed_by_name TEXT,
			reviewed_at TIMESTAMPTZ,
			approval_id TEXT,
			approval_status TEXT,
			source_engine TEXT,
			data JSONB NOT NULL,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
		CREATE INDEX IF NOT EXISTS idx_history_ws_created ON history_entries (workspace, created_at DESC);
		CREATE INDEX IF NOT EXISTS idx_history_ws_mode_created ON history_entries (workspace, mode, created_at DESC);
		CREATE TABLE IF NOT EXISTS history_raw_logs (
			history_id TEXT PRIMARY KEY REFERENCES history_entries(id) ON DELETE CASCADE,
			workspace TEXT NOT NULL DEFAULT 'asoc',
			raw_log TEXT NOT NULL,
			size_bytes INTEGER NOT NULL DEFAULT 0,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			expires_at TIMESTAMPTZ NOT NULL
		);
		CREATE INDEX IF NOT EXISTS idx_history_raw_logs_expires ON history_raw_logs (expires_at);
		CREATE TABLE IF NOT EXISTS approvals (
			id TEXT PRIMARY KEY,
			workspace TEXT NOT NULL DEFAULT 'asoc',
			status TEXT NOT NULL DEFAULT 'pending',
			job_id TEXT,
			exec_id TEXT,
			iris_case_id TEXT,
			case_name TEXT,
			tenant TEXT,
			severity TEXT,
			resume_url TEXT,
			created_by_user_id TEXT,
			created_by_name TEXT,
			decided_by_user_id TEXT,
			decided_by TEXT,
			decided_at TIMESTAMPTZ,
			decision TEXT,
			reason TEXT,
			deadline_at TIMESTAMPTZ,
			expired_at TIMESTAMPTZ,
			revision_count INT NOT NULL DEFAULT 0,
			source_engine TEXT,
			data JSONB NOT NULL,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
		CREATE INDEX IF NOT EXISTS idx_approvals_status_created ON approvals (status, created_at DESC);
		CREATE INDEX IF NOT EXISTS idx_approvals_ws_status_created ON approvals (workspace, status, created_at DESC);
		CREATE INDEX IF NOT EXISTS idx_approvals_job_id_created ON approvals (job_id, created_at DESC);
		CREATE INDEX IF NOT EXISTS idx_approvals_pending_deadline ON approvals (status, deadline_at) WHERE status = 'pending';
		CREATE TABLE IF NOT EXISTS rejections (
			id TEXT PRIMARY KEY,
			workspace TEXT NOT NULL DEFAULT 'asoc',
			status TEXT NOT NULL DEFAULT 'open',
			approval_id TEXT,
			job_id TEXT,
			exec_id TEXT,
			iris_case_id TEXT,
			case_name TEXT,
			tenant TEXT,
			decided_by_user_id TEXT,
			decided_by TEXT,
			completed_by_user_id TEXT,
			completed_by TEXT,
			source_engine TEXT,
			data JSONB NOT NULL,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
		CREATE INDEX IF NOT EXISTS idx_rejections_status_created ON rejections (status, created_at DESC);
		CREATE TABLE IF NOT EXISTS case_queue_jobs (
			id TEXT PRIMARY KEY,
			workspace TEXT NOT NULL DEFAULT 'asoc',
			mode TEXT NOT NULL DEFAULT 'reporting',
			gpu_profile TEXT NOT NULL DEFAULT 'a30',
			template_profile TEXT NOT NULL DEFAULT 'asoc',
			status TEXT NOT NULL DEFAULT 'queued',
			submit_mode TEXT NOT NULL DEFAULT 'sequential',
			enters_approval BOOLEAN NOT NULL DEFAULT TRUE,
			dismissed_from_queue BOOLEAN NOT NULL DEFAULT FALSE,
			tenant TEXT,
			ticket_number TEXT,
			iris_case_id TEXT,
			history_id TEXT,
			exec_id TEXT,
			waiting_url TEXT,
			payload JSONB NOT NULL,
			result JSONB,
			error_info JSONB,
			created_by_user_id TEXT,
			created_by_name TEXT,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			started_at TIMESTAMPTZ,
			approval_ready_at TIMESTAMPTZ,
			completed_at TIMESTAMPTZ,
			finished_at TIMESTAMPTZ,
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
		CREATE INDEX IF NOT EXISTS idx_case_queue_ws_status ON case_queue_jobs (workspace, status, created_at);
		CREATE TABLE IF NOT EXISTS pipeline_runs (
			id TEXT PRIMARY KEY,
			workspace TEXT NOT NULL,
			mode TEXT NOT NULL DEFAULT 'reporting',
			tenant TEXT,
			ticket_number TEXT,
			iris_case_id TEXT,
			alert_fingerprint TEXT,
			gpu_host_id TEXT,
			stage_models_snapshot JSONB NOT NULL DEFAULT '{}'::jsonb,
			repeat_options_json JSONB,
			status TEXT NOT NULL DEFAULT 'queued',
			current_step TEXT,
			is_dry_run BOOLEAN NOT NULL DEFAULT FALSE,
			locked_by TEXT,
			lease_expires_at TIMESTAMPTZ,
			error_summary TEXT,
			created_by_user_id TEXT,
			created_by_name TEXT,
			raw_alert TEXT,
			report_markdown TEXT,
			classification TEXT,
			severity TEXT,
			case_name TEXT,
			parsed_context_json JSONB,
			queue_dismissed_at TIMESTAMPTZ,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			started_at TIMESTAMPTZ,
			approval_ready_at TIMESTAMPTZ,
			completed_at TIMESTAMPTZ,
			finished_at TIMESTAMPTZ,
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
		CREATE INDEX IF NOT EXISTS idx_pipeline_runs_status_gpu ON pipeline_runs (status, gpu_host_id, created_at);
		CREATE INDEX IF NOT EXISTS idx_pipeline_runs_fingerprint ON pipeline_runs (tenant, alert_fingerprint, created_at DESC);
		CREATE INDEX IF NOT EXISTS idx_pipeline_runs_queue_visible ON pipeline_runs (workspace, created_at DESC) WHERE queue_dismissed_at IS NULL;
		CREATE TABLE IF NOT EXISTS pipeline_step_logs (
			id BIGSERIAL PRIMARY KEY,
			run_id TEXT NOT NULL REFERENCES pipeline_runs(id) ON DELETE CASCADE,
			step_key TEXT NOT NULL,
			attempt INT NOT NULL DEFAULT 1,
			status TEXT NOT NULL,
			duration_ms BIGINT NOT NULL DEFAULT 0,
			gpu_used TEXT,
			model_used TEXT,
			tokens_per_sec DOUBLE PRECISION,
			http_status INT,
			input_redacted_json JSONB,
			prompt_sent TEXT,
			raw_output TEXT,
			error_message TEXT,
			payload_pruned_at TIMESTAMPTZ,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
		CREATE INDEX IF NOT EXISTS idx_pipeline_step_logs_run ON pipeline_step_logs (run_id, created_at);
		CREATE INDEX IF NOT EXISTS idx_pipeline_step_logs_run_id_id ON pipeline_step_logs (run_id, id ASC);
		CREATE TABLE IF NOT EXISTS delivery_channel_states (
			id BIGSERIAL PRIMARY KEY,
			run_id TEXT NOT NULL REFERENCES pipeline_runs(id) ON DELETE CASCADE,
			channel TEXT NOT NULL,
			status TEXT NOT NULL DEFAULT 'pending',
			idempotency_key TEXT NOT NULL UNIQUE,
			attempt_count INT NOT NULL DEFAULT 0,
			external_ref TEXT,
			last_error TEXT,
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE (run_id, channel)
		);
		CREATE TABLE IF NOT EXISTS case_indicators (
			id BIGSERIAL PRIMARY KEY,
			ip_address INET NOT NULL,
			subnet_24 CIDR,
			indicator_type TEXT NOT NULL DEFAULT 'source_ip',
			history_entry_id TEXT,
			run_id TEXT,
			iris_case_id TEXT,
			workspace TEXT NOT NULL DEFAULT 'asoc',
			tenant TEXT,
			classification TEXT,
			severity TEXT,
			rule_description TEXT,
			seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
		CREATE INDEX IF NOT EXISTS idx_case_indicators_ip_btree ON case_indicators (ip_address);
		CREATE INDEX IF NOT EXISTS idx_case_indicators_ip_gist ON case_indicators USING GIST (ip_address inet_ops);
		CREATE INDEX IF NOT EXISTS idx_case_indicators_tenant_seen ON case_indicators (tenant, seen_at DESC);
		CREATE TABLE IF NOT EXISTS manual_email_dispatches (
			id TEXT PRIMARY KEY,
			workspace TEXT NOT NULL DEFAULT 'asoc',
			source_type TEXT NOT NULL,
			source_id TEXT NOT NULL,
			run_id TEXT,
			iris_case_id TEXT,
			ticket_number TEXT,
			case_name TEXT,
			case_tenant TEXT,
			target_tenant TEXT,
			recipient_mode TEXT NOT NULL,
			to_emails_json JSONB NOT NULL DEFAULT '[]'::jsonb,
			cc_emails_json JSONB NOT NULL DEFAULT '[]'::jsonb,
			subject TEXT NOT NULL,
			intro_note TEXT,
			notify_telegram BOOLEAN NOT NULL DEFAULT FALSE,
			status TEXT NOT NULL DEFAULT 'pending',
			external_ref TEXT,
			error_message TEXT,
			sent_by_user_id TEXT,
			sent_by_name TEXT,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
		CREATE INDEX IF NOT EXISTS idx_manual_email_ws_created ON manual_email_dispatches (workspace, created_at DESC);
		CREATE INDEX IF NOT EXISTS idx_manual_email_source ON manual_email_dispatches (source_type, source_id);
		CREATE TABLE IF NOT EXISTS user_activity_days (
			user_id TEXT NOT NULL,
			activity_date TEXT NOT NULL,
			workspace TEXT NOT NULL DEFAULT 'asoc',
			alerts_submitted INTEGER NOT NULL DEFAULT 0,
			cases_created INTEGER NOT NULL DEFAULT 0,
			reviews_completed INTEGER NOT NULL DEFAULT 0,
			review_duration_ms_total BIGINT NOT NULL DEFAULT 0,
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			PRIMARY KEY (user_id, activity_date, workspace)
		);
		CREATE INDEX IF NOT EXISTS idx_user_activity_date ON user_activity_days (activity_date DESC);
	`
	if _, err := pool.Exec(ctx, wsDDL); err != nil {
		return err
	}
	if _, err := pool.Exec(ctx, `INSERT INTO workspace_counters (workspace, tickets_by_tenant, tenants) VALUES ($1, '{}'::jsonb, '[]'::jsonb) ON CONFLICT (workspace) DO NOTHING`, NormalizeWorkspace(ws)); err != nil {
		return err
	}
	for _, migName := range []string{"010_trgm_search_indexes.sql", "011_source_engine_and_sync_notify.sql", "015_case_execution_timing.sql"} {
		var exists bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE filename = $1)`, migName).Scan(&exists); err != nil {
			return err
		}
		if exists {
			continue
		}
		sqlBytes, err := fs.ReadFile(migrations.FS, migName)
		if err != nil {
			return fmt.Errorf("read %s: %w", migName, err)
		}
		if _, err := pool.Exec(ctx, string(sqlBytes)); err != nil {
			return fmt.Errorf("exec %s: %w", migName, err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO schema_migrations (filename) VALUES ($1) ON CONFLICT (filename) DO NOTHING`, migName); err != nil {
			return err
		}
	}
	return nil
}
