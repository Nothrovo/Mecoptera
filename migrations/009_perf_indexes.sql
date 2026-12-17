-- 009_perf_indexes.sql
-- Composite indexes for fast filtered list & detail queries on approvals, history_entries, and pipeline_step_logs.

CREATE INDEX IF NOT EXISTS idx_approvals_ws_status_created ON approvals (workspace, status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_approvals_job_id_created ON approvals (job_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_history_ws_mode_created ON history_entries (workspace, mode, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_pipeline_step_logs_run_id_id ON pipeline_step_logs (run_id, id ASC);
