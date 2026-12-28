-- Add explicit execution milestone timestamps for submit -> approval and submit -> final completion tracking.
ALTER TABLE pipeline_runs
  ADD COLUMN IF NOT EXISTS approval_ready_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS completed_at TIMESTAMPTZ;

-- Backfill approval_ready_at from matching approval creation timestamp (or finished_at when waiting_approval).
UPDATE pipeline_runs pr
SET approval_ready_at = sub.first_apr_at
FROM (
  SELECT job_id, MIN(created_at) AS first_apr_at
  FROM approvals
  WHERE COALESCE(job_id, '') <> ''
  GROUP BY job_id
) sub
WHERE pr.id = sub.job_id
  AND pr.approval_ready_at IS NULL;

UPDATE pipeline_runs
SET approval_ready_at = COALESCE(finished_at, updated_at)
WHERE status = 'waiting_approval'
  AND approval_ready_at IS NULL;

-- Backfill completed_at for already-completed runs using latest delivery channel completion or run updated_at.
UPDATE pipeline_runs pr
SET completed_at = GREATEST(
  COALESCE((SELECT MAX(d.updated_at) FROM delivery_channel_states d WHERE d.run_id = pr.id), pr.updated_at),
  COALESCE(pr.finished_at, pr.updated_at),
  pr.updated_at
)
WHERE pr.status = 'completed'
  AND pr.completed_at IS NULL;
