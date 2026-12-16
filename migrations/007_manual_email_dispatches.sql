-- 007_manual_email_dispatches.sql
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

CREATE INDEX IF NOT EXISTS idx_manual_email_ws_created
  ON manual_email_dispatches (workspace, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_manual_email_source
  ON manual_email_dispatches (source_type, source_id);
