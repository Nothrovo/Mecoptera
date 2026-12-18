-- 011_source_engine_and_sync_notify.sql
-- Add cross-engine attribution (source_engine) and real-time PostgreSQL LISTEN/NOTIFY sync triggers.
-- Guarded with to_regclass checks so it applies cleanly in both single-DB and split core/workspace DB modes.

DO $$
BEGIN
  IF to_regclass('public.history_entries') IS NOT NULL THEN
    ALTER TABLE history_entries ADD COLUMN IF NOT EXISTS source_engine TEXT;
    UPDATE history_entries
    SET source_engine = CASE
      WHEN COALESCE(NULLIF(source_engine,''), NULLIF(data->>'sourceEngine','')) IS NOT NULL
        THEN COALESCE(NULLIF(source_engine,''), NULLIF(data->>'sourceEngine',''))
      WHEN id LIKE 'run_%' THEN 'mecoptera'
      ELSE 'diptera'
    END
    WHERE source_engine IS NULL OR source_engine = '';
    CREATE INDEX IF NOT EXISTS idx_history_source_engine ON history_entries (source_engine, created_at DESC);
  END IF;

  IF to_regclass('public.approvals') IS NOT NULL THEN
    ALTER TABLE approvals ADD COLUMN IF NOT EXISTS source_engine TEXT;
    UPDATE approvals
    SET source_engine = CASE
      WHEN COALESCE(NULLIF(source_engine,''), NULLIF(data->>'sourceEngine','')) IS NOT NULL
        THEN COALESCE(NULLIF(source_engine,''), NULLIF(data->>'sourceEngine',''))
      WHEN COALESCE(job_id,'') LIKE 'run_%' OR (COALESCE(resume_url,'') = '' AND id LIKE 'apr_20%') THEN 'mecoptera'
      ELSE 'diptera'
    END
    WHERE source_engine IS NULL OR source_engine = '';
    CREATE INDEX IF NOT EXISTS idx_approvals_source_engine ON approvals (source_engine, created_at DESC);
  END IF;

  IF to_regclass('public.rejections') IS NOT NULL THEN
    ALTER TABLE rejections ADD COLUMN IF NOT EXISTS source_engine TEXT;
    UPDATE rejections
    SET source_engine = CASE
      WHEN COALESCE(NULLIF(source_engine,''), NULLIF(data->>'sourceEngine','')) IS NOT NULL
        THEN COALESCE(NULLIF(source_engine,''), NULLIF(data->>'sourceEngine',''))
      WHEN COALESCE(job_id,'') LIKE 'run_%' THEN 'mecoptera'
      ELSE 'diptera'
    END
    WHERE source_engine IS NULL OR source_engine = '';
  END IF;
END $$;

CREATE OR REPLACE FUNCTION soc_notify_change() RETURNS trigger AS $$
DECLARE
  row_json JSONB;
BEGIN
  IF TG_OP = 'DELETE' THEN
    row_json := to_jsonb(OLD);
  ELSE
    row_json := to_jsonb(NEW);
  END IF;
  PERFORM pg_notify('soc_sync', json_build_object(
    'table', TG_TABLE_NAME,
    'op', TG_OP,
    'workspace', COALESCE(row_json->>'workspace', ''),
    'id', COALESCE(row_json->>'id', row_json->>'history_id', row_json->>'user_id', '')
  )::text);
  IF TG_OP = 'DELETE' THEN
    RETURN OLD;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DO $$
DECLARE
  t TEXT;
  trig TEXT;
  targets TEXT[] := ARRAY[
    'history_entries',
    'approvals',
    'rejections',
    'workspace_counters',
    'case_queue_jobs',
    'pipeline_runs',
    'user_activity_days'
  ];
BEGIN
  FOREACH t IN ARRAY targets LOOP
    IF to_regclass('public.' || t) IS NOT NULL THEN
      trig := 'trg_soc_sync_' || t;
      EXECUTE format('DROP TRIGGER IF EXISTS %I ON %I', trig, t);
      EXECUTE format('CREATE TRIGGER %I AFTER INSERT OR UPDATE OR DELETE ON %I FOR EACH ROW EXECUTE FUNCTION soc_notify_change()', trig, t);
    END IF;
  END LOOP;
END $$;
