-- 010_trgm_search_indexes.sql
-- Trigram GIN indexes to accelerate ILIKE '%...%' metadata searches on history_entries and approvals.
-- Wrapped in an exception-safe block so restricted DB roles cleanly skip without failing startup.

DO $$
BEGIN
  CREATE EXTENSION IF NOT EXISTS pg_trgm;
  CREATE INDEX IF NOT EXISTS idx_history_case_name_trgm ON history_entries USING GIN (LOWER(COALESCE(case_name,'')) gin_trgm_ops);
  CREATE INDEX IF NOT EXISTS idx_history_ticket_trgm ON history_entries USING GIN (LOWER(COALESCE(ticket_number,'')) gin_trgm_ops);
  CREATE INDEX IF NOT EXISTS idx_history_iris_trgm ON history_entries USING GIN (LOWER(COALESCE(iris_case_id,'')) gin_trgm_ops);
  CREATE INDEX IF NOT EXISTS idx_history_tenant_trgm ON history_entries USING GIN (LOWER(COALESCE(tenant,'')) gin_trgm_ops);

  CREATE INDEX IF NOT EXISTS idx_approvals_case_name_trgm ON approvals USING GIN (LOWER(COALESCE(case_name,'')) gin_trgm_ops);
  CREATE INDEX IF NOT EXISTS idx_approvals_iris_trgm ON approvals USING GIN (LOWER(COALESCE(iris_case_id,'')) gin_trgm_ops);
  CREATE INDEX IF NOT EXISTS idx_approvals_tenant_trgm ON approvals USING GIN (LOWER(COALESCE(tenant,'')) gin_trgm_ops);
EXCEPTION
  WHEN insufficient_privilege OR undefined_file THEN
    RAISE NOTICE 'Skipping pg_trgm indexes due to insufficient privilege or missing extension: %', SQLERRM;
END $$;
