-- Pull-based SOC Feed integration tables (Export API v1 local cache, cursors & promotion idempotency).
CREATE TABLE IF NOT EXISTS soc_feed_sync_cursors (
    stream_name     TEXT PRIMARY KEY,
    last_since      TIMESTAMPTZ,
    last_after_id   TEXT,
    last_summary    JSONB,
    last_synced_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS soc_feed_clusters (
    aggregation_id   TEXT PRIMARY KEY,
    tenant_id        TEXT NOT NULL,
    status           TEXT NOT NULL,
    domain           TEXT,
    primary_category TEXT,
    category         TEXT,
    subcategory      TEXT,
    action_ttp       TEXT,
    block_key        TEXT NOT NULL,
    rule_id          TEXT,
    rule_description TEXT,
    actor            TEXT,
    target           TEXT,
    event_count      BIGINT NOT NULL DEFAULT 0,
    ocsf_severity_id INT,
    confidence_score DOUBLE PRECISION,
    is_suppressed    BOOLEAN NOT NULL DEFAULT FALSE,
    window_start     TIMESTAMPTZ,
    window_end       TIMESTAMPTZ,
    payload          JSONB NOT NULL,
    synced_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_soc_feed_clusters_block_window ON soc_feed_clusters (block_key, window_end DESC);
CREATE INDEX IF NOT EXISTS idx_soc_feed_clusters_tenant_window ON soc_feed_clusters (tenant_id, window_end DESC);
CREATE INDEX IF NOT EXISTS idx_soc_feed_clusters_window ON soc_feed_clusters (window_end DESC);

CREATE TABLE IF NOT EXISTS soc_feed_triage (
    triage_id        TEXT PRIMARY KEY,
    incident_id      TEXT,
    tenant_id        TEXT NOT NULL,
    event_type       TEXT NOT NULL,
    triage_status    TEXT,
    payload          JSONB NOT NULL,
    updated_at       TIMESTAMPTZ,
    synced_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS soc_feed_promotions (
    id               BIGSERIAL PRIMARY KEY,
    source_item_id   TEXT NOT NULL,
    workspace        TEXT NOT NULL,
    run_id           TEXT NOT NULL,
    ticket_number    TEXT,
    iris_case_id     TEXT,
    promoted_by      TEXT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (source_item_id, workspace)
);

CREATE INDEX IF NOT EXISTS idx_soc_feed_promotions_ws_item ON soc_feed_promotions (workspace, source_item_id);
