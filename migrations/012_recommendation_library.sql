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
