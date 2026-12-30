-- Add top-level rule_level column to soc_feed_clusters for Export API v2.1 (DEDUP-01).
ALTER TABLE soc_feed_clusters ADD COLUMN IF NOT EXISTS rule_level INT NOT NULL DEFAULT 0;
