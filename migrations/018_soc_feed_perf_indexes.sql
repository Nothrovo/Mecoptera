-- Composite partial indexes for fast active SOC feed overview and paginated sorting.
CREATE INDEX IF NOT EXISTS idx_soc_feed_clusters_active_level
  ON soc_feed_clusters (rule_level DESC, window_end DESC)
  WHERE is_suppressed = FALSE;

CREATE INDEX IF NOT EXISTS idx_soc_feed_clusters_active_events
  ON soc_feed_clusters (event_count DESC, window_end DESC)
  WHERE is_suppressed = FALSE;

CREATE INDEX IF NOT EXISTS idx_soc_feed_clusters_block_active
  ON soc_feed_clusters (block_key, window_end DESC)
  WHERE is_suppressed = FALSE;
