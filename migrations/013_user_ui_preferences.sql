ALTER TABLE users
  ADD COLUMN IF NOT EXISTS ui_preferences_json JSONB NOT NULL DEFAULT '{}'::jsonb;
