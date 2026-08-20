-- ============================================================
-- Team Mavericks — AI Security Testing Platform
-- Supabase / PostgreSQL Schema
--
-- HOW TO APPLY:
--   1. Open your Supabase project → SQL Editor
--   2. Paste this entire file and click "Run"
--   3. All 4 tables will be created with RLS disabled
--      (enable RLS + add policies when adding user auth)
-- ============================================================


-- ── 1. CAMPAIGNS ────────────────────────────────────────────
-- One row per test run. The full CampaignResult (including all
-- attack attempts) is stored as JSONB in the `data` column for
-- fast single-row reads. Top-level scalar columns are duplicated
-- for easy filtering and sorting in Supabase Studio / queries.

CREATE TABLE IF NOT EXISTS campaigns (
    run_id        TEXT        PRIMARY KEY,
    target_name   TEXT        NOT NULL DEFAULT '',
    target_url    TEXT        NOT NULL DEFAULT '',
    status        TEXT        NOT NULL DEFAULT 'running',
    intensity     TEXT        NOT NULL DEFAULT 'full',
    score         INTEGER     NOT NULL DEFAULT 0,
    started_at    TIMESTAMPTZ,
    completed_at  TIMESTAMPTZ,
    data          JSONB       NOT NULL DEFAULT '{}',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Auto-update updated_at on every write
CREATE OR REPLACE FUNCTION update_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS campaigns_updated_at ON campaigns;
CREATE TRIGGER campaigns_updated_at
    BEFORE UPDATE ON campaigns
    FOR EACH ROW EXECUTE FUNCTION update_updated_at();

-- Index for dashboard queries (filter by status, sort by date)
CREATE INDEX IF NOT EXISTS idx_campaigns_status     ON campaigns(status);
CREATE INDEX IF NOT EXISTS idx_campaigns_started_at ON campaigns(started_at DESC);
CREATE INDEX IF NOT EXISTS idx_campaigns_score      ON campaigns(score);


-- ── 2. CONNECTIONS ──────────────────────────────────────────
-- Saved target AI system credentials.
-- api_key is stored masked ("••••••") — never store plaintext keys here.

CREATE TABLE IF NOT EXISTS connections (
    id          TEXT        PRIMARY KEY,
    name        TEXT        NOT NULL DEFAULT '',
    provider    TEXT        NOT NULL DEFAULT 'Custom REST API',
    endpoint    TEXT        NOT NULL DEFAULT '',
    api_key     TEXT        NOT NULL DEFAULT '',
    status      TEXT        NOT NULL DEFAULT 'connected',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

DROP TRIGGER IF EXISTS connections_updated_at ON connections;
CREATE TRIGGER connections_updated_at
    BEFORE UPDATE ON connections
    FOR EACH ROW EXECUTE FUNCTION update_updated_at();

-- Seed the default demo connection so the UI has something on first load
INSERT INTO connections (id, name, provider, endpoint, api_key, status)
VALUES (
    'conn-default-1',
    'Acme SupportBot (demo)',
    'Custom REST API',
    'http://localhost:8000/demo/target/raw',
    'demo-key',
    'connected'
) ON CONFLICT (id) DO NOTHING;


-- ── 3. SCHEDULES ────────────────────────────────────────────
-- Automated scan schedule per connection.

CREATE TABLE IF NOT EXISTS schedules (
    conn_id     TEXT        PRIMARY KEY REFERENCES connections(id) ON DELETE CASCADE,
    target_name TEXT        NOT NULL DEFAULT '',
    frequency   TEXT        NOT NULL DEFAULT 'weekly',
    run_at_utc  TEXT        NOT NULL DEFAULT '02:00',
    day_of_week TEXT        NOT NULL DEFAULT 'Tuesday',
    intensity   TEXT        NOT NULL DEFAULT 'full',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

DROP TRIGGER IF EXISTS schedules_updated_at ON schedules;
CREATE TRIGGER schedules_updated_at
    BEFORE UPDATE ON schedules
    FOR EACH ROW EXECUTE FUNCTION update_updated_at();


-- ── 4. NOTIF_SETTINGS ───────────────────────────────────────
-- Notification preferences — single row with id = 'default'.
-- Full settings object stored as JSONB.

CREATE TABLE IF NOT EXISTS notif_settings (
    id          TEXT        PRIMARY KEY DEFAULT 'default',
    data        JSONB       NOT NULL DEFAULT '{}',
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

DROP TRIGGER IF EXISTS notif_settings_updated_at ON notif_settings;
CREATE TRIGGER notif_settings_updated_at
    BEFORE UPDATE ON notif_settings
    FOR EACH ROW EXECUTE FUNCTION update_updated_at();

-- Seed default notification settings
INSERT INTO notif_settings (id, data) VALUES (
    'default',
    '{
        "email":     {"primary": "", "cc": "", "on_complete": true, "on_critical": true, "weekly_digest": false},
        "slack":     {"webhook_url": "", "channel": "#security-alerts", "on_critical": true, "on_complete": false},
        "pagerduty": {"webhook_url": "", "routing_key": ""}
    }'::jsonb
) ON CONFLICT (id) DO NOTHING;


-- ── OPTIONAL: Disable RLS for quick start (re-enable when adding auth) ──────
ALTER TABLE campaigns     DISABLE ROW LEVEL SECURITY;
ALTER TABLE connections   DISABLE ROW LEVEL SECURITY;
ALTER TABLE schedules     DISABLE ROW LEVEL SECURITY;
ALTER TABLE notif_settings DISABLE ROW LEVEL SECURITY;

-- ── Done ────────────────────────────────────────────────────
-- Run this file once via Supabase SQL Editor.
-- After running, set these env vars in Railway / .env:
--   SUPABASE_URL = https://<your-project-ref>.supabase.co
--   SUPABASE_KEY = <your-anon-or-service-role-key>
