#!/usr/bin/env python3
"""
Merge Diptera (diptera-postgres / db: diptera) and Mecoptera (diptera-v3-postgres / db: diptera_v3)
into 4 split databases on the shared PostgreSQL instance (diptera-v3-postgres):
  - diptera_core : users, sessions, user_streak_stats, gpu_hosts, ai_presets, workspace_profiles,
                   pipeline_configs, prompt_templates, prompt_template_versions, encrypted_secrets, audit_logs
  - diptera_asoc : ASOC operational tables
  - diptera_soc  : SOC operational tables
  - diptera_poc  : POC operational tables (reclassifying prasetiyamulya / poc_prasetyamulya / harkatnegeri / POC-*)

Stdlib-only script (executes SQL via docker exec psql / pg_dump). Idempotent on re-run when target DBs
are recreated/truncated cleanly before load. Never prints secrets/passwords.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from collections import defaultdict

SRC_DIPTERA_CONTAINER = os.environ.get("SRC_DIPTERA_CONTAINER", "diptera-postgres")
SRC_DIPTERA_DB = os.environ.get("SRC_DIPTERA_DB", "diptera")
SRC_MECO_CONTAINER = os.environ.get("SRC_MECO_CONTAINER", "diptera-v3-postgres")
SRC_MECO_DB = os.environ.get("SRC_MECO_DB", "diptera_v3")
TARGET_CONTAINER = os.environ.get("TARGET_CONTAINER", "diptera-v3-postgres")
PG_USER = os.environ.get("PG_USER", "diptera")

CORE_DB = os.environ.get("PGDATABASE_CORE", "diptera_core")
WS_DBS = {
    "asoc": os.environ.get("PGDATABASE_ASOC", "diptera_asoc"),
    "soc": os.environ.get("PGDATABASE_SOC", "diptera_soc"),
    "poc": os.environ.get("PGDATABASE_POC", "diptera_poc"),
}

POC_TENANTS = {"prasetiyamulya", "poc_prasetyamulya", "harkatnegeri"}
DUMMY_IRIS_IDS = {"", "900001", "123456"}

MIGRATIONS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "migrations")


def run_cmd(cmd: list[str], input_bytes: bytes | None = None) -> bytes:
    res = subprocess.run(cmd, input=input_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if res.returncode != 0:
        raise RuntimeError(f"Command failed ({res.returncode}): {' '.join(cmd)}\n{res.stderr.decode(errors='replace')}")
    return res.stdout


def psql_exec(container: str, db: str, sql: str) -> None:
    run_cmd(
        ["docker", "exec", "-i", container, "psql", "-v", "ON_ERROR_STOP=1", "-U", PG_USER, "-d", db],
        input_bytes=sql.encode("utf-8"),
    )


def psql_scalar(container: str, db: str, sql: str) -> str:
    out = run_cmd(
        ["docker", "exec", container, "psql", "-U", PG_USER, "-d", db, "-At", "-c", sql]
    )
    return out.decode("utf-8").strip()


def fetch_json_rows(container: str, db: str, sql_select: str) -> list[dict]:
    wrapped = f"SELECT COALESCE(json_agg(t), '[]'::json) FROM ({sql_select}) t"
    out = run_cmd(
        ["docker", "exec", container, "psql", "-U", PG_USER, "-d", db, "-At", "-c", wrapped]
    ).decode("utf-8").strip()
    if not out:
        return []
    return json.loads(out)


def sql_literal(val) -> str:
    if val is None:
        return "NULL"
    if isinstance(val, bool):
        return "TRUE" if val else "FALSE"
    if isinstance(val, (int, float)):
        return str(val)
    if isinstance(val, (dict, list)):
        s = json.dumps(val, ensure_ascii=False)
        return sql_dollar(s) + "::jsonb"
    s = str(val)
    if "\x00" in s:
        s = s.replace("\x00", "")
    return sql_dollar(s)


def sql_dollar(s: str) -> str:
    tag = "meco_val"
    while f"${tag}$" in s:
        tag += "_x"
    return f"${tag}${s}${tag}$"


def sql_ts(val) -> str:
    if not val:
        return "NULL"
    return f"{sql_literal(val)}::timestamptz"


def classify_workspace(workspace: str | None, tenant: str | None, ticket: str | None) -> str:
    ws = (workspace or "").strip().lower()
    ten = (tenant or "").strip().lower()
    tkt = (ticket or "").strip().upper()
    if ws == "poc" or ten in POC_TENANTS or tkt.startswith("POC-"):
        return "poc"
    if ws == "soc":
        return "soc"
    return "asoc"


def norm_ticket(t: str | None) -> str:
    return (t or "").strip().upper()


def parse_ticket_seq(tkt: str | None) -> int:
    s = (tkt or "").strip()
    m = re.search(r"(\d+)$", s)
    return int(m.group(1)) if m else -1


def parse_case_num(cid: str | None) -> int:
    digits = re.sub(r"[^0-9]", "", cid or "")
    return int(digits) if digits else -1


def ensure_databases_and_schemas() -> None:
    print("[1/5] Ensuring target databases and schemas exist...")
    all_dbs = [CORE_DB] + list(WS_DBS.values())
    for db_name in all_dbs:
        exists = psql_scalar(TARGET_CONTAINER, "postgres", f"SELECT 1 FROM pg_database WHERE datname = {sql_literal(db_name)}")
        if exists != "1":
            psql_exec(TARGET_CONTAINER, "postgres", f'CREATE DATABASE "{db_name}" OWNER "{PG_USER}";')
            print(f"  + Created database {db_name}")

    # Apply Core DDL on diptera_core
    core_ddl = """
    CREATE TABLE IF NOT EXISTS schema_migrations (
      filename TEXT PRIMARY KEY,
      applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      username TEXT NOT NULL,
      display_name TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'analyst' CHECK (role IN ('admin', 'analyst')),
      password_hash TEXT NOT NULL,
      is_active BOOLEAN NOT NULL DEFAULT TRUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      avatar_data BYTEA,
      avatar_mime TEXT,
      avatar_updated_at TIMESTAMPTZ
    );
    CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_lower ON users (LOWER(username));
    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at TIMESTAMPTZ NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      user_agent TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions (user_id);
    CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions (expires_at);
    CREATE TABLE IF NOT EXISTS user_streak_stats (
      user_id TEXT PRIMARY KEY,
      best_streak INTEGER NOT NULL DEFAULT 0,
      best_streak_start TEXT,
      best_streak_end TEXT,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS gpu_hosts (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      base_url TEXT NOT NULL,
      concurrency_limit INT NOT NULL DEFAULT 1,
      is_active BOOLEAN NOT NULL DEFAULT TRUE,
      is_default BOOLEAN NOT NULL DEFAULT FALSE,
      auto_failover BOOLEAN NOT NULL DEFAULT FALSE,
      fallback_gpu_id TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS ai_presets (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      gpu_host_id TEXT NOT NULL REFERENCES gpu_hosts(id),
      description TEXT,
      stages_json JSONB NOT NULL,
      is_default BOOLEAN NOT NULL DEFAULT FALSE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS workspace_profiles (
      workspace TEXT PRIMARY KEY,
      display_name TEXT NOT NULL,
      case_id_mode TEXT NOT NULL DEFAULT 'auto_iris',
      has_repeating BOOLEAN NOT NULL DEFAULT FALSE,
      header_template_key TEXT NOT NULL,
      tenants_json JSONB NOT NULL DEFAULT '[]'::jsonb,
      delivery_defaults_json JSONB NOT NULL DEFAULT '{}'::jsonb,
      sheet_config_json JSONB NOT NULL DEFAULT '{}'::jsonb,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS pipeline_configs (
      key TEXT PRIMARY KEY,
      value_json JSONB NOT NULL,
      updated_by TEXT,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS prompt_templates (
      key TEXT PRIMARY KEY,
      title TEXT NOT NULL,
      category TEXT NOT NULL,
      current_version INT NOT NULL DEFAULT 1,
      content TEXT NOT NULL,
      variables_json JSONB NOT NULL DEFAULT '[]'::jsonb,
      updated_by TEXT,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS prompt_template_versions (
      id BIGSERIAL PRIMARY KEY,
      template_key TEXT NOT NULL REFERENCES prompt_templates(key) ON DELETE CASCADE,
      version_num INT NOT NULL,
      content TEXT NOT NULL,
      change_note TEXT,
      updated_by TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE (template_key, version_num)
    );
    CREATE TABLE IF NOT EXISTS encrypted_secrets (
      key TEXT PRIMARY KEY,
      ciphertext TEXT NOT NULL,
      description TEXT,
      updated_by TEXT,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS audit_logs (
      id BIGSERIAL PRIMARY KEY,
      actor_id TEXT,
      actor_name TEXT,
      actor_type TEXT NOT NULL DEFAULT 'user',
      action TEXT NOT NULL,
      resource_type TEXT NOT NULL,
      resource_id TEXT,
      before_json JSONB,
      after_json JSONB,
      reason TEXT,
      ip_address TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs (created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_audit_logs_resource ON audit_logs (resource_type, resource_id);
    """
    psql_exec(TARGET_CONTAINER, CORE_DB, core_ddl)

    # Apply Workspace DDL on asoc, soc, poc
    ws_ddl = """
    CREATE TABLE IF NOT EXISTS schema_migrations (
      filename TEXT PRIMARY KEY,
      applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS workspace_counters (
      workspace TEXT PRIMARY KEY,
      last_iris_case_id TEXT,
      tickets_by_tenant JSONB NOT NULL DEFAULT '{}'::jsonb,
      tenants JSONB NOT NULL DEFAULT '[]'::jsonb,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_by TEXT
    );
    CREATE TABLE IF NOT EXISTS history_entries (
      id TEXT PRIMARY KEY,
      workspace TEXT NOT NULL DEFAULT 'asoc',
      mode TEXT NOT NULL DEFAULT 'reporting',
      tenant TEXT,
      ticket_number TEXT,
      iris_case_id TEXT,
      case_name TEXT,
      severity TEXT,
      status TEXT,
      created_by_user_id TEXT,
      created_by_name TEXT,
      reviewed_by_user_id TEXT,
      reviewed_by_name TEXT,
      reviewed_at TIMESTAMPTZ,
      approval_id TEXT,
      approval_status TEXT,
      source_engine TEXT,
      data JSONB NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_history_ws_created ON history_entries (workspace, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_history_ws_mode_created ON history_entries (workspace, mode, created_at DESC);
    CREATE TABLE IF NOT EXISTS history_raw_logs (
      history_id TEXT PRIMARY KEY REFERENCES history_entries(id) ON DELETE CASCADE,
      workspace TEXT NOT NULL DEFAULT 'asoc',
      raw_log TEXT NOT NULL,
      size_bytes INTEGER NOT NULL DEFAULT 0,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      expires_at TIMESTAMPTZ NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_history_raw_logs_expires ON history_raw_logs (expires_at);
    CREATE TABLE IF NOT EXISTS approvals (
      id TEXT PRIMARY KEY,
      workspace TEXT NOT NULL DEFAULT 'asoc',
      status TEXT NOT NULL DEFAULT 'pending',
      job_id TEXT,
      exec_id TEXT,
      iris_case_id TEXT,
      case_name TEXT,
      tenant TEXT,
      severity TEXT,
      resume_url TEXT,
      created_by_user_id TEXT,
      created_by_name TEXT,
      decided_by_user_id TEXT,
      decided_by TEXT,
      decided_at TIMESTAMPTZ,
      decision TEXT,
      reason TEXT,
      deadline_at TIMESTAMPTZ,
      expired_at TIMESTAMPTZ,
      revision_count INT NOT NULL DEFAULT 0,
      source_engine TEXT,
      data JSONB NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_approvals_status_created ON approvals (status, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_approvals_ws_status_created ON approvals (workspace, status, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_approvals_job_id_created ON approvals (job_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_approvals_pending_deadline ON approvals (status, deadline_at) WHERE status = 'pending';
    CREATE TABLE IF NOT EXISTS rejections (
      id TEXT PRIMARY KEY,
      workspace TEXT NOT NULL DEFAULT 'asoc',
      status TEXT NOT NULL DEFAULT 'open',
      approval_id TEXT,
      job_id TEXT,
      exec_id TEXT,
      iris_case_id TEXT,
      case_name TEXT,
      tenant TEXT,
      decided_by_user_id TEXT,
      decided_by TEXT,
      completed_by_user_id TEXT,
      completed_by TEXT,
      source_engine TEXT,
      data JSONB NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_rejections_status_created ON rejections (status, created_at DESC);
    CREATE TABLE IF NOT EXISTS case_queue_jobs (
      id TEXT PRIMARY KEY,
      workspace TEXT NOT NULL DEFAULT 'asoc',
      mode TEXT NOT NULL DEFAULT 'reporting',
      gpu_profile TEXT NOT NULL DEFAULT 'a30',
      template_profile TEXT NOT NULL DEFAULT 'asoc',
      status TEXT NOT NULL DEFAULT 'queued',
      submit_mode TEXT NOT NULL DEFAULT 'sequential',
      enters_approval BOOLEAN NOT NULL DEFAULT TRUE,
      dismissed_from_queue BOOLEAN NOT NULL DEFAULT FALSE,
      tenant TEXT,
      ticket_number TEXT,
      iris_case_id TEXT,
      history_id TEXT,
      exec_id TEXT,
      waiting_url TEXT,
      payload JSONB NOT NULL,
      result JSONB,
      error_info JSONB,
      created_by_user_id TEXT,
      created_by_name TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      started_at TIMESTAMPTZ,
      finished_at TIMESTAMPTZ,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_case_queue_ws_status ON case_queue_jobs (workspace, status, created_at);
    CREATE TABLE IF NOT EXISTS pipeline_runs (
      id TEXT PRIMARY KEY,
      workspace TEXT NOT NULL,
      mode TEXT NOT NULL DEFAULT 'reporting',
      tenant TEXT,
      ticket_number TEXT,
      iris_case_id TEXT,
      alert_fingerprint TEXT,
      gpu_host_id TEXT,
      stage_models_snapshot JSONB NOT NULL DEFAULT '{}'::jsonb,
      repeat_options_json JSONB,
      status TEXT NOT NULL DEFAULT 'queued',
      current_step TEXT,
      is_dry_run BOOLEAN NOT NULL DEFAULT FALSE,
      locked_by TEXT,
      lease_expires_at TIMESTAMPTZ,
      error_summary TEXT,
      created_by_user_id TEXT,
      created_by_name TEXT,
      raw_alert TEXT,
      report_markdown TEXT,
      classification TEXT,
      severity TEXT,
      case_name TEXT,
      parsed_context_json JSONB,
      queue_dismissed_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      started_at TIMESTAMPTZ,
      finished_at TIMESTAMPTZ,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_pipeline_runs_status_gpu ON pipeline_runs (status, gpu_host_id, created_at);
    CREATE INDEX IF NOT EXISTS idx_pipeline_runs_fingerprint ON pipeline_runs (tenant, alert_fingerprint, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_pipeline_runs_queue_visible ON pipeline_runs (workspace, created_at DESC) WHERE queue_dismissed_at IS NULL;
    CREATE TABLE IF NOT EXISTS pipeline_step_logs (
      id BIGSERIAL PRIMARY KEY,
      run_id TEXT NOT NULL REFERENCES pipeline_runs(id) ON DELETE CASCADE,
      step_key TEXT NOT NULL,
      attempt INT NOT NULL DEFAULT 1,
      status TEXT NOT NULL,
      duration_ms BIGINT NOT NULL DEFAULT 0,
      gpu_used TEXT,
      model_used TEXT,
      tokens_per_sec DOUBLE PRECISION,
      http_status INT,
      input_redacted_json JSONB,
      prompt_sent TEXT,
      raw_output TEXT,
      error_message TEXT,
      payload_pruned_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_pipeline_step_logs_run ON pipeline_step_logs (run_id, created_at);
    CREATE INDEX IF NOT EXISTS idx_pipeline_step_logs_run_id_id ON pipeline_step_logs (run_id, id ASC);
    CREATE TABLE IF NOT EXISTS delivery_channel_states (
      id BIGSERIAL PRIMARY KEY,
      run_id TEXT NOT NULL REFERENCES pipeline_runs(id) ON DELETE CASCADE,
      channel TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending',
      idempotency_key TEXT NOT NULL UNIQUE,
      attempt_count INT NOT NULL DEFAULT 0,
      external_ref TEXT,
      last_error TEXT,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE (run_id, channel)
    );
    CREATE TABLE IF NOT EXISTS case_indicators (
      id BIGSERIAL PRIMARY KEY,
      ip_address INET NOT NULL,
      subnet_24 CIDR,
      indicator_type TEXT NOT NULL DEFAULT 'source_ip',
      history_entry_id TEXT,
      run_id TEXT,
      iris_case_id TEXT,
      workspace TEXT NOT NULL DEFAULT 'asoc',
      tenant TEXT,
      classification TEXT,
      severity TEXT,
      rule_description TEXT,
      seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_case_indicators_ip_btree ON case_indicators (ip_address);
    CREATE INDEX IF NOT EXISTS idx_case_indicators_ip_gist ON case_indicators USING GIST (ip_address inet_ops);
    CREATE INDEX IF NOT EXISTS idx_case_indicators_tenant_seen ON case_indicators (tenant, seen_at DESC);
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
    CREATE INDEX IF NOT EXISTS idx_manual_email_ws_created ON manual_email_dispatches (workspace, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_manual_email_source ON manual_email_dispatches (source_type, source_id);
    CREATE TABLE IF NOT EXISTS user_activity_days (
      user_id TEXT NOT NULL,
      activity_date TEXT NOT NULL,
      workspace TEXT NOT NULL DEFAULT 'asoc',
      alerts_submitted INTEGER NOT NULL DEFAULT 0,
      cases_created INTEGER NOT NULL DEFAULT 0,
      reviews_completed INTEGER NOT NULL DEFAULT 0,
      review_duration_ms_total BIGINT NOT NULL DEFAULT 0,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY (user_id, activity_date, workspace)
    );
    CREATE INDEX IF NOT EXISTS idx_user_activity_date ON user_activity_days (activity_date DESC);
    """
    mig010 = open(os.path.join(MIGRATIONS_DIR, "010_trgm_search_indexes.sql"), encoding="utf-8").read()
    mig011 = open(os.path.join(MIGRATIONS_DIR, "011_source_engine_and_sync_notify.sql"), encoding="utf-8").read()
    for db_name in WS_DBS.values():
        psql_exec(TARGET_CONTAINER, db_name, ws_ddl)
        psql_exec(TARGET_CONTAINER, db_name, mig010)
        psql_exec(TARGET_CONTAINER, db_name, mig011)


def merge_core() -> None:
    print("[2/5] Merging core/global tables into diptera_core...")
    # Clear core target tables for clean idempotent load
    psql_exec(
        TARGET_CONTAINER,
        CORE_DB,
        """
        TRUNCATE TABLE
          sessions, users, user_streak_stats,
          ai_presets, gpu_hosts, workspace_profiles, pipeline_configs,
          prompt_template_versions, prompt_templates, encrypted_secrets, audit_logs
        RESTART IDENTITY CASCADE;
        """,
    )

    # Copy Mecoptera-specific core tables directly via pg_dump | psql
    core_meco_tables = [
        "gpu_hosts",
        "ai_presets",
        "workspace_profiles",
        "pipeline_configs",
        "prompt_templates",
        "prompt_template_versions",
        "encrypted_secrets",
        "audit_logs",
    ]
    dump_cmd = [
        "docker", "exec", SRC_MECO_CONTAINER,
        "pg_dump", "-U", PG_USER, "-d", SRC_MECO_DB, "--data-only", "--column-inserts",
    ]
    for tbl in core_meco_tables:
        dump_cmd.extend(["-t", f"public.{tbl}"])
    dump_bytes = run_cmd(dump_cmd)
    psql_exec(TARGET_CONTAINER, CORE_DB, dump_bytes.decode("utf-8"))

    # Merge users (Diptera + Mecoptera) preserving binary avatar_data via base64
    user_sel = """
      SELECT id, username, display_name, role, password_hash, is_active, created_at, updated_at,
             encode(avatar_data, 'base64') AS avatar_b64, avatar_mime, avatar_updated_at
      FROM users
    """
    d_users = fetch_json_rows(SRC_DIPTERA_CONTAINER, SRC_DIPTERA_DB, user_sel)
    m_users = fetch_json_rows(SRC_MECO_CONTAINER, SRC_MECO_DB, user_sel)
    merged_users: dict[str, dict] = {}
    for row in d_users + m_users:
        uid = row["id"]
        prev = merged_users.get(uid)
        if prev is None:
            merged_users[uid] = row
        else:
            # Prefer newer updated_at, but retain avatar if either copy has it
            if (row.get("updated_at") or "") > (prev.get("updated_at") or ""):
                winner = dict(row)
                if not winner.get("avatar_b64") and prev.get("avatar_b64"):
                    winner["avatar_b64"] = prev["avatar_b64"]
                    winner["avatar_mime"] = prev["avatar_mime"]
                    winner["avatar_updated_at"] = prev["avatar_updated_at"]
                merged_users[uid] = winner
            elif not prev.get("avatar_b64") and row.get("avatar_b64"):
                prev["avatar_b64"] = row["avatar_b64"]
                prev["avatar_mime"] = row["avatar_mime"]
                prev["avatar_updated_at"] = row["avatar_updated_at"]

    user_sql = []
    for u in merged_users.values():
        av_expr = f"decode({sql_literal(u['avatar_b64'])}, 'base64')" if u.get("avatar_b64") else "NULL"
        user_sql.append(
            f"""INSERT INTO users (id, username, display_name, role, password_hash, is_active, created_at, updated_at, avatar_data, avatar_mime, avatar_updated_at)
            VALUES ({sql_literal(u['id'])}, {sql_literal(u['username'])}, {sql_literal(u['display_name'])}, {sql_literal(u['role'])},
                    {sql_literal(u['password_hash'])}, {sql_literal(bool(u['is_active']))}, {sql_ts(u['created_at'])}, {sql_ts(u['updated_at'])},
                    {av_expr}, {sql_literal(u.get('avatar_mime'))}, {sql_ts(u.get('avatar_updated_at'))})
            ON CONFLICT (id) DO NOTHING;"""
        )

    # Merge sessions (active/non-expired)
    sess_sel = "SELECT token_hash, user_id, expires_at, created_at, last_seen_at, user_agent FROM sessions WHERE expires_at > NOW()"
    d_sess = fetch_json_rows(SRC_DIPTERA_CONTAINER, SRC_DIPTERA_DB, sess_sel)
    m_sess = fetch_json_rows(SRC_MECO_CONTAINER, SRC_MECO_DB, sess_sel)
    merged_sess: dict[str, dict] = {}
    for s in d_sess + m_sess:
        if s["user_id"] not in merged_users:
            continue
        th = s["token_hash"]
        prev = merged_sess.get(th)
        if prev is None or (s.get("last_seen_at") or "") > (prev.get("last_seen_at") or ""):
            merged_sess[th] = s
    sess_sql = [
        f"""INSERT INTO sessions (token_hash, user_id, expires_at, created_at, last_seen_at, user_agent)
        VALUES ({sql_literal(s['token_hash'])}, {sql_literal(s['user_id'])}, {sql_ts(s['expires_at'])},
                {sql_ts(s['created_at'])}, {sql_ts(s['last_seen_at'])}, {sql_literal(s.get('user_agent'))})
        ON CONFLICT (token_hash) DO NOTHING;"""
        for s in merged_sess.values()
    ]

    # Merge user_streak_stats
    d_str = fetch_json_rows(SRC_DIPTERA_CONTAINER, SRC_DIPTERA_DB, "SELECT * FROM user_streak_stats")
    m_str = fetch_json_rows(SRC_MECO_CONTAINER, SRC_MECO_DB, "SELECT * FROM user_streak_stats")
    merged_str: dict[str, dict] = {}
    for r in d_str + m_str:
        uid = r["user_id"]
        prev = merged_str.get(uid)
        if prev is None or int(r.get("best_streak") or 0) > int(prev.get("best_streak") or 0):
            merged_str[uid] = r
    str_sql = [
        f"""INSERT INTO user_streak_stats (user_id, best_streak, best_streak_start, best_streak_end, updated_at)
        VALUES ({sql_literal(r['user_id'])}, {int(r.get('best_streak') or 0)}, {sql_literal(r.get('best_streak_start'))},
                {sql_literal(r.get('best_streak_end'))}, {sql_ts(r.get('updated_at'))});"""
        for r in merged_str.values()
    ]

    psql_exec(TARGET_CONTAINER, CORE_DB, "\n".join(user_sql + sess_sql + str_sql))
    print(f"  + Merged core: users={len(merged_users)}, active_sessions={len(merged_sess)}, streaks={len(merged_str)}")


def history_score(row: dict, run_dry_map: dict[str, bool]) -> tuple:
    rid = row["id"]
    is_dry = run_dry_map.get(rid, False)
    iris_num = re.sub(r"[^0-9]", "", row.get("iris_case_id") or "")
    has_real_iris = iris_num not in DUMMY_IRIS_IDS
    ap_st = (row.get("approval_status") or "").lower()
    st = (row.get("status") or "").lower()
    data = row.get("data") or {}
    md = (data.get("reportMarkdown") or data.get("markdown") or "").strip()

    score = 0
    if not is_dry:
        score += 500
    if has_real_iris:
        score += 200
    elif iris_num in {"900001", "123456"}:
        score -= 300
    if ap_st in {"approved", "rejected", "denied"}:
        score += 100
    if st in {"done", "completed", "approved"}:
        score += 50
    if md:
        score += 40 + min(len(md) // 1000, 20)
    return (score, row.get("updated_at") or "", row.get("created_at") or "")


def merge_and_split_workspaces() -> None:
    print("[3/5] Loading operational rows from Diptera and Mecoptera...")
    d_hist = fetch_json_rows(SRC_DIPTERA_CONTAINER, SRC_DIPTERA_DB, "SELECT * FROM history_entries")
    m_hist = fetch_json_rows(SRC_MECO_CONTAINER, SRC_MECO_DB, "SELECT * FROM history_entries")
    for r in d_hist:
        r["_src_db"] = "diptera"
    for r in m_hist:
        r["_src_db"] = "mecoptera"

    m_runs = fetch_json_rows(SRC_MECO_CONTAINER, SRC_MECO_DB, "SELECT * FROM pipeline_runs")
    run_dry_map = {r["id"]: bool(r.get("is_dry_run")) for r in m_runs}

    # Pass 1: Exact ID deduplication for history_entries
    by_id: dict[str, dict] = {}
    exact_id_dups = 0
    for r in d_hist + m_hist:
        hid = r["id"]
        if hid not in by_id:
            by_id[hid] = r
        else:
            exact_id_dups += 1
            if history_score(r, run_dry_map) > history_score(by_id[hid], run_dry_map):
                by_id[hid] = r

    # Pass 2: Cross-ID deduplication on (target_ws, lower(tenant), upper(ticket_number))
    ticket_groups: dict[tuple, list[dict]] = defaultdict(list)
    no_ticket_rows: list[dict] = []
    for r in by_id.values():
        target_ws = classify_workspace(r.get("workspace"), r.get("tenant"), r.get("ticket_number"))
        r["_target_ws"] = target_ws
        tkt = norm_ticket(r.get("ticket_number"))
        ten = (r.get("tenant") or "").strip().lower()
        if tkt and ten:
            ticket_groups[(target_ws, ten, tkt)].append(r)
        else:
            no_ticket_rows.append(r)

    kept_history: dict[str, dict] = {}
    dropped_history_ids: dict[str, str] = {}
    for key, grp in ticket_groups.items():
        grp_sorted = sorted(grp, key=lambda x: history_score(x, run_dry_map), reverse=True)
        winner = grp_sorted[0]
        kept_history[winner["id"]] = winner
        for loser in grp_sorted[1:]:
            dropped_history_ids[loser["id"]] = f"duplicate of {winner['id']} ({key[0]}/{key[1]}/{key[2]})"
            print(f"  - Dedup dropped history {loser['id']} (iris={loser.get('iris_case_id')}, ws={loser['_target_ws']}) -> kept {winner['id']} (iris={winner.get('iris_case_id')})")
    for r in no_ticket_rows:
        kept_history[r["id"]] = r

    print(f"  + History: exact-ID overlaps resolved={exact_id_dups}, cross-ID dups dropped={len(dropped_history_ids)}, total kept={len(kept_history)}")

    # Load pipeline_runs -> align workspace & drop only if run ID was explicitly dropped as cross-ID duplicate
    kept_runs: dict[str, dict] = {}
    for r in m_runs:
        if r["id"] in dropped_history_ids:
            print(f"  - Skipping duplicate pipeline_run {r['id']} ({dropped_history_ids[r['id']]})")
            continue
        if r["id"] in kept_history:
            r["_target_ws"] = kept_history[r["id"]]["_target_ws"]
        else:
            r["_target_ws"] = classify_workspace(r.get("workspace"), r.get("tenant"), r.get("ticket_number"))
        kept_runs[r["id"]] = r

    # Approvals merge & dedup
    d_appr = fetch_json_rows(SRC_DIPTERA_CONTAINER, SRC_DIPTERA_DB, "SELECT * FROM approvals")
    m_appr = fetch_json_rows(SRC_MECO_CONTAINER, SRC_MECO_DB, "SELECT * FROM approvals")
    appr_by_id: dict[str, dict] = {}
    for a in d_appr + m_appr:
        jid = (a.get("job_id") or "").strip()
        if jid and jid in dropped_history_ids:
            print(f"  - Skipping redundant approval {a['id']} for dropped run {jid}")
            continue
        aid = a["id"]
        if aid not in appr_by_id:
            appr_by_id[aid] = a
        else:
            prev = appr_by_id[aid]
            prev_key = (1 if prev.get("decided_at") else 0, prev.get("updated_at") or "")
            cur_key = (1 if a.get("decided_at") else 0, a.get("updated_at") or "")
            if cur_key > prev_key:
                appr_by_id[aid] = a

    for a in appr_by_id.values():
        jid = (a.get("job_id") or "").strip()
        if jid in kept_history:
            a["_target_ws"] = kept_history[jid]["_target_ws"]
        elif jid in kept_runs:
            a["_target_ws"] = kept_runs[jid]["_target_ws"]
        else:
            tkt = (a.get("data") or {}).get("ticketNumber")
            a["_target_ws"] = classify_workspace(a.get("workspace"), a.get("tenant"), tkt)

    # Rejections merge & dedup
    d_rej = fetch_json_rows(SRC_DIPTERA_CONTAINER, SRC_DIPTERA_DB, "SELECT * FROM rejections")
    m_rej = fetch_json_rows(SRC_MECO_CONTAINER, SRC_MECO_DB, "SELECT * FROM rejections")
    rej_by_id: dict[str, dict] = {}
    for rj in d_rej + m_rej:
        jid = (rj.get("job_id") or "").strip()
        if jid and jid in dropped_history_ids:
            continue
        rid = rj["id"]
        prev = rej_by_id.get(rid)
        if prev is None or (rj.get("updated_at") or "") > (prev.get("updated_at") or ""):
            rej_by_id[rid] = rj
    for rj in rej_by_id.values():
        aid = (rj.get("approval_id") or "").strip()
        jid = (rj.get("job_id") or "").strip()
        if aid in appr_by_id:
            rj["_target_ws"] = appr_by_id[aid]["_target_ws"]
        elif jid in kept_history:
            rj["_target_ws"] = kept_history[jid]["_target_ws"]
        else:
            rj["_target_ws"] = classify_workspace(rj.get("workspace"), rj.get("tenant"), None)

    # Remaining workspace tables
    d_raw = fetch_json_rows(SRC_DIPTERA_CONTAINER, SRC_DIPTERA_DB, "SELECT * FROM history_raw_logs")
    d_jobs = fetch_json_rows(SRC_DIPTERA_CONTAINER, SRC_DIPTERA_DB, "SELECT * FROM case_queue_jobs")
    m_steps = fetch_json_rows(SRC_MECO_CONTAINER, SRC_MECO_DB, "SELECT * FROM pipeline_step_logs")
    m_deliv = fetch_json_rows(SRC_MECO_CONTAINER, SRC_MECO_DB, "SELECT * FROM delivery_channel_states")
    m_ind = fetch_json_rows(SRC_MECO_CONTAINER, SRC_MECO_DB, "SELECT * FROM case_indicators")
    m_mel = fetch_json_rows(SRC_MECO_CONTAINER, SRC_MECO_DB, "SELECT * FROM manual_email_dispatches")

    # Merge user_activity_days across both DBs per (user_id, activity_date, workspace)
    d_act = fetch_json_rows(SRC_DIPTERA_CONTAINER, SRC_DIPTERA_DB, "SELECT * FROM user_activity_days")
    m_act = fetch_json_rows(SRC_MECO_CONTAINER, SRC_MECO_DB, "SELECT * FROM user_activity_days")
    merged_act: dict[tuple, dict] = {}
    for row in d_act + m_act:
        ws = classify_workspace(row.get("workspace"), None, None)
        k = (row["user_id"], row["activity_date"], ws)
        prev = merged_act.get(k)
        if prev is None:
            r2 = dict(row)
            r2["workspace"] = ws
            merged_act[k] = r2
        else:
            prev["alerts_submitted"] = max(int(prev.get("alerts_submitted") or 0), int(row.get("alerts_submitted") or 0))
            prev["cases_created"] = max(int(prev.get("cases_created") or 0), int(row.get("cases_created") or 0))
            prev["reviews_completed"] = max(int(prev.get("reviews_completed") or 0), int(row.get("reviews_completed") or 0))
            prev["review_duration_ms_total"] = max(int(prev.get("review_duration_ms_total") or 0), int(row.get("review_duration_ms_total") or 0))
            if (row.get("updated_at") or "") > (prev.get("updated_at") or ""):
                prev["updated_at"] = row["updated_at"]

    # Counters from both DBs
    d_cnt = fetch_json_rows(SRC_DIPTERA_CONTAINER, SRC_DIPTERA_DB, "SELECT * FROM workspace_counters")
    m_cnt = fetch_json_rows(SRC_MECO_CONTAINER, SRC_MECO_DB, "SELECT * FROM workspace_counters")

    print("[4/5] Writing partitioned data into diptera_asoc, diptera_soc, diptera_poc...")
    for ws, db_name in WS_DBS.items():
        stmts = [
            """
            TRUNCATE TABLE
              history_raw_logs, delivery_channel_states, pipeline_step_logs, pipeline_runs,
              case_queue_jobs, case_indicators, manual_email_dispatches,
              rejections, approvals, history_entries, user_activity_days, workspace_counters
            RESTART IDENTITY CASCADE;
            """
        ]

        # History entries for ws
        ws_hist = [h for h in kept_history.values() if h["_target_ws"] == ws]
        for h in ws_hist:
            src_eng = "mecoptera" if str(h["id"]).startswith("run_") else "diptera"
            data_obj = dict(h.get("data") or {})
            data_obj["sourceEngine"] = src_eng
            stmts.append(
                f"""INSERT INTO history_entries (
                  id, workspace, mode, tenant, ticket_number, iris_case_id, case_name, severity, status,
                  created_by_user_id, created_by_name, reviewed_by_user_id, reviewed_by_name, reviewed_at,
                  approval_id, approval_status, source_engine, data, created_at, updated_at
                ) VALUES (
                  {sql_literal(h['id'])}, {sql_literal(ws)}, {sql_literal(h.get('mode') or 'reporting')},
                  {sql_literal(h.get('tenant'))}, {sql_literal(h.get('ticket_number'))}, {sql_literal(h.get('iris_case_id'))},
                  {sql_literal(h.get('case_name'))}, {sql_literal(h.get('severity'))}, {sql_literal(h.get('status'))},
                  {sql_literal(h.get('created_by_user_id'))}, {sql_literal(h.get('created_by_name'))},
                  {sql_literal(h.get('reviewed_by_user_id'))}, {sql_literal(h.get('reviewed_by_name'))}, {sql_ts(h.get('reviewed_at'))},
                  {sql_literal(h.get('approval_id'))}, {sql_literal(h.get('approval_status'))}, {sql_literal(src_eng)},
                  {sql_literal(data_obj)}, {sql_ts(h.get('created_at'))}, {sql_ts(h.get('updated_at'))}
                );"""
            )

        # history_raw_logs for ws
        ws_hist_ids = {h["id"] for h in ws_hist}
        for rl in d_raw:
            if rl["history_id"] in ws_hist_ids:
                stmts.append(
                    f"""INSERT INTO history_raw_logs (history_id, workspace, raw_log, size_bytes, created_at, expires_at)
                    VALUES ({sql_literal(rl['history_id'])}, {sql_literal(ws)}, {sql_literal(rl['raw_log'])},
                            {int(rl.get('size_bytes') or 0)}, {sql_ts(rl.get('created_at'))}, {sql_ts(rl.get('expires_at'))});"""
                )

        # approvals for ws
        for a in appr_by_id.values():
            if a["_target_ws"] != ws:
                continue
            jid = str(a.get("job_id") or "")
            rurl = str(a.get("resume_url") or "")
            src_eng = "mecoptera" if (jid.startswith("run_") or (not rurl and str(a["id"]).startswith("apr_20"))) else "diptera"
            data_obj = dict(a.get("data") or {})
            data_obj["sourceEngine"] = src_eng
            stmts.append(
                f"""INSERT INTO approvals (
                  id, workspace, status, job_id, exec_id, iris_case_id, case_name, tenant, severity, resume_url,
                  created_by_user_id, created_by_name, decided_by_user_id, decided_by, decided_at, decision, reason,
                  deadline_at, expired_at, revision_count, source_engine, data, created_at, updated_at
                ) VALUES (
                  {sql_literal(a['id'])}, {sql_literal(ws)}, {sql_literal(a.get('status') or 'pending')},
                  {sql_literal(a.get('job_id'))}, {sql_literal(a.get('exec_id'))}, {sql_literal(a.get('iris_case_id'))},
                  {sql_literal(a.get('case_name'))}, {sql_literal(a.get('tenant'))}, {sql_literal(a.get('severity'))},
                  {sql_literal(a.get('resume_url'))}, {sql_literal(a.get('created_by_user_id'))}, {sql_literal(a.get('created_by_name'))},
                  {sql_literal(a.get('decided_by_user_id'))}, {sql_literal(a.get('decided_by'))}, {sql_ts(a.get('decided_at'))},
                  {sql_literal(a.get('decision'))}, {sql_literal(a.get('reason'))},
                  {sql_ts(a.get('deadline_at'))}, {sql_ts(a.get('expired_at'))}, {int(a.get('revision_count') or 0)},
                  {sql_literal(src_eng)}, {sql_literal(data_obj)}, {sql_ts(a.get('created_at'))}, {sql_ts(a.get('updated_at'))}
                );"""
            )

        # rejections for ws
        for rj in rej_by_id.values():
            if rj["_target_ws"] != ws:
                continue
            jid = str(rj.get("job_id") or "")
            src_eng = "mecoptera" if jid.startswith("run_") else "diptera"
            data_obj = dict(rj.get("data") or {})
            data_obj["sourceEngine"] = src_eng
            stmts.append(
                f"""INSERT INTO rejections (
                  id, workspace, status, approval_id, job_id, exec_id, iris_case_id, case_name, tenant,
                  decided_by_user_id, decided_by, completed_by_user_id, completed_by, source_engine, data, created_at, updated_at
                ) VALUES (
                  {sql_literal(rj['id'])}, {sql_literal(ws)}, {sql_literal(rj.get('status') or 'open')},
                  {sql_literal(rj.get('approval_id'))}, {sql_literal(rj.get('job_id'))}, {sql_literal(rj.get('exec_id'))},
                  {sql_literal(rj.get('iris_case_id'))}, {sql_literal(rj.get('case_name'))}, {sql_literal(rj.get('tenant'))},
                  {sql_literal(rj.get('decided_by_user_id'))}, {sql_literal(rj.get('decided_by'))},
                  {sql_literal(rj.get('completed_by_user_id'))}, {sql_literal(rj.get('completed_by'))},
                  {sql_literal(src_eng)}, {sql_literal(data_obj)}, {sql_ts(rj.get('created_at'))}, {sql_ts(rj.get('updated_at'))}
                );"""
            )

        # case_queue_jobs for ws
        for j in d_jobs:
            j_ws = classify_workspace(j.get("workspace"), j.get("tenant"), j.get("ticket_number"))
            if j_ws != ws:
                continue
            stmts.append(
                f"""INSERT INTO case_queue_jobs (
                  id, workspace, mode, gpu_profile, template_profile, status, submit_mode, enters_approval,
                  dismissed_from_queue, tenant, ticket_number, iris_case_id, history_id, exec_id, waiting_url,
                  payload, result, error_info, created_by_user_id, created_by_name, created_at, started_at, finished_at, updated_at
                ) VALUES (
                  {sql_literal(j['id'])}, {sql_literal(ws)}, {sql_literal(j.get('mode') or 'reporting')},
                  {sql_literal(j.get('gpu_profile') or 'a30')}, {sql_literal(j.get('template_profile') or 'asoc')},
                  {sql_literal(j.get('status') or 'queued')}, {sql_literal(j.get('submit_mode') or 'sequential')},
                  {sql_literal(bool(j.get('enters_approval', True)))}, {sql_literal(bool(j.get('dismissed_from_queue', False)))},
                  {sql_literal(j.get('tenant'))}, {sql_literal(j.get('ticket_number'))}, {sql_literal(j.get('iris_case_id'))},
                  {sql_literal(j.get('history_id'))}, {sql_literal(j.get('exec_id'))}, {sql_literal(j.get('waiting_url'))},
                  {sql_literal(j.get('payload') or {})}, {sql_literal(j.get('result')) if j.get('result') is not None else 'NULL'},
                  {sql_literal(j.get('error_info')) if j.get('error_info') is not None else 'NULL'},
                  {sql_literal(j.get('created_by_user_id'))}, {sql_literal(j.get('created_by_name'))},
                  {sql_ts(j.get('created_at'))}, {sql_ts(j.get('started_at'))}, {sql_ts(j.get('finished_at'))}, {sql_ts(j.get('updated_at'))}
                );"""
            )

        # pipeline_runs, pipeline_step_logs, delivery_channel_states for ws
        ws_runs = {r["id"]: r for r in kept_runs.values() if r["_target_ws"] == ws}
        for r in ws_runs.values():
            stmts.append(
                f"""INSERT INTO pipeline_runs (
                  id, workspace, mode, tenant, ticket_number, iris_case_id, alert_fingerprint, gpu_host_id,
                  stage_models_snapshot, repeat_options_json, status, current_step, is_dry_run, locked_by,
                  lease_expires_at, error_summary, created_by_user_id, created_by_name, raw_alert, report_markdown,
                  classification, severity, case_name, parsed_context_json, queue_dismissed_at,
                  created_at, started_at, finished_at, updated_at
                ) VALUES (
                  {sql_literal(r['id'])}, {sql_literal(ws)}, {sql_literal(r.get('mode') or 'reporting')},
                  {sql_literal(r.get('tenant'))}, {sql_literal(r.get('ticket_number'))}, {sql_literal(r.get('iris_case_id'))},
                  {sql_literal(r.get('alert_fingerprint'))}, {sql_literal(r.get('gpu_host_id'))},
                  {sql_literal(r.get('stage_models_snapshot') or {})},
                  {sql_literal(r.get('repeat_options_json')) if r.get('repeat_options_json') is not None else 'NULL'},
                  {sql_literal(r.get('status') or 'queued')}, {sql_literal(r.get('current_step'))},
                  {sql_literal(bool(r.get('is_dry_run', False)))}, {sql_literal(r.get('locked_by'))},
                  {sql_ts(r.get('lease_expires_at'))}, {sql_literal(r.get('error_summary'))},
                  {sql_literal(r.get('created_by_user_id'))}, {sql_literal(r.get('created_by_name'))},
                  {sql_literal(r.get('raw_alert'))}, {sql_literal(r.get('report_markdown'))},
                  {sql_literal(r.get('classification'))}, {sql_literal(r.get('severity'))}, {sql_literal(r.get('case_name'))},
                  {sql_literal(r.get('parsed_context_json')) if r.get('parsed_context_json') is not None else 'NULL'},
                  {sql_ts(r.get('queue_dismissed_at'))},
                  {sql_ts(r.get('created_at'))}, {sql_ts(r.get('started_at'))}, {sql_ts(r.get('finished_at'))}, {sql_ts(r.get('updated_at'))}
                );"""
            )

        for sl in m_steps:
            if sl["run_id"] not in ws_runs:
                continue
            tps = sl.get("tokens_per_sec")
            stmts.append(
                f"""INSERT INTO pipeline_step_logs (
                  run_id, step_key, attempt, status, duration_ms, gpu_used, model_used, tokens_per_sec,
                  http_status, input_redacted_json, prompt_sent, raw_output, error_message, payload_pruned_at, created_at
                ) VALUES (
                  {sql_literal(sl['run_id'])}, {sql_literal(sl['step_key'])}, {int(sl.get('attempt') or 1)},
                  {sql_literal(sl['status'])}, {int(sl.get('duration_ms') or 0)},
                  {sql_literal(sl.get('gpu_used'))}, {sql_literal(sl.get('model_used'))},
                  {str(tps) if tps is not None else 'NULL'},
                  {int(sl['http_status']) if sl.get('http_status') is not None else 'NULL'},
                  {sql_literal(sl.get('input_redacted_json')) if sl.get('input_redacted_json') is not None else 'NULL'},
                  {sql_literal(sl.get('prompt_sent'))}, {sql_literal(sl.get('raw_output'))},
                  {sql_literal(sl.get('error_message'))}, {sql_ts(sl.get('payload_pruned_at'))}, {sql_ts(sl.get('created_at'))}
                );"""
            )

        for dc in m_deliv:
            if dc["run_id"] not in ws_runs:
                continue
            stmts.append(
                f"""INSERT INTO delivery_channel_states (
                  run_id, channel, status, idempotency_key, attempt_count, external_ref, last_error, updated_at
                ) VALUES (
                  {sql_literal(dc['run_id'])}, {sql_literal(dc['channel'])}, {sql_literal(dc.get('status') or 'pending')},
                  {sql_literal(dc['idempotency_key'])}, {int(dc.get('attempt_count') or 0)},
                  {sql_literal(dc.get('external_ref'))}, {sql_literal(dc.get('last_error'))}, {sql_ts(dc.get('updated_at'))}
                );"""
            )

        # case_indicators for ws
        for ci in m_ind:
            hid = (ci.get("history_entry_id") or ci.get("run_id") or "").strip()
            if hid and hid in dropped_history_ids:
                continue
            if hid in kept_history:
                ci_ws = kept_history[hid]["_target_ws"]
            elif hid in kept_runs:
                ci_ws = kept_runs[hid]["_target_ws"]
            else:
                ci_ws = classify_workspace(ci.get("workspace"), ci.get("tenant"), None)
            if ci_ws != ws:
                continue
            stmts.append(
                f"""INSERT INTO case_indicators (
                  ip_address, subnet_24, indicator_type, history_entry_id, run_id, iris_case_id,
                  workspace, tenant, classification, severity, rule_description, seen_at
                ) VALUES (
                  {sql_literal(ci['ip_address'])}::inet,
                  {sql_literal(ci['subnet_24']) + '::cidr' if ci.get('subnet_24') else 'NULL'},
                  {sql_literal(ci.get('indicator_type') or 'source_ip')},
                  {sql_literal(ci.get('history_entry_id'))}, {sql_literal(ci.get('run_id'))},
                  {sql_literal(ci.get('iris_case_id'))}, {sql_literal(ws)},
                  {sql_literal(ci.get('tenant'))}, {sql_literal(ci.get('classification'))},
                  {sql_literal(ci.get('severity'))}, {sql_literal(ci.get('rule_description'))},
                  {sql_ts(ci.get('seen_at'))}
                );"""
            )

        # manual_email_dispatches for ws
        for mel in m_mel:
            sid = (mel.get("run_id") or mel.get("source_id") or "").strip()
            if sid in kept_history:
                mel_ws = kept_history[sid]["_target_ws"]
            elif sid in appr_by_id:
                mel_ws = appr_by_id[sid]["_target_ws"]
            else:
                mel_ws = classify_workspace(mel.get("workspace"), mel.get("case_tenant") or mel.get("target_tenant"), mel.get("ticket_number"))
            if mel_ws != ws:
                continue
            stmts.append(
                f"""INSERT INTO manual_email_dispatches (
                  id, workspace, source_type, source_id, run_id, iris_case_id, ticket_number, case_name,
                  case_tenant, target_tenant, recipient_mode, to_emails_json, cc_emails_json, subject,
                  intro_note, notify_telegram, status, external_ref, error_message, sent_by_user_id, sent_by_name,
                  created_at, updated_at
                ) VALUES (
                  {sql_literal(mel['id'])}, {sql_literal(ws)}, {sql_literal(mel['source_type'])},
                  {sql_literal(mel['source_id'])}, {sql_literal(mel.get('run_id'))}, {sql_literal(mel.get('iris_case_id'))},
                  {sql_literal(mel.get('ticket_number'))}, {sql_literal(mel.get('case_name'))},
                  {sql_literal(mel.get('case_tenant'))}, {sql_literal(mel.get('target_tenant'))},
                  {sql_literal(mel['recipient_mode'])}, {sql_literal(mel.get('to_emails_json') or [])},
                  {sql_literal(mel.get('cc_emails_json') or [])}, {sql_literal(mel['subject'])},
                  {sql_literal(mel.get('intro_note'))}, {sql_literal(bool(mel.get('notify_telegram', False)))},
                  {sql_literal(mel.get('status') or 'pending')}, {sql_literal(mel.get('external_ref'))},
                  {sql_literal(mel.get('error_message'))}, {sql_literal(mel.get('sent_by_user_id'))},
                  {sql_literal(mel.get('sent_by_name'))}, {sql_ts(mel.get('created_at'))}, {sql_ts(mel.get('updated_at'))}
                );"""
            )

        # user_activity_days for ws
        for (_, _, act_ws), row in merged_act.items():
            if act_ws != ws:
                continue
            stmts.append(
                f"""INSERT INTO user_activity_days (
                  user_id, activity_date, workspace, alerts_submitted, cases_created, reviews_completed, review_duration_ms_total, updated_at
                ) VALUES (
                  {sql_literal(row['user_id'])}, {sql_literal(row['activity_date'])}, {sql_literal(ws)},
                  {int(row.get('alerts_submitted') or 0)}, {int(row.get('cases_created') or 0)},
                  {int(row.get('reviews_completed') or 0)}, {int(row.get('review_duration_ms_total') or 0)},
                  {sql_ts(row.get('updated_at'))}
                );"""
            )

        # workspace_counters for ws
        tickets_by_tenant: dict[str, str] = {}
        tenants_list: list[str] = []
        tenants_seen: set[str] = set()
        max_case_id = ""
        max_case_num = -1

        def absorb_counter_row(crow: dict) -> None:
            nonlocal max_case_id, max_case_num
            cid = crow.get("last_iris_case_id") or ""
            cn = parse_case_num(cid)
            if cn > max_case_num and cn not in {900001, 123456}:
                max_case_num = cn
                max_case_id = str(cn)
            for ten, tkt in (crow.get("tickets_by_tenant") or {}).items():
                if classify_workspace(ws, ten, tkt) != ws:
                    continue
                if ten.lower() in POC_TENANTS and ws != "poc":
                    continue
                cur = tickets_by_tenant.get(ten)
                if cur is None or parse_ticket_seq(tkt) > parse_ticket_seq(cur):
                    tickets_by_tenant[ten] = tkt
            for ten in (crow.get("tenants") or []):
                if not isinstance(ten, str) or not ten.strip():
                    continue
                if ten.lower() in POC_TENANTS and ws != "poc":
                    continue
                if ten.lower() not in tenants_seen:
                    tenants_seen.add(ten.lower())
                    tenants_list.append(ten.strip())

        for crow in d_cnt + m_cnt:
            if (crow.get("workspace") or "").strip().lower() == ws:
                absorb_counter_row(crow)
        # Also infer max case ID & tickets from ws_hist (especially reclassified POC rows!)
        for h in ws_hist:
            cid = h.get("iris_case_id") or ""
            cn = parse_case_num(cid)
            if cn > max_case_num and cn not in {900001, 123456}:
                max_case_num = cn
                max_case_id = str(cn)
            ten = (h.get("tenant") or "").strip()
            tkt = (h.get("ticket_number") or "").strip()
            if ten and tkt and ten.lower() != "unknown":
                canon_ten = "prasetiyamulya" if ten.lower() == "poc_prasetyamulya" else ten
                cur = tickets_by_tenant.get(canon_ten)
                if cur is None or parse_ticket_seq(tkt) > parse_ticket_seq(cur):
                    tickets_by_tenant[canon_ten] = tkt
                if canon_ten.lower() not in tenants_seen and canon_ten.lower() not in {"tenanta", "tenantc"}:
                    tenants_seen.add(canon_ten.lower())
                    tenants_list.append(canon_ten)

        stmts.append(
            f"""INSERT INTO workspace_counters (workspace, last_iris_case_id, tickets_by_tenant, tenants, updated_at, updated_by)
            VALUES (
              {sql_literal(ws)}, {sql_literal(max_case_id or None)},
              {sql_literal(tickets_by_tenant)}, {sql_literal(tenants_list)}, NOW(), 'merge_and_split_dbs'
            );"""
        )

        # Ensure schema_migrations marks 010 & 011
        stmts.append("INSERT INTO schema_migrations (filename) VALUES ('010_trgm_search_indexes.sql'), ('011_source_engine_and_sync_notify.sql') ON CONFLICT DO NOTHING;")

        with tempfile.NamedTemporaryFile("w", suffix=f"_{ws}.sql", delete=False, encoding="utf-8") as tf:
            tf.write("\n".join(stmts))
            tf_path = tf.name
        try:
            with open(tf_path, "rb") as f:
                run_cmd(
                    ["docker", "exec", "-i", TARGET_CONTAINER, "psql", "-v", "ON_ERROR_STOP=1", "-U", PG_USER, "-d", db_name],
                    input_bytes=f.read(),
                )
        finally:
            os.unlink(tf_path)


def verify() -> None:
    print("[5/5] Verification summary across all 4 databases:")
    for label, db_name in [("core", CORE_DB), *WS_DBS.items()]:
        if label == "core":
            u_cnt = psql_scalar(TARGET_CONTAINER, db_name, "SELECT count(*) FROM users")
            s_cnt = psql_scalar(TARGET_CONTAINER, db_name, "SELECT count(*) FROM sessions")
            st_cnt = psql_scalar(TARGET_CONTAINER, db_name, "SELECT count(*) FROM user_streak_stats")
            print(f"  [diptera_core ({db_name})] users={u_cnt}, sessions={s_cnt}, streaks={st_cnt}")
        else:
            h_cnt = psql_scalar(TARGET_CONTAINER, db_name, "SELECT count(*) FROM history_entries")
            a_cnt = psql_scalar(TARGET_CONTAINER, db_name, "SELECT count(*) FROM approvals")
            r_cnt = psql_scalar(TARGET_CONTAINER, db_name, "SELECT count(*) FROM rejections")
            q_cnt = psql_scalar(TARGET_CONTAINER, db_name, "SELECT count(*) FROM case_queue_jobs")
            pr_cnt = psql_scalar(TARGET_CONTAINER, db_name, "SELECT count(*) FROM pipeline_runs")
            poc_leak = psql_scalar(TARGET_CONTAINER, db_name, "SELECT count(*) FROM history_entries WHERE LOWER(COALESCE(tenant,'')) IN ('prasetiyamulya','poc_prasetyamulya','harkatnegeri') OR UPPER(COALESCE(ticket_number,'')) LIKE 'POC-%'")
            dup_tkt = psql_scalar(TARGET_CONTAINER, db_name, "SELECT count(*) FROM (SELECT LOWER(tenant), UPPER(ticket_number) FROM history_entries WHERE COALESCE(ticket_number,'') <> '' AND COALESCE(tenant,'') <> '' GROUP BY 1,2 HAVING count(*) > 1) s")
            eng = psql_scalar(TARGET_CONTAINER, db_name, "SELECT string_agg(COALESCE(source_engine,'null')||':'||cnt::text, ', ') FROM (SELECT source_engine, count(*) AS cnt FROM history_entries GROUP BY 1 ORDER BY 1) t")
            print(f"  [{label:4s} ({db_name})] history={h_cnt} ({eng}) | approvals={a_cnt} | rejections={r_cnt} | diptera_queue={q_cnt} | meco_runs={pr_cnt} | poc_rows={poc_leak} | dup_tickets={dup_tkt}")


if __name__ == "__main__":
    ensure_databases_and_schemas()
    merge_core()
    merge_and_split_workspaces()
    verify()
    print("ALL DONE.")
