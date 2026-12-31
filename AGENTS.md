# AGENTS.md — Mecoptera Project Context & Living Handover

> **Last updated:** 2026-12-31 | **Branch:** `main` (`v3.1.0`) | **Baseline commit:** `622c2c9` (+ Plecoptera CTI forwarding, anonymized 7-day cross-workspace actor history, & report em-dash sanitization)

This file is the **single source of truth** for any AI coding agent starting, continuing, or handing over a session in **Mecoptera**. Read it before inspecting large chunks of code, modifying schemas, editing routes, or running tests.

---

## MANDATORY: Living Document Update Protocol (Read First)

**Every agent MUST keep this document up to date before finishing any task** that adds, modifies, renames, or deletes:

- Packages, files, or directory layout (`cmd/`, `internal/`, `web/src/`, `scripts/`, `docker-compose*.yml`)
- Database tables, columns, indexes, or migrations (`migrations/*.sql` and `internal/db/migrate.go`)
- Backend HTTP endpoints (`internal/api/router.go`) or SSE event names
- Frontend routes, views, themes, i18n, or UX invariants (`web/src/`)
- Environment variables (`.env.example`, `internal/config/config.go`) or runtime `pipeline_configs`
- Architectural invariants, security controls, or known pitfalls

**Deletion / Anti-Stale Rule:** When removing or renaming a feature, route, endpoint, table, migration, or file, **delete or replace** its outdated references in this file. Never leave dead entries behind.

**Handover Update Checklist (before final reply):**
1. Update the affected sections below (Repository Layout, Migrations, API/Routes, Subsystems, Pitfalls).
2. Prepend a concise entry to **Recent Changes (Handover Log)** at the bottom (keep the newest ~10–15 entries; prune superseded ones).
3. Refresh `Last updated`, `Branch`, and `Baseline commit` at the top.

---

## Privacy & Security Rules (STRICT)

1. **Database Data Restriction:** NEVER inspect, dump, print, or `SELECT` individual row records from any PostgreSQL/SQLite database (`SELECT *`, user/incident/IP rows) without **explicit written user authorization**. Only schema inspection (`\d`, `\dt`), `SELECT COUNT(*)`, and structural migrations/indexing are permitted.
2. **Secrets & Environment:** Never read, print, or commit `.env`, plaintext API keys, or backup dumps (`*.dump`, `*.sql` outside `migrations/`). Third-party secrets belong in PostgreSQL `encrypted_secrets` (`AES-256-GCM` keyed by `MECOPTERA_MASTER_KEY`).
3. **Sanitization:** Never write real internal IPs, absolute host paths, or real client/tenant names into documentation, code comments, or tests.
4. See [SECURITY.md](SECURITY.md) and [THREAT-MODEL.md](THREAT-MODEL.md) for full security hardening details.

---

## What is Mecoptera & Ecosystem Naming

**Mecoptera** is a standalone SOC / ASOC orchestration and AI incident reporting platform with zero external n8n workflow dependency. Analysts submit alerts, run a multi-stage AI reporting pipeline, review/approve incidents in an Approval Center, deliver PDF/DOCX/Email/Drive/Sheets/Telegram outputs idempotently, search actors by IP/CIDR, and query Wazuh hits.

**Naming conventions (do not confuse):**
- **Mecoptera**: Official product and UI brand (`<title>Mecoptera</title>`, logo `/mecoptera-logo.png`, default mascot **Femme**).
- **Diptera**: Legacy Go module path (`github.com/HETSHI-PLAY/diptera`) and entrypoint (`cmd/diptera/main.go`), plus peer legacy integration (`DIPTERA_PEER_URL`, `PEER_INTERNAL_SECRET`, `source_engine`, cross-app PostgreSQL `LISTEN/NOTIFY soc_sync`). **Do not rename the Go module path** unless explicitly requested.
- **Companion Services:** Ollama (LLM discovery via `/api/tags`), Gotenberg 8 (Chromium PDF rendering), DFIR-IRIS (v2/v3 case lifecycle), Wazuh Indexer (alert hits), IP Intel sidecar, and Neuroptera UI. All configured via `.env` or runtime `pipeline_configs`.

---

## Tech Stack (Verified Versions)

| Layer | Technology | Notes |
| --- | --- | --- |
| Backend | **Go `1.26.0`**, `github.com/go-chi/chi/v5`, `github.com/jackc/pgx/v5`, `golang.org/x/crypto` | Entry: `cmd/diptera/main.go`; flags: `-hash-password`, `-backfill-actors` |
| Frontend | **React `19.1`**, **TypeScript `5.8`**, **Vite `6.3`**, **Tailwind CSS `v4.1`** | `@tanstack/react-query`, `three` (3D login), `gsap`, `lucide-react`, `react-day-picker` |
| Typography | Local `@fontsource` (`ibm-plex-sans`, `jetbrains-mono`, `sora`) | Bundled offline inside `web/` |
| Database | **PostgreSQL `16`** | Single-DB or split Multi-DB (`core` + `asoc` + `soc` + `poc`) |
| PDF Engine | **Gotenberg `8`** (Chromium with `--chromium-disable-javascript=true`) | HTML-to-PDF rendering in `internal/delivery/gotenberg.go` |
| Auth / Crypto | `scrypt` password hashes, SHA-256 session tokens, `AES-256-GCM` secret vault | Key from `MECOPTERA_MASTER_KEY` (fallback: `DIPTERA_MASTER_KEY`) |

---

## Multi-DB Architecture & Real-Time Sync

`internal/db/router.go` routes queries seamlessly in two modes:
- **Single-DB mode** (default `docker-compose.yml`): uses `PGDATABASE` (default `mecoptera`).
- **Split Multi-DB mode** (`docker-compose.parallel.yml`): enabled when any of `PGDATABASE_ASOC`, `PGDATABASE_SOC`, or `PGDATABASE_POC` is set alongside `PGDATABASE_CORE`.

**Core DB tables** (global shared state):
- `users` (includes `ui_preferences_json`, avatar columns), `sessions` (includes `keep_session`, `idle_timeout_sec`), `user_streak_stats`
- `gpu_hosts`, `ai_presets`, `workspace_profiles`, `pipeline_configs`, `prompt_templates`, `prompt_template_versions`
- `encrypted_secrets`, `audit_logs`, `recommendation_library`
- `soc_feed_sync_cursors`, `soc_feed_clusters`, `soc_feed_triage`, `soc_feed_promotions` (`016_soc_feed_sync.sql`)

**Workspace DB tables** (isolated per `asoc` / `soc` / `poc`):
- `workspace_counters`, `history_entries`, `history_raw_logs`, `approvals`, `rejections`
- `case_queue_jobs`, `pipeline_runs`, `pipeline_step_logs`, `delivery_channel_states`
- `case_indicators` (`INET`/`CIDR` + GiST index), `manual_email_dispatches`, `user_activity_days`

**Real-time Sync (`internal/db/sync_listener.go` + `internal/sse/hub.go`):**
- Runs `LISTEN soc_sync` on every distinct workspace pool with 250ms debounce and automatic reconnect backoff.
- Maps table changes to SSE events on `/api/v3/events`: `history.updated`, `approval.updated`, `rejection.updated`, `counters.updated`, `queue.updated`, `stats.updated` (plus `soc_feed.updated` from `internal/socfeed/syncer.go`).

---

## Repository Layout

```text
cmd/diptera/main.go             # Server bootstrap, DI wiring, flags (-hash-password, -backfill-actors)
internal/
  actor/                        # Actor IP/CIDR indexing, search, and history backfill
  ai/                           # Ollama client, GPU scheduler, 3-stage AI runner
  api/                          # chi router, middleware, and feature HTTP handlers
  approval/                     # Approval lifecycle, inline edit, AI revision, 18:00 WIB deadline scheduler
  audit/                        # Audit log recorder
  auth/                         # scrypt hashing, session expiry policy, rate limiter, user store
  config/                       # Env config loader + DB-synced RuntimeState (sandbox toggle)
  console/                      # In-memory RingBuffer (100 entries) streaming to SSE
  crypto/                       # AES-256-GCM cipher helper
  db/                           # Multi-DB Router, migrations, seeds, timing, queue/history/counters/recommendations/stats, sync_listener
  delivery/                     # Delivery Orchestrator, Gotenberg PDF, DOCX, Google OAuth/Drive/Sheets, SMTP, Telegram
  enrich/                       # IP Intel sidecar, AbuseIPDB, VirusTotal enricher
  health/                       # Dependency health matrix checker
  iris/                         # DFIR-IRIS v2/v3 auto-detecting client (per-workspace URL/TLS/key)
  netutil/                      # Network/dialer helpers
  numbering/                    # Ticket/case numbering helpers
  pipeline/                     # Alert parser, classifier, 18 brute-force profiles, dossier/composer/markdown, worker, golden parity tests
  retention/                    # Background pruner for expired raw logs & step payloads
  secrets/                      # PostgreSQL AES-256-GCM secret vault
  socfeed/                      # Pull-based upstream Export API v2.1 (DEDUP-01 & DEDUP-02) client, keyset syncer, taxonomy mapper, local cache store
  sse/                          # Server-Sent Events hub
  studio/                       # Pipeline Studio service (GPUs, presets, prompts, configs)
  wazuh/                        # Wazuh Indexer client for Wazuh Hit view
migrations/                     # 001..017 SQL migrations + embed.go
web/
  public/                       # Favicons, mecoptera-logo.png, theme-init.js, mascot/
  src/
    App.tsx                     # Root shell, SSE wiring, theme/reduced-effects sync, lazy views
    views/                      # 12 route views (Deduplication, Queue, History, Approval, EmailSender, RecommendationLibrary, Stats, WazuhHit, ActorSearch, Studio, Troubleshooting, Settings)
    components/                 # auth/ (incl. 3D scene/), drawers/, layout/, mascot/, settings/, studio/, ui/
    lib/                        # api, clipboard, consoleStore, draftsDb, i18n, markdown, numbering, recommendations, router, sse, timing, useDebouncedValue, useSessionGuard, workspaceTheme
    styles/tokens.css           # Design token CSS variables
scripts/
  build_docs.py                 # Builds docs/TECHNICAL.docx from docs/TECHNICAL.md + diagrams
  merge_and_split_dbs.py        # Multi-DB migration/split helper
  verify_v3_golden_parity.py    # Pipeline parity verification script
  setup/lib.sh                  # Shared helpers for ./setup.sh wizard
docs/
  TECHNICAL.md / TECHNICAL.docx # Canonical 12-section operator doc (validated by test/documentation.test.js)
  DOKUMENTASI.md                # Operator summary & API reference
  V3_CUTOVER_RUNBOOK.md         # Cutover runbook
  diagrams/                     # Mermaid .mmd sources + rendered PNGs
  design/                       # Design artifacts
test/documentation.test.js      # Automated guardrails for docs/TECHNICAL.md & build_docs.py
setup.sh                        # Interactive Linux setup wizard (Docker / native systemd)
Dockerfile.v3                   # Multi-stage Go + Vite production image
docker-compose.yml              # Standard all-in-one stack (:8788, single DB)
docker-compose.parallel.yml     # Shared multi-DB stack (:8788, core+asoc+soc+poc, peer Diptera net)
docker-compose.v3.yml           # Cutover compose template (:8787)
.env.example                    # Environment variable reference
SECURITY.md / THREAT-MODEL.md   # Hardening checklist & threat model
```

---

## Core Subsystems & Behavioral Invariants

- **Pipeline Worker (`internal/pipeline/`):**
  - Atomic PostgreSQL queue claim (`FOR UPDATE SKIP LOCKED`) with 5-minute lease and **lease-token guard** to prevent zombie workers from overwriting reassigned runs.
  - Queue Failsafe Halt-on-Failure (`pause` / `resume` / `failsafe` config) prevents burning the queue on systemic outages.
  - 8 configurable stage keys in `pipeline_configs`: `intake`, `enrich`, `ai1`, `ai2`, `ai3`, `guardrail`, `iris`, `approval`.
  - 3-stage schema-driven AI (`ReportJSONSchema`, `BuildStage1BatchDigestWithHistory`, `BuildCompactEvidenceDossierWithHistory`, `repairTruncatedJSON`) with explicit `deterministic_fallback` warnings. Forwards Plecoptera CTI metadata (`verdict`, `confidence_pct`, `is_tor`, `is_scanner`, `is_allowlisted`, `vt_detections`, `abuse_reports`, `tags`) and anonymized 7-day cross-workspace actor history (`internal/actor/history7d.go`, `case_indicators` across `asoc`/`soc`/`poc`) strictly omitting absent history, case/hit counts, and any tenant/agent/host/target IP; `>5` IPs with history are summarized collectively with top 3–5 representative IPs. Zero hardcoded LLM models — all models come from Ollama `/api/tags` and `ai_presets`.
  - Interactive step retry (`POST /api/runs/{id}/retry-step`) reuses prior successful step outputs.
  - Includes 18 brute-force service profiles (`internal/pipeline/profiles.go`) and chronology generation that adapts to non-HTTP logs.
- **DFIR-IRIS Client (`internal/iris/`):**
  - Auto-detects v2 (`/manage/...`) and v3 (`/api/v2/cases/...`) APIs per workspace (`asoc`/`soc`/`poc`) with runtime URL, TLS verification, and Encrypted Vault API key resolution.
  - Supports Repeating mode linking updates to `update_iris_existing`.
- **Case Execution Timing (`internal/db/timing.go`, `web/src/lib/timing.ts`, `migrations/015_case_execution_timing.sql`):**
  - Records `pipeline_runs.approval_ready_at` (set on entering `waiting_approval`) and `pipeline_runs.completed_at` (set only when final delivery/completion succeeds).
  - Exposes `toApprovalMs` (`submit → approval_ready_at`), `totalDurationMs` (`submit → completed_at`), plus `reviewWaitMs` and `deliveryMs` on `GET /api/runs/{id}`. Displayed compactly across Queue, Approval, History (no extra column), and Run Inspector.
- **Approval Center (`internal/approval/`, `web/src/views/ApprovalView.tsx`, `RejectionBanner.tsx`):**
  - 18:00 WIB deadline scheduler (`DeadlineScheduler`).
  - Default UI approval filter focuses on `others`; supports inline editing (with automatic Google Doc sync on edits), AI revision, reopen, and 3FA Cancel Case (`confirmPhrase`).
  - **Rejected Tab Full Parity + Mandatory Pending Gate:** `rejected`/`denied` cases have full editing parity (Quick TP/FP sync, Edit Inline, Library Saran, Revisi AI, Own-case warning, Tolak note update) while keeping the rejection reason banner visible. **Direct approval/delivery from `rejected` is strictly forbidden** (backend returns HTTP `409`; UI shows primary **Ajukan ke Pending** button). Moving back to `pending` (via **Ajukan ke Pending** or **Revisi AI**) automatically closes open `rejections`.
  - **Dismissible Rejection Banner:** `RejectionBanner` includes an `X` hide button persisting per-user tokens (`${id}:${updatedAt}`) in `sessionStorage` **without** resolving DB records; when hidden with open rejections, `Topbar` shows a compact `N Ditolak` pill.
- **Delivery Orchestrator (`internal/delivery/`):**
  - 6 ordered channels: `pdf_gotenberg`, `email_smtp`, `gdoc_drive`, `raw_alert_drive`, `sheets_mttd`, `telegram_notif`.
  - Deterministic SHA-256 `IdempotencyKey` + `ErrAlreadySent` prevents duplicate sends.
  - Force single-channel retry overrides `repeat_options` and reports explicit skip reasons.
  - Google Sheets writes to the first empty row; default MTTD format is 7 columns with `DD/MM/YYYY`.
  - `telegram_notif` runs last using canonical Telegram HTML with Mecoptera/Diptera attribution.
- **Auth & Session Policy (`internal/auth/`, `web/src/lib/useSessionGuard.ts`):**
  - `scrypt` password hashes; CSPRNG 20-char one-time bootstrap password printed once if both `ADMIN_PASSWORD_HASH` and `ADMIN_PASSWORD` are empty.
  - Sliding-window login rate limit (10 failures / 5 min) keyed by username + client IP (respects `TRUST_PROXY`).
  - Server-enforced expiry: `KeepSessionMaxTTL = 8h`, `IdleSessionTimeout = 30m` when `keepSession=false`, error code `session_expired`.
  - Per-user UI preferences persisted in `users.ui_preferences_json` and user-scoped `localStorage`.
- **Frontend SPA (`web/src/`):**
  - **12 canonical routes** (English aliases accepted): `/deduplication` (`/dedup`), `/antrian` (`/queue`), `/riwayat` (`/history`), `/approval` (`/approvals`), `/kirim-email` (`/email`), `/library-saran` (`/recommendations`), `/statistik` (`/stats`), `/wazuh-hit` (`/wazuh`), `/cari-actor` (`/actors`), `/pipeline-studio` (`/studio`), `/konsol-health` (`/console`, `/troubleshooting`), `/pengaturan` (`/settings`).
  - **3 workspaces:** `asoc`, `soc`, `poc` — each with per-user customizable accent color and background canvas effect (`snow`, `fireworks`, `fireflies`, `comet`, `none`), plus Lite UI (`reducedEffects`) mode.
  - **Bilingual i18n** (`id` / `en`) via `web/src/lib/i18n.tsx`.
  - **Login & Branding:** 3D Three.js login scene (`Mecoptera3DStage` + `MecopteraFallbackSvg`), Femme default mascot, fixed `<title>Mecoptera</title>`, Mecoptera logo & favicons.

---

## Database Migrations Inventory (`migrations/`)

| File | Scope |
| --- | --- |
| `001_v2_compat.sql` | Base v2-compatible tables (counters, history, approvals, rejections, queue) |
| `002_v3_standalone.sql` | Standalone v3 core & workspace tables (`users`, `sessions`, `gpu_hosts`, `ai_presets`, `pipeline_runs`, `delivery_channel_states`, `case_indicators`, `audit_logs`, etc.) |
| `003_pipeline_payload.sql` | Pipeline run payload columns |
| `004_approval_deadline.sql` | Approval deadline & expiry columns/indexes |
| `005_soc_iris_workspace.sql` | SOC IRIS workspace profile support |
| `006_queue_dismissed.sql` | Queue dismissal tracking |
| `007_manual_email_dispatches.sql` | Manual email dispatch history table |
| `008_poc_workspace.sql` | POC workspace profile support |
| `009_perf_indexes.sql` | Performance indexes |
| `010_trgm_search_indexes.sql` | `pg_trgm` search indexes (also executed in Multi-DB workspace migrations) |
| `011_source_engine_and_sync_notify.sql` | `source_engine` attribution + `soc_sync` `NOTIFY` triggers (also executed in Multi-DB workspace migrations) |
| `012_recommendation_library.sql` | Global `recommendation_library` table |
| `013_user_ui_preferences.sql` | Per-user `users.ui_preferences_json` |
| `014_session_expiry_policy.sql` | `sessions.keep_session` and `sessions.idle_timeout_sec` |
| `015_case_execution_timing.sql` | `pipeline_runs.approval_ready_at` and `completed_at` + historical backfill (also executed in Multi-DB workspace migrations) |
| `016_soc_feed_sync.sql` | Core tables for pull-based SOC Feed (`soc_feed_sync_cursors`, `soc_feed_clusters`, `soc_feed_triage`, `soc_feed_promotions`) |
| `017_soc_feed_rule_level.sql` | Adds `rule_level INT NOT NULL DEFAULT 0` to `soc_feed_clusters` for Export API v2.1 (`DEDUP-01`) |

---

## HTTP API Surface Summary (`internal/api/router.go`)

- **Public:** `GET /healthz`, `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/integrations/google/callback`
- **Authenticated (`RequireAuth` — Admin + Analyst):**
  - Meta/SSE/Auth: `/api/v3/meta`, `/api/v3/events`, `/api/auth/me`, `/api/users/directory`, `/api/auth/password`, `/api/auth/avatar` (`GET/PUT/DELETE`), `/api/auth/preferences` (`GET/PUT`)
  - Counters & Queue: `/api/counters` (`GET`, `/reserve`, `/sync`), `/api/queue` (`GET`, `/enqueue`, `/api/v3/queue/enqueue`, `/resume`, `/pause`, `/failsafe`, `/{id}/cancel|retry|dismiss`, `/purge`)
  - History/Rejections/Stats/Audit: `/api/history` (`GET/POST`, `/{id}`, `/{id}/log`, `DELETE`), `/api/rejections` (`GET/POST`, `/{id}/complete`), `/api/stats`, `/api/audit`
  - AI/Runs/Delivery: `/api/gpus`, `/api/gpus/{id}/models`, `/api/presets`, `/api/runs/{id}`, `/steps`, `/steps/{stepId}`, `/retry-step`, `/delivery`, `/delivery/retry-all`, `/delivery/{channel}/retry`
  - Approvals & Reports: `/api/approvals` (`GET`, `/purge`, `/{id}` `GET/PATCH/DELETE`, `/classification`, `/decide`, `/cancel`, `/reopen`, `/check-deadlines`), `/api/reports/{source}/{id}/pdf|docx`
  - Email & Recommendations: `/api/email/recipients|preview|send|history`, `/api/email/history/{id}/retry`, `/api/recommendations` (`GET/POST/PUT/DELETE`, `/suggest`, `/use`)
  - Actors/Studio/Health/Wazuh/SOC Feed: `/api/actors/search|search-batch`, `/api/studio/overview`, `/api/troubleshooting/health-matrix`, `/api/integrations/google/status`, `/api/wazuh/config` (`GET`), `/api/wazuh/hits`, `/api/wazuh/test`, `/api/soc-feed/config` (`GET`), `/api/soc-feed/sync`, `/api/soc-feed/sync/stop`, `/api/soc-feed/overview`, `/api/soc-feed/clusters`, `/api/soc-feed/clusters/{id}/raw`, `/api/soc-feed/promote`
- **Admin-only (`RequireAdmin`):**
  - Users CRUD (`/api/users`, `/api/users/{id}`)
  - Wazuh & SOC Feed config write/test (`PUT /api/wazuh/config`, `PUT /api/soc-feed/config`, `POST /api/soc-feed/test`), IRIS test (`/api/integrations/iris/test`), Google OAuth config/auth-url/disconnect
  - Studio CRUD: `/api/studio/gpus`, `/presets`, `/workspaces` (+ `/sheet-sync-headers`), `/pipeline-configs`, `/prompts` (+ `/versions`, `/rollback`, `/reset`, `/preview-pdf`), `/secrets`, `/export`, `/import`
  - Ops: `/api/actors/backfill`, `POST /api/troubleshooting/health-matrix/test`, `/api/troubleshooting/console/recent`, `/api/troubleshooting/prune`

---

## Build, Test & Run Commands

```bash
# Backend checks & build
go vet ./...
go test -race ./...
go build -o mecoptera ./cmd/diptera

# Frontend typecheck & production build
npm --prefix web run typecheck
npm --prefix web run build

# Documentation guardrails & DOCX build
node --test test/documentation.test.js
python3 scripts/build_docs.py --source docs/TECHNICAL.md --diagram-dir docs/diagrams --output docs/TECHNICAL.docx

# Deployment stacks
./setup.sh                                              # Interactive wizard
docker compose up -d --build                            # Single-DB all-in-one (:8788)
docker compose -f docker-compose.parallel.yml up -d --build  # Split Multi-DB + peer net (:8788)
docker compose -f docker-compose.v3.yml up -d --build   # Cutover template (:8787)
```

---

## Known Pitfalls & Rules of Thumb

1. **Dual Migration Requirement:** Single-DB mode executes `migrations/*.sql` via `RunMigrations`, whereas **Multi-DB mode** executes inline DDL in `runCoreMigrations` / `runWorkspaceMigrations` inside `internal/db/migrate.go` (plus `010`/`011` on workspace pools). Any schema change **MUST** be added in **both** a new `migrations/0XX_*.sql` file AND `internal/db/migrate.go`.
2. **Legacy Go Module & Entrypoint:** Keep module `github.com/HETSHI-PLAY/diptera` and build from `./cmd/diptera` unless explicitly asked to refactor.
3. **No Hardcoded LLM Models:** Always discover Ollama models dynamically via `/api/tags` and `ai_presets`.
4. **Documentation Test Guardrails:** `test/documentation.test.js` enforces strict rules on `docs/TECHNICAL.md` (12 numbered sections, required stable symbol/endpoint strings, zero private IPs, zero `localhost`, zero host paths, zero real tenant names). Note that `docs/TECHNICAL.md` / `docs/DOKUMENTASI.md` lag behind newer features below — update them carefully only when requested.
5. **Canvas TDZ Bug Guard:** In `web/src/components/ui/GlacierSnowCanvas.tsx`, declare mutable tick/state variables before calling `resize()` to avoid Temporal Dead Zone `ReferenceError` on mount.
6. **Worker Lease-Token Guard:** Preserve `locked_by` / lease-token checks in `internal/pipeline/worker.go` so stale zombie workers cannot overwrite runs claimed by another worker.
7. **User-Isolated UI Preferences:** Keep workspace accent, particle effect, and `reducedEffects` isolated per logged-in user (`users.ui_preferences_json` + `:userId` localStorage prefix).

---

## Recent Changes (Handover Log)

- `uncommitted` (2026-12-31) — `fix(pipeline,prompts)`: Eliminated em-dash (`—`) and spaced en-dash (` – `) from generated report prose, titles, remediation priority, deterministic tables/rows, and Approval AI revisions (preserving `— end of document —` footer marker) via `SanitizeReportProseDashes` / `sanitizeTitleDashes` (`internal/pipeline/composer.go`, `markdown.go`, `dossier.go`, `profiles.go`), prompt rules (`internal/pipeline/worker.go`, `internal/db/seed.go`), and unit tests (`composer_test.go`, `markdown_test.go`).
- `uncommitted` (2026-12-31) — `feat(pipeline,actor)`: Added anonymized 7-day cross-workspace (`asoc`/`soc`/`poc`) attacker history lookup (`internal/actor/history7d.go`, `history7d_test.go`) reading `case_indicators` before indexing the current run with a strict closed-vocabulary activity classifier (never returning raw `rule_description`, tenant, agent, host, target IP, or case/hit counts); forwarded Plecoptera CTI metadata (`verdict`, `confidence_pct`, `is_tor`, `is_scanner`, `is_allowlisted`, `vt_detections`, `abuse_reports`, `tags`) and `prior_7d_history` (`single`/`few`/`distributed` capped at 3–5 representative IPs, omitted entirely when absent) via `BuildCompactEvidenceDossierWithHistory` and `BuildStage1BatchDigestWithHistory` (`internal/pipeline/dossier.go`, `dossier_test.go`) while keeping 15KB/9KB budgets; wired lookup and prompt rules into `internal/pipeline/worker.go` and `internal/db/seed.go`.
- `uncommitted` (2026-12-30) — `feat(dedup)`: Changed Deduplication action buttons (single row, Raw Inspector, multi-select batch) from immediate `POST /api/soc-feed/promote` auto-enqueue to **Masuk Form** (`loadToFormMut` → `getSocFeedClusterRaw` `DEDUP-02` → `handleLoadDedupDrafts` in `App.tsx` → `draftsDb` + `diptera:drafts-updated`), prefilling `QueueView` intake form card(s) with canonical tenant matching so analysts review and manually submit (`POST /api/soc-feed/promote` remains intact); added multi-field filtering (`minLevel`/`maxLevel` + level chips, `ruleId`, `ruleDesc`, `actor`, `target`, `activity`, `minEvents`), allowlisted `sortBy`/`sortDir` (`level`/`events`/`tenant`/`window`), **Bento | Tabel** view toggle, and `localStorage`-persisted 13-field **Kolom** picker in `DeduplicationView`, `internal/socfeed/store.go`, and `internal/api/socfeed_handlers.go`.
- `v3.1.0` (2026-12-30) — `release(v3.1.0)`: Bumped app version to `3.1.0` on `release/v3.1.0-soc-feed`; fixed Google Drive filename template aliases (`{{ticket}}` and `{{workspace}}`) in `internal/delivery/orchestrator.go` (`renderDriveFilename`) with unit test `TestRenderDriveFilenameAliases`; aligned local SOC Feed strictly to read-only Export API v2.1 (`X-API-Key` header, only `DEDUP-01` `GET /api/v1/export/dedup` & `DEDUP-02` `GET /api/v1/export/clusters/{id}/alerts`, `initialLookbackHours` default 24h preventing full historical backfill, top-level `rule_level` column via `017_soc_feed_rule_level.sql` + `coreDDL`, removal of obsolete v1 `/summary`/`/triage`/`/raw`/`/incidents` & fallback calls, cursor reset on BaseURL change or `{"resetCursor":true}`, and matching Settings/Deduplication UI updates incl. `Export API v2.1` tab subtitle); whitelisted `soc_feed_config` (stripping `apiKey`/`hasApiKey`) in `Studio.UpdatePipelineConfig` (`internal/studio/service.go`) and refreshed `Syncer` status immediately on save (`RefreshConfigStatus`); replaced `DeduplicationView` time dropdown with shared WIB `DateTimeRangePicker` (presets incl. 17:00–17:00 + custom hours) and parsed WIB `from`/`to` via `db.ParseFlexibleWIBTime` in `socfeed_handlers.go`; switched `UpsertClusters` to `pgx.Batch`, bounded synchronous `SyncNow` passes (10 pages / 12s) with automatic background `TriggerCatchup()` + `HasMore`/`CursorSince` status, added a visible `lastError` banner in `DeduplicationView`, and added `POST /api/soc-feed/sync/stop` (`StopSync()`/`Resume()`) with **Stop Sync** buttons in `DeduplicationView` & `SocFeedSettingsSection`.

- `uncommitted` (2026-12-29) — `fix(security,pipeline)`: Remediated pre-push security audit findings (`POST /api/soc-feed/test` moved to `RequireAdmin` with cross-origin Vault API key forwarding block and redirect blocking via `CheckRedirect`; `ValidateSafeUpstreamID` + cache/workspace checks on `GET /api/soc-feed/clusters/{id}/raw`; sanitized internal server IP/SMTP hostname in `docs/DOKUMENTASI.md` and `internal/netutil/dialer_test.go`), and relaxed AI recommendations to 1–5 relevant points without forced HTTP 200/300 log audits on pure HTTP 400/4xx errors (`internal/pipeline/dossier.go`, `internal/pipeline/worker.go`, `internal/db/seed.go`).
- `uncommitted` (2026-12-29) — `fix(pipeline,repo)`: Added `docs/` to `.gitignore` and added `escapeControlCharsInJSONStrings` + UTF-8 BOM stripping fallback in `internal/pipeline/parser.go` (`extractRawObjects`) so OpenSearch/Wazuh JSON payloads with raw unescaped control chars (`< 0x20`, e.g., literal `\n` in HTTP logs) parse cleanly with syntax-error details preserved on failure (`internal/pipeline/parser_test.go`).
- `uncommitted` (2026-12-28) — `feat(socfeed,ui)`: Added pull-based upstream Export API v1 backend (`internal/socfeed/`, `internal/api/socfeed_handlers.go`, `migrations/016_soc_feed_sync.sql` + `coreDDL`, `/api/soc-feed/*`, SSE `soc_feed.updated`, env vars `SOC_FEED_*` with zero hardcoded URLs/keys, Vault key `soc_feed_api_key`, compose passthroughs) and frontend UI (`DeduplicationView.tsx` on `/deduplication` with 6 Bento Blocks, forensics table, Raw Wazuh JSON Inspector, multi-select batch promote & confirmation banner; `SocFeedSettingsSection.tsx` under Settings tab `socfeed`; Sidebar badge, CommandPalette & SSE live refresh).
- `dc3ed78` (2026-12-28) — `feat(timing,approval,ui)`: Added case execution timing (`015_case_execution_timing.sql`, `internal/db/timing.go`, `web/src/lib/timing.ts`) tracking submit-to-approval and total end-to-end duration across Queue/Approval/History/Inspector; made `RejectionBanner` dismissible with `X` (`sessionStorage` per-user token) + `Topbar` `N Ditolak` pill; unlocked full `Pending` edit/revision parity on `Rejected` tab with strict `rejected → pending` gate (no direct approve/deliver); fixed invalid `completed_at` column update in `CancelCase`.
- `6767447` — `feat(ui)`: Added Mecoptera logo, favicons, and fixed browser tab title (`Mecoptera`).
- `1b3182a` — `feat(auth,ui)`: Redesigned 3D Mecoptera login screen (`Mecoptera3DStage`) and enforced server-side session expiry (`014_session_expiry_policy.sql`, 8h max TTL / 30m idle timeout).
- `a067c75` — `feat(ui,i18n)`: Added English and Indonesian language switcher across Mecoptera (`web/src/lib/i18n.tsx`).
- `712ab27` — `fix(pipeline,sheets)`: Prevented zombie worker lease overwrite and switched default MTTD Sheets format to 7 columns `DD/MM/YYYY`.
- `7873e40` — `feat(auth,ui)`: Isolated workspace theme preferences per logged-in user in DB (`013_user_ui_preferences.sql`) and `localStorage`.
- `12d517b` — `perf(ui)`: Optimized workspace canvas/blur/SSE rendering and added customizable workspace themes with Comet Rain.
- `4fbc8c3` — `feat(ui,mascot)`: Set Femme as default Mecoptera mascot and added distinct Mecoptera/Diptera/Neuroptera insect icons.
- `6354fe1` / `7640444` — `fix(ui)`: Fixed SOC fireworks burst physics and declared `lastFireworkTickAt` before `resize()` in `GlacierSnowCanvas` to avoid TDZ error.
- `53d0217` — `feat(ui,delivery,approval)`: Canonical Telegram HTML with Mecoptera/Diptera attribution, auto Google Doc sync on edits, Recommendation Library (`012_recommendation_library.sql`), blurred modal glass.
- `74cee5a` / `688c9b7` — `feat(delivery,approval,pipeline)`: Force single-channel retry overriding `repeat_options`, write Sheets to first empty row, default approval filter to `others`, adapt chronology to non-HTTP logs.
- `25bfeb4` — `feat`: Shared multi-DB architecture (`core`/`asoc`/`soc`/`poc`) and cross-app Diptera `LISTEN/NOTIFY soc_sync` (`011_source_engine_and_sync_notify.sql`).
- `68cfc25` — `perf(ui,api,db)`: Search debounce, lazy step payloads, `pg_trgm` indexes (`010_trgm_search_indexes.sql`), prefetch, lite UI mode, SSE queue polling, and pooled gzip.
