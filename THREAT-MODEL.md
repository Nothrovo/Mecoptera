# Mecoptera Threat Model (Draft)

> **Status:** Draft — generated from source inspection for operator review.

## 1. System Overview & Trust Boundaries

Mecoptera is a self-hosted Go 1.26 + React 19 SOC orchestration platform backed by PostgreSQL 16 and Gotenberg 8.

- **Boundary 1 — Browser ↔ Mecoptera HTTP/SSE (`:8788`):** Untrusted/authenticated analyst browsers communicate over HTTP(S). Authentication relies on `HttpOnly`, `SameSite=Lax` session cookies backed by `scrypt` password hashes and SHA-256 session tokens in PostgreSQL.
- **Boundary 2 — Analyst Role vs Admin Role (`RequireAdmin`):** Analysts submit/review/approve cases and search actors; only `admin` users manage users, GPU hosts, AI presets, prompt templates, and Encrypted Vault secrets.
- **Boundary 3 — Mecoptera Backend ↔ External Integrations:** All calls to DFIR-IRIS, Ollama, Neuropetra Sidecar, Wazuh Indexer, Gotenberg, Google Drive/Sheets, SMTP, and Telegram happen server-side. Secrets are encrypted at rest in `encrypted_secrets` (`AES-256-GCM`) using `MECOPTERA_MASTER_KEY`.
- **Boundary 4 — Untrusted Alert Payloads → AI / Markdown / PDF:** Raw alerts come from external Wazuh/network logs and can contain attacker-controlled strings (URLs, User-Agents, payloads).

## 2. Key Assets

1. `MECOPTERA_MASTER_KEY` and `encrypted_secrets` ciphertext (IRIS API keys, Google OAuth2 tokens, SMTP credentials, Telegram bot token).
2. PostgreSQL `users`, `sessions`, `pipeline_runs`, and `audit_logs`.
3. Incident reports & client delivery channels (DFIR-IRIS cases, client PDF emails, Google Drive/Sheets).

## 3. Mitigated Threats & Controls in Source

| Threat | Control in Code |
|---|---|
| Login brute-force & `X-Forwarded-For` spoofing | Sliding-window rate limit (10 failures / 5 min) keyed by `username + clientIP(r, cfg.TrustProxy)`, ignoring `X-Forwarded-For` unless `TRUST_PROXY=true`. |
| Unauthenticated topology enumeration | `/api/v3/meta` placed inside `RequireAuth` middleware group. |
| Weak default credentials on bootstrap | No hardcoded default password; CSPRNG 20-char one-time bootstrap password generated when `ADMIN_PASSWORD_HASH`/`ADMIN_PASSWORD` is omitted. |
| Stored XSS via attacker-controlled alert fields in Markdown UI/PDF | `renderSafeMarkdownHTML` (`web/src/lib/markdown.ts`) and `renderReportInline` (`internal/delivery/pdf_template.go`) HTML-escape raw input before rendering. |
| Email header CRLF injection | `sanitizeHeader()` strips `\r` and `\n` from `From`, `To`, `Subject`, and attachment filenames in `internal/delivery/smtp.go`. |
| Duplicate client email delivery | Deterministic SHA-256 `IdempotencyKey` and `ErrAlreadySent` guard in `internal/delivery/orchestrator.go`. |
| Destructive case cancellation/purge | 3FA confirmation phrase (`confirmPhrase`) + `audit_logs` recording in `internal/approval/service.go`. |
| Path traversal in static SPA handler | `filepath.Clean` + `filepath.Rel` containment check in `internal/api/router.go`. |

## 4. Assumed Operational Controls

- Operators deploy Mecoptera behind a TLS-terminating reverse proxy (`COOKIE_SECURE=true`, `TRUST_PROXY=true`) when exposed outside a trusted private network.
- Host-level firewalling protects PostgreSQL (`5432`) and Gotenberg (`3000`) from direct untrusted network access.
- Backup dumps (`pg_dump`) and `.env` files are stored with strict filesystem permissions (`0600`).
