# GEMINI.md — Mecoptera Agent Entrypoint

Read [AGENTS.md](AGENTS.md) **first** before exploring the codebase, editing files, or running tests. It is the **single source of truth** for Mecoptera's architecture, conventions, API/routes, migrations, pitfalls, and recent handover log.

## Mandatory Rules

1. **Living Document Rule (Update on Every Change/Deletion):** Whenever you add, modify, rename, or delete code, features, files, database migrations, HTTP endpoints, SSE events, frontend routes, or environment variables in Mecoptera, you **must** update `AGENTS.md` (removing stale/deleted entries and prepending to its **Recent Changes** log) before finishing your turn.
2. **Database Privacy (STRICT):** Never inspect, dump, print, or `SELECT` individual row records from any database without explicit written user authorization. Only schema inspection (`\d`, `\dt`), `SELECT COUNT(*)`, and structural migrations/indexing are allowed.
3. **Sanitization & Secrets:** Never read, print, or commit `.env`, plaintext secrets, backup dumps, real internal IPs, host paths, or real client/tenant names.
