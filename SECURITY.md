# Security Policy

## Supported Versions

Only the latest release on the default branch (`main` / `public-release`) is actively supported with security fixes.

## Reporting a Vulnerability

If you discover a security vulnerability in **Mecoptera**, please **do not** open a public GitHub issue with exploit details or sensitive logs.

Instead, report it privately to the maintainers via GitHub Private Vulnerability Reporting (Security Advisories) or direct maintainer contact, including:
- Affected component/file and reproduction steps
- Impact assessment and any proof-of-concept using synthetic fixtures
- Suggested remediation (if known)

## Production Hardening Checklist

1. **Generate Strong Secrets:** Use `./setup.sh` or `openssl rand -hex 32` for `MECOPTERA_MASTER_KEY` and set a strong `POSTGRES_PASSWORD`.
2. **Avoid Plaintext Admin Passwords:** Set `ADMIN_PASSWORD_HASH` via `./mecoptera -hash-password` (or let Mecoptera generate a one-time random bootstrap password on first startup).
3. **Run Behind HTTPS:** Terminate TLS at a reverse proxy (Nginx, Caddy, or Traefik), set `COOKIE_SECURE=true`, and set `TRUST_PROXY=true` only when the proxy strips/overwrites client `X-Forwarded-For` headers.
4. **TLS Verification:** Keep `IRIS_VERIFY_TLS=true` and `WAZUH_VERIFY_TLS=true` in production when valid certificates are deployed.
5. **File Permissions:** Keep `.env` permissions restricted (`chmod 600 .env`) and store third-party API keys/SMTP/OAuth secrets inside the PostgreSQL Encrypted Vault (`AES-256-GCM`) via **Pipeline Studio**.
