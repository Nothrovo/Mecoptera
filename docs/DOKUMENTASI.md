# Dokumentasi Teknis Mecoptera

Dokumen ini merupakan ringkasan teknis dan referensi operasional serta REST API untuk platform **Mecoptera** (sebelumnya *Diptera v3 Standalone*). Untuk dokumen formal SOC Lab 12-bab lengkap beserta output `.docx`, lihat [TECHNICAL.md](TECHNICAL.md) dan [TECHNICAL.docx](TECHNICAL.docx).

---

## 1. Ringkasan & Arsitektur

**Mecoptera** adalah platform orkestrasi SOC/ASOC mandiri berbasis **Go 1.26 + React 19 + Vite 6 + Tailwind v4 + PostgreSQL 16 (`diptera_v3`) + Gotenberg 8** yang menggantikan ketergantungan pada n8n.

| Aspek | Keterangan |
| --- | --- |
| **Workspace** | Dual workspace terisolasi: **ASOC** (multi-tenant, Google Drive/Sheets, email PDF klien, Approval Gate) dan **SOC** (auto-create DFIR-IRIS SOC, approval + email/Telegram). |
| **Backend** | Server HTTP Go (`cmd/diptera/main.go` & `internal/api/router.go`) menggunakan router `chi`, worker antrean berbasis PostgreSQL (`FOR UPDATE SKIP LOCKED`), GPU Scheduler, Enrichment, Approval Service, dan Delivery Orchestrator. |
| **Frontend** | SPA React 19 + TypeScript + Tailwind v4 (`web/src/`), dibundel via Vite 6 dan disajikan oleh server Go (`STATIC_DIR`). |
| **Persistensi & Vault** | PostgreSQL 16 (migrasi `001`–`006`, 22 tabel) + Encrypted Vault `AES-256-GCM` (`encrypted_secrets`) menggunakan `MECOPTERA_MASTER_KEY` / `DIPTERA_MASTER_KEY`. |
| **Integrasi Eksternal** | Ollama Multi-GPU (A30/GTX), DFIR-IRIS (auto-detect v2 & v3), Neuroptera Sidecar (`:8899`), Wazuh Indexer, AbuseIPDB, VirusTotal, NVD CVE, Gotenberg 8, Google Drive & Sheets, SMTP TLS, dan Telegram Bot API. |

```text
                         ┌─────────────────────────────────────┐
                         │         Browser Analis (SPA)        │
                         │   React 19 + Tailwind v4 + SSE UI   │
                         └──────────────────┬──────────────────┘
                                            │ HTTP + SSE (/api/v3/events)
                                            ▼
┌───────────────────┐    ┌─────────────────────────────────────┐    ┌─────────────────────┐
│   PostgreSQL 16   │◄──►│     Mecoptera Go Server (:8788)     │───►│     Gotenberg 8     │
│    diptera_v3     │    │  API + Worker + Scheduler + Vault   │    │  HTML -> PDF Engine │
└───────────────────┘    └──┬──────────┬──────────┬─────────┬──┘    └─────────────────────┘
                            │          │          │         │
                            ▼          ▼          ▼         ▼
                   ┌────────────┐ ┌─────────┐ ┌────────┐ ┌─────────────────────────┐
                   │ Ollama GPU │ │DFIR-IRIS│ │ Wazuh/ │ │ Delivery Channels:      │
                   │  A30 / GTX │ │ v2 / v3 │ │Sidecar │ │ GDrive, Sheets, SMTP,   │
                   └────────────┘ └─────────┘ └────────┘ │ Telegram (Final & Sync) │
                                                         └─────────────────────────┘
```

---

## 2. Daftar Fitur & Navigasi UI (9 Menu Sidebar)

### 2.1 Operasi (`OPS_ITEMS`)
1. **Antrian (`/queue`):**
   - Mendukung mode **Reporting** dan **Repeating** (kartu kuning, default preset `update_iris_existing` dengan input IRIS Case ID langsung tampil + validasi wajib isi).
   - **Shared Auto-Numbering:** sinkronisasi nomor tiket per tenant dan IRIS Case ID global lintas analis (`POST /api/counters/reserve`).
   - **Run Inspector Flowchart (`PipelineFlowchart.tsx`):** visualisasi node Step 1–9, Approval Gate, dan Delivery Channels lengkap dengan aksi **Edit & Retry**, **Retry dari Node Ini**, **Tutup/Hapus dari Antrean** (`queue_dismissed_at`), serta pengembalian draft ke form saat dibatalkan.
   - **Banner Peringatan `deterministic_fallback`:** muncul otomatis di Run Inspector & Approval apabila laporan tidak berasal dari output valid AI Stage 2/3.
2. **Riwayat (`/history`):**
   - Daftar riwayat laporan per workspace lengkap dengan filter, log step, pratinjau laporan, dan unduh **PDF Restricted** (`/api/reports/{source}/{id}/pdf`) maupun **DOCX**.
3. **Approval (`/approvals`):**
   - Antrean review dengan countdown deadline, *inline expand* menggantikan kolom kiri, top-5 IP chip + tombol tampilkan semua, tombol buka DFIR-IRIS Case langsung, edit inline Markdown/klasifikasi/severity, **Approve**, **Deny** (dengan revisi AI otomatis + Global Rejection Banner), dan **Cancel Case (3FA)**.
4. **Statistik (`/stats`):**
   - KPI insiden, tren aktivitas, dan komponen maskot **Tera-Chan / Femme Soule** untuk pelacakan streak analis.
5. **Wazuh Hit (`/wazuh`):**
   - Kueri langsung alert dari Wazuh Indexer dan promosi hit ke antrean `pipeline_runs`.

### 2.2 Sistem & Investigasi (`SYS_ITEMS`)
6. **Cari Actor (`/actors`):**
   - Lookup IP tunggal, subnet `/24`, atau daftar multi-IP sekaligus beserta filter **"Tidak ada di Diptera"** berbasis tabel `case_indicators`.
7. **Pipeline Studio (`/studio`, Admin):**
   - Manajemen GPU Host & model discovery, AI Preset CRUD (bebas hardcode model), toggle stage, prompt templates + versioning + rollback + preview PDF, dan Encrypted Vault.
8. **Konsol & Health (`/console`):**
   - Health Matrix seluruh dependensi eksternal, ring buffer log tanpa rahasia, dan trigger pruning retensi.
9. **Pengaturan (`/settings`, Admin):**
   - Konfigurasi Workspace (ASOC/SOC), daftar tenant, folder default Google Drive (Raw JSON & Laporan GDoc/PDF/DOCX), konfigurasi kolom Google Sheets MTTD/MTTR + Sync Header, koneksi DFIR-IRIS, dan Google OAuth.

---

## 3. Alur Kerja (Mermaid)

### 3.1 Alur Pipeline 9-Step, Approval & Delivery

```mermaid
flowchart TD
    A([Antrian / Wazuh Hit]) --> B[1. Parse & Dedup<br/>parse_alert]
    B --> C[2. Enrich Intel<br/>Sidecar :8899, AbuseIPDB, VT, CVE]
    C --> D[3. Classify & Rank IP<br/>Locked Wazuh Severity + Sync Sidecar]
    D --> E[4. Create DFIR-IRIS v2/v3<br/>+ Immediate Severity Sync / Skipped]
    E --> F[5. AI Stage 1<br/>Batch Digest &lt; 9KB]
    F --> G[6. AI Stage 2<br/>ReportJSONSchema + 8 Sample]
    G --> H[7. AI Stage 3<br/>CSIRT Auditor Draft &lt;= 5000]
    H --> I[8. Compose Markdown<br/>8 Seksi CSIRT + Data 100% Utuh]
    I --> J[9. Update IRIS Summary]
    J --> K{Approval Aktif?}
    K -->|Ya| L[Approval Center<br/>Approve / Deny Revisi / Cancel 3FA]
    K -->|Tidak| M[Delivery Orchestrator]
    L -->|Approve| M
    L -.->|Retry dari Node Ini| F
    M --> N[IRIS Close -> GDrive -> Sheets -> Gotenberg PDF & SMTP TP -> Telegram Akhir]
```

### 3.2 Alur Delivery Idempoten & Telegram Retry Sync

```mermaid
sequenceDiagram
    participant ORCH as Delivery Orchestrator
    participant CH as Channels (IRIS / Drive / Sheets / SMTP)
    participant TG as Telegram Notif (Selalu Terakhir)

    ORCH->>CH: Eksekusi berurutan dengan IdempotencyKey SHA-256
    alt Ada channel gagal (mis. email_smtp)
        ORCH->>TG: Kirim ⚠️ [DELIVERY GAGAL / PARSIAL] + rincian error
        Note over ORCH: Status run = delivery_partial_failed
        ORCH->>CH: Operator klik Retry Channel (email_smtp)
        CH-->>ORCH: Channel berhasil (anti-double-send via ErrAlreadySent)
        ORCH->>TG: Kirim ✅ Pembaruan Retry (semua tahapan selesai)
    else Semua channel sukses
        ORCH->>TG: Kirim notifikasi selesai normal
    end
```

---

## 4. Keamanan, Autentikasi & Proteksi Data

| Area | Implementasi |
| --- | --- |
| **Encrypted Vault** | `internal/crypto/cipher.go` memakai `AES-256-GCM` (`enc:v1:`) dengan master key dari `MECOPTERA_MASTER_KEY` / `DIPTERA_MASTER_KEY`; nilai rahasia dimasking (`***REDACTED***`) saat pembacaan metadata. |
| **Autentikasi & Sesi** | Cookie `HttpOnly`, `SameSite=Lax`, token sesi disimpan sebagai hash `SHA-256` di tabel `sessions`, password di-hash memakai `scrypt`. |
| **RBAC & 3FA** | Pemisahan role `admin` dan `analyst` pada `chi` router (`auth.RequireAdmin`); operasi destruktif (`DeleteCase`, `CancelCase`, `Purge`) dilindungi konfirmasi 3FA (`confirmPhrase`). |
| **Container & Transport** | Container Alpine 3.21 berjalan sebagai user non-root `diptera` (UID `10001`), header keamanan HTTP (`SecurityHeaders`), serta tidak ada secret DB/API yang dikirim ke browser. |

---

## 5. Referensi API Backend (`internal/api/router.go`)

### 5.1 Publik & Autentikasi
- `GET /healthz`, `GET /api/v3/meta`
- `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`, `POST /api/auth/password`
- `GET /api/users/directory`, `GET/PUT/DELETE /api/auth/avatar`
- `GET /api/integrations/google/callback`

### 5.2 Antrean, Pipeline Run & Real-Time SSE
- `GET /api/v3/events` — stream Server-Sent Events (`queue.updated`, `run.step`, `approval.*`, `console.log`).
- `GET /api/counters`, `POST /api/counters/reserve`, `POST /api/counters/sync`
- `GET /api/queue`, `POST /api/queue/enqueue`, `POST /api/v3/queue/enqueue`
- `POST /api/queue/resume`, `POST /api/queue/pause`, `PUT /api/queue/failsafe`, `POST /api/queue/purge`
- `POST /api/queue/{id}/cancel`, `POST /api/queue/{id}/retry`, `POST /api/queue/{id}/dismiss`
- `GET /api/runs/{id}`, `GET /api/runs/{id}/steps`, `POST /api/runs/{id}/retry-step`
- `GET /api/runs/{id}/delivery`, `POST /api/runs/{id}/delivery/{channel}/retry`

### 5.3 Riwayat, Approval, Laporan & Investigasi
- `GET/POST /api/history`, `GET/DELETE /api/history/{id}`, `GET /api/history/{id}/log`
- `GET /api/approvals`, `POST /api/approvals/purge`, `POST /api/approvals/check-deadlines`
- `GET/PATCH/DELETE /api/approvals/{id}`, `POST /api/approvals/{id}/{classification,decide,cancel}`
- `GET/POST /api/rejections`, `POST /api/rejections/{id}/complete`
- `GET /api/reports/{source}/{id}/pdf`, `GET /api/reports/{source}/{id}/docx`
- `GET /api/actors/search`, `POST /api/actors/search-batch`
- `GET /api/wazuh/config`, `POST /api/wazuh/hits`, `POST /api/wazuh/test`
- `GET /api/stats`, `GET /api/audit`, `GET /api/gpus`, `GET /api/gpus/{id}/models`, `GET /api/presets`

### 5.4 Administrasi (`RequireAdmin`)
- `PUT /api/wazuh/config`, `GET/POST /api/users`, `PUT/DELETE /api/users/{id}`
- `POST /api/integrations/iris/test`, `GET/POST /api/integrations/google/{auth-url,config,disconnect}`
- `POST/PUT/DELETE /api/studio/gpus{,/{id}}`, `POST/PUT/DELETE /api/studio/presets{,/{id}}`
- `GET/PUT /api/studio/workspaces{,/{workspace}}`, `POST /api/studio/workspaces/{workspace}/sheet-sync-headers`
- `GET/PUT /api/studio/pipeline-configs{,/{key}}`
- `GET/PUT /api/studio/prompts{,/{key}}`, `GET /api/studio/prompts/{key}/versions`, `POST /api/studio/prompts/{key}/{rollback,reset}`, `POST /api/studio/prompts/preview-pdf`
- `GET/PUT/DELETE /api/studio/secrets{,/{key}}`, `GET /api/studio/export`, `POST /api/studio/import`
- `POST /api/actors/backfill`, `GET/POST /api/troubleshooting/health-matrix{,/test}`, `GET /api/troubleshooting/console/recent`, `POST /api/troubleshooting/prune`

---

## 6. Struktur Berkas, Instalasi & Pengujian

```text
Mecoptera/
├── cmd/diptera/main.go          # Entrypoint binary Go
├── internal/                    # Paket backend (ai, api, approval, actor, auth, config, crypto, db, delivery, enrich, iris, pipeline, retention, secrets, sse, stats, studio, wazuh)
├── migrations/                  # Skema SQL 001_v2_compat .. 006_queue_dismissed
├── web/src/                     # SPA React 19 + TypeScript + Tailwind v4
├── docs/                        # TECHNICAL.md, TECHNICAL.docx, DOKUMENTASI.md, V3_CUTOVER_RUNBOOK.md & diagrams/
├── scripts/build_docs.py        # Builder lokal Markdown -> DOCX
├── test/documentation.test.js   # Uji kontrak dokumentasi & DOCX
├── Dockerfile.v3
└── docker-compose.parallel.yml  # Stack paralel :8788 (app + postgres + gotenberg)
```

### Perintah Verifikasi & Menjalankan

```bash
go test ./...
npm --prefix web run build
node --test test/documentation.test.js
python3 scripts/build_docs.py --source docs/TECHNICAL.md --diagram-dir docs/diagrams --output docs/TECHNICAL.docx
docker compose -f docker-compose.parallel.yml up -d --build
```
