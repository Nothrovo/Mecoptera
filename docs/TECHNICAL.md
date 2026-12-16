# Mecoptera

_Dokumentasi Teknis_

_Platform Mandiri Orkestrasi Pipeline AI 3-Tahap, Approval Center, dan Delivery Laporan Insiden CSIRT untuk SOC Lab_

> INTERNAL — SOC Lab   |   Do not share outside authorised named recipients

## DOCUMENT CONTROL

| Field | Value | Field | Value |
|---|---|---|---|
| Document name | Mecoptera Technical Documentation | Classification | Internal |
| Document ID | SOC-DOC-MECOPTERA-001 | Personal data? | No |
| Version | 1.0 | Owner (Data Owner) | SOC Lab |
| Status | Active |  |  |
| Created by / date | Hadi Nurhasan Darma / 2026-12-16 | Reviewed by / date | TBD |
| Next review date | Yearly | Retention | Until superseded; secure erase |

## VERSION HISTORY

| Version | Date | Author | Reviewed by | Summary of change |
|---|---|---|---|---|
| 1.0 | 2026-12-16 | Hadi Nurhasan Darma | TBD | Initial technical documentation for Mecoptera standalone platform (Go 1.26, React 19, PostgreSQL 16, Gotenberg 8), 3-stage AI pipeline, DFIR-IRIS v2/v3 compatibility, idempotent delivery, and reproducible DOCX builder. |

Dokumen ini menjelaskan cara kerja teknis **Mecoptera** secara end-to-end: batas komponen, topologi jaringan, konfigurasi tiga lapis, arsitektur database PostgreSQL dan worker Go, protokol pipeline 9-tahap, AI 3-tahap tanpa hardcode model, integrasi DFIR-IRIS v2/v3, Approval Center, Delivery Orchestrator idempoten, keamanan Vault AES-256-GCM, retensi data, pemulihan kegagalan, serta prosedur deployment dan verifikasi. Dokumentasi disusun langsung dari source aplikasi; contoh alert, tenant, token, kredensial, dan data operasional nyata tidak disertakan.

## Daftar Isi

1. Gambaran Umum
2. Arsitektur & Layout File
3. Konfigurasi & Environment
4. Arsitektur Database / Komponen Inti
5. Alur Data / Telemetri
6. Workflow Operasional & Core Engines
7. Integrasi Sistem (DFIR-IRIS v2/v3 / Ollama / Neuropetra / Wazuh / Google / SMTP / Telegram)
8. Standar Format Data / Laporan (ASOC IoC)
9. Otomatisasi & Feeds
10. Maintenance & Retensi Data
11. Error Handling, Rate Limiting & Recovery
12. Deployment, Jaringan & Troubleshooting

## 1. Gambaran Umum

### Masalah yang Diselesaikan

**Mecoptera** (sebelumnya *Diptera v3 Standalone*) adalah platform orkestrasi SOC/ASOC mandiri yang menggabungkan antarmuka analis, mesin eksekusi pipeline, pengayaan intelijen ancaman, inferensi AI 3-tahap, manajemen approval, serta distribusi laporan insiden ke dalam satu biner Go 1.26 dan SPA React 19 tanpa ketergantungan pada workflow eksternal n8n.

Sebelum Mecoptera, analis menggunakan konsol web terpisah yang mengirim form ke n8n (*Alpha Reporter* / *Charlie Reporter*) dan bergantung pada browser polling serta webhook tunggu. Mecoptera memindahkan seluruh eksekusi ke backend Go berbasis PostgreSQL (`FOR UPDATE SKIP LOCKED`), menyediakan pelacakan per-node secara real-time melalui Server-Sent Events (SSE), memungkinkan *Retry dari Node Ini* dengan penggunaan ulang output tahap sebelumnya, menjaga idempotensi delivery melalui kunci SHA-256, serta menyimpan seluruh kredensial integrasi di dalam Encrypted Vault (`AES-256-GCM`).

### Posisi dalam Ekosistem

![Arsitektur deployment Mecoptera](diagrams/mecoptera-deployment.png)

> **Batas kepercayaan:** Seluruh panggilan ke DFIR-IRIS, Ollama, Neuropetra Sidecar, Wazuh Indexer, Google Drive/Sheets, SMTP, dan Telegram dilakukan **server-side** dari container `diptera-v3-standalone`. Browser analis hanya berkomunikasi dengan Mecoptera melalui HTTP/SSE (`:8788`) menggunakan cookie sesi `HttpOnly` dan tidak pernah menerima kredensial database, API key eksternal, atau token OAuth.

### Endpoint Terverifikasi untuk Topologi Ini

**Deployment attestation: 2026-12-16.** Port Mecoptera `8788` berasal dari `config.Load()` dan `docker-compose.parallel.yml`. Endpoint host Ollama, Neuropetra, DFIR-IRIS, Gotenberg, dan SMTP adalah attestation operasional SOC Lab pada tanggal tersebut dan wajib diverifikasi ulang lewat **Konsol & Health** setelah perubahan jaringan.

| Komponen | Scope | Endpoint | Pemanggil utama | Fungsi |
|---|---|---|---|---|
| Mecoptera Web & API | Analyst-facing URL | `http://<mecoptera-host>:8788` | Browser analis | SPA React 19, REST API, SSE `/api/v3/events`, dan `/healthz`. |
| PostgreSQL (`diptera_v3`) | Container-internal DNS | `postgres:5432/diptera_v3` | `diptera-v3-standalone` | Persistensi 22 tabel (antrean, step log, vault, counter, actor, audit). |
| Gotenberg 8 | Container-internal DNS | `http://gotenberg:3000` | `GotenbergClient` | Konversi HTML laporan 8 seksi menjadi PDF *Restricted*. |
| Ollama GPU A30 | Inter-host endpoint | `http://<ollama-primary>:11434` | `GPUScheduler` / `OllamaClient` | Inferensi AI primer (Stage 1–3) dan discovery model (`/api/tags`). |
| Ollama GPU GTX | Inter-host endpoint | `http://<ollama-secondary>:11434` | `GPUScheduler` / `OllamaClient` | Inferensi AI sekunder / target auto-failover. |
| Neuropetra Sidecar | Inter-host endpoint | `http://<ip-intel-host>:8899` | `enrich.Enricher` | Cache/enrichment IP intel dan sinkronisasi telemetri IP 2 arah. |
| Neuropetra UI | Analyst-facing URL | `http://<neuropetra-host>:3000` | Browser analis | Tampilan intelijen IP terpisah; ditautkan dari metadata UI. |
| DFIR-IRIS ASOC | Inter-host HTTPS | `https://<dfir-iris-asoc-host>` | `iris.Client` (workspace `asoc`) | Manajemen case ASOC (auto-detect API v2 vs v3). |
| DFIR-IRIS SOC | Inter-host HTTPS | `https://<dfir-iris-soc-host>` | `iris.Client` (workspace `soc`) | Manajemen case SOC; mendukung IRIS v3 beta di host target. |
| SMTP Mail Server | External TLS endpoint | `smtp.example.com:465` | `delivery/smtp.go` | Pengiriman email laporan PDF khusus insiden *True Positive*. |

## 2. Arsitektur & Layout File

### Komponen dan Container

Tumpukan produksi paralel didefinisikan dalam `docker-compose.parallel.yml` dengan nama proyek Compose `diptera-v3` agar berjalan berdampingan dengan layanan lain di host `<mecoptera-host>` tanpa konflik port atau volume:

| Unit | Lokasi / runtime | Lifecycle | Caller → callee | Persistensi | Tanggung jawab |
|---|---|---|---|---|---|
| Browser Analis | Workstation analis | Selama sesi tab | Browser → `:8788` (REST + SSE) | IndexedDB (`draftsDb.ts`) untuk draft form lokal | UI 9 halaman React 19, Flowchart inspector, Approval, dan Konsol. |
| Container `diptera-v3-standalone` | Host `<mecoptera-host>`, port `8788` | Long-running, user non-root `diptera` | Browser → Go chi → Eksternal | Stateless container (state penuh di PostgreSQL) | API, Worker, GPU Scheduler, Enrichment, PDF/Delivery, dan static SPA. |
| Container `diptera-v3-postgres` | Network internal Compose | Long-running, healthcheck `pg_isready` | Go `pgxpool` → `postgres:5432/diptera_v3` | Volume `diptera_v3_pgdata` | Menyimpan skema `001`–`006` (22 tabel) dan antrean transaksi ACID. |
| Container `diptera-v3-gotenberg` | Network internal Compose | Long-running | `GotenbergClient` → `:3000` | Tidak ada volume | Engine Chromium headless untuk merender `index/header/footer.html` ke PDF. |
| Ollama A30 / GTX | Host `<ollama-primary>:11434` & `<ollama-secondary>:11434` | Long-running, dikelola terpisah | `OllamaClient` → `/api/chat`, `/api/tags` | Model VRAM sesuai `keep_alive` | Inferensi Stage 1–3, revisi AI, dan structured JSON output. |
| DFIR-IRIS & Wazuh | Host eksternal SOC Lab | Long-running, dikelola terpisah | `iris.Client` & `wazuh.Client` | Database masing-masing layanan | Case management v2/v3 dan query OpenSearch/Elasticsearch alert. |

### Peran Tiap File

| Path | Fungsi stabil |
|---|---|
| `cmd/diptera/main.go` | Entrypoint biner Go: muat `config.Load()`, migrasi `001–006`, seed baseline, start `Worker`, `DeadlineScheduler`, `retention.Pruner`, dan HTTP server graceful shutdown. |
| `internal/config/config.go` | `Load()`, `PostgresDSN()`, `HasDatabase()`, `ListenAddr()` untuk environment runtime. |
| `internal/crypto/cipher.go` | Enkripsi/dekripsi `AES-256-GCM` (`NewCipher`, `Encrypt`, `Decrypt`) dan redaksi log untuk Vault. |
| `internal/db/` | Pool `pgxpool`, eksekutor migrasi (`migrate.go`), seeder (`seed.go`), antrean (`queue.go`), riwayat (`history.go`), counter (`counters.go`), dan statistik (`stats.go`). |
| `internal/api/router.go` | Router `chi`, header keamanan, gzip, SSE stream, SPA handler, serta pemisah hak akses publik/analis/admin. |
| `internal/pipeline/worker.go` | `Worker`, `claimNextRun()`, `executeRun()`, `CancelActiveRun()`, failsafe halt-on-failure, dan recovery lease kedaluwarsa. |
| `internal/pipeline/parser.go` | `ParseRawAlerts()` untuk JSON/NDJSON/concatenated stream, ekstraksi IoC/IoA/CVE/hash, dan deduplikasi batch. |
| `internal/pipeline/dossier.go` | `ReportJSONSchema()`, `BuildStage1BatchDigest()` (`< 9KB`), dan `BuildCompactEvidenceDossier()` (`< 15KB`). |
| `internal/pipeline/composer.go` & `markdown.go` | `ComposeACADReport()` (8 seksi CSIRT, data faktual 100% utuh, deteksi `deterministic_fallback`) dan pembangun tabel IoC/IoA/Kronologi. |
| `internal/ai/` | `GPUScheduler` (semaphore per GPU host), `OllamaClient` (`/api/chat` + `repairTruncatedJSON()`), dan `Run3Stage()` dengan failover. |
| `internal/enrich/enrich.go` | `Enricher` untuk Neuropetra Sidecar (`:8899`), AbuseIPDB, VirusTotal, NVD CVE, dan `SyncIPTelemetry()`. |
| `internal/iris/client.go` | Client DFIR-IRIS auto-detect v2/v3, sanitasi key, `NormalizeCaseID()`, `CreateCase()`, `UpdateCaseMetadata()`, `CloseCase()`. |
| `internal/approval/` | `Service` (approve, deny, revisi AI, edit inline, `DeleteCase`/`CancelCase`/`Purge` 3FA) dan `DeadlineScheduler`. |
| `internal/delivery/` | `Orchestrator` (`DeliverRunChannels`, `RetryChannel`, `IdempotencyKey`), `GotenbergClient`, `pdf_template.go`, `docx.go`, `google_*.go`, `smtp.go`, `telegram.go`. |
| `internal/actor/` | `IndexCaseIndicators()`, pencarian multi-IP + filter belum ada di Diptera, dan backfill riwayat. |
| `internal/studio/`, `wazuh/`, `health/`, `retention/`, `console/`, `audit/`, `sse/`, `auth/` | CRUD Pipeline Studio, Wazuh Hit query, Health Matrix, retensi 6-jam, ring buffer log, audit trail, SSE hub, dan auth `scrypt`/RBAC. |
| `migrations/001`–`006` | Skema SQL idempoten (10 tabel kompatibel v2 + 12 tabel standalone v3 + kolom payload/deadline/SOC/queue dismissal). |
| `web/src/` | SPA React 19 + Vite 6 + Tailwind v4 (9 menu sidebar, `PipelineFlowchart.tsx`, `AIPresetManager.tsx`, `ReportPreviewModal.tsx`). |
| `Dockerfile.v3`, `docker-compose.parallel.yml` | Multi-stage image build (Node 22 + Go Alpine + Alpine 3.21 non-root) dan orkestrasi Compose paralel `:8788`. |
| `docs/TECHNICAL.md`, `scripts/build_docs.py`, `test/documentation.test.js` | Source kanonis dokumentasi ini, builder lokal DOCX, dan suite uji kontrak dokumentasi. |

> Referensi kode menggunakan nama paket, tipe, dan fungsi stabil; hindari mengikat prosedur ke nomor baris karena source terus berkembang.

## 3. Konfigurasi & Environment

### Alur Injeksi Konfigurasi Tiga Lapis

Mecoptera memisahkan konfigurasi menjadi tiga lapisan berurutan agar parameter operasional dapat diubah tanpa rebuild container:

1. **Lapis 1 — Environment Process** (`config.Load()`): Membaca `.env` / environment container untuk bind port, koneksi PostgreSQL, `MECOPTERA_MASTER_KEY` / `DIPTERA_MASTER_KEY`, mode sandbox awal, akun admin awal, serta URL default layanan eksternal.
2. **Lapis 2 — Runtime Config Database** (`pipeline_configs` **&** `workspace_profiles`): Disimpan di PostgreSQL dan dikelola via **Pipeline Studio** dan **Pengaturan** (`runtime`, `stage_enabled`, `queue_failsafe`, `retention_days`, folder Google Drive & format laporan, serta kolom spreadsheet Google Sheets MTTD/MTTR). Nilai di `pipeline_configs` (`key = 'runtime'`) menimpa URL bawaan `.env` secara dinamis pada `/api/v3/meta`.
3. **Lapis 3 — Encrypted Vault** (`encrypted_secrets`): Menyimpan rahasia sensitif terenkripsi `AES-256-GCM` dengan prefix `enc:v1:` (API key IRIS ASOC/SOC, AbuseIPDB, VirusTotal, Google OAuth Client/Token, Telegram Bot Token/Chat ID, dan konfigurasi JSON `smtp_config`).

### Variabel Environment Mecoptera

| Variabel | Makna | Nilai default / catatan operasional |
|---|---|---|
| `APP_PORT` / `PORT` | Port HTTP server Go | `8788` (Compose memetakan `${APP_PORT:-8788}:8788`). |
| `HOST` | Bind address server HTTP | `0.0.0.0`. |
| `STATIC_DIR` | Direktori bundle SPA hasil Vite build | `/app/web/dist` di dalam container. |
| `MECOPTERA_MASTER_KEY` / `DIPTERA_MASTER_KEY` | Kunci master enkripsi Vault `AES-256-GCM` | Wajib diisi (64 hex char atau passphrase); jangan dokumentasikan nilainya. |
| `SANDBOX_MODE` | Mode simulasi tanpa mutasi layanan eksternal | `false` di produksi paralel; `true` di default kode bila tidak diset. |
| `PGHOST`, `PGPORT`, `PGDATABASE`, `PGUSER`, `PGPASSWORD`, `PGSSL` | Parameter koneksi PostgreSQL | `postgres:5432`, DB `diptera_v3`, user `diptera`. Alternatif: `DATABASE_URL`. |
| `AUTH_ENABLED`, `SESSION_TTL_HOURS`, `COOKIE_SECURE` | Kontrol autentikasi cookie `HttpOnly` | `true`, `168` jam, `false` (HTTP LAN). |
| `ADMIN_USERNAME`, `ADMIN_PASSWORD` / `ADMIN_PASSWORD_HASH`, `ADMIN_DISPLAY_NAME` | Akun admin seed awal | Disarankan memakai `ADMIN_PASSWORD_HASH` (`scrypt$...`). |
| `A30_OLLAMA_URL`, `GTX_OLLAMA_URL` | Endpoint default seed GPU host | `http://<ollama-primary>:11434` dan `http://<ollama-secondary>:11434`. |
| `IP_INTEL_URL`, `NEUROPETRA_BASE_URL` | Endpoint Neuropetra Sidecar & UI | `http://<ip-intel-host>:8899` dan `http://<neuropetra-host>:3000`. |
| `GOTENBERG_URL` | Endpoint service Gotenberg 8 | `http://gotenberg:3000` di Compose paralel. |
| `ASOC_IRIS_BASE_URL`, `SOC_IRIS_BASE_URL` | Endpoint DFIR-IRIS per workspace | `https://<dfir-iris-asoc-host>` (`asoc`) dan `https://<dfir-iris-soc-host>` (`soc`). |
| `IRIS_API_KEY`, `SOC_IRIS_API_KEY`, `ABUSEIPDB_API_KEY` | Kunci fallback env jika belum diisi di Vault | Opsional; prioritas runtime memakai Vault `encrypted_secrets`. |
| `WAZUH_INDEXER_URL`, `WAZUH_USERNAME`, `WAZUH_PASSWORD`, `WAZUH_INDEX_PATTERN`, `WAZUH_VERIFY_TLS` | Konfigurasi Wazuh Indexer (`Wazuh Hit`) | Index pattern default `wazuh-alerts-*`, `WAZUH_VERIFY_TLS=false`. |

### Pengaturan Operasional di Web UI (Pipeline Studio & Pengaturan)

| Area Pengaturan | Lokasi UI | Dampak operasional |
|---|---|---|
| **GPU Hosts & Concurrency** | Pipeline Studio → GPU | Mengatur URL Ollama, batas slot paralel per GPU (`concurrency_limit`), `auto_failover`, dan `fallback_gpu_id`. |
| **AI Presets (Bebas Hardcode)** | Pipeline Studio → AI Presets | CRUD preset multi-tahap (`stage1`–`stage3`): model dipilih dinamis dari Ollama `/api/tags`, `temperature`, `numCtx`, `numPredict`, `think`, dan sampling Alpha. Preset lama operator tetap dipertahankan saat seed. |
| **Toggle Stage & Failsafe** | Pipeline Studio → Config | Mengaktifkan/menonaktifkan stage (`enrich`, `iris`, `ai1`, `ai3`, `guardrail`, `approval`, channel delivery) serta `haltOnFailure` pada antrean. |
| **Prompt Templates & Versioning** | Pipeline Studio → Prompts | Mengedit template Stage 1–3, header laporan, dan body laporan lengkap dengan riwayat versi, rollback, reset default, dan pratinjau PDF langsung. |
| **Storage Drive & Sheets MTTD** | Pengaturan → Workspace (`ASOC`/`SOC`) | Mengatur folder default Drive (GDoc & Raw JSON), format laporan (`gdoc`/`pdf`/`docx`), template nama file, daftar kolom Google Sheets MTTD/MTTR, dan tombol **Sinkron Header Sheet**. |
| **SMTP Config** (`smtp_config`) | Pipeline Studio → Encrypted Secrets | Wajib JSON valid dengan boolean huruf kecil (`"useTls": true`, bukan `True`) serta host, port, username, password, dan `from`. |

## 4. Arsitektur Database / Komponen Inti

### Skema PostgreSQL (`diptera_v3`, 22 Tabel)

Database PostgreSQL 16 diinisialisasi otomatis oleh `migrations/embed.go` melalui 6 file migrasi (`001`–`006`). Seluruh skema dibagi menjadi dua kelompok tanpa pernah membuang data historis v2:

| Kelompok Migrasi | Daftar Tabel | Peran Struktural |
|---|---|---|
| **Kompatibilitas v2** (`001_v2_compat.sql`) | `users`, `sessions`, `workspace_counters`, `history_entries`, `approvals`, `rejections`, `history_raw_logs`, `case_queue_jobs`, `user_activity_days`, `user_streak_stats` | Akun & sesi RBAC, counter tiket/Case ID per workspace, riwayat case + log mentah ber-TTL, approval/rejection (ditambah `deadline_at`, `expired_at`, `revision_count` di `004`), dan metrik streak analis. |
| **Standalone Engine v3** (`002_v3_standalone.sql` **+** `003`**–**`006`) | `gpu_hosts`, `ai_presets`, `workspace_profiles`, `pipeline_configs`, `prompt_templates`, `prompt_template_versions`, `encrypted_secrets`, `pipeline_runs`, `pipeline_step_logs`, `delivery_channel_states`, `case_indicators`, `audit_logs` | Konfigurasi GPU & preset AI, profil workspace & kolom Sheet/Drive, Vault terenkripsi, antrean eksekusi pipeline (`raw_alert`, `report_markdown`, `queue_dismissed_at`), log eksekusi tiap node/attempt, status idempoten tiap channel delivery, indeks `INET`/`CIDR` (`GiST`) indikator IP untuk **Cari Actor**, serta jejak audit permanen. |

> **Kebijakan privasi data:** Dokumentasi ini hanya mendeskripsikan struktur DDL dan fungsi teknis tabel. Query ke tabel operasional wajib dibatasi pada inspeksi skema (`\d`, `\dt`) dan agregasi teknis (`COUNT(*)`) tanpa menampilkan isi baris data sensitif tanpa izin tertulis operator.

### Komponen Inti Backend Go

| Komponen | Fungsi Inti | Mekanisme Teknis |
|---|---|---|
| **Pipeline** `Worker` | `Start()`, `drainQueue()`, `claimNextRun()`, `executeRun()`, `CancelActiveRun()` | Mengklaim job antrean secara atomik dengan query `SELECT ... FROM pipeline_runs WHERE status = 'queued' ORDER BY created_at ASC FOR UPDATE SKIP LOCKED LIMIT 1`, memasang `locked_by` dan `lease_expires_at = NOW() + INTERVAL '5 minutes'`, serta memulihkan lease kedaluwarsa tiap 60 detik via `recoverExpiredLeases()`. |
| **GPU Scheduler** (`ai.GPUScheduler`) | `Acquire()`, `Snapshot()` | Mengelola kanal semaphore per `gpu_host_id` agar beban Ollama A30 dan GTX terisolasi sesuai `concurrency_limit` masing-masing dan dapat dipantau real-time. |
| **Delivery** `Orchestrator` | `DeliverRunChannels()`, `RetryChannel()`, `IdempotencyKey()` | Menjalankan channel delivery secara berurutan (dengan `telegram_notif` selalu dieksekusi paling akhir), menghitung kunci idempoten SHA-256 32-karakter dari kombinasi `runID`, `channel`, dan `irisCaseID`, dan mencegah pengiriman ulang email yang sudah berhasil (`ErrAlreadySent`). |
| **Approval** `Service` | `Decide()`, `UpdateInline()`, `DeleteCase()`, `CancelCase()`, `Purge()` | Menangani persetujuan, penolakan, revisi AI otomatis pada draft laporan, sinkronisasi klasifikasi/summary ke DFIR-IRIS, penghapusan/pembatalan case terproteksi 3FA (`confirmPhrase`), serta pemantauan tenggat via `DeadlineScheduler`. |
| **Vault** `Cipher` **&** `secrets.Store` | `NewCipher()`, `Encrypt()`, `Decrypt()` | Mengubah `MasterKey` (64-char hex atau SHA-256 passphrase) menjadi kunci AES-256-GCM dengan nonce acak per enkripsi. Nilai sensitif dimasking (`***REDACTED***`) di seluruh API read dan ring buffer konsol. |
| **SSE** `Hub` | `Publish()`, `ServeHTTP()` | Menyiarkan event real-time `queue.updated`, `run.step`, `approval.created`, `approval.decided`, dan `console.log` ke seluruh tab browser terautentikasi melalui `/api/v3/events`. |

### Referensi Pendataan Kredensial Ekosistem (SOC Lab)

Tabel berikut disediakan bagi operator SOC untuk mendata kredensial sistem dan kunci Vault Mecoptera tanpa menyimpan nilai rahasia di dalam repositori atau dokumentasi:

| Komponen / Kunci | Lokasi Penyimpanan | Pemanggil Utama | Nilai / Catatan Operator |
|---|---|---|---|
| `POSTGRES_USER` (`diptera`) & `POSTGRES_PASSWORD` | `.env` VM & Compose | Container `diptera-v3-standalone` | `[Diisi Operator]` — akses CRUD database `diptera_v3`. |
| `MECOPTERA_MASTER_KEY` / `DIPTERA_MASTER_KEY` | `.env` VM & Compose | `internal/crypto/cipher.go` | `[Diisi Operator]` — kunci master AES-256-GCM; kehilangan kunci memutus dekripsi Vault. |
| `ADMIN_PASSWORD_HASH` | `.env` / tabel `users` | `internal/auth/store.go` | `[Diisi Operator]` — hash `scrypt` akun administrator awal. |
| `iris_api_key` & `soc_iris_api_key` | Encrypted Vault (`encrypted_secrets`) | `internal/iris/client.go` | `[Diisi Operator]` — API key DFIR-IRIS ASOC & SOC (disanitasi sebelum header dikirim). |
| `abuseipdb_api_key` & `virustotal_api_key` | Encrypted Vault (`encrypted_secrets`) | `internal/enrich/enrich.go` | `[Diisi Operator]` — fallback intelijen saat IP/hash belum ada di Sidecar. |
| `google_oauth_client` & `google_oauth_tokens` | Encrypted Vault (`encrypted_secrets`) | `internal/delivery/google_*.go` | `[Diisi Operator]` — kredensial OAuth2 untuk Drive & Sheets MTTD/MTTR. |
| `smtp_config` | Encrypted Vault (`encrypted_secrets`) | `internal/delivery/smtp.go` | `[Diisi Operator]` — JSON valid (`"useTls": true` huruf kecil, host, port, auth, `from`). |
| `telegram_bot_token` & `telegram_chat_id` | Encrypted Vault (`encrypted_secrets`) | `internal/delivery/telegram.go` | `[Diisi Operator]` — token bot & chat ID grup notifikasi SOC. |

## 5. Alur Data / Telemetri

![Alur kerja end-to-end pipeline Mecoptera](diagrams/mecoptera-pipeline.png)

### Urutan Protokol Eksekusi Pipeline (9 Step + Approval + Delivery)

1. **Intake & Antrean** (`POST /api/queue/enqueue`): Browser mengirimkan item alert (tunggal atau batch dari **Antrian** / **Wazuh Hit**), pilihan workspace (`asoc`/`soc`), mode (`reporting`/`repeating`), opsi repeating, target `gpuHostId`, serta optional AI preset/override. Baris baru dimasukkan ke `pipeline_runs` dengan status `queued` dan worker langsung dibangunkan via `Worker.Kick()`.
2. **Step 1 —** `parse_alert`: `ParseRawAlerts()` mem-parsing JSON tunggal, array, NDJSON, atau stream teks, mengekstrak `SrcIP`, `DstPort`, `Endpoint`, `HTTPStatus`, `UserAgent`, `Payload`, `FileHashes`, `CVEs`, dan `MitreIDs`, lalu melakukan deduplikasi dan mengembalikan ringkasan batch.
3. **Step 2 —** `enrich_intel`: `Enricher` memeriksa reputasi IP melalui Neuropetra Sidecar (`:8899`), AbuseIPDB, VirusTotal (hash file), serta NVD CVE. `RankAttackerIPs()` mengurutkan IP penyerang berdasarkan skor bahaya dan hit count agar IP paling berbahaya konsisten menempati posisi #1.
4. **Step 3 —** `classify_context`: `ClassifyBatch()` menentukan kategori alert (`attack`, `system`, `cve`), klasifikasi awal (`True Positive` / `False Positive`), dan mengunci `Severity` + `SeverityID` mengikuti level rule Wazuh. Jika tidak dalam mode dry-run/sandbox, telemetri IP publik disinkronkan dua arah ke Neuropetra Sidecar (`SyncIPTelemetry()`).
5. **Step 4 —** `iris_create`: Jika mode memerlukan pembuatan case baru dan `iris_case_id` masih kosong, `iris.Client.CreateCase()` membuat case di DFIR-IRIS lalu langsung menyinkronkan `severity_id` melalui `UpdateCaseMetadata()`. Jika user mengisi existing Case ID (misalnya pada mode Repeating) atau tahap IRIS dinonaktifkan, step dicatat eksplisit berstatus `skipped`. Setelah itu `actor.IndexCaseIndicators()` mengindeks seluruh source IP ke `case_indicators`.
6. **Step 5–7 —** `ai_stage_1`**,** `ai_stage_2`**,** `ai_stage_3`: `ai.Run3Stage()` mengambil slot semaphore pada `GPUScheduler` (dengan opsi failover GPU bila aktif). Stage 1 mengevaluasi ringkasan batch (`BuildStage1BatchDigest` `< 9KB`); Stage 2 menyusun laporan JSON terstruktur (`ReportJSONSchema`) dari 8 sample prioritas & Evidence Dossier `< 15KB`; Stage 3 melakukan audit & penyempurnaan CSIRT pada draft `<= 5000` karakter.
7. **Step 8 —** `guardrail_markdown`: `ComposeACADReport()` menggabungkan hasil AI Stage 3/2 (atau `BuildFallbackNarrative()` apabila AI gagal/dinonaktifkan) menjadi laporan Markdown 8 seksi dengan data faktual lengkap 100% tanpa pemendekan, lalu mencatat `aiSource` (`stage3`, `stage2`, atau `deterministic_fallback`).
8. **Step 9 —** `iris_update_summary`: Memperbarui description/summary, judul case, dan status pada DFIR-IRIS (atau dicatat `skipped` bila preset repeating tidak mengaktifkan update IRIS atau Case ID kosong).
9. **Gerbang Approval & Delivery:** Jika `RequireApproval` aktif (default `ASOC Reporting`), sistem menyimpan record ke `approvals` dan memindahkan status run ke `waiting_approval`. Jika tidak memerlukan approval (misalnya `SOC` atau mode Repeating *Markdown Saja*), `DeliverRun()` langsung dijalankan.

![Alur operasional Web UI Mecoptera](diagrams/mecoptera-web-usage.png)

### Kontrak Input Form & Mode Eksekusi

| Field / Parameter | Workspace ASOC | Workspace SOC | Aturan Validasi |
|---|---|---|---|
| `tenant` | Wajib dipilih sesuai daftar tenant konfigurasi | Opsional (`[]` di workspace SOC) | Menentukan `irisCustomerId`, folder Google Drive, dan penerima email klien. |
| `ticketNumber` | Diisi otomatis per tenant via `/api/counters/reserve` | Opsional / counter workspace | Mencegah tabrakan nomor tiket antar-analis yang bekerja paralel. |
| `irisCaseId` | Otomatis dari `iris_create` pada *Reporting*; **wajib diisi** saat preset *Update IRIS Existing* | Otomatis dari `iris_create` (`case_id_mode = auto_iris`) | Dinormalisasi oleh `iris.NormalizeCaseID()` (`#4151` → `4151`). |
| `mode` & `repeatOptions` | `reporting` atau `repeating` (default preset: `update_iris_existing`) | `reporting` (hasRepeating = `false`) | Opsi repeating mengontrol `createIrisCase`, `updateIrisSummary`, `requireApproval`, `sendEmailPdf`, `uploadGdoc`, `uploadRawAlert`, `appendSheet`, dan `notifyTelegram`. |
| `rawAlert` | Wajib diisi (JSON / NDJSON / multi-event) | Wajib diisi | Disimpan di `pipeline_runs.raw_alert`; draft form aktif dipersist ke IndexedDB browser (`draftsDb.ts`). |

## 6. Workflow Operasional & Core Engines

### Prosedur Web UI Lengkap

**Langkah 1 — Login & Pilih Workspace.** Buka `http://<mecoptera-host>:8788` dan masuk menggunakan akun Admin atau Analyst. Pilih workspace **ASOC** atau **SOC** di topbar sesuai jenis operasional, serta periksa indikator koneksi SSE dan status Sandbox di bar atas.

**Langkah 2 — Pra-cek Kesehatan Sistem (Admin).** Buka menu **Konsol & Health** untuk memastikan seluruh layanan eksternal (`Postgres`, `Gotenberg`, `Ollama A30/GTX`, `DFIR-IRIS`, `Google OAuth`, `SMTP`, `Telegram`) berstatus sehat. Jika diperlukan, tinjau preset model AI di **Pipeline Studio**.

**Langkah 3 — Siapkan & Kirim Alert di Antrian** (`Antrian` **atau** `Wazuh Hit`). Di halaman **Antrian**, pilih mode **Reporting** atau **Repeating** (kartu kuning otomatis memilih preset `update_iris_existing` dengan input IRIS Case ID langsung tampil). Gunakan auto-numbering atau tarik langsung grup alert dari menu **Wazuh Hit**, lalu tekan **Kirim ke Pipeline**.

**Langkah 4 — Pantau Eksekusi di Run Inspector Flowchart.** Klik kartu run pada antrean untuk membuka laci **Run Inspector** yang menampilkan diagram interaktif 9 step, gerbang Approval, dan 5 channel Delivery. Periksa apakah muncul **banner peringatan kuning** yang menandakan laporan jatuh ke `deterministic_fallback`.

**Langkah 5 — Perbaikan Cepat** (`Edit & Retry` **/** `Retry dari Node Ini`). Apabila salah satu node gagal atau output AI perlu disesuaikan, klik node terkait pada flowchart untuk menjalankan **Retry dari Node Ini** (tahap sebelumnya tetap memakai cache hasil sukses) atau **Edit & Retry** untuk mengubah prompt override sebelum menjalankan ulang.

**Langkah 6 — Tinjau di Approval Center** (`Approval`). Untuk run berstatus `waiting_approval`, buka menu **Approval**. Analis/Lead dapat melakukan *inline expand* pratinjau Markdown/PDF, memeriksa daftar IP (top-5 IP chip + tombol tampilkan semua), membuka link DFIR-IRIS Case secara langsung, menyunting klasifikasi/severity/Markdown inline, atau menekan **Approve**, **Deny** (dengan opsi revisi AI otomatis & Global Rejection Banner), maupun **Cancel Case (3FA)**.

**Langkah 7 — Verifikasi Delivery & Retry Channel.** Setelah disetujui, pantau status kelima channel delivery di **Run Inspector** atau kartu **Approval**/**Riwayat**. Jika salah satu channel gagal (misalnya `email_smtp`), perbaiki konfigurasi terkait lalu klik **Retry** langsung pada channel tersebut tanpa mengulang pipeline AI dan tanpa risiko mengirim ulang email yang sudah sukses.

**Langkah 8 — Investigasi Lintas Case, Riwayat & Pembersihan.** Gunakan **Riwayat** untuk mengunduh PDF *Restricted* atau DOCX dan melihat log historis. Gunakan **Cari Actor** untuk melacak IP penyerang (mendukung multi-IP serta filter *Tidak ada di Diptera*). Gunakan tombol tutup/hapus pada kartu antrean selesai untuk membersihkan tampilan antrean secara non-destruktif (`queue_dismissed_at`), atau kembalikan draft ke form bila dibatalkan.

### Katalog Fitur

| Fitur | Cara pakai | Perilaku / hasil |
|---|---|---|
| Workspace Switcher (`ASOC`/`SOC`) | Dropdown topbar | Mengisolasi counter, profil tenant, endpoint DFIR-IRIS, dan default channel delivery. |
| Mode Repeating | Toggle mode pada form Antrian | Kartu berwarna kuning; default ke `update_iris_existing` dengan validasi wajib IRIS Case ID; batal mengembalikan draft ke form. |
| Shared Counter | Otomatis / tombol Sinkron | `POST /api/counters/reserve` menjaga nomor tiket & Case ID tetap unik lintas analis. |
| Run Inspector Flowchart | Klik run di Antrian / Riwayat | Visualisasi status tiap node (Phase 1, AI 3-Stage, Approval, Delivery) + **Edit & Retry** / **Retry dari Node Ini**. |
| Banner `deterministic_fallback` | Otomatis saat AI fallback | Peringatan kuning eksplisit di Run Inspector & Approval jika laporan tidak berasal dari output valid AI Stage 2/3. |
| Approval Inline & 3FA Cancel | Halaman Approval | Edit teks laporan/klasifikasi/severity sebelum kirim, tautan IRIS langsung, serta Cancel/Delete/Purge dengan frasa konfirmasi 3FA. |
| Delivery Retry & Telegram Sync | Tombol Retry pada channel gagal | Mengulang hanya channel gagal; `RetryChannel()` otomatis mengirim notifikasi Telegram pembaruan setelah semua channel tuntas. |
| Wazuh Hit | Menu Wazuh Hit | Kueri langsung ke Wazuh Indexer dan promosi alert menjadi job `pipeline_runs`. |
| Cari Actor | Menu Cari Actor | Pencarian IP tunggal, subnet `/24`, atau daftar multi-IP lengkap dengan filter IP yang belum pernah tercatat di Diptera/Mecoptera. |
| Pipeline Studio | Menu Pipeline Studio (Admin) | Manajemen GPU host, AI Preset CRUD (bebas hardcode), prompt templates + versioning + preview PDF, toggle stage, dan Encrypted Vault. |
| Konsol & Health | Menu Konsol & Health | Health Matrix aktif semua integrasi, ring buffer log tanpa rahasia, dan trigger pruning retensi manual. |
| Tera-Chan / Femme Soule Streak | Halaman Statistik & Topbar | Pelacakan aktivitas harian analis (`user_activity_days` & `user_streak_stats`) dengan komponen maskot interaktif. |

## 7. Integrasi Sistem (DFIR-IRIS v2/v3 / Ollama / Neuropetra / Wazuh / Google / SMTP / Telegram)

### DFIR-IRIS v2 & v3 (Auto-Detect & Kompatibilitas)

Modul `internal/iris/client.go` mendukung kedua generasi API DFIR-IRIS secara transparan per workspace (`asoc` / `soc`) dengan cache deteksi versi selama 5 menit (`versionCacheTTL`):

- **Deteksi Versi Otomatis** (`ProbeConnection`): Menguji endpoint `/api/v2/...` (IRIS v3) dan fallback ke `/manage/...` / `/case/...` (IRIS v2).
- **Sanitasi & Normalisasi:** API key dibersihkan dari spasi/karakter kontrol sebelum header otorisasi dikirim; input Case ID dinormalisasi via `NormalizeCaseID()` (`#4151` → `4151`).
- **Immediate Severity Sync:** Karena endpoint pembuatan case DFIR-IRIS men-set default `severity_id = 4` (*Low*), `Worker` segera memanggil `UpdateCaseMetadata()` tepat setelah `CreateCase()` apabila `caseCtx.SeverityID` berbeda dari `4`.
- **Audit Step Skipped:** Ketika pembuatan case atau update summary dilewati (misalnya Case ID sudah diisi operator atau fitur dimatikan), step `iris_create` dan `iris_update_summary` tetap dicatat ke `pipeline_step_logs` dengan status `skipped` beserta alasannya.

> **Penting — Bug Upstream DFIR-IRIS v3** (`v3.0.0-beta.1`): Endpoint `PUT /api/v2/cases/<id>` pada IRIS `v3.0.0-beta.1` memperbarui kolom `cases.description` di database IRIS, tetapi **tidak meng-invalidate snapshot Yjs** `CollabDoc` (`case-summary:<id>`). Akibatnya, jika sebuah case **pernah dibuka di web UI IRIS v3** sebelum update summary dikirim (misalnya pada Mode Repeating, Edit Inline, atau Revisi AI), perubahan summary mungkin belum terlihat pada editor kolaboratif web UI IRIS v3 meskipun server mengembalikan HTTP `200 OK`. Tim operasional perlu mempertimbangkan workaround atau upgrade versi IRIS v3 apabila kendala ini memengaruhi alur kerja.

### Ollama Multi-GPU (A30 & GTX)

- **Bebas Hardcode Model:** Seluruh model AI Stage 1–3 dipilih dinamis melalui Pipeline Studio (`/api/gpus/{id}/models` → Ollama `/api/tags`). `seed.go` dan `worker.go` membiarkan model default kosong (`""`) hingga dipilih operator dan tidak menimpa preset yang sudah ada.
- **Structured Output & Sampling Standar Alpha:** Stage 2 dan Stage 3 selalu memaksa parameter `format` memakai `ReportJSONSchema()`, sampling default (`top_p=0.9`, `top_k=20`, `min_p=0.05`, `repeat_penalty=1.05`, `keep_alive="0"` agar VRAM langsung dilepas setelah inferensi), serta menaikkan `num_predict` minimal ke `8192` apabila `think=true`.
- **JSON Recovery & Parser Toleran:** `ollama.go` mengekstrak JSON dari blok markdown/teks dan menerapkan `repairTruncatedJSON()` bila output terpotong, sementara composer mendukung format objek `verdict` bersarang maupun datar (*flat*) dari model seperti Gemma-4.

### Neuropetra Sidecar, Wazuh Indexer, Gotenberg & Channel Delivery

1. **Neuropetra Sidecar** (`:8899`**) & Threat Intel**: `enrich.Enricher` melakukan lookup cache IP, fallback ke AbuseIPDB / VirusTotal / NVD CVE, serta mengirim pembaruan telemetri serangan dua arah (`SyncIPTelemetry()`).
2. **Wazuh Indexer:** `wazuh.Client` menjalankan kueri terautentikasi dengan opsi `WAZUH_VERIFY_TLS` untuk fitur **Wazuh Hit**.
3. **Gotenberg 8** (`:3000`): Menerima multipart `index.html`, `header.html`, `footer.html` untuk merender PDF laporan resmi secara lokal di jaringan internal Compose.
4. **Google OAuth2, Drive & Sheets:** Menggunakan token OAuth2 di Vault untuk mengunggah laporan (GDoc/PDF/DOCX) dan raw JSON ke folder per-tenant atau folder default workspace, serta menulis log baris ke Google Sheets MTTD/MTTR dengan dukungan sync header otomatis.
5. **SMTP TLS** (`smtp.example.com:465`) & Telegram Bot**: Email PDF klien hanya dikirim untuk insiden berklasifikasi **True Positive** (non-TP dicatat `skipped`). `telegram_notif` selalu ditempatkan di urutan paling akhir setelah `email_smtp`.

## 8. Standar Format Data / Laporan (ASOC IoC)

### Input Raw Alert & Deduplikasi

`ParseRawAlerts()` menerima JSON objek tunggal, JSON array, NDJSON per baris, maupun object/array berdempet, lalu melakukan deduplikasi untuk menghindari pembengkakan tabel laporan.

Contoh payload sintetis yang aman untuk dokumentasi (menggunakan blok IP dokumentasi RFC 5737 `203.0.113.0/24`):

```json
{"id":"doc-sample-001","timestamp":"2026-12-16T01:00:00Z","rule":{"id":"31104","level":10,"description":"Documentation example web probe"},"agent":{"name":"web-gateway-doc"},"data":{"srcip":"203.0.113.10","url":"/docs-example","status":"404"}}
```

### Struktur Laporan 8 Seksi & Tata Letak PDF

`ComposeACADReport()` merangkai laporan CSIRT menjadi 8 seksi terstruktur dengan aturan ketat:

1. **Data Faktual 100% Utuh:** Seluruh IP, Port, URL/Endpoint, Payload, File Hash, dan CVE pada tabel IoA, IoC, dan Kronologi ditampilkan **100% lengkap tanpa singkatan atau defang**, ter-deduplikasi dengan hit count `(Nx)`, dan item `> 3` dipisah dengan `<br>` per baris. Pemadatan hanya diterapkan pada prompt yang dikirim ke AI.
2. **CSS PDF** (`internal/delivery/pdf_template.go`):
   - Seluruh tabel utama (`ioa-table`, `ioc-table`, `detail-table`, `conclusion-table`, `chronology-table`) menggunakan `table-layout: fixed` agar lebar kolom terkunci stabil di Gotenberg/Chromium.
   - Rasio kolom `ioa-table`: `17% / 57% / 26%`; `detail-table`: `24% / 76%`; `chronology-table`: `17% / 14% / 13% / 9% / 47%`.
   - Elemen `td code` menerapkan `overflow-wrap: anywhere` dan `word-break: break-all` agar URL atau payload panjang tidak mendorong lebar tabel.
   - Baris panjang pada `detail-table`, `ioa-table`, dan `chronology-table` memakai `page-break-inside: auto` agar pemotongan halaman berjalan halus tanpa ruang kosong besar.
   - Footer PDF menampilkan klasifikasi tetap `ACAD CSIRT — Dokumen Rahasia Restricted` di kiri dan nomor halaman `Halaman X dari Y` di kanan.

### Penomoran Otomatis (`workspace_counters`)

Penomoran tiket per tenant dan Case ID global dikelola secara atomik di PostgreSQL melalui `POST /api/counters/reserve` dan `POST /api/counters/sync`, dengan fungsi kenaikan angka terakhir yang mempertahankan zero-padding dan prefix. Nilai manual yang dimasukkan analis diperbarui sebagai acuan baru saat submission berhasil.

## 9. Otomatisasi & Feeds

### Otomatisasi yang Diimplementasikan di Backend

- **Dispatcher Antrean & Recovery Lease** (`pipeline.Worker`): Tick per 1 detik (`drainQueue` hingga 8 goroutine paralel per siklus) plus `Kick()` instan saat enqueue, disertai pemulihan lease kedaluwarsa (`lease_expires_at < NOW()`) setiap 60 detik oleh `recoverExpiredLeases()`.
- **Approval Deadline Scheduler** (`approval.DeadlineScheduler`): Memantau tenggat approval (`deadline_at`) dan memicu peringatan/notifikasi Telegram operasional saat mendekati atau melewati batas waktu.
- **Retention Pruner** (`retention.Pruner`): Berjalan tiap 6 jam untuk memangkas payload berat pada `pipeline_step_logs` (`input_redacted_json`, `prompt_sent`, `raw_output`), menghapus `history_raw_logs` kedaluwarsa, serta membersihkan `sessions` kedaluwarsa tanpa menyentuh `audit_logs`.
- **Pengindeksan Indikator IP** (`actor.IndexCaseIndicators`): Otomatis mencatat seluruh source IP dan subnet `/24` pada setiap eksekusi pipeline untuk mempercepat pencarian **Cari Actor**.
- **GPU Auto-Failover & Console Ring Buffer:** Pengalihan host GPU otomatis jika diaktifkan pada `gpu_hosts`, dan pencatatan telemetri operasional tanpa membocorkan rahasia.

### Yang Bukan Fitur Mecoptera

Mecoptera adalah platform orkestrasi analisis, pelaporan, dan ticketing CSIRT — **bukan** mesin active response firewall/WAF, bukan agen endpoint (EDR), dan tidak melakukan pemblokiran IP otomatis di perangkat jaringan klien. Tindakan mitigasi teknis pada aset target tetap dieksekusi oleh tim operasional atau klien berdasarkan rekomendasi laporan.

### Builder Dokumentasi Lokal

Jalankan builder lokal setelah ketiga file PNG diagram Mermaid tersedia di `docs/diagrams/`:

```text
python3 scripts/build_docs.py --source docs/TECHNICAL.md --diagram-dir docs/diagrams --output docs/TECHNICAL.docx
```

Builder memakai `python-docx` dan `Pillow`, memverifikasi keberadaan dan header PNG seluruh diagram wajib (`mecoptera-deployment.png`, `mecoptera-pipeline.png`, `mecoptera-web-usage.png`), menulis ke file sementara terlebih dahulu, memvalidasi hasil buka-ulang DOCX, lalu mengganti file target secara atomik. Builder tidak memanggil Google API kecuali flag `--sync` diberikan secara eksplisit.

## 10. Maintenance & Retensi Data

### Kebijakan Retensi & Pemeliharaan PostgreSQL

| Data / Artefak | Mekanisme Retensi / Penyimpanan | Dampak Pemeliharaan |
|---|---|---|
| `pipeline_step_logs` (payload prompt/output) | Dipangkas otomatis oleh `retention.Pruner` setelah `retention_days` (default 30 hari, rentang 1–3650) | Mengosongkan `prompt_sent`, `raw_output`, `input_redacted_json` dan mengisi `payload_pruned_at`, sambil menjaga metadata durasi/status/model tetap utuh. |
| `history_raw_logs` & `sessions` | Dihapus otomatis setelah `expires_at < NOW()` | Menjaga ukuran volume `diptera_v3_pgdata` tetap terkendali. |
| `audit_logs` | Permanen (tidak pernah dipangkas pruner) | Menjamin jejak audit perubahan konfigurasi, 3FA cancel/purge, dan keputusan approval tetap tersedia. |
| Draft Browser (`draftsDb.ts`) | IndexedDB lokal di browser analis | Menyimpan draft form yang belum dikirim agar tidak hilang saat refresh; hapus site data browser menghapus draft lokal ini tanpa memengaruhi data server. |
| Konfigurasi Studio | `/api/studio/export` & `/api/studio/import` | Ekspor/impor JSON konfigurasi GPU, preset, workspace profile, dan template prompt (di luar rahasia Vault plaintext). |

### Optimasi Performa & Budget Konteks AI

Untuk menjaga latensi inferensi AI tetap stabil di GPU A30/GTX sekaligus menjaga akurasi laporan:
- **AI Stage 1:** Menerima ringkasan batch terkompaksi (`BuildStage1BatchDigest`) dengan batas `< 9KB`.
- **AI Stage 2:** Menerima maksimal 8 sample alert prioritas dan Evidence Dossier padat (`BuildCompactEvidenceDossier`) `< 15KB`.
- **AI Stage 3:** Menerima draft laporan terikat (`prepareStage3DraftInput`) maksimal `5000` karakter.
- **Caching PDF per Run:** Dalam satu eksekusi `DeliverRunChannels()` atau `RetryChannel()`, `ensurePDF()` me-render PDF via Gotenberg maksimal satu kali (`cachedPDF`) meskipun dipakai baik untuk arsip Drive maupun lampiran `email_smtp`.

## 11. Error Handling, Rate Limiting & Recovery

### Klasifikasi Error & Pemulihan

| Kondisi / Status | Penyebab Umum | Mekanisme Recovery Operator |
|---|---|---|
| `parse_alert` failed | Input kosong atau tidak mengandung struktur event/JSON yang valid | Perbaiki payload di form atau gunakan **Edit & Retry** di Run Inspector. |
| `enrich_intel` error | Neuropetra Sidecar `:8899` atau API eksternal tidak terjangkau | Cek status di **Konsol & Health**; dapat dilewati sementara di Studio atau ulangi lewat **Retry dari Node Ini**. |
| `iris_create` / `iris_update_summary` failed | API key IRIS salah, koneksi HTTPS putus, atau Case ID tidak ditemukan | Perbarui API key di Encrypted Vault (sanitasi spasi otomatis), uji di Pengaturan, lalu **Retry dari Node Ini**. |
| `ai_stage_*` timeout / failed | Model Ollama belum ditarik, VRAM penuh, atau JSON terpotong | Cek `/api/gpus/{id}/models`, aktifkan auto-failover GPU, atau gunakan **Retry dari Node Ini** pada node Stage 1/2/3. |
| `deterministic_fallback` warning | Output AI Stage 2/3 gagal parse JSON meski setelah `repairTruncatedJSON` | Banner kuning tampil di Run Inspector & Approval; jalankan **Retry dari Node Ini** pada Stage 2/3 atau periksa parameter `numCtx`/`numPredict`. |
| `delivery_partial_failed` | Salah satu channel (misalnya `email_smtp` atau `gdoc_drive`) gagal | Periksa pesan error di channel terkait (untuk `smtp_config`, pastikan JSON valid dan `"useTls": true`), lalu klik tombol **Retry** pada channel yang gagal saja. |
| `ErrAlreadySent` | Percobaan retry pada `email_smtp` yang sudah berstatus `sent` | Proteksi anti-double-send memblokir pengiriman duplikat ke klien secara otomatis. |
| HTTP `409` / `429` | Konflik state approval atau batas percobaan login gagal terlampaui | Muat ulang status approval terbaru atau tunggu jendela rate-limit login berakhir. |

### Failsafe Antrean, Sinkronisasi Telegram & Pembatalan Aktif

- **Queue Failsafe** (`HaltOnFailure`): Ketika aktif, kegagalan sebuah `pipeline_run` otomatis menghentikan klaim antrean berikutnya (`Halted = true`) dan mencatat tiket/alasan pemicu sehingga error konfigurasi massal (seperti API key kedaluwarsa) tidak membakar seluruh antrean. Operator memulihkan dengan memperbaiki akar masalah lalu menekan **Resume Antrean**.
- **Sinkronisasi Telegram Gagal → Retry:** Karena `telegram_notif` selalu berjalan terakhir setelah `email_smtp`, kegagalan channel sebelumnya menghasilkan notifikasi `⚠️ [DELIVERY GAGAL / PARSIAL]` yang merinci channel gagal dan pesan errornya. Ketika operator menjalankan **Retry** hingga semua channel berhasil, `RetryChannel()` otomatis mengirim pesan Telegram `✅ Pembaruan Retry` bahwa seluruh tahapan delivery (termasuk email) telah selesai.
- **Pembatalan Aktif** (`CancelActiveRun`): Menghentikan paksa goroutine context (`context.CancelFunc`) eksekusi Ollama/IRIS/Delivery yang sedang berjalan ketika run dibatalkan atau dihapus lewat 3FA.

## 12. Deployment, Jaringan & Troubleshooting

### Build, Pengujian & Menjalankan Mecoptera

```text
go test ./...
npm --prefix web run build
node --test test/documentation.test.js
python3 scripts/build_docs.py --source docs/TECHNICAL.md --diagram-dir docs/diagrams --output docs/TECHNICAL.docx
docker compose -f docker-compose.parallel.yml up -d --build
```

Untuk deployment produksi paralel pada VM `<operator>@<vm-host>` (path `/opt/Mecoptera`) yang tidak dapat melakukan resolve DNS ke `github.com` dan menggunakan Snap Docker, gunakan mekanisme `git bundle`:

```text
git -C /path/to/Mecoptera bundle create /tmp/v3-update.bundle <old_sha>..main
scp /tmp/v3-update.bundle <operator>@<vm-host>:/tmp/
rm -f /tmp/v3-update.bundle
ssh <operator>@<vm-host> "cd /opt/Mecoptera && git fetch /tmp/v3-update.bundle main && git merge --ff-only FETCH_HEAD && rm -f /tmp/v3-update.bundle && sudo /snap/bin/docker compose -f docker-compose.parallel.yml up -d --build diptera-v3"
```

Pastikan `http://<mecoptera-host>:8788/healthz` mengembalikan `200 OK` dengan `{"db":"connected","ok":true,"sandboxMode":false,"service":"mecoptera"}`.

### Checklist Topologi

1. Verifikasi `/healthz` pada `http://<mecoptera-host>:8788/healthz` mengembalikan `ok: true` dan `db: connected`.
2. Buka **Konsol & Health** sebagai Admin dan jalankan uji konektivitas **Health Matrix**.
3. Pastikan container `diptera-v3-gotenberg` aktif pada network Compose yang sama (`http://gotenberg:3000`).
4. Pastikan Ollama A30 (`http://<ollama-primary>:11434`) dan GTX (`http://<ollama-secondary>:11434`) dapat dijangkau dari container `diptera-v3-standalone` dan model terpasang pada AI Preset Studio.
5. Pastikan DFIR-IRIS ASOC (`https://<dfir-iris-asoc-host>`) dan SOC (`https://<dfir-iris-soc-host>`) merespons probe API key tanpa karakter whitespace/newline.
6. Verifikasi konektivitas ke `smtp.example.com:465` dan pastikan `smtp_config` di Vault memakai JSON valid (`"useTls": true` dan field `password` terisi).
7. Pastikan Google OAuth2 dalam status terhubung apabila fitur Drive/Sheets diaktifkan pada workspace ASOC.
8. Pastikan volume `diptera_v3_pgdata` dipertahankan dengan `name: diptera-v3` pada `docker-compose.parallel.yml` agar pembaruan kode tidak kehilangan database.

### Gejala dan Diagnosis

| Gejala | Pemeriksaan | Tindakan |
|---|---|---|
| Mecoptera `:8788` tidak merespons | Status container `diptera-v3-standalone`, `docker compose ps`, log startup | Periksa koneksi PostgreSQL `diptera-v3-postgres` dan variabel wajib `DIPTERA_MASTER_KEY` / `POSTGRES_PASSWORD`. |
| Laporan jatuh ke `deterministic_fallback` | Log step `ai_stage_2`/`ai_stage_3` dan model terpilih di Preset | Pastikan model sudah dipilih di Pipeline Studio (tidak kosong), cek `numCtx`/`numPredict`, lalu **Retry dari Node Ini**. |
| Update summary tidak tampak di web UI IRIS v3 | Versi server DFIR-IRIS (`v3.0.0-beta.1`) & status HTTP `200 OK` | Bug upstream Yjs `CollabDoc` (`case-summary:<id>`) pada IRIS v3 beta bila case sudah pernah dibuka di browser; cek database/API atau lakukan workaround sisi IRIS. |
| Email klien gagal pada `email_smtp` | Pesan error di channel delivery & payload `smtp_config` Vault | Perbaiki sintaks JSON (`"useTls": true` huruf kecil, lengkapi `password`), lalu klik **Retry** pada channel `email_smtp`. |
| Notifikasi Telegram tidak terkirim | Status channel `telegram_notif` & koneksi Bot API | Cek `telegram_bot_token`/`telegram_chat_id` di Vault, lalu **Retry** channel `telegram_notif`. |
| Antrean berhenti memproses job baru | Banner Queue Halted di halaman Antrian | Periksa penyebab run gagal terakhir di Run Inspector, perbaiki konfigurasi, lalu tekan **Resume**. |
| Tabel PDF melebar atau terpotong | Template CSS di `pdf_template.go` & status `diptera-v3-gotenberg` | Pastikan image `diptera-v3-standalone` memuat versi `table-layout: fixed` & `td code` wrap terbaru, lalu restart Gotenberg jika timeout. |

> **Gate publikasi:** source Markdown, ketiga PNG diagram Mermaid, visual infografis `mecoptera-pipeline-visual.png`, `node --test test/documentation.test.js`, `go test ./...`, build `docs/TECHNICAL.docx`, validasi paket OOXML, serta inspeksi visual melalui renderer LibreOffice wajib lulus sebelum dokumen dibagikan.
