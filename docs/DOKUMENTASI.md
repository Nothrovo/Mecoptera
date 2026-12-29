# Dokumentasi Mecoptera — Cara Kerja, Fitur & Referensi Teknis

Dokumen ini merupakan panduan menyeluruh **cara kerja, arsitektur, fitur, alur operasional, keamanan, API, dan troubleshooting** untuk platform **Mecoptera** (sebelumnya *Diptera v3 Standalone*, branch aktif `dev/hetshi-time`).

> - Untuk rangkuman optimasi performa detail, lihat [OPTIMIZATION_SUMMARY.md](OPTIMIZATION_SUMMARY.md).
> - Untuk kontrak struktur JSON & panduan integrasi API intake eksternal, lihat [JSON_API_CONTRACT.md](JSON_API_CONTRACT.md).
> - Untuk arsitektur & system design integrasi pull-based dari `dashboard-wazuh-alert-grouping` (`main` · Export API `/api/v1/export/*`) ke Mecoptera, lihat [SYSTEM_DESIGN_DASHBOARD_INTEGRATION.md](SYSTEM_DESIGN_DASHBOARD_INTEGRATION.md).
> - Untuk rencana desain backend singkat & gambar diagram 6 Bento Blocks, lihat [BACKEND_DESIGN_PLAN_DEDUP.md](BACKEND_DESIGN_PLAN_DEDUP.md).
> - Untuk dokumen formal SOC Lab 12-bab beserta output `.docx`, lihat [TECHNICAL.md](TECHNICAL.md) dan [TECHNICAL.docx](TECHNICAL.docx).
> - Untuk prosedur cutover v3, lihat [V3_CUTOVER_RUNBOOK.md](V3_CUTOVER_RUNBOOK.md).

---

## 1. Ringkasan & Arsitektur Sistem

**Mecoptera** adalah platform orkestrasi operasi keamanan (*standalone*) untuk tim **SOC / ASOC / POC** yang menggantikan ketergantungan pada workflow n8n eksternal. Seluruh intake alert, enrichment threat intel, penalaran AI 3-tahap, sinkronisasi DFIR-IRIS, approval manusia, pembuatan laporan PDF/DOCX, pengiriman email/Drive/Sheets/Telegram, hingga audit trail dijalankan dari satu layanan terpadu.

| Komponen | Teknologi / Peran |
| :--- | :--- |
| **Backend Server** | **Go 1.26** (`cmd/diptera/main.go`, router `chi`) — REST API, SSE Hub, Worker antrean PostgreSQL, GPU Scheduler, Approval Service, Deadline Scheduler, Delivery Orchestrator, dan Retention Pruner. |
| **Frontend (SPA)** | **React 19 + TypeScript + Vite 6 + Tailwind v4** (`web/src/`), dibundel ke static assets dan disajikan langsung oleh server Go (`STATIC_DIR`). |
| **Database Multi-DB** | **PostgreSQL 16** (migrasi `001`–`013`): mendukung mode single-DB maupun mode terpisah **Shared Multi-DB** (`diptera_core`, `diptera_asoc`, `diptera_soc`, `diptera_poc`) yang juga berbagi sumber kebenaran dengan **Diptera**. |
| **PDF Renderer** | **Gotenberg 8** (Chromium headless) — mengonversi laporan HTML/CSS terstruktur menjadi PDF. |
| **AI Engine** | **Ollama Multi-GPU** (mis. profil **A30** / **GTX**) dengan pemilihan model dinamis dari `/api/tags`. |
| **Encrypted Vault** | **AES-256-GCM** (`enc:v1:`) di tabel `encrypted_secrets` dengan master key `MECOPTERA_MASTER_KEY` / `DIPTERA_MASTER_KEY`. |
| **Integrasi Eksternal** | **DFIR-IRIS** (auto-detect v2 & v3), **Wazuh Indexer**, **Neuroptera Sidecar (`:8899`)**, **AbuseIPDB**, **VirusTotal**, **NVD CVE**, **Google Drive & Sheets (OAuth2)**, **SMTP TLS**, dan **Telegram Bot API**. |

```text
                           ┌─────────────────────────────────────────┐
                           │         Browser Analis (SPA)            │
                           │  React 19 + Tailwind v4 + SSE + Canvas  │
                           └────────────────────┬────────────────────┘
                                                │ HTTP + Gzip + SSE (/api/v3/events)
                                                ▼
┌──────────────────────┐   ┌─────────────────────────────────────────┐   ┌─────────────────────┐
│    PostgreSQL 16     │◄─►│       Mecoptera Go Server (:8788)       │──►│     Gotenberg 8     │
│ core / asoc / soc /  │   │  API + Worker + Heartbeat + Scheduler   │   │  HTML -> PDF Engine │
│         poc          │   │       + Encrypted Vault + Audit         │   └─────────────────────┘
└──────────────────────┘   └──┬────────────┬──────────┬───────────┬──┘
                              │            │          │           │
                              ▼            ▼          ▼           ▼
                     ┌──────────────┐ ┌─────────┐ ┌────────┐ ┌───────────────────────────┐
                     │  Ollama GPU  │ │DFIR-IRIS│ │ Wazuh/ │ │ Delivery Fan-Out:         │
                     │  A30 / GTX   │ │ v2 / v3 │ │Sidecar │ │ IRIS Close, GDoc, Raw     │
                     └──────────────┘ └─────────┘ └────────┘ │ JSON, Sheets MTTD, SMTP,  │
                                                             │ Telegram (Selalu Akhir)   │
                                                             └───────────────────────────┘
```

### Arsitektur Shared Multi-DB (`internal/db/router.go`)
Ketika environment database split diaktifkan (`PGDATABASE_CORE`, `PGDATABASE_ASOC`, `PGDATABASE_SOC`, `PGDATABASE_POC`):
- **`diptera_core`**: menyimpan data global lintas workspace (pengguna `users`, sesi `sessions`, `audit_logs`, konfigurasi `workspace_profiles`, `gpu_hosts`, `pipeline_configs`, `encrypted_secrets`, `prompt_templates`, `recommendation_library`).
- **`diptera_asoc`**, **`diptera_soc`**, **`diptera_poc`**: mengisolasi data operasional masing-masing workspace (`pipeline_runs`, `pipeline_step_logs`, `approvals`, `rejections`, `history_entries`, `delivery_channel_states`, `case_indicators`, `manual_email_dispatches`).
- Kolom `source_engine` (migrasi `011`) menandai apakah case berasal dari **`mecoptera`** atau **`diptera`**, sehingga analis di kedua aplikasi dapat melihat antrean/riwayat/approval yang sama secara sinkron.

---

## 2. Tiga Workspace Terisolasi (`ASOC`, `SOC`, `POC`)

Pemilih workspace di Topbar memisahkan tenant, counter penomoran tiket, koneksi DFIR-IRIS, folder Google Drive, serta spreadsheet MTTD:

| Workspace | Karakteristik & Target Delivery |
| :--- | :--- |
| **ASOC** | Multi-tenant akademik/organisasi. Mendukung penuh **DFIR-IRIS ASOC**, **Approval Gate**, **Google Doc**, **Raw Alert JSON**, **Google Sheets MTTD** (default 7 kolom `A:G`, format `DD/MM/YYYY`), **Email SMTP PDF**, dan **Telegram**. |
| **SOC** | Mode operasional internal/SOC. Fokus pada **DFIR-IRIS SOC**, **Approval Gate**, **Email SMTP** (untuk TP), dan **Telegram** (untuk non-TP). Channel Google Drive & Sheets otomatis dilewati. |
| **POC** | Workspace terisolasi untuk *Proof of Concept* / calon klien. Memiliki tenant, counter tiket, koneksi DFIR-IRIS, folder Drive, dan spreadsheet MTTD yang terpisah dari ASOC (while sharing Wazuh Indexer jika dikonfigurasi sama). |

---

## 3. Cara Kerja Pipeline End-to-End

### 3.1 Alur 10-Node (`parse_alert` → `Approval Gate` → `Delivery Fan-Out`)

```mermaid
flowchart TD
    A(["Intake: Antrian / Wazuh Hit"]) --> B["1. Parse & Dedup (parse_alert)"]
    B --> C["2. Enrich Intel (enrich_intel)<br/>Neuroptera :8899 / AbuseIPDB / VT / CVE"]
    C --> D["3. Classify & Rank IP (classify_context)<br/>TP/FP, Severity Wazuh Terkunci, Origin IP"]
    D --> E["4. Create IRIS (iris_create)<br/>Auto-detect v2/v3 atau Skip (mode Repeating)"]
    E --> F["5. AI Stage 1 (ai_stage_1)<br/>Analisis Threat Intent dari Batch Digest"]
    F --> G["6. AI Stage 2 (ai_stage_2)<br/>Sintesis ReportJSONSchema + Bukti Dossier"]
    G --> H["7. AI Stage 3 (ai_stage_3)<br/>Auditor & Penyempurnaan CSIRT"]
    H --> I["8. Compose MD (guardrail_markdown)<br/>Laporan 8 Seksi CSIRT + Data Asli Utuh"]
    I --> J["9. Update IRIS (iris_update_summary)<br/>Sinkron Summary, Judul & status_id"]
    J --> K{"10. Approval Gate Aktif?"}
    K -- "Ya" --> L["Review Analis<br/>Edit / Revisi AI / TP-FP / Approve / Reject / Cancel 3FA"]
    K -- "Tidak" --> M["Delivery Fan-Out"]
    L -- "Approve" --> M
    L -. "Retry dari Node Ini" .-> F
    M --> N["IRIS Close → PDF Gotenberg → Email SMTP (khusus TP) → Google Doc → Raw Alert JSON → Google Sheets MTTD → Telegram"]
```

### 3.2 Penjelasan Tahapan Utama
1. **Parse & Dedup (`parse_alert`)**: mem-parsing JSON/raw log Wazuh, mengekstrak `source IP`, `target IP`, `dstport`, akun, path/URI, hash file, CVE, serta menormalisasi timestamp ke **WIB (UTC+7)**.
2. **Enrich Intel (`enrich_intel`)**: memperkaya IP publik (skor AbuseIPDB, geolokasi, ASN, CDN edge), hash file (VirusTotal), dan CVE (NVD/CVSS), serta menyinkronkan telemetri ke sidecar Neuroptera (`:8899`).
3. **Classify & Rank IP (`classify_context`)**:
   - Memeringkat IP berdasarkan skor risiko dan jumlah hit.
   - Mengklasifikasikan asal alamat (`loopback`, `private`, `masked_internal`, `same_subnet`, `external`).
   - Menentukan profil serangan menggunakan katalog **18 profil brute-force/layanan** (`wordpress`, `cpanel`, `roundcube`, `zimbra`, `moodle`, `ojs`, `ssh`, `ftp`, `rdp`, `mail`, `database`, dll.) sehingga kronologi dan rekomendasi menyesuaikan isi log (tidak hanya HTTP).
   - **Mengunci severity sesuai alert Wazuh** agar AI tidak menurunkan atau menaikkan level tanpa persetujuan analis.
4. **Create DFIR-IRIS (`iris_create`)**: membuat case baru (auto-detect API v2 `/manage/...` vs v3 `/api/v2/cases/...`) dan menyinkronkan `severity_id`. Dilewati (`skipped`) pada mode **Repeating** yang menautkan ke case yang sudah ada.
5. **AI 3-Tahap (`ai_stage_1`, `ai_stage_2`, `ai_stage_3`)**:
   - **Stage 1**: pemetaan profil aktor, motif operasional, metodologi, endpoint target, dan seeding rekomendasi.
   - **Stage 2**: sintesis laporan terstruktur berbasis `ReportJSONSchema` dari Evidence Dossier.
   - **Stage 3**: audit konsistensi, keutuhan raw IP/URL/port/hash, dan kualitas bahasa CSIRT.
   - Jika output AI tidak valid, sistem otomatis jatuh ke `deterministic_fallback` dan menampilkan banner peringatan di UI.
6. **Compose & Guardrail (`guardrail_markdown`)**: merakit laporan **8 seksi standar ACAD CSIRT** (Header/Metadata, Ringkasan 5W+1H, Detail Alert, Kronologi, IoA/IoC, Analisis Teknis, CIA Triad, Rekomendasi, dan Kesimpulan).
7. **Update IRIS (`iris_update_summary`)**: memperbarui summary markdown, judul `[SEVERITY] ...`, dan `status_id` klasifikasi di DFIR-IRIS.
8. **Approval Gate**: menyimpan draft ke `approvals` lengkap dengan deadline (default **18:00 WIB**). `DeadlineScheduler` memindahkan approval `pending` yang melewati batas waktu ke tab **Kedaluwarsa** (`expired`).
9. **Delivery Fan-Out Idempoten**: menjalankan seluruh channel dengan `IdempotencyKey` (SHA-256) dan guard `ErrAlreadySent` khusus `email_smtp` agar tidak terjadi double-send:
   - **`iris_closed`**: menutup case di DFIR-IRIS (`status_id = 3` untuk TP, `1` untuk FP).
   - **`pdf_gotenberg`**: merender PDF melalui Gotenberg (hasil di-cache untuk lampiran email & preview).
   - **`email_smtp`**: mengirim email HTML + lampiran PDF ke penerima tenant (**otomatis `skipped` untuk non-TP / False Positive**).
   - **`gdoc_drive`**: mengunggah laporan sebagai Google Doc ke folder Drive tenant/default (memperbarui file yang sama bila sudah ada).
   - **`raw_alert_drive`**: mengarsipkan raw alert JSON ke folder Drive raw.
   - **`sheets_mttd`**: menulis langsung (`PUT`) ke **baris kosong pertama** Google Sheets MTTD (default **7 kolom `A:G`**: Tanggal, Wazuh Log ID, Tenant, Timestamp Wazuh, Timestamp Detected, IRIS Case ID, IRIS Closed — dengan format `DD/MM/YYYY` & `DD/MM/YYYY HH:mm:ss` agar formula di kolom `H:I` tidak tertimpa).
   - **`telegram_notif`**: **selalu berjalan paling akhir**, mengirim ringkasan sukses atau peringatan `⚠️ DELIVERY GAGAL / PARSIAL` beserta status retry terbaru.

```mermaid
sequenceDiagram
    participant W as Delivery Orchestrator
    participant C as Channel (IRIS / Drive / Sheets / SMTP)
    participant T as Telegram Notif (Terakhir)

    W->>C: Eksekusi berurutan (IdempotencyKey)
    alt Ada channel gagal
        W->>T: Kirim peringatan gagal/parsial + detail error
        Note over W: Status run = delivery_partial_failed
        W->>C: Operator klik Retry Channel (force atau normal)
        C-->>W: Sukses (email_smtp tetap terlindungi anti-double-send)
        W->>T: Kirim pembaruan retry (semua selesai)
    else Semua channel sukses (atau FP skip email)
        W->>T: Kirim notifikasi selesai (+ info email dilewati bila non-TP)
    end
```

---

## 4. Keandalan Worker & Failsafe Antrean (`internal/pipeline/worker.go`)

- **Klaim Atomik PostgreSQL**: menggunakan `FOR UPDATE SKIP LOCKED` lintas pool workspace (round-robin).
- **Unique `LeaseToken` & Heartbeat 60 Detik**: setiap run yang diklaim mendapat `LeaseToken` unik (`workerID:<random>`). Goroutine heartbeat memperpanjang `lease_expires_at` (`+5 menit`) setiap 60 detik selama `executeRun` masih aktif (termasuk saat menunggu giliran GPU).
- **Pencegahan Zombie Worker**:
  - `recoverExpiredLeases` mengabaikan run yang masih ada di `activeRuns` dan yang approval-nya sudah berstatus `approved`/`rejected`/`cancelled`.
  - Pengecekan `ownsActiveLease` dijalankan sebelum Step 6 (`ai_3stage`), Step 8 (`iris_update_summary`), dan Step 9 (`UpsertHistory` / `INSERT INTO approvals`).
  - Guard SQL `ON CONFLICT (id) DO UPDATE ... WHERE approvals.status NOT IN ('approved', 'rejected', 'cancelled')` mencegah keputusan approval yang sudah selesai tertimpa kembali menjadi `pending`.
- **Queue Failsafe (`Halt-on-Failure`)**: bila aktif, antrean otomatis dihentikan (`paused`) saat sebuah run gagal agar kegagalan konfigurasi massal tidak menghabiskan seluruh antrean. Operator dapat mem-pause/resume manual dari UI.

---

## 5. Daftar Lengkap Fitur & 11 Menu Sidebar UI

### 5.1 Operasi
| Menu | Route URL | Fitur Utama |
| :--- | :--- | :--- |
| **Antrian** | `/antrian` | Input batch alert (mode **Reporting** & **Repeating**), shared counter tiket & IRIS ID, pause/resume & failsafe toggle, serta **Run Inspector Flowchart** (`PipelineFlowchart.tsx`) dengan rightbar detail per node (input/prompt/output lazy-loaded), **Edit & Retry**, **Retry dari Node Ini**, **Force Retry Channel**, dan **Dismiss/Cancel**. |
| **Riwayat** | `/riwayat` (`/riwayat/page=2`, `/riwayat/laporan-{id}`) | Daftar ringkas dengan pagination URL, pencarian cepat (`pg_trgm` + debounce), filter workspace/tenant/klasifikasi, preview laporan lazy-loaded, unduh **PDF** & **DOCX**, serta tombol pintas ke **Kirim Email**. |
| **Approval** | `/approval` | Review laporan sebelum dikirim: **filter default creator `Selain Saya`** (analis tetap bisa memfilter ulang ke semua/diri sendiri), hitung mundur deadline, edit inline Markdown/Severity/Klasifikasi (auto-regex global TP↔FP + auto-sync DFIR-IRIS & Google Doc), popup **Revisi AI** (pilih GPU, model, seksi target, dan saran dari Library Saran), **Approve**, **Reject** (muncul di Global Rejection Banner), **Reopen Case**, dan **Cancel Case (3FA)**. |
| **Kirim Email** | `/kirim-email` | Pengiriman email laporan manual per tenant dengan pilihan penerima default / *custom override*, CC, pratinjau HTML + lampiran PDF, **filter rentang waktu default 1 hari** (preset `1 hari`, `3 hari`, `7 hari`, `30 hari`, `Semua`), riwayat pengiriman (`manual_email_dispatches`), dan retry manual. |
| **Library Saran** | `/library-saran` | Pustaka template rekomendasi mitigasi yang dapat ditambah/edit/hapus, diusulkan otomatis berdasarkan jenis serangan, dan disisipkan langsung ke popup Revisi AI di Approval. |
| **Statistik** | `/statistik` | KPI operasional (total laporan, tren harian/mingguan, distribusi tenant/severity), serta komponen maskot **Femme / Tera-Chan** untuk pelacakan streak analis. |
| **Wazuh Hit** | `/wazuh-hit` | Kueri langsung ke Wazuh Indexer (filter tenant, query, rentang waktu), inspeksi raw log, dan promosi hit langsung ke antrean pipeline. |

### 5.2 Sistem & Investigasi
| Menu | Route URL | Fitur Utama |
| :--- | :--- | :--- |
| **Cari Actor** | `/cari-actor` | Pencarian single IP, subnet `/24`, maupun batch multi-IP di indeks `case_indicators` (INET/CIDR), dilengkapi korelasi riwayat case dan filter cross-app. |
| **Pipeline Studio** *(Admin)* | `/pipeline-studio` | Manajemen GPU Host (A30/GTX) & model discovery Ollama, CRUD **AI Preset**, toggle aktif/nonaktif tiap stage pipeline, editor **Prompt Templates** dengan versioning + rollback + preview PDF, serta manajemen **Encrypted Vault** dan ekspor/impor konfigurasi. |
| **Konsol & Health** | `/konsol-health` | **Health Matrix** dependensi eksternal (Postgres, Gotenberg, Ollama, DFIR-IRIS, Wazuh, Sidecar, Google OAuth, SMTP, Telegram), konsol log **SSE live stream (FIFO maks. 100 entri)** dengan detail JSON lengkap, serta tombol pruning retensi manual. |
| **Pengaturan** *(Admin)* | `/pengaturan` | Konfigurasi per workspace (**ASOC / SOC / POC**): daftar tenant, penerima email default, folder Google Drive (Laporan & Raw JSON), kolom Google Sheets MTTD + *Sync Headers*, koneksi DFIR-IRIS (termasuk toggle verifikasi TLS), integrasi **Google OAuth2**, manajemen **Pengguna (RBAC)**, serta panel **Tampilan & Tema** *(juga tersedia di **Akun → Tampilan & Tema** untuk semua role)*. |

### 5.3 Personalisasi Tema & Efek Per-User
- Setiap user dapat menyesuaikan **warna aksen** (palette preset atau custom color slider) dan **efek visual background** (termasuk **Comet Rain** / partikel workspace / **None**) serta **Mode Ringan Global**.
- Disimpan **terisolasi per akun** di `users.ui_preferences_json` (migrasi `013`) dan `localStorage` berbasis `userId` — sehingga perubahan satu user tidak memengaruhi tampilan user lain.

---

## 6. Perilaku Klasifikasi & Pengiriman (`True Positive` vs `False Positive`)

Saat ini Mecoptera membedakan dua dimensi terpisah:
- **Klasifikasi (`classification`)**: menentukan apakah alert nyata (`True Positive`, DFIR-IRIS `status_id = 3`) atau salah deteksi (`False Positive`, DFIR-IRIS `status_id = 1`).
- **Severity (`severity`)**: mengikuti level alert Wazuh (`Critical = 6`, `High = 5`, `Medium = 1`, `Low = 4`, dan di backend tersedia `Informational = 3`).

Perilaku Delivery Fan-Out saat ini:

| Kondisi Case | `iris_closed` | `pdf_gotenberg` | `email_smtp` | `gdoc_drive` | `raw_alert_drive` | `sheets_mttd` | `telegram_notif` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **True Positive** *(ASOC / POC)* | ✅ (`status_id = 3`) | ✅ | ✅ **Kirim** | ✅ | ✅ | ✅ | ✅ |
| **False Positive** *(ASOC / POC)* | ✅ (`status_id = 1`) | ✅ | ⏭️ **Skip** *(email klien dilewati)* | ✅ | ✅ | ✅ | ✅ *(ket. non-TP)* |
| **True Positive** *(SOC)* | ✅ (`status_id = 3`) | ✅ | ✅ **Kirim** | ⏭️ *(tidak dipakai)* | ⏭️ *(tidak dipakai)* | ⏭️ *(tidak dipakai)* | ⏭️ *(opsional)* |
| **False Positive** *(SOC)* | ✅ (`status_id = 1`) | ✅ | ⏭️ **Skip** | ⏭️ | ⏭️ | ⏭️ | ✅ *(ket. non-TP)* |

> **Catatan pengembangan lanjutan**: tabel `alert_resolution_status` DFIR-IRIS juga memiliki **`2` (`True Positive With Impact`)** dan **`6` (`Legitimate`)** selain `1` (`False Positive`) dan `3` (`True Positive Without Impact`). Saat ini Mecoptera baru memetakan ke `1` dan `3`; pemetaan 4 outcome penuh direncanakan pada iterasi berikutnya.

---

## 7. Optimasi Performa

Mecoptera menerapkan optimasi di semua lapisan (detail lengkap pada [OPTIMIZATION_SUMMARY.md](OPTIMIZATION_SUMMARY.md)):
- **Database**: composite indexes (`009_perf_indexes.sql`), indeks GIN trigram `pg_trgm` (`010_trgm_search_indexes.sql`), dan Multi-DB split (`core`/`asoc`/`soc`/`poc`).
- **API**: compact summary queries (tanpa blob markdown di list), lazy detail & step payload, pooled `gzip` (`sync.Pool` + `BestSpeed`), dan default filter 1 hari pada Email Sender.
- **Frontend**: pagination berbasis URL, search debounce, hover/next-page prefetch, offscreen canvas sprite caching (`DPR=1`, auto-pause saat tab tersembunyi/scroll/dialog terbuka), pengurangan `backdrop-filter`, isolasi live console (`useSyncExternalStore`), coalescing invalidasi SSE `180ms`, serta isolasi query `Sidebar` & `RejectionBanner`.

---

## 8. Keamanan, Autentikasi & Proteksi Data

| Lapisan | Implementasi |
| :--- | :--- |
| **Enkripsi Rahasia** | `internal/crypto/cipher.go` memakai **AES-256-GCM** (`enc:v1:`) dengan master key dari `MECOPTERA_MASTER_KEY` / `DIPTERA_MASTER_KEY`. Nilai rahasia selalu di-mask (`***REDACTED***`) pada API & konsol log. |
| **Autentikasi & Sesi** | Password di-hash menggunakan `scrypt`; cookie sesi `HttpOnly`, `SameSite=Lax`; token sesi disimpan sebagai hash `SHA-256` di tabel `sessions`. |
| **RBAC & 3FA** | Pemisahan role `admin` dan `analyst` (`auth.RequireAdmin`). Operasi destruktif (`DeleteCase`, `CancelCase`, `Purge`) memerlukan konfirmasi eksplisit 3FA (`confirmPhrase`). |
| **Resilient Networking** | `internal/netutil/dialer.go` menyediakan fallback DoH + IPv4 dialer untuk menghindari kegagalan resolusi DNS sementara di dalam container Docker. |
| **TLS Control** | Opsi verifikasi sertifikat TLS per integrasi (`IRIS_VERIFY_TLS`, `WAZUH_VERIFY_TLS`, serta toggle HTTPS Strict per workspace di Settings). |
| **Container Hardening** | Image Alpine 3.21 dijalankan sebagai user non-root `diptera` (UID `10001`), dilengkapi header keamanan HTTP (CSP, `frame-ancestors 'self'`, `base-uri 'none'`). |

---

## 9. Referensi REST API (`internal/api/router.go`)

### 9.1 Publik & Autentikasi
- `GET /healthz`, `GET /api/v3/meta`
- `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`, `POST /api/auth/password`
- `GET /api/users/directory`
- `GET/PUT/DELETE /api/auth/avatar`
- `GET/PUT /api/auth/preferences` *(preferensi tema & efek per-user)*
- `GET /api/integrations/google/callback`

### 9.2 Real-Time SSE, Counter, Antrean & Pipeline Runs
- `GET /api/v3/events` — stream SSE (`queue.updated`, `run.step`, `approval.*`, `rejection.updated`, `console.log`).
- `GET /api/counters`, `POST /api/counters/reserve`, `POST /api/counters/sync`
- `GET /api/queue`, `POST /api/queue/enqueue`, `POST /api/v3/queue/enqueue`
- `POST /api/queue/resume`, `POST /api/queue/pause`, `PUT /api/queue/failsafe`, `POST /api/queue/purge`
- `POST /api/queue/{id}/cancel`, `POST /api/queue/{id}/retry`, `POST /api/queue/{id}/dismiss`
- `GET /api/runs/{id}`, `GET /api/runs/{id}/steps`, `GET /api/runs/{id}/steps/{stepId}`, `POST /api/runs/{id}/retry-step`
- `GET /api/runs/{id}/delivery`, `POST /api/runs/{id}/delivery/retry-all`, `POST /api/runs/{id}/delivery/{channel}/retry`

### 9.3 Riwayat, Approval, Email, Library Saran & Investigasi
- `GET/POST /api/history`, `GET/DELETE /api/history/{id}`, `GET /api/history/{id}/log`
- `GET /api/approvals`, `POST /api/approvals/purge`, `POST /api/approvals/check-deadlines`
- `GET/PATCH/DELETE /api/approvals/{id}`, `POST /api/approvals/{id}/classification`, `POST /api/approvals/{id}/decide`, `POST /api/approvals/{id}/cancel`, `POST /api/approvals/{id}/reopen`
- `GET/POST /api/rejections`, `POST /api/rejections/{id}/complete`
- `GET /api/reports/{source}/{id}/pdf`, `GET /api/reports/{source}/{id}/docx`
- `GET /api/email/recipients`, `POST /api/email/preview`, `POST /api/email/send`, `GET /api/email/history`, `POST /api/email/history/{id}/retry`
- `GET/POST /api/recommendations`, `PUT/DELETE /api/recommendations/{id}`, `POST /api/recommendations/suggest`, `POST /api/recommendations/use`
- `GET /api/actors/search`, `POST /api/actors/search-batch`
- `GET /api/wazuh/config`, `POST /api/wazuh/hits`, `POST /api/wazuh/test`
- `GET /api/stats`, `GET /api/audit`, `GET /api/gpus`, `GET /api/gpus/{id}/models`, `GET /api/presets`
- `GET /api/studio/overview`, `GET /api/troubleshooting/health-matrix`, `GET /api/integrations/google/status`

### 9.4 Administrasi (`RequireAdmin`)
- `PUT /api/wazuh/config`, `GET/POST /api/users`, `PUT/DELETE /api/users/{id}`
- `POST /api/integrations/iris/test`, `POST /api/integrations/google/config`, `GET /api/integrations/google/auth-url`, `POST /api/integrations/google/disconnect`
- `POST/PUT/DELETE /api/studio/gpus{,/{id}}`, `POST/PUT/DELETE /api/studio/presets{,/{id}}`
- `GET/PUT /api/studio/workspaces{,/{workspace}}`, `POST /api/studio/workspaces/{workspace}/sheet-sync-headers`
- `GET/PUT /api/studio/pipeline-configs{,/{key}}`
- `GET/PUT /api/studio/prompts{,/{key}}`, `GET /api/studio/prompts/{key}/versions`, `POST /api/studio/prompts/{key}/{rollback,reset}`, `POST /api/studio/prompts/preview-pdf`
- `GET/PUT/DELETE /api/studio/secrets{,/{key}}`, `GET /api/studio/export`, `POST /api/studio/import`
- `POST /api/actors/backfill`, `POST /api/troubleshooting/health-matrix/test`, `GET /api/troubleshooting/console/recent`, `POST /api/troubleshooting/prune`

---

## 10. Struktur Direktori, Migrasi & Deployment

```text
Mecoptera/
├── cmd/diptera/main.go               # Entrypoint server Go
├── internal/
│   ├── actor/                        # Pencarian IP / subnet / batch actor
│   ├── ai/                           # Ollama client, GPU scheduler, 3-stage runner
│   ├── api/                          # Router HTTP, middleware gzip/security, handlers
│   ├── approval/                     # Approval service, inline edit, deadline scheduler
│   ├── audit/ & auth/                # Audit trail, scrypt auth, RBAC, UI preferences
│   ├── config/ & console/            # Env config, FIFO ring buffer console log (100 entri)
│   ├── crypto/ & secrets/            # AES-256-GCM vault & redaction
│   ├── db/                           # Router Multi-DB, migrations, queue/history/seed
│   ├── delivery/                     # Orchestrator, Gotenberg PDF, DOCX, GDrive, GSheets, OAuth2, SMTP, Telegram
│   ├── enrich/ & wazuh/              # AbuseIPDB, VT, CVE, Sidecar :8899, Wazuh Indexer
│   ├── health/ & iris/ & netutil/    # Health Matrix, DFIR-IRIS v2/v3 client, DoH dialer
│   ├── numbering/ & retention/       # Shared ticket/IRIS counter, retention pruner
│   └── pipeline/ & sse/ & stats/ & studio/  # Parser, classifier, 18 profiles, composer, worker+heartbeat, SSE
├── migrations/                       # SQL 001_v2_compat .. 013_user_ui_preferences
├── web/src/                          # React 19 SPA (11 views, Flowchart, Appearance panel, consoleStore)
├── docs/                             # DOKUMENTASI.md, OPTIMIZATION_SUMMARY.md, TECHNICAL.md/docx, diagrams/
├── Dockerfile.v3
├── docker-compose.yml                # Stack lokal standalone
└── docker-compose.parallel.yml       # Stack produksi paralel (:8788, Multi-DB + Gotenberg)
```

### Daftar Migrasi SQL (`migrations/`)
- `001_v2_compat.sql` — skema dasar kompatibilitas Diptera v2.
- `002_v3_standalone.sql` — tabel operasional v3 (`pipeline_runs`, `approvals`, `gpu_hosts`, `encrypted_secrets`, dll.).
- `003_pipeline_payload.sql` — penyimpanan payload pipeline.
- `004_approval_deadline.sql` — kolom deadline & expired approval.
- `005_soc_iris_workspace.sql` — dukungan DFIR-IRIS workspace SOC.
- `006_queue_dismissed.sql` — kolom `queue_dismissed_at` untuk menyembunyikan item selesai dari Antrian.
- `007_manual_email_dispatches.sql` — riwayat pengiriman email manual.
- `008_poc_workspace.sql` — dukungan workspace POC terisolasi.
- `009_perf_indexes.sql` — indeks komposit untuk list/detail cepat.
- `010_trgm_search_indexes.sql` — indeks GIN `pg_trgm` untuk pencarian `ILIKE '%...%'`.
- `011_source_engine_and_sync_notify.sql` — penanda `source_engine` (`mecoptera`/`diptera`) & sinkronisasi lintas aplikasi.
- `012_recommendation_library.sql` — tabel pustaka rekomendasi mitigasi.
- `013_user_ui_preferences.sql` — kolom `ui_preferences_json` per user.

### Perintah Verifikasi & Deployment
```bash
# Pengujian backend
go test -count=1 ./...

# Build frontend
npm --prefix web run build

# Uji kontrak dokumentasi formal (TECHNICAL.md / DOCX)
node --test test/documentation.test.js

# Deploy / rebuild stack produksi (Multi-DB + Gotenberg)
sudo docker compose -p diptera-v3 -f docker-compose.parallel.yml up -d --build diptera-v3

# Cek kesehatan layanan
curl http://127.0.0.1:8788/healthz
```

---

## 11. Troubleshooting Masalah Umum

| Gejala / Error | Penyebab | Solusi |
| :--- | :--- | :--- |
| **`invalid_grant: Token has been expired or revoked`** pada `sheets_mttd` / `gdoc_drive` | Refresh token Google OAuth2 kedaluwarsa (biasanya karena OAuth Consent Screen masih berstatus **`Testing`** → mati tiap 7 hari). | Di Google Cloud Console → **Audience**, klik **`Publish app`** → **`Confirm`** ke **`In production`** *(App domain tidak wajib diisi untuk internal)*, lalu reconnect di **Pengaturan → Integrasi & Vault**. |
| **`state OAuth tidak valid atau sudah kedaluwarsa`** | Login dimulai dari server (`<server-host>:8788`), tetapi callback Google kembali ke `localhost:8788` (tertangkap container lokal); `state` disimpan in-memory. | Ganti `localhost` → `<server-host>` pada URL callback (selama <10 menit), atau gunakan SSH port forwarding `ssh -L 8788:127.0.0.1:8788 <user>@<server-host>`. |
| **`smtp dial <smtp-host>:465: ... i/o timeout`** | Gangguan koneksi TCP sesaat ke server SMTP melewati timeout 15 detik (DNS sudah normal). | Kirim ulang / **Retry Channel** `email_smtp`. Jika sering terjadi, pastikan jalur port `465` tidak terkena *rate-limit* firewall atau uji port `587` STARTTLS. |
| **Kolom `IRIS Closed` berubah saat retry `sheets_mttd`** | `sheets_mttd` mengisi timestamp dengan `time.Now()` saat baris ditulis (dan retry menambahkan baris baru). | Hapus baris duplikat di spreadsheet dan koreksi jam ke timestamp `delivery_iris_closed` sebenarnya. |
| **Case sudah di-approve tapi kembali ke Antrian / `expired`** *(sudah diperbaiki di `712ab27`)* | Bug lama: lease 5 menit habis tanpa heartbeat saat antre GPU sehingga worker duplikat menimpa `approvals` balik ke `pending`. | Pastikan deployment berada pada commit `712ab27` atau lebih baru (sudah ada heartbeat 60 detik, `LeaseToken`, dan guard SQL `ON CONFLICT`). |
| **Google Sheets gagal sort (`vertical merges / tables`)** *(sudah diperbaiki)* | Rentang sheet memiliki merge atau Google Sheets Table. | Mecoptera kini menulis langsung (`PUT`) ke baris kosong pertama pada `A:G` tanpa menimpa formula `H:I`. |
