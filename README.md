# Mecoptera — Standalone SOC Orchestration & AI Reporting Platform

**Mecoptera** adalah platform operasi keamanan mandiri (*standalone*) untuk tim SOC / ASOC berbasis **Go 1.26 + React 19 + Vite 6 + Tailwind v4 + PostgreSQL 16 + Gotenberg 8** tanpa ketergantungan pada workflow n8n eksternal.

![Mecoptera End-to-End SOC Pipeline Architecture](docs/diagrams/mecoptera-pipeline-visual.png)

---

## Quick Start — Linux Terminal Setup Wizard (`./setup.sh`)

Mecoptera menyediakan **Setup Wizard interaktif berbasis Terminal GUI (`whiptail` / `dialog`)** dengan fallback ANSI interaktif otomatis. Wizard mendeteksi distro Linux (`apt`, `dnf`, `yum`, `pacman`) dan **hanya menginstal dependensi yang belum tersedia** di sistem Anda (tanpa menimpa instalasi yang sudah ada).

```bash
git clone https://github.com/Nothrovo/Mecoptera.git
cd Mecoptera
chmod +x setup.sh
./setup.sh
```

### Menu Interaktif Wizard

| Menu | Deskripsi |
| :--- | :--- |
| **1. Install & Deploy Lengkap (Docker All-in-One)** | Mengecek & memasang Docker Engine + Docker Compose v2 bila belum ada, menjalankan wizard `.env`, lalu membangun dan menyalakan stack `mecoptera` + `postgres` + `gotenberg` melalui [`docker-compose.yml`](docker-compose.yml). |
| **2. Install & Deploy Lengkap (Bare-Metal Native Linux)** | Mengecek & memasang dependensi yang kurang (Go, Node.js, PostgreSQL, Gotenberg via Docker opsional), menginisialisasi role & database PostgreSQL, membangun frontend + binary `/usr/local/bin/mecoptera`, dan mendaftarkan service `systemd`. |
| **3. Konfigurasi / Edit `.env` Wizard** | Membuat atau memperbarui `.env` (`chmod 600`) secara aman: auto-generate `MECOPTERA_MASTER_KEY` (64 hex), password database kuat, serta hash `scrypt` untuk `ADMIN_PASSWORD_HASH`. |
| **4. Health Check & Diagnostik Lengkap** | Memeriksa status runtime, port, endpoint `/healthz` + `/api/v3/health`, koneksi PostgreSQL & Gotenberg, serta kecukupan env wajib tanpa mengubah konfigurasi. |
| **5. Kelola Layanan (`Start/Stop/Restart/Rebuild/Logs`)** | Mengontrol kontainer Docker Compose atau unit `systemd` (`mecoptera.service`) serta melihat 60 baris log terbaru. |
| **6. Backup Database (`pg_dump`)** | Membuat snapshot database terkompresi (`.dump`) ke direktori `backups/` dengan metadata timestamp. |
| **7. Uninstall / Reset Environment** | Opsi penghentian service/kontainer, penghapusan binary/unit `systemd`, dan pembersihan volume dengan konfirmasi eksplisit. |

### Mode Non-Interaktif (CLI Flags)

```bash
./setup.sh --check-deps       # Cek OS & status dependensi tanpa mengubah sistem
./setup.sh --health           # Laporan diagnostik & kesehatan layanan
./setup.sh --configure        # Jalankan wizard konfigurasi .env langsung
./setup.sh --install-docker   # Instalasi & deploy penuh mode Docker All-in-One
./setup.sh --install-native   # Instalasi & deploy penuh mode Bare-Metal Linux (systemd)
./setup.sh --help             # Tampilkan bantuan CLI
```

---

## Fitur Utama

### 1. Pipeline Eksekusi 9-Step & AI 3-Tahap Berbasis Schema
- **PostgreSQL-Backed Queue (`FOR UPDATE SKIP LOCKED`):** klaim job atomik dengan *lease* 5 menit, pemulihan lease otomatis, serta *Queue Failsafe Halt-on-Failure* agar kegagalan konfigurasi massal tidak membakar antrean.
- **Pipeline AI 3-Tahap (`ReportJSONSchema`):**
  - **Stage 1 (Threat Intent):** menganalisis ringkasan batch terkompaksi (`BuildStage1BatchDigest`).
  - **Stage 2 (Report Synthesis):** menyintesis laporan JSON terstruktur dengan recovery JSON terpotong (`repairTruncatedJSON`).
  - **Stage 3 (CSIRT Auditor):** memvalidasi dan menyempurnakan narasi laporan serta memunculkan banner peringatan bila laporan jatuh ke `deterministic_fallback`.
  - **Bebas Hardcode Model:** seluruh model LLM dipilih secara dinamis dari Ollama `/api/tags` melalui **Pipeline Studio** (`AI Preset CRUD`).
- **Flowchart Interaktif Run Inspector:** mendukung **Edit & Retry** dan **Retry dari Node Ini** dengan pemakaian ulang output tahap sebelumnya yang sudah sukses.

### 2. Kompatibilitas DFIR-IRIS v2/v3 & Mode Repeating
- **Auto-Detect DFIR-IRIS v2 & v3:** mendukung endpoint `/manage/...` (v2) dan `/api/v2/cases/...` (v3), normalisasi Case ID, sinkronisasi `severity_id` pasca-`CreateCase`, serta pencatatan eksplisit step `skipped`.
- **Mode Repeating:** workflow khusus insiden berulang yang menautkan pembaruan ke `update_iris_existing` secara aman.

### 3. Approval Center & Delivery Orchestrator Idempoten
- **Approval Center:** countdown SLA, *inline expand* pratinjau Markdown/PDF, daftar IP terstruktur, tautan buka IRIS Case langsung, edit inline, revisi AI, serta **Cancel Case (3FA)**.
- **PDF Terstruktur & Data Faktual Lengkap:** tabel `ioa-table`, `detail-table`, dan `chronology-table` memakai `table-layout: fixed`, wrapping kode panjang, dan data IoC/IoA lengkap beserta hit count.
- **Delivery Idempoten & Telegram Sync:** anti-double-send (`IdempotencyKey` + `ErrAlreadySent`), `telegram_notif` berjalan paling akhir dengan ringkasan status seluruh channel (termasuk pembaruan otomatis saat **Retry** berhasil).

### 4. Investigasi, Keamanan & Pengaturan Modular
- **Wazuh Hit & Cari Actor:** penarikan alert dari Wazuh Indexer per tenant dan pencarian multi-IP berbasis tipe indeks `INET`/`CIDR`.
- **Encrypted Vault (`AES-256-GCM`):** menyimpan API key DFIR-IRIS, kredensial Wazuh Indexer, Google OAuth2, konfigurasi SMTP JSON, dan bot Telegram secara terenkripsi (`MECOPTERA_MASTER_KEY`).
- **Storage & Sheets Modular:** pengaturan folder Google Drive (Raw JSON & Laporan) serta kolom spreadsheet Google Sheets MTTD/MTTR dapat dikelola langsung dari UI **Settings**.

---

## Instalasi Manual (Tanpa Wizard)

### 1. Docker Compose (Direkomendasikan untuk Produksi)

```bash
cp .env.example .env
# Isi MECOPTERA_MASTER_KEY (64 hex), POSTGRES_PASSWORD, dan ADMIN_PASSWORD_HASH
# Helper membuat hash admin: go run ./cmd/diptera -hash-password
docker compose up -d --build
curl http://localhost:8788/healthz
```

Healthcheck sukses mengembalikan `200 OK`:
`{"db":"connected","ok":true,"sandboxMode":false,"service":"mecoptera"}`

### 2. Build & Jalankan Lokal (Bare-Metal: Go 1.26+ & Node.js 22+)

```bash
cp .env.example .env
# Pastikan PostgreSQL & Gotenberg 8 berjalan sesuai konfigurasi .env
npm --prefix web ci
npm --prefix web run build
go build -o mecoptera ./cmd/diptera
./mecoptera
```

---

## Konfigurasi Pasca-Instalasi (Hari Pertama)

1. **Login Admin Pertama:**
   - Jika `ADMIN_PASSWORD_HASH` belum diisi saat bootstrap, Mecoptera secara otomatis menghasilkan password acak kriptografis (CSPRNG) 20 karakter yang dicetak **satu kali** di log startup container/service.
   - Anda juga dapat menetapkan hash lebih awal menggunakan `mecoptera -hash-password` (atau via Wizard `.env`).
2. **Daftarkan Tenant & Endpoint DFIR-IRIS / Wazuh:**
   - Buka menu **Settings** untuk menambahkan tenant/workspace, folder Google Drive, dan Spreadsheet MTTD/MTTR.
3. **Konfigurasikan AI Preset di Pipeline Studio:**
   - Hubungkan URL Ollama pada `.env` atau Pipeline Studio, lalu pilih model Stage 1–3 dari daftar dinamis `/api/tags`.
4. **Isi Encrypted Vault:**
   - Simpan API key DFIR-IRIS, akun Wazuh Indexer, kredensial SMTP JSON, Telegram Bot Token, dan Google OAuth2 ke dalam Encrypted Vault (`AES-256-GCM`).

---

## Keamanan

Mecoptera dirancang untuk pemrosesan data insiden SOC dengan batas isolasi ketat:
- Lihat [`SECURITY.md`](SECURITY.md) untuk kontrol enkripsi (`AES-256-GCM`), autentikasi `scrypt`, perlindungan CSRF/SSRF, penanganan TLS (`IRIS_VERIFY_TLS`, `WAZUH_VERIFY_TLS`), proxy header (`TRUST_PROXY`), serta kebijakan pelaporan kerentanan.
- Lihat [`THREAT-MODEL.md`](THREAT-MODEL.md) untuk pemetaan aset sensitif, *trust boundaries*, dan vektor mitigasi ancaman.

---

## Pengujian & Build Dokumentasi

```bash
go vet ./...
go test -race ./...
npm --prefix web run build
node --test test/documentation.test.js
python3 scripts/build_docs.py --source docs/TECHNICAL.md --diagram-dir docs/diagrams --output docs/TECHNICAL.docx
```

---

## Dokumentasi Lanjutan

- [Dokumentasi Teknis Lengkap (Markdown)](docs/TECHNICAL.md) — dokumen kanonis 12 bab (`SOC-DOC-MECOPTERA-001`).
- [Dokumentasi Teknis Lengkap (DOCX)](docs/TECHNICAL.docx) — artefak Word hasil `scripts/build_docs.py`.
- [Ringkasan Teknis & Referensi API](docs/DOKUMENTASI.md) — arsitektur, diagram Mermaid, keamanan, dan daftar endpoint REST API.
- [Runbook Cutover v3](docs/V3_CUTOVER_RUNBOOK.md) — panduan migrasi dan cutover database menuju Mecoptera.
- [Diagram Alur & Topologi](docs/diagrams/) — source Mermaid `.mmd`, PNG ter-render, dan `mecoptera-pipeline-visual.png`.
