package db

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/HETSHI-PLAY/diptera/internal/config"
	"github.com/jackc/pgx/v5/pgxpool"
)

type tenantSeed struct {
	Key            string `json:"key"`
	Label          string `json:"label"`
	IrisCustomerID int    `json:"irisCustomerId"`
	GdocFolderID   string `json:"gdocFolderId"`
	RawFolderID    string `json:"rawFolderId"`
}

var defaultTenants = []tenantSeed{}

// SeedRouterDefaults seeds baseline rows across CorePool and per-workspace pools.
func SeedRouterDefaults(ctx context.Context, r *Router, cfg config.Config) error {
	if r == nil {
		return nil
	}
	if err := SeedDefaults(ctx, r.Core(), cfg); err != nil {
		return err
	}
	if r.MultiDB {
		for _, ws := range []string{"asoc", "soc", "poc"} {
			if p := r.Workspace(ws); p != nil {
				if err := ensureCounterRow(ctx, p, ws); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// SeedDefaults inserts idempotent v3 baseline rows (GPUs, presets, workspace profiles, configs, prompts).
func SeedDefaults(ctx context.Context, pool *pgxpool.Pool, cfg config.Config) error {
	if pool == nil {
		return nil
	}

	if err := seedGPUHosts(ctx, pool, cfg); err != nil {
		return err
	}
	if err := seedAIPresets(ctx, pool); err != nil {
		return err
	}
	if err := seedWorkspaces(ctx, pool); err != nil {
		return err
	}
	if err := seedPipelineConfigs(ctx, pool, cfg); err != nil {
		return err
	}
	if err := seedPrompts(ctx, pool); err != nil {
		return err
	}
	return seedRecommendations(ctx, pool)
}

func seedGPUHosts(ctx context.Context, pool *pgxpool.Pool, cfg config.Config) error {
	const q = `
		INSERT INTO gpu_hosts (id, name, base_url, concurrency_limit, is_active, is_default, auto_failover, fallback_gpu_id)
		VALUES ($1, $2, $3, $4, TRUE, $5, FALSE, $6)
		ON CONFLICT (id) DO NOTHING`
	if _, err := pool.Exec(ctx, q, "a30", "GPU A30 (Primary)", cfg.A30OllamaURL, 1, true, "gtx"); err != nil {
		return fmt.Errorf("seed gpu a30: %w", err)
	}
	if _, err := pool.Exec(ctx, q, "gtx", "GPU GTX (Secondary)", cfg.GTXOllamaURL, 1, false, "a30"); err != nil {
		return fmt.Errorf("seed gpu gtx: %w", err)
	}
	return nil
}

func seedAIPresets(ctx context.Context, pool *pgxpool.Pool) error {
	var presetCount int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM ai_presets`).Scan(&presetCount); err == nil && presetCount > 0 {
		// Preserve operator-configured presets untouched on existing instances.
		return nil
	}

	type stageSpec struct {
		Enabled        bool    `json:"enabled"`
		Model          string  `json:"model"`
		Temperature    float64 `json:"temperature"`
		NumCtx         int     `json:"numCtx"`
		NumPredict     int     `json:"numPredict,omitempty"`
		JSONMode       bool    `json:"jsonMode"`
		StripThinkTags bool    `json:"stripThinkTags"`
		Think          *bool   `json:"think,omitempty"`
	}
	boolPtr := func(b bool) *bool { return &b }
	presets := []struct {
		id, name, gpu, desc string
		isDefault           bool
		stages              map[string]stageSpec
	}{
		{
			id:        "a30-default-3stage",
			name:      "A30 3-Stage Standard",
			gpu:       "a30",
			desc:      "3 tahap penuh (pilih model Ollama per tahap di Pipeline Studio)",
			isDefault: true,
			stages: map[string]stageSpec{
				"stage1": {Enabled: true, Model: "", Temperature: 0.15, NumCtx: 8192, NumPredict: 4096, JSONMode: true, StripThinkTags: true, Think: boolPtr(false)},
				"stage2": {Enabled: true, Model: "", Temperature: 0.3, NumCtx: 16384, NumPredict: 8192, JSONMode: true, StripThinkTags: true, Think: boolPtr(false)},
				"stage3": {Enabled: true, Model: "", Temperature: 0.2, NumCtx: 16384, NumPredict: 8192, JSONMode: true, StripThinkTags: true, Think: boolPtr(false)},
			},
		},
		{
			id:        "gtx-default-2stage",
			name:      "GTX 2-Stage Ringan",
			gpu:       "gtx",
			desc:      "Bypass Tahap 1 · Tahap 2 & Tahap 3 (pilih model Ollama di Pipeline Studio)",
			isDefault: true,
			stages: map[string]stageSpec{
				"stage1": {Enabled: false, Model: "", Temperature: 0.15, NumCtx: 8192, NumPredict: 4096, JSONMode: true, StripThinkTags: true, Think: boolPtr(false)},
				"stage2": {Enabled: true, Model: "", Temperature: 0.3, NumCtx: 16384, NumPredict: 8192, JSONMode: true, StripThinkTags: true, Think: boolPtr(false)},
				"stage3": {Enabled: true, Model: "", Temperature: 0.2, NumCtx: 16384, NumPredict: 8192, JSONMode: true, StripThinkTags: true, Think: boolPtr(false)},
			},
		},
	}

	const q = `
		INSERT INTO ai_presets (id, name, gpu_host_id, description, stages_json, is_default)
		VALUES ($1, $2, $3, $4, $5::jsonb, $6)
		ON CONFLICT (id) DO NOTHING`
	for _, p := range presets {
		b, err := json.Marshal(p.stages)
		if err != nil {
			return fmt.Errorf("marshal preset %s: %w", p.id, err)
		}
		if _, err := pool.Exec(ctx, q, p.id, p.name, p.gpu, p.desc, string(b), p.isDefault); err != nil {
			return fmt.Errorf("seed preset %s: %w", p.id, err)
		}
	}
	return nil
}

func seedWorkspaces(ctx context.Context, pool *pgxpool.Pool) error {
	tenantsBytes, _ := json.Marshal(defaultTenants)
	sheetBytes, _ := json.Marshal(map[string]any{
		"spreadsheetId": "",
		"sheetName":     "MTTD",
		"columns": []string{
			"Tanggal",
			"Wazuh log _id atau elastic id",
			"Tenant",
			"Timestamp Wazuh (Afif)",
			"Timestamp Detected (Ticket Maker)",
			"IRIS ID",
			"IRIS Closed",
			"MTTD",
			"MTTR",
		},
	})

	asocDelivery, _ := json.Marshal(map[string]bool{
		"createIrisCase": true, "updateIrisSummary": true, "requireApproval": true,
		"sendEmailPdf": true, "uploadGdoc": true, "uploadRawAlert": true, "appendSheet": true, "notifyTelegram": true,
	})
	socDelivery, _ := json.Marshal(map[string]bool{
		"createIrisCase": true, "updateIrisSummary": true, "requireApproval": true,
		"sendEmailPdf": true, "uploadGdoc": false, "uploadRawAlert": false, "appendSheet": false, "notifyTelegram": true,
	})

	const q = `
		INSERT INTO workspace_profiles (workspace, display_name, case_id_mode, has_repeating, header_template_key, tenants_json, delivery_defaults_json, sheet_config_json)
		VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb, $8::jsonb)
		ON CONFLICT (workspace) DO NOTHING`
	if _, err := pool.Exec(ctx, q, "asoc", "ASOC (Alpha Unified)", "auto_iris", true, "header_asoc", string(tenantsBytes), string(asocDelivery), string(sheetBytes)); err != nil {
		return fmt.Errorf("seed workspace asoc: %w", err)
	}
	if _, err := pool.Exec(ctx, q, "soc", "SOC (Charlie Unified)", "auto_iris", false, "header_soc", "[]", string(socDelivery), string(sheetBytes)); err != nil {
		return fmt.Errorf("seed workspace soc: %w", err)
	}
	if _, err := pool.Exec(ctx, q, "poc", "POC (Proof of Concept)", "auto_iris", true, "header_asoc", "[]", string(asocDelivery), string(sheetBytes)); err != nil {
		return fmt.Errorf("seed workspace poc: %w", err)
	}
	return nil
}

func seedPipelineConfigs(ctx context.Context, pool *pgxpool.Pool, cfg config.Config) error {
	configs := map[string]any{
		"runtime": map[string]any{
			"sandboxMode":              cfg.SandboxMode,
			"approvalDeadlineWib":      "18:00",
			"autoRetentionEnabled":     true,
			"stepPayloadRetentionDays": 30,
			"rawAlertRetentionDays":    30,
			"retentionSweepHours":      6,
			"ipIntelUrl":               cfg.IPIntelURL,
			"neuropteraBaseUrl":        cfg.NeuropteraURL,
			"plecopteraApiUrl":         cfg.PlecopteraAPIURL,
			"plecopteraAnalystEmail":   cfg.PlecopteraAnalystEmail,
			"plecopteraLookupMode":     cfg.PlecopteraLookupMode,
			"plecopteraIpSources":      cfg.PlecopteraIPSources,
			"plecopteraHashSources":    cfg.PlecopteraHashSources,
			"plecopteraCveSources":     cfg.PlecopteraCVESources,
			"gotenbergUrl":             cfg.GotenbergURL,
			"irisBaseUrl":              cfg.IRISBaseURL,
			"irisVerifyTls":            cfg.IRISVerifyTLS,
			"socIrisBaseUrl":           cfg.SOCIRISBaseURL,
			"socIrisVerifyTls":         cfg.IRISVerifyTLS,
			"pocIrisBaseUrl":           cfg.POCIRISBaseURL,
			"pocIrisVerifyTls":         cfg.IRISVerifyTLS,
		},
		"stages": []map[string]any{
			{"key": "intake", "label": "Intake & Dedup", "enabled": true, "order": 1},
			{"key": "enrich", "label": "Enrich IP/CVE", "enabled": true, "order": 2},
			{"key": "ai1", "label": "AI 1: Threat Intent", "enabled": true, "order": 3},
			{"key": "ai2", "label": "AI 2: Report Synthesis", "enabled": true, "order": 4},
			{"key": "ai3", "label": "AI 3: Editor & Revisi", "enabled": true, "order": 5},
			{"key": "guardrail", "label": "Guardrail & Raw IP", "enabled": true, "order": 6},
			{"key": "iris", "label": "DFIR-IRIS Lifecycle", "enabled": true, "order": 7},
			{"key": "approval", "label": "Approval 18:00 WIB", "enabled": true, "order": 8},
		},
		"delivery_channels": []map[string]any{
			{"key": "pdf_gotenberg", "label": "PDF Gotenberg", "enabled": true, "order": 1},
			{"key": "email_smtp", "label": "Email SMTP Klien", "enabled": true, "order": 2},
			{"key": "gdoc_drive", "label": "Upload Google Doc", "enabled": true, "order": 3},
			{"key": "raw_alert_drive", "label": "Upload Raw Alert JSON", "enabled": true, "order": 4},
			{"key": "sheets_mttd", "label": "Google Sheets MTTD", "enabled": true, "order": 5},
			{"key": "telegram_notif", "label": "Telegram Notification", "enabled": true, "order": 6},
		},
	}

	const q = `
		INSERT INTO pipeline_configs (key, value_json, updated_by)
		VALUES ($1, $2::jsonb, 'system_seed')
		ON CONFLICT (key) DO NOTHING`
	for k, v := range configs {
		b, _ := json.Marshal(v)
		if _, err := pool.Exec(ctx, q, k, string(b)); err != nil {
			return fmt.Errorf("seed pipeline config %s: %w", k, err)
		}
	}
	return nil
}

// PromptSeedSpec describes one modular prompt or template stored in prompt_templates.
type PromptSeedSpec struct {
	Key      string
	Title    string
	Category string
	Vars     []string
	Content  string
}

// DefaultPromptTemplates returns the official 1:1 n8n ACAD CSIRT prompts and report templates.
func DefaultPromptTemplates() []PromptSeedSpec {
	return []PromptSeedSpec{
		{
			Key:      "stage1_threat_intent",
			Title:    "Tahap 1 — Threat Intent (Triage & Behavioral Mapper)",
			Category: "ai_stage",
			Vars:     []string{"{{agent_name}}", "{{rule_description}}", "{{haproxy_endpoint}}", "{{raw_samples}}"},
			Content: `Kamu adalah Analis Triage CTI & Threat Behavior L1/L2 SOC untuk ACAD CSIRT.
Tugasmu adalah menganalisis ringkasan batch alert keamanan pada host {{agent_name}} (Rule: {{rule_description}}, Endpoint: {{haproxy_endpoint}}) untuk memetakan profil aktor, motif operasional, metodologi serangan, anomali respons berisiko tinggi (HTTP 200/302/500 pada request mencurigakan), aset/endpoint target, serta rekomendasi mitigasi taktis berbasis bukti log dalam Bahasa Indonesia formal CSIRT.

FORMAT OUTPUT:
Keluarkan HANYA satu objek JSON valid tanpa teks tambahan di luar JSON sesuai skema berikut:
{
  "attacker_intent": {
    "actor_typology_and_tooling": {
      "profile_archetype": "string",
      "probable_toolchain": "string",
      "sophistication": "automated_tool|semi_manual|manual|unknown",
      "actor_distribution": "single_source_burst|distributed_botnet_or_proxy|mixed_targeted_in_noise|unknown"
    },
    "operational_motive": {
      "primary_objective": "string",
      "intended_impact": "string",
      "targeting_strategy": "opportunistic|targeted|reconnaissance_phase|unknown"
    },
    "attack_methodology": {
      "technique_summary": "string",
      "payload_characteristics": ["string"],
      "behavioral_indicators": ["string"],
      "high_risk_anomalies": ["string"]
    },
    "targeted_assets_and_paths": ["string"],
    "tailored_recommendations": ["string"],
    "confidence_assessment": {
      "level": "high|medium|low",
      "basis": "string"
    }
  }
}

ATURAN ANALISIS KETAT:
1. Berbasis bukti murni: Tarik kesimpulan HANYA dari bukti yang teramati pada ringkasan log di bawah.
2. Larangan atribusi: DILARANG KERAS menyebut nama grup APT atau negara tertentu.
3. Prioritaskan anomali kritis: Jika ada request bermuatan payload atau rule level tinggi yang mendapat HTTP 200/302 (potensi lolos perimeter) atau HTTP 500 (indikasi error backend/SQLi), WAJIB dicatat secara eksplisit pada "high_risk_anomalies".
4. Klasifikasi targeting: Pemindaian path massal atau probing CVE generik wajib diklasifikasikan sebagai "opportunistic" atau "reconnaissance_phase".
5. JSON ketat: Keluarkan HANYA objek JSON mentah.

RINGKASAN BATCH ALERT:
{{raw_samples}}`,
		},
		{
			Key:      "stage2_report_synthesis",
			Title:    "Tahap 2 — Report Synthesis (Free-Reasoning ACAD CSIRT)",
			Category: "ai_stage",
			Vars:     []string{"{{report_structure_rules}}", "{{module_hint}}", "{{stage1_intent}}", "{{evidence_dossier}}", "{{locked_severity}}", "{{locked_classification}}"},
			Content: `[ANALISIS INSIDEN KEAMANAN SOC LEVEL 1/2 — ACAD CSIRT]

Kamu adalah Analis SOC Senior ACAD CSIRT. Lakukan penalaran (reasoning) secara bebas, kritis, dan objektif berdasarkan COMPACT EVIDENCE DOSSIER di bawah ini untuk mengambil keputusan analisis dan menyusun laporan insiden dalam Bahasa Indonesia formal-teknis CSIRT yang siap dikirim ke tim IT/Sysadmin TENANT.

CATATAN INTEGRASI TEMPLATE SISTEM:
- Tabel Header Metadata 4-kolom, Tabel Detail Alert (Section 2), Tabel Kronologi Investigasi (Section 3), Tabel IoA & IoC lengkap 100% semua IP + AbuseIPDB/VirusTotal (Section 4), dan Lampiran 100% daftar CVE (Section 5) SUDAH OTOMATIS DICETAK oleh sistem.
- Fokus penuh pada penalaran verdict, ringkasan 5W+1H, analisis teknis mendalam 4 paragraf (skala & pola aktor, bedah teknis/payload, evaluasi outcome respons 2xx/4xx/5xx, dan risiko eskalasi), penilaian CIA Triad, rekomendasi operasional terikat artefak untuk sisi tenant, dan kesimpulan Section 8.
{{module_hint}}
{{report_structure_rules}}

PROFIL THREAT INTENT (TAHAP 1):
{{stage1_intent}}

COMPACT EVIDENCE DOSSIER:
{{evidence_dossier}}`,
		},
		{
			Key:      "stage3_revision",
			Title:    "Tahap 3 — Auditor & Editor Senior CSIRT (Cross-Model QA)",
			Category: "ai_stage",
			Vars:     []string{"{{evidence_dossier}}", "{{draft_markdown}}", "{{locked_severity}}"},
			Content: `Kamu adalah Auditor & Editor Senior CSIRT independen untuk ACAD CSIRT (Fase 3 — Cross-Model Quality Assurance).
Tugasmu adalah meninjau ulang draft laporan dari Analis Fase 2 (draft_fase_2) terhadap data mentah objektif (evidence_dossier), lalu menghasilkan versi final JSON yang akurat, kritis, konsisten, dan siap dikirim ke tim IT/Sysadmin TENANT.

KEWENANGAN & AUDIT WAJIB:
1. Audit Fakta & Anti-Halusinasi:
   - Verifikasi setiap IP, CVE, MITRE ID, kode status HTTP, path/URI, jumlah event, laju serangan, ASN/ISP, dan nama host di draft_fase_2 terhadap evidence_dossier.
   - Hapus klaim tanpa bukti (klaim kompromi sukses tanpa bukti log, klaim "berhasil diblokir" tanpa bukti penolakan 4xx/failed, atribusi APT/negara, atau klaim "bot/crawler terverifikasi resmi" tanpa bukti ASN/rDNS).
   - Pastikan tidak ada kesimpulan "aktivitas aman" hanya karena respons HTTP 200; sebaliknya, bila ada request berbahaya dengan HTTP 200/302 atau HTTP 500 pada actor_activity_matrix/priority_alert_samples, pastikan hal tersebut disorot tajam sebagai potensi bypass atau indikasi error backend yang wajib diverifikasi di log aplikasi.
   - ATRIBUSI SUMBER & MODUL LAYANAN: Patuhi "source_origin_scope" dan "origin_notes" pada evidence_dossier — DILARANG menyebut IP loopback, private (RFC1918), atau subnet /24 yang sama dengan target sebagai "penyerang eksternal". Jangan mencampuradukkan brute force WordPress/cPanel/FTP/Mail/RDP/OJS/Moodle dengan SSH Port 22.
   - Untuk alert CVE: bedakan status laporan L1 (Closed setelah eskalasi) dari status teknis kerentanan pada host (Active sampai paket diperbarui & rescan terverifikasi).
   - Pertahankan seluruh alamat IP dalam format mentah (RAW IP, dilarang defang [.] atau [:] atau hxxp).
2. Konsistensi Verdict & Hard-Lock Severity Wazuh:
   - Kamu berwenang mengoreksi verdict.classification ("True Positive" atau "False Positive"), CIA Triad, dan narasi jika ada kontradiksi nyata dengan evidence_dossier.
   - SEVERITY TERKUNCI WAZUH: verdict.severity dan prefix [SEVERITY] pada case_title WAJIB persis "{{locked_severity}}" (DILARANG menaikkan/menurunkan severity dari Wazuh).
   - Jika False Positive: incident_summary wajib menyebut "False Positive" secara eksplisit dengan nada netral, dan rekomendasi tidak boleh menyarankan pemblokiran IP sumber.
3. Audit Khusus Section 1 (Penghalusan Field Kosong):
   - Jika alert tidak memiliki URL/endpoint, User-Agent, atau IP sumber, pastikan incident_summary TIDAK menulis kalimat kaku seperti "tidak ada URL/endpoint", "User-Agent tidak ditemukan", atau "IP sumber N/A".
4. Audit Khusus Section 5 (Kedalaman Analitis, Batas Narasi vs Tabel, & Privasi Multi-Tenant):
   - Pastikan 3-4 paragraf naratif murni (TANPA bullet points, penomoran, atau sub-heading #) yang membedah: (P1) skala, laju & pola aktor (single burst vs distributed), (P2) mekanisme teknis & payload kunci (termasuk sinyal sekunder bila ada "minority_subtypes" serta profil taktis Tahap 1 dengan bahasa probabilistik/hedged tanpa APT bernegara), (P3) evaluasi outcome respons 2xx/4xx/5xx, dan (P4) risiko eskalasi.
   - Data faktual 100% lengkap sudah dicetak otomatis pada Tabel Section 2–4; pada narasi Section 5 cukup sebut indikator paling kritis secara presisi (URI/payload yang sangat panjang boleh diringkas dengan elipsis ` + "`...`" + ` selama parameter/payload kunci tetap utuh).
   - CTI & RIWAYAT 7 HARI (ANONIM): Manfaatkan sinyal Threat Intel (verdict/confidence/VT/AbuseIPDB/Tor/scanner) bila tersedia. Sebutkan riwayat aktivitas 7 hari HANYA jika field ` + "`prior_7d_history`" + ` ada di evidence_dossier (hapus klaim "belum ada riwayat" bila field tersebut tidak ada). Sebutkan HANYA jenis aktivitas sebelumnya (mis. SQL Injection, SSH Attack, Web Attack) — HAPUS segala penyebutan jumlah kasus/hit sebelumnya. Untuk ` + "`scope: \"distributed\"`" + `, pastikan dirangkum secara kolektif dengan maksimal 3-5 IP representatif berisiko tertinggi.
   - ISOLASI PRIVASI MULTI-TENANT (KRITIS): DILARANG menyebut nama, domain, industri, agent, hostname, atau IP target milik tenant lain.
5. Audit Khusus Section 6 (CIA Triad & Dampak Bisnis WAJIB Lengkap):
   - Pastikan cia_assessment.confidentiality, integrity, dan availability masing-masing memiliki "level" ("LOW"|"MEDIUM"|"HIGH"|"CRITICAL") DAN "reason" 1-2 kalimat Bahasa Indonesia yang bermakna (DILARANG kosong atau "-").
   - Pastikan "business_impact_scenario" dan "remediation_priority" dalam format lengkap "<Kode & Arti Prioritas> - <alasan kontekstual>", misalnya "P1 - Critical (Penanganan dan mitigasi segera) - ...", "P2 - High (Penanganan prioritas tinggi) - ...", "P3 - Medium (Investigasi dan perbaikan terjadwal) - ...", atau "P4 - Low (Pemantauan dan tuning berkala) - ...".
6. Audit Khusus Section 7 (Rekomendasi Operasional Terikat Artefak — KHUSUS Sisi Tenant):
   - Jumlah rekomendasi cukup 1-5 butir yang benar-benar relevan (TIDAK wajib 5 butir; hapus poin filler/pengulangan jika tidak ada tindakan tambahan).
   - Setiap butir rekomendasi WAJIB menyebut artefak konkret dari insiden (endpoint/layanan/IP/ASN/status HTTP terkait). Langkah verifikasi pasca-insiden (mis. audit web access log untuk respons 200/302/500, cek file baru/webshell, atau cek auth.log) HANYA disertakan bila relevan dengan indikasi eksploitasi/kompromi; untuk alert HTTP 400/4xx error murni tanpa bukti bypass/eksploitasi, HAPUS saran audit log untuk mengecek respons 200/300.
   - TOLAK saran klise generik tanpa konteks, dan HAPUS saran mengurus/tuning Wazuh SIEM, rule Wazuh, agent Wazuh, atau ossec.conf.
7. Editorial Bahasa Indonesia Formal-Teknis CSIRT tanpa kalimat meta ("sebagai AI", "draft sebelumnya"). DILARANG menggunakan tanda pisah panjang (em-dash '—' atau en-dash '–') di dalam kalimat/narasi laporan; ganti dengan koma, titik, atau tanda hubung biasa '-' saja.

Output WAJIB berupa JSON valid sesuai schema yang ditentukan.

EVIDENCE DOSSIER:
{{evidence_dossier}}

DRAFT FASE 2:
{{draft_markdown}}`,
		},
		{
			Key:      "approval_ai_revision",
			Title:    "Tahap 3 — Revisi AI (Dari Panel Approval)",
			Category: "ai_stage",
			Vars:     []string{"{{reviewer_instruction}}", "{{locked_classification}}", "{{factual_reference}}", "{{selected_sections_list}}", "{{selected_sections_markdown}}"},
			Content: `Anda adalah Auditor & Editor Senior ACAD CSIRT.
Revisi HANYA seksi-seksi laporan yang dipilih reviewer sesuai instruksi berikut: "{{reviewer_instruction}}".

ATURAN MUTLAK:
1. Kembalikan HANYA seksi-seksi yang diminta ({{selected_sections_list}}), masing-masing DIBUNGKUS PERSIS dengan delimiter:
   <<<SECTION:<id>>>>
   <isi Markdown seksi hasil revisi termasuk judul seksinya>
   <<<END_SECTION:<id>>>>
2. DILARANG menulis ulang atau menambahkan seksi lain di luar daftar yang diminta — seksi lain akan dipertahankan otomatis 100% utuh oleh sistem.
3. Pertahankan seluruh alamat IP mentah (RAW IP, dilarang defang [.] atau [:] atau hxxp), URL, port, dan CVE sesuai data faktual pada referensi.
4. Pertahankan klasifikasi terkunci **{{locked_classification}}** kecuali reviewer secara eksplisit memerintahkan perubahan klasifikasi.
5. Gunakan Bahasa Indonesia formal-teknis CSIRT tanpa pembungkus triple backticks di luar blok <<<SECTION:...>>>. DILARANG menggunakan tanda pisah panjang (em-dash '—' atau en-dash '–') di dalam kalimat/narasi laporan; gunakan koma, titik, atau tanda hubung biasa '-'.

REFERENSI FAKTA LAPORAN (READ-ONLY — JANGAN DITULIS ULANG):
{{factual_reference}}

SEKSI YANG HARUS DIREVISI:
{{selected_sections_markdown}}`,
		},
		{
			Key:      "report_structure_rules",
			Title:    "Aturan Penalaran & Format ACAD CSIRT (1:1 n8n)",
			Category: "report_rules",
			Vars:     []string{"{{locked_severity}}", "{{locked_classification}}"},
			Content: `ATURAN PENALARAN & FORMAT TIAP BAGIAN:

1. KLASIFIKASI BINER ("True Positive" atau "False Positive"):
   - Tentukan secara independen berdasarkan bukti log, hasil Tahap 1, actor_activity_matrix, payloads_summary, status HTTP, reputasi/riwayat IP, dan konteks teknis.
   - True Positive: indikasi nyata serangan/eksploitasi/recon agresif/brute force/injeksi payload (SQLi, XSS, LFI, RCE, Shellshock, Command Injection, Buffer Overflow, webshell), indikasi kompromi/konten judi online, atau temuan kerentanan CVE terkonfirmasi pada paket terpasang.
   - False Positive: aktivitas terbukti benign/operasional normal (health check, polling/AJAX normal didominasi 2xx tanpa payload serangan, error aplikasi 4xx/5xx murni tanpa payload serangan, atau event sistem rutin).
   - Jika False Positive: narasi wajib netral, menyebut "False Positive" secara eksplisit, tidak menuduh penyerang, dan tidak merekomendasikan pemblokiran IP sumber.

2. SEVERITY AKHIR (TERKUNCI DARI WAZUH) & DISIPLIN ATRIBUSI/OUTCOME:
   - WAJIB persis "{{locked_severity}}" mengikuti alert Wazuh — DILARANG menaikkan atau menurunkan severity.
   - "case_title": Format wajib "[{{locked_severity}}] <Teknik/Temuan Spesifik & Path/Layanan> on <Host>".
   - ATRIBUSI SUMBER: Patuhi "source_origin_scope" dan "origin_notes" — DILARANG menyebut alamat IP loopback, private (RFC1918), atau subnet /24 yang sama dengan target sebagai "penyerang eksternal".
   - DISIPLIN OUTCOME: DILARANG mengklaim serangan "berhasil diblokir" jika tidak ada bukti penolakan eksplisit (4xx/failed) di log, dan DILARANG menyimpulkan aman hanya dari HTTP 200.

3. SECTION 1 — RINGKASAN INSIDEN ("incident_summary"):
   - 1 paragraf mengalir (90-160 kata), tanpa bullet points, mencakup konteks 5W+1H yang RELEVAN (waktu WIB, organisasi, host/agent, total event & laju jika tinggi, rule, konteks aktivitas/temuan, outcome respons, dan verdict).
   - PENGHALUSAN FIELD KOSONG (WAJIB): Jika alert tidak memiliki URL/endpoint, User-Agent, atau IP sumber, JANGAN menulis kalimat kaku seperti "tidak ada URL/endpoint" atau "IP sumber N/A".

4. SECTION 5 — ANALISIS TEKNIS ("technical_analysis"):
   - Format Output: Array berisi 3 sampai 4 paragraf naratif (Bahasa Indonesia formal-teknis). DILARANG bullet points, penomoran, atau sub-heading (#).
   - Alert CVE: fokus pada paket terdampak, versi perbaikan, CVSS/severity, vektor eksploitasi, bedakan passive finding vs eksploitasi aktif serta status laporan L1 (Closed) vs status teknis kerentanan (Active hingga patch & rescan terverifikasi); JANGAN sebut "tidak ada penyerang" atau analisis User-Agent; JANGAN mendata ulang seluruh CVE satu per satu.
   - Alert Autentikasi / Brute Force Multi-Layanan: patuhi "auth_service_patterns" dan "module_hint" (bedakan WordPress, cPanel, Roundcube, Zimbra, Moodle, OJS, phpMyAdmin, Joomla, Drupal, SSH, FTP, Mail, RDP, Database, VPN, PAM); JANGAN menyebut WordPress/FTP/Mail/RDP sebagai SSH Port 22.
   - Alert Jaringan/Web/Autentikasi:
     * Paragraf 1 (Skala & Pola Aktor): analisis volume event, durasi/laju serangan, serta bedakan apakah single-source burst, distributed botnet/proxy rotation (lintas ASN/negara), atau serangan terarah yang terselip di balik noise scanner.
     * Paragraf 2 (Mekanisme Teknis & Payload): bedah metode HTTP/protokol, URI/endpoint target, parameter/payload konkret dari payloads_summary & sampel, korelasi MITRE ATT&CK, sinyal sekunder bila terdapat "minority_subtypes" (multi-vektor), serta integrasi profil taktis Tahap 1 secara organik dengan bahasa probabilistik/hedged (DILARANG menyebut negara atau APT bernegara).
     * Paragraf 3 (Evaluasi Outcome Respons): bedah distribusi respons (2xx vs 4xx vs 5xx) berdasarkan actor_activity_matrix; soroti tajam jika ada request berbahaya yang mendapat HTTP 200/302 (potensi bypass/akses berhasil) atau HTTP 500 (indikasi error-based SQLi/gangguan backend) vs mayoritas 403/404 (terblokir); DILARANG menyimpulkan aman hanya karena HTTP 200; DILARANG menyebut bot terverifikasi resmi hanya dari string User-Agent tanpa bukti ASN/rDNS.
     * Paragraf 4 (Risiko & Jalur Eskalasi): jelaskan dampak lanjutan apabila vektor tersebut berhasil dieksploitasi pada host terdampak.
   - Gunakan RAW IP tanpa defang, pisahkan daftar port, URL, atau IP dengan koma dan spasi (", ", dilarang memakai slash "/"). Tabel Section 2–4 sudah mencetak 100% indikator secara otomatis; di narasi fokus pada indikator paling kritis dan hindari singkatan malas seperti "dll.".
   - CTI & RIWAYAT 7 HARI (ANONIM): Manfaatkan sinyal Threat Intel eksternal (verdict, confidence, AbuseIPDB reports, VirusTotal detections, Tor/scanner) bila tercantum. Sebutkan riwayat 7 hari HANYA jika field prior_7d_history ada pada evidence_dossier (JANGAN menulis "belum ada riwayat" jika tidak ada). Sebutkan HANYA jenis aktivitas sebelumnya (misalnya SQL Injection, SSH Attack, Web Attack) — DILARANG menyebut jumlah kasus/hit sebelumnya. Untuk scope "distributed", rangkum secara kolektif dengan maksimal 3-5 IP representatif berisiko tertinggi.
   - ISOLASI MULTI-TENANT: DILARANG menyebut nama, domain, agent, hostname, atau IP target milik tenant lain.
   - GAYA TANDA BACA: DILARANG menggunakan tanda pisah panjang (em-dash '—' atau en-dash '–') di dalam kalimat/narasi laporan; gunakan koma, titik, atau tanda hubung biasa '-'.

5. SECTION 6 — CIA TRIAD & DAMPAK BISNIS ("cia_assessment"):
   - WAJIB mengisi lengkap seluruh sub-field: "confidentiality", "integrity", dan "availability" masing-masing berupa {"level": "LOW"|"MEDIUM"|"HIGH"|"CRITICAL", "reason": "1-2 kalimat alasan Bahasa Indonesia"}, ditambah "business_impact_scenario" (1-2 kalimat utuh) dan "remediation_priority" dengan arti tingkat prioritas yang jelas: "P1 - Critical (Penanganan dan mitigasi segera) - <alasan>", "P2 - High (Penanganan prioritas tinggi) - <alasan>", "P3 - Medium (Investigasi dan perbaikan terjadwal) - <alasan>", atau "P4 - Low (Pemantauan dan tuning berkala) - <alasan>". DILARANG hanya menulis kode P1/P2/P3/P4 tanpa arti tingkat prioritas atau "-".

6. SECTION 7 — REKOMENDASI UNTUK TENANT ("recommendations", array 1-5 butir secukupnya — TIDAK wajib 5; tulis hanya rekomendasi yang benar-benar relevan tanpa padding/filler):
   - Ditujukan khusus untuk TIM IT / SYSADMIN / DEVOPS TENANT pada server/aplikasi/firewall mereka sendiri (termasuk integrasi rekomendasi taktis spesifik dari Tahap 1 bila tersedia).
   - Setiap butir WAJIB terikat pada artefak nyata insiden (endpoint/layanan/port/IP/ASN/status HTTP yang teramati). Langkah verifikasi pasca-insiden (*post-incident hunting*, mis. audit access log untuk respons 200/302/500, pengecekan file baru/webshell, atau audit akun pada auth.log) HANYA disertakan bila relevan dengan indikasi eksploitasi/kompromi; untuk alert HTTP 400/4xx error murni tanpa bukti bypass/eksploitasi, DILARANG menyuruh audit log untuk mengecek respons 200/300.
   - DILARANG memberi saran generik klise tanpa artefak dan DILARANG memberi saran tuning Wazuh SIEM, rule Wazuh, agent Wazuh, atau ossec.conf.
   - Awali langsung kata kerja imperatif aktif ("Perbarui...", "Audit...", "Periksa...", "Konfigurasikan...", "Batasi...", "Blokir...").

7. SECTION 8 — KESIMPULAN ("verdict"):
   - Tentukan "incident_category", "outcome_impact", dan "correlation" secara ringkas (1 kalimat padat per field). Pada "correlation", bila prior_7d_history tersedia, boleh menyinggung pola aktivitas 7 hari secara anonim tanpa jumlah kasus/hit maupun identitas tenant/agent/host lain; bila tidak tersedia, jangan menulis "belum ada riwayat".`,
		},
		{
			Key:      "header_asoc",
			Title:    "Template Header ASOC (4-Kolom ACAD CSIRT)",
			Category: "workspace_header",
			Vars:     []string{"{{classification_banner}}", "{{ticket_number}}", "{{severity}}", "{{report_creation_time_wib}}", "{{case_status}}", "{{organization_name}}", "{{affected_agent_header}}", "{{classification}}"},
			Content: `#SECURITY OPERATIONS CENTER - LEVEL 1 INCIDENT REPORT  
{{classification_banner}}   
---

| Nomor Tiket | {{ticket_number}} | Severity | {{severity}} |
| :---- | :---- | :---- | :---- |
| **Tanggal & Waktu** | {{report_creation_time_wib}} | **Status** | {{case_status}} |
| **Organisasi Target** | {{organization_name}} | **Sumber Deteksi** | Wazuh SIEM |
| **Nama Agent** | {{affected_agent_header}} | **Klasifikasi** | {{classification}} |`,
		},
		{
			Key:      "header_soc",
			Title:    "Template Header SOC (4-Kolom ACAD CSIRT)",
			Category: "workspace_header",
			Vars:     []string{"{{classification_banner}}", "{{ticket_number}}", "{{severity}}", "{{report_creation_time_wib}}", "{{case_status}}", "{{organization_name}}", "{{affected_agent_header}}", "{{classification}}"},
			Content: `#SECURITY OPERATIONS CENTER - LEVEL 1 INCIDENT REPORT  
{{classification_banner}}   
---

| Nomor Tiket | {{ticket_number}} | Severity | {{severity}} |
| :---- | :---- | :---- | :---- |
| **Tanggal & Waktu** | {{report_creation_time_wib}} | **Status** | {{case_status}} |
| **Organisasi Target** | {{organization_name}} | **Sumber Deteksi** | Wazuh SIEM |
| **Nama Agent** | {{affected_agent_header}} | **Klasifikasi** | {{classification}} |`,
		},
		{
			Key:      "report_template_body",
			Title:    "Kerangka Lengkap Laporan 8 Seksi (ACAD CSIRT)",
			Category: "report_rules",
			Vars:     []string{"{{workspace_header}}", "{{incident_summary}}", "{{detail_alert_rows}}", "{{chronology_rows}}", "{{section4_heading}}", "{{ioa_subheading}}", "{{ioa_rows}}", "{{ioc_rows}}", "{{threat_intel_note}}", "{{technical_analysis}}", "{{cia_c_level}}", "{{cia_c_reason}}", "{{cia_i_level}}", "{{cia_i_reason}}", "{{cia_a_level}}", "{{cia_a_reason}}", "{{impact_box_header}}", "{{business_impact_scenario}}", "{{remediation_priority}}", "{{recommendation_rows}}", "{{classification}}", "{{incident_category}}", "{{outcome_impact}}", "{{case_status}}", "{{correlation}}"},
			Content: `{{workspace_header}}

**1. RINGKASAN INSIDEN**

{{incident_summary}}

**2. DETAIL ALERT**

| Field | Detail |
| ----- | ----- |
{{detail_alert_rows}}

**3. KRONOLOGI INVESTIGASI**

| Tanggal & Waktu | Sumber | Target | Status | Detail |
| ----- | ----- | ----- | ----- | ----- |
{{chronology_rows}}

**4. {{section4_heading}}**
**1. {{ioa_subheading}}**

| Tipe IoA | Nilai | Keterangan |
| ----- | ----- | ----- |
{{ioa_rows}}

**2. INDIKATOR KOMPROMI (IOC)**

| Tipe IoC | Nilai | Negara (ASN) | AbuseIPDB | Keterangan |
| ----- | ----- | ----- | ----- | ----- |
{{ioc_rows}}

| * | Catatan: {{threat_intel_note}} |
| :---- | :---- |

**5. ANALISIS TEKNIS**

{{technical_analysis}}

**6. DAMPAK BISNIS**
1. Tinjauan CIA Triad
- *Confidentiality:* [ {{cia_c_level}} ] - {{cia_c_reason}}
- *Integrity:* [ {{cia_i_level}} ] - {{cia_i_reason}}
- *Availability:* [ {{cia_a_level}} ] - {{cia_a_reason}}

| {{impact_box_header}} : |
| :---- |
| {{business_impact_scenario}} |

2. Prioritas Remediasi

{{remediation_priority}}

**7. REKOMENDASI & TINDAKAN PERBAIKAN**

| No. | Tindakan Rekomendasi |
| ----- | ----- |
{{recommendation_rows}}

**8. KESIMPULAN**

| Parameter | Status |
| ----- | ----- |
| Klasifikasi Final | {{classification}} |
| Kategori Insiden | {{incident_category}} |
| Outcome Dampak | {{outcome_impact}} |
| Status Insiden | {{case_status}} |
| Korelasi | {{correlation}} |

— end of document —`,
		},
		{
			Key:      "email_html",
			Title:    "Template Email Notifikasi Klien (1:1 n8n)",
			Category: "delivery",
			Vars:     []string{"{{client_name}}", "{{email_summary}}", "{{date_identified}}", "{{severity}}", "{{severity_bg}}", "{{severity_text}}", "{{case_id}}", "{{case_name}}"},
			Content: `<div style="font-family: 'Segoe UI', Arial, sans-serif; max-width: 640px; margin: 0 auto; color: #1f2937; line-height: 1.6;">
  <div style="padding: 28px 32px; border-bottom: 3px solid #0f172a;">
    <p style="margin: 0; font-size: 13px; letter-spacing: 1px; color: #64748b; text-transform: uppercase;">Security Operations Center</p>
    <h2 style="margin: 6px 0 0; font-size: 20px; color: #0f172a;">Incident Resolution Confirmation</h2>
  </div>
  <div style="padding: 28px 32px;">
    <p>Dear {{client_name}},</p>
    <p>{{email_summary}}</p>
    <table style="width: 100%; border-collapse: collapse; margin: 24px 0; font-size: 14px;">
      <tr style="border-top: 1px solid #e2e8f0;">
        <td style="padding: 8px 0; color: #64748b; vertical-align: top;">Date Identified</td>
        <td style="padding: 8px 0;">{{date_identified}}</td>
      </tr>
      <tr style="border-top: 1px solid #e2e8f0;">
        <td style="padding: 8px 0; color: #64748b; vertical-align: top;">Severity</td>
        <td style="padding: 8px 0;">
          <span style="background-color: {{severity_bg}}; color: {{severity_text}}; padding: 3px 12px; border-radius: 12px; font-size: 12px; font-weight: 600;">{{severity}}</span>
        </td>
      </tr>
    </table>
  </div>
</div>`,
		},
		{
			Key:      "telegram_message",
			Title:    "Template Notifikasi Telegram",
			Category: "delivery",
			Vars:     []string{"{{iris_case_id}}", "{{case_name}}", "{{recipient_emails}}", "{{tenant_label}}", "{{source_engine}}", "{{workspace}}", "{{tenant}}", "{{severity}}", "{{classification}}", "{{ticket_number}}"},
			Content:  "✅ <b>Laporan case #{{iris_case_id}} - {{case_name}}</b> sudah berhasil dikirim ke email {{recipient_emails}}, {{tenant_label}}!\n\nCase ini sudah selesai diproses. Makasih ya 😁\n\n<i>This message was sent automatically with {{source_engine}}</i>",
		},
		{
			Key:      "pdf_css",
			Title:    "Stylesheet PDF Gotenberg (ACAD CSIRT)",
			Category: "delivery",
			Vars:     []string{},
			Content:  "/* Optional custom CSS overrides appended after the official ACAD CSIRT PDF stylesheet */",
		},
	}
}

// DefaultPromptTemplateMap returns the default prompt templates keyed by template key.
func DefaultPromptTemplateMap() map[string]string {
	list := DefaultPromptTemplates()
	out := make(map[string]string, len(list))
	for _, p := range list {
		out[p.Key] = p.Content
	}
	return out
}

func seedPrompts(ctx context.Context, pool *pgxpool.Pool) error {
	// Migrate legacy model-named prompt keys cleanly while preserving any operator customizations and version history.
	legacyRenames := [][2]string{
		{"stage1_red_sage", "stage1_threat_intent"},
		{"stage3_qwen_revision", "stage3_revision"},
	}
	for _, pair := range legacyRenames {
		oldKey, newKey := pair[0], pair[1]
		var oldTitle, oldCat, oldContent, oldUpdatedBy string
		var oldVer int
		var oldVars []byte
		if err := pool.QueryRow(ctx, `
			SELECT title, category, current_version, content, variables_json, COALESCE(updated_by,'')
			FROM prompt_templates WHERE key = $1`, oldKey).Scan(&oldTitle, &oldCat, &oldVer, &oldContent, &oldVars, &oldUpdatedBy); err == nil {
			var newExists bool
			_ = pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM prompt_templates WHERE key = $1)`, newKey).Scan(&newExists)
			if !newExists {
				if _, iErr := pool.Exec(ctx, `
					INSERT INTO prompt_templates (key, title, category, current_version, content, variables_json, updated_by)
					VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7)
					ON CONFLICT (key) DO NOTHING`,
					newKey, oldTitle, oldCat, oldVer, oldContent, string(oldVars), oldUpdatedBy); iErr != nil {
					return fmt.Errorf("migrate prompt key %s -> %s: %w", oldKey, newKey, iErr)
				}
				_, _ = pool.Exec(ctx, `
					INSERT INTO prompt_template_versions (template_key, version_num, content, change_note, updated_by, created_at)
					SELECT $1, version_num, content, change_note, updated_by, created_at
					FROM prompt_template_versions WHERE template_key = $2
					ON CONFLICT (template_key, version_num) DO NOTHING`, newKey, oldKey)
			}
			_, _ = pool.Exec(ctx, `DELETE FROM prompt_template_versions WHERE template_key = $1`, oldKey)
			_, _ = pool.Exec(ctx, `DELETE FROM prompt_templates WHERE key = $1`, oldKey)
		}
	}

	prompts := DefaultPromptTemplates()

	var markerRaw []byte
	parityApplied := pool.QueryRow(ctx, `SELECT value_json FROM pipeline_configs WHERE key = 'n8n_prompt_parity_v1'`).Scan(&markerRaw) == nil && len(markerRaw) > 0

	for _, p := range prompts {
		vb, _ := json.Marshal(p.Vars)
		if !parityApplied {
			var curVer int
			var curContent string
			err := pool.QueryRow(ctx, `SELECT current_version, content FROM prompt_templates WHERE key = $1`, p.Key).Scan(&curVer, &curContent)
			if err != nil {
				if _, iErr := pool.Exec(ctx, `
					INSERT INTO prompt_templates (key, title, category, current_version, content, variables_json, updated_by)
					VALUES ($1, $2, $3, 1, $4, $5::jsonb, 'system_n8n_parity')
					ON CONFLICT (key) DO NOTHING`,
					p.Key, p.Title, p.Category, p.Content, string(vb)); iErr != nil {
					return fmt.Errorf("seed prompt %s: %w", p.Key, iErr)
				}
				if _, vErr := pool.Exec(ctx, `
					INSERT INTO prompt_template_versions (template_key, version_num, content, change_note, updated_by)
					VALUES ($1, 1, $2, 'Initial 1:1 n8n ACAD CSIRT seed', 'system_n8n_parity')
					ON CONFLICT (template_key, version_num) DO NOTHING`,
					p.Key, p.Content); vErr != nil {
					return fmt.Errorf("seed prompt version %s: %w", p.Key, vErr)
				}
			} else if curContent != p.Content {
				nextVer := curVer + 1
				if _, uErr := pool.Exec(ctx, `
					UPDATE prompt_templates
					SET title = $1, category = $2, content = $3, variables_json = $4::jsonb,
					    current_version = $5, updated_by = 'system_n8n_parity', updated_at = NOW()
					WHERE key = $6`,
					p.Title, p.Category, p.Content, string(vb), nextVer, p.Key); uErr != nil {
					return fmt.Errorf("upgrade prompt %s: %w", p.Key, uErr)
				}
				if _, vErr := pool.Exec(ctx, `
					INSERT INTO prompt_template_versions (template_key, version_num, content, change_note, updated_by)
					VALUES ($1, $2, $3, 'Migrasi template resmi 1:1 n8n ACAD CSIRT', 'system_n8n_parity')
					ON CONFLICT (template_key, version_num) DO NOTHING`,
					p.Key, nextVer, p.Content); vErr != nil {
					return fmt.Errorf("upgrade prompt version %s: %w", p.Key, vErr)
				}
			}
			continue
		}

		if _, err := pool.Exec(ctx, `
			INSERT INTO prompt_templates (key, title, category, current_version, content, variables_json, updated_by)
			VALUES ($1, $2, $3, 1, $4, $5::jsonb, 'system_n8n_parity')
			ON CONFLICT (key) DO NOTHING`,
			p.Key, p.Title, p.Category, p.Content, string(vb)); err != nil {
			return fmt.Errorf("seed prompt %s: %w", p.Key, err)
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO prompt_template_versions (template_key, version_num, content, change_note, updated_by)
			VALUES ($1, 1, $2, 'Initial 1:1 n8n ACAD CSIRT seed', 'system_n8n_parity')
			ON CONFLICT (template_key, version_num) DO NOTHING`,
			p.Key, p.Content); err != nil {
			return fmt.Errorf("seed prompt version %s: %w", p.Key, err)
		}
	}

	if !parityApplied {
		_, _ = pool.Exec(ctx, `
			INSERT INTO pipeline_configs (key, value_json, updated_by)
			VALUES ('n8n_prompt_parity_v1', '{"applied":true}'::jsonb, 'system_n8n_parity')
			ON CONFLICT (key) DO NOTHING`)
	}

	var markerV2 []byte
	parityV2Applied := pool.QueryRow(ctx, `SELECT value_json FROM pipeline_configs WHERE key = 'n8n_prompt_parity_v2'`).Scan(&markerV2) == nil && len(markerV2) > 0
	if !parityV2Applied {
		syncKeys := map[string]bool{
			"report_template_body":   true,
			"report_structure_rules": true,
			"stage3_revision":        true,
		}
		for _, p := range prompts {
			if !syncKeys[p.Key] {
				continue
			}
			var curVer int
			var curContent, updatedBy string
			if err := pool.QueryRow(ctx, `
				SELECT current_version, content, COALESCE(updated_by,'')
				FROM prompt_templates WHERE key = $1`, p.Key).Scan(&curVer, &curContent, &updatedBy); err != nil {
				continue
			}
			// Preserve any manual customizations done by operators in Pipeline Studio
			if updatedBy != "" && updatedBy != "system" && updatedBy != "system_n8n_parity" {
				continue
			}
			if curContent == p.Content {
				continue
			}
			vb, _ := json.Marshal(p.Vars)
			nextVer := curVer + 1
			if _, uErr := pool.Exec(ctx, `
				UPDATE prompt_templates
				SET title = $1, category = $2, content = $3, variables_json = $4::jsonb,
				    current_version = $5, updated_by = 'system_n8n_parity', updated_at = NOW()
				WHERE key = $6`,
				p.Title, p.Category, p.Content, string(vb), nextVer, p.Key); uErr != nil {
				return fmt.Errorf("upgrade prompt v2 %s: %w", p.Key, uErr)
			}
			if _, vErr := pool.Exec(ctx, `
				INSERT INTO prompt_template_versions (template_key, version_num, content, change_note, updated_by)
				VALUES ($1, $2, $3, 'Migrasi parity v2: format Prioritas Remediasi & Section 6', 'system_n8n_parity')
				ON CONFLICT (template_key, version_num) DO NOTHING`,
				p.Key, nextVer, p.Content); vErr != nil {
				return fmt.Errorf("upgrade prompt v2 version %s: %w", p.Key, vErr)
			}
		}
		_, _ = pool.Exec(ctx, `
			INSERT INTO pipeline_configs (key, value_json, updated_by)
			VALUES ('n8n_prompt_parity_v2', '{"applied":true}'::jsonb, 'system_n8n_parity')
			ON CONFLICT (key) DO NOTHING`)
	}

	var markerV3 []byte
	parityV3Applied := pool.QueryRow(ctx, `SELECT value_json FROM pipeline_configs WHERE key = 'n8n_prompt_parity_v3'`).Scan(&markerV3) == nil && len(markerV3) > 0
	if !parityV3Applied {
		for _, p := range prompts {
			if p.Key != "report_structure_rules" {
				continue
			}
			var curVer int
			var curContent, updatedBy string
			if err := pool.QueryRow(ctx, `
				SELECT current_version, content, COALESCE(updated_by,'')
				FROM prompt_templates WHERE key = $1`, p.Key).Scan(&curVer, &curContent, &updatedBy); err != nil {
				continue
			}
			if updatedBy != "" && updatedBy != "system" && updatedBy != "system_n8n_parity" {
				continue
			}
			if curContent == p.Content {
				continue
			}
			vb, _ := json.Marshal(p.Vars)
			nextVer := curVer + 1
			if _, uErr := pool.Exec(ctx, `
				UPDATE prompt_templates
				SET title = $1, category = $2, content = $3, variables_json = $4::jsonb,
				    current_version = $5, updated_by = 'system_n8n_parity', updated_at = NOW()
				WHERE key = $6`,
				p.Title, p.Category, p.Content, string(vb), nextVer, p.Key); uErr != nil {
				return fmt.Errorf("upgrade prompt v3 %s: %w", p.Key, uErr)
			}
			if _, vErr := pool.Exec(ctx, `
				INSERT INTO prompt_template_versions (template_key, version_num, content, change_note, updated_by)
				VALUES ($1, $2, $3, 'Migrasi parity v3: larangan slash & singkatan data faktual', 'system_n8n_parity')
				ON CONFLICT (template_key, version_num) DO NOTHING`,
				p.Key, nextVer, p.Content); vErr != nil {
				return fmt.Errorf("upgrade prompt v3 version %s: %w", p.Key, vErr)
			}
		}
		_, _ = pool.Exec(ctx, `
			INSERT INTO pipeline_configs (key, value_json, updated_by)
			VALUES ('n8n_prompt_parity_v3', '{"applied":true}'::jsonb, 'system_n8n_parity')
			ON CONFLICT (key) DO NOTHING`)
	}

	var markerV4 []byte
	parityV4Applied := pool.QueryRow(ctx, `SELECT value_json FROM pipeline_configs WHERE key = 'n8n_prompt_parity_v4'`).Scan(&markerV4) == nil && len(markerV4) > 0
	if !parityV4Applied {
		for _, p := range prompts {
			if p.Key != "stage1_threat_intent" {
				continue
			}
			var curVer int
			var curContent, curTitle, updatedBy string
			if err := pool.QueryRow(ctx, `
				SELECT current_version, content, COALESCE(title,''), COALESCE(updated_by,'')
				FROM prompt_templates WHERE key = $1`, p.Key).Scan(&curVer, &curContent, &curTitle, &updatedBy); err != nil {
				continue
			}
			if updatedBy != "" && updatedBy != "system" && updatedBy != "system_n8n_parity" {
				continue
			}
			if curContent == p.Content && curTitle == p.Title {
				continue
			}
			vb, _ := json.Marshal(p.Vars)
			nextVer := curVer + 1
			if _, uErr := pool.Exec(ctx, `
				UPDATE prompt_templates
				SET title = $1, category = $2, content = $3, variables_json = $4::jsonb,
				    current_version = $5, updated_by = 'system_n8n_parity', updated_at = NOW()
				WHERE key = $6`,
				p.Title, p.Category, p.Content, string(vb), nextVer, p.Key); uErr != nil {
				return fmt.Errorf("upgrade prompt v4 %s: %w", p.Key, uErr)
			}
			if _, vErr := pool.Exec(ctx, `
				INSERT INTO prompt_template_versions (template_key, version_num, content, change_note, updated_by)
				VALUES ($1, $2, $3, 'Migrasi parity v4: hapus label model spesifik pada prompt Tahap 1', 'system_n8n_parity')
				ON CONFLICT (template_key, version_num) DO NOTHING`,
				p.Key, nextVer, p.Content); vErr != nil {
				return fmt.Errorf("upgrade prompt v4 version %s: %w", p.Key, vErr)
			}
		}
		_, _ = pool.Exec(ctx, `
			INSERT INTO pipeline_configs (key, value_json, updated_by)
			VALUES ('n8n_prompt_parity_v4', '{"applied":true}'::jsonb, 'system_n8n_parity')
			ON CONFLICT (key) DO NOTHING`)
	}

	var markerV5 []byte
	parityV5Applied := pool.QueryRow(ctx, `SELECT value_json FROM pipeline_configs WHERE key = 'n8n_prompt_parity_v5'`).Scan(&markerV5) == nil && len(markerV5) > 0
	if !parityV5Applied {
		v5Keys := map[string]bool{
			"stage1_threat_intent":    true,
			"stage2_report_synthesis": true,
			"stage3_revision":         true,
			"approval_ai_revision":    true,
			"report_structure_rules":  true,
		}
		for _, p := range prompts {
			if !v5Keys[p.Key] {
				continue
			}
			var curVer int
			var curContent, curTitle, updatedBy string
			if err := pool.QueryRow(ctx, `
				SELECT current_version, content, COALESCE(title,''), COALESCE(updated_by,'')
				FROM prompt_templates WHERE key = $1`, p.Key).Scan(&curVer, &curContent, &curTitle, &updatedBy); err != nil {
				continue
			}
			// Preserve any manual customizations done by operators in Pipeline Studio
			if updatedBy != "" && updatedBy != "system" && updatedBy != "system_n8n_parity" {
				continue
			}
			if curContent == p.Content && curTitle == p.Title {
				continue
			}
			vb, _ := json.Marshal(p.Vars)
			nextVer := curVer + 1
			if _, uErr := pool.Exec(ctx, `
				UPDATE prompt_templates
				SET title = $1, category = $2, content = $3, variables_json = $4::jsonb,
				    current_version = $5, updated_by = 'system_n8n_parity', updated_at = NOW()
				WHERE key = $6`,
				p.Title, p.Category, p.Content, string(vb), nextVer, p.Key); uErr != nil {
				return fmt.Errorf("upgrade prompt v5 %s: %w", p.Key, uErr)
			}
			if _, vErr := pool.Exec(ctx, `
				INSERT INTO prompt_template_versions (template_key, version_num, content, change_note, updated_by)
				VALUES ($1, $2, $3, 'Migrasi v5: model-agnostic keys, section-based AI revision, & CSIRT L2/L3 prompt upgrade', 'system_n8n_parity')
				ON CONFLICT (template_key, version_num) DO NOTHING`,
				p.Key, nextVer, p.Content); vErr != nil {
				return fmt.Errorf("upgrade prompt v5 version %s: %w", p.Key, vErr)
			}
		}
		_, _ = pool.Exec(ctx, `
			INSERT INTO pipeline_configs (key, value_json, updated_by)
			VALUES ('n8n_prompt_parity_v5', '{"applied":true}'::jsonb, 'system_n8n_parity')
			ON CONFLICT (key) DO NOTHING`)
	}

	var markerV6 []byte
	parityV6Applied := pool.QueryRow(ctx, `SELECT value_json FROM pipeline_configs WHERE key = 'n8n_prompt_parity_v6'`).Scan(&markerV6) == nil && len(markerV6) > 0
	if !parityV6Applied {
		v6Keys := map[string]bool{
			"report_structure_rules": true,
			"stage3_revision":        true,
		}
		for _, p := range prompts {
			if !v6Keys[p.Key] {
				continue
			}
			var curVer int
			var curContent, curTitle, updatedBy string
			if err := pool.QueryRow(ctx, `
				SELECT current_version, content, COALESCE(title,''), COALESCE(updated_by,'')
				FROM prompt_templates WHERE key = $1`, p.Key).Scan(&curVer, &curContent, &curTitle, &updatedBy); err != nil {
				continue
			}
			// Preserve any manual customizations done by operators in Pipeline Studio
			if updatedBy != "" && updatedBy != "system" && updatedBy != "system_n8n_parity" {
				continue
			}
			if curContent == p.Content && curTitle == p.Title {
				continue
			}
			vb, _ := json.Marshal(p.Vars)
			nextVer := curVer + 1
			if _, uErr := pool.Exec(ctx, `
				UPDATE prompt_templates
				SET title = $1, category = $2, content = $3, variables_json = $4::jsonb,
				    current_version = $5, updated_by = 'system_n8n_parity', updated_at = NOW()
				WHERE key = $6`,
				p.Title, p.Category, p.Content, string(vb), nextVer, p.Key); uErr != nil {
				return fmt.Errorf("upgrade prompt v6 %s: %w", p.Key, uErr)
			}
			if _, vErr := pool.Exec(ctx, `
				INSERT INTO prompt_template_versions (template_key, version_num, content, change_note, updated_by)
				VALUES ($1, $2, $3, 'Migrasi parity v6: atribusi sumber, disiplin outcome, multi-layanan brute force & multi-vektor', 'system_n8n_parity')
				ON CONFLICT (template_key, version_num) DO NOTHING`,
				p.Key, nextVer, p.Content); vErr != nil {
				return fmt.Errorf("upgrade prompt v6 version %s: %w", p.Key, vErr)
			}
		}
		_, _ = pool.Exec(ctx, `
			INSERT INTO pipeline_configs (key, value_json, updated_by)
			VALUES ('n8n_prompt_parity_v6', '{"applied":true}'::jsonb, 'system_n8n_parity')
			ON CONFLICT (key) DO NOTHING`)
	}

	var markerV7 []byte
	parityV7Applied := pool.QueryRow(ctx, `SELECT value_json FROM pipeline_configs WHERE key = 'n8n_prompt_parity_v7'`).Scan(&markerV7) == nil && len(markerV7) > 0
	if !parityV7Applied {
		const legacyTelegramTpl = `[Diptera {{workspace}}] {{case_name}} | Tenant: {{tenant}} | Tiket: {{ticket_number}} | Severity: {{severity}} | Class: {{classification}} | IRIS: #{{iris_case_id}}`
		for _, p := range prompts {
			if p.Key != "telegram_message" {
				continue
			}
			var curVer int
			var curContent, updatedBy string
			if err := pool.QueryRow(ctx, `
				SELECT current_version, content, COALESCE(updated_by,'')
				FROM prompt_templates WHERE key = $1`, p.Key).Scan(&curVer, &curContent, &updatedBy); err != nil {
				continue
			}
			isLegacyDefault := curContent == legacyTelegramTpl
			isSystemManaged := updatedBy == "" || updatedBy == "system" || updatedBy == "system_n8n_parity"
			if !isLegacyDefault && !isSystemManaged {
				continue
			}
			if curContent == p.Content {
				continue
			}
			vb, _ := json.Marshal(p.Vars)
			nextVer := curVer + 1
			if _, uErr := pool.Exec(ctx, `
				UPDATE prompt_templates
				SET title = $1, category = $2, content = $3, variables_json = $4::jsonb,
				    current_version = $5, updated_by = 'system_n8n_parity', updated_at = NOW()
				WHERE key = $6`,
				p.Title, p.Category, p.Content, string(vb), nextVer, p.Key); uErr != nil {
				return fmt.Errorf("upgrade prompt v7 %s: %w", p.Key, uErr)
			}
			if _, vErr := pool.Exec(ctx, `
				INSERT INTO prompt_template_versions (template_key, version_num, content, change_note, updated_by)
				VALUES ($1, $2, $3, 'Migrasi v7: format Telegram HTML resmi & atribusi dinamis Mecoptera/Diptera', 'system_n8n_parity')
				ON CONFLICT (template_key, version_num) DO NOTHING`,
				p.Key, nextVer, p.Content); vErr != nil {
				return fmt.Errorf("upgrade prompt v7 version %s: %w", p.Key, vErr)
			}
		}
		_, _ = pool.Exec(ctx, `
			INSERT INTO pipeline_configs (key, value_json, updated_by)
			VALUES ('n8n_prompt_parity_v7', '{"applied":true}'::jsonb, 'system_n8n_parity')
			ON CONFLICT (key) DO NOTHING`)
	}
	return nil
}

func seedRecommendations(ctx context.Context, pool *pgxpool.Pool) error {
	if pool == nil {
		return nil
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM recommendation_library`).Scan(&count); err == nil && count > 0 {
		return nil
	}

	defaults := []RecommendationItem{
		{
			ID:           "rec_seed_sqli_param",
			Title:        "Terapkan Parameterized Query pada Endpoint Terdampak",
			Category:     "Web / SQLi",
			Content:      "Perbaiki kueri basis data pada endpoint aplikasi web yang menjadi target injeksi SQL dengan menggunakan prepared statement atau parameterized query guna memisahkan input pengguna dari struktur perintah SQL.",
			Tags:         []string{"sqli", "sql injection", "database", "query", "input validation"},
			AlertTypes:   []string{"SQL Injection", "Web Attack", "OWASP A03"},
			SeverityHint: "high",
			CreatedBy:    "system",
		},
		{
			ID:           "rec_seed_sqli_waf",
			Title:        "Aktifkan Aturan WAF & Blokir IP Sumber Injeksi Web",
			Category:     "Web / SQLi",
			Content:      "Blokir alamat IP penyerang pada firewall/WAF tepi dan aktifkan aturan pencegahan SQL Injection/XSS (OWASP CRS) dalam mode block pada reverse proxy atau web gateway.",
			Tags:         []string{"waf", "firewall", "sqli", "xss", "http 500", "web"},
			AlertTypes:   []string{"SQL Injection", "XSS", "Web Reconnaissance"},
			SeverityHint: "medium",
			CreatedBy:    "system",
		},
		{
			ID:           "rec_seed_web_200_500_audit",
			Title:        "Audit Access Log untuk Respons HTTP 200 & 500 Mencurigakan",
			Category:     "Post-Incident Hunting",
			Content:      "Periksa log akses web server (Nginx/Apache) pada periode insiden khusus untuk permintaan dari IP pelaku yang menghasilkan kode respons HTTP 200, 302, atau 500 guna memastikan tidak ada kebocoran data atau error-based exploitation.",
			Tags:         []string{"access log", "http 200", "http 500", "web", "audit", "sqli", "traversal"},
			AlertTypes:   []string{"Web Attack", "SQL Injection", "Path Traversal"},
			SeverityHint: "high",
			CreatedBy:    "system",
		},
		{
			ID:           "rec_seed_bf_ratelimit",
			Title:        "Terapkan Rate Limiting & Fail2Ban pada Layanan Autentikasi",
			Category:     "Brute Force / Auth",
			Content:      "Konfigurasikan pembatasan percobaan login (rate limiting, progressive lockout, atau Fail2Ban) pada halaman login/endpoint autentikasi yang diserang, serta blokir sementara IP dengan kegagalan berulang.",
			Tags:         []string{"brute force", "login", "fail2ban", "rate limit", "401", "authentication"},
			AlertTypes:   []string{"Brute Force", "Credential Access", "Web Login Brute Force"},
			SeverityHint: "medium",
			CreatedBy:    "system",
		},
		{
			ID:           "rec_seed_bf_mfa_ssh",
			Title:        "Paksakan Key-Based Auth & MFA untuk Akses Administratif",
			Category:     "Brute Force / Auth",
			Content:      "Nonaktifkan autentikasi kata sandi jarak jauh pada SSH (PasswordAuthentication no) dan aktifkan Multi-Factor Authentication (MFA) pada panel admin web/VPN, disertai pembatasan whitelist IP manajemen.",
			Tags:         []string{"ssh", "mfa", "pam", "rdp", "vpn", "brute force", "admin"},
			AlertTypes:   []string{"SSH Brute Force", "RDP Brute Force", "Credential Access"},
			SeverityHint: "high",
			CreatedBy:    "system",
		},
		{
			ID:           "rec_seed_bf_audit_accounts",
			Title:        "Audit Akun Berhasil Login & Rotasi Kredensial Terpapar",
			Category:     "Post-Incident Hunting",
			Content:      "Periksa log autentikasi (/var/log/auth.log atau log aplikasi) untuk mendeteksi adanya login berhasil dari IP eksternal mencurigakan; segera reset kata sandi dan cabut sesi/token aktif jika ditemukan akses tidak sah.",
			Tags:         []string{"auth.log", "login", "credential", "brute force", "session", "audit"},
			AlertTypes:   []string{"Brute Force", "Account Compromise"},
			SeverityHint: "high",
			CreatedBy:    "system",
		},
		{
			ID:           "rec_seed_rce_patch_framework",
			Title:        "Tambal Komponen Web/Framework Rentan RCE & Path Traversal",
			Category:     "RCE / Path Traversal",
			Content:      "Segera perbarui CMS/framework/plugin terdampak ke versi aman terbaru dan terapkan validasi serta kanonikalisasi jalur berkas pada server guna mencegah penyalahgunaan Path Traversal maupun Remote Code Execution (RCE).",
			Tags:         []string{"rce", "path traversal", "lfi", "cve", "cms", "wordpress", "drupal", "joomla"},
			AlertTypes:   []string{"Path Traversal", "RCE", "Exploit Attempt"},
			SeverityHint: "critical",
			CreatedBy:    "system",
		},
		{
			ID:           "rec_seed_rce_webshell_hunt",
			Title:        "Pemindaian Webshell & File Baru pada Direktori Webroot",
			Category:     "Post-Incident Hunting",
			Content:      "Lakukan pemeriksaan integritas berkas pada direktori webroot dan folder upload untuk mendeteksi berkas skrip baru/termodifikasi (seperti PHP/JSP/ASP webshell) serta proses anak mencurigakan dari user web server.",
			Tags:         []string{"webshell", "rce", "upload", "webroot", "file integrity", "traversal"},
			AlertTypes:   []string{"RCE", "Webshell", "Path Traversal"},
			SeverityHint: "critical",
			CreatedBy:    "system",
		},
		{
			ID:           "rec_seed_sensitive_file_deny",
			Title:        "Blokir Akses Publik ke File Konfigurasi & Direktori Sensitif",
			Category:     "RCE / Path Traversal",
			Content:      "Tambahkan aturan penyangkalan akses HTTP (HTTP 403/404) pada konfigurasi Nginx/Apache untuk file lingkungan dan metadata (.env, .git, wp-config.php, sql dump, phpinfo) agar tidak dapat diunduh dari internet.",
			Tags:         []string{".env", ".git", "info.php", "sensitive", "enumeration", "path traversal", "config"},
			AlertTypes:   []string{"Sensitive Path Enumeration", "Web Reconnaissance", "Information Disclosure"},
			SeverityHint: "medium",
			CreatedBy:    "system",
		},
		{
			ID:           "rec_seed_cve_kernel_upgrade",
			Title:        "Lakukan Patching Paket OS/Kernel Terdampak Kerentanan",
			Category:     "Vulnerability / CVE",
			Content:      "Jalankan pembaruan keamanan paket sistem operasi atau kernel yang teridentifikasi rentan (apt/dnf upgrade ke versi fixed sesuai advisory vendor) dan jadwalkan maintenance window untuk reboot host bila diperlukan.",
			Tags:         []string{"cve", "kernel", "linux-image", "vulnerability", "patch", "vulnerability-detector"},
			AlertTypes:   []string{"Vulnerability", "CVE", "Critical Vulnerability"},
			SeverityHint: "high",
			CreatedBy:    "system",
		},
		{
			ID:           "rec_seed_cve_mitigation",
			Title:        "Batasi Paparan Jaringan & Verifikasi Status Patch Layanan",
			Category:     "Vulnerability / CVE",
			Content:      "Jika pembaruan paket belum dapat dilakukan seketika, batasi akses jaringan menuju port/layanan terdampak hanya dari segmen terpercaya lalu jalankan ulang vulnerability scan setelah patching untuk memastikan CVE berstatus resolved.",
			Tags:         []string{"cve", "vulnerability", "hardening", "port", "segmentation"},
			AlertTypes:   []string{"Vulnerability", "CVE"},
			SeverityHint: "medium",
			CreatedBy:    "system",
		},
		{
			ID:           "rec_seed_malware_isolate",
			Title:        "Karantina Artefak Berbahaya & Cek Mekanisme Persistensi",
			Category:     "Malware / Persistence",
			Content:      "Hentikan proses berbahaya serta karantina biner/skrip mencurigakan yang ditemukan, lalu audit cronjob, systemd service, authorized_keys, dan startup registry untuk menghapus jejak persistensi.",
			Tags:         []string{"malware", "trojan", "cryptominer", "cron", "systemd", "persistence", "rootcheck"},
			AlertTypes:   []string{"Malware", "Persistence", "Rootkit"},
			SeverityHint: "critical",
			CreatedBy:    "system",
		},
		{
			ID:           "rec_seed_malware_ioc_block",
			Title:        "Blokir Komunikasi Keluar (Egress) ke C2 & Hash IOC",
			Category:     "Malware / Persistence",
			Content:      "Tambahkan indikator IP/domain C2 pada firewall egress maupun DNS sinkhole guna memutus koneksi balik dari host terdampak, serta periksa lalu lintas jaringan historis dari subnet internal menuju indikator tersebut.",
			Tags:         []string{"c2", "egress", "malware", "beacon", "dns", "ioc"},
			AlertTypes:   []string{"Malware", "C2 Communication"},
			SeverityHint: "critical",
			CreatedBy:    "system",
		},
		{
			ID:           "rec_seed_net_recon_block",
			Title:        "Tutup Port Non-Esensial & Terapkan Rate Limit Port Scanning",
			Category:     "Network / Recon",
			Content:      "Blokir alamat IP pemindai agresif pada perimeter firewall/IPS dan tinjau konfigurasi aturan firewall host agar hanya port layanan produksi yang dibutuhkan publik yang tetap terbuka.",
			Tags:         []string{"port scan", "recon", "reconnaissance", "scanner", "nmap", "probe", "404"},
			AlertTypes:   []string{"Web Reconnaissance", "Network Scan", "Probing"},
			SeverityHint: "low",
			CreatedBy:    "system",
		},
		{
			ID:           "rec_seed_net_geo_asn",
			Title:        "Terapkan Penyaringan Reputasi IP & ASN Anomali di Perimeter",
			Category:     "Network / Recon",
			Content:      "Pertimbangkan penerapan threat-intelligence blocklist atau pembatasan reputasi ASN/proxy anonim (Tor/hosting scanner) pada WAF atau load balancer untuk menekan volume kebisingan serangan otomatis.",
			Tags:         []string{"asn", "botnet", "scanner", "reputation", "abuseipdb", "tor", "proxy"},
			AlertTypes:   []string{"Web Reconnaissance", "Distributed Brute Force", "Probing"},
			SeverityHint: "low",
			CreatedBy:    "system",
		},
		{
			ID:           "rec_seed_fp_whitelist",
			Title:        "Catat Aktivitas Terverifikasi Sah & Pertahankan Pemantauan",
			Category:     "Network / Recon",
			Content:      "Konfirmasikan dengan tim internal terkait jadwal aktivitas sah/pemindaian resmi yang memicu alert ini agar terdokumentasi sebagai baseline operasional yang diizinkan tanpa menurunkan visibilitas keamanan.",
			Tags:         []string{"false positive", "authorized", "whitelist", "internal", "scanner"},
			AlertTypes:   []string{"False Positive", "Authorized Activity"},
			SeverityHint: "low",
			CreatedBy:    "system",
		},
	}

	for _, item := range defaults {
		if _, err := CreateRecommendation(ctx, pool, item); err != nil {
			// Ignore duplicate race across concurrent workers
			continue
		}
	}
	return nil
}
