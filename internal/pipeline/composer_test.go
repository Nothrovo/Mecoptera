package pipeline

import (
	"strings"
	"testing"

	"github.com/HETSHI-PLAY/diptera/internal/enrich"
)

func TestComposeACADReportStageFallbackAndTemplates(t *testing.T) {
	sample := `[{"timestamp":"2026-12-10T10:15:30+07:00","rule":{"id":"31104","level":12,"description":"Common web attack (SQL injection attempt)","groups":["web","attack"],"mitre":{"id":["T1190"],"technique":["Exploit Public-Facing Application"],"tactic":["Initial Access"]}},"agent":{"id":"012","name":"prod-web-01","ip":"10.20.30.15"},"data":{"srcip":"185.220.101.45","dstip":"10.20.30.15","dstport":"443","url":"/api/auth","method":"POST","status":"403"}}]`
	batch, err := ParseRawAlerts(sample)
	if err != nil {
		t.Fatalf("ParseRawAlerts failed: %v", err)
	}
	clsCtx := ClassifyBatch("tenant-a", batch, 98)
	origin := ClassifySourceAddresses(batch.SourceIPs, batch.TargetIPs)

	customHeader := "#SECURITY OPERATIONS CENTER - LEVEL 1 INCIDENT REPORT  \n{{classification_banner}}   \n---\n\n| Nomor Tiket | {{ticket_number}} | Severity | {{severity}} |\n| :---- | :---- | :---- | :---- |\n| **Tanggal & Waktu** | {{report_creation_time_wib}} | **Status** | {{case_status}} |\n| **Organisasi Target** | {{organization_name}} | **Sumber Deteksi** | Wazuh SIEM |\n| **Nama Agent** | {{affected_agent_header}} | **Klasifikasi** | {{classification}} |"
	customBody := "{{workspace_header}}\n\n**1. RINGKASAN INSIDEN**\n\n{{incident_summary}}\n\n**2. DETAIL ALERT**\n\n| Field | Detail |\n| ----- | ----- |\n{{detail_alert_rows}}\n\n**3. KRONOLOGI INVESTIGASI**\n\n| Tanggal & Waktu | Sumber | Target | Status | Detail |\n| ----- | ----- | ----- | ----- | ----- |\n{{chronology_rows}}\n\n**4. {{section4_heading}}**\n**1. {{ioa_subheading}}**\n\n| Tipe IoA | Nilai | Keterangan |\n| ----- | ----- | ----- |\n{{ioa_rows}}\n\n**2. INDIKATOR KOMPROMI (IOC)**\n\n| Tipe IoC | Nilai | Negara (ASN) | AbuseIPDB | Keterangan |\n| ----- | ----- | ----- | ----- | ----- |\n{{ioc_rows}}\n\n| * | Catatan: {{threat_intel_note}} |\n| :---- | :---- |\n\n**5. ANALISIS TEKNIS**\n\n{{technical_analysis}}\n\n**6. DAMPAK BISNIS**\n1. Tinjauan CIA Triad\n- *Confidentiality:* [ {{cia_c_level}} ] - {{cia_c_reason}}\n- *Integrity:* [ {{cia_i_level}} ] - {{cia_i_reason}}\n- *Availability:* [ {{cia_a_level}} ] - {{cia_a_reason}}\n\n| {{impact_box_header}} : |\n| :---- |\n| {{business_impact_scenario}} |\n\n2. Prioritas Remediasi\n{{remediation_priority}}\n\n**7. REKOMENDASI & TINDAKAN PERBAIKAN**\n\n| No. | Tindakan Rekomendasi |\n| ----- | ----- |\n{{recommendation_rows}}\n\n**8. KESIMPULAN**\n\n| Parameter | Status |\n| ----- | ----- |\n| Klasifikasi Final | {{classification}} |\n| Kategori Insiden | {{incident_category}} |\n| Outcome Dampak | {{outcome_impact}} |\n| Status Insiden | {{case_status}} |\n| Korelasi | {{correlation}} |\n\n— end of document —\n<!-- CUSTOM_MARKER_OK -->"

	vars := ComposeVars{
		Workspace:        "asoc",
		TicketNumber:     "ASOC-0007",
		IRISCaseID:       "3789",
		OrganizationName: "Example Organization",
		LockedSeverity:   clsCtx.Severity,
		CaseContext:      clsCtx,
		Batch:            batch,
		Origin:           origin,
		IPIntel:          map[string]enrich.IPIntel{"185.220.101.45": {IP: "185.220.101.45", Score: 98, Country: "DE", ASN: "AS205100"}},
		HeaderTemplate:   customHeader,
		BodyTemplate:     customBody,
	}

	// Stage 3 invalid JSON must fall back to Stage 2 valid JSON, hard-locking severity to Wazuh's High.
	stage2JSON := `{"verdict":{"classification":"True Positive","severity":"Critical","incident_category":"SQL Injection","outcome_impact":"Diblokir WAF 403","correlation":"1 IP eksternal"},"case_title":"SQL Injection on /api/auth on prod-web-01","incident_summary":"Terdeteksi upaya SQL injection pada prod-web-01 dari 185.220.101.45.","technical_analysis":["Paragraf teknis 1 terhadap /api/auth.","Paragraf teknis 2 dari 185.220.101.45."],"cia_assessment":{"confidentiality":{"level":"HIGH","reason":"Data auth"},"integrity":{"level":"HIGH","reason":"DB risk"},"availability":{"level":"LOW","reason":"Terblokir 403"},"business_impact_scenario":"Risiko akses DB tidak sah","remediation_priority":"P2 - High"},"recommendations":["Audit WAF rule dan validasi query parameter pada endpoint /api/auth."]}`

	res := ComposeACADReport(vars, "invalid json output", stage2JSON)
	if res.AISource != "stage2_fallback" {
		t.Fatalf("expected stage2_fallback, got %s", res.AISource)
	}
	if !strings.HasPrefix(res.CaseName, "[HIGH] ") || strings.Contains(res.CaseName, "[True Positive]") {
		t.Fatalf("expected n8n [HIGH] prefix without [True Positive], got %q", res.CaseName)
	}
	if res.SeverityID != 5 {
		t.Fatalf("expected n8n High IRIS severity_id=5, got %d", res.SeverityID)
	}
	for _, must := range []string{"**1. RINGKASAN INSIDEN**", "**2. DETAIL ALERT**", "**3. KRONOLOGI INVESTIGASI**", "**4. ", "**5. ANALISIS TEKNIS**", "**6. DAMPAK BISNIS**", "**7. REKOMENDASI & TINDAKAN PERBAIKAN**", "**8. KESIMPULAN**", "185.220.101.45", "ASOC-0007", "<!-- CUSTOM_MARKER_OK -->", "— end of document —"} {
		if !strings.Contains(res.Markdown, must) {
			t.Fatalf("expected %q in composed markdown", must)
		}
	}

	// Both invalid JSON -> deterministic fallback still succeeds cleanly.
	fb := ComposeACADReport(vars, "", "not-json")
	if fb.AISource != "deterministic_fallback" || !strings.Contains(fb.Markdown, "**8. KESIMPULAN**") {
		t.Fatalf("unexpected deterministic fallback: src=%s", fb.AISource)
	}
}

func TestBuildChronologyRowsN8NParity(t *testing.T) {
	// Exact Gambar 4 parity: 209.38.248.17 (1x -> /graphql/api, 404) + 34.150.86.198 (2x -> /, 400)
	// Targeting agent "server-alpha" (198.51.100.186) under tenant "tenant-alpha". Tenant name must NEVER appear in Target column.
	raw := `[
		{"_id":"ev1","timestamp":"2026-12-11T08:31:34+07:00","rule":{"id":"31101","level":5,"description":"Web server 400 error code."},"agent":{"id":"007","name":"server-alpha","ip":"198.51.100.186"},"data":{"srcip":"203.0.113.17","dstip":"198.51.100.186","url":"/graphql/api","status":"404"}},
		{"_id":"ev2","timestamp":"2026-12-11T07:53:58+07:00","rule":{"id":"31101","level":10,"description":"Web server 400 error code."},"agent":{"id":"007","name":"server-alpha","ip":"198.51.100.186"},"data":{"srcip":"192.0.2.198","dstip":"198.51.100.186","url":"/","status":"400"}},
		{"_id":"ev3","timestamp":"2026-12-11T07:53:58+07:00","rule":{"id":"31101","level":10,"description":"Web server 400 error code."},"agent":{"id":"007","name":"server-alpha","ip":"198.51.100.186"},"data":{"srcip":"192.0.2.198","dstip":"198.51.100.186","url":"/","status":"400"}}
	]`
	batch, err := ParseRawAlerts(raw)
	if err != nil {
		t.Fatalf("ParseRawAlerts failed: %v", err)
	}
	clsCtx := ClassifyBatch("tenant-alpha", batch, 0)
	origin := ClassifySourceAddresses(batch.SourceIPs, batch.TargetIPs)

	rows := BuildChronologyRows(clsCtx, batch)
	expected1 := "| 11/12/2026 08:31:34 WIB | 203.0.113.17 | 198.51.100.186 | 404 | 1 event berindikasi pemindaian endpoint web: `/graphql/api` (1x). |"
	expected2 := "| 11/12/2026 07:53:58 WIB s/d 11/12/2026 07:53:58 WIB | 192.0.2.198 | 198.51.100.186 | 400 | 2 event berindikasi pemindaian endpoint web: `/` (2x). |"
	if !strings.Contains(rows, expected1) {
		t.Fatalf("row 1 mismatch.\nwant: %s\ngot:\n%s", expected1, rows)
	}
	if !strings.Contains(rows, expected2) {
		t.Fatalf("row 2 mismatch.\nwant: %s\ngot:\n%s", expected2, rows)
	}
	if strings.Contains(strings.ToLower(rows), "tenant-alpha") || strings.Contains(rows, "`203.0.113.17`") {
		t.Fatalf("chronology must use raw IP without backticks and never leak tenant name into Target:\n%s", rows)
	}

	detail := BuildDetailAlertRows(clsCtx, batch, origin)
	if !strings.Contains(detail, "| Level | 10 |") {
		t.Fatalf("expected numeric level 10 in detail table, got:\n%s", detail)
	}
	if !strings.Contains(detail, "| Agent Terdampak | server-alpha (IP: 198.51.100.186) |") {
		t.Fatalf("expected n8n plain Agent Terdampak, got:\n%s", detail)
	}
	if hdr := FormatDisplayAgentHeader(clsCtx, batch); hdr != "server-alpha" {
		t.Fatalf("expected plain header agent server-alpha without backticks, got %q", hdr)
	}
}

func TestComposeACADReportFillsEmptyStage3CIAFromStage2AndFallback(t *testing.T) {
	sample := `[{"timestamp":"2026-12-10T10:15:30+07:00","rule":{"id":"31104","level":10,"description":"Web probing"},"agent":{"id":"012","name":"WEB-BETA-01","ip":"10.20.30.15"},"data":{"srcip":"185.220.101.45","dstip":"10.20.30.15","dstport":"443","url":"/admin","method":"GET","status":"401"}}]`
	batch, err := ParseRawAlerts(sample)
	if err != nil {
		t.Fatalf("ParseRawAlerts failed: %v", err)
	}
	clsCtx := ClassifyBatch("tenant-beta", batch, 75)
	origin := ClassifySourceAddresses(batch.SourceIPs, batch.TargetIPs)

	customHeader := `#SECURITY OPERATIONS CENTER - LEVEL 1 INCIDENT REPORT
{{classification_banner}}
---
| Nomor Tiket | {{ticket_number}} | Severity | {{severity}} |`
	customBody := `{{workspace_header}}

**1. RINGKASAN INSIDEN**

{{incident_summary}}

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
{{classification}}`

	vars := ComposeVars{
		Workspace:        "asoc",
		TicketNumber:     "ASOC-9001",
		IRISCaseID:       "900001",
		OrganizationName: "Example Org",
		LockedSeverity:   clsCtx.Severity,
		CaseContext:      clsCtx,
		Batch:            batch,
		Origin:           origin,
		HeaderTemplate:   customHeader,
		BodyTemplate:     customBody,
	}

	// Stage 3 returns empty/placeholder CIA reasons & business impact; Stage 2 has valid CIA reasons -> Stage 2 fills gaps.
	stage2JSON := `{"verdict":{"classification":"True Positive","severity":"Medium","incident_category":"Web Probing","outcome_impact":"Diblokir 401","correlation":"1 IP eksternal"},"case_title":"Web Probing on SADS_INSTIKIBALI","incident_summary":"Terdeteksi upaya probing endpoint administratif pada SADS_INSTIKIBALI dari 185.220.101.45.","technical_analysis":["Paragraf analisis teknis pertama terkait akses HTTP 401.","Paragraf analisis teknis kedua dari IP eksternal."],"cia_assessment":{"confidentiality":{"level":"HIGH","reason":"Akses ke panel admin dapat mengekspos kredensial atau data pengguna."},"integrity":{"level":"MEDIUM","reason":"Endpoint administratif berisiko dimodifikasi jika autentikasi berhasil ditembus."},"availability":{"level":"LOW","reason":"Tidak ada indikasi gangguan ketersediaan layanan."},"business_impact_scenario":"Risiko pengambilalihan akun admin jika brute-force berhasil.","remediation_priority":"P2 - High"},"recommendations":["Batasi akses endpoint admin hanya ke IP internal yang tepercaya."]}`
	stage3BlankCIA := `{"verdict":{"classification":"True Positive","severity":"Medium","incident_category":"Web Probing","outcome_impact":"-","correlation":""},"case_title":"Web Probing on SADS_INSTIKIBALI","incident_summary":"Terdeteksi upaya probing endpoint administratif pada SADS_INSTIKIBALI dari 185.220.101.45 dengan respon 401.","technical_analysis":["Analisis teknis terverifikasi terhadap endpoint administratif.","Korelasi volume permintaan menunjukkan pemindaian aktif."],"cia_assessment":{"confidentiality":{"level":"MEDIUM","reason":"-"},"integrity":{"level":"MEDIUM","reason":""},"availability":{"level":"LOW","reason":"N/A"},"business_impact_scenario":"-","remediation_priority":""},"recommendations":["Aktifkan pembatasan rate limiting pada endpoint administratif."]}`

	res := ComposeACADReport(vars, stage3BlankCIA, stage2JSON)
	for _, want := range []string{
		"Akses ke panel admin dapat mengekspos kredensial",
		"Endpoint administratif berisiko dimodifikasi",
		"Tidak ada indikasi gangguan ketersediaan layanan",
		"Risiko pengambilalihan akun admin jika brute-force berhasil.",
		"P2 - High",
	} {
		if !strings.Contains(res.Markdown, want) {
			t.Fatalf("expected merged Stage 2 CIA content %q in markdown, got:\n%s", want, res.Markdown)
		}
	}

	// Both Stage 3 and Stage 2 have blank CIA fields -> deterministic fallback must still populate every line!
	res2 := ComposeACADReport(vars, stage3BlankCIA, stage3BlankCIA)
	if strings.Contains(res2.Markdown, "[ MEDIUM ] -\n") || strings.Contains(res2.Markdown, "| - |") || strings.Contains(res2.Markdown, "|  |") {
		t.Fatalf("expected non-empty deterministic fallback in Section 6, got:\n%s", res2.Markdown)
	}
	if !strings.Contains(res2.Markdown, "Dampak kerahasiaan dievaluasi") || !strings.Contains(res2.Markdown, "Potensi paparan data") {
		t.Fatalf("expected fallback CIA reason & business impact scenario in Section 6, got:\n%s", res2.Markdown)
	}
}

func TestRankAttackerIPsPrioritizesExternalMaliciousAndHighVolume(t *testing.T) {
	// IP order in alerts: target-like internal IP, low-threat noisy IP (2 hits), low-threat 1 hit, high-threat malicious IP (1 hit), super noisy IP (4 hits)
	raw := `[
		{"timestamp":"2026-12-10T10:00:00+07:00","rule":{"id":"31101","level":10,"description":"Web probe"},"agent":{"id":"01","name":"web-1","ip":"103.10.10.5"},"data":{"srcip":"103.10.10.5","dstip":"103.10.10.5","url":"/a","status":"404"}},
		{"timestamp":"2026-12-10T10:00:01+07:00","rule":{"id":"31101","level":10,"description":"Web probe"},"agent":{"id":"01","name":"web-1","ip":"103.10.10.5"},"data":{"srcip":"198.51.100.20","dstip":"103.10.10.5","url":"/b","status":"404"}},
		{"timestamp":"2026-12-10T10:00:02+07:00","rule":{"id":"31101","level":10,"description":"Web probe"},"agent":{"id":"01","name":"web-1","ip":"103.10.10.5"},"data":{"srcip":"198.51.100.20","dstip":"103.10.10.5","url":"/b","status":"404"}},
		{"timestamp":"2026-12-10T10:00:03+07:00","rule":{"id":"31101","level":10,"description":"Web probe"},"agent":{"id":"01","name":"web-1","ip":"103.10.10.5"},"data":{"srcip":"45.155.205.99","dstip":"103.10.10.5","url":"/admin","status":"401"}},
		{"timestamp":"2026-12-10T10:00:04+07:00","rule":{"id":"31101","level":10,"description":"Web probe"},"agent":{"id":"01","name":"web-1","ip":"103.10.10.5"},"data":{"srcip":"203.0.113.80","dstip":"103.10.10.5","url":"/c","status":"404"}},
		{"timestamp":"2026-12-10T10:00:05+07:00","rule":{"id":"31101","level":10,"description":"Web probe"},"agent":{"id":"01","name":"web-1","ip":"103.10.10.5"},"data":{"srcip":"203.0.113.80","dstip":"103.10.10.5","url":"/d","status":"404"}},
		{"timestamp":"2026-12-10T10:00:06+07:00","rule":{"id":"31101","level":10,"description":"Web probe"},"agent":{"id":"01","name":"web-1","ip":"103.10.10.5"},"data":{"srcip":"203.0.113.80","dstip":"103.10.10.5","url":"/e","status":"404"}},
		{"timestamp":"2026-12-10T10:00:07+07:00","rule":{"id":"31101","level":10,"description":"Web probe"},"agent":{"id":"01","name":"web-1","ip":"103.10.10.5"},"data":{"srcip":"203.0.113.80","dstip":"103.10.10.5","url":"/f","status":"404"}}
	]`
	batch, err := ParseRawAlerts(raw)
	if err != nil {
		t.Fatalf("ParseRawAlerts failed: %v", err)
	}
	intel := map[string]enrich.IPIntel{
		"45.155.205.99": {IP: "45.155.205.99", Score: 96, Country: "NL", ReputationSource: "abuseipdb"},
		"203.0.113.80":  {IP: "203.0.113.80", Score: 12, Country: "US", ReputationSource: "abuseipdb"},
		"198.51.100.20": {IP: "198.51.100.20", Score: 12, Country: "SG", ReputationSource: "abuseipdb"},
	}

	ips, ranked := RankAttackerIPs(batch, intel)
	if len(ips) != 3 {
		t.Fatalf("expected 3 external attacker IPs (excluding target 103.10.10.5), got %v", ips)
	}
	// 1st: highest danger score (45.155.205.99, score 96)
	// 2nd: tied score 12, higher hits (203.0.113.80, 4 hits vs 198.51.100.20, 2 hits)
	if ips[0] != "45.155.205.99" || ips[1] != "203.0.113.80" || ips[2] != "198.51.100.20" {
		t.Fatalf("unexpected ranking order: got %v, want [45.155.205.99 203.0.113.80 198.51.100.20]", ips)
	}
	if ranked[1].Hits != 4 || ranked[2].Hits != 2 {
		t.Fatalf("expected raw pre-dedup hit counts preserved (4, 2), got %d, %d", ranked[1].Hits, ranked[2].Hits)
	}
}

func TestComposeACADReport_PriorityNormalizationBreakAndMandatoryHash(t *testing.T) {
	sample := `[{"timestamp":"2026-12-14T10:00:00+07:00","rule":{"id":"31101","level":7,"description":"Web probing"},"agent":{"id":"012","name":"web-app-01","ip":"10.20.30.15"},"data":{"srcip":"34.128.104.90","dstip":"10.20.30.15","dstport":"443","url":"/admin","method":"GET","status":"403"}}]`
	batch, err := ParseRawAlerts(sample)
	if err != nil {
		t.Fatalf("ParseRawAlerts failed: %v", err)
	}
	clsCtx := ClassifyBatch("tenant-a", batch, 36)
	origin := ClassifySourceAddresses(batch.SourceIPs, batch.TargetIPs)

	customHeader := `#SECURITY OPERATIONS CENTER - LEVEL 1 INCIDENT REPORT`
	// Include older single-newline template shape to verify composer enforces paragraph break before {{remediation_priority}}
	customBody := `{{workspace_header}}

**1. RINGKASAN INSIDEN**

{{incident_summary}}

**4. {{section4_heading}}**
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
{{classification}}`

	// AI returned "P3 - Perbaikan preventif terhadap konfigurasi WAF..." without explaining "Medium (Investigasi dan perbaikan terjadwal)"
	stage3ShortPriority := `{"verdict":{"classification":"True Positive","severity":"Medium","incident_category":"Web Probing","outcome_impact":"Diblokir 403","correlation":"1 IP eksternal"},"case_title":"Web Probing on web-app-01","incident_summary":"Terdeteksi probing pada web-app-01 oleh 34.128.104.90.","technical_analysis":["Paragraf teknis pertama.","Paragraf teknis kedua."],"cia_assessment":{"confidentiality":{"level":"LOW","reason":"Ditolak 403."},"integrity":{"level":"LOW","reason":"Tidak ada modifikasi."},"availability":{"level":"LOW","reason":"Layanan stabil."},"business_impact_scenario":"Jika berhasil dieksploitasi berpotensi kebocoran konfigurasi.","remediation_priority":"P3 - Perbaikan preventif terhadap konfigurasi WAF dan sanitasi input URI."},"recommendations":["Terapkan aturan WAF yang lebih ketat pada endpoint admin."]}`

	res := ComposeACADReport(ComposeVars{
		Workspace:        "asoc",
		TicketNumber:     "ASOC-9999",
		IRISCaseID:       "9999",
		OrganizationName: "Example Organization",
		LockedSeverity:   "Medium",
		CaseContext:      clsCtx,
		Batch:            batch,
		Origin:           origin,
		IPIntel: map[string]enrich.IPIntel{
			"34.128.104.90": {
				IP:               "34.128.104.90",
				Score:            36,
				Country:          "ID",
				ASN:              "AS396982",
				ISP:              "Google LLC",
				ReputationSource: "abuseipdb",
			},
		},
		HeaderTemplate: customHeader,
		BodyTemplate:   customBody,
	}, stage3ShortPriority, "")

	wantPriority := "2. Prioritas Remediasi\n\nP3 - Medium (Investigasi dan perbaikan terjadwal) - Perbaikan preventif terhadap konfigurasi WAF dan sanitasi input URI."
	if !strings.Contains(res.Markdown, wantPriority) {
		t.Fatalf("expected expanded remediation priority with blank line break:\nwant: %q\ngot:\n%s", wantPriority, res.Markdown)
	}
	if !strings.Contains(res.Markdown, "| IPv4 | 34.128.104.90 | Indonesia (AS396982 Google LLC) | 36% [Suspicious / Moderate Risk] | Threat Intel AbuseIPDB: Suspicious / Moderate Risk |") {
		t.Fatalf("expected n8n-formatted IoC IP row in composed markdown, got:\n%s", res.Markdown)
	}
	if !strings.Contains(res.Markdown, "| Hash | Tidak ditemukan indicator terkait | N/A | N/A | N/A |") {
		t.Fatalf("expected mandatory Hash row in composed markdown, got:\n%s", res.Markdown)
	}
	if !strings.Contains(res.Markdown, "Catatan: Reputasi dan geolokasi ditampilkan dari hasil intelligence check; nilai yang tidak tersedia tetap ditandai N/A.") {
		t.Fatalf("expected n8n threat_intel_note footnote, got:\n%s", res.Markdown)
	}
}

func TestComposeACADReport_StripsProseEmDashes(t *testing.T) {
	batch := BatchParseResult{
		TotalInput:     10,
		UniqueCount:    2,
		SourceIPs:      []string{"198.51.10.1", "198.51.10.2"},
		SourceIPCounts: map[string]int{"198.51.10.1": 6, "198.51.10.2": 4},
		TargetIPs:      []string{"10.10.10.10"},
		AffectedAgents: []string{"web-01"},
		AffectedAgentIPs: map[string]string{
			"web-01": "10.10.10.10",
		},
		RuleIDs:          []string{"31104"},
		RuleDescriptions: []string{"Web attack attempt"},
		MaxRuleLevel:     10,
	}
	clsCtx := ClassifyBatch("tenant-alpha", batch, 90)
	origin := ClassifySourceAddresses(batch.SourceIPs, batch.TargetIPs)

	stage3JSON := `{
		"verdict": {
			"classification": "True Positive",
			"severity": "MEDIUM",
			"incident_category": "Web Attack — SQL Injection",
			"outcome_impact": "Potensi akses data — perlu verifikasi",
			"correlation": "Beberapa IP — antara lain 198.51.10.1, 198.51.10.2 — tercatat aktif.",
			"rationale": "Pola serangan—termasuk injeksi—terdeteksi berulang."
		},
		"case_title": "[MEDIUM] Web Attack — SQLi on web-01",
		"incident_summary": "IP berisiko tertinggi — antara lain 198.51.10.1, 198.51.10.2 — tercatat melakukan aktivitas berbahaya.",
		"technical_analysis": [
			"Aktivitas terdistribusi — khususnya dari 198.51.10.1 — teramati pada aplikasi web.",
			"Pola serangan—termasuk SQL Injection – dan probing—terdeteksi konsisten."
		],
		"cia_assessment": {
			"confidentiality": {"level": "MEDIUM", "reason": "Potensi paparan data — terutama endpoint publik — perlu dipantau."},
			"integrity": {"level": "MEDIUM", "reason": "Risiko modifikasi — jika sanitasi lemah — tetap ada."},
			"availability": {"level": "LOW", "reason": "Tidak ada gangguan layanan — namun trafik meningkat."},
			"business_impact_scenario": "Dampak terbatas — kecuali celah berhasil dieksploitasi.",
			"remediation_priority": "P3 - Medium (Investigasi dan perbaikan terjadwal) — Perketat filter input — segera jadwalkan."
		},
		"recommendations": [
			"Periksa log akses — fokus pada 198.51.10.1, 198.51.10.2 — untuk memastikan tidak ada akses sensitif."
		]
	}`

	res := ComposeACADReport(ComposeVars{
		Workspace:        "asoc",
		TicketNumber:     "ASOC-1001",
		IRISCaseID:       "1001",
		OrganizationName: "Example Organization",
		LockedSeverity:   "Medium",
		CaseContext:      clsCtx,
		Batch:            batch,
		Origin:           origin,
		HeaderTemplate:   "# Laporan Insiden ASOC - {{ticket_number}}",
		BodyTemplate:     "{{workspace_header}}\n\n**1. RINGKASAN INSIDEN**\n\n{{incident_summary}}\n\n**5. ANALISIS TEKNIS**\n\n{{technical_analysis}}\n\n**6. DAMPAK BISNIS**\n- *Confidentiality:* [ {{cia_c_level}} ] - {{cia_c_reason}}\n- *Integrity:* [ {{cia_i_level}} ] - {{cia_i_reason}}\n- *Availability:* [ {{cia_a_level}} ] - {{cia_a_reason}}\n\n| Dampak : |\n| :---- |\n| {{business_impact_scenario}} |\n\n2. Prioritas Remediasi\n{{remediation_priority}}\n\n**7. REKOMENDASI**\n\n{{recommendation_rows}}\n\n**8. KESIMPULAN**\n\n| Kategori Insiden | {{incident_category}} |\n| Outcome Dampak | {{outcome_impact}} |\n| Korelasi | {{correlation}} |\n\n" + EndOfDocumentMarker,
	}, stage3JSON, "")

	bodyNoFooter := strings.ReplaceAll(res.Markdown, EndOfDocumentMarker, "")
	if strings.ContainsRune(bodyNoFooter, '—') {
		t.Fatalf("expected ZERO em-dash (—) in report body, got:\n%s", bodyNoFooter)
	}
	if strings.Contains(bodyNoFooter, " – ") {
		t.Fatalf("expected ZERO spaced en-dash ( – ) in report body, got:\n%s", bodyNoFooter)
	}
	if strings.ContainsRune(res.CaseName, '—') || strings.ContainsRune(res.CaseName, '–') {
		t.Fatalf("expected clean case name without em/en-dash, got %q", res.CaseName)
	}
	if !strings.Contains(res.Markdown, "tertinggi, antara lain 198.51.10.1, 198.51.10.2, tercatat") {
		t.Fatalf("expected natural comma replacement in summary, got:\n%s", res.Markdown)
	}
	if !strings.Contains(res.Markdown, "P3 - Medium (Investigasi dan perbaikan terjadwal) - Perketat filter input, segera jadwalkan.") {
		t.Fatalf("expected clean remediation priority without em-dash, got:\n%s", res.Markdown)
	}
	if !strings.Contains(res.Markdown, EndOfDocumentMarker) {
		t.Fatalf("expected EndOfDocumentMarker preserved")
	}
}

func TestNemesIIS108AlertsCompactDossierChronoAndGemma4FlatVerdict(t *testing.T) {
	alerts := make([]ParsedAlert, 0, 108)
	endpoints := make([]string, 0, 108)
	longPrefix := "/NemesIIS/Admin/Portal/v2/ServiceHandler.ashx?sessionToken=" + strings.Repeat("A9F8", 160) + "&idx="
	for i := 0; i < 108; i++ {
		ep := longPrefix + strings.Repeat("x", i%5) + string(rune('0'+(i%10))) + "_" + string(rune('a'+(i%26))) + "_" + string(rune('A'+((i/26)%26)))
		endpoints = append(endpoints, ep)
		alerts = append(alerts, ParsedAlert{
			ID:              "n_" + string(rune('0'+(i%10))),
			Timestamp:       "2026-12-15T10:00:00+07:00",
			RuleID:          "31104",
			RuleLevel:       12,
			RuleDescription: "Web attack on IIS NemesIIS",
			MitreIDs:        []string{"T1190"},
			MitreTechniques: []string{"Exploit Public-Facing Application"},
			AgentName:       "iis-web-01",
			AgentIP:         "10.20.1.50",
			SrcIP:           "185.220.101.99",
			DstIP:           "10.20.1.50",
			HTTPMethod:      "POST",
			Endpoint:        ep,
			HTTPStatus:      403,
			UserAgent:       "python-requests/2.31",
			FullLog:         "2026-12-15 10:00:00 POST " + ep + " 403",
		})
	}
	batch := BatchParseResult{
		Alerts:           alerts,
		Primary:          alerts[0],
		TotalInput:       108,
		UniqueCount:      108,
		SourceIPs:        []string{"185.220.101.99"},
		TargetIPs:        []string{"10.20.1.50"},
		Endpoints:        endpoints,
		HTTPMethods:      []string{"POST"},
		HTTPStatusCounts: map[int]int{403: 108},
		RuleIDs:          []string{"31104"},
		RuleDescriptions: []string{"Web attack on IIS NemesIIS"},
		MitreIDs:         []string{"T1190"},
		MitreTechniques:  []string{"Exploit Public-Facing Application"},
		AffectedAgents:   []string{"iis-web-01"},
		AffectedAgentIPs: map[string]string{"iis-web-01": "10.20.1.50"},
	}
	clsCtx := ClassifyBatch("acme-org", batch, 90)
	origin := ClassifySourceAddresses(batch.SourceIPs, batch.TargetIPs)

	digest := BuildStage1BatchDigest("Acme Organization", clsCtx, batch, origin)
	if !strings.Contains(digest, "=== GLOBAL BATCH OVERVIEW ===") || len(digest) > 9500 {
		t.Fatalf("unexpected Stage 1 batch digest length=%d:\n%s", len(digest), digest)
	}

	_, dossierJSON := BuildCompactEvidenceDossier("Acme Organization", clsCtx, batch, origin,
		map[string]enrich.IPIntel{"185.220.101.99": {IP: "185.220.101.99", Score: 90, Country: "DE"}}, nil, nil, "")
	if len(dossierJSON) > 15500 {
		t.Fatalf("dossier JSON exceeded 15.5KB bound (%d bytes) for 108 long NemesIIS alerts", len(dossierJSON))
	}

	detail := BuildDetailAlertRows(clsCtx, batch, origin)
	chrono := BuildChronologyRows(clsCtx, batch)
	ioa := BuildIOARows(clsCtx, batch, "True Positive")
	if !strings.Contains(detail, "(validasi silang MITRE bawaan rule Wazuh: T1190 - Exploit Public-Facing Application)") {
		t.Fatalf("expected MITRE cross-check in Detail Alert:\n%s", detail)
	}
	if !strings.Contains(detail, "`185.220.101.99`") {
		t.Fatalf("expected backticked attacker IP in Detail Alert:\n%s", detail)
	}
	// Report tables must keep all 108 unique endpoints complete & formatted with <br> line breaks (never shortened)
	for _, tbl := range []string{detail, chrono, ioa} {
		if !strings.Contains(tbl, endpoints[0]) || !strings.Contains(tbl, endpoints[107]) || !strings.Contains(tbl, "<br>") {
			t.Fatalf("expected all 108 unique endpoints preserved with <br> formatting in table")
		}
	}

	// Simulate Gemma-4 flat verdict string + truncated tail recovered by ParseJSONSafe
	gemmaFlat := `{"verdict":"True Positive","incident_category":"Exploit Public-Facing Application","outcome_impact":"Seluruh request diblokir WAF (HTTP 403)","correlation":"1 IP eksternal menyerang 1 host IIS","case_title":"NemesIIS Exploit Probe on iis-web-01","incident_summary":"Terdeteksi 108 request mencurigakan ke NemesIIS pada iis-web-01 dari 185.220.101.99.","technical_analysis":["Paragraf 1: request diarahkan ke ServiceHandler.ashx.","Paragraf 2: WAF memblokir seluruh 108 percobaan dengan HTTP 403."],"cia_assessment":{"confidentiality":{"level":"LOW","reason":"Terblokir 403."},"integrity":{"level":"LOW","reason":"Tidak ada modifikasi."},"availability":{"level":"LOW","reason":"Layanan normal."},"business_impact_scenario":"Risiko eksploitasi jika WAF dilewati.","remediation_priority":"P2 - High"},"recommendations":["Lakukan audit rule WAF pada endpoint /NemesIIS/Admin/Portal/v2/ServiceHandler.ashx."]`
	parsed, ok := ParseReportNarrative(gemmaFlat)
	if !ok || parsed.Verdict.Classification != "True Positive" || parsed.Verdict.IncidentCategory != "Exploit Public-Facing Application" {
		t.Fatalf("expected ParseReportNarrative to accept flat verdict + recovered truncated JSON, ok=%v parsed=%+v", ok, parsed)
	}

	draftBounded := prepareStage3DraftInput(gemmaFlat, 500)
	if len(draftBounded) > 520 {
		t.Fatalf("expected Stage 3 draft input bounded <= 520 chars, got %d", len(draftBounded))
	}
}
