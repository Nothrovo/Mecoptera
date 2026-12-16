package pipeline

import (
	"fmt"
	"strings"
	"testing"
)

func sampleACADReportMD() string {
	return strings.TrimSpace(`
#SECURITY OPERATIONS CENTER - LEVEL 1 INCIDENT REPORT
**TERBATAS / RESTRICTED**
---

| Field | Nilai | Field | Nilai |
| --- | --- | --- | --- |
| No. Tiket | 20261216-01 | Severity | HIGH |
| Organisasi | Tenant Alpha | Klasifikasi | True Positive |

**1. RINGKASAN INSIDEN**
Ringkasan lama yang perlu diperbaiki.

**2. DETAIL ALERT**
| Field | Detail |
| --- | --- |
| Rule ID | 31106 |
| Jumlah Event | 42083 |
| IP Sumber | ` + "`185.220.101.99`" + ` |

**3. KRONOLOGI INVESTIGASI**
| Tanggal & Waktu | Sumber | Target | Status | Detail |
| --- | --- | --- | --- | --- |
| 16 Des 2026 | 185.220.101.99 | 10.0.0.5 | 403 | 100 event |

**4. INDIKATOR SERANGAN & KOMPROMI**
| Tipe IoC | Nilai | Negara (ASN) | AbuseIPDB | Keterangan |
| --- | --- | --- | --- | --- |
| IPv4 | 185.220.101.99 | DE (AS1234) | 100% [Malicious] | Threat Intel |

**5. ANALISIS TEKNIS**
Paragraf analisis teknis lama.

**6. DAMPAK BISNIS**
| Aspek | Level | Alasan |
| --- | --- | --- |
| Confidentiality | MEDIUM | Alasan lama |

**7. REKOMENDASI & TINDAKAN PERBAIKAN**
| No | Rekomendasi |
| --- | --- |
| 1 | Rekomendasi lama |

**8. KESIMPULAN**
Kesimpulan lama.

— end of document —
`)
}

func TestSectionBasedRevisionPreservesUntouchedSections(t *testing.T) {
	orig := sampleACADReportMD()
	doc := SplitReportSections(orig)

	if len(doc.Sections) != 9 {
		t.Fatalf("expected 9 sections (header + sec1..sec8), got %d: %v", len(doc.Sections), doc.Order)
	}
	if doc.Footer != "— end of document —" {
		t.Fatalf("expected footer preserved, got %q", doc.Footer)
	}

	// Revise ONLY sec1 and sec5
	selected := NormalizeSectionIDs([]string{"sec5", "sec1", "invalid", "sec1"})
	if strings.Join(selected, ",") != "sec1,sec5" {
		t.Fatalf("unexpected normalized sections: %v", selected)
	}

	aiOut := `<<<SECTION:sec1>>>
**1. RINGKASAN INSIDEN**
Ringkasan BARU yang sudah diperbaiki sesuai instruksi reviewer.
<<<END_SECTION:sec1>>>

<<<SECTION:sec5>>>
**5. ANALISIS TEKNIS**
Analisis teknis BARU lebih tajam.
<<<END_SECTION:sec5>>>`

	spliced, replaced, err := ParseAndSpliceRevisedSections(doc, selected, aiOut)
	if err != nil {
		t.Fatalf("splice failed: %v", err)
	}
	if replaced != 2 {
		t.Fatalf("expected 2 replaced sections, got %d", replaced)
	}
	if !strings.Contains(spliced, "Ringkasan BARU yang sudah diperbaiki") {
		t.Fatal("sec1 was not updated")
	}
	if !strings.Contains(spliced, "Analisis teknis BARU lebih tajam.") {
		t.Fatal("sec5 was not updated")
	}
	// Untouched sections MUST remain verbatim
	if !strings.Contains(spliced, "| Jumlah Event | 42083 |") {
		t.Fatal("sec2 was altered unexpectedly")
	}
	if !strings.Contains(spliced, "| IPv4 | 185.220.101.99 | DE (AS1234) | 100% [Malicious] | Threat Intel |") {
		t.Fatal("sec4 IoC table was altered unexpectedly")
	}
	if !strings.HasSuffix(spliced, "— end of document —") {
		t.Fatal("footer was lost after splicing")
	}
}

func TestExtractCompactFactualReferenceBoundedOnHugeReport(t *testing.T) {
	var huge strings.Builder
	huge.WriteString(sampleACADReportMD())
	// Inflate sec4 with 400 IP rows (>30KB)
	var rows strings.Builder
	for i := 0; i < 400; i++ {
		rows.WriteString(fmt.Sprintf("| IPv4 | 198.51.100.%d | US (AS64512) | 90%% [Malicious] | Scanner |\n", i%255))
	}
	md := strings.Replace(huge.String(), "| IPv4 | 185.220.101.99 | DE (AS1234) | 100% [Malicious] | Threat Intel |", rows.String(), 1)
	doc := SplitReportSections(md)
	ref := ExtractCompactFactualReference(doc)
	if len(ref) == 0 || len(ref) > 2205 {
		t.Fatalf("expected compact reference <= 2205 chars, got %d", len(ref))
	}
	if !strings.Contains(ref, "42083") {
		t.Fatal("expected compact reference to include total event count")
	}
}

func TestParseOpenSearchHitsTotalIntegerAndObject(t *testing.T) {
	intPayload := `{
		"took": 134,
		"hits": {
			"total": 42083,
			"hits": [
				{"_id": "1", "_source": {"timestamp": "2026-12-16T04:00:00Z", "rule": {"id": "31106", "level": 8, "description": "SQLi"}, "data": {"srcip": "185.220.101.99"}}}
			]
		}
	}`
	b1, err := ParseRawAlerts(intPayload)
	if err != nil {
		t.Fatalf("ParseRawAlerts int total failed: %v", err)
	}
	if b1.TotalInput != 1 || b1.ReportedTotalHits != 42083 || b1.EffectiveTotalEvents() != 42083 || b1.FormatTotalEvents() != "42083" {
		t.Fatalf("unexpected totals: input=%d reported=%d eff=%d fmt=%q", b1.TotalInput, b1.ReportedTotalHits, b1.EffectiveTotalEvents(), b1.FormatTotalEvents())
	}

	objPayload := `{
		"hits": {
			"total": {"value": 10000, "relation": "gte"},
			"hits": [
				{"_id": "2", "_source": {"timestamp": "2026-12-16T04:00:01Z", "rule": {"id": "31106", "level": 8, "description": "SQLi"}, "data": {"srcip": "185.220.101.99"}}}
			]
		}
	}`
	b2, err := ParseRawAlerts(objPayload)
	if err != nil {
		t.Fatalf("ParseRawAlerts object total failed: %v", err)
	}
	if b2.ReportedTotalHits != 10000 || b2.TotalHitsRelation != "gte" || b2.FormatTotalEvents() != "10000+" {
		t.Fatalf("unexpected object totals: reported=%d rel=%q fmt=%q", b2.ReportedTotalHits, b2.TotalHitsRelation, b2.FormatTotalEvents())
	}

	detail := BuildDetailAlertRows(CaseContext{Severity: "High"}, b1, SourceOriginInfo{All: []string{"185.220.101.99"}})
	if !strings.Contains(detail, "| Jumlah Event | 42083 |") {
		t.Fatalf("expected clean 42083 in Detail Alert table, got:\n%s", detail)
	}
}

func TestStage1DigestDoesNotDropLateHighRiskAttack(t *testing.T) {
	alerts := make([]ParsedAlert, 0, 35)
	// First 30 alerts are distinct low-level 404 noise patterns
	for i := 0; i < 30; i++ {
		alerts = append(alerts, ParsedAlert{
			Timestamp:       fmt.Sprintf("2026-12-16T04:00:%02dZ", i),
			RuleID:          "31101",
			RuleLevel:       5,
			RuleDescription: "Web server 404 error code",
			AgentName:       "web-01",
			SrcIP:           fmt.Sprintf("198.51.100.%d", i+1),
			HTTPMethod:      "GET",
			HTTPStatus:      404,
			Endpoint:        fmt.Sprintf("/probe-%d", i),
		})
	}
	// Alert #31 is a late critical SQLi that returned HTTP 200!
	alerts = append(alerts, ParsedAlert{
		Timestamp:       "2026-12-16T04:01:00Z",
		RuleID:          "31103",
		RuleLevel:       10,
		RuleDescription: "SQL injection attempt",
		AgentName:       "web-01",
		SrcIP:           "203.0.113.77",
		HTTPMethod:      "GET",
		HTTPStatus:      200,
		Endpoint:        "/login?id=1%20UNION%20SELECT%201,2,3",
		Payload:         "id=1 UNION SELECT 1,2,3",
	})

	batch := BatchParseResult{
		Alerts:           alerts,
		Primary:          alerts[0],
		TotalInput:       len(alerts),
		UniqueCount:      len(alerts),
		SourceIPs:        []string{"203.0.113.77", "198.51.100.1"},
		SourceIPCounts:   map[string]int{"203.0.113.77": 1},
		Payloads:         []string{"id=1 UNION SELECT 1,2,3"},
		HTTPStatusCounts: map[int]int{404: 30, 200: 1},
		MaxRuleLevel:     10,
	}
	digest := BuildStage1BatchDigest("Tenant Alpha", CaseContext{Host: "web-01", Severity: "High"}, batch, SourceOriginInfo{All: batch.SourceIPs})
	if !strings.Contains(digest, "203.0.113.77") || !strings.Contains(digest, "HIGH-RISK RESPONSE ANOMALIES") {
		t.Fatalf("expected late HTTP 200 SQLi attack to surface in Stage 1 digest, got:\n%s", digest)
	}

	samples := selectPriorityAlertSamples(alerts, 3)
	if len(samples) == 0 || samples[0].SrcIP != "203.0.113.77" {
		t.Fatalf("expected HTTP 200 SQLi alert to rank #1 in priority samples, got %+v", samples[0])
	}
}
