package db

import (
	"strings"
	"testing"
	"time"
)

func TestNormalizeHistoryDataDualKey(t *testing.T) {
	v2 := NormalizeHistoryData(map[string]any{
		"markdown":       "## Laporan v2\nIP: 185.220.101.44",
		"classification": "True Positive",
	})
	if v2["reportMarkdown"] != "## Laporan v2\nIP: 185.220.101.44" {
		t.Fatalf("expected reportMarkdown mirrored from v2 markdown: %#v", v2)
	}
	if v2["reportClassification"] != "True Positive" {
		t.Fatalf("expected reportClassification mirrored from classification: %#v", v2)
	}

	v3 := NormalizeHistoryData(map[string]any{
		"reportMarkdown":       "## Laporan v3",
		"reportClassification": "False Positive",
	})
	if v3["markdown"] != "## Laporan v3" || v3["classification"] != "False Positive" {
		t.Fatalf("expected v2 mirror keys written cleanly: %#v", v3)
	}
}

func TestExtractReportSnippetAndWIBTime(t *testing.T) {
	md := "# Kasus Web\nSerangan brute-force dari user fuad pada endpoint /login berhasil diblokir firewall."
	snip := ExtractReportSnippet(md, "FuAd")
	if !strings.Contains(strings.ToLower(snip), "fuad") {
		t.Fatalf("expected snippet containing fuad, got %q", snip)
	}
	if ExtractReportSnippet(md, "tidakada") != "" {
		t.Fatalf("expected empty snippet when term missing")
	}

	parsed, ok := ParseFlexibleWIBTime("2026-12-10T09:30")
	if !ok {
		t.Fatalf("expected naive YYYY-MM-DDTHH:MM to parse")
	}
	_, off := parsed.Zone()
	if off != 7*3600 {
		t.Fatalf("expected WIB +07:00 offset, got %d", off)
	}
}

func TestPeriodSinceKey(t *testing.T) {
	now := time.Date(2026, 12, 10, 14, 0, 0, 0, time.FixedZone("WIB", 7*3600))
	if c, sk := PeriodSinceKey("today", now); c != "today" || sk != "2026-12-10" {
		t.Fatalf("today got (%q,%q)", c, sk)
	}
	if c, sk := PeriodSinceKey("7d", now); c != "week" || sk != "2026-12-04" {
		t.Fatalf("week got (%q,%q)", c, sk)
	}
	if c, sk := PeriodSinceKey("month", now); c != "month" || sk != "2026-11-11" {
		t.Fatalf("month got (%q,%q)", c, sk)
	}
	if c, sk := PeriodSinceKey("year", now); c != "year" || sk != "2025-12-11" {
		t.Fatalf("year got (%q,%q)", c, sk)
	}
}

func TestHistorySummaryFilterAndDataKeys(t *testing.T) {
	f := HistoryFilter{
		Workspace:   "asoc",
		SummaryOnly: true,
		Limit:       10,
		Offset:      0,
	}
	if !f.SummaryOnly || f.Limit != 10 {
		t.Fatalf("unexpected filter state: %+v", f)
	}

	summaryData := NormalizeHistoryData(map[string]any{
		"ticketNumber":         "ASOC-2026-0001",
		"classification":       "True Positive",
		"reportClassification": "True Positive",
		"hasReport":            true,
	})
	if _, hasMD := summaryData["reportMarkdown"]; hasMD {
		t.Fatalf("NormalizeHistoryData should not invent reportMarkdown on summary rows: %#v", summaryData)
	}
	if _, hasLegacyMD := summaryData["markdown"]; hasLegacyMD {
		t.Fatalf("NormalizeHistoryData should not invent markdown on summary rows: %#v", summaryData)
	}
	if summaryData["hasReport"] != true || summaryData["classification"] != "True Positive" {
		t.Fatalf("unexpected summary data: %#v", summaryData)
	}
}

func TestBuildHistoryWhereIncludeBodyToggle(t *testing.T) {
	whereMeta, argsMeta, idxMeta := buildHistoryWhere(HistoryFilter{
		Workspace:   "asoc",
		Query:       "ssh",
		IncludeBody: false,
	})
	if strings.Contains(whereMeta, "reportMarkdown") || strings.Contains(whereMeta, "ILIKE") {
		t.Fatalf("expected metadata-only WHERE without reportMarkdown ILIKE, got: %s", whereMeta)
	}
	if len(argsMeta) != 2 || idxMeta != 3 {
		t.Fatalf("expected 2 args and idx=3, got len=%d idx=%d", len(argsMeta), idxMeta)
	}

	whereBody, argsBody, idxBody := buildHistoryWhere(HistoryFilter{
		Workspace:   "asoc",
		Query:       "ssh",
		IncludeBody: true,
	})
	if !strings.Contains(whereBody, "reportMarkdown") || !strings.Contains(whereBody, "ILIKE") {
		t.Fatalf("expected full-text reportMarkdown ILIKE when IncludeBody=true, got: %s", whereBody)
	}
	if len(argsBody) != 2 || idxBody != 3 {
		t.Fatalf("expected 2 args and idx=3, got len=%d idx=%d", len(argsBody), idxBody)
	}
}
