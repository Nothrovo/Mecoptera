package db

import (
	"testing"
)

func TestSuggestRecommendationsScoringAndRanking(t *testing.T) {
	items := []RecommendationItem{
		{
			ID:           "rec_sqli",
			Title:        "Terapkan Parameterized Query",
			Category:     "Web / SQLi",
			Content:      "Gunakan prepared statement.",
			Tags:         []string{"sqli", "database", "http 500"},
			AlertTypes:   []string{"SQL Injection", "Web Attack"},
			SeverityHint: "high",
			UsageCount:   6,
		},
		{
			ID:           "rec_bf",
			Title:        "Aktifkan Fail2Ban & Rate Limiting",
			Category:     "Brute Force / Auth",
			Content:      "Batasi percobaan login.",
			Tags:         []string{"brute force", "ssh", "login"},
			AlertTypes:   []string{"SSH Brute Force", "Credential Access"},
			SeverityHint: "medium",
			UsageCount:   3,
		},
		{
			ID:           "rec_cve",
			Title:        "Patching Paket Kernel Rentan",
			Category:     "Vulnerability / CVE",
			Content:      "Jalankan apt upgrade untuk linux-image.",
			Tags:         []string{"cve", "kernel", "linux-image"},
			AlertTypes:   []string{"Vulnerability", "Critical Vulnerability"},
			SeverityHint: "critical",
			UsageCount:   1,
		},
	}

	sqliRes := SuggestRecommendations(items, "[HIGH] SQL Injection Attempt on /index.php", "SQL injection detected", "web, sqli", "High", "Ditemukan payload SQL injection dan HTTP 500")
	if len(sqliRes) == 0 || sqliRes[0].ID != "rec_sqli" {
		t.Fatalf("expected rec_sqli ranked first, got %+v", sqliRes)
	}
	if sqliRes[0].MatchScore <= 0 || len(sqliRes[0].MatchReasons) == 0 {
		t.Fatalf("expected positive MatchScore and MatchReasons, got %+v", sqliRes[0])
	}

	bfRes := SuggestRecommendations(items, "[MEDIUM] Web Login Brute Force", "Multiple authentication failures", "authentication, login", "Medium", "Percobaan login berulang")
	if len(bfRes) == 0 || bfRes[0].ID != "rec_bf" {
		t.Fatalf("expected rec_bf ranked first, got %+v", bfRes)
	}

	cveRes := SuggestRecommendations(items, "[CRITICAL] Temuan Kerentanan CVE-2026-1234 pada linux-image-amd64", "Critical vulnerability on kernel package", "vulnerability-detector", "Critical", "Paket linux-image belum dipatch")
	if len(cveRes) == 0 || cveRes[0].ID != "rec_cve" {
		t.Fatalf("expected rec_cve ranked first, got %+v", cveRes)
	}
}
