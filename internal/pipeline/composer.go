package pipeline

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/HETSHI-PLAY/diptera/internal/ai"
	"github.com/HETSHI-PLAY/diptera/internal/enrich"
)

// AIReportVerdict mirrors the n8n Free-Reasoning verdict object.
type AIReportVerdict struct {
	Classification   string `json:"classification"`
	Severity         string `json:"severity"`
	IncidentCategory string `json:"incident_category"`
	OutcomeImpact    string `json:"outcome_impact"`
	Correlation      string `json:"correlation"`
	Rationale        string `json:"rationale"`
}

// CIAPillar mirrors a single C/I/A assessment pillar.
type CIAPillar struct {
	Level  string `json:"level"`
	Reason string `json:"reason"`
}

// CIAAssessment mirrors n8n cia_assessment JSON schema.
type CIAAssessment struct {
	Confidentiality        CIAPillar `json:"confidentiality"`
	Integrity              CIAPillar `json:"integrity"`
	Availability           CIAPillar `json:"availability"`
	BusinessImpactScenario string    `json:"business_impact_scenario"`
	RemediationPriority    string    `json:"remediation_priority"`
}

// AIReportNarrative mirrors the exact n8n Free-Reasoning structured output schema.
type AIReportNarrative struct {
	Verdict           AIReportVerdict `json:"verdict"`
	CaseTitle         string          `json:"case_title"`
	IncidentSummary   string          `json:"incident_summary"`
	TechnicalAnalysis []string        `json:"technical_analysis"`
	CIAAssessment     CIAAssessment   `json:"cia_assessment"`
	Recommendations   []string        `json:"recommendations"`
}

// ComposeVars provides system-verified dossier facts and DB templates to ComposeACADReport.
type ComposeVars struct {
	Workspace        string
	TicketNumber     string
	IRISCaseID       string
	OrganizationName string
	LockedSeverity   string // Low | Medium | High | Critical
	CaseContext      CaseContext
	Batch            BatchParseResult
	Origin           SourceOriginInfo
	IPIntel          map[string]enrich.IPIntel
	HashIntel        map[string]enrich.HashIntel
	HeaderTemplate   string
	BodyTemplate     string
}

// ComposeResult holds the final assembled ACAD CSIRT Markdown and resolved metadata.
type ComposeResult struct {
	Markdown       string
	CaseName       string
	Classification string
	Severity       string
	SeverityID     int
	AISource       string
	Warnings       []string
}

var (
	stripLeadingBracketsRe = regexp.MustCompile(`^(?:\[\s*[A-Za-z]+\s*\]\s*)+`)
	stripLeadingTPFPRe     = regexp.MustCompile(`(?i)^\[(?:True|False)\s+Positive\]\s*`)
	stripNumPrefixRe       = regexp.MustCompile(`^(?:\(?\d+[.)\]]\s*)+`)
	stripBulletPrefixRe    = regexp.MustCompile(`^(?:[-*•]\s*)+`)
	stripCIALevelPrefixRe  = regexp.MustCompile(`(?i)^\s*(?:\[\s*(?:LOW|MEDIUM|HIGH|CRITICAL)\s*\]|\b(?:LOW|MEDIUM|HIGH|CRITICAL)\b)\s*[-:—:]?\s*`)
	leadCIALevelCaptureRe  = regexp.MustCompile(`(?is)^\s*(?:\[\s*(LOW|MEDIUM|HIGH|CRITICAL)\s*\]|\b(LOW|MEDIUM|HIGH|CRITICAL)\b)\s*[-:—:]?\s*(.*)$`)
	headingPrefixRe        = regexp.MustCompile(`(?m)^\s{0,3}#{1,6}\s*`)
	extractIPv4Re          = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	extractCVERe           = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,7}\b`)
	priorityCodeLeadRe     = regexp.MustCompile(`(?i)^\s*(P[1-4])\b\s*[-—–:]?\s*(.*)$`)
	priorityTierLeadRe     = regexp.MustCompile(`(?i)^(Critical|High|Medium|Low)\b(?:\s*\([^)]*\))?\s*[-—–:]?\s*(.*)$`)
	priorityBreakFixRe     = regexp.MustCompile(`(?m)^(\s*2\.\s*Prioritas Remediasi)[ \t]*\n([^\n])`)
	proseDashRe            = regexp.MustCompile(`[ \t]*(?:—|[ \t]–[ \t])[ \t]*`)
	titleDashRe            = regexp.MustCompile(`[ \t]*[—–][ \t]*`)
	multiCommaRe           = regexp.MustCompile(`,[ \t]*,`)
	commaBeforePunctRe     = regexp.MustCompile(`,[ \t]*([.;:)\]])`)
	openBracketCommaRe     = regexp.MustCompile(`([(\[])[ \t]*,[ \t]*`)
	multiInlineSpaceRe     = regexp.MustCompile(`[ \t]{2,}`)
	trimEdgeCommaRe        = regexp.MustCompile(`^(?:,[ \t]*)+|(?:[ \t]*,)+$`)
)

// SanitizeReportProseDashes replaces em-dashes (—) and spaced en-dashes ( – ) with natural commas
// and cleans up any punctuation artifacts while preserving newlines and leading indentation.
func SanitizeReportProseDashes(s string) string {
	if !strings.ContainsRune(s, '—') && !strings.ContainsRune(s, '–') {
		return s
	}
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		if !strings.ContainsRune(line, '—') && !strings.ContainsRune(line, '–') {
			continue
		}
		trimmedLeft := strings.TrimLeft(line, " \t")
		indent := line[:len(line)-len(trimmedLeft)]
		cleaned := proseDashRe.ReplaceAllString(trimmedLeft, ", ")
		for {
			next := multiCommaRe.ReplaceAllString(cleaned, ",")
			if next == cleaned {
				break
			}
			cleaned = next
		}
		cleaned = commaBeforePunctRe.ReplaceAllString(cleaned, "$1")
		cleaned = openBracketCommaRe.ReplaceAllString(cleaned, "$1")
		cleaned = multiInlineSpaceRe.ReplaceAllString(cleaned, " ")
		cleaned = strings.TrimSpace(cleaned)
		cleaned = trimEdgeCommaRe.ReplaceAllString(cleaned, "")
		lines[i] = indent + strings.TrimSpace(cleaned)
	}
	return strings.Join(lines, "\n")
}

// sanitizeTitleDashes replaces em-dashes and en-dashes in headings/titles with a plain ASCII hyphen.
func sanitizeTitleDashes(s string) string {
	if !strings.ContainsRune(s, '—') && !strings.ContainsRune(s, '–') {
		return s
	}
	out := titleDashRe.ReplaceAllString(s, " - ")
	out = multiInlineSpaceRe.ReplaceAllString(out, " ")
	return strings.TrimSpace(out)
}

// ParseReportNarrative extracts and validates AIReportNarrative from raw Ollama Stage 2/3 output.
func ParseReportNarrative(raw string) (*AIReportNarrative, bool) {
	obj, ok := ai.ParseJSONSafe(raw)
	if !ok {
		return nil, false
	}

	var out AIReportNarrative

	if vMap, ok := obj["verdict"].(map[string]any); ok {
		out.Verdict.Classification, _ = vMap["classification"].(string)
		out.Verdict.Severity, _ = vMap["severity"].(string)
		out.Verdict.IncidentCategory, _ = vMap["incident_category"].(string)
		out.Verdict.OutcomeImpact, _ = vMap["outcome_impact"].(string)
		out.Verdict.Correlation, _ = vMap["correlation"].(string)
		out.Verdict.Rationale, _ = vMap["rationale"].(string)
	} else if vStr, ok := obj["verdict"].(string); ok {
		out.Verdict.Classification = strings.TrimSpace(vStr)
	}
	// Accept flat/top-level or nested conclusion aliases produced by models like Gemma-4 when schema is relaxed or partially repaired
	if strings.TrimSpace(out.Verdict.Classification) == "" {
		out.Verdict.Classification, _ = obj["classification"].(string)
	}
	if strings.TrimSpace(out.Verdict.Severity) == "" {
		out.Verdict.Severity, _ = obj["severity"].(string)
	}
	if strings.TrimSpace(out.Verdict.IncidentCategory) == "" {
		out.Verdict.IncidentCategory, _ = obj["incident_category"].(string)
	}
	if strings.TrimSpace(out.Verdict.OutcomeImpact) == "" {
		out.Verdict.OutcomeImpact, _ = obj["outcome_impact"].(string)
	}
	if strings.TrimSpace(out.Verdict.Correlation) == "" {
		out.Verdict.Correlation, _ = obj["correlation"].(string)
	}
	if strings.TrimSpace(out.Verdict.Rationale) == "" {
		out.Verdict.Rationale, _ = obj["rationale"].(string)
	}
	for _, alias := range []string{"conclusion", "kesimpulan"} {
		if cMap, ok := obj[alias].(map[string]any); ok {
			if out.Verdict.Classification == "" {
				out.Verdict.Classification, _ = cMap["classification"].(string)
			}
			if out.Verdict.Severity == "" {
				out.Verdict.Severity, _ = cMap["severity"].(string)
			}
			if out.Verdict.IncidentCategory == "" {
				out.Verdict.IncidentCategory, _ = cMap["incident_category"].(string)
			}
			if out.Verdict.OutcomeImpact == "" {
				out.Verdict.OutcomeImpact, _ = cMap["outcome_impact"].(string)
			}
			if out.Verdict.Correlation == "" {
				out.Verdict.Correlation, _ = cMap["correlation"].(string)
			}
			if out.Verdict.Rationale == "" {
				out.Verdict.Rationale, _ = cMap["rationale"].(string)
			}
		}
	}
	if s, ok := obj["case_title"].(string); ok {
		out.CaseTitle = s
	}
	if s, ok := obj["incident_summary"].(string); ok {
		out.IncidentSummary = s
	}

	// Support array of strings, numbered object, or multi-paragraph string
	switch tech := obj["technical_analysis"].(type) {
	case []any:
		for _, item := range tech {
			if ps, ok := item.(string); ok {
				if c := cleanNarrativePara(ps); len(c) >= 15 {
					out.TechnicalAnalysis = append(out.TechnicalAnalysis, c)
				}
			}
		}
	case map[string]any:
		for _, val := range tech {
			if ps, ok := val.(string); ok {
				if c := cleanNarrativePara(ps); len(c) >= 15 {
					out.TechnicalAnalysis = append(out.TechnicalAnalysis, c)
				}
			}
		}
	case string:
		for _, chunk := range strings.Split(tech, "\n\n") {
			if c := cleanNarrativePara(chunk); len(c) >= 15 {
				out.TechnicalAnalysis = append(out.TechnicalAnalysis, c)
			}
		}
	}

	if ciaMap, ok := obj["cia_assessment"].(map[string]any); ok {
		out.CIAAssessment.Confidentiality = parseCIAPillar(ciaMap["confidentiality"])
		out.CIAAssessment.Integrity = parseCIAPillar(ciaMap["integrity"])
		out.CIAAssessment.Availability = parseCIAPillar(ciaMap["availability"])
		out.CIAAssessment.BusinessImpactScenario = firstMapString(ciaMap, "business_impact_scenario", "business_impact", "impact_scenario", "dampak_bisnis")
		out.CIAAssessment.RemediationPriority = firstMapString(ciaMap, "remediation_priority", "priority", "prioritas_remediasi")
	}
	if expMap, ok := obj["cia_explanations"].(map[string]any); ok {
		if isPlaceholderText(out.CIAAssessment.Confidentiality.Reason) {
			out.CIAAssessment.Confidentiality.Reason = firstMapString(expMap, "confidentiality", "Confidentiality", "C", "c")
		}
		if isPlaceholderText(out.CIAAssessment.Integrity.Reason) {
			out.CIAAssessment.Integrity.Reason = firstMapString(expMap, "integrity", "Integrity", "I", "i")
		}
		if isPlaceholderText(out.CIAAssessment.Availability.Reason) {
			out.CIAAssessment.Availability.Reason = firstMapString(expMap, "availability", "Availability", "A", "a")
		}
	}
	if isPlaceholderText(out.CIAAssessment.BusinessImpactScenario) {
		out.CIAAssessment.BusinessImpactScenario = firstMapString(obj, "business_impact_scenario", "business_impact", "dampak_bisnis")
	}
	if isPlaceholderText(out.CIAAssessment.RemediationPriority) {
		out.CIAAssessment.RemediationPriority = firstMapString(obj, "remediation_priority", "prioritas_remediasi")
	}

	if recs, ok := obj["recommendations"].([]any); ok {
		for _, item := range recs {
			if rs, ok := item.(string); ok {
				if c := cleanRecLine(rs); len(c) >= 10 {
					out.Recommendations = append(out.Recommendations, c)
				}
			}
		}
	}

	if len(strings.TrimSpace(out.IncidentSummary)) < 20 && len(out.TechnicalAnalysis) == 0 {
		return nil, false
	}
	return &out, true
}

func firstMapString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok {
			if s := strings.TrimSpace(v); s != "" {
				return s
			}
		}
	}
	return ""
}

func isPlaceholderText(s string) bool {
	t := strings.ToLower(strings.TrimSpace(s))
	switch t {
	case "", "-", "--", "---", ".", "..", "...", "n/a", "na", "none", "null", "nil", "tidak ada", "kosong", "tidak diketahui", "(kosong)":
		return true
	}
	return len(t) <= 1
}

func pickMeaningful(vals ...string) string {
	for _, v := range vals {
		if !isPlaceholderText(v) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func pickNarrativeReason(vals ...string) string {
	for _, v := range vals {
		c := cleanCIAReason(v)
		if !isPlaceholderText(c) && len(c) >= 6 {
			return c
		}
	}
	return ""
}

func parseCIAPillar(raw any) CIAPillar {
	switch tv := raw.(type) {
	case map[string]any:
		return CIAPillar{
			Level:  firstMapString(tv, "level", "rating", "severity", "score"),
			Reason: firstMapString(tv, "reason", "explanation", "description", "alasan", "rationale", "detail", "summary"),
		}
	case string:
		s := strings.TrimSpace(tv)
		if m := leadCIALevelCaptureRe.FindStringSubmatch(s); len(m) == 4 {
			lvl := nonEmptyStr(m[1], m[2])
			return CIAPillar{Level: lvl, Reason: strings.TrimSpace(m[3])}
		}
		return CIAPillar{Reason: s}
	default:
		return CIAPillar{}
	}
}

func mergeNarrativeWithFallbacks(primary, secondary *AIReportNarrative, fb AIReportNarrative) AIReportNarrative {
	if primary == nil && secondary == nil {
		return fb
	}
	var pVal, sVal AIReportNarrative
	if primary != nil {
		pVal = *primary
	}
	if secondary != nil {
		sVal = *secondary
	}

	tech := pVal.TechnicalAnalysis
	if len(tech) == 0 {
		tech = sVal.TechnicalAnalysis
	}
	if len(tech) == 0 {
		tech = fb.TechnicalAnalysis
	}

	recs := pVal.Recommendations
	if len(recs) == 0 {
		recs = sVal.Recommendations
	}
	if len(recs) == 0 {
		recs = fb.Recommendations
	}

	summary := pickMeaningful(pVal.IncidentSummary, sVal.IncidentSummary, fb.IncidentSummary)
	if len(summary) < 20 {
		summary = pickMeaningful(sVal.IncidentSummary, fb.IncidentSummary)
	}

	return AIReportNarrative{
		Verdict: AIReportVerdict{
			Classification:   pickMeaningful(pVal.Verdict.Classification, sVal.Verdict.Classification, fb.Verdict.Classification),
			Severity:         pickMeaningful(pVal.Verdict.Severity, sVal.Verdict.Severity, fb.Verdict.Severity),
			IncidentCategory: pickMeaningful(pVal.Verdict.IncidentCategory, sVal.Verdict.IncidentCategory, fb.Verdict.IncidentCategory),
			OutcomeImpact:    pickMeaningful(pVal.Verdict.OutcomeImpact, sVal.Verdict.OutcomeImpact, fb.Verdict.OutcomeImpact),
			Correlation:      pickMeaningful(pVal.Verdict.Correlation, sVal.Verdict.Correlation, fb.Verdict.Correlation),
			Rationale:        pickMeaningful(pVal.Verdict.Rationale, sVal.Verdict.Rationale, fb.Verdict.Rationale),
		},
		CaseTitle:         pickMeaningful(pVal.CaseTitle, sVal.CaseTitle, fb.CaseTitle),
		IncidentSummary:   summary,
		TechnicalAnalysis: tech,
		CIAAssessment: CIAAssessment{
			Confidentiality: CIAPillar{
				Level:  pickMeaningful(pVal.CIAAssessment.Confidentiality.Level, sVal.CIAAssessment.Confidentiality.Level, fb.CIAAssessment.Confidentiality.Level),
				Reason: pickNarrativeReason(pVal.CIAAssessment.Confidentiality.Reason, sVal.CIAAssessment.Confidentiality.Reason, fb.CIAAssessment.Confidentiality.Reason),
			},
			Integrity: CIAPillar{
				Level:  pickMeaningful(pVal.CIAAssessment.Integrity.Level, sVal.CIAAssessment.Integrity.Level, fb.CIAAssessment.Integrity.Level),
				Reason: pickNarrativeReason(pVal.CIAAssessment.Integrity.Reason, sVal.CIAAssessment.Integrity.Reason, fb.CIAAssessment.Integrity.Reason),
			},
			Availability: CIAPillar{
				Level:  pickMeaningful(pVal.CIAAssessment.Availability.Level, sVal.CIAAssessment.Availability.Level, fb.CIAAssessment.Availability.Level),
				Reason: pickNarrativeReason(pVal.CIAAssessment.Availability.Reason, sVal.CIAAssessment.Availability.Reason, fb.CIAAssessment.Availability.Reason),
			},
			BusinessImpactScenario: pickMeaningful(pVal.CIAAssessment.BusinessImpactScenario, sVal.CIAAssessment.BusinessImpactScenario, fb.CIAAssessment.BusinessImpactScenario),
			RemediationPriority:    pickMeaningful(pVal.CIAAssessment.RemediationPriority, sVal.CIAAssessment.RemediationPriority, fb.CIAAssessment.RemediationPriority),
		},
		Recommendations: recs,
	}
}

var cveLessThanVerRe = regexp.MustCompile(`(?i)less than\s*([0-9.\-_a-zA-Z]+)`)

// BuildFallbackNarrative builds deterministic Indonesian CSIRT fields when running in dry-run or when AI JSON is unavailable.
func BuildFallbackNarrative(ctx CaseContext, batch BatchParseResult, origin SourceOriginInfo, orgName string) AIReportNarrative {
	lastWIB := FormatWIB(batch.LastTimestamp)
	sevUp := strings.ToUpper(nonEmptyStr(ctx.Severity, "MEDIUM"))
	priorityMap := map[string]string{
		"CRITICAL": "P1 - Critical (Penanganan dan mitigasi segera)",
		"HIGH":     "P2 - High (Penanganan prioritas tinggi)",
		"MEDIUM":   "P3 - Medium (Investigasi dan perbaikan terjadwal)",
		"LOW":      "P4 - Low (Pemantauan dan tuning berkala)",
	}
	outcomeImpact := nonEmptyStr(ctx.DeterministicOutcome, "Tercatat pada telemetri log Wazuh; diperlukan verifikasi tindak lanjut sesuai rekomendasi tenant.")
	totalEvents := batch.FormatTotalEvents()

	if ctx.IsHTTP500 {
		dyn5xx := nonEmptyStr(ctx.Dynamic5xxStatus, "500")
		ep := nonEmptyStr(ctx.Endpoint, "/")
		summary := fmt.Sprintf("Pada %s, sistem pemantauan Wazuh SIEM pada organisasi %s mendeteksi sebanyak %s event terkait anomali aplikasi (HTTP %s Internal/Gateway Error) yang memicu Rule `%s` pada host `%s` endpoint `%s`. Aktivitas ini diklasifikasikan sebagai **False Positive** karena berasal dari kegagalan pemrosesan internal layanan aplikasi tanpa indikasi payload eksploitasi maupun pemindaian berbahaya.",
			lastWIB, orgName, totalEvents, dyn5xx, nonEmptyStr(strings.Join(batch.RuleIDs, ", "), "-"), ctx.Host, ep)
		tech := []string{
			fmt.Sprintf("Berdasarkan %d event pada log layanan host `%s`, respons HTTP %s dipicu pada endpoint `%s` tanpa adanya payload eksploitasi SQLi, XSS, maupun traversal path.", batch.UniqueCount, ctx.Host, dyn5xx, ep),
			fmt.Sprintf("Sumber permintaan tercatat dari %s (%s). Tim pengembang tenant disarankan memeriksa stack trace aplikasi, error log web server, dan konektivitas layanan backend/database pada rentang waktu kejadian.", nonEmptyStr(origin.ScopeLabel, "alamat sumber yang tercatat"), nonEmptyStr(strings.Join(origin.All, ", "), "internal")),
		}
		return AIReportNarrative{
			Verdict: AIReportVerdict{
				Classification:   "False Positive",
				Severity:         sevUp,
				IncidentCategory: fmt.Sprintf("Web Application Anomaly / Application Error (HTTP %s)", dyn5xx),
				OutcomeImpact:    outcomeImpact,
				Correlation:      ctx.CorrelationSummary,
			},
			CaseTitle:         ctx.CaseName,
			IncidentSummary:   summary,
			TechnicalAnalysis: tech,
			CIAAssessment: CIAAssessment{
				Confidentiality:        CIAPillar{Level: "LOW", Reason: "Kegagalan pemrosesan internal server tidak mengindikasikan kebocoran data terarah maupun eksfiltrasi data sensitif."},
				Integrity:              CIAPillar{Level: "LOW", Reason: fmt.Sprintf("Respons kesalahan server (HTTP %s) bersumber dari exception aplikasi backend tanpa indikasi modifikasi data tidak sah.", dyn5xx)},
				Availability:           CIAPillar{Level: "MEDIUM", Reason: fmt.Sprintf("Kendala server internal (HTTP %s) berpotensi menurunkan ketersediaan endpoint aplikasi bagi pengguna akhir apabila tidak segera diperbaiki.", dyn5xx)},
				BusinessImpactScenario: fmt.Sprintf("Tidak terdapat indikasi kompromi keamanan aktif; dampak terbatas pada kegagalan pemrosesan permintaan pengguna (HTTP %s) di endpoint `%s`.", dyn5xx, ep),
				RemediationPriority:    nonEmptyStr(priorityMap["MEDIUM"], "P3 - Medium (Investigasi dan perbaikan terjadwal)"),
			},
			Recommendations: []string{
				fmt.Sprintf("Eskalasi ke tim pengembang backend tenant untuk memeriksa stack trace error HTTP %s, timeout gateway, dan koneksi database pada endpoint terkait.", dyn5xx),
				"Jangan melakukan pemblokiran IP sumber secara otomatis karena tidak ditemukan pola serangan atau payload berbahaya.",
			},
		}
	}

	if ctx.AlertCategory == "cve" {
		cveStats := summarizeCVEBatch(batch)
		pkgName := nonEmptyStr(cveStats.PackageName, "paket perangkat lunak")
		pkgVer := nonEmptyStr(cveStats.PackageVer, "terpasang")
		pkgSrc := cveStats.PackageSource
		topCVE := nonEmptyStr(cveStats.TopCVEID, nonEmptyStr(strings.Join(batch.CVEs, ", "), "CVE terkait"))
		cvssStr := "tidak tersedia pada alert"
		if cveStats.MaxCVSS > 0 {
			cvssStr = fmt.Sprintf("%.1f", cveStats.MaxCVSS)
		}
		tieNote := ""
		if cveStats.TopScoreTieCount > 1 {
			tieNote = fmt.Sprintf("; %d CVE memiliki skor maksimum yang sama", cveStats.TopScoreTieCount)
		}
		targetVersionFix := "versi patch aman terbaru"
		if m := cveLessThanVerRe.FindStringSubmatch(cveStats.PackageCondition); len(m) == 2 {
			targetVersionFix = fmt.Sprintf("minimal `>= %s`", m[1])
		}
		updateCmd := "ikuti advisory vendor dan package manager resmi yang digunakan pada host"
		srcLow := strings.ToLower(pkgSrc)
		switch {
		case strings.Contains(srcLow, "snap"):
			updateCmd = fmt.Sprintf("`sudo snap refresh %s` menggunakan channel yang disetujui organisasi", pkgName)
		case strings.Contains(srcLow, "apt") || strings.Contains(srcLow, "dpkg") || strings.Contains(srcLow, "debian") || strings.Contains(srcLow, "ubuntu"):
			updateCmd = fmt.Sprintf("`sudo apt update && sudo apt --only-upgrade install %s`", pkgName)
		case strings.Contains(srcLow, "rpm") || strings.Contains(srcLow, "yum") || strings.Contains(srcLow, "dnf") || strings.Contains(srcLow, "centos") || strings.Contains(srcLow, "fedora") || strings.Contains(srcLow, "red hat"):
			updateCmd = fmt.Sprintf("`sudo dnf upgrade %s` atau perintah ekuivalen sesuai distribusi", pkgName)
		}
		isKernelPkg := strings.Contains(strings.ToLower(pkgName), "linux-image") || strings.Contains(strings.ToLower(pkgName), "kernel") || strings.Contains(strings.ToLower(pkgName), "linux-headers")
		rebootNote := ""
		if isKernelPkg {
			rebootNote = " Setelah patch kernel, jadwalkan reboot pada maintenance window dan pastikan host memakai kernel baru."
		}
		topVec := "Tidak tersedia"
		if len(batch.VulnDetails) > 0 && batch.VulnDetails[0].Vector != "" {
			topVec = batch.VulnDetails[0].Vector
		}
		allResolved := cveStats.ResolvedCount > 0 && cveStats.ActiveCount == 0
		cveStatusText := "Active"
		if allResolved {
			cveStatusText = "Resolved pada sumber alert"
		} else if cveStats.ActiveCount == 0 {
			cveStatusText = "Memerlukan verifikasi tenant"
		}

		cLvl, iLvl, aLvl := cveStats.ConfLevel, cveStats.IntegLevel, cveStats.AvailLevel
		if !cveStats.HasCVSSImpact {
			fallbackLvl := "LOW"
			if cveStats.MaxCVSS >= 9.0 {
				fallbackLvl = "HIGH"
			} else if cveStats.MaxCVSS >= 7.0 {
				fallbackLvl = "MEDIUM"
			}
			cLvl, iLvl, aLvl = fallbackLvl, fallbackLvl, fallbackLvl
		}

		summary := fmt.Sprintf("Pada %s, modul Wazuh Vulnerability Detection pada organisasi %s mencatat sebanyak %s temuan kerentanan (%d CVE unik) pada paket `%s` (versi `%s`) di host `%s`, dengan temuan tertinggi `%s` (CVSS: %s%s). Temuan ini berasal dari audit inventaris pasif (bukan bukti eksploitasi real-time) dan diklasifikasikan sebagai **True Positive** yang tetap memerlukan tindak lanjut pembaruan serta rescan terverifikasi oleh tim tenant.",
			lastWIB, orgName, totalEvents, len(batch.CVEs), pkgName, pkgVer, ctx.Host, topCVE, cvssStr, tieNote)

		tech := []string{
			fmt.Sprintf("Wazuh Vulnerability Detection mencocokkan inventaris paket `%s` (versi `%s`) pada host `%s` dengan basis data kerentanan resmi (NVD dan security advisory vendor OS). Sebanyak %d CVE unik terdeteksi dengan skor tertinggi `%s` (CVSS %s, attack vector %s%s).",
				pkgName, pkgVer, ctx.Host, len(batch.CVEs), topCVE, cvssStr, topVec, tieNote),
			fmt.Sprintf("Alert ini merupakan hasil assessment berkala terhadap inventaris software terpasang dan bukan rekaman eksploitasi real-time. Status kerentanan pada sumber alert tercatat %s, sedangkan status Closed pada laporan L1 menandakan selesainya pelaporan dan eskalasi analisis ke tim pengelola sistem tenant sampai pembaruan ke %s diterapkan serta diverifikasi via rescan.",
				cveStatusText, targetVersionFix),
		}

		rec1 := fmt.Sprintf("Perbarui paket `%s` dari versi `%s` ke %s; %s.%s", pkgName, pkgVer, targetVersionFix, updateCmd, rebootNote)
		if allResolved {
			rec1 = fmt.Sprintf("Dokumentasikan bukti versi paket aktif `%s`, hasil rescan Wazuh, dan waktu verifikasi yang menyatakan temuan tidak lagi aktif.%s", pkgName, rebootNote)
		}
		rec2 := fmt.Sprintf("Jalankan pemindaian ulang (rescan) inventaris paket pada host `%s` setelah pembaruan diterapkan untuk memastikan seluruh %d CVE unik tidak lagi terdeteksi.", ctx.Host, len(batch.CVEs))
		rec3 := "Tinjau attack vector pada advisory vendor dan terapkan kontrol kompensasi (pembatasan akses jaringan atau hak akses lokal) sesuai eksposur aktual komponen sampai patch terverifikasi."
		if strings.Contains(strings.ToUpper(topVec), "NETWORK") {
			rec3 = "Validasi eksposur jaringan komponen terdampak dan batasi akses pada firewall/security group sesuai kebutuhan bisnis sampai patch terverifikasi."
		} else if strings.Contains(strings.ToUpper(topVec), "LOCAL") || strings.Contains(strings.ToUpper(topVec), "PHYSICAL") || strings.Contains(strings.ToUpper(topVec), "ADJACENT") {
			rec3 = "Batasi akun, hak akses lokal, dan jalur eksekusi ke komponen terdampak sesuai prinsip least privilege sampai patch terverifikasi."
		}

		return AIReportNarrative{
			Verdict: AIReportVerdict{
				Classification:   "True Positive",
				Severity:         sevUp,
				IncidentCategory: "Software Vulnerability Finding",
				OutcomeImpact:    outcomeImpact,
				Correlation:      ctx.CorrelationSummary,
			},
			CaseTitle:         ctx.CaseName,
			IncidentSummary:   summary,
			TechnicalAnalysis: tech,
			CIAAssessment: CIAAssessment{
				Confidentiality:        CIAPillar{Level: cLvl, Reason: fmt.Sprintf("Audit inventaris paket `%s` (`%s`) tidak mencatat eksfiltrasi data atau pembacaan memori sensitif aktif; level %s mengikuti metrik CVSS temuan.", pkgName, pkgVer, cLvl)},
				Integrity:              CIAPillar{Level: iLvl, Reason: fmt.Sprintf("Biner sistem dan konfigurasi OS pada host `%s` belum menunjukkan indikasi modifikasi tidak sah; risiko potensial apabila dieksploitasi bernilai %s.", ctx.Host, iLvl)},
				Availability:           CIAPillar{Level: aLvl, Reason: fmt.Sprintf("Layanan pada host berjalan normal tanpa crash akibat kerentanan `%s`; dampak ketersediaan potensial berdasarkan CVSS bernilai %s.", topCVE, aLvl)},
				BusinessImpactScenario: fmt.Sprintf("Apabila celah keamanan pada `%s` berhasil dieksploitasi, berpotensi menimbulkan kompromi kerahasiaan, integritas, maupun ketersediaan layanan sesuai profil CVSS advisory vendor.", pkgName),
				RemediationPriority:    nonEmptyStr(priorityMap[sevUp], priorityMap["HIGH"]),
			},
			Recommendations: []string{rec1, rec2, rec3},
		}
	}

	if ctx.IsLegitimateHTTPVolume || ctx.AlertCategory == "traffic_legitimate" {
		summary := fmt.Sprintf("Pada %s, sistem pemantauan Wazuh SIEM pada organisasi %s mencatat sebanyak %s event observasi lalu lintas HTTP (%d unik) pada host `%s` dari %s. Mayoritas permintaan berstatus HTTP 2xx tanpa payload eksploitasi maupun indikator serangan aktif, sehingga diklasifikasikan sebagai **False Positive**.",
			lastWIB, orgName, totalEvents, batch.UniqueCount, ctx.Host, nonEmptyStr(origin.ScopeLabel, "alamat sumber"))
		tech := []string{
			fmt.Sprintf("Korelasi %d event pada host `%s` menunjukkan pola lalu lintas HTTP normal atau interaksi aplikasi berfrekuensi tinggi (misalnya AJAX/API) tanpa signature serangan injeksi maupun pemindaian agresif.", batch.UniqueCount, ctx.Host),
			fmt.Sprintf("Sumber permintaan tercatat dari %s. Verifikasi access log dan kapasitas worker aplikasi disarankan untuk memastikan stabilitas layanan tanpa memblokir klien pengguna sah secara menyeluruh.", nonEmptyStr(origin.ScopeLabel, "alamat sumber yang tercatat")),
		}
		return AIReportNarrative{
			Verdict: AIReportVerdict{
				Classification:   "False Positive",
				Severity:         sevUp,
				IncidentCategory: ctx.DominantVector,
				OutcomeImpact:    outcomeImpact,
				Correlation:      ctx.CorrelationSummary,
			},
			CaseTitle:         ctx.CaseName,
			IncidentSummary:   summary,
			TechnicalAnalysis: tech,
			CIAAssessment: CIAAssessment{
				Confidentiality:        CIAPillar{Level: "LOW", Reason: "Access log merekam transaksi HTTP tanpa indikasi kebocoran data sensitif maupun payload eksfiltrasi."},
				Integrity:              CIAPillar{Level: "LOW", Reason: "Tidak terdapat indikasi perubahan data, konfigurasi, maupun modifikasi sesi tidak sah."},
				Availability:           CIAPillar{Level: "LOW", Reason: "Lalu lintas berada dalam batas operasional; pemantauan metrik latensi dan kapasitas worker tetap disarankan pada jam sibuk."},
				BusinessImpactScenario: "Tidak terdapat indikasi kompromi keamanan aktif; dampak terbatas pada peningkatan volume request atau kebisingan alert observasi lalu lintas.",
				RemediationPriority:    nonEmptyStr(priorityMap["LOW"], "P4 - Low (Pemantauan dan tuning berkala)"),
			},
			Recommendations: []string{
				"Validasi endpoint terkait dengan tim pengembang aplikasi untuk memastikan lonjakan request merupakan perilaku normal fitur aplikasi/AJAX.",
				"Terapkan rate limiting adaptif per sesi/API jika diperlukan untuk menjaga kapasitas server tanpa melakukan pemblokiran IP pengguna sah secara menyeluruh.",
			},
		}
	}

	bfProf := DetectBruteForceServiceProfile(batch.Alerts, batch.Primary)
	subProf := LookupAttackSubtypeProfile(nonEmptyStr(ctx.AttackSubtype, "generic_attack"), bfProf, ctx.Dynamic5xxStatus)

	originContext := nonEmptyStr(origin.ScopeLabel, "alamat sumber tercatat")
	originList := nonEmptyStr(strings.Join(origin.All, ", "), "internal")
	originNoteSuffix := ""
	if strings.TrimSpace(origin.Notes) != "" {
		originNoteSuffix = " " + origin.Notes
	}
	minorityNote := ""
	if len(ctx.MinoritySubtypes) > 0 {
		minorityNote = fmt.Sprintf(" Selain vektor dominan, terdeteksi pula sinyal sekunder (%s) pada sebagian kecil batch alert.", strings.Join(ctx.MinoritySubtypes, ", "))
	}

	summary := fmt.Sprintf("Pada %s, sistem pemantauan Wazuh SIEM pada organisasi %s mendeteksi sebanyak %s event (%d unik) terkait %s yang memicu Rule `%s` pada host `%s` dari %s. Aktivitas ini telah dianalisis berdasarkan telemetri log dan diklasifikasikan sebagai **%s**.",
		lastWIB, orgName, totalEvents, batch.UniqueCount, nonEmptyStr(subProf.Activity, ctx.DominantVector), nonEmptyStr(strings.Join(batch.RuleIDs, ", "), "-"), ctx.Host, originContext, ctx.Classification)

	tech := []string{
		fmt.Sprintf("Korelasi %d event unik pada host `%s` menunjukkan pola %s yang memicu Rule `%s` (%s), yang mengindikasikan upaya %s.%s",
			batch.UniqueCount, ctx.Host, nonEmptyStr(subProf.Category, ctx.DominantVector), nonEmptyStr(strings.Join(batch.RuleIDs, ", "), "-"), nonEmptyStr(batch.Primary.RuleDescription, ctx.DominantVector), subProf.Objective, minorityNote),
		fmt.Sprintf("Sumber aktivitas teridentifikasi berasal dari %s (%s).%s %s",
			originContext, originList, originNoteSuffix, subProf.Verification),
	}

	cLvl, iLvl, aLvl := subProf.CIA.Confidentiality, subProf.CIA.Integrity, subProf.CIA.Availability
	if cLvl == "" {
		cLvl, iLvl, aLvl = "MEDIUM", "MEDIUM", "LOW"
	}
	cReason := nonEmptyStr(subProf.ConfidentialityReason, "Dampak kerahasiaan dievaluasi berdasarkan cakupan endpoint dan payload pada telemetri yang tercatat.")
	iReason := nonEmptyStr(subProf.IntegrityReason, "Dampak integritas dinilai berdasarkan ada atau tidaknya indikasi modifikasi file, konfigurasi, maupun basis data.")
	aReason := nonEmptyStr(subProf.AvailabilityReason, "Dampak ketersediaan dievaluasi terhadap stabilitas layanan pada host terdampak selama rentang kejadian.")
	impactScenario := nonEmptyStr(subProf.BusinessImpact, "Potensi paparan data, modifikasi tidak sah terhadap konfigurasi/layanan, atau gangguan ketersediaan sistem target apabila celah tidak segera dimitigasi.")
	if ctx.AttackSubtype == "web_scan" {
		cReason = "Dampak kerahasiaan dievaluasi terhadap potensi terbukanya endpoint atau berkas sensitif; verifikasi respons memastikan kredensial internal tidak terekspos."
		impactScenario = "Potensi paparan data atau serangan lanjutan akibat terpetakannya struktur direktori dan artefak web apabila artefak sensitif terbuka."
	}

	if ctx.Classification == "False Positive" {
		cLvl, iLvl, aLvl = "LOW", "LOW", "LOW"
		impactScenario = "Tidak terdapat indikasi kompromi keamanan aktif; dampak terbatas pada anomali operasional atau kebisingan alert yang perlu diverifikasi."
	} else if sevUp == "CRITICAL" && cLvl == "MEDIUM" {
		cLvl, iLvl = "HIGH", "HIGH"
	}

	var recs []string
	if origin.Scope == "internal" || origin.Scope == "loopback" || origin.Scope == "same_subnet" {
		recs = append(recs, fmt.Sprintf("Audit host atau sumber internal terkait (%s) dan verifikasi apakah aktivitas berasal dari layanan/reverse proxy sah sebelum menerapkan isolasi internal.", originList))
	} else if strings.TrimSpace(subProf.InitialResponse) != "" {
		recs = append(recs, subProf.InitialResponse)
	}
	if strings.TrimSpace(subProf.Hardening) != "" {
		recs = append(recs, subProf.Hardening)
	}
	if strings.TrimSpace(subProf.Verification) != "" {
		recs = append(recs, subProf.Verification)
	}
	if len(recs) < 2 {
		recs = append(recs, "Periksa log aplikasi dan layanan lokal pada host terdampak pada rentang waktu insiden guna memastikan integritas sistem.")
	}

	return AIReportNarrative{
		Verdict: AIReportVerdict{
			Classification:   ctx.Classification,
			Severity:         sevUp,
			IncidentCategory: nonEmptyStr(subProf.Category, ctx.DominantVector),
			OutcomeImpact:    outcomeImpact,
			Correlation:      ctx.CorrelationSummary,
		},
		CaseTitle:         ctx.CaseName,
		IncidentSummary:   summary,
		TechnicalAnalysis: tech,
		CIAAssessment: CIAAssessment{
			Confidentiality:        CIAPillar{Level: cLvl, Reason: cReason},
			Integrity:              CIAPillar{Level: iLvl, Reason: iReason},
			Availability:           CIAPillar{Level: aLvl, Reason: aReason},
			BusinessImpactScenario: impactScenario,
			RemediationPriority:    nonEmptyStr(priorityMap[sevUp], nonEmptyStr(subProf.Priority, priorityMap["MEDIUM"])),
		},
		Recommendations: recs,
	}
}

// ComposeACADReport assembles the 1:1 8-section ACAD CSIRT Markdown document using DB templates
// (`header_asoc`/`header_soc` + `report_template_body`), implementing the exact Stage3 -> Stage2 -> fallback chain.
func ComposeACADReport(vars ComposeVars, stage3Raw, stage2Raw string) ComposeResult {
	var warnings []string
	var active *AIReportNarrative
	aiSource := "deterministic_fallback"

	fb := BuildFallbackNarrative(vars.CaseContext, vars.Batch, vars.Origin, vars.OrganizationName)
	p3, ok3 := ParseReportNarrative(stage3Raw)
	p2, ok2 := ParseReportNarrative(stage2Raw)

	if ok3 {
		merged := mergeNarrativeWithFallbacks(p3, p2, fb)
		active = &merged
		aiSource = "stage3"
	} else if ok2 {
		merged := mergeNarrativeWithFallbacks(p2, nil, fb)
		active = &merged
		aiSource = "stage2_fallback"
		warnings = append(warnings, "stage3_invalid_json_used_stage2")
	} else {
		// If admin deliberately disabled jsonMode and AI produced full Markdown directly, clean & preserve it.
		candidate := strings.TrimSpace(ai.StripThinkTags(stage3Raw))
		if candidate == "" {
			candidate = strings.TrimSpace(ai.StripThinkTags(stage2Raw))
		}
		if strings.Contains(candidate, "RINGKASAN INSIDEN") && strings.Contains(candidate, "KESIMPULAN") {
			hdr := renderACADHeader(vars.HeaderTemplate, vars, vars.CaseContext.Classification)
			cleaned, gWarns := CleanAndValidateMarkdown(candidate, vars.CaseContext, hdr)
			warnings = append(warnings, gWarns...)
			return ComposeResult{
				Markdown:       cleaned,
				CaseName:       vars.CaseContext.CaseName,
				Classification: vars.CaseContext.Classification,
				Severity:       vars.CaseContext.Severity,
				SeverityID:     MapSeverityToIRISID(vars.CaseContext.Severity),
				AISource:       "free_markdown",
				Warnings:       warnings,
			}
		}
		active = &fb
		if strings.TrimSpace(stage2Raw) != "" || strings.TrimSpace(stage3Raw) != "" {
			warnings = append(warnings, "ai_json_parse_failed_used_deterministic_template")
		}
	}

	// Hard-lock severity from Wazuh (never allow AI to escalate/downgrade severity)
	lockedSevLabel := normalizeSevLabel(nonEmptyStr(vars.LockedSeverity, vars.CaseContext.Severity))
	lockedSevUpper := strings.ToUpper(lockedSevLabel)
	lockedSevID := MapSeverityToIRISID(lockedSevLabel)

	classification := normalizeBinaryClass(active.Verdict.Classification, vars.CaseContext.Classification)
	if vars.CaseContext.IsHTTP500 || vars.CaseContext.IsLegitimateHTTPVolume {
		// Pure HTTP 5xx app errors & verified legitimate high-volume 2xx observations stay False Positive
		classification = "False Positive"
	}
	isFP := classification == "False Positive"

	// Normalize case_title to exact n8n format: [SEVERITY] <Title> on <Host>
	caseName := vars.CaseContext.CaseName
	if strings.TrimSpace(active.CaseTitle) != "" && len(strings.TrimSpace(active.CaseTitle)) >= 8 {
		t := strings.Trim(cleanSingleLine(active.CaseTitle), `"'`+"`")
		t = stripLeadingBracketsRe.ReplaceAllString(t, "")
		t = stripLeadingTPFPRe.ReplaceAllString(t, "")
		t = strings.TrimSpace(t)
		t = sanitizeTitleDashes(t)
		if t != "" {
			caseName = fmt.Sprintf("[%s] %s", lockedSevUpper, t)
		}
	}

	// Sanitize narrative texts
	summary := cleanNarrativePara(active.IncidentSummary)
	var techParas []string
	for _, p := range active.TechnicalAnalysis {
		if c := cleanNarrativePara(p); c != "" {
			techParas = append(techParas, c)
		}
	}
	if len(techParas) == 0 {
		fb := BuildFallbackNarrative(vars.CaseContext, vars.Batch, vars.Origin, vars.OrganizationName)
		techParas = fb.TechnicalAnalysis
	}

	var recs []string
	for _, r := range active.Recommendations {
		if c := cleanRecLine(r); c != "" {
			recs = append(recs, c)
		}
	}
	if len(recs) == 0 {
		fb := BuildFallbackNarrative(vars.CaseContext, vars.Batch, vars.Origin, vars.OrganizationName)
		recs = fb.Recommendations
	}
	var recRows []string
	for idx, r := range recs {
		recRows = append(recRows, fmt.Sprintf("| %d | %s |", idx+1, escapeTableCellMD(r)))
	}

	cLvl := normalizeCIALevel(active.CIAAssessment.Confidentiality.Level, fb.CIAAssessment.Confidentiality.Level)
	iLvl := normalizeCIALevel(active.CIAAssessment.Integrity.Level, fb.CIAAssessment.Integrity.Level)
	aLvl := normalizeCIALevel(active.CIAAssessment.Availability.Level, fb.CIAAssessment.Availability.Level)
	cReason := pickNarrativeReason(active.CIAAssessment.Confidentiality.Reason, fb.CIAAssessment.Confidentiality.Reason)
	iReason := pickNarrativeReason(active.CIAAssessment.Integrity.Reason, fb.CIAAssessment.Integrity.Reason)
	aReason := pickNarrativeReason(active.CIAAssessment.Availability.Reason, fb.CIAAssessment.Availability.Reason)
	impactBoxHeader := "Jika berhasil tereksploitasi"
	if isFP {
		impactBoxHeader = "Dampak aktual yang teramati"
	}
	impactScenarioRaw := pickMeaningful(
		active.CIAAssessment.BusinessImpactScenario,
		fb.CIAAssessment.BusinessImpactScenario,
		terStr(isFP, "Tidak terdapat indikasi kompromi keamanan aktif; dampak terbatas pada kebisingan alert.", "Potensi paparan atau gangguan layanan apabila celah tidak dimitigasi."),
	)
	impactScenario := cleanSingleLine(impactScenarioRaw)
	remPriorityRaw := cleanSingleLine(pickMeaningful(
		active.CIAAssessment.RemediationPriority,
		fb.CIAAssessment.RemediationPriority,
		"P3 - Medium (Investigasi dan perbaikan terjadwal)",
	))
	remPriority := normalizeRemediationPriority(remPriorityRaw, lockedSevUpper, isFP)

	section4Heading := "INDIKATOR SERANGAN & KOMPROMI"
	ioaSubheading := "INDIKATOR SERANGAN (IOA)"
	if vars.CaseContext.AlertCategory == "cve" || vars.CaseContext.AlertCategory == "system" {
		section4Heading = "INDICATOR"
		ioaSubheading = "INDICATOR OF ATTACK"
	} else if isFP {
		section4Heading = "INDIKATOR AKTIVITAS & KOMPROMI"
		ioaSubheading = "INDIKATOR AKTIVITAS (BUKAN SERANGAN)"
	}

	threatNote := "Reputasi dan geolokasi ditampilkan dari hasil intelligence check; nilai yang tidak tersedia tetap ditandai N/A."
	if vars.CaseContext.AlertCategory == "cve" {
		threatNote = "Status kerentanan mengikuti data Wazuh dan harus dikonfirmasi terhadap advisory vendor serta hasil rescan setelah remediasi."
	}

	renderedHeader := renderACADHeader(vars.HeaderTemplate, vars, classification)
	detailRows := BuildDetailAlertRows(vars.CaseContext, vars.Batch, vars.Origin)
	chronoRows := BuildChronologyRows(vars.CaseContext, vars.Batch)
	ioaRows := BuildIOARows(vars.CaseContext, vars.Batch, classification)
	iocRows := BuildIOCRows(vars.Batch.SourceIPs, vars.Batch.SourceIPCounts, vars.IPIntel, vars.Batch.FileHashes, vars.HashIntel, vars.Origin, classification)
	cveAppendix := BuildCVEAppendix(vars.Batch)

	techBody := strings.Join(techParas, "\n\n")
	if cveAppendix != "" {
		techBody += "\n\n" + cveAppendix
	}

	rendered := RenderTemplate(vars.BodyTemplate, map[string]string{
		"workspace_header":         renderedHeader,
		"ticket_number":            nonEmptyStr(vars.TicketNumber, "-"),
		"severity":                 lockedSevUpper,
		"report_creation_time_wib": NowWIBFormatted(),
		"organization_name":        nonEmptyStr(vars.OrganizationName, nonEmptyStr(vars.CaseContext.Tenant, "Tenant")),
		"affected_agent_header":    FormatDisplayAgentHeader(vars.CaseContext, vars.Batch),
		"classification":           classification,
		"case_status":              "Closed",
		"incident_summary":         summary,
		"detail_alert_rows":        detailRows,
		"chronology_rows":          chronoRows,
		"section4_heading":         section4Heading,
		"ioa_subheading":           ioaSubheading,
		"ioa_rows":                 ioaRows,
		"ioc_rows":                 iocRows,
		"threat_intel_note":        threatNote,
		"technical_analysis":       techBody,
		"cve_appendix":             cveAppendix,
		"cia_c_level":              cLvl,
		"cia_c_reason":             cReason,
		"cia_i_level":              iLvl,
		"cia_i_reason":             iReason,
		"cia_a_level":              aLvl,
		"cia_a_reason":             aReason,
		"impact_box_header":        impactBoxHeader,
		"business_impact_scenario": escapeTableCellMD(impactScenario),
		"remediation_priority":     remPriority,
		"recommendation_rows":      strings.Join(recRows, "\n"),
		"incident_category":        escapeTableCellMD(cleanSingleLine(sanitizeTitleDashes(pickMeaningful(active.Verdict.IncidentCategory, fb.Verdict.IncidentCategory, vars.CaseContext.DominantVector)))),
		"outcome_impact":           escapeTableCellMD(cleanSingleLine(pickMeaningful(active.Verdict.OutcomeImpact, fb.Verdict.OutcomeImpact, "Tercatat pada telemetri log Wazuh"))),
		"correlation":              escapeTableCellMD(cleanSingleLine(pickMeaningful(active.Verdict.Correlation, fb.Verdict.Correlation, vars.CaseContext.CorrelationSummary))),
	})

	// Ensure "2. Prioritas Remediasi" always sits on its own paragraph line above the priority explanation.
	rendered = priorityBreakFixRe.ReplaceAllString(rendered, "$1\n\n$2")

	// Refang any accidental [.] / [:] / hxxp
	refanged := RefangIndicators(rendered)
	if refanged != rendered {
		warnings = append(warnings, "refanged_indicators")
		rendered = refanged
	}

	// Ensure end-of-document marker
	if !strings.Contains(rendered, EndOfDocumentMarker) {
		rendered = strings.TrimRight(rendered, "\n") + "\n\n" + EndOfDocumentMarker + "\n"
	}

	// Non-blocking anti-hallucination advisory checks (Clean & Validate Markdown.js parity)
	aiBlob := strings.Join(append([]string{caseName, summary, impactScenario}, append(techParas, recs...)...), "\n")
	if len(vars.Batch.SourceIPs) > 0 {
		allowedIPs := map[string]struct{}{}
		for _, ip := range vars.Batch.SourceIPs {
			allowedIPs[ip] = struct{}{}
		}
		for _, ip := range vars.Batch.TargetIPs {
			allowedIPs[ip] = struct{}{}
		}
		for _, hit := range extractIPv4Re.FindAllString(aiBlob, -1) {
			if _, ok := allowedIPs[hit]; !ok {
				warnings = append(warnings, "advisory_unexpected_ip:"+hit)
				break
			}
		}
	}
	if len(vars.Batch.CVEs) > 0 {
		allowedCVEs := map[string]struct{}{}
		for _, c := range vars.Batch.CVEs {
			allowedCVEs[strings.ToUpper(c)] = struct{}{}
		}
		for _, hit := range extractCVERe.FindAllString(aiBlob, -1) {
			if _, ok := allowedCVEs[strings.ToUpper(hit)]; !ok {
				warnings = append(warnings, "advisory_unexpected_cve:"+strings.ToUpper(hit))
				break
			}
		}
	}

	return ComposeResult{
		Markdown:       strings.TrimSpace(rendered) + "\n",
		CaseName:       caseName,
		Classification: classification,
		Severity:       lockedSevLabel,
		SeverityID:     lockedSevID,
		AISource:       aiSource,
		Warnings:       warnings,
	}
}

func renderACADHeader(headerTpl string, vars ComposeVars, classification string) string {
	sevUpper := strings.ToUpper(nonEmptyStr(vars.LockedSeverity, nonEmptyStr(vars.CaseContext.Severity, "MEDIUM")))
	banner := "**INFOGUARD ACAD CSIRT | RESTRICTED**"
	if strings.EqualFold(vars.Workspace, "soc") {
		banner = "ACAD CSIRT - CONFIDENTIAL / INTERNAL USE ONLY"
	}
	return RenderTemplate(headerTpl, map[string]string{
		"classification_banner":    banner,
		"ticket_number":            nonEmptyStr(vars.TicketNumber, "-"),
		"iris_case_id":             nonEmptyStr(vars.IRISCaseID, "-"),
		"case_id":                  nonEmptyStr(vars.IRISCaseID, "-"),
		"tenant":                   nonEmptyStr(vars.OrganizationName, vars.CaseContext.Tenant),
		"organization_name":        nonEmptyStr(vars.OrganizationName, vars.CaseContext.Tenant),
		"severity":                 sevUpper,
		"report_creation_time_wib": NowWIBFormatted(),
		"case_status":              "Closed",
		"affected_agent_header":    FormatDisplayAgentHeader(vars.CaseContext, vars.Batch),
		"classification":           classification,
	})
}

func normalizeSevLabel(s string) string {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL", "6":
		return "Critical"
	case "HIGH", "5":
		return "High"
	case "LOW", "4":
		return "Low"
	default:
		return "Medium"
	}
}

func normalizeBinaryClass(val, fallback string) string {
	s := strings.ToLower(strings.TrimSpace(val))
	if strings.Contains(s, "false") || s == "fp" {
		return "False Positive"
	}
	if strings.Contains(s, "true") || s == "tp" {
		return "True Positive"
	}
	if strings.Contains(strings.ToLower(fallback), "false") {
		return "False Positive"
	}
	return "True Positive"
}

func normalizeCIALevel(val, fallback string) string {
	k := strings.ToUpper(strings.TrimSpace(val))
	switch k {
	case "LOW", "MEDIUM", "HIGH", "CRITICAL":
		return k
	default:
		return fallback
	}
}

func cleanSingleLine(s string) string {
	return strings.Join(strings.Fields(SanitizeReportProseDashes(strings.ReplaceAll(s, "|", "/"))), " ")
}

func cleanNarrativePara(s string) string {
	cleaned := headingPrefixRe.ReplaceAllString(s, "")
	return strings.Join(strings.Fields(SanitizeReportProseDashes(cleaned)), " ")
}

func cleanRecLine(s string) string {
	cleaned := strings.TrimSpace(s)
	cleaned = stripNumPrefixRe.ReplaceAllString(cleaned, "")
	cleaned = stripBulletPrefixRe.ReplaceAllString(cleaned, "")
	cleaned = strings.Join(strings.Fields(SanitizeReportProseDashes(cleaned)), " ")
	if len(cleaned) > 0 {
		cleaned = strings.ToUpper(cleaned[:1]) + cleaned[1:]
	}
	return cleaned
}

func normalizeRemediationPriority(raw, lockedSevUpper string, isFP bool) string {
	canonMap := map[string]string{
		"P1": "P1 - Critical (Penanganan dan mitigasi segera)",
		"P2": "P2 - High (Penanganan prioritas tinggi)",
		"P3": "P3 - Medium (Investigasi dan perbaikan terjadwal)",
		"P4": "P4 - Low (Pemantauan dan tuning berkala)",
	}
	defaultCode := "P3"
	switch strings.ToUpper(strings.TrimSpace(lockedSevUpper)) {
	case "CRITICAL":
		defaultCode = "P1"
	case "HIGH":
		defaultCode = "P2"
	case "LOW":
		defaultCode = "P4"
	}
	if isFP && defaultCode == "P3" {
		defaultCode = "P4"
	}

	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return canonMap[defaultCode]
	}

	code := defaultCode
	rest := trimmed
	if m := priorityCodeLeadRe.FindStringSubmatch(trimmed); len(m) == 3 {
		code = strings.ToUpper(m[1])
		rest = strings.TrimSpace(m[2])
	}

	canon := nonEmptyStr(canonMap[code], canonMap["P3"])
	if strings.HasPrefix(strings.ToLower(trimmed), strings.ToLower(canon)) {
		restAfter := strings.TrimSpace(trimmed[len(canon):])
		if restAfter == "" {
			return canon
		}
		restAfter = strings.TrimLeft(restAfter, ", -—–:")
		restAfter = SanitizeReportProseDashes(restAfter)
		if restAfter == "" || isPlaceholderText(restAfter) {
			return canon
		}
		return canon + " - " + restAfter
	}

	if tm := priorityTierLeadRe.FindStringSubmatch(rest); len(tm) == 3 {
		rest = strings.TrimSpace(tm[2])
	}
	rest = strings.TrimLeft(rest, ", -—–:")
	rest = SanitizeReportProseDashes(rest)
	if rest == "" || isPlaceholderText(rest) {
		return canon
	}
	return canon + " - " + rest
}

func cleanCIAReason(s string) string {
	cleaned := stripCIALevelPrefixRe.ReplaceAllString(strings.TrimSpace(s), "")
	cleaned = strings.Join(strings.Fields(SanitizeReportProseDashes(cleaned)), " ")
	if len(cleaned) > 0 {
		cleaned = strings.ToUpper(cleaned[:1]) + cleaned[1:]
		if !strings.HasSuffix(cleaned, ".") && !strings.HasSuffix(cleaned, "!") && !strings.HasSuffix(cleaned, "?") {
			cleaned += "."
		}
	}
	return cleaned
}
