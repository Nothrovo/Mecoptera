package pipeline

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// RepeatOptions mirrors ASOC Mode Repeating granular execution flags.
type RepeatOptions struct {
	Preset            string `json:"preset,omitempty"`
	CreateIrisCase    bool   `json:"createIrisCase"`
	UpdateIrisSummary bool   `json:"updateIrisSummary"`
	RequireApproval   bool   `json:"requireApproval"`
	SendEmailPdf      bool   `json:"sendEmailPdf"`
	UploadGdoc        bool   `json:"uploadGdoc"`
	AppendSheet       bool   `json:"appendSheet"`
}

// ResolveRepeatOptions normalizes reporting vs repeating execution flags.
func ResolveRepeatOptions(workspace, mode string, raw map[string]any) RepeatOptions {
	if strings.EqualFold(workspace, "soc") {
		return RepeatOptions{
			CreateIrisCase:    true,
			UpdateIrisSummary: true,
			RequireApproval:   true,
			SendEmailPdf:      true,
			UploadGdoc:        false,
			AppendSheet:       false,
		}
	}
	if !strings.EqualFold(mode, "repeating") {
		return RepeatOptions{
			CreateIrisCase:    true,
			UpdateIrisSummary: true,
			RequireApproval:   true,
			SendEmailPdf:      true,
			UploadGdoc:        true,
			AppendSheet:       true,
		}
	}

	preset, _ := raw["preset"].(string)
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case "markdown_only":
		return RepeatOptions{Preset: "markdown_only"}
	case "reupload_gdoc_sheets":
		return RepeatOptions{Preset: "reupload_gdoc_sheets", UploadGdoc: true, AppendSheet: true}
	case "update_iris_existing":
		return RepeatOptions{
			Preset:            "update_iris_existing",
			UpdateIrisSummary: true,
			RequireApproval:   true,
			SendEmailPdf:      true,
			UploadGdoc:        true,
			AppendSheet:       true,
		}
	}

	return RepeatOptions{
		Preset:            preset,
		CreateIrisCase:    boolField(raw, "createIrisCase", false),
		UpdateIrisSummary: boolField(raw, "updateIrisSummary", false),
		RequireApproval:   boolField(raw, "requireApproval", false),
		SendEmailPdf:      boolField(raw, "sendEmailPdf", false),
		UploadGdoc:        boolField(raw, "uploadGdoc", false),
		AppendSheet:       boolField(raw, "appendSheet", false),
	}
}

func boolField(m map[string]any, key string, fallback bool) bool {
	if m == nil {
		return fallback
	}
	v, ok := m[key].(bool)
	if !ok {
		return fallback
	}
	return v
}

// CaseContext holds deterministic incident categorization, severity, and classification.
type CaseContext struct {
	Tenant                 string              `json:"tenant"`
	CustomerID             int                 `json:"customerId"`
	Host                   string              `json:"host"`
	AlertType              string              `json:"alertType"`     // attack | system | cve
	AlertCategory          string              `json:"alertCategory"` // attack | system | cve | app_error | traffic_legitimate
	IsHTTP500              bool                `json:"isHttp500"`
	IsSSHBruteForce        bool                `json:"isSshBruteForce"`
	IsJudolCase            bool                `json:"isJudolCase"`
	JudolMatchCount        int                 `json:"judolMatchCount"`
	Classification         string              `json:"classification"` // True Positive | False Positive
	Severity               string              `json:"severity"`       // Low | Medium | High | Critical
	SeverityID             int                 `json:"severityId"`     // n8n IRIS IDs: Medium=1, Low=4, High=5, Critical=6
	MaxRuleLevel           int                 `json:"maxRuleLevel"`
	CaseName               string              `json:"caseName"`
	DominantVector         string              `json:"dominantVector"`
	CorrelationSummary     string              `json:"correlationSummary"`
	UserAgent              string              `json:"userAgent"`
	Endpoint               string              `json:"endpoint"`
	AttackSubtype          string              `json:"attackSubtype,omitempty"`
	MinoritySubtypes       []string            `json:"minoritySubtypes,omitempty"`
	ServiceProfileKey      string              `json:"serviceProfileKey,omitempty"`
	ServiceProfileName     string              `json:"serviceProfileName,omitempty"`
	IsServiceBruteForce    bool                `json:"isServiceBruteForce,omitempty"`
	Dynamic5xxStatus       string              `json:"dynamic5xxStatus,omitempty"`
	IsLegitimateHTTPVolume bool                `json:"isLegitimateHttpVolume,omitempty"`
	HasConfirmedSuccess    bool                `json:"hasConfirmedSuccess,omitempty"`
	HasRejectedEvidence    bool                `json:"hasRejectedEvidence,omitempty"`
	DeterministicOutcome   string              `json:"deterministicOutcome,omitempty"`
	CorrelationMode        string              `json:"correlationMode,omitempty"`
	CorrelationConfidence  string              `json:"correlationConfidence,omitempty"`
	AuthEventCounts        map[string]int      `json:"authEventCounts,omitempty"`
	PerIPSubtypes          map[string][]string `json:"perIpSubtypes,omitempty"`
}

var (
	strictJudolRe       = regexp.MustCompile(`(?i)\b(?:judol|togel|slot(?:gacor|maxwin|vip|hoki|jp|online|bet|terpercaya|resmi|77|88|138|777|888|99|33)|gacor|maxwin|judi|kasino|casino|sbobet|pragmatic)\b`)
	exploitRe           = regexp.MustCompile(`(?i)(?:union\s+(?:all\s+)?select|select\s+.{1,60}?\s+from\s+\w|(?:or|and)\s+['"` + "`" + `]?\d+['"` + "`" + `]?\s*=\s*['"` + "`" + `]?\d+|<script\b|onerror\s*=|onload\s*=|javascript:|\.\./|\.\.\\|%2e%2e(?:%2f|%5c)|/etc/passwd|cmd\.exe|/bin/sh|\$\{jndi:|eval\s*\(|base64_decode|xp_cmdshell)`)
	sqliRe              = regexp.MustCompile(`(?i)(?:sql\s*injection|\bsqli\b|union\s+(?:all\s+)?select|select\s+.{1,60}?\s+from\s+\w|(?:or|and)\s+['"` + "`" + `]?\d+['"` + "`" + `]?\s*=\s*['"` + "`" + `]?\d+|sleep\s*\(|benchmark\s*\(|information_schema|sql\s+syntax|you have an error in your sql|unterminated quoted string|pg_query\s*\(|mysqli?_query\s*\()`)
	xssRe               = regexp.MustCompile(`(?i)(?:cross[- ]site scripting|\bxss\b|<script\b|javascript:|onerror\s*=|onload\s*=)`)
	pathTraversalRe     = regexp.MustCompile(`(?i)(?:path traversal|directory traversal|\.\./|\.\.\\|%2e%2e(?:%2f|%5c)|/etc/passwd)`)
	cmdInjectionRe      = regexp.MustCompile(`(?i)(?:command injection|remote command|(?:cmd|exec|command)=|;\s*(?:cat|wget|curl|bash|sh)\b|\$\([^)]*\)|xp_cmdshell)`)
	portScanRe          = regexp.MustCompile(`(?i)(?:port\s*scan|portscan|\bnmap\b|\bmasscan\b|multiple\s+(?:connection|ports?)|network service discovery)`)
	bufferOverflowRe    = regexp.MustCompile(`(?i)(?:buffer overflow|overflow attempt|memory corruption|stack smashing|out[- ]of[- ]bounds|honeytrap)`)
	httpFloodRe         = regexp.MustCompile(`(?i)(?:high amount of (?:post|http).*requests|likely bot|http flood|request flood|rate.?limit|too many requests)`)
	webScanExplicitRe   = regexp.MustCompile(`(?i)(?:nikto|sqlmap|gobuster|dirbuster|wfuzz|nuclei|acunetix|zgrab|ffuf|wpscan|\.env|\.git/)`)
	webScanRuleRe       = regexp.MustCompile(`(?i)(?:web[_ -]?scan|vulnerability scan|directory (?:probing|brute)|multiple web server 4\d\d|multiple client errors?)`)
	webLoginBruteMarker = regexp.MustCompile(`(?i)(?:web\s*(?:login)?\s*brute|multiple web login failures?|/wp-login\.php|/xmlrpc\.php|credential stuffing)`)
	webLoginActionRe    = regexp.MustCompile(`(?i)(?:brute|login|auth|fail|401|403|400|post)`)
	webLoginGenericRe   = regexp.MustCompile(`(?i)(?:brute|multiple.*login|failed.*login|authentication\s*fail|credential)`)
	scannerUARe         = regexp.MustCompile(`(?i)\b(?:sqlmap|nikto|nuclei|wpscan|ffuf|gobuster|dirb|dirbuster|nmap|masscan|acunetix|nessus|zgrab)\b`)
	webScanRe           = regexp.MustCompile(`(?i)\b(?:400|403|404|scan|probe|crawler|fuzz|directory)\b`)
	sshBruteRe          = regexp.MustCompile(`(?i)\b(?:sshd|ssh\b.*brute|brute\s*force|authentication\s+fail(?:ed|ure)|invalid\s+user|failed\s+password|maximum\s+authentication\s+attempts)\b`)
	authGroupRe         = regexp.MustCompile(`(?i)(?:authentication_failures|authentication_failed|bruteforce|sshd|ssh|invalid_login|pam)`)
	authDescRe          = regexp.MustCompile(`(?i)(?:brute force|failed password|invalid user|password guessing|dictionary|sshd|authentication attempts|connection closed by authenticating|login failure)`)
	authLogRe           = regexp.MustCompile(`(?i)(?:sshd.*(?:invalid user|failed password|accepted|preauth|connection closed|too many authentication)|530 login incorrect|authentication failure|pam_unix)`)
	exploitGroupRe      = regexp.MustCompile(`(?i)(?:exploit_attempt|buffer_overflow|denial_of_service)`)
	http5xxRe           = regexp.MustCompile(`(?i)(?:http\s*5\d\d|5\d\d\s+error|internal\s+server\s+error|web\s+server\s+5\d\d|multiple web server 5\d\d|multiple server errors?)`)
	scanRuleDescRe      = regexp.MustCompile(`(?i)(?:multiple web server 4\d\d|multiple client errors?|vulnerability scan|web[_ -]?scan|reconnaissance)`)
	attackOrWebGroupRe  = regexp.MustCompile(`(?i)(?:attack|sql_injection|xss|web|accesslog|recon|ids|sshd|pam|authentication|bruteforce)`)
	webDecoderRe        = regexp.MustCompile(`(?i)(?:web-accesslog|apache|nginx|haproxy)`)
	webLogLocRe         = regexp.MustCompile(`(?i)(?:access[_.-]?log|error[_.-]?log|other_vhosts)`)
	vulnGroupRe         = regexp.MustCompile(`(?i)vulnerability[-_ ]?detector`)
	cveTitleRuleRe      = regexp.MustCompile(`(?i)^\s*CVE-\d{4}-\d{4,}\s+affects\b`)
	confirmedSuccessRe  = regexp.MustCompile(`(?i)(?:session opened|authentication succeeded|accepted (?:password|publickey)|login successful|ok login|command output|uid=\d+|root:.*:0:0|file (?:created|written)|exploit(?:ation)? successful)`)
	rejectedEvidenceRe  = regexp.MustCompile(`(?i)(?:failed password|invalid user|authentication failure|530 login incorrect|preauth|connection closed by|access denied|forbidden|blocked|rejected|not found)`)
)

// ResolveCustomerID returns the fallback DFIR-IRIS customer ID (1).
// Production deployments map per-tenant customer IDs dynamically via workspace_profiles.tenants_json.
func ResolveCustomerID(_ string) int {
	return 1
}

// ResolveHost guarantees a non-empty host label ("zero Unknown Host").
func ResolveHost(primary ParsedAlert, tenant string) string {
	for _, c := range []string{primary.AgentName, primary.PredecoderHost, primary.ManagerName, primary.AgentIP} {
		if strings.TrimSpace(c) != "" && !strings.EqualFold(strings.TrimSpace(c), "unknown") {
			return strings.TrimSpace(c)
		}
	}
	if strings.TrimSpace(tenant) != "" {
		return strings.ToUpper(strings.TrimSpace(tenant)) + "-HOST"
	}
	return "SOC-HOST"
}

// ClassifyBatch evaluates parsed alerts deterministically for multi-service brute force,
// rule-agnostic attack subtype resolution, true-vulnerability filtering, Judol TP,
// anti-poisoning, dynamic HTTP 5xx app_error separation, and Wazuh official severity mapping.
func ClassifyBatch(tenant string, batch BatchParseResult, maxAbuseScore int) CaseContext {
	p := batch.Primary
	total := len(batch.Alerts)
	if total == 0 {
		total = 1
	}

	host := ResolveHost(p, tenant)
	maxLevel := p.RuleLevel
	judolHits := 0
	trueVulnFindingCount := 0

	subtypeCounts := map[string]int{
		"sql_injection":        0,
		"xss":                  0,
		"path_traversal":       0,
		"command_injection":    0,
		"web_scan":             0,
		"shellshock":           0,
		"rce_generic":          0,
		"port_scan":            0,
		"web_login_bruteforce": 0,
		"http_flood":           0,
		"buffer_overflow":      0,
		"auth_bruteforce":      0,
	}
	subtypeFlags := map[string]bool{}
	perIPSubtypeSets := map[string]map[string]struct{}{}

	status2xxCount := 0
	status4xxCount := 0
	status5xxCount := 0
	observed5xxSet := map[int]struct{}{}
	isServer5xxRule := false
	isScanRule := false
	isHTTPFloodRule := false

	hasScannerTool := false
	hasExploitAttack := false
	hasMaliciousPattern := false
	isWebTraffic := false
	hasNon500Scan := false
	hasConfirmedSuccess := false
	hasRejectedEvidence := false

	sshAlertCount := 0
	serviceAuthAlertCount := 0
	authEventCounts := map[string]int{}

	bfProfile := DetectBruteForceServiceProfile(batch.Alerts, p)

	for _, a := range batch.Alerts {
		if a.RuleLevel > maxLevel {
			maxLevel = a.RuleLevel
		}
		groupsJoined := strings.Join(a.RuleGroups, " ")
		rawEvidence := strings.Join([]string{
			a.Endpoint,
			a.RuleDescription,
			a.PreviousOutput,
			a.FullLog,
			a.Payload,
			a.UserAgent,
			groupsJoined,
		}, "\n")
		evidence := DecodeEvidence(rawEvidence)

		// True Vulnerability Detector finding guard (prevents web exploits mentioning CVEs from flipping to cve)
		isAttackOrWebLogAlert := attackOrWebGroupRe.MatchString(groupsJoined) ||
			webDecoderRe.MatchString(a.DecoderName) ||
			webLogLocRe.MatchString(a.Location) ||
			(strings.TrimSpace(a.SrcIP) != "" && strings.TrimSpace(a.Endpoint) != "")
		isTrueVulnFinding := !isAttackOrWebLogAlert && (a.Location == "vulnerability-detector" ||
			a.DecoderName == "vulnerability-detector" ||
			vulnGroupRe.MatchString(groupsJoined) ||
			a.HasStructuredVuln ||
			cveTitleRuleRe.MatchString(a.RuleDescription))
		if isTrueVulnFinding {
			trueVulnFindingCount++
		}

		// HTTP Status tracking
		if a.HTTPStatus >= 200 && a.HTTPStatus < 300 {
			status2xxCount++
		} else if a.HTTPStatus >= 400 && a.HTTPStatus < 500 {
			status4xxCount++
			hasNon500Scan = true
		} else if a.HTTPStatus >= 500 && a.HTTPStatus < 600 {
			status5xxCount++
			observed5xxSet[a.HTTPStatus] = struct{}{}
		}
		if a.Endpoint != "" || a.HTTPMethod != "" || a.HTTPStatus > 0 || webLogLocRe.MatchString(a.Location) {
			isWebTraffic = true
		}
		if a.RuleID == "31162" || a.RuleID == "31161" || http5xxRe.MatchString(a.RuleDescription) {
			isServer5xxRule = true
		}
		if a.RuleID == "31151" || a.RuleID == "31152" || scanRuleDescRe.MatchString(a.RuleDescription) {
			isScanRule = true
		}
		if a.RuleID == "31533" || httpFloodRe.MatchString(a.RuleDescription) {
			isHTTPFloodRule = true
		}
		if a.HTTPStatus == 400 || a.HTTPStatus == 403 || a.HTTPStatus == 404 || webScanRe.MatchString(a.RuleDescription) {
			if a.HTTPStatus < 500 && !isServer5xxRule {
				hasNon500Scan = true
			}
		}

		if strictJudolRe.MatchString(evidence) {
			judolHits++
		}
		if HasAttackSignatures(evidence) || exploitRe.MatchString(evidence) {
			hasMaliciousPattern = true
		}
		if scannerUARe.MatchString(a.UserAgent) || scannerUARe.MatchString(a.FullLog) || scannerUARe.MatchString(a.RuleDescription) {
			hasScannerTool = true
			isWebTraffic = true
		}

		alertSubtypes := map[string]struct{}{}
		markSubtype := func(k string) {
			subtypeFlags[k] = true
			subtypeCounts[k]++
			alertSubtypes[k] = struct{}{}
		}

		if sqliRe.MatchString(evidence) {
			isWebTraffic = true
			markSubtype("sql_injection")
		}
		if xssRe.MatchString(evidence) {
			isWebTraffic = true
			markSubtype("xss")
		}
		if pathTraversalRe.MatchString(evidence) {
			isWebTraffic = true
			markSubtype("path_traversal")
		}
		if cmdInjectionRe.MatchString(evidence) {
			isWebTraffic = true
			markSubtype("command_injection")
		}
		if DetectShellshock(evidence) {
			isWebTraffic = true
			markSubtype("shellshock")
		}
		if DetectRCEGeneric(evidence) {
			isWebTraffic = true
			markSubtype("rce_generic")
		}
		if portScanRe.MatchString(evidence) {
			markSubtype("port_scan")
		}
		if httpFloodRe.MatchString(evidence) || a.RuleID == "31533" {
			isWebTraffic = true
			markSubtype("http_flood")
		}
		if bufferOverflowRe.MatchString(evidence) || exploitGroupRe.MatchString(groupsJoined) {
			hasExploitAttack = true
			markSubtype("buffer_overflow")
		}

		alertSvcKey := DetectBruteForceServiceForAlert(a, evidence)
		alertSvcProf := BruteForceProfileCatalog[alertSvcKey]
		if alertSvcProf.Key == "" {
			alertSvcProf = bfProfile
		}
		isSSHAlert := alertSvcKey == "ssh"

		hasWebLoginMarker := webLoginBruteMarker.MatchString(evidence) ||
			(alertSvcProf.Transport == "web" && alertSvcKey != "web_login" && webLoginActionRe.MatchString(evidence)) ||
			(alertSvcKey == "web_login" && webLoginGenericRe.MatchString(evidence))
		if hasWebLoginMarker {
			isWebTraffic = true
			markSubtype("web_login_bruteforce")
		}

		hasExplicitScanner := webScanExplicitRe.MatchString(evidence) || scannerUARe.MatchString(a.UserAgent)
		hasWebScanMarker := !isSSHAlert &&
			(webScanRuleRe.MatchString(evidence) || hasExplicitScanner || (strings.Contains(strings.ToLower(evidence), "reconnaissance") && !isSSHAlert)) &&
			(!hasWebLoginMarker || hasExplicitScanner)
		if hasWebScanMarker || hasScannerTool {
			markSubtype("web_scan")
		}

		hasAuthGroup := authGroupRe.MatchString(groupsJoined)
		hasAuthDesc := authDescRe.MatchString(a.RuleDescription) && !bufferOverflowRe.MatchString(a.RuleDescription)
		hasAuthLog := (authLogRe.MatchString(a.FullLog) || isSSHAlert) && !bufferOverflowRe.MatchString(a.FullLog)
		if (hasAuthGroup || hasAuthDesc || hasAuthLog || isSSHAlert) && !hasExploitAttack && !hasWebLoginMarker {
			markSubtype("auth_bruteforce")
		}

		if isSSHAlert {
			sshAlertCount++
			evStatus := ExtractAuthEventStatus(a, BruteForceProfileCatalog["ssh"])
			authEventCounts[evStatus]++
			if evStatus == "Accepted Login" {
				hasConfirmedSuccess = true
			} else {
				hasRejectedEvidence = true
			}
		} else if (hasAuthGroup || hasAuthDesc || hasAuthLog) && !hasExploitAttack && alertSvcProf.Transport == "service" {
			serviceAuthAlertCount++
			evStatus := ExtractAuthEventStatus(a, alertSvcProf)
			authEventCounts[evStatus]++
			if strings.Contains(strings.ToLower(evStatus), "success") || strings.Contains(strings.ToLower(evStatus), "accepted") {
				hasConfirmedSuccess = true
			} else {
				hasRejectedEvidence = true
			}
		}

		if confirmedSuccessRe.MatchString(evidence) {
			hasConfirmedSuccess = true
		}
		if rejectedEvidenceRe.MatchString(evidence) || (a.HTTPStatus >= 400 && a.HTTPStatus < 500) {
			hasRejectedEvidence = true
		}

		if sip := strings.TrimSpace(a.SrcIP); sip != "" && len(alertSubtypes) > 0 {
			if perIPSubtypeSets[sip] == nil {
				perIPSubtypeSets[sip] = map[string]struct{}{}
			}
			for st := range alertSubtypes {
				perIPSubtypeSets[sip][st] = struct{}{}
			}
		}
	}

	// Also allow structured CVE batch fallback when alerts lacked explicit Vuln fields (e.g., synthetic tests)
	if trueVulnFindingCount == 0 && len(batch.CVEs) > 0 && !subtypeFlags["sql_injection"] && !subtypeFlags["shellshock"] && !subtypeFlags["rce_generic"] && !subtypeFlags["command_injection"] && !hasMaliciousPattern && !isWebTraffic {
		trueVulnFindingCount = total
	}

	// Anti-Poisoning Majority Rule: Judol is TP/theme only if rule explicitly says judol OR >=5 hits OR (>=2 hits AND >=20%)
	isJudolCase := strictJudolRe.MatchString(p.RuleDescription) ||
		judolHits >= 5 ||
		(judolHits >= 2 && float64(judolHits)/float64(total) >= 0.20)

	// Service brute force checks (majority threshold, ceil(total*0.5) preserves 1-of-2 SSH+Web multi-vector parity)
	sshThreshold := int(math.Ceil(float64(total) * 0.5))
	isSSHIncident := sshAlertCount > 0 && sshAlertCount >= sshThreshold
	isServiceBruteForce := isSSHIncident || (bfProfile.Transport == "service" && serviceAuthAlertCount > 0 && serviceAuthAlertCount >= sshThreshold)
	if isSSHIncident {
		bfProfile = BruteForceProfileCatalog["ssh"]
	}

	// Dynamic 5xx formatting (e.g. "500", "502", "502/503")
	if isServer5xxRule && len(observed5xxSet) == 0 {
		observed5xxSet[500] = struct{}{}
	}
	var codes5xx []string
	for code := range observed5xxSet {
		codes5xx = append(codes5xx, strconv.Itoa(code))
	}
	sort.Strings(codes5xx)
	dynamic5xx := strings.Join(codes5xx, "/")
	if dynamic5xx == "" && (isServer5xxRule || status5xxCount > 0) {
		dynamic5xx = "500"
	}

	hasExplicitAttackSig := subtypeFlags["sql_injection"] ||
		subtypeFlags["xss"] ||
		subtypeFlags["path_traversal"] ||
		subtypeFlags["command_injection"] ||
		subtypeFlags["shellshock"] ||
		subtypeFlags["rce_generic"] ||
		subtypeFlags["buffer_overflow"] ||
		subtypeFlags["auth_bruteforce"] ||
		subtypeFlags["web_login_bruteforce"] ||
		hasExploitAttack ||
		hasScannerTool ||
		hasMaliciousPattern

	isDominantVuln := trueVulnFindingCount > 0 && float64(trueVulnFindingCount) >= float64(total)*0.50
	isPure5xx := (isServer5xxRule || status5xxCount > 0) && !hasExplicitAttackSig && !isJudolCase && !hasNon500Scan && maxAbuseScore <= 0

	// Anti-Poisoning for attack subtypes on larger batches (>5 alerts)
	isSignificantAttack := func(key string) bool {
		cnt := subtypeCounts[key]
		if cnt == 0 {
			return false
		}
		if total <= 5 || hasConfirmedSuccess {
			return true
		}
		return float64(cnt)/float64(total) >= 0.15 || cnt >= 10
	}

	priorityOrder := []string{
		"sql_injection",
		"shellshock",
		"rce_generic",
		"web_login_bruteforce",
		"auth_bruteforce",
		"port_scan",
		"http_flood",
		"buffer_overflow",
		"xss",
		"path_traversal",
		"command_injection",
	}
	var significantSubtypes []string
	for _, k := range priorityOrder {
		if subtypeFlags[k] && isSignificantAttack(k) {
			significantSubtypes = append(significantSubtypes, k)
		}
	}
	sort.SliceStable(significantSubtypes, func(i, j int) bool {
		return subtypeCounts[significantSubtypes[i]] > subtypeCounts[significantSubtypes[j]]
	})

	isDominantFlood := !isServiceBruteForce && (isHTTPFloodRule || float64(subtypeCounts["http_flood"])/float64(total) >= 0.50) && subtypeCounts["http_flood"] > 0

	var attackSubtype string
	var minoritySubtypes []string
	switch {
	case isDominantVuln:
		attackSubtype = "cve"
	case isJudolCase:
		attackSubtype = "judol"
	case isPure5xx:
		attackSubtype = "app_error"
	case isDominantFlood && !hasConfirmedSuccess && !isSignificantAttack("rce_generic") && !isSignificantAttack("sql_injection") && !isSignificantAttack("command_injection"):
		attackSubtype = "http_flood"
	case isScanRule && subtypeFlags["web_scan"] && !isDominantFlood && !(subtypeFlags["web_login_bruteforce"] && isSignificantAttack("web_login_bruteforce") && !hasScannerTool):
		attackSubtype = "web_scan"
	case len(significantSubtypes) > 0:
		attackSubtype = significantSubtypes[0]
		if len(significantSubtypes) > 1 {
			minoritySubtypes = append(minoritySubtypes, significantSubtypes[1:]...)
		}
	case subtypeFlags["http_flood"]:
		attackSubtype = "http_flood"
	case hasScannerTool || subtypeFlags["web_scan"] || hasNon500Scan:
		attackSubtype = "web_scan"
	}

	// Legitimate High-Volume HTTP observation check (e.g., AJAX burst >=80% 2xx across >=5 client IPs)
	totalRecordedHTTP := status2xxCount + status4xxCount + status5xxCount
	isLegitimateHTTPVolume := attackSubtype == "http_flood" &&
		totalRecordedHTTP > 0 &&
		float64(status2xxCount)/float64(totalRecordedHTTP) >= 0.80 &&
		status5xxCount == 0 &&
		len(batch.SourceIPs) >= 5 &&
		!hasConfirmedSuccess &&
		!hasExplicitAttackSig &&
		maxAbuseScore <= 0

	hasSpecificActiveAttack := subtypeFlags["sql_injection"] ||
		subtypeFlags["xss"] ||
		subtypeFlags["path_traversal"] ||
		subtypeFlags["command_injection"] ||
		subtypeFlags["shellshock"] ||
		subtypeFlags["rce_generic"] ||
		subtypeFlags["port_scan"] ||
		subtypeFlags["web_login_bruteforce"] ||
		subtypeFlags["http_flood"] ||
		subtypeFlags["buffer_overflow"] ||
		subtypeFlags["auth_bruteforce"] ||
		subtypeFlags["web_scan"] ||
		hasExploitAttack ||
		hasMaliciousPattern ||
		hasNon500Scan

	alertType := "system"
	alertCategory := "system"
	classification := "False Positive"
	dominantVector := "System / Operational Event"

	switch {
	case isDominantVuln:
		alertType = "cve"
		alertCategory = "cve"
		classification = "True Positive"
		dominantVector = "Vulnerability Detection (" + strings.Join(batch.CVEs, ", ") + ")"
	case isJudolCase:
		alertType = "attack"
		alertCategory = "attack"
		classification = "True Positive"
		dominantVector = "Content Tampering (Judol)"
	case isPure5xx:
		alertType = "system"
		alertCategory = "app_error"
		classification = "False Positive"
		dominantVector = fmt.Sprintf("Web Application Anomaly / Application Error (HTTP %s)", dynamic5xx)
	case isLegitimateHTTPVolume:
		alertType = "system"
		alertCategory = "traffic_legitimate"
		classification = "False Positive"
		dominantVector = "Web Traffic Observation (High-Volume Legitimate HTTP Activity)"
	case isServiceBruteForce && !subtypeFlags["sql_injection"] && !subtypeFlags["shellshock"] && !subtypeFlags["rce_generic"] && !hasScannerTool:
		alertType = "attack"
		alertCategory = "attack"
		classification = "True Positive"
		dominantVector = bfProfile.Category
	case hasSpecificActiveAttack || maxAbuseScore > 0:
		alertType = "attack"
		alertCategory = "attack"
		classification = "True Positive"
		if attackSubtype == "" {
			attackSubtype = "generic_attack"
		}
		dominantVector = LookupAttackSubtypeProfile(attackSubtype, bfProfile, dynamic5xx).Category
	case isWebTraffic:
		alertType = "system"
		alertCategory = "traffic_legitimate"
		classification = "False Positive"
		dominantVector = "Web Traffic Observation"
	default:
		alertType = "system"
		alertCategory = "system"
		classification = "False Positive"
		dominantVector = "System / Operational Event"
	}

	severity, severityID := mapWazuhSeverity(maxLevel)
	if isJudolCase && (severity == "Low" || severity == "Medium") {
		severity = "High"
		severityID = 5
	}

	baseDesc := strings.TrimSpace(p.RuleDescription)
	if baseDesc == "" {
		baseDesc = dominantVector
	}
	if isJudolCase && !strictJudolRe.MatchString(baseDesc) {
		baseDesc = "Content Tampering (Judol) - " + baseDesc
	}

	corrMode := "single_alert"
	corrConf := "HIGH"
	if batch.TotalInput > 1 {
		if len(minoritySubtypes) > 0 || len(batch.RuleIDs) > 1 {
			corrMode = "correlated_multi_vector"
			corrConf = "MEDIUM"
		} else {
			corrMode = "homogeneous_batch"
			corrConf = "HIGH"
		}
	}

	deterministicOutcome := deriveDeterministicOutcome(alertCategory, isPure5xx, hasConfirmedSuccess, hasRejectedEvidence, status4xxCount > 0, dynamic5xx)

	perIPSubtypes := make(map[string][]string, len(perIPSubtypeSets))
	for ip, set := range perIPSubtypeSets {
		list := make([]string, 0, len(set))
		for k := range set {
			list = append(list, k)
		}
		sort.Strings(list)
		perIPSubtypes[ip] = list
	}
	if len(perIPSubtypes) == 0 {
		perIPSubtypes = nil
	}
	if len(authEventCounts) == 0 {
		authEventCounts = nil
	}

	caseName := fmt.Sprintf("[%s] %s on %s", strings.ToUpper(severity), baseDesc, host)
	corrSummary := fmt.Sprintf("Total %s alerts (%d unique), %d source IP(s), vector: %s", batch.FormatTotalEvents(), batch.UniqueCount, len(batch.SourceIPs), dominantVector)

	svcKey := ""
	svcName := ""
	if isServiceBruteForce || attackSubtype == "web_login_bruteforce" || attackSubtype == "auth_bruteforce" {
		svcKey = bfProfile.Key
		svcName = bfProfile.Name
	}

	return CaseContext{
		Tenant:                 tenant,
		CustomerID:             ResolveCustomerID(tenant),
		Host:                   host,
		AlertType:              alertType,
		AlertCategory:          alertCategory,
		IsHTTP500:              isPure5xx,
		IsSSHBruteForce:        isSSHIncident,
		IsJudolCase:            isJudolCase,
		JudolMatchCount:        judolHits,
		Classification:         classification,
		Severity:               severity,
		SeverityID:             severityID,
		MaxRuleLevel:           maxLevel,
		CaseName:               caseName,
		DominantVector:         dominantVector,
		CorrelationSummary:     corrSummary,
		UserAgent:              p.UserAgent,
		Endpoint:               p.Endpoint,
		AttackSubtype:          attackSubtype,
		MinoritySubtypes:       minoritySubtypes,
		ServiceProfileKey:      svcKey,
		ServiceProfileName:     svcName,
		IsServiceBruteForce:    isServiceBruteForce,
		Dynamic5xxStatus:       dynamic5xx,
		IsLegitimateHTTPVolume: isLegitimateHTTPVolume,
		HasConfirmedSuccess:    hasConfirmedSuccess,
		HasRejectedEvidence:    hasRejectedEvidence,
		DeterministicOutcome:   deterministicOutcome,
		CorrelationMode:        corrMode,
		CorrelationConfidence:  corrConf,
		AuthEventCounts:        authEventCounts,
		PerIPSubtypes:          perIPSubtypes,
	}
}

func deriveDeterministicOutcome(alertCategory string, isAppError, hasSuccess, hasRejected, has4xx bool, dynamic5xx string) string {
	switch alertCategory {
	case "cve":
		return "Temuan kerentanan berasal dari inventaris software; belum terdapat bukti eksploitasi aktif pada runtime."
	case "system":
		return "Temuan sistem memerlukan verifikasi terhadap baseline, change record, dan kondisi host aktual."
	case "traffic_legitimate":
		return "Aktivitas tercatat sebagai observasi lalu lintas; belum terdapat bukti eksploitasi atau kompromi aktif."
	}
	if isAppError {
		return fmt.Sprintf("Gateway/backend mencatat HTTP %s; tidak ditemukan signature eksploitasi aktif pada alert.", nonEmptyStr(dynamic5xx, "500"))
	}
	if hasSuccess {
		return "Alert memuat indikator keberhasilan aktivitas; respons insiden dan verifikasi forensik lanjutan diperlukan."
	}
	if hasRejected || has4xx {
		return "Request atau percobaan autentikasi tercatat ditolak/gagal pada log; belum terdapat bukti kompromi backend."
	}
	return "Outcome teknis belum dapat dikonfirmasi dari alert; korelasi log host dan aplikasi tetap diperlukan."
}

func mapWazuhSeverity(level int) (string, int) {
	switch {
	case level >= 15:
		return "Critical", 6
	case level >= 12:
		return "High", 5
	case level >= 7:
		return "Medium", 1
	default:
		return "Low", 4
	}
}

// MapSeverityToIRISID maps Diptera severity labels to exact DFIR-IRIS severity IDs (matching n8n).
func MapSeverityToIRISID(sev string) int {
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case "CRITICAL", "6":
		return 6
	case "HIGH", "5":
		return 5
	case "LOW", "4":
		return 4
	case "INFORMATIONAL", "INFO", "3":
		return 3
	case "UNSPECIFIED", "2":
		return 2
	default:
		return 1
	}
}
