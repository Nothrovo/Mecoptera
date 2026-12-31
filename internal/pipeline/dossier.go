package pipeline

import (
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/HETSHI-PLAY/diptera/internal/enrich"
	"github.com/HETSHI-PLAY/diptera/internal/stats"
)

// SourceOriginMeta classifies a single source IP address relative to target infrastructure.
type SourceOriginMeta struct {
	Kind       string `json:"kind"` // external | loopback | private | masked_internal | same_subnet | target_self
	Note       string `json:"note"`
	Subnet24   string `json:"subnet,omitempty"`
	IsInternal bool   `json:"isInternal"`
}

// SourceOriginInfo summarizes source IP origin scope for accurate Section 1/2/5 attribution.
type SourceOriginInfo struct {
	All         []string                    `json:"all"`
	External    []string                    `json:"external"`
	Internal    []string                    `json:"internal"`
	Loopback    []string                    `json:"loopback"`
	Private     []string                    `json:"private"`
	SameSubnet  []string                    `json:"sameSubnet"`
	TargetSelf  []string                    `json:"targetSelf"`
	Scope       string                      `json:"scope"`
	ScopeLabel  string                      `json:"scopeLabel"`
	Notes       string                      `json:"notes"`
	PerIP       map[string]SourceOriginMeta `json:"perIp"`
}

// RankedIPIndicator captures a ranked source IP with its alert volume and threat intelligence metadata.
type RankedIPIndicator struct {
	IP         string `json:"ip"`
	Hits       int    `json:"hits"`
	AbuseScore int    `json:"abuseScore"`
	Country    string `json:"country,omitempty"`
	IsExternal bool   `json:"isExternal"`
	IsTarget   bool   `json:"isTarget,omitempty"`
	Reputation string `json:"reputation,omitempty"`
}

// RankAttackerIPs orders source IPs by threat severity and alert volume so the primary attacker IP
// always appears first across case indicators, Section 2 detail, Section 4 IoC table, and UI chips.
func RankAttackerIPs(batch BatchParseResult, intelMap map[string]enrich.IPIntel) ([]string, []RankedIPIndicator) {
	if len(batch.SourceIPs) == 0 {
		return nil, nil
	}

	targetSet := map[string]struct{}{}
	for _, rawT := range batch.TargetIPs {
		if addr, err := netip.ParseAddr(strings.TrimSpace(rawT)); err == nil {
			targetSet[addr.Unmap().String()] = struct{}{}
		}
	}
	for _, rawT := range batch.AffectedAgentIPs {
		if addr, err := netip.ParseAddr(strings.TrimSpace(rawT)); err == nil {
			targetSet[addr.Unmap().String()] = struct{}{}
		}
	}

	seen := map[string]struct{}{}
	candidates := make([]RankedIPIndicator, 0, len(batch.SourceIPs))
	hasNonTargetExternal := false

	for _, rawIP := range batch.SourceIPs {
		trimmed := strings.TrimSpace(rawIP)
		if trimmed == "" {
			continue
		}
		norm := trimmed
		var addr netip.Addr
		hasAddr := false
		if parsed, err := netip.ParseAddr(trimmed); err == nil {
			addr = parsed.Unmap()
			norm = addr.String()
			hasAddr = true
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}

		_, isTarget := targetSet[norm]
		intel, hasIntel := intelMap[norm]
		if !hasIntel && norm != trimmed {
			intel, hasIntel = intelMap[trimmed]
		}

		isPrivateAddr := hasAddr && (addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsUnspecified())
		isExternal := hasAddr && !isPrivateAddr && intel.ReputationSource != "private"

		hits := batch.SourceIPCounts[norm]
		if hits == 0 && norm != trimmed {
			hits = batch.SourceIPCounts[trimmed]
		}
		if hits <= 0 {
			hits = 1
		}

		if isExternal && !isTarget {
			hasNonTargetExternal = true
		}

		candidates = append(candidates, RankedIPIndicator{
			IP:         norm,
			Hits:       hits,
			AbuseScore: intel.Score,
			Country:    intel.Country,
			IsExternal: isExternal,
			IsTarget:   isTarget,
			Reputation: intel.ReputationSource,
		})
	}

	if hasNonTargetExternal {
		filtered := make([]RankedIPIndicator, 0, len(candidates))
		for _, c := range candidates {
			if c.IsTarget {
				continue
			}
			filtered = append(filtered, c)
		}
		if len(filtered) > 0 {
			candidates = filtered
		}
	}

	isHighThreat := func(c RankedIPIndicator) bool {
		return c.AbuseScore >= 50 || (c.Reputation == "virustotal" && c.AbuseScore > 0)
	}

	sort.SliceStable(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		aExtNonTarget := a.IsExternal && !a.IsTarget
		bExtNonTarget := b.IsExternal && !b.IsTarget
		if aExtNonTarget != bExtNonTarget {
			return aExtNonTarget
		}
		if a.IsTarget != b.IsTarget {
			return !a.IsTarget
		}
		aHigh := isHighThreat(a)
		bHigh := isHighThreat(b)
		if aHigh != bHigh {
			return aHigh
		}
		if a.AbuseScore != b.AbuseScore {
			return a.AbuseScore > b.AbuseScore
		}
		if a.Hits != b.Hits {
			return a.Hits > b.Hits
		}
		return a.IP < b.IP
	})

	ordered := make([]string, len(candidates))
	for i, c := range candidates {
		ordered[i] = c.IP
	}
	return ordered, candidates
}

var (
	uaCurlRe       = regexp.MustCompile(`(?i)curl/([\d.]+)`)
	uaWgetRe       = regexp.MustCompile(`(?i)Wget/([\d.]+)`)
	uaChromeRe     = regexp.MustCompile(`Chrome/([\d.]+)`)
	uaBotRe        = regexp.MustCompile(`(?i)(bingbot|Baiduspider|YandexBot|DuckDuckBot|Applebot|PetalBot|Bytespider|AhrefsBot|SemrushBot|MJ12bot|facebookexternalhit|Twitterbot|GPTBot|python-requests|Go-http-client|okhttp|libwww-perl|sqlmap|Nikto|nmap|masscan|zgrab|nuclei|wpscan|ffuf|gobuster|Dart/[\d.]+)`)
	uaPlatformList = []struct {
		re   *regexp.Regexp
		name string
	}{
		{regexp.MustCompile(`(?i)Windows NT`), "Browser Windows"},
		{regexp.MustCompile(`(?i)Macintosh|Mac OS X`), "Browser macOS"},
		{regexp.MustCompile(`(?i)Android`), "Browser Android"},
		{regexp.MustCompile(`(?i)iPhone|iPad`), "Browser iOS"},
		{regexp.MustCompile(`(?i)X11;\s*Linux`), "Browser Linux"},
	}
)

// FormatWIB converts an ISO/RFC3339 timestamp to DD/MM/YYYY HH:MM:SS WIB (UTC+7).
func FormatWIB(ts string) string {
	s := strings.TrimSpace(ts)
	if s == "" {
		return time.Now().In(stats.WIBLocation()).Format("02/01/2006 15:04:05 WIB")
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.000-0700", "2006-01-02T15:04:05-0700", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.In(stats.WIBLocation()).Format("02/01/2006 15:04:05 WIB")
		}
	}
	return s
}

// NowWIBFormatted returns the current timestamp in DD/MM/YYYY HH:MM:SS WIB.
func NowWIBFormatted() string {
	return time.Now().In(stats.WIBLocation()).Format("02/01/2006 15:04:05 WIB")
}

// SummarizeUserAgent shortens verbose browser/scanner User-Agent strings cleanly.
func SummarizeUserAgent(ua string) string {
	s := strings.TrimSpace(ua)
	if s == "" {
		return ""
	}
	if m := uaCurlRe.FindStringSubmatch(s); len(m) == 2 {
		return "curl/" + m[1]
	}
	if m := uaWgetRe.FindStringSubmatch(s); len(m) == 2 {
		return "Wget/" + m[1]
	}
	if m := uaBotRe.FindStringSubmatch(s); len(m) == 2 {
		return m[1]
	}
	if strings.Contains(s, "Mozilla/5.0") {
		if m := uaChromeRe.FindStringSubmatch(s); len(m) == 2 {
			return "Browser Chrome/" + m[1]
		}
		for _, p := range uaPlatformList {
			if p.re.MatchString(s) {
				return p.name
			}
		}
	}
	if len(s) > 48 {
		return s[:48] + "..."
	}
	return s
}

// ClassifySourceAddresses categorizes source IPs into loopback, private, same /24 subnet, target_self, or external.
func ClassifySourceAddresses(sourceIPs, targetIPs []string) SourceOriginInfo {
	info := SourceOriginInfo{
		PerIP: map[string]SourceOriginMeta{},
	}
	targetSet := map[string]struct{}{}
	targetSubnets := map[string]string{}
	for _, rawT := range targetIPs {
		addr, err := netip.ParseAddr(strings.TrimSpace(rawT))
		if err != nil {
			continue
		}
		norm := addr.Unmap().String()
		targetSet[norm] = struct{}{}
		if sub := publicIPv4Subnet24(addr.Unmap()); sub != "" {
			targetSubnets[sub] = norm
		}
	}

	seen := map[string]struct{}{}
	for _, rawS := range sourceIPs {
		trimmed := strings.TrimSpace(rawS)
		if trimmed == "" {
			continue
		}
		addr, err := netip.ParseAddr(trimmed)
		if err != nil {
			continue
		}
		unmapped := addr.Unmap()
		ip := unmapped.String()
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}

		meta := SourceOriginMeta{
			Kind:     "external",
			Note:     "publik eksternal",
			Subnet24: publicIPv4Subnet24(unmapped),
		}
		switch {
		case isInSet(targetSet, ip):
			meta.Kind = "target_self"
			meta.Note = "IP target sendiri (request lokal)"
			meta.IsInternal = true
			info.TargetSelf = append(info.TargetSelf, ip)
		case unmapped.IsLoopback():
			meta.Kind = "loopback"
			meta.Note = "loopback/local host"
			meta.IsInternal = true
			info.Loopback = append(info.Loopback, ip)
		case unmapped.IsPrivate() || unmapped.IsLinkLocalUnicast() || unmapped.IsUnspecified():
			meta.Kind = "private"
			meta.Note = "internal/private"
			meta.IsInternal = true
			info.Private = append(info.Private, ip)
		case meta.Subnet24 != "" && targetSubnets[meta.Subnet24] != "":
			meta.Kind = "same_subnet"
			meta.Note = fmt.Sprintf("subnet %s sama dengan target", meta.Subnet24)
			meta.IsInternal = true
			info.SameSubnet = append(info.SameSubnet, ip)
		default:
			info.External = append(info.External, ip)
		}

		if meta.IsInternal {
			info.Internal = append(info.Internal, ip)
		}
		info.All = append(info.All, ip)
		info.PerIP[ip] = meta
	}

	hasInt := len(info.Internal) > 0
	hasExt := len(info.External) > 0
	switch {
	case len(info.All) == 0:
		info.Scope = "none"
		info.ScopeLabel = "alamat sumber yang tidak tersedia"
	case !hasExt && len(info.Loopback) == len(info.All):
		info.Scope = "loopback"
		info.ScopeLabel = "alamat IP loopback/local host"
	case !hasExt && len(info.SameSubnet) == len(info.All):
		info.Scope = "same_subnet"
		info.ScopeLabel = "alamat IP dalam subnet /24 yang sama dengan target"
	case !hasExt:
		info.Scope = "internal"
		info.ScopeLabel = "alamat IP internal/private"
	case !hasInt:
		info.Scope = "external"
		info.ScopeLabel = "alamat IP publik eksternal"
	default:
		info.Scope = "mixed"
		info.ScopeLabel = "alamat IP campuran (internal dan publik eksternal)"
	}

	var notes []string
	if len(info.Loopback) > 0 {
		notes = append(notes, fmt.Sprintf("Alamat %s adalah loopback/local host; request berasal dari host target atau reverse proxy lokal.", joinBacktick(info.Loopback)))
	}
	if len(info.Private) > 0 {
		notes = append(notes, fmt.Sprintf("Alamat %s berada pada jaringan internal/private (RFC1918).", joinBacktick(info.Private)))
	}
	if len(info.SameSubnet) > 0 {
		notes = append(notes, fmt.Sprintf("Alamat %s berada pada subnet /24 yang sama dengan host target.", joinBacktick(info.SameSubnet)))
	}
	info.Notes = strings.Join(notes, " ")
	return info
}

func publicIPv4Subnet24(addr netip.Addr) string {
	if !addr.Is4() || addr.IsLoopback() || addr.IsPrivate() || addr.IsUnspecified() {
		return ""
	}
	b := addr.As4()
	return fmt.Sprintf("%d.%d.%d.0/24", b[0], b[1], b[2])
}

func isInSet(set map[string]struct{}, key string) bool {
	_, ok := set[key]
	return ok
}

func joinBacktick(items []string) string {
	out := make([]string, 0, len(items))
	for _, it := range items {
		out = append(out, "`"+it+"`")
	}
	return strings.Join(out, ", ")
}

// ReportJSONSchema returns the exact n8n Free-Reasoning structured output schema for Ollama `format`.
func ReportJSONSchema() map[string]any {
	sevEnum := []string{"LOW", "MEDIUM", "HIGH", "CRITICAL"}
	ciaPillar := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"level":  map[string]any{"type": "string", "enum": sevEnum},
			"reason": map[string]any{"type": "string"},
		},
		"required":             []string{"level", "reason"},
		"additionalProperties": false,
	}
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"verdict": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"classification":    map[string]any{"type": "string", "enum": []string{"True Positive", "False Positive"}},
					"severity":          map[string]any{"type": "string", "enum": sevEnum},
					"incident_category": map[string]any{"type": "string"},
					"outcome_impact":    map[string]any{"type": "string"},
					"correlation":       map[string]any{"type": "string"},
					"rationale":         map[string]any{"type": "string"},
				},
				"required":             []string{"classification", "severity", "incident_category", "outcome_impact", "correlation", "rationale"},
				"additionalProperties": false,
			},
			"case_title":       map[string]any{"type": "string"},
			"incident_summary": map[string]any{"type": "string"},
			"technical_analysis": map[string]any{
				"type":     "array",
				"items":    map[string]any{"type": "string"},
				"minItems": 2,
				"maxItems": 4,
			},
			"cia_assessment": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"confidentiality":          ciaPillar,
					"integrity":                ciaPillar,
					"availability":             ciaPillar,
					"business_impact_scenario": map[string]any{"type": "string"},
					"remediation_priority":     map[string]any{"type": "string"},
				},
				"required":             []string{"confidentiality", "integrity", "availability", "business_impact_scenario", "remediation_priority"},
				"additionalProperties": false,
			},
			"recommendations": map[string]any{
				"type":     "array",
				"items":    map[string]any{"type": "string"},
				"minItems": 1,
				"maxItems": 5,
			},
		},
		"required":             []string{"verdict", "case_title", "incident_summary", "technical_analysis", "cia_assessment", "recommendations"},
		"additionalProperties": false,
	}
}

// BuildCompactEvidenceDossier constructs the compact JSON evidence dossier (<= 15KB) matching n8n Build IRIS Markdown Prompt.js.
func BuildCompactEvidenceDossier(
	orgName string,
	ctx CaseContext,
	batch BatchParseResult,
	origin SourceOriginInfo,
	ipIntel map[string]enrich.IPIntel,
	hashIntel map[string]enrich.HashIntel,
	cveIntel map[string]enrich.CVEIntel,
	phase1Intent string,
) (map[string]any, string) {
	return BuildCompactEvidenceDossierWithHistory(orgName, ctx, batch, origin, ipIntel, hashIntel, cveIntel, phase1Intent, nil)
}

// BuildCompactEvidenceDossierWithHistory constructs the compact JSON evidence dossier (<= 15KB)
// enriched with Plecoptera CTI metadata and anonymized 7-day cross-workspace attacker history.
func BuildCompactEvidenceDossierWithHistory(
	orgName string,
	ctx CaseContext,
	batch BatchParseResult,
	origin SourceOriginInfo,
	ipIntel map[string]enrich.IPIntel,
	hashIntel map[string]enrich.HashIntel,
	cveIntel map[string]enrich.CVEIntel,
	phase1Intent string,
	priorHistory7d map[string][]string,
) (map[string]any, string) {
	firstTS := FormatWIB(batch.FirstTimestamp)
	lastTS := FormatWIB(batch.LastTimestamp)
	if batch.FirstTimestamp == "" {
		firstTS = NowWIBFormatted()
	}
	if batch.LastTimestamp == "" {
		lastTS = firstTS
	}

	var statusParts []string
	if len(batch.HTTPStatusCounts) > 0 {
		codes := make([]int, 0, len(batch.HTTPStatusCounts))
		for c := range batch.HTTPStatusCounts {
			codes = append(codes, c)
		}
		sort.Ints(codes)
		for _, c := range codes {
			statusParts = append(statusParts, fmt.Sprintf("HTTP %d (%dx)", c, batch.HTTPStatusCounts[c]))
		}
	}
	gatewayResp := "N/A"
	if len(statusParts) > 0 {
		gatewayResp = strings.Join(statusParts, ", ")
	}

	type scoredIP struct {
		score       int
		hits        int
		ip          string
		isMalicious bool
		entry       map[string]any
	}
	var allCandidates []scoredIP
	maxAbuseScore := 0
	for _, ip := range origin.All {
		intel, ok := ipIntel[ip]
		hits := batch.SourceIPCounts[ip]
		entry := map[string]any{
			"ip":     ip,
			"origin": origin.PerIP[ip].Kind,
			"score":  0,
		}
		if hits > 0 {
			entry["hits"] = hits
		}
		isMalicious := false
		if ok {
			entry["score"] = intel.Score
			if intel.Score > maxAbuseScore {
				maxAbuseScore = intel.Score
			}
			if c := strings.TrimSpace(intel.Country); c != "" {
				entry["country"] = c
			}
			if a := strings.TrimSpace(intel.ASN); a != "" {
				entry["asn"] = a
			}
			if isp := strings.TrimSpace(intel.ISP); isp != "" {
				entry["isp"] = truncateStr(isp, 64)
			}
			if src := strings.TrimSpace(intel.ReputationSource); src != "" {
				entry["source"] = src
			}
			if v := strings.TrimSpace(intel.Verdict); v != "" && !strings.EqualFold(v, "unknown") {
				entry["verdict"] = strings.ToLower(v)
			}
			if intel.Confidence > 0 {
				confPct := intel.Confidence
				if confPct <= 1.0 {
					confPct *= 100
				}
				entry["confidence_pct"] = int(math.Round(confPct))
			}
			if intel.IsTor {
				entry["is_tor"] = true
			}
			if intel.IsScanner {
				entry["is_scanner"] = true
			}
			if intel.IsAllowlisted {
				entry["is_allowlisted"] = true
			}
			if vtDet := extractVTDetections(intel); vtDet != "" {
				entry["vt_detections"] = vtDet
			}
			if abuseRep := extractAbuseReports(intel); abuseRep > 0 {
				entry["abuse_reports"] = abuseRep
			}
			if len(intel.Tags) > 0 {
				entry["tags"] = sliceCap(intel.Tags, 4)
			}
			isMalicious = intel.Score >= 50 || strings.EqualFold(intel.Verdict, "malicious") || (intel.ReputationSource == "virustotal" && intel.Score > 0)
		}
		allCandidates = append(allCandidates, scoredIP{
			score:       intel.Score,
			hits:        hits,
			ip:          ip,
			isMalicious: isMalicious,
			entry:       entry,
		})
	}
	sort.SliceStable(allCandidates, func(i, j int) bool {
		if allCandidates[i].score != allCandidates[j].score {
			return allCandidates[i].score > allCandidates[j].score
		}
		if allCandidates[i].hits != allCandidates[j].hits {
			return allCandidates[i].hits > allCandidates[j].hits
		}
		return allCandidates[i].ip < allCandidates[j].ip
	})

	allIPEntries := make([]map[string]any, 0, len(allCandidates))
	maliciousOnly := make([]map[string]any, 0, len(allCandidates))
	for _, c := range allCandidates {
		allIPEntries = append(allIPEntries, c.entry)
		if c.isMalicious {
			maliciousOnly = append(maliciousOnly, c.entry)
		}
	}

	const maxPromptMaliciousIPs = 25
	maliciousCapped := sliceCapMap(maliciousOnly, maxPromptMaliciousIPs)
	ipIntelSummary := map[string]any{
		"total_unique_ips":          len(origin.All),
		"public_ip_count":           len(origin.External),
		"internal_ip_count":         len(origin.Internal),
		"malicious_ip_count_gte_50": len(maliciousOnly),
		"max_abuse_score":           maxAbuseScore,
		"malicious_ips":             maliciousCapped,
		"note":                      "Seluruh 100% daftar IP beserta enrichment AbuseIPDB/VirusTotal/ASN sudah otomatis ditampilkan lengkap pada Tabel IoC (Section 4) oleh sistem.",
	}
	if len(maliciousOnly) > len(maliciousCapped) {
		ipIntelSummary["additional_malicious_ips_in_ioc_table"] = len(maliciousOnly) - len(maliciousCapped)
	}
	if len(maliciousOnly) == 0 && len(allIPEntries) > 0 {
		ipIntelSummary["top_non_malicious_ips"] = sliceCapMap(allIPEntries, 6)
	}
	if strings.TrimSpace(origin.Notes) != "" {
		ipIntelSummary["origin_notes"] = truncateStr(origin.Notes, 400)
	}

	var rankedPriorIPs []string
	for _, c := range allCandidates {
		rankedPriorIPs = append(rankedPriorIPs, c.ip)
	}
	priorHistMap, priorRepIPs := buildPriorHistory7dSummary(rankedPriorIPs, origin, priorHistory7d)
	if priorHistMap != nil {
		ipIntelSummary["prior_7d_history"] = priorHistMap
	}

	selectedSamples := selectPriorityAlertSamples(batch.Alerts, 8)
	samples := make([]map[string]any, 0, len(selectedSamples))
	for _, a := range selectedSamples {
		s := map[string]any{
			"timestamp_wib": FormatWIB(a.Timestamp),
			"rule_id":       a.RuleID,
			"rule_level":    a.RuleLevel,
			"rule_desc":     a.RuleDescription,
			"agent":         nonEmptyStr(a.AgentName, ctx.Host),
			"src_ip":        a.SrcIP,
			"dst_ip":        nonEmptyStr(a.DstIP, a.AgentIP),
			"http_method":   a.HTTPMethod,
			"endpoint":      truncateStr(a.Endpoint, 240),
			"http_status":   a.HTTPStatus,
			"user_agent":    SummarizeUserAgent(a.UserAgent),
			"src_user":      a.SrcUser,
			"payload":       truncateStr(a.Payload, 200),
			"full_log":      truncateStr(a.FullLog, 420),
		}
		samples = append(samples, s)
	}

	topEndpointTarget := formatTopEndpointsSummary(batch, 5, 180, false)
	cappedEndpointSamples := capTruncatedList(rankedEndpointStrings(batch), 10, 180)

	meta := map[string]any{
		"organization":                       orgName,
		"agent_name":                         ctx.Host,
		"agent_ip":                           nonEmptyStr(strings.Join(batch.TargetIPs, ", "), "N/A"),
		"trigger_time_wib":                   firstTS,
		"last_triggered_time_wib":            lastTS,
		"event_count_total":                  batch.EffectiveTotalEvents(),
		"event_count_unique":                 batch.UniqueCount,
		"rule_ids":                           sliceCap(batch.RuleIDs, 15),
		"rule_descriptions":                  sliceCap(batch.RuleDescriptions, 10),
		"rule_groups":                        sliceCap(batch.RuleGroups, 15),
		"max_wazuh_rule_level":               maxIntVal(ctx.MaxRuleLevel, batch.MaxRuleLevel),
		"locked_wazuh_severity":              strings.ToUpper(nonEmptyStr(ctx.Severity, "MEDIUM")),
		"preliminary_classification_signal":  ctx.Classification,
		"log_source":                         nonEmptyStr(strings.Join(batch.LogSources, ", "), "Wazuh SIEM"),
		"endpoint_target":                    nonEmptyStr(topEndpointTarget, "N/A"),
		"gateway_response":                   gatewayResp,
		"correlation_overview":               ctx.CorrelationSummary,
		"source_origin_scope":                origin.ScopeLabel,
		"source_origin_scope_code":           origin.Scope,
		"is_vulnerability_inventory_module":  ctx.AlertCategory == "cve",
		"is_ssh_authentication_incident":     ctx.IsSSHBruteForce,
		"is_service_authentication_incident": ctx.IsServiceBruteForce,
		"is_legitimate_http_volume":          ctx.IsLegitimateHTTPVolume,
		"has_confirmed_success_evidence":     ctx.HasConfirmedSuccess,
		"has_rejected_evidence":              ctx.HasRejectedEvidence,
	}
	if ctx.AttackSubtype != "" {
		meta["attack_subtype"] = ctx.AttackSubtype
	}
	if len(ctx.MinoritySubtypes) > 0 {
		meta["minority_subtypes"] = ctx.MinoritySubtypes
	}
	if ctx.ServiceProfileName != "" {
		meta["service_profile"] = ctx.ServiceProfileName
	}
	if ctx.CorrelationMode != "" {
		meta["correlation_mode"] = ctx.CorrelationMode
	}
	if ctx.CorrelationConfidence != "" {
		meta["correlation_confidence"] = ctx.CorrelationConfidence
	}
	if ctx.DeterministicOutcome != "" {
		meta["deterministic_outcome"] = ctx.DeterministicOutcome
	}
	if ctx.IsHTTP500 {
		meta["dynamic_5xx_status"] = nonEmptyStr(ctx.Dynamic5xxStatus, "500")
	}
	if t1, ok1 := parseAlertTimestamp(batch.FirstTimestamp); ok1 {
		if t2, ok2 := parseAlertTimestamp(batch.LastTimestamp); ok2 && t2.After(t1) {
			durMin := t2.Sub(t1).Minutes()
			if durMin >= 0.05 {
				meta["duration_minutes"] = fmt.Sprintf("%.1f", durMin)
				meta["events_per_minute"] = fmt.Sprintf("%.1f", float64(batch.EffectiveTotalEvents())/durMin)
			}
		}
	}

	dossier := map[string]any{
		"incident_metadata":       meta,
		"ip_intelligence_summary": ipIntelSummary,
		"priority_alert_samples":  samples,
	}
	if len(batch.Payloads) > 0 {
		dossier["payloads_summary"] = capTruncatedList(batch.Payloads, 12, 140)
	}
	if actorMatrix := buildActorActivityMatrix(ctx, batch, 10); len(actorMatrix) > 0 {
		dossier["actor_activity_matrix"] = actorMatrix
	}
	var httpPatterns map[string]any
	if len(batch.HTTPMethods) > 0 || len(batch.Endpoints) > 0 || len(batch.UserAgents) > 0 {
		shortUAs := make([]string, 0, len(batch.UserAgents))
		for _, ua := range sliceCap(batch.UserAgents, 6) {
			if s := SummarizeUserAgent(ua); s != "" {
				shortUAs = append(shortUAs, s)
			}
		}
		httpPatterns = map[string]any{
			"methods":             batch.HTTPMethods,
			"endpoints_sample":    cappedEndpointSamples,
			"status_distribution": gatewayResp,
			"user_agents":         shortUAs,
		}
		dossier["http_patterns"] = httpPatterns
	}
	bfProf := DetectBruteForceServiceProfile(batch.Alerts, batch.Primary)
	if ctx.IsSSHBruteForce {
		sshDstPorts := formatPortList(batch.DstPorts, 15, "")
		sshService := "sshd (OpenSSH Daemon)"
		if sshDstPorts != "" {
			sshService = "sshd (TCP Port " + sshDstPorts + ")"
		}
		sshAuth := map[string]any{
			"service":         sshService,
			"total_events":    batch.EffectiveTotalEvents(),
			"attempted_users": sliceCap(batch.SrcUsers, 20),
			"dst_ports":       batch.DstPorts,
		}
		if len(batch.SrcPorts) > 0 {
			sshAuth["src_ports"] = sliceCap(batch.SrcPorts, 30)
		}
		if len(ctx.AuthEventCounts) > 0 {
			sshAuth["event_counts"] = ctx.AuthEventCounts
		}
		dossier["ssh_auth_patterns"] = sshAuth
	}
	if ctx.IsServiceBruteForce || ctx.AttackSubtype == "web_login_bruteforce" {
		authSvcMap := map[string]any{
			"service_key":     bfProf.Key,
			"service_name":    bfProf.Name,
			"service_display": bfProf.ServiceDisplay,
			"transport":       bfProf.Transport,
			"total_events":    batch.EffectiveTotalEvents(),
			"attempted_users": sliceCap(batch.SrcUsers, 20),
			"dst_ports":       batch.DstPorts,
		}
		if len(batch.SrcPorts) > 0 {
			authSvcMap["src_ports"] = sliceCap(batch.SrcPorts, 30)
		}
		if len(ctx.AuthEventCounts) > 0 {
			authSvcMap["event_counts"] = ctx.AuthEventCounts
		}
		dossier["auth_service_patterns"] = authSvcMap
	}
	if len(batch.CVEs) > 0 {
		cveStats := summarizeCVEBatch(batch)
		cveRows := make([]map[string]any, 0, min(10, len(batch.CVEs)))
		if len(batch.VulnDetails) > 0 {
			for i, v := range batch.VulnDetails {
				if i >= 10 {
					break
				}
				ci := cveIntel[v.CVEID]
				cveRows = append(cveRows, map[string]any{
					"cve_id":        v.CVEID,
					"cvss":          v.CVSS,
					"severity":      nonEmptyStr(v.Severity, ci.Severity),
					"attack_vector": nonEmptyStr(v.Vector, "N/A"),
					"description":   truncateStr(nonEmptyStr(v.Rationale, nonEmptyStr(v.Title, ci.Description)), 180),
				})
			}
		} else {
			for i, cve := range batch.CVEs {
				if i >= 10 {
					break
				}
				ci := cveIntel[cve]
				cveRows = append(cveRows, map[string]any{
					"cve_id":      cve,
					"severity":    ci.Severity,
					"description": truncateStr(ci.Description, 180),
				})
			}
		}
		cveSummary := map[string]any{
			"total_unique_cves": len(batch.CVEs),
			"top_cves":          cveRows,
		}
		if cveStats.PackageName != "" {
			cveSummary["package_name"] = cveStats.PackageName
		}
		if cveStats.PackageVer != "" {
			cveSummary["package_version"] = cveStats.PackageVer
		}
		if cveStats.PackageSource != "" {
			cveSummary["package_source"] = cveStats.PackageSource
		}
		if cveStats.PackageCondition != "" {
			cveSummary["fix_condition"] = cveStats.PackageCondition
		}
		if cveStats.MaxCVSS > 0 {
			cveSummary["max_cvss"] = cveStats.MaxCVSS
		}
		if cveStats.TopCVEID != "" {
			cveSummary["top_cve_id"] = cveStats.TopCVEID
		}
		if cveStats.TopScoreTieCount > 1 {
			cveSummary["top_score_tie_count"] = cveStats.TopScoreTieCount
		}
		if cveStats.SeverityBreakdown != "" {
			cveSummary["severity_breakdown"] = cveStats.SeverityBreakdown
		}
		if cveStats.ActiveCount > 0 || cveStats.ResolvedCount > 0 {
			cveSummary["active_count"] = cveStats.ActiveCount
			cveSummary["resolved_count"] = cveStats.ResolvedCount
		}
		if cveStats.HasCVSSImpact {
			cveSummary["cvss_cia"] = map[string]string{
				"confidentiality": cveStats.ConfLevel,
				"integrity":       cveStats.IntegLevel,
				"availability":    cveStats.AvailLevel,
			}
		}
		dossier["cve_summary"] = cveSummary
	}
	if ctx.AttackSubtype != "" && ctx.AlertCategory != "cve" {
		subProf := LookupAttackSubtypeProfile(ctx.AttackSubtype, bfProf, ctx.Dynamic5xxStatus)
		dossier["subtype_guidance"] = map[string]any{
			"category":           subProf.Category,
			"mitre":              subProf.MitreLabel,
			"verification_focus": truncateStr(subProf.Verification, 240),
			"hardening_focus":    truncateStr(subProf.Hardening, 240),
		}
	}
	if len(hashIntel) > 0 {
		hashKeys := make([]string, 0, len(hashIntel))
		for k := range hashIntel {
			hashKeys = append(hashKeys, k)
		}
		sort.Strings(hashKeys)
		if len(hashKeys) > 10 {
			hashKeys = hashKeys[:10]
		}
		cappedHashes := make(map[string]enrich.HashIntel, len(hashKeys))
		for _, k := range hashKeys {
			cappedHashes[k] = hashIntel[k]
		}
		dossier["file_hashes"] = cappedHashes
		if len(hashIntel) > len(cappedHashes) {
			dossier["total_file_hashes"] = len(hashIntel)
		}
	}
	if strings.TrimSpace(phase1Intent) != "" && ctx.AlertCategory == "attack" {
		if parsedIntent, ok := parseSimpleJSONMap(phase1Intent); ok {
			if pb, err := json.Marshal(parsedIntent); err == nil && len(pb) <= 2000 {
				dossier["phase1_mapreduce_intent_analysis"] = parsedIntent
			} else {
				dossier["phase1_mapreduce_intent_analysis"] = truncateStr(phase1Intent, 1800)
			}
		} else {
			dossier["phase1_mapreduce_intent_analysis"] = truncateStr(phase1Intent, 1800)
		}
	}

	const maxCompactDossierChars = 15000
	b, _ := json.Marshal(dossier)
	serialized := string(b)

	// Pass 1: compact alert samples (matching n8n Build IRIS Markdown Prompt.js)
	if len(serialized) > maxCompactDossierChars {
		for i := range samples {
			if fl, ok := samples[i]["full_log"].(string); ok {
				samples[i]["full_log"] = truncateStr(fl, 220)
			}
			if ep, ok := samples[i]["endpoint"].(string); ok {
				samples[i]["endpoint"] = truncateStr(ep, 160)
			}
		}
		samples = sliceCapMap(samples, 5)
		dossier["priority_alert_samples"] = samples
		b, _ = json.Marshal(dossier)
		serialized = string(b)
	}

	// Pass 2: shrink malicious_ips to 12 when payload still exceeds 15KB
	if len(serialized) > maxCompactDossierChars && len(maliciousCapped) > 12 {
		maliciousCapped = maliciousCapped[:12]
		ipIntelSummary["malicious_ips"] = maliciousCapped
		ipIntelSummary["additional_malicious_ips_in_ioc_table"] = len(maliciousOnly) - len(maliciousCapped)
		b, _ = json.Marshal(dossier)
		serialized = string(b)
	}

	// Pass 3: aggressive compaction if payload still exceeds 15KB
	if len(serialized) > maxCompactDossierChars {
		for i := range samples {
			if fl, ok := samples[i]["full_log"].(string); ok {
				samples[i]["full_log"] = truncateStr(fl, 140)
			}
		}
		samples = sliceCapMap(samples, 3)
		dossier["priority_alert_samples"] = samples
		if len(maliciousCapped) > 8 {
			maliciousCapped = maliciousCapped[:8]
			ipIntelSummary["malicious_ips"] = maliciousCapped
			ipIntelSummary["additional_malicious_ips_in_ioc_table"] = len(maliciousOnly) - len(maliciousCapped)
		}
		for _, m := range maliciousCapped {
			delete(m, "tags")
			delete(m, "abuse_reports")
			delete(m, "vt_detections")
		}
		if priorHistMap != nil && len(priorRepIPs) > 3 {
			priorRepIPs = priorRepIPs[:3]
			priorHistMap["representative_ips"] = priorRepIPs
			priorHistMap["more_ips_with_history"] = true
		}
		if httpPatterns != nil {
			httpPatterns["endpoints_sample"] = capTruncatedList(rankedEndpointStrings(batch), 6, 140)
		}
		if len(batch.Payloads) > 0 {
			dossier["payloads_summary"] = capTruncatedList(batch.Payloads, 6, 110)
		}
		if actorMatrix := buildActorActivityMatrix(ctx, batch, 5); len(actorMatrix) > 0 {
			dossier["actor_activity_matrix"] = actorMatrix
		}
		if _, hasPhase1 := dossier["phase1_mapreduce_intent_analysis"]; hasPhase1 {
			dossier["phase1_mapreduce_intent_analysis"] = truncateStr(phase1Intent, 1000)
		}
		delete(dossier, "subtype_guidance")
		b, _ = json.Marshal(dossier)
		serialized = string(b)
	}

	return dossier, serialized
}

var (
	vtSummaryRe      = regexp.MustCompile(`(?i)malicious=(\d+)(?:[^\d]+\d+)?[^\d]+of\s+(\d+)`)
	abuseReportsRe   = regexp.MustCompile(`(?i)reports=(\d+)`)
)

func extractVTDetections(intel enrich.IPIntel) string {
	feed, ok := intel.ProviderFeeds["virustotal"]
	if !ok {
		return ""
	}
	mal := asIntSimple(feed.Fields["detections_malicious"])
	total := asIntSimple(feed.Fields["detections_total"])
	if mal > 0 && total > 0 {
		return fmt.Sprintf("%d/%d", mal, total)
	}
	if m := vtSummaryRe.FindStringSubmatch(feed.Summary); len(m) == 3 {
		if mMal, err1 := strconv.Atoi(m[1]); err1 == nil && mMal > 0 {
			return m[1] + "/" + m[2]
		}
	}
	return ""
}

func extractAbuseReports(intel enrich.IPIntel) int {
	feed, ok := intel.ProviderFeeds["abuseipdb"]
	if !ok {
		return 0
	}
	if rep := asIntSimple(feed.Fields["total_reports"]); rep > 0 {
		return rep
	}
	if m := abuseReportsRe.FindStringSubmatch(feed.Summary); len(m) == 2 {
		if rep, err := strconv.Atoi(m[1]); err == nil && rep > 0 {
			return rep
		}
	}
	return 0
}

func asIntSimple(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	case string:
		if i, err := strconv.Atoi(strings.TrimSpace(n)); err == nil {
			return i
		}
	}
	return 0
}

// buildPriorHistory7dSummary constructs an anonymized 7-day history summary strictly omitting
// internal/private IPs, prior case/hit counts, tenant names, agents, hosts, and target IPs.
func buildPriorHistory7dSummary(rankedIPs []string, origin SourceOriginInfo, priorHistory7d map[string][]string) (map[string]any, []map[string]any) {
	if len(priorHistory7d) == 0 || len(rankedIPs) == 0 {
		return nil, nil
	}

	type matchedEntry struct {
		ip   string
		acts []string
	}
	var matched []matchedEntry
	activityIPFreq := map[string]int{}
	seenIP := map[string]struct{}{}

	for _, ip := range rankedIPs {
		if _, dup := seenIP[ip]; dup {
			continue
		}
		seenIP[ip] = struct{}{}
		if meta, ok := origin.PerIP[ip]; ok && meta.IsInternal {
			continue
		}
		if addr, err := netip.ParseAddr(strings.TrimSpace(ip)); err == nil {
			un := addr.Unmap()
			if un.IsLoopback() || un.IsPrivate() || un.IsLinkLocalUnicast() || un.IsLinkLocalMulticast() || un.IsMulticast() || un.IsUnspecified() {
				continue
			}
		} else {
			continue
		}
		rawActs := priorHistory7d[ip]
		if len(rawActs) == 0 {
			continue
		}
		var cleanActs []string
		seenAct := map[string]struct{}{}
		for _, a := range rawActs {
			t := strings.TrimSpace(a)
			if t == "" {
				continue
			}
			if _, d := seenAct[t]; d {
				continue
			}
			seenAct[t] = struct{}{}
			cleanActs = append(cleanActs, t)
			activityIPFreq[t]++
			if len(cleanActs) >= 4 {
				break
			}
		}
		if len(cleanActs) == 0 {
			continue
		}
		matched = append(matched, matchedEntry{ip: ip, acts: cleanActs})
	}

	if len(matched) == 0 {
		return nil, nil
	}

	type actRank struct {
		label string
		freq  int
	}
	ranks := make([]actRank, 0, len(activityIPFreq))
	for lbl, f := range activityIPFreq {
		ranks = append(ranks, actRank{label: lbl, freq: f})
	}
	sort.Slice(ranks, func(i, j int) bool {
		if ranks[i].freq != ranks[j].freq {
			return ranks[i].freq > ranks[j].freq
		}
		return ranks[i].label < ranks[j].label
	})
	overviewCap := min(len(ranks), 6)
	overview := make([]string, 0, overviewCap)
	for i := 0; i < overviewCap; i++ {
		overview = append(overview, ranks[i].label)
	}

	repCap := min(len(matched), 5)
	repIPs := make([]map[string]any, 0, repCap)
	for i := 0; i < repCap; i++ {
		repIPs = append(repIPs, map[string]any{
			"ip":         matched[i].ip,
			"activities": matched[i].acts,
		})
	}

	scope := "distributed"
	switch {
	case len(matched) == 1:
		scope = "single"
	case len(matched) <= 5:
		scope = "few"
	}

	summary := map[string]any{
		"window_days":         7,
		"scope":               scope,
		"activities_overview": overview,
		"representative_ips":  repIPs,
		"reporting_rule":      "Sebutkan HANYA jenis aktivitas sebelumnya (tanpa jumlah kasus/hit, nama tenant, agent, hostname, atau IP target). Untuk scope 'distributed', rangkum secara kolektif dan sebutkan maksimal 3-5 IP representatif berisiko tertinggi.",
	}
	if len(matched) > len(repIPs) {
		summary["more_ips_with_history"] = true
	}
	return summary, repIPs
}

func buildStage1IntelAndHistoryBlock(origin SourceOriginInfo, ipIntel map[string]enrich.IPIntel, priorHistory7d map[string][]string) string {
	type ipRank struct {
		ip      string
		score   int
		hasHist bool
		intel   enrich.IPIntel
	}
	var ranked []ipRank
	for _, ip := range origin.All {
		intel := ipIntel[ip]
		isInternal := false
		if meta, ok := origin.PerIP[ip]; ok && meta.IsInternal {
			isInternal = true
		}
		hasHist := !isInternal && len(priorHistory7d[ip]) > 0
		ranked = append(ranked, ipRank{
			ip:      ip,
			score:   intel.Score,
			hasHist: hasHist,
			intel:   intel,
		})
	}
	sort.SliceStable(ranked, func(i, j int) bool {
		if ranked[i].score != ranked[j].score {
			return ranked[i].score > ranked[j].score
		}
		if ranked[i].hasHist != ranked[j].hasHist {
			return ranked[i].hasHist
		}
		return ranked[i].ip < ranked[j].ip
	})

	var lines []string
	var rankedIPs []string
	for _, r := range ranked {
		rankedIPs = append(rankedIPs, r.ip)
	}
	priorHistMap, _ := buildPriorHistory7dSummary(rankedIPs, origin, priorHistory7d)
	if priorHistMap != nil {
		scope, _ := priorHistMap["scope"].(string)
		overview, _ := priorHistMap["activities_overview"].([]string)
		repIPs, _ := priorHistMap["representative_ips"].([]map[string]any)
		if scope == "distributed" {
			var ipsOnly []string
			for _, rep := range repIPs {
				if ip, ok := rep["ip"].(string); ok && ip != "" {
					ipsOnly = append(ipsOnly, ip)
				}
			}
			lines = append(lines, fmt.Sprintf("- Pola terdistribusi: beberapa IP sumber (termasuk %s) memiliki riwayat 7 hari melakukan %s",
				strings.Join(ipsOnly, ", "), strings.Join(overview, ", ")))
		} else {
			for _, rep := range repIPs {
				ip, _ := rep["ip"].(string)
				acts, _ := rep["activities"].([]string)
				if ip != "" && len(acts) > 0 {
					lines = append(lines, fmt.Sprintf("- %s: riwayat 7 hari melakukan %s", ip, strings.Join(acts, ", ")))
				}
			}
		}
	}

	ctiCount := 0
	for _, r := range ranked {
		if ctiCount >= 5 {
			break
		}
		if meta, ok := origin.PerIP[r.ip]; ok && meta.IsInternal {
			continue
		}
		vtDet := extractVTDetections(r.intel)
		v := strings.ToLower(strings.TrimSpace(r.intel.Verdict))
		if !strings.EqualFold(v, "malicious") && !r.intel.IsTor && !r.intel.IsScanner && vtDet == "" && r.intel.Score < 50 {
			continue
		}
		var tags []string
		if v != "" && v != "unknown" {
			tags = append(tags, v)
		}
		if r.intel.Score > 0 {
			tags = append(tags, fmt.Sprintf("score=%d", r.intel.Score))
		}
		if vtDet != "" {
			tags = append(tags, "vt="+vtDet)
		}
		if r.intel.IsTor {
			tags = append(tags, "tor")
		}
		if r.intel.IsScanner {
			tags = append(tags, "scanner")
		}
		if len(tags) > 0 {
			lines = append(lines, fmt.Sprintf("- CTI %s: %s", r.ip, strings.Join(tags, ", ")))
			ctiCount++
		}
	}

	if len(lines) == 0 {
		return ""
	}
	var out strings.Builder
	out.WriteString("\n=== THREAT INTEL & RIWAYAT 7 HARI (ANONIM) ===\n")
	for _, ln := range lines {
		if out.Len()+len(ln)+1 > 700 {
			break
		}
		out.WriteString(ln)
		out.WriteByte('\n')
	}
	return out.String()
}

func buildActorActivityMatrix(ctx CaseContext, batch BatchParseResult, maxActors int) []map[string]any {
	if len(batch.Alerts) == 0 || maxActors <= 0 {
		return nil
	}
	type actorAgg struct {
		ip           string
		hits         int
		statuses     map[int]int
		alerts       []ParsedAlert
		hasHighRisk  bool
		maxRuleLevel int
	}
	byIP := map[string]*actorAgg{}
	var order []*actorAgg
	for _, a := range batch.Alerts {
		ip := strings.TrimSpace(a.SrcIP)
		if ip == "" {
			continue
		}
		agg, ok := byIP[ip]
		if !ok {
			agg = &actorAgg{ip: ip, statuses: map[int]int{}}
			byIP[ip] = agg
			order = append(order, agg)
		}
		agg.hits++
		agg.alerts = append(agg.alerts, a)
		if a.HTTPStatus > 0 {
			agg.statuses[a.HTTPStatus]++
		}
		if a.RuleLevel > agg.maxRuleLevel {
			agg.maxRuleLevel = a.RuleLevel
		}
		if isHighRiskHTTPAlert(a) {
			agg.hasHighRisk = true
		}
	}
	if len(order) == 0 {
		return nil
	}
	sort.SliceStable(order, func(i, j int) bool {
		if order[i].hasHighRisk != order[j].hasHighRisk {
			return order[i].hasHighRisk
		}
		if order[i].hits != order[j].hits {
			return order[i].hits > order[j].hits
		}
		if order[i].maxRuleLevel != order[j].maxRuleLevel {
			return order[i].maxRuleLevel > order[j].maxRuleLevel
		}
		return order[i].ip < order[j].ip
	})
	limit := min(len(order), maxActors)
	out := make([]map[string]any, 0, limit)
	for i := 0; i < limit; i++ {
		agg := order[i]
		entry := map[string]any{
			"ip":             agg.ip,
			"hits":           maxIntVal(batch.SourceIPCounts[agg.ip], agg.hits),
			"max_rule_level": agg.maxRuleLevel,
			"activity":       classifyPerIPActivityLabel(ctx, agg.alerts),
		}
		if len(agg.statuses) > 0 {
			codes := make([]int, 0, len(agg.statuses))
			for c := range agg.statuses {
				codes = append(codes, c)
			}
			sort.Ints(codes)
			parts := make([]string, 0, len(codes))
			for _, c := range codes {
				parts = append(parts, fmt.Sprintf("%d:%d", c, agg.statuses[c]))
			}
			entry["http_statuses"] = strings.Join(parts, ", ")
		}
		if agg.hasHighRisk {
			entry["high_risk_response"] = true
		}
		out = append(out, entry)
	}
	return out
}

func isHighRiskHTTPAlert(a ParsedAlert) bool {
	if a.HTTPStatus >= 500 {
		return true
	}
	if (a.HTTPStatus == 200 || a.HTTPStatus == 302) && (strings.TrimSpace(a.Payload) != "" || a.RuleLevel >= 6) {
		return true
	}
	return false
}

type endpointFreq struct {
	endpoint string
	count    int
}

func rankBatchEndpoints(batch BatchParseResult) []endpointFreq {
	counts := map[string]int{}
	var order []string
	for _, a := range batch.Alerts {
		ep := strings.TrimSpace(a.Endpoint)
		if ep == "" {
			continue
		}
		if _, exists := counts[ep]; !exists {
			order = append(order, ep)
		}
		counts[ep]++
	}
	if len(order) == 0 {
		for _, ep := range batch.Endpoints {
			ep = strings.TrimSpace(ep)
			if ep == "" {
				continue
			}
			if _, exists := counts[ep]; !exists {
				order = append(order, ep)
			}
			counts[ep]++
		}
	}
	ranked := make([]endpointFreq, 0, len(order))
	for _, ep := range order {
		ranked = append(ranked, endpointFreq{endpoint: ep, count: counts[ep]})
	}
	sort.SliceStable(ranked, func(i, j int) bool {
		if ranked[i].count != ranked[j].count {
			return ranked[i].count > ranked[j].count
		}
		return len(ranked[i].endpoint) < len(ranked[j].endpoint)
	})
	return ranked
}

func rankedEndpointStrings(batch BatchParseResult) []string {
	ranked := rankBatchEndpoints(batch)
	out := make([]string, len(ranked))
	for i, r := range ranked {
		out[i] = r.endpoint
	}
	return out
}

func capTruncatedList(items []string, maxItems, maxItemChars int) []string {
	if len(items) == 0 || maxItems <= 0 {
		return nil
	}
	n := min(len(items), maxItems)
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, truncateStr(items[i], maxItemChars))
	}
	return out
}

func formatTopEndpointsSummary(batch BatchParseResult, topN, maxURIChars int, withBackticks bool) string {
	ranked := rankBatchEndpoints(batch)
	if len(ranked) == 0 {
		return ""
	}
	limit := min(len(ranked), topN)
	parts := make([]string, 0, limit)
	for i := 0; i < limit; i++ {
		uri := truncateStr(ranked[i].endpoint, maxURIChars)
		if withBackticks {
			uri = "`" + uri + "`"
		}
		if ranked[i].count > 1 {
			parts = append(parts, fmt.Sprintf("%s (%dx)", uri, ranked[i].count))
		} else {
			parts = append(parts, uri)
		}
	}
	res := strings.Join(parts, ", ")
	if len(ranked) > limit {
		res += fmt.Sprintf(" (+%d variasi endpoint lain)", len(ranked)-limit)
	}
	return res
}

func selectPriorityAlertSamples(alerts []ParsedAlert, maxCount int) []ParsedAlert {
	if len(alerts) <= maxCount {
		return alerts
	}
	type scoredAlert struct {
		idx   int
		score int
		sig   string
		alert ParsedAlert
	}
	scored := make([]scoredAlert, 0, len(alerts))
	for i, a := range alerts {
		sc := a.RuleLevel * 10
		if strings.TrimSpace(a.Endpoint) != "" {
			sc += 15
		}
		if strings.TrimSpace(a.Payload) != "" {
			sc += 18
		}
		if (a.HTTPStatus == 200 || a.HTTPStatus == 302) && (strings.TrimSpace(a.Payload) != "" || a.RuleLevel >= 6) {
			sc += 28 // Possible exploit bypass / successful access
		} else if a.HTTPStatus >= 500 {
			sc += 22 // Backend error / potential SQLi or server crash
		} else if a.HTTPStatus >= 400 {
			sc += 6
		}
		if strings.TrimSpace(a.SrcUser) != "" {
			sc += 5
		}
		if strings.TrimSpace(a.FullLog) != "" {
			sc += 4
		}
		sig := a.RuleID + "|" + strings.TrimSpace(a.SrcIP) + "|" + strconv.Itoa(a.HTTPStatus)
		scored = append(scored, scoredAlert{idx: i, score: sc, sig: sig, alert: a})
	}
	sort.SliceStable(scored, func(i, j int) bool {
		if scored[i].score != scored[j].score {
			return scored[i].score > scored[j].score
		}
		return scored[i].idx < scored[j].idx
	})
	chosen := make([]ParsedAlert, 0, maxCount)
	usedIdx := map[int]bool{}
	seenSig := map[string]bool{}
	for _, s := range scored {
		if len(chosen) >= maxCount {
			break
		}
		if !seenSig[s.sig] {
			seenSig[s.sig] = true
			usedIdx[s.idx] = true
			chosen = append(chosen, s.alert)
		}
	}
	for _, s := range scored {
		if len(chosen) >= maxCount {
			break
		}
		if !usedIdx[s.idx] {
			usedIdx[s.idx] = true
			chosen = append(chosen, s.alert)
		}
	}
	return chosen
}

// BuildStage1BatchDigest builds a compact (<9KB) batch-wide summary and grouped alert patterns for AI Stage 1,
// evaluating the full parsed batch and prioritizing high-risk anomalies (HTTP 200/500 with payloads, high rule levels)
// before frequency so late-arriving attacks are never dropped.
func BuildStage1BatchDigest(orgName string, ctx CaseContext, batch BatchParseResult, origin SourceOriginInfo) string {
	return BuildStage1BatchDigestWithHistory(orgName, ctx, batch, origin, nil, nil)
}

// BuildStage1BatchDigestWithHistory builds a compact (<9KB) batch-wide summary for AI Stage 1,
// optionally appending a concise anonymized Plecoptera CTI and 7-day prior activity section.
func BuildStage1BatchDigestWithHistory(orgName string, ctx CaseContext, batch BatchParseResult, origin SourceOriginInfo, ipIntel map[string]enrich.IPIntel, priorHistory7d map[string][]string) string {
	type patternGroup struct {
		key          string
		count        int
		ruleID       string
		ruleLevel    int
		ruleDesc     string
		agent        string
		srcIP        string
		httpMethod   string
		httpStatus   int
		endpoint     string
		payload      string
		ua           string
		sampleLog    string
		highRiskHTTP bool
		hasPayload   bool
	}
	const maxTrackedPatterns = 2000
	var order []string
	groups := map[string]*patternGroup{}
	var highRiskAlerts []ParsedAlert
	for _, a := range batch.Alerts {
		highRisk := isHighRiskHTTPAlert(a)
		if highRisk && len(highRiskAlerts) < 5 {
			highRiskAlerts = append(highRiskAlerts, a)
		}
		epNorm := truncateStr(a.Endpoint, 120)
		key := strings.Join([]string{a.RuleID, nonEmptyStr(a.AgentName, ctx.Host), a.SrcIP, strconv.Itoa(a.HTTPStatus), epNorm}, "|")
		g, ok := groups[key]
		if !ok {
			if len(order) >= maxTrackedPatterns && !highRisk && strings.TrimSpace(a.Payload) == "" {
				continue
			}
			g = &patternGroup{
				key:          key,
				ruleID:       a.RuleID,
				ruleLevel:    a.RuleLevel,
				ruleDesc:     truncateStr(a.RuleDescription, 140),
				agent:        nonEmptyStr(a.AgentName, ctx.Host),
				srcIP:        nonEmptyStr(a.SrcIP, "N/A"),
				httpMethod:   a.HTTPMethod,
				httpStatus:   a.HTTPStatus,
				endpoint:     truncateStr(a.Endpoint, 160),
				payload:      truncateStr(a.Payload, 160),
				ua:           SummarizeUserAgent(a.UserAgent),
				sampleLog:    truncateStr(a.FullLog, 260),
				highRiskHTTP: highRisk,
				hasPayload:   strings.TrimSpace(a.Payload) != "",
			}
			groups[key] = g
			order = append(order, key)
		} else {
			if highRisk {
				g.highRiskHTTP = true
			}
			if strings.TrimSpace(a.Payload) != "" && !g.hasPayload {
				g.hasPayload = true
				g.payload = truncateStr(a.Payload, 160)
			}
		}
		g.count++
	}
	ranked := make([]*patternGroup, 0, len(order))
	for _, k := range order {
		ranked = append(ranked, groups[k])
	}
	sort.SliceStable(ranked, func(i, j int) bool {
		if ranked[i].highRiskHTTP != ranked[j].highRiskHTTP {
			return ranked[i].highRiskHTTP
		}
		if ranked[i].hasPayload != ranked[j].hasPayload {
			return ranked[i].hasPayload
		}
		if ranked[i].ruleLevel != ranked[j].ruleLevel {
			return ranked[i].ruleLevel > ranked[j].ruleLevel
		}
		return ranked[i].count > ranked[j].count
	})

	var b strings.Builder
	b.WriteString("=== GLOBAL BATCH OVERVIEW ===\n")
	b.WriteString(fmt.Sprintf("Organisasi: %s | Agent Terdampak: %s\n", nonEmptyStr(orgName, ctx.Tenant), FormatDisplayAgentHeader(ctx, batch)))
	b.WriteString(fmt.Sprintf("Total Event: %s (Unik: %d) | Max Rule Level: %d | Severity: %s\n",
		batch.FormatTotalEvents(), batch.UniqueCount, maxIntVal(ctx.MaxRuleLevel, batch.MaxRuleLevel), strings.ToUpper(nonEmptyStr(ctx.Severity, "MEDIUM"))))
	if len(origin.All) > 0 {
		ipPreview := sliceCap(origin.All, 12)
		b.WriteString(fmt.Sprintf("IP Sumber (%d): %s\n", len(origin.All), strings.Join(ipPreview, ", ")))
	}
	if len(batch.RuleDescriptions) > 0 {
		b.WriteString(fmt.Sprintf("Rule Descriptions: %s\n", strings.Join(sliceCap(batch.RuleDescriptions, 6), "; ")))
	}
	if topEp := formatTopEndpointsSummary(batch, 5, 160, false); topEp != "" {
		b.WriteString(fmt.Sprintf("Top Endpoint: %s\n", topEp))
	}
	if len(batch.Payloads) > 0 {
		b.WriteString(fmt.Sprintf("Payload Unik (%d): %s\n", len(batch.Payloads), strings.Join(capTruncatedList(batch.Payloads, 5, 110), "; ")))
	}
	if intelHistBlock := buildStage1IntelAndHistoryBlock(origin, ipIntel, priorHistory7d); intelHistBlock != "" {
		b.WriteString(intelHistBlock)
	}
	if len(highRiskAlerts) > 0 {
		b.WriteString("\n=== HIGH-RISK RESPONSE ANOMALIES (HTTP 200/302/500) ===\n")
		for _, ha := range highRiskAlerts {
			b.WriteString(fmt.Sprintf("- SrcIP=%s | HTTP=%d | Rule=%s (Lvl %d) | Endpoint=%s",
				nonEmptyStr(ha.SrcIP, "N/A"), ha.HTTPStatus, nonEmptyStr(ha.RuleID, "-"), ha.RuleLevel, truncateStr(nonEmptyStr(ha.Endpoint, "-"), 140)))
			if strings.TrimSpace(ha.Payload) != "" {
				b.WriteString(" | Payload=" + truncateStr(ha.Payload, 120))
			}
			b.WriteByte('\n')
		}
	}
	b.WriteString("\n=== GROUPED ALERT PATTERNS ===\n")
	for i, g := range ranked {
		if i >= 12 || b.Len() >= 8200 {
			break
		}
		line := fmt.Sprintf("#%d [%dx] Rule %s (Lvl %d) | Agent=%s | SrcIP=%s",
			i+1, g.count, nonEmptyStr(g.ruleID, "-"), g.ruleLevel, g.agent, g.srcIP)
		if g.httpStatus > 0 {
			line += fmt.Sprintf(" | HTTP=%d", g.httpStatus)
		}
		if g.httpMethod != "" {
			line += fmt.Sprintf(" | Method=%s", g.httpMethod)
		}
		if g.ruleDesc != "" {
			line += fmt.Sprintf("\n  Rule: %s", g.ruleDesc)
		}
		if g.endpoint != "" {
			line += fmt.Sprintf("\n  Endpoint: %s", g.endpoint)
		}
		if g.payload != "" {
			line += fmt.Sprintf("\n  Payload: %s", g.payload)
		}
		if g.ua != "" {
			line += fmt.Sprintf("\n  User-Agent: %s", g.ua)
		}
		if g.sampleLog != "" && i < 6 {
			line += fmt.Sprintf("\n  Sample Log: %s", g.sampleLog)
		}
		if b.Len()+len(line)+2 > 8800 {
			break
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return strings.TrimSpace(b.String())
}

// BuildModuleHint produces the exact n8n alert-module guidance string for Stage 2.
func BuildModuleHint(ctx CaseContext, batch BatchParseResult) string {
	return BuildModuleHintWithOrigin(ctx, batch, SourceOriginInfo{})
}

// BuildModuleHintWithOrigin produces module-, subtype-, and source-origin-aware guidance for Stage 2.
func BuildModuleHintWithOrigin(ctx CaseContext, batch BatchParseResult, origin SourceOriginInfo) string {
	var parts []string
	bfProf := DetectBruteForceServiceProfile(batch.Alerts, batch.Primary)

	switch {
	case ctx.AlertCategory == "cve":
		parts = append(parts, "CATATAN MODUL CVE (WAJIB DIPATUHI):\n- Alert berasal dari modul inventarisasi kerentanan Wazuh (vulnerability-detector) — audit versi paket terhadap database CVE/NVD (passive finding), BUKAN log serangan jaringan real-time.\n- Bedakan status laporan L1 (Closed setelah eskalasi) dengan status teknis kerentanan pada host (Active sampai paket diperbarui dan rescan memverifikasi).\n- Jangan menyebut nama penyerang atau User-Agent.")
	case ctx.IsSSHBruteForce:
		users := strings.Join(sliceCap(batch.SrcUsers, 10), ", ")
		if users == "" {
			users = "invalid user"
		}
		sshDstPorts := formatPortList(batch.DstPorts, 0, "")
		sshTargetDesc := "sshd (OpenSSH Daemon; port tujuan tidak tercatat pada log)"
		if sshDstPorts != "" {
			sshTargetDesc = "sshd (TCP Port " + sshDstPorts + ")"
		}
		sshExtra := ""
		if len(batch.SrcPorts) > 0 {
			if sshDstPorts != "" {
				sshExtra += fmt.Sprintf("\n- Port sumber (ephemeral) klien yang tercatat: %s (JANGAN disamakan dengan Port Tujuan layanan sshd TCP %s).",
					formatPortList(batch.SrcPorts, 20, ""), sshDstPorts)
			} else {
				sshExtra += fmt.Sprintf("\n- Port sumber (ephemeral) klien yang tercatat: %s (ini adalah port sumber klien, BUKAN port tujuan server; jangan mengarang port tujuan seperti Port 22 jika tidak tercatat di log).",
					formatPortList(batch.SrcPorts, 20, ""))
			}
		}
		if len(ctx.AuthEventCounts) > 0 {
			sshExtra += fmt.Sprintf("\n- Rincian event autentikasi yang terdeteksi: %s.", formatAuthEventCounts(ctx.AuthEventCounts))
		}
		parts = append(parts, fmt.Sprintf("CATATAN MODUL SSH (WAJIB DIPATUHI):\n- Insiden ini adalah aktivitas AUTENTIKASI / BRUTE-FORCE SSH pada layanan daemon %s.\n- DILARANG KERAS menyebut endpoint web, URL/URI \"/\", HTTP method (GET/POST), kode status HTTP (200/400/404), User-Agent, atau WAF.\n- Fokus analisis pada: akun SSH yang dicoba (%s), Fail2ban/firewall perimeter, PasswordAuthentication no, PermitRootLogin no, serta audit /var/log/auth.log.%s",
			sshTargetDesc, users, sshExtra))
	case ctx.IsServiceBruteForce:
		users := strings.Join(sliceCap(batch.SrcUsers, 10), ", ")
		if users == "" {
			users = "akun target pada layanan terkait"
		}
		portHint := nonEmptyStr(formatPortList(batch.DstPorts, 0, bfProf.DefaultPort), "layanan terkait")
		parts = append(parts, fmt.Sprintf("CATATAN MODUL AUTENTIKASI %s (WAJIB DIPATUHI):\n- Insiden ini adalah aktivitas AUTENTIKASI / BRUTE-FORCE pada layanan %s (Port %s).\n- DILARANG KERAS menyebut insiden ini sebagai SSH/sshd Port 22 atau serangan web/WAF/URL/URI HTTP.\n- Fokus analisis pada: akun yang dicoba (%s), rekomendasi hardening (%s), dan verifikasi (%s).",
			strings.ToUpper(bfProf.Name), bfProf.ServiceDisplay, portHint, users, bfProf.Hardening, bfProf.Verification))
	case ctx.AttackSubtype == "web_login_bruteforce":
		parts = append(parts, fmt.Sprintf("CATATAN MODUL WEB LOGIN (%s):\n- Aktivitas menargetkan endpoint autentikasi %s (%s).\n- Fokus verifikasi: %s\n- Fokus hardening tenant: %s",
			strings.ToUpper(bfProf.Name), bfProf.ServiceDisplay, bfProf.Category, bfProf.Verification, bfProf.Hardening))
	case ctx.IsHTTP500 || ctx.AlertCategory == "app_error":
		dyn5xx := nonEmptyStr(ctx.Dynamic5xxStatus, "500")
		parts = append(parts, fmt.Sprintf("CATATAN MODUL APPLICATION ERROR (HTTP %s — FALSE POSITIVE):\n- Alert memantau lonjakan respons internal server error HTTP %s tanpa payload serangan atau indikator scanner.\n- Fokus pada debugging log aplikasi/database dan eskalasi ke tim developer backend tenant.\n- DILARANG menyarankan pemblokiran IP sumber/proxy atau mengarang klaim scanning/.env/.git.",
			dyn5xx, dyn5xx))
	case ctx.IsLegitimateHTTPVolume || ctx.AlertCategory == "traffic_legitimate":
		parts = append(parts, "CATATAN OBSERVASI TRAFIK HTTP (FALSE POSITIVE):\n- Volume request tinggi didominasi status 2xx dari banyak IP klien tanpa payload eksploitasi.\n- Klasifikasikan sebagai False Positive (observasi lalu lintas); hindari menuduh penyerang atau menyarankan pemblokiran IP secara menyeluruh.")
	}

	if origin.Scope == "loopback" || origin.Scope == "internal" || origin.Scope == "same_subnet" || origin.Scope == "mixed" {
		parts = append(parts, fmt.Sprintf("BATASAN ATRIBUSI SUMBER: Ruang lingkup IP sumber adalah \"%s\". %s DILARANG menyebut alamat loopback/internal/same-subnet sebagai \"penyerang eksternal\".",
			origin.ScopeLabel, origin.Notes))
	}

	if len(ctx.MinoritySubtypes) > 0 {
		parts = append(parts, fmt.Sprintf("KORELASI MULTI-VEKTOR: Vektor dominan adalah %s, disertai sinyal sekunder (%s). Narasikan keduanya secara proporsional tanpa melebih-lebihkan vektor minoritas.",
			ctx.AttackSubtype, strings.Join(ctx.MinoritySubtypes, ", ")))
	}

	if ctx.AlertCategory == "attack" {
		if !ctx.HasRejectedEvidence && !ctx.HasConfirmedSuccess {
			parts = append(parts, "DISIPLIN OUTCOME: Log tidak memuat bukti penolakan eksplisit (4xx/failed) maupun bukti kompromi sukses — DILARANG mengklaim serangan \"berhasil diblokir\".")
		} else if !ctx.HasConfirmedSuccess {
			if ctx.IsServiceBruteForce {
				parts = append(parts, "DISIPLIN OUTCOME: Kegagalan autentikasi pada log belum menjamin akun tidak terkompromi di sesi lain; pastikan audit login berhasil pada rentang waktu kejadian.")
			} else {
				parts = append(parts, "DISIPLIN OUTCOME: DILARANG mengklaim sistem \"aman\" hanya dari status HTTP 200 tanpa verifikasi backend/host; jelaskan bahwa penolakan pada log masih memerlukan audit integritas layanan.")
			}
		}
	}

	if len(parts) == 0 {
		return ""
	}
	return "\n" + strings.Join(parts, "\n\n") + "\n"
}

// FormatDisplayAgentHeader formats the plain header agent label matching n8n displayAgentHeader.
func FormatDisplayAgentHeader(ctx CaseContext, batch BatchParseResult) string {
	if len(batch.AffectedAgents) > 1 {
		return fmt.Sprintf("%d host (%s)", len(batch.AffectedAgents), strings.Join(batch.AffectedAgents, ", "))
	}
	if len(batch.AffectedAgents) == 1 && strings.TrimSpace(batch.AffectedAgents[0]) != "" {
		return strings.TrimSpace(batch.AffectedAgents[0])
	}
	if s := strings.TrimSpace(batch.Primary.AgentName); s != "" {
		return s
	}
	return nonEmptyStr(ctx.Host, "Unknown Host")
}

// FormatDisplayAgentDetail formats Section 2 "Agent Terdampak" matching n8n displayAgentDetail.
func FormatDisplayAgentDetail(ctx CaseContext, batch BatchParseResult) string {
	if len(batch.AffectedAgents) > 0 {
		parts := make([]string, 0, len(batch.AffectedAgents))
		for _, ag := range batch.AffectedAgents {
			ip := nonEmptyStr(batch.AffectedAgentIPs[ag], nonEmptyStr(strings.Join(batch.TargetIPs, ", "), "N/A"))
			parts = append(parts, fmt.Sprintf("%s (IP: %s)", ag, ip))
		}
		return strings.Join(parts, "; ")
	}
	return fmt.Sprintf("%s (IP: %s)", nonEmptyStr(batch.Primary.AgentName, nonEmptyStr(ctx.Host, "Unknown Host")), nonEmptyStr(strings.Join(batch.TargetIPs, ", "), "N/A"))
}

// affectedTargetIPText resolves unique affected target/agent IPs (matching n8n affectedIpText, never tenant name).
func affectedTargetIPText(batch BatchParseResult) string {
	seen := map[string]struct{}{}
	var ips []string
	for _, ag := range batch.AffectedAgents {
		ip := strings.TrimSpace(batch.AffectedAgentIPs[ag])
		if ip != "" && ip != "N/A" {
			if _, ok := seen[ip]; !ok {
				seen[ip] = struct{}{}
				ips = append(ips, ip)
			}
		}
	}
	for _, ip := range batch.TargetIPs {
		ip = strings.TrimSpace(ip)
		if ip != "" && ip != "N/A" {
			if _, ok := seen[ip]; !ok {
				seen[ip] = struct{}{}
				ips = append(ips, ip)
			}
		}
	}
	if len(ips) > 0 {
		return strings.Join(ips, ", ")
	}
	return "N/A"
}

// BuildDetailAlertRows renders Section 2 ("Field | Detail") rows matching n8n Build IRIS Markdown Prompt.js.
func BuildDetailAlertRows(ctx CaseContext, batch BatchParseResult, origin SourceOriginInfo) string {
	ruleIDs := nonEmptyStr(strings.Join(batch.RuleIDs, ", "), "-")
	ruleDescs := nonEmptyStr(strings.Join(batch.RuleDescriptions, "; "), ctx.DominantVector)
	ruleGroups := nonEmptyStr(strings.Join(batch.RuleGroups, ", "), "-")
	lvl := maxIntVal(ctx.MaxRuleLevel, batch.MaxRuleLevel)
	lvlDisp := "N/A"
	if lvl > 0 {
		lvlDisp = strconv.Itoa(lvl)
	}

	agentDetails := FormatDisplayAgentDetail(ctx, batch)

	lastWIB := FormatWIB(batch.LastTimestamp)
	srcIPs := formatBacktickIPList(origin.All, 0)
	if ctx.AlertCategory == "cve" {
		srcIPs = "N/A (Internal Vulnerability Detection)"
	}
	dstIPs := affectedTargetIPText(batch)
	logSrc := nonEmptyStr(strings.Join(batch.LogSources, ", "), "Wazuh SIEM")

	mitreStr := formatMitreCrossCheck(ctx, batch)

	endpointLabel := "Endpoint Target"
	endpointVal := nonEmptyStr(formatCompleteEndpointsCell(batch), "N/A")
	gatewayLabel := "Respons Gateway"
	gatewayVal := "N/A"
	if len(batch.HTTPStatusCounts) > 0 {
		codes := make([]int, 0, len(batch.HTTPStatusCounts))
		for c := range batch.HTTPStatusCounts {
			codes = append(codes, c)
		}
		sort.Ints(codes)
		var parts []string
		for _, c := range codes {
			parts = append(parts, fmt.Sprintf("HTTP %d (%dx)", c, batch.HTTPStatusCounts[c]))
		}
		gatewayVal = strings.Join(parts, ", ")
	}
	bfProf := DetectBruteForceServiceProfile(batch.Alerts, batch.Primary)
	if ctx.IsSSHBruteForce {
		endpointLabel = "Layanan Target"
		sshDstPorts := formatPortList(batch.DstPorts, 0, "")
		if sshDstPorts != "" {
			endpointVal = "sshd (TCP Port " + sshDstPorts + ")"
		} else {
			endpointVal = "sshd (OpenSSH Daemon)"
		}
		gatewayLabel = "Event Autentikasi SSH"
		var sshParts []string
		if len(ctx.AuthEventCounts) > 0 {
			sshParts = append(sshParts, formatAuthEventCounts(ctx.AuthEventCounts))
		}
		if len(batch.SrcUsers) > 0 {
			sshParts = append(sshParts, "Percobaan akun: "+strings.Join(batch.SrcUsers, ", "))
		}
		if len(sshParts) > 0 {
			gatewayVal = strings.Join(sshParts, "; ")
		} else {
			gatewayVal = "Authentication Failure / Brute-Force Event"
		}
	} else if ctx.IsServiceBruteForce {
		endpointLabel = "Layanan Target"
		ports := formatPortList(batch.DstPorts, 0, bfProf.DefaultPort)
		if ports != "" {
			endpointVal = fmt.Sprintf("%s (Port %s)", bfProf.ServiceDisplay, ports)
		} else {
			endpointVal = bfProf.ServiceDisplay
		}
		gatewayLabel = "Event Autentikasi " + bfProf.Name
		var svcParts []string
		if len(ctx.AuthEventCounts) > 0 {
			svcParts = append(svcParts, formatAuthEventCounts(ctx.AuthEventCounts))
		}
		if len(batch.SrcUsers) > 0 {
			svcParts = append(svcParts, "Percobaan akun: "+strings.Join(batch.SrcUsers, ", "))
		}
		if len(svcParts) > 0 {
			gatewayVal = strings.Join(svcParts, "; ")
		} else {
			gatewayVal = bfProf.DefaultEvent
		}
	}

	attrVal := origin.ScopeLabel
	if origin.Notes != "" {
		attrVal += "<br>" + origin.Notes
	}
	if ctx.AlertCategory == "cve" {
		attrVal = "Internal Vulnerability Audit (Wazuh Agent)"
	}

	rows := [][]string{
		{"Rule ID", ruleIDs},
		{"Rule Description", ruleDescs},
		{"Rule Group", ruleGroups},
		{"Level", lvlDisp},
		{"Jumlah Event", batch.FormatTotalEvents()},
		{"Agent Terdampak", agentDetails},
		{"Timestamp Terpicu (terakhir)", lastWIB},
		{"IP Sumber", srcIPs},
	}
	if ctx.AlertCategory != "cve" && len(batch.SrcPorts) > 0 {
		rows = append(rows, []string{"Port Sumber", formatPortList(batch.SrcPorts, 0, "")})
	}
	rows = append(rows,
		[]string{"IP Tujuan", dstIPs},
		[]string{endpointLabel, endpointVal},
		[]string{gatewayLabel, gatewayVal},
		[]string{"Atribusi Sumber", attrVal},
		[]string{"Sumber Log", logSrc},
		[]string{"Mitre Attack", mitreStr},
	)

	var b strings.Builder
	for _, r := range rows {
		b.WriteString(fmt.Sprintf("| %s | %s |\n", r[0], escapeTableCellMD(r[1])))
	}
	return strings.TrimSpace(b.String())
}

func formatCompleteEndpointsCell(batch BatchParseResult) string {
	ranked := rankBatchEndpoints(batch)
	if len(ranked) == 0 {
		return ""
	}
	parts := make([]string, 0, len(ranked))
	for _, r := range ranked {
		if r.count > 1 {
			parts = append(parts, fmt.Sprintf("`%s` (%dx)", r.endpoint, r.count))
		} else {
			parts = append(parts, "`"+r.endpoint+"`")
		}
	}
	if len(parts) > 3 {
		return strings.Join(parts, "<br>")
	}
	return strings.Join(parts, ", ")
}

func formatBacktickListCell(items []string, smallSep string) string {
	if len(items) == 0 {
		return ""
	}
	parts := make([]string, 0, len(items))
	for _, raw := range items {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		parts = append(parts, "`"+escapeTableCellMD(trimmed)+"`")
	}
	if len(parts) == 0 {
		return ""
	}
	if len(parts) > 3 {
		return strings.Join(parts, "<br>")
	}
	return strings.Join(parts, smallSep)
}

func formatBacktickIPList(ips []string, maxShow int) string {
	if len(ips) == 0 {
		return "N/A"
	}
	limit := len(ips)
	if maxShow > 0 && limit > maxShow {
		limit = maxShow
	}
	parts := make([]string, 0, limit)
	for i := 0; i < limit; i++ {
		ip := strings.TrimSpace(ips[i])
		if ip == "" {
			continue
		}
		parts = append(parts, "`"+ip+"`")
	}
	if len(parts) == 0 {
		return "N/A"
	}
	out := strings.Join(parts, ", ")
	if len(ips) > limit {
		out += fmt.Sprintf(" (+%d IP lain, lengkap pada Tabel IoC)", len(ips)-limit)
	}
	return out
}

func inferPrimaryMitreLabel(ctx CaseContext, batch BatchParseResult) string {
	if ctx.AlertCategory == "cve" {
		return "N/A (Vulnerability Inventory / CVE)"
	}
	if ctx.IsHTTP500 || ctx.AlertCategory == "app_error" {
		return "N/A (Application Error / Non-Attack)"
	}
	if ctx.IsSSHBruteForce || ctx.IsServiceBruteForce {
		return "T1110 - Brute Force"
	}
	if ctx.AttackSubtype != "" && ctx.AttackSubtype != "generic_attack" {
		prof := LookupAttackSubtypeProfile(ctx.AttackSubtype, DetectBruteForceServiceProfile(batch.Alerts, batch.Primary), ctx.Dynamic5xxStatus)
		if prof.MitreID != "" && prof.MitreID != "N/A" {
			return strings.Split(prof.MitreLabel, " (Tactic:")[0]
		}
	}
	vec := strings.ToLower(ctx.DominantVector + " " + strings.Join(batch.RuleDescriptions, " "))
	switch {
	case strings.Contains(vec, "sql") || strings.Contains(vec, "xss") || strings.Contains(vec, "rce") ||
		strings.Contains(vec, "lfi") || strings.Contains(vec, "exploit") || strings.Contains(vec, "nemesiis") ||
		strings.Contains(vec, "command") || strings.Contains(vec, "injection"):
		return "T1190 - Exploit Public-Facing Application"
	case strings.Contains(vec, "scan") || strings.Contains(vec, "probe") || strings.Contains(vec, "enum"):
		return "T1595 - Active Scanning"
	case len(batch.MitreIDs) > 0:
		lbl := strings.TrimSpace(batch.MitreIDs[0])
		if len(batch.MitreTechniques) > 0 && strings.TrimSpace(batch.MitreTechniques[0]) != "" {
			lbl += " - " + strings.TrimSpace(batch.MitreTechniques[0])
		}
		return lbl
	default:
		return ""
	}
}

func formatMitreCrossCheck(ctx CaseContext, batch BatchParseResult) string {
	primary := inferPrimaryMitreLabel(ctx, batch)
	if len(batch.MitreIDs) == 0 {
		if primary != "" {
			return primary
		}
		return "N/A"
	}
	var wazuhParts []string
	for i, id := range batch.MitreIDs {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if i < len(batch.MitreTechniques) && strings.TrimSpace(batch.MitreTechniques[i]) != "" {
			wazuhParts = append(wazuhParts, id+" - "+strings.TrimSpace(batch.MitreTechniques[i]))
		} else {
			wazuhParts = append(wazuhParts, id)
		}
	}
	wazuhStr := strings.Join(wazuhParts, "; ")
	if len(batch.MitreTactics) > 0 {
		wazuhStr += " [" + strings.Join(batch.MitreTactics, ", ") + "]"
	}
	if primary == "" {
		return wazuhStr
	}
	return fmt.Sprintf("%s (validasi silang MITRE bawaan rule Wazuh: %s)", primary, wazuhStr)
}

// BuildChronologyRows renders Section 3 ("Tanggal & Waktu | Sumber | Target | Status | Detail") rows
// matching n8n Build IRIS Markdown Prompt.js (grouped by srcIp + status, RAW IP, affected agent target IP).
func BuildChronologyRows(ctx CaseContext, batch BatchParseResult) string {
	fallbackIP := affectedTargetIPText(batch)
	if fallbackIP == "N/A" {
		fallbackIP = firstNonEmpty(batch.Primary.AgentIP, batch.Primary.DstIP, batch.Primary.AgentName)
	}
	if len(batch.Alerts) == 0 {
		targetDisp := nonEmptyStr(fallbackIP, "N/A")
		if ctx.IsSSHBruteForce {
			if p := formatPortList(batch.DstPorts, 0, ""); p != "" {
				targetDisp = nonEmptyStr(fallbackIP, "Target") + ":" + p + " (sshd)"
			} else {
				targetDisp = nonEmptyStr(fallbackIP, "Target") + " (sshd)"
			}
			return fmt.Sprintf("| %s | Sumber tidak tersedia | %s | SSH Auth Failure | Terdeteksi percobaan autentikasi SSH (sshd) berdasarkan bukti pada alert. |", NowWIBFormatted(), escapeTableCellMD(targetDisp))
		}
		if ctx.AlertCategory == "cve" {
			return fmt.Sprintf("| %s | Wazuh Agent (%s) | %s | Vulnerable | Terdeteksi kerentanan paket berdasarkan inventaris CVE pada alert. |", NowWIBFormatted(), escapeTableCellMD(FormatDisplayAgentHeader(ctx, batch)), escapeTableCellMD(targetDisp))
		}
		return fmt.Sprintf("| %s | Sumber tidak tersedia | %s | N/A | %s |", NowWIBFormatted(), escapeTableCellMD(targetDisp), escapeTableCellMD(ctx.DominantVector))
	}

	type pathCount struct {
		path  string
		count int
	}
	type chronoStat struct {
		src           string
		srcPorts      []string
		srcPortSet    map[string]struct{}
		status        string
		count         int
		hasFirst      bool
		firstTime     time.Time
		lastTime      time.Time
		firstRaw      string
		lastRaw       string
		targets       []string
		targetSet     map[string]struct{}
		pathCounts    map[string]int
		pathOrder     []string
		isSSH         bool
		isServiceAuth bool
		isSystem      bool
		serviceProf   BruteForceServiceProfile
		sshUsers      map[string]int
		sshRuleIDs    []string
		sshRuleSet    map[string]struct{}
		sshEvents     []string
		sshEventSet   map[string]struct{}
		ruleID        string
		ruleDesc      string
		sampleLog     string
		alerts        []ParsedAlert
	}

	var statsOrder []*chronoStat
	statsMap := map[string]*chronoStat{}
	batchBFProf := DetectBruteForceServiceProfile(batch.Alerts, batch.Primary)

	for _, a := range batch.Alerts {
		alertSvcKey := DetectBruteForceServiceForAlert(a, "")
		alertSvcProf := BruteForceProfileCatalog[alertSvcKey]
		if alertSvcProf.Key == "" {
			alertSvcProf = batchBFProf
		}
		isSSHAlert := alertSvcKey == "ssh" || (ctx.IsSSHBruteForce && alertSvcProf.Transport == "service" && a.Endpoint == "" && a.HTTPStatus == 0)
		isServiceAuthAlert := !isSSHAlert && alertSvcProf.Transport == "service" && alertSvcProf.Key != "generic_auth" && (ctx.IsServiceBruteForce || IsAuthEventAlert(a)) && a.Endpoint == "" && a.HTTPStatus == 0
		isHTTPAlert := strings.TrimSpace(a.HTTPMethod) != "" || strings.TrimSpace(a.Endpoint) != "" || a.HTTPStatus > 0
		isSystemAlert := !isSSHAlert && !isServiceAuthAlert && ctx.AlertCategory != "cve" && !isHTTPAlert

		src := strings.TrimSpace(a.SrcIP)
		if src == "" {
			if ctx.AlertCategory == "cve" {
				src = "Wazuh Agent (" + nonEmptyStr(a.AgentName, FormatDisplayAgentHeader(ctx, batch)) + ")"
			} else if len(batch.SourceIPs) > 0 && !isSystemOnlyAlert(a) {
				src = batch.SourceIPs[0]
			} else {
				src = nonEmptyStr(a.Location, "Wazuh Agent")
			}
		}

		// Target column MUST represent affected target/agent IP (never tenant name or endpoint URL path).
		tgtIP := firstNonEmpty(a.AgentIP, a.DstIP, fallbackIP, a.AgentName)
		if tgtIP == "" {
			tgtIP = "N/A"
		}
		tgtDisplay := tgtIP
		if isSSHAlert {
			p := firstNonEmpty(a.DstPort, formatPortList(batch.DstPorts, 0, ""))
			if p != "" {
				tgtDisplay = fmt.Sprintf("%s:%s (sshd)", tgtIP, p)
			} else {
				tgtDisplay = fmt.Sprintf("%s (sshd)", tgtIP)
			}
		} else if isServiceAuthAlert {
			p := firstNonEmpty(a.DstPort, formatPortList(batch.DstPorts, 0, ""))
			if p != "" {
				tgtDisplay = fmt.Sprintf("%s:%s (%s)", tgtIP, p, alertSvcProf.ShortTag)
			} else {
				tgtDisplay = fmt.Sprintf("%s (%s)", tgtIP, alertSvcProf.ShortTag)
			}
		} else if isSystemAlert {
			if dp := strings.TrimSpace(a.DstPort); dp != "" {
				tgtDisplay = tgtIP + ":" + dp
			}
			dec := strings.TrimSpace(a.DecoderName)
			if dec != "" && !bfGenericDecoderRe.MatchString(dec) && dec != "-" && !strings.Contains(strings.ToLower(src), strings.ToLower(dec)) {
				tgtDisplay += " (" + dec + ")"
			}
		} else if strings.TrimSpace(a.DstPort) != "" {
			tgtDisplay = tgtIP + ":" + strings.TrimSpace(a.DstPort)
		}

		statusStr := "N/A"
		if isSSHAlert {
			statusStr = ExtractAuthEventStatus(a, BruteForceProfileCatalog["ssh"])
		} else if isServiceAuthAlert {
			statusStr = ExtractAuthEventStatus(a, alertSvcProf)
		} else if a.HTTPStatus > 0 {
			statusStr = strconv.Itoa(a.HTTPStatus)
		} else if ctx.AlertCategory == "cve" {
			statusStr = nonEmptyStr(a.VulnSeverity, "Vulnerable")
		} else if isSystemAlert {
			statusStr = extractSystemEventStatus(a)
		}

		statKey := src + "\x00" + statusStr
		if isSystemAlert {
			statKey = src + "\x00" + statusStr + "\x00" + firstNonEmpty(strings.TrimSpace(a.RuleID), strings.TrimSpace(a.RuleDescription))
		}
		st, ok := statsMap[statKey]
		if !ok {
			st = &chronoStat{
				src:         src,
				srcPortSet:  map[string]struct{}{},
				status:      statusStr,
				serviceProf: alertSvcProf,
				targetSet:   map[string]struct{}{},
				pathCounts:  map[string]int{},
				sshUsers:    map[string]int{},
				sshRuleSet:  map[string]struct{}{},
				sshEventSet: map[string]struct{}{},
				ruleID:      strings.TrimSpace(a.RuleID),
				ruleDesc:    strings.TrimSpace(a.RuleDescription),
			}
			statsMap[statKey] = st
			statsOrder = append(statsOrder, st)
		}
		st.count++
		st.alerts = append(st.alerts, a)
		if sp := strings.TrimSpace(a.SrcPort); sp != "" {
			if _, exists := st.srcPortSet[sp]; !exists {
				st.srcPortSet[sp] = struct{}{}
				st.srcPorts = append(st.srcPorts, sp)
			}
		}
		if isSSHAlert {
			st.isSSH = true
		} else if isServiceAuthAlert {
			st.isServiceAuth = true
		} else if isSystemAlert {
			st.isSystem = true
		}

		if tgtDisplay != "" && tgtDisplay != "N/A" {
			if _, exists := st.targetSet[tgtDisplay]; !exists {
				st.targetSet[tgtDisplay] = struct{}{}
				st.targets = append(st.targets, tgtDisplay)
			}
		}

		if tParsed, okT := parseAlertTimestamp(a.Timestamp); okT {
			if !st.hasFirst {
				st.hasFirst = true
				st.firstTime = tParsed
				st.lastTime = tParsed
				st.firstRaw = a.Timestamp
				st.lastRaw = a.Timestamp
			} else {
				if tParsed.Before(st.firstTime) {
					st.firstTime = tParsed
					st.firstRaw = a.Timestamp
				}
				if tParsed.After(st.lastTime) {
					st.lastTime = tParsed
					st.lastRaw = a.Timestamp
				}
			}
		} else if !st.hasFirst && st.firstRaw == "" {
			st.firstRaw = a.Timestamp
			st.lastRaw = a.Timestamp
		}

		if isSSHAlert || isServiceAuthAlert {
			user := firstNonEmpty(a.SrcUser, terStr(isSSHAlert, "root", ""))
			if user != "" {
				st.sshUsers[user]++
			}
			if a.RuleID != "" {
				if _, exists := st.sshRuleSet[a.RuleID]; !exists {
					st.sshRuleSet[a.RuleID] = struct{}{}
					st.sshRuleIDs = append(st.sshRuleIDs, a.RuleID)
				}
			}
			if _, exists := st.sshEventSet[statusStr]; !exists {
				st.sshEventSet[statusStr] = struct{}{}
				st.sshEvents = append(st.sshEvents, statusStr)
			}
		} else if ctx.AlertCategory == "cve" {
			pkg := nonEmptyStr(a.PackageName, "paket sistem")
			if _, exists := st.pathCounts[pkg]; !exists {
				st.pathOrder = append(st.pathOrder, pkg)
			}
			st.pathCounts[pkg]++
		} else if isSystemAlert {
			for _, hl := range extractSystemLogHighlights(a) {
				if _, exists := st.pathCounts[hl]; !exists {
					st.pathOrder = append(st.pathOrder, hl)
				}
				st.pathCounts[hl]++
			}
			if st.sampleLog == "" {
				if raw := strings.TrimSpace(a.FullLog); raw != "" {
					collapsed := strings.Join(strings.Fields(raw), " ")
					st.sampleLog = truncateStr(collapsed, 140)
				}
			}
		} else {
			uri := nonEmptyStr(strings.TrimSpace(a.Endpoint), "/")
			if _, exists := st.pathCounts[uri]; !exists {
				st.pathOrder = append(st.pathOrder, uri)
			}
			st.pathCounts[uri]++
		}
	}

	var b strings.Builder
	for _, st := range statsOrder {
		firstWIB := FormatWIB(st.firstRaw)
		lastWIB := FormatWIB(st.lastRaw)
		if !st.hasFirst && st.firstRaw == "" {
			firstWIB = FormatWIB(batch.FirstTimestamp)
			lastWIB = FormatWIB(batch.LastTimestamp)
		}
		timeStr := firstWIB
		if st.count > 1 || (st.hasFirst && !st.firstTime.Equal(st.lastTime)) || firstWIB != lastWIB {
			timeStr = firstWIB + " s/d " + lastWIB
		}

		rowTarget := strings.Join(st.targets, ", ")
		if rowTarget == "" {
			rowTarget = nonEmptyStr(fallbackIP, "N/A")
		}

		var detail string
		if st.isSSH || st.isServiceAuth {
			type uc struct {
				u string
				c int
			}
			var users []uc
			for u, c := range st.sshUsers {
				users = append(users, uc{u: u, c: c})
			}
			sort.SliceStable(users, func(i, j int) bool {
				if users[i].c != users[j].c {
					return users[i].c > users[j].c
				}
				return users[i].u < users[j].u
			})
			var userParts []string
			for _, item := range users {
				userParts = append(userParts, fmt.Sprintf("`%s` (%dx)", item.u, item.c))
			}
			userStr := terStr(st.isSSH, "`root` / akun tidak valid", "akun target tidak tercatat pada log")
			if len(userParts) > 0 {
				userStr = strings.Join(userParts, ", ")
			}
			evLabel := st.status
			if len(st.sshEvents) > 0 {
				evLabel = strings.Join(st.sshEvents, ", ")
			}
			ruleSuffix := ""
			if len(st.sshRuleIDs) > 0 {
				ruleSuffix = "; Rule " + strings.Join(st.sshRuleIDs, ", ")
			}
			if st.isSSH {
				detail = fmt.Sprintf("%d event percobaan autentikasi SSH (sshd), akun: %s (%s%s).", st.count, userStr, evLabel, ruleSuffix)
			} else if len(userParts) > 0 {
				sp := st.serviceProf
				if sp.Key == "" {
					sp = batchBFProf
				}
				detail = fmt.Sprintf("%d event percobaan autentikasi %s (%s), akun: %s (%s%s).", st.count, sp.Name, sp.ShortTag, userStr, evLabel, ruleSuffix)
			} else {
				sp := st.serviceProf
				if sp.Key == "" {
					sp = batchBFProf
				}
				detail = fmt.Sprintf("%d event percobaan autentikasi %s (%s), %s%s.", st.count, sp.Name, sp.ShortTag, evLabel, ruleSuffix)
			}
		} else if ctx.AlertCategory == "cve" {
			var pkgs []string
			for _, p := range st.pathOrder {
				pkgs = append(pkgs, fmt.Sprintf("`%s` (%dx)", p, st.pathCounts[p]))
			}
			detail = fmt.Sprintf("%d temuan kerentanan CVE pada paket: %s.", st.count, nonEmptyStr(strings.Join(pkgs, ", "), "`N/A`"))
		} else if st.isSystem {
			desc := nonEmptyStr(strings.TrimSpace(st.ruleDesc), "Aktivitas sistem / host")
			ruleTag := ""
			if st.ruleID != "" {
				ruleTag = " (Rule " + st.ruleID + ")"
			}
			pcs := make([]pathCount, 0, len(st.pathOrder))
			for _, p := range st.pathOrder {
				pcs = append(pcs, pathCount{path: p, count: st.pathCounts[p]})
			}
			sort.SliceStable(pcs, func(i, j int) bool {
				if pcs[i].count != pcs[j].count {
					return pcs[i].count > pcs[j].count
				}
				return pcs[i].path < pcs[j].path
			})
			if len(pcs) > 0 {
				maxShow := 5
				shown := make([]string, 0, maxShow)
				for i, pc := range pcs {
					if i >= maxShow {
						break
					}
					cleanPath := strings.ReplaceAll(pc.path, "`", "'")
					shown = append(shown, fmt.Sprintf("`%s` (%dx)", cleanPath, pc.count))
				}
				extra := ""
				if len(pcs) > maxShow {
					extra = fmt.Sprintf(" (+%d lainnya)", len(pcs)-maxShow)
				}
				detail = fmt.Sprintf("%d event: %s%s. Detail: %s%s.", st.count, desc, ruleTag, strings.Join(shown, ", "), extra)
			} else if st.sampleLog != "" && !strings.EqualFold(st.sampleLog, desc) {
				cleanSample := strings.ReplaceAll(st.sampleLog, "`", "'")
				detail = fmt.Sprintf("%d event: %s%s. Log: `%s`.", st.count, desc, ruleTag, cleanSample)
			} else {
				detail = fmt.Sprintf("%d event: %s%s.", st.count, desc, ruleTag)
			}
		} else {
			pcs := make([]pathCount, 0, len(st.pathOrder))
			for _, p := range st.pathOrder {
				pcs = append(pcs, pathCount{path: p, count: st.pathCounts[p]})
			}
			sort.SliceStable(pcs, func(i, j int) bool {
				return pcs[i].count > pcs[j].count
			})
			pathParts := make([]string, 0, len(pcs))
			for _, pc := range pcs {
				pathParts = append(pathParts, fmt.Sprintf("`%s` (%dx)", pc.path, pc.count))
			}
			targetDetails := "`N/A (tidak ada path HTTP)`"
			if len(pathParts) > 3 {
				targetDetails = "<br>" + strings.Join(pathParts, "<br>")
			} else if len(pathParts) > 0 {
				targetDetails = strings.Join(pathParts, ", ")
			}
			perIpLabel := classifyPerIPActivityLabel(ctx, st.alerts)
			detail = fmt.Sprintf("%d event berindikasi %s: %s.", st.count, perIpLabel, targetDetails)
		}

		b.WriteString(fmt.Sprintf("| %s | %s | %s | %s | %s |\n",
			escapeTableCellMD(timeStr),
			escapeTableCellMD(formatChronoSource(st.src, st.srcPorts)),
			escapeTableCellMD(rowTarget),
			escapeTableCellMD(st.status),
			escapeTableCellMD(detail),
		))
	}
	return strings.TrimSpace(b.String())
}

func formatChronoSource(src string, srcPorts []string) string {
	s := strings.TrimSpace(src)
	if s == "" || len(srcPorts) == 0 {
		return src
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return src
	}
	if len(srcPorts) == 1 {
		if addr.Is6() {
			return fmt.Sprintf("[%s]:%s", s, srcPorts[0])
		}
		return fmt.Sprintf("%s:%s", s, srcPorts[0])
	}
	return fmt.Sprintf("%s (port %s)", s, formatPortList(srcPorts, 0, ""))
}

func parseAlertTimestamp(ts string) (time.Time, bool) {
	s := strings.TrimSpace(ts)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.000-0700", "2006-01-02T15:04:05-0700", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func isSystemOnlyAlert(a ParsedAlert) bool {
	return a.HTTPMethod == "" && a.Endpoint == "" && a.HTTPStatus == 0 && a.SrcIP == ""
}

var (
	auditTypeRe    = regexp.MustCompile(`\btype=([A-Z0-9_]+)\b`)
	auditExeRe     = regexp.MustCompile(`\bexe="([^"]+)"`)
	auditCommRe    = regexp.MustCompile(`\bcomm="([^"]+)"`)
	auditKeyRe     = regexp.MustCompile(`\bkey="([^"]+)"`)
	auditNameRe    = regexp.MustCompile(`\bname="([^"]+)"`)
	sudoCommandRe  = regexp.MustCompile(`\bCOMMAND=([^\r\n;]+)`)
	sudoUserRe     = regexp.MustCompile(`\bUSER=([^\s;]+)`)
	auditResFailRe = regexp.MustCompile(`(?i)\b(?:res=failed|success=no)\b`)
)

func alertHasGroup(a ParsedAlert, candidates ...string) bool {
	for _, g := range a.RuleGroups {
		gl := strings.ToLower(strings.TrimSpace(g))
		for _, c := range candidates {
			if gl == strings.ToLower(c) {
				return true
			}
		}
	}
	return false
}

func extractSystemEventStatus(a ParsedAlert) string {
	dec := strings.ToLower(strings.TrimSpace(a.DecoderName))
	loc := strings.ToLower(strings.TrimSpace(a.Location))
	blob := strings.ToLower(strings.Join([]string{a.RuleDescription, a.FullLog, a.PreviousOutput}, "\n"))

	// 1. Auditd
	if dec == "auditd" || strings.Contains(loc, "/var/log/audit") || alertHasGroup(a, "audit") {
		evType := ""
		if a.RawMap != nil {
			if dataM := mapVal(a.RawMap, "data"); dataM != nil {
				if auditM := mapVal(dataM, "audit"); auditM != nil {
					evType = strings.TrimSpace(strVal(auditM, "type"))
				}
			}
		}
		if evType == "" {
			if m := auditTypeRe.FindStringSubmatch(a.FullLog); len(m) == 2 {
				evType = strings.TrimSpace(m[1])
			}
		}
		failed := auditResFailRe.MatchString(a.FullLog)
		switch {
		case failed && evType != "":
			return "Audit " + evType + " (Failed)"
		case failed:
			return "Audit Failed"
		case evType != "":
			return "Audit " + evType
		default:
			return "Audit Event"
		}
	}

	// 2. File Integrity Monitoring (FIM / syscheck)
	if dec == "syscheck" || strings.Contains(loc, "syscheck") || alertHasGroup(a, "syscheck", "syscheck_entry_added", "syscheck_entry_modified", "syscheck_entry_deleted") {
		switch {
		case strings.Contains(blob, "deleted") || alertHasGroup(a, "syscheck_entry_deleted"):
			return "FIM: File Deleted"
		case strings.Contains(blob, "added") || alertHasGroup(a, "syscheck_entry_added"):
			return "FIM: File Added"
		case strings.Contains(blob, "modified") || strings.Contains(blob, "changed") || strings.Contains(blob, "integrity") || alertHasGroup(a, "syscheck_entry_modified"):
			return "FIM: File Modified"
		default:
			return "FIM Event"
		}
	}

	// 3. Security Configuration Assessment (SCA) & Rootcheck
	if dec == "sca" || strings.Contains(loc, "sca") || alertHasGroup(a, "sca") {
		switch {
		case strings.Contains(blob, "failed"):
			return "SCA Failed"
		case strings.Contains(blob, "passed"):
			return "SCA Passed"
		default:
			return "SCA Check"
		}
	}
	if dec == "rootcheck" || strings.Contains(loc, "rootcheck") || alertHasGroup(a, "rootcheck") {
		return "Rootcheck Alert"
	}

	// 4. Privilege escalation / sudo / session events
	if dec == "sudo" || alertHasGroup(a, "sudo", "elevation_of_privilege") || strings.Contains(blob, "sudo:") || strings.Contains(blob, "session opened") || strings.Contains(blob, "session closed") {
		switch {
		case strings.Contains(blob, "incorrect password") || strings.Contains(blob, "not in sudoers") || strings.Contains(blob, "authentication failure"):
			return "Privilege Denied"
		case strings.Contains(blob, "command="):
			return "Sudo Command"
		case strings.Contains(blob, "session opened"):
			return "Session Opened"
		case strings.Contains(blob, "session closed"):
			return "Session Closed"
		default:
			return "System Auth"
		}
	}

	// 5. Firewall / network filtering
	if strings.Contains(dec, "iptables") || strings.Contains(dec, "ufw") || alertHasGroup(a, "firewall", "iptables", "netfilter", "ufw") {
		switch {
		case strings.Contains(blob, "drop") || strings.Contains(blob, "block") || strings.Contains(blob, "reject") || strings.Contains(blob, "deny"):
			return "Blocked"
		case strings.Contains(blob, "allow") || strings.Contains(blob, "accept"):
			return "Allowed"
		default:
			return "Firewall Event"
		}
	}

	// 6. Errors / crashes / kernel / service state
	switch {
	case strings.Contains(blob, "oom") || strings.Contains(blob, "out of memory"):
		return "OOM Killed"
	case strings.Contains(blob, "segfault") || strings.Contains(blob, "kernel panic") || strings.Contains(blob, "core dumped") || strings.Contains(blob, "crash"):
		return "Process Crash"
	case strings.Contains(blob, "timed out") || strings.Contains(blob, "timeout"):
		return "Timeout"
	case strings.Contains(blob, "permission denied") || strings.Contains(blob, "access denied") || strings.Contains(blob, "unauthorized") || strings.Contains(blob, "forbidden"):
		return "Access Denied"
	case strings.Contains(blob, "failed") || strings.Contains(blob, "error") || strings.Contains(blob, "critical") || strings.Contains(blob, "fatal") || strings.Contains(blob, "unhealthy"):
		return "System Error"
	case strings.Contains(blob, "restarted") || strings.Contains(blob, "stopped") || strings.Contains(blob, "started"):
		return "Service State"
	case a.RuleLevel >= 12:
		return "Critical Alert"
	case a.RuleLevel >= 8:
		return "High Alert"
	case a.RuleLevel >= 5:
		return "System Warning"
	case strings.TrimSpace(a.RuleID) != "":
		return "Rule " + strings.TrimSpace(a.RuleID)
	default:
		return "System Event"
	}
}

func isValidHighlightVal(v string) bool {
	s := strings.TrimSpace(v)
	return s != "" && s != "-" && s != "?" && !strings.EqualFold(s, "null") && !strings.EqualFold(s, "(none)")
}

func extractSystemLogHighlights(a ParsedAlert) []string {
	var out []string
	seen := map[string]struct{}{}
	add := func(prefix, raw string) {
		val := strings.TrimSpace(raw)
		if !isValidHighlightVal(val) {
			return
		}
		item := prefix + ": " + truncateStr(strings.Join(strings.Fields(val), " "), 80)
		if _, ok := seen[item]; ok {
			return
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}

	if a.RawMap != nil {
		if sc := mapVal(a.RawMap, "syscheck"); sc != nil {
			add("file", strVal(sc, "path"))
		}
		if dataM := mapVal(a.RawMap, "data"); dataM != nil {
			if auditM := mapVal(dataM, "audit"); auditM != nil {
				add("exe", strVal(auditM, "exe"))
				add("cmd", strVal(auditM, "command"))
				add("key", strVal(auditM, "key"))
				if fm := mapVal(auditM, "file"); fm != nil {
					add("file", strVal(fm, "name"))
				}
			}
			add("cmd", strVal(dataM, "command"))
		}
	}

	if m := auditExeRe.FindStringSubmatch(a.FullLog); len(m) == 2 {
		add("exe", m[1])
	}
	if m := auditCommRe.FindStringSubmatch(a.FullLog); len(m) == 2 {
		add("comm", m[1])
	}
	if m := auditNameRe.FindStringSubmatch(a.FullLog); len(m) == 2 {
		add("file", m[1])
	}
	if m := auditKeyRe.FindStringSubmatch(a.FullLog); len(m) == 2 {
		add("key", m[1])
	}
	if m := sudoCommandRe.FindStringSubmatch(a.FullLog); len(m) == 2 {
		add("cmd", m[1])
	}
	if m := sudoUserRe.FindStringSubmatch(a.FullLog); len(m) == 2 {
		add("user", m[1])
	}
	if isValidHighlightVal(a.SrcUser) {
		add("user", a.SrcUser)
	}
	return out
}

func classifyPerIPActivityLabel(ctx CaseContext, alerts []ParsedAlert) string {
	if ctx.IsHTTP500 {
		return fmt.Sprintf("anomali aplikasi web (HTTP %s)", nonEmptyStr(ctx.Dynamic5xxStatus, "500"))
	}
	if ctx.IsLegitimateHTTPVolume {
		return "request HTTP POST (interaksi aplikasi/AJAX)"
	}
	var hasShellshock, hasSQLi, hasXSS, hasTraversal, hasCmdInj, hasRCE, hasWebLogin, hasPortScan, hasBufOverflow, hasHTTPFlood, hasScanner, hasWebScan bool
	var bfSvc BruteForceServiceProfile
	for _, a := range alerts {
		blob := DecodeEvidence(strings.Join([]string{a.RuleDescription, a.Endpoint, a.UserAgent, a.Payload, a.FullLog}, " "))
		if DetectShellshock(blob) {
			hasShellshock = true
		} else if DetectRCEGeneric(blob) || strings.Contains(strings.ToLower(blob), "${jndi:") {
			hasRCE = true
		}
		if sqliRe.MatchString(blob) {
			hasSQLi = true
		}
		if xssRe.MatchString(blob) {
			hasXSS = true
		}
		if pathTraversalRe.MatchString(blob) {
			hasTraversal = true
		}
		if cmdInjectionRe.MatchString(blob) {
			hasCmdInj = true
		}
		if portScanRe.MatchString(blob) {
			hasPortScan = true
		}
		if bufferOverflowRe.MatchString(blob) {
			hasBufOverflow = true
		}
		if httpFloodRe.MatchString(blob) || a.RuleID == "31533" {
			hasHTTPFlood = true
		}
		svcKey := DetectBruteForceServiceForAlert(a, blob)
		if prof, ok := BruteForceProfileCatalog[svcKey]; ok && prof.Transport == "web" {
			if webLoginBruteMarker.MatchString(blob) || (svcKey != "web_login" && webLoginActionRe.MatchString(blob)) || (svcKey == "web_login" && webLoginGenericRe.MatchString(blob)) {
				hasWebLogin = true
				bfSvc = prof
			}
		}
		if scannerUARe.MatchString(a.UserAgent) || scannerUARe.MatchString(a.FullLog) {
			hasScanner = true
		}
		if a.HTTPStatus == 400 || a.HTTPStatus == 403 || a.HTTPStatus == 404 || webScanRe.MatchString(strings.ToLower(blob)) || strings.TrimSpace(a.Endpoint) != "" {
			hasWebScan = true
		}
	}
	switch {
	case hasShellshock:
		return "percobaan Shellshock"
	case hasRCE:
		return "percobaan Remote Code Execution / exploit probe"
	case hasSQLi:
		return "percobaan SQL Injection"
	case hasCmdInj:
		return "percobaan Command Injection"
	case hasXSS:
		return "percobaan Cross-Site Scripting (XSS)"
	case hasTraversal:
		return "percobaan Directory Traversal"
	case hasBufOverflow:
		return "percobaan buffer overflow"
	case hasWebLogin:
		return nonEmptyStr(bfSvc.ChronologyLabel, "percobaan brute force login web")
	case hasPortScan:
		return "pemindaian port"
	case hasHTTPFlood:
		return "anomali volume request HTTP (likely bot)"
	case hasScanner || hasWebScan:
		return "pemindaian endpoint web"
	default:
		return nonEmptyStr(strings.ToLower(ctx.DominantVector), "aktivitas terdeteksi")
	}
}

// BuildIOARows renders Section 4.1 ("Tipe IoA | Nilai | Keterangan") rows adapting to CVE/SSH/Web/System.
func BuildIOARows(ctx CaseContext, batch BatchParseResult, classification string) string {
	const noIndicatorText = "Tidak ditemukan indikator terkait"
	isFP := strings.EqualFold(classification, "False Positive")

	hashVal := noIndicatorText
	hashNote := "N/A"
	if len(batch.FileHashes) > 0 {
		hashVal = strings.Join(batch.FileHashes, ", ")
		hashNote = "Hash file teramati pada alert"
	}

	payloadVal := noIndicatorText
	payloadFormatted := noIndicatorText
	payloadNote := "N/A"
	if len(batch.Payloads) > 0 {
		payloadVal = strings.Join(batch.Payloads, "; ")
		payloadFormatted = nonEmptyStr(formatBacktickListCell(batch.Payloads, "; "), noIndicatorText)
		payloadNote = "Muatan/payload atau pola eksploitasi yang teridentifikasi pada request/log"
	}

	if ctx.AlertCategory == "cve" {
		pkg := noIndicatorText
		pkgNote := "N/A"
		if len(batch.VulnDetails) > 0 && batch.VulnDetails[0].PackageName != "" {
			pkg = fmt.Sprintf("`%s` versi `%s`", batch.VulnDetails[0].PackageName, nonEmptyStr(batch.VulnDetails[0].PackageVer, "-"))
			cveList := nonEmptyStr(strings.Join(batch.CVEs, ", "), "-")
			pkgNote = fmt.Sprintf("Paket terpasang rentan terhadap publikasi celah keamanan (%s)", cveList)
		} else if len(batch.CVEs) > 0 {
			pkgNote = fmt.Sprintf("Kerentanan terdeteksi (%s)", strings.Join(batch.CVEs, ", "))
		}
		return strings.Join([]string{
			fmt.Sprintf("| Vulnerable Package | %s | %s |", pkg, escapeTableCellMD(pkgNote)),
			fmt.Sprintf("| Payload / Pattern | %s | N/A (Internal Vulnerability Audit, tidak ditemukan payload eksploitasi aktif pada sistem) |", noIndicatorText),
			fmt.Sprintf("| Hash | %s | %s |", escapeTableCellMD(hashVal), hashNote),
		}, "\n")
	}

	if ctx.IsSSHBruteForce {
		ports := formatPortList(batch.DstPorts, 0, "")
		users := noIndicatorText
		userNote := "N/A"
		if len(batch.SrcUsers) > 0 {
			users = "`" + escapeTableCellMD(strings.Join(batch.SrcUsers, ", ")) + "`"
			userNote = "Percobaan autentikasi berulang pada layanan SSH"
			if len(ctx.AuthEventCounts) > 0 {
				userNote += " (" + formatAuthEventCounts(ctx.AuthEventCounts) + ")"
			}
		} else if len(ctx.AuthEventCounts) > 0 {
			users = "`" + escapeTableCellMD(formatAuthEventCounts(ctx.AuthEventCounts)) + "`"
			userNote = "Pola event autentikasi pada layanan SSH"
		}
		sshPayloadNote := "N/A"
		if len(batch.Payloads) > 0 {
			sshPayloadNote = "Pola/muatan percobaan autentikasi atau eksploitasi SSH yang tercatat pada log"
		}
		targetCell := "OpenSSH Daemon (sshd)"
		if ports != "" {
			targetCell = fmt.Sprintf("TCP %s (OpenSSH Daemon / sshd)", escapeTableCellMD(ports))
		}
		ioaRows := []string{
			fmt.Sprintf("| Layanan Target | %s | Layanan autentikasi remote SSH yang menjadi target percobaan akses |", targetCell),
		}
		if len(batch.SrcPorts) > 0 {
			ioaRows = append(ioaRows, fmt.Sprintf("| Port Sumber | TCP %s | Port sumber (ephemeral) klien/pengirim yang tercatat pada log koneksi SSH |", escapeTableCellMD(formatPortList(batch.SrcPorts, 0, ""))))
		}
		ioaRows = append(ioaRows,
			fmt.Sprintf("| Akun Target / Pola SSH | %s | %s |", users, escapeTableCellMD(userNote)),
			fmt.Sprintf("| Payload | %s | %s |", terStr(payloadVal == noIndicatorText, noIndicatorText, "`"+escapeTableCellMD(payloadVal)+"`"), sshPayloadNote),
			fmt.Sprintf("| Hash | %s | %s |", escapeTableCellMD(hashVal), hashNote),
		)
		return strings.Join(ioaRows, "\n")
	}

	if ctx.IsServiceBruteForce {
		bfProf := DetectBruteForceServiceProfile(batch.Alerts, batch.Primary)
		ports := formatPortList(batch.DstPorts, 0, bfProf.DefaultPort)
		users := noIndicatorText
		userNote := "N/A"
		if len(batch.SrcUsers) > 0 {
			users = "`" + escapeTableCellMD(strings.Join(batch.SrcUsers, ", ")) + "`"
			userNote = fmt.Sprintf("Percobaan autentikasi berulang pada layanan %s", bfProf.Name)
			if len(ctx.AuthEventCounts) > 0 {
				userNote += " (" + formatAuthEventCounts(ctx.AuthEventCounts) + ")"
			}
		} else if len(ctx.AuthEventCounts) > 0 {
			users = "`" + escapeTableCellMD(formatAuthEventCounts(ctx.AuthEventCounts)) + "`"
			userNote = fmt.Sprintf("Pola event autentikasi pada layanan %s", bfProf.Name)
		}
		svcPayloadNote := "N/A"
		if len(batch.Payloads) > 0 {
			svcPayloadNote = fmt.Sprintf("Pola percobaan autentikasi atau payload pada layanan %s", bfProf.Name)
		}
		targetDisplay := bfProf.ServiceDisplay
		if ports != "" {
			targetDisplay = fmt.Sprintf("TCP %s (%s)", escapeTableCellMD(ports), bfProf.ServiceDisplay)
		}
		ioaRows := []string{
			fmt.Sprintf("| Layanan Target | %s | Layanan autentikasi yang menjadi target percobaan akses |", targetDisplay),
		}
		if len(batch.SrcPorts) > 0 {
			ioaRows = append(ioaRows, fmt.Sprintf("| Port Sumber | TCP %s | Port sumber (ephemeral) klien/pengirim yang tercatat pada log autentikasi |", escapeTableCellMD(formatPortList(batch.SrcPorts, 0, ""))))
		}
		ioaRows = append(ioaRows,
			fmt.Sprintf("| Akun Target / Pola %s | %s | %s |", bfProf.Name, users, escapeTableCellMD(userNote)),
			fmt.Sprintf("| Payload | %s | %s |", terStr(payloadVal == noIndicatorText, noIndicatorText, "`"+escapeTableCellMD(payloadVal)+"`"), svcPayloadNote),
			fmt.Sprintf("| Hash | %s | %s |", escapeTableCellMD(hashVal), hashNote),
		)
		return strings.Join(ioaRows, "\n")
	}

	if ctx.AlertCategory == "system" && len(batch.Endpoints) == 0 && len(batch.SourceIPs) == 0 {
		sysEvt := nonEmptyStr(batch.Primary.RuleDescription, ctx.DominantVector)
		sysCell := noIndicatorText
		sysNote := "N/A"
		if strings.TrimSpace(sysEvt) != "" {
			sysCell = "`" + escapeTableCellMD(sysEvt) + "`"
			sysNote = "Deteksi operasional/audit internal host tanpa vektor serangan jaringan"
		}
		return strings.Join([]string{
			fmt.Sprintf("| Event Sistem | %s | %s |", sysCell, sysNote),
			fmt.Sprintf("| Payload | %s | %s |", terStr(payloadVal == noIndicatorText, noIndicatorText, "`"+escapeTableCellMD(payloadVal)+"`"), terStr(payloadVal == noIndicatorText, "N/A", "Muatan/payload teramati pada log sistem")),
			fmt.Sprintf("| Hash | %s | %s |", escapeTableCellMD(hashVal), hashNote),
		}, "\n")
	}

	urlCell := noIndicatorText
	uriNote := "N/A"
	if len(batch.Endpoints) > 0 {
		urlCell = nonEmptyStr(formatBacktickListCell(batch.Endpoints, ", "), noIndicatorText)
		uriNote = "Endpoint aplikasi yang menjadi target aktivitas serangan"
		if ctx.IsHTTP500 {
			uriNote = fmt.Sprintf("Endpoint aplikasi yang mengalami kendala pemrosesan backend (HTTP %s)", nonEmptyStr(ctx.Dynamic5xxStatus, "500"))
		} else if isFP {
			uriNote = "Endpoint aplikasi yang diakses oleh request; tidak ditemukan payload eksploitasi"
		}
	}

	var reqParts []string
	if len(batch.HTTPMethods) > 0 {
		reqParts = append(reqParts, strings.Join(batch.HTTPMethods, ", "))
	}
	if len(batch.UserAgents) > 0 {
		seenUA := map[string]struct{}{}
		var uaLabels []string
		for _, rawUA := range batch.UserAgents {
			u := SummarizeUserAgent(rawUA)
			if u != "" && u != "N/A" {
				if _, ok := seenUA[u]; !ok {
					seenUA[u] = struct{}{}
					uaLabels = append(uaLabels, u)
				}
			}
		}
		if len(uaLabels) > 0 {
			reqParts = append(reqParts, strings.Join(uaLabels, ", "))
		}
	}
	reqCell := noIndicatorText
	reqNote := "N/A"
	if len(reqParts) > 0 {
		reqCell = "`" + escapeTableCellMD(strings.Join(reqParts, " · ")) + "`"
		reqNote = nonEmptyStr(strings.Join(batch.RuleDescriptions, "; "), ctx.DominantVector)
		if reqNote == "" {
			reqNote = "Pola request teramati pada telemetri log"
		}
	} else if rulePat := strings.TrimSpace(nonEmptyStr(strings.Join(batch.RuleDescriptions, "; "), batch.Primary.RuleDescription)); rulePat != "" {
		reqCell = "`" + escapeTableCellMD(rulePat) + "`"
		reqNote = nonEmptyStr(ctx.DominantVector, "Pola deteksi rule yang teramati pada alert")
	}

	return strings.Join([]string{
		fmt.Sprintf("| URL / Endpoint | %s | %s |", urlCell, escapeTableCellMD(uriNote)),
		fmt.Sprintf("| Request / Pattern | %s | %s |", reqCell, escapeTableCellMD(reqNote)),
		fmt.Sprintf("| Payload | %s | %s |", payloadFormatted, escapeTableCellMD(payloadNote)),
		fmt.Sprintf("| Hash | %s | %s |", escapeTableCellMD(hashVal), hashNote),
	}, "\n")
}

// BuildIOCRows renders Section 4.2 ("Tipe IoC | Nilai | Negara (ASN) | AbuseIPDB | Keterangan") rows
// matching Alpha Reporter n8n while preserving IPv4/IPv6 distinction, sorting public malicious IPs first,
// keeping internal/private IPs at the bottom, and always including a Hash row (even when empty).
func BuildIOCRows(ips []string, ipCounts map[string]int, intelMap map[string]enrich.IPIntel, hashes []string, hashIntel map[string]enrich.HashIntel, origin SourceOriginInfo, classification string) string {
	isFP := strings.EqualFold(classification, "False Positive")

	type iocCandidate struct {
		ipStr      string
		ipType     string
		isInternal bool
		enriched   bool
		score      int
		hits       int
		intel      enrich.IPIntel
		meta       SourceOriginMeta
	}

	seenIPs := map[string]struct{}{}
	candidates := make([]iocCandidate, 0, len(ips))
	for _, rawIP := range ips {
		trimmed := strings.TrimSpace(rawIP)
		if trimmed == "" {
			continue
		}
		addr, err := netip.ParseAddr(trimmed)
		if err != nil {
			continue
		}
		unmapped := addr.Unmap()
		ipStr := unmapped.String()
		if _, dup := seenIPs[ipStr]; dup {
			continue
		}
		seenIPs[ipStr] = struct{}{}

		ipType := "IPv4"
		if unmapped.Is6() {
			ipType = "IPv6"
		}

		intel, ok := intelMap[ipStr]
		if !ok && ipStr != trimmed {
			intel, ok = intelMap[trimmed]
		}
		meta := origin.PerIP[ipStr]

		isInternal := meta.IsInternal || unmapped.IsPrivate() || unmapped.IsLoopback() || unmapped.IsLinkLocalUnicast() || unmapped.IsUnspecified() || intel.ReputationSource == "private"
		enriched := ok && (intel.ReputationSource != "" || intel.Country != "" || intel.ASN != "" || intel.ISP != "" || intel.Score > 0)
		hits := 0
		if ipCounts != nil {
			hits = ipCounts[ipStr]
			if hits == 0 && ipStr != trimmed {
				hits = ipCounts[trimmed]
			}
		}

		candidates = append(candidates, iocCandidate{
			ipStr:      ipStr,
			ipType:     ipType,
			isInternal: isInternal,
			enriched:   enriched,
			score:      intel.Score,
			hits:       hits,
			intel:      intel,
			meta:       meta,
		})
	}

	// Sort: non-internal before internal; among public: score desc -> enriched -> hits desc -> IP asc;
	// among internal: hits desc -> IP asc.
	sort.SliceStable(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if a.isInternal != b.isInternal {
			return !a.isInternal
		}
		if !a.isInternal {
			if a.score != b.score {
				return a.score > b.score
			}
			if a.enriched != b.enriched {
				return a.enriched
			}
		}
		if a.hits != b.hits {
			return a.hits > b.hits
		}
		return a.ipStr < b.ipStr
	})

	var rows []string
	ipRowCount := 0
	for _, c := range candidates {
		ipRowCount++
		if c.isInternal {
			geo := "Internal / Private Network"
			note := "Internal / RFC-1918"
			switch c.meta.Kind {
			case "loopback":
				geo = "Loopback / Local Host"
				note = "Loopback / Local Host (request lokal atau reverse proxy)"
			case "same_subnet":
				geo = "Internal / Adjacent Network"
				note = "IP dalam subnet /24 target; bukan sumber eksternal"
			case "target_self":
				geo = "Internal / Target Host"
				note = "IP target sendiri (request lokal)"
			default:
				if strings.TrimSpace(c.meta.Note) != "" {
					note = c.meta.Note
				}
			}
			rows = append(rows, fmt.Sprintf("| %s | %s | %s | N/A | %s |", c.ipType, c.ipStr, escapeTableCellMD(geo), escapeTableCellMD(note)))
			continue
		}

		if c.intel.ReputationSource == "cdn_edge" {
			geo := formatGeoASN(c.intel)
			cdnName := nonEmptyStr(c.intel.ISP, nonEmptyStr(c.intel.ASN, "CDN"))
			note := fmt.Sprintf("CDN Edge (%s); sumber asli di header CF-Connecting-IP / X-Forwarded-For", cdnName)
			rows = append(rows, fmt.Sprintf("| %s | %s | %s | N/A | %s |", c.ipType, c.ipStr, escapeTableCellMD(geo), escapeTableCellMD(note)))
			continue
		}

		if c.intel.ReputationSource == "allowlisted" {
			geo := formatGeoASN(c.intel)
			rows = append(rows, fmt.Sprintf("| %s | %s | %s | 0%% [Allowlisted] | Di-allowlist pada Enrichment Platform |", c.ipType, c.ipStr, escapeTableCellMD(geo)))
			continue
		}

		if c.enriched {
			geo := formatGeoASN(c.intel)
			srcLabel := "AbuseIPDB"
			switch strings.ToLower(c.intel.ReputationSource) {
			case "virustotal":
				srcLabel = "VirusTotal"
			case "plecoptera":
				srcLabel = "Threat Intel"
			}
			threatLabel := classifyThreatScore(c.intel.Score, true)
			abuseCell := fmt.Sprintf("%d%% [%s]", c.intel.Score, threatLabel)
			if srcLabel == "VirusTotal" {
				abuseCell = fmt.Sprintf("VirusTotal: %d%% [%s]", c.intel.Score, threatLabel)
			} else if srcLabel == "Threat Intel" && c.intel.Verdict != "" {
				abuseCell = fmt.Sprintf("%d%% [%s / %s]", c.intel.Score, threatLabel, c.intel.Verdict)
			}
			note := fmt.Sprintf("Threat Intel %s: %s", srcLabel, threatLabel)
			if isFP {
				note = "Bukan IoC pada klasifikasi False Positive; tetap dicatat sebagai sumber request"
			}
			rows = append(rows, fmt.Sprintf("| %s | %s | %s | %s | %s |", c.ipType, c.ipStr, escapeTableCellMD(geo), abuseCell, escapeTableCellMD(note)))
			continue
		}

		note := "External Source IP [Reputation Not Enriched]"
		if isFP {
			note = "Bukan IoC pada klasifikasi False Positive; " + note
		}
		rows = append(rows, fmt.Sprintf("| %s | %s | External Network | N/A | %s |", c.ipType, c.ipStr, escapeTableCellMD(note)))
	}

	if ipRowCount == 0 {
		rows = append(rows, "| IP | Tidak ditemukan indicator terkait | N/A | N/A | N/A |")
	}

	seenHashes := map[string]struct{}{}
	hashRowCount := 0
	for _, rawHash := range hashes {
		h := strings.ToLower(strings.TrimSpace(rawHash))
		if h == "" {
			continue
		}
		if _, dup := seenHashes[h]; dup {
			continue
		}
		seenHashes[h] = struct{}{}
		hashRowCount++

		hi, ok := hashIntel[h]
		note := "Hash Terdeteksi [VirusTotal Not Enriched]"
		if ok {
			if hi.TotalEngines > 0 {
				note = fmt.Sprintf("VirusTotal Detections: %d/%d", hi.Malicious, hi.TotalEngines)
				if hi.MeaningfulName != "" {
					note += " (" + hi.MeaningfulName + ")"
				}
			} else if hi.MeaningfulName != "" {
				note = fmt.Sprintf("File: %s (%s)", hi.MeaningfulName, nonEmptyStr(hi.Source, "VirusTotal"))
			}
		}
		rows = append(rows, fmt.Sprintf("| Hash | %s | N/A | N/A | %s |", h, escapeTableCellMD(note)))
	}

	if hashRowCount == 0 {
		rows = append(rows, "| Hash | Tidak ditemukan indicator terkait | N/A | N/A | N/A |")
	}

	return strings.Join(rows, "\n")
}

func formatPortList(ports []string, maxShow int, fallback string) string {
	seen := map[string]struct{}{}
	clean := make([]string, 0, len(ports))
	for _, raw := range ports {
		for _, tok := range strings.FieldsFunc(raw, func(r rune) bool {
			return r == '/' || r == ',' || r == ' ' || r == '\t'
		}) {
			p := strings.TrimSpace(tok)
			if p == "" {
				continue
			}
			if _, ok := seen[p]; ok {
				continue
			}
			seen[p] = struct{}{}
			clean = append(clean, p)
		}
	}
	if len(clean) == 0 {
		return fallback
	}
	if maxShow > 0 && len(clean) > maxShow {
		return strings.Join(clean[:maxShow], ", ")
	}
	return strings.Join(clean, ", ")
}

func classifyThreatScore(score int, enriched bool) string {
	if !enriched {
		return "Not Enriched"
	}
	if score >= 70 {
		return "Malicious / High Risk"
	}
	if score >= 20 {
		return "Suspicious / Moderate Risk"
	}
	if score == 0 {
		return "Clean / 0% Abuse Confidence"
	}
	return "Low Reported Abuse Score"
}

var countryCodeMap = map[string]string{
	"AD": "Andorra", "AE": "United Arab Emirates", "AF": "Afghanistan", "AL": "Albania", "AM": "Armenia",
	"AO": "Angola", "AR": "Argentina", "AT": "Austria", "AU": "Australia", "AUS": "Australia", "AZ": "Azerbaijan",
	"BA": "Bosnia and Herzegovina", "BD": "Bangladesh", "BE": "Belgium", "BG": "Bulgaria", "BH": "Bahrain",
	"BO": "Bolivia", "BR": "Brazil", "BRA": "Brazil", "BY": "Belarus", "CA": "Canada", "CAN": "Canada",
	"CH": "Switzerland", "CL": "Chile", "CN": "China", "CHN": "China", "CO": "Colombia", "CR": "Costa Rica",
	"CY": "Cyprus", "CZ": "Czechia", "DE": "Germany", "DEU": "Germany", "DK": "Denmark", "DO": "Dominican Republic",
	"DZ": "Algeria", "EC": "Ecuador", "EE": "Estonia", "EG": "Egypt", "ES": "Spain", "FI": "Finland",
	"FR": "France", "FRA": "France", "GB": "United Kingdom", "GBR": "United Kingdom", "GE": "Georgia", "GR": "Greece",
	"HK": "Hong Kong", "HR": "Croatia", "HU": "Hungary", "ID": "Indonesia", "IDN": "Indonesia", "IE": "Ireland",
	"IL": "Israel", "IN": "India", "IND": "India", "IQ": "Iraq", "IR": "Iran", "IS": "Iceland", "IT": "Italy",
	"JP": "Japan", "JPN": "Japan", "KE": "Kenya", "KH": "Cambodia", "KR": "South Korea", "KOR": "South Korea",
	"KW": "Kuwait", "KZ": "Kazakhstan", "LA": "Laos", "LK": "Sri Lanka", "LT": "Lithuania", "LU": "Luxembourg",
	"LV": "Latvia", "MA": "Morocco", "MD": "Moldova", "MK": "North Macedonia", "MM": "Myanmar", "MN": "Mongolia",
	"MO": "Macau", "MX": "Mexico", "MY": "Malaysia", "MYS": "Malaysia", "NG": "Nigeria", "NL": "Netherlands",
	"NLD": "Netherlands", "NO": "Norway", "NP": "Nepal", "NZ": "New Zealand", "OM": "Oman", "PA": "Panama",
	"PE": "Peru", "PH": "Philippines", "PK": "Pakistan", "PL": "Poland", "PT": "Portugal", "QA": "Qatar",
	"RO": "Romania", "RS": "Serbia", "RU": "Russia", "RUS": "Russia", "SA": "Saudi Arabia", "SE": "Sweden",
	"SG": "Singapore", "SGP": "Singapore", "SI": "Slovenia", "SK": "Slovakia", "TH": "Thailand", "THA": "Thailand",
	"TN": "Tunisia", "TR": "Turkey", "TUR": "Turkey", "TW": "Taiwan", "TWN": "Taiwan", "UA": "Ukraine",
	"UK": "United Kingdom", "US": "United States", "USA": "United States", "UY": "Uruguay", "UZ": "Uzbekistan",
	"VE": "Venezuela", "VN": "Vietnam", "VNM": "Vietnam", "ZA": "South Africa",
}

func fullCountryName(codeOrName string) string {
	trimmed := strings.TrimSpace(codeOrName)
	if trimmed == "" || strings.EqualFold(trimmed, "unknown") || strings.EqualFold(trimmed, "n/a") {
		return "Unknown"
	}
	if full, ok := countryCodeMap[strings.ToUpper(trimmed)]; ok {
		return full
	}
	return trimmed
}

func formatGeoASN(intel enrich.IPIntel) string {
	country := fullCountryName(intel.Country)
	asn := strings.TrimSpace(intel.ASN)
	isp := strings.TrimSpace(intel.ISP)

	var detail string
	switch {
	case asn != "" && isp != "":
		if strings.Contains(strings.ToLower(asn), strings.ToLower(isp)) {
			detail = asn
		} else if strings.Contains(strings.ToLower(isp), strings.ToLower(asn)) {
			detail = isp
		} else {
			detail = asn + " " + isp
		}
	case asn != "":
		detail = asn
	case isp != "":
		detail = isp
	default:
		detail = "N/A"
	}
	return fmt.Sprintf("%s (%s)", country, detail)
}

// BuildCVEAppendix renders 100% unique CVEs table for Section 5 when CVE findings exist.
func BuildCVEAppendix(batch BatchParseResult) string {
	if len(batch.VulnDetails) == 0 && len(batch.CVEs) == 0 {
		return ""
	}
	var b strings.Builder
	count := len(batch.VulnDetails)
	if count == 0 {
		count = len(batch.CVEs)
	}
	b.WriteString(fmt.Sprintf("**Daftar Seluruh Kerentanan Terdeteksi (%d CVE)**\n\n", count))
	b.WriteString("| No. | CVE ID | CVSS | Severity | Attack Vector | Keterangan / Komponen |\n")
	b.WriteString("| :---: | :--- | :---: | :--- | :--- | :--- |\n")
	if len(batch.VulnDetails) > 0 {
		for i, v := range batch.VulnDetails {
			cvssStr := "-"
			if v.CVSS > 0 {
				cvssStr = fmt.Sprintf("%.1f", v.CVSS)
			}
			desc := CompactCVEDescription(nonEmptyStr(v.Rationale, v.Title))
			if v.PackageName != "" {
				desc = fmt.Sprintf("`%s` %s: %s", v.PackageName, v.PackageVer, desc)
			}
			b.WriteString(fmt.Sprintf("| %d | `%s` | %s | %s | %s | %s |\n",
				i+1, v.CVEID, cvssStr, nonEmptyStr(v.Severity, "N/A"), nonEmptyStr(v.Vector, "N/A"), escapeTableCellMD(desc)))
		}
	} else {
		for i, cve := range batch.CVEs {
			b.WriteString(fmt.Sprintf("| %d | `%s` | - | N/A | N/A | Terdeteksi pada alert Wazuh |\n", i+1, cve))
		}
	}
	stats := summarizeCVEBatch(batch)
	sevSummary := nonEmptyStr(stats.SeverityBreakdown, "tidak tersedia")
	b.WriteString(fmt.Sprintf("|  | *Total %d CVE terdeteksi; Severity %s.* |  |  |  | Seluruh %d CVE terdeteksi telah ditampilkan. |\n", count, sevSummary, count))
	return strings.TrimSpace(b.String())
}

type cveBatchStats struct {
	PackageName       string
	PackageVer        string
	PackageSource     string
	PackageCondition  string
	MaxCVSS           float64
	TopCVEID          string
	TopScoreTieCount  int
	SeverityBreakdown string
	ActiveCount       int
	ResolvedCount     int
	HasCVSSImpact     bool
	ConfLevel         string
	IntegLevel        string
	AvailLevel        string
}

func summarizeCVEBatch(batch BatchParseResult) cveBatchStats {
	var st cveBatchStats
	st.ConfLevel = "LOW"
	st.IntegLevel = "LOW"
	st.AvailLevel = "LOW"

	sevCounts := map[string]int{}
	for _, a := range batch.Alerts {
		if a.PackageName != "" && st.PackageName == "" {
			st.PackageName = a.PackageName
		}
		if a.PackageVersion != "" && st.PackageVer == "" {
			st.PackageVer = a.PackageVersion
		}
		if a.PackageSource != "" && st.PackageSource == "" {
			st.PackageSource = a.PackageSource
		}
		if a.PackageCondition != "" && st.PackageCondition == "" {
			st.PackageCondition = a.PackageCondition
		}
		status := strings.ToLower(strings.TrimSpace(a.VulnStatus))
		switch status {
		case "active", "affected", "open", "detected", "pending", "unresolved":
			st.ActiveCount++
		case "resolved", "fixed", "patched", "remediated", "closed":
			st.ResolvedCount++
		}
		if c := NormalizeCVSSImpact(a.CVSSConf); c != "" {
			st.HasCVSSImpact = true
			st.ConfLevel = MaxImpactLevel(st.ConfLevel, c)
		}
		if i := NormalizeCVSSImpact(a.CVSSInteg); i != "" {
			st.HasCVSSImpact = true
			st.IntegLevel = MaxImpactLevel(st.IntegLevel, i)
		}
		if av := NormalizeCVSSImpact(a.CVSSAvail); av != "" {
			st.HasCVSSImpact = true
			st.AvailLevel = MaxImpactLevel(st.AvailLevel, av)
		}
	}

	for _, v := range batch.VulnDetails {
		if v.PackageName != "" && st.PackageName == "" {
			st.PackageName = v.PackageName
		}
		if v.PackageVer != "" && st.PackageVer == "" {
			st.PackageVer = v.PackageVer
		}
		if v.PackageSource != "" && st.PackageSource == "" {
			st.PackageSource = v.PackageSource
		}
		if v.PackageCondition != "" && st.PackageCondition == "" {
			st.PackageCondition = v.PackageCondition
		}
		if v.CVSS > st.MaxCVSS {
			st.MaxCVSS = v.CVSS
			st.TopCVEID = v.CVEID
		}
		if st.TopCVEID == "" {
			st.TopCVEID = v.CVEID
		}
		if c := NormalizeCVSSImpact(v.ConfidentialityImpact); c != "" {
			st.HasCVSSImpact = true
			st.ConfLevel = MaxImpactLevel(st.ConfLevel, c)
		}
		if i := NormalizeCVSSImpact(v.IntegrityImpact); i != "" {
			st.HasCVSSImpact = true
			st.IntegLevel = MaxImpactLevel(st.IntegLevel, i)
		}
		if av := NormalizeCVSSImpact(v.AvailabilityImpact); av != "" {
			st.HasCVSSImpact = true
			st.AvailLevel = MaxImpactLevel(st.AvailLevel, av)
		}
		sev := strings.TrimSpace(v.Severity)
		if sev == "" {
			if v.CVSS >= 9.0 {
				sev = "Critical"
			} else if v.CVSS >= 7.0 {
				sev = "High"
			} else if v.CVSS > 0 {
				sev = "Medium"
			} else {
				sev = "Unknown"
			}
		} else {
			sev = strings.ToUpper(sev[:1]) + strings.ToLower(sev[1:])
		}
		sevCounts[sev]++
	}
	if st.MaxCVSS > 0 {
		for _, v := range batch.VulnDetails {
			if v.CVSS == st.MaxCVSS {
				st.TopScoreTieCount++
			}
		}
	}
	if st.TopCVEID == "" && len(batch.CVEs) > 0 {
		st.TopCVEID = batch.CVEs[0]
	}

	if len(sevCounts) > 0 {
		order := []string{"Critical", "High", "Medium", "Low", "Unknown"}
		var parts []string
		for _, k := range order {
			if c := sevCounts[k]; c > 0 {
				parts = append(parts, fmt.Sprintf("%s %d", k, c))
			}
		}
		for k, c := range sevCounts {
			known := false
			for _, okKey := range order {
				if k == okKey {
					known = true
					break
				}
			}
			if !known && c > 0 {
				parts = append(parts, fmt.Sprintf("%s %d", k, c))
			}
		}
		st.SeverityBreakdown = strings.Join(parts, ", ")
	}
	return st
}

func formatAuthEventCounts(counts map[string]int) string {
	type kv struct {
		k string
		v int
	}
	var list []kv
	for k, v := range counts {
		list = append(list, kv{k: k, v: v})
	}
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].v != list[j].v {
			return list[i].v > list[j].v
		}
		return list[i].k < list[j].k
	})
	parts := make([]string, 0, len(list))
	for _, it := range list {
		parts = append(parts, fmt.Sprintf("%s (%dx)", it.k, it.v))
	}
	return strings.Join(parts, ", ")
}

func escapeTableCellMD(v string) string {
	s := strings.ReplaceAll(strings.TrimSpace(v), "|", "\\|")
	s = strings.ReplaceAll(s, "\r\n", "<br>")
	s = strings.ReplaceAll(s, "\n", "<br>")
	return s
}

func netipOK(ip string) bool {
	_, err := netip.ParseAddr(strings.TrimSpace(ip))
	return err == nil
}

func sliceCap(s []string, n int) []string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func sliceCapMap(s []map[string]any, n int) []map[string]any {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func maxIntVal(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func parseSimpleJSONMap(raw string) (map[string]any, bool) {
	var m map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &m); err == nil && m != nil {
		return m, true
	}
	return nil, false
}

func terStr(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}
