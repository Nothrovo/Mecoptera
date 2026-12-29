package pipeline

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// ParsedVuln captures normalized CVE metadata from Wazuh vulnerability-detector alerts.
type ParsedVuln struct {
	CVEID                 string  `json:"cveId"`
	CVSS                  float64 `json:"cvss"`
	Severity              string  `json:"severity"`
	PackageName           string  `json:"packageName"`
	PackageVer            string  `json:"packageVersion"`
	PackageSource         string  `json:"packageSource,omitempty"`
	PackageCondition      string  `json:"packageCondition,omitempty"`
	Status                string  `json:"status,omitempty"`
	CWE                   string  `json:"cwe,omitempty"`
	Vector                string  `json:"attackVector"`
	Title                 string  `json:"title"`
	Rationale             string  `json:"rationale,omitempty"`
	VectorString          string  `json:"vectorString,omitempty"`
	ConfidentialityImpact string  `json:"confidentialityImpact,omitempty"`
	IntegrityImpact       string  `json:"integrityImpact,omitempty"`
	AvailabilityImpact    string  `json:"availabilityImpact,omitempty"`
	OccurrenceCount       int     `json:"occurrenceCount,omitempty"`
}

// ParsedAlert holds normalized fields extracted from a single Wazuh / OpenSearch alert event.
type ParsedAlert struct {
	ID                string         `json:"id"`
	Timestamp         string         `json:"timestamp"`
	RuleID            string         `json:"ruleId"`
	RuleLevel         int            `json:"ruleLevel"`
	RuleDescription   string         `json:"ruleDescription"`
	RuleGroups        []string       `json:"ruleGroups"`
	DecoderName       string         `json:"decoderName,omitempty"`
	MitreIDs          []string       `json:"mitreIds,omitempty"`
	MitreTechniques   []string       `json:"mitreTechniques,omitempty"`
	MitreTactics      []string       `json:"mitreTactics,omitempty"`
	AgentName         string         `json:"agentName"`
	AgentIP           string         `json:"agentIp"`
	PredecoderHost    string         `json:"predecoderHost"`
	ManagerName       string         `json:"managerName"`
	Location          string         `json:"location"`
	SrcIP             string         `json:"srcIp"`
	SrcPort           string         `json:"srcPort"`
	DstIP             string         `json:"dstIp,omitempty"`
	DstPort           string         `json:"dstPort,omitempty"`
	SrcUser           string         `json:"srcUser,omitempty"`
	HTTPMethod        string         `json:"httpMethod"`
	Endpoint          string         `json:"endpoint"`
	HTTPStatus        int            `json:"httpStatus"`
	UserAgent         string         `json:"userAgent"`
	Payload           string         `json:"payload,omitempty"`
	FullLog           string         `json:"fullLog"`
	PreviousOutput    string         `json:"previousOutput,omitempty"`
	CVEs              []string       `json:"cves"`
	PackageName       string         `json:"packageName,omitempty"`
	PackageVersion    string         `json:"packageVersion,omitempty"`
	PackageSource     string         `json:"packageSource,omitempty"`
	PackageCondition  string         `json:"packageCondition,omitempty"`
	CVSS              float64        `json:"cvss,omitempty"`
	VulnSeverity      string         `json:"vulnSeverity,omitempty"`
	VulnTitle         string         `json:"vulnTitle,omitempty"`
	VulnVector        string         `json:"vulnVector,omitempty"`
	VulnStatus        string         `json:"vulnStatus,omitempty"`
	VulnCWE           string         `json:"vulnCwe,omitempty"`
	VulnRationale     string         `json:"vulnRationale,omitempty"`
	CVSSVectorString  string         `json:"cvssVectorString,omitempty"`
	CVSSConf          string         `json:"cvssConf,omitempty"`
	CVSSInteg         string         `json:"cvssInteg,omitempty"`
	CVSSAvail         string         `json:"cvssAvail,omitempty"`
	HasStructuredVuln bool           `json:"hasStructuredVuln,omitempty"`
	RawMap            map[string]any `json:"-"`
}

// HAProxyClient holds parsed identity and HTTP fields from an HAProxy log line.
type HAProxyClient struct {
	SrcIP      string
	SrcPort    string
	HTTPStatus int
	Method     string
	Endpoint   string
}

// BatchParseResult summarizes parsed, deduplicated alerts and extracted indicators.
type BatchParseResult struct {
	Alerts            []ParsedAlert     `json:"alerts"`
	Primary           ParsedAlert       `json:"primary"`
	TotalInput        int               `json:"totalInput"`
	ReportedTotalHits int               `json:"reportedTotalHits,omitempty"`
	TotalHitsRelation string            `json:"totalHitsRelation,omitempty"`
	UniqueCount       int               `json:"uniqueCount"`
	DuplicateDropped  int               `json:"duplicateDropped"`
	SourceIPs        []string          `json:"sourceIps"`
	SourceIPCounts   map[string]int    `json:"sourceIpCounts,omitempty"`
	TargetIPs        []string          `json:"targetIps,omitempty"`
	SrcPorts         []string          `json:"srcPorts,omitempty"`
	DstPorts         []string          `json:"dstPorts,omitempty"`
	SrcUsers         []string          `json:"srcUsers,omitempty"`
	Endpoints        []string          `json:"endpoints"`
	HTTPMethods      []string          `json:"httpMethods,omitempty"`
	HTTPStatusCounts map[int]int       `json:"httpStatusCounts,omitempty"`
	UserAgents       []string          `json:"userAgents,omitempty"`
	Payloads         []string          `json:"payloads,omitempty"`
	RuleIDs          []string          `json:"ruleIds"`
	RuleDescriptions []string          `json:"ruleDescriptions,omitempty"`
	RuleGroups       []string          `json:"ruleGroups,omitempty"`
	MaxRuleLevel     int               `json:"maxRuleLevel,omitempty"`
	MitreIDs         []string          `json:"mitreIds,omitempty"`
	MitreTechniques  []string          `json:"mitreTechniques,omitempty"`
	MitreTactics     []string          `json:"mitreTactics,omitempty"`
	CVEs             []string          `json:"cves"`
	VulnDetails      []ParsedVuln      `json:"vulnDetails,omitempty"`
	FileHashes       []string          `json:"fileHashes,omitempty"`
	AffectedAgents   []string          `json:"affectedAgents"`
	AffectedAgentIPs map[string]string `json:"affectedAgentIps,omitempty"`
	LogSources       []string          `json:"logSources,omitempty"`
	FirstTimestamp   string            `json:"firstTimestamp,omitempty"`
	LastTimestamp    string            `json:"lastTimestamp,omitempty"`
}

var (
	haproxyRe      = regexp.MustCompile(`(?i)haproxy\[\d+\]:\s*(?:\[([0-9a-fA-F:.]+)\]|((?:\d{1,3}\.){3}\d{1,3})):(\d{1,5})\s+\[[^\]]+\]\s+\S+\s+\S+\s+\S+\s+(\d{3})\s+\d+\s+.*?"([A-Z]+)\s+([^"\s]+)`)
	combinedHTTPRe = regexp.MustCompile(`"(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+([^"\s]+)\s+HTTP/[^"]+"\s+(\d{3})\s+\d+(?:\s+"[^"]*"\s+"([^"]*)")?`)
	cveRe          = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,7}\b`)
	uaHeaderRe     = regexp.MustCompile(`(?i)user-agent[:=]\s*([^\r\n"]+)`)
	sshUserRe      = regexp.MustCompile(`(?i)(?:invalid user|for (?:invalid user )?)\s*([A-Za-z0-9._@-]+)\s+from\b`)
	authUserRes    = []*regexp.Regexp{
		regexp.MustCompile(`(?i)invalid user\s+([^\s\]\[]+?)(?:\s+from|\s+port|$)`),
		regexp.MustCompile(`(?i)Failed\s+(?:password|none)\s+for\s+(?:invalid user\s+)?([^\s\]\[]+?)\s+from`),
		regexp.MustCompile(`(?i)(?:Accepted\s+(?:password|publickey)|session opened)\s+for\s+([^\s\]\[]+?)(?:\s+from|\s+by|$)`),
		regexp.MustCompile(`(?i)(?:authenticating|invalid)\s+user\s+([^\s\]\[]+?)\s+(?:\d{1,3}\.|from)`),
		regexp.MustCompile(`(?i)\b(?:user|username|ruser|sasl_username)=["']?([^\s;,"'<>=]+)`),
		regexp.MustCompile(`(?i)\b(?:user|username|ruser|sasl_username):\s*["']?([^\s;,"'<>=]+)`),
		regexp.MustCompile(`(?i)\buser\s+['"]([^'"]+)['"]`),
	}
	authNoiseUserRe  = regexp.MustCompile(`(?i)^(?:from|port|ssh2|preauth|invalid|unknown|-)$`)
	fallbackLogIPRes = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\bfrom\s+(\d{1,3}(?:\.\d{1,3}){3})(?:\s+port\s+(\d{1,5}))?`),
		regexp.MustCompile(`(?i)\b(?:invalid|authenticating)?\s*user\s+\S+\s+(\d{1,3}(?:\.\d{1,3}){3})(?:\s+port\s+(\d{1,5}))?`),
		regexp.MustCompile(`(?i)\brhost=(\d{1,3}(?:\.\d{1,3}){3})\b`),
		regexp.MustCompile(`(?i)\b(\d{1,3}(?:\.\d{1,3}){3})\s+port\s+(\d{1,5})\b`),
	}
	httpStatus3DigitRe = regexp.MustCompile(`^[1-5]\d\d$`)
	cvssMetricRe       = map[string]*regexp.Regexp{
		"C": regexp.MustCompile(`(?i)(?:^|/)C:([HLN])(?:/|$)`),
		"I": regexp.MustCompile(`(?i)(?:^|/)I:([HLN])(?:/|$)`),
		"A": regexp.MustCompile(`(?i)(?:^|/)A:([HLN])(?:/|$)`),
	}
	sshPortRe = regexp.MustCompile(`(?i)\bport\s+(\d{1,5})\b`)
	hexHashRe = regexp.MustCompile(`^[0-9a-fA-F]{32,64}$`)
)

// ParseHAProxyClient extracts client IP (IPv4 or bracketed IPv6), port, status, method, and endpoint.
func ParseHAProxyClient(rawLog string) *HAProxyClient {
	m := haproxyRe.FindStringSubmatch(rawLog)
	if len(m) != 7 {
		return nil
	}
	ipRaw := strings.TrimSpace(m[1])
	if ipRaw == "" {
		ipRaw = strings.TrimSpace(m[2])
	}
	addr, err := netip.ParseAddr(ipRaw)
	if err != nil {
		return nil
	}
	status, _ := strconv.Atoi(m[4])
	return &HAProxyClient{
		SrcIP:      addr.String(),
		SrcPort:    m[3],
		HTTPStatus: status,
		Method:     strings.ToUpper(m[5]),
		Endpoint:   m[6],
	}
}

// EffectiveTotalEvents returns the Wazuh/OpenSearch reported total hits when larger than the pulled sample count.
func (b BatchParseResult) EffectiveTotalEvents() int {
	if b.ReportedTotalHits > b.TotalInput {
		return b.ReportedTotalHits
	}
	return b.TotalInput
}

// FormatTotalEvents formats EffectiveTotalEvents as a clean numeric string (with '+' suffix when relation is 'gte').
func (b BatchParseResult) FormatTotalEvents() string {
	n := b.EffectiveTotalEvents()
	if b.ReportedTotalHits > b.TotalInput && strings.EqualFold(strings.TrimSpace(b.TotalHitsRelation), "gte") {
		return strconv.Itoa(n) + "+"
	}
	return strconv.Itoa(n)
}

// ParseRawAlerts parses single JSON, JSON arrays, OpenSearch hits.hits, or NDJSON/sequential objects.
func ParseRawAlerts(raw string) (BatchParseResult, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return BatchParseResult{}, errors.New("raw alert payload is empty")
	}

	extracted, err := extractRawObjects(trimmed)
	if err != nil {
		return BatchParseResult{}, err
	}
	rawObjects := extracted.Objects
	if len(rawObjects) == 0 {
		return BatchParseResult{}, errors.New("no valid alert objects found in payload")
	}

	seenAlerts := make(map[string]struct{}, len(rawObjects))
	alerts := make([]ParsedAlert, 0, len(rawObjects))
	ipSet := map[string]struct{}{}
	targetIPSet := map[string]struct{}{}
	srcPortSet := map[string]struct{}{}
	dstPortSet := map[string]struct{}{}
	srcUserSet := map[string]struct{}{}
	endpointSet := map[string]struct{}{}
	methodSet := map[string]struct{}{}
	uaSet := map[string]struct{}{}
	ruleSet := map[string]struct{}{}
	ruleDescSet := map[string]struct{}{}
	ruleGroupSet := map[string]struct{}{}
	payloadSet := map[string]struct{}{}
	mitreIDSet := map[string]struct{}{}
	mitreTechSet := map[string]struct{}{}
	mitreTacticSet := map[string]struct{}{}
	cveSet := map[string]struct{}{}
	vulnMap := map[string]ParsedVuln{}
	hashSet := map[string]struct{}{}
	agentSet := map[string]struct{}{}
	logSourceSet := map[string]struct{}{}

	res := BatchParseResult{
		TotalInput:        len(rawObjects),
		ReportedTotalHits: extracted.ReportedTotalHits,
		TotalHitsRelation: extracted.TotalHitsRelation,
		SourceIPCounts:    map[string]int{},
		HTTPStatusCounts:  map[int]int{},
		AffectedAgentIPs:  map[string]string{},
	}

	appendUnique := func(dst *[]string, seen map[string]struct{}, val string) {
		v := strings.TrimSpace(val)
		if v == "" {
			return
		}
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			*dst = append(*dst, v)
		}
	}

	for _, obj := range rawObjects {
		p := normalizeSingleAlert(obj)
		if sip := strings.TrimSpace(p.SrcIP); sip != "" {
			res.SourceIPCounts[sip]++
		}
		sig := alertSignature(p)
		if _, dup := seenAlerts[sig]; dup {
			res.DuplicateDropped++
			continue
		}
		seenAlerts[sig] = struct{}{}
		alerts = append(alerts, p)

		if p.RuleLevel > res.MaxRuleLevel {
			res.MaxRuleLevel = p.RuleLevel
		}
		if p.Timestamp != "" {
			if res.FirstTimestamp == "" || p.Timestamp < res.FirstTimestamp {
				res.FirstTimestamp = p.Timestamp
			}
			if res.LastTimestamp == "" || p.Timestamp > res.LastTimestamp {
				res.LastTimestamp = p.Timestamp
			}
		}
		appendUnique(&res.SourceIPs, ipSet, p.SrcIP)
		appendUnique(&res.TargetIPs, targetIPSet, p.DstIP)
		appendUnique(&res.TargetIPs, targetIPSet, p.AgentIP)
		appendUnique(&res.SrcPorts, srcPortSet, p.SrcPort)
		appendUnique(&res.DstPorts, dstPortSet, p.DstPort)
		appendUnique(&res.SrcUsers, srcUserSet, p.SrcUser)
		appendUnique(&res.Endpoints, endpointSet, p.Endpoint)
		appendUnique(&res.HTTPMethods, methodSet, p.HTTPMethod)
		if p.HTTPStatus > 0 {
			res.HTTPStatusCounts[p.HTTPStatus]++
		}
		appendUnique(&res.UserAgents, uaSet, p.UserAgent)
		if p.Payload != "" {
			for _, part := range strings.Split(p.Payload, "; ") {
				appendUnique(&res.Payloads, payloadSet, part)
			}
		}
		appendUnique(&res.RuleIDs, ruleSet, p.RuleID)
		appendUnique(&res.RuleDescriptions, ruleDescSet, p.RuleDescription)
		for _, g := range p.RuleGroups {
			appendUnique(&res.RuleGroups, ruleGroupSet, g)
		}
		for _, m := range p.MitreIDs {
			appendUnique(&res.MitreIDs, mitreIDSet, m)
		}
		for _, m := range p.MitreTechniques {
			appendUnique(&res.MitreTechniques, mitreTechSet, m)
		}
		for _, m := range p.MitreTactics {
			appendUnique(&res.MitreTactics, mitreTacticSet, m)
		}
		for _, cve := range p.CVEs {
			appendUnique(&res.CVEs, cveSet, cve)
			prev, exists := vulnMap[cve]
			occ := prev.OccurrenceCount + 1
			if !exists || p.CVSS > prev.CVSS {
				vulnMap[cve] = ParsedVuln{
					CVEID:                 cve,
					CVSS:                  p.CVSS,
					Severity:              nonEmptyStr(p.VulnSeverity, prev.Severity),
					PackageName:           nonEmptyStr(p.PackageName, prev.PackageName),
					PackageVer:            nonEmptyStr(p.PackageVersion, prev.PackageVer),
					PackageSource:         nonEmptyStr(p.PackageSource, prev.PackageSource),
					PackageCondition:      nonEmptyStr(p.PackageCondition, prev.PackageCondition),
					Status:                nonEmptyStr(p.VulnStatus, prev.Status),
					CWE:                   nonEmptyStr(p.VulnCWE, prev.CWE),
					Vector:                nonEmptyStr(p.VulnVector, prev.Vector),
					Title:                 nonEmptyStr(p.VulnTitle, prev.Title),
					Rationale:             nonEmptyStr(p.VulnRationale, prev.Rationale),
					VectorString:          nonEmptyStr(p.CVSSVectorString, prev.VectorString),
					ConfidentialityImpact: nonEmptyStr(p.CVSSConf, prev.ConfidentialityImpact),
					IntegrityImpact:       nonEmptyStr(p.CVSSInteg, prev.IntegrityImpact),
					AvailabilityImpact:    nonEmptyStr(p.CVSSAvail, prev.AvailabilityImpact),
					OccurrenceCount:       occ,
				}
			} else {
				prev.OccurrenceCount = occ
				if prev.Status == "" && p.VulnStatus != "" {
					prev.Status = p.VulnStatus
				}
				if prev.CWE == "" && p.VulnCWE != "" {
					prev.CWE = p.VulnCWE
				}
				if prev.Rationale == "" && p.VulnRationale != "" {
					prev.Rationale = p.VulnRationale
				}
				if prev.PackageSource == "" && p.PackageSource != "" {
					prev.PackageSource = p.PackageSource
				}
				if prev.PackageCondition == "" && p.PackageCondition != "" {
					prev.PackageCondition = p.PackageCondition
				}
				if prev.ConfidentialityImpact == "" && p.CVSSConf != "" {
					prev.ConfidentialityImpact = p.CVSSConf
				}
				if prev.IntegrityImpact == "" && p.CVSSInteg != "" {
					prev.IntegrityImpact = p.CVSSInteg
				}
				if prev.AvailabilityImpact == "" && p.CVSSAvail != "" {
					prev.AvailabilityImpact = p.CVSSAvail
				}
				vulnMap[cve] = prev
			}
		}
		if p.AgentName != "" {
			appendUnique(&res.AffectedAgents, agentSet, p.AgentName)
			if p.AgentIP != "" {
				res.AffectedAgentIPs[p.AgentName] = p.AgentIP
			}
		}
		appendUnique(&res.LogSources, logSourceSet, p.Location)
		for _, h := range extractAlertHashes(obj) {
			appendUnique(&res.FileHashes, hashSet, h)
		}
	}

	if len(alerts) == 0 {
		return BatchParseResult{}, errors.New("all alerts filtered out")
	}

	if len(vulnMap) > 0 {
		res.VulnDetails = make([]ParsedVuln, 0, len(vulnMap))
		for _, v := range vulnMap {
			res.VulnDetails = append(res.VulnDetails, v)
		}
		sort.SliceStable(res.VulnDetails, func(i, j int) bool {
			if res.VulnDetails[i].CVSS != res.VulnDetails[j].CVSS {
				return res.VulnDetails[i].CVSS > res.VulnDetails[j].CVSS
			}
			return res.VulnDetails[i].CVEID < res.VulnDetails[j].CVEID
		})
	}

	res.Alerts = alerts
	res.Primary = alerts[0]
	res.UniqueCount = len(alerts)
	return res, nil
}

type rawExtractResult struct {
	Objects           []map[string]any
	ReportedTotalHits int
	TotalHitsRelation string
}

func (r *rawExtractResult) merge(other rawExtractResult) {
	r.Objects = append(r.Objects, other.Objects...)
	if other.ReportedTotalHits > 0 {
		r.ReportedTotalHits += other.ReportedTotalHits
	}
	if strings.EqualFold(other.TotalHitsRelation, "gte") {
		r.TotalHitsRelation = "gte"
	} else if r.TotalHitsRelation == "" && other.TotalHitsRelation != "" {
		r.TotalHitsRelation = other.TotalHitsRelation
	}
}

func escapeControlCharsInJSONStrings(raw string) (string, bool) {
	var b strings.Builder
	b.Grow(len(raw))
	inString := false
	escaped := false
	changed := false

	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			b.WriteByte(c)
			continue
		}
		if escaped {
			escaped = false
			b.WriteByte(c)
			continue
		}
		if c == '\\' {
			escaped = true
			b.WriteByte(c)
			continue
		}
		if c == '"' {
			inString = false
			b.WriteByte(c)
			continue
		}
		if c < 0x20 {
			changed = true
			switch c {
			case '\n':
				b.WriteString(`\n`)
			case '\r':
				b.WriteString(`\r`)
			case '\t':
				b.WriteString(`\t`)
			case '\b':
				b.WriteString(`\b`)
			case '\f':
				b.WriteString(`\f`)
			default:
				fmt.Fprintf(&b, `\u%04x`, c)
			}
			continue
		}
		b.WriteByte(c)
	}
	if !changed {
		return raw, false
	}
	return b.String(), true
}

func extractRawObjects(trimmed string) (rawExtractResult, error) {
	trimmed = strings.TrimSpace(strings.TrimPrefix(trimmed, "\ufeff"))

	// 1. Try single JSON value (object, array, or OpenSearch wrapper)
	var single any
	firstErr := json.Unmarshal([]byte(trimmed), &single)
	if firstErr == nil {
		return unwrapJSONValue(single), nil
	}

	// 1b. Retry after escaping raw unescaped control chars (< 0x20) inside JSON string literals
	candidate := trimmed
	if sanitized, changed := escapeControlCharsInJSONStrings(trimmed); changed {
		candidate = sanitized
		if err := json.Unmarshal([]byte(sanitized), &single); err == nil {
			return unwrapJSONValue(single), nil
		}
	}

	// 2. Sequential / NDJSON stream decoder + line-by-line salvage if corrupt lines exist in middle
	dec := json.NewDecoder(strings.NewReader(candidate))
	var out rawExtractResult
	streamOK := true
	for dec.More() {
		var val any
		if err := dec.Decode(&val); err != nil {
			streamOK = false
			break
		}
		out.merge(unwrapJSONValue(val))
	}
	if !streamOK || len(out.Objects) == 0 {
		var salvaged rawExtractResult
		for _, line := range strings.Split(candidate, "\n") {
			lt := strings.TrimSpace(line)
			if lt == "" || (!strings.HasPrefix(lt, "{") && !strings.HasPrefix(lt, "[")) {
				continue
			}
			var val any
			if err := json.Unmarshal([]byte(lt), &val); err == nil {
				salvaged.merge(unwrapJSONValue(val))
			}
		}
		if len(salvaged.Objects) > len(out.Objects) {
			out = salvaged
		}
	}
	if len(out.Objects) > 0 {
		return out, nil
	}
	if firstErr != nil {
		return rawExtractResult{}, fmt.Errorf("invalid alert JSON payload: %w", firstErr)
	}
	return rawExtractResult{}, fmt.Errorf("invalid alert JSON payload")
}

func parseOpenSearchHitsTotal(raw any) (int, string) {
	switch tv := raw.(type) {
	case float64:
		return int(tv), "eq"
	case int:
		return tv, "eq"
	case int64:
		return int(tv), "eq"
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(tv)); err == nil && n > 0 {
			return n, "eq"
		}
	case map[string]any:
		val := intVal(tv, "value")
		rel := strings.ToLower(strVal(tv, "relation"))
		if rel == "" {
			rel = "eq"
		}
		return val, rel
	}
	return 0, ""
}

func unwrapJSONValue(val any) rawExtractResult {
	switch tv := val.(type) {
	case []any:
		var out rawExtractResult
		for _, item := range tv {
			out.merge(unwrapJSONValue(item))
		}
		return out
	case map[string]any:
		// OpenSearch { hits: { total: 42083 | {value: 42083, relation: "eq"|"gte"}, hits: [...] } }
		if hitsWrap, ok := tv["hits"].(map[string]any); ok {
			if hitList, ok := hitsWrap["hits"].([]any); ok {
				var out rawExtractResult
				if tot, rel := parseOpenSearchHitsTotal(hitsWrap["total"]); tot > 0 {
					out.ReportedTotalHits = tot
					out.TotalHitsRelation = rel
				}
				for _, h := range hitList {
					hm, ok := h.(map[string]any)
					if !ok {
						continue
					}
					doc := unwrapOpenSearchHit(hm)
					if doc != nil {
						out.Objects = append(out.Objects, doc)
					}
				}
				return out
			}
		}
		return rawExtractResult{Objects: []map[string]any{unwrapOpenSearchHit(tv)}}
	default:
		return rawExtractResult{}
	}
}

func unwrapOpenSearchHit(m map[string]any) map[string]any {
	src, hasSrc := m["_source"].(map[string]any)
	if !hasSrc {
		return m
	}
	cloned := make(map[string]any, len(src)+1)
	for k, v := range src {
		cloned[k] = v
	}
	if id, ok := m["_id"].(string); ok && strings.TrimSpace(id) != "" {
		if _, exists := cloned["_id"]; !exists {
			cloned["_id"] = id
		}
	}
	return cloned
}

func normalizeSingleAlert(m map[string]any) ParsedAlert {
	dataMap := mapVal(m, "data")
	ruleMap := mapVal(m, "rule")
	agentMap := mapVal(m, "agent")
	hostMap := mapVal(m, "host")
	sourceMap := mapVal(m, "source")
	destMap := mapVal(m, "destination")
	predecMap := mapVal(m, "predecoder")
	mgrMap := mapVal(m, "manager")
	decoderMap := mapVal(m, "decoder")
	decoderName := firstNonEmpty(strVal(decoderMap, "name"), strVal(m, "decoder"))

	vulMap := mapVal(dataMap, "vulnerability")
	topVulMap := mapVal(m, "vulnerability")
	if vulMap == nil {
		vulMap = topVulMap
	}
	pkgMap := mapVal(vulMap, "package")
	if pkgMap == nil {
		pkgMap = mapVal(topVulMap, "package")
	}

	fullLog := firstNonEmpty(strVal(m, "full_log"), strVal(m, "fullLog"), strVal(dataMap, "full_log"))
	previousOutput := firstNonEmpty(strVal(m, "previous_output"), strVal(m, "previousOutput"))
	// Strip previous_output section if present so HAProxy canonical IP comes only from current event
	currentLogEvidence := fullLog
	if idx := strings.Index(strings.ToLower(fullLog), "previous output:"); idx > 0 {
		currentLogEvidence = fullLog[:idx]
	}

	haproxy := ParseHAProxyClient(currentLogEvidence)

	structuredIP := firstNonEmpty(
		strVal(dataMap, "srcip"),
		strVal(dataMap, "src_ip"),
		strVal(sourceMap, "ip"),
		strVal(m, "srcip"),
		strVal(m, "src_ip"),
	)
	srcIP := ""
	fallbackLogPort := ""
	if addr, err := netip.ParseAddr(strings.TrimSpace(structuredIP)); err == nil {
		srcIP = addr.String()
	} else if haproxy != nil {
		srcIP = haproxy.SrcIP
	} else {
		for _, re := range fallbackLogIPRes {
			if lm := re.FindStringSubmatch(currentLogEvidence); len(lm) >= 2 {
				if addr, err := netip.ParseAddr(strings.TrimSpace(lm[1])); err == nil {
					srcIP = addr.String()
					if len(lm) >= 3 && strings.TrimSpace(lm[2]) != "" {
						fallbackLogPort = strings.TrimSpace(lm[2])
					}
					break
				}
			}
		}
	}

	srcPort := firstNonEmpty(strVal(dataMap, "srcport"), strVal(dataMap, "src_port"), strVal(sourceMap, "port"), strVal(m, "srcport"))
	if srcPort == "" && haproxy != nil {
		srcPort = haproxy.SrcPort
	}
	if srcPort == "" {
		srcPort = fallbackLogPort
	}
	if srcPort == "" {
		if pm := sshPortRe.FindStringSubmatch(currentLogEvidence); len(pm) == 2 {
			srcPort = pm[1]
		}
	}
	dstIP := firstNonEmpty(strVal(dataMap, "dstip"), strVal(dataMap, "dst_ip"), strVal(destMap, "ip"), strVal(agentMap, "ip"))
	dstPort := firstNonEmpty(strVal(dataMap, "dstport"), strVal(dataMap, "dst_port"), strVal(destMap, "port"), strVal(m, "dstport"), strVal(m, "dst_port"))
	srcUser := firstNonEmpty(strVal(dataMap, "srcuser"), strVal(dataMap, "dstuser"), strVal(dataMap, "user"), strVal(m, "srcuser"))
	if srcUser == "" {
		if um := sshUserRe.FindStringSubmatch(currentLogEvidence); len(um) == 2 {
			srcUser = strings.TrimSpace(um[1])
		}
	}
	if srcUser == "" {
		for _, re := range authUserRes {
			if um := re.FindStringSubmatch(currentLogEvidence); len(um) == 2 {
				cand := strings.TrimSpace(um[1])
				if cand != "" && !authNoiseUserRe.MatchString(cand) {
					srcUser = cand
					break
				}
			}
		}
	}
	if authNoiseUserRe.MatchString(srcUser) {
		srcUser = ""
	}

	mitreMap := mapVal(ruleMap, "mitre")
	mitreIDs := strSliceVal(mitreMap, "id")
	mitreTechs := strSliceVal(mitreMap, "technique")
	mitreTactics := strSliceVal(mitreMap, "tactic")

	pkgName := firstNonEmpty(strVal(pkgMap, "name"), strVal(vulMap, "package_name"))
	pkgVer := firstNonEmpty(strVal(pkgMap, "version"), strVal(vulMap, "package_version"))
	pkgSource := firstNonEmpty(strVal(pkgMap, "source"), strVal(vulMap, "package_source"))
	pkgCond := firstNonEmpty(strVal(pkgMap, "condition"), strVal(vulMap, "package_condition"))
	cvssMap := mapVal(vulMap, "cvss")
	cvss3Map := mapVal(cvssMap, "cvss3")
	cvssScore := floatVal(cvss3Map, "base_score")
	if cvssScore == 0 {
		cvssScore = floatVal(mapVal(vulMap, "score"), "base")
	}
	if cvssScore == 0 {
		cvssScore = floatVal(vulMap, "cvss")
	}
	vulnSev := firstNonEmpty(strVal(vulMap, "severity"), strVal(topVulMap, "severity"))
	vulnRationale := firstNonEmpty(strVal(vulMap, "rationale"), strVal(topVulMap, "rationale"))
	vulnTitle := firstNonEmpty(strVal(vulMap, "title"), vulnRationale, strVal(topVulMap, "description"))
	vulnStatus := firstNonEmpty(strVal(vulMap, "status"), strVal(vulMap, "state"), strVal(topVulMap, "status"), strVal(topVulMap, "state"))
	cweMap := mapVal(vulMap, "cwe")
	vulnCWE := firstNonEmpty(strVal(vulMap, "cwe_reference"), strVal(cweMap, "id"), strVal(vulMap, "cwe"))

	vectorMap := mapVal(cvss3Map, "vector")
	vectorStr := firstNonEmpty(strVal(cvss3Map, "vector"), strVal(cvss3Map, "vector_string"), strVal(cvss3Map, "vectorString"))
	vulnVec := firstNonEmpty(
		strVal(vectorMap, "attack_vector"),
		strVal(vulMap, "attack_vector"),
	)
	cvssConf := firstNonEmpty(strVal(vectorMap, "confidentiality_impact"), strVal(vectorMap, "confidentialityImpact"), strVal(vectorMap, "confidentiality"))
	cvssInteg := firstNonEmpty(strVal(vectorMap, "integrity_impact"), strVal(vectorMap, "integrityImpact"), strVal(vectorMap, "integrity"))
	cvssAvail := firstNonEmpty(strVal(vectorMap, "availability_impact"), strVal(vectorMap, "availabilityImpact"), strVal(vectorMap, "availability"))
	if vectorStr != "" {
		if cvssConf == "" {
			if cm := cvssMetricRe["C"].FindStringSubmatch(vectorStr); len(cm) == 2 {
				cvssConf = strings.ToUpper(cm[1])
			}
		}
		if cvssInteg == "" {
			if im := cvssMetricRe["I"].FindStringSubmatch(vectorStr); len(im) == 2 {
				cvssInteg = strings.ToUpper(im[1])
			}
		}
		if cvssAvail == "" {
			if am := cvssMetricRe["A"].FindStringSubmatch(vectorStr); len(am) == 2 {
				cvssAvail = strings.ToUpper(am[1])
			}
		}
	}
	structuredCVE := firstNonEmpty(strVal(vulMap, "cve"), strVal(vulMap, "cve_id"), strVal(topVulMap, "cve"), strVal(topVulMap, "id"))
	hasStructuredVuln := structuredCVE != "" && cveRe.MatchString(structuredCVE)

	method := firstNonEmpty(strVal(dataMap, "protocol"), strVal(m, "method"))
	endpoint := firstNonEmpty(strVal(dataMap, "url"), strVal(dataMap, "uri"), strVal(m, "url"))
	httpStatus := intVal(dataMap, "status")
	if httpStatus == 0 {
		httpStatus = intVal(dataMap, "response")
	}
	if httpStatus == 0 {
		httpStatus = intVal(dataMap, "http_status_code")
	}
	if httpStatus == 0 {
		if idStr := strVal(dataMap, "id"); httpStatus3DigitRe.MatchString(idStr) {
			httpStatus, _ = strconv.Atoi(idStr)
		}
	}
	userAgent := firstNonEmpty(
		strVal(dataMap, "userAgent"),
		strVal(dataMap, "http_user_agent"),
		strVal(dataMap, "user_agent"),
		strVal(m, "userAgent"),
	)

	if mHTTP := combinedHTTPRe.FindStringSubmatch(currentLogEvidence); len(mHTTP) == 5 {
		if method == "" {
			method = mHTTP[1]
		}
		if endpoint == "" {
			endpoint = mHTTP[2]
		}
		if httpStatus == 0 {
			httpStatus, _ = strconv.Atoi(mHTTP[3])
		}
		if userAgent == "" && strings.TrimSpace(mHTTP[4]) != "" {
			userAgent = strings.TrimSpace(mHTTP[4])
		}
	}
	if haproxy != nil {
		if method == "" {
			method = haproxy.Method
		}
		if endpoint == "" {
			endpoint = haproxy.Endpoint
		}
		if httpStatus == 0 {
			httpStatus = haproxy.HTTPStatus
		}
	}
	if userAgent == "" {
		if uam := uaHeaderRe.FindStringSubmatch(currentLogEvidence); len(uam) == 2 {
			userAgent = strings.TrimSpace(uam[1])
		}
	}

	// Collect CVEs
	cveSet := map[string]struct{}{}
	var cves []string
	for _, candidate := range []string{strVal(vulMap, "cve"), strVal(vulMap, "cve_id"), strVal(topVulMap, "cve"), strVal(topVulMap, "id"), strVal(ruleMap, "description"), fullLog} {
		for _, hit := range cveRe.FindAllString(candidate, -1) {
			up := strings.ToUpper(hit)
			if _, ok := cveSet[up]; !ok {
				cveSet[up] = struct{}{}
				cves = append(cves, up)
			}
		}
	}

	var groups []string
	if rawGroups, ok := ruleMap["groups"].([]any); ok {
		for _, g := range rawGroups {
			if gs, ok := g.(string); ok && strings.TrimSpace(gs) != "" {
				groups = append(groups, strings.TrimSpace(gs))
			}
		}
	}

	payloadList := extractAlertPayloads(m, dataMap, endpoint, currentLogEvidence)

	return ParsedAlert{
		ID:                firstNonEmpty(strVal(m, "_id"), strVal(m, "id")),
		Timestamp:         firstNonEmpty(strVal(m, "timestamp"), strVal(m, "@timestamp")),
		RuleID:            firstNonEmpty(strVal(ruleMap, "id"), strVal(m, "rule_id")),
		RuleLevel:         intVal(ruleMap, "level"),
		RuleDescription:   firstNonEmpty(strVal(ruleMap, "description"), strVal(m, "rule_description")),
		RuleGroups:        groups,
		DecoderName:       decoderName,
		MitreIDs:          mitreIDs,
		MitreTechniques:   mitreTechs,
		MitreTactics:      mitreTactics,
		AgentName:         firstNonEmpty(strVal(agentMap, "name"), strVal(m, "agent"), strVal(m, "agent_name"), strVal(hostMap, "name"), strVal(m, "hostname")),
		AgentIP:           strVal(agentMap, "ip"),
		PredecoderHost:    strVal(predecMap, "hostname"),
		ManagerName:       strVal(mgrMap, "name"),
		Location:          strVal(m, "location"),
		SrcIP:             srcIP,
		SrcPort:           srcPort,
		DstIP:             dstIP,
		DstPort:           dstPort,
		SrcUser:           srcUser,
		HTTPMethod:        method,
		Endpoint:          endpoint,
		HTTPStatus:        httpStatus,
		UserAgent:         userAgent,
		Payload:           strings.Join(payloadList, "; "),
		FullLog:           fullLog,
		PreviousOutput:    previousOutput,
		CVEs:              cves,
		PackageName:       pkgName,
		PackageVersion:    pkgVer,
		PackageSource:     pkgSource,
		PackageCondition:  pkgCond,
		CVSS:              cvssScore,
		VulnSeverity:      vulnSev,
		VulnTitle:         vulnTitle,
		VulnVector:        vulnVec,
		VulnStatus:        vulnStatus,
		VulnCWE:           vulnCWE,
		VulnRationale:     vulnRationale,
		CVSSVectorString:  vectorStr,
		CVSSConf:          cvssConf,
		CVSSInteg:         cvssInteg,
		CVSSAvail:         cvssAvail,
		HasStructuredVuln: hasStructuredVuln,
		RawMap:            m,
	}
}

func alertSignature(p ParsedAlert) string {
	if p.ID != "" {
		return "id:" + p.ID
	}
	raw := strings.Join([]string{p.Timestamp, p.RuleID, p.AgentName, p.SrcIP, p.Endpoint, p.FullLog}, "|")
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func mapVal(m map[string]any, key string) map[string]any {
	if m == nil {
		return nil
	}
	v, _ := m[key].(map[string]any)
	return v
}

func strVal(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	switch v := m[key].(type) {
	case string:
		return strings.TrimSpace(v)
	case float64:
		return strconv.FormatInt(int64(v), 10)
	case int:
		return strconv.Itoa(v)
	default:
		return ""
	}
}

func intVal(m map[string]any, key string) int {
	if m == nil {
		return 0
	}
	switch v := m[key].(type) {
	case float64:
		return int(v)
	case int:
		return v
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(v))
		return n
	default:
		return 0
	}
}

func extractAlertHashes(m map[string]any) []string {
	dataMap := mapVal(m, "data")
	vtMap := mapVal(dataMap, "virustotal")
	vtSrcMap := mapVal(vtMap, "source")
	vtFileMap := mapVal(vtSrcMap, "file")
	dataFileMap := mapVal(dataMap, "file")
	syscheckMap := mapVal(m, "syscheck")

	candidates := []string{
		strVal(vtFileMap, "sha256"),
		strVal(vtFileMap, "sha1"),
		strVal(vtFileMap, "md5"),
		strVal(syscheckMap, "sha256_after"),
		strVal(syscheckMap, "sha1_after"),
		strVal(syscheckMap, "md5_after"),
		strVal(dataFileMap, "sha256"),
		strVal(dataFileMap, "hash"),
		strVal(dataMap, "hash"),
	}
	var out []string
	for _, c := range candidates {
		h := strings.ToLower(strings.TrimSpace(c))
		n := len(h)
		if (n == 32 || n == 40 || n == 64) && hexHashRe.MatchString(h) {
			out = append(out, h)
		}
	}
	return out
}

func extractAlertPayloads(m, dataMap map[string]any, endpoint, fullLog string) []string {
	seen := map[string]struct{}{}
	var out []string
	add := func(s string) {
		v := strings.Join(strings.Fields(strings.ReplaceAll(s, "|", " ")), " ")
		if v == "" {
			return
		}
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}

	rawExplicit := []string{
		strVal(m, "detected_payload"),
		strVal(dataMap, "payload"),
		strVal(dataMap, "attack_payload"),
		strVal(dataMap, "body"),
		strVal(dataMap, "post_data"),
		strVal(m, "payload"),
	}
	for _, raw := range rawExplicit {
		cleaned := strings.Join(strings.Fields(strings.ReplaceAll(raw, "|", " ")), " ")
		if cleaned == "" {
			continue
		}
		if strings.HasPrefix(cleaned, "/") && cleaned == strings.TrimSpace(endpoint) && !strings.Contains(cleaned, "?") {
			continue
		}
		add(cleaned)
	}

	epLow := strings.ToLower(endpoint)
	logLow := strings.ToLower(fullLog)
	if strings.Contains(epLow, ".env") {
		add("Environment credential file discovery (.env)")
	}
	if strings.Contains(epLow, ".git") {
		add("Source code repository metadata probe (.git/*)")
	}
	if strings.Contains(epLow, "../") || strings.Contains(epLow, "..%2f") || strings.Contains(logLow, "../") || strings.Contains(logLow, "..%2f") {
		add("Directory Traversal pattern (../)")
	}

	qVal := ""
	if idx := strings.Index(endpoint, "?"); idx >= 0 && idx+1 < len(endpoint) {
		qVal = strings.TrimSpace(endpoint[idx+1:])
	}
	combined := epLow + " " + logLow
	hasExploitMarker := strings.Contains(combined, "union select") ||
		strings.Contains(combined, "union%20select") ||
		strings.Contains(combined, "or 1=1") ||
		strings.Contains(combined, "sleep(") ||
		strings.Contains(combined, "benchmark(") ||
		strings.Contains(combined, "<script") ||
		strings.Contains(combined, "onerror=") ||
		strings.Contains(combined, "cmd.exe") ||
		strings.Contains(combined, "/bin/sh") ||
		strings.Contains(combined, "() {") ||
		strings.Contains(combined, "${jndi:") ||
		strings.Contains(combined, "/etc/passwd")

	if qVal != "" && (hasExploitMarker || strings.Contains(qVal, "=")) {
		add(qVal)
	} else if hasExploitMarker && len(out) == 0 {
		switch {
		case strings.Contains(combined, "union select") || strings.Contains(combined, "union%20select") || strings.Contains(combined, "or 1=1") || strings.Contains(combined, "sleep(") || strings.Contains(combined, "benchmark("):
			add("SQL Injection payload pattern")
		case strings.Contains(combined, "<script") || strings.Contains(combined, "onerror="):
			add("Cross-Site Scripting (XSS) payload pattern")
		case strings.Contains(combined, "cmd.exe") || strings.Contains(combined, "/bin/sh") || strings.Contains(combined, "() {") || strings.Contains(combined, "${jndi:"):
			add("Remote Code Execution / Command Injection pattern")
		case strings.Contains(combined, "/etc/passwd"):
			add("Sensitive file path disclosure (/etc/passwd)")
		}
	}

	return out
}

func floatVal(m map[string]any, key string) float64 {
	if m == nil {
		return 0
	}
	switch v := m[key].(type) {
	case float64:
		return v
	case int:
		return float64(v)
	case string:
		f, _ := strconv.ParseFloat(strings.TrimSpace(v), 64)
		return f
	default:
		return 0
	}
}

func strSliceVal(m map[string]any, key string) []string {
	if m == nil {
		return nil
	}
	switch v := m[key].(type) {
	case string:
		if s := strings.TrimSpace(v); s != "" {
			return []string{s}
		}
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	case []string:
		return v
	}
	return nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
