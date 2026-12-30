package socfeed

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// ExtractClusterRecord converts a raw JSON row from DEDUP-01 (/api/v1/export/dedup) into a ClusterRecord.
func ExtractClusterRecord(raw map[string]any) (ClusterRecord, bool) {
	if raw == nil {
		return ClusterRecord{}, false
	}
	aggID := strings.TrimSpace(asString(raw["aggregation_id"]))
	if aggID == "" {
		return ClusterRecord{}, false
	}
	domain := strings.TrimSpace(asString(raw["domain"]))
	primaryCat := strings.TrimSpace(asString(raw["primary_category"]))
	category := strings.TrimSpace(asString(raw["category"]))
	subcategory := strings.TrimSpace(asString(raw["subcategory"]))
	if category == "" {
		category = subcategory
	}
	if category == "" {
		category = primaryCat
	}
	blockKey := ResolveBlockKey(category, subcategory, primaryCat, domain)

	ruleLevel := asInt(raw["rule_level"])
	if ruleLevel <= 0 {
		if metrics, ok := raw["cluster_metrics"].(map[string]any); ok {
			ruleLevel = asInt(metrics["max_rule_level"])
		}
	}

	payloadBytes, _ := json.Marshal(raw)
	rec := ClusterRecord{
		AggregationID:   aggID,
		TenantID:        nonEmpty(asString(raw["tenant_id"]), "DEFAULT"),
		Status:          nonEmpty(strings.ToUpper(asString(raw["status"])), "CLOSED"),
		Domain:          domain,
		PrimaryCategory: primaryCat,
		Category:        category,
		Subcategory:     subcategory,
		ActionTTP:       firstNonEmpty(asString(raw["action_ttp"]), asString(raw["activity"])),
		BlockKey:        blockKey,
		RuleID:          strings.TrimSpace(asString(raw["rule_id"])),
		RuleLevel:       ruleLevel,
		RuleDescription: strings.TrimSpace(asString(raw["rule_description"])),
		Actor:           strings.TrimSpace(asString(raw["actor"])),
		Target:          strings.TrimSpace(asString(raw["target"])),
		EventCount:      asInt64(raw["event_count"]),
		OCSFSeverityID:  asInt(raw["ocsf_severity_id"]),
		ConfidenceScore: asFloat64(raw["confidence_score"]),
		IsSuppressed:    asBool(raw["is_suppressed"]),
		WindowStart:     parseTimePtr(raw["window_start"]),
		WindowEnd:       parseTimePtr(raw["window_end"]),
		Payload:         payloadBytes,
		SyncedAt:        time.Now().UTC(),
	}
	return rec, true
}

// BuildOpenSearchPayload wraps DEDUP-02 cluster alerts into an OpenSearch hits.hits payload
// compatible with Mecoptera's pipeline.ParseRawAlerts and ClassifyBatch.
// When raw_payload is a JSON object (include_raw=true), it is preserved directly with missing
// fields backfilled from normalized metadata and cluster record. When raw_payload is absent
// (include_raw=false) or plain text, a rich Wazuh _source is synthesized from item.Normalized.
func BuildOpenSearchPayload(cluster ClusterRecord, alertsResp ExportAlertsResponse) (map[string]any, string, error) {
	var meta map[string]any
	if len(cluster.Payload) > 0 {
		_ = json.Unmarshal(cluster.Payload, &meta)
	}
	metrics, _ := meta["cluster_metrics"].(map[string]any)

	fallbackRuleLevel := cluster.RuleLevel
	if fallbackRuleLevel <= 0 && meta != nil {
		fallbackRuleLevel = asInt(meta["rule_level"])
	}
	if fallbackRuleLevel <= 0 && metrics != nil {
		fallbackRuleLevel = asInt(metrics["max_rule_level"])
	}
	if fallbackRuleLevel <= 0 {
		fallbackRuleLevel = RuleLevelFromOCSF(cluster.OCSFSeverityID, cluster.BlockKey)
	}

	mitreTactics := extractStringSlice(meta, "mitre_tactics")
	if len(mitreTactics) == 0 {
		mitreTactics = extractStringSlice(metrics, "mitre_tactics")
	}
	mitreIDs := extractStringSlice(meta, "mitre_technique_id")
	if len(mitreIDs) == 0 {
		mitreIDs = extractStringSlice(meta, "mitre_attack_ids")
	}
	if len(mitreIDs) == 0 {
		mitreIDs = extractStringSlice(metrics, "mitre_attack_ids")
	}

	clusterGroups := buildRuleGroups(cluster)
	defaultTS := time.Now().UTC().Format(time.RFC3339)
	if cluster.WindowEnd != nil {
		defaultTS = cluster.WindowEnd.UTC().Format(time.RFC3339)
	} else if cluster.WindowStart != nil {
		defaultTS = cluster.WindowStart.UTC().Format(time.RFC3339)
	}

	hits := make([]map[string]any, 0, len(alertsResp.Items)+1)
	for i, item := range alertsResp.Items {
		eventID := nonEmpty(strings.TrimSpace(item.EventID), fmt.Sprintf("%s-evt-%d", cluster.AggregationID, i+1))
		ts := nonEmpty(strings.TrimSpace(item.Timestamp), defaultTS)
		source := buildSourceFromAlertItem(cluster, item, ts, fallbackRuleLevel, clusterGroups, mitreIDs, mitreTactics)
		hits = append(hits, map[string]any{
			"_id":     eventID,
			"_source": source,
		})
	}

	if len(hits) == 0 {
		source := buildBaseSource(cluster, defaultTS, fallbackRuleLevel, clusterGroups, mitreIDs, mitreTactics, "")
		hits = append(hits, map[string]any{
			"_id":     cluster.AggregationID + "-summary",
			"_source": source,
		})
	}

	total := cluster.EventCount
	if int64(alertsResp.Total) > total {
		total = int64(alertsResp.Total)
	}
	if int64(len(hits)) > total {
		total = int64(len(hits))
	}

	wrapper := map[string]any{
		"hits": map[string]any{
			"total": map[string]any{
				"value":    total,
				"relation": "eq",
			},
			"hits": hits,
		},
	}
	encoded, err := json.Marshal(wrapper)
	if err != nil {
		return nil, "", err
	}
	return wrapper, string(encoded), nil
}

func buildSourceFromAlertItem(
	cluster ClusterRecord,
	item ExportAlertItem,
	ts string,
	fallbackRuleLevel int,
	groups, mitreIDs, mitreTactics []string,
) map[string]any {
	norm := item.Normalized
	normRuleID := firstNonEmpty(mapStr(norm, "rule_id"), cluster.RuleID)
	normRuleLevel := asInt(mapVal(norm, "rule_level"))
	if normRuleLevel <= 0 {
		normRuleLevel = fallbackRuleLevel
	}
	normRuleDesc := firstNonEmpty(mapStr(norm, "rule_description"), cluster.RuleDescription, cluster.ActionTTP, cluster.Category, "SOC Aggregated Alert")
	normGroups := extractStringSlice(norm, "classification_groups")
	if len(normGroups) == 0 {
		normGroups = groups
	}
	normMitreIDs := extractStringSlice(norm, "mitre_attack_ids")
	if len(normMitreIDs) == 0 {
		normMitreIDs = mitreIDs
	}
	normMitreTactics := extractStringSlice(norm, "mitre_tactics")
	if len(normMitreTactics) == 0 {
		normMitreTactics = mitreTactics
	}
	normMitreTechniques := extractStringSlice(norm, "mitre_techniques")

	svo, _ := mapVal(norm, "svo_data").(map[string]any)
	svoAgent, _ := mapVal(svo, "agent").(map[string]any)
	svoHost, _ := mapVal(svo, "host").(map[string]any)
	svoSrc, _ := mapVal(svo, "source").(map[string]any)
	svoDst, _ := mapVal(svo, "destination").(map[string]any)
	svoURL, _ := mapVal(svo, "url").(map[string]any)

	agentName := firstNonEmpty(mapStr(svoAgent, "name"), mapStr(svoHost, "name"), cluster.Target, "unknown-host")
	srcIP := firstNonEmpty(mapStr(svoSrc, "ip"))
	dstIP := firstNonEmpty(mapStr(svoDst, "ip"))
	urlPath := firstNonEmpty(mapStr(svoURL, "path"), mapStr(svoURL, "full"))
	svoMessage := mapStr(svo, "message")

	if obj, ok := parseRawPayloadObject(item.RawPayload); ok {
		src := obj
		if inner, hasSrc := obj["_source"].(map[string]any); hasSrc {
			src = inner
		}
		// Backfill essential fields when missing without clobbering existing Wazuh fields.
		if strings.TrimSpace(asString(src["timestamp"])) == "" && strings.TrimSpace(asString(src["@timestamp"])) == "" {
			src["timestamp"] = ts
		}
		agent, _ := src["agent"].(map[string]any)
		if agent == nil {
			agent = map[string]any{}
		}
		if strings.TrimSpace(asString(agent["name"])) == "" {
			agent["name"] = agentName
		}
		if strings.TrimSpace(asString(agent["ip"])) == "" && isValidIP(cluster.Target) {
			agent["ip"] = strings.TrimSpace(cluster.Target)
		}
		src["agent"] = agent

		rule, _ := src["rule"].(map[string]any)
		if rule == nil {
			rule = map[string]any{}
		}
		if strings.TrimSpace(asString(rule["id"])) == "" && normRuleID != "" {
			rule["id"] = normRuleID
		}
		if asInt(rule["level"]) <= 0 {
			rule["level"] = normRuleLevel
		}
		if strings.TrimSpace(asString(rule["description"])) == "" {
			rule["description"] = normRuleDesc
		}
		if _, hasGroups := rule["groups"]; !hasGroups && len(normGroups) > 0 {
			rule["groups"] = normGroups
		}
		if _, hasMitre := rule["mitre"]; !hasMitre && (len(normMitreIDs) > 0 || len(normMitreTactics) > 0 || len(normMitreTechniques) > 0) {
			rule["mitre"] = buildMitreMap(normMitreIDs, normMitreTactics, normMitreTechniques)
		}
		src["rule"] = rule
		return src
	}

	fullLog := firstNonEmpty(strings.TrimSpace(asString(item.RawPayload)), svoMessage)
	src := buildBaseSource(cluster, ts, normRuleLevel, normGroups, normMitreIDs, normMitreTactics, fullLog)

	// Enrich synthesized source from DEDUP-02 normalized & svo_data ECS fields.
	agent := src["agent"].(map[string]any)
	agent["name"] = agentName

	rule := src["rule"].(map[string]any)
	if normRuleID != "" {
		rule["id"] = normRuleID
	}
	rule["description"] = normRuleDesc
	if len(normMitreIDs) > 0 || len(normMitreTactics) > 0 || len(normMitreTechniques) > 0 {
		rule["mitre"] = buildMitreMap(normMitreIDs, normMitreTactics, normMitreTechniques)
	}

	data := src["data"].(map[string]any)
	if isValidIP(srcIP) {
		data["srcip"] = srcIP
	}
	if isValidIP(dstIP) {
		data["dstip"] = dstIP
	}
	if urlPath != "" {
		data["url"] = urlPath
	}
	return src
}

func buildMitreMap(ids, tactics, techniques []string) map[string]any {
	m := map[string]any{}
	if len(ids) > 0 {
		m["id"] = ids
	}
	if len(tactics) > 0 {
		m["tactic"] = tactics
	}
	if len(techniques) > 0 {
		m["technique"] = techniques
	}
	return m
}

func buildBaseSource(
	cluster ClusterRecord,
	ts string,
	ruleLevel int,
	groups, mitreIDs, mitreTactics []string,
	fullLog string,
) map[string]any {
	agent := map[string]any{
		"name": nonEmpty(cluster.Target, "unknown-host"),
	}
	if isValidIP(cluster.Target) {
		agent["ip"] = strings.TrimSpace(cluster.Target)
	}

	rule := map[string]any{
		"id":          nonEmpty(cluster.RuleID, "0"),
		"level":       ruleLevel,
		"description": nonEmpty(cluster.RuleDescription, cluster.ActionTTP, cluster.Category, "SOC Aggregated Alert"),
		"groups":      groups,
	}
	if len(mitreIDs) > 0 || len(mitreTactics) > 0 {
		rule["mitre"] = map[string]any{
			"id":     mitreIDs,
			"tactic": mitreTactics,
		}
	}

	data := map[string]any{}
	if isValidIP(cluster.Actor) {
		data["srcip"] = strings.TrimSpace(cluster.Actor)
	}
	if isValidIP(cluster.Target) {
		data["dstip"] = strings.TrimSpace(cluster.Target)
	}

	return map[string]any{
		"timestamp": ts,
		"agent":     agent,
		"rule":      rule,
		"data":      data,
		"full_log":  fullLog,
	}
}

func parseRawPayloadObject(raw any) (map[string]any, bool) {
	switch v := raw.(type) {
	case map[string]any:
		if len(v) == 0 {
			return nil, false
		}
		return v, true
	case string:
		trimmed := strings.TrimSpace(v)
		if !strings.HasPrefix(trimmed, "{") {
			return nil, false
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(trimmed), &out); err != nil || len(out) == 0 {
			return nil, false
		}
		return out, true
	default:
		return nil, false
	}
}

func buildRuleGroups(cluster ClusterRecord) []string {
	var groups []string
	seen := map[string]struct{}{}
	add := func(s string) {
		norm := strings.ToLower(strings.TrimSpace(s))
		norm = strings.ReplaceAll(norm, " / ", "_")
		norm = strings.ReplaceAll(norm, " ", "_")
		if norm == "" {
			return
		}
		if _, ok := seen[norm]; ok {
			return
		}
		seen[norm] = struct{}{}
		groups = append(groups, norm)
	}
	add(cluster.Domain)
	add(cluster.Category)
	add(cluster.Subcategory)
	add(cluster.ActionTTP)
	if len(groups) == 0 {
		groups = []string{"soc_feed"}
	}
	return groups
}

func isValidIP(s string) bool {
	return net.ParseIP(strings.TrimSpace(s)) != nil
}

func extractStringSlice(m map[string]any, key string) []string {
	if m == nil {
		return nil
	}
	raw, ok := m[key]
	if !ok || raw == nil {
		return nil
	}
	switch v := raw.(type) {
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			return nil
		}
		return []string{trimmed}
	case []string:
		var out []string
		for _, s := range v {
			if t := strings.TrimSpace(s); t != "" {
				out = append(out, t)
			}
		}
		return out
	case []any:
		var out []string
		for _, el := range v {
			if t := strings.TrimSpace(asString(el)); t != "" {
				out = append(out, t)
			}
		}
		return out
	default:
		return nil
	}
}

func parseTimePtr(raw any) *time.Time {
	s := strings.TrimSpace(asString(raw))
	if s == "" {
		return nil
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			utc := t.UTC()
			return &utc
		}
	}
	return nil
}

func mapVal(m map[string]any, key string) any {
	if m == nil {
		return nil
	}
	return m[key]
}

func mapStr(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	return strings.TrimSpace(asString(m[key]))
}

func asString(v any) string {
	if v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case bool:
		return strconv.FormatBool(t)
	default:
		return fmt.Sprintf("%v", t)
	}
}

func asInt(v any) int {
	return int(asInt64(v))
}

func asInt64(v any) int64 {
	if v == nil {
		return 0
	}
	switch t := v.(type) {
	case int:
		return int64(t)
	case int32:
		return int64(t)
	case int64:
		return t
	case float64:
		return int64(t)
	case json.Number:
		if n, err := t.Int64(); err == nil {
			return n
		}
		if f, err := t.Float64(); err == nil {
			return int64(f)
		}
		return 0
	case string:
		n, _ := strconv.ParseInt(strings.TrimSpace(t), 10, 64)
		return n
	default:
		return 0
	}
}

func asFloat64(v any) float64 {
	if v == nil {
		return 0
	}
	switch t := v.(type) {
	case float64:
		return t
	case int:
		return float64(t)
	case int64:
		return float64(t)
	case json.Number:
		f, _ := t.Float64()
		return f
	case string:
		f, _ := strconv.ParseFloat(strings.TrimSpace(t), 64)
		return f
	default:
		return 0
	}
}

func asBool(v any) bool {
	if v == nil {
		return false
	}
	switch t := v.(type) {
	case bool:
		return t
	case string:
		return strings.EqualFold(strings.TrimSpace(t), "true") || strings.TrimSpace(t) == "1"
	case float64:
		return t != 0
	case int:
		return t != 0
	default:
		return false
	}
}

func nonEmpty(vals ...string) string {
	return firstNonEmpty(vals...)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}
