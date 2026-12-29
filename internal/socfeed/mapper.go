package socfeed

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// ExtractClusterRecord converts a raw JSON row from /api/v1/export/dedup into a ClusterRecord.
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

	payloadBytes, _ := json.Marshal(raw)
	rec := ClusterRecord{
		AggregationID:   aggID,
		TenantID:        nonEmpty(asString(raw["tenant_id"]), "DEFAULT"),
		Status:          nonEmpty(strings.ToUpper(asString(raw["status"])), "CLOSED"),
		Domain:          domain,
		PrimaryCategory: primaryCat,
		Category:        category,
		Subcategory:     subcategory,
		ActionTTP:       strings.TrimSpace(asString(raw["action_ttp"])),
		BlockKey:        blockKey,
		RuleID:          strings.TrimSpace(asString(raw["rule_id"])),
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

// ExtractTriageRecord converts a raw JSON row from /api/v1/export/triage into a TriageRecord.
func ExtractTriageRecord(raw map[string]any) (TriageRecord, bool) {
	if raw == nil {
		return TriageRecord{}, false
	}
	ticket, _ := raw["ticket"].(map[string]any)
	incident, _ := raw["incident"].(map[string]any)

	triageID := firstNonEmpty(
		asString(raw["triage_id"]),
		mapStr(ticket, "triage_id"),
	)
	if triageID == "" {
		return TriageRecord{}, false
	}
	incidentID := firstNonEmpty(
		asString(raw["incident_id"]),
		mapStr(ticket, "incident_id"),
		mapStr(incident, "incident_id"),
	)
	tenantID := firstNonEmpty(
		asString(raw["tenant_id"]),
		mapStr(ticket, "tenant_id"),
		mapStr(incident, "tenant_id"),
		"DEFAULT",
	)
	eventType := firstNonEmpty(
		strings.ToUpper(asString(raw["event_type"])),
		strings.ToUpper(mapStr(ticket, "triage_status")),
		"INCIDENT_FULL",
	)
	triageStatus := firstNonEmpty(
		strings.ToUpper(asString(raw["triage_status"])),
		strings.ToUpper(mapStr(ticket, "triage_status")),
	)
	updatedAt := parseTimePtr(raw["updated_at"])
	if updatedAt == nil && ticket != nil {
		updatedAt = parseTimePtr(ticket["updated_at"])
	}
	if updatedAt == nil && ticket != nil {
		updatedAt = parseTimePtr(ticket["created_at"])
	}
	if updatedAt == nil {
		updatedAt = parseTimePtr(raw["created_at"])
	}
	if updatedAt == nil {
		updatedAt = parseTimePtr(raw["generated_at"])
	}

	payloadBytes, _ := json.Marshal(raw)
	return TriageRecord{
		TriageID:     triageID,
		IncidentID:   incidentID,
		TenantID:     tenantID,
		EventType:    eventType,
		TriageStatus: triageStatus,
		Payload:      payloadBytes,
		UpdatedAt:    updatedAt,
		SyncedAt:     time.Now().UTC(),
	}, true
}

// BuildOpenSearchPayload wraps raw cluster events into an OpenSearch hits.hits payload
// compatible with Mecoptera's pipeline.ParseRawAlerts and ClassifyBatch.
// Never emits plain-text strings as rawAlert.
func BuildOpenSearchPayload(cluster ClusterRecord, rawResp ExportRawResponse, fallbackRuleLevel int) (map[string]any, string, error) {
	ruleLevel := fallbackRuleLevel
	if ruleLevel <= 0 {
		ruleLevel = RuleLevelFromOCSF(cluster.OCSFSeverityID, cluster.BlockKey)
	}

	var meta map[string]any
	if len(cluster.Payload) > 0 {
		_ = json.Unmarshal(cluster.Payload, &meta)
	}

	mitreTactics := extractStringSlice(meta, "mitre_tactics")
	mitreIDs := extractStringSlice(meta, "mitre_technique_id")
	if len(mitreIDs) == 0 {
		mitreIDs = extractStringSlice(meta, "mitre_attack_ids")
	}

	clusterGroups := buildRuleGroups(cluster)
	defaultTS := time.Now().UTC().Format(time.RFC3339)
	if cluster.WindowEnd != nil {
		defaultTS = cluster.WindowEnd.UTC().Format(time.RFC3339)
	} else if cluster.WindowStart != nil {
		defaultTS = cluster.WindowStart.UTC().Format(time.RFC3339)
	}

	hits := make([]map[string]any, 0, len(rawResp.Items)+1)
	for i, item := range rawResp.Items {
		eventID := nonEmpty(strings.TrimSpace(item.EventID), fmt.Sprintf("%s-evt-%d", cluster.AggregationID, i+1))
		ts := nonEmpty(strings.TrimSpace(item.Timestamp), defaultTS)
		source := buildSourceFromRawItem(cluster, item, ts, ruleLevel, clusterGroups, mitreIDs, mitreTactics)
		hits = append(hits, map[string]any{
			"_id":     eventID,
			"_source": source,
		})
	}

	if len(hits) == 0 {
		source := buildBaseSource(cluster, defaultTS, ruleLevel, clusterGroups, mitreIDs, mitreTactics, "")
		hits = append(hits, map[string]any{
			"_id":     cluster.AggregationID + "-summary",
			"_source": source,
		})
	}

	total := cluster.EventCount
	if int64(rawResp.Total) > total {
		total = int64(rawResp.Total)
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

func buildSourceFromRawItem(
	cluster ClusterRecord,
	item ExportRawItem,
	ts string,
	fallbackRuleLevel int,
	groups, mitreIDs, mitreTactics []string,
) map[string]any {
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
			agent["name"] = nonEmpty(cluster.Target, "unknown-host")
		}
		if strings.TrimSpace(asString(agent["ip"])) == "" && isValidIP(cluster.Target) {
			agent["ip"] = strings.TrimSpace(cluster.Target)
		}
		src["agent"] = agent

		rule, _ := src["rule"].(map[string]any)
		if rule == nil {
			rule = map[string]any{}
		}
		if strings.TrimSpace(asString(rule["id"])) == "" && cluster.RuleID != "" {
			rule["id"] = cluster.RuleID
		}
		if asInt(rule["level"]) <= 0 {
			rule["level"] = fallbackRuleLevel
		}
		if strings.TrimSpace(asString(rule["description"])) == "" {
			rule["description"] = nonEmpty(cluster.RuleDescription, cluster.ActionTTP, cluster.Category, "SOC Aggregated Alert")
		}
		if _, hasGroups := rule["groups"]; !hasGroups && len(groups) > 0 {
			rule["groups"] = groups
		}
		if _, hasMitre := rule["mitre"]; !hasMitre && (len(mitreIDs) > 0 || len(mitreTactics) > 0) {
			rule["mitre"] = map[string]any{"id": mitreIDs, "tactic": mitreTactics}
		}
		src["rule"] = rule
		return src
	}

	fullLog := strings.TrimSpace(asString(item.RawPayload))
	return buildBaseSource(cluster, ts, fallbackRuleLevel, groups, mitreIDs, mitreTactics, fullLog)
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

	src := map[string]any{
		"timestamp": ts,
		"agent":     agent,
		"rule":      rule,
		"data":      data,
		"full_log":  fullLog,
	}
	return src
}

func parseRawPayloadObject(raw any) (map[string]any, bool) {
	switch v := raw.(type) {
	case map[string]any:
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
