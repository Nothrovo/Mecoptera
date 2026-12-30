package socfeed

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// dqlTokenKind identifies lexical tokens inside a DQL query.
type dqlTokenKind int

const (
	tokEOF dqlTokenKind = iota
	tokWord
	tokString
	tokColon
	tokLParen
	tokRParen
	tokOp // >=, <=, >, <
	tokAnd
	tokOr
	tokNot
)

type dqlToken struct {
	kind dqlTokenKind
	val  string
}

func tokenizeDQL(input string) ([]dqlToken, error) {
	var tokens []dqlToken
	s := input
	n := len(s)
	i := 0
	for i < n {
		ch := s[i]
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			i++
			continue
		}
		if ch == '(' {
			tokens = append(tokens, dqlToken{kind: tokLParen, val: "("})
			i++
			continue
		}
		if ch == ')' {
			tokens = append(tokens, dqlToken{kind: tokRParen, val: ")"})
			i++
			continue
		}
		if ch == ':' {
			tokens = append(tokens, dqlToken{kind: tokColon, val: ":"})
			i++
			continue
		}
		if ch == '>' || ch == '<' {
			if i+1 < n && s[i+1] == '=' {
				tokens = append(tokens, dqlToken{kind: tokOp, val: s[i : i+2]})
				i += 2
			} else {
				tokens = append(tokens, dqlToken{kind: tokOp, val: string(ch)})
				i++
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			quote := ch
			i++
			var buf strings.Builder
			closed := false
			for i < n {
				c := s[i]
				if c == '\\' && i+1 < n {
					buf.WriteByte(s[i+1])
					i += 2
					continue
				}
				if c == quote {
					i++
					closed = true
					break
				}
				buf.WriteByte(c)
				i++
			}
			if !closed {
				return nil, fmt.Errorf("tanda kutip (%c) tidak ditutup pada query DQL", quote)
			}
			tokens = append(tokens, dqlToken{kind: tokString, val: buf.String()})
			continue
		}

		// Bare word / wildcard / value
		start := i
		for i < n {
			c := s[i]
			if c == ' ' || c == '\t' || c == '\r' || c == '\n' ||
				c == '(' || c == ')' || c == ':' || c == '>' || c == '<' ||
				c == '"' || c == '\'' {
				break
			}
			i++
		}
		word := s[start:i]
		switch strings.ToUpper(word) {
		case "AND":
			tokens = append(tokens, dqlToken{kind: tokAnd, val: word})
		case "OR":
			tokens = append(tokens, dqlToken{kind: tokOr, val: word})
		case "NOT":
			tokens = append(tokens, dqlToken{kind: tokNot, val: word})
		default:
			tokens = append(tokens, dqlToken{kind: tokWord, val: word})
		}
	}
	tokens = append(tokens, dqlToken{kind: tokEOF})
	return tokens, nil
}

// DQLExpr is a parsed DQL AST node that evaluates in Go and compiles to parameterized PostgreSQL SQL.
type DQLExpr interface {
	Match(rec ClusterRecord, mappedTenant string) bool
	ToSQL(alias string, args *[]any) string
}

type dqlBinaryExpr struct {
	op    string // "AND" | "OR"
	left  DQLExpr
	right DQLExpr
}

func (e dqlBinaryExpr) Match(rec ClusterRecord, mappedTenant string) bool {
	if e.op == "OR" {
		return e.left.Match(rec, mappedTenant) || e.right.Match(rec, mappedTenant)
	}
	return e.left.Match(rec, mappedTenant) && e.right.Match(rec, mappedTenant)
}

func (e dqlBinaryExpr) ToSQL(alias string, args *[]any) string {
	return "(" + e.left.ToSQL(alias, args) + " " + e.op + " " + e.right.ToSQL(alias, args) + ")"
}

type dqlNotExpr struct {
	inner DQLExpr
}

func (e dqlNotExpr) Match(rec ClusterRecord, mappedTenant string) bool {
	return !e.inner.Match(rec, mappedTenant)
}

func (e dqlNotExpr) ToSQL(alias string, args *[]any) string {
	return "(NOT (" + e.inner.ToSQL(alias, args) + "))"
}

type dqlFieldKind int

const (
	fieldRuleID dqlFieldKind = iota
	fieldRuleLevel
	fieldRuleDesc
	fieldTarget
	fieldActor
	fieldTenant
	fieldCategory
	fieldSubcategory
	fieldActionTTP
	fieldStatus
	fieldBlockKey
	fieldPriority
	fieldEventCount
	fieldAggregationID
	fieldJSONPath
)

type resolvedField struct {
	kind     dqlFieldKind
	jsonPath []string
	numeric  bool
}

func resolveDQLField(raw string) (resolvedField, error) {
	key := strings.ToLower(strings.TrimSpace(raw))
	switch key {
	case "rule.id", "rule_id", "ruleid":
		return resolvedField{kind: fieldRuleID}, nil
	case "rule.level", "rule_level", "level":
		return resolvedField{kind: fieldRuleLevel, numeric: true}, nil
	case "rule.description", "rule_description", "description", "rule":
		return resolvedField{kind: fieldRuleDesc}, nil
	case "agent.name", "host.name", "target", "dst", "host":
		return resolvedField{kind: fieldTarget}, nil
	case "data.srcip", "source.ip", "srcip", "src_ip", "actor", "ip":
		return resolvedField{kind: fieldActor}, nil
	case "tenant", "tenant_id", "tenant.id":
		return resolvedField{kind: fieldTenant}, nil
	case "category", "rule.groups":
		return resolvedField{kind: fieldCategory}, nil
	case "subcategory":
		return resolvedField{kind: fieldSubcategory}, nil
	case "activity", "action_ttp", "ttp":
		return resolvedField{kind: fieldActionTTP}, nil
	case "status":
		return resolvedField{kind: fieldStatus}, nil
	case "block", "block_key":
		return resolvedField{kind: fieldBlockKey}, nil
	case "priority":
		return resolvedField{kind: fieldPriority}, nil
	case "event_count", "events", "count":
		return resolvedField{kind: fieldEventCount, numeric: true}, nil
	case "aggregation_id", "id":
		return resolvedField{kind: fieldAggregationID}, nil
	default:
		parts := strings.Split(strings.TrimSpace(raw), ".")
		cleanParts := make([]string, 0, len(parts))
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p == "" {
				return resolvedField{}, fmt.Errorf("nama field DQL tidak valid: %q", raw)
			}
			cleanParts = append(cleanParts, p)
		}
		if len(cleanParts) == 0 {
			return resolvedField{}, fmt.Errorf("nama field DQL tidak valid: %q", raw)
		}
		return resolvedField{kind: fieldJSONPath, jsonPath: cleanParts}, nil
	}
}

type dqlMatchExpr struct {
	field resolvedField
	value string
	exact bool // true when field is numeric equality or quoted strict? (numeric equality handled separately)
}

type dqlCompareExpr struct {
	field resolvedField
	op    string // ">", ">=", "<", "<="
	num   float64
}

type dqlFreeTextExpr struct {
	value string
}

func aliasPrefix(alias string) string {
	if a := strings.TrimSpace(alias); a != "" {
		return a + "."
	}
	return ""
}

func escapeLike(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	s = strings.ReplaceAll(s, `_`, `\_`)
	return s
}

func wildcardToLike(val string, exactDefault bool) string {
	if strings.Contains(val, "*") {
		parts := strings.Split(val, "*")
		for i, p := range parts {
			parts[i] = escapeLike(p)
		}
		return strings.Join(parts, "%")
	}
	escaped := escapeLike(val)
	if exactDefault {
		return escaped
	}
	return "%" + escaped + "%"
}

// matchWildcardOrSubstring performs case-insensitive wildcard (*) or substring/exact matching.
func matchWildcardOrSubstring(haystack, needle string, exactDefault bool) bool {
	h := strings.ToLower(strings.TrimSpace(haystack))
	n := strings.ToLower(strings.TrimSpace(needle))
	if n == "*" {
		return h != ""
	}
	if n == "" {
		return false
	}
	if strings.Contains(n, "*") {
		return matchGlob(h, n)
	}
	if exactDefault {
		return h == n
	}
	return strings.Contains(h, n)
}

func matchGlob(text, pattern string) bool {
	ti, pi := 0, 0
	starIdx, matchIdx := -1, 0
	for ti < len(text) {
		if pi < len(pattern) && pattern[pi] == text[ti] {
			ti++
			pi++
		} else if pi < len(pattern) && pattern[pi] == '*' {
			starIdx = pi
			matchIdx = ti
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			ti = matchIdx
		} else {
			return false
		}
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}

func lookupJSONPathString(raw json.RawMessage, path []string) string {
	if len(raw) == 0 || len(path) == 0 {
		return ""
	}
	var cur any
	if err := json.Unmarshal(raw, &cur); err != nil {
		return ""
	}
	for _, key := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		// Exact key first, then case-insensitive fallback
		if next, found := m[key]; found {
			cur = next
			continue
		}
		matched := false
		for mk, mv := range m {
			if strings.EqualFold(mk, key) {
				cur = mv
				matched = true
				break
			}
		}
		if !matched {
			return ""
		}
	}
	switch v := cur.(type) {
	case nil:
		return ""
	case string:
		return v
	case float64:
		if v == float64(int64(v)) {
			return strconv.FormatInt(int64(v), 10)
		}
		return strconv.FormatFloat(v, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(v)
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return ""
		}
		return string(b)
	}
}

func (e dqlMatchExpr) Match(rec ClusterRecord, mappedTenant string) bool {
	val := strings.TrimSpace(e.value)
	switch e.field.kind {
	case fieldRuleID:
		return matchWildcardOrSubstring(rec.RuleID, val, true)
	case fieldRuleLevel:
		if val == "*" {
			return rec.RuleLevel > 0
		}
		if n, err := strconv.Atoi(val); err == nil {
			return rec.RuleLevel == n
		}
		return matchWildcardOrSubstring(strconv.Itoa(rec.RuleLevel), val, true)
	case fieldRuleDesc:
		return matchWildcardOrSubstring(rec.RuleDescription, val, false)
	case fieldTarget:
		return matchWildcardOrSubstring(rec.Target, val, false)
	case fieldActor:
		return matchWildcardOrSubstring(rec.Actor, val, false)
	case fieldTenant:
		return matchWildcardOrSubstring(rec.TenantID, val, true) ||
			(mappedTenant != "" && matchWildcardOrSubstring(mappedTenant, val, true))
	case fieldCategory:
		return matchWildcardOrSubstring(rec.Category, val, false) ||
			matchWildcardOrSubstring(rec.PrimaryCategory, val, false) ||
			matchWildcardOrSubstring(rec.Domain, val, false)
	case fieldSubcategory:
		return matchWildcardOrSubstring(rec.Subcategory, val, false)
	case fieldActionTTP:
		return matchWildcardOrSubstring(rec.ActionTTP, val, false)
	case fieldStatus:
		return matchWildcardOrSubstring(rec.Status, val, true)
	case fieldBlockKey:
		return matchWildcardOrSubstring(rec.BlockKey, val, true)
	case fieldPriority:
		return matchWildcardOrSubstring(PriorityForCluster(rec.BlockKey, rec.RuleLevel, rec.OCSFSeverityID), val, true)
	case fieldEventCount:
		if val == "*" {
			return rec.EventCount > 0
		}
		if n, err := strconv.ParseInt(val, 10, 64); err == nil {
			return rec.EventCount == n
		}
		return false
	case fieldAggregationID:
		return matchWildcardOrSubstring(rec.AggregationID, val, true)
	case fieldJSONPath:
		got := lookupJSONPathString(rec.Payload, e.field.jsonPath)
		return matchWildcardOrSubstring(got, val, false)
	default:
		return false
	}
}

func (e dqlMatchExpr) ToSQL(alias string, args *[]any) string {
	p := aliasPrefix(alias)
	addArg := func(v any) string {
		*args = append(*args, v)
		return fmt.Sprintf("$%d", len(*args))
	}
	val := strings.TrimSpace(e.value)

	switch e.field.kind {
	case fieldRuleID:
		if val == "*" {
			return fmt.Sprintf("NULLIF(BTRIM(COALESCE(%srule_id,'')), '') IS NOT NULL", p)
		}
		return fmt.Sprintf("COALESCE(%srule_id,'') ILIKE %s ESCAPE '\\'", p, addArg(wildcardToLike(val, true)))
	case fieldRuleLevel:
		if val == "*" {
			return fmt.Sprintf("COALESCE(%srule_level, 0) > 0", p)
		}
		if n, err := strconv.Atoi(val); err == nil {
			return fmt.Sprintf("COALESCE(%srule_level, 0) = %s", p, addArg(n))
		}
		return fmt.Sprintf("CAST(COALESCE(%srule_level, 0) AS text) ILIKE %s ESCAPE '\\'", p, addArg(wildcardToLike(val, true)))
	case fieldRuleDesc:
		if val == "*" {
			return fmt.Sprintf("NULLIF(BTRIM(COALESCE(%srule_description,'')), '') IS NOT NULL", p)
		}
		return fmt.Sprintf("COALESCE(%srule_description,'') ILIKE %s ESCAPE '\\'", p, addArg(wildcardToLike(val, false)))
	case fieldTarget:
		if val == "*" {
			return fmt.Sprintf("NULLIF(BTRIM(COALESCE(%starget,'')), '') IS NOT NULL", p)
		}
		return fmt.Sprintf("COALESCE(%starget,'') ILIKE %s ESCAPE '\\'", p, addArg(wildcardToLike(val, false)))
	case fieldActor:
		if val == "*" {
			return fmt.Sprintf("NULLIF(BTRIM(COALESCE(%sactor,'')), '') IS NOT NULL", p)
		}
		return fmt.Sprintf("COALESCE(%sactor,'') ILIKE %s ESCAPE '\\'", p, addArg(wildcardToLike(val, false)))
	case fieldTenant:
		if val == "*" {
			return fmt.Sprintf("NULLIF(BTRIM(COALESCE(%stenant_id,'')), '') IS NOT NULL", p)
		}
		return fmt.Sprintf("COALESCE(%stenant_id,'') ILIKE %s ESCAPE '\\'", p, addArg(wildcardToLike(val, true)))
	case fieldCategory:
		if val == "*" {
			return fmt.Sprintf("(NULLIF(BTRIM(COALESCE(%scategory,'')), '') IS NOT NULL OR NULLIF(BTRIM(COALESCE(%sprimary_category,'')), '') IS NOT NULL)", p, p)
		}
		ph := addArg(wildcardToLike(val, false))
		return fmt.Sprintf("(COALESCE(%scategory,'') ILIKE %s ESCAPE '\\' OR COALESCE(%sprimary_category,'') ILIKE %s ESCAPE '\\' OR COALESCE(%sdomain,'') ILIKE %s ESCAPE '\\')", p, ph, p, ph, p, ph)
	case fieldSubcategory:
		if val == "*" {
			return fmt.Sprintf("NULLIF(BTRIM(COALESCE(%ssubcategory,'')), '') IS NOT NULL", p)
		}
		return fmt.Sprintf("COALESCE(%ssubcategory,'') ILIKE %s ESCAPE '\\'", p, addArg(wildcardToLike(val, false)))
	case fieldActionTTP:
		if val == "*" {
			return fmt.Sprintf("NULLIF(BTRIM(COALESCE(%saction_ttp,'')), '') IS NOT NULL", p)
		}
		return fmt.Sprintf("COALESCE(%saction_ttp,'') ILIKE %s ESCAPE '\\'", p, addArg(wildcardToLike(val, false)))
	case fieldStatus:
		if val == "*" {
			return fmt.Sprintf("NULLIF(BTRIM(COALESCE(%sstatus,'')), '') IS NOT NULL", p)
		}
		return fmt.Sprintf("COALESCE(%sstatus,'') ILIKE %s ESCAPE '\\'", p, addArg(wildcardToLike(val, true)))
	case fieldBlockKey:
		if val == "*" {
			return fmt.Sprintf("NULLIF(BTRIM(COALESCE(%sblock_key,'')), '') IS NOT NULL", p)
		}
		return fmt.Sprintf("COALESCE(%sblock_key,'') ILIKE %s ESCAPE '\\'", p, addArg(wildcardToLike(val, true)))
	case fieldPriority:
		if val == "*" {
			return "TRUE"
		}
		return fmt.Sprintf("(%s) ILIKE %s ESCAPE '\\'", PriorityCaseSQL(alias), addArg(wildcardToLike(val, true)))
	case fieldEventCount:
		if val == "*" {
			return fmt.Sprintf("%sevent_count > 0", p)
		}
		if n, err := strconv.ParseInt(val, 10, 64); err == nil {
			return fmt.Sprintf("%sevent_count = %s", p, addArg(n))
		}
		return "FALSE"
	case fieldAggregationID:
		if val == "*" {
			return fmt.Sprintf("NULLIF(BTRIM(%saggregation_id), '') IS NOT NULL", p)
		}
		return fmt.Sprintf("%saggregation_id ILIKE %s ESCAPE '\\'", p, addArg(wildcardToLike(val, true)))
	case fieldJSONPath:
		pathPh := addArg(e.field.jsonPath)
		if val == "*" {
			return fmt.Sprintf("NULLIF(BTRIM(COALESCE(%spayload #>> %s::text[],'')), '') IS NOT NULL", p, pathPh)
		}
		valPh := addArg(wildcardToLike(val, false))
		return fmt.Sprintf("COALESCE(%spayload #>> %s::text[],'') ILIKE %s ESCAPE '\\'", p, pathPh, valPh)
	default:
		return "FALSE"
	}
}

func compareFloat(lhs float64, op string, rhs float64) bool {
	switch op {
	case ">":
		return lhs > rhs
	case ">=":
		return lhs >= rhs
	case "<":
		return lhs < rhs
	case "<=":
		return lhs <= rhs
	default:
		return false
	}
}

func (e dqlCompareExpr) Match(rec ClusterRecord, _ string) bool {
	switch e.field.kind {
	case fieldRuleLevel:
		return compareFloat(float64(rec.RuleLevel), e.op, e.num)
	case fieldEventCount:
		return compareFloat(float64(rec.EventCount), e.op, e.num)
	case fieldJSONPath:
		raw := lookupJSONPathString(rec.Payload, e.field.jsonPath)
		v, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
		if err != nil {
			return false
		}
		return compareFloat(v, e.op, e.num)
	default:
		return false
	}
}

func (e dqlCompareExpr) ToSQL(alias string, args *[]any) string {
	p := aliasPrefix(alias)
	addArg := func(v any) string {
		*args = append(*args, v)
		return fmt.Sprintf("$%d", len(*args))
	}
	switch e.field.kind {
	case fieldRuleLevel:
		return fmt.Sprintf("COALESCE(%srule_level, 0) %s %s", p, e.op, addArg(e.num))
	case fieldEventCount:
		return fmt.Sprintf("%sevent_count %s %s", p, e.op, addArg(e.num))
	case fieldJSONPath:
		pathPh := addArg(e.field.jsonPath)
		numPh := addArg(e.num)
		expr := fmt.Sprintf("(%spayload #>> %s::text[])", p, pathPh)
		return fmt.Sprintf("(CASE WHEN %s ~ '^-?[0-9]+(\\.[0-9]+)?$' THEN (%s)::double precision %s %s ELSE FALSE END)", expr, expr, e.op, numPh)
	default:
		return "FALSE"
	}
}

func (e dqlFreeTextExpr) Match(rec ClusterRecord, mappedTenant string) bool {
	val := strings.TrimSpace(e.value)
	if val == "" {
		return false
	}
	fields := []string{
		rec.RuleDescription,
		rec.Actor,
		rec.Target,
		rec.RuleID,
		rec.ActionTTP,
		rec.Category,
		rec.Subcategory,
		rec.PrimaryCategory,
		rec.TenantID,
		mappedTenant,
		rec.AggregationID,
	}
	for _, f := range fields {
		if matchWildcardOrSubstring(f, val, false) {
			return true
		}
	}
	if len(rec.Payload) > 0 && matchWildcardOrSubstring(string(rec.Payload), val, false) {
		return true
	}
	return false
}

func (e dqlFreeTextExpr) ToSQL(alias string, args *[]any) string {
	p := aliasPrefix(alias)
	*args = append(*args, wildcardToLike(strings.TrimSpace(e.value), false))
	ph := fmt.Sprintf("$%d", len(*args))
	return fmt.Sprintf(
		"(COALESCE(%srule_description,'') ILIKE %s ESCAPE '\\' "+
			"OR COALESCE(%sactor,'') ILIKE %s ESCAPE '\\' "+
			"OR COALESCE(%starget,'') ILIKE %s ESCAPE '\\' "+
			"OR COALESCE(%srule_id,'') ILIKE %s ESCAPE '\\' "+
			"OR COALESCE(%saction_ttp,'') ILIKE %s ESCAPE '\\' "+
			"OR COALESCE(%scategory,'') ILIKE %s ESCAPE '\\' "+
			"OR COALESCE(%ssubcategory,'') ILIKE %s ESCAPE '\\' "+
			"OR COALESCE(%stenant_id,'') ILIKE %s ESCAPE '\\' "+
			"OR %saggregation_id ILIKE %s ESCAPE '\\' "+
			"OR COALESCE(%spayload::text,'') ILIKE %s ESCAPE '\\')",
		p, ph, p, ph, p, ph, p, ph, p, ph, p, ph, p, ph, p, ph, p, ph, p, ph,
	)
}

type dqlParser struct {
	tokens []dqlToken
	pos    int
}

func (p *dqlParser) peek() dqlToken {
	if p.pos >= len(p.tokens) {
		return dqlToken{kind: tokEOF}
	}
	return p.tokens[p.pos]
}

func (p *dqlParser) peekNext() dqlToken {
	if p.pos+1 >= len(p.tokens) {
		return dqlToken{kind: tokEOF}
	}
	return p.tokens[p.pos+1]
}

func (p *dqlParser) consume() dqlToken {
	tok := p.peek()
	if p.pos < len(p.tokens) {
		p.pos++
	}
	return tok
}

// ParseDQL parses a Wazuh/Kibana-style DQL expression into an executable & SQL-compilable AST.
func ParseDQL(input string) (DQLExpr, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil, fmt.Errorf("query DQL tidak boleh kosong")
	}
	tokens, err := tokenizeDQL(trimmed)
	if err != nil {
		return nil, err
	}
	p := &dqlParser{tokens: tokens}
	expr, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if tok := p.peek(); tok.kind != tokEOF {
		return nil, fmt.Errorf("token tidak terduga %q pada query DQL", tok.val)
	}
	return expr, nil
}

func (p *dqlParser) parseOr() (DQLExpr, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokOr {
		p.consume()
		if p.peek().kind == tokEOF || p.peek().kind == tokRParen {
			return nil, fmt.Errorf("operator OR membutuhkan ekspresi di sebelah kanan")
		}
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = dqlBinaryExpr{op: "OR", left: left, right: right}
	}
	return left, nil
}

func startsPrimary(kind dqlTokenKind) bool {
	return kind == tokNot || kind == tokLParen || kind == tokWord || kind == tokString
}

func (p *dqlParser) parseAnd() (DQLExpr, error) {
	left, err := p.parseNot()
	if err != nil {
		return nil, err
	}
	for {
		if p.peek().kind == tokAnd {
			p.consume()
			if p.peek().kind == tokEOF || p.peek().kind == tokRParen {
				return nil, fmt.Errorf("operator AND membutuhkan ekspresi di sebelah kanan")
			}
			right, err := p.parseNot()
			if err != nil {
				return nil, err
			}
			left = dqlBinaryExpr{op: "AND", left: left, right: right}
		} else if startsPrimary(p.peek().kind) {
			right, err := p.parseNot()
			if err != nil {
				return nil, err
			}
			left = dqlBinaryExpr{op: "AND", left: left, right: right}
		} else {
			break
		}
	}
	return left, nil
}

func (p *dqlParser) parseNot() (DQLExpr, error) {
	if p.peek().kind == tokNot {
		p.consume()
		if p.peek().kind == tokEOF || p.peek().kind == tokRParen {
			return nil, fmt.Errorf("operator NOT membutuhkan ekspresi di sebelah kanan")
		}
		inner, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		return dqlNotExpr{inner: inner}, nil
	}
	return p.parsePrimary()
}

func (p *dqlParser) parsePrimary() (DQLExpr, error) {
	tok := p.peek()
	switch tok.kind {
	case tokLParen:
		p.consume()
		inner, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if p.peek().kind != tokRParen {
			return nil, fmt.Errorf("tanda kurung '(' tidak ditutup pada query DQL")
		}
		p.consume()
		return inner, nil

	case tokWord:
		next := p.peekNext()
		if next.kind == tokColon {
			fieldTok := p.consume()
			p.consume() // ':'
			rf, err := resolveDQLField(fieldTok.val)
			if err != nil {
				return nil, err
			}
			return p.parseFieldValues(rf)
		}
		if next.kind == tokOp {
			fieldTok := p.consume()
			opTok := p.consume()
			rf, err := resolveDQLField(fieldTok.val)
			if err != nil {
				return nil, err
			}
			if !rf.numeric && rf.kind != fieldJSONPath {
				return nil, fmt.Errorf("operator %s hanya didukung untuk field numerik (mis. rule.level, event_count)", opTok.val)
			}
			valTok := p.consume()
			if valTok.kind != tokWord && valTok.kind != tokString {
				return nil, fmt.Errorf("nilai angka wajib setelah operator %s pada field %s", opTok.val, fieldTok.val)
			}
			num, err := strconv.ParseFloat(strings.TrimSpace(valTok.val), 64)
			if err != nil {
				return nil, fmt.Errorf("nilai %q bukan angka valid untuk field %s %s", valTok.val, fieldTok.val, opTok.val)
			}
			return dqlCompareExpr{field: rf, op: opTok.val, num: num}, nil
		}
		p.consume()
		return dqlFreeTextExpr{value: tok.val}, nil

	case tokString:
		p.consume()
		return dqlFreeTextExpr{value: tok.val}, nil

	case tokEOF:
		return nil, fmt.Errorf("ekspresi DQL tidak lengkap")

	default:
		return nil, fmt.Errorf("token tidak valid %q pada query DQL", tok.val)
	}
}

func (p *dqlParser) parseFieldValues(rf resolvedField) (DQLExpr, error) {
	if p.peek().kind == tokLParen {
		p.consume()
		expr, err := p.parseFieldGroupOr(rf)
		if err != nil {
			return nil, err
		}
		if p.peek().kind != tokRParen {
			return nil, fmt.Errorf("tanda kurung '(' tidak ditutup pada daftar nilai field")
		}
		p.consume()
		return expr, nil
	}
	valTok := p.consume()
	if valTok.kind != tokWord && valTok.kind != tokString {
		return nil, fmt.Errorf("nilai wajib diisi setelah ':' pada query DQL")
	}
	if rf.numeric && valTok.val != "*" && !strings.Contains(valTok.val, "*") {
		if _, err := strconv.ParseFloat(strings.TrimSpace(valTok.val), 64); err != nil {
			return nil, fmt.Errorf("nilai %q harus berupa angka untuk field numerik", valTok.val)
		}
	}
	return dqlMatchExpr{field: rf, value: valTok.val}, nil
}

func (p *dqlParser) parseFieldGroupOr(rf resolvedField) (DQLExpr, error) {
	left, err := p.parseFieldGroupAnd(rf)
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokOr {
		p.consume()
		right, err := p.parseFieldGroupAnd(rf)
		if err != nil {
			return nil, err
		}
		left = dqlBinaryExpr{op: "OR", left: left, right: right}
	}
	return left, nil
}

func (p *dqlParser) parseFieldGroupAnd(rf resolvedField) (DQLExpr, error) {
	left, err := p.parseFieldGroupAtom(rf)
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokAnd {
		p.consume()
		right, err := p.parseFieldGroupAtom(rf)
		if err != nil {
			return nil, err
		}
		left = dqlBinaryExpr{op: "AND", left: left, right: right}
	}
	return left, nil
}

func (p *dqlParser) parseFieldGroupAtom(rf resolvedField) (DQLExpr, error) {
	if p.peek().kind == tokNot {
		p.consume()
		inner, err := p.parseFieldGroupAtom(rf)
		if err != nil {
			return nil, err
		}
		return dqlNotExpr{inner: inner}, nil
	}
	if p.peek().kind == tokLParen {
		p.consume()
		inner, err := p.parseFieldGroupOr(rf)
		if err != nil {
			return nil, err
		}
		if p.peek().kind != tokRParen {
			return nil, fmt.Errorf("tanda kurung '(' tidak ditutup pada daftar nilai field")
		}
		p.consume()
		return inner, nil
	}
	tok := p.consume()
	if tok.kind != tokWord && tok.kind != tokString {
		return nil, fmt.Errorf("nilai tidak valid %q di dalam daftar field", tok.val)
	}
	return dqlMatchExpr{field: rf, value: tok.val}, nil
}

// CompiledExcludeRule pairs a persisted ExcludeRule with its parsed DQL AST and tenant match aliases.
type CompiledExcludeRule struct {
	Rule         ExcludeRule
	Expr         DQLExpr
	MatchTenants []string // lowercase source tenant IDs matching this rule; empty means "*" (all)
}

// CompileExcludeRules keeps enabled rules matching workspace (or "all") and parses their DQL.
// Rules with invalid DQL are safely skipped so runtime queries never fail unexpectedly.
func CompileExcludeRules(rules []ExcludeRule, workspace string, toMeco map[string]string) []CompiledExcludeRule {
	ws := normalizeWS(workspace)
	out := make([]CompiledExcludeRule, 0, len(rules))
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		rWS := strings.ToLower(strings.TrimSpace(r.Workspace))
		if rWS != "" && rWS != "all" && rWS != ws {
			continue
		}
		expr, err := ParseDQL(r.DQL)
		if err != nil {
			continue
		}
		tid := strings.TrimSpace(r.TenantID)
		var matchTenants []string
		if tid != "" && tid != "*" && !strings.EqualFold(tid, "all") {
			lower := strings.ToLower(tid)
			matchTenants = append(matchTenants, lower)
			for src, dst := range toMeco {
				if strings.EqualFold(dst, tid) && src != lower {
					matchTenants = append(matchTenants, src)
				}
			}
		}
		out = append(out, CompiledExcludeRule{
			Rule:         r,
			Expr:         expr,
			MatchTenants: matchTenants,
		})
	}
	return out
}

// BuildExcludeSQL returns a parameterized boolean SQL expression matching any row excluded by compiled rules.
// Returns "" when there are no active compiled rules.
func BuildExcludeSQL(compiled []CompiledExcludeRule, alias string, args *[]any) string {
	if len(compiled) == 0 {
		return ""
	}
	p := aliasPrefix(alias)
	parts := make([]string, 0, len(compiled))
	for _, cr := range compiled {
		exprSQL := cr.Expr.ToSQL(alias, args)
		if len(cr.MatchTenants) == 0 {
			parts = append(parts, "("+exprSQL+")")
			continue
		}
		*args = append(*args, cr.MatchTenants)
		tPh := fmt.Sprintf("$%d", len(*args))
		parts = append(parts, fmt.Sprintf("(LOWER(%stenant_id) = ANY(%s) AND (%s))", p, tPh, exprSQL))
	}
	return "(" + strings.Join(parts, " OR ") + ")"
}

// MatchExcludeRules returns the names (or DQL snippets) of all compiled exclude rules matching rec.
func MatchExcludeRules(compiled []CompiledExcludeRule, rec ClusterRecord, mappedTenant string) []string {
	if len(compiled) == 0 {
		return nil
	}
	var matched []string
	recTenant := strings.ToLower(strings.TrimSpace(rec.TenantID))
	for _, cr := range compiled {
		if len(cr.MatchTenants) > 0 {
			okTenant := false
			for _, mt := range cr.MatchTenants {
				if mt == recTenant {
					okTenant = true
					break
				}
			}
			if !okTenant {
				continue
			}
		}
		if cr.Expr.Match(rec, mappedTenant) {
			label := strings.TrimSpace(cr.Rule.Name)
			if label == "" {
				label = strings.TrimSpace(cr.Rule.DQL)
			}
			matched = append(matched, label)
		}
	}
	return matched
}
