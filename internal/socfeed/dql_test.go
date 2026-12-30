package socfeed

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParseDQLValidAndInvalid(t *testing.T) {
	valid := []string{
		`rule.id: 31101`,
		`rule.id: 31101 AND rule.level < 7`,
		`agent.name: *staging* OR data.srcip: 10.20.*`,
		`rule.description: "PAM: Login session opened."`,
		`NOT (category: "Web Operational" OR event_count <= 2)`,
		`rule.id: (31101 OR 5501 OR 5502) AND tenant: sgu`,
		`data.win.system.eventID: 4624`,
		`healthcheck`,
		`rule.level >= 10`,
		`rule.id: *`,
	}
	for _, q := range valid {
		if _, err := ParseDQL(q); err != nil {
			t.Errorf("expected valid DQL %q, got error: %v", q, err)
		}
	}

	invalid := []string{
		``,
		`   `,
		`rule.id:`,
		`rule.level >= abc`,
		`(rule.id: 31101`,
		`rule.id: 31101 AND`,
		`NOT`,
		`rule.description: "unclosed`,
		`actor > 10`,
	}
	for _, q := range invalid {
		if _, err := ParseDQL(q); err == nil {
			t.Errorf("expected error for invalid DQL %q, got nil", q)
		}
	}
}

func TestDQLEvalAndPerTenantScoping(t *testing.T) {
	rec := ClusterRecord{
		AggregationID:   "agg_123",
		TenantID:        "sgu",
		Status:          "CLOSED",
		BlockKey:        BlockWebAttack,
		Category:        "Web Attack",
		Subcategory:     "Privilege Escalation",
		ActionTTP:       "PAM Login",
		RuleID:          "5501",
		RuleLevel:       3,
		RuleDescription: "PAM: Login session opened.",
		Actor:           "user:root",
		Target:          "Pradita_EC2",
		EventCount:      20,
		Payload:         json.RawMessage(`{"cluster_metrics":{"max_rule_level":3},"data":{"srcip":"10.20.1.5"}}`),
	}

	cases := []struct {
		dql  string
		want bool
	}{
		{`rule.id: 5501 AND rule.level < 7`, true},
		{`rule.id: (31101 OR 5501)`, true},
		{`rule.description: "PAM: Login session opened."`, true},
		{`agent.name: *ec2`, true},
		{`data.srcip: 10.20.*`, false}, // top-level actor is "user:root"
		{`data.srcip: *root`, true},
		{`data.data.srcip: 10.20.*`, false}, // path is data.srcip in payload
		{`cluster_metrics.max_rule_level: 3`, true},
		{`event_count >= 20 AND NOT (priority: P0)`, true},
		{`priority: P3`, true},
		{`rule.level >= 10`, false},
		{`opened`, true},
	}
	for _, tc := range cases {
		expr, err := ParseDQL(tc.dql)
		if err != nil {
			t.Fatalf("ParseDQL(%q) error: %v", tc.dql, err)
		}
		if got := expr.Match(rec, "SGU-PROD"); got != tc.want {
			t.Errorf("DQL %q Match() = %v, want %v", tc.dql, got, tc.want)
		}
	}

	rules := []ExcludeRule{
		{ID: "r1", Workspace: "asoc", TenantID: "other-tenant", Name: "Other PAM", DQL: `rule.id: 5501`, Enabled: true},
		{ID: "r2", Workspace: "asoc", TenantID: "sgu", Name: "SGU PAM Noise", DQL: `rule.id: 5501 AND rule.level < 7`, Enabled: true},
		{ID: "r3", Workspace: "asoc", TenantID: "*", Name: "Disabled", DQL: `rule.id: 5501`, Enabled: false},
		{ID: "r4", Workspace: "soc", TenantID: "*", Name: "Wrong WS", DQL: `rule.id: 5501`, Enabled: true},
	}
	compiled := CompileExcludeRules(rules, "asoc", map[string]string{"sgu": "SGU-PROD"})
	if len(compiled) != 2 {
		t.Fatalf("expected 2 compiled rules for asoc, got %d", len(compiled))
	}
	matched := MatchExcludeRules(compiled, rec, "SGU-PROD")
	if len(matched) != 1 || matched[0] != "SGU PAM Noise" {
		t.Fatalf("unexpected matched rules: %v", matched)
	}

	var args []any
	sqlExpr := BuildExcludeSQL(compiled, "c", &args)
	if !strings.Contains(sqlExpr, "$1") || !strings.Contains(sqlExpr, "ESCAPE '\\'") {
		t.Fatalf("expected parameterized SQL with ESCAPE, got: %s (args=%v)", sqlExpr, args)
	}
}

func TestDQLSQLInjectionAndLikeEscaping(t *testing.T) {
	q := `rule.description: "100%_test' OR 1=1;--"`
	expr, err := ParseDQL(q)
	if err != nil {
		t.Fatalf("ParseDQL failed: %v", err)
	}
	var args []any
	sqlExpr := expr.ToSQL("c", &args)
	if strings.Contains(sqlExpr, "OR 1=1") {
		t.Fatalf("SQL injection leaked into generated SQL: %s", sqlExpr)
	}
	if len(args) != 1 {
		t.Fatalf("expected 1 bound parameter, got %d (%v)", len(args), args)
	}
	gotArg, _ := args[0].(string)
	if !strings.Contains(gotArg, `\%`) || !strings.Contains(gotArg, `\_`) {
		t.Fatalf("expected LIKE wildcards %% and _ to be escaped, got %q", gotArg)
	}
}
