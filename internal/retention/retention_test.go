package retention

import "testing"

func TestNormalizeRetentionDaysBounds(t *testing.T) {
	if got := NormalizeRetentionDays(0); got != 30 {
		t.Fatalf("expected default 30, got %d", got)
	}
	if got := NormalizeRetentionDays(-5); got != 30 {
		t.Fatalf("expected default 30 for negative, got %d", got)
	}
	if got := NormalizeRetentionDays(90); got != 90 {
		t.Fatalf("expected 90, got %d", got)
	}
	if got := NormalizeRetentionDays(99999); got != 3650 {
		t.Fatalf("expected capped 3650, got %d", got)
	}
}

func TestNormalizeSweepHoursBounds(t *testing.T) {
	if got := NormalizeSweepHours(0); got != 6 {
		t.Fatalf("expected default 6, got %d", got)
	}
	if got := NormalizeSweepHours(-3); got != 6 {
		t.Fatalf("expected default 6 for negative, got %d", got)
	}
	if got := NormalizeSweepHours(24); got != 24 {
		t.Fatalf("expected 24, got %d", got)
	}
	if got := NormalizeSweepHours(500); got != 168 {
		t.Fatalf("expected capped 168, got %d", got)
	}
}

func TestParsePolicyFromRuntime(t *testing.T) {
	def := ParsePolicyFromRuntime(nil)
	if !def.AutoEnabled || def.StepPayloadRetentionDays != 30 || def.RawAlertRetentionDays != 30 || def.SweepIntervalHours != 6 {
		t.Fatalf("unexpected default policy: %+v", def)
	}

	legacy := ParsePolicyFromRuntime([]byte(`{"stepPayloadRetentionDays": 45}`))
	if !legacy.AutoEnabled || legacy.StepPayloadRetentionDays != 45 || legacy.RawAlertRetentionDays != 45 || legacy.SweepIntervalHours != 6 {
		t.Fatalf("expected legacy rawAlertRetentionDays to inherit stepPayloadRetentionDays=45, got %+v", legacy)
	}

	custom := ParsePolicyFromRuntime([]byte(`{
		"autoRetentionEnabled": false,
		"stepPayloadRetentionDays": 14,
		"rawAlertRetentionDays": 9000,
		"retentionSweepHours": 200
	}`))
	if custom.AutoEnabled || custom.StepPayloadRetentionDays != 14 || custom.RawAlertRetentionDays != 3650 || custom.SweepIntervalHours != 168 {
		t.Fatalf("unexpected custom/clamped policy: %+v", custom)
	}
}
