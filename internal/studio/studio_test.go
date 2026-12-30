package studio

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestNormalizeDeliveryChannelsOrder(t *testing.T) {
	in := []DeliveryChannelConfig{
		{Key: "telegram_notif", Label: "Telegram", Enabled: true, Order: 99},
		{Key: "pdf_gotenberg", Label: "PDF", Enabled: true, Order: 1},
		{Key: "gdoc_drive", Label: "GDoc", Enabled: false, Order: 3},
	}
	got := NormalizeDeliveryChannelsOrder(in)
	if len(got) != 3 {
		t.Fatalf("expected 3 channels, got %d", len(got))
	}
	if got[0].Key != "pdf_gotenberg" || got[0].Order != 1 || got[1].Key != "gdoc_drive" || got[1].Order != 2 || got[2].Key != "telegram_notif" || got[2].Order != 3 {
		t.Fatalf("unexpected channel order: %+v", got)
	}
}

func TestConfigBundleValidationAndNoSecretsLeak(t *testing.T) {
	valid := ConfigBundle{
		SchemaVersion: BundleSchemaVersion,
		ExportedAt:    time.Now().UTC(),
		GPUHosts:      []GPUHostRecord{{ID: "a30", Name: "Primary GPU", BaseURL: "http://localhost:11434", ConcurrencyLimit: 1}},
	}
	if err := ValidateBundle(valid); err != nil {
		t.Fatalf("expected valid bundle, got %v", err)
	}

	raw, _ := json.Marshal(valid)
	if strings.Contains(strings.ToLower(string(raw)), "encrypted_secrets") || strings.Contains(strings.ToLower(string(raw)), "ciphertext") {
		t.Fatalf("ConfigBundle leaked secret fields: %s", string(raw))
	}

	invalidVer := valid
	invalidVer.SchemaVersion = "wrong"
	if err := ValidateBundle(invalidVer); err == nil {
		t.Fatalf("expected error for wrong schemaVersion")
	}
}

func TestNormalizePipelineConfigValueSocFeed(t *testing.T) {
	k, val, err := normalizePipelineConfigValue("soc_feed_config", map[string]any{
		"enabled":              true,
		"baseUrl":              "http://upstream.example.invalid/api/v1/export",
		"apiKey":               "must-be-stripped",
		"hasApiKey":            true,
		"initialLookbackHours": 24,
	})
	if err != nil || k != "soc_feed_config" {
		t.Fatalf("expected soc_feed_config accepted, got key=%q err=%v", k, err)
	}
	m, ok := val.(map[string]any)
	if !ok {
		t.Fatalf("expected map payload, got %T", val)
	}
	if _, hasKey := m["apiKey"]; hasKey {
		t.Fatalf("expected apiKey stripped from pipeline_configs payload")
	}
	if _, hasFlag := m["hasApiKey"]; hasFlag {
		t.Fatalf("expected hasApiKey stripped from pipeline_configs payload")
	}
	if _, _, err := normalizePipelineConfigValue("unknown_key", map[string]any{}); err == nil {
		t.Fatalf("expected error for unsupported pipeline_configs key")
	}
}
