package socfeed

import "strings"

// BlockKey constants for the 6 Bento Blocks.
const (
	BlockMalwareC2      = "malware_c2"
	BlockWebAttack      = "web_attack"
	BlockAuthCredential = "auth_credential"
	BlockReconDiscovery = "recon_discovery"
	BlockCVEVuln        = "cve_vuln"
	BlockSystemOps      = "system_ops"
)

// BlockMeta describes one of the 6 canonical Bento Blocks.
type BlockMeta struct {
	Key          string
	Title        string
	BasePriority string
}

var orderedBlocks = []BlockMeta{
	{Key: BlockMalwareC2, Title: "Malware, Ransomware & C2", BasePriority: "P0"},
	{Key: BlockWebAttack, Title: "Web Attack & Intrusion", BasePriority: "P0"},
	{Key: BlockAuthCredential, Title: "Auth & Credential", BasePriority: "P1"},
	{Key: BlockReconDiscovery, Title: "Recon & Discovery", BasePriority: "P2"},
	{Key: BlockCVEVuln, Title: "CVE & Vulnerability", BasePriority: "P2"},
	{Key: BlockSystemOps, Title: "System, Cloud & Ops", BasePriority: "P3"},
}

// OrderedBlocks returns the canonical 6 Bento Block definitions.
func OrderedBlocks() []BlockMeta {
	out := make([]BlockMeta, len(orderedBlocks))
	copy(out, orderedBlocks)
	return out
}

// Exact mapping of the 20 official config/taxonomy_v2_1.json (v2.2) categories (+ legacy aliases).
var categoryToBlock = map[string]string{
	// 1. Malware, Ransomware & C2 (4)
	"ransomware":            BlockMalwareC2,
	"rootkit / backdoor":    BlockMalwareC2,
	"virus / trojan (yara)": BlockMalwareC2,
	"command & control (c2)": BlockMalwareC2,
	"command & control":     BlockMalwareC2,

	// 2. Web Attack & Intrusion (4)
	"web attack":           BlockWebAttack,
	"exploitation / rce":   BlockWebAttack,
	"lateral movement":     BlockWebAttack,
	"privilege escalation": BlockWebAttack,

	// 3. Auth & Credential (3)
	"auth anomaly": BlockAuthCredential,
	"auth failure": BlockAuthCredential,
	"auth success": BlockAuthCredential,

	// 4. Recon & Discovery (1)
	"recon / scan": BlockReconDiscovery,

	// 5. CVE & Vulnerability (5)
	"cve detected":                      BlockCVEVuln,
	"missing patch / outdated software": BlockCVEVuln,
	"missing patch / outdated":          BlockCVEVuln,
	"sca / cis benchmark":               BlockCVEVuln,
	"file integrity (fim)":              BlockCVEVuln,
	"policy violation":                  BlockCVEVuln,

	// 6. System, Cloud & Ops (3)
	"web operational":         BlockSystemOps,
	"service health / error":  BlockSystemOps,
	"container event":         BlockSystemOps,
	"cloud / container event": BlockSystemOps,
}

// ResolveBlockKey maps upstream taxonomy fields to one of the 6 Bento Blocks.
func ResolveBlockKey(category, subcategory, primaryCategory, domain string) string {
	for _, raw := range []string{category, subcategory, primaryCategory} {
		key := strings.ToLower(strings.TrimSpace(raw))
		if key == "" {
			continue
		}
		if block, ok := categoryToBlock[key]; ok {
			return block
		}
	}

	// Fallback by domain/primary_category/category when subcategory is absent or generic (e.g., "General").
	for _, raw := range []string{domain, primaryCategory, category} {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "malware":
			return BlockMalwareC2
		case "attack":
			return BlockWebAttack
		case "identity / access", "identity/access", "identity":
			return BlockAuthCredential
		case "vulnerability", "configuration / compliance", "compliance":
			return BlockCVEVuln
		case "system / availability", "system":
			return BlockSystemOps
		}
	}
	return BlockSystemOps
}

// PriorityForCluster computes display priority P0..P3 from top-level rule_level (preferred),
// falling back to OCSF severity ID and block key.
func PriorityForCluster(blockKey string, ruleLevel, ocsfSeverityID int) string {
	switch {
	case ruleLevel >= 15:
		return "P0"
	case ruleLevel >= 12:
		if blockKey == BlockMalwareC2 || blockKey == BlockWebAttack {
			return "P0"
		}
		return "P1"
	case ruleLevel >= 7:
		if blockKey == BlockMalwareC2 {
			return "P1"
		}
		return "P2"
	case ruleLevel > 0:
		return "P3"
	}
	switch {
	case ocsfSeverityID >= 5:
		return "P0"
	case ocsfSeverityID == 4:
		if blockKey == BlockMalwareC2 || blockKey == BlockWebAttack {
			return "P0"
		}
		return "P1"
	case ocsfSeverityID == 3:
		if blockKey == BlockMalwareC2 {
			return "P1"
		}
		return "P2"
	case ocsfSeverityID > 0:
		return "P3"
	}
	switch blockKey {
	case BlockMalwareC2, BlockWebAttack:
		return "P0"
	case BlockAuthCredential:
		return "P1"
	case BlockReconDiscovery, BlockCVEVuln:
		return "P2"
	default:
		return "P3"
	}
}

// RuleLevelFromOCSF maps upstream OCSF severity ID (or block fallback) to an approximate Wazuh rule.level.
func RuleLevelFromOCSF(ocsfSeverityID int, blockKey string) int {
	switch {
	case ocsfSeverityID >= 5:
		return 15
	case ocsfSeverityID == 4:
		return 12
	case ocsfSeverityID == 3:
		return 9
	case ocsfSeverityID == 2:
		return 5
	case ocsfSeverityID == 1:
		return 3
	}
	switch blockKey {
	case BlockMalwareC2, BlockWebAttack:
		return 12
	case BlockAuthCredential:
		return 9
	case BlockReconDiscovery, BlockCVEVuln:
		return 7
	default:
		return 5
	}
}

func priorityRank(p string) int {
	switch strings.ToUpper(strings.TrimSpace(p)) {
	case "P0":
		return 4
	case "P1":
		return 3
	case "P2":
		return 2
	case "P3":
		return 1
	default:
		return 0
	}
}

// PriorityCaseSQL returns the PostgreSQL CASE expression matching PriorityForCluster exactly.
// Pass "" for an unqualified table reference or a table alias such as "c".
func PriorityCaseSQL(alias string) string {
	p := ""
	if trimmed := strings.TrimSpace(alias); trimmed != "" {
		p = trimmed + "."
	}
	return "CASE " +
		"WHEN COALESCE(" + p + "rule_level, 0) >= 15 THEN 'P0' " +
		"WHEN COALESCE(" + p + "rule_level, 0) >= 12 THEN CASE WHEN " + p + "block_key IN ('malware_c2','web_attack') THEN 'P0' ELSE 'P1' END " +
		"WHEN COALESCE(" + p + "rule_level, 0) >= 7 THEN CASE WHEN " + p + "block_key = 'malware_c2' THEN 'P1' ELSE 'P2' END " +
		"WHEN COALESCE(" + p + "rule_level, 0) > 0 THEN 'P3' " +
		"WHEN COALESCE(" + p + "ocsf_severity_id, 0) >= 5 THEN 'P0' " +
		"WHEN COALESCE(" + p + "ocsf_severity_id, 0) = 4 THEN CASE WHEN " + p + "block_key IN ('malware_c2','web_attack') THEN 'P0' ELSE 'P1' END " +
		"WHEN COALESCE(" + p + "ocsf_severity_id, 0) = 3 THEN CASE WHEN " + p + "block_key = 'malware_c2' THEN 'P1' ELSE 'P2' END " +
		"WHEN COALESCE(" + p + "ocsf_severity_id, 0) > 0 THEN 'P3' " +
		"WHEN " + p + "block_key IN ('malware_c2','web_attack') THEN 'P0' " +
		"WHEN " + p + "block_key = 'auth_credential' THEN 'P1' " +
		"WHEN " + p + "block_key IN ('recon_discovery','cve_vuln') THEN 'P2' " +
		"ELSE 'P3' END"
}
