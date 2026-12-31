package actor

import (
	"reflect"
	"strings"
	"testing"
)

func TestClassifyPriorActivityLabel(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"empty", "   ", ""},
		{"sqli", "Multiple SQL injection attempts detected", "SQL Injection"},
		{"xss", "Web application XSS payload in query", "Cross-Site Scripting (XSS)"},
		{"rce", "Possible Remote Code Execution (Shellshock)", "Remote Code / Command Execution"},
		{"lfi", "Path traversal attempt reading /etc/passwd", "Path Traversal / File Inclusion"},
		{"webshell", "Suspicious webshell file detected", "Malware / Webshell"},
		{"ssh", "sshd: Multiple authentication failures from IP", "SSH Attack / Brute Force"},
		{"rdp", "Windows RDP brute force attempt", "RDP Brute Force"},
		{"ftp", "vsftpd failed login burst", "FTP Brute Force"},
		{"mail", "Roundcube webmail login failed", "Mail / Webmail Brute Force"},
		{"auth_wp", "WordPress wp-login brute force attack", "Brute Force Autentikasi / Login"},
		{"web_attack", "Multiple common web attacks from same source ip.", "Web Attack"},
		{"web_scan", "Nikto web scan detected (404 burst)", "Pemindaian / Reconnaissance Web"},
		{"dos", "Excessive request flood / possible DDoS", "Flooding / DoS"},
		{"net_probe", "Firewall blocked connection port scan", "Pemindaian Jaringan / Port"},
		{"unknown_generic", "Custom alert XYZ for tenant-secret-org on host srv-internal-99 (10.20.30.40)", "Aktivitas Serangan Terdeteksi"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyPriorActivityLabel(tc.in)
			if got != tc.want {
				t.Fatalf("ClassifyPriorActivityLabel(%q) = %q, want %q", tc.in, got, tc.want)
			}
			// Zero-leakage check: no raw custom tenant/host/IP substring may survive.
			lower := strings.ToLower(got)
			for _, forbidden := range []string{"tenant-secret-org", "srv-internal-99", "10.20.30.40"} {
				if strings.Contains(lower, forbidden) {
					t.Fatalf("label leaked forbidden substring %q: %q", forbidden, got)
				}
			}
		})
	}
}

func TestFilterPublicHistoryIPs(t *testing.T) {
	in := []string{
		"127.0.0.1",
		"10.0.0.5",
		"172.16.1.2",
		"192.168.10.20",
		"169.254.1.1",
		"0.0.0.0",
		"224.0.0.1",
		"not-an-ip",
		"198.51.100.10",
		"198.51.100.10", // duplicate
		"::ffff:203.0.113.5",
		"2001:db8::1",
	}
	got := filterPublicHistoryIPs(in)
	want := []string{"198.51.100.10", "203.0.113.5", "2001:db8::1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("filterPublicHistoryIPs = %v, want %v", got, want)
	}
}

func TestAggregatePriorHistoryRows(t *testing.T) {
	rows := []priorHistoryRow{
		{ip: "198.51.100.10", ruleDesc: "Multiple common web attacks from same source ip."},
		{ip: "198.51.100.10", ruleDesc: "SQL injection attempt"},
		{ip: "198.51.100.10", ruleDesc: "SQL injection attempt"},
		{ip: "198.51.100.10", ruleDesc: "sshd: failed password"},
		{ip: "198.51.100.10", ruleDesc: "XSS payload"},
		{ip: "198.51.100.10", ruleDesc: "Webshell detected"}, // 5th distinct category -> capped at 4
		{ip: "203.0.113.20", ruleDesc: "   "},                 // empty -> omitted
	}
	got := aggregatePriorHistoryRows(rows)
	if _, exists := got["203.0.113.20"]; exists {
		t.Fatalf("expected IP with only empty ruleDesc to be omitted, got %v", got)
	}
	acts := got["198.51.100.10"]
	if len(acts) != 4 {
		t.Fatalf("expected 4 capped activities, got %d: %v", len(acts), acts)
	}
	if acts[0] != "SQL Injection" {
		t.Fatalf("expected most frequent label SQL Injection first, got %v", acts)
	}
	// Remaining ties ordered alphabetically: Cross-Site Scripting (XSS), Malware / Webshell, SSH Attack / Brute Force
	want := []string{"SQL Injection", "Cross-Site Scripting (XSS)", "Malware / Webshell", "SSH Attack / Brute Force"}
	if !reflect.DeepEqual(acts, want) {
		t.Fatalf("unexpected ordered activities: got %v, want %v", acts, want)
	}
}
