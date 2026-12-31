package pipeline

import (
	"fmt"
	"strings"
	"testing"

	"github.com/HETSHI-PLAY/diptera/internal/enrich"
)

func TestBuildCompactEvidenceDossier_N8NIPCappingAndSizeBudget(t *testing.T) {
	t.Run("caps malicious IPs and omits non-malicious IPs under 15KB budget", func(t *testing.T) {
		var rawAlerts []string
		ipIntel := map[string]enrich.IPIntel{}
		sourceCounts := map[string]int{}
		sourceIPs := make([]string, 0, 300)

		for i := 0; i < 300; i++ {
			ip := fmt.Sprintf("198.51.%d.%d", i/250+1, i%250+1)
			sourceIPs = append(sourceIPs, ip)
			hits := 1 + (i % 7)
			sourceCounts[ip] = hits

			score := 10
			if i < 200 {
				// 200 malicious IPs (scores 50..100)
				score = 50 + (i % 51)
			}
			ipIntel[ip] = enrich.IPIntel{
				IP:               ip,
				Score:            score,
				Country:          "US",
				ASN:              fmt.Sprintf("AS%d", 10000+i),
				ISP:              fmt.Sprintf("Provider-%d Long Hosting Corporation LLC", i),
				ReputationSource: "abuseipdb",
			}
			if i < 10 {
				rawAlerts = append(rawAlerts, fmt.Sprintf(
					`{"timestamp":"2026-12-14T10:%02d:00+07:00","rule":{"id":"31104","level":10,"description":"Web attack attempt"},"agent":{"id":"001","name":"web-01","ip":"10.10.10.10"},"data":{"srcip":%q,"dstip":"10.10.10.10","url":"/wp-login.php?q=%s","status":"403"},"full_log":"%s"}`,
					i, ip, strings.Repeat("a", 120), strings.Repeat("PAYLOAD_SAMPLE_", 30),
				))
			}
		}

		batch := BatchParseResult{
			TotalInput:     300,
			UniqueCount:    300,
			SourceIPs:      sourceIPs,
			SourceIPCounts: sourceCounts,
			TargetIPs:      []string{"10.10.10.10"},
			AffectedAgents: []string{"web-01"},
			AffectedAgentIPs: map[string]string{
				"web-01": "10.10.10.10",
			},
			RuleIDs:          []string{"31104"},
			RuleDescriptions: []string{"Web attack attempt"},
			RuleGroups:       []string{"web", "attack"},
			MaxRuleLevel:     10,
			LogSources:       []string{"/var/log/nginx/access.log"},
			Endpoints:        []string{"/wp-login.php"},
			HTTPMethods:      []string{"POST"},
			HTTPStatusCounts: map[int]int{403: 300},
		}
		// Add a few realistic sample alerts
		parsedSamples, err := ParseRawAlerts("[" + strings.Join(rawAlerts, ",") + "]")
		if err != nil {
			t.Fatalf("ParseRawAlerts failed: %v", err)
		}
		batch.Alerts = parsedSamples.Alerts

		clsCtx := ClassifyBatch("tenant-alpha", batch, 100)
		origin := ClassifySourceAddresses(batch.SourceIPs, batch.TargetIPs)

		dossier, serialized := BuildCompactEvidenceDossier("Tenant Alpha", clsCtx, batch, origin, ipIntel, nil, nil, "")

		if len(serialized) > 15000 {
			t.Fatalf("expected serialized dossier <= 15000 bytes, got %d", len(serialized))
		}

		ipSummary, ok := dossier["ip_intelligence_summary"].(map[string]any)
		if !ok {
			t.Fatalf("missing ip_intelligence_summary")
		}
		if _, hasOldKey := ipSummary["other_ips"]; hasOldKey {
			t.Fatalf("unbounded other_ips key must not be present")
		}
		if _, hasNonMalicious := ipSummary["top_non_malicious_ips"]; hasNonMalicious {
			t.Fatalf("top_non_malicious_ips must be omitted when malicious IPs exist")
		}

		malList, ok := ipSummary["malicious_ips"].([]map[string]any)
		if !ok {
			t.Fatalf("expected malicious_ips slice, got %T", ipSummary["malicious_ips"])
		}
		if len(malList) == 0 || len(malList) > 25 {
			t.Fatalf("expected 1..25 capped malicious_ips, got %d", len(malList))
		}
		// Must be sorted descending by score
		if firstScore, _ := malList[0]["score"].(int); firstScore != 100 {
			t.Fatalf("expected highest score 100 first, got %v", malList[0]["score"])
		}
		expectedAdditional := 200 - len(malList)
		if gotAdd, _ := ipSummary["additional_malicious_ips_in_ioc_table"].(int); gotAdd != expectedAdditional {
			t.Fatalf("expected additional_malicious_ips_in_ioc_table=%d, got %v", expectedAdditional, ipSummary["additional_malicious_ips_in_ioc_table"])
		}
		if gotMalCount, _ := ipSummary["malicious_ip_count_gte_50"].(int); gotMalCount != 200 {
			t.Fatalf("expected malicious_ip_count_gte_50=200, got %v", gotMalCount)
		}
	})

	t.Run("caps top_non_malicious_ips to 6 when no malicious IPs exist", func(t *testing.T) {
		ipIntel := map[string]enrich.IPIntel{}
		sourceCounts := map[string]int{}
		sourceIPs := make([]string, 0, 50)
		for i := 0; i < 50; i++ {
			ip := fmt.Sprintf("203.0.113.%d", i+1)
			sourceIPs = append(sourceIPs, ip)
			sourceCounts[ip] = i + 1
			ipIntel[ip] = enrich.IPIntel{
				IP:               ip,
				Score:            i % 20, // all < 50
				Country:          "ID",
				ASN:              "AS7713",
				ReputationSource: "abuseipdb",
			}
		}

		batch := BatchParseResult{
			TotalInput:     100,
			UniqueCount:    50,
			SourceIPs:      sourceIPs,
			SourceIPCounts: sourceCounts,
			TargetIPs:      []string{"10.10.10.10"},
		}
		clsCtx := ClassifyBatch("tenant-alpha", batch, 19)
		origin := ClassifySourceAddresses(batch.SourceIPs, batch.TargetIPs)

		dossier, serialized := BuildCompactEvidenceDossier("Tenant Alpha", clsCtx, batch, origin, ipIntel, nil, nil, "")
		if len(serialized) > 15000 {
			t.Fatalf("expected serialized dossier <= 15000 bytes, got %d", len(serialized))
		}
		ipSummary := dossier["ip_intelligence_summary"].(map[string]any)
		if malList, _ := ipSummary["malicious_ips"].([]map[string]any); len(malList) != 0 {
			t.Fatalf("expected 0 malicious_ips, got %d", len(malList))
		}
		topClean, ok := ipSummary["top_non_malicious_ips"].([]map[string]any)
		if !ok {
			t.Fatalf("expected top_non_malicious_ips when no malicious IPs exist")
		}
		if len(topClean) != 6 {
			t.Fatalf("expected top_non_malicious_ips capped at 6, got %d", len(topClean))
		}
		if totalUnique, _ := ipSummary["total_unique_ips"].(int); totalUnique != 50 {
			t.Fatalf("expected total_unique_ips=50, got %v", totalUnique)
		}
	})
}

func TestBuildIOCRows_N8NParityOrderingAndMandatoryHashRow(t *testing.T) {
	ips := []string{"192.168.1.50", "203.0.113.10", "34.128.104.90", "2001:db8::5"}
	ipCounts := map[string]int{
		"192.168.1.50":  10,
		"203.0.113.10":  2,
		"34.128.104.90": 1,
		"2001:db8::5":   5,
	}
	intel := map[string]enrich.IPIntel{
		"34.128.104.90": {
			IP:               "34.128.104.90",
			Score:            36,
			Country:          "ID",
			ASN:              "AS396982",
			ISP:              "Google LLC",
			ReputationSource: "abuseipdb",
		},
		"203.0.113.10": {
			IP:               "203.0.113.10",
			Score:            0,
			Country:          "US",
			ASN:              "AS13335",
			ISP:              "Cloudflare",
			ReputationSource: "abuseipdb",
		},
		"2001:db8::5": {
			IP:               "2001:db8::5",
			Score:            92,
			Country:          "DE",
			ASN:              "AS24940",
			ISP:              "Hetzner",
			ReputationSource: "abuseipdb",
		},
	}
	origin := ClassifySourceAddresses(ips, []string{"10.0.0.5"})

	out := BuildIOCRows(ips, ipCounts, intel, nil, nil, origin, "True Positive")
	lines := strings.Split(out, "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 IoC rows (4 IPs + 1 mandatory Hash), got %d:\n%s", len(lines), out)
	}
	// Row 0: highest malicious public IP (IPv6 92%)
	if !strings.HasPrefix(lines[0], "| IPv6 | 2001:db8::5 | Germany (AS24940 Hetzner) | 92% [Malicious / High Risk] | Threat Intel AbuseIPDB: Malicious / High Risk |") {
		t.Fatalf("unexpected row 0: %s", lines[0])
	}
	// Row 1: next public score 36% (Indonesia + Google LLC + Suspicious / Moderate Risk)
	if !strings.HasPrefix(lines[1], "| IPv4 | 34.128.104.90 | Indonesia (AS396982 Google LLC) | 36% [Suspicious / Moderate Risk] | Threat Intel AbuseIPDB: Suspicious / Moderate Risk |") {
		t.Fatalf("unexpected row 1: %s", lines[1])
	}
	// Row 2: benign public IP 0%
	if !strings.HasPrefix(lines[2], "| IPv4 | 203.0.113.10 | United States (AS13335 Cloudflare) | 0% [Clean / 0% Abuse Confidence] |") {
		t.Fatalf("unexpected row 2: %s", lines[2])
	}
	// Row 3: internal IP at bottom before Hash
	if !strings.HasPrefix(lines[3], "| IPv4 | 192.168.1.50 | Internal / Private Network | N/A |") {
		t.Fatalf("expected internal IP below public IPs, got row 3: %s", lines[3])
	}
	// Row 4: mandatory Hash empty row
	if lines[4] != "| Hash | Tidak ditemukan indicator terkait | N/A | N/A | N/A |" {
		t.Fatalf("expected mandatory empty Hash row, got: %s", lines[4])
	}
}

func TestBuildSSHPortSeparatorsUseCommaSpace(t *testing.T) {
	batch := BatchParseResult{
		TotalInput:  4,
		UniqueCount: 4,
		DstPorts:    []string{"22", "2222", "2022"},
		SrcUsers:    []string{"root", "admin"},
		TargetIPs:   []string{"10.10.10.10"},
	}
	ctx := CaseContext{
		Host:            "ssh-bastion-01",
		IsSSHBruteForce: true,
		DominantVector:  "SSH Brute Force",
	}
	origin := ClassifySourceAddresses([]string{"185.220.101.1"}, batch.TargetIPs)

	detail := BuildDetailAlertRows(ctx, batch, origin)
	if !strings.Contains(detail, "sshd (TCP Port 22, 2222, 2022)") || strings.Contains(detail, "22/2222") {
		t.Fatalf("expected ', ' port separator in detail rows, got:\n%s", detail)
	}
	ioa := BuildIOARows(ctx, batch, "True Positive")
	if !strings.Contains(ioa, "| Layanan Target | TCP 22, 2222, 2022 (OpenSSH Daemon / sshd) |") || strings.Contains(ioa, "22/2222") {
		t.Fatalf("expected ', ' port separator in IoA rows, got:\n%s", ioa)
	}
	if !strings.Contains(ioa, "| Payload | Tidak ditemukan indikator terkait | N/A |") {
		t.Fatalf("expected SSH empty Payload fallback row, got:\n%s", ioa)
	}
}

func TestFactualListsUnlimitedAndWebIOAFullRows(t *testing.T) {
	// 20 ports including slash-separated raw entry -> must all appear with ", " and zero "lainnya"
	ports := make([]string, 0, 20)
	ports = append(ports, "22/2222")
	for p := 8001; p <= 8019; p++ {
		ports = append(ports, fmt.Sprintf("%d", p))
	}
	portList := formatPortList(ports, 0, "22")
	if strings.Contains(portList, "/") || strings.Contains(strings.ToLower(portList), "lainnya") {
		t.Fatalf("expected full comma-space port list without slash or lainnya, got: %s", portList)
	}
	for _, want := range []string{"22", "2222", "8001", "8019"} {
		if !strings.Contains(portList, want) {
			t.Fatalf("expected port %s in %s", want, portList)
		}
	}

	// 12 endpoints & 10 users -> must all appear unclipped in Detail, Chronology, and IoA
	endpoints := make([]string, 0, 12)
	users := make([]string, 0, 10)
	var alerts []ParsedAlert
	for i := 1; i <= 12; i++ {
		ep := fmt.Sprintf("/api/v1/resource/segment-very-long-endpoint-path-%02d/%s", i, strings.Repeat("x", 130))
		endpoints = append(endpoints, ep)
		alerts = append(alerts, ParsedAlert{
			Timestamp:  "2026-12-15T09:00:00+07:00",
			SrcIP:      "185.220.101.44",
			DstIP:      "10.10.10.10",
			HTTPMethod: "POST",
			Endpoint:   ep,
			HTTPStatus: 403,
			UserAgent:  "sqlmap/1.8",
		})
	}
	for i := 1; i <= 10; i++ {
		users = append(users, fmt.Sprintf("user_%02d", i))
	}

	batch := BatchParseResult{
		Alerts:           alerts,
		Primary:          alerts[0],
		TotalInput:       12,
		UniqueCount:      12,
		SourceIPs:        []string{"185.220.101.44"},
		TargetIPs:        []string{"10.10.10.10"},
		DstPorts:         ports,
		SrcUsers:         users,
		Endpoints:        endpoints,
		HTTPMethods:      []string{"POST"},
		UserAgents:       []string{"sqlmap/1.8"},
		RuleIDs:          []string{"31104"},
		RuleDescriptions: []string{"Web attack"},
		Payloads:         []string{"id=1 UNION SELECT password FROM users"},
	}
	ctx := CaseContext{
		Host:           "web-01",
		DominantVector: "SQL Injection",
	}
	origin := ClassifySourceAddresses(batch.SourceIPs, batch.TargetIPs)

	detail := BuildDetailAlertRows(ctx, batch, origin)
	chrono := BuildChronologyRows(ctx, batch)
	ioa := BuildIOARows(ctx, batch, "True Positive")

	lastEndpoint := endpoints[len(endpoints)-1]
	// User-requested parity: Detail Alert, Chronology, and IoA preserve all unique endpoints/paths untruncated & deduplicated.
	for _, viewName := range []struct {
		name, body string
	}{
		{"detail", detail},
		{"chrono", chrono},
		{"ioa", ioa},
	} {
		if !strings.Contains(viewName.body, endpoints[0]) || !strings.Contains(viewName.body, lastEndpoint) {
			t.Fatalf("expected complete untruncated endpoints including %q in %s:\n%s", lastEndpoint, viewName.name, viewName.body)
		}
		if strings.Contains(viewName.body, "variasi endpoint lain") || strings.Contains(viewName.body, "variasi pola lain") {
			t.Fatalf("unexpected endpoint shortening in %s:\n%s", viewName.name, viewName.body)
		}
	}
	for _, wantRow := range []string{
		"| URL / Endpoint |",
		"| Request / Pattern | `POST · sqlmap` |",
		"| Payload | `id=1 UNION SELECT password FROM users` |",
		"| Hash | Tidak ditemukan indikator terkait | N/A |",
	} {
		if !strings.Contains(ioa, wantRow) {
			t.Fatalf("expected IoA row prefix %q in:\n%s", wantRow, ioa)
		}
	}

	// Empty web alert indicators -> all missing rows must say "Tidak ditemukan indikator terkait"
	emptyBatch := BatchParseResult{
		Primary: ParsedAlert{RuleDescription: ""},
	}
	emptyIOA := BuildIOARows(CaseContext{Host: "web-01"}, emptyBatch, "False Positive")
	for _, wantEmpty := range []string{
		"| URL / Endpoint | Tidak ditemukan indikator terkait | N/A |",
		"| Request / Pattern | Tidak ditemukan indikator terkait | N/A |",
		"| Payload | Tidak ditemukan indikator terkait | N/A |",
		"| Hash | Tidak ditemukan indikator terkait | N/A |",
	} {
		if !strings.Contains(emptyIOA, wantEmpty) {
			t.Fatalf("expected empty indicator row %q in:\n%s", wantEmpty, emptyIOA)
		}
	}
}

func TestSSHEphemeralClientPortDoesNotPolluteDstPort(t *testing.T) {
	payload := `[
		{"_id":"ssh5710","@timestamp":"2026-12-16T03:56:53Z","agent":{"name":"WEB_PRASMUL","ip":"172.31.133.108"},"rule":{"id":"5710","level":5,"description":"sshd: Attempt to login using a non-existent user","groups":["syslog","sshd","invalid_login"]},"data":{"srcip":"159.65.125.39"},"full_log":"Dec 16 10:56:53 web sshd[1234]: Failed password for invalid user ubuntu from 159.65.125.39 port 34064 ssh2"},
		{"_id":"ssh5503","@timestamp":"2026-12-16T03:57:00Z","agent":{"name":"WEB_PRASMUL","ip":"172.31.133.108"},"rule":{"id":"5503","level":5,"description":"PAM: User login failed.","groups":["pam","syslog","authentication_failed"]},"data":{"srcip":"172.188.89.41"},"full_log":"Dec 16 10:57:00 web sshd[1235]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=172.188.89.41 user=root"}
	]`
	batch, err := ParseRawAlerts(payload)
	if err != nil {
		t.Fatalf("ParseRawAlerts failed: %v", err)
	}
	if len(batch.Alerts) != 2 {
		t.Fatalf("expected 2 alerts, got %d", len(batch.Alerts))
	}
	var a5710 *ParsedAlert
	for i := range batch.Alerts {
		if batch.Alerts[i].RuleID == "5710" {
			a5710 = &batch.Alerts[i]
			break
		}
	}
	if a5710 == nil {
		t.Fatalf("missing Rule 5710 alert")
	}
	if a5710.SrcPort != "34064" || a5710.DstPort != "" {
		t.Fatalf("expected SrcPort=34064 and DstPort=\"\", got SrcPort=%q DstPort=%q", a5710.SrcPort, a5710.DstPort)
	}
	if len(batch.DstPorts) != 0 {
		t.Fatalf("expected empty batch.DstPorts without ephemeral client ports, got %v", batch.DstPorts)
	}
	if len(batch.SrcPorts) != 1 || batch.SrcPorts[0] != "34064" {
		t.Fatalf("expected batch.SrcPorts=[34064], got %v", batch.SrcPorts)
	}

	ctx := ClassifyBatch("prasetiyamulya", batch, 0)
	origin := ClassifySourceAddresses(batch.SourceIPs, batch.TargetIPs)

	chrono := BuildChronologyRows(ctx, batch)
	if !strings.Contains(chrono, "| 159.65.125.39:34064 | 172.31.133.108 (sshd) |") || strings.Contains(chrono, ":22") {
		t.Fatalf("expected source IP:port and clean target 172.31.133.108 (sshd) without :22 in chronology, got:\n%s", chrono)
	}
	detail := BuildDetailAlertRows(ctx, batch, origin)
	if !strings.Contains(detail, "| Layanan Target | sshd (OpenSSH Daemon) |") || !strings.Contains(detail, "| Port Sumber | 34064 |") || strings.Contains(detail, "Port 22") {
		t.Fatalf("expected clean Layanan Target sshd (OpenSSH Daemon) without Port 22 and Port Sumber 34064 in detail, got:\n%s", detail)
	}
	ioa := BuildIOARows(ctx, batch, "True Positive")
	if !strings.Contains(ioa, "| Layanan Target | OpenSSH Daemon (sshd) |") || !strings.Contains(ioa, "| Port Sumber | TCP 34064 |") || strings.Contains(ioa, "TCP 22") {
		t.Fatalf("expected clean Layanan Target OpenSSH Daemon (sshd) without TCP 22 and Port Sumber TCP 34064 in IoA, got:\n%s", ioa)
	}
}

func TestSSHMultiAlertRecordsSourcePortsPAMAndDisconnectedInvalidUser(t *testing.T) {
	payload := `[
		{"_id":"ssh1","@timestamp":"2026-12-17T03:00:18.437Z","agent":{"name":"koha-latest","ip":"10.10.10.50"},"rule":{"id":"5760","level":5,"description":"sshd: authentication failed.","groups":["syslog","sshd","authentication_failed"]},"data":{"srcip":"220.80.103.232","srcport":"44200","dstuser":"root"},"full_log":"Dec 17 03:00:16 koha-latest sshd[2381649]: Failed password for root from 220.80.103.232 port 44200 ssh2"},
		{"_id":"ssh2","@timestamp":"2026-12-17T03:00:16.433Z","agent":{"name":"koha-latest","ip":"10.10.10.50"},"rule":{"id":"5503","level":5,"description":"PAM: User login failed.","groups":["pam","syslog","authentication_failed"]},"data":{"srcip":"220.80.103.232"},"full_log":"Dec 17 03:00:14 koha-latest sshd[2381649]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=220.80.103.232  user=root"},
		{"_id":"ssh3","@timestamp":"2026-12-17T03:00:08.426Z","agent":{"name":"koha-latest","ip":"10.10.10.50"},"rule":{"id":"5760","level":5,"description":"sshd: authentication failed.","groups":["syslog","sshd","authentication_failed"]},"data":{"srcip":"162.215.223.91","srcport":"59372","dstuser":"root"},"full_log":"Dec 17 03:00:06 koha-latest sshd[2381632]: Failed password for root from 162.215.223.91 port 59372 ssh2"},
		{"_id":"ssh4","@timestamp":"2026-12-17T03:00:06.424Z","agent":{"name":"koha-latest","ip":"10.10.10.50"},"rule":{"id":"5503","level":5,"description":"PAM: User login failed.","groups":["pam","syslog","authentication_failed"]},"data":{"srcip":"162.215.223.91"},"full_log":"Dec 17 03:00:04 koha-latest sshd[2381632]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=162.215.223.91  user=root"},
		{"_id":"ssh5","@timestamp":"2026-12-17T03:00:06.424Z","agent":{"name":"koha-latest","ip":"10.10.10.50"},"rule":{"id":"5710","level":5,"description":"sshd: Attempt to login using a non-existent user","groups":["syslog","sshd","invalid_login"]},"full_log":"Dec 17 03:00:04 koha-latest sshd[2381588]: Disconnected from invalid user ubuntu 41.222.233.249 port 51682 [preauth]"}
	]`

	batch, err := ParseRawAlerts(payload)
	if err != nil {
		t.Fatalf("ParseRawAlerts failed: %v", err)
	}
	if len(batch.Alerts) != 5 {
		t.Fatalf("expected 5 alerts, got %d", len(batch.Alerts))
	}
	for _, wantIP := range []string{"220.80.103.232", "162.215.223.91", "41.222.233.249"} {
		found := false
		for _, ip := range batch.SourceIPs {
			if ip == wantIP {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected SourceIP %q in %v", wantIP, batch.SourceIPs)
		}
	}
	for _, wantPort := range []string{"44200", "59372", "51682"} {
		found := false
		for _, p := range batch.SrcPorts {
			if p == wantPort {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected SrcPort %q in %v", wantPort, batch.SrcPorts)
		}
	}
	if len(batch.DstPorts) != 0 {
		t.Fatalf("expected empty batch.DstPorts, got %v", batch.DstPorts)
	}
	userJoined := strings.Join(batch.SrcUsers, ",")
	if !strings.Contains(userJoined, "root") || !strings.Contains(userJoined, "ubuntu") || strings.Contains(userJoined, "rhost=") {
		t.Fatalf("expected SrcUsers containing root and ubuntu without rhost=, got %v", batch.SrcUsers)
	}

	ctx := ClassifyBatch("koha", batch, 0)
	origin := ClassifySourceAddresses(batch.SourceIPs, batch.TargetIPs)

	detail := BuildDetailAlertRows(ctx, batch, origin)
	for _, want := range []string{
		"| Layanan Target | sshd (OpenSSH Daemon) |",
		"| Port Sumber | 44200, 59372, 51682 |",
		"| Event Autentikasi SSH |",
		"Failed Password (2x)",
		"PAM Auth Failure (2x)",
		"Invalid User (1x)",
		"Percobaan akun: root, ubuntu",
	} {
		if !strings.Contains(detail, want) {
			t.Fatalf("expected %q in Detail Alert rows, got:\n%s", want, detail)
		}
	}
	if strings.Contains(detail, "Port 22") {
		t.Fatalf("did not expect fabricated Port 22 in Detail Alert rows, got:\n%s", detail)
	}

	chrono := BuildChronologyRows(ctx, batch)
	for _, want := range []string{
		"| 220.80.103.232:44200 | 10.10.10.50 (sshd) | Failed Password |",
		"| 220.80.103.232 | 10.10.10.50 (sshd) | PAM Auth Failure |",
		"| 162.215.223.91:59372 | 10.10.10.50 (sshd) | Failed Password |",
		"| 162.215.223.91 | 10.10.10.50 (sshd) | PAM Auth Failure |",
		"| 41.222.233.249:51682 | 10.10.10.50 (sshd) | Invalid User |",
	} {
		if !strings.Contains(chrono, want) {
			t.Fatalf("expected %q in Chronology rows, got:\n%s", want, chrono)
		}
	}
	if strings.Contains(chrono, ":22") {
		t.Fatalf("did not expect fabricated :22 in Chronology rows, got:\n%s", chrono)
	}

	ioa := BuildIOARows(ctx, batch, "True Positive")
	for _, want := range []string{
		"| Layanan Target | OpenSSH Daemon (sshd) |",
		"| Port Sumber | TCP 44200, 59372, 51682 |",
		"| Akun Target / Pola SSH | `root, ubuntu` |",
		"Failed Password (2x)",
		"PAM Auth Failure (2x)",
		"Invalid User (1x)",
	} {
		if !strings.Contains(ioa, want) {
			t.Fatalf("expected %q in IoA rows, got:\n%s", want, ioa)
		}
	}
	if strings.Contains(ioa, "TCP 22") {
		t.Fatalf("did not expect fabricated TCP 22 in IoA rows, got:\n%s", ioa)
	}
}

func TestChronologyAdaptsToAuditFIMSystemErrorAndMailSASL(t *testing.T) {
	// 1. Auditd multi-rule alerts -> separated by rule, real statuses & highlights, no "/" or "N/A".
	auditPayload := `[
		{"_id":"aud1","@timestamp":"2026-12-17T22:42:28+07:00","decoder":{"name":"auditd"},"agent":{"name":"app-srv","ip":"103.166.147.20"},"location":"/var/log/audit/audit.log","rule":{"id":"80784","level":5,"description":"Audit: Command executed via sudo.","groups":["audit","audit_command"]},"data":{"audit":{"type":"EXECVE","command":"cat","exe":"/usr/bin/cat","key":"audit-cmd"}},"full_log":"type=SYSCALL msg=audit(1734450148.100:12): arch=c000003e syscall=59 success=yes exe=\"/usr/bin/cat\" comm=\"cat\" key=\"audit-cmd\" type=EXECVE argc=2"},
		{"_id":"aud2","@timestamp":"2026-12-18T09:07:45+07:00","decoder":{"name":"auditd"},"agent":{"name":"app-srv","ip":"103.166.147.20"},"location":"/var/log/audit/audit.log","rule":{"id":"80791","level":7,"description":"Audit: Unauthorized file access attempt.","groups":["audit","audit_failed"]},"full_log":"type=SYSCALL msg=audit(1734487665.200:13): arch=c000003e syscall=257 res=failed exe=\"/usr/bin/python3\" comm=\"python3\" name=\"/etc/shadow\""}
	]`
	auditBatch, err := ParseRawAlerts(auditPayload)
	if err != nil {
		t.Fatalf("ParseRawAlerts audit failed: %v", err)
	}
	auditCtx := ClassifyBatch("tenant-audit", auditBatch, 0)
	auditChrono := BuildChronologyRows(auditCtx, auditBatch)
	if strings.Contains(auditChrono, "`/`") || strings.Contains(auditChrono, "| N/A |") {
		t.Fatalf("audit chronology must not fall back to HTTP `/` or bare `N/A`:\n%s", auditChrono)
	}
	for _, want := range []string{
		"103.166.147.20 (auditd)",
		"| Audit EXECVE |",
		"| Audit SYSCALL (Failed) |",
		"Rule 80784",
		"Rule 80791",
		"`exe: /usr/bin/cat`",
		"`exe: /usr/bin/python3`",
		"`file: /etc/shadow`",
	} {
		if !strings.Contains(auditChrono, want) {
			t.Fatalf("expected %q in audit chronology, got:\n%s", want, auditChrono)
		}
	}

	// 2. FIM (syscheck) + systemd System Error -> clear statuses & highlights, no "/".
	sysPayload := `[
		{"_id":"fim1","@timestamp":"2026-12-18T08:00:00+07:00","decoder":{"name":"syscheck"},"agent":{"name":"web-01","ip":"10.10.1.15"},"location":"syscheck","rule":{"id":"550","level":7,"description":"Integrity checksum changed.","groups":["ossec","syscheck"]},"syscheck":{"path":"/etc/nginx/nginx.conf"},"full_log":"File '/etc/nginx/nginx.conf' modified."},
		{"_id":"err1","@timestamp":"2026-12-18T08:05:00+07:00","decoder":{"name":"systemd"},"agent":{"name":"web-01","ip":"10.10.1.15"},"location":"/var/log/syslog","rule":{"id":"40702","level":7,"description":"Systemd unit failed to start.","groups":["syslog","systemd"]},"full_log":"systemd[1]: Failed to start php8.2-fpm.service - The PHP 8.2 FastCGI Process Manager."}
	]`
	sysBatch, err := ParseRawAlerts(sysPayload)
	if err != nil {
		t.Fatalf("ParseRawAlerts system failed: %v", err)
	}
	sysCtx := ClassifyBatch("tenant-sys", sysBatch, 0)
	sysChrono := BuildChronologyRows(sysCtx, sysBatch)
	if strings.Contains(sysChrono, "`/`") || strings.Contains(sysChrono, "| N/A |") {
		t.Fatalf("system chronology must not contain `/` or `N/A`:\n%s", sysChrono)
	}
	for _, want := range []string{
		"| FIM: File Modified |",
		"`file: /etc/nginx/nginx.conf`",
		"| System Error |",
		"Systemd unit failed to start. (Rule 40702)",
	} {
		if !strings.Contains(sysChrono, want) {
			t.Fatalf("expected %q in system chronology, got:\n%s", want, sysChrono)
		}
	}

	// 3. Mail SASL auth failure (Rule 3332) without explicit port or username -> no fabricated :25, 587, 993, no PAM Auth Failure, no "akun target tidak tercatat pada log".
	mailPayload := `[
		{"_id":"m1","@timestamp":"2026-12-17T11:39:28+07:00","decoder":{"name":"postfix"},"agent":{"name":"mail-srv","ip":"103.166.147.13"},"rule":{"id":"3332","level":6,"description":"Postfix SASL authentication failure.","groups":["syslog","postfix","authentication_failed"]},"data":{"srcip":"189.8.125.130"},"full_log":"Dec 17 11:39:28 mail postfix/smtpd[1234]: warning: unknown[189.8.125.130]: SASL LOGIN authentication failed: authentication failure"}
	]`
	mailBatch, err := ParseRawAlerts(mailPayload)
	if err != nil {
		t.Fatalf("ParseRawAlerts mail failed: %v", err)
	}
	mailCtx := ClassifyBatch("tenant-mail", mailBatch, 0)
	mailChrono := BuildChronologyRows(mailCtx, mailBatch)
	if !strings.Contains(mailChrono, "| 103.166.147.13 (mail) | SASL Auth Failure |") {
		t.Fatalf("expected clean target 103.166.147.13 (mail) and SASL Auth Failure, got:\n%s", mailChrono)
	}
	if strings.Contains(mailChrono, "25, 587, 993") || strings.Contains(mailChrono, "PAM Auth Failure") || strings.Contains(mailChrono, "akun target tidak tercatat") {
		t.Fatalf("mail chronology still contains fabricated ports/PAM/noise text:\n%s", mailChrono)
	}
}

func TestBuildCompactEvidenceDossierWithHistory_PlecopteraAndPrivacy(t *testing.T) {
	t.Run("omits prior_7d_history completely when no external IP has history", func(t *testing.T) {
		batch := BatchParseResult{
			TotalInput:     5,
			UniqueCount:    1,
			SourceIPs:      []string{"198.51.100.10"},
			SourceIPCounts: map[string]int{"198.51.100.10": 5},
			TargetIPs:      []string{"10.10.10.10"},
		}
		clsCtx := ClassifyBatch("tenant-alpha", batch, 0)
		origin := ClassifySourceAddresses(batch.SourceIPs, batch.TargetIPs)
		dossier, _ := BuildCompactEvidenceDossierWithHistory("Tenant Alpha", clsCtx, batch, origin, nil, nil, nil, "", nil)
		ipSummary := dossier["ip_intelligence_summary"].(map[string]any)
		if _, exists := ipSummary["prior_7d_history"]; exists {
			t.Fatalf("expected prior_7d_history to be omitted when empty")
		}
		digest := BuildStage1BatchDigestWithHistory("Tenant Alpha", clsCtx, batch, origin, nil, nil)
		if strings.Contains(digest, "RIWAYAT 7 HARI") {
			t.Fatalf("expected Stage 1 digest to omit 7d history section when empty:\n%s", digest)
		}
	})

	t.Run("forwards Plecoptera CTI feeds and anonymized single/few 7d history with zero leakage", func(t *testing.T) {
		batch := BatchParseResult{
			TotalInput:     10,
			UniqueCount:    2,
			SourceIPs:      []string{"198.51.100.11", "203.0.113.22", "192.168.1.50"},
			SourceIPCounts: map[string]int{"198.51.100.11": 7, "203.0.113.22": 2, "192.168.1.50": 1},
			TargetIPs:      []string{"10.10.10.10"},
		}
		ipIntel := map[string]enrich.IPIntel{
			"198.51.100.11": {
				IP:               "198.51.100.11",
				Score:            100,
				Country:          "NL",
				ASN:              "AS48090 Example Host",
				ISP:              "Example Host",
				ReputationSource: "plecoptera",
				Verdict:          "malicious",
				Confidence:       0.98,
				IsTor:            true,
				IsScanner:        true,
				Tags:             []string{"pqc", "scanner", "tor", "proxy", "extra-ignored"},
				ProviderFeeds: map[string]enrich.ProviderFeedSummary{
					"virustotal": {Status: "matched", Summary: "malicious=12 suspicious=3 of 92"},
					"abuseipdb":  {Status: "matched", Summary: "abuse_score=100 reports=2332"},
				},
			},
		}
		history := map[string][]string{
			"198.51.100.11": {"Web Attack", "SQL Injection"},
			"192.168.1.50":  {"SSH Attack / Brute Force"}, // private IP MUST be ignored
		}
		clsCtx := ClassifyBatch("tenant-alpha", batch, 100)
		origin := ClassifySourceAddresses(batch.SourceIPs, batch.TargetIPs)

		dossier, serialized := BuildCompactEvidenceDossierWithHistory("Tenant Alpha", clsCtx, batch, origin, ipIntel, nil, nil, "", history)
		ipSummary := dossier["ip_intelligence_summary"].(map[string]any)
		malList := ipSummary["malicious_ips"].([]map[string]any)
		if len(malList) != 1 {
			t.Fatalf("expected 1 malicious IP, got %d", len(malList))
		}
		m := malList[0]
		if m["verdict"] != "malicious" || m["confidence_pct"] != 98 || m["is_tor"] != true || m["is_scanner"] != true {
			t.Fatalf("missing Plecoptera CTI fields: %+v", m)
		}
		if m["vt_detections"] != "12/92" || m["abuse_reports"] != 2332 {
			t.Fatalf("expected VT 12/92 and abuse_reports 2332, got %+v", m)
		}
		if tags, ok := m["tags"].([]string); !ok || len(tags) != 4 {
			t.Fatalf("expected tags capped at 4, got %+v", m["tags"])
		}

		prior, ok := ipSummary["prior_7d_history"].(map[string]any)
		if !ok {
			t.Fatalf("expected prior_7d_history to be present")
		}
		if prior["scope"] != "single" {
			t.Fatalf("expected scope=single, got %v", prior["scope"])
		}
		if _, hasMore := prior["more_ips_with_history"]; hasMore {
			t.Fatalf("did not expect more_ips_with_history for single IP")
		}
		if strings.Contains(serialized, "192.168.1.50") && strings.Contains(fmt.Sprint(prior["representative_ips"]), "192.168.1.50") {
			t.Fatalf("private IP must never appear in prior_7d_history representative_ips")
		}
		if strings.Contains(serialized, "case_count") || strings.Contains(serialized, "hit_count") {
			t.Fatalf("dossier must not contain prior case/hit counts: %s", serialized)
		}

		digest := BuildStage1BatchDigestWithHistory("Tenant Alpha", clsCtx, batch, origin, ipIntel, history)
		if !strings.Contains(digest, "THREAT INTEL & RIWAYAT 7 HARI (ANONIM)") {
			t.Fatalf("expected Stage 1 digest to include intel/history section:\n%s", digest)
		}
		if !strings.Contains(digest, "198.51.100.11: riwayat 7 hari melakukan Web Attack, SQL Injection") {
			t.Fatalf("expected Stage 1 digest to list canonical history:\n%s", digest)
		}
		if strings.Contains(digest, "192.168.1.50: riwayat 7 hari") {
			t.Fatalf("private IP must not appear in Stage 1 history lines:\n%s", digest)
		}
	})

	t.Run("summarizes 100 distinct IPs collectively within 15KB dossier and 9KB digest budgets", func(t *testing.T) {
		sourceIPs := make([]string, 0, 100)
		sourceCounts := map[string]int{}
		ipIntel := map[string]enrich.IPIntel{}
		history := map[string][]string{}
		for i := 0; i < 100; i++ {
			ip := fmt.Sprintf("198.51.%d.%d", 10+i/100, i+1)
			sourceIPs = append(sourceIPs, ip)
			sourceCounts[ip] = 100 - i
			ipIntel[ip] = enrich.IPIntel{
				IP:               ip,
				Score:            50 + (i % 51),
				Country:          "NL",
				ASN:              fmt.Sprintf("AS%d Host", 48000+i),
				ISP:              "Example Cloud Provider",
				ReputationSource: "plecoptera",
				Verdict:          "malicious",
				Confidence:       0.95,
				IsScanner:        i%3 == 0,
				Tags:             []string{"scanner", "pqc"},
				ProviderFeeds: map[string]enrich.ProviderFeedSummary{
					"virustotal": {Status: "matched", Summary: "malicious=8 suspicious=2 of 92"},
					"abuseipdb":  {Status: "matched", Summary: "abuse_score=95 reports=500"},
				},
			}
			history[ip] = []string{"SQL Injection", "Web Attack", "SSH Attack / Brute Force"}
		}

		batch := BatchParseResult{
			TotalInput:     5050,
			UniqueCount:    100,
			SourceIPs:      sourceIPs,
			SourceIPCounts: sourceCounts,
			TargetIPs:      []string{"10.10.10.10"},
		}
		clsCtx := ClassifyBatch("tenant-alpha", batch, 100)
		origin := ClassifySourceAddresses(batch.SourceIPs, batch.TargetIPs)

		dossier, serialized := BuildCompactEvidenceDossierWithHistory("Tenant Alpha", clsCtx, batch, origin, ipIntel, nil, nil, "", history)
		if len(serialized) > 15000 {
			t.Fatalf("expected serialized dossier <= 15000 bytes, got %d", len(serialized))
		}
		ipSummary := dossier["ip_intelligence_summary"].(map[string]any)
		prior := ipSummary["prior_7d_history"].(map[string]any)
		if prior["scope"] != "distributed" {
			t.Fatalf("expected scope=distributed, got %v", prior["scope"])
		}
		if prior["more_ips_with_history"] != true {
			t.Fatalf("expected more_ips_with_history=true for 100 IPs")
		}
		repIPs := prior["representative_ips"].([]map[string]any)
		if len(repIPs) < 1 || len(repIPs) > 5 {
			t.Fatalf("expected 1..5 representative_ips, got %d", len(repIPs))
		}
		overview := prior["activities_overview"].([]string)
		if len(overview) < 1 || len(overview) > 6 {
			t.Fatalf("expected 1..6 activities_overview, got %d", len(overview))
		}

		digest := BuildStage1BatchDigestWithHistory("Tenant Alpha", clsCtx, batch, origin, ipIntel, history)
		if len(digest) > 9000 {
			t.Fatalf("expected Stage 1 digest <= 9000 bytes, got %d", len(digest))
		}
		if !strings.Contains(digest, "Pola terdistribusi:") {
			t.Fatalf("expected collective distributed summary in Stage 1 digest:\n%s", digest)
		}
	})
}
