package actor

import (
	"context"
	"log"
	"net/netip"
	"sort"
	"strings"
	"unicode"

	"github.com/HETSHI-PLAY/diptera/internal/db"
)

// PriorHistoryWindowDays defines the lookback window for anonymized internal actor history.
const PriorHistoryWindowDays = 7

const (
	maxPriorHistoryQueryIPs = 200
	maxActivitiesPerIP      = 4
)

type priorHistoryRow struct {
	ip       string
	ruleDesc string
}

// ClassifyPriorActivityLabel maps an arbitrary Wazuh rule description into a strict closed-vocabulary
// canonical activity label. It never returns raw rule description text to prevent leaking tenant,
// agent, hostname, or IP strings embedded in custom rules.
func ClassifyPriorActivityLabel(ruleDesc string) string {
	low := strings.ToLower(strings.TrimSpace(ruleDesc))
	if low == "" {
		return ""
	}

	switch {
	case containsAny(low, "sql injection", "sqli", "union select"):
		return "SQL Injection"
	case containsAny(low, "cross-site scripting", "cross site scripting") || hasWord(low, "xss"):
		return "Cross-Site Scripting (XSS)"
	case containsAny(low, "remote code execution", "command injection", "os command", "code injection", "shellshock") || hasWord(low, "rce"):
		return "Remote Code / Command Execution"
	case containsAny(low, "path traversal", "directory traversal", "local file inclusion", "remote file inclusion", "file inclusion", "etc/passwd") || hasWord(low, "lfi") || hasWord(low, "rfi"):
		return "Path Traversal / File Inclusion"
	case containsAny(low, "webshell", "web shell", "backdoor", "malware", "trojan", "ransomware", "cryptominer", "rootkit", "virus"):
		return "Malware / Webshell"
	case containsAny(low, "sshd", "openssh") || hasWord(low, "ssh"):
		return "SSH Attack / Brute Force"
	case containsAny(low, "remote desktop", "terminal services") || hasWord(low, "rdp"):
		return "RDP Brute Force"
	case containsAny(low, "vsftpd", "proftpd", "pure-ftpd") || hasWord(low, "ftp"):
		return "FTP Brute Force"
	case containsAny(low, "postfix", "dovecot", "roundcube", "zimbra", "webmail", "sasl") || hasWord(low, "smtp") || hasWord(low, "imap") || hasWord(low, "pop3"):
		return "Mail / Webmail Brute Force"
	case containsAny(low, "brute force", "bruteforce", "authentication fail", "login fail", "failed password", "invalid user", "multiple authentication", "wordpress", "wp-login", "xmlrpc", "cpanel", "phpmyadmin", "joomla", "drupal", "moodle", "ojs", "pam:"):
		return "Brute Force Autentikasi / Login"
	case containsAny(low, "web attack", "common web attack", "modsecurity", "owasp", "http attack", "exploit", "injection", "struts", "log4j", "cgi", "cve-"):
		return "Web Attack"
	case containsAny(low, "ddos", "flood", "rate limit", "excessive request", "high request") || hasWord(low, "dos"):
		return "Flooding / DoS"
	case containsAny(low, "firewall", "iptables", "ufw", "port scan", "syn flood", "blocked connection"):
		return "Pemindaian Jaringan / Port"
	case containsAny(low, "scan", "recon", "enumerat", "crawler", "scraper", "probe", "fuzz", "nikto", "sqlmap", "gobuster", "dirb", "nmap", "sensitive file", "multiple web server", "404", "403", "400"):
		return "Pemindaian / Reconnaissance Web"
	default:
		return "Aktivitas Serangan Terdeteksi"
	}
}

func containsAny(s string, substrs ...string) bool {
	for _, sub := range substrs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func hasWord(s, w string) bool {
	if w == "" {
		return false
	}
	start := 0
	for {
		idx := strings.Index(s[start:], w)
		if idx < 0 {
			return false
		}
		pos := start + idx
		end := pos + len(w)
		leftOK := pos == 0 || !isWordChar(rune(s[pos-1]))
		rightOK := end == len(s) || !isWordChar(rune(s[end]))
		if leftOK && rightOK {
			return true
		}
		start = pos + 1
	}
}

func isWordChar(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r)
}

func filterPublicHistoryIPs(ips []string) []string {
	if len(ips) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(ips))
	out := make([]string, 0, min(len(ips), maxPriorHistoryQueryIPs))
	for _, raw := range ips {
		addr, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
			continue
		}
		norm := addr.String()
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
		if len(out) >= maxPriorHistoryQueryIPs {
			break
		}
	}
	return out
}

func aggregatePriorHistoryRows(rows []priorHistoryRow) map[string][]string {
	if len(rows) == 0 {
		return nil
	}
	countsByIP := map[string]map[string]int{}
	for _, row := range rows {
		ip := strings.TrimSpace(row.ip)
		if ip == "" {
			continue
		}
		label := ClassifyPriorActivityLabel(row.ruleDesc)
		if label == "" {
			continue
		}
		m, ok := countsByIP[ip]
		if !ok {
			m = map[string]int{}
			countsByIP[ip] = m
		}
		m[label]++
	}
	if len(countsByIP) == 0 {
		return nil
	}

	out := make(map[string][]string, len(countsByIP))
	for ip, labelCounts := range countsByIP {
		type lc struct {
			label string
			count int
		}
		items := make([]lc, 0, len(labelCounts))
		for lbl, cnt := range labelCounts {
			items = append(items, lc{label: lbl, count: cnt})
		}
		sort.Slice(items, func(i, j int) bool {
			if items[i].count != items[j].count {
				return items[i].count > items[j].count
			}
			return items[i].label < items[j].label
		})
		limit := min(len(items), maxActivitiesPerIP)
		labels := make([]string, 0, limit)
		for i := 0; i < limit; i++ {
			labels = append(labels, items[i].label)
		}
		if len(labels) > 0 {
			out[ip] = labels
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// LookupAnonymizedHistory7d queries case_indicators across all workspaces (asoc, soc, poc)
// for the last 7 days, returning ONLY canonical activity labels per public IP (no tenant,
// workspace, agent, hostname, target IP, case ID, or hit/case counts).
func LookupAnonymizedHistory7d(ctx context.Context, r *db.Router, ips []string, excludeRunID string) (map[string][]string, error) {
	publicIPs := filterPublicHistoryIPs(ips)
	if r == nil || len(publicIPs) == 0 {
		return nil, nil
	}

	const q = `
		SELECT host(ci.ip_address), COALESCE(ci.rule_description, '')
		FROM case_indicators ci
		WHERE ci.ip_address = ANY($1::inet[])
		  AND ci.seen_at >= NOW() - INTERVAL '7 days'
		  AND ($2 = '' OR (COALESCE(ci.run_id, '') <> $2 AND COALESCE(ci.history_entry_id, '') <> $2))
		  AND LOWER(COALESCE(ci.classification, '')) NOT LIKE '%false positive%'`

	exclude := strings.TrimSpace(excludeRunID)
	pools := r.PoolsForWorkspaceParam("all")
	var allRows []priorHistoryRow
	var firstErr error
	succeededPools := 0

	for _, wp := range pools {
		if wp.Pool == nil {
			continue
		}
		rows, err := wp.Pool.Query(ctx, q, publicIPs, exclude)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			log.Printf("[WARN] actor history 7d query failed on workspace pool %q: %v", wp.Name, err)
			continue
		}
		succeededPools++
		for rows.Next() {
			var ipHost, ruleDesc string
			if sErr := rows.Scan(&ipHost, &ruleDesc); sErr != nil {
				rows.Close()
				if firstErr == nil {
					firstErr = sErr
				}
				log.Printf("[WARN] actor history 7d scan failed on workspace pool %q: %v", wp.Name, sErr)
				break
			}
			normIP := strings.TrimSpace(ipHost)
			if addr, aErr := netip.ParseAddr(normIP); aErr == nil {
				normIP = addr.Unmap().String()
			}
			allRows = append(allRows, priorHistoryRow{
				ip:       normIP,
				ruleDesc: ruleDesc,
			})
		}
		rows.Close()
	}

	if succeededPools == 0 && firstErr != nil {
		return nil, firstErr
	}
	return aggregatePriorHistoryRows(allRows), nil
}
