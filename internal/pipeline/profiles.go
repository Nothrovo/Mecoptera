package pipeline

import (
	"encoding/json"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// BruteForceServiceProfile describes service-specific telemetry, hardening, and verification guidance.
type BruteForceServiceProfile struct {
	Key              string
	Name             string
	ShortTag         string
	Transport        string // "web" | "service"
	DefaultPort      string
	DefaultEvent     string
	ServiceDisplay   string
	Activity         string
	ChronologyLabel  string
	Category         string
	PayloadDesc      string
	Hardening        string
	Verification     string
	AvailabilityHint string
}

// CIAPillarLevels captures default C/I/A levels for an attack subtype.
type CIAPillarLevels struct {
	Confidentiality string
	Integrity       string
	Availability    string
}

// AttackSubtypeProfile describes subtype-specific technical, MITRE, CIA, and remediation details.
type AttackSubtypeProfile struct {
	Subtype               string
	Activity              string
	Objective             string
	Category              string
	MitreID               string
	MitreLabel            string
	PayloadDescription    string
	Consequence           string
	Hardening             string
	Verification          string
	InitialResponse       string
	ConfidentialityReason string
	IntegrityReason       string
	AvailabilityReason    string
	BusinessImpact        string
	CIA                   CIAPillarLevels
	Priority              string
}

// BruteForceProfileCatalog holds all 18 service-aware brute-force profiles from ACAD CSIRT.
var BruteForceProfileCatalog = map[string]BruteForceServiceProfile{
	"wordpress": {
		Key:              "wordpress",
		Name:             "WordPress",
		ShortTag:         "wordpress",
		Transport:        "web",
		DefaultPort:      "443, 80",
		DefaultEvent:     "WordPress Auth Failure",
		ServiceDisplay:   "WordPress Login (wp-login.php / xmlrpc.php)",
		Activity:         "percobaan brute force login WordPress",
		ChronologyLabel:  "percobaan brute force login WordPress",
		Category:         "WordPress Brute Force / Credential Attack",
		PayloadDesc:      "Request POST berulang ke endpoint autentikasi WordPress (/wp-login.php atau /xmlrpc.php)",
		Hardening:        "Nonaktifkan xmlrpc.php jika tidak diperlukan, batasi akses /wp-login.php menggunakan WAF atau rate-limiting serta IP allowlist, dan aktifkan 2FA serta pembatasan login.",
		Verification:     "Periksa log autentikasi WordPress, tabel wp_users untuk akun admin baru atau tidak dikenal, plugin/tema terpasang, serta respons HTTP 200 atau 302 pasca-POST ke wp-login.php dari IP sumber.",
		AvailabilityHint: "stabilitas worker web server dan layanan PHP/WordPress",
	},
	"cpanel": {
		Key:              "cpanel",
		Name:             "cPanel / WHM",
		ShortTag:         "cpanel",
		Transport:        "web",
		DefaultPort:      "2083, 2087",
		DefaultEvent:     "cPanel Auth Failure",
		ServiceDisplay:   "cPanel / WHM / Webmail Login",
		Activity:         "percobaan brute force login cPanel / WHM",
		ChronologyLabel:  "percobaan brute force login cPanel / WHM",
		Category:         "cPanel / WHM Brute Force / Credential Attack",
		PayloadDesc:      "Percobaan autentikasi berulang ke panel kontrol cPanel, WHM, atau Webmail",
		Hardening:        "Aktifkan cPHulk Brute Force Protection, terapkan Two-Factor Authentication (2FA), batasi akses port 2083 dan 2087 ke IP manajemen terpercaya, serta aktifkan rate-limiting.",
		Verification:     "Periksa log cPHulk (/usr/local/cpanel/logs/login_log), sesi aktif WHM/cPanel, serta perubahan konfigurasi akun hosting atau DNS.",
		AvailabilityHint: "stabilitas layanan cPanel/cpsrvd dan kontrol akses panel hosting",
	},
	"roundcube": {
		Key:              "roundcube",
		Name:             "Roundcube Webmail",
		ShortTag:         "roundcube",
		Transport:        "web",
		DefaultPort:      "443, 80",
		DefaultEvent:     "Roundcube Auth Failure",
		ServiceDisplay:   "Roundcube Webmail Login",
		Activity:         "percobaan brute force login Roundcube Webmail",
		ChronologyLabel:  "percobaan brute force login Roundcube Webmail",
		Category:         "Webmail Brute Force / Credential Attack",
		PayloadDesc:      "Percobaan login berulang terhadap antarmuka webmail Roundcube",
		Hardening:        "Aktifkan rate-limiting atau fail2ban untuk log Roundcube, terapkan CAPTCHA dan 2FA pada login webmail, serta pastikan kebijakan password kuat.",
		Verification:     "Periksa log login Roundcube dan IMAP backend (Dovecot), sesi webmail aktif, serta aktivitas pengiriman email keluar dari akun target.",
		AvailabilityHint: "stabilitas layanan webmail Roundcube dan backend IMAP",
	},
	"zimbra": {
		Key:              "zimbra",
		Name:             "Zimbra Webmail",
		ShortTag:         "zimbra",
		Transport:        "web",
		DefaultPort:      "443, 7071",
		DefaultEvent:     "Zimbra Auth Failure",
		ServiceDisplay:   "Zimbra Collaboration / Webmail Login",
		Activity:         "percobaan brute force login Zimbra",
		ChronologyLabel:  "percobaan brute force login Zimbra",
		Category:         "Zimbra Brute Force / Credential Attack",
		PayloadDesc:      "Percobaan autentikasi berulang ke layanan Zimbra Webmail atau Admin Console",
		Hardening:        "Aktifkan Zimbra DoSFilter atau fail2ban, terapkan 2FA untuk akun admin dan pengguna, serta batasi akses admin console (port 7071) ke jaringan internal.",
		Verification:     "Periksa /opt/zimbra/log/audit.log dan mailbox.log untuk login sukses, forwarding rule baru, atau akses admin dari IP sumber.",
		AvailabilityHint: "stabilitas layanan mailboxd dan proxy Zimbra",
	},
	"moodle": {
		Key:              "moodle",
		Name:             "Moodle LMS",
		ShortTag:         "moodle",
		Transport:        "web",
		DefaultPort:      "443, 80",
		DefaultEvent:     "Moodle Auth Failure",
		ServiceDisplay:   "Moodle LMS (/login/index.php)",
		Activity:         "percobaan brute force login Moodle LMS",
		ChronologyLabel:  "percobaan brute force login Moodle LMS",
		Category:         "Web Application Brute Force / Credential Attack",
		PayloadDesc:      "Percobaan autentikasi berulang ke halaman login Moodle LMS",
		Hardening:        "Aktifkan Account Lockout Threshold pada Site Administration Moodle, aktifkan reCAPTCHA/MFA, serta terapkan rate-limiting di reverse proxy/WAF.",
		Verification:     "Periksa Moodle Event Log (Failed login / User logged in), daftar sesi aktif, serta perubahan role atau kursus pada akun target.",
		AvailabilityHint: "stabilitas web server dan database Moodle LMS",
	},
	"ojs": {
		Key:              "ojs",
		Name:             "Open Journal Systems (OJS)",
		ShortTag:         "ojs",
		Transport:        "web",
		DefaultPort:      "443, 80",
		DefaultEvent:     "OJS Auth Failure",
		ServiceDisplay:   "Open Journal Systems (OJS) Login",
		Activity:         "percobaan brute force login OJS",
		ChronologyLabel:  "percobaan brute force login OJS",
		Category:         "OJS Brute Force / Credential Attack",
		PayloadDesc:      "Percobaan autentikasi berulang ke endpoint login Open Journal Systems (OJS)",
		Hardening:        "Aktifkan CAPTCHA/reCAPTCHA pada halaman login OJS, terapkan rate-limiting pada WAF/Nginx/HAProxy, serta audit akun editor dan administrator.",
		Verification:     "Periksa tabel sessions dan audit log aplikasi OJS untuk login berhasil, pembuatan akun baru, atau perubahan konten/file publikasi.",
		AvailabilityHint: "stabilitas layanan aplikasi PHP dan web server OJS",
	},
	"phpmyadmin": {
		Key:              "phpmyadmin",
		Name:             "phpMyAdmin",
		ShortTag:         "phpmyadmin",
		Transport:        "web",
		DefaultPort:      "443, 80",
		DefaultEvent:     "phpMyAdmin Auth Failure",
		ServiceDisplay:   "phpMyAdmin Web Interface",
		Activity:         "percobaan brute force login phpMyAdmin",
		ChronologyLabel:  "percobaan brute force login phpMyAdmin",
		Category:         "Database Web Admin Brute Force",
		PayloadDesc:      "Percobaan login berulang terhadap antarmuka manajemen database phpMyAdmin",
		Hardening:        "Batasi akses URL phpMyAdmin hanya untuk IP internal/VPN (allowlist), aktifkan HTTP Basic Auth tambahan atau 2FA, dan nonaktifkan login root jarak jauh.",
		Verification:     "Periksa log web server untuk respons 200 atau 302 serta audit log query MySQL/MariaDB untuk login atau eksekusi query tidak sah.",
		AvailabilityHint: "stabilitas layanan phpMyAdmin dan koneksi ke daemon database",
	},
	"joomla": {
		Key:              "joomla",
		Name:             "Joomla CMS",
		ShortTag:         "joomla",
		Transport:        "web",
		DefaultPort:      "443, 80",
		DefaultEvent:     "Joomla Auth Failure",
		ServiceDisplay:   "Joomla Administrator Login",
		Activity:         "percobaan brute force login Joomla",
		ChronologyLabel:  "percobaan brute force login Joomla",
		Category:         "Joomla Brute Force / Credential Attack",
		PayloadDesc:      "Percobaan login berulang terhadap endpoint autentikasi atau administrator Joomla",
		Hardening:        "Aktifkan MFA pada akun administrator Joomla, proteksi direktori /administrator dengan IP allowlist atau rate-limiting WAF.",
		Verification:     "Periksa log autentikasi Joomla, akun Super Users baru, serta modifikasi ekstensi atau template.",
		AvailabilityHint: "stabilitas layanan web server dan CMS Joomla",
	},
	"drupal": {
		Key:              "drupal",
		Name:             "Drupal CMS",
		ShortTag:         "drupal",
		Transport:        "web",
		DefaultPort:      "443, 80",
		DefaultEvent:     "Drupal Auth Failure",
		ServiceDisplay:   "Drupal Login (/user/login)",
		Activity:         "percobaan brute force login Drupal",
		ChronologyLabel:  "percobaan brute force login Drupal",
		Category:         "Drupal Brute Force / Credential Attack",
		PayloadDesc:      "Percobaan login berulang ke endpoint /user/login Drupal",
		Hardening:        "Pastikan flood control bawaan Drupal aktif, terapkan TFA/MFA serta rate-limiting pada WAF/reverse proxy.",
		Verification:     "Periksa tabel watchdog/dblog Drupal untuk event login sukses atau perubahan user/role dari IP sumber.",
		AvailabilityHint: "stabilitas layanan web server dan CMS Drupal",
	},
	"ssh": {
		Key:              "ssh",
		Name:             "SSH",
		ShortTag:         "sshd",
		Transport:        "service",
		DefaultPort:      "22",
		DefaultEvent:     "SSH Auth Failure",
		ServiceDisplay:   "OpenSSH Daemon (sshd)",
		Activity:         "brute force autentikasi SSH",
		ChronologyLabel:  "percobaan brute force autentikasi SSH",
		Category:         "SSH Brute Force / Credential Access",
		PayloadDesc:      "Rentetan kegagalan autentikasi SSH atau percobaan terhadap banyak akun pada daemon sshd",
		Hardening:        "Wajibkan autentikasi SSH key-pair (`PasswordAuthentication no`, `PermitRootLogin no`), terapkan fail2ban/account lockout, dan batasi akses Port 22 dari jaringan tepercaya.",
		Verification:     "Cari `Accepted password/publickey` atau `session opened` di `/var/log/auth.log` / `journalctl -u ssh` serta perintah pasca-login dari IP yang sama.",
		AvailabilityHint: "stabilitas daemon SSH (sshd)",
	},
	"ftp": {
		Key:              "ftp",
		Name:             "FTP",
		ShortTag:         "ftp",
		Transport:        "service",
		DefaultPort:      "21",
		DefaultEvent:     "FTP Auth Failure",
		ServiceDisplay:   "FTP Daemon (vsftpd / ProFTPD)",
		Activity:         "brute force autentikasi FTP",
		ChronologyLabel:  "percobaan brute force autentikasi FTP",
		Category:         "FTP Brute Force / Credential Access",
		PayloadDesc:      "Rentetan kegagalan login FTP (`530 Login incorrect` / autentikasi gagal berulang)",
		Hardening:        "Migrasikan ke SFTP/FTPS, nonaktifkan anonymous/clear-text login, terapkan fail2ban jail khusus FTP, dan batasi akses Port 21 melalui firewall.",
		Verification:     "Periksa log daemon FTP (`/var/log/vsftpd.log` / `/var/log/proftpd/proftpd.log`) untuk login sukses (`OK LOGIN`) dan transfer file (STOR/RETR) dari IP sumber.",
		AvailabilityHint: "stabilitas layanan daemon FTP",
	},
	"mail": {
		Key:              "mail",
		Name:             "Mail (SMTP/IMAP/POP3)",
		ShortTag:         "mail",
		Transport:        "service",
		DefaultPort:      "25, 587, 993",
		DefaultEvent:     "Mail Auth Failure",
		ServiceDisplay:   "Mail Server Authentication (Postfix / Dovecot / SASL)",
		Activity:         "brute force autentikasi layanan Mail (SMTP/IMAP/POP3)",
		ChronologyLabel:  "percobaan brute force autentikasi layanan Mail",
		Category:         "Mail Service Brute Force / Credential Access",
		PayloadDesc:      "Rentetan kegagalan autentikasi SASL/SMTP/IMAP/POP3 pada mail server",
		Hardening:        "Aktifkan fail2ban jail untuk Postfix/Dovecot/SASL, batasi autentikasi SMTP hanya pada port submission (587/465) dengan TLS, terapkan kebijakan password kuat dan MFA webmail.",
		Verification:     "Periksa `/var/log/mail.log` atau `/var/log/maillog` untuk login SASL/IMAP berhasil, antrean spam keluar, atau penyalahgunaan akun sebagai open-relay.",
		AvailabilityHint: "stabilitas daemon mail (Postfix/Dovecot/SASL)",
	},
	"rdp": {
		Key:              "rdp",
		Name:             "RDP / Windows Logon",
		ShortTag:         "rdp",
		Transport:        "service",
		DefaultPort:      "3389",
		DefaultEvent:     "Windows Logon Failure",
		ServiceDisplay:   "Remote Desktop / Windows Authentication (RDP)",
		Activity:         "brute force autentikasi RDP / Windows Logon",
		ChronologyLabel:  "percobaan brute force autentikasi RDP / Windows",
		Category:         "RDP / Windows Brute Force / Credential Access",
		PayloadDesc:      "Rentetan kegagalan logon Windows / RDP (Event ID 4625) terhadap akun host",
		Hardening:        "Jangan ekspos Port 3389 langsung ke internet (gunakan VPN/RD Gateway), aktifkan Network Level Authentication (NLA), Account Lockout Policy, dan MFA.",
		Verification:     "Periksa Windows Security Event Log untuk Event ID 4624 (Logon Success) dan 4778 (Session Reconnect) dari IP sumber yang sama.",
		AvailabilityHint: "stabilitas layanan Terminal Services / Windows Logon",
	},
	"database": {
		Key:              "database",
		Name:             "Database",
		ShortTag:         "database",
		Transport:        "service",
		DefaultPort:      "3306, 5432",
		DefaultEvent:     "Database Auth Failure",
		ServiceDisplay:   "Database Service Authentication",
		Activity:         "brute force autentikasi layanan Database",
		ChronologyLabel:  "percobaan brute force autentikasi Database",
		Category:         "Database Brute Force / Credential Access",
		PayloadDesc:      "Percobaan koneksi dan autentikasi berulang yang gagal terhadap port layanan database",
		Hardening:        "Batasi bind-address database agar tidak terekspos ke publik, terapkan firewall allowlist khusus host aplikasi, dan nonaktifkan login akun admin jarak jauh.",
		Verification:     "Periksa log autentikasi database untuk koneksi berhasil, eksekusi query tak wajar, atau pembuatan akun database baru dari IP sumber.",
		AvailabilityHint: "stabilitas daemon dan connection pool database",
	},
	"vpn": {
		Key:              "vpn",
		Name:             "VPN / Gateway",
		ShortTag:         "vpn",
		Transport:        "service",
		DefaultPort:      "443, 1194",
		DefaultEvent:     "VPN Auth Failure",
		ServiceDisplay:   "VPN / Remote Access Gateway",
		Activity:         "brute force autentikasi layanan VPN",
		ChronologyLabel:  "percobaan brute force autentikasi VPN",
		Category:         "VPN Brute Force / Credential Access",
		PayloadDesc:      "Percobaan autentikasi berulang yang gagal pada gateway/tunnel VPN",
		Hardening:        "Wajibkan autentikasi berbasis sertifikat klien + MFA pada VPN, terapkan rate-limiting/lockout per akun dan pemblokiran IP berulang di perimeter.",
		Verification:     "Periksa log tunnel/session VPN untuk koneksi berhasil, penetapan IP virtual baru, serta akses jaringan internal dari sesi terkait.",
		AvailabilityHint: "stabilitas gateway dan daemon VPN",
	},
	"pam": {
		Key:              "pam",
		Name:             "System Auth (PAM)",
		ShortTag:         "pam",
		Transport:        "service",
		DefaultPort:      "",
		DefaultEvent:     "PAM Auth Failure",
		ServiceDisplay:   "Local / PAM Authentication Service",
		Activity:         "brute force autentikasi sistem (PAM)",
		ChronologyLabel:  "percobaan brute force autentikasi sistem (PAM)",
		Category:         "Authentication Brute Force / Credential Access",
		PayloadDesc:      "Rentetan kegagalan autentikasi modul PAM pada host target",
		Hardening:        "Terapkan modul `pam_faillock` untuk account lockout terukur, wajibkan MFA bila memungkinkan, dan audit akun lokal serta hak akses sudo.",
		Verification:     "Periksa `/var/log/auth.log` atau `/var/log/secure` untuk sesi berhasil (`session opened`), eskalasi `sudo`/`su`, dan aktivitas proses pasca-login.",
		AvailabilityHint: "stabilitas subsistem autentikasi host (PAM)",
	},
	"web_login": {
		Key:              "web_login",
		Name:             "Web Login",
		ShortTag:         "web-auth",
		Transport:        "web",
		DefaultPort:      "443, 80",
		DefaultEvent:     "Web Auth Failure",
		ServiceDisplay:   "Endpoint Login Aplikasi Web",
		Activity:         "brute force pada endpoint login web",
		ChronologyLabel:  "percobaan brute force pada endpoint login web",
		Category:         "Web Login Brute Force / Credential Attack",
		PayloadDesc:      "Request berulang ke endpoint login atau API autentikasi aplikasi web",
		Hardening:        "Aktifkan MFA, CAPTCHA adaptif, rate limiting per akun/IP, lockout terukur, dan deteksi credential stuffing pada WAF/reverse proxy.",
		Verification:     "Periksa audit login aplikasi, penerbitan session/token, redirect setelah autentikasi, serta aktivitas akun dari IP sumber.",
		AvailabilityHint: "stabilitas web server dan endpoint autentikasi aplikasi",
	},
	"generic_auth": {
		Key:              "generic_auth",
		Name:             "Layanan Autentikasi",
		ShortTag:         "auth",
		Transport:        "service",
		DefaultPort:      "",
		DefaultEvent:     "Auth Failure",
		ServiceDisplay:   "Layanan Autentikasi Target",
		Activity:         "brute force autentikasi layanan",
		ChronologyLabel:  "percobaan brute force autentikasi layanan",
		Category:         "Authentication Brute Force / Credential Access",
		PayloadDesc:      "Rentetan kegagalan autentikasi atau percobaan terhadap banyak akun pada layanan target",
		Hardening:        "Wajibkan MFA atau autentikasi berbasis kunci, terapkan account lockout/fail2ban, dan batasi akses layanan dari jaringan tepercaya.",
		Verification:     "Periksa log autentikasi layanan terkait untuk memastikan tidak ada sesi login berhasil serta validasi integritas akun yang ditargetkan.",
		AvailabilityHint: "stabilitas layanan autentikasi target",
	},
}

var (
	bfHttpLogMarkerRe   = regexp.MustCompile(`(?i)(?:/var/log/(?:nginx|apache|httpd)|haproxy\[\d+\]:|HTTP/1\.[01]")`)
	bfWordPressRe       = regexp.MustCompile(`(?i)(?:/wp-login\.php|/xmlrpc\.php|/wp-json/wp/v2/users|\bwordpress\b|\bwp-login\b)`)
	bfCpanelRe          = regexp.MustCompile(`(?i)(?:\bcphulkd?\b|\bcpanel\b|\bwhm\b|/login/\?login_only=1|\bwebmaild\b)`)
	bfRoundcubeRe       = regexp.MustCompile(`(?i)(?:\broundcube\b|[?&]_task=login)`)
	bfZimbraRe          = regexp.MustCompile(`(?i)\bzimbra\b`)
	bfMoodleRe          = regexp.MustCompile(`(?i)\bmoodle\b`)
	bfOjsRe             = regexp.MustCompile(`(?i)(?:\bojs\b|/index\.php/[^/\s]+/login)`)
	bfPhpmyadminRe      = regexp.MustCompile(`(?i)\bphpmyadmin\b`)
	bfJoomlaRe          = regexp.MustCompile(`(?i)(?:\bjoomla\b|/administrator/index\.php)`)
	bfDrupalRe          = regexp.MustCompile(`(?i)(?:\bdrupal\b|/user/login\b)`)
	bfNonSshMarkerRe    = regexp.MustCompile(`(?i)\b(?:vsftpd|proftpd|pure-ftpd|wu-ftpd|ftpd|postfix|dovecot|exim|sendmail|cyrus|saslauthd|smtpd|imapd|pop3d|windows_eventchannel|terminalservices|rdp|mstsc|mysqld|mysql|mariadb|postgresql|postgres|mssql|openvpn|wireguard|fortigate|mikrotik)\b`)
	bfSshDecoderRe      = regexp.MustCompile(`(?i)^(?:sshd|ssh)$|\bsshd\b`)
	bfSshdLogRe         = regexp.MustCompile(`(?i)sshd\[\d+\]:`)
	bfAuthLogLocRe      = regexp.MustCompile(`(?i)(?:^|/)(?:auth\.log|secure)(?:$|\.)`)
	bfSshKeywordRe      = regexp.MustCompile(`(?i)\b(?:sshd|ssh|ssh2)\b`)
	bfSshRuleIDRe       = regexp.MustCompile(`^(?:570\d|571\d|572\d|573\d|575\d|576\d|5551)$`)
	bfFtpRe             = regexp.MustCompile(`(?i)(?:\b(?:vsftpd|proftpd|pure-ftpd|wu-ftpd|ftpd)\b|\bftp\s+(?:login|auth|brute))`)
	bfMailRe            = regexp.MustCompile(`(?i)\b(?:postfix|dovecot|exim|sendmail|cyrus|saslauthd|smtpd|imapd|pop3d)\b`)
	bfRdpRe             = regexp.MustCompile(`(?i)(?:\b(?:windows_eventchannel|terminalservices|rdp|mstsc|win-authentication)\b|\bevent\s*(?:id)?\s*[:=]?\s*4625\b)`)
	bfDatabaseRe        = regexp.MustCompile(`(?i)\b(?:mysqld|mysql|mariadb|postgresql|postgres|mssql)\b`)
	bfVpnRe             = regexp.MustCompile(`(?i)\b(?:openvpn|wireguard|fortigate|mikrotik|ipsec|pptp|l2tp)\b`)
	bfPamRe             = regexp.MustCompile(`(?i)\b(?:pam_unix|unix_chkpwd|sudo|su\[\d+\])\b`)
	bfGenericDecoderRe  = regexp.MustCompile(`(?i)^(?:syslog|json|wazuh|accesslog|web-accesslog|haproxy)$`)
	bfNonAlnumTagRe     = regexp.MustCompile(`[^a-z0-9._-]+`)
	authSuccessRe       = regexp.MustCompile(`(?i)(?:accepted (?:password|publickey)|session opened for user|ok login|authentication succeeded|logged in)`)
	authTooManyRe       = regexp.MustCompile(`(?i)(?:too many authentication failures|maximum authentication attempts)`)
	authInvalidUserRe   = regexp.MustCompile(`(?i)(?:invalid user|user unknown|nonexistent user|unknown user)`)
	authFailedPwdRe     = regexp.MustCompile(`(?i)(?:failed (?:password|none)|530 login incorrect)`)
	authPreauthRe       = regexp.MustCompile(`(?i)(?:\[preauth\]|pre-auth|connection closed by|disconnected from.*preauth|connection reset)`)
	authSshBannerRe     = regexp.MustCompile(`(?i)(?:did not receive identification string|banner exchange)`)
	authSaslRe          = regexp.MustCompile(`(?i)(?:sasl.*fail|saslauthd.*fail|authentication failed.*sasl|535 5\.7\.8)`)
	authPamRe           = regexp.MustCompile(`(?i)(?:authentication failure|pam_unix)`)
	authBruteKeywordRe  = regexp.MustCompile(`(?i)brute\s*force`)
	shellshockRe        = regexp.MustCompile(`(?i)(?:\(\)\s*\{|shellshock|CVE-2014-6271|CVE-2014-7169)`)
	rceGenericRe        = regexp.MustCompile(`(?i)(?:bash\s+-c\s+|cmd\.exe\s+/c\s+|/bin/sh\s+-c\s+|system\s*\(|exec\s*\(|popen\s*\(|passthru\s*\(|proc_open\s*\(|os\.system\s*\(|subprocess\.(?:call|run|Popen)\s*\(|remote\s+code\s+exec|\bRCE\b)`)
	attackSignatureRe   = regexp.MustCompile(`(?i)(?:\.env|\.git|\.aws|\.ssh|/etc/passwd|cmd=|exec\s*\(|eval\s*\(|base64_|select\s+.{1,60}?\s+from\s+\w|union\s+(?:all\s+)?select|(?:or|and)\s+['"` + "`" + `]?\d+['"` + "`" + `]?\s*=\s*['"` + "`" + `]?\d+|sleep\s*\(|benchmark\s*\(|information_schema|sql\s+syntax|you have an error in your sql|unterminated quoted string|<script|javascript:|onerror\s*=|\.\./|webshell|c99|r57|alfa|wso|wp-login|xmlrpc\.php|setup\.php|phpmyadmin|pma|nikto|sqlmap|gobuster|dirbuster|nmap)`)
	cveReproCmdSplitRe  = regexp.MustCompile(`(?i)\s+#\s+(?:unshare|ip|mount|modprobe|echo|sysctl|tc|ethtool|nft|iptables)\b`)
	linuxKernelPrefixRe = regexp.MustCompile(`(?i)^In the Linux kernel, the following vulnerability has been resolved:\s*`)
)

// DetectBruteForceServiceForAlert classifies a single alert into one of the 18 service profiles.
func DetectBruteForceServiceForAlert(a ParsedAlert, extraEvidence string) string {
	loc := strings.TrimSpace(a.Location)
	flog := strings.TrimSpace(a.FullLog + "\n" + a.PreviousOutput)
	evidence := strings.Join([]string{
		a.DecoderName,
		strings.Join(a.RuleGroups, " "),
		a.RuleDescription,
		loc,
		a.Endpoint,
		a.DstPort,
		flog,
		extraEvidence,
	}, "\n")

	hasHttpMarkers := a.Endpoint != "" ||
		a.HTTPMethod != "" ||
		a.HTTPStatus > 0 ||
		bfHttpLogMarkerRe.MatchString(loc+"\n"+flog)

	switch {
	case bfWordPressRe.MatchString(evidence):
		return "wordpress"
	case bfCpanelRe.MatchString(evidence) || a.DstPort == "2082" || a.DstPort == "2083" || a.DstPort == "2086" || a.DstPort == "2087" || a.DstPort == "2095" || a.DstPort == "2096":
		return "cpanel"
	case bfRoundcubeRe.MatchString(evidence):
		return "roundcube"
	case bfZimbraRe.MatchString(evidence):
		return "zimbra"
	case bfMoodleRe.MatchString(evidence):
		return "moodle"
	case bfOjsRe.MatchString(evidence):
		return "ojs"
	case bfPhpmyadminRe.MatchString(evidence):
		return "phpmyadmin"
	case bfJoomlaRe.MatchString(evidence):
		return "joomla"
	case bfDrupalRe.MatchString(evidence):
		return "drupal"
	}

	nonSshMarker := bfNonSshMarkerRe.MatchString(evidence)
	explicitSsh := !hasHttpMarkers && !nonSshMarker && (bfSshDecoderRe.MatchString(a.DecoderName) ||
		bfSshdLogRe.MatchString(flog) ||
		(bfAuthLogLocRe.MatchString(loc) && bfSshKeywordRe.MatchString(evidence)) ||
		(bfSshRuleIDRe.MatchString(a.RuleID) && bfSshKeywordRe.MatchString(evidence)))
	if explicitSsh {
		return "ssh"
	}

	if bfFtpRe.MatchString(evidence) || (a.DstPort == "21" && !hasHttpMarkers) {
		return "ftp"
	}
	if bfMailRe.MatchString(evidence) || ((a.DstPort == "25" || a.DstPort == "465" || a.DstPort == "587" || a.DstPort == "110" || a.DstPort == "143" || a.DstPort == "993" || a.DstPort == "995") && !hasHttpMarkers) {
		return "mail"
	}
	if bfRdpRe.MatchString(evidence) || (a.DstPort == "3389" && !hasHttpMarkers) {
		return "rdp"
	}
	if bfDatabaseRe.MatchString(evidence) || ((a.DstPort == "3306" || a.DstPort == "5432" || a.DstPort == "1433") && !hasHttpMarkers) {
		return "database"
	}
	if bfVpnRe.MatchString(evidence) {
		return "vpn"
	}
	if bfPamRe.MatchString(evidence) {
		return "pam"
	}
	if hasHttpMarkers {
		return "web_login"
	}
	return "generic_auth"
}

// DetectBruteForceServiceProfile aggregates service detection across an alert batch.
func DetectBruteForceServiceProfile(alerts []ParsedAlert, fallback ParsedAlert) BruteForceServiceProfile {
	counts := map[string]int{}
	list := alerts
	if len(list) == 0 && (fallback.RuleID != "" || fallback.FullLog != "" || fallback.DecoderName != "" || fallback.Endpoint != "") {
		list = []ParsedAlert{fallback}
	}
	for _, a := range list {
		k := DetectBruteForceServiceForAlert(a, "")
		counts[k]++
	}
	topKey := "generic_auth"
	if len(counts) > 0 {
		type kv struct {
			key   string
			count int
		}
		items := make([]kv, 0, len(counts))
		for k, c := range counts {
			items = append(items, kv{key: k, count: c})
		}
		sort.SliceStable(items, func(i, j int) bool {
			if (items[i].key == "generic_auth") != (items[j].key == "generic_auth") {
				return items[i].key != "generic_auth"
			}
			if items[i].count != items[j].count {
				return items[i].count > items[j].count
			}
			return items[i].key < items[j].key
		})
		topKey = items[0].key
	}
	prof := BruteForceProfileCatalog[topKey]
	if prof.Key == "" {
		prof = BruteForceProfileCatalog["generic_auth"]
	}
	if topKey == "generic_auth" {
		dec := strings.TrimSpace(fallback.DecoderName)
		if dec != "" && !bfGenericDecoderRe.MatchString(dec) {
			prof.Name = dec
			prof.ShortTag = strings.Trim(bfNonAlnumTagRe.ReplaceAllString(strings.ToLower(dec), "-"), "-")
			if prof.ShortTag == "" {
				prof.ShortTag = "auth"
			}
			prof.DefaultEvent = dec + " Auth Failure"
			prof.ServiceDisplay = "Layanan " + dec
			prof.Activity = "brute force autentikasi " + dec
			prof.ChronologyLabel = "percobaan brute force autentikasi " + dec
			prof.Category = dec + " Brute Force / Credential Access"
		}
	}
	return prof
}

// ExtractAuthEventStatus maps a single authentication alert to a concise status label.
func ExtractAuthEventStatus(a ParsedAlert, profile BruteForceServiceProfile) string {
	blob := a.RuleDescription + "\n" + a.FullLog + "\n" + a.PreviousOutput
	isSsh := profile.Key == "ssh"
	switch {
	case authSuccessRe.MatchString(blob):
		if isSsh {
			return "Accepted Login"
		}
		return profile.Name + " Login Success"
	case authTooManyRe.MatchString(blob):
		return "Too Many Auth Failures"
	case authInvalidUserRe.MatchString(blob):
		return "Invalid User"
	case authFailedPwdRe.MatchString(blob):
		return "Failed Password"
	case authPreauthRe.MatchString(blob):
		return "Pre-Auth Closed"
	case isSsh && authSshBannerRe.MatchString(blob):
		return "SSH Banner Probe"
	case authSaslRe.MatchString(blob):
		return "SASL Auth Failure"
	case authPamRe.MatchString(blob):
		if profile.Key == "mail" && !strings.Contains(strings.ToLower(blob), "pam_unix") {
			return nonEmptyStr(profile.DefaultEvent, "Mail Auth Failure")
		}
		return "PAM Auth Failure"
	case authBruteKeywordRe.MatchString(blob):
		if isSsh {
			return "SSH Brute Force"
		}
		return profile.Name + " Brute Force"
	default:
		return nonEmptyStr(profile.DefaultEvent, "Auth Failure")
	}
}

// IsAuthEventAlert reports whether a parsed alert carries authentication failure/success indicators or rule groups.
func IsAuthEventAlert(a ParsedAlert) bool {
	blob := a.RuleDescription + "\n" + a.FullLog + "\n" + a.PreviousOutput
	if authSuccessRe.MatchString(blob) ||
		authTooManyRe.MatchString(blob) ||
		authInvalidUserRe.MatchString(blob) ||
		authFailedPwdRe.MatchString(blob) ||
		authPreauthRe.MatchString(blob) ||
		authSaslRe.MatchString(blob) ||
		authPamRe.MatchString(blob) ||
		authBruteKeywordRe.MatchString(blob) {
		return true
	}
	for _, g := range a.RuleGroups {
		gl := strings.ToLower(strings.TrimSpace(g))
		switch gl {
		case "authentication_failed", "authentication_failures", "authentication_success", "invalid_login", "sshd":
			return true
		}
	}
	return false
}

// LookupAttackSubtypeProfile returns the ACAD CSIRT subtype metadata, CIA levels, and guidance.
func LookupAttackSubtypeProfile(subtype string, bf BruteForceServiceProfile, dynamic5xx string) AttackSubtypeProfile {
	if bf.Key == "" {
		bf = BruteForceProfileCatalog["generic_auth"]
	}
	dynLabel := "HTTP " + nonEmptyStr(dynamic5xx, "500")

	switch subtype {
	case "sql_injection":
		return AttackSubtypeProfile{
			Subtype:               "sql_injection",
			Activity:              "percobaan SQL Injection (SQLi)",
			Objective:             "memanipulasi query basis data melalui parameter HTTP dengan pola seperti UNION SELECT, tautologi, fungsi penundaan, atau pesan galat SQL",
			Category:              "Web Application Attack - SQL Injection",
			MitreID:               "T1190",
			MitreLabel:            "T1190 - Exploit Public-Facing Application (Tactic: Initial Access)",
			PayloadDescription:    "Pola query SQL berbahaya yang terdeteksi pada request atau error log",
			Consequence:           "akses atau perubahan data tanpa otorisasi, bypass autentikasi, dan pengambilalihan basis data aplikasi",
			Hardening:             "Gunakan prepared statement / parameterized query, validasi tipe input di sisi server, dan aktifkan rule WAF khusus SQL Injection.",
			Verification:          "Periksa query log, audit database, perubahan data, dan anomali autentikasi pada waktu kejadian.",
			InitialResponse:       "Pertahankan bukti request dan query log, validasi apakah payload mencapai database, lalu terapkan rule WAF terarah pada pola SQL Injection tanpa memblokir trafik sah secara menyeluruh.",
			ConfidentialityReason: "Pola SQL Injection berpotensi mengakses data aplikasi sehingga integritas respons server dan audit log basis data harus memastikan payload tidak mengekstraksi data.",
			IntegrityReason:       "Manipulasi query berpotensi mengubah data atau membypass autentikasi; verifikasi pada audit database diperlukan untuk mengonfirmasi ketiadaan perubahan data.",
			AvailabilityReason:    "Fungsi SQL tertentu atau time-based delay dapat meningkatkan latensi server database; evaluasi ketersediaan mengacu pada kestabilan layanan basis data.",
			BusinessImpact:        "Potensi akses atau modifikasi data tanpa otorisasi apabila manipulasi query SQL berhasil dieksekusi, termasuk potensi bypass mekanisme otentikasi aplikasi web.",
			CIA:                   CIAPillarLevels{"HIGH", "HIGH", "MEDIUM"},
			Priority:              "P2 - High",
		}
	case "shellshock":
		return AttackSubtypeProfile{
			Subtype:               "shellshock",
			Activity:              "percobaan eksploitasi Shellshock",
			Objective:             "mengeksekusi perintah sistem melalui header atau input yang diteruskan ke Bash/CGI",
			Category:              "Remote Command Execution Attempt - Shellshock",
			MitreID:               "T1190",
			MitreLabel:            "T1190 - Exploit Public-Facing Application (Tactic: Initial Access)",
			PayloadDescription:    "Signature fungsi Bash Shellshock atau perintah lanjutan pada request",
			Consequence:           "eksekusi perintah arbitrer, pemasangan backdoor, dan pengambilalihan host",
			Hardening:             "Perbarui Bash dan komponen CGI, nonaktifkan CGI yang tidak digunakan, serta blokir signature Shellshock pada WAF/IDS.",
			Verification:          "Periksa process tree, auditd, koneksi keluar, file baru, dan web server error log setelah request.",
			InitialResponse:       "Blokir signature Shellshock pada WAF/IDS, isolasi host bila terdapat bukti eksekusi, dan pertahankan log proses, file, serta koneksi keluar untuk menentukan scope.",
			ConfidentialityReason: "Eksekusi perintah melalui CGI/Bash berpotensi membuka data host; verifikasi difokuskan pada ketiadaan output perintah atau eksfiltrasi data.",
			IntegrityReason:       "Kerentanan Shellshock memungkinkan modifikasi berkas sistem dan proses; verifikasi integritas host dilakukan melalui audit process tree dan status daemon.",
			AvailabilityReason:    "Eksploitasi dapat mengganggu atau menghentikan proses layanan; pemantauan ketersediaan mengacu pada stabilitas service daemon dan resource host.",
			BusinessImpact:        "Potensi eksekusi perintah sistem operasi arbitrer, penanaman backdoor, kebocoran data sensitif, dan pengambilalihan kontrol host server.",
			CIA:                   CIAPillarLevels{"HIGH", "CRITICAL", "HIGH"},
			Priority:              "P1 - Critical",
		}
	case "rce_generic":
		return AttackSubtypeProfile{
			Subtype:               "rce_generic",
			Activity:              "percobaan Remote Code Execution (RCE) generic",
			Objective:             "mengeksekusi perintah sistem operasi atau interpreter secara remote melalui parameter aplikasi atau layanan yang rentan",
			Category:              "Remote Code Execution Attempt - Generic RCE",
			MitreID:               "T1059",
			MitreLabel:            "T1059 - Command and Scripting Interpreter / T1203 - Exploitation for Client Execution (Tactic: Execution)",
			PayloadDescription:    "Pola eksekusi perintah remote tanpa signature Shellshock — mencakup bash -c, /bin/sh -c, cmd.exe /c, atau pemanggilan fungsi system/exec",
			Consequence:           "eksekusi perintah arbitrer pada host, pemasangan backdoor, eskalasi hak akses, dan pengambilalihan penuh host target",
			Hardening:             "Validasi dan sanitasi input secara ketat pada sisi server, hindari pemanggilan shell interpreter dari input pengguna, terapkan allowlist parameter, aktifkan rule WAF command/RCE, dan isolasi proses layanan dengan least privilege.",
			Verification:          "Periksa process tree via auditd/ps, spawning shell turunan (sh/bash/cmd.exe), koneksi jaringan keluar (C2/reverse shell), file baru atau modifikasi konfigurasi, serta log interpreter aplikasi.",
			InitialResponse:       "Pertahankan log request, process tree, dan koneksi jaringan; blokir pola RCE yang teramati pada WAF, dan isolasi host bila ditemukan bukti eksekusi perintah atau artefak persistensi baru.",
			ConfidentialityReason: "Eksekusi perintah remote berpotensi mengeksfiltrasi data sensitif host; evaluasi telemetri difokuskan pada ketiadaan output perintah, koneksi keluar, atau pembacaan file sensitif.",
			IntegrityReason:       "Remote Code Execution dapat mengakibatkan modifikasi berkas sistem, penanaman backdoor persistensi, atau perubahan konfigurasi pada host target.",
			AvailabilityReason:    "Eksekusi perintah berbahaya berpotensi menghentikan proses layanan atau memicu restart daemon; ketersediaan dipantau melalui stabilitas service dan resource host.",
			BusinessImpact:        "Potensi eksekusi perintah sistem operasi arbitrer dalam konteks hak akses layanan aplikasi, pemasangan backdoor, serta risiko eskalasi hak akses dan pergerakan lateral.",
			CIA:                   CIAPillarLevels{"HIGH", "HIGH", "HIGH"},
			Priority:              "P1 - Critical",
		}
	case "auth_bruteforce":
		return AttackSubtypeProfile{
			Subtype:               "auth_bruteforce",
			Activity:              bf.Activity,
			Objective:             "menebak kredensial akun secara berulang hingga memperoleh sesi yang valid",
			Category:              bf.Category,
			MitreID:               "T1110",
			MitreLabel:            "T1110 - Brute Force (Tactic: Credential Access)",
			PayloadDescription:    bf.PayloadDesc,
			Consequence:           "akses layanan atau akun secara tidak sah serta potensi pergerakan lateral",
			Hardening:             bf.Hardening,
			Verification:          bf.Verification,
			InitialResponse:       "Korelasikan IP, akun sasaran, dan event login sukses; batasi sumber atau akun secara terukur bila pola tidak sah terkonfirmasi tanpa mengunci pengguna sah secara massal.",
			ConfidentialityReason: "Percobaan kredensial berpotensi membahayakan kerahasiaan akun sehingga verifikasi ketiadaan sesi login yang berhasil dibuka menjadi prioritas utama.",
			IntegrityReason:       "Pengambilalihan akun valid berisiko disalahgunakan untuk mengubah konfigurasi atau menanam persistensi pada host.",
			AvailabilityReason:    "Percobaan login berulang dapat memicu mekanisme lockout atau lonjakan beban autentikasi pada " + bf.AvailabilityHint + ".",
			BusinessImpact:        "Potensi pengambilalihan akun pengguna atau layanan apabila kombinasi kredensial berhasil ditebak, penyalahgunaan hak akses untuk pergerakan lateral, dan lockout akun sah.",
			CIA:                   CIAPillarLevels{"HIGH", "HIGH", "LOW"},
			Priority:              "P2 - High",
		}
	case "web_login_bruteforce":
		isSpecificWeb := bf.Transport == "web" && bf.Key != "web_login"
		svcName := "aplikasi web"
		if isSpecificWeb {
			svcName = bf.Name
		}
		activity := "brute force pada endpoint login web"
		category := "Web Login Brute Force / Credential Attack"
		payloadDesc := "POST berulang ke endpoint login atau API autentikasi"
		hardening := "Aktifkan MFA, CAPTCHA adaptif, rate limiting per akun dan IP, lockout terukur, serta deteksi credential stuffing pada WAF/reverse proxy."
		verification := "Periksa audit login, penerbitan session atau token, redirect setelah autentikasi, serta aktivitas akun dari IP sumber."
		if isSpecificWeb {
			activity = bf.Activity
			category = bf.Category
			payloadDesc = bf.PayloadDesc
			hardening = bf.Hardening
			verification = bf.Verification
		}
		return AttackSubtypeProfile{
			Subtype:               "web_login_bruteforce",
			Activity:              activity,
			Objective:             "menebak username/password atau melakukan credential stuffing pada akun " + svcName,
			Category:              category,
			MitreID:               "T1110",
			MitreLabel:            "T1110 - Brute Force (Tactic: Credential Access)",
			PayloadDescription:    payloadDesc,
			Consequence:           "pengambilalihan akun aplikasi dan akses data tanpa otorisasi",
			Hardening:             hardening,
			Verification:          verification,
			InitialResponse:       hardening,
			ConfidentialityReason: fmt.Sprintf("Pengambilalihan akun %s berpotensi mengekspos profil dan data aplikasi sehingga ketiadaan sesi atau token autentikasi yang diterbitkan harus diverifikasi.", svcName),
			IntegrityReason:       fmt.Sprintf("Sesi %s yang berhasil dibajak dapat disalahgunakan untuk manipulasi data atau konten pada aplikasi.", svcName),
			AvailabilityReason:    "Rentetan request login berulang dapat meningkatkan beban pemrosesan endpoint autentikasi pada " + bf.AvailabilityHint + ".",
			BusinessImpact:        fmt.Sprintf("Potensi pengambilalihan akun aplikasi %s, penyalahgunaan panel administrasi menggunakan sesi korban, dan penurunan responsivitas endpoint login.", svcName),
			CIA:                   CIAPillarLevels{"HIGH", "HIGH", "LOW"},
			Priority:              "P2 - High",
		}
	case "port_scan":
		return AttackSubtypeProfile{
			Subtype:               "port_scan",
			Activity:              "pemindaian port dan network reconnaissance",
			Objective:             "mengidentifikasi port terbuka, layanan aktif, dan permukaan serangan jaringan",
			Category:              "Network Reconnaissance - Port Scanning",
			MitreID:               "T1046",
			MitreLabel:            "T1046 - Network Service Discovery (Tactic: Discovery)",
			PayloadDescription:    "Koneksi beruntun ke banyak port atau signature scanner jaringan",
			Consequence:           "pemetaan layanan rentan untuk eksploitasi lanjutan",
			Hardening:             "Batasi port pada firewall/security group, nonaktifkan layanan tidak perlu, dan terapkan threshold/rate limit pemindaian.",
			Verification:          "Korelasikan firewall flow, daftar port terbuka, banner layanan, dan koneksi lanjutan setelah scanning.",
			InitialResponse:       "Verifikasi port yang benar-benar diakses dan exposure yang tidak diperlukan, lalu batasi sumber apabila pemindaian berulang atau tidak sah.",
			ConfidentialityReason: "Pemindaian port dapat mengungkap status keterbukaan layanan jaringan, namun belum terindikasi adanya kebocoran data aplikasi atau sistem host.",
			IntegrityReason:       "Aktivitas pemindaian terbatas pada probing soket jaringan tanpa indikasi modifikasi konfigurasi atau berkas sistem.",
			AvailabilityReason:    "Probe koneksi scanning berada dalam batas wajar dan tidak menimbulkan saturasi antrean koneksi atau gangguan ketersediaan layanan.",
			BusinessImpact:        "Terpetakannya daftar port terbuka dan banner layanan aktif yang dapat dijadikan referensi untuk serangan lanjutan apabila layanan rentan terekspos.",
			CIA:                   CIAPillarLevels{"LOW", "LOW", "LOW"},
			Priority:              "P3 - Medium",
		}
	case "http_flood":
		return AttackSubtypeProfile{
			Subtype:               "http_flood",
			Activity:              "anomali volume request HTTP yang oleh rule Wazuh ditandai sebagai likely bot",
			Objective:             "menghasilkan request berfrekuensi tinggi yang berpotensi membebani endpoint; tujuan sumber dan dampak aktual tetap harus diverifikasi",
			Category:              "High-Rate HTTP Requests / Likely Bot Activity",
			MitreID:               "T1498",
			MitreLabel:            "T1498 - Network Denial of Service (Tactic: Impact)",
			PayloadDescription:    "Request HTTP berulang dalam interval singkat",
			Consequence:           "peningkatan latency, antrean worker, konsumsi resource, atau gangguan akses pada endpoint yang dituju apabila laju aktual melampaui kapasitas layanan",
			Hardening:             "Terapkan rate limiting per IP, akun, dan sesi; gunakan progressive delay atau CAPTCHA adaptif pada fungsi autentikasi; serta tetapkan threshold bot management berdasarkan baseline endpoint.",
			Verification:          "Hitung request aktual pada access log lengkap, bandingkan dengan baseline, dan periksa latency, error rate, worker saturation, CPU/memori, uptime, serta konteks bisnis endpoint.",
			InitialResponse:       "Validasi kepemilikan, reputasi, dan histori IP sumber serta pastikan aktivitas bukan pengguna, NAT, health check, atau otomasi yang sah sebelum menerapkan pembatasan pada WAF.",
			ConfidentialityReason: "Access log merekam transmisi request HTTP tanpa indikasi kebocoran data sensitif maupun payload eksfiltrasi pada sampel yang dianalisis.",
			IntegrityReason:       "Tidak teridentifikasi adanya perubahan data aplikasi, modifikasi konfigurasi berkas, ataupun pembuatan sesi tidak sah.",
			AvailabilityReason:    "Lonjakan frekuensi request berpotensi menekan kapasitas antrean web server sehingga evaluasi ketersediaan mengacu pada metrik beban kerja host dan latensi layanan.",
			BusinessImpact:        "Potensi peningkatan latensi layanan, saturasi worker thread, atau lonjakan konsumsi CPU/memori bila volume request melampaui kapasitas server.",
			CIA:                   CIAPillarLevels{"LOW", "LOW", "HIGH"},
			Priority:              "P2 - High",
		}
	case "buffer_overflow":
		return AttackSubtypeProfile{
			Subtype:               "buffer_overflow",
			Activity:              "percobaan eksploitasi buffer overflow atau memory corruption",
			Objective:             "memicu crash, korupsi memori, atau eksekusi kode pada layanan target",
			Category:              "Exploit Attempt - Buffer Overflow",
			MitreID:               "T1203",
			MitreLabel:            "T1203 - Exploitation for Client Execution (Tactic: Execution)",
			PayloadDescription:    "Input abnormal atau payload yang menargetkan batas memori",
			Consequence:           "crash layanan, denial of service, atau eksekusi kode arbitrer",
			Hardening:             "Patch layanan target, aktifkan ASLR/DEP/stack canary, batasi eksposur service, dan isolasi proses.",
			Verification:          "Periksa crash/core dump, restart service, kernel log, process tree, dan perubahan file setelah kejadian.",
			InitialResponse:       "Pertahankan core dump dan log crash, batasi eksposur layanan, terapkan patch vendor, dan isolasi host bila ditemukan proses baru atau indikator eksekusi kode.",
			ConfidentialityReason: "Eksploitasi memory corruption berpotensi mengekspos memori proses sehingga audit runtime diperlukan untuk memastikan tidak ada kebocoran data.",
			IntegrityReason:       "Keberhasilan eksploitasi dapat mengalihkan alur instruksi program; verifikasi integritas host dilakukan melalui audit core dump dan log kernel.",
			AvailabilityReason:    "Muatan input berukuran abnormal berisiko memicu crash pada proses layanan target sehingga memengaruhi ketersediaan daemon.",
			BusinessImpact:        "Potensi kegagalan proses atau penghentian layanan daemon akibat segmentation fault, hingga eksekusi instruksi arbitrer di memori proses.",
			CIA:                   CIAPillarLevels{"HIGH", "HIGH", "HIGH"},
			Priority:              "P1 - Critical",
		}
	case "xss":
		return AttackSubtypeProfile{
			Subtype:               "xss",
			Activity:              "percobaan Cross-Site Scripting (XSS)",
			Objective:             "menyisipkan JavaScript atau markup berbahaya melalui parameter aplikasi web",
			Category:              "Web Application Attack - Cross-Site Scripting",
			MitreID:               "T1189",
			MitreLabel:            "T1189 - Drive-by Compromise (Tactic: Initial Access)",
			PayloadDescription:    "Pola script atau event-handler berbahaya pada request HTTP",
			Consequence:           "pencurian sesi pengguna, manipulasi tampilan, atau eksekusi script pada browser korban",
			Hardening:             "Terapkan contextual output encoding, sanitasi input, Content Security Policy, dan rule WAF khusus XSS.",
			Verification:          "Periksa respons aplikasi, penyimpanan payload, Content Security Policy report, dan bukti eksekusi pada browser.",
			InitialResponse:       "Validasi apakah payload dipantulkan atau tersimpan, identifikasi konteks output, lalu terapkan encoding dan sanitasi yang sesuai serta rule WAF terarah.",
			ConfidentialityReason: "Muatan XSS berpotensi menargetkan cookie atau sesi peramban klien; evaluasi difokuskan pada apakah skrip dirender pada browser pengguna sah.",
			IntegrityReason:       "Skrip yang dieksekusi dapat memanipulasi tampilan antarmuka web sehingga penyimpanan muatan skrip di basis data harus diperiksa.",
			AvailabilityReason:    "Karakteristik serangan XSS berfokus pada eksekusi skrip sisi peramban klien dan tidak berdampak langsung terhadap ketersediaan server aplikasi.",
			BusinessImpact:        "Potensi pencurian sesi login atau token pengguna serta manipulasi konten antarmuka aplikasi web apabila skrip berbahaya berhasil dirender.",
			CIA:                   CIAPillarLevels{"HIGH", "HIGH", "LOW"},
			Priority:              "P2 - High",
		}
	case "path_traversal":
		return AttackSubtypeProfile{
			Subtype:               "path_traversal",
			Activity:              "percobaan Path/Directory Traversal",
			Objective:             "mengakses berkas di luar document root menggunakan pola traversal direktori",
			Category:              "Web Application Attack - Path Traversal",
			MitreID:               "T1190",
			MitreLabel:            "T1190 - Exploit Public-Facing Application (Tactic: Initial Access)",
			PayloadDescription:    "Pola traversal direktori atau akses path sensitif",
			Consequence:           "kebocoran berkas konfigurasi, kredensial, source code, atau data sistem sensitif",
			Hardening:             "Normalisasi path, gunakan allowlist lokasi berkas, dan tolak seluruh segmen traversal pada aplikasi maupun WAF.",
			Verification:          "Periksa response body/size, error log, audit akses file, dan kecocokan path hasil normalisasi.",
			InitialResponse:       "Validasi response body dan file yang mungkin diakses, normalisasi path pada aplikasi, dan blokir pola traversal yang teramati.",
			ConfidentialityReason: "Percobaan traversal berupaya membaca berkas di luar document root; status respons dan ukuran body harus diverifikasi untuk memastikan berkas internal tidak terbuka.",
			IntegrityReason:       "Muatan request berfokus pada upaya pembacaan berkas (read access) tanpa indikasi operasi penulisan atau manipulasi berkas sistem.",
			AvailabilityReason:    "Percobaan traversal direktori tidak menimbulkan beban pemrosesan abnormal atau gangguan ketersediaan pada web server.",
			BusinessImpact:        "Potensi pengungkapan berkas konfigurasi, file kredensial, atau kode sumber aplikasi apabila pembatasan direktori web root berhasil dilewati.",
			CIA:                   CIAPillarLevels{"HIGH", "LOW", "LOW"},
			Priority:              "P2 - High",
		}
	case "command_injection":
		return AttackSubtypeProfile{
			Subtype:               "command_injection",
			Activity:              "percobaan Command Injection",
			Objective:             "menyisipkan perintah sistem operasi melalui parameter aplikasi web",
			Category:              "Web Application Attack - Command Injection",
			MitreID:               "T1059",
			MitreLabel:            "T1059 - Command and Scripting Interpreter (Tactic: Execution)",
			PayloadDescription:    "Pola perintah sistem operasi berbahaya pada parameter request",
			Consequence:           "eksekusi perintah arbitrer, pemasangan malware, atau pengambilalihan host",
			Hardening:             "Hindari pemanggilan shell dari input pengguna, terapkan allowlist, escaping yang sesuai, dan rule WAF command injection.",
			Verification:          "Periksa process tree, auditd, file baru, koneksi keluar, dan output command pada log aplikasi.",
			InitialResponse:       "Pertahankan request dan log proses, blokir pola command injection yang teramati, dan isolasi host bila terdapat bukti eksekusi, callback, atau perubahan sistem.",
			ConfidentialityReason: "Eksekusi perintah sistem berpotensi mengakses berkas sensitif host sehingga audit log dan output respons harus memastikan ketiadaan eksfiltrasi data.",
			IntegrityReason:       "Command injection berisiko memicu eksekusi perintah shell tidak sah dan modifikasi berkas atau konfigurasi host.",
			AvailabilityReason:    "Perintah berbahaya berpotensi menghentikan layanan kritis; ketersediaan host dipantau melalui stabilitas proses dan beban sistem.",
			BusinessImpact:        "Potensi eksekusi perintah sistem operasi arbitrer dalam konteks hak akses layanan aplikasi, pemasangan backdoor persistensi, dan kompromi integritas host.",
			CIA:                   CIAPillarLevels{"HIGH", "CRITICAL", "HIGH"},
			Priority:              "P1 - Critical",
		}
	case "web_scan":
		return AttackSubtypeProfile{
			Subtype:               "web_scan",
			Activity:              "pemindaian kerentanan web dan directory probing",
			Objective:             "mengidentifikasi endpoint, file konfigurasi, serta artefak sensitif yang terekspos",
			Category:              "Web Vulnerability Scanning & Reconnaissance",
			MitreID:               "T1595.002",
			MitreLabel:            "T1595.002 - Vulnerability Scanning (Tactic: Reconnaissance)",
			PayloadDescription:    "Pola enumerasi endpoint dan file sensitif",
			Consequence:           "pemetaan struktur aplikasi dan penemuan artefak sensitif untuk serangan lanjutan",
			Hardening:             "Blokir akses dotfiles, nonaktifkan directory listing, terapkan rate limiting, dan gunakan rule WAF anti-scanning.",
			Verification:          "Periksa status dan response size per endpoint, exposure aktual, serta request lanjutan dari sumber yang sama.",
			InitialResponse:       "Verifikasi endpoint yang merespons, tutup artefak yang tidak seharusnya publik, dan terapkan rate limit atau pembatasan sumber bila scanning tidak sah atau berulang.",
			ConfidentialityReason: "Pemindaian otomatis dapat memetakan keberadaan endpoint web; verifikasi respons memastikan berkas internal atau kredensial sensitif tidak terekspos.",
			IntegrityReason:       "Aktivitas pemindaian terbatas pada pengiriman request penelusuran tanpa indikasi modifikasi berkas, akun, atau basis data aplikasi.",
			AvailabilityReason:    "Volume request pemindaian berada di bawah kapasitas penanganan web server sehingga tidak mengganggu ketersediaan layanan.",
			BusinessImpact:        "Terpetakannya struktur direktori, endpoint aplikasi, dan artefak web yang dapat dimanfaatkan untuk merencanakan serangan lanjutan apabila artefak sensitif terbuka.",
			CIA:                   CIAPillarLevels{"LOW", "LOW", "LOW"},
			Priority:              "P3 - Medium",
		}
	case "app_error":
		return AttackSubtypeProfile{
			Subtype:               "app_error",
			Activity:              fmt.Sprintf("anomali aplikasi web (gangguan backend / %s)", dynLabel),
			Objective:             "pemrosesan request aplikasi yang mengalami kendala internal pada server",
			Category:              "Web Application Anomaly / Application Error",
			MitreID:               "N/A",
			MitreLabel:            "N/A - Non-attack application error",
			PayloadDescription:    fmt.Sprintf("Request HTTP yang menghasilkan respons kesalahan server internal (%s)", dynLabel),
			Consequence:           "kegagalan pemrosesan request pengguna dan potensi penurunan ketersediaan layanan web",
			Hardening:             "Lakukan debugging error log aplikasi/database, eskalasi ke tim pengembang backend, dan hindari memblokir IP klien atau reverse proxy yang sah.",
			Verification:          "Periksa error log web server, log exception aplikasi, ketersediaan database, dan response code endpoint terkait.",
			InitialResponse:       "Koordinasikan temuan log dengan tim pengembang aplikasi untuk identifikasi bug backend, query exception, atau service timeout.",
			ConfidentialityReason: "Kegagalan pemrosesan internal server tidak mengindikasikan adanya kebocoran data terarah maupun eksfiltrasi data sensitif.",
			IntegrityReason:       fmt.Sprintf("Respons kesalahan server (%s) bersumber dari exception aplikasi backend tanpa indikasi modifikasi berkas, akun, atau basis data tidak sah.", dynLabel),
			AvailabilityReason:    fmt.Sprintf("Kendala server internal (%s) berpotensi menurunkan ketersediaan endpoint aplikasi bagi pengguna akhir apabila tidak segera diperbaiki.", dynLabel),
			BusinessImpact:        fmt.Sprintf("Kegagalan pemrosesan permintaan pengguna pada endpoint aplikasi akibat error %s dan potensi penurunan keandalan layanan.", dynLabel),
			CIA:                   CIAPillarLevels{"LOW", "LOW", "MEDIUM"},
			Priority:              "P3 - Medium",
		}
	case "judol":
		return AttackSubtypeProfile{
			Subtype:               "judol",
			Activity:              "indikasi injeksi/tampering konten judi online (Judol)",
			Objective:             "menyisipkan halaman, tautan, atau redirect konten perjudian ilegal pada aplikasi web target",
			Category:              "Web Content Tampering / Defacement (Judol)",
			MitreID:               "T1491.001",
			MitreLabel:            "T1491.001 - Internal Defacement (Tactic: Impact)",
			PayloadDescription:    "Pola path, parameter, atau konten terkait judi online / slot / togel pada aplikasi web",
			Consequence:           "kompromi integritas konten situs, kerusakan reputasi institusi, dan indikasi keberadaan webshell atau backdoor",
			Hardening:             "Lakukan pembersihan konten/file berbahaya, audit CMS/plugin/webshell, rotasi seluruh kredensial admin dan database, serta perketat WAF dan file integrity monitoring.",
			Verification:          "Periksa file system webroot untuk file baru atau termodifikasi, audit database konten/posting, cek access log untuk upload/webshell, dan validasi akun admin CMS.",
			InitialResponse:       "Isolasi atau turunkan halaman/artefak terindikasi defacement, pertahankan salinan log serta timestamp modifikasi file, dan lakukan hunting webshell di webroot.",
			ConfidentialityReason: "Kehadiran konten defacement/judol sering berkaitan dengan akses admin atau celah upload yang juga berisiko mengekspos kredensial aplikasi.",
			IntegrityReason:       "Konten atau routing aplikasi web terindikasi mengalami modifikasi tidak sah sehingga integritas berkas dan basis data web terdampak langsung.",
			AvailabilityReason:    "Defacement atau redirect massal dapat mengganggu fungsi normal situs resmi institusi dan reputasi layanan.",
			BusinessImpact:        "Kerusakan reputasi institusi akibat penyalahgunaan domain resmi untuk konten judi online serta risiko keberadaan backdoor persisten pada web server.",
			CIA:                   CIAPillarLevels{"MEDIUM", "HIGH", "MEDIUM"},
			Priority:              "P2 - High",
		}
	default:
		return AttackSubtypeProfile{
			Subtype:               "generic_attack",
			Activity:              "aktivitas serangan berdasarkan indikator alert",
			Objective:             "mengeksploitasi layanan atau kontrol keamanan sesuai payload dan konteks yang tercatat",
			Category:              "Security Attack / Exploitation Attempt",
			MitreID:               "T1190",
			MitreLabel:            "T1190 - Exploit Public-Facing Application (Tactic: Initial Access)",
			PayloadDescription:    "Payload atau pola request berbahaya yang terdeteksi",
			Consequence:           "akses tidak sah, perubahan data, atau gangguan layanan aplikasi",
			Hardening:             "Perbarui komponen target, kurangi eksposur layanan, dan terapkan kontrol pencegahan yang sesuai dengan signature alert.",
			Verification:          "Korelasikan log layanan, autentikasi, proses, koneksi, dan perubahan file pada rentang waktu kejadian.",
			InitialResponse:       "Pertahankan log bukti alert, korelasikan aktivitas pada host dan layanan target, serta terapkan pembatasan akses terukur sesuai vektor yang teramati.",
			ConfidentialityReason: "Dampak kerahasiaan dievaluasi berdasarkan cakupan endpoint, payload, dan potensi paparan data pada layanan target.",
			IntegrityReason:       "Dampak integritas dinilai berdasarkan risiko perubahan berkas, konfigurasi, atau data aplikasi apabila eksploitasi berhasil.",
			AvailabilityReason:    "Dampak ketersediaan dievaluasi terhadap stabilitas proses dan responsivitas layanan pada host terdampak selama rentang kejadian.",
			BusinessImpact:        "Potensi akses tidak sah, perubahan konfigurasi/data, atau gangguan stabilitas layanan target apabila celah keamanan tidak segera dimitigasi.",
			CIA:                   CIAPillarLevels{"HIGH", "HIGH", "MEDIUM"},
			Priority:              "P2 - High",
		}
	}
}

// DecodeEvidence URL-decodes '+' and '%xx' escapes safely, falling back to raw text if malformed.
func DecodeEvidence(raw string) string {
	if raw == "" {
		return ""
	}
	replaced := strings.ReplaceAll(raw, "+", " ")
	decoded, err := url.PathUnescape(replaced)
	if err != nil {
		return raw
	}
	return decoded
}

// DetectShellshock returns true only when explicit Bash Shellshock signatures or CVEs are present.
func DetectShellshock(text string) bool {
	if strings.TrimSpace(text) == "" {
		return false
	}
	return shellshockRe.MatchString(text)
}

// DetectRCEGeneric detects remote command/code execution indicators excluding Shellshock.
func DetectRCEGeneric(text string) bool {
	if strings.TrimSpace(text) == "" || DetectShellshock(text) {
		return false
	}
	return rceGenericRe.MatchString(text)
}

// HasAttackSignatures checks decoded evidence for explicit exploit, SQLi, XSS, traversal, or scanner markers.
func HasAttackSignatures(text string) bool {
	if strings.TrimSpace(text) == "" {
		return false
	}
	return attackSignatureRe.MatchString(DecodeEvidence(text))
}

// NormalizeCVSSImpact maps CVSS impact metrics (HIGH/H, LOW/L, NONE/N) to CSIRT triad levels.
func NormalizeCVSSImpact(val string) string {
	switch strings.ToUpper(strings.TrimSpace(val)) {
	case "HIGH", "H":
		return "HIGH"
	case "LOW", "L", "NONE", "N":
		return "LOW"
	default:
		return ""
	}
}

var ciaImpactRank = map[string]int{
	"LOW":      1,
	"MEDIUM":   2,
	"HIGH":     3,
	"CRITICAL": 4,
}

// MaxImpactLevel returns the higher severity impact level between left and right.
func MaxImpactLevel(left, right string) string {
	if ciaImpactRank[right] > ciaImpactRank[left] {
		return right
	}
	if left == "" {
		return right
	}
	return left
}

// CompactCVEDescription unescapes HTML entities, strips noisy kernel boilerplate/reproducers, and caps length to 260 chars.
func CompactCVEDescription(raw string) string {
	text := html.UnescapeString(strings.TrimSpace(raw))
	text = linuxKernelPrefixRe.ReplaceAllString(text, "")
	text = strings.Join(strings.Fields(text), " ")
	if loc := cveReproCmdSplitRe.FindStringIndex(text); loc != nil && loc[0] > 0 {
		text = strings.TrimSpace(text[:loc[0]])
	}
	if text == "" {
		return "Detail komponen mengikuti rationale pada alert Wazuh."
	}
	if len(text) > 260 {
		cut := text[:257]
		if idx := strings.LastIndex(cut, " "); idx > 180 {
			cut = cut[:idx]
		}
		text = strings.TrimSpace(cut) + "..."
	}
	return text
}

// FormatStage1IntentBlock parses Stage 1 Red Sage JSON into an enriched probabilistic tactical profile
// and recommendation seeding block (matching n8n Charlie Reporter tactical schema).
func FormatStage1IntentBlock(rawIntent string) string {
	trimmed := strings.TrimSpace(rawIntent)
	if trimmed == "" {
		return ""
	}
	var root map[string]any
	if err := json.Unmarshal([]byte(trimmed), &root); err != nil {
		// Fallback to stripped/repaired JSON extraction if Stage 1 wrapped output in code fences.
		if start := strings.Index(trimmed, "{"); start >= 0 {
			if end := strings.LastIndex(trimmed, "}"); end > start {
				_ = json.Unmarshal([]byte(trimmed[start:end+1]), &root)
			}
		}
	}
	if root == nil {
		return truncateStr(trimmed, 2200)
	}

	intentMap, _ := root["attacker_intent"].(map[string]any)
	if intentMap == nil {
		intentMap = root
	}

	actorMap, _ := intentMap["actor_typology_and_tooling"].(map[string]any)
	motiveMap, _ := intentMap["operational_motive"].(map[string]any)
	methodMap, _ := intentMap["attack_methodology"].(map[string]any)
	confMap, _ := intentMap["confidence_assessment"].(map[string]any)

	primaryObjective := nonEmptyStr(strVal(motiveMap, "primary_objective"), strVal(intentMap, "primary_objective"))
	if primaryObjective == "" {
		return truncateStr(trimmed, 2200)
	}

	profileArchetype := nonEmptyStr(strVal(actorMap, "profile_archetype"), nonEmptyStr(strVal(intentMap, "threat_actor_profile"), "Unknown"))
	probableToolchain := nonEmptyStr(strVal(actorMap, "probable_toolchain"), "Unknown")
	sophistication := nonEmptyStr(strVal(actorMap, "sophistication"), nonEmptyStr(strVal(intentMap, "attack_sophistication"), "unknown"))
	actorDistribution := strVal(actorMap, "actor_distribution")
	intendedImpact := nonEmptyStr(strVal(motiveMap, "intended_impact"), "Potensi kompromi keamanan aplikasi atau host")
	targetingStrategy := nonEmptyStr(strVal(motiveMap, "targeting_strategy"), nonEmptyStr(strVal(intentMap, "targeting_strategy"), "unknown"))
	techniqueSummary := nonEmptyStr(strVal(methodMap, "technique_summary"), primaryObjective)

	payloadChars := strSliceVal(methodMap, "payload_characteristics")
	behavioralInds := strSliceVal(methodMap, "behavioral_indicators")
	if len(behavioralInds) == 0 {
		behavioralInds = strSliceVal(intentMap, "behavioral_indicators")
	}
	highRiskAnomalies := strSliceVal(methodMap, "high_risk_anomalies")
	targetedPaths := strSliceVal(intentMap, "targeted_assets_and_paths")
	tailoredRecs := strSliceVal(intentMap, "tailored_recommendations")
	confLevel := strings.ToUpper(nonEmptyStr(strVal(confMap, "level"), nonEmptyStr(strVal(intentMap, "confidence_level"), "medium")))
	confBasis := nonEmptyStr(strVal(confMap, "basis"), nonEmptyStr(strVal(intentMap, "confidence_basis"), "Observed in log telemetry"))

	joinOrNA := func(items []string, sep string) string {
		if len(items) == 0 {
			return "N/A"
		}
		return strings.Join(items, sep)
	}

	var b strings.Builder
	b.WriteString("[ATTACKER TACTICAL PROFILE & METHODOLOGY - PROBABILISTIC ANALYSIS]\n")
	b.WriteString(fmt.Sprintf("Actor Profile Archetype: %s\n", profileArchetype))
	b.WriteString(fmt.Sprintf("Probable Toolchain: %s\n", probableToolchain))
	b.WriteString(fmt.Sprintf("Attack Sophistication: %s\n", sophistication))
	if actorDistribution != "" {
		b.WriteString(fmt.Sprintf("Actor Distribution: %s\n", actorDistribution))
	}
	b.WriteString(fmt.Sprintf("Operational Motive: %s\n", primaryObjective))
	b.WriteString(fmt.Sprintf("Intended Impact: %s\n", intendedImpact))
	b.WriteString(fmt.Sprintf("Targeting Strategy: %s\n", targetingStrategy))
	b.WriteString(fmt.Sprintf("Attack Methodology & Technique: %s\n", techniqueSummary))
	b.WriteString(fmt.Sprintf("Payload Characteristics: %s\n", joinOrNA(payloadChars, "; ")))
	b.WriteString(fmt.Sprintf("Targeted Assets & Endpoints: %s\n", joinOrNA(targetedPaths, ", ")))
	b.WriteString(fmt.Sprintf("Observable Behavioral Indicators: %s\n", joinOrNA(behavioralInds, "; ")))
	if len(highRiskAnomalies) > 0 {
		b.WriteString(fmt.Sprintf("High-Risk Response Anomalies: %s\n", strings.Join(highRiskAnomalies, "; ")))
	}
	b.WriteString(fmt.Sprintf("Confidence Assessment: %s (%s)\n\n", confLevel, confBasis))
	b.WriteString("INSTRUCTIONS FOR SECTION 5 (Analisis Teknis):\n")
	b.WriteString(fmt.Sprintf("- Integrasikan analisis motif penyerang (%s), perkiraan toolchain (%s), metodologi, dan aset target secara organik ke dalam paragraf narasi Section 5.\n", primaryObjective, probableToolchain))
	b.WriteString("- Gunakan bahasa probabilistik/hedged (misal: \"pola perilaku mengindikasikan\", \"kemungkinan bertujuan\").\n")
	b.WriteString("- DILARANG menyebut nama negara atau kelompok APT bernegara (APT28, Lazarus, dsb.).\n")

	if len(tailoredRecs) > 0 {
		b.WriteString("\n[RECOMMENDATION SEEDING FROM THREAT INTENT]\n")
		for i, r := range tailoredRecs {
			b.WriteString(fmt.Sprintf("  %d. %s\n", i+1, r))
		}
		b.WriteString("INSTRUCTIONS FOR SECTION 7 (Rekomendasi): sertakan rekomendasi taktis spesifik di atas secara actionable untuk tim IT tenant.\n")
	}
	return truncateStr(strings.TrimSpace(b.String()), 2200)
}
