package delivery

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"time"

	"github.com/HETSHI-PLAY/diptera/internal/netutil"
)

// NormalizeAndValidateEmails parses, validates, and case-insensitively deduplicates recipient email lists.
// Entries may also contain comma-, semicolon-, or newline-separated addresses.
func NormalizeAndValidateEmails(raw []string) ([]string, error) {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		parts := strings.FieldsFunc(entry, func(r rune) bool {
			return r == ',' || r == ';' || r == '\n' || r == '\r'
		})
		for _, p := range parts {
			trimmed := strings.TrimSpace(p)
			if trimmed == "" {
				continue
			}
			parsed, err := mail.ParseAddress(trimmed)
			if err != nil {
				return nil, fmt.Errorf("alamat email tidak valid (%q): %w", trimmed, err)
			}
			addr := strings.TrimSpace(parsed.Address)
			at := strings.LastIndex(addr, "@")
			if at <= 0 || at >= len(addr)-1 || !strings.Contains(addr[at+1:], ".") {
				return nil, fmt.Errorf("alamat email tidak valid: %q", trimmed)
			}
			key := strings.ToLower(addr)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, addr)
		}
	}
	return out, nil
}

func dedupeCCAgainstTo(to, cc []string) []string {
	if len(cc) == 0 {
		return nil
	}
	toSet := make(map[string]struct{}, len(to))
	for _, addr := range to {
		toSet[strings.ToLower(strings.TrimSpace(addr))] = struct{}{}
	}
	filtered := make([]string, 0, len(cc))
	for _, addr := range cc {
		if _, dup := toSet[strings.ToLower(strings.TrimSpace(addr))]; !dup {
			filtered = append(filtered, addr)
		}
	}
	return filtered
}

// SMTPConfig holds encrypted-secret-backed outbound mail settings and tenant recipient mappings.
type SMTPConfig struct {
	Host               string              `json:"host"`
	Port               int                 `json:"port"`
	Username           string              `json:"username"`
	Password           string              `json:"password"`
	FromAddress        string              `json:"fromAddress"`
	FromName           string              `json:"fromName"`
	UseTLS             bool                `json:"useTls"`
	RecipientsByTenant map[string][]string `json:"recipientsByTenant"`
}

// BuildMIMEMessage constructs an RFC 2046 multipart/mixed message with HTML body + base64 PDF attachment.
func BuildMIMEMessage(from, to []string, subject, htmlBody, pdfFilename string, pdfBytes []byte) []byte {
	return BuildMIMEMessageWithCC(from, to, nil, subject, htmlBody, pdfFilename, pdfBytes)
}

// BuildMIMEMessageWithCC constructs an RFC 2046 multipart/mixed message with To, optional Cc, HTML body + base64 PDF attachment.
func BuildMIMEMessageWithCC(from, to, cc []string, subject, htmlBody, pdfFilename string, pdfBytes []byte) []byte {
	boundary := "diptera_v3_boundary_4c89b2f1"
	if pdfFilename == "" {
		pdfFilename = "incident-report.pdf"
	}

	cleanFrom := make([]string, 0, len(from))
	for _, f := range from {
		if s := sanitizeHeader(f); s != "" {
			cleanFrom = append(cleanFrom, s)
		}
	}
	cleanTo := make([]string, 0, len(to))
	for _, recipient := range to {
		if s := sanitizeHeader(recipient); s != "" {
			cleanTo = append(cleanTo, s)
		}
	}
	cleanCC := make([]string, 0, len(cc))
	for _, recipient := range cc {
		if s := sanitizeHeader(recipient); s != "" {
			cleanCC = append(cleanCC, s)
		}
	}

	var buf bytes.Buffer
	buf.WriteString(fmt.Sprintf("From: %s\r\n", strings.Join(cleanFrom, ", ")))
	buf.WriteString(fmt.Sprintf("To: %s\r\n", strings.Join(cleanTo, ", ")))
	if len(cleanCC) > 0 {
		buf.WriteString(fmt.Sprintf("Cc: %s\r\n", strings.Join(cleanCC, ", ")))
	}
	buf.WriteString(fmt.Sprintf("Subject: %s\r\n", sanitizeHeader(subject)))
	buf.WriteString("MIME-Version: 1.0\r\n")
	buf.WriteString(fmt.Sprintf("Content-Type: multipart/mixed; boundary=%q\r\n\r\n", boundary))

	// HTML Body Part
	buf.WriteString(fmt.Sprintf("--%s\r\n", boundary))
	buf.WriteString("Content-Type: text/html; charset=\"UTF-8\"\r\n")
	buf.WriteString("Content-Transfer-Encoding: 8bit\r\n\r\n")
	buf.WriteString(htmlBody)
	buf.WriteString("\r\n\r\n")

	// PDF Attachment Part
	if len(pdfBytes) > 0 {
		buf.WriteString(fmt.Sprintf("--%s\r\n", boundary))
		buf.WriteString(fmt.Sprintf("Content-Type: application/pdf; name=%q\r\n", sanitizeHeader(pdfFilename)))
		buf.WriteString("Content-Transfer-Encoding: base64\r\n")
		buf.WriteString(fmt.Sprintf("Content-Disposition: attachment; filename=%q\r\n\r\n", sanitizeHeader(pdfFilename)))

		encoded := base64.StdEncoding.EncodeToString(pdfBytes)
		for i := 0; i < len(encoded); i += 76 {
			end := i + 76
			if end > len(encoded) {
				end = len(encoded)
			}
			buf.WriteString(encoded[i:end] + "\r\n")
		}
	}

	buf.WriteString(fmt.Sprintf("--%s--\r\n", boundary))
	return buf.Bytes()
}

// SendReportEmail dispatches the report email with PDF attachment.
// In sandboxMode it strictly validates recipients & builds MIME payload without opening any socket.
func SendReportEmail(
	ctx context.Context,
	cfg SMTPConfig,
	to []string,
	subject string,
	htmlBody string,
	pdfFilename string,
	pdfBytes []byte,
	sandboxMode bool,
) (string, bool, error) {
	return SendReportEmailWithCC(ctx, cfg, to, nil, subject, htmlBody, pdfFilename, pdfBytes, sandboxMode)
}

// SendReportEmailWithCC dispatches the report email with To, optional Cc, and PDF attachment.
// In sandboxMode it strictly validates recipients & builds MIME payload without opening any socket.
func SendReportEmailWithCC(
	ctx context.Context,
	cfg SMTPConfig,
	to []string,
	cc []string,
	subject string,
	htmlBody string,
	pdfFilename string,
	pdfBytes []byte,
	sandboxMode bool,
) (string, bool, error) {
	cleanTo, err := NormalizeAndValidateEmails(to)
	if err != nil {
		return "", sandboxMode, err
	}
	if len(cleanTo) == 0 {
		return "", sandboxMode, fmt.Errorf("daftar penerima email tenant kosong")
	}
	cleanCC, err := NormalizeAndValidateEmails(cc)
	if err != nil {
		return "", sandboxMode, err
	}
	cleanCC = dedupeCCAgainstTo(cleanTo, cleanCC)

	fromAddr := strings.TrimSpace(cfg.FromAddress)
	if fromAddr == "" {
		fromAddr = strings.TrimSpace(cfg.Username)
	}
	if fromAddr == "" {
		fromAddr = "soc-noreply@diptera.local"
	}
	fromHeader := fromAddr
	if strings.TrimSpace(cfg.FromName) != "" {
		fromHeader = fmt.Sprintf("%s <%s>", sanitizeHeader(cfg.FromName), fromAddr)
	}

	msg := BuildMIMEMessageWithCC([]string{fromHeader}, cleanTo, cleanCC, subject, htmlBody, pdfFilename, pdfBytes)

	if sandboxMode {
		ref := fmt.Sprintf("sandbox:email:%s", strings.Join(cleanTo, ","))
		if len(cleanCC) > 0 {
			ref += fmt.Sprintf("|cc:%s", strings.Join(cleanCC, ","))
		}
		ref += ":" + pdfFilename
		return ref, true, nil
	}
	smtpHost := strings.TrimSpace(cfg.Host)
	if smtpHost == "" {
		return "", false, fmt.Errorf("SMTP host belum dikonfigurasi")
	}
	port := cfg.Port
	if port <= 0 {
		port = 587
	}
	addr := net.JoinHostPort(smtpHost, fmt.Sprintf("%d", port))

	dialFn := netutil.DialContext(&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second})
	rawConn, err := dialFn(ctx, "tcp4", addr)
	if err != nil {
		return "", false, fmt.Errorf("smtp dial %s: %w", addr, err)
	}
	var conn net.Conn = rawConn
	if port == 465 || (cfg.UseTLS && port != 587) {
		tlsConn := tls.Client(rawConn, &tls.Config{ServerName: smtpHost})
		if hsErr := tlsConn.HandshakeContext(ctx); hsErr != nil {
			_ = rawConn.Close()
			return "", false, fmt.Errorf("smtp dial %s: %w", addr, hsErr)
		}
		conn = tlsConn
	}

	c, err := smtp.NewClient(conn, smtpHost)
	if err != nil {
		_ = conn.Close()
		return "", false, fmt.Errorf("smtp client: %w", err)
	}
	defer c.Close()

	if port != 465 {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(&tls.Config{ServerName: smtpHost}); err != nil {
				return "", false, fmt.Errorf("smtp starttls: %w", err)
			}
		}
	}
	if cfg.Username != "" {
		auth := smtp.PlainAuth("", cfg.Username, cfg.Password, smtpHost)
		if err := c.Auth(auth); err != nil {
			return "", false, fmt.Errorf("smtp auth: %w", err)
		}
	}
	if err := c.Mail(fromAddr); err != nil {
		return "", false, fmt.Errorf("smtp MAIL FROM: %w", err)
	}
	allRcpts := make([]string, 0, len(cleanTo)+len(cleanCC))
	allRcpts = append(allRcpts, cleanTo...)
	allRcpts = append(allRcpts, cleanCC...)
	for _, rcpt := range allRcpts {
		if err := c.Rcpt(strings.TrimSpace(rcpt)); err != nil {
			return "", false, fmt.Errorf("smtp RCPT TO %s: %w", rcpt, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return "", false, fmt.Errorf("smtp DATA: %w", err)
	}
	if _, err := w.Write(msg); err != nil {
		_ = w.Close()
		return "", false, err
	}
	if err := w.Close(); err != nil {
		return "", false, err
	}
	_ = c.Quit()
	ref := fmt.Sprintf("smtp:%s:%s", smtpHost, strings.Join(cleanTo, ","))
	if len(cleanCC) > 0 {
		ref += fmt.Sprintf("|cc:%s", strings.Join(cleanCC, ","))
	}
	return ref, false, nil
}

func sanitizeHeader(s string) string {
	return strings.NewReplacer("\r", "", "\n", "").Replace(strings.TrimSpace(s))
}
