package delivery

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HETSHI-PLAY/diptera/internal/config"
)

func TestMarkdownToHTMLAndHardCutPDFPreservesRawIP(t *testing.T) {
	md := "# Laporan Insiden\n\n<script>alert(1)</script>\n\n| IP | Aksi |\n| --- | --- |\n| 185.220.101.44 | Blokir |\n\n- **Status:** True Positive"
	htmlOut := BuildPDFDocumentHTML(md, "", "Test Case")

	if !strings.Contains(htmlOut, "185.220.101.44") {
		t.Fatalf("expected raw IP preserved, got %s", htmlOut)
	}
	if strings.Contains(htmlOut, "[.]") {
		t.Fatalf("unexpected defanged IP in HTML output")
	}
	if strings.Contains(htmlOut, "<script>alert(1)</script>") {
		t.Fatalf("unescaped script tag in HTML output")
	}
	if !strings.Contains(htmlOut, "@page { size: A4;") || !strings.Contains(htmlOut, "page-break-inside: avoid") {
		t.Fatalf("missing hard-cut PDF CSS rules")
	}
}

func TestGotenbergClientConvertHTML(t *testing.T) {
	var seenFilename string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/forms/chromium/convert/html" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if err := r.ParseMultipartForm(10 << 20); err != nil {
			t.Fatal(err)
		}
		files := r.MultipartForm.File["files"]
		if len(files) > 0 {
			seenFilename = files[0].Filename
		}
		w.Header().Set("Content-Type", "application/pdf")
		_, _ = w.Write([]byte("%PDF-1.7\n%mock\n"))
	}))
	defer srv.Close()

	c := NewGotenbergClient(srv.URL)
	pdf, sim, err := c.ConvertHTML(context.Background(), "<html><body>ok</body></html>", false)
	if err != nil {
		t.Fatalf("ConvertHTML failed: %v", err)
	}
	if sim || seenFilename != "index.html" || !strings.HasPrefix(string(pdf), "%PDF-") {
		t.Fatalf("unexpected ConvertHTML result: sim=%v file=%q len=%d", sim, seenFilename, len(pdf))
	}
}

func TestBuildACADReportBundleParity(t *testing.T) {
	md := `# SECURITY OPERATIONS CENTER — LEVEL 1 INCIDENT REPORT
**INFOGUARD ACAD CSIRT | RESTRICTED**
---

| Tiket | ASOC-0042 | IRIS ID | #412 |
| Tenant | tenant-a | Klasifikasi | **True Positive** |

**1. RINGKASAN INSIDEN**

Terjadi upaya brute force.

1. INDICATOR OF ATTACK
| Field | Detail |
| --- | --- |
| Source IP | 185.220.101.44 |

| Tipe IoA | Nilai | Keterangan |
| --- | --- | --- |
| URL / Endpoint | ` + "`/login`" + ` | Endpoint target |

| Tipe IoC | Nilai | Negara (ASN) | AbuseIPDB | Keterangan |
| :--- | :--- | :--- | :--- | :--- |
| IPv4 | 185.220.101.44 | DE (AS205100) | 100% | Malicious Score |

| * | Catatan: Validasi reputasi dan geolokasi IP diverifikasi melalui AbuseIPDB dan VirusTotal. |
| :---- | :---- |

**8. KESIMPULAN**
| Parameter | Status |
| --- | --- |
| Klasifikasi Final | True Positive |

— end of document —`

	asoc := BuildACADReportBundle(md, "asoc", "", "Incident Test")
	for _, want := range []string{
		`#7a1f2d`,
		`table class="meta-table"`,
		`table class="detail-table"`,
		`table class="ioa-table"`,
		`table class="ioc-table"`,
		`table class="conclusion-table"`,
		`table.ioa-table th:nth-child(1), table.ioa-table td:nth-child(1) { width: 17%; }`,
		`table.chronology-table th:nth-child(5), table.chronology-table td:nth-child(5) { width: 36%; }`,
		`<div class="note">Catatan: Validasi reputasi`,
		`<h3>1. INDICATOR OF ATTACK</h3>`,
		`<div class="sub-content">`,
		`<div class="end-of-doc">`,
		`185.220.101.44`,
	} {
		if !strings.Contains(asoc.IndexHTML, want) {
			t.Fatalf("expected %q in IndexHTML", want)
		}
	}
	if strings.Count(asoc.IndexHTML, "end of document") != 1 {
		t.Fatalf("expected duplicate end of document marker stripped cleanly")
	}
	if !strings.Contains(asoc.HeaderHTML, "INFOGUARD ACAD CSIRT | RESTRICTED") || !strings.Contains(asoc.HeaderHTML, "data:image/png;base64,") {
		t.Fatalf("expected ASOC banner & embedded logo PNG in HeaderHTML")
	}
	if !strings.Contains(asoc.FooterHTML, `class="pageNumber"`) || !strings.Contains(asoc.FooterHTML, `class="totalPages"`) || !strings.Contains(asoc.FooterHTML, `Dokumen Rahasia Restricted`) {
		t.Fatalf("expected Gotenberg pageNumber/totalPages and Restricted label in FooterHTML")
	}
	if !strings.Contains(asoc.GDocHTML, `Times New Roman`) || !strings.Contains(asoc.GDocHTML, `background-color: #efefef`) {
		t.Fatalf("expected Times New Roman inline styles in GDocHTML")
	}

	soc := BuildACADReportBundle(md, "soc", "", "SOC Case")
	if !strings.Contains(soc.HeaderHTML, "ACAD CSIRT &mdash; CONFIDENTIAL / INTERNAL USE ONLY") {
		t.Fatalf("expected SOC classification banner in HeaderHTML")
	}
}

func TestGotenbergClientConvertHTMLBundle(t *testing.T) {
	seenFiles := map[string]bool{}
	var seenMarginTop, seenMarginLeft, seenMedia string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseMultipartForm(10 << 20); err != nil {
			t.Fatal(err)
		}
		for _, fh := range r.MultipartForm.File["files"] {
			seenFiles[fh.Filename] = true
		}
		seenMarginTop = r.FormValue("marginTop")
		seenMarginLeft = r.FormValue("marginLeft")
		seenMedia = r.FormValue("emulatedMediaType")
		w.Header().Set("Content-Type", "application/pdf")
		_, _ = w.Write([]byte("%PDF-1.7\n%bundle\n"))
	}))
	defer srv.Close()

	c := NewGotenbergClient(srv.URL)
	bundle := BuildACADReportBundle("**1. RINGKASAN INSIDEN**\n\nTest", "asoc", "", "Bundle Test")
	pdf, sim, err := c.ConvertHTMLBundle(context.Background(), bundle, false)
	if err != nil || sim || !strings.HasPrefix(string(pdf), "%PDF-") {
		t.Fatalf("ConvertHTMLBundle failed: err=%v sim=%v len=%d", err, sim, len(pdf))
	}
	for _, f := range []string{"index.html", "header.html", "footer.html"} {
		if !seenFiles[f] {
			t.Fatalf("missing multipart file %q in Gotenberg request", f)
		}
	}
	if seenMarginTop != "33mm" || seenMarginLeft != "14mm" || seenMedia != "print" {
		t.Fatalf("unexpected Gotenberg margins/media: top=%q left=%q media=%q", seenMarginTop, seenMarginLeft, seenMedia)
	}
}

func TestSendReportEmailSandboxBuildsMIMENoDial(t *testing.T) {
	mime := BuildMIMEMessage(
		[]string{"soc@example.com"},
		[]string{"client@example.com"},
		"[HIGH] Alert Test",
		"<p>Laporan siap</p>",
		"case-1.pdf",
		[]byte("%PDF-1.4\nmock"),
	)
	raw := string(mime)
	if !strings.Contains(raw, "multipart/mixed") || !strings.Contains(raw, "application/pdf; name=\"case-1.pdf\"") {
		t.Fatalf("invalid MIME payload:\n%s", raw)
	}

	ref, sim, err := SendReportEmail(context.Background(), SMTPConfig{}, []string{"c@tenant.id"}, "Test", "<p>Hi</p>", "r.pdf", []byte("%PDF-1.4"), true)
	if err != nil || !sim || !strings.Contains(ref, "sandbox:email:") {
		t.Fatalf("unexpected sandbox email result: ref=%q sim=%v err=%v", ref, sim, err)
	}
}

func TestBuildMIMEMessageWithCCAndValidation(t *testing.T) {
	mime := BuildMIMEMessageWithCC(
		[]string{"soc@example.com"},
		[]string{"primary@tenant.id"},
		[]string{"pic1@tenant.id", "pic2@tenant.id"},
		"[HIGH] Manual Resend\r\nInject",
		"<p>Laporan</p>",
		"ticket-1.pdf",
		[]byte("%PDF-1.4\nmock"),
	)
	raw := string(mime)
	if !strings.Contains(raw, "To: primary@tenant.id\r\n") || !strings.Contains(raw, "Cc: pic1@tenant.id, pic2@tenant.id\r\n") {
		t.Fatalf("expected To and Cc headers in MIME:\n%s", raw)
	}
	if strings.Contains(raw, "Subject: [HIGH] Manual Resend\r\nInject") {
		t.Fatalf("expected CRLF stripped from Subject header")
	}

	cleaned, err := NormalizeAndValidateEmails([]string{"A@tenant.id, b@tenant.id\n a@tenant.id; B@tenant.id"})
	if err != nil || len(cleaned) != 2 {
		t.Fatalf("expected deduplicated 2 emails, got %v err=%v", cleaned, err)
	}
	if _, badErr := NormalizeAndValidateEmails([]string{"not-an-email"}); badErr == nil {
		t.Fatalf("expected validation error for malformed email address")
	}

	ref, sim, err := SendReportEmailWithCC(
		context.Background(),
		SMTPConfig{},
		[]string{"pic-b@tenant.id"},
		[]string{"pic-b@tenant.id", "lead@tenant.id"},
		"[MEDIUM] Case Test",
		"<p>Body</p>",
		"case.pdf",
		[]byte("%PDF-1.4"),
		true,
	)
	if err != nil || !sim || !strings.Contains(ref, "pic-b@tenant.id|cc:lead@tenant.id") {
		t.Fatalf("expected deduplicated CC in sandbox ref, got ref=%q sim=%v err=%v", ref, sim, err)
	}
}

func TestRenderEmailTemplateWithIntroNote(t *testing.T) {
	tpl := `<html><body><h1>{{case_name}}</h1><div>{{summary_html}}</div></body></html>`
	out := RenderEmailTemplate(tpl, EmailTemplateData{
		CaseName:    "[HIGH] Case X",
		Severity:    "High",
		SummaryHTML: "<p>Ringkasan</p>",
		IntroNote:   "Mohon ditindaklanjuti <script>alert(1)</script>\nTerima kasih.",
	})
	if strings.Contains(out, "<script>") {
		t.Fatalf("expected IntroNote XSS payload escaped, got:\n%s", out)
	}
	if !strings.Contains(out, "Catatan Pengantar") || !strings.Contains(out, "&lt;script&gt;alert(1)&lt;/script&gt;<br>Terima kasih.") {
		t.Fatalf("expected escaped IntroNote block inside rendered HTML, got:\n%s", out)
	}
}

func TestGoogleOAuthRefreshDriveAndSheets(t *testing.T) {
	var refreshCalls, driveSearchCalls, drivePatchCalls, sheetsAppendCalls, sheetsSortCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/token":
			refreshCalls.Add(1)
			_, _ = w.Write([]byte(`{"access_token":"fresh-tok-123","expires_in":3600,"token_type":"Bearer"}`))
		case "/drive/v3/files":
			driveSearchCalls.Add(1)
			_, _ = w.Write([]byte(`{"files":[{"id":"file-99","name":"TNA-0001 - Case"}]}`))
		case "/upload/drive/v3/files/file-99":
			drivePatchCalls.Add(1)
			_, _ = w.Write([]byte(`{"id":"file-99","webViewLink":"https://drive.google.com/file/d/file-99/view"}`))
		case "/v4/spreadsheets/sheet123/values/MTTD!A:G":
			if r.Method != http.MethodGet {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			_, _ = w.Write([]byte(`{"values":[["Tanggal","Wazuh ID","Tenant","Wazuh TS","Detected TS","IRIS","Closed"]]}`))
		case "/v4/spreadsheets/sheet123/values/MTTD!A2:G2":
			if r.Method != http.MethodPut {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			sheetsAppendCalls.Add(1)
			body, _ := io.ReadAll(r.Body)
			var p struct {
				Values [][]string `json:"values"`
			}
			_ = json.Unmarshal(body, &p)
			if len(p.Values) != 1 || len(p.Values[0]) != 7 {
				t.Fatalf("expected 7-col row, got %+v", p.Values)
			}
			_, _ = w.Write([]byte(`{"spreadsheetId":"sheet123","updatedRange":"MTTD!A2:G2","updatedRows":1,"updatedCells":7}`))
		case "/v4/spreadsheets/sheet123":
			_, _ = w.Write([]byte(`{"sheets":[{"properties":{"sheetId":42,"title":"MTTD"}}]}`))
		case "/v4/spreadsheets/sheet123:batchUpdate":
			sheetsSortCalls.Add(1)
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	mgr := NewGoogleOAuthManager(nil)
	mgr.SetEndpoints(srv.URL+"/auth", srv.URL+"/token", srv.URL+"/userinfo")
	_ = mgr.SaveClientConfig(context.Background(), GoogleOAuthClientConfig{
		ClientID: "cid", ClientSecret: "csec", RedirectURI: "http://localhost/cb",
	}, "admin")
	_ = mgr.SaveTokens(context.Background(), GoogleOAuthTokens{
		AccessToken:  "expired-tok",
		RefreshToken: "refresh-abc",
		Expiry:       time.Now().Add(-5 * time.Minute),
	}, "admin")

	tok, err := mgr.GetAccessToken(context.Background())
	if err != nil || tok != "fresh-tok-123" || refreshCalls.Load() != 1 {
		t.Fatalf("OAuth auto-refresh failed: tok=%q err=%v calls=%d", tok, err, refreshCalls.Load())
	}

	drv := NewGoogleDriveClient(srv.URL)
	fid, url, sim, err := drv.UpsertGoogleDoc(context.Background(), tok, "folder-1", "TNA-0001 - Case", "<h1>Hi</h1>", false)
	if err != nil || sim || fid != "file-99" || !strings.Contains(url, "file-99") || drivePatchCalls.Load() != 1 {
		t.Fatalf("Drive upsert failed: fid=%q url=%q err=%v search=%d patch=%d", fid, url, err, driveSearchCalls.Load(), drivePatchCalls.Load())
	}

	sh := NewGoogleSheetsClient(srv.URL)
	row := FormatMTTDRow(MTTDRow{
		WazuhID:        "wz-1",
		Tenant:         "tenant-a",
		WazuhTimestamp: time.Now().Add(-2 * time.Minute),
		DetectedTime:   time.Now().Add(-1 * time.Minute),
		IRISCaseID:     "901",
		IRISClosedTime: time.Now(),
	})
	ref, sim, err := sh.AppendAndSort(context.Background(), tok, "sheet123", "MTTD", row, false)
	if err != nil || sim || !strings.Contains(ref, "sheet123") || sheetsAppendCalls.Load() != 1 || sheetsSortCalls.Load() != 1 {
		t.Fatalf("Sheets append+sort failed: ref=%q err=%v app=%d sort=%d", ref, err, sheetsAppendCalls.Load(), sheetsSortCalls.Load())
	}
}

func TestTelegramAndIdempotencyKey(t *testing.T) {
	k1 := IdempotencyKey("run_1", "email_smtp", "1001")
	k2 := IdempotencyKey("run_1", "email_smtp", "1001")
	k3 := IdempotencyKey("run_1", "gdoc_drive", "1001")
	if k1 != k2 || k1 == k3 || len(k1) != 32 {
		t.Fatalf("unexpected IdempotencyKey behavior: k1=%s k2=%s k3=%s", k1, k2, k3)
	}

	tg := NewTelegramClient("")
	ref, sim, err := tg.SendMessage(context.Background(), "", "", "Alert Non-TP test", true)
	if err != nil || !sim || !strings.Contains(ref, "sandbox:telegram:") {
		t.Fatalf("unexpected sandbox Telegram result: ref=%q sim=%v err=%v", ref, sim, err)
	}
}

func TestBuildReportDOCXPreservesRawIPAndTables(t *testing.T) {
	md := "# Laporan Insiden ASOC\n\n| IP Sumber | Klasifikasi |\n| --- | --- |\n| 185.220.101.44 | **True Positive** |\n\n- Tindak lanjut `iptables` selesai."
	docxBytes, err := BuildReportDOCX(md, "Fallback Title")
	if err != nil {
		t.Fatalf("BuildReportDOCX failed: %v", err)
	}
	if len(docxBytes) < 100 || string(docxBytes[:2]) != "PK" {
		t.Fatalf("expected valid zip/docx header")
	}

	zr, err := zip.NewReader(bytes.NewReader(docxBytes), int64(len(docxBytes)))
	if err != nil {
		t.Fatalf("open docx zip failed: %v", err)
	}
	var docXML string
	for _, f := range zr.File {
		if f.Name == "word/document.xml" {
			rc, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(rc)
			_ = rc.Close()
			docXML = string(b)
		}
	}
	if docXML == "" {
		t.Fatalf("missing word/document.xml inside docx")
	}
	if !strings.Contains(docXML, "185.220.101.44") || !strings.Contains(docXML, "<w:tbl>") || !strings.Contains(docXML, "Laporan Insiden ASOC") {
		t.Fatalf("expected table, heading, and raw IP in word/document.xml, got: %s", docXML)
	}
}

func TestRenderEmailAndTelegramTemplatesN8nParity(t *testing.T) {
	md := "#SECURITY OPERATIONS CENTER - LEVEL 1 INCIDENT REPORT  \n**ACAD CSIRT - CONFIDENTIAL / INTERNAL USE ONLY**\n---\n\n| Nomor Tiket | ASOC-01 | Severity | High |\n| :---- | :---- | :---- | :---- |\n| **Tanggal & Waktu** | 11 Des 2026 09:00 WIB | **Status** | Closed |\n| **Organisasi Target** | Tenant-A | **Sumber Deteksi** | Wazuh SIEM |\n| **Nama Agent** | web-01 (10.1.1.5) | **Klasifikasi** | True Positive |\n\n**1. RINGKASAN INSIDEN**\n\nSerangan SQLi terdeteksi dari 185.220.101.45.\n\n**2. DETAIL ALERT**\n\n| Field | Detail |\n| --- | --- |\n| Rule ID | 31104 |\n\n**4. INDIKATOR SERANGAN DAN KOMPROMI**\n**1. INDIKATOR SERANGAN (IOA)**\n\n| Tipe IoA | Nilai | Keterangan |\n| --- | --- | --- |\n| Path | `/login` | Target |\n\n**2. INDIKATOR KOMPROMI (IOC)**\n\n| Tipe IoC | Nilai | Negara (ASN) | AbuseIPDB | Keterangan |\n| --- | --- | --- | --- | --- |\n| IPv4 | 185.220.101.45 | DE (AS205) | **98%** | Malicious |\n\n— end of document —"

	host, dateRange := ExtractHeaderMetaFromMarkdown(md)
	if host != "web-01 (10.1.1.5)" || dateRange != "11 Des 2026 09:00 WIB" {
		t.Fatalf("unexpected extracted header meta: host=%q date=%q", host, dateRange)
	}
	sec1 := ExtractExecutiveSummary(md)
	if !strings.Contains(sec1, "185.220.101.45") || strings.Contains(sec1, "DETAIL ALERT") {
		t.Fatalf("unexpected section 1 summary: %q", sec1)
	}

	emailTpl := `<p>Dear {{client_name}}</p><p>{{email_summary}}</p><span style="background-color: {{severity_bg}}; color: {{severity_text}}">{{severity}}</span><div>{{date_identified}} {{ticket_number}} {{case_id}}</div>`
	outEmail := RenderEmailTemplate(emailTpl, EmailTemplateData{
		CaseName:       "[HIGH] SQLi on web-01",
		Severity:       "High",
		Classification: "True Positive",
		Ticket:         "ASOC-01",
		Tenant:         "Tenant-A",
		Workspace:      "asoc",
		Host:           host,
		DateRange:      dateRange,
		IRISCaseID:     "3789",
		Summary:        sec1,
	})
	for _, want := range []string{"Dear Tenant-A", "185.220.101.45", "#fff7ed", "#c2410c", "ASOC-01", "3789", "11 Des 2026 09:00 WIB"} {
		if !strings.Contains(outEmail, want) {
			t.Fatalf("missing %q in rendered email: %s", want, outEmail)
		}
	}

	tgOut := RenderTelegramTemplate(`[Diptera {{workspace}}] {{case_name}} | {{ticket_number}} | #{{iris_case_id}}`, EmailTemplateData{
		Workspace:  "asoc",
		CaseName:   "[HIGH] SQLi on web-01",
		Ticket:     "ASOC-01",
		IRISCaseID: "3789",
	})
	if tgOut != "[Diptera ASOC] [HIGH] SQLi on web-01 | ASOC-01 | #3789" {
		t.Fatalf("unexpected telegram rendering: %q", tgOut)
	}

	bundle := BuildACADReportBundle(md, "asoc", "", "Preview")
	for _, wantHTML := range []string{
		"<h2>4. INDIKATOR SERANGAN DAN KOMPROMI</h2>",
		"<h3>1. INDIKATOR SERANGAN (IOA)</h3>",
		"<h3>2. INDIKATOR KOMPROMI (IOC)</h3>",
	} {
		if !strings.Contains(bundle.IndexHTML, wantHTML) {
			t.Fatalf("expected %s in ACAD HTML: %s", wantHTML, bundle.IndexHTML)
		}
	}
}

func TestExtractGoogleIDAndDriveURLParsing(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"1AbCdEfGhIjKlMnOpQrStUvWxYz", "1AbCdEfGhIjKlMnOpQrStUvWxYz"},
		{"  https://drive.google.com/drive/folders/1FolderXYZ_123?usp=sharing  ", "1FolderXYZ_123"},
		{"https://drive.google.com/drive/u/0/folders/1NestedFolder99", "1NestedFolder99"},
		{"https://docs.google.com/document/d/1DocID_ABC-9/edit?tab=t.0", "1DocID_ABC-9"},
		{"https://docs.google.com/spreadsheets/d/1SheetID_777/edit?gid=0#gid=0", "1SheetID_777"},
		{"https://drive.google.com/file/d/1FileID_555/view?usp=drive_link", "1FileID_555"},
		{"https://drive.google.com/open?id=1OpenID_333&usp=sharing", "1OpenID_333"},
		{"", ""},
	}
	for _, tc := range cases {
		if got := ExtractGoogleID(tc.in); got != tc.want {
			t.Fatalf("ExtractGoogleID(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestUpsertBinaryFileFormats(t *testing.T) {
	var createCount, patchCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/drive/v3/files":
			if strings.Contains(r.URL.RawQuery, "existing.pdf") {
				_, _ = w.Write([]byte(`{"files":[{"id":"bin-exist","name":"existing.pdf"}]}`))
			} else {
				_, _ = w.Write([]byte(`{"files":[]}`))
			}
		case r.Method == http.MethodPost && r.URL.Path == "/upload/drive/v3/files":
			createCount.Add(1)
			_, _ = w.Write([]byte(`{"id":"bin-new","webViewLink":"https://drive.google.com/file/d/bin-new/view"}`))
		case r.Method == http.MethodPatch && r.URL.Path == "/upload/drive/v3/files/bin-exist":
			patchCount.Add(1)
			_, _ = w.Write([]byte(`{"id":"bin-exist","webViewLink":"https://drive.google.com/file/d/bin-exist/view"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	drv := NewGoogleDriveClient(srv.URL)
	// Sandbox returns deterministic URL
	fidSim, urlSim, sim, err := drv.UpsertBinaryFile(context.Background(), "tok", "https://drive.google.com/drive/folders/1F", "new.docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", []byte("PK\x03\x04"), true)
	if err != nil || !sim || !strings.HasPrefix(fidSim, "sandbox-file-") || !strings.Contains(urlSim, "sandbox") {
		t.Fatalf("sandbox UpsertBinaryFile failed: fid=%q url=%q sim=%v err=%v", fidSim, urlSim, sim, err)
	}

	// Create new PDF
	fidNew, urlNew, simNew, err := drv.UpsertBinaryFile(context.Background(), "tok", "https://drive.google.com/drive/folders/1F", "new.pdf", "application/pdf", []byte("%PDF-1.4"), false)
	if err != nil || simNew || fidNew != "bin-new" || !strings.Contains(urlNew, "bin-new") || createCount.Load() != 1 {
		t.Fatalf("create UpsertBinaryFile failed: fid=%q url=%q err=%v calls=%d", fidNew, urlNew, err, createCount.Load())
	}

	// Patch existing PDF
	fidEx, _, _, err := drv.UpsertBinaryFile(context.Background(), "tok", "1F", "existing.pdf", "application/pdf", []byte("%PDF-1.4"), false)
	if err != nil || fidEx != "bin-exist" || patchCount.Load() != 1 {
		t.Fatalf("patch UpsertBinaryFile failed: fid=%q err=%v calls=%d", fidEx, err, patchCount.Load())
	}
}

func TestSheetColumnIndexToLetterAndDynamicFormat(t *testing.T) {
	if got := ColumnIndexToLetter(1); got != "A" {
		t.Fatalf("col 1 = %q, want A", got)
	}
	if got := ColumnIndexToLetter(9); got != "I" {
		t.Fatalf("col 9 = %q, want I", got)
	}
	if got := ColumnIndexToLetter(27); got != "AA" {
		t.Fatalf("col 27 = %q, want AA", got)
	}

	cols := DefaultMTTDColumns()
	if len(cols) != 7 || cols[1].Source != "wazuh_id" || cols[6].Source != "iris_closed_time" {
		t.Fatalf("unexpected DefaultMTTDColumns: %+v", cols)
	}

	ts := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	row := MTTDRow{
		WazuhID:        "wz-999",
		Tenant:         "tenant-b",
		Workspace:      "asoc",
		TicketNumber:   "ASOC-2026-99999",
		CaseName:       "[HIGH] SQLi",
		Severity:       "high",
		Classification: "tp",
		PrimaryIP:      "203.0.113.5",
		SourceIPs:      "203.0.113.5, 198.51.100.2",
		IRISCaseID:     "3001",
		WazuhTimestamp: ts,
		DetectedTime:   ts.Add(2 * time.Minute),
		IRISClosedTime: ts.Add(15 * time.Minute),
	}

	defaultVals := FormatMTTDRow(row)
	if len(defaultVals) != 7 ||
		defaultVals[0] != "15/12/2026" ||
		defaultVals[1] != "wz-999" ||
		defaultVals[2] != "tenant-b" ||
		defaultVals[3] != "15/12/2026 17:00:00" ||
		defaultVals[4] != "15/12/2026 17:02:00" ||
		defaultVals[5] != "3001" ||
		defaultVals[6] != "15/12/2026 17:15:00" {
		t.Fatalf("unexpected FormatMTTDRow: %+v", defaultVals)
	}

	customCols := []SheetColumnConfig{
		{ID: "c1", Header: "Tiket", Source: "ticket_number"},
		{ID: "c2", Header: "IP", Source: "primary_ip"},
		{ID: "c3", Header: "Summary", Source: "custom", Template: "[{{workspace}}] {{tenant}} - {{case_name}} (#{{iris_case_id}})"},
	}
	dynVals := FormatDynamicSheetRow(row, customCols)
	if len(dynVals) != 3 || dynVals[0] != "ASOC-2026-99999" || dynVals[1] != "203.0.113.5" || dynVals[2] != "[ASOC] tenant-b - [HIGH] SQLi (#3001)" {
		t.Fatalf("unexpected FormatDynamicSheetRow: %+v", dynVals)
	}

	// Disabled sort
	neg := -1
	if idx := ResolveSortColumnIndex(SheetConfig{SortColumnIndex: &neg}, customCols); idx != -1 {
		t.Fatalf("expected disabled sort -1, got %d", idx)
	}
	// Default sort picks iris_case_id col (index 5) when nil
	if idx := ResolveSortColumnIndex(SheetConfig{}, cols); idx != 5 {
		t.Fatalf("expected default sort index 5 (iris_case_id), got %d", idx)
	}
}

func TestSheetsAppendRowWithOptionsAndSyncHeaders(t *testing.T) {
	var writePath, syncPath, syncBody, sortBody string
	var sortCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v4/spreadsheets/sheetURL99/values/Tracker!A:D":
			_, _ = w.Write([]byte(`{"values":[["Ticket","IP","IRIS","Waktu"]]}`))
		case r.Method == http.MethodPut && r.URL.Path == "/v4/spreadsheets/sheetURL99/values/Tracker!A1:D1":
			syncPath = r.URL.Path
			syncBody = string(body)
			_, _ = w.Write([]byte(`{"updatedCells":4}`))
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/values/Tracker!A"):
			writePath = r.URL.Path
			_, _ = w.Write([]byte(`{"spreadsheetId":"sheetURL99","updatedRange":"Tracker!A2:D2","updatedRows":1,"updatedCells":4}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v4/spreadsheets/sheetURL99":
			_, _ = w.Write([]byte(`{"sheets":[{"properties":{"sheetId":77,"title":"Tracker"}}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v4/spreadsheets/sheetURL99:batchUpdate":
			sortCalls.Add(1)
			sortBody = string(body)
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	sh := NewGoogleSheetsClient(srv.URL)
	cols := []SheetColumnConfig{
		{ID: "t", Header: "Ticket", Source: "ticket_number"},
		{ID: "i", Header: "IP", Source: "primary_ip"},
		{ID: "c", Header: "IRIS", Source: "iris_case_id"},
		{ID: "z", Header: "Waktu", Source: "wazuh_timestamp"},
	}

	sortZero := 0
	cfg := SheetConfig{
		SpreadsheetID:   "https://docs.google.com/spreadsheets/d/sheetURL99/edit#gid=0",
		SheetName:       "Tracker",
		Columns:         cols,
		SortColumnIndex: &sortZero,
		SortOrder:       "ASCENDING",
	}
	row := FormatDynamicSheetRow(MTTDRow{
		TicketNumber:   "ASOC-1",
		PrimaryIP:      "1.2.3.4",
		IRISCaseID:     "10",
		WazuhTimestamp: time.Now(),
	}, cols)

	ref, sim, err := sh.AppendRowWithOptions(context.Background(), "tok", cfg.SpreadsheetID, cfg.SheetName, row, 0, "ASCENDING", false)
	if err != nil || sim || !strings.Contains(ref, "sheetURL99") {
		t.Fatalf("AppendRowWithOptions failed: ref=%q sim=%v err=%v", ref, sim, err)
	}
	if writePath != "/v4/spreadsheets/sheetURL99/values/Tracker!A2:D2" {
		t.Fatalf("unexpected write path: %q", writePath)
	}
	if sortCalls.Load() != 1 || !strings.Contains(sortBody, `"dimensionIndex":0`) || !strings.Contains(sortBody, `"sortOrder":"ASCENDING"`) {
		t.Fatalf("unexpected sort request: calls=%d body=%s", sortCalls.Load(), sortBody)
	}

	// Disabled sort (-1) should NOT hit batchUpdate
	if _, _, err := sh.AppendRowWithOptions(context.Background(), "tok", cfg.SpreadsheetID, cfg.SheetName, row, -1, "ASCENDING", false); err != nil {
		t.Fatalf("AppendRowWithOptions no-sort failed: %v", err)
	}
	if sortCalls.Load() != 1 {
		t.Fatalf("expected sort NOT to run when sortColumnIndex=-1, calls=%d", sortCalls.Load())
	}

	// SyncHeaders writes A1:D1
	headers := []string{"Ticket", "IP", "IRIS", "Waktu"}
	syncRef, err := sh.SyncHeaders(context.Background(), "tok", cfg.SpreadsheetID, cfg.SheetName, headers, false)
	if err != nil || !strings.Contains(syncRef, "sheetURL99") {
		t.Fatalf("SyncHeaders failed: ref=%q err=%v", syncRef, err)
	}
	if syncPath != "/v4/spreadsheets/sheetURL99/values/Tracker!A1:D1" || !strings.Contains(syncBody, `"Ticket","IP","IRIS","Waktu"`) {
		t.Fatalf("unexpected SyncHeaders call: path=%q body=%s", syncPath, syncBody)
	}
}

func TestTelegramSyncedToEmailOutcomeAndRetryFollowUp(t *testing.T) {
	type tgCall struct {
		Text      string `json:"text"`
		ParseMode string `json:"parse_mode"`
	}
	var sentCalls []tgCall
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body tgCall
		_ = json.NewDecoder(r.Body).Decode(&body)
		sentCalls = append(sentCalls, body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer tgSrv.Close()

	t.Setenv("TELEGRAM_BOT_TOKEN", "bot-test")
	t.Setenv("TELEGRAM_CHAT_ID", "-100123")

	orch := NewOrchestrator(nil, config.Config{SandboxMode: false}, nil, nil, nil, nil, nil, NewTelegramClient(tgSrv.URL), nil, nil)
	channels := orch.orderedChannels(context.Background())
	if len(channels) == 0 || channels[len(channels)-1].Key != "telegram_notif" {
		t.Fatalf("expected telegram_notif to always be the final delivery channel, got %+v", channels)
	}

	snap := runSnapshot{
		ID:             "run_tg_test_1",
		SourceEngine:   "mecoptera",
		Workspace:      "asoc",
		Tenant:         "prasetiyamulya",
		TicketNumber:   "POC-2026-0100001",
		IRISCaseID:     "2995",
		CaseName:       "[MEDIUM] Web Probe",
		Severity:       "Medium",
		Classification: "True Positive",
		ReportMarkdown: "**1. RINGKASAN INSIDEN**\n\nTerdeteksi aktivitas web probe.",
	}

	// 1. email_smtp failed -> Telegram must receive FAILURE/PARTIAL notice, never success message
	failedStates := []ChannelState{
		{Channel: "iris_closed", Status: "sent"},
		{Channel: "pdf_gotenberg", Status: "sent"},
		{Channel: "email_smtp", Status: "failed", LastError: "smtp auth: 535 Authentication failed"},
		{Channel: "gdoc_drive", Status: "sent"},
	}
	orch.dispatchTelegramWithStates(context.Background(), snap, false, "", failedStates)
	if len(sentCalls) != 1 {
		t.Fatalf("expected 1 Telegram message after initial failed delivery, got %d", len(sentCalls))
	}
	if sentCalls[0].ParseMode != "HTML" ||
		!strings.Contains(sentCalls[0].Text, "[DELIVERY GAGAL / PARSIAL]") ||
		!strings.Contains(sentCalls[0].Text, "Email SMTP: smtp auth: 535 Authentication failed") ||
		!strings.Contains(sentCalls[0].Text, "DFIR-IRIS Closed") ||
		!strings.Contains(sentCalls[0].Text, "<i>This message was sent automatically with Mecoptera</i>") {
		t.Fatalf("expected HTML failure notice with failed & succeeded details, got:\n%+v", sentCalls[0])
	}

	// 2. email_smtp retried & succeeded -> Telegram automatically sends final SUCCESS notification matching Image 3
	recoveredStates := []ChannelState{
		{Channel: "iris_closed", Status: "sent"},
		{Channel: "pdf_gotenberg", Status: "sent"},
		{Channel: "email_smtp", Status: "sent", ExternalRef: "smtp:mail.example:secops@prasetiyamulya.ac.id"},
		{Channel: "gdoc_drive", Status: "sent"},
	}
	orch.dispatchTelegramWithStates(context.Background(), snap, false, "email_smtp", recoveredStates)
	if len(sentCalls) != 2 {
		t.Fatalf("expected 2nd Telegram message after retry succeeded, got %d", len(sentCalls))
	}
	got2 := sentCalls[1].Text
	if strings.Contains(got2, "[DELIVERY GAGAL / PARSIAL]") ||
		!strings.Contains(got2, "✅ <b>Laporan case #2995 - [MEDIUM] Web Probe</b> sudah berhasil dikirim ke email secops@prasetiyamulya.ac.id, prasetiyamulya!") ||
		!strings.Contains(got2, "Pembaruan Retry: Email SMTP berhasil dikirim") ||
		!strings.Contains(got2, "<i>This message was sent automatically with Mecoptera</i>") {
		t.Fatalf("expected canonical Image 3 retry follow-up in Telegram, got:\n%s", got2)
	}
}

func TestBuildMIMEMessageSanitizesHeadersAgainstCRLF(t *testing.T) {
	raw := BuildMIMEMessage(
		[]string{"SOC <soc@example.com>\r\nBcc: evil@attacker.example"},
		[]string{"client@example.com\nX-Injected: bad"},
		"Incident Report\r\nX-Subj: evil",
		"<p>Body</p>",
		"report.pdf\r\nX-File: bad",
		[]byte("%PDF-1.7"),
	)
	msg := string(raw)
	for _, forbidden := range []string{"Bcc: evil@attacker.example", "X-Injected: bad", "X-Subj: evil", "X-File: bad"} {
		if strings.Contains(msg, "\r\n"+forbidden) || strings.Contains(msg, "\n"+forbidden) {
			t.Fatalf("MIME header CRLF injection survived (%q) in:\n%s", forbidden, msg)
		}
	}
}

func TestGotenbergClientCachesIdenticalBundleAcrossClients(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/pdf")
		_, _ = w.Write([]byte("%PDF-1.4\n%mock-pdf-body\n"))
	}))
	defer srv.Close()

	bundle := PDFRenderBundle{
		IndexHTML:  "<html><body><h1>Report Cache Test</h1></body></html>",
		HeaderHTML: "<html><body>Header</body></html>",
		FooterHTML: "<html><body>Footer</body></html>",
	}

	c1 := NewGotenbergClient(srv.URL)
	if c1.httpClient.Timeout != 120*time.Second {
		t.Fatalf("expected 120s timeout on Gotenberg client, got %v", c1.httpClient.Timeout)
	}
	pdf1, _, err := c1.ConvertHTMLBundle(context.Background(), bundle, false)
	if err != nil || !bytes.HasPrefix(pdf1, []byte("%PDF-")) {
		t.Fatalf("first ConvertHTMLBundle failed: err=%v len=%d", err, len(pdf1))
	}

	c2 := NewGotenbergClient(srv.URL)
	pdf2, _, err := c2.ConvertHTMLBundle(context.Background(), bundle, false)
	if err != nil || !bytes.Equal(pdf1, pdf2) {
		t.Fatalf("second ConvertHTMLBundle mismatch: err=%v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected Gotenberg HTTP endpoint hit once due to cache, got %d", hits.Load())
	}
}

func TestBuildACADReportBundleUsesFastPaginationCSS(t *testing.T) {
	bundle := BuildACADReportBundle("**2. DETAIL ALERT**\n\n| Field | Detail |\n| --- | --- |\n| IP Sumber | `185.220.101.99` |\n", "asoc", "", "Fast CSS Test")
	if !strings.Contains(bundle.IndexHTML, "border-collapse: separate;") {
		t.Fatalf("expected border-collapse: separate in acadCSS to prevent Chromium TableNG hang")
	}
	if strings.Contains(bundle.IndexHTML, "border-collapse: collapse;") {
		t.Fatalf("did not expect border-collapse: collapse in IndexHTML acadCSS")
	}
	if strings.Contains(bundle.IndexHTML, "display: table-header-group;") {
		t.Fatalf("did not expect display: table-header-group in IndexHTML acadCSS")
	}
	if !strings.Contains(bundle.IndexHTML, "td code {\n        background: none !important;") {
		t.Fatalf("expected lightweight td code rule in IndexHTML acadCSS")
	}
}

func TestSheetsAppendRowWithDetailsCapturesRangeAndSortError(t *testing.T) {
	existingRows := make([][]string, 41)
	existingRows[0] = []string{"A", "B", "C", "D"}
	for i := 1; i < len(existingRows); i++ {
		existingRows[i] = []string{"v1", "v2", "v3", "v4"}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v4/spreadsheets/sheetDiag1/values/Tracker!A:D":
			_ = json.NewEncoder(w).Encode(map[string]any{"values": existingRows})
		case r.Method == http.MethodPut && r.URL.Path == "/v4/spreadsheets/sheetDiag1/values/Tracker!A42:D42":
			if !strings.Contains(r.URL.RawQuery, "valueInputOption=USER_ENTERED") {
				t.Errorf("expected valueInputOption=USER_ENTERED in query %q", r.URL.RawQuery)
			}
			if strings.Contains(r.URL.RawQuery, "insertDataOption") {
				t.Errorf("did not expect insertDataOption in direct row write query %q", r.URL.RawQuery)
			}
			_, _ = w.Write([]byte(`{"spreadsheetId":"sheetDiag1","updatedRange":"Tracker!A42:D42","updatedRows":1,"updatedCells":4}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v4/spreadsheets/sheetDiag1":
			// Missing "Tracker" tab -> triggers explicit sort diagnostic instead of sorting sheetId 0 silently
			_, _ = w.Write([]byte(`{"sheets":[{"properties":{"sheetId":9,"title":"OtherTab"}}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	sh := NewGoogleSheetsClient(srv.URL)
	detail, err := sh.AppendRowWithDetails(context.Background(), "tok", "sheetDiag1", "Tracker", []string{"A", "B", "C", "D"}, 0, "ASCENDING", false)
	if err != nil {
		t.Fatalf("AppendRowWithDetails unexpected error: %v", err)
	}
	if detail.UpdatedRange != "Tracker!A42:D42" || detail.UpdatedRows != 1 || detail.UpdatedCells != 4 {
		t.Fatalf("unexpected append diagnostics: %+v", detail)
	}
	if detail.SortApplied {
		t.Fatalf("expected SortApplied=false when sheet tab not found, got %+v", detail)
	}
	if !strings.Contains(detail.SortError, "tidak ditemukan") {
		t.Fatalf("expected helpful SortError when sheet tab missing, got %q", detail.SortError)
	}
}

func TestSheetsQuotesSpaceTabAndTelegramRedactsBotTokenOnError(t *testing.T) {
	var seenWritePath, seenSyncPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v4/spreadsheets/sheetSp1/values/'POC MTTD'!A:B":
			_, _ = w.Write([]byte(`{"values":[["H1","H2"]]}`))
		case r.Method == http.MethodPut && r.URL.Path == "/v4/spreadsheets/sheetSp1/values/'POC MTTD'!A1:B1":
			seenSyncPath = r.URL.Path
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/values/"):
			seenWritePath = r.URL.Path
			_, _ = w.Write([]byte(`{"spreadsheetId":"sheetSp1","updatedRange":"'POC MTTD'!A2:B2","updatedRows":1,"updatedCells":2}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v4/spreadsheets/sheetSp1":
			_, _ = w.Write([]byte(`{"sheets":[{"properties":{"sheetId":1,"title":"POC MTTD"}}]}`))
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, ":batchUpdate"):
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	sh := NewGoogleSheetsClient(srv.URL)
	det, err := sh.AppendRowWithDetails(context.Background(), "tok", "sheetSp1", "POC MTTD", []string{"A", "B"}, 0, "ASCENDING", false)
	if err != nil {
		t.Fatalf("AppendRowWithDetails with space tab failed: %v", err)
	}
	if det.TargetRange != "'POC MTTD'!A2:B2" || !strings.Contains(seenWritePath, "'POC MTTD'!A2:B2") {
		t.Fatalf("expected quoted A1 range 'POC MTTD'!A2:B2, got TargetRange=%q path=%q", det.TargetRange, seenWritePath)
	}
	if _, err := sh.SyncHeaders(context.Background(), "tok", "sheetSp1", "POC MTTD", []string{"H1", "H2"}, false); err != nil {
		t.Fatalf("SyncHeaders with space tab failed: %v", err)
	}
	if !strings.Contains(seenSyncPath, "'POC MTTD'!A1:B1") {
		t.Fatalf("expected quoted sync header path 'POC MTTD'!A1:B1, got %q", seenSyncPath)
	}

	// Simulate closed-port dial failure -> must redact Telegram bot token from error string
	tg := NewTelegramClient("http://127.0.0.1:1")
	_, _, tgErr := tg.SendMessage(context.Background(), "999888777:AAExampleSecretBotTokenXYZ", "12345", "hello", false)
	if tgErr == nil {
		t.Fatalf("expected dial error against closed loopback port")
	}
	if strings.Contains(tgErr.Error(), "AAExampleSecretBotTokenXYZ") || !strings.Contains(tgErr.Error(), "/bot***REDACTED***/sendMessage") {
		t.Fatalf("Telegram error leaked bot token: %v", tgErr)
	}
}

func TestPOCWorkspaceNormalizationAndSMTPFallback(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"", "asoc"},
		{"asoc", "asoc"},
		{"soc", "soc"},
		{"POC", "poc"},
		{" poc ", "poc"},
	} {
		if got := normalizeDeliveryWorkspace(tc.in); got != tc.want {
			t.Fatalf("normalizeDeliveryWorkspace(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	t.Setenv("SMTP_HOST", "mail.asoc.example")
	t.Setenv("SMTP_USER", "asoc@example.com")
	t.Setenv("SOC_SMTP_HOST", "mail.soc.example")

	orch := &Orchestrator{}
	pocCfg := orch.loadSMTPConfig(context.Background(), "poc")
	if pocCfg.Host != "mail.asoc.example" || pocCfg.Username != "asoc@example.com" {
		t.Fatalf("expected POC SMTP fallback to ASOC env, got %+v", pocCfg)
	}
	if pocCfg.FromName != "POC Mecoptera" {
		t.Fatalf("expected POC default FromName, got %q", pocCfg.FromName)
	}

	socCfg := orch.loadSMTPConfig(context.Background(), "soc")
	if socCfg.Host != "mail.soc.example" {
		t.Fatalf("expected SOC SMTP host, got %+v", socCfg)
	}
}

func TestSheetsAppendWritesFirstEmptyRowAndExpandsGrid(t *testing.T) {
	// Subtest 1: 993 filled rows + trailing empty/whitespace rows -> writes to A994:C994 (never :append) and sets endRowIndex: 994.
	t.Run("writes_first_empty_row_and_caps_sort_endRowIndex", func(t *testing.T) {
		rows := make([][]string, 995)
		for i := 0; i < 993; i++ {
			rows[i] = []string{"2026-12-18", "id", "tenant"}
		}
		rows[993] = []string{}
		rows[994] = []string{"   ", ""}

		var putPath, sortBody string
		var appendCalled atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			switch {
			case strings.Contains(r.URL.Path, ":append"):
				appendCalled.Store(true)
				w.WriteHeader(http.StatusBadRequest)
			case r.Method == http.MethodGet && r.URL.Path == "/v4/spreadsheets/sheetEmpty1/values/MTTD!A:C":
				_ = json.NewEncoder(w).Encode(map[string]any{"values": rows})
			case r.Method == http.MethodPut && r.URL.Path == "/v4/spreadsheets/sheetEmpty1/values/MTTD!A994:C994":
				putPath = r.URL.Path
				_, _ = w.Write([]byte(`{"spreadsheetId":"sheetEmpty1","updatedRange":"MTTD!A994:C994","updatedRows":1,"updatedCells":3}`))
			case r.Method == http.MethodGet && r.URL.Path == "/v4/spreadsheets/sheetEmpty1":
				_, _ = w.Write([]byte(`{"sheets":[{"properties":{"sheetId":42,"title":"MTTD","gridProperties":{"rowCount":1000}}}]}`))
			case r.Method == http.MethodPost && r.URL.Path == "/v4/spreadsheets/sheetEmpty1:batchUpdate":
				sortBody = string(body)
				_, _ = w.Write([]byte(`{}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		sh := NewGoogleSheetsClient(srv.URL)
		det, err := sh.AppendRowWithDetails(context.Background(), "tok", "sheetEmpty1", "MTTD", []string{"2026-12-18", "new-id", "wicida"}, 0, "ASCENDING", false)
		if err != nil {
			t.Fatalf("AppendRowWithDetails failed: %v", err)
		}
		if appendCalled.Load() {
			t.Fatalf("expected direct PUT without calling :append")
		}
		if putPath != "/v4/spreadsheets/sheetEmpty1/values/MTTD!A994:C994" {
			t.Fatalf("expected PUT to MTTD!A994:C994, got %q", putPath)
		}
		if det.TargetRange != "MTTD!A994:C994" || det.UpdatedRange != "MTTD!A994:C994" || det.UpdatedRows != 1 || det.UpdatedCells != 3 {
			t.Fatalf("unexpected diagnostics: %+v", det)
		}
		if !det.SortApplied || !strings.Contains(sortBody, `"endRowIndex":994`) {
			t.Fatalf("expected sortApplied=true with endRowIndex:994, got applied=%v body=%s", det.SortApplied, sortBody)
		}
	})

	// Subtest 2: 1000 filled rows -> PUT A1001:C1001 returns exceeds grid limits -> fetches meta once, appendDimension length 1, retries PUT, reuses sheetId for sort.
	t.Run("auto_expands_grid_when_exceeding_row_limit", func(t *testing.T) {
		rows := make([][]string, 1000)
		for i := range rows {
			rows[i] = []string{"2026-12-18", "id", "tenant"}
		}

		var metaCalls, putCalls atomic.Int32
		var expandBody, sortBody string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/v4/spreadsheets/sheetGrid1/values/MTTD!A:C":
				_ = json.NewEncoder(w).Encode(map[string]any{"values": rows})
			case r.Method == http.MethodPut && r.URL.Path == "/v4/spreadsheets/sheetGrid1/values/MTTD!A1001:C1001":
				n := putCalls.Add(1)
				if n == 1 {
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"error":{"code":400,"message":"Range (MTTD!A1001:C1001) exceeds grid limits. Max rows: 1000, max columns: 26","status":"INVALID_ARGUMENT"}}`))
					return
				}
				_, _ = w.Write([]byte(`{"spreadsheetId":"sheetGrid1","updatedRange":"MTTD!A1001:C1001","updatedRows":1,"updatedCells":3}`))
			case r.Method == http.MethodGet && r.URL.Path == "/v4/spreadsheets/sheetGrid1":
				metaCalls.Add(1)
				_, _ = w.Write([]byte(`{"sheets":[{"properties":{"sheetId":42,"title":"MTTD","gridProperties":{"rowCount":1000}}}]}`))
			case r.Method == http.MethodPost && r.URL.Path == "/v4/spreadsheets/sheetGrid1:batchUpdate":
				s := string(body)
				if strings.Contains(s, "appendDimension") {
					expandBody = s
				} else if strings.Contains(s, "sortRange") {
					sortBody = s
				}
				_, _ = w.Write([]byte(`{}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		sh := NewGoogleSheetsClient(srv.URL)
		det, err := sh.AppendRowWithDetails(context.Background(), "tok", "sheetGrid1", "MTTD", []string{"2026-12-18", "id-1001", "wicida"}, 0, "ASCENDING", false)
		if err != nil {
			t.Fatalf("AppendRowWithDetails with grid expansion failed: %v", err)
		}
		if putCalls.Load() != 2 {
			t.Fatalf("expected 2 PUT attempts (before and after appendDimension), got %d", putCalls.Load())
		}
		if metaCalls.Load() != 1 {
			t.Fatalf("expected metadata GET exactly once (reused for sortRange), got %d", metaCalls.Load())
		}
		if !strings.Contains(expandBody, `"appendDimension"`) || !strings.Contains(expandBody, `"dimension":"ROWS"`) || !strings.Contains(expandBody, `"length":1`) {
			t.Fatalf("unexpected appendDimension body: %s", expandBody)
		}
		if !det.SortApplied || !strings.Contains(sortBody, `"endRowIndex":1001`) {
			t.Fatalf("expected sortApplied=true with endRowIndex:1001, got applied=%v body=%s", det.SortApplied, sortBody)
		}
	})
}

func TestForceChannelRepeatOptionAndSkipReason(t *testing.T) {
	orig := map[string]any{
		"appendSheet":  false,
		"sendEmailPdf": false,
	}

	forcedSheets := applyForcedChannelRepeatOption(orig, "sheets_mttd")
	if !repeatFlag(forcedSheets, "appendSheet", false) {
		t.Fatalf("expected forced sheets_mttd to set appendSheet=true")
	}
	if repeatFlag(forcedSheets, "sendEmailPdf", true) {
		t.Fatalf("expected unrelated key sendEmailPdf to stay false")
	}
	if v, ok := orig["appendSheet"].(bool); !ok || v {
		t.Fatalf("expected original map not to be mutated, got %+v", orig)
	}

	for ch, wantKey := range map[string]string{
		"gdoc_drive":      "uploadGdoc",
		"raw_alert_drive": "uploadRawAlert",
		"pdf_gotenberg":   "sendEmailPdf",
		"email_smtp":      "sendEmailPdf",
		"telegram_notif":  "notifyTelegram",
	} {
		forcedNil := applyForcedChannelRepeatOption(nil, ch)
		if !repeatFlag(forcedNil, wantKey, false) {
			t.Fatalf("expected nil repeatOptions + force %s to enable %s", ch, wantKey)
		}
	}

	if got := applyForcedChannelRepeatOption(orig, "iris_closed"); !reflect.DeepEqual(got, orig) {
		t.Fatalf("expected unknown/no-toggle channel iris_closed to preserve orig, got %+v", got)
	}

	caseUnchecked := describeRepeatSkipReason("Append Google Sheets MTTD", orig, "appendSheet")
	if !strings.Contains(caseUnchecked, "repeat_options.appendSheet = false") {
		t.Fatalf("expected per-run unchecked reason, got %q", caseUnchecked)
	}

	wsDisabled := describeRepeatSkipReason("Append Google Sheets MTTD", map[string]any{}, "appendSheet")
	if !strings.Contains(wsDisabled, "konfigurasi default workspace") {
		t.Fatalf("expected workspace default reason for missing key, got %q", wsDisabled)
	}

	wsNil := describeRepeatSkipReason("Append Google Sheets MTTD", nil, "appendSheet")
	if !strings.Contains(wsNil, "konfigurasi default workspace") {
		t.Fatalf("expected workspace default reason for nil map, got %q", wsNil)
	}
}

func TestTelegramHTMLRenderEngineAttributionAndFallback(t *testing.T) {
	if got := FormatSourceEngineLabel("", "run_abc123"); got != "Mecoptera" {
		t.Fatalf("expected Mecoptera for run_ ID, got %q", got)
	}
	if got := FormatSourceEngineLabel("", "exec_legacy_99"); got != "Diptera" {
		t.Fatalf("expected Diptera for legacy exec ID, got %q", got)
	}
	if got := FormatSourceEngineLabel("diptera", "run_abc123"); got != "Diptera" {
		t.Fatalf("expected explicit diptera override, got %q", got)
	}

	rendered := RenderTelegramTemplate("", EmailTemplateData{
		IRISCaseID:      "#2989",
		CaseName:        "[MEDIUM] Web Recon & SQLi <test>",
		RecipientEmails: "handri.santoso@pradita.ac.id",
		TenantLabel:     "Pradita University & Lab",
		SourceEngine:    "Mecoptera",
	})
	want := "✅ <b>Laporan case #2989 - [MEDIUM] Web Recon &amp; SQLi &lt;test&gt;</b> sudah berhasil dikirim ke email handri.santoso@pradita.ac.id, Pradita University &amp; Lab!\n\nCase ini sudah selesai diproses. Makasih ya 😁\n\n<i>This message was sent automatically with Mecoptera</i>"
	if rendered != want {
		t.Fatalf("unexpected default Telegram HTML render:\ngot:  %q\nwant: %q", rendered, want)
	}

	// Verify SendHTMLMessage falls back cleanly to plain text on HTTP 400 parse entity errors
	var attempts []map[string]any
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		attempts = append(attempts, body)
		if _, hasParseMode := body["parse_mode"]; hasParseMode {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"ok":false,"description":"Bad Request: can't parse entities"}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer tgSrv.Close()

	tg := NewTelegramClient(tgSrv.URL)
	ref, sim, err := tg.SendHTMLMessage(context.Background(), "tok", "-1001", "<b>Halo</b> &amp; Dunia", false)
	if err != nil || sim || ref != "telegram:-1001" {
		t.Fatalf("expected SendHTMLMessage fallback success, got ref=%q sim=%v err=%v", ref, sim, err)
	}
	if len(attempts) != 2 {
		t.Fatalf("expected 2 attempts (HTML then plain fallback), got %d", len(attempts))
	}
	if _, hasPM := attempts[1]["parse_mode"]; hasPM {
		t.Fatalf("expected fallback attempt to omit parse_mode")
	}
}

func TestUpsertGoogleDocWithIDDirectPatchAnd404Fallback(t *testing.T) {
	var directPatchCalls, searchCalls, createCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPatch && r.URL.Path == "/upload/drive/v3/files/doc-existing-123":
			directPatchCalls++
			_, _ = w.Write([]byte(`{"id":"doc-existing-123","webViewLink":"https://docs.google.com/document/d/doc-existing-123/edit"}`))
		case r.Method == http.MethodPatch && r.URL.Path == "/upload/drive/v3/files/doc-deleted-404":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":404,"message":"File not found"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/drive/v3/files":
			searchCalls++
			_, _ = w.Write([]byte(`{"files":[]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/upload/drive/v3/files":
			createCalls++
			_, _ = w.Write([]byte(`{"id":"doc-recreated-999","webViewLink":"https://docs.google.com/document/d/doc-recreated-999/edit"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	drv := NewGoogleDriveClient(srv.URL)
	fid, urlStr, sim, err := drv.UpsertGoogleDocWithID(context.Background(), "tok", "folder-1", "https://docs.google.com/document/d/doc-existing-123/edit", "ASOC-1 - Updated", "<h1>Updated</h1>", false)
	if err != nil || sim || fid != "doc-existing-123" || !strings.Contains(urlStr, "doc-existing-123") || directPatchCalls != 1 {
		t.Fatalf("expected direct PATCH by known file ID, got fid=%q url=%q patches=%d err=%v", fid, urlStr, directPatchCalls, err)
	}

	fid2, url2, _, err2 := drv.UpsertGoogleDocWithID(context.Background(), "tok", "folder-1", "doc-deleted-404", "ASOC-1 - Recreated", "<h1>New</h1>", false)
	if err2 != nil || fid2 != "doc-recreated-999" || !strings.Contains(url2, "doc-recreated-999") || searchCalls != 1 || createCalls != 1 {
		t.Fatalf("expected 404 fallback to search+create, got fid=%q search=%d create=%d err=%v", fid2, searchCalls, createCalls, err2)
	}
}

func TestRenderDriveFilenameAliases(t *testing.T) {
	snap := runSnapshot{
		ID:           "run-fallback-1",
		TicketNumber: "ASOC-0099",
		IRISCaseID:   "#412",
		CaseName:     "[MEDIUM] Web Scanning",
		Tenant:       "TENANT-DEMO",
		Severity:     "Medium",
		Workspace:    "soc",
		CreatedAt:    time.Date(2026, 12, 30, 2, 0, 0, 0, time.UTC),
	}

	cases := []struct {
		tpl  string
		want string
	}{
		{"{{ticket}} - {{case_name}}", "ASOC-0099 - [MEDIUM] Web Scanning"},
		{"{{ticket}} - {{case_name}}.json", "ASOC-0099 - [MEDIUM] Web Scanning.json"},
		{"{{ticket_number}} - {{workspace}}", "ASOC-0099 - SOC"},
		{"{{workspace}} {{date_wib}} {{iris_case_id}}", "SOC 2026-12-30 412"},
		{"", "ASOC-0099 - [MEDIUM] Web Scanning"},
	}

	for _, tc := range cases {
		got := renderDriveFilename(tc.tpl, "{{ticket}} - {{case_name}}", snap)
		if got != tc.want {
			t.Errorf("renderDriveFilename(%q) = %q, want %q", tc.tpl, got, tc.want)
		}
		if strings.Contains(got, "{{") {
			t.Errorf("renderDriveFilename(%q) left unexpanded placeholder: %q", tc.tpl, got)
		}
	}

	// Empty TicketNumber falls back to snap.ID and empty Workspace falls back to ASOC.
	snapEmpty := runSnapshot{ID: "run-id-77", CaseName: "Demo", CreatedAt: snap.CreatedAt}
	if got := renderDriveFilename("{{ticket}} - {{workspace}}", "", snapEmpty); got != "run-id-77 - ASOC" {
		t.Errorf("expected fallback ticket & workspace, got %q", got)
	}
}
