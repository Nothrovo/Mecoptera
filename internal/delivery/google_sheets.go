package delivery

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/HETSHI-PLAY/diptera/internal/netutil"
	"github.com/HETSHI-PLAY/diptera/internal/stats"
)

// SheetColumnConfig defines one user-configurable column in the Google Sheets tracker.
type SheetColumnConfig struct {
	ID       string `json:"id"`
	Header   string `json:"header"`
	Source   string `json:"source"`
	Template string `json:"template,omitempty"`
}

// SheetConfig configures target Google Spreadsheet, sheet tab, flexible columns, and sorting.
type SheetConfig struct {
	SpreadsheetID   string              `json:"spreadsheetId"`
	SheetName       string              `json:"sheetName"`
	Columns         []SheetColumnConfig `json:"columns,omitempty"`
	SortColumnIndex *int                `json:"sortColumnIndex,omitempty"`
	SortOrder       string              `json:"sortOrder,omitempty"`
}

// DefaultMTTDColumns returns the 9 canonical MTTD/MTTR columns preserved for backward compatibility.
func DefaultMTTDColumns() []SheetColumnConfig {
	return []SheetColumnConfig{
		{ID: "col_date", Header: "Tanggal", Source: "date_wib"},
		{ID: "col_wazuh_id", Header: "Wazuh Log ID", Source: "wazuh_id"},
		{ID: "col_tenant", Header: "Tenant", Source: "tenant"},
		{ID: "col_wazuh_ts", Header: "Timestamp Wazuh", Source: "wazuh_timestamp"},
		{ID: "col_detected_ts", Header: "Timestamp Detected", Source: "detected_time"},
		{ID: "col_iris_id", Header: "IRIS Case ID", Source: "iris_case_id"},
		{ID: "col_iris_closed", Header: "IRIS Closed", Source: "iris_closed_time"},
		{ID: "col_mttd", Header: "MTTD", Source: "mttd"},
		{ID: "col_mttr", Header: "MTTR", Source: "mttr"},
	}
}

// MTTDRow models tracker metrics & contextual incident fields available to Google Sheets columns.
type MTTDRow struct {
	DateWIB        string
	WazuhID        string
	Tenant         string
	WazuhTimestamp time.Time
	DetectedTime   time.Time
	IRISCaseID     string
	IRISClosedTime time.Time

	TicketNumber   string
	CaseName       string
	Severity       string
	Classification string
	SourceIPs      string
	PrimaryIP      string
	AffectedAgents string
	RuleIDs        string
	CreatedBy      string
	DecidedBy      string
	GdocURL        string
	RawAlertURL    string
	Workspace      string
}

func (r MTTDRow) fieldMap() map[string]string {
	wib := stats.WIBLocation()
	dateStr := strings.TrimSpace(r.DateWIB)
	if dateStr == "" && !r.DetectedTime.IsZero() {
		dateStr = r.DetectedTime.In(wib).Format("2006-01-02")
	}

	wazuhTS := "-"
	if !r.WazuhTimestamp.IsZero() {
		wazuhTS = r.WazuhTimestamp.In(wib).Format("2006-01-02 15:04:05")
	}
	detTS := "-"
	if !r.DetectedTime.IsZero() {
		detTS = r.DetectedTime.In(wib).Format("2006-01-02 15:04:05")
	}
	closedTS := "-"
	if !r.IRISClosedTime.IsZero() {
		closedTS = r.IRISClosedTime.In(wib).Format("2006-01-02 15:04:05")
	}

	mttd := "-"
	if !r.WazuhTimestamp.IsZero() && !r.DetectedTime.IsZero() && r.DetectedTime.After(r.WazuhTimestamp) {
		mttd = formatDurationMMSS(r.DetectedTime.Sub(r.WazuhTimestamp))
	}
	mttr := "-"
	if !r.DetectedTime.IsZero() && !r.IRISClosedTime.IsZero() && r.IRISClosedTime.After(r.DetectedTime) {
		mttr = formatDurationMMSS(r.IRISClosedTime.Sub(r.DetectedTime))
	}

	return map[string]string{
		"date_wib":         nonEmptyDelivery(dateStr, "-"),
		"wazuh_id":         nonEmptyDelivery(r.WazuhID, "-"),
		"tenant":           nonEmptyDelivery(r.Tenant, "-"),
		"wazuh_timestamp":  wazuhTS,
		"detected_time":    detTS,
		"iris_case_id":     nonEmptyDelivery(r.IRISCaseID, "-"),
		"iris_closed_time": closedTS,
		"mttd":             mttd,
		"mttr":             mttr,
		"ticket_number":    nonEmptyDelivery(r.TicketNumber, "-"),
		"case_name":        nonEmptyDelivery(r.CaseName, "-"),
		"severity":         nonEmptyDelivery(r.Severity, "-"),
		"classification":   nonEmptyDelivery(r.Classification, "-"),
		"source_ips":       nonEmptyDelivery(r.SourceIPs, "-"),
		"primary_ip":       nonEmptyDelivery(r.PrimaryIP, "-"),
		"affected_agents":  nonEmptyDelivery(r.AffectedAgents, "-"),
		"rule_ids":         nonEmptyDelivery(r.RuleIDs, "-"),
		"created_by":       nonEmptyDelivery(r.CreatedBy, "-"),
		"decided_by":       nonEmptyDelivery(r.DecidedBy, "-"),
		"gdoc_url":         nonEmptyDelivery(r.GdocURL, "-"),
		"raw_alert_url":    nonEmptyDelivery(r.RawAlertURL, "-"),
		"workspace":        strings.ToUpper(nonEmptyDelivery(r.Workspace, "asoc")),
	}
}

// FormatMTTDRow formats an MTTDRow into the exact default 9-column string slice for Google Sheets.
func FormatMTTDRow(r MTTDRow) []string {
	return FormatDynamicSheetRow(r, DefaultMTTDColumns())
}

// FormatDynamicSheetRow renders a flexible Google Sheets row matching cols; empty cols falls back to the 9 default MTTD columns.
func FormatDynamicSheetRow(r MTTDRow, cols []SheetColumnConfig) []string {
	active := cols
	if len(active) == 0 {
		active = DefaultMTTDColumns()
	}
	fields := r.fieldMap()
	out := make([]string, 0, len(active))
	for _, col := range active {
		src := strings.ToLower(strings.TrimSpace(col.Source))
		if src == "custom" {
			val := col.Template
			for k, v := range fields {
				val = strings.ReplaceAll(val, "{{"+k+"}}", v)
			}
			out = append(out, nonEmptyDelivery(val, "-"))
			continue
		}
		if v, ok := fields[src]; ok {
			out = append(out, v)
		} else {
			out = append(out, "-")
		}
	}
	return out
}

// ResolveSortColumnIndex returns the 0-based sort column index, falling back to iris_case_id if unset (-1 disables sorting).
func ResolveSortColumnIndex(cfg SheetConfig, cols []SheetColumnConfig) int {
	active := cols
	if len(active) == 0 {
		active = DefaultMTTDColumns()
	}
	if cfg.SortColumnIndex != nil {
		idx := *cfg.SortColumnIndex
		if idx < 0 || idx >= len(active) {
			return -1
		}
		return idx
	}
	for i, c := range active {
		if strings.EqualFold(strings.TrimSpace(c.Source), "iris_case_id") {
			return i
		}
	}
	return -1
}

// ColumnIndexToLetter converts a 1-based column count (1 -> A, 9 -> I, 27 -> AA) to Google Sheets A1 column letters.
func ColumnIndexToLetter(n int) string {
	if n <= 0 {
		return "A"
	}
	var res []byte
	for n > 0 {
		n--
		res = append([]byte{byte('A' + (n % 26))}, res...)
		n /= 26
	}
	return string(res)
}

func formatDurationMMSS(d time.Duration) string {
	totalSec := int(d.Round(time.Second).Seconds())
	if totalSec < 0 {
		totalSec = 0
	}
	h := totalSec / 3600
	m := (totalSec % 3600) / 60
	s := totalSec % 60
	return fmt.Sprintf("%02d:%02d:%02d", h, m, s)
}

func nonEmptyDelivery(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return strings.TrimSpace(s)
}

// GoogleSheetsClient appends flexible tracker rows, syncs header rows, and optionally sorts rows.
type GoogleSheetsClient struct {
	baseURL    string
	httpClient *http.Client
}

// NewGoogleSheetsClient initializes a Google Sheets v4 API client.
func NewGoogleSheetsClient(baseURL string) *GoogleSheetsClient {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = "https://sheets.googleapis.com"
	}
	return &GoogleSheetsClient{
		baseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		httpClient: netutil.NewResilientHTTPClient(20*time.Second, 10*time.Second),
	}
}

// AppendAndSort appends a tracker row to sheetName and sorts ascending by column F (IRIS ID) when 9 columns are present.
func (s *GoogleSheetsClient) AppendAndSort(
	ctx context.Context,
	accessToken string,
	spreadsheetID string,
	sheetName string,
	row []string,
	sandboxMode bool,
) (externalRef string, simulated bool, err error) {
	return s.AppendRowWithOptions(ctx, accessToken, spreadsheetID, sheetName, row, 5, "ASCENDING", sandboxMode)
}

// SheetAppendResult captures full diagnostic details from appending and sorting a Google Sheets row.
type SheetAppendResult struct {
	SpreadsheetID string `json:"spreadsheetId"`
	SheetName     string `json:"sheetName"`
	TargetRange   string `json:"targetRange"`
	UpdatedRange  string `json:"updatedRange,omitempty"`
	UpdatedRows   int    `json:"updatedRows"`
	UpdatedCells  int    `json:"updatedCells"`
	SortApplied   bool   `json:"sortApplied"`
	SortSheetID   int64  `json:"sortSheetId,omitempty"`
	SortError     string `json:"sortError,omitempty"`
	ExternalRef   string `json:"externalRef"`
	Simulated     bool   `json:"simulated"`
}

// AppendRowWithOptions appends a dynamically-sized row to sheetName and optionally sorts by sortColIdx (negative disables sort).
func (s *GoogleSheetsClient) AppendRowWithOptions(
	ctx context.Context,
	accessToken string,
	spreadsheetID string,
	sheetName string,
	row []string,
	sortColIdx int,
	sortOrder string,
	sandboxMode bool,
) (externalRef string, simulated bool, err error) {
	res, err := s.AppendRowWithDetails(ctx, accessToken, spreadsheetID, sheetName, row, sortColIdx, sortOrder, sandboxMode)
	return res.ExternalRef, res.Simulated, err
}

func formatA1SheetPrefix(sheetName string) string {
	trimmed := strings.TrimSpace(sheetName)
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(trimmed, "'") && strings.HasSuffix(trimmed, "'") && len(trimmed) >= 2 {
		return trimmed
	}
	simple := true
	for _, r := range trimmed {
		if !((r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_') {
			simple = false
			break
		}
	}
	if simple {
		return trimmed
	}
	return "'" + strings.ReplaceAll(trimmed, "'", "''") + "'"
}

// AppendRowWithDetails appends a row to sheetName and returns full response diagnostics including updatedRange and sort status.
func (s *GoogleSheetsClient) AppendRowWithDetails(
	ctx context.Context,
	accessToken string,
	spreadsheetID string,
	sheetName string,
	row []string,
	sortColIdx int,
	sortOrder string,
	sandboxMode bool,
) (SheetAppendResult, error) {
	sid := ExtractGoogleID(spreadsheetID)
	sname := strings.TrimSpace(sheetName)
	res := SheetAppendResult{
		SpreadsheetID: sid,
		SheetName:     sname,
		Simulated:     sandboxMode,
	}
	if len(row) == 0 {
		return res, fmt.Errorf("baris Google Sheets kosong (minimal 1 kolom)")
	}
	endCol := ColumnIndexToLetter(len(row))
	targetRange := fmt.Sprintf("%s!A:%s", formatA1SheetPrefix(sname), endCol)
	res.TargetRange = targetRange

	if sandboxMode {
		refKey := row[0]
		if sortColIdx >= 0 && sortColIdx < len(row) {
			refKey = row[sortColIdx]
		}
		res.ExternalRef = fmt.Sprintf("sandbox:sheets:%s/%s:key=%s", sid, sname, refKey)
		return res, nil
	}
	if strings.TrimSpace(accessToken) == "" {
		return res, fmt.Errorf("access token Google kosong")
	}
	if sid == "" || sname == "" {
		return res, fmt.Errorf("spreadsheetId / sheetName kosong")
	}

	rng := url.PathEscape(targetRange)
	appendURL := fmt.Sprintf("%s/v4/spreadsheets/%s/values/%s:append?valueInputOption=USER_ENTERED&insertDataOption=INSERT_ROWS", s.baseURL, sid, rng)
	payload, _ := json.Marshal(map[string]any{
		"values": [][]string{row},
	})

	var appendResp struct {
		SpreadsheetID string `json:"spreadsheetId"`
		TableRange    string `json:"tableRange"`
		Updates       struct {
			UpdatedRange string `json:"updatedRange"`
			UpdatedRows  int    `json:"updatedRows"`
			UpdatedCells int    `json:"updatedCells"`
		} `json:"updates"`
	}
	if err := s.doJSON(ctx, http.MethodPost, accessToken, appendURL, payload, &appendResp); err != nil {
		return res, fmt.Errorf("sheets append: %w", err)
	}
	if strings.TrimSpace(appendResp.SpreadsheetID) != "" {
		res.SpreadsheetID = strings.TrimSpace(appendResp.SpreadsheetID)
	}
	res.UpdatedRange = strings.TrimSpace(appendResp.Updates.UpdatedRange)
	if res.UpdatedRange == "" {
		res.UpdatedRange = strings.TrimSpace(appendResp.TableRange)
	}
	res.UpdatedRows = appendResp.Updates.UpdatedRows
	res.UpdatedCells = appendResp.Updates.UpdatedCells

	upperOrder := strings.ToUpper(strings.TrimSpace(sortOrder))
	if sortColIdx >= 0 && sortColIdx < len(row) && upperOrder != "NONE" {
		if upperOrder != "DESCENDING" {
			upperOrder = "ASCENDING"
		}
		sheetID, found, lookupErr := s.lookupSheetID(ctx, accessToken, sid, sname)
		if lookupErr != nil {
			res.SortError = fmt.Sprintf("lookup sheetId gagal: %v", lookupErr)
		} else if !found {
			res.SortError = fmt.Sprintf("tab sheet %q tidak ditemukan pada spreadsheet", sname)
		} else {
			res.SortSheetID = sheetID
			sortURL := fmt.Sprintf("%s/v4/spreadsheets/%s:batchUpdate", s.baseURL, sid)
			sortBody, _ := json.Marshal(map[string]any{
				"requests": []map[string]any{
					{
						"sortRange": map[string]any{
							"range": map[string]any{
								"sheetId":          sheetID,
								"startRowIndex":    1,
								"startColumnIndex": 0,
								"endColumnIndex":   len(row),
							},
							"sortSpecs": []map[string]any{
								{
									"dimensionIndex": sortColIdx,
									"sortOrder":      upperOrder,
								},
							},
						},
					},
				},
			})
			if sortErr := s.doJSON(ctx, http.MethodPost, accessToken, sortURL, sortBody, nil); sortErr != nil {
				res.SortError = fmt.Sprintf("batchUpdate sort gagal: %v", sortErr)
			} else {
				res.SortApplied = true
			}
		}
	}
	res.ExternalRef = fmt.Sprintf("https://docs.google.com/spreadsheets/d/%s", sid)
	return res, nil
}

// SyncHeaders writes the configured column headers into row 1 (A1:{endCol}1) of sheetName.
func (s *GoogleSheetsClient) SyncHeaders(
	ctx context.Context,
	accessToken string,
	spreadsheetID string,
	sheetName string,
	headers []string,
	sandboxMode bool,
) (string, error) {
	if len(headers) == 0 {
		return "", fmt.Errorf("minimal 1 kolom diperlukan untuk sinkron header")
	}
	sid := ExtractGoogleID(spreadsheetID)
	sname := strings.TrimSpace(sheetName)
	if sid == "" || sname == "" {
		return "", fmt.Errorf("spreadsheetId / sheetName kosong")
	}
	if sandboxMode {
		return fmt.Sprintf("sandbox:sheets:%s/%s", sid, sname), nil
	}
	if strings.TrimSpace(accessToken) == "" {
		return "", fmt.Errorf("access token Google belum terhubung")
	}

	endCol := ColumnIndexToLetter(len(headers))
	a1Range := fmt.Sprintf("%s!A1:%s1", formatA1SheetPrefix(sname), endCol)
	rng := url.PathEscape(a1Range)
	putURL := fmt.Sprintf("%s/v4/spreadsheets/%s/values/%s?valueInputOption=USER_ENTERED", s.baseURL, sid, rng)
	payload, _ := json.Marshal(map[string]any{
		"range":  a1Range,
		"values": [][]string{headers},
	})
	if err := s.doJSON(ctx, http.MethodPut, accessToken, putURL, payload, nil); err != nil {
		return "", fmt.Errorf("sheets sync headers: %w", err)
	}
	return fmt.Sprintf("https://docs.google.com/spreadsheets/d/%s", sid), nil
}

func (s *GoogleSheetsClient) lookupSheetID(ctx context.Context, accessToken, spreadsheetID, sheetName string) (int64, bool, error) {
	u := fmt.Sprintf("%s/v4/spreadsheets/%s?fields=sheets.properties", s.baseURL, spreadsheetID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, false, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return 0, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, false, fmt.Errorf("sheets metadata HTTP %d", resp.StatusCode)
	}
	var out struct {
		Sheets []struct {
			Properties struct {
				SheetID int64  `json:"sheetId"`
				Title   string `json:"title"`
			} `json:"properties"`
		} `json:"sheets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256*1024)).Decode(&out); err != nil {
		return 0, false, err
	}
	for _, sh := range out.Sheets {
		if strings.EqualFold(sh.Properties.Title, sheetName) {
			return sh.Properties.SheetID, true, nil
		}
	}
	return 0, false, nil
}

func (s *GoogleSheetsClient) doJSON(ctx context.Context, method, accessToken, u string, body []byte, dst any) error {
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if dst != nil && len(raw) > 0 {
		return json.Unmarshal(raw, dst)
	}
	return nil
}
