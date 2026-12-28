package db

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/HETSHI-PLAY/diptera/internal/stats"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// HistoryEntry represents a saved case record in history_entries.
type HistoryEntry struct {
	ID              string         `json:"id"`
	Workspace       string         `json:"workspace"`
	Mode            string         `json:"mode"`
	Tenant          string         `json:"tenant,omitempty"`
	TicketNumber    string         `json:"ticketNumber,omitempty"`
	IRISCaseID      string         `json:"irisCaseId,omitempty"`
	CaseName        string         `json:"caseName,omitempty"`
	Severity        string         `json:"severity,omitempty"`
	Status          string         `json:"status,omitempty"`
	CreatedByUserID string         `json:"createdByUserId,omitempty"`
	CreatedByName   string         `json:"createdByName,omitempty"`
	ReviewedByName  string         `json:"reviewedByName,omitempty"`
	ApprovalStatus  string         `json:"approvalStatus,omitempty"`
	SourceEngine    string         `json:"sourceEngine,omitempty"`
	HasRawLog       bool           `json:"hasRawLog"`
	MatchSnippet    string         `json:"matchSnippet,omitempty"`
	Data            map[string]any `json:"data"`
	SubmittedAt     *time.Time     `json:"submittedAt,omitempty"`
	ApprovalReadyAt *time.Time     `json:"approvalReadyAt,omitempty"`
	CompletedAt     *time.Time     `json:"completedAt,omitempty"`
	ToApprovalMS    *int64         `json:"toApprovalMs,omitempty"`
	TotalDurationMS *int64         `json:"totalDurationMs,omitempty"`
	CreatedAt       time.Time      `json:"createdAt"`
	UpdatedAt       time.Time      `json:"updatedAt"`
}

// HistoryFilter controls time-range, mode, creator, and full-text report body search on history_entries.
type HistoryFilter struct {
	Workspace   string
	Tenant      string
	Mode        string
	Creator     string
	Query       string
	From        string
	To          string
	Limit       int
	Offset      int
	SummaryOnly bool
	IncludeBody bool
}

// RejectionItem represents an open or completed rejection notice for Global Rejection Banner.
type RejectionItem struct {
	ID              string         `json:"id"`
	Workspace       string         `json:"workspace"`
	Status          string         `json:"status"`
	ApprovalID      string         `json:"approvalId,omitempty"`
	JobID           string         `json:"jobId,omitempty"`
	IRISCaseID      string         `json:"irisCaseId,omitempty"`
	CaseName        string         `json:"caseName,omitempty"`
	Tenant          string         `json:"tenant,omitempty"`
	DecidedBy       string         `json:"decidedBy,omitempty"`
	CompletedByName string         `json:"completedByName,omitempty"`
	SourceEngine    string         `json:"sourceEngine,omitempty"`
	Data            map[string]any `json:"data"`
	SubmittedAt     *time.Time     `json:"submittedAt,omitempty"`
	ApprovalReadyAt *time.Time     `json:"approvalReadyAt,omitempty"`
	CompletedAt     *time.Time     `json:"completedAt,omitempty"`
	ToApprovalMS    *int64         `json:"toApprovalMs,omitempty"`
	TotalDurationMS *int64         `json:"totalDurationMs,omitempty"`
	CreatedAt       time.Time      `json:"createdAt"`
	UpdatedAt       time.Time      `json:"updatedAt"`
}

// NormalizeHistoryData mirrors v2 (`markdown`/`classification`) and v3 (`reportMarkdown`/`reportClassification`) JSONB keys.
func NormalizeHistoryData(data map[string]any) map[string]any {
	if data == nil {
		data = map[string]any{}
	}
	repMD, _ := data["reportMarkdown"].(string)
	legacyMD, _ := data["markdown"].(string)
	if strings.TrimSpace(repMD) == "" && strings.TrimSpace(legacyMD) != "" {
		data["reportMarkdown"] = legacyMD
	} else if strings.TrimSpace(legacyMD) == "" && strings.TrimSpace(repMD) != "" {
		data["markdown"] = repMD
	}

	repCls, _ := data["reportClassification"].(string)
	legacyCls, _ := data["classification"].(string)
	if strings.TrimSpace(repCls) == "" && strings.TrimSpace(legacyCls) != "" {
		data["reportClassification"] = legacyCls
	} else if strings.TrimSpace(legacyCls) == "" && strings.TrimSpace(repCls) != "" {
		data["classification"] = repCls
	}
	return data
}

// ExtractReportSnippet returns a concise single-line snippet (~120 chars) when query matches report Markdown.
func ExtractReportSnippet(markdown, query string) string {
	md := strings.TrimSpace(markdown)
	q := strings.TrimSpace(query)
	if md == "" || q == "" {
		return ""
	}
	lowerMD := strings.ToLower(md)
	lowerQ := strings.ToLower(q)
	pos := strings.Index(lowerMD, lowerQ)
	if pos < 0 {
		return ""
	}
	start := pos - 40
	if start < 0 {
		start = 0
	}
	end := pos + len(lowerQ) + 80
	if end > len(md) {
		end = len(md)
	}
	snippet := strings.Join(strings.Fields(md[start:end]), " ")
	if start > 0 {
		snippet = "..." + snippet
	}
	if end < len(md) {
		snippet += "..."
	}
	return snippet
}

// ParseFlexibleWIBTime parses RFC3339 or YYYY-MM-DDTHH:MM(:SS) timestamps (defaulting naive strings to WIB UTC+7).
func ParseFlexibleWIBTime(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, true
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, true
	}
	wib := stats.WIBLocation()
	for _, layout := range []string{"2006-01-02T15:04:05", "2006-01-02T15:04", "2006-01-02 15:04:05", "2006-01-02 15:04", "2006-01-02"} {
		if t, err := time.ParseInLocation(layout, s, wib); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// ListHistory queries history_entries with workspace, tenant, and search filters.
func ListHistory(ctx context.Context, pool *pgxpool.Pool, workspace, tenant, qStr string, limit, offset int) ([]HistoryEntry, error) {
	return ListHistoryFiltered(ctx, pool, HistoryFilter{
		Workspace: workspace,
		Tenant:    tenant,
		Query:     qStr,
		Limit:     limit,
		Offset:    offset,
	})
}

// ListHistoryFiltered queries history_entries with full-text report body search, date/time range, mode, and creator filters.
func ListHistoryFiltered(ctx context.Context, pool *pgxpool.Pool, f HistoryFilter) ([]HistoryEntry, error) {
	items, _, err := ListHistoryPaginated(ctx, pool, f)
	return items, err
}

func buildHistoryWhere(f HistoryFilter) (string, []any, int) {
	where := []string{"1=1"}
	args := []any{}
	idx := 1

	ws := strings.TrimSpace(strings.ToLower(f.Workspace))
	if ws != "" && ws != "all" {
		where = append(where, fmt.Sprintf("history_entries.workspace = $%d", idx))
		args = append(args, NormalizeWorkspace(ws))
		idx++
	}
	if t := strings.TrimSpace(f.Tenant); t != "" && !strings.EqualFold(t, "all") {
		where = append(where, fmt.Sprintf("LOWER(COALESCE(history_entries.tenant,'')) = LOWER($%d)", idx))
		args = append(args, t)
		idx++
	}
	if m := strings.TrimSpace(strings.ToLower(f.Mode)); m != "" && m != "all" {
		where = append(where, fmt.Sprintf("LOWER(COALESCE(history_entries.mode,'')) = $%d", idx))
		args = append(args, m)
		idx++
	}
	if c := strings.TrimSpace(f.Creator); c != "" && !strings.EqualFold(c, "all") {
		where = append(where, fmt.Sprintf("(LOWER(COALESCE(history_entries.created_by_name,'')) LIKE LOWER($%d) OR LOWER(COALESCE(history_entries.created_by_user_id,'')) = LOWER($%d))", idx, idx+1))
		args = append(args, "%"+c+"%", c)
		idx += 2
	}
	if fromTS, ok := ParseFlexibleWIBTime(f.From); ok {
		where = append(where, fmt.Sprintf("history_entries.created_at >= $%d", idx))
		args = append(args, fromTS)
		idx++
	}
	if toTS, ok := ParseFlexibleWIBTime(f.To); ok {
		where = append(where, fmt.Sprintf("history_entries.created_at <= $%d", idx))
		args = append(args, toTS)
		idx++
	}
	q := strings.TrimSpace(f.Query)
	if q != "" {
		if f.IncludeBody {
			where = append(where, fmt.Sprintf(`(
				LOWER(COALESCE(history_entries.case_name,'')) LIKE LOWER($%d) OR
				LOWER(COALESCE(history_entries.ticket_number,'')) LIKE LOWER($%d) OR
				LOWER(COALESCE(history_entries.iris_case_id,'')) LIKE LOWER($%d) OR
				LOWER(COALESCE(history_entries.tenant,'')) LIKE LOWER($%d) OR
				LOWER(COALESCE(history_entries.created_by_name,'')) LIKE LOWER($%d) OR
				COALESCE(history_entries.data->>'reportMarkdown', history_entries.data->>'markdown', '') ILIKE $%d
			)`, idx, idx, idx, idx, idx, idx))
		} else {
			where = append(where, fmt.Sprintf(`(
				LOWER(COALESCE(history_entries.case_name,'')) LIKE LOWER($%d) OR
				LOWER(COALESCE(history_entries.ticket_number,'')) LIKE LOWER($%d) OR
				LOWER(COALESCE(history_entries.iris_case_id,'')) LIKE LOWER($%d) OR
				LOWER(COALESCE(history_entries.tenant,'')) LIKE LOWER($%d) OR
				LOWER(COALESCE(history_entries.created_by_name,'')) LIKE LOWER($%d)
			)`, idx, idx, idx, idx, idx))
		}
		args = append(args, "%"+q+"%")
		idx++
	}
	return strings.Join(where, " AND "), args, idx
}

// ListHistoryPaginated queries history_entries with pagination and returns matching items alongside total filtered count.
func ListHistoryPaginated(ctx context.Context, pool *pgxpool.Pool, f HistoryFilter) ([]HistoryEntry, int, error) {
	limit := f.Limit
	if limit <= 0 || limit > 200 {
		limit = 10
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}

	whereSQL, baseArgs, idx := buildHistoryWhere(f)

	var total int
	countQ := fmt.Sprintf(`SELECT COUNT(*) FROM history_entries WHERE %s`, whereSQL)
	if err := pool.QueryRow(ctx, countQ, baseArgs...).Scan(&total); err != nil {
		return nil, 0, err
	}

	queryArgs := append(append([]any(nil), baseArgs...), limit, offset)
	q := strings.TrimSpace(f.Query)

	if f.SummaryOnly {
		snippetExpr := "''::text"
		if q != "" && f.IncludeBody {
			snippetExpr = "COALESCE(paged.data->>'reportMarkdown', paged.data->>'markdown', '')"
		}
		sqlQ := fmt.Sprintf(`
		WITH paged AS (
			SELECT id, workspace, mode, tenant, ticket_number, iris_case_id,
			       case_name, severity, status, created_by_user_id, created_by_name,
			       reviewed_by_name, approval_status, source_engine, data, created_at, updated_at
			FROM history_entries
			WHERE %s
			ORDER BY created_at DESC
			LIMIT $%d OFFSET $%d
		)
		SELECT paged.id, paged.workspace, paged.mode,
		       COALESCE(paged.tenant,''), COALESCE(paged.ticket_number,''), COALESCE(paged.iris_case_id,''),
		       COALESCE(paged.case_name,''), COALESCE(paged.severity,''), COALESCE(paged.status,''),
		       COALESCE(paged.created_by_user_id,''), COALESCE(paged.created_by_name,''), COALESCE(paged.reviewed_by_name,''),
		       COALESCE(paged.approval_status,''),
		       COALESCE(NULLIF(paged.source_engine,''), NULLIF(paged.data->>'sourceEngine',''), CASE WHEN paged.id LIKE 'run_%%' THEN 'mecoptera' ELSE 'diptera' END) AS source_engine,
		       (COALESCE(LENGTH(pr.raw_alert), 0) > 0 OR COALESCE(LENGTH(paged.data->>'rawAlert'), 0) > 0) AS has_raw_log,
		       jsonb_build_object(
		         'ticketNumber', COALESCE(paged.data->>'ticketNumber', ''),
		         'classification', COALESCE(paged.data->>'classification', paged.data->>'reportClassification', ''),
		         'reportClassification', COALESCE(paged.data->>'reportClassification', paged.data->>'classification', ''),
		         'lockedClassification', COALESCE(paged.data->>'lockedClassification', ''),
		         'gpuHostId', COALESCE(paged.data->>'gpuHostId', ''),
		         'sourceEngine', COALESCE(NULLIF(paged.source_engine,''), NULLIF(paged.data->>'sourceEngine',''), CASE WHEN paged.id LIKE 'run_%%' THEN 'mecoptera' ELSE 'diptera' END),
		         'hasReport', (COALESCE(paged.data->>'reportMarkdown', paged.data->>'markdown', '') <> '')
		       ) AS data,
		       %s AS raw_md_for_snippet,
		       pr.created_at AS submitted_at,
		       COALESCE(pr.approval_ready_at, (SELECT MIN(a.created_at) FROM approvals a WHERE a.job_id = pr.id)) AS approval_ready_at,
		       pr.completed_at,
		       paged.created_at, paged.updated_at
		FROM paged
		LEFT JOIN pipeline_runs pr ON pr.id = paged.id
		ORDER BY paged.created_at DESC`, whereSQL, idx, idx+1, snippetExpr)

		rows, err := pool.Query(ctx, sqlQ, queryArgs...)
		if err != nil {
			return nil, 0, err
		}
		defer rows.Close()

		out := []HistoryEntry{}
		for rows.Next() {
			var h HistoryEntry
			var dataRaw []byte
			var snippetMD string
			if err := rows.Scan(
				&h.ID, &h.Workspace, &h.Mode, &h.Tenant, &h.TicketNumber, &h.IRISCaseID,
				&h.CaseName, &h.Severity, &h.Status, &h.CreatedByUserID, &h.CreatedByName,
				&h.ReviewedByName, &h.ApprovalStatus, &h.SourceEngine, &h.HasRawLog, &dataRaw, &snippetMD,
				&h.SubmittedAt, &h.ApprovalReadyAt, &h.CompletedAt, &h.CreatedAt, &h.UpdatedAt,
			); err != nil {
				return nil, 0, err
			}
			d := ComputeRunDurations(h.SubmittedAt, h.ApprovalReadyAt, nil, h.CompletedAt)
			h.ToApprovalMS = d.ToApprovalMS
			h.TotalDurationMS = d.TotalDurationMS
			h.Data = map[string]any{}
			if len(dataRaw) > 0 {
				_ = json.Unmarshal(dataRaw, &h.Data)
			}
			if h.SourceEngine != "" && h.Data["sourceEngine"] == nil {
				h.Data["sourceEngine"] = h.SourceEngine
			}
			if q != "" && snippetMD != "" {
				h.MatchSnippet = ExtractReportSnippet(snippetMD, q)
			}
			out = append(out, h)
		}
		return out, total, rows.Err()
	}

	sqlQ := fmt.Sprintf(`
		SELECT history_entries.id, history_entries.workspace, history_entries.mode,
		       COALESCE(history_entries.tenant,''), COALESCE(history_entries.ticket_number,''), COALESCE(history_entries.iris_case_id,''),
		       COALESCE(history_entries.case_name,''), COALESCE(history_entries.severity,''), COALESCE(history_entries.status,''),
		       COALESCE(history_entries.created_by_user_id,''), COALESCE(history_entries.created_by_name,''), COALESCE(history_entries.reviewed_by_name,''),
		       COALESCE(history_entries.approval_status,''),
		       COALESCE(NULLIF(history_entries.source_engine,''), NULLIF(history_entries.data->>'sourceEngine',''), CASE WHEN history_entries.id LIKE 'run_%%' THEN 'mecoptera' ELSE 'diptera' END) AS source_engine,
		       (COALESCE(LENGTH(pr.raw_alert), 0) > 0 OR COALESCE(LENGTH(history_entries.data->>'rawAlert'), 0) > 0) AS has_raw_log,
		       history_entries.data,
		       pr.created_at AS submitted_at,
		       COALESCE(pr.approval_ready_at, (SELECT MIN(a.created_at) FROM approvals a WHERE a.job_id = pr.id)) AS approval_ready_at,
		       pr.completed_at,
		       history_entries.created_at, history_entries.updated_at
		FROM history_entries
		LEFT JOIN pipeline_runs pr ON pr.id = history_entries.id
		WHERE %s
		ORDER BY history_entries.created_at DESC
		LIMIT $%d OFFSET $%d`, whereSQL, idx, idx+1)

	rows, err := pool.Query(ctx, sqlQ, queryArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := []HistoryEntry{}
	for rows.Next() {
		var h HistoryEntry
		var dataRaw []byte
		if err := rows.Scan(
			&h.ID, &h.Workspace, &h.Mode, &h.Tenant, &h.TicketNumber, &h.IRISCaseID,
			&h.CaseName, &h.Severity, &h.Status, &h.CreatedByUserID, &h.CreatedByName,
			&h.ReviewedByName, &h.ApprovalStatus, &h.SourceEngine, &h.HasRawLog, &dataRaw,
			&h.SubmittedAt, &h.ApprovalReadyAt, &h.CompletedAt, &h.CreatedAt, &h.UpdatedAt,
		); err != nil {
			return nil, 0, err
		}
		d := ComputeRunDurations(h.SubmittedAt, h.ApprovalReadyAt, nil, h.CompletedAt)
		h.ToApprovalMS = d.ToApprovalMS
		h.TotalDurationMS = d.TotalDurationMS
		h.Data = map[string]any{}
		if len(dataRaw) > 0 {
			_ = json.Unmarshal(dataRaw, &h.Data)
		}
		h.Data = NormalizeHistoryData(h.Data)
		if h.SourceEngine != "" && h.Data["sourceEngine"] == nil {
			h.Data["sourceEngine"] = h.SourceEngine
		}
		if q != "" {
			if md, _ := h.Data["reportMarkdown"].(string); md != "" {
				h.MatchSnippet = ExtractReportSnippet(md, q)
			}
		}
		out = append(out, h)
	}
	return out, total, rows.Err()
}

// GetHistory fetches a single history entry by ID.
func GetHistory(ctx context.Context, pool *pgxpool.Pool, id string) (*HistoryEntry, error) {
	var h HistoryEntry
	var dataRaw []byte
	const q = `
		SELECT history_entries.id, history_entries.workspace, history_entries.mode,
		       COALESCE(history_entries.tenant,''), COALESCE(history_entries.ticket_number,''), COALESCE(history_entries.iris_case_id,''),
		       COALESCE(history_entries.case_name,''), COALESCE(history_entries.severity,''), COALESCE(history_entries.status,''),
		       COALESCE(history_entries.created_by_user_id,''), COALESCE(history_entries.created_by_name,''), COALESCE(history_entries.reviewed_by_name,''),
		       COALESCE(history_entries.approval_status,''),
		       COALESCE(NULLIF(history_entries.source_engine,''), NULLIF(history_entries.data->>'sourceEngine',''), CASE WHEN history_entries.id LIKE 'run_%' THEN 'mecoptera' ELSE 'diptera' END) AS source_engine,
		       (COALESCE(LENGTH(pr.raw_alert), 0) > 0 OR COALESCE(LENGTH(history_entries.data->>'rawAlert'), 0) > 0) AS has_raw_log,
		       history_entries.data,
		       pr.created_at AS submitted_at,
		       COALESCE(pr.approval_ready_at, (SELECT MIN(a.created_at) FROM approvals a WHERE a.job_id = pr.id)) AS approval_ready_at,
		       pr.completed_at,
		       history_entries.created_at, history_entries.updated_at
		FROM history_entries
		LEFT JOIN pipeline_runs pr ON pr.id = history_entries.id
		WHERE history_entries.id = $1`
	err := pool.QueryRow(ctx, q, id).Scan(
		&h.ID, &h.Workspace, &h.Mode, &h.Tenant, &h.TicketNumber, &h.IRISCaseID,
		&h.CaseName, &h.Severity, &h.Status, &h.CreatedByUserID, &h.CreatedByName,
		&h.ReviewedByName, &h.ApprovalStatus, &h.SourceEngine, &h.HasRawLog, &dataRaw,
		&h.SubmittedAt, &h.ApprovalReadyAt, &h.CompletedAt, &h.CreatedAt, &h.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	d := ComputeRunDurations(h.SubmittedAt, h.ApprovalReadyAt, nil, h.CompletedAt)
	h.ToApprovalMS = d.ToApprovalMS
	h.TotalDurationMS = d.TotalDurationMS
	h.Data = map[string]any{}
	if len(dataRaw) > 0 {
		_ = json.Unmarshal(dataRaw, &h.Data)
	}
	h.Data = NormalizeHistoryData(h.Data)
	if h.SourceEngine != "" && h.Data["sourceEngine"] == nil {
		h.Data["sourceEngine"] = h.SourceEngine
	}
	return &h, nil
}

// GetHistoryRawLog returns the stored raw alert payload for a history entry (from pipeline_runs or data.rawAlert).
func GetHistoryRawLog(ctx context.Context, pool *pgxpool.Pool, id string) (string, bool, error) {
	var rawLog string
	const q = `
		SELECT COALESCE(NULLIF(pr.raw_alert, ''), NULLIF(h.data->>'rawAlert', ''), '')
		FROM history_entries h
		LEFT JOIN pipeline_runs pr ON pr.id = h.id
		WHERE h.id = $1`
	err := pool.QueryRow(ctx, q, id).Scan(&rawLog)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", false, nil
		}
		return "", false, err
	}
	return rawLog, strings.TrimSpace(rawLog) != "", nil
}

// UpsertHistory saves or updates a history entry.
func UpsertHistory(ctx context.Context, pool *pgxpool.Pool, in HistoryEntry) (*HistoryEntry, error) {
	id := strings.TrimSpace(in.ID)
	if id == "" {
		id = randomPrefixedID("hist_")
	}
	ws := NormalizeWorkspace(in.Workspace)
	mode := "reporting"
	if ws != "soc" && strings.EqualFold(strings.TrimSpace(in.Mode), "repeating") {
		mode = "repeating"
	}
	srcEngine := strings.TrimSpace(strings.ToLower(in.SourceEngine))
	if srcEngine == "" {
		if v, _ := in.Data["sourceEngine"].(string); strings.TrimSpace(v) != "" {
			srcEngine = strings.TrimSpace(strings.ToLower(v))
		} else {
			srcEngine = "mecoptera"
		}
	}
	dataMap := NormalizeHistoryData(in.Data)
	dataMap["sourceEngine"] = srcEngine
	dataBytes, _ := json.Marshal(dataMap)

	const q = `
		INSERT INTO history_entries (
			id, workspace, mode, tenant, ticket_number, iris_case_id,
			case_name, severity, status, created_by_user_id, created_by_name,
			approval_status, source_engine, data
		)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14::jsonb)
		ON CONFLICT (id) DO UPDATE SET
			tenant = COALESCE(EXCLUDED.tenant, history_entries.tenant),
			ticket_number = COALESCE(EXCLUDED.ticket_number, history_entries.ticket_number),
			iris_case_id = COALESCE(EXCLUDED.iris_case_id, history_entries.iris_case_id),
			case_name = COALESCE(EXCLUDED.case_name, history_entries.case_name),
			severity = COALESCE(EXCLUDED.severity, history_entries.severity),
			status = COALESCE(EXCLUDED.status, history_entries.status),
			approval_status = COALESCE(EXCLUDED.approval_status, history_entries.approval_status),
			source_engine = COALESCE(NULLIF(history_entries.source_engine,''), EXCLUDED.source_engine),
			data = EXCLUDED.data,
			updated_at = NOW()`
	if _, err := pool.Exec(ctx, q,
		id, ws, mode, nullIfEmptyStr(in.Tenant), nullIfEmptyStr(in.TicketNumber), nullIfEmptyStr(in.IRISCaseID),
		nullIfEmptyStr(in.CaseName), nullIfEmptyStr(in.Severity), nullIfEmptyStr(in.Status),
		nullIfEmptyStr(in.CreatedByUserID), nullIfEmptyStr(in.CreatedByName),
		nullIfEmptyStr(in.ApprovalStatus), srcEngine, string(dataBytes),
	); err != nil {
		return nil, err
	}
	return GetHistory(ctx, pool, id)
}

// DeleteHistory deletes a history entry and returns the previous snapshot for audit logging.
func DeleteHistory(ctx context.Context, pool *pgxpool.Pool, id string) (*HistoryEntry, error) {
	prev, err := GetHistory(ctx, pool, id)
	if err != nil || prev == nil {
		return nil, err
	}
	if _, err := pool.Exec(ctx, `DELETE FROM history_entries WHERE id = $1`, id); err != nil {
		return nil, err
	}
	return prev, nil
}

// ListRejections returns rejection records filtered by workspace and status ("open", "completed", or "all").
func ListRejections(ctx context.Context, pool *pgxpool.Pool, workspace, status string) ([]RejectionItem, error) {
	where := []string{"1=1"}
	args := []any{}
	idx := 1

	ws := strings.TrimSpace(strings.ToLower(workspace))
	if ws != "" && ws != "all" {
		where = append(where, fmt.Sprintf("workspace = $%d", idx))
		args = append(args, NormalizeWorkspace(ws))
		idx++
	}
	st := strings.TrimSpace(strings.ToLower(status))
	if st != "" && st != "all" {
		where = append(where, fmt.Sprintf("status = $%d", idx))
		args = append(args, st)
		idx++
	}
	if st == "open" {
		where = append(where,
			`NOT EXISTS (SELECT 1 FROM approvals a WHERE a.id = rejections.approval_id AND a.status IN ('cancelled', 'approved'))`,
			`NOT EXISTS (SELECT 1 FROM pipeline_runs r WHERE r.id = rejections.job_id AND r.status IN ('cancelled', 'deleted'))`,
		)
	}

	q := fmt.Sprintf(`
		SELECT id, workspace, status, COALESCE(approval_id,''), COALESCE(job_id,''),
		       COALESCE(iris_case_id,''), COALESCE(case_name,''), COALESCE(tenant,''),
		       COALESCE(decided_by,''), COALESCE(completed_by,''),
		       COALESCE(NULLIF(source_engine,''), NULLIF(data->>'sourceEngine',''), CASE WHEN COALESCE(job_id,'') LIKE 'run_%%' THEN 'mecoptera' ELSE 'diptera' END) AS source_engine,
		       data, created_at, updated_at
		FROM rejections
		WHERE %s
		ORDER BY created_at DESC
		LIMIT 200`, strings.Join(where, " AND "))

	rows, err := pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []RejectionItem{}
	for rows.Next() {
		var item RejectionItem
		var dataRaw []byte
		if err := rows.Scan(
			&item.ID, &item.Workspace, &item.Status, &item.ApprovalID, &item.JobID,
			&item.IRISCaseID, &item.CaseName, &item.Tenant, &item.DecidedBy,
			&item.CompletedByName, &item.SourceEngine, &dataRaw, &item.CreatedAt, &item.UpdatedAt,
		); err != nil {
			return nil, err
		}
		item.Data = map[string]any{}
		if len(dataRaw) > 0 {
			_ = json.Unmarshal(dataRaw, &item.Data)
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// CreateRejection records a new rejection notice for the Global Rejection Banner.
func CreateRejection(ctx context.Context, pool *pgxpool.Pool, in RejectionItem) (*RejectionItem, error) {
	id := strings.TrimSpace(in.ID)
	if id == "" {
		id = randomPrefixedID("rej_")
	}
	ws := NormalizeWorkspace(in.Workspace)
	srcEngine := strings.TrimSpace(strings.ToLower(in.SourceEngine))
	if srcEngine == "" {
		srcEngine = "mecoptera"
	}
	dataMap := in.Data
	if dataMap == nil {
		dataMap = map[string]any{}
	}
	dataMap["sourceEngine"] = srcEngine
	dataBytes, _ := json.Marshal(dataMap)

	const q = `
		INSERT INTO rejections (id, workspace, status, approval_id, job_id, iris_case_id, case_name, tenant, decided_by, source_engine, data)
		VALUES ($1, $2, 'open', $3, $4, $5, $6, $7, $8, $9, $10::jsonb)
		RETURNING created_at, updated_at`
	var createdAt, updatedAt time.Time
	if err := pool.QueryRow(ctx, q,
		id, ws, nullIfEmptyStr(in.ApprovalID), nullIfEmptyStr(in.JobID),
		nullIfEmptyStr(in.IRISCaseID), nullIfEmptyStr(in.CaseName),
		nullIfEmptyStr(in.Tenant), nullIfEmptyStr(in.DecidedBy), srcEngine, string(dataBytes),
	).Scan(&createdAt, &updatedAt); err != nil {
		return nil, err
	}
	in.ID = id
	in.Workspace = ws
	in.Status = "open"
	in.SourceEngine = srcEngine
	in.CreatedAt = createdAt
	in.UpdatedAt = updatedAt
	return &in, nil
}

// CompleteRejection marks a rejection item as completed by an analyst.
func CompleteRejection(ctx context.Context, pool *pgxpool.Pool, id, actorID, actorName string) (bool, error) {
	tag, err := pool.Exec(ctx, `
		UPDATE rejections
		SET status = 'completed', completed_by_user_id = $1, completed_by = $2, updated_at = NOW()
		WHERE id = $3 AND status = 'open'`, nullIfEmptyStr(actorID), nullIfEmptyStr(actorName), id)
	return tag.RowsAffected() > 0, err
}

// ListHistoryPaginatedAcross merges paginated history across all workspace pools when workspace is empty/"all", or queries one pool.
func ListHistoryPaginatedAcross(ctx context.Context, r *Router, f HistoryFilter) ([]HistoryEntry, int, error) {
	if r == nil {
		return nil, 0, fmt.Errorf("router not initialized")
	}
	pools := r.PoolsForWorkspaceParam(f.Workspace)
	if len(pools) <= 1 {
		if len(pools) == 0 {
			return []HistoryEntry{}, 0, nil
		}
		return ListHistoryPaginated(ctx, pools[0].Pool, f)
	}

	limit := f.Limit
	if limit <= 0 || limit > 200 {
		limit = 10
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	perPoolLimit := limit + offset
	if perPoolLimit > 200 {
		perPoolLimit = 200
	}

	totalAll := 0
	merged := make([]HistoryEntry, 0, perPoolLimit)
	for _, wp := range pools {
		sub := f
		sub.Workspace = wp.Name
		sub.Limit = perPoolLimit
		sub.Offset = 0
		items, subTotal, err := ListHistoryPaginated(ctx, wp.Pool, sub)
		if err != nil {
			return nil, 0, err
		}
		totalAll += subTotal
		merged = append(merged, items...)
	}
	sort.SliceStable(merged, func(i, j int) bool {
		return merged[i].CreatedAt.After(merged[j].CreatedAt)
	})
	if offset >= len(merged) {
		return []HistoryEntry{}, totalAll, nil
	}
	end := offset + limit
	if end > len(merged) {
		end = len(merged)
	}
	return merged[offset:end], totalAll, nil
}

// GetHistoryAcross fetches a history entry across workspace databases.
func GetHistoryAcross(ctx context.Context, r *Router, id, hintWS string) (*HistoryEntry, error) {
	if r == nil {
		return nil, nil
	}
	_, p, ok := r.FindWorkspaceForID(ctx, "history_entries", "id", id, hintWS)
	if !ok || p == nil {
		return nil, nil
	}
	return GetHistory(ctx, p, id)
}

// GetHistoryRawLogAcross fetches raw log for a history entry across workspace databases.
func GetHistoryRawLogAcross(ctx context.Context, r *Router, id, hintWS string) (string, bool, error) {
	if r == nil {
		return "", false, nil
	}
	_, p, ok := r.FindWorkspaceForID(ctx, "history_entries", "id", id, hintWS)
	if !ok || p == nil {
		return "", false, nil
	}
	return GetHistoryRawLog(ctx, p, id)
}

// DeleteHistoryAcross deletes a history entry across workspace databases.
func DeleteHistoryAcross(ctx context.Context, r *Router, id, hintWS string) (*HistoryEntry, error) {
	if r == nil {
		return nil, nil
	}
	_, p, ok := r.FindWorkspaceForID(ctx, "history_entries", "id", id, hintWS)
	if !ok || p == nil {
		return nil, nil
	}
	return DeleteHistory(ctx, p, id)
}

// ListRejectionsAcross merges rejection items across workspace databases.
func ListRejectionsAcross(ctx context.Context, r *Router, workspace, status string) ([]RejectionItem, error) {
	if r == nil {
		return nil, fmt.Errorf("router not initialized")
	}
	pools := r.PoolsForWorkspaceParam(workspace)
	if len(pools) <= 1 {
		if len(pools) == 0 {
			return []RejectionItem{}, nil
		}
		return ListRejections(ctx, pools[0].Pool, workspace, status)
	}
	out := make([]RejectionItem, 0, 32)
	for _, wp := range pools {
		items, err := ListRejections(ctx, wp.Pool, wp.Name, status)
		if err != nil {
			return nil, err
		}
		out = append(out, items...)
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	if len(out) > 200 {
		out = out[:200]
	}
	return out, nil
}

// CompleteRejectionAcross marks a rejection completed in whichever workspace DB holds it.
func CompleteRejectionAcross(ctx context.Context, r *Router, id, actorID, actorName string) (bool, error) {
	if r == nil {
		return false, nil
	}
	_, p, ok := r.FindWorkspaceForID(ctx, "rejections", "id", id, "")
	if !ok || p == nil {
		return false, nil
	}
	return CompleteRejection(ctx, p, id, actorID, actorName)
}

func randomPrefixedID(prefix string) string {
	buf := make([]byte, 6)
	_, _ = rand.Read(buf)
	return prefix + hex.EncodeToString(buf)
}
