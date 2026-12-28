package approval

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/HETSHI-PLAY/diptera/internal/ai"
	"github.com/HETSHI-PLAY/diptera/internal/audit"
	"github.com/HETSHI-PLAY/diptera/internal/auth"
	"github.com/HETSHI-PLAY/diptera/internal/config"
	"github.com/HETSHI-PLAY/diptera/internal/console"
	"github.com/HETSHI-PLAY/diptera/internal/db"
	"github.com/HETSHI-PLAY/diptera/internal/delivery"
	"github.com/HETSHI-PLAY/diptera/internal/iris"
	"github.com/HETSHI-PLAY/diptera/internal/pipeline"
	"github.com/HETSHI-PLAY/diptera/internal/sse"
	"github.com/HETSHI-PLAY/diptera/internal/stats"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var casePrefixRe = regexp.MustCompile(`^(?:\[[^\]]+\]\s*)+`)

// ApprovalCounts summarizes approval queue counts across states.
type ApprovalCounts struct {
	Pending   int `json:"pending"`
	Approved  int `json:"approved"`
	Rejected  int `json:"rejected"`
	Expired   int `json:"expired"`
	Cancelled int `json:"cancelled"`
}

// ApprovalItem represents one approval record with optional post-approval channel states.
type ApprovalItem struct {
	ID               string                  `json:"id"`
	Workspace        string                  `json:"workspace"`
	Status           string                  `json:"status"`
	JobID            string                  `json:"jobId,omitempty"`
	IRISCaseID       string                  `json:"irisCaseId,omitempty"`
	CaseName         string                  `json:"caseName,omitempty"`
	Tenant           string                  `json:"tenant,omitempty"`
	Severity         string                  `json:"severity,omitempty"`
	CreatedByUserID  string                  `json:"createdByUserId,omitempty"`
	CreatedByName    string                  `json:"createdByName,omitempty"`
	DecidedByUserID  string                  `json:"decidedByUserId,omitempty"`
	DecidedBy        string                  `json:"decidedBy,omitempty"`
	DecidedAt        *time.Time              `json:"decidedAt,omitempty"`
	Decision         string                  `json:"decision,omitempty"`
	Reason           string                  `json:"reason,omitempty"`
	DeadlineAt       *time.Time              `json:"deadlineAt,omitempty"`
	ExpiredAt        *time.Time              `json:"expiredAt,omitempty"`
	RevisionCount    int                     `json:"revisionCount"`
	SourceEngine     string                  `json:"sourceEngine,omitempty"`
	ResumeURL        string                  `json:"-"`
	Data             map[string]any          `json:"data"`
	DeliveryChannels []delivery.ChannelState `json:"deliveryChannels,omitempty"`
	SubmittedAt      *time.Time              `json:"submittedAt,omitempty"`
	ApprovalReadyAt  *time.Time              `json:"approvalReadyAt,omitempty"`
	CompletedAt      *time.Time              `json:"completedAt,omitempty"`
	ToApprovalMS     *int64                  `json:"toApprovalMs,omitempty"`
	TotalDurationMS  *int64                  `json:"totalDurationMs,omitempty"`
	CreatedAt        time.Time               `json:"createdAt"`
	UpdatedAt        time.Time               `json:"updatedAt"`
}

func isInlineEditableStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "pending", "revising", "expired", "expired_preserved", "rejected", "denied":
		return true
	default:
		return false
	}
}

func canAIReviseStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "pending", "expired", "expired_preserved", "rejected", "denied":
		return true
	default:
		return false
	}
}

func canApproveDirectlyStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "pending", "expired", "expired_preserved":
		return true
	default:
		return false
	}
}

// ApprovalListResult mirrors the approval queue API response.
type ApprovalListResult struct {
	Items  []ApprovalItem `json:"items"`
	Total  int            `json:"total"`
	Limit  int            `json:"limit"`
	Offset int            `json:"offset"`
	Counts ApprovalCounts `json:"counts"`
}

// InlineUpdateInput allows analysts/leads to edit Markdown, Classification, or Severity inline before approving.
type InlineUpdateInput struct {
	ReportMarkdown *string `json:"reportMarkdown"`
	Classification *string `json:"classification"`
	Severity       *string `json:"severity"`
}

// DecideInput represents approve, reject, or reject+AI-revision requests.
type DecideInput struct {
	Decision                string   `json:"decision"`
	Reason                  string   `json:"reason"`
	ReviseWithAI            bool     `json:"reviseWithAi"`
	Sections                []string `json:"sections,omitempty"`
	GPUHostID               string   `json:"gpuHostId,omitempty"`
	Model                   string   `json:"model,omitempty"`
	Sync                    bool     `json:"sync"`
	InjectedRecommendations []string `json:"injectedRecommendations,omitempty"`
	RecommendationIDs       []string `json:"recommendationIds,omitempty"`
}

// Service implements Diptera v3 native approvals, inline IRIS sync, AI revision, 3FA delete/purge, and delivery orchestration.
type Service struct {
	pool      *pgxpool.Pool
	db        *db.Router
	cfg       config.Config
	sandboxFn func() bool
	iris      *iris.Client
	delivery  *delivery.Orchestrator
	sched     *ai.GPUScheduler
	ollama    *ai.OllamaClient
	audit     *audit.Recorder
	sseHub    *sse.Hub
	worker    *pipeline.Worker
	console   *console.RingBuffer

	bgWg sync.WaitGroup
}

// SetDBRouter wires a multi-database router for split core/asoc/soc/poc routing.
func (s *Service) SetDBRouter(r *db.Router) {
	if s != nil && r != nil {
		s.db = r
		if s.pool == nil {
			s.pool = r.Core()
		}
	}
}

func (s *Service) corePool() *pgxpool.Pool {
	if s != nil && s.db != nil {
		return s.db.Core()
	}
	if s != nil {
		return s.pool
	}
	return nil
}

func (s *Service) wsPool(ws string) *pgxpool.Pool {
	if s != nil && s.db != nil {
		return s.db.Workspace(ws)
	}
	if s != nil {
		return s.pool
	}
	return nil
}

func (s *Service) wsPools() []db.WorkspacePool {
	if s != nil && s.db != nil {
		return s.db.AllWorkspaces()
	}
	if s != nil && s.pool != nil {
		return []db.WorkspacePool{{Name: "all", Pool: s.pool}}
	}
	return nil
}

func (s *Service) approvalPool(ctx context.Context, id string) *pgxpool.Pool {
	if s != nil && s.db != nil && s.db.MultiDB {
		if _, p, ok := s.db.FindWorkspaceForID(ctx, "approvals", "id", id, ""); ok && p != nil {
			return p
		}
		return nil
	}
	if s != nil {
		return s.pool
	}
	return nil
}

// SetWorker wires pipeline.Worker for active run cancellation during 3FA delete/purge.
func (s *Service) SetWorker(w *pipeline.Worker) {
	if s != nil {
		s.worker = w
	}
}

// SetConsole wires console.RingBuffer for operational error & revision logging.
func (s *Service) SetConsole(c *console.RingBuffer) {
	if s != nil {
		s.console = c
	}
}

// SetSandboxResolver wires a dynamic global sandbox lookup.
func (s *Service) SetSandboxResolver(fn func() bool) {
	if s != nil {
		s.sandboxFn = fn
	}
}

func (s *Service) isSandbox() bool {
	if s != nil && s.sandboxFn != nil {
		return s.sandboxFn()
	}
	if s != nil {
		return s.cfg.SandboxMode
	}
	return true
}

func (s *Service) isRunDry(ctx context.Context, cur *ApprovalItem) bool {
	if s.isSandbox() {
		return true
	}
	if cur != nil && cur.Data != nil {
		if v, ok := cur.Data["isDryRun"].(bool); ok {
			return v
		}
	}
	if cur != nil && cur.JobID != "" && s.pool != nil {
		var runDry bool
		if wp := s.wsPool(cur.Workspace); wp != nil {
			if err := wp.QueryRow(ctx, `SELECT is_dry_run FROM pipeline_runs WHERE id = $1`, cur.JobID).Scan(&runDry); err == nil {
				return runDry
			}
		}
	}
	return false
}

// NewService creates an Approval Service.
func NewService(
	pool *pgxpool.Pool,
	cfg config.Config,
	irisClient *iris.Client,
	deliv *delivery.Orchestrator,
	sched *ai.GPUScheduler,
	ollama *ai.OllamaClient,
	aud *audit.Recorder,
	sseHub *sse.Hub,
) *Service {
	return &Service{
		pool:     pool,
		db:       db.NewSinglePoolRouter(pool),
		cfg:      cfg,
		iris:     irisClient,
		delivery: deliv,
		sched:    sched,
		ollama:   ollama,
		audit:    aud,
		sseHub:   sseHub,
	}
}

// Wait waits for any detached async post-approval delivery goroutines on shutdown.
func (s *Service) Wait() {
	if s != nil {
		s.bgWg.Wait()
	}
}

// ApprovalListFilter controls filtering, sorting, and pagination on approvals.
type ApprovalListFilter struct {
	Workspace          string
	Status             string
	Query              string
	Tenant             string
	Severity           string
	Classification     string
	Creator            string
	CurrentUserID      string
	CurrentUsername    string
	CurrentDisplayName string
	From               string
	To                 string
	SortBy             string // "time" | "case" | "severity"
	SortDir            string // "desc" | "asc"
	Limit              int
	Offset             int
	SummaryOnly        bool
}

// List queries approvals filtered by workspace, status, and search query, plus status counts.
func (s *Service) List(ctx context.Context, workspace, status, qStr string, limit int) (ApprovalListResult, error) {
	return s.ListPaginated(ctx, workspace, status, qStr, limit, 0)
}

// ListPaginated queries approvals with server-side limit/offset pagination, filtered total count, and workspace status counts.
func (s *Service) ListPaginated(ctx context.Context, workspace, status, qStr string, limit, offset int) (ApprovalListResult, error) {
	return s.ListFiltered(ctx, ApprovalListFilter{
		Workspace: workspace,
		Status:    status,
		Query:     qStr,
		Limit:     limit,
		Offset:    offset,
	})
}

func buildSelfCreatorClause(f ApprovalListFilter, idx int) (string, []any, int) {
	var parts []string
	var args []any
	if uid := strings.TrimSpace(f.CurrentUserID); uid != "" {
		parts = append(parts, fmt.Sprintf("(COALESCE(created_by_user_id,'') <> '' AND LOWER(created_by_user_id) = LOWER($%d))", idx))
		args = append(args, uid)
		idx++
	}
	nameSeen := map[string]struct{}{}
	var nameArgs []string
	for _, raw := range []string{f.CurrentUsername, f.CurrentDisplayName} {
		n := strings.ToLower(strings.TrimSpace(raw))
		if n == "" {
			continue
		}
		if _, exists := nameSeen[n]; exists {
			continue
		}
		nameSeen[n] = struct{}{}
		nameArgs = append(nameArgs, n)
	}
	if len(nameArgs) > 0 {
		placeholders := make([]string, 0, len(nameArgs))
		for _, n := range nameArgs {
			placeholders = append(placeholders, fmt.Sprintf("$%d", idx))
			args = append(args, n)
			idx++
		}
		parts = append(parts, fmt.Sprintf("(COALESCE(created_by_user_id,'') = '' AND LOWER(COALESCE(created_by_name,'')) IN (%s))", strings.Join(placeholders, ", ")))
	}
	if len(parts) == 0 {
		return "", nil, idx
	}
	return "(" + strings.Join(parts, " OR ") + ")", args, idx
}

func buildApprovalQueryParts(f ApprovalListFilter) (string, string, []any, int) {
	where := []string{"1=1"}
	args := []any{}
	idx := 1

	ws := strings.ToLower(strings.TrimSpace(f.Workspace))
	if ws != "" && ws != "all" {
		where = append(where, fmt.Sprintf("workspace = $%d", idx))
		args = append(args, db.NormalizeWorkspace(ws))
		idx++
	}
	st := strings.ToLower(strings.TrimSpace(f.Status))
	if st == "expired" {
		where = append(where, "status IN ('expired', 'expired_preserved')")
	} else if st == "rejected" {
		where = append(where, "status IN ('rejected', 'denied')")
	} else if st != "" && st != "all" {
		where = append(where, fmt.Sprintf("status = $%d", idx))
		args = append(args, st)
		idx++
	}
	if t := strings.TrimSpace(f.Tenant); t != "" && !strings.EqualFold(t, "all") {
		where = append(where, fmt.Sprintf("LOWER(COALESCE(tenant,'')) = LOWER($%d)", idx))
		args = append(args, t)
		idx++
	}
	if sev := strings.TrimSpace(f.Severity); sev != "" && !strings.EqualFold(sev, "all") {
		where = append(where, fmt.Sprintf("LOWER(COALESCE(severity,'')) = LOWER($%d)", idx))
		args = append(args, sev)
		idx++
	}
	if cls := strings.ToLower(strings.TrimSpace(f.Classification)); cls != "" && cls != "all" {
		clsExpr := "LOWER(COALESCE(data->>'classification', data->>'lockedClassification', ''))"
		if cls == "tp" || strings.Contains(cls, "true") {
			where = append(where, clsExpr+" LIKE '%true%'")
		} else if cls == "fp" || strings.Contains(cls, "false") {
			where = append(where, clsExpr+" LIKE '%false%'")
		}
	}
	if cr := strings.TrimSpace(f.Creator); cr != "" && !strings.EqualFold(cr, "all") {
		if strings.EqualFold(cr, "unknown") {
			where = append(where, "(COALESCE(created_by_name,'') = '' AND COALESCE(created_by_user_id,'') = '')")
		} else if strings.EqualFold(cr, "others") || strings.EqualFold(cr, "not_me") {
			if selfClause, selfArgs, nextIdx := buildSelfCreatorClause(f, idx); selfClause != "" {
				where = append(where, "NOT "+selfClause)
				args = append(args, selfArgs...)
				idx = nextIdx
			}
		} else if strings.EqualFold(cr, "me") {
			if selfClause, selfArgs, nextIdx := buildSelfCreatorClause(f, idx); selfClause != "" {
				where = append(where, selfClause)
				args = append(args, selfArgs...)
				idx = nextIdx
			}
		} else {
			where = append(where, fmt.Sprintf("(LOWER(COALESCE(created_by_user_id,'')) = LOWER($%d) OR LOWER(COALESCE(created_by_name,'')) LIKE LOWER($%d))", idx, idx+1))
			args = append(args, cr, "%"+cr+"%")
			idx += 2
		}
	}
	if fromTS, ok := db.ParseFlexibleWIBTime(f.From); ok {
		where = append(where, fmt.Sprintf("created_at >= $%d", idx))
		args = append(args, fromTS)
		idx++
	}
	if toTS, ok := db.ParseFlexibleWIBTime(f.To); ok {
		where = append(where, fmt.Sprintf("created_at <= $%d", idx))
		args = append(args, toTS)
		idx++
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		where = append(where, fmt.Sprintf(`(
			LOWER(COALESCE(case_name,'')) LIKE LOWER($%d) OR
			LOWER(COALESCE(iris_case_id,'')) LIKE LOWER($%d) OR
			LOWER(COALESCE(tenant,'')) LIKE LOWER($%d) OR
			LOWER(COALESCE(created_by_name,'')) LIKE LOWER($%d) OR
			LOWER(COALESCE(data->>'ticketNumber','')) LIKE LOWER($%d)
		)`, idx, idx, idx, idx, idx))
		args = append(args, "%"+q+"%")
		idx++
	}

	dir := "DESC"
	if strings.EqualFold(strings.TrimSpace(f.SortDir), "asc") {
		dir = "ASC"
	}
	var orderSQL string
	switch strings.ToLower(strings.TrimSpace(f.SortBy)) {
	case "case", "iris":
		orderSQL = fmt.Sprintf("NULLIF(regexp_replace(COALESCE(iris_case_id,''), '[^0-9]', '', 'g'), '')::bigint %s NULLS LAST, created_at %s", dir, dir)
	case "severity":
		orderSQL = fmt.Sprintf("CASE LOWER(COALESCE(severity,'')) WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END %s, created_at DESC", dir)
	default:
		orderSQL = fmt.Sprintf("created_at %s", dir)
	}
	return strings.Join(where, " AND "), orderSQL, args, idx
}

// ListFiltered queries approvals with full v2-parity filtering, safe allowlisted sorting, and pagination.
func (s *Service) ListFiltered(ctx context.Context, f ApprovalListFilter) (ApprovalListResult, error) {
	limit := f.Limit
	if limit <= 0 || limit > 200 {
		limit = 10
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	res := ApprovalListResult{Items: []ApprovalItem{}, Limit: limit, Offset: offset}

	ws := strings.ToLower(strings.TrimSpace(f.Workspace))
	var pools []db.WorkspacePool
	if s.db != nil {
		pools = s.db.PoolsForWorkspaceParam(ws)
	} else if s.pool != nil {
		pools = []db.WorkspacePool{{Name: ws, Pool: s.pool}}
	}
	if len(pools) == 0 {
		return res, nil
	}

	perPoolLimit := limit
	perPoolOffset := offset
	if len(pools) > 1 {
		perPoolLimit = limit + offset
		if perPoolLimit > 200 {
			perPoolLimit = 200
		}
		perPoolOffset = 0
	}

	allItems := make([]ApprovalItem, 0, perPoolLimit)
	for _, wp := range pools {
		subFilter := f
		if len(pools) > 1 {
			subFilter.Workspace = wp.Name
		}
		whereSQL, orderSQL, args, idx := buildApprovalQueryParts(subFilter)

		var subTotal int
		countQ := fmt.Sprintf(`SELECT COUNT(*) FROM approvals WHERE %s`, whereSQL)
		if err := wp.Pool.QueryRow(ctx, countQ, args...).Scan(&subTotal); err != nil {
			return res, err
		}
		res.Total += subTotal

		srcExpr := `COALESCE(NULLIF(source_engine,''), NULLIF(data->>'sourceEngine',''), CASE WHEN COALESCE(job_id,'') LIKE 'run_%%' OR (COALESCE(resume_url,'') = '' AND id LIKE 'apr_20%%') THEN 'mecoptera' ELSE 'diptera' END)`
		dataSelect := "data"
		if f.SummaryOnly {
			dataSelect = fmt.Sprintf(`jsonb_build_object(
				'ticketNumber', COALESCE(data->>'ticketNumber', ''),
				'classification', COALESCE(data->>'classification', data->>'lockedClassification', data->>'reportClassification', ''),
				'lockedClassification', COALESCE(data->>'lockedClassification', ''),
				'reportClassification', COALESCE(data->>'reportClassification', data->>'classification', ''),
				'gpuHostId', COALESCE(data->>'gpuHostId', ''),
				'sourceEngine', %s,
				'hasReport', (COALESCE(data->>'reportMarkdown', data->>'markdown', '') <> '')
			) AS data`, srcExpr)
		}

		queryArgs := append(append([]any(nil), args...), perPoolLimit, perPoolOffset)
		sqlQ := fmt.Sprintf(`
			WITH paged AS (
				SELECT id, workspace, status, COALESCE(job_id,'') AS job_id, COALESCE(iris_case_id,'') AS iris_case_id, COALESCE(case_name,'') AS case_name,
				       COALESCE(tenant,'') AS tenant, COALESCE(severity,'') AS severity, COALESCE(created_by_user_id,'') AS created_by_user_id, COALESCE(created_by_name,'') AS created_by_name,
				       COALESCE(decided_by_user_id,'') AS decided_by_user_id, COALESCE(decided_by,'') AS decided_by, decided_at, COALESCE(decision,'') AS decision,
				       COALESCE(reason,'') AS reason, deadline_at, expired_at, revision_count,
				       %s AS source_engine, COALESCE(resume_url,'') AS resume_url,
				       %s, created_at, updated_at
				FROM approvals
				WHERE %s
				ORDER BY %s
				LIMIT $%d OFFSET $%d
			)
			SELECT paged.id, paged.workspace, paged.status, paged.job_id, paged.iris_case_id, paged.case_name,
			       paged.tenant, paged.severity, paged.created_by_user_id, paged.created_by_name,
			       paged.decided_by_user_id, paged.decided_by, paged.decided_at, paged.decision,
			       paged.reason, paged.deadline_at, paged.expired_at, paged.revision_count,
			       paged.source_engine, paged.resume_url, paged.data,
			       pr.created_at AS submitted_at,
			       COALESCE(pr.approval_ready_at, paged.created_at) AS approval_ready_at,
			       pr.completed_at,
			       paged.created_at, paged.updated_at
			FROM paged
			LEFT JOIN pipeline_runs pr ON pr.id = paged.job_id`, srcExpr, dataSelect, whereSQL, orderSQL, idx, idx+1)

		rows, err := wp.Pool.Query(ctx, sqlQ, queryArgs...)
		if err != nil {
			return res, err
		}
		for rows.Next() {
			item, scanErr := scanApprovalRow(rows)
			if scanErr != nil {
				rows.Close()
				return res, scanErr
			}
			allItems = append(allItems, item)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return res, err
		}
		rows.Close()

		countWhere := ""
		countArgs := []any{}
		if len(pools) == 1 && ws != "" && ws != "all" {
			countWhere = " WHERE workspace = $1"
			countArgs = append(countArgs, db.NormalizeWorkspace(ws))
		}
		cRows, cErr := wp.Pool.Query(ctx, `SELECT status, COUNT(*) FROM approvals`+countWhere+` GROUP BY status`, countArgs...)
		if cErr == nil {
			for cRows.Next() {
				var k string
				var cnt int
				if cRows.Scan(&k, &cnt) == nil {
					switch k {
					case "pending", "revising":
						res.Counts.Pending += cnt
					case "approved":
						res.Counts.Approved += cnt
					case "rejected", "denied":
						res.Counts.Rejected += cnt
					case "expired", "expired_preserved":
						res.Counts.Expired += cnt
					case "cancelled":
						res.Counts.Cancelled += cnt
					}
				}
			}
			cRows.Close()
		}
	}

	if len(pools) > 1 {
		sortAsc := strings.EqualFold(strings.TrimSpace(f.SortDir), "asc")
		sort.SliceStable(allItems, func(i, j int) bool {
			if sortAsc {
				return allItems[i].CreatedAt.Before(allItems[j].CreatedAt)
			}
			return allItems[i].CreatedAt.After(allItems[j].CreatedAt)
		})
		if offset >= len(allItems) {
			res.Items = []ApprovalItem{}
			return res, nil
		}
		end := offset + limit
		if end > len(allItems) {
			end = len(allItems)
		}
		res.Items = allItems[offset:end]
		return res, nil
	}
	res.Items = allItems
	return res, nil
}

// Get returns one approval record with its post-approval channel delivery states.
func (s *Service) Get(ctx context.Context, id string) (*ApprovalItem, error) {
	p := s.approvalPool(ctx, id)
	if p == nil {
		return nil, nil
	}
	row := p.QueryRow(ctx, `
		SELECT approvals.id, approvals.workspace, approvals.status, COALESCE(approvals.job_id,''), COALESCE(approvals.iris_case_id,''), COALESCE(approvals.case_name,''),
		       COALESCE(approvals.tenant,''), COALESCE(approvals.severity,''), COALESCE(approvals.created_by_user_id,''), COALESCE(approvals.created_by_name,''),
		       COALESCE(approvals.decided_by_user_id,''), COALESCE(approvals.decided_by,''), approvals.decided_at, COALESCE(approvals.decision,''),
		       COALESCE(approvals.reason,''), approvals.deadline_at, approvals.expired_at, approvals.revision_count,
		       COALESCE(NULLIF(approvals.source_engine,''), NULLIF(approvals.data->>'sourceEngine',''), CASE WHEN COALESCE(approvals.job_id,'') LIKE 'run_%' OR (COALESCE(approvals.resume_url,'') = '' AND approvals.id LIKE 'apr_20%') THEN 'mecoptera' ELSE 'diptera' END) AS source_engine,
		       COALESCE(approvals.resume_url,''), approvals.data,
		       pr.created_at AS submitted_at,
		       COALESCE(pr.approval_ready_at, approvals.created_at) AS approval_ready_at,
		       pr.completed_at,
		       approvals.created_at, approvals.updated_at
		FROM approvals
		LEFT JOIN pipeline_runs pr ON pr.id = approvals.job_id
		WHERE approvals.id = $1`, id)
	item, err := scanApprovalRow(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	if item.JobID != "" && s.delivery != nil && item.SourceEngine != "diptera" {
		if ch, chErr := s.delivery.ListChannelStates(ctx, item.JobID); chErr == nil {
			item.DeliveryChannels = ch
		}
	}
	return &item, nil
}

// UpdateInline saves Markdown edits or Classification/Severity overrides, syncs DFIR-IRIS & history, and audits diffs.
func (s *Service) UpdateInline(ctx context.Context, id string, in InlineUpdateInput, actorID, actorName, ip string) (*ApprovalItem, error) {
	cur, err := s.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if cur == nil {
		return nil, &auth.APIError{Status: 404, Message: "Approval tidak ditemukan"}
	}
	if !isInlineEditableStatus(cur.Status) {
		return nil, &auth.APIError{Status: 409, Message: "Hanya approval berstatus pending, ditolak, atau kedaluwarsa yang dapat diedit"}
	}

	before := map[string]any{
		"severity":       cur.Severity,
		"classification": cur.Data["classification"],
		"caseName":       cur.CaseName,
	}

	newMD, _ := cur.Data["reportMarkdown"].(string)
	if in.ReportMarkdown != nil && strings.TrimSpace(*in.ReportMarkdown) != "" {
		newMD = pipeline.RefangIndicators(strings.TrimSpace(*in.ReportMarkdown))
	}

	newCls, _ := cur.Data["classification"].(string)
	if strings.TrimSpace(newCls) == "" {
		newCls = "True Positive"
	}
	if in.Classification != nil && strings.TrimSpace(*in.Classification) != "" {
		c := strings.TrimSpace(*in.Classification)
		switch strings.ToLower(c) {
		case "tp", "true positive":
			newCls = "True Positive"
		case "fp", "false positive":
			newCls = "False Positive"
		default:
			newCls = c
		}
	}

	newSev := nonEmptyStr(cur.Severity, "Medium")
	if in.Severity != nil && strings.TrimSpace(*in.Severity) != "" {
		newSev = normalizeSeverity(*in.Severity)
	}

	newCaseName := RecomputeCaseName(cur.CaseName, newSev, newCls)
	newMD = syncMarkdownClassification(newMD, newCls)

	cur.Data["reportMarkdown"] = newMD
	cur.Data["markdown"] = newMD
	cur.Data["classification"] = newCls
	cur.Data["reportClassification"] = newCls
	cur.Data["lockedClassification"] = newCls
	dataBytes, _ := json.Marshal(cur.Data)

	wp := s.wsPool(cur.Workspace)
	_, err = wp.Exec(ctx, `
		UPDATE approvals SET case_name = $1, severity = $2, data = $3::jsonb, updated_at = NOW() WHERE id = $4`,
		newCaseName, newSev, string(dataBytes), id)
	if err != nil {
		return nil, err
	}

	if cur.JobID != "" {
		_, _ = wp.Exec(ctx, `
			UPDATE pipeline_runs SET case_name = $1, severity = $2, classification = $3, report_markdown = $4, updated_at = NOW() WHERE id = $5`,
			newCaseName, newSev, newCls, newMD, cur.JobID)
		_, _ = wp.Exec(ctx, `
			UPDATE history_entries
			SET case_name = $1, severity = $2,
			    data = jsonb_set(jsonb_set(jsonb_set(data, '{reportMarkdown}', to_jsonb($3::text)), '{markdown}', to_jsonb($3::text)), '{reportClassification}', to_jsonb($4::text)),
			    updated_at = NOW()
			WHERE id = $5`, newCaseName, newSev, newMD, newCls, cur.JobID)
		_, _ = wp.Exec(ctx, `UPDATE case_indicators SET classification = $1, severity = $2 WHERE run_id = $3`, newCls, newSev, cur.JobID)
	}

	if cur.IRISCaseID != "" && s.iris != nil {
		irisCtx := iris.WithWorkspace(iris.WithDryRun(ctx, s.isRunDry(ctx, cur)), cur.Workspace)
		statusID := 3
		if strings.EqualFold(newCls, "False Positive") {
			statusID = 1
		}
		if sErr := s.iris.UpdateCaseSummary(irisCtx, cur.IRISCaseID, newMD); sErr != nil {
			return nil, &auth.APIError{Status: 502, Message: "Sinkronisasi summary DFIR-IRIS gagal: " + sErr.Error()}
		}
		if mErr := s.iris.UpdateCaseMetadata(irisCtx, cur.IRISCaseID, newCaseName, severityToID(newSev), statusID); mErr != nil {
			return nil, &auth.APIError{Status: 502, Message: "Sinkronisasi klasifikasi DFIR-IRIS gagal: " + mErr.Error()}
		}
	}

	if cur.JobID != "" && s.delivery != nil {
		isDry := s.isRunDry(ctx, cur)
		gdocRes := s.delivery.SyncExistingReportGoogleDoc(ctx, cur.JobID, isDry)
		if gdocRes.Synced {
			cur.Data["lastGdocSyncAt"] = time.Now().UTC().Format(time.RFC3339)
			cur.Data["lastGdocUrl"] = gdocRes.WebURL
			delete(cur.Data, "lastGdocWarning")
			if upBytes, mErr := json.Marshal(cur.Data); mErr == nil {
				_, _ = wp.Exec(ctx, `UPDATE approvals SET data = $1::jsonb, updated_at = NOW() WHERE id = $2`, string(upBytes), id)
			}
			if !isDry && cur.IRISCaseID != "" && s.iris != nil {
				gdocIrisCtx := iris.WithWorkspace(iris.WithDryRun(ctx, false), cur.Workspace)
				_ = s.iris.LogTimeline(gdocIrisCtx, cur.IRISCaseID, "Google Doc diperbarui (Edit Inline)", gdocRes.WebURL)
			}
		} else if gdocRes.Warning != "" {
			cur.Data["lastGdocWarning"] = gdocRes.Warning
			if upBytes, mErr := json.Marshal(cur.Data); mErr == nil {
				_, _ = wp.Exec(ctx, `UPDATE approvals SET data = $1::jsonb, updated_at = NOW() WHERE id = $2`, string(upBytes), id)
			}
		}
	}

	action := "approval.edited"
	if in.Classification != nil || in.Severity != nil {
		action = "approval.classification_synced"
	}
	if s.audit != nil {
		_ = s.audit.Record(ctx, audit.Entry{
			ActorID:      actorID,
			ActorName:    actorName,
			Action:       action,
			ResourceType: "approval",
			ResourceID:   id,
			Before:       before,
			After: map[string]any{
				"severity":       newSev,
				"classification": newCls,
				"caseName":       newCaseName,
			},
			IPAddress: ip,
		})
	}
	if s.sseHub != nil {
		s.sseHub.Publish("approval.updated", map[string]any{"approvalId": id, "caseName": newCaseName, "severity": newSev, "classification": newCls})
	}
	return s.Get(ctx, id)
}

// Decide executes an atomic approval decision: Approve (+ idempotent delivery), Reject, or Reject + Revisi AI.
func (s *Service) Decide(ctx context.Context, id string, in DecideInput, actorID, actorName, ip string) (*ApprovalItem, error) {
	dec := strings.ToLower(strings.TrimSpace(in.Decision))
	reviseWithAI := in.ReviseWithAI || dec == "revise"

	switch dec {
	case "approve", "approved":
		dec = "approved"
	case "reject", "rejected", "denied", "revise":
		if reviseWithAI {
			return s.runAIRevision(ctx, id, in.Reason, in.Sections, in.InjectedRecommendations, in.RecommendationIDs, in.GPUHostID, in.Model, actorID, actorName, ip)
		}
		dec = "rejected"
	default:
		return nil, &auth.APIError{Status: 400, Message: "Decision harus approve, reject, atau revise"}
	}

	if dec == "rejected" && strings.TrimSpace(in.Reason) == "" {
		return nil, &auth.APIError{Status: 400, Message: "Alasan penolakan wajib diisi"}
	}

	cur, err := s.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if cur == nil {
		return nil, &auth.APIError{Status: 404, Message: "Approval tidak ditemukan"}
	}

	if dec == "approved" && !canApproveDirectlyStatus(cur.Status) {
		if strings.EqualFold(cur.Status, "rejected") || strings.EqualFold(cur.Status, "denied") {
			return nil, &auth.APIError{
				Status:  409,
				Message: "Case berstatus Ditolak harus dipindahkan ke Pending terlebih dahulu (melalui Ajukan ke Pending / Buka Ulang atau Revisi AI) sebelum dapat disetujui dan dikirim.",
			}
		}
		return nil, &auth.APIError{Status: 409, Message: "Approval sudah diproses"}
	}

	wp := s.wsPool(cur.Workspace)

	// Atomic compare-and-swap:
	// - Approve strictly requires pending/expired (never skip directly from rejected to approved/delivery).
	// - Reject also allows updating rejection note/reviewer on an already-rejected case.
	casWhere := `status IN ('pending', 'expired', 'expired_preserved')`
	if dec == "rejected" {
		casWhere = `status IN ('pending', 'expired', 'expired_preserved', 'rejected', 'denied')`
	}
	tag, err := wp.Exec(ctx, `
		UPDATE approvals
		SET status = $1, decision = $1, reason = NULLIF($2,''),
		    decided_by_user_id = $3, decided_by = $4, decided_at = NOW(), updated_at = NOW()
		WHERE id = $5 AND `+casWhere,
		dec, strings.TrimSpace(in.Reason), nullIfEmptyStr(actorID), nonEmptyStr(actorName, "Reviewer"), id)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, &auth.APIError{Status: 409, Message: "Approval sudah diproses"}
	}

	durMS := time.Since(cur.CreatedAt).Milliseconds()
	if durMS < 0 {
		durMS = 0
	}

	if dec == "approved" {
		if actorID != "" {
			todayWIB := stats.TodayWIBKey(time.Now())
			_, _ = wp.Exec(ctx, `
				INSERT INTO user_activity_days (user_id, activity_date, workspace, reviews_completed, review_duration_ms_total, updated_at)
				VALUES ($1, $2, $3, 1, $4, NOW())
				ON CONFLICT (user_id, activity_date, workspace) DO UPDATE SET
					reviews_completed = user_activity_days.reviews_completed + 1,
					review_duration_ms_total = user_activity_days.review_duration_ms_total + EXCLUDED.review_duration_ms_total,
					updated_at = NOW()`,
				actorID, todayWIB, cur.Workspace, durMS)
		}
		if cur.JobID != "" {
			_, _ = wp.Exec(ctx, `UPDATE pipeline_runs SET status = 'delivering', current_step = 'delivering', updated_at = NOW() WHERE id = $1`, cur.JobID)
			_, _ = wp.Exec(ctx, `
				UPDATE history_entries
				SET approval_status = 'approved', status = 'delivering',
				    reviewed_by_user_id = $1, reviewed_by_name = $2, reviewed_at = NOW(), updated_at = NOW()
				WHERE id = $3`, nullIfEmptyStr(actorID), nonEmptyStr(actorName, "Reviewer"), cur.JobID)
		}
		if s.audit != nil {
			_ = s.audit.Record(ctx, audit.Entry{
				ActorID:      actorID,
				ActorName:    actorName,
				Action:       "approval.approved",
				ResourceType: "approval",
				ResourceID:   id,
				After:        map[string]any{"jobId": cur.JobID, "irisCaseId": cur.IRISCaseID, "reviewDurationMs": durMS},
				Reason:       in.Reason,
				IPAddress:    ip,
			})
		}
		if _, rejErr := wp.Exec(ctx, `
			UPDATE rejections
			SET status = 'completed',
			    completed_by_user_id = $1,
			    completed_by = $2,
			    updated_at = NOW()
			WHERE (approval_id = $3 OR ($4 <> '' AND job_id = $4))
			  AND status = 'open'`, nullIfEmptyStr(actorID), nonEmptyStr(actorName, "Reviewer"), id, cur.JobID); rejErr != nil && s.console != nil {
			s.console.Log("warn", "approval", fmt.Sprintf("Gagal menutup rejection terkait approval %s: %v", id, rejErr), map[string]any{"approvalId": id})
		}
		if s.sseHub != nil {
			s.sseHub.Publish("approval.decided", map[string]any{
				"approvalId": id,
				"decision":   "approved",
				"status":     "approved",
				"runId":      cur.JobID,
				"irisCaseId": cur.IRISCaseID,
				"caseName":   cur.CaseName,
				"tenant":     cur.Tenant,
				"workspace":  cur.Workspace,
				"decidedBy":  nonEmptyStr(actorName, "Reviewer"),
			})
			s.sseHub.Publish("rejection.updated", map[string]any{"approvalId": id, "status": "completed"})
		}

		if cur.JobID != "" && s.delivery != nil {
			if in.Sync {
				_, _ = s.delivery.DeliverRunChannels(ctx, cur.JobID)
			} else {
				s.bgWg.Add(1)
				runID := cur.JobID
				go func() {
					defer s.bgWg.Done()
					dCtx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
					defer cancel()
					_, _ = s.delivery.DeliverRunChannels(dCtx, runID)
				}()
			}
		}
		return s.Get(ctx, id)
	}

	// Standard Reject path -> Global Rejection Banner
	if cur.JobID != "" {
		_, _ = wp.Exec(ctx, `UPDATE pipeline_runs SET status = 'rejected', current_step = 'rejected', updated_at = NOW() WHERE id = $1`, cur.JobID)
		_, _ = wp.Exec(ctx, `
			UPDATE history_entries
			SET approval_status = 'rejected', status = 'rejected',
			    reviewed_by_user_id = $1, reviewed_by_name = $2, reviewed_at = NOW(), updated_at = NOW()
			WHERE id = $3`, nullIfEmptyStr(actorID), nonEmptyStr(actorName, "Reviewer"), cur.JobID)
	}
	var rej *db.RejectionItem
	rejReason := strings.TrimSpace(in.Reason)
	rejReviewer := nonEmptyStr(actorName, "Reviewer")
	updTag, updErr := wp.Exec(ctx, `
		UPDATE rejections
		SET decided_by = $1,
		    data = jsonb_set(COALESCE(data, '{}'::jsonb), '{reason}', to_jsonb($2::text)),
		    updated_at = NOW()
		WHERE approval_id = $3 AND status = 'open'`, rejReviewer, rejReason, id)
	if updErr != nil || updTag.RowsAffected() == 0 {
		rej, _ = db.CreateRejection(ctx, wp, db.RejectionItem{
			Workspace:  cur.Workspace,
			ApprovalID: id,
			JobID:      cur.JobID,
			IRISCaseID: cur.IRISCaseID,
			CaseName:   cur.CaseName,
			Tenant:     cur.Tenant,
			DecidedBy:  rejReviewer,
			Data: map[string]any{
				"reason":   rejReason,
				"severity": cur.Severity,
			},
		})
	}
	if s.audit != nil {
		_ = s.audit.Record(ctx, audit.Entry{
			ActorID:      actorID,
			ActorName:    actorName,
			Action:       "approval.rejected",
			ResourceType: "approval",
			ResourceID:   id,
			After:        map[string]any{"jobId": cur.JobID, "rejectionId": safeRejID(rej)},
			Reason:       in.Reason,
			IPAddress:    ip,
		})
	}
	if s.sseHub != nil {
		s.sseHub.Publish("approval.decided", map[string]any{
			"approvalId": id,
			"decision":   "rejected",
			"status":     "rejected",
			"runId":      cur.JobID,
			"irisCaseId": cur.IRISCaseID,
			"caseName":   cur.CaseName,
			"tenant":     cur.Tenant,
			"workspace":  cur.Workspace,
			"decidedBy":  nonEmptyStr(actorName, "Reviewer"),
			"reason":     strings.TrimSpace(in.Reason),
		})
		s.sseHub.Publish("rejection.created", map[string]any{"approvalId": id, "rejectionId": safeRejID(rej), "reason": in.Reason})
	}
	return s.Get(ctx, id)
}

func (s *Service) runAIRevision(ctx context.Context, id, reason string, requestedSections, injectedRecs, recIDs []string, overrideGPU, overrideModel, actorID, actorName, ip string) (*ApprovalItem, error) {
	cleanRecs := make([]string, 0, len(injectedRecs))
	for _, r := range injectedRecs {
		if tr := strings.TrimSpace(r); tr != "" {
			cleanRecs = append(cleanRecs, tr)
		}
	}
	cleanReason := strings.TrimSpace(reason)
	if cleanReason == "" && len(cleanRecs) == 0 {
		return nil, &auth.APIError{Status: 400, Message: "Catatan revisi AI wajib diisi"}
	}
	if cleanReason == "" && len(cleanRecs) > 0 {
		cleanReason = "Integrasikan butir saran dari Library Saran ke Seksi 7 sesuai konteks artefak insiden."
	}

	effSections := append([]string{}, requestedSections...)
	if len(cleanRecs) > 0 {
		hasSec7 := false
		for _, sec := range effSections {
			if strings.EqualFold(strings.TrimSpace(sec), "sec7") {
				hasSec7 = true
				break
			}
		}
		if !hasSec7 {
			effSections = append(effSections, "sec7")
		}
	}

	selectedSections := pipeline.NormalizeSectionIDs(effSections)
	if len(selectedSections) == 0 {
		return nil, &auth.APIError{Status: 400, Message: "Pilih minimal 1 seksi laporan yang ingin direvisi"}
	}

	promptInstruction := cleanReason
	if len(cleanRecs) > 0 {
		var sb strings.Builder
		sb.WriteString(cleanReason)
		sb.WriteString("\n\nWAJIB masukkan dan adaptasikan butir rekomendasi berikut ke Seksi 7 (sesuaikan dengan artefak nyata insiden seperti IP/host/endpoint/CVE/paket terdampak, pertahankan format tabel | No. | Tindakan Rekomendasi |):\n")
		for idx, rec := range cleanRecs {
			sb.WriteString(fmt.Sprintf("%d. %s\n", idx+1, rec))
		}
		promptInstruction = strings.TrimSpace(sb.String())
	}

	cur, err := s.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if cur == nil {
		return nil, &auth.APIError{Status: 404, Message: "Approval tidak ditemukan"}
	}

	prevMD, _ := cur.Data["reportMarkdown"].(string)
	docSections := pipeline.SplitReportSections(prevMD)
	selectedPayload, presentSections := pipeline.BuildSelectedSectionsPayload(docSections, selectedSections)
	if len(presentSections) == 0 || selectedPayload == "" {
		return nil, &auth.APIError{Status: 400, Message: "Seksi yang dipilih tidak ditemukan pada dokumen laporan ini"}
	}

	lockedCls, _ := cur.Data["classification"].(string)
	if lockedCls == "" {
		lockedCls = "True Positive"
	}

	wp := s.wsPool(cur.Workspace)
	cp := s.corePool()

	gpu := ai.GPUHost{ID: "a30", Name: "GPU A30", BaseURL: s.cfg.A30OllamaURL, ConcurrencyLimit: 1}
	runGPUID, _ := cur.Data["gpuHostId"].(string)
	isDryRun := s.isRunDry(ctx, cur)
	var snapRaw []byte
	if cur.JobID != "" {
		var dbGPU string
		var runDry bool
		if qErr := wp.QueryRow(ctx, `SELECT COALESCE(gpu_host_id,'a30'), is_dry_run, stage_models_snapshot FROM pipeline_runs WHERE id = $1`, cur.JobID).Scan(&dbGPU, &runDry, &snapRaw); qErr == nil {
			if strings.TrimSpace(dbGPU) != "" {
				runGPUID = dbGPU
			}
			if runDry {
				isDryRun = true
			}
		}
	}
	if strings.TrimSpace(runGPUID) == "" {
		runGPUID = "a30"
	}
	targetGPUID := strings.TrimSpace(overrideGPU)
	gpuChanged := false
	if targetGPUID != "" {
		gpuChanged = !strings.EqualFold(targetGPUID, strings.TrimSpace(runGPUID))
	} else {
		targetGPUID = runGPUID
	}

	if cp != nil {
		if qErr := cp.QueryRow(ctx, `SELECT id, name, base_url, concurrency_limit FROM gpu_hosts WHERE LOWER(id) = LOWER($1)`, targetGPUID).Scan(&gpu.ID, &gpu.Name, &gpu.BaseURL, &gpu.ConcurrencyLimit); qErr != nil {
			if strings.TrimSpace(overrideGPU) != "" {
				return nil, &auth.APIError{Status: 400, Message: fmt.Sprintf("GPU AI %q tidak ditemukan", strings.TrimSpace(overrideGPU))}
			}
		}
	}

	effectiveSnap := snapRaw
	if gpuChanged {
		effectiveSnap = nil
	}
	st3 := s.resolveRevisionStage3Config(ctx, gpu.ID, effectiveSnap)
	if cleanOverrideModel := strings.TrimSpace(overrideModel); cleanOverrideModel != "" {
		st3.Model = cleanOverrideModel
	}
	if strings.TrimSpace(st3.Model) == "" {
		return nil, &auth.APIError{Status: 400, Message: "Model AI belum dikonfigurasi pada preset GPU ini; pilih model AI secara manual atau atur preset di Pipeline Studio."}
	}
	st3.JSONMode = false

	emitProgress := func(percent int, stage, message string, tokens int, tokPerSec float64) {
		if s.sseHub == nil {
			return
		}
		if percent < 0 {
			percent = 0
		}
		if percent > 100 {
			percent = 100
		}
		s.sseHub.Publish("approval.revision_progress", map[string]any{
			"approvalId":   id,
			"runId":        cur.JobID,
			"percent":      percent,
			"stage":        stage,
			"message":      message,
			"gpu":          gpu.ID,
			"model":        st3.Model,
			"tokens":       tokens,
			"tokensPerSec": tokPerSec,
			"sections":     presentSections,
		})
	}

	revTpl := s.loadPromptTemplate(ctx, "approval_ai_revision",
		"Anda adalah Auditor & Editor Senior ACAD CSIRT.\nRevisi HANYA seksi-seksi laporan yang diberikan sesuai instruksi reviewer: \"{{reviewer_instruction}}\".\nPertahankan semua RAW IP tanpa defang dan klasifikasi **{{locked_classification}}**.\n\nREFERENSI FAKTA (READ-ONLY — JANGAN DITULIS ULANG):\n{{factual_reference}}\n\nSEKSI YANG HARUS DIREVISI ({{selected_sections_list}}):\nKembalikan HANYA blok <<<SECTION:id>>> ... <<<END_SECTION:id>>> untuk setiap seksi berikut:\n\n{{selected_sections_markdown}}")

	sectionLabels := make([]string, 0, len(presentSections))
	for _, sid := range presentSections {
		sectionLabels = append(sectionLabels, fmt.Sprintf("%s (%s)", sid, pipeline.SectionLabel(sid)))
	}
	factualRef := pipeline.ExtractCompactFactualReference(docSections)
	renderedPrompt := pipeline.RenderTemplate(revTpl, map[string]string{
		"reviewer_instruction":       promptInstruction,
		"locked_classification":      lockedCls,
		"factual_reference":          factualRef,
		"selected_sections_list":     strings.Join(sectionLabels, ", "),
		"selected_sections_markdown": selectedPayload,
		"draft_markdown":             selectedPayload,
	})

	// Pre-flight token guard & dynamic num_ctx auto-scaling against model's actual context ceiling
	inputTokens := ai.EstimateTokens(renderedPrompt)
	outputReserve := maxIntVal(2048, ai.EstimateTokens(selectedPayload)+1024)
	neededCtx := inputTokens + outputReserve
	autoScaled := false
	if !isDryRun && s.ollama != nil {
		maxModelCtx := s.ollama.GetModelMaxContext(ctx, gpu.BaseURL, st3.Model)
		if maxModelCtx <= 0 {
			maxModelCtx = 131072
		}
		if neededCtx > maxModelCtx {
			return nil, &auth.APIError{
				Status:  400,
				Message: fmt.Sprintf("Estimasi token seksi yang dipilih (~%d token) melebihi batas maksimum konteks model %s (%d token). Kurangi pilihan seksi tabel besar (Seksi 2/3/4) atau gunakan Edit Manual.", neededCtx, st3.Model, maxModelCtx),
			}
		}
		if neededCtx > st3.NumCtx {
			// Round up to 4096-token boundary capped at maxModelCtx
			scaled := ((neededCtx + 4095) / 4096) * 4096
			if scaled > maxModelCtx {
				scaled = maxModelCtx
			}
			st3.NumCtx = scaled
			autoScaled = true
		}
	}

	prevStatus := cur.Status
	if !canAIReviseStatus(prevStatus) {
		return nil, &auth.APIError{Status: 409, Message: "Approval tidak dalam status pending, ditolak, atau kedaluwarsa"}
	}
	tag, err := wp.Exec(ctx, `UPDATE approvals SET status = 'revising', updated_at = NOW() WHERE id = $1 AND status IN ('pending', 'expired', 'expired_preserved', 'rejected', 'denied')`, id)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, &auth.APIError{Status: 409, Message: "Approval tidak dalam status pending, ditolak, atau kedaluwarsa"}
	}

	// Ensure failure during revision restores previous actionable state rather than stranding record in revising.
	restoredPending := false
	defer func() {
		if !restoredPending {
			emitProgress(0, "failed", "Revisi AI gagal", 0, 0)
			_, _ = wp.Exec(context.Background(), `UPDATE approvals SET status = $1, updated_at = NOW() WHERE id = $2 AND status = 'revising'`, prevStatus, id)
		}
	}()

	emitProgress(5, "preparing", fmt.Sprintf("Menyiapkan %d seksi (%s) & kapasitas konteks...", len(presentSections), st3.Model), 0, 0)

	if s.console != nil {
		s.console.Log("info", "approval", fmt.Sprintf("Menjalankan Revisi AI (%d seksi) untuk approval %s", len(presentSections), id), map[string]any{
			"approvalId": id, "runId": cur.JobID, "model": st3.Model, "gpu": gpu.ID, "actor": actorName,
			"sections": presentSections, "numCtx": st3.NumCtx, "autoScaledCtx": autoScaled, "estTokens": inputTokens,
		})
	}

	emitProgress(12, "loading_model", fmt.Sprintf("Menunggu slot %s & memuat model %s...", gpu.Name, st3.Model), 0, 0)

	var progressMu sync.Mutex
	lastPct := 15
	var lastSSEAt time.Time
	expectedRespChars := float64(maxIntVal(len(selectedPayload), 450))

	revisedSeed := selectedPayload + fmt.Sprintf("\n<!-- Catatan Revisi Reviewer (%s): %s -->", nonEmptyStr(actorName, "Reviewer"), cleanReason)
	aiRes, aiErr := ai.Run3Stage(ctx, s.sched, s.ollama, ai.Pipeline3StageInput{
		PrimaryGPU:  gpu,
		AlertType:   "attack",
		SandboxMode: isDryRun,
		Stage1:      ai.StageConfig{Enabled: false, Model: st3.Model},
		Stage2:      ai.StageConfig{Enabled: false, Model: st3.Model},
		Stage3:      st3,
		Stage3Builder: func(_ string) string {
			return renderedPrompt
		},
		Stage3OnProgress: func(p ai.StreamProgress) {
			progressMu.Lock()
			defer progressMu.Unlock()

			pct := lastPct
			stage := "generating"
			msg := ""
			toks := p.TokenCount
			if p.IsThinking {
				stage = "thinking"
				calc := 18 + int(17*(1-math.Exp(-float64(p.ThinkingChars)/1800)))
				if calc > pct {
					pct = calc
				}
				if pct > 35 {
					pct = 35
				}
				toks = p.ThinkingTokens
				msg = fmt.Sprintf("Model sedang menalar... (%d token)", p.ThinkingTokens)
			} else {
				ratio := float64(p.ResponseChars) / expectedRespChars
				calc := 35 + int(51*(1-math.Exp(-1.35*ratio)))
				if calc > pct {
					pct = calc
				}
				if pct > 86 {
					pct = 86
				}
				if p.TokensPerSec > 0 {
					msg = fmt.Sprintf("Menyusun revisi AI... (%d token · %.1f tok/s)", p.TokenCount, p.TokensPerSec)
				} else {
					msg = fmt.Sprintf("Menyusun revisi AI... (%d token)", p.TokenCount)
				}
			}

			pctDelta := pct - lastPct
			if lastSSEAt.IsZero() || time.Since(lastSSEAt) >= 300*time.Millisecond || pctDelta >= 3 {
				lastPct = pct
				lastSSEAt = time.Now()
				emitProgress(pct, stage, msg, toks, p.TokensPerSec)
			}
		},
		SandboxDraft: revisedSeed,
	})
	if aiErr != nil {
		if s.console != nil {
			s.console.Log("error", "approval", fmt.Sprintf("Revisi AI gagal untuk %s", id), map[string]any{
				"approvalId": id, "runId": cur.JobID, "actor": actorName, "gpu": gpu.ID, "model": st3.Model, "sections": presentSections, "numCtx": st3.NumCtx, "cause": aiErr.Error(),
			})
		}
		return nil, &auth.APIError{Status: 502, Message: "Revisi AI gagal: " + aiErr.Error()}
	}

	emitProgress(90, "splicing", "Menggabungkan seksi hasil revisi & memvalidasi Markdown...", 0, 0)

	splicedMD, replacedCount, spliceErr := pipeline.ParseAndSpliceRevisedSections(docSections, presentSections, aiRes.FinalMarkdown)
	if spliceErr != nil {
		if s.console != nil {
			s.console.Log("error", "approval", fmt.Sprintf("Parsing hasil Revisi AI gagal untuk %s", id), map[string]any{
				"approvalId": id, "runId": cur.JobID, "actor": actorName, "gpu": gpu.ID, "model": st3.Model, "sections": presentSections, "cause": spliceErr.Error(),
			})
		}
		return nil, &auth.APIError{Status: 502, Message: "Gagal menggabungkan hasil revisi AI: " + spliceErr.Error()}
	}

	cleanedMD, _ := pipeline.CleanAndValidateMarkdown(splicedMD, pipeline.CaseContext{
		Classification: lockedCls,
		Severity:       nonEmptyStr(cur.Severity, "Medium"),
	}, "")

	if cur.IRISCaseID != "" && s.iris != nil {
		emitProgress(95, "syncing_iris", fmt.Sprintf("Menyinkronkan hasil revisi ke DFIR-IRIS #%s...", cur.IRISCaseID), 0, 0)
		revIrisCtx := iris.WithWorkspace(iris.WithDryRun(ctx, isDryRun), cur.Workspace)
		if uErr := s.iris.UpdateCaseSummary(revIrisCtx, cur.IRISCaseID, cleanedMD); uErr != nil {
			return nil, &auth.APIError{Status: 502, Message: "Update summary DFIR-IRIS setelah revisi gagal: " + uErr.Error()}
		}
	}

	cur.Data["previousMarkdown"] = prevMD
	cur.Data["reportMarkdown"] = cleanedMD
	cur.Data["markdown"] = cleanedMD
	cur.Data["lastRevisionReason"] = cleanReason
	cur.Data["lastRevisedBy"] = actorName
	cur.Data["lastRevisedSections"] = presentSections
	cur.Data["lastRevisedGpu"] = gpu.ID
	cur.Data["lastRevisedModel"] = st3.Model
	if cur.JobID != "" && s.delivery != nil {
		emitProgress(97, "syncing_gdoc", "Memperbarui Google Doc (jika tersedia)...", 0, 0)
		// Persist latest markdown to pipeline_runs first so SyncExistingReportGoogleDoc reads the revised content.
		_, _ = wp.Exec(ctx, `UPDATE pipeline_runs SET report_markdown = $1, updated_at = NOW() WHERE id = $2`, cleanedMD, cur.JobID)
		gdocRes := s.delivery.SyncExistingReportGoogleDoc(ctx, cur.JobID, isDryRun)
		if gdocRes.Synced {
			cur.Data["lastGdocSyncAt"] = time.Now().UTC().Format(time.RFC3339)
			cur.Data["lastGdocUrl"] = gdocRes.WebURL
			delete(cur.Data, "lastGdocWarning")
			if !isDryRun && cur.IRISCaseID != "" && s.iris != nil {
				gdocIrisCtx := iris.WithWorkspace(iris.WithDryRun(ctx, false), cur.Workspace)
				_ = s.iris.LogTimeline(gdocIrisCtx, cur.IRISCaseID, "Google Doc diperbarui (Revisi AI)", gdocRes.WebURL)
			}
		} else if gdocRes.Warning != "" {
			cur.Data["lastGdocWarning"] = gdocRes.Warning
		}
	}
	dataBytes, _ := json.Marshal(cur.Data)

	wasRejected := strings.EqualFold(prevStatus, "rejected") || strings.EqualFold(prevStatus, "denied")
	if wasRejected {
		_, err = wp.Exec(ctx, `
			UPDATE approvals
			SET status = 'pending',
			    decision = NULL,
			    reason = NULL,
			    decided_by_user_id = NULL,
			    decided_by = NULL,
			    decided_at = NULL,
			    revision_count = revision_count + 1,
			    data = $1::jsonb,
			    updated_at = NOW()
			WHERE id = $2`, string(dataBytes), id)
	} else {
		_, err = wp.Exec(ctx, `
			UPDATE approvals
			SET status = 'pending', revision_count = revision_count + 1, data = $1::jsonb, updated_at = NOW()
			WHERE id = $2`, string(dataBytes), id)
	}
	if err != nil {
		return nil, err
	}
	restoredPending = true
	if len(recIDs) > 0 && cp != nil {
		_ = db.IncrementRecommendationUsage(ctx, cp, recIDs)
	}

	if cur.JobID != "" {
		if wasRejected {
			_, _ = wp.Exec(ctx, `UPDATE pipeline_runs SET status = 'waiting_approval', current_step = 'waiting_approval', report_markdown = $1, updated_at = NOW() WHERE id = $2`, cleanedMD, cur.JobID)
			_, _ = wp.Exec(ctx, `
				UPDATE history_entries
				SET status = 'waiting_approval',
				    approval_status = 'pending',
				    data = jsonb_set(jsonb_set(data, '{reportMarkdown}', to_jsonb($1::text)), '{markdown}', to_jsonb($1::text)),
				    updated_at = NOW()
				WHERE id = $2`, cleanedMD, cur.JobID)
		} else {
			_, _ = wp.Exec(ctx, `UPDATE pipeline_runs SET report_markdown = $1, updated_at = NOW() WHERE id = $2`, cleanedMD, cur.JobID)
			_, _ = wp.Exec(ctx, `
				UPDATE history_entries
				SET data = jsonb_set(jsonb_set(data, '{reportMarkdown}', to_jsonb($1::text)), '{markdown}', to_jsonb($1::text)), updated_at = NOW()
				WHERE id = $2`, cleanedMD, cur.JobID)
		}
	}
	if wasRejected {
		_, _ = wp.Exec(ctx, `
			UPDATE rejections
			SET status = 'completed',
			    completed_by_user_id = $1,
			    completed_by = $2,
			    updated_at = NOW()
			WHERE (approval_id = $3 OR ($4 <> '' AND job_id = $4))
			  AND status = 'open'`, nullIfEmptyStr(actorID), nonEmptyStr(actorName, "Reviewer"), id, cur.JobID)
		if s.sseHub != nil {
			s.sseHub.Publish("rejection.updated", map[string]any{"approvalId": id, "status": "completed"})
			if cur.JobID != "" {
				s.sseHub.Publish("queue.updated", map[string]any{"runId": cur.JobID, "status": "waiting_approval"})
			}
		}
	}

	if s.audit != nil {
		_ = s.audit.Record(ctx, audit.Entry{
			ActorID:      actorID,
			ActorName:    actorName,
			Action:       "approval.ai_revised",
			ResourceType: "approval",
			ResourceID:   id,
			After:        map[string]any{"revisionCount": cur.RevisionCount + 1, "jobId": cur.JobID, "gpu": gpu.ID, "model": st3.Model, "sections": presentSections, "replacedSections": replacedCount},
			Reason:       cleanReason,
			IPAddress:    ip,
		})
	}
	emitProgress(100, "done", fmt.Sprintf("Revisi AI selesai (%d seksi diperbarui)!", replacedCount), 0, 0)
	if s.sseHub != nil {
		s.sseHub.Publish("approval.revised", map[string]any{"approvalId": id, "revisionCount": cur.RevisionCount + 1, "runId": cur.JobID, "gpu": gpu.ID, "model": st3.Model, "sections": presentSections})
	}
	return s.Get(ctx, id)
}

// PurgeResult summarizes 3FA approval purge outcome.
type PurgeResult struct {
	DeletedCount       int `json:"deletedCount"`
	IRISDeletedCount   int `json:"irisDeletedCount"`
	IRISPreservedCount int `json:"irisPreservedCount"`
	CancelledRuns      int `json:"cancelledRuns"`
}

// DeleteCase stops active pipeline execution, deletes open DFIR-IRIS case (Pre-Delete Guard), and removes the approval record after 3FA.
func (s *Service) DeleteCase(ctx context.Context, id, confirmPhrase, actorID, actorName, ip string) (map[string]any, error) {
	if strings.TrimSpace(confirmPhrase) != "HAPUS CASE" {
		return nil, &auth.APIError{Status: 400, Message: `Frasa konfirmasi harus persis "HAPUS CASE"`}
	}
	cur, err := s.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if cur == nil {
		return nil, &auth.APIError{Status: 404, Message: "Approval tidak ditemukan"}
	}

	wp := s.wsPool(cur.Workspace)

	cancelled := false
	if cur.JobID != "" {
		if s.worker != nil {
			cancelled = s.worker.CancelActiveRun(cur.JobID)
		}
		_, _ = wp.Exec(ctx, `UPDATE pipeline_runs SET status = 'deleted', current_step = 'deleted', finished_at = NOW(), updated_at = NOW() WHERE id = $1`, cur.JobID)
	}

	irisDeleted := false
	irisPreserved := false
	if cur.IRISCaseID != "" && s.iris != nil {
		irisCtx := iris.WithWorkspace(iris.WithDryRun(ctx, s.isRunDry(ctx, cur)), cur.Workspace)
		if det, gErr := s.iris.GetCaseDetails(irisCtx, cur.IRISCaseID); gErr == nil && ShouldPreserveClosedIRISCase(det) {
			irisPreserved = true
		} else {
			if dErr := s.iris.DeleteCase(irisCtx, cur.IRISCaseID); dErr != nil {
				if s.console != nil {
					s.console.Log("error", "approval", fmt.Sprintf("Hapus IRIS #%s gagal saat delete case %s", cur.IRISCaseID, id), map[string]any{
						"approvalId": id, "irisCaseId": cur.IRISCaseID, "actor": actorName, "cause": dErr.Error(),
					})
				}
				return nil, &auth.APIError{Status: 502, Message: "Gagal menghapus case di DFIR-IRIS: " + dErr.Error()}
			}
			irisDeleted = true
		}
	}

	_, _ = wp.Exec(ctx, `DELETE FROM rejections WHERE approval_id = $1`, id)
	if _, err := wp.Exec(ctx, `DELETE FROM approvals WHERE id = $1`, id); err != nil {
		return nil, err
	}

	if s.audit != nil {
		_ = s.audit.Record(ctx, audit.Entry{
			ActorID: actorID, ActorName: actorName, Action: "approval.deleted",
			ResourceType: "approval", ResourceID: id,
			Before:    map[string]any{"caseName": cur.CaseName, "irisCaseId": cur.IRISCaseID, "jobId": cur.JobID, "tenant": cur.Tenant},
			After:     map[string]any{"cancelledRun": cancelled, "irisDeleted": irisDeleted, "irisPreserved": irisPreserved},
			IPAddress: ip,
		})
	}
	if s.console != nil {
		s.console.Log("warn", "approval", fmt.Sprintf("Case approval %s dihapus (3FA)", id), map[string]any{
			"approvalId": id, "irisCaseId": cur.IRISCaseID, "actor": actorName, "irisDeleted": irisDeleted,
		})
	}
	if s.sseHub != nil {
		s.sseHub.Publish("approval.deleted", map[string]any{"approvalId": id, "runId": cur.JobID, "irisCaseId": cur.IRISCaseID})
		s.sseHub.Publish("queue.updated", map[string]any{"runId": cur.JobID, "status": "deleted"})
	}
	return map[string]any{
		"ok":            true,
		"cancelledRun":  cancelled,
		"irisDeleted":   irisDeleted,
		"irisPreserved": irisPreserved,
	}, nil
}

// CancelCase stops any active run and marks the approval & history as cancelled after 3FA,
// WITHOUT deleting/closing DFIR-IRIS and WITHOUT running post-approval delivery or stats increments.
func (s *Service) CancelCase(ctx context.Context, id, confirmPhrase, actorID, actorName, ip string) (map[string]any, error) {
	if strings.TrimSpace(confirmPhrase) != "CANCEL CASE" {
		return nil, &auth.APIError{Status: 400, Message: `Frasa konfirmasi harus persis "CANCEL CASE"`}
	}
	cur, err := s.Get(ctx, id)
	if err != nil {
		return nil, &auth.APIError{Status: 404, Message: "Approval tidak ditemukan"}
	}
	if strings.EqualFold(cur.Status, "cancelled") {
		return map[string]any{
			"ok":               true,
			"alreadyCancelled": true,
			"irisPreserved":    true,
			"status":           "cancelled",
		}, nil
	}
	if strings.EqualFold(cur.Status, "approved") {
		return nil, &auth.APIError{Status: 409, Message: "Case sudah disetujui dan delivery sudah berjalan; gunakan Hapus Case jika ingin membersihkan"}
	}

	wp := s.wsPool(cur.Workspace)

	cancelledRun := false
	if cur.JobID != "" {
		if s.worker != nil {
			cancelledRun = s.worker.CancelActiveRun(cur.JobID)
		}
		_, _ = wp.Exec(ctx, `UPDATE pipeline_runs SET status = 'cancelled', current_step = 'cancelled', finished_at = NOW(), updated_at = NOW() WHERE id = $1`, cur.JobID)
	}

	reasonText := "Dibatalkan via Cancel Case (3FA) — DFIR-IRIS dipertahankan tanpa delivery lanjutan"
	if _, err := wp.Exec(ctx, `
		UPDATE approvals
		SET status = 'cancelled',
			decided_by_user_id = $1,
			decided_by = $2,
			decided_at = NOW(),
			decision = 'cancelled',
			reason = $3,
			updated_at = NOW()
		WHERE id = $4`, nullIfEmptyStr(actorID), nonEmptyStr(actorName, "Analyst"), reasonText, id); err != nil {
		return nil, err
	}

	_, _ = wp.Exec(ctx, `
		UPDATE history_entries
		SET status = 'cancelled', updated_at = NOW()
		WHERE id = $1 OR approval_id = $2`, cur.JobID, id)
	if _, rejErr := wp.Exec(ctx, `
		UPDATE rejections
		SET status = 'completed',
		    completed_by_user_id = $1,
		    completed_by = $2,
		    updated_at = NOW()
		WHERE (approval_id = $3 OR ($4 <> '' AND job_id = $4))
		  AND status = 'open'`, nullIfEmptyStr(actorID), nonEmptyStr(actorName, "Analyst"), id, cur.JobID); rejErr != nil && s.console != nil {
		s.console.Log("warn", "approval", fmt.Sprintf("Gagal menutup notifikasi rejection saat cancel approval %s: %v", id, rejErr), map[string]any{"approvalId": id})
	}

	if s.audit != nil {
		_ = s.audit.Record(ctx, audit.Entry{
			ActorID: actorID, ActorName: actorName, Action: "approval.cancelled",
			ResourceType: "approval", ResourceID: id,
			Before:    map[string]any{"status": cur.Status, "caseName": cur.CaseName, "irisCaseId": cur.IRISCaseID, "jobId": cur.JobID, "tenant": cur.Tenant},
			After:     map[string]any{"status": "cancelled", "cancelledRun": cancelledRun, "irisPreserved": true, "deliverySkipped": true},
			IPAddress: ip,
		})
	}
	if s.console != nil {
		s.console.Log("warn", "approval", fmt.Sprintf("Case approval %s dibatalkan (Cancel Case 3FA, DFIR-IRIS #%s dipertahankan)", id, nonEmptyStr(cur.IRISCaseID, "-")), map[string]any{
			"approvalId": id, "irisCaseId": cur.IRISCaseID, "actor": actorName, "cancelledRun": cancelledRun,
		})
	}
	if s.sseHub != nil {
		s.sseHub.Publish("approval.decided", map[string]any{
			"approvalId": id,
			"decision":   "cancelled",
			"status":     "cancelled",
			"runId":      cur.JobID,
			"irisCaseId": cur.IRISCaseID,
			"caseName":   cur.CaseName,
			"tenant":     cur.Tenant,
			"workspace":  cur.Workspace,
			"decidedBy":  nonEmptyStr(actorName, "Analyst"),
			"reason":     reasonText,
		})
		s.sseHub.Publish("queue.updated", map[string]any{"runId": cur.JobID, "status": "cancelled"})
		s.sseHub.Publish("rejection.updated", map[string]any{"approvalId": id, "status": "completed"})
	}
	return map[string]any{
		"ok":              true,
		"status":          "cancelled",
		"cancelledRun":    cancelledRun,
		"irisPreserved":   true,
		"deliverySkipped": true,
	}, nil
}

func (s *Service) computeDeadline(ctx context.Context) time.Time {
	hours := 24
	if cp := s.corePool(); cp != nil {
		var raw []byte
		if err := cp.QueryRow(ctx, `SELECT value_json FROM pipeline_configs WHERE key = 'approval_deadline_hours'`).Scan(&raw); err == nil && len(raw) > 0 {
			var h float64
			if json.Unmarshal(raw, &h) == nil && h > 0 {
				hours = int(math.Round(h))
			} else {
				var obj struct {
					Hours float64 `json:"hours"`
				}
				if json.Unmarshal(raw, &obj) == nil && obj.Hours > 0 {
					hours = int(math.Round(obj.Hours))
				}
			}
		}
	}
	if hours < 1 {
		hours = 24
	}
	return time.Now().Add(time.Duration(hours) * time.Hour)
}

// ReopenCase moves an approved/rejected/expired/cancelled approval back into pending review,
// reopens its DFIR-IRIS case best-effort, and resets delivery channel states so edits/retries can be re-delivered.
func (s *Service) ReopenCase(ctx context.Context, id, reason, actorID, actorName, ip string) (*ApprovalItem, map[string]any, error) {
	if s == nil || s.pool == nil {
		return nil, nil, &auth.APIError{Status: 503, Message: "Database tidak tersedia"}
	}
	cleanID := strings.TrimSpace(id)
	cur, err := s.Get(ctx, cleanID)
	if err != nil {
		return nil, nil, err
	}
	if cur == nil && strings.HasPrefix(cleanID, "run_") {
		var resolvedID string
		for _, wp := range s.wsPools() {
			if qErr := wp.Pool.QueryRow(ctx, `SELECT id FROM approvals WHERE job_id = $1 LIMIT 1`, cleanID).Scan(&resolvedID); qErr == nil && strings.TrimSpace(resolvedID) != "" {
				cur, err = s.Get(ctx, resolvedID)
				if err != nil {
					return nil, nil, err
				}
				break
			}
		}
	}
	if cur == nil {
		return nil, nil, &auth.APIError{Status: 404, Message: "Approval tidak ditemukan"}
	}

	targetID := cur.ID
	if strings.EqualFold(cur.Status, "revising") {
		return nil, nil, &auth.APIError{Status: 409, Message: "Revisi AI sedang berjalan; tunggu hingga selesai"}
	}
	if strings.EqualFold(cur.Status, "pending") {
		return cur, map[string]any{
			"alreadyPending": true,
			"irisReopened":   false,
			"deliveryReset":  false,
			"previousStatus": cur.Status,
		}, nil
	}

	prevStatus := cur.Status
	deadlineAt := s.computeDeadline(ctx)
	reopenedBy := nonEmptyStr(actorName, "Analyst")
	cleanReason := strings.TrimSpace(reason)

	irisReopened := false
	irisWarning := ""
	if strings.TrimSpace(cur.IRISCaseID) != "" && s.iris != nil {
		irisCtx, cancel := context.WithTimeout(iris.WithWorkspace(iris.WithDryRun(ctx, s.isRunDry(ctx, cur)), cur.Workspace), 20*time.Second)
		if rErr := s.iris.ReopenCase(irisCtx, cur.IRISCaseID); rErr != nil {
			irisWarning = rErr.Error()
		} else {
			irisReopened = true
			suffix := ""
			if cleanReason != "" {
				suffix = " (" + cleanReason + ")"
			}
			_ = s.iris.LogTimeline(irisCtx, cur.IRISCaseID, "Mecoptera Case Reopened", fmt.Sprintf("Dibuka ulang oleh %s%s", reopenedBy, suffix))
		}
		cancel()
	}

	if cur.Data == nil {
		cur.Data = map[string]any{}
	}
	cur.Data["deadlineAt"] = deadlineAt.Format(time.RFC3339)
	cur.Data["reopenedAt"] = time.Now().UTC().Format(time.RFC3339)
	cur.Data["reopenedBy"] = reopenedBy
	if cleanReason != "" {
		cur.Data["reopenReason"] = cleanReason
	}
	dataBytes, _ := json.Marshal(cur.Data)

	wp := s.wsPool(cur.Workspace)
	if _, err := wp.Exec(ctx, `
		UPDATE approvals
		SET status = 'pending',
		    decision = NULL,
		    reason = NULL,
		    decided_by_user_id = NULL,
		    decided_by = NULL,
		    decided_at = NULL,
		    deadline_at = $1,
		    data = $2::jsonb,
		    updated_at = NOW()
		WHERE id = $3`, deadlineAt, string(dataBytes), targetID); err != nil {
		return nil, nil, err
	}

	deliveryReset := false
	if cur.JobID != "" {
		_, _ = wp.Exec(ctx, `
			UPDATE pipeline_runs
			SET status = 'waiting_approval',
			    current_step = 'waiting_approval',
			    completed_at = NULL,
			    finished_at = NULL,
			    updated_at = NOW()
			WHERE id = $1`, cur.JobID)
		_, _ = wp.Exec(ctx, `
			UPDATE history_entries
			SET status = 'waiting_approval',
			    approval_status = 'pending',
			    updated_at = NOW()
			WHERE id = $1 OR approval_id = $2`, cur.JobID, targetID)
		if tag, dErr := wp.Exec(ctx, `
			UPDATE delivery_channel_states
			SET status = 'pending',
			    last_error = NULL,
			    updated_at = NOW()
			WHERE run_id = $1`, cur.JobID); dErr == nil && tag.RowsAffected() > 0 {
			deliveryReset = true
		}
	}

	_, _ = wp.Exec(ctx, `
		UPDATE rejections
		SET status = 'completed',
		    completed_by_user_id = $1,
		    completed_by = $2,
		    updated_at = NOW()
		WHERE (approval_id = $3 OR ($4 <> '' AND job_id = $4))
		  AND status = 'open'`, nullIfEmptyStr(actorID), reopenedBy, targetID, cur.JobID)

	if s.audit != nil {
		_ = s.audit.Record(ctx, audit.Entry{
			ActorID:      actorID,
			ActorName:    actorName,
			Action:       "approval.reopened",
			ResourceType: "approval",
			ResourceID:   targetID,
			Before:       map[string]any{"status": prevStatus, "irisCaseId": cur.IRISCaseID, "jobId": cur.JobID},
			After:        map[string]any{"status": "pending", "irisReopened": irisReopened, "deliveryReset": deliveryReset},
			Reason:       cleanReason,
			IPAddress:    ip,
		})
	}
	if s.console != nil {
		s.console.Log("info", "approval", fmt.Sprintf("Case approval %s dibuka ulang oleh %s (sebelumnya: %s, IRIS #%s)", targetID, reopenedBy, prevStatus, nonEmptyStr(cur.IRISCaseID, "-")), map[string]any{
			"approvalId":    targetID,
			"runId":         cur.JobID,
			"irisCaseId":    cur.IRISCaseID,
			"actor":         reopenedBy,
			"irisReopened":  irisReopened,
			"deliveryReset": deliveryReset,
		})
	}
	if s.sseHub != nil {
		s.sseHub.Publish("approval.reopened", map[string]any{
			"approvalId":     targetID,
			"status":         "pending",
			"previousStatus": prevStatus,
			"runId":          cur.JobID,
			"irisCaseId":     cur.IRISCaseID,
			"caseName":       cur.CaseName,
			"tenant":         cur.Tenant,
			"workspace":      cur.Workspace,
			"reopenedBy":     reopenedBy,
			"irisReopened":   irisReopened,
			"deliveryReset":  deliveryReset,
		})
		if cur.JobID != "" {
			s.sseHub.Publish("queue.updated", map[string]any{"runId": cur.JobID, "status": "waiting_approval"})
		}
		s.sseHub.Publish("rejection.updated", map[string]any{"approvalId": targetID, "status": "completed"})
	}

	updated, err := s.Get(ctx, targetID)
	if err != nil {
		return nil, nil, err
	}
	meta := map[string]any{
		"irisReopened":   irisReopened,
		"irisWarning":    irisWarning,
		"deliveryReset":  deliveryReset,
		"previousStatus": prevStatus,
	}
	return updated, meta, nil
}

// Purge stops active runs, deletes open DFIR-IRIS cases, and clears matching approvals/rejections after 3FA.
func (s *Service) Purge(ctx context.Context, workspace, status, confirmPhrase, actorID, actorName, ip string) (PurgeResult, error) {
	var res PurgeResult
	if strings.TrimSpace(confirmPhrase) != "PURGE APPROVAL" {
		return res, &auth.APIError{Status: 400, Message: `Frasa konfirmasi harus persis "PURGE APPROVAL"`}
	}

	var pools []db.WorkspacePool
	if s.db != nil {
		pools = s.db.PoolsForWorkspaceParam(workspace)
	} else if s.pool != nil {
		pools = []db.WorkspacePool{{Name: workspace, Pool: s.pool}}
	}

	for _, wp := range pools {
		where := []string{"1=1"}
		args := []any{}
		idx := 1
		if len(pools) == 1 {
			if ws := strings.ToLower(strings.TrimSpace(workspace)); ws != "" && ws != "all" {
				where = append(where, fmt.Sprintf("workspace = $%d", idx))
				args = append(args, db.NormalizeWorkspace(ws))
				idx++
			}
		}
		if st := strings.ToLower(strings.TrimSpace(status)); st != "" && st != "all" {
			where = append(where, fmt.Sprintf("status = $%d", idx))
			args = append(args, st)
			idx++
		}

		q := fmt.Sprintf(`SELECT id, workspace, COALESCE(job_id,''), COALESCE(iris_case_id,''), data FROM approvals WHERE %s`, strings.Join(where, " AND "))
		rows, err := wp.Pool.Query(ctx, q, args...)
		if err != nil {
			return res, err
		}
		type purgeRow struct {
			id, workspace, jobID, irisID string
			dataRaw                      []byte
		}
		var list []purgeRow
		for rows.Next() {
			var r purgeRow
			if rows.Scan(&r.id, &r.workspace, &r.jobID, &r.irisID, &r.dataRaw) == nil {
				list = append(list, r)
			}
		}
		rows.Close()

		for _, item := range list {
			if item.jobID != "" {
				if s.worker != nil && s.worker.CancelActiveRun(item.jobID) {
					res.CancelledRuns++
				}
				_, _ = wp.Pool.Exec(ctx, `UPDATE pipeline_runs SET status = 'deleted', current_step = 'deleted', finished_at = NOW(), updated_at = NOW() WHERE id = $1`, item.jobID)
			}
			if item.irisID != "" && s.iris != nil {
				var dm map[string]any
				_ = json.Unmarshal(item.dataRaw, &dm)
				cur := &ApprovalItem{JobID: item.jobID, IRISCaseID: item.irisID, Workspace: item.workspace, Data: dm}
				irisCtx := iris.WithWorkspace(iris.WithDryRun(ctx, s.isRunDry(ctx, cur)), item.workspace)
				if det, gErr := s.iris.GetCaseDetails(irisCtx, item.irisID); gErr == nil && ShouldPreserveClosedIRISCase(det) {
					res.IRISPreservedCount++
				} else if dErr := s.iris.DeleteCase(irisCtx, item.irisID); dErr == nil {
					res.IRISDeletedCount++
				}
			}
			_, _ = wp.Pool.Exec(ctx, `DELETE FROM rejections WHERE approval_id = $1`, item.id)
			if tag, dErr := wp.Pool.Exec(ctx, `DELETE FROM approvals WHERE id = $1`, item.id); dErr == nil {
				res.DeletedCount += int(tag.RowsAffected())
			}
		}
	}

	if s.audit != nil {
		_ = s.audit.Record(ctx, audit.Entry{
			ActorID: actorID, ActorName: actorName, Action: "approval.purged",
			ResourceType: "approval", After: map[string]any{"workspace": workspace, "status": status, "result": res},
			IPAddress: ip,
		})
	}
	if s.console != nil {
		s.console.Log("warn", "approval", fmt.Sprintf("Purge approval selesai (%d dihapus, %d IRIS dihapus)", res.DeletedCount, res.IRISDeletedCount), map[string]any{
			"workspace": workspace, "actor": actorName, "deletedCount": res.DeletedCount,
		})
	}
	if s.sseHub != nil {
		s.sseHub.Publish("approval.purged", map[string]any{"workspace": workspace, "deletedCount": res.DeletedCount})
		s.sseHub.Publish("queue.updated", map[string]any{"purged": true})
	}
	return res, nil
}

func (s *Service) resolveRevisionStage3Config(ctx context.Context, gpuID string, snapRaw []byte) ai.StageConfig {
	st := ai.StageConfig{Enabled: true, Temperature: 0.1, NumCtx: 16384, StripThinkTags: true}
	var snapMap map[string]any
	if len(snapRaw) > 0 && json.Unmarshal(snapRaw, &snapMap) == nil {
		if applyRevisionStage(&st, snapMap["stage3"]) {
			return st
		}
	}
	var presetRaw []byte
	if cp := s.corePool(); cp != nil {
		if err := cp.QueryRow(ctx, `
		SELECT stages_json FROM ai_presets
		WHERE LOWER(gpu_host_id) = LOWER($1)
		ORDER BY is_default DESC, updated_at DESC LIMIT 1`, gpuID).Scan(&presetRaw); err == nil && len(presetRaw) > 0 {
		var pMap map[string]any
		if json.Unmarshal(presetRaw, &pMap) == nil {
			applyRevisionStage(&st, pMap["stage3"])
		}
	}
	}
	return st
}

func maxIntVal(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func applyRevisionStage(dst *ai.StageConfig, raw any) bool {
	m, ok := raw.(map[string]any)
	if !ok {
		return false
	}
	applied := false
	if v, ok := m["model"].(string); ok && strings.TrimSpace(v) != "" {
		dst.Model = strings.TrimSpace(v)
		applied = true
	}
	if v, ok := m["temperature"].(float64); ok {
		dst.Temperature = v
	}
	if v, ok := m["numCtx"].(float64); ok && v > 0 {
		dst.NumCtx = int(v)
	}
	if v, ok := m["numPredict"].(float64); ok && v > 0 {
		dst.NumPredict = int(v)
	}
	if v, ok := m["stripThinkTags"].(bool); ok {
		dst.StripThinkTags = v
	}
	if v, ok := m["think"].(bool); ok {
		dst.Think = &v
	}
	return applied
}

func (s *Service) loadPromptTemplate(ctx context.Context, key, fallback string) string {
	var c string
	if cp := s.corePool(); cp != nil {
		if err := cp.QueryRow(ctx, `SELECT content FROM prompt_templates WHERE key = $1`, key).Scan(&c); err == nil && strings.TrimSpace(c) != "" {
			return c
		}
	}
	return fallback
}

// RecomputeCaseName updates the n8n-parity `[SEVERITY] <base>` prefix cleanly (without [Classification]).
func RecomputeCaseName(currentCaseName, severity, classification string) string {
	_ = classification
	base := casePrefixRe.ReplaceAllString(strings.TrimSpace(currentCaseName), "")
	if base == "" {
		base = "Incident Case"
	}
	return fmt.Sprintf("[%s] %s", strings.ToUpper(normalizeSeverity(severity)), base)
}

func normalizeSeverity(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical", "6":
		return "Critical"
	case "high", "5":
		return "High"
	case "medium", "1", "3":
		return "Medium"
	case "low", "4", "2":
		return "Low"
	case "informational", "info":
		return "Informational"
	default:
		return "Medium"
	}
}

func severityToID(sev string) int {
	return pipeline.MapSeverityToIRISID(normalizeSeverity(sev))
}

var (
	clsHeader4ColRe   = regexp.MustCompile(`(?im)(\|\s*\*\*Klasifikasi\*\*\s*\|\s*)(?:True\s+Positive|False\s+Positive|Uncertain|\*\*[^*]+\*\*)(\s*\|)`)
	clsHeaderLegacyRe = regexp.MustCompile(`(?im)(\|\s*Klasifikasi\s*\|\s*)\*\*[^*]+\*\*(\s*\|)`)
	clsSec8BoldRe     = regexp.MustCompile(`(?im)(\|\s*Klasifikasi Final\s*\|\s*)\*\*[^*]+\*\*(\s*\|)`)
	clsSec8PlainRe    = regexp.MustCompile(`(?im)(\|\s*Klasifikasi Final\s*\|\s*)[^|\n*]+?(\s*\|)`)
	clsFinalRe        = regexp.MustCompile(`(?im)(Klasifikasi Final:\s*)\*\*[^*]+\*\*`)
	iocNoteRe         = regexp.MustCompile(`(?im)(Klasifikasi:\s*)\*\*[^*]+\*\*`)
	clsGlobalPhraseRe = regexp.MustCompile(`(?i)\b(?:true|false)\s+positive\b`)
)

func syncMarkdownClassification(md, cls string) string {
	target := strings.TrimSpace(cls)
	if target == "" {
		return md
	}
	out := clsHeader4ColRe.ReplaceAllString(md, "${1}"+target+"${2}")
	out = clsHeaderLegacyRe.ReplaceAllString(out, "${1}**"+target+"**${2}")
	out = clsSec8BoldRe.ReplaceAllString(out, "${1}**"+target+"**${2}")
	out = clsSec8PlainRe.ReplaceAllString(out, "${1}"+target+"${2}")
	out = clsFinalRe.ReplaceAllString(out, "${1}**"+target+"**")
	out = iocNoteRe.ReplaceAllString(out, "${1}**"+target+"**")
	out = clsGlobalPhraseRe.ReplaceAllString(out, target)
	return out
}

type approvalScanner interface {
	Scan(dest ...any) error
}

func scanApprovalRow(r approvalScanner) (ApprovalItem, error) {
	var a ApprovalItem
	var dataRaw []byte
	if err := r.Scan(
		&a.ID, &a.Workspace, &a.Status, &a.JobID, &a.IRISCaseID, &a.CaseName,
		&a.Tenant, &a.Severity, &a.CreatedByUserID, &a.CreatedByName,
		&a.DecidedByUserID, &a.DecidedBy, &a.DecidedAt, &a.Decision,
		&a.Reason, &a.DeadlineAt, &a.ExpiredAt, &a.RevisionCount,
		&a.SourceEngine, &a.ResumeURL, &dataRaw,
		&a.SubmittedAt, &a.ApprovalReadyAt, &a.CompletedAt,
		&a.CreatedAt, &a.UpdatedAt,
	); err != nil {
		return a, err
	}
	d := db.ComputeRunDurations(a.SubmittedAt, a.ApprovalReadyAt, nil, a.CompletedAt)
	a.ToApprovalMS = d.ToApprovalMS
	a.TotalDurationMS = d.TotalDurationMS
	a.Data = map[string]any{}
	if len(dataRaw) > 0 {
		_ = json.Unmarshal(dataRaw, &a.Data)
	}
	a.Data = db.NormalizeHistoryData(a.Data)
	if a.SourceEngine != "" && a.Data["sourceEngine"] == nil {
		a.Data["sourceEngine"] = a.SourceEngine
	}
	return a, nil
}

func nullIfEmptyStr(s string) any {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return strings.TrimSpace(s)
}

func safeRejID(r *db.RejectionItem) string {
	if r == nil {
		return ""
	}
	return r.ID
}
