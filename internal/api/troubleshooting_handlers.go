package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/HETSHI-PLAY/diptera/internal/audit"
	"github.com/HETSHI-PLAY/diptera/internal/auth"
	"github.com/HETSHI-PLAY/diptera/internal/db"
	"github.com/HETSHI-PLAY/diptera/internal/delivery"
	"github.com/HETSHI-PLAY/diptera/internal/pipeline"
	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
)

func handleRunDetail(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) {
			return
		}
		runID := chi.URLParam(r, "id")
		lite := r.URL.Query().Get("lite") == "1" || strings.EqualFold(r.URL.Query().Get("lite"), "true")
		_, runPool, found := deps.router().FindWorkspaceForID(r.Context(), "pipeline_runs", "id", runID, r.URL.Query().Get("workspace"))
		if !found || runPool == nil {
			writeError(w, &auth.APIError{Status: http.StatusNotFound, Message: "Pipeline run tidak ditemukan"})
			return
		}

		var detail struct {
			ID                  string         `json:"id"`
			Workspace           string         `json:"workspace"`
			Mode                string         `json:"mode"`
			Tenant              string         `json:"tenant"`
			TicketNumber        string         `json:"ticketNumber"`
			IRISCaseID          string         `json:"irisCaseId"`
			CaseName            string         `json:"caseName,omitempty"`
			Classification      string         `json:"classification,omitempty"`
			Severity            string         `json:"severity,omitempty"`
			GPUHostID           string         `json:"gpuHostId"`
			Status              string         `json:"status"`
			CurrentStep         string         `json:"currentStep"`
			IsDryRun            bool           `json:"isDryRun"`
			ErrorSummary        string         `json:"errorSummary,omitempty"`
			RawAlert            string         `json:"rawAlert,omitempty"`
			ReportMarkdown      string         `json:"reportMarkdown,omitempty"`
			HasRawAlert         bool           `json:"hasRawAlert,omitempty"`
			HasReport           bool           `json:"hasReport,omitempty"`
			StageModelsSnapshot map[string]any `json:"stageModelsSnapshot,omitempty"`
			CreatedByName       string         `json:"createdByName,omitempty"`
			CreatedAt           time.Time      `json:"createdAt"`
			StartedAt           *time.Time     `json:"startedAt,omitempty"`
			ApprovalReadyAt     *time.Time     `json:"approvalReadyAt,omitempty"`
			CompletedAt         *time.Time     `json:"completedAt,omitempty"`
			ToApprovalMS        *int64         `json:"toApprovalMs,omitempty"`
			TotalDurationMS     *int64         `json:"totalDurationMs,omitempty"`
			ReviewWaitMS        *int64         `json:"reviewWaitMs,omitempty"`
			DeliveryMS          *int64         `json:"deliveryMs,omitempty"`
			UpdatedAt           time.Time      `json:"updatedAt"`
			ParsedContext       map[string]any `json:"parsedContext,omitempty"`
		}
		rawAlertCol := "COALESCE(raw_alert,'')"
		reportCol := "COALESCE(report_markdown,'')"
		ctxCol := "parsed_context_json"
		if lite {
			rawAlertCol = "''::text"
			reportCol = "''::text"
			ctxCol = "NULL::bytea"
		}

		var ctxRaw, snapRaw []byte
		err := runPool.QueryRow(r.Context(), `
			SELECT id, workspace, mode, COALESCE(tenant,''), COALESCE(ticket_number,''), COALESCE(iris_case_id,''),
			       COALESCE(case_name,''), COALESCE(classification,''), COALESCE(severity,''), COALESCE(gpu_host_id,''),
			       status, COALESCE(current_step,''), is_dry_run, COALESCE(error_summary,''),
			       `+rawAlertCol+`, `+reportCol+`,
			       (COALESCE(LENGTH(raw_alert),0) > 0), (COALESCE(LENGTH(report_markdown),0) > 0),
			       stage_models_snapshot,
			       COALESCE(created_by_name,''), `+ctxCol+`, created_at, started_at, approval_ready_at, completed_at, updated_at
			FROM pipeline_runs WHERE id = $1`, runID).Scan(
			&detail.ID, &detail.Workspace, &detail.Mode, &detail.Tenant, &detail.TicketNumber, &detail.IRISCaseID,
			&detail.CaseName, &detail.Classification, &detail.Severity, &detail.GPUHostID,
			&detail.Status, &detail.CurrentStep, &detail.IsDryRun, &detail.ErrorSummary,
			&detail.RawAlert, &detail.ReportMarkdown,
			&detail.HasRawAlert, &detail.HasReport,
			&snapRaw,
			&detail.CreatedByName, &ctxRaw, &detail.CreatedAt, &detail.StartedAt, &detail.ApprovalReadyAt, &detail.CompletedAt, &detail.UpdatedAt,
		)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeError(w, &auth.APIError{Status: http.StatusNotFound, Message: "Pipeline run tidak ditemukan"})
				return
			}
			writeError(w, err)
			return
		}
		if len(ctxRaw) > 0 {
			_ = json.Unmarshal(ctxRaw, &detail.ParsedContext)
		}
		if len(snapRaw) > 0 {
			_ = json.Unmarshal(snapRaw, &detail.StageModelsSnapshot)
			delete(detail.StageModelsSnapshot, "_retry")
		}

		// Step logs
		type stepLog struct {
			ID           int64          `json:"id"`
			StepKey      string         `json:"stepKey"`
			Attempt      int            `json:"attempt"`
			Status       string         `json:"status"`
			DurationMS   int64          `json:"durationMs"`
			GPUUsed      string         `json:"gpuUsed,omitempty"`
			ModelUsed    string         `json:"modelUsed,omitempty"`
			TokensPerSec *float64       `json:"tokensPerSec,omitempty"`
			Input        map[string]any `json:"input,omitempty"`
			PromptSent   string         `json:"promptSent,omitempty"`
			RawOutput    string         `json:"rawOutput,omitempty"`
			HasInput     bool           `json:"hasInput,omitempty"`
			HasPrompt    bool           `json:"hasPrompt,omitempty"`
			HasOutput    bool           `json:"hasOutput,omitempty"`
			IsFallback   bool           `json:"isFallback,omitempty"`
			ErrorMessage string         `json:"errorMessage,omitempty"`
			CreatedAt    time.Time      `json:"createdAt"`
		}
		steps := []stepLog{}
		if lite {
			rows, sErr := runPool.Query(r.Context(), `
				SELECT id, step_key, attempt, status, duration_ms, COALESCE(gpu_used,''),
				       COALESCE(model_used,''), tokens_per_sec,
				       (input_redacted_json IS NOT NULL),
				       (COALESCE(LENGTH(prompt_sent),0) > 0),
				       (COALESCE(LENGTH(raw_output),0) > 0),
				       (step_key = 'guardrail_markdown' AND (
				         COALESCE(input_redacted_json->>'aiSource','') = 'deterministic_fallback' OR
				         COALESCE(raw_output,'') LIKE '%fallback ke template deterministik%'
				       )),
				       COALESCE(error_message,''), created_at
				FROM pipeline_step_logs WHERE run_id = $1 ORDER BY id ASC`, runID)
			if sErr == nil {
				for rows.Next() {
					var s stepLog
					if rows.Scan(&s.ID, &s.StepKey, &s.Attempt, &s.Status, &s.DurationMS, &s.GPUUsed, &s.ModelUsed, &s.TokensPerSec, &s.HasInput, &s.HasPrompt, &s.HasOutput, &s.IsFallback, &s.ErrorMessage, &s.CreatedAt) == nil {
						steps = append(steps, s)
					}
				}
				rows.Close()
			}
		} else {
			rows, sErr := runPool.Query(r.Context(), `
				SELECT id, step_key, attempt, status, duration_ms, COALESCE(gpu_used,''),
				       COALESCE(model_used,''), tokens_per_sec, input_redacted_json,
				       COALESCE(prompt_sent,''), COALESCE(raw_output,''), COALESCE(error_message,''), created_at
				FROM pipeline_step_logs WHERE run_id = $1 ORDER BY id ASC`, runID)
			if sErr == nil {
				for rows.Next() {
					var s stepLog
					var inRaw []byte
					if rows.Scan(&s.ID, &s.StepKey, &s.Attempt, &s.Status, &s.DurationMS, &s.GPUUsed, &s.ModelUsed, &s.TokensPerSec, &inRaw, &s.PromptSent, &s.RawOutput, &s.ErrorMessage, &s.CreatedAt) == nil {
						if len(inRaw) > 0 {
							_ = json.Unmarshal(inRaw, &s.Input)
							s.HasInput = len(s.Input) > 0
						}
						s.HasPrompt = strings.TrimSpace(s.PromptSent) != ""
						s.HasOutput = strings.TrimSpace(s.RawOutput) != ""
						if s.StepKey == "guardrail_markdown" {
							aiSrc, _ := s.Input["aiSource"].(string)
							if aiSrc == "deterministic_fallback" || strings.Contains(s.RawOutput, "fallback ke template deterministik") {
								s.IsFallback = true
							}
						}
						steps = append(steps, s)
					}
				}
				rows.Close()
			}
		}

		var channels []delivery.ChannelState
		if deps.Delivery != nil {
			channels, _ = deps.Delivery.ListChannelStates(r.Context(), runID)
		}

		var approvalObj any
		var aprDecidedAt *time.Time
		effectiveReadyAt := detail.ApprovalReadyAt
		if deps.Approvals != nil {
			var aprID string
			if runPool.QueryRow(r.Context(), `SELECT id FROM approvals WHERE job_id = $1 ORDER BY created_at DESC LIMIT 1`, runID).Scan(&aprID) == nil {
				if apr, aprErr := deps.Approvals.Get(r.Context(), aprID); aprErr == nil && apr != nil {
					if effectiveReadyAt == nil && !apr.CreatedAt.IsZero() {
						t := apr.CreatedAt
						effectiveReadyAt = &t
						detail.ApprovalReadyAt = &t
					}
					aprDecidedAt = apr.DecidedAt
					apr.Data = nil
					approvalObj = apr
				}
			}
		}

		d := db.ComputeRunDurations(&detail.CreatedAt, effectiveReadyAt, aprDecidedAt, detail.CompletedAt)
		detail.ToApprovalMS = d.ToApprovalMS
		detail.TotalDurationMS = d.TotalDurationMS
		detail.ReviewWaitMS = d.ReviewWaitMS
		detail.DeliveryMS = d.DeliveryMS

		var failsafeState any
		if deps.Worker != nil {
			failsafeState = deps.Worker.GetFailsafeState(r.Context())
		}

		writeJSON(w, http.StatusOK, map[string]any{
			"run":              detail,
			"steps":            steps,
			"deliveryChannels": channels,
			"approval":         approvalObj,
			"failsafe":         failsafeState,
		})
	}
}

func handleRunStepDetail(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) {
			return
		}
		runID := chi.URLParam(r, "id")
		_, runPool, found := deps.router().FindWorkspaceForID(r.Context(), "pipeline_runs", "id", runID, r.URL.Query().Get("workspace"))
		if !found || runPool == nil {
			writeError(w, &auth.APIError{Status: http.StatusNotFound, Message: "Pipeline run tidak ditemukan"})
			return
		}
		stepID, err := strconv.ParseInt(chi.URLParam(r, "stepId"), 10, 64)
		if err != nil || stepID <= 0 {
			writeError(w, &auth.APIError{Status: http.StatusBadRequest, Message: "stepId tidak valid"})
			return
		}
		var out struct {
			ID           int64          `json:"id"`
			StepKey      string         `json:"stepKey"`
			Attempt      int            `json:"attempt"`
			Status       string         `json:"status"`
			DurationMS   int64          `json:"durationMs"`
			GPUUsed      string         `json:"gpuUsed,omitempty"`
			ModelUsed    string         `json:"modelUsed,omitempty"`
			TokensPerSec *float64       `json:"tokensPerSec,omitempty"`
			Input        map[string]any `json:"input,omitempty"`
			PromptSent   string         `json:"promptSent,omitempty"`
			RawOutput    string         `json:"rawOutput,omitempty"`
			RawAlert     string         `json:"rawAlert,omitempty"`
			HasInput     bool           `json:"hasInput,omitempty"`
			HasPrompt    bool           `json:"hasPrompt,omitempty"`
			HasOutput    bool           `json:"hasOutput,omitempty"`
			ErrorMessage string         `json:"errorMessage,omitempty"`
			CreatedAt    time.Time      `json:"createdAt"`
		}
		var inRaw []byte
		err = runPool.QueryRow(r.Context(), `
			SELECT id, step_key, attempt, status, duration_ms, COALESCE(gpu_used,''),
			       COALESCE(model_used,''), tokens_per_sec, input_redacted_json,
			       COALESCE(prompt_sent,''), COALESCE(raw_output,''), COALESCE(error_message,''), created_at
			FROM pipeline_step_logs
			WHERE run_id = $1 AND id = $2`, runID, stepID).Scan(
			&out.ID, &out.StepKey, &out.Attempt, &out.Status, &out.DurationMS, &out.GPUUsed,
			&out.ModelUsed, &out.TokensPerSec, &inRaw, &out.PromptSent, &out.RawOutput,
			&out.ErrorMessage, &out.CreatedAt,
		)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeError(w, &auth.APIError{Status: http.StatusNotFound, Message: "Step log tidak ditemukan"})
				return
			}
			writeError(w, err)
			return
		}
		if len(inRaw) > 0 {
			_ = json.Unmarshal(inRaw, &out.Input)
			out.HasInput = len(out.Input) > 0
		}
		out.HasPrompt = strings.TrimSpace(out.PromptSent) != ""
		out.HasOutput = strings.TrimSpace(out.RawOutput) != ""
		if out.StepKey == "parse_alert" {
			_ = runPool.QueryRow(r.Context(), `SELECT COALESCE(raw_alert,'') FROM pipeline_runs WHERE id = $1`, runID).Scan(&out.RawAlert)
		}
		writeJSON(w, http.StatusOK, out)
	}
}

func handleRunRetryStep(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) || deps.Worker == nil {
			return
		}
		runID := chi.URLParam(r, "id")
		var body struct {
			StepKey              string                             `json:"stepKey"`
			Force                bool                               `json:"force"`
			ResumeQueue          *bool                              `json:"resumeQueue"`
			RestartFromBeginning bool                               `json:"restartFromBeginning"`
			OverrideRawAlert     string                             `json:"overrideRawAlert"`
			OverridePrompt       string                             `json:"overridePrompt"`
			OverrideIRISCaseID   string                             `json:"overrideIrisCaseId"`
			OverrideStageConfig  *pipeline.RetryStageConfigOverride `json:"overrideStageConfig"`
		}
		_ = decodeJSON(w, r, &body, defaultMaxBodyBytes)

		user := auth.UserFromContext(r.Context())
		var actorID, actorName string
		if user != nil {
			actorID = user.ID
			actorName = user.DisplayName
		}
		if strings.HasPrefix(body.StepKey, "delivery_") && deps.Delivery != nil {
			channel := strings.TrimPrefix(body.StepKey, "delivery_")
			res, err := deps.Delivery.RetryChannelWithOptions(r.Context(), runID, channel, body.Force)
			if err != nil {
				if errors.Is(err, delivery.ErrAlreadySent) {
					writeError(w, &auth.APIError{Status: http.StatusConflict, Message: err.Error()})
					return
				}
				writeError(w, err)
				return
			}
			if deps.Audit != nil {
				_ = deps.Audit.Record(r.Context(), audit.Entry{
					ActorID: actorID, ActorName: actorName,
					Action: "run.step_retried", ResourceType: "pipeline_run", ResourceID: runID,
					After: map[string]any{"stepKey": body.StepKey, "status": res.Status}, IPAddress: clientIP(r, deps.Config.TrustProxy),
				})
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "channel": res})
			return
		}

		res, err := deps.Worker.RetryFromFailedStep(r.Context(), runID, pipeline.RetryStepOptions{
			StepKey:              body.StepKey,
			ActorName:            actorName,
			ResumeQueue:          body.ResumeQueue,
			RestartFromBeginning: body.RestartFromBeginning,
			OverrideRawAlert:     body.OverrideRawAlert,
			OverridePrompt:       body.OverridePrompt,
			OverrideIRISCaseID:   body.OverrideIRISCaseID,
			OverrideStageConfig:  body.OverrideStageConfig,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeError(w, &auth.APIError{Status: http.StatusNotFound, Message: "Pipeline run tidak ditemukan"})
				return
			}
			writeError(w, err)
			return
		}
		if deps.Audit != nil {
			_ = deps.Audit.Record(r.Context(), audit.Entry{
				ActorID: actorID, ActorName: actorName,
				Action: "run.step_retried", ResourceType: "pipeline_run", ResourceID: runID,
				After: map[string]any{
					"retriedStep":     res.RetriedStep,
					"resumedDirectly": res.ResumedDirectly,
					"queueResumed":    res.QueueResumed,
					"status":          res.Status,
				},
				IPAddress: clientIP(r, deps.Config.TrustProxy),
			})
		}
		if deps.Console != nil {
			deps.Console.Log("info", "pipeline", "Retried pipeline run "+runID, map[string]any{
				"step":            res.RetriedStep,
				"resumedDirectly": res.ResumedDirectly,
				"queueResumed":    res.QueueResumed,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": res})
	}
}

func handleHealthMatrix(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if deps.HealthChecker == nil {
			writeError(w, &auth.APIError{Status: http.StatusServiceUnavailable, Message: "Health checker belum aktif"})
			return
		}
		report := deps.HealthChecker.CheckAll(r.Context())
		if deps.Console != nil {
			deps.Console.Log("info", "health", "Health Matrix probe completed", map[string]any{"overall": report.Overall, "services": len(report.Services)})
		}
		writeJSON(w, http.StatusOK, report)
	}
}

func handleConsoleRecent(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if deps.Console == nil {
			writeJSON(w, http.StatusOK, map[string]any{"items": []any{}})
			return
		}
		q := r.URL.Query()
		limit, _ := strconv.Atoi(q.Get("limit"))
		items := deps.Console.Recent(limit, q.Get("level"), q.Get("component"))
		writeJSON(w, http.StatusOK, map[string]any{"items": items, "count": len(items)})
	}
}

func handleRetentionPrune(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) || deps.Pruner == nil {
			return
		}
		var body struct {
			Days int `json:"days"`
		}
		_ = decodeJSON(w, r, &body, defaultMaxBodyBytes)
		res, err := deps.Pruner.RunOnce(r.Context(), body.Days)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": res})
	}
}
