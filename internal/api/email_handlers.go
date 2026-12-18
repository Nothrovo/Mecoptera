package api

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/HETSHI-PLAY/diptera/internal/audit"
	"github.com/HETSHI-PLAY/diptera/internal/auth"
	"github.com/HETSHI-PLAY/diptera/internal/db"
	"github.com/HETSHI-PLAY/diptera/internal/delivery"
	"github.com/go-chi/chi/v5"
)

func toManualEmailDoc(source, id string, doc reportDocumentPayload) delivery.ManualEmailDoc {
	return delivery.ManualEmailDoc{
		SourceType:     strings.ToLower(strings.TrimSpace(source)),
		SourceID:       strings.TrimSpace(id),
		RunID:          doc.RunID,
		SourceEngine:   doc.SourceEngine,
		Workspace:      doc.Workspace,
		IRISCaseID:     doc.IRISCaseID,
		TicketNumber:   doc.TicketNumber,
		CaseName:       doc.Title,
		CaseTenant:     doc.Tenant,
		Severity:       doc.Severity,
		Classification: doc.Classification,
		Status:         doc.Status,
		ApprovalStatus: doc.ApprovalStatus,
		Markdown:       doc.Markdown,
	}
}

func handleEmailRecipients(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) || deps.Delivery == nil {
			return
		}
		q := r.URL.Query()
		ws := db.NormalizeWorkspace(q.Get("workspace"))
		tenant := strings.TrimSpace(q.Get("tenant"))
		irisID := strings.TrimSpace(q.Get("irisCaseId"))
		emails, source, smtpConfigured := deps.Delivery.ResolveTenantDefaultEmails(r.Context(), ws, tenant, irisID, deps.IsSandbox())
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":             true,
			"workspace":      ws,
			"tenant":         tenant,
			"defaultEmails":  emails,
			"source":         source,
			"smtpConfigured": smtpConfigured,
		})
	}
}

func handleEmailPreview(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) || deps.Delivery == nil {
			return
		}
		var req delivery.ManualEmailRequest
		if err := decodeJSON(w, r, &req, defaultMaxBodyBytes); err != nil {
			writeError(w, err)
			return
		}
		doc, apiErr := loadReportDocument(r.Context(), deps, req.SourceType, req.SourceID)
		if apiErr != nil {
			writeError(w, apiErr)
			return
		}
		prev, err := deps.Delivery.PreviewManualEmail(r.Context(), req, toManualEmailDoc(req.SourceType, req.SourceID, doc))
		if err != nil {
			writeError(w, &auth.APIError{Status: http.StatusBadRequest, Message: err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"preview": prev,
		})
	}
}

func handleEmailSend(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) || deps.Delivery == nil {
			return
		}
		user := auth.UserFromContext(r.Context())
		var req delivery.ManualEmailRequest
		if err := decodeJSON(w, r, &req, defaultMaxBodyBytes); err != nil {
			writeError(w, err)
			return
		}
		req.SentByUserID = user.ID
		req.SentByName = user.DisplayName

		doc, apiErr := loadReportDocument(r.Context(), deps, req.SourceType, req.SourceID)
		if apiErr != nil {
			writeError(w, apiErr)
			return
		}

		dispatch, err := deps.Delivery.SendManualEmail(r.Context(), req, toManualEmailDoc(req.SourceType, req.SourceID, doc))
		if err != nil && dispatch.ID == "" {
			writeError(w, &auth.APIError{Status: http.StatusBadRequest, Message: err.Error()})
			return
		}

		if deps.Audit != nil {
			action := "manual_email.sent"
			if err != nil || dispatch.Status == "failed" {
				action = "manual_email.failed"
			}
			_ = deps.Audit.Record(r.Context(), audit.Entry{
				ActorID:      user.ID,
				ActorName:    user.DisplayName,
				Action:       action,
				ResourceType: "manual_email",
				ResourceID:   dispatch.ID,
				After: map[string]any{
					"sourceType":    dispatch.SourceType,
					"sourceId":      dispatch.SourceID,
					"ticketNumber":  dispatch.TicketNumber,
					"caseTenant":    dispatch.CaseTenant,
					"targetTenant":  dispatch.TargetTenant,
					"recipientMode": dispatch.RecipientMode,
					"toEmails":      dispatch.ToEmails,
					"ccEmails":      dispatch.CCEmails,
					"status":        dispatch.Status,
				},
				IPAddress: clientIP(r, deps.Config.TrustProxy),
			})
		}
		if deps.SSE != nil {
			deps.SSE.Publish("manual_email.updated", map[string]any{
				"id":           dispatch.ID,
				"workspace":    dispatch.Workspace,
				"status":       dispatch.Status,
				"targetTenant": dispatch.TargetTenant,
			})
		}

		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{
				"ok":       false,
				"error":    err.Error(),
				"message":  err.Error(),
				"dispatch": dispatch,
			})
			return
		}

		writeJSON(w, http.StatusOK, map[string]any{
			"ok":       true,
			"dispatch": dispatch,
		})
	}
}

func handleEmailHistory(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) || deps.Delivery == nil {
			return
		}
		q := r.URL.Query()
		limit, _ := strconv.Atoi(q.Get("limit"))
		offset, _ := strconv.Atoi(q.Get("offset"))
		if limit <= 0 {
			limit = 10
		}
		if offset < 0 {
			offset = 0
		}
		res, err := deps.Delivery.ListManualEmails(r.Context(), q.Get("workspace"), q.Get("q"), limit, offset)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":     true,
			"items":  res.Items,
			"total":  res.Total,
			"limit":  res.Limit,
			"offset": res.Offset,
		})
	}
}

func handleEmailHistoryRetry(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) || deps.Delivery == nil {
			return
		}
		user := auth.UserFromContext(r.Context())
		id := chi.URLParam(r, "id")
		existing, err := deps.Delivery.GetManualEmail(r.Context(), id)
		if err != nil {
			writeError(w, err)
			return
		}
		if existing == nil {
			writeError(w, &auth.APIError{Status: http.StatusNotFound, Message: "Riwayat pengiriman email tidak ditemukan"})
			return
		}
		if existing.Status != "failed" {
			writeError(w, &auth.APIError{Status: http.StatusConflict, Message: "Hanya pengiriman berstatus failed yang dapat dikirim ulang"})
			return
		}
		doc, apiErr := loadReportDocument(r.Context(), deps, existing.SourceType, existing.SourceID)
		if apiErr != nil {
			writeError(w, apiErr)
			return
		}

		updated, retryErr := deps.Delivery.RetryManualEmail(r.Context(), id, toManualEmailDoc(existing.SourceType, existing.SourceID, doc))
		if deps.Audit != nil {
			_ = deps.Audit.Record(r.Context(), audit.Entry{
				ActorID:      user.ID,
				ActorName:    user.DisplayName,
				Action:       "manual_email.retried",
				ResourceType: "manual_email",
				ResourceID:   id,
				After: map[string]any{
					"status":       updated.Status,
					"targetTenant": updated.TargetTenant,
					"toEmails":     updated.ToEmails,
					"ccEmails":     updated.CCEmails,
				},
				IPAddress: clientIP(r, deps.Config.TrustProxy),
			})
		}
		if deps.SSE != nil {
			deps.SSE.Publish("manual_email.updated", map[string]any{
				"id":        updated.ID,
				"workspace": updated.Workspace,
				"status":    updated.Status,
			})
		}
		if retryErr != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{
				"ok":       false,
				"error":    retryErr.Error(),
				"message":  retryErr.Error(),
				"dispatch": updated,
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":       true,
			"dispatch": updated,
		})
	}
}
