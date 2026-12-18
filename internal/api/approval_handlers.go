package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/HETSHI-PLAY/diptera/internal/approval"
	"github.com/HETSHI-PLAY/diptera/internal/audit"
	"github.com/HETSHI-PLAY/diptera/internal/auth"
	"github.com/HETSHI-PLAY/diptera/internal/delivery"
	"github.com/go-chi/chi/v5"
)

func handleApprovalsList(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) || deps.Approvals == nil {
			return
		}
		user := auth.UserFromContext(r.Context())
		q := r.URL.Query()
		limit, _ := strconv.Atoi(q.Get("limit"))
		offset, _ := strconv.Atoi(q.Get("offset"))
		if limit <= 0 {
			limit = 10
		}
		if offset < 0 {
			offset = 0
		}
		summary := q.Get("summary") == "1" || strings.EqualFold(q.Get("summary"), "true")
		filter := approval.ApprovalListFilter{
			Workspace:      q.Get("workspace"),
			Status:         q.Get("status"),
			Query:          q.Get("q"),
			Tenant:         q.Get("tenant"),
			Severity:       q.Get("severity"),
			Classification: q.Get("classification"),
			Creator:        q.Get("creator"),
			From:           q.Get("from"),
			To:             q.Get("to"),
			SortBy:         q.Get("sortBy"),
			SortDir:        q.Get("sortDir"),
			Limit:          limit,
			Offset:         offset,
			SummaryOnly:    summary,
		}
		if user != nil {
			filter.CurrentUserID = user.ID
			filter.CurrentUsername = user.Username
			filter.CurrentDisplayName = user.DisplayName
		}
		res, err := deps.Approvals.ListFiltered(r.Context(), filter)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
}

func handleApprovalGet(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) || deps.Approvals == nil {
			return
		}
		item, err := deps.Approvals.Get(r.Context(), chi.URLParam(r, "id"))
		if err != nil {
			writeError(w, err)
			return
		}
		if item == nil {
			writeError(w, &auth.APIError{Status: http.StatusNotFound, Message: "Approval tidak ditemukan"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "approval": item})
	}
}

func handleApprovalUpdateInline(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) || deps.Approvals == nil {
			return
		}
		user := auth.UserFromContext(r.Context())
		var body approval.InlineUpdateInput
		if err := decodeJSON(w, r, &body, batchMaxBodyBytes); err != nil {
			writeError(w, err)
			return
		}
		updated, err := deps.Approvals.UpdateInline(r.Context(), chi.URLParam(r, "id"), body, user.ID, user.DisplayName, clientIP(r, deps.Config.TrustProxy))
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "approval": updated})
	}
}

func handleApprovalClassificationSync(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) || deps.Approvals == nil {
			return
		}
		user := auth.UserFromContext(r.Context())
		var body struct {
			Classification string `json:"classification"`
			Severity       string `json:"severity"`
		}
		if err := decodeJSON(w, r, &body, defaultMaxBodyBytes); err != nil {
			writeError(w, err)
			return
		}
		in := approval.InlineUpdateInput{}
		if strings.TrimSpace(body.Classification) != "" {
			in.Classification = &body.Classification
		}
		if strings.TrimSpace(body.Severity) != "" {
			in.Severity = &body.Severity
		}
		updated, err := deps.Approvals.UpdateInline(r.Context(), chi.URLParam(r, "id"), in, user.ID, user.DisplayName, clientIP(r, deps.Config.TrustProxy))
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "approval": updated})
	}
}

func handleApprovalDecide(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) || deps.Approvals == nil {
			return
		}
		user := auth.UserFromContext(r.Context())
		id := chi.URLParam(r, "id")
		var body approval.DecideInput
		if err := decodeJSON(w, r, &body, defaultMaxBodyBytes); err != nil {
			writeError(w, err)
			return
		}

		// Cross-app approval forwarding: cases created by Diptera (n8n) must be resumed via Diptera.
		if r.Header.Get("X-Peer-Proxy") == "" && strings.TrimSpace(deps.Config.DipteraPeerURL) != "" {
			if cur, getErr := deps.Approvals.Get(r.Context(), id); getErr == nil && cur != nil && strings.EqualFold(cur.SourceEngine, "diptera") {
				dec := strings.ToLower(strings.TrimSpace(body.Decision))
				if body.ReviseWithAI || dec == "revise" {
					writeError(w, &auth.APIError{Status: http.StatusBadRequest, Message: "Revisi AI otomatis hanya tersedia untuk case yang diproses dari Mecoptera"})
					return
				}
				mapped := ""
				switch dec {
				case "approve", "approved":
					mapped = "approve"
				case "reject", "rejected", "denied":
					mapped = "deny"
				default:
					writeError(w, &auth.APIError{Status: http.StatusBadRequest, Message: "Decision harus approve atau reject"})
					return
				}
				updated, fwdErr := forwardApprovalDecisionToDiptera(r.Context(), deps, r, id, mapped, body.Reason)
				if fwdErr != nil {
					writeError(w, fwdErr)
					return
				}
				if deps.SSE != nil && updated != nil {
					deps.SSE.Publish("approval.decided", map[string]any{
						"approvalId": updated.ID,
						"decision":   updated.Status,
						"status":     updated.Status,
						"runId":      updated.JobID,
						"irisCaseId": updated.IRISCaseID,
						"workspace":  updated.Workspace,
						"decidedBy":  user.DisplayName,
						"proxiedTo":  "diptera",
					})
				}
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "approval": updated, "proxiedTo": "diptera"})
				return
			}
		}

		res, err := deps.Approvals.Decide(r.Context(), id, body, user.ID, user.DisplayName, clientIP(r, deps.Config.TrustProxy))
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "approval": res})
	}
}

func handleApprovalCheckDeadlines(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) || deps.DeadlineSched == nil {
			return
		}
		res, err := deps.DeadlineSched.ProcessExpiredApprovals(r.Context(), time.Now())
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": res})
	}
}

func handleApprovalDelete(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) || deps.Approvals == nil {
			return
		}
		user := auth.UserFromContext(r.Context())
		id := chi.URLParam(r, "id")
		var body struct {
			ConfirmPhrase string `json:"confirmPhrase"`
		}
		_ = decodeJSON(w, r, &body, defaultMaxBodyBytes)
		if strings.TrimSpace(body.ConfirmPhrase) == "" {
			body.ConfirmPhrase = r.URL.Query().Get("confirmPhrase")
		}
		if r.Header.Get("X-Peer-Proxy") == "" && strings.TrimSpace(deps.Config.DipteraPeerURL) != "" {
			if cur, getErr := deps.Approvals.Get(r.Context(), id); getErr == nil && cur != nil && strings.EqualFold(cur.SourceEngine, "diptera") {
				if strings.TrimSpace(body.ConfirmPhrase) != "HAPUS CASE" {
					writeError(w, &auth.APIError{Status: http.StatusBadRequest, Message: `Frasa konfirmasi harus persis "HAPUS CASE"`})
					return
				}
				if _, fwdErr := forwardApprovalDecisionToDiptera(r.Context(), deps, r, id, "delete", "Dihapus melalui Mecoptera"); fwdErr != nil {
					writeError(w, fwdErr)
					return
				}
				if deps.SSE != nil {
					deps.SSE.Publish("approval.deleted", map[string]any{"approvalId": id, "runId": cur.JobID, "irisCaseId": cur.IRISCaseID, "proxiedTo": "diptera"})
				}
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "proxiedTo": "diptera"})
				return
			}
		}
		res, err := deps.Approvals.DeleteCase(r.Context(), id, body.ConfirmPhrase, user.ID, user.DisplayName, clientIP(r, deps.Config.TrustProxy))
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
}

func handleApprovalCancel(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) || deps.Approvals == nil {
			return
		}
		user := auth.UserFromContext(r.Context())
		id := chi.URLParam(r, "id")
		var body struct {
			ConfirmPhrase string `json:"confirmPhrase"`
		}
		_ = decodeJSON(w, r, &body, defaultMaxBodyBytes)
		if strings.TrimSpace(body.ConfirmPhrase) == "" {
			body.ConfirmPhrase = r.URL.Query().Get("confirmPhrase")
		}
		if r.Header.Get("X-Peer-Proxy") == "" && strings.TrimSpace(deps.Config.DipteraPeerURL) != "" {
			if cur, getErr := deps.Approvals.Get(r.Context(), id); getErr == nil && cur != nil && strings.EqualFold(cur.SourceEngine, "diptera") {
				if strings.TrimSpace(body.ConfirmPhrase) != "CANCEL CASE" {
					writeError(w, &auth.APIError{Status: http.StatusBadRequest, Message: `Frasa konfirmasi harus persis "CANCEL CASE"`})
					return
				}
				if _, fwdErr := forwardApprovalDecisionToDiptera(r.Context(), deps, r, id, "cancel", "Dibatalkan melalui Mecoptera"); fwdErr != nil {
					writeError(w, fwdErr)
					return
				}
				if deps.SSE != nil {
					deps.SSE.Publish("approval.decided", map[string]any{
						"approvalId": id, "decision": "cancelled", "status": "cancelled",
						"runId": cur.JobID, "irisCaseId": cur.IRISCaseID, "workspace": cur.Workspace, "proxiedTo": "diptera",
					})
				}
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": "cancelled", "irisPreserved": true, "deliverySkipped": true, "proxiedTo": "diptera"})
				return
			}
		}
		res, err := deps.Approvals.CancelCase(r.Context(), id, body.ConfirmPhrase, user.ID, user.DisplayName, clientIP(r, deps.Config.TrustProxy))
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
}

func forwardApprovalDecisionToDiptera(ctx context.Context, deps Dependencies, origReq *http.Request, id, decision, reason string) (*approval.ApprovalItem, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(deps.Config.DipteraPeerURL), "/")
	if baseURL == "" {
		return nil, &auth.APIError{Status: http.StatusBadGateway, Message: "DIPTERA_PEER_URL belum dikonfigurasi"}
	}
	payloadBytes, _ := json.Marshal(map[string]any{
		"decision": decision,
		"reason":   strings.TrimSpace(reason),
	})
	targetURL := fmt.Sprintf("%s/api/approvals/%s/decide", baseURL, url.PathEscape(id))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(payloadBytes))
	if err != nil {
		return nil, &auth.APIError{Status: http.StatusBadGateway, Message: "Gagal membuat request peer Diptera: " + err.Error()}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Peer-Proxy", "mecoptera")
	if deps.Config.PeerInternalSecret != "" {
		req.Header.Set("X-Peer-Secret", deps.Config.PeerInternalSecret)
	}
	if cookie := origReq.Header.Get("Cookie"); cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	if authz := origReq.Header.Get("Authorization"); authz != "" {
		req.Header.Set("Authorization", authz)
	}

	client := &http.Client{Timeout: 25 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, &auth.APIError{Status: http.StatusBadGateway, Message: "Gagal menghubungi Diptera untuk approval case ini: " + err.Error()}
	}
	defer resp.Body.Close()
	rawBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errObj struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(rawBody, &errObj)
		msg := strings.TrimSpace(errObj.Error)
		if msg == "" {
			msg = strings.TrimSpace(errObj.Message)
		}
		if msg == "" {
			msg = strings.TrimSpace(string(rawBody))
		}
		if msg == "" {
			msg = resp.Status
		}
		return nil, &auth.APIError{Status: resp.StatusCode, Message: "Diptera: " + msg}
	}

	if deps.Approvals == nil {
		return nil, nil
	}
	refreshed, getErr := deps.Approvals.Get(ctx, id)
	if getErr != nil {
		return nil, nil
	}
	return refreshed, nil
}

func handleApprovalReopen(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) || deps.Approvals == nil {
			return
		}
		user := auth.UserFromContext(r.Context())
		var body struct {
			Reason string `json:"reason"`
		}
		_ = decodeJSON(w, r, &body, defaultMaxBodyBytes)
		updated, meta, err := deps.Approvals.ReopenCase(r.Context(), chi.URLParam(r, "id"), body.Reason, user.ID, user.DisplayName, clientIP(r, deps.Config.TrustProxy))
		if err != nil {
			writeError(w, err)
			return
		}
		resp := map[string]any{
			"ok":       true,
			"approval": updated,
		}
		for k, v := range meta {
			resp[k] = v
		}
		writeJSON(w, http.StatusOK, resp)
	}
}

func handleApprovalPurge(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) || deps.Approvals == nil {
			return
		}
		user := auth.UserFromContext(r.Context())
		var body struct {
			Workspace     string `json:"workspace"`
			Status        string `json:"status"`
			ConfirmPhrase string `json:"confirmPhrase"`
		}
		if err := decodeJSON(w, r, &body, defaultMaxBodyBytes); err != nil {
			writeError(w, err)
			return
		}
		res, err := deps.Approvals.Purge(r.Context(), body.Workspace, body.Status, body.ConfirmPhrase, user.ID, user.DisplayName, clientIP(r, deps.Config.TrustProxy))
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": res})
	}
}

func handleRunDeliveryList(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) || deps.Delivery == nil {
			return
		}
		runID := chi.URLParam(r, "id")
		items, err := deps.Delivery.ListChannelStates(r.Context(), runID)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"runId": runID, "items": items})
	}
}

func handleRunDeliveryRetry(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) || deps.Delivery == nil {
			return
		}
		user := auth.UserFromContext(r.Context())
		runID := chi.URLParam(r, "id")
		channel := chi.URLParam(r, "channel")
		var body struct {
			Force bool `json:"force"`
		}
		_ = decodeJSON(w, r, &body, defaultMaxBodyBytes)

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
				ActorID:      user.ID,
				ActorName:    user.DisplayName,
				Action:       "delivery.channel_retried",
				ResourceType: "pipeline_run",
				ResourceID:   runID,
				After:        map[string]any{"channel": channel, "status": res.Status, "force": body.Force},
				IPAddress:    clientIP(r, deps.Config.TrustProxy),
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "channel": res})
	}
}

func handleRunDeliveryRetryAll(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) || deps.Delivery == nil {
			return
		}
		user := auth.UserFromContext(r.Context())
		runID := chi.URLParam(r, "id")
		var body struct {
			Force bool `json:"force"`
		}
		_ = decodeJSON(w, r, &body, defaultMaxBodyBytes)

		results, err := deps.Delivery.RetryAllChannels(r.Context(), runID, body.Force)
		if err != nil {
			writeError(w, err)
			return
		}
		if deps.Audit != nil {
			_ = deps.Audit.Record(r.Context(), audit.Entry{
				ActorID:      user.ID,
				ActorName:    user.DisplayName,
				Action:       "delivery.fanout_retried",
				ResourceType: "pipeline_run",
				ResourceID:   runID,
				After:        map[string]any{"force": body.Force, "channelsCount": len(results)},
				IPAddress:    clientIP(r, deps.Config.TrustProxy),
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "channels": results})
	}
}

func handleGoogleOAuthStatus(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if deps.GoogleOAuth == nil {
			writeJSON(w, http.StatusOK, delivery.GoogleOAuthStatus{})
			return
		}
		writeJSON(w, http.StatusOK, deps.GoogleOAuth.Status(r.Context()))
	}
}

func handleGoogleOAuthSaveConfig(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) || deps.GoogleOAuth == nil {
			return
		}
		user := auth.UserFromContext(r.Context())
		var body delivery.GoogleOAuthClientConfig
		if err := decodeJSON(w, r, &body, defaultMaxBodyBytes); err != nil {
			writeError(w, err)
			return
		}
		if err := deps.GoogleOAuth.SaveClientConfig(r.Context(), body, user.DisplayName); err != nil {
			writeError(w, &auth.APIError{Status: http.StatusBadRequest, Message: err.Error()})
			return
		}
		if deps.Audit != nil {
			_ = deps.Audit.Record(r.Context(), audit.Entry{
				ActorID:      user.ID,
				ActorName:    user.DisplayName,
				Action:       "integration.google_config_updated",
				ResourceType: "encrypted_secret",
				ResourceID:   "google_oauth_client",
				IPAddress:    clientIP(r, deps.Config.TrustProxy),
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": deps.GoogleOAuth.Status(r.Context())})
	}
}

func handleGoogleOAuthAuthURL(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if deps.GoogleOAuth == nil {
			writeError(w, &auth.APIError{Status: http.StatusServiceUnavailable, Message: "Google OAuth manager belum aktif"})
			return
		}
		u, err := deps.GoogleOAuth.BuildAuthURL(r.Context())
		if err != nil {
			writeError(w, &auth.APIError{Status: http.StatusBadRequest, Message: err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "url": u})
	}
}

func handleGoogleOAuthCallback(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if deps.GoogleOAuth == nil {
			writeError(w, &auth.APIError{Status: http.StatusServiceUnavailable, Message: "Google OAuth manager belum aktif"})
			return
		}
		q := r.URL.Query()
		if errStr := q.Get("error"); errStr != "" {
			writeError(w, &auth.APIError{Status: http.StatusBadRequest, Message: "Google OAuth ditolak: " + errStr})
			return
		}
		st, err := deps.GoogleOAuth.HandleCallback(r.Context(), q.Get("state"), q.Get("code"))
		if err != nil {
			writeError(w, &auth.APIError{Status: http.StatusBadRequest, Message: err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": st})
	}
}

func handleGoogleOAuthDisconnect(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) || deps.GoogleOAuth == nil {
			return
		}
		user := auth.UserFromContext(r.Context())
		if err := deps.GoogleOAuth.Disconnect(r.Context()); err != nil {
			writeError(w, err)
			return
		}
		if deps.Audit != nil {
			_ = deps.Audit.Record(r.Context(), audit.Entry{
				ActorID:      user.ID,
				ActorName:    user.DisplayName,
				Action:       "integration.google_disconnected",
				ResourceType: "encrypted_secret",
				ResourceID:   "google_oauth_tokens",
				IPAddress:    clientIP(r, deps.Config.TrustProxy),
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	}
}
