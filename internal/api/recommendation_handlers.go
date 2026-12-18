package api

import (
	"net/http"
	"strings"

	"github.com/HETSHI-PLAY/diptera/internal/audit"
	"github.com/HETSHI-PLAY/diptera/internal/auth"
	"github.com/HETSHI-PLAY/diptera/internal/db"
	"github.com/go-chi/chi/v5"
)

type recommendationPayload struct {
	Title        string   `json:"title"`
	Category     string   `json:"category"`
	Content      string   `json:"content"`
	Tags         []string `json:"tags"`
	AlertTypes   []string `json:"alertTypes"`
	SeverityHint string   `json:"severityHint"`
}

func handleRecommendationsList(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) {
			return
		}
		q := r.URL.Query()
		cp := deps.router().Core()
		items, categories, err := db.ListRecommendations(r.Context(), cp, q.Get("q"), q.Get("category"), q.Get("severity"))
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         true,
			"items":      items,
			"categories": categories,
		})
	}
}

func handleRecommendationsCreate(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) {
			return
		}
		user := auth.UserFromContext(r.Context())
		var body recommendationPayload
		if err := decodeJSON(w, r, &body, defaultMaxBodyBytes); err != nil {
			writeError(w, err)
			return
		}
		if strings.TrimSpace(body.Title) == "" || strings.TrimSpace(body.Content) == "" {
			writeError(w, &auth.APIError{Status: http.StatusBadRequest, Message: "Judul dan isi saran wajib diisi"})
			return
		}
		actorName := "analyst"
		actorID := ""
		if user != nil {
			actorName = strings.TrimSpace(user.DisplayName)
			if actorName == "" {
				actorName = user.Username
			}
			actorID = user.ID
		}
		cp := deps.router().Core()
		created, err := db.CreateRecommendation(r.Context(), cp, db.RecommendationItem{
			Title:        body.Title,
			Category:     body.Category,
			Content:      body.Content,
			Tags:         body.Tags,
			AlertTypes:   body.AlertTypes,
			SeverityHint: body.SeverityHint,
			CreatedBy:    actorName,
		})
		if err != nil {
			writeError(w, err)
			return
		}
		if deps.Audit != nil {
			_ = deps.Audit.Record(r.Context(), audit.Entry{
				ActorID:      actorID,
				ActorName:    actorName,
				Action:       "recommendation.created",
				ResourceType: "recommendation",
				ResourceID:   created.ID,
				After:        map[string]any{"title": created.Title, "category": created.Category},
				IPAddress:    clientIP(r, deps.Config.TrustProxy),
			})
		}
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "item": created})
	}
}

func handleRecommendationsUpdate(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) {
			return
		}
		user := auth.UserFromContext(r.Context())
		id := strings.TrimSpace(chi.URLParam(r, "id"))
		if id == "" {
			writeError(w, &auth.APIError{Status: http.StatusBadRequest, Message: "ID saran kosong"})
			return
		}
		var body recommendationPayload
		if err := decodeJSON(w, r, &body, defaultMaxBodyBytes); err != nil {
			writeError(w, err)
			return
		}
		if strings.TrimSpace(body.Title) == "" || strings.TrimSpace(body.Content) == "" {
			writeError(w, &auth.APIError{Status: http.StatusBadRequest, Message: "Judul dan isi saran wajib diisi"})
			return
		}
		cp := deps.router().Core()
		prev, _ := db.GetRecommendation(r.Context(), cp, id)
		updated, err := db.UpdateRecommendation(r.Context(), cp, id, db.RecommendationItem{
			Title:        body.Title,
			Category:     body.Category,
			Content:      body.Content,
			Tags:         body.Tags,
			AlertTypes:   body.AlertTypes,
			SeverityHint: body.SeverityHint,
		})
		if err != nil {
			writeError(w, err)
			return
		}
		if updated == nil {
			writeError(w, &auth.APIError{Status: http.StatusNotFound, Message: "Saran tidak ditemukan"})
			return
		}
		if deps.Audit != nil && user != nil {
			beforeMap := map[string]any{}
			if prev != nil {
				beforeMap = map[string]any{"title": prev.Title, "category": prev.Category}
			}
			_ = deps.Audit.Record(r.Context(), audit.Entry{
				ActorID:      user.ID,
				ActorName:    user.DisplayName,
				Action:       "recommendation.updated",
				ResourceType: "recommendation",
				ResourceID:   id,
				Before:       beforeMap,
				After:        map[string]any{"title": updated.Title, "category": updated.Category},
				IPAddress:    clientIP(r, deps.Config.TrustProxy),
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "item": updated})
	}
}

func handleRecommendationsDelete(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) {
			return
		}
		user := auth.UserFromContext(r.Context())
		id := strings.TrimSpace(chi.URLParam(r, "id"))
		if id == "" {
			writeError(w, &auth.APIError{Status: http.StatusBadRequest, Message: "ID saran kosong"})
			return
		}
		cp := deps.router().Core()
		prev, _ := db.GetRecommendation(r.Context(), cp, id)
		deleted, err := db.DeleteRecommendation(r.Context(), cp, id)
		if err != nil {
			writeError(w, err)
			return
		}
		if !deleted {
			writeError(w, &auth.APIError{Status: http.StatusNotFound, Message: "Saran tidak ditemukan"})
			return
		}
		if deps.Audit != nil && user != nil {
			beforeMap := map[string]any{}
			if prev != nil {
				beforeMap = map[string]any{"title": prev.Title, "category": prev.Category}
			}
			_ = deps.Audit.Record(r.Context(), audit.Entry{
				ActorID:      user.ID,
				ActorName:    user.DisplayName,
				Action:       "recommendation.deleted",
				ResourceType: "recommendation",
				ResourceID:   id,
				Before:       beforeMap,
				IPAddress:    clientIP(r, deps.Config.TrustProxy),
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	}
}

func handleRecommendationsSuggest(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) {
			return
		}
		var body struct {
			ApprovalID      string `json:"approvalId"`
			CaseName        string `json:"caseName"`
			RuleDescription string `json:"ruleDescription"`
			RuleGroup       string `json:"ruleGroup"`
			Severity        string `json:"severity"`
			Markdown        string `json:"markdown"`
		}
		if err := decodeJSON(w, r, &body, batchMaxBodyBytes); err != nil {
			writeError(w, err)
			return
		}

		caseName := strings.TrimSpace(body.CaseName)
		ruleDesc := strings.TrimSpace(body.RuleDescription)
		ruleGroup := strings.TrimSpace(body.RuleGroup)
		severity := strings.TrimSpace(body.Severity)
		markdown := strings.TrimSpace(body.Markdown)

		if aid := strings.TrimSpace(body.ApprovalID); aid != "" && deps.Approvals != nil {
			if item, err := deps.Approvals.Get(r.Context(), aid); err == nil && item != nil {
				if caseName == "" {
					caseName = item.CaseName
				}
				if severity == "" {
					severity = item.Severity
				}
				if markdown == "" {
					if md, ok := item.Data["reportMarkdown"].(string); ok {
						markdown = md
					} else if md, ok := item.Data["markdown"].(string); ok {
						markdown = md
					}
				}
				if parsed, ok := item.Data["parsedContext"].(map[string]any); ok {
					if ruleDesc == "" {
						if v, ok := parsed["ruleDescription"].(string); ok {
							ruleDesc = v
						}
					}
					if ruleGroup == "" {
						if v, ok := parsed["ruleGroup"].(string); ok {
							ruleGroup = v
						}
					}
				}
			}
		}

		cp := deps.router().Core()
		all, categories, err := db.ListRecommendations(r.Context(), cp, "", "", "")
		if err != nil {
			writeError(w, err)
			return
		}
		suggested := db.SuggestRecommendations(all, caseName, ruleDesc, ruleGroup, severity, markdown)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         true,
			"suggested":  suggested,
			"all":        all,
			"categories": categories,
		})
	}
}

func handleRecommendationsUse(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) {
			return
		}
		var body struct {
			IDs []string `json:"ids"`
		}
		if err := decodeJSON(w, r, &body, defaultMaxBodyBytes); err != nil {
			writeError(w, err)
			return
		}
		cp := deps.router().Core()
		if err := db.IncrementRecommendationUsage(r.Context(), cp, body.IDs); err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	}
}
