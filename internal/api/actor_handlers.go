package api

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/HETSHI-PLAY/diptera/internal/actor"
	"github.com/HETSHI-PLAY/diptera/internal/audit"
	"github.com/HETSHI-PLAY/diptera/internal/auth"
	"github.com/HETSHI-PLAY/diptera/internal/enrich"
)

func handleActorSearch(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) {
			return
		}
		q := r.URL.Query()
		limit, _ := strconv.Atoi(q.Get("limit"))
		ctx := r.Context()
		if ref := q.Get("refresh"); ref == "1" || strings.EqualFold(ref, "true") {
			ctx = enrich.WithForceRefresh(ctx, true)
		}
		neuropteraURL := deps.Config.NeuropteraURL
		if deps.Enricher != nil && deps.Enricher.IsPlecopteraConfigured(ctx) {
			neuropteraURL = ""
		}
		res, err := actor.SearchRouted(ctx, deps.router(), deps.Enricher, neuropteraURL, actor.SearchParams{
			Query:     q.Get("q"),
			Workspace: q.Get("workspace"),
			Tenant:    q.Get("tenant"),
			Limit:     limit,
		})
		if err != nil {
			writeError(w, &auth.APIError{Status: http.StatusBadRequest, Message: err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
}

func handleActorSearchBatch(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) {
			return
		}
		var in struct {
			Raw       string   `json:"raw"`
			Queries   []string `json:"queries"`
			Workspace string   `json:"workspace"`
			Tenant    string   `json:"tenant"`
		}
		if err := decodeJSON(w, r, &in, defaultMaxBodyBytes); err != nil {
			writeError(w, err)
			return
		}
		ctx := r.Context()
		neuropteraURL := deps.Config.NeuropteraURL
		if deps.Enricher != nil && deps.Enricher.IsPlecopteraConfigured(ctx) {
			neuropteraURL = ""
		}
		res, err := actor.SearchBatchRouted(ctx, deps.router(), deps.Enricher, neuropteraURL, actor.BatchSearchParams{
			Raw:       in.Raw,
			Queries:   in.Queries,
			Workspace: in.Workspace,
			Tenant:    in.Tenant,
		})
		if err != nil {
			writeError(w, &auth.APIError{Status: http.StatusBadRequest, Message: err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
}

func handleActorBackfill(deps Dependencies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireDB(deps, w) {
			return
		}
		res, err := actor.BackfillFromHistoryRouted(r.Context(), deps.router())
		if err != nil {
			writeError(w, err)
			return
		}
		user := auth.UserFromContext(r.Context())
		if deps.Audit != nil {
			_ = deps.Audit.Record(r.Context(), audit.Entry{
				ActorID: user.ID, ActorName: user.DisplayName,
				Action: "actor.backfill_executed", ResourceType: "case_indicators",
				After: map[string]any{"scanned": res.ScannedHistory, "inserted": res.InsertedIndicators, "skipped": res.SkippedExisting},
				IPAddress: clientIP(r, deps.Config.TrustProxy),
			})
		}
		if deps.Console != nil {
			deps.Console.Log("info", "actor", "Actor backfill executed", map[string]any{"inserted": res.InsertedIndicators, "scanned": res.ScannedHistory})
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": res})
	}
}
