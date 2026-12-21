package pipeline

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/HETSHI-PLAY/diptera/internal/config"
	"github.com/HETSHI-PLAY/diptera/internal/iris"
)

func TestWorkerCancelActiveRunAndStageMerge(t *testing.T) {
	w := NewWorker(nil, config.Config{}, nil, nil, nil, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	w.activeMu.Lock()
	w.activeRuns["run_test_1"] = cancel
	w.activeMu.Unlock()

	if !w.CancelActiveRun("run_test_1") {
		t.Fatalf("expected active run to cancel")
	}
	if ctx.Err() == nil {
		t.Fatalf("expected context cancelled after CancelActiveRun")
	}
	if w.CancelActiveRun("run_missing") {
		t.Fatalf("missing run should return false")
	}

	merged := mergeStageMaps(
		map[string]any{
			"stage1": map[string]any{"enabled": false, "model": "gtx-base"},
			"stage3": map[string]any{"enabled": true, "model": "qwen3.5:9b"},
		},
		map[string]any{
			"stage3": map[string]any{"model": "gemma4:12b"},
		},
	)
	s1, _, s3 := resolveStageConfigs(merged)
	if s1.Enabled {
		t.Fatalf("expected stage1 disabled from GTX GPU default preset")
	}
	if s3.Model != "gemma4:12b" {
		t.Fatalf("expected stage3 override gemma4:12b, got %q", s3.Model)
	}
	if !isStageEnabled(map[string]bool{"ai1": false}, "ai3") {
		t.Fatalf("missing key in stageEnabled map should default true")
	}
	if isStageEnabled(map[string]bool{"ai1": false}, "ai1") {
		t.Fatalf("expected ai1 disabled")
	}
}

func TestQueueFailsafeHaltAndResume(t *testing.T) {
	w := NewWorker(nil, config.Config{}, nil, nil, nil, nil, nil)
	ctx := context.Background()

	st := w.GetFailsafeState(ctx)
	if !st.HaltOnFailure || st.Halted {
		t.Fatalf("expected default haltOnFailure=true and halted=false, got %+v", st)
	}

	w.haltOnRunFailure(ctx, claimedRun{
		ID:           "run_fail_1",
		TicketNumber: "ASOC-0042",
		Tenant:       "tenant-a",
	}, "ollama timeout")

	halted := w.GetFailsafeState(ctx)
	if !halted.Halted || halted.HaltedByRunID != "run_fail_1" || halted.HaltedTicket != "ASOC-0042" || halted.PausedBy != "failsafe" {
		t.Fatalf("expected queue halted with failing run metadata, got %+v", halted)
	}

	// drainQueue must return immediately while halted even without DB pool.
	w.drainQueue(ctx)

	resumed, err := w.ResumeQueue(ctx, "Administrator")
	if err != nil {
		t.Fatalf("ResumeQueue failed: %v", err)
	}
	if resumed.Halted || resumed.HaltedByRunID != "" || resumed.HaltedReason != "" {
		t.Fatalf("expected halted state cleared after resume, got %+v", resumed)
	}

	if _, err := w.SetHaltOnFailure(ctx, false, "Administrator"); err != nil {
		t.Fatalf("SetHaltOnFailure(false) failed: %v", err)
	}
	w.haltOnRunFailure(ctx, claimedRun{ID: "run_fail_2"}, "transient")
	if w.GetFailsafeState(ctx).Halted {
		t.Fatalf("expected no automatic halt when haltOnFailure=false")
	}

	if _, err := w.PauseQueue(ctx, "Analyst", "Maintenance GPU"); err != nil {
		t.Fatalf("PauseQueue failed: %v", err)
	}
	paused := w.GetFailsafeState(ctx)
	if !paused.Halted || paused.PausedBy != "Analyst" || paused.HaltedReason != "Maintenance GPU" {
		t.Fatalf("unexpected manual pause state: %+v", paused)
	}
}

func TestSyncIRISSummaryPreCheckAndSuccess(t *testing.T) {
	summaryHits := 0
	metadataHits := 0
	var seenCID string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/manage/cases/2995":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"status":"error","message":"Case not found"}`))
		case "/manage/cases/2955":
			_, _ = w.Write([]byte(`{"status":"success","data":{"case_id":2955,"case_name":"[MEDIUM] Probe","state_name":"Open"}}`))
		case "/case/summary/update":
			summaryHits++
			seenCID = r.URL.Query().Get("cid")
			_, _ = w.Write([]byte(`{"status":"success"}`))
		case "/manage/cases/update/2955":
			metadataHits++
			_, _ = w.Write([]byte(`{"status":"success"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := iris.NewClient(srv.URL, "test-key", false)
	w := NewWorker(nil, config.Config{}, nil, nil, nil, client, nil)
	ctx := iris.WithWorkspace(context.Background(), "asoc")

	// 1. Missing case 2995 must fail cleanly on GetCaseDetails without calling /case/summary/update
	inpFail, err := w.syncIRISSummaryAndMetadata(ctx, ctx, "asoc", "repeating", "2995", "## Report", "Case", "Medium", "True Positive", true)
	if err == nil || !strings.Contains(err.Error(), "tidak ditemukan atau tidak dapat diakses") {
		t.Fatalf("expected clear lookup error for missing case 2995, got err=%v", err)
	}
	if summaryHits != 0 {
		t.Fatalf("expected 0 /case/summary/update calls when GetCaseDetails fails, got %d", summaryHits)
	}
	if exists, _ := inpFail["caseExists"].(bool); exists {
		t.Fatalf("expected caseExists=false in stepInput, got %+v", inpFail)
	}

	// 2. Valid case 2955 succeeds and captures metadata in stepInput
	inpOK, err := w.syncIRISSummaryAndMetadata(ctx, ctx, "asoc", "repeating", "2955", "## Report", "[MEDIUM] Probe", "Medium", "True Positive", true)
	if err != nil {
		t.Fatalf("expected success for existing case 2955, got err=%v", err)
	}
	if summaryHits != 1 || seenCID != "2955" || metadataHits != 1 {
		t.Fatalf("unexpected IRIS call counts: summary=%d cid=%q meta=%d", summaryHits, seenCID, metadataHits)
	}
	if exists, _ := inpOK["caseExists"].(bool); !exists {
		t.Fatalf("expected caseExists=true in stepInput, got %+v", inpOK)
	}
	if updated, _ := inpOK["metadataUpdated"].(bool); !updated {
		t.Fatalf("expected metadataUpdated=true in stepInput, got %+v", inpOK)
	}
	if sevID, _ := inpOK["severityId"].(int); sevID != 1 {
		t.Fatalf("expected severityId=1 (Medium) in stepInput, got %+v", inpOK)
	}
}

func TestWorkerLeaseTokenUniquenessAndActiveRunIDs(t *testing.T) {
	w := NewWorker(nil, config.Config{}, nil, nil, nil, nil, nil)
	ctx := context.Background()

	tok1 := w.newLeaseToken()
	tok2 := w.newLeaseToken()
	if !strings.HasPrefix(tok1, w.workerID+":") || !strings.HasPrefix(tok2, w.workerID+":") {
		t.Fatalf("expected lease tokens to start with %q, got %q and %q", w.workerID+":", tok1, tok2)
	}
	if tok1 == tok2 {
		t.Fatalf("expected unique lease tokens, both were %q", tok1)
	}

	if got := w.activeRunIDs(); len(got) != 0 {
		t.Fatalf("expected empty activeRunIDs initially, got %v", got)
	}

	_, cancel1 := context.WithCancel(ctx)
	_, cancel2 := context.WithCancel(ctx)
	defer cancel1()
	defer cancel2()
	w.activeMu.Lock()
	w.activeRuns["run_a"] = cancel1
	w.activeRuns["run_b"] = cancel2
	w.activeMu.Unlock()

	ids := w.activeRunIDs()
	if len(ids) != 2 {
		t.Fatalf("expected 2 activeRunIDs, got %v", ids)
	}
	w.activeMu.Lock()
	delete(w.activeRuns, "run_a")
	w.activeMu.Unlock()
	ids = w.activeRunIDs()
	if len(ids) != 1 || ids[0] != "run_b" {
		t.Fatalf("expected [run_b] after removing run_a, got %v", ids)
	}

	// Nil-pool helpers should fail safe without panicking.
	if w.isRunAlreadyDecided(ctx, "asoc", "run_b") {
		t.Fatalf("expected isRunAlreadyDecided=false with nil pool")
	}
	if !w.ownsActiveLease(ctx, claimedRun{ID: "run_b", Workspace: "asoc", LeaseToken: tok1}) {
		t.Fatalf("expected ownsActiveLease=true with nil pool")
	}
	stop := w.startLeaseHeartbeat(ctx, claimedRun{ID: "run_b", Workspace: "asoc", LeaseToken: tok1}, cancel2)
	stop()
	stop()
}
