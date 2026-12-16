package ai

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRun3StageCheckpointReuseAndPromptOverride(t *testing.T) {
	var mu sync.Mutex
	var recorded []struct {
		Model  string
		Prompt string
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var payload struct {
			Model  string `json:"model"`
			Prompt string `json:"prompt"`
		}
		_ = json.Unmarshal(raw, &payload)
		mu.Lock()
		recorded = append(recorded, struct {
			Model  string
			Prompt string
		}{Model: payload.Model, Prompt: payload.Prompt})
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"response":      `{"status":"ok","model":"` + payload.Model + `"}`,
			"eval_count":    10,
			"eval_duration": 1000000000,
		})
	}))
	defer srv.Close()

	sched := NewGPUScheduler()
	client := NewOllamaClient(3 * time.Second)

	t.Run("reuse stage 1 checkpoint and override stage 2 prompt", func(t *testing.T) {
		mu.Lock()
		recorded = nil
		mu.Unlock()

		var stage2BuilderCalled bool
		var seenSteps []string
		res, err := Run3Stage(context.Background(), sched, client, Pipeline3StageInput{
			PrimaryGPU:         GPUHost{ID: "a30", BaseURL: srv.URL, ConcurrencyLimit: 1},
			AlertType:          "attack",
			Stage1:             StageConfig{Enabled: true, Model: "model-s1"},
			Stage2:             StageConfig{Enabled: true, Model: "model-s2"},
			Stage3:             StageConfig{Enabled: true, Model: "model-s3"},
			Stage1Prompt:       "unused-s1-prompt",
			CachedStage1Output: `{"intent":"cached-stage-1"}`,
			Stage2Builder: func(intent string) string {
				stage2BuilderCalled = true
				return "built-s2:" + intent
			},
			OverrideStage2Prompt: "custom-override-s2-prompt",
			Stage3Builder: func(draft string) string {
				return "built-s3:" + draft
			},
			OnStage: func(st StageOutcome) {
				seenSteps = append(seenSteps, st.StepKey)
			},
		})
		if err != nil {
			t.Fatalf("Run3Stage failed: %v", err)
		}
		if stage2BuilderCalled {
			t.Fatalf("expected Stage2Builder not to be called when OverrideStage2Prompt is provided")
		}
		if res.ThreatIntent != `{"intent":"cached-stage-1"}` {
			t.Fatalf("expected cached stage 1 output preserved, got %q", res.ThreatIntent)
		}
		if len(seenSteps) != 2 || seenSteps[0] != "ai_stage_2" || seenSteps[1] != "ai_stage_3" {
			t.Fatalf("expected only ai_stage_2 and ai_stage_3 OnStage calls, got %v", seenSteps)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(recorded) != 2 {
			t.Fatalf("expected 2 Ollama HTTP calls, got %d (%+v)", len(recorded), recorded)
		}
		if recorded[0].Model != "model-s2" || recorded[0].Prompt != "custom-override-s2-prompt" {
			t.Fatalf("expected overridden stage 2 prompt sent to Ollama, got %+v", recorded[0])
		}
		if recorded[1].Model != "model-s3" || !strings.HasPrefix(recorded[1].Prompt, "built-s3:") {
			t.Fatalf("expected stage 3 builder prompt, got %+v", recorded[1])
		}
	})

	t.Run("reuse stage 1 and stage 2 checkpoints to run only stage 3", func(t *testing.T) {
		mu.Lock()
		recorded = nil
		mu.Unlock()

		var seenSteps []string
		res, err := Run3Stage(context.Background(), sched, client, Pipeline3StageInput{
			PrimaryGPU:         GPUHost{ID: "a30", BaseURL: srv.URL, ConcurrencyLimit: 1},
			AlertType:          "attack",
			Stage1:             StageConfig{Enabled: true, Model: "model-s1"},
			Stage2:             StageConfig{Enabled: true, Model: "model-s2"},
			Stage3:             StageConfig{Enabled: true, Model: "model-s3"},
			CachedStage1Output: `{"intent":"cached-s1"}`,
			CachedStage2Output: `{"draft":"cached-s2"}`,
			Stage3Builder: func(draft string) string {
				return "audit:" + draft
			},
			OnStage: func(st StageOutcome) {
				seenSteps = append(seenSteps, st.StepKey)
			},
		})
		if err != nil {
			t.Fatalf("Run3Stage failed: %v", err)
		}
		if res.Stage2Output != `{"draft":"cached-s2"}` {
			t.Fatalf("expected cached stage 2 output preserved, got %q", res.Stage2Output)
		}
		if len(seenSteps) != 1 || seenSteps[0] != "ai_stage_3" {
			t.Fatalf("expected only ai_stage_3 OnStage call, got %v", seenSteps)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(recorded) != 1 || recorded[0].Model != "model-s3" || recorded[0].Prompt != `audit:{"draft":"cached-s2"}` {
			t.Fatalf("expected single stage 3 call with cached stage 2 draft, got %+v", recorded)
		}
	})

	t.Run("fires OnStageStart before Ollama calls and skips all when Stage1/2/3 cached", func(t *testing.T) {
		mu.Lock()
		recorded = nil
		mu.Unlock()

		var events []string
		_, err := Run3Stage(context.Background(), sched, client, Pipeline3StageInput{
			PrimaryGPU:   GPUHost{ID: "a30", BaseURL: srv.URL, ConcurrencyLimit: 1},
			AlertType:    "attack",
			Stage1:       StageConfig{Enabled: true, Model: "m1"},
			Stage2:       StageConfig{Enabled: true, Model: "m2"},
			Stage3:       StageConfig{Enabled: true, Model: "m3"},
			Stage1Prompt: "p1",
			Stage2Builder: func(intent string) string {
				return "p2"
			},
			Stage3Builder: func(draft string) string {
				return "p3"
			},
			OnStageStart: func(stepKey string) {
				events = append(events, "start:"+stepKey)
			},
			OnStage: func(st StageOutcome) {
				events = append(events, "end:"+st.StepKey)
			},
		})
		if err != nil {
			t.Fatalf("Run3Stage failed: %v", err)
		}
		wantEvents := []string{"start:ai_stage_1", "end:ai_stage_1", "start:ai_stage_2", "end:ai_stage_2", "start:ai_stage_3", "end:ai_stage_3"}
		if strings.Join(events, ",") != strings.Join(wantEvents, ",") {
			t.Fatalf("unexpected lifecycle order: got %v, want %v", events, wantEvents)
		}

		// When all 3 stages are cached, zero Ollama calls occur
		mu.Lock()
		recorded = nil
		mu.Unlock()
		resCached, err := Run3Stage(context.Background(), sched, client, Pipeline3StageInput{
			PrimaryGPU:         GPUHost{ID: "a30", BaseURL: srv.URL, ConcurrencyLimit: 1},
			AlertType:          "attack",
			Stage1:             StageConfig{Enabled: true, Model: "m1"},
			Stage2:             StageConfig{Enabled: true, Model: "m2"},
			Stage3:             StageConfig{Enabled: true, Model: "m3"},
			CachedStage1Output: `{"s":1}`,
			CachedStage2Output: `{"s":2}`,
			CachedStage3Output: `{"s":3}`,
		})
		if err != nil {
			t.Fatalf("Run3Stage cached failed: %v", err)
		}
		if resCached.FinalMarkdown != `{"s":3}` {
			t.Fatalf("expected cached stage 3 final output, got %q", resCached.FinalMarkdown)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(recorded) != 0 {
			t.Fatalf("expected 0 Ollama calls when all 3 cached, got %d", len(recorded))
		}
	})
}
