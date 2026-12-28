package db

import (
	"testing"
	"time"
)

func TestComputeRunDurations(t *testing.T) {
	base := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	ready := base.Add(95 * time.Second)
	decided := ready.Add(10 * time.Minute)
	done := decided.Add(25 * time.Second)

	d := ComputeRunDurations(&base, &ready, &decided, &done)
	if d.ToApprovalMS == nil || *d.ToApprovalMS != 95_000 {
		t.Fatalf("ToApprovalMS = %v, want 95000", d.ToApprovalMS)
	}
	if d.ReviewWaitMS == nil || *d.ReviewWaitMS != 600_000 {
		t.Fatalf("ReviewWaitMS = %v, want 600000", d.ReviewWaitMS)
	}
	if d.DeliveryMS == nil || *d.DeliveryMS != 25_000 {
		t.Fatalf("DeliveryMS = %v, want 25000", d.DeliveryMS)
	}
	wantTotal := done.Sub(base).Milliseconds()
	if d.TotalDurationMS == nil || *d.TotalDurationMS != wantTotal {
		t.Fatalf("TotalDurationMS = %v, want %d", d.TotalDurationMS, wantTotal)
	}

	// Waiting approval flow: completedAt and decidedAt are nil.
	wait := ComputeRunDurations(&base, &ready, nil, nil)
	if wait.ToApprovalMS == nil || *wait.ToApprovalMS != 95_000 {
		t.Fatalf("waiting ToApprovalMS = %v, want 95000", wait.ToApprovalMS)
	}
	if wait.TotalDurationMS != nil || wait.ReviewWaitMS != nil || wait.DeliveryMS != nil {
		t.Fatalf("expected nil downstream durations when waiting approval, got %+v", wait)
	}

	// Auto-delivery flow without approval gate.
	auto := ComputeRunDurations(&base, nil, nil, &done)
	if auto.ToApprovalMS != nil || auto.ReviewWaitMS != nil || auto.DeliveryMS != nil {
		t.Fatalf("expected nil approval durations for auto-delivery, got %+v", auto)
	}
	if auto.TotalDurationMS == nil || *auto.TotalDurationMS != wantTotal {
		t.Fatalf("auto TotalDurationMS = %v, want %d", auto.TotalDurationMS, wantTotal)
	}

	// Zero / nil inputs return nil.
	var zero time.Time
	empty := ComputeRunDurations(&zero, nil, &decided, &zero)
	if empty.ToApprovalMS != nil || empty.TotalDurationMS != nil || empty.ReviewWaitMS != nil || empty.DeliveryMS != nil {
		t.Fatalf("expected all nil durations for zero/nil timestamps, got %+v", empty)
	}

	// Negative clock skew clamps to 0.
	earlier := base.Add(-15 * time.Second)
	clamped := ComputeRunDurations(&base, &earlier, &earlier, &earlier)
	if clamped.ToApprovalMS == nil || *clamped.ToApprovalMS != 0 {
		t.Fatalf("expected clamped ToApprovalMS=0, got %v", clamped.ToApprovalMS)
	}
	if clamped.TotalDurationMS == nil || *clamped.TotalDurationMS != 0 {
		t.Fatalf("expected clamped TotalDurationMS=0, got %v", clamped.TotalDurationMS)
	}
}
