package db

import "time"

// RunDurations holds derived execution milestone durations in milliseconds.
type RunDurations struct {
	ToApprovalMS    *int64 `json:"toApprovalMs,omitempty"`
	TotalDurationMS *int64 `json:"totalDurationMs,omitempty"`
	ReviewWaitMS    *int64 `json:"reviewWaitMs,omitempty"`
	DeliveryMS      *int64 `json:"deliveryMs,omitempty"`
}

func diffMS(start, end *time.Time) *int64 {
	if start == nil || end == nil || start.IsZero() || end.IsZero() {
		return nil
	}
	ms := end.Sub(*start).Milliseconds()
	if ms < 0 {
		ms = 0
	}
	return &ms
}

// ComputeRunDurations derives milestone durations cleanly with negative clock-skew clamping.
func ComputeRunDurations(submittedAt, approvalReadyAt, decidedAt, completedAt *time.Time) RunDurations {
	return RunDurations{
		ToApprovalMS:    diffMS(submittedAt, approvalReadyAt),
		TotalDurationMS: diffMS(submittedAt, completedAt),
		ReviewWaitMS:    diffMS(approvalReadyAt, decidedAt),
		DeliveryMS:      diffMS(decidedAt, completedAt),
	}
}
