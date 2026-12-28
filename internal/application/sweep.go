package application

import (
	"context"
	"time"

	"github.com/luminyra/coffer/internal/domain"
)

// SweepPending settles timed-out pending invocations.
type SweepPending struct{}

type sweepHandler struct{ s *Service }

func (h sweepHandler) Handle(ctx context.Context, _ SweepPending) (int, error) {
	rows, err := h.s.store.SweepPendingInvocations(ctx, int64(domain.LostAfter/time.Second))
	if err != nil {
		return 0, err
	}
	for _, r := range rows {
		outcome := domain.OutcomeFailed
		if r.State == "unknown" {
			outcome = domain.OutcomePending
		}
		raiseAudit(ctx, domain.AuditEntry{
			Stream:       r.Tenant,
			ActorKind:    domain.ActorSystem,
			ActorID:      "sweep",
			Action:       "invocation.finish",
			Outcome:      outcome,
			Reason:       "interrupted",
			ResourceType: "invocation",
			ResourceID:   r.ID,
			RequestID:    r.Request,
			Attrs:        map[string]any{"action": r.Action},
		})
	}
	return len(rows), nil
}
