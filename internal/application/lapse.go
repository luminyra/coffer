package application

import (
	"context"

	"github.com/luminyra/coffer/event"
)

const lapseBatch = 100

// LapseApprovals marks expired approvals in a batch and emits approval.expired events.
type LapseApprovals struct{}

type lapseHandler struct{ s *Service }

func (h lapseHandler) Handle(ctx context.Context, _ LapseApprovals) (int, error) {
	rows, err := h.s.store.LapseExpiredApprovals(ctx, lapseBatch)
	if err != nil {
		return 0, err
	}
	for _, r := range rows {
		if !r.Open {
			continue
		}
		if err := h.s.tellApproval(ctx, event.ApprovalExpired, r.ID); err != nil {
			return 0, err
		}
	}
	return len(rows), nil
}
