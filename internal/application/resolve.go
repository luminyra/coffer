package application

import (
	"context"

	"github.com/luminyra/coffer/internal/domain"
	coffersdk "github.com/luminyra/coffer/sdk/go"
)

// ResolveInvocation records a manager's review of an unknown invocation.
type ResolveInvocation struct {
	Caller domain.Caller
	ID     string
	coffersdk.Review
}

func (in ResolveInvocation) Validate() error {
	if in.Finding != "observed" && in.Finding != "absent" {
		return domain.Refuse(coffersdk.ErrInvalid, "finding: must be observed or absent")
	}
	if !domain.ValidRequestKey(in.Evidence) {
		return domain.Refuse(coffersdk.ErrInvalid, "evidence_ref: must be 1 to 100 letters, digits, hyphens and underscores")
	}
	return nil
}

type resolveHandler struct{ s *Service }

func (h resolveHandler) Handle(ctx context.Context, in ResolveInvocation) (coffersdk.Invocation, error) {
	var none coffersdk.Invocation
	state, requestID, err := h.s.store.LockInvocationForResolve(ctx, in.ID, in.Caller.Tenant)
	if err != nil {
		return none, err
	}
	if state != coffersdk.StateUnknown {
		return none, domain.Refuse(coffersdk.ErrConflict, "the outcome is not unknown; it is %s", state)
	}
	created, err := h.s.store.InsertInvocationReview(ctx, in.ID, in.Caller.ID, in.Finding, in.Evidence)
	if err != nil {
		return none, err
	}
	if !created {
		return none, domain.Refuse(coffersdk.ErrConflict, "the invocation was reviewed before")
	}
	entry := domain.ManagerAuditEntry(in.Caller, "invocation.review", "invocation", in.ID, map[string]any{"evidence_ref": in.Evidence})
	entry.RequestID, entry.Reason = requestID, in.Finding
	raiseAudit(ctx, entry)
	r, err := h.s.store.GetInvocationView(ctx, in.Caller.Tenant, in.ID, "")
	if err != nil {
		return none, err
	}
	return h.s.queries.viewInvocation(r, true), nil
}
