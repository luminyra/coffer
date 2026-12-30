package application

import (
	"context"
	"time"
	"unicode/utf8"

	"github.com/luminyra/coffer/event"
	"github.com/luminyra/coffer/internal/domain"
	coffersdk "github.com/luminyra/coffer/sdk/go"
)

// DecideInvocation records a manager's decision about an invocation.
type DecideInvocation struct {
	Caller  domain.Caller
	ID      string
	Approve bool
	Digest  string
	Reason  string
}

func (in DecideInvocation) Validate() error {
	if in.Approve && len(in.Digest) != 64 {
		return domain.Refuse(coffersdk.ErrInvalid, "digest: is missing")
	}
	if len(in.Reason) > 500 || !utf8.ValidString(in.Reason) {
		return domain.Refuse(coffersdk.ErrInvalid, "reason: must be at most 500 bytes")
	}
	if !domain.OneLine(in.Reason) {
		return domain.Refuse(coffersdk.ErrInvalid, "reason: must be one line of text")
	}
	return nil
}

type decideHandler struct{ s *Service }

func (h decideHandler) Handle(ctx context.Context, in DecideInvocation) (coffersdk.Invocation, error) {
	var none coffersdk.Invocation
	row, err := h.s.store.LockInvocationForDecide(ctx, in.ID, in.Caller.Tenant)
	if err != nil {
		return none, err
	}
	switch {
	case row.State == coffersdk.StateWaiting:
	case row.State == coffersdk.StateApproved && !in.Approve:
	default:
		return none, domain.Refuse(coffersdk.ErrConflict, "the invocation is not waiting for a decision; it is %s", row.State)
	}
	decision, name, told := coffersdk.StateDenied, "invocation.deny", event.ApprovalDenied
	if in.Approve {
		decision, name, told = coffersdk.StateApproved, "invocation.approve", event.ApprovalApproved
		if row.Digest != in.Digest {
			return none, domain.Refuse(coffersdk.ErrConflict, "the digest is not that of the invocation; look at it again")
		}
		a := h.s.actions.Action(row.Action)
		if a == nil || row.Params == "" {
			return none, domain.ErrNothingShown
		}
		if params, err := a.Bind([]byte(row.Params)); err != nil || digestOf(a, row.Credential, params) != row.Digest {
			return none, domain.ErrNothingShown
		}
		live, err := h.s.store.IsApprovalLive(ctx, in.ID)
		if err != nil {
			return none, err
		}
		if !live {
			return none, domain.Refuse(coffersdk.ErrConflict, "the request ran out, or its grant or credential is no longer in force")
		}
	}
	if err := h.s.store.RecordDecision(ctx, in.ID, decision, in.Reason, in.Caller.ID, int64(domain.ApprovedTime/time.Second)); err != nil {
		return none, err
	}
	entry := domain.ManagerAuditEntry(in.Caller, name, "invocation", in.ID, map[string]any{"digest": row.Digest})
	entry.RequestID, entry.Reason = row.Request, in.Reason
	raiseAudit(ctx, entry)
	if err := h.s.tellApproval(ctx, told, in.ID); err != nil {
		return none, err
	}
	r, err := h.s.store.GetInvocationView(ctx, in.Caller.Tenant, in.ID, "")
	if err != nil {
		return none, err
	}
	return h.s.queries.viewInvocation(r, true), nil
}
