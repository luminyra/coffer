package coffer

import (
	"context"

	"github.com/luminyra/cask"
	coffersdk "github.com/luminyra/coffer/sdk"
)

// resolveInvocation records a manager's review of an unknown invocation:
// whether the provider's records show the request, and the evidence. Seeing
// the request does not establish that it succeeded, so neither the state
// nor the result changes, and nothing is sent again.
type resolveInvocation struct {
	caller caller
	id     string
	coffersdk.Review
}

func (in resolveInvocation) Validate() error {
	if in.Finding != "observed" && in.Finding != "absent" {
		return refuse(coffersdk.ErrInvalid, "finding: must be observed or absent")
	}
	if !requestKey.MatchString(in.Evidence) {
		return refuse(coffersdk.ErrInvalid, "evidence_ref: must be 1 to 100 letters, digits, hyphens and underscores")
	}
	return nil
}

type resolve struct{ s *Server }

func (h resolve) Handle(ctx context.Context, in resolveInvocation) (coffersdk.Invocation, error) {
	var none coffersdk.Invocation
	row, err := h.s.db.Get[struct{ State, Request string }](ctx,
		"SELECT state, request_id AS request FROM invocations WHERE id = @id AND tenant = @tenant FOR UPDATE", cask.Args{
			"id": in.id, "tenant": in.caller.tenant,
		})
	if err != nil {
		return none, err
	}
	if row.State != coffersdk.StateUnknown {
		return none, refuse(coffersdk.ErrConflict, "the outcome is not unknown; it is %s", row.State)
	}
	result, err := h.s.db.Exec(ctx, `INSERT INTO invocation_reviews (invocation, reviewer, finding, evidence_ref) VALUES (@id, @by, @finding, @evidence)
  ON CONFLICT DO NOTHING`, cask.Args{"id": in.id, "by": in.caller.ID, "finding": in.Finding, "evidence": in.Evidence})
	if err != nil {
		return none, err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return none, firstErr(err, refuse(coffersdk.ErrConflict, "the invocation was reviewed before"))
	}
	event := managerEvent(in.caller, "invocation.review", "invocation", in.id, map[string]any{"evidence_ref": in.Evidence})
	event.RequestID, event.Reason = row.Request, in.Finding
	raise(ctx, event)
	r, err := h.s.db.Get[invocationRow](ctx, invocationRows+" AND i.id = @id", cask.Args{"tenant": in.caller.tenant, "id": in.id})
	if err != nil {
		return none, err
	}
	return h.s.viewInvocation(r, true), nil
}
