package coffer

import (
	"context"
	"time"
	"unicode/utf8"

	"github.com/luminyra/cask"
	"github.com/luminyra/coffer/event"
	"github.com/luminyra/coffer/internal/action"
	coffersdk "github.com/luminyra/coffer/sdk"
)

// decideInvocation records a manager's decision about an invocation. It
// performs nothing: an approved invocation runs when its caller repeats the
// call, because only then is there a token that proves the caller is still
// who the grant is for.
//
// Digest is what the manager saw. An approval is refused when the
// invocation has another one, or can no longer run. An approval can be
// taken back by denying the invocation before it ran.
type decideInvocation struct {
	caller  caller
	id      string
	approve bool
	digest  string
	reason  string
}

func (in decideInvocation) Validate() error {
	if in.approve && len(in.digest) != 64 {
		return refuse(coffersdk.ErrInvalid, "digest: is missing")
	}
	if len(in.reason) > 500 || !utf8.ValidString(in.reason) {
		return refuse(coffersdk.ErrInvalid, "reason: must be at most 500 bytes")
	}
	if !action.OneLine(in.reason) {
		return refuse(coffersdk.ErrInvalid, "reason: must be one line of text")
	}
	return nil
}

// errNothingShown refuses an approval of something that the manager cannot
// have seen.
var errNothingShown = refuse(coffersdk.ErrConflict, "the invocation's parameters are no longer there as they were asked for; its caller has to repeat the call")

type decide struct{ s *Server }

func (h decide) Handle(ctx context.Context, in decideInvocation) (coffersdk.Invocation, error) {
	var none coffersdk.Invocation
	row, err := h.s.db.Get[struct{ State, Digest, Request, Action, Credential, Params string }](ctx,
		"SELECT state, digest, request_id AS request, action, credential::text, COALESCE(params::text, '') AS params FROM invocations WHERE id = @id AND tenant = @tenant FOR UPDATE", cask.Args{
			"id": in.id, "tenant": in.caller.tenant,
		})
	if err != nil {
		return none, err
	}
	switch {
	case row.State == coffersdk.StateWaiting:
	case row.State == coffersdk.StateApproved && !in.approve:
	default:
		return none, refuse(coffersdk.ErrConflict, "the invocation is not waiting for a decision; it is %s", row.State)
	}
	decision, name, told := coffersdk.StateDenied, "invocation.deny", event.ApprovalDenied
	if in.approve {
		decision, name, told = coffersdk.StateApproved, "invocation.approve", event.ApprovalApproved
		if row.Digest != in.digest {
			return none, refuse(coffersdk.ErrConflict, "the digest is not that of the invocation; look at it again")
		}
		// What the manager was shown must be what the digest stands for.
		// Without parameters, or with an action that has changed since,
		// there is nothing they could have judged.
		a := h.s.engine.Action(row.Action)
		if a == nil || row.Params == "" {
			return none, errNothingShown
		}
		if params, err := a.Bind([]byte(row.Params)); err != nil || digestOf(a, row.Credential, params) != row.Digest {
			return none, errNothingShown
		}
		live, err := h.s.db.Get[bool](ctx, `SELECT a.expires_at > clock_timestamp() AND i.version = c.current_version AND `+inForce+`
  FROM invocations i JOIN approvals a ON a.invocation = i.id JOIN grants g ON g.id = i.grant_id JOIN credentials c ON c.id = i.credential
  JOIN credential_versions v ON v.credential = c.id AND v.version = c.current_version WHERE i.id = @id`, cask.Args{"id": in.id})
		if err != nil {
			return none, err
		}
		if !live {
			return none, refuse(coffersdk.ErrConflict, "the request ran out, or its grant or credential is no longer in force")
		}
	}
	if _, err := h.s.db.Exec(ctx, "UPDATE invocations SET state = @decision, reason = @reason WHERE id = @id", cask.Args{
		"id": in.id, "decision": decision, "reason": in.reason,
	}); err != nil {
		return none, err
	}
	if _, err := h.s.db.Exec(ctx, `UPDATE approvals a SET decision = @decision, decided_by = @by, decided_at = clock_timestamp(),
  expires_at = CASE WHEN @decision = 'approved' THEN LEAST(clock_timestamp() + @seconds * interval '1 second', g.expires_at) ELSE a.expires_at END
  FROM invocations i LEFT JOIN grants g ON g.id = i.grant_id WHERE a.invocation = @id AND i.id = @id`, cask.Args{
		"id": in.id, "decision": decision, "by": in.caller.ID, "seconds": int64(approvedTime / time.Second),
	}); err != nil {
		return none, err
	}
	record := managerEvent(in.caller, name, "invocation", in.id, map[string]any{"digest": row.Digest})
	record.RequestID, record.Reason = row.Request, in.reason
	raise(ctx, record)
	if err := h.s.tellApproval(ctx, told, in.id); err != nil {
		return none, err
	}
	r, err := h.s.db.Get[invocationRow](ctx, invocationRows+" AND i.id = @id", cask.Args{"tenant": in.caller.tenant, "id": in.id})
	if err != nil {
		return none, err
	}
	return h.s.viewInvocation(r, true), nil
}
