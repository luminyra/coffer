package coffer

import (
	"context"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/luminyra/cask"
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
	for _, r := range in.reason {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return refuse(coffersdk.ErrInvalid, "reason: must be one line of text")
		}
	}
	return nil
}

type decide struct{ s *Server }

func (h decide) Handle(ctx context.Context, in decideInvocation) (coffersdk.Invocation, error) {
	var none coffersdk.Invocation
	row, err := h.s.db.Get[struct{ State, Digest, Request string }](ctx,
		"SELECT state, digest, request_id AS request FROM invocations WHERE id = @id AND tenant = @tenant FOR UPDATE", cask.Args{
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
	decision, name := coffersdk.StateDenied, "invocation.deny"
	if in.approve {
		decision, name = coffersdk.StateApproved, "invocation.approve"
		if row.Digest != in.digest {
			return none, refuse(coffersdk.ErrConflict, "the digest is not that of the invocation; look at it again")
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
  FROM invocations i JOIN grants g ON g.id = i.grant_id WHERE a.invocation = @id AND i.id = @id`, cask.Args{
		"id": in.id, "decision": decision, "by": in.caller.ID, "seconds": int64(approvedTime / time.Second),
	}); err != nil {
		return none, err
	}
	event := managerEvent(in.caller, name, "invocation", in.id, map[string]any{"digest": row.Digest})
	event.RequestID, event.Reason = row.Request, in.reason
	raise(ctx, event)
	r, err := h.s.db.Get[invocationRow](ctx, invocationRows+" AND i.id = @id", cask.Args{"tenant": in.caller.tenant, "id": in.id})
	if err != nil {
		return none, err
	}
	return h.s.viewInvocation(r, true), nil
}
