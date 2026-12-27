package coffer

import (
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"net/url"
	"time"

	"github.com/luminyra/cask"
	"github.com/luminyra/coffer/internal/action"
	coffersdk "github.com/luminyra/coffer/sdk"
)

type invocationRow struct {
	ID, Request, Action, Effect, Credential, State, Reason string
	ActionVersion                                          int64
	CreatedAt                                              time.Time
	StartedAt, FinishedAt                                  cask.Time
	Result                                                 string
	ResultExpired                                          bool
	Actor, ActorName, Grantor, Grant, Params, UpstreamID   string
	Status                                                 int
	Constraints                                            cask.JSON[constraints]
	Digest, DecidedBy                                      string
	ApprovalExpiresAt, DecidedAt                           cask.Time
	Finding, Evidence, Reviewer                            string
	ReviewedAt                                             cask.Time
}

const invocationRows = `SELECT i.id::text, i.request_id AS request, i.action, i.action_version, i.effect, c.name AS credential, i.state, i.reason,
  i.created_at, i.started_at, i.finished_at,
  CASE WHEN i.result_expires_at > clock_timestamp() THEN COALESCE(i.result, '') ELSE '' END AS result,
  COALESCE(i.result_expires_at <= clock_timestamp(), false) AS result_expired,
  i.actor, i.actor_name, i.grantor, COALESCE(i.grant_id::text, '') AS "grant", COALESCE(i.params::text, '') AS params, i.upstream_id, COALESCE(i.status, 0) AS status,
  COALESCE(g.constraints, '{}') AS constraints, i.digest, COALESCE(a.decided_by, '') AS decided_by, a.expires_at AS approval_expires_at, a.decided_at,
  COALESCE(r.finding, '') AS finding, COALESCE(r.evidence_ref, '') AS evidence, COALESCE(r.reviewer, '') AS reviewer, r.reviewed_at
  FROM invocations i JOIN credentials c ON c.id = i.credential LEFT JOIN grants g ON g.id = i.grant_id
  JOIN credential_versions v ON v.credential = c.id AND v.version = c.current_version
  LEFT JOIN approvals a ON a.invocation = i.id LEFT JOIN invocation_reviews r ON r.invocation = i.id
  WHERE i.tenant = @tenant`

// viewInvocation returns the common part of r, and what managers see in
// addition. The result is only for the one who asked for it: a manager
// can let a credential be used, which is not the same as reading what it
// was used to read.
func (s *Server) viewInvocation(r invocationRow, manager bool) coffersdk.Invocation {
	out := coffersdk.Invocation{ID: r.ID, Request: r.Request, Action: r.Action, ActionVersion: r.ActionVersion, Effect: r.Effect,
		Credential: r.Credential, State: r.State, Reason: r.Reason, ResultExpired: r.ResultExpired,
		CreatedAt: r.CreatedAt, StartedAt: r.StartedAt.Time, FinishedAt: r.FinishedAt.Time}
	if r.State == coffersdk.StateWaiting || r.State == coffersdk.StateApproved {
		out.Approval = &coffersdk.Approval{Digest: r.Digest, ExpiresAt: r.ApprovalExpiresAt.Time, URL: s.approvalURL(r.ID)}
	}
	if !manager {
		return out
	}
	out.Actor, out.ActorName, out.Grantor, out.Grant = r.Actor, action.Legible(r.ActorName), r.Grantor, r.Grant
	texts := map[string]string{"actor_name": out.ActorName}
	out.Status, out.UpstreamID = r.Status, r.UpstreamID
	if r.Params != "" {
		out.Params = jsontext.Value(r.Params)
		var params map[string]any
		if json.Unmarshal(out.Params, &params) == nil {
			for name, value := range params {
				if text, ok := value.(string); ok {
					texts["params."+name] = text
				}
			}
		}
	}
	out.Hidden = hidden(texts)
	if out.Approval != nil {
		out.Approval.DecidedBy, out.Approval.DecidedAt = r.DecidedBy, r.DecidedAt.Time
		out.Approval.Scope = map[string]coffersdk.ScopeValue{}
		if a := s.engine.Action(r.Action); a != nil {
			if params, err := a.Bind([]byte(r.Params)); err == nil {
				for name, value := range scopeOf(a, params) {
					for _, v := range r.Constraints.V[name] {
						if v.Value == value {
							out.Approval.Scope[name] = v
						}
					}
				}
			}
		}
	}
	if r.Finding != "" {
		out.Review = &coffersdk.Review{Finding: r.Finding, Evidence: r.Evidence, Reviewer: r.Reviewer, ReviewedAt: r.ReviewedAt.Time}
	}
	return out
}

// approvalURL is where a manager decides about an invocation, empty when
// coffer does not know its console.
func (s *Server) approvalURL(id string) string {
	if s.consoleURL == "" {
		return ""
	}
	return s.consoleURL + "/#/coffer/approvals/" + url.PathEscape(id)
}

// hidden points out the characters in texts that a reader may not see. It
// returns nil if there are none.
func hidden(texts map[string]string) map[string]coffersdk.Hidden {
	var out map[string]coffersdk.Hidden
	for name, text := range texts {
		marks, count := action.Hidden(text)
		if count == 0 {
			continue
		}
		h := coffersdk.Hidden{Count: count}
		for _, m := range marks {
			h.Marks = append(h.Marks, coffersdk.Mark(m))
		}
		if out == nil {
			out = map[string]coffersdk.Hidden{}
		}
		out[name] = h
	}
	return out
}

// invocation returns an invocation of c with its result.
func (s *Server) invocation(ctx context.Context, c caller, id string) (coffersdk.Invocation, error) {
	r, err := s.db.Get[invocationRow](ctx, invocationRows+" AND i.id = @id AND i.actor = @caller", cask.Args{
		"tenant": c.tenant, "id": id, "caller": c.ID,
	})
	if err != nil {
		return coffersdk.Invocation{}, err
	}
	out := s.viewInvocation(r, false)
	if r.Result != "" {
		result, err := s.keys.OpenStringStrict(r.Result, resultData(c.tenant, id))
		if err != nil {
			return coffersdk.Invocation{}, err
		}
		out.Result = jsontext.Value(result)
	}
	return out, nil
}

// lookInvocation returns an invocation to its caller, who must still hold a
// grant that covers it, or to a manager. To anyone else it does not exist.
func (s *Server) lookInvocation(ctx context.Context, c caller, id string) (coffersdk.Invocation, error) {
	var none coffersdk.Invocation
	if manages(c.Principal) {
		r, err := s.db.Get[invocationRow](ctx, invocationRows+" AND i.id = @id", cask.Args{"tenant": c.tenant, "id": id})
		if err != nil {
			return none, err
		}
		return s.viewInvocation(r, true), nil
	}
	if !invokes(c.Principal) {
		return none, coffersdk.ErrDenied
	}
	out, err := s.invocation(ctx, c, id)
	if err != nil {
		return none, err
	}
	a := s.engine.Action(out.Action)
	if a == nil {
		return none, coffersdk.ErrDenied
	}
	permits, err := s.permits(ctx, c, a)
	if err != nil {
		return none, err
	}
	var params action.Params
	if raw, err := s.db.Get[string](ctx, "SELECT COALESCE(params::text, '') FROM invocations WHERE id = @id AND tenant = @tenant", cask.Args{
		"id": id, "tenant": c.tenant,
	}); err != nil {
		return none, err
	} else if raw != "" {
		if params, err = a.Bind([]byte(raw)); err != nil {
			return none, err
		}
	}
	var covering []permit
	for _, p := range permits {
		if p.CredentialName == out.Credential && p.Constraints.V.allows(a, params) {
			covering = append(covering, p)
		}
	}
	covering, _, err = s.vouch(ctx, c, covering, "")
	if err != nil {
		return none, err
	}
	if len(covering) == 0 {
		return none, coffersdk.ErrDenied
	}
	return out, nil
}

// invocationFilter narrows the list of invocations. Empty fields do not.
type invocationFilter struct {
	actor, action, state, credential string
	unreviewed                       bool
}

func (s *Server) listInvocations(ctx context.Context, c caller, f invocationFilter, p paging) (coffersdk.Page[coffersdk.Invocation], error) {
	rows, err := s.db.List[invocationRow](ctx, invocationRows+` AND i.id < @before::uuid AND (@actor = '' OR i.actor = @actor) AND (@action = '' OR i.action = @action)
  AND (@state = '' OR i.state = @state) AND (NOT @unreviewed::boolean OR r.invocation IS NULL) AND (@credential = '' OR i.credential::text = @credential) ORDER BY i.id DESC LIMIT @limit`, cask.Args{
		"tenant": c.tenant, "before": p.before, "actor": f.actor, "action": f.action, "state": f.state, "credential": f.credential, "unreviewed": f.unreviewed,
		"limit": p.limit + 1,
	})
	return page(rows, err, p, func(r invocationRow) coffersdk.Invocation { return s.viewInvocation(r, true) }, func(r invocationRow) string { return r.ID })
}

// listApprovals returns the invocations that a manager can decide about:
// those that wait, in time and under a grant in force.
func (s *Server) listApprovals(ctx context.Context, c caller, p paging) (coffersdk.Page[coffersdk.Invocation], error) {
	rows, err := s.db.List[invocationRow](ctx, invocationRows+` AND i.id < @before::uuid AND i.state = 'waiting' AND a.expires_at > clock_timestamp()
  AND i.version = c.current_version AND `+inForce+` ORDER BY i.id DESC LIMIT @limit`, cask.Args{
		"tenant": c.tenant, "before": p.before, "limit": p.limit + 1,
	})
	return page(rows, err, p, func(r invocationRow) coffersdk.Invocation { return s.viewInvocation(r, true) }, func(r invocationRow) string { return r.ID })
}

// paging is a position in a list, newest first by ID, which is a UUIDv7.
type paging struct {
	before string
	limit  int
}

// page cuts rows, of which one more than the limit was asked for.
func page[R, V any](rows []R, err error, p paging, view func(R) V, id func(R) string) (coffersdk.Page[V], error) {
	out := coffersdk.Page[V]{Items: []V{}}
	if err != nil {
		return out, err
	}
	if len(rows) > p.limit {
		rows = rows[:p.limit]
		out.Next = id(rows[p.limit-1])
	}
	for _, r := range rows {
		out.Items = append(out.Items, view(r))
	}
	return out, nil
}
