package coffer

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
	"uuid"

	coffersdk "github.com/luminyra/coffer/sdk"
	"github.com/luminyra/wake"
	"github.com/luminyra/ward/authz"
)

func scope(id, repo string) authz.Scope {
	return authz.Scope{Target: "coffer", Resource: id, Action: authz.Issues, Repository: repo}
}

func (s *Server) approve(ctx context.Context, token, id, key string, input coffersdk.Invocation) (coffersdk.Approval, error) {
	var ticket coffersdk.Approval
	g, err := s.ward.Get(ctx, token, input.Grant)
	if err != nil {
		return ticket, err
	}
	a, err := s.ward.Current(ctx, token)
	if err != nil {
		return ticket, err
	}
	if !a.Manager || a.User != g.Grantor || a.App != g.App || a.Org != g.Org || g.Scope != scope(id, input.Repository) || !g.Approval || g.Revoked != nil || !g.Expires.After(time.Now()) {
		return ticket, coffersdk.ErrDenied
	}
	return s.cmd.approve.Handle(ctx, approveInvocation{Actor: a, Grant: g, ID: id, Key: key})
}

type invocation struct {
	d              authz.Decision
	owner, id, key string
	input          coffersdk.Invocation
	op             coffersdk.Operation
}

// audit returns the Wake event of a step of the invocation: the agent's,
// on behalf of the grantor when there is one.
func (i *invocation) audit(outcome wake.Outcome, reason string) wake.Event {
	actor := wake.AgentActor(i.d.Actor.User)
	if i.d.Grantor != "" {
		actor = actor.For(wake.UserActor(i.d.Grantor).Principal())
	}
	return wake.Event{
		Stream: i.owner, Actor: actor, Action: authz.Issues, Resource: wake.Resource{Type: "credential", ID: i.id},
		Outcome: outcome, Reason: reason, RequestID: i.key, TraceID: i.op.ID,
		Attrs: map[string]any{"version": i.op.Version, "decision_id": i.d.ID, "grant_id": i.input.Grant, "repository_id": i.input.Repository, "session": i.d.Actor.Session},
	}
}

// logCall audits a refused invocation outside any transaction.
func (s *Server) logCall(ctx context.Context, i *invocation, outcome wake.Outcome, reason string) error {
	_, err := s.audit.Record(ctx, i.audit(outcome, reason))
	return err
}

func (s *Server) invoke(ctx context.Context, token, id, key string, input coffersdk.Invocation) (coffersdk.Operation, error) {
	var empty coffersdk.Operation
	repo, err := strconv.ParseUint(input.Repository, 10, 63)
	grant, parseErr := uuid.Parse(input.Grant)
	if err != nil || repo == 0 || strconv.FormatUint(repo, 10) != input.Repository || parseErr != nil || grant.String() != input.Grant {
		return empty, coffersdk.ErrInvalid
	}
	d, err := s.ward.Check(ctx, token, authz.Check{GrantID: input.Grant, Scope: scope(id, input.Repository)})
	if err != nil {
		// Without Ward the caller is unauthenticated, so the failure must
		// not reach any tenant's audit stream: anyone who knows a credential
		// id could otherwise write into it. Log it for the operator instead.
		if errors.Is(err, authz.ErrUnavailable) {
			slog.WarnContext(ctx, "ward unavailable for invocation", slog.String("credential", id), slog.String("request_id", key))
		}
		return empty, err
	}
	owner := d.Actor
	if d.Grantor != "" {
		owner.User = d.Grantor
	}
	i := invocation{d: d, owner: tenant(owner), id: id, key: key, input: input}
	if d.Effect != authz.Allow && d.Effect != authz.NeedsApproval {
		if err = s.logCall(ctx, &i, wake.Denied, d.Reason); err != nil {
			return empty, err
		}
		return empty, coffersdk.ErrDenied
	}
	claim, err := s.cmd.claim.Handle(ctx, claimOperation{i})
	i = claim.call
	if err != nil {
		if errors.Is(err, coffersdk.ErrApproval) || errors.Is(err, sql.ErrNoRows) {
			if auditErr := s.logCall(ctx, &i, wake.Denied, "inactive_or_unapproved"); auditErr != nil {
				return empty, auditErr
			}
		}
		return empty, err
	}
	secret := claim.secret
	if secret == "" {
		return i.op, nil
	}
	// A committed claim is never issued again, including after a lost
	// response, so the call outlives the caller: a client that disconnects
	// now must not leave the operation unknown. The GitHub client's own
	// timeout bounds it.
	detached := context.WithoutCancel(ctx)
	state, issues, upstream := s.list(detached, secret, input.Repository)
	i.op.State, i.op.Issues = state, issues
	finish, cancel := context.WithTimeout(detached, 5*time.Second)
	defer cancel()
	_, err = s.cmd.finish.Handle(finish, finishOperation{call: &i, state: state, issues: issues, upstream: upstream})
	return i.op, err
}

func (s *Server) list(ctx context.Context, secret, repo string) (string, []coffersdk.Issue, string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/repositories/"+repo+"/issues", nil)
	if err != nil {
		slog.ErrorContext(ctx, "github request not built", slog.String("repository", repo), slog.Any("error", err))
		return "failed", nil, ""
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("Accept", "application/vnd.github+json")
	res, err := s.github.Do(req)
	if err != nil {
		// The error names the URL, never the Authorization header.
		slog.WarnContext(ctx, "github call outcome unknown", slog.String("repository", repo), slog.Any("error", err))
		return "unknown", nil, ""
	}
	defer res.Body.Close()
	ref := res.Header.Get("X-GitHub-Request-Id")
	if strings.Contains(ref, secret) || len(ref) > 128 {
		ref = ""
	}
	if res.StatusCode != 200 {
		slog.WarnContext(ctx, "github call failed", slog.String("repository", repo), slog.Int("status", res.StatusCode), slog.String("upstream_id", ref))
		return "failed", nil, ref
	}
	var rows []struct {
		coffersdk.Issue
		PullRequest json.RawMessage `json:"pull_request"`
	}
	dec := json.NewDecoder(io.LimitReader(res.Body, 4<<20))
	if dec.Decode(&rows) != nil {
		// The decoding error may quote the body, which may echo the secret.
		slog.WarnContext(ctx, "github response unreadable", slog.String("repository", repo), slog.String("upstream_id", ref))
		return "unknown", nil, ref
	}
	var issues []coffersdk.Issue
	for _, row := range rows {
		if row.PullRequest != nil {
			continue
		}
		if strings.Contains(row.Title, secret) || strings.Contains(row.State, secret) {
			return "failed", nil, ref
		}
		issues = append(issues, row.Issue)
	}
	return "success", issues, ref
}

func (s *Server) operation(ctx context.Context, token, id string) (coffersdk.Operation, error) {
	var op coffersdk.Operation
	var actor, owner string
	var q authz.Check
	err := s.db.Pool().QueryRowContext(ctx, "SELECT tenant,actor,credential::text,grant_id::text,repository FROM operations WHERE id=$1", id).Scan(&owner, &actor, &q.Resource, &q.GrantID, &q.Repository)
	if err != nil {
		return op, err
	}
	q.Target, q.Action = "coffer", authz.Issues
	d, err := s.ward.Check(ctx, token, q)
	if err != nil {
		return op, err
	}
	a := d.Actor
	if d.Grantor != "" {
		a.User = d.Grantor
	}
	if (d.Effect != authz.Allow && d.Effect != authz.NeedsApproval) || actor != d.Actor.User || tenant(a) != owner {
		return op, coffersdk.ErrDenied
	}
	op.ID = id
	err = s.db.Pool().QueryRowContext(ctx, `SELECT o.version,`+effectiveState+`
 FROM operations o JOIN credentials c ON c.id=o.credential WHERE o.id=$1 AND c.disabled_at IS NULL`, id).Scan(&op.Version, &op.State)
	return op, err
}
