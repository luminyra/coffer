package coffer

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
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
	err = s.db.Tx(ctx, func(ctx context.Context) error {
		tx := s.db.TxOf(ctx)
		err := tx.QueryRowContext(ctx, `INSERT INTO approvals(id,grant_id,grant_version,actor,approver,credential,repository,request_id,expires_at)
     SELECT $1,$2,$3,$4,$5,id,$6,$7,LEAST(now()+interval '5 minutes',$8::timestamptz)
     FROM credentials WHERE id=$9 AND tenant=$10 AND disabled_at IS NULL
     ON CONFLICT(grant_id,request_id) DO UPDATE SET request_id=excluded.request_id
     RETURNING id::text`, uuid.NewV7().String(), g.ID, g.Version, g.Subject, a.User, g.Repository, key, g.Expires, id, tenant(a)).Scan(&ticket.ID)
		if err != nil {
			return err
		}
		return s.record(ctx, a, coffersdk.Metadata{ID: id}, "credential.approve", key)
	})
	return ticket, err
}

type invocation struct {
	d              authz.Decision
	owner, id, key string
	input          coffersdk.Invocation
	op             coffersdk.Operation
}

func (s *Server) logCall(ctx context.Context, i *invocation, outcome wake.Outcome, reason string) error {
	actor := wake.AgentActor(i.d.Actor.User)
	if i.d.Grantor != "" {
		actor = actor.For(wake.UserActor(i.d.Grantor).Principal())
	}
	_, err := s.audit.Record(ctx, wake.Event{
		Stream: i.owner, Actor: actor, Action: authz.Issues, Resource: wake.Resource{Type: "credential", ID: i.id},
		Outcome: outcome, Reason: reason, RequestID: i.key, TraceID: i.op.ID,
		Attrs: map[string]any{"version": i.op.Version, "decision_id": i.d.ID, "grant_id": i.input.Grant, "repository_id": i.input.Repository, "session": i.d.Actor.Session},
	})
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
		// Without Ward there is no verified actor. Attribute the failure
		// to this service, never to a principal named by the client.
		if errors.Is(err, authz.ErrUnavailable) {
			var stream string
			if lookupErr := s.db.Pool().QueryRowContext(ctx, "SELECT tenant FROM credentials WHERE id=$1", id).Scan(&stream); lookupErr == nil {
				_, auditErr := s.audit.Record(ctx, wake.Event{Stream: stream, Actor: wake.ServiceActor("coffer"), Action: authz.Issues, Resource: wake.Resource{Type: "credential", ID: id}, Outcome: wake.Failed, Reason: "ward_unavailable", RequestID: key})
				return empty, errors.Join(err, auditErr)
			}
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
	var secret string
	err = s.db.Tx(ctx, func(ctx context.Context) error {
		tx := s.db.TxOf(ctx)
		var ciphertext string
		err := tx.QueryRowContext(ctx, `SELECT c.current_version,v.ciphertext FROM credentials c
    JOIN credential_versions v ON c.id=v.credential AND c.current_version=v.version
    WHERE c.id=$1 AND c.tenant=$2 AND c.disabled_at IS NULL FOR UPDATE OF c`, id, i.owner).Scan(&i.op.Version, &ciphertext)
		if err != nil {
			return err
		}
		i.op.ID = uuid.NewV7().String()
		result, err := tx.ExecContext(ctx, `INSERT INTO operations(id,tenant,actor,grant_id,decision_id,request_id,credential,version,repository,state)
   VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,'pending') ON CONFLICT(tenant,actor,request_id) DO NOTHING`,
			i.op.ID, i.owner, d.Actor.User, input.Grant, d.ID, key, id, i.op.Version, input.Repository)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			var data []byte
			err = tx.QueryRowContext(ctx, `SELECT id::text,version,`+effectiveState+`,result FROM operations
     WHERE tenant=$1 AND actor=$2 AND request_id=$3 AND credential=$4 AND grant_id=$5 AND repository=$6`,
				i.owner, d.Actor.User, key, id, input.Grant, input.Repository).Scan(&i.op.ID, &i.op.Version, &i.op.State, &data)
			if errors.Is(err, sql.ErrNoRows) {
				return coffersdk.ErrConflict
			}
			if err != nil {
				return err
			}
			if len(data) > 0 {
				return json.Unmarshal(data, &i.op.Issues)
			}
			return nil
		}
		if d.Effect == authz.NeedsApproval {
			approval, err := uuid.Parse(input.Approval)
			if err != nil {
				return coffersdk.ErrApproval
			}
			err = tx.QueryRowContext(ctx, `UPDATE approvals SET consumed_at=clock_timestamp()
    WHERE id=$1 AND grant_id=$2 AND grant_version=$3 AND actor=$4 AND approver=$5 AND credential=$6 AND repository=$7
    AND request_id=$8 AND expires_at>clock_timestamp() AND consumed_at IS NULL RETURNING id::text`,
				approval.String(), input.Grant, d.Version, d.Actor.User, d.Grantor, id, input.Repository, key).Scan(&input.Approval)
			if errors.Is(err, sql.ErrNoRows) {
				return coffersdk.ErrApproval
			}
			if err != nil {
				return err
			}
		}
		secret, err = s.keys.OpenStringStrict(ciphertext, associatedData(i.owner, id, i.op.Version))
		if err != nil {
			return err
		}
		return s.logCall(ctx, &i, wake.Pending, "claimed")
	})
	if err != nil {
		if errors.Is(err, coffersdk.ErrApproval) || errors.Is(err, sql.ErrNoRows) {
			if auditErr := s.logCall(ctx, &i, wake.Denied, "inactive_or_unapproved"); auditErr != nil {
				return empty, auditErr
			}
		}
		return empty, err
	}
	if secret == "" {
		return i.op, nil
	}
	// A committed claim is never issued again, including after a lost response.
	state, issues, upstream := s.list(ctx, secret, input.Repository)
	i.op.State, i.op.Issues = state, issues
	finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	err = s.db.Tx(finish, func(ctx context.Context) error {
		data, err := json.Marshal(issues)
		if err != nil {
			return err
		}
		_, err = s.db.TxOf(ctx).ExecContext(ctx, "UPDATE operations SET state=$2,result=$3,upstream_id=$4 WHERE id=$1", i.op.ID, state, data, upstream)
		if err != nil {
			return err
		}
		outcome := wake.Failed
		if state == "success" {
			outcome = wake.Success
		}
		if state == "unknown" {
			outcome = wake.Pending
		}
		return s.logCall(ctx, &i, outcome, state)
	})
	return i.op, err
}

func (s *Server) list(ctx context.Context, secret, repo string) (string, []coffersdk.Issue, string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/repositories/"+repo+"/issues", nil)
	if err != nil {
		return "failed", nil, ""
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("Accept", "application/vnd.github+json")
	res, err := s.github.Do(req)
	if err != nil {
		return "unknown", nil, ""
	}
	defer res.Body.Close()
	ref := res.Header.Get("X-GitHub-Request-Id")
	if strings.Contains(ref, secret) || len(ref) > 128 {
		ref = ""
	}
	if res.StatusCode != 200 {
		return "failed", nil, ref
	}
	var rows []struct {
		coffersdk.Issue
		PullRequest json.RawMessage `json:"pull_request"`
	}
	dec := json.NewDecoder(io.LimitReader(res.Body, 4<<20))
	if dec.Decode(&rows) != nil {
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
	a.User = d.Grantor
	if (d.Effect != authz.Allow && d.Effect != authz.NeedsApproval) || actor != d.Actor.User || tenant(a) != owner {
		return op, coffersdk.ErrDenied
	}
	op.ID = id
	err = s.db.Pool().QueryRowContext(ctx, `SELECT o.version,`+effectiveState+`
 FROM operations o JOIN credentials c ON c.id=o.credential WHERE o.id=$1 AND c.disabled_at IS NULL`, id).Scan(&op.Version, &op.State)
	return op, err
}
