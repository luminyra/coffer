package coffer

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"uuid"

	coffersdk "github.com/luminyra/coffer/sdk"
	"github.com/luminyra/wake"
	"github.com/luminyra/ward/authz"
)

// Keep timeouts virtual. A late authoritative response may still complete
// the original claim. No reconciliation path ever resends a request.
const effectiveState = `CASE WHEN state='pending' AND started_at<now()-interval '1 minute' THEN 'unknown' ELSE state END`

func (s *Server) recoverOperation(ctx context.Context, token, id, key string, in coffersdk.Invocation) (op coffersdk.Operation, err error) {
	d, err := s.ward.Check(ctx, token, authz.Check{GrantID: in.Grant, Scope: scope(id, in.Repository)})
	if err != nil {
		return op, err
	}
	if d.Effect != authz.NeedsApproval || d.Grantor == "" {
		return op, coffersdk.ErrDenied
	}
	owner := d.Actor
	owner.User = d.Grantor
	var body []byte
	err = s.db.Pool().QueryRowContext(ctx, `SELECT o.id::text,o.version,`+effectiveState+`,o.result
 FROM operations o JOIN credentials c ON c.id=o.credential AND c.tenant=o.tenant
 JOIN approvals a ON a.grant_id=o.grant_id AND a.credential=c.id AND a.request_id=o.request_id
 AND a.actor=o.actor AND a.repository=o.repository
 WHERE o.tenant=$1 AND o.actor=$2 AND o.credential=$3 AND o.grant_id=$4 AND o.repository=$5
 AND o.request_id=$6 AND a.approver=$7 AND a.grant_version=$8 AND a.consumed_at IS NOT NULL
 AND c.disabled_at IS NULL`, tenant(owner), d.Actor.User, id, in.Grant, in.Repository, key, d.Grantor, d.Version).Scan(&op.ID, &op.Version, &op.State, &body)
	if errors.Is(err, sql.ErrNoRows) {
		return coffersdk.Operation{State: "unknown"}, nil
	}
	if err == nil && op.State == "success" {
		err = json.Unmarshal(body, &op.Issues)
	}
	return op, err
}

func (s *Server) unresolved(ctx context.Context, owner, id string) ([]coffersdk.Unresolved, error) {
	rows, err := s.db.Pool().QueryContext(ctx, `SELECT id::text,request_id,COALESCE(upstream_id,''),started_at FROM operations o
 WHERE tenant=$1 AND credential=$2 AND state IN ('pending','unknown') AND (`+effectiveState+`)='unknown'
 AND NOT EXISTS(SELECT 1 FROM operation_reviews WHERE operation_id=o.id)
 ORDER BY started_at,id LIMIT 100`, owner, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []coffersdk.Unresolved{}
	for rows.Next() {
		var item coffersdk.Unresolved
		if err := rows.Scan(&item.ID, &item.Request, &item.Upstream, &item.Started); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// Resolve records dispatch evidence only. Seeing a provider request does
// not establish business success or allow inventing missing response data.
func (s *Server) resolve(ctx context.Context, a authz.Actor, id string, in coffersdk.Review) error {
	u, err := uuid.Parse(in.Operation)
	if err != nil || u.String() != in.Operation || !requestKey.MatchString(in.Evidence) || (in.Finding != "observed" && in.Finding != "absent") {
		return coffersdk.ErrInvalid
	}
	return s.db.Tx(ctx, func(ctx context.Context) error {
		tx := s.db.TxOf(ctx)
		var state, key string
		err := tx.QueryRowContext(ctx, "SELECT "+effectiveState+",request_id FROM operations WHERE tenant=$1 AND credential=$2 AND id=$3 FOR UPDATE", tenant(a), id, in.Operation).Scan(&state, &key)
		if err != nil {
			return err
		}
		if state != "unknown" {
			return coffersdk.ErrConflict
		}
		r, err := tx.ExecContext(ctx, `INSERT INTO operation_reviews(operation_id,reviewer,finding,evidence_ref) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`, in.Operation, a.User, in.Finding, in.Evidence)
		if err != nil {
			return err
		}
		if n, err := r.RowsAffected(); err != nil || n != 1 {
			return coffersdk.ErrConflict
		}
		_, err = s.audit.Record(ctx, wake.Event{Stream: tenant(a), Actor: wake.UserActor(a.User), Action: "credential.review", Resource: wake.Resource{Type: "credential", ID: id}, Outcome: wake.Success, RequestID: key, TraceID: in.Operation, Reason: in.Finding, Attrs: map[string]any{"evidence_ref": in.Evidence}})
		return err
	})
}
