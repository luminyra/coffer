package coffer

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	coffersdk "github.com/luminyra/coffer/sdk"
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
