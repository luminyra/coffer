package coffer

import (
	"context"
	"time"
	"uuid"

	coffersdk "github.com/luminyra/coffer/sdk"
	"github.com/luminyra/ward/authz"
	"github.com/luminyra/writ"
)

// resolveOperation records a manager's review of an unknown operation:
// whether the provider's records show the request, and the evidence. It
// records dispatch evidence only. Seeing a provider request does not
// establish business success or allow inventing missing response data.
type resolveOperation struct {
	Actor authz.Actor
	ID    string
	coffersdk.Review
}

func (in resolveOperation) Validate() error {
	u, err := uuid.Parse(in.Operation)
	if err != nil || u.String() != in.Operation || !requestKey.MatchString(in.Evidence) || (in.Finding != "observed" && in.Finding != "absent") {
		return coffersdk.ErrInvalid
	}
	return nil
}

type resolve struct{ s *Server }

func (h resolve) Handle(ctx context.Context, in resolveOperation) (struct{}, error) {
	tx := h.s.db.TxOf(ctx)
	owner := tenant(in.Actor)
	var state, key string
	err := tx.QueryRowContext(ctx, "SELECT "+effectiveState+",request_id FROM operations WHERE tenant=$1 AND credential=$2 AND id=$3 FOR UPDATE", owner, in.ID, in.Operation).Scan(&state, &key)
	if err != nil {
		return struct{}{}, err
	}
	if state != "unknown" {
		return struct{}{}, coffersdk.ErrConflict
	}
	r, err := tx.ExecContext(ctx, `INSERT INTO operation_reviews(operation_id,reviewer,finding,evidence_ref) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`, in.Operation, in.Actor.User, in.Finding, in.Evidence)
	if err != nil {
		return struct{}{}, err
	}
	if n, err := r.RowsAffected(); err != nil || n != 1 {
		return struct{}{}, coffersdk.ErrConflict
	}
	writ.Raise(ctx, &operationReviewed{Name: "credential.review", Aggregate: in.ID, At: time.Now(),
		Tenant: owner, By: in.Actor.User, Request: key, Operation: in.Operation, Finding: in.Finding, Evidence: in.Evidence})
	return struct{}{}, nil
}

// operationReviewed records that By reviewed the operation Operation of
// the request Request.
type operationReviewed struct {
	writ.EventMeta
	Tenant    string
	By        string
	Request   string
	Operation string
	Finding   string
	Evidence  string
}
