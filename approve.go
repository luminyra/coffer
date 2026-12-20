package coffer

import (
	"context"
	"time"
	"uuid"

	coffersdk "github.com/luminyra/coffer/sdk"
	"github.com/luminyra/ward/authz"
	"github.com/luminyra/writ"
)

// approveInvocation issues the ticket that lets the grant's agent make one
// invocation with the request key Key. Ward has checked that Actor is the
// grantor of Grant, which needs approval. Approving the same request again
// returns the same ticket.
type approveInvocation struct {
	Actor authz.Actor
	Grant authz.Grant
	ID    string
	Key   string
}

type approve struct{ s *Server }

func (h approve) Handle(ctx context.Context, in approveInvocation) (coffersdk.Approval, error) {
	var ticket coffersdk.Approval
	g, owner := in.Grant, tenant(in.Actor)
	err := h.s.db.TxOf(ctx).QueryRowContext(ctx, `INSERT INTO approvals(id,grant_id,grant_version,actor,approver,credential,repository,request_id,expires_at)
     SELECT $1,$2,$3,$4,$5,id,$6,$7,LEAST(now()+interval '5 minutes',$8::timestamptz)
     FROM credentials WHERE id=$9 AND tenant=$10 AND disabled_at IS NULL
     ON CONFLICT(grant_id,request_id) DO UPDATE SET request_id=excluded.request_id
     RETURNING id::text`, uuid.NewV7().String(), g.ID, g.Version, g.Subject, in.Actor.User, g.Repository, in.Key, g.Expires, in.ID, owner).Scan(&ticket.ID)
	if err != nil {
		return ticket, err
	}
	writ.Raise(ctx, &approvalIssued{Name: "credential.approve", Aggregate: in.ID, At: time.Now(),
		Tenant: owner, By: in.Actor.User, Request: in.Key})
	return ticket, nil
}

// approvalIssued records that By approved the request Request.
type approvalIssued struct {
	writ.EventMeta
	Tenant  string
	By      string
	Request string
}
