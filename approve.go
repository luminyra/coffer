package coffer

import (
	"context"
	"database/sql"
	"errors"
	"uuid"

	coffersdk "github.com/luminyra/coffer/sdk"
	"github.com/luminyra/ward/authz"
	"github.com/luminyra/writ"
)

// approveInvocation issues the ticket that lets the grant's agent make one
// invocation with the request key Key. Ward has checked that Actor is the
// grantor of Grant, which needs approval. Approving the same request again
// returns the same ticket while it is unused, unexpired and issued for the
// grant's current version, and audits nothing; an expired ticket, or one
// issued for an older grant version, is replaced by a new one. Approving a
// request whose ticket has been used fails with [coffersdk.ErrConflict].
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
	tx := h.s.db.TxOf(ctx)
	err := tx.QueryRowContext(ctx, `INSERT INTO approvals(id,grant_id,grant_version,actor,approver,credential,repository,request_id,expires_at)
     SELECT $1,$2,$3,$4,$5,id,$6,$7,LEAST(now()+interval '5 minutes',$8::timestamptz)
     FROM credentials WHERE id=$9 AND tenant=$10 AND disabled_at IS NULL
     ON CONFLICT(grant_id,request_id) DO NOTHING
     RETURNING id::text`, uuid.NewV7().String(), g.ID, g.Version, g.Subject, in.Actor.User, g.Repository, in.Key, g.Expires, in.ID, owner).Scan(&ticket.ID)
	if errors.Is(err, sql.ErrNoRows) {
		// Either the credential is not the tenant's active one, which
		// the lookup below also refuses, or the request has a ticket.
		var current, consumed bool
		err = tx.QueryRowContext(ctx, `SELECT a.id::text,a.grant_version=$3 AND a.expires_at>now(),a.consumed_at IS NOT NULL
     FROM approvals a JOIN credentials c ON c.id=a.credential
     WHERE a.grant_id=$1 AND a.request_id=$2 AND c.id=$4 AND c.tenant=$5 AND c.disabled_at IS NULL
     FOR UPDATE OF a`, g.ID, in.Key, g.Version, in.ID, owner).Scan(&ticket.ID, &current, &consumed)
		switch {
		case err != nil:
			return coffersdk.Approval{}, err
		case consumed:
			return coffersdk.Approval{}, coffersdk.ErrConflict
		case current:
			return ticket, nil
		}
		err = tx.QueryRowContext(ctx, `UPDATE approvals SET id=$3,grant_version=$4,actor=$5,approver=$6,repository=$7,
     expires_at=LEAST(now()+interval '5 minutes',$8::timestamptz)
     WHERE grant_id=$1 AND request_id=$2 RETURNING id::text`,
			g.ID, in.Key, uuid.NewV7().String(), g.Version, g.Subject, in.Actor.User, g.Repository, g.Expires).Scan(&ticket.ID)
	}
	if err != nil {
		return coffersdk.Approval{}, err
	}
	writ.Raise(ctx, &approvalIssued{Name: "credential.approve", Aggregate: in.ID,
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
