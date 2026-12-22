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
	"github.com/luminyra/writ"
)

// claimOperation claims an invocation that Ward allowed: it records the
// pending operation, consumes its approval when Ward asks for one, and
// returns the active secret, opened. Repeating a claimed request returns no
// secret, and the call's operation is the stored one.
type claimOperation struct{ call invocation }

// claimed is the invocation as the claim left it, with its operation, and
// the opened secret of a new claim. A refused claim returns it with its
// error, so that it can be audited after the transaction rolls back.
type claimed struct {
	call   invocation
	secret string
}

type claim struct{ s *Server }

func (h claim) Handle(ctx context.Context, in claimOperation) (claimed, error) {
	out := claimed{call: in.call}
	secret, err := h.claim(ctx, &out.call)
	out.secret = secret
	return out, err
}

func (h claim) claim(ctx context.Context, i *invocation) (string, error) {
	d, input := i.d, i.input
	tx := h.s.db.TxOf(ctx)
	if err := h.s.credentials.lock(ctx, i.id, i.owner); err != nil {
		return "", err
	}
	var ciphertext string
	err := tx.QueryRowContext(ctx, `SELECT c.current_version,v.ciphertext FROM credentials c
    JOIN credential_versions v ON c.id=v.credential AND c.current_version=v.version
    WHERE c.id=$1 AND c.disabled_at IS NULL`, i.id).Scan(&i.op.Version, &ciphertext)
	if err != nil {
		return "", err
	}
	i.op.ID = uuid.NewV7().String()
	result, err := tx.ExecContext(ctx, `INSERT INTO operations(id,tenant,actor,grant_id,decision_id,request_id,credential,version,repository,state)
   VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,'pending') ON CONFLICT(tenant,actor,request_id) DO NOTHING`,
		i.op.ID, i.owner, d.Actor.User, input.Grant, d.ID, i.key, i.id, i.op.Version, input.Repository)
	if err != nil {
		return "", err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return "", err
	}
	if n == 0 {
		var data []byte
		err = tx.QueryRowContext(ctx, `SELECT id::text,version,`+effectiveState+`,result FROM operations
     WHERE tenant=$1 AND actor=$2 AND request_id=$3 AND credential=$4 AND grant_id=$5 AND repository=$6`,
			i.owner, d.Actor.User, i.key, i.id, input.Grant, input.Repository).Scan(&i.op.ID, &i.op.Version, &i.op.State, &data)
		if errors.Is(err, sql.ErrNoRows) {
			return "", coffersdk.ErrConflict
		}
		if err != nil {
			return "", err
		}
		if len(data) > 0 {
			return "", json.Unmarshal(data, &i.op.Issues)
		}
		return "", nil
	}
	if d.Effect == authz.NeedsApproval {
		approval, err := uuid.Parse(input.Approval)
		if err != nil {
			return "", coffersdk.ErrApproval
		}
		var consumed string
		err = tx.QueryRowContext(ctx, `UPDATE approvals SET consumed_at=clock_timestamp()
    WHERE id=$1 AND grant_id=$2 AND grant_version=$3 AND actor=$4 AND approver=$5 AND credential=$6 AND repository=$7
    AND request_id=$8 AND expires_at>clock_timestamp() AND consumed_at IS NULL RETURNING id::text`,
			approval.String(), input.Grant, d.Version, d.Actor.User, d.Grantor, i.id, input.Repository, i.key).Scan(&consumed)
		if errors.Is(err, sql.ErrNoRows) {
			return "", coffersdk.ErrApproval
		}
		if err != nil {
			return "", err
		}
	}
	secret, err := h.s.keys.OpenStringStrict(ciphertext, associatedData(i.owner, i.id, i.op.Version))
	if err != nil {
		return "", err
	}
	i.raise(ctx, wake.Pending, "claimed")
	return secret, nil
}

// operationAudited records a step of an invocation, audited with the
// outcome and the reason.
type operationAudited struct {
	writ.EventMeta
	call    invocation
	Outcome wake.Outcome
	Reason  string
}

// raise records the invocation's step, as it stands, for the audit sink.
func (i *invocation) raise(ctx context.Context, outcome wake.Outcome, reason string) {
	writ.Raise(ctx, &operationAudited{Name: authz.Issues, Aggregate: i.id,
		call: *i, Outcome: outcome, Reason: reason})
}
