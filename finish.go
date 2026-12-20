package coffer

import (
	"context"
	"encoding/json"

	coffersdk "github.com/luminyra/coffer/sdk"
	"github.com/luminyra/wake"
)

// finishOperation records the upstream's answer to a claimed invocation:
// its state, the issues it returned and the provider's request ID.
type finishOperation struct {
	call     *invocation
	state    string
	issues   []coffersdk.Issue
	upstream string
}

type finish struct{ s *Server }

func (h finish) Handle(ctx context.Context, in finishOperation) (struct{}, error) {
	data, err := json.Marshal(in.issues)
	if err != nil {
		return struct{}{}, err
	}
	_, err = h.s.db.TxOf(ctx).ExecContext(ctx, "UPDATE operations SET state=$2,result=$3,upstream_id=$4 WHERE id=$1", in.call.op.ID, in.state, data, in.upstream)
	if err != nil {
		return struct{}{}, err
	}
	outcome := wake.Failed
	switch in.state {
	case "success":
		outcome = wake.Success
	case "unknown":
		outcome = wake.Pending
	}
	in.call.raise(ctx, outcome, in.state)
	return struct{}{}, nil
}
