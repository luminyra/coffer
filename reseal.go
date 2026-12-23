package coffer

import (
	"context"

	"github.com/luminyra/cask"
	"github.com/luminyra/wake"
)

// resealValue replaces a ciphertext with one sealed under the primary key,
// unless it changed since it was read. It reports whether it replaced it.
// Version zero is the result of an invocation, any other that of a
// credential's secret, which is audited.
type resealValue struct {
	id, tenant     string
	version        int64
	stored, sealed string
}

type reseal struct{ s *Server }

func (h reseal) Handle(ctx context.Context, in resealValue) (bool, error) {
	query, args := "UPDATE invocations SET result = @sealed WHERE id = @id AND result = @stored", cask.Args{
		"sealed": in.sealed, "id": in.id, "stored": in.stored,
	}
	if in.version > 0 {
		query = "UPDATE credential_versions SET ciphertext = @sealed WHERE credential = @id AND ciphertext = @stored AND version = @version"
		args["version"] = in.version
	}
	res, err := h.s.db.Exec(ctx, query, args)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return false, err
	}
	if in.version > 0 {
		raise(ctx, wake.Event{Actor: wake.SystemActor("rekey"), Stream: in.tenant, Action: "credential.rekey", Resource: wake.Resource{Type: "credential", ID: in.id},
			Outcome: wake.Success, Attrs: map[string]any{"version": in.version}})
	}
	return true, nil
}
