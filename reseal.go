package coffer

import (
	"context"
	"time"

	"github.com/luminyra/writ"
)

// resealVersion replaces the ciphertext of a secret version with one
// sealed under the primary key, unless the stored ciphertext changed since
// it was read. It reports whether it replaced it.
type resealVersion struct {
	credential, owner string
	version           int64
	stored, sealed    string
}

type reseal struct{ s *Server }

func (h reseal) Handle(ctx context.Context, in resealVersion) (bool, error) {
	res, err := h.s.db.TxOf(ctx).ExecContext(ctx, "UPDATE credential_versions SET ciphertext=$1 WHERE credential=$2 AND version=$3 AND ciphertext=$4", in.sealed, in.credential, in.version, in.stored)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return false, err
	}
	writ.Raise(ctx, &versionResealed{Name: "credential.rekey", Aggregate: in.credential, At: time.Now(),
		Tenant: in.owner, Version: in.version})
	return true, nil
}

// versionResealed records that a secret version was sealed again.
type versionResealed struct {
	writ.EventMeta
	Tenant  string
	Version int64
}
