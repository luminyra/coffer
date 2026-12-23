package coffer

import (
	"context"

	"github.com/luminyra/cask"
	"github.com/luminyra/coffer/internal/domain"
	coffersdk "github.com/luminyra/coffer/sdk"
)

// destroyVersion removes the secret of a version that is not in use, or of
// any version of a disabled credential. The database's own backups and
// write-ahead log keep the ciphertext for as long as they last.
type destroyVersion struct {
	Caller  caller
	ID      string
	Version int64
}

type destroy struct{ s *Server }

func (h destroy) Handle(ctx context.Context, in destroyVersion) (coffersdk.Credential, error) {
	c, err := h.s.credentials.load(ctx, in.ID, in.Caller.tenant)
	if err != nil {
		return coffersdk.Credential{}, err
	}
	if err := c.Destroy(in.Caller.ID, in.Version); err != nil {
		return coffersdk.Credential{}, err
	}
	result, err := h.s.db.Exec(ctx, `UPDATE credential_versions SET ciphertext = NULL, destroyed_at = clock_timestamp()
  WHERE credential = @id AND version = @version AND destroyed_at IS NULL`, cask.Args{"id": in.ID, "version": in.Version})
	if err != nil {
		return coffersdk.Credential{}, err
	}
	if n, err := result.RowsAffected(); err != nil || n == 0 {
		return coffersdk.Credential{}, firstErr(err, domain.ErrVersion)
	}
	if err := h.s.credentials.save(ctx, c); err != nil {
		return coffersdk.Credential{}, err
	}
	return h.s.credential(ctx, in.Caller, in.ID)
}

// firstErr returns err, or fallback when it is nil.
func firstErr(err, fallback error) error {
	if err != nil {
		return err
	}
	return fallback
}
