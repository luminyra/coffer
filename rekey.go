package coffer

import (
	"context"
	"fmt"

	"github.com/luminyra/cask"
)

// Rekey authenticates every stored secret and result with the configured
// keyring and seals those under older keys again. A retry after a crash can
// start from the beginning. While rotating, all writers must already seal
// new values with the new primary key.
func (s *Server) Rekey(ctx context.Context) (int, error) {
	var changed int
	type row struct {
		ID, Tenant, Provider, Kind, Ciphertext string
		Version                                int64
	}
	for _, kind := range []struct {
		query string
		data  func(row) string
	}{
		{`SELECT v.credential::text AS id, c.tenant, c.provider, c.kind, v.version, v.ciphertext
   FROM credential_versions v JOIN credentials c ON c.id = v.credential
   WHERE (v.credential, v.version) > (@id::uuid, @version) AND v.ciphertext IS NOT NULL ORDER BY v.credential, v.version LIMIT 100`,
			func(r row) string { return secretData(r.Tenant, r.ID, r.Provider, r.Kind, r.Version) }},
		{`SELECT id::text, tenant, '' AS provider, '' AS kind, 0::bigint AS version, result AS ciphertext
   FROM invocations WHERE (id, 0::bigint) > (@id::uuid, @version) AND result IS NOT NULL ORDER BY id LIMIT 100`,
			func(r row) string { return resultData(r.Tenant, r.ID) }},
	} {
		last := row{ID: firstID}
		for {
			batch, err := s.db.List[row](ctx, kind.query, cask.Args{"id": last.ID, "version": last.Version})
			if err != nil {
				return changed, err
			}
			if len(batch) == 0 {
				break
			}
			for _, r := range batch {
				last = r
				sealed, stale, err := s.keys.ResealStringStrict(r.Ciphertext, kind.data(r))
				if err != nil {
					return changed, fmt.Errorf("%s version %d: %w", r.ID, r.Version, err)
				}
				if !stale {
					continue
				}
				updated, err := s.cmd.reseal.Handle(ctx, resealValue{id: r.ID, tenant: r.Tenant, version: r.Version, stored: r.Ciphertext, sealed: sealed})
				if err != nil {
					return changed, err
				}
				if updated {
					changed++
				}
			}
		}
	}
	return changed, nil
}

const (
	firstID = "00000000-0000-0000-0000-000000000000"
	lastID  = "ffffffff-ffff-ffff-ffff-ffffffffffff"
)
