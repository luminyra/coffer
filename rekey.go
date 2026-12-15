package coffer

import (
	"context"

	"github.com/luminyra/wake"
)

// Rekey authenticates every stored version with the configured keyring.
// A retry after a crash can start from the beginning. While rotating, all
// writers must already seal new values with the new primary key.
func (s *Server) Rekey(ctx context.Context) (int, error) {
	type row struct {
		credential, owner, ciphertext string
		version                       int64
	}
	var changed int
	last := "00000000-0000-0000-0000-000000000000"
	var version int64
	for {
		rows, err := s.db.Pool().QueryContext(ctx, `SELECT credential::text,tenant,version,ciphertext
   FROM credential_versions JOIN credentials ON id=credential
   WHERE (credential,version)>($1::uuid,$2)
   ORDER BY credential,version LIMIT 100`, last, version)
		if err != nil {
			return changed, err
		}
		var batch []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.credential, &r.owner, &r.version, &r.ciphertext); err != nil {
				rows.Close()
				return changed, err
			}
			batch = append(batch, r)
		}
		if err := rows.Err(); err != nil {
			return changed, err
		}
		if len(batch) == 0 {
			return changed, nil
		}
		for _, r := range batch {
			last, version = r.credential, r.version
			sealed, stale, err := s.keys.ResealStringStrict(r.ciphertext, associatedData(r.owner, last, version))
			if err != nil {
				return changed, err
			}
			if !stale {
				continue
			}
			var updated bool
			err = s.db.Tx(ctx, func(ctx context.Context) error {
				res, err := s.db.TxOf(ctx).ExecContext(ctx, "UPDATE credential_versions SET ciphertext=$1 WHERE credential=$2 AND version=$3 AND ciphertext=$4", sealed, last, version, r.ciphertext)
				if err != nil {
					return err
				}
				n, err := res.RowsAffected()
				if err != nil {
					return err
				}
				if n == 0 {
					return nil
				}
				_, err = s.audit.Record(ctx, wake.Event{Actor: wake.SystemActor("rekey"), Stream: r.owner, Action: "credential.rekey", Resource: wake.Resource{Type: "credential", ID: last}, Outcome: wake.Success, Attrs: map[string]any{"version": version}})
				updated = err == nil
				return err
			})
			if err != nil {
				return changed, err
			}
			if updated {
				changed++
			}
		}
	}
}
