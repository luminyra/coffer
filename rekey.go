package coffer

import "context"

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
			updated, err := s.cmd.reseal.Handle(ctx, resealVersion{credential: last, owner: r.owner, version: version, stored: r.ciphertext, sealed: sealed})
			if err != nil {
				return changed, err
			}
			if updated {
				changed++
			}
		}
	}
}
