package coffer

import (
	"context"
	"encoding/json"

	"github.com/luminyra/cask"
	"github.com/luminyra/coffer/internal/domain"
	"github.com/luminyra/seal/safe"
	"github.com/luminyra/writ"
)

// credentials stores the credential aggregates and their sealed secret
// versions, in the transaction of the context.
type credentials struct {
	db   *cask.DB
	keys *safe.Keyring
}

// create inserts a new credential and reports whether it did: false when
// its tenant, creator and registration were registered before.
func (r credentials) create(ctx context.Context, c *domain.Credential) (bool, error) {
	result, err := r.db.TxOf(ctx).ExecContext(ctx, `INSERT INTO credentials(id,tenant,creator,registration_id,fingerprint,current_version,revision)
  VALUES ($1,$2,$3,$4,$5,$6,1) ON CONFLICT (tenant,creator,registration_id) DO NOTHING`,
		c.ID(), c.Tenant, c.Creator, c.Registration, c.Fingerprint, c.Current)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	if err != nil || n == 0 {
		return false, err
	}
	writ.Track(ctx, c)
	return true, nil
}

// registered loads the credential that a creator registered with a request
// key.
func (r credentials) registered(ctx context.Context, tenant, creator, registration string) (*domain.Credential, error) {
	return r.scan(r.db.TxOf(ctx).QueryRowContext(ctx, selectCredential+`
  WHERE tenant=$1 AND creator=$2 AND registration_id=$3`, tenant, creator, registration))
}

// load locks and loads a credential of tenant. A credential of another
// tenant is sql.ErrNoRows, like a missing one. The lock makes concurrent
// changes, and invocation claims, apply one after the other.
func (r credentials) load(ctx context.Context, id, tenant string) (*domain.Credential, error) {
	return r.scan(r.db.TxOf(ctx).QueryRowContext(ctx, selectCredential+`
  WHERE id=$1 AND tenant=$2 FOR UPDATE OF c`, id, tenant))
}

const selectCredential = `SELECT id::text,revision,tenant,creator,registration_id,fingerprint,current_version,
  (SELECT max(version) FROM credential_versions WHERE credential=c.id),disabled_at IS NOT NULL
  FROM credentials c`

func (r credentials) scan(row interface{ Scan(...any) error }) (*domain.Credential, error) {
	var c domain.Credential
	var id string
	var revision int64
	if err := row.Scan(&id, &revision, &c.Tenant, &c.Creator, &c.Registration, &c.Fingerprint, &c.Current, &c.Latest, &c.Disabled); err != nil {
		return nil, err
	}
	c.Root = writ.LoadRoot(id, revision)
	return &c, nil
}

// save writes a changed credential, only at the revision it was loaded at:
// a credential changed since is writ.ErrConflict.
func (r credentials) save(ctx context.Context, c *domain.Credential) error {
	result, err := r.db.TxOf(ctx).ExecContext(ctx, `UPDATE credentials SET current_version=$2,
  disabled_at=CASE WHEN $3::boolean THEN COALESCE(disabled_at,now()) END, revision=$4
  WHERE id=$1 AND revision=$5`, c.ID(), c.Current, c.Disabled, c.Next(), c.Version())
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return writ.Conflict("credential", c.ID(), c.Version())
	}
	writ.Track(ctx, c)
	return nil
}

// seal stores version of the credential's secret, sealed and bound to its
// tenant, credential and version.
func (r credentials) seal(ctx context.Context, c *domain.Credential, version int64, secret string) error {
	ciphertext := r.keys.SealStringStrict(secret, associatedData(c.Tenant, c.ID(), version))
	_, err := r.db.TxOf(ctx).ExecContext(ctx, "INSERT INTO credential_versions(credential,version,ciphertext) VALUES ($1,$2,$3)", c.ID(), version, ciphertext)
	return err
}

// verify authenticates the sealed version of the credential's secret
// without returning it.
func (r credentials) verify(ctx context.Context, c *domain.Credential, version int64) error {
	var ciphertext string
	err := r.db.TxOf(ctx).QueryRowContext(ctx, "SELECT ciphertext FROM credential_versions WHERE credential=$1 AND version=$2", c.ID(), version).Scan(&ciphertext)
	if err != nil {
		return err
	}
	_, err = r.keys.OpenStringStrict(ciphertext, associatedData(c.Tenant, c.ID(), version))
	return err
}

func associatedData(owner, id string, version int64) string {
	data, _ := json.Marshal([]any{"coffer/github/v1", owner, id, version})
	return string(data)
}
