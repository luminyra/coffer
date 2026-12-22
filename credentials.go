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
	result, err := r.db.TxOf(ctx).ExecContext(ctx, `INSERT INTO credentials(id,tenant,creator,registration_id,fingerprint,current_version)
  VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (tenant,creator,registration_id) DO NOTHING`,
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

// lock locks a credential of tenant until the transaction ends, so that
// concurrent changes and invocation claims apply one after the other. A
// credential of another tenant is sql.ErrNoRows, like a missing one.
//
// Read the credential in a later statement: one that waits for the lock
// still sees the other tables as they were before it waited.
func (r credentials) lock(ctx context.Context, id, tenant string) error {
	var locked bool
	return r.db.TxOf(ctx).QueryRowContext(ctx, "SELECT true FROM credentials WHERE id=$1 AND tenant=$2 FOR UPDATE", id, tenant).Scan(&locked)
}

// load locks and loads a credential of tenant.
func (r credentials) load(ctx context.Context, id, tenant string) (*domain.Credential, error) {
	if err := r.lock(ctx, id, tenant); err != nil {
		return nil, err
	}
	return r.scan(r.db.TxOf(ctx).QueryRowContext(ctx, selectCredential+" WHERE id=$1", id))
}

const selectCredential = `SELECT id::text,tenant,creator,registration_id,fingerprint,current_version,
  (SELECT max(version) FROM credential_versions WHERE credential=c.id),disabled_at IS NOT NULL
  FROM credentials c`

func (r credentials) scan(row interface{ Scan(...any) error }) (*domain.Credential, error) {
	var c domain.Credential
	var id string
	if err := row.Scan(&id, &c.Tenant, &c.Creator, &c.Registration, &c.Fingerprint, &c.Current, &c.Latest, &c.Disabled); err != nil {
		return nil, err
	}
	c.Root = writ.LoadRoot(id, 0)
	return &c, nil
}

// save writes a changed credential that load locked, so no other change
// came in between.
func (r credentials) save(ctx context.Context, c *domain.Credential) error {
	_, err := r.db.TxOf(ctx).ExecContext(ctx, `UPDATE credentials SET current_version=$2,
  disabled_at=CASE WHEN $3::boolean THEN COALESCE(disabled_at,now()) END
  WHERE id=$1`, c.ID(), c.Current, c.Disabled)
	if err != nil {
		return err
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
