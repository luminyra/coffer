package coffer

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	"github.com/luminyra/cask"
	"github.com/luminyra/coffer/internal/domain"
	coffersdk "github.com/luminyra/coffer/sdk"
	"github.com/luminyra/seal/safe"
	"github.com/luminyra/writ"
)

var credentialName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// credentials stores the credential aggregates and their sealed secret
// versions, in the transaction of the context.
type credentials struct {
	db   *cask.DB
	keys *safe.Keyring
}

// create inserts a new credential and reports whether it did: false when
// its tenant has one with that name or registration.
func (r credentials) create(ctx context.Context, c *domain.Credential) (bool, error) {
	result, err := r.db.Exec(ctx, `INSERT INTO credentials(id,tenant,name,provider,kind,creator,registration_id,fingerprint,current_version)
  VALUES (@id,@tenant,@name,@provider,@kind,@creator,@registration,@fingerprint,@version) ON CONFLICT DO NOTHING`, cask.Args{
		"id": c.ID(), "tenant": c.Tenant, "name": c.Name, "provider": c.Provider, "kind": c.Kind, "creator": c.Creator,
		"registration": c.Registration, "fingerprint": c.Fingerprint, "version": c.Current,
	})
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
	return r.scan(r.db.Conn(ctx).QueryRowContext(ctx, selectCredential+`
  WHERE tenant=$1 AND creator=$2 AND registration_id=$3`, tenant, creator, registration))
}

// lock locks a credential of tenant until the transaction ends, so that
// concurrent changes and invocation claims apply one after the other. A
// credential of another tenant is not found, like a missing one.
//
// Read the credential in a later statement: one that waits for the lock
// still sees the other tables as they were before it waited.
func (r credentials) lock(ctx context.Context, id, tenant string) error {
	_, err := r.db.Get[bool](ctx, "SELECT true FROM credentials WHERE id=@id AND tenant=@tenant FOR UPDATE", cask.Args{"id": id, "tenant": tenant})
	return err
}

// load locks and loads a credential of tenant.
func (r credentials) load(ctx context.Context, id, tenant string) (*domain.Credential, error) {
	if err := r.lock(ctx, id, tenant); err != nil {
		return nil, err
	}
	return r.find(ctx, id, tenant)
}

// find loads a credential of tenant.
func (r credentials) find(ctx context.Context, id, tenant string) (*domain.Credential, error) {
	return r.scan(r.db.Conn(ctx).QueryRowContext(ctx, selectCredential+" WHERE id=$1 AND tenant=$2", id, tenant))
}

const selectCredential = `SELECT id::text,tenant,name,provider,kind,creator,registration_id,fingerprint,current_version,
  (SELECT max(version) FROM credential_versions WHERE credential=c.id),disabled_at IS NOT NULL
  FROM credentials c`

func (r credentials) scan(row interface{ Scan(...any) error }) (*domain.Credential, error) {
	var c domain.Credential
	var id string
	if err := row.Scan(&id, &c.Tenant, &c.Name, &c.Provider, &c.Kind, &c.Creator, &c.Registration, &c.Fingerprint, &c.Current, &c.Latest, &c.Disabled); err != nil {
		return nil, err
	}
	c.Root = writ.LoadRoot(id, 0)
	return &c, nil
}

// save writes a changed credential that load locked, so no other change
// came in between.
func (r credentials) save(ctx context.Context, c *domain.Credential) error {
	_, err := r.db.Exec(ctx, `UPDATE credentials SET current_version=@version,
  disabled_at=CASE WHEN @disabled::boolean THEN COALESCE(disabled_at,now()) END
  WHERE id=@id`, cask.Args{"id": c.ID(), "version": c.Current, "disabled": c.Disabled})
	if err != nil {
		return err
	}
	writ.Track(ctx, c)
	return nil
}

// seal stores version of the credential's secret, sealed and bound to its
// tenant, credential, provider, kind and version.
func (r credentials) seal(ctx context.Context, c *domain.Credential, version int64, secret string, expires time.Time) error {
	ciphertext := r.keys.SealStringStrict(secret, secretData(c.Tenant, c.ID(), c.Provider, c.Kind, version))
	_, err := r.db.Exec(ctx, "INSERT INTO credential_versions(credential,version,ciphertext,expires_at) VALUES (@id,@version,@ciphertext,@expires)", cask.Args{
		"id": c.ID(), "version": version, "ciphertext": ciphertext,
		"expires": sql.Null[time.Time]{V: expires, Valid: !expires.IsZero()},
	})
	return err
}

// open returns the secret of a version of the credential. A version that
// was destroyed or never existed is domain.ErrVersion.
func (r credentials) open(ctx context.Context, c *domain.Credential, version int64) (string, error) {
	ciphertext, err := r.db.Get[string](ctx, "SELECT ciphertext FROM credential_versions WHERE credential=@id AND version=@version AND ciphertext IS NOT NULL", cask.Args{
		"id": c.ID(), "version": version,
	})
	if errors.Is(err, cask.ErrNotFound) {
		return "", domain.ErrVersion
	}
	if err != nil {
		return "", err
	}
	return r.keys.OpenStringStrict(ciphertext, secretData(c.Tenant, c.ID(), c.Provider, c.Kind, version))
}

// secretData is what the ciphertext of a secret is bound to. One moved to
// another row, or a row pointed at another provider, does not open.
func secretData(tenant, id, provider, kind string, version int64) string {
	data, _ := json.Marshal([]any{"coffer/secret/v2", tenant, id, provider, kind, version})
	return string(data)
}

// resultData is what the ciphertext of an invocation's result is bound to.
func resultData(tenant, id string) string {
	data, _ := json.Marshal([]any{"coffer/result/v1", tenant, id})
	return string(data)
}

type credentialRow struct {
	ID, Name, Provider, Kind string
	Active                   bool
	Version                  int64
	ExpiresAt                cask.Time
	CreatedBy                string
	CreatedAt                time.Time
	LastUsedAt               cask.Time
}

func (r credentialRow) view() coffersdk.Credential {
	return coffersdk.Credential{ID: r.ID, Name: r.Name, Provider: r.Provider, Kind: r.Kind, Active: r.Active, Version: r.Version,
		ExpiresAt: r.ExpiresAt.Time, CreatedBy: r.CreatedBy, CreatedAt: r.CreatedAt, LastUsedAt: r.LastUsedAt.Time}
}

const credentialRows = `SELECT c.id::text, c.name, c.provider, c.kind, c.disabled_at IS NULL AS active, c.current_version AS version,
  v.expires_at, c.creator AS created_by, c.created_at, c.last_used_at
  FROM credentials c JOIN credential_versions v ON v.credential = c.id AND v.version = c.current_version`

// listCredentials returns a page of the caller's tenant's credentials.
func (s *Server) listCredentials(ctx context.Context, c caller, p paging) (coffersdk.Page[coffersdk.Credential], error) {
	rows, err := s.db.List[credentialRow](ctx, credentialRows+` WHERE c.tenant = @tenant AND c.id < @before::uuid ORDER BY c.id DESC LIMIT @limit`, cask.Args{
		"tenant": c.tenant, "before": p.before, "limit": p.limit + 1,
	})
	return page(rows, err, p, credentialRow.view, func(r credentialRow) string { return r.ID })
}

// credential returns a credential of the caller's tenant.
func (s *Server) credential(ctx context.Context, c caller, id string) (coffersdk.Credential, error) {
	row, err := s.db.Get[credentialRow](ctx, credentialRows+" WHERE c.tenant = @tenant AND c.id = @id", cask.Args{"tenant": c.tenant, "id": id})
	if err != nil {
		return coffersdk.Credential{}, err
	}
	out := row.view()
	versions, err := s.db.List[struct {
		Version                int64
		CreatedAt              time.Time
		ExpiresAt, DestroyedAt cask.Time
	}](ctx, "SELECT version, created_at, expires_at, destroyed_at FROM credential_versions WHERE credential = @id ORDER BY version DESC", cask.Args{
		"id": id,
	})
	for _, v := range versions {
		out.Versions = append(out.Versions, coffersdk.CredentialVersion{Version: v.Version, CreatedAt: v.CreatedAt, ExpiresAt: v.ExpiresAt.Time, DestroyedAt: v.DestroyedAt.Time})
	}
	return out, err
}

// testCredential asks the provider whether it accepts a version of the
// secret. Both the use of the secret and the answer are audited.
func (s *Server) testCredential(ctx context.Context, c caller, id string, in coffersdk.CredentialTest) (coffersdk.TestResult, error) {
	var none coffersdk.TestResult
	cred, err := s.credentials.find(ctx, id, c.tenant)
	if err != nil {
		return none, err
	}
	if cred.Disabled {
		return none, refuse(coffersdk.ErrConflict, "the credential is disabled")
	}
	version := cmp.Or(in.Version, cred.Current)
	secret, err := s.credentials.open(ctx, cred, version)
	if err != nil {
		return none, err
	}
	if !s.perCredential.Allow(id) {
		return none, errCredentialBusy
	}
	event := managerEvent(c, "credential.test", "credential", id, map[string]any{"version": version})
	event.Outcome = "pending"
	if _, err := s.audit.Record(ctx, event); err != nil {
		return none, err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()
	reason := s.engine.Check(ctx, cred.Provider, secret)
	event.Outcome, event.Reason = "success", reason
	if reason != "" {
		event.Outcome = "failed"
	}
	if _, err := s.audit.Record(ctx, event); err != nil {
		return none, err
	}
	return coffersdk.TestResult{OK: reason == "", Reason: reason}, nil
}
