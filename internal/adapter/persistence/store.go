// Package persistence implements coffer's PostgreSQL storage via cask,
// schema migrations and keyring sealing.
package persistence

import (
	"context"
	"database/sql"
	"errors"
	"github.com/luminyra/coffer/migrations"
	"time"

	"github.com/luminyra/cask"
	"github.com/luminyra/coffer/internal/application"
	"github.com/luminyra/coffer/internal/domain"
	coffersdk "github.com/luminyra/coffer/sdk/go"
	"github.com/luminyra/writ"
)

// Migrate applies coffer's PostgreSQL schema migrations to db.
func Migrate(ctx context.Context, db *cask.DB) error {
	return db.Migrate(ctx, migrations.FS)
}

// Store implements application.Store on top of *cask.DB.
type Store struct {
	db *cask.DB
}

var _ application.Store = (*Store)(nil)

// NewStore creates a PostgreSQL Store backed by db.
func NewStore(db *cask.DB) *Store { return &Store{db: db} }

func translateErr(err error) error {
	if errors.Is(err, sql.ErrNoRows) || errors.Is(err, cask.ErrNotFound) {
		return domain.ErrNotFound
	}
	return err
}

// --- Credentials ---

const selectCredential = `SELECT id::text,tenant,name,provider,kind,creator,registration_id,fingerprint,current_version,
  (SELECT max(version) FROM credential_versions WHERE credential=c.id),disabled_at IS NOT NULL
  FROM credentials c`

func scanCredential(row interface{ Scan(...any) error }) (*domain.Credential, error) {
	var c domain.Credential
	var id string
	if err := row.Scan(&id, &c.Tenant, &c.Name, &c.Provider, &c.Kind, &c.Creator, &c.Registration, &c.Fingerprint, &c.Current, &c.Latest, &c.Disabled); err != nil {
		return nil, translateErr(err)
	}
	c.Root = writ.LoadRoot(id, 0)
	return &c, nil
}

func (s *Store) CreateCredential(ctx context.Context, c *domain.Credential) (bool, error) {
	result, err := s.db.Exec(ctx, `INSERT INTO credentials(id,tenant,name,provider,kind,creator,registration_id,fingerprint,current_version)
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

func (s *Store) FindRegisteredCredential(ctx context.Context, tenant, creator, registration string) (*domain.Credential, error) {
	return scanCredential(s.db.Conn(ctx).QueryRowContext(ctx, selectCredential+`
  WHERE tenant=$1 AND creator=$2 AND registration_id=$3`, tenant, creator, registration))
}

func (s *Store) lockCredential(ctx context.Context, id, tenant string) error {
	_, err := s.db.Get[bool](ctx, "SELECT true FROM credentials WHERE id=@id AND tenant=@tenant FOR UPDATE", cask.Args{"id": id, "tenant": tenant})
	return translateErr(err)
}

func (s *Store) LockAndLoadCredential(ctx context.Context, id, tenant string) (*domain.Credential, error) {
	if err := s.lockCredential(ctx, id, tenant); err != nil {
		return nil, err
	}
	return s.FindCredential(ctx, id, tenant)
}

func (s *Store) FindCredential(ctx context.Context, id, tenant string) (*domain.Credential, error) {
	return scanCredential(s.db.Conn(ctx).QueryRowContext(ctx, selectCredential+" WHERE id=$1 AND tenant=$2", id, tenant))
}

func (s *Store) SaveCredential(ctx context.Context, c *domain.Credential) error {
	_, err := s.db.Exec(ctx, `UPDATE credentials SET current_version=@version,
  disabled_at=CASE WHEN @disabled::boolean THEN COALESCE(disabled_at,now()) END
  WHERE id=@id`, cask.Args{"id": c.ID(), "version": c.Current, "disabled": c.Disabled})
	if err != nil {
		return err
	}
	writ.Track(ctx, c)
	return nil
}

func (s *Store) InsertCredentialVersion(ctx context.Context, credentialID string, version int64, ciphertext string, expires time.Time) error {
	_, err := s.db.Exec(ctx, "INSERT INTO credential_versions(credential,version,ciphertext,expires_at) VALUES (@id,@version,@ciphertext,@expires)", cask.Args{
		"id": credentialID, "version": version, "ciphertext": ciphertext,
		"expires": sql.Null[time.Time]{V: expires, Valid: !expires.IsZero()},
	})
	return err
}

func (s *Store) GetCredentialCiphertext(ctx context.Context, credentialID string, version int64) (string, error) {
	ciphertext, err := s.db.Get[string](ctx, "SELECT ciphertext FROM credential_versions WHERE credential=@id AND version=@version AND ciphertext IS NOT NULL", cask.Args{
		"id": credentialID, "version": version,
	})
	if errors.Is(err, cask.ErrNotFound) {
		return "", domain.ErrVersion
	}
	return ciphertext, err
}

func (s *Store) DestroyCredentialVersion(ctx context.Context, credentialID string, version int64) (bool, error) {
	result, err := s.db.Exec(ctx, `UPDATE credential_versions SET ciphertext = NULL, destroyed_at = clock_timestamp()
  WHERE credential = @id AND version = @version AND destroyed_at IS NULL`, cask.Args{"id": credentialID, "version": version})
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n > 0, err
}

func (s *Store) TouchCredentialLastUsed(ctx context.Context, credentialID string) error {
	_, err := s.db.Exec(ctx, "UPDATE credentials SET last_used_at = clock_timestamp() WHERE id = @credential", cask.Args{"credential": credentialID})
	return err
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

func (r credentialRow) record() application.CredentialRecord {
	return application.CredentialRecord{
		ID: r.ID, Name: r.Name, Provider: r.Provider, Kind: r.Kind, Active: r.Active, Version: r.Version,
		ExpiresAt: r.ExpiresAt.Time, CreatedBy: r.CreatedBy, CreatedAt: r.CreatedAt, LastUsedAt: r.LastUsedAt.Time,
	}
}

const credentialRows = `SELECT c.id::text, c.name, c.provider, c.kind, c.disabled_at IS NULL AS active, c.current_version AS version,
  v.expires_at, c.creator AS created_by, c.created_at, c.last_used_at
  FROM credentials c JOIN credential_versions v ON v.credential = c.id AND v.version = c.current_version`

func (s *Store) ListCredentials(ctx context.Context, tenant string, p domain.Paging) ([]application.CredentialRecord, error) {
	rows, err := s.db.List[credentialRow](ctx, credentialRows+` WHERE c.tenant = @tenant AND c.id < @before::uuid ORDER BY c.id DESC LIMIT @limit`, cask.Args{
		"tenant": tenant, "before": p.Before, "limit": p.Limit + 1,
	})
	if err != nil {
		return nil, err
	}
	out := make([]application.CredentialRecord, len(rows))
	for i, r := range rows {
		out[i] = r.record()
	}
	return out, nil
}

func (s *Store) GetCredentialView(ctx context.Context, tenant, id string) (application.CredentialRecord, []coffersdk.CredentialVersion, error) {
	row, err := s.db.Get[credentialRow](ctx, credentialRows+" WHERE c.tenant = @tenant AND c.id = @id", cask.Args{"tenant": tenant, "id": id})
	if err != nil {
		return application.CredentialRecord{}, nil, translateErr(err)
	}
	versions, err := s.db.List[struct {
		Version                int64
		CreatedAt              time.Time
		ExpiresAt, DestroyedAt cask.Time
	}](ctx, "SELECT version, created_at, expires_at, destroyed_at FROM credential_versions WHERE credential = @id ORDER BY version DESC", cask.Args{"id": id})
	if err != nil {
		return application.CredentialRecord{}, nil, err
	}
	out := make([]coffersdk.CredentialVersion, 0, len(versions))
	for _, v := range versions {
		out = append(out, coffersdk.CredentialVersion{Version: v.Version, CreatedAt: v.CreatedAt, ExpiresAt: v.ExpiresAt.Time, DestroyedAt: v.DestroyedAt.Time})
	}
	return row.record(), out, nil
}

// --- Grants & permits ---

// inForce says that the grant g works: it is neither revoked nor expired,
// and its credential c, with the current version v, is neither disabled nor
// expired. clock_timestamp, unlike now, moves on while a transaction waits.
const inForce = `g.revoked_at IS NULL AND g.expires_at > clock_timestamp() AND c.disabled_at IS NULL
  AND (v.expires_at IS NULL OR v.expires_at > clock_timestamp())`

func (s *Store) FindGrantByRequest(ctx context.Context, tenant, callerID, requestKey string) (application.GrantRequestMatch, bool, error) {
	rows, err := s.db.List[application.GrantRequestMatch](ctx, "SELECT id::text, request_digest FROM grants WHERE tenant = @tenant AND grantor = @caller AND request_id = @request", cask.Args{
		"tenant": tenant, "caller": callerID, "request": requestKey,
	})
	if err != nil || len(rows) == 0 {
		return application.GrantRequestMatch{}, false, err
	}
	return rows[0], true, nil
}

func (s *Store) InsertGrant(ctx context.Context, g application.NewGrant) (bool, error) {
	result, err := s.db.Exec(ctx, `INSERT INTO grants (id, tenant, subject, subject_name, grantor, request_id, request_digest, credential,
  action, action_version, constraints, approval, expires_at)
  VALUES (@id, @tenant, @subject, @subject_name, @by, @request, @digest, @credential, @action, @action_version, @constraints, @approval, @expires) ON CONFLICT (tenant, grantor, request_id) DO NOTHING`, cask.Args{
		"id": g.ID, "tenant": g.Tenant, "subject": g.Subject, "subject_name": g.SubjectName, "by": g.Grantor,
		"request": g.RequestID, "digest": g.RequestDigest, "credential": g.Credential, "action": g.Action,
		"action_version": g.ActionVersion, "constraints": cask.JSON[domain.Constraints]{V: g.Constraints}, "approval": g.Approval,
		"expires": g.ExpiresAt,
	})
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n > 0, err
}

func (s *Store) LockAndRevokeGrant(ctx context.Context, id, tenant, by string) (bool, error) {
	revoked, err := s.db.Get[bool](ctx, "SELECT revoked_at IS NOT NULL FROM grants WHERE id = @id AND tenant = @tenant FOR UPDATE", cask.Args{
		"id": id, "tenant": tenant,
	})
	if err != nil {
		return false, translateErr(err)
	}
	if revoked {
		return false, nil
	}
	if _, err := s.db.Exec(ctx, "UPDATE grants SET revoked_at = clock_timestamp(), revoked_by = @by WHERE id = @id", cask.Args{
		"id": id, "by": by,
	}); err != nil {
		return false, err
	}
	return true, nil
}

type grantRow struct {
	ID, Subject, SubjectName, Grantor string
	Credential, CredentialName        string
	Action                            string
	ActionVersion                     int64
	Constraints                       cask.JSON[domain.Constraints]
	Approval                          bool
	CreatedAt, ExpiresAt              time.Time
	RevokedAt                         cask.Time
	RevokedBy                         string
	Live                              bool
}

func (r grantRow) record() application.GrantRecord {
	return application.GrantRecord{
		ID: r.ID, Subject: r.Subject, SubjectName: r.SubjectName, Grantor: r.Grantor,
		Credential: r.Credential, CredentialName: r.CredentialName, Action: r.Action, ActionVersion: r.ActionVersion,
		Constraints: r.Constraints.V, Approval: r.Approval, CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt,
		RevokedAt: r.RevokedAt.Time, RevokedBy: r.RevokedBy, Live: r.Live,
	}
}

const grantRows = `SELECT g.id::text, g.subject, g.subject_name, g.grantor, c.id::text AS credential, c.name AS credential_name,
  g.action, g.action_version, g.constraints, g.approval, g.created_at, g.expires_at, g.revoked_at, COALESCE(g.revoked_by, '') AS revoked_by,
  (` + inForce + `) AS live
  FROM grants g JOIN credentials c ON c.id = g.credential
  JOIN credential_versions v ON v.credential = c.id AND v.version = c.current_version WHERE g.tenant = @tenant`

func (s *Store) GetGrantView(ctx context.Context, tenant, id string) (application.GrantRecord, error) {
	row, err := s.db.Get[grantRow](ctx, grantRows+" AND g.id = @id", cask.Args{"tenant": tenant, "id": id})
	if err != nil {
		return application.GrantRecord{}, translateErr(err)
	}
	return row.record(), nil
}

func (s *Store) ListGrants(ctx context.Context, tenant string, f domain.GrantFilter, p domain.Paging) ([]application.GrantRecord, error) {
	rows, err := s.db.List[grantRow](ctx, grantRows+` AND g.id < @before::uuid AND (@subject = '' OR g.subject = @subject) AND (@credential = '' OR g.credential::text = @credential)
  ORDER BY g.id DESC LIMIT @limit`, cask.Args{
		"tenant": tenant, "before": p.Before, "subject": f.Subject, "credential": f.Credential, "limit": p.Limit + 1,
	})
	if err != nil {
		return nil, err
	}
	out := make([]application.GrantRecord, len(rows))
	for i, r := range rows {
		out[i] = r.record()
	}
	return out, nil
}

func (s *Store) ListActivePermits(ctx context.Context, tenant, callerID, actionName string) ([]application.PermitRecord, error) {
	rows, err := s.db.List[struct {
		ID             string
		Grantor        string
		Action         string
		ActionVersion  int64
		Credential     string
		CredentialName string
		Constraints    cask.JSON[domain.Constraints]
		Approval       bool
		ExpiresAt      time.Time
	}](ctx, `SELECT g.id::text, g.grantor, g.action, g.action_version, c.id::text AS credential, c.name AS credential_name,
  g.constraints, g.approval, g.expires_at
  FROM grants g JOIN credentials c ON c.id = g.credential AND c.tenant = g.tenant
  JOIN credential_versions v ON v.credential = c.id AND v.version = c.current_version
  WHERE g.tenant = @tenant AND g.subject = @caller AND (@name = '' OR g.action = @name) AND `+inForce+`
  ORDER BY g.approval, g.expires_at DESC, g.id`, cask.Args{"tenant": tenant, "caller": callerID, "name": actionName})
	if err != nil {
		return nil, err
	}
	out := make([]application.PermitRecord, len(rows))
	for i, r := range rows {
		out[i] = application.PermitRecord{
			ID: r.ID, Grantor: r.Grantor, Action: r.Action, Credential: r.Credential, CredentialName: r.CredentialName,
			Constraints: r.Constraints.V, Approval: r.Approval, ExpiresAt: r.ExpiresAt,
			ActionVersion: r.ActionVersion,
		}
	}
	return out, nil
}

// --- Invocations & approvals ---

func (s *Store) FindPriorInvocation(ctx context.Context, tenant, callerID, requestKey string) (application.PriorInvocation, bool, error) {
	prior, err := s.db.Get[application.PriorInvocation](ctx, `SELECT i.credential::text, COALESCE(i.grant_id::text, '') AS "grant",
  COALESCE(CASE WHEN a.decision = 'approved' THEN a.decided_by END, '') AS approver
  FROM invocations i LEFT JOIN approvals a ON a.invocation = i.id
  WHERE i.tenant = @tenant AND i.actor = @caller AND i.request_id = @request`, cask.Args{
		"tenant": tenant, "caller": callerID, "request": requestKey,
	})
	if errors.Is(err, cask.ErrNotFound) {
		return application.PriorInvocation{}, false, nil
	}
	if err != nil {
		return application.PriorInvocation{}, false, err
	}
	return prior, true, nil
}

func (s *Store) LockGrantForSubmit(ctx context.Context, grantID, tenant, callerID string) error {
	_, err := s.db.Get[string](ctx, `SELECT id::text FROM grants WHERE id = @grant AND tenant = @tenant AND subject = @caller FOR UPDATE`, cask.Args{
		"grant": grantID, "tenant": tenant, "caller": callerID,
	})
	return translateErr(err)
}

func (s *Store) VerifyGrantInForce(ctx context.Context, grantID, credentialID, actionName string, actionVersion int64) error {
	_, err := s.db.Get[bool](ctx, `SELECT true FROM grants g JOIN credentials c ON c.id = g.credential
  JOIN credential_versions v ON v.credential = c.id AND v.version = c.current_version
  WHERE g.id = @grant AND c.id = @credential AND g.action = @action AND g.action_version = @action_version AND `+inForce, cask.Args{
		"grant": grantID, "credential": credentialID, "action": actionName, "action_version": actionVersion,
	})
	return translateErr(err)
}

func (s *Store) InsertInvocation(ctx context.Context, inv application.NewInvocation) (bool, error) {
	started := "NULL"
	if inv.Started {
		started = "clock_timestamp()"
	}
	result, err := s.db.Exec(ctx, `INSERT INTO invocations (id, tenant, actor, actor_name, actor_owner, request_id, action, action_version, effect,
  credential, version, grant_id, grantor, params, digest, state, started_at)
  VALUES (@id, @tenant, @caller, @caller_name, @caller_owner, @request, @action, @action_version, @effect, @credential, @version, @grant, @grantor, @params::jsonb, @digest, @state, `+started+`)
  ON CONFLICT (tenant, actor, request_id) DO NOTHING`, cask.Args{
		"id": inv.ID, "tenant": inv.Tenant, "caller": inv.Actor, "caller_name": inv.ActorName, "caller_owner": inv.ActorOwner,
		"request": inv.RequestID, "action": inv.Action, "action_version": inv.ActionVersion, "effect": inv.Effect,
		"credential": inv.Credential, "version": inv.Version, "grant": inv.GrantID, "grantor": inv.Grantor,
		"params": inv.Params, "digest": inv.Digest, "state": inv.State,
	})
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n > 0, err
}

func (s *Store) LockInvocationByRequest(ctx context.Context, tenant, callerID, requestKey string) (application.StoredInvocation, error) {
	old, err := s.db.Get[application.StoredInvocation](ctx, `SELECT i.id::text, i.state, i.digest, COALESCE(i.grant_id::text, '') AS "grant", i.version,
  COALESCE(a.decided_by, '') AS approver, COALESCE(a.expires_at > clock_timestamp(), false) AS usable
  FROM invocations i LEFT JOIN approvals a ON a.invocation = i.id
  WHERE i.tenant = @tenant AND i.actor = @caller AND i.request_id = @request FOR UPDATE OF i`, cask.Args{
		"tenant": tenant, "caller": callerID, "request": requestKey,
	})
	return old, translateErr(err)
}

func (s *Store) UpdateInvocationForSubmit(ctx context.Context, id, state string, version int64, grantID, grantor, owner, params string) error {
	_, err := s.db.Exec(ctx, `UPDATE invocations SET state = @state, version = @version, grant_id = @grant, grantor = @grantor, actor_owner = @owner, params = @params::jsonb,
  started_at = CASE WHEN @state = 'pending' THEN clock_timestamp() END WHERE id = @id`, cask.Args{
		"id": id, "state": state, "version": version, "grant": grantID, "grantor": grantor, "owner": owner, "params": params,
	})
	return err
}

func (s *Store) CountOpenApprovals(ctx context.Context, tenant, callerID, excludeID string) (int, error) {
	return s.db.Get[int](ctx, `SELECT count(*) FROM invocations i JOIN approvals a ON a.invocation = i.id
  WHERE i.tenant = @tenant AND i.actor = @by AND i.state IN ('waiting', 'approved') AND a.expires_at > clock_timestamp() AND i.id <> @id`, cask.Args{
		"tenant": tenant, "by": callerID, "id": excludeID,
	})
}

func (s *Store) UpsertApproval(ctx context.Context, invocationID string, waitSeconds int64, permitExpires time.Time) error {
	_, err := s.db.Exec(ctx, `INSERT INTO approvals (invocation, requested_at, expires_at)
  VALUES (@id, clock_timestamp(), LEAST(clock_timestamp() + @seconds * interval '1 second', @expires::timestamptz))
  ON CONFLICT (invocation) DO UPDATE SET requested_at = excluded.requested_at, expires_at = excluded.expires_at,
  decision = NULL, decided_by = NULL, decided_at = NULL, lapsed_at = NULL`, cask.Args{
		"id": invocationID, "seconds": waitSeconds, "expires": permitExpires,
	})
	return err
}

func (s *Store) FinishInvocation(ctx context.Context, id, state, reason string, status int, upstreamID string, result *string, resultTTLSeconds int64) (bool, error) {
	done, err := s.db.Exec(ctx, `UPDATE invocations SET state = @state, reason = @reason, status = NULLIF(@status, 0), upstream_id = @upstream_id,
  finished_at = clock_timestamp(), result = @result::text,
  result_expires_at = CASE WHEN @result::text IS NOT NULL THEN clock_timestamp() + @seconds * interval '1 second' END
  WHERE id = @id AND state IN ('pending', 'unknown')`, cask.Args{
		"id": id, "state": state, "reason": reason, "status": status, "upstream_id": upstreamID,
		"result": result, "seconds": resultTTLSeconds,
	})
	if err != nil {
		return false, err
	}
	n, err := done.RowsAffected()
	return n == 1, err
}

func (s *Store) LockInvocationForDecide(ctx context.Context, id, tenant string) (application.DecideTarget, error) {
	row, err := s.db.Get[application.DecideTarget](ctx,
		"SELECT state, digest, request_id AS request, action, credential::text, COALESCE(params::text, '') AS params FROM invocations WHERE id = @id AND tenant = @tenant FOR UPDATE", cask.Args{
			"id": id, "tenant": tenant,
		})
	return row, translateErr(err)
}

func (s *Store) IsApprovalLive(ctx context.Context, invocationID string) (bool, error) {
	live, err := s.db.Get[bool](ctx, `SELECT a.expires_at > clock_timestamp() AND i.version = c.current_version AND `+inForce+`
  FROM invocations i JOIN approvals a ON a.invocation = i.id JOIN grants g ON g.id = i.grant_id JOIN credentials c ON c.id = i.credential
  JOIN credential_versions v ON v.credential = c.id AND v.version = c.current_version WHERE i.id = @id`, cask.Args{"id": invocationID})
	return live, translateErr(err)
}

func (s *Store) RecordDecision(ctx context.Context, invocationID, decision, reason, decidedBy string, approvedSeconds int64) error {
	if _, err := s.db.Exec(ctx, "UPDATE invocations SET state = @decision, reason = @reason WHERE id = @id", cask.Args{
		"id": invocationID, "decision": decision, "reason": reason,
	}); err != nil {
		return err
	}
	_, err := s.db.Exec(ctx, `UPDATE approvals a SET decision = @decision, decided_by = @by, decided_at = clock_timestamp(),
  expires_at = CASE WHEN @decision = 'approved' THEN LEAST(clock_timestamp() + @seconds * interval '1 second', g.expires_at) ELSE a.expires_at END
  FROM invocations i LEFT JOIN grants g ON g.id = i.grant_id WHERE a.invocation = @id AND i.id = @id`, cask.Args{
		"id": invocationID, "decision": decision, "by": decidedBy, "seconds": approvedSeconds,
	})
	return err
}

func (s *Store) LockInvocationForResolve(ctx context.Context, id, tenant string) (string, string, error) {
	row, err := s.db.Get[struct{ State, Request string }](ctx,
		"SELECT state, request_id AS request FROM invocations WHERE id = @id AND tenant = @tenant FOR UPDATE", cask.Args{
			"id": id, "tenant": tenant,
		})
	return row.State, row.Request, translateErr(err)
}

func (s *Store) InsertInvocationReview(ctx context.Context, invocationID, reviewer, finding, evidence string) (bool, error) {
	result, err := s.db.Exec(ctx, `INSERT INTO invocation_reviews (invocation, reviewer, finding, evidence_ref) VALUES (@id, @by, @finding, @evidence)
  ON CONFLICT DO NOTHING`, cask.Args{"id": invocationID, "by": reviewer, "finding": finding, "evidence": evidence})
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n == 1, err
}

type invocationRow struct {
	ID, Request, Action, Effect, Credential, State, Reason string
	ActionVersion                                          int64
	CreatedAt                                              time.Time
	StartedAt, FinishedAt                                  cask.Time
	Result                                                 string
	ResultExpired                                          bool
	Actor, ActorName, Grantor, Grant, Params, UpstreamID   string
	Status                                                 int
	Constraints                                            cask.JSON[domain.Constraints]
	Digest, DecidedBy                                      string
	ApprovalExpiresAt, DecidedAt                           cask.Time
	Finding, Evidence, Reviewer                            string
	ReviewedAt                                             cask.Time
}

func (r invocationRow) record() application.InvocationRecord {
	return application.InvocationRecord{
		ID: r.ID, Request: r.Request, Action: r.Action, Effect: r.Effect, Credential: r.Credential, State: r.State, Reason: r.Reason,
		ActionVersion: r.ActionVersion, CreatedAt: r.CreatedAt, StartedAt: r.StartedAt.Time, FinishedAt: r.FinishedAt.Time,
		Result: r.Result, ResultExpired: r.ResultExpired, Actor: r.Actor, ActorName: r.ActorName, Grantor: r.Grantor, Grant: r.Grant,
		Params: r.Params, UpstreamID: r.UpstreamID, Status: r.Status, Constraints: r.Constraints.V, Digest: r.Digest,
		DecidedBy: r.DecidedBy, ApprovalExpiresAt: r.ApprovalExpiresAt.Time, DecidedAt: r.DecidedAt.Time,
		Finding: r.Finding, Evidence: r.Evidence, Reviewer: r.Reviewer, ReviewedAt: r.ReviewedAt.Time,
	}
}

const invocationRows = `SELECT i.id::text, i.request_id AS request, i.action, i.action_version, i.effect, c.name AS credential, i.state, i.reason,
  i.created_at, i.started_at, i.finished_at,
  CASE WHEN i.result_expires_at > clock_timestamp() THEN COALESCE(i.result, '') ELSE '' END AS result,
  COALESCE(i.result_expires_at <= clock_timestamp(), false) AS result_expired,
  i.actor, i.actor_name, i.grantor, COALESCE(i.grant_id::text, '') AS "grant", COALESCE(i.params::text, '') AS params, i.upstream_id, COALESCE(i.status, 0) AS status,
  COALESCE(g.constraints, '{}') AS constraints, i.digest, COALESCE(a.decided_by, '') AS decided_by, a.expires_at AS approval_expires_at, a.decided_at,
  COALESCE(r.finding, '') AS finding, COALESCE(r.evidence_ref, '') AS evidence, COALESCE(r.reviewer, '') AS reviewer, r.reviewed_at
  FROM invocations i JOIN credentials c ON c.id = i.credential LEFT JOIN grants g ON g.id = i.grant_id
  JOIN credential_versions v ON v.credential = c.id AND v.version = c.current_version
  LEFT JOIN approvals a ON a.invocation = i.id LEFT JOIN invocation_reviews r ON r.invocation = i.id
  WHERE i.tenant = @tenant`

func (s *Store) GetInvocationView(ctx context.Context, tenant, id, callerFilter string) (application.InvocationRecord, error) {
	query := invocationRows + " AND i.id = @id"
	args := cask.Args{"tenant": tenant, "id": id}
	if callerFilter != "" {
		query += " AND i.actor = @caller"
		args["caller"] = callerFilter
	}
	row, err := s.db.Get[invocationRow](ctx, query, args)
	if err != nil {
		return application.InvocationRecord{}, translateErr(err)
	}
	return row.record(), nil
}

func (s *Store) GetInvocationParamsRaw(ctx context.Context, tenant, id string) (string, error) {
	raw, err := s.db.Get[string](ctx, "SELECT COALESCE(params::text, '') FROM invocations WHERE id = @id AND tenant = @tenant", cask.Args{
		"id": id, "tenant": tenant,
	})
	return raw, translateErr(err)
}

func (s *Store) ListInvocations(ctx context.Context, tenant string, f domain.InvocationFilter, p domain.Paging) ([]application.InvocationRecord, error) {
	rows, err := s.db.List[invocationRow](ctx, invocationRows+` AND i.id < @before::uuid AND (@actor = '' OR i.actor = @actor) AND (@action = '' OR i.action = @action)
  AND (@state = '' OR i.state = @state) AND (NOT @unreviewed::boolean OR r.invocation IS NULL) AND (@credential = '' OR i.credential::text = @credential) ORDER BY i.id DESC LIMIT @limit`, cask.Args{
		"tenant": tenant, "before": p.Before, "actor": f.Actor, "action": f.Action, "state": f.State, "credential": f.Credential, "unreviewed": f.Unreviewed,
		"limit": p.Limit + 1,
	})
	if err != nil {
		return nil, err
	}
	out := make([]application.InvocationRecord, len(rows))
	for i, r := range rows {
		out[i] = r.record()
	}
	return out, nil
}

func (s *Store) ListApprovals(ctx context.Context, tenant string, p domain.Paging) ([]application.InvocationRecord, error) {
	rows, err := s.db.List[invocationRow](ctx, invocationRows+` AND i.id < @before::uuid AND i.state = 'waiting' AND a.expires_at > clock_timestamp()
  AND i.version = c.current_version AND `+inForce+` ORDER BY i.id DESC LIMIT @limit`, cask.Args{
		"tenant": tenant, "before": p.Before, "limit": p.Limit + 1,
	})
	if err != nil {
		return nil, err
	}
	out := make([]application.InvocationRecord, len(rows))
	for i, r := range rows {
		out[i] = r.record()
	}
	return out, nil
}

func (s *Store) GetApprovalEventRecord(ctx context.Context, invocationID string) (application.ApprovalEventRecord, error) {
	r, err := s.db.Get[struct {
		Tenant, Actor, ActorOwner, Grantor, Action, Effect, Credential, CredentialName string
		RequestedAt, ExpiresAt, Now                                                    time.Time
		DecidedBy                                                                      string
		DecidedAt                                                                      cask.Time
	}](ctx, `SELECT i.tenant, i.actor, i.actor_owner, i.grantor, i.action, i.effect, c.id::text AS credential, c.name AS credential_name,
  a.requested_at, a.expires_at, clock_timestamp() AS now, COALESCE(a.decided_by, '') AS decided_by, a.decided_at
  FROM invocations i JOIN approvals a ON a.invocation = i.id JOIN credentials c ON c.id = i.credential WHERE i.id = @id`, cask.Args{"id": invocationID})
	if err != nil {
		return application.ApprovalEventRecord{}, translateErr(err)
	}
	return application.ApprovalEventRecord{
		ID:             invocationID,
		Tenant:         r.Tenant,
		Actor:          r.Actor,
		ActorOwner:     r.ActorOwner,
		Grantor:        r.Grantor,
		Action:         r.Action,
		Effect:         r.Effect,
		Credential:     r.Credential,
		CredentialName: r.CredentialName,
		RequestedAt:    r.RequestedAt,
		ExpiresAt:      r.ExpiresAt,
		Now:            r.Now,
		DecidedBy:      r.DecidedBy,
		DecidedAt:      r.DecidedAt.Time,
	}, nil
}

// --- Upkeep, rekey & principal deletion ---

func (s *Store) SweepPendingInvocations(ctx context.Context, lostAfterSeconds int64) ([]application.SweptInvocation, error) {
	return s.db.List[application.SweptInvocation](ctx, `WITH lost AS (
  SELECT id FROM invocations WHERE state = 'pending' AND started_at < clock_timestamp() - @seconds * interval '1 second'
  ORDER BY tenant, id LIMIT 100 FOR UPDATE SKIP LOCKED), settled AS (
  UPDATE invocations i SET state = CASE effect WHEN 'write' THEN 'unknown' ELSE 'failed' END, reason = 'interrupted', finished_at = clock_timestamp()
  FROM lost WHERE i.id = lost.id RETURNING i.id::text, i.tenant, i.request_id AS request, i.state, i.action)
  SELECT * FROM settled ORDER BY tenant, id`, cask.Args{"seconds": lostAfterSeconds})
}

func (s *Store) LapseExpiredApprovals(ctx context.Context, batch int) ([]application.LapsedApproval, error) {
	return s.db.List[application.LapsedApproval](ctx, `WITH due AS (
  SELECT i.id, i.state IN ('waiting', 'approved') AS open FROM approvals a JOIN invocations i ON i.id = a.invocation
  WHERE a.lapsed_at IS NULL AND a.expires_at <= clock_timestamp() ORDER BY a.expires_at LIMIT @batch FOR UPDATE OF i SKIP LOCKED)
  UPDATE approvals a SET lapsed_at = clock_timestamp() FROM due
  WHERE a.invocation = due.id AND a.lapsed_at IS NULL AND a.expires_at <= clock_timestamp() RETURNING due.id::text, due.open`, cask.Args{"batch": batch})
}

func (s *Store) ListSecretBatchForRekey(ctx context.Context, afterID string, afterVersion int64, limit int) ([]application.RekeyItem, error) {
	return s.db.List[application.RekeyItem](ctx, `SELECT v.credential::text AS id, c.tenant, c.provider, c.kind, v.version, v.ciphertext
  FROM credential_versions v JOIN credentials c ON c.id = v.credential
  WHERE (v.credential, v.version) > (@id::uuid, @version) AND v.ciphertext IS NOT NULL ORDER BY v.credential, v.version LIMIT @limit`,
		cask.Args{"id": afterID, "version": afterVersion, "limit": limit})
}

func (s *Store) ListResultBatchForRekey(ctx context.Context, afterID string, limit int) ([]application.RekeyItem, error) {
	return s.db.List[application.RekeyItem](ctx, `SELECT id::text, tenant, '' AS provider, '' AS kind, 0::bigint AS version, result AS ciphertext
  FROM invocations WHERE (id, 0::bigint) > (@id::uuid, 0::bigint) AND result IS NOT NULL ORDER BY id LIMIT @limit`,
		cask.Args{"id": afterID, "limit": limit})
}

func (s *Store) ResealCredentialVersion(ctx context.Context, id string, version int64, stored, sealed string) (bool, error) {
	res, err := s.db.Exec(ctx, "UPDATE credential_versions SET ciphertext = @sealed WHERE credential = @id AND ciphertext = @stored AND version = @version",
		cask.Args{"sealed": sealed, "id": id, "stored": stored, "version": version})
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func (s *Store) ResealInvocationResult(ctx context.Context, id, stored, sealed string) (bool, error) {
	res, err := s.db.Exec(ctx, "UPDATE invocations SET result = @sealed WHERE id = @id AND result = @stored",
		cask.Args{"sealed": sealed, "id": id, "stored": stored})
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func (s *Store) cleanBatches(ctx context.Context, query string, args cask.Args) (total int64, err error) {
	for {
		done, err := s.db.Exec(ctx, query, args)
		if err != nil {
			return total, err
		}
		n, err := done.RowsAffected()
		total += n
		if err != nil || n < 1000 {
			return total, err
		}
	}
}

func (s *Store) CleanExpiredResults(ctx context.Context) (int64, error) {
	return s.cleanBatches(ctx, `UPDATE invocations SET result = NULL WHERE id IN (
  SELECT id FROM invocations WHERE result IS NOT NULL AND result_expires_at <= clock_timestamp() LIMIT 1000)`, nil)
}

func (s *Store) CleanExpiredParams(ctx context.Context, paramsTTLSeconds int64) (int64, error) {
	age := cask.Args{"seconds": paramsTTLSeconds}
	params, err := s.cleanBatches(ctx, `UPDATE invocations SET params = NULL WHERE id IN (
  SELECT id FROM invocations WHERE params IS NOT NULL AND state NOT IN ('pending', 'waiting', 'approved')
  AND created_at <= clock_timestamp() - @seconds * interval '1 second' LIMIT 1000)`, age)
	if err != nil {
		return params, err
	}
	lapsed, err := s.cleanBatches(ctx, `WITH lapsed AS (
  SELECT i.id FROM invocations i JOIN approvals a ON a.invocation = i.id WHERE i.params IS NOT NULL AND i.state IN ('waiting', 'approved')
  AND a.expires_at <= clock_timestamp() - @seconds * interval '1 second' LIMIT 1000 FOR UPDATE SKIP LOCKED)
  UPDATE invocations i SET params = NULL FROM lapsed WHERE i.id = lapsed.id`, age)
	return params + lapsed, err
}

const (
	principalsQuery = `SELECT subject FROM grants WHERE starts_with(tenant, @app || '/')
  UNION SELECT grantor FROM grants WHERE starts_with(tenant, @app || '/')
  UNION SELECT actor FROM invocations WHERE starts_with(tenant, @app || '/')
  UNION SELECT split_part(tenant, '/', 3) FROM credentials WHERE starts_with(tenant, @app || '/user/')`

	theirsCondition = "(tenant = @own OR actor = @id AND starts_with(tenant, @app || '/'))"
	everybody       = ""
)

func principalKey(app, id string) string { return "coffer/principal/" + app + "/" + id }

func (s *Store) IsPrincipalKnown(ctx context.Context, app, id string) (bool, error) {
	return s.db.Get[bool](ctx, "SELECT @id IN ("+principalsQuery+" UNION SELECT id FROM deleted_principals WHERE app_id = @app)", cask.Args{"app": app, "id": id})
}

func (s *Store) HasSeenApp(ctx context.Context, app string) (bool, error) {
	return s.db.Get[bool](ctx, `SELECT EXISTS (SELECT 1 FROM credentials WHERE starts_with(tenant, @app || '/'))
  OR EXISTS (SELECT 1 FROM deleted_principals WHERE app_id = @app)`, cask.Args{"app": app})
}

// ListActiveApps goes by the credentials, which are never deleted: grants and
// invocations are of one.
func (s *Store) ListActiveApps(ctx context.Context) ([]string, error) {
	return s.db.List[string](ctx, `SELECT split_part(tenant, '/', 1) AS app FROM credentials
  EXCEPT SELECT app_id FROM deleted_principals WHERE id = @everybody ORDER BY app`, cask.Args{"everybody": everybody})
}

func (s *Store) ListActivePrincipals(ctx context.Context, app string) ([]string, error) {
	return s.db.List[string](ctx, "SELECT id FROM ("+principalsQuery+" EXCEPT SELECT id FROM deleted_principals WHERE app_id = @app) p (id) ORDER BY id", cask.Args{"app": app})
}

func (s *Store) GetPrincipalHoldings(ctx context.Context, app, id string) (domain.Holdings, error) {
	return s.db.Get[domain.Holdings](ctx, `SELECT
  (SELECT count(*) FROM credentials WHERE tenant = @own AND disabled_at IS NULL) AS credentials,
  (SELECT count(*) FROM credential_versions v JOIN credentials c ON c.id = v.credential WHERE c.tenant = @own AND v.destroyed_at IS NULL) AS secrets,
  (SELECT count(*) FROM grants WHERE tenant = @own OR subject = @id AND starts_with(tenant, @app || '/')) AS held,
  (SELECT count(*) FROM grants WHERE grantor = @id AND subject <> @id AND tenant <> @own AND starts_with(tenant, @app || '/') AND revoked_at IS NULL) AS given,
  (SELECT count(*) FROM invocations WHERE state IN ('waiting', 'approved') AND `+theirsCondition+`) AS waiting,
  (SELECT count(*) FROM invocations WHERE result IS NOT NULL AND `+theirsCondition+`) AS results`,
		cask.Args{"app": app, "id": id, "own": app + "/user/" + id})
}

func (s *Store) IsDeletedPrincipal(ctx context.Context, app, id string) (bool, error) {
	for _, of := range []string{everybody, id} {
		if _, err := s.db.Exec(ctx, "SELECT pg_advisory_xact_lock_shared(hashtextextended(@key, 0))", cask.Args{"key": principalKey(app, of)}); err != nil {
			return false, err
		}
	}
	return s.db.Get[bool](ctx, "SELECT EXISTS (SELECT 1 FROM deleted_principals WHERE app_id = @app AND id IN (@ids))", cask.Args{"app": app, "ids": []string{everybody, id}})
}

func (s *Store) RemovePrincipalData(ctx context.Context, app, id string, at time.Time, appWide bool) (application.RemovedData, error) {
	var out application.RemovedData
	own, held, given, theirs := "tenant = @own", "(tenant = @own OR subject = @id AND starts_with(tenant, @app || '/'))",
		"grantor = @id AND starts_with(tenant, @app || '/')", theirsCondition
	if appWide {
		const all = "starts_with(tenant, @app || '/')"
		id, own, held, given, theirs = everybody, all, all, "false", all
	}
	if _, err := s.db.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended(@key, 0))", cask.Args{"key": principalKey(app, id)}); err != nil {
		return out, err
	}
	args := cask.Args{"app": app, "id": id, "at": at, "own": app + "/user/" + id}
	fresh, err := s.db.Exec(ctx, "INSERT INTO deleted_principals (app_id, id, deleted_at) VALUES (@app, @id, @at) ON CONFLICT DO NOTHING", args)
	if err != nil {
		return out, err
	}
	if n, err := fresh.RowsAffected(); err != nil || n == 0 {
		return out, err
	}
	out.Applied = true

	if _, err := s.db.Exec(ctx, "SELECT id FROM credentials WHERE "+own+" ORDER BY id FOR UPDATE", args); err != nil {
		return out, err
	}
	if out.DisabledCredentials, err = s.db.List[application.DisabledCredential](ctx,
		"UPDATE credentials SET disabled_at = clock_timestamp() WHERE "+own+" AND disabled_at IS NULL RETURNING id::text, tenant", args); err != nil {
		return out, err
	}
	if out.DestroyedVersions, err = s.db.List[application.DestroyedVersion](ctx,
		`UPDATE credential_versions v SET ciphertext = NULL, destroyed_at = clock_timestamp()
  FROM credentials c WHERE c.id = v.credential AND `+own+` AND v.destroyed_at IS NULL RETURNING c.id::text, c.tenant, v.version`, args); err != nil {
		return out, err
	}
	if out.DeletedGrants, err = s.db.List[application.RemovedGrant](ctx,
		`DELETE FROM grants WHERE `+held+` RETURNING id::text, tenant, subject`, args); err != nil {
		return out, err
	}
	if out.RevokedGrants, err = s.db.List[application.RemovedGrant](ctx,
		`UPDATE grants SET revoked_at = clock_timestamp(), revoked_by = 'ward'
  WHERE `+given+` AND revoked_at IS NULL RETURNING id::text, tenant, subject`, args); err != nil {
		return out, err
	}
	// Read approval event records BEFORE deleting open invocations.
	asked, err := s.db.List[string](ctx, `SELECT i.id::text FROM invocations i JOIN approvals a ON a.invocation = i.id
  WHERE i.state IN ('waiting', 'approved') AND a.lapsed_at IS NULL AND `+theirs+` ORDER BY i.id FOR UPDATE OF i`, args)
	if err != nil {
		return out, err
	}
	for _, invID := range asked {
		rec, err := s.GetApprovalEventRecord(ctx, invID)
		if err != nil {
			return out, err
		}
		out.CanceledApprovals = append(out.CanceledApprovals, rec)
	}
	if out.DeletedInvocations, err = s.db.List[application.RemovedInvocation](ctx,
		`DELETE FROM invocations WHERE state IN ('waiting', 'approved') AND `+theirs+`
  RETURNING id::text, tenant, request_id AS request, action`, args); err != nil {
		return out, err
	}
	if out.ClearedResults, err = s.db.List[application.ClearedResults](ctx,
		"WITH cleared AS (UPDATE invocations SET result = NULL WHERE result IS NOT NULL AND "+theirs+` RETURNING tenant)
  SELECT tenant, count(*) AS count FROM cleared GROUP BY tenant ORDER BY tenant`, args); err != nil {
		return out, err
	}
	return out, nil
}
