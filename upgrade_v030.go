package coffer

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/luminyra/cask"
	"github.com/luminyra/wake"
)

// UpgradeReport counts rows converted or archived by UpgradeV030.
// Disabled counts only credentials disabled by the upgrade.
type UpgradeReport struct {
	Credentials, Versions, Disabled, Invocations, Pending, Results, Approvals, Events int64
}

const (
	v030Checksum   = "488a2c9f699ae0a5095c6b7d524dd0c8fc7b714a68981552b5642f0500de07ea"
	targetChecksum = "2bc3840ea676553b5d047a037a8b22af42799e2b5f514c799008bc2f5723f227"
)

// UpgradeV030 migrates a stopped v0.3.0 installation. Supply DB, Keys,
// DigestKey and the retention settings of the destination. With apply false
// it performs the same work, including deferred checks, then rolls back.
// It never calls Ward or a provider and never creates a grant.
func UpgradeV030(ctx context.Context, o Options, apply bool) (UpgradeReport, error) {
	if o.DB == nil || o.DB.TxOf(ctx) != nil || o.Keys == nil || len(o.DigestKey) != 32 || o.Retention.Results < 0 || o.Retention.Params < 0 {
		return UpgradeReport{}, errors.New("expected a standalone database, keyring, digest key and valid retention")
	}
	initial, err := migrations.ReadFile("migrations/0001_init.sql")
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(initial)) != targetChecksum {
		return UpgradeReport{}, errors.New("unexpected target migration")
	}
	var report UpgradeReport
	preview := errors.New("preview completed")
	err = o.DB.Tx(ctx, func(ctx context.Context) error {
		report = UpgradeReport{}
		tx := o.DB.TxOf(ctx)
		if _, err := tx.ExecContext(ctx, `SET LOCAL lock_timeout = '10s';
SELECT pg_advisory_xact_lock(-5764036340135294143); -- cask_migrate
SELECT set_config('search_path', quote_ident(current_schema()) || ', pg_temp', true);
LOCK TABLE cask_migrations IN ACCESS EXCLUSIVE MODE`); err != nil {
			return err
		}
		var matches bool
		if err := tx.QueryRowContext(ctx, `SELECT count(*) = 1 AND bool_and(version = 1 AND name = '0001_init.sql'
 AND finished_at IS NOT NULL AND checksum = $1) FROM cask_migrations`, v030Checksum).Scan(&matches); err != nil {
			return err
		}
		if !matches {
			return errors.New("expected only the completed coffer v0.3.0 migration")
		}
		store, err := wake.NewSQL(o.DB, wake.SQLConfig{})
		if err != nil {
			return err
		}
		if err := store.CreateTables(ctx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, prepareV030); err != nil {
			return fmt.Errorf("prepare v0.3.0 tables: %w", err)
		}
		if _, err := tx.ExecContext(ctx, string(initial)); err != nil {
			return fmt.Errorf("create current tables: %w", err)
		}
		if err := report.convert(ctx, o); err != nil {
			return err
		}
		if err := beginAudit(ctx, o.DB, store); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `SET CONSTRAINTS ALL IMMEDIATE;
DROP TABLE operation_reviews, operations, old_versions, old_credentials`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE cask_migrations SET checksum = $1 WHERE version = 1", targetChecksum); err != nil {
			return err
		}
		if !apply {
			return preview
		}
		return nil
	})
	if err != nil && !errors.Is(err, preview) {
		return UpgradeReport{}, err
	}
	return report, nil
}

// Preserve the old decisions as evidence, separate from live authority.
// v0.3.0 wrote unchained Wake events. Never claim they were hash chained.
const prepareV030 = `
LOCK TABLE credentials, credential_versions, operations, operation_reviews, approvals,
 wake_events, wake_events_heads IN ACCESS EXCLUSIVE MODE;
DO $check$
BEGIN
 IF EXISTS (SELECT FROM wake_events_heads) OR EXISTS (SELECT FROM wake_events WHERE seq <> 0 OR hash <> '' OR prev_hash <> '') THEN
   RAISE EXCEPTION 'unexpected chained audit history';
 END IF;
 IF EXISTS (SELECT FROM operations WHERE id='00000000-0000-0000-0000-000000000000')
 OR EXISTS (SELECT FROM operations o JOIN credentials c ON c.id=o.credential WHERE c.tenant <> o.tenant)
 OR EXISTS (SELECT FROM credentials c WHERE NOT EXISTS (SELECT FROM credential_versions v WHERE v.credential=c.id AND v.version=1))
 OR EXISTS (SELECT FROM operations WHERE state <> 'success' AND result IS NOT NULL AND result <> 'null'::jsonb) THEN
   RAISE EXCEPTION 'inconsistent v0.3.0 credentials or operations';
 END IF;
END
$check$;
CREATE TABLE coffer_v030_audit AS TABLE wake_events;
ALTER TABLE coffer_v030_audit ADD PRIMARY KEY (id);
CREATE INDEX coffer_v030_stream ON coffer_v030_audit(stream, occurred_at, id);
TRUNCATE wake_events;
CREATE TABLE coffer_v030_decisions AS SELECT id, grant_id, decision_id, state FROM operations;
ALTER TABLE coffer_v030_decisions ADD PRIMARY KEY (id);
ALTER TABLE approvals RENAME TO coffer_v030_approvals;
ALTER TABLE coffer_v030_approvals DROP CONSTRAINT approvals_credential_fkey;
ALTER TABLE coffer_v030_approvals RENAME CONSTRAINT approvals_pkey TO coffer_v030_approvals_pkey;
ALTER TABLE credentials RENAME TO old_credentials;
ALTER TABLE old_credentials RENAME CONSTRAINT credentials_pkey TO old_credentials_pkey;
ALTER TABLE old_credentials RENAME CONSTRAINT credentials_tenant_creator_registration_id_key TO old_credentials_request_key;
ALTER TABLE credential_versions RENAME TO old_versions;
ALTER TABLE old_versions RENAME CONSTRAINT credential_versions_pkey TO old_versions_pkey;
CREATE TRIGGER archive BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON coffer_v030_audit
 FOR EACH STATEMENT EXECUTE FUNCTION wake_events_append_only();
CREATE TRIGGER archive BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON coffer_v030_decisions
 FOR EACH STATEMENT EXECUTE FUNCTION wake_events_append_only();
CREATE TRIGGER archive BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON coffer_v030_approvals
 FOR EACH STATEMENT EXECUTE FUNCTION wake_events_append_only();`

func (r *UpgradeReport) convert(ctx context.Context, o Options) error {
	tx := o.DB.TxOf(ctx)
	if err := tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM old_credentials),
 (SELECT count(*) FROM operations), (SELECT count(*) FROM operations WHERE state='pending'),
 (SELECT count(*) FROM coffer_v030_approvals), (SELECT count(*) FROM coffer_v030_audit)`).
		Scan(&r.Credentials, &r.Invocations, &r.Pending, &r.Approvals, &r.Events); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO credentials (id, tenant, name, provider, kind, creator, registration_id, fingerprint,
 current_version, created_at, last_used_at, disabled_at)
 SELECT c.id, c.tenant, 'github-' || c.id, 'github', 'token', c.creator, c.registration_id, c.fingerprint,
 c.current_version, v.created_at, used.last_use, c.disabled_at
 FROM old_credentials c JOIN old_versions v ON v.credential=c.id AND v.version=1
 LEFT JOIN (SELECT credential, max(started_at) AS last_use FROM operations GROUP BY credential) used ON used.credential=c.id`); err != nil {
		return err
	}
	if err := r.secrets(ctx, o); err != nil {
		return err
	}
	// Version zero predates the action catalog. A non-hex digest reserves
	// the key, so even a later grant cannot resubmit this request.
	if _, err := tx.ExecContext(ctx, `INSERT INTO invocations
 (id, tenant, actor, actor_name, request_id, action, action_version, effect, credential, version, grantor,
 params, digest, state, reason, created_at, started_at, upstream_id, result_expires_at)
 SELECT id, tenant, actor, '', request_id, 'github.issues.list', 0, 'read', credential, version, '',
 CASE WHEN started_at + $1 * interval '1 microsecond' > now() THEN jsonb_build_object('repository', repository) END,
 'v0.3.0:' || id, CASE WHEN state='pending' THEN 'unknown' ELSE state END, 'legacy_v030', started_at,
 started_at, COALESCE(upstream_id, ''), CASE WHEN state='success' AND result IS NOT NULL THEN started_at + $2 * interval '1 microsecond' END
 FROM operations`, cmp.Or(o.Retention.Params, 90*24*time.Hour).Microseconds(), cmp.Or(o.Retention.Results, 7*24*time.Hour).Microseconds()); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO invocation_reviews (invocation, reviewer, finding, evidence_ref, reviewed_at) SELECT operation_id, reviewer, finding, evidence_ref, reviewed_at FROM operation_reviews`); err != nil {
		return err
	}
	return r.results(ctx, o)
}

// Work in bounded batches so neither secrets nor large results accumulate.
func (r *UpgradeReport) secrets(ctx context.Context, o Options) error {
	type row struct {
		ID, Tenant, Name, Creator, Registration, Ciphertext string
		Fingerprint                                         []byte
		Version, Current                                    int64
	}
	last := row{ID: firstID}
	for {
		rows, err := o.DB.List[row](ctx, `SELECT c.id::text, c.tenant, c.name, c.creator, c.registration_id AS registration,
 c.fingerprint, c.current_version AS "current", v.ciphertext, v.version FROM old_versions v JOIN credentials c ON c.id=v.credential
 WHERE (v.credential, v.version) > (@id::uuid, @version) ORDER BY v.credential, v.version LIMIT 100`,
			cask.Args{"id": last.ID, "version": last.Version})
		if err != nil || len(rows) == 0 {
			return err
		}
		for _, v := range rows {
			last = v
			ad, _ := json.Marshal([]any{"coffer/github/v1", v.Tenant, v.ID, v.Version})
			secret, err := o.Keys.OpenStringStrict(v.Ciphertext, string(ad))
			if err != nil {
				return fmt.Errorf("cannot open credential %s version %d", v.ID, v.Version)
			}
			tx := o.DB.TxOf(ctx)
			if v.Version == 1 {
				mac := hmac.New(sha256.New, o.DigestKey)
				mac.Write([]byte(v.Tenant + "\x00" + v.Creator + "\x00" + v.Registration + "\x00" + secret))
				if !hmac.Equal(v.Fingerprint, mac.Sum(nil)) {
					return errors.New("registration fingerprint mismatch: verify the original digest key")
				}
				in := registerCredential{Key: v.Registration}
				in.Caller.tenant, in.Caller.ID = v.Tenant, v.Creator
				in.Name, in.Provider, in.Kind, in.Secret = v.Name, "github", "token", secret
				fingerprint, err := in.fingerprint(o.DigestKey)
				if err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, "UPDATE credentials SET fingerprint=$1 WHERE id=$2", fingerprint, v.ID); err != nil {
					return err
				}
			}
			// v0.3.0 allowed short tokens. Neither current nor staged unsafe
			// versions may become usable under the new policy.
			if v.Version >= v.Current && validSecret(secret, time.Time{}) != nil {
				res, err := tx.ExecContext(ctx, "UPDATE credentials SET disabled_at=now() WHERE id=$1 AND disabled_at IS NULL", v.ID)
				if err != nil {
					return err
				}
				n, err := res.RowsAffected()
				if err != nil {
					return err
				}
				r.Disabled += n
			}
			sealed := o.Keys.SealStringStrict(secret, secretData(v.Tenant, v.ID, "github", "token", v.Version))
			if _, err := tx.ExecContext(ctx, `INSERT INTO credential_versions(credential, version, created_at, ciphertext)
 SELECT credential, version, created_at, $3 FROM old_versions WHERE credential=$1 AND version=$2`, v.ID, v.Version, sealed); err != nil {
				return err
			}
			r.Versions++
		}
	}
}

func (r *UpgradeReport) results(ctx context.Context, o Options) error {
	last := firstID
	for {
		rows, err := o.DB.List[struct{ ID, Tenant, Body string }](ctx, `SELECT i.id::text, i.tenant, o.result::text AS body
 FROM operations o JOIN invocations i USING(id) WHERE i.id > @id::uuid AND i.result_expires_at > now()
 ORDER BY i.id LIMIT 8`, cask.Args{"id": last})
		if err != nil || len(rows) == 0 {
			return err
		}
		for _, v := range rows {
			sealed := o.Keys.SealStringStrict(v.Body, resultData(v.Tenant, v.ID))
			if _, err := o.DB.TxOf(ctx).ExecContext(ctx, "UPDATE invocations SET result=$1 WHERE id=$2", sealed, v.ID); err != nil {
				return err
			}
			r.Results++
			last = v.ID
		}
	}
}

func beginAudit(ctx context.Context, db *cask.DB, store *wake.SQL) error {
	audit, err := wake.New(store, wake.Options{Chain: true, ChainOnly: true})
	if err != nil {
		return err
	}
	rows, err := db.List[struct {
		Stream string
		Events int64
	}](ctx, `SELECT stream, count(id) AS events FROM (
 SELECT stream,id FROM coffer_v030_audit UNION ALL SELECT DISTINCT tenant,NULL::uuid FROM credentials
 ) streams GROUP BY stream ORDER BY stream`)
	if err != nil {
		return err
	}
	for _, v := range rows {
		if _, err := audit.Record(ctx, wake.Event{Stream: v.Stream, Actor: wake.ServiceActor("coffer"), Action: "coffer.upgrade",
			Resource: wake.Resource{Type: "database", ID: "v0.3.0"}, Outcome: wake.Success, Attrs: map[string]any{"archived_events": v.Events}}); err != nil {
			return err
		}
	}
	return nil
}
