package coffer

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/luminyra/cask"
	coffersdk "github.com/luminyra/coffer/sdk"
	"github.com/luminyra/wake"
)

// PrincipalDeleted removes what coffer keeps for a user or a machine whom
// ward deleted from an app:
//
//   - the grants to them, and their invocations that wait for approval or were
//     approved and have not run, are deleted; the results that only they could
//     read, too;
//   - the grants they made to others are revoked: without them, nobody vouches
//     for these;
//   - of a user's own tenant, all grants and waiting invocations are deleted,
//     and the credentials are disabled and their secrets destroyed.
//
// The audit stays, and has each of these steps. So does the record of the
// invocations that ran. A deletion that is told again changes nothing.
func (s *Server) PrincipalDeleted(ctx context.Context, app, id string, at time.Time) error {
	_, err := s.DeletePrincipal(ctx, app, id, at)
	return err
}

// DeletePrincipal does what PrincipalDeleted does, for an operator who found
// that coffer never heard of a deletion, and returns how many changes the
// audit has of it: none when there was nothing left to remove.
func (s *Server) DeletePrincipal(ctx context.Context, app, id string, at time.Time) (int, error) {
	return s.cmd.forget.Handle(ctx, deletePrincipal{app: app, id: id, at: at})
}

type deletePrincipal struct {
	app, id string
	at      time.Time
}

func (in deletePrincipal) Validate() error {
	if in.app == "" || in.id == "" {
		return refuse(coffersdk.ErrInvalid, "an app and an ID are required")
	}
	return nil
}

// deletedReason is the reason of what the audit says about a deletion.
const deletedReason = "principal_deleted"

type forget struct{ s *Server }

// Handle takes the locks in the order that a claim does: credentials, grants,
// invocations. A claim under way comes first and is then found here, or
// finds its grant gone.
func (h forget) Handle(ctx context.Context, in deletePrincipal) (int, error) {
	const none = 0
	db := h.s.db
	if _, err := db.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended(@key, 0))", cask.Args{"key": principalKey(in.app, in.id)}); err != nil {
		return none, err
	}
	args := cask.Args{"app": in.app, "id": in.id, "at": in.at, "own": in.app + "/user/" + in.id}
	fresh, err := db.Exec(ctx, "INSERT INTO deleted_principals (app_id, id, deleted_at) VALUES (@app, @id, @at) ON CONFLICT DO NOTHING", args)
	if err != nil {
		return none, err
	}
	if n, err := fresh.RowsAffected(); err != nil || n == 0 {
		return none, err
	}

	var events []wake.Event
	add := func(tenant, name, kind, id string, attrs map[string]any) {
		events = append(events, wake.Event{Stream: tenant, Actor: wake.ServiceActor("ward"), Action: name, Resource: wake.Resource{Type: kind, ID: id},
			Outcome: wake.Success, Reason: deletedReason, Attrs: attrs})
	}
	if _, err := db.Exec(ctx, "SELECT id FROM credentials WHERE tenant = @own ORDER BY id FOR UPDATE", args); err != nil {
		return none, err
	}
	disabled, err := db.List[string](ctx, "UPDATE credentials SET disabled_at = clock_timestamp() WHERE tenant = @own AND disabled_at IS NULL RETURNING id::text", args)
	if err != nil {
		return none, err
	}
	for _, id := range disabled {
		add(in.app+"/user/"+in.id, "credential.disable", "credential", id, nil)
	}
	destroyed, err := db.List[struct {
		ID      string
		Version int64
	}](ctx, `UPDATE credential_versions v SET ciphertext = NULL, destroyed_at = clock_timestamp()
  FROM credentials c WHERE c.id = v.credential AND c.tenant = @own AND v.destroyed_at IS NULL RETURNING c.id::text, v.version`, args)
	if err != nil {
		return none, err
	}
	for _, v := range destroyed {
		add(in.app+"/user/"+in.id, "credential.destroy", "credential", v.ID, map[string]any{"version": v.Version})
	}

	type gone struct{ ID, Tenant, Subject string }
	deleted, err := db.List[gone](ctx, `DELETE FROM grants WHERE tenant = @own OR subject = @id AND starts_with(tenant, @app || '/')
  RETURNING id::text, tenant, subject`, args)
	if err != nil {
		return none, err
	}
	for _, g := range deleted {
		add(g.Tenant, "grant.delete", "grant", g.ID, map[string]any{"subject": g.Subject})
	}
	revoked, err := db.List[gone](ctx, `UPDATE grants SET revoked_at = clock_timestamp(), revoked_by = 'ward'
  WHERE grantor = @id AND starts_with(tenant, @app || '/') AND revoked_at IS NULL RETURNING id::text, tenant, subject`, args)
	if err != nil {
		return none, err
	}
	for _, g := range revoked {
		add(g.Tenant, "grant.revoke", "grant", g.ID, map[string]any{"subject": g.Subject})
	}
	const theirs = "(tenant = @own OR actor = @id AND starts_with(tenant, @app || '/'))"
	open, err := db.List[struct{ ID, Tenant, Request, Action string }](ctx, `DELETE FROM invocations WHERE state IN ('waiting', 'approved') AND `+theirs+`
  RETURNING id::text, tenant, request_id AS request, action`, args)
	if err != nil {
		return none, err
	}
	for _, i := range open {
		add(i.Tenant, "invocation.delete", "invocation", i.ID, map[string]any{"action": i.Action})
		events[len(events)-1].RequestID = i.Request
	}
	results, err := db.List[struct {
		Tenant string
		Count  int
	}](ctx, "WITH cleared AS (UPDATE invocations SET result = NULL WHERE result IS NOT NULL AND "+theirs+` RETURNING tenant)
  SELECT tenant, count(*) AS count FROM cleared GROUP BY tenant ORDER BY tenant`, args)
	if err != nil {
		return none, err
	}
	for _, r := range results {
		add(r.Tenant, "result.delete", "principal", in.id, map[string]any{"count": r.Count})
	}

	// Each tenant's chain is locked when the first of its events is written.
	// One order of tenants keeps two deletions from waiting for each other.
	slices.SortStableFunc(events, func(a, b wake.Event) int { return cmp.Compare(a.Stream, b.Stream) })
	for _, e := range events {
		raise(ctx, e)
	}
	return len(events), nil
}

func principalKey(app, id string) string { return "coffer/principal/" + app + "/" + id }

// notDeleted refuses a change for a principal of tenant's app that ward
// deleted.
func (s *Server) notDeleted(ctx context.Context, tenant string, ids ...string) error {
	slices.Sort(ids)
	for _, id := range ids {
		if gone, err := s.deleted(ctx, appOf(tenant), id); err != nil {
			return err
		} else if gone {
			return coffersdk.ErrDenied
		}
	}
	return nil
}

// deleted reports whether ward deleted a principal of app. Its lock, held
// until the transaction ends, makes a deletion come either before the change
// that asks, or after it and find what it made.
func (s *Server) deleted(ctx context.Context, app, id string) (bool, error) {
	if _, err := s.db.Exec(ctx, "SELECT pg_advisory_xact_lock_shared(hashtextextended(@key, 0))", cask.Args{"key": principalKey(app, id)}); err != nil {
		return false, err
	}
	return s.db.Get[bool](ctx, "SELECT EXISTS (SELECT 1 FROM deleted_principals WHERE app_id = @app AND id = @id)", cask.Args{"app": app, "id": id})
}
