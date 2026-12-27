package coffer

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"github.com/luminyra/cask"
	"github.com/luminyra/coffer/event"
	coffersdk "github.com/luminyra/coffer/sdk"
	"github.com/luminyra/wake"
)

// PrincipalDeleted removes what coffer keeps for a user or a machine whom
// ward deleted from an app:
//
//   - the grants to them, and their invocations that wait for approval or were
//     approved and have not run, are deleted, which others are told with
//     approval.canceled; the results that only they could read, too;
//   - the grants they made to others are revoked: without them, nobody vouches
//     for these;
//   - of a user's own tenant, all grants and waiting invocations are deleted,
//     and the credentials are disabled and their secrets destroyed.
//
// The audit stays, and has each of these steps. So does the record of the
// invocations that ran. A deletion that is told again changes nothing.
func (s *Server) PrincipalDeleted(ctx context.Context, app, id string, at time.Time) error {
	_, err := s.cmd.forget.Handle(ctx, deletePrincipal{app: app, id: id, at: at})
	return err
}

// DeletePrincipal does what PrincipalDeleted does, for an operator who found
// that coffer never heard of a deletion, and returns how many changes the
// audit has of it: none when there was nothing left to remove. An ID that
// coffer keeps nothing of, such as a mistyped one, is refused as invalid,
// and nothing is written of it. Nothing undoes a deletion.
func (s *Server) DeletePrincipal(ctx context.Context, app, id string, at time.Time) (int, error) {
	if strings.Contains(app, "/") {
		return 0, refuse(coffersdk.ErrInvalid, "the app has no slash")
	}
	known, err := s.db.Get[bool](ctx, "SELECT @id IN ("+principals+" UNION SELECT id FROM deleted_principals WHERE app_id = @app)", cask.Args{"app": app, "id": id})
	if err != nil {
		return 0, err
	}
	if !known {
		return 0, refuse(coffersdk.ErrInvalid, "Coffer keeps nothing of this ID in this app")
	}
	return s.cmd.forget.Handle(ctx, deletePrincipal{app: app, id: id, at: at})
}

// principals are the users and machines of @app of whom a deletion leaves
// less than there is.
const principals = `SELECT subject FROM grants WHERE starts_with(tenant, @app || '/')
  UNION SELECT grantor FROM grants WHERE starts_with(tenant, @app || '/')
  UNION SELECT actor FROM invocations WHERE starts_with(tenant, @app || '/')
  UNION SELECT split_part(tenant, '/', 3) FROM credentials WHERE starts_with(tenant, @app || '/user/')`

// Principals returns the users and machines of an app of whom coffer keeps
// something and never heard that they were deleted, by ID. An app that
// coffer has never seen is refused as invalid.
func (s *Server) Principals(ctx context.Context, app string) ([]string, error) {
	args := cask.Args{"app": app}
	seen, err := s.db.Get[bool](ctx, `SELECT EXISTS (SELECT 1 FROM credentials WHERE starts_with(tenant, @app || '/'))
  OR EXISTS (SELECT 1 FROM deleted_principals WHERE app_id = @app)`, args)
	if err != nil {
		return nil, err
	}
	if app == "" || strings.Contains(app, "/") || !seen {
		return nil, refuse(coffersdk.ErrInvalid, "Coffer has never seen this app")
	}
	return s.db.List[string](ctx, "SELECT id FROM ("+principals+" EXCEPT SELECT id FROM deleted_principals WHERE app_id = @app) p (id) ORDER BY id", args)
}

// Holdings is what a principal's deletion removes, revokes or destroys.
type Holdings struct {
	// Credentials are those of the user's own tenant that are in use, and
	// Secrets the versions of any there whose secret is destroyed.
	Credentials, Secrets int
	// Held are the grants to the principal, with those of the user's own
	// tenant, and Given those in force that they made to others.
	Held, Given int
	// Waiting are the invocations that wait for approval or were approved
	// and have not run, and Results those whose result is kept.
	Waiting, Results int
}

// Holdings returns what DeletePrincipal would take from a principal.
func (s *Server) Holdings(ctx context.Context, app, id string) (Holdings, error) {
	return s.db.Get[Holdings](ctx, `SELECT
  (SELECT count(*) FROM credentials WHERE tenant = @own AND disabled_at IS NULL) AS credentials,
  (SELECT count(*) FROM credential_versions v JOIN credentials c ON c.id = v.credential WHERE c.tenant = @own AND v.destroyed_at IS NULL) AS secrets,
  (SELECT count(*) FROM grants WHERE tenant = @own OR subject = @id AND starts_with(tenant, @app || '/')) AS held,
  (SELECT count(*) FROM grants WHERE grantor = @id AND subject <> @id AND tenant <> @own AND starts_with(tenant, @app || '/') AND revoked_at IS NULL) AS given,
  (SELECT count(*) FROM invocations WHERE state IN ('waiting', 'approved') AND `+theirs+`) AS waiting,
  (SELECT count(*) FROM invocations WHERE result IS NOT NULL AND `+theirs+`) AS results`,
		cask.Args{"app": app, "id": id, "own": app + "/user/" + id})
}

// theirs are the invocations of a principal: @id, whose own tenant is @own.
const theirs = "(tenant = @own OR actor = @id AND starts_with(tenant, @app || '/'))"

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

// The reasons of what the audit says about a deletion.
const (
	deletedReason    = "principal_deleted"
	appDeletedReason = "app_deleted"
)

// AppDeleted removes what coffer keeps for an app that ward deleted: all of its
// grants and waiting invocations and every result are deleted, those of its
// organizations too, and the credentials are disabled and their secrets destroyed.
// Nothing can be granted or registered in it afterwards. The audit stays, and has
// each of these steps, and so does the record of the invocations that ran. A
// deletion that is told again changes nothing.
func (s *Server) AppDeleted(ctx context.Context, app string, at time.Time) error {
	if strings.Contains(app, "/") {
		return refuse(coffersdk.ErrInvalid, "the app has no slash")
	}
	_, err := s.cmd.forgetApp.Handle(ctx, deleteApp{app: app, at: at})
	return err
}

type deleteApp struct {
	app string
	at  time.Time
}

func (in deleteApp) Validate() error {
	if in.app == "" {
		return refuse(coffersdk.ErrInvalid, "an app is required")
	}
	return nil
}

type forgetApp struct{ s *Server }

func (h forgetApp) Handle(ctx context.Context, in deleteApp) (int, error) {
	const all = "starts_with(tenant, @app || '/')"
	return forget{h.s}.remove(ctx, in.app, everybody, in.at, removal{
		reason: appDeletedReason, own: all, held: all, given: "false", theirs: all,
		kind: "app", id: in.app,
	})
}

// everybody is the ID in deleted_principals that stands for all of an app that
// ward deleted. No user and no machine has it.
const everybody = ""

// removal says what a deletion takes: each is a condition on @app, @id, and @own,
// the principal's own tenant.
type removal struct {
	reason string
	// own are the credentials to destroy, held the grants to delete, given those to
	// revoke, and theirs the invocations.
	own, held, given, theirs string
	// kind and id are the resource whose results the audit says are gone.
	kind, id string
}

type forget struct{ s *Server }

// Handle takes the locks in the order that a claim does: credentials, grants,
// invocations. A claim under way comes first and is then found here, or
// finds its grant gone.
func (h forget) Handle(ctx context.Context, in deletePrincipal) (int, error) {
	return h.remove(ctx, in.app, in.id, in.at, removal{
		reason: deletedReason, own: "tenant = @own", held: "(tenant = @own OR subject = @id AND starts_with(tenant, @app || '/'))",
		given: "grantor = @id AND starts_with(tenant, @app || '/')", theirs: theirs,
		kind: "principal", id: in.id,
	})
}

func (h forget) remove(ctx context.Context, app, id string, at time.Time, what removal) (int, error) {
	const none = 0
	db := h.s.db
	if _, err := db.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended(@key, 0))", cask.Args{"key": principalKey(app, id)}); err != nil {
		return none, err
	}
	args := cask.Args{"app": app, "id": id, "at": at, "own": app + "/user/" + id}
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
			Outcome: wake.Success, Reason: what.reason, Attrs: attrs})
	}
	if _, err := db.Exec(ctx, "SELECT id FROM credentials WHERE "+what.own+" ORDER BY id FOR UPDATE", args); err != nil {
		return none, err
	}
	disabled, err := db.List[struct{ ID, Tenant string }](ctx, "UPDATE credentials SET disabled_at = clock_timestamp() WHERE "+what.own+" AND disabled_at IS NULL RETURNING id::text, tenant", args)
	if err != nil {
		return none, err
	}
	for _, c := range disabled {
		add(c.Tenant, "credential.disable", "credential", c.ID, nil)
	}
	destroyed, err := db.List[struct {
		ID, Tenant string
		Version    int64
	}](ctx, `UPDATE credential_versions v SET ciphertext = NULL, destroyed_at = clock_timestamp()
  FROM credentials c WHERE c.id = v.credential AND `+what.own+` AND v.destroyed_at IS NULL RETURNING c.id::text, c.tenant, v.version`, args)
	if err != nil {
		return none, err
	}
	for _, v := range destroyed {
		add(v.Tenant, "credential.destroy", "credential", v.ID, map[string]any{"version": v.Version})
	}

	type gone struct{ ID, Tenant, Subject string }
	deleted, err := db.List[gone](ctx, `DELETE FROM grants WHERE `+what.held+`
  RETURNING id::text, tenant, subject`, args)
	if err != nil {
		return none, err
	}
	for _, g := range deleted {
		add(g.Tenant, "grant.delete", "grant", g.ID, map[string]any{"subject": g.Subject})
	}
	revoked, err := db.List[gone](ctx, `UPDATE grants SET revoked_at = clock_timestamp(), revoked_by = 'ward'
  WHERE `+what.given+` AND revoked_at IS NULL RETURNING id::text, tenant, subject`, args)
	if err != nil {
		return none, err
	}
	for _, g := range revoked {
		add(g.Tenant, "grant.revoke", "grant", g.ID, map[string]any{"subject": g.Subject})
	}
	// Whoever was told of a request hears that it is gone, unless they heard
	// that it ran out.
	asked, err := db.List[string](ctx, `SELECT i.id::text FROM invocations i JOIN approvals a ON a.invocation = i.id
  WHERE i.state IN ('waiting', 'approved') AND a.lapsed_at IS NULL AND `+what.theirs+` ORDER BY i.id FOR UPDATE OF i`, args)
	if err != nil {
		return none, err
	}
	for _, id := range asked {
		if err := h.s.tellApproval(ctx, event.ApprovalCanceled, id); err != nil {
			return none, err
		}
	}
	open, err := db.List[struct{ ID, Tenant, Request, Action string }](ctx, `DELETE FROM invocations WHERE state IN ('waiting', 'approved') AND `+what.theirs+`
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
	}](ctx, "WITH cleared AS (UPDATE invocations SET result = NULL WHERE result IS NOT NULL AND "+what.theirs+` RETURNING tenant)
  SELECT tenant, count(*) AS count FROM cleared GROUP BY tenant ORDER BY tenant`, args)
	if err != nil {
		return none, err
	}
	for _, r := range results {
		add(r.Tenant, "result.delete", what.kind, what.id, map[string]any{"count": r.Count})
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

// deleted reports whether ward deleted a principal of app, or the app. Its locks, held
// until the transaction ends, make a deletion come either before the change
// that asks, or after it and find what it made.
func (s *Server) deleted(ctx context.Context, app, id string) (bool, error) {
	for _, of := range []string{everybody, id} {
		if _, err := s.db.Exec(ctx, "SELECT pg_advisory_xact_lock_shared(hashtextextended(@key, 0))", cask.Args{"key": principalKey(app, of)}); err != nil {
			return false, err
		}
	}
	return s.db.Get[bool](ctx, "SELECT EXISTS (SELECT 1 FROM deleted_principals WHERE app_id = @app AND id IN (@ids))", cask.Args{"app": app, "ids": []string{everybody, id}})
}
