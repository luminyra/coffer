//go:build integration

package coffer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luminyra/coffer/event"
	coffersdk "github.com/luminyra/coffer/sdk/go"
	"github.com/luminyra/dove"
	"github.com/luminyra/dove/outbox"
	"github.com/luminyra/hail"
)

// telling has coffer store its events: all for NATS, and those that accepts
// takes for the webhook.
func telling(t testing.TB, accepts func(string, event.Type) bool) func(*Options) {
	return func(o *Options) {
		box, err := outbox.New(o.DB.Pool(), outbox.Config{Table: EventsTable, Dialect: outbox.Postgres})
		if err != nil {
			t.Fatal(err)
		}
		queue, err := hail.NewQueue(o.DB.Pool(), hail.QueueConfig{Table: WebhooksTable, TxOf: o.DB.TxOf})
		if err != nil {
			t.Fatal(err)
		}
		o.Events = &EventOptions{Outbox: box, Queue: queue, Accepts: accepts}
	}
}

func everything(string, event.Type) bool { return true }

type told struct {
	dove.Message
	event.ApprovalData
}

// told returns the events that wait for NATS, oldest first, as their bodies
// decode, and checks what holds for each.
func (w *world) told() []told {
	w.t.Helper()
	var out []told
	for _, raw := range must(w.db.List[string](w.t.Context(), "SELECT convert_from(envelope, 'UTF8') FROM coffer_events ORDER BY seq"))(w.t) {
		var m struct {
			ID, Topic, Key string
			Payload        []byte
			Headers        map[string]string
			Time           time.Time
		}
		if err := json.Unmarshal([]byte(raw), &m); err != nil {
			w.t.Fatal(err)
		}
		e, err := event.Decode[event.ApprovalData](m.ID, m.Payload)
		if err != nil {
			w.t.Fatal(err)
		}
		if m.ID == "" || m.Key != e.Data.InvocationID || m.Topic != event.Subject("", e.Data.AppID, e.Type) || !m.Time.Equal(e.Timestamp) || e.Timestamp.Location() != time.UTC ||
			m.Headers[event.HeaderType] != string(e.Type) || m.Headers[event.HeaderApp] != e.Data.AppID || m.Headers["content-type"] != "application/json" {
			w.t.Errorf("%s", raw)
		}
		out = append(out, told{dove.Message{ID: m.ID, Topic: m.Topic, Payload: m.Payload}, e.Data})
	}
	return out
}

func (w *world) wantTold(want ...string) {
	w.t.Helper()
	var got []string
	for _, e := range w.told() {
		got = append(got, strings.TrimPrefix(e.Topic, "coffer.events.app.approval."))
	}
	if !slices.Equal(got, want) {
		w.t.Errorf("told %q, want %q", got, want)
	}
}

func TestApprovalEvents(t *testing.T) {
	w, ctx := newWorld(t, telling(t, func(app string, typ event.Type) bool { return app == "app" && typ != event.ApprovalDenied })), t.Context()
	c := w.register("alice", "main")
	w.grant("alice", "robot", c, "github.issues.comment")
	w.grant("alice", "robot2", c, "github.issues.list")
	i := must(w.c.Invoke(ctx, "robot", "k1", comment))(t)
	must(w.c.Invoke(ctx, "robot", "k1", comment))(t) // still waits, and nobody is told again
	must(w.c.Invoke(ctx, "robot2", "k1", list))(t)   // needs no approval
	w.wantTold("requested")

	must(w.c.Approve(ctx, "bob", i.ID, i.Approval.Digest))(t)
	if _, err := w.c.Approve(ctx, "bob", i.ID, i.Approval.Digest); !errors.Is(err, coffersdk.ErrConflict) {
		t.Error(err)
	}
	must(w.c.Invoke(ctx, "robot", "k1", comment))(t)
	j := must(w.c.Invoke(ctx, "robot", "k2", comment))(t)
	must(w.c.Deny(ctx, "bob", j.ID, "a reason of bob's own"))(t)
	w.wantTold("requested", "approved", "requested", "denied")

	all := w.told()
	asked, approved, denied := all[0].ApprovalData, all[1].ApprovalData, all[3].ApprovalData
	want := event.ApprovalData{AppID: "app", UserID: "robot", OwnerID: "carol", OrganizationID: "org", InvocationID: i.ID, Action: "github.issues.comment",
		Effect: event.Write, CredentialID: c.ID, CredentialName: "main", GrantorID: "alice", RequestTime: asked.RequestTime, ExpireTime: asked.ExpireTime,
		URL: "https://coffer.example/#/coffer/approvals/" + i.ID}
	if asked != want || asked.RequestTime.IsZero() || !asked.ExpireTime.After(asked.RequestTime) {
		t.Errorf("%+v", asked)
	}
	want.DeciderID, want.DecideTime, want.ExpireTime = "bob", approved.DecideTime, approved.ExpireTime
	if approved != want || approved.DecideTime.IsZero() || !approved.ExpireTime.Before(asked.ExpireTime) || !approved.ExpireTime.After(approved.DecideTime) {
		t.Errorf("%+v", approved)
	}
	if denied.InvocationID != j.ID || denied.DeciderID != "bob" || denied.DecideTime.IsZero() {
		t.Errorf("%+v", denied)
	}
	// Nothing that somebody wrote, and no secret.
	for _, e := range all {
		for _, text := range []string{secret, "hello", "123", "bob's own", "Name of", "Site"} {
			if strings.Contains(string(e.Payload), text) && !strings.Contains(e.InvocationID+e.CredentialID+e.URL, text) && text != "123" {
				t.Errorf("%q in %s", text, e.Payload)
			}
		}
		if strings.Contains(string(e.Payload), "repository") || strings.Contains(string(e.Payload), "params") {
			t.Errorf("%s", e.Payload)
		}
	}
	// By webhook, those that the app takes, with the same ID and body.
	hooks := must(w.db.List[struct {
		ID, Tenant, Key, Type string
		Payload               []byte
	}](ctx, "SELECT id, tenant, order_key AS key, event_type AS type, payload FROM coffer_webhooks ORDER BY seq"))(t)
	if len(hooks) != 3 {
		t.Fatalf("%+v", hooks)
	}
	for n, e := range all[:3] {
		if h := hooks[n]; h.ID != e.ID || string(h.Payload) != string(e.Payload) || h.Tenant != "app" || h.Key != e.InvocationID || !strings.HasSuffix(e.Topic, h.Type) {
			t.Errorf("%+v", h)
		}
	}
}

// An event commits with its change, or not at all.
func TestEventsCommitWithTheChange(t *testing.T) {
	w, ctx := newWorld(t, telling(t, everything)), t.Context()
	w.grant("alice", "robot", w.register("alice", "main"), "github.issues.comment")
	w.exec("ALTER TABLE coffer_webhooks RENAME TO away")
	if _, err := w.c.Invoke(ctx, "robot", "k", comment); err == nil {
		t.Error("asked for without its event")
	}
	if n := must(w.db.Get[int](ctx, "SELECT count(*) FROM invocations"))(t); n != 0 {
		t.Error(n)
	}
	w.wantTold()
	w.exec("ALTER TABLE away RENAME TO coffer_webhooks")
	must(w.c.Invoke(ctx, "robot", "k", comment))(t)
	w.wantTold("requested")
}

func TestApprovalsLapse(t *testing.T) {
	w, ctx := newWorld(t, telling(t, everything)), t.Context()
	w.grant("alice", "robot", w.register("alice", "main"), "github.issues.comment")
	lapse := func(want int) {
		t.Helper()
		if n := must(w.LapseApprovals(ctx))(t); n != want {
			t.Errorf("looked at %d, want %d", n, want)
		}
	}
	runOut := func(id string) {
		w.exec("UPDATE approvals SET expires_at = clock_timestamp() - interval '1 second' WHERE invocation = $1", id)
	}
	waits := must(w.c.Invoke(ctx, "robot", "waits", comment))(t)
	lapse(0)
	runOut(waits.ID)
	lapse(1)
	lapse(0)
	w.wantTold("requested", "expired")
	if e := w.told()[1]; e.DeciderID != "" || !e.DecideTime.IsZero() || e.InvocationID != waits.ID {
		t.Errorf("%+v", e.ApprovalData)
	}

	// Asked for anew, it can be approved, and the approval runs out unused.
	again := must(w.c.Invoke(ctx, "robot", "waits", comment))(t)
	must(w.c.Approve(ctx, "bob", again.ID, again.Approval.Digest))(t)
	runOut(waits.ID)
	lapse(1)
	lapse(0)
	w.wantTold("requested", "expired", "requested", "approved", "expired")
	if e := w.told()[4]; e.DeciderID != "bob" || e.DecideTime.IsZero() {
		t.Errorf("%+v", e.ApprovalData)
	}

	// Those that were decided or used are over: nobody is told.
	denied := must(w.c.Invoke(ctx, "robot", "denied", comment))(t)
	must(w.c.Deny(ctx, "bob", denied.ID, ""))(t)
	used := must(w.c.Invoke(ctx, "robot", "used", comment))(t)
	must(w.c.Approve(ctx, "bob", used.ID, used.Approval.Digest))(t)
	must(w.c.Invoke(ctx, "robot", "used", comment))(t)
	before := len(w.told())
	runOut(denied.ID)
	runOut(used.ID)
	lapse(2)
	if n := len(w.told()); n != before {
		t.Errorf("%d more events", n-before)
	}

	// Two replicas at once, and more than one batch.
	w.exec(`INSERT INTO invocations (id, tenant, actor, actor_name, request_id, action, action_version, effect, credential, version, grant_id, grantor, params, digest, state)
  SELECT gen_random_uuid(), tenant, actor, actor_name, 'many-' || n, action, action_version, effect, credential, version, grant_id, grantor, params, digest, 'waiting'
  FROM invocations, generate_series(1, 250) n WHERE request_id = 'denied'`)
	w.exec(`INSERT INTO approvals (invocation, requested_at, expires_at) SELECT id, now() - interval '1 day', now() - interval '1 second' FROM invocations WHERE request_id LIKE 'many-%'`)
	var both sync.WaitGroup
	for range 2 {
		both.Go(func() {
			if _, err := w.LapseApprovals(ctx); err != nil {
				t.Error(err)
			}
		})
	}
	both.Wait()
	lapse(0)
	seen := map[string]bool{}
	for _, e := range w.told()[before:] {
		if seen[e.InvocationID] {
			t.Error("told twice")
		}
		seen[e.InvocationID] = true
	}
	if len(seen) != 250 {
		t.Error(len(seen))
	}
}

func (w *world) count(query string, args ...any) (n int) {
	w.t.Helper()
	if err := w.db.Pool().QueryRowContext(w.t.Context(), query, args...).Scan(&n); err != nil {
		w.t.Fatal(err)
	}
	return n
}

func (w *world) delete(id string) {
	w.t.Helper()
	if err := w.PrincipalDeleted(w.t.Context(), "app", id, time.Now()); err != nil {
		w.t.Fatal(err)
	}
	if n, err := w.VerifyAudit(w.t.Context()); err != nil || n == 0 {
		w.t.Fatal(n, err)
	}
}

// elsewhere copies every grant to apps whose IDs are like app's, where the
// principals are others with the same IDs, and returns what checks that none
// of the copies was touched.
func (w *world) elsewhere() func() {
	w.t.Helper()
	const theirs = "FROM grants WHERE tenant IN ('app2/org/org', 'ap/org/org', 'app_/org/org', 'app2/user/alice')"
	w.exec(`INSERT INTO grants SELECT (jsonb_populate_record(g, jsonb_build_object('id', gen_random_uuid(), 'tenant', t))).*
  FROM grants g, unnest(ARRAY['app2/org/org', 'ap/org/org', 'app_/org/org', 'app2/user/alice']) t WHERE g.tenant = '` + orgTenant + `'`)
	n := w.count("SELECT count(*) " + theirs)
	return func() {
		w.t.Helper()
		if left := w.count("SELECT count(*) " + theirs + " AND revoked_at IS NULL"); n == 0 || left != n {
			w.t.Errorf("%d of the %d grants in other apps are left", left, n)
		}
	}
}

func TestDeletedMachine(t *testing.T) {
	w, ctx := newWorld(t, telling(t, everything)), t.Context()
	c := w.register("alice", "main")
	w.grant("alice", "robot", c, "github.issues.comment")
	w.grant("alice", "robot", c, "github.issues.list")
	w.grant("alice", "robot2", c, "github.issues.comment")
	waits := must(w.c.Invoke(ctx, "robot", "waits", comment))(t)
	approved := must(w.c.Invoke(ctx, "robot", "approved", comment))(t)
	must(w.c.Approve(ctx, "bob", approved.ID, approved.Approval.Digest))(t)
	ran := must(w.c.Invoke(ctx, "robot", "ran", list))(t)
	others := must(w.c.Invoke(ctx, "robot2", "waits", comment))(t)
	// A machine of another app that has the same ID.
	w.exec(`INSERT INTO invocations (id, tenant, actor, actor_name, request_id, action, action_version, effect, credential, version, grant_id, grantor, params, digest, state)
  SELECT gen_random_uuid(), 'app2/org/org', actor, actor_name, request_id, action, action_version, effect, credential, version, NULL, grantor, params, digest, state FROM invocations WHERE id = $1`, waits.ID)
	elsewhere := w.elsewhere()
	before, events := len(w.told()), len(w.events(orgTenant))

	w.delete("robot")
	elsewhere()
	if n := w.count("SELECT count(*) FROM grants WHERE subject = 'robot' AND tenant = 'app/org/org'"); n != 0 {
		t.Error(n, "grants")
	}
	if n := w.count("SELECT count(*) FROM grants WHERE subject = 'robot2' AND tenant = 'app/org/org' AND revoked_at IS NULL"); n != 1 {
		t.Error("the other machine's grant")
	}
	page := must(w.c.Approvals(ctx, "bob", coffersdk.Paging{}))(t)
	if len(page.Items) != 1 || page.Items[0].ID != others.ID {
		t.Errorf("%+v", page.Items)
	}
	if n := w.count("SELECT count(*) FROM invocations WHERE tenant = 'app2/org/org' AND actor = 'robot'"); n != 1 {
		t.Error("the other app's invocation")
	}
	// The record of what ran stays, without the result, and can be shown.
	if seen := must(w.c.Invocation(ctx, "bob", ran.ID))(t); seen.State != "success" || seen.Params == nil {
		t.Errorf("%+v", seen)
	}
	if n := w.count("SELECT count(*) FROM invocations WHERE actor = 'robot' AND result IS NOT NULL"); n != 0 {
		t.Error(n, "results")
	}
	got := slices.Sorted(slices.Values(w.events(orgTenant)[events:]))
	if want := []string{"ward grant.delete success principal_deleted", "ward grant.delete success principal_deleted",
		"ward invocation.delete success principal_deleted", "ward invocation.delete success principal_deleted", "ward result.delete success principal_deleted"}; !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
	// Others hear of the two that are gone, and of nothing else.
	told := w.told()[before:]
	for _, e := range told {
		if e.Topic != "coffer.events.app.approval.canceled" || e.UserID != "robot" || e.GrantorID == "" || e.URL != "" || e.InvocationID == others.ID || e.ExpireTime.IsZero() {
			t.Errorf("%s: %+v", e.Topic, e.ApprovalData)
		}
	}
	if len(told) != 2 || told[0].InvocationID == told[1].InvocationID || told[0].DeciderID == told[1].DeciderID {
		t.Errorf("told %+v; want of one that waits and one that was approved", told)
	}

	// Told again, and of somebody coffer never saw.
	events = len(w.events(orgTenant))
	w.delete("robot")
	w.delete("nobody")
	if n := len(w.events(orgTenant)); n != events {
		t.Error(n-events, "more events")
	}
	// Ward still knows the machine, as if its answer were older: no new grant.
	if _, err := w.c.Grant(ctx, "alice", w.key(), coffersdk.GrantRequest{Subject: "robot", Credential: c.ID, Action: list.Action,
		Constraints: map[string][]string{"repository": {"123"}}, ExpiresAt: time.Now().Add(time.Hour)}); !errors.Is(err, coffersdk.ErrDenied) {
		t.Error(err)
	}
	if _, err := w.c.Invoke(ctx, "robot", "new", list); !errors.Is(err, coffersdk.ErrDenied) {
		t.Error(err)
	}
	if n, err := w.DeletePrincipal(ctx, "app", "robot2", time.Now()); err != nil || n != 2 {
		t.Error(n, err)
	}
	if n, err := w.DeletePrincipal(ctx, "app", "robot2", time.Now()); err != nil || n != 0 {
		t.Error("again:", n, err)
	}
	if err := w.PrincipalDeleted(ctx, "", "robot", time.Now()); err == nil {
		t.Error("without an app")
	}
}

// What an operator is shown before a deletion is what it then takes, and an
// ID that coffer has nothing of leaves no trace.
func TestPrincipals(t *testing.T) {
	w, ctx := newWorld(t, telling(t, everything)), t.Context()
	main := w.register("alice", "main")
	w.grant("alice", "robot", main, "github.issues.list")
	w.grant("alice", "robot", main, "github.issues.comment")
	mine := w.register("dora", "mine")
	w.grant("dora", "doras", mine, "github.issues.comment")
	must(w.c.Invoke(ctx, "robot", "k1", list))(t)
	must(w.c.Invoke(ctx, "robot", "k2", comment))(t)
	must(w.c.Invoke(ctx, "doras", "k", comment))(t)

	if got := must(w.Principals(ctx, "app"))(t); !slices.Equal(got, []string{"alice", "dora", "doras", "robot"}) {
		t.Error(got)
	}
	for id, want := range map[string]Holdings{
		"alice":  {Given: 2},
		"dora":   {Credentials: 1, Secrets: 1, Held: 1, Waiting: 1},
		"robot":  {Held: 2, Waiting: 1, Results: 1},
		"nobody": {},
	} {
		if got := must(w.Holdings(ctx, "app", id))(t); got != want {
			t.Errorf("%s: %+v, want %+v", id, got, want)
		}
	}
	for app, id := range map[string]string{"app": "robo", "ap": "robot", "app/org": "robot", "": "robot"} {
		if _, err := w.DeletePrincipal(ctx, app, id, time.Now()); !errors.Is(err, coffersdk.ErrInvalid) {
			t.Errorf("%s of %q: %v", id, app, err)
		}
		if _, err := w.Principals(ctx, app); app != "app" && !errors.Is(err, coffersdk.ErrInvalid) {
			t.Errorf("principals of %q: %v", app, err)
		}
	}
	if n := w.count("SELECT count(*) FROM deleted_principals"); n != 0 {
		t.Error("wrote", n, "deletions")
	}
	must(w.DeletePrincipal(ctx, "app", "robot", time.Now()))(t)
	// All that alice did were grants to the robot.
	if got := must(w.Principals(ctx, "app"))(t); !slices.Equal(got, []string{"dora", "doras"}) {
		t.Error(got)
	}
	if got := must(w.Holdings(ctx, "app", "robot"))(t); got != (Holdings{}) {
		t.Errorf("left %+v", got)
	}
}

// With an app everything of it goes that could still be used, in every tenant,
// and nothing of an app whose ID is like its.
func TestAppDeleted(t *testing.T) {
	w, ctx := newWorld(t, telling(t, everything)), t.Context()
	main := w.register("alice", "main")
	w.grant("alice", "robot", main, "github.issues.list")
	w.grant("alice", "robot", main, "github.issues.comment")
	mine := w.register("dora", "mine")
	w.grant("dora", "doras", mine, "github.issues.comment")
	theirs := w.register("other", "main")
	must(w.c.Invoke(ctx, "robot", "k1", list))(t)
	must(w.c.Invoke(ctx, "robot", "k2", comment))(t)
	must(w.c.Invoke(ctx, "doras", "k", comment))(t)
	elsewhere := w.elsewhere()

	for _, app := range []string{"", "app/org"} {
		if err := w.AppDeleted(ctx, app, time.Now()); !errors.Is(err, coffersdk.ErrInvalid) {
			t.Errorf("%q: %v", app, err)
		}
	}
	for range 2 { // told again, it changes nothing.
		if err := w.AppDeleted(ctx, "app", time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := w.VerifyAudit(ctx); err != nil || n == 0 {
		t.Fatal(n, err)
	}
	elsewhere()
	const of = "starts_with(tenant, 'app/')"
	for what, query := range map[string]string{
		"grants": "SELECT count(*) FROM grants WHERE " + of, "credentials in use": "SELECT count(*) FROM credentials WHERE disabled_at IS NULL AND " + of,
		"secrets": "SELECT count(*) FROM credential_versions v JOIN credentials c ON c.id = v.credential WHERE v.ciphertext IS NOT NULL AND " + of,
		"waiting": "SELECT count(*) FROM invocations WHERE state IN ('waiting', 'approved') AND " + of,
		"results": "SELECT count(*) FROM invocations WHERE result IS NOT NULL AND " + of,
	} {
		if n := w.count(query); n != 0 {
			t.Errorf("%d %s are left", n, what)
		}
	}
	if n := w.count("SELECT count(*) FROM invocations WHERE " + of); n != 1 {
		t.Errorf("%d records of what ran, want 1", n)
	}
	if n := w.count("SELECT count(*) FROM credentials c JOIN credential_versions v ON c.id = v.credential WHERE c.id = $1 AND c.disabled_at IS NULL AND v.ciphertext IS NOT NULL", theirs.ID); n != 1 {
		t.Error("another app's credential is gone")
	}
	if got := w.events(orgTenant); !slices.Contains(got, "ward credential.destroy success app_deleted") {
		t.Errorf("%q", got)
	}
	// Ward still vouches for them, as if its answer were older.
	if _, err := w.c.Register(ctx, "alice", w.key(), coffersdk.Registration{Name: "late", Provider: "github", Kind: "token", Secret: secret}); !errors.Is(err, coffersdk.ErrDenied) {
		t.Errorf("a credential of a deleted app: %v", err)
	}
	if _, err := w.c.Invoke(ctx, "robot", "late", list); !errors.Is(err, coffersdk.ErrDenied) {
		t.Errorf("a call of a deleted app: %v", err)
	}
}

// A manager's grants to others end with them, but stay to be looked at.
func TestDeletedManager(t *testing.T) {
	w, ctx := newWorld(t, telling(t, everything)), t.Context()
	c := w.register("alice", "main")
	g := w.grant("alice", "robot", c, "github.issues.comment")
	kept := w.grant("bob", "robot2", c, "github.issues.list")
	elsewhere := w.elsewhere()
	w.delete("alice")
	elsewhere()
	revoked := map[string]bool{}
	for _, g := range must(w.c.Grants(ctx, "bob", coffersdk.GrantFilter{}, coffersdk.Paging{}))(t).Items {
		revoked[g.ID] = !g.RevokedAt.IsZero()
	}
	if len(revoked) != 2 || !revoked[g.ID] || revoked[kept.ID] {
		t.Error(revoked)
	}
	if _, err := w.c.Invoke(ctx, "robot", "k", comment); !errors.Is(err, coffersdk.ErrDenied) {
		t.Error(err)
	}
	// The organization's credential is not the manager's: it goes on.
	if out := must(w.c.Invoke(ctx, "robot2", "k", list))(t); out.State != "success" {
		t.Errorf("%+v", out)
	}
	if e := w.events(orgTenant); !slices.Contains(e, "ward grant.revoke success principal_deleted") {
		t.Error(e)
	}
}

// A request that others heard had run out is not told of again, and one that
// never needed approval is not told of at all.
func TestDeletedAfterExpiry(t *testing.T) {
	w, ctx := newWorld(t, telling(t, everything)), t.Context()
	c := w.register("alice", "main")
	w.grant("alice", "robot", c, "github.issues.comment")
	for _, key := range []string{"k1", "k2"} {
		i := must(w.c.Invoke(ctx, "robot", key, comment))(t)
		w.exec("UPDATE approvals SET expires_at = clock_timestamp() - interval '1 second' WHERE invocation = $1", i.ID)
		if key == "k1" {
			must(w.LapseApprovals(ctx))(t)
		}
	}
	w.delete("robot")
	w.wantTold("requested", "expired", "requested", "canceled")
}

// What was a user's own goes with them.
func TestDeletedUsersOwnTenant(t *testing.T) {
	w, ctx := newWorld(t, telling(t, everything)), t.Context()
	c := w.register("dora", "mine")
	w.grant("dora", "doras", c, "github.issues.comment")
	eves := w.register("eve", "mine")
	must(w.c.Invoke(ctx, "doras", "k", comment))(t)
	if e := w.told()[0]; e.OrganizationID != "" || e.OwnerID != "dora" || e.AppID != "app" || e.GrantorID != "dora" {
		t.Errorf("%+v", e.ApprovalData)
	}
	w.delete("dora")
	if told := w.told(); len(told) != 2 || told[1].Topic != "coffer.events.app.approval.canceled" || told[1].UserID != "doras" || told[1].OwnerID != "dora" {
		t.Errorf("%+v", told)
	}
	if n := w.count("SELECT count(*) FROM grants"); n != 0 {
		t.Error(n, "grants")
	}
	if n := w.count("SELECT count(*) FROM invocations"); n != 0 {
		t.Error(n, "invocations")
	}
	if n := w.count("SELECT count(*) FROM credential_versions WHERE ciphertext IS NOT NULL AND credential = $1", c.ID); n != 0 {
		t.Error(n, "secrets")
	}
	if n := w.count("SELECT count(*) FROM credentials WHERE disabled_at IS NULL"); n != 1 {
		t.Error("credentials in use", n)
	}
	if n := w.count("SELECT count(*) FROM credential_versions WHERE ciphertext IS NOT NULL AND credential = $1", eves.ID); n != 1 {
		t.Error("eve's secret")
	}
	if _, err := w.c.Register(ctx, "dora", w.key(), coffersdk.Registration{Name: "more", Provider: "github", Kind: "token", Secret: secret}); !errors.Is(err, coffersdk.ErrDenied) {
		t.Error(err)
	}
	e := w.events("app/user/dora")
	if got, want := e[len(e)-4:], []string{"ward credential.disable success principal_deleted", "ward credential.destroy success principal_deleted",
		"ward grant.delete success principal_deleted", "ward invocation.delete success principal_deleted"}; !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

// Deleted while the provider answers: the outcome is recorded, the result
// is not kept.
func TestDeletedWhileRunning(t *testing.T) {
	w, ctx := newWorld(t), t.Context()
	w.grant("alice", "robot", w.register("alice", "main"), "github.issues.list")
	w.github.set(func(rw http.ResponseWriter, _ *http.Request) {
		if err := w.PrincipalDeleted(ctx, "app", "robot", time.Now()); err != nil {
			t.Error(err)
		}
		fmt.Fprint(rw, `[{"number":2,"title":"first","state":"open"}]`)
	})
	_, _ = w.c.Invoke(ctx, "robot", "k", list)
	if n := w.count("SELECT count(*) FROM invocations WHERE state = 'success' AND result IS NULL"); n != 1 {
		t.Error(w.dump())
	}
}

// Whatever comes first, nothing of a deleted machine is left.
func TestDeletedWhileAsking(t *testing.T) {
	w := newWorld(t, telling(t, everything))
	c := w.register("alice", "main")
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	for n := range 15 {
		id := fmt.Sprintf("robot-%d", n)
		w.people.mu.Lock()
		p := w.people.all["robot"]
		p.ID = id
		w.people.all[id] = p
		w.people.mu.Unlock()
		w.grant("alice", id, c, "github.issues.comment")
		var all sync.WaitGroup
		for k := range 4 {
			all.Go(func() {
				_, err := w.c.Invoke(ctx, id, fmt.Sprint("k", k), comment)
				if err != nil && !errors.Is(err, coffersdk.ErrDenied) {
					t.Error(err)
				}
			})
		}
		key := w.key()
		all.Go(func() {
			_, err := w.c.Grant(ctx, "alice", key, coffersdk.GrantRequest{Subject: id, Credential: c.ID, Action: list.Action,
				Constraints: map[string][]string{"repository": {"123"}}, ExpiresAt: time.Now().Add(time.Hour)})
			if err != nil && !errors.Is(err, coffersdk.ErrDenied) {
				t.Error(err)
			}
		})
		all.Go(func() {
			time.Sleep(time.Duration(n) * time.Millisecond)
			if err := w.PrincipalDeleted(ctx, "app", id, time.Now()); err != nil {
				t.Error(err)
			}
		})
		all.Wait()
		if n := w.count("SELECT (SELECT count(*) FROM grants WHERE subject = $1) + (SELECT count(*) FROM invocations WHERE actor = $1)", id); n != 0 {
			t.Errorf("%s left %d rows", id, n)
		}
	}
	if _, err := w.VerifyAudit(ctx); err != nil {
		t.Error(err)
	}
}
