//go:build integration

package coffer

import (
	"context"
	"crypto/sha256"
	json "encoding/json/v2"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	coffersdk "github.com/luminyra/coffer/sdk/go"
	"github.com/luminyra/seal/safe"
	"github.com/luminyra/wake"
	"github.com/luminyra/ward/authz"
)

func TestCredentials(t *testing.T) {
	w, ctx := newWorld(t), t.Context()
	in := coffersdk.Registration{Name: "main", Provider: "github", Kind: "token", Secret: secret, ExpiresAt: time.Now().Add(time.Hour)}
	c := must(w.c.Register(ctx, "alice", "reg", in))(t)
	if c.Name != "main" || !c.Active || c.Version != 1 || c.ExpiresAt.IsZero() || c.CreatedBy != "alice" {
		t.Fatalf("%+v", c)
	}
	if again := must(w.c.Register(ctx, "alice", "reg", in))(t); again.ID != c.ID {
		t.Error("registered twice")
	}
	for _, edit := range []func(*coffersdk.Registration){
		func(r *coffersdk.Registration) { r.Secret = newSecret }, func(r *coffersdk.Registration) { r.Name = "second" }, func(r *coffersdk.Registration) { r.ExpiresAt = time.Time{} },
	} {
		other := in
		edit(&other)
		if _, err := w.c.Register(ctx, "alice", "reg", other); !errors.Is(err, coffersdk.ErrConflict) {
			t.Error(err)
		}
	}
	if _, err := w.c.Register(ctx, "bob", "reg", in); !errors.Is(err, coffersdk.ErrConflict) || !strings.Contains(err.Error(), "name") {
		t.Error(err)
	}
	// Names are a tenant's own.
	must(w.c.Register(ctx, "mallory", "reg", in))(t)
	for _, edit := range []func(*coffersdk.Registration){
		func(r *coffersdk.Registration) { r.Name = "Main" }, func(r *coffersdk.Registration) { r.Name = "" }, func(r *coffersdk.Registration) { r.Name = "a b" },
		func(r *coffersdk.Registration) { r.Provider = "gitlab" }, func(r *coffersdk.Registration) { r.Kind = "app" }, func(r *coffersdk.Registration) { r.Secret = "short" },
		func(r *coffersdk.Registration) { r.Secret = secret + "\r\nX: y" }, func(r *coffersdk.Registration) { r.Secret = strings.Repeat("x", 8193) },
		func(r *coffersdk.Registration) { r.ExpiresAt = time.Now().Add(-time.Hour) },
	} {
		other := in
		edit(&other)
		if _, err := w.c.Register(ctx, "alice", w.key(), other); !errors.Is(err, coffersdk.ErrInvalid) || strings.Contains(err.Error(), secret) {
			t.Errorf("%+v: %v", other, err)
		}
	}
	if r := must(w.c.Test(ctx, "bob", c.ID, coffersdk.CredentialTest{}))(t); !r.OK {
		t.Errorf("%+v", r)
	}

	staged := must(w.c.Rotate(ctx, "bob", c.ID, coffersdk.Rotation{Expected: 1, Secret: newSecret}))(t)
	if staged.Version != 1 || staged.Candidate != 2 {
		t.Errorf("%+v", staged)
	}
	w.github.set(func(rw http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+newSecret {
			t.Error("not the candidate")
		}
		rw.WriteHeader(401)
	})
	if r := must(w.c.Test(ctx, "bob", c.ID, coffersdk.CredentialTest{Version: 2}))(t); r.OK || r.Reason != "credential_rejected" {
		t.Errorf("%+v", r)
	}
	conflicts := func(_ coffersdk.Credential, err error) {
		t.Helper()
		if !errors.Is(err, coffersdk.ErrConflict) {
			t.Error(err)
		}
	}
	conflicts(w.c.Destroy(ctx, "bob", c.ID, 1)) // in use
	conflicts(w.c.Destroy(ctx, "bob", c.ID, 3)) // missing
	conflicts(w.c.Activate(ctx, "bob", c.ID, coffersdk.Activation{Expected: 2, Candidate: 2}))
	conflicts(w.c.Rotate(ctx, "bob", c.ID, coffersdk.Rotation{Expected: 2, Secret: newSecret}))
	if a := must(w.c.Activate(ctx, "bob", c.ID, coffersdk.Activation{Expected: 1, Candidate: 2}))(t); a.Version != 2 || !a.ExpiresAt.IsZero() {
		t.Errorf("%+v", a)
	}
	must(w.c.Destroy(ctx, "bob", c.ID, 1))(t)
	conflicts(w.c.Destroy(ctx, "bob", c.ID, 1))
	if n := must(w.db.Get[int](ctx, "SELECT count(*) FROM credential_versions WHERE credential = @id AND ciphertext IS NOT NULL", args("id", c.ID)))(t); n != 1 {
		t.Error("the destroyed secret is there")
	}
	// A destroyed candidate cannot be activated.
	must(w.c.Rotate(ctx, "bob", c.ID, coffersdk.Rotation{Expected: 2, Secret: secret}))(t)
	must(w.c.Destroy(ctx, "bob", c.ID, 3))(t)
	conflicts(w.c.Activate(ctx, "bob", c.ID, coffersdk.Activation{Expected: 2, Candidate: 3}))
	if d := must(w.c.Credential(ctx, "alice", c.ID))(t); len(d.Versions) != 3 || d.Versions[0].DestroyedAt.IsZero() || !d.Versions[1].DestroyedAt.IsZero() {
		t.Errorf("%+v", d)
	}
	if d := must(w.c.Disable(ctx, "alice", c.ID))(t); d.Active {
		t.Errorf("%+v", d)
	}
	before := len(w.events(orgTenant))
	must(w.c.Disable(ctx, "alice", c.ID))(t)
	if len(w.events(orgTenant)) != before {
		t.Error("disabling twice was audited")
	}
	must(w.c.Destroy(ctx, "alice", c.ID, 2))(t)
	if _, err := w.c.Rotate(ctx, "alice", c.ID, coffersdk.Rotation{Expected: 2, Secret: secret}); !errors.Is(err, coffersdk.ErrDenied) {
		t.Error(err)
	}
	if sent := w.github.sent(); len(sent) != 2 {
		t.Error(sent)
	}
}

func TestGrants(t *testing.T) {
	w, ctx := newWorld(t), t.Context()
	c := w.register("alice", "main")
	foreign := w.register("mallory", "main")
	base := coffersdk.GrantRequest{Subject: "robot", Credential: c.ID, Action: "github.issues.create", Constraints: map[string][]string{"repository": {"acme/site", "123", "9"}}, ExpiresAt: time.Now().Add(time.Hour)}
	g := must(w.c.Grant(ctx, "alice", "g", base))(t)
	if r := g.Constraints["repository"]; len(r) != 2 || r[0] != (coffersdk.ScopeValue{Value: "123", Label: "Acme/Site"}) || r[1].Value != "9" {
		t.Errorf("%+v", g)
	}
	if !g.Approval || !g.Live || g.SubjectName != "Name of robot" || g.ActionVersion != 1 {
		t.Errorf("%+v", g)
	}
	if again := must(w.c.Grant(ctx, "alice", "g", base))(t); again.ID != g.ID {
		t.Error("granted twice")
	}
	if read := w.grant("alice", "both", c, "github.issues.list"); read.Approval || read.Warning != "" || g.Warning != "" {
		t.Error("a read needs approval, or a warning")
	}
	if free := w.grant("mallory", "spy", foreign, "github.issues.comment", approval(false)); free.Warning == "" {
		t.Error("no warning about writing without approval")
	}
	changed := base
	changed.ExpiresAt = base.ExpiresAt.Add(time.Minute)
	if _, err := w.c.Grant(ctx, "alice", "g", changed); !errors.Is(err, coffersdk.ErrConflict) {
		t.Error(err)
	}
	w.github.sent()
	for name, edit := range map[string]func(*coffersdk.GrantRequest){
		"person":          func(r *coffersdk.GrantRequest) { r.Subject = "carol" },
		"self":            func(r *coffersdk.GrantRequest) { r.Subject = "alice" },
		"foreign machine": func(r *coffersdk.GrantRequest) { r.Subject = "spy" },
		"nobody":          func(r *coffersdk.GrantRequest) { r.Subject = "nobody" },
		"no subject":      func(r *coffersdk.GrantRequest) { r.Subject = "" },
		"no action":       func(r *coffersdk.GrantRequest) { r.Action = "github.repos.delete" },
		"no constraint":   func(r *coffersdk.GrantRequest) { r.Constraints = nil },
		"empty":           func(r *coffersdk.GrantRequest) { r.Constraints = map[string][]string{"repository": {}} },
		"wildcard":        func(r *coffersdk.GrantRequest) { r.Constraints = map[string][]string{"repository": {"*"}} },
		"whole owner":     func(r *coffersdk.GrantRequest) { r.Constraints = map[string][]string{"repository": {"acme"}} },
		"traversal":       func(r *coffersdk.GrantRequest) { r.Constraints = map[string][]string{"repository": {"acme/.."}} },
		"missing repo":    func(r *coffersdk.GrantRequest) { r.Constraints = map[string][]string{"repository": {"acme/none"}} },
		"not a scope": func(r *coffersdk.GrantRequest) {
			r.Constraints = map[string][]string{"repository": {"123"}, "title": {"x"}}
		},
		"too long": func(r *coffersdk.GrantRequest) { r.ExpiresAt = time.Now().Add(91 * 24 * time.Hour) },
		"past":     func(r *coffersdk.GrantRequest) { r.ExpiresAt = time.Now().Add(-time.Second) },
		"no end":   func(r *coffersdk.GrantRequest) { r.ExpiresAt = time.Time{} },
	} {
		in := base
		edit(&in)
		if out, err := w.c.Grant(ctx, "alice", w.key(), in); !errors.Is(err, coffersdk.ErrInvalid) {
			t.Errorf("%s: %+v %v", name, out, err)
		}
	}
	if sent := w.github.sent(); len(sent) != 1 || sent[0] != "GET /repos/acme/none" {
		t.Error(sent)
	}
	in := base
	in.Credential = foreign.ID
	if _, err := w.c.Grant(ctx, "alice", w.key(), in); !errors.Is(err, coffersdk.ErrDenied) {
		t.Error(err)
	}
	if r := must(w.c.Revoke(ctx, "bob", g.ID))(t); r.Live || r.RevokedBy != "bob" {
		t.Errorf("%+v", r)
	}
	if r := must(w.c.Revoke(ctx, "alice", g.ID))(t); r.RevokedBy != "bob" {
		t.Errorf("%+v", r)
	}
	// Paging goes through all of them once.
	for range 4 {
		w.grant("alice", "robot2", c, "github.issues.get")
	}
	seen := map[string]bool{}
	for p := (coffersdk.Paging{Limit: 2}); ; {
		page := must(w.c.Grants(ctx, "bob", coffersdk.GrantFilter{}, p))(t)
		for _, g := range page.Items {
			seen[g.ID] = true
		}
		if p.Cursor = page.Next; p.Cursor == "" {
			break
		}
	}
	if len(seen) != 6 {
		t.Errorf("%d grants", len(seen))
	}
	if page := must(w.c.Grants(ctx, "bob", coffersdk.GrantFilter{Subject: "robot2"}, coffersdk.Paging{}))(t); len(page.Items) != 4 {
		t.Error(len(page.Items))
	}
	// Nothing is shown of what others may do.
	if a := must(w.c.Actions(ctx, "robot2"))(t); len(a) != 1 || a[0].Name != "github.issues.get" || len(a[0].Grants) != 4 || a[0].Grants[0].Credential != "main" {
		t.Errorf("%+v", a)
	}
	if a := must(w.c.Actions(ctx, "robot"))(t); len(a) != 0 {
		t.Errorf("%+v", a)
	}
	if p := must(w.c.Providers(ctx, "alice"))(t); len(p) != 1 || len(p[0].Actions) != 8 || p[0].Origin != "https://api.github.com" {
		t.Errorf("%+v", p)
	}
}

// People without an organization grant to their own machines only.
func TestPersonalTenant(t *testing.T) {
	w, ctx := newWorld(t), t.Context()
	c := w.register("dora", "mine")
	w.grant("dora", "doras", c, "github.issues.list")
	if out := must(w.c.Invoke(ctx, "doras", "k", list))(t); out.State != "success" {
		t.Errorf("%+v", out)
	}
	for _, subject := range []string{"eves", "robot", "orphan", "dora", "eve"} {
		if _, err := w.c.Grant(ctx, "dora", w.key(), coffersdk.GrantRequest{Subject: subject, Credential: c.ID, Action: list.Action,
			Constraints: map[string][]string{"repository": {"123"}}, ExpiresAt: time.Now().Add(time.Hour)}); !errors.Is(err, coffersdk.ErrInvalid) {
			t.Errorf("%s: %v", subject, err)
		}
	}
	if _, err := w.c.Invoke(ctx, "eves", "k", list); !errors.Is(err, coffersdk.ErrDenied) {
		t.Error(err)
	}
	// The attempt is where the owner of the machine sees it.
	if e := w.events("app/user/eve"); len(e) != 1 || e[0] != "eves invocation.submit denied no_grant" {
		t.Error(e)
	}
}

func TestSeveralCredentials(t *testing.T) {
	w, ctx := newWorld(t), t.Context()
	a, b := w.register("alice", "a"), w.register("alice", "b")
	w.grant("alice", "robot", a, "github.issues.list")
	w.grant("alice", "robot", b, "github.issues.list")
	if _, err := w.c.Invoke(ctx, "robot", "k", list); !errors.Is(err, coffersdk.ErrInvalid) || !strings.Contains(err.Error(), "a, b") {
		t.Error(err)
	}
	named := list
	named.Credential = "b"
	if out := must(w.c.Invoke(ctx, "robot", "k", named))(t); out.Credential != "b" {
		t.Errorf("%+v", out)
	}
	// Repeating it without the name still finds it.
	if out := must(w.c.Invoke(ctx, "robot", "k", list))(t); out.Credential != "b" || len(w.github.sent()) != 1 {
		t.Errorf("%+v", out)
	}
	named.Credential = "a"
	if _, err := w.c.Invoke(ctx, "robot", "k", named); !errors.Is(err, coffersdk.ErrConflict) {
		t.Error(err)
	}
}

func TestRequests(t *testing.T) {
	w := newWorld(t)
	w.grant("alice", "robot", w.register("alice", "main"), "github.issues.comment")
	for _, tc := range []struct {
		body, key string
		status    int
	}{
		{`{"action":"github.issues.comment","params":{"repository":"123","number":7,"body":"x"}}`, "a", 202},
		{`{"action":"github.issues.comment","params":{"repository":"123","number":7,"body":"x"}}`, "", 400},
		{`{"action":"github.issues.comment","params":{"repository":"123","number":7,"body":"x"}}`, "a b", 400},
		{`{"action":"github.issues.comment","params":{"repository":"123","number":7,"body":"x"},"approved":true}`, "b", 400},
		{`{"action":"github.issues.comment","params":{"repository":"123","number":7,"body":"x"},"params":{"repository":"123","number":8,"body":"x"}}`, "b", 400},
		{`{"action":"github.issues.comment","params":{"repository":"123","number":7,"body":"x","url":"https://evil.example"}}`, "b", 400},
		{`{"action":"github.issues.comment"}`, "b", 400}, {``, "b", 400}, {`[]`, "b", 400}, {strings.Repeat(" ", maxBody+1), "b", 400},
	} {
		status, header, text := w.request("POST", "/v1/invocations", "robot", tc.body, "Idempotency-Key", tc.key)
		if status != tc.status || status < 300 && header.Get("Cache-Control") != "no-store" || status == 400 && header.Get("Content-Type") != "application/problem+json" {
			t.Errorf("%.60s: %d %v %s", tc.body, status, header, text)
		}
	}
	for _, path := range []string{"/v1/credentials/x", "/v1/credentials/" + strings.ToUpper(uuid.NewV7().String()), "/v1/grants?cursor=x", "/v1/grants?limit=0", "/v1/audit?limit=x"} {
		if status, _, _ := w.request("GET", path, "alice", ""); status != 400 {
			t.Errorf("%s: %d", path, status)
		}
	}
}

// What a crash leaves behind is settled without sending anything.
func TestSweep(t *testing.T) {
	w, ctx := newWorld(t), t.Context()
	c := w.register("alice", "main")
	w.grant("alice", "robot", c, "github.issues.list")
	w.grant("alice", "robot", c, "github.issues.comment", approval(false))
	r, c1 := must(w.c.Invoke(ctx, "robot", "read", list))(t), must(w.c.Invoke(ctx, "robot", "write", comment))(t)
	w.github.sent()
	w.exec("UPDATE invocations SET state = 'pending', result = NULL, started_at = now() - interval '30 seconds'")
	if n := must(w.Sweep(ctx))(t); n != 0 {
		t.Error("swept too early")
	}
	w.exec("UPDATE invocations SET started_at = now() - interval '2 minutes'")
	if n := must(w.Sweep(ctx))(t); n != 2 {
		t.Error(n)
	}
	for id, want := range map[string]string{r.ID: "failed", c1.ID: "unknown"} {
		if out := must(w.c.Invocation(ctx, "robot", id))(t); out.State != want || out.Reason != "interrupted" {
			t.Errorf("%+v", out)
		}
	}
	if out := must(w.c.Invoke(ctx, "robot", "write", comment))(t); out.State != "unknown" || len(w.github.sent()) != 0 {
		t.Errorf("%+v", out)
	}
	if e := w.events(orgTenant); e[len(e)-1] != "sweep invocation.finish pending interrupted" && e[len(e)-2] != "sweep invocation.finish pending interrupted" {
		t.Error(e)
	}
}

func TestClean(t *testing.T) {
	w, ctx := newWorld(t), t.Context()
	w.grant("alice", "robot", w.register("alice", "main"), "github.issues.list")
	out := must(w.c.Invoke(ctx, "robot", "k", list))(t)
	w.exec("UPDATE invocations SET result_expires_at = now()")
	if again := must(w.c.Invoke(ctx, "robot", "k", list))(t); again.Result != nil || !again.ResultExpired || again.State != "success" {
		t.Errorf("%+v", again)
	}
	if r, p, err := w.Clean(ctx); r != 1 || p != 0 || err != nil {
		t.Error(r, p, err)
	}
	w.exec("UPDATE invocations SET created_at = now() - interval '91 days'")
	if r, p, err := w.Clean(ctx); r != 0 || p != 1 || err != nil {
		t.Error(r, p, err)
	}
	if seen := must(w.c.Invocation(ctx, "alice", out.ID))(t); seen.Params != nil || seen.State != "success" {
		t.Errorf("%+v", seen)
	}
	// What a manager decides about stays as long as they can.
	w.grant("alice", "robot", must(w.c.Credentials(ctx, "alice", coffersdk.Paging{}))(t).Items[0], "github.issues.comment")
	waiting, approved := must(w.c.Invoke(ctx, "robot", "waiting", comment))(t), must(w.c.Invoke(ctx, "robot", "approved", comment))(t)
	must(w.c.Approve(ctx, "bob", approved.ID, approved.Approval.Digest))(t)
	w.exec("UPDATE invocations SET created_at = now() - interval '91 days'")
	if r, p, err := w.Clean(ctx); r != 0 || p != 0 || err != nil {
		t.Error(r, p, err)
	}
	for _, i := range []coffersdk.Invocation{waiting, approved} {
		if seen := must(w.c.Invocation(ctx, "bob", i.ID))(t); seen.Params == nil || len(seen.Approval.Scope) != 1 {
			t.Errorf("%+v", seen)
		}
	}
	// Nobody asked again for as long as parameters are kept.
	w.exec("UPDATE approvals SET expires_at = now() - interval '89 days'")
	if _, p, err := w.Clean(ctx); p != 0 || err != nil {
		t.Error(p, err)
	}
	w.exec("UPDATE approvals SET expires_at = now() - interval '91 days'")
	if _, p, err := w.Clean(ctx); p != 2 || err != nil {
		t.Error(p, err)
	}
	// The caller who asks again brings them again.
	if again := must(w.c.Invoke(ctx, "robot", "waiting", comment))(t); again.ID != waiting.ID || again.State != "waiting" {
		t.Errorf("%+v", again)
	}
	if seen := must(w.c.Invocation(ctx, "bob", waiting.ID))(t); seen.Params == nil {
		t.Errorf("%+v", seen)
	}
	// The request ID is still taken.
	if _, err := w.c.Invoke(ctx, "robot", "k", call(list.Action, `{"repository":"123","page":2}`)); !errors.Is(err, coffersdk.ErrConflict) {
		t.Error(err)
	}
}

func TestVerifyAudit(t *testing.T) {
	w, ctx := newWorld(t), t.Context()
	w.grant("alice", "robot", w.register("alice", "main"), "github.issues.list")
	must(w.c.Invoke(ctx, "robot", "k", list))(t)
	if n := must(w.VerifyAudit(ctx))(t); n != 4 {
		t.Error(n)
	}
	for name, change := range map[string]string{
		"edited":  "UPDATE wake_events SET actor_id = 'bob' WHERE action = 'grant.create'",
		"removed": "DELETE FROM wake_events WHERE action = 'invocation.claim'",
		"emptied": "DELETE FROM wake_events",
		"forged": `INSERT INTO wake_events (id, stream, seq, occurred_at, recorded_at, actor_kind, actor_id, action, resource_type, outcome)
  SELECT gen_random_uuid(), stream, 0, now(), now(), 'user', 'bob', 'grant.create', 'grant', 'success' FROM wake_events LIMIT 1`,
		"forged for a new tenant": `INSERT INTO wake_events (id, stream, seq, occurred_at, recorded_at, actor_kind, actor_id, action, resource_type, outcome)
  VALUES (gen_random_uuid(), 'app/org/new', 0, now(), now(), 'user', 'bob', 'grant.create', 'grant', 'success')`,
	} {
		w.exec("ALTER TABLE wake_events DISABLE TRIGGER USER")
		w.exec("CREATE TABLE kept AS SELECT * FROM wake_events")
		w.exec(change)
		if _, err := w.VerifyAudit(ctx); !errors.Is(err, wake.ErrTampered) {
			t.Errorf("%s: %v", name, err)
		}
		w.exec("DELETE FROM wake_events")
		w.exec("INSERT INTO wake_events SELECT * FROM kept")
		w.exec("DROP TABLE kept")
		w.exec("ALTER TABLE wake_events ENABLE TRIGGER USER")
	}
	if _, err := w.VerifyAudit(ctx); err != nil {
		t.Error(err)
	}
}

func TestRekey(t *testing.T) {
	old := safe.GenerateKey()
	w := newWorld(t, func(o *Options) { o.Keys = must(safe.ParseKeyring("1:" + old))(t) })
	ctx := t.Context()
	c := w.register("alice", "main")
	w.grant("alice", "robot", c, "github.issues.list")
	i := must(w.c.Invoke(ctx, "robot", "k", list))(t)
	must(w.c.Rotate(ctx, "alice", c.ID, coffersdk.Rotation{Expected: 1, Secret: newSecret}))(t)
	next := "2:" + safe.GenerateKey()
	reopen := func(keys string) *Server {
		return must(New(ctx, Options{DB: w.db, Identity: w.people, Keys: must(safe.ParseKeyring(keys))(t), DigestKey: w.digestKey, Transport: w.github}))(t)
	}
	both := reopen(next + " 1:" + old)
	if n := must(both.Rekey(ctx))(t); n != 3 {
		t.Error(n)
	}
	if n := must(both.Rekey(ctx))(t); n != 0 {
		t.Error(n)
	}
	only := reopen(next)
	robot := must(only.identify(ctx, "robot"))(t)
	if out := must(only.lookInvocation(ctx, robot, i.ID))(t); out.Result == nil {
		t.Errorf("%+v", out)
	}
	if out := must(only.invoke(ctx, robot, "after", list))(t); out.State != "success" {
		t.Errorf("%+v", out)
	}
	if _, err := w.c.Invoke(ctx, "robot", "with the old key", list); err == nil {
		t.Error("the old key still opens the secret")
	}
}

// A person who both manages and acts as an agent only invokes.
func TestWhoMay(t *testing.T) {
	for _, tc := range []struct {
		p                authz.Principal
		manages, invokes bool
	}{
		{authz.Principal{Kind: "user", Active: true, Manager: true}, true, false},
		{authz.Principal{Kind: "user", Active: true, Manager: true, Agent: true}, false, true},
		{authz.Principal{Kind: "user", Active: true}, false, false},
		{authz.Principal{Kind: "user", Manager: true, Agent: true}, false, false},
		{authz.Principal{Kind: "machine", Active: true, Manager: true}, false, true},
		{authz.Principal{Kind: "machine", Agent: true}, false, false},
		{authz.Principal{Active: true, Manager: true, Agent: true}, false, false},
	} {
		if manages(tc.p) != tc.manages || invokes(tc.p) != tc.invokes {
			t.Errorf("%+v", tc.p)
		}
	}
}

// What the console asks beside what managers do: who is signed in, from
// another origin, and which unknown outcomes nobody looked into yet.
func TestConsole(t *testing.T) {
	w := newWorld(t, func(o *Options) { o.CORSOrigins = []string{"https://console.example"}; o.MCP = &MCPOptions{} })
	for who, want := range map[string]string{
		"alice": `{"id":"alice","name":"Name of alice","organization_id":"org","manager":true}`,
		"carol": `{"id":"carol","name":"Name of carol","organization_id":"org","manager":false}`,
		"robot": `{"id":"robot","name":"Name of robot","organization_id":"org","manager":false}`,
		"both":  `{"id":"both","name":"Name of both","organization_id":"org","manager":false}`,
	} {
		if status, _, text := w.request("GET", "/v1/me", who, ""); status != 200 || strings.TrimSpace(text) != want {
			t.Errorf("%s: %d %s", who, status, text)
		}
	}
	if status, _, _ := w.request("GET", "/v1/me", "nobody", ""); status != 403 {
		t.Error(status)
	}
	for origin, admitted := range map[string]bool{"https://console.example": true, "https://evil.example": false} {
		allowed := ""
		if admitted {
			allowed = origin
		}
		if _, h, _ := w.request("GET", "/v1/me", "alice", "", "Origin", origin); h.Get("Access-Control-Allow-Origin") != allowed || h.Get("Access-Control-Allow-Credentials") != "" {
			t.Error(origin, h)
		}
		status, h, _ := w.request("OPTIONS", "/v1/grants", "", "", "Origin", origin, "Access-Control-Request-Method", "POST", "Access-Control-Request-Headers", "authorization,content-type,idempotency-key")
		if (status == 204) != admitted || h.Get("Access-Control-Allow-Origin") != allowed {
			t.Error(origin, status, h)
		}
		if _, h, _ := w.request("OPTIONS", "/mcp", "", "", "Origin", origin, "Access-Control-Request-Method", "POST"); h.Get("Access-Control-Allow-Origin") != "" {
			t.Error("MCP admits", origin)
		}
	}

	c := w.register("alice", "main")
	w.grant("alice", "robot", c, "github.issues.comment", approval(false))
	w.github.set(func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(502) })
	first := must(w.c.Invoke(t.Context(), "robot", "one", comment))(t)
	second := must(w.c.Invoke(t.Context(), "robot", "two", comment))(t)
	if first.State != "unknown" || second.State != "unknown" {
		t.Fatal(first, second)
	}
	must(w.c.Resolve(t.Context(), "alice", first.ID, "absent", "x"))(t)
	for query, want := range map[string]string{"": second.ID + " " + first.ID, "&reviewed=false": second.ID} {
		_, _, text := w.request("GET", "/v1/invocations?state=unknown"+query, "alice", "")
		var page coffersdk.Page[coffersdk.Invocation]
		if err := json.Unmarshal([]byte(text), &page); err != nil {
			t.Fatal(err, text)
		}
		var ids []string
		for _, i := range page.Items {
			ids = append(ids, i.ID)
		}
		if strings.Join(ids, " ") != want {
			t.Errorf("%q: %v", query, ids)
		}
	}
	if status, _, _ := w.request("GET", "/v1/invocations?reviewed=no", "alice", ""); status != 400 {
		t.Error(status)
	}
}

// What is not a token of ward's by its size never gets to ward, whatever the
// request, and tokens do not stay in memory.
func TestTokensAreBoundedAndNotKept(t *testing.T) {
	w := newWorld(t)
	var asked atomic.Int32
	w.people.hook(func(int) { asked.Add(1) })
	for _, c := range []struct{ method, path string }{{"GET", "/v1/me"}, {"GET", "/v1/credentials"}, {"GET", "/v1/actions"}, {"POST", "/v1/grants"}, {"POST", "/v1/invocations"}} {
		if status, _, _ := w.request(c.method, c.path, strings.Repeat("x", maxToken+1), "{}"); status != 401 {
			t.Error(c.method, c.path, status)
		}
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("ward was asked %d times", n)
	}
	if status, _, _ := w.request("GET", "/v1/me", strings.Repeat("x", maxToken), ""); status != 403 || asked.Load() != 1 {
		t.Error("the longest token:", status, asked.Load())
	}
	c, err := w.readers.Get(t.Context(), "alice")
	if err != nil || c.Token != "alice" {
		t.Fatal(c, err)
	}
	kept := 0
	for key, c := range w.readers.Kept().All() {
		kept++
		if key != sha256.Sum256([]byte("alice")) || c.ID != "alice" || c.Token != "" {
			t.Errorf("%x: %+v", key, c)
		}
	}
	if kept != 1 {
		t.Error("kept", kept)
	}
	// One who gives up does not take the answer from others who wait for it.
	hold := make(chan struct{})
	w.people.hook(func(int) { <-hold })
	gone, leave := context.WithCancel(t.Context())
	left, stayed := make(chan error, 1), make(chan error, 1)
	go func() { _, err := w.readers.Get(gone, "bob"); left <- err }()
	go func() { _, err := w.readers.Get(t.Context(), "bob"); stayed <- err }()
	leave()
	if err := <-left; !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	close(hold)
	if err := <-stayed; err != nil {
		t.Error(err)
	}
}

// A page of the console reads several lists at once. Ward is asked once for
// them, but anew for every change.
func TestReadersAreAskedAboutOnce(t *testing.T) {
	w := newWorld(t)
	var asked atomic.Int32
	w.people.hook(func(int) { asked.Add(1) })
	var wg sync.WaitGroup
	for _, path := range []string{"/v1/me", "/v1/providers", "/v1/credentials", "/v1/grants", "/v1/approvals", "/v1/invocations", "/v1/audit"} {
		wg.Go(func() {
			if status, _, text := w.request("GET", path, "alice", ""); status != 200 {
				t.Error(path, status, text)
			}
		})
	}
	wg.Wait()
	if n := asked.Load(); n != 1 {
		t.Errorf("ward was asked %d times", n)
	}
	w.people.change("alice", func(p *authz.Principal) { p.Manager = false })
	if status, _, _ := w.request("POST", "/v1/credentials", "alice", "{}"); status != 403 {
		t.Error("a change was let through on what ward said before:", status)
	}
	time.Sleep(readersKept + 100*time.Millisecond)
	if status, _, _ := w.request("GET", "/v1/credentials", "alice", ""); status != 403 {
		t.Error("a former manager still reads:", status)
	}
	// What is remembered is for one token only.
	if status, _, _ := w.request("GET", "/v1/credentials", "carol", ""); status != 403 {
		t.Error(status)
	}
}
